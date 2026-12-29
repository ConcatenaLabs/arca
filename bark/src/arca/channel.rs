//! Channel leaves (`channel-1`, [`arca_covenant::channel`]) in the wallet.
//!
//! A channel leaf holds a balance for the wallet and one for the operator.
//! The wallet keeps every state both sides signed, with both signatures, the
//! latest credit note the operator signed it, and a state it signed and sent
//! whose answer it has not seen ([`super::store`]); the server keeps them too
//! and hands them back (`channel_state`), so a restored wallet syncs them.
//!
//! - **Paying** another channel of the operator ([`Wallet::channel_pay`]):
//!   the wallet signs the channel's next state, its balance down by the
//!   amount and every credit not yet folded folded in, and sends it with the
//!   receiver's channel; the answer is the operator's signature on the state
//!   and the receiver's note, which the wallet keeps as its receipt. The
//!   receiver's payment is final then.
//! - **Being paid** needs nothing of the wallet: the operator signs its
//!   channel a note, which the wallet reads when it syncs
//!   ([`Wallet::channel_sync`]), checks, and folds into its balance at its
//!   next state ([`Wallet::channel_fold`], or any payment).
//! - **Closing into a round** is a refresh of the coin: it gives up its side,
//!   the latest balance and every credit not folded, for a leaf of its own.
//! - **Closing on the chain** ([`Wallet::channel_exit`]), run until done:
//!   the coin's path unrolled as any leaf's, the latest state published over
//!   whatever state the coin is in, its settle after the exit delay, the
//!   credit claimed from the operator's side, and the wallet's outputs swept
//!   home with the leaf's key.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, OutPoint, Transaction, TxOut};
use serde_json::{json, Value};

use arca_covenant::channel::{owner_script_pubkey, ChannelPolicy, ChannelSpend, State};
use arca_covenant::sign::verify_digest;
use arca_covenant::{CoinRecord, ExplicitOutput};

use super::chain::{hex, unhex};
use super::exit::{Here, Payer};
use super::store::{CoinRow, GONE};
use super::wallet::{sign, Wallet};
use super::Error;

/// What a channel code says it is ([`Wallet::channel_code`]).
pub(crate) const CODE_KIND: &str = "channel-code";

/// What the wallet keeps of a channel.
#[derive(Debug, Clone, Default)]
struct Kept {
	/// Every state past the opening both sides signed, oldest first, with
	/// the owner's and the operator's signatures.
	states: Vec<(State, String, String)>,
	/// The latest credit note: the cumulative credit and the operator's
	/// signature.
	credit: u64,
	credit_sig: Option<String>,
	/// A state the wallet signed and sent, not yet answered:
	/// `{state, owner_sig, pay}`.
	pending: Option<Value>,
	/// Every state the wallet signed and sent that the operator refused:
	/// kept so its number is never reused and an exit still recognizes it
	/// if the operator later co-signs and publishes it.
	refused: Vec<Value>,
	/// Whether the wallet has read every state the operator serves of the
	/// channel, from its first, with none refused: from then on a read asks
	/// only for the states past its latest ([`Wallet::channel_sync`]).
	/// Kept as `false` by a store that never wrote it.
	backfilled: bool,
	/// Where a read of every state from the first, cut short, goes on
	/// from: the number its last page ended at.
	cursor: Option<u64>,
}

/// The credit of `k` not folded in `latest`, as the chain pays it: a note
/// counts up to the cap of the state it is claimed under, the operator's
/// balance and what was folded, and no further.
fn unfolded(k: &Kept, latest: &State) -> u64 {
	k.credit.min(latest.credit_cap()).saturating_sub(latest.folded)
}

fn state_json(s: &State) -> Value {
	json!({"number": s.number.to_string(), "owner": s.owner.to_string(), "operator": s.operator.to_string(),
		"folded": s.folded.to_string()})
}

fn num(v: &Value, what: &str) -> Result<u64, Error> {
	v.as_str().and_then(|s| s.parse().ok()).or_else(|| v.as_u64())
		.ok_or_else(|| Error::Refused(format!("{}: not a number: {}", what, v)))
}

fn state_of(v: &Value) -> Result<State, Error> {
	Ok(State { number: num(&v["number"], "number")?, owner: num(&v["owner"], "owner")?, operator: num(&v["operator"], "operator")?,
		folded: num(&v["folded"], "folded")? })
}

fn sig_of(s: &str) -> Result<Signature, Error> {
	Signature::from_slice(&unhex(s)?).map_err(|e| Error::Refused(format!("a signature: {}", e)))
}

impl Kept {
	fn load(text: Option<String>) -> Result<Kept, Error> {
		let Some(t) = text else { return Ok(Kept::default()) };
		let v: Value = serde_json::from_str(&t).map_err(|e| Error::Store(e.to_string()))?;
		let mut states = vec![];
		for s in v["states"].as_array().cloned().unwrap_or_default() {
			states.push((state_of(&s["state"])?, s["owner_sig"].as_str().unwrap_or("").to_string(),
				s["operator_sig"].as_str().unwrap_or("").to_string()));
		}
		Ok(Kept {
			states,
			credit: num(&v["credit"], "credit").unwrap_or(0),
			credit_sig: v["credit_sig"].as_str().map(str::to_string),
			pending: v.get("pending").filter(|p| !p.is_null()).cloned(),
			refused: v["refused"].as_array().cloned().unwrap_or_default(),
			backfilled: v["backfilled"].as_bool().unwrap_or(false),
			cursor: v.get("cursor").filter(|c| !c.is_null()).and_then(|c| num(c, "cursor").ok()),
		})
	}

	fn json(&self) -> Value {
		json!({
			"states": self.states.iter().map(|(s, o, p)| json!({"state": state_json(s), "owner_sig": o, "operator_sig": p}))
				.collect::<Vec<_>>(),
			"credit": self.credit.to_string(), "credit_sig": self.credit_sig, "pending": self.pending,
			"refused": self.refused, "backfilled": self.backfilled, "cursor": self.cursor.map(|c| c.to_string()),
		})
	}

	/// Where state number `n` is in `states`, which are kept in order:
	/// `Ok` with its place when it is kept, `Err` with where it goes.
	fn place(&self, n: u64) -> Result<usize, usize> {
		self.states.binary_search_by_key(&n, |k| k.0.number)
	}

	/// Whether `s` is kept already, exactly as it is.
	fn holds(&self, s: &State) -> bool {
		self.place(s.number).is_ok_and(|i| self.states[i].0 == *s)
	}

	/// Where the next read of the channel goes on from, after one that began
	/// past `from` and read every state served up to `to`, page by page:
	/// from `to`, or from just before `lowest`, a state served that did not
	/// check, when that is lower; never from below `from`, which was read
	/// before this read began.
	fn go_on(&mut self, from: u64, to: u64, lowest: Option<u64>) {
		let at = lowest.map_or(to, |n| to.min(n.saturating_sub(1))).max(from);
		self.backfilled = false;
		self.cursor = (at > 0).then_some(at);
	}

	/// The latest state both sides signed, or the opening.
	fn latest(&self, policy: &ChannelPolicy) -> State {
		self.states.last().map_or(policy.opening(), |s| s.0)
	}

	/// Highest state number the wallet has ever signed (co-signed, pending, or
	/// refused): the next state number always strictly exceeds this so a
	/// signed state number is never reused.
	fn max_signed_number(&self, policy: &ChannelPolicy) -> u64 {
		let mut max_n = self.latest(policy).number;
		if let Some(p) = &self.pending {
			if let Ok(s) = state_of(&p["state"]) {
				max_n = max_n.max(s.number);
			}
		}
		for r in &self.refused {
			if let Ok(s) = state_of(&r["state"]) {
				max_n = max_n.max(s.number);
			}
		}
		max_n
	}

	/// The state of number `n` the wallet knows: the opening, one both
	/// signed, one pending, or one the wallet signed and the operator refused.
	fn state(&self, policy: &ChannelPolicy, n: u64) -> Option<State> {
		if n == 0 {
			return Some(policy.opening());
		}
		let pending = self.pending.as_ref().and_then(|p| state_of(&p["state"]).ok()).filter(|p| p.number == n);
		let refused = self.refused.iter().filter_map(|r| state_of(&r["state"]).ok()).find(|s| s.number == n);
		self.place(n).ok().map(|i| self.states[i].0).or(pending).or(refused)
	}

	/// Keeps `s`, both sides' signatures over it checked, in its place by
	/// number; one kept already is kept as it is, and another state of the
	/// same number refuses it.
	fn adopt(&mut self, s: State, owner_sig: String, operator_sig: String) -> Result<(), Error> {
		match self.place(s.number) {
			Ok(i) if self.states[i].0 != s => Err(Error::Refused(format!(
				"the operator shows a conflicting state at number {} ({:?} vs {:?})", s.number, s, self.states[i].0
			))),
			Ok(_) => Ok(()),
			Err(i) => {
				self.states.insert(i, (s, owner_sig, operator_sig));
				Ok(())
			},
		}
	}
}

/// The most pages of a channel's signed states one read of it takes
/// ([`Wallet::channel_sync`]): a million states at the operator's page of
/// 500.
const STATE_PAGES_MOST: usize = 2_000;

/// One state the operator serves (`{state, owner_sig, operator_sig}`, or a
/// `channel_state` answer's latest, the same three fields), checked: both
/// signatures over the state message the wallet builds for `policy`, the
/// owner's by the channel's owner key and the other by `operator`. `None`
/// for a state served with no signatures (the opening); `Err` says why one
/// does not check.
fn checked_state(policy: &ChannelPolicy, operator: &XOnlyPublicKey, v: &Value) -> Result<Option<(State, String, String)>, String> {
	let s = state_of(&v["state"]).map_err(|e| e.to_string())?;
	// The opening is the leaf itself, and needs no signature.
	if s.number == 0 {
		return Ok(None);
	}
	let (Some(o), Some(p)) = (v["owner_sig"].as_str(), v["operator_sig"].as_str()) else {
		return Err(format!("state {} is served without both signatures", s.number));
	};
	let d = policy.state_message(&s).map_err(|e| format!("state {}: {}", s.number, e))?.digest;
	let ok = |sig: &str, key: &XOnlyPublicKey| sig_of(sig).is_ok_and(|sig| verify_digest(&sig, &d, key));
	if !ok(o, &policy.owner) || !ok(p, operator) {
		return Err(format!("state {} is served with signatures that do not verify", s.number));
	}
	Ok(Some((s, o.to_string(), p.to_string())))
}

/// Takes into `k` what a `channel_state` answer `v` serves of the channel
/// of `policy`: every state of its `states` and its latest `state` that both
/// sides signed and that checks ([`checked_state`]), and its note when it is
/// `operator`'s and higher than the wallet's. Each that does not check is
/// kept out, and named in the answer. Two states that check under one
/// number refuse the whole answer: both carry the wallet's own signature. A
/// state the wallet keeps already, exactly as served, is not checked again:
/// its signatures were checked when it was kept. Answers why each was kept
/// out, and the lowest number of a state kept out.
fn take_view(k: &mut Kept, policy: &ChannelPolicy, operator: &XOnlyPublicKey, v: &Value) -> Result<(Vec<String>, Option<u64>), Error> {
	let mut rejected = vec![];
	let mut lowest: Option<u64> = None;
	let latest = json!({"state": v["state"], "owner_sig": v["owner_sig"], "operator_sig": v["operator_sig"]});
	for s in v["states"].as_array().into_iter().flatten().chain(std::iter::once(&latest)) {
		let served = state_of(&s["state"]).ok();
		if served.is_some_and(|st| k.holds(&st)) {
			continue;
		}
		match checked_state(policy, operator, s) {
			Ok(Some((s, o, p))) => k.adopt(s, o, p)?,
			Ok(None) => {},
			Err(why) => {
				rejected.push(why);
				let n = served.map_or(0, |st| st.number);
				lowest = Some(lowest.map_or(n, |l| l.min(n)));
			},
		}
	}
	if let (Some(c), Some(sg)) = (v["note"]["credit"].as_str(), v["note"]["signature"].as_str()) {
		let checked = c.parse::<u64>().ok().filter(|c| policy.note_message(*c).is_ok_and(|m| sig_of(sg).is_ok_and(|sig|
			verify_digest(&sig, &m.digest, operator))));
		match checked {
			Some(c) if c > k.credit => {
				k.credit = c;
				k.credit_sig = Some(sg.to_string());
			},
			Some(_) => {},
			None => rejected.push(format!("a note of {} is served that the operator's key did not sign", c)),
		}
	}
	Ok((rejected, lowest))
}

/// How a read of a channel's states ended ([`Wallet::channel_sync`]).
enum StatesRead {
	/// At the operator's last page, asked for the states past `past`; `to`
	/// the highest state its list served that checks.
	Whole { past: u64, to: Option<u64> },
	/// At the most pages one read takes, more to ask past this number.
	CutAt(u64),
	/// At a page that names a next one the wallet cannot read, or one that
	/// does not move past the page asked for, nor past the states it served.
	Stuck,
}

/// Reads into `k` the states and note the operator serves of the channel
/// of `policy` (`operator` its key), a page at a time, `ask` answering a
/// `channel_state` request asking for the states past a number
/// (`states_after`, none for the first page): see
/// [`Wallet::channel_sync`]. From the first state while `k` is not
/// `backfilled` (from its `cursor`, where an earlier read stopped), past
/// the latest it keeps once it is. Answers the last page served and why
/// each state or note kept out was. An error stops the read: whether `k`
/// took anything before it is said beside it, and `k` then goes on from
/// the end of the last page it took; two states that check under one
/// number take nothing.
///
/// Where each page ends is read from the states its list served that check,
/// never from the latest served beside them: the next page is asked past
/// the lower of the number the page names (`states_next`) and the highest
/// of those states, and a page that names one the wallet cannot read, or
/// one that does not move past the page asked for, ends the read. The
/// channel is read whole only on the operator's last page, with no state
/// served that does not check, and only when that page itself reaches the
/// latest, the operator's or one the wallet keeps: its list served it, or
/// a state past it, or it is no later than the page asked for. Any other
/// read leaves `k` going on from the end of the states its pages served, or
/// from just before a state that does not check; never past a state it was
/// not served, nor from before where it began.
fn read_channel(k: &mut Kept, policy: &ChannelPolicy, operator: &XOnlyPublicKey, mut ask: impl FnMut(Option<u64>) -> Result<Value, Error>)
	-> Result<(Value, Vec<String>), (Error, bool)>
{
	let mut rejected = vec![];
	// The lowest number of a state served that does not check: the next
	// read goes on from just before it.
	let mut lowest: Option<u64> = None;
	// The page to ask for: past the number every state up to which is read,
	// where the read began, then where each page taken ended. Only the
	// states the pages served move it, never the latest served beside them.
	let mut after: Option<u64> = if k.backfilled { k.states.last().map(|s| s.0.number) } else { k.cursor };
	let mut from = after.unwrap_or(0);
	// The highest state the pages' lists served that checks.
	let mut paged_to: u64 = 0;
	let mut pages = 0;
	let (v, end) = loop {
		let page = match ask(after) {
			Ok(p) => p,
			// An operator that does not know `states_after`: asked from the
			// first, as it serves the channel.
			Err(Error::Server { code, .. }) if code == "malformed" && after.is_some() && pages == 0 => {
				k.backfilled = false;
				k.cursor = None;
				after = None;
				from = 0;
				continue;
			},
			Err(e) => {
				if pages > 0 {
					k.go_on(from, after.unwrap_or(0), lowest);
				}
				return Err((e, pages > 0));
			},
		};
		let (why, low) = take_view(k, policy, operator, &page).map_err(|e| (e, false))?;
		rejected.extend(why);
		let page_after = after.unwrap_or(0);
		// One whose number does not read, or is not past the page asked
		// for, counts at the page's first: it says nothing of the states
		// read before.
		if let Some(n) = low.map(|n| n.max(page_after.saturating_add(1))) {
			lowest = Some(lowest.map_or(n, |l| l.min(n)));
		}
		// The highest state of the page's list that checks: one the wallet
		// keeps now exactly as served, taken from this page or kept before.
		let to = page["states"].as_array().into_iter().flatten().filter_map(|s| state_of(&s["state"]).ok())
			.filter(|s| k.holds(s)).map(|s| s.number).max();
		paged_to = paged_to.max(to.unwrap_or(0));
		pages += 1;
		// The next page, while the operator names one: past the lower of the
		// number it names and the last state its list served that checks, so
		// that no state it did not serve is passed over.
		let Some(next) = page.get("states_next").filter(|n| !n.is_null()) else {
			break (page, StatesRead::Whole { past: page_after, to });
		};
		match next.as_str().and_then(|n| n.parse::<u64>().ok()).zip(to).map(|(n, m)| n.min(m)).filter(|n| *n > page_after) {
			Some(n) if pages < STATE_PAGES_MOST => after = Some(n),
			Some(n) => break (page, StatesRead::CutAt(n)),
			None => break (page, StatesRead::Stuck),
		}
	};
	// The latest the read reaches: the operator's, served beside its last
	// page, or a later one the wallet keeps.
	let top = state_of(&v["state"]).ok().map(|s| s.number.max(k.states.last().map_or(0, |l| l.0.number)));
	match end {
		// The operator's last page reaches the latest: it is no later than
		// the page asked for (no state past it, the opening for a channel no
		// state of which both sides signed), or the page's list served the
		// states past it up to it. Every state from where the read began
		// read, none refused.
		StatesRead::Whole { past, to } if lowest.is_none() && top.is_some_and(|t| t <= past || to.is_some_and(|m| m >= t)) => {
			k.backfilled = true;
			k.cursor = None;
		},
		// Its latest past where the last page began and not reached by its
		// list (an operator that serves its latest alone, or one that leaves
		// the list out, empty or short of it), or a state that does not
		// check: the channel is not read whole, whatever a read or a page
		// before found, and the next read goes on from the end of the states
		// the pages served, never past one it was not served.
		StatesRead::Whole { .. } => k.go_on(from, paged_to, lowest),
		StatesRead::CutAt(n) => k.go_on(from, n, lowest),
		StatesRead::Stuck => k.go_on(from, after.unwrap_or(0), lowest),
	}
	Ok((v, rejected))
}

/// What the settle of a channel and each claim of its credit in a block paid
/// the owner's key, and where the credit stands ([`Wallet::credit_trail`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreditTrail {
	/// The outputs paid to `OP_1 <A>`, each with what it holds: the settle's
	/// at 0, when the owner's balance is not zero, and each claim's at its
	/// own index.
	pub(crate) owner: Vec<(OutPoint, TxOut)>,
	/// Each claim of the credit in a block, in order.
	pub(crate) claims: Vec<elements::Txid>,
	pub(crate) end: CreditEnd,
}

/// Where the credit of a settled channel stands ([`CreditTrail`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CreditEnd {
	/// The settle paid the operator nothing: there is no credit output.
	None,
	/// Claimed whole: the last claim left no rest.
	Claimed,
	/// Unspent at `at`, holding `value`.
	Open { at: OutPoint, value: u64 },
	/// The output `at`, holding `value`, spent by `by` in the mempool alone,
	/// or by a transaction not found yet.
	Pending { at: OutPoint, value: u64, by: Option<elements::Txid> },
	/// The output `at`, holding `value`, taken by the operator past its
	/// window (`provider`) by `by`, in a block: final once `fin`.
	Taken { at: OutPoint, value: u64, by: elements::Txid, fin: bool },
}

/// Whether the wallet's side of a settled channel is home
/// ([`Wallet::side_swept`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Side {
	/// Not yet, for the reason given.
	Waiting(String),
	Home(Swept),
}

/// How the wallet's side of a settled channel came home ([`Side::Home`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Swept {
	/// The transactions, each in a block, that spent what the settle and each
	/// claim of its credit paid the owner's key, in order; none when nothing
	/// was paid to it.
	pub(crate) by: Vec<elements::Txid>,
	/// What the note the store holds still claimed of the credit when the
	/// operator took it past its window, and the spend that took it, final.
	pub(crate) lost: Option<(u64, elements::Txid)>,
}

/// Who spent an output found spent in no block ([`CreditEnd::Pending`]).
fn pending_by(by: Option<elements::Txid>) -> String {
	by.map_or_else(|| "a transaction the wallet cannot find yet".to_string(), |t| format!("{}, in the mempool alone", t))
}

impl Wallet {
	/// The terms of a channel leaf of `asset` with `capacity` on the
	/// operator's side, as the operator's `info` publishes what it makes:
	/// refused above its capacity, or in an asset it makes no channels of.
	pub(crate) fn channel_terms(info: &Value, asset: AssetId, capacity: u64) -> Result<arca_covenant::Channel, Error> {
		let a = info["assets"].as_array().and_then(|l| l.iter().find(|a| a["asset"].as_str() == Some(&asset.to_string())))
			.ok_or_else(|| Error::Refused(format!("the operator does not serve asset {}", asset)))?;
		let c = &a["channels"];
		if c.is_null() {
			return Err(Error::Refused(format!("the operator makes no channel leaf of asset {}", asset)));
		}
		let cap = num(&c["capacity"], "the operator's channel capacity")?;
		if capacity == 0 || capacity > cap {
			return Err(Error::Refused(format!("an opening balance of {} on the operator's side; it puts 1 to {} on its side of a channel of \
				asset {}", capacity, cap, asset)));
		}
		let units = c["window_units"].as_u64().and_then(|u| u16::try_from(u).ok())
			.ok_or_else(|| Error::Refused("the operator names no credit window".into()))?;
		Ok(arca_covenant::Channel { capacity, window: arca_covenant::RelativeTime::from_units(units)
			.map_err(|e| Error::Refused(e.to_string()))? })
	}

	/// Opens a channel: gives up the coins `leaf_ids` (every live coin of
	/// one asset when empty) in a round for a channel leaf holding what they
	/// hold less the refresh fee on the wallet's side and `capacity` on the
	/// operator's; with `keep`, that much of it goes to a plain leaf of the
	/// wallet's beside the channel instead.
	pub fn channel_open(&mut self, leaf_ids: &[String], capacity: u64, keep: Option<u64>, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		let mut quote = self.refresh_quote(leaf_ids, max_fee_ppm)?;
		quote.channel = Some(capacity);
		quote.keep = keep;
		self.participate(quote, None)
	}

	/// The wallet's channels that can pay and be paid now, one for each
	/// asset (the one holding most): a live coin whose round is final.
	pub(crate) fn usable_channels(&self) -> Result<BTreeMap<AssetId, (String, u64)>, Error> {
		let mut out: BTreeMap<AssetId, (String, u64)> = BTreeMap::new();
		for c in self.store.coins_in("live")? {
			let Ok((row, _, asset)) = self.channel_coin(&c.leaf_id) else { continue };
			let Ok((_, a)) = self.held(&row) else { continue };
			if !a.all_final() {
				continue;
			}
			let worth = self.channel_worth(&row)?.unwrap_or(0);
			if out.get(&asset).is_none_or(|(_, w)| *w < worth) {
				out.insert(asset, (row.leaf_id.clone(), worth));
			}
		}
		Ok(out)
	}

	/// The wallet's channels that can be paid now, by asset, as a text a
	/// payer reads (`kind` "channel-code"): the chain, the operator, a
	/// channel for each asset and, when given, an address of the wallet's
	/// for a payment on the chain instead. It names no key of the wallet's
	/// and lapses never; a channel closed since is refused by the operator,
	/// and the payer pays otherwise.
	pub fn channel_code(&self, address: Option<&str>) -> Result<Value, Error> {
		let ch = self.usable_channels()?;
		if ch.is_empty() {
			return Err(Error::Refused("the wallet holds no channel that can be paid now".into()));
		}
		let mut v = json!({"kind": CODE_KIND, "genesis_hash": self.genesis.genesis_hash().to_string(), "operator": self.operator.to_string(),
			"channels": ch.iter().map(|(a, (l, _))| (a.to_string(), json!(l))).collect::<serde_json::Map<_, _>>()});
		if let Some(a) = address.filter(|a| !a.is_empty()) {
			v["address"] = json!(a);
		}
		Ok(json!({"code": format!("{}{}", self.spelling.request, hex(v.to_string().as_bytes())), "details": v}))
	}

	/// Reads every live channel of the wallet's from the operator, as
	/// [`Self::channel_sync`] reads one: the notes it was paid, and a state
	/// sent and never answered sent again.
	pub fn channel_sync_all(&self) -> Result<Value, Error> {
		let mut out = vec![];
		for c in self.store.coins_in("live")? {
			if self.channel_coin(&c.leaf_id).is_err() {
				continue;
			}
			out.push(self.channel_sync(&c.leaf_id).unwrap_or_else(|e| json!({"leaf_id": c.leaf_id, "error": e.to_string()})));
		}
		Ok(Value::Array(out))
	}

	/// What a wallet does for its channels by itself (`care` with
	/// `channels`): reads every channel, folds the credit it was paid into
	/// its balance, and, for each asset the operator makes channels of and
	/// the wallet holds leaves of but no channel, opens one in the next
	/// round from those leaves (at most [`super::round::MAX_GIVEN`] of them,
	/// the nearest the depth limit first: one participation gives up no
	/// more; the rest stay live for the refresh), half of what they hold (after the refresh
	/// fee, under `max_fee_ppm`) in the channel with the operator's whole
	/// capacity on its side, the other half in a plain leaf beside it. Coins
	/// a plan names, resting orders, coins awaiting a preimage and coins of a
	/// supervised asset stay as they are; so do coins too small to split into
	/// two leaves of the operator's smallest. No channel is opened in an
	/// asset `no_open` names (a program that is paying out of it, or holds
	/// too little of it for a channel to be worth its while): its channels
	/// are still read and folded.
	pub fn care_channels(&mut self, max_fee_ppm: Option<u64>, no_open: &[String]) -> Result<Value, Error> {
		let mut synced = vec![];
		let mut folded = vec![];
		for c in self.store.coins_in("live")? {
			if self.channel_coin(&c.leaf_id).is_err() {
				continue;
			}
			match self.channel_sync(&c.leaf_id) {
				Ok(v) => {
					let unfolded = num(&v["credit_not_folded"], "credit").unwrap_or(0);
					if unfolded > 0 && v["pending"] != json!(true) {
						folded.push(match self.channel_fold(&c.leaf_id) {
							Ok(f) => json!({"leaf_id": c.leaf_id, "folded": unfolded.to_string(), "state": f["state"]}),
							Err(e) => json!({"leaf_id": c.leaf_id, "error": e.to_string()}),
						});
					}
					synced.push(json!({"leaf_id": c.leaf_id, "balance": v["balance"]}));
				},
				Err(e) => synced.push(json!({"leaf_id": c.leaf_id, "error": e.to_string()})),
			}
		}
		let info = self.server_info()?;
		let planned = self.planned_coins()?;
		let awaiting = self.awaiting_preimage()?;
		let mut with_channel: BTreeSet<String> = BTreeSet::new();
		for c in self.store.coins_not_in(&GONE)? {
			if !matches!(c.state.as_str(), "spent" | "exited" | "lost") && self.channel_coin(&c.leaf_id).is_ok() {
				with_channel.insert(c.asset.clone());
			}
		}
		let mut opened = vec![];
		for a in info["assets"].as_array().cloned().unwrap_or_default() {
			let Some(capacity) = a["channels"]["capacity"].as_str().and_then(|c| c.parse::<u64>().ok()).filter(|c| *c > 0) else { continue };
			let Some(asset) = a["asset"].as_str().and_then(|s| AssetId::from_str(s).ok()) else { continue };
			if with_channel.contains(&asset.to_string()) || !matches!(self.landing_rule(&info, asset), Ok(None)) {
				continue;
			}
			if no_open.iter().any(|a| a.eq_ignore_ascii_case(&asset.to_string())) {
				opened.push(json!({"asset": asset.to_string(), "left": "not opened: the program asked for none in this asset now"}));
				continue;
			}
			let mut coins = vec![];
			for c in self.store.coins_in("live")? {
				if c.asset != asset.to_string() || planned.contains(&c.leaf_id) || awaiting.contains(&c.leaf_id)
					|| super::resting::is_order_coin(&c)
				{
					continue;
				}
				match Self::record_of(&c) {
					Ok(CoinRecord::Leaf { record, .. }) if record.htlc.is_none() && record.channel.is_none() => {},
					Ok(CoinRecord::Leaf { .. }) | Err(_) => continue,
					Ok(_) => {},
				}
				if self.held(&c).is_ok_and(|(_, h)| h.all_final()) {
					let hops = Self::record_of(&c).map(|r| super::wallet::record_hops(&r)).unwrap_or(0);
					coins.push((c.leaf_id.clone(), hops, c.expiry));
				}
			}
			// A channel is one leaf, made by one participation, which gives up
			// at most MAX_GIVEN coins: those nearest the depth limit first.
			// The rest stay live, and the refresh settles them in turns.
			let coins = channel_coins(coins);
			if coins.is_empty() {
				continue;
			}
			let min = Self::min_leaf(&info, asset)?;
			let mut q = match self.refresh_quote(&coins, max_fee_ppm) {
				Ok(q) => q,
				Err(e) => {
					opened.push(json!({"asset": asset.to_string(), "error": e.to_string()}));
					continue;
				},
			};
			let after = q.after(&asset).unwrap_or(0);
			let keep = after - after / 2;
			if after / 2 < min || keep < min {
				opened.push(json!({"asset": asset.to_string(), "left": format!("{} after the fee is too little for a channel and a leaf beside 					it, each at least {}", after, min)}));
				continue;
			}
			q.channel = Some(capacity);
			q.keep = Some(keep);
			opened.push(match self.participate(q, None) {
				Ok(v) => json!({"asset": asset.to_string(), "capacity": capacity.to_string(), "kept": keep.to_string(),
					"participation": v["participations"][0]["participation"], "state": v["participations"][0]["state"],
					"error": v["participations"][0].get("error")}),
				Err(e) => json!({"asset": asset.to_string(), "error": e.to_string()}),
			});
		}
		Ok(json!({"synced": synced, "folded": folded, "opened": opened}))
	}

	/// The channel coin `leaf_id`: its row, its channel and its asset.
	fn channel_coin(&self, leaf_id: &str) -> Result<(CoinRow, ChannelPolicy, AssetId), Error> {
		let row = self.store.coin(leaf_id)?.ok_or_else(|| Error::Refused(format!("no coin {}", leaf_id)))?;
		let record = Self::record_of(&row)?;
		let policy = match &record {
			CoinRecord::Leaf { record, .. } => record.leaf().channel_policy(),
			_ => None,
		}.ok_or_else(|| Error::Refused(format!("coin {} is not a channel-1 leaf", leaf_id)))?;
		let asset = AssetId::from_str(&row.asset).map_err(|e| Error::Store(e.to_string()))?;
		Ok((row, policy, asset))
	}

	pub(crate) fn channel_pending(&self, leaf_id: &str) -> Result<bool, Error> {
		Ok(self.kept(leaf_id)?.pending.is_some())
	}

	pub(crate) fn channel_refused_count(&self, leaf_id: &str) -> Result<usize, Error> {
		Ok(self.kept(leaf_id)?.refused.len())
	}

	fn kept(&self, leaf_id: &str) -> Result<Kept, Error> {
		Kept::load(self.store.channel(leaf_id)?)
	}

	fn keep(&self, leaf_id: &str, k: &Kept) -> Result<(), Error> {
		self.store.put_channel(leaf_id, &k.json().to_string())
	}

	/// What a channel coin is worth to the wallet: its latest balance and
	/// every credit not yet folded; `None` for a coin that is no channel.
	pub(crate) fn channel_worth(&self, row: &CoinRow) -> Result<Option<u64>, Error> {
		let Ok(record) = Self::record_of(row) else { return Ok(None) };
		let policy = match &record {
			CoinRecord::Leaf { record, .. } => record.leaf().channel_policy(),
			_ => None,
		};
		let Some(policy) = policy else { return Ok(None) };
		let k = self.kept(&row.leaf_id)?;
		let latest = k.latest(&policy);
		Ok(Some(latest.owner.saturating_add(unfolded(&k, &latest))))
	}

	/// What a watchtower deposit of the channel coin `row` carries of its
	/// channel ([`super::tower`]): its policy, and `{"states", "owner_sig",
	/// "operator_sig", "note"}`, every state both sides signed, oldest first,
	/// as `[number, owner, operator, folded]` (decimal strings; the latest
	/// [`super::tower::CHANNEL_DEPOSIT_STATES`] of them), both signatures of
	/// the latest, and the latest note (`{"credit", "signature"}`), with what
	/// it is made of: the latest state's number and the note's credit.
	/// `None` for a coin that is no channel, and for one with no state past
	/// its opening and no credit: nothing of it needs an answer on the
	/// chain, the opening's settle paying the owner its whole side.
	pub(crate) fn channel_deposit_part(&self, row: &CoinRow) -> Result<Option<(ChannelPolicy, Value, (u64, u64))>, Error> {
		let Ok(record) = Self::record_of(row) else { return Ok(None) };
		let policy = match &record {
			CoinRecord::Leaf { record, .. } => record.leaf().channel_policy(),
			_ => None,
		};
		let Some(policy) = policy else { return Ok(None) };
		let k = self.kept(&row.leaf_id)?;
		let note = k.credit_sig.as_ref().filter(|_| k.credit > 0).map(|sg| json!({"credit": k.credit.to_string(), "signature": sg}));
		let credit = if note.is_some() { k.credit } else { 0 };
		let Some((latest, owner_sig, operator_sig)) = k.states.last().cloned() else {
			// A credit and no signed state: the note is claimed against the
			// opening's credit output.
			return Ok(note.map(|n| (policy, json!({"states": [], "note": n}), (0, credit))));
		};
		let from = k.states.len().saturating_sub(super::tower::CHANNEL_DEPOSIT_STATES);
		let states: Vec<Value> = k.states[from..].iter().map(|(s, ..)| json!([s.number.to_string(), s.owner.to_string(),
			s.operator.to_string(), s.folded.to_string()])).collect();
		Ok(Some((policy, json!({"states": states, "owner_sig": owner_sig, "operator_sig": operator_sig, "note": note}),
			(latest.number, credit))))
	}

	/// What the wallet holds of channel `leaf_id`, asking nothing.
	fn channel_view(&self, leaf_id: &str, policy: &ChannelPolicy, asset: AssetId, k: &Kept) -> Value {
		let latest = k.latest(policy);
		let unfolded = unfolded(k, &latest);
		json!({
			"leaf_id": leaf_id, "asset": asset.to_string(), "value": policy.terms.value.to_string(),
			"state": state_json(&latest),
			"balance": latest.owner.saturating_add(unfolded).to_string(),
			"credit": k.credit.to_string(), "credit_not_folded": unfolded.to_string(),
			"operator_side": latest.operator.saturating_sub(unfolded).to_string(),
			"pending": k.pending.is_some(),
		})
	}

	/// Every channel coin the wallet holds, with what it holds of each,
	/// asking nothing.
	pub fn channels(&self) -> Result<Value, Error> {
		let mut out = vec![];
		for c in self.store.coins_not_in(&GONE)? {
			if matches!(c.state.as_str(), "spent" | "exited" | "lost") {
				continue;
			}
			if let Ok((_, policy, asset)) = self.channel_coin(&c.leaf_id) {
				let mut v = self.channel_view(&c.leaf_id, &policy, asset, &self.kept(&c.leaf_id)?);
				v["coin_state"] = json!(c.state);
				// Paid and paying only once its round is final.
				v["final"] = json!(self.held(&c).is_ok_and(|(_, a)| a.all_final()));
				out.push(v);
			}
		}
		Ok(Value::Array(out))
	}

	/// Reads channel `leaf_id` from the operator and takes from it every
	/// state both sides signed and every note the operator signed that is
	/// newer than the wallet's, each checked: the state's signatures by the
	/// wallet's key and the operator's over the message the wallet builds,
	/// the note's by the operator's. The operator serves every state of the
	/// channel both sides signed, a page at a time (`states`), not only the
	/// latest: the wallet keeps each that checks, so that a wallet restored
	/// from its mnemonic knows whichever of them is published on the chain
	/// ([`Self::channel_exit`]), and its latest is the highest of them. One
	/// that does not check is not kept, and said (`rejected`). A state the
	/// wallet sent and never saw answered is sent again.
	///
	/// The states are read from the first once (`backfilled` from then on,
	/// when the operator's last page itself served them up to its latest and
	/// none was refused, or there was none past the page asked for); every
	/// read after asks only for the states past the latest the wallet keeps,
	/// and one it keeps already is not checked again. One answered with a
	/// latest past that and no state before it (the list left out, empty, or
	/// short of the latest, or serving a state that does not check) takes the
	/// latest and is not read whole: the next goes on from the end of the
	/// states its pages served, so no state between is passed over. A page
	/// is taken to end at the last state it served that checks, never at a
	/// later number it names, and one naming a next page the wallet cannot
	/// read, or one that does not move on, ends the read. A read cut
	/// short (the operator's bound on reads, the link) keeps what it took and
	/// goes on from where it stopped at the next; one that finds a state that
	/// does not check goes on from just before that state at the next, so a
	/// gap the operator fills is filled. An operator that does not know
	/// `states_after` is asked as before, from the first.
	pub fn channel_sync(&self, leaf_id: &str) -> Result<Value, Error> {
		let (row, policy, asset) = self.channel_coin(leaf_id)?;
		let key = self.coin_key(&row.owner_nonce)?;
		let id = unhex(leaf_id)?;
		let mut k = self.kept(leaf_id)?;
		let read = read_channel(&mut k, &policy, &self.operator, |after| {
			let auth = self.server.auth("channel_state", &key, &self.genesis, &id)?;
			let mut body = json!({"auth": auth, "leaf_id": leaf_id});
			if let Some(a) = after {
				body["states_after"] = json!(a.to_string());
			}
			self.server.post("channel_state", &body)
		});
		let (v, rejected) = match read {
			Ok(r) => r,
			// Cut short: what was taken is kept, and the read goes on from
			// where it stopped next time.
			Err((e, took)) => {
				if took {
					self.keep(leaf_id, &k)?;
				}
				return Err(e);
			},
		};
		if !rejected.is_empty() {
			self.store.refused(&format!("channel {}", leaf_id), &format!("the operator serves states or notes of the channel that do not \
				check, and the wallet keeps none of them: {}", rejected.join("; ")))?;
		}
		// A state sent and unanswered: answered by now when the operator's
		// latest is at or past it; else sent again, unchanged.
		if let Some(p) = k.pending.clone() {
			let ps = state_of(&p["state"])?;
			if k.latest(&policy).number >= ps.number {
				k.pending = None;
			} else {
				self.keep(leaf_id, &k)?;
				return self.channel_send(leaf_id, &policy, asset, k, p);
			}
		}
		self.keep(leaf_id, &k)?;
		let mut out = self.channel_view(leaf_id, &policy, asset, &k);
		if v["pending"].as_bool() == Some(true) {
			out["pending"] = json!(true);
		}
		out["states"] = json!(k.states.len());
		if !rejected.is_empty() {
			out["rejected"] = json!(rejected);
		}
		Ok(out)
	}

	/// Sends `p`, a state the wallet signed (`{state, owner_sig, pay}`), and
	/// takes the answer: the operator's signature, checked, and for a
	/// payment the receiver's note, kept as the receipt.
	fn channel_send(&self, leaf_id: &str, policy: &ChannelPolicy, asset: AssetId, mut k: Kept, p: Value) -> Result<Value, Error> {
		let s = state_of(&p["state"])?;
		let mut body = json!({"leaf_id": leaf_id, "state": state_json(&s), "owner_sig": p["owner_sig"]});
		if !p["pay"].is_null() {
			body["pay"] = p["pay"].clone();
		}
		// A hand-over ([`Wallet::hand_over`]), of a state signed now or
		// kept from a post the operator never answered, after the read of
		// the channel's state: without a current witness the state stands.
		let answer = match self.hand_over("channel_update", &body) {
			Ok(a) => a,
			// Not answered: the state stands, and is sent again.
			Err(Error::Unreachable(why)) => return Err(Error::Unreachable(format!("channel {} state {}: {}", leaf_id, s.number, why))),
			// Refused: keep the signed state so its number is never reused and
			// an exit still recognizes it if the operator later publishes it.
			Err(e) => {
				if matches!(e, Error::Server { .. }) {
					k.refused.push(p);
				}
				k.pending = None;
				self.keep(leaf_id, &k)?;
				if matches!(e, Error::Server { .. }) {
					self.store.refused(&format!("channel {} state {}", leaf_id, s.number), &e.to_string())?;
				}
				return Err(e);
			},
		};
		let op = answer["operator_sig"].as_str().ok_or_else(|| Error::Refused("no operator signature".into()))?;
		let d = policy.state_message(&s).map_err(|e| Error::Refused(e.to_string()))?.digest;
		if !verify_digest(&sig_of(op)?, &d, &self.operator) {
			return Err(Error::Refused(format!("the operator's signature on state {} of channel {} does not verify", s.number, leaf_id)));
		}
		k.adopt(s, p["owner_sig"].as_str().unwrap_or("").to_string(), op.to_string())?;
		k.pending = None;
		self.keep(leaf_id, &k)?;
		let mut out = self.channel_view(leaf_id, policy, asset, &k);
		if !answer["note"].is_null() {
			out["receipt"] = answer["note"].clone();
		}
		Ok(out)
	}

	/// The wallet's next state of channel `leaf_id`, paying `pay` (another
	/// channel and an amount) or, with none, folding the credit: signed, kept
	/// as pending, sent, and taken.
	fn channel_next(&self, leaf_id: &str, pay: Option<(&str, u64)>) -> Result<Value, Error> {
		let synced = self.channel_sync(leaf_id)?;
		let (row, policy, asset) = self.channel_coin(leaf_id)?;
		if row.state != "live" {
			return Err(Error::Refused(format!("channel {} is {}, not live", leaf_id, row.state)));
		}
		let mut k = self.kept(leaf_id)?;
		if k.pending.is_some() {
			return Err(Error::Refused(format!("channel {} has a state sent and not answered: {}", leaf_id, synced)));
		}
		let latest = k.latest(&policy);
		let amount = pay.map_or(0, |p| p.1);
		let unfolded = unfolded(&k, &latest);
		if pay.is_none() && unfolded == 0 {
			return Err(Error::Refused(format!("channel {} has no credit to fold", leaf_id)));
		}
		let mut next = latest.pay(amount, latest.folded + unfolded).ok_or_else(|| Error::Refused(format!(
			"channel {} holds {} and {} of credit not folded: less than {}", leaf_id, latest.owner, unfolded, amount)))?;
		let next_num = k.max_signed_number(&policy).checked_add(1)
			.ok_or_else(|| Error::Refused("channel state number overflow".into()))?;
		if next_num > arca_covenant::channel::MAX_NUMBER {
			return Err(Error::Refused("channel state number exceeds covenant maximum".into()));
		}
		next.number = next_num;
		let key = self.coin_key(&row.owner_nonce)?;
		let d = policy.state_message(&next).map_err(|e| Error::Refused(e.to_string()))?.digest;
		let owner_sig = hex(sign(&key, &d).as_ref());
		let p = json!({"state": state_json(&next), "owner_sig": owner_sig,
			"pay": pay.map(|(to, a)| json!({"to": to, "amount": a.to_string()}))});
		k.pending = Some(p.clone());
		self.keep(leaf_id, &k)?;
		self.channel_send(leaf_id, &policy, asset, k, p)
	}

	/// Pays `amount` from channel `from` into channel `to`, another channel
	/// of the operator in the same asset: final for the receiver once
	/// answered.
	pub fn channel_pay(&self, from: &str, to: &str, amount: u64) -> Result<Value, Error> {
		if amount == 0 {
			return Err(Error::Refused("a payment of nothing".into()));
		}
		let mut v = self.channel_next(from, Some((to, amount)))?;
		v["paid"] = json!({"to": to, "amount": amount.to_string()});
		Ok(v)
	}

	/// Folds every credit channel `leaf_id` was paid into its balance.
	pub fn channel_fold(&self, leaf_id: &str) -> Result<Value, Error> {
		self.channel_next(leaf_id, None)
	}

	/// Brings channel `leaf_id` home on the chain, one step a run, as far as
	/// the chain allows now: the coin's path unrolled; the latest state
	/// published over any older state the coin is in; once its exit delay
	/// has run, its settle; the credit not folded claimed from the
	/// operator's side; and the wallet's outputs swept to an address of its
	/// own. Fees come from an on-chain coin in the asset named or chosen.
	///
	/// A channel the wallet has not read whole from the operator (never read,
	/// as a restore that finds its leaf on the chain already leaves it, or
	/// read in part) is read first, on from where its last read stopped
	/// ([`Self::channel_sync`]), so the exit knows every state both sides
	/// signed and the latest note; an operator that does not answer leaves
	/// the exit to go on with what the wallet keeps. A spend by the
	/// collaborative path ends the exit only once it is final: one in the
	/// mempool may be replaced, and one in a block not final may be undone.
	///
	/// The credit and the owner's outputs are read only where the covenant
	/// puts them ([`Self::credit_trail`]): outputs anyone adds beside them, or
	/// pays to the same scripts in any asset and amount, are neither claimed,
	/// nor swept, nor waited for. The owner's outputs are swept once what
	/// they hold pays their sweep's fee; until then nothing is built, and no
	/// address of the wallet's is taken for it. The exit ends once no claim
	/// is left to make with the note this store holds and every output the
	/// settle and each claim paid the owner's key is spent in a block
	/// ([`Self::side_swept`]), by this store's sweep or by another store of
	/// the wallet's keys, which may have claimed a credit and swept with
	/// spends this store did not make. Credit the note claimed that the
	/// operator took past its window, by a spend that is final, is said as
	/// lost (the coin `lost` when nothing was paid to the owner's key); while
	/// that spend is not final, the exit waits, as its undoing leaves the
	/// claim to make.
	pub fn channel_exit(&mut self, leaf_id: &str, fee_asset: Option<AssetId>) -> Result<Value, Error> {
		let (row, policy, asset) = self.channel_coin(leaf_id)?;
		let key = self.coin_key(&row.owner_nonce)?;
		if self.store.channel(leaf_id)?.is_none() || !self.kept(leaf_id)?.backfilled {
			let _ = self.channel_sync(leaf_id);
		}
		let k = self.kept(leaf_id)?;
		let latest = k.latest(&policy);
		let record = Self::record_of(&row)?;
		let now = self.now()?;
		let mut prior: Value = match self.store.exit(leaf_id)? {
			Some((_, j, _)) => serde_json::from_str(&j).map_err(|e| Error::Store(e.to_string()))?,
			None => json!({}),
		};
		let mut payer = Payer::new(fee_asset.or_else(|| prior["fee_asset"].as_str().and_then(|a| AssetId::from_str(a).ok())));
		payer.moved = Some(asset);
		let mut steps = vec![];
		// The leaf: where it is, or the path unrolled to it.
		let leaf_at = match prior["leaf"].as_str().map(OutPoint::from_str).transpose().map_err(|e| Error::Store(e.to_string()))? {
			Some(at) => at,
			None => {
				let policy_w = self.followed_policy(row.expiry, now);
				let txs = self.accepted_bases(&record, &row.bases)?;
				let coin = self.resolve(&record, &txs, &policy_w).map_err(|e| Error::Refused(e.to_string()))?;
				// Its leaf published by someone else, and spent since (a
				// state settled while the wallet was away): followed from
				// there, nothing unrolled again.
				let at = match self.published_leaf(&coin)? {
					Some(at) => at,
					None => {
						let mut path = vec![];
						Self::path_outputs(&coin, &mut path);
						let here = Here { at: self.chain.locate(&path)?, outputs: path };
						let mut built = vec![];
						let at = self.bring(&coin, &mut payer, &mut built, &here)?;
						for u in &built {
							if let Some(e) = self.channel_broadcast(&u.tx, "unroll", &mut steps) {
								return Ok(json!({"leaf_id": leaf_id, "state": "unrolling", "steps": steps, "error": e}));
							}
						}
						at
					},
				};
				// Kept with what the exit kept before (its sweeps), and kept as
				// this run goes on: a sweep in the same run keeps the leaf.
				prior["leaf"] = json!(at.to_string());
				prior["fee_asset"] = json!(payer.asset.map(|a| a.to_string()));
				self.store.set_exit(leaf_id, "unrolling", &prior.to_string(), None)?;
				self.store.set_coin_state(leaf_id, "exiting", "its channel is being closed on the chain")?;
				at
			},
		};
		if !self.chain.finality(&leaf_at.txid)?.in_chain() {
			return Ok(json!({"leaf_id": leaf_id, "state": "unrolling", "steps": steps, "leaf": leaf_at.to_string(),
				"next": "the leaf's transaction is not in a block yet; run again once it is"}));
		}
		// Follow the coin through the states published on it.
		let from_height = self.chain.finality(&leaf_at.txid)?.height().unwrap_or(0);
		let mut at = leaf_at;
		let mut state = policy.opening();
		let settled: Option<(Transaction, State)> = loop {
			if self.chain.unspent(&at)? {
				break None;
			}
			let Some((tx, height)) = self.chain.spender(&at, from_height)? else {
				return Ok(json!({"leaf_id": leaf_id, "state": "waiting", "steps": steps,
					"next": format!("channel output {} is spent by a transaction the wallet cannot find yet", at)}));
			};
			let i = tx.input.iter().position(|x| x.previous_output == at).expect("it spends the output");
			// Which leaf the spend ran, read without its annex: whoever
			// published it may have added one, which changes nothing it did.
			let spend = policy.read_spend(&state, &tx.input[i].witness.script_witness).map_err(|e| Error::Refused(format!(
				"channel {}: transaction {}: {}", leaf_id, tx.txid(), e)))?;
			match spend {
				ChannelSpend::Update { to } => {
					if let Some(known) = k.state(&policy, to) {
						state = known;
						if tx.output.get(i).map(|o| &o.script_pubkey) != Some(&policy.script_pubkey(&state)) {
							return Err(Error::Refused(format!("channel {}: transaction {} moved it to state {} at an output other than \
								that state's", leaf_id, tx.txid(), to)));
						}
						at = OutPoint::new(tx.txid(), i as u32);
					} else {
						// An intermediate state not held locally (e.g. after a restore):
						// only resume if a subsequent spend lands on a state the wallet
						// holds and verifies by script; never fabricate a state or treat
						// an arbitrary owner-key output as a settle.
						let mut cur = OutPoint::new(tx.txid(), i as u32);
						let mut recovered: Option<(OutPoint, State)> = None;
						while !self.chain.unspent(&cur)? {
							let Some((sp, _)) = self.chain.spender(&cur, from_height)? else {
								return Ok(json!({"leaf_id": leaf_id, "state": "waiting", "steps": steps,
									"next": format!("channel output {} is spent by a transaction the wallet cannot find yet", cur)}));
							};
							let idx = sp.input.iter().position(|x| x.previous_output == cur).expect("it spends the output");
							if let Some(found) = k.states.iter().map(|s| s.0)
								.chain(k.pending.as_ref().and_then(|p| state_of(&p["state"]).ok()))
								.chain(k.refused.iter().filter_map(|r| state_of(&r["state"]).ok()))
								.find(|cand| sp.output.get(idx).map(|o| &o.script_pubkey) == Some(&policy.script_pubkey(cand)))
							{
								recovered = Some((OutPoint::new(sp.txid(), idx as u32), found));
								break;
							}
							if sp.output.get(idx).is_none() {
								break;
							}
							cur = OutPoint::new(sp.txid(), idx as u32);
						}
						if let Some((next_at, found)) = recovered {
							at = next_at;
							state = found;
						} else {
							return Err(Error::Refused(format!("channel {} was moved to state {}, which the wallet does not hold", leaf_id, to)));
						}
					}
				},
				ChannelSpend::Settle => break Some((tx, state)),
				ChannelSpend::Collab => {
					// In the mempool, or in a block not final: it may yet be
					// replaced or undone, and the exit is not over.
					if height.is_none() || !self.chain.finality(&tx.txid())?.is_final() {
						return Ok(json!({"leaf_id": leaf_id, "state": "waiting", "steps": steps, "spent_by": tx.txid().to_string(),
							"next": format!("channel output {} is spent by its collaborative path in {}, which is not final yet; run again \
								once it is", at, tx.txid())}));
					}
					self.store.set_coin_state(leaf_id, "spent", &format!("its channel was spent by {}, by its collaborative path",
						tx.txid()))?;
					return Ok(json!({"leaf_id": leaf_id, "state": "spent", "spent_by": tx.txid().to_string(),
						"note": "the coin was spent by its collaborative path (a forfeit or a co-signed spend), not by a state"}));
				},
			}
		};
		let Some((settle, settled_state)) = settled else {
			// The coin rests at `at`, in `state`.
			if state.number < latest.number {
				let (_, o, p) = k.states.iter().find(|s| s.0.number == latest.number).expect("the latest is kept").clone();
				let tx = self.with_fee(&mut payer, &|f| policy.update_tx(at, asset, &state, &latest, &sig_of(&p)?, &sig_of(&o)?, f)
					.map_err(|e| Error::Refused(e.to_string())))?.tx;
				if let Some(e) = self.channel_broadcast(&tx, "update to the latest state", &mut steps) {
					return Ok(json!({"leaf_id": leaf_id, "state": "updating", "steps": steps, "error": e}));
				}
				return Ok(json!({"leaf_id": leaf_id, "state": "updating", "steps": steps,
					"next": format!("state {} published over state {}; its settle waits the exit delay from its block", latest.number,
						state.number)}));
			}
			let tx = self.with_fee(&mut payer, &|f| policy.settle_tx(at, asset, &state, f).map_err(|e| Error::Refused(e.to_string())))?.tx;
			return Ok(match self.channel_broadcast(&tx, "settle", &mut steps) {
				None => json!({"leaf_id": leaf_id, "state": "settling", "steps": steps, "state_number": state.number}),
				Some(e) => json!({"leaf_id": leaf_id, "state": "waiting", "steps": steps, "state_number": state.number,
					"next": format!("the settle of state {} waits the exit delay of {} s from its block: {}", state.number,
						policy.exit_delay.seconds(), e)}),
			});
		};
		if !self.chain.finality(&settle.txid())?.in_chain() {
			return Ok(json!({"leaf_id": leaf_id, "state": "settling", "steps": steps, "next": "the settle is not in a block yet"}));
		}
		// What the settle and each claim of its credit in a block paid the
		// owner's key, and where the credit stands, read once, from the outputs
		// at the indices the covenant fixes ([`Self::credit_trail`]): never
		// from another output paying the credit's script or the owner's key,
		// which anyone can make, in any asset and of any amount.
		let trail = self.credit_trail(&policy, &settle, &settled_state, asset, from_height)?;
		// The credit not folded, claimed from the operator's side: from the
		// settle's credit output, or from the rest each claim of it left.
		if let Some(sg) = k.credit_sig.as_ref().filter(|_| k.credit > settled_state.folded) {
			match trail.end {
				CreditEnd::Open { at, value } if policy.claim_amounts(&settled_state, k.credit, value).is_ok() => {
					let note = sig_of(sg)?;
					let tx = self.with_fee(&mut payer, &|f| policy.claim_tx(at, asset, &settled_state, value, k.credit, &note, f)
						.map_err(|e| Error::Refused(e.to_string())))?.tx;
					if let Some(e) = self.channel_broadcast(&tx, "credit claim", &mut steps) {
						return Ok(json!({"leaf_id": leaf_id, "state": "claiming", "steps": steps, "error": e}));
					}
					return Ok(json!({"leaf_id": leaf_id, "state": "claiming", "steps": steps,
						"next": "the credit claim is out; run again once it is in a block to sweep"}));
				},
				// A claim already in the mempool (an earlier run's), or the
				// operator's spend past its window there: its block is waited
				// for, and the note claimed from what it leaves.
				CreditEnd::Pending { at, value, by } if policy.claim_amounts(&settled_state, k.credit, value).is_ok() => {
					return Ok(json!({"leaf_id": leaf_id, "state": "claiming", "steps": steps,
						"next": format!("the credit output {} is spent by {}: run again once it is in a block", at, pending_by(by))}));
				},
				_ => {},
			}
		}
		// The wallet's outputs at OP_1 <A>, swept home: those the settle and
		// each claim paid it, in the channel's asset at their exact amounts,
		// less those a sweep in the mempool spends already. Nothing else paid
		// to that key is swept or waited for: anyone can pay it, in any asset,
		// and an output of theirs would make the sweep cost more than it
		// takes, or end it never.
		let mut mine = vec![];
		for (at, out) in &trail.owner {
			if self.chain.unspent(at)? {
				mine.push((*at, out.clone()));
			}
		}
		if mine.is_empty() {
			// Nothing at the owner's key to sweep: its side is home once every
			// output the settle and each claim of its credit paid that key is
			// spent in a block and no claim is left to make with the note this
			// store holds ([`Self::side_swept`]), whoever spent them: this
			// store, or another store of the wallet's keys (a copy of it, or
			// the wallet before a restore), which read a note this one did or
			// did not, claimed it, and swept. Asked whether or not this store
			// swept: a sweep of its own in a block says nothing of a claim's
			// output another store's sweep spends in the mempool alone.
			let note = (k.credit > settled_state.folded && k.credit_sig.is_some()).then_some(k.credit);
			let home = match self.side_swept(&policy, &settled_state, &trail, note, from_height)? {
				Side::Waiting(why) => return Ok(json!({"leaf_id": leaf_id, "state": "sweeping", "steps": steps, "next": why})),
				Side::Home(home) => home,
			};
			// The credit the note claimed and the operator took past its
			// window, said as lost: never as swept home.
			let lost = home.lost.map(|(amount, by)| (format!("the credit of {} not folded that its note claimed was not claimed in its \
				window, and the operator took it by {}", amount, by), json!({"amount": amount.to_string(), "taken_by": by.to_string()})));
			if home.by.is_empty() {
				// Nothing paid to the owner's key: a settle of no balance of its
				// own, and no claim.
				if let Some((said, credit)) = lost {
					// Its exit kept as ended so: the coin is not revived by its
					// round standing ([`super::store::Store::can_revive_lost_coin`]),
					// as its leaf is spent by its own settle, past undoing.
					let mut v = prior.clone();
					v["lost"] = credit.clone();
					self.store.set_exit(leaf_id, "lost", &v.to_string(), None)?;
					self.store.set_coin_state(leaf_id, "lost", &format!("its channel was closed on the chain with nothing of its side at its \
						key: {}", said))?;
					return Ok(json!({"leaf_id": leaf_id, "state": "lost", "steps": steps, "credit_lost": credit}));
				}
				self.store.set_coin_state(leaf_id, "exited", "its channel was closed on the chain with nothing on its side to take home")?;
				return Ok(json!({"leaf_id": leaf_id, "state": "exited", "steps": steps}));
			}
			// The sweeps of this store's own, and those another made.
			let own: BTreeSet<&str> = prior["sweeps"].as_array().into_iter().flatten().chain([&prior["swept"]]).filter_map(Value::as_str)
				.collect();
			let others: Vec<String> = home.by.iter().map(|t| t.to_string()).filter(|t| !own.contains(t.as_str())).collect();
			let side = if lost.is_some() { "what the settle and its claims paid its key" } else { "its side" };
			let mut said = if others.is_empty() {
				format!("its channel was closed on the chain and {} swept home", side)
			} else if others.len() == home.by.len() {
				format!("its channel was closed on the chain and {} swept by {}, a spend of its key this store did not make", side,
					others.join(", "))
			} else {
				format!("its channel was closed on the chain and {} swept home, part of it by {}, a spend of its key this store did not \
					make", side, others.join(", "))
			};
			let mut v = json!({"leaf_id": leaf_id, "state": "exited", "steps": steps});
			if !others.is_empty() {
				v["swept_by"] = json!(others);
			}
			if let Some((why, credit)) = lost {
				said = format!("{}; {}", said, why);
				v["credit_lost"] = credit;
			}
			self.store.set_coin_state(leaf_id, "exited", &said)?;
			return Ok(v);
		}
		let total: u64 = mine.iter().map(|(_, o)| o.value.explicit().unwrap_or(0)).sum();
		let fee = self.fee_for(asset, 120 + 60 * mine.len() as u64)?;
		// What they hold does not pay the fee of their sweep: nothing is
		// built, and no address of the wallet's taken for it; each run looks
		// again, at the fee then.
		if total <= fee {
			let at: Vec<String> = mine.iter().map(|(op, _)| op.to_string()).collect();
			return Ok(json!({"leaf_id": leaf_id, "state": "sweeping", "steps": steps, "next": format!("the owner's outputs {} hold {} of \
				{}, no more than the fee of {} their sweep pays now: run again once the fee is lower", at.join(", "), total, asset, fee)}));
		}
		let to_wallet = self.new_script(super::keys::RECEIVE)?;
		let mut tx = Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: mine.iter().map(|(op, _)| elements::TxIn { previous_output: *op, ..Default::default() }).collect(),
			output: vec![ExplicitOutput::new(asset, total - fee, to_wallet.clone()).txout(), TxOut::new_fee(fee, asset)],
		};
		let prevouts: Vec<TxOut> = mine.iter().map(|(_, o)| o.clone()).collect();
		for i in 0..tx.input.len() {
			self.sign_key_path(&mut tx, i, &prevouts, &key)?;
		}
		if let Some(e) = self.channel_broadcast(&tx, "sweep home", &mut steps) {
			return Ok(json!({"leaf_id": leaf_id, "state": "sweeping", "steps": steps, "error": e}));
		}
		// Every sweep it made kept, so that one in a block is known as its own
		// whichever came after it.
		let txid = tx.txid().to_string();
		let mut v = prior.clone();
		let mut sweeps = prior["sweeps"].as_array().cloned().unwrap_or_default();
		if !sweeps.contains(&json!(txid)) {
			sweeps.push(json!(txid));
		}
		v["swept"] = json!(txid);
		v["sweeps"] = json!(sweeps);
		self.store.set_exit(leaf_id, "swept", &v.to_string(), Some(&txid))?;
		Ok(json!({"leaf_id": leaf_id, "state": "swept", "steps": steps, "home": {"txid": txid,
			"amount": (total - fee).to_string(), "to": self.chain.address(&to_wallet)?}}))
	}

	/// What the settle `settle` of a channel in `state` paid the owner's key,
	/// with every claim of its credit in a block, and where its credit stands
	/// now, all in `asset`: read from the outputs at the indices the covenant
	/// fixes and no other ([`arca_covenant::channel`]). The settle pays the
	/// owner's balance to `OP_1 <A>` at output 0 when it is not zero, and the
	/// operator's to the credit output at the next when that is not zero; a
	/// claim, the spend of the credit at its input `i` by `claim(n)`, pays the
	/// owner at output `i` and returns its rest, when not zero, to the
	/// credit's script at `i + 1`. Each is in the channel's asset, at exactly
	/// its amount. Nothing else a settle or a claim carries is followed:
	/// anyone may publish a settle (it takes no signature), and any holder of
	/// a note a claim (the note signs no transaction), with outputs of their
	/// own beside, paying these scripts in any asset. The credit is followed
	/// along one line, each step holding less than the one before, to an
	/// output unspent, a spend in the mempool, a claim that left no rest, or
	/// the operator's spend past its window (`provider`). An output at an
	/// index the covenant fixes that does not hold what it fixes, or a spend
	/// of the credit by neither of its leaves, is refused: no chain carries
	/// one.
	pub(crate) fn credit_trail(&self, policy: &ChannelPolicy, settle: &Transaction, state: &State, asset: AssetId, from_height: u64)
		-> Result<CreditTrail, Error>
	{
		let owner_spk = owner_script_pubkey(&policy.owner);
		let credit_spk = policy.credit_taproot(state).script_pubkey();
		let (claim, provider) = (policy.claim_script(state), policy.provider_script());
		let paid = |tx: &Transaction, j: usize, spk: &elements::Script, value: u64| -> Result<(OutPoint, TxOut), Error> {
			match tx.output.get(j) {
				Some(o) if o.script_pubkey == *spk && o.asset.explicit() == Some(asset) && o.value.explicit() == Some(value) =>
					Ok((OutPoint::new(tx.txid(), j as u32), o.clone())),
				_ => Err(Error::Refused(format!("transaction {} of the channel's settle and claims does not pay {} of {} at its output {}, \
					where the covenant fixes it", tx.txid(), value, asset, j))),
			}
		};
		let mut owner = vec![];
		let mut claims = vec![];
		if state.owner > 0 {
			owner.push(paid(settle, 0, &owner_spk, state.owner)?);
		}
		if state.operator == 0 {
			return Ok(CreditTrail { owner, claims, end: CreditEnd::None });
		}
		let mut at = paid(settle, (state.owner > 0) as usize, &credit_spk, state.operator)?.0;
		let mut value = state.operator;
		let end = loop {
			if self.chain.unspent(&at)? {
				break CreditEnd::Open { at, value };
			}
			let tx = match self.chain.spender(&at, from_height)? {
				Some((tx, Some(_))) => tx,
				found => break CreditEnd::Pending { at, value, by: found.map(|(tx, _)| tx.txid()) },
			};
			let i = tx.input.iter().position(|x| x.previous_output == at).expect("it spends the output");
			// The leaf the spend ran, read without its annex: whoever relayed
			// or mined it may have added one, which changes nothing it did.
			match arca_covenant::witness::without_annex(&tx.input[i].witness.script_witness) {
				[_, c, leaf, _] if leaf.as_slice() == claim.as_bytes() && c.len() == 8 => {
					let c = u64::from_le_bytes(c[..].try_into().expect("8 bytes"));
					let (delta, rest) = policy.claim_amounts(state, c, value).map_err(|e| Error::Refused(format!("the claim {} of the \
						credit output {}: {}", tx.txid(), at, e)))?;
					owner.push(paid(&tx, i, &owner_spk, delta)?);
					claims.push(tx.txid());
					if rest == 0 {
						break CreditEnd::Claimed;
					}
					at = paid(&tx, i + 1, &credit_spk, rest)?.0;
					value = rest;
				},
				[.., leaf, _] if leaf.as_slice() == provider.as_bytes() => {
					break CreditEnd::Taken { at, value, by: tx.txid(), fin: self.chain.finality(&tx.txid())?.is_final() };
				},
				_ => return Err(Error::Refused(format!("the credit output {} is spent by {} by neither of its leaves", at, tx.txid()))),
			}
		};
		Ok(CreditTrail { owner, claims, end })
	}

	/// Whether the wallet's side of a channel settled in `state` is home
	/// ([`Self::channel_exit`]), with or without a sweep of this store's own,
	/// `trail` what its settle and each claim of its credit in a block paid
	/// ([`Self::credit_trail`]): every output they paid the owner's key
	/// `OP_1 <A>` spent by a transaction in a block. Only a holder of the
	/// wallet's keys spends that key's outputs: this store, another store of
	/// its mnemonic, or the wallet before a restore.
	///
	/// [`Side::Home`] names the transactions that spent them (none when
	/// nothing was paid to that key), and what `note`, the credit of the note
	/// this store holds, still claimed of the credit when the operator took it
	/// past its window, by a spend that is final. [`Side::Waiting`] says why
	/// it is not home yet: one of those outputs unspent, or spent in the
	/// mempool alone; a spend of the credit in the mempool alone, so what it
	/// pays is not known yet; a credit output unspent that `note` still claims
	/// something of, the claim left to make; or the operator's spend of the
	/// credit in a block not final, which may yet be undone and the credit
	/// claimed.
	pub(crate) fn side_swept(&self, policy: &ChannelPolicy, state: &State, trail: &CreditTrail, note: Option<u64>, from_height: u64)
		-> Result<Side, Error>
	{
		let claims = |value: u64| note.and_then(|c| policy.claim_amounts(state, c, value).ok()).map(|(delta, _)| delta);
		let lost = match trail.end {
			CreditEnd::None | CreditEnd::Claimed => None,
			CreditEnd::Open { at, value } => match claims(value) {
				Some(d) => return Ok(Side::Waiting(format!("the credit output {} still pays {} to the note this store holds: its claim is \
					left to make", at, d))),
				None => None,
			},
			CreditEnd::Pending { at, by, .. } => return Ok(Side::Waiting(format!("the credit output {} is spent by {}: run again once it \
				is in a block", at, pending_by(by)))),
			CreditEnd::Taken { at, by, fin: false, .. } => return Ok(Side::Waiting(format!("the operator took the credit output {} past its \
				window by {}, in a block not final yet, which may be undone: run again once it is final", at, by))),
			CreditEnd::Taken { value, by, fin: true, .. } => claims(value).map(|d| (d, by)),
		};
		let mut by = vec![];
		for (at, _) in &trail.owner {
			match self.chain.spender(at, from_height)? {
				Some((tx, Some(_))) => by.push(tx.txid()),
				Some((tx, None)) => return Ok(Side::Waiting(format!("the owner's output {} is swept by {}, in the mempool alone: the sweep \
					home is not in a block yet", at, tx.txid()))),
				None => return Ok(Side::Waiting(format!("the owner's output {} is not swept yet", at))),
			}
		}
		by.sort();
		by.dedup();
		Ok(Side::Home(Swept { by, lost }))
	}

	/// Where the leaf output of `coin`, a channel coin of a round, was
	/// published on the chain, spent since or not: followed from the batch
	/// output it descends from, spend by spend, along its path. `None` while
	/// nothing has brought the leaf on the chain. It finds a channel someone
	/// else unrolled and settled while the wallet was away, whose output
	/// the lineage watch no longer sees unspent, though the credit not
	/// folded is still the wallet's to claim from the operator's side until
	/// the credit window has run.
	pub(crate) fn published_leaf(&self, coin: &arca_covenant::transfer::ValidCoin) -> Result<Option<OutPoint>, Error> {
		let leaf = coin.output().txout();
		let mut path = vec![];
		Self::path_outputs(coin, &mut path);
		path.push(leaf.clone());
		for root in coin.roots() {
			let from = self.chain.finality(&root.txid)?.height().unwrap_or(0);
			let mut at = root;
			for _ in 0..path.len() {
				let Some((tx, _)) = self.chain.spender(&at, from)? else { break };
				let Some(j) = tx.output.iter().position(|o| path.contains(o)) else { break };
				at = OutPoint::new(tx.txid(), j as u32);
				if tx.output[j] == leaf {
					return Ok(Some(at));
				}
			}
		}
		Ok(None)
	}

	/// Broadcasts `tx`, a step of a channel's exit: noted in `steps`, or
	/// why the node refused it.
	fn channel_broadcast(&self, tx: &Transaction, what: &str, steps: &mut Vec<Value>) -> Option<String> {
		match self.chain.broadcast(tx) {
			Ok(txid) => {
				steps.push(json!({"what": what, "txid": txid.to_string(), "vsize": tx.vsize()}));
				None
			},
			Err(e) => Some(format!("{}: {}", what, e)),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn kept(credit: u64) -> Kept {
		Kept { credit, ..Kept::default() }
	}

	/// A channel of the wallet's, the owner's and the operator's keys, and
	/// its states 1 to `n`, the owner paying 100 in each.
	fn signed_channel(n: u64) -> (ChannelPolicy, elements::secp256k1_zkp::Keypair, elements::secp256k1_zkp::Keypair, Vec<State>) {
		use arca_covenant::channel::ChannelTerms;
		use arca_covenant::{Chain, RelativeTime};
		use elements::hashes::Hash as _;
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		let secp = Secp256k1::new();
		let (owner, operator) = (Keypair::from_seckey_slice(&secp, &[1; 32]).unwrap(), Keypair::from_seckey_slice(&secp, &[2; 32]).unwrap());
		let policy = ChannelPolicy {
			owner: owner.x_only_public_key().0, operator: operator.x_only_public_key().0, salt: [7; 32],
			chain: Chain::new(elements::BlockHash::from_byte_array([9; 32])), exit_delay: RelativeTime::from_units(1).unwrap(),
			terms: ChannelTerms { value: 10_000_000, capacity: 5_000_000, window: RelativeTime::from_units(2).unwrap() },
		};
		let mut s = policy.opening();
		let states = (1..=n).map(|_| {
			s = s.pay(100, 0).unwrap();
			s
		}).collect();
		(policy, owner, operator, states)
	}

	/// What an operator that pages its states serves of a channel: pages of
	/// `page` states past the number asked after, the latest beside each,
	/// and `states_next` while more follow; every `channel_state` request it
	/// answered is kept in `asked` (its `states_after`). With `paged` false,
	/// an older operator: the latest alone, and `states_after` refused.
	struct Served {
		policy: ChannelPolicy,
		owner: elements::secp256k1_zkp::Keypair,
		operator: elements::secp256k1_zkp::Keypair,
		states: Vec<State>,
		page: usize,
		paged: bool,
		/// A request that fails (by its place among the requests answered).
		fail_at: Option<usize>,
		/// A state served with signatures that do not verify.
		bad: Option<u64>,
		/// Asked past a number, the latest alone: its list of states left
		/// out (`Some(false)`) or served empty (`Some(true)`).
		alone_past: Option<bool>,
		asked: Vec<Option<u64>>,
	}

	impl Served {
		fn signed(&self, s: &State) -> Value {
			let d = self.policy.state_message(s).unwrap().digest;
			let by = if self.bad == Some(s.number) { &self.owner } else { &self.operator };
			json!({"state": state_json(s), "owner_sig": hex(sign(&self.owner, &d).as_ref()), "operator_sig": hex(sign(by, &d).as_ref())})
		}

		fn answer(&mut self, after: Option<u64>) -> Result<Value, Error> {
			self.asked.push(after);
			if self.fail_at == Some(self.asked.len() - 1) {
				return Err(Error::Unreachable("the operator's bound on reads".into()));
			}
			if !self.paged && after.is_some() {
				return Err(Error::Server { call: "channel_state".into(), status: 400, code: "malformed".into(),
					message: "unknown field `states_after`".into() });
			}
			let latest = self.states.last().copied().unwrap_or(self.policy.opening());
			let mut v = self.signed(&latest);
			v["pending"] = json!(false);
			if let (Some(empty), Some(_)) = (self.alone_past.filter(|_| self.paged), after) {
				if empty {
					v["states"] = json!([]);
				}
				return Ok(v);
			}
			if self.paged {
				let from = after.unwrap_or(0);
				let page: Vec<&State> = self.states.iter().filter(|s| s.number > from).take(self.page + 1).collect();
				let more = page.len() > self.page;
				let page = &page[..page.len().min(self.page)];
				if !page.is_empty() {
					v["states"] = json!(page.iter().map(|s| self.signed(s)).collect::<Vec<_>>());
				}
				if more {
					v["states_next"] = json!(page.last().unwrap().number.to_string());
				}
			}
			Ok(v)
		}
	}

	fn served(n: u64, page: usize) -> Served {
		let (policy, owner, operator, states) = signed_channel(n);
		Served { policy, owner, operator, states, page, paged: true, fail_at: None, bad: None, alone_past: None, asked: vec![] }
	}

	fn read(k: &mut Kept, srv: &mut Served) -> Result<(Value, Vec<String>), (Error, bool)> {
		let (policy, op) = (srv.policy, srv.operator.x_only_public_key().0);
		read_channel(k, &policy, &op, |after| srv.answer(after))
	}

	/// A channel is read from its first state once, a page at a time; once
	/// every state is kept (`backfilled`), each read asks only for the states
	/// past its latest, in one request, and a state it keeps already is not
	/// checked again. What it keeps of the read is kept in the store's form,
	/// and a store that never wrote it reads as never read.
	#[test]
	fn a_channel_is_read_from_its_first_state_once_and_then_past_its_latest() {
		let mut srv = served(1_200, 500);
		let mut k = kept(0);
		let (_, rejected) = read(&mut k, &mut srv).unwrap();
		assert!(rejected.is_empty(), "{:?}", rejected);
		assert_eq!(srv.asked, vec![None, Some(500), Some(1_000)], "three pages from the first");
		assert_eq!((k.states.len(), k.backfilled, k.cursor), (1_200, true, None));
		assert!(k.states.windows(2).all(|w| w[0].0.number + 1 == w[1].0.number), "kept in order");

		// The next read asks past the latest, once: nothing new.
		srv.asked.clear();
		read(&mut k, &mut srv).unwrap();
		assert_eq!(srv.asked, vec![Some(1_200)]);
		// Two more states: the next read takes them alone.
		let mut s = *srv.states.last().unwrap();
		for _ in 0..2 {
			s = s.pay(100, 0).unwrap();
			srv.states.push(s);
		}
		srv.asked.clear();
		read(&mut k, &mut srv).unwrap();
		assert_eq!((srv.asked.clone(), k.states.len()), (vec![Some(1_200)], 1_202));

		// A state kept already is not checked again, whatever signatures are
		// served beside it; another state of the same number that both
		// signed refuses the answer, and one they did not sign is kept out.
		let mut again = served(3, 10);
		let mut k3 = kept(0);
		read(&mut k3, &mut again).unwrap();
		let mut page = again.signed(&again.states[1]);
		page["owner_sig"] = json!("00");
		page["states"] = json!([page.clone()]);
		let (why, low) = take_view(&mut k3, &again.policy, &again.operator.x_only_public_key().0, &page).unwrap();
		assert_eq!((why.len(), low), (0, None), "kept already, exactly: not checked again");
		let twin = State { number: 2, owner: again.states[1].owner - 1, operator: again.states[1].operator + 1, folded: 0 };
		assert!(take_view(&mut k3, &again.policy, &again.operator.x_only_public_key().0, &again.signed(&twin)).is_err());
		let mut unsigned = again.signed(&twin);
		unsigned["operator_sig"] = unsigned["owner_sig"].clone();
		let (why, low) = take_view(&mut k3, &again.policy, &again.operator.x_only_public_key().0, &unsigned).unwrap();
		assert_eq!((why.len(), low), (1, Some(2)));
		assert_eq!(k3.state(&again.policy, 2), Some(again.states[1]), "the state kept stands");

		// Kept in the store's form; one written before these fields reads as
		// never read.
		let loaded = Kept::load(Some(k.json().to_string())).unwrap();
		assert_eq!((loaded.states.len(), loaded.backfilled, loaded.cursor), (1_202, true, None));
		let mut old = k.json();
		old.as_object_mut().unwrap().remove("backfilled");
		old.as_object_mut().unwrap().remove("cursor");
		let loaded = Kept::load(Some(old.to_string())).unwrap();
		assert_eq!((loaded.states.len(), loaded.backfilled, loaded.cursor), (1_202, false, None));
	}

	/// A read cut short keeps what it took, and the next goes on from where
	/// it stopped; one that finds a state that does not check goes on from
	/// just before it, so the operator can fill the gap; an operator that
	/// does not page is asked from the first, as before, and never taken to
	/// have served every state.
	#[test]
	fn a_channel_read_cut_short_goes_on_where_it_stopped() {
		let mut srv = served(1_200, 500);
		srv.fail_at = Some(1);
		let mut k = kept(0);
		let (e, took) = read(&mut k, &mut srv).unwrap_err();
		assert!(matches!(e, Error::Unreachable(_)) && took, "{:?}", e);
		assert_eq!((k.states.len(), k.backfilled, k.cursor), (501, false, Some(500)), "the first page and the latest, kept");
		let loaded = Kept::load(Some(k.json().to_string())).unwrap();
		assert_eq!(loaded.cursor, Some(500), "where it goes on, in the store");
		srv.fail_at = None;
		srv.asked.clear();
		read(&mut k, &mut srv).unwrap();
		assert_eq!(srv.asked, vec![Some(500), Some(1_000)], "on from where it stopped");
		assert_eq!((k.states.len(), k.backfilled, k.cursor), (1_200, true, None));

		// State 700 served with a signature that does not check: kept out,
		// and the next read goes on from just before it.
		let mut srv = served(1_200, 500);
		srv.bad = Some(700);
		let mut k = kept(0);
		let (_, rejected) = read(&mut k, &mut srv).unwrap();
		assert_eq!(rejected.len(), 1, "{:?}", rejected);
		assert_eq!((k.states.len(), k.backfilled, k.cursor), (1_199, false, Some(699)));
		srv.bad = None;
		srv.asked.clear();
		read(&mut k, &mut srv).unwrap();
		assert_eq!(srv.asked, vec![Some(699), Some(1_199)], "from just before the gap");
		assert_eq!((k.states.len(), k.backfilled), (1_200, true));
		assert_eq!(k.state(&srv.policy, 700), Some(srv.states[699]), "the gap filled");

		// Backfilled, a new state that does not check: read again from it.
		let mut s = *srv.states.last().unwrap();
		s = s.pay(100, 0).unwrap();
		srv.states.push(s);
		srv.bad = Some(1_201);
		read(&mut k, &mut srv).unwrap();
		assert_eq!((k.backfilled, k.cursor), (false, Some(1_200)));

		// An operator that does not page: the latest alone, every read from
		// the first; one kept as backfilled by a store is asked again so.
		let mut old = served(4, 500);
		old.paged = false;
		let mut k = kept(0);
		read(&mut k, &mut old).unwrap();
		assert_eq!((k.states.len(), k.backfilled), (1, false));
		k.backfilled = true;
		old.asked.clear();
		read(&mut k, &mut old).unwrap();
		assert_eq!(old.asked, vec![Some(4), None], "refused past its latest, asked again from the first");
		assert_eq!((k.backfilled, k.cursor), (false, None));
	}

	/// A channel no state of which both sides signed is read whole by its
	/// first read, whether the operator pages its states (and leaves its
	/// empty list of them out) or serves its latest alone: there is no state
	/// past the opening to read, and an exit does not read it again
	/// ([`Wallet::channel_exit`]). States signed since are read from the
	/// first page; an operator that serves its latest alone then is not
	/// taken to have served every state.
	#[test]
	fn a_channel_with_no_signed_state_is_read_whole() {
		for paged in [true, false] {
			let mut srv = served(0, 500);
			srv.paged = paged;
			let mut k = kept(0);
			read(&mut k, &mut srv).unwrap();
			assert_eq!((srv.asked.clone(), k.states.len(), k.backfilled, k.cursor), (vec![None], 0, true, None), "paged {}", paged);
			let loaded = Kept::load(Some(k.json().to_string())).unwrap();
			assert!(loaded.backfilled, "kept so in the store");

			let mut s = srv.policy.opening();
			for _ in 0..3 {
				s = s.pay(100, 0).unwrap();
				srv.states.push(s);
			}
			srv.asked.clear();
			read(&mut k, &mut srv).unwrap();
			assert_eq!(srv.asked, vec![None], "from the first page, no state kept to read past: paged {}", paged);
			let (n, whole) = if paged { (3, true) } else { (1, false) };
			assert_eq!((k.states.len(), k.backfilled, k.cursor), (n, whole, None), "paged {}", paged);
		}
	}

	/// A read past the latest the wallet keeps, answered with a later latest
	/// alone, its list of states left out or empty: the latest is taken, and
	/// the channel is not taken as read whole; the next read goes on from
	/// where this one began, again and again, until the operator serves the
	/// states between, so none of them is passed over. With nothing past the
	/// wallet's latest, a list left out or empty leaves it read whole.
	#[test]
	fn a_read_answered_with_a_later_latest_alone_passes_no_state_over() {
		for empty in [false, true] {
			let mut srv = served(3, 500);
			let mut k = kept(0);
			read(&mut k, &mut srv).unwrap();
			assert_eq!((k.states.len(), k.backfilled, k.cursor), (3, true, None));

			// Nothing new: read whole still, the list left out or empty.
			srv.alone_past = Some(empty);
			srv.asked.clear();
			read(&mut k, &mut srv).unwrap();
			assert_eq!((srv.asked.clone(), k.states.len(), k.backfilled, k.cursor), (vec![Some(3)], 3, true, None), "empty {}", empty);

			let mut s = *srv.states.last().unwrap();
			for _ in 0..3 {
				s = s.pay(100, 0).unwrap();
				srv.states.push(s);
			}
			for _ in 0..2 {
				srv.asked.clear();
				read(&mut k, &mut srv).unwrap();
				assert_eq!(srv.asked, vec![Some(3)], "from where the read began: empty {}", empty);
				assert_eq!((k.states.len(), k.latest(&srv.policy).number, k.backfilled, k.cursor), (4, 6, false, Some(3)),
					"the latest taken, states 4 and 5 still to read: empty {}", empty);
			}
			let loaded = Kept::load(Some(k.json().to_string())).unwrap();
			assert_eq!((loaded.backfilled, loaded.cursor), (false, Some(3)), "kept so in the store");

			// Served a page again: the states between read, the channel whole.
			srv.alone_past = None;
			srv.asked.clear();
			read(&mut k, &mut srv).unwrap();
			assert_eq!(srv.asked, vec![Some(3)]);
			assert_eq!((k.states.len(), k.backfilled, k.cursor), (6, true, None), "empty {}", empty);
			assert!(k.states.windows(2).all(|w| w[0].0.number + 1 == w[1].0.number), "no state passed over");
		}
	}

	/// The latest state served beside each page moves nothing of where the
	/// next read goes on: one that does not check, or one taken, with a
	/// page after it not taken, leaves the next read going on from the end
	/// of the pages taken, so no state between them is skipped.
	#[test]
	fn a_channel_read_goes_on_from_the_pages_it_took_not_from_the_latest() {
		// The latest, 1,200, does not check, and the second page fails.
		let mut srv = served(1_200, 500);
		srv.bad = Some(1_200);
		srv.fail_at = Some(1);
		let mut k = kept(0);
		let (_, took) = read(&mut k, &mut srv).unwrap_err();
		assert!(took);
		assert_eq!((k.states.len(), k.backfilled, k.cursor), (500, false, Some(500)), "from the end of the first page, not from 1,199");
		(srv.bad, srv.fail_at) = (None, None);
		srv.asked.clear();
		read(&mut k, &mut srv).unwrap();
		assert_eq!(srv.asked, vec![Some(500), Some(1_000)], "every page past the first");
		assert_eq!((k.states.len(), k.backfilled, k.cursor), (1_200, true, None));
		assert!(k.states.windows(2).all(|w| w[0].0.number + 1 == w[1].0.number), "none skipped");

		// Backfilled, a read past its latest takes the latest served beside
		// its first page, and its second fails: it goes on from the end of
		// that page, not from the latest.
		let mut s = *srv.states.last().unwrap();
		for _ in 0..1_000 {
			s = s.pay(100, 0).unwrap();
			srv.states.push(s);
		}
		srv.fail_at = Some(1);
		srv.asked.clear();
		read(&mut k, &mut srv).unwrap_err();
		assert_eq!(srv.asked, vec![Some(1_200), Some(1_700)]);
		assert_eq!((k.states.len(), k.backfilled, k.cursor), (1_701, false, Some(1_700)));
		srv.fail_at = None;
		srv.asked.clear();
		read(&mut k, &mut srv).unwrap();
		assert_eq!(srv.asked, vec![Some(1_700)]);
		assert_eq!((k.states.len(), k.backfilled, k.cursor), (2_200, true, None));
		assert!(k.states.windows(2).all(|w| w[0].0.number + 1 == w[1].0.number), "none skipped");
	}

	/// A backfilled channel whose read past its latest is served a state
	/// that does not check, of a low number or of one that does not read,
	/// in a page or as the latest, goes on from its latest still, never
	/// from the first; once the operator serves what checks, it is
	/// backfilled again.
	#[test]
	fn a_backfilled_channel_never_reads_again_from_below_its_latest() {
		let mut srv = served(50, 500);
		let mut k = kept(0);
		read(&mut k, &mut srv).unwrap();
		assert_eq!((k.states.len(), k.backfilled, k.cursor), (50, true, None));
		let (policy, op) = (srv.policy, srv.operator.x_only_public_key().0);
		let first = srv.states[0];
		// Another state 1, without the operator's signature.
		let mut forged = srv.signed(&State { number: 1, owner: first.owner - 1, operator: first.operator + 1, folded: 0 });
		forged["operator_sig"] = forged["owner_sig"].clone();
		let mut unread = srv.signed(&first);
		unread["state"]["number"] = json!("zz");
		let latest = srv.signed(srv.states.last().unwrap());
		let in_page = |bad: &Value| {
			let mut v = latest.clone();
			v["states"] = json!([bad]);
			v
		};
		for answer in [in_page(&forged), in_page(&unread), unread.clone()] {
			let mut asked = vec![];
			let (_, rejected) = read_channel(&mut k, &policy, &op, |after| {
				asked.push(after);
				Ok(answer.clone())
			}).unwrap();
			assert_eq!((asked, rejected.len()), (vec![Some(50)], 1), "{}", answer);
			assert_eq!((k.states.len(), k.backfilled, k.cursor), (50, false, Some(50)), "{}", answer);
		}

		// Mended, with a state more: read past 50, and backfilled again.
		let s = srv.states.last().unwrap().pay(100, 0).unwrap();
		srv.states.push(s);
		srv.asked.clear();
		read(&mut k, &mut srv).unwrap();
		assert_eq!(srv.asked, vec![Some(50)]);
		assert_eq!((k.states.len(), k.backfilled, k.cursor), (51, true, None));
	}

	/// A channel read whole to state 3, and its operator's states 1 to 7,
	/// each signed by both.
	fn read_to_3() -> (Kept, Served) {
		let mut srv = served(7, 500);
		let all = srv.states.clone();
		srv.states.truncate(3);
		let mut k = kept(0);
		read(&mut k, &mut srv).unwrap();
		assert_eq!((k.states.len(), k.backfilled, k.cursor), (3, true, None));
		srv.states = all;
		(k, srv)
	}

	/// A page of `srv`'s: the states numbered `list`, its latest `latest`
	/// beside them, and `next` as its `states_next` when given.
	fn page_of(srv: &Served, list: &[u64], latest: u64, next: Option<Value>) -> Value {
		let mut v = srv.signed(&srv.states[latest as usize - 1]);
		v["states"] = json!(list.iter().map(|n| srv.signed(&srv.states[*n as usize - 1])).collect::<Vec<_>>());
		if let Some(n) = next {
			v["states_next"] = n;
		}
		v
	}

	/// `k` read from answers served in turn, the last again once they run
	/// out: the `states_after` of each request, and how the read ended.
	fn read_pages(k: &mut Kept, srv: &Served, pages: &[Value]) -> (Vec<Option<u64>>, Vec<String>) {
		let (policy, op) = (srv.policy, srv.operator.x_only_public_key().0);
		let mut asked = vec![];
		let (_, rejected) = read_channel(k, &policy, &op, |after| {
			asked.push(after);
			Ok(pages[(asked.len() - 1).min(pages.len() - 1)].clone())
		}).unwrap();
		(asked, rejected)
	}

	/// Where a page ends is read from the states its list served that check,
	/// and the channel is read whole only on a last page that reaches the
	/// latest: never on the word of a page before it, the latest served
	/// beside it, or a next page named that cannot be read or does not move
	/// on. Each read here leaves the channel not read whole, going on from no
	/// later than the last state served below a state not served (4 and 5),
	/// so the next read asks for them; once served, it is read whole.
	#[test]
	fn a_read_passes_no_state_over_on_a_page_that_does_not_reach_the_latest() {
		// A next page named that does not read: the read ends there.
		for next in [json!(""), json!("x"), json!(6)] {
			let (mut k, srv) = read_to_3();
			let (asked, _) = read_pages(&mut k, &srv, &[page_of(&srv, &[4], 6, Some(next.clone()))]);
			assert_eq!(asked, vec![Some(3)], "{}", next);
			assert_eq!((k.backfilled, k.cursor), (false, Some(3)), "{}", next);
			// From the first, likewise.
			let mut fresh = kept(0);
			let (asked, _) = read_pages(&mut fresh, &srv, &[page_of(&srv, &[1, 2, 3], 6, Some(next.clone()))]);
			assert_eq!((asked, fresh.states.len(), fresh.backfilled, fresh.cursor), (vec![None], 4, false, None), "{}", next);
		}

		// A page of state 4 naming the next, then a last page with no state:
		// the latest, 6, reached by neither.
		let (mut k, srv) = read_to_3();
		let (asked, _) = read_pages(&mut k, &srv, &[page_of(&srv, &[4], 6, Some(json!("4"))), page_of(&srv, &[], 6, None)]);
		assert_eq!(asked, vec![Some(3), Some(4)]);
		assert_eq!((k.latest(&srv.policy).number, k.backfilled, k.cursor), (6, false, Some(4)), "on from 4, not from 6");
		let (asked, _) = read_pages(&mut k, &srv, &[page_of(&srv, &[5, 6], 6, None)]);
		assert_eq!((asked, k.states.len(), k.backfilled, k.cursor), (vec![Some(4)], 6, true, None), "state 5 read");

		// A page serving only the state it was asked past, beside a latest of
		// 6, naming no next or one that does not move on.
		for next in [None, Some(json!("3"))] {
			let (mut k, srv) = read_to_3();
			let (asked, _) = read_pages(&mut k, &srv, &[page_of(&srv, &[3], 6, next.clone())]);
			assert_eq!(asked, vec![Some(3)], "{:?}", next);
			assert_eq!((k.latest(&srv.policy).number, k.backfilled, k.cursor), (6, false, Some(3)), "{:?}", next);
		}

		// A page serving state 7 with signatures that do not verify, beside
		// a latest of 6 that checks.
		let (mut k, mut srv) = read_to_3();
		srv.bad = Some(7);
		let (asked, rejected) = read_pages(&mut k, &srv, &[page_of(&srv, &[7], 6, None)]);
		assert_eq!((asked, rejected.len()), (vec![Some(3)], 1));
		assert_eq!((k.latest(&srv.policy).number, k.backfilled, k.cursor), (6, false, Some(3)), "on from 3, not from 6");

		// A page naming a next past the states it served: the next asked past
		// the last of them, not past the number named; one that served none
		// ends the read.
		let (mut k, srv) = read_to_3();
		let (asked, _) = read_pages(&mut k, &srv, &[page_of(&srv, &[4], 6, Some(json!("5"))), page_of(&srv, &[5, 6], 6, None)]);
		assert_eq!((asked, k.states.len(), k.backfilled), (vec![Some(3), Some(4)], 6, true));
		let (mut k, srv) = read_to_3();
		let (asked, _) = read_pages(&mut k, &srv, &[page_of(&srv, &[], 6, Some(json!("5")))]);
		assert_eq!(asked, vec![Some(3)]);
		assert_eq!((k.backfilled, k.cursor), (false, Some(3)));
	}

	#[test]
	fn kept_preserves_refused_states_skips_their_numbers_and_flags_conflicts() {
		use arca_covenant::channel::ChannelTerms;
		use arca_covenant::{Chain, RelativeTime};
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		use elements::hashes::Hash as _;
		let secp = Secp256k1::new();
		let kp1 = Keypair::from_seckey_slice(&secp, &[1u8; 32]).unwrap();
		let kp2 = Keypair::from_seckey_slice(&secp, &[2u8; 32]).unwrap();
		let policy = ChannelPolicy {
			owner: kp1.x_only_public_key().0,
			operator: kp2.x_only_public_key().0,
			salt: [7u8; 32],
			chain: Chain::new(elements::BlockHash::from_byte_array([9u8; 32])),
			exit_delay: RelativeTime::from_units(1).unwrap(),
			terms: ChannelTerms { value: 100_000, capacity: 50_000, window: RelativeTime::from_units(2).unwrap() },
		};
		let s1 = policy.opening().pay(10_000, 0).unwrap();
		let mut k = kept(0);
		k.refused.push(json!({"state": state_json(&s1), "owner_sig": "aa", "pay": null}));
		assert_eq!(k.max_signed_number(&policy), 1, "refused state number is never reused");
		assert_eq!(k.state(&policy, 1), Some(s1), "exit still recognizes refused state 1");
		// Round-trip through JSON keeps refused states.
		let loaded = Kept::load(Some(k.json().to_string())).unwrap();
		assert_eq!(loaded.max_signed_number(&policy), 1);
		assert_eq!(loaded.state(&policy, 1), Some(s1));
		// Adopting a co-signed state at number 2 succeeds; conflicting state at number 2 fails.
		let mut k2 = loaded;
		let s2 = State { number: 2, owner: 45_000, operator: 55_000, folded: 0 };
		k2.adopt(s2, "o2".into(), "p2".into()).unwrap();
		assert_eq!(k2.latest(&policy), s2);
		let conflict = State { number: 2, owner: 30_000, operator: 70_000, folded: 0 };
		assert!(k2.adopt(conflict, "o2b".into(), "p2b".into()).is_err());
		// Adopting an earlier verified state (gap fill) inserts sorted without dropping it.
		let s1_verified = State { number: 1, owner: 48_000, operator: 52_000, folded: 0 };
		k2.adopt(s1_verified, "o1".into(), "p1".into()).unwrap();
		assert_eq!(k2.latest(&policy), s2);
		assert_eq!(k2.states.len(), 2);
		assert_eq!(k2.states[0].0, s1_verified);
		assert_eq!(k2.states[1].0, s2);
	}

	/// What a wallet restored from its mnemonic reads of its channel: every
	/// state the operator serves that both sides signed and that checks is
	/// kept, the intermediate ones too, lowest number first, and the latest
	/// is the highest of them, so an exit knows whichever is published. A
	/// state signed by another key, one served without both signatures and
	/// one whose balances do not add up are kept out and named, and so is a
	/// note the operator's key did not sign; a page after fills a gap; two
	/// states that check under one number refuse the answer.
	#[test]
	fn every_signed_state_served_is_kept_and_one_that_does_not_check_is_not() {
		use arca_covenant::channel::ChannelTerms;
		use arca_covenant::{Chain, RelativeTime};
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		use elements::hashes::Hash as _;
		let secp = Secp256k1::new();
		let (owner, operator, other) = (Keypair::from_seckey_slice(&secp, &[1; 32]).unwrap(),
			Keypair::from_seckey_slice(&secp, &[2; 32]).unwrap(), Keypair::from_seckey_slice(&secp, &[3; 32]).unwrap());
		let op = operator.x_only_public_key().0;
		let policy = ChannelPolicy {
			owner: owner.x_only_public_key().0, operator: op, salt: [7; 32],
			chain: Chain::new(elements::BlockHash::from_byte_array([9; 32])), exit_delay: RelativeTime::from_units(1).unwrap(),
			terms: ChannelTerms { value: 100_000, capacity: 50_000, window: RelativeTime::from_units(2).unwrap() },
		};
		let signed_by = |s: &State, o: &Keypair, p: &Keypair| {
			let d = policy.state_message(s).unwrap().digest;
			json!({"state": state_json(s), "owner_sig": hex(sign(o, &d).as_ref()), "operator_sig": hex(sign(p, &d).as_ref())})
		};
		let note = |c: u64, by: &Keypair| json!({"credit": c.to_string(),
			"signature": hex(sign(by, &policy.note_message(c).unwrap().digest).as_ref())});
		let s1 = policy.opening().pay(10_000, 0).unwrap();
		let s2 = s1.pay(5_000, 0).unwrap();
		let s3 = s2.pay(1_000, 0).unwrap();
		let s4 = s3.pay(2_000, 0).unwrap();
		let off = State { number: 5, owner: 1, operator: 1, folded: 0 };
		let mut page = signed_by(&s4, &owner, &operator);
		page["note"] = note(3_000, &operator);
		page["states"] = json!([
			signed_by(&s1, &owner, &operator),
			signed_by(&s2, &owner, &other),
			{"state": state_json(&s3)},
			signed_by(&s4, &owner, &operator),
			{"state": state_json(&off), "owner_sig": "00", "operator_sig": "00"},
		]);
		let mut k = kept(0);
		let (rejected, lowest) = take_view(&mut k, &policy, &op, &page).unwrap();
		assert_eq!(lowest, Some(2), "the lowest state kept out");
		assert_eq!(k.states.iter().map(|s| s.0.number).collect::<Vec<_>>(), vec![1, 4], "the states that check: {:?}", rejected);
		assert_eq!(k.latest(&policy), s4, "the highest is the latest");
		assert_eq!(rejected.len(), 3, "{:?}", rejected);
		assert!(rejected[0].contains("state 2") && rejected[0].contains("do not verify"), "{:?}", rejected);
		assert!(rejected[1].contains("state 3") && rejected[1].contains("without both signatures"), "{:?}", rejected);
		assert!(rejected[2].contains("state 5"), "{:?}", rejected);
		assert_eq!((k.credit, k.credit_sig.is_some()), (3_000, true), "the note taken");
		assert_eq!(k.state(&policy, 2), None, "a state kept out is not known");

		// The next page brings state 2 signed by both: the gap is filled, and
		// an exit then knows the coin in state 2.
		let mut next = signed_by(&s4, &owner, &operator);
		next["states"] = json!([signed_by(&s2, &owner, &operator), signed_by(&s3, &owner, &operator)]);
		next["note"] = note(9_000, &other);
		let (rejected, lowest) = take_view(&mut k, &policy, &op, &next).unwrap();
		assert_eq!(lowest, None, "a note kept out is no state kept out");
		assert_eq!(k.states.iter().map(|s| s.0.number).collect::<Vec<_>>(), vec![1, 2, 3, 4]);
		assert_eq!(k.state(&policy, 2), Some(s2));
		assert_eq!(rejected.len(), 1, "the note of another key: {:?}", rejected);
		assert_eq!(k.credit, 3_000, "a note the operator's key did not sign is not taken");
		let loaded = Kept::load(Some(k.json().to_string())).unwrap();
		assert_eq!(loaded.states.len(), 4, "every state kept in the store");

		// A served opening, as a channel with no signed state answers, takes
		// nothing and refuses nothing.
		let mut fresh = kept(0);
		let opening = json!({"state": state_json(&policy.opening()), "owner_sig": null, "operator_sig": null, "note": null});
		assert_eq!(take_view(&mut fresh, &policy, &op, &opening).unwrap(), (vec![], None));
		assert!(fresh.states.is_empty());

		// Another state 2 that both signed refuses the answer.
		let twin = State { number: 2, owner: s1.owner - 1, operator: s1.operator + 1, folded: 0 };
		let mut conflict = signed_by(&s4, &owner, &operator);
		conflict["states"] = json!([signed_by(&twin, &owner, &operator)]);
		assert!(take_view(&mut k, &policy, &op, &conflict).is_err());
	}

	#[test]
	fn a_note_counts_as_far_as_the_chain_pays_it() {
		let st = State { number: 3, owner: 2_500_000, operator: 1_000_000, folded: 500_000 };
		assert_eq!(unfolded(&kept(0), &st), 0, "no note");
		assert_eq!(unfolded(&kept(400_000), &st), 0, "a note already folded");
		assert_eq!(unfolded(&kept(900_000), &st), 400_000, "within the cap");
		assert_eq!(unfolded(&kept(1_500_000), &st), 1_000_000, "at the cap: the operator's whole balance");
		assert_eq!(unfolded(&kept(9_000_000), &st), 1_000_000, "above the cap, as the claim pays it: the operator's balance, no more");
		assert_eq!(st.owner + unfolded(&kept(9_000_000), &st), st.owner + st.operator, "never beyond the leaf's value");
	}
}

/// The coins a channel opens from, of `(leaf id, hops from a round, first
/// expiry)`: at most [`super::round::MAX_GIVEN`], the most hops first (the
/// nearest the operator's depth limit), then the earliest expiry.
pub(crate) fn channel_coins(mut coins: Vec<(String, usize, u32)>) -> Vec<String> {
	coins.sort_by(|a, b| b.1.cmp(&a.1).then(a.2.cmp(&b.2)).then(a.0.cmp(&b.0)));
	coins.into_iter().take(super::round::MAX_GIVEN).map(|(l, ..)| l).collect()
}

#[cfg(test)]
mod channel_coins_tests {
	use super::channel_coins;
	use super::super::round::MAX_GIVEN;

	fn coins(n: usize) -> Vec<(String, usize, u32)> {
		(0..n).map(|i| (format!("c{:02}", i), i % 5, 1_000_000 + (i as u32 * 7) % 13)).collect()
	}

	#[test]
	fn a_channel_from_25_or_40_coins_gives_up_16_nearest_the_limit() {
		for n in [25, 40] {
			let all = coins(n);
			let picked = channel_coins(all.clone());
			assert_eq!(picked.len(), MAX_GIVEN, "{} coins", n);
			let hops = |l: &String| all.iter().find(|c| &c.0 == l).unwrap().1;
			let least_picked = picked.iter().map(hops).min().unwrap();
			let most_left = all.iter().filter(|c| !picked.contains(&c.0)).map(|c| c.1).max().unwrap();
			assert!(least_picked >= most_left, "{} coins: a coin left has more hops ({}) than one picked ({})", n, most_left, least_picked);
		}
	}

	#[test]
	fn sixteen_coins_or_fewer_all_go() {
		assert_eq!(channel_coins(coins(16)).len(), 16);
		assert_eq!(channel_coins(coins(3)).len(), 3);
	}
}
