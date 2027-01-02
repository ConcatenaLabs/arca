//! Paying an address on the chain from the wallet's leaves: a cooperative
//! offboard.
//!
//! A participation gives up leaves of one asset and wants one offboard output
//! of exactly the amount, paying the address's script, and a change leaf
//! where the coins hold more. The operator's round pays the offboard output,
//! hash-locked to the participation's unlock hash; `sync` hands over the
//! forfeits once the round is final, and the operator then unlocks the output
//! with the preimage into the address: its output 0 pays exactly the amount
//! there. Should the operator not unlock it within [`UNLOCK_GRACE_SECONDS`] of
//! the wallet holding the preimage, the wallet unlocks it itself, the margin
//! the output holds paying the fee where the node accepts the asset for fees.
//! A participation the operator drops, voids or lets expire gives the coins
//! back, and nothing is paid.
//!
//! **A preimage that does not come.** Once the forfeits are out, the operator
//! can reclaim the offboard's output when its delay has run, and still claim
//! the forfeits after that. So the wallet does not wait for the preimage: when
//! it has not come [`PREIMAGE_GRACE_SECONDS`] after both the hand-over and the
//! round's block, and in any case while the reclaim is as far off as the
//! coins' way back takes (a day to bring them on the chain, their exit delay,
//! the forfeits' refund delay), `sync` takes the coins on the chain
//! ([`Wallet::offboard_waits`]). The operator must then claim each forfeit,
//! which publishes the preimage that opens the output, or the wallet has the
//! refund. A watchtower that takes them holds the coins for that date too
//! ([`super::tower`]).
//!
//! The fee is in the asset moved, as a participation carries one asset: each
//! coin's refresh fee, the offboard's fee by the asset's schedule, and the
//! margin the offboard output holds for its unlock. Where an offboard stands
//! is read from the chain each time it is asked for ([`Wallet::offboards`]).
//!
//! An offboard asked again is the first, not a second payment, while the
//! wallet has not finished the first, or while the operator holds a first
//! the wallet read as refused (an answer misread on its way back). Without a
//! payment id, the same is the same asset, amount (or coins) and address,
//! whatever payment id the first was asked with. With one
//! ([`check_payment_id`]), the same is the offboard asked under that id
//! alone, asked the same way (by amount, or of named coins): asked again
//! under it, it goes on with that offboard, or answers it paid, and never
//! pays twice; another id is another payment, paid from coins no other
//! offboard gives up.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use elements::hashes::{sha256, Hash};
use elements::{AssetId, OutPoint, Script, Txid};
use serde_json::{json, Value};

use arca_covenant::{ExplicitOutput, LeafId, MedianTime, OffboardPolicy, RelativeTime, Template, WalletPolicy};

use super::chain::{hex, unhex, unhex32};
use super::client::{key_proof_digest, participation_id, Wanted};
use super::exit::Payer;
use super::order::UNLOCK_GRACE_SECONDS;
use super::round::{fee_within, refresh_fee, schedule_of, DEFAULT_MAX_FEE_PPM};
use super::store::CoinRow;
use super::take::offboard_fee;
use super::wallet::{sign, Wallet};
use super::Error;

/// The wallet's offboards, each `{offboard, asset, amount, script, of?,
/// payment_id?, at?, unlock_after?}`, kept beside its participations. `of`
/// is how it was asked ([`OffboardOf::kind`]: `amount` or `coins`); a record
/// from before it was kept has none ([`Wallet::asked_of`]).
const OFFBOARDS: &str = "offboards";

/// How long the wallet waits for an offboard's preimage once its forfeits are
/// with the operator and its round is in a block, before it takes the coins it
/// gave up on the chain: six hours, by the chain's median time. The operator
/// answers the forfeits with it at once; the wait spares the coins an exit
/// for an operator that is briefly down.
pub const PREIMAGE_GRACE_SECONDS: u32 = 6 * 3_600;

/// An offboard whose forfeits the wallet handed over and whose preimage it
/// waits for ([`Wallet::offboard_waits`]).
#[derive(Debug, Clone)]
pub(crate) struct OffboardWait {
	pub participation: String,
	pub round: Txid,
	/// The round's outputs that pay it.
	pub vouts: Vec<u32>,
	pub unlock_hash: [u8; 32],
	/// How long after its round's block, in seconds, its coins may still
	/// start home with the time their way back takes before the reclaim opens.
	pub slack: u32,
	/// Every coin given up for it.
	pub given: Vec<String>,
	/// Those of them still off the chain, their exit not started.
	pub coins: Vec<String>,
	/// Whether the operator answered the exit of one with its forfeit, whose
	/// output the wallet follows.
	pub answered: bool,
	/// The median time from which `sync` takes `coins` home; `None` while the
	/// round is in no block, when nothing runs yet.
	pub due: Option<u32>,
	/// The last median time to start them home, whoever answers.
	pub by: Option<u32>,
}

/// When the coins given up for an offboard go home without its preimage,
/// `(due, by)`: `by`, `slack` seconds after the median time `started` its
/// round's relative locks count from, is the last date that leaves their way
/// back whole before the operator's reclaim opens; `due` is
/// [`PREIMAGE_GRACE_SECONDS`] after the later of `started` and the hand-over
/// of the forfeits (`handed_at`), and never after `by`. While the round is
/// not final the operator owes no preimage, and `due` is `by`.
fn offboard_home_dates(started: u32, handed_at: u32, slack: u32, is_final: bool) -> (u32, u32) {
	let by = started.saturating_add(slack);
	let due = if is_final { handed_at.max(started).saturating_add(PREIMAGE_GRACE_SECONDS).min(by) } else { by };
	(due, by)
}

/// The states of an offboard's participation while the wallet has not
/// finished it: the same offboard asked again goes on with it.
const UNDER_WAY: [&str; 4] = ["submitting", "pending", "issued", "forfeiting"];

/// Whether an offboard whose participation stands in `state` may be one the
/// operator holds: under way, or refused as the wallet read the operator's
/// answer, which the operator may hold all the same (an answer misread on its
/// way back). The same offboard asked again asks the operator about it before
/// anything is planned anew, and goes on with it while the operator holds it.
fn maybe_held(state: &str) -> bool {
	UNDER_WAY.contains(&state) || state == "refused"
}

/// The longest payment id an offboard takes, in bytes.
pub const MAX_PAYMENT_ID: usize = 128;

/// How many times an offboard under a payment id plans again when the coins
/// it chose turn out given up to another payment the operator still holds.
const REPLANS: usize = 4;

/// A payment id, as an offboard takes it: the caller's name for one payment,
/// kept with it, so that the payment asked again under it is that one and
/// another id is another payment. Refused: empty or white space alone,
/// longer than [`MAX_PAYMENT_ID`] bytes, or holding a control character.
/// Compared exactly, as given.
pub fn check_payment_id(id: &str) -> Result<(), Error> {
	if id.trim().is_empty() {
		return Err(Error::Parse("the payment id is empty or white space alone: name one, or name none to have the same asset, amount \
			and address taken as the same payment".into()));
	}
	if id.len() > MAX_PAYMENT_ID {
		return Err(Error::Parse(format!("the payment id is {} bytes, more than the {} an offboard takes", id.len(), MAX_PAYMENT_ID)));
	}
	if id.chars().any(char::is_control) {
		return Err(Error::Parse("the payment id holds a control character".into()));
	}
	Ok(())
}

/// A coin given up in an offboard: for a channel coin, `value` is the
/// wallet's side (`owner_share`: latest balance plus unfolded credit), not
/// the leaf's total value.
#[derive(Clone)]
struct OffboardCoin {
	row: CoinRow,
	id: LeafId,
	value: u64,
	expiry: u32,
	channel: bool,
}

/// Eligible channel coins for an offboard, alongside any busy or refused
/// channel coins skipped while syncing.
struct ChannelPool {
	coins: Vec<OffboardCoin>,
	skipped: Vec<(String, String)>,
}

/// The outcome of selecting coins for an offboard of an amount.
enum Select {
	Done { chosen: Vec<OffboardCoin>, refresh: u64, fee: u64, change: u64 },
	TooMany { held: u64, need: u64 },
	Short { held: u64, refresh: u64, need: u64 },
}

/// Selects coins from `coins` in order up to [`super::round::MAX_GIVEN`]
/// until they cover `amount` plus refresh fees and `offboard` with change
/// of zero or at least `min`. Rejects `u64` arithmetic overflow cleanly.
fn select_coins(coins: &[OffboardCoin], amount: u64, min: u64, offboard: u64, schedule: &Value, now: u32) -> Result<Select, Error> {
	let _ = amount.checked_add(offboard)
		.ok_or_else(|| Error::Refused("the offboard's amount and fee overflow u64".into()))?;
	let mut chosen = vec![];
	let (mut total, mut refresh) = (0u64, 0u64);
	for c in coins {
		if chosen.len() == super::round::MAX_GIVEN {
			let need = amount.checked_add(refresh).and_then(|v| v.checked_add(offboard))
				.ok_or_else(|| Error::Refused("the offboard's amount and fee overflow u64".into()))?;
			return Ok(Select::TooMany { held: total, need });
		}
		refresh = refresh.checked_add(refresh_fee(schedule, c.value, c.expiry, now))
			.ok_or_else(|| Error::Refused("the offboard's refresh fee overflows u64".into()))?;
		total = total.checked_add(c.value)
			.ok_or_else(|| Error::Refused("the selected coins' total overflows u64".into()))?;
		chosen.push(c.clone());
		let fee = refresh.checked_add(offboard)
			.ok_or_else(|| Error::Refused("the offboard's fee overflows u64".into()))?;
		let need = amount.checked_add(fee)
			.ok_or_else(|| Error::Refused("the offboard's amount and fee overflow u64".into()))?;
		if let Some(change) = total.checked_sub(need).filter(|ch| *ch == 0 || *ch >= min) {
			return Ok(Select::Done { chosen, refresh, fee, change });
		}
	}
	let need = amount.checked_add(refresh).and_then(|v| v.checked_add(offboard))
		.ok_or_else(|| Error::Refused("the offboard's amount and fee overflow u64".into()))?;
	Ok(Select::Short { held: total, refresh, need })
}

fn append_skipped(msg: &mut String, skipped: &[(String, String)]) {
	if !skipped.is_empty() {
		let list: Vec<String> = skipped.iter().map(|(id, why)| format!("{} ({})", id, why)).collect();
		msg.push_str(&format!("; skipped channel coin(s): {}", list.join(", ")));
	}
}

/// An offboard, planned: the coins given up, the fee, the margin it holds,
/// the change, and the amount paid out.
struct Plan {
	coins: Vec<OffboardCoin>,
	fee: u64,
	margin: u64,
	change: u64,
	amount: u64,
}

/// What an offboard pays out: an amount, from coins the wallet chooses; or
/// the whole of named coins, less the fee, with no change.
#[derive(Clone, Copy)]
pub enum OffboardOf<'a> {
	Amount(u64),
	Coins(&'a [String]),
}

impl OffboardOf<'_> {
	/// How an offboard was asked, as its record keeps it (`of`): `amount`,
	/// or `coins`. Under one payment id it is asked the same way each time,
	/// the two paying out differently.
	pub fn kind(&self) -> &'static str {
		match self {
			OffboardOf::Amount(_) => "amount",
			OffboardOf::Coins(_) => "coins",
		}
	}
}

/// The most an offboard of coins holding `total` can pay out, its refresh
/// fees `refresh` and its output's margin `margin` taken first, the
/// offboard's fee by `schedule` on what it pays: the largest amount whose
/// fee and amount the coins hold. The fee is then all the rest, which is the
/// schedule's fee or one atom more where the schedule's rounding leaves no
/// amount it meets exactly (the operator refuses a fee short of its
/// schedule, never one above it). `None` when the coins hold no more than
/// the fee.
pub(crate) fn whole_amount(schedule: &Value, total: u64, refresh: u64, margin: u64) -> Option<(u64, u64)> {
	let need = |a: u64| a.checked_add(refresh)?.checked_add(offboard_fee(schedule, a))?.checked_add(margin);
	let fixed = need(0)?;
	if total <= fixed {
		return None;
	}
	let ppm = schedule["offboard_ppm"].as_u64().unwrap_or(0) as u128;
	let mut a = (((total - fixed) as u128 * 1_000_000) / (1_000_000 + ppm)).min(u64::MAX as u128) as u64;
	while a.checked_add(1).and_then(&need).is_some_and(|n| n <= total) {
		a += 1;
	}
	while a > 0 && need(a).map_or(true, |n| n > total) {
		a -= 1;
	}
	if a == 0 {
		return None;
	}
	Some((a, total - a))
}

/// The least coins must hold for [`whole_amount`] of them to pay `min`,
/// the operator's smallest output (an atom at least), at refresh fees
/// `refresh` and margin `margin`: that output, the offboard's fee on it by
/// `schedule`, and the rest. `None` when it overflows `u64`.
pub(crate) fn least_whole(schedule: &Value, min: u64, refresh: u64, margin: u64) -> Option<u64> {
	let min = min.max(1);
	min.checked_add(refresh)?.checked_add(offboard_fee(schedule, min))?.checked_add(margin)
}

fn parse_outpoint(s: &str) -> Result<OutPoint, Error> {
	let (t, v) = s.split_once(':').ok_or_else(|| Error::Store(format!("an outpoint {:?}", s)))?;
	Ok(OutPoint::new(Txid::from_str(t).map_err(|e| Error::Store(e.to_string()))?,
		v.parse().map_err(|_| Error::Store(format!("an outpoint {:?}", s)))?))
}

impl Wallet {
	/// The wallet's own leaf for the change of a participation that gives
	/// up coins of `asset` out of the tree (an offboard, an on-chain order,
	/// a resting order), with the entry the store keeps of it: for a
	/// supervised asset a landing leaf at the wallet's own landing, of the
	/// template the operator makes ([`Wallet::landing_rule`]), since the
	/// operator makes no other leaf of such an asset; `vtxo-1` otherwise.
	pub(crate) fn change_wanted(&self, info: &Value, asset: AssetId, value: u64, purpose: &str) -> Result<(Wanted, Value), Error> {
		let nonce = self.keys.owner_nonce()?;
		let owner = self.keys.leaf_xonly(&nonce)?;
		self.store.put_nonce(&nonce, &owner.serialize(), purpose)?;
		let landing = self.landing_rule(info, asset)?;
		let template = landing.map_or(Template::Vtxo1, |l| l.template());
		let mut entry = json!({"nonce": hex(&nonce), "asset": asset.to_string(), "value": value.to_string()});
		if let Some(l) = &landing {
			entry["landing"] = arca_covenant::record_json::landing_json(l);
			if l.own_index {
				entry["template"] = json!(arca_covenant::LANDING_2);
			}
		}
		Ok((Wanted::Leaf { asset, value, template, owner, owner_nonce: nonce, exit_delay: self.exit_delay(), order: None, landing,
			channel: None }, entry))
	}

	/// The script an offboard pays: `address`, an unconfidential address of
	/// the chain the node follows, or `script`, hex. Refused: neither or both,
	/// a confidential address (the offboard pays an explicit output), and a
	/// script the wallet holds as an Arca script (the operator refuses it too).
	pub fn offboard_script(&self, address: Option<&str>, script: Option<&str>) -> Result<Script, Error> {
		let spk = match (address, script) {
			(Some(a), None) => {
				if self.chain.is_confidential(a)? {
					return Err(Error::Refused(format!("{} is a confidential address: an offboard pays an explicit output, so name the \
						address's unconfidential form", a)));
				}
				self.chain.script_of(a)?
			},
			(None, Some(s)) => Script::from(unhex(s)?),
			_ => return Err(Error::Parse("an offboard pays an address or a script: name one of them".into())),
		};
		if spk.is_empty() || spk.len() > 10_000 {
			return Err(Error::Refused(format!("a script of {} bytes: an offboard pays 1 to 10,000", spk.len())));
		}
		Ok(spk)
	}

	/// What paying `amount` of `asset` to `script` on the chain would cost,
	/// before anything is signed or written; asks the operator only for its
	/// published fees and, when plain coins do not suffice, syncs eligible
	/// channel state via `channel_state`: the coins given up, the fee (each
	/// coin's refresh fee, the offboard's fee by the asset's schedule, and
	/// the margin the output holds for its unlock) and the change. Refuses
	/// what [`Self::offboard`] refuses for the same reason.
	pub fn offboard_quote(&mut self, asset: AssetId, amount: u64, script: &Script, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		self.offboard_quote_of(asset, OffboardOf::Amount(amount), script, max_fee_ppm)
	}

	/// [`Self::offboard_quote`] of an amount, or of the whole of named
	/// coins ([`OffboardOf::Coins`]): each must be a live coin of `asset`
	/// the wallet can give up now (syncing any named channel coin via
	/// `channel_state`), else the refusal names it (a coin that a round must
	/// refresh or finalize first is [`Error::SettleFirst`], naming it).
	pub fn offboard_quote_of(&mut self, asset: AssetId, of: OffboardOf<'_>, script: &Script, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		let _quote = self.quoting();
		let info = self.server_info()?;
		let q = self.offboard_plan(&info, asset, of, script, max_fee_ppm, true).map(|(q, _)| q);
		self.quoted(q)
	}

	/// What moving the whole of a coin of `value` of `asset`, with exit
	/// date `expiry`, to `script` would pay out and cost, before the wallet
	/// holds it (a coin a trade is about to bring): the same fee
	/// [`OffboardOf::Coins`] takes of such a coin, from the operator's
	/// published fees, and, when such a coin would arrive past the wallet's
	/// instant limit, the refresh of the round it goes through first
	/// (`fee.settle`, counted in `fee.amount`). `max_fee_ppm` bounds the
	/// settle and the move each on its own, as each is bounded when it is
	/// made, not their sum. Nothing is chosen, signed or asked.
	pub fn offboard_whole_quote(&self, asset: AssetId, value: u64, expiry: u32, script: &Script, max_fee_ppm: Option<u64>)
		-> Result<Value, Error>
	{
		let info = self.server_info()?;
		let schedule = schedule_of(&info, asset);
		let margin = self.offboard_margin(&info, asset, script)?;
		let now = self.now()?.to_consensus_u32();
		// A coin that would arrive past the wallet's instant limit goes
		// through a round of its own first (`settle_first`), which takes a
		// refresh fee of it, and the move then gives up the coin that round
		// made, of the same exit date.
		let settle = if self.would_arrive(asset, value)? { refresh_fee(&schedule, value, expiry, now) } else { 0 };
		let held = value.checked_sub(settle).filter(|v| *v > 0).ok_or_else(|| Error::Refused(format!("a coin of {} of asset {} holds no \
			more than the fee of the round it must go through first ({})", value, asset, settle)))?;
		let refresh = refresh_fee(&schedule, held, expiry, now);
		let (amount, fee) = whole_amount(&schedule, held, refresh, margin).ok_or_else(|| Error::Refused(format!("a coin of {} of asset {} \
			holds no more than the fee of moving it on the chain (settle {}, refresh {}, offboard {}, unlock margin {})", value, asset, settle,
			refresh, offboard_fee(&schedule, 0), margin)))?;
		// Each of the two is held to the wallet's bound on its own, as each
		// is when it is made: the settle of the coin's value, the move of
		// what it pays.
		let bound = max_fee_ppm.unwrap_or(DEFAULT_MAX_FEE_PPM);
		if !fee_within(settle, value, bound) || !fee_within(fee, amount, bound) {
			return Err(Error::Refused(format!("moving a coin of {} of asset {} on the chain costs {} (settle {}), above the wallet's bound \
				of {} ppm (raise it with max_fee_ppm)", value, asset, fee.saturating_add(settle), settle, bound)));
		}
		let fee = fee.saturating_add(settle);
		Self::at_least_min(&info, asset, amount, fee)?;
		Ok(json!({"asset": asset.to_string(), "value": value.to_string(), "expiry": expiry, "amount": amount.to_string(),
			"script": hex(script.as_bytes()), "address": self.chain.address(script)?,
			"fee": {"asset": asset.to_string(), "amount": fee.to_string(), "settle": settle.to_string(), "refresh": refresh.to_string(),
				"offboard": offboard_fee(&schedule, amount).to_string(), "unlock_margin": margin.to_string()},
			"change": "0"}))
	}

	/// Whether a coin of `value` of `asset` the wallet receives now would
	/// arrive past its instant limit ([`super::places`]): then it pays out
	/// of the tree only once a round has refreshed it. False while the
	/// wallet sets no limit; true for an asset the node gives no rate for.
	fn would_arrive(&self, asset: AssetId, value: u64) -> Result<bool, Error> {
		let places = self.places()?;
		let Some(limit) = places.limit else { return Ok(false) };
		// Once a received coin is arriving, every coin received after it
		// arrives too, whatever room the limit has ([`Self::places`]).
		if places.coins.iter().any(|(_, l, p)| *l == super::places::Lineage::Received && *p == super::places::Place::Arriving) {
			return Ok(true);
		}
		let rates = self.chain.fee_rates()?;
		Ok(match rates.get(&asset) {
			None => true,
			Some(r) => places.counted.saturating_add(value as u128 * *r as u128 / 100_000_000) > limit.value,
		})
	}

	/// Refuses a whole move that would pay out less than the operator's
	/// smallest output of `asset`, which it would refuse in the round,
	/// naming the smallest amount that goes and the coin it takes.
	fn at_least_min(info: &Value, asset: AssetId, amount: u64, fee: u64) -> Result<(), Error> {
		let min = Self::min_leaf(info, asset)?;
		if amount < min {
			return Err(Error::Refused(format!("moving it on the chain would pay {} of asset {} after a fee of {}, below the operator's \
				smallest output of {}: a move pays at least {}, from a coin of at least {}", amount, asset, fee, min, min,
				min.saturating_add(fee))));
		}
		Ok(())
	}

	/// The coin the wallet holds now in place of `id`: `id` itself, or, when
	/// a refresh of the wallet's own gave `id` up alone and is released, the
	/// coin that refresh made, followed through each such refresh. A refresh
	/// is a participation that gave up that one coin and wants one plain leaf
	/// of the wallet's own and nothing else (no order, channel or offboard):
	/// a payment, an order or a take that made change is not one, and its
	/// change is never named for the coin it spent. A coin settled first
	/// (`settle_first`) is so named by its old id. `None` when the wallet
	/// holds neither; a refresh that gave up other coins with it made a coin
	/// that is not `id`'s alone, and is refused, named.
	fn successor(&self, id: &str) -> Result<Option<String>, Error> {
		let mut at = id.to_string();
		for _ in 0..8 {
			let Some(c) = self.store.coin(&at)? else { return Ok(None) };
			if c.state != "spent" {
				return Ok(Some(at));
			}
			let Some(pid) = c.spent_by.as_deref().and_then(|s| s.strip_prefix("participation ")) else { return Ok(Some(at)) };
			let Some((_, body, given, wanted, state, _, _)) = self.store.participation(pid)? else { return Ok(Some(at)) };
			if state != "released" {
				return Ok(Some(at));
			}
			// A refresh, and nothing else: one output, a plain leaf.
			let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
			let outs = body["outputs"].as_array().cloned().unwrap_or_default();
			let plain = outs.len() == 1 && outs[0]["leaf"].is_object() && outs[0]["leaf"]["order"].is_null()
				&& outs[0]["leaf"]["channel"].is_null() && outs[0]["leaf"]["asset"].as_str() == Some(c.asset.as_str());
			if !plain {
				return Ok(Some(at));
			}
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			if given != [at.clone()] {
				return Err(Error::Refused(format!("coin {} was refreshed together with {} other coins: the coin that round made is not \
					its alone, so it cannot be named for it", id, given.len().saturating_sub(1))));
			}
			let wanted: Value = serde_json::from_str(&wanted).map_err(|e| Error::Store(e.to_string()))?;
			let mut made = vec![];
			for w in wanted.as_array().cloned().unwrap_or_default() {
				if w["asset"].as_str() != Some(c.asset.as_str()) {
					continue;
				}
				if let Some(n) = w["nonce"].as_str().and_then(|n| super::chain::unhex32(n).ok()) {
					if let Some(l) = self.store.nonce(&n)?.and_then(|r| r.leaf_id) {
						made.push(l);
					}
				}
			}
			match made.as_slice() {
				[one] => at = one.clone(),
				_ => return Ok(Some(at)),
			}
		}
		Ok(Some(at))
	}

	/// The margin an offboard output to `script` holds for its unlock, from
	/// the operator's floor in `asset` (it does not depend on the amount: an
	/// explicit value is of one size).
	fn offboard_margin(&self, info: &Value, asset: AssetId, script: &Script) -> Result<u64, Error> {
		let m = self.margins(info, asset)?;
		let probe = OffboardPolicy { unlock_hash: [0; 32], destination: ExplicitOutput::new(asset, 1, script.clone()),
			operator: self.operator, reclaim_delay: RelativeTime::from_units(1).map_err(|e| Error::Refused(e.to_string()))? };
		Ok(probe.unlock_margin(m.floor, m.multiple))
	}

	/// Eligible channel coins of `asset` that an offboard participation can
	/// give up now, sorted furthest expiry first, then largest owner share
	/// first, then leaf id. Each channel is synced with the operator first so
	/// its owner share matches the operator's. Channel coins with an in-flight
	/// state or sync refusal are skipped and returned alongside with why.
	fn channel_coins_to_give(&self, asset: AssetId, now: u32) -> Result<ChannelPool, Error> {
		let elsewhere = self.spent_elsewhere()?;
		let planned = self.planned_coins()?;
		let rows = self.store.coins_in("live")?.into_iter().filter(|c| c.asset == asset.to_string())
			.chain(self.counted_given(asset)?);
		let mut out = vec![];
		let mut skipped = vec![];
		for row in rows {
			if self.channel_worth(&row)?.is_none() {
				continue;
			}
			if elsewhere.contains(&row.leaf_id) || planned.contains(&row.leaf_id) {
				continue;
			}
			if self.pay_from.borrow().as_ref().is_some_and(|named| !named.contains(&row.leaf_id)) {
				continue;
			}
			if row.expiry != u32::MAX && now as u64 + WalletPolicy::EXIT_DEADLINE as u64 >= row.expiry as u64 {
				continue;
			}
			let (record, held) = self.held(&row)?;
			if !held.all_final() {
				skipped.push((row.leaf_id.clone(), format!("not final: {}", held.waiting())));
				continue;
			}
			let expiry = self.service_expiry(&record, &held)?;
			if expiry != u32::MAX && now as u64 + WalletPolicy::EXIT_DEADLINE as u64 >= expiry as u64 {
				continue;
			}
			if self.channel_pending(&row.leaf_id)? {
				skipped.push((row.leaf_id.clone(), "state in flight".into()));
				continue;
			}
			let synced = match self.channel_sync(&row.leaf_id) {
				Ok(v) => v,
				Err(e @ Error::Unreachable(_)) => return Err(e),
				Err(e) => {
					skipped.push((row.leaf_id.clone(), e.to_string()));
					continue;
				},
			};
			if self.channel_pending(&row.leaf_id)? || synced["pending"].as_bool() == Some(true) {
				skipped.push((row.leaf_id.clone(), "state or payment in flight".into()));
				continue;
			}
			let value = self.channel_worth(&row)?.expect("a channel");
			if value == 0 {
				continue;
			}
			out.push(OffboardCoin { row, id: held.valid.id, value, expiry, channel: true });
		}
		out.sort_by(|a, b| b.expiry.cmp(&a.expiry).then(b.value.cmp(&a.value)).then(a.row.leaf_id.cmp(&b.row.leaf_id)));
		Ok(ChannelPool { coins: out, skipped })
	}

	/// Chooses coins for an offboard of `amount`: plain spendable coins first
	/// (without touching or syncing channel coins when plain coins suffice),
	/// then plain coins plus eligible channel coins in plain-first order, and
	/// finally largest-first across all eligible coins (preferring plain coins
	/// on value ties) if plain-first exceeds [`super::round::MAX_GIVEN`].
	fn pick_offboard_coins(&self, asset: AssetId, amount: u64, min: u64, offboard: u64, schedule: &Value, now: u32)
		-> Result<(Select, Vec<(String, String)>), Error>
	{
		let plain: Vec<OffboardCoin> = self.coins_to_give(asset, super::places::Spend::Pay)?.into_iter().map(|c| {
			let (record, held) = self.held(&c.row)?;
			let expiry = self.service_expiry(&record, &held)?;
			Ok(OffboardCoin { row: c.row, id: c.coin.id, value: c.coin.value, expiry, channel: false })
		}).collect::<Result<_, Error>>()?;
		let plain_pick = select_coins(&plain, amount, min, offboard, schedule, now)?;
		if matches!(plain_pick, Select::Done { .. }) {
			return Ok((plain_pick, vec![]));
		}
		let ChannelPool { coins: channels, skipped } = self.channel_coins_to_give(asset, now)?;
		if channels.is_empty() {
			return Ok((plain_pick, skipped));
		}
		let mut combined = plain;
		combined.extend(channels);
		let pick = select_coins(&combined, amount, min, offboard, schedule, now)?;
		if matches!(pick, Select::TooMany { .. }) {
			combined.sort_by(|a, b| b.value.cmp(&a.value).then(a.channel.cmp(&b.channel))
				.then(b.expiry.cmp(&a.expiry)).then(a.row.leaf_id.cmp(&b.row.leaf_id)));
			return Ok((select_coins(&combined, amount, min, offboard, schedule, now)?, skipped));
		}
		Ok((pick, skipped))
	}

	/// Channel coins of `asset` waiting on finality, another device's round,
	/// or a settle-first refresh that an offboard cannot give up directly
	/// yet, formatted for [`Self::settle_first_of`]. None given up in a
	/// refresh whose round the wallet refused ([`Self::in_refused_rounds`]):
	/// no round brings it back, so `settle_first` leaves it.
	fn pending_channels_for_offboard(&self, asset: AssetId, now: u32) -> Result<Vec<(String, u64, &'static str)>, Error> {
		let elsewhere = self.spent_elsewhere()?;
		let planned = self.planned_coins()?;
		let settling = self.settle_asked()?;
		let refused = self.in_refused_rounds()?;
		let mut out = vec![];
		for row in self.store.coins_in_states(&["live", "pending", "given"])?.into_iter().filter(|c| c.asset == asset.to_string()) {
			let Some(worth) = self.channel_worth(&row)? else { continue };
			if worth == 0 || planned.contains(&row.leaf_id) || refused.contains_key(&row.leaf_id) {
				continue;
			}
			if self.pay_from.borrow().as_ref().is_some_and(|named| !named.contains(&row.leaf_id)) {
				continue;
			}
			if elsewhere.contains(&row.leaf_id) {
				out.push((row.leaf_id.clone(), worth, "given up by another device of this wallet, in a round that is not final yet"));
				continue;
			}
			if row.expiry != u32::MAX && now as u64 + WalletPolicy::EXIT_DEADLINE as u64 >= row.expiry as u64 {
				continue;
			}
			match self.held(&row) {
				Ok((record, held)) => {
					let expiry = self.service_expiry(&record, &held)?;
					if expiry != u32::MAX && now as u64 + WalletPolicy::EXIT_DEADLINE as u64 >= expiry as u64 {
						continue;
					}
				},
				Err(e @ Error::Unreachable(_)) => return Err(e),
				Err(_) => {},
			}
			if row.state == "pending" {
				out.push((row.leaf_id.clone(), worth, "not final yet"));
			} else if row.state == "given" && settling.contains(&row.leaf_id) {
				out.push((row.leaf_id.clone(), worth, "given up in a round of the wallet's own that settles it"));
			}
		}
		Ok(out)
	}

	/// The named coins of `asset`, each a live coin (plain or channel) the
	/// wallet can give up now, with their refresh fees. A named coin a round
	/// must refresh or finalize first is [`Error::SettleFirst`] naming it,
	/// when what each such coin's round brings back ([`Self::arriving_of`])
	/// and the live ones together hold what their whole offboard takes at
	/// least ([`least_whole`], `margin` its output's); any other is refused,
	/// named, as are the named coins when a round would bring back too little
	/// of them, or none of one of them.
	fn named_coins(&self, info: &Value, asset: AssetId, ids: &[String], schedule: &Value, now: u32, margin: u64)
		-> Result<(Vec<OffboardCoin>, u64), Error>
	{
		if ids.is_empty() {
			return Err(Error::Refused("an offboard of named coins names none".into()));
		}
		if ids.len() > super::round::MAX_GIVEN {
			return Err(Error::Refused(format!("an offboard gives up at most {} coins: {} are named", super::round::MAX_GIVEN, ids.len())));
		}
		let mut seen = std::collections::BTreeSet::new();
		if !ids.iter().all(|i| seen.insert(i)) {
			return Err(Error::Refused("an offboard names one coin twice".into()));
		}
		let mut can = self.coins_to_give(asset, super::places::Spend::Pay)?;
		let elsewhere = self.spent_elsewhere()?;
		let planned = self.planned_coins()?;
		let settling = self.settle_asked()?;
		let refused = self.in_refused_rounds()?;
		let mut chosen = vec![];
		let mut first = vec![];
		let mut refresh = 0u64;
		for named in ids {
			// A coin settled first is named by its old id: the coin its
			// refresh made goes in its place.
			let id = &self.successor(named)?.unwrap_or_else(|| named.clone());
			// Given up in a refresh whose round the wallet refused, a channel
			// coin too: no round brings it back, so no settle makes it one to
			// move.
			if let Some(round) = refused.get(id) {
				return Err(Error::Refused(format!("coin {} is given up in a refresh whose round {} the wallet refused: no round brings it \
					back; it is live again once the operator voids that refresh or lets it expire", named, round)));
			}
			if let Some(k) = can.iter().position(|c| &c.row.leaf_id == id) {
				let c = can.swap_remove(k);
				let (record, held) = self.held(&c.row)?;
				let expiry = self.service_expiry(&record, &held)?;
				refresh = refresh.checked_add(refresh_fee(schedule, c.coin.value, expiry, now))
					.ok_or_else(|| Error::Refused("the offboard's refresh fee overflows u64".into()))?;
				chosen.push(OffboardCoin { row: c.row, id: c.coin.id, value: c.coin.value, expiry, channel: false });
				continue;
			}
			let channel = match self.store.coin(id)?.filter(|c| c.asset == asset.to_string()) {
				Some(row) => self.channel_worth(&row)?.map(|worth| (row, worth)),
				None => None,
			};
			if let Some((row, worth)) = channel {
				if elsewhere.contains(id) {
					first.push((id.clone(), worth, "given up by another device of this wallet, in a round that is not final yet"));
					continue;
				}
				if planned.contains(id) {
					return Err(Error::Refused(format!("channel coin {} is held by an offline-refresh plan", named)));
				}
				if self.pay_from.borrow().as_ref().is_some_and(|p| !p.contains(id)) {
					return Err(Error::Refused(format!("coin {} is not among the coins the call pays from", named)));
				}
				if row.state == "pending" {
					if row.expiry != u32::MAX && now as u64 + WalletPolicy::EXIT_DEADLINE as u64 >= row.expiry as u64 {
						return Err(Error::Refused(format!("channel coin {} is past its exit deadline: exit it instead", named)));
					}
					match self.held(&row) {
						Ok((record, held)) => {
							let expiry = self.service_expiry(&record, &held)?;
							if expiry != u32::MAX && now as u64 + WalletPolicy::EXIT_DEADLINE as u64 >= expiry as u64 {
								return Err(Error::Refused(format!("channel coin {} is past its exit deadline: exit it instead", named)));
							}
						},
						Err(e @ Error::Unreachable(_)) => return Err(e),
						Err(_) => {},
					}
					if worth == 0 {
						return Err(Error::Refused(format!("channel coin {} holds 0 on the wallet's side of asset {}", named, asset)));
					}
					first.push((id.clone(), worth, "not final yet"));
					continue;
				}
				if row.state == "given" && settling.contains(id) {
					if worth == 0 {
						return Err(Error::Refused(format!("channel coin {} holds 0 on the wallet's side of asset {}", named, asset)));
					}
					first.push((id.clone(), worth, "given up in a round of the wallet's own that settles it"));
					continue;
				}
				if row.state != "live" {
					return Err(Error::Refused(format!("channel coin {} is {}, not live", named, row.state)));
				}
				if row.expiry != u32::MAX && now as u64 + WalletPolicy::EXIT_DEADLINE as u64 >= row.expiry as u64 {
					return Err(Error::Refused(format!("channel coin {} is past its exit deadline: exit it instead", named)));
				}
				let (record, held) = self.held(&row)?;
				if !held.all_final() {
					return Err(Error::Refused(format!("channel coin {} is not final: {}", named, held.waiting())));
				}
				let expiry = self.service_expiry(&record, &held)?;
				if expiry != u32::MAX && now as u64 + WalletPolicy::EXIT_DEADLINE as u64 >= expiry as u64 {
					return Err(Error::Refused(format!("channel coin {} is past its exit deadline: exit it instead", named)));
				}
				if self.channel_pending(&row.leaf_id)? {
					return Err(Error::Refused(format!("channel coin {} has a state in flight: run channel sync first", named)));
				}
				let synced = match self.channel_sync(&row.leaf_id) {
					Ok(v) => v,
					Err(e @ Error::Unreachable(_)) => return Err(e),
					Err(e) => return Err(Error::Refused(format!("channel coin {}: {}", named, e))),
				};
				if self.channel_pending(&row.leaf_id)? || synced["pending"].as_bool() == Some(true) {
					return Err(Error::Refused(format!("channel coin {} has a state or payment in flight: try again once it settles", named)));
				}
				let owner_share = self.channel_worth(&row)?.expect("a channel");
				if owner_share == 0 {
					return Err(Error::Refused(format!("channel coin {} holds 0 on the wallet's side of asset {}", named, asset)));
				}
				refresh = refresh.checked_add(refresh_fee(schedule, owner_share, expiry, now))
					.ok_or_else(|| Error::Refused("the offboard's refresh fee overflows u64".into()))?;
				chosen.push(OffboardCoin { row, id: held.valid.id, value: owner_share, expiry, channel: true });
				continue;
			}
			let later = self.round_first(info, asset, super::places::Spend::Pay, None, super::pay::Reads::ALL)?;
			if let Some(h) = later.into_iter().find(|(l, ..)| l == id) {
				first.push(h);
				continue;
			}
			return Err(Error::Refused(format!("coin {} is not a live coin of asset {} the wallet can give up now", named, asset)));
		}
		if !first.is_empty() {
			let overflow = || Error::Refused("the named coins' total overflows u64".into());
			let live = chosen.iter().try_fold(0u64, |acc, c| acc.checked_add(c.value)).ok_or_else(overflow)?;
			// Once settled, each is given up again in the offboard, at a
			// refresh fee of at most the full one on what it is named at:
			// what a round makes of it is worth no more, and a coin a round
			// makes is asked the full fee.
			let later = first.iter().try_fold(0u64, |acc, (_, v, _)| acc.checked_add(refresh_fee(schedule, *v, u32::MAX, now)))
				.ok_or_else(overflow)?;
			let refresh_all = refresh.checked_add(later).ok_or_else(overflow)?;
			let min = Self::min_leaf(info, asset)?;
			let need = least_whole(schedule, min, refresh_all, margin).ok_or_else(overflow)?;
			// Each counted at what its round brings back: one no round makes
			// the wallet's to move (its refresh refused, or given up in a
			// participation that brings none of it back) is not counted, and
			// the named coins are not moved whole without it.
			let names: Vec<String> = first.iter().map(|(l, ..)| l.clone()).collect();
			let (arriving, giving) = self.arriving_of(asset, first)?;
			let lost: Vec<&str> = names.iter().filter(|l| !arriving.iter().any(|(a, ..)| a == *l)).map(String::as_str).collect();
			if !lost.is_empty() {
				return Err(Error::Refused(format!("coin(s) {} of asset {} named: no round makes them the wallet's to move as they stand \
					(a refresh of them is refused now, or they are given up in a participation that brings none of them back); nothing \
					was signed", lost.join(", "), asset)));
			}
			let more = arriving.iter().try_fold(0u64, |acc, (_, v, _)| acc.checked_add(*v)).ok_or_else(overflow)?;
			let short = Error::Refused(format!("the named coins of asset {} hold {} the wallet can give up now, and {} more once a round \
				has settled the rest ({}), each at what its round brings back: short of the {} their whole offboard takes at least (the \
				operator's smallest output of {}, refresh {}, offboard {}, unlock margin {}); nothing was signed", asset, live, more,
				names.join(", "), need, min, refresh_all, offboard_fee(schedule, min), margin));
			return Err(self.settle_first_counted(asset, live, need, arriving, giving).unwrap_or(short));
		}
		Ok((chosen, refresh))
	}

	fn offboard_plan(&self, info: &Value, asset: AssetId, of: OffboardOf<'_>, script: &Script, max_fee_ppm: Option<u64>, allow_free: bool)
		-> Result<(Value, Plan), Error>
	{
		let schedule = schedule_of(info, asset);
		let now = self.now()?.to_consensus_u32();
		let amount = match of {
			OffboardOf::Amount(a) => a,
			OffboardOf::Coins(ids) => {
				// The whole of the named coins, less the fee: no change, and
				// no other coin of the wallet's touched.
				let margin = self.offboard_margin(info, asset, script)?;
				let (chosen, refresh) = self.named_coins(info, asset, ids, &schedule, now, margin)?;
				let total = chosen.iter().try_fold(0u64, |acc, c| acc.checked_add(c.value))
					.ok_or_else(|| Error::Refused("the named coins' total overflows u64".into()))?;
				let (amount, fee) = whole_amount(&schedule, total, refresh, margin).ok_or_else(|| Error::Refused(format!("the named coins \
					of asset {} hold {}, no more than the fee of moving them on the chain (refresh {}, offboard {}, unlock margin {})", asset,
					total, refresh, offboard_fee(&schedule, 0), margin)))?;
				Self::at_least_min(info, asset, amount, fee)?;
				let bound = max_fee_ppm.unwrap_or(DEFAULT_MAX_FEE_PPM);
				if !fee_within(fee, amount, bound) {
					return Err(Error::Refused(format!("paying {} of asset {} on the chain costs {}, above the wallet's bound of {} ppm of the \
						amount (raise it with max_fee_ppm)", amount, asset, fee, bound)));
				}
				let q = json!({
					"asset": asset.to_string(), "amount": amount.to_string(), "script": hex(script.as_bytes()),
					"address": self.chain.address(script)?,
					"fee": {"asset": asset.to_string(), "amount": fee.to_string(), "refresh": refresh.to_string(),
						"offboard": offboard_fee(&schedule, amount).to_string(), "unlock_margin": margin.to_string()},
					"gives": chosen.iter().map(|c| c.row.leaf_id.clone()).collect::<Vec<_>>(),
					"change": "0",
				});
				return Ok((q, Plan { coins: chosen, fee, margin, change: 0, amount }));
			},
		};
		if amount == 0 {
			return Err(Error::Refused("an offboard of nothing".into()));
		}
		let min = Self::min_leaf(info, asset)?;
		let margin = self.offboard_margin(info, asset, script)?;
		let offboard = offboard_fee(&schedule, amount).checked_add(margin)
			.ok_or_else(|| Error::Refused("the offboard's fee and unlock margin overflow u64".into()))?;
		let _ = amount.checked_add(offboard)
			.ok_or_else(|| Error::Refused("the offboard's amount and fee overflow u64".into()))?;
		// Plain coins first, then channel coins (their owner share after
		// syncing with the operator), until they hold the amount and the fee,
		// with no change or change of at least the operator's smallest leaf.
		// A coin given up in a refresh that waits is taken back only when live
		// plain and channel coins fall short and `allow_free` permits it.
		let (pick, skipped) = match self.pick_offboard_coins(asset, amount, min, offboard, &schedule, now)? {
			(done @ Select::Done { .. }, skipped) => (done, skipped),
			other => if allow_free && self.free_refreshes(asset)? {
				self.pick_offboard_coins(asset, amount, min, offboard, &schedule, now)?
			} else {
				other
			},
		};
		let (chosen, refresh, fee, change) = match pick {
			Select::Done { chosen, refresh, fee, change } => (chosen, refresh, fee, change),
			Select::TooMany { held, need } => {
				let mut err = Self::too_many_coins(asset, held, need);
				if let Error::Refused(ref mut msg) = err {
					append_skipped(msg, &skipped);
				}
				return Err(err);
			},
			Select::Short { held: total, refresh, need } => {
				// Coins the wallet holds as its own that a participation gives up
				// only once a round has made them final or settled them (arriving
				// past the instant limit, not final yet): said so, naming them, so
				// a program settles them and asks again. The depth limit bars no
				// coin here, a round giving every coin up whatever its depth.
				let mut held = self.round_first(info, asset, super::places::Spend::Pay, None, super::pay::Reads::ALL)?;
				held.extend(self.pending_channels_for_offboard(asset, now)?);
				let mut seen = std::collections::BTreeSet::new();
				held.retain(|(l, ..)| seen.insert(l.clone()));
				if let Some(e) = self.settle_first_of(asset, total, need, held) {
					return Err(e);
				}
				let mut msg = format!("the wallet's live coins of asset {} hold {} and an offboard of {} and its fee need {} \
					(refresh {}, offboard {}), with any change at least the operator's smallest leaf of {}: board or receive more, or pay less",
					asset, total, amount, need, refresh, offboard, min);
				append_skipped(&mut msg, &skipped);
				if let Some(e) = self.short_of_plans(asset, need.saturating_sub(total).max(1), &msg)? {
					return Err(e);
				}
				return Err(Error::Refused(msg));
			},
		};
		let bound = max_fee_ppm.unwrap_or(DEFAULT_MAX_FEE_PPM);
		if !fee_within(fee, amount, bound) {
			return Err(Error::Refused(format!("paying {} of asset {} on the chain costs {}, above the wallet's bound of {} ppm of the \
				amount (raise it with max_fee_ppm)", amount, asset, fee, bound)));
		}
		let q = json!({
			"asset": asset.to_string(), "amount": amount.to_string(), "script": hex(script.as_bytes()),
			"address": self.chain.address(script)?,
			"fee": {"asset": asset.to_string(), "amount": fee.to_string(), "refresh": refresh.to_string(),
				"offboard": offboard_fee(&schedule, amount).to_string(), "unlock_margin": margin.to_string()},
			"gives": chosen.iter().map(|c| c.row.leaf_id.clone()).collect::<Vec<_>>(),
			"change": change.to_string(),
		});
		Ok((q, Plan { coins: chosen, fee, margin, change, amount }))
	}

	/// Pays `amount` of `asset` to `script` on the chain through the next
	/// round (see the [module documentation](self)). The fee is in `asset`; a
	/// `fee_asset` other than it is refused, a participation carrying one
	/// asset. With `shown`, it goes ahead only on the fee, coins, amount and
	/// change the program showed (an [`Self::offboard_quote`]'s `fee`,
	/// `gives`, `amount` and `change`). Answers the offboard, named by its
	/// participation; `sync` completes it, and [`Self::offboards`] says
	/// where it stands. Asked again while it is under way, it is that
	/// offboard (`already`): a second payment of the same amount to the same
	/// address takes a payment id ([`Self::offboard_of`]).
	pub fn offboard(&mut self, asset: AssetId, amount: u64, script: &Script, fee_asset: Option<AssetId>, max_fee_ppm: Option<u64>,
		shown: Option<&Value>) -> Result<Value, Error>
	{
		self.offboard_of(asset, OffboardOf::Amount(amount), script, fee_asset, max_fee_ppm, shown, None)
	}

	/// [`Self::offboard`] of an amount, or of the whole of named coins
	/// ([`OffboardOf::Coins`]): those coins alone are given up, the amount
	/// paid is what they hold less the fee, and there is no change.
	///
	/// `payment_id` ([`check_payment_id`]) names the payment, and is kept
	/// with it. Without one, an offboard of the same asset, amount (or coins)
	/// and address that the wallet has not finished, or read as refused while
	/// the operator holds it all the same, is this one asked again, whatever
	/// payment id it was asked with, and goes on (`already`): the operator is
	/// asked about each such offboard first, and nothing is planned anew while
	/// its answer is not had. With one, only the offboard last asked under
	/// that id is: under way, it goes on (`already`); paid by its round, it is
	/// answered so (`already`) and nothing more is paid; over without paying
	/// (refused, void, expired), it is made anew under the id. An id that
	/// names an offboard of another asset, amount or address, or one asked the
	/// other way (by amount where it was of named coins, or the other way
	/// round), is refused, whatever it stands at. An id the wallet has not
	/// seen is a new payment, paid beside every offboard under way, from coins
	/// none of them gives up.
	#[allow(clippy::too_many_arguments)]
	pub fn offboard_of(&mut self, asset: AssetId, of: OffboardOf<'_>, script: &Script, fee_asset: Option<AssetId>,
		max_fee_ppm: Option<u64>, shown: Option<&Value>, payment_id: Option<&str>) -> Result<Value, Error>
	{
		if let Some(id) = payment_id {
			check_payment_id(id)?;
		}
		if let Some(f) = fee_asset.filter(|f| *f != asset) {
			return Err(Error::Refused(format!("an offboard's fee is paid in the asset it moves, {}, as the round that pays it carries that \
				one asset: asset {} cannot pay it", asset, f)));
		}
		self.witnessed_now()?;
		let info = self.server_info()?;
		let list: Vec<Value> = self.store.meta(OFFBOARDS)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		// Of named coins, the same is one that gives up those coins (each as
		// the wallet holds it now: [`Self::successor`]).
		let named_now: Vec<String> = match of {
			OffboardOf::Coins(ids) => ids.iter().map(|i| self.successor(i).map(|s| s.unwrap_or_else(|| i.clone()))).collect::<Result<_, _>>()?,
			OffboardOf::Amount(_) => vec![],
		};
		match payment_id {
			// The same offboard asked again (same asset, amount and address)
			// while the first is still the wallet's to finish, or read as
			// refused while the operator holds it all the same: it goes on,
			// whatever id the first was asked with, so that an unnamed retry
			// never pays twice, whatever coins and change it would be planned
			// from now. Each such offboard is asked after before anything is
			// planned; an answer not had stops the offboard here.
			None => for e in list.iter().rev() {
				let pid = e["offboard"].as_str().unwrap_or("");
				let open = self.store.participation_state(pid)?.is_some_and(|s| maybe_held(&s));
				if e["at"].is_null() && open && self.same_offboard(e, asset, of, script, &named_now)? {
					if let Some(mut v) = self.offboard_under_way(pid)? {
						if let Some(n) = v["note"].as_str() {
							v["note"] = json!(format!("{}; another payment of the same amount to the same address, while this one is \
								under way, takes a payment id of its own", n));
						}
						return Ok(v);
					}
				}
			},
			// The offboard last asked under this id, and no other.
			Some(id) => if let Some(e) = list.iter().rev().find(|e| e["payment_id"].as_str() == Some(id)) {
				let pid = e["offboard"].as_str().unwrap_or("").to_string();
				// Of another asset, amount (or coins) or address, or asked the
				// other way (an amount, which may make change, or the whole of
				// named coins), it pays out otherwise: another payment.
				let asked = self.asked_of(e)?;
				if asked.is_some_and(|k| k != of.kind()) || !self.same_offboard(e, asset, of, script, &named_now)? {
					let how = match asked {
						Some("coins") => ", asked of named coins",
						Some(_) => ", asked by amount",
						None => "",
					};
					return Err(Error::Refused(format!("payment id {} names offboard {} already, of {} of asset {} to script {}{}: another \
						payment takes a payment id of its own", id, pid, e["amount"].as_str().unwrap_or("?"), e["asset"].as_str().unwrap_or("?"),
						e["script"].as_str().unwrap_or("?"), how)));
				}
				let state = self.store.participation_state(&pid)?.unwrap_or_default();
				if !e["at"].is_null() || state == "released" {
					return self.offboard_paid(&pid, e);
				}
				// Under way, or refused as the wallet read the operator's answer:
				// it goes on while the operator holds it.
				if maybe_held(&state) {
					if let Some(v) = self.offboard_under_way(&pid)? {
						return Ok(v);
					}
				}
				// Over, and the operator holds none of it: nothing was paid, and
				// it is made anew under the same id.
			},
		}
		let allow_free = shown.is_none_or(|s| s["takes_back"].as_array().is_some_and(|a| !a.is_empty()));
		let mut replans = 0;
		let (quote, plan, wanted, wanted_json, fees, not_before) = 'plan: loop {
			let (quote, plan) = self.offboard_plan(&info, asset, of, script, max_fee_ppm, allow_free)?;
			if let Some(s) = shown {
				for k in ["fee", "gives", "amount", "change"] {
					if s[k] != quote[k] {
						return Err(Error::Refused(format!("the offboard's {} changed since it was shown: it is now {}", k, quote[k])));
					}
				}
			}
			let mut wanted = vec![Wanted::Offboard { asset, value: plan.amount, script: script.clone() }];
			let mut wanted_json = vec![json!({"offboard": {"asset": asset.to_string(), "value": plan.amount.to_string(),
				"script": hex(script.as_bytes()), "margin": plan.margin.to_string()}})];
			if plan.change > 0 {
				let (w, entry) = self.change_wanted(&info, asset, plan.change, "offboard change")?;
				wanted.push(w);
				wanted_json.push(entry);
			}
			let fees = vec![(asset, plan.fee)];
			let ids: Vec<LeafId> = plan.coins.iter().map(|c| c.id).collect();
			// The same coins, address and amount make the same participation as
			// an earlier offboard. One the operator still holds is that offboard,
			// under way: it goes on, its coins given up again. One the operator
			// does not hold (refused, void, never received) is over: this one is
			// made apart from it by a date it may run from, now.
			let mut not_before = None;
			loop {
				let pid = hex(&participation_id(&self.genesis, &self.operator, &ids, &wanted, &fees, not_before));
				if self.store.participation_state(&pid)?.is_none() {
					break 'plan (quote, plan, wanted, wanted_json, fees, not_before);
				}
				if not_before.is_none() {
					if let Some(v) = self.offboard_under_way(&pid)? {
						let theirs = list.iter().find(|e| e["offboard"] == json!(pid)).and_then(|e| e["payment_id"].as_str());
						if payment_id.is_none() || theirs == payment_id {
							return Ok(v);
						}
						// Another payment's, which the operator holds: its coins
						// are given up to it again, and this payment is planned
						// anew from the coins left.
						replans += 1;
						if replans > REPLANS {
							return Err(Error::Refused(format!("the coins chosen for payment id {} were given up to other payments the \
								operator holds, {} times: ask again", payment_id.unwrap_or(""), replans)));
						}
						continue 'plan;
					}
				}
				let t = not_before.map_or(self.now()?.to_consensus_u32(), |t: MedianTime| t.to_consensus_u32() + 1);
				not_before = Some(MedianTime::from_consensus(t).map_err(|e| Error::Refused(e.to_string()))?);
			}
		};
		let amount = plan.amount;
		let ids: Vec<LeafId> = plan.coins.iter().map(|c| c.id).collect();
		let given: Vec<String> = plan.coins.iter().map(|c| c.row.leaf_id.clone()).collect();
		let id = participation_id(&self.genesis, &self.operator, &ids, &wanted, &fees, not_before);
		let mut inputs = vec![];
		for c in &plan.coins {
			let k = self.coin_key(&c.row.owner_nonce)?;
			inputs.push(json!({"leaf_id": c.row.leaf_id, "attestation": hex(sign(&k, &id).as_ref())}));
		}
		let mut outputs = vec![];
		for w in &wanted {
			let mut j = w.json();
			if let Wanted::Leaf { owner_nonce, .. } = w {
				let k = self.keys.leaf(owner_nonce)?;
				j["leaf"]["key_proof"] = json!(hex(sign(&k, &key_proof_digest(&id)).as_ref()));
				let (mailbox, proof) = self.binding(&k)?;
				j["leaf"]["mailbox"] = json!(mailbox);
				j["leaf"]["mailbox_proof"] = json!(proof);
			}
			outputs.push(j);
		}
		let mut body = json!({"inputs": inputs, "outputs": outputs,
			"fees": fees.iter().map(|(a, v)| json!({"asset": a.to_string(), "amount": v.to_string()})).collect::<Vec<_>>()});
		if let Some(t) = not_before {
			body["not_before"] = json!(t.to_consensus_u32());
		}
		let pid = hex(&id);
		let mut entry = json!({"offboard": pid, "asset": asset.to_string(), "amount": amount.to_string(), "script": hex(script.as_bytes()),
			"of": of.kind()});
		if let Some(id) = payment_id {
			entry["payment_id"] = json!(id);
		}
		self.store.atomically(|s| {
			s.put_participation(&pid, &body.to_string(), &serde_json::to_string(&given).expect("strings"),
				&Value::Array(wanted_json.clone()).to_string())?;
			for l in &given {
				s.set_coin_state(l, "given", &format!("offboard {}", pid))?;
			}
			let mut list: Vec<Value> = s.meta(OFFBOARDS)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
			list.push(entry.clone());
			s.set_meta(OFFBOARDS, &Value::Array(list).to_string())
		})?;
		let answer = self.submit_participation_body(&pid, &body, &given)?;
		// When the round that pays it is due: within the operator's interval
		// between rounds while participations wait, when it publishes one.
		let within = info["fills"]["round_interval_seconds"].as_u64().filter(|s| *s > 0);
		let mut out = json!({"offboard": pid, "state": answer["state"], "asset": asset.to_string(), "amount": amount.to_string(),
			"address": quote["address"], "script": quote["script"], "fee": quote["fee"], "gives": given,
			"change": plan.change.to_string(), "round_within_seconds": within,
			"note": self.spelling.say("asked: once the operator's round pays the offboard and is final, {sync} hands over the forfeits; \
				the operator then pays the address on the chain. {offboards} says where it stands")});
		if let Some(id) = payment_id {
			out["payment_id"] = json!(id);
		}
		Ok(out)
	}

	/// Whether offboard `e`, as the wallet recorded it, pays `asset` to
	/// `script`, of `of`: the same amount, or the same coins, `named_now`
	/// being the named coins as the wallet holds them now.
	fn same_offboard(&self, e: &Value, asset: AssetId, of: OffboardOf<'_>, script: &Script, named_now: &[String]) -> Result<bool, Error> {
		if e["asset"] != json!(asset.to_string()) || e["script"] != json!(hex(script.as_bytes())) {
			return Ok(false);
		}
		Ok(match of {
			OffboardOf::Amount(amount) => e["amount"] == json!(amount.to_string()),
			OffboardOf::Coins(_) => {
				let pid = e["offboard"].as_str().unwrap_or("");
				self.store.participation(pid)?.and_then(|p| serde_json::from_str::<Vec<String>>(&p.2).ok())
					.is_some_and(|mut g| { let mut n = named_now.to_vec(); g.sort(); n.sort(); g == n })
			},
		})
	}

	/// How offboard `e` was asked ([`OffboardOf::kind`]), as its record
	/// keeps it (`of`). A record from before it was kept has none: one whose
	/// participation brings change back was by amount all the same (an
	/// offboard of named coins has none), and of another nothing is known
	/// (`None`), so that it is taken as either, as it was.
	fn asked_of(&self, e: &Value) -> Result<Option<&'static str>, Error> {
		match e["of"].as_str() {
			Some("amount") => return Ok(Some("amount")),
			Some("coins") => return Ok(Some("coins")),
			_ => {},
		}
		let pid = e["offboard"].as_str().unwrap_or("");
		let change = self.store.participation(pid)?.and_then(|p| serde_json::from_str::<Vec<Value>>(&p.3).ok())
			.is_some_and(|wanted| wanted.iter().any(|w| w.get("offboard").is_none()));
		Ok(change.then_some("amount"))
	}

	/// Offboard `pid`, recorded as `e`, asked again under its payment id
	/// once its round paid it (released, its output recorded or still to
	/// be): answered as made, and nothing more is paid.
	fn offboard_paid(&self, pid: &str, e: &Value) -> Result<Value, Error> {
		let given: Vec<String> = self.store.participation(pid)?.and_then(|p| serde_json::from_str(&p.2).ok()).unwrap_or_default();
		let mut v = json!({"offboard": pid, "state": "released", "asset": e["asset"], "amount": e["amount"], "script": e["script"],
			"gives": given, "already": true, "payment_id": e["payment_id"],
			"note": self.spelling.say("this payment was made already: its round paid it, and nothing more is paid. {offboards} says \
				where it stands")});
		// The round's output, once `sync` recorded it.
		if let Some(at) = e["at"].as_str() {
			v["output"] = json!(at);
		}
		Ok(v)
	}

	/// The offboard the wallet recorded as participation `pid`, gone on with
	/// when the operator holds it or takes it now: one the operator never
	/// answered is posted again as it stands (the operator takes a
	/// participation it holds already as that one, answering where it
	/// stands); another is asked after. Its coins are given up to it again
	/// and the wallet's record follows the operator's, and it is answered as
	/// under way. `None` when the operator neither holds nor takes it: it is
	/// over, its coins the wallet's.
	fn offboard_under_way(&mut self, pid: &str) -> Result<Option<Value>, Error> {
		let Some((_, body, given, _, state, _, _)) = self.store.participation(pid)? else { return Ok(None) };
		let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
		let st = if state == "submitting" {
			let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
			match self.submit_participation_body(pid, &body, &given) {
				Ok(a) => a,
				// Refused: its coins are the wallet's again.
				Err(Error::Server { .. }) => return Ok(None),
				Err(e) => return Err(e),
			}
		} else {
			match self.server.post("participation_status", &json!({"participation_id": pid})) {
				Ok(st) => st,
				Err(Error::Server { code, .. }) if code == "unknown_participation" => return Ok(None),
				Err(e) => return Err(e),
			}
		};
		let now = st["state"].as_str().unwrap_or("").to_string();
		if !matches!(now.as_str(), "pending" | "issued" | "forfeiting" | "released") {
			return Ok(None);
		}
		let local = match now.as_str() {
			// The wallet hands over its forfeits and takes the release on
			// its next sync, from the record of an issued participation.
			"forfeiting" | "released" => "issued",
			s => s,
		};
		self.store.atomically(|s| {
			s.set_participation(pid, local, None, None)?;
			for l in &given {
				s.set_coin_state(l, "given", &format!("offboard {}", pid))?;
			}
			Ok(())
		})?;
		let list: Vec<Value> = self.store.meta(OFFBOARDS)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let e = list.iter().find(|e| e["offboard"] == json!(pid)).cloned().unwrap_or(Value::Null);
		let mut v = json!({"offboard": pid, "state": now, "asset": e["asset"], "amount": e["amount"], "script": e["script"],
			"gives": given, "already": true,
			"note": self.spelling.say("this payment is already under way: the operator holds it, and {sync} completes it. \
				{offboards} says where it stands")});
		if let Some(id) = e["payment_id"].as_str() {
			v["payment_id"] = json!(id);
		}
		Ok(Some(v))
	}

	/// Every offboard (an order placed on the chain is one) whose forfeits
	/// the wallet handed over and whose preimage it does not hold, with when
	/// its coins must go home. Counted from the median time a relative lock on
	/// the round's outputs counts from, as the operator's reclaim is.
	///
	/// Found from the coins still given up under a forfeit the wallet signed,
	/// not from what the operator says of the participation: one it calls void
	/// or expired leaves its coins under forfeits for a round that can still
	/// confirm ([`Self::give_back`]). An offboard is over only once its
	/// participation is released, its preimage in hand; once none of its coins
	/// is given up any more, each exited or the wallet's again; or once its
	/// round can never return to the chain.
	pub(crate) fn offboard_waits(&self) -> Result<Vec<OffboardWait>, Error> {
		let mut out = vec![];
		let mut pids = BTreeSet::new();
		for state in ["given", "forfeited", "exiting"] {
			for l in self.store.coin_ids_in(state)? {
				pids.extend(self.store.forfeits_of(&l)?.into_iter().map(|f| f.participation));
			}
		}
		for pid in pids {
			let Some((_, _, given, _, state, _, _)) = self.store.participation(&pid)? else { continue };
			if state == "released" {
				continue;
			}
			let Some(news) = self.store.participation_news(&pid)?.filter(|n| n.contains("\"offboards\"")) else { continue };
			let news: Value = serde_json::from_str(&news).map_err(|e| Error::Store(e.to_string()))?;
			let offboards = news["offboards"].as_array().cloned().unwrap_or_default();
			let Some(reclaim) = offboards.iter().filter_map(|o| o["reclaim_units"].as_u64()).min() else { continue };
			let round = Txid::from_str(news["round"].as_str().unwrap_or("")).map_err(|e| Error::Store(e.to_string()))?;
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			let mut signed = None;
			let mut refund = 0u64;
			let (mut coins, mut answered, mut open) = (vec![], false, false);
			for l in &given {
				let mut under = false;
				for f in self.store.forfeits_of(l)?.into_iter().filter(|f| f.participation == pid && f.round == round.to_string()) {
					refund = refund.max(f.refund_units as u64 * 512);
					signed = Some(f);
					under = true;
				}
				match self.store.coin(l)?.map(|c| c.state).as_deref() {
					// One whose exit the operator answered with its forfeit
					// is not exited again: its forfeit is followed.
					Some("given" | "forfeited") if under => {
						open = true;
						if self.store.exit(l)?.is_some() { answered = true } else { coins.push(l.clone()) }
					},
					Some("exiting") if under => open = true,
					_ => {},
				}
			}
			let Some(signed) = signed.filter(|_| open) else { continue };
			let unlock_hash = unhex32(&signed.unlock_hash)?;
			// A participation an earlier version of the wallet, or a restore,
			// left without them: what its reclaim leaves by the longest exit
			// delay the wallet takes, waited for from its round.
			let slack = news["offboard_slack"].as_u64().unwrap_or_else(|| (reclaim * 512)
				.saturating_sub(Self::delay(self.cfg.max_exit_delay_units).seconds() + refund + super::round::OFFBOARD_UNROLL_SECONDS));
			let slack = slack.min(u32::MAX as u64) as u32;
			let handed_at = news["offboard_handed_at"].as_u64().unwrap_or(0).min(u32::MAX as u64) as u32;
			let started = self.chain.coin_time(&round)?;
			// A node that cannot say so leaves the offboard standing.
			if started.is_none() && self.round_gone(&signed).unwrap_or(false) {
				continue;
			}
			let is_final = started.is_some() && self.chain.finality(&round)?.is_final();
			let (due, by) = match started {
				Some(t) => {
					let (due, by) = offboard_home_dates(t, handed_at, slack, is_final);
					(Some(due), Some(by))
				},
				None => (None, None),
			};
			let vouts = offboards.iter().filter_map(|o| o["vout"].as_u64()).map(|v| v as u32).collect();
			out.push(OffboardWait { participation: pid, round, vouts, unlock_hash, slack, given, coins, answered, due, by });
		}
		Ok(out)
	}

	/// The coins given up for an offboard whose preimage is overdue at `now`,
	/// each with its participation and the date it was due home; with `late`,
	/// only those past the last date that leaves their way back whole.
	pub(crate) fn offboards_overdue(&self, now: u32, late: bool) -> Result<BTreeMap<String, (String, u32)>, Error> {
		let mut out = BTreeMap::new();
		for w in self.offboard_waits()? {
			if let Some(at) = if late { w.by } else { w.due }.filter(|at| now >= *at) {
				out.extend(w.coins.into_iter().map(|l| (l, (w.participation.clone(), at))));
			}
		}
		Ok(out)
	}

	/// [`Self::offboards_overdue`], once each offboard whose output the chain
	/// shows unlocked is completed with the preimage its unlock published:
	/// it paid, and its coins do not go home. What it completed comes first.
	pub(crate) fn offboards_to_bring_home(&mut self, now: u32, late: bool) -> Result<(Vec<Value>, BTreeMap<String, (String, u32)>), Error> {
		let mut overdue = self.offboards_overdue(now, late)?;
		let mut out = vec![];
		if overdue.is_empty() {
			return Ok((out, overdue));
		}
		for w in self.offboard_waits()? {
			if !w.coins.iter().any(|l| overdue.contains_key(l)) {
				continue;
			}
			// What the chain cannot show now stops no coin's way home.
			// Require EVERY offboard output of the participation to be unlocked
			// with a preimage opening `unlock_hash` before settling the coins
			// given up.
			let Some(preimage) = self.all_unlocked_with(&w.round, &w.vouts, &w.unlock_hash, false).unwrap_or(None) else { continue };
			overdue.retain(|_, (pid, _)| *pid != w.participation);
			out.push(match self.finish(&w.participation, preimage, "settled") {
				Ok(super::round::Finish::Settled(kept)) => {
					self.send_releases(&w.participation)?;
					json!({"participation": w.participation, "state": "released", "new_leaves": kept,
						"note": "the offboard's output is unlocked on the chain: the preimage taken from its unlock"})
				},
				Ok(super::round::Finish::Deferred { round, finality }) => json!({"participation": w.participation, "state": "forfeiting",
					"round": round, "note": format!("the offboard's output is unlocked, and its round is {}: the wallet waits for finality \
						before settling", finality)}),
				Err(e) => json!({"participation": w.participation, "error": e.to_string()}),
			});
		}
		Ok((out, overdue))
	}

	/// The preimage of `unlock_hash`, when one of `round`'s outputs `vouts` is
	/// spent by an unlock, which publishes it; `None` while they are unspent,
	/// or spent by the operator's reclaim.
	pub(crate) fn unlocked_with(&self, round: &Txid, vouts: &[u32], unlock_hash: &[u8; 32]) -> Result<Option<[u8; 32]>, Error> {
		for vout in vouts {
			let at = OutPoint::new(*round, *vout);
			if self.chain.unspent(&at)? {
				continue;
			}
			let from = self.chain.finality(round)?.height().unwrap_or(0);
			let Some((spender, _)) = self.chain.spender(&at, from)? else { continue };
			let preimage = spender.input.iter().filter(|i| i.previous_output == at)
				.find_map(|i| arca_covenant::witness::find_preimage(&i.witness.script_witness, unlock_hash));
			if preimage.is_some() {
				return Ok(preimage);
			}
		}
		Ok(None)
	}

	/// The preimage of `unlock_hash` when EVERY output of `round` in `vouts`
	/// is spent by an unlock publishing a preimage that opens `unlock_hash`
	/// (and, when `require_final` is true, every spending transaction is final
	/// on the chain). Returns `None` if `vouts` is empty or any output is
	/// unspent, reclaimed, or not yet final.
	pub(crate) fn all_unlocked_with(&self, round: &Txid, vouts: &[u32], unlock_hash: &[u8; 32], require_final: bool)
		-> Result<Option<[u8; 32]>, Error>
	{
		if vouts.is_empty() {
			return Ok(None);
		}
		let from = self.chain.finality(round)?.height().unwrap_or(0);
		let mut found = None;
		for vout in vouts {
			let at = OutPoint::new(*round, *vout);
			if self.chain.unspent(&at)? {
				return Ok(None);
			}
			let Some((spender, _)) = self.chain.spender(&at, from)? else { return Ok(None) };
			let Some(preimage) = spender.input.iter().filter(|i| i.previous_output == at)
				.find_map(|i| arca_covenant::witness::find_preimage(&i.witness.script_witness, unlock_hash)) else
			{
				return Ok(None);
			};
			if require_final && !self.chain.finality(&spender.txid())?.is_final() {
				return Ok(None);
			}
			found = Some(preimage);
		}
		Ok(found)
	}

	/// Ensures `OFFBOARDS` has an entry for every restored offboard output of
	/// participation `pid` (updating `at`/`reclaim_units`/`unlock_after` when
	/// missing), so `progress_offboards` can unlock any still-unspent output
	/// once the wallet holds the preimage.
	pub(crate) fn ensure_offboard_entry(&self, pid: &str, asset: AssetId, amount: u64, script: &Script, round: Option<&str>,
		vout: Option<u32>, reclaim_units: Option<u16>, now: u32, released: bool) -> Result<(), Error>
	{
		let mut list: Vec<Value> = self.store.meta(OFFBOARDS)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let at_str = match (round, vout) {
			(Some(r), Some(v)) => Some(format!("{}:{}", r, v)),
			_ => None,
		};
		if let Some(existing) = list.iter_mut().find(|e| {
			e["offboard"].as_str() == Some(pid)
				&& (at_str.is_none() || e["at"].is_null() || e["at"].as_str() == at_str.as_deref())
		}) {
			let mut changed = false;
			if released && existing["at"].is_null() {
				if let Some(at) = &at_str {
					existing["at"] = json!(at);
					if let Some(u) = reclaim_units {
						existing["reclaim_units"] = json!(u);
					}
					existing["unlock_after"] = json!(now.saturating_add(UNLOCK_GRACE_SECONDS));
					changed = true;
				}
			}
			if changed {
				self.store.set_meta(OFFBOARDS, &Value::Array(list).to_string())?;
			}
			return Ok(());
		}
		let mut entry = json!({
			"offboard": pid,
			"asset": asset.to_string(),
			"amount": amount.to_string(),
			"script": hex(script.as_bytes()),
			"of": "amount",
		});
		if released {
			if let Some(at) = &at_str {
				entry["at"] = json!(at);
				if let Some(u) = reclaim_units {
					entry["reclaim_units"] = json!(u);
				}
				entry["unlock_after"] = json!(now.saturating_add(UNLOCK_GRACE_SECONDS));
			}
		}
		list.push(entry);
		self.store.set_meta(OFFBOARDS, &Value::Array(list).to_string())?;
		Ok(())
	}

	/// Moves each offboard on as far as `sync` takes it: once its
	/// participation is released, the round's offboard output is recorded;
	/// once the wallet has held the preimage for [`UNLOCK_GRACE_SECONDS`] and
	/// the operator has not unlocked the output, the wallet unlocks it
	/// itself, its margin paying the fee where that pays the node's floor,
	/// and a fee coin of the wallet's where it does not.
	pub(crate) fn progress_offboards(&mut self) -> Result<Vec<Value>, Error> {
		let mut list: Vec<Value> = self.store.meta(OFFBOARDS)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		if list.is_empty() {
			return Ok(vec![]);
		}
		let now = self.now()?.to_consensus_u32();
		let mut out = vec![];
		let mut changed = false;
		for e in list.iter_mut() {
			let id = e["offboard"].as_str().unwrap_or("").to_string();
			let Some((_, _, _, _, state, preimage, _)) = self.store.participation(&id)? else { continue };
			let Some(at) = e["at"].as_str().map(str::to_string) else {
				if state == "released" {
					let news: Value = serde_json::from_str(&self.store.participation_news(&id)?.unwrap_or_default())
						.map_err(|e| Error::Store(e.to_string()))?;
					let off = &news["offboards"][0];
					if let (Some(round), Some(vout)) = (news["round"].as_str(), off["vout"].as_u64()) {
						e["at"] = json!(format!("{}:{}", round, vout));
						e["reclaim_units"] = off["reclaim_units"].clone();
						e["unlock_after"] = json!(now.saturating_add(UNLOCK_GRACE_SECONDS));
						changed = true;
						out.push(json!({"offboard": id, "state": "unlocking", "output": e["at"]}));
					}
				}
				continue;
			};
			let off = parse_outpoint(&at)?;
			if !self.chain.unspent(&off)? || e["unlock_after"].as_u64().is_some_and(|t| (now as u64) < t) {
				continue;
			}
			// The operator has not unlocked it: the wallet does, with the
			// preimage it holds.
			let Some(pre) = preimage.as_deref() else { continue };
			match self.unlock_offboard(e, &off, &unhex32(pre)?) {
				Ok(txid) => out.push(json!({"offboard": id, "unlocked": txid.to_string(),
					"note": "the operator had not unlocked the offboard: the wallet did, with the preimage it holds"})),
				Err(err) => out.push(json!({"offboard": id, "unlock": err.to_string()})),
			}
		}
		if changed {
			self.store.set_meta(OFFBOARDS, &Value::Array(list).to_string())?;
		}
		Ok(out)
	}

	/// The unlock of offboard `e`'s output at `off` into its address: its
	/// margin the fee where that pays the node's floor, unchanged; where it
	/// does not (the node takes no fee in the asset now, so the output holds
	/// no margin, or the floor has risen past it), with a fee coin of the
	/// wallet's, in an asset the node takes ([`Self::with_fee`]). The wallet
	/// holds the preimage and waits for nobody: an operator whose watcher
	/// left the output locked could reclaim it once its delay has passed.
	fn unlock_offboard(&self, e: &Value, off: &OutPoint, preimage: &[u8; 32]) -> Result<Txid, Error> {
		let asset = AssetId::from_str(e["asset"].as_str().unwrap_or("")).map_err(|err| Error::Store(err.to_string()))?;
		let amount: u64 = e["amount"].as_str().unwrap_or("").parse().map_err(|_| Error::Store("an offboard's amount".into()))?;
		let script = Script::from(unhex(e["script"].as_str().unwrap_or(""))?);
		let tx = self.chain.transaction(&off.txid)?.ok_or_else(|| Error::Node(format!("the node does not have round {}", off.txid)))?;
		let held = tx.output.get(off.vout as usize).and_then(|o| o.value.explicit())
			.ok_or_else(|| Error::Refused(format!("round {} has no explicit output {}", off.txid, off.vout)))?;
		let policy = OffboardPolicy {
			unlock_hash: sha256::Hash::hash(preimage).to_byte_array(),
			destination: ExplicitOutput::new(asset, amount, script), operator: self.operator,
			reclaim_delay: RelativeTime::from_units(e["reclaim_units"].as_u64().unwrap_or(0) as u16)
				.map_err(|err| Error::Refused(err.to_string()))?,
		};
		let mut payer = Payer::new(None);
		payer.moved = Some(asset);
		let u = self.with_fee(&mut payer, &|src| policy.unlock_tx(*off, held, preimage, src).map_err(|err| Error::Refused(err.to_string())))?;
		self.chain.broadcast(&u.tx)
	}

	/// Every offboard the wallet asked for, and where it stands, read from
	/// the chain: `waiting` for the operator's round, `in_round` until `sync`
	/// hands over its forfeits, `unlocking` until the round's output is paid
	/// to the address, `paid` (the unlock's txid and whether it is final),
	/// `reclaimed` (the operator took the output back after its delay), or
	/// `not_made` (the participation ended without a round: the coins are the
	/// wallet's again). Each carries the `payment_id` it was asked with, if
	/// any.
	pub fn offboards(&self) -> Result<Value, Error> {
		let list: Vec<Value> = self.store.meta(OFFBOARDS)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let mut out = vec![];
		for e in &list {
			let id = e["offboard"].as_str().unwrap_or("");
			let state = self.store.participation_state(id)?.unwrap_or_else(|| "unknown".into());
			let script = Script::from(unhex(e["script"].as_str().unwrap_or(""))?);
			let mut v = json!({"offboard": id, "asset": e["asset"], "amount": e["amount"], "address": self.chain.address(&script)?,
				"script": e["script"]});
			if let Some(p) = e["payment_id"].as_str() {
				v["payment_id"] = json!(p);
			}
			match e["at"].as_str() {
				None => {
					v["state"] = json!(match state.as_str() {
						"submitting" | "pending" => "waiting",
						"issued" | "forfeiting" => "in_round",
						"released" => "unlocking",
						_ => "not_made",
					});
				},
				Some(at) => {
					let off = parse_outpoint(at)?;
					v["output"] = json!(at);
					let from = self.chain.finality(&off.txid)?.height().unwrap_or(0).saturating_sub(1);
					match self.chain.spender(&off, from)? {
						None => v["state"] = json!("unlocking"),
						Some((tx, _)) => {
							let i = tx.input.iter().position(|x| x.previous_output == off).unwrap_or(0);
							let paid = tx.output.get(i).and_then(ExplicitOutput::from_txout)
								.is_some_and(|o| o.script_pubkey == script && Some(o.value) == e["amount"].as_str().and_then(|a| a.parse().ok()));
							v["state"] = json!(if paid { "paid" } else { "reclaimed" });
							v["txid"] = json!(tx.txid().to_string());
							// The unlock pays the address at the input's own index.
							if paid {
								v["vout"] = json!(i);
							}
							v["final"] = json!(self.chain.finality(&tx.txid())?.is_final());
						},
					}
				},
			}
			out.push(v);
		}
		Ok(Value::Array(out))
	}
}

#[cfg(test)]
mod test {
	use std::collections::HashMap;
	use std::io::{BufRead, BufReader, Read, Write};
	use std::net::TcpListener;
	use std::sync::atomic::{AtomicUsize, Ordering};
	use std::sync::{Arc, Mutex};

	use elements::hashes::Hash;
	use elements::secp256k1_zkp::{Keypair, Secp256k1};
	use elements::{Block, BlockHash, BlockHeader, LockTime, Script, Transaction, TxIn, TxMerkleNode};

	use arca_covenant::channel::{ChannelPolicy, State};
	use arca_covenant::forfeit::ConnectorPolicy;
	use arca_covenant::sign::sign_digest;
	use arca_covenant::spend::FeeSource;
	use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
	use arca_covenant::{BoardRecord, Chain, Channel, ClockSchedule, CoinRecord, MedianTime, RelativeTime, Template, WalletPolicy};

	use super::*;
	use super::super::keys::Keys;
	use super::super::store::{CoinRow, Store};
	use super::super::tower::{DEFAULT_TOWER_DEPOSIT_FEE_CAP, DEFAULT_TOWER_PASS_FEE_CAP};

	const TEST_NOW: u32 = 1_800_000_000;
	const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

	fn offboard_test_script() -> Script {
		// P2WPKH scriptpubkey (22 bytes).
		let mut b = vec![0x00, 0x14];
		b.extend_from_slice(&[0x42; 20]);
		Script::from(b)
	}

	fn make_merkle(list: &[Transaction]) -> TxMerkleNode {
		let mut level: Vec<[u8; 32]> = list.iter().map(|t| t.txid().to_byte_array()).collect();
		while level.len() > 1 {
			if level.len() % 2 == 1 {
				level.push(*level.last().unwrap());
			}
			level = level.chunks(2).map(|p| {
				let mut b = [0u8; 64];
				b[..32].copy_from_slice(&p[0]);
				b[32..].copy_from_slice(&p[1]);
				elements::hashes::sha256d::Hash::hash(&b).to_byte_array()
			}).collect();
		}
		level.first().copied().map(TxMerkleNode::from_byte_array).unwrap_or_else(TxMerkleNode::all_zeros)
	}

	fn genesis_block() -> Block {
		let genesis_tx = Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![TxIn::default()], output: vec![] };
		Block {
			header: BlockHeader {
				version: 0x20000000, prev_blockhash: BlockHash::all_zeros(),
				merkle_root: make_merkle(std::slice::from_ref(&genesis_tx)),
				time: TEST_NOW - 1_000, height: 0, ext: Default::default(),
				bitcoin_anchor: Some((0, BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: vec![genesis_tx],
		}
	}

	/// Mock Sequentia node: `final_txs` sit in certified block 1; `unfinal_txs`
	/// sit in the mempool (not in a block, so `all_final()` is false).
	fn mock_offboard_node(final_txs: Vec<Transaction>, unfinal_txs: Vec<Transaction>, asset: AssetId) -> (String, BlockHash) {
		mock_moving_node(final_txs, unfinal_txs, asset, None)
	}

	/// What a test moves of a mock node while it runs.
	struct Moving {
		/// The tip's median time.
		now: std::sync::atomic::AtomicU32,
		/// The transactions broadcast to it: its mempool.
		sent: Mutex<Vec<Transaction>>,
	}

	/// [`mock_offboard_node`]; with `moving`, one whose time a test sets, that
	/// takes what is broadcast to it into its mempool and answers which
	/// outputs are unspent from what it holds.
	fn mock_moving_node(final_txs: Vec<Transaction>, unfinal_txs: Vec<Transaction>, asset: AssetId, moving: Option<Arc<Moving>>)
		-> (String, BlockHash)
	{
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let genesis = genesis_block();
		let genesis_hash = genesis.header.block_hash();
		let genesis_hash_str = genesis_hash.to_string();
		let genesis_hex = hex(&elements::encode::serialize(&genesis));
		let genesis_hdr_hex = hex(&elements::encode::serialize(&genesis.header));

		let block1_txs = if final_txs.is_empty() {
			vec![Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![TxIn::default()], output: vec![] }]
		} else {
			final_txs.clone()
		};
		let mut block1 = Block {
			header: BlockHeader {
				version: 0x20000000, prev_blockhash: genesis_hash, merkle_root: make_merkle(&block1_txs),
				time: TEST_NOW, height: 1, ext: Default::default(),
				bitcoin_anchor: Some((0, BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: block1_txs,
		};
		super::super::chain::commit_block_witnesses(&mut block1);
		let block1_hash = block1.header.block_hash().to_string();
		let block1_hex = hex(&elements::encode::serialize(&block1));
		let block1_hdr_hex = hex(&elements::encode::serialize(&block1.header));

		let final_map: HashMap<String, String> = final_txs.iter()
			.map(|t| (t.txid().to_string(), hex(&elements::encode::serialize(t)))).collect();
		let unfinal_map: HashMap<String, String> = unfinal_txs.iter()
			.map(|t| (t.txid().to_string(), hex(&elements::encode::serialize(t)))).collect();
		let mempool_ids: Vec<String> = unfinal_txs.iter().map(|t| t.txid().to_string()).collect();

		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				if let Some(m) = &moving {
					let mut sent = m.sent.lock().unwrap();
					let spent = |op: &OutPoint, sent: &[Transaction]| sent.iter().any(|t| t.input.iter().any(|i| i.previous_output == *op));
					let result = match method {
						"sendrawtransaction" => {
							let tx: Transaction = elements::encode::deserialize(&unhex(call["params"][0].as_str().unwrap()).unwrap()).unwrap();
							let txid = tx.txid().to_string();
							sent.push(tx);
							Some(json!(txid))
						},
						"getrawmempool" => Some(json!(sent.iter().map(|t| t.txid().to_string()).collect::<Vec<_>>())),
						"getrawtransaction" => sent.iter().find(|t| Some(t.txid().to_string().as_str()) == call["params"][0].as_str()).map(|t| {
							let raw = hex(&elements::encode::serialize(t));
							if call["params"].get(1) == Some(&json!(true)) { json!({"txid": t.txid().to_string(), "hex": raw}) } else { json!(raw) }
						}),
						"gettxout" => {
							let op = OutPoint::new(call["params"][0].as_str().unwrap().parse().unwrap(), call["params"][1].as_u64().unwrap() as u32);
							Some(if spent(&op, &sent) || spent(&op, &final_txs) { Value::Null } else { json!({"value": 1}) })
						},
						"scantxoutset" => {
							let asked = call["params"][1].as_array().cloned().unwrap_or_default();
							Some(json!({"success": true, "bestblock": block1_hash, "unspents": final_txs.iter().flat_map(|t| t.output.iter()
								.enumerate().map(move |(i, o)| (t.txid(), i, hex(o.script_pubkey.as_bytes()))))
								.filter(|(_, _, s)| asked.contains(&json!(format!("raw({})", s))))
								.map(|(t, i, s)| json!({"txid": t.to_string(), "vout": i, "scriptPubKey": s, "height": 1})).collect::<Vec<_>>()}))
						},
						_ => None,
					};
					if let Some(result) = result {
						return json!({"id": id, "result": result, "error": null});
					}
				}
				let result = match method {
					"getblockchaininfo" => json!({
						"chain": "elementsregtest", "blocks": 1, "headers": 1,
						"bestblockhash": block1_hash, "mediantime": moving.as_ref().map_or(TEST_NOW, |m| m.now.load(Ordering::SeqCst)) as u64, "initialblockdownload": false,
					}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => json!(mempool_ids),
					"getsupervisedassets" => json!([]),
					"dumpassetlabels" => json!({}),
					"getmempoolinfo" => json!({"mempoolminfee": 0.00001, "minrelaytxfee": 0.00001}),
					"getfeeexchangerates" => json!({asset.to_string(): 100_000_000u64}),
					"decodescript" => json!({"address": "ert1qoffboardtestaddress"}),
					"getrawtransaction" => {
						let wanted = call["params"][0].as_str().unwrap_or("");
						if let Some(tx_hex) = final_map.get(wanted) {
							if call["params"].get(1) == Some(&json!(true)) {
								json!({"txid": wanted, "hex": tx_hex, "blockhash": block1_hash, "confirmations": 1})
							} else {
								json!(tx_hex)
							}
						} else if let Some(tx_hex) = unfinal_map.get(wanted) {
							if call["params"].get(1) == Some(&json!(true)) {
								json!({"txid": wanted, "hex": tx_hex, "confirmations": 0})
							} else {
								json!(tx_hex)
							}
						} else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such transaction"}});
						}
					},
					"getblockheader" => {
						let is_gen = call["params"][0].as_str() == Some(genesis_hash_str.as_str());
						if call["params"].get(1) == Some(&json!(false)) {
							json!(if is_gen { &genesis_hdr_hex } else { &block1_hdr_hex })
						} else if is_gen {
							json!({"hash": genesis_hash_str, "confirmations": 2, "height": 0, "mediantime": (TEST_NOW - 1_000) as u64, "poscertified": true})
						} else {
							json!({"hash": block1_hash, "confirmations": 1, "height": 1, "mediantime": TEST_NOW as u64, "poscertified": true,
								"previousblockhash": genesis_hash_str})
						}
					},
					"getblockhash" => {
						if call["params"][0].as_u64() == Some(0) { json!(genesis_hash_str) } else { json!(block1_hash) }
					},
					"getblock" => {
						if call["params"][0].as_str() == Some(genesis_hash_str.as_str()) { json!(genesis_hex) } else { json!(block1_hex) }
					},
					"gettxout" => json!({"value": 1}),
					"scantxoutset" => json!({"success": true, "unspents": []}),
					"getmempoolentry" => return json!({"id": id, "result": null, "error": {"code": -5, "message": "Transaction not in mempool"}}),
					other => return json!({"id": id, "result": null, "error": {"code": -32601, "message": format!("Method not found: {}", other)}}),
				};
				json!({"id": id, "result": result, "error": null})
			};
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut length = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
					}
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						length = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; length];
				if reader.read_exact(&mut body).is_err() {
					continue;
				}
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(&answer).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		(url, genesis_hash)
	}

	#[derive(Default)]
	struct MockServerState {
		channel_states: Mutex<HashMap<String, (u16, Value)>>,
		channel_state_calls: AtomicUsize,
		channel_update_calls: AtomicUsize,
		withdraw_calls: AtomicUsize,
		submitted: Mutex<Vec<Value>>,
		/// What `participation_status` answers, for every participation:
		/// pending at its first attempt unless set.
		status: Mutex<Option<(u16, Value)>>,
		status_calls: AtomicUsize,
		/// How `channel_update` answers, when set: co-signing each state of
		/// that channel (`Ok`), or refusing every one with that status and
		/// body (`Err`). Unset, it answers that it must not be called.
		update_answer: Mutex<Option<Result<ChannelPolicy, (u16, Value)>>>,
		/// The bodies `forfeit_leaves` took; it answers without a preimage.
		forfeits: Mutex<Vec<Value>>,
		/// The path of every request answered, in order.
		asked: Mutex<Vec<String>>,
		/// What `withdraw_participation` answers, when set (else void).
		withdraw_answer: Mutex<Option<Value>>,
		/// The leaf ids `channel_state` was asked for, in order.
		channel_states_asked: Mutex<Vec<String>>,
		/// The `states_after` of each `channel_state` request, in order.
		channel_states_after: Mutex<Vec<Option<String>>>,
	}

	fn mock_info(genesis: BlockHash, asset: AssetId, op: elements::secp256k1_zkp::XOnlyPublicKey) -> Value {
		json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [{
				"asset": asset.to_string(),
				"min_leaf": "1000",
				"fees": {
					"refresh_ppm": 1000,
					"refresh_base": "50",
					"offboard_ppm": 500,
					"offboard_base": "100",
				},
				"channels": {
					"capacity": "2000000",
					"window_units": 254,
				},
			}],
			"fees": {
				"free_window_seconds": 172800,
				"full_after_seconds": 2592000,
				"margin_multiple": 4,
				"max_margin_multiple": 10,
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "100"}],
			},
			"participations": {
				"withdraw": true,
			},
			"fills": {
				"round_interval_seconds": 60,
			},
		})
	}

	fn mock_offboard_server(info: Value, genesis: BlockHash, op_key: Keypair, state: Arc<MockServerState>) -> String {
		let chain = Chain::new(genesis);
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				if reader.read_line(&mut first).unwrap_or(0) == 0 {
					continue;
				}
				let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
				let mut length = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
					}
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						length = v.trim().parse().unwrap_or(0);
					}
				}
				let mut buf = vec![0u8; length];
				if reader.read_exact(&mut buf).is_err() {
					continue;
				}
				let req: Value = serde_json::from_slice(&buf).unwrap_or(Value::Null);
				state.asked.lock().unwrap().push(path.clone());
				let (status, body) = match path.as_str() {
					"/v1/info" => (200u16, info.clone()),
					"/v1/witness" => {
						let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
						let hash = [0u8; 32];
						let digest = super::super::client::record_end_digest(&chain, 0, &hash, &nonce);
						let sig = hex(sign_digest(&op_key, &digest, &[4; 32]).as_ref());
						(200, json!({"end": {"entry": 0, "hash": hex(&hash), "signature": sig}, "head": Value::Null, "hashes": [], "stopped": false}))
					},
					"/v1/challenge" => (200, json!({"challenge": hex(&[0xab; 32])})),
					"/v1/channel_state" => {
						state.channel_state_calls.fetch_add(1, Ordering::SeqCst);
						let leaf_id = req["leaf_id"].as_str().unwrap_or("");
						state.channel_states_asked.lock().unwrap().push(leaf_id.to_string());
						state.channel_states_after.lock().unwrap().push(req["states_after"].as_str().map(str::to_string));
						state.channel_states.lock().unwrap().get(leaf_id).cloned()
							.unwrap_or_else(|| (404, json!({"code": "unknown_leaf", "message": format!("unknown {}", leaf_id)})))
					},
					"/v1/channel_update" => {
						state.channel_update_calls.fetch_add(1, Ordering::SeqCst);
						match state.update_answer.lock().unwrap().clone() {
							Some(Ok(policy)) => {
								let n = |k: &str| req["state"][k].as_str().and_then(|v| v.parse().ok()).unwrap_or(0);
								let st = State { number: n("number"), owner: n("owner"), operator: n("operator"), folded: n("folded") };
								let d = policy.state_message(&st).unwrap().digest;
								(200, json!({"operator_sig": hex(sign_digest(&op_key, &d, &[5; 32]).as_ref()), "note": Value::Null}))
							},
							Some(Err(refused)) => refused,
							None => (500, json!({"code": "unexpected", "message": "channel_update must not be called"})),
						}
					},
					"/v1/submit_participation" => {
						state.submitted.lock().unwrap().push(req);
						(200, json!({"state": "pending"}))
					},
					"/v1/participation_status" => {
						state.status_calls.fetch_add(1, Ordering::SeqCst);
						state.status.lock().unwrap().clone().unwrap_or_else(|| (200, json!({"state": "pending", "attempt": 0})))
					},
					"/v1/forfeit_leaves" => {
						state.forfeits.lock().unwrap().push(req);
						(200, json!({"state": "forfeiting"}))
					},
					"/v1/withdraw_participation" => {
						state.withdraw_calls.fetch_add(1, Ordering::SeqCst);
						(200, state.withdraw_answer.lock().unwrap().clone().unwrap_or_else(|| json!({"state": "void"})))
					},
					_ => (404, json!({"code": "not_found", "message": path})),
				};
				let text = body.to_string();
				let reason = if status == 200 { "OK" } else { "Error" };
				let _ = write!(stream, "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, reason, text.len(), text);
			}
		});
		url
	}

	struct BuiltChannel {
		leaf_id: String,
		row: CoinRow,
		tx: Transaction,
		policy: ChannelPolicy,
		owner_key: Keypair,
	}

	#[allow(clippy::too_many_arguments)]
	fn make_channel_leaf(
		keys: &Keys,
		op_key: &Keypair,
		genesis: BlockHash,
		asset: AssetId,
		nonce_byte: u8,
		total_value: u64,
		capacity: u64,
		expiry: u32,
		state_name: &str,
	) -> BuiltChannel {
		let op = op_key.x_only_public_key().0;
		let chain = Chain::new(genesis);
		let owner_nonce = [nonce_byte; 32];
		let owner_key = keys.leaf(&owner_nonce).unwrap();
		let owner = keys.leaf_xonly(&owner_nonce).unwrap();
		let delay = RelativeTime::from_units(254).unwrap();
		let preimage = [nonce_byte.wrapping_add(100); 32];
		let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
		let spec = LeafSpec {
			template: Template::Channel1,
			owner,
			value: total_value,
			owner_nonce,
			operator_nonce: [nonce_byte.wrapping_add(50); 32],
			exit_delay: delay,
			unlock_hash,
			htlc: None,
			order: None,
			landing: None,
			channel: Some(Channel { capacity, window: delay }),
			claim: None,
		};
		let issuance_in = TxIn {
			previous_output: OutPoint::new(Txid::from_byte_array([nonce_byte.wrapping_add(17); 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [nonce_byte.wrapping_add(33); 32],
				amount: elements::confidential::Value::Explicit(1),
				inflation_keys: elements::confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = ClockSchedule::new(
			token,
			op,
			delay,
			vec![MedianTime::from_consensus(expiry).unwrap()],
		).unwrap();
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false, radix: 4,
			reserve: ReserveRule::Fixed { node: 1_000, entry: 1_000 }, min_leaf: 1_000,
		}, &[spec]).unwrap();
		let tx = Transaction {
			version: 2, lock_time: LockTime::ZERO,
			input: vec![issuance_in],
			output: vec![
				tree.batch_output().txout(),
				elements::TxOut {
					asset: elements::confidential::Asset::Explicit(token),
					value: elements::confidential::Value::Explicit(1),
					nonce: elements::confidential::Nonce::Null,
					script_pubkey: schedule.clock0_script_pubkey(),
					witness: Default::default(),
				},
			],
		};
		let leaf_record = tree.record(0);
		let policy = leaf_record.leaf().channel_policy().unwrap();
		let branch = leaf_record.branch().unwrap();
		let auth_time = MedianTime::from_consensus(TEST_NOW - 3600).unwrap();
		let auths: Vec<_> = branch.nodes.iter().map(|n| (sign(&owner_key, &n.unroll_authorisation(auth_time).digest), auth_time)).collect();
		let coin_record = CoinRecord::Leaf { record: leaf_record, preimage, auths };
		let leaf_id = branch.leaf_id().to_string();
		let row = CoinRow {
			leaf_id: leaf_id.clone(),
			owner_nonce,
			kind: "leaf".into(),
			asset: asset.to_string(),
			value: total_value,
			record: coin_record.to_bytes().unwrap(),
			salt: branch.leaf.salt,
			state: state_name.into(),
			note: String::new(),
			expiry,
			bases: vec![tx.txid().to_string()],
			spent_by: None,
		};
		BuiltChannel { leaf_id, row, tx, policy, owner_key }
	}

	fn make_plain_board(
		keys: &Keys,
		op: elements::secp256k1_zkp::XOnlyPublicKey,
		genesis: BlockHash,
		asset: AssetId,
		nonce_byte: u8,
		value: u64,
		state_name: &str,
	) -> (CoinRow, Transaction) {
		let chain = Chain::new(genesis);
		let owner_nonce = [nonce_byte; 32];
		let board = BoardRecord {
			template: Template::Board1,
			owner: keys.leaf_xonly(&owner_nonce).unwrap(),
			owner_nonce,
			operator_nonce: [nonce_byte.wrapping_add(90); 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			asset, value, chain, operator: op, landing: None,
		};
		let tx = Transaction {
			version: 2, lock_time: LockTime::ZERO,
			input: vec![TxIn { previous_output: OutPoint::new(Txid::from_byte_array([nonce_byte.max(1); 32]), 0), ..Default::default() }],
			output: vec![board.output().txout()],
		};
		let leaf_id = board.leaf_id().to_string();
		let row = CoinRow {
			leaf_id,
			owner_nonce,
			kind: "board".into(),
			asset: asset.to_string(),
			value,
			record: CoinRecord::Board(board).to_bytes().unwrap(),
			salt: board.salt(),
			state: state_name.into(),
			note: String::new(),
			expiry: TEST_NOW + 28 * 86_400,
			bases: vec![tx.txid().to_string()],
			spent_by: None,
		};
		(row, tx)
	}

	fn channel_state_reply(
		ch: &BuiltChannel,
		op_key: &Keypair,
		state: Option<State>,
		credit: u64,
		pending: bool,
	) -> (u16, Value) {
		let st = state.unwrap_or_else(|| ch.policy.opening());
		let (owner_sig, operator_sig) = if st.number > 0 {
			let d = ch.policy.state_message(&st).unwrap().digest;
			let os = hex(sign_digest(&ch.owner_key, &d, &[1; 32]).as_ref());
			let ps = hex(sign_digest(op_key, &d, &[2; 32]).as_ref());
			(json!(os), json!(ps))
		} else {
			(Value::Null, Value::Null)
		};
		let note = if credit > 0 {
			let d = ch.policy.note_message(credit).unwrap().digest;
			let sig = hex(sign_digest(op_key, &d, &[3; 32]).as_ref());
			json!({"leaf_id": ch.leaf_id, "credit": credit.to_string(), "signature": sig})
		} else {
			Value::Null
		};
		(200, json!({
			"leaf_id": ch.leaf_id,
			"state": {
				"number": st.number.to_string(),
				"owner": st.owner.to_string(),
				"operator": st.operator.to_string(),
				"folded": st.folded.to_string(),
			},
			"owner_sig": owner_sig,
			"operator_sig": operator_sig,
			"note": note,
			"pending": pending,
		}))
	}

	fn open_test_wallet(
		tag: &str,
		server: &str,
		node: &str,
		genesis: BlockHash,
		op: elements::secp256k1_zkp::XOnlyPublicKey,
		instant_limit: Option<u128>,
		coins: &[CoinRow],
	) -> (std::path::PathBuf, Wallet) {
		let dir = std::env::temp_dir().join(format!("arca-offboard-unit-{}-{}", std::process::id(), tag));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), TEST_MNEMONIC).unwrap();
		let store = Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server), ("node_url", node), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		if let Some(lim) = instant_limit {
			store.set_meta(super::super::places::INSTANT_LIMIT, &lim.to_string()).unwrap();
		}
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		for c in coins {
			let owner = keys.leaf_xonly(&c.owner_nonce).unwrap();
			store.put_nonce(&c.owner_nonce, &owner.serialize(), &c.kind).unwrap();
			store.use_nonce(&c.owner_nonce, &c.leaf_id).unwrap();
			store.put_coin(c).unwrap();
		}
		drop(store);
		let w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		(dir, w)
	}

	/// Default-mode wallet (with `instant_limit` set) holding ONLY a channel coin
	/// with an unfolded credit synced from the operator: `offboard_quote` and
	/// `offboard(..., Some(&quote))` succeed using `owner_share` (NEVER total
	/// channel capacity) for amount, refresh fee, and change.
	#[test]
	fn default_mode_offboard_uses_channel_owner_share_with_unfolded_credit() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();

		// Total channel leaf = 2,000,000; operator capacity = 1,500,000 -> opening owner = 500,000.
		// Unfolded credit = 300,000 -> owner_share = 800,000 (< total 2,000,000).
		let expiry = TEST_NOW + 20 * 86_400;
		let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 1, 2_000_000, 1_500_000, expiry, "live");
		let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
		let info = mock_info(genesis, asset, op);
		let mut cs = HashMap::new();
		cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 300_000, false));
		let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
		let server = mock_offboard_server(info.clone(), genesis, op_key, state.clone());

		let (dir, mut w) = open_test_wallet("default-ch", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));
		let script = offboard_test_script();
		let schedule = schedule_of(&info, asset);

		// Verify owner_share (800,000) is the limit, NOT total channel capacity (2,000,000):
		let over = w.offboard_quote(asset, 900_000, &script, None).unwrap_err();
		assert!(matches!(over, Error::Refused(_)), "shortfall above owner_share must be Refused, not InChannel: {:?}", over);
		assert!(over.to_string().contains("hold 800000"), "must report owner_share 800000, not 2000000: {}", over);

		// Quote 500,000: succeeds and uses owner_share (800,000) for refresh fee and change.
		let quote = w.offboard_quote(asset, 500_000, &script, None).unwrap();
		assert_eq!(quote["gives"], json!([ch.leaf_id]));
		let expected_refresh = refresh_fee(&schedule, 800_000, expiry, TEST_NOW);
		let wrong_refresh = refresh_fee(&schedule, 2_000_000, expiry, TEST_NOW);
		assert_ne!(expected_refresh, wrong_refresh, "test schedule must distinguish owner_share from total leaf value");
		assert_eq!(quote["fee"]["refresh"].as_str().unwrap().parse::<u64>().unwrap(), expected_refresh);
		let fee_total: u64 = quote["fee"]["amount"].as_str().unwrap().parse().unwrap();
		let change: u64 = quote["change"].as_str().unwrap().parse().unwrap();
		assert_eq!(500_000 + fee_total + change, 800_000, "conservation against owner_share: {}", quote);

		// Actual offboard accepts the quote verbatim and submits balanced participation.
		let sent = w.offboard(asset, 500_000, &script, None, None, Some(&quote)).unwrap();
		assert_eq!(sent["gives"], json!([ch.leaf_id]));
		assert_eq!(sent["change"], json!(change.to_string()));
		assert_eq!(w.store.coin(&ch.leaf_id).unwrap().unwrap().state, "given");
		let submitted = state.submitted.lock().unwrap();
		assert_eq!(submitted.len(), 1);
		assert_eq!(submitted[0]["inputs"][0]["leaf_id"], json!(ch.leaf_id));
		let out_sum: u64 = submitted[0]["outputs"].as_array().unwrap().iter().map(|o| {
			o["offboard"]["value"].as_str().or_else(|| o["leaf"]["value"].as_str()).unwrap().parse::<u64>().unwrap()
		}).sum();
		let sub_fee: u64 = submitted[0]["fees"][0]["amount"].as_str().unwrap().parse().unwrap();
		assert_eq!(out_sum + sub_fee, 800_000, "submitted participation balances to owner_share");
		assert_eq!(state.channel_update_calls.load(Ordering::SeqCst), 0);

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Plain coins first: when a plain coin alone covers the offboard, channel
	/// coins are untouched and `channel_sync` is never called. When plain coins
	/// fall short, plain + channel coins combine cleanly.
	#[test]
	fn plain_coins_first_channel_untouched_when_plain_suffices_and_combined_when_short() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[8; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[10; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();

		let (plain_row, plain_tx) = make_plain_board(&keys, op, genesis, asset, 2, 400_000, "live");
		let expiry = TEST_NOW + 20 * 86_400;
		let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 3, 1_600_000, 1_000_000, expiry, "live");
		let (node, _) = mock_offboard_node(vec![plain_tx, ch.tx.clone()], vec![], asset);
		let info = mock_info(genesis, asset, op);
		let mut cs = HashMap::new();
		cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 0, false));
		let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
		let server = mock_offboard_server(info.clone(), genesis, op_key, state.clone());

		let (dir, mut w) = open_test_wallet("plain-first", &server, &node, genesis, op, Some(100_000), &[plain_row.clone(), ch.row.clone()]);
		let script = offboard_test_script();

		// 1. Plain coin (400,000) covers 200,000 alone: zero channel_state calls.
		let q1 = w.offboard_quote(asset, 200_000, &script, None).unwrap();
		assert_eq!(q1["gives"], json!([plain_row.leaf_id]));
		assert_eq!(state.channel_state_calls.load(Ordering::SeqCst), 0, "channel_sync must not run when plain coins suffice");

		// 2. 700,000 exceeds plain coin (400,000): combines plain + channel (owner_share 600,000 = 1,000,000 total).
		let q2 = w.offboard_quote(asset, 700_000, &script, None).unwrap();
		assert_eq!(q2["gives"], json!([plain_row.leaf_id, ch.leaf_id]));
		assert_eq!(state.channel_state_calls.load(Ordering::SeqCst), 1);
		let fee2: u64 = q2["fee"]["amount"].as_str().unwrap().parse().unwrap();
		let change2: u64 = q2["change"].as_str().unwrap().parse().unwrap();
		assert_eq!(700_000 + fee2 + change2, 1_000_000);

		let sent = w.offboard(asset, 700_000, &script, None, None, Some(&q2)).unwrap();
		assert_eq!(sent["gives"], json!([plain_row.leaf_id, ch.leaf_id]));

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Naming a channel coin (`OffboardOf::Coins(&[channel_leaf_id])`) quotes
	/// and submits for `owner_share - fees` with `change == 0`.
	#[test]
	fn named_channel_coin_offboard_pays_owner_share_minus_fees_with_zero_change() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[11; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[12; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();

		// Total leaf = 2,000,000, capacity = 1,500,000 -> opening owner = 500,000 + 250,000 credit = 750,000.
		let expiry = TEST_NOW + 20 * 86_400;
		let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 4, 2_000_000, 1_500_000, expiry, "live");
		let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
		let info = mock_info(genesis, asset, op);
		let mut cs = HashMap::new();
		cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 250_000, false));
		let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
		let server = mock_offboard_server(info.clone(), genesis, op_key, state.clone());

		let (dir, mut w) = open_test_wallet("named-ch", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));
		let script = offboard_test_script();
		let schedule = schedule_of(&info, asset);

		let ids = vec![ch.leaf_id.clone()];
		let quote = w.offboard_quote_of(asset, OffboardOf::Coins(&ids), &script, None).unwrap();
		assert_eq!(quote["gives"], json!([ch.leaf_id]));
		assert_eq!(quote["change"], json!("0"));
		let expected_refresh = refresh_fee(&schedule, 750_000, expiry, TEST_NOW);
		assert_eq!(quote["fee"]["refresh"].as_str().unwrap().parse::<u64>().unwrap(), expected_refresh);
		let paid: u64 = quote["amount"].as_str().unwrap().parse().unwrap();
		let fee: u64 = quote["fee"]["amount"].as_str().unwrap().parse().unwrap();
		assert_eq!(paid + fee, 750_000);

		let sent = w.offboard_of(asset, OffboardOf::Coins(&ids), &script, None, None, Some(&quote), None).unwrap();
		assert_eq!(sent["amount"], json!(paid.to_string()));
		assert_eq!(sent["change"], json!("0"));
		assert_eq!(w.store.coin(&ch.leaf_id).unwrap().unwrap().state, "given");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Edge cases: zero owner share, past EXIT_DEADLINE, non-final (pending)
	/// channel, in-flight pending state (local and server-side), >MAX_GIVEN
	/// small plain coins + large channel coin, `spendable` still excluding
	/// channel coins, and pending refreshes with `free_refreshes` / `quoting()`.
	#[test]
	fn channel_offboard_edge_cases_and_guards() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[13; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[14; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let script = offboard_test_script();
		let expiry = TEST_NOW + 20 * 86_400;

		// 1. owner_share == 0: skipped in Amount, refused clearly in Coins.
		{
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 10, 2_000_000, 1_500_000, expiry, "live");
			let zero_state = State { number: 1, owner: 0, operator: 2_000_000, folded: 0 };
			let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, Some(zero_state), 0, false));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state);
			let (dir, mut w) = open_test_wallet("zero-share", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));

			let e_amt = w.offboard_quote(asset, 50_000, &script, None).unwrap_err();
			assert!(matches!(e_amt, Error::Refused(_)), "{:?}", e_amt);
			assert!(e_amt.to_string().contains("hold 0"), "{}", e_amt);

			let ids = vec![ch.leaf_id.clone()];
			let e_named = w.offboard_quote_of(asset, OffboardOf::Coins(&ids), &script, None).unwrap_err();
			assert!(matches!(e_named, Error::Refused(_)), "{:?}", e_named);
			assert!(e_named.to_string().contains(&ch.leaf_id) && e_named.to_string().contains("0"), "{}", e_named);
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 2. Past EXIT_DEADLINE: skipped in Amount, refused clearly in Coins.
		{
			let expired_at = TEST_NOW + WalletPolicy::EXIT_DEADLINE - 60;
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 11, 2_000_000, 1_500_000, expired_at, "live");
			let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 0, false));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state.clone());
			let (dir, mut w) = open_test_wallet("expired-ch", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));

			let e_amt = w.offboard_quote(asset, 50_000, &script, None).unwrap_err();
			assert!(matches!(e_amt, Error::Refused(_)), "{:?}", e_amt);
			assert_eq!(state.channel_state_calls.load(Ordering::SeqCst), 0, "expired channel skipped before channel_sync");

			let ids = vec![ch.leaf_id.clone()];
			let e_named = w.offboard_quote_of(asset, OffboardOf::Coins(&ids), &script, None).unwrap_err();
			assert!(matches!(e_named, Error::Refused(_)), "{:?}", e_named);
			assert!(e_named.to_string().contains(&ch.leaf_id) && e_named.to_string().contains("exit deadline"), "{}", e_named);
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 3. Non-final (`pending`) channel: never spent directly; SettleFirst when pending.
		{
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 12, 2_000_000, 1_500_000, expiry, "pending");
			let (node, _) = mock_offboard_node(vec![], vec![ch.tx.clone()], asset);
			let info = mock_info(genesis, asset, op);
			let state = Arc::new(MockServerState::default());
			let server = mock_offboard_server(info, genesis, op_key, state.clone());
			let (dir, mut w) = open_test_wallet("pending-ch", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));

			let e_amt = w.offboard_quote(asset, 50_000, &script, None).unwrap_err();
			assert!(matches!(e_amt, Error::SettleFirst { ref coins, .. } if coins == std::slice::from_ref(&ch.leaf_id)), "{:?}", e_amt);

			let ids = vec![ch.leaf_id.clone()];
			let e_named = w.offboard_quote_of(asset, OffboardOf::Coins(&ids), &script, None).unwrap_err();
			assert!(matches!(e_named, Error::SettleFirst { ref coins, .. } if coins == std::slice::from_ref(&ch.leaf_id)), "{:?}", e_named);
			assert_eq!(state.channel_state_calls.load(Ordering::SeqCst), 0);
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 4. In-flight pending state (local k.pending and server pending: true).
		{
			let ch_local = make_channel_leaf(&keys, &op_key, genesis, asset, 13, 2_000_000, 1_500_000, expiry, "live");
			let ch_server = make_channel_leaf(&keys, &op_key, genesis, asset, 14, 2_000_000, 1_500_000, expiry, "live");
			let (node, _) = mock_offboard_node(vec![ch_local.tx.clone(), ch_server.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch_local.leaf_id.clone(), channel_state_reply(&ch_local, &op_key, None, 0, false));
			cs.insert(ch_server.leaf_id.clone(), channel_state_reply(&ch_server, &op_key, None, 0, true));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state.clone());
			let (dir, mut w) = open_test_wallet("busy-ch", &server, &node, genesis, op, Some(100_000), &[ch_local.row.clone(), ch_server.row.clone()]);
			// Record a local pending state on ch_local.
			w.store.put_channel(&ch_local.leaf_id, &json!({
				"states": [], "credit": "0", "credit_sig": null,
				"pending": {"state": {"number": "1", "owner": "400000", "operator": "1600000", "folded": "0"}, "owner_sig": "00", "pay": null},
			}).to_string()).unwrap();

			let e_amt = w.offboard_quote(asset, 50_000, &script, None).unwrap_err();
			assert!(matches!(e_amt, Error::Refused(_)), "{:?}", e_amt);
			assert!(e_amt.to_string().contains(&ch_local.leaf_id) && e_amt.to_string().contains(&ch_server.leaf_id), "{}", e_amt);
			assert_eq!(state.channel_update_calls.load(Ordering::SeqCst), 0, "quote must never resend pending channel_update");

			for id in [&ch_local.leaf_id, &ch_server.leaf_id] {
				let ids = vec![id.clone()];
				let e = w.offboard_quote_of(asset, OffboardOf::Coins(&ids), &script, None).unwrap_err();
				assert!(matches!(e, Error::Refused(_)), "{:?}", e);
				assert!(e.to_string().contains(id.as_str()) && e.to_string().contains("in flight"), "{}", e);
			}
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 4b. Busy channel skipped when another healthy channel coin covers Amount;
		//     and `channel_sync` returning server conflict (ChannelBusy) is skipped
		//     in Amount and refused clearly naming the channel in Coins.
		{
			let ch_busy = make_channel_leaf(&keys, &op_key, genesis, asset, 15, 2_000_000, 1_500_000, expiry, "live");
			let ch_conflict = make_channel_leaf(&keys, &op_key, genesis, asset, 16, 2_000_000, 1_500_000, expiry, "live");
			let ch_ok = make_channel_leaf(&keys, &op_key, genesis, asset, 17, 2_000_000, 1_500_000, expiry, "live");
			let (node, _) = mock_offboard_node(vec![ch_busy.tx.clone(), ch_conflict.tx.clone(), ch_ok.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch_busy.leaf_id.clone(), channel_state_reply(&ch_busy, &op_key, None, 0, true));
			cs.insert(ch_conflict.leaf_id.clone(), (409, json!({"error": {"code": "conflict", "message": "channel busy"}})));
			cs.insert(ch_ok.leaf_id.clone(), channel_state_reply(&ch_ok, &op_key, None, 0, false));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state);
			let (dir, mut w) = open_test_wallet("busy-skip-fallback", &server, &node, genesis, op, Some(100_000),
				&[ch_busy.row.clone(), ch_conflict.row.clone(), ch_ok.row.clone()]);

			let q = w.offboard_quote(asset, 200_000, &script, None).unwrap();
			assert_eq!(q["gives"], json!([ch_ok.leaf_id]));

			let ids = vec![ch_conflict.leaf_id.clone()];
			let e = w.offboard_quote_of(asset, OffboardOf::Coins(&ids), &script, None).unwrap_err();
			assert!(matches!(e, Error::Refused(_)), "{:?}", e);
			assert!(e.to_string().contains(&ch_conflict.leaf_id), "{}", e);
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 4c. Live channel coin whose round is not final (`!all_final()`): skipped
		//     in Amount and refused clearly naming it in Coins.
		{
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 18, 2_000_000, 1_500_000, expiry, "live");
			let (node, _) = mock_offboard_node(vec![], vec![ch.tx.clone()], asset);
			let info = mock_info(genesis, asset, op);
			let state = Arc::new(MockServerState::default());
			let server = mock_offboard_server(info, genesis, op_key, state.clone());
			let (dir, mut w) = open_test_wallet("live-unfinal-ch", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));
			w.store.put_tx(&ch.tx.txid().to_string(), &elements::encode::serialize(&ch.tx), "base").unwrap();

			let e_amt = w.offboard_quote(asset, 50_000, &script, None).unwrap_err();
			assert!(matches!(e_amt, Error::Refused(_)), "{:?}", e_amt);
			assert!(e_amt.to_string().contains("hold 0"), "{}", e_amt);
			assert_eq!(state.channel_state_calls.load(Ordering::SeqCst), 0);

			let ids = vec![ch.leaf_id.clone()];
			let e_named = w.offboard_quote_of(asset, OffboardOf::Coins(&ids), &script, None).unwrap_err();
			assert!(matches!(e_named, Error::Refused(_)), "{:?}", e_named);
			assert!(e_named.to_string().contains(&ch.leaf_id) && e_named.to_string().contains("not final"), "{}", e_named);
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 4d. Deterministic ordering of multiple channel coins (furthest expiry
		//     first, then largest owner share first) and `pay_from` filtering.
		{
			let exp_near = TEST_NOW + 15 * 86_400;
			let exp_far = TEST_NOW + 25 * 86_400;
			let ch_near_big = make_channel_leaf(&keys, &op_key, genesis, asset, 19, 2_000_000, 1_100_000, exp_near, "live"); // share 900,000
			let ch_far_small = make_channel_leaf(&keys, &op_key, genesis, asset, 20, 2_000_000, 1_600_000, exp_far, "live"); // share 400,000
			let ch_far_big = make_channel_leaf(&keys, &op_key, genesis, asset, 21, 2_000_000, 1_300_000, exp_far, "live"); // share 700,000
			let (node, _) = mock_offboard_node(vec![ch_near_big.tx.clone(), ch_far_small.tx.clone(), ch_far_big.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			for ch in [&ch_near_big, &ch_far_small, &ch_far_big] {
				cs.insert(ch.leaf_id.clone(), channel_state_reply(ch, &op_key, None, 0, false));
			}
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state);
			let (dir, mut w) = open_test_wallet("ch-ordering", &server, &node, genesis, op, Some(100_000),
				&[ch_near_big.row.clone(), ch_far_small.row.clone(), ch_far_big.row.clone()]);

			// Furthest expiry first, then largest owner_share first: ch_far_big (700k) wins.
			let q1 = w.offboard_quote(asset, 200_000, &script, None).unwrap();
			assert_eq!(q1["gives"], json!([ch_far_big.leaf_id]));

			// Respects `pay_from`: restrict to ch_near_big alone.
			let q2 = w.paying_from(std::slice::from_ref(&ch_near_big.leaf_id), |w| w.offboard_quote(asset, 200_000, &script, None)).unwrap();
			assert_eq!(q2["gives"], json!([ch_near_big.leaf_id]));
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 5. >MAX_GIVEN small plain coins + 1 large channel coin: largest-first fallback
		//    picks the channel coin instead of falsely failing `too_many_coins`, AND
		//    `spendable_coins` STILL excludes the channel coin.
		{
			let mut coins = vec![];
			let mut txs = vec![];
			for i in 0..18u8 {
				let (r, t) = make_plain_board(&keys, op, genesis, asset, 30 + i, 10_000, "live");
				coins.push(r);
				txs.push(t);
			}
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 60, 1_500_000, 1_000_000, expiry, "live");
			coins.push(ch.row.clone());
			txs.push(ch.tx.clone());
			let (node, _) = mock_offboard_node(txs, vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 0, false));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state);
			let (dir, mut w) = open_test_wallet("many-plain-big-ch", &server, &node, genesis, op, Some(100_000), &coins);

			// Out-of-round spendable_coins MUST still exclude channel coins!
			let spendable = w.spendable_coins(asset).unwrap();
			assert_eq!(spendable.len(), 18);
			assert!(!spendable.iter().any(|c| c.row.leaf_id == ch.leaf_id));

			// Offboard 300,000 (> 16 * 10,000 = 160,000): succeeds using the 500,000 channel coin!
			let quote = w.offboard_quote(asset, 300_000, &script, None).unwrap();
			assert_eq!(quote["gives"], json!([ch.leaf_id]));
			let sent = w.offboard(asset, 300_000, &script, None, None, Some(&quote)).unwrap();
			assert_eq!(sent["gives"], json!([ch.leaf_id]));
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 6. Pending refreshes:
		//    (a) Live channel coin suffices -> pending refresh is NOT withdrawn.
		//    (b) Only a channel coin in a pending refresh -> quote counts it (`takes_back`)
		//        and offboard withdraws the refresh and uses the freed channel coin.
		{
			let (plain_row, plain_tx) = make_plain_board(&keys, op, genesis, asset, 70, 400_000, "given");
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 71, 1_600_000, 1_000_000, expiry, "live");
			let (node, _) = mock_offboard_node(vec![plain_tx, ch.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 0, false));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state.clone());
			let (dir, mut w) = open_test_wallet("refresh-live-ch", &server, &node, genesis, op, Some(100_000), &[plain_row.clone(), ch.row.clone()]);
			let pid = hex(&[0x55; 32]);
			let pbody = json!({"inputs": [{"leaf_id": plain_row.leaf_id}], "outputs": [{"leaf": {"asset": asset.to_string()}}]});
			w.store.put_participation(&pid, &pbody.to_string(), &json!([plain_row.leaf_id]).to_string(), "[]").unwrap();
			w.store.set_participation(&pid, "pending", None, None).unwrap();

			// (a) Live channel coin covers 300,000 without withdrawing plain's pending refresh.
			let q = w.offboard_quote(asset, 300_000, &script, None).unwrap();
			assert_eq!(q["gives"], json!([ch.leaf_id]));
			assert!(q.get("takes_back").is_none(), "must not touch pending refresh when live channel covers: {}", q);
			let sent = w.offboard(asset, 300_000, &script, None, None, Some(&q)).unwrap();
			assert_eq!(sent["gives"], json!([ch.leaf_id]));
			assert_eq!(state.withdraw_calls.load(Ordering::SeqCst), 0);
			let _ = std::fs::remove_dir_all(&dir);
		}
		{
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 72, 1_600_000, 1_000_000, expiry, "given");
			let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 0, false));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state.clone());
			let (dir, mut w) = open_test_wallet("refresh-given-ch", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));
			let pid = hex(&[0x66; 32]);
			let pbody = json!({"inputs": [{"leaf_id": ch.leaf_id}], "outputs": [{"leaf": {"asset": asset.to_string()}}]});
			w.store.put_participation(&pid, &pbody.to_string(), &json!([ch.leaf_id]).to_string(), "[]").unwrap();
			w.store.set_participation(&pid, "pending", None, None).unwrap();

			// (b) Quote counts the channel coin in the pending refresh and reports `takes_back`.
			let q = w.offboard_quote(asset, 300_000, &script, None).unwrap();
			assert_eq!(q["gives"], json!([ch.leaf_id]));
			assert_eq!(q["takes_back"][0]["participation"], json!(pid));
			assert_eq!(state.withdraw_calls.load(Ordering::SeqCst), 0, "quote must not withdraw");

			// Actual offboard withdraws the refresh and uses the freed channel coin with identical quote.
			let sent = w.offboard(asset, 300_000, &script, None, None, Some(&q)).unwrap();
			assert_eq!(sent["gives"], json!([ch.leaf_id]));
			assert_eq!(state.withdraw_calls.load(Ordering::SeqCst), 1);
			let _ = std::fs::remove_dir_all(&dir);
		}
	}

	/// A pending channel coin returned in `Error::SettleFirst` waits while
	/// pending, and once `sync` marks it `live` and final, `settle_first`
	/// answers `ready: true` with the coin in `done` without submitting a
	/// refresh or closing the channel. A `live` channel coin whose round is
	/// not final yet stays in `waiting`.
	#[test]
	fn settle_first_does_not_refresh_or_close_live_final_channel_coin() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[21; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[22; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let script = offboard_test_script();
		let expiry = TEST_NOW + 20 * 86_400;

		// 1. Pending channel coin -> SettleFirst -> becomes live & final -> settle_first is ready without refreshing.
		{
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 80, 2_000_000, 1_500_000, expiry, "pending");
			let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 0, false));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state.clone());
			let (dir, mut w) = open_test_wallet("sf-live-ch", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));

			let err = w.offboard_quote(asset, 200_000, &script, None).unwrap_err();
			assert!(matches!(err, Error::SettleFirst { ref coins, .. } if coins == std::slice::from_ref(&ch.leaf_id)), "{:?}", err);

			let sf_pending = w.settle_first(std::slice::from_ref(&ch.leaf_id), None, None).unwrap();
			assert_eq!(sf_pending["ready"], json!(false), "{}", sf_pending);
			assert_eq!(sf_pending["waiting"], json!([ch.leaf_id]));
			assert_eq!(sf_pending["settling"], json!([]));

			// Sync marks the channel coin live once its round is final.
			w.store.set_coin_state(&ch.leaf_id, "live", "final").unwrap();

			let sf_live = w.settle_first(std::slice::from_ref(&ch.leaf_id), None, None).unwrap();
			assert_eq!(sf_live["ready"], json!(true), "live final channel must be ready without refresh: {}", sf_live);
			assert_eq!(sf_live["done"], json!([ch.leaf_id]), "{}", sf_live);
			assert_eq!(sf_live["settling"], json!([]), "{}", sf_live);
			assert_eq!(sf_live["waiting"], json!([]), "{}", sf_live);
			assert_eq!(state.submitted.lock().unwrap().len(), 0, "must not submit a refresh participation");
			assert_eq!(w.store.coin(&ch.leaf_id).unwrap().unwrap().state, "live", "channel coin must remain live");

			// Offboard now succeeds directly using the live final channel coin.
			let q = w.offboard_quote(asset, 200_000, &script, None).unwrap();
			assert_eq!(q["gives"], json!([ch.leaf_id]));
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 2. Live channel coin whose round is not final yet stays in `waiting` and is not refreshed.
		{
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 81, 2_000_000, 1_500_000, expiry, "live");
			let (node, _) = mock_offboard_node(vec![], vec![ch.tx.clone()], asset);
			let info = mock_info(genesis, asset, op);
			let state = Arc::new(MockServerState::default());
			let server = mock_offboard_server(info, genesis, op_key, state.clone());
			let (dir, mut w) = open_test_wallet("sf-unfinal-ch", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));
			w.store.put_tx(&ch.tx.txid().to_string(), &elements::encode::serialize(&ch.tx), "base").unwrap();

			let sf = w.settle_first(std::slice::from_ref(&ch.leaf_id), None, None).unwrap();
			assert_eq!(sf["ready"], json!(false), "{}", sf);
			assert_eq!(sf["waiting"], json!([ch.leaf_id]), "{}", sf);
			assert_eq!(sf["settling"], json!([]), "{}", sf);
			assert_eq!(state.submitted.lock().unwrap().len(), 0);
			let _ = std::fs::remove_dir_all(&dir);
		}
	}

	/// Multi-device `spent_elsewhere` channel coin (total 2,000,000,
	/// `owner_share` 500,000): an offboard needing 1,200,000 must NOT return
	/// `SettleFirst`, and an offboard needing 400,000 returns `SettleFirst`
	/// with a unique coin ID valued at 500,000 (never total capacity or
	/// double-counted).
	#[test]
	fn spent_elsewhere_channel_coin_uses_owner_share_without_double_counting() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[23; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[24; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let script = offboard_test_script();
		let expiry = TEST_NOW + 20 * 86_400;

		for (tag, coin_state, nonce_byte) in [("elsewhere-live", "live", 82u8), ("elsewhere-pending", "pending", 83u8)] {
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, nonce_byte, 2_000_000, 1_500_000, expiry, coin_state);
			let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 0, false));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state);
			let (dir, mut w) = open_test_wallet(tag, &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));
			w.store.set_meta("spent_elsewhere", &json!({ ch.leaf_id.clone(): TEST_NOW + 3600 }).to_string()).unwrap();

			// 1,200,000 exceeds owner_share (500,000) even though total leaf value is 2,000,000: MUST NOT be SettleFirst.
			let over = w.offboard_quote(asset, 1_200_000, &script, None).unwrap_err();
			assert!(matches!(over, Error::Refused(_)), "{}: 1,200,000 must not be SettleFirst: {:?}", tag, over);

			// 400,000 fits inside owner_share (500,000): SettleFirst with unique coin ID and 500,000 valuation.
			let under = w.offboard_quote(asset, 400_000, &script, None).unwrap_err();
			match under {
				Error::SettleFirst { coins, message, .. } => {
					assert_eq!(coins, vec![ch.leaf_id.clone()], "{}: must have unique coin id", tag);
					assert!(message.contains("500000 more are"), "{}: must value at owner_share 500000: {}", tag, message);
				},
				other => panic!("{}: expected SettleFirst for 400,000, got {:?}", tag, other),
			}
			let _ = std::fs::remove_dir_all(&dir);
		}
	}

	/// `offboard(..., Some(&quote))` refuses when channel `owner_share`
	/// changes between quote and execution even if rounding keeps `fee` and
	/// `gives` unchanged — for both `OffboardOf::Amount` (changed `change`)
	/// and `OffboardOf::Coins` (changed `amount`).
	#[test]
	fn offboard_shown_refuses_changed_change_and_amount_with_unchanged_fee_and_gives() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[25; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[26; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let script = offboard_test_script();
		let expiry = TEST_NOW + 20 * 86_400;

		// 1. OffboardOf::Amount: credit changes owner_share from 500,100 to 500,500;
		//    fee and gives are identical, only change differs.
		{
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 84, 2_000_000, 1_500_000, expiry, "live");
			let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 100, false));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state.clone());
			let (dir, mut w) = open_test_wallet("shown-amt", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));

			let q1 = w.offboard_quote(asset, 200_000, &script, None).unwrap();
			// Channel receives +400 credit before execution: owner_share 500,100 -> 500,500.
			state.channel_states.lock().unwrap().insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 500, false));
			let q2 = w.offboard_quote(asset, 200_000, &script, None).unwrap();
			assert_eq!(q1["fee"], q2["fee"], "test setup requires identical fee");
			assert_eq!(q1["gives"], q2["gives"], "test setup requires identical gives");
			assert_ne!(q1["change"], q2["change"], "test setup requires changed change");

			let err = w.offboard(asset, 200_000, &script, None, None, Some(&q1)).unwrap_err();
			assert!(matches!(err, Error::Refused(_)), "{:?}", err);
			assert!(err.to_string().contains("change") && err.to_string().contains("changed since it was shown"), "{}", err);
			assert_eq!(state.submitted.lock().unwrap().len(), 0);
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 2. OffboardOf::Coins: credit changes owner_share from 500,100 to 500,500;
		//    fee and gives are identical, only payout amount differs.
		{
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 85, 2_000_000, 1_500_000, expiry, "live");
			let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 100, false));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state.clone());
			let (dir, mut w) = open_test_wallet("shown-coins", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));

			let ids = vec![ch.leaf_id.clone()];
			let q1 = w.offboard_quote_of(asset, OffboardOf::Coins(&ids), &script, None).unwrap();
			state.channel_states.lock().unwrap().insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 500, false));
			let q2 = w.offboard_quote_of(asset, OffboardOf::Coins(&ids), &script, None).unwrap();
			assert_eq!(q1["fee"], q2["fee"], "test setup requires identical fee");
			assert_eq!(q1["gives"], q2["gives"], "test setup requires identical gives");
			assert_ne!(q1["amount"], q2["amount"], "test setup requires changed amount");

			let err = w.offboard_of(asset, OffboardOf::Coins(&ids), &script, None, None, Some(&q1), None).unwrap_err();
			assert!(matches!(err, Error::Refused(_)), "{:?}", err);
			assert!(err.to_string().contains("amount") && err.to_string().contains("changed since it was shown"), "{}", err);
			assert_eq!(state.submitted.lock().unwrap().len(), 0);
			let _ = std::fs::remove_dir_all(&dir);
		}
	}

	/// A forfeited channel coin (total 2,000,000, `owner_share` 500,000) in a
	/// void given-back participation is valued at 500,000 in
	/// `owed_by_own_rounds`, never 2,000,000.
	#[test]
	fn owed_by_own_rounds_values_forfeited_channel_coin_at_owner_share() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[27; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[28; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let script = offboard_test_script();
		let expiry = TEST_NOW + 20 * 86_400;

		let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 86, 2_000_000, 1_500_000, expiry, "forfeited");
		let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
		let info = mock_info(genesis, asset, op);
		let state = Arc::new(MockServerState::default());
		let server = mock_offboard_server(info, genesis, op_key, state);
		let (dir, mut w) = open_test_wallet("owed-forfeited-ch", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));

		let pid = hex(&[0x77; 32]);
		let pbody = json!({"inputs": [{"leaf_id": ch.leaf_id}], "outputs": [{"leaf": {"asset": asset.to_string()}}]});
		w.store.put_participation(&pid, &pbody.to_string(), &json!([ch.leaf_id]).to_string(), "[]").unwrap();
		w.store.set_participation(&pid, "void", None, None).unwrap();
		w.store.set_meta(&super::super::round::given_back_key(&ch.leaf_id), "1").unwrap();

		let owed = w.owed_by_own_rounds(asset).unwrap();
		assert_eq!(owed.len(), 1, "{:?}", owed);
		assert_eq!(owed[0].1, vec![ch.leaf_id.clone()]);
		assert_eq!(owed[0].2, 500_000, "forfeited channel coin must be valued at owner_share 500,000, not total 2,000,000");

		// Offboard needing 1,200,000 must NOT return SettleFirst; 400,000 returns SettleFirst with 500,000.
		let over = w.offboard_quote(asset, 1_200_000, &script, None).unwrap_err();
		assert!(matches!(over, Error::Refused(_)), "{:?}", over);
		let under = w.offboard_quote(asset, 400_000, &script, None).unwrap_err();
		match under {
			Error::SettleFirst { coins, message, .. } => {
				assert_eq!(coins, vec![ch.leaf_id.clone()]);
				assert!(message.contains("500000 more are"), "{}", message);
			},
			other => panic!("expected SettleFirst, got {:?}", other),
		}
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Overflow refusal on `u64::MAX`, no unrelated pending-refresh withdrawal
	/// when `shown` has no `takes_back`, and skipped channel diagnostics on
	/// `too_many_coins` and non-final live channel coins.
	#[test]
	fn offboard_checked_arithmetic_and_polish_guards() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[29; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[30; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let script = offboard_test_script();
		let expiry = TEST_NOW + 20 * 86_400;

		// 1. u64::MAX offboard amount refuses cleanly with overflow instead of saturating.
		{
			let (plain_row, plain_tx) = make_plain_board(&keys, op, genesis, asset, 87, 500_000, "live");
			let (node, _) = mock_offboard_node(vec![plain_tx], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let state = Arc::new(MockServerState::default());
			let server = mock_offboard_server(info, genesis, op_key, state);
			let (dir, mut w) = open_test_wallet("u64-max", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&plain_row));

			let err = w.offboard_quote(asset, u64::MAX, &script, None).unwrap_err();
			assert!(matches!(err, Error::Refused(_)), "{:?}", err);
			assert!(err.to_string().contains("overflow"), "must refuse overflow cleanly: {}", err);

			// Direct `select_coins` saturation trap: two huge coins with `amount == u64::MAX`
			// must reject overflow rather than saturating `u64::MAX - u64::MAX == 0` into `Select::Done`.
			let big = OffboardCoin {
				row: plain_row.clone(),
				id: LeafId::compute(&[1; 32], &[], &[2; 32]),
				value: u64::MAX - 10,
				expiry,
				channel: false,
			};
			let schedule = json!({"refresh_ppm": 0, "refresh_base": "0", "free_window_seconds": 0, "full_after_seconds": 1});
			let sel = select_coins(&[big.clone(), big], u64::MAX, 1_000, 0, &schedule, TEST_NOW);
			assert!(matches!(sel, Err(Error::Refused(ref m)) if m.contains("overflow")));
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 2. When `shown` has no `takes_back` and the quoted channel turns busy,
		//    unrelated pending refreshes are NOT withdrawn.
		{
			let (plain_row, plain_tx) = make_plain_board(&keys, op, genesis, asset, 88, 400_000, "given");
			let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 89, 1_600_000, 1_000_000, expiry, "live");
			let (node, _) = mock_offboard_node(vec![plain_tx, ch.tx.clone()], vec![], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 0, false));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state.clone());
			let (dir, mut w) = open_test_wallet("shown-no-withdraw", &server, &node, genesis, op, Some(100_000),
				&[plain_row.clone(), ch.row.clone()]);
			let pid = hex(&[0x88; 32]);
			let pbody = json!({"inputs": [{"leaf_id": plain_row.leaf_id}], "outputs": [{"leaf": {"asset": asset.to_string()}}]});
			w.store.put_participation(&pid, &pbody.to_string(), &json!([plain_row.leaf_id]).to_string(), "[]").unwrap();
			w.store.set_participation(&pid, "pending", None, None).unwrap();

			let q = w.offboard_quote(asset, 300_000, &script, None).unwrap();
			assert_eq!(q["gives"], json!([ch.leaf_id]));
			assert!(q.get("takes_back").is_none(), "{}", q);

			// Channel turns busy before execution.
			state.channel_states.lock().unwrap().insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 0, true));
			let err = w.offboard(asset, 300_000, &script, None, None, Some(&q)).unwrap_err();
			assert!(matches!(err, Error::Refused(_)), "{:?}", err);
			assert_eq!(state.withdraw_calls.load(Ordering::SeqCst), 0, "must not withdraw unrelated pending refresh when shown has no takes_back");

			// With `shown = None`, `free_refreshes` still runs and frees the pending refresh.
			let sent = w.offboard(asset, 300_000, &script, None, None, None).unwrap();
			assert_eq!(sent["gives"], json!([plain_row.leaf_id]));
			assert_eq!(state.withdraw_calls.load(Ordering::SeqCst), 1, "shown=None must still withdraw pending refresh");
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 3. `too_many_coins` appends skipped channel coin reasons, and a live
		//    non-final channel coin is recorded in `skipped` with `held.waiting()`.
		{
			let mut coins = vec![];
			let mut txs = vec![];
			for i in 0..18u8 {
				let (r, t) = make_plain_board(&keys, op, genesis, asset, 90 + i, 10_000, "live");
				coins.push(r);
				txs.push(t);
			}
			let ch_busy = make_channel_leaf(&keys, &op_key, genesis, asset, 120, 1_500_000, 1_000_000, expiry, "live");
			let ch_unfinal = make_channel_leaf(&keys, &op_key, genesis, asset, 121, 1_500_000, 1_000_000, expiry, "live");
			coins.push(ch_busy.row.clone());
			coins.push(ch_unfinal.row.clone());
			txs.push(ch_busy.tx.clone());
			let (node, _) = mock_offboard_node(txs, vec![ch_unfinal.tx.clone()], asset);
			let info = mock_info(genesis, asset, op);
			let mut cs = HashMap::new();
			cs.insert(ch_busy.leaf_id.clone(), channel_state_reply(&ch_busy, &op_key, None, 0, true));
			let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
			let server = mock_offboard_server(info, genesis, op_key, state);
			let (dir, mut w) = open_test_wallet("too-many-skipped", &server, &node, genesis, op, Some(100_000), &coins);
			w.store.put_tx(&ch_unfinal.tx.txid().to_string(), &elements::encode::serialize(&ch_unfinal.tx), "base").unwrap();

			let err = w.offboard_quote(asset, 170_000, &script, None).unwrap_err();
			assert!(matches!(err, Error::Refused(_)), "{:?}", err);
			let msg = err.to_string();
			assert!(msg.contains("largest of the wallet's coins"), "expected too_many_coins: {}", msg);
			assert!(msg.contains(&ch_busy.leaf_id), "too_many_coins must mention skipped busy channel: {}", msg);
			assert!(msg.contains(&ch_unfinal.leaf_id) && msg.contains("not final"), "too_many_coins must mention skipped non-final channel: {}", msg);
			let _ = std::fs::remove_dir_all(&dir);
		}
	}

	/// arca #879: a channel coin given up in a refresh a settle asked for,
	/// whose round the wallet refused in its forfeit step and could not
	/// decline, is no coin an offboard waits for. Before the refusal an
	/// offboard its owner share covers waits for it (`SettleFirst`); after,
	/// the same offboard is refused, never told to wait for a round that
	/// brings nothing back, naming it is refused with the round, and it is
	/// not counted as arriving. When the operator gives its coins back on a
	/// withdrawal, the refused round's mark goes with the participation.
	#[test]
	fn a_refused_rounds_channel_refresh_is_never_waited_for_by_an_offboard() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[29; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[30; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let script = offboard_test_script();
		let expiry = TEST_NOW + 20 * 86_400;

		let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 87, 2_000_000, 1_500_000, expiry, "given");
		let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
		let info = mock_info(genesis, asset, op);
		let mut cs = HashMap::new();
		cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 0, false));
		let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
		let server = mock_offboard_server(info, genesis, op_key, state.clone());
		let (dir, mut w) = open_test_wallet("refused-round-ch", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));
		let pid = hex(&[0x79; 32]);
		let pbody = json!({"inputs": [{"leaf_id": ch.leaf_id}], "outputs": [{"leaf": {"asset": asset.to_string()}}]});
		w.store.put_participation(&pid, &pbody.to_string(), &json!([ch.leaf_id]).to_string(), "[]").unwrap();
		w.store.set_participation(&pid, "pending", None, None).unwrap();
		w.store.set_coin_state(&ch.leaf_id, "given", &format!("participation {}", pid)).unwrap();
		w.keep_settling(std::slice::from_ref(&ch.leaf_id)).unwrap();
		let named = vec![(ch.leaf_id.clone(), 500_000u64, "given up in a round of the wallet's own that settles it")];

		// Its refresh waits for a round: an offboard its owner share covers
		// waits for it.
		let before = w.offboard_quote(asset, 400_000, &script, None).unwrap_err();
		assert!(matches!(before, Error::SettleFirst { ref coins, .. } if coins == std::slice::from_ref(&ch.leaf_id)), "{:?}", before);

		// The wallet refuses that refresh's round, by an operator that takes
		// no decline: the coin stays given up, and no round brings it back.
		let round = hex(&[0x97; 32]);
		let r = w.refused_round(&pid, &json!({"state": "issued", "round": {"txid": round}}), std::slice::from_ref(&ch.leaf_id),
			Error::Refused("the operator's round fails the wallet's checks".into())).unwrap();
		assert!(r.get("declined").is_none(), "nothing declined: {}", r);
		assert_eq!(w.in_refused_rounds().unwrap().get(&ch.leaf_id), Some(&round));
		assert_eq!(w.store.coin(&ch.leaf_id).unwrap().unwrap().state, "given");

		let after = w.offboard_quote(asset, 400_000, &script, None).unwrap_err();
		assert!(matches!(after, Error::Refused(_)), "a refused round's channel coin is waited for: {:?}", after);
		let ids = vec![ch.leaf_id.clone()];
		let e_named = w.offboard_quote_of(asset, OffboardOf::Coins(&ids), &script, None).unwrap_err();
		assert!(matches!(e_named, Error::Refused(ref m) if m.contains(&ch.leaf_id) && m.contains(&round) && m.contains("the wallet refused")),
			"{:?}", e_named);
		let (counted, giving) = w.arriving_of(asset, named.clone()).unwrap();
		assert!(counted.is_empty() && giving == 0, "{:?}", counted);
		assert!(w.settle_first_of(asset, 0, 1, named).is_none());

		// The operator gives the coin back on a withdrawal: live again, and
		// the round's mark is gone, not left behind in the store.
		let key = super::super::round::round_refused_key(&pid);
		assert_eq!(w.store.meta(&key).unwrap(), Some(round.clone()));
		let back = w.withdraw_participation(&pid).unwrap();
		assert_eq!(back["state"], json!("void"), "{}", back);
		assert_eq!(state.withdraw_calls.load(Ordering::SeqCst), 1);
		assert_eq!(w.store.coin(&ch.leaf_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.meta(&key).unwrap(), None, "the refused round's mark outlives the participation");
		assert!(w.in_refused_rounds().unwrap().is_empty());
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// arca #879: an offboard of named coins, one of them given up in a
	/// refresh a settle asked for whose round waits, under a positive refresh
	/// fee. That coin is counted at what its round brings back (its value
	/// less the fee), never its value, against what the whole offboard of
	/// the named coins takes at least once settled (the operator's smallest
	/// output, its offboard fee, its margin, and each coin's refresh fee in
	/// it): the offboard waits for the round (`SettleFirst`) when that
	/// covers it, to the atom, and is refused when the fees leave too little,
	/// as it is when a named coin's round brings none of it back. Named
	/// coins are never dropped from the offboard in silence.
	#[test]
	fn a_named_coin_offboard_waits_for_what_its_round_brings_back_under_a_refresh_fee() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[31; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[32; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let script = offboard_test_script();

		let (live_row, live_tx) = make_plain_board(&keys, op, genesis, asset, 91, 300_000, "live");
		let (given_row, given_tx) = make_plain_board(&keys, op, genesis, asset, 92, 400_000, "given");
		let (exact_row, exact_tx) = make_plain_board(&keys, op, genesis, asset, 93, 50_000, "given");
		let (short_row, short_tx) = make_plain_board(&keys, op, genesis, asset, 94, 50_000, "given");
		let (gone_row, gone_tx) = make_plain_board(&keys, op, genesis, asset, 95, 50_000, "given");
		let (node, _) = mock_offboard_node(vec![live_tx, given_tx, exact_tx, short_tx, gone_tx], vec![], asset);
		let info = mock_info(genesis, asset, op);
		let state = Arc::new(MockServerState::default());
		let server = mock_offboard_server(info.clone(), genesis, op_key, state.clone());
		let rows = [live_row.clone(), given_row.clone(), exact_row.clone(), short_row.clone(), gone_row.clone()];
		let (dir, mut w) = open_test_wallet("named-refresh-fee", &server, &node, genesis, op, Some(100_000), &rows);
		let schedule = schedule_of(&info, asset);
		let now = w.now().unwrap().to_consensus_u32();
		let margin = w.offboard_margin(&info, asset, &script).unwrap();
		let min = Wallet::min_leaf(&info, asset).unwrap();
		// What the whole offboard of one such coin alone takes at least once
		// settled: its refresh fee in it is at most the full fee on its value.
		let need = least_whole(&schedule, min, refresh_fee(&schedule, 50_000, u32::MAX, now), margin).unwrap();
		assert!(need > min + margin, "the offboard's fees count: {}", need);

		// Each given up in a refresh of its own that waits for a round, a
		// settle asking for it: what it wants back is `wants`.
		let give_up = |w: &Wallet, row: &CoinRow, tag: u8, out: Value| {
			let pid = hex(&[tag; 32]);
			let body = json!({"inputs": [{"leaf_id": row.leaf_id}], "outputs": [out]});
			w.store.put_participation(&pid, &body.to_string(), &json!([row.leaf_id]).to_string(), "[]").unwrap();
			w.store.set_participation(&pid, "pending", None, None).unwrap();
			w.store.set_coin_state(&row.leaf_id, "given", &format!("participation {}", pid)).unwrap();
		};
		let leaf = |v: u64| json!({"leaf": {"asset": asset.to_string(), "value": v.to_string()}});
		let fee = refresh_fee(&schedule, 400_000, given_row.expiry, now);
		assert!(fee > 0, "a positive refresh fee");
		let net = 400_000 - fee;
		give_up(&w, &given_row, 0xa1, leaf(net));
		give_up(&w, &exact_row, 0xa2, leaf(need));
		give_up(&w, &short_row, 0xa3, leaf(need - 1));
		// Given up in an offboard: its round brings none of it back.
		give_up(&w, &gone_row, 0xa4, json!({"offboard": {"asset": asset.to_string(), "value": "49000"}}));
		w.keep_settling(&[given_row.leaf_id.clone(), exact_row.leaf_id.clone(), short_row.leaf_id.clone(), gone_row.leaf_id.clone()])
			.unwrap();

		// The given coin alone, and with a live one: the offboard waits for
		// its round, counting it at its value less the fee.
		for (named, live) in [(vec![given_row.leaf_id.clone()], 0u64), (vec![live_row.leaf_id.clone(), given_row.leaf_id.clone()], 300_000)] {
			match w.offboard_quote_of(asset, OffboardOf::Coins(&named), &script, None).unwrap_err() {
				Error::SettleFirst { coins, message, .. } => {
					assert_eq!(coins, vec![given_row.leaf_id.clone()], "{}", message);
					assert!(message.contains(&format!("hold {}, short of", live)), "{}", message);
					assert!(message.contains(&format!("{} more are given up in a round of the wallet's own that settles it", net)), "{}",
						message);
				},
				other => panic!("{:?}: expected settle_first, got {:?}", named, other),
			}
		}
		// What its round brings back covers the whole offboard to the atom:
		// it waits; an atom short, it is refused, saying why.
		let exact = vec![exact_row.leaf_id.clone()];
		match w.offboard_quote_of(asset, OffboardOf::Coins(&exact), &script, None).unwrap_err() {
			Error::SettleFirst { coins, .. } => assert_eq!(coins, exact),
			other => panic!("expected settle_first, got {:?}", other),
		}
		let short = vec![short_row.leaf_id.clone()];
		let e = w.offboard_quote_of(asset, OffboardOf::Coins(&short), &script, None).unwrap_err();
		assert!(matches!(e, Error::Refused(ref m) if m.contains(&format!("{} more once a round", need - 1))
			&& m.contains(&format!("short of the {} their whole offboard takes at least", need)) && m.contains(&short_row.leaf_id)), "{:?}", e);
		// A coin no round brings back is refused, named, never left out.
		let gone = vec![live_row.leaf_id.clone(), gone_row.leaf_id.clone()];
		let e = w.offboard_quote_of(asset, OffboardOf::Coins(&gone), &script, None).unwrap_err();
		assert!(matches!(e, Error::Refused(ref m) if m.contains(&gone_row.leaf_id) && m.contains("no round makes them")), "{:?}", e);
		assert!(state.submitted.lock().unwrap().is_empty(), "nothing was submitted");
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// The amount of a whole move: the fee is the schedule's, or one atom
	/// more where its rounding meets no amount exactly; never less.
	#[test]
	fn a_whole_move_pays_all_but_a_fee_never_short_of_the_schedule() {
		for (ppm, base) in [(0u64, "0"), (1_000, "0"), (1_000, "100"), (3_333, "7"), (999_999, "1")] {
			let s = json!({"offboard_ppm": ppm, "offboard_base": base});
			for total in [1u64, 50, 101, 1_000, 1_001, 1_002, 299_999, 300_000, 600_000, 1_234_567, u64::MAX / 4] {
				for (refresh, margin) in [(0u64, 0u64), (25, 60), (3_000, 61)] {
					match whole_amount(&s, total, refresh, margin) {
						None => assert!(total <= refresh + offboard_fee(&s, 1) + margin, "{} {} {} {}", ppm, total, refresh, margin),
						Some((a, fee)) => {
							assert_eq!(a + fee, total);
							let due = refresh + offboard_fee(&s, a) + margin;
							assert!(fee >= due && fee <= due + 1, "ppm {} total {}: fee {} due {}", ppm, total, fee, due);
							// The largest such amount.
							assert!(a + 1 + refresh + offboard_fee(&s, a + 1) + margin > total);
						},
					}
				}
			}
		}
	}

	/// A wallet of `n` plain coins of `asset`, each holding `value`, against
	/// a mock operator: its directory, the wallet, the operator's state, and
	/// the coins' ids.
	fn wallet_of_coins(tag: &str, key: u8, asset: AssetId, n: u8, value: u64)
		-> (std::path::PathBuf, Wallet, Arc<MockServerState>, Vec<String>)
	{
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[key; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let genesis = genesis_block().header.block_hash();
		let (mut rows, mut txs) = (vec![], vec![]);
		for i in 0..n {
			let (row, tx) = make_plain_board(&keys, op, genesis, asset, key.wrapping_add(i), value, "live");
			rows.push(row);
			txs.push(tx);
		}
		let (node, _) = mock_offboard_node(txs, vec![], asset);
		let state = Arc::new(MockServerState::default());
		let server = mock_offboard_server(mock_info(genesis, asset, op), genesis, op_key, state.clone());
		let (dir, w) = open_test_wallet(tag, &server, &node, genesis, op, Some(100_000), &rows);
		(dir, w, state, rows.into_iter().map(|r| r.leaf_id).collect())
	}

	/// Sets participation `pid` to `state` in the wallet's store, and has
	/// the operator answer its status the same.
	fn stands(w: &Wallet, server: &MockServerState, pid: &str, state: &str) {
		w.store.set_participation(pid, state, None, None).unwrap();
		*server.status.lock().unwrap() = Some((200, json!({"state": state, "attempt": 0})));
	}

	fn offboard_ids(w: &Wallet) -> Vec<Value> {
		w.store.meta(OFFBOARDS).unwrap().and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
	}

	/// arca #688: asked again without a payment id, an offboard of the same
	/// asset, amount and address that the wallet has not finished (its
	/// participation submitting, pending, issued or forfeiting) is the first:
	/// `already`, the same participation and coins, nothing more paid, as
	/// before payment ids. It is so for one first asked under a payment id
	/// too: an unnamed retry never pays twice.
	#[test]
	fn an_offboard_asked_again_without_a_payment_id_is_the_one_under_way() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[61; 32]).unwrap();
		let (dir, mut w, server, coins) = wallet_of_coins("688-unnamed", 61, asset, 2, 400_000);
		let script = offboard_test_script();

		let first = w.offboard(asset, 300_000, &script, None, None, None).unwrap();
		let pid = first["offboard"].as_str().unwrap().to_string();
		assert_eq!(first["state"], "pending");
		assert!(first.get("already").is_none() && first.get("payment_id").is_none(), "{}", first);
		let gives = first["gives"].clone();
		assert_eq!(gives.as_array().unwrap().len(), 1);
		assert_eq!(server.submitted.lock().unwrap().len(), 1);

		// Each state the wallet has not finished it in: the same, nothing
		// more paid, the coins still given up to it.
		for state in UNDER_WAY {
			stands(&w, &server, &pid, state);
			let posted = server.submitted.lock().unwrap().len();
			let again = w.offboard(asset, 300_000, &script, None, None, None).unwrap();
			assert_eq!((&again["offboard"], &again["already"], &again["gives"]), (&json!(pid), &json!(true), &gives), "{}: {}", state, again);
			assert!(again.get("payment_id").is_none(), "{}", again);
			assert!(again["note"].as_str().unwrap().contains("payment id of its own"), "{}", again);
			// Only one the operator never answered is posted again, as it stood.
			let reposted = server.submitted.lock().unwrap().len() - posted;
			assert_eq!(reposted, usize::from(state == "submitting"), "{}", state);
			for g in gives.as_array().unwrap() {
				assert_eq!(w.store.coin(g.as_str().unwrap()).unwrap().unwrap().state, "given");
			}
		}
		let other: Vec<&String> = coins.iter().filter(|c| json!([c]) != gives).collect();
		assert_eq!(other.len(), 1);
		assert_eq!(w.store.coin(other[0]).unwrap().unwrap().state, "live", "no other coin is touched");
		assert_eq!(offboard_ids(&w).len(), 1);

		// A second payment under an id, beside the first; then an unnamed
		// retry is the latest of the same offboards under way, named or not.
		*server.status.lock().unwrap() = None;
		let named = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some("invoice-2")).unwrap();
		assert!(named.get("already").is_none(), "{}", named);
		assert_eq!(named["gives"], json!([other[0]]));
		let again = w.offboard(asset, 300_000, &script, None, None, None).unwrap();
		assert_eq!((&again["offboard"], &again["already"], &again["payment_id"]), (&named["offboard"], &json!(true), &json!("invoice-2")),
			"{}", again);
		assert_eq!(offboard_ids(&w).len(), 2);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// arca #688: under a payment id, the offboard asked again under that id
	/// is that one, under way in every state the wallet has not finished it
	/// in; under another id, while the first is under way in each of those
	/// states, it is a second payment of the same amount to the same
	/// address: its own participation, giving up coins no other offboard
	/// gives up, the first untouched. Once the coins left fall short, another
	/// is refused and nothing else changes. Each is listed with its id, and
	/// each is moved on by `sync` on its own.
	#[test]
	fn a_payment_id_is_one_payment_and_another_id_is_another_paid_from_other_coins() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[62; 32]).unwrap();
		let (dir, mut w, server, coins) = wallet_of_coins("688-named", 62, asset, 5, 400_000);
		let script = offboard_test_script();

		let first = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some("rent-1")).unwrap();
		let p1 = first["offboard"].as_str().unwrap().to_string();
		assert_eq!((&first["payment_id"], &first["state"]), (&json!("rent-1"), &json!("pending")), "{}", first);
		assert!(first.get("already").is_none(), "{}", first);
		let g1 = first["gives"].as_array().unwrap()[0].as_str().unwrap().to_string();

		// The same id, asked again: the same payment, whatever its state.
		for state in UNDER_WAY {
			stands(&w, &server, &p1, state);
			let again = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some("rent-1")).unwrap();
			assert_eq!((&again["offboard"], &again["already"], &again["payment_id"], &again["gives"]),
				(&json!(p1), &json!(true), &json!("rent-1"), &json!([g1])), "{}: {}", state, again);
		}
		assert_eq!(offboard_ids(&w).len(), 1);

		// Another id while the first is under way in each state: another
		// payment each time, from a coin of its own.
		let mut paid = vec![(p1.clone(), g1.clone())];
		for state in UNDER_WAY {
			stands(&w, &server, &p1, state);
			let posted = server.submitted.lock().unwrap().len();
			let id = format!("rent-while-{}", state);
			let next = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some(&id)).unwrap();
			assert!(next.get("already").is_none(), "{}: {}", state, next);
			assert_eq!(next["payment_id"], json!(id));
			let pid = next["offboard"].as_str().unwrap().to_string();
			let gives: Vec<String> = serde_json::from_value(next["gives"].clone()).unwrap();
			assert_eq!(gives.len(), 1, "{}", next);
			assert!(paid.iter().all(|(p, g)| *p != pid && *g != gives[0]), "a participation and a coin of its own: {}", next);
			assert_eq!(server.submitted.lock().unwrap().len(), posted + 1, "only the new payment is posted");
			// The first untouched: its state, its coin given up to it.
			assert_eq!(w.store.participation_state(&p1).unwrap().as_deref(), Some(state));
			assert_eq!(w.store.coin(&g1).unwrap().unwrap().note, format!("offboard {}", p1));
			let c = w.store.coin(&gives[0]).unwrap().unwrap();
			assert_eq!((c.state.as_str(), c.note.as_str()), ("given", format!("offboard {}", pid).as_str()));
			paid.push((pid, gives[0].clone()));
		}
		stands(&w, &server, &p1, "pending");
		*server.status.lock().unwrap() = None;

		// Every coin is given up, each to one offboard, and the operator was
		// asked for five participations that give up no coin twice (the
		// first posted again as it stood once, asked again submitting).
		assert_eq!(paid.len(), 5);
		let mut all: Vec<&String> = paid.iter().map(|(_, g)| g).collect();
		all.sort();
		let mut held: Vec<&String> = coins.iter().collect();
		held.sort();
		assert_eq!(all, held);
		let mut submitted = server.submitted.lock().unwrap().clone();
		assert_eq!((submitted.len(), &submitted[1]), (6, &submitted[0]));
		submitted.remove(1);
		let mut inputs: Vec<String> = submitted.iter().flat_map(|b| b["inputs"].as_array().unwrap().iter()
			.map(|i| i["leaf_id"].as_str().unwrap().to_string()).collect::<Vec<_>>()).collect();
		assert_eq!(inputs.len(), 5);
		inputs.sort();
		inputs.dedup();
		assert_eq!(inputs.len(), 5, "no coin is given up twice");

		// The balance counts each coin once, given up, none live.
		let balance = w.balance().unwrap();
		assert_eq!(balance["arca"][asset.to_string()], json!({"given": "2000000"}), "{}", balance);
		assert_eq!(balance["held"][asset.to_string()], json!("2000000"), "{}", balance);

		// Short now: a sixth is refused, and nothing changes.
		let before: Vec<(String, Option<String>, String)> = paid.iter().map(|(p, g)| (p.clone(), w.store.participation_state(p).unwrap(),
			w.store.coin(g).unwrap().unwrap().note)).collect();
		let err = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some("rent-6")).unwrap_err();
		assert!(matches!(err, Error::Refused(_) | Error::Short { .. }), "{:?}", err);
		assert_eq!(server.submitted.lock().unwrap().len(), 6);
		assert_eq!(offboard_ids(&w).len(), 5);
		let after: Vec<(String, Option<String>, String)> = paid.iter().map(|(p, g)| (p.clone(), w.store.participation_state(p).unwrap(),
			w.store.coin(g).unwrap().unwrap().note)).collect();
		assert_eq!(before, after);
		// The same coins named for another id: given up already, refused.
		let named = [g1.clone()];
		assert!(w.offboard_of(asset, OffboardOf::Coins(&named), &script, None, None, None, Some("rent-7")).is_err());
		assert_eq!(server.submitted.lock().unwrap().len(), 6);

		// Each listed, with its id.
		let list = w.offboards().unwrap();
		let ids: Vec<&str> = list.as_array().unwrap().iter().map(|o| o["payment_id"].as_str().unwrap()).collect();
		assert_eq!(ids, ["rent-1", "rent-while-submitting", "rent-while-pending", "rent-while-issued", "rent-while-forfeiting"]);
		assert!(list.as_array().unwrap().iter().all(|o| o["state"] == "waiting"), "{}", list);

		// Two released by one round: `sync` records each one's own output.
		let round = Txid::from_slice(&[0x68; 32]).unwrap().to_string();
		for (vout, (pid, _)) in paid.iter().take(2).enumerate() {
			w.store.set_participation(pid, "released", Some(&hex(&[vout as u8 + 1; 32])), Some(&round)).unwrap();
			w.store.set_participation_news(pid, &json!({"round": round, "offboards": [{"vout": vout, "reclaim_units": 1}]}).to_string()).unwrap();
		}
		let moved = w.progress_offboards().unwrap();
		assert_eq!(moved.len(), 2, "{:?}", moved);
		let list = offboard_ids(&w);
		assert_eq!((list[0]["at"].as_str(), list[1]["at"].as_str()), (Some(format!("{}:0", round).as_str()), Some(format!("{}:1", round).as_str())));
		assert!(list[2..].iter().all(|e| e["at"].is_null()));

		// Paid: asked again under its id, answered so, nothing more paid.
		let again = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some("rent-1")).unwrap();
		assert_eq!((&again["offboard"], &again["already"], &again["state"], &again["output"]),
			(&json!(p1), &json!(true), &json!("released"), &json!(format!("{}:0", round))), "{}", again);
		assert_eq!(server.submitted.lock().unwrap().len(), 6);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// arca #688: a payment id names one payment. One that names an offboard
	/// of another amount or address is refused, nothing asked. One whose
	/// offboard ended without paying (void) is made anew under it, its coins
	/// the wallet's again; asked again then, it is the new one.
	#[test]
	fn a_payment_id_of_another_payment_is_refused_and_one_not_paid_is_made_anew() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[63; 32]).unwrap();
		let (dir, mut w, server, _) = wallet_of_coins("688-anew", 63, asset, 2, 400_000);
		let script = offboard_test_script();

		let first = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some("inv-1")).unwrap();
		let p1 = first["offboard"].as_str().unwrap().to_string();
		let g1 = first["gives"][0].as_str().unwrap().to_string();

		let err = w.offboard_of(asset, OffboardOf::Amount(300_001), &script, None, None, None, Some("inv-1")).unwrap_err();
		assert!(matches!(err, Error::Refused(ref m) if m.contains("payment id inv-1 names offboard") && m.contains(&p1)), "{:?}", err);
		let mut elsewhere = script.to_bytes();
		elsewhere[2] ^= 1;
		let err = w.offboard_of(asset, OffboardOf::Amount(300_000), &Script::from(elsewhere), None, None, None, Some("inv-1")).unwrap_err();
		assert!(matches!(err, Error::Refused(ref m) if m.contains("names offboard")), "{:?}", err);
		assert_eq!(server.submitted.lock().unwrap().len(), 1);

		// Void: the operator dropped it, the coin is the wallet's again.
		w.store.set_participation(&p1, "void", None, None).unwrap();
		w.store.set_coin_state(&g1, "live", "").unwrap();
		*server.status.lock().unwrap() = Some((404, json!({"error": {"code": "unknown_participation", "message": "unknown"}})));
		let anew = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some("inv-1")).unwrap();
		assert!(anew.get("already").is_none(), "{}", anew);
		assert_eq!(anew["payment_id"], "inv-1");
		let p2 = anew["offboard"].as_str().unwrap().to_string();
		assert_ne!(p2, p1);
		assert_eq!(server.submitted.lock().unwrap().len(), 2);
		*server.status.lock().unwrap() = None;
		let again = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some("inv-1")).unwrap();
		assert_eq!((&again["offboard"], &again["already"]), (&json!(p2), &json!(true)), "{}", again);
		assert_eq!(server.submitted.lock().unwrap().len(), 2);
		let list = w.offboards().unwrap();
		let states: Vec<(&str, &str, &str)> = list.as_array().unwrap().iter()
			.map(|o| (o["offboard"].as_str().unwrap(), o["payment_id"].as_str().unwrap(), o["state"].as_str().unwrap())).collect();
		assert_eq!(states, [(p1.as_str(), "inv-1", "not_made"), (p2.as_str(), "inv-1", "waiting")]);

		// A payment id is checked before anything is asked.
		let long = "x".repeat(MAX_PAYMENT_ID + 1);
		for bad in ["", "   ", long.as_str(), "a\nb"] {
			let err = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some(bad)).unwrap_err();
			assert!(matches!(err, Error::Parse(_)), "{:?}", err);
		}
		assert_eq!(server.submitted.lock().unwrap().len(), 2);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// arca #688: an offboard the wallet read as refused that the operator
	/// holds all the same (its answer misread on its way back) is, asked
	/// again under its payment id, that one, under way. Under another id, a
	/// plan whose coins make that very participation (no change) is never
	/// taken for it: those coins are given up to it again and the payment is
	/// planned from the coins left, or refused when the named coins were
	/// those.
	#[test]
	fn a_payment_id_never_joins_a_participation_of_another_id_the_operator_holds() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[64; 32]).unwrap();
		let (dir, mut w, server, coins) = wallet_of_coins("688-misread", 64, asset, 2, 400_000);
		let script = offboard_test_script();

		// The whole of one coin less the fee, by amount: no change.
		let whole = w.offboard_quote_of(asset, OffboardOf::Coins(&coins[..1]), &script, None).unwrap();
		let amount: u64 = whole["amount"].as_str().unwrap().parse().unwrap();
		let q = w.offboard_quote(asset, amount, &script, None).unwrap();
		assert_eq!((q["change"].as_str(), q["gives"].as_array().map(Vec::len)), (Some("0"), Some(1)), "{}", q);

		let first = w.offboard_of(asset, OffboardOf::Amount(amount), &script, None, None, None, Some("a")).unwrap();
		let p1 = first["offboard"].as_str().unwrap().to_string();
		let g1 = first["gives"][0].as_str().unwrap().to_string();
		let misread = |w: &Wallet| {
			w.store.set_participation(&p1, "refused", None, None).unwrap();
			w.store.set_coin_state(&g1, "live", "").unwrap();
		};

		// Under its own id: the operator holds it, so it goes on.
		misread(&w);
		let again = w.offboard_of(asset, OffboardOf::Amount(amount), &script, None, None, None, Some("a")).unwrap();
		assert_eq!((&again["offboard"], &again["already"]), (&json!(p1), &json!(true)), "{}", again);
		assert_eq!(w.store.coin(&g1).unwrap().unwrap().state, "given");
		assert_eq!(server.submitted.lock().unwrap().len(), 1);

		// Under another id: the same coin would make p1, which is "a"'s.
		misread(&w);
		let second = w.offboard_of(asset, OffboardOf::Amount(amount), &script, None, None, None, Some("b")).unwrap();
		assert!(second.get("already").is_none(), "{}", second);
		let g2 = second["gives"][0].as_str().unwrap().to_string();
		assert_ne!(g2, g1);
		assert_ne!(second["offboard"], json!(p1));
		assert_eq!(w.store.coin(&g1).unwrap().unwrap().note, format!("offboard {}", p1));
		assert_eq!(w.store.participation_state(&p1).unwrap().as_deref(), Some("pending"));
		assert_eq!(server.submitted.lock().unwrap().len(), 2);

		// The whole of that coin named under a third id: refused, the coin
		// given up to p1 again, nothing posted.
		misread(&w);
		let named = [g1.clone()];
		let err = w.offboard_of(asset, OffboardOf::Coins(&named), &script, None, None, None, Some("c")).unwrap_err();
		assert!(matches!(err, Error::Refused(_)), "{:?}", err);
		assert_eq!(w.store.coin(&g1).unwrap().unwrap().note, format!("offboard {}", p1));
		assert_eq!(server.submitted.lock().unwrap().len(), 2);
		assert_eq!(offboard_ids(&w).len(), 2);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// arca #688: an offboard the wallet read as refused that the operator
	/// holds all the same (its answer misread on its way back), asked again
	/// without a payment id, is that one (`already`), its coin given up to it
	/// again, nothing posted: the operator is asked first. So it is though a
	/// plan made now would make another participation, its change taking a
	/// fresh key, from the coin live again or, that coin not live, from one
	/// of the spare coins. An answer not had stops the retry, nothing posted
	/// and nothing changed; only once the operator holds none of it is the
	/// payment made anew, and that one is then the one asked again.
	#[test]
	fn an_unnamed_retry_after_a_misread_refusal_is_the_payment_the_operator_holds() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[66; 32]).unwrap();
		let (dir, mut w, server, coins) = wallet_of_coins("688-unnamed-misread", 66, asset, 3, 400_000);
		let script = offboard_test_script();

		let first = w.offboard(asset, 300_000, &script, None, None, None).unwrap();
		let p1 = first["offboard"].as_str().unwrap().to_string();
		assert_eq!(first["gives"].as_array().unwrap().len(), 1, "{}", first);
		let g1 = first["gives"][0].as_str().unwrap().to_string();
		assert_ne!(first["change"], json!("0"), "with change, a plan made again is another participation: {}", first);
		let spare: Vec<&String> = coins.iter().filter(|c| **c != g1).collect();
		assert_eq!(spare.len(), 2);
		// As `submit` leaves a refusal: the participation refused, its coin
		// the wallet's again (`live`, or `offered` where an accepted swap
		// holds it, so that a plan would take a spare coin).
		let misread = |w: &Wallet, coin: (&str, &str)| {
			w.store.set_participation(&p1, "refused", None, None).unwrap();
			w.store.set_coin_state(&g1, coin.0, coin.1).unwrap();
		};

		for coin in [("live", ""), ("offered", "swap 6868")] {
			misread(&w, coin);
			let (posted, asked) = (server.submitted.lock().unwrap().len(), server.status_calls.load(Ordering::SeqCst));
			let again = w.offboard(asset, 300_000, &script, None, None, None).unwrap();
			assert_eq!((&again["offboard"], &again["already"], &again["state"], &again["gives"]),
				(&json!(p1), &json!(true), &json!("pending"), &json!([g1])), "{:?}: {}", coin, again);
			assert_eq!(server.status_calls.load(Ordering::SeqCst), asked + 1, "the operator is asked");
			assert_eq!(server.submitted.lock().unwrap().len(), posted, "nothing posted: {:?}", coin);
			let c = w.store.coin(&g1).unwrap().unwrap();
			assert_eq!((c.state.as_str(), c.note.as_str()), ("given", format!("offboard {}", p1).as_str()));
			assert_eq!(w.store.participation_state(&p1).unwrap().as_deref(), Some("pending"));
			for s in &spare {
				assert_eq!(w.store.coin(s).unwrap().unwrap().state, "live", "a spare coin untouched");
			}
			assert_eq!(offboard_ids(&w).len(), 1);
		}
		assert_eq!(server.submitted.lock().unwrap().len(), 1);

		// The operator's answer not had: nothing is planned, nothing changes.
		misread(&w, ("live", ""));
		*server.status.lock().unwrap() = Some((500, json!({"error": {"code": "internal", "message": "the operator's store did not answer"}})));
		let err = w.offboard(asset, 300_000, &script, None, None, None).unwrap_err();
		assert!(matches!(err, Error::Unreachable(ref m) if m.starts_with("participation_status")), "{:?}", err);
		assert_eq!(server.submitted.lock().unwrap().len(), 1);
		assert_eq!(w.store.participation_state(&p1).unwrap().as_deref(), Some("refused"));
		assert!(coins.iter().all(|c| w.store.coin(c).unwrap().unwrap().state == "live"));
		assert_eq!(offboard_ids(&w).len(), 1);

		// The operator holds none of it: nothing was paid, and it is made anew;
		// asked again then, it is the new one.
		*server.status.lock().unwrap() = Some((404, json!({"error": {"code": "unknown_participation", "message": "unknown"}})));
		let anew = w.offboard(asset, 300_000, &script, None, None, None).unwrap();
		assert!(anew.get("already").is_none(), "{}", anew);
		let p2 = anew["offboard"].as_str().unwrap().to_string();
		assert_ne!(p2, p1);
		assert_eq!(server.submitted.lock().unwrap().len(), 2);
		*server.status.lock().unwrap() = None;
		let again = w.offboard(asset, 300_000, &script, None, None, None).unwrap();
		assert_eq!((&again["offboard"], &again["already"]), (&json!(p2), &json!(true)), "{}", again);
		assert_eq!(server.submitted.lock().unwrap().len(), 2);
		assert_eq!(offboard_ids(&w).len(), 2);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// arca #688: under one payment id an offboard is asked one way, by
	/// amount or of named coins, the two paying out differently. Asked by
	/// amount (with change) and again of the coin it gave up, or of a named
	/// coin and again by the amount it paid, it is refused whatever the first
	/// stands at (under way, paid, void, expired), nothing posted and nothing
	/// changed. Asked the same way, it is made anew once over, and goes on
	/// under way. A record from before the way was kept is matched as it was,
	/// save one that made change, which was by amount.
	#[test]
	fn a_payment_id_is_asked_by_amount_or_of_named_coins_alone() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[67; 32]).unwrap();
		let (dir, mut w, server, coins) = wallet_of_coins("688-of", 67, asset, 4, 400_000);
		let script = offboard_test_script();

		let by_amount = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some("by-amount")).unwrap();
		let pa = by_amount["offboard"].as_str().unwrap().to_string();
		let ga = by_amount["gives"][0].as_str().unwrap().to_string();
		assert_ne!(by_amount["change"], json!("0"), "{}", by_amount);
		let gb = coins.iter().find(|c| **c != ga).unwrap().clone();
		let (of_ga, of_gb) = ([ga.clone()], [gb.clone()]);
		let by_coins = w.offboard_of(asset, OffboardOf::Coins(&of_gb), &script, None, None, None, Some("by-coins")).unwrap();
		let pb = by_coins["offboard"].as_str().unwrap().to_string();
		let whole: u64 = by_coins["amount"].as_str().unwrap().parse().unwrap();
		assert_eq!(by_coins["change"], json!("0"), "{}", by_coins);
		let kept: Vec<(Value, Value)> = offboard_ids(&w).iter().map(|e| (e["payment_id"].clone(), e["of"].clone())).collect();
		assert_eq!(kept, [(json!("by-amount"), json!("amount")), (json!("by-coins"), json!("coins"))]);
		assert_eq!(server.submitted.lock().unwrap().len(), 2);

		for state in ["pending", "released", "void", "expired"] {
			for (pid, coin) in [(&pa, &ga), (&pb, &gb)] {
				w.store.set_participation(pid, state, None, None).unwrap();
				if matches!(state, "void" | "expired") {
					w.store.set_coin_state(coin, "live", "").unwrap();
				}
			}
			// Amount, then coins: the coin the amount gave up, named whole.
			let err = w.offboard_of(asset, OffboardOf::Coins(&of_ga), &script, None, None, None, Some("by-amount")).unwrap_err();
			assert!(matches!(err, Error::Refused(ref m) if m.contains("payment id by-amount names offboard") && m.contains(&pa)
				&& m.contains("asked by amount")), "{}: {:?}", state, err);
			// Coins, then amount: the very amount the named coin paid.
			let err = w.offboard_of(asset, OffboardOf::Amount(whole), &script, None, None, None, Some("by-coins")).unwrap_err();
			assert!(matches!(err, Error::Refused(ref m) if m.contains("payment id by-coins names offboard") && m.contains(&pb)
				&& m.contains("asked of named coins")), "{}: {:?}", state, err);
			assert_eq!(server.submitted.lock().unwrap().len(), 2, "{}", state);
			assert_eq!(server.status_calls.load(Ordering::SeqCst), 0, "{}", state);
			for pid in [&pa, &pb] {
				assert_eq!(w.store.participation_state(pid).unwrap().as_deref(), Some(state));
			}
			assert_eq!(offboard_ids(&w).len(), 2);
		}

		// Asked the same way, once over: made anew under each id, then under
		// way, each the one asked again.
		*server.status.lock().unwrap() = Some((404, json!({"error": {"code": "unknown_participation", "message": "unknown"}})));
		let b2 = w.offboard_of(asset, OffboardOf::Coins(&of_gb), &script, None, None, None, Some("by-coins")).unwrap();
		let a2 = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some("by-amount")).unwrap();
		for (anew, first) in [(&a2, &pa), (&b2, &pb)] {
			assert!(anew.get("already").is_none() && anew["offboard"] != json!(first), "{}", anew);
		}
		assert_eq!(server.submitted.lock().unwrap().len(), 4);
		*server.status.lock().unwrap() = None;
		let again = w.offboard_of(asset, OffboardOf::Amount(300_000), &script, None, None, None, Some("by-amount")).unwrap();
		assert_eq!((&again["offboard"], &again["already"]), (&a2["offboard"], &json!(true)), "{}", again);
		let again = w.offboard_of(asset, OffboardOf::Coins(&of_gb), &script, None, None, None, Some("by-coins")).unwrap();
		assert_eq!((&again["offboard"], &again["already"]), (&b2["offboard"], &json!(true)), "{}", again);

		// Records from before the way was kept: the one that made change was
		// by amount, and named coins under its id are refused still; of the
		// other nothing is known, and it is matched as it was.
		let mut list = offboard_ids(&w);
		for e in list.iter_mut() {
			e.as_object_mut().unwrap().remove("of");
		}
		w.store.set_meta(OFFBOARDS, &Value::Array(list).to_string()).unwrap();
		let a2_coins: Vec<String> = serde_json::from_value(a2["gives"].clone()).unwrap();
		let err = w.offboard_of(asset, OffboardOf::Coins(&a2_coins), &script, None, None, None, Some("by-amount")).unwrap_err();
		assert!(matches!(err, Error::Refused(ref m) if m.contains("asked by amount")), "{:?}", err);
		let b2_amount: u64 = b2["amount"].as_str().unwrap().parse().unwrap();
		let again = w.offboard_of(asset, OffboardOf::Amount(b2_amount), &script, None, None, None, Some("by-coins")).unwrap();
		assert_eq!((&again["offboard"], &again["already"]), (&b2["offboard"], &json!(true)), "{}", again);
		assert_eq!(server.submitted.lock().unwrap().len(), 4);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// arca #688: an offboard's `payment_id` through the commands: kept and
	/// answered; empty, white space alone, too long, not text or holding a
	/// control character, refused before anything is asked.
	#[test]
	fn the_offboard_command_takes_a_payment_id() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[65; 32]).unwrap();
		let (dir, mut w, server, _) = wallet_of_coins("688-command", 65, asset, 2, 400_000);
		let script = hex(offboard_test_script().as_bytes());
		let args = |id: Value| json!({"asset": asset.to_string(), "amount": "300000", "script": script, "payment_id": id});
		for bad in [json!(""), json!("   "), json!("x".repeat(MAX_PAYMENT_ID + 1)), json!(7), json!("tab\there")] {
			let err = super::super::command::run(&mut w, "offboard", &args(bad.clone())).unwrap_err();
			assert!(matches!(err, Error::Parse(_)), "{}: {:?}", bad, err);
		}
		assert!(server.submitted.lock().unwrap().is_empty());
		let a = super::super::command::run(&mut w, "offboard", &args(json!("x".repeat(MAX_PAYMENT_ID)))).unwrap()["result"].clone();
		assert_eq!(a["payment_id"], json!("x".repeat(MAX_PAYMENT_ID)));
		let b = super::super::command::run(&mut w, "offboard", &args(json!("second"))).unwrap()["result"].clone();
		assert!(b.get("already").is_none() && b["offboard"] != a["offboard"], "{}", b);
		let again = super::super::command::run(&mut w, "offboard", &args(json!("second"))).unwrap()["result"].clone();
		assert_eq!((&again["offboard"], &again["already"]), (&b["offboard"], &json!(true)));
		// Without one: the latest of the same under way, as before.
		let mut unnamed = args(Value::Null);
		unnamed.as_object_mut().unwrap().remove("payment_id");
		let again = super::super::command::run(&mut w, "offboard", &unnamed).unwrap()["result"].clone();
		assert_eq!((&again["offboard"], &again["already"]), (&b["offboard"], &json!(true)));
		assert_eq!(server.submitted.lock().unwrap().len(), 2);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// web wallet #750: a send to a request naming a channel of the
	/// receiver's, from a wallet whose channel pays it, is held to what was
	/// shown before the channel's state is signed (`Wallet::by_channel`):
	/// shown to another channel, of another amount or asset, or to a leaf,
	/// it is refused with the operator asked nothing of the channel (not its
	/// state, not an update) and not a row of the store changed. On its
	/// quote, the state is signed and sent: refused by the operator, the
	/// payment is not made to a leaf instead, and the refusal says why;
	/// co-signed, it is paid over the channel. (Here beside the channel
	/// fixtures; the send is `pay`'s.)
	#[test]
	fn a_send_over_a_channel_is_held_to_what_was_shown_before_its_state_is_signed() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[23; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[66; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		// The wallet's side of the channel: 2,000,000 less the operator's
		// 1,500,000.
		let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 90, 2_000_000, 1_500_000, TEST_NOW + 20 * 86_400, "live");
		let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
		let mut cs = HashMap::new();
		cs.insert(ch.leaf_id.clone(), channel_state_reply(&ch, &op_key, None, 0, false));
		let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
		let server = mock_offboard_server(mock_info(genesis, asset, op), genesis, op_key, state.clone());
		let (dir, mut w) = open_test_wallet("750-channel", &server, &node, genesis, op, None, std::slice::from_ref(&ch.row));
		// A receiver's request naming its channel in the asset.
		let theirs = hex(&[0x5c; 32]);
		let req = json!({"kind": "request", "genesis_hash": genesis.to_string(), "operator": op.to_string(), "asset": asset.to_string(),
			"channels": {asset.to_string(): theirs}});
		let req = format!("{}{}", w.spelling.request, hex(req.to_string().as_bytes()));
		let q = w.send_quote_routed(&req, Some(5_000), Some(asset), None).unwrap();
		assert_eq!(q, json!({"route": "channel", "asset": asset.to_string(), "value": "5000", "fee": "0", "to": theirs}));
		let before = super::super::pay::tests::store_rows(&w);
		let channel_calls = || (state.channel_state_calls.load(Ordering::SeqCst), state.channel_update_calls.load(Ordering::SeqCst));

		let changed = |k: &str, v: Value| { let mut s = q.clone(); s[k] = v; s };
		let leaf = json!({"route": "leaf", "asset": asset.to_string(), "value": "5000", "fee": "120", "inputs": [ch.leaf_id],
			"change": Value::Null});
		let now = |k: &str| format!("refused: the payment's {} changed since it was shown: it is now {}; no payment is signed", k, q[k]);
		for (route, shown, said) in [
			(None, changed("to", json!(hex(&[0x5d; 32]))), now("to")),
			(Some("channel"), changed("value", json!("4000")), now("value")),
			(None, changed("asset", json!(AssetId::from_slice(&[67; 32]).unwrap().to_string())), now("asset")),
			(None, leaf, now("route")),
		] {
			state.asked.lock().unwrap().clear();
			let e = w.send_shown(&req, Some(5_000), Some(asset), route, Some(&shown), Some(0)).unwrap_err();
			assert!(matches!(e, Error::Refused(_)), "{:?}", e);
			assert_eq!(e.to_string(), said);
			assert_eq!(channel_calls(), (0, 0), "{}", said);
			let asked = state.asked.lock().unwrap().clone();
			assert!(asked.iter().all(|p| p == "/v1/info"), "{}: the operator was asked more than its terms: {:?}", said, asked);
			assert_eq!(super::super::pay::tests::store_rows(&w), before, "{}", said);
		}

		// On its quote, its state is signed and sent. The operator refuses
		// it: shown over a channel, the payment is not made to a leaf.
		*state.update_answer.lock().unwrap() = Some(Err((409, json!({"error": {"code": "channel_state",
			"message": "the operator takes no state of this channel now"}}))));
		state.asked.lock().unwrap().clear();
		let e = w.send_shown(&req, Some(5_000), Some(asset), None, Some(&q), Some(0)).unwrap_err();
		assert!(matches!(e, Error::Refused(_)), "{:?}", e);
		let said = e.to_string();
		assert!(said.starts_with("refused: not paid over a channel: ") && said.contains("the operator takes no state of this channel now"),
			"{}", said);
		assert!(said.ends_with("; the payment shown was over a channel, so it is not paid to a leaf instead, and no payment to a leaf is \
			signed"), "{}", said);
		assert_eq!(channel_calls(), (1, 1));
		let asked = state.asked.lock().unwrap().clone();
		assert!(!asked.iter().any(|p| p.starts_with("/v1/cosign_transfer")), "{:?}", asked);
		assert!(!w.channel_pending(&ch.leaf_id).unwrap());

		// Co-signed: paid over the channel, the wallet's side 5,000 less.
		*state.update_answer.lock().unwrap() = Some(Ok(ch.policy));
		let v = w.send_shown(&req, Some(5_000), Some(asset), None, Some(&q), Some(0)).unwrap();
		assert_eq!((&v["route"], &v["sent"]), (&json!("channel"), &json!({"asset": asset.to_string(), "value": "5000", "to": theirs})), "{}", v);
		assert_eq!(v["channel"]["balance"], json!("495000"), "{}", v);
		assert_eq!(channel_calls(), (2, 2));
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// The preimage of the offboards below, which the operator withholds.
	const SECRET: [u8; 32] = [0x5a; 32];
	/// The median time a relative lock on the mock node's block 1 counts from.
	const ROUND_TIME: u32 = TEST_NOW - 1_000;
	/// 518,144 s: the operator's reclaim of the offboards below.
	const RECLAIM_UNITS: u16 = 1_012;
	const REFUND_UNITS: u16 = 270;
	const VALUE: u64 = 1_000_000;

	/// A wallet whose one coin, a plain leaf, is given up for an offboard of
	/// nine tenths of it in a round final at its node, whose forfeit the operator
	/// waits for.
	struct Withheld {
		dir: std::path::PathBuf,
		w: Wallet,
		node: String,
		op: elements::secp256k1_zkp::XOnlyPublicKey,
		genesis: BlockHash,
		moving: Arc<Moving>,
		server: Arc<MockServerState>,
		pid: String,
		leaf: String,
		round: Transaction,
		policy: OffboardPolicy,
		/// An output a final transaction made and another final one spent.
		taken: OutPoint,
	}

	impl Withheld {
		fn new(tag: &str, key: u8, reclaim: u16) -> Withheld {
			Self::of(tag, key, reclaim, VALUE)
		}

		/// [`Self::new`] with a coin of `value`.
		fn of(tag: &str, key: u8, reclaim: u16, value: u64) -> Withheld {
			let paid = value / 10 * 9;
			let secp = Secp256k1::new();
			let op_key = Keypair::from_seckey_slice(&secp, &[key; 32]).unwrap();
			let op = op_key.x_only_public_key().0;
			let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
			let genesis = genesis_block().header.block_hash();
			let asset = AssetId::from_slice(&[key; 32]).unwrap();
			let (mut row, batch) = make_plain_leaf(&keys, op, genesis, asset, key, value, TEST_NOW + 25 * 86_400);
			row.state = "given".into();
			let policy = OffboardPolicy {
				unlock_hash: sha256::Hash::hash(&SECRET).to_byte_array(),
				destination: ExplicitOutput::new(asset, paid, offboard_test_script()), operator: op,
				reclaim_delay: RelativeTime::from_units(reclaim).unwrap(),
			};
			let round = Transaction { version: 2, lock_time: LockTime::ZERO,
				input: vec![TxIn { previous_output: OutPoint::new(Txid::from_byte_array([key; 32]), 0), ..Default::default() }],
				output: vec![policy.output(1_000).txout(), ExplicitOutput::new(asset, 1_000, ConnectorPolicy { operator: op }.script_pubkey()).txout()] };
			let moving = Arc::new(Moving { now: TEST_NOW.into(), sent: Mutex::new(vec![]) });
			let made = Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![],
				output: vec![ExplicitOutput::new(asset, 1_000, offboard_test_script()).txout()] };
			let taken = OutPoint::new(made.txid(), 0);
			let taker = Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![TxIn { previous_output: taken, ..Default::default() }],
				output: made.output.clone() };
			let (node, _) = mock_moving_node(vec![batch, round.clone(), made, taker], vec![], asset, Some(moving.clone()));
			let server = Arc::new(MockServerState::default());
			// The operator publishes a floor of a quarter of the coin.
			let mut info = mock_info(genesis, asset, op);
			info["fees"]["floors"] = json!([{"asset": asset.to_string(), "floor_per_kvb": (value / 4).to_string()}]);
			info["watchtowers"] = json!(["http://127.0.0.1:1"]);
			let url = mock_offboard_server(info, genesis, op_key, server.clone());
			let (dir, w) = open_test_wallet(tag, &url, &node, genesis, op, Some(100_000), std::slice::from_ref(&row));
			let pid = hex(&[key; 32]);
			let wanted = json!([{"offboard": {"asset": asset.to_string(), "value": paid.to_string(), "script": hex(offboard_test_script().as_bytes())}}]);
			w.store.put_participation(&pid, "{}", &json!([row.leaf_id]).to_string(), &wanted.to_string()).unwrap();
			let v = Withheld { dir, w, node, op, genesis, moving, server, pid, leaf: row.leaf_id, round, policy, taken };
			v.w.store.set_participation(&v.pid, "pending", None, None).unwrap();
			v.asks(700, REFUND_UNITS as u64);
			v
		}

		/// The operator asks for the forfeit with `margin` and `refund`.
		fn asks(&self, margin: u64, refund: u64) {
			let d = &self.policy.destination;
			*self.server.status.lock().unwrap() = Some((200, json!({"participation_id": self.pid, "state": "issued", "attempt": 0,
				"round": {"txid": self.round.txid().to_string(), "connector_vout": 1}, "unlock_hash": hex(&self.policy.unlock_hash),
				"refund_delay_units": refund, "inputs": [{"leaf_id": self.leaf, "margin": margin.to_string()}],
				"outputs": [{"kind": "offboard", "asset": d.asset.to_string(), "value": d.value.to_string(),
					"reclaim_delay_units": self.policy.reclaim_delay.units(), "offboard_vout": 0}]})));
		}

		fn at(&self, now: u32) {
			self.moving.now.store(now, Ordering::SeqCst);
			self.w.chain.drop_view();
		}

		fn state(&self) -> String {
			self.w.store.coin(&self.leaf).unwrap().unwrap().state
		}

		/// The refusal of the forfeit step, nothing signed.
		fn refused(&mut self) -> String {
			let out = self.w.progress_participations().unwrap();
			assert!(self.server.forfeits.lock().unwrap().is_empty(), "a forfeit left the wallet: {:?}", out);
			assert!(self.w.store.forfeits_of(&self.leaf).unwrap().is_empty(), "no forfeit is signed");
			assert_eq!(self.state(), "given");
			out[0]["refused"].as_str().unwrap_or_else(|| panic!("no refusal: {:?}", out)).to_string()
		}

		fn hand_over(&mut self) {
			let out = self.w.progress_participations().unwrap();
			assert_eq!(out[0]["state"], "forfeiting", "{:?}", out);
			assert_eq!(self.server.forfeits.lock().unwrap().len(), 1, "{:?}", out);
			assert_eq!(self.state(), "forfeited");
		}

		/// The slack the reclaim leaves: past a day, the coin's exit delay and
		/// the refund delay.
		fn slack(&self) -> u32 {
			(self.policy.reclaim_delay.seconds() - 86_400 - (254 + REFUND_UNITS as u64) * 512) as u32
		}
	}

	impl Drop for Withheld {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.dir);
		}
	}

	/// A plain leaf of `value` alone in a batch that expires at `expiry`: its
	/// row and the batch's transaction.
	fn make_plain_leaf(keys: &Keys, op: elements::secp256k1_zkp::XOnlyPublicKey, genesis: BlockHash, asset: AssetId, nonce_byte: u8, value: u64,
		expiry: u32) -> (CoinRow, Transaction)
	{
		let owner_nonce = [nonce_byte; 32];
		let preimage = [nonce_byte.wrapping_add(100); 32];
		let delay = RelativeTime::from_units(254).unwrap();
		let spec = LeafSpec {
			template: Template::Vtxo1, owner: keys.leaf_xonly(&owner_nonce).unwrap(), value, owner_nonce,
			operator_nonce: [nonce_byte.wrapping_add(50); 32], exit_delay: delay, unlock_hash: sha256::Hash::hash(&preimage).to_byte_array(),
			htlc: None, order: None, landing: None, channel: None, claim: None,
		};
		let issuance_in = TxIn {
			previous_output: OutPoint::new(Txid::from_byte_array([nonce_byte.wrapping_add(17); 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK, asset_entropy: [nonce_byte.wrapping_add(33); 32],
				amount: elements::confidential::Value::Explicit(1), inflation_keys: elements::confidential::Value::Null, ..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = ClockSchedule::new(token, op, delay, vec![MedianTime::from_consensus(expiry).unwrap()]).unwrap();
		let tree = Tree::build(TreeParams {
			asset, chain: Chain::new(genesis), schedule: schedule.clone(), burn: false, delegated_reclaim: false, radix: 4,
			reserve: ReserveRule::Fixed { node: 1_000, entry: 1_000 }, min_leaf: 1_000,
		}, &[spec]).unwrap();
		let tx = Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![issuance_in],
			output: vec![tree.batch_output().txout(), ExplicitOutput::new(token, 1, schedule.clock0_script_pubkey()).txout()] };
		let record = tree.record(0);
		let branch = record.branch().unwrap();
		let time = MedianTime::from_consensus(TEST_NOW - 3_600).unwrap();
		let auths = branch.nodes.iter().map(|n| (sign(&keys.leaf(&owner_nonce).unwrap(), &n.unroll_authorisation(time).digest), time)).collect();
		(CoinRow {
			leaf_id: branch.leaf_id().to_string(), owner_nonce, kind: "leaf".into(), asset: asset.to_string(), value,
			record: CoinRecord::Leaf { record, preimage, auths }.to_bytes().unwrap(), salt: branch.leaf.salt, state: "live".into(),
			note: String::new(), expiry, bases: vec![tx.txid().to_string()], spent_by: None,
		}, tx)
	}

	#[test]
	fn a_forfeit_that_leaves_the_coin_to_its_fee_is_refused_whatever_floor_the_operator_publishes() {
		let mut t = Withheld::new("margin-inflated", 0x61, RECLAIM_UNITS);
		for margin in [VALUE - 1, VALUE / 2, VALUE / 4 + 1, VALUE / 100 + 1, 2_000] {
			t.asks(margin, REFUND_UNITS as u64);
			let e = t.refused();
			assert!(e.contains(&format!("would leave {} atoms uncommitted", margin)), "{}", e);
		}
		// What a forfeit needs at the wallet's own floor is signed.
		t.asks(700, REFUND_UNITS as u64);
		t.hand_over();
	}

	/// A forfeit's fee is what it is however small its coin: at the wallet's
	/// own floor it is above a hundredth of 41,000 atoms, and signed. What the
	/// operator could keep of so small a coin is refused all the same.
	#[test]
	fn a_small_coins_forfeit_is_signed_at_the_wallets_own_floor() {
		let value = 41_000;
		let mut t = Withheld::of("margin-small", 0x6d, RECLAIM_UNITS, value);
		for margin in [value - 1, value / 2, value / 4 + 1, 2_000] {
			t.asks(margin, REFUND_UNITS as u64);
			let e = t.refused();
			assert!(e.contains(&format!("would leave {} atoms uncommitted", margin)), "{}", e);
		}
		t.asks(700, REFUND_UNITS as u64);
		t.hand_over();
	}

	#[test]
	fn a_forfeit_under_a_refund_delay_past_the_wallets_own_is_refused() {
		// A reclaim long enough for either delay, so it is not what refuses.
		let mut t = Withheld::new("refund-long", 0x62, 60_000);
		for (units, why) in [(507, "a refund delay of 259584 s"), (50_000, "a refund delay of"), (65_536 + 270, "a refund delay of 65806 units")] {
			t.asks(700, units);
			let e = t.refused();
			assert!(e.contains(why), "{}", e);
		}
		t.asks(700, 506);
		t.hand_over();
	}

	#[test]
	fn an_offboards_forfeit_is_not_signed_once_its_reclaim_is_too_near() {
		let mut t = Withheld::new("late-forfeit", 0x63, RECLAIM_UNITS);
		t.at(ROUND_TIME + t.slack() + 1);
		let e = t.refused();
		assert!(e.contains("reclaim of the offboard opens too soon"), "{}", e);
	}

	#[test]
	fn a_round_served_as_not_broadcast_yet_moves_no_deadline_of_its_offboard() {
		let mut t = Withheld::new("late-forfeit-served", 0x69, RECLAIM_UNITS);
		// In a block at the wallet's node, and served as one held for its
		// forfeits.
		t.server.status.lock().unwrap().as_mut().unwrap().1["round"]["tx"] = json!(hex(&elements::encode::serialize(&t.round)));
		t.at(ROUND_TIME + t.slack() + 1);
		let e = t.refused();
		assert!(e.contains("reclaim of the offboard opens too soon"), "{}", e);
		// Nor by the pass that hands over the forfeits of held rounds alone.
		let out = t.w.progress_held().unwrap();
		assert!(out[0]["refused"].as_str().unwrap_or("").contains("reclaim of the offboard opens too soon"), "{:?}", out);
		t.refused();
		// Served so in time, it is signed.
		t.at(ROUND_TIME + t.slack());
		t.hand_over();
	}

	#[test]
	fn a_withheld_offboard_preimage_brings_the_coin_home_before_the_reclaim_opens() {
		let mut t = Withheld::new("withheld", 0x64, RECLAIM_UNITS);
		t.hand_over();
		let (due, by) = (TEST_NOW + PREIMAGE_GRACE_SECONDS, ROUND_TIME + t.slack());
		let reclaim = ROUND_TIME + t.policy.reclaim_delay.seconds() as u32;
		// From the last date there is time for the unroll, the exit delay and
		// the refund delay before the operator can reclaim.
		assert_eq!(by as u64 + 86_400 + 254 * 512 + REFUND_UNITS as u64 * 512, reclaim as u64);
		assert!(due < by);
		let s = t.w.sync_schedule().unwrap();
		assert_eq!((&s["offboards"][0]["home_from"], &s["offboards"][0]["home_by"]), (&json!(due), &json!(by)), "{}", s);
		assert_eq!(s["next_exit_at"], json!(by), "{}", s);
		assert!(s["next_sync_at"].as_u64().unwrap() <= TEST_NOW as u64 + 3_600, "{}", s);

		// Handed over again within the grace: no date moves, nothing goes home.
		t.at(due - 1);
		let out = t.w.sync().unwrap();
		assert_eq!(t.state(), "forfeited", "{}", out);
		assert!(t.moving.sent.lock().unwrap().is_empty());
		assert_eq!(t.w.sync_schedule().unwrap()["offboards"][0]["home_from"], json!(due));

		t.at(due);
		let out = t.w.sync().unwrap();
		assert_eq!(t.state(), "exiting", "{}", out);
		let home = out["home"].as_array().unwrap().iter().find(|h| h["leaf_id"] == json!(t.leaf)).unwrap_or_else(|| panic!("{}", out)).clone();
		assert_eq!((&home["offboard"], &home["offboard_home"]), (&json!(t.pid), &json!(due)), "{}", home);
		assert!(!t.moving.sent.lock().unwrap().is_empty(), "the coin's path is broadcast: {}", home);
		assert!(t.w.store.coin(&t.leaf).unwrap().unwrap().note.contains("has not given the preimage"));
	}

	#[test]
	fn the_last_date_of_an_offboards_coin_needs_no_operator() {
		let mut t = Withheld::new("withheld-exits", 0x65, RECLAIM_UNITS);
		t.hand_over();
		let by = ROUND_TIME + t.slack();
		t.at(by - 1);
		let out = t.w.sync_exits().unwrap();
		assert_eq!(t.state(), "forfeited", "{}", out);
		t.at(by);
		let asked = t.server.asked.lock().unwrap().len();
		let out = t.w.sync_exits().unwrap();
		assert_eq!(t.state(), "exiting", "{}", out);
		assert_eq!(t.server.asked.lock().unwrap()[asked..].iter().filter(|p| p.contains("participation") || p.contains("forfeit")).count(), 0);
	}

	/// The operator calls the participation void or expired once it holds the
	/// forfeit, saying it gave the coin back or not: the round stands, so the
	/// coin stays forfeited, and its dates, its deposit and its way home stay
	/// with it.
	#[test]
	fn an_offboard_called_void_or_expired_keeps_its_dates_while_its_coin_is_forfeited() {
		for (key, why, returned) in [(0x6a, "void", true), (0x6b, "expired", false)] {
			let mut t = Withheld::new(&format!("called-{}", why), key, RECLAIM_UNITS);
			t.hand_over();
			t.w.progress_deposits().unwrap();
			let deposit_key = format!("offboard:{}", t.leaf);
			let deposit = t.w.store.deposit(&deposit_key).unwrap().expect("a deposit for the offboard's coin");
			let before = t.w.sync_schedule().unwrap();

			*t.server.status.lock().unwrap() = Some((200, json!({"participation_id": t.pid, "state": why,
				"inputs": [{"leaf_id": t.leaf, "returned": returned}]})));
			let out = t.w.progress_participations().unwrap();
			assert_eq!(t.w.store.participation_state(&t.pid).unwrap().as_deref(), Some(why), "{:?}", out);
			assert_eq!(t.state(), "forfeited", "{:?}", out);

			let (due, by) = (TEST_NOW + PREIMAGE_GRACE_SECONDS, ROUND_TIME + t.slack());
			let s = t.w.sync_schedule().unwrap();
			assert_eq!(s["offboards"], before["offboards"], "{}", s);
			assert_eq!((&s["offboards"][0]["home_from"], &s["offboards"][0]["home_by"]), (&json!(due), &json!(by)), "{}", s);
			assert_eq!(s["next_exit_at"], json!(by), "{}", s);
			assert!(s["next_sync_at"].as_u64().unwrap() <= TEST_NOW as u64 + 3_600, "{}", s);
			t.w.progress_deposits().unwrap();
			assert_eq!(t.w.store.deposit(&deposit_key).unwrap(), Some(deposit), "{}: the deposit stands", why);

			// Home from its date by `sync`, or at the last one by the exit
			// steps alone.
			let (at, out) = if returned {
				t.at(due - 1);
				t.w.sync().unwrap();
				assert_eq!(t.state(), "forfeited");
				t.at(due);
				(due, t.w.sync().unwrap())
			} else {
				t.at(by - 1);
				t.w.sync_exits().unwrap();
				assert_eq!(t.state(), "forfeited");
				t.at(by);
				(by, t.w.sync_exits().unwrap())
			};
			assert_eq!(t.state(), "exiting", "{} at {}: {}", why, at, out);
			assert!(!t.moving.sent.lock().unwrap().is_empty(), "the coin's path is broadcast: {}", out);
			t.w.progress_deposits().unwrap();
			assert!(t.w.store.deposit(&deposit_key).unwrap().is_some(), "{}: its way home is not over", why);

			// Exited, nothing of the offboard is outstanding.
			t.w.store.set_coin_state(&t.leaf, "exited", "").unwrap();
			assert!(t.w.offboard_waits().unwrap().is_empty());
			t.w.progress_deposits().unwrap();
			assert!(t.w.store.deposit(&deposit_key).unwrap().is_none(), "{}", why);
		}
	}

	/// The round of a void participation that can never return: an input of it
	/// is spent by a final transaction of another.
	#[test]
	fn an_offboard_is_over_once_its_round_can_never_confirm() {
		let mut t = Withheld::new("round-gone", 0x6c, RECLAIM_UNITS);
		t.hand_over();
		t.w.store.set_participation(&t.pid, "void", None, None).unwrap();
		// The same forfeit and offboard, for a round in no block.
		let bound = |t: &Withheld, input: OutPoint| {
			let mut round = t.round.clone();
			round.input[0].previous_output = input;
			let txid = round.txid().to_string();
			let mut f = t.w.store.forfeits_of(&t.leaf).unwrap().remove(0);
			f.round = txid.clone();
			let mut news: Value = serde_json::from_str(&t.w.store.participation_news(&t.pid).unwrap().unwrap()).unwrap();
			news["round"] = json!(txid);
			t.w.store.put_tx(&txid, &elements::encode::serialize(&round), "round").unwrap();
			t.w.store.put_forfeit(&f).unwrap();
			t.w.store.set_participation_news(&t.pid, &news.to_string()).unwrap();
			t.w.chain.drop_view();
		};
		// Its input unspent, it can still confirm: the offboard stands, no
		// date running yet.
		bound(&t, OutPoint::new(Txid::from_byte_array([0xee; 32]), 0));
		let w = t.w.offboard_waits().unwrap();
		assert_eq!((w.len(), w[0].coins.as_slice(), w[0].by), (1, std::slice::from_ref(&t.leaf), None));
		t.w.progress_deposits().unwrap();
		assert!(t.w.store.deposit(&format!("offboard:{}", t.leaf)).unwrap().is_some());
		// Its input taken for good, it cannot.
		let taken = t.taken;
		bound(&t, taken);
		assert!(t.w.offboard_waits().unwrap().is_empty());
		t.w.progress_deposits().unwrap();
		assert!(t.w.store.deposit(&format!("offboard:{}", t.leaf)).unwrap().is_none());
	}

	#[test]
	fn an_offboard_unlocked_on_the_chain_is_paid_and_its_coin_stays() {
		let mut t = Withheld::new("unlocked", 0x66, RECLAIM_UNITS);
		t.hand_over();
		let u = t.policy.unlock_tx(OutPoint::new(t.round.txid(), 0), 901_000, &SECRET, &FeeSource::Reserve).unwrap();
		t.moving.sent.lock().unwrap().push(u.tx);
		t.at(TEST_NOW + PREIMAGE_GRACE_SECONDS);
		let out = t.w.sync().unwrap();
		assert_eq!(t.state(), "spent", "{}", out);
		assert_eq!(t.w.store.participation_state(&t.pid).unwrap().as_deref(), Some("released"));
		assert_eq!(t.moving.sent.lock().unwrap().len(), 1, "nothing of the coin's goes on the chain");
	}

	#[test]
	fn a_watchtower_brings_an_offboards_coin_home_at_its_last_date() {
		let mut t = Withheld::new("tower-wallet", 0x67, RECLAIM_UNITS);
		t.hand_over();
		t.w.progress_deposits().unwrap();
		let (id, body) = t.w.store.deposit(&format!("offboard:{}", t.leaf)).unwrap().expect("a deposit for the offboard's coin");
		let body: Value = serde_json::from_str(&body).unwrap();
		let (dir, mut tower) = open_test_wallet("tower-serves", "http://127.0.0.1:1", &t.node, t.genesis, t.op, None, &[]);
		assert_eq!(tower.tower_info().unwrap()["offboards"], json!(1));
		let a = tower.tower_deposit(&body).unwrap();
		assert_eq!((&a["deposit"], &a["leaf_id"]), (&json!(id), &json!(t.leaf)));

		t.at(ROUND_TIME + t.slack() - 1);
		tower.chain.drop_view();
		assert_eq!(tower.tower_pass().unwrap()["acted"], json!([]));
		assert!(t.moving.sent.lock().unwrap().is_empty());
		t.at(ROUND_TIME + t.slack());
		tower.chain.drop_view();
		let acted = tower.tower_pass().unwrap()["acted"].clone();
		assert_eq!(acted[0]["state"], "brought", "{}", acted);
		assert!(!t.moving.sent.lock().unwrap().is_empty());
		let _ = std::fs::remove_dir_all(dir);
	}

	#[test]
	fn a_watchtower_leaves_the_coin_of_an_offboard_that_paid() {
		let mut t = Withheld::new("tower-wallet-paid", 0x68, RECLAIM_UNITS);
		t.hand_over();
		t.w.progress_deposits().unwrap();
		let body: Value = serde_json::from_str(&t.w.store.deposit(&format!("offboard:{}", t.leaf)).unwrap().unwrap().1).unwrap();
		let (dir, mut tower) = open_test_wallet("tower-serves-paid", "http://127.0.0.1:1", &t.node, t.genesis, t.op, None, &[]);
		tower.tower_deposit(&body).unwrap();
		let u = t.policy.unlock_tx(OutPoint::new(t.round.txid(), 0), 901_000, &SECRET, &FeeSource::Reserve).unwrap();
		t.moving.sent.lock().unwrap().push(u.tx);
		t.at(ROUND_TIME + t.slack());
		tower.chain.drop_view();
		let acted = tower.tower_pass().unwrap()["acted"].clone();
		assert_eq!(acted[0]["state"], "ended", "{}", acted);
		assert_eq!(t.moving.sent.lock().unwrap().len(), 1);
		// The participation over, the wallet withdraws its deposit.
		t.w.store.set_participation(&t.pid, "released", None, None).unwrap();
		t.w.progress_deposits().unwrap();
		assert!(t.w.store.deposit(&format!("offboard:{}", t.leaf)).unwrap().is_none());
		let _ = std::fs::remove_dir_all(dir);
	}

	/// An offboard of 900,000 of asset `0x71…` whose round is final at the
	/// wallet's node, its output holding `margin` beyond the amount; the node
	/// takes fees in `fee_asset` alone, and the wallet holds one coin of
	/// 50,000 of asset `0x72…` on the chain when `funded`.
	struct Unlockable {
		dir: std::path::PathBuf,
		w: Wallet,
		moving: Arc<Moving>,
		policy: OffboardPolicy,
		/// The offboard as the wallet keeps it, and its output.
		e: Value,
		off: OutPoint,
		/// The wallet's coin.
		coin: OutPoint,
	}

	const UNLOCK_ASSET: [u8; 32] = [0x71; 32];
	const UNLOCK_FEE_ASSET: [u8; 32] = [0x72; 32];

	impl Unlockable {
		fn new(tag: &str, margin: u64, fee_asset: [u8; 32], funded: bool) -> Unlockable {
			let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[0x73; 32]).unwrap().x_only_public_key().0;
			let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
			let genesis = genesis_block().header.block_hash();
			let asset = AssetId::from_slice(&UNLOCK_ASSET).unwrap();
			let policy = OffboardPolicy {
				unlock_hash: sha256::Hash::hash(&SECRET).to_byte_array(),
				destination: ExplicitOutput::new(asset, 900_000, offboard_test_script()), operator: op,
				reclaim_delay: RelativeTime::from_units(RECLAIM_UNITS).unwrap(),
			};
			let round = Transaction { version: 2, lock_time: LockTime::ZERO,
				input: vec![TxIn { previous_output: OutPoint::new(Txid::from_byte_array([0x74; 32]), 0), ..Default::default() }],
				output: vec![policy.output(margin).txout()] };
			let mine = super::super::keys::p2wpkh(&keys.onchain(super::super::keys::RECEIVE, 0).unwrap());
			let funding = Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![],
				output: vec![ExplicitOutput::new(AssetId::from_slice(&UNLOCK_FEE_ASSET).unwrap(), 50_000, mine).txout()] };
			let moving = Arc::new(Moving { now: TEST_NOW.into(), sent: Mutex::new(vec![]) });
			let mut held = vec![round.clone()];
			if funded {
				held.push(funding.clone());
			}
			let (node, _) = mock_moving_node(held, vec![], AssetId::from_slice(&fee_asset).unwrap(), Some(moving.clone()));
			let (dir, w) = open_test_wallet(tag, "http://127.0.0.1:1", &node, genesis, op, None, &[]);
			let e = json!({"asset": asset.to_string(), "amount": "900000", "script": hex(offboard_test_script().as_bytes()),
				"reclaim_units": RECLAIM_UNITS});
			Unlockable { dir, w, moving, policy, e, off: OutPoint::new(round.txid(), 0), coin: OutPoint::new(funding.txid(), 0) }
		}

		fn sent(&self) -> Vec<Transaction> {
			self.moving.sent.lock().unwrap().clone()
		}
	}

	impl Drop for Unlockable {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.dir);
		}
	}

	/// The node takes no fee in the offboard's asset, so the round's output
	/// holds no margin for its unlock. The wallet does not leave the unlock
	/// to the operator's watcher: it attaches a coin of its own in an asset
	/// the node takes, and pays the address in full.
	#[test]
	fn an_offboard_in_an_asset_the_node_takes_no_fee_in_is_unlocked_with_a_fee_coin() {
		let t = Unlockable::new("unlock-fee-coin", 0, UNLOCK_FEE_ASSET, true);
		let (asset, fee_asset) = (AssetId::from_slice(&UNLOCK_ASSET).unwrap(), AssetId::from_slice(&UNLOCK_FEE_ASSET).unwrap());
		assert_eq!(t.w.chain.floor_per_kvb(asset).unwrap(), None);
		let txid = t.w.unlock_offboard(&t.e, &t.off, &SECRET).unwrap();
		let sent = t.sent();
		assert_eq!(sent.len(), 1);
		let tx = &sent[0];
		assert_eq!(tx.txid(), txid);
		// The offboard's output by its preimage, and the wallet's coin, signed.
		assert_eq!(tx.input.iter().map(|i| i.previous_output).collect::<Vec<_>>(), vec![t.off, t.coin]);
		assert_eq!(tx.input[0].witness.script_witness, t.policy.unlock_witness(&SECRET));
		assert_eq!(tx.input[1].witness.script_witness.len(), 2, "a P2WPKH signature and its key");
		// The address is paid in full; the fee is the coin's, in its asset, at
		// the node's floor or above; the rest of the coin is the wallet's.
		assert_eq!(tx.output[0], t.policy.destination.txout());
		let fees: Vec<(AssetId, u64)> = tx.output.iter().filter(|o| o.is_fee()).map(|o| (o.asset.explicit().unwrap(), o.value.explicit().unwrap())).collect();
		assert_eq!(fees.len(), 1, "{:?}", fees);
		assert_eq!(fees[0].0, fee_asset);
		assert!(t.w.pays_floor(tx).unwrap());
		let change: Vec<&elements::TxOut> = tx.output.iter().filter(|o| !o.is_fee() && o.asset.explicit() == Some(fee_asset)).collect();
		assert_eq!(change.len(), 1);
		assert_eq!(change[0].value.explicit(), Some(50_000 - fees[0].1));
		assert_eq!(tx.output.len(), 3, "nothing of the offboard's asset beside its address");
	}

	/// Where the node takes the offboard's asset and the output's margin
	/// pays its floor, the unlock is the one the margin pays, as it was: no
	/// coin of the wallet's is spent, held or not.
	#[test]
	fn an_offboards_margin_pays_its_unlock_where_it_pays_the_nodes_floor() {
		for (tag, funded) in [("unlock-margin", false), ("unlock-margin-funded", true)] {
			let t = Unlockable::new(tag, 1_000, UNLOCK_ASSET, funded);
			let txid = t.w.unlock_offboard(&t.e, &t.off, &SECRET).unwrap();
			let expected = t.policy.unlock_tx(t.off, 901_000, &SECRET, &FeeSource::Reserve).unwrap().tx;
			assert_eq!(t.sent(), vec![expected.clone()]);
			assert_eq!((txid, expected.input.len()), (expected.txid(), 1));
		}
	}

	/// With no coin in an asset the node takes, nothing is broadcast, and
	/// the refusal says what is missing; a margin below the node's floor is
	/// made up by a fee coin, the margin going to the wallet's change.
	#[test]
	fn an_offboards_unlock_without_a_fee_coin_is_refused_and_a_margin_below_the_floor_takes_one() {
		let t = Unlockable::new("unlock-no-coin", 0, UNLOCK_FEE_ASSET, false);
		let e = t.w.unlock_offboard(&t.e, &t.off, &SECRET).unwrap_err();
		assert!(matches!(&e, Error::Refused(m) if m.contains("holds no on-chain coin in an asset the node accepts for fees")), "{}", e);
		assert!(t.sent().is_empty());

		// The node takes the offboard's asset, and its floor asks more than the
		// 10 atoms the output holds beyond the amount: the wallet's own
		// coin, of that asset here, pays.
		let asset = AssetId::from_slice(&UNLOCK_ASSET).unwrap();
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[0x73; 32]).unwrap().x_only_public_key().0;
		let genesis = genesis_block().header.block_hash();
		let round = Transaction { version: 2, lock_time: LockTime::ZERO,
			input: vec![TxIn { previous_output: OutPoint::new(Txid::from_byte_array([0x75; 32]), 0), ..Default::default() }],
			output: vec![t.policy.output(10).txout()] };
		let mine = super::super::keys::p2wpkh(&keys.onchain(super::super::keys::RECEIVE, 0).unwrap());
		let funding = Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![], output: vec![ExplicitOutput::new(asset, 50_000, mine).txout()] };
		let moving = Arc::new(Moving { now: TEST_NOW.into(), sent: Mutex::new(vec![]) });
		let (node, _) = mock_moving_node(vec![round.clone(), funding.clone()], vec![], asset, Some(moving.clone()));
		let (dir, w) = open_test_wallet("unlock-low-margin", "http://127.0.0.1:1", &node, genesis, op, None, &[]);
		let off = OutPoint::new(round.txid(), 0);
		assert!(!w.pays_floor(&t.policy.unlock_tx(off, 900_010, &SECRET, &FeeSource::Reserve).unwrap().tx).unwrap());
		w.unlock_offboard(&t.e, &off, &SECRET).unwrap();
		let sent = moving.sent.lock().unwrap().clone();
		assert_eq!(sent.len(), 1);
		assert_eq!(sent[0].input.iter().map(|i| i.previous_output).collect::<Vec<_>>(), vec![off, OutPoint::new(funding.txid(), 0)]);
		assert_eq!(sent[0].output[0], t.policy.destination.txout());
		assert!(w.pays_floor(&sent[0]).unwrap());
		let fee: u64 = sent[0].output.iter().filter(|o| o.is_fee()).filter_map(|o| o.value.explicit()).sum();
		let back: u64 = sent[0].output.iter().skip(1).filter(|o| !o.is_fee()).filter_map(|o| o.value.explicit()).sum();
		assert_eq!(back, 10 + 50_000 - fee, "the margin and the coin's change are the wallet's");
		let _ = std::fs::remove_dir_all(dir);
	}

	/// A watchtower holding a plain deposit of a leaf of asset `0x7a…` for
	/// each of `nonces`, each alone in a batch that is released, so that a
	/// pass brings every one on the chain. The node takes fees in that asset
	/// (`accepted`: each step's own reserve of 1,000 pays), or in asset
	/// `0x7b…` alone, of which the watchtower holds one coin of 1,000,000:
	/// every step then takes a fee coin of its.
	struct Towered {
		dir: std::path::PathBuf,
		tower: Wallet,
		moving: Arc<Moving>,
		/// Each deposit as it was made, and its id.
		bodies: Vec<Value>,
		ids: Vec<String>,
	}

	impl Towered {
		fn new(tag: &str, nonces: &[u8], accepted: bool) -> Towered {
			let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[0x7c; 32]).unwrap().x_only_public_key().0;
			let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
			let genesis = genesis_block().header.block_hash();
			let (asset, fee_asset) = (AssetId::from_slice(&[0x7a; 32]).unwrap(), AssetId::from_slice(&[0x7b; 32]).unwrap());
			let mine = super::super::keys::p2wpkh(&keys.onchain(super::super::keys::RECEIVE, 0).unwrap());
			let mut held = vec![Transaction { version: 2, lock_time: LockTime::ZERO, input: vec![],
				output: vec![ExplicitOutput::new(fee_asset, 1_000_000, mine).txout()] }];
			let mut bodies = vec![];
			for n in nonces {
				let (row, batch) = make_plain_leaf(&keys, op, genesis, asset, *n, VALUE, TEST_NOW + 25 * 86_400);
				let CoinRecord::Leaf { record, .. } = CoinRecord::from_bytes(&row.record).unwrap() else { panic!("a batch leaf") };
				// The batch's token at R: released.
				let sch = &record.schedule;
				held.push(Transaction { version: 2, lock_time: LockTime::ZERO,
					input: vec![TxIn { previous_output: OutPoint::new(Txid::from_byte_array([*n; 32]), 7), ..Default::default() }],
					output: vec![ExplicitOutput::new(sch.token, 1, sch.r().script_pubkey()).txout()] });
				bodies.push(json!({"genesis_hash": genesis.to_string(), "record": hex(&row.record), "bases": [hex(&elements::encode::serialize(&batch))]}));
				held.push(batch);
			}
			let moving = Arc::new(Moving { now: TEST_NOW.into(), sent: Mutex::new(vec![]) });
			let (node, _) = mock_moving_node(held, vec![], if accepted { asset } else { fee_asset }, Some(moving.clone()));
			let (dir, mut tower) = open_test_wallet(tag, "http://127.0.0.1:1", &node, genesis, op, None, &[]);
			let ids = bodies.iter().map(|b| tower.tower_deposit(b).unwrap()["deposit"].as_str().unwrap().to_string()).collect();
			Towered { dir, tower, moving, bodies, ids }
		}

		/// One pass, on the chain as it stands now: what it did.
		fn pass(&mut self) -> Vec<Value> {
			self.tower.chain.drop_view();
			self.tower.tower_pass().unwrap()["acted"].as_array().unwrap().clone()
		}

		fn sent(&self) -> usize {
			self.moving.sent.lock().unwrap().len()
		}

		/// What the watchtower's coins paid for each step of `line`, a
		/// deposit's line of a pass; 0 for a step its own reserve paid.
		fn paid(line: &Value) -> Vec<u64> {
			line["broadcast"].as_array().unwrap().iter().map(|s| match s["paid_by"].as_str().unwrap() {
				"a coin of the watchtower's" => s["fee_value"].as_str().unwrap().parse().unwrap(),
				"its own reserve" => { assert!(s["fee_value"].is_null(), "{}", s); 0 },
				other => panic!("paid by {}", other),
			}).collect()
		}
	}

	impl Drop for Towered {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.dir);
		}
	}

	/// A watchtower pays of its own coins, for one deposit, no more than its
	/// ceiling for a deposit, over every pass: the steps within it are
	/// broadcast, the step past it and those after it are not, however often
	/// it passes, and it says so once. Steps their own reserves pay are held
	/// to no ceiling, were it nothing at all.
	#[test]
	fn a_watchtower_pays_for_one_deposit_no_more_of_its_own_coins_than_its_ceiling() {
		// What the whole path costs the watchtower's coins, under the defaults.
		let mut whole = Towered::new("tower-cap-probe", &[0x81], false);
		assert_eq!(whole.tower.tower_fee_caps().unwrap(), (DEFAULT_TOWER_DEPOSIT_FEE_CAP, DEFAULT_TOWER_PASS_FEE_CAP));
		let acted = whole.pass();
		assert_eq!((&acted[0]["state"], acted[0]["leaf"].is_string()), (&json!("brought"), true), "{:?}", acted);
		let steps = Towered::paid(&acted[0]);
		assert!(steps.len() >= 2 && steps.iter().all(|v| *v > 0), "every step takes a fee coin: {:?}", steps);
		assert_eq!(whole.sent(), steps.len());
		let total: u64 = steps.iter().sum();
		assert!(total <= DEFAULT_TOWER_DEPOSIT_FEE_CAP);

		// The same deposit under a ceiling that covers its first step, one
		// atom short of the second.
		let mut t = Towered::new("tower-cap-deposit", &[0x81], false);
		let cap = steps[0] + steps[1] - 1;
		t.tower.set_tower_fee_caps(Some(cap), None).unwrap();
		let acted = t.pass();
		assert_eq!(acted.len(), 1, "{:?}", acted);
		assert_eq!(acted[0]["state"], "brought", "{:?}", acted);
		assert!(acted[0]["leaf"].is_null(), "its leaf is not out: {}", acted[0]);
		assert_eq!(Towered::paid(&acted[0]), vec![steps[0]]);
		let note = acted[0]["note"].as_str().unwrap();
		assert!(note.contains("1 step(s) of its path broadcast") && note.contains(&format!("have paid {} for this deposit, of the {} ", steps[0], cap))
			&& note.contains("for one deposit at most"), "{}", note);
		assert_eq!(t.sent(), 1);
		let row = t.tower.store.tower_get(&t.ids[0]).unwrap().unwrap();
		assert_eq!((row.state.as_str(), super::super::tower::tests::coin_fees(&row.txs)), ("brought", steps[0]));

		// Pass after pass, nothing more of the watchtower's is spent, and it
		// is said once.
		let acted = t.pass();
		assert_eq!(acted.len(), 1, "{:?}", acted);
		assert!(acted[0]["error"].as_str().unwrap().contains("for one deposit at most"), "{:?}", acted);
		assert_eq!(t.pass(), Vec::<Value>::new());
		assert_eq!(t.sent(), 1);
		assert_eq!(super::super::tower::tests::coin_fees(&t.tower.store.tower_get(&t.ids[0]).unwrap().unwrap().txs), steps[0]);

		// The ceiling is the coin's: its deposit withdrawn and made again
		// starts no new one.
		let owner = Keys::new(TEST_MNEMONIC, 0, 1).unwrap().leaf(&[0x81; 32]).unwrap();
		let id: [u8; 32] = unhex32(&t.ids[0]).unwrap();
		let digest = super::super::tower::withdraw_digest(&Chain::new(genesis_block().header.block_hash()), &owner.x_only_public_key().0, &id);
		let gone = t.tower.tower_withdraw(&json!({"deposit": t.ids[0], "signature": hex(sign(&owner, &digest).as_ref())})).unwrap();
		assert_eq!(gone["held"], true, "{}", gone);
		assert!(t.tower.store.tower_get(&t.ids[0]).unwrap().is_none());
		assert_eq!(t.tower.tower_deposit(&t.bodies[0]).unwrap()["state"], "held");
		assert_eq!(super::super::tower::tests::coin_fees(&t.tower.store.tower_get(&t.ids[0]).unwrap().unwrap().txs), 0);
		let acted = t.pass();
		assert!(acted[0]["error"].as_str().unwrap().contains(&format!("have paid {} for this deposit, of the {} ", steps[0], cap)), "{:?}", acted);
		assert_eq!(t.sent(), 1);

		// Told to pay the whole path, it brings the rest: what it paid before
		// counts.
		t.tower.set_tower_fee_caps(Some(total - 1), None).unwrap();
		t.pass();
		assert!(t.sent() < steps.len(), "one atom short of the last step");
		t.tower.set_tower_fee_caps(Some(total), None).unwrap();
		let acted = t.pass();
		assert!(acted[0]["leaf"].is_string(), "{:?}", acted);
		assert_eq!(t.sent(), steps.len());
		let row = t.tower.store.tower_get(&t.ids[0]).unwrap().unwrap();
		assert_eq!(t.tower.store.meta(&format!("tower_coin_fees:{}", row.leaf_id)).unwrap(), Some(total.to_string()), "the coin's, whole");
		assert_eq!(super::super::tower::tests::coin_fees(&row.txs), total - steps[0], "what this deposit's own broadcasts cost");

		// No ceiling holds a step its own reserve pays: with nothing to pay
		// of its own coins, the watchtower brings the whole path of a coin
		// in an asset the node takes.
		let mut free = Towered::new("tower-cap-reserve", &[0x81], true);
		free.tower.set_tower_fee_caps(Some(0), Some(0)).unwrap();
		let acted = free.pass();
		assert!(acted[0]["leaf"].is_string(), "{:?}", acted);
		assert_eq!(Towered::paid(&acted[0]), vec![0; steps.len()]);
		assert_eq!(free.sent(), steps.len());
		// And at nothing at all, no step that takes a fee coin goes out,
		// until the watchtower is told its defaults again.
		let mut none = Towered::new("tower-cap-nothing", &[0x81], false);
		none.tower.set_tower_fee_caps(Some(0), None).unwrap();
		assert_eq!(none.tower.tower_fee_caps().unwrap(), (0, DEFAULT_TOWER_PASS_FEE_CAP));
		let acted = none.pass();
		assert!(acted[0]["error"].as_str().unwrap().contains("for one deposit at most"), "{:?}", acted);
		assert_eq!(none.sent(), 0);
		// Repeated passes refused by a zero ceiling must not consume persistent change indices.
		assert_eq!(none.pass(), Vec::<Value>::new());
		assert_eq!(none.tower.store.take_index(super::super::keys::CHANGE).unwrap(), 0);
		let shown = none.tower.default_tower_fee_caps().unwrap();
		assert_eq!((&shown["deposit_fee_cap"], &shown["pass_fee_cap"]),
			(&json!(DEFAULT_TOWER_DEPOSIT_FEE_CAP.to_string()), &json!(DEFAULT_TOWER_PASS_FEE_CAP.to_string())));
		assert!(none.pass()[0]["leaf"].is_string());
		assert_eq!(none.sent(), steps.len());
	}

	/// A watchtower pays of its own coins, in one pass, no more than its
	/// ceiling for a pass, over every deposit: the deposit the pass has
	/// nothing left for waits for the next pass, which brings it.
	#[test]
	fn a_watchtower_pays_in_one_pass_no_more_of_its_own_coins_than_its_ceiling() {
		let mut whole = Towered::new("tower-pass-probe", &[0x82], false);
		let steps = Towered::paid(&whole.pass()[0]);
		let total: u64 = steps.iter().sum();

		// Two deposits, and a pass that pays for one path and the first step
		// of another, less an atom.
		let mut t = Towered::new("tower-pass-cap", &[0x82, 0x83], false);
		t.tower.set_tower_fee_caps(None, Some(total + steps[0] - 1)).unwrap();
		let acted = t.pass();
		assert_eq!(acted.len(), 2, "{:?}", acted);
		let (done, waits): (Vec<&Value>, Vec<&Value>) = acted.iter().partition(|a| a["leaf"].is_string());
		assert_eq!((done.len(), waits.len()), (1, 1), "{:?}", acted);
		assert_eq!(Towered::paid(done[0]).iter().sum::<u64>(), total);
		assert!(waits[0]["error"].as_str().unwrap().contains(&format!("too little is left of the {} ", total + steps[0] - 1))
			&& waits[0]["error"].as_str().unwrap().contains("waits for the next pass"), "{:?}", acted);
		assert_eq!(t.sent(), steps.len());
		// The next pass has its own ceiling: the other deposit is brought.
		let acted = t.pass();
		assert_eq!(acted.len(), 1, "{:?}", acted);
		assert_eq!((&acted[0]["deposit"], acted[0]["leaf"].is_string()), (&waits[0]["deposit"], true), "{:?}", acted);
		assert_eq!(t.sent(), 2 * steps.len());
		assert_eq!(t.pass(), Vec::<Value>::new());

		// A pass with room for a step and no more broadcasts that step of the
		// first deposit, and nothing of the second.
		let mut t = Towered::new("tower-pass-step", &[0x82, 0x83], false);
		t.tower.set_tower_fee_caps(None, Some(steps[0])).unwrap();
		let acted = t.pass();
		assert_eq!(acted.len(), 2, "{:?}", acted);
		assert_eq!(t.sent(), 1);
		assert!(acted.iter().any(|a| a["note"].as_str().is_some_and(|n| n.contains("1 step(s) of its path broadcast") && n.contains("waits for the next pass"))),
			"{:?}", acted);
		assert!(acted.iter().any(|a| a["error"].as_str().is_some_and(|n| n.contains("waits for the next pass"))), "{:?}", acted);
	}

	#[test]
	fn an_offboards_coins_go_home_at_the_grace_or_the_last_date_the_earlier() {
		let day = 86_400;
		assert_eq!(offboard_home_dates(1_000, 500, day, true), (1_000 + PREIMAGE_GRACE_SECONDS, 1_000 + day), "from the round's block");
		assert_eq!(offboard_home_dates(1_000, 5_000, day, true).0, 5_000 + PREIMAGE_GRACE_SECONDS, "from the hand-over after it");
		assert_eq!(offboard_home_dates(1_000, 5_000, 3_600, true), (4_600, 4_600), "a reclaim that leaves less than the grace");
		assert_eq!(offboard_home_dates(1_000, 500, day, false), (1_000 + day, 1_000 + day), "a round not final owes no preimage yet");
	}

	/// A restore reads every channel leaf it holds from the operator, whatever
	/// it is now: live, on its way home on the chain, given up to a
	/// participation, held under a forfeit, or pending its round, any of
	/// which may still come home by its exit; a channel spent is not read.
	#[test]
	fn a_restore_reads_every_channel_it_holds_whatever_its_state() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let expiry = TEST_NOW + 20 * 86_400;
		let states = ["live", "exiting", "given", "forfeited", "pending", "spent"];
		let chs: Vec<BuiltChannel> = states.iter().enumerate()
			.map(|(i, st)| make_channel_leaf(&keys, &op_key, genesis, asset, 40 + i as u8, 2_000_000, 1_500_000, expiry, st)).collect();
		let (node, _) = mock_offboard_node(chs.iter().map(|c| c.tx.clone()).collect(), vec![], asset);
		let mut cs = HashMap::new();
		for c in &chs {
			let s1 = c.policy.opening().pay(1_000, 0).unwrap();
			cs.insert(c.leaf_id.clone(), channel_state_reply(c, &op_key, Some(s1), 2_000, false));
		}
		let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
		let server = mock_offboard_server(mock_info(genesis, asset, op), genesis, op_key, state.clone());
		let rows: Vec<CoinRow> = chs.iter().map(|c| c.row.clone()).collect();
		let (dir, w) = open_test_wallet("restore-every-channel", &server, &node, genesis, op, Some(100_000), &rows);
		let out = w.restore_channels().unwrap().expect("channels held");
		let asked: std::collections::BTreeSet<String> = state.channel_states_asked.lock().unwrap().iter().cloned().collect();
		let held: std::collections::BTreeSet<String> = chs[..5].iter().map(|c| c.leaf_id.clone()).collect();
		assert_eq!(asked, held, "{}", out);
		let synced = out["synced"].as_array().unwrap();
		assert_eq!(synced.len(), 5, "{}", out);
		for c in &chs[..5] {
			let v = synced.iter().find(|v| v["leaf_id"] == json!(c.leaf_id)).unwrap();
			assert_eq!((&v["coin_state"], &v["state"]["number"], &v["credit"]), (&json!(c.row.state), &json!("1"), &json!("2000")), "{}", v);
			assert!(w.store.channel(&c.leaf_id).unwrap().is_some(), "{} kept", c.row.state);
		}
		assert!(w.store.channel(&chs[5].leaf_id).unwrap().is_none(), "a spent channel is not read");
		let _ = std::fs::remove_dir_all(dir);
	}

	/// A state of `ch` as the operator serves it in a page of its states,
	/// signed by its owner and by `op_key`.
	fn served_state(ch: &BuiltChannel, op_key: &Keypair, st: &State) -> Value {
		let d = ch.policy.state_message(st).unwrap().digest;
		json!({"state": {"number": st.number.to_string(), "owner": st.owner.to_string(), "operator": st.operator.to_string(),
			"folded": st.folded.to_string()}, "owner_sig": hex(sign_digest(&ch.owner_key, &d, &[1; 32]).as_ref()),
			"operator_sig": hex(sign_digest(op_key, &d, &[2; 32]).as_ref())})
	}

	/// The exit of a channel the wallet has never read from the operator (a
	/// restore that finds its leaf on the chain already takes it home at
	/// once) reads it first, so the exit knows every state both sides signed
	/// and the latest note, not the opening alone; once read whole, the exit
	/// does not read it again.
	#[test]
	fn a_channels_exit_reads_a_channel_never_read_before_it() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 61, 2_000_000, 1_500_000, TEST_NOW + 20 * 86_400, "exiting");
		let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
		let s1 = ch.policy.opening().pay(1_000, 0).unwrap();
		let s2 = s1.pay(2_000, 0).unwrap();
		let mut reply = channel_state_reply(&ch, &op_key, Some(s2), 3_000, false);
		reply.1["states"] = json!([served_state(&ch, &op_key, &s1), served_state(&ch, &op_key, &s2)]);
		let mut cs = HashMap::new();
		cs.insert(ch.leaf_id.clone(), reply);
		let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
		let server = mock_offboard_server(mock_info(genesis, asset, op), genesis, op_key, state.clone());
		let (dir, mut w) = open_test_wallet("exit-reads-channel", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));
		assert!(w.store.channel(&ch.leaf_id).unwrap().is_none());
		let _ = w.channel_exit(&ch.leaf_id, None);
		let kept: Value = serde_json::from_str(&w.store.channel(&ch.leaf_id).unwrap().expect("read before the exit went on")).unwrap();
		assert_eq!((&kept["states"][1]["state"]["number"], &kept["credit"], &kept["backfilled"]), (&json!("2"), &json!("3000"), &json!(true)),
			"{}", kept);
		assert_eq!(*state.channel_states_after.lock().unwrap(), vec![None], "from the first state");
		let _ = w.channel_exit(&ch.leaf_id, None);
		assert_eq!(state.channel_state_calls.load(Ordering::SeqCst), 1, "read whole: not read again for the exit");
		let _ = std::fs::remove_dir_all(dir);
	}

	/// The exit of a channel whose read from the operator stopped short of
	/// its later states (a read cut short, or one that found a state that did
	/// not check) reads it on from where it stopped before it goes on, so the
	/// exit knows the states past that and the latest note; once read whole,
	/// the exit does not read it again.
	#[test]
	fn a_channels_exit_reads_on_a_channel_read_in_part() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let ch = make_channel_leaf(&keys, &op_key, genesis, asset, 62, 2_000_000, 1_500_000, TEST_NOW + 20 * 86_400, "exiting");
		let (node, _) = mock_offboard_node(vec![ch.tx.clone()], vec![], asset);
		let s1 = ch.policy.opening().pay(1_000, 0).unwrap();
		let s2 = s1.pay(2_000, 0).unwrap();
		// What the operator serves past state 1.
		let mut reply = channel_state_reply(&ch, &op_key, Some(s2), 3_000, false);
		reply.1["states"] = json!([served_state(&ch, &op_key, &s2)]);
		let mut cs = HashMap::new();
		cs.insert(ch.leaf_id.clone(), reply);
		let state = Arc::new(MockServerState { channel_states: Mutex::new(cs), ..Default::default() });
		let server = mock_offboard_server(mock_info(genesis, asset, op), genesis, op_key, state.clone());
		let (dir, mut w) = open_test_wallet("exit-reads-on-channel", &server, &node, genesis, op, Some(100_000), std::slice::from_ref(&ch.row));
		// Read as far as state 1, to go on past it.
		w.store.put_channel(&ch.leaf_id, &json!({"states": [served_state(&ch, &op_key, &s1)], "credit": "0", "credit_sig": null,
			"pending": null, "refused": [], "backfilled": false, "cursor": "1"}).to_string()).unwrap();
		let _ = w.channel_exit(&ch.leaf_id, None);
		assert_eq!(*state.channel_states_after.lock().unwrap(), vec![Some("1".to_string())], "on from where it stopped");
		let kept: Value = serde_json::from_str(&w.store.channel(&ch.leaf_id).unwrap().unwrap()).unwrap();
		let numbers: Vec<&Value> = kept["states"].as_array().unwrap().iter().map(|s| &s["state"]["number"]).collect();
		assert_eq!(numbers, vec![&json!("1"), &json!("2")], "{}", kept);
		assert_eq!((&kept["credit"], &kept["backfilled"]), (&json!("3000"), &json!(true)), "{}", kept);
		let _ = w.channel_exit(&ch.leaf_id, None);
		assert_eq!(state.channel_state_calls.load(Ordering::SeqCst), 1, "read whole: not read again for the exit");
		let _ = std::fs::remove_dir_all(dir);
	}

	/// A coin taken back from a participation the operator voids at the
	/// wallet's asking comes back as one of any participation it will not
	/// run: under a forfeit its owner signed for a round that could still
	/// confirm, it is held until that round is gone, not live; given up to
	/// another participation of the wallet's still open, it stays given up
	/// to that one; with neither, it is live again.
	#[test]
	fn a_coin_taken_back_under_a_forfeit_or_given_up_elsewhere_is_not_live_again() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[0x6e; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[0x6e; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let (mut row, batch) = make_plain_leaf(&keys, op, genesis, asset, 0x6e, VALUE, TEST_NOW + 25 * 86_400);
		row.state = "given".into();
		let (node, _) = mock_offboard_node(vec![batch], vec![], asset);
		let pid = hex(&[0xaa; 32]);
		for case in ["forfeit", "elsewhere", "free"] {
			let server = Arc::new(MockServerState::default());
			*server.withdraw_answer.lock().unwrap() = Some(json!({"participation_id": pid, "state": "void",
				"inputs": [{"leaf_id": row.leaf_id, "returned": true}]}));
			let url = mock_offboard_server(mock_info(genesis, asset, op), genesis, op_key, server.clone());
			let (dir, w) = open_test_wallet(&format!("withdraw-{}", case), &url, &node, genesis, op, Some(100_000), std::slice::from_ref(&row));
			let given = json!([row.leaf_id]).to_string();
			w.store.put_participation(&pid, &json!({"inputs": [{"leaf_id": row.leaf_id}]}).to_string(), &given, "[]").unwrap();
			w.store.set_participation(&pid, "pending", None, None).unwrap();
			match case {
				"forfeit" => w.store.put_forfeit(&super::super::store::ForfeitRow {
					leaf_id: row.leaf_id.clone(), participation: hex(&[0xbb; 32]), round: Txid::from_byte_array([0x66; 32]).to_string(),
					connector_vout: 1, unlock_hash: hex(&[1; 32]), refund_units: 10, margin: 1_000, from_height: 0, state: "signed".into(),
					note: String::new(),
				}).unwrap(),
				"elsewhere" => {
					w.store.put_participation(&hex(&[0xcc; 32]), "{}", &given, "[]").unwrap();
					w.store.set_participation(&hex(&[0xcc; 32]), "pending", None, None).unwrap();
				},
				_ => {},
			}
			let out = w.withdraw_participation(&pid).unwrap();
			assert_eq!(out["state"], "void", "{}: {}", case, out);
			assert_eq!(w.store.participation_state(&pid).unwrap().as_deref(), Some("void"));
			let coin = w.store.coin(&row.leaf_id).unwrap().unwrap();
			match case {
				"forfeit" => {
					assert_eq!(coin.state, "forfeited", "{}", out);
					assert!(w.store.meta(&super::super::round::given_back_key(&row.leaf_id)).unwrap().is_some());
					assert_eq!(out["held_until_gone"][0]["leaf_id"], json!(row.leaf_id), "{}", out);
					assert_eq!(out["live_again"], json!([]));
				},
				"elsewhere" => {
					assert_eq!(coin.state, "given", "{}", out);
					assert_eq!((&out["kept_elsewhere"], &out["live_again"]), (&json!([row.leaf_id]), &json!([])), "{}", out);
				},
				_ => {
					assert_eq!(coin.state, "live", "{}", out);
					assert_eq!(out["live_again"], json!([row.leaf_id]), "{}", out);
				},
			}
			let _ = std::fs::remove_dir_all(dir);
		}
	}

	/// A withdrawal the operator voids writes how its coins come back whole
	/// or not at all: one whose record fails part way leaves the coin given
	/// up, the participation pending and its mark of a refused round, as
	/// before it; asked again, the coin comes back live and the rest goes.
	#[test]
	fn a_withdrawal_writes_its_coins_back_whole_or_not_at_all() {
		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[0x6c; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[0x6c; 32]).unwrap();
		let genesis = genesis_block().header.block_hash();
		let (mut row, batch) = make_plain_leaf(&keys, op, genesis, asset, 0x6c, VALUE, TEST_NOW + 25 * 86_400);
		row.state = "given".into();
		let (node, _) = mock_offboard_node(vec![batch], vec![], asset);
		let pid = hex(&[0xab; 32]);
		let server = Arc::new(MockServerState::default());
		*server.withdraw_answer.lock().unwrap() = Some(json!({"participation_id": pid, "state": "void",
			"inputs": [{"leaf_id": row.leaf_id, "returned": true}]}));
		let url = mock_offboard_server(mock_info(genesis, asset, op), genesis, op_key, server.clone());
		let (dir, w) = open_test_wallet("withdraw-whole", &url, &node, genesis, op, Some(100_000), std::slice::from_ref(&row));
		w.store.put_participation(&pid, &json!({"inputs": [{"leaf_id": row.leaf_id}]}).to_string(), &json!([row.leaf_id]).to_string(), "[]")
			.unwrap();
		w.store.set_participation(&pid, "pending", None, None).unwrap();
		let mark = super::super::round::round_refused_key(&pid);
		w.store.set_meta(&mark, &hex(&[0x97; 32])).unwrap();

		// The participation's own state, written last, fails.
		w.store.conn_for_tests().execute_batch("CREATE TEMP TRIGGER stop_at_void BEFORE UPDATE OF state ON participation \
			WHEN NEW.state = 'void' BEGIN SELECT RAISE(ABORT, 'stopped'); END;").unwrap();
		let e = w.withdraw_participation(&pid).unwrap_err();
		assert!(matches!(e, Error::Store(_)), "{:?}", e);
		assert_eq!(w.store.coin(&row.leaf_id).unwrap().unwrap().state, "given", "the coin not live beside a pending participation");
		assert_eq!(w.store.participation_state(&pid).unwrap().as_deref(), Some("pending"));
		assert!(w.store.meta(&mark).unwrap().is_some());

		w.store.conn_for_tests().execute_batch("DROP TRIGGER stop_at_void").unwrap();
		let out = w.withdraw_participation(&pid).unwrap();
		assert_eq!((&out["state"], &out["live_again"]), (&json!("void"), &json!([row.leaf_id])), "{}", out);
		assert_eq!(w.store.coin(&row.leaf_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.participation_state(&pid).unwrap().as_deref(), Some("void"));
		assert!(w.store.meta(&mark).unwrap().is_none());
		let _ = std::fs::remove_dir_all(dir);
	}

	/// A participation a restore keeps withdrawn that wanted an offboard
	/// alone, its owner's forfeit withheld, is settled once a final
	/// transaction on the chain unlocks its offboard output with the
	/// preimage: the coin it gave up is held as given (`handed`), the
	/// offboard is followed as the wallet's, and nothing is signed or handed
	/// over. Without that unlock it stays withdrawn, and nothing of it is
	/// recorded.
	#[test]
	fn a_withdrawn_offboard_is_settled_by_its_unlock_on_the_chain_signing_nothing() {
		let _serial = super::super::chain::gap_serial();
		for unlocked in [false, true] {
			let key = 0x6d;
			let secp = Secp256k1::new();
			let op_key = Keypair::from_seckey_slice(&secp, &[key; 32]).unwrap();
			let op = op_key.x_only_public_key().0;
			let keys = Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
			let genesis = genesis_block().header.block_hash();
			let asset = AssetId::from_slice(&[key; 32]).unwrap();
			let (mut row, batch) = make_plain_leaf(&keys, op, genesis, asset, key, VALUE, TEST_NOW + 25 * 86_400);
			row.state = "given".into();
			let paid = VALUE / 10 * 9;
			let policy = OffboardPolicy {
				unlock_hash: sha256::Hash::hash(&SECRET).to_byte_array(),
				destination: ExplicitOutput::new(asset, paid, offboard_test_script()), operator: op,
				reclaim_delay: RelativeTime::from_units(RECLAIM_UNITS).unwrap(),
			};
			let round = Transaction { version: 2, lock_time: LockTime::ZERO,
				input: vec![TxIn { previous_output: OutPoint::new(Txid::from_byte_array([key; 32]), 0), ..Default::default() }],
				output: vec![policy.output(1_000).txout(), ExplicitOutput::new(asset, 1_000, ConnectorPolicy { operator: op }.script_pubkey()).txout()] };
			let mut finals = vec![batch, round.clone()];
			if unlocked {
				finals.push(policy.unlock_tx(OutPoint::new(round.txid(), 0), paid + 1_000, &SECRET, &FeeSource::Reserve).unwrap().tx);
			}
			let moving = Arc::new(Moving { now: TEST_NOW.into(), sent: Mutex::new(vec![]) });
			let (node, _) = mock_moving_node(finals, vec![], asset, Some(moving));
			let server = Arc::new(MockServerState::default());
			let url = mock_offboard_server(mock_info(genesis, asset, op), genesis, op_key, server.clone());
			let (dir, mut w) = open_test_wallet(&format!("withdrawn-offboard-{}", unlocked), &url, &node, genesis, op, Some(100_000),
				std::slice::from_ref(&row));
			let pid = hex(&[key; 32]);
			let wanted = json!([{"offboard": {"asset": asset.to_string(), "value": paid.to_string(), "script": hex(offboard_test_script().as_bytes())}}]);
			w.store.put_participation(&pid, &json!({"restored": true, "inputs": [row.leaf_id]}).to_string(), &json!([row.leaf_id]).to_string(),
				&wanted.to_string()).unwrap();
			w.store.set_participation(&pid, "withdrawn", None, None).unwrap();
			*server.status.lock().unwrap() = Some((200, json!({"participation_id": pid, "state": "released", "attempt": 0,
				"round": {"txid": round.txid().to_string(), "connector_vout": 1}, "unlock_hash": hex(&policy.unlock_hash),
				"refund_delay_units": REFUND_UNITS, "inputs": [{"leaf_id": row.leaf_id, "margin": "700"}],
				"outputs": [{"kind": "offboard", "asset": asset.to_string(), "value": paid.to_string(),
					"reclaim_delay_units": policy.reclaim_delay.units(), "offboard_vout": 0}]})));
			let out = w.progress_participations().unwrap();
			let offboards: Vec<Value> = w.store.meta(OFFBOARDS).unwrap().and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
			let entry = offboards.iter().find(|e| e["offboard"] == json!(pid));
			assert!(server.forfeits.lock().unwrap().is_empty(), "{}: nothing handed over: {:?}", unlocked, out);
			assert!(w.store.forfeits_of(&row.leaf_id).unwrap().is_empty(), "nothing signed");
			if unlocked {
				assert_eq!(w.store.participation_state(&pid).unwrap().as_deref(), Some("released"), "{:?}", out);
				assert_eq!(w.store.coin(&row.leaf_id).unwrap().unwrap().state, super::super::round::HANDED, "{:?}", out);
				assert!(entry.is_some_and(|e| e["at"] == json!(format!("{}:0", round.txid()))), "its offboard followed: {:?}", offboards);
			} else {
				assert_eq!(w.store.participation_state(&pid).unwrap().as_deref(), Some("withdrawn"), "{:?}", out);
				assert_eq!(w.store.coin(&row.leaf_id).unwrap().unwrap().state, "given");
				assert!(w.store.participation_news(&pid).unwrap().is_none(), "nothing recorded of it");
				assert!(entry.is_none(), "{:?}", offboards);
			}
			let _ = std::fs::remove_dir_all(dir);
		}
	}
}
