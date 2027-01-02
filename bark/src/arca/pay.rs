//! Paying and being paid out of round: receive requests, transfers, the
//! mailbox, and the in-tree swap of two assets between two wallets.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use elements::hashes::{sha256, Hash};
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, OutPoint, Script, Transaction, TxOut};
use serde_json::{json, Value};

use arca_covenant::spend::{margin_for, FeeSource};
use arca_covenant::{CoinRecord, ExplicitOutput, NewLeaf, Pair, RelativeTime, TransferPlan, ValidCoin, ValidInput, WalletPolicy};

use super::chain::{hex, unhex, unhex32};
use super::places::Spend;
use super::store::CoinRow;
use super::wallet::{amount, htlc_of, kind_of, owner_of, salt_of, sign, CoinDates, Wallet};
use super::{random32, Error};

/// How many times the floor a pre-signed transaction's margin holds: the
/// specification's cover for a fourfold rise in the fee floor. It is the
/// operator's least margin (`info.fees.margin_multiple`).
pub const MARGIN_MULTIPLE: u64 = 4;

/// The least time between accepting a swap and the exit deadline of the
/// coins it gives the wallet, unless the user takes it anyway: two days.
pub const SWAP_DEADLINE_MARGIN: u32 = 2 * 86_400;

/// The least life a coin has left, to its first expiry, for a swap to try
/// it alone ([`fit_order`]): seven days, so the coin the other side gets
/// lives at least that long, well past a swap's own two days
/// ([`SWAP_DEADLINE_MARGIN`]) and the two-day refresh window before an exit
/// deadline. A coin of a batch without a sweep has no expiry and qualifies.
pub const FIT_LIFE: u32 = 7 * 86_400;

/// What a coin locked under a payment hash must outlive past the lock's
/// timeout, beside its leaf's exit delay ([`lock_outlives`]): a day, what
/// the exit deadline ([`WalletPolicy::EXIT_DEADLINE`]) leaves for the unroll
/// and an anchor rollback beside the longest exit delay it allows for
/// ([`WalletPolicy::DEFAULT_MAX_EXIT_SECONDS`]).
pub const LOCK_UNROLL: u32 = WalletPolicy::EXIT_DEADLINE - WalletPolicy::DEFAULT_MAX_EXIT_SECONDS as u32;

/// The median time every coin spent into an `htlc-1` leaf of the wallet's
/// own must outlive (its first expiry at or after it), for a lock timing out
/// at `timeout` whose leaf's exit delay is `exit_delay`: the timeout, that
/// delay and [`LOCK_UNROLL`]. The leaf inherits the earliest expiry of the
/// coins it is made from, and its owner's refund opens only at the timeout
/// and after the exit delay from the leaf's confirmation: a lock that
/// outlived its batch would have to be unrolled before its timeout, and a
/// wallet away until then would find the refund's path swept. One figure
/// for a payment's quote and for the payment.
pub fn lock_outlives(timeout: u32, exit_delay: RelativeTime) -> u32 {
	timeout.saturating_add(exit_delay.seconds().min(u32::MAX as u64) as u32).saturating_add(LOCK_UNROLL)
}

/// Whether a coin of first expiry `expiry` outlives `until`, when a lock
/// names one: a coin of a batch without a sweep has no expiry, and does.
pub(crate) fn outlives(expiry: u32, until: Option<u32>) -> bool {
	expiry == u32::MAX || until.is_none_or(|u| expiry >= u)
}

/// How many times the operator's least margin the wallet leaves, within the
/// operator's most: room for the operator's floor to rise between the
/// wallet reading it and the operator co-signing.
pub const MARGIN_HEADROOM: u64 = 2;

/// Minimum interval between `/v1/info` floor rechecks per asset when the
/// operator publishes `floor_per_kvb: null` ([`Wallet::margins`]).
const FLOOR_RECHECK_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(10);

/// The margins a transfer leaves, as the operator bounds them: its node's
/// floor in the asset now (`None` where it does not accept the asset for
/// fees: a margin of one atom), the least margin's multiple of it, and the
/// most margin's multiple of the least. Read from the operator's `info`,
/// never from the wallet's own node, whose view of the open fee market may
/// differ from the operator's.
#[derive(Debug, Clone, Copy)]
pub struct Margins {
	pub floor: Option<u64>,
	pub multiple: u64,
	pub max_multiple: u64,
}

impl Margins {
	/// The operator's margins in `asset`, from its `info`.
	pub fn of(info: &Value, asset: AssetId) -> Result<Margins, Error> {
		let fees = &info["fees"];
		let floors = fees["floors"].as_array().ok_or_else(|| Error::Unreachable(
			"the operator publishes no fee floor now (its node did not answer it): no margin can be priced; try again".into()))?;
		let row = floors.iter().find(|f| f["asset"].as_str() == Some(&asset.to_string()))
			.ok_or_else(|| Error::Refused(format!("the operator publishes no fee floor in asset {}", asset)))?;
		let floor = match &row["floor_per_kvb"] {
			Value::Null => None,
			v => Some(amount(v, "floor_per_kvb")?),
		};
		let multiple = fees["margin_multiple"].as_u64().filter(|m| *m > 0).unwrap_or(MARGIN_MULTIPLE);
		let max_multiple = fees["max_margin_multiple"].as_u64().filter(|m| *m > 0).unwrap_or(1);
		Ok(Margins { floor, multiple, max_multiple })
	}

	/// The margin the wallet leaves on a transaction of `vsize` vbytes: the
	/// operator's least times [`MARGIN_HEADROOM`], within its most.
	pub fn margin(&self, vsize: usize) -> u64 {
		self.least(vsize).saturating_mul(self.headroom())
	}

	/// The least margin the operator takes on a transaction of `vsize`
	/// vbytes at its floor now.
	pub fn least(&self, vsize: usize) -> u64 {
		match self.floor {
			Some(f) => margin_for(vsize, f, self.multiple).max(1),
			None => 1,
		}
	}

	/// The wallet's headroom over the operator's least, within its most.
	fn headroom(&self) -> u64 {
		MARGIN_HEADROOM.min(self.max_multiple).max(1)
	}

	/// Whether a no-change margin `margin` stays within the operator's most
	/// for a no-change transaction whose margin is `exact`
	/// (`exact * max_multiple / headroom`).
	fn within_most(&self, margin: u64, exact: u64) -> bool {
		(margin as u128) * (self.headroom() as u128) <= (exact as u128) * (self.max_multiple as u128)
	}

	/// The most a taker adds to a swap's margin in the asset the maker gives
	/// ([`Wallet::swap_top_up`]): the wallet's headroom times what the
	/// taker's coins beyond its first add to the operator's least, for a
	/// reassignment of `vsize_all` vbytes with every coin and `vsize_one`
	/// with the maker's coins and one of the taker's.
	pub fn top_up_most(&self, vsize_all: usize, vsize_one: usize) -> u64 {
		self.least(vsize_all).saturating_sub(self.least(vsize_one)).saturating_mul(self.headroom())
	}
}

/// A script of a leaf's size, to size an output whose leaf is not known yet:
/// every leaf pays a taproot output, and the operator prices a margin from
/// the transaction's real size.
pub(crate) fn leaf_probe() -> Script {
	let mut b = vec![0x51, 0x20];
	b.extend([0u8; 32]);
	Script::from(b)
}

/// What each text the wallet hands out says it is (`kind`), by which another
/// wallet knows it, whatever its prefix ([`super::wallet::Spelling`]), and
/// the key an older wallet's text named it by instead, which is read too.
#[derive(Debug, Clone, Copy)]
struct Kind {
	name: &'static str,
	older: &'static str,
}

const REQUEST_KIND: Kind = Kind { name: "request", older: "arca_request" };
const OFFER_KIND: Kind = Kind { name: "swap-offer", older: "arca_swap_offer" };
const ACCEPT_KIND: Kind = Kind { name: "swap-accept", older: "arca_swap_accept" };
const CODE: Kind = Kind { name: super::channel::CODE_KIND, older: super::channel::CODE_KIND };

fn encode(prefix: &str, v: &Value) -> String {
	format!("{}{}", prefix, hex(v.to_string().as_bytes()))
}

/// The text `s` the wallet was handed, `what` (a receive request, an offer,
/// an acceptance): a prefix, any word and a colon, as the wallet that made
/// it spells it, then the hex of its JSON, which says what it is (`kind`),
/// or, made by an older wallet, holds that kind's older key.
fn decode(kind: Kind, s: &str, what: &str) -> Result<Value, Error> {
	let (prefix, h) = s.trim().split_once(':').ok_or_else(|| Error::Parse(format!("{}: it has no prefix", what)))?;
	if prefix.is_empty() || !prefix.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
		return Err(Error::Parse(format!("{}: its prefix {:?} is not a word", what, prefix)));
	}
	let bytes = unhex(h)?;
	let v: Value = serde_json::from_slice(&bytes).map_err(|e| Error::Parse(format!("{}: {}", what, e)))?;
	if v["kind"].as_str() != Some(kind.name) && v.get(kind.older).is_none() {
		return Err(Error::Parse(format!("{}: the text is not one", what)));
	}
	Ok(v)
}

fn xonly(s: &str) -> Result<XOnlyPublicKey, Error> {
	XOnlyPublicKey::from_str(s).map_err(|e| Error::Parse(format!("key {:?}: {}", s, e)))
}

fn asset_of(v: &Value, what: &str) -> Result<AssetId, Error> {
	AssetId::from_str(v.as_str().unwrap_or("")).map_err(|e| Error::Parse(format!("{}: {}", what, e)))
}

/// One output of a transfer: its asset and value, its leaf, the mailbox it
/// is posted to, and, for a payment to a receive request, when that request
/// lapses (`until`), which the server checks too: it records no payment to a
/// request past its lapse.
/// The signatures another owner made for its input `input` of a transfer
/// the wallet completes (a swap's other side).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Theirs {
	pub input: usize,
	pub checkpoint: Signature,
	pub reassignment: Signature,
	pub delegation: Option<Signature>,
}

/// The delegation of `coin`'s release to the owner keys of every output of
/// a reassignment of `outputs`, each the leaf `leaves` names, signed with
/// `key`: for a coin resting on a lowest node with RECLAIM-D, so that the
/// node comes back once the outputs' holders refresh and release it. `None`
/// for any other coin, and for an order resting again after a fill (a
/// cancel), whose key, the order's own, delegated at that fill: a second
/// delegation by it would stand in for the first ([`ValidCoin::is_rest`]).
/// Every output is named, so no co-receiver (the change, a swap's other
/// side) can release the node alone.
pub(crate) fn delegation_sig(key: &elements::secp256k1_zkp::Keypair, coin: &ValidCoin, outputs: &[ExplicitOutput], leaves: &[NewLeaf])
	-> Result<Option<Signature>, Error>
{
	if coin.release_nodes().is_empty() || coin.is_rest() {
		return Ok(None);
	}
	let d = arca_covenant::Delegation::for_reassignment(coin, outputs, leaves).map_err(|e| Error::Refused(format!("the delegation: {}", e)))?;
	Ok(Some(sign(key, &d.message().digest)))
}

#[derive(Debug, Clone)]
pub(crate) struct Out {
	pub asset: AssetId,
	pub value: u64,
	pub leaf: NewLeaf,
	pub mailbox: XOnlyPublicKey,
	pub until: Option<u32>,
	/// For an `htlc-2` lock the wallet makes as its payer, its own mailbox:
	/// the lock's record goes there too, where the wallet and its restore
	/// read it.
	pub payer_mailbox: Option<XOnlyPublicKey>,
}

impl Out {
	fn json(&self) -> Value {
		let mut v = json!({
			"asset": self.asset.to_string(), "value": self.value.to_string(), "owner": hex(&self.leaf.owner.serialize()),
			"owner_nonce": hex(&self.leaf.owner_nonce), "creator_nonce": hex(&self.leaf.creator_nonce),
			"exit_delay_units": self.leaf.exit_delay.units(), "mailbox": hex(&self.mailbox.serialize()),
		});
		if let Some(u) = self.until {
			v["until"] = json!(u);
		}
		if let Some(t) = &self.leaf.htlc {
			v["htlc"] = json!({"direction": t.direction.name(), "payment_hash": hex(&t.payment_hash),
				"timeout": t.timeout.to_consensus_u32(), "operator_delay_units": t.operator_delay.units()});
		}
		if let Some(l) = self.leaf.landing.and_then(|t| t.landing(self.asset, self.value).ok()) {
			v["landing"] = arca_covenant::record_json::landing_json(&l);
			// landing-2 and htlc-3 are named by their template beside their landing.
			if self.leaf.htlc.is_some() && l.own_index {
				v["template"] = json!(arca_covenant::HTLC_3);
			} else if l.own_index {
				v["template"] = json!(arca_covenant::LANDING_2);
			}
		}
		if self.leaf.v2 && self.leaf.landing.is_none() {
			v["template"] = json!("vtxo-2");
		}
		if let Some(t) = &self.leaf.lock {
			v["lock"] = json!({"payment_hash": hex(&t.payment_hash), "timeout": t.timeout.to_consensus_u32(),
				"refunder": hex(&t.refunder.serialize()), "refund_delay_units": t.refund_delay.units()});
			if let Some(ll) = &self.leaf.lock_landing {
				v["template"] = json!(arca_covenant::HTLC_4);
				if let Ok(l) = ll.payee_landing().landing(self.asset, self.value) {
					v["landing"] = arca_covenant::record_json::landing_json(&l);
				}
				v["lock"]["payer_landing"] = json!(hex(&ll.payer_program));
			} else {
				v["template"] = json!("htlc-2");
			}
			if let Some(m) = &self.payer_mailbox {
				v["lock"]["payer_mailbox"] = json!(hex(&m.serialize()));
			}
		}
		v
	}

	/// [`Self::json`] for another wallet to sign over (an offer's outputs,
	/// an acceptance's): a `landing-2` leaf's landing also names its
	/// template inside itself. A library that does not read `landing-2`
	/// takes a landing with any key beyond `program` and `allowance` for
	/// malformed, so it refuses the offer before it signs anything, where
	/// it would otherwise read the leaf as `landing-1` and sign a transfer
	/// that cannot complete. The server is sent [`Self::json`].
	fn for_wallet(&self) -> Value {
		let mut v = self.json();
		if v["template"].as_str() == Some(arca_covenant::LANDING_2) {
			v["landing"]["template"] = json!(arca_covenant::LANDING_2);
		}
		v
	}

	fn from_json(v: &Value) -> Result<Out, Error> {
		let asset = asset_of(&v["asset"], "an output's asset")?;
		let value = amount(&v["value"], "an output's value")?;
		let landing = match v.get("landing").filter(|g| !g.is_null()) {
			Some(g) => {
				// A landing written for another wallet names `landing-2`
				// inside itself too ([`Self::for_wallet`]).
				let mut g = g.clone();
				let inner = g.as_object_mut().and_then(|m| m.remove("template"));
				let landing_2 = match inner {
					None => v["template"].as_str() == Some(arca_covenant::LANDING_2),
					Some(t) if t.as_str() == Some(arca_covenant::LANDING_2) && v["template"].as_str() == Some(arca_covenant::LANDING_2) => true,
					Some(t) => return Err(Error::Parse(format!("an output's landing names template {} beside the leaf's {}", t, v["template"]))),
				};
				Some(arca_covenant::Landing { own_index: landing_2,
					..arca_covenant::record_json::landing_from_json(&g).map_err(|e| Error::Parse(format!("an output's landing: {}", e)))? }
					.terms(asset, value).map_err(|e| Error::Parse(format!("an output's landing: {}", e)))?)
			},
			None => None,
		};
		Ok(Out { payer_mailbox: None,
			asset,
			value,
			leaf: NewLeaf { lock_landing: None, lock: None,
				owner: XOnlyPublicKey::from_slice(&unhex(v["owner"].as_str().unwrap_or(""))?).map_err(|e| Error::Parse(e.to_string()))?,
				owner_nonce: unhex32(v["owner_nonce"].as_str().unwrap_or(""))?,
				creator_nonce: unhex32(v["creator_nonce"].as_str().unwrap_or(""))?,
				exit_delay: RelativeTime::from_units(v["exit_delay_units"].as_u64().unwrap_or(0) as u16)
					.map_err(|e| Error::Parse(e.to_string()))?,
				htlc: None,
				v2: landing.is_none() && v["template"].as_str() == Some("vtxo-2"),
				landing,
			},
			mailbox: XOnlyPublicKey::from_slice(&unhex(v["mailbox"].as_str().unwrap_or(""))?).map_err(|e| Error::Parse(e.to_string()))?,
			until: v["until"].as_u64().map(|u| u32::try_from(u).map_err(|_| Error::Parse(format!("an output's lapse {}", u)))).transpose()?,
		})
	}

	pub(crate) fn explicit(&self, w: &Wallet) -> ExplicitOutput {
		ExplicitOutput::new(self.asset, self.value, self.leaf.policy(w.operator, w.genesis).script_pubkey())
	}
}

/// One coin given up in a transfer, with what its checkpoint keeps.
#[derive(Clone)]
pub(crate) struct In {
	pub row: CoinRow,
	pub coin: ValidCoin,
	pub checkpoint_value: u64,
	/// For a coin that is an `htlc-2` lock, the ending it is given up by:
	/// the claim of the payee, whose row's nonce is its key's, or the refund
	/// of the payer, whose row's nonce is that of its key for the lock. The
	/// row's key signs either way.
	pub lock: Option<arca_covenant::LockSpend>,
}

/// An offer of a swap, decoded and checked ([`Wallet::swap_read`]).
struct OfferChecked {
	offer: Value,
	id: String,
	give_asset: AssetId,
	give: u64,
	want_asset: AssetId,
	want: u64,
	margin: u64,
	theirs: Vec<In>,
	maker_outs: Vec<Out>,
}

/// The coins a trade gives ([`Wallet::trade_coins`]): what they leave as
/// the reassignment's margin, the wallet's change, and the payment of the
/// wallet to itself that makes them first, when one does.
struct TradeCoins {
	mine: Vec<In>,
	margin: u64,
	change: u64,
	shaping: Option<Shaping>,
}

impl TradeCoins {
	/// What a payment to itself first costs the trade: its margins.
	fn shaped(&self) -> u64 {
		self.shaping.as_ref().map_or(0, |s| s.cost)
	}

	/// The coins of the wallet's that what the trade makes rests on: those
	/// it gives, or those the coin it gives is made from.
	fn rests_on(&self) -> &[In] {
		self.shaping.as_ref().map_or(&self.mine, |s| &s.inputs)
	}
}

/// A payment of the wallet to itself, out of round, of one coin of exactly
/// `need` from `inputs` and `change` back, which leaves `cost` in margins.
struct Shaping {
	need: u64,
	inputs: Vec<In>,
	change: u64,
	cost: u64,
}

/// The earliest first expiry among the batches `record` rests on, as its
/// record names them; `None` for a coin resting on boards alone.
pub(crate) fn first_expiry(record: &CoinRecord) -> Option<u32> {
	match record {
		CoinRecord::Leaf { record, .. } => record.schedule.expiries().first().map(|e| e.to_consensus_u32()),
		CoinRecord::Accumulator { record, .. } => record.schedule.expiries().first().map(|e| e.to_consensus_u32()),
		CoinRecord::Board(_) => None,
		CoinRecord::Transfer(_) | CoinRecord::Fill(_) => record.parents().into_iter().filter_map(first_expiry).min(),
	}
}

/// What the wallet says of a coin whose forfeit the operator's signer holds.
const FORFEIT_HELD_NOTE: &str = "given up: the operator's signer holds a forfeit of this coin, signed in a refresh that did not \
	complete, so it co-signs no spend of it; the coin is the wallet's on the chain, and sync takes it home from home_from ({exit} \
	takes it now)";

/// The salt under which the operator's signer holds a forfeit, when `e` is
/// its refusal of a spend for that reason (`double_spend`, naming the
/// forfeit).
fn forfeit_held(e: &Error) -> Option<[u8; 32]> {
	let Error::Server { code, message, .. } = e else { return None };
	if code != "double_spend" || !message.contains("already co-signed the forfeit") {
		return None;
	}
	let salt = message.split("under salt ").nth(1)?.split_whitespace().next()?;
	unhex32(salt).ok()
}

/// The leaf a refusal of the server's names, as its coin refusals name it
/// ("leaf … is already spent", "coin … is not live"): the first 64 hex
/// digits after "leaf " or "coin ". An asset id it names is no leaf.
pub(crate) fn leaf_named(message: &str) -> Option<String> {
	let words: Vec<&str> = message.split(|c: char| c.is_whitespace() || c == ':' || c == ',' || c == '(' || c == ')').collect();
	words.windows(2).find(|w| matches!(w[0], "leaf" | "coin") && w[1].len() == 64 && w[1].chars().all(|c| c.is_ascii_hexdigit()))
		.map(|w| w[1].to_ascii_lowercase())
}

pub(crate) fn dummy_sig() -> Signature {
	Signature::from_slice(&[1u8; 64]).expect("64 bytes")
}

/// Proof that a single-coin self-reclaim's margins passed
/// [`Wallet::reclaim_margins_within_bound`], binding the exact coin, margins,
/// and output value so [`Wallet::transfer_with`] does not repeat the node-floor
/// lookup after caller state transitions.
#[derive(Debug)]
pub(crate) struct ValidatedReclaim {
	leaf: arca_covenant::LeafId,
	cp: u64,
	re: u64,
	value: u64,
}

impl ValidatedReclaim {
	pub(crate) fn value(&self) -> u64 {
		self.value
	}
}

impl Wallet {
	// -----------------------------------------------------------------------
	// Receive requests
	// -----------------------------------------------------------------------

	/// A single-use receive request: a fresh owner nonce and the key it gives,
	/// the wallet's mailbox, the exit delay the wallet asks for, and when it
	/// lapses (`until`, a median time, [`super::wallet::REQUEST_HOLDS`] after
	/// it was handed out): a sender pays it only before then, and the
	/// wallet's schedule holds at a day until then while it is unpaid. The
	/// nonce, and both dates, are stored before the request is shown, and a
	/// second coin to it is refused. A request naming an asset is refused
	/// when the operator does not serve it.
	pub fn receive(&mut self, asset: Option<AssetId>, value: Option<u64>) -> Result<Value, Error> {
		self.receive_with(asset, value, true)
	}

	/// [`Self::receive`]; with `channels` false the request names none of
	/// the wallet's channels, so every payment to it comes as a coin.
	pub fn receive_with(&mut self, asset: Option<AssetId>, value: Option<u64>, channels: bool) -> Result<Value, Error> {
		if let Some((at, why)) = self.rolled_back()? {
			return Err(Error::Refused(format!("the operator's signer's record was rolled back or replaced past entry {} ({}): the wallet \
				asks for no payment through this operator", at, why)));
		}
		// A request naming an asset names one the operator serves: no
		// payment of another could be made.
		if let Some(a) = asset {
			Self::min_leaf(&self.server_info()?, a)?;
		}
		// A payment to this request comes out of round: the operator's bond
		// covers it, or the wallet says the operator posts none.
		let bond_note = self.bond_gate(asset.zip(value))?;
		let nonce = self.keys.owner_nonce()?;
		let key = self.keys.leaf_xonly(&nonce)?;
		// When it was handed out, by the chain's clock, and when it lapses.
		let now = self.now()?.to_consensus_u32();
		let until = now.saturating_add(super::wallet::REQUEST_HOLDS);
		self.store.atomically(|s| {
			s.put_nonce(&nonce, &key.serialize(), "receive")?;
			let pending: Vec<String> = s.nonces()?.iter().filter(|n| n.purpose == "receive" && n.state == "pending")
				.map(|n| hex(&n.nonce)).collect();
			for (k, t) in [(super::wallet::RECEIVE_ASKED, now), (super::wallet::RECEIVE_UNTIL, until)] {
				let mut m: std::collections::BTreeMap<String, u32> = s.meta(k)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
				m.retain(|n, _| pending.contains(n));
				m.insert(hex(&nonce), t);
				s.set_meta(k, &serde_json::to_string(&m).expect("a map"))?;
			}
			Ok(())
		})?;
		let mut req = json!({
			"kind": REQUEST_KIND.name, "genesis_hash": self.genesis.genesis_hash().to_string(), "operator": self.operator.to_string(),
			"owner": hex(&key.serialize()), "owner_nonce": hex(&nonce),
			"mailbox": hex(&self.keys.mailbox()?.x_only_public_key().0.serialize()),
			"exit_delay_units": self.cfg.exit_delay_units, "until": until,
			// Where a coin of a supervised asset paid to it lands: the
			// wallet's landing key, the same for every such coin.
			"landing": hex(&self.keys.landing_program()?),
		});
		if let Some(a) = asset {
			req["asset"] = json!(a.to_string());
		}
		if let Some(v) = value {
			req["value"] = json!(v.to_string());
		}
		// The template the wallet asks its leaves in; a sender that does not
		// read it pays a vtxo-1 leaf, which the wallet takes as well.
		if self.asks_vtxo2() {
			req["template"] = json!("vtxo-2");
		}
		// The record formats the wallet reads: a payer pays it from coins of
		// a format it names, and from none other.
		req["reads"] = json!(arca_covenant::RECORD_FORMATS);
		// The wallet's channels that can be paid now, in the asset named or
		// in every asset: a payer holding a channel in the asset pays over
		// it at once, and otherwise to the leaf this request names.
		let channels: serde_json::Map<String, Value> = if !channels { serde_json::Map::new() } else {
			self.usable_channels()?.into_iter()
				.filter(|(a, _)| asset.is_none_or(|x| x == *a)).map(|(a, (l, _))| (a.to_string(), json!(l))).collect()
		};
		if !channels.is_empty() {
			req["channels"] = Value::Object(channels);
		}
		let mut out = json!({"request": encode(&self.spelling.request, &req), "details": req});
		if let Some(n) = bond_note {
			out["bond"] = json!(n);
		}
		Ok(out)
	}

	pub(crate) fn check_chain(&self, v: &Value, what: &str) -> Result<(), Error> {
		if v["genesis_hash"].as_str() != Some(&self.genesis.genesis_hash().to_string()) {
			return Err(Error::Refused(format!("the {} is for the chain of genesis {}, not this wallet's", what, v["genesis_hash"])));
		}
		if v["operator"].as_str() != Some(&self.operator.to_string()) {
			return Err(Error::Refused(format!("the {} is for operator {}, not this wallet's", what, v["operator"])));
		}
		Ok(())
	}

	// -----------------------------------------------------------------------
	// Transfers
	// -----------------------------------------------------------------------

	/// A fresh leaf of the wallet's own, its nonce stored.
	fn own_leaf(&self, purpose: &str) -> Result<NewLeaf, Error> {
		let nonce = self.keys.owner_nonce()?;
		let owner = self.keys.leaf_xonly(&nonce)?;
		self.store.put_nonce(&nonce, &owner.serialize(), purpose)?;
		Ok(NewLeaf { lock_landing: None, lock: None, owner, owner_nonce: nonce, creator_nonce: random32(), exit_delay: self.exit_delay(), htlc: None, landing: None,
			v2: self.asks_vtxo2() })
	}

	/// [`Self::own_leaf`] of `value` of `asset`: for a supervised asset a
	/// landing leaf at the wallet's landing key ([`Wallet::landing_rule`]).
	pub(crate) fn own_leaf_of(&self, purpose: &str, info: &Value, asset: AssetId, value: u64) -> Result<NewLeaf, Error> {
		let mut leaf = self.own_leaf(purpose)?;
		leaf.landing = self.landing_rule(info, asset)?.map(|l| l.terms(asset, value)).transpose()
			.map_err(|e| Error::Refused(e.to_string()))?;
		// A leaf of a supervised asset is a landing leaf, never vtxo-2.
		leaf.v2 &= leaf.landing.is_none();
		Ok(leaf)
	}

	/// [`Self::own_leaf_of`] for a trade, whose other side parses the leaf
	/// (an offer's, read by an unknown taker; an acceptance's, read by the
	/// maker): `landing-2` only where that side reads it (`other_reads`) or
	/// the operator makes `landing-2` only, so every client reads it; else
	/// `landing-1`, which every build reads.
	pub(crate) fn own_leaf_traded(&self, purpose: &str, info: &Value, asset: AssetId, value: u64, other_reads: bool)
		-> Result<NewLeaf, Error>
	{
		let mut leaf = self.own_leaf_of(purpose, info, asset, value)?;
		if !other_reads && !super::wallet::landing_2_only(info) {
			leaf.landing = leaf.landing.map(|l| arca_covenant::LandingTerms { own_index: false, ..l });
		}
		Ok(leaf)
	}

	/// A leaf of the kind and size [`Self::own_leaf_traded`] makes, at no
	/// key of the wallet's and with nothing stored: to price a coin before
	/// it is made.
	fn leaf_traded_probe(&self, info: &Value, asset: AssetId, value: u64, other_reads: bool) -> Result<NewLeaf, Error> {
		let mut leaf = NewLeaf { lock_landing: None, lock: None, owner: self.operator, owner_nonce: [0; 32], creator_nonce: [0; 32], exit_delay: self.exit_delay(), htlc: None,
			landing: None, v2: self.asks_vtxo2() };
		leaf.landing = self.landing_rule(info, asset)?.map(|l| l.terms(asset, value)).transpose().map_err(|e| Error::Refused(e.to_string()))?;
		leaf.v2 &= leaf.landing.is_none();
		if !other_reads && !super::wallet::landing_2_only(info) {
			leaf.landing = leaf.landing.map(|l| arca_covenant::LandingTerms { own_index: false, ..l });
		}
		Ok(leaf)
	}

	/// [`Self::own_leaf`], for the other modules.
	pub(crate) fn own_leaf_for(&self, purpose: &str) -> Result<NewLeaf, Error> {
		self.own_leaf(purpose)
	}

	/// Sizes, validates and builds the single-output destination [`Out`] of a
	/// collaborative self-reclaim (a failed Lightning send's return, a received
	/// HTLC's claim, or a lock's claim or refund): estimates the reassignment
	/// margin on a non-allocating landing-shaped probe, checks the wallet's
	/// margin ceiling, verifies the remaining value meets both `min_leaf` and
	/// any supervised landing allowance before drawing a persistent nonce or
	/// revealing any preimage, and stamps the final [`LandingTerms`].
	pub(crate) fn own_ending_out(
		&self,
		purpose: &str,
		info: &Value,
		coin: &ValidCoin,
		m: &Margins,
		cp: u64,
		mailbox: XOnlyPublicKey,
	) -> Result<(Out, ValidatedReclaim), Error> {
		let asset = coin.asset;
		let rule = self.landing_rule(info, asset)?;
		let probe_leaf = NewLeaf {
			lock_landing: None,
			lock: None,
			owner: self.operator,
			owner_nonce: [0; 32],
			creator_nonce: [0; 32],
			exit_delay: self.exit_delay(),
			htlc: None,
			landing: rule.map(|l| arca_covenant::LandingTerms {
				program: l.program,
				asset,
				min_value: 1,
				own_index: l.own_index,
			}),
			v2: rule.is_none() && self.asks_vtxo2(),
		};
		let probe_val = rule.map_or(1, |l| l.allowance.saturating_add(1));
		let probe = Out { payer_mailbox: None, asset, value: probe_val, leaf: probe_leaf, mailbox, until: None };
		let re = self.reassignment_margin_of(coin, &probe, m)?;
		let checked = self.reclaim_margins_within_bound(coin, cp, re, &probe)?;
		let final_val = checked.value();
		let min = Self::min_leaf(info, asset)?;
		if final_val < min {
			return Err(Error::Refused(format!(
				"after margins of {}, coin {} leaves {}, below the operator's smallest leaf in asset {}, {}",
				cp.saturating_add(re), coin.id, final_val, asset, min,
			)));
		}
		if let Some(l) = rule {
			l.terms(asset, final_val).map_err(|e| Error::Refused(e.to_string()))?;
		}
		let leaf = self.own_leaf_of(purpose, info, asset, final_val)?;
		let out = Out { payer_mailbox: None, asset, value: final_val, leaf, mailbox, until: None };
		Ok((out, checked))
	}

	/// [`Self::own_leaf`] as `vtxo-1` whatever the wallet asks, for a request
	/// that names no template: an in-tree fill's taker leaves, which the
	/// operator builds as `vtxo-1`.
	pub(crate) fn own_vtxo1_leaf_for(&self, purpose: &str) -> Result<NewLeaf, Error> {
		Ok(NewLeaf { v2: false, ..self.own_leaf(purpose)? })
	}

	/// Coins of `asset` to pay `paid` into `out` (and change): see
	/// [`Self::choose`].
	pub(crate) fn choose_coins(&self, info: &Value, asset: AssetId, paid: u64, out: &ExplicitOutput, min_leaf: u64)
		-> Result<(Vec<In>, u64, u64), Error>
	{
		self.choose(info, asset, paid, std::slice::from_ref(out), true, min_leaf, 0, false, Reads::ALL, Spend::Pay)
	}

	/// [`Self::choose_coins`] for a spend of `spend`.
	pub(crate) fn choose_coins_for(&self, info: &Value, asset: AssetId, paid: u64, out: &ExplicitOutput, min_leaf: u64, spend: Spend)
		-> Result<(Vec<In>, u64, u64), Error>
	{
		self.choose(info, asset, paid, std::slice::from_ref(out), true, min_leaf, 0, false, Reads::ALL, spend)
	}

	/// [`Self::choose_coins_for`] for a payment over Lightning: one coin that
	/// pays it alone first, in a swap's order ([`fit_order`]), and D58's order
	/// only when none does. The `htlc-1` leaf it makes is the operator's to
	/// claim, so the receiver of a direct payment, who keeps the coin and is
	/// handed the longest life the payer can give (D58), is not served by
	/// it; a large coin spent on a small payment would only move its
	/// remainder out of round.
	///
	/// The leaf inherits the earliest expiry of the coins it is made from,
	/// and its owner's refund opens only at its timeout and after its exit
	/// delay. So every coin tried or taken, alone, together or named
	/// ([`Self::paying_from`]), outlives `outlive` ([`lock_outlives`] of the
	/// lock's timeout and its leaf's exit delay): one that does not is passed
	/// over, named in the refusal when the caller named it, and offered to a
	/// round when it would have paid ([`Error::SettleFirst`]). A coin of a
	/// batch without a sweep has no expiry, and always does.
	pub(crate) fn choose_coins_alone_first(&self, info: &Value, asset: AssetId, paid: u64, out: &ExplicitOutput, min_leaf: u64,
		spend: Spend, outlive: u32) -> Result<(Vec<In>, u64, u64), Error>
	{
		let was = self.lock_until.replace(Some(outlive));
		let r = self.choose(info, asset, paid, std::slice::from_ref(out), true, min_leaf, 0, true, Reads::ALL, spend);
		self.lock_until.set(was);
		r
	}

	/// The live coins of `asset` the wallet could pay `spend` with but for
	/// their life: those a payment under a hash that its coins must outlive
	/// `until` passes over ([`Self::choose_coins_alone_first`]). A round
	/// refreshes them.
	pub(crate) fn short_lived(&self, asset: AssetId, spend: Spend, until: u32) -> Result<Vec<In>, Error> {
		let was = self.lock_until.replace(None);
		let all = self.spendable(asset, spend);
		self.lock_until.set(was);
		Ok(all?.into_iter().filter(|c| !outlives(c.row.expiry, Some(until))).collect())
	}

	/// Runs `f` paying only from the coins `leaves` names, when it names
	/// any: a swap offer or a payment over Lightning whose caller chooses its
	/// coins (a maker naming a working coin, so a reserve stays in round).
	/// [`Self::choose`] refuses, before anything is signed, a named coin it
	/// cannot pay from now, and pays from the named coins alone, in the
	/// order it would take them.
	pub fn paying_from<T>(&mut self, leaves: &[String], f: impl FnOnce(&mut Self) -> Result<T, Error>) -> Result<T, Error> {
		if leaves.is_empty() {
			return f(self);
		}
		let named = leaves.iter().map(|l| l.trim().to_lowercase()).collect();
		let was = self.pay_from.replace(Some(named));
		let r = f(self);
		*self.pay_from.borrow_mut() = was;
		r
	}

	/// The live coins of `asset` the wallet can pay with ([`Self::spendable`]).
	pub(crate) fn spendable_coins(&self, asset: AssetId) -> Result<Vec<In>, Error> {
		self.spendable(asset, Spend::Pay)
	}

	/// The live coins of `asset` a participation, a take or an offboard may
	/// give up, in the order a selection takes them: as [`Self::spendable`]
	/// orders them while the wallet holds at most [`super::round::MAX_GIVEN`],
	/// and the largest first when it holds more, since a selection stops at
	/// that many coins.
	pub(crate) fn coins_to_give(&self, asset: AssetId, spend: Spend) -> Result<Vec<In>, Error> {
		let mut coins = self.spendable(asset, spend)?;
		if coins.len() > super::round::MAX_GIVEN {
			coins.sort_by(|a, b| b.coin.value.cmp(&a.coin.value));
		}
		Ok(coins)
	}

	/// The refusal of a selection that reached [`super::round::MAX_GIVEN`]
	/// coins of `asset` without holding what it needs.
	pub(crate) fn too_many_coins(asset: AssetId, held: u64, need: u64) -> Error {
		Error::Refused(format!("the {} largest of the wallet's coins of asset {} hold {}, short of the {} this needs, and one participation 			gives up at most that many: refresh the coins first, which merges them", super::round::MAX_GIVEN, asset, held, need))
	}

	/// The checkpoint margin of `coin` ([`Self::checkpoint_margin`]).
	pub(crate) fn checkpoint_margin_of(&self, coin: &ValidCoin, m: &Margins) -> Result<u64, Error> {
		self.checkpoint_margin(coin, m)
	}

	/// The operator's margins in `asset`, from `info`. When `info` names no
	/// floor for `asset` (`floor_per_kvb: null`), first reuses a non-null
	/// floor already in the server client's memoized `info` without network
	/// I/O; otherwise, if `asset` has not been rechecked within
	/// [`FLOOR_RECHECK_COOLDOWN`], checks whether the wallet's node now
	/// accepts `asset` for fees and, if so, forgets the cached `info` and
	/// reads it again.
	pub(crate) fn margins(&self, info: &Value, asset: AssetId) -> Result<Margins, Error> {
		let m = Margins::of(info, asset)?;
		if m.floor.is_none() {
			if let Some(cm) = self.server.cached_info()
				.and_then(|cached| Margins::of(&cached, asset).ok())
				.filter(|cm| cm.floor.is_some())
			{
				return Ok(cm);
			}
			let now = web_time::Instant::now();
			let due = self.floor_rechecked.borrow().get(&asset)
				.is_none_or(|at| now.saturating_duration_since(*at) >= FLOOR_RECHECK_COOLDOWN);
			if due {
				self.floor_rechecked.borrow_mut().insert(asset, now);
				if self.chain.floor_per_kvb(asset).ok().flatten().is_some() {
					self.server.forget_info();
					let fresh = self.server_info()?;
					return Margins::of(&fresh, asset);
				}
			}
		}
		Ok(m)
	}

	/// The reassignment margin of `coin` alone into `out`.
	pub(crate) fn reassignment_margin_of(&self, coin: &ValidCoin, out: &Out, m: &Margins) -> Result<u64, Error> {
		self.reassignment_margin(&[coin], &[out.explicit(self)], m)
	}

	/// Transfers `inputs`, all the wallet's own, into `outs`.
	pub(crate) fn transfer_back(&mut self, inputs: &[In], outs: &[Out]) -> Result<Value, Error> {
		self.transfer(inputs, outs, &[])
	}

	/// [`Self::transfer_back`] for a single-coin self-reclaim whose margins
	/// already passed [`Self::reclaim_margins_within_bound`].
	pub(crate) fn transfer_back_checked(&mut self, inputs: &[In], outs: &[Out], checked: ValidatedReclaim) -> Result<Value, Error> {
		self.transfer_with(inputs, outs, &[], None, false, Some(checked))
	}

	/// The live coins of `asset`, furthest from their exit date first (D58:
	/// what a receiver gets has the longest life the wallet can give it), the
	/// largest first among those of one date, each resolved (a swap and a
	/// payment over Lightning reorder them, [`fit_order`]); a coin past its
	/// exit deadline is not paid on (the operator co-signs no spend of it,
	/// and `sync` takes it on the chain), nor one an offline-refresh plan
	/// names ([`super::plan`]). While a quote runs, the coins it counts in
	/// refreshes that wait as well ([`Self::counted_given`]). While the
	/// wallet sets an instant limit, no coin its place bars from `spend`
	/// ([`super::places`]): an arriving coin, and trade proceeds for the leg
	/// of a cross-chain swap paid to another party (a payment inside the
	/// Arca, over Lightning or on the chain takes them at once). While the
	/// call names the coins it pays
	/// from ([`Self::paying_from`]), none but those; and while a payment
	/// under a hash chooses its coins, none its lock would outlive
	/// ([`Self::choose_coins_alone_first`]).
	fn spendable(&self, asset: AssetId, spend: Spend) -> Result<Vec<In>, Error> {
		let mut out = vec![];
		let barred = self.unspendable(spend)?;
		let now = self.now()?.to_consensus_u32() as u64;
		// A coin an offline-refresh plan names carries refund halves the
		// wallet signed, valid while its script is unspent: it is paid out of
		// round by no wallet, and is refreshed in a round first.
		let planned = self.planned_coins()?;
		// While a quote runs, the coins of the refreshes that wait it counts
		// as the trade's ([`Self::free_refreshes`]): the trade takes them back
		// first, and then holds them live.
		let rows = self.store.coins_in("live")?.into_iter().filter(|c| c.asset == asset.to_string()).chain(self.counted_given(asset)?);
		let mut candidates = vec![];
		for row in rows {
			if row.expiry != u32::MAX && now + WalletPolicy::EXIT_DEADLINE as u64 >= row.expiry as u64 {
				continue;
			}
			if planned.contains(&row.leaf_id) || barred.contains(&row.leaf_id) {
				continue;
			}
			if self.pay_from.borrow().as_ref().is_some_and(|named| !named.contains(&row.leaf_id)) {
				continue;
			}
			// A payment under a hash: no coin its lock would outlive.
			if !outlives(row.expiry, self.lock_until.get()) {
				continue;
			}
			// A resting order's coin is the order: a fill, a cancel or its
			// landing spends it.
			if super::resting::is_order_coin(&row) {
				continue;
			}
			// A channel coin pays by its channel's states, and is given up
			// only in a round: no transfer spends it.
			if self.channel_worth(&row)?.is_some() {
				continue;
			}
			candidates.push(row);
		}
		// Read ahead every candidate coin's base finality in batched RPCs before
		// calling `held(&row)` per coin, avoiding O(N) unbatched `getrawtransaction`
		// and `getblockheader` round-trips when selecting across many live coins.
		let mut bases: Vec<elements::Txid> = candidates.iter()
			.flat_map(|r| r.bases.iter())
			.filter_map(|t| elements::Txid::from_str(t).ok())
			.collect();
		bases.sort();
		bases.dedup();
		self.chain.read_ahead_finality(&bases);
		for row in candidates {
			let (_, a) = self.held(&row)?;
			if !a.all_final() {
				continue;
			}
			let v = a.valid.value;
			out.push(In { lock: None, row, coin: a.valid, checkpoint_value: v });
		}
		out.sort_by_key(|i| (std::cmp::Reverse(i.row.expiry), std::cmp::Reverse(i.coin.value)));
		Ok(out)
	}

	/// The coins of `asset` the wallet holds as its own that pay `spend`
	/// out of round only once a round has refreshed them, each with its
	/// value: live, given up in a refresh, or not final yet (`pending`,
	/// which a round or a block makes final by itself), and held back now
	/// because their place bars them from `spend` ([`super::places`]),
	/// because they are `deep` reassignments or more from a round or a
	/// board (the operator's depth limit for a payment, which no coin at it
	/// can make; less for a coin a trade would shape first), or because
	/// their record is of the format with its owner's exit, which the other
	/// side does not read (`reads`), or because a payment under a hash is
	/// choosing its coins and its lock would outlive them
	/// ([`Self::choose_coins_alone_first`]). A round gives each of them back as a
	/// coin of the wallet's own that pays anything at once. And the coins
	/// given up in a round of the wallet's own whose forfeits it signed but
	/// whose new leaves it has not taken yet ([`Self::owed_by_own_rounds`]):
	/// the next sync takes them once the operator releases them. Coins an
	/// offline-refresh plan keeps, a resting order's coin, a channel's and
	/// one past its exit deadline are not among them: each has its own way.
	/// Nor is a coin given up in a refresh whose round the wallet refused
	/// ([`Self::in_refused_rounds`]), nor a coin held for a preimage another
	/// party holds (`receiving`): no round makes either the wallet's without
	/// something further from someone else. A coin is named at its own value;
	/// [`Self::settle_first_of`] counts what its round brings back.
	/// None is named for a side that reads no `landing-2` when `asset` is
	/// supervised (`info`): a round makes the wallet's leaf of it a
	/// `landing-2` leaf, so settling would never let it pay that side.
	pub(crate) fn round_first(&self, info: &Value, asset: AssetId, spend: Spend, deep: Option<usize>, reads: Reads)
		-> Result<Vec<(String, u64, &'static str)>, Error>
	{
		if !reads.landing_2 && self.landing_rule(info, asset)?.is_some() {
			return Ok(vec![]);
		}
		let barred = self.unspendable(spend)?;
		let elsewhere = self.spent_elsewhere()?;
		let planned = self.planned_coins()?;
		let now = self.now()?.to_consensus_u32() as u64;
		// Coins a settle gave up ([`Self::settle_first`]): no spend takes
		// them back, so one that needs them waits for their round.
		let settling = self.settle_asked()?;
		// Coins of a refresh whose round the wallet refused: that round makes
		// it no coin, and they come back only once the operator gives them back.
		let refused = self.in_refused_rounds()?;
		let mut out = vec![];
		for row in self.store.coins_in_states(&["live", "given", "pending"])?.into_iter().filter(|c| c.asset == asset.to_string()) {
			if self.channel_worth(&row)?.is_some() {
				continue;
			}
			if row.state == "given" && refused.contains_key(&row.leaf_id) {
				continue;
			}
			if elsewhere.contains(&row.leaf_id) {
				out.push((row.leaf_id.clone(), row.value, "given up by another device of this wallet, in a round that is not final yet"));
				continue;
			}
			if row.expiry != u32::MAX && now + WalletPolicy::EXIT_DEADLINE as u64 >= row.expiry as u64 {
				continue;
			}
			if planned.contains(&row.leaf_id) || super::resting::is_order_coin(&row) {
				continue;
			}
			let hops = Self::record_of(&row).map(|r| super::wallet::record_hops(&r)).unwrap_or(0);
			// A board the operator holds lost settles in no round.
			if row.kind == "board" && row.note.contains(super::wallet::BOARD_LOST) {
				continue;
			}
			let why = if row.state == "pending" {
				"not final yet"
			} else if row.state == "given" && settling.contains(&row.leaf_id) {
				"given up in a round of the wallet's own that settles it"
			} else if barred.contains(&row.leaf_id) {
				if spend == Spend::CrossChain { "arriving, or trade proceeds, which no leg paid to another party spends" } else { "arriving" }
			} else if deep.is_some_and(|d| hops >= d) {
				"at the operator's depth limit of reassignments since a round"
			} else if !reads.record(&row.record) {
				"of the record format the other side's older build does not read"
			} else if !outlives(row.expiry, self.lock_until.get()) {
				"too near their exit date to be locked under this payment's hash until its timeout and the refund after it"
			} else {
				continue;
			};
			out.push((row.leaf_id.clone(), row.value, why));
		}
		// And the coins given up in a round of the wallet's own whose new
		// leaves it has not taken yet: final in its view, its forfeits
		// signed, the operator's preimage still to come. They are named so
		// a spend waits for them, never refused as a shortfall; what comes
		// back is counted once, with the first.
		for (_, given, back) in self.owed_by_own_rounds(asset)? {
			let mut value = back;
			for l in given {
				if !out.iter().any(|(o, ..)| *o == l) {
					out.push((l, value, "in a round of the wallet's own whose new coins it has not taken yet"));
					value = 0;
				}
			}
		}
		Ok(out)
	}

	/// Of `held` ([`Self::round_first`]'s coins of `asset`), those a round
	/// makes coins the wallet can spend as `settle_first` asked for them
	/// would put them through it, each at what it brings back then, and how
	/// many of them `settle_first` gives up in a refresh:
	/// - a live coin, given up in a refresh: its value less the operator's
	///   refresh fee for it, as one refresh of them all quotes it, or each
	///   alone when that one is refused, as `settle_first` gives them up. One
	///   no refresh can be quoted for now (above the wallet's fee bound, a new
	///   leaf below the operator's smallest, not final) is not counted: no
	///   round takes it so. While the operator cannot be reached, as named;
	/// - the coins given up in a participation that waits for a round: their
	///   share, by value among its coins of `asset`, of the plain leaves of
	///   `asset` it wants (a refresh's new leaves after its fee; nothing for
	///   an offboard's, which leave the Arca), counted once, with the first;
	/// - any other (not final yet, held out as spent elsewhere, given up in a
	///   round whose new leaves are still to be taken, counted once at what
	///   they hold, a channel coin at the wallet's side of it, or one whose
	///   participation states no value the wallet can read): as named.
	///
	/// One given up in a refresh whose round the wallet refused
	/// ([`Self::in_refused_rounds`]) is not counted, a channel coin among
	/// them: no round brings it back.
	///
	/// However many coins a refresh gives up, it goes in participations of
	/// at most [`super::round::MAX_GIVEN`] coins of an asset, all at once,
	/// and the operator builds each round of the asset from every
	/// participation of it that waits (within its batch's leaves, its pool
	/// and its in-flight cap), whosever it is: more coins make more
	/// participations, not more rounds, and the time named for them is one
	/// round's ([`Self::settle_wait`]).
	pub(crate) fn arriving_of(&self, asset: AssetId, held: Vec<(String, u64, &'static str)>)
		-> Result<(Vec<(String, u64, &'static str)>, usize), Error>
	{
		let elsewhere = self.spent_elsewhere()?;
		let refused = self.in_refused_rounds()?;
		let mut out: Vec<(String, u64, &'static str)> = Vec::with_capacity(held.len());
		// Indices into `out` of the live coins a refresh gives up, and of the
		// coins given up in each participation that waits for a round.
		let mut live: Vec<usize> = vec![];
		let mut given: BTreeMap<String, Vec<usize>> = BTreeMap::new();
		for (l, v, why) in held {
			let Some(row) = self.store.coin(&l)? else { continue };
			// Its round refused: that round makes the wallet no coin, whatever
			// the coin (a channel's too).
			if refused.contains_key(&l) {
				continue;
			}
			if elsewhere.contains(&l) {
				out.push((l, v, why));
				continue;
			}
			// A channel coin, named at the wallet's side of it, waits as named.
			let channel = self.channel_worth(&row)?.is_some();
			match (row.state.as_str(), Self::participation_of(&row)) {
				("live", _) if !channel => live.push(out.len()),
				("given", Some(pid)) if !channel => given.entry(pid).or_default().push(out.len()),
				_ => {},
			}
			out.push((l, v, why));
		}
		let mut dropped: BTreeSet<usize> = BTreeSet::new();
		// What each participation brings back, counted once, with the first
		// of its coins named: its plain leaves of `asset`, in the share of its
		// coins of `asset` that are named.
		for (pid, idx) in given {
			let Some((wanted, gross)) = self.participation_brings_back(&pid, asset)? else { continue };
			let named: u64 = idx.iter().fold(0u64, |a, i| a.saturating_add(out[*i].1));
			let back = if gross == 0 { 0 } else { (wanted as u128 * named.min(gross) as u128 / gross as u128) as u64 };
			if back == 0 {
				dropped.extend(idx);
				continue;
			}
			for (k, i) in idx.iter().enumerate() {
				out[*i].1 = if k == 0 { back } else { 0 };
			}
		}
		// The live ones as `settle_first` gives them up: in one refresh when
		// it quotes them together, else each alone. Its fee, `None` for one
		// refused; one the operator's terms cannot be read for now (it is not
		// reached) stays as named.
		let fee_of = |q: &super::round::RefreshQuote, l: &str| -> Option<u64> {
			q.coins().iter().find(|c| c["leaf_id"].as_str() == Some(l)).and_then(|c| c["fee"].as_str()?.parse::<u64>().ok())
		};
		if !live.is_empty() {
			let ids: Vec<String> = live.iter().map(|i| out[*i].0.clone()).collect();
			let together = self.refresh_quote(&ids, None);
			for i in &live {
				let l = out[*i].0.clone();
				let fee = match &together {
					Ok(q) => fee_of(q, &l),
					Err(Error::Unreachable(_)) => continue,
					Err(_) => match self.refresh_quote(std::slice::from_ref(&l), None) {
						Ok(q) => fee_of(&q, &l),
						Err(Error::Unreachable(_)) => continue,
						Err(_) => None,
					},
				};
				match fee {
					Some(fee) => out[*i].1 = out[*i].1.saturating_sub(fee),
					None => {
						dropped.insert(*i);
					},
				}
			}
		}
		// Of the live ones, those still given up: `dropped` holds coins of
		// participations that bring nothing back too, never live.
		let giving = live.iter().filter(|i| !dropped.contains(i)).count();
		let out = out.into_iter().enumerate().filter(|(i, _)| !dropped.contains(i)).map(|(_, c)| c).collect();
		Ok((out, giving))
	}

	/// What participation `pid` of the wallet's own, waiting for a round,
	/// brings back of `asset` once that round is through, and what the coins
	/// of `asset` it gives up hold: the plain leaves of `asset` it wants
	/// ([`super::round::plain_wanted`]: a refresh's new value after its fee,
	/// nothing for an offboard). `None` when the wallet holds no such
	/// participation, or cannot read what it wants.
	fn participation_brings_back(&self, pid: &str, asset: AssetId) -> Result<Option<(u64, u64)>, Error> {
		let Some((_, body, given, ..)) = self.store.participation(pid)? else { return Ok(None) };
		let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
		let Some(wanted) = super::round::plain_wanted(&body, asset) else { return Ok(None) };
		let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
		let mut gross = 0u64;
		for l in given {
			if let Some(c) = self.store.coin(&l)?.filter(|c| c.asset == asset.to_string()) {
				gross = gross.saturating_add(c.value);
			}
		}
		Ok(Some((wanted, gross)))
	}

	/// [`Error::SettleFirst`] for a spend of `asset` that `live` of the
	/// coins it may take now does not cover, needing `need`, when the coins
	/// [`Self::round_first`] names would: `None` when they would not. Each
	/// is counted at what its round brings back, and only one a round will
	/// make the wallet's as `settle_first` would put it through
	/// ([`Self::arriving_of`]); the time named is that round's
	/// ([`Self::settle_wait`]).
	pub(crate) fn settle_first_of(&self, asset: AssetId, live: u64, need: u64, held: Vec<(String, u64, &'static str)>) -> Option<Error> {
		// When what comes back cannot be read, nothing is said to be coming.
		let (held, giving) = self.arriving_of(asset, held).ok()?;
		self.settle_first_counted(asset, live, need, held, giving)
	}

	/// [`Self::settle_first_of`] of `held` as [`Self::arriving_of`] counts
	/// it already: each coin at what its round brings back, `giving` of them
	/// live coins a refresh gives up.
	pub(crate) fn settle_first_counted(&self, asset: AssetId, live: u64, need: u64, held: Vec<(String, u64, &'static str)>, giving: usize)
		-> Option<Error>
	{
		let more: u64 = held.iter().fold(0u64, |acc, (_, v, _)| acc.saturating_add(*v));
		let mut whys: Vec<&str> = held.iter().map(|(_, _, w)| *w).collect();
		whys.dedup();
		whys.sort();
		whys.dedup();
		let why = whys.join("; ");
		if held.is_empty() || live.saturating_add(more) < need {
			return None;
		}
		let coins: Vec<String> = held.into_iter().map(|(l, ..)| l).collect();
		let wait = self.settle_wait(&coins);
		let when = wait.map(|(most, usual, _)| format!(", usually within {} s and at most {} s", usual, most)).unwrap_or_default();
		// More coins than one participation gives up go in several, which one
		// round takes together.
		let parts = giving.div_ceil(super::round::MAX_GIVEN);
		let split = if parts > 1 {
			format!(" (the {} a refresh gives up go in {} participations of at most {} coins each, which the operator's next round \
				takes together)", giving, parts, super::round::MAX_GIVEN)
		} else {
			String::new()
		};
		Some(Error::SettleFirst { asset: asset.to_string(), coins, wait,
			message: format!("the wallet's coins of asset {} that pay this now hold {}, short of the {} it takes; {} more are {}{}, and pay it \
				once a round has made them coins the wallet can spend{}: settle them first (settle_first), which puts through a round those \
				that need one and waits for the rest, then ask again; nothing was signed", asset, live, need, more, why, split, when) })
	}

	/// The checkpoint transaction vsize of `coin`, sized as the operator sizes it.
	fn checkpoint_vsize(&self, coin: &ValidCoin) -> Result<usize, Error> {
		// A lock is sized by its larger ending, the claim with its preimage.
		let lock = coin.leaf.lock.map(|_| arca_covenant::LockSpend::Claim { preimage: [0; 32] });
		let vi = ValidInput { lock,
			coin: coin.clone(), checkpoint: coin.checkpoint_spent(lock, false, coin.value), checkpoint_value: coin.value,
			checkpoint_pair: Pair { operator: dummy_sig(), owner: dummy_sig() }, reassignment_pair: Pair { operator: dummy_sig(), owner: dummy_sig() },
		};
		let tx = vi.checkpoint_tx(OutPoint::default(), &FeeSource::Reserve).map_err(|e| Error::Refused(e.to_string()))?.tx;
		Ok(tx.vsize())
	}

	/// The checkpoint margin of `coin`, and the reassignment's of `inputs`
	/// into `outputs`, each as the operator bounds them ([`Margins`]).
	fn checkpoint_margin(&self, coin: &ValidCoin, m: &Margins) -> Result<u64, Error> {
		Ok(m.margin(self.checkpoint_vsize(coin)?))
	}

	fn reassignment_margin(&self, inputs: &[&ValidCoin], outputs: &[ExplicitOutput], m: &Margins) -> Result<u64, Error> {
		Ok(m.margin(Self::reassignment_vsize(inputs, outputs)?))
	}

	/// The vbytes of a reassignment of `inputs` into `outputs`, sized as the
	/// operator sizes it: every input and output in the first input's asset
	/// (an explicit output's size does not depend on its asset or value).
	fn reassignment_vsize(inputs: &[&ValidCoin], outputs: &[ExplicitOutput]) -> Result<usize, Error> {
		// Every input, and every output of one atom, in the first input's
		// asset: a swap's inputs are in two assets, whose margins one
		// transaction cannot both leave, and an explicit input's or output's
		// size depends on neither its asset nor its value.
		let asset = inputs.first().map(|c| c.asset).ok_or_else(|| Error::Refused("a transfer with no input".into()))?;
		let vis: Vec<ValidInput> = inputs.iter().map(|c| {
			let mut coin = (*c).clone();
			coin.asset = asset;
			ValidInput { lock: None,
				checkpoint: coin.checkpoint(), checkpoint_value: coin.value, coin,
				checkpoint_pair: Pair { operator: dummy_sig(), owner: dummy_sig() }, reassignment_pair: Pair { operator: dummy_sig(), owner: dummy_sig() },
			}
		}).collect();
		let small: Vec<ExplicitOutput> = outputs.iter().map(|o| ExplicitOutput::new(asset, 1, o.script_pubkey.clone())).collect();
		let cps: Vec<OutPoint> = (0..vis.len()).map(|i| OutPoint::new(elements::Txid::all_zeros(), i as u32)).collect();
		let tx = arca_covenant::transfer::reassignment_tx(&vis, &small, &cps, &FeeSource::Reserve)
			.map_err(|e| Error::Refused(e.to_string()))?.tx;
		Ok(tx.vsize())
	}

	/// Refuses margins above the wallet's own bound: together, at most
	/// [`super::DEFAULT_MAX_FEE_PPM`] of the coins they come out of. The
	/// margins are taken out of the coins given up, priced from the floor the
	/// operator publishes, so that floor never takes the wallet past its own
	/// bound.
	fn margins_within_bound(&self, inputs: &[In], margin: u64, asset: AssetId) -> Result<(), Error> {
		let value: u64 = inputs.iter().map(|i| i.coin.value).sum();
		let margins: u64 = inputs.iter().map(|i| i.coin.value - i.checkpoint_value).sum::<u64>() + margin;
		if !super::round::fee_within(margins, value, super::DEFAULT_MAX_FEE_PPM) {
			return Err(Error::Refused(format!("the operator's floor in asset {} asks margins of {} on coins of {}, above the \
				wallet's bound of {} ppm: nothing is signed", asset, margins, value, super::DEFAULT_MAX_FEE_PPM)));
		}
		Ok(())
	}

	/// The most atoms the wallet leaves uncommitted across the checkpoints of
	/// `cp_inputs` and the reassignment of `re_inputs` into `outs` (all priced
	/// in `asset`), judged solely from the wallet's own node floor:
	/// - when the node does not accept `asset` for fees: [`MARGIN_HEADROOM`]
	///   atoms per checkpoint plus [`MARGIN_HEADROOM`] for the reassignment
	///   (matching [`Margins::margin`] when `floor` is `None`);
	/// - otherwise: the exact checkpoint + reassignment margins at the node's
	///   floor with `MARGIN_MULTIPLE * MARGIN_HEADROOM` plus one-third
	///   headroom.
	fn own_transfer_margin_ceiling(
		&self,
		cp_inputs: &[&ValidCoin],
		re_inputs: &[&ValidCoin],
		outs: &[ExplicitOutput],
		asset: AssetId,
	) -> Result<u64, Error> {
		let Some(floor) = self.chain.floor_per_kvb(asset)? else {
			return Ok((cp_inputs.len() as u64).saturating_add(1).saturating_mul(MARGIN_HEADROOM));
		};
		let mut own_need = 0u64;
		for coin in cp_inputs {
			let vsize = self.checkpoint_vsize(coin)?;
			let cp = margin_for(vsize, floor, MARGIN_MULTIPLE).saturating_mul(MARGIN_HEADROOM).max(1);
			own_need = own_need.saturating_add(cp);
		}
		let re_vsize = Self::reassignment_vsize(re_inputs, outs)?;
		let re = margin_for(re_vsize, floor, MARGIN_MULTIPLE).saturating_mul(MARGIN_HEADROOM).max(1);
		own_need = own_need.saturating_add(re);
		Ok(own_need.saturating_add(own_need.div_ceil(3)))
	}

	/// Refuses operator-priced margins on a single-coin self-reclaim (a lock
	/// claim or refund, a Lightning receive claim, or a failed send's return)
	/// whenever `cp + re` exceeds what the wallet's own node floor justifies
	/// or leaves no positive output value. Must run before signing or
	/// revealing any preimage.
	pub(crate) fn reclaim_margins_within_bound(&self, coin: &ValidCoin, cp: u64, re: u64, out: &Out)
		-> Result<ValidatedReclaim, Error>
	{
		let total = cp.checked_add(re)
			.ok_or_else(|| Error::Refused(format!("the margins of coin {} overflow: nothing is signed", coin.id)))?;
		let ceiling = self.own_transfer_margin_ceiling(&[coin], &[coin], &[out.explicit(self)], coin.asset)?;
		if total > ceiling {
			return Err(Error::Refused(format!(
				"the operator's floor in asset {} asks margins of {} on a coin of {}, above the wallet's own bound of {}: nothing is signed",
				coin.asset, total, coin.value, ceiling
			)));
		}
		let value = coin.value.checked_sub(total).filter(|v| *v > 0)
			.ok_or_else(|| Error::Refused(format!("the coin's {} atoms do not cover its margins of {}", coin.value, total)))?;
		Ok(ValidatedReclaim { leaf: coin.id, cp, re, value })
	}

	/// Defense-in-depth check run inside [`Self::transfer_with`] before signing
	/// any input: for every asset where every input belongs to the wallet, the
	/// uncommitted margin must stay within either [`super::DEFAULT_MAX_FEE_PPM`]
	/// (for no-change sends and coin-selected transfers) or the wallet's own
	/// node-floor ceiling (for small-coin single-leaf reclaims). For
	/// mixed-owner assets (swaps), every wallet-owned input's checkpoint
	/// margin is bounded the same way.
	fn transfer_margins_within_bound(&self, inputs: &[In], outs: &[Out], theirs: &[Theirs]) -> Result<(), Error> {
		let mut assets: Vec<AssetId> = vec![];
		for (k, i) in inputs.iter().enumerate() {
			if theirs.iter().any(|t| t.input == k) {
				continue;
			}
			if !assets.contains(&i.coin.asset) {
				assets.push(i.coin.asset);
			}
		}
		let all_ins: Vec<&ValidCoin> = inputs.iter().map(|i| &i.coin).collect();
		let explicit_outs: Vec<ExplicitOutput> = outs.iter().map(|o| o.explicit(self)).collect();
		for asset in assets {
			let all_mine = inputs.iter().enumerate()
				.filter(|(_, i)| i.coin.asset == asset)
				.all(|(k, _)| !theirs.iter().any(|t| t.input == k));
			if all_mine {
				let asset_ins: Vec<&ValidCoin> = inputs.iter().filter(|i| i.coin.asset == asset).map(|i| &i.coin).collect();
				let in_total: u64 = asset_ins.iter().map(|c| c.value).sum();
				let out_total: u64 = outs.iter().filter(|o| o.asset == asset).map(|o| o.value).sum();
				let total_margin = in_total.saturating_sub(out_total);
				if super::round::fee_within(total_margin, in_total, super::DEFAULT_MAX_FEE_PPM) {
					continue;
				}
				let ceiling = self.own_transfer_margin_ceiling(&asset_ins, &all_ins, &explicit_outs, asset)?;
				if total_margin > ceiling {
					return Err(Error::Refused(format!(
						"the operator's floor in asset {} asks margins of {} on coins of {}, above the wallet's bound ({} ppm / {} own): nothing is signed",
						asset, total_margin, in_total, super::DEFAULT_MAX_FEE_PPM, ceiling
					)));
				}
			} else {
				let node_floor = self.chain.floor_per_kvb(asset)?;
				for (k, i) in inputs.iter().enumerate() {
					if i.coin.asset != asset || theirs.iter().any(|t| t.input == k) {
						continue;
					}
					let cp_margin = i.coin.value.saturating_sub(i.checkpoint_value);
					if super::round::fee_within(cp_margin, i.coin.value, super::DEFAULT_MAX_FEE_PPM) {
						continue;
					}
					let cp_ceiling = match node_floor {
						None => MARGIN_HEADROOM,
						Some(floor) => {
							let vsize = self.checkpoint_vsize(&i.coin)?;
							let need = margin_for(vsize, floor, MARGIN_MULTIPLE).saturating_mul(MARGIN_HEADROOM).max(1);
							need.saturating_add(need.div_ceil(3))
						},
					};
					if cp_margin > cp_ceiling {
						return Err(Error::Refused(format!(
							"the operator's floor in asset {} asks a checkpoint margin of {} on a coin of {}, above the wallet's bound: nothing is signed",
							asset, cp_margin, i.coin.value
						)));
					}
				}
			}
		}
		Ok(())
	}

	/// The refusal [`Error::Short`] of a payment that `chosen` (the coins
	/// [`Self::choose_live`] takes, in the order it takes them, at most a
	/// transfer's inputs) — and `alt` when a largest-first pass is tried as
	/// well — cannot make as asked, with what it can pay now.
	/// For each first `k` of either order whose margins are within the
	/// wallet's bound: `all` is what they hold less the margins of a payment
	/// taking them all (that exact amount pays, with no change, when its
	/// margin stays within the operator's no-change maximum), and `most`
	/// that less the operator's smallest leaf, below which every amount pays
	/// (the selection takes coins until the change is none or at least the
	/// smallest leaf and the margins are within the bound, and these `k`
	/// leave at least that). The largest of each. When no prefix of either
	/// order is within the bound, the bound's own refusal: nothing pays, and
	/// no figure is given.
	#[allow(clippy::too_many_arguments)]
	fn short(&self, asset: AssetId, chosen: &[In], alt: Option<&[In]>, others: &[ExplicitOutput], pays_margin: bool, other_inputs: usize,
		margins: &Margins, min_leaf: u64, live: Option<u64>, message: String, margin_all: u64) -> Result<Error, Error>
	{
		let mut best_most: Option<u64> = None;
		let mut best_all: Option<u64> = None;
		for seq in std::iter::once(chosen).chain(alt) {
			for k in 1..=seq.len() {
				let set = &seq[..k];
				let kept: u64 = set.iter().map(|i| i.checkpoint_value).sum();
				let mut outs = others.to_vec();
				outs.push(ExplicitOutput::new(asset, 1, leaf_probe()));
				let mut all: Vec<&ValidCoin> = set.iter().map(|i| &i.coin).collect();
				for _ in 0..other_inputs {
					all.push(&set[0].coin);
				}
				let margin = if pays_margin { self.reassignment_margin(&all, &outs, margins)? } else { 0 };
				if self.margins_within_bound(set, margin, asset).is_err() {
					continue;
				}
				let whole = kept.saturating_sub(margin);
				let upto = whole.saturating_sub(min_leaf);
				best_most = Some(best_most.map_or(upto, |u| u.max(upto)));
				let exact = if pays_margin { self.reassignment_margin(&all, others, margins)? } else { 0 };
				if margins.within_most(margin, exact) {
					best_all = Some(best_all.map_or(whole, |a| a.max(whole)));
				}
			}
		}
		Ok(match best_most {
			Some(most) => Error::Short { asset: asset.to_string(), most, all: best_all.filter(|&a| a >= most), live, message },
			None => match self.margins_within_bound(chosen, margin_all, asset) {
				Err(e) => e,
				Ok(()) => Error::Refused(message),
			},
		})
	}

	/// Selects up to `cap` usable coins from `ordered` (in order) to pay
	/// `paid` into `others` within the wallet's margin bound. When a prefix
	/// covers `paid` with valid change (`0` within the operator's no-change
	/// maximum, or at least `min_leaf`) but its margins exceed the bound, each
	/// coin in `ordered` is tried alone via [`Self::pays_alone`] once before
	/// the prefix continues growing up to `cap`, so a larger single coin pays
	/// with one input when it can, and combining coins still succeeds when no
	/// single coin does.
	#[allow(clippy::too_many_arguments)]
	fn select_in_order(&self, ordered: &[In], cap: usize, asset: AssetId, paid: u64, others: &[ExplicitOutput], pays_margin: bool,
		min_leaf: u64, other_inputs: usize, margins: &Margins) -> Result<Selected, Error>
	{
		let mut chosen: Vec<In> = vec![];
		// The reassignment's margin with every coin chosen so far.
		let mut margin = 0;
		let mut bound_refusal: Option<Error> = None;
		let mut covered = false;
		let mut tried_alone = false;
		for c in ordered {
			if chosen.len() >= cap {
				break;
			}
			let m = self.checkpoint_margin(&c.coin, margins)?;
			let Some(checkpoint_value) = c.coin.value.checked_sub(m).filter(|v| *v > 0) else { continue };
			chosen.push(In { checkpoint_value, ..c.clone() });
			let kept: u64 = chosen.iter().map(|i| i.checkpoint_value).sum();
			// Size the reassignment with a change output, which it may need.
			let change_probe = ExplicitOutput::new(asset, 1, leaf_probe());
			let mut outs = others.to_vec();
			outs.push(change_probe);
			// Inputs another owner adds (a swap's other side) are sized as
			// copies of the first.
			let mut all: Vec<&ValidCoin> = chosen.iter().map(|i| &i.coin).collect();
			for _ in 0..other_inputs {
				all.push(&chosen[0].coin);
			}
			margin = if pays_margin { self.reassignment_margin(&all, &outs, margins)? } else { 0 };
			let need = paid.checked_add(margin)
				.ok_or_else(|| Error::Refused("payment amount overflows".into()))?;
			if kept >= need {
				covered = true;
				let change = kept - need;
				let invalid_change = if change == 0 {
					let exact = if pays_margin { self.reassignment_margin(&all, others, margins)? } else { 0 };
					!margins.within_most(margin, exact)
				} else {
					change < min_leaf
				};
				if invalid_change {
					if chosen.len() < cap {
						continue;
					}
				} else {
					match self.margins_within_bound(&chosen, margin, asset) {
						Ok(()) => return Ok(Selected::Paid(chosen, margin, change)),
						Err(e) => {
							bound_refusal = Some(e);
							if !tried_alone {
								tried_alone = true;
								for alone_candidate in ordered {
									if let Some((inputs, m, ch)) = self.pays_alone(
										alone_candidate, margins, paid, others, pays_margin, min_leaf, other_inputs, asset,
									)? {
										return Ok(Selected::Paid(inputs, m, ch));
									}
								}
							}
						},
					}
				}
			}
		}
		Ok(Selected::Unsatisfied { chosen, margin, bound_refusal, covered })
	}

	/// `c` alone paying `paid` into `others` (with `other_inputs` inputs of
	/// another owner beside it): the input, the reassignment's margin and the
	/// change when its change is none or at least `min_leaf` and its margins
	/// are within the wallet's bound; `None` when it does not pay alone.
	#[allow(clippy::too_many_arguments)]
	fn pays_alone(&self, c: &In, margins: &Margins, paid: u64, others: &[ExplicitOutput], pays_margin: bool, min_leaf: u64,
		other_inputs: usize, asset: AssetId) -> Result<Option<(Vec<In>, u64, u64)>, Error>
	{
		let m = self.checkpoint_margin(&c.coin, margins)?;
		let Some(checkpoint_value) = c.coin.value.checked_sub(m).filter(|v| *v > 0) else { return Ok(None) };
		let input = In { lock: None, checkpoint_value, row: c.row.clone(), coin: c.coin.clone() };
		let kept = input.checkpoint_value;
		if kept < paid {
			return Ok(None);
		}
		let all: Vec<&ValidCoin> = std::iter::repeat(&input.coin).take(1 + other_inputs).collect();
		// With no change, the reassignment has no change output.
		let margin_with = |change_output: bool| -> Result<u64, Error> {
			if !pays_margin {
				return Ok(0);
			}
			let mut outs = others.to_vec();
			if change_output {
				outs.push(ExplicitOutput::new(asset, 1, leaf_probe()));
			}
			self.reassignment_margin(&all, &outs, margins)
		};
		// What is left beyond the payment goes into the margin when it is no
		// more than the margin a change output would need (no change, and no
		// change output), and is the change when that is at least the
		// smallest leaf; between the two, the coin does not pay alone.
		// The operator refuses a margin above its most (`max_margin_multiple`
		// times the least of the transaction with no change output), so only
		// a remainder within that goes into the margin (#711).
		let left = kept - paid;
		let (exact, with_change) = (margin_with(false)?, margin_with(true)?);
		let within_most = margins.within_most(left, exact);
		let (margin, change) = if left < exact {
			return Ok(None);
		} else if left <= with_change && within_most {
			(if pays_margin { left } else { 0 }, 0)
		} else if left >= with_change && left - with_change >= min_leaf {
			(with_change, left - with_change)
		} else {
			return Ok(None);
		};
		let chosen = vec![input];
		if self.margins_within_bound(&chosen, margin, asset).is_err() {
			return Ok(None);
		}
		Ok(Some((chosen, margin, change)))
	}

	/// Chooses coins of `asset` to pay `paid` (outputs of `asset` the wallet
	/// pays, plus `extra` atoms more), each input's checkpoint keeping its
	/// value less its margin; returns the inputs, the reassignment's margin
	/// when `pays_margin`, and the change.
	///
	/// When the live coins cannot cover it, every refresh of `asset` the
	/// operator still holds pending is taken back first
	/// ([`Self::free_refreshes`]), and the coins it gave up are chosen
	/// from as well: a coin given up in a refresh that waits still pays. A
	/// quote takes nothing back and chooses from those coins as the trade
	/// would.
	#[allow(clippy::too_many_arguments)]
	pub(crate) fn choose(&self, info: &Value, asset: AssetId, paid: u64, others: &[ExplicitOutput], pays_margin: bool, min_leaf: u64,
		other_inputs: usize, fit: bool, reads: Reads, spend: Spend) -> Result<(Vec<In>, u64, u64), Error>
	{
		// Coins the caller named ([`Self::paying_from`]): each one the wallet
		// can pay this from now, or nothing is signed; and no refresh is
		// taken back for coins it did not name.
		let exit_only = spend == Spend::Trade && self.requires_checkpoint_exit();
		let named = self.pay_from.borrow().clone();
		if let Some(named) = named {
			// Whatever their life: a named coin a lock would outlive is
			// refused below, in words of its own.
			let lock = self.lock_until.replace(None);
			let have = self.spendable(asset, spend);
			self.lock_until.set(lock);
			let mut have: Vec<In> = have?;
			have.retain(|c| reads.record(&c.row.record) && depth_limit(info).is_none_or(|l| c.coin.hops < l));
			let missing: Vec<&String> = named.iter().filter(|l| !have.iter().any(|c| c.row.leaf_id == **l)).collect();
			if !missing.is_empty() {
				return Err(Error::Refused(format!("the coins named to pay this from must each be a live coin of asset {} the wallet can \
					pay from now (final, held by no offer, refresh or instant limit, below the operator's depth limit, of a format the \
					other side reads), and {} {} not; nothing was signed", asset,
					missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "), if missing.len() == 1 { "is" } else { "are" })));
			}
			if exit_only {
				if let Some(i) = have.iter().find(|i| !i.coin.exit_allowed()) {
					self.exit_required(&format!("coin {} it would give cannot have it (its kind of leaf takes no checkpoint exit)", i.coin.id))?;
				}
			}
			if let Some(until) = lock {
				let short: Vec<String> = have.iter().filter(|c| !outlives(c.row.expiry, Some(until)))
					.map(|c| format!("{} (its expiry is median time {})", c.row.leaf_id, c.row.expiry)).collect();
				if !short.is_empty() {
					return Err(Error::Refused(format!("a coin locked under this payment's hash must outlive median time {} (the lock's \
						timeout, its leaf's exit delay and a day for the unroll), or its refund could be cut before it opens, and of the \
						coins named to pay this from {} {} not: name coins that live longer, or put {} through a round first \
						(settle_first); nothing was signed", until, short.join(", "), if short.len() == 1 { "does" } else { "do" },
						if short.len() == 1 { "it" } else { "them" })));
				}
			}
			return self.choose_live(info, asset, paid, others, pays_margin, min_leaf, other_inputs, fit, reads, spend, exit_only);
		}
		// A spend that waits only for a round ([`Error::SettleFirst`]) takes
		// back no refresh: the coins it names may be in one now, on their
		// way to paying it.
		let r = match self.choose_live(info, asset, paid, others, pays_margin, min_leaf, other_inputs, fit, reads, spend, exit_only) {
			Err(e @ (Error::Refused(_) | Error::Short { .. })) => {
				let can_free = if !exit_only {
					true
				} else {
					let refresh_val = self.exit_capable_pending_refresh_value(asset)?;
					let live_val: u64 = self.spendable(asset, spend)?.into_iter()
						.filter(|c| reads.record(&c.row.record) && c.coin.exit_allowed())
						.map(|c| c.coin.value)
						.sum();
					refresh_val > 0 && live_val.saturating_add(refresh_val) > paid
				};
				if can_free && self.free_refreshes(asset)? {
					self.choose_live(info, asset, paid, others, pays_margin, min_leaf, other_inputs, fit, reads, spend, exit_only)
				} else {
					Err(e)
				}
			},
			r => r,
		};
		if exit_only && matches!(r, Err(Error::Refused(_) | Error::Short { .. } | Error::InChannel { .. })) {
			if let Ok((unconstrained, _, _)) = self.choose_live(
				info, asset, paid, others, pays_margin, min_leaf, other_inputs, fit, reads, spend, false,
			) {
				if let Some(i) = unconstrained.iter().find(|i| !i.coin.exit_allowed()) {
					self.exit_required(&format!("coin {} it would give cannot have it (its kind of leaf takes no checkpoint exit)", i.coin.id))?;
				}
			}
		}
		// Coins enough, but only of a format the other side does not read:
		// say so, and say when coins it reads are held back only while they
		// arrive (the wallet's instant limit), which is the cause then.
		match r {
			Err(Error::Refused(_) | Error::Short { .. }) if reads != Reads::ALL
				&& self.choose_live(info, asset, paid, others, pays_margin, min_leaf, other_inputs, fit, Reads::ALL, spend, exit_only).is_ok() =>
			{
				let unread = match (reads.exit, reads.landing_2, reads.htlc_3 && reads.htlc_4) {
					(false, false, _) => "a checkpoint with its owner's exit or a landing-2 leaf",
					(false, true, false) => "a checkpoint with its owner's exit, or an htlc-3 or htlc-4 leaf",
					(false, true, true) => "a checkpoint with its owner's exit",
					(true, false, _) => "a landing-2 leaf",
					(true, true, _) => "an htlc-3 or htlc-4 leaf",
				};
				let barred = self.unspendable(spend)?;
				let arriving: u64 = self.store.coins_in("live")?.into_iter()
					.filter(|c| c.asset == asset.to_string() && barred.contains(&c.leaf_id) && reads.record(&c.record))
					.map(|c| c.value).sum();
				if arriving > 0 {
					return Err(Error::Refused(format!("the wallet's coins of asset {} that the other side's wallet reads, {} in all, are \
						still arriving, and a coin is given only once it has arrived (the wallet's instant limit): they pay {} once they \
						arrive; its other coins hold in their past {}, which the other side, an older build, does not read; nothing was \
						signed", asset, arriving, paid, unread)));
				}
				Err(Error::Refused(format!("the other side's wallet is an older build, which reads no coin whose past holds {}, and the \
					wallet's coins of asset {} that would pay {} are such coins: they pay it once the other side updates{}; nothing was \
					signed", unread, asset, paid, if reads.exit { "" } else { ", or once a round refreshes them (refresh-received)" })))
			},
			r => r,
		}
	}

	/// [`Self::choose`] from the coins live now. No coin at the operator's
	/// depth limit is taken (its spend would exceed the limit and be refused),
	/// and for a lock only coins with room for its claim or refund are taken.
	/// With `fit` (a swap, or a payment over Lightning), each coin
	/// [`fit_order`] names is tried alone first, with its real margins: the
	/// first whose change is none or at least the smallest leaf, and whose
	/// margins are within the wallet's bound, pays. Otherwise, or when none
	/// does, [`Self::select_in_order`] walks the coins expiry-first (or
	/// largest-first when more than a transfer's input cap are held): when a
	/// prefix covers the payment with valid change but its margins exceed the
	/// wallet's bound, each candidate is tried alone once via
	/// [`Self::pays_alone`] before the prefix continues growing up to the cap;
	/// if expiry-first finds no in-bound choice, a second largest-first pass
	/// is tried so larger coins behind smaller crumbs still pay within the
	/// bound. When neither pass succeeds and no live prefix stays within the
	/// bound, coins waiting for a round ([`Self::round_first`]) are checked
	/// before returning a bound-only refusal.
	/// Only coins the other side can read are taken (`reads`): for a side
	/// that reads only the first coin record format, no coin whose record is
	/// of the second (its past holds a checkpoint with its owner's exit); for
	/// one that does not read `landing-2`, no coin whose past holds a
	/// `landing-2` leaf, which its new coin's record would carry.
	#[allow(clippy::too_many_arguments)]
	fn choose_live(&self, info: &Value, asset: AssetId, paid: u64, others: &[ExplicitOutput], pays_margin: bool, min_leaf: u64,
		other_inputs: usize, fit: bool, reads: Reads, spend: Spend, exit_only: bool) -> Result<(Vec<In>, u64, u64), Error>
	{
		let margins = self.margins(info, asset)?;
		let mut candidates = self.spendable(asset, spend)?;
		candidates.retain(|c| reads.record(&c.row.record) && (!exit_only || c.coin.exit_allowed()));
		// A coin at the operator's depth limit pays nothing out of round:
		// what it would make is one reassignment past the limit, and the
		// operator refuses it (#689). A round refreshes it.
		if let Some(limit) = depth_limit(info) {
			candidates.retain(|c| c.coin.hops < limit);
			// A lock is followed by its claim or its refund, each one more
			// reassignment: it is made only from a coin with room for both.
			if self.locking.get() {
				candidates.retain(|c| c.coin.hops + 2 <= limit);
			}
		}
		if fit {
			let now = self.now()?.to_consensus_u32();
			let coins = candidates.iter().map(|c| Ok(FitCoin { value: c.coin.value, expiry: c.row.expiry, hops: c.coin.hops,
				out_of_round: matches!(c.row.kind.as_str(), "transfer" | "fill"), at_risk: self.received_out_of_round(&c.row)? }))
				.collect::<Result<Vec<_>, Error>>()?;
			let order = fit_order(&coins, paid, depth_limit(info), now, self.lock_until.get());
			for i in order {
				let c = &candidates[i];
				if let Some(alone) = self.pays_alone(c, &margins, paid, others, pays_margin, min_leaf, other_inputs, asset)? {
					return Ok(alone);
				}
			}
		}
		let total_live: u64 = candidates.iter().map(|c| c.coin.value).sum();
		// A transfer takes at most MAX_INPUTS inputs, another owner's among
		// them: when more coins are held, the largest are the ones it can give.
		let cap = arca_covenant::transfer::MAX_INPUTS.saturating_sub(other_inputs).max(1);
		if candidates.len() > cap {
			candidates.sort_by_key(|b| std::cmp::Reverse(b.coin.value));
		}
		let (chosen, margin, mut bound_refusal, mut covered) = match self.select_in_order(
			&candidates, cap, asset, paid, others, pays_margin, min_leaf, other_inputs, &margins,
		)? {
			Selected::Paid(inputs, margin, change) => return Ok((inputs, margin, change)),
			Selected::Unsatisfied { chosen, margin, bound_refusal, covered } => (chosen, margin, bound_refusal, covered),
		};
		// When expiry-first selection finds no valid choice within the margin
		// bound, try largest-first so larger coins behind smaller crumbs still
		// pay within the bound (and keep `short()` consistent with both).
		let mut by_value = candidates.clone();
		by_value.sort_by_key(|b| std::cmp::Reverse(b.coin.value));
		let same_order = by_value.iter().zip(candidates.iter()).all(|(a, b)| a.row.leaf_id == b.row.leaf_id);
		let alt = if same_order {
			None
		} else {
			match self.select_in_order(
				&by_value, cap, asset, paid, others, pays_margin, min_leaf, other_inputs, &margins,
			)? {
				Selected::Paid(inputs, margin, change) => return Ok((inputs, margin, change)),
				Selected::Unsatisfied { chosen: alt_chosen, bound_refusal: alt_bound, covered: alt_covered, .. } => {
					if bound_refusal.is_none() {
						bound_refusal = alt_bound;
					}
					covered |= alt_covered;
					Some(alt_chosen)
				},
			}
		};
		let kept: u64 = chosen.iter().map(|i| i.checkpoint_value).sum();
		let need = paid.checked_add(margin)
			.ok_or_else(|| Error::Refused("payment amount overflows".into()))?;
		if covered || kept >= need {
			let valid_change = kept.checked_sub(need).is_some_and(|change| change == 0 || change >= min_leaf);
			let use_bound = valid_change || self.margins_within_bound(&chosen, margin, asset).is_err();
			let message = if let Some(err) = bound_refusal.filter(|_| use_bound) {
				match err {
					Error::Refused(m) => m,
					other => return Err(other),
				}
			} else if kept == need {
				format!("paying with no change would leave a margin above the operator's maximum in asset {}: pay a little less", asset)
			} else {
				format!("the change would be below the operator's smallest leaf in asset {} ({} atoms): pay a little less, or \
					that much more", asset, min_leaf)
			};
			let err = self.short(asset, &chosen, alt.as_deref(), others, pays_margin, other_inputs, &margins, min_leaf, None, message, margin)?;
			if !matches!(err, Error::Short { .. }) {
				let held = self.round_first(info, asset, spend, depth_limit(info), reads)?;
				if let Some(e) = self.settle_first_of(asset, 0, paid.saturating_add(margin), held) {
					return Err(e);
				}
			}
			return Err(err);
		}
		// Coins the wallet holds as its own that pay this only after a round
		// (at the depth limit, arriving, proceeds for a cross-chain leg, of
		// the format an older other side does not read): said so, naming
		// them, so a program settles them and pays.
		let held = self.round_first(info, asset, spend, depth_limit(info), reads)?;
		if let Some(e) = self.settle_first_of(asset, kept, paid.saturating_add(margin), held) {
			return Err(e);
		}
		// Coins an offline-refresh plan names are paid out of round by no
		// wallet: say so, naming those whose release would cover it.
		let need = paid.saturating_add(total_live.saturating_sub(kept)).saturating_add(margin);
		let mut words = format!("the wallet holds {} of asset {} in live coins, and paying {} takes {} with the margins its transactions \
			leave for their fees", total_live, asset, paid, need);
		if total_live > kept && chosen.len() >= cap {
			words = format!("{}; a payment gives at most {} of its coins, the largest, which hold {}: a round merges them", words, cap, kept);
		}
		// A payment under a hash: the coins passed over for their life are
		// not among those, and are said apart.
		if let Some(until) = self.lock_until.get() {
			let short = self.short_lived(asset, spend, until)?;
			if !short.is_empty() {
				words = format!("{}; {} more of its coins, holding {}, are too near their exit date to be locked under this payment's \
					hash, which a coin must outlive to median time {} (the lock's timeout, its leaf's exit delay and a day for the \
					unroll): a round refreshes them", words, short.len(), short.iter().map(|c| c.coin.value).sum::<u64>(), until);
			}
		}
		let refused = self.short_of(asset, need.saturating_sub(total_live), words)?;
		// Nothing more on its way covers it: the most it pays now goes with
		// the refusal ([`Self::short`]).
		let refused = match refused {
			Error::Refused(message) => self.short(asset, &chosen, alt.as_deref(), others, pays_margin, other_inputs, &margins, min_leaf, Some(total_live), message, margin)?,
			other => other,
		};
		Err(self.after_close(refused, &chosen, others, other_inputs, pays_margin, &margins, total_live)?)
	}

	/// A refusal [`Error::InChannel`] of a payment from `chosen` (every live
	/// coin it may spend, holding `total_live`), with the most it could pay
	/// once the channels it names are closed, and that payment's fee: the
	/// checkpoints' margins of `chosen` and of one leaf like the first of
	/// them for each channel closed, and the reassignment's margin with them
	/// all and a change output, as [`Self::choose_live`] sizes it then. The
	/// wallet asked for the most is paid on the first ask after the round,
	/// before the round's fee, which the round sets. Any other refusal, or
	/// one with no live coin to size from, as it is.
	#[allow(clippy::too_many_arguments)]
	fn after_close(&self, refused: Error, chosen: &[In], others: &[ExplicitOutput], other_inputs: usize, pays_margin: bool,
		margins: &Margins, total_live: u64) -> Result<Error, Error>
	{
		let Error::InChannel { asset, close, side, message, .. } = refused else { return Ok(refused) };
		let Some(first) = chosen.first() else {
			return Ok(Error::InChannel { asset, close, side, most: None, fee: None, message });
		};
		let k = close.len();
		let kept_margins: u64 = chosen.iter().map(|i| i.coin.value - i.checkpoint_value).sum();
		let new_margins = self.checkpoint_margin(&first.coin, margins)?.saturating_mul(k as u64);
		let mut all: Vec<&ValidCoin> = chosen.iter().map(|i| &i.coin).collect();
		for _ in 0..(k + other_inputs) {
			all.push(&first.coin);
		}
		let mut outs = others.to_vec();
		outs.push(ExplicitOutput::new(first.coin.asset, 1, leaf_probe()));
		let reassignment = if pays_margin { self.reassignment_margin(&all, &outs, margins)? } else { 0 };
		let fee = kept_margins.saturating_add(new_margins).saturating_add(reassignment);
		let most = total_live.saturating_add(side).saturating_sub(fee);
		let message = format!("{}; with them closed, a payment takes {} in margins, so the most it can pay is {} (less the round's fee)",
			message, fee, most);
		Ok(Error::InChannel { asset, close, side, most: Some(most), fee: Some(fee), message })
	}

	/// What [`Self::send_routed`] would do, paying nothing: over the wallet's
	/// channel (`"route": "channel"`, fee 0) when it would pay that way, else
	/// [`Self::send_quote`] (`"route": "leaf"`), with `not_by_channel` saying
	/// why a channel would not; refused as the payment would be.
	pub fn send_quote_routed(&mut self, text: &str, value: Option<u64>, asset: Option<AssetId>, route: Option<&str>) -> Result<Value, Error> {
		let route = route.unwrap_or("any");
		if !matches!(route, "any" | "channel" | "leaf") {
			return Err(Error::Parse(format!("the route {:?}: any, channel or leaf", route)));
		}
		let code = decode(CODE, text, "the channel code").ok();
		let req = match &code {
			Some(c) => c.clone(),
			None => decode(REQUEST_KIND, text, "the receive request or channel code")?,
		};
		let tried = if route == "leaf" {
			if code.is_some() {
				return Err(Error::Refused("a channel code is paid over a channel or on the chain, never to a leaf".into()));
			}
			None
		} else {
			Some(self.channel_target(&req, value, asset)?)
		};
		match tried {
			Some(Ok((_, theirs, asset, value))) => Ok(channel_quote(&theirs, asset, value)),
			Some(Err(why)) if code.is_some() || route == "channel" => {
				let mut msg = format!("not paid over a channel: {}", why);
				if let Some(a) = req["address"].as_str() {
					msg.push_str(&format!("; the code names address {} for a payment on the chain", a));
				}
				Err(Error::Refused(msg))
			},
			other => {
				let mut v = self.send_quote(text, value, asset)?;
				if let Some(Err(why)) = other {
					v["not_by_channel"] = json!(why);
				}
				Ok(v)
			},
		}
	}

	/// Pays `value` of `asset` to `text`, a receive request or a channel code
	/// ([`Wallet::channel_code`]), by the way it can: over the wallet's
	/// channel in the asset into the receiver's, at once and with no round,
	/// when the text names a channel of the receiver's in the asset and the
	/// wallet holds a channel there that can pay it; otherwise, to a receive
	/// request, as [`Self::send`] pays it. `route` `"leaf"` takes the second
	/// way alone, `"channel"` the first alone. A channel code names no leaf
	/// to pay otherwise: not paid over a channel, it is refused, naming the
	/// address the code carries for a payment on the chain. A channel's
	/// state sent and not answered stands (the operator unreachable): it is
	/// refused as unreachable, and nothing is paid another way, since the
	/// state is sent again at the next sync of the channel.
	///
	/// The payer relies on the operator for the one request of a channel
	/// payment: an operator could co-sign the payer's state and withhold the
	/// receiver's note. The receiver's payment is final once it holds the
	/// note.
	pub fn send_routed(&mut self, text: &str, value: Option<u64>, asset: Option<AssetId>, route: Option<&str>) -> Result<Value, Error> {
		self.send_shown(text, value, asset, route, None, None)
	}

	/// [`Self::send_routed`], going ahead only on what the program showed,
	/// and otherwise refused, naming what the payment is now, before any
	/// payment is signed: with `shown` (a [`Self::send_quote_routed`]'s
	/// answer), on the same route, asset, value, fee, coins given up, change
	/// and receiving channel, as [`Self::lightning_pay_shown`] holds a
	/// payment to its quote; with `max_fee`, on a fee (the margins its
	/// transactions leave, in atoms of the asset paid) of at most that: the
	/// most a program told the user the fee could be before it could quote
	/// it (web wallet #750, a payment whose money is moved in from the chain
	/// first). Over a channel the fee is 0. A `shown` that is not a quote
	/// (an object naming its route and fee as text) is refused as unreadable
	/// before anything else.
	///
	/// Over a channel, the payment is held to what was shown before its
	/// state is signed. To a leaf, first as [`Self::send_quote`] would quote
	/// it now, taking no refresh back ([`Self::send_leaf`]): a payment
	/// refused there has signed and written nothing of its own, and has
	/// taken no refresh back. Then again on the coins chosen once any
	/// refresh that waits is taken back, before the change's key is written
	/// or the payment signed. Either way the operator's terms are read as for
	/// every payment ([`Self::server_info`]: its keepers pinned, its signer's
	/// record witnessed). Shown over a channel that does not pay now, it is
	/// not paid to a leaf instead.
	pub fn send_shown(&mut self, text: &str, value: Option<u64>, asset: Option<AssetId>, route: Option<&str>, shown: Option<&Value>,
		max_fee: Option<u64>) -> Result<Value, Error>
	{
		if let Some(s) = shown.filter(|s| !s["route"].is_string() || !s["fee"].is_string()) {
			return Err(Error::Parse(format!("the payment shown: a send_quote's answer, naming its route and fee, not {}", s)));
		}
		let route = route.unwrap_or("any");
		if !matches!(route, "any" | "channel" | "leaf") {
			return Err(Error::Parse(format!("the route {:?}: any, channel or leaf", route)));
		}
		let code = decode(CODE, text, "the channel code").ok();
		let req = match &code {
			Some(c) => c.clone(),
			None => decode(REQUEST_KIND, text, "the receive request or channel code")?,
		};
		let tried = if route == "leaf" {
			if code.is_some() {
				return Err(Error::Refused("a channel code is paid over a channel or on the chain, never to a leaf".into()));
			}
			None
		} else {
			Some(self.by_channel(&req, value, asset, shown, max_fee)?)
		};
		match tried {
			Some(Ok(v)) => Ok(v),
			Some(Err((why, _))) if code.is_some() || route == "channel" => {
				let mut msg = format!("not paid over a channel: {}", why);
				if let Some(a) = req["address"].as_str() {
					msg.push_str(&format!("; the code names address {} for a payment on the chain", a));
				}
				Err(Error::Refused(msg))
			},
			// Shown over a channel: a payment to a leaf is another payment,
			// with a fee, and is not made in its place. The channel's state
			// may have been signed and refused; the refusal says why.
			Some(Err((why, _))) if shown.is_some_and(|s| s["route"] == "channel") => Err(Error::Refused(format!(
				"not paid over a channel: {}; the payment shown was over a channel, so it is not paid to a leaf instead, and no payment to \
				a leaf is signed", why))),
			// A channel state was signed and sent to the operator before the
			// refusal: never silently pay the same request from other coins.
			Some(Err((why, true))) => Err(Error::Refused(format!(
				"not paid over a channel: {}; a channel state was signed and sent, so no payment to a leaf is made from other coins", why))),
			other => {
				let mut v = self.send_leaf(text, value, asset, shown, max_fee)?;
				v["route"] = json!("leaf");
				if let Some(Err((why, _))) = other {
					v["not_by_channel"] = json!(why);
				}
				Ok(v)
			},
		}
	}

	/// A payment over the wallet's channel into the one `req` names: the
	/// answer, or why it was not made with nothing standing (`Ok(Err)`), or
	/// the error of a state sent and not answered, which stands.
	fn channel_target(&mut self, req: &Value, value: Option<u64>, asset: Option<AssetId>)
		-> Result<Result<(String, String, AssetId, u64), String>, Error>
	{
		if let Err(e) = self.check_chain(req, "text") {
			return Ok(Err(e.to_string()));
		}
		let req_asset = match req.get("asset").map(|a| asset_of(a, "the request's asset")).transpose() {
			Ok(a) => a,
			Err(e) => return Ok(Err(e.to_string())),
		};
		let asset = match (asset, req_asset) {
			(Some(a), Some(r)) if a != r => return Ok(Err(format!("the request asks for asset {}, not {}", r, a))),
			(Some(a), _) | (None, Some(a)) => a,
			(None, None) => return Ok(Err("no asset is named".into())),
		};
		let value = match (value, req.get("value").map(|v| amount(v, "the request's value"))) {
			(Some(v), _) => v,
			(None, Some(Ok(v))) => v,
			_ => return Ok(Err("no amount is named".into())),
		};
		let Some(theirs) = req["channels"][asset.to_string()].as_str().map(str::to_string) else {
			return Ok(Err(format!("the receiver names no channel in asset {}", asset)));
		};
		let mine = match self.usable_channels() {
			Ok(m) => m,
			Err(e) => return Ok(Err(e.to_string())),
		};
		let Some((leaf, worth)) = mine.get(&asset).cloned() else {
			return Ok(Err(format!("the wallet holds no channel in asset {} that can pay now", asset)));
		};
		if leaf == theirs {
			return Ok(Err("the receiver's channel is the wallet's own".into()));
		}
		if worth < value {
			return Ok(Err(format!("the wallet's channel in asset {} holds {}, less than {}", asset, worth, value)));
		}
		Ok(Ok((leaf, theirs, asset, value)))
	}

	/// A payment over the wallet's channel into the one `req` names
	/// ([`Self::channel_target`]): the answer, or why it was not made with
	/// nothing standing (`Ok(Err)`), or the error of a state sent and not
	/// answered, which stands. Refused before its state is signed when it
	/// is not what the program showed ([`Self::send_shown`]).
	fn by_channel(&mut self, req: &Value, value: Option<u64>, asset: Option<AssetId>, shown: Option<&Value>, max_fee: Option<u64>)
		-> Result<Result<Value, (String, bool)>, Error>
	{
		let (leaf, theirs, asset, value) = match self.channel_target(req, value, asset)? {
			Ok(t) => t,
			Err(why) => return Ok(Err((why, false))),
		};
		as_shown(&channel_quote(&theirs, asset, value), 0, shown, max_fee)?;
		let refused_before = self.channel_refused_count(&leaf)?;
		match self.channel_pay(&leaf, &theirs, value) {
			Ok(v) => Ok(Ok(json!({"route": "channel", "sent": {"asset": asset.to_string(), "value": value.to_string(), "to": theirs},
				"channel": v}))),
			Err(e) if self.channel_pending(&leaf)? => Err(e),
			Err(e) => {
				let signed_refused = self.channel_refused_count(&leaf)? > refused_before;
				Ok(Err((e.to_string(), signed_refused)))
			},
		}
	}

	/// Pays `value` of `asset` to the receive request `request`, out of round:
	/// coins of that asset, each into a checkpoint, and the reassignment into
	/// the receiver's leaf and the wallet's change, with the margins left for
	/// their fees in the asset moved. The server co-signs and posts the coins
	/// to the mailboxes. No asset is a default: the request or the caller
	/// names it. A request past its lapse (`until`) is refused before
	/// anything is built or signed.
	fn send_plan(&mut self, request: &str, value: Option<u64>, asset: Option<AssetId>) -> Result<SendPlan, Error> {
		let req = decode(REQUEST_KIND, request, "the receive request")?;
		self.check_chain(&req, "receive request")?;
		// A receiver waits for a payment to its request until the request
		// lapses, and reads one paid later only if it happens to sync: a
		// request past its lapse is paid by nobody. One handed out before
		// requests carried their lapse names none, and its receiver waits
		// for it until it is paid or forgotten.
		let until = match req.get("until") {
			Some(u) => Some(u.as_u64().and_then(|t| u32::try_from(t).ok())
				.ok_or_else(|| Error::Parse(format!("the receive request's lapse {}: not a median time", u)))?),
			None => None,
		};
		if let Some(until) = until {
			let now = self.now()?.to_consensus_u32();
			if now >= until {
				return Err(Error::Refused(format!("the request lapsed at {} (a median time; the chain's is {}): ask the receiver for a \
					new one", until, now)));
			}
		}
		let req_asset = req.get("asset").map(|a| asset_of(a, "the request's asset")).transpose()?;
		let asset = match (asset, req_asset) {
			(Some(a), Some(r)) if a != r => return Err(Error::Refused(format!("the request asks for asset {}, not {}", r, a))),
			(Some(a), _) | (None, Some(a)) => a,
			(None, None) => return Err(Error::Refused("name the asset to send (--asset): no asset is a default".into())),
		};
		let value = match (value, req.get("value")) {
			(Some(v), _) => v,
			(None, Some(v)) => amount(v, "the request's value")?,
			(None, None) => return Err(Error::Refused("name the amount to send".into())),
		};
		let info = self.server_info()?;
		let min = Self::min_leaf(&info, asset)?;
		if value < min {
			return Err(Error::Refused(format!("{} is below the operator's smallest leaf in asset {}, {}", value, asset, min)));
		}
		// A supervised asset is paid into a landing leaf at the landing the
		// request names, with the operator's allowance: landing-2 where the
		// operator makes it and the receiver reads it, landing-1 for an older
		// receiver; the change lands at the wallet's own.
		let rule = self.landing_rule(&info, asset)?;
		let reads = Reads::of(&req);
		let theirs = match &rule {
			Some(own) => {
				let program: [u8; 20] = unhex(req["landing"].as_str().unwrap_or(""))?.try_into().map_err(|_| Error::Refused(format!(
					"asset {} is supervised, and the request names no landing: a coin of it lands only at its receiver's own key, which a \
					request from an older wallet does not name; ask the receiver for a new request", asset)))?;
				if !reads.landing_2 && super::wallet::landing_2_only(&info) {
					return Err(Error::Refused(format!("asset {} is supervised, the operator makes landing-2 leaves only, and the receiver's \
						wallet is an older build that reads none: it can be paid once it updates; nothing was signed", asset)));
				}
				Some(arca_covenant::Landing { program, allowance: own.allowance, own_index: own.own_index && reads.landing_2 }
					.terms(asset, value).map_err(|e| Error::Refused(e.to_string()))?)
			},
			None => None,
		};
		let to = Out { payer_mailbox: None,
			asset, value,
			leaf: NewLeaf { lock_landing: None, lock: None,
				owner: xonly(req["owner"].as_str().unwrap_or(""))?,
				owner_nonce: unhex32(req["owner_nonce"].as_str().unwrap_or(""))?,
				// Drawn fresh for this leaf: two payments to one request make
				// two leaves, never one output two pairs commit to.
				creator_nonce: random32(),
				exit_delay: RelativeTime::from_units(req["exit_delay_units"].as_u64().unwrap_or(0) as u16)
					.map_err(|e| Error::Parse(e.to_string()))?,
				htlc: None,
				// The leaf the request asks for: vtxo-2 when it names it, and
				// never for a supervised asset, whose leaves are landing leaves.
				v2: theirs.is_none() && req["template"].as_str() == Some("vtxo-2"),
				landing: theirs,
			},
			mailbox: xonly(req["mailbox"].as_str().unwrap_or(""))?,
			// The server records no payment to the request past its lapse,
			// whenever this payment reaches it (a post held, and sent again).
			until,
		};
		let to_out = to.explicit(self);
		// A receiver that names no format it reads is an older build.
		let (inputs, margin, change) = self.choose(&info, asset, value, std::slice::from_ref(&to_out), true, min, 0, false, reads,
			Spend::Pay)?;
		Ok(SendPlan { asset, value, to, to_out, inputs, margin, change, rule })
	}

	/// Pays `value` of `asset` to the receive request `request`, out of round:
	/// the payment [`Self::send_plan`] chooses, signed and co-signed.
	pub fn send(&mut self, request: &str, value: Option<u64>, asset: Option<AssetId>) -> Result<Value, Error> {
		self.send_leaf(request, value, asset, None, None)
	}

	/// [`Self::send`], held to what the program showed ([`Self::send_shown`])
	/// twice. First as [`Self::send_quote`] quotes it now, taking no refresh
	/// back: a refresh that waits counts as the quote counts it
	/// ([`Self::free_refreshes`]), so a payment refused there takes none
	/// back, and a quote that cannot be made now refuses it too. Then on the
	/// plan it signs, its coins chosen once any refresh that waits is taken
	/// back, before the change's key is written or the payment signed: one
	/// taken back may not give back every coin the quote counted, or another
	/// may give back coins chosen first.
	fn send_leaf(&mut self, request: &str, value: Option<u64>, asset: Option<AssetId>, shown: Option<&Value>, max_fee: Option<u64>)
		-> Result<Value, Error>
	{
		if shown.is_some() || max_fee.is_some() {
			let (quote, fee) = self.send_quote_fee(request, value, asset)?;
			as_shown(&quote, fee, shown, max_fee)?;
		}
		let plan = self.send_plan(request, value, asset)?;
		let (quote, fee) = send_quote_of(&plan);
		as_shown(&quote, fee, shown, max_fee)?;
		let SendPlan { asset, value, to, to_out, inputs, margin, change, rule } = plan;
		let _ = &to_out;
		let mut outs = vec![to];
		if change > 0 {
			let mut leaf = self.own_leaf("change")?;
			leaf.landing = rule.map(|own| own.terms(asset, change)).transpose().map_err(|e| Error::Refused(e.to_string()))?;
			leaf.v2 &= leaf.landing.is_none();
			outs.push(Out { payer_mailbox: None, asset, value: change, leaf, mailbox: self.keys.mailbox()?.x_only_public_key().0, until: None });
		}
		let answer = self.transfer(&inputs, &outs, &[])?;
		Ok(json!({
			"sent": {"asset": asset.to_string(), "value": value.to_string(), "to": to_out_owner(&outs[0])},
			"inputs": inputs.iter().map(|i| i.row.leaf_id.clone()).collect::<Vec<_>>(),
			"margins": {"asset": asset.to_string(), "checkpoints": inputs.iter().map(|i| (i.coin.value - i.checkpoint_value).to_string()).collect::<Vec<_>>(),
				"reassignment": margin.to_string()},
			"change": if change > 0 { json!(change.to_string()) } else { Value::Null },
			"transfer": answer,
		}))
	}

	/// What [`Self::send`] would pay, chosen as it chooses, signing nothing
	/// and taking no refresh back: the coins it gives up, and its fee, which
	/// is the margins its checkpoints and its reassignment leave for their
	/// fees out of the wallet's coins (the receiver gets `value`; the
	/// wallet's change is short by the fee). Coins given up in a refresh that
	/// waits count as the payment's when its live coins fall short, as the
	/// payment takes that refresh back first, and the quote names it
	/// (`takes_back`, [`Self::quoted`]). Refused as the payment would be.
	pub fn send_quote(&mut self, request: &str, value: Option<u64>, asset: Option<AssetId>) -> Result<Value, Error> {
		let _quote = self.quoting();
		let q = self.send_quote_fee(request, value, asset).map(|(q, _)| q);
		self.quoted(q)
	}

	/// [`Self::send_quote`]'s answer, before [`Self::quoted`] names the
	/// refreshes it counts, and its fee: [`Self::send_plan`] while a quote
	/// runs ([`Self::quoting`]), so no refresh is taken back.
	fn send_quote_fee(&mut self, request: &str, value: Option<u64>, asset: Option<AssetId>) -> Result<(Value, u64), Error> {
		let _quote = self.quoting();
		Ok(send_quote_of(&self.send_plan(request, value, asset)?))
	}

	/// Signs `mine` (the wallet's inputs among `inputs` at their index), asks
	/// the server to co-sign the whole transfer, and takes the answer. `theirs`
	/// carries the signatures of inputs another owner signed, by index.
	fn transfer(&mut self, inputs: &[In], outs: &[Out], theirs: &[Theirs]) -> Result<Value, Error> {
		self.transfer_with(inputs, outs, theirs, None, false, None)
	}

	/// [`Self::transfer`] paying `invoice` over Lightning: its outputs make
	/// the `htlc-1` leaf of the payment, and it goes to `lightning_send`.
	pub(crate) fn transfer_paying(&mut self, inputs: &[In], outs: &[Out], invoice: &str) -> Result<Value, Error> {
		self.transfer_with(inputs, outs, &[], Some(json!({"invoice": invoice})), false, None)
	}

	/// [`Self::transfer`] claiming a leaf received over Lightning: the
	/// payment's preimage goes with it, to `lightning_receive_claim`.
	pub(crate) fn transfer_claiming_checked(&mut self, inputs: &[In], outs: &[Out], hash: &str, preimage: &[u8; 32],
		checked: ValidatedReclaim) -> Result<Value, Error>
	{
		self.transfer_with(inputs, outs, &[], Some(json!({"payment_hash": hash, "preimage": hex(preimage)})), false, Some(checked))
	}

	/// `checkpoint_exit` moves each coin of a plain leaf into a checkpoint
	/// with its owner's exit, as a swap whose parties both read the record
	/// format it makes asks ([`Wallet::checkpoint_exit_offered`]).
	fn transfer_with(&mut self, inputs: &[In], outs: &[Out], theirs: &[Theirs], extra: Option<Value>, checkpoint_exit: bool,
		checked_reclaim: Option<ValidatedReclaim>) -> Result<Value, Error>
	{
		// Nothing is signed for the operator without a witness of its
		// signer's record, whatever entry point led here.
		self.witnessed_now()?;
		// Never sign a transfer whose operator-priced margins exceed the
		// wallet's own bound, regardless of which entry point built it.
		// Reuse a freshly validated single-coin reclaim witness so callers
		// that already validated before persisting state never trigger a
		// second floor RPC here.
		let reclaim_ok = checked_reclaim.is_some_and(|v| {
			inputs.len() == 1
				&& outs.len() == 1
				&& theirs.is_empty()
				&& inputs[0].coin.id == v.leaf
				&& inputs[0].coin.value.checked_sub(inputs[0].checkpoint_value) == Some(v.cp)
				&& inputs[0].checkpoint_value.checked_sub(outs[0].value) == Some(v.re)
				&& outs[0].value == v.value
		});
		if !reclaim_ok {
			self.transfer_margins_within_bound(inputs, outs, theirs)?;
		}
		let plan = TransferPlan { locks: inputs.iter().map(|i| i.lock).collect(), checkpoint_exit,
			inputs: inputs.iter().map(|i| (i.coin.clone(), i.checkpoint_value)).collect(),
			outputs: outs.iter().map(|o| o.explicit(self)).collect(),
		};
		if !theirs.is_empty() {
			if !checkpoint_exit {
				self.exit_required("the trade was not signed with it")?;
			}
			if let Some(k) = (0..plan.inputs.len()).find(|k| !plan.exit(*k)) {
				self.exit_required(&format!("coin {} of the swap cannot have it (its kind of leaf takes no checkpoint exit)", plan.inputs[k].0.id))?;
			}
		}
		let leaves: Vec<NewLeaf> = outs.iter().map(|o| o.leaf).collect();
		let mut ins = vec![];
		let mut mine = vec![];
		for (k, i) in inputs.iter().enumerate() {
			let (cp, re, d) = match theirs.iter().find(|t| t.input == k) {
				Some(t) => (t.checkpoint, t.reassignment, t.delegation),
				None => {
					let key = self.coin_key(&i.row.owner_nonce)?;
					mine.push(i.row.leaf_id.clone());
					let cp = sign(&key, &plan.checkpoint_message(k).map_err(|e| Error::Refused(e.to_string()))?.digest);
					let re = sign(&key, &plan.reassignment_message(k).map_err(|e| Error::Refused(e.to_string()))?.digest);
					let del = if matches!(i.lock, Some(arca_covenant::LockSpend::Refund)) {
						None
					} else {
						delegation_sig(&key, &i.coin, &plan.outputs, &leaves)?
					};
					(cp, re, del)
				},
			};
			let mut j = json!({"leaf_id": i.coin.id.to_string(), "checkpoint_value": i.checkpoint_value.to_string(),
				"checkpoint_sig": hex(cp.as_ref()), "reassignment_sig": hex(re.as_ref())});
			if let Some(d) = d {
				j["delegation_sig"] = json!(hex(d.as_ref()));
			}
			match inputs[k].lock {
				Some(arca_covenant::LockSpend::Claim { preimage }) => j["lock"] = json!({"path": "claim", "preimage": hex(&preimage)}),
				Some(arca_covenant::LockSpend::Refund) => j["lock"] = json!({"path": "refund"}),
				None => {},
			}
			ins.push(j);
		}
		let mut body = json!({"inputs": ins, "outputs": outs.iter().map(|o| { let mut j = o.json(); j["mailbox"] = json!(hex(&o.mailbox.serialize())); j }).collect::<Vec<_>>()});
		if checkpoint_exit {
			body["checkpoint_exit"] = json!(true);
		}
		for (k, v) in extra.as_ref().and_then(|e| e.as_object()).into_iter().flatten() {
			body[k] = v.clone();
		}
		let id = self.store.atomically(|s| {
			let id = s.put_transfer(&body.to_string(), &serde_json::to_string(&mine).expect("strings"))?;
			for l in &mine {
				s.set_coin_state(l, "sending", &format!("transfer request {}", id))?;
			}
			Ok(id)
		})?;
		self.post_transfer(id, &body, &mine)
	}

	/// Posts transfer request `id` and takes the answer: the inputs spent, the
	/// wallet's own new coins validated and kept. Only a refusal (a 4xx with
	/// one of the server's refusal codes) puts the inputs back; anything else,
	/// a 5xx or a timeout after the server may have co-signed among them,
	/// leaves the request standing, to be posted again, the same bytes, by
	/// `sync`: the server answers a request repeated byte for byte as it did
	/// the first time.
	fn post_transfer(&mut self, id: i64, body: &Value, mine: &[String]) -> Result<Value, Error> {
		// A payment over Lightning goes to lightning_send, which answers the
		// co-signed transfer and the payment; the claim of a leaf received
		// over Lightning to lightning_receive_claim, which answers the
		// co-signed transfer and the payment received.
		let paying = body.get("invoice").is_some();
		let claiming = body.get("preimage").is_some();
		let call = if paying { "lightning_send" } else if claiming { "lightning_receive_claim" } else { "cosign_transfer" };
		let answered = self.hand_over(call, body);
		let payment = answered.as_ref().ok().map(|a| if paying { a["payment"].clone() } else { a["receive"].clone() });
		let answered = answered.map(|a| if paying || claiming { a["cosigned"].clone() } else { a });
		let out = self.take_transfer_answer(id, body, answered, mine)?;
		Ok(match payment {
			Some(p) if paying => {
				self.payment_answered(&p)?;
				let mut o = out;
				o["payment"] = p;
				o
			},
			Some(p) if claiming => {
				let mut o = out;
				o["receive"] = p;
				o
			},
			_ => out,
		})
	}

	fn take_transfer_answer(&mut self, id: i64, body: &Value, answered: Result<Value, Error>, mine: &[String]) -> Result<Value, Error> {
		match answered {
			// A co-signature whose head is not held outside the operator's
			// machine as the wallet requires is taken as no answer: the
			// request stands, and is posted again.
			Ok(answer) if self.held_outside(&answer["signer_record"]).is_err() => {
				let why = self.held_outside(&answer["signer_record"]).err().unwrap_or_default();
				Err(Error::Unreachable(format!("the operator co-signed transfer request {} without the acknowledgements of its keepers: {}; \
					the wallet takes no coin of it, and the request stands, to be posted again", id, why)))
			},
			Ok(answer) => {
				let transfer_id = answer["transfer_id"].as_str().unwrap_or("").to_string();
				if transfer_id.is_empty() {
					return Err(Error::Refused(format!(
						"the server's answer to transfer request {} names no transfer_id: the wallet marks nothing spent and the request stands",
						id
					)));
				}
				let Some(raw_outputs) = answer["outputs"].as_array().filter(|a| !a.is_empty()) else {
					return Err(Error::Refused(format!(
						"the server's answer to transfer request {} holds no outputs: the wallet marks nothing spent and the request stands",
						id
					)));
				};
				let expected_outs = body["outputs"].as_array().filter(|a| !a.is_empty());
				if let Some(exp) = expected_outs && raw_outputs.len() != exp.len() {
					return Err(Error::Refused(format!(
						"the server's answer to transfer request {} holds {} output(s), expected {}",
						id, raw_outputs.len(), exp.len()
					)));
				}
				let expected_ins = body["inputs"].as_array().filter(|a| !a.is_empty());
				let now = self.now()?;
				let mut seen_indices: BTreeSet<usize> = BTreeSet::new();
				let mut first_outputs: Option<Vec<ExplicitOutput>> = None;
				let mut verified: Vec<(Vec<u8>, String, bool)> = Vec::with_capacity(raw_outputs.len());
				for o in raw_outputs {
					let claimed = o["leaf_id"].as_str().unwrap_or("");
					let bytes = unhex(o["record"].as_str().unwrap_or(""))?;
					let record = CoinRecord::from_bytes(&bytes).map_err(|e| Error::Refused(e.to_string()))?;
					let CoinRecord::Transfer(t) = &record else {
						return Err(Error::Refused(format!("the server's record of output {} is not a transfer", claimed)));
					};
					if t.outputs.len() != raw_outputs.len() {
						return Err(Error::Refused(format!(
							"the server's record of output {} commits to {} output(s), but the answer holds {}",
							claimed, t.outputs.len(), raw_outputs.len()
						)));
					}
					let idx = t.index as usize;
					if idx >= raw_outputs.len() || !seen_indices.insert(idx) {
						return Err(Error::Refused(format!(
							"the server's answer to transfer request {} has invalid or duplicate output index {}",
							id, idx
						)));
					}
					match &first_outputs {
						Some(first) if first != &t.outputs => {
							return Err(Error::Refused(format!(
								"the server's answer to transfer request {} mixes outputs from different transfers",
								id
							)));
						},
						None => first_outputs = Some(t.outputs.clone()),
						_ => {},
					}
					if let Some(exp) = expected_outs {
						let e = &exp[idx];
						if let Some(en) = e["owner_nonce"].as_str() && en != hex(&t.leaf.owner_nonce) {
							return Err(Error::Refused(format!(
								"the server's record of output {} has owner nonce {}, expected {}",
								claimed, hex(&t.leaf.owner_nonce), en
							)));
						}
						if let Some(eo) = e["owner"].as_str() && eo != hex(&t.leaf.owner.serialize()) {
							return Err(Error::Refused(format!(
								"the server's record of output {} has owner {}, expected {}",
								claimed, hex(&t.leaf.owner.serialize()), eo
							)));
						}
						if let Some(ec) = e["creator_nonce"].as_str() && ec != hex(&t.leaf.creator_nonce) {
							return Err(Error::Refused(format!(
								"the server's record of output {} has creator nonce {}, expected {}",
								claimed, hex(&t.leaf.creator_nonce), ec
							)));
						}
						if let Some(ea) = e["asset"].as_str() && ea != t.outputs[idx].asset.to_string() {
							return Err(Error::Refused(format!(
								"the server's record of output {} has asset {}, expected {}",
								claimed, t.outputs[idx].asset, ea
							)));
						}
						if let Some(ev) = e["value"].as_str() && ev != t.outputs[idx].value.to_string() {
							return Err(Error::Refused(format!(
								"the server's record of output {} has value {}, expected {}",
								claimed, t.outputs[idx].value, ev
							)));
						}
					}
					// Every output record, ours or the receiver's, must verify
					// cleanly against its bases and spend every input submitted
					// in this transfer request.
					let txs = self.base_txs(&record)?;
					let valid = self.resolve(&record, &txs, &self.followed_policy(first_expiry(&record).unwrap_or(u32::MAX), now))
						.map_err(|e| Error::Refused(format!("the server's record of output {}: {}", claimed, e)))?;
					let valid_id = valid.id.to_string();
					if !claimed.is_empty() && claimed != valid_id {
						return Err(Error::Refused(format!("the server names output {}, its record makes it {}", claimed, valid_id)));
					}
					let spent_inputs: BTreeSet<String> = match &valid.origin {
						arca_covenant::ValidOrigin::Transfer { inputs, .. } => inputs.iter().map(|i| i.coin.id.to_string()).collect(),
						_ => return Err(Error::Refused(format!("the server's record of output {} is not a transfer", claimed))),
					};
					for l in mine {
						if !spent_inputs.contains(l) {
							return Err(Error::Refused(format!(
								"the server's record of output {} does not spend input {} of transfer request {}",
								valid_id, l, id
							)));
						}
					}
					if let Some(exp_ins) = expected_ins {
						if spent_inputs.len() != exp_ins.len() {
							return Err(Error::Refused(format!(
								"the server's record of output {} spends {} input(s), expected {}",
								valid_id, spent_inputs.len(), exp_ins.len()
							)));
						}
						for inp in exp_ins {
							if let Some(l) = inp["leaf_id"].as_str() && !spent_inputs.contains(l) {
								return Err(Error::Refused(format!(
									"the server's record of output {} does not spend input {} of transfer request {}",
									valid_id, l, id
								)));
							}
						}
					}
					let (_, nonce, _) = self.holder_of(&record)?;
					let is_ours = self.store.nonce(&nonce)?.is_some();
					verified.push((bytes, valid_id, is_ours));
				}
				let mut prepared = vec![];
				let mut seen_salts: BTreeMap<[u8; 32], String> = BTreeMap::new();
				let mut seen_owner_keys: BTreeMap<[u8; 32], String> = BTreeMap::new();
				for (bytes, leaf_id, is_ours) in verified {
					if is_ours {
						let prep = self.prepare_coin_as(&bytes, &leaf_id, "transfer answer", false)?;
						if let AcceptedCoin::Ready(p) = &prep {
							if let Some(prev) = seen_salts.insert(p.coin.salt, p.coin.leaf_id.clone()) {
								return Err(Error::Refused(format!(
									"the coin's salt is that of coin {} in the same transfer: its old pairs would spend it",
									prev
								)));
							}
							if let Some(prev) = seen_owner_keys.insert(p.owner_key, p.coin.leaf_id.clone()) {
								return Err(Error::Refused(format!(
									"a second coin for the single-use key {} (in the same transfer: {})",
									p.owner, prev
								)));
							}
						}
						prepared.push(prep);
					}
				}
				self.store.atomically(|s| {
					for prep in &mut prepared {
						Self::commit_accepted_coin(s, prep)?;
					}
					for l in mine {
						s.set_coin_spent(l, &format!("transfer {}", transfer_id))?;
					}
					s.set_transfer(id, "done", &answer.to_string())
				})?;
				let mut kept = vec![];
				for prep in prepared {
					let v = self.finalize_accepted_coin(prep);
					if let Err(e) = self.keep_coin_head(v["leaf_id"].as_str().unwrap_or(""), &answer["signer_record"]) {
						let _ = self.store.refused(&format!("the head of transfer {}", transfer_id), &e.to_string());
					}
					kept.push(v);
				}
				Ok(json!({"transfer_id": transfer_id, "outputs": answer["outputs"].as_array().map(|a| a.iter().map(|o| o["leaf_id"].clone()).collect::<Vec<_>>()),
					"kept": kept}))
			},
			Err(e @ Error::Server { .. }) => {
				// A coin whose forfeit the operator's signer holds (given up in a
				// refresh that the operator let go) can never be paid on: it is
				// shown as given up, and goes home on the chain.
				let forfeited = forfeit_held(&e).and_then(|salt| mine.iter().find(|l| {
					self.store.coin(l).ok().flatten().is_some_and(|c| c.salt == salt)
				}).cloned());
				let held_note = self.spelling.say(FORFEIT_HELD_NOTE);
				// A coin signed into an acceptance the wallet has not seen
				// cancelled or done is always held for that swap again, never
				// live: the maker can complete the acceptance while it is
				// unspent, so nothing else (a refresh, a payment) may take it,
				// and the catch-up below still inspects `offered` coins when
				// the server answered `double_spend`.
				let for_swap = self.accepted_swap_coins()?;
				// A lock's coin goes back to its side's lock, never live: its
				// payee holds it apart until claimed, its payer until refunded.
				let mut lock_back: BTreeMap<String, &str> = BTreeMap::new();
				for l in mine {
					let Some(c) = self.store.coin(l)? else { continue };
					let Ok(r) = Self::record_of(&c) else { continue };
					if super::lock::lock_terms(&r).is_some() {
						let refund = self.holder_of(&r)?.2;
						lock_back.insert(l.clone(), if refund { super::lock::LOCK_OUT } else { super::lock::LOCK_IN });
					}
				}
				self.store.atomically(|s| {
					for l in mine {
						if let Some(b) = lock_back.get(l) {
							s.set_coin_state(l, b, "")?;
						} else if Some(l) == forfeited.as_ref() {
							s.set_coin_state(l, "forfeited", &held_note)?;
						} else if let Some(sid) = for_swap.get(l) {
							s.set_coin_state(l, "offered", &format!("swap {}", sid))?;
						} else {
							// An htlc-1 coin goes back to where it stood: the
							// leaf of a payment out of the tree to `paying`,
							// one received to `receiving`.
							let back = match s.coin(l)?.and_then(|c| Self::record_of(&c).ok()).and_then(|r| htlc_of(&r)) {
								Some(arca_covenant::HtlcDirection::Send) => "paying",
								Some(arca_covenant::HtlcDirection::Receive) => "receiving",
								None => "live",
							};
							s.set_coin_state(l, back, "")?;
						}
					}
					s.set_transfer(id, "refused", &e.to_string())?;
					s.refused(&format!("transfer request {}", id), &e.to_string())
				})?;
				// A coin of the wallet's own that the operator holds spent, by
				// nothing this store did: another store of the mnemonic (a second
				// device) gave it to a round or paid with it. The wallet reads what
				// the other stores did now, rather than at its next catch-up, so
				// it stops counting and offering the coin and holds what replaced
				// it.
				// Held out of every spend until a catch-up settles it.
				if let Error::Server { code, message, .. } = &e {
					if let Some(l) = leaf_named(message).filter(|l| code == "double_spend" && forfeited.is_none() && mine.contains(l)) {
						self.caught_up_after_spent(&l)?;
					}
				}
				Err(e)
			},
			Err(e) => Err(e),
		}
	}

	/// Posts again every transfer request the server has not answered.
	pub(crate) fn retry_transfers(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		for (id, body, inputs) in self.store.transfers_in("requested")? {
			let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
			let mine: Vec<String> = serde_json::from_str(&inputs).map_err(|e| Error::Store(e.to_string()))?;
			// The request carries the wallet's signatures: posted again as a
			// hand-over ([`Self::hand_over`]), and left standing without a
			// current witness.
			out.push(match self.post_transfer(id, &body, &mine) {
				Ok(v) => v,
				Err(e) => json!({"transfer_request": id, "error": e.to_string()}),
			});
		}
		Ok(out)
	}

	// -----------------------------------------------------------------------
	// Receiving
	// -----------------------------------------------------------------------

	/// Checks a coin record paid to the wallet and keeps it, or refuses it with
	/// its reason: the key and nonce must be ones the wallet drew and is
	/// waiting on; the record must validate back to its rounds and boards under
	/// the wallet's receipt policy (every pair, preimage and authorisation,
	/// the bounds on every leaf of the lineage, the depth limit); no leaf or
	/// checkpoint of its lineage may be on the chain; every board it rests on
	/// must be unspent; and its salt must be one the wallet has never held a
	/// coin under. A coin past its batch's exit deadline is kept and exited
	/// at once, whatever of its lineage is on the chain, and so is one a day
	/// or less from its exit date (D57), whose sender may already be taking
	/// their shared lineage home. Past its batch's expiry it is checked as of
	/// that expiry, and kept and exited at once while the chain still holds
	/// its path; it is refused once a sweep that cut that path is final (D58),
	/// and kept while that sweep is not final yet, its note naming the sweep.
	pub(crate) fn accept_coin(&mut self, bytes: &[u8], claimed: &str, source: &str) -> Result<Value, Error> {
		self.accept_coin_as(bytes, claimed, source, false)
	}

	/// [`Self::accept_coin`], and with `home`, for a wallet whose operator's
	/// signer is stopped: the coin is checked as ever, kept even where its
	/// lineage or a board it rests on is on the chain already, and taken on
	/// the chain at once, since the operator co-signs nothing more and
	/// exiting it is its holder's only chance.
	/// What a coin the wallet already holds, arriving again as `bytes` (its
	/// record, checked), is: the same record, held; or another record of the
	/// same coin, which every check passed, so validly signed: since a coin's
	/// id commits to its outputs, both pay the same outputs and the wallet's
	/// coin is safe, but the operator co-signed two checkpoint values for one
	/// coin, which it never should. That is kept with the wallet's refusals as
	/// evidence, the second record with it, and reported. `None` for a coin
	/// the wallet does not hold.
	fn check_held_again(&self, id: &str, bytes: &[u8]) -> Result<Option<AcceptedCoin>, Error> {
		let Some(c) = self.store.coin(id)? else { return Ok(None) };
		// Each in its canonical encoding.
		let held = CoinRecord::from_bytes(&c.record).ok().and_then(|r| r.to_bytes().ok());
		if c.record.is_empty() || c.record == bytes || held.as_deref() == Some(bytes) {
			return Ok(Some(AcceptedCoin::AlreadyHeld {
				out: json!({"leaf_id": id, "already_held": c.state}),
				evidence: None,
			}));
		}
		let why = format!("a second record of coin {}, every check of it passed, carries other checkpoint values than the record the \
			wallet holds: the operator co-signed two checkpoint values for one coin. Both pay the same outputs, so the coin is safe; the \
			second record is kept here as evidence: {}", id, hex(bytes));
		Ok(Some(AcceptedCoin::AlreadyHeld {
			out: json!({"leaf_id": id, "already_held": c.state, "evidence": why}),
			evidence: Some((format!("evidence: coin {}", id), why)),
		}))
	}

	#[cfg(test)]
	pub(crate) fn held_again(&self, id: &str, bytes: &[u8]) -> Result<Option<Value>, Error> {
		let Some(AcceptedCoin::AlreadyHeld { out, evidence }) = self.check_held_again(id, bytes)? else {
			return Ok(None);
		};
		if let Some((what, why)) = evidence {
			self.store.refused(&what, &why)?;
		}
		Ok(Some(out))
	}

	pub(crate) fn accept_coin_as(&mut self, bytes: &[u8], claimed: &str, source: &str, home: bool) -> Result<Value, Error> {
		let mut prepared = self.prepare_coin_as(bytes, claimed, source, home)?;
		if matches!(prepared, AcceptedCoin::AlreadyHeld { evidence: None, .. }) {
			return Ok(self.finalize_accepted_coin(prepared));
		}
		self.store.atomically(|s| Self::commit_accepted_coin(s, &mut prepared))?;
		Ok(self.finalize_accepted_coin(prepared))
	}

	/// Validates `bytes` and prepares every store row and post-commit detail
	/// needed to accept the coin, without mutating the store on success.
	fn prepare_coin_as(&mut self, bytes: &[u8], claimed: &str, source: &str, home: bool) -> Result<AcceptedCoin, Error> {
		// The very record of a coin the store holds under the id the server
		// names was checked when that coin was taken, and every re-check
		// since reads it against the chain again: it is answered as held
		// without reading the chain once more. A restore reads the mailbox
		// from its start, where nearly every message is such a coin. The
		// store's id was computed from these same bytes when the coin was
		// taken, so the server's word for it decides nothing; any other
		// record goes through every check below.
		if let Some(c) = if claimed.is_empty() { None } else { self.store.coin(claimed)? } {
			let canonical = CoinRecord::from_bytes(&c.record).ok().and_then(|r| r.to_bytes().ok());
			if !c.record.is_empty() && (c.record == bytes || canonical.as_deref() == Some(bytes)) {
				return Ok(AcceptedCoin::AlreadyHeld {
					out: json!({"leaf_id": c.leaf_id, "already_held": c.state}),
					evidence: None,
				});
			}
		}
		// The coins a restore left to its history (below, by the coin's own id).
		let history = self.history_ids()?;
		if history.contains(claimed) {
			return Ok(AcceptedCoin::AlreadyHeld {
				out: json!({"leaf_id": claimed, "already_held": "history", "note": "left to the restore's history"}),
				evidence: None,
			});
		}
		let record = CoinRecord::from_bytes(bytes).map_err(|e| if e.is_unknown_format() {
			Error::Unread(e.to_string())
		} else {
			Error::Refused(format!("the record does not decode: {}", e))
		})?;
		// The key that holds the coin: its owner's, or the wallet's key for
		// the refund of a lock it made ([`super::lock`]).
		let (owner, nonce, payer) = self.holder_of(&record)?;
		let (record_owner, record_nonce) = owner_of(&record);
		let owner_key = owner.serialize();
		let (adopt_nonce, nonce_pending, nonce_leaf_id) = match self.store.nonce(&nonce)? {
			Some(row) => {
				if row.owner_key != owner_key || self.keys.leaf_xonly(&nonce)? != owner {
					return Err(Error::Refused("the record's owner key is not the key this wallet derives from its nonce".into()));
				}
				if !payer && !self.adopting.get() {
					self.check_incoming_lock(&nonce, &row.purpose, &record)?;
				}
				(false, row.state == "pending", row.leaf_id)
			},
			// A restore takes a coin paid to a key of the mnemonic that the
			// lost store had drawn; one key, one coin, as ever.
			None if self.adopting.get() && self.keys.leaf_xonly(&nonce)? == owner => {
				if let Some(existing) = self.store.nonce_by_owner_key(&owner_key)? {
					let held = existing.leaf_id.as_deref().map(|l| format!(" (the wallet holds {})", l)).unwrap_or_default();
					return Err(Error::Refused(format!("a second coin for the single-use key {}{}", owner, held)));
				}
				(true, true, None)
			},
			None => return Err(Error::Refused(format!("a coin for owner nonce {}, which this wallet never drew", hex(&nonce)))),
		};
		// Fast local refusals before any operator (`batch_status`) or node RPCs:
		// when no history or stored coin exists for this key, a coin whose
		// single-use non-rest nonce is already spent/used and no longer held in
		// `coin`, or whose salt was already pruned into `used_salt`, can neither
		// return `AlreadyHeld` nor pass `check_single_use_owner_key`/`salt_used`.
		// Checked in the same precedence order as the downstream checks.
		let is_rest = matches!(&record, CoinRecord::Fill(f) if matches!(f.leaf, arca_covenant::transfer::FillLeaf::Rest { .. }));
		if history.is_empty() {
			let nonce_in_use = !nonce_pending || nonce_leaf_id.is_some();
			if !is_rest && !payer && !adopt_nonce && nonce_in_use {
				let prev_held = match nonce_leaf_id.as_deref() {
					Some(lid) => self.store.coin(lid)?.is_some(),
					None => false,
				};
				if !prev_held && self.store.other_coins_for_owner_key(&owner_key, "")?.is_empty() {
					let held = nonce_leaf_id.as_deref().map(|l| format!(" (the wallet holds {})", l)).unwrap_or_default();
					return Err(Error::Refused(format!("a second coin for the single-use key {}{}", owner, held)));
				}
			}
			if let Some(salt) = salt_of(&record)
				&& let Some(prev_id) = self.store.salt_pruned(&salt)?
				&& self.store.coin(&prev_id)?.is_none()
				&& self.store.other_coins_for_owner_key(&owner_key, "")?.is_empty()
			{
				return Err(Error::Refused(format!("the coin's salt is that of coin {} the wallet has held: its old pairs would spend it",
					prev_id)));
			}
		}
		let now = self.now()?;
		let policy = self.receipt_policy(now);
		// Resolve base transactions once across all receipt-policy fallbacks and
		// `unkept_with`: `base_txs` is policy-independent, so retrying it up to
		// four times on expired or refused coins only repeats `batch_status`/chain RPCs.
		let txs = self.base_txs(&record)?;
		// A coin resting on a batch past its exit deadline (a payment the
		// server recorded before it and completed when it was asked again, or
		// one read late) is still the wallet's, co-signed and checked:
		// refusing it would undo nothing. It is kept, and taken on the chain
		// at once, since the operator co-signs no spend of it and takes it
		// into no round, and the batch's expiry is near. Past the expiry
		// itself (D58) it is checked as of its expiry, as an exit checks a
		// coin held, and kept and taken on the chain at once while the chain
		// still holds its path: the operator sweeps a batch only once its
		// token has waited the notice. It is refused once the sweep that cut
		// its path is final.
		let (valid, late, expired): (ValidCoin, bool, bool) =
			match record.validate(&txs, &policy, &record_owner, &record_nonce) {
				Ok(v) => (v, false, false),
				Err(e) => match record.validate(&txs, &WalletPolicy { horizon: 0, ..policy }, &record_owner, &record_nonce) {
					Ok(v) => (v, true, false),
					Err(_) => {
						let err = Error::Refused(e.to_string());
						let as_of = first_expiry(&record).filter(|t| *t < now.to_consensus_u32())
							.and_then(|t| arca_covenant::MedianTime::from_consensus(t).ok());
						let Some(as_of) = as_of else { return Err(self.unkept_with(err, &record, claimed, &txs)) };
						match record.validate(&txs, &WalletPolicy { horizon: 0, ..self.receipt_policy(as_of) }, &record_owner, &record_nonce) {
							Ok(v) => (v, true, true),
							Err(_) => return Err(self.unkept_with(err, &record, claimed, &txs)),
						}
					},
				},
			};
		let a = self.finish_assess(valid, txs, true)?;
		// A sweep the exit would find is looked for here too: once it is
		// final the coin is gone, and refused, counted nowhere; while it is
		// not, a rollback could still undo it, so the coin is kept and taken
		// on the chain at once, and says so.
		let mut sweeping = None;
		if expired && let Some((why, by)) = self.swept(&a.valid)? {
			let finality = self.chain.finality(&by)?;
			if finality.is_final() {
				return Err(Error::Refused(format!("the coin arrives past its batch's expiry, and its path is gone: {}; that spend \
					is final", why)));
			}
			sweeping = Some((by, finality.word()));
		}
		let id = a.valid.id.to_string();
		if !claimed.is_empty() && claimed != id {
			return Err(Error::Refused(format!("the server names the coin {}, its record makes it {}", claimed, id)));
		}
		if let Some(held) = self.check_held_again(&id, &record.to_bytes().map_err(|e| Error::Refused(e.to_string()))?)? {
			return Ok(held);
		}
		// A coin a restore left to its history's steps is theirs: it may have
		// been spent off the chain, which only those steps can tell (by its
		// owner's signatures and the records that spend it), so a mailbox
		// read, which knows nothing of that, never takes it.
		if history.contains(&id) {
			return Ok(AcceptedCoin::AlreadyHeld {
				out: json!({"leaf_id": id, "already_held": "history", "note": "left to the restore's history"}),
				evidence: None,
			});
		}
		// A resting order, resting again after a fill (`FillLeaf::Rest`), is
		// under its order's own key and nonce regardless of local nonce
		// purpose; single-use and predecessor-spend checks enforce at most one
		// spendable coin per owner key.
		let rest = is_rest;
		self.check_single_use_owner_key(&owner, &nonce, &id, &record, &a.valid).map_err(Error::Refused)?;
		if let Some(prev_id) = self.store.salt_used(&a.valid.leaf.salt)? {
			return Err(Error::Refused(format!("the coin's salt is that of coin {} the wallet has held: its old pairs would spend it", prev_id)));
		}
		// A coin of a supervised asset lands at the wallet's own key, as the
		// wallet's node says the asset is; a landing elsewhere would put the
		// coin's exit in another's key. For an htlc-4 lock, the payer checks
		// `payer_landing` (`P_P`) and the payee checks `payee_landing` (`P_Q`).
		let my_landing = match (&a.valid.leaf.landing, &a.valid.leaf.lock_landing) {
			(Some(t), _) => Some(*t),
			(None, Some(ll)) => Some(if payer { ll.payer_landing() } else { ll.payee_landing() }),
			(None, None) => None,
		};
		let chain_supervised = self.chain.supervised_assets()?.contains(&a.valid.asset);
		if let Some(t) = my_landing {
			if !chain_supervised {
				return Err(Error::Refused(format!("the coin is of asset {}, which is not supervised on the chain, and carries a landing",
					a.valid.asset)));
			}
			if t.program != self.keys.landing_program()? {
				return Err(Error::Refused(format!("the coin lands at P2WPKH {}, which is not this wallet's landing key: its exit would pay \
					another", hex(&t.program))));
			}
		} else if chain_supervised {
			return Err(Error::Refused(format!("the coin is of asset {}, which is supervised on the chain, and it is no landing leaf: its \
				exit would pay where a freeze of the asset does not follow", a.valid.asset)));
		}
		// D57: a coin a day or less from its exit date, or past it, goes on
		// the chain at once from wherever its lineage is: whoever shares that
		// lineage (its sender's change) may already be taking it home, and
		// refusing the coin would leave its output on the chain to no one.
		let due = CoinDates::of(self.service_expiry(&record, &a)?)
			.is_some_and(|d| now.to_consensus_u32() >= d.home_from);
		let boards_spent = a.valid.check_boards(|op| self.chain.unspent(op).unwrap_or(false)).err();
		// A coin whose board, or something of whose lineage, is on the chain
		// before the wallet read it (its sender converting the board it paid
		// from, or taking home a coin the payment rests on) is answered as a
		// coin held is answered: kept and taken home at once, publishing what
		// the wallet holds (the checkpoint, then the reassignment) before the
		// sender's delay runs out. It is refused only once a spend that is no
		// step of its path, and is final, has cut that path: then there is
		// nothing left to take home. That spend is read where the path names
		// it, or looked for within the coin's exit window of blocks
		// ([`Wallet::final_cut`]); one the search did not reach is no cut,
		// and the coin is kept and taken home, its note saying so, held
		// out of every spend until its exit is done (below).
		let mut answer = false;
		let mut cut_short = false;
		if let Some(e) = &boards_spent && !home && !late && !due {
			let cut = self.final_cut(&a.valid)?;
			if cut.cut {
				let why = format!("{}, and a final spend that is no step of the coin's path has cut it", e);
				return Err(self.dead_trade(Error::Refused(why), &a.valid, &record, claimed));
			}
			cut_short = cut.short;
			answer = true;
		}
		// A coin resting on a board carries the board's dates. One that
		// arrives past its exit deadline (a payment the server recorded
		// before it and completed when it was asked again) is still the
		// wallet's, co-signed and checked: refusing it would undo nothing.
		// It is kept, and shown as a coin the operator co-signs no spend of
		// and takes into no refresh: `sync` takes it on the chain.
		let board_expiry = self.board_expiry(&record, &a.bases)?;
		let past_deadline = board_expiry.is_some_and(|e| now.to_consensus_u32() as u64 + WalletPolicy::EXIT_DEADLINE as u64 >= e as u64);
		let lineage_outs: Vec<TxOut> = a.valid.lineage().into_iter().map(|o| o.output.txout()).collect();
		let lineage: BTreeSet<Script> = lineage_outs.iter().map(|o| o.script_pubkey.clone()).collect();
		// Read from the chain only where a batch output or board the coin
		// descends from is spent: while each stands, nothing of its lineage
		// can be on-chain. A coin going on the chain at once whatever its
		// lineage shows (a board spent, late, due, the signer stopped) reads
		// it for its note alone, where the chain's set of unspent outputs and
		// the mempool hold it now ([`super::chain::ChainSource::locate`], the
		// read its exit makes too), no block read: a search of every block
		// since its board could hold the wallet for minutes.
		let seen = if answer || late || due || home {
			if self.chain.descendants_from(&a.valid.roots(), a.lowest_height())?.is_none() {
				BTreeSet::new()
			} else {
				self.chain.locate(&lineage_outs)?.into_iter().zip(&lineage_outs).filter(|(at, _)| at.is_some())
					.map(|(_, o)| o.script_pubkey.clone()).collect()
			}
		} else {
			self.chain.lineage_seen(&lineage, &a.valid.roots(), a.lowest_height())?
		};
		// A coin held off the chain must have nothing of its lineage there,
		// or the owner of that step could spend it under the receiver. A
		// coin taken on the chain at once goes on from wherever its lineage
		// is (an exit of a coin sharing it, say), and its exit answers that
		// step first: refusing it would only lose it.
		let on_chain = a.valid.check_lineage(|s| seen.contains(s)).err();
		if let Some(e) = &on_chain && !late && !home && !due && !answer {
			let cut = self.final_cut(&a.valid)?;
			if cut.cut {
				let why = format!("{}, and a final spend that is no step of the coin's path has cut it", e);
				return Err(self.dead_trade(Error::Refused(why), &a.valid, &record, claimed));
			}
			cut_short = cut.short;
			answer = true;
		}
		let (state, mut note) = if a.all_final() { ("live", String::new()) } else { ("pending", format!("waiting: {}", a.waiting())) };
		// A lock is held apart from the spendable coins: by its payee until
		// it claims it with the preimage, by its payer until its payee claims
		// it or it comes back from its timeout ([`super::lock`]).
		let state = match (record.is_lock(), payer) {
			(true, false) => super::lock::LOCK_IN,
			(true, true) => super::lock::LOCK_OUT,
			_ => state,
		};
		// A coin whose check for a final cut stopped at its exit window
		// (`cut_short`) may rest on a path a spend above those blocks has
		// cut: it is never held spendable. It is kept as the exit taken at
		// once below holds it, `exiting`, in the same write that keeps it, so
		// should that exit fail (the node not answering, say) or the wallet
		// stop before it, `sync` moves the exit on ([`Wallet::progress_exits`]),
		// reading the chain to the tip, until it brings the coin home or
		// holds it lost; it is never `live` meanwhile. A lock is held
		// apart already, its lineage watched; a leaf received under a hash is
		// held `receiving`, as a round's are, so no exit brings it on the
		// chain before the wallet holds the hash's preimage, and the lineage
		// watch takes it home from there.
		let state = match state {
			s if !cut_short || s == super::lock::LOCK_IN || s == super::lock::LOCK_OUT => s,
			_ if matches!(htlc_of(&record), Some(arca_covenant::HtlcDirection::Receive)) => "receiving",
			_ => "exiting",
		};
		// A coin received out of round from an operator with no keeper rests
		// on the operator's machine alone until it is refreshed.
		if matches!(record, CoinRecord::Transfer(_)) && self.keepers()?.0.is_empty() {
			note = if note.is_empty() { super::wallet::NO_KEEPER.to_string() } else { format!("{}; {}", note, super::wallet::NO_KEEPER) };
		}
		if past_deadline {
			let e = board_expiry.expect("past a deadline");
			let why = format!("it rests on a board past its exit deadline (the board's service ends at median time {}): the operator \
				co-signs no spend of it and takes it into no refresh, so sync takes it on the chain", e);
			note = if note.is_empty() { why } else { format!("{}; {}", note, why) };
		}
		if late {
			let why = if let Some((by, word)) = &sweeping {
				format!("it arrives past its batch's expiry (median time {}), and the operator's sweep {} has spent the batch output its \
					path rests on; that sweep is not final yet ({}): the coin is lost once it is, and the wallet keeps the coin and takes \
					it on the chain at once should a rollback undo the sweep", a.valid.expiry.to_consensus_u32(), by, word)
			} else if expired {
				format!("it arrives past its batch's expiry (median time {}), its path still on the chain: the operator may sweep the \
					batch once its notice has run, so the wallet takes it on the chain at once{}", a.valid.expiry.to_consensus_u32(),
					on_chain.as_ref().map(|e| format!(", going on from its lineage on the chain ({})", e)).unwrap_or_default())
			} else {
				format!("it rests on a batch past its exit deadline (the batch expires at median time {}): the operator co-signs \
					no spend of it and takes it into no round, so the wallet takes it on the chain at once{}", a.valid.expiry.to_consensus_u32(),
					on_chain.as_ref().map(|e| format!(", going on from its lineage on the chain ({})", e)).unwrap_or_default())
			};
			note = if note.is_empty() { why } else { format!("{}; {}", note, why) };
		}
		let mut coin = self.row(&record, &a, state, &note)?;
		coin.owner_nonce = nonce;
		// The wallet's own coins this transfer spent (a swap's side).
		let transfer_spent: Vec<String> = match &record {
			CoinRecord::Transfer(t) => t.inputs.iter().filter_map(|i| {
				let (_, n) = owner_of(&i.coin);
				self.store.nonce(&n).ok().flatten().and_then(|r| r.leaf_id)
			}).collect(),
			_ => vec![],
		};
		// A fill's coin: every predecessor order coin and every taker input
		// across the entire verified ancestor fill lineage, deduplicated.
		let fill_spent: Vec<String> = super::restore::fill_spent_ids(&a.valid).into_iter().collect();
		let prior_fill_spender = self.held_fill_spender(&id, &nonce, now)?;
		// D57: a coin whose exit needs a fee coin the wallet does not hold
		// says so when it is taken, as on every listing. Computed before commit
		// so a node lookup failure never leaves a committed coin behind.
		let exit_fee = self.exit_fee(&coin, &mut None)?;
		let board_info = if super::wallet::rests_on_board(&record) {
			Some(match board_expiry {
				Some(e) if past_deadline => json!({"exit_deadline": e.saturating_sub(WalletPolicy::EXIT_DEADLINE), "expiry": e,
					"note": "the coin rests on a board past its exit deadline: it cannot be paid on or refreshed, and sync takes it on the \
					chain; it can be exited at any time"}),
				Some(e) => json!({"exit_deadline": e.saturating_sub(WalletPolicy::EXIT_DEADLINE), "expiry": e,
					"note": "the coin rests on a board, which carries the dates of a batch made when it confirmed: pay it on or refresh it \
					before its exit deadline (sync refreshes it in the two days before, and takes it on the chain from a day before unless \
					refreshed); from the expiry the operator may bring the coin on the chain"}),
				None => json!({"note": "the coin rests on a board not yet in a block: it carries the dates of a batch made when the board \
					confirms, shown once it does"}),
			})
		} else {
			None
		};
		let (auto_exit_note, auto_exit) = if home && !late {
			let why = format!("the operator's signer is stopped and co-signs nothing more: the wallet takes the coin on the chain at once{}{}",
				on_chain.as_ref().map(|e| format!(", going on from its lineage on the chain ({})", e)).unwrap_or_default(),
				boards_spent.as_ref().map(|e| format!("; {}", e)).unwrap_or_default());
			(Some(why), AutoExit::Home)
		} else if answer && !due && !late {
			let why = format!("its lineage is on the chain already, taken there before the wallet read it{}{}: the operator co-signs \
				no spend of it, and the wallet takes it home at once, publishing its path before any exit delay runs out{}",
				on_chain.as_ref().map(|e| format!(" ({})", e)).unwrap_or_default(),
				boards_spent.as_ref().map(|e| format!("; {}", e)).unwrap_or_default(),
				if cut_short {
					format!("; a spend that could have cut its path was looked for within its exit window of {} blocks from where the \
						path is on the chain, not above them: the wallet calls it lost only for a spend it has seen, holds it out of every \
						spend meanwhile, and its exit, which sync moves on until it is done, looks to the tip",
						super::exit::exit_window_blocks(&a.valid))
				} else {
					String::new()
				});
			(Some(why), AutoExit::Answer)
		} else if due && !late {
			let why = format!("it arrives a day or less from its exit date{}: the wallet takes it on the chain at once{}{}",
				CoinDates::of(coin.expiry).map(|d| format!(" (median time {})", d.exit_by)).unwrap_or_default(),
				on_chain.as_ref().map(|e| format!(", going on from its lineage on the chain ({})", e)).unwrap_or_default(),
				boards_spent.as_ref().map(|e| format!("; {}", e)).unwrap_or_default());
			(Some(why), AutoExit::Due)
		} else if late {
			let e = a.valid.expiry.to_consensus_u32();
			let batch_info = json!({"expiry": e, "exit_deadline": e.saturating_sub(WalletPolicy::EXIT_DEADLINE),
				"note": match (&sweeping, expired) {
					(Some((by, word)), _) => format!("the coin arrives past its batch's expiry, and the operator's sweep {} of the batch has \
						spent the output its path rests on; that sweep is not final yet ({}): the coin is lost once it is, and comes home \
						only should a rollback undo it", by, word),
					(None, true) => "the coin arrives past its batch's expiry, its path still on the chain: it cannot be paid on or \
						refreshed, and is exited at once, before the operator's sweep".to_string(),
					(None, false) => "the coin rests on a batch past its exit deadline: it cannot be paid on or refreshed, and is exited at \
						once".to_string(),
				}});
			(None, AutoExit::Late { batch_info, sweeping: sweeping.is_some() })
		} else {
			(None, AutoExit::None)
		};
		let deposit_watchtowers = bytes.first() == Some(&arca_covenant::transfer::COIN_RECORD_VERSION_EXIT) && a.valid.has_checkpoint_exit();
		Ok(AcceptedCoin::Ready(Box::new(AcceptedNewCoin {
			coin,
			owner,
			owner_key,
			adopt_nonce,
			nonce_pending,
			rest,
			transfer_spent,
			fill_spent,
			prior_fill_spender,
			auto_exit_note,
			kind: kind_of(&record),
			asset: a.valid.asset.to_string(),
			value: a.valid.value.to_string(),
			hops: a.valid.hops,
			source: source.to_string(),
			deposit_watchtowers,
			exit_fee,
			board_info,
			auto_exit,
		})))
	}

	/// Writes a prepared coin and all of its nonce, spend, and swap updates
	/// inside an open store transaction.
	fn commit_accepted_coin(s: &super::store::Store, prepared: &mut AcceptedCoin) -> Result<(), Error> {
		match prepared {
			AcceptedCoin::AlreadyHeld { evidence: Some((what, why)), .. } => {
				s.refused(what, why)?;
				Ok(())
			},
			AcceptedCoin::AlreadyHeld { evidence: None, .. } => Ok(()),
			AcceptedCoin::Ready(p) => {
				let id = p.coin.leaf_id.clone();
				if let Some(by_fill) = p.prior_fill_spender.clone().or(s.fill_spent_by(&id)?) {
					p.coin.state = "spent".to_string();
					p.coin.spent_by = Some(format!("fill creating {}", by_fill));
					p.coin.note.clear();
				} else if let Some(why) = &p.auto_exit_note {
					p.coin.note = why.clone();
				}
				if p.adopt_nonce {
					s.put_nonce(&p.coin.owner_nonce, &p.owner_key, "restored")?;
				}
				s.put_coin(&p.coin)?;
				if p.rest && !p.nonce_pending { s.move_nonce(&p.coin.owner_nonce, &id)? } else { s.use_nonce(&p.coin.owner_nonce, &id)? }
				s.record_fill_spends(&p.fill_spent, &id)?;
				for l in &p.transfer_spent {
					if let Some(c) = s.coin(l)? && c.state != "spent" {
						// A coin held for a swap this wallet accepted, spent by the
						// transfer the maker completed: the swap is done.
						if let Some(swap) = c.note.strip_prefix("swap ").filter(|_| c.state == "offered")
							&& s.swap(swap)?.is_some_and(|(role, _, _, st)| role == "taker" && st == "accepted")
						{
							s.set_swap(swap, "done", None)?;
						}
						s.set_coin_spent(l, &format!("transfer creating {}", id))?;
					}
				}
				for l in &p.fill_spent {
					if s.coin(l)?.is_some_and(|c| c.state != "spent") {
						s.set_coin_spent(l, &format!("fill creating {}", id))?;
					}
				}
				s.supersede_reopened_nonce_coins(&p.owner_key, &id)?;
				Ok(())
			},
		}
	}

	/// Runs post-commit watchtower deposits and automatic exits for a committed
	/// coin and formats its JSON answer without failing after commit.
	fn finalize_accepted_coin(&mut self, prepared: AcceptedCoin) -> Value {
		let p = match prepared {
			AcceptedCoin::AlreadyHeld { out, .. } => return out,
			AcceptedCoin::Ready(p) => *p,
		};
		let id = p.coin.leaf_id;
		let mut out = json!({"leaf_id": id, "kind": p.kind, "asset": p.asset, "value": p.value,
			"hops": p.hops, "state": p.coin.state, "note": p.coin.note, "from": p.source});
		// A coin of a trade whose checkpoints carry their owners' exit (the
		// taker's side of a swap, a fill's coins) goes to the wallet's
		// watchtowers at once, before the trade shows done.
		if p.coin.state != "spent" && p.deposit_watchtowers {
			out["watchtowers"] = self.deposit_now(std::slice::from_ref(&id));
		}
		if let Some(f) = p.exit_fee {
			out["exit_fee"] = f;
		}
		if let Some(b) = p.board_info {
			out["board"] = b;
		}
		if p.coin.state != "spent" {
			let exited = match p.auto_exit {
				AutoExit::None => false,
				AutoExit::Home | AutoExit::Answer => {
					out["exit"] = self.exit(&id, None).unwrap_or_else(|e| json!({"error": e.to_string(),
						"note": "exit the coin, naming an asset the wallet holds on the chain for the fees (--fee-asset)"}));
					true
				},
				AutoExit::Due => {
					out["exit"] = self.exit(&id, None).unwrap_or_else(|e| json!({"error": e.to_string()}));
					true
				},
				AutoExit::Late { batch_info, sweeping } => {
					out["batch"] = batch_info;
					out["exit"] = self.exit(&id, None).unwrap_or_else(|e| json!({"error": e.to_string(),
						"note": if sweeping {
							"the operator's sweep has cut the coin's path: there is nothing to exit while it stands, and sync looks again"
						} else {
							"exit the coin before its batch expires, naming an asset the wallet holds on the chain for the fees (--fee-asset)"
						}}));
					true
				},
			};
			if exited && let Ok(Some(c)) = self.store.coin(&id) {
				out["state"] = json!(c.state);
			}
		}
		out
	}

	/// A notice the mailbox holds (D61): a coin `pending` for the wallet (a
	/// transfer the operator recorded and has not signed yet) is kept, to
	/// hold the schedule at a day until it comes, once its owner key is the
	/// key the wallet derives from the nonce it names; one `withdrawn` (that
	/// transfer dropped) is let go, with its reason. A pending coin is
	/// counted nowhere and spendable nowhere. What it did, or `None` for a
	/// notice of nothing the wallet waits for.
	fn take_notice(&mut self, m: &Value, now: u32) -> Result<Option<Value>, Error> {
		let n = &m["notice"];
		let leaf = n["leaf_id"].as_str().unwrap_or("").to_string();
		let mut book = self.pending_book()?;
		match m["kind"].as_str() {
			Some("pending") => {
				if self.store.coin(&leaf)?.is_some() {
					return Ok(None);
				}
				// A notice the server posted for a transfer recorded before it
				// posted notices names no nonce: the wallet finds it by the
				// owner key, among the nonces it holds.
				let nonce = match n["owner_nonce"].as_str() {
					Some(h) => unhex32(h)?,
					None => match self.store.nonces()?.into_iter().find(|x| n["owner"].as_str() == Some(&hex(&x.owner_key))) {
						Some(x) => x.nonce,
						None => [0u8; 32],
					},
				};
				let ours = self.store.nonce(&nonce)?.is_some()
					&& n["owner"].as_str() == Some(&hex(&self.keys.leaf_xonly(&nonce)?.serialize()));
				if !ours {
					self.store.refused(&format!("the notice of pending coin {}", leaf), "its owner key is not one the wallet derives from \
						the nonce it names: not a coin of the wallet's")?;
					return Ok(None);
				}
				let hold = now.saturating_add(super::wallet::REQUEST_HOLDS);
				let until = n["until"].as_u64().map(|u| (u.min(u32::MAX as u64) as u32).min(hold)).unwrap_or(hold);
				let v = json!({"leaf_id": leaf, "transfer_id": n["transfer_id"], "asset": n["asset"], "value": n["value"], "owner": n["owner"],
					"seen_at": now, "until": until});
				book.insert(leaf, v.clone());
				self.set_pending_book(&book)?;
				Ok(Some(v))
			},
			Some("withdrawn") => {
				if book.remove(&leaf).is_none() {
					return Ok(None);
				}
				self.set_pending_book(&book)?;
				let why = n["reason"].as_str().unwrap_or("no reason given");
				self.store.refused(&format!("pending coin {}", leaf), &format!("withdrawn: the operator dropped its transfer {} ({})",
					n["transfer_id"].as_str().unwrap_or(""), why))?;
				Ok(Some(json!({"leaf_id": leaf, "transfer_id": n["transfer_id"], "reason": why})))
			},
			_ => Ok(None),
		}
	}

	/// D69: every coin pending for the wallet, checked with the server: a
	/// notice is the operator's statement, not a payment, and holds the
	/// wallet only while the server shows its transfer recorded, or
	/// co-signed, with that coin among its outputs, of the owner key, asset
	/// and value the notice named (`transfer_status`). One it does not show
	/// so is dropped, with a note, and holds nothing: a transfer unknown or
	/// dropped, or another coin. A co-signed transfer is never withdrawn: its
	/// coin comes by the mailbox, where it may wait for its keepers'
	/// acknowledgements or a retry, so its notice stays until the coin comes,
	/// whatever the last read of the mailbox found (the operator may co-sign
	/// it, and post its coin, after that read and before this check). A
	/// notice whose coin the wallet holds (it came, by the mailbox or any
	/// other way), or whose time to complete has passed (`until`, at median
	/// time `now`), is pending no more: it leaves the book without a
	/// question. One the server shows recorded or co-signed once and then
	/// does not answer for stays until it answers. Returns those dropped.
	fn check_pending(&mut self, now: u32) -> Result<Vec<Value>, Error> {
		let mut book = self.pending_book()?;
		let retry: BTreeSet<String> = self.store.kept_for_retry()?.into_iter().map(|(l, _, _)| l).collect();
		let mut dropped = vec![];
		let mut changed = false;
		for (leaf, v) in book.clone() {
			if self.store.coin(&leaf)?.is_some() || v["until"].as_u64().is_some_and(|u| now as u64 >= u) {
				book.remove(&leaf);
				changed = true;
				continue;
			}
			let tid = v["transfer_id"].as_str().unwrap_or("").to_string();
			let st = self.server.post("transfer_status", &json!({"transfer_id": tid, "leaf_id": leaf}));
			let why = match &st {
				Ok(st) if st["state"] == "recorded" || st["state"] == "signed" => {
					let o = &st["output"];
					let same = o["leaf_id"].as_str() == Some(leaf.as_str()) && o["asset"] == v["asset"] && o["value"] == v["value"]
						&& (v["owner"].is_null() || o["owner"] == v["owner"]);
					if same {
						if v["checked_at"].is_null() {
							let mut w = v.clone();
							w["checked_at"] = json!(now);
							book.insert(leaf.clone(), w);
							changed = true;
						}
						continue;
					}
					// The coin of a co-signed transfer, kept for a retry, is
					// in hand already.
					if st["state"] == "signed" && retry.contains(&leaf) {
						continue;
					}
					let shown = if st["state"] == "signed" { "co-signed" } else { "recorded" };
					format!("the server shows transfer {} {}, and not with this coin of the owner key, asset and value the notice named",
						tid, shown)
				},
				Ok(st) => format!("the server does not show its transfer {} recorded (it says {})", tid, st["state"]),
				// Shown recorded or co-signed before: asked again at the next
				// sync.
				Err(Error::Unreachable(_)) if !v["checked_at"].is_null() => continue,
				Err(e) => format!("the server does not show its transfer {} recorded ({})", tid, e),
			};
			book.remove(&leaf);
			changed = true;
			let note = format!("dropped: {}; a notice is the operator's statement, not a payment, and holds the wallet only while its \
				transfer stands recorded or co-signed with that coin", why);
			self.store.refused(&format!("the notice of pending coin {}", leaf), &note)?;
			dropped.push(json!({"leaf_id": leaf, "transfer_id": tid, "reason": note}));
		}
		if changed {
			self.set_pending_book(&book)?;
		}
		Ok(dropped)
	}

	/// The coins pending for the wallet, by leaf id, as the mailbox's notices
	/// named them (D61).
	pub(crate) fn pending_book(&self) -> Result<BTreeMap<String, Value>, Error> {
		Ok(self.store.meta(super::wallet::PENDING_COINS)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default())
	}

	fn set_pending_book(&self, book: &BTreeMap<String, Value>) -> Result<(), Error> {
		self.store.set_meta(super::wallet::PENDING_COINS, &serde_json::to_string(book).expect("a map"))
	}

	/// The coin `leaf` came, or was refused for good: it is pending no more.
	fn pending_ended(&self, leaf: &str) -> Result<(), Error> {
		let mut book = self.pending_book()?;
		if book.remove(leaf).is_some() {
			self.set_pending_book(&book)?;
		}
		Ok(())
	}

	/// The coins pending for the wallet now: each still to come (not held,
	/// not withdrawn) and before the median time from which its transfer can
	/// no longer complete.
	pub(crate) fn pending_coins(&self, now: u32) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		for (leaf, v) in self.pending_book()? {
			if self.store.coin(&leaf)?.is_some() || v["until"].as_u64().is_some_and(|u| now as u64 >= u) {
				continue;
			}
			out.push(v);
		}
		Ok(out)
	}

	/// Reads the wallet's mailbox, and the mailbox of every key of a receive
	/// request still waiting, and validates every coin in them. Each coin is
	/// kept or refused with its reason; one refused for a passing reason
	/// (what it rests on not on the chain now, the node or the server not
	/// answering) is kept aside and checked again on every read until it is
	/// kept or refused for good. A notice of a coin pending for the wallet,
	/// or withdrawn, is taken as [`Self::take_notice`] says: the coins still
	/// pending are listed (`pending`), counted nowhere, those withdrawn in
	/// this read with their reasons (`withdrawn`), and those whose transfer
	/// the server no longer shows recorded or co-signed, dropped (`dropped`,
	/// [`Self::check_pending`]). A pending coin is the operator's statement,
	/// not a payment: it is announced by the operator, never counted or
	/// spent, and holds the wallet only while its transfer stands recorded,
	/// or co-signed until the coin comes.
	/// The cursor of a
	/// mailbox never moves back: a message at or before it is not read
	/// again, a page with nothing past it ends the read, and one read takes
	/// at most [`super::client::MAILBOX_PAGES`] pages of a key, each with a
	/// note (`note`). The cursor moves past all of them but one
	/// whose head of the operator's signer's record comes without the
	/// acknowledgements of the keepers the wallet pinned: that coin is not
	/// taken, and its message is read again on the next read.
	pub fn mailbox(&mut self) -> Result<Value, Error> {
		Ok(self.mailbox_checked()?.0)
	}

	/// Like [`Self::mailbox`], bounding the historical re-read behind the
	/// cursor to `reread_ms` milliseconds when given (used by sliced `sync`).
	pub(crate) fn mailbox_within(&mut self, reread_ms: Option<u64>) -> Result<Value, Error> {
		Ok(self.mailbox_checked_within(reread_ms)?.0)
	}

	/// Like [`Self::mailbox`], also returning whether the mailbox read was
	/// complete: no coin waiting on keeper acknowledgements or transient
	/// validation retry (including any previously kept for retry), no
	/// `MAILBOX_PAGES` truncation or backward-cursor abort, and no unfinished
	/// re-read behind the cursor.
	fn mailbox_checked(&mut self) -> Result<(Value, bool), Error> {
		self.mailbox_checked_within(None)
	}

	fn mailbox_checked_within(&mut self, reread_ms: Option<u64>) -> Result<(Value, bool), Error> {
		let witness = self.witness()?;
		// After a stop, the mailbox and the coins kept for a retry are still
		// read, each coin checked as ever and taken on the chain at once: the
		// operator co-signs nothing more, so exiting is its holder's only
		// chance, and refusing it would gain nothing.
		let home = self.rolled_back()?;
		let mut keys = vec![self.keys.mailbox()?];
		for n in self.store.nonces()? {
			if n.purpose == "receive" && n.state == "pending" {
				keys.push(self.keys.leaf(&n.nonce)?);
			}
		}
		let mut accepted = vec![];
		let mut refused = vec![];
		let mut waiting = vec![];
		// Coins read again that the wallet holds already (the messages after
		// one that waits are read again with it): never reported as taken.
		let mut held = vec![];
		// Coins under a nonce another store of the mnemonic drew, with the
		// reason this store's own checks gave: asked of the operator by id
		// and taken as a catch-up takes them ([`Self::take_elsewhere`]).
		let mut elsewhere: Vec<(String, String)> = vec![];
		for (leaf, bytes, head) in self.store.kept_for_retry()? {
			let head_v: Value = head.as_deref().and_then(|h| serde_json::from_str(h).ok()).unwrap_or(Value::Null);
			if let (Err(why), None) = (self.held_outside(&head_v), &home) {
				self.store.keep_for_retry(&leaf, &bytes, &why, None)?;
				waiting.push(json!({"leaf_id": leaf, "reason": why}));
				continue;
			}
			match self.accept_coin_as(&bytes, &leaf, "mailbox", home.is_some()) {
				Ok(v) => {
					self.store.drop_retry(&leaf)?;
					self.pending_ended(&leaf)?;
					let head: Value = head.as_deref().and_then(|h| serde_json::from_str(h).ok()).unwrap_or(Value::Null);
					if let Err(e) = self.keep_coin_head(&leaf, &head) {
						self.store.refused(&format!("the head of mailbox coin {}", leaf), &e.to_string())?;
					}
					if v["already_held"].is_null() { accepted.push(v) } else { held.push(v) }
				},
				Err(e) if passing(&e) => {
					self.store.keep_for_retry(&leaf, &bytes, &e.to_string(), None)?;
					waiting.push(json!({"leaf_id": leaf, "reason": e.to_string()}));
				},
				Err(e) if self.another_stores_coin(&bytes) => {
					self.store.drop_retry(&leaf)?;
					self.pending_ended(&leaf)?;
					elsewhere.push((leaf, e.to_string()));
				},
				Err(e) => {
					self.store.drop_retry(&leaf)?;
					self.pending_ended(&leaf)?;
					self.store.refused(&format!("mailbox coin {}", leaf), &e.to_string())?;
					refused.push(json!({"leaf_id": leaf, "reason": e.to_string()}));
				},
			}
		}
		let now = self.now()?.to_consensus_u32();
		let mut withdrawn = vec![];
		let mut notes: Vec<String> = vec![];
		let read_complete = {
			let mut taken = Taken { accepted: &mut accepted, refused: &mut refused, waiting: &mut waiting, held: &mut held,
				withdrawn: &mut withdrawn, elsewhere: &mut elsewhere };
			self.read_mailboxes(&keys, now, home.is_some(), &mut taken, &mut notes)?
		};
		let reread_deadline = reread_ms.map(|ms| web_time::Instant::now() + std::time::Duration::from_millis(ms));
		let reread_complete = self.reread_mailbox(home.is_some(), reread_deadline, &mut accepted, &mut waiting, &mut notes)?;
		let from_other_stores = self.take_elsewhere(elsewhere, &mut accepted, &mut refused, &mut notes)?;
		let complete = read_complete && reread_complete && waiting.is_empty() && self.store.kept_for_retry()?.is_empty();
		let mut out = json!({"accepted": accepted, "refused": refused, "waiting": waiting});
		if let Some(v) = from_other_stores {
			out["from_other_stores"] = v;
		}
		// A coin paid out of round while the operator's bond does not stand,
		// or does not cover it, is the wallet's still: sync refreshes it at
		// once.
		if !accepted.is_empty() {
			let uncovered = self.uncovered()?;
			if !uncovered.is_empty() {
				out["uncovered"] = json!(uncovered);
				notes.push("the operator's bond does not cover the coins in uncovered: sync asks for their refresh at once".into());
			}
		}
		if !held.is_empty() {
			out["already_held"] = json!(held);
		}
		// D69: a notice holds only while the server shows its transfer
		// recorded, or co-signed until its coin comes, asked when the wallet
		// reads it and at every sync after. Never by what this read found: the
		// operator may co-sign the transfer, and post its coin, after it.
		let dropped = self.check_pending(now)?;
		if !dropped.is_empty() {
			out["dropped"] = json!(dropped);
		}
		let pending = self.pending_coins(now)?;
		if !pending.is_empty() {
			out["pending"] = json!(pending);
		}
		if !withdrawn.is_empty() {
			out["withdrawn"] = json!(withdrawn);
		}
		if !notes.is_empty() {
			out["note"] = json!(notes.join("; "));
		}
		if let Some((at, why)) = home {
			out["witness"] = witness;
			out["note"] = json!(format!("the operator's signer's record was rolled back past entry {} ({}): the operator co-signs \
				nothing more, so the wallet takes every coin it is sent on the chain at once", at, why));
		}
		Ok((out, complete))
	}

	/// Reads the mailbox of each of `keys` on from its cursor, taking each
	/// message as [`Self::take_message`] does, until a page holds nothing
	/// past what the wallet has read. The keys are read together: a server
	/// that publishes `mailbox_reads` in its `info` serves many keys in one
	/// request, under one challenge, so a read costs a few requests however
	/// many receive requests wait; one without it is read key by key
	/// (`mailbox_read`). Every key is read to its end on every read, as each
	/// was read alone, and a key the server leaves out of an answer is asked
	/// for again.
	///
	/// Each key is read on from a position of the read's own (`pos`); the
	/// cursor the store keeps moves with it only up to the first coin that
	/// waits for its keepers' acknowledgements, and stays before it from
	/// then on. So whatever ends the read (an error in any later request, a
	/// closed tab, a killed app), what the store holds is already where the
	/// next read starts: at the waiting coin, never past it.
	fn read_mailboxes(&mut self, keys: &[elements::secp256k1_zkp::Keypair], now: u32, home: bool, taken: &mut Taken<'_>,
		notes: &mut Vec<String>) -> Result<bool, Error>
	{
		struct KeyRead {
			k: [u8; 32],
			pos: i64,
			held_back: bool,
			pages: usize,
		}
		let mut reads = vec![];
		for key in keys {
			let k = key.x_only_public_key().0.serialize();
			reads.push(KeyRead { k, pos: self.store.cursor(&k)?, held_back: false, pages: 0 });
		}
		let info = self.server.info().unwrap_or(Value::Null);
		let fit = info["max_request_bytes"].as_u64().unwrap_or(0).saturating_sub(1024) / super::client::MAILBOX_READ_BYTES;
		let batch = info["mailbox_reads"].as_u64().unwrap_or(0).min(fit) as usize;
		let mut challenge: Option<([u8; 32], web_time::Instant, u64)> = None;
		let mut todo: Vec<usize> = (0..reads.len()).collect();
		let mut complete = true;
		while !todo.is_empty() {
			let mut asks = vec![];
			for i in todo {
				if reads[i].pages >= super::client::MAILBOX_PAGES {
					complete = false;
					notes.push(format!("the mailbox of key {} holds more than {} pages after what the wallet has read: the rest is read by \
						the next sync", hex(&reads[i].k), super::client::MAILBOX_PAGES));
					continue;
				}
				asks.push((i, reads[i].pos));
			}
			todo = vec![];
			for chunk in asks.chunks(batch.max(1)) {
				// D67: an exit step whose date comes while the operator serves
				// page after page is taken at once.
				self.exits_meanwhile();
				let pages: Vec<(usize, Vec<Value>)> = if batch == 0 {
					let (i, after) = chunk[0];
					let v = self.server.mailbox_read(&keys[i], &self.genesis, after, 100)?;
					vec![(0, v["messages"].as_array().cloned().unwrap_or_default())]
				} else {
					// One challenge serves the batches of a read while it is
					// well within its lifetime.
					let fresh = challenge.as_ref().is_some_and(|(_, at, ttl)| at.elapsed().as_secs().saturating_mul(2) < *ttl);
					if !fresh {
						let (c, ttl) = self.server.challenge()?;
						challenge = Some((c, web_time::Instant::now(), ttl));
					}
					let c = challenge.as_ref().expect("a challenge").0;
					let ask: Vec<(&elements::secp256k1_zkp::Keypair, i64)> = chunk.iter().map(|(i, after)| (&keys[*i], *after)).collect();
					let pages = self.server.mailbox_reads(&ask, &self.genesis, &c, 100)?;
					if pages.is_empty() {
						return Err(Error::Unreachable("mailbox_reads: the server answered none of the keys asked".into()));
					}
					pages
				};
				let mut answered = vec![false; chunk.len()];
				for (j, msgs) in pages {
					let (i, after) = chunk[j];
					answered[j] = true;
					reads[i].pages += 1;
					if msgs.is_empty() {
						continue;
					}
					let k = reads[i].k;
					let mut progress = false;
					for m in &msgs {
						let r = &mut reads[i];
						progress |= self.take_message(&k, m, now, home, &mut r.pos, &mut r.held_back, taken)?;
					}
					// A page with nothing past what the wallet has read: the
					// server serves again what was read, and the read of the key
					// ends.
					if !progress {
						complete = false;
						notes.push(format!("the server served the mailbox of key {} from before what the wallet has read (cursor {}) \
							again: the read ends there", hex(&k), after));
						continue;
					}
					todo.push(i);
				}
				// Left out of the answer: asked for again.
				todo.extend(chunk.iter().zip(&answered).filter(|(_, a)| !**a).map(|((i, _), _)| *i));
			}
		}
		Ok(complete)
	}

	/// Takes one message of the mailbox of key `k` (cursor and all): a notice
	/// as [`Self::take_notice`] says, a coin once the head it rests on is held
	/// outside the operator's machine as the wallet requires, each kept,
	/// kept for a retry or refused with its reason. Whether it lay past what
	/// the read had reached (`pos`): one at or before it was read already,
	/// whatever the server serves again, and is passed over. The read moves
	/// on past each message; the store's cursor moves with it until a coin
	/// waits for its keepers' acknowledgements (`held_back`), and from then
	/// on stays before that coin, so the next read takes it up again (the
	/// coins after it the wallet took already are then reported as held,
	/// never again as taken).
	#[allow(clippy::too_many_arguments)]
	fn take_message(&mut self, k: &[u8; 32], m: &Value, now: u32, home: bool, pos: &mut i64, held_back: &mut bool, t: &mut Taken<'_>)
		-> Result<bool, Error>
	{
		let cursor: i64 = m["cursor"].as_str().unwrap_or("0").parse().unwrap_or(0);
		let leaf = m["leaf_id"].as_str().unwrap_or("").to_string();
		// The cursor never moves back.
		if cursor <= (*pos).max(self.store.cursor(k)?) {
			return Ok(false);
		}
		*pos = cursor;
		// A notice of a coin pending or withdrawn (D61).
		if m["kind"].as_str().is_some_and(|k| k != "coin") {
			if let Some(w) = self.take_notice(m, now)? {
				if m["kind"] == "withdrawn" {
					t.withdrawn.push(w);
				}
			}
			if !*held_back {
				self.store.set_cursor(k, cursor)?;
			}
			return Ok(true);
		}
		let bytes = unhex(m["record"].as_str().unwrap_or("")).unwrap_or_default();
		// A coin is taken only once the head it rests on is held outside the
		// operator's machine as the wallet requires; until then it waits,
		// and its message is read again from the server, which hands the
		// head on with what it holds.
		if let (Err(why), false) = (self.held_outside(&m["signer_record"]), home) {
			t.waiting.push(json!({"leaf_id": leaf, "reason": why}));
			*held_back = true;
			return Ok(true);
		}
		match self.accept_coin_as(&bytes, &leaf, "mailbox", home) {
			Ok(v) => {
				self.pending_ended(&leaf)?;
				if let Err(e) = self.keep_coin_head(&leaf, &m["signer_record"]) {
					self.store.refused(&format!("the head of mailbox coin {}", leaf), &e.to_string())?;
				}
				if v["already_held"].is_null() { t.accepted.push(v) } else { t.held.push(v) }
			},
			Err(e) if passing(&e) => {
				let head = (!m["signer_record"].is_null()).then(|| m["signer_record"].to_string());
				self.store.keep_for_retry(&leaf, &bytes, &e.to_string(), head.as_deref())?;
				t.waiting.push(json!({"leaf_id": leaf, "reason": e.to_string()}));
			},
			Err(e) if self.another_stores_coin(&bytes) => {
				self.pending_ended(&leaf)?;
				t.elsewhere.push((leaf, e.to_string()));
			},
			Err(e) => {
				self.pending_ended(&leaf)?;
				self.store.refused(&format!("mailbox coin {}", leaf), &e.to_string())?;
				t.refused.push(json!({"leaf_id": leaf, "reason": e.to_string()}));
			},
		}
		if !*held_back {
			self.store.set_cursor(k, cursor)?;
		}
		Ok(true)
	}

	/// Whether `bytes` is the record of a coin under an owner nonce this
	/// store never drew whose owner key the mnemonic derives from it: a
	/// payment to a receive request another store of the mnemonic handed
	/// out. A coin of another key altogether, or under an owner key this
	/// store already holds, is no such coin.
	pub(crate) fn another_stores_coin(&self, bytes: &[u8]) -> bool {
		let Ok(record) = CoinRecord::from_bytes(bytes) else { return false };
		let (owner, nonce) = owner_of(&record);
		matches!(self.store.nonce(&nonce), Ok(None))
			&& matches!(self.store.nonce_by_owner_key(&owner.serialize()), Ok(None))
			&& self.keys.leaf_xonly(&nonce).is_ok_and(|k| k == owner)
	}

	/// The coins of a mailbox read made under a nonce another store of the
	/// mnemonic drew (`elsewhere`, each with the reason this store's own
	/// checks gave): taken at once, as a catch-up takes them
	/// ([`Self::take_from_other_stores`]), each one held now and counted
	/// reported with the coins accepted (`from`: `another store`); each one
	/// not taken refused with its reason once, with passing failures retried
	/// promptly by catch-up. Leaf ids already tracked in the catch-up's
	/// untaken list or already permanently refused are skipped so a mailbox
	/// cursor pinned behind an unacknowledged message does not re-ask the
	/// operator, repeat refusal logs, or reopen the catch-up gate on every
	/// read. What the take did, for the read's answer.
	fn take_elsewhere(&mut self, elsewhere: Vec<(String, String)>, accepted: &mut Vec<Value>, refused: &mut Vec<Value>,
		notes: &mut Vec<String>) -> Result<Option<Value>, Error>
	{
		if elsewhere.is_empty() {
			return Ok(None);
		}
		let mut dedup: Vec<(String, String)> = vec![];
		let mut seen: BTreeSet<String> = BTreeSet::new();
		for (leaf, reason) in elsewhere {
			if seen.insert(leaf.clone()) {
				dedup.push((leaf, reason));
			}
		}
		let all_ids: Vec<String> = dedup.iter().map(|(l, _)| l.clone()).collect();
		let tracked = self.by_id_tracked(&all_ids)?;
		let fresh: Vec<(String, String)> = dedup.into_iter().filter(|(l, _)| !tracked.contains(l)).collect();
		if fresh.is_empty() {
			return Ok(None);
		}
		let ids: Vec<String> = fresh.iter().map(|(l, _)| l.clone()).collect();
		let (taken, why) = match self.take_from_other_stores(&ids) {
			Ok(Some(v)) => (v, None),
			Ok(None) => (Value::Null, Some("the operator reads no leaves by id: the next sync catches up at once".to_string())),
			Err(e) => (json!({"error": e.to_string()}), Some(format!("asking the operator for it failed ({}): the next sync retries", e))),
		};
		let untaken_set: BTreeSet<&str> = taken["untaken"].as_array().into_iter().flatten()
			.filter_map(|v| v.as_str()).collect();
		let mut not_taken_why: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
		for nt in taken["not_taken"].as_array().into_iter().flatten() {
			if let (Some(id), Some(w)) = (nt["leaf_id"].as_str(), nt["why"].as_str()) {
				not_taken_why.entry(id).or_insert(w);
			}
		}
		for (leaf, reason) in fresh {
			match self.store.coin(&leaf)? {
				Some(c) if matches!(c.state.as_str(), "live" | "pending") || c.state == super::lock::LOCK_IN => {
					accepted.push(json!({"leaf_id": leaf, "kind": c.kind, "asset": c.asset, "value": c.value.to_string(), "state": c.state,
						"note": c.note, "from": "another store"}));
				},
				// Taken and given up at once: another store of the mnemonic
				// spent it already. Counted nowhere.
				Some(_) => {},
				None => {
					let reason = match &why {
						Some(w) => format!("{}; {}", reason, w),
						None if !untaken_set.contains(leaf.as_str()) => match not_taken_why.get(leaf.as_str()) {
							Some(perm) => format!("{}; {}", reason, perm),
							None => format!("{}; another store of the mnemonic drew it, and the coin was refused", reason),
						},
						None => match not_taken_why.get(leaf.as_str()) {
							Some(pass) => format!("{}; {}; retried at the next sync", reason, pass),
							None => format!("{}; another store of the mnemonic drew it, and the operator serves no coin of it this store can take \
								yet: the next sync retries", reason),
						},
					};
					self.store.refused(&format!("mailbox coin {}", leaf), &reason)?;
					refused.push(json!({"leaf_id": leaf, "reason": reason}));
				},
			}
		}
		if let Some(w) = why {
			notes.push(format!("coins paid to receive requests another store of the mnemonic handed out: {}", w));
		}
		Ok((!taken.is_null()).then_some(taken))
	}

	/// Reads every mailbox of the wallet again from its start, once for each
	/// set of record formats the wallet reads ([`arca_covenant::RECORD_FORMATS`]):
	/// a coin an earlier build refused, its record of a format that build
	/// did not read, lies behind the cursor, which never moves back, and is
	/// taken now. The re-read keeps a cursor of its own for each key and
	/// stops at the message the wallet had read to when it began; it reads
	/// at most [`REREAD_PAGES`] pages in a sync and goes on at the next, so a
	/// sync stays as short as ever and the wallet stays usable throughout.
	/// It passes over notices and every coin the wallet holds or held, takes
	/// each other coin as the read does, keeps one it cannot take yet for a
	/// retry, and records no refusal again. A wallet whose cursors are all at
	/// the start has nothing behind them, and is done at once.
	fn reread_mailbox(&mut self, home: bool, deadline: Option<web_time::Instant>, accepted: &mut Vec<Value>, waiting: &mut Vec<Value>,
		notes: &mut Vec<String>) -> Result<bool, Error>
	{
		let formats = arca_covenant::RECORD_FORMATS.join(" ");
		let mut state: Value = self.store.meta(MAILBOX_REREAD)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or(Value::Null);
		let mut keys = vec![self.keys.mailbox()?];
		for n in self.store.nonces()? {
			if n.purpose == "receive" {
				keys.push(self.keys.leaf(&n.nonce)?);
			}
		}
		if state["formats"] != formats.as_str() {
			let mut left = serde_json::Map::new();
			for key in &keys {
				let k = key.x_only_public_key().0.serialize();
				let until = self.store.cursor(&k)?;
				if until > 0 {
					left.insert(hex(&k), json!({"after": 0, "until": until}));
				}
			}
			state = json!({"formats": formats, "keys": left, "found": 0});
			self.store.set_meta(MAILBOX_REREAD, &state.to_string())?;
		}
		if state["keys"].as_object().is_none_or(|k| k.is_empty()) {
			return Ok(true);
		}
		let mut pages = 0;
		let mut found = state["found"].as_u64().unwrap_or(0);
		let mut budget_hit = false;
		for key in keys {
			if budget_hit || pages >= REREAD_PAGES {
				break;
			}
			let k = hex(&key.x_only_public_key().0.serialize());
			let Some(at) = state["keys"].get(&k).cloned() else { continue };
			let mut after = at["after"].as_i64().unwrap_or(0);
			let until = at["until"].as_i64().unwrap_or(0);
			let mut done = false;
			while !done && !budget_hit && pages < REREAD_PAGES {
				if pages > 0 && deadline.is_some_and(|d| web_time::Instant::now() >= d) {
					budget_hit = true;
					break;
				}
				// D67: an exit step whose date comes while re-reading page
				// after page is taken at once.
				self.exits_meanwhile();
				pages += 1;
				let v = self.server.mailbox_read(&key, &self.genesis, after, 100)?;
				let msgs = v["messages"].as_array().cloned().unwrap_or_default();
				done = msgs.is_empty();
				let mut progress = false;
				for m in &msgs {
					if after >= until {
						done = true;
						break;
					}
					let cursor: i64 = m["cursor"].as_str().unwrap_or("0").parse().unwrap_or(0);
					// Past where the wallet had read when the re-read began:
					// the re-read of this key is over (the read itself takes
					// what follows).
					if cursor > until {
						done = true;
						break;
					}
					// Messages at or before `after` were re-read already: skip
					// them, matching forward `read_mailboxes`, and flag a replay
					// only if the whole page makes no forward progress.
					if cursor <= after {
						continue;
					}
					let leaf = m["leaf_id"].as_str().unwrap_or("").to_string();
					// Local-only skips drain the already-fetched page without
					// breaking on `deadline`, avoiding re-fetching the remaining
					// messages on the next pass when RTT exceeds remaining budget.
					if m["kind"].as_str().is_some_and(|k| k != "coin")
						|| self.store.coin(&leaf)?.is_some()
						|| self.store.pruned_leaf(&leaf)?
					{
						progress = true;
						after = cursor;
						continue;
					}
					// Before doing networked coin assessment, stop if this page
					// already made forward progress and the slice budget elapsed.
					if progress && deadline.is_some_and(|d| web_time::Instant::now() >= d) {
						budget_hit = true;
						break;
					}
					progress = true;
					after = cursor;
					let bytes = unhex(m["record"].as_str().unwrap_or("")).unwrap_or_default();
					let head = (!m["signer_record"].is_null()).then(|| m["signer_record"].to_string());
					if let (Err(why), false) = (self.held_outside(&m["signer_record"]), home) {
						self.store.keep_for_retry(&leaf, &bytes, &why, head.as_deref())?;
						waiting.push(json!({"leaf_id": leaf, "reason": why}));
						if deadline.is_some_and(|d| web_time::Instant::now() >= d) {
							budget_hit = true;
							break;
						}
						continue;
					}
					match self.accept_coin_as(&bytes, &leaf, "mailbox", home) {
						Ok(v) => {
							self.pending_ended(&leaf)?;
							if let Err(e) = self.keep_coin_head(&leaf, &m["signer_record"]) {
								self.store.refused(&format!("the head of mailbox coin {}", leaf), &e.to_string())?;
							}
							if v["already_held"].is_null() {
								found += 1;
								accepted.push(v);
							}
						},
						Err(e) if passing(&e) => {
							self.store.keep_for_retry(&leaf, &bytes, &e.to_string(), head.as_deref())?;
							waiting.push(json!({"leaf_id": leaf, "reason": e.to_string()}));
						},
						// Refused when it was first read, and refused again.
						Err(_) => {},
					}
					if deadline.is_some_and(|d| web_time::Instant::now() >= d) {
						budget_hit = true;
						break;
					}
				}
				done = done || after >= until;
				let replayed = !done && !msgs.is_empty() && !progress;
				if replayed {
					notes.push(format!("the server served the mailbox of key {} from before what the wallet has re-read (cursor {}) \
						again: the re-read ends there", k, after));
				}
				state["found"] = json!(found);
				if done {
					state["keys"].as_object_mut().expect("an object").remove(&k);
				} else {
					state["keys"][&k] = json!({"after": after, "until": until});
				}
				self.store.set_meta(MAILBOX_REREAD, &state.to_string())?;
				if replayed {
					break;
				}
			}
		}
		let complete = state["keys"].as_object().is_none_or(|k| k.is_empty());
		if !complete {
			notes.push("the wallet is reading its mailbox again from the start, once, for coins an earlier version could not read: the \
				next sync reads on".into());
		} else if found > 0 {
			notes.push(format!("the wallet read its mailbox again from the start, once, and took {} coin(s) an earlier version could not \
				read", found));
		}
		Ok(complete)
	}

	// -----------------------------------------------------------------------
	// The swap
	// -----------------------------------------------------------------------

	/// Offers `give` of `give_asset` for `want` of `want_asset`, in one
	/// reassignment both wallets sign: the offer names the maker's coins (their
	/// records, so the taker can check them), what each checkpoint keeps, the
	/// leaf the maker wants and its change. The maker pays the reassignment's
	/// margin, in the asset it gives; the coins are held back until the swap
	/// completes or is cancelled.
	pub fn swap_offer(&mut self, give_asset: AssetId, give: u64, want_asset: AssetId, want: u64) -> Result<Value, Error> {
		if give_asset == want_asset {
			return Err(Error::Refused("a swap exchanges two assets".into()));
		}
		let info = self.server_info()?;
		// The coin the swap pays this wallet comes out of round.
		self.bond_gate(Some((want_asset, want)))?;
		let min_give = Self::min_leaf(&info, give_asset)?;
		let min_want = Self::min_leaf(&info, want_asset)?;
		if give < min_give || want < min_want {
			return Err(Error::Refused("each side of a swap is at least the operator's smallest leaf in its asset".into()));
		}
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		if !Self::checkpoint_exit_offered(&info) {
			self.exit_required("the operator does not offer it (info.checkpoint_exit)")?;
		}
		// The taker is not known yet: a leaf it parses is landing-2 only once
		// every client reads it. Size with a probe first so no nonces are
		// persisted if the offer is refused before it is stored.
		let want_probe = self.leaf_traded_probe(&info, want_asset, want, false)?;
		// The taker's leaf of `give`, and its change, are not known yet: size
		// with probes of the same shape.
		let probe = |a: AssetId| ExplicitOutput::new(a, 1, leaf_probe());
		let others = vec![
			ExplicitOutput::new(want_asset, want, want_probe.policy(self.operator, self.genesis).script_pubkey()),
			probe(give_asset),
			probe(want_asset),
		];
		// The taker is not known yet, so the coins are chosen as ever (coins
		// already at risk first, D93: [`fit_order`]). An older taker's library reads
		// no coin record of the newer format and refuses such an offer when
		// it reads it, before signing anything: it never holds a coin it
		// cannot read.
		let priced = self.trade_coins(&info, give_asset, give, &others, true, min_give, 1, Reads::ALL)?;
		// The wallet's own coins are what the switch protects first: checked
		// before a coin is shaped for the offer.
		if let Some(i) = priced.mine.iter().find(|i| !i.coin.exit_allowed()) {
			self.exit_required(&format!("coin {} it would give cannot have it (its kind of leaf takes no checkpoint exit)", i.coin.id))?;
		}
		let made = self.shape_for_trade(&info, give_asset, priced, give, &others, true, min_give, 1, Reads::ALL, 0)?;
		let shaped = made.shaped();
		let TradeCoins { mine: inputs, margin, change, .. } = made;
		if let Some(i) = inputs.iter().find(|i| !i.coin.exit_allowed()) {
			self.exit_required(&format!("coin {} it would give cannot have it (its kind of leaf takes no checkpoint exit)", i.coin.id))?;
		}
		let want_leaf = self.own_leaf_traded("swap", &info, want_asset, want, false)?;
		let wanted = Out { payer_mailbox: None, asset: want_asset, value: want, leaf: want_leaf, mailbox, until: None };
		let mut outs = vec![wanted];
		if change > 0 {
			outs.push(Out { payer_mailbox: None, asset: give_asset, value: change, leaf: self.own_leaf_traded("change", &info, give_asset, change, false)?, mailbox,
				until: None });
		}
		let mut offer = json!({
			"kind": OFFER_KIND.name, "genesis_hash": self.genesis.genesis_hash().to_string(), "operator": self.operator.to_string(),
			"give": {"asset": give_asset.to_string(), "value": give.to_string()},
			"want": {"asset": want_asset.to_string(), "value": want.to_string()},
			"margin": margin.to_string(),
			"inputs": inputs.iter().map(|i| json!({"leaf_id": i.coin.id.to_string(), "record": hex(&i.row.record),
				"checkpoint_value": i.checkpoint_value.to_string()})).collect::<Vec<_>>(),
			"outputs": outs.iter().map(Out::for_wallet).collect::<Vec<_>>(),
		});
		// The maker reads the record format of checkpoints with their
		// owners' exit, and the operator co-signs them: a taker that reads it
		// too signs the swap so. One that does not ignores the field, signs
		// the swap without them, and the maker completes it so.
		if Self::checkpoint_exit_offered(&info) {
			offer["checkpoint_exit"] = json!(true);
		}
		offer["reads"] = json!(arca_covenant::RECORD_FORMATS);
		let id = hex(&sha256::Hash::hash(offer.to_string().as_bytes()).to_byte_array());
		self.store.atomically(|s| {
			s.put_swap(&id, "maker", &offer.to_string())?;
			for i in &inputs {
				s.set_coin_state(&i.row.leaf_id, "offered", &format!("swap {}", id))?;
			}
			Ok(())
		})?;
		Ok(json!({"swap": id, "offer": encode(&self.spelling.offer, &offer), "details": offer, "gives": offer["give"], "gets": offer["want"],
			"pays": Self::maker_pays(give_asset, margin, &inputs, shaped)}))
	}

	/// Whether the party whose offer, acceptance or receive request is `v`
	/// reads the coin record format a checkpoint with its owner's exit makes
	/// (`coin-2`): it names that format among those it reads (`reads`), or
	/// asks for the exit. A party that says neither is an older build: no
	/// record of that format is handed to it.
	pub(crate) fn reads_exit_format(v: &Value) -> bool {
		v["checkpoint_exit"] == json!(true)
			|| v["reads"].as_array().is_some_and(|r| r.iter().any(|f| f.as_str() == Some(EXIT_RECORD_FORMAT)))
	}

	/// Refuses, before anything is signed, a trade without checkpoints with
	/// their owners' exit when the wallet requires them
	/// ([`Wallet::require_checkpoint_exit`]); `why` says what is missing.
	pub(crate) fn exit_required(&self, why: &str) -> Result<(), Error> {
		if self.requires_checkpoint_exit() {
			return Err(Error::Refused(format!("this wallet trades only when every checkpoint of the trade has its owner's exit \
				(require-checkpoint-exit), and {}: nothing was signed", why)));
		}
		Ok(())
	}

	/// Whether a swap or a fill may move its coins into checkpoints with
	/// their owners' exit ([`arca_covenant::checkpoint`]): when the operator
	/// co-signs them (`info.checkpoint_exit`). This library reads the record
	/// format they make (`coin-2`); the other party says it does by asking
	/// (an offer's `checkpoint_exit`) or by signing so (an acceptance's).
	pub(crate) fn checkpoint_exit_offered(info: &Value) -> bool {
		info["checkpoint_exit"] == json!(true)
	}

	/// The coins a trade gives, as its acceptance gives them, with nothing
	/// moved: those [`Self::choose`] takes; or, while the wallet sets an
	/// instant limit and they leave change, the one coin of exactly what the
	/// trade gives that the wallet pays itself first, out of round, the rest
	/// as change ([`Self::shape_for_trade`]), so no change of the wallet's
	/// rides in the trade. That coin is priced before it is made, as the
	/// payment makes it: its leaf, the sweep of the batch its first coin
	/// descends from, its dates and its depth, so its checkpoint's margin
	/// and every margin the trade leaves with it are those the acceptance
	/// computes after shaping, to the atom; with the payment's own margins
	/// (`cost`), which the trade's terms count (web wallet #706). A quote
	/// shows this, and an acceptance checks what was shown against it before
	/// anything moves. A coin the wallet cannot shape before a round answers
	/// [`Error::SettleFirst`] here, as the trade itself would.
	#[allow(clippy::too_many_arguments)]
	fn trade_coins(&self, info: &Value, asset: AssetId, paid: u64, others: &[ExplicitOutput], pays_margin: bool, min_leaf: u64,
		other_inputs: usize, reads: Reads) -> Result<TradeCoins, Error>
	{
		let shapes = self.own_instant_limit()?.is_some();
		let (mine, margin, change) = match self.choose(info, asset, paid, others, pays_margin, min_leaf, other_inputs, true, reads, Spend::Trade) {
			// What a trade can give while it shapes its coin first is what
			// that payment to itself can make, less the traded coin's margins.
			Err(e @ Error::Short { .. }) if shapes => return Err(self.trade_short(info, asset, paid, others, pays_margin, other_inputs, reads, e)?),
			r => r?,
		};
		if !shapes || change == 0 {
			return Ok(TradeCoins { mine, margin, change, shaping: None });
		}
		let margins = self.margins(info, asset)?;
		let need_of = |coin: &ValidCoin| -> Result<(u64, u64, u64), Error> {
			let m = self.checkpoint_margin(coin, &margins)?;
			let all: Vec<&ValidCoin> = std::iter::repeat(coin).take(1 + other_inputs).collect();
			let r = if pays_margin { self.reassignment_margin(&all, others, &margins)? } else { 0 };
			let need = paid.checked_add(m).and_then(|v| v.checked_add(r)).ok_or_else(|| Error::Refused("a trade above 2^64 atoms".into()))?;
			Ok((need, m, r))
		};
		// The first guess prices the coin as the first coin chosen is; the
		// coin made may differ in its leaf (and so in its margins), and a
		// landing leaf's size in its value: priced again until it holds.
		let first = mine.first().map(|i| i.coin.clone()).ok_or_else(|| Error::Refused("a trade with no coin".into()))?;
		let mut need = need_of(&first)?.0;
		for _ in 0..4 {
			let leaf = self.leaf_traded_probe(info, asset, need, reads.landing_2)?;
			let probe = ExplicitOutput::new(asset, need, leaf.policy(self.operator, self.genesis).script_pubkey());
			let (inputs, left) = match self.shape_inputs(info, asset, need, &probe, reads) {
				// The shape's figures are those of the coin it makes: the
				// trade gives that coin less its own margins.
				Err(Error::Short { asset: a, most, live, message, .. }) => {
					let take = need.saturating_sub(paid);
					return Err(Self::less_short(a, most, live, message, take));
				},
				r => r?,
			};
			let coin = Self::shaped_coin(&inputs, &leaf, asset, need)?;
			let (next, m, r) = need_of(&coin)?;
			if next != need {
				need = next;
				continue;
			}
			let row = CoinRow { expiry: inputs.iter().map(|i| i.row.expiry).min().unwrap_or(u32::MAX), value: need, ..inputs[0].row.clone() };
			let cost = Self::shaping_margins(&inputs, need, left);
			let checkpoint_value = need.checked_sub(m).filter(|v| *v > 0)
				.ok_or_else(|| Error::Refused("the shaped coin does not cover its checkpoint margin".into()))?;
			let input = In { lock: None, row, checkpoint_value, coin };
			return Ok(TradeCoins { mine: vec![input], margin: r, change: 0, shaping: Some(Shaping { need, inputs, change: left, cost }) });
		}
		Err(Error::Refused(format!("the wallet could not price a coin of asset {} holding exactly what this trade gives; it trades from \
			coins a round has shaped, after the next round; nothing moved", asset)))
	}

	/// A trade's [`Error::Short`] while the wallet shapes its coin first: the
	/// payment to itself of a coin of `paid` and the traded coin's margins
	/// (priced on the wallet's largest coin of `asset`, as the shape is), and
	/// that payment's figures less those margins. `e` as it is when the
	/// shape's payment would go.
	#[allow(clippy::too_many_arguments)]
	fn trade_short(&self, info: &Value, asset: AssetId, paid: u64, others: &[ExplicitOutput], pays_margin: bool, other_inputs: usize,
		reads: Reads, e: Error) -> Result<Error, Error>
	{
		let margins = self.margins(info, asset)?;
		let exit_only = self.requires_checkpoint_exit();
		let Some(first) = self.spendable(asset, Spend::Trade)?.into_iter()
			.filter(|c| !exit_only || c.coin.exit_allowed())
			.max_by_key(|c| c.coin.value) else { return Ok(e) };
		let m = self.checkpoint_margin(&first.coin, &margins)?;
		let all: Vec<&ValidCoin> = std::iter::repeat(&first.coin).take(1 + other_inputs).collect();
		let r = if pays_margin { self.reassignment_margin(&all, others, &margins)? } else { 0 };
		let need = paid.saturating_add(m).saturating_add(r);
		let leaf = self.leaf_traded_probe(info, asset, need, reads.landing_2)?;
		let probe = ExplicitOutput::new(asset, need, leaf.policy(self.operator, self.genesis).script_pubkey());
		// An amount the trade gives with no change goes with no shaping (the
		// direct `all`); any other is shaped first, so it goes only within
		// both: the direct selection's ceiling and the shape's, less the
		// traded coin's margins.
		Ok(match (self.shape_inputs(info, asset, need, &probe, reads), e) {
			(Err(Error::Short { most: shape_most, .. }), Error::Short { asset: a, most, all, live, message }) =>
				Error::Short { asset: a, most: most.min(shape_most.saturating_sub(m + r)), all, live, message },
			(_, e) => e,
		})
	}

	/// An [`Error::Short`] of a payment that makes a coin, as the figure of
	/// what that coin then gives: `most` less `take`, its own margins (no
	/// `all`: an amount the shape empties its coins for leaves the trade's
	/// own change); none when nothing is left.
	fn less_short(asset: String, most: u64, live: Option<u64>, message: String, take: u64) -> Error {
		match most.checked_sub(take).filter(|m| *m > 0) {
			Some(m) => Error::Short { asset, most: m, all: None, live, message },
			None => Error::Refused(message),
		}
	}

	/// The coin a payment of the wallet to itself from `inputs` makes at
	/// `leaf` holding `need` of `asset`, as a receiver validates it: the
	/// sweep of its first input's batch, the earliest expiry of its inputs,
	/// one reassignment deeper than the deepest.
	fn shaped_coin(inputs: &[In], leaf: &NewLeaf, asset: AssetId, need: u64) -> Result<ValidCoin, Error> {
		let first = &inputs.first().ok_or_else(|| Error::Refused("a payment with no coin".into()))?.coin;
		Ok(ValidCoin {
			id: first.id, leaf: leaf.policy(first.leaf.operator, first.leaf.chain), asset, value: need, sweep: first.sweep.clone(),
			expiry: inputs.iter().map(|i| i.coin.expiry).min_by_key(|e| e.to_consensus_u32()).unwrap_or(first.expiry),
			hops: 1 + inputs.iter().map(|i| i.coin.hops).max().unwrap_or(0),
			origin: first.origin.clone(),
		})
	}

	/// What [`Self::trade_coins`] priced, made: when the trade gives a coin
	/// shaped first, the wallet pays itself that coin now and chooses again,
	/// and the coin chosen must be the one priced (exactly `need`, no
	/// change, the same margins). Otherwise the payment has moved and the
	/// trade cannot go on the terms shown: refused with
	/// [`Error::Shaped`], which names what the payment cost (shown in those
	/// terms), and the coin made is kept for the same trade, whose next
	/// quote trades from it with nothing to shape. The only call that moves
	/// anything before a trade is signed.
	///
	/// `off` is 0 but in the test of that refusal (the `shape-probe`
	/// feature, [`Self::swap_accept_shaped_off`]): the coin paid is that many
	/// atoms off what was priced, the change the other way.
	#[allow(clippy::too_many_arguments)]
	fn shape_for_trade(&mut self, info: &Value, asset: AssetId, priced: TradeCoins, paid: u64, others: &[ExplicitOutput], pays_margin: bool,
		min_leaf: u64, other_inputs: usize, reads: Reads, off: i64) -> Result<TradeCoins, Error>
	{
		let Some(s) = priced.shaping else { return Ok(priced) };
		self.shape_coin(info, asset, &s, reads, off)?;
		let shaped = |why: String| Error::Shaped { asset: asset.to_string(), fee: s.cost, message: format!("the wallet paid itself a coin of \
			exactly the {} of asset {} this trade gives first, which left {} in margins, counted in the terms shown; {}: ask for the terms \
			again, which trade from that coin with nothing more to pay itself", s.need, asset, s.cost, why) };
		let (mine, margin, change) = self.choose(info, asset, paid, others, pays_margin, min_leaf, other_inputs, true, reads, Spend::Trade)
			.map_err(|e| shaped(format!("the coin made does not pay it now ({})", e)))?;
		let same = change == 0 && margin == priced.margin && mine.len() == 1 && mine[0].coin.value == s.need
			&& mine[0].checkpoint_value == priced.mine[0].checkpoint_value;
		if !same {
			return Err(shaped(format!("the coins it would give now are {} holding {} with {} of change, not the coin priced",
				mine.len(), mine.iter().map(|i| i.coin.value).sum::<u64>(), change)));
		}
		Ok(TradeCoins { mine, margin, change, shaping: Some(s) })
	}

	/// The coins [`Self::shape_coin`] would pay itself a coin of exactly
	/// `need` of `asset` from (into `probe`), and the change. The coin made
	/// is one reassignment deeper than the deepest it comes from, and a
	/// trade tries a coin out of round alone only with room for two more
	/// below the depth limit ([`fit_order`]): coins within three of the
	/// limit shape nothing a trade could give, so the shape waits for a
	/// round that refreshes them ([`Error::SettleFirst`], naming them),
	/// before anything moves rather than paid and then refused.
	fn shape_inputs(&self, info: &Value, asset: AssetId, need: u64, probe: &ExplicitOutput, reads: Reads) -> Result<(Vec<In>, u64), Error> {
		let min = Self::min_leaf(info, asset)?;
		// One coin alone first, in [`shape_order`]: the deepest that still has
		// room, so one lineage is used up and refreshed while the others stay
		// whole ([`Self::refresh_needed`]'s `shape`).
		if let Some(limit) = depth_limit(info) {
			let margins = self.margins(info, asset)?;
			let exit_only = self.requires_checkpoint_exit();
			let mut coins = self.spendable(asset, Spend::Trade)?;
			coins.retain(|c| reads.record(&c.row.record) && (!exit_only || c.coin.exit_allowed()));
			let now = self.now()?.to_consensus_u32();
			let order = shape_order(&coins.iter().map(|c| (c.coin.value, c.row.expiry, c.coin.hops)).collect::<Vec<_>>(), need, limit, now);
			for i in order {
				if let Some((inputs, _margin, change)) = self.pays_alone(&coins[i], &margins, need, std::slice::from_ref(probe), true, min, 0, asset)? {
					return Ok((inputs, change));
				}
			}
		}
		let (inputs, _margin, change) = self.choose(info, asset, need, std::slice::from_ref(probe), true, min, 0, false, reads, Spend::Trade)?;
		if let Some(limit) = depth_limit(info) {
			let deep: Vec<(String, u64)> = inputs.iter().filter(|i| i.coin.hops + 3 > limit).map(|i| (i.row.leaf_id.clone(), i.coin.value)).collect();
			if !deep.is_empty() {
				let held: u64 = deep.iter().map(|(_, v)| *v).sum();
				let coins: Vec<String> = deep.into_iter().map(|(l, _)| l).collect();
				let wait = self.settle_wait(&coins);
				return Err(Error::SettleFirst { asset: asset.to_string(), coins, wait,
					message: format!("the wallet's coins of asset {} that would make a coin of exactly the {} this trade gives hold {} too \
						near the operator's depth limit of reassignments since a round, so the coin made could not be traded: settle them \
						first (settle_first), then ask again; nothing moved", asset, need, held) });
			}
		}
		Ok((inputs, change))
	}

	/// The margins a payment of the wallet to itself leaves: what its coins
	/// `inputs` hold beyond the coin of `need` and the change it makes.
	fn shaping_margins(inputs: &[In], need: u64, change: u64) -> u64 {
		inputs.iter().map(|i| i.coin.value).sum::<u64>().saturating_sub(need).saturating_sub(change)
	}

	/// Pays the wallet itself, out of round, the coin of exactly `s.need` of
	/// `asset` that [`Self::trade_coins`] priced, and the rest as change,
	/// from the coins it priced it from.
	fn shape_coin(&mut self, info: &Value, asset: AssetId, s: &Shaping, reads: Reads, off: i64) -> Result<(), Error> {
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let (need, change) = match (s.need.checked_add_signed(off), s.change.checked_add_signed(-off)) {
			(Some(n), Some(c)) if n > 0 => (n, c),
			_ => return Err(Error::Refused(format!("a coin {} atoms off {} with {} of change cannot be made", off, s.need, s.change))),
		};
		// The coin is given in the trade, so its leaf is one the other side
		// reads.
		let leaf = self.own_leaf_traded("shaped", info, asset, need, reads.landing_2)?;
		let mut outs = vec![Out { payer_mailbox: None, asset, value: need, leaf, mailbox, until: None }];
		if change > 0 {
			outs.push(Out { payer_mailbox: None, asset, value: change, leaf: self.own_leaf_of("change", info, asset, change)?, mailbox, until: None });
		}
		self.transfer_back(&s.inputs, &outs)?;
		Ok(())
	}

	/// What a maker's coins leave for a swap's fees, in the asset it gives:
	/// the reassignment's margin, and the margins of their checkpoints and of
	/// the wallet's payment to itself that shaped its coin first (`shaped`,
	/// also apart as `shapes`).
	fn maker_pays(give_asset: AssetId, margin: u64, inputs: &[In], shaped: u64) -> Value {
		let margins: u64 = inputs.iter().map(|i| i.coin.value - i.checkpoint_value).sum::<u64>() + shaped;
		json!({"asset": give_asset.to_string(), "margin": margin.to_string(), "margins": margins.to_string(), "shapes": shaped.to_string()})
	}

	/// Every swap the wallet offered or accepted: its id, the wallet's role
	/// (`maker` or `taker`), where it stands (`open`, `accepted`, `done`,
	/// `cancelled`), what the wallet gives and gets, and, for an open offer of
	/// the wallet's, the offer's text to hand to a taker again.
	pub fn swaps(&self) -> Result<Value, Error> {
		self.swaps_of(None)
	}

	/// [`Self::swaps`], or with `ids` only those swaps, each read by its id
	/// (one the wallet does not know is left out): a maker follows its few
	/// open offers among the thousands it made, each of whose rows holds its
	/// coins' records.
	pub fn swaps_of(&self, ids: Option<&[String]>) -> Result<Value, Error> {
		self.swaps_listed(ids, false)
	}

	/// [`Self::swaps_of`]; with `open` (when `ids` is `None`), reads only
	/// non-terminal swaps (`state NOT IN ('done', 'cancelled', 'returned')`)
	/// through the `swap_state` index so hot paths skip completed/cancelled
	/// history.
	pub fn swaps_listed(&self, ids: Option<&[String]>, open: bool) -> Result<Value, Error> {
		let rows = match ids {
			None if open => self.store.open_swaps()?,
			None => self.store.swaps()?,
			Some(ids) => {
				let mut rows = vec![];
				for id in ids {
					if let Some((role, offer, _, state)) = self.store.swap(id)? {
						rows.push((id.clone(), role, offer, state));
					}
				}
				rows
			},
		};
		// A swap that can never complete reads `returning` from the moment
		// the wallet knows it and its coin is coming home, with what comes
		// home and when (`return`), and `returned` once the claim is final.
		let mut returns = self.returns_of()?;
		let mut out = vec![];
		let mut seen_ids = BTreeSet::new();
		let emit_swap = |id: String, role: String, offer_json: String, state: String, returns: &mut Vec<Value>, out: &mut Vec<Value>|
			-> Result<(), Error>
		{
			let offer: Value = serde_json::from_str(&offer_json).map_err(|e| Error::Store(e.to_string()))?;
			let (gives, gets) = if role == "maker" { (&offer["give"], &offer["want"]) } else { (&offer["want"], &offer["give"]) };
			let mut v = json!({"swap": id, "role": role, "state": state, "gives": gives, "gets": gets});
			if role == "maker" && state == "open" {
				v["offer"] = json!(encode(&self.spelling.offer, &offer));
			}
			if !returns.is_empty() {
				let accept = self.store.swap(&id)?.and_then(|s| s.2).unwrap_or_default();
				let (mine, rest): (Vec<Value>, Vec<Value>) = std::mem::take(returns).into_iter().partition(|r| {
					let l = r["leaf_id"].as_str().unwrap_or("-");
					offer_json.contains(l) || accept.contains(l)
				});
				*returns = rest;
				if !mine.is_empty() {
					v["state"] = json!(if mine.iter().all(|r| r["state"] == "returned") { "returned" } else { "returning" });
					v["return"] = Self::return_summary(&mine);
				}
			}
			if ids.is_none() && open && matches!(v["state"].as_str(), Some("done" | "cancelled" | "returned")) {
				return Ok(());
			}
			out.push(v);
			Ok(())
		};
		for (id, role, offer_json, state) in rows {
			if ids.is_none() && open {
				seen_ids.insert(id.clone());
			}
			emit_swap(id, role, offer_json, state, &mut returns, &mut out)?;
		}
		// When `open == true`, a multi-coin partial return (where one coin's
		// final claim marked the swap `returned` while another coin is still
		// returning) or an anchor-reorged return can leave a `"returning"`
		// entry unmatched by `open_swaps()`. Look up any terminal swap row
		// referencing that leaf before falling back to `swap: null`.
		if ids.is_none() && open && returns.iter().any(|r| r["state"] != "returned") {
			let returning_leaves: Vec<String> = returns.iter()
				.filter(|r| r["state"] != "returned")
				.filter_map(|r| r["leaf_id"].as_str().map(String::from))
				.collect();
			let mut extra_rows = vec![];
			for leaf_id in returning_leaves {
				for row in self.store.swaps_referencing_leaf_all(&leaf_id)? {
					if seen_ids.insert(row.0.clone()) {
						extra_rows.push(row);
					}
				}
			}
			for (id, role, offer_json, state) in extra_rows {
				emit_swap(id, role, offer_json, state, &mut returns, &mut out)?;
			}
		}
		// Returns of trades the wallet holds no swap of (a wallet restored
		// from its mnemonic, or a fill): each shown on its own.
		if ids.is_none() {
			for r in returns {
				if open && r["state"] == "returned" {
					continue;
				}
				let state = r["state"].clone();
				out.push(json!({"swap": null, "role": null, "state": state, "gives": {"asset": r["asset"], "value": r["value"]}, "gets": null,
					"return": Self::return_summary(std::slice::from_ref(&r))}));
			}
		}
		Ok(Value::Array(out))
	}

	/// A coin offered to the wallet that cannot be kept (`e`, why): when a
	/// coin it rests on was spent elsewhere on the chain, the trade that made
	/// it can never complete, and each coin the wallet gave into that trade
	/// comes home by its checkpoint's own exit ([`Wallet::return_given`]),
	/// however long after the trade the wallet reads it. The coin is then
	/// refused for good, saying so: it is no longer waited for, listed as
	/// pending or counted. Otherwise `e` stands.
	fn unkept_with(&mut self, e: Error, record: &CoinRecord, leaf: &str, txs: &[Transaction]) -> Error {
		if !matches!(record, CoinRecord::Transfer(_) | CoinRecord::Fill(_)) {
			return e;
		}
		let Ok(now) = self.now() else { return e };
		let policy = self.followed_policy(first_expiry(record).unwrap_or(u32::MAX), now);
		let Ok(coin) = self.resolve(record, txs, &policy) else { return e };
		self.dead_trade(e, &coin, record, leaf)
	}

	/// The refusal `e` of coin `coin` (`leaf`), offered to the wallet: when
	/// the trade that made it can never complete (an input of it, or the
	/// order a fill spends, was spent elsewhere on the chain), each coin the
	/// wallet gave into that trade comes home by its checkpoint's own exit
	/// ([`Wallet::return_given`]), and the refusal says so. Otherwise `e`.
	fn dead_trade(&mut self, e: Error, coin: &ValidCoin, record: &CoinRecord, leaf: &str) -> Error {
		// The coin is not kept, so each return keeps its record: the return
		// reads the trade from it.
		let via = record.to_bytes().ok().map(|b| (hex(&b), coin.expiry.to_consensus_u32()));
		if let Err(r) = self.return_given_from(coin, leaf, via) {
			let _ = self.store.refused(&format!("return of the coins given for {}", leaf), &r.to_string());
		}
		let back = self.returning_given(coin).unwrap_or_default();
		if back.is_empty() {
			return e;
		}
		let why = match e { Error::Refused(m) | Error::Short { message: m, .. } => m, other => other.to_string() };
		Error::Refused(format!("{}: the trade that made it can never complete, and the wallet's coin(s) {} given into it come home by \
			their checkpoint's own exit", why, back.join(", ")))
	}

	/// What a returning swap shows of its coins coming home
	/// ([`Wallet::returns_of`]): the asset, the value coming home, the
	/// latest time a claim of them can be made (`claim_from`, a median time,
	/// `claim_from_estimated` while a checkpoint is not in a block yet), and
	/// each coin.
	fn return_summary(items: &[Value]) -> Value {
		let value: u64 = items.iter().filter_map(|r| r["value"].as_str().and_then(|v| v.parse::<u64>().ok())).sum();
		let mut s = json!({"asset": items[0]["asset"], "value": value.to_string(), "coins": items});
		if let Some(t) = items.iter().filter_map(|r| r["claim_from"].as_u64()).max() {
			s["claim_from"] = json!(t);
		}
		if items.iter().any(|r| r["claim_from_estimated"] == true) {
			s["claim_from_estimated"] = json!(true);
		}
		s
	}

	/// Checks an offer's coins as a receiver checks a coin, and their values.
	fn offer_inputs(&self, offer: &Value) -> Result<Vec<In>, Error> {
		let now = self.now()?;
		let mut out = vec![];
		for i in offer["inputs"].as_array().cloned().unwrap_or_default() {
			let bytes = unhex(i["record"].as_str().unwrap_or(""))?;
			let record = CoinRecord::from_bytes(&bytes).map_err(|e| Error::Refused(format!("an offered coin: {}", e)))?;
			let a = self.assess(&record, &self.receipt_policy(now), None)?;
			if a.valid.id.to_string() != i["leaf_id"].as_str().unwrap_or("") {
				return Err(Error::Refused("an offered coin's id is not its record's".into()));
			}
			if !a.all_final() {
				return Err(Error::Refused(format!("an offered coin is not final: {}", a.waiting())));
			}
			a.valid.check_boards(|op| self.chain.unspent(op).unwrap_or(false)).map_err(|e| Error::Refused(e.to_string()))?;
			let cp = amount(&i["checkpoint_value"], "checkpoint_value")?;
			if cp == 0 || cp > a.valid.value {
				return Err(Error::Refused("an offered checkpoint keeps nothing, or more than its coin".into()));
			}
			// Its dates: the earliest first expiry of the batches it rests
			// on, or a board's service expiry, whichever comes first.
			let expiry = self.service_expiry(&record, &a)?;
			let row = CoinRow {
				leaf_id: a.valid.id.to_string(), owner_nonce: owner_of(&record).1, kind: kind_of(&record).into(),
				asset: a.valid.asset.to_string(), value: a.valid.value, record: bytes, salt: a.valid.leaf.salt, state: "theirs".into(),
				note: String::new(), expiry, bases: vec![], spent_by: None,
			};
			out.push(In { lock: None, row, coin: a.valid, checkpoint_value: cp });
		}
		Ok(out)
	}

	/// Takes an offer: checks the maker's coins and that they fund what the
	/// maker gives, adds the wallet's coins of the asset wanted and the leaf it
	/// gets, signs its own inputs over the full output set, and returns the
	/// acceptance for the maker to complete. Every coin the swap makes rests
	/// on every coin it spends, so the coins the wallet gets carry the
	/// earliest dates among them (a batch's first expiry, or a board's
	/// service expiry): they are shown, and the swap is refused when their
	/// exit deadline is less than [`SWAP_DEADLINE_MARGIN`] away, unless
	/// `near_deadline` says to take it anyway.
	pub fn swap_accept(&mut self, offer_text: &str, near_deadline: bool) -> Result<Value, Error> {
		self.swap_accept_shown(offer_text, near_deadline, None)
	}

	/// An offer decoded and checked as [`Wallet::swap_accept`] checks it,
	/// before the wallet adds anything of its own: the chain it names, the
	/// maker's coins, that they keep exactly what the offer gives, its change
	/// and its margin, and that its first output is what it wants.
	fn swap_offer_checked(&self, offer_text: &str) -> Result<OfferChecked, Error> {
		let offer = decode(OFFER_KIND, offer_text, "the offer")?;
		self.check_chain(&offer, "offer")?;
		let id = hex(&sha256::Hash::hash(offer.to_string().as_bytes()).to_byte_array());
		let give_asset = asset_of(&offer["give"]["asset"], "give")?;
		let give = amount(&offer["give"]["value"], "give")?;
		let want_asset = asset_of(&offer["want"]["asset"], "want")?;
		let want = amount(&offer["want"]["value"], "want")?;
		let margin = amount(&offer["margin"], "margin")?;
		let theirs = self.offer_inputs(&offer)?;
		let maker_outs: Vec<Out> = offer["outputs"].as_array().cloned().unwrap_or_default().iter().map(Out::from_json).collect::<Result<_, _>>()?;
		if theirs.is_empty() || theirs.iter().any(|i| i.coin.asset != give_asset) {
			return Err(Error::Refused("the offered coins are not all of the asset offered".into()));
		}
		if maker_outs.first().map(|o| (o.asset, o.value)) != Some((want_asset, want)) {
			return Err(Error::Refused("the offer's first output is not what it says it wants".into()));
		}
		let maker_change: u64 = maker_outs.iter().skip(1).filter(|o| o.asset == give_asset).map(|o| o.value).sum();
		let kept: u64 = theirs.iter().map(|i| i.checkpoint_value).sum();
		if kept != give + maker_change + margin {
			return Err(Error::Refused(format!("the offered coins keep {} of asset {}; the offer gives {}, keeps {} as change \
				and {} as margin", kept, give_asset, give, maker_change, margin)));
		}
		Ok(OfferChecked { offer, id, give_asset, give, want_asset, want, margin, theirs, maker_outs })
	}

	/// What taking an offer would do, with nothing signed, held or stored:
	/// the offer checked as [`Wallet::swap_accept`] checks it; what the wallet
	/// gives and gets; what its own coins leave for the transfer's fees (the
	/// margins of their checkpoints, in the asset it gives) and its change;
	/// the margin the maker pays; and the dates of the coins it would get,
	/// refused as [`Wallet::swap_accept`] refuses them. A program shows this
	/// and hands it to `swap_accept` as `shown`.
	pub fn swap_read(&self, offer_text: &str, near_deadline: bool) -> Result<Value, Error> {
		let _quote = self.quoting();
		let o = self.swap_offer_checked(offer_text)?;
		let info = self.server_info()?;
		self.swap_landing_guard(&info, &o)?;
		let min_want = Self::min_leaf(&info, o.want_asset)?;
		// The leaf the wallet would get is not made here: a probe of its size
		// prices the same margins.
		let mut others: Vec<ExplicitOutput> = o.maker_outs.iter().map(|m| m.explicit(self)).collect();
		others.push(ExplicitOutput::new(o.give_asset, o.give, leaf_probe()));
		others.push(ExplicitOutput::new(o.want_asset, 1, leaf_probe()));
		self.swap_exit_required(&o, &info)?;
		Self::swap_offer_depth(&info, &o)?;
		let reads = Reads::of(&o.offer);
		let trade = self.trade_coins(&info, o.want_asset, o.want, &others, false, min_want, 0, reads)?;
		if let Some(i) = o.theirs.iter().chain(trade.mine.iter()).find(|i| !i.coin.exit_allowed()) {
			self.exit_required(&format!("coin {} of the swap cannot have it (its kind of leaf takes no checkpoint exit)", i.coin.id))?;
		}
		self.quoted(self.swap_priced(&info, &o, &others, &trade, near_deadline).map(|(terms, _)| terms))
	}

	/// What taking offer `o` from the coins `trade` gives
	/// ([`Wallet::trade_coins`]) comes to, checked as the acceptance checks
	/// it before anything is signed: the terms shown ([`Self::swap_terms`]),
	/// and what the wallet adds to the margin. The quote and the acceptance
	/// both price a trade here, from the coins it will give, the coin a
	/// payment to itself makes first included, so what is shown is what is
	/// accepted, to the atom.
	fn swap_priced(&self, info: &Value, o: &OfferChecked, others: &[ExplicitOutput], trade: &TradeCoins, near_deadline: bool)
		-> Result<(Value, u64), Error>
	{
		Self::swap_depth(info, o, &trade.mine)?;
		let outputs = o.maker_outs.len() + 1 + usize::from(trade.change > 0);
		if outputs > arca_covenant::leaf::MAX_OUTPUTS as usize {
			return Err(Error::Refused(format!("the swap would make {} outputs; a reassignment makes at most {}", outputs,
				arca_covenant::leaf::MAX_OUTPUTS)));
		}
		let top_up = self.swap_top_up(info, o, &trade.mine, others)?;
		// The dates of the coins the wallet gets: the earliest of every coin
		// spent, the maker's and its own (a coin it shapes first carries the
		// earliest of those it is made from).
		let dates = self.swap_dates(o.theirs.iter().chain(trade.rests_on().iter()), near_deadline)?;
		Ok((Self::swap_terms(o, &trade.mine, top_up, trade.shaped(), trade.change, dates), top_up))
	}

	/// Refuses, before anything is signed, an offer that trades a
	/// supervised asset and cannot complete while the operator makes
	/// `landing-2` leaves only (`info.landing_2_only`): the maker's wallet is
	/// an older build, which writes its own leaves as `landing-1` and would
	/// read this wallet's `landing-2` leaves as `landing-1`, or the offer
	/// carries a `landing-1` leaf (made before the switch). The operator
	/// co-signs neither, and the maker could not take back what it signed.
	fn swap_landing_guard(&self, info: &Value, o: &OfferChecked) -> Result<(), Error> {
		if !super::wallet::landing_2_only(info) {
			return Ok(());
		}
		if let Some(out) = o.maker_outs.iter().find(|m| m.leaf.landing.is_some_and(|l| !l.own_index)) {
			return Err(Error::Refused(format!("the offer pays the maker a landing-1 leaf of asset {}, and this operator makes landing-2 \
				leaves only (info.landing_2_only): the swap could never complete; ask the maker for a new offer; nothing was signed",
				out.asset)));
		}
		if !Reads::of(&o.offer).landing_2 {
			for a in [o.give_asset, o.want_asset] {
				if self.landing_rule(info, a)?.is_some() {
					return Err(Error::Refused(format!("asset {} is supervised, this operator makes landing-2 leaves only \
						(info.landing_2_only), and the maker's wallet is an older build that reads none: the swap could never complete; \
						it can trade once the maker updates; nothing was signed", a)));
				}
			}
		}
		Ok(())
	}

	/// Refuses, before anything is signed, a swap the wallet would take
	/// without the checkpoint exit when it requires it.
	fn swap_exit_required(&self, o: &OfferChecked, info: &Value) -> Result<(), Error> {
		if o.offer["checkpoint_exit"] != json!(true) {
			return self.exit_required("the maker's offer does not ask for it (an older build, or its operator does not offer it)");
		}
		if !Self::checkpoint_exit_offered(info) {
			return self.exit_required("the operator does not offer it (info.checkpoint_exit)");
		}
		if let Some(i) = o.theirs.iter().find(|i| !i.coin.exit_allowed()) {
			return self.exit_required(&format!("coin {} of the swap cannot have it (its kind of leaf takes no checkpoint exit)", i.coin.id));
		}
		Ok(())
	}

	/// Refuses, before choosing coins, withdrawing refreshes, or signing
	/// anything, an offer whose maker coin is already at or past the
	/// operator's depth limit: the swap's new coins would exceed the limit
	/// regardless of the taker's coins, so the taker cannot settle the maker's
	/// coin and must ask for a fresh offer (#704).
	fn swap_offer_depth(info: &Value, o: &OfferChecked) -> Result<(), Error> {
		let Some(limit) = depth_limit(info) else { return Ok(()) };
		if let Some(deep) = o.theirs.iter().find(|i| i.coin.hops >= limit) {
			return Err(Error::Refused(format!("the offer's coin {} is already {} reassignments from a round or a board, at or past the \
				operator's depth limit of {} (the swap's new coins would be {}): ask the maker for a fresh offer; nothing was signed",
				deep.coin.id, deep.coin.hops, limit, deep.coin.hops.saturating_add(1))));
		}
		Ok(())
	}

	/// Refuses, before anything is signed, a swap whose new coins would be
	/// more reassignments from a round or a board than the operator's depth
	/// limit: one more than the deepest coin it spends, the maker's and the
	/// taker's. The operator would refuse the maker's completion after the
	/// taker signed, and the taker's coins would stay held by an acceptance
	/// that can never complete (#704).
	fn swap_depth(info: &Value, o: &OfferChecked, mine: &[In]) -> Result<(), Error> {
		let hops = 1 + o.theirs.iter().chain(mine).map(|i| i.coin.hops).max().unwrap_or(0);
		match depth_limit(info) {
			Some(limit) if hops > limit => Err(Error::Refused(format!("this swap's new coins would be {} reassignments from a round or a \
				board, past the operator's limit of {}: the maker's coins (or the wallet's) are refreshed in a round first; nothing was signed",
				hops, limit))),
			_ => Ok(()),
		}
	}

	/// What the taker adds to the swap's margin, out of what it gets, in the
	/// asset the maker gives, when it pays from coins `mine` into `outputs`
	/// (web wallet #693). A reassignment carries one margin that pays its
	/// fee whole, and the operator takes it only when one asset's margin
	/// does. The maker sizes its margin, in the asset it gives, when it
	/// offers, for its coins and one of the taker's; a taker paying from
	/// more coins makes the transaction larger than that margin pays at the
	/// operator's floor now. It then tops the margin up from the coin it
	/// gets: by the wallet's headroom times what its coins beyond the first
	/// add to the operator's least ([`Margins::top_up_most`]), so a margin
	/// at least the maker's part plus that pays the whole. The top-up is
	/// what the taker's own coins cost, whatever the maker offered: a maker
	/// adding coins raises its own part and the whole alike. An offer whose
	/// margin does not pay its own part (its coins and one of the taker's)
	/// is refused before anything is signed, so a maker cannot leave its
	/// part to the taker. Zero when the offer's margin pays the whole. A
	/// margin pays the transaction's fee, never the maker.
	fn swap_top_up(&self, info: &Value, o: &OfferChecked, mine: &[In], outputs: &[ExplicitOutput]) -> Result<u64, Error> {
		let give = self.margins(info, o.give_asset)?;
		let coins = |n: usize| -> Vec<&ValidCoin> { o.theirs.iter().map(|i| &i.coin).chain(mine.iter().take(n).map(|i| &i.coin)).collect() };
		let all = Self::reassignment_vsize(&coins(mine.len()), outputs)?;
		if o.margin >= give.least(all) {
			return Ok(0);
		}
		let one = Self::reassignment_vsize(&coins(1), outputs)?;
		if o.margin < give.least(one) {
			return Err(Error::Refused(format!("the offer leaves {} of asset {} as the swap's margin, less than its own part takes at the \
				operator's floor now ({}): ask the maker for a new offer; nothing was signed", o.margin, o.give_asset, give.least(one))));
		}
		let top_up = give.top_up_most(all, one);
		let min_give = Self::min_leaf(info, o.give_asset)?;
		if o.give < top_up.saturating_add(min_give) {
			return Err(Error::Refused(format!("paying this swap from {} coins takes {} of asset {} more in margin than the offer leaves, \
				out of the {} it gives: pay from fewer coins (a round joins them), or trade more; nothing was signed", mine.len(), top_up,
				o.give_asset, o.give)));
		}
		if top_up > 0 && !super::round::fee_within(top_up, o.give, super::DEFAULT_MAX_FEE_PPM) {
			let own_top_up = match self.chain.floor_per_kvb(o.give_asset)? {
				None => 0,
				Some(floor) => {
					let delta = margin_for(all, floor, MARGIN_MULTIPLE)
						.saturating_sub(margin_for(one, floor, MARGIN_MULTIPLE))
						.saturating_mul(MARGIN_HEADROOM);
					delta.saturating_add(delta.div_ceil(3))
				},
			};
			if top_up > own_top_up {
				return Err(Error::Refused(format!("the operator's floor in asset {} asks a swap margin top-up of {} out of {}, above the \
					wallet's bound ({} ppm / {} own): nothing is signed", o.give_asset, top_up, o.give, super::DEFAULT_MAX_FEE_PPM, own_top_up)));
			}
		}
		Ok(top_up)
	}

	/// Refuses, before the maker signs anything, an acceptance whose taker
	/// adds `top_up` to the margin out of what the offer gives it, unless
	/// that is at most what [`Self::swap_top_up`] adds for the taker's coins
	/// beyond its first (`inputs`, the maker's first `n`) at the operator's
	/// floor now: the maker's own part stays the margin it offered.
	fn swap_top_up_within(&self, offer: &Value, inputs: &[In], n: usize, outs: &[Out], top_up: u64) -> Result<(), Error> {
		let info = self.server_info()?;
		let give_asset = asset_of(&offer["give"]["asset"], "give")?;
		let give = self.margins(&info, give_asset)?;
		let explicit: Vec<ExplicitOutput> = outs.iter().map(|o| o.explicit(self)).collect();
		let coins = |k: usize| -> Vec<&ValidCoin> { inputs.iter().take(k).map(|i| &i.coin).collect() };
		if inputs.len() <= n + 1 {
			return Err(Error::Refused(format!("the acceptance takes {} of asset {} out of what the offer gives into the margin, and pays from \
				one coin, which the offer's margin covers", top_up, give_asset)));
		}
		let most = give.top_up_most(Self::reassignment_vsize(&coins(inputs.len()), &explicit)?, Self::reassignment_vsize(&coins(n + 1), &explicit)?);
		if top_up > most {
			return Err(Error::Refused(format!("the acceptance takes {} of asset {} out of what the offer gives into the margin; its coins \
				beyond the first take at most {} at the operator's floor now", top_up, give_asset, most)));
		}
		Ok(())
	}

	/// What a taker is shown of a swap, by [`Wallet::swap_read`] and
	/// [`Wallet::swap_accept`] alike. The wallet gets what the offer gives
	/// less what it adds to the margin (`top_up`, [`Self::swap_top_up`]),
	/// and pays the margins of the coins it gives and of shaping one.
	fn swap_terms(o: &OfferChecked, mine: &[In], top_up: u64, shaped: u64, change: u64, dates: Value) -> Value {
		// The checkpoints' margins of the coins the wallet gives, and those
		// of its payment to itself that shaped the one it gives first
		// (`shaped`, [`Wallet::trade_coins`], also apart as `shapes`):
		// everything that leaves the wallet beyond what it gives.
		let margins: u64 = mine.iter().map(|i| i.coin.value - i.checkpoint_value).sum::<u64>() + shaped;
		json!({"swap": o.id, "gets": {"asset": o.give_asset.to_string(), "value": (o.give - top_up).to_string()},
			"gives": {"asset": o.want_asset.to_string(), "value": o.want.to_string()},
			"pays": {"asset": o.want_asset.to_string(), "margins": margins.to_string(), "shapes": shaped.to_string()},
			"tops_up": {"asset": o.give_asset.to_string(), "margin": top_up.to_string()},
			"maker_pays": {"asset": o.give_asset.to_string(), "margin": o.margin.to_string()},
			"change": {"asset": o.want_asset.to_string(), "value": change.to_string()},
			// The reassignments since a round of what the swap makes (the coin the taker gets, its
			// change): one more than the deepest coin it spends, the maker's and the taker's.
			"hops": 1 + o.theirs.iter().chain(mine).map(|i| i.coin.hops).max().unwrap_or(0),
			"coins_spent": mine.len(), "dates": dates})
	}

	/// [`Wallet::swap_accept`], going ahead only on the terms a program
	/// showed (`shown`, a [`Wallet::swap_read`]'s answer): the same swap, what
	/// the wallet gives and gets, and no more in margins.
	pub fn swap_accept_shown(&mut self, offer_text: &str, near_deadline: bool, shown: Option<&Value>) -> Result<Value, Error> {
		self.swap_accept_with(offer_text, near_deadline, shown, 0)
	}

	/// [`Self::swap_accept_shown`], with the payment that shapes the coin
	/// first made `off` atoms off what was priced: the one way to reach
	/// [`Error::Shaped`] on purpose, for its test. Built only with the
	/// `shape-probe` feature, which no shipped build enables.
	#[cfg(feature = "shape-probe")]
	pub fn swap_accept_shaped_off(&mut self, offer_text: &str, near_deadline: bool, shown: Option<&Value>, off: i64) -> Result<Value, Error> {
		self.swap_accept_with(offer_text, near_deadline, shown, off)
	}

	fn swap_accept_with(&mut self, offer_text: &str, near_deadline: bool, shown: Option<&Value>, off: i64) -> Result<Value, Error> {
		let o = self.swap_offer_checked(offer_text)?;
		let (id, give_asset, give, want_asset, want) = (o.id.clone(), o.give_asset, o.give, o.want_asset, o.want);
		// The coin the swap pays this wallet comes out of round.
		self.bond_gate(Some((give_asset, give)))?;
		let info = self.server_info()?;
		self.swap_landing_guard(&info, &o)?;
		let min_want = Self::min_leaf(&info, want_asset)?;
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let mut outs = o.maker_outs.clone();
		// The maker parses the leaves this acceptance makes: landing-2 only
		// where it reads it.
		let maker_reads = Reads::of(&o.offer);
		// The wallet's leaf of what the swap gives it is made once its coins,
		// and so what it adds to the margin, are known: a probe of its size
		// prices the same margins until then.
		let mut others: Vec<ExplicitOutput> = outs.iter().map(|o| o.explicit(self)).collect();
		others.push(ExplicitOutput::new(give_asset, give, leaf_probe()));
		others.push(ExplicitOutput::new(want_asset, 1, leaf_probe()));
		self.swap_exit_required(&o, &info)?;
		Self::swap_offer_depth(&info, &o)?;
		// The terms are priced and checked against those shown before
		// anything moves: from the coins the trade will give, the coin a
		// payment to itself makes first included (web wallet #693, #706).
		let priced = self.trade_coins(&info, want_asset, want, &others, false, min_want, 0, maker_reads)?;
		let (terms, top_up) = self.swap_priced(&info, &o, &others, &priced, near_deadline)?;
		let same = |a: &Value, b: &Value| ["swap", "gets", "gives", "pays"].iter().all(|k| a[*k] == b[*k]);
		let now = |t: &Value| json!({"swap": t["swap"], "gets": t["gets"], "gives": t["gives"], "pays": t["pays"]});
		if let Some(shown) = shown {
			if !same(shown, &terms) {
				return Err(Error::Refused(format!("the swap's terms changed since they were shown; they are now {}; nothing moved", now(&terms))));
			}
		}
		let checkpoint_exit = o.offer["checkpoint_exit"] == json!(true) && Self::checkpoint_exit_offered(&info);
		if let Some(i) = o.theirs.iter().chain(priced.mine.iter()).find(|i| !i.coin.exit_allowed()) {
			self.exit_required(&format!("coin {} of the swap cannot have it (its kind of leaf takes no checkpoint exit)", i.coin.id))?;
		}
		// The one step that moves anything before the acceptance is signed:
		// the coin priced, made. Refused past it only as [`Error::Shaped`].
		let made = self.shape_for_trade(&info, want_asset, priced, want, &others, false, min_want, 0, maker_reads, off)?;
		let shaped = made.shaped();
		let (made_terms, _) = self.swap_priced(&info, &o, &others, &made, near_deadline).map_err(|e| Error::Shaped { asset: want_asset.to_string(),
			fee: shaped, message: format!("the wallet paid itself a coin of exactly what this trade gives first, which left {} of asset {} in \
			margins, counted in the terms shown; the trade from it is now refused ({}): ask for the terms again", shaped, want_asset, e) })?;
		if !same(&made_terms, &terms) {
			return Err(Error::Shaped { asset: want_asset.to_string(), fee: shaped, message: format!("the wallet paid itself a coin of exactly \
				what this trade gives first, which left {} of asset {} in margins, counted in the terms shown; the terms from that coin are \
				now {}: ask for the terms again, which trade from it with nothing more to pay itself", shaped, want_asset, now(&made_terms)) });
		}
		let TradeCoins { mine, change, .. } = made;
		if let Some(i) = o.theirs.iter().chain(mine.iter()).find(|i| !i.coin.exit_allowed()) {
			self.exit_required(&format!("coin {} of the swap cannot have it (its kind of leaf takes no checkpoint exit)", i.coin.id))?;
		}
		let gets = give - top_up;
		outs.push(Out { payer_mailbox: None, asset: give_asset, value: gets, leaf: self.own_leaf_traded("swap", &info, give_asset, gets, maker_reads.landing_2)?,
			mailbox, until: None });
		if change > 0 {
			outs.push(Out { payer_mailbox: None, asset: want_asset, value: change, leaf: self.own_leaf_traded("change", &info, want_asset, change,
				maker_reads.landing_2)?, mailbox, until: None });
		}
		if outs.len() > arca_covenant::leaf::MAX_OUTPUTS as usize {
			return Err(Error::Refused(format!("the swap would make {} outputs; a reassignment makes at most {}", outs.len(),
				arca_covenant::leaf::MAX_OUTPUTS)));
		}
		let dates = made_terms["dates"].clone();
		let terms = made_terms;
		let OfferChecked { offer, theirs, .. } = o;
		// Checkpoints with their owners' exit, where the maker asked for them
		// and the operator co-signs them.
		let n = theirs.len();
		let mut inputs = theirs;
		inputs.extend(mine);
		let plan = TransferPlan { locks: vec![], checkpoint_exit,
			inputs: inputs.iter().map(|i| (i.coin.clone(), i.checkpoint_value)).collect(),
			outputs: outs.iter().map(|o| o.explicit(self)).collect(),
		};
		if let Some(k) = (0..plan.inputs.len()).find(|k| !plan.exit(*k)) {
			self.exit_required(&format!("coin {} of the swap cannot have it (its kind of leaf takes no checkpoint exit)", plan.inputs[k].0.id))?;
		}
		let leaves: Vec<NewLeaf> = outs.iter().map(|o| o.leaf).collect();
		let mut sigs = vec![];
		for (k, i) in inputs.iter().enumerate().skip(n) {
			let key = self.coin_key(&i.row.owner_nonce)?;
			let cp = sign(&key, &plan.checkpoint_message(k).map_err(|e| Error::Refused(e.to_string()))?.digest);
			let re = sign(&key, &plan.reassignment_message(k).map_err(|e| Error::Refused(e.to_string()))?.digest);
			let mut j = json!({"input": k, "checkpoint_sig": hex(cp.as_ref()), "reassignment_sig": hex(re.as_ref())});
			if let Some(d) = delegation_sig(&key, &i.coin, &plan.outputs, &leaves)? {
				j["delegation_sig"] = json!(hex(d.as_ref()));
			}
			sigs.push(j);
		}
		let mut accept = json!({
			"kind": ACCEPT_KIND.name, "swap": id,
			"inputs": inputs.iter().map(|i| json!({"leaf_id": i.coin.id.to_string(), "record": hex(&i.row.record),
				"checkpoint_value": i.checkpoint_value.to_string()})).collect::<Vec<_>>(),
			"outputs": outs.iter().map(Out::for_wallet).collect::<Vec<_>>(),
			"signatures": sigs,
		});
		if checkpoint_exit {
			accept["checkpoint_exit"] = json!(true);
		}
		accept["reads"] = json!(arca_covenant::RECORD_FORMATS);
		self.store.atomically(|s| {
			s.put_swap(&id, "taker", &offer.to_string())?;
			s.set_swap(&id, "accepted", Some(&accept.to_string()))?;
			for i in inputs.iter().skip(n) {
				s.set_coin_state(&i.row.leaf_id, "offered", &format!("swap {}", id))?;
			}
			Ok(())
		})?;
		let mut coins = vec![json!({"asset": give_asset.to_string(), "value": gets.to_string(), "dates": dates})];
		if change > 0 {
			coins.push(json!({"asset": want_asset.to_string(), "value": change.to_string(), "change": true, "dates": dates}));
		}
		Ok(json!({"swap": id, "accept": encode(&self.spelling.accept, &accept), "gets": terms["gets"],
			"gives": {"asset": want_asset.to_string(), "value": want.to_string()}, "pays": terms["pays"], "tops_up": terms["tops_up"],
			"coins": coins, "dates": dates}))
	}

	/// The dates of the coins a swap spending `inputs` gives the wallet, as
	/// shown before anything is signed: every coin the swap makes rests on
	/// every coin it spends, so they carry the earliest dates among them (a
	/// batch's first expiry, a board's service expiry). Refused when their
	/// exit deadline is less than [`SWAP_DEADLINE_MARGIN`] away, unless
	/// `near_deadline` says to take it anyway.
	fn swap_dates<'a>(&self, inputs: impl Iterator<Item = &'a In> + Clone, near_deadline: bool) -> Result<Value, Error> {
		let now = self.now()?.to_consensus_u32() as u64;
		let expiry = inputs.clone().map(|i| i.row.expiry).min().unwrap_or(u32::MAX);
		let on_board = inputs.clone().any(|i| CoinRecord::from_bytes(&i.row.record).is_ok_and(|r| super::wallet::rests_on_board(&r)));
		let deadline = (expiry != u32::MAX).then(|| expiry.saturating_sub(WalletPolicy::EXIT_DEADLINE));
		let dates = json!({"expiry": (expiry != u32::MAX).then_some(expiry), "exit_deadline": deadline, "rests_on_board": on_board,
			"seconds_to_exit_deadline": deadline.map(|d| (d as u64).saturating_sub(now))});
		if let Some(d) = deadline {
			if (d as u64) < now + SWAP_DEADLINE_MARGIN as u64 && !near_deadline {
				return Err(Error::Refused(format!("the coins this swap gives the wallet rest on coins whose earliest exit deadline is at \
					median time {} ({} s from now): they could be paid on for less than {} s, and after it the operator takes them only \
					into a refresh; take the swap anyway with --accept-near-deadline", d, (d as u64).saturating_sub(now),
					SWAP_DEADLINE_MARGIN)));
			}
		}
		Ok(dates)
	}

	/// Completes a swap the wallet offered: checks that the acceptance keeps
	/// the maker's inputs and outputs exactly as offered, that every other
	/// coin in it is good, signs the maker's inputs over the full output set,
	/// and has the server co-sign. The maker's coins move only into a
	/// transaction that creates every output the maker signed for. The coins
	/// the swap gives the maker rest on every coin it spends, the taker's
	/// included: their dates are shown, and checked as [`Wallet::swap_accept`]
	/// checks the taker's, before the maker signs anything.
	pub fn swap_complete(&mut self, accept_text: &str, near_deadline: bool) -> Result<Value, Error> {
		let accept = decode(ACCEPT_KIND, accept_text, "the acceptance")?;
		let id = accept["swap"].as_str().unwrap_or("").to_string();
		let (role, offer, _, state) = self.store.swap(&id)?.ok_or_else(|| Error::Refused(format!("no swap {} offered by this wallet", id)))?;
		if role != "maker" || state != "open" {
			return Err(Error::Refused(format!("swap {} is not an open offer of this wallet's (it is {} {})", id, role, state)));
		}
		let offer: Value = serde_json::from_str(&offer).map_err(|e| Error::Store(e.to_string()))?;
		let offered_in = offer["inputs"].as_array().cloned().unwrap_or_default();
		let offered_out = offer["outputs"].as_array().cloned().unwrap_or_default();
		let acc_in = accept["inputs"].as_array().cloned().unwrap_or_default();
		let acc_out = accept["outputs"].as_array().cloned().unwrap_or_default();
		if acc_in.len() < offered_in.len() || acc_in[..offered_in.len()] != offered_in[..] {
			return Err(Error::Refused("the acceptance does not keep the offered coins and checkpoints as offered".into()));
		}
		if acc_out.len() < offered_out.len() || acc_out[..offered_out.len()] != offered_out[..] {
			return Err(Error::Refused("the acceptance does not keep the outputs offered, at their places".into()));
		}
		let give_asset = asset_of(&offer["give"]["asset"], "give")?;
		let give = amount(&offer["give"]["value"], "give")?;
		let outs: Vec<Out> = acc_out.iter().map(Out::from_json).collect::<Result<_, _>>()?;
		// What the taker's outputs take of the asset the offer gives: the
		// whole, or less what the taker adds to the margin when it pays from
		// more coins than the offer's margin covers (checked below, once its
		// coins are read); never more, which would come out of the maker's
		// margin.
		let taker_gets: u64 = outs.iter().skip(offered_out.len()).filter(|o| o.asset == give_asset).map(|o| o.value).sum();
		if taker_gets == 0 {
			return Err(Error::Refused("the acceptance has no leaf for the taker of what the offer gives".into()));
		}
		if taker_gets > give {
			return Err(Error::Refused(format!("the acceptance pays the taker {} of asset {}, more than the {} the offer gives", taker_gets,
				give_asset, give)));
		}
		let n = offered_in.len();
		let mut inputs = vec![];
		for (k, i) in acc_in.iter().enumerate() {
			let leaf_id = i["leaf_id"].as_str().unwrap_or("").to_string();
			if k < n {
				let row = self.store.coin(&leaf_id)?.ok_or_else(|| Error::Refused(format!("coin {} is not the wallet's", leaf_id)))?;
				if row.state != "offered" {
					return Err(Error::Refused(format!("coin {} is {} now, not held for the swap", leaf_id, row.state)));
				}
				let (_, a) = self.held(&row)?;
				inputs.push(In { lock: None, row, coin: a.valid, checkpoint_value: amount(&i["checkpoint_value"], "checkpoint_value")? });
			}
		}
		let taker = self.offer_inputs(&json!({"inputs": acc_in[n..]}))?;
		inputs.extend(taker);
		if taker_gets < give {
			self.swap_top_up_within(&offer, &inputs, n, &outs, give - taker_gets)?;
		}
		// The dates of the coins the wallet gets: the earliest of every coin
		// spent, its own and the taker's.
		let dates = self.swap_dates(inputs.iter(), near_deadline)?;
		let mut theirs = vec![];
		for s in accept["signatures"].as_array().cloned().unwrap_or_default() {
			let k = s["input"].as_u64().unwrap_or(0) as usize;
			if k < n {
				return Err(Error::Refused("the acceptance signs for the maker's inputs".into()));
			}
			let cp = Signature::from_slice(&unhex(s["checkpoint_sig"].as_str().unwrap_or(""))?).map_err(|e| Error::Parse(e.to_string()))?;
			let re = Signature::from_slice(&unhex(s["reassignment_sig"].as_str().unwrap_or(""))?).map_err(|e| Error::Parse(e.to_string()))?;
			let delegation = match s["delegation_sig"].as_str() {
				Some(d) => Some(Signature::from_slice(&unhex(d)?).map_err(|e| Error::Parse(e.to_string()))?),
				None => None,
			};
			theirs.push(Theirs { input: k, checkpoint: cp, reassignment: re, delegation });
		}
		if theirs.len() != inputs.len() - n {
			return Err(Error::Refused("the acceptance does not sign every one of the taker's inputs".into()));
		}
		// The taker signed checkpoints with their owners' exit only where the
		// offer asked for them.
		let checkpoint_exit = match accept["checkpoint_exit"].as_bool() {
			None | Some(false) => false,
			Some(true) if offer["checkpoint_exit"] == json!(true) => true,
			Some(true) => return Err(Error::Refused("the acceptance signs checkpoints with their owners' exit, which the offer did not \
				ask for".into())),
		};
		if !checkpoint_exit {
			self.exit_required(if offer["checkpoint_exit"] == json!(true) {
				"the taker signed the swap without it (an older build, or one whose operator does not offer it)"
			} else {
				"the offer did not ask for it (its operator did not offer it when the offer was made)"
			})?;
		}
		if self.requires_checkpoint_exit() && !Self::checkpoint_exit_offered(&self.server_info()?) {
			self.exit_required("the operator does not offer it (info.checkpoint_exit)")?;
		}
		// Every coin of the swap, the wallet's own first, must have it.
		if let Some(i) = inputs.iter().find(|i| !i.coin.exit_allowed()) {
			self.exit_required(&format!("coin {} of the swap cannot have it (its kind of leaf takes no checkpoint exit)", i.coin.id))?;
		}
		// Coins of the taker's are not the wallet's to mark: only the maker's
		// are put to `sending`.
		let answer = match self.transfer_with(&inputs, &outs, &theirs, None, checkpoint_exit, None) {
			Ok(a) => a,
			// The operator refused it: nothing was co-signed, and the maker's
			// coins are spendable again (`take_transfer_answer`). The offer is
			// withdrawn with them, so the swap never stands open on coins it no
			// longer holds: an acceptance handed over again is answered at once
			// that it is cancelled, and the taker asks for a new offer.
			Err(Error::Server { status, code, message, .. }) => {
				self.store.set_swap(&id, "cancelled", None)?;
				let coin = leaf_named(&message);
				let whose = coin.as_ref().and_then(|c| inputs.iter().position(|i| i.coin.id.to_string() == *c))
					.map(|k| if k < n { "maker" } else { "taker" });
				return Err(Error::SwapRefused { swap: id, status, code, coin, whose, message });
			},
			Err(e) => return Err(e),
		};
		// The trade's coins go to the wallet's watchtowers before the swap is
		// reported done.
		let made: Vec<String> = answer["kept"].as_array().map(|k| k.iter().filter_map(|c| c["leaf_id"].as_str().map(String::from))
			.collect()).unwrap_or_default();
		let towers = self.deposit_now(&made);
		self.store.set_swap(&id, "done", None)?;
		Ok(json!({"swap": id, "transfer": answer, "dates": dates, "watchtowers": towers}))
	}

	/// Cancels a swap the wallet offered or accepted and has not seen
	/// completed. An offer has nothing of the wallet's signed in it: its coins
	/// are spendable again. An acceptance has: the maker holds the wallet's
	/// signatures over the swap and can complete it while the wallet's coins
	/// in it are unspent, so the wallet spends them, through the server, to a
	/// fresh leaf of its own, after which the acceptance can never complete.
	/// If that cannot be done now, the answer says the acceptance still
	/// stands, and the coins stay held for the swap.
	pub fn swap_cancel(&mut self, id: &str) -> Result<Value, Error> {
		let (role, _, _, state) = self.store.swap(id)?.ok_or_else(|| Error::Refused(format!("no swap {}", id)))?;
		if state == "done" {
			return Err(Error::Refused(format!("swap {} is done", id)));
		}
		let accepted = role == "taker" && state == "accepted";
		if accepted {
			if let Some(answer) = self.swap_cancel_sending(id)? {
				return Ok(answer);
			}
		}
		let mut held: Vec<CoinRow> = self.store.coins_in("offered")?.into_iter().filter(|c| c.note == format!("swap {}", id)).collect();
		let signed = if accepted { self.acceptance_coins(id)? } else { vec![] };
		let given_up = if accepted { self.given_up_set()? } else { Default::default() };
		let gone = accepted && signed.iter().any(|l| {
			self.store.coin(l).ok().flatten().is_some_and(|c| Self::acceptance_coin_gone(&c, &given_up))
		});
		if accepted {
			// A coin signed into the acceptance that the store holds live (its
			// respend refused and put back, by a sync that posted it again) is
			// unspent as far as the wallet knows: the maker can complete with
			// it, so it is respent like a held one.
			for l in &signed {
				if !held.iter().any(|c| c.leaf_id == *l) {
					if let Some(c) = self.store.coin(l)?.filter(|c| c.state == "live") {
						held.push(c);
					}
				}
			}
		}
		if accepted && !held.is_empty() && !gone {
			let ids: Vec<String> = held.iter().map(|c| c.leaf_id.clone()).collect();
			let in_flight: Vec<Value> = signed.iter()
				.filter_map(|l| self.store.coin(l).ok().flatten())
				.filter(|c| matches!(c.state.as_str(), "given" | "forfeited"))
				.map(|c| json!({"leaf_id": c.leaf_id, "state": c.state}))
				.collect();
			let restore_offered = |w: &mut Self| -> Result<(), Error> {
				for l in &ids {
					if w.store.coin(l)?.is_some_and(|c| c.state == "live") {
						w.store.set_coin_state(l, "offered", &format!("swap {}", id))?;
					}
				}
				Ok(())
			};
			let in_flight_answer = |coins: Vec<Value>| {
				json!({
					"swap": id, "cancelled": false, "acceptance_stands": true, "coins": coins,
					"note": "a coin signed into the acceptance is already given to a refresh: until that round is final and its new leaf is \
						held, the maker can still complete the acceptance; run swap cancel again once it completes",
				})
			};
			if !in_flight.is_empty() && !self.can_respend_shallow_now(&held)? {
				restore_offered(self)?;
				return Ok(in_flight_answer(in_flight));
			}
			return match self.respend_to_self_inputs(held, true) {
				Ok((answer, spent_ids)) => {
					let note = format!("swap {}", id);
					let mut freed = vec![];
					for l in &ids {
						if !spent_ids.contains(l)
							&& self.store.coin(l)?.is_some_and(|c| c.state == "offered" && c.note == note)
						{
							self.store.set_coin_state(l, "live", "")?;
							freed.push(l.clone());
						}
					}
					self.store.set_swap(id, "cancelled", None)?;
					let mut out = json!({"swap": id, "cancelled": true, "respent": spent_ids, "transfer": answer,
						"note": "the coins signed into the acceptance moved to a fresh leaf of the wallet's own: the acceptance can never complete"});
					if !freed.is_empty() {
						out["freed"] = json!(freed);
					}
					Ok(out)
				},
				Err(Error::Server { code, message, .. }) if code == "double_spend" => self.swap_cancel_spent(id, &ids, &message),
				Err(Error::Server { code, message, .. }) if code == "depth_limit" => self.swap_cancel_refresh(id, &ids, &message),
				Err(Error::Server { code, .. }) if code == "margin" && !in_flight.is_empty() => {
					restore_offered(self)?;
					Ok(in_flight_answer(in_flight))
				},
				Err(e) => {
					restore_offered(self)?;
					if !in_flight.is_empty() && matches!(e, Error::Refused(_)) {
						return Ok(in_flight_answer(in_flight));
					}
					Ok(json!({"swap": id, "cancelled": false, "acceptance_stands": true, "error": e.to_string(),
						"note": "the acceptance still stands: the maker can complete it while the coins signed into it are unspent; run \
						swap cancel again, or exit the coins"}))
				},
			};
		}
		if accepted {
			// Nothing signed into the acceptance needs a respend when at least
			// one coin signed into it is already permanently gone
			// ([`Self::acceptance_coin_gone`]); otherwise, any coin in another
			// state (given to a refresh not done yet, forfeited in a round not
			// final, on its way home) can still be live again, and the maker
			// can then complete the acceptance. So the swap is not called
			// cancelled.
			if !gone {
				let open: Vec<Value> = signed.iter().filter_map(|l| self.store.coin(l).ok().flatten())
					.filter(|c| !Self::acceptance_coin_gone(c, &given_up))
					.map(|c| json!({"leaf_id": c.leaf_id, "state": c.state})).collect();
				if !open.is_empty() {
					return Ok(json!({"swap": id, "cancelled": false, "acceptance_stands": true, "coins": open,
						"note": "a coin signed into the acceptance is not spent (it is given to a refresh, in a round not final yet, or on its \
						way home): until it is spent the maker can complete the acceptance; run swap cancel again once it is"}));
				}
			}
			// Each coin in it is spent, by the wallet's own respend or by the
			// swap. What the swap pays the wallet says which; without a
			// complete read of the mailbox, the wallet does not know.
			let (mailbox, complete) = match self.mailbox_checked() {
				Ok(r) => r,
				Err(e) => {
					if self.swap_paid(id)? {
						return Ok(json!({"swap": id, "cancelled": false, "done": true,
							"note": "the maker completed the swap: what it pays the wallet has arrived"}));
					}
					return Ok(json!({"swap": id, "cancelled": false, "unknown": true, "error": e.to_string(),
						"note": "the coins signed into the acceptance are spent, and the mailbox, which says whether by the swap, could not be \
						read: run swap cancel again shortly"}));
				},
			};
			if self.swap_paid(id)? {
				return Ok(json!({"swap": id, "cancelled": false, "done": true,
					"note": "the maker completed the swap: what it pays the wallet has arrived"}));
			}
			// What the swap pays the wallet pending (its transfer recorded and
			// not co-signed, or co-signed and its coin not taken yet): the
			// maker completed it, and a coin signed into it spent, or given
			// up, is the swap's doing, never a return.
			let coming = self.swap_coming(id)?;
			if !coming.is_empty() {
				let mut out = self.swap_cancel_pending(id, &signed, coming)?;
				out["mailbox"] = mailbox;
				return Ok(out);
			}
			if !complete {
				return Ok(json!({"swap": id, "cancelled": false, "unknown": true, "mailbox": mailbox,
					"note": "the coins signed into the acceptance are spent, and the mailbox still has waiting or unread messages that may \
					carry what the swap pays: run swap cancel again shortly"}));
			}
		}
		let note = format!("swap {}", id);
		let mut freed = vec![];
		for c in held {
			if self.store.coin(&c.leaf_id)?.is_some_and(|cur| cur.state == "live" || (cur.state == "offered" && cur.note == note)) {
				self.store.set_coin_state(&c.leaf_id, "live", "")?;
				freed.push(c.leaf_id);
			}
		}
		self.store.set_swap(id, "cancelled", None)?;
		Ok(json!({"swap": id, "cancelled": true, "freed": freed}))
	}

	/// Whether coin `c`, signed into an acceptance, can never be co-signed
	/// into it again: it is spent, or it is forfeited in a refresh whose
	/// round is final and whose new coins the wallet holds (`given_up`,
	/// [`Self::given_up_set`]). A coin forfeited in a round not final yet
	/// comes back if that round is dropped (another participant never hands
	/// over its forfeits), and the maker can then complete the acceptance.
	fn acceptance_coin_gone(c: &CoinRow, given_up: &std::collections::HashSet<String>) -> bool {
		c.state == "spent" || (c.state == "forfeited" && given_up.contains(&c.leaf_id))
	}

	/// The wallet's own coins signed into swap `id`, which it accepted: the
	/// inputs of its acceptance past the offer's, by leaf id.
	pub(crate) fn acceptance_coins(&self, id: &str) -> Result<Vec<String>, Error> {
		let Some((_, offer, Some(accept), _)) = self.store.swap(id)? else { return Ok(vec![]) };
		let (Ok(offer), Ok(accept)) = (serde_json::from_str::<Value>(&offer), serde_json::from_str::<Value>(&accept)) else {
			return Ok(vec![]);
		};
		let n_in = offer["inputs"].as_array().map_or(0, |a| a.len());
		let mut out = vec![];
		for i in accept["inputs"].as_array().into_iter().flatten().skip(n_in) {
			let l = i["leaf_id"].as_str().unwrap_or("");
			if self.store.coin_state(l)?.is_some() {
				out.push(l.to_string());
			}
		}
		Ok(out)
	}

	/// Every coin signed into a standing taker acceptance (`role == "taker"`
	/// and `state == "accepted"`), mapped from its `leaf_id` to its swap id.
	/// Nothing may return such a coin to `live` while the acceptance stands,
	/// as the maker can complete the acceptance while the coin is unspent.
	pub(crate) fn accepted_swap_coins(&self) -> Result<BTreeMap<String, String>, Error> {
		let mut out = BTreeMap::new();
		for (sid, _) in self.store.accepted_taker_swaps()? {
			for l in self.acceptance_coins(&sid)? {
				out.insert(l, sid.clone());
			}
		}
		Ok(out)
	}

	/// Recovers a standing taker acceptance `id` whose out-of-round respend
	/// was refused with `depth_limit` by submitting a round refresh for its
	/// held coins. Until that round is final and its new leaf is held
	/// (`given_up_set`), the maker can still complete the acceptance, so the
	/// swap stays `accepted` with `acceptance_stands: true`. If quoting or
	/// submitting the refresh fails, any coin put back to `live` is restored
	/// to `offered` for `swap <id>`.
	fn swap_cancel_refresh(&mut self, id: &str, ids: &[String], depth_error: &str) -> Result<Value, Error> {
		let restore_offered = |w: &mut Self| -> Result<(), Error> {
			for l in ids {
				if w.store.coin(l)?.is_some_and(|c| c.state == "live") {
					w.store.set_coin_state(l, "offered", &format!("swap {}", id))?;
				}
			}
			Ok(())
		};
		let in_flight: Vec<Value> = self.acceptance_coins(id)?.into_iter()
			.filter_map(|l| self.store.coin(&l).ok().flatten())
			.filter(|c| matches!(c.state.as_str(), "given" | "forfeited"))
			.map(|c| json!({"leaf_id": c.leaf_id, "state": c.state}))
			.collect();
		if !in_flight.is_empty() {
			restore_offered(self)?;
			return Ok(json!({
				"swap": id, "cancelled": false, "acceptance_stands": true, "coins": in_flight,
				"note": "a coin signed into the acceptance is already given to a refresh: until that round is final and its new leaf is \
					held, the maker can still complete the acceptance; run swap cancel again once it completes",
			}));
		}
		let mut rows: Vec<CoinRow> = ids.iter()
			.filter_map(|l| self.store.coin(l).ok().flatten())
			.filter(|c| matches!(c.state.as_str(), "offered" | "live"))
			.collect();
		let refresh_ok = |w: &mut Self, refresh: Value| -> Result<Value, Error> {
			restore_offered(w)?;
			Ok(json!({
				"swap": id, "cancelled": false, "acceptance_stands": true,
				"refresh": refresh,
				"note": "the coins signed into the acceptance are at the operator's depth limit and could not be respent out of round; \
					a round refresh has been submitted for them: until that round is final and its new leaf is held, the maker can still \
					complete the acceptance; run swap cancel again once the refresh completes",
			}))
		};
		let refresh_unreachable = |w: &mut Self, why: String| -> Result<Value, Error> {
			// The participation stands in the store (`submitting`), its
			// coins `given`, and `sync` posts it again; keep any coin not
			// given in `offered`.
			restore_offered(w)?;
			Ok(json!({
				"swap": id, "cancelled": false, "acceptance_stands": true,
				"error": why,
				"note": "the coins signed into the acceptance are at the operator's depth limit, and the round refresh participation \
					could not be handed over now (it stands, and sync posts it again): until that round is final and its new leaf is \
					held, the maker can still complete the acceptance; run swap cancel again once it completes",
			}))
		};
		let mut first_err: Option<Error> = None;
		if rows.len() > 1 {
			match self.refresh_quote_rows(rows.clone(), None, false) {
				Ok(quote) => match self.participate(quote, None) {
					Ok(refresh) => return refresh_ok(self, refresh),
					Err(Error::Server { code, message, .. }) if matches!(code.as_str(), "double_spend" | "not_live" | "in_use") => {
						return self.swap_cancel_spent(id, ids, &message);
					},
					Err(Error::Unreachable(why)) => return refresh_unreachable(self, why),
					Err(e) => {
						// Refreshing any one coin signed into the acceptance voids
						// the whole acceptance once final: restore `offered` and
						// try each coin alone, largest first.
						restore_offered(self)?;
						first_err = Some(e);
					},
				},
				Err(e) => {
					first_err = Some(e);
				},
			}
			rows.sort_by_key(|c| std::cmp::Reverse(c.value));
		}
		for r in rows {
			let quote = match self.refresh_quote_rows(vec![r], None, false) {
				Ok(q) => q,
				Err(e) => {
					first_err.get_or_insert(e);
					continue;
				},
			};
			match self.participate(quote, None) {
				Ok(refresh) => return refresh_ok(self, refresh),
				Err(Error::Server { code, message, .. }) if matches!(code.as_str(), "double_spend" | "not_live" | "in_use") => {
					return self.swap_cancel_spent(id, ids, &message);
				},
				Err(Error::Unreachable(why)) => return refresh_unreachable(self, why),
				Err(e) => {
					restore_offered(self)?;
					first_err.get_or_insert(e);
				},
			}
		}
		restore_offered(self)?;
		let err = first_err.unwrap_or_else(|| Error::Refused("no coin to refresh".into()));
		Ok(json!({
			"swap": id, "cancelled": false, "acceptance_stands": true,
			"error": format!("{}; round refresh refused: {}", depth_error, err),
			"note": "the acceptance still stands: the coins signed into it are at the operator's depth limit and could not be \
				refreshed into a round either; the maker can complete the acceptance while they are unspent; run swap cancel again, \
				or exit the coins",
		}))
	}

	/// A coin signed into acceptance `id` waits for the answer to a transfer
	/// request of the wallet's (`sending`): a cancel's respend whose answer
	/// was lost. Until the operator has co-signed that respend the maker can
	/// complete the acceptance, so the wallet never calls it cancelled on
	/// that coin: it posts the request again, the same bytes, which the
	/// operator answers as it did the first time, or now. Co-signed: the
	/// swap is cancelled. Refused because a coin of it is spent: the swap
	/// completed, or something else spent the coin, which
	/// [`Self::swap_cancel_spent`] tells apart. Unanswered again: the answer
	/// says the wallet does not know yet, and the swap stays accepted.
	/// `None` when no coin of the acceptance is sending, or a refusal put
	/// them back live, to be respent afresh.
	fn swap_cancel_sending(&mut self, id: &str) -> Result<Option<Value>, Error> {
		let signed = self.acceptance_coins(id)?;
		let mut requests = vec![];
		for l in &signed {
			if let Some(c) = self.store.coin(l)?.filter(|c| c.state == "sending") {
				if let Some(n) = c.note.strip_prefix("transfer request ").and_then(|n| n.parse::<i64>().ok()) {
					if !requests.contains(&n) {
						requests.push(n);
					}
				}
			}
		}
		if requests.is_empty() && !signed.iter().any(|l| self.store.coin(l).ok().flatten().is_some_and(|c| c.state == "sending")) {
			return Ok(None);
		}
		let standing = self.store.transfers_in("requested")?;
		let (mut respent, mut respent_ids, mut spent, mut depth, mut errors) = (None, vec![], None, None, vec![]);
		for n in requests {
			let Some((_, body, inputs)) = standing.iter().find(|t| t.0 == n) else { continue };
			let body: Value = serde_json::from_str(body).map_err(|e| Error::Store(e.to_string()))?;
			let mine: Vec<String> = serde_json::from_str(inputs).map_err(|e| Error::Store(e.to_string()))?;
			match self.post_transfer(n, &body, &mine) {
				Ok(v) => {
					for l in &mine {
						if signed.contains(l) && !respent_ids.contains(l) {
							respent_ids.push(l.clone());
						}
					}
					respent = Some(v);
				},
				Err(Error::Server { code, message, .. }) if code == "double_spend" => spent = Some(message),
				Err(Error::Server { code, message, .. }) if code == "depth_limit" => depth = Some(message),
				Err(e) => errors.push(e.to_string()),
			}
		}
		let sending: Vec<String> = signed.iter().filter(|l| self.store.coin(l).ok().flatten().is_some_and(|c| c.state == "sending")).cloned().collect();
		if !sending.is_empty() {
			return Ok(Some(json!({"swap": id, "cancelled": false, "acceptance_stands": true, "unknown": true, "sending": sending,
				"error": errors.join("; "),
				"note": "the answer to the transfer that respends the coins signed into the acceptance has not come: the maker can \
				complete the acceptance until the operator co-signs that transfer, and the wallet does not know yet whether it has; run \
				swap cancel again shortly"})));
		}
		if let Some(message) = spent {
			return self.swap_cancel_spent(id, &signed, &message).map(Some);
		}
		match respent {
			Some(transfer) if !respent_ids.is_empty()
				&& respent_ids.iter().all(|l| self.store.coin(l).ok().flatten().is_some_and(|c| c.state == "spent")) =>
			{
				let note = format!("swap {}", id);
				let mut freed = vec![];
				for l in &signed {
					if !respent_ids.contains(l)
						&& self.store.coin(l)?.is_some_and(|c| c.state == "offered" && c.note == note)
					{
						self.store.set_coin_state(l, "live", "")?;
						freed.push(l.clone());
					}
				}
				self.store.set_swap(id, "cancelled", None)?;
				let mut out = json!({"swap": id, "cancelled": true, "respent": respent_ids, "transfer": transfer,
					"note": "the coins signed into the acceptance moved to a fresh leaf of the wallet's own: the acceptance can never complete"});
				if !freed.is_empty() {
					out["freed"] = json!(freed);
				}
				return Ok(Some(out));
			},
			_ => {},
		}
		if let Some(message) = depth {
			let given_up = self.given_up_set()?;
			let gone = signed.iter().any(|l| {
				self.store.coin(l).ok().flatten().is_some_and(|c| Self::acceptance_coin_gone(&c, &given_up))
			});
			if !gone {
				return self.swap_cancel_refresh(id, &signed, &message).map(Some);
			}
		}
		Ok(None)
	}

	/// The cancel of acceptance `id` found a coin signed into it (`ids`)
	/// already spent: the operator co-signs one spend of a leaf, so either
	/// the maker completed the swap with it, or something else spent it and
	/// the acceptance, which spends every one of them, can never complete. The
	/// mailbox says the first (the swap's coins arrive, and the swap is done;
	/// before they arrive, a notice of one of them pending, while the
	/// operator has not co-signed the swap's transfer or its keepers have not
	/// acknowledged it, and the swap is then never cancelled:
	/// [`Self::swap_cancel_pending`]);
	/// the wallet's other stores of the mnemonic say the second, read at once
	/// when the respend was refused (a catch-up: a second device gave the coin
	/// to a round or paid with it).
	/// Then the swap is cancelled and the coins still the wallet's are free:
	/// no respend is needed for an acceptance that can never complete. When
	/// neither says it yet, the coins stay held for the swap and the answer
	/// says so; a later cancel asks again.
	fn swap_cancel_spent(&mut self, id: &str, ids: &[String], message: &str) -> Result<Value, Error> {
		let (first_mailbox, first_ok) = match self.mailbox_checked() {
			Ok((v, complete)) => (v, Some(complete)),
			Err(e) => (json!({"error": e.to_string()}), None),
		};
		if self.swap_paid(id)? {
			return Ok(json!({"swap": id, "cancelled": false, "done": true, "error": message,
				"note": "the maker completed the swap: what it pays the wallet has arrived"}));
		}
		// The refused respend had the wallet catch up with its other stores
		// (`take_transfer_answer`). Read again after it: a completion the
		// operator signed between the first read and the catch-up (which then
		// shows the coin spent by a signed transfer) has posted what the swap
		// pays by now.
		let (mailbox, complete) = match first_ok {
			Some(_) => match self.mailbox_checked() {
				Ok((v, c)) => (v, c),
				Err(e) => (json!({"error": e.to_string()}), false),
			},
			None => (first_mailbox, false),
		};
		let named = leaf_named(message);
		// Only a coin that can never come back ([`Self::acceptance_coin_gone`]):
		// one given to a refresh, or forfeited in a round not final, is live
		// again if that round is dropped, and the maker can then complete.
		let given_up = self.given_up_set()?;
		let gone: Vec<String> = ids.iter().filter(|l| {
			self.store.coin(l).ok().flatten().is_some_and(|c| Self::acceptance_coin_gone(&c, &given_up))
		}).cloned().collect();
		if self.swap_paid(id)? {
			return Ok(json!({"swap": id, "cancelled": false, "done": true, "error": message,
				"note": "the maker completed the swap: what it pays the wallet has arrived"}));
		}
		// What the swap pays the wallet pending, its transfer recorded and not
		// co-signed, or co-signed and its coin not taken yet: the maker
		// completed the swap, and spent the coin with it. Never read as spent
		// elsewhere, whatever the catch-up shows and however complete the
		// read.
		let coming = self.swap_coming(id)?;
		if !coming.is_empty() {
			let mut out = self.swap_cancel_pending(id, ids, coming)?;
			out["error"] = json!(message);
			out["mailbox"] = mailbox;
			return Ok(out);
		}
		// Only on a complete mailbox read: the maker's completion posts what the
		// swap pays the wallet there as the operator co-signs it, so waiting or
		// unread messages may still carry what the swap pays.
		if !complete {
			for l in ids {
				if self.store.coin(l)?.is_some_and(|c| c.state == "live") {
					self.store.set_coin_state(l, "offered", &format!("swap {}", id))?;
				}
			}
			return Ok(json!({"swap": id, "cancelled": false, "unknown": true, "error": message, "mailbox": mailbox,
				"note": "a coin signed into the acceptance is already spent, and the mailbox still has waiting or unread messages that may \
				carry what the swap pays: the coins stay held for the swap; cancel again shortly"}));
		}
		if !gone.is_empty() && named.as_ref().is_none_or(|n| gone.contains(n)) {
			let note = format!("swap {}", id);
			let mut freed = vec![];
			for l in ids {
				if self.store.coin(l)?.is_some_and(|c| c.state == "live" || (c.state == "offered" && c.note == note)) {
					self.store.set_coin_state(l, "live", "")?;
					freed.push(l.clone());
				}
			}
			self.store.set_swap(id, "cancelled", None)?;
			return Ok(json!({"swap": id, "cancelled": true, "spent_elsewhere": gone, "freed": freed,
				"note": "a coin signed into the acceptance was spent elsewhere (by another device of this wallet's): the acceptance can \
				never complete, and the wallet's other coins in it are free"}));
		}
		for l in ids {
			if self.store.coin(l)?.is_some_and(|c| c.state == "live") {
				self.store.set_coin_state(l, "offered", &format!("swap {}", id))?;
			}
		}
		Ok(json!({"swap": id, "cancelled": false, "acceptance_stands": true, "error": message, "mailbox": mailbox,
			"note": "a coin signed into the acceptance is already spent, and neither the mailbox nor the wallet's other stores say by \
			what yet: the coins stay held for the swap; cancel again shortly"}))
	}

	/// Whether swap `id`, which the wallet accepted, completed: it is done,
	/// or the wallet holds a coin under the owner nonce of one of its own
	/// outputs in the acceptance (those past the offer's: what the swap pays
	/// it, and its change, whose nonces it drew; the maker chooses its own
	/// outputs' nonces) whose record spends one of the wallet's own inputs of
	/// the acceptance, which only the swap's own transfer does. It is then
	/// recorded done, whatever order the mailbox read and a catch-up ran in (a
	/// catch-up that saw the coins spent first leaves no coin held for the
	/// swap for the mailbox to mark it done by).
	fn swap_paid(&mut self, id: &str) -> Result<bool, Error> {
		let Some((_, offer, accept, state)) = self.store.swap(id)? else { return Ok(false) };
		if state == "done" {
			return Ok(true);
		}
		let (Ok(offer), Some(Ok(accept))) = (serde_json::from_str::<Value>(&offer), accept.as_deref().map(serde_json::from_str::<Value>)) else {
			return Ok(false);
		};
		let n_out = offer["outputs"].as_array().map_or(0, |a| a.len());
		let n_in = offer["inputs"].as_array().map_or(0, |a| a.len());
		// The owner nonces of the wallet's own coins the acceptance spends.
		let mut mine: Vec<[u8; 32]> = vec![];
		for i in accept["inputs"].as_array().into_iter().flatten().skip(n_in) {
			if let Some(c) = self.store.coin(i["leaf_id"].as_str().unwrap_or(""))? {
				mine.push(c.owner_nonce);
			}
		}
		for o in accept["outputs"].as_array().into_iter().flatten().skip(n_out) {
			let Ok(n) = unhex32(o["owner_nonce"].as_str().unwrap_or("")) else { continue };
			let Some(leaf) = self.store.nonce(&n)?.and_then(|r| r.leaf_id) else { continue };
			let Some(c) = self.store.coin(&leaf)? else { continue };
			let spends_mine = match Self::record_of(&c) {
				Ok(CoinRecord::Transfer(t)) => t.inputs.iter().any(|i| mine.contains(&owner_of(&i.coin).1)),
				_ => false,
			};
			if spends_mine {
				self.store.set_swap(id, "done", None)?;
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// The coins pending for the wallet (D61, [`Self::pending_coins`]) that
	/// are outputs of the wallet's own in swap `id`, which it accepted: each
	/// notice whose owner key the wallet derives from the owner nonce of one
	/// of its outputs in the acceptance (those past the offer's: what the
	/// swap pays it, and its change). The operator records an owner key once,
	/// so only the swap's own transfer pays one: the maker completed the
	/// swap, and what it pays the wallet has not come yet (the operator has
	/// not co-signed it, or has and its coin waits in the mailbox for its
	/// keepers' acknowledgements, or came after the last read). Read as the
	/// last mailbox read left them ([`Self::check_pending`]).
	fn swap_coming(&self, id: &str) -> Result<Vec<Value>, Error> {
		let Some((_, offer, Some(accept), _)) = self.store.swap(id)? else { return Ok(vec![]) };
		let (Ok(offer), Ok(accept)) = (serde_json::from_str::<Value>(&offer), serde_json::from_str::<Value>(&accept)) else {
			return Ok(vec![]);
		};
		let n_out = offer["outputs"].as_array().map_or(0, |a| a.len());
		let mut owners = BTreeSet::new();
		for o in accept["outputs"].as_array().into_iter().flatten().skip(n_out) {
			let Ok(n) = unhex32(o["owner_nonce"].as_str().unwrap_or("")) else { continue };
			if self.store.nonce(&n)?.is_some() {
				owners.insert(hex(&self.keys.leaf_xonly(&n)?.serialize()));
			}
		}
		if owners.is_empty() {
			return Ok(vec![]);
		}
		let now = self.now()?.to_consensus_u32();
		Ok(self.pending_coins(now)?.into_iter().filter(|v| v["owner"].as_str().is_some_and(|o| owners.contains(o))).collect())
	}

	/// The answer of a cancel of acceptance `id` that found what the swap
	/// pays the wallet pending (`coming`, [`Self::swap_coming`]): the maker
	/// completed it, so it is never called cancelled, nothing of it is freed,
	/// and each coin of `ids` the store holds live is held for the swap
	/// again; the next cancel, once the coin has come or its notice is
	/// withdrawn, answers `done` or goes on as before. `unknown` stays set, as
	/// on every answer that asks for another cancel shortly.
	fn swap_cancel_pending(&mut self, id: &str, ids: &[String], coming: Vec<Value>) -> Result<Value, Error> {
		for l in ids {
			if self.store.coin(l)?.is_some_and(|c| c.state == "live") {
				self.store.set_coin_state(l, "offered", &format!("swap {}", id))?;
			}
		}
		Ok(json!({"swap": id, "cancelled": false, "unknown": true, "pending": coming,
			"note": "the maker completed the swap: the operator recorded the transfer that pays the wallet the coins in pending, which \
			have not come yet (the operator has not co-signed it, or its keepers have not acknowledged it, or its coin is not read yet): \
			the swap is not cancelled and the coins signed into the acceptance stay held for it; read the mailbox, or run swap cancel \
			again, shortly"}))
	}

	/// Whether `rows` holds a shallow subset that can cancel an acceptance
	/// immediately out of round (below `depth_limit`, covering margins, and
	/// leaving at least `min_leaf`), checked without drawing or storing a nonce.
	fn can_respend_shallow_now(&mut self, rows: &[CoinRow]) -> Result<bool, Error> {
		let info = self.server_info()?;
		let n = self.keys.owner_nonce()?;
		let probe = NewLeaf { lock_landing: None,
			lock: None, v2: false, owner: self.keys.leaf_xonly(&n)?, owner_nonce: n,
			creator_nonce: random32(), exit_delay: self.exit_delay(), htlc: None, landing: None,
		};
		let Ok((asset, inputs, value)) = self.respend_plan(rows.to_vec(), &probe, true) else {
			return Ok(false);
		};
		if depth_limit(&info).is_some_and(|limit| inputs.iter().any(|i| i.coin.hops >= limit)) {
			return Ok(false);
		}
		Ok(Self::min_leaf(&info, asset).is_ok_and(|min| value >= min.max(1)))
	}

	/// Spends `rows`, coins of one asset, to one fresh leaf of the wallet's
	/// own, through the server, with the margins a transfer leaves.
	pub(crate) fn respend_to_self(&mut self, rows: Vec<CoinRow>) -> Result<Value, Error> {
		Ok(self.respend_to_self_inputs(rows, false)?.0)
	}

	/// Like [`Self::respend_to_self`], also returning the leaf ids actually
	/// spent (excluding any coins at or below the operator's least margin
	/// skipped by [`Self::respend_plan`], and, when `prefer_shallow` is true,
	/// any depth-limit coins bypassed in favor of a viable shallow subset).
	fn respend_to_self_inputs(&mut self, rows: Vec<CoinRow>, prefer_shallow: bool) -> Result<(Value, Vec<String>), Error> {
		let mut leaf = self.own_leaf("cancel")?;
		let (asset, inputs, value) = self.respend_plan(rows, &leaf, prefer_shallow)?;
		let spent_ids: Vec<String> = inputs.iter().map(|i| i.row.leaf_id.clone()).collect();
		// A coin of a supervised asset goes back into a landing leaf at the
		// wallet's own landing; the plan sized it with a leaf of the same shape.
		let info = self.server_info()?;
		leaf.landing = self.landing_rule(&info, asset)?.map(|l| l.terms(asset, value)).transpose()
			.map_err(|e| Error::Refused(e.to_string()))?;
		leaf.v2 &= leaf.landing.is_none();
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let answer = self.transfer(&inputs, &[Out { payer_mailbox: None, asset, value, leaf, mailbox, until: None }], &[])?;
		Ok((answer, spent_ids))
	}

	/// What [`Self::respend_to_self`] of `rows` would leave the wallet, and
	/// its fee, before anything is signed: `(asset, value, fee)`.
	pub(crate) fn respend_quote(&mut self, rows: Vec<CoinRow>) -> Result<(AssetId, u64, u64), Error> {
		let n = self.keys.owner_nonce()?;
		let leaf = NewLeaf { lock_landing: None, lock: None, v2: false, owner: self.keys.leaf_xonly(&n)?, owner_nonce: n, creator_nonce: random32(), exit_delay: self.exit_delay(), htlc: None, landing: None };
		let (asset, inputs, value) = self.respend_plan(rows, &leaf, false)?;
		let spent: u64 = inputs.iter().map(|i| i.coin.value).sum();
		Ok((asset, value, spent.saturating_sub(value)))
	}

	/// The inputs of a transfer of `rows` into `leaf`, and the value it
	/// holds after every margin. A coin that covers the full target margin
	/// leaves it; a smaller coin that still covers the operator's least margin
	/// leaves `value - 1`; any coin at or below the least margin is skipped,
	/// and the respend is refused only when no coin can cover it.
	fn respend_plan(&mut self, rows: Vec<CoinRow>, leaf: &NewLeaf, prefer_shallow: bool) -> Result<(AssetId, Vec<In>, u64), Error> {
		let Some(first) = rows.first() else {
			return Err(Error::Refused("the coins do not cover the margins of a transfer to the wallet itself".into()));
		};
		let asset = AssetId::from_str(&first.asset).map_err(|e| Error::Store(e.to_string()))?;
		let info = self.server_info()?;
		let margins = self.margins(&info, asset)?;
		let mut inputs = vec![];
		for row in rows {
			let (_, a) = self.held(&row)?;
			let vsize = self.checkpoint_vsize(&a.valid)?;
			let m = margins.margin(vsize);
			let least = margins.least(vsize);
			let cp_margin = if a.valid.value > m {
				m
			} else if a.valid.value > least {
				a.valid.value - 1
			} else {
				continue;
			};
			inputs.push(In { lock: None, checkpoint_value: a.valid.value - cp_margin, row, coin: a.valid });
		}
		if inputs.is_empty() {
			return Err(Error::Refused("the coins do not cover the margins of a transfer to the wallet itself".into()));
		}
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let probe = Out { payer_mailbox: None, asset, value: 1, leaf: *leaf, mailbox, until: None };
		let explicit = [probe.explicit(self)];
		// When cancelling an acceptance holding both shallow and depth-limit
		// coins (`prefer_shallow`), re-spending the shallow coins alone voids
		// the acceptance immediately out of round (and frees the deep coins)
		// instead of failing the whole transfer with `depth_limit`, provided
		// the shallow output meets `min_leaf`.
		if prefer_shallow
			&& let Some(limit) = depth_limit(&info)
			&& inputs.iter().any(|i| i.coin.hops >= limit)
		{
			let shallow: Vec<&ValidCoin> = inputs.iter().filter(|i| i.coin.hops < limit).map(|i| &i.coin).collect();
			if !shallow.is_empty() {
				let min = Self::min_leaf(&info, asset)?.max(1);
				let margin = self.reassignment_margin(&shallow, &explicit, &margins)?;
				let kept: u64 = inputs.iter().filter(|i| i.coin.hops < limit).map(|i| i.checkpoint_value).sum();
				if let Some(value) = kept.checked_sub(margin).filter(|v| *v >= min) {
					let shallow_ins: Vec<In> = inputs.iter().filter(|i| i.coin.hops < limit).cloned().collect();
					let shallow_out = Out { value, ..probe };
					if self.transfer_margins_within_bound(&shallow_ins, &[shallow_out], &[]).is_ok() {
						return Ok((asset, shallow_ins, value));
					}
				}
			}
		}
		let all: Vec<&ValidCoin> = inputs.iter().map(|i| &i.coin).collect();
		let margin = self.reassignment_margin(&all, &explicit, &margins)?;
		let kept: u64 = inputs.iter().map(|i| i.checkpoint_value).sum();
		let value = kept.checked_sub(margin).filter(|v| *v > 0)
			.ok_or_else(|| Error::Refused("the coins do not cover the margins of a transfer to the wallet itself".into()))?;
		let final_out = Out { value, ..probe };
		self.transfer_margins_within_bound(&inputs, &[final_out], &[])?;
		Ok((asset, inputs, value))
	}
}

/// The record format a checkpoint with its owner's exit makes, as
/// [`arca_covenant::RECORD_FORMATS`] names it.
pub(crate) const EXIT_RECORD_FORMAT: &str = "coin-2";

/// What the other side of a payment or a trade reads, as its receive
/// request, offer or acceptance names it (`reads`): only coins it reads are
/// given to it, and a leaf it parses is of a template it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reads {
	/// The coin record with checkpoints that carry their owners' exit
	/// (`coin-2`).
	pub exit: bool,
	/// The `landing-2` leaf ([`arca_covenant::LANDING_2`]).
	pub landing_2: bool,
	/// The `htlc-3` leaf ([`arca_covenant::HTLC_3`]).
	pub htlc_3: bool,
	/// The `htlc-4` leaf ([`arca_covenant::HTLC_4`]).
	pub htlc_4: bool,
}

impl Reads {
	/// A side that reads every format: the wallet itself, or a side not
	/// known yet, whose library refuses before signing a coin it cannot
	/// read.
	pub(crate) const ALL: Reads = Reads { exit: true, landing_2: true, htlc_3: true, htlc_4: true };

	/// What the writer of `v` reads; a side that names nothing is an older
	/// build that reads none of them.
	pub(crate) fn of(v: &Value) -> Reads {
		Reads {
			exit: Wallet::reads_exit_format(v),
			landing_2: super::wallet::reads_landing_2(v),
			htlc_3: super::wallet::reads_htlc_3(v),
			htlc_4: super::wallet::reads_htlc_4(v),
		}
	}

	/// Whether a side that reads this can read a new coin whose past is the
	/// coin record `record`: none of the second format unless it reads that,
	/// and none whose past holds a `landing-2`, `htlc-3` or `htlc-4` leaf
	/// unless it reads that format.
	pub(crate) fn record(&self, record: &[u8]) -> bool {
		(self.exit || record.first() != Some(&arca_covenant::transfer::COIN_RECORD_VERSION_EXIT))
			&& ((self.landing_2 && self.htlc_3 && self.htlc_4) || !CoinRecord::from_bytes(record).is_ok_and(|r|
				(!self.landing_2 && r.has_landing_2())
				|| (!self.htlc_3 && r.has_htlc_3())
				|| (!self.htlc_4 && r.has_htlc_4())
			))
	}
}

/// Whether a coin refused with `e` may be accepted later: what it rests on
/// is not on the chain now, or the node, the server or the store did not
/// answer.

/// The store's record of [`Wallet::reread_mailbox`]: the record formats it
/// read for, and for each key still to read, its own cursor and where it
/// stops.
const MAILBOX_REREAD: &str = "mailbox_reread";

/// The most pages of the mailboxes [`Wallet::reread_mailbox`] reads in one
/// sync.
const REREAD_PAGES: usize = 10;
/// How many milliseconds of historical mailbox re-read a sliced `sync` runs
/// at most, matching `SYNC_CATCH_UP_MS` and `SYNC_HISTORY_MS`.
pub(crate) const SYNC_REREAD_MS: u64 = 1_000;

/// What a mailbox read did with the messages it took, as
/// [`Wallet::mailbox`] reports it.
struct Taken<'a> {
	accepted: &'a mut Vec<Value>,
	refused: &'a mut Vec<Value>,
	waiting: &'a mut Vec<Value>,
	held: &'a mut Vec<Value>,
	withdrawn: &'a mut Vec<Value>,
	elsewhere: &'a mut Vec<(String, String)>,
}

fn passing(e: &Error) -> bool {
	matches!(e, Error::Missing(_) | Error::Unread(_) | Error::Node(_) | Error::Unreachable(_) | Error::Store(_) | Error::Io(_))
}

fn to_out_owner(o: &Out) -> String {
	o.leaf.owner.to_string()
}

/// The operator's depth limit (`info.depth_limit`): the most reassignments
/// since a round or a board it co-signs new coins at, so a coin at it can be
/// spent out of round no more.
pub(crate) fn depth_limit(info: &Value) -> Option<usize> {
	info["depth_limit"].as_u64().map(|l| l as usize)
}

/// A coin as a swap's choice of coins reads it ([`fit_order`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct FitCoin {
	pub value: u64,
	pub expiry: u32,
	/// Its reassignments since a round or a board.
	pub hops: usize,
	/// Out of round: of kind transfer or fill, received or made by a
	/// payment out of round.
	pub out_of_round: bool,
	/// At risk out of round ([`Wallet::received_out_of_round`]): of
	/// `received` lineage, so the operator with another party could take it
	/// by signing twice, and it counts against the wallet's instant budget.
	pub at_risk: bool,
}

/// The coins a swap, or a payment over Lightning, tries alone, in order, by
/// index into `coins`: those
/// with at least [`FIT_LIFE`] left before their expiry at `now` (so the coin
/// the other side gets lives at least that long) and, for a payment under a
/// hash, outliving `lock` ([`lock_outlives`]: its lock's timeout, exit delay
/// and unroll, which may lie further off), worth at least `paid`, in
/// two tiers (D93, as amended for #892):
/// 1. coins already at risk out of round ([`FitCoin::at_risk`]) whose new
///    coins stay below `depth_limit` with room for one more (a cancel's), so
///    at most `depth_limit` − 2 deep, the smallest first: the swap's change
///    from one is at risk as the coin was, so spending it adds nothing to
///    what the wallet holds at risk;
/// 2. every other coin that may pay, the smallest first: the coins of the
///    wallet's own lineage out of round with the same room below the limit,
///    and the coins no reassignment deep (of a round or a board); of one
///    value, one out of round first. On an operator without checkpoint
///    exits the swap's change is received, at risk whole, so the smallest
///    coin that pays adds the least; with them it is at risk to nobody, and
///    the smallest still moves the least into the trade and one
///    reassignment deeper.
///
/// Whether one pays alone, with its margins and a change of none or at least
/// the smallest leaf, is the caller's to try ([`Wallet::pays_alone`]); when
/// none does, the coins are taken in D58's order. Every coin a swap may pay
/// from is final ([`Wallet::spendable`]), and so one its other side accepts
/// at once.
///
/// A swap's change rests on the reassignment with the other side's coins, so
/// it is out of round until the next round refreshes it, and without its
/// owner's exit it counts against the operator's bond and the wallet's
/// instant budget meanwhile. Taken largest first, a maker spent its one large
/// coin on every swap and held nearly all of it out of round after each
/// (#702). Taken smallest first, the newest change came first again and
/// again, one reassignment deeper each time, to the depth limit (#703).
/// Taken shallowest first, a fresh large coin was preferred over a small
/// change that paid alone, putting most of it out of round (#709). Taken only
/// from the coins within a day of the newest, a maker whose one giant coin
/// was refreshed a day after the rest had no other coin to try, and spent
/// the giant on every swap. Taken with every coin out of round first, a maker
/// spent its own change of 848,792 (at risk to nobody) on a trade of 20,000
/// while working coins paid it alone, and on an operator without checkpoint
/// exits the trade's change, at risk whole, held its instant budget full
/// until a round refreshed it (#892). A payment over Lightning taken in D58's
/// order (the largest of the latest date first) spent a maker's reserve of
/// 5,000,000 on a lock of 10,000, and the next swap spent the reserve's change.
/// Taken by the seven days alone, a working coin with seven days left was
/// tried before a reserve with 28 for a lock timing out in eight, which the
/// operator's window for a payment's timeout allows: the lock would have
/// outlived its batch (review KR15).
pub(crate) fn fit_order(coins: &[FitCoin], paid: u64, depth_limit: Option<usize>, now: u32, lock: Option<u32>) -> Vec<usize> {
	let lives = |e: u32| e == u32::MAX || (e >= now.saturating_add(FIT_LIFE) && outlives(e, lock));
	let fits = |i: &usize| coins[*i].value >= paid && lives(coins[*i].expiry);
	let roomy = |h: usize| depth_limit.is_none_or(|l| h + 2 <= l);
	let tier = |i: usize| -> Option<u8> {
		let c = &coins[i];
		match (c.out_of_round, c.at_risk) {
			(true, true) if roomy(c.hops) => Some(1),
			(true, false) if roomy(c.hops) => Some(2),
			(false, _) if c.hops == 0 => Some(2),
			_ => None,
		}
	};
	let mut out: Vec<(u8, usize)> = (0..coins.len()).filter(fits).filter_map(|i| tier(i).map(|t| (t, i))).collect();
	out.sort_by_key(|&(t, i)| (t, coins[i].value, !coins[i].out_of_round, i));
	out.into_iter().map(|(_, i)| i).collect()
}

/// The coins a trade's shaping self-payment ([`Wallet::shape_coin`]) tries
/// alone, in order, by index into `coins` (each its value, its expiry and its
/// reassignments since a round, `hops`): those worth at least `need`, with at
/// least [`FIT_LIFE`] left before their expiry at `now`, and room to shape a
/// coin the trade can give (`hops` + 3 at most `depth_limit`), the deepest
/// first and the smallest among those of one depth.
///
/// Each shaping makes its change one reassignment deeper, so a wallet
/// trading again and again uses up a coin's room three trades at a time.
/// Taken deepest first, one coin's room is used up before the next is
/// touched, and that coin goes through the next round while the others
/// still trade ([`Wallet::refresh_needed`]'s `shape`); taken largest or
/// shallowest first, every coin of the asset came to the limit together,
/// and the wallet could trade on from none while they were refreshed.
pub(crate) fn shape_order(coins: &[(u64, u32, usize)], need: u64, depth_limit: usize, now: u32) -> Vec<usize> {
	let lives = |e: u32| e == u32::MAX || e >= now.saturating_add(FIT_LIFE);
	let mut out: Vec<usize> = (0..coins.len())
		.filter(|&i| coins[i].0 >= need && lives(coins[i].1) && coins[i].2 + 3 <= depth_limit)
		.collect();
	out.sort_by_key(|&i| (std::cmp::Reverse(coins[i].2), coins[i].0, i));
	out
}

#[cfg(test)]
pub(crate) mod tests {
	use super::*;

	/// A trade's shaping tries the deepest coin with room first, the smallest
	/// of one depth first; none at three or less from the limit, none too
	/// small, none with less than seven days of life.
	#[test]
	fn shaping_uses_up_one_coin_before_the_next() {
		let now = 1_000_000u32;
		let t = now + 20 * 86_400;
		let coins = [
			(400_000, t, 0),               // 0: fresh
			(300_000, t, 2),               // 1: two deep: one shaping left
			(250_000, t, 1),               // 2: one deep
			(900_000, t, 3),               // 3: three deep: no room
			(350_000, t, 0),               // 4: fresh, smaller
			(50_000, t, 2),                // 5: too small
			(500_000, now + 86_400, 0),    // 6: a day of life
			(600_000, u32::MAX, 1),        // 7: no expiry, one deep
		];
		assert_eq!(shape_order(&coins, 100_000, 5, now), vec![1, 2, 7, 4, 0]);
		assert_eq!(shape_order(&coins, 320_000, 5, now), vec![7, 4, 0], "the two-deep coin is too small for it");
		assert!(shape_order(&coins, 1_000_000, 5, now).is_empty());
		assert_eq!(shape_order(&coins, 100_000, 3, now), vec![4, 0], "a lower limit leaves room only at depth 0");
	}

	/// The coin a refusal of the server's names: its first leaf id.
	#[test]
	fn a_refusal_names_its_leaf() {
		let id = "5aff741aaac4b9360e93b4e1d36d00fe93c63d5710068321f538b49c2342e230";
		assert_eq!(leaf_named(&format!("leaf {} is already spent: the server co-signs one spend of a leaf", id)).as_deref(), Some(id));
		assert_eq!(leaf_named(&format!("coin {} is not live (forfeited)", id.to_uppercase())).as_deref(), Some(id));
		assert_eq!(leaf_named(&format!("a margin is outside the bounds: at least 4308 of asset {}, or 756 of asset {}", id, id)), None,
			"an asset id is no leaf");
		assert_eq!(leaf_named(&format!("asset {}x", &id[..63])), None, "63 digits name no leaf");
	}

	/// A swap tries alone, in order, the coins with at least seven days of
	/// life worth at least what it pays: those already out of round with room
	/// below the depth limit, the smallest first, then those of a round or a
	/// board, the smallest first. Here every coin out of round is received
	/// change, at risk (an operator without checkpoint exits).
	#[test]
	fn a_swap_tries_out_of_round_change_first_then_fresh_coins() {
		let now = 1_000_000u32;
		let t = now + 20 * 86_400;
		let coins = fit_coins(&[
			(2_000_000_000, t + 33 * 3_600, 0, false), // 0: the giant, fresh, 33 h newer than the rest
			(30_000, t, 0, false),                     // 1: fresh
			(199_272, t, 1, true),                     // 2: change, one deep
			(50_000, t, 2, true),                      // 3: change, two deep
			(20_000, t, 0, false),                     // 4: too small
			(40_000, now + 5 * 86_400, 0, false),      // 5: five days of life: not tried alone
			(25_000, t, 4, true),                      // 6: change four deep: no room below a limit of 5
			(60_000, t, 1, false),                     // 7: fresh kind but one deep (not taken alone)
			(45_000, u32::MAX, 0, false),              // 8: no expiry (a batch without a sweep)
		], true);
		assert_eq!(fit_order(&coins, 25_000, Some(5), now, None), vec![3, 2, 1, 8, 0], "change 50k then 199k, then fresh 30k, 45k and the giant");
		assert_eq!(fit_order(&coins, 100_000, Some(5), now, None), vec![2, 0], "the 199k change before the fresh giant (#709)");
		assert_eq!(fit_order(&coins, 35_000, Some(5), now, None), vec![3, 2, 8, 0],
			"a mid-size coin before the giant 33 h newer than it, not the giant alone; the 40k of five days is not tried");
		assert_eq!(fit_order(&coins, 25_000, None, now, None), vec![6, 3, 2, 1, 8, 0], "no limit published: every change has room");
		assert!(fit_order(&coins, 3_000_000_000, Some(5), now, None).is_empty(), "no coin holds it alone");
		assert!(fit_order(&[], 1, Some(5), now, None).is_empty());
	}

	/// `(value, expiry, hops, out of round)` as [`FitCoin`]s, each coin out of
	/// round at risk when `received`, and of the wallet's own lineage when not.
	fn fit_coins(coins: &[(u64, u32, usize, bool)], received: bool) -> Vec<FitCoin> {
		coins.iter().map(|&(value, expiry, hops, out_of_round)| FitCoin { value, expiry, hops, out_of_round, at_risk: out_of_round && received })
			.collect()
	}

	/// #892: a coin of the wallet's own lineage out of round (its change from
	/// paying out of a round's coin, at risk to nobody) ranks with the coins
	/// of a round or a board, by value: a trade of 20,000 is tried first on
	/// the working coin of 100,000, never on the own coin of 848,792 while a
	/// smaller one pays it; a coin already at risk still comes first, since
	/// spending it adds nothing at risk; and the large coin is still tried
	/// when it alone pays.
	#[test]
	fn a_swap_tries_coins_at_risk_first_then_the_smallest_whatever_its_round() {
		let now = 1_000_000u32;
		let t = now + 20 * 86_400;
		let mut coins = vec![
			FitCoin { value: 848_792, expiry: t, hops: 1, out_of_round: true, at_risk: false },   // 0: own change, at risk to nobody
			FitCoin { value: 100_000, expiry: t, hops: 0, out_of_round: false, at_risk: false },  // 1: a working coin
			FitCoin { value: 150_000, expiry: t, hops: 0, out_of_round: false, at_risk: false },  // 2: a working coin
			FitCoin { value: 5_000_000, expiry: t, hops: 0, out_of_round: false, at_risk: false }, // 3: a reserve
			FitCoin { value: 120_000, expiry: t, hops: 2, out_of_round: true, at_risk: false },   // 4: own, two deep
			FitCoin { value: 300_000, expiry: t, hops: 4, out_of_round: true, at_risk: false },   // 5: own, four deep: no room below 5
		];
		assert_eq!(fit_order(&coins, 20_000, Some(5), now, None), vec![1, 4, 2, 0, 3], "the smallest that pays, the own change of 848,792 after \
			every working coin");
		assert_eq!(fit_order(&coins, 900_000, Some(5), now, None), vec![3], "only the reserve holds it");
		assert_eq!(fit_order(&coins, 200_000, Some(5), now, None), vec![0, 3], "the own change before the reserve");
		assert_eq!(fit_order(&coins, 200_000, None, now, None), vec![5, 0, 3], "no limit published: the four-deep coin has room");
		// A coin received out of round seconds ago, at risk already: first,
		// whatever its size, as spending it adds nothing at risk.
		coins.push(FitCoin { value: 999_931, expiry: t, hops: 1, out_of_round: true, at_risk: true }); // 6
		coins.push(FitCoin { value: 60_000, expiry: t, hops: 3, out_of_round: true, at_risk: true });  // 7: at risk, three deep
		coins.push(FitCoin { value: 50_000, expiry: t, hops: 4, out_of_round: true, at_risk: true });  // 8: at risk, no room
		assert_eq!(fit_order(&coins, 20_000, Some(5), now, None), vec![7, 6, 1, 4, 2, 0, 3]);
		// Of one value, the coin out of round first: it adds nothing out of round.
		let tie = [FitCoin { value: 100_000, expiry: t, hops: 0, out_of_round: false, at_risk: false },
			FitCoin { value: 100_000, expiry: t, hops: 1, out_of_round: true, at_risk: false }];
		assert_eq!(fit_order(&tie, 20_000, Some(5), now, None), vec![1, 0]);
	}

	/// Review KR15: a coin spent into a lock must outlive it. A working coin
	/// with exactly seven days of life is tried first for a swap, and for a
	/// payment whose lock it outlives; for a lock timing out in eight days
	/// (an operator's `send_timeout_seconds` of four days allows it) it is not
	/// tried at all, and the reserve with 28 days pays. A coin without an
	/// expiry (a batch without a sweep) outlives every lock.
	#[test]
	fn a_lightning_input_must_outlive_the_locks_timeout() {
		let now = 1_000_000u32;
		let exit_delay = RelativeTime::from_seconds_ceil(36 * 3_600).unwrap();
		let coins = [
			FitCoin { value: 100_000, expiry: now + FIT_LIFE, hops: 0, out_of_round: false, at_risk: false },         // 0: working, 7 days
			FitCoin { value: 5_000_000, expiry: now + 28 * 86_400, hops: 0, out_of_round: false, at_risk: false },   // 1: the reserve
			FitCoin { value: 90_000, expiry: now + 9 * 86_400, hops: 1, out_of_round: true, at_risk: true },         // 2: at risk, 9 days
			FitCoin { value: 120_000, expiry: u32::MAX, hops: 0, out_of_round: false, at_risk: false },              // 3: no expiry
		];
		assert_eq!(fit_order(&coins, 10_000, Some(5), now, None), vec![2, 0, 3, 1], "a swap: seven days are enough");
		// A lock timing out in a day: the timeout, 36 hours and a day, 3.5 days from now.
		let short = lock_outlives(now + 86_400 + 600, exit_delay);
		assert_eq!(short, now + 86_400 + 600 + exit_delay.seconds() as u32 + LOCK_UNROLL);
		assert_eq!(LOCK_UNROLL, 86_400);
		assert_eq!(fit_order(&coins, 10_000, Some(5), now, Some(short)), vec![2, 0, 3, 1], "every coin outlives it");
		// A lock timing out in eight days: 10.5 days from now.
		let long = lock_outlives(now + 8 * 86_400, exit_delay);
		assert!(coins[0].expiry < long && coins[2].expiry < long && coins[1].expiry > long);
		assert_eq!(fit_order(&coins, 10_000, Some(5), now, Some(long)), vec![3, 1],
			"neither the seven-day working coin nor the nine-day coin at risk is tried for a lock that outlives them");
		assert!(outlives(long, Some(long)) && !outlives(long - 1, Some(long)) && outlives(u32::MAX, Some(long)) && outlives(1, None));
	}

	/// An offer's or an acceptance's `landing-2` leaf, as written for another
	/// wallet, is malformed to a library that reads no `landing-2` (the
	/// covenant's `landing_from_json` is the reader every older build has),
	/// so it refuses the offer before it signs; this library reads it back
	/// as `landing-2`. The server's form, and a `landing-1` leaf's, are
	/// unchanged, and a landing that names another template is refused.
	#[test]
	fn a_landing_2_leaf_written_for_another_wallet_is_malformed_to_an_older_library() {
		let key = xonly("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
		let asset = AssetId::from_str(&"07".repeat(32)).unwrap();
		let out = |own_index: bool| Out { payer_mailbox: None, asset, value: 100_000, mailbox: key, until: None, leaf: NewLeaf { lock_landing: None, lock: None, owner: key,
			owner_nonce: [1; 32], creator_nonce: [2; 32], exit_delay: RelativeTime::from_units(1).unwrap(), htlc: None, v2: false,
			landing: Some(arca_covenant::Landing { program: [3; 20], allowance: 1_000, own_index }.terms(asset, 100_000).unwrap()) } };
		let older = |v: &Value| arca_covenant::record_json::landing_from_json(&v["landing"]);
		let two = out(true);
		let w = two.for_wallet();
		assert_eq!(w["template"], json!(arca_covenant::LANDING_2));
		assert!(older(&w).is_err(), "an older library refuses it: {}", w);
		assert!(older(&two.json()).is_ok(), "the server's form is unchanged");
		assert_eq!(Out::from_json(&w).unwrap().leaf.landing, two.leaf.landing, "read back as landing-2");
		assert_eq!(Out::from_json(&two.json()).unwrap().leaf.landing, two.leaf.landing, "the template beside the landing alone");
		let one = out(false);
		assert_eq!(one.for_wallet(), one.json(), "a landing-1 leaf is written as ever");
		assert!(older(&one.for_wallet()).is_ok());
		assert_eq!(Out::from_json(&one.for_wallet()).unwrap().leaf.landing, one.leaf.landing);
		let mut bad = w.clone();
		bad["template"] = Value::Null;
		assert!(Out::from_json(&bad).is_err(), "a landing naming landing-2 on a leaf that does not");
	}

	#[test]
	fn htlc3_and_htlc4_out_json_and_reads_compatibility() {
		use arca_covenant::transfer::{Transfer, TransferInput};
		use arca_covenant::{BoardRecord, HtlcDirection, HtlcTerms, LockLanding, LockTerms, MedianTime, Pair, Template};
		let key = xonly("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap();
		let refunder = xonly("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5").unwrap();
		let asset = AssetId::from_str(&"07".repeat(32)).unwrap();
		let delay = RelativeTime::from_units(10).unwrap();
		let timeout = MedianTime::from_consensus(1_900_000_000).unwrap();
		let p_q = [0x11; 20];
		let p_p = [0x22; 20];

		// 1. Out::json serializes htlc-3 with template = "htlc-3" and landing.
		let h3_leaf = NewLeaf {
			owner: key, owner_nonce: [1; 32], creator_nonce: [2; 32], exit_delay: delay,
			htlc: Some(HtlcTerms {
				direction: HtlcDirection::Send, payment_hash: [3; 32], timeout,
				operator_delay: RelativeTime::from_units(2).unwrap(),
			}),
			landing: Some(arca_covenant::Landing { program: p_q, allowance: 1_000, own_index: true }.terms(asset, 100_000).unwrap()),
			v2: false, lock: None, lock_landing: None,
		};
		let h3_json = Out { payer_mailbox: None, asset, value: 100_000, mailbox: key, until: None, leaf: h3_leaf.clone() }.json();
		assert_eq!(h3_json["template"], json!("htlc-3"));
		assert_eq!(h3_json["landing"]["program"], json!(hex(&p_q)));
		assert_eq!(h3_json["landing"]["allowance"], json!("1000"));

		// 2. Out::json serializes htlc-4 with template = "htlc-4", payee landing, and lock.payer_landing.
		let h4_leaf = NewLeaf {
			owner: key, owner_nonce: [4; 32], creator_nonce: [5; 32], exit_delay: delay,
			htlc: None, landing: None, v2: false,
			lock: Some(LockTerms { payment_hash: [6; 32], timeout, refunder, refund_delay: RelativeTime::from_units(20).unwrap() }),
			lock_landing: Some(LockLanding { payee_program: p_q, payer_program: p_p, asset, min_value: 99_000 }),
		};
		let h4_json = Out { payer_mailbox: Some(refunder), asset, value: 100_000, mailbox: key, until: None, leaf: h4_leaf.clone() }.json();
		assert_eq!(h4_json["template"], json!("htlc-4"));
		assert_eq!(h4_json["landing"]["program"], json!(hex(&p_q)));
		assert_eq!(h4_json["landing"]["allowance"], json!("1000"));
		assert_eq!(h4_json["lock"]["payer_landing"], json!(hex(&p_p)));
		assert_eq!(h4_json["lock"]["payer_mailbox"], json!(hex(&refunder.serialize())));

		// 3. Reads::of and Reads::record isolate htlc-3 and htlc-4 lineage from legacy landing-2-only peers.
		let sig = elements::secp256k1_zkp::schnorr::Signature::from_slice(&[1; 64]).unwrap();
		let pair = Pair { operator: sig, owner: sig };
		let board = CoinRecord::Board(BoardRecord {
			template: Template::Board1, owner: key, owner_nonce: [1; 32], operator_nonce: [2; 32],
			exit_delay: delay, asset, value: 100_000,
			chain: arca_covenant::Chain::new(elements::BlockHash::all_zeros()), operator: refunder,
			landing: Some(arca_covenant::Landing { program: p_q, allowance: 1_000, own_index: true }),
		});
		let h3_rec = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput { coin: board.clone(), checkpoint_value: 99_500, checkpoint: pair, reassignment: pair, exit: true, lock: None }],
			outputs: vec![ExplicitOutput::new(asset, 99_000, Script::new())],
			index: 0, leaf: NewLeaf { landing: Some(arca_covenant::Landing { program: p_q, allowance: 1_000, own_index: true }.terms(asset, 99_000).unwrap()), ..h3_leaf },
		}));
		let h4_rec = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput { coin: board, checkpoint_value: 99_500, checkpoint: pair, reassignment: pair, exit: true, lock: None }],
			outputs: vec![ExplicitOutput::new(asset, 99_000, Script::new())],
			index: 0, leaf: NewLeaf { lock_landing: Some(LockLanding { payee_program: p_q, payer_program: p_p, asset, min_value: 98_000 }), ..h4_leaf },
		}));
		let legacy_landing_2_only = Reads::of(&json!({"reads": ["coin-2", "landing-2"]}));
		assert_eq!(legacy_landing_2_only, Reads { exit: true, landing_2: true, htlc_3: false, htlc_4: false });
		let full_formats = Reads::of(&json!({"reads": arca_covenant::RECORD_FORMATS}));
		assert_eq!(full_formats, Reads::ALL);
		let h3_bytes = h3_rec.to_bytes().unwrap();
		let h4_bytes = h4_rec.to_bytes().unwrap();
		assert!(!legacy_landing_2_only.record(&h3_bytes), "legacy landing-2-only peer cannot read htlc-3 lineage");
		assert!(!legacy_landing_2_only.record(&h4_bytes), "legacy landing-2-only peer cannot read htlc-4 lineage");
		assert!(full_formats.record(&h3_bytes));
		assert!(full_formats.record(&h4_bytes));
		assert_eq!(super::super::wallet::template_of(&h3_rec), Some(Template::Htlc3));
		assert_eq!(super::super::wallet::template_of(&h4_rec), Some(Template::Htlc4));

		// 4. `own_ending_out` stamps `landing-2` terms with the final post-margin value on supervised assets,
		// and refuses undersized endings (`<= allowance` or `< min_leaf`) before drawing any nonce.
		use std::io::{Read, Write};
		let asset_str = asset.to_string();
		let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let node_url = format!("http://{}/", l.local_addr().unwrap());
		std::thread::spawn(move || {
			for c in l.incoming() {
				let Ok(mut c) = c else { continue };
				let mut got = vec![];
				let mut buf = [0u8; 4096];
				let mut body_start = 0usize;
				loop {
					let Ok(n) = c.read(&mut buf) else { break };
					if n == 0 { break; }
					got.extend_from_slice(&buf[..n]);
					let text = String::from_utf8_lossy(&got).to_string();
					if let Some(end) = text.find("\r\n\r\n") {
						body_start = end + 4;
						let len = text[..end].lines()
							.find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
							.unwrap_or(0);
						if got.len() >= body_start + len { break; }
					}
				}
				let req: Value = serde_json::from_slice(&got[body_start..]).unwrap_or(Value::Null);
				let answer = |call: &Value| {
					let id = call["id"].clone();
					let res = match call["method"].as_str().unwrap_or("") {
						"getblockchaininfo" => json!({"chain": "elementsregtest", "blocks": 100, "headers": 100, "bestblockhash": "00".repeat(31) + "01", "mediantime": 1_800_000_000u64, "initialblockdownload": false}),
						"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
						"getrawmempool" => json!([]),
						"getsupervisedassets" => json!([{"asset": asset_str}]),
						"getfeeexchangerates" => json!({asset_str.clone(): 100_000_000u64}),
						"getmempoolinfo" => json!({"minrelaytxfee": 0.00001, "mempoolminfee": 0.00001}),
						"dumpassetlabels" => json!({}),
						_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
					};
					json!({"id": id, "result": res, "error": null})
				};
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(answer).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		let info = json!({
			"genesis_hash": "00".repeat(32),
			"operator": refunder.to_string(),
			"assets": [{"asset": asset.to_string(), "min_leaf": "2000", "supervised": {"landing_allowance": "1000"}}],
			"fees": {"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}], "margin_multiple": 1, "max_margin_multiple": 4},
			"templates": {"version": 1, "list": ["landing-2", "htlc-3", "htlc-4"]},
		});
		let srv = super::super::wallet::operator_answering(info.clone());
		let w = super::super::wallet::wallet_at_for_tests(&srv, &node_url);
		let chain = arca_covenant::Chain::new(elements::BlockHash::all_zeros());
		let m = w.margins(&info, asset).unwrap();
		let mk_coin = |val: u64| ValidCoin {
			id: arca_covenant::LeafId([0x77; 32]),
			leaf: h4_leaf.policy(refunder, chain),
			asset,
			value: val,
			sweep: None,
			expiry: timeout,
			hops: 1,
			origin: arca_covenant::ValidOrigin::Transfer { inputs: vec![], outputs: vec![], index: 0 },
		};
		let too_small = mk_coin(1_500);
		let cp_small = w.checkpoint_margin_of(&too_small, &m).unwrap();
		assert!(w.own_ending_out("test", &info, &too_small, &m, cp_small, key).is_err());

		let ok_coin = mk_coin(50_000);
		let cp_ok = w.checkpoint_margin_of(&ok_coin, &m).unwrap();
		let (ending_out, checked) = w.own_ending_out("claimed", &info, &ok_coin, &m, cp_ok, key).unwrap();
		assert_eq!(ending_out.value, checked.value());
		let lt = ending_out.leaf.landing.expect("supervised ending must carry landing-2 terms");
		assert!(lt.own_index);
		assert_eq!(lt.program, w.keys.landing_program().unwrap());
		assert_eq!(lt.min_value, ending_out.value - 1_000);
		assert_eq!(ending_out.json()["template"], json!("landing-2"));
	}

	/// The signer's refusal of a spend for a forfeit it holds names the salt
	/// of the coin the wallet then shows as given up; a refusal for a spend,
	/// or any other refusal, names none.
	#[test]
	fn a_refusal_for_a_held_forfeit_names_the_coins_salt() {
		let salt = [0x5a; 32];
		let refusal = |code: &str, what: &str| Error::Server {
			call: "cosign_transfer".into(), status: 409, code: code.into(),
			message: format!("the signer: the signer refused: already_signed: S has already co-signed {} {} under salt {} (entry 1, for \
				the leaf of {}); the signer co-signs one spend under a salt", what, hex(&[1; 32]), hex(&salt), hex(&[2; 32])),
		};
		assert_eq!(forfeit_held(&refusal("double_spend", "the forfeit")), Some(salt));
		assert_eq!(forfeit_held(&refusal("double_spend", "the spend")), None);
		assert_eq!(forfeit_held(&refusal("in_use", "the forfeit")), None);
		assert_eq!(forfeit_held(&Error::Refused("already co-signed the forfeit under salt 00".into())), None);
	}

	/// W2.1's finding: what the library says names no command of the command
	/// line (`arca sync`, `arca exit`, `arca address`): a client without one
	/// shows it as it is. Every line of the library's code, comments and
	/// tests aside, is read for one.
	#[test]
	fn the_library_says_the_act_not_the_command() {
		let command = format!("`{} ", "arca");
		let mut found = vec![];
		for (file, text) in [("wallet.rs", include_str!("wallet.rs")), ("pay.rs", include_str!("pay.rs")), ("exit.rs", include_str!("exit.rs")),
			("round.rs", include_str!("round.rs")), ("chain.rs", include_str!("chain.rs")), ("store.rs", include_str!("store.rs"))]
		{
			let code = text.split("#[cfg(test)]").next().unwrap_or("");
			for (n, l) in code.lines().enumerate() {
				if !l.trim_start().starts_with("//") && l.contains(&command) {
					found.push(format!("{}:{}: {}", file, n + 1, l.trim()));
				}
			}
		}
		println!("lines of the library's code naming a command of the command line: {}", found.len());
		for l in &found {
			println!("  {}", l);
		}
		assert!(found.is_empty(), "{} line(s)", found.len());
	}

	/// A spelling with no command line says the act; the command line's says
	/// its commands, as the wallet always did; every slot of every note is
	/// filled either way.
	#[test]
	fn a_spelling_names_the_command_line_or_the_act() {
		use super::super::wallet::{Spelling, SYNC_NOTE, HOME_NOTE, UNREACHABLE_NOTE, REFUSED_NOTE, EXPIRED_NOTE, FEE_COIN_MISSING,
			HOME_BLOCKED_NOTE};
		let (neutral, cli) = (Spelling::default(), Spelling::command_line("arca"));
		for note in [SYNC_NOTE, HOME_NOTE, UNREACHABLE_NOTE, REFUSED_NOTE, EXPIRED_NOTE, FEE_COIN_MISSING, HOME_BLOCKED_NOTE, FORFEIT_HELD_NOTE] {
			for s in [&neutral, &cli] {
				assert!(!s.say(note).contains('{'), "a slot left: {}", s.say(note));
			}
			assert!(!neutral.say(note).contains("arca"), "{}", neutral.say(note));
		}
		println!("SYNC_NOTE, no command line: {}", neutral.say(SYNC_NOTE));
		println!("SYNC_NOTE, the command line: {}", cli.say(SYNC_NOTE));
		println!("FEE_COIN_MISSING, no command line: {}", neutral.say(FEE_COIN_MISSING));
		assert!(neutral.say(SYNC_NOTE).ends_with("Run sync at least once a day while the wallet holds a coin off the chain or waits for a \
			payment, whatever next_sync_at says; an exit takes the coin now"));
		assert!(cli.say(SYNC_NOTE).ends_with("Run `arca sync` at least once a day while the wallet holds a coin off the chain or waits \
			for a payment, whatever next_sync_at says; `arca exit` takes the coin now"));
		assert!(neutral.say(FEE_COIN_MISSING).contains("(send one to the wallet's address)"));
		assert!(cli.say(FEE_COIN_MISSING).contains("(send one to an address of `arca address`)"));
		assert!(neutral.say(HOME_BLOCKED_NOTE).contains("send one to the wallet's address"));
		assert!(cli.say(HOME_BLOCKED_NOTE).contains("send one to an address of `arca address`"));
		assert!(neutral.say(FORFEIT_HELD_NOTE).ends_with("(an exit takes it now)"));
		assert_eq!((neutral.request.as_str(), neutral.offer.as_str(), neutral.accept.as_str()), ("request:", "swap-offer:", "swap-accept:"));
		assert_eq!((cli.request.as_str(), cli.offer.as_str(), cli.accept.as_str()), ("arca:", "arca-offer:", "arca-accept:"));
	}

	/// A text the wallet is handed is read whatever its prefix, and known by
	/// what it says it is: a request made under any spelling, an older
	/// wallet's included (its older key), is a request; an offer is not one,
	/// nor a text without a prefix. No text names the product.
	#[test]
	fn a_text_is_read_whatever_its_prefix_and_known_by_what_it_holds() {
		let request = json!({"kind": REQUEST_KIND.name, "owner": "00"});
		let older = json!({(REQUEST_KIND.older): 1, "owner": "00"});
		let offer = json!({"kind": OFFER_KIND.name});
		assert_eq!(decode(REQUEST_KIND, &encode("arca:", &older), "the receive request").unwrap(), older);
		assert_eq!(decode(OFFER_KIND, &encode("offer:", &json!({(OFFER_KIND.older): 1})), "the offer").unwrap()[OFFER_KIND.older], 1);
		assert!(decode(ACCEPT_KIND, &encode("accept:", &offer), "the acceptance").is_err());
		for k in [REQUEST_KIND, OFFER_KIND, ACCEPT_KIND] {
			assert!(!k.name.contains("arca"), "{}", k.name);
		}
		for prefix in ["arca:", "request:", "leaf-pay:"] {
			assert_eq!(decode(REQUEST_KIND, &encode(prefix, &request), "the receive request").unwrap(), request);
		}
		let e = decode(REQUEST_KIND, &encode("request:", &offer), "the receive request").unwrap_err();
		assert!(e.to_string().contains("the receive request: the text is not one"), "{}", e);
		let e = decode(REQUEST_KIND, &hex(request.to_string().as_bytes()), "the receive request").unwrap_err();
		assert!(e.to_string().contains("it has no prefix"), "{}", e);
		let e = decode(REQUEST_KIND, &encode("a b:", &request), "the receive request").unwrap_err();
		assert!(e.to_string().contains("is not a word"), "{}", e);
	}

	/// A minimal mock JSON-RPC node for `pay` unit tests serving board
	/// transactions and optional fee-exchange rates. Returns `(url, genesis_hash)`.
	pub(crate) fn mock_pay_node(txs: Vec<elements::Transaction>, fee_rate: Option<(AssetId, u64)>) -> (String, elements::BlockHash) {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let tx_map: std::collections::HashMap<String, String> = txs.iter()
			.map(|t| (t.txid().to_string(), hex(&elements::encode::serialize(t)))).collect();
		let genesis_tx = elements::Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![elements::TxIn::default()], output: vec![] };
		let genesis_block = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000, prev_blockhash: elements::BlockHash::all_zeros(),
				merkle_root: elements::TxMerkleNode::from_byte_array(genesis_tx.txid().to_byte_array()),
				time: 1_799_999_000, height: 0, ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: vec![genesis_tx],
		};
		let genesis_hash = genesis_block.header.block_hash();
		let genesis_hex = hex(&elements::encode::serialize(&genesis_block));
		let genesis_hdr_hex = hex(&elements::encode::serialize(&genesis_block.header));
		let mut block = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000, prev_blockhash: genesis_hash, merkle_root: elements::TxMerkleNode::all_zeros(),
				time: 1_800_000_000, height: 1, ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: txs,
		};
		super::super::chain::commit_block_witnesses(&mut block);
		let block_hash = block.header.block_hash().to_string();
		let genesis_hash_str = genesis_hash.to_string();
		let header_hex = hex(&elements::encode::serialize(&block.header));
		let block_hex = hex(&elements::encode::serialize(&block));
		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let result = match method {
					"getblockchaininfo" => json!({
						"chain": "elementsregtest", "blocks": 1, "headers": 1,
						"bestblockhash": block_hash, "mediantime": 1_800_000_000u64, "initialblockdownload": false,
					}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" | "getsupervisedassets" => json!([]),
					"dumpassetlabels" => json!({}),
					"getmempoolinfo" => json!({"mempoolminfee": 0.00001, "minrelaytxfee": 0.00001}),
					"getfeeexchangerates" => match fee_rate {
						Some((a, r)) => json!({a.to_string(): r}),
						None => json!({}),
					},
					"getrawtransaction" => {
						let wanted = call["params"][0].as_str().unwrap_or("");
						let Some(tx_hex) = tx_map.get(wanted) else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such transaction"}});
						};
						if call["params"].get(1) == Some(&json!(true)) {
							json!({"txid": wanted, "hex": tx_hex, "blockhash": block_hash, "confirmations": 1})
						} else {
							json!(tx_hex)
						}
					},
					"getblockheader" => {
						let is_gen = call["params"][0].as_str() == Some(genesis_hash_str.as_str());
						if call["params"].get(1) == Some(&json!(false)) {
							json!(if is_gen { &genesis_hdr_hex } else { &header_hex })
						} else if is_gen {
							json!({"hash": genesis_hash_str, "confirmations": 2, "height": 0, "mediantime": 1_799_999_000u64, "poscertified": true})
						} else {
							json!({"hash": block_hash, "confirmations": 1, "height": 1, "mediantime": 1_800_000_000u64, "poscertified": true})
						}
					},
					"getblockhash" => {
						if call["params"][0].as_u64() == Some(0) {
							json!(genesis_hash_str)
						} else {
							json!(block_hash)
						}
					},
					"getblock" => {
						if call["params"][0].as_str() == Some(genesis_hash_str.as_str()) {
							json!(genesis_hex)
						} else {
							json!(block_hex)
						}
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

	/// A dust coin whose value cannot cover its own checkpoint margin is
	/// skipped by coin selection rather than clamped to a sub-floor margin
	/// (such as 2 atoms when the operator floor requires 96+).
	#[test]
	fn choose_skips_coin_that_cannot_cover_its_checkpoint_margin() {
		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let genesis_tx = elements::Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![elements::TxIn::default()], output: vec![] };
		let genesis_block = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000, prev_blockhash: elements::BlockHash::all_zeros(),
				merkle_root: elements::TxMerkleNode::from_byte_array(genesis_tx.txid().to_byte_array()),
				time: 1_799_999_000, height: 0, ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: vec![genesis_tx],
		};
		let genesis = genesis_block.header.block_hash();
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain: arca_covenant::Chain::new(genesis), operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};
		// Coin 0 is dust (value = 3) with a newer expiry so `spendable()` sorts it FIRST.
		let (dust_board, dust_tx) = make_board([0x11; 32], [0x21; 32], 3);
		// Coin 1 holds the real balance (100,000) with an older expiry.
		let (big_board, big_tx) = make_board([0x12; 32], [0x22; 32], 100_000);
		let (node, node_genesis) = mock_pay_node(vec![dust_tx.clone(), big_tx.clone()], Some((asset, 100_000_000)));
		assert_eq!(node_genesis, genesis);
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "100"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let server = super::super::wallet::operator_answering(info.clone());

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-dust", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		for (board, tx, expiry) in [(&dust_board, &dust_tx, u32::MAX), (&big_board, &big_tx, 1_900_000_000u32)] {
			let rec = CoinRecord::Board(*board).to_bytes().unwrap();
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: rec, salt: board.salt(), state: "live".into(), note: String::new(),
				expiry, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		drop(store);

		let w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let to_out = ExplicitOutput::new(asset, 80_000, leaf_probe());
		let (chosen, _margin, _change) = w.choose(&info, asset, 80_000, &[to_out], true, 1_000, 0, false, Reads::ALL, Spend::Pay).unwrap();
		assert_eq!(chosen.len(), 1, "dust coin must be skipped, not included as input 0");
		assert_eq!(chosen[0].row.leaf_id, big_board.leaf_id().to_string());
		let margins = Margins::of(&info, asset).unwrap();
		for inp in &chosen {
			let expected_cp = w.checkpoint_margin(&inp.coin, &margins).unwrap();
			assert_eq!(inp.coin.value - inp.checkpoint_value, expected_cp, "checkpoint margin must never be clamped below floor");
		}
		// `pays_alone` skips the dust coin rather than clamping.
		let spendable = w.spendable(asset, Spend::Pay).unwrap();
		let dust_in = spendable.iter().find(|c| c.row.leaf_id == dust_board.leaf_id().to_string()).unwrap();
		assert!(w.pays_alone(dust_in, &margins, 1, &[ExplicitOutput::new(asset, 1, leaf_probe())], true, 1, 0, asset).unwrap().is_none(),
			"pays_alone must skip a coin that cannot cover its checkpoint margin");
		// `respend_plan` refuses the dust coin cleanly rather than clamping.
		let mut w_mut = Wallet::open(&dir).unwrap();
		*w_mut.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let dust_row = w_mut.store.coin(&dust_board.leaf_id().to_string()).unwrap().unwrap();
		let respend_err = w_mut.respend_quote(vec![dust_row]).unwrap_err().to_string();
		assert!(respend_err.contains("do not cover the margins"), "{}", respend_err);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A startup-cached `/v1/info` with `floor_per_kvb: null` is forgotten and
	/// re-read once when the wallet's node reports a live fee rate for the
	/// asset, so the wallet picks the real checkpoint margin (>= least), never 2.
	#[test]
	fn stale_null_floor_info_refreshes_when_node_reports_fee_rate() {
		use std::io::{BufRead, BufReader, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (node, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		let info_calls = Arc::new(AtomicUsize::new(0));
		let calls_bg = info_calls.clone();
		let genesis_s = genesis.to_string();
		let op_s = op.to_string();
		let asset_s = asset.to_string();
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
					}
				}
				let body = if first.contains("/v1/witness") {
					json!({"latest": null, "stopped": false, "heads": []}).to_string()
				} else {
					let n = calls_bg.fetch_add(1, Ordering::SeqCst);
					let floor = if n == 0 { Value::Null } else { json!("250") };
					json!({
						"genesis_hash": genesis_s,
						"operator": op_s,
						"fees": {
							"floors": [{"asset": asset_s, "floor_per_kvb": floor}],
							"margin_multiple": 4,
							"max_margin_multiple": 25,
						},
						"signer_record": Value::Null,
					}).to_string()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-null-floor", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		drop(store);

		let w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		// First read caches `/v1/info` with `floor_per_kvb: null`.
		let stale_info = w.server_info().unwrap();
		assert_eq!(Margins::of(&stale_info, asset).unwrap().floor, None);
		assert_eq!(info_calls.load(Ordering::SeqCst), 1);

		// `Wallet::margins` sees `floor: None` while `chain.floor_per_kvb` is
		// `Some(_)`, invalidates cached `info`, re-reads once, and picks the
		// real floor (250) and checkpoint margin (>= least, never 2).
		let fresh = w.margins(&stale_info, asset).unwrap();
		assert_eq!(fresh.floor, Some(250));
		assert_eq!(info_calls.load(Ordering::SeqCst), 2, "cached info was forgotten and re-read once");
		let nonce = [0x44u8; 32];
		let owner = keys.leaf_xonly(&nonce).unwrap();
		let board = arca_covenant::BoardRecord {
			template: arca_covenant::Template::Board1,
			owner, owner_nonce: nonce, operator_nonce: [0x55; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			asset, value: 100_000, chain: arca_covenant::Chain::new(genesis), operator: op, landing: None,
		};
		let tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
			output: vec![board.output().txout()],
		};
		let policy = WalletPolicy::new(arca_covenant::Chain::new(genesis), op, arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap());
		let valid = CoinRecord::Board(board).resolve(&[tx], &policy).unwrap();
		let cp_margin = w.checkpoint_margin(&valid, &fresh).unwrap();
		let stale_margin = w.checkpoint_margin(&valid, &Margins::of(&stale_info, asset).unwrap()).unwrap();
		assert_eq!(stale_margin, 2, "stale null floor would have picked margin 2");
		assert!(cp_margin >= fresh.least(1) && cp_margin > 2, "refreshed margin must be real, got {}", cp_margin);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// When the operator persistently publishes `floor_per_kvb: null` while
	/// the wallet's node reports a fee rate, consecutive `margins()` calls
	/// issue at most one `/v1/info` refresh within the cooldown window.
	#[test]
	fn persistent_null_floor_is_rate_limited_by_cooldown() {
		use std::io::{BufRead, BufReader, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (node, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		let info_calls = Arc::new(AtomicUsize::new(0));
		let fail_info = Arc::new(std::sync::atomic::AtomicBool::new(false));
		let calls_bg = info_calls.clone();
		let fail_bg = fail_info.clone();
		let genesis_s = genesis.to_string();
		let op_s = op.to_string();
		let asset_s = asset.to_string();
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
					}
				}
				if first.contains("/v1/witness") {
					let body = json!({"latest": null, "stopped": false, "heads": []}).to_string();
					let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						body.len(), body);
					continue;
				}
				calls_bg.fetch_add(1, Ordering::SeqCst);
				if fail_bg.load(Ordering::SeqCst) {
					let body = json!({"code": "internal", "message": "server down"}).to_string();
					let _ = write!(stream, "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						body.len(), body);
					continue;
				}
				let body = json!({
					"genesis_hash": genesis_s,
					"operator": op_s,
					"fees": {
						"floors": [{"asset": asset_s, "floor_per_kvb": Value::Null}],
						"margin_multiple": 4,
						"max_margin_multiple": 25,
					},
					"signer_record": Value::Null,
				}).to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-null-cooldown", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		drop(store);

		let w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let info = w.server_info().unwrap();
		assert_eq!(info_calls.load(Ordering::SeqCst), 1);

		for _ in 0..5 {
			let m = w.margins(&info, asset).unwrap();
			assert_eq!(m.floor, None);
		}
		assert_eq!(info_calls.load(Ordering::SeqCst), 2, "at most 1 refresh within the cooldown window");

		// Once the cooldown expires, a failing /v1/info refresh propagates the
		// error rather than silently falling back to stale `floor: None`.
		w.floor_rechecked.borrow_mut().clear();
		fail_info.store(true, Ordering::SeqCst);
		assert!(w.margins(&info, asset).is_err(), "refresh failure must propagate instead of returning stale None");
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A multi-coin `respend_plan` (used by swap cancellation) still succeeds
	/// when one coin has `value <= m`: a coin with `least < value <= m` uses
	/// `value - 1` (which is still `>= least`), and a coin with `value <= least`
	/// is skipped while another coin covers the respend.
	#[test]
	fn respend_plan_succeeds_for_two_coins_when_one_is_small_or_dust() {
		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let genesis_tx = elements::Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![elements::TxIn::default()], output: vec![] };
		let genesis_block = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000, prev_blockhash: elements::BlockHash::all_zeros(),
				merkle_root: elements::TxMerkleNode::from_byte_array(genesis_tx.txid().to_byte_array()),
				time: 1_799_999_000, height: 0, ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: vec![genesis_tx],
		};
		let genesis = genesis_block.header.block_hash();
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain: arca_covenant::Chain::new(genesis), operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let margins = Margins::of(&info, asset).unwrap();
		let (probe_board, probe_tx) = make_board([0x31; 32], [0x41; 32], 100_000);
		let policy = WalletPolicy::new(arca_covenant::Chain::new(genesis), op, arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap());
		let probe_valid = CoinRecord::Board(probe_board).resolve(&[probe_tx], &policy).unwrap();
		let probe_vi = ValidInput {
			lock: None, coin: probe_valid.clone(), checkpoint: probe_valid.checkpoint_spent(None, false, probe_valid.value),
			checkpoint_value: probe_valid.value, checkpoint_pair: Pair { operator: dummy_sig(), owner: dummy_sig() },
			reassignment_pair: Pair { operator: dummy_sig(), owner: dummy_sig() },
		};
		let cp_vsize = probe_vi.checkpoint_tx(OutPoint::default(), &FeeSource::Reserve).unwrap().tx.vsize();
		let least = margins.least(cp_vsize);
		let target_m = margins.margin(cp_vsize);
		assert!(least < target_m, "expected headroom so least < m: least={}, m={}", least, target_m);

		// Coin 0: big coin (> m); Coin 1: mid coin (least < value <= m); Coin 2: dust coin (value <= least).
		let mid_val = least + 1;
		assert!(mid_val <= target_m);
		let dust_val = least;
		let (big_board, big_tx) = make_board([0x61; 32], [0x71; 32], 100_000);
		let (mid_board, mid_tx) = make_board([0x62; 32], [0x72; 32], mid_val);
		let (dust_board, dust_tx) = make_board([0x63; 32], [0x73; 32], dust_val);
		let (node, _) = mock_pay_node(vec![big_tx.clone(), mid_tx.clone(), dust_tx.clone()], Some((asset, 100_000_000)));
		let server = super::super::wallet::operator_answering(info.clone());

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-respend-multi", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		for (board, tx) in [(&big_board, &big_tx), (&mid_board, &mid_tx), (&dust_board, &dust_tx)] {
			let rec = CoinRecord::Board(*board).to_bytes().unwrap();
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: rec, salt: board.salt(), state: "live".into(), note: String::new(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let big_row = w.store.coin(&big_board.leaf_id().to_string()).unwrap().unwrap();
		let mid_row = w.store.coin(&mid_board.leaf_id().to_string()).unwrap().unwrap();
		let dust_row = w.store.coin(&dust_board.leaf_id().to_string()).unwrap().unwrap();
		let leaf = w.own_leaf("cancel").unwrap();

		// Case 1: 2-coin respend with big + mid (least < value <= m): both included, mid uses margin value - 1 >= least.
		let (_, inputs_mid, out_mid) = w.respend_plan(vec![big_row.clone(), mid_row.clone()], &leaf, false).unwrap();
		assert_eq!(inputs_mid.len(), 2, "both big and mid coins included");
		assert_eq!(inputs_mid[1].checkpoint_value, 1, "mid coin uses value - 1 as checkpoint margin");
		assert!(inputs_mid[1].coin.value - inputs_mid[1].checkpoint_value >= least, "mid coin margin is >= least");
		assert!(out_mid > 0);

		// Case 2: 2-coin respend with big + dust (value <= least): dust coin skipped, big coin respent.
		let (_, inputs_dust, out_dust) = w.respend_plan(vec![big_row, dust_row.clone()], &leaf, false).unwrap();
		assert_eq!(inputs_dust.len(), 1, "dust coin skipped while big coin is respent");
		assert_eq!(inputs_dust[0].row.leaf_id, big_board.leaf_id().to_string());
		assert!(out_dust > 0);

		// Case 3: dust coin alone still refused cleanly.
		let err = w.respend_plan(vec![dust_row], &leaf, false).err().expect("dust alone must be refused").to_string();
		assert!(err.contains("do not cover the margins"), "{}", err);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// In a multi-coin taker `swap_cancel`, a dust coin (`value <= least`)
	/// skipped by `respend_plan` stays `"offered"` if the respend fails before
	/// co-signature, is freed back to `"live"` (and reported under `"freed"`,
	/// not `"respent"`) once co-signature succeeds, and is also freed cleanly
	/// when another acceptance coin was already spent earlier and the mailbox
	/// confirms the swap did not complete.
	#[test]
	fn swap_cancel_frees_skipped_dust_coin_only_after_cosign() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicBool, Ordering};
		use std::sync::{Arc, Mutex};

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let genesis_tx = elements::Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![elements::TxIn::default()], output: vec![] };
		let genesis_block = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000, prev_blockhash: elements::BlockHash::all_zeros(),
				merkle_root: elements::TxMerkleNode::from_byte_array(genesis_tx.txid().to_byte_array()),
				time: 1_799_999_000, height: 0, ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: vec![genesis_tx],
		};
		let genesis = genesis_block.header.block_hash();
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain: arca_covenant::Chain::new(genesis), operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let margins = Margins::of(&info, asset).unwrap();
		let (probe_board, probe_tx) = make_board([0x81; 32], [0x91; 32], 100_000);
		let policy = WalletPolicy::new(arca_covenant::Chain::new(genesis), op, arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap());
		let probe_valid = CoinRecord::Board(probe_board).resolve(&[probe_tx], &policy).unwrap();
		let probe_vi = ValidInput {
			lock: None, coin: probe_valid.clone(), checkpoint: probe_valid.checkpoint_spent(None, false, probe_valid.value),
			checkpoint_value: probe_valid.value, checkpoint_pair: Pair { operator: dummy_sig(), owner: dummy_sig() },
			reassignment_pair: Pair { operator: dummy_sig(), owner: dummy_sig() },
		};
		let cp_vsize = probe_vi.checkpoint_tx(OutPoint::default(), &FeeSource::Reserve).unwrap().tx.vsize();
		let least = margins.least(cp_vsize);

		let (big_board, big_tx) = make_board([0x82; 32], [0x92; 32], 100_000);
		let (dust_board, dust_tx) = make_board([0x83; 32], [0x93; 32], least);
		let (big2_board, big2_tx) = make_board([0x84; 32], [0x94; 32], 100_000);
		let (dust2_board, dust2_tx) = make_board([0x85; 32], [0x95; 32], least);
		let (node, _) = mock_pay_node(
			vec![big_tx.clone(), dust_tx.clone(), big2_tx.clone(), dust2_tx.clone()],
			Some((asset, 100_000_000)),
		);

		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		let allow_cosign = Arc::new(AtomicBool::new(false));
		let cosigned_inputs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
		let allow_bg = allow_cosign.clone();
		let inputs_bg = cosigned_inputs.clone();
		let info_bg = info.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		let boards_bg = vec![
			(big_board, big_tx.clone()),
			(dust_board, dust_tx.clone()),
			(big2_board, big2_tx.clone()),
			(dust2_board, dust2_tx.clone()),
		];
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/challenge") {
					("200 OK", json!({"challenge": hex(&[0xaa; 32])}).to_string())
				} else if first.contains("/v1/mailbox_read") {
					("200 OK", json!({"messages": [], "notices": [], "next_after": "0"}).to_string())
				} else if first.contains("/v1/cosign_transfer") {
					if allow_bg.load(Ordering::SeqCst) {
						let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
						let ins: Vec<String> = req["inputs"].as_array().into_iter().flatten()
							.filter_map(|i| i["leaf_id"].as_str().map(str::to_string)).collect();
						*inputs_bg.lock().unwrap() = ins;
						let outs = cosign_mock_transfer(&req, &boards_bg, &op_key_bg, genesis_bg);
						("200 OK", json!({"transfer_id": "t-cancel-1", "outputs": outs, "signer_record": Value::Null}).to_string())
					} else {
						("400 Bad Request", json!({"error": {"code": "margin", "message": "not now"}}).to_string())
					}
				} else {
					("200 OK", json!({}).to_string())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-swap-cancel-dust", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let big_id = big_board.leaf_id().to_string();
		let dust_id = dust_board.leaf_id().to_string();
		let big2_id = big2_board.leaf_id().to_string();
		let dust2_id = dust2_board.leaf_id().to_string();
		for (board, tx, state, note) in [
			(&big_board, &big_tx, "offered", "swap s1"),
			(&dust_board, &dust_tx, "offered", "swap s1"),
			(&big2_board, &big2_tx, "spent", "transfer prev"),
			(&dust2_board, &dust2_tx, "offered", "swap s2"),
		] {
			let rec = CoinRecord::Board(*board).to_bytes().unwrap();
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: rec, salt: board.salt(), state: state.into(), note: note.into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept1 = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": big_id}, {"leaf_id": dust_id}], "outputs": []}).to_string();
		store.put_swap("s1", "taker", &offer).unwrap();
		store.set_swap("s1", "accepted", Some(&accept1)).unwrap();
		let accept2 = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": big2_id}, {"leaf_id": dust2_id}], "outputs": []}).to_string();
		store.put_swap("s2", "taker", &offer).unwrap();
		store.set_swap("s2", "accepted", Some(&accept2)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// Before co-signature succeeds, a failed respend leaves both coins offered for the swap.
		let refused = w.swap_cancel("s1").unwrap();
		assert_eq!(refused["cancelled"], json!(false));
		assert_eq!(refused["acceptance_stands"], json!(true));
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		let big_c = w.store.coin(&big_id).unwrap().unwrap();
		let dust_c = w.store.coin(&dust_id).unwrap().unwrap();
		assert_eq!((big_c.state.as_str(), big_c.note.as_str()), ("offered", "swap s1"));
		assert_eq!((dust_c.state.as_str(), dust_c.note.as_str()), ("offered", "swap s1"));

		// Once co-signature succeeds, only large_coin is respent; dust_coin is freed to live.
		allow_cosign.store(true, Ordering::SeqCst);
		let done = w.swap_cancel("s1").unwrap();
		assert_eq!(done["cancelled"], json!(true));
		assert_eq!(*cosigned_inputs.lock().unwrap(), vec![big_id.clone()]);
		assert_eq!(done["respent"], json!([big_id]));
		assert_eq!(done["freed"], json!([dust_id]));
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "cancelled");
		assert_eq!(w.store.coin(&big_id).unwrap().unwrap().state, "spent");
		let dust_after = w.store.coin(&dust_id).unwrap().unwrap();
		assert_eq!((dust_after.state.as_str(), dust_after.note.as_str()), ("live", ""));

		// Edge case: large_coin was already spent earlier while dust_coin remained offered.
		let done2 = w.swap_cancel("s2").unwrap();
		assert_eq!(done2["cancelled"], json!(true));
		assert_eq!(done2["freed"], json!([dust2_id]));
		assert_eq!(w.store.swap("s2").unwrap().unwrap().3, "cancelled");
		let dust2_after = w.store.coin(&dust2_id).unwrap().unwrap();
		assert_eq!((dust2_after.state.as_str(), dust2_after.note.as_str()), ("live", ""));

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// When a multi-coin taker `swap_cancel` respend lost its HTTP 200 answer
	/// (leaving `large_coin` `"sending"` with a standing `"requested"` transfer
	/// and a skipped `dust_coin` `"offered"` for the swap), retrying
	/// `swap_cancel` completes cancellation via `swap_cancel_sending`, marks
	/// `large_coin` `"spent"`, frees `dust_coin` back to `"live"`, and reports
	/// `respent` vs `freed` accurately.
	#[test]
	fn swap_cancel_sending_frees_skipped_dust_coin_on_retry() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicBool, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let genesis_tx = elements::Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![elements::TxIn::default()], output: vec![] };
		let genesis_block = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000, prev_blockhash: elements::BlockHash::all_zeros(),
				merkle_root: elements::TxMerkleNode::from_byte_array(genesis_tx.txid().to_byte_array()),
				time: 1_799_999_000, height: 0, ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: vec![genesis_tx],
		};
		let genesis = genesis_block.header.block_hash();
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain: arca_covenant::Chain::new(genesis), operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let margins = Margins::of(&info, asset).unwrap();
		let (probe_board, probe_tx) = make_board([0xa1; 32], [0xb1; 32], 100_000);
		let policy = WalletPolicy::new(arca_covenant::Chain::new(genesis), op, arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap());
		let probe_valid = CoinRecord::Board(probe_board).resolve(&[probe_tx], &policy).unwrap();
		let probe_vi = ValidInput {
			lock: None, coin: probe_valid.clone(), checkpoint: probe_valid.checkpoint_spent(None, false, probe_valid.value),
			checkpoint_value: probe_valid.value, checkpoint_pair: Pair { operator: dummy_sig(), owner: dummy_sig() },
			reassignment_pair: Pair { operator: dummy_sig(), owner: dummy_sig() },
		};
		let cp_vsize = probe_vi.checkpoint_tx(OutPoint::default(), &FeeSource::Reserve).unwrap().tx.vsize();
		let least = margins.least(cp_vsize);

		let big_nonce = [0xa2; 32];
		let big_kp = keys.leaf(&big_nonce).unwrap();
		let (big_board, big_tx) = make_board(big_nonce, [0xb2; 32], 100_000);
		let (dust_board, dust_tx) = make_board([0xa3; 32], [0xb3; 32], least);
		let (node, _) = mock_pay_node(vec![big_tx.clone(), dust_tx.clone()], Some((asset, 100_000_000)));

		let out_nonce = [0xa4; 32];
		let out_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&out_nonce).unwrap(),
			owner_nonce: out_nonce,
			creator_nonce: [0xb4; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
		let (signed_req_body, signed_records) = build_signed_transfer(
			&[(&big_board, &big_tx, 99_000, &big_kp)],
			&[(asset, 98_000, out_leaf, mailbox)],
			&op_key, genesis,
		);
		let signed_outs_bg = vec![json!({"leaf_id": signed_records[0].0, "record": hex(&signed_records[0].1)})];

		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		let answer_ok = Arc::new(AtomicBool::new(false));
		let ok_bg = answer_ok.clone();
		let info_bg = info.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/cosign_transfer") {
					if ok_bg.load(Ordering::SeqCst) {
						("200 OK", json!({"transfer_id": "t-cancel-retry-1", "outputs": signed_outs_bg, "signer_record": Value::Null}).to_string())
					} else {
						("500 Internal Server Error", json!({"code": "internal", "message": "timeout"}).to_string())
					}
				} else {
					("200 OK", json!({}).to_string())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-swap-cancel-sending-dust", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let big_id = big_board.leaf_id().to_string();
		let dust_id = dust_board.leaf_id().to_string();
		store.put_nonce(&out_nonce, &out_leaf.owner.serialize(), "cancel").unwrap();
		let req_body = signed_req_body.to_string();
		let req_inputs = serde_json::to_string(&vec![big_id.clone()]).unwrap();
		let req_id = store.put_transfer(&req_body, &req_inputs).unwrap();
		let big_note = format!("transfer request {}", req_id);
		for (board, tx, state, note) in [
			(&big_board, &big_tx, "sending", big_note.as_str()),
			(&dust_board, &dust_tx, "offered", "swap s1"),
		] {
			let rec = CoinRecord::Board(*board).to_bytes().unwrap();
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: rec, salt: board.salt(), state: state.into(), note: note.into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": big_id}, {"leaf_id": dust_id}], "outputs": []}).to_string();
		store.put_swap("s1", "taker", &offer).unwrap();
		store.set_swap("s1", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// While the standing transfer remains unanswered, dust_coin stays offered.
		let pending = w.swap_cancel("s1").unwrap();
		assert_eq!(pending["cancelled"], json!(false));
		assert_eq!(pending["unknown"], json!(true));
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		let dust_mid = w.store.coin(&dust_id).unwrap().unwrap();
		assert_eq!((dust_mid.state.as_str(), dust_mid.note.as_str()), ("offered", "swap s1"));

		// Once the repeated transfer receives its co-signed 200 answer, cancellation completes
		// and frees the skipped dust_coin back to live.
		answer_ok.store(true, Ordering::SeqCst);
		let done = w.swap_cancel("s1").unwrap();
		assert_eq!(done["cancelled"], json!(true));
		assert_eq!(done["respent"], json!([big_id]));
		assert_eq!(done["freed"], json!([dust_id]));
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "cancelled");
		assert_eq!(w.store.coin(&big_id).unwrap().unwrap().state, "spent");
		let dust_after = w.store.coin(&dust_id).unwrap().unwrap();
		assert_eq!((dust_after.state.as_str(), dust_after.note.as_str()), ("live", ""));

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A caller passing an older `info` snapshot with `floor_per_kvb: null`
	/// while inside `FLOOR_RECHECK_COOLDOWN` still receives the non-null floor
	/// already recovered into `self.server`'s memoized `info` cache, with zero
	/// extra `/v1/info` requests.
	#[test]
	fn stale_info_reuses_memoized_non_null_floor_during_cooldown() {
		use std::io::{BufRead, BufReader, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (node, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		let info_calls = Arc::new(AtomicUsize::new(0));
		let calls_bg = info_calls.clone();
		let genesis_s = genesis.to_string();
		let op_s = op.to_string();
		let asset_s = asset.to_string();
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
					}
				}
				let body = if first.contains("/v1/witness") {
					json!({"latest": null, "stopped": false, "heads": []}).to_string()
				} else {
					let n = calls_bg.fetch_add(1, Ordering::SeqCst);
					let floor = if n == 0 { Value::Null } else { json!("250") };
					json!({
						"genesis_hash": genesis_s,
						"operator": op_s,
						"fees": {
							"floors": [{"asset": asset_s, "floor_per_kvb": floor}],
							"margin_multiple": 4,
							"max_margin_multiple": 25,
						},
						"signer_record": Value::Null,
					}).to_string()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-cached-floor", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		drop(store);

		let w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// Initial info snapshot has floor_per_kvb: null.
		let stale_info = w.server_info().unwrap();
		assert_eq!(Margins::of(&stale_info, asset).unwrap().floor, None);
		assert_eq!(info_calls.load(Ordering::SeqCst), 1);

		// First margins() call refreshes the server cache to floor 250 and starts the cooldown.
		let first = w.margins(&stale_info, asset).unwrap();
		assert_eq!(first.floor, Some(250));
		assert_eq!(info_calls.load(Ordering::SeqCst), 2);

		// Subsequent call during the cooldown with the older null-floor snapshot must
		// reuse the cached non-null floor without contacting the server again.
		let second = w.margins(&stale_info, asset).unwrap();
		assert_eq!(second.floor, Some(250));
		assert_eq!(info_calls.load(Ordering::SeqCst), 2, "must reuse memoized info without extra network I/O");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Co-signs a `POST /v1/cosign_transfer` JSON request against known board
	/// inputs, returning real `CoinRecord::Transfer` output entries as the
	/// operator server returns them.
	fn cosign_mock_transfer(
		req: &Value,
		boards: &[(arca_covenant::BoardRecord, elements::Transaction)],
		op_key: &elements::secp256k1_zkp::Keypair,
		genesis: elements::BlockHash,
	) -> Vec<Value> {
		let op = op_key.x_only_public_key().0;
		let chain = arca_covenant::Chain::new(genesis);
		let policy = WalletPolicy::new(chain, op, arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap());
		let all_txs: Vec<elements::Transaction> = boards.iter().map(|(_, tx)| tx.clone()).collect();

		let req_inputs = req["inputs"].as_array().expect("inputs");
		let req_outputs = req["outputs"].as_array().expect("outputs");
		let checkpoint_exit = req["checkpoint_exit"] == json!(true);

		let mut resolved_inputs = vec![];
		let mut owner_sigs = vec![];
		let mut board_recs = vec![];
		for inp in req_inputs {
			let leaf_id = inp["leaf_id"].as_str().expect("leaf_id");
			let cp_val: u64 = inp["checkpoint_value"].as_str().expect("checkpoint_value").parse().unwrap();
			let owner_cp = Signature::from_slice(&unhex(inp["checkpoint_sig"].as_str().expect("checkpoint_sig")).unwrap()).unwrap();
			let owner_re = Signature::from_slice(&unhex(inp["reassignment_sig"].as_str().expect("reassignment_sig")).unwrap()).unwrap();
			let (board, _) = boards.iter().find(|(b, _)| b.leaf_id().to_string() == leaf_id).expect("known board input");
			let rec = CoinRecord::Board(*board);
			let valid = rec.resolve(&all_txs, &policy).unwrap();
			resolved_inputs.push((valid, cp_val));
			owner_sigs.push((owner_cp, owner_re));
			board_recs.push((rec, cp_val));
		}

		let mut leaves = vec![];
		let mut explicit_outs = vec![];
		for out in req_outputs {
			let mut o = Out::from_json(out).unwrap();
			// The leaf of a payment over Lightning, which no wallet reads
			// from another's words.
			if let Some(h) = out.get("htlc") {
				assert_eq!(h["direction"], json!(arca_covenant::HtlcDirection::Send.name()));
				o.leaf.htlc = Some(arca_covenant::HtlcTerms {
					direction: arca_covenant::HtlcDirection::Send,
					payment_hash: unhex32(h["payment_hash"].as_str().unwrap()).unwrap(),
					timeout: arca_covenant::MedianTime::from_consensus(h["timeout"].as_u64().unwrap() as u32).unwrap(),
					operator_delay: RelativeTime::from_units(h["operator_delay_units"].as_u64().unwrap() as u16).unwrap(),
				});
			}
			let spk = o.leaf.policy(op, chain).script_pubkey();
			explicit_outs.push(ExplicitOutput::new(o.asset, o.value, spk));
			leaves.push(o.leaf);
		}

		let plan = TransferPlan {
			locks: vec![None; resolved_inputs.len()],
			checkpoint_exit,
			inputs: resolved_inputs,
			outputs: explicit_outs.clone(),
		};
		let mut t_inputs = vec![];
		for (k, ((rec, cp_val), (owner_cp, owner_re))) in board_recs.into_iter().zip(owner_sigs).enumerate() {
			let op_cp = sign(op_key, &plan.checkpoint_message(k).unwrap().digest);
			let op_re = sign(op_key, &plan.reassignment_message(k).unwrap().digest);
			t_inputs.push(arca_covenant::TransferInput {
				coin: rec,
				checkpoint_value: cp_val,
				checkpoint: Pair { operator: op_cp, owner: owner_cp },
				reassignment: Pair { operator: op_re, owner: owner_re },
				exit: checkpoint_exit,
				lock: None,
			});
		}

		let mut out_json = vec![];
		for (idx, leaf) in leaves.into_iter().enumerate() {
			let rec = CoinRecord::Transfer(Box::new(arca_covenant::Transfer {
				inputs: t_inputs.clone(),
				outputs: explicit_outs.clone(),
				index: idx as u8,
				leaf,
			}));
			let valid = rec.resolve(&all_txs, &policy).unwrap();
			let bytes = rec.to_bytes().unwrap();
			out_json.push(json!({"leaf_id": valid.id.to_string(), "record": hex(&bytes)}));
		}
		out_json
	}

	/// Signs a complete co-signed transfer from board inputs to new leaves,
	/// returning `(leaf_id, record_bytes)` for each output along with the
	/// matching request body JSON.
	fn build_signed_transfer(
		inputs: &[(&arca_covenant::BoardRecord, &elements::Transaction, u64, &elements::secp256k1_zkp::Keypair)],
		outputs: &[(AssetId, u64, NewLeaf, XOnlyPublicKey)],
		op_key: &elements::secp256k1_zkp::Keypair,
		genesis: elements::BlockHash,
	) -> (Value, Vec<(String, Vec<u8>)>) {
		let op = op_key.x_only_public_key().0;
		let chain = arca_covenant::Chain::new(genesis);
		let policy = WalletPolicy::new(chain, op, arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap());
		let all_txs: Vec<elements::Transaction> = inputs.iter().map(|(_, tx, _, _)| (*tx).clone()).collect();

		let mut resolved = vec![];
		for (board, _, cp_val, _) in inputs {
			let valid = CoinRecord::Board(**board).resolve(&all_txs, &policy).unwrap();
			resolved.push((valid, *cp_val));
		}
		let explicit_outs: Vec<ExplicitOutput> = outputs.iter()
			.map(|(asset, val, leaf, _)| ExplicitOutput::new(*asset, *val, leaf.policy(op, chain).script_pubkey()))
			.collect();
		let plan = TransferPlan {
			locks: vec![None; inputs.len()],
			checkpoint_exit: false,
			inputs: resolved,
			outputs: explicit_outs.clone(),
		};

		let mut req_ins = vec![];
		let mut t_inputs = vec![];
		for (k, (board, _, cp_val, owner_kp)) in inputs.iter().enumerate() {
			let cp_msg = plan.checkpoint_message(k).unwrap();
			let re_msg = plan.reassignment_message(k).unwrap();
			let owner_cp = sign(owner_kp, &cp_msg.digest);
			let owner_re = sign(owner_kp, &re_msg.digest);
			let op_cp = sign(op_key, &cp_msg.digest);
			let op_re = sign(op_key, &re_msg.digest);
			req_ins.push(json!({
				"leaf_id": board.leaf_id().to_string(),
				"checkpoint_value": cp_val.to_string(),
				"checkpoint_sig": hex(owner_cp.as_ref()),
				"reassignment_sig": hex(owner_re.as_ref()),
			}));
			t_inputs.push(arca_covenant::TransferInput {
				coin: CoinRecord::Board(**board),
				checkpoint_value: *cp_val,
				checkpoint: Pair { operator: op_cp, owner: owner_cp },
				reassignment: Pair { operator: op_re, owner: owner_re },
				exit: false,
				lock: None,
			});
		}

		let req_outs: Vec<Value> = outputs.iter().map(|(asset, value, leaf, mailbox)| {
			Out { payer_mailbox: None, asset: *asset, value: *value, leaf: *leaf, mailbox: *mailbox, until: None }.json()
		}).collect();
		let req_body = json!({"inputs": req_ins, "outputs": req_outs});

		let mut records = vec![];
		for (idx, (_, _, leaf, _)) in outputs.iter().enumerate() {
			let rec = CoinRecord::Transfer(Box::new(arca_covenant::Transfer {
				inputs: t_inputs.clone(),
				outputs: explicit_outs.clone(),
				index: idx as u8,
				leaf: *leaf,
			}));
			let valid = rec.resolve(&all_txs, &policy).unwrap();
			records.push((valid.id.to_string(), rec.to_bytes().unwrap()));
		}
		(req_body, records)
	}

	/// A mock JSON-RPC node that can toggle whether `hidden_tx` is visible to
	/// `getrawtransaction`, allowing deterministic transient `Error::Missing`
	/// (`keep_for_retry`) tests.
	fn mock_pay_node_toggle(
		txs: Vec<elements::Transaction>,
		hidden_tx: Option<elements::Transaction>,
		show_hidden: std::sync::Arc<std::sync::atomic::AtomicBool>,
		fee_rate: Option<(AssetId, u64)>,
	) -> (String, elements::BlockHash) {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::Ordering;

		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let hidden_id = hidden_tx.as_ref().map(|t| t.txid().to_string());
		let mut all_txs = txs.clone();
		if let Some(ht) = &hidden_tx {
			all_txs.push(ht.clone());
		}
		let tx_map: std::collections::HashMap<String, String> = all_txs.iter()
			.map(|t| (t.txid().to_string(), hex(&elements::encode::serialize(t)))).collect();
		let make_merkle = |list: &[elements::Transaction]| -> elements::TxMerkleNode {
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
			level.first().copied().map(elements::TxMerkleNode::from_byte_array).unwrap_or_else(elements::TxMerkleNode::all_zeros)
		};
		let genesis_tx = elements::Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![elements::TxIn::default()], output: vec![] };
		let genesis_block = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000, prev_blockhash: elements::BlockHash::all_zeros(),
				merkle_root: make_merkle(std::slice::from_ref(&genesis_tx)),
				time: 1_799_999_000, height: 0, ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: vec![genesis_tx],
		};
		let genesis_hash = genesis_block.header.block_hash();
		let genesis_hex = hex(&elements::encode::serialize(&genesis_block));
		let genesis_hdr_hex = hex(&elements::encode::serialize(&genesis_block.header));
		let mut block1 = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000, prev_blockhash: genesis_hash, merkle_root: make_merkle(&txs),
				time: 1_800_000_000, height: 1, ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: txs,
		};
		super::super::chain::commit_block_witnesses(&mut block1);
		let block1_hash = block1.header.block_hash();
		let block1_hash_str = block1_hash.to_string();
		let block1_hdr_hex = hex(&elements::encode::serialize(&block1.header));
		let block1_hex = hex(&elements::encode::serialize(&block1));

		let b2_txs = hidden_tx.into_iter().collect::<Vec<_>>();
		let mut block2 = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000, prev_blockhash: block1_hash, merkle_root: make_merkle(&b2_txs),
				time: 1_800_000_060, height: 2, ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: b2_txs,
		};
		super::super::chain::commit_block_witnesses(&mut block2);
		let block2_hash_str = block2.header.block_hash().to_string();
		let block2_hdr_hex = hex(&elements::encode::serialize(&block2.header));
		let block2_hex = hex(&elements::encode::serialize(&block2));
		let genesis_hash_str = genesis_hash.to_string();

		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let shown = show_hidden.load(Ordering::SeqCst);
				let result = match method {
					"getblockchaininfo" => json!({
						"chain": "elementsregtest",
						"blocks": if shown { 2 } else { 1 },
						"headers": if shown { 2 } else { 1 },
						"bestblockhash": if shown { &block2_hash_str } else { &block1_hash_str },
						"mediantime": if shown { 1_800_000_060u64 } else { 1_800_000_000u64 },
						"initialblockdownload": false,
					}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" | "getsupervisedassets" => json!([]),
					"dumpassetlabels" => json!({}),
					"getmempoolinfo" => json!({"mempoolminfee": 0.00001, "minrelaytxfee": 0.00001}),
					"getfeeexchangerates" => match fee_rate {
						Some((a, r)) => json!({a.to_string(): r}),
						None => json!({}),
					},
					"getrawtransaction" => {
						let wanted = call["params"][0].as_str().unwrap_or("");
						let is_hidden = hidden_id.as_deref() == Some(wanted);
						if is_hidden && !shown {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such transaction"}});
						}
						let Some(tx_hex) = tx_map.get(wanted) else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such transaction"}});
						};
						let bh = if is_hidden { &block2_hash_str } else { &block1_hash_str };
						if call["params"].get(1) == Some(&json!(true)) {
							json!({"txid": wanted, "hex": tx_hex, "blockhash": bh, "confirmations": 1})
						} else {
							json!(tx_hex)
						}
					},
					"getblockheader" => {
						let h = call["params"][0].as_str().unwrap_or("");
						let (hdr_hex, height, mt, conf) = if h == genesis_hash_str {
							(&genesis_hdr_hex, 0u64, 1_799_999_000u64, if shown { 3u64 } else { 2u64 })
						} else if h == block2_hash_str && shown {
							(&block2_hdr_hex, 2u64, 1_800_000_060u64, 1u64)
						} else {
							(&block1_hdr_hex, 1u64, 1_800_000_000u64, if shown { 2u64 } else { 1u64 })
						};
						if call["params"].get(1) == Some(&json!(false)) {
							json!(hdr_hex)
						} else {
							json!({
								"hash": h, "height": height, "confirmations": conf, "mediantime": mt,
							})
						}
					},
					"getblock" => {
						let h = call["params"][0].as_str().unwrap_or("");
						if h == genesis_hash_str {
							json!(&genesis_hex)
						} else if h == block2_hash_str && shown {
							json!(&block2_hex)
						} else {
							json!(&block1_hex)
						}
					},
					"getblockhash" => match call["params"][0].as_u64() {
						Some(0) => json!(&genesis_hash_str),
						Some(2) if shown => json!(&block2_hash_str),
						_ => json!(&block1_hash_str),
					},
					"gettxout" => json!({"confirmations": 1, "value": 1.0}),
					"scantxoutset" => json!({"success": true, "unspents": []}),
					_ => Value::Null,
				};
				json!({"id": id, "result": result, "error": Value::Null})
			};
			for mut stream in listener.incoming().flatten() {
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
				let _ = reader.read_exact(&mut body);
				let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let reply = match &parsed {
					Value::Array(calls) => Value::Array(calls.iter().map(answer).collect()),
					_ => answer(&parsed),
				};
				let payload = reply.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					payload.len(), payload);
			}
		});
		(url, genesis_hash)
	}

	/// An HTTP 200 transfer answer with `outputs: []` or omitted `outputs`
	/// must be rejected without marking inputs `"spent"`, closing the standing
	/// transfer `"done"`, or cancelling a swap / freeing skipped coins (both
	/// on initial `swap_cancel` and on `swap_cancel_sending` retry).
	#[test]
	fn transfer_answer_empty_or_missing_outputs_keeps_inputs_sending_and_swap_open() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (node_probe, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let _ = node_probe;
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain: arca_covenant::Chain::new(genesis), operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let margins = Margins::of(&info, asset).unwrap();
		let (probe_board, probe_tx) = make_board([0xc1; 32], [0xd1; 32], 100_000);
		let policy = WalletPolicy::new(arca_covenant::Chain::new(genesis), op, arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap());
		let probe_valid = CoinRecord::Board(probe_board).resolve(&[probe_tx], &policy).unwrap();
		let probe_vi = ValidInput {
			lock: None, coin: probe_valid.clone(), checkpoint: probe_valid.checkpoint_spent(None, false, probe_valid.value),
			checkpoint_value: probe_valid.value, checkpoint_pair: Pair { operator: dummy_sig(), owner: dummy_sig() },
			reassignment_pair: Pair { operator: dummy_sig(), owner: dummy_sig() },
		};
		let cp_vsize = probe_vi.checkpoint_tx(OutPoint::default(), &FeeSource::Reserve).unwrap().tx.vsize();
		let least = margins.least(cp_vsize);

		let (big_board, big_tx) = make_board([0xc2; 32], [0xd2; 32], 100_000);
		let (dust_board, dust_tx) = make_board([0xc3; 32], [0xd3; 32], least);
		let (node, _) = mock_pay_node(vec![big_tx.clone(), dust_tx.clone()], Some((asset, 100_000_000)));

		// Mode 0: outputs: []; Mode 1: omitted outputs; Mode 2: real co-signed outputs.
		let mode = Arc::new(AtomicUsize::new(0));
		let mode_bg = mode.clone();
		let info_bg = info.clone();
		let boards_bg = vec![(big_board, big_tx.clone()), (dust_board, dust_tx.clone())];
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/cosign_transfer") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					match mode_bg.load(Ordering::SeqCst) {
						0 => ("200 OK", json!({"transfer_id": "t-empty", "outputs": [], "signer_record": Value::Null}).to_string()),
						1 => ("200 OK", json!({"transfer_id": "t-missing", "signer_record": Value::Null}).to_string()),
						_ => {
							let outs = cosign_mock_transfer(&req, &boards_bg, &op_key, genesis);
							("200 OK", json!({"transfer_id": "t-real", "outputs": outs, "signer_record": Value::Null}).to_string())
						},
					}
				} else {
					("200 OK", json!({}).to_string())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-empty-outputs", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let big_id = big_board.leaf_id().to_string();
		let dust_id = dust_board.leaf_id().to_string();
		for (board, tx, state, note) in [
			(&big_board, &big_tx, "offered", "swap s1"),
			(&dust_board, &dust_tx, "offered", "swap s1"),
		] {
			let rec = CoinRecord::Board(*board).to_bytes().unwrap();
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: rec, salt: board.salt(), state: state.into(), note: note.into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": big_id}, {"leaf_id": dust_id}], "outputs": []}).to_string();
		store.put_swap("s1", "taker", &offer).unwrap();
		store.set_swap("s1", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// 1. Initial swap_cancel with outputs: [] must NOT mark inputs spent or cancel swap.
		let r0 = w.swap_cancel("s1").unwrap();
		assert_eq!(r0["cancelled"], json!(false), "{}", r0);
		assert_eq!(r0["acceptance_stands"], json!(true), "{}", r0);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&big_id).unwrap().unwrap().state, "sending");
		assert_eq!(w.store.coin(&dust_id).unwrap().unwrap().state, "offered");
		assert_eq!(w.store.transfers_in("requested").unwrap().len(), 1);

		// 2. Retry via swap_cancel_sending with omitted outputs must keep swap unsettled.
		mode.store(1, Ordering::SeqCst);
		let r1 = w.swap_cancel("s1").unwrap();
		assert_eq!(r1["cancelled"], json!(false), "{}", r1);
		assert_eq!(r1["unknown"], json!(true), "{}", r1);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&big_id).unwrap().unwrap().state, "sending");
		assert_eq!(w.store.coin(&dust_id).unwrap().unwrap().state, "offered");
		assert_eq!(w.store.transfers_in("requested").unwrap().len(), 1);

		// 3. Once the server returns real co-signed output records, retry completes cleanly.
		mode.store(2, Ordering::SeqCst);
		let r2 = w.swap_cancel("s1").unwrap();
		assert_eq!(r2["cancelled"], json!(true), "{}", r2);
		assert_eq!(r2["respent"], json!([big_id]));
		assert_eq!(r2["freed"], json!([dust_id]));
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "cancelled");
		assert_eq!(w.store.coin(&big_id).unwrap().unwrap().state, "spent");
		assert_eq!(w.store.coin(&dust_id).unwrap().unwrap().state, "live");
		assert!(w.store.transfers_in("requested").unwrap().is_empty());

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// When an own output in a 200 transfer answer is refused by `accept_coin`
	/// (for example due to a duplicate salt already held in the store),
	/// `take_transfer_answer` must fail without marking inputs `"spent"`,
	/// closing the transfer `"done"`, or cancelling the swap.
	#[test]
	fn transfer_answer_refused_own_output_keeps_inputs_sending_and_swap_open() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let chain = arca_covenant::Chain::new(genesis);
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain, operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};

		let big_nonce = [0xc4; 32];
		let big_kp = keys.leaf(&big_nonce).unwrap();
		let (big_board, big_tx) = make_board(big_nonce, [0xd4; 32], 100_000);
		let (dust_board, dust_tx) = make_board([0xc5; 32], [0xd5; 32], 100);
		let (node, _) = mock_pay_node(vec![big_tx.clone(), dust_tx.clone()], Some((asset, 100_000_000)));

		let out_nonce = [0xc6; 32];
		let out_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&out_nonce).unwrap(),
			owner_nonce: out_nonce,
			creator_nonce: [0xd6; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
		let (req_body, records) = build_signed_transfer(
			&[(&big_board, &big_tx, 99_000, &big_kp)],
			&[(asset, 98_000, out_leaf, mailbox)],
			&op_key, genesis,
		);
		let (out_id, out_bytes) = records[0].clone();
		let out_salt = out_leaf.policy(op, chain).salt;

		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		let out_id_bg = out_id.clone();
		let out_hex_bg = hex(&out_bytes);
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let body = if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&chain, 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
					json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string()
				} else if first.contains("/v1/cosign_transfer") {
					json!({
						"transfer_id": "t-dup-salt",
						"outputs": [{"leaf_id": out_id_bg, "record": out_hex_bg}],
						"signer_record": Value::Null,
					}).to_string()
				} else {
					json!({}).to_string()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-refused-own-output", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let big_id = big_board.leaf_id().to_string();
		let dust_id = dust_board.leaf_id().to_string();
		store.put_nonce(&out_nonce, &out_leaf.owner.serialize(), "cancel").unwrap();
		// Pre-populate an unrelated coin with the same salt so accept_coin refuses the output.
		let prior_nonce = [0xee; 32];
		let prior_owner = keys.leaf_xonly(&prior_nonce).unwrap();
		store.put_nonce(&prior_nonce, &prior_owner.serialize(), "board").unwrap();
		store.use_nonce(&prior_nonce, "prior-same-salt-coin").unwrap();
		store.put_coin(&CoinRow {
			leaf_id: "prior-same-salt-coin".into(), owner_nonce: prior_nonce, kind: "board".into(),
			asset: asset.to_string(), value: 10_000, record: vec![], salt: out_salt,
			state: "spent".into(), note: String::new(), expiry: u32::MAX, bases: vec![], spent_by: None,
		}).unwrap();

		let req_id = store.put_transfer(&req_body.to_string(), &serde_json::to_string(&vec![big_id.clone()]).unwrap()).unwrap();
		let big_note = format!("transfer request {}", req_id);
		for (board, tx, state, note) in [
			(&big_board, &big_tx, "sending", big_note.as_str()),
			(&dust_board, &dust_tx, "offered", "swap s1"),
		] {
			let rec = CoinRecord::Board(*board).to_bytes().unwrap();
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: rec, salt: board.salt(), state: state.into(), note: note.into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": big_id}, {"leaf_id": dust_id}], "outputs": []}).to_string();
		store.put_swap("s1", "taker", &offer).unwrap();
		store.set_swap("s1", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		let ans = w.swap_cancel("s1").unwrap();
		assert_eq!(ans["cancelled"], json!(false), "{}", ans);
		assert_eq!(ans["unknown"], json!(true), "{}", ans);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&big_id).unwrap().unwrap().state, "sending");
		assert_eq!(w.store.coin(&dust_id).unwrap().unwrap().state, "offered");
		assert_eq!(w.store.transfers_in("requested").unwrap().len(), 1);
		assert!(w.store.coin(&out_id).unwrap().is_none());

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `take_transfer_answer` rejects a valid co-signed transfer spending
	/// unrelated inputs (not `mine`) or omitting an expected own output, and
	/// succeeds idempotently on retry when an own output is already held.
	#[test]
	fn transfer_answer_wrong_inputs_or_omitted_output_rejected_and_already_held_succeeds() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let chain = arca_covenant::Chain::new(genesis);
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain, operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};

		let my_nonce = [0xc7; 32];
		let my_kp = keys.leaf(&my_nonce).unwrap();
		let (my_board, my_tx) = make_board(my_nonce, [0xd7; 32], 100_000);

		let other_nonce = [0xc8; 32];
		let other_kp = keys.leaf(&other_nonce).unwrap();
		let (other_board, other_tx) = make_board(other_nonce, [0xd8; 32], 100_000);
		let (node, _) = mock_pay_node(vec![my_tx.clone(), other_tx.clone()], Some((asset, 100_000_000)));

		// Receiver key (not in wallet store) and wallet's own change key.
		let recv_kp = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[42; 32]).unwrap();
		let recv_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: recv_kp.x_only_public_key().0,
			owner_nonce: [0xe1; 32],
			creator_nonce: [0xe2; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let change_nonce = [0xc9; 32];
		let change_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&change_nonce).unwrap(),
			owner_nonce: change_nonce,
			creator_nonce: [0xd9; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let mailbox = keys.mailbox().unwrap().x_only_public_key().0;

		// Real 2-output transfer spending my_board -> [recv_leaf, change_leaf].
		let (req_body, real_records) = build_signed_transfer(
			&[(&my_board, &my_tx, 99_000, &my_kp)],
			&[(asset, 40_000, recv_leaf, recv_leaf.owner), (asset, 58_000, change_leaf, mailbox)],
			&op_key, genesis,
		);
		// Unrelated valid 2-output transfer spending other_board -> [recv_leaf, change_leaf].
		let (_, wrong_input_records) = build_signed_transfer(
			&[(&other_board, &other_tx, 99_000, &other_kp)],
			&[(asset, 40_000, recv_leaf, recv_leaf.owner), (asset, 58_000, change_leaf, mailbox)],
			&op_key, genesis,
		);

		// Mode 0: valid transfer spending wrong inputs (other_board).
		// Mode 1: real transfer omitting our change output (only receiver output returned).
		// Mode 2: complete real transfer (both outputs).
		let mode = Arc::new(AtomicUsize::new(0));
		let mode_bg = mode.clone();
		let wrong_outs: Vec<Value> = wrong_input_records.iter()
			.map(|(id, b)| json!({"leaf_id": id, "record": hex(b)})).collect();
		let partial_outs = vec![json!({"leaf_id": real_records[0].0, "record": hex(&real_records[0].1)})];
		let full_outs: Vec<Value> = real_records.iter()
			.map(|(id, b)| json!({"leaf_id": id, "record": hex(b)})).collect();

		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let body = if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&chain, 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
					json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string()
				} else {
					let outs = match mode_bg.load(Ordering::SeqCst) {
						0 => &wrong_outs,
						1 => &partial_outs,
						_ => &full_outs,
					};
					json!({"transfer_id": "t-check", "outputs": outs, "signer_record": Value::Null}).to_string()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-wrong-in-partial-out", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let my_id = my_board.leaf_id().to_string();
		let req_id = store.put_transfer(&req_body.to_string(), &serde_json::to_string(&vec![my_id.clone()]).unwrap()).unwrap();
		store.put_nonce(&my_nonce, &my_board.owner.serialize(), "board").unwrap();
		store.use_nonce(&my_nonce, &my_id).unwrap();
		store.put_nonce(&change_nonce, &change_leaf.owner.serialize(), "change").unwrap();
		store.put_coin(&CoinRow {
			leaf_id: my_id.clone(), owner_nonce: my_nonce, kind: "board".into(), asset: asset.to_string(),
			value: my_board.value, record: CoinRecord::Board(my_board).to_bytes().unwrap(), salt: my_board.salt(),
			state: "sending".into(), note: format!("transfer request {}", req_id), expiry: u32::MAX,
			bases: vec![my_tx.txid().to_string()], spent_by: None,
		}).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// 1. Valid co-signed transfer spending unrelated inputs (other_board) is rejected.
		let err0 = w.post_transfer(req_id, &req_body, &[my_id.clone()]).unwrap_err();
		assert!(!matches!(err0, Error::Server { .. }), "{}", err0);
		assert_eq!(w.store.coin(&my_id).unwrap().unwrap().state, "sending");
		assert_eq!(w.store.transfers_in("requested").unwrap().len(), 1);

		// 2. Real transfer omitting our change output is rejected.
		mode.store(1, Ordering::SeqCst);
		let err1 = w.post_transfer(req_id, &req_body, &[my_id.clone()]).unwrap_err();
		assert!(!matches!(err1, Error::Server { .. }), "{}", err1);
		assert_eq!(w.store.coin(&my_id).unwrap().unwrap().state, "sending");
		assert_eq!(w.store.transfers_in("requested").unwrap().len(), 1);

		// 3. Pre-import our change coin (simulating a mailbox catch-up before lost-200 retry),
		// then retry with the full real transfer: idempotent `already_held` retry succeeds.
		let (change_id, change_bytes) = &real_records[1];
		let imported = w.accept_coin(change_bytes, change_id, "mailbox").unwrap();
		assert!(imported["already_held"].is_null(), "{}", imported);
		// Reset my_id back to sending to exercise the lost-200 retry path with already_held change.
		w.store.set_coin_state(&my_id, "sending", &format!("transfer request {}", req_id)).unwrap();
		mode.store(2, Ordering::SeqCst);
		let ok = w.post_transfer(req_id, &req_body, &[my_id.clone()]).unwrap();
		assert_eq!(ok["kept"][0]["leaf_id"], json!(change_id));
		assert_eq!(ok["kept"][0]["already_held"], json!("live"));
		assert_eq!(w.store.coin(&my_id).unwrap().unwrap().state, "spent");
		assert!(w.store.transfers_in("requested").unwrap().is_empty());

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// On the `swap_cancel` `gone` path, an incomplete mailbox read (a coin
	/// waiting on keeper acknowledgements, or a coin hitting a transient
	/// validation failure kept in `mailbox_retry`) must return
	/// `cancelled: false, unknown: true` without cancelling the swap or
	/// freeing offered coins. If `swap_paid` is already true, `done: true` is
	/// reported even while another mailbox message waits; once waiting coins
	/// resolve cleanly with `swap_paid == false`, cancellation completes.
	#[test]
	fn swap_cancel_waits_when_mailbox_has_waiting_keeper_or_retry_coins() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keeper_kp = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[19; 32]).unwrap();
		let keeper_pk = keeper_kp.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let chain = arca_covenant::Chain::new(genesis);
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain, operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};

		let spent_nonce = [0xe3; 32];
		let spent_kp = keys.leaf(&spent_nonce).unwrap();
		let (spent_board, spent_tx) = make_board(spent_nonce, [0xf3; 32], 100_000);
		let (held_board, held_tx) = make_board([0xe4; 32], [0xf4; 32], 50_000);
		// Unrelated coin whose base tx is initially hidden on the mock node (triggers keep_for_retry).
		let (retry_board, retry_tx) = make_board([0xe5; 32], [0xf5; 32], 25_000);
		// Swap payment coin spending spent_board -> swap_out_nonce (for swap s2).
		let swap_out_nonce = [0xe6; 32];
		let swap_out_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&swap_out_nonce).unwrap(),
			owner_nonce: swap_out_nonce,
			creator_nonce: [0xf6; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
		let (_, swap_pay_recs) = build_signed_transfer(
			&[(&spent_board, &spent_tx, 99_000, &spent_kp)],
			&[(asset, 98_000, swap_out_leaf, mailbox)],
			&op_key, genesis,
		);
		let (swap_pay_id, swap_pay_bytes) = swap_pay_recs[0].clone();

		let show_retry_tx = Arc::new(AtomicBool::new(false));
		let (node, _) = mock_pay_node_toggle(
			vec![spent_tx.clone(), held_tx.clone()],
			Some(retry_tx.clone()),
			show_retry_tx.clone(),
			Some((asset, 100_000_000)),
		);

		let head_hash = [0x55; 32];
		let ack_nonce = [0x66; 32];
		let ack_sig = arca_covenant::sign::sign_digest(
			&keeper_kp,
			&super::super::client::keeper_ack_digest(&chain, &op, 1, &head_hash, &ack_nonce),
			&[2; 32],
		);
		let head_sig = arca_covenant::sign::sign_digest(&op_key, &head_hash, &[3; 32]);
		let acked_head = json!({
			"entry": 1,
			"hash": hex(&head_hash),
			"signature": hex(head_sig.as_ref()),
			"acks": [{"key": hex(&keeper_pk.serialize()), "nonce": hex(&ack_nonce), "signature": hex(ack_sig.as_ref())}],
		});

		// Mode 0: coin waiting on keeper acks (signer_record: null) at cursor 1.
		// Mode 1: same coin with valid keeper ack, still missing retry_tx on node (enters keep_for_retry).
		// Mode 2: empty mailbox (after cursor 1 already advanced).
		let mb_mode = Arc::new(AtomicUsize::new(0));
		let mb_mode_bg = mb_mode.clone();
		let retry_id = retry_board.leaf_id().to_string();
		let retry_hex = hex(&CoinRecord::Board(retry_board).to_bytes().unwrap());
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let body = if first.contains("/v1/info") {
					info.to_string()
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&chain, 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
					json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string()
				} else if first.contains("/v1/challenge") {
					json!({"challenge": hex(&[0xaa; 32])}).to_string()
				} else if first.contains("/v1/mailbox_read") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let after: i64 = req["after"].as_str().unwrap_or("0").parse().unwrap_or(0);
					let msgs = match mb_mode_bg.load(Ordering::SeqCst) {
						0 if after < 1 => vec![json!({
							"cursor": "1", "kind": "coin", "leaf_id": retry_id,
							"record": retry_hex, "signer_record": Value::Null,
						})],
						1 if after < 1 => vec![json!({
							"cursor": "1", "kind": "coin", "leaf_id": retry_id,
							"record": retry_hex, "signer_record": acked_head,
						})],
						_ => vec![],
					};
					json!({"messages": msgs, "notices": [], "next_after": "1"}).to_string()
				} else {
					json!({}).to_string()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-cancel-mb-wait", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		store.set_meta("keepers", &json!({"keys": [keeper_pk.to_string()], "required": 1}).to_string()).unwrap();

		let spent_id = spent_board.leaf_id().to_string();
		let held_id = held_board.leaf_id().to_string();
		store.put_nonce(&retry_board.owner_nonce, &retry_board.owner.serialize(), "board").unwrap();
		store.put_nonce(&swap_out_nonce, &swap_out_leaf.owner.serialize(), "swap").unwrap();
		for (board, tx, state, note) in [
			(&spent_board, &spent_tx, "spent", "transfer elsewhere"),
			(&held_board, &held_tx, "offered", "swap s1"),
		] {
			let rec = CoinRecord::Board(*board).to_bytes().unwrap();
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: rec, salt: board.salt(), state: state.into(), note: note.into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept1 = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": spent_id}, {"leaf_id": held_id}], "outputs": []}).to_string();
		store.put_swap("s1", "taker", &offer).unwrap();
		store.set_swap("s1", "accepted", Some(&accept1)).unwrap();

		// Swap s2 has swap_out_nonce as its expected payment output.
		let accept2 = json!({
			"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": spent_id}],
			"outputs": [{"owner_nonce": hex(&swap_out_nonce)}],
		}).to_string();
		store.put_swap("s2", "taker", &offer).unwrap();
		store.set_swap("s2", "accepted", Some(&accept2)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// 1. Coin waiting on keeper acknowledgements -> unknown, does NOT cancel or free held_board.
		let r0 = w.swap_cancel("s1").unwrap();
		assert_eq!(r0["cancelled"], json!(false), "{}", r0);
		assert_eq!(r0["unknown"], json!(true), "{}", r0);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&held_id).unwrap().unwrap().state, "offered");

		// 2. If swap s2's payment coin is already held, swap_paid reports done: true even while
		// the unrelated mailbox coin is still waiting on keeper acks.
		w.accept_coin(&swap_pay_bytes, &swap_pay_id, "mailbox").unwrap();
		let r_paid = w.swap_cancel("s2").unwrap();
		assert_eq!(r_paid["cancelled"], json!(false), "{}", r_paid);
		assert_eq!(r_paid["done"], json!(true), "{}", r_paid);
		assert_eq!(w.store.swap("s2").unwrap().unwrap().3, "done");

		// 3. Coin now has keeper ack, but hits transient validation failure (hidden base tx -> keep_for_retry).
		mb_mode.store(1, Ordering::SeqCst);
		let r1 = w.swap_cancel("s1").unwrap();
		assert_eq!(r1["cancelled"], json!(false), "{}", r1);
		assert_eq!(r1["unknown"], json!(true), "{}", r1);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&held_id).unwrap().unwrap().state, "offered");
		assert!(!w.store.kept_for_retry().unwrap().is_empty());

		// Even on a subsequent empty mailbox page, the pending kept_for_retry coin keeps it unknown.
		mb_mode.store(2, Ordering::SeqCst);
		let r2 = w.swap_cancel("s1").unwrap();
		assert_eq!(r2["cancelled"], json!(false), "{}", r2);
		assert_eq!(r2["unknown"], json!(true), "{}", r2);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");

		// 4. Once the transient failure resolves (base tx appears), mailbox completes cleanly -> cancels s1.
		show_retry_tx.store(true, Ordering::SeqCst);
		let r3 = w.swap_cancel("s1").unwrap();
		assert_eq!(r3["cancelled"], json!(true), "{}", r3);
		assert_eq!(r3["freed"], json!([held_id]));
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "cancelled");
		assert_eq!(w.store.coin(&held_id).unwrap().unwrap().state, "live");
		assert!(w.store.kept_for_retry().unwrap().is_empty());

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// On the `swap_cancel` `gone` path, `MAILBOX_PAGES` truncation and
	/// backward-cursor replay must keep the swap `unknown` and preserve
	/// offered coins until a complete mailbox read finishes.
	#[test]
	fn swap_cancel_waits_when_mailbox_truncated_or_cursor_replayed() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let chain = arca_covenant::Chain::new(genesis);
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain, operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};

		let (spent_board, spent_tx) = make_board([0xe7; 32], [0xf7; 32], 100_000);
		let (held_board, held_tx) = make_board([0xe8; 32], [0xf8; 32], 50_000);
		let (node, _) = mock_pay_node(vec![spent_tx.clone(), held_tx.clone()], Some((asset, 100_000_000)));

		// Mode 0: always returns an advancing notice (hits MAILBOX_PAGES cap).
		// Mode 1: always returns cursor <= current cursor (triggers backward-cursor abort).
		// Mode 2: empty mailbox (complete).
		let mb_mode = Arc::new(AtomicUsize::new(0));
		let mb_mode_bg = mb_mode.clone();
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let body = if first.contains("/v1/info") {
					info.to_string()
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&chain, 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
					json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string()
				} else if first.contains("/v1/challenge") {
					json!({"challenge": hex(&[0xaa; 32])}).to_string()
				} else if first.contains("/v1/mailbox_read") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let after: i64 = req["after"].as_str().unwrap_or("0").parse().unwrap_or(0);
					let msgs = match mb_mode_bg.load(Ordering::SeqCst) {
						0 => {
							let next = after + 1;
							vec![json!({"cursor": next.to_string(), "kind": "withdrawn", "leaf_id": format!("n-{}", next), "reason": "noise"})]
						},
						1 => vec![json!({"cursor": after.to_string(), "kind": "withdrawn", "leaf_id": "old", "reason": "replay"})],
						_ => vec![],
					};
					json!({"messages": msgs, "notices": [], "next_after": after.to_string()}).to_string()
				} else {
					json!({}).to_string()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-cancel-mb-trunc", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let spent_id = spent_board.leaf_id().to_string();
		let held_id = held_board.leaf_id().to_string();
		for (board, tx, state, note) in [
			(&spent_board, &spent_tx, "spent", "transfer elsewhere"),
			(&held_board, &held_tx, "offered", "swap s1"),
		] {
			let rec = CoinRecord::Board(*board).to_bytes().unwrap();
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: rec, salt: board.salt(), state: state.into(), note: note.into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": spent_id}, {"leaf_id": held_id}], "outputs": []}).to_string();
		store.put_swap("s1", "taker", &offer).unwrap();
		store.set_swap("s1", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// 1. MAILBOX_PAGES truncation -> unknown, does NOT cancel or free held_board.
		let r0 = w.swap_cancel("s1").unwrap();
		assert_eq!(r0["cancelled"], json!(false), "{}", r0);
		assert_eq!(r0["unknown"], json!(true), "{}", r0);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&held_id).unwrap().unwrap().state, "offered");

		// 2. Backward-cursor replay -> unknown, does NOT cancel or free held_board.
		mb_mode.store(1, Ordering::SeqCst);
		let r1 = w.swap_cancel("s1").unwrap();
		assert_eq!(r1["cancelled"], json!(false), "{}", r1);
		assert_eq!(r1["unknown"], json!(true), "{}", r1);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&held_id).unwrap().unwrap().state, "offered");

		// 3. Complete empty mailbox -> cancels cleanly and frees held_board.
		mb_mode.store(2, Ordering::SeqCst);
		let r2 = w.swap_cancel("s1").unwrap();
		assert_eq!(r2["cancelled"], json!(true), "{}", r2);
		assert_eq!(r2["freed"], json!([held_id]));
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "cancelled");
		assert_eq!(w.store.coin(&held_id).unwrap().unwrap().state, "live");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// On the `swap_cancel_spent` (`double_spend`) path, incomplete mailbox
	/// reads (waiting on keeper acks, transient `keep_for_retry`, `MAILBOX_PAGES`
	/// truncation, and backward-cursor replay) must return
	/// `cancelled: false, unknown: true` and keep coins `"offered"`. Once
	/// resolved cleanly, cancellation either frees offered coins or reports
	/// `done: true` if the swap's payment arrives.
	#[test]
	fn swap_cancel_spent_waits_when_mailbox_incomplete_and_resolves_cleanly() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let keeper_kp = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[23; 32]).unwrap();
		let keeper_pk = keeper_kp.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let chain = arca_covenant::Chain::new(genesis);
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain, operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};

		let spent_nonce = [0xe9; 32];
		let spent_kp = keys.leaf(&spent_nonce).unwrap();
		let (spent_board, spent_tx) = make_board(spent_nonce, [0xf9; 32], 100_000);
		let (held_board, held_tx) = make_board([0xea; 32], [0xfa; 32], 50_000);
		let (retry_board, retry_tx) = make_board([0xeb; 32], [0xfb; 32], 25_000);

		let swap_out_nonce = [0xec; 32];
		let swap_out_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&swap_out_nonce).unwrap(),
			owner_nonce: swap_out_nonce,
			creator_nonce: [0xfc; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
		let (_, swap_pay_recs) = build_signed_transfer(
			&[(&spent_board, &spent_tx, 99_000, &spent_kp)],
			&[(asset, 98_000, swap_out_leaf, mailbox)],
			&op_key, genesis,
		);
		let (swap_pay_id, swap_pay_bytes) = swap_pay_recs[0].clone();

		let show_retry_tx = Arc::new(AtomicBool::new(false));
		let (node, _) = mock_pay_node_toggle(
			vec![spent_tx.clone(), held_tx.clone()],
			Some(retry_tx.clone()),
			show_retry_tx.clone(),
			Some((asset, 100_000_000)),
		);

		let head_hash = [0x77; 32];
		let ack_nonce = [0x88; 32];
		let ack_sig = arca_covenant::sign::sign_digest(
			&keeper_kp,
			&super::super::client::keeper_ack_digest(&chain, &op, 1, &head_hash, &ack_nonce),
			&[2; 32],
		);
		let head_sig = arca_covenant::sign::sign_digest(&op_key, &head_hash, &[3; 32]);
		let acked_head = json!({
			"entry": 1,
			"hash": hex(&head_hash),
			"signature": hex(head_sig.as_ref()),
			"acks": [{"key": hex(&keeper_pk.serialize()), "nonce": hex(&ack_nonce), "signature": hex(ack_sig.as_ref())}],
		});

		// Mode 0: coin waiting on keeper acks (cursor 1, signer_record: null).
		// Mode 1: coin with keeper ack, hidden base tx (triggers keep_for_retry).
		// Mode 2: MAILBOX_PAGES truncation (advancing notices).
		// Mode 3: backward-cursor replay.
		// Mode 4: empty mailbox (complete).
		// Mode 5: delivers swap payment coin with keeper ack (at cursor 1000).
		let mb_mode = Arc::new(AtomicUsize::new(0));
		let mb_mode_bg = mb_mode.clone();
		let retry_id = retry_board.leaf_id().to_string();
		let retry_hex = hex(&CoinRecord::Board(retry_board).to_bytes().unwrap());
		let swap_pay_hex = hex(&swap_pay_bytes);
		let swap_pay_id_bg = swap_pay_id.clone();
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let body = if first.contains("/v1/info") {
					info.to_string()
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&chain, 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
					json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string()
				} else if first.contains("/v1/challenge") {
					json!({"challenge": hex(&[0xaa; 32])}).to_string()
				} else if first.contains("/v1/mailbox_read") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let after: i64 = req["after"].as_str().unwrap_or("0").parse().unwrap_or(0);
					let msgs = match mb_mode_bg.load(Ordering::SeqCst) {
						0 if after < 1 => vec![json!({
							"cursor": "1", "kind": "coin", "leaf_id": retry_id,
							"record": retry_hex, "signer_record": Value::Null,
						})],
						1 if after < 1 => vec![json!({
							"cursor": "1", "kind": "coin", "leaf_id": retry_id,
							"record": retry_hex, "signer_record": acked_head,
						})],
						2 => {
							let next = after + 1;
							vec![json!({"cursor": next.to_string(), "kind": "withdrawn", "leaf_id": format!("n-{}", next), "reason": "noise"})]
						},
						3 => vec![json!({"cursor": after.to_string(), "kind": "withdrawn", "leaf_id": "old", "reason": "replay"})],
						5 if after < 1000 => vec![json!({
							"cursor": "1000", "kind": "coin", "leaf_id": swap_pay_id_bg,
							"record": swap_pay_hex, "signer_record": acked_head,
						})],
						_ => vec![],
					};
					json!({"messages": msgs, "notices": [], "next_after": after.to_string()}).to_string()
				} else {
					json!({}).to_string()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-cancel-spent-mb", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		store.set_meta("keepers", &json!({"keys": [keeper_pk.to_string()], "required": 1}).to_string()).unwrap();

		let spent_id = spent_board.leaf_id().to_string();
		let held_id = held_board.leaf_id().to_string();
		store.put_nonce(&retry_board.owner_nonce, &retry_board.owner.serialize(), "board").unwrap();
		store.put_nonce(&swap_out_nonce, &swap_out_leaf.owner.serialize(), "swap").unwrap();
		for (board, tx, state, note) in [
			(&spent_board, &spent_tx, "spent", "transfer elsewhere"),
			(&held_board, &held_tx, "live", ""),
		] {
			let rec = CoinRecord::Board(*board).to_bytes().unwrap();
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: rec, salt: board.salt(), state: state.into(), note: note.into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept1 = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": spent_id}, {"leaf_id": held_id}], "outputs": []}).to_string();
		store.put_swap("s1", "taker", &offer).unwrap();
		store.set_swap("s1", "accepted", Some(&accept1)).unwrap();

		let accept2 = json!({
			"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": spent_id}],
			"outputs": [{"owner_nonce": hex(&swap_out_nonce)}],
		}).to_string();
		store.put_swap("s2", "taker", &offer).unwrap();
		store.set_swap("s2", "accepted", Some(&accept2)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let ids = vec![spent_id.clone(), held_id.clone()];
		let msg = format!("leaf {} is already spent", spent_id);

		// 1. Waiting on keeper acks -> unknown, keeps held_board offered and swap accepted.
		let r0 = w.swap_cancel_spent("s1", &ids, &msg).unwrap();
		assert_eq!(r0["cancelled"], json!(false), "{}", r0);
		assert_eq!(r0["unknown"], json!(true), "{}", r0);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&held_id).unwrap().unwrap().state, "offered");

		// 2. Transient validation failure (keep_for_retry) -> unknown, does NOT cancel.
		mb_mode.store(1, Ordering::SeqCst);
		let r1 = w.swap_cancel_spent("s1", &ids, &msg).unwrap();
		assert_eq!(r1["cancelled"], json!(false), "{}", r1);
		assert_eq!(r1["unknown"], json!(true), "{}", r1);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&held_id).unwrap().unwrap().state, "offered");
		assert!(!w.store.kept_for_retry().unwrap().is_empty());

		// Resolve retry_tx so kept_for_retry clears for truncation/replay checks.
		show_retry_tx.store(true, Ordering::SeqCst);

		// 3. MAILBOX_PAGES truncation -> unknown, does NOT cancel.
		mb_mode.store(2, Ordering::SeqCst);
		let r2 = w.swap_cancel_spent("s1", &ids, &msg).unwrap();
		assert_eq!(r2["cancelled"], json!(false), "{}", r2);
		assert_eq!(r2["unknown"], json!(true), "{}", r2);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&held_id).unwrap().unwrap().state, "offered");

		// 4. Backward-cursor replay -> unknown, does NOT cancel.
		mb_mode.store(3, Ordering::SeqCst);
		let r3 = w.swap_cancel_spent("s1", &ids, &msg).unwrap();
		assert_eq!(r3["cancelled"], json!(false), "{}", r3);
		assert_eq!(r3["unknown"], json!(true), "{}", r3);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&held_id).unwrap().unwrap().state, "offered");

		// 5. Complete mailbox read with swap_paid == false -> cancels s1 cleanly and frees held_board.
		mb_mode.store(4, Ordering::SeqCst);
		let r4 = w.swap_cancel_spent("s1", &ids, &msg).unwrap();
		assert_eq!(r4["cancelled"], json!(true), "{}", r4);
		assert_eq!(r4["spent_elsewhere"], json!([spent_id]));
		assert_eq!(r4["freed"], json!([held_id]));
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "cancelled");
		assert_eq!(w.store.coin(&held_id).unwrap().unwrap().state, "live");

		// 6. When the swap payment arrives in the mailbox, swap_cancel_spent detects done: true.
		mb_mode.store(5, Ordering::SeqCst);
		let r5 = w.swap_cancel_spent("s2", &[spent_id.clone()], &msg).unwrap();
		assert_eq!(r5["cancelled"], json!(false), "{}", r5);
		assert_eq!(r5["done"], json!(true), "{}", r5);
		assert_eq!(w.store.swap("s2").unwrap().unwrap().3, "done");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A taker's wallet for the race of arca#814, against a keeper-required
	/// operator (one keeper, one acknowledgement required). It accepted swap
	/// `s1`, signing in `spent` (which the maker's completion spent: the
	/// catch-up after the refused respend shows it spent) and `held` (held
	/// for the swap), and drew `pay_nonce` for what the swap pays it. The
	/// maker's completion is `pay` (its leaf id, record and owner key), which
	/// spends `spent` to the wallet's `pay_nonce`. `other_nonce` is a nonce of
	/// the wallet's own that no output of the acceptance names. The mock
	/// operator serves `mailbox` (the messages after the reader's cursor) and
	/// answers `transfer_status` from `status` (by the leaf asked after); the
	/// test changes both between steps.
	struct Taker814 {
		w: Wallet,
		dir: std::path::PathBuf,
		mailbox: std::sync::Arc<std::sync::Mutex<Vec<Value>>>,
		status: std::sync::Arc<std::sync::Mutex<BTreeMap<String, Value>>>,
		asset: AssetId,
		spent_id: String,
		held_id: String,
		pay_id: String,
		pay_hex: String,
		pay_owner: String,
		pay_nonce: [u8; 32],
		other_owner: String,
		other_nonce: [u8; 32],
		acked_head: Value,
	}

	impl Taker814 {
		fn new(tag: &str) -> Taker814 {
			use std::io::{BufRead, BufReader, Read, Write};
			use std::net::TcpListener;
			use std::sync::{Arc, Mutex};

			let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
				&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
			let op = op_key.x_only_public_key().0;
			let keeper_kp = elements::secp256k1_zkp::Keypair::from_seckey_slice(
				&elements::secp256k1_zkp::Secp256k1::new(), &[29; 32]).unwrap();
			let keeper_pk = keeper_kp.x_only_public_key().0;
			let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
			let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
			let asset = AssetId::from_slice(&[9; 32]).unwrap();

			let (_, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
			let chain = arca_covenant::Chain::new(genesis);
			let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
				let owner = keys.leaf_xonly(&nonce).unwrap();
				let board = arca_covenant::BoardRecord {
					template: arca_covenant::Template::Board1,
					owner, owner_nonce: nonce, operator_nonce: op_nonce,
					exit_delay: RelativeTime::from_units(254).unwrap(),
					asset, value, chain, operator: op, landing: None,
				};
				let tx = elements::Transaction {
					version: 2, lock_time: elements::LockTime::ZERO,
					input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
					output: vec![board.output().txout()],
				};
				(board, tx)
			};
			let spent_nonce = [0x81; 32];
			let spent_kp = keys.leaf(&spent_nonce).unwrap();
			let (spent_board, spent_tx) = make_board(spent_nonce, [0x91; 32], 100_000);
			let (held_board, held_tx) = make_board([0x82; 32], [0x92; 32], 50_000);
			let pay_nonce = [0x83; 32];
			let other_nonce = [0x84; 32];
			let pay_leaf = NewLeaf { lock_landing: None,
				lock: None, v2: false,
				owner: keys.leaf_xonly(&pay_nonce).unwrap(),
				owner_nonce: pay_nonce,
				creator_nonce: [0x93; 32],
				exit_delay: RelativeTime::from_units(254).unwrap(),
				htlc: None, landing: None,
			};
			let mailbox_key = keys.mailbox().unwrap().x_only_public_key().0;
			let (_, pay_recs) = build_signed_transfer(
				&[(&spent_board, &spent_tx, 99_000, &spent_kp)],
				&[(asset, 98_000, pay_leaf, mailbox_key)],
				&op_key, genesis,
			);
			let (pay_id, pay_bytes) = pay_recs[0].clone();
			let (node, _) = mock_pay_node(vec![spent_tx.clone(), held_tx.clone()], Some((asset, 100_000_000)));

			let head_hash = [0x85; 32];
			let ack_nonce = [0x86; 32];
			let ack_sig = arca_covenant::sign::sign_digest(
				&keeper_kp, &super::super::client::keeper_ack_digest(&chain, &op, 1, &head_hash, &ack_nonce), &[2; 32]);
			let head_sig = arca_covenant::sign::sign_digest(&op_key, &head_hash, &[3; 32]);
			let acked_head = json!({
				"entry": 1, "hash": hex(&head_hash), "signature": hex(head_sig.as_ref()),
				"acks": [{"key": hex(&keeper_pk.serialize()), "nonce": hex(&ack_nonce), "signature": hex(ack_sig.as_ref())}],
			});

			let mailbox: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![]));
			let status: Arc<Mutex<BTreeMap<String, Value>>> = Arc::new(Mutex::new(BTreeMap::new()));
			let (mailbox_bg, status_bg) = (mailbox.clone(), status.clone());
			let info = json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"fees": {
					"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
					"margin_multiple": 4,
					"max_margin_multiple": 25,
				},
				"depth_limit": 5,
				"signer_record": Value::Null,
			});
			let listener = TcpListener::bind("127.0.0.1:0").unwrap();
			let server = format!("http://{}", listener.local_addr().unwrap());
			std::thread::spawn(move || {
				for stream in listener.incoming().flatten() {
					let mut stream = stream;
					let mut reader = BufReader::new(stream.try_clone().unwrap());
					let mut first = String::new();
					let _ = reader.read_line(&mut first);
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
					let mut req_bytes = vec![0u8; length];
					if length > 0 {
						let _ = reader.read_exact(&mut req_bytes);
					}
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let body = if first.contains("/v1/info") {
						info.to_string()
					} else if first.contains("/v1/witness") {
						let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
						let end_hash = [0u8; 32];
						let digest = super::super::client::record_end_digest(&chain, 0, &end_hash, &nonce);
						let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
						json!({
							"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
							"head": Value::Null, "hashes": [], "stopped": Value::Null,
						}).to_string()
					} else if first.contains("/v1/challenge") {
						json!({"challenge": hex(&[0xaa; 32])}).to_string()
					} else if first.contains("/v1/mailbox_read") {
						let after: i64 = req["after"].as_str().unwrap_or("0").parse().unwrap_or(0);
						let msgs: Vec<Value> = mailbox_bg.lock().unwrap().iter()
							.filter(|m| m["cursor"].as_str().and_then(|c| c.parse::<i64>().ok()).is_some_and(|c| c > after))
							.cloned().collect();
						json!({"messages": msgs}).to_string()
					} else if first.contains("/v1/transfer_status") {
						let leaf = req["leaf_id"].as_str().unwrap_or("");
						status_bg.lock().unwrap().get(leaf).cloned()
							.unwrap_or_else(|| json!({"transfer_id": req["transfer_id"], "state": "unknown"})).to_string()
					} else {
						json!({}).to_string()
					};
					let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						body.len(), body);
				}
			});

			let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-814-{}", std::process::id(), tag));
			let _ = std::fs::remove_dir_all(&dir);
			std::fs::create_dir_all(&dir).unwrap();
			std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
			let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
			for (k, v) in [
				("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
				("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
				("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
			] {
				store.set_meta(k, v).unwrap();
			}
			store.set_meta("keepers", &json!({"keys": [keeper_pk.to_string()], "required": 1}).to_string()).unwrap();
			let spent_id = spent_board.leaf_id().to_string();
			let held_id = held_board.leaf_id().to_string();
			store.put_nonce(&pay_nonce, &pay_leaf.owner.serialize(), "swap").unwrap();
			let other_owner = keys.leaf_xonly(&other_nonce).unwrap();
			store.put_nonce(&other_nonce, &other_owner.serialize(), "swap").unwrap();
			for (board, tx, state, note) in [
				(&spent_board, &spent_tx, "spent", "transfer elsewhere"),
				(&held_board, &held_tx, "offered", "swap s1"),
			] {
				let id = board.leaf_id().to_string();
				store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
				store.use_nonce(&board.owner_nonce, &id).unwrap();
				store.put_coin(&CoinRow {
					leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
					value: board.value, record: CoinRecord::Board(*board).to_bytes().unwrap(), salt: board.salt(), state: state.into(),
					note: note.into(), expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
				}).unwrap();
			}
			let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": [{"owner_nonce": hex(&[0x99; 32])}]}).to_string();
			let accept = json!({
				"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": spent_id}, {"leaf_id": held_id}],
				"outputs": [{"owner_nonce": hex(&[0x99; 32])}, {"owner_nonce": hex(&pay_nonce)}],
			}).to_string();
			store.put_swap("s1", "taker", &offer).unwrap();
			store.set_swap("s1", "accepted", Some(&accept)).unwrap();
			drop(store);

			let w = Wallet::open(&dir).unwrap();
			*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
			Taker814 {
				w, dir, mailbox, status, asset, spent_id, held_id, pay_id, pay_hex: hex(&pay_bytes),
				pay_owner: hex(&pay_leaf.owner.serialize()), pay_nonce,
				other_owner: hex(&other_owner.serialize()), other_nonce, acked_head,
			}
		}

		/// The operator recorded transfer `tid` paying `value` to the wallet's
		/// key `owner` (drawn from `nonce`) as coin `leaf`: its notice posted
		/// at `cursor`, and `transfer_status` showing it recorded.
		fn recorded(&self, cursor: i64, tid: &str, leaf: &str, owner: &str, nonce: &[u8; 32], value: &str) {
			let notice = json!({"transfer_id": tid, "leaf_id": leaf, "asset": self.asset.to_string(), "value": value, "owner": owner,
				"owner_nonce": hex(nonce)});
			self.mailbox.lock().unwrap().push(json!({"cursor": cursor.to_string(), "kind": "pending", "leaf_id": leaf, "record": "",
				"signer_record": Value::Null, "notice": notice}));
			self.status.lock().unwrap().insert(leaf.to_string(), json!({"transfer_id": tid, "state": "recorded",
				"output": {"leaf_id": leaf, "owner": owner, "asset": self.asset.to_string(), "value": value}}));
		}

		/// The operator co-signed the maker's completion, and has not posted
		/// its coin yet: `transfer_status` shows it signed, with the coin
		/// among its outputs as the server holds it.
		fn cosigned(&self) {
			self.status.lock().unwrap().insert(self.pay_id.clone(), json!({"transfer_id": "aa".repeat(32), "state": "signed",
				"output": {"leaf_id": self.pay_id, "owner": self.pay_owner, "asset": self.asset.to_string(), "value": "98000"}}));
		}

		/// The operator co-signed the maker's completion ([`Self::cosigned`])
		/// and posted its coin at `cursor` (in place of any message there)
		/// with the head `head` of the operator's signer's record.
		fn signed(&self, cursor: i64, head: Value) {
			let mut mb = self.mailbox.lock().unwrap();
			mb.retain(|m| m["cursor"] != json!(cursor.to_string()));
			mb.push(json!({"cursor": cursor.to_string(), "kind": "coin", "leaf_id": self.pay_id, "record": self.pay_hex,
				"signer_record": head}));
			drop(mb);
			self.cosigned();
		}

		/// Asserts that `r`, a cancel's answer, waits on what the swap pays
		/// the wallet: not cancelled, nothing freed or called spent
		/// elsewhere, and the coin `pay_id` alone listed pending.
		fn answers_pending(&self, r: &Value) {
			assert_eq!(r["cancelled"], json!(false), "{}", r);
			assert_eq!(r["unknown"], json!(true), "{}", r);
			assert!(r["done"].is_null() && r["spent_elsewhere"].is_null() && r["freed"].is_null(), "{}", r);
			let pending = r["pending"].as_array().unwrap_or_else(|| panic!("no pending in {}", r));
			assert_eq!(pending.len(), 1, "{}", r);
			assert_eq!(pending[0]["leaf_id"], json!(self.pay_id), "{}", r);
		}

		/// The notes the wallet keeps of a notice of coin `leaf` it dropped.
		fn notes_of(&self, leaf: &str) -> usize {
			let what = format!("the notice of pending coin {}", leaf);
			self.w.store.refusals().unwrap().iter().filter(|(_, w, _)| *w == what).count()
		}

		fn state(&self, leaf: &str) -> String {
			self.w.store.coin(leaf).unwrap().unwrap().state
		}

		fn swap_state(&self) -> String {
			self.w.store.swap("s1").unwrap().unwrap().3
		}
	}

	impl Drop for Taker814 {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.dir);
		}
	}

	/// arca#814: the maker completed the swap, and what it pays the taker
	/// has not come yet. First the operator has recorded the completion and
	/// not co-signed it (only its notice is in the mailbox), then it has
	/// co-signed it and the coin waits in the mailbox for the keepers'
	/// acknowledgements of the operator's signer's record. A taker's
	/// `swap_cancel` in that window, by either path (the coins signed into
	/// the acceptance already given up, or a respend refused as
	/// `double_spend`, [`Wallet::swap_cancel_spent`]), never calls the swap
	/// cancelled, never says the coin was spent elsewhere, and frees nothing:
	/// it answers `pending`, the coins stay held for the swap, and the swap
	/// stays accepted. Once the keepers acknowledge, the coin is taken and
	/// the cancel answers `done`.
	#[test]
	fn swap_cancel_waits_while_what_the_swap_pays_is_pending() {
		let _serial = super::super::chain::gap_serial();
		let mut t = Taker814::new("pending");
		let (spent_id, held_id, pay_id) = (t.spent_id.clone(), t.held_id.clone(), t.pay_id.clone());
		let ids = vec![spent_id.clone(), held_id.clone()];
		let msg = format!("leaf {} is already spent", spent_id);
		let tid = "aa".repeat(32);
		let (pay_owner, pay_nonce) = (t.pay_owner.clone(), t.pay_nonce);

		// The completion recorded, not co-signed: its notice alone. The read
		// is complete, and the catch-up shows the taker's coin spent, which
		// read alone said the coin was spent elsewhere ("Returned").
		t.recorded(1, &tid, &pay_id, &pay_owner, &pay_nonce, "98000");
		let r = t.w.swap_cancel("s1").unwrap();
		t.answers_pending(&r);
		assert_eq!(t.swap_state(), "accepted");
		assert_eq!(t.state(&held_id), "offered");
		assert_eq!(t.state(&spent_id), "spent");

		// The respend refused as double_spend, which put the held coin back
		// live: held for the swap again, never freed.
		t.w.store.set_coin_state(&held_id, "live", "").unwrap();
		let r = t.w.swap_cancel_spent("s1", &ids, &msg).unwrap();
		t.answers_pending(&r);
		assert_eq!(r["error"], json!(msg), "{}", r);
		assert_eq!(t.swap_state(), "accepted");
		assert_eq!(t.state(&held_id), "offered");
		assert_eq!(t.w.store.coin(&held_id).unwrap().unwrap().note, "swap s1");

		// Co-signed, its coin waiting for the keepers' acknowledgements: the
		// notice holds while the coin waits, and the cancel still waits.
		t.signed(2, Value::Null);
		let mb = t.w.mailbox().unwrap();
		assert_eq!(mb["waiting"][0]["leaf_id"], json!(pay_id), "{}", mb);
		assert_eq!(mb["pending"][0]["leaf_id"], json!(pay_id), "{}", mb);
		assert!(mb["dropped"].is_null(), "the notice of a coin waiting for its keepers is not dropped: {}", mb);
		let r = t.w.swap_cancel("s1").unwrap();
		t.answers_pending(&r);
		let r = t.w.swap_cancel_spent("s1", &ids, &msg).unwrap();
		t.answers_pending(&r);
		assert_eq!(t.swap_state(), "accepted");
		assert_eq!(t.state(&held_id), "offered");

		// The keepers acknowledge: the coin comes, and the swap is done.
		let head = t.acked_head.clone();
		t.signed(2, head);
		let r = t.w.swap_cancel("s1").unwrap();
		assert_eq!(r["done"], json!(true), "{}", r);
		assert_eq!(r["cancelled"], json!(false), "{}", r);
		assert_eq!(t.swap_state(), "done");
		assert_eq!(t.state(&pay_id), "live");
		assert!(t.w.pending_book().unwrap().is_empty());
		assert!(t.w.swap_cancel("s1").is_err(), "a done swap is not cancelled");
	}

	/// arca#814, the other side: a cancel waits only on what the swap itself
	/// pays. A notice of a coin pending for another key of the wallet's holds
	/// no cancel back; and one of the swap's own whose transfer the operator
	/// dropped (withdrawn) holds it back only until the wallet reads that.
	#[test]
	fn swap_cancel_waits_only_on_the_swaps_own_pending_coins() {
		let _serial = super::super::chain::gap_serial();

		// Another coin of the wallet's pending: the cancel goes ahead.
		let mut t = Taker814::new("other");
		let (other_owner, other_nonce) = (t.other_owner.clone(), t.other_nonce);
		t.recorded(1, &"bb".repeat(32), &"cc".repeat(32), &other_owner, &other_nonce, "5000");
		let r = t.w.swap_cancel("s1").unwrap();
		assert_eq!(r["cancelled"], json!(true), "{}", r);
		assert_eq!(r["freed"], json!([t.held_id]), "{}", r);
		assert_eq!(t.swap_state(), "cancelled");
		assert_eq!(t.state(&t.held_id), "live");
		assert_eq!(t.w.pending_book().unwrap().len(), 1, "the other coin is still pending");
		drop(t);

		// The swap's own coin pending, then withdrawn: the cancel waits, then
		// goes on as before.
		let mut t = Taker814::new("withdrawn");
		let (spent_id, held_id, pay_id) = (t.spent_id.clone(), t.held_id.clone(), t.pay_id.clone());
		let (pay_owner, pay_nonce) = (t.pay_owner.clone(), t.pay_nonce);
		let ids = vec![spent_id.clone(), held_id.clone()];
		let msg = format!("leaf {} is already spent", spent_id);
		let tid = "aa".repeat(32);
		t.recorded(1, &tid, &pay_id, &pay_owner, &pay_nonce, "98000");
		let r = t.w.swap_cancel_spent("s1", &ids, &msg).unwrap();
		assert_eq!(r["cancelled"], json!(false), "{}", r);
		assert_eq!(r["pending"][0]["leaf_id"], json!(pay_id), "{}", r);
		assert_eq!(t.swap_state(), "accepted");
		t.mailbox.lock().unwrap().push(json!({"cursor": "2", "kind": "withdrawn", "leaf_id": pay_id, "record": "",
			"signer_record": Value::Null, "notice": {"transfer_id": tid, "leaf_id": pay_id, "reason": "the signer refused it"}}));
		t.status.lock().unwrap().remove(&pay_id);
		let r = t.w.swap_cancel_spent("s1", &ids, &msg).unwrap();
		assert_eq!(r["cancelled"], json!(true), "{}", r);
		assert_eq!(r["spent_elsewhere"], json!([spent_id]), "{}", r);
		assert_eq!(r["freed"], json!([held_id]), "{}", r);
		assert!(r["pending"].is_null(), "{}", r);
		assert_eq!(t.swap_state(), "cancelled");
		assert!(t.w.pending_book().unwrap().is_empty());
	}

	/// The signing race of arca#814's audit: the operator co-signs the
	/// maker's completion after the taker's mailbox read found its notice
	/// and no coin (nothing waiting, the read complete) and before the
	/// wallet asks after the transfer (`check_pending`). The co-signed notice
	/// stays, whatever that read found: the cancel the race falls in, and
	/// every one after it, answers `pending` and frees nothing; the reads
	/// that then find its coin waiting for the keepers keep it; and the coin,
	/// once acknowledged, ends it, and the cancel answers `done`.
	#[test]
	fn check_pending_keeps_a_cosigned_notice_until_its_coin_comes() {
		let _serial = super::super::chain::gap_serial();
		let mut t = Taker814::new("cosigned");
		let (spent_id, held_id, pay_id) = (t.spent_id.clone(), t.held_id.clone(), t.pay_id.clone());
		let (pay_owner, pay_nonce) = (t.pay_owner.clone(), t.pay_nonce);
		let ids = vec![spent_id.clone(), held_id.clone()];
		let msg = format!("leaf {} is already spent", spent_id);

		// The cancel's own read takes the notice and finds no coin; by the
		// time the wallet asks after it, the transfer is co-signed and its
		// coin not posted yet.
		t.recorded(1, &"aa".repeat(32), &pay_id, &pay_owner, &pay_nonce, "98000");
		t.cosigned();
		let r = t.w.swap_cancel("s1").unwrap();
		t.answers_pending(&r);
		assert_eq!(r["mailbox"]["waiting"], json!([]), "the read found nothing waiting: {}", r);
		assert!(r["mailbox"]["dropped"].is_null(), "{}", r);
		assert_eq!(t.swap_state(), "accepted");
		assert_eq!(t.state(&held_id), "offered");
		assert!(t.w.pending_book().unwrap()[&pay_id]["checked_at"].is_u64(), "shown co-signed, it outlasts a server that does not answer");
		t.w.store.set_coin_state(&held_id, "live", "").unwrap();
		let r = t.w.swap_cancel_spent("s1", &ids, &msg).unwrap();
		t.answers_pending(&r);
		assert_eq!(t.swap_state(), "accepted");
		assert_eq!(t.state(&held_id), "offered");

		// Its coin posted, waiting for the keepers' acknowledgements: each
		// read finds it waiting and keeps the notice, and the cancel waits.
		t.signed(2, Value::Null);
		for _ in 0..2 {
			let mb = t.w.mailbox().unwrap();
			assert_eq!(mb["waiting"][0]["leaf_id"], json!(pay_id), "{}", mb);
			assert_eq!(mb["pending"][0]["leaf_id"], json!(pay_id), "{}", mb);
			assert!(mb["dropped"].is_null(), "{}", mb);
		}
		let r = t.w.swap_cancel("s1").unwrap();
		t.answers_pending(&r);

		// The keepers acknowledge: the coin comes, its notice ends with it,
		// and the cancel answers done.
		let head = t.acked_head.clone();
		t.signed(2, head);
		let r = t.w.swap_cancel("s1").unwrap();
		assert_eq!(r["done"], json!(true), "{}", r);
		assert_eq!(t.swap_state(), "done");
		assert_eq!(t.state(&pay_id), "live");
		assert!(t.w.pending_book().unwrap().is_empty());
		assert_eq!(t.notes_of(&pay_id), 0, "no notice of it was dropped");
	}

	/// The other end of a co-signed notice: `check_pending` lets it go once
	/// its coin is held (here come while the notice stayed in the book, as
	/// by another way than the mailbox) or its time to complete has passed,
	/// without asking the server and without a note; past its time it holds
	/// no cancel back. One the server shows co-signed with another coin than
	/// the notice named is dropped, with a note.
	#[test]
	fn check_pending_lets_a_cosigned_notice_go_once_its_coin_is_held_or_its_time_passes() {
		let _serial = super::super::chain::gap_serial();
		let mut t = Taker814::new("ends");
		let (pay_owner, pay_nonce, pay_id) = (t.pay_owner.clone(), t.pay_nonce, t.pay_id.clone());
		let now = t.w.now().unwrap().to_consensus_u32();
		let book_of = |v: &Value| -> BTreeMap<String, Value> { [(pay_id.clone(), v.clone())].into_iter().collect() };
		t.recorded(1, &"aa".repeat(32), &pay_id, &pay_owner, &pay_nonce, "98000");
		t.cosigned();
		t.w.mailbox().unwrap();
		let notice = t.w.pending_book().unwrap()[&pay_id].clone();

		// Co-signed with this coin, neither held nor past its time: it stays.
		assert!(t.w.check_pending(now).unwrap().is_empty());
		assert!(t.w.pending_book().unwrap().contains_key(&pay_id));

		// Shown co-signed with another coin: dropped, with a note.
		t.status.lock().unwrap().get_mut(&pay_id).unwrap()["output"]["value"] = json!("97000");
		let dropped = t.w.check_pending(now).unwrap();
		assert_eq!(dropped.len(), 1, "{:?}", dropped);
		assert!(dropped[0]["reason"].as_str().is_some_and(|r| r.contains("co-signed, and not with this coin")), "{}", dropped[0]);
		assert!(t.w.pending_book().unwrap().is_empty());
		assert_eq!(t.notes_of(&pay_id), 1);

		// From here the server knows no such transfer, so a notice asked
		// after would be dropped with a note: one let go without a question
		// leaves none.
		t.status.lock().unwrap().remove(&pay_id);

		// Past its time: let go, and the cancel goes on as before.
		let mut late = notice.clone();
		late["until"] = json!(now);
		t.w.set_pending_book(&book_of(&late)).unwrap();
		assert!(t.w.check_pending(now).unwrap().is_empty());
		assert!(t.w.pending_book().unwrap().is_empty());
		t.w.set_pending_book(&book_of(&late)).unwrap();
		let r = t.w.swap_cancel("s1").unwrap();
		assert!(r["pending"].is_null(), "{}", r);
		assert_eq!(r["cancelled"], json!(true), "{}", r);
		assert!(t.w.pending_book().unwrap().is_empty());
		assert_eq!(t.notes_of(&pay_id), 1);

		// Its coin held: let go likewise.
		let head = t.acked_head.clone();
		t.signed(2, head);
		let mb = t.w.mailbox().unwrap();
		assert!(t.w.store.coin(&pay_id).unwrap().is_some(), "{}", mb);
		t.status.lock().unwrap().remove(&pay_id);
		t.w.set_pending_book(&book_of(&notice)).unwrap();
		assert!(t.w.check_pending(now).unwrap().is_empty());
		assert!(t.w.pending_book().unwrap().is_empty());
		assert_eq!(t.notes_of(&pay_id), 1);
	}

	/// When `reread_mailbox` has a pending historical range (`after < until`)
	/// and the server replays a message with `cursor <= after`, the re-read
	/// must not treat the key as complete or drop it from `MAILBOX_REREAD`.
	/// `mailbox_checked` must report incomplete and both `swap_cancel` (`gone`
	/// path) and `swap_cancel_spent` (`double_spend` path) must return
	/// `cancelled: false, unknown: true` until the remaining range finishes.
	#[test]
	fn reread_mailbox_cursor_replay_keeps_range_and_blocks_swap_cancel() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let chain = arca_covenant::Chain::new(genesis);
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain, operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};

		let spent_nonce = [0xd1; 32];
		let spent_kp = keys.leaf(&spent_nonce).unwrap();
		let (spent_board, spent_tx) = make_board(spent_nonce, [0xc1; 32], 100_000);
		let (held_board1, held_tx1) = make_board([0xd2; 32], [0xc2; 32], 50_000);
		let (held_board2, held_tx2) = make_board([0xd3; 32], [0xc3; 32], 40_000);

		let swap_out_nonce = [0xd4; 32];
		let swap_out_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&swap_out_nonce).unwrap(),
			owner_nonce: swap_out_nonce,
			creator_nonce: [0xc4; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
		let (_, swap_pay_recs) = build_signed_transfer(
			&[(&spent_board, &spent_tx, 99_000, &spent_kp)],
			&[(asset, 98_000, swap_out_leaf, mailbox)],
			&op_key, genesis,
		);
		let (swap_pay_id, swap_pay_bytes) = swap_pay_recs[0].clone();
		let swap_pay_hex = hex(&swap_pay_bytes);
		let swap_pay_id_bg = swap_pay_id.clone();

		let (node, _) = mock_pay_node(
			vec![spent_tx.clone(), held_tx1.clone(), held_tx2.clone()],
			Some((asset, 100_000_000)),
		);

		// Forward mailbox cursor starts at 10 (no new forward messages).
		// Historical re-read range is after=3..until=10:
		// Mode 0: replays cursor <= after (cursor 3) while after < 10.
		// Mode 1: serves [3, 5, 7] for after=3 (leading replay + forward progress to 7),
		//         then replays cursor 7 for after=7 so the persisted cursor can be checked.
		// Mode 2: serves the remaining range: swap_pay at cursor 8, then cursor 10 (reaches until).
		let mb_mode = Arc::new(AtomicUsize::new(0));
		let mb_mode_bg = mb_mode.clone();
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let body = if first.contains("/v1/info") {
					info.to_string()
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&chain, 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
					json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string()
				} else if first.contains("/v1/challenge") {
					json!({"challenge": hex(&[0xaa; 32])}).to_string()
				} else if first.contains("/v1/mailbox_read") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let after: i64 = req["after"].as_str().unwrap_or("0").parse().unwrap_or(0);
					let msgs = if after >= 10 {
						vec![]
					} else {
						match mb_mode_bg.load(Ordering::SeqCst) {
							0 => vec![json!({
								"cursor": after.to_string(),
								"kind": "withdrawn",
								"leaf_id": "old",
								"reason": "replay",
							})],
							1 if after == 3 => vec![
								json!({
									"cursor": "3",
									"kind": "withdrawn",
									"leaf_id": "old",
									"reason": "replay",
								}),
								json!({
									"cursor": "5",
									"kind": "withdrawn",
									"leaf_id": "mid",
									"reason": "skip",
								}),
								json!({
									"cursor": "7",
									"kind": "withdrawn",
									"leaf_id": "step",
									"reason": "skip",
								}),
							],
							1 => vec![json!({
								"cursor": after.to_string(),
								"kind": "withdrawn",
								"leaf_id": "replay-7",
								"reason": "replay",
							})],
							2 if after < 8 => vec![json!({
								"cursor": "8",
								"kind": "coin",
								"leaf_id": swap_pay_id_bg,
								"record": swap_pay_hex,
								"signer_record": Value::Null,
							})],
							2 => vec![json!({
								"cursor": "10",
								"kind": "withdrawn",
								"leaf_id": "tail",
								"reason": "done",
							})],
							_ => vec![],
						}
					};
					json!({"messages": msgs, "notices": [], "next_after": after.to_string()}).to_string()
				} else {
					json!({}).to_string()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-reread-replay", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}

		let mb_key_bytes = mailbox.serialize();
		let mb_key_hex = hex(&mb_key_bytes);
		let formats = arca_covenant::RECORD_FORMATS.join(" ");
		store.set_cursor(&mb_key_bytes, 10).unwrap();
		store.set_meta(MAILBOX_REREAD, &json!({
			"formats": formats,
			"keys": { mb_key_hex.clone(): {"after": 3, "until": 10} },
			"found": 0,
		}).to_string()).unwrap();

		let spent_id = spent_board.leaf_id().to_string();
		let held_id1 = held_board1.leaf_id().to_string();
		let held_id2 = held_board2.leaf_id().to_string();
		store.put_nonce(&swap_out_nonce, &swap_out_leaf.owner.serialize(), "swap").unwrap();
		for (board, tx, state, note) in [
			(&spent_board, &spent_tx, "spent", "transfer elsewhere"),
			(&held_board1, &held_tx1, "offered", "swap s1"),
			(&held_board2, &held_tx2, "offered", "swap s2"),
		] {
			let rec = CoinRecord::Board(*board).to_bytes().unwrap();
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: rec, salt: board.salt(), state: state.into(), note: note.into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept1 = json!({
			"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": spent_id}, {"leaf_id": held_id1}],
			"outputs": [],
		}).to_string();
		store.put_swap("s1", "taker", &offer).unwrap();
		store.set_swap("s1", "accepted", Some(&accept1)).unwrap();

		let accept2 = json!({
			"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": spent_id}, {"leaf_id": held_id2}],
			"outputs": [{"owner_nonce": hex(&swap_out_nonce)}],
		}).to_string();
		store.put_swap("s2", "taker", &offer).unwrap();
		store.set_swap("s2", "accepted", Some(&accept2)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let msg = format!("leaf {} is already spent", spent_id);

		// 1. First pass (cursor replay): key remains in MAILBOX_REREAD at after=3,
		// mailbox_checked reports incomplete, and both swap_cancel and swap_cancel_spent
		// stay unknown without cancelling or freeing held coins.
		let (mb0, complete0) = w.mailbox_checked().unwrap();
		assert!(!complete0, "{}", mb0);
		assert!(mb0["note"].as_str().unwrap_or("").contains("cursor 3"), "{}", mb0);
		let reread0: Value = serde_json::from_str(&w.store.meta(MAILBOX_REREAD).unwrap().unwrap()).unwrap();
		assert_eq!(reread0["keys"][&mb_key_hex], json!({"after": 3, "until": 10}), "{}", reread0);

		let r_gone = w.swap_cancel("s1").unwrap();
		assert_eq!(r_gone["cancelled"], json!(false), "{}", r_gone);
		assert_eq!(r_gone["unknown"], json!(true), "{}", r_gone);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&held_id1).unwrap().unwrap().state, "offered");

		let r_spent = w.swap_cancel_spent("s1", &[spent_id.clone(), held_id1.clone()], &msg).unwrap();
		assert_eq!(r_spent["cancelled"], json!(false), "{}", r_spent);
		assert_eq!(r_spent["unknown"], json!(true), "{}", r_spent);
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&held_id1).unwrap().unwrap().state, "offered");

		let r_s2_replay = w.swap_cancel("s2").unwrap();
		assert_eq!(r_s2_replay["cancelled"], json!(false), "{}", r_s2_replay);
		assert_eq!(r_s2_replay["unknown"], json!(true), "{}", r_s2_replay);
		assert_eq!(w.store.swap("s2").unwrap().unwrap().3, "accepted");
		assert_eq!(w.store.coin(&held_id2).unwrap().unwrap().state, "offered");

		let reread_still: Value = serde_json::from_str(&w.store.meta(MAILBOX_REREAD).unwrap().unwrap()).unwrap();
		assert_eq!(reread_still["keys"][&mb_key_hex], json!({"after": 3, "until": 10}), "{}", reread_still);

		// 2. Mixed page [3, 5, 7] for after=3, until=10: the leading cursor 3
		// is skipped while 5 and 7 make forward progress, advancing cleanly to
		// after=7 instead of stalling at 3.
		mb_mode.store(1, Ordering::SeqCst);
		let (mb_mixed, complete_mixed) = w.mailbox_checked().unwrap();
		assert!(!complete_mixed, "{}", mb_mixed);
		assert!(mb_mixed["note"].as_str().unwrap_or("").contains("cursor 7"), "{}", mb_mixed);
		let reread_mixed: Value = serde_json::from_str(&w.store.meta(MAILBOX_REREAD).unwrap().unwrap()).unwrap();
		assert_eq!(reread_mixed["keys"][&mb_key_hex], json!({"after": 7, "until": 10}), "{}", reread_mixed);

		// 3. Final pass: server serves remaining messages up to until=10, including s2's payment
		// at cursor 8. Re-read finishes cleanly (key removed, complete == true), s2 detects done: true,
		// and s1 (no payment) cancels cleanly and frees held_board1.
		mb_mode.store(2, Ordering::SeqCst);
		let r_s2_done = w.swap_cancel("s2").unwrap();
		assert_eq!(r_s2_done["cancelled"], json!(false), "{}", r_s2_done);
		assert_eq!(r_s2_done["done"], json!(true), "{}", r_s2_done);
		assert_eq!(w.store.swap("s2").unwrap().unwrap().3, "done");
		assert!(w.store.coin(&swap_pay_id).unwrap().is_some());

		let reread1: Value = serde_json::from_str(&w.store.meta(MAILBOX_REREAD).unwrap().unwrap()).unwrap();
		assert!(reread1["keys"].as_object().unwrap().is_empty(), "{}", reread1);
		let (_, complete1) = w.mailbox_checked().unwrap();
		assert!(complete1);

		let r_s1_cancel = w.swap_cancel_spent("s1", &[spent_id, held_id1.clone()], &msg).unwrap();
		assert_eq!(r_s1_cancel["cancelled"], json!(true), "{}", r_s1_cancel);
		assert_eq!(r_s1_cancel["freed"], json!([held_id1]));
		assert_eq!(w.store.swap("s1").unwrap().unwrap().3, "cancelled");
		assert_eq!(w.store.coin(&held_id1).unwrap().unwrap().state, "live");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Through real `sync_sliced(..., Some(0))`, `reread_mailbox` skips coins
	/// already compacted into `used_salt` without querying the operator, drains
	/// consecutive local skips on the already-fetched page even after the slice
	/// deadline elapses (no per-message HTTP amplification), and stops before
	/// networked assessment of the next unpruned coin while persisting `after`
	/// cleanly for the next pass without flagging a replay.
	#[test]
	fn reread_mailbox_skips_pruned_leaves_and_honors_slice_budget() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let chain = arca_covenant::Chain::new(genesis);
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain, operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xcd; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};

		let (pruned1, pruned1_tx) = make_board([0xe1; 32], [0xf1; 32], 50_000);
		let pruned1_id = pruned1.leaf_id().to_string();
		let pruned1_hex = hex(&CoinRecord::Board(pruned1).to_bytes().unwrap());

		let (pruned2, pruned2_tx) = make_board([0xe3; 32], [0xf3; 32], 55_000);
		let pruned2_id = pruned2.leaf_id().to_string();
		let pruned2_hex = hex(&CoinRecord::Board(pruned2).to_bytes().unwrap());

		let (fresh_board, fresh_tx) = make_board([0xe2; 32], [0xf2; 32], 60_000);
		let fresh_id = fresh_board.leaf_id().to_string();
		let fresh_hex = hex(&CoinRecord::Board(fresh_board).to_bytes().unwrap());

		let (node, _) = mock_pay_node(vec![fresh_tx.clone()], Some((asset, 100_000_000)));
		let status_hits = Arc::new(AtomicUsize::new(0));
		let status_hits_bg = status_hits.clone();
		let reread_fetches = Arc::new(AtomicUsize::new(0));
		let reread_fetches_bg = reread_fetches.clone();
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
		});
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		let pruned1_id_bg = pruned1_id.clone();
		let pruned1_hex_bg = pruned1_hex.clone();
		let pruned2_id_bg = pruned2_id.clone();
		let pruned2_hex_bg = pruned2_hex.clone();
		let fresh_id_bg = fresh_id.clone();
		let fresh_hex_bg = fresh_hex.clone();
		let fresh_txid_str = fresh_tx.txid().to_string();
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut r = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = r.read_line(&mut first);
				let mut len = 0usize;
				loop {
					let mut line = String::new();
					if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" { break; }
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						len = v.trim().parse().unwrap_or(0);
					}
				}
				let mut req = vec![0; len];
				let _ = r.read_exact(&mut req);
				let body = if first.contains("/v1/info") {
					info.to_string()
				} else if first.contains("/v1/witness") {
					json!({"witnessed": 0}).to_string()
				} else if first.contains("/v1/challenge") {
					json!({"challenge": "11".repeat(32), "ttl_seconds": 60}).to_string()
				} else if first.contains("/v1/board_status") || first.contains("/v1/batch_status") {
					status_hits_bg.fetch_add(1, Ordering::SeqCst);
					let req_v: Value = serde_json::from_slice(&req).unwrap_or(Value::Null);
					if req_v["leaf_id"].as_str() == Some(fresh_id_bg.as_str()) {
						json!({"state": "credited", "txid": fresh_txid_str, "vout": 0}).to_string()
					} else {
						json!({"state": "unknown"}).to_string()
					}
				} else if first.contains("/v1/mailbox_read") {
					let req_v: Value = serde_json::from_slice(&req).unwrap_or(Value::Null);
					let after: i64 = req_v["after"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
					if after < 3 {
						reread_fetches_bg.fetch_add(1, Ordering::SeqCst);
						// Exceed the 1ms clamped deadline of `budget_ms = Some(0)`.
						std::thread::sleep(std::time::Duration::from_millis(5));
					}
					let all = vec![
						json!({"cursor": "1", "kind": "coin", "leaf_id": pruned1_id_bg, "record": pruned1_hex_bg, "signer_record": Value::Null}),
						json!({"cursor": "2", "kind": "coin", "leaf_id": pruned2_id_bg, "record": pruned2_hex_bg, "signer_record": Value::Null}),
						json!({"cursor": "3", "kind": "coin", "leaf_id": fresh_id_bg, "record": fresh_hex_bg, "signer_record": Value::Null}),
					];
					let msgs: Vec<Value> = all.into_iter().filter(|m| {
						m["cursor"].as_str().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0) > after
					}).collect();
					json!({"messages": msgs, "notices": [], "next_after": after.to_string()}).to_string()
				} else {
					json!({}).to_string()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-reread-pruned", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let mut store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		// Insert and prune two exited boards into `used_salt`.
		for (b, tx, id) in [(&pruned1, &pruned1_tx, &pruned1_id), (&pruned2, &pruned2_tx, &pruned2_id)] {
			store.put_nonce(&b.owner_nonce, &b.owner.serialize(), "board").unwrap();
			store.use_nonce(&b.owner_nonce, id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id.clone(), owner_nonce: b.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: b.value, record: CoinRecord::Board(*b).to_bytes().unwrap(), salt: b.salt(),
				state: "exited".into(), note: "done".into(), expiry: 100, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let _ = store.compact(&super::super::store::CompactOptions {
			retain_seconds: 0,
			now_wall: i64::MAX / 2,
			now_chain: Some(u32::MAX),
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		}).unwrap();
		assert!(store.pruned_leaf(&pruned1_id).unwrap());
		assert!(store.pruned_leaf(&pruned2_id).unwrap());

		// Register `fresh_board`'s pending nonce so the second pass accepts it.
		store.put_nonce(&fresh_board.owner_nonce, &fresh_board.owner.serialize(), "board").unwrap();

		let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
		let mb_key_bytes = mailbox.serialize();
		let mb_key_hex = hex(&mb_key_bytes);
		let formats = arca_covenant::RECORD_FORMATS.join(" ");
		store.set_cursor(&mb_key_bytes, 3).unwrap();
		store.set_meta(MAILBOX_REREAD, &json!({
			"formats": formats,
			"keys": { mb_key_hex.clone(): {"after": 0, "until": 3} },
			"found": 0,
		}).to_string()).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// 1. Real `sync_sliced(false, false, Some(0))`: run slices until the
		// pass finishes. In the mailbox step, both pruned coins (cursors 1 & 2)
		// drain on the single fetched page with 0 board_status/batch_status hits,
		// then the elapsed slice deadline stops before cursor 3 (`fresh_board`)
		// and persists `after = 2` cleanly without flagging a replay.
		let mut final_pass = Value::Null;
		for _ in 0..40 {
			let r = w.sync_sliced(false, false, Some(0)).unwrap();
			if r["more"] != json!(true) {
				final_pass = r;
				break;
			}
		}
		assert!(final_pass.is_object(), "sliced pass must finish");
		assert!(!final_pass["mailbox"]["note"].as_str().unwrap_or("").contains("again: the re-read ends"), "{}", final_pass);
		assert_eq!(reread_fetches.load(Ordering::SeqCst), 1, "only one historical page fetch during budgeted pass");
		assert_eq!(status_hits.load(Ordering::SeqCst), 0, "pruned leaves and budgeted tail must not hit board_status/batch_status");
		assert!(w.store.coin(&fresh_id).unwrap().is_none(), "cursor 3 must wait for next pass");
		let reread1: Value = serde_json::from_str(&w.store.meta(MAILBOX_REREAD).unwrap().unwrap()).unwrap();
		assert_eq!(reread1["keys"][&mb_key_hex], json!({"after": 2, "until": 3}), "{}", reread1);

		// 2. Unsliced pass: resumes from after=2, accepts fresh_board at cursor 3,
		// and completes the historical re-read cleanly.
		let pass2 = w.sync_sliced(false, false, None).unwrap();
		assert!(w.store.coin(&fresh_id).unwrap().is_some(), "{}", pass2);
		let reread2: Value = serde_json::from_str(&w.store.meta(MAILBOX_REREAD).unwrap().unwrap()).unwrap();
		assert!(reread2["keys"].as_object().unwrap().is_empty(), "{}", reread2);
		let (_, complete2) = w.mailbox_checked().unwrap();
		assert!(complete2);

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `accept_coin_as` refuses used non-rest nonces and pruned salts before
	/// any operator/node RPCs (while preserving `AlreadyHeld` for held coins
	/// and non-empty `restore_history_ids`), and resolves `base_txs` at most
	/// once on both missing bases and validation/policy failures.
	#[test]
	fn accept_coin_as_fast_rejects_pruned_or_used_and_resolves_base_once() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let chain = arca_covenant::Chain::new(genesis);
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64, delay_units: u16| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(delay_units).unwrap(),
				asset, value, chain, operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xde; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};

		let (pruned_board, pruned_tx) = make_board([0xf3; 32], [0xa3; 32], 50_000, 254);
		let pruned_id = pruned_board.leaf_id().to_string();
		let pruned_bytes = CoinRecord::Board(pruned_board).to_bytes().unwrap();

		// Same salt as `pruned_board` (Board1 salt depends on owner_nonce/operator_nonce;
		// test salt_pruned directly by resetting its nonce row to pending below).
		let (used_board, _) = make_board([0xf4; 32], [0xa4; 32], 55_000, 254);
		let used_bytes = CoinRecord::Board(used_board).to_bytes().unwrap();

		let (held_board, held_tx) = make_board([0xf6; 32], [0xa6; 32], 58_000, 254);
		let held_id = held_board.leaf_id().to_string();
		let held_bytes = CoinRecord::Board(held_board).to_bytes().unwrap();

		let (missing_board, _) = make_board([0xf5; 32], [0xa5; 32], 65_000, 254);
		let missing_id = missing_board.leaf_id().to_string();
		let missing_bytes = CoinRecord::Board(missing_board).to_bytes().unwrap();

		// Board mined on node, but exit_delay (10) violates min_exit_delay_units (254)
		// across all receipt policies.
		let (bad_policy_board, bad_policy_tx) = make_board([0xf7; 32], [0xa7; 32], 70_000, 10);
		let bad_policy_id = bad_policy_board.leaf_id().to_string();
		let bad_policy_bytes = CoinRecord::Board(bad_policy_board).to_bytes().unwrap();

		let (node, _) = mock_pay_node(vec![held_tx.clone(), bad_policy_tx.clone()], Some((asset, 100_000_000)));
		let status_hits = Arc::new(AtomicUsize::new(0));
		let status_hits_bg = status_hits.clone();
		let bad_policy_id_bg = bad_policy_id.clone();
		let bad_policy_txid = bad_policy_tx.txid().to_string();
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut r = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = r.read_line(&mut first);
				let mut len = 0usize;
				loop {
					let mut line = String::new();
					if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" { break; }
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						len = v.trim().parse().unwrap_or(0);
					}
				}
				let mut req = vec![0; len];
				let _ = r.read_exact(&mut req);
				let body = if first.contains("/v1/board_status") || first.contains("/v1/batch_status") {
					status_hits_bg.fetch_add(1, Ordering::SeqCst);
					let req_v: Value = serde_json::from_slice(&req).unwrap_or(Value::Null);
					if req_v["leaf_id"].as_str() == Some(bad_policy_id_bg.as_str()) {
						json!({"state": "credited", "txid": bad_policy_txid, "vout": 0}).to_string()
					} else {
						json!({"state": "unknown"}).to_string()
					}
				} else {
					json!({}).to_string()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-accept-fast", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let mut store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		// 1. Pruned coin: salt is in `used_salt`, row removed from `coin`, nonce used.
		store.put_nonce(&pruned_board.owner_nonce, &pruned_board.owner.serialize(), "board").unwrap();
		store.use_nonce(&pruned_board.owner_nonce, &pruned_id).unwrap();
		store.put_coin(&CoinRow {
			leaf_id: pruned_id.clone(), owner_nonce: pruned_board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
			value: pruned_board.value, record: pruned_bytes.clone(), salt: pruned_board.salt(),
			state: "exited".into(), note: "done".into(), expiry: 100, bases: vec![pruned_tx.txid().to_string()], spent_by: None,
		}).unwrap();
		let _ = store.compact(&super::super::store::CompactOptions {
			retain_seconds: 0,
			now_wall: i64::MAX / 2,
			now_chain: Some(u32::MAX),
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		}).unwrap();

		// 2. Used single-use nonce whose coin is absent from `coin` and `used_salt`.
		store.put_nonce(&used_board.owner_nonce, &used_board.owner.serialize(), "receive").unwrap();
		store.use_nonce(&used_board.owner_nonce, "prior-pruned-leaf").unwrap();

		// 3. Held coin under a used nonce (must bypass fast-reject and return AlreadyHeld).
		store.put_nonce(&held_board.owner_nonce, &held_board.owner.serialize(), "board").unwrap();
		store.use_nonce(&held_board.owner_nonce, &held_id).unwrap();
		store.put_coin(&CoinRow {
			leaf_id: held_id.clone(), owner_nonce: held_board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
			value: held_board.value, record: held_bytes.clone(), salt: held_board.salt(),
			state: "live".into(), note: "ok".into(), expiry: u32::MAX, bases: vec![held_tx.txid().to_string()], spent_by: None,
		}).unwrap();

		// 4 & 5. Pending nonces for missing base and bad-policy board.
		store.put_nonce(&missing_board.owner_nonce, &missing_board.owner.serialize(), "board").unwrap();
		store.put_nonce(&bad_policy_board.owner_nonce, &bad_policy_board.owner.serialize(), "board").unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();

		// Precedence: used single-use nonce refuses before salt_pruned, zero RPCs.
		let err_pruned_used = w.accept_coin_as(&pruned_bytes, &pruned_id, "mailbox", false).unwrap_err();
		assert!(err_pruned_used.to_string().contains("a second coin for the single-use key"), "{}", err_pruned_used);
		assert_eq!(status_hits.load(Ordering::SeqCst), 0);

		// Used nonce without used_salt: zero RPCs.
		let err_used = w.accept_coin_as(&used_bytes, "", "mailbox", false).unwrap_err();
		assert!(err_used.to_string().contains("a second coin for the single-use key"), "{}", err_used);
		assert_eq!(status_hits.load(Ordering::SeqCst), 0);

		// Pruned salt under pending nonce (e.g., nonce reset / salt collision): zero RPCs.
		w.store.wait_on_nonce(&pruned_board.owner_nonce).unwrap();
		let err_salt = w.accept_coin_as(&pruned_bytes, &pruned_id, "mailbox", false).unwrap_err();
		assert!(err_salt.to_string().contains("salt"), "{}", err_salt);
		assert_eq!(status_hits.load(Ordering::SeqCst), 0);

		// Held coin under used nonce with empty `claimed`: bypasses fast-reject,
		// reaches check_held_again and returns AlreadyHeld.
		let held_res = w.accept_coin_as(&held_bytes, "", "mailbox", false).unwrap();
		assert_eq!(held_res["already_held"], json!("live"), "{}", held_res);

		// Non-empty restore_history_ids bypasses fast-reject and returns history AlreadyHeld.
		w.store.set_meta(super::super::restore::RESTORE_HISTORY_IDS, &json!([pruned_id]).to_string()).unwrap();
		let hist_res = w.accept_coin_as(&pruned_bytes, &pruned_id, "mailbox", false).unwrap();
		assert_eq!(hist_res["already_held"], json!("history"), "{}", hist_res);
		w.store.delete_meta(super::super::restore::RESTORE_HISTORY_IDS).unwrap();

		// Missing base tx resolves base_txs once (1 board_status hit).
		status_hits.store(0, Ordering::SeqCst);
		let err_missing = w.accept_coin_as(&missing_bytes, &missing_id, "mailbox", false).unwrap_err();
		assert!(matches!(err_missing, Error::Missing(_)), "{}", err_missing);
		assert_eq!(status_hits.load(Ordering::SeqCst), 1, "missing base must resolve base_txs once");

		// Policy validation failure across all receipt fallbacks resolves base_txs once (1 hit).
		status_hits.store(0, Ordering::SeqCst);
		let err_policy = w.accept_coin_as(&bad_policy_bytes, &bad_policy_id, "mailbox", false).unwrap_err();
		assert!(matches!(err_policy, Error::Refused(_)), "{}", err_policy);
		assert_eq!(status_hits.load(Ordering::SeqCst), 1, "policy failure must resolve base_txs once");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// In a transfer with two own outputs, when output 0 is valid and output 1
	/// fails coin acceptance (duplicate salt in store or intra-batch duplicate
	/// owner key/salt), `post_transfer` must fail atomically with zero store
	/// writes: output 0 is not persisted, its nonce stays pending, all inputs
	/// stay `"sending"`, and the standing transfer remains `"requested"`.
	#[test]
	fn transfer_answer_multi_own_output_partial_failure_is_atomic() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let chain = arca_covenant::Chain::new(genesis);
		let make_board = |nonce: [u8; 32], op_nonce: [u8; 32], value: u64| {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain, operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			(board, tx)
		};

		let in0_nonce = [0xe1; 32];
		let in0_kp = keys.leaf(&in0_nonce).unwrap();
		let (in0_board, in0_tx) = make_board(in0_nonce, [0xf1; 32], 100_000);
		let in1_nonce = [0xe2; 32];
		let in1_kp = keys.leaf(&in1_nonce).unwrap();
		let (in1_board, in1_tx) = make_board(in1_nonce, [0xf2; 32], 50_000);
		let (node, _) = mock_pay_node(vec![in0_tx.clone(), in1_tx.clone()], Some((asset, 100_000_000)));
		let mailbox = keys.mailbox().unwrap().x_only_public_key().0;

		let out0_nonce = [0xe3; 32];
		let out0_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&out0_nonce).unwrap(),
			owner_nonce: out0_nonce,
			creator_nonce: [0xf3; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let out1_nonce = [0xe4; 32];
		let out1_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&out1_nonce).unwrap(),
			owner_nonce: out1_nonce,
			creator_nonce: [0xf4; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let out1_salt = out1_leaf.policy(op, chain).salt;

		// Transfer A: 2 own outputs where output 0 is valid and output 1 collides
		// with a salt already held in the store.
		let (req_a, recs_a) = build_signed_transfer(
			&[(&in0_board, &in0_tx, 99_000, &in0_kp), (&in1_board, &in1_tx, 49_000, &in1_kp)],
			&[(asset, 80_000, out0_leaf, mailbox), (asset, 66_000, out1_leaf, mailbox)],
			&op_key, genesis,
		);
		let (out0_id, out0_bytes) = recs_a[0].clone();
		let (out1_id, out1_bytes) = recs_a[1].clone();

		// Transfer B: 2 own outputs sharing the same single-use owner key/nonce
		// (different creator_nonce so scripts differ and covenant resolution passes).
		let dup_nonce = [0xe5; 32];
		let dup_leaf0 = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&dup_nonce).unwrap(),
			owner_nonce: dup_nonce,
			creator_nonce: [0xf5; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let dup_leaf1 = NewLeaf {
			creator_nonce: [0xf9; 32],
			..dup_leaf0
		};
		let (req_b, recs_b) = build_signed_transfer(
			&[(&in0_board, &in0_tx, 99_000, &in0_kp), (&in1_board, &in1_tx, 49_000, &in1_kp)],
			&[(asset, 80_000, dup_leaf0, mailbox), (asset, 66_000, dup_leaf1, mailbox)],
			&op_key, genesis,
		);
		let (dup0_id, dup0_bytes) = recs_b[0].clone();
		let (dup1_id, dup1_bytes) = recs_b[1].clone();

		// Transfer C: 2 clean own outputs with distinct nonces and salts.
		let good1_nonce = [0xe6; 32];
		let good1_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&good1_nonce).unwrap(),
			owner_nonce: good1_nonce,
			creator_nonce: [0xf6; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let (req_c, recs_c) = build_signed_transfer(
			&[(&in0_board, &in0_tx, 99_000, &in0_kp), (&in1_board, &in1_tx, 49_000, &in1_kp)],
			&[(asset, 80_000, out0_leaf, mailbox), (asset, 66_000, good1_leaf, mailbox)],
			&op_key, genesis,
		);
		let (good0_id, good0_bytes) = recs_c[0].clone();
		let (good1_id, good1_bytes) = recs_c[1].clone();

		let mode = Arc::new(AtomicUsize::new(0));
		let mode_bg = mode.clone();
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		let out0_id_bg = out0_id.clone();
		let out0_hex_bg = hex(&out0_bytes);
		let out1_id_bg = out1_id.clone();
		let out1_hex_bg = hex(&out1_bytes);
		let dup0_id_bg = dup0_id.clone();
		let dup0_hex_bg = hex(&dup0_bytes);
		let dup1_id_bg = dup1_id.clone();
		let dup1_hex_bg = hex(&dup1_bytes);
		let good0_id_bg = good0_id.clone();
		let good0_hex_bg = hex(&good0_bytes);
		let good1_id_bg = good1_id.clone();
		let good1_hex_bg = hex(&good1_bytes);
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let body = if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&chain, 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
					json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string()
				} else if first.contains("/v1/cosign_transfer") {
					match mode_bg.load(Ordering::SeqCst) {
						0 => json!({
							"transfer_id": "t-multi-dup-salt",
							"outputs": [
								{"leaf_id": out0_id_bg, "record": out0_hex_bg},
								{"leaf_id": out1_id_bg, "record": out1_hex_bg},
							],
							"signer_record": Value::Null,
						}),
						1 => json!({
							"transfer_id": "t-multi-intra-dup",
							"outputs": [
								{"leaf_id": dup0_id_bg, "record": dup0_hex_bg},
								{"leaf_id": dup1_id_bg, "record": dup1_hex_bg},
							],
							"signer_record": Value::Null,
						}),
						_ => json!({
							"transfer_id": "t-multi-ok",
							"outputs": [
								{"leaf_id": good0_id_bg, "record": good0_hex_bg},
								{"leaf_id": good1_id_bg, "record": good1_hex_bg},
							],
							"signer_record": Value::Null,
						}),
					}.to_string()
				} else {
					json!({}).to_string()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-multi-out-atomic", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let in0_id = in0_board.leaf_id().to_string();
		let in1_id = in1_board.leaf_id().to_string();
		let mine = vec![in0_id.clone(), in1_id.clone()];
		store.put_nonce(&out0_nonce, &out0_leaf.owner.serialize(), "change").unwrap();
		store.put_nonce(&out1_nonce, &out1_leaf.owner.serialize(), "change").unwrap();
		store.put_nonce(&dup_nonce, &dup_leaf0.owner.serialize(), "change").unwrap();
		store.put_nonce(&good1_nonce, &good1_leaf.owner.serialize(), "change").unwrap();

		// Pre-populate a prior coin colliding with out1_leaf's salt.
		let prior_nonce = [0xef; 32];
		let prior_owner = keys.leaf_xonly(&prior_nonce).unwrap();
		store.put_nonce(&prior_nonce, &prior_owner.serialize(), "board").unwrap();
		store.use_nonce(&prior_nonce, "prior-salt-holder").unwrap();
		store.put_coin(&CoinRow {
			leaf_id: "prior-salt-holder".into(), owner_nonce: prior_nonce, kind: "board".into(),
			asset: asset.to_string(), value: 1_000, record: vec![], salt: out1_salt,
			state: "spent".into(), note: String::new(), expiry: u32::MAX, bases: vec![], spent_by: None,
		}).unwrap();

		let req_a_id = store.put_transfer(&req_a.to_string(), &serde_json::to_string(&mine).unwrap()).unwrap();
		for (board, tx) in [(&in0_board, &in0_tx), (&in1_board, &in1_tx)] {
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: CoinRecord::Board(*board).to_bytes().unwrap(), salt: board.salt(),
				state: "sending".into(), note: format!("transfer request {}", req_a_id), expiry: u32::MAX,
				bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// 1. Output 0 valid, output 1 fails duplicate-salt check: zero writes.
		let err_a = w.post_transfer(req_a_id, &req_a, &mine).unwrap_err();
		assert!(matches!(err_a, Error::Refused(_)), "{}", err_a);
		assert!(err_a.to_string().contains("salt"), "{}", err_a);
		assert!(w.store.coin(&out0_id).unwrap().is_none(), "output 0 must not be persisted on partial failure");
		assert!(w.store.coin(&out1_id).unwrap().is_none());
		assert_eq!(w.store.nonce(&out0_nonce).unwrap().unwrap().state, "pending");
		assert_eq!(w.store.coin(&in0_id).unwrap().unwrap().state, "sending");
		assert_eq!(w.store.coin(&in1_id).unwrap().unwrap().state, "sending");
		assert_eq!(w.store.transfers_in("requested").unwrap().len(), 1);

		// 2. Intra-batch duplicate owner key / salt across two own outputs: zero writes.
		let req_b_id = w.store.put_transfer(&req_b.to_string(), &serde_json::to_string(&mine).unwrap()).unwrap();
		mode.store(1, Ordering::SeqCst);
		let err_b = w.post_transfer(req_b_id, &req_b, &mine).unwrap_err();
		assert!(matches!(err_b, Error::Refused(_)), "{}", err_b);
		assert!(w.store.coin(&dup0_id).unwrap().is_none(), "dup output 0 must not be persisted");
		assert!(w.store.coin(&dup1_id).unwrap().is_none());
		assert_eq!(w.store.nonce(&dup_nonce).unwrap().unwrap().state, "pending");
		assert_eq!(w.store.coin(&in0_id).unwrap().unwrap().state, "sending");
		assert_eq!(w.store.coin(&in1_id).unwrap().unwrap().state, "sending");
		assert_eq!(w.store.transfers_in("requested").unwrap().len(), 2);

		// 3. Clean 2-own-output transfer commits both outputs, marks all inputs spent, and finishes transfer.
		let req_c_id = w.store.put_transfer(&req_c.to_string(), &serde_json::to_string(&mine).unwrap()).unwrap();
		mode.store(2, Ordering::SeqCst);
		let ok = w.post_transfer(req_c_id, &req_c, &mine).unwrap();
		assert_eq!(ok["transfer_id"], json!("t-multi-ok"));
		assert_eq!(ok["kept"].as_array().unwrap().len(), 2);
		assert_eq!(w.store.coin(&good0_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.coin(&good1_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.coin(&in0_id).unwrap().unwrap().state, "spent");
		assert_eq!(w.store.coin(&in1_id).unwrap().unwrap().state, "spent");
		assert_eq!(w.store.coin(&in0_id).unwrap().unwrap().spent_by.as_deref(), Some("transfer t-multi-ok"));
		assert_eq!(w.store.coin(&in1_id).unwrap().unwrap().spent_by.as_deref(), Some("transfer t-multi-ok"));
		assert!(!w.store.transfers_in("requested").unwrap().iter().any(|t| t.0 == req_c_id));

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `take_transfer_answer` refuses empty `transfer_id`, non-transfer records,
	/// out-of-range/duplicate output indices, and mismatched output fields with
	/// explicit refusal messages while leaving inputs `"sending"` and the
	/// transfer `"requested"`.
	#[test]
	fn transfer_answer_rejects_malformed_id_non_transfer_bad_index_and_field_mismatch() {
		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], Some((asset, 100_000_000)));
		let chain = arca_covenant::Chain::new(genesis);
		let in_nonce = [0xe7; 32];
		let in_kp = keys.leaf(&in_nonce).unwrap();
		let in_board = arca_covenant::BoardRecord {
			template: arca_covenant::Template::Board1,
			owner: keys.leaf_xonly(&in_nonce).unwrap(),
			owner_nonce: in_nonce, operator_nonce: [0xf7; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			asset, value: 100_000, chain, operator: op, landing: None,
		};
		let in_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
			output: vec![in_board.output().txout()],
		};
		let (node, _) = mock_pay_node(vec![in_tx.clone()], Some((asset, 100_000_000)));

		let out_nonce = [0xe8; 32];
		let out_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&out_nonce).unwrap(),
			owner_nonce: out_nonce,
			creator_nonce: [0xf8; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
		let (req_body, records) = build_signed_transfer(
			&[(&in_board, &in_tx, 99_000, &in_kp)],
			&[(asset, 98_000, out_leaf, mailbox)],
			&op_key, genesis,
		);
		let (out_id, out_bytes) = records[0].clone();

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-answer-malformed", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", "http://127.0.0.1:1"), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let in_id = in_board.leaf_id().to_string();
		let mine = vec![in_id.clone()];
		let req_id = store.put_transfer(&req_body.to_string(), &serde_json::to_string(&mine).unwrap()).unwrap();
		store.put_nonce(&in_nonce, &in_board.owner.serialize(), "board").unwrap();
		store.use_nonce(&in_nonce, &in_id).unwrap();
		store.put_nonce(&out_nonce, &out_leaf.owner.serialize(), "change").unwrap();
		store.put_coin(&CoinRow {
			leaf_id: in_id.clone(), owner_nonce: in_nonce, kind: "board".into(), asset: asset.to_string(),
			value: in_board.value, record: CoinRecord::Board(in_board).to_bytes().unwrap(), salt: in_board.salt(),
			state: "sending".into(), note: format!("transfer request {}", req_id), expiry: u32::MAX,
			bases: vec![in_tx.txid().to_string()], spent_by: None,
		}).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();

		// 1. Empty transfer_id.
		let err_empty_id = w.take_transfer_answer(req_id, &req_body, Ok(json!({
			"transfer_id": "",
			"outputs": [{"leaf_id": out_id, "record": hex(&out_bytes)}],
			"signer_record": Value::Null,
		})), &mine).unwrap_err();
		assert!(matches!(err_empty_id, Error::Refused(_)), "{}", err_empty_id);
		assert!(err_empty_id.to_string().contains("transfer_id"), "{}", err_empty_id);

		// 2. Non-transfer record (board record instead of transfer record).
		let board_hex = hex(&CoinRecord::Board(in_board).to_bytes().unwrap());
		let err_non_transfer = w.take_transfer_answer(req_id, &req_body, Ok(json!({
			"transfer_id": "t-non-transfer",
			"outputs": [{"leaf_id": in_id, "record": board_hex}],
			"signer_record": Value::Null,
		})), &mine).unwrap_err();
		assert!(matches!(err_non_transfer, Error::Refused(_)), "{}", err_non_transfer);
		assert!(err_non_transfer.to_string().contains("is not a transfer"), "{}", err_non_transfer);

		// 3. Out-of-range output index (index=1 on a 1-output transfer record).
		let CoinRecord::Transfer(mut bad_idx_t) = CoinRecord::from_bytes(&out_bytes).unwrap() else { unreachable!() };
		bad_idx_t.index = 1;
		let bad_idx_hex = hex(&CoinRecord::Transfer(bad_idx_t).to_bytes().unwrap());
		let err_bad_idx = w.take_transfer_answer(req_id, &req_body, Ok(json!({
			"transfer_id": "t-bad-idx",
			"outputs": [{"leaf_id": out_id, "record": bad_idx_hex}],
			"signer_record": Value::Null,
		})), &mine).unwrap_err();
		assert!(matches!(err_bad_idx, Error::Refused(_)), "{}", err_bad_idx);
		assert!(err_bad_idx.to_string().contains("index 1 is past"), "{}", err_bad_idx);

		// 4. Duplicate output index (index=0 repeated twice on a 2-output transfer).
		let out2_nonce = [0xe9; 32];
		let out2_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&out2_nonce).unwrap(),
			owner_nonce: out2_nonce,
			creator_nonce: [0xf9; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let (req2_body, recs2) = build_signed_transfer(
			&[(&in_board, &in_tx, 99_000, &in_kp)],
			&[(asset, 50_000, out_leaf, mailbox), (asset, 48_000, out2_leaf, mailbox)],
			&op_key, genesis,
		);
		let (r2_id0, r2_bytes0) = &recs2[0];
		let err_dup_idx = w.take_transfer_answer(req_id, &req2_body, Ok(json!({
			"transfer_id": "t-dup-idx",
			"outputs": [
				{"leaf_id": r2_id0, "record": hex(r2_bytes0)},
				{"leaf_id": r2_id0, "record": hex(r2_bytes0)},
			],
			"signer_record": Value::Null,
		})), &mine).unwrap_err();
		assert!(matches!(err_dup_idx, Error::Refused(_)), "{}", err_dup_idx);
		assert!(err_dup_idx.to_string().contains("invalid or duplicate output index 0"), "{}", err_dup_idx);

		// 5. Output value field mismatch against request body.
		let mut wrong_val_body = req_body.clone();
		wrong_val_body["outputs"][0]["value"] = json!("77777");
		let err_mismatch = w.take_transfer_answer(req_id, &wrong_val_body, Ok(json!({
			"transfer_id": "t-mismatch",
			"outputs": [{"leaf_id": out_id, "record": hex(&out_bytes)}],
			"signer_record": Value::Null,
		})), &mine).unwrap_err();
		assert!(matches!(err_mismatch, Error::Refused(_)), "{}", err_mismatch);
		assert!(err_mismatch.to_string().contains("has value 98000, expected 77777"), "{}", err_mismatch);

		assert_eq!(w.store.coin(&in_id).unwrap().unwrap().state, "sending");
		assert_eq!(w.store.transfers_in("requested").unwrap().len(), 1);
		assert!(w.store.coin(&out_id).unwrap().is_none());

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Sets up a wallet backed by mock node and operator endpoints holding
	/// `coins` (`(value, expiry)` pairs) in `asset`, with `floor_per_kvb`,
	/// optional `depth_limit`, optional `instant_limit`, and `max_margin_multiple`.
	fn margin_bound_fixture(
		tag: &str,
		coins: &[(u64, u32)],
		floor_per_kvb: u64,
		depth_limit: Option<usize>,
		instant_limit: Option<u64>,
		max_margin_multiple: u64,
	) -> (Wallet, Value, AssetId, AssetId, Vec<String>, std::path::PathBuf) {
		margin_bound_fixture_with(tag, coins, floor_per_kvb, depth_limit, instant_limit, max_margin_multiple, json!({}))
	}

	/// [`margin_bound_fixture`], the operator's `info` taking `extra` too:
	/// each of its objects merged into the one of that key (`fees`, `fills`,
	/// …), anything else set.
	pub(crate) fn margin_bound_fixture_with(
		tag: &str,
		coins: &[(u64, u32)],
		floor_per_kvb: u64,
		depth_limit: Option<usize>,
		instant_limit: Option<u64>,
		max_margin_multiple: u64,
		extra: Value,
	) -> (Wallet, Value, AssetId, AssetId, Vec<String>, std::path::PathBuf) {
		margin_bound_fixture_served(tag, coins, floor_per_kvb, depth_limit, instant_limit, max_margin_multiple, extra,
			|info, _, _, _| super::super::wallet::operator_answering(info.clone()))
	}

	/// [`margin_bound_fixture_with`], the operator the one `serve` starts
	/// (its address), given the `info` it serves, the wallet's coins (each a
	/// board and its transaction), the operator's key and the genesis.
	#[allow(clippy::too_many_arguments)]
	fn margin_bound_fixture_served(
		tag: &str,
		coins: &[(u64, u32)],
		floor_per_kvb: u64,
		depth_limit: Option<usize>,
		instant_limit: Option<u64>,
		max_margin_multiple: u64,
		extra: Value,
		serve: impl FnOnce(&Value, Vec<(arca_covenant::BoardRecord, elements::Transaction)>, elements::secp256k1_zkp::Keypair,
			elements::BlockHash) -> String,
	) -> (Wallet, Value, AssetId, AssetId, Vec<String>, std::path::PathBuf) {
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let want_asset = AssetId::from_slice(&[10; 32]).unwrap();

		let genesis_tx = elements::Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![elements::TxIn::default()], output: vec![] };
		let genesis_block = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000, prev_blockhash: elements::BlockHash::all_zeros(),
				merkle_root: elements::TxMerkleNode::from_byte_array(genesis_tx.txid().to_byte_array()),
				time: 1_799_999_000, height: 0, ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: vec![genesis_tx],
		};
		let genesis = genesis_block.header.block_hash();

		let mut built = vec![];
		let mut txs = vec![];
		for (idx, &(value, expiry)) in coins.iter().enumerate() {
			let mut nonce = [0x10u8; 32];
			nonce[0] = (idx + 1) as u8;
			let mut op_nonce = [0x20u8; 32];
			op_nonce[0] = (idx + 1) as u8;
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner, owner_nonce: nonce, operator_nonce: op_nonce,
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value, chain: arca_covenant::Chain::new(genesis), operator: op, landing: None,
			};
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			txs.push(tx.clone());
			built.push((board, tx, expiry));
		}

		let (node, node_genesis) = mock_pay_node(txs, Some((asset, 100_000_000)));
		assert_eq!(node_genesis, genesis);
		let mut info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [
				{"asset": asset.to_string(), "min_leaf": "1000"},
				{"asset": want_asset.to_string(), "min_leaf": "1000"},
			],
			"fees": {
				"floors": [
					{"asset": asset.to_string(), "floor_per_kvb": floor_per_kvb.to_string()},
					{"asset": want_asset.to_string(), "floor_per_kvb": floor_per_kvb.to_string()},
				],
				"margin_multiple": 4,
				"max_margin_multiple": max_margin_multiple,
			},
			"signer_record": Value::Null,
		});
		if let Some(limit) = depth_limit {
			info["depth_limit"] = json!(limit);
		}
		for (k, v) in extra.as_object().into_iter().flatten() {
			match (info[k.as_str()].as_object_mut(), v.as_object()) {
				(Some(have), Some(more)) => have.extend(more.clone()),
				_ => info[k.as_str()] = v.clone(),
			}
		}
		let server = serve(&info, built.iter().map(|(b, t, _)| (*b, t.clone())).collect(), op_key, genesis);

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-{}", std::process::id(), tag));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		if let Some(lim) = instant_limit {
			store.set_meta(super::super::places::INSTANT_LIMIT, &lim.to_string()).unwrap();
		}
		let mut ids = vec![];
		for (board, tx, expiry) in &built {
			let rec = CoinRecord::Board(*board).to_bytes().unwrap();
			let id = board.leaf_id().to_string();
			store.put_nonce(&board.owner_nonce, &board.owner.serialize(), "board").unwrap();
			store.use_nonce(&board.owner_nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id.clone(), owner_nonce: board.owner_nonce, kind: "board".into(), asset: asset.to_string(),
				value: board.value, record: rec, salt: board.salt(), state: "live".into(), note: String::new(),
				expiry: *expiry, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
			ids.push(id);
		}
		drop(store);

		let w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		(w, info, asset, want_asset, ids, dir)
	}

	/// A newer small coin whose margins exceed the wallet's 1% bound never
	/// blocks payments when a larger older coin pays within the bound, and
	/// every amount up to `short()`'s `most` (plus exact `all`) succeeds.
	#[test]
	fn send_quote_uses_larger_coin_when_newer_small_coin_exceeds_margin_bound() {
		let _serial = super::super::chain::gap_serial();
		// Newer small coin (30,000) sorts before older large coin (2,000,000).
		let (mut w, info, asset, _, ids, dir) = margin_bound_fixture(
			"margin-bound-send",
			&[(30_000, 1_900_000_000), (2_000_000, 1_850_000_000)],
			150,
			Some(5),
			None,
			25,
		);
		let (small_id, big_id) = (&ids[0], &ids[1]);
		// Sanity-check that 30,000 alone exceeds the 1% bound at this floor.
		let margins = Margins::of(&info, asset).unwrap();
		let spendable = w.spendable(asset, Spend::Pay).unwrap();
		assert_eq!(spendable[0].row.leaf_id, *small_id, "small newer coin sorts first");
		let probe = ExplicitOutput::new(asset, 10_000, leaf_probe());
		assert!(w.pays_alone(&spendable[0], &margins, 10_000, &[probe.clone()], true, 1_000, 0, asset).unwrap().is_none(),
			"30,000 alone must exceed 1% margin bound");
		assert!(w.pays_alone(&spendable[1], &margins, 10_000, &[probe], true, 1_000, 0, asset).unwrap().is_some(),
			"2,000,000 alone must stay within 1% margin bound");

		let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();
		for amount in [5_000u64, 10_000, 20_000, 25_000, 28_000, 29_000, 40_000] {
			let q = w.send_quote(&req, Some(amount), Some(asset))
				.unwrap_or_else(|e| panic!("send_quote({}) refused: {}", amount, e));
			let inputs: Vec<&str> = q["inputs"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
			let fee: u64 = q["fee"].as_str().unwrap().parse().unwrap();
			let in_total: u64 = inputs.iter().map(|id| if *id == small_id { 30_000 } else { 2_000_000 }).sum();
			assert!(super::super::round::fee_within(fee, in_total, super::super::DEFAULT_MAX_FEE_PPM),
				"amount {}: fee {} on {} exceeds 1% bound", amount, fee, in_total);
			if amount <= 28_000 {
				assert_eq!(inputs, vec![big_id.as_str()], "amount {} should pick the single large coin", amount);
			}
		}

		// Over-balance quote returns Short with `most` and `all`, and every
		// amount <= most (and exact `all`) succeeds.
		let err = w.send_quote(&req, Some(2_030_000), Some(asset)).unwrap_err();
		let (most, all) = match err {
			Error::Short { most, all: Some(all), .. } => (most, all),
			other => panic!("expected Error::Short with all, got {:?}", other),
		};
		assert!(most > 2_000_000 && all > most, "most={} all={}", most, all);
		for amount in [1_000u64, 5_000, 10_000, 28_000, 29_000, most / 2, most - 1_000, most - 1, most, all] {
			w.send_quote(&req, Some(amount), Some(asset))
				.unwrap_or_else(|e| panic!("send_quote({}) <= most ({}) refused: {}", amount, most, e));
		}
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// An operator for [`margin_bound_fixture_served`]: it serves `info`,
	/// witnesses its signer's record (empty), co-signs every transfer of
	/// `boards`, and every payment over Lightning from them, which it is then
	/// paying, as the server does, answers `participation_status` of
	/// participation `p` with `statuses[p]` (pending at its first attempt
	/// when not named) and every `withdraw_participation` with the
	/// participation void and its coins given back, refuses its `n`th
	/// `submit_participation` with the error `statuses["submission n"]` when
	/// named, answers anything else with `{}`, and notes in `asked` the path
	/// of every request it answered, in order.
	fn cosigning_operator(info: Value, boards: Vec<(arca_covenant::BoardRecord, elements::Transaction)>,
		op_key: elements::secp256k1_zkp::Keypair, genesis: elements::BlockHash, asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
		statuses: BTreeMap<String, Value>) -> String
	{
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for mut stream in listener.incoming().flatten() {
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let _ = reader.read_exact(&mut body);
				let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
				let submissions = {
					let mut asked = asked.lock().unwrap();
					asked.push(path.clone());
					asked.iter().filter(|p| p.starts_with("/v1/submit_participation")).count()
				};
				let refused = statuses.get(&format!("submission {}", submissions)).filter(|_| path.starts_with("/v1/submit_participation"));
				let status = if refused.is_some() { "422 Unprocessable Entity" } else { "200 OK" };
				let answer = if let Some(error) = refused {
					json!({"error": error})
				} else if path.starts_with("/v1/cosign_transfer") {
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					json!({"transfer_id": "t-send", "outputs": cosign_mock_transfer(&req, &boards, &op_key, genesis), "signer_record": Value::Null})
				} else if path == "/v1/lightning_send" {
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let outputs = cosign_mock_transfer(&req, &boards, &op_key, genesis);
					let hash = super::super::lightning::parse_invoice(req["invoice"].as_str().unwrap_or("")).map(|i| hex(&i.payment_hash));
					json!({"payment": {"payment_hash": hash.unwrap_or_default(), "htlc_leaf_id": outputs[0]["leaf_id"], "state": "paying"},
						"cosigned": {"transfer_id": "t-pay", "outputs": outputs, "signer_record": Value::Null}})
				} else if path.starts_with("/v1/witness") {
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis), 0, &[0; 32], &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
					json!({"end": {"entry": 0, "hash": hex(&[0; 32]), "signature": hex(sig.as_ref())}, "head": Value::Null, "hashes": [],
						"stopped": Value::Null})
				} else if path.starts_with("/v1/info") {
					info.clone()
				} else if path.starts_with("/v1/participation_status") {
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					statuses.get(req["participation_id"].as_str().unwrap_or("")).cloned()
						.unwrap_or_else(|| json!({"state": "pending", "attempt": 0}))
				} else if path.starts_with("/v1/withdraw_participation") {
					json!({"state": "void", "inputs": []})
				} else {
					json!({})
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, answer.len(), answer);
			}
		});
		server
	}

	/// A wallet holding one coin of 200,000 of its asset, whose operator
	/// co-signs ([`cosigning_operator`]), and a receive request of another
	/// wallet's in that asset: the wallet, the asset, the request, the paths
	/// the operator was asked since, and the wallet's directory.
	pub(crate) fn send_fixture(tag: &str) -> (Wallet, AssetId, String, std::sync::Arc<std::sync::Mutex<Vec<String>>>, std::path::PathBuf) {
		let (w, asset, request, asked, _, dir) = send_fixture_of(tag, &[(200_000, 1_900_000_000)], json!({}), BTreeMap::new());
		(w, asset, request, asked, dir)
	}

	/// [`send_fixture`], the wallet holding `coins` (`(value, expiry)`
	/// pairs), the operator's `info` taking `extra`
	/// ([`margin_bound_fixture_with`]) and its participations' `statuses`
	/// ([`cosigning_operator`]); with the ids of the coins, in order.
	#[allow(clippy::type_complexity)]
	pub(crate) fn send_fixture_of(tag: &str, coins: &[(u64, u32)], extra: Value, statuses: BTreeMap<String, Value>)
		-> (Wallet, AssetId, String, std::sync::Arc<std::sync::Mutex<Vec<String>>>, Vec<String>, std::path::PathBuf)
	{
		let asked: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
		let paths = asked.clone();
		let (mut w, _, asset, _, ids, dir) = margin_bound_fixture_served(tag, coins, 150, Some(5), None, 25, extra,
			move |info, boards, op_key, genesis| cosigning_operator(info.clone(), boards, op_key, genesis, paths, statuses));
		let other = super::super::keys::Keys::new("legal winner thank year wave sausage worth useful legal winner thank yellow", 0, 1).unwrap();
		let nonce = [0x77; 32];
		let mut req = w.receive(Some(asset), None).unwrap()["details"].clone();
		req["owner"] = json!(hex(&other.leaf_xonly(&nonce).unwrap().serialize()));
		req["owner_nonce"] = json!(hex(&nonce));
		req["mailbox"] = json!(hex(&other.mailbox().unwrap().x_only_public_key().0.serialize()));
		let request = encode(&w.spelling.request, &req);
		asked.lock().unwrap().clear();
		(w, asset, request, asked, ids, dir)
	}

	/// Gives `coins` up in the wallet's refresh `pid`, which the operator
	/// holds pending: one new leaf of their value, as a refresh makes.
	pub(crate) fn give_up_in_refresh(w: &Wallet, pid: &str, coins: &[String], asset: AssetId) {
		let value: u64 = coins.iter().map(|l| w.store.coin(l).unwrap().unwrap().value).sum();
		let body = json!({"inputs": coins.iter().map(|l| json!({"leaf_id": l})).collect::<Vec<_>>(),
			"outputs": [{"leaf": {"asset": asset.to_string(), "value": value.to_string()}}]});
		w.store.put_participation(pid, &body.to_string(), &json!(coins).to_string(), "[]").unwrap();
		w.store.set_participation(pid, "pending", None, None).unwrap();
		for l in coins {
			w.store.set_coin_state(l, "given", &format!("participation {}", pid)).unwrap();
		}
	}

	/// Every row of every table of the wallet's store, as text.
	pub(crate) fn store_rows(w: &Wallet) -> Vec<String> {
		let c = w.store.conn_for_tests();
		let tables: Vec<String> = c.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").unwrap()
			.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
		let mut out = vec![];
		for t in tables {
			let mut st = c.prepare(&format!("SELECT * FROM \"{}\"", t)).unwrap();
			let n = st.column_count();
			let rows: Vec<Vec<String>> = st.query_map([], |r| (0..n).map(|i| r.get::<_, rusqlite::types::Value>(i).map(|v| format!("{:?}", v)))
				.collect::<Result<_, _>>()).unwrap().map(Result::unwrap).collect();
			out.extend(rows.into_iter().map(|r| format!("{}: {}", t, r.join(", "))));
		}
		out
	}

	/// web wallet #750: with neither `shown` nor `max_fee`, a payment is made
	/// as before; with them, it goes ahead on the very payment its quote
	/// showed and on a fee of at most the bound, the bound itself allowed,
	/// and signs the coins, margins and change the quote named.
	#[test]
	fn a_send_goes_ahead_on_what_was_shown_and_within_its_bound() {
		let _serial = super::super::chain::gap_serial();
		let cosigned = |asked: &std::sync::Mutex<Vec<String>>| asked.lock().unwrap().iter().filter(|p| p.starts_with("/v1/cosign_transfer")).count();

		// No bound: paid as `send_routed` always paid, the quote's shape and
		// the answer's as they were.
		let (mut w, asset, req, asked, dir) = send_fixture("send-unbound");
		let q = w.send_quote_routed(&req, Some(50_000), Some(asset), None).unwrap();
		let fee: u64 = q["fee"].as_str().unwrap().parse().unwrap();
		let checkpoints: u64 = q["margins"]["checkpoints"].as_array().unwrap().iter().map(|m| m.as_str().unwrap().parse::<u64>().unwrap()).sum();
		let reassignment: u64 = q["margins"]["reassignment"].as_str().unwrap().parse().unwrap();
		assert!(fee > 0 && fee == checkpoints + reassignment, "{}", q);
		let mut keys: Vec<&str> = q.as_object().unwrap().keys().map(String::as_str).collect();
		keys.sort();
		assert_eq!(keys, ["asset", "change", "fee", "inputs", "margins", "not_by_channel", "route", "value"], "{}", q);
		assert_eq!((q["route"].as_str(), q["value"].as_str(), q["change"].clone()), (Some("leaf"), Some("50000"),
			json!((200_000 - 50_000 - fee).to_string())));
		let v = w.send_routed(&req, Some(50_000), Some(asset), None).unwrap();
		let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
		keys.sort();
		assert_eq!(keys, ["change", "inputs", "margins", "not_by_channel", "route", "sent", "transfer"], "{}", v);
		assert_eq!((&v["inputs"], &v["margins"], &v["change"]), (&q["inputs"], &q["margins"], &q["change"]));
		assert_eq!(cosigned(&asked), 1);
		assert_eq!(w.store.coin(q["inputs"][0].as_str().unwrap()).unwrap().unwrap().state, "spent");
		let _ = std::fs::remove_dir_all(&dir);

		// Shown and bound: the quote passed back whole, the bound its fee.
		let (mut w, asset, req, asked, dir) = send_fixture("send-shown-ok");
		let q = w.send_quote_routed(&req, Some(50_000), Some(asset), None).unwrap();
		let fee: u64 = q["fee"].as_str().unwrap().parse().unwrap();
		let v = w.send_shown(&req, Some(50_000), Some(asset), None, Some(&q), Some(fee)).unwrap();
		assert_eq!(v["route"], json!("leaf"));
		assert_eq!((&v["inputs"], &v["margins"], &v["change"]), (&q["inputs"], &q["margins"], &q["change"]));
		assert_eq!(cosigned(&asked), 1);
		assert_eq!(w.store.coin(q["inputs"][0].as_str().unwrap()).unwrap().unwrap().state, "spent");
		let _ = std::fs::remove_dir_all(&dir);

		// A bound alone, above the fee (the most a ticket allowed, before
		// the payment could be quoted).
		let (mut w, asset, req, asked, dir) = send_fixture("send-bound-ok");
		let v = w.send_shown(&req, Some(50_000), Some(asset), Some("leaf"), None, Some(1_000_000)).unwrap();
		assert_eq!(v["route"], json!("leaf"));
		assert_eq!(cosigned(&asked), 1);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// web wallet #750: a payment whose fee is above `max_fee`, or that is
	/// not the one `shown` (its fee, coins, amount or route changed), is
	/// refused before anything is signed: the operator is asked nothing but
	/// its terms, and not a row of the store changes. One shown over a
	/// channel is not paid to a leaf instead. The same payment then goes
	/// ahead on its quote. A `shown` that is no quote is unreadable.
	#[test]
	fn a_send_above_its_bound_or_off_what_was_shown_signs_and_writes_nothing() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, asset, req, asked, dir) = send_fixture("send-shown-refused");
		let q = w.send_quote_routed(&req, Some(50_000), Some(asset), None).unwrap();
		let fee: u64 = q["fee"].as_str().unwrap().parse().unwrap();
		let other = w.send_quote_routed(&req, Some(40_000), Some(asset), None).unwrap();
		let before = store_rows(&w);
		assert!(before.iter().any(|r| r.starts_with("coin: ")), "{:?}", before);
		asked.lock().unwrap().clear();

		let changed = |k: &str, v: Value| { let mut s = q.clone(); s[k] = v; s };
		let over = format!("refused: the payment's fee is {} of asset {}, above the {} allowed; no payment is signed", fee, asset, fee - 1);
		for (route, shown, max_fee, said) in [
			(None, None, Some(fee - 1), over.clone()),
			(Some("leaf"), None, Some(0), format!("refused: the payment's fee is {} of asset {}, above the 0 allowed; no payment is signed",
				fee, asset)),
			// The quote shown, and a bound below its fee.
			(None, Some(q.clone()), Some(fee - 1), over.clone()),
			(None, Some(changed("fee", json!((fee - 1).to_string()))), None,
				format!("refused: the payment's fee changed since it was shown: it is now \"{}\"; no payment is signed", fee)),
			(None, Some(changed("inputs", json!(["another"]))), None,
				format!("refused: the payment's inputs changed since it was shown: it is now {}; no payment is signed", q["inputs"])),
			(None, Some(changed("change", Value::Null)), Some(fee),
				format!("refused: the payment's change changed since it was shown: it is now {}; no payment is signed", q["change"])),
			// The quote of another amount.
			(None, Some(other.clone()), None,
				"refused: the payment's value changed since it was shown: it is now \"50000\"; no payment is signed".to_string()),
			// A quote over a channel, fee 0: paid to the leaf, it is not; and
			// with no channel to pay it over, it is not paid to a leaf instead.
			(Some("leaf"), Some(channel_quote("ch", asset, 50_000)), Some(fee),
				"refused: the payment's route changed since it was shown: it is now \"leaf\"; no payment is signed".to_string()),
			(None, Some(channel_quote("ch", asset, 50_000)), Some(fee),
				format!("refused: not paid over a channel: the receiver names no channel in asset {}; the payment shown was over a channel, so \
				it is not paid to a leaf instead, and no payment to a leaf is signed", asset)),
		] {
			let e = w.send_shown(&req, Some(50_000), Some(asset), route, shown.as_ref(), max_fee).unwrap_err();
			assert!(matches!(e, Error::Refused(_)), "{:?}", e);
			assert_eq!(e.to_string(), said);
			let asked_now = asked.lock().unwrap().clone();
			assert!(asked_now.iter().all(|p| p.starts_with("/v1/info")), "the operator was asked more than its terms: {:?}", asked_now);
			assert_eq!(store_rows(&w), before, "{}", said);
		}

		// Not a quote: unreadable, before anything is asked.
		for bad in [json!("5"), json!(5), json!([q.clone()]), json!({"fee": q["fee"]}), json!({"route": "leaf", "fee": fee}),
			json!({"route": "leaf"})] {
			asked.lock().unwrap().clear();
			let e = w.send_shown(&req, Some(50_000), Some(asset), None, Some(&bad), None).unwrap_err();
			assert!(matches!(e, Error::Parse(_)), "{}: {:?}", bad, e);
			assert_eq!(e.to_string(), format!("cannot parse the payment shown: a send_quote's answer, naming its route and fee, not {}", bad));
			assert!(asked.lock().unwrap().is_empty());
			assert_eq!(store_rows(&w), before);
		}

		// Nothing was taken: the payment goes ahead on its quote.
		let v = w.send_shown(&req, Some(50_000), Some(asset), None, Some(&q), Some(fee)).unwrap();
		assert_eq!(v["inputs"], q["inputs"]);
		assert_eq!(asked.lock().unwrap().iter().filter(|p| p.starts_with("/v1/cosign_transfer")).count(), 1);
		assert_ne!(store_rows(&w), before);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// web wallet #750, a payment whose live coins fall short: it takes back
	/// a refresh that waits, to pay with the coin it gave up. Held to
	/// `max_fee` or to `shown`, it is held to them first as its quote is
	/// made, which takes no refresh back: refused there, the operator is
	/// asked no `withdraw_participation` and co-signs nothing, nothing is
	/// signed, and the refresh, its coin and every row of the store are as
	/// they were. Its quote counts the refresh and names it (`takes_back`),
	/// taking nothing back either. On its quote and within its bound, it
	/// takes the refresh back, then pays from the coin the quote counted.
	#[test]
	fn a_send_refused_on_what_was_shown_takes_no_refresh_back() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, asset, req, asked, ids, dir) = send_fixture_of("send-refresh-shown", &[(200_000, 1_900_000_000)],
			json!({"participations": {"withdraw": true}}), BTreeMap::new());
		let pid = hex(&[0x33; 32]);
		give_up_in_refresh(&w, &pid, &ids, asset);
		let count = |p: &str| asked.lock().unwrap().iter().filter(|a| a.starts_with(p)).count();

		let q = w.send_quote_routed(&req, Some(50_000), Some(asset), None).unwrap();
		assert_eq!((&q["route"], &q["inputs"]), (&json!("leaf"), &json!(ids)), "{}", q);
		assert_eq!(q["takes_back"], json!([{"participation": pid, "coins": ids}]), "{}", q);
		let fee: u64 = q["fee"].as_str().unwrap().parse().unwrap();
		assert_eq!(count("/v1/participation_status"), 1, "the quote reads the refresh's status: {:?}", asked.lock().unwrap());
		assert_eq!(count("/v1/withdraw_participation"), 0, "a quote takes no refresh back: {:?}", asked.lock().unwrap());
		assert_eq!(w.store.participation_state(&pid).unwrap().as_deref(), Some("pending"));
		let before = store_rows(&w);

		let changed = |k: &str, v: Value| { let mut s = q.clone(); s[k] = v; s };
		let over = |most: u64| format!("refused: the payment's fee is {} of asset {}, above the {} allowed; no payment is signed", fee, asset,
			most);
		for (shown, max_fee, said) in [
			(None, Some(fee - 1), over(fee - 1)),
			(Some(q.clone()), Some(0), over(0)),
			(Some(changed("fee", json!((fee + 1).to_string()))), None,
				format!("refused: the payment's fee changed since it was shown: it is now \"{}\"; no payment is signed", fee)),
			(Some(changed("inputs", json!(["another"]))), Some(fee),
				format!("refused: the payment's inputs changed since it was shown: it is now {}; no payment is signed", q["inputs"])),
		] {
			asked.lock().unwrap().clear();
			let e = w.send_shown(&req, Some(50_000), Some(asset), None, shown.as_ref(), max_fee).unwrap_err();
			assert!(matches!(e, Error::Refused(_)), "{:?}", e);
			assert_eq!(e.to_string(), said);
			assert_eq!((count("/v1/withdraw_participation"), count("/v1/cosign_transfer")), (0, 0), "{}: {:?}", said,
				asked.lock().unwrap());
			assert_eq!(w.store.participation_state(&pid).unwrap().as_deref(), Some("pending"), "{}", said);
			assert_eq!(w.store.coin(&ids[0]).unwrap().unwrap().state, "given", "{}", said);
			assert_eq!(store_rows(&w), before, "{}", said);
		}

		// On its quote: the refresh is taken back, and then the coin pays.
		asked.lock().unwrap().clear();
		let v = w.send_shown(&req, Some(50_000), Some(asset), None, Some(&q), Some(fee)).unwrap();
		assert_eq!((&v["inputs"], &v["margins"], &v["change"]), (&q["inputs"], &q["margins"], &q["change"]));
		let asked_now = asked.lock().unwrap().clone();
		let at = |p: &str| asked_now.iter().position(|a| a.starts_with(p));
		assert_eq!((count("/v1/withdraw_participation"), count("/v1/cosign_transfer")), (1, 1), "{:?}", asked_now);
		assert!(at("/v1/withdraw_participation") < at("/v1/cosign_transfer"), "{:?}", asked_now);
		assert_eq!(w.store.participation_state(&pid).unwrap().as_deref(), Some("void"));
		assert_eq!(w.store.coin(&ids[0]).unwrap().unwrap().state, "spent");
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// web wallet #750: what a refresh taken back gives back may not be what
	/// the quote counted. The quote counts only a refresh the operator lets
	/// the wallet take back for sure (pending at its first attempt), and the
	/// payment takes back every one that waits: here a second, re-run one
	/// whose coin lives longer, and which the payment then chooses. The
	/// payment is held to what was shown once more on the coins it chose,
	/// and refused before it is signed: both refreshes are taken back, their
	/// coins live, and nothing is co-signed.
	#[test]
	fn a_send_is_held_to_what_was_shown_again_once_refreshes_are_taken_back() {
		let _serial = super::super::chain::gap_serial();
		let (counted, rerun) = (hex(&[0x34; 32]), hex(&[0x35; 32]));
		let statuses = BTreeMap::from([(rerun.clone(), json!({"state": "pending", "attempt": 1}))]);
		let (mut w, asset, req, asked, ids, dir) = send_fixture_of("send-refresh-again", &[(200_000, 1_900_000_000), (200_000, 1_950_000_000)],
			json!({"participations": {"withdraw": true}}), statuses);
		give_up_in_refresh(&w, &counted, &ids[..1], asset);
		give_up_in_refresh(&w, &rerun, &ids[1..], asset);
		let count = |p: &str| asked.lock().unwrap().iter().filter(|a| a.starts_with(p)).count();

		let q = w.send_quote_routed(&req, Some(50_000), Some(asset), None).unwrap();
		assert_eq!(q["inputs"], json!([ids[0]]), "{}", q);
		assert_eq!(q["takes_back"], json!([{"participation": counted, "coins": [ids[0]]}]), "{}", q);
		let fee: u64 = q["fee"].as_str().unwrap().parse().unwrap();
		asked.lock().unwrap().clear();

		let e = w.send_shown(&req, Some(50_000), Some(asset), None, Some(&q), Some(fee)).unwrap_err();
		assert!(matches!(e, Error::Refused(_)), "{:?}", e);
		assert_eq!(e.to_string(), format!("refused: the payment's inputs changed since it was shown: it is now {}; no payment is signed",
			json!([ids[1]])));
		assert_eq!((count("/v1/withdraw_participation"), count("/v1/cosign_transfer")), (2, 0), "{:?}", asked.lock().unwrap());
		for (pid, coin) in [(&counted, &ids[0]), (&rerun, &ids[1])] {
			assert_eq!(w.store.participation_state(pid).unwrap().as_deref(), Some("void"));
			assert_eq!(w.store.coin(coin).unwrap().unwrap().state, "live");
		}
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// web wallet #750: a payment from several coins, and one that leaves no
	/// change, are held to every coin, in order, and to the change their
	/// quote named, and go ahead on it.
	#[test]
	fn a_send_of_several_coins_or_of_no_change_is_held_to_its_quote() {
		let _serial = super::super::chain::gap_serial();
		let cosigned = |asked: &std::sync::Mutex<Vec<String>>| asked.lock().unwrap().iter().filter(|p| p.starts_with("/v1/cosign_transfer")).count();
		let refused = |e: Error, said: String| {
			assert!(matches!(e, Error::Refused(_)), "{:?}", e);
			assert_eq!(e.to_string(), said);
		};

		// Two coins of 150,000, for 250,000: both given up.
		let (mut w, asset, req, asked, ids, dir) = send_fixture_of("send-several", &[(150_000, 1_900_000_000), (150_000, 1_890_000_000)],
			json!({}), BTreeMap::new());
		let q = w.send_quote_routed(&req, Some(250_000), Some(asset), None).unwrap();
		assert_eq!(q["inputs"], json!(ids), "{}", q);
		let checkpoints: Vec<u64> = q["margins"]["checkpoints"].as_array().unwrap().iter().map(|m| m.as_str().unwrap().parse().unwrap()).collect();
		let reassignment: u64 = q["margins"]["reassignment"].as_str().unwrap().parse().unwrap();
		let fee: u64 = q["fee"].as_str().unwrap().parse().unwrap();
		assert!(checkpoints.len() == 2 && checkpoints.iter().all(|m| *m > 0), "{}", q);
		assert_eq!(fee, checkpoints.iter().sum::<u64>() + reassignment);
		assert_eq!(q["change"], json!((300_000 - 250_000 - fee).to_string()));
		let before = store_rows(&w);
		let inputs_now = format!("refused: the payment's inputs changed since it was shown: it is now {}; no payment is signed", q["inputs"]);
		for inputs in [json!([ids[1], ids[0]]), json!([ids[0]]), json!([ids[0], ids[1], ids[0]])] {
			let mut shown = q.clone();
			shown["inputs"] = inputs;
			refused(w.send_shown(&req, Some(250_000), Some(asset), None, Some(&shown), Some(fee)).unwrap_err(), inputs_now.clone());
		}
		refused(w.send_shown(&req, Some(250_000), Some(asset), None, Some(&q), Some(fee - 1)).unwrap_err(),
			format!("refused: the payment's fee is {} of asset {}, above the {} allowed; no payment is signed", fee, asset, fee - 1));
		assert_eq!(cosigned(&asked), 0);
		assert_eq!(store_rows(&w), before);
		let v = w.send_shown(&req, Some(250_000), Some(asset), None, Some(&q), Some(fee)).unwrap();
		assert_eq!((&v["inputs"], &v["margins"], &v["change"]), (&q["inputs"], &q["margins"], &q["change"]));
		assert_eq!(cosigned(&asked), 1);
		for l in &ids {
			assert_eq!(w.store.coin(l).unwrap().unwrap().state, "spent");
		}
		let _ = std::fs::remove_dir_all(&dir);

		// The coin less the fee: no change, the remainder the margin.
		let (mut w, asset, req, asked, ids, dir) = send_fixture_of("send-no-change", &[(200_000, 1_900_000_000)], json!({}), BTreeMap::new());
		let some: u64 = w.send_quote_routed(&req, Some(50_000), Some(asset), None).unwrap()["fee"].as_str().unwrap().parse().unwrap();
		let all = 200_000 - some;
		let q = w.send_quote_routed(&req, Some(all), Some(asset), None).unwrap();
		let fee: u64 = q["fee"].as_str().unwrap().parse().unwrap();
		assert_eq!((&q["change"], all + fee), (&Value::Null, 200_000), "{}", q);
		let before = store_rows(&w);
		let mut with_change = q.clone();
		with_change["change"] = json!("1");
		refused(w.send_shown(&req, Some(all), Some(asset), None, Some(&with_change), None).unwrap_err(),
			"refused: the payment's change changed since it was shown: it is now null; no payment is signed".into());
		refused(w.send_shown(&req, Some(all), Some(asset), None, None, Some(fee - 1)).unwrap_err(),
			format!("refused: the payment's fee is {} of asset {}, above the {} allowed; no payment is signed", fee, asset, fee - 1));
		assert_eq!(cosigned(&asked), 0);
		assert_eq!(store_rows(&w), before);
		let v = w.send_shown(&req, Some(all), Some(asset), None, Some(&q), Some(fee)).unwrap();
		assert_eq!((&v["inputs"], &v["margins"], &v["change"]), (&q["inputs"], &q["margins"], &Value::Null));
		assert_eq!(cosigned(&asked), 1);
		assert_eq!(w.store.coin(&ids[0]).unwrap().unwrap().state, "spent");
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A payment over a channel has no fee: within any bound, and held to a
	/// quote shown over a channel, not to one shown to a leaf.
	#[test]
	fn a_payment_over_a_channel_is_held_to_its_quote() {
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let q = channel_quote("ab", asset, 5_000);
		assert_eq!(q, json!({"route": "channel", "asset": asset.to_string(), "value": "5000", "fee": "0", "to": "ab"}));
		as_shown(&q, 0, Some(&q), Some(0)).unwrap();
		as_shown(&q, 0, None, None).unwrap();
		let mut leaf = q.clone();
		leaf["route"] = json!("leaf");
		leaf["fee"] = json!("120");
		assert_eq!(as_shown(&q, 0, Some(&leaf), None).unwrap_err().to_string(),
			"refused: the payment's route changed since it was shown: it is now \"channel\"; no payment is signed");
		let mut elsewhere = q.clone();
		elsewhere["to"] = json!("cd");
		assert_eq!(as_shown(&q, 0, Some(&elsewhere), Some(0)).unwrap_err().to_string(),
			"refused: the payment's to changed since it was shown: it is now \"ab\"; no payment is signed");
	}

	/// `swap_offer` and `trade_coins` (including shaping when an instant limit
	/// is set) pick a working coin of 312,500 instead of refusing on a newer
	/// 62,005 change coin whose margins exceed the wallet's 1% bound.
	#[test]
	fn swap_offer_and_trade_coins_use_working_coins_when_small_change_exceeds_margin_bound() {
		let _serial = super::super::chain::gap_serial();
		let now = 1_800_000_000u32;

		// Case 2a: swap_offer without instant limit when working coins have
		// < 7 days left (still above EXIT_DEADLINE) so fit_order falls through
		// to the multi-coin loop with newer 62,005 first.
		{
			let (mut w, _, asset, want_asset, ids, dir) = margin_bound_fixture(
				"margin-bound-swap-offer",
				&[
					(62_005, now + 20 * 86_400),
					(312_500, now + 5 * 86_400),
					(312_500, now + 5 * 86_400),
				],
				150,
				Some(5),
				None,
				25,
			);
			let small_id = ids[0].clone();
			for give in [11_000u64, 15_000] {
				let offer = w.swap_offer(asset, give, want_asset, give)
					.unwrap_or_else(|e| panic!("swap_offer({}) refused: {}", give, e));
				let ins: Vec<&str> = offer["details"]["inputs"].as_array().unwrap().iter()
					.map(|i| i["leaf_id"].as_str().unwrap()).collect();
				assert_eq!(ins.len(), 1, "swap_offer({}) should pick one working coin, got {:?}", give, ins);
				assert_ne!(ins[0], small_id, "must not spend 62,005 alone over bound");
			}
			let _ = std::fs::remove_dir_all(&dir);
		}

		// Case 2b: trade_coins with instant_limit set (shaping enabled) and no
		// depth_limit, where shape_inputs calls choose(..., fit = false) with
		// newer 62,005 ahead of older 312,500 working coins (both maker and taker).
		{
			let (w, info, asset, want_asset, ids, dir) = margin_bound_fixture(
				"margin-bound-swap-shape",
				&[
					(62_005, now + 25 * 86_400),
					(312_500, now + 20 * 86_400),
					(312_500, now + 20 * 86_400),
				],
				150,
				None,
				Some(1_000_000_000),
				25,
			);
			let small_id = ids[0].clone();
			let probe = |a: AssetId| ExplicitOutput::new(a, 1, leaf_probe());
			let others = vec![probe(want_asset), probe(asset), probe(want_asset)];
			for give in [11_000u64, 13_000, 15_000] {
				// Maker path (`pays_margin = true`, `other_inputs = 1`).
				let maker = w.trade_coins(&info, asset, give, &others, true, 1_000, 1, Reads::ALL)
					.unwrap_or_else(|e| panic!("maker trade_coins({}) refused: {}", give, e));
				let shaping = maker.shaping.expect("instant_limit shapes change");
				assert_eq!(shaping.inputs.len(), 1);
				assert_ne!(shaping.inputs[0].row.leaf_id, small_id);
				assert_eq!(shaping.inputs[0].coin.value, 312_500);

				// Taker path (`pays_margin = false`, `other_inputs = 0`).
				let taker = w.trade_coins(&info, asset, give, &others, false, 1_000, 0, Reads::ALL)
					.unwrap_or_else(|e| panic!("taker trade_coins({}) refused: {}", give, e));
				let tshape = taker.shaping.expect("instant_limit shapes taker change");
				assert_eq!(tshape.inputs.len(), 1);
				assert_ne!(tshape.inputs[0].row.leaf_id, small_id);
				assert_eq!(tshape.inputs[0].coin.value, 312_500);
			}
			let _ = std::fs::remove_dir_all(&dir);
		}
	}

	/// Edge cases for margin-bound coin selection:
	/// - only small coins (no valid combination) still refuse with the bound error;
	/// - single larger coin hitting `0 < change < min_leaf` combines `[small, large]`;
	/// - two coins that each fail 1% alone combine when together they pass 1%;
	/// - crumbs ahead of larger coin(s) succeed via single-coin or largest-first fallback,
	///   and `short()` matches what `choose_live` can actually pay;
	/// - asking above the largest in-bound subset reports `Error::Short` with the bound wording.
	#[test]
	fn choose_margin_bound_edge_cases() {
		let _serial = super::super::chain::gap_serial();

		// 1. Only small coins where NO combination satisfies 1% bound -> still refused.
		{
			let (mut w, _, asset, _, _, dir) = margin_bound_fixture(
				"margin-bound-only-small",
				&[(30_000, 1_900_000_000), (20_000, 1_850_000_000)],
				150,
				Some(5),
				None,
				25,
			);
			let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();
			let err = w.send_quote(&req, Some(10_000), Some(asset)).unwrap_err();
			let msg = err.to_string();
			assert!(matches!(err, Error::Refused(_)), "expected Error::Refused, got {:?}", err);
			assert!(msg.contains("asks margins of") && msg.contains("above the wallet's bound of"), "{}", msg);
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 2. Single larger coin hits `0 < change < min_leaf` while `[small, large]`
		//    satisfies both `change >= min_leaf` and 1% bound.
		{
			let (mut w, info, asset, _, _, dir) = margin_bound_fixture(
				"margin-bound-change-band",
				&[(30_000, 1_900_000_000), (100_000, 1_850_000_000)],
				150,
				Some(5),
				None,
				25,
			);
			let margins = Margins::of(&info, asset).unwrap();
			let spendable = w.spendable(asset, Spend::Pay).unwrap();
			let big = &spendable[1];
			let cp = w.checkpoint_margin(&big.coin, &margins).unwrap();
			let probe = ExplicitOutput::new(asset, 1, leaf_probe());
			let reass = w.reassignment_margin(&[&big.coin], &[probe.clone(), probe.clone()], &margins).unwrap();
			// Pick `paid` so `big` alone leaves change = 500 (strictly in (0, min_leaf=1000)).
			let paid = big.coin.value - cp - reass - 500;
			assert!(w.pays_alone(big, &margins, paid, &[probe], true, 1_000, 0, asset).unwrap().is_none(),
				"single larger coin must fail pays_alone due to 0 < change < min_leaf");
			let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();
			let q = w.send_quote(&req, Some(paid), Some(asset))
				.unwrap_or_else(|e| panic!("send_quote({}) refused: {}", paid, e));
			assert_eq!(q["inputs"].as_array().unwrap().len(), 2, "must combine [small, large]");
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 3. Two coins that each fail 1% alone (`60,000` each) combine to pass 1% (`120,000`).
		{
			let (mut w, _, asset, _, _, dir) = margin_bound_fixture(
				"margin-bound-pair-passes",
				&[(60_000, 1_900_000_000), (60_000, 1_850_000_000)],
				150,
				Some(5),
				None,
				25,
			);
			let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();
			let q = w.send_quote(&req, Some(10_000), Some(asset))
				.unwrap_or_else(|e| panic!("pair quote refused: {}", e));
			assert_eq!(q["inputs"].as_array().unwrap().len(), 2);
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 4. Many crumbs ahead of a single larger coin -> picks the single larger coin.
		{
			let mut coins = vec![(5_000, 1_900_000_000); 8];
			coins.push((200_000, 1_850_000_000));
			assert!(arca_covenant::transfer::MAX_INPUTS >= coins.len());
			let (mut w, _, asset, _, ids, dir) = margin_bound_fixture(
				"margin-bound-crumbs-one-big",
				&coins,
				150,
				Some(5),
				None,
				25,
			);
			let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();
			let q = w.send_quote(&req, Some(10_000), Some(asset))
				.unwrap_or_else(|e| panic!("crumbs quote refused: {}", e));
			let ins: Vec<&str> = q["inputs"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
			assert_eq!(ins, vec![ids[8].as_str()], "should pick the single 200,000 coin");
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 5. Many crumbs ahead of two 60,000 coins paying 70,000: no single coin
		//    covers 70,000 and every expiry-first prefix exceeds 1% due to 9-10
		//    inputs, while largest-first `[60,000, 60,000]` succeeds within 1%,
		//    and `short()` reports figures that all succeed.
		{
			let mut coins = vec![(5_000, 1_900_000_000); 8];
			coins.push((60_000, 1_850_000_000));
			coins.push((60_000, 1_850_000_000));
			assert!(arca_covenant::transfer::MAX_INPUTS >= coins.len());
			let (mut w, _, asset, _, ids, dir) = margin_bound_fixture(
				"margin-bound-crumbs-two-mid",
				&coins,
				150,
				Some(5),
				None,
				25,
			);
			let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();
			let q = w.send_quote(&req, Some(70_000), Some(asset))
				.unwrap_or_else(|e| panic!("largest-first fallback quote refused: {}", e));
			let ins: Vec<&str> = q["inputs"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
			assert_eq!(ins.len(), 2, "must pick the two 60,000 coins: {:?}", ins);
			assert!(ins.contains(&ids[8].as_str()) && ins.contains(&ids[9].as_str()));

			let err = w.send_quote(&req, Some(200_000), Some(asset)).unwrap_err();
			let (most, all) = match err {
				Error::Short { most, all: Some(all), .. } => (most, all),
				other => panic!("expected Error::Short, got {:?}", other),
			};
			assert!(most > 100_000 && all > most, "most={} all={}", most, all);
			for amount in [70_000u64, most - 1, most, all] {
				w.send_quote(&req, Some(amount), Some(asset))
					.unwrap_or_else(|e| panic!("send_quote({}) <= most ({}) refused: {}", amount, most, e));
			}
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 6. Asking above the largest in-bound subset (`[80,000]` is within 1%
		//    while `[20,000, 80,000]` fails 1%): returns Short with the bound
		//    wording (not the change-below-min-leaf wording), and `most`/`all` succeed.
		{
			let (mut w, _, asset, _, _, dir) = margin_bound_fixture(
				"margin-bound-partial-short",
				&[(20_000, 1_900_000_000), (80_000, 1_850_000_000)],
				150,
				Some(5),
				None,
				25,
			);
			let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();
			let err = w.send_quote(&req, Some(90_000), Some(asset)).unwrap_err();
			let (most, all, message) = match err {
				Error::Short { most, all: Some(all), message, .. } => (most, all, message),
				other => panic!("expected Error::Short, got {:?}", other),
			};
			assert!(message.contains("above the wallet's bound of"), "wrong refusal wording: {}", message);
			assert!(!message.contains("smallest leaf"), "must not blame smallest leaf: {}", message);
			for amount in [10_000u64, most, all] {
				w.send_quote(&req, Some(amount), Some(asset))
					.unwrap_or_else(|e| panic!("send_quote({}) refused: {}", amount, e));
			}
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 7. More than MAX_INPUTS coins: > cap triggers upfront largest-first sort
		//    so two older 60,000 coins behind MAX_INPUTS newer crumbs still pay 70,000
		//    within 1%, and short() figures all succeed.
		{
			let n_crumbs = arca_covenant::transfer::MAX_INPUTS;
			let mut coins = vec![(5_000, 1_900_000_000); n_crumbs];
			coins.push((60_000, 1_850_000_000));
			coins.push((60_000, 1_850_000_000));
			assert!(coins.len() > arca_covenant::transfer::MAX_INPUTS);
			let (mut w, _, asset, _, ids, dir) = margin_bound_fixture(
				"margin-bound-over-cap",
				&coins,
				150,
				Some(5),
				None,
				25,
			);
			let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();
			let q = w.send_quote(&req, Some(70_000), Some(asset))
				.unwrap_or_else(|e| panic!(">cap quote refused: {}", e));
			let ins: Vec<&str> = q["inputs"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
			assert_eq!(ins.len(), 2, "must pick the two 60,000 coins: {:?}", ins);
			assert!(ins.contains(&ids[n_crumbs].as_str()) && ins.contains(&ids[n_crumbs + 1].as_str()));

			let err = w.send_quote(&req, Some(250_000), Some(asset)).unwrap_err();
			let (most, all) = match err {
				Error::Short { most, all: Some(all), .. } => (most, all),
				other => panic!("expected Error::Short, got {:?}", other),
			};
			assert!(most > 100_000 && all > most, "most={} all={}", most, all);
			for amount in [70_000u64, most - 1, most, all] {
				w.send_quote(&req, Some(amount), Some(asset))
					.unwrap_or_else(|e| panic!("send_quote({}) <= most ({}) refused: {}", amount, most, e));
			}
			let _ = std::fs::remove_dir_all(&dir);
		}

		// 8. Earlier prefix covers `paid + margin` and sets `bound_refusal`, while
		//    appending a tiny trailing coin makes `0 < change < min_leaf` or even
		//    `kept < need` on the final `chosen` (still failing 1% bound):
		//    `covered` keeps the covered refusal path and `margins_within_bound`
		//    failure preserves the bound refusal wording over smallest-leaf.
		{
			// Probe checkpoint margin on a coin at floor 150, max_margin_multiple 25.
			let (w0, info0, asset0, _, _, dir0) = margin_bound_fixture(
				"margin-bound-covered-refusal-probe",
				&[(80_000, 1_900_000_000)],
				150,
				Some(5),
				None,
				25,
			);
			let m0 = Margins::of(&info0, asset0).unwrap();
			let sp0 = w0.spendable(asset0, Spend::Pay).unwrap();
			let cp = w0.checkpoint_margin(&sp0[0].coin, &m0).unwrap();
			let _ = std::fs::remove_dir_all(&dir0);

			// Trailing coin has checkpoint_value = 1, smaller than the extra
			// reassignment margin of a 3rd input, so net `kept - margin` drops.
			let (mut w, info, asset, _, _, dir) = margin_bound_fixture(
				"margin-bound-covered-refusal",
				&[(20_000, 1_900_000_000), (80_000, 1_850_000_000), (cp + 1, 1_820_000_000)],
				150,
				Some(5),
				None,
				25,
			);
			let margins = Margins::of(&info, asset).unwrap();
			let sp = w.spendable(asset, Spend::Pay).unwrap();
			let kept2 = (sp[0].coin.value - cp) + (sp[1].coin.value - cp);
			let probe = ExplicitOutput::new(asset, 1, leaf_probe());
			let reass2 = w.reassignment_margin(&[&sp[0].coin, &sp[1].coin], &[probe.clone(), probe.clone()], &margins).unwrap();
			let reass3 = w.reassignment_margin(&[&sp[0].coin, &sp[1].coin, &sp[2].coin], &[probe.clone(), probe], &margins).unwrap();
			assert!(reass3 > reass2 + 1, "3rd input margin must outweigh 1-atom checkpoint_value");

			let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();
			// Case 8a: prefix 2 has change == min_leaf (bound refusal); prefix 3 drops into 0 < change < min_leaf.
			let paid_sub_min = kept2 - reass2 - 1_000;
			let err = w.send_quote(&req, Some(paid_sub_min), Some(asset)).unwrap_err();
			match err {
				Error::Short { live: None, message, .. } => {
					assert!(message.contains("above the wallet's bound of"), "8a wrong wording: {}", message);
					assert!(!message.contains("smallest leaf"), "8a must not blame smallest leaf: {}", message);
				},
				other => panic!("8a expected Error::Short with live=None, got {:?}", other),
			}
			// Case 8b: prefix 2 has change == 0 (bound refusal); prefix 3 drops to kept < need (`covered` keeps covered path).
			let paid_exact = kept2 - reass2;
			let err = w.send_quote(&req, Some(paid_exact), Some(asset)).unwrap_err();
			match err {
				Error::Short { live: None, message, .. } => {
					assert!(message.contains("above the wallet's bound of"), "8b wrong wording: {}", message);
					assert!(!message.contains("smallest leaf"), "8b must not blame smallest leaf: {}", message);
				},
				other => panic!("8b expected Error::Short with live=None, got {:?}", other),
			}
			let _ = std::fs::remove_dir_all(&dir);
		}
	}

	/// When live coins cover `paid + margin` in raw value but every live prefix
	/// fails the 1% margin bound, `choose_live` checks `round_first` /
	/// `settle_first_of` before returning a bound-only refusal so arriving coins
	/// that cover the payment yield `Error::SettleFirst` for amounts both below
	/// and above the bound-failing live coin.
	#[test]
	fn send_quote_returns_settle_first_when_live_coin_fails_margin_bound_and_arriving_coin_covers() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, _, asset, _, ids, dir) = margin_bound_fixture(
			"margin-bound-settle-first",
			&[(30_000, 1_900_000_000), (2_000_000, 1_850_000_000)],
			150,
			Some(5),
			Some(1_000_000_000),
			25,
		);
		// Mark the 2,000,000 coin as arriving (pending finality).
		w.store.set_coin_state(&ids[1], "pending", "arriving").unwrap();
		let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();

		for amount in [10_000u64, 50_000] {
			let err = w.send_quote(&req, Some(amount), Some(asset)).unwrap_err();
			match err {
				Error::SettleFirst { coins, .. } => {
					assert!(coins.contains(&ids[1]), "amount {}: expected arriving coin in {:?}", amount, coins);
				},
				other => panic!("amount {}: expected Error::SettleFirst, got {:?}", amount, other),
			}
		}
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// arca #879: what a spend names as arriving "in a round of the wallet's
	/// own", and when, holds. The wallet holds one coin that pays now; 17
	/// coins held for a preimage another party holds (`receiving`, #876); two
	/// coins given up in a refresh a settle asked for, whose round the wallet
	/// refused (#868) and could not decline; and 40 received coins of the
	/// same asset given up in the refresh a settle asked for, which the
	/// wallet cuts into participations of 16, 16 and 8 coins.
	/// - Only the 40 are named, counted at what their refresh brings back
	///   (its fee taken), never the preimage's coins or the refused round's,
	///   and the time named is one round's, not one per participation.
	/// - A payment the 40 cover waits for them (`settle_first`); one only
	///   the others would cover is refused, never ticketed as waiting.
	/// - `settle_first` waits for the 40 and leaves the refused round's
	///   coins, saying why.
	/// - The 40 live again and to be given up: counted less the refresh
	///   fee each, in three participations, one round's time.
	#[test]
	fn arriving_counts_only_what_a_round_makes_the_wallets_and_names_one_rounds_time() {
		let _serial = super::super::chain::gap_serial();
		const EXPIRY: u32 = 1_900_000_000;
		let mut coins = vec![(1_000_000u64, EXPIRY)];
		coins.extend(std::iter::repeat_n((9_000_000u64, EXPIRY), 17));
		coins.extend(std::iter::repeat_n((50_000_000u64, EXPIRY), 2));
		coins.extend((0..40u64).map(|k| (2_000_000 + k * 1_000, EXPIRY)));
		// The testnet's timings: a round a minute, blocks a minute apart,
		// rounds held ten minutes for their forfeits; a refresh fee of 0.2 %
		// and 1,000 atoms a coin.
		let extra = json!({"fees": {"refresh_ppm": 2_000, "refresh_base": "1000"},
			"fills": {"round_interval_seconds": 60, "block_seconds": 60, "forfeit_window_seconds": 600},
			"batches": {"no_sweep": true}});
		let (mut w, info, asset, _, ids, dir) = margin_bound_fixture_with("arriving-879", &coins, 150, None, None, 25, extra);
		let receiving: Vec<String> = ids[1..18].to_vec();
		let refused: Vec<String> = ids[18..20].to_vec();
		let received: Vec<String> = ids[20..60].to_vec();
		let value_of: BTreeMap<String, u64> = ids.iter().map(|l| (l.clone(), w.store.coin(l).unwrap().unwrap().value)).collect();
		// The fee the operator's schedule asks for each, as a refresh of them
		// all quotes it: what `settle_first` would give them up for.
		let q = w.refresh_quote(&received, None).unwrap();
		let fee_of: BTreeMap<String, u64> = q.coins().iter()
			.map(|c| (c["leaf_id"].as_str().unwrap().to_string(), c["fee"].as_str().unwrap().parse::<u64>().unwrap())).collect();
		assert_eq!(fee_of.len(), 40);
		assert!(fee_of.values().all(|f| *f > 1_000), "every coin pays the base and its share: {:?}", fee_of);
		let gross: u64 = received.iter().map(|l| value_of[l]).sum();
		let fees: u64 = received.iter().map(|l| fee_of[l]).sum();
		let net = gross - fees;
		// One round, not yet built, as a spend waits for it.
		let one = w.final_within(&info, None).unwrap();
		assert_eq!((one.most, one.usual), (900, 360), "a round, its forfeits' window, two blocks and the release");

		// Held for a preimage another party holds (#876).
		for l in &receiving {
			w.store.set_coin_state(l, "receiving", "the leaf received over Lightning under a hash this wallet did not make: held for \
				its preimage").unwrap();
		}
		// A refresh of the wallet's own waiting for a round: its coins given
		// up, its one new leaf the coins less their fee.
		let give_up = |w: &Wallet, pid: &str, coins: &[String]| -> u64 {
			let fee: u64 = coins.iter().map(|l| fee_of.get(l).copied().unwrap_or(1_000)).sum();
			let back = coins.iter().map(|l| value_of[l]).sum::<u64>() - fee;
			let body = json!({"inputs": coins.iter().map(|l| json!({"leaf_id": l})).collect::<Vec<_>>(),
				"outputs": [{"leaf": {"asset": asset.to_string(), "value": back.to_string()}}],
				"fees": [{"asset": asset.to_string(), "amount": fee.to_string()}]});
			w.store.put_participation(pid, &body.to_string(), &json!(coins).to_string(), "[]").unwrap();
			w.store.set_participation(pid, "pending", None, None).unwrap();
			for l in coins {
				w.store.set_coin_state(l, "given", &format!("participation {}", pid)).unwrap();
			}
			back
		};
		// The refresh whose round the wallet refused in its forfeit step, by
		// an operator that takes no decline: its coins stay given.
		let refused_pid = hex(&[0x86; 32]);
		let refused_round = hex(&[0x68; 32]);
		give_up(&w, &refused_pid, &refused);
		let r = w.refused_round(&refused_pid, &json!({"state": "issued", "round": {"txid": refused_round}}), &refused,
			Error::Refused("the new leaf fails the wallet's checks: level 0 holds a reserve of 592; the wallet requires 596 at least".into()))
			.unwrap();
		assert!(r.get("declined").is_none(), "nothing declined: {}", r);
		// The 40 received coins, given up in the participations a refresh of
		// them makes: 16, 16 and 8 coins.
		let parts: Vec<Vec<String>> = received.chunks(super::super::round::MAX_GIVEN).map(|c| c.to_vec()).collect();
		assert_eq!(parts.iter().map(Vec::len).collect::<Vec<_>>(), vec![16, 16, 8]);
		let pids: Vec<String> = (0..parts.len()).map(|k| hex(&[0x40 + k as u8; 32])).collect();
		let back: u64 = parts.iter().zip(&pids).map(|(c, p)| give_up(&w, p, c)).sum();
		assert_eq!(back, net);
		// A settle asked for them all, as the wallet's upkeep does.
		w.keep_settling(&[received.clone(), refused.clone()].concat()).unwrap();
		assert_eq!(w.in_refused_rounds().unwrap().keys().cloned().collect::<Vec<_>>(), {
			let mut r = refused.clone();
			r.sort();
			r
		});

		// Only the 40 are named.
		let held = w.round_first(&info, asset, Spend::Pay, None, Reads::ALL).unwrap();
		let named: BTreeSet<String> = held.iter().map(|(l, ..)| l.clone()).collect();
		assert_eq!(named, received.iter().cloned().collect::<BTreeSet<_>>(), "neither the preimage's coins nor the refused round's");
		let live = 1_000_000;
		// What the 40 bring back, and no more, covers a spend; the time named
		// is one round's.
		match w.settle_first_of(asset, live, live + net, held.clone()) {
			Some(Error::SettleFirst { coins, wait, message, .. }) => {
				assert_eq!(coins.iter().cloned().collect::<BTreeSet<_>>(), named);
				assert_eq!(wait, Some((one.most, one.usual, "round")), "{}", message);
				assert!(message.contains(&format!("{} more are given up in a round of the wallet's own that settles it", net)), "{}", message);
				assert!(message.contains("usually within 360 s and at most 900 s"), "{}", message);
			},
			other => panic!("expected settle_first, got {:?}", other),
		}
		assert!(w.settle_first_of(asset, live, live + net + 1, held.clone()).is_none(), "their refresh's fee is not counted as arriving");
		assert!(w.settle_first_of(asset, live, live + gross, held).is_none(), "their value before the fee is not what arrives");
		assert_eq!(w.settle_wait(&received), Some((one.most, one.usual, "round")), "three participations take one round");

		// A payment of the asset: one the 40 cover waits for them; one only the
		// refused round's coins or the preimage's would cover is refused.
		let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();
		match w.send_quote(&req, Some(net / 2), Some(asset)).unwrap_err() {
			Error::SettleFirst { coins, wait, .. } => {
				assert_eq!(coins.iter().cloned().collect::<BTreeSet<_>>(), named);
				assert_eq!(wait, Some((one.most, one.usual, "round")));
			},
			other => panic!("expected settle_first, got {:?}", other),
		}
		for amount in [net + live, net + 50_000_000, net + 100_000_000] {
			let err = w.send_quote(&req, Some(amount), Some(asset)).unwrap_err();
			assert!(!matches!(err, Error::SettleFirst { .. }), "{}: waits for money that does not come: {:?}", amount, err);
		}

		// `settle_first` waits for the 40, one round, and leaves the refused
		// round's coins, saying why; the preimage's are not its to name.
		let s = w.settle_first(&[], Some(asset), None).unwrap();
		let waiting: BTreeSet<String> = s["waiting"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
		assert_eq!(waiting, named, "{}", s);
		assert!(s["settling"].as_array().unwrap().is_empty(), "{}", s);
		let left: BTreeMap<String, String> = s["left"].as_array().unwrap().iter()
			.map(|v| (v["leaf_id"].as_str().unwrap().to_string(), v["why"].as_str().unwrap().to_string())).collect();
		assert_eq!(left.keys().cloned().collect::<BTreeSet<_>>(), refused.iter().cloned().collect::<BTreeSet<_>>(), "{}", s);
		assert!(left.values().all(|why| why.contains(&refused_round) && why.contains("the wallet refused")), "{:?}", left);
		assert_eq!((s["ready"].clone(), s["final_in_seconds"].clone(), s["usual_in_seconds"].clone(), s["waiting_for"].clone()),
			(json!(false), json!(one.most), json!(one.usual), json!("round")), "{}", s);

		// The 40 live again (their refreshes taken back) and to be given up:
		// each counted less the fee a refresh of them all asks, in three
		// participations a round takes together.
		for (p, c) in pids.iter().zip(&parts) {
			w.store.set_participation(p, "void", None, None).unwrap();
			for l in c {
				w.store.set_coin_state(l, "live", "").unwrap();
			}
		}
		let to_give: Vec<(String, u64, &'static str)> = received.iter().map(|l| (l.clone(), value_of[l], "arriving")).collect();
		match w.settle_first_of(asset, live, live + net, to_give.clone()) {
			Some(Error::SettleFirst { coins, wait, message, .. }) => {
				assert_eq!(coins.iter().cloned().collect::<BTreeSet<_>>(), named);
				assert_eq!(wait, Some((one.most, one.usual, "round")), "{}", message);
				assert!(message.contains(&format!("{} more are arriving (the 40 a refresh gives up go in 3 participations of at most 16 \
					coins each, which the operator's next round takes together)", net)), "{}", message);
			},
			other => panic!("expected settle_first, got {:?}", other),
		}
		assert!(w.settle_first_of(asset, live, live + net + 1, to_give).is_none(), "the refresh fee does not arrive");

		// Once the wallet completes a round of the refused refresh, its coins
		// are no longer held as refused (the mark is read only while open).
		w.store.set_participation(&refused_pid, "forfeiting", None, Some(&refused_round)).unwrap();
		assert!(w.in_refused_rounds().unwrap().is_empty());
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// arca #879: how many live coins a refresh gives up is counted from the
	/// live coins [`Wallet::arriving_of`] keeps, never by taking from them
	/// the coins it drops of a participation that brings nothing back (an
	/// offboard's, which leave the Arca). With no live coin and one such
	/// coin, nothing is named, the count is 0, and nothing panics; with 17
	/// live coins and two such coins, the 17 are counted, in two
	/// participations, as the refusal says.
	#[test]
	fn arriving_counts_the_live_coins_given_up_apart_from_coins_that_come_back_as_nothing() {
		let _serial = super::super::chain::gap_serial();
		const EXPIRY: u32 = 1_900_000_000;
		let mut coins = vec![(3_000_000u64, EXPIRY), (4_000_000u64, EXPIRY)];
		coins.extend((0..17u64).map(|k| (2_000_000 + k * 1_000, EXPIRY)));
		let extra = json!({"fees": {"refresh_ppm": 2_000, "refresh_base": "1000"}});
		let (w, _info, asset, _, ids, dir) = margin_bound_fixture_with("arriving-giving-879", &coins, 150, None, None, 25, extra);
		let offboarded: Vec<String> = ids[0..2].to_vec();
		let live: Vec<String> = ids[2..19].to_vec();
		// Both given up in an offboard of the wallet's own that waits for a
		// round: it wants an output on the chain, no coin back.
		let pid = hex(&[0x0f; 32]);
		let body = json!({"inputs": offboarded.iter().map(|l| json!({"leaf_id": l})).collect::<Vec<_>>(),
			"outputs": [{"offboard": {"asset": asset.to_string(), "value": "6990000"}}]});
		w.store.put_participation(&pid, &body.to_string(), &json!(offboarded).to_string(), "[]").unwrap();
		w.store.set_participation(&pid, "pending", None, None).unwrap();
		for l in &offboarded {
			w.store.set_coin_state(l, "given", &format!("participation {}", pid)).unwrap();
		}
		let value = |l: &String| w.store.coin(l).unwrap().unwrap().value;
		let given: Vec<(String, u64, &'static str)> = offboarded.iter()
			.map(|l| (l.clone(), value(l), "given up in a round of the wallet's own that settles it")).collect();

		// No live coin, one coin of the offboard: nothing arrives, none given.
		let (out, giving) = w.arriving_of(asset, given[..1].to_vec()).unwrap();
		assert!(out.is_empty(), "{:?}", out);
		assert_eq!(giving, 0);
		assert!(w.settle_first_of(asset, 0, 1, given[..1].to_vec()).is_none());

		// 17 live coins and both coins of the offboard: the 17, each less its
		// refresh fee, in two participations.
		let mut held: Vec<(String, u64, &'static str)> = live.iter().map(|l| (l.clone(), value(l), "arriving")).collect();
		held.extend(given);
		let (out, giving) = w.arriving_of(asset, held.clone()).unwrap();
		assert_eq!(giving, 17);
		assert_eq!(out.iter().map(|(l, ..)| l.clone()).collect::<BTreeSet<_>>(), live.iter().cloned().collect::<BTreeSet<_>>());
		assert!(out.iter().all(|(l, v, _)| *v < value(l)), "each less its refresh fee: {:?}", out);
		match w.settle_first_of(asset, 0, 1, held) {
			Some(Error::SettleFirst { coins, message, .. }) => {
				assert_eq!(coins.iter().cloned().collect::<BTreeSet<_>>(), live.iter().cloned().collect::<BTreeSet<_>>());
				assert!(message.contains("(the 17 a refresh gives up go in 2 participations of at most 16 coins each"), "{}", message);
			},
			other => panic!("expected settle_first, got {:?}", other),
		}
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Payment amounts near `u64::MAX` where `paid + margin` overflows are
	/// refused cleanly without wrap-around or panic.
	#[test]
	fn choose_refuses_payment_amount_overflow_without_panic_or_wrap() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, info, asset, _, _, dir) = margin_bound_fixture(
			"margin-bound-u64-overflow",
			&[(2_000_000, 1_900_000_000)],
			150,
			Some(5),
			None,
			25,
		);
		let margins = Margins::of(&info, asset).unwrap();
		let spendable = w.spendable(asset, Spend::Pay).unwrap();
		let probe = ExplicitOutput::new(asset, 1, leaf_probe());
		let margin = w.reassignment_margin(&[&spendable[0].coin], &[probe.clone(), probe.clone()], &margins).unwrap();
		assert!(margin > 0);

		let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();
		for amount in [u64::MAX, u64::MAX - margin + 1] {
			let err = w.send_quote(&req, Some(amount), Some(asset)).unwrap_err();
			assert!(matches!(err, Error::Refused(_)), "amount {}: expected Error::Refused, got {:?}", amount, err);
			let direct = w.select_in_order(&spendable, 16, asset, amount, &[probe.clone()], true, 1_000, 0, &margins);
			assert!(matches!(direct, Err(Error::Refused(_))), "direct select_in_order({}): expected Error::Refused", amount);
		}
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// With `max_margin_multiple = 1`, `select_in_order` never returns an exact
	/// `change == 0` choice whose `with_change` margin exceeds the operator's
	/// no-change maximum, and `short()` never advertises `all` for it while
	/// still advertising `most` (which has a change output).
	#[test]
	fn select_in_order_and_short_enforce_no_change_max_margin_multiple() {
		let _serial = super::super::chain::gap_serial();

		// Single coin: exact `change == 0` with `with_change > exact` must not be
		// returned or advertised in `short().all`, while `most` still pays.
		{
			let (mut w, info, asset, _, _, dir) = margin_bound_fixture(
				"margin-bound-max-mult-1-single",
				&[(100_000, 1_900_000_000)],
				150,
				Some(5),
				None,
				1,
			);
			let margins = Margins::of(&info, asset).unwrap();
			let spendable = w.spendable(asset, Spend::Pay).unwrap();
			let coin = &spendable[0].coin;
			let cp = w.checkpoint_margin(coin, &margins).unwrap();
			let kept = coin.value - cp;
			let probe = ExplicitOutput::new(asset, 1, leaf_probe());
			let exact = w.reassignment_margin(&[coin], &[probe.clone()], &margins).unwrap();
			let with_change = w.reassignment_margin(&[coin], &[probe.clone(), probe.clone()], &margins).unwrap();
			assert!(with_change > exact, "with_change ({}) must exceed exact ({})", with_change, exact);

			let exact_paid = kept - with_change;
			let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();

			// Exact zero-change amount must be refused (not returned with margin > exact).
			let err = w.send_quote(&req, Some(exact_paid), Some(asset)).unwrap_err();
			match err {
				Error::Short { most, all, .. } => {
					assert_eq!(all, None, "must not advertise invalid no-change exact all");
					assert_eq!(most, exact_paid - 1_000);
					w.send_quote(&req, Some(most), Some(asset))
						.unwrap_or_else(|e| panic!("send_quote(most={}) refused: {}", most, e));
				},
				other => panic!("expected Error::Short with all=None, got {:?}", other),
			}

			// Over-balance quote must also withhold `all` and advertise valid `most`.
			let over = w.send_quote(&req, Some(200_000), Some(asset)).unwrap_err();
			match over {
				Error::Short { most, all, .. } => {
					assert_eq!(all, None, "short() must not advertise invalid exact all");
					assert_eq!(most, exact_paid - 1_000);
					let q = w.send_quote(&req, Some(most), Some(asset))
						.unwrap_or_else(|e| panic!("send_quote(most={}) refused: {}", most, e));
					assert_eq!(q["change"].as_str(), Some("1000"));
				},
				other => panic!("expected Error::Short with all=None, got {:?}", other),
			}
			let _ = std::fs::remove_dir_all(&dir);
		}

		// Two coins: when coin 0 hits invalid `change == 0`, selection continues to
		// include coin 1 so the transfer carries a valid change output.
		{
			let (mut w, info, asset, _, _, dir) = margin_bound_fixture(
				"margin-bound-max-mult-1-two",
				&[(100_000, 1_900_000_000), (100_000, 1_850_000_000)],
				150,
				Some(5),
				None,
				1,
			);
			let margins = Margins::of(&info, asset).unwrap();
			let spendable = w.spendable(asset, Spend::Pay).unwrap();
			let coin = &spendable[0].coin;
			let cp = w.checkpoint_margin(coin, &margins).unwrap();
			let probe = ExplicitOutput::new(asset, 1, leaf_probe());
			let with_change = w.reassignment_margin(&[coin], &[probe.clone(), probe.clone()], &margins).unwrap();
			let exact_paid = coin.value - cp - with_change;
			let req = w.receive(Some(asset), None).unwrap()["request"].as_str().unwrap().to_string();

			let q = w.send_quote(&req, Some(exact_paid), Some(asset))
				.unwrap_or_else(|e| panic!("two-coin quote refused: {}", e));
			assert_eq!(q["inputs"].as_array().unwrap().len(), 2, "must add second coin for change output");
			assert!(q["change"].as_str().is_some(), "must have a change output");
			let _ = std::fs::remove_dir_all(&dir);
		}
	}

	/// Builds a validated coin of `asset` holding `value` at exact reassignment
	/// depth `depth` (0 = board, `k` = `k` chained out-of-round transfers),
	/// returning `(record, valid_coin, base_board_tx, owner_nonce)`.
	pub(crate) fn make_coin_at_depth(
		keys: &super::super::keys::Keys,
		op_key: &elements::secp256k1_zkp::Keypair,
		genesis: elements::BlockHash,
		asset: AssetId,
		value: u64,
		depth: usize,
		seed: u8,
	) -> (CoinRecord, ValidCoin, elements::Transaction, [u8; 32]) {
		make_coin_at_depth_from(keys, keys, op_key, genesis, asset, value, depth, seed)
	}

	/// [`make_coin_at_depth`], the board it starts from `sender`'s: with a
	/// depth of at least 1, a coin `keys` received from another wallet.
	#[allow(clippy::too_many_arguments)]
	pub(crate) fn make_coin_at_depth_from(
		sender: &super::super::keys::Keys,
		keys: &super::super::keys::Keys,
		op_key: &elements::secp256k1_zkp::Keypair,
		genesis: elements::BlockHash,
		asset: AssetId,
		value: u64,
		depth: usize,
		seed: u8,
	) -> (CoinRecord, ValidCoin, elements::Transaction, [u8; 32]) {
		let op = op_key.x_only_public_key().0;
		let chain = arca_covenant::Chain::new(genesis);
		let policy = WalletPolicy::new(chain, op, arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap());
		let mut nonce = [seed; 32];
		let op_nonce = [seed.wrapping_add(1); 32];
		let owner = sender.leaf_xonly(&nonce).unwrap();
		let board = arca_covenant::BoardRecord {
			template: arca_covenant::Template::Board1,
			owner, owner_nonce: nonce, operator_nonce: op_nonce,
			exit_delay: RelativeTime::from_units(254).unwrap(),
			asset, value: value + (depth as u64) * 2_000, chain, operator: op, landing: None,
		};
		let board_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
			output: vec![board.output().txout()],
		};
		let mut rec = CoinRecord::Board(board);
		let mut valid = rec.resolve(std::slice::from_ref(&board_tx), &policy).unwrap();
		for step in 0..depth {
			let next_nonce = [seed.wrapping_add((step + 2) as u8); 32];
			let next_owner = keys.leaf_xonly(&next_nonce).unwrap();
			let next_val = value + ((depth - 1 - step) as u64) * 2_000;
			let next_leaf = NewLeaf { lock_landing: None,
				lock: None, v2: false, owner: next_owner, owner_nonce: next_nonce,
				creator_nonce: [seed.wrapping_add((step + 33) as u8); 32],
				exit_delay: RelativeTime::from_units(254).unwrap(), htlc: None, landing: None,
			};
			let spk = next_leaf.policy(op, chain).script_pubkey();
			let cp_val = valid.value - 1_000;
			let explicit = vec![ExplicitOutput::new(asset, next_val, spk)];
			let plan = TransferPlan {
				locks: vec![None],
				checkpoint_exit: false,
				inputs: vec![(valid.clone(), cp_val)],
				outputs: explicit.clone(),
			};
			let owner_key = if step == 0 { sender } else { keys }.leaf(&nonce).unwrap();
			let owner_cp = sign(&owner_key, &plan.checkpoint_message(0).unwrap().digest);
			let owner_re = sign(&owner_key, &plan.reassignment_message(0).unwrap().digest);
			let op_cp = sign(op_key, &plan.checkpoint_message(0).unwrap().digest);
			let op_re = sign(op_key, &plan.reassignment_message(0).unwrap().digest);
			rec = CoinRecord::Transfer(Box::new(arca_covenant::Transfer {
				inputs: vec![arca_covenant::TransferInput {
					coin: rec,
					checkpoint_value: cp_val,
					checkpoint: Pair { operator: op_cp, owner: owner_cp },
					reassignment: Pair { operator: op_re, owner: owner_re },
					exit: false,
					lock: None,
				}],
				outputs: explicit,
				index: 0,
				leaf: next_leaf,
			}));
			valid = rec.resolve(std::slice::from_ref(&board_tx), &policy).unwrap();
			nonce = next_nonce;
		}
		assert_eq!(valid.hops, depth);
		assert_eq!(valid.value, value);
		(rec, valid, board_tx, nonce)
	}

	/// Builds an encoded `arca-offer:...` string from a single maker coin.
	#[allow(clippy::too_many_arguments)]
	fn make_mock_swap_offer(
		w: &Wallet,
		maker_keys: &super::super::keys::Keys,
		maker_rec: &CoinRecord,
		maker_valid: &ValidCoin,
		give: u64,
		want_asset: AssetId,
		want: u64,
		margin: u64,
	) -> String {
		let cp_val = give + margin;
		assert!(cp_val <= maker_valid.value, "maker coin must cover give + margin");
		let want_nonce = [0x61; 32];
		let want_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: maker_keys.leaf_xonly(&want_nonce).unwrap(),
			owner_nonce: want_nonce,
			creator_nonce: [0x62; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(), htlc: None, landing: None,
		};
		let maker_mb = maker_keys.mailbox().unwrap().x_only_public_key().0;
		let wanted = Out { payer_mailbox: None, asset: want_asset, value: want, leaf: want_leaf, mailbox: maker_mb, until: None };
		let offer = json!({
			"kind": OFFER_KIND.name,
			"genesis_hash": w.genesis.genesis_hash().to_string(),
			"operator": w.operator.to_string(),
			"give": {"asset": maker_valid.asset.to_string(), "value": give.to_string()},
			"want": {"asset": want_asset.to_string(), "value": want.to_string()},
			"margin": margin.to_string(),
			"inputs": [{
				"leaf_id": maker_valid.id.to_string(),
				"record": hex(&maker_rec.to_bytes().unwrap()),
				"checkpoint_value": cp_val.to_string(),
			}],
			"outputs": [wanted.for_wallet()],
			"reads": arca_covenant::RECORD_FORMATS,
		});
		encode(&w.spelling.offer, &offer)
	}

	/// `swap_read` and `swap_accept` refuse an offer whose maker coin is already
	/// at `depth_limit` before choosing taker coins, withdrawing pending
	/// refreshes, or signing anything — even when the taker has no shallow coin
	/// of its own (never returning `SettleFirst` for the maker's coin).
	#[test]
	fn swap_read_and_accept_refuse_maker_coin_at_depth_limit_before_signing() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[11; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let taker_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let maker_mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";
		let taker_keys = super::super::keys::Keys::new(taker_mnemonic, 0, 1).unwrap();
		let maker_keys = super::super::keys::Keys::new(maker_mnemonic, 0, 1).unwrap();
		let asset_x = AssetId::from_slice(&[19; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[20; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let (maker_rec, maker_valid, maker_tx, _) = make_coin_at_depth(&maker_keys, &op_key, genesis, asset_x, 200_000, 5, 0x10);
		let (taker_shallow_rec, taker_shallow_valid, taker_shallow_tx, taker_shallow_nonce) =
			make_coin_at_depth(&taker_keys, &op_key, genesis, asset_y, 200_000, 0, 0x40);
		let (taker_deep_rec, taker_deep_valid, taker_deep_tx, taker_deep_nonce) =
			make_coin_at_depth(&taker_keys, &op_key, genesis, asset_y, 200_000, 5, 0x70);
		let (taker_given_rec, taker_given_valid, taker_given_tx, taker_given_nonce) =
			make_coin_at_depth(&taker_keys, &op_key, genesis, asset_y, 200_000, 0, 0xa0);

		let (node, _) = mock_pay_node(
			vec![maker_tx.clone(), taker_shallow_tx.clone(), taker_deep_tx.clone(), taker_given_tx.clone()],
			Some((asset_x, 100_000_000)),
		);
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [
				{"asset": asset_x.to_string(), "min_leaf": "1000"},
				{"asset": asset_y.to_string(), "min_leaf": "1000"},
			],
			"fees": {
				"floors": [
					{"asset": asset_x.to_string(), "floor_per_kvb": "1000"},
					{"asset": asset_y.to_string(), "floor_per_kvb": "1000"},
				],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"participations": {"withdraw": true},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let withdraw_calls = Arc::new(AtomicUsize::new(0));
		let withdraw_bg = withdraw_calls.clone();
		let info_bg = info.clone();
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/withdraw_participation") {
					withdraw_bg.fetch_add(1, Ordering::SeqCst);
					("200 OK", json!({"state": "void", "inputs": []}).to_string())
				} else if first.contains("/v1/participation_status") {
					("200 OK", json!({"state": "pending", "attempt": 0}).to_string())
				} else {
					("200 OK", json!({}).to_string())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-maker-depth", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), taker_mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let put = |store: &super::super::store::Store, rec: &CoinRecord, valid: &ValidCoin, tx: &elements::Transaction,
			nonce: [u8; 32], kind: &str, state: &str, note: &str|
		{
			let id = valid.id.to_string();
			let owner = taker_keys.leaf_xonly(&nonce).unwrap();
			store.put_nonce(&nonce, &owner.serialize(), kind).unwrap();
			store.use_nonce(&nonce, &id).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: nonce, kind: kind.into(), asset: valid.asset.to_string(),
				value: valid.value, record: rec.to_bytes().unwrap(), salt: valid.leaf.salt,
				state: state.into(), note: note.into(), expiry: u32::MAX,
				bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		};
		// Case A: taker has a shallow live coin.
		put(&store, &taker_shallow_rec, &taker_shallow_valid, &taker_shallow_tx, taker_shallow_nonce, "board", "live", "");
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let offer_text = make_mock_swap_offer(&w, &maker_keys, &maker_rec, &maker_valid, 100_000, asset_y, 100_000, 10_000);
		let read_err = w.swap_read(&offer_text, false).unwrap_err();
		assert!(matches!(read_err, Error::Refused(_)), "expected Refused, got {:?}", read_err);
		assert!(read_err.to_string().contains("fresh offer"), "{}", read_err);
		assert!(read_err.to_string().contains("at or past the operator's depth limit"), "{}", read_err);
		let accept_err = w.swap_accept(&offer_text, false).unwrap_err();
		assert!(matches!(accept_err, Error::Refused(_)), "expected Refused, got {:?}", accept_err);
		assert!(accept_err.to_string().contains("fresh offer"), "{}", accept_err);
		assert!(w.store.coins_in("offered").unwrap().is_empty());
		assert!(w.store.swaps().unwrap().is_empty());

		// Case B: taker has ONLY a deep coin at depth_limit plus a coin in a
		// pending refresh. swap_read and swap_accept must STILL refuse the
		// maker's offer with Refused (never SettleFirst, and never withdrawing
		// the taker's pending refresh!).
		w.store.set_coin_state(&taker_shallow_valid.id.to_string(), "spent", "done").unwrap();
		put(&w.store, &taker_deep_rec, &taker_deep_valid, &taker_deep_tx, taker_deep_nonce, "transfer", "live", "");
		let pid = hex(&[0x33; 32]);
		let given_id = taker_given_valid.id.to_string();
		put(&w.store, &taker_given_rec, &taker_given_valid, &taker_given_tx, taker_given_nonce, "board", "given",
			&format!("participation {}", pid));
		w.store.put_participation(
			&pid,
			&json!({"inputs": [{"leaf_id": given_id}], "outputs": [{"leaf": {}}]}).to_string(),
			&json!([given_id]).to_string(),
			"[]",
		).unwrap();
		w.store.set_participation(&pid, "pending", None, None).unwrap();

		let read_err_b = w.swap_read(&offer_text, false).unwrap_err();
		assert!(matches!(read_err_b, Error::Refused(_)), "must refuse maker's offer, not SettleFirst: {:?}", read_err_b);
		assert!(read_err_b.to_string().contains("fresh offer"), "{}", read_err_b);
		let accept_err_b = w.swap_accept(&offer_text, false).unwrap_err();
		assert!(matches!(accept_err_b, Error::Refused(_)), "must refuse maker's offer, not SettleFirst: {:?}", accept_err_b);
		assert!(accept_err_b.to_string().contains("fresh offer"), "{}", accept_err_b);
		assert_eq!(withdraw_calls.load(Ordering::SeqCst), 0, "must not withdraw taker's pending refresh for a dead offer");
		assert!(w.store.coins_in("offered").unwrap().is_empty());
		assert!(w.store.swaps().unwrap().is_empty());

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `swap_read`, `swap_accept` (auto-selected and `paying_from`), and
	/// `swap_offer` refuse when the wallet's only coins are at `depth_limit`,
	/// leaving zero coins `offered` and zero swaps stored.
	#[test]
	fn swap_read_and_accept_with_taker_coin_at_depth_limit_do_not_sign() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[12; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let taker_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let maker_mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";
		let taker_keys = super::super::keys::Keys::new(taker_mnemonic, 0, 1).unwrap();
		let maker_keys = super::super::keys::Keys::new(maker_mnemonic, 0, 1).unwrap();
		let asset_x = AssetId::from_slice(&[21; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[22; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let (maker_rec, maker_valid, maker_tx, _) = make_coin_at_depth(&maker_keys, &op_key, genesis, asset_x, 200_000, 0, 0x15);
		let (taker_deep_rec, taker_deep_valid, taker_deep_tx, taker_deep_nonce) =
			make_coin_at_depth(&taker_keys, &op_key, genesis, asset_y, 200_000, 5, 0x45);
		let (node, _) = mock_pay_node(vec![maker_tx, taker_deep_tx.clone()], Some((asset_x, 100_000_000)));
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [
				{"asset": asset_x.to_string(), "min_leaf": "1000"},
				{"asset": asset_y.to_string(), "min_leaf": "1000"},
			],
			"fees": {
				"floors": [
					{"asset": asset_x.to_string(), "floor_per_kvb": "1000"},
					{"asset": asset_y.to_string(), "floor_per_kvb": "1000"},
				],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let info_bg = info.clone();
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let body = if first.contains("/v1/info") { info_bg.to_string() } else { "{}".into() };
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-taker-depth", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), taker_mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let deep_id = taker_deep_valid.id.to_string();
		let owner = taker_keys.leaf_xonly(&taker_deep_nonce).unwrap();
		store.put_nonce(&taker_deep_nonce, &owner.serialize(), "transfer").unwrap();
		store.use_nonce(&taker_deep_nonce, &deep_id).unwrap();
		store.put_coin(&CoinRow {
			leaf_id: deep_id.clone(), owner_nonce: taker_deep_nonce, kind: "transfer".into(),
			asset: asset_y.to_string(), value: taker_deep_valid.value,
			record: taker_deep_rec.to_bytes().unwrap(), salt: taker_deep_valid.leaf.salt,
			state: "live".into(), note: String::new(), expiry: u32::MAX,
			bases: vec![taker_deep_tx.txid().to_string()], spent_by: None,
		}).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let offer_text = make_mock_swap_offer(&w, &maker_keys, &maker_rec, &maker_valid, 100_000, asset_y, 100_000, 10_000);

		let read_err = w.swap_read(&offer_text, false).unwrap_err();
		assert!(matches!(read_err, Error::SettleFirst { .. }), "expected SettleFirst, got {:?}", read_err);
		let accept_err = w.swap_accept(&offer_text, false).unwrap_err();
		assert!(matches!(accept_err, Error::SettleFirst { .. }), "expected SettleFirst, got {:?}", accept_err);

		// Explicitly naming the depth-limit coin via paying_from is also refused.
		let named_err = w.paying_from(std::slice::from_ref(&deep_id), |w| w.swap_accept(&offer_text, false)).unwrap_err();
		assert!(matches!(named_err, Error::Refused(_)), "expected Refused for named deep coin, got {:?}", named_err);

		// swap_offer cannot offer a coin at depth_limit either.
		let offer_err = w.swap_offer(asset_y, 100_000, asset_x, 100_000).unwrap_err();
		assert!(matches!(offer_err, Error::SettleFirst { .. }), "expected SettleFirst on swap_offer, got {:?}", offer_err);

		assert!(w.store.coins_in("offered").unwrap().is_empty());
		assert!(w.store.swaps().unwrap().is_empty());

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// When `swap_cancel`'s out-of-round respend is refused with `422 depth_limit`,
	/// it submits a round refresh participation giving up the held coin, marks
	/// the coin `"given"`, keeps the swap `"accepted"` with
	/// `acceptance_stands: true`, does not submit a duplicate participation on
	/// retry, still keeps `acceptance_stands: true` while forfeited in a non-final
	/// round (`ba5f69f8b`), and marks the swap `"cancelled"` once the refresh
	/// round is final and its new leaf is held (`given_up_set`).
	#[test]
	fn swap_cancel_submits_round_refresh_when_held_coin_at_depth_limit() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[13; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[23; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let (deep_rec, deep_valid, deep_tx, deep_nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 5, 0x20);
		let (fresh_rec, fresh_valid, fresh_tx, fresh_nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 99_000, 0, 0x50);
		let (node, _) = mock_pay_node(vec![deep_tx.clone(), fresh_tx.clone()], Some((asset, 100_000_000)));
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [
				{"asset": asset.to_string(), "min_leaf": "1000"},
			],
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
				"refresh_ppm": 0,
				"refresh_base": "0",
			},
			"participations": {"withdraw": true},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let submit_calls = Arc::new(AtomicUsize::new(0));
		let submit_bg = submit_calls.clone();
		let info_bg = info.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/challenge") {
					("200 OK", json!({"challenge": hex(&[0xaa; 32])}).to_string())
				} else if first.contains("/v1/mailbox_read") {
					("200 OK", json!({"messages": [], "notices": [], "next_after": "0"}).to_string())
				} else if first.contains("/v1/cosign_transfer") {
					("422 Unprocessable Entity", json!({"error": {"code": "depth_limit", "message": "new coins would be 6 deep, limit 5"}}).to_string())
				} else if first.contains("/v1/submit_participation") {
					submit_bg.fetch_add(1, Ordering::SeqCst);
					("200 OK", json!({"state": "pending"}).to_string())
				} else {
					("200 OK", json!({}).to_string())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-cancel-depth-refresh", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let deep_id = deep_valid.id.to_string();
		let owner = keys.leaf_xonly(&deep_nonce).unwrap();
		store.put_nonce(&deep_nonce, &owner.serialize(), "transfer").unwrap();
		store.use_nonce(&deep_nonce, &deep_id).unwrap();
		store.put_coin(&CoinRow {
			leaf_id: deep_id.clone(), owner_nonce: deep_nonce, kind: "transfer".into(),
			asset: asset.to_string(), value: deep_valid.value, record: deep_rec.to_bytes().unwrap(),
			salt: deep_valid.leaf.salt, state: "offered".into(), note: "swap s_depth".into(),
			expiry: u32::MAX, bases: vec![deep_tx.txid().to_string()], spent_by: None,
		}).unwrap();
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": deep_id}], "outputs": []}).to_string();
		store.put_swap("s_depth", "taker", &offer).unwrap();
		store.set_swap("s_depth", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// 1. First swap_cancel: respend fails with depth_limit -> submits round refresh.
		let first = w.swap_cancel("s_depth").unwrap();
		assert_eq!(first["cancelled"], json!(false), "{}", first);
		assert_eq!(first["acceptance_stands"], json!(true), "{}", first);
		assert!(first.get("refresh").is_some(), "expected refresh details: {}", first);
		let pid = first["refresh"]["participations"][0]["participation"].as_str().expect("participation id").to_string();
		assert_eq!(submit_calls.load(Ordering::SeqCst), 1);
		assert_eq!(w.store.swap("s_depth").unwrap().unwrap().3, "accepted");
		let c = w.store.coin(&deep_id).unwrap().unwrap();
		assert_eq!(c.state, "given");
		assert_eq!(c.note, format!("participation {}", pid));
		// Unrelated spends must not auto-withdraw this swap-cancel refresh.
		assert!(!w.free_refreshes(asset).unwrap(), "swap-cancel refresh must not be withdrawn by free_refreshes");

		// 2. Second swap_cancel while refresh is pending: idempotent, no duplicate submission.
		let second = w.swap_cancel("s_depth").unwrap();
		assert_eq!(second["cancelled"], json!(false), "{}", second);
		assert_eq!(second["acceptance_stands"], json!(true), "{}", second);
		assert_eq!(submit_calls.load(Ordering::SeqCst), 1, "must not submit a duplicate participation");
		assert_eq!(w.store.swap("s_depth").unwrap().unwrap().3, "accepted");

		// 3. Coin forfeited in a round not final yet (new leaf still pending): acceptance STILL stands.
		let wanted_nonce = {
			let (_, _, _, wanted_json, _, _, _) = w.store.participations().unwrap().into_iter().find(|p| p.0 == pid).unwrap();
			let wanted: Value = serde_json::from_str(&wanted_json).unwrap();
			unhex32(wanted[0]["nonce"].as_str().unwrap()).unwrap()
		};
		let fresh_id = fresh_valid.id.to_string();
		let _ = fresh_nonce;
		w.store.use_nonce(&wanted_nonce, &fresh_id).unwrap();
		w.store.put_coin(&CoinRow {
			leaf_id: fresh_id.clone(), owner_nonce: wanted_nonce, kind: "leaf".into(),
			asset: asset.to_string(), value: fresh_valid.value, record: fresh_rec.to_bytes().unwrap(),
			salt: fresh_valid.leaf.salt, state: "pending".into(), note: String::new(),
			expiry: u32::MAX, bases: vec![fresh_tx.txid().to_string()], spent_by: None,
		}).unwrap();
		w.store.set_coin_state(&deep_id, "forfeited", "round not final").unwrap();
		w.store.set_participation(&pid, "released", None, None).unwrap();
		let non_final = w.swap_cancel("s_depth").unwrap();
		assert_eq!(non_final["cancelled"], json!(false), "{}", non_final);
		assert_eq!(non_final["acceptance_stands"], json!(true), "{}", non_final);
		assert_eq!(w.store.swap("s_depth").unwrap().unwrap().3, "accepted");

		// 4. Round is final and new leaf is live (deep_id is now in given_up_set): swap_cancel cancels!
		w.store.set_coin_state(&fresh_id, "live", "").unwrap();
		assert!(w.given_up_set().unwrap().contains(&deep_id));
		let done = w.swap_cancel("s_depth").unwrap();
		assert_eq!(done["cancelled"], json!(true), "{}", done);
		assert_eq!(w.store.swap("s_depth").unwrap().unwrap().3, "cancelled");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// When a standing acceptance holds both a shallow coin (`hops < limit`)
	/// and a deep coin (`hops == limit`), `swap_cancel` re-spends only the
	/// shallow coin out of round, cancels immediately with zero round
	/// refreshes, and frees the deep coin back to `"live"`.
	#[test]
	fn swap_cancel_respends_shallow_coin_and_frees_deep_coin_immediately() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::{Arc, Mutex};

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[14; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[24; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let shallow_nonce = [0x30; 32];
		let shallow_board = arca_covenant::BoardRecord {
			template: arca_covenant::Template::Board1,
			owner: keys.leaf_xonly(&shallow_nonce).unwrap(),
			owner_nonce: shallow_nonce, operator_nonce: [0x31; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			asset, value: 100_000, chain: arca_covenant::Chain::new(genesis), operator: op, landing: None,
		};
		let shallow_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
			output: vec![shallow_board.output().txout()],
		};
		let (deep_rec, deep_valid, deep_tx, deep_nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 5, 0x60);
		let shallow_id = shallow_board.leaf_id().to_string();
		let deep_id = deep_valid.id.to_string();
		let (node, _) = mock_pay_node(vec![shallow_tx.clone(), deep_tx.clone()], Some((asset, 100_000_000)));
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [{"asset": asset.to_string(), "min_leaf": "1000"}],
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let cosigned_inputs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
		let submit_calls = Arc::new(AtomicUsize::new(0));
		let inputs_bg = cosigned_inputs.clone();
		let submit_bg = submit_calls.clone();
		let info_bg = info.clone();
		let deep_id_bg = deep_id.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		let boards_bg = vec![(shallow_board, shallow_tx.clone())];
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/challenge") {
					("200 OK", json!({"challenge": hex(&[0xaa; 32])}).to_string())
				} else if first.contains("/v1/cosign_transfer") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let ins: Vec<String> = req["inputs"].as_array().into_iter().flatten()
						.filter_map(|i| i["leaf_id"].as_str().map(str::to_string)).collect();
					if ins.contains(&deep_id_bg) {
						("422 Unprocessable Entity", json!({"error": {"code": "depth_limit", "message": "deep input past limit"}}).to_string())
					} else {
						*inputs_bg.lock().unwrap() = ins;
						let outs = cosign_mock_transfer(&req, &boards_bg, &op_key_bg, genesis_bg);
						("200 OK", json!({"transfer_id": "t-mix-1", "outputs": outs, "signer_record": Value::Null}).to_string())
					}
				} else if first.contains("/v1/submit_participation") {
					submit_bg.fetch_add(1, Ordering::SeqCst);
					("200 OK", json!({"state": "pending"}).to_string())
				} else {
					("200 OK", json!({}).to_string())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-cancel-mixed", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		store.put_nonce(&shallow_nonce, &shallow_board.owner.serialize(), "board").unwrap();
		store.use_nonce(&shallow_nonce, &shallow_id).unwrap();
		store.put_coin(&CoinRow {
			leaf_id: shallow_id.clone(), owner_nonce: shallow_nonce, kind: "board".into(),
			asset: asset.to_string(), value: shallow_board.value,
			record: CoinRecord::Board(shallow_board).to_bytes().unwrap(), salt: shallow_board.salt(),
			state: "offered".into(), note: "swap s_mix".into(), expiry: u32::MAX,
			bases: vec![shallow_tx.txid().to_string()], spent_by: None,
		}).unwrap();
		let deep_owner = keys.leaf_xonly(&deep_nonce).unwrap();
		store.put_nonce(&deep_nonce, &deep_owner.serialize(), "transfer").unwrap();
		store.use_nonce(&deep_nonce, &deep_id).unwrap();
		store.put_coin(&CoinRow {
			leaf_id: deep_id.clone(), owner_nonce: deep_nonce, kind: "transfer".into(),
			asset: asset.to_string(), value: deep_valid.value, record: deep_rec.to_bytes().unwrap(),
			salt: deep_valid.leaf.salt, state: "offered".into(), note: "swap s_mix".into(),
			expiry: u32::MAX, bases: vec![deep_tx.txid().to_string()], spent_by: None,
		}).unwrap();
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": deep_id}, {"leaf_id": shallow_id}], "outputs": []}).to_string();
		store.put_swap("s_mix", "taker", &offer).unwrap();
		store.set_swap("s_mix", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		let ans = w.swap_cancel("s_mix").unwrap();
		assert_eq!(ans["cancelled"], json!(true), "{}", ans);
		assert_eq!(*cosigned_inputs.lock().unwrap(), vec![shallow_id.clone()]);
		assert_eq!(ans["respent"], json!([shallow_id]));
		assert_eq!(ans["freed"], json!([deep_id]));
		assert_eq!(submit_calls.load(Ordering::SeqCst), 0, "must cancel out of round without submitting a refresh");
		assert_eq!(w.store.swap("s_mix").unwrap().unwrap().3, "cancelled");
		assert_eq!(w.store.coin(&shallow_id).unwrap().unwrap().state, "spent");
		let deep_after = w.store.coin(&deep_id).unwrap().unwrap();
		assert_eq!((deep_after.state.as_str(), deep_after.note.as_str()), ("live", ""));

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// When `swap_cancel`'s round refresh fallback fails (server refuses the
	/// participation, or the coin is too small for `min_leaf`), or when a
	/// previously submitted refresh participation is later withdrawn, the coin
	/// stays `"offered"` with `"swap <id>"` (never leaked back to `"live"`!)
	/// and `acceptance_stands` remains `true`.
	#[test]
	fn swap_cancel_keeps_coin_offered_when_refresh_fallback_fails() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicBool, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[15; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[25; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let (deep1_rec, deep1_valid, deep1_tx, deep1_nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 5, 0x25);
		let (deep2_rec, deep2_valid, deep2_tx, deep2_nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 50_000, 5, 0x55);
		let (node, _) = mock_pay_node(vec![deep1_tx.clone(), deep2_tx.clone()], Some((asset, 100_000_000)));
		let min_leaf_high = Arc::new(AtomicBool::new(false));
		let accept_submit = Arc::new(AtomicBool::new(false));
		let min_high_bg = min_leaf_high.clone();
		let accept_bg = accept_submit.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					let min_leaf = if min_high_bg.load(Ordering::SeqCst) { "80000" } else { "1000" };
					("200 OK", json!({
						"genesis_hash": genesis_bg.to_string(),
						"operator": op.to_string(),
						"assets": [
							{"asset": asset.to_string(), "min_leaf": min_leaf},
						],
						"fees": {
							"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
							"margin_multiple": 4,
							"max_margin_multiple": 25,
							"refresh_ppm": 0,
							"refresh_base": "0",
						},
						"participations": {"withdraw": true},
						"depth_limit": 5,
						"signer_record": Value::Null,
					}).to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/challenge") {
					("200 OK", json!({"challenge": hex(&[0xaa; 32])}).to_string())
				} else if first.contains("/v1/cosign_transfer") {
					("422 Unprocessable Entity", json!({"error": {"code": "depth_limit", "message": "new coins would be 6 deep, limit 5"}}).to_string())
				} else if first.contains("/v1/submit_participation") {
					if accept_bg.load(Ordering::SeqCst) {
						("200 OK", json!({"state": "pending"}).to_string())
					} else {
						("400 Bad Request", json!({"error": {"code": "lapsed", "message": "past exit deadline"}}).to_string())
					}
				} else if first.contains("/v1/withdraw_participation") {
					("200 OK", json!({"state": "void", "inputs": []}).to_string())
				} else {
					("200 OK", json!({}).to_string())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-cancel-refresh-fail", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let id1 = deep1_valid.id.to_string();
		let id2 = deep2_valid.id.to_string();
		for (sid, rec, valid, tx, nonce) in [
			("s_srv_fail", &deep1_rec, &deep1_valid, &deep1_tx, deep1_nonce),
			("s_small_fail", &deep2_rec, &deep2_valid, &deep2_tx, deep2_nonce),
		] {
			let cid = valid.id.to_string();
			let owner = keys.leaf_xonly(&nonce).unwrap();
			store.put_nonce(&nonce, &owner.serialize(), "transfer").unwrap();
			store.use_nonce(&nonce, &cid).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: cid.clone(), owner_nonce: nonce, kind: "transfer".into(),
				asset: asset.to_string(), value: valid.value, record: rec.to_bytes().unwrap(),
				salt: valid.leaf.salt, state: "offered".into(), note: format!("swap {}", sid),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
			let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
			let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": cid}], "outputs": []}).to_string();
			store.put_swap(sid, "taker", &offer).unwrap();
			store.set_swap(sid, "accepted", Some(&accept)).unwrap();
		}
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// Sub-case A: server refuses submit_participation -> coin MUST stay offered for swap s_srv_fail.
		let r1 = w.swap_cancel("s_srv_fail").unwrap();
		assert_eq!(r1["cancelled"], json!(false), "{}", r1);
		assert_eq!(r1["acceptance_stands"], json!(true), "{}", r1);
		assert!(r1["error"].as_str().unwrap_or("").contains("past exit deadline"), "{}", r1);
		let c1 = w.store.coin(&id1).unwrap().unwrap();
		assert_eq!((c1.state.as_str(), c1.note.as_str()), ("offered", "swap s_srv_fail"));
		assert_eq!(w.store.swap("s_srv_fail").unwrap().unwrap().3, "accepted");

		// Sub-case B: coin value below min_leaf -> local quote refuses -> coin MUST stay offered for swap s_small_fail.
		min_leaf_high.store(true, Ordering::SeqCst);
		w.server.forget_info();
		let r2 = w.swap_cancel("s_small_fail").unwrap();
		assert_eq!(r2["cancelled"], json!(false), "{}", r2);
		assert_eq!(r2["acceptance_stands"], json!(true), "{}", r2);
		assert!(r2["error"].as_str().unwrap_or("").contains("smallest leaf"), "{}", r2);
		let c2 = w.store.coin(&id2).unwrap().unwrap();
		assert_eq!((c2.state.as_str(), c2.note.as_str()), ("offered", "swap s_small_fail"));
		assert_eq!(w.store.swap("s_small_fail").unwrap().unwrap().3, "accepted");

		// Sub-case C: refresh succeeds, then participation is withdrawn -> coin MUST return to offered, never live.
		min_leaf_high.store(false, Ordering::SeqCst);
		accept_submit.store(true, Ordering::SeqCst);
		w.server.forget_info();
		let r3 = w.swap_cancel("s_srv_fail").unwrap();
		let pid = r3["refresh"]["participations"][0]["participation"].as_str().expect("pid").to_string();
		assert_eq!(w.store.coin(&id1).unwrap().unwrap().state, "given");
		w.withdraw_participation(&pid).unwrap();
		let c1_after = w.store.coin(&id1).unwrap().unwrap();
		assert_eq!((c1_after.state.as_str(), c1_after.note.as_str()), ("offered", "swap s_srv_fail"));

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Retrying a `"submitting"` swap-cancel participation during `sync`
	/// (`progress_participations`) when `/v1/submit_participation` returns
	/// `"double_spend"`, `"not_live"`, or `"in_use"` must restore ALL
	/// accepted-swap coins to `("offered", "swap <id>")` (never `"live"`),
	/// trigger `caught_up_after_spent` (`/v1/leaf_data`), and both
	/// `withdraw_participation` and `give_back` must report swap-held coins
	/// under `"held_for_swap"` rather than `"live_again"`.
	#[test]
	fn sync_retry_submitting_swap_cancel_refused_spent_keeps_coins_offered() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[41; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[41; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let (rec1, valid1, tx1, nonce1) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 5, 0x11);
		let (rec2, valid2, tx2, nonce2) = make_coin_at_depth(&keys, &op_key, genesis, asset, 80_000, 5, 0x41);
		let id1 = valid1.id.to_string();
		let id2 = valid2.id.to_string();
		let (node, _) = mock_pay_node(vec![tx1.clone(), tx2.clone()], Some((asset, 100_000_000)));
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [{"asset": asset.to_string(), "min_leaf": "1000"}],
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4, "max_margin_multiple": 25,
				"refresh_ppm": 0, "refresh_base": "0",
			},
			"participations": {"withdraw": true},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		// 0 => double_spend, 1 => not_live, 2 => in_use
		let err_mode = Arc::new(AtomicUsize::new(0));
		let leaf_data_calls = Arc::new(AtomicUsize::new(0));
		let err_mode_bg = err_mode.clone();
		let leaf_data_bg = leaf_data_calls.clone();
		let id1_bg = id1.clone();
		let info_bg = info.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/challenge") {
					("200 OK", json!({"challenge": hex(&[0xaa; 32])}).to_string())
				} else if first.contains("/v1/leaf_data") {
					leaf_data_bg.fetch_add(1, Ordering::SeqCst);
					("200 OK", json!({"leaves": [], "receives": [], "next": Value::Null}).to_string())
				} else if first.contains("/v1/submit_participation") {
					let (code, msg) = match err_mode_bg.load(Ordering::SeqCst) {
						0 => ("double_spend", format!("leaf {} is already spent", id1_bg)),
						1 => ("not_live", format!("leaf {} is spent, not live", id1_bg)),
						_ => ("in_use", format!("leaf {} is already spent or given up", id1_bg)),
					};
					("409 Conflict", json!({"error": {"code": code, "message": msg}}).to_string())
				} else if first.contains("/v1/withdraw_participation") {
					("200 OK", json!({"state": "void", "inputs": []}).to_string())
				} else if first.contains("/v1/participation_status") {
					("200 OK", json!({"state": "void", "void_reason": "dropped", "inputs": []}).to_string())
				} else {
					("200 OK", json!({}).to_string())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-sync-retry-spent", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		for (cid, rec, valid, tx, nonce) in [
			(&id1, &rec1, &valid1, &tx1, nonce1),
			(&id2, &rec2, &valid2, &tx2, nonce2),
		] {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			store.put_nonce(&nonce, &owner.serialize(), "transfer").unwrap();
			store.use_nonce(&nonce, cid).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: cid.clone(), owner_nonce: nonce, kind: "transfer".into(),
				asset: asset.to_string(), value: valid.value, record: rec.to_bytes().unwrap(),
				salt: valid.leaf.salt, state: "offered".into(), note: "swap s_retry".into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": id1}, {"leaf_id": id2}], "outputs": []}).to_string();
		store.put_swap("s_retry", "taker", &offer).unwrap();
		store.set_swap("s_retry", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		for (mode, byte) in [(0usize, 0x51u8), (1, 0x52), (2, 0x53)] {
			err_mode.store(mode, Ordering::SeqCst);
			let before_ld = leaf_data_calls.load(Ordering::SeqCst);
			let pid = hex(&[byte; 32]);
			w.store.set_coin_state(&id1, "given", &format!("participation {}", pid)).unwrap();
			w.store.set_coin_state(&id2, "given", &format!("participation {}", pid)).unwrap();
			w.store.put_participation(
				&pid,
				&json!({"inputs": [{"leaf_id": id1}, {"leaf_id": id2}], "outputs": [{"leaf": {}}]}).to_string(),
				&json!([id1, id2]).to_string(),
				"[]",
			).unwrap();
			let _ = w.progress_participations().unwrap();
			let c1 = w.store.coin(&id1).unwrap().unwrap();
			let c2 = w.store.coin(&id2).unwrap().unwrap();
			assert_eq!((c1.state.as_str(), c1.note.as_str()), ("offered", "swap s_retry"), "mode {}", mode);
			assert_eq!((c2.state.as_str(), c2.note.as_str()), ("offered", "swap s_retry"), "mode {}", mode);
			assert!(leaf_data_calls.load(Ordering::SeqCst) > before_ld,
				"mode {}: caught_up_after_spent must run /v1/leaf_data even when coins stay offered", mode);
		}

		// withdraw_participation must report swap-held coins in held_for_swap, NOT live_again.
		let pid_w = hex(&[0x54; 32]);
		w.store.set_coin_state(&id1, "given", &format!("participation {}", pid_w)).unwrap();
		w.store.set_coin_state(&id2, "given", &format!("participation {}", pid_w)).unwrap();
		w.store.put_participation(
			&pid_w,
			&json!({"inputs": [{"leaf_id": id1}, {"leaf_id": id2}], "outputs": [{"leaf": {}}]}).to_string(),
			&json!([id1, id2]).to_string(),
			"[]",
		).unwrap();
		w.store.set_participation(&pid_w, "pending", None, None).unwrap();
		let wr = w.withdraw_participation(&pid_w).unwrap();
		assert_eq!(wr["live_again"], json!([]), "swap-held coins must not appear in live_again: {}", wr);
		assert_eq!(wr["held_for_swap"], json!([id1, id2]), "expected held_for_swap: {}", wr);

		// give_back via progress_participations must also report swap-held coins in held_for_swap, NOT live_again.
		let pid_g = hex(&[0x55; 32]);
		w.store.set_coin_state(&id1, "given", &format!("participation {}", pid_g)).unwrap();
		w.store.set_coin_state(&id2, "given", &format!("participation {}", pid_g)).unwrap();
		w.store.put_participation(
			&pid_g,
			&json!({"inputs": [{"leaf_id": id1}, {"leaf_id": id2}], "outputs": [{"leaf": {}}]}).to_string(),
			&json!([id1, id2]).to_string(),
			"[]",
		).unwrap();
		w.store.set_participation(&pid_g, "pending", None, None).unwrap();
		let res = w.progress_participations().unwrap();
		let gb = res.iter().find(|v| v["participation"] == json!(pid_g)).expect("give_back entry");
		assert_eq!(gb["live_again"], json!([]), "give_back must not put swap-held coins in live_again: {}", gb);
		assert_eq!(gb["held_for_swap"], json!([id1, id2]), "expected held_for_swap in give_back: {}", gb);

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `swap_cancel_refresh` matches the real `submit_participation` server
	/// error codes `"not_live"` and `"in_use"`:
	/// - `"not_live"` after another device spent a coin triggers catch-up +
	///   mailbox check and cancels the swap while freeing the unspent sibling.
	/// - `"in_use"` when the maker completed the swap triggers mailbox read
	///   and marks the swap `"done"`.
	/// - `"in_use"` when the coin is merely in a non-final round keeps the
	///   coin `"offered"` and returns `acceptance_stands: true`.
	#[test]
	fn swap_cancel_refresh_handles_not_live_and_in_use_with_catchup_and_mailbox() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[42; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[42; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let chain = arca_covenant::Chain::new(genesis);
		let (rec_a1, valid_a1, tx_a1, nonce_a1) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 4, 0x10);
		let (rec_a2, valid_a2, tx_a2, nonce_a2) = make_coin_at_depth(&keys, &op_key, genesis, asset, 80_000, 4, 0x30);
		let (rec_b1, valid_b1, tx_b1, nonce_b1) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 4, 0x50);
		let (rec_c1, valid_c1, tx_c1, nonce_c1) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 4, 0x70);

		let id_a1 = valid_a1.id.to_string();
		let id_a2 = valid_a2.id.to_string();
		let id_b1 = valid_b1.id.to_string();
		let id_c1 = valid_c1.id.to_string();

		// Checkpoint for a1 signed by its owner and co-signed by the operator, so catch-up
		// (`/v1/leaf_data`) sees a1 spent by another device's transfer.
		let a1_kp = keys.leaf(&nonce_a1).unwrap();
		let a1_cpv = valid_a1.value - 1_000;
		let a1_plan = TransferPlan {
			locks: vec![], checkpoint_exit: false,
			inputs: vec![(valid_a1.clone(), a1_cpv)], outputs: vec![],
		};
		let a1_cp_digest = a1_plan.checkpoint_message(0).unwrap().digest;
		let a1_cp_sig = sign(&a1_kp, &a1_cp_digest);
		let a1_entry = json!({
			"cursor": "1",
			"leaf_id": id_a1,
			"kind": "transfer",
			"state": "spent",
			"owner": hex(&keys.leaf_xonly(&nonce_a1).unwrap().serialize()),
			"owner_nonce": hex(&nonce_a1),
			"record": hex(&rec_a1.to_bytes().unwrap()),
			"given": [{
				"transfer": {
					"transfer_id": "t-other-device",
					"state": "signed",
					"checkpoint_value": a1_cpv.to_string(),
					"checkpoint_sig": hex(a1_cp_sig.as_ref()),
					"checkpoint_operator_sig": hex(sign(&op_key, &a1_cp_digest).as_ref()),
				}
			}],
		});

		// Build a valid swap payout record spending b1 so mailbox delivers swap completion for s_b.
		let b_out_nonce = [0x99; 32];
		let b_out_leaf = NewLeaf { lock_landing: None,
			lock: None, v2: false,
			owner: keys.leaf_xonly(&b_out_nonce).unwrap(),
			owner_nonce: b_out_nonce,
			creator_nonce: [0x9a; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			htlc: None, landing: None,
		};
		let b1_kp = keys.leaf(&nonce_b1).unwrap();
		let b_cpv = valid_b1.value - 1_000;
		let b_out_val = valid_b1.value - 2_000;
		let b_explicit = vec![ExplicitOutput::new(asset, b_out_val, b_out_leaf.policy(op, chain).script_pubkey())];
		let b_plan = TransferPlan {
			locks: vec![None], checkpoint_exit: false,
			inputs: vec![(valid_b1.clone(), b_cpv)], outputs: b_explicit.clone(),
		};
		let b_pay_rec = CoinRecord::Transfer(Box::new(arca_covenant::Transfer {
			inputs: vec![arca_covenant::TransferInput {
				coin: rec_b1.clone(),
				checkpoint_value: b_cpv,
				checkpoint: Pair {
					operator: sign(&op_key, &b_plan.checkpoint_message(0).unwrap().digest),
					owner: sign(&b1_kp, &b_plan.checkpoint_message(0).unwrap().digest),
				},
				reassignment: Pair {
					operator: sign(&op_key, &b_plan.reassignment_message(0).unwrap().digest),
					owner: sign(&b1_kp, &b_plan.reassignment_message(0).unwrap().digest),
				},
				exit: false,
				lock: None,
			}],
			outputs: b_explicit,
			index: 0,
			leaf: b_out_leaf,
		}));
		let b_pay_bytes = b_pay_rec.to_bytes().unwrap();
		let b_pay_valid = b_pay_rec.resolve(
			std::slice::from_ref(&tx_b1),
			&WalletPolicy::new(chain, op, arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap()),
		).unwrap();
		let b_pay_id = b_pay_valid.id.to_string();

		let (node, _) = mock_pay_node(vec![tx_a1.clone(), tx_a2.clone(), tx_b1.clone(), tx_c1.clone()], Some((asset, 100_000_000)));
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [{"asset": asset.to_string(), "min_leaf": "1000"}],
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4, "max_margin_multiple": 25,
				"refresh_ppm": 0, "refresh_base": "0",
			},
			"participations": {"withdraw": true},
			"depth_limit": 4,
			"signer_record": Value::Null,
		});
		// 0 => s_a ("not_live", catch-up shows a1 spent, mailbox empty)
		// 1 => s_b ("in_use", mailbox delivers swap payout b_pay_rec)
		// 2 => s_c ("in_use", neither catch-up nor mailbox shows spend yet)
		let mode = Arc::new(AtomicUsize::new(0));
		let mode_bg = mode.clone();
		let id_a1_bg = id_a1.clone();
		let id_b1_bg = id_b1.clone();
		let id_c1_bg = id_c1.clone();
		let a1_entry_bg = a1_entry.clone();
		let b_pay_hex = hex(&b_pay_bytes);
		let b_pay_id_bg = b_pay_id.clone();
		let info_bg = info.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let m = mode_bg.load(Ordering::SeqCst);
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/challenge") {
					("200 OK", json!({"challenge": hex(&[0xaa; 32])}).to_string())
				} else if first.contains("/v1/leaf_data") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let after = req["after"].as_str().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
					if m == 0 && after == 0 {
						("200 OK", json!({"leaves": [a1_entry_bg], "receives": [], "next": "1"}).to_string())
					} else {
						("200 OK", json!({"leaves": [], "receives": [], "next": Value::Null}).to_string())
					}
				} else if first.contains("/v1/mailbox_read") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let after = req["after"].as_str().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0);
					if m == 1 && after == 0 {
						("200 OK", json!({
							"messages": [{"cursor": "1", "kind": "coin", "leaf_id": b_pay_id_bg, "record": b_pay_hex, "signer_record": Value::Null}],
							"notices": [],
							"next_after": "1",
						}).to_string())
					} else {
						("200 OK", json!({"messages": [], "notices": [], "next_after": after.to_string()}).to_string())
					}
				} else if first.contains("/v1/cosign_transfer") {
					("422 Unprocessable Entity", json!({"error": {"code": "depth_limit", "message": "new coins would be 6 deep, limit 5"}}).to_string())
				} else if first.contains("/v1/submit_participation") {
					match m {
						0 => ("409 Conflict", json!({"error": {"code": "not_live", "message": format!("leaf {} is spent, not live", id_a1_bg)}}).to_string()),
						1 => ("409 Conflict", json!({"error": {"code": "in_use", "message": format!("leaf {} is already spent or given up", id_b1_bg)}}).to_string()),
						_ => ("409 Conflict", json!({"error": {"code": "in_use", "message": format!("leaf {} is already spent or given up", id_c1_bg)}}).to_string()),
					}
				} else {
					("200 OK", json!({}).to_string())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-refresh-not-live-in-use", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		for (cid, rec, valid, tx, nonce, note) in [
			(&id_a1, &rec_a1, &valid_a1, &tx_a1, nonce_a1, "swap s_a"),
			(&id_a2, &rec_a2, &valid_a2, &tx_a2, nonce_a2, "swap s_a"),
			(&id_b1, &rec_b1, &valid_b1, &tx_b1, nonce_b1, "swap s_b"),
			(&id_c1, &rec_c1, &valid_c1, &tx_c1, nonce_c1, "swap s_c"),
		] {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			store.put_nonce(&nonce, &owner.serialize(), "transfer").unwrap();
			store.use_nonce(&nonce, cid).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: cid.clone(), owner_nonce: nonce, kind: "transfer".into(),
				asset: asset.to_string(), value: valid.value, record: rec.to_bytes().unwrap(),
				salt: valid.leaf.salt, state: "offered".into(), note: note.into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		store.put_nonce(&b_out_nonce, &keys.leaf_xonly(&b_out_nonce).unwrap().serialize(), "swap").unwrap();
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		store.put_swap("s_a", "taker", &offer).unwrap();
		store.set_swap("s_a", "accepted", Some(&json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": id_a1}, {"leaf_id": id_a2}], "outputs": []}).to_string())).unwrap();
		store.put_swap("s_b", "taker", &offer).unwrap();
		store.set_swap("s_b", "accepted", Some(&json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": id_b1}], "outputs": [{"owner_nonce": hex(&b_out_nonce)}]}).to_string())).unwrap();
		store.put_swap("s_c", "taker", &offer).unwrap();
		store.set_swap("s_c", "accepted", Some(&json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": id_c1}], "outputs": []}).to_string())).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// A: submit_participation returns "not_live" -> catch-up marks a1 spent, swap s_a cancels cleanly & frees a2.
		mode.store(0, Ordering::SeqCst);
		let ra = w.swap_cancel("s_a").unwrap();
		assert_eq!(ra["cancelled"], json!(true), "{}", ra);
		assert_eq!(ra["spent_elsewhere"], json!([id_a1]), "{}", ra);
		assert_eq!(ra["freed"], json!([id_a2]), "{}", ra);
		assert_eq!(w.store.swap("s_a").unwrap().unwrap().3, "cancelled");
		assert_eq!(w.store.coin(&id_a1).unwrap().unwrap().state, "spent");
		assert_eq!(w.store.coin(&id_a2).unwrap().unwrap().state, "live");

		// B: submit_participation returns "in_use" -> mailbox delivers swap payout -> swap s_b marked "done".
		mode.store(1, Ordering::SeqCst);
		let rb = w.swap_cancel("s_b").unwrap();
		assert_eq!(rb["cancelled"], json!(false), "{}", rb);
		assert_eq!(rb["done"], json!(true), "{}", rb);
		assert_eq!(w.store.swap("s_b").unwrap().unwrap().3, "done");

		// C: submit_participation returns "in_use" with no observed spend -> keeps c1 offered and acceptance_stands: true.
		mode.store(2, Ordering::SeqCst);
		let rc = w.swap_cancel("s_c").unwrap();
		assert_eq!(rc["cancelled"], json!(false), "{}", rc);
		assert_eq!(rc["acceptance_stands"], json!(true), "{}", rc);
		assert_eq!(w.store.swap("s_c").unwrap().unwrap().3, "accepted");
		let c1_after = w.store.coin(&id_c1).unwrap().unwrap();
		assert_eq!((c1_after.state.as_str(), c1_after.note.as_str()), ("offered", "swap s_c"));

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `respend_to_self` and `respend_quote` must NOT silently drop deep coins
	/// (`prefer_shallow == false`), while `swap_cancel` (`prefer_shallow == true`)
	/// must enforce `min_leaf` in the shallow branch so a sub-`min_leaf` shallow
	/// coin + large deep coin falls back cleanly to `swap_cancel_refresh` rather
	/// than submitting a doomed dust transfer.
	#[test]
	fn respend_to_self_keeps_deep_coin_and_swap_cancel_enforces_min_leaf_on_shallow() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::{Arc, Mutex};

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[43; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[43; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let (sh_rec, sh_valid, sh_tx, sh_nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 0, 0x10);
		let (dp_rec, dp_valid, dp_tx, dp_nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 5, 0x30);
		// Shallow coin whose post-margin value is strictly > 0 yet strictly < min_leaf (10_000).
		let (tiny_rec, tiny_valid, tiny_tx, tiny_nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 6_000, 0, 0x50);
		let (big_dp_rec, big_dp_valid, big_dp_tx, big_dp_nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 5, 0x70);

		let sh_id = sh_valid.id.to_string();
		let dp_id = dp_valid.id.to_string();
		let tiny_id = tiny_valid.id.to_string();
		let big_dp_id = big_dp_valid.id.to_string();
		let (node, _) = mock_pay_node(vec![sh_tx.clone(), dp_tx.clone(), tiny_tx.clone(), big_dp_tx.clone()], Some((asset, 100_000_000)));
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [{"asset": asset.to_string(), "min_leaf": "10000"}],
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4, "max_margin_multiple": 25,
				"refresh_ppm": 0, "refresh_base": "0",
			},
			"participations": {"withdraw": true},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let seen_cosign: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(vec![]));
		let submit_calls = Arc::new(AtomicUsize::new(0));
		let seen_bg = seen_cosign.clone();
		let submit_bg = submit_calls.clone();
		let dp_id_bg = dp_id.clone();
		let big_dp_id_bg = big_dp_id.clone();
		let info_bg = info.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/challenge") {
					("200 OK", json!({"challenge": hex(&[0xaa; 32])}).to_string())
				} else if first.contains("/v1/cosign_transfer") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let ins: Vec<String> = req["inputs"].as_array().into_iter().flatten()
						.filter_map(|i| i["leaf_id"].as_str().map(str::to_string)).collect();
					let out_val: u64 = req["outputs"][0]["value"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
					seen_bg.lock().unwrap().push(ins.clone());
					if out_val < 10_000 {
						("400 Bad Request", json!({"error": {"code": "value", "message": "output below min_leaf"}}).to_string())
					} else if ins.contains(&dp_id_bg) || ins.contains(&big_dp_id_bg) {
						("422 Unprocessable Entity", json!({"error": {"code": "depth_limit", "message": "new coins would be 6 deep, limit 5"}}).to_string())
					} else {
						("400 Bad Request", json!({"error": {"code": "malformed", "message": "unexpected"}}).to_string())
					}
				} else if first.contains("/v1/submit_participation") {
					submit_bg.fetch_add(1, Ordering::SeqCst);
					("200 OK", json!({"state": "pending"}).to_string())
				} else {
					("200 OK", json!({}).to_string())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-respend-scope-min-leaf", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		for (cid, rec, valid, tx, nonce, kind, state, note) in [
			(&sh_id, &sh_rec, &sh_valid, &sh_tx, sh_nonce, "board", "live", ""),
			(&dp_id, &dp_rec, &dp_valid, &dp_tx, dp_nonce, "transfer", "live", ""),
			(&tiny_id, &tiny_rec, &tiny_valid, &tiny_tx, tiny_nonce, "board", "offered", "swap s_min"),
			(&big_dp_id, &big_dp_rec, &big_dp_valid, &big_dp_tx, big_dp_nonce, "transfer", "offered", "swap s_min"),
		] {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			store.put_nonce(&nonce, &owner.serialize(), kind).unwrap();
			store.use_nonce(&nonce, cid).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: cid.clone(), owner_nonce: nonce, kind: kind.into(),
				asset: asset.to_string(), value: valid.value, record: rec.to_bytes().unwrap(),
				salt: valid.leaf.salt, state: state.into(), note: note.into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": tiny_id}, {"leaf_id": big_dp_id}], "outputs": []}).to_string();
		store.put_swap("s_min", "taker", &offer).unwrap();
		store.set_swap("s_min", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));

		// A: respend_quote & respend_to_self must include BOTH shallow and deep coins (never silently drop deep).
		let sh_row = w.store.coin(&sh_id).unwrap().unwrap();
		let dp_row = w.store.coin(&dp_id).unwrap().unwrap();
		let (_, quoted_val, quoted_fee) = w.respend_quote(vec![sh_row.clone(), dp_row.clone()]).unwrap();
		assert_eq!(quoted_val + quoted_fee, 200_000, "respend_quote must not silently drop deep coin");
		let _ = w.respend_to_self(vec![sh_row, dp_row]);
		assert_eq!(seen_cosign.lock().unwrap()[0], vec![sh_id.clone(), dp_id.clone()],
			"respend_to_self must submit both shallow and deep coins");

		// B: swap_cancel with sub-min_leaf shallow + large deep coin must NOT submit dust shallow alone;
		//    it hits depth_limit on [tiny, big_dp] and falls back cleanly to swap_cancel_refresh.
		let ans = w.swap_cancel("s_min").unwrap();
		assert_eq!(ans["cancelled"], json!(false), "{}", ans);
		assert_eq!(ans["acceptance_stands"], json!(true), "{}", ans);
		assert!(ans.get("refresh").is_some(), "expected fallback to round refresh: {}", ans);
		assert_eq!(submit_calls.load(Ordering::SeqCst), 1, "expected one round refresh submission");
		let mut got = seen_cosign.lock().unwrap()[1].clone();
		let mut expected = vec![tiny_id.clone(), big_dp_id.clone()];
		got.sort();
		expected.sort();
		assert_eq!(got, expected, "must not submit sub-min_leaf shallow coin alone");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `follow_standing_rounds` reviving a `"lost"` accepted-swap coin (both
	/// a round batch leaf and a transfer coin) must restore it to
	/// `("offered", "swap <id>")` instead of `"live"`.
	#[test]
	fn follow_standing_rounds_revives_lost_accepted_swap_coin_as_offered() {
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;
		use elements::hashes::{sha256, Hash};
		use elements::secp256k1_zkp::{Keypair, Secp256k1};

		let _serial = super::super::chain::gap_serial();
		let secp = Secp256k1::new();
		let op_key = Keypair::from_seckey_slice(&secp, &[44; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[44; 32]).unwrap();
		let (_, genesis) = mock_pay_node(vec![], None);
		let chain = arca_covenant::Chain::new(genesis);
		let now = arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap();
		let delay = RelativeTime::from_units(254).unwrap();

		// 1. Build a batch leaf in a final round transaction.
		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x44; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x44; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let expiries = vec![arca_covenant::MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];
		let schedule = arca_covenant::ClockSchedule::new(token, op, delay, expiries).unwrap();
		let preimage = [0x66u8; 32];
		let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
		let leaf_nonce = [0x21u8; 32];
		let leaf_owner = keys.leaf_xonly(&leaf_nonce).unwrap();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves = vec![
			LeafSpec {
				claim: None, template: arca_covenant::Template::Vtxo1, owner: leaf_owner, value: 100_000,
				owner_nonce: leaf_nonce, operator_nonce: [0x71; 32], exit_delay: delay,
				unlock_hash, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: arca_covenant::Template::Vtxo1, owner: other_owner(31), value: 100_000,
				owner_nonce: [0x72; 32], operator_nonce: [0x82; 32], exit_delay: delay,
				unlock_hash: [0x92; 32], htlc: None, order: None, landing: None, channel: None,
			},
		];
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &leaves).unwrap();
		let round_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![issuance_in],
			output: vec![
				tree.batch_output().txout(),
				elements::TxOut {
					asset: confidential::Asset::Explicit(token),
					value: confidential::Value::Explicit(1),
					nonce: confidential::Nonce::Null,
					script_pubkey: schedule.clock0_script_pubkey(),
					witness: Default::default(),
				},
			],
		};
		let round_txid = round_tx.txid().to_string();
		let leaf_rec = tree.record(0);
		let leaf_valid = leaf_rec.validate(&round_tx, &WalletPolicy::new(chain, op, now), &leaf_owner, &leaf_nonce).unwrap();
		let leaf_kp = keys.leaf(&leaf_nonce).unwrap();
		let leaf_auths = super::super::round::NewValid::Tree(leaf_valid.clone()).sign_auths(&leaf_kp, now);
		let batch_coin_rec = CoinRecord::Leaf { record: leaf_rec, preimage, auths: leaf_auths };
		let batch_leaf_id = leaf_valid.leaf_id.to_string();

		// 2. Build a transfer coin whose base is final.
		let (xfer_rec, xfer_valid, xfer_tx, xfer_nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 90_000, 1, 0x31);
		let xfer_id = xfer_valid.id.to_string();

		let (node, _) = mock_pay_node(vec![round_tx.clone(), xfer_tx.clone()], Some((asset, 100_000_000)));
		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-follow-standing-swap", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", "http://127.0.0.1:1"), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		store.put_tx(&round_txid, &elements::encode::serialize(&round_tx), "round").unwrap();
		store.put_tx(&xfer_tx.txid().to_string(), &elements::encode::serialize(&xfer_tx), "board").unwrap();

		store.put_nonce(&leaf_nonce, &leaf_owner.serialize(), "refresh").unwrap();
		store.use_nonce(&leaf_nonce, &batch_leaf_id).unwrap();
		store.put_coin(&CoinRow {
			leaf_id: batch_leaf_id.clone(), owner_nonce: leaf_nonce, kind: "batch".into(),
			asset: asset.to_string(), value: leaf_valid.branch.entry.value, record: batch_coin_rec.to_bytes().unwrap(),
			salt: leaf_valid.branch.leaf.salt, state: "lost".into(), note: "reorged out".into(),
			expiry: 1_800_000_000 + 28 * 86_400, bases: vec![round_txid.clone()], spent_by: None,
		}).unwrap();

		let xfer_owner = keys.leaf_xonly(&xfer_nonce).unwrap();
		store.put_nonce(&xfer_nonce, &xfer_owner.serialize(), "transfer").unwrap();
		store.use_nonce(&xfer_nonce, &xfer_id).unwrap();
		store.put_coin(&CoinRow {
			leaf_id: xfer_id.clone(), owner_nonce: xfer_nonce, kind: "transfer".into(),
			asset: asset.to_string(), value: xfer_valid.value, record: xfer_rec.to_bytes().unwrap(),
			salt: xfer_valid.leaf.salt, state: "lost".into(), note: "reorged out".into(),
			expiry: u32::MAX, bases: vec![xfer_tx.txid().to_string()], spent_by: None,
		}).unwrap();

		// Participation + forfeit pointing to round_txid + unlock_hash so follow_standing_rounds visits batch_leaf_id.
		let pid = hex(&[0x77; 32]);
		let old_id = hex(&[0x78; 32]);
		store.put_participation(&pid, "{}", &json!([old_id]).to_string(), "[]").unwrap();
		store.set_participation(&pid, "released", Some(&hex(&preimage)), Some(&round_txid)).unwrap();
		store.put_forfeit(&super::super::store::ForfeitRow {
			leaf_id: old_id, participation: pid, round: round_txid.clone(),
			connector_vout: 0, unlock_hash: hex(&unlock_hash),
			refund_units: 254, margin: 0, from_height: 0,
			state: "settled".into(), note: String::new(),
		}).unwrap();

		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": batch_leaf_id}, {"leaf_id": xfer_id}], "outputs": []}).to_string();
		store.put_swap("s_reorg", "taker", &offer).unwrap();
		store.set_swap("s_reorg", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		let changes = w.follow_standing_rounds().unwrap();
		assert!(!changes.is_empty(), "expected revival changes");
		let b_after = w.store.coin(&batch_leaf_id).unwrap().unwrap();
		let x_after = w.store.coin(&xfer_id).unwrap().unwrap();
		assert_eq!((b_after.state.as_str(), b_after.note.as_str()), ("offered", "swap s_reorg"),
			"lost batch leaf of accepted swap must revive as offered, not live");
		assert_eq!((x_after.state.as_str(), x_after.note.as_str()), ("offered", "swap s_reorg"),
			"lost transfer coin of accepted swap must revive as offered, not live");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `withdraw_waited` (and `progress_participations` during `sync`) must
	/// skip a pending swap-cancel refresh participation even after
	/// `WITHDRAW_AFTER` seconds have elapsed.
	#[test]
	fn withdraw_waited_skips_pending_swap_cancel_refresh() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[45; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[45; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let (rec, valid, tx, nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 5, 0x15);
		let cid = valid.id.to_string();
		let (node, _) = mock_pay_node(vec![tx.clone()], Some((asset, 100_000_000)));
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [{"asset": asset.to_string(), "min_leaf": "1000"}],
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4, "max_margin_multiple": 25,
				"refresh_ppm": 0, "refresh_base": "0",
			},
			"participations": {"withdraw": true},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let withdraw_calls = Arc::new(AtomicUsize::new(0));
		let withdraw_bg = withdraw_calls.clone();
		let info_bg = info.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let body = if first.contains("/v1/info") {
					info_bg.to_string()
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string()
				} else if first.contains("/v1/withdraw_participation") {
					withdraw_bg.fetch_add(1, Ordering::SeqCst);
					json!({"state": "void", "inputs": []}).to_string()
				} else if first.contains("/v1/participation_status") {
					json!({"state": "pending", "waiting": "operator funds"}).to_string()
				} else {
					"{}".into()
				};
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-withdraw-waited-swap", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let owner = keys.leaf_xonly(&nonce).unwrap();
		store.put_nonce(&nonce, &owner.serialize(), "transfer").unwrap();
		store.use_nonce(&nonce, &cid).unwrap();
		let pid = hex(&[0x61; 32]);
		store.put_coin(&CoinRow {
			leaf_id: cid.clone(), owner_nonce: nonce, kind: "transfer".into(),
			asset: asset.to_string(), value: valid.value, record: rec.to_bytes().unwrap(),
			salt: valid.leaf.salt, state: "given".into(), note: format!("participation {}", pid),
			expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
		}).unwrap();
		store.put_participation(
			&pid,
			&json!({"inputs": [{"leaf_id": cid}], "outputs": [{"leaf": {}}]}).to_string(),
			&json!([cid]).to_string(),
			"[]",
		).unwrap();
		store.set_participation(&pid, "pending", None, None).unwrap();
		// Mark received timestamp well past WITHDRAW_AFTER so a normal refresh would be withdrawn.
		store.set_meta(&format!("refresh-received:{}", pid), "1").unwrap();
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": cid}], "outputs": []}).to_string();
		store.put_swap("s_wait", "taker", &offer).unwrap();
		store.set_swap("s_wait", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let st = json!({"state": "pending", "waiting": "operator funds"});
		assert!(w.withdraw_waited(&pid, &st).unwrap().is_none(), "withdraw_waited must skip swap-cancel refresh");
		let _ = w.progress_participations().unwrap();
		assert_eq!(withdraw_calls.load(Ordering::SeqCst), 0, "must not call withdraw_participation on swap-cancel refresh");
		assert_eq!(w.store.coin(&cid).unwrap().unwrap().state, "given");
		assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "pending");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Retrying `swap_cancel` on an acceptance where one coin is already
	/// `"given"` in a refresh and another coin is `"offered"` (either deep at
	/// `depth_limit` or dust below margins) must return the idempotent
	/// `in_flight` answer (`cancelled: false, acceptance_stands: true`) without
	/// posting a doomed `cosign_transfer`, burning a nonce, or failing with a
	/// margin error.
	#[test]
	fn swap_cancel_retry_with_in_flight_and_deep_or_dust_coin_returns_in_flight_without_cosign() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[46; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[46; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let (rec1, valid1, tx1, nonce1) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 5, 0x10);
		let (rec2, valid2, tx2, nonce2) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 5, 0x30);
		let (rec3, valid3, tx3, nonce3) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 5, 0x50);
		let (rec4, valid4, tx4, nonce4) = make_coin_at_depth(&keys, &op_key, genesis, asset, 50, 0, 0x70);
		let id1 = valid1.id.to_string();
		let id2 = valid2.id.to_string();
		let id3 = valid3.id.to_string();
		let id4 = valid4.id.to_string();
		let (node, _) = mock_pay_node(vec![tx1.clone(), tx2.clone(), tx3.clone(), tx4.clone()], Some((asset, 100_000_000)));
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [{"asset": asset.to_string(), "min_leaf": "1000"}],
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4, "max_margin_multiple": 25,
				"refresh_ppm": 0, "refresh_base": "0",
			},
			"participations": {"withdraw": true},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let cosign_calls = Arc::new(AtomicUsize::new(0));
		let cosign_bg = cosign_calls.clone();
		let info_bg = info.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/cosign_transfer") {
					cosign_bg.fetch_add(1, Ordering::SeqCst);
					("422 Unprocessable Entity", json!({"error": {"code": "depth_limit", "message": "deep"}}).to_string())
				} else {
					("200 OK", "{}".into())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-in-flight-partial", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		for (cid, rec, valid, tx, nonce, state, note) in [
			(&id1, &rec1, &valid1, &tx1, nonce1, "given", "participation p1"),
			(&id2, &rec2, &valid2, &tx2, nonce2, "offered", "swap s_p_deep"),
			(&id3, &rec3, &valid3, &tx3, nonce3, "given", "participation p2"),
			(&id4, &rec4, &valid4, &tx4, nonce4, "offered", "swap s_p_dust"),
		] {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			store.put_nonce(&nonce, &owner.serialize(), "transfer").unwrap();
			store.use_nonce(&nonce, cid).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: cid.clone(), owner_nonce: nonce, kind: "transfer".into(),
				asset: asset.to_string(), value: valid.value, record: rec.to_bytes().unwrap(),
				salt: valid.leaf.salt, state: state.into(), note: note.into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		store.put_swap("s_p_deep", "taker", &offer).unwrap();
		store.set_swap("s_p_deep", "accepted", Some(&json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": id1}, {"leaf_id": id2}], "outputs": []}).to_string())).unwrap();
		store.put_swap("s_p_dust", "taker", &offer).unwrap();
		store.set_swap("s_p_dust", "accepted", Some(&json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": id3}, {"leaf_id": id4}], "outputs": []}).to_string())).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let nonces_before = w.store.nonces().unwrap().len();

		let r_deep = w.swap_cancel("s_p_deep").unwrap();
		assert_eq!(r_deep["cancelled"], json!(false), "{}", r_deep);
		assert_eq!(r_deep["acceptance_stands"], json!(true), "{}", r_deep);
		assert!(r_deep.get("error").is_none(), "must not return error: {}", r_deep);
		assert_eq!(r_deep["coins"], json!([{"leaf_id": id1, "state": "given"}]), "{}", r_deep);

		let r_dust = w.swap_cancel("s_p_dust").unwrap();
		assert_eq!(r_dust["cancelled"], json!(false), "{}", r_dust);
		assert_eq!(r_dust["acceptance_stands"], json!(true), "{}", r_dust);
		assert!(r_dust.get("error").is_none(), "must not fail with margin error: {}", r_dust);
		assert_eq!(r_dust["coins"], json!([{"leaf_id": id3, "state": "given"}]), "{}", r_dust);

		assert_eq!(cosign_calls.load(Ordering::SeqCst), 0, "must not post doomed cosign_transfer while refresh is in flight");
		assert_eq!(w.store.nonces().unwrap().len(), nonces_before, "must not burn nonces on idempotent in-flight retry");
		assert_eq!((w.store.coin(&id2).unwrap().unwrap().state.as_str(), w.store.coin(&id2).unwrap().unwrap().note.as_str()),
			("offered", "swap s_p_deep"));
		assert_eq!((w.store.coin(&id4).unwrap().unwrap().state.as_str(), w.store.coin(&id4).unwrap().unwrap().note.as_str()),
			("offered", "swap s_p_dust"));

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// When `swap_cancel_sending` retries a standing `"requested"`
	/// transfer after an earlier `Unreachable` and receives `depth_limit`, it
	/// falls straight into `swap_cancel_refresh` without posting a duplicate
	/// doomed `cosign_transfer`.
	#[test]
	fn swap_cancel_sending_depth_limit_falls_straight_into_refresh() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::Arc;

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[47; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[47; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let (rec, valid, tx, nonce) = make_coin_at_depth(&keys, &op_key, genesis, asset, 100_000, 5, 0x17);
		let cid = valid.id.to_string();
		let (node, _) = mock_pay_node(vec![tx.clone()], Some((asset, 100_000_000)));
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [{"asset": asset.to_string(), "min_leaf": "1000"}],
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4, "max_margin_multiple": 25,
				"refresh_ppm": 0, "refresh_base": "0",
			},
			"participations": {"withdraw": true},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let cosign_calls = Arc::new(AtomicUsize::new(0));
		let submit_calls = Arc::new(AtomicUsize::new(0));
		let cosign_bg = cosign_calls.clone();
		let submit_bg = submit_calls.clone();
		let info_bg = info.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/cosign_transfer") {
					cosign_bg.fetch_add(1, Ordering::SeqCst);
					("422 Unprocessable Entity", json!({"error": {"code": "depth_limit", "message": "new coins would be 6 deep, limit 5"}}).to_string())
				} else if first.contains("/v1/submit_participation") {
					submit_bg.fetch_add(1, Ordering::SeqCst);
					("200 OK", json!({"state": "pending"}).to_string())
				} else {
					("200 OK", "{}".into())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-sending-depth", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		let owner = keys.leaf_xonly(&nonce).unwrap();
		store.put_nonce(&nonce, &owner.serialize(), "transfer").unwrap();
		store.use_nonce(&nonce, &cid).unwrap();
		let req_id = store.put_transfer(&json!({"inputs": [{"leaf_id": cid}], "outputs": []}).to_string(), &json!([cid]).to_string()).unwrap();
		store.put_coin(&CoinRow {
			leaf_id: cid.clone(), owner_nonce: nonce, kind: "transfer".into(),
			asset: asset.to_string(), value: valid.value, record: rec.to_bytes().unwrap(),
			salt: valid.leaf.salt, state: "sending".into(), note: format!("transfer request {}", req_id),
			expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
		}).unwrap();
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": cid}], "outputs": []}).to_string();
		store.put_swap("s_send_depth", "taker", &offer).unwrap();
		store.set_swap("s_send_depth", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let ans = w.swap_cancel("s_send_depth").unwrap();
		assert_eq!(ans["cancelled"], json!(false), "{}", ans);
		assert_eq!(ans["acceptance_stands"], json!(true), "{}", ans);
		assert!(ans.get("refresh").is_some(), "expected direct refresh fallback: {}", ans);
		assert_eq!(cosign_calls.load(Ordering::SeqCst), 1, "must post cosign_transfer only once (no duplicate doomed retry)");
		assert_eq!(submit_calls.load(Ordering::SeqCst), 1, "expected round refresh submission");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// When `swap_cancel_refresh` submits a multi-coin participation and
	/// receives a non-spent `Error::Server` refusal (e.g., one coin `lapsed`),
	/// it restores `"offered"` and falls back to single-coin refresh
	/// largest-first, succeeding on the valid coin while keeping the refused
	/// coin `"offered"`.
	#[test]
	fn swap_cancel_refresh_multi_coin_server_refusal_falls_back_single_coin_largest_first() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::{Arc, Mutex};

		let _serial = super::super::chain::gap_serial();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(
			&elements::secp256k1_zkp::Secp256k1::new(), &[48; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let keys = super::super::keys::Keys::new(mnemonic, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[48; 32]).unwrap();

		let (_, genesis) = mock_pay_node(vec![], None);
		let (rec_bad, valid_bad, tx_bad, nonce_bad) = make_coin_at_depth(&keys, &op_key, genesis, asset, 120_000, 5, 0x18);
		let (rec_ok, valid_ok, tx_ok, nonce_ok) = make_coin_at_depth(&keys, &op_key, genesis, asset, 80_000, 5, 0x48);
		let id_bad = valid_bad.id.to_string();
		let id_ok = valid_ok.id.to_string();
		let (node, _) = mock_pay_node(vec![tx_bad.clone(), tx_ok.clone()], Some((asset, 100_000_000)));
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"assets": [{"asset": asset.to_string(), "min_leaf": "1000"}],
			"fees": {
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
				"margin_multiple": 4, "max_margin_multiple": 25,
				"refresh_ppm": 0, "refresh_base": "0",
			},
			"participations": {"withdraw": true},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});
		let attempts: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(vec![]));
		let attempts_bg = attempts.clone();
		let id_bad_bg = id_bad.clone();
		let info_bg = info.clone();
		let op_key_bg = op_key;
		let genesis_bg = genesis;
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				let mut req_bytes = vec![0u8; length];
				if length > 0 {
					let _ = reader.read_exact(&mut req_bytes);
				}
				let (status, body) = if first.contains("/v1/info") {
					("200 OK", info_bg.to_string())
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let end_hash = [0u8; 32];
					let digest = super::super::client::record_end_digest(&arca_covenant::Chain::new(genesis_bg), 0, &end_hash, &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_key_bg, &digest, &[1; 32]);
					("200 OK", json!({
						"end": {"entry": 0, "hash": hex(&end_hash), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null,
					}).to_string())
				} else if first.contains("/v1/cosign_transfer") {
					("422 Unprocessable Entity", json!({"error": {"code": "depth_limit", "message": "deep"}}).to_string())
				} else if first.contains("/v1/submit_participation") {
					let req: Value = serde_json::from_slice(&req_bytes).unwrap_or(Value::Null);
					let ins: Vec<String> = req["inputs"].as_array().into_iter().flatten()
						.filter_map(|i| i["leaf_id"].as_str().map(str::to_string)).collect();
					attempts_bg.lock().unwrap().push(ins.clone());
					if ins.contains(&id_bad_bg) {
						("400 Bad Request", json!({"error": {"code": "lapsed", "message": "past exit deadline"}}).to_string())
					} else {
						("200 OK", json!({"state": "pending"}).to_string())
					}
				} else {
					("200 OK", "{}".into())
				};
				let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, body.len(), body);
			}
		});

		let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-refresh-fallback-single", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		for (k, v) in [
			("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
			("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		for (cid, rec, valid, tx, nonce) in [
			(&id_ok, &rec_ok, &valid_ok, &tx_ok, nonce_ok),
			(&id_bad, &rec_bad, &valid_bad, &tx_bad, nonce_bad),
		] {
			let owner = keys.leaf_xonly(&nonce).unwrap();
			store.put_nonce(&nonce, &owner.serialize(), "transfer").unwrap();
			store.use_nonce(&nonce, cid).unwrap();
			store.put_coin(&CoinRow {
				leaf_id: cid.clone(), owner_nonce: nonce, kind: "transfer".into(),
				asset: asset.to_string(), value: valid.value, record: rec.to_bytes().unwrap(),
				salt: valid.leaf.salt, state: "offered".into(), note: "swap s_fb".into(),
				expiry: u32::MAX, bases: vec![tx.txid().to_string()], spent_by: None,
			}).unwrap();
		}
		let offer = json!({"inputs": [{"leaf_id": "maker-coin"}], "outputs": []}).to_string();
		let accept = json!({"inputs": [{"leaf_id": "maker-coin"}, {"leaf_id": id_ok}, {"leaf_id": id_bad}], "outputs": []}).to_string();
		store.put_swap("s_fb", "taker", &offer).unwrap();
		store.set_swap("s_fb", "accepted", Some(&accept)).unwrap();
		drop(store);

		let mut w = Wallet::open(&dir).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
		let ans = w.swap_cancel("s_fb").unwrap();
		assert_eq!(ans["cancelled"], json!(false), "{}", ans);
		assert_eq!(ans["acceptance_stands"], json!(true), "{}", ans);
		assert!(ans.get("refresh").is_some(), "expected single-coin fallback refresh to succeed: {}", ans);
		let log = attempts.lock().unwrap().clone();
		assert_eq!(log.len(), 3, "expected multi-coin, then largest single (bad), then next single (ok): {:?}", log);
		assert_eq!(log[0].len(), 2);
		assert_eq!(log[1], vec![id_bad.clone()]);
		assert_eq!(log[2], vec![id_ok.clone()]);
		assert_eq!(w.store.coin(&id_ok).unwrap().unwrap().state, "given");
		let bad_after = w.store.coin(&id_bad).unwrap().unwrap();
		assert_eq!((bad_after.state.as_str(), bad_after.note.as_str()), ("offered", "swap s_fb"));

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Issue #780: a coin read from the mailbox that the wallet does not hold,
	/// whose board is spent on the chain, is checked for a final spend that
	/// cut its path without reading every block since the board: the spend
	/// the path names is read by its id, any other looked for within the
	/// coin's exit window of blocks, and a search cut short there calls no
	/// spend a cut.
	mod board_spent_780 {
		use super::*;
		use std::collections::{HashMap, HashSet};
		use std::sync::atomic::{AtomicU64, Ordering};
		use std::sync::{Arc, Mutex};

		use arca_covenant::ValidOrigin;
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		use elements::{BlockHash, Transaction, Txid};

		use crate::arca::exit::{exit_window_blocks, Cut};
		use crate::arca::wallet::wallet_at_for_tests;

		/// The tip of every chain here.
		const TIP: u64 = 6_000;
		/// The board's height: 5,900 blocks below the tip.
		const BOARD_AT: u64 = 100;

		/// A node holding a chain of blocks `0..=TIP`, which counts every
		/// request by method and keeps the highest height of a block any
		/// request named (by its height or its hash). It serves no block
		/// above `serves_to` (by default all of them): such a request fails
		/// as a node that is not ready to answer fails it, an answer no view
		/// keeps (-28, warming up).
		struct Node {
			url: String,
			asked: Arc<Mutex<HashMap<String, u64>>>,
			top_read: Arc<AtomicU64>,
			serves_to: Arc<AtomicU64>,
		}

		impl Node {
			fn asked(&self, method: &str) -> u64 {
				self.asked.lock().unwrap().get(method).copied().unwrap_or(0)
			}

			/// Every block read: by its height, or by its hash.
			fn blocks_read(&self) -> u64 {
				self.asked("getblock") + self.asked("getblockhash")
			}

			fn top_read(&self) -> u64 {
				self.top_read.load(Ordering::SeqCst)
			}

			/// Serves no block above `height` from now on.
			fn serve_to(&self, height: u64) {
				self.serves_to.store(height, Ordering::SeqCst);
			}
		}

		/// The block at `height` above `prev`, holding `txs` after a coinbase
		/// of its own, its merkle root committing to them.
		fn block(height: u64, prev: BlockHash, txs: Vec<Transaction>) -> elements::Block {
			let coinbase = Transaction {
				version: 2,
				lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output: OutPoint::null(),
					script_sig: Script::from(height.to_le_bytes().to_vec()),
					sequence: elements::Sequence::MAX,
					..Default::default()
				}],
				output: vec![elements::TxOut::default()],
			};
			let mut txdata = vec![coinbase];
			txdata.extend(txs);
			let mut level: Vec<[u8; 32]> = txdata.iter().map(|t| t.txid().to_byte_array()).collect();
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
			elements::Block {
				header: elements::BlockHeader {
					version: 0x20000000,
					prev_blockhash: prev,
					merkle_root: elements::TxMerkleNode::from_byte_array(level[0]),
					time: 1_800_000_000 + height as u32 * 60,
					height: height as u32,
					ext: Default::default(),
					bitcoin_anchor: Some((0, BlockHash::all_zeros())),
					pos_witness: None,
				},
				txdata,
			}
		}

		/// A node whose active chain is `genesis` and the blocks above it to
		/// `TIP`, each of `txs` in the block at its height, every output no
		/// transaction of the chain spends unspent; its blocks certified, so
		/// final, when `certified`. It answers what a mailbox read asks.
		fn node(genesis: &elements::Block, txs: Vec<(u64, Transaction)>, certified: bool, asset: AssetId) -> Node {
			let mut by_height: HashMap<u64, Vec<Transaction>> = HashMap::new();
			for (h, t) in txs {
				by_height.entry(h).or_default().push(t);
			}
			let mut blocks = vec![genesis.clone()];
			for h in 1..=TIP {
				let prev = blocks.last().unwrap().block_hash();
				blocks.push(block(h, prev, by_height.remove(&h).unwrap_or_default()));
			}
			assert!(by_height.is_empty(), "a transaction above the tip");
			let hashes: Vec<BlockHash> = blocks.iter().map(|b| b.block_hash()).collect();
			let height_of: HashMap<String, u64> = hashes.iter().enumerate().map(|(h, b)| (b.to_string(), h as u64)).collect();
			let block_hex: HashMap<String, String> = blocks.iter().map(|b| (b.block_hash().to_string(), hex(&elements::encode::serialize(b)))).collect();
			let header_hex: HashMap<String, String> = blocks.iter().map(|b| (b.block_hash().to_string(), hex(&elements::encode::serialize(&b.header)))).collect();
			let time_of: Vec<u32> = blocks.iter().map(|b| b.header.time).collect();
			let mut txs_at: HashMap<Txid, (Transaction, u64)> = HashMap::new();
			let mut spent: HashSet<OutPoint> = HashSet::new();
			for (h, b) in blocks.iter().enumerate() {
				for t in b.txdata.iter().skip(1) {
					txs_at.insert(t.txid(), (t.clone(), h as u64));
					spent.extend(t.input.iter().map(|i| i.previous_output));
				}
			}
			let unspent: Vec<(OutPoint, elements::TxOut, u64)> = txs_at.values()
				.flat_map(|(t, h)| t.output.iter().enumerate().map(move |(v, o)| (OutPoint::new(t.txid(), v as u32), o.clone(), *h)))
				.filter(|(op, o, _)| !spent.contains(op) && !o.script_pubkey.is_empty())
				.collect();
			let tip_hash = hashes[TIP as usize].to_string();
			let asked = Arc::new(Mutex::new(HashMap::<String, u64>::new()));
			let top_read = Arc::new(AtomicU64::new(0));
			let serves_to = Arc::new(AtomicU64::new(u64::MAX));
			let (asked_srv, top_srv, serves_srv) = (asked.clone(), top_read.clone(), serves_to.clone());
			let answer = move |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or("").to_string());
				*asked_srv.lock().unwrap().entry(method.clone()).or_default() += 1;
				let p = &call["params"];
				let not_found = |code: i64, message: &str| json!({"id": id, "result": null, "error": {"code": code, "message": message}});
				let named = match method.as_str() {
					"getblockhash" => p[0].as_u64(),
					"getblock" => p[0].as_str().and_then(|h| height_of.get(h).copied()),
					_ => None,
				};
				if named.is_some_and(|h| h > serves_srv.load(Ordering::SeqCst)) {
					return not_found(-28, "Loading block index...");
				}
				let result = match method.as_str() {
					"getblockchaininfo" => json!({"chain": "elementsregtest", "blocks": TIP, "headers": TIP, "bestblockhash": tip_hash,
						"mediantime": time_of[TIP as usize], "initialblockdownload": false}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" | "getsupervisedassets" => json!([]),
					"dumpassetlabels" => json!({}),
					"getmempoolinfo" => json!({"mempoolminfee": 0.00001, "minrelaytxfee": 0.00001}),
					"getfeeexchangerates" => json!({asset.to_string(): 100_000_000u64}),
					"getblockhash" => match p[0].as_u64().filter(|h| *h <= TIP) {
						Some(h) => {
							top_srv.fetch_max(h, Ordering::SeqCst);
							json!(hashes[h as usize].to_string())
						},
						None => return not_found(-8, "Block height out of range"),
					},
					"getblock" => match p[0].as_str().and_then(|h| block_hex.get(h).map(|x| (h, x))) {
						Some((h, x)) => {
							top_srv.fetch_max(height_of[h], Ordering::SeqCst);
							json!(x)
						},
						None => return not_found(-5, "Block not found"),
					},
					"getblockheader" => {
						let Some(h) = p[0].as_str().and_then(|h| height_of.get(h).copied()) else { return not_found(-5, "Block not found") };
						if p.get(1) == Some(&json!(false)) {
							json!(header_hex[p[0].as_str().unwrap()])
						} else {
							json!({"hash": p[0], "height": h, "confirmations": TIP - h + 1, "time": time_of[h as usize],
								"mediantime": time_of[h as usize], "poscertified": certified})
						}
					},
					"gettxout" => {
						let op = Txid::from_str(p[0].as_str().unwrap_or("")).ok().map(|t| OutPoint::new(t, p[1].as_u64().unwrap_or(0) as u32));
						match op.and_then(|op| unspent.iter().find(|(u, _, _)| *u == op)) {
							Some((_, o, h)) => json!({"bestblock": tip_hash, "confirmations": TIP - h + 1, "value": o.value.explicit().unwrap_or(0)}),
							None => Value::Null,
						}
					},
					"getrawtransaction" => {
						let Some((t, h)) = Txid::from_str(p[0].as_str().unwrap_or("")).ok().and_then(|t| txs_at.get(&t)) else {
							return not_found(-5, "No such mempool or blockchain transaction");
						};
						let x = hex(&elements::encode::serialize(t));
						if p.get(1) == Some(&json!(true)) {
							json!({"txid": t.txid().to_string(), "hex": x, "blockhash": hashes[*h as usize].to_string(), "confirmations": TIP - h + 1})
						} else {
							json!(x)
						}
					},
					"scantxoutset" => {
						let wanted: Vec<Script> = p[1].as_array().cloned().unwrap_or_default().iter()
							.filter_map(|d| d.as_str()?.strip_prefix("raw(")?.strip_suffix(')').map(|h| Script::from(unhex(h).unwrap()))).collect();
						let found: Vec<Value> = unspent.iter().filter(|(_, o, _)| wanted.contains(&o.script_pubkey)).map(|(op, o, h)| json!({
							"txid": op.txid.to_string(), "vout": op.vout, "scriptPubKey": hex(o.script_pubkey.as_bytes()), "height": h})).collect();
						json!({"success": true, "bestblock": tip_hash, "unspents": found})
					},
					"getmempoolentry" => return not_found(-5, "Transaction not in mempool"),
					other => return not_found(-32601, &format!("Method not found: {}", other)),
				};
				json!({"id": id, "result": result, "error": null})
			};
			let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
			let url = format!("http://{}/", listener.local_addr().unwrap());
			std::thread::spawn(move || {
				use std::io::{BufRead, BufReader, Read, Write};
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
			Node { url, asked, top_read, serves_to }
		}

		/// A sender's board at `BOARD_AT`, and a transfer out of round from it
		/// to the leaf `owner`, `nonce`: the coin, resolved, and its record.
		struct Paid {
			genesis: elements::Block,
			asset: AssetId,
			board_tx: Transaction,
			/// The board's output, where its record names it.
			board_at: OutPoint,
			/// The board coin's leaf: what its conversion pays.
			leaf: elements::TxOut,
			/// The coin's checkpoint of the board coin.
			checkpoint: elements::TxOut,
			coin: ValidCoin,
			id: String,
			bytes: Vec<u8>,
			/// The board coin's id, which the operator's records know it by.
			board_leaf: String,
		}

		fn paid(owner: XOnlyPublicKey, nonce: [u8; 32], mailbox: XOnlyPublicKey) -> Paid {
			paid_with(owner, nonce, mailbox, None)
		}

		/// [`paid`], to a leaf under `htlc` when given.
		fn paid_with(owner: XOnlyPublicKey, nonce: [u8; 32], mailbox: XOnlyPublicKey, htlc: Option<arca_covenant::HtlcTerms>) -> Paid {
			let secp = Secp256k1::new();
			let op_key = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
			let op = op_key.x_only_public_key().0;
			let sender = Keypair::from_seckey_slice(&secp, &[0x55; 32]).unwrap();
			let asset = AssetId::from_slice(&[9; 32]).unwrap();
			let genesis = block(0, BlockHash::all_zeros(), vec![]);
			let chain = arca_covenant::Chain::new(genesis.block_hash());
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner: sender.x_only_public_key().0, owner_nonce: [0x51; 32], operator_nonce: [0x52; 32],
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value: 100_000, chain, operator: op, landing: None,
			};
			let board_tx = Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			let leaf = NewLeaf { lock_landing: None,
				lock: None, v2: false, owner, owner_nonce: nonce, creator_nonce: [0xe2; 32],
				exit_delay: RelativeTime::from_units(254).unwrap(), htlc, landing: None,
			};
			let (_, records) = build_signed_transfer(&[(&board, &board_tx, 99_000, &sender)], &[(asset, 98_000, leaf, mailbox)], &op_key,
				genesis.block_hash());
			let (id, bytes) = records.into_iter().next().unwrap();
			let policy = WalletPolicy::new(chain, op, arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap());
			let coin = CoinRecord::from_bytes(&bytes).unwrap().resolve(std::slice::from_ref(&board_tx), &policy).unwrap();
			let ValidOrigin::Transfer { inputs, .. } = &coin.origin else { panic!("a transfer") };
			let (leaf, checkpoint) = (inputs[0].coin.output().txout(), inputs[0].checkpoint_output().txout());
			assert_eq!(inputs[0].coin.board().map(|(_, at)| at), Some(OutPoint::new(board_tx.txid(), 0)));
			let board_leaf = inputs[0].coin.id.to_string();
			Paid { board_at: OutPoint::new(board_tx.txid(), 0), genesis, asset, board_tx, leaf, checkpoint, coin, id, bytes, board_leaf }
		}

		/// An operator that answers `board_status` for the board of `p` as its
		/// records name it (the board's transaction and output), and every
		/// other request with `info`.
		fn operator(p: &Paid, info: Value) -> String {
			use std::io::{Read, Write};
			let status = json!({"leaf_id": p.board_leaf, "txid": p.board_tx.txid().to_string(), "vout": 0, "state": "credited",
				"finality": "final"}).to_string();
			let info = info.to_string();
			let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
			let addr = l.local_addr().unwrap();
			std::thread::spawn(move || {
				for c in l.incoming() {
					let Ok(mut c) = c else { continue };
					let mut got = vec![];
					let mut buf = [0u8; 4096];
					loop {
						let Ok(n) = c.read(&mut buf) else { break };
						if n == 0 {
							break;
						}
						got.extend_from_slice(&buf[..n]);
						let text = String::from_utf8_lossy(&got).to_string();
						if let Some(end) = text.find("\r\n\r\n") {
							let len = text[..end].lines().find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:")
								.map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
							if got.len() >= end + 4 + len {
								break;
							}
						}
					}
					let first = String::from_utf8_lossy(&got).lines().next().unwrap_or("").to_string();
					let b = if first.contains("/v1/board_status") { &status } else { &info };
					let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						b.len(), b);
				}
			});
			format!("http://{}", addr)
		}

		/// A transaction spending `from` and paying `to`.
		fn spend(from: &[OutPoint], to: Vec<elements::TxOut>) -> Transaction {
			Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: from.iter().map(|o| elements::TxIn { previous_output: *o, ..Default::default() }).collect(),
				output: to,
			}
		}

		/// An output of `value` to a key none of the coin's path holds.
		fn elsewhere(asset: AssetId, value: u64, k: u8) -> elements::TxOut {
			let mut s = vec![0x00, 0x14];
			s.extend([k; 20]);
			ExplicitOutput::new(asset, value, Script::from(s)).txout()
		}

		/// A fee coin at height 99, for a spend that carries one.
		fn fee_coin(asset: AssetId, k: u8) -> Transaction {
			spend(&[OutPoint::new(Txid::from_byte_array([k; 32]), 0)], vec![elsewhere(asset, 5_000, k)])
		}

		/// The coin of `p` checked on a node holding the board and `txs`
		/// (their blocks `certified`), by a wallet that has never read the
		/// chain: what the check found, and the node.
		fn check(p: &Paid, txs: Vec<(u64, Transaction)>, certified: bool) -> (Cut, Node) {
			let _serial = crate::arca::chain::gap_serial();
			let mut all = vec![(BOARD_AT, p.board_tx.clone())];
			all.extend(txs);
			let n = node(&p.genesis, all, certified, p.asset);
			let w = wallet_at_for_tests("http://127.0.0.1:1/", &n.url);
			let cut = w.final_cut(&p.coin).unwrap();
			(cut, n)
		}

		fn coin() -> Paid {
			let secp = Secp256k1::new();
			let recv = Keypair::from_seckey_slice(&secp, &[42; 32]).unwrap().x_only_public_key().0;
			paid(recv, [0xe1; 32], recv)
		}

		/// The coin's exit window: its board's delay of 254 units of 512
		/// seconds, a block a minute.
		#[test]
		fn the_exit_window_is_the_coins_longest_delay_in_blocks() {
			let p = coin();
			assert_eq!(exit_window_blocks(&p.coin), (254u64 * 512).div_ceil(60));
			assert_eq!(exit_window_blocks(&p.coin), 2_168);
		}

		/// While the board stands nothing of the path can be on the chain:
		/// one read of its output, no scan and no block.
		#[test]
		fn a_board_standing_reads_no_block() {
			let p = coin();
			let (cut, n) = check(&p, vec![], true);
			assert_eq!(cut, Cut { cut: false, short: false });
			assert_eq!((n.blocks_read(), n.asked("scantxoutset")), (0, 0));
		}

		/// The board converted 3,800 blocks above it, its leaf unspent: the
		/// conversion is named by the leaf it pays, found in the set of
		/// unspent outputs and read back by its id. No block is read, though
		/// it is far above the exit window, and the path is not cut.
		#[test]
		fn a_conversion_far_above_the_board_is_read_by_its_id() {
			let p = coin();
			let fee = fee_coin(p.asset, 0x31);
			let conv = spend(&[p.board_at, OutPoint::new(fee.txid(), 0)], vec![p.leaf.clone(), elsewhere(p.asset, 4_000, 0x32)]);
			let (cut, n) = check(&p, vec![(99, fee), (3_900, conv)], true);
			assert_eq!(cut, Cut { cut: false, short: false });
			// Only the 2 blocks containing the board and conversion are read (no chain scan across 3,800 blocks).
			assert!(n.asked("getblock") <= 2 && n.asked("getblockhash") <= 2,
				"only the named transactions' blocks are read: {:?}", n.asked.lock().unwrap());
		}

		/// The board converted, then the coin's checkpoint published on the
		/// leaf: both are named back from the checkpoint, unspent. No block
		/// is read; the path stands.
		#[test]
		fn a_checkpoint_on_the_converted_leaf_names_both_spends() {
			let p = coin();
			let conv = spend(&[p.board_at], vec![p.leaf.clone()]);
			let fee = fee_coin(p.asset, 0x33);
			let cp = spend(&[OutPoint::new(conv.txid(), 0), OutPoint::new(fee.txid(), 0)], vec![p.checkpoint.clone()]);
			let (cut, n) = check(&p, vec![(99, fee), (3_900, conv), (3_950, cp)], true);
			assert_eq!(cut, Cut { cut: false, short: false });
			// Only the 3 blocks containing the board, conversion, and checkpoint are read (no chain scan).
			assert!(n.asked("getblock") <= 3 && n.asked("getblockhash") <= 3, "{:?}", n.asked.lock().unwrap());
		}

		/// The board spent 200 blocks above it by a spend that is no step of
		/// the path (a forfeit the operator co-signed), final: found within
		/// the exit window, and the path is cut. Nothing above the window
		/// holding it is read.
		#[test]
		fn a_competing_spend_in_the_window_cuts_the_path() {
			let p = coin();
			let forfeit = spend(&[p.board_at], vec![elsewhere(p.asset, 99_000, 0x34)]);
			let (cut, n) = check(&p, vec![(300, forfeit.clone())], true);
			assert_eq!(cut, Cut { cut: true, short: false });
			assert!(n.top_read() < 300 + BATCH_MOST_780, "read up to {}", n.top_read());
			// Not final: found, and no cut yet.
			let (cut, _) = check(&p, vec![(300, forfeit)], false);
			assert_eq!(cut, Cut { cut: false, short: false });
		}

		/// The board converted in the window, then its leaf taken by a spend
		/// that is no step of the path (its owner's claim past the delay),
		/// final: both are found within the window, and the path is cut.
		#[test]
		fn a_claim_of_the_converted_leaf_in_the_window_cuts_the_path() {
			let p = coin();
			let conv = spend(&[p.board_at], vec![p.leaf.clone()]);
			let claim = spend(&[OutPoint::new(conv.txid(), 0)], vec![elsewhere(p.asset, 99_000, 0x35)]);
			let (cut, n) = check(&p, vec![(200, conv), (1_500, claim)], true);
			assert_eq!(cut, Cut { cut: true, short: false });
			assert!(n.top_read() < 1_500 + BATCH_MOST_780, "read up to {}", n.top_read());
		}

		/// The board spent 4,900 blocks above it by a spend that is no step
		/// of the path, final: beyond the exit window. The search reads the
		/// window's blocks and stops there, never the rest to the tip; it says
		/// it was cut short, and calls nothing a cut. The whole search an exit
		/// makes still finds the spend, and so does the check that decides a
		/// revival, which reads to the tip and calls it a cut.
		#[test]
		fn a_competing_spend_past_the_window_is_cut_short_not_called_a_cut() {
			let p = coin();
			let window = exit_window_blocks(&p.coin);
			let forfeit = spend(&[p.board_at], vec![elsewhere(p.asset, 99_000, 0x36)]);
			let _serial = crate::arca::chain::gap_serial();
			let n = node(&p.genesis, vec![(BOARD_AT, p.board_tx.clone()), (5_000, forfeit.clone())], true, p.asset);
			let w = wallet_at_for_tests("http://127.0.0.1:1/", &n.url);
			assert_eq!(w.final_cut(&p.coin).unwrap(), Cut { cut: false, short: true });
			assert_eq!(n.top_read(), BOARD_AT + window - 1, "the window's blocks are read, none above them");
			assert!(n.asked("getblock") <= window, "{} blocks read for a window of {}", n.asked("getblock"), window);
			let (_, by) = w.paid_elsewhere(&p.coin).unwrap().expect("the whole search finds the spend");
			assert_eq!(by, forfeit.txid());
			assert!(w.cut_by_final_spend(&p.coin).unwrap(), "the revival check reads past the window, and the spend there cuts the path");
			assert!(n.top_read() >= 5_000, "read up to {}", n.top_read());
		}

		const BATCH_MOST_780: u64 = crate::arca::chain::BATCH_MOST as u64;

		/// The coin read from the mailbox, its board converted 3,800 blocks
		/// above it and the tip 2,100 blocks above that: kept and taken home
		/// at once, and the whole read, its exit included, reads no block.
		/// The board is where the operator's records name it; the spend of its
		/// output, its conversion, where the coin's own path names it.
		#[test]
		fn a_mailbox_coin_on_a_board_converted_long_ago_reads_no_block() {
			let keys = crate::arca::keys::Keys::new(
				"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0, 1).unwrap();
			let nonce = [0xc1; 32];
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
			let p = paid(owner, nonce, mailbox);
			let fee = fee_coin(p.asset, 0x37);
			let conv = spend(&[p.board_at, OutPoint::new(fee.txid(), 0)], vec![p.leaf.clone()]);
			let _serial = crate::arca::chain::gap_serial();
			let n = node(&p.genesis, vec![(99, fee), (BOARD_AT, p.board_tx.clone()), (3_900, conv)], true, p.asset);
			let (w, out) = read(&p, &n, owner, nonce);
			let note = out["note"].as_str().unwrap_or("");
			assert!(note.contains("takes it home at once"), "{}", out);
			assert!(!note.contains("exit window"), "nothing was cut short: {}", out);
			// Only the 2 blocks containing the board and conversion are read (never scanning 3,800 blocks or up to TIP).
			assert!(n.asked("getblock") <= 2, "only the named transactions' blocks are read: {:?}; {}", n.asked.lock().unwrap(), out);
			assert!(n.asked("getblockhash") <= 2 && n.top_read() <= 3_900, "{:?} up to {}", n.asked.lock().unwrap(), n.top_read());
			// The check that decides a revival reuses the verified blocks: zero additional getblock calls.
			let before_revival = n.asked("getblock");
			assert!(!w.cut_by_final_spend(&p.coin).unwrap());
			assert_eq!(n.asked("getblock"), before_revival, "the revival check reads no additional block for a spend the path names: {:?}", n.asked.lock().unwrap());
		}

		/// The coin read from the mailbox, its board spent 4,900 blocks above
		/// it by a final spend that is no step of its path, beyond its exit
		/// window: the check reads the window and stops, calls no unseen spend
		/// a cut, and keeps the coin, saying its search was cut short; the
		/// exit then made at once reads the chain to the tip, finds the spend
		/// final, and holds the coin lost.
		#[test]
		fn a_mailbox_coin_cut_past_its_window_is_kept_and_its_exit_finds_the_cut() {
			let keys = crate::arca::keys::Keys::new(
				"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0, 1).unwrap();
			let nonce = [0xc2; 32];
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
			let p = paid(owner, nonce, mailbox);
			let forfeit = spend(&[p.board_at], vec![elsewhere(p.asset, 99_000, 0x38)]);
			let _serial = crate::arca::chain::gap_serial();
			let n = node(&p.genesis, vec![(BOARD_AT, p.board_tx.clone()), (5_000, forfeit.clone())], true, p.asset);
			let (w, out) = read(&p, &n, owner, nonce);
			let note = out["note"].as_str().unwrap_or("");
			assert!(note.contains(&format!("exit window of {} blocks", exit_window_blocks(&p.coin))), "{}", out);
			let c = w.store.coin(&p.id).unwrap().expect("the coin is kept");
			assert_eq!(c.state, "lost", "{}", out);
			assert!(c.note.contains(&forfeit.txid().to_string()) && c.note.contains("that spend is final"), "{}", c.note);
		}

		/// The coin read from the mailbox, its board spent 200 blocks above it
		/// by a final spend that is no step of its path: refused, the spend
		/// found within the exit window, nothing above the blocks holding it
		/// read.
		#[test]
		fn a_mailbox_coin_cut_in_its_window_is_refused() {
			let keys = crate::arca::keys::Keys::new(
				"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0, 1).unwrap();
			let nonce = [0xc3; 32];
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
			let p = paid(owner, nonce, mailbox);
			let forfeit = spend(&[p.board_at], vec![elsewhere(p.asset, 99_000, 0x39)]);
			let _serial = crate::arca::chain::gap_serial();
			let n = node(&p.genesis, vec![(BOARD_AT, p.board_tx.clone()), (300, forfeit)], true, p.asset);
			let mut w = wallet(&p, &n, owner, nonce);
			let e = w.accept_coin(&p.bytes, &p.id, "mailbox").unwrap_err().to_string();
			assert!(e.contains("a final spend that is no step of the coin's path has cut it"), "{}", e);
			assert!(w.store.coin(&p.id).unwrap().is_none());
			assert!(n.top_read() < 300 + BATCH_MOST_780, "read up to {}", n.top_read());
		}

		/// The coin read from the mailbox, its board spent 4,900 blocks above
		/// it by a final spend beyond its exit window, held lost once its exit
		/// found that spend: when a round or board it rests on is final again,
		/// the check that decides whether it is the wallet's again reads the
		/// chain to the tip, not the window alone, finds the spend, and leaves
		/// it lost. A search cut short at the window would have found nothing,
		/// and made it live.
		#[test]
		fn a_coin_cut_past_its_window_is_never_revived() {
			let keys = crate::arca::keys::Keys::new(
				"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0, 1).unwrap();
			let nonce = [0xc4; 32];
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
			let p = paid(owner, nonce, mailbox);
			let forfeit = spend(&[p.board_at], vec![elsewhere(p.asset, 99_000, 0x3a)]);
			let _serial = crate::arca::chain::gap_serial();
			let n = node(&p.genesis, vec![(BOARD_AT, p.board_tx.clone()), (5_000, forfeit.clone())], true, p.asset);
			let (mut w, out) = read(&p, &n, owner, nonce);
			assert_eq!(w.store.coin(&p.id).unwrap().unwrap().state, "lost", "{}", out);
			// The window alone finds nothing: what a revival must not go by.
			assert_eq!(w.final_cut(&p.coin).unwrap(), Cut { cut: false, short: true });
			assert!(w.cut_by_final_spend(&p.coin).unwrap());
			assert!(!w.revive_step_leaf(&p.id, &"ab".repeat(32)).unwrap(), "a coin a final spend cut is not the wallet's again");
			let c = w.store.coin(&p.id).unwrap().unwrap();
			assert_eq!(c.state, "lost", "{}", c.note);
			assert!(c.note.contains(&forfeit.txid().to_string()), "{}", c.note);
			assert!(w.store.coins_in("live").unwrap().is_empty());
		}

		/// The coin read from the mailbox, its board spent beyond its exit
		/// window by a final spend, the node serving the window's blocks and
		/// none above them: the exit taken at once, which reads to the tip,
		/// fails. The coin was kept `exiting`, in the write that kept it, and
		/// stays so, out of every spend, while its exit fails; once the node
		/// answers, `sync`'s exit step finds the spend final and holds it lost.
		/// It is never `live`.
		#[test]
		fn a_mailbox_coin_cut_short_whose_exit_fails_is_never_live() {
			let keys = crate::arca::keys::Keys::new(
				"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0, 1).unwrap();
			let nonce = [0xc5; 32];
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
			let p = paid(owner, nonce, mailbox);
			let forfeit = spend(&[p.board_at], vec![elsewhere(p.asset, 99_000, 0x3b)]);
			let _serial = crate::arca::chain::gap_serial();
			let n = node(&p.genesis, vec![(BOARD_AT, p.board_tx.clone()), (5_000, forfeit.clone())], true, p.asset);
			n.serve_to(BOARD_AT + exit_window_blocks(&p.coin) - 1);
			let (mut w, out) = read(&p, &n, owner, nonce);
			assert!(out["exit"]["error"].as_str().is_some_and(|e| e.contains("Loading block index")), "the exit fails: {}", out);
			assert_eq!(out["state"], json!("exiting"), "{}", out);
			let held = |w: &Wallet| {
				let c = w.store.coin(&p.id).unwrap().expect("the coin is kept");
				assert!(w.store.coins_in("live").unwrap().iter().all(|l| l.leaf_id != p.id), "never live");
				c
			};
			let c = held(&w);
			assert_eq!(c.state, "exiting");
			assert!(c.note.contains("exit window") && c.note.contains("holds it out of every spend"), "{}", c.note);
			// `sync`'s exit step, the node still failing: the coin waits.
			let again = w.progress_exits().unwrap();
			assert!(again.iter().any(|v| v["leaf_id"] == json!(p.id) && v["error"].is_string()), "{:?}", again);
			assert_eq!(held(&w).state, "exiting");
			// The node answers, at the next `sync`: the exit reads to the tip,
			// and the spend there, final, has the coin lost.
			n.serve_to(u64::MAX);
			crate::arca::chain::gap();
			w.chain.new_command();
			let done = w.progress_exits().unwrap();
			let c = held(&w);
			assert_eq!(c.state, "lost", "{:?}", done);
			assert!(c.note.contains(&forfeit.txid().to_string()) && c.note.contains("that spend is final"), "{}", c.note);
		}

		/// The wallet stopping between the write that keeps a coin cut short
		/// and the exit taken at once: the coin is `exiting` already, and the
		/// next `sync`'s exit step takes that exit, which finds the spend
		/// beyond the window and holds the coin lost.
		#[test]
		fn a_mailbox_coin_cut_short_is_kept_exiting_before_its_exit_runs() {
			let keys = crate::arca::keys::Keys::new(
				"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0, 1).unwrap();
			let nonce = [0xc6; 32];
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
			let p = paid(owner, nonce, mailbox);
			let forfeit = spend(&[p.board_at], vec![elsewhere(p.asset, 99_000, 0x3c)]);
			let _serial = crate::arca::chain::gap_serial();
			let n = node(&p.genesis, vec![(BOARD_AT, p.board_tx.clone()), (5_000, forfeit.clone())], true, p.asset);
			let mut w = wallet(&p, &n, owner, nonce);
			let mut prepared = w.prepare_coin_as(&p.bytes, &p.id, "mailbox", false).unwrap();
			w.store.atomically(|s| Wallet::commit_accepted_coin(s, &mut prepared)).unwrap();
			drop(prepared);
			let c = w.store.coin(&p.id).unwrap().expect("the coin is kept");
			assert_eq!(c.state, "exiting", "{}", c.note);
			assert!(w.store.coins_in("live").unwrap().is_empty());
			w.progress_exits().unwrap();
			let c = w.store.coin(&p.id).unwrap().unwrap();
			assert_eq!(c.state, "lost", "{}", c.note);
			assert!(c.note.contains(&forfeit.txid().to_string()), "{}", c.note);
		}

		/// A leaf received under a hash the wallet did not make, read from the
		/// mailbox, its board spent beyond its exit window: kept `receiving`,
		/// as a round's received leaves are, never `live`. Its exit, taken at
		/// once, is refused while the wallet does not hold the preimage (no
		/// leaf brought on the chain with nothing to claim it by), and the
		/// coin waits so, out of every spend.
		#[test]
		fn a_received_leaf_cut_short_waits_for_its_preimage_never_live() {
			let keys = crate::arca::keys::Keys::new(
				"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0, 1).unwrap();
			let nonce = [0xc7; 32];
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
			let hash = arca_covenant::script::sha256(&[0x77; 32]);
			let terms = arca_covenant::HtlcTerms {
				direction: arca_covenant::HtlcDirection::Receive,
				payment_hash: hash,
				timeout: arca_covenant::MedianTime::from_consensus(1_900_000_000).unwrap(),
				operator_delay: RelativeTime::from_units(100).unwrap(),
			};
			let p = paid_with(owner, nonce, mailbox, Some(terms));
			let forfeit = spend(&[p.board_at], vec![elsewhere(p.asset, 99_000, 0x3d)]);
			let _serial = crate::arca::chain::gap_serial();
			let n = node(&p.genesis, vec![(BOARD_AT, p.board_tx.clone()), (5_000, forfeit)], true, p.asset);
			let mut w = wallet(&p, &n, owner, nonce);
			w.set_receive(&hex(&hash), json!({"state": "issuing", "hash_given": true, "preimage": null, "nonce": hex(&nonce)})).unwrap();
			let out = w.accept_coin(&p.bytes, &p.id, "mailbox").unwrap();
			assert!(out["exit"]["error"].as_str().is_some_and(|e| e.contains("preimage")), "the exit waits for the preimage: {}", out);
			let c = w.store.coin(&p.id).unwrap().expect("the coin is kept");
			assert_eq!(c.state, "receiving", "{}", out);
			assert!(c.note.contains("exit window"), "{}", c.note);
			assert!(w.store.coins_in("live").unwrap().is_empty());
			assert!(w.awaiting_preimage().unwrap().contains(&p.id));
		}

		/// The wallet of these tests, on `n`'s chain, its operator naming the
		/// board of `p`, having drawn `nonce` for `owner`.
		fn wallet(p: &Paid, n: &Node, owner: XOnlyPublicKey, nonce: [u8; 32]) -> Wallet {
			let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
			let info = json!({"genesis_hash": p.genesis.block_hash().to_string(), "operator": op.to_string(),
				"fees": {"floors": [{"asset": p.asset.to_string(), "floor_per_kvb": "100"}], "margin_multiple": 4, "max_margin_multiple": 25},
				"depth_limit": 5, "signer_record": Value::Null});
			let w = wallet_at_for_tests(&operator(p, info), &n.url);
			w.store.set_meta("genesis", &p.genesis.block_hash().to_string()).unwrap();
			w.store.put_nonce(&nonce, &owner.serialize(), "receive").unwrap();
			Wallet { genesis: arca_covenant::Chain::new(p.genesis.block_hash()), ..w }
		}

		/// [`wallet`], which reads the coin of `p` from its mailbox, and keeps
		/// it. The wallet, and what the read answers.
		fn read(p: &Paid, n: &Node, owner: XOnlyPublicKey, nonce: [u8; 32]) -> (Wallet, Value) {
			let mut w = wallet(p, n, owner, nonce);
			let out = w.accept_coin(&p.bytes, &p.id, "mailbox").unwrap();
			assert_eq!(out["leaf_id"], json!(p.id), "{}", out);
			(w, out)
		}

		/// Operator stub that serves `info` and records every HTTP request line.
		fn recording_operator(p: &Paid, info: Value) -> (String, Arc<Mutex<Vec<String>>>) {
			use std::io::{Read, Write};
			let status = json!({"leaf_id": p.board_leaf, "txid": p.board_tx.txid().to_string(), "vout": 0, "state": "credited",
				"finality": "final"}).to_string();
			let info = info.to_string();
			let asked = Arc::new(Mutex::new(vec![]));
			let asked_srv = asked.clone();
			let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
			let addr = l.local_addr().unwrap();
			std::thread::spawn(move || {
				for c in l.incoming() {
					let Ok(mut c) = c else { continue };
					let mut got = vec![];
					let mut buf = [0u8; 4096];
					loop {
						let Ok(n) = c.read(&mut buf) else { break };
						if n == 0 {
							break;
						}
						got.extend_from_slice(&buf[..n]);
						let text = String::from_utf8_lossy(&got).to_string();
						if let Some(end) = text.find("\r\n\r\n") {
							let len = text[..end].lines().find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:")
								.map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
							if got.len() >= end + 4 + len {
								break;
							}
						}
					}
					let first = String::from_utf8_lossy(&got).lines().next().unwrap_or("").to_string();
					asked_srv.lock().unwrap().push(first.clone());
					let b = if first.contains("/v1/board_status") { &status } else { &info };
					let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						b.len(), b);
				}
			});
			(format!("http://{}", addr), asked)
		}

		/// Builds a single-transfer coin of `value` with custom `htlc` or `lock` terms.
		fn paid_custom(
			owner: XOnlyPublicKey,
			nonce: [u8; 32],
			mailbox: XOnlyPublicKey,
			value: u64,
			htlc: Option<arca_covenant::HtlcTerms>,
			lock: Option<arca_covenant::LockTerms>,
		) -> Paid {
			let secp = Secp256k1::new();
			let op_key = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
			let op = op_key.x_only_public_key().0;
			let sender = Keypair::from_seckey_slice(&secp, &[0x55; 32]).unwrap();
			let asset = AssetId::from_slice(&[9; 32]).unwrap();
			let genesis = block(0, BlockHash::all_zeros(), vec![]);
			let chain = arca_covenant::Chain::new(genesis.block_hash());
			let board_value = value + 2_000;
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner: sender.x_only_public_key().0, owner_nonce: [0x51; 32], operator_nonce: [0x52; 32],
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset, value: board_value, chain, operator: op, landing: None,
			};
			let board_tx = Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xab; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			let leaf = NewLeaf { lock_landing: None,
				lock, v2: false, owner, owner_nonce: nonce, creator_nonce: [0xe2; 32],
				exit_delay: RelativeTime::from_units(254).unwrap(), htlc, landing: None,
			};
			let (_, records) = build_signed_transfer(&[(&board, &board_tx, value + 1_000, &sender)], &[(asset, value, leaf, mailbox)], &op_key,
				genesis.block_hash());
			let (id, bytes) = records.into_iter().next().unwrap();
			let policy = WalletPolicy::new(chain, op, arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap());
			let coin = CoinRecord::from_bytes(&bytes).unwrap().resolve(std::slice::from_ref(&board_tx), &policy).unwrap();
			let ValidOrigin::Transfer { inputs, .. } = &coin.origin else { panic!("a transfer") };
			let (leaf, checkpoint) = (inputs[0].coin.output().txout(), inputs[0].checkpoint_output().txout());
			let board_leaf = inputs[0].coin.id.to_string();
			Paid { board_at: OutPoint::new(board_tx.txid(), 0), genesis, asset, board_tx, leaf, checkpoint, coin, id, bytes, board_leaf }
		}

		fn wallet_with_info(p: &Paid, n: &Node, owner: XOnlyPublicKey, nonce: [u8; 32], info: Value) -> (Wallet, Arc<Mutex<Vec<String>>>) {
			let (url, asked) = recording_operator(p, info);
			let w = wallet_at_for_tests(&url, &n.url);
			w.store.set_meta("genesis", &p.genesis.block_hash().to_string()).unwrap();
			w.store.put_nonce(&nonce, &owner.serialize(), "reclaim-test").unwrap();
			let w = Wallet { genesis: arca_covenant::Chain::new(p.genesis.block_hash()), ..w };
			*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
			(w, asked)
		}

		/// An operator that advertises an inflated floor cannot drain a received
		/// Lightning HTLC leaf during `progress_receives`: the wallet refuses
		/// before flipping the receive state to `claiming` and before revealing
		/// the payment preimage.
		/// - For a wallet-generated hash (`hash_given: false`), `home_at` is
		///   not armed for on-chain exit (the payment safely fails back if the
		///   operator never lowers its floor).
		/// - For an externally supplied hash (`hash_given: true`, e.g. an
		///   already-paid BTC swap), `home_at` IS persisted and exposed via
		///   `receive_home_dates()` so `sync` still claims the leaf on-chain
		///   before the operator's refund opens.
		#[test]
		fn claim_received_refuses_inflated_operator_floor_without_leaking_preimage() {
			let _serial = crate::arca::chain::gap_serial();
			let keys = crate::arca::keys::Keys::new(
				"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0, 1).unwrap();
			let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
			let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;

			for (given, nonce_byte, pre_byte) in [(false, 0xd1u8, 0x44u8), (true, 0xd6u8, 0x47u8)] {
				let nonce = [nonce_byte; 32];
				let owner = keys.leaf_xonly(&nonce).unwrap();
				let preimage = if given {
					[pre_byte; 32]
				} else {
					let key = keys.leaf(&nonce).unwrap();
					let mut b = b"Arca/lightning-receive-preimage".to_vec();
					b.extend_from_slice(&key.secret_bytes());
					b.extend_from_slice(&nonce);
					arca_covenant::script::sha256(&b)
				};
				let hash = arca_covenant::script::sha256(&preimage);
				let hash_hex = hex(&hash);
				let terms = arca_covenant::HtlcTerms {
					direction: arca_covenant::HtlcDirection::Receive,
					payment_hash: hash,
					timeout: arca_covenant::MedianTime::from_consensus(1_900_000_000).unwrap(),
					operator_delay: RelativeTime::from_units(100).unwrap(),
				};
				let p = paid_custom(owner, nonce, mailbox, 98_000, Some(terms), None);
				let n = node(&p.genesis, vec![(BOARD_AT, p.board_tx.clone())], true, p.asset);
				// Node floor is 1,000 sat/kvB; operator advertises 25,000 sat/kvB (~40,000+ sat margin on 98,000).
				let info = json!({
					"genesis_hash": p.genesis.block_hash().to_string(),
					"operator": op.to_string(),
					"assets": [{"asset": p.asset.to_string(), "min_leaf": "1000", "fees": {"lightning_ppm": 0},
						"lightning": {"state": "up", "receives": true}}],
					"fees": {"floors": [{"asset": p.asset.to_string(), "floor_per_kvb": "25000"}], "margin_multiple": 4, "max_margin_multiple": 25},
					"lightning": {"receive": {"operator_delay_units": 100, "block_seconds": 60}},
					"depth_limit": 5,
					"signer_record": Value::Null,
				});
				let (mut w, asked) = wallet_with_info(&p, &n, owner, nonce, info);
				w.store.use_nonce(&nonce, &p.id).unwrap();
				w.store.put_coin(&CoinRow {
					leaf_id: p.id.clone(), owner_nonce: nonce, kind: "transfer".into(), asset: p.asset.to_string(),
					value: 98_000, record: p.bytes.clone(), salt: p.coin.leaf.salt, state: "receiving".into(),
					note: String::new(), expiry: 1_900_000_000, bases: vec![p.board_tx.txid().to_string()], spent_by: None,
				}).unwrap();
				let mut rec_init = json!({"state": "issuing", "nonce": hex(&nonce)});
				if given {
					rec_init["hash_given"] = json!(true);
					rec_init["preimage"] = json!(hex(&preimage));
				}
				w.set_receive(&hash_hex, rec_init).unwrap();

				// Quote and invoice creation also refuse the inflated floor upfront.
				let q_err = w.lightning_receive_quote(p.asset, 98_000, None).unwrap_err();
				assert!(matches!(q_err, Error::Refused(ref m) if m.contains("nothing is signed")), "given={}: {}", given, q_err);

				let res = w.progress_receives().unwrap();
				assert_eq!(res.len(), 1, "{:?}", res);
				assert!(res[0]["error"].as_str().is_some_and(|e| e.contains("nothing is signed")), "{}", res[0]);
				let rec = w.receives().unwrap().get(&hash_hex).cloned().unwrap();
				assert_eq!(rec["state"], "issuing", "state must not flip to claiming when margins are refused: {}", rec);
				assert_eq!(w.store.coin(&p.id).unwrap().unwrap().state, "receiving");
				let home_dates = w.receive_home_dates().unwrap();
				if given {
					assert!(rec["home_at"].as_u64().is_some(), "external-hash receive must persist home_at: {}", rec);
					assert!(home_dates.contains_key(&p.id), "external-hash receive must stay armed for on-chain claim");
				} else {
					assert!(!home_dates.contains_key(&p.id), "own-hash receive must not arm on-chain claim when preimage stays secret");
				}
				assert!(asked.lock().unwrap().iter().all(|req| !req.contains("/v1/lightning_receive_claim") && !req.contains("/v1/cosign_transfer")),
					"must not post claim or leak preimage: {:?}", asked.lock().unwrap());
			}
		}

		/// An operator that advertises an inflated floor cannot drain a failed
		/// Lightning send's `htlc-1` leaf during `progress_lightning` (`take_back`).
		#[test]
		fn take_back_refuses_inflated_operator_floor_before_signing() {
			let _serial = crate::arca::chain::gap_serial();
			let keys = crate::arca::keys::Keys::new(
				"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0, 1).unwrap();
			let nonce = [0xd2; 32];
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
			let hash = arca_covenant::script::sha256(&[0x45u8; 32]);
			let hash_hex = hex(&hash);
			let terms = arca_covenant::HtlcTerms {
				direction: arca_covenant::HtlcDirection::Send,
				payment_hash: hash,
				timeout: arca_covenant::MedianTime::from_consensus(1_900_000_000).unwrap(),
				operator_delay: RelativeTime::from_units(100).unwrap(),
			};
			let p = paid_custom(owner, nonce, mailbox, 98_000, Some(terms), None);
			let n = node(&p.genesis, vec![(BOARD_AT, p.board_tx.clone())], true, p.asset);
			let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
			let info = json!({
				"genesis_hash": p.genesis.block_hash().to_string(),
				"operator": op.to_string(),
				"fees": {"floors": [{"asset": p.asset.to_string(), "floor_per_kvb": "25000"}], "margin_multiple": 4, "max_margin_multiple": 25},
				"depth_limit": 5,
				"signer_record": Value::Null,
			});
			let (mut w, asked) = wallet_with_info(&p, &n, owner, nonce, info);
			w.store.use_nonce(&nonce, &p.id).unwrap();
			w.store.put_coin(&CoinRow {
				leaf_id: p.id.clone(), owner_nonce: nonce, kind: "transfer".into(), asset: p.asset.to_string(),
				value: 98_000, record: p.bytes.clone(), salt: p.coin.leaf.salt, state: "paying".into(),
				note: String::new(), expiry: 1_900_000_000, bases: vec![p.board_tx.txid().to_string()], spent_by: None,
			}).unwrap();
			w.set_send(&hash_hex, json!({"state": "failed", "htlc_leaf_id": p.id})).unwrap();

			let res = w.progress_lightning().unwrap();
			assert_eq!(res.len(), 1, "{:?}", res);
			assert!(res[0]["error"].as_str().is_some_and(|e| e.contains("nothing is signed")), "{}", res[0]);
			assert_eq!(w.sends().unwrap().get(&hash_hex).unwrap()["state"], "failed");
			assert_eq!(w.store.coin(&p.id).unwrap().unwrap().state, "paying");
			assert!(asked.lock().unwrap().iter().all(|req| !req.contains("/v1/cosign_transfer")),
				"must not post cosign_transfer: {:?}", asked.lock().unwrap());
		}

		/// An operator that advertises an inflated floor cannot drain a lock
		/// leaf on either `lock_claim` or `lock_refund`.
		#[test]
		fn end_lock_refuses_inflated_operator_floor_before_signing() {
			let _serial = crate::arca::chain::gap_serial();
			let keys = crate::arca::keys::Keys::new(
				"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0, 1).unwrap();
			let payee_nonce = [0xd3; 32];
			let payer_nonce = [0xd4; 32];
			let payee = keys.leaf_xonly(&payee_nonce).unwrap();
			let payer = keys.leaf_xonly(&payer_nonce).unwrap();
			let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
			let preimage = [0x46u8; 32];
			let hash = arca_covenant::script::sha256(&preimage);
			let hash_hex = hex(&hash);
			// Timeout before chain tip (1_800_000_000 + 6000*60 = 1_800_360_000) so lock_refund is also eligible.
			let lock_terms = arca_covenant::LockTerms {
				payment_hash: hash,
				timeout: arca_covenant::MedianTime::from_consensus(1_800_100_000).unwrap(),
				refunder: payer,
				refund_delay: RelativeTime::from_units(262).unwrap(),
			};
			let p = paid_custom(payee, payee_nonce, mailbox, 98_000, None, Some(lock_terms));
			let n = node(&p.genesis, vec![(BOARD_AT, p.board_tx.clone())], true, p.asset);
			let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
			let info = json!({
				"genesis_hash": p.genesis.block_hash().to_string(),
				"operator": op.to_string(),
				"fees": {"floors": [{"asset": p.asset.to_string(), "floor_per_kvb": "25000"}], "margin_multiple": 4, "max_margin_multiple": 25},
				"depth_limit": 5,
				"signer_record": Value::Null,
			});
			let (mut w, asked) = wallet_with_info(&p, &n, payee, payee_nonce, info);
			w.store.use_nonce(&payee_nonce, &p.id).unwrap();
			w.store.put_nonce(&payer_nonce, &payer.serialize(), "lock refund").unwrap();
			w.store.put_coin(&CoinRow {
				leaf_id: p.id.clone(), owner_nonce: payee_nonce, kind: "transfer".into(), asset: p.asset.to_string(),
				value: 98_000, record: p.bytes.clone(), salt: p.coin.leaf.salt, state: crate::arca::lock::LOCK_IN.into(),
				note: String::new(), expiry: 1_900_000_000, bases: vec![p.board_tx.txid().to_string()], spent_by: None,
			}).unwrap();
			w.set_lock("payee", &hash_hex, json!({"role": "payee", "hash": hash_hex, "leaf_id": p.id, "state": "held"})).unwrap();
			w.set_lock("payer", &hash_hex, json!({
				"role": "payer", "hash": hash_hex, "leaf_id": p.id, "state": "locked", "refund_nonce": hex(&payer_nonce),
			})).unwrap();

			let claim_err = w.lock_claim(&hash_hex, preimage).unwrap_err();
			assert!(matches!(claim_err, Error::Refused(ref m) if m.contains("nothing is signed")), "{}", claim_err);
			w.store.set_coin_state(&p.id, crate::arca::lock::LOCK_OUT, "payer lock").unwrap();
			let refund_err = w.lock_refund(&hash_hex).unwrap_err();
			assert!(matches!(refund_err, Error::Refused(ref m) if m.contains("nothing is signed")), "{}", refund_err);
			assert_eq!(w.lock_rec("payee", &hash_hex).unwrap().unwrap()["state"], "held");
			assert_eq!(w.lock_rec("payer", &hash_hex).unwrap().unwrap()["state"], "locked");
			assert!(asked.lock().unwrap().iter().all(|req| !req.contains("/v1/cosign_transfer")),
				"must not post cosign_transfer: {:?}", asked.lock().unwrap());
		}

		/// `reclaim_margins_within_bound` and `transfer_margins_within_bound`:
		/// - accept honest node-floor margins even on a small coin (> 1% of value);
		/// - refuse inflated operator floors even on a large coin (< 1% of value) for reclaims;
		/// - bound non-fee assets to 1 atom per checkpoint + 1 for reassignment;
		/// - refuse oversized margins inside `transfer_margins_within_bound` as defense in depth.
		#[test]
		fn reclaim_and_transfer_margin_bounds_match_own_node_floor() {
			let _serial = crate::arca::chain::gap_serial();
			let keys = crate::arca::keys::Keys::new(
				"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", 0, 1).unwrap();
			let nonce = [0xd5; 32];
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let mailbox = keys.mailbox().unwrap().x_only_public_key().0;
			let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;

			// 1. Small coin (10,000) at honest node floor (1,000 sat/kvB): honest margins exceed
			// both 1% and 25% of value yet leave positive spendable output and pass.
			let p_small = paid_custom(owner, nonce, mailbox, 10_000, None, None);
			let n_small = node(&p_small.genesis, vec![(BOARD_AT, p_small.board_tx.clone())], true, p_small.asset);
			let info_honest = json!({
				"genesis_hash": p_small.genesis.block_hash().to_string(),
				"operator": op.to_string(),
				"fees": {"floors": [{"asset": p_small.asset.to_string(), "floor_per_kvb": "1000"}], "margin_multiple": 4, "max_margin_multiple": 25},
				"signer_record": Value::Null,
			});
			let (w_small, _) = wallet_with_info(&p_small, &n_small, owner, nonce, info_honest.clone());
			let m_honest = Margins::of(&info_honest, p_small.asset).unwrap();
			let own = w_small.own_leaf_for("test").unwrap();
			let probe = Out { payer_mailbox: None, asset: p_small.asset, value: 1, leaf: own, mailbox, until: None };
			let cp = w_small.checkpoint_margin_of(&p_small.coin, &m_honest).unwrap();
			let re = w_small.reassignment_margin_of(&p_small.coin, &probe, &m_honest).unwrap();
			assert!(!crate::arca::round::fee_within(cp + re, p_small.coin.value, crate::arca::DEFAULT_MAX_FEE_PPM),
				"honest small coin margins ({}) should exceed 1% of 10,000", cp + re);
			assert!(cp + re > p_small.coin.value / 4,
				"honest small coin margins ({}) should exceed 25% of 10,000", cp + re);
			let checked = w_small.reclaim_margins_within_bound(&p_small.coin, cp, re, &probe).unwrap();
			assert_eq!(checked.value(), p_small.coin.value - cp - re);

			// 2. Large coin (10,000,000) with inflated operator floor (10,000 sat/kvB vs node 1,000):
			// total margin is < 1% of 10,000,000, yet reclaim_margins_within_bound still refuses it.
			let p_big = paid_custom(owner, nonce, mailbox, 10_000_000, None, None);
			let n_big = node(&p_big.genesis, vec![(BOARD_AT, p_big.board_tx.clone())], true, p_big.asset);
			let info_inflated = json!({
				"genesis_hash": p_big.genesis.block_hash().to_string(),
				"operator": op.to_string(),
				"fees": {"floors": [{"asset": p_big.asset.to_string(), "floor_per_kvb": "10000"}], "margin_multiple": 4, "max_margin_multiple": 25},
				"signer_record": Value::Null,
			});
			let (w_big, _) = wallet_with_info(&p_big, &n_big, owner, nonce, info_inflated.clone());
			let m_inflated = Margins::of(&info_inflated, p_big.asset).unwrap();
			let probe_big = Out { payer_mailbox: None, asset: p_big.asset, value: 1, leaf: own, mailbox, until: None };
			let cp_big = w_big.checkpoint_margin_of(&p_big.coin, &m_inflated).unwrap();
			let re_big = w_big.reassignment_margin_of(&p_big.coin, &probe_big, &m_inflated).unwrap();
			assert!(crate::arca::round::fee_within(cp_big + re_big, p_big.coin.value, crate::arca::DEFAULT_MAX_FEE_PPM),
				"sanity: inflated margins ({}) are below 1% of 10,000,000", cp_big + re_big);
			let err = w_big.reclaim_margins_within_bound(&p_big.coin, cp_big, re_big, &probe_big).unwrap_err();
			assert!(matches!(err, Error::Refused(ref m) if m.contains("above the wallet's own bound")), "{}", err);

			// 3. Defense-in-depth `transfer_margins_within_bound` refuses an oversized margin (50,000 on 98,000)
			// and accepts an honest margin.
			let p_mid = paid_custom(owner, nonce, mailbox, 98_000, None, None);
			let n_mid = node(&p_mid.genesis, vec![(BOARD_AT, p_mid.board_tx.clone())], true, p_mid.asset);
			let (w_mid, _) = wallet_with_info(&p_mid, &n_mid, owner, nonce, info_honest.clone());
			let row = CoinRow {
				leaf_id: p_mid.id.clone(), owner_nonce: nonce, kind: "transfer".into(), asset: p_mid.asset.to_string(),
				value: 98_000, record: p_mid.bytes.clone(), salt: p_mid.coin.leaf.salt, state: "live".into(),
				note: String::new(), expiry: 1_900_000_000, bases: vec![p_mid.board_tx.txid().to_string()], spent_by: None,
			};
			let bad_in = In { lock: None, row: row.clone(), checkpoint_value: 73_000, coin: p_mid.coin.clone() };
			let bad_out = Out { payer_mailbox: None, asset: p_mid.asset, value: 48_000, leaf: own, mailbox, until: None };
			let err = w_mid.transfer_margins_within_bound(&[bad_in], &[bad_out], &[]).unwrap_err();
			assert!(matches!(err, Error::Refused(ref m) if m.contains("nothing is signed")), "{}", err);

			let cp_ok = w_mid.checkpoint_margin_of(&p_mid.coin, &m_honest).unwrap();
			let re_ok = w_mid.reassignment_margin_of(&p_mid.coin, &probe, &m_honest).unwrap();
			let ok_in = In { lock: None, row, checkpoint_value: 98_000 - cp_ok, coin: p_mid.coin.clone() };
			let ok_out = Out { payer_mailbox: None, asset: p_mid.asset, value: 98_000 - cp_ok - re_ok, leaf: own, mailbox, until: None };
			w_mid.transfer_margins_within_bound(&[ok_in], &[ok_out], &[]).unwrap();

			// 4. Non-fee asset (node does not accept p_mid.asset for fees):
			// production Margins::of with floor_per_kvb=null yields cp=2, re=2 (total=4) which passes;
			// anything above 4 fails.
			let other_asset = AssetId::from_slice(&[0xaa; 32]).unwrap();
			let n_nonfee = node(&p_mid.genesis, vec![(BOARD_AT, p_mid.board_tx.clone())], true, other_asset);
			let info_nonfee = json!({
				"genesis_hash": p_mid.genesis.block_hash().to_string(),
				"operator": op.to_string(),
				"fees": {"floors": [{"asset": p_mid.asset.to_string(), "floor_per_kvb": Value::Null}], "margin_multiple": 4, "max_margin_multiple": 25},
				"signer_record": Value::Null,
			});
			let (w_nonfee, _) = wallet_with_info(&p_mid, &n_nonfee, owner, nonce, info_nonfee.clone());
			let m_nonfee = Margins::of(&info_nonfee, p_mid.asset).unwrap();
			let cp_nf = w_nonfee.checkpoint_margin_of(&p_mid.coin, &m_nonfee).unwrap();
			let re_nf = w_nonfee.reassignment_margin_of(&p_mid.coin, &probe, &m_nonfee).unwrap();
			assert_eq!((cp_nf, re_nf), (MARGIN_HEADROOM, MARGIN_HEADROOM));
			w_nonfee.reclaim_margins_within_bound(&p_mid.coin, cp_nf, re_nf, &probe).unwrap();
			let err = w_nonfee.reclaim_margins_within_bound(&p_mid.coin, cp_nf + 1, re_nf, &probe).unwrap_err();
			assert!(matches!(err, Error::Refused(ref m) if m.contains("above the wallet's own bound")), "{}", err);

			// 5. `respend_plan` also refuses an inflated operator floor at planning time
			// (10,000 sat/kvB leaves positive output on 98,000, yet exceeds node floor of 1,000).
			let info_predatory = json!({
				"genesis_hash": p_mid.genesis.block_hash().to_string(),
				"operator": op.to_string(),
				"assets": [{"asset": p_mid.asset.to_string(), "min_leaf": "1000"}],
				"fees": {"floors": [{"asset": p_mid.asset.to_string(), "floor_per_kvb": "10000"}], "margin_multiple": 4, "max_margin_multiple": 25},
				"signer_record": Value::Null,
			});
			let (mut w_pred, _) = wallet_with_info(&p_mid, &n_mid, owner, nonce, info_predatory);
			let pred_row = CoinRow {
				leaf_id: p_mid.id.clone(), owner_nonce: nonce, kind: "transfer".into(), asset: p_mid.asset.to_string(),
				value: 98_000, record: p_mid.bytes.clone(), salt: p_mid.coin.leaf.salt, state: "live".into(),
				note: String::new(), expiry: 1_900_000_000, bases: vec![p_mid.board_tx.txid().to_string()], spent_by: None,
			};
			let plan_err = w_pred.respend_plan(vec![pred_row], &own, false).err().expect("inflated floor must be refused");
			assert!(matches!(plan_err, Error::Refused(ref m) if m.contains("nothing is signed")), "{}", plan_err);
		}
	}

	/// `swaps_listed(None, true)` (`swaps {open: true}`) matches multi-coin
	/// partial returns and anchor-reorged returns back to their swap row
	/// instead of emitting `swap: null`, never leaks `"returned"` (or
	/// `"cancelled"` / `"done"`) swaps, and still emits genuine swap-less
	/// returns as `swap: null`.
	#[test]
	fn swaps_listed_open_handles_partial_and_reorged_returns_without_leaking_returned() {
		use elements::secp256k1_zkp::{Keypair, Secp256k1};

		let dir = std::env::temp_dir().join(format!("arca-swaps-open-returns-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let (url, genesis) = mock_pay_node(vec![], None);
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7u8; 32]).unwrap().x_only_public_key().0;
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
		{
			let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
			for (k, v) in [
				("server", "http://127.0.0.1:1"), ("node_url", url.as_str()), ("account", "0"),
				("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
				("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
			] {
				store.set_meta(k, v).unwrap();
			}
		}
		let w = Wallet::open(&dir).unwrap();

		let seed_coin = |w: &Wallet, idx: u8, state: &str| -> String {
			let n = [idx; 32];
			let lid = format!("{:064x}", idx as u32);
			w.store.put_nonce(&n, &[idx + 100; 32], "leaf").unwrap();
			w.store.use_nonce(&n, &lid).unwrap();
			w.store.put_coin(&CoinRow {
				leaf_id: lid.clone(), owner_nonce: n, kind: "batch".into(), asset: "aa".repeat(32), value: 1000,
				record: vec![1; 32], salt: [idx + 50; 32], state: state.into(), note: String::new(), expiry: 2_000_000_000,
				bases: vec![], spent_by: None,
			}).unwrap();
			lid
		};
		let return_exit = |via: &str| -> String {
			json!({"via": via, "asset": "aa".repeat(32), "value": "1000", "exit_delay_seconds": 3600, "claim_from": 1_800_000_000u64}).to_string()
		};

		// 1. Multi-coin partial return: `S_partial` was marked `returned` when `leaf_a` exited,
		//    while `leaf_b` is still `exiting` (`returning`).
		let leaf_a = seed_coin(&w, 1, "exited");
		let leaf_b = seed_coin(&w, 2, "exiting");
		w.store.set_exit(&leaf_a, "claimed", &return_exit("via-partial"), Some(&"f1".repeat(32))).unwrap();
		w.store.set_exit(&leaf_b, "unrolling", &return_exit("via-partial"), None).unwrap();
		let offer_partial = json!({
			"give": {"asset": "aa".repeat(32), "value": "2000", "inputs": [leaf_a, leaf_b]},
			"want": {"asset": "bb".repeat(32), "value": "500"},
		}).to_string();
		w.store.put_swap("S_partial", "maker", &offer_partial).unwrap();
		w.store.set_swap("S_partial", "returned", None).unwrap();

		// 2. Anchor-reorged return (plus an older cancelled swap referencing the same coin):
		//    `S_reorg` is still marked `returned` in DB, while `leaf_c` reverted to `exiting`.
		let leaf_c = seed_coin(&w, 3, "exiting");
		w.store.set_exit(&leaf_c, "unrolling", &return_exit("via-reorg"), None).unwrap();
		let offer_reorg = json!({
			"give": {"asset": "aa".repeat(32), "value": "1000", "inputs": [leaf_c]},
			"want": {"asset": "bb".repeat(32), "value": "250"},
		}).to_string();
		w.store.put_swap("S_cancelled_prior", "maker", &offer_reorg).unwrap();
		w.store.set_swap("S_cancelled_prior", "cancelled", None).unwrap();
		w.store.put_swap("S_reorg", "maker", &offer_reorg).unwrap();
		w.store.set_swap("S_reorg", "returned", None).unwrap();

		// 3. Swap still marked `returning` in DB whose coin is now `exited` (`returned`):
		//    MUST NOT leak into `swaps_listed(None, true)`.
		let leaf_d = seed_coin(&w, 4, "exited");
		w.store.set_exit(&leaf_d, "claimed", &return_exit("via-done"), Some(&"f2".repeat(32))).unwrap();
		let offer_done_ret = json!({
			"give": {"asset": "aa".repeat(32), "value": "1000", "inputs": [leaf_d]},
			"want": {"asset": "bb".repeat(32), "value": "250"},
		}).to_string();
		w.store.put_swap("S_done_ret", "maker", &offer_done_ret).unwrap();
		w.store.set_swap("S_done_ret", "returning", None).unwrap();

		// 4. Genuine swap-less return (`leaf_orphan` still returning, no swap row in DB).
		let leaf_orphan = seed_coin(&w, 5, "exiting");
		w.store.set_exit(&leaf_orphan, "unrolling", &return_exit("via-orphan"), None).unwrap();

		let listed = w.swaps_listed(None, true).unwrap();
		let arr = listed.as_array().unwrap();
		assert_eq!(arr.len(), 3, "expected S_partial, S_reorg, and orphan return only: {:?}", arr);

		let partial = arr.iter().find(|v| v["swap"] == json!("S_partial")).expect("S_partial must be matched");
		assert_eq!(partial["state"], json!("returning"));
		assert_eq!(partial["return"]["coins"].as_array().unwrap().len(), 2,
			"multi-coin partial return must aggregate both returned and returning coins");

		let reorg = arr.iter().find(|v| v["swap"] == json!("S_reorg")).expect("S_reorg must be matched");
		assert_eq!(reorg["state"], json!("returning"));
		assert_eq!(reorg["return"]["coins"].as_array().unwrap().len(), 1);

		assert!(arr.iter().all(|v| v["swap"] != json!("S_cancelled_prior")),
			"prior cancelled swap must not leak into open swaps");
		assert!(arr.iter().all(|v| v["swap"] != json!("S_done_ret")),
			"returned swap must not leak into open swaps");

		let orphan = arr.iter().find(|v| v["swap"].is_null()).expect("genuine swap-less return must remain");
		assert_eq!(orphan["state"], json!("returning"));
		assert_eq!(orphan["return"]["coins"][0]["leaf_id"], json!(leaf_orphan));

		// Explicit `ids: Some(...)` must still return the requested terminal swap even when `open == true`.
		let explicit = w.swaps_listed(Some(&["S_done_ret".to_string()]), true).unwrap();
		assert_eq!(explicit.as_array().unwrap().len(), 1);
		assert_eq!(explicit[0]["swap"], json!("S_done_ret"));
		assert_eq!(explicit[0]["state"], json!("returned"));

		drop(w);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// With `require_checkpoint_exit` on, every swap trade path (`swap_offer`,
	/// `swap_read`, `swap_accept`, `swap_complete`) refuses any non-exit-capable
	/// coin (such as `claim-1`) before signing, withdrawing a non-exit refresh,
	/// or persisting nonces/offers, skips non-exit-capable coins when an
	/// exit-capable coin covers the trade (including across `instant_limit`
	/// shaping), and still allows `claim-1` swaps when `require_checkpoint_exit`
	/// is off.
	#[test]
	fn swap_offer_read_accept_and_complete_enforce_checkpoint_exit_on_every_coin() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::atomic::{AtomicUsize, Ordering};
		use std::sync::{Arc, Mutex};
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use arca_covenant::{ClockSchedule, Lapse, MedianTime, Template};

		let _serial = super::super::chain::gap_serial();
		let secp = elements::secp256k1_zkp::Secp256k1::new();
		let op_key = elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[0x29; 32]).unwrap();
		let op = op_key.x_only_public_key().0;
		let maker_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let taker_mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";
		let sender_mnemonic = "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
		let maker_keys = super::super::keys::Keys::new(maker_mnemonic, 0, 1).unwrap();
		let taker_keys = super::super::keys::Keys::new(taker_mnemonic, 0, 1).unwrap();
		let sender_keys = super::super::keys::Keys::new(sender_mnemonic, 0, 1).unwrap();
		let asset_x = AssetId::from_slice(&[0x31; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[0x32; 32]).unwrap();
		let (_, genesis) = mock_pay_node(vec![], None);
		let chain = arca_covenant::Chain::new(genesis);
		let now = 1_800_000_000u32;
		let delay = RelativeTime::from_units(254).unwrap();
		let policy = WalletPolicy::new(chain, op, MedianTime::from_consensus(now).unwrap());

		let build_batch_coin = |keys: &super::super::keys::Keys, asset: AssetId, value: u64, expiry: u32, seed: u8, claim: bool|
			-> (CoinRecord, ValidCoin, elements::Transaction, [u8; 32])
		{
			let owner_nonce = [seed; 32];
			let kp = keys.leaf(&owner_nonce).unwrap();
			let owner = kp.x_only_public_key().0;
			let preimage = [seed.wrapping_add(1); 32];
			let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
			let lapse = claim.then(|| Lapse {
				deadline: MedianTime::from_consensus(expiry - 86_400).unwrap(),
				allowance: 1_000,
				return_script: elements::Script::new_v0_wpkh(&elements::WPubkeyHash::all_zeros()),
				vest: None,
			});
			let spec = LeafSpec {
				template: if claim { Template::Claim1 } else { Template::Vtxo1 },
				owner, value, owner_nonce, operator_nonce: [seed.wrapping_add(2); 32],
				exit_delay: delay, unlock_hash, htlc: None, order: None, landing: None, channel: None, claim: lapse,
			};
			let issuance = elements::TxIn {
				previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([seed; 32]), 0),
				asset_issuance: elements::AssetIssuance {
					asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
					asset_entropy: [seed.wrapping_add(33); 32],
					amount: elements::confidential::Value::Explicit(1),
					inflation_keys: elements::confidential::Value::Null,
					..Default::default()
				},
				..Default::default()
			};
			let token = issuance.issuance_ids().0;
			let schedule = ClockSchedule::new(token, op, delay, vec![MedianTime::from_consensus(expiry).unwrap()]).unwrap();
			let tree = Tree::build(TreeParams {
				asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
				radix: 4, reserve: ReserveRule::Fixed { node: 1_000, entry: 1_000 }, min_leaf: 1_000,
			}, &[spec]).unwrap();
			let tx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO, input: vec![issuance],
				output: vec![tree.batch_output().txout(), ExplicitOutput::new(token, 1, schedule.clock0_script_pubkey()).txout()],
			};
			let record = tree.record(0);
			let branch = record.branch().unwrap();
			let auth_at = MedianTime::from_consensus(now - 3_600).unwrap();
			let auths = branch.nodes.iter()
				.map(|n| (sign(&kp, &n.unroll_authorisation(auth_at).digest), auth_at))
				.collect();
			let rec = CoinRecord::Leaf { record, preimage, auths };
			let valid = rec.validate(std::slice::from_ref(&tx), &policy, &owner, &owner_nonce).unwrap();
			assert_eq!(valid.exit_allowed(), !claim);
			(rec, valid, tx, owner_nonce)
		};

		let exp_early = now + 29 * 86_400;
		let exp_late = now + 35 * 86_400;
		let (m_claim1_rec, m_claim1_val, m_claim1_tx, m_claim1_nonce) = build_batch_coin(&maker_keys, asset_x, 300_000, exp_late, 0x11, true);
		let (m_claim_ref_rec, m_claim_ref_val, m_claim_ref_tx, m_claim_ref_nonce) = build_batch_coin(&maker_keys, asset_x, 300_000, exp_late, 0x15, true);
		let (m_vtxo1_rec, m_vtxo1_val, m_vtxo1_tx, m_vtxo1_nonce) = build_batch_coin(&maker_keys, asset_x, 500_000, exp_late, 0x19, false);
		let (m_claim_small_rec, m_claim_small_val, m_claim_small_tx, m_claim_small_nonce) = build_batch_coin(&maker_keys, asset_x, 250_000, exp_early, 0x1d, true);

		let (t_vtxo1_rec, t_vtxo1_val, t_vtxo1_tx, t_vtxo1_nonce) = build_batch_coin(&taker_keys, asset_y, 500_000, exp_late, 0x41, false);
		let (t_vtxo_ref_rec, t_vtxo_ref_val, t_vtxo_ref_tx, t_vtxo_ref_nonce) = build_batch_coin(&taker_keys, asset_y, 300_000, exp_late, 0x45, false);
		let (t_claim1_rec, t_claim1_val, t_claim1_tx, t_claim1_nonce) = build_batch_coin(&taker_keys, asset_y, 250_000, exp_early, 0x49, true);
		let (t_vtxo2_rec, t_vtxo2_val, t_vtxo2_tx, t_vtxo2_nonce) = build_batch_coin(&taker_keys, asset_y, 500_000, exp_late, 0x4d, false);
		let (t_vtxo3_rec, t_vtxo3_val, t_vtxo3_tx, t_vtxo3_nonce) = build_batch_coin(&taker_keys, asset_y, 500_000, exp_late, 0x51, false);

		// A received coin of X paid from `sender_keys` to `maker_keys` (so it is `at_risk` out of round forCase 5).
		let (s_vtxo_rec, s_vtxo_val, s_vtxo_tx, s_vtxo_nonce) = build_batch_coin(&sender_keys, asset_x, 1_010_000, exp_late, 0x61, false);
		let m_recv_nonce = [0x65; 32];
		let m_recv_leaf = NewLeaf {
			lock_landing: None, lock: None, v2: false,
			owner: maker_keys.leaf_xonly(&m_recv_nonce).unwrap(), owner_nonce: m_recv_nonce,
			creator_nonce: [0x66; 32], exit_delay: delay, htlc: None, landing: None,
		};
		let m_recv_out = ExplicitOutput::new(asset_x, 1_000_000, m_recv_leaf.policy(op, chain).script_pubkey());
		let recv_plan = TransferPlan {
			locks: vec![None], checkpoint_exit: false,
			inputs: vec![(s_vtxo_val.clone(), 1_005_000)], outputs: vec![m_recv_out.clone()],
		};
		let s_kp = sender_keys.leaf(&s_vtxo_nonce).unwrap();
		let m_recv_rec = CoinRecord::Transfer(Box::new(arca_covenant::Transfer {
			inputs: vec![arca_covenant::TransferInput {
				coin: s_vtxo_rec.clone(), checkpoint_value: 1_005_000,
				checkpoint: Pair {
					operator: sign(&op_key, &recv_plan.checkpoint_message(0).unwrap().digest),
					owner: sign(&s_kp, &recv_plan.checkpoint_message(0).unwrap().digest),
				},
				reassignment: Pair {
					operator: sign(&op_key, &recv_plan.reassignment_message(0).unwrap().digest),
					owner: sign(&s_kp, &recv_plan.reassignment_message(0).unwrap().digest),
				},
				exit: false, lock: None,
			}],
			outputs: vec![m_recv_out], index: 0, leaf: m_recv_leaf,
		}));
		let m_recv_val = m_recv_rec.resolve(std::slice::from_ref(&s_vtxo_tx), &policy).unwrap();

		let all_base_txs = vec![
			m_claim1_tx.clone(), m_claim_ref_tx.clone(), m_vtxo1_tx.clone(), m_claim_small_tx.clone(),
			t_vtxo1_tx.clone(), t_vtxo_ref_tx.clone(), t_claim1_tx.clone(), t_vtxo2_tx.clone(), t_vtxo3_tx.clone(),
			s_vtxo_tx.clone(),
		];
		let known_records: Arc<Mutex<BTreeMap<String, CoinRecord>>> = Arc::new(Mutex::new(BTreeMap::from([
			(m_claim1_val.id.to_string(), m_claim1_rec.clone()),
			(m_claim_ref_val.id.to_string(), m_claim_ref_rec.clone()),
			(m_vtxo1_val.id.to_string(), m_vtxo1_rec.clone()),
			(m_claim_small_val.id.to_string(), m_claim_small_rec.clone()),
			(t_vtxo1_val.id.to_string(), t_vtxo1_rec.clone()),
			(t_vtxo_ref_val.id.to_string(), t_vtxo_ref_rec.clone()),
			(t_claim1_val.id.to_string(), t_claim1_rec.clone()),
			(t_vtxo2_val.id.to_string(), t_vtxo2_rec.clone()),
			(t_vtxo3_val.id.to_string(), t_vtxo3_rec.clone()),
			(m_recv_val.id.to_string(), m_recv_rec.clone()),
		])));

		// Also create a `claim-1` coin whose value matches the exact shaped `need` for a 100_000 swap
		// when floors are null (`MARGIN_HEADROOM = 100` for checkpoint and `100` for reassignment -> `100_200`).
		let (m_claim_exact_rec, m_claim_exact_val, m_claim_exact_tx, m_claim_exact_nonce) =
			build_batch_coin(&maker_keys, asset_x, 100_200, exp_early, 0x69, true);
		let mut node_txs = all_base_txs.clone();
		node_txs.push(m_claim_exact_tx.clone());
		known_records.lock().unwrap().insert(m_claim_exact_val.id.to_string(), m_claim_exact_rec.clone());

		let (node, _) = mock_pay_node(node_txs.clone(), None);
		let info = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"checkpoint_exit": true,
			"assets": [
				{"asset": asset_x.to_string(), "min_leaf": "1000"},
				{"asset": asset_y.to_string(), "min_leaf": "1000"},
			],
			"fees": {
				"floors": [
					{"asset": asset_x.to_string(), "floor_per_kvb": Value::Null},
					{"asset": asset_y.to_string(), "floor_per_kvb": Value::Null},
				],
				"margin_multiple": 4,
				"max_margin_multiple": 25,
			},
			"participations": {"withdraw": true},
			"depth_limit": 5,
			"signer_record": Value::Null,
		});

		let cosign_calls = Arc::new(AtomicUsize::new(0));
		let withdraw_calls = Arc::new(AtomicUsize::new(0));
		let (cosign_bg, withdraw_bg, info_bg, records_bg, txs_bg, op_bg) = (
			cosign_calls.clone(), withdraw_calls.clone(), info.clone(), known_records.clone(), node_txs.clone(), op_key,
		);
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			let chain = arca_covenant::Chain::new(genesis);
			let op = op_bg.x_only_public_key().0;
			let policy = WalletPolicy::new(chain, op, MedianTime::from_consensus(now).unwrap());
			for mut stream in listener.incoming().flatten() {
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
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
				if length > 0 {
					let _ = reader.read_exact(&mut body);
				}
				let answer = if first.contains("/v1/info") {
					info_bg.clone()
				} else if first.contains("/v1/witness") {
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let digest = super::super::client::record_end_digest(&chain, 0, &[0; 32], &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_bg, &digest, &[1; 32]);
					json!({"end": {"entry": 0, "hash": hex(&[0; 32]), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null})
				} else if first.contains("/v1/withdraw_participation") {
					withdraw_bg.fetch_add(1, Ordering::SeqCst);
					json!({"state": "void", "inputs": []})
				} else if first.contains("/v1/participation_status") {
					json!({"state": "pending", "attempt": 0})
				} else if first.contains("/v1/cosign_transfer") {
					cosign_bg.fetch_add(1, Ordering::SeqCst);
					let req: Value = serde_json::from_slice(&body).unwrap();
					let checkpoint_exit = req["checkpoint_exit"] == json!(true);
					let mut resolved_inputs = vec![];
					let mut owner_sigs = vec![];
					let mut in_recs = vec![];
					for inp in req["inputs"].as_array().unwrap() {
						let leaf_id = inp["leaf_id"].as_str().unwrap();
						let cp_val: u64 = inp["checkpoint_value"].as_str().unwrap().parse().unwrap();
						let owner_cp = Signature::from_slice(&unhex(inp["checkpoint_sig"].as_str().unwrap()).unwrap()).unwrap();
						let owner_re = Signature::from_slice(&unhex(inp["reassignment_sig"].as_str().unwrap()).unwrap()).unwrap();
						let rec = records_bg.lock().unwrap().get(leaf_id).expect("known input record").clone();
						let valid = rec.resolve(&txs_bg, &policy).unwrap();
						resolved_inputs.push((valid, cp_val));
						owner_sigs.push((owner_cp, owner_re));
						in_recs.push((rec, cp_val));
					}
					let mut leaves = vec![];
					let mut explicit_outs = vec![];
					for out in req["outputs"].as_array().unwrap() {
						let o = Out::from_json(out).unwrap();
						explicit_outs.push(ExplicitOutput::new(o.asset, o.value, o.leaf.policy(op, chain).script_pubkey()));
						leaves.push(o.leaf);
					}
					let plan = TransferPlan {
						locks: vec![None; resolved_inputs.len()],
						checkpoint_exit,
						inputs: resolved_inputs,
						outputs: explicit_outs.clone(),
					};
					let mut t_inputs = vec![];
					for (k, ((rec, cp_val), (owner_cp, owner_re))) in in_recs.into_iter().zip(owner_sigs).enumerate() {
						let op_cp = sign(&op_bg, &plan.checkpoint_message(k).unwrap().digest);
						let op_re = sign(&op_bg, &plan.reassignment_message(k).unwrap().digest);
						t_inputs.push(arca_covenant::TransferInput {
							coin: rec, checkpoint_value: cp_val,
							checkpoint: Pair { operator: op_cp, owner: owner_cp },
							reassignment: Pair { operator: op_re, owner: owner_re },
							exit: plan.exit(k), lock: None,
						});
					}
					let mut outs_json = vec![];
					for (idx, leaf) in leaves.into_iter().enumerate() {
						let rec = CoinRecord::Transfer(Box::new(arca_covenant::Transfer {
							inputs: t_inputs.clone(), outputs: explicit_outs.clone(), index: idx as u8, leaf,
						}));
						let valid = rec.resolve(&txs_bg, &policy).unwrap();
						records_bg.lock().unwrap().insert(valid.id.to_string(), rec.clone());
						outs_json.push(json!({"leaf_id": valid.id.to_string(), "record": hex(&rec.to_bytes().unwrap())}));
					}
					json!({"transfer_id": format!("t-{}", cosign_bg.load(Ordering::SeqCst)), "outputs": outs_json, "signer_record": Value::Null})
				} else {
					json!({})
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					answer.len(), answer);
			}
		});

		let open_wallet = |tag: &str, mnemonic: &str| -> (Wallet, std::path::PathBuf) {
			let dir = std::env::temp_dir().join(format!("arca-pay-unit-{}-762-{}", std::process::id(), tag));
			let _ = std::fs::remove_dir_all(&dir);
			std::fs::create_dir_all(&dir).unwrap();
			std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), mnemonic).unwrap();
			let store = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
			for (k, v) in [
				("server", server.as_str()), ("node_url", node.as_str()), ("account", "0"),
				("exit_delay_units", "254"), ("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"),
				("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
			] {
				store.set_meta(k, v).unwrap();
			}
			drop(store);
			let w = Wallet::open(&dir).unwrap();
			*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"witnessed": 0})));
			(w, dir)
		};
		let put_coin = |w: &Wallet, keys: &super::super::keys::Keys, rec: &CoinRecord, valid: &ValidCoin,
			bases: &[&elements::Transaction], nonce: [u8; 32], kind: &str, state: &str, note: &str|
		{
			let id = valid.id.to_string();
			let owner = keys.leaf_xonly(&nonce).unwrap();
			w.store.put_nonce(&nonce, &owner.serialize(), kind).unwrap();
			w.store.use_nonce(&nonce, &id).unwrap();
			for tx in bases {
				w.store.put_tx(&tx.txid().to_string(), &elements::encode::serialize(*tx), "base").unwrap();
			}
			w.store.put_coin(&CoinRow {
				leaf_id: id, owner_nonce: nonce, kind: kind.into(), asset: valid.asset.to_string(),
				value: valid.value, record: rec.to_bytes().unwrap(), salt: valid.leaf.salt,
				state: state.into(), note: note.into(), expiry: valid.expiry.to_consensus_u32(),
				bases: bases.iter().map(|tx| tx.txid().to_string()).collect(), spent_by: None,
			}).unwrap();
		};

		let (mut maker, maker_dir) = open_wallet("maker", maker_mnemonic);
		let (mut taker, taker_dir) = open_wallet("taker", taker_mnemonic);
		put_coin(&maker, &maker_keys, &m_claim1_rec, &m_claim1_val, &[&m_claim1_tx], m_claim1_nonce, "batch", "live", "");
		put_coin(&maker, &maker_keys, &m_claim_ref_rec, &m_claim_ref_val, &[&m_claim_ref_tx], m_claim_ref_nonce, "batch", "live", "");
		let maker_ref_pid = hex(&[0x71; 32]);
		give_up_in_refresh(&maker, &maker_ref_pid, &[m_claim_ref_val.id.to_string()], asset_x);

		put_coin(&taker, &taker_keys, &t_vtxo1_rec, &t_vtxo1_val, &[&t_vtxo1_tx], t_vtxo1_nonce, "batch", "live", "");
		put_coin(&taker, &taker_keys, &t_vtxo_ref_rec, &t_vtxo_ref_val, &[&t_vtxo_ref_tx], t_vtxo_ref_nonce, "batch", "live", "");
		let taker_ref_pid = hex(&[0x72; 32]);
		give_up_in_refresh(&taker, &taker_ref_pid, &[t_vtxo_ref_val.id.to_string()], asset_y);

		let state_rows = |w: &Wallet| -> Vec<String> {
			store_rows(w).into_iter().filter(|r| !r.starts_with("tx: ")).collect()
		};

		// 1. Maker holds only `claim-1` coins and requires checkpoint exit:
		//    `swap_offer` (both auto-selected and `paying_from`) refuses before
		//    persisting any nonce/offer or withdrawing the `claim-1` refresh.
		maker.require_checkpoint_exit(Some(true)).unwrap();
		let _ = maker.server_info().unwrap();
		let before_maker = store_rows(&maker);
		let err_auto = maker.swap_offer(asset_x, 100_000, asset_y, 100_000).unwrap_err();
		assert!(matches!(err_auto, Error::Refused(_)), "{:?}", err_auto);
		assert!(err_auto.to_string().contains("require-checkpoint-exit"), "{}", err_auto);
		assert!(err_auto.to_string().contains(&m_claim1_val.id.to_string()), "{}", err_auto);
		assert!(err_auto.to_string().contains("takes no checkpoint exit"), "{}", err_auto);
		assert_eq!(store_rows(&maker), before_maker, "refused offer must persist zero rows or nonces");
		assert_eq!(withdraw_calls.load(Ordering::SeqCst), 0, "must not withdraw a pending refresh of claim-1 coins");

		let claim_id = m_claim1_val.id.to_string();
		let err_named = maker.paying_from(std::slice::from_ref(&claim_id), |w| w.swap_offer(asset_x, 100_000, asset_y, 100_000)).unwrap_err();
		assert!(err_named.to_string().contains("require-checkpoint-exit") && err_named.to_string().contains(&claim_id), "{}", err_named);
		assert_eq!(store_rows(&maker), before_maker);

		// 2. With `require_checkpoint_exit = false`, maker offers the `claim-1` coin.
		//    A taker with `require_checkpoint_exit = true` refuses in both `swap_read`
		//    and `swap_accept` without touching its pending refresh or store.
		maker.require_checkpoint_exit(Some(false)).unwrap();
		let claim_offer = maker.swap_offer(asset_x, 100_000, asset_y, 100_000).unwrap();
		let claim_offer_text = claim_offer["offer"].as_str().unwrap().to_string();
		assert_eq!(claim_offer["details"]["checkpoint_exit"], json!(true));

		taker.require_checkpoint_exit(Some(true)).unwrap();
		let _ = taker.server_info().unwrap();
		let before_taker = state_rows(&taker);
		let err_read = taker.swap_read(&claim_offer_text, false).unwrap_err();
		assert!(err_read.to_string().contains("require-checkpoint-exit") && err_read.to_string().contains(&claim_id), "{}", err_read);
		let err_acc = taker.swap_accept(&claim_offer_text, false).unwrap_err();
		assert!(err_acc.to_string().contains("require-checkpoint-exit") && err_acc.to_string().contains(&claim_id), "{}", err_acc);
		assert_eq!(state_rows(&taker), before_taker, "refused taker read/accept must persist nothing");
		assert_eq!(withdraw_calls.load(Ordering::SeqCst), 0, "must not withdraw taker refresh on non-exit maker offer");

		// Taker with `require_checkpoint_exit = false` accepts; maker turns
		// `require_checkpoint_exit = true` before `swap_complete` and is refused
		// before signing anything; turning it off allows completion.
		taker.require_checkpoint_exit(Some(false)).unwrap();
		let shown_1 = taker.swap_read(&claim_offer_text, false).unwrap();
		let acc_1 = taker.swap_accept_shown(&claim_offer_text, false, Some(&shown_1)).unwrap();
		let acc_1_text = acc_1["accept"].as_str().unwrap().to_string();

		maker.require_checkpoint_exit(Some(true)).unwrap();
		let before_complete = state_rows(&maker);
		let err_complete = maker.swap_complete(&acc_1_text, false).unwrap_err();
		assert!(err_complete.to_string().contains("require-checkpoint-exit") && err_complete.to_string().contains(&claim_id), "{}", err_complete);
		assert_eq!(cosign_calls.load(Ordering::SeqCst), 0, "refused complete must not post cosign_transfer");
		assert_eq!(state_rows(&maker), before_complete, "refused complete must leave swap open and coins untouched");

		maker.require_checkpoint_exit(Some(false)).unwrap();
		let done_1 = maker.swap_complete(&acc_1_text, false).unwrap();
		assert_eq!(cosign_calls.load(Ordering::SeqCst), 1);
		let made_1_id = done_1["transfer"]["kept"][0]["leaf_id"].as_str().unwrap();
		let CoinRecord::Transfer(tr_1) = CoinRecord::from_bytes(&maker.store.coin(made_1_id).unwrap().unwrap().record).unwrap() else {
			panic!("expected transfer record");
		};
		assert!(!tr_1.inputs[0].exit && tr_1.inputs[1].exit, "claim-1 input has no exit while vtxo-1 input has exit");

		// 3. Maker holds exit-capable `vtxo-1` + smaller `claim-1` with
		//    `require_checkpoint_exit = true`: `swap_offer` skips `claim-1` and
		//    offers `vtxo-1`. When a taker accepts with `claim-1`, `swap_complete`
		//    refuses before signing; when the taker also has `require_checkpoint_exit = true`
		//    and holds smaller `claim-1` + larger `vtxo-1`, both sides skip `claim-1`
		//    and complete with `exit == true` on every checkpoint.
		let (mut maker2, maker2_dir) = open_wallet("maker2", maker_mnemonic);
		put_coin(&maker2, &maker_keys, &m_claim_small_rec, &m_claim_small_val, &[&m_claim_small_tx], m_claim_small_nonce, "batch", "live", "");
		put_coin(&maker2, &maker_keys, &m_vtxo1_rec, &m_vtxo1_val, &[&m_vtxo1_tx], m_vtxo1_nonce, "batch", "live", "");
		maker2.require_checkpoint_exit(Some(true)).unwrap();
		let vtxo_offer = maker2.swap_offer(asset_x, 100_000, asset_y, 100_000).unwrap();
		let vtxo_offer_text = vtxo_offer["offer"].as_str().unwrap().to_string();
		assert_eq!(vtxo_offer["details"]["inputs"][0]["leaf_id"], json!(m_vtxo1_val.id.to_string()),
			"maker must skip smaller claim-1 coin and select exit-capable vtxo-1 coin");
		assert_eq!(maker2.store.coin(&m_claim_small_val.id.to_string()).unwrap().unwrap().state, "live");

		// Fresh taker holding ONLY `t_claim1`: refused in both `swap_read` and `swap_accept`.
		let (mut taker_claim_only, taker_claim_dir) = open_wallet("taker-claim-only", taker_mnemonic);
		put_coin(&taker_claim_only, &taker_keys, &t_claim1_rec, &t_claim1_val, &[&t_claim1_tx], t_claim1_nonce, "batch", "live", "");
		taker_claim_only.require_checkpoint_exit(Some(true)).unwrap();
		let _ = taker_claim_only.server_info().unwrap();
		let before_taker_only_claim = state_rows(&taker_claim_only);
		let t_claim_id = t_claim1_val.id.to_string();
		let err_t_read = taker_claim_only.swap_read(&vtxo_offer_text, false).unwrap_err();
		assert!(err_t_read.to_string().contains("require-checkpoint-exit") && err_t_read.to_string().contains(&t_claim_id), "{}", err_t_read);
		let err_t_acc = taker_claim_only.swap_accept(&vtxo_offer_text, false).unwrap_err();
		assert!(err_t_acc.to_string().contains("require-checkpoint-exit") && err_t_acc.to_string().contains(&t_claim_id), "{}", err_t_acc);
		assert_eq!(state_rows(&taker_claim_only), before_taker_only_claim);

		// Taker turns `require_checkpoint_exit = false` and accepts with `t_claim1`;
		// maker (`require_checkpoint_exit = true`) refuses `swap_complete` before signing.
		taker_claim_only.require_checkpoint_exit(Some(false)).unwrap();
		let acc_claim_taker = taker_claim_only.swap_accept(&vtxo_offer_text, false).unwrap();
		let before_maker2_complete = state_rows(&maker2);
		let err_maker_refuses_taker = maker2.swap_complete(acc_claim_taker["accept"].as_str().unwrap(), false).unwrap_err();
		assert!(err_maker_refuses_taker.to_string().contains("require-checkpoint-exit")
			&& err_maker_refuses_taker.to_string().contains(&t_claim_id), "{}", err_maker_refuses_taker);
		assert_eq!(cosign_calls.load(Ordering::SeqCst), 1, "maker must not cosign acceptance containing taker claim-1 coin");
		assert_eq!(state_rows(&maker2), before_maker2_complete);
		assert_eq!(maker2.store.swap(vtxo_offer["swap"].as_str().unwrap()).unwrap().unwrap().3, "open");

		// Now give taker an exit-capable `vtxo-1` coin alongside a live `claim-1` coin,
		// and turn `require_checkpoint_exit = true`: taker skips `claim-1`, selects
		// `vtxo-1`, and maker completes with `exit == true` on every checkpoint.
		let (mut taker2, taker2_dir) = open_wallet("taker2", taker_mnemonic);
		put_coin(&taker2, &taker_keys, &t_claim1_rec, &t_claim1_val, &[&t_claim1_tx], t_claim1_nonce, "batch", "live", "");
		put_coin(&taker2, &taker_keys, &t_vtxo2_rec, &t_vtxo2_val, &[&t_vtxo2_tx], t_vtxo2_nonce, "batch", "live", "");
		taker2.require_checkpoint_exit(Some(true)).unwrap();
		let shown_2 = taker2.swap_read(&vtxo_offer_text, false).unwrap();
		assert_eq!(shown_2["coins_spent"], json!(1));
		let acc_2 = taker2.swap_accept_shown(&vtxo_offer_text, false, Some(&shown_2)).unwrap();
		assert_eq!(taker2.store.coin(&t_claim1_val.id.to_string()).unwrap().unwrap().state, "live",
			"taker must leave smaller claim-1 coin untouched and spend exit-capable vtxo-1 coin");
		let done_2 = maker2.swap_complete(acc_2["accept"].as_str().unwrap(), false).unwrap();
		assert_eq!(cosign_calls.load(Ordering::SeqCst), 2);
		let made_2_id = done_2["transfer"]["kept"][0]["leaf_id"].as_str().unwrap();
		let bytes_2 = maker2.store.coin(made_2_id).unwrap().unwrap().record;
		assert_eq!(bytes_2[0], arca_covenant::transfer::COIN_RECORD_VERSION_EXIT);
		let CoinRecord::Transfer(tr_2) = CoinRecord::from_bytes(&bytes_2).unwrap() else { panic!("expected transfer") };
		assert!(tr_2.inputs.iter().all(|i| i.exit), "every checkpoint of the completed swap must have its owner's exit");
		assert_eq!(maker2.store.coin(&m_claim_small_val.id.to_string()).unwrap().unwrap().state, "live");

		// 4. With `instant_limit` set (`shapes == true`) and `require_checkpoint_exit = true`,
		//    a maker holding an `at_risk` received `vtxo-1` coin AND an exact-`need` `claim-1`
		//    coin with earlier expiry shapes the `vtxo-1` coin and offers the shaped `vtxo-1`
		//    coin (never picking the equal-valued `claim-1` coin in `shape_for_trade`).
		let (mut shaped_maker, shaped_dir) = open_wallet("shaped-maker", maker_mnemonic);
		shaped_maker.store.set_meta(super::super::places::INSTANT_LIMIT, "1000000000").unwrap();
		shaped_maker.store.set_meta(super::super::places::INSTANT_CAP_SEEN, "1000000000").unwrap();
		shaped_maker.store.set_meta(super::super::places::INSTANT_COUNTED, &json!([m_recv_val.id.to_string()]).to_string()).unwrap();
		put_coin(&shaped_maker, &maker_keys, &m_recv_rec, &m_recv_val, &[&s_vtxo_tx], m_recv_nonce, "transfer", "live", "");
		put_coin(&shaped_maker, &maker_keys, &m_claim_exact_rec, &m_claim_exact_val, &[&m_claim_exact_tx], m_claim_exact_nonce, "batch", "live", "");
		shaped_maker.require_checkpoint_exit(Some(true)).unwrap();

		let shaped_offer = shaped_maker.swap_offer(asset_x, 100_000, asset_y, 100_000).unwrap();
		assert_ne!(shaped_offer["details"]["inputs"][0]["leaf_id"], json!(m_claim_exact_val.id.to_string()),
			"shape_for_trade must not substitute the equal-valued claim-1 coin for the shaped vtxo-1 coin");
		assert_eq!(shaped_maker.store.coin(&m_claim_exact_val.id.to_string()).unwrap().unwrap().state, "live");

		put_coin(&taker2, &taker_keys, &t_vtxo3_rec, &t_vtxo3_val, &[&t_vtxo3_tx], t_vtxo3_nonce, "batch", "live", "");
		let shown_3 = taker2.swap_read(shaped_offer["offer"].as_str().unwrap(), false).unwrap();
		let acc_3 = taker2.swap_accept_shown(shaped_offer["offer"].as_str().unwrap(), false, Some(&shown_3)).unwrap();
		let done_3 = shaped_maker.swap_complete(acc_3["accept"].as_str().unwrap(), false).unwrap();
		let made_3_id = done_3["transfer"]["kept"][0]["leaf_id"].as_str().unwrap();
		let CoinRecord::Transfer(tr_3) = CoinRecord::from_bytes(&shaped_maker.store.coin(made_3_id).unwrap().unwrap().record).unwrap() else {
			panic!("expected transfer");
		};
		assert!(tr_3.inputs.iter().all(|i| i.exit));

		for d in [maker_dir, maker2_dir, taker_dir, taker_claim_dir, taker2_dir, shaped_dir] {
			let _ = std::fs::remove_dir_all(&d);
		}
	}
}

/// The outcome of a single ordered pass in [`Wallet::select_in_order`].
enum Selected {
	Paid(Vec<In>, u64, u64),
	Unsatisfied { chosen: Vec<In>, margin: u64, bound_refusal: Option<Error>, covered: bool },
}

/// A payment to a receive request as [`Wallet::send`] makes it: the
/// receiver's output and the coins, margins and change chosen for it.
struct SendPlan {
	asset: AssetId,
	value: u64,
	to: Out,
	to_out: ExplicitOutput,
	inputs: Vec<In>,
	margin: u64,
	change: u64,
	rule: Option<arca_covenant::Landing>,
}

/// The quote of `plan` as [`Wallet::send_quote`] answers it, and its fee:
/// the margins its checkpoints and its reassignment leave for their fees.
fn send_quote_of(plan: &SendPlan) -> (Value, u64) {
	let SendPlan { asset, value, inputs, margin, change, .. } = plan;
	let checkpoints: Vec<u64> = inputs.iter().map(|i| i.coin.value - i.checkpoint_value).collect();
	let fee = checkpoints.iter().sum::<u64>().saturating_add(*margin);
	(json!({
		"route": "leaf", "asset": asset.to_string(), "value": value.to_string(), "fee": fee.to_string(),
		"inputs": inputs.iter().map(|i| i.row.leaf_id.clone()).collect::<Vec<_>>(),
		"margins": {"asset": asset.to_string(), "checkpoints": checkpoints.iter().map(|m| m.to_string()).collect::<Vec<_>>(),
			"reassignment": margin.to_string()},
		"change": if *change > 0 { json!(change.to_string()) } else { Value::Null },
	}), fee)
}

/// The quote of a payment of `value` of `asset` over the wallet's channel
/// into the receiver's channel `theirs`, as [`Wallet::send_quote_routed`]
/// answers it: no fee.
fn channel_quote(theirs: &str, asset: AssetId, value: u64) -> Value {
	json!({"route": "channel", "asset": asset.to_string(), "value": value.to_string(), "fee": "0", "to": theirs})
}

/// A payment, `quote` as [`Wallet::send_quote_routed`] answers it and `fee`
/// its fee, held to what the program showed ([`Wallet::send_shown`]): with
/// `max_fee`, a fee of at most that; with `shown`, the same route, asset,
/// value, fee, coins given up, change and receiving channel. Else refused,
/// naming what it is now: the payment is not signed. (A refresh taken back
/// to pay it may have been: [`Wallet::send_leaf`].)
fn as_shown(quote: &Value, fee: u64, shown: Option<&Value>, max_fee: Option<u64>) -> Result<(), Error> {
	if let Some(most) = max_fee.filter(|m| fee > *m) {
		return Err(Error::Refused(format!("the payment's fee is {} of asset {}, above the {} allowed; no payment is signed", fee,
			quote["asset"].as_str().unwrap_or_default(), most)));
	}
	if let Some(s) = shown {
		for k in ["route", "asset", "value", "fee", "inputs", "change", "to"] {
			if s[k] != quote[k] {
				return Err(Error::Refused(format!("the payment's {} changed since it was shown: it is now {}; no payment is signed", k,
					quote[k])));
			}
		}
	}
	Ok(())
}

/// A validated coin ready to be committed atomically into the store.
enum AcceptedCoin {
	AlreadyHeld {
		out: Value,
		evidence: Option<(String, String)>,
	},
	Ready(Box<AcceptedNewCoin>),
}

/// Store rows and post-commit actions prepared for a coin acceptance.
struct AcceptedNewCoin {
	coin: CoinRow,
	owner: XOnlyPublicKey,
	owner_key: [u8; 32],
	adopt_nonce: bool,
	nonce_pending: bool,
	rest: bool,
	transfer_spent: Vec<String>,
	fill_spent: Vec<String>,
	prior_fill_spender: Option<String>,
	auto_exit_note: Option<String>,
	kind: &'static str,
	asset: String,
	value: String,
	hops: usize,
	source: String,
	deposit_watchtowers: bool,
	exit_fee: Option<Value>,
	board_info: Option<Value>,
	auto_exit: AutoExit,
}

/// Automatic on-chain exit triggered after committing a coin.
enum AutoExit {
	None,
	Home,
	Answer,
	Due,
	Late {
		batch_info: Value,
		sweeping: bool,
	},
}
