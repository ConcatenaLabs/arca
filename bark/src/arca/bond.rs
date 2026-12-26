//! The operator's equivocation bond, as the wallet checks it before it takes
//! a payment out of round, and as `watch-bond` watches it.
//!
//! The bond ([`arca_covenant::bond`]) is a coin anyone burns with two
//! different messages the operator key signed under one coin's salt. The
//! operator names it in `info.bond`; the wallet trusts none of that until it
//! has checked it on its own node ([`Wallet::bond_standing`]): the scripts
//! rebuilt from the operator key the wallet pinned and the published
//! withdrawal key and delay, the coin at the bond's script, unspent,
//! explicit and final (`bonded`), or at its notice output (`noticed`, with
//! the time it can be withdrawn); anything else is `missing`.
//!
//! Once a wallet has seen a standing bond of its operator, or its operator
//! names one, it requires one from then on ([`Wallet::bond_gate`]): a receive
//! request, a swap offered or accepted, is refused while the bond is missing,
//! in notice, or worth less in the reference unit (at the wallet's own node's
//! rates) than what the wallet would then hold out of round. A wallet whose
//! operator never named a bond says so and goes on. A coin that arrives out
//! of round while the bond does not stand is still the wallet's: the mailbox
//! says so, and `sync` asks for its refresh at once, since a coin that has
//! been through a round has no out-of-round lineage left to double-sign.
//!
//! A wallet that takes payments out of round from many others at once (a
//! maker, a swap service, an LSP) may also set an instant budget
//! ([`Wallet::set_instant_budget`]): a share of the bond's value, at the
//! wallet's own node's rate, that it holds out of round at most, all assets
//! counted in the reference unit. Past it the wallet refuses a payment, and
//! takes it after its next round, once what it holds is refreshed; `sync`
//! asks for that refresh at once. Where the operator suggests a share
//! (`info.bond.instant_budget_ppm`), the wallet takes the lower of the two.
//! No budget is set unless the wallet's owner sets one: the library imposes
//! none, and values the bond at its node's rate whatever its asset.
//!
//! What counts against the budget is what the operator, with someone other
//! than the wallet, could take from it by signing a second spend: each coin
//! of `received` lineage ([`super::places::Lineage`]) at its whole value: a
//! payment received, and what a trade paid the wallet (change included)
//! when some checkpoint of the trade has no owner's exit. A coin of the
//! wallet's own lineage (its round's and boards' coins, its own change from
//! paying out of them) counts nothing, and neither does a coin of `trade`
//! lineage, what a trade with its owner's exit on every checkpoint paid it:
//! if that trade dies, the coin the wallet gave comes home by its exit. A
//! coin on its way into a swap whose checkpoint has its owner's exit is
//! judged by its own lineage, since it comes home if the swap never
//! completes; one whose checkpoint has none counts as a coin received out
//! of round does. A coin given to a round participation (a refresh, an
//! offboard, an order, a take, a distribution) is judged by its own lineage
//! too: the one thing the wallet signs that spends it is its forfeit, as for
//! any coin given up in a round, to the operator alone and claimable only
//! with that round's connector, whether signed once the round is final or
//! before it is broadcast (an operator with `forfeits_before_broadcast`).
//! `coin_places` names each coin counted (`at_risk`).
//!
//! The wallet keeps the operator's signature over every message of its
//! coins' lineage ([`arca_covenant::bond::cosigned_by`]) and writes it as
//! evidence lines ([`Wallet::bond_evidence`]): `{"salt", "form", "rest",
//! "signature"}`. [`Wallet::watch_bond`] takes its own and any other's, counts
//! only those whose signature the operator key made, compares them under each
//! salt, and reads every spend on the chain and in the mempool of a script
//! that carries a watched salt's `K`: for a salt of its own coins, only once
//! an output those coins descend from is spent, since every spend under the
//! salt starts there, and a few seconds of blocks a run. Two different messages under one salt
//! burn the bond: the slash, with a fee coin of the wallet's own, is sent, and
//! sent again on every run until its block is final.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, OutPoint, Transaction, TxOut, Txid};
use serde_json::{json, Value};

use arca_covenant::bond::{self, BondPolicy, Evidence, Form, Signed};
use arca_covenant::{RelativeTime, WalletPolicy};

use super::chain::{hex, unhex, unhex32};
use super::exit::Payer;
use super::{Error, Wallet};

/// The store's note of the first bond of its operator the wallet saw stand,
/// or named: from then on it requires one.
pub const BOND_SEEN: &str = "bond_seen";
/// The slashes the wallet sent, and their transactions: sent again until
/// final.
pub const BOND_SLASHES: &str = "bond_slashes";
/// The height `watch-bond` read the chain to.
pub const BOND_SCANNED: &str = "bond_scanned";
/// The salts `watch-bond` has read the chain for, to [`BOND_SCANNED`].
pub const BOND_SALTS: &str = "bond_salts";
/// The operator's signatures `watch-bond` read from the chain and the
/// mempool, as evidence lines.
pub const BOND_FOUND: &str = "bond_found";
/// The wallet's instant budget, in millionths of the bond's value, or
/// absent: see [`Wallet::set_instant_budget`].
pub const INSTANT_BUDGET: &str = "instant_budget";
/// How far back `watch-bond` reads the chain at the most: a salt handed in
/// by another is read for from there, and the wallet's own from the block of
/// the oldest transaction its coins rest on, when that is later.
pub const FIRST_SCAN: u64 = 20_000;
/// How many blocks `watch-bond` reads before it notes how far it read.
pub const SCAN_CHUNK: u64 = 128;
/// The store key prefix under which a coin's evidence is kept once read
/// (`watch_bond`, `bond_evidence`), by its leaf id: a coin's record never changes.
pub const EVIDENCE_KEY: &str = "bond_evidence:";
/// The leaf id a sliced [`Wallet::watch_bond`] evidence pass last attempted
/// before stopping at [`SCAN_SLICE`], so the next slice starts after it and
/// a slow failing coin cannot starve later coins.
const EVIDENCE_CURSOR: &str = "bond_evidence_cursor";
/// How long one `watch-bond` reads blocks, and reads coins' evidence not
/// kept yet, before it stops and says more is left (`scanned.more`,
/// `evidence.unread`): the next run reads on from where it stopped.
pub const SCAN_SLICE: std::time::Duration = std::time::Duration::from_secs(5);

/// A coin's lifetime, the longest a coin the operator makes lives from its
/// round or board to its first expiry: a bond's notice must outlast it.
pub const LIFETIME: u64 = 28 * 86_400;
/// What a notice leaves beyond a lifetime and the longest exit delay.
pub const SLASH_MARGIN: u64 = 86_400;

/// The states of a coin the wallet holds that rest on an out-of-round
/// lineage the operator could double-sign.
// A lock the wallet holds as its payee is a coin received out of round,
// counted at risk until it is claimed ([`super::lock`]).
const HELD: [&str; 6] = ["live", "offered", "sending", "given", "forfeited", super::lock::LOCK_IN];

/// Where the operator's bond stands, as the wallet's own node shows it.
#[derive(Debug, Clone)]
pub struct Standing {
	/// `none` (the operator names no bond), `bonded`, `noticed` or `missing`.
	pub state: &'static str,
	pub policy: Option<BondPolicy>,
	/// The coin that stands: the bond, or its notice output.
	pub coin: Option<(OutPoint, TxOut)>,
	pub asset: Option<AssetId>,
	pub value: Option<u64>,
	pub withdrawable_at: Option<u32>,
	pub why: String,
}

/// A wallet's instant budget against its operator's bond, in atoms of the
/// reference unit at the wallet's node's rates.
#[derive(Debug, Clone)]
struct Budget {
	own_ppm: u32,
	operator_ppm: Option<u32>,
	/// The share taken: the lower of the two.
	ppm: u32,
	/// The bond's value.
	bond: u128,
	/// The budget: `ppm` millionths of `bond`.
	value: u128,
	/// What the wallet holds out of round, the payment asked for with it.
	held: u128,
	/// The room left, `value` less `held`, in atoms of each asset the node
	/// prices.
	room_atoms: BTreeMap<AssetId, u64>,
}

/// What the wallet holds out of round against the most it may hold
/// ([`Wallet::exposure`]).
#[derive(Debug, Clone)]
pub(crate) struct Exposure {
	/// Out of round, in atoms of the reference unit, over every asset the
	/// node prices.
	pub held: u128,
	/// The instant budget, or the bond's value without one.
	pub limit: u128,
	/// The assets held out of round that the node does not price.
	pub unpriced: Vec<String>,
	/// The bond's own asset when the node does not price it (it is then
	/// among `unpriced`, and `limit` is 0): the bond cannot be weighed.
	pub bond_unpriced: Option<String>,
}

impl Standing {
	fn of(state: &'static str, policy: Option<BondPolicy>, why: impl Into<String>) -> Standing {
		Standing { state, policy, coin: None, asset: None, value: None, withdrawable_at: None, why: why.into() }
	}
}

/// One evidence line: a message the operator key signed under a salt.
pub fn evidence_line(salt: &[u8; 32], s: &Signed) -> Value {
	json!({"salt": hex(salt), "form": s.form.name(), "rest": hex(&s.rest), "signature": hex(s.signature.as_ref())})
}

/// An evidence line read back.
pub fn read_line(v: &Value) -> Result<([u8; 32], Signed), Error> {
	let salt = unhex32(v["salt"].as_str().unwrap_or_default())?;
	let form = v["form"].as_str().and_then(Form::from_name).ok_or_else(|| Error::Parse(format!("an evidence line's form: {}", v["form"])))?;
	let rest = unhex(v["rest"].as_str().unwrap_or_default())?;
	let signature = Signature::from_slice(&unhex(v["signature"].as_str().unwrap_or_default())?)
		.map_err(|e| Error::Parse(format!("an evidence line's signature: {}", e)))?;
	Ok((salt, Signed { form, rest, signature }))
}

/// Expected number of co-signed evidence lines carried by `record`
/// ([`arca_covenant::bond::cosigned_by`]): two per reassignment input plus
/// one per in-tree fill order, recursively down its lineage.
fn expected_evidence_lines(record: &arca_covenant::CoinRecord) -> usize {
	match record {
		arca_covenant::CoinRecord::Leaf { .. }
		| arca_covenant::CoinRecord::Board(_)
		| arca_covenant::CoinRecord::Accumulator { .. } => 0,
		arca_covenant::CoinRecord::Transfer(t) => t.inputs.iter().map(|i| 2 + expected_evidence_lines(&i.coin)).sum(),
		arca_covenant::CoinRecord::Fill(f) => 1 + expected_evidence_lines(&f.fill.order)
			+ f.fill.inputs.iter().map(|i| 2 + expected_evidence_lines(&i.coin)).sum::<usize>(),
	}
}

/// A cached [`EVIDENCE_KEY`] entry read back: requires non-empty `lines`,
/// `bases`, and `roots` arrays whose entries parse cleanly, whose line count
/// matches `expected_lines` when known, and whose signatures verify under
/// `chain` and `operator`, so any corrupted or truncated cache row is rebuilt
/// from the coin's record rather than silently losing evidence or anchors.
fn parse_cached_evidence(
	raw: &str,
	chain: &arca_covenant::Chain,
	operator: &XOnlyPublicKey,
	expected_lines: Option<usize>,
	verified: &mut BTreeSet<([u8; 32], [u8; 64])>,
) -> Option<(Vec<Value>, Vec<Txid>, Vec<OutPoint>)> {
	let k: Value = serde_json::from_str(raw).ok()?;
	let lines = k.get("lines")?.as_array()?;
	if lines.is_empty() || expected_lines.is_some_and(|n| lines.len() != n) {
		return None;
	}
	for line in lines {
		let (salt, signed) = read_line(line).ok()?;
		let d = bond::digest(chain, signed.form, &salt, &signed.rest);
		let key = (d, *signed.signature.as_ref());
		if !verified.contains(&key) {
			if !arca_covenant::sign::verify_digest(&signed.signature, &d, operator) {
				return None;
			}
			verified.insert(key);
		}
	}
	let bases = k.get("bases")?.as_array()?
		.iter()
		.map(|t| t.as_str().and_then(|s| Txid::from_str(s).ok()))
		.collect::<Option<Vec<Txid>>>()?;
	let roots = k.get("roots")?.as_array()?
		.iter()
		.map(|o| o.as_str().and_then(|s| OutPoint::from_str(s).ok()))
		.collect::<Option<Vec<OutPoint>>>()?;
	if bases.is_empty() || roots.is_empty() {
		return None;
	}
	Some((lines.clone(), bases, roots))
}

/// The asset and amount of the coin a rebindable message's rest names: the
/// rest is `asset ‖ 01 01 ‖ value ‖ m ‖ m output hashes`, after a
/// landing leaf's landing program where the leaf is one
/// ([`arca_covenant::landing::PROGRAM_BYTES`]); its length says which.
fn coin_of_rest(rest: &[u8]) -> Option<(AssetId, u64)> {
	[0, arca_covenant::landing::PROGRAM_BYTES].into_iter().find_map(|at| {
		let r = rest.get(at..)?;
		let m = *r.get(42)? as usize;
		if r.len() != 43 + 32 * m || r[32] != 1 || r[33] != 1 {
			return None;
		}
		let mut a = [0u8; 32];
		a.copy_from_slice(&r[..32]);
		Some((AssetId::from_byte_array(a), u64::from_le_bytes(r[34..42].try_into().ok()?)))
	})
}

/// The watched salt a push of a leaf's collaborative script names: its
/// `K`, or a landing leaf's `K ‖ P`.
fn watched_push<'a>(push: &[u8], ks: &'a BTreeMap<[u8; 32], [u8; 32]>) -> Option<&'a [u8; 32]> {
	if push.len() != 32 && push.len() != 32 + arca_covenant::landing::PROGRAM_BYTES {
		return None;
	}
	ks.get(<&[u8; 32]>::try_from(&push[..32]).ok()?)
}

impl Wallet {
	/// The operator's bond as `info` names it and the wallet's own node
	/// shows it: see the [module documentation](self).
	pub(crate) fn bond_standing(&self, info: &Value) -> Result<Standing, Error> {
		let b = &info["bond"];
		if b.is_null() {
			return Ok(Standing::of("none", None, "the operator names no bond"));
		}
		let w = match b["withdraw_key"].as_str().map(XOnlyPublicKey::from_str) {
			Some(Ok(w)) => w,
			_ => return Ok(Standing::of("missing", None, format!("the bond's withdrawal key does not read: {}", b["withdraw_key"]))),
		};
		let d = match b["notice_units"].as_u64().and_then(|u| u16::try_from(u).ok()).map(RelativeTime::from_units) {
			Some(Ok(d)) => d,
			_ => return Ok(Standing::of("missing", None, format!("the bond's notice does not read: {}", b["notice_units"]))),
		};
		let policy = match BondPolicy::new(self.genesis, self.operator, w, d) {
			Ok(p) => p,
			Err(e) => return Ok(Standing::of("missing", None, e.to_string())),
		};
		let least = LIFETIME + Self::delay(self.cfg.max_exit_delay_units).seconds() + SLASH_MARGIN;
		if d.seconds() < least {
			return Ok(Standing::of("missing", Some(policy), format!("the bond's notice of {} s is shorter than a coin's lifetime, the longest \
				exit delay and a day, {} s: a coin paid out of round could outlive it", d.seconds(), least)));
		}
		if b["script_pubkey"].as_str() != Some(&hex(policy.script_pubkey().as_bytes())) {
			return Ok(Standing::of("missing", Some(policy), "the bond's script is not the one its terms and the operator key make"));
		}
		let Some(op) = b["outpoint"].as_str().and_then(|s| parse_outpoint(s).ok()) else {
			return Ok(Standing::of("missing", Some(policy), format!("the operator names no bond coin ({})", b["state"])));
		};
		// Where the bond coin is and whether it stands, read together.
		self.chain.read_ahead_of(std::slice::from_ref(&op.txid), std::slice::from_ref(&op));
		let Some(tx) = self.chain.transaction(&op.txid)? else {
			return Ok(Standing::of("missing", Some(policy), format!("this wallet's node holds no transaction {}", op.txid)));
		};
		let Some(out) = tx.output.get(op.vout as usize).cloned() else {
			return Ok(Standing::of("missing", Some(policy), format!("{} has no output {}", op.txid, op.vout)));
		};
		let (asset, value) = match (out.asset.explicit(), out.value.explicit()) {
			(Some(a), Some(v)) if out.script_pubkey == policy.script_pubkey() => (a, v),
			_ => return Ok(Standing::of("missing", Some(policy), format!("{}:{} is not an explicit coin at the bond's script", op.txid, op.vout))),
		};
		let mut s = Standing { asset: Some(asset), value: Some(value), ..Standing::of("bonded", Some(policy), "") };
		if self.chain.unspent(&op)? {
			if !self.chain.finality(&op.txid)?.is_final() {
				s.state = "missing";
				s.why = format!("the bond coin {}:{} is not final yet", op.txid, op.vout);
				return Ok(s);
			}
			s.coin = Some((op, out));
			s.why = format!("{}:{} is unspent and final", op.txid, op.vout);
			return Ok(s);
		}
		let notice = b["notice"].as_str().and_then(|n| parse_outpoint(n).ok());
		if let Some(n) = notice {
			if let Some(ntx) = self.chain.transaction(&n.txid)? {
				let o = ntx.output.get(n.vout as usize).cloned();
				let whole = o.as_ref().is_some_and(|o| o.script_pubkey == policy.notice_script_pubkey() && o.asset.explicit() == Some(asset)
					&& o.value.explicit() == Some(value)) && ntx.input.iter().any(|i| i.previous_output == op);
				if whole && self.chain.unspent(&n)? {
					s.state = "noticed";
					s.withdrawable_at = self.chain.coin_time(&n.txid)?.map(|t| t.saturating_add(d.seconds() as u32));
					s.coin = Some((n, o.expect("checked")));
					s.why = format!("the bond is in notice at {}:{}", n.txid, n.vout);
					return Ok(s);
				}
			}
		}
		s.state = "missing";
		s.why = format!("the bond coin {}:{} is spent{}", op.txid, op.vout, if notice.is_some() { ", and not into its notice output" } else { "" });
		Ok(s)
	}

	/// What the wallet holds at risk out of round, by asset: each coin the
	/// operator and someone else could take from it by signing twice
	/// ([`Self::at_risk_coins`]), not yet refreshed in a round.
	fn out_of_round(&self) -> Result<BTreeMap<AssetId, u64>, Error> {
		let mut out: BTreeMap<AssetId, u64> = BTreeMap::new();
		for c in self.at_risk_coins()? {
			let a = AssetId::from_str(&c.asset).map_err(|e| Error::Store(e.to_string()))?;
			*out.entry(a).or_default() = out.get(&a).copied().unwrap_or(0).saturating_add(c.value);
		}
		Ok(out)
	}

	/// The coins the wallet holds at risk out of round ([`Self::at_risk`]):
	/// what [`Self::out_of_round`] sums, and what `coin_places` names
	/// (`at_risk`).
	pub(crate) fn at_risk_coins(&self) -> Result<Vec<super::store::CoinRow>, Error> {
		let coins = self.store.coins_in_states(&HELD)?;
		let given: BTreeSet<&str> = coins.iter().filter(|c| c.state == "given").map(|c| c.leaf_id.as_str()).collect();
		let in_round = if given.is_empty() { BTreeSet::new() } else { self.given_to_rounds(&given)? };
		let mut out = vec![];
		for c in coins {
			if HELD.contains(&c.state.as_str()) && self.at_risk(&c, &in_round)? {
				out.push(c);
			}
		}
		Ok(out)
	}

	/// Of the coins `given` (each in state `given`), by leaf id, those a
	/// participation the wallet keeps gives up: one not released, withdrawn,
	/// refused or lost. A void or expired one is kept, as the operator may
	/// keep a coin given up there (a withdrawal it answered with the coin not
	/// `returned`, a submission it answered void or expired), which stays
	/// `given`. Indexed membership seeks depend only on the requested coins.
	fn given_to_rounds(&self, given: &BTreeSet<&str>) -> Result<BTreeSet<String>, Error> {
		self.store.given_coins_in_rounds(&given.iter().copied().collect::<Vec<_>>())
	}

	/// Whether the coin `c` is at risk out of round: whether the operator,
	/// with someone other than the wallet, could take it from the wallet by
	/// signing a second spend. `in_round` holds the coins in state `given`
	/// that a participation the wallet keeps gives up
	/// ([`Self::given_to_rounds`]).
	///
	/// - A coin of `received` lineage ([`super::places::Lineage`]): a
	///   payment received, or what a trade paid the wallet (change included)
	///   when some checkpoint of the trade has no owner's exit, is at risk at
	///   its whole value: another input's owner and the operator can spend it
	///   elsewhere, and every coin the reassignment made is void.
	/// - A coin of the wallet's own lineage (a round's or a board's, or its
	///   own change from paying out of one) is not: only the wallet's key
	///   spends it. Nor is a coin of `trade` lineage: what a trade with its
	///   owner's exit on every checkpoint paid the wallet. Should that trade
	///   die, the coin the wallet gave comes home by its exit.
	/// - A coin given to a round participation (`given`, and one of `in_round`)
	///   is judged by its own lineage, as while it is live. Over the coin the
	///   wallet signs digests under the participation's own tags (its
	///   attestation, a withdrawal, a decline), none of which spends it, and
	///   its forfeit, as for every coin given up in a round: to the operator
	///   alone and claimable only with that round's connector, whether signed
	///   once the round is final (the coin is then `forfeited`, judged so
	///   already) or before the round is broadcast, for an operator with
	///   `forfeits_before_broadcast` (a round then lost leaves the coin
	///   `given` with its forfeit signed).
	///   Nothing in a round gives another party a key to the coin's lineage.
	/// - A coin on its way into a swap or a fill (`offered`, `sending`, or a
	///   `given` coin no participation the wallet keeps names) whose
	///   checkpoint has its owner's exit is judged by its own lineage: if the
	///   trade never completes, the coin comes home by that exit. One whose
	///   checkpoint has none counts as a coin received out of round does, as
	///   it always has: should the trade die, it would stand in a checkpoint
	///   only the wallet and the operator can spend.
	fn at_risk(&self, c: &super::store::CoinRow, in_round: &BTreeSet<String>) -> Result<bool, Error> {
		let paid_out = c.kind == "transfer" || c.kind == "fill";
		let to_round = c.state == "given" && in_round.contains(&c.leaf_id);
		if matches!(c.state.as_str(), "offered" | "sending" | "given") && !to_round && !self.given_with_exit(c)? {
			return Ok(paid_out);
		}
		self.received_out_of_round(c)
	}

	/// Whether the coin `c`, live, is at risk out of round: a coin of kind
	/// transfer or fill (a payment out of round, or a trade's) of `received`
	/// lineage ([`super::places::Lineage`]). What [`Self::at_risk`] says of
	/// a live coin, and what a swap's choice of coins reads
	/// ([`super::pay::fit_order`]): spending such a coin adds nothing at
	/// risk, spending any other may.
	pub(crate) fn received_out_of_round(&self, c: &super::store::CoinRow) -> Result<bool, Error> {
		if c.kind != "transfer" && c.kind != "fill" {
			return Ok(false);
		}
		let record = Self::record_of(c)?;
		Ok(self.lineage(&record) == super::places::Lineage::Received)
	}

	/// Whether the coin `c`, on its way into a swap, goes into a checkpoint
	/// with its owner's exit: its swap's acceptance signs so. A swap not yet
	/// accepted, and a fill, count as one without.
	fn given_with_exit(&self, c: &super::store::CoinRow) -> Result<bool, Error> {
		let Some(id) = c.note.strip_prefix("swap ") else { return Ok(false) };
		Ok(match self.store.swap(id)? {
			Some((_, _, Some(accept), _)) => serde_json::from_str::<Value>(&accept).is_ok_and(|a| a["checkpoint_exit"] == json!(true)),
			_ => false,
		})
	}

	/// `held` worth more than the bond's `value` of `asset`, and by how much,
	/// in the reference unit at the wallet's node's rates (in atoms where all
	/// is one asset). A value the node cannot price is refused, never guessed.
	fn exceeds(&self, held: &BTreeMap<AssetId, u64>, asset: AssetId, value: u64) -> Result<Option<String>, Error> {
		if held.keys().all(|a| *a == asset) {
			let h = held.get(&asset).copied().unwrap_or(0);
			return Ok((h > value).then(|| format!("{} atoms of asset {}, more than the bond's {}", h, asset, value)));
		}
		let rates = self.chain.fee_rates()?;
		let worth = |a: &AssetId, v: u64| -> Result<u128, Error> {
			let r = rates.get(a).ok_or_else(|| Error::Refused(format!("this wallet's node has no rate for asset {}, so it cannot weigh \
				what it holds out of round against the operator's bond; it takes no payment out of round until it can", a)))?;
			Ok(v as u128 * *r as u128 / 100_000_000)
		};
		let mut h = 0u128;
		for (a, v) in held {
			h += worth(a, *v)?;
		}
		let b = worth(&asset, value)?;
		Ok((h > b).then(|| format!("{} atoms of the reference unit at this node's rates, more than the bond's {}", h, b)))
	}

	/// Sets the wallet's instant budget: the share of the bond's value, in
	/// millionths (more than 0, at most 1,000,000), that it holds out of round
	/// at most; `None` sets none. See the [module documentation](self).
	pub fn set_instant_budget(&self, ppm: Option<u32>) -> Result<Value, Error> {
		match ppm {
			Some(p) if p == 0 || p > 1_000_000 => return Err(Error::Parse(format!(
				"an instant budget of {} millionths is not a share of the bond, more than 0 and at most 1,000,000", p))),
			Some(p) => self.store.set_meta(INSTANT_BUDGET, &p.to_string())?,
			None => self.store.set_meta(INSTANT_BUDGET, "")?,
		}
		Ok(json!({"instant_budget_ppm": ppm}))
	}

	/// [`Self::set_instant_budget`] from a share written as a decimal
	/// fraction (`"0.1"`), or `"off"`.
	pub fn set_instant_budget_text(&self, share: &str) -> Result<Value, Error> {
		if share == "off" {
			return self.set_instant_budget(None);
		}
		let f: f64 = share.parse().map_err(|_| Error::Parse(format!("an instant budget of {:?}: a share of the bond such as 0.1, or off", share)))?;
		if !(f > 0.0 && f <= 1.0) {
			return Err(Error::Parse(format!("an instant budget of {}: a share of the bond more than 0 and at most 1", share)));
		}
		self.set_instant_budget(Some(((f * 1_000_000.0).round() as u32).max(1)))
	}

	/// The instant budget the wallet set, in millionths of the bond.
	fn own_budget_ppm(&self) -> Result<Option<u32>, Error> {
		Ok(self.store.meta(INSTANT_BUDGET)?.and_then(|v| v.parse::<u32>().ok()).filter(|p| *p > 0 && *p <= 1_000_000))
	}

	/// The instant budget against a standing bond of `value` of `asset`, and
	/// what `held` is worth, both in the reference unit at the wallet's
	/// node's rates: `None` while the wallet sets no budget. The share is the
	/// lower of the wallet's own and the operator's suggestion. A value the
	/// node cannot price is refused, never guessed.
	fn budget(&self, info: &Value, held: &BTreeMap<AssetId, u64>, asset: AssetId, value: u64) -> Result<Option<Budget>, Error> {
		let Some(own) = self.own_budget_ppm()? else { return Ok(None) };
		let operator = info["bond"]["instant_budget_ppm"].as_u64().and_then(|p| u32::try_from(p).ok()).filter(|p| *p > 0);
		let ppm = operator.map_or(own, |o| o.min(own));
		let rates = self.chain.fee_rates()?;
		let worth = |a: &AssetId, v: u64| -> Result<u128, Error> {
			let r = rates.get(a).ok_or_else(|| Error::Refused(format!("this wallet's node has no rate for asset {}, so it cannot weigh \
				what it holds out of round against its instant budget; it takes no payment out of round until it can", a)))?;
			Ok(v as u128 * *r as u128 / 100_000_000)
		};
		let bond = worth(&asset, value)?;
		let mut h = 0u128;
		for (a, v) in held {
			h += worth(a, *v)?;
		}
		let value = bond * ppm as u128 / 1_000_000;
		// The room left in each asset the node prices, in its own atoms (rounded down).
		let room = value.saturating_sub(h);
		let room_atoms = rates.iter().filter(|(_, r)| **r > 0)
			.map(|(a, r)| (*a, (room * 100_000_000 / *r as u128).min(u64::MAX as u128) as u64)).collect();
		Ok(Some(Budget { own_ppm: own, operator_ppm: operator, ppm, bond, value, held: h, room_atoms }))
	}

	/// The bond's check before the wallet takes a payment out of round of
	/// `incoming` (the asset and amount, when the request names them): `Ok`
	/// with a note when the operator names no bond and the wallet never saw
	/// one; a refusal when the bond is required and does not stand, or does
	/// not cover what the wallet would hold out of round.
	pub(crate) fn bond_gate(&self, incoming: Option<(AssetId, u64)>) -> Result<Option<String>, Error> {
		// A wallet with an instant limit ([`super::places`]) never refuses a
		// payment here: what it counts at once is within its limit, and
		// anything past it, or that it cannot value, arrives and counts only
		// after its round, so the bond is the safety of nothing above the
		// limit. The refusal is said instead.
		let gate = self.bond_gate_strict(incoming);
		if self.own_instant_limit()?.is_some() {
			if let Err(Error::Refused(why)) = &gate {
				return Ok(Some(format!("{}; with an instant limit the payment is taken, and counts once its round has made it the \
					wallet's own", why)));
			}
		}
		gate
	}

	/// [`Self::bond_gate`] without an instant limit.
	fn bond_gate_strict(&self, incoming: Option<(AssetId, u64)>) -> Result<Option<String>, Error> {
		let info = self.server_info()?;
		let s = self.bond_standing(&info)?;
		let seen = self.store.meta(BOND_SEEN)?.is_some();
		if s.state == "none" && !seen {
			return Ok(Some("this operator posts no bond: a payment out of round rests on its sender and the operator not colluding, \
				until the coin is refreshed in a round".into()));
		}
		if s.state != "bonded" {
			if s.state != "none" || seen {
				self.store.set_meta(BOND_SEEN, &json!({"why": "required"}).to_string())?;
			}
			return Err(Error::Refused(format!("the operator's bond is {}: {}; the wallet takes no payment out of round from an operator \
				whose bond does not stand", if s.state == "none" { "gone" } else { s.state }, s.why)));
		}
		let (asset, value) = (s.asset.expect("bonded"), s.value.expect("bonded"));
		if !seen {
			let (op, _) = s.coin.as_ref().expect("bonded");
			self.store.set_meta(BOND_SEEN, &json!({"outpoint": format!("{}:{}", op.txid, op.vout)}).to_string())?;
		}
		let mut held = self.out_of_round()?;
		if let Some((a, v)) = incoming {
			*held.entry(a).or_default() = held.get(&a).copied().unwrap_or(0).saturating_add(v);
		}
		if let Some(why) = self.exceeds(&held, asset, value)? {
			return Err(Error::Refused(format!("with this payment the wallet would hold out of round {}: a double-sign would pay the \
				operator more than its bond costs it; have coins refreshed in a round first", why)));
		}
		if let Some(b) = self.budget(&info, &held, asset, value)? {
			if b.held > b.value {
				return Err(Error::Refused(format!("with this payment the wallet would hold out of round {} atoms of the reference unit at \
					this node's rates, past its instant budget of {} ({} millionths of the bond's {}): it takes the rest after the next round, \
					once what it holds is refreshed", b.held, b.value, b.ppm, b.bond)));
			}
		}
		Ok(None)
	}

	/// What the wallet holds out of round against the most it may hold, both
	/// in the reference unit at its node's rates, over every asset: its
	/// instant budget when it sets one, else the bond's whole value. The
	/// assets the node does not price (no rate, or a rate of 0) are named
	/// apart (`unpriced`), the bond's own among them when the node has no
	/// rate for it (`bond_unpriced`; then `limit` is 0): they cannot be
	/// weighed, so a caller treats them as past any share. `None` while the
	/// operator posts no bond, or its bond does not stand (`sync` then
	/// refreshes every such coin by itself, [`Self::uncovered`]).
	pub(crate) fn exposure(&self) -> Result<Option<Exposure>, Error> {
		let info = self.server_info()?;
		let s = self.bond_standing(&info)?;
		if s.state != "bonded" {
			return Ok(None);
		}
		let (asset, value) = (s.asset.expect("bonded"), s.value.expect("bonded"));
		let rates: BTreeMap<AssetId, u64> = self.chain.fee_rates()?.into_iter().filter(|(_, r)| *r > 0).collect();
		let mut unpriced = vec![];
		let mut bond_unpriced = None;
		let bond = match rates.get(&asset) {
			Some(rate) => value as u128 * *rate as u128 / 100_000_000,
			None => {
				unpriced.push(asset.to_string());
				bond_unpriced = Some(asset.to_string());
				0
			},
		};
		let operator = info["bond"]["instant_budget_ppm"].as_u64().and_then(|p| u32::try_from(p).ok()).filter(|p| *p > 0);
		let limit = match self.own_budget_ppm()? {
			Some(own) => bond * operator.map_or(own, |o| o.min(own)) as u128 / 1_000_000,
			None => bond,
		};
		let mut held = 0u128;
		for (a, v) in self.out_of_round()? {
			match rates.get(&a) {
				Some(r) => held += v as u128 * *r as u128 / 100_000_000,
				None if !unpriced.contains(&a.to_string()) => unpriced.push(a.to_string()),
				None => {},
			}
		}
		Ok(Some(Exposure { held, limit, unpriced, bond_unpriced }))
	}

	/// The bond's asset while the operator's bond stands and the wallet's
	/// node has no rate for it (none, or 0): the bond then backs nothing the
	/// wallet can weigh, whatever it holds out of round and whether it sets
	/// an instant limit or not (that limit is then 0,
	/// [`Self::instant_limit`]). `None` otherwise, and while the bond does
	/// not stand.
	pub(crate) fn bond_unpriced(&self, info: &Value) -> Result<Option<AssetId>, Error> {
		let s = self.bond_standing(info)?;
		if s.state != "bonded" {
			return Ok(None);
		}
		let asset = s.asset.expect("bonded");
		Ok((!self.chain.fee_rates()?.get(&asset).is_some_and(|r| *r > 0)).then_some(asset))
	}

	/// The coins that rest on an out-of-round lineage while the operator's
	/// bond does not stand or does not cover them: `sync` asks for their
	/// refresh at once. Empty while the operator never named a bond and the
	/// wallet never saw one.
	pub(crate) fn uncovered(&self) -> Result<Vec<String>, Error> {
		let held = self.out_of_round()?;
		if held.is_empty() {
			return Ok(vec![]);
		}
		let info = match self.server_info() {
			Ok(i) => i,
			Err(_) => return Ok(vec![]),
		};
		// A node or an operator that does not answer holds back no refresh
		// the coin's own dates ask for: the next sync looks again.
		let s = match self.bond_standing(&info) {
			Ok(s) => s,
			Err(_) => return Ok(vec![]),
		};
		if s.state == "none" && self.store.meta(BOND_SEEN)?.is_none() {
			return Ok(vec![]);
		}
		let covered = s.state == "bonded" && self.exceeds(&held, s.asset.expect("bonded"), s.value.expect("bonded")).ok().flatten().is_none()
			&& self.budget(&info, &held, s.asset.expect("bonded"), s.value.expect("bonded")).ok().flatten().is_none_or(|b| b.held <= b.value);
		if covered {
			return Ok(vec![]);
		}
		Ok(self.store.coins_in("live")?.into_iter()
			.filter(|c| (c.kind == "transfer" || c.kind == "fill") && c.state == "live")
			.map(|c| c.leaf_id).collect())
	}

	/// `arca bond`: the operator's bond as this wallet checks it, and what
	/// the wallet holds out of round against it.
	pub fn bond(&self) -> Result<Value, Error> {
		let info = self.server_info()?;
		let s = self.bond_standing(&info)?;
		if s.state == "bonded" && self.store.meta(BOND_SEEN)?.is_none() {
			let (op, _) = s.coin.as_ref().expect("bonded");
			self.store.set_meta(BOND_SEEN, &json!({"outpoint": format!("{}:{}", op.txid, op.vout)}).to_string())?;
		}
		let held = self.out_of_round()?;
		let covers = match (s.state, s.asset, s.value) {
			("bonded", Some(a), Some(v)) => match self.exceeds(&held, a, v) {
				Ok(None) => json!(true),
				Ok(Some(why)) => json!(format!("no: {}", why)),
				Err(e) => json!(format!("no: {}", e)),
			},
			_ => json!(false),
		};
		let budget = match (s.state, s.asset, s.value) {
			("bonded", Some(a), Some(v)) => match self.budget(&info, &held, a, v) {
				Ok(Some(b)) => json!({"ppm": b.ppm, "own_ppm": b.own_ppm, "operator_ppm": b.operator_ppm, "bond_value": b.bond.to_string(),
					"value": b.value.to_string(), "held_value": b.held.to_string(), "room": b.value.saturating_sub(b.held).to_string(),
					"room_atoms": b.room_atoms.iter().map(|(a, v)| (a.to_string(), json!(v.to_string()))).collect::<serde_json::Map<_, _>>()}),
				Ok(None) => Value::Null,
				Err(e) => json!({"error": e.to_string()}),
			},
			_ => match self.own_budget_ppm()? {
				Some(p) => json!({"ppm": p, "own_ppm": p, "value": "0", "room": "0"}),
				None => Value::Null,
			},
		};
		Ok(json!({
			"state": s.state, "why": s.why, "required": self.store.meta(BOND_SEEN)?.is_some(),
			"coin": s.coin.as_ref().map(|(op, _)| format!("{}:{}", op.txid, op.vout)),
			"asset": s.asset.map(|a| a.to_string()), "value": s.value.map(|v| v.to_string()), "withdrawable_at": s.withdrawable_at,
			"out_of_round": held.iter().map(|(a, v)| json!({"asset": a.to_string(), "value": v.to_string()})).collect::<Vec<_>>(),
			"covers": covers, "instant_budget": budget,
		}))
	}

	/// Every message the operator key signed that the wallet's coins rest
	/// on, as evidence lines: what the wallet hands a watcher. Unlike
	/// [`Self::watch_bond`], reads every coin not kept yet without stopping
	/// at [`SCAN_SLICE`]. Omits the count of any coins whose lineage could
	/// not be read (missing base transaction, undecodable or unresolvable
	/// record); callers that need to know whether the list is partial should
	/// use [`Self::bond_evidence_all`].
	pub fn bond_evidence(&self) -> Result<Vec<Value>, Error> {
		Ok(self.bond_evidence_all()?.0)
	}

	/// [`Self::bond_evidence`], with the count of out-of-round coins whose
	/// evidence could not be read (for example because a base transaction is
	/// not on the chain now or a coin record could not be decoded or
	/// resolved). Node and store errors return `Err` after keeping what was
	/// already read.
	pub fn bond_evidence_all(&self) -> Result<(Vec<Value>, usize), Error> {
		let (rows, unread) = self.evidence_by_coin(None)?;
		Ok((rows.into_iter().map(|(line, _, _)| line).collect(), unread))
	}

	/// The evidence of every coin the wallet holds or held out of round:
	/// each line its operator co-signed under a salt, with the base
	/// transactions and root outputs of the coin's lineage. A coin's record
	/// never changes, so what it yields is kept in the store by its leaf id
	/// ([`EVIDENCE_KEY`]) once read, and read again only for coins not kept
	/// yet. When `slice` is `Some`, stops after that much time once at least
	/// one uncached coin has been read, so periodic upkeep (`watch_bond`)
	/// never holds a wallet of a long history for minutes ahead of a
	/// person's command, and skips per-coin base/record failures without
	/// aborting the watch (returning only slice-deferred coins in the unread
	/// count); when `None` (`bond_evidence`), reads every uncached coin,
	/// propagates node and store errors after keeping progress, and returns
	/// the count of coins whose record or missing base could not be read.
	fn evidence_by_coin(&self, slice: Option<std::time::Duration>)
		-> Result<(Vec<(Value, Vec<Txid>, Vec<OutPoint>)>, usize), Error>
	{
		const KEEP_FLUSH: usize = 64;
		let strict = slice.is_none();
		let started = web_time::Instant::now();
		let mut last_flush = started;
		let mut now: Option<arca_covenant::MedianTime> = None;
		let mut seen: BTreeMap<([u8; 32], Vec<u8>), usize> = BTreeMap::new();
		let mut verified: BTreeSet<([u8; 32], [u8; 64])> = BTreeSet::new();
		let mut out: Vec<(Value, Vec<Txid>, Vec<OutPoint>)> = vec![];
		let mut left = 0usize;
		let mut attempted = 0usize;
		let mut last_attempted: Option<String> = None;
		let mut keep: Vec<(String, String)> = vec![];
		let flush = |keep: &mut Vec<(String, String)>, last_flush: &mut web_time::Instant| -> Result<(), Error> {
			if !keep.is_empty() {
				let entries: Vec<(&str, String)> = keep.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
				self.store.set_metas(&entries)?;
				keep.clear();
				*last_flush = web_time::Instant::now();
			}
			Ok(())
		};
		let mut coins: Vec<_> = self.store.coins()?.into_iter()
			.filter(|c| c.kind == "transfer" || c.kind == "fill")
			.collect();
		let cursor = if !strict {
			self.store.meta(EVIDENCE_CURSOR)?.filter(|s| !s.is_empty())
		} else {
			None
		};
		if let Some(ref cur) = cursor {
			if let Some(pos) = coins.iter().position(|c| c.leaf_id == *cur) {
				let len = coins.len();
				coins.rotate_left((pos + 1) % len);
			}
		}
		for c in coins {
			let key = format!("{}{}", EVIDENCE_KEY, c.leaf_id);
			let decoded = Self::record_of(&c);
			let expected = decoded.as_ref().ok().map(expected_evidence_lines);
			let kept = match self.store.meta(&key) {
				Ok(v) => v.as_deref().and_then(|raw| parse_cached_evidence(raw, &self.genesis, &self.operator, expected, &mut verified)),
				Err(e) => {
					let _ = flush(&mut keep, &mut last_flush);
					return Err(e);
				},
			};
			let (lines, bases, roots): (Vec<Value>, Vec<Txid>, Vec<OutPoint>) = match kept {
				Some(cached) => cached,
				None => {
					if attempted > 0 && slice.is_some_and(|limit| started.elapsed() >= limit) {
						left += 1;
						continue;
					}
					let Ok(record) = decoded else {
						if strict {
							left += 1;
						}
						continue;
					};
					attempted += 1;
					last_attempted = Some(c.leaf_id.clone());
					let txs = match self.base_txs(&record) {
						Ok(txs) => txs,
						Err(_) if !strict => continue,
						Err(Error::Missing(_) | Error::Parse(_) | Error::Refused(_) | Error::Unread(_)) => {
							left += 1;
							continue;
						},
						Err(e) => {
							let _ = flush(&mut keep, &mut last_flush);
							return Err(e);
						},
					};
					let now = match now {
						Some(n) => n,
						None => match self.now() {
							Ok(n) => {
								now = Some(n);
								n
							},
							Err(e) => {
								let _ = flush(&mut keep, &mut last_flush);
								return Err(e);
							},
						},
					};
					let policy: WalletPolicy = self.followed_policy(c.expiry, now);
					let Ok(valid) = self.resolve(&record, &txs, &policy) else {
						if strict {
							left += 1;
						}
						continue;
					};
					let bases: Vec<Txid> = txs.iter().map(|t| t.txid()).collect();
					let roots = valid.roots();
					let lines: Vec<Value> = bond::cosigned_by(&valid).iter().map(|e| evidence_line(&e.salt, &e.signed)).collect();
					keep.push((key, json!({"lines": lines, "bases": bases.iter().map(|t| t.to_string()).collect::<Vec<_>>(),
						"roots": roots.iter().map(|o| o.to_string()).collect::<Vec<_>>()}).to_string()));
					if keep.len() >= KEEP_FLUSH || last_flush.elapsed() >= SCAN_SLICE {
						flush(&mut keep, &mut last_flush)?;
					}
					(lines, bases, roots)
				},
			};
			for line in lines {
				let Ok((salt, signed)) = read_line(&line) else { continue };
				match seen.get(&(salt, signed.rest.clone())) {
					Some(&i) => {
						out[i].1.extend(bases.iter().copied());
						out[i].2.extend(roots.iter().copied());
					},
					None => {
						seen.insert((salt, signed.rest.clone()), out.len());
						out.push((line, bases.clone(), roots.clone()));
					},
				}
			}
		}
		if !strict {
			if left > 0 {
				if let Some(cur) = last_attempted {
					keep.push((EVIDENCE_CURSOR.to_string(), cur));
				}
			} else if cursor.is_some() {
				keep.push((EVIDENCE_CURSOR.to_string(), String::new()));
			}
		} else if left == 0 && self.store.meta(EVIDENCE_CURSOR)?.is_some_and(|s| !s.is_empty()) {
			keep.push((EVIDENCE_CURSOR.to_string(), String::new()));
		}
		flush(&mut keep, &mut last_flush)?;
		Ok((out, left))
	}

	/// The lowest height of a block that holds one of `bases`; past the tip
	/// while none is in a block, as nothing that spends what they made can
	/// be in one either.
	fn lowest_block(&self, bases: &[Txid], tip: u64) -> Result<u64, Error> {
		let mut lowest = tip.saturating_add(1);
		for t in bases {
			if let Some((_, h)) = self.chain.tx_block(t)? {
				lowest = lowest.min(h);
			}
		}
		Ok(lowest)
	}

	/// `arca watch-bond`: see the [module documentation](self). `lines` are
	/// evidence lines handed to the wallet by others; `fee_asset` the asset a
	/// slash's fee is paid in (the bond's own first, as for an exit).
	pub fn watch_bond(&mut self, lines: &[Value], fee_asset: Option<AssetId>) -> Result<Value, Error> {
		let info = self.server_info()?;
		let s = self.bond_standing(&info)?;
		let Some(policy) = s.policy else {
			return Ok(json!({"state": s.state, "why": s.why, "slashed": []}));
		};
		// Every line counts only when the operator key signed it.
		let mut by_salt: BTreeMap<[u8; 32], Vec<Signed>> = BTreeMap::new();
		let (mut good, mut bad) = (0usize, 0usize);
		let (own, unread) = self.evidence_by_coin(Some(SCAN_SLICE))?;
		// The signatures read from the chain and the mempool before: kept, so
		// a stretch of the chain noted as read is never read again.
		let mut found: Vec<Value> = self.store.meta(BOND_FOUND)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		// The transactions each of the wallet's own salts rests on: its
		// spends are in no block before theirs.
		let mut bases: BTreeMap<[u8; 32], Vec<Txid>> = BTreeMap::new();
		// And the outputs on the chain they descend from: a spend under the
		// salt is made only by spends that start at one of them.
		let mut roots: BTreeMap<[u8; 32], Vec<OutPoint>> = BTreeMap::new();
		let tagged = own.iter().map(|(v, b, r)| (v, Some((b, r)))).chain(lines.iter().chain(found.iter()).map(|v| (v, None)));
		for (v, b) in tagged {
			match read_line(v) {
				Ok((salt, signed)) if policy.verify(&salt, &signed) => {
					if let Some((b, r)) = b {
						bases.entry(salt).or_default().extend(b.iter().copied());
						roots.entry(salt).or_default().extend(r.iter().copied());
					}
					let list = by_salt.entry(salt).or_default();
					if !list.iter().any(|x| policy.digest_of(&salt, x) == policy.digest_of(&salt, &signed)) {
						list.push(signed);
					}
					good += 1;
				},
				_ => bad += 1,
			}
		}
		let mut from_chain = 0usize;
		let scanned = if by_salt.is_empty() {
			// No salt to watch: no block is read, and none is noted as read,
			// so the first coin the wallet takes is watched from its own base.
			json!({"from": null, "to": null, "blocks": 0, "mempool": false})
		} else {
			// The chain and the mempool: every spend of a script that pushes a
			// watched salt's K (or K ‖ P). A salt read before is read on from
			// where the last run stopped; a new one from the block of the
			// oldest transaction its coins rest on, a salt handed in by
			// another from `FIRST_SCAN` blocks back, and none further back.
			let ks: BTreeMap<[u8; 32], [u8; 32]> = by_salt.keys().map(|salt| (policy.chain.leaf_constant(salt), *salt)).collect();
			let tip = self.chain.tip()?.height;
			let oldest = tip.saturating_sub(FIRST_SCAN);
			let read_to = self.store.meta(BOND_SCANNED)?.and_then(|v| v.parse::<u64>().ok());
			let covered: BTreeSet<String> = match (read_to, self.store.meta(BOND_SALTS)?) {
				(None, _) => BTreeSet::new(),
				(Some(_), Some(v)) => serde_json::from_str(&v).unwrap_or_default(),
				// Read to a height by a wallet that noted no salts: the salts
				// it watches now are the ones it read for.
				(Some(_), None) => by_salt.keys().map(|s| hex(s)).collect(),
			};
			let mut from = tip.saturating_add(1);
			for salt in by_salt.keys() {
				let start = match read_to.filter(|_| covered.contains(&hex(salt))) {
					Some(h) => h.saturating_add(1),
					None => match bases.get(salt) {
						// The wallet's own salt: while every output its coins
						// descend from stands, nothing spends under it, and no
						// block is read for it; else from the block of a spent
						// one.
						Some(b) => {
							let lowest = self.lowest_block(b, tip)?;
							match self.chain.descendants_from(roots.get(salt).map(|r| r.as_slice()).unwrap_or(&[]), lowest)? {
								None if roots.get(salt).is_some_and(|r| !r.is_empty()) => tip.saturating_add(1),
								None => lowest,
								Some(h) => h.max(lowest),
							}
						},
						None => oldest,
					},
				};
				from = from.min(start.max(oldest));
			}
			let mut salts = covered;
			salts.extend(by_salt.keys().map(|s| hex(s)));
			let salts = serde_json::to_string(&salts).expect("a set");
			// A chunk at a time: its spends read, and what they show kept,
			// before its last height is noted, so a scan cut short goes on
			// from there. A salt new to this run lowers the note for the
			// others while its chunks below it are read: they are read
			// again, never skipped.
			// Each run reads for [`SCAN_SLICE`] at most, many blocks a
			// request, and says when more is left: the wallet is held while it
			// runs, and a person's command waits behind it.
			let started = web_time::Instant::now();
			let mut blocks = 0u64;
			let mut h = from;
			let mut more = false;
			while h <= tip {
				if blocks > 0 && started.elapsed() >= SCAN_SLICE {
					more = true;
					break;
				}
				let end = h.saturating_add(SCAN_CHUNK - 1).min(tip);
				let mut txs: Vec<Transaction> = vec![];
				self.chain.each_block_to(h, end, |_, b| {
					txs.extend(b.txdata.into_iter().skip(1));
					blocks += 1;
					Ok(false)
				})?;
				let new = self.read_spends(&txs, &policy, &ks, &mut by_salt)?;
				from_chain += self.keep_found(new, &mut found)?;
				self.store.set_meta(BOND_SALTS, &salts)?;
				self.store.set_meta(BOND_SCANNED, &end.to_string())?;
				h = end + 1;
			}
			if from > tip {
				self.store.set_meta(BOND_SALTS, &salts)?;
				self.store.set_meta(BOND_SCANNED, &tip.to_string())?;
			}
			let txs = self.chain.mempool_txs()?;
			let new = self.read_spends(&txs, &policy, &ks, &mut by_salt)?;
			from_chain += self.keep_found(new, &mut found)?;
			json!({"from": if from > tip { Value::Null } else { json!(from) }, "to": if more { json!(h - 1) } else { json!(tip) }, "blocks": blocks,
				"mempool": true, "more": more})
		};
		let conflicts: Vec<Evidence> = by_salt.iter().filter(|(_, l)| l.len() > 1)
			.map(|(salt, l)| Evidence { salt: *salt, a: l[0].clone(), b: l[1].clone() }).collect();
		// A slash for the first conflict, if the bond still stands and no
		// slash sent before spends it, and every slash sent before again
		// until final: the signatures read from the chain are kept, so the
		// conflict is found again on every run while the first slash waits.
		let mut slashes: BTreeMap<String, String> = self.store.meta(BOND_SLASHES)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let spent_by_a_slash = |op: &OutPoint| slashes.values().any(|raw| unhex(raw).ok()
			.and_then(|b| elements::encode::deserialize::<Transaction>(&b).ok())
			.is_some_and(|t| t.input.iter().any(|i| i.previous_output == *op)));
		let bond_coin = s.coin.clone().filter(|(op, _)| !spent_by_a_slash(op));
		let mut slashed = vec![];
		if let (Some(e), Some((op, out))) = (conflicts.first(), bond_coin) {
			policy.check(e).map_err(|x| Error::Refused(x.to_string()))?;
			let mut payer = Payer::new(fee_asset);
			payer.moved = s.asset;
			let coins = [(op, out)];
			let u = self.with_fee(&mut payer, &|f| policy.slash_tx(&coins, e, f).map_err(|x| Error::Refused(x.to_string())))?;
			let txid = self.chain.broadcast(&u.tx)?;
			slashes.insert(txid.to_string(), hex(&elements::encode::serialize(&u.tx)));
			slashed.push(json!({"txid": txid.to_string(), "burned": s.value.map(|v| v.to_string()), "asset": s.asset.map(|a| a.to_string()),
				"salt": hex(&e.salt)}));
		}
		let mut resent = vec![];
		for (txid, raw) in &slashes {
			let t = Txid::from_str(txid).map_err(|e| Error::Store(e.to_string()))?;
			if self.chain.finality(&t)?.is_final() {
				continue;
			}
			if let Ok(tx) = elements::encode::deserialize::<Transaction>(&unhex(raw)?) {
				resent.push(json!({"txid": txid, "sent": self.chain.broadcast(&tx).map(|t| t.to_string()).map_err(|e| e.to_string()).is_ok()}));
			}
		}
		self.store.set_meta(BOND_SLASHES, &serde_json::to_string(&slashes).expect("a map"))?;
		Ok(json!({
			"state": s.state, "why": s.why, "evidence": {"lines": good, "refused": bad, "from_chain": from_chain, "salts": by_salt.len(), "unread": unread},
			"scanned": scanned,
			"conflicts": conflicts.iter().map(|e| json!({"salt": hex(&e.salt), "a": evidence_line(&e.salt, &e.a), "b": evidence_line(&e.salt, &e.b)}))
				.collect::<Vec<_>>(),
			"slashed": slashed, "resent": resent,
		}))
	}

	/// The operator's signatures under a watched salt that `txs` show and
	/// `by_salt` did not hold yet: each added to it, and answered.
	fn read_spends(&self, txs: &[Transaction], policy: &BondPolicy, ks: &BTreeMap<[u8; 32], [u8; 32]>,
		by_salt: &mut BTreeMap<[u8; 32], Vec<Signed>>) -> Result<Vec<([u8; 32], Signed)>, Error> {
		let mut found = vec![];
		for tx in txs {
			for (i, input) in tx.input.iter().enumerate() {
				// The items without an annex (BIP341), which the operator's
				// signature does not cover: a spend with one is the same.
				let w = arca_covenant::witness::without_annex(&input.witness.script_witness);
				// A vtxo-2 spend (arca/collab-2) names its salt in its data
				// leaf's bytes and signs the outputs its first n inputs spend,
				// read from the node.
				if let Some((salt, n, _)) = bond::collab2_spend(w).filter(|(salt, ..)| by_salt.contains_key(salt)) {
					let mut named = Vec::with_capacity(n as usize);
					for j in tx.input.iter().take(n as usize) {
						let prev = self.chain.transaction(&j.previous_output.txid)?
							.and_then(|t| t.output.get(j.previous_output.vout as usize).cloned());
						match prev {
							Some(o) => named.push(o),
							None => break,
						}
					}
					if let Some(signed) = bond::collab2_signed_in(&policy.chain, &salt, tx, i, &named) {
						if policy.verify(&salt, &signed) {
							let list = by_salt.get_mut(&salt).expect("watched");
							if !list.iter().any(|x| policy.digest_of(&salt, x) == policy.digest_of(&salt, &signed)) {
								list.push(signed.clone());
								found.push((salt, signed));
							}
						}
					}
					continue;
				}
				if w.len() != 5 {
					continue;
				}
				let script = elements::Script::from(w[3].clone());
				for ins in script.instructions().flatten() {
					let elements::script::Instruction::PushBytes(p) = ins else { continue };
					let Some(salt) = watched_push(p, &ks) else { continue };
					let Some((asset, value)) = by_salt[salt].iter().find(|x| x.form == Form::Rebind).and_then(|x| coin_of_rest(&x.rest)) else {
						continue;
					};
					let prevout = TxOut::new_fee(value, asset);
					if let Some(signed) = bond::rebind_signed_in(&policy.chain, salt, tx, i, &prevout) {
						if policy.verify(salt, &signed) {
							let list = by_salt.get_mut(salt).expect("watched");
							if !list.iter().any(|x| policy.digest_of(salt, x) == policy.digest_of(salt, &signed)) {
								list.push(signed.clone());
								found.push((*salt, signed));
							}
						}
					}
				}
			}
		}
		Ok(found)
	}

	/// Keeps `new`, signatures read from the chain or the mempool, among
	/// `found` and in the store; answers how many.
	fn keep_found(&self, new: Vec<([u8; 32], Signed)>, found: &mut Vec<Value>) -> Result<usize, Error> {
		if !new.is_empty() {
			found.extend(new.iter().map(|(salt, signed)| evidence_line(salt, signed)));
			self.store.set_meta(BOND_FOUND, &serde_json::to_string(found).expect("lines"))?;
		}
		Ok(new.len())
	}
}

/// `txid:vout`.
pub fn parse_outpoint(s: &str) -> Result<OutPoint, Error> {
	let (t, v) = s.split_once(':').ok_or_else(|| Error::Parse(format!("{:?} is not txid:vout", s)))?;
	Ok(OutPoint::new(Txid::from_str(t).map_err(|e| Error::Parse(e.to_string()))?, v.parse().map_err(|_| Error::Parse(format!("vout {:?}", v)))?))
}

#[cfg(test)]
mod test {
	use super::*;
	use arca_covenant::message::rebind_message;
	use arca_covenant::ExplicitOutput;

	fn rest_of(k: &[u8], asset: AssetId, value: u64, m: usize) -> Vec<u8> {
		let outs: Vec<ExplicitOutput> = (0..m).map(|i| ExplicitOutput::new(asset, 1_000 + i as u64, elements::Script::from(vec![0x51]))).collect();
		rebind_message(k, asset, value, &outs).unwrap().preimage[32..].to_vec()
	}

	#[test]
	fn a_rest_names_its_coin_with_or_without_a_landing_program() {
		let asset = AssetId::from_byte_array([9; 32]);
		let k = [3u8; 32];
		let mut kp = k.to_vec();
		kp.extend([0xab; arca_covenant::landing::PROGRAM_BYTES]);
		for m in [1, 2, 4] {
			assert_eq!(coin_of_rest(&rest_of(&k, asset, 77_000, m)), Some((asset, 77_000)), "a plain rest of {} outputs", m);
			assert_eq!(coin_of_rest(&rest_of(&kp, asset, 77_000, m)), Some((asset, 77_000)), "a landing rest of {} outputs", m);
		}
		let mut cut = rest_of(&k, asset, 77_000, 2);
		cut.pop();
		assert_eq!(coin_of_rest(&cut), None, "a rest one byte short names nothing");
		assert_eq!(coin_of_rest(&[]), None);
	}

	#[test]
	fn a_push_names_a_watched_salt_as_k_or_as_k_and_a_landing_program() {
		let (k, salt) = ([3u8; 32], [4u8; 32]);
		let ks: BTreeMap<[u8; 32], [u8; 32]> = [(k, salt)].into_iter().collect();
		let mut kp = k.to_vec();
		kp.extend([0xab; arca_covenant::landing::PROGRAM_BYTES]);
		assert_eq!(watched_push(&k, &ks), Some(&salt));
		assert_eq!(watched_push(&kp, &ks), Some(&salt));
		assert_eq!(watched_push(&kp[..40], &ks), None, "another length");
		assert_eq!(watched_push(&[5u8; 32], &ks), None, "another K");
	}

	/// The asset of the coins [`given_coin`] makes.
	fn x() -> AssetId {
		AssetId::from_slice(&[0x11; 32]).unwrap()
	}

	/// The wallet's coin `n`, in state `given`, of 1,000 of [`x`], paid out of
	/// round: out of a board of the wallet's own (`mine`: its own change, of
	/// its own lineage), or of another's (a payment received). Its leaf id.
	fn given_coin(w: &Wallet, n: u8, mine: bool) -> String {
		use arca_covenant::{BoardRecord, CoinRecord, NewLeaf, Pair, RelativeTime, Template, Transfer, TransferInput};
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		let from = [n ^ 0x80; 32];
		let owner = if mine {
			w.keys.leaf_xonly(&from).unwrap()
		} else {
			Keypair::from_seckey_slice(&Secp256k1::new(), &[2; 32]).unwrap().x_only_public_key().0
		};
		let delay = RelativeTime::from_units(254).unwrap();
		let board = BoardRecord { template: Template::Board1, owner, owner_nonce: from, operator_nonce: from, exit_delay: delay,
			asset: x(), value: 1_200, chain: w.genesis, operator: w.operator, landing: None };
		let sig = Signature::from_slice(&[1; 64]).unwrap();
		let leaf = NewLeaf { lock_landing: None, owner: w.keys.leaf_xonly(&[n; 32]).unwrap(), owner_nonce: [n; 32], creator_nonce: [n; 32], exit_delay: delay,
			htlc: None, landing: None, v2: false, lock: None };
		let record = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput { coin: CoinRecord::Board(board), checkpoint_value: 1_100, checkpoint: Pair { operator: sig, owner: sig },
				reassignment: Pair { operator: sig, owner: sig }, exit: false, lock: None }],
			outputs: vec![arca_covenant::ExplicitOutput::new(x(), 1_000, elements::Script::new())], index: 0, leaf,
		}));
		let id = format!("{:02x}", n).repeat(32);
		w.store.put_nonce(&[n; 32], &w.keys.leaf_xonly(&[n; 32]).unwrap().serialize(), "receive").unwrap();
		w.store.use_nonce(&[n; 32], &id).unwrap();
		w.store.put_coin(&super::super::store::CoinRow { leaf_id: id.clone(), owner_nonce: [n; 32], kind: "transfer".into(),
			asset: x().to_string(), value: 1_000, record: record.to_bytes().unwrap(), salt: [n; 32], state: "given".into(),
			note: "participation".into(), expiry: 2_000_000_000, bases: vec![], spent_by: None }).unwrap();
		let lineage = w.lineage(&record);
		assert_eq!(lineage == super::super::places::Lineage::Own, mine, "coin {}: {:?}", n, lineage);
		id
	}

	/// Records the wallet's participation `pid`, giving up `given` (as the
	/// store keeps it), in `state`.
	fn participation(w: &Wallet, pid: &str, given: &str, state: &str) {
		w.store.put_participation(pid, "{}", given, "[]").unwrap();
		if state != "submitting" {
			w.store.set_participation(pid, state, None, None).unwrap();
		}
	}

	/// The leaf ids of the coins the wallet holds at risk out of round.
	fn at_risk(w: &Wallet) -> BTreeSet<String> {
		w.at_risk_coins().unwrap().into_iter().map(|c| c.leaf_id).collect()
	}

	/// The leaf ids `ids`.
	fn ids(ids: &[&String]) -> BTreeSet<String> {
		ids.iter().map(|l| l.to_string()).collect()
	}

	/// #897: a coin given up in a participation still open, being submitted,
	/// pending, issued, its forfeits being signed, or in a state the operator
	/// answered that the wallet does not know, is in that participation's
	/// round: the wallet's own change there is judged by its own lineage and
	/// counts nothing out of round, a payment received counts whole. The void
	/// and expired participations the wallet ever kept (a thousand here, half
	/// of whose coins lists do not read, the rest naming these very coins)
	/// are not read at all: every coin given up is named by an open one.
	#[test]
	fn a_coin_given_up_in_an_open_participation_is_in_its_round_and_no_void_or_expired_one_is_read() {
		for state in ["submitting", "pending", "issued", "forfeiting", "queued"] {
			let w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1/");
			let (own, received) = (given_coin(&w, 1, true), given_coin(&w, 2, false));
			for k in 0..1_000 {
				let given = match k % 4 {
					0 | 1 => "not a list".to_string(),
					2 => json!([own]).to_string(),
					_ => json!([own, received]).to_string(),
				};
				participation(&w, &format!("old-{}", k), &given, if k % 2 == 0 { "void" } else { "expired" });
			}
			participation(&w, "open", &json!([own, received]).to_string(), state);
			let given: BTreeSet<&str> = [own.as_str(), received.as_str()].into();
			assert_eq!(w.given_to_rounds(&given).unwrap(), ids(&[&own, &received]), "{}", state);
			assert_eq!(at_risk(&w), ids(&[&received]), "{}: the payment received alone", state);
			assert_eq!(w.out_of_round().unwrap(), [(x(), 1_000)].into(), "{}", state);
			assert!(w.refused_cache.borrow().is_none(), "{}: no void or expired participation was read", state);
		}
	}

	/// #897: a coin the operator kept given up in a participation it voided
	/// or let expire stays `given`, in that participation's round, as it
	/// always counted: it is found among the void and expired participations
	/// the store indexes, among many naming
	/// other coins, once no open participation names it. A coin named by a
	/// participation released, withdrawn, refused or lost alone, or by none,
	/// is in no round: the wallet's own change counts there whole, as a coin
	/// on its way into a trade without its owner's exit does.
	#[test]
	fn a_coin_kept_given_up_by_a_void_or_expired_participation_stays_in_its_round_and_one_done_is_in_none() {
		for kept in ["void", "expired"] {
			let w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1/");
			let (own, alone) = (given_coin(&w, 1, true), given_coin(&w, 2, true));
			for k in 0..500 {
				participation(&w, &format!("old-{}", k), &json!([format!("{:02x}", 0xa0 + k % 16).repeat(32)]).to_string(),
					if k % 2 == 0 { "void" } else { "expired" });
			}
			participation(&w, "kept", &json!([own]).to_string(), kept);
			let given: BTreeSet<&str> = [own.as_str(), alone.as_str()].into();
			assert_eq!(w.given_to_rounds(&given).unwrap(), ids(&[&own]), "{}", kept);
			assert_eq!(at_risk(&w), ids(&[&alone]), "{}: the coin no participation names alone", kept);
			assert_eq!(w.out_of_round().unwrap(), [(x(), 1_000)].into(), "{}", kept);
			assert!(w.refused_cache.borrow().is_none(), "{}", kept);
		}
		for done in ["released", "withdrawn", "refused", "lost"] {
			let w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1/");
			let (own, received) = (given_coin(&w, 1, true), given_coin(&w, 2, false));
			participation(&w, "done", &json!([own, received]).to_string(), done);
			let given: BTreeSet<&str> = [own.as_str(), received.as_str()].into();
			assert!(w.given_to_rounds(&given).unwrap().is_empty(), "{}", done);
			assert_eq!(at_risk(&w), ids(&[&own, &received]), "{}: both out of round", done);
			assert_eq!(w.out_of_round().unwrap(), [(x(), 2_000)].into(), "{}", done);
		}
	}

	#[test]
	fn corrupt_refused_given_is_isolated_from_bond_membership() {
		let w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1/");
		let own = given_coin(&w, 1, true);
		participation(&w, "corrupt", "not json", "refused");
		participation(&w, "kept", &json!([own]).to_string(), "expired");
		assert_eq!(w.given_to_rounds(&[own.as_str()].into()).unwrap(), ids(&[&own]));
		assert!(at_risk(&w).is_empty());
		assert!(w.out_of_round().unwrap().is_empty());
		assert!(w.refused_cache.borrow().is_none());
	}

	/// What `given_to_rounds` answered before #897, of the coins `given`:
	/// every participation not released, withdrawn, refused or lost read,
	/// the void and expired ones ever kept among them.
	fn read_every_one(w: &Wallet, given: &BTreeSet<&str>) -> BTreeSet<String> {
		let mut out = BTreeSet::new();
		for (_, _, named, ..) in w.store.participations().unwrap().into_iter().filter(|p| !matches!(p.4.as_str(), "released" | "withdrawn" | "refused" | "lost")) {
			out.extend(serde_json::from_str::<Vec<String>>(&named).unwrap().into_iter().filter(|l| given.contains(l.as_str())));
		}
		out
	}

	/// #897: `given_to_rounds` answers what reading every participation kept
	/// answered, whatever changes: participations entering every state and
	/// leaving the void and expired ones (a void one released after all, an
	/// expired one run again), a state the operator answered that the wallet
	/// does not know, coins given up and coming back, and void participations
	/// added by the hundred. The coins at risk follow it: each of the
	/// wallet's own change given up is at risk exactly when it is in no round.
	#[test]
	fn given_to_rounds_answers_as_reading_every_participation_kept_did() {
		let w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1/");
		let coins: Vec<String> = (1..=5).map(|n| given_coin(&w, n, true)).collect();
		let (a, b, c, d, e) = (&coins[0], &coins[1], &coins[2], &coins[3], &coins[4]);
		let check = |why: &str| {
			let held: Vec<super::super::store::CoinRow> = w.store.coins_in("given").unwrap();
			let given: BTreeSet<&str> = held.iter().map(|c| c.leaf_id.as_str()).collect();
			let in_round = w.given_to_rounds(&given).unwrap();
			assert_eq!(in_round, read_every_one(&w, &given), "{}", why);
			let out: BTreeSet<String> = given.iter().filter(|l| !in_round.contains(**l)).map(|l| l.to_string()).collect();
			assert_eq!(at_risk(&w), out, "{}", why);
			in_round
		};
		assert!(check("no participation").is_empty());
		participation(&w, "p1", &json!([a, b]).to_string(), "submitting");
		check("p1 submitting");
		for s in ["pending", "issued", "forfeiting"] {
			w.store.set_participation("p1", s, None, None).unwrap();
			assert_eq!(check(&format!("p1 {}", s)), ids(&[a, b]));
		}
		participation(&w, "p2", &json!([c]).to_string(), "void");
		participation(&w, "p3", &json!([d]).to_string(), "expired");
		assert_eq!(check("c kept by p2 void, d by p3 expired"), ids(&[a, b, c, d]));
		w.store.set_participation("p1", "released", None, Some("r")).unwrap();
		assert_eq!(check("p1 released"), ids(&[c, d]));
		participation(&w, "p4", &json!([a]).to_string(), "withdrawn");
		participation(&w, "p5", &json!([b]).to_string(), "refused");
		participation(&w, "p6", &json!([b, e]).to_string(), "lost");
		assert_eq!(check("withdrawn, refused, lost"), ids(&[c, d]));
		w.store.set_participation("p2", "released", None, Some("r")).unwrap();
		assert_eq!(check("p2 void released after all"), ids(&[d]));
		participation(&w, "p7", &json!([c, e]).to_string(), "queued");
		assert_eq!(check("p7 in a state the operator answered"), ids(&[c, d, e]));
		w.store.set_participation("p3", "pending", None, None).unwrap();
		assert_eq!(check("p3 run again"), ids(&[c, d, e]));
		w.store.set_participation("p3", "expired", None, None).unwrap();
		w.store.set_participation("p7", "refused", None, None).unwrap();
		assert_eq!(check("p3 expired again, p7 refused"), ids(&[d]));
		w.store.set_coin_state(d, "live", "").unwrap();
		assert!(check("d live again").is_empty());
		for k in 0..300 {
			participation(&w, &format!("old-{}", k), &json!([if k == 150 { a.to_string() } else { format!("{:02x}", 0xa0 + k % 16).repeat(32) }])
				.to_string(), "void");
		}
		assert_eq!(check("a kept by one void participation of three hundred"), ids(&[a]));
		w.store.set_coin_state(d, "given", "participation p3").unwrap();
		assert_eq!(check("d given again under p3 expired"), ids(&[a, d]));
	}

	/// A mock JSON-RPC node for `bond_evidence` tests: holds confirmed base
	/// transactions at block 1 (atop a coinbase-only block 0), optionally delays
	/// every `getrawtransaction` call, optionally fails `getblock` on block 0
	/// (`fail_block`, simulating a pruned node), optionally returns an RPC error
	/// for a chosen txid, and counts `getrawtransaction` requests.
	struct EvidenceNode {
		url: String,
		addr: std::net::SocketAddr,
		delay: std::sync::Arc<std::sync::Mutex<std::time::Duration>>,
		fail_tx: std::sync::Arc<std::sync::Mutex<Option<String>>>,
		fail_tx_delay: std::sync::Arc<std::sync::Mutex<std::time::Duration>>,
		fail_block: std::sync::Arc<std::sync::atomic::AtomicBool>,
		fail_all: std::sync::Arc<std::sync::atomic::AtomicBool>,
		raw_tx_calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
		stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
		handle: Option<std::thread::JoinHandle<()>>,
	}

	impl Drop for EvidenceNode {
		fn drop(&mut self) {
			self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
			let _ = std::net::TcpStream::connect(self.addr);
			if let Some(h) = self.handle.take() {
				let _ = h.join();
			}
		}
	}

	impl EvidenceNode {
		fn start(txs: Vec<Transaction>) -> Self {
			use std::io::{Read, Write};
			use std::sync::atomic::{AtomicBool, Ordering};
			use std::sync::{Arc, Mutex};
			use elements::hashes::Hash as _;
			let txids: Vec<String> = txs.iter().map(|tx| tx.txid().to_string()).collect();
			let mk_coinbase = |tag: u8| Transaction {
				version: 2,
				lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output: elements::OutPoint::null(),
					script_sig: elements::Script::from(vec![tag]),
					..Default::default()
				}],
				output: vec![],
			};
			let mut block0 = elements::Block {
				header: elements::BlockHeader {
					version: 0x20000000,
					prev_blockhash: elements::BlockHash::all_zeros(),
					merkle_root: elements::TxMerkleNode::all_zeros(),
					time: 1_799_999_900,
					height: 0,
					ext: Default::default(),
					bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
					pos_witness: None,
				},
				txdata: vec![mk_coinbase(0)],
			};
			block0.header.merkle_root = sequentia_ext::merkle_root(&block0).unwrap();
			let block0_hash_raw = block0.block_hash();
			let block0_hash = block0_hash_raw.to_string();
			let block0_hex = hex(&elements::encode::serialize(&block0));

			let mut txdata = Vec::with_capacity(1 + txs.len());
			txdata.push(mk_coinbase(1));
			txdata.extend(txs);
			let mut block1 = elements::Block {
				header: elements::BlockHeader {
					version: 0x20000000,
					prev_blockhash: block0_hash_raw,
					merkle_root: elements::TxMerkleNode::all_zeros(),
					time: 1_800_000_000,
					height: 1,
					ext: Default::default(),
					bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
					pos_witness: None,
				},
				txdata,
			};
			block1.header.merkle_root = sequentia_ext::merkle_root(&block1).unwrap();
			let block1_hash = block1.block_hash().to_string();
			let block1_hex = hex(&elements::encode::serialize(&block1));
			let known: Arc<BTreeSet<String>> = Arc::new(txids.into_iter().collect());
			let delay = Arc::new(Mutex::new(std::time::Duration::ZERO));
			let fail_tx: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
			let fail_tx_delay = Arc::new(Mutex::new(std::time::Duration::ZERO));
			let fail_block = Arc::new(AtomicBool::new(false));
			let fail_all = Arc::new(AtomicBool::new(false));
			let raw_tx_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
			let stop = Arc::new(AtomicBool::new(false));
			let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
			let addr = l.local_addr().unwrap();
			let (d, f, fd, fb, fa, c, st) = (delay.clone(), fail_tx.clone(), fail_tx_delay.clone(), fail_block.clone(), fail_all.clone(), raw_tx_calls.clone(), stop.clone());
			let handle = std::thread::spawn(move || {
				for stream in l.incoming() {
					if st.load(Ordering::SeqCst) {
						break;
					}
					let Ok(mut s) = stream else { continue };
					let mut got = vec![];
					let mut buf = [0u8; 4096];
					let mut body_start = 0usize;
					loop {
						let Ok(n) = s.read(&mut buf) else { break };
						if n == 0 {
							break;
						}
						got.extend_from_slice(&buf[..n]);
						let text = String::from_utf8_lossy(&got).to_string();
						if let Some(end) = text.find("\r\n\r\n") {
							body_start = end + 4;
							let len = text[..end].lines()
								.find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
								.unwrap_or(0);
							if got.len() >= body_start + len {
								break;
							}
						}
					}
					if got.is_empty() {
						continue;
					}
					let req: Value = serde_json::from_slice(&got[body_start..]).unwrap_or(Value::Null);
					let answer = |call: &Value| {
						let id = call["id"].clone();
						if fa.load(Ordering::SeqCst) {
							return json!({"id": id, "result": null, "error": {"code": -1, "message": "node offline"}});
						}
						let method = call["method"].as_str().unwrap_or("");
						let result = match method {
							"getblockchaininfo" => json!({
								"chain": "elementsregtest", "blocks": 1, "headers": 1,
								"bestblockhash": block1_hash, "mediantime": 1_800_000_000u64,
								"initialblockdownload": false,
							}),
							"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
							"getrawmempool" => json!([]),
							"getblockhash" => match call["params"][0].as_u64() {
								Some(0) => json!(block0_hash),
								Some(1) => json!(block1_hash),
								_ => return json!({"id": id, "result": null, "error": {"code": -8, "message": "Block height out of range"}}),
							},
							"getblock" => {
								let h = call["params"][0].as_str().unwrap_or("");
								if h == block0_hash {
									if fb.load(Ordering::SeqCst) {
										return json!({"id": id, "result": null, "error": {"code": -1, "message": "Block not available (pruned data)"}});
									}
									json!(block0_hex)
								} else if h == block1_hash {
									json!(block1_hex)
								} else {
									return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}});
								}
							},
							"getblockheader" => {
								let h = call["params"][0].as_str().unwrap_or("");
								if h == block0_hash {
									json!({
										"hash": block0_hash, "confirmations": 2, "height": 0,
										"mediantime": 1_799_999_900u64,
									})
								} else if h == block1_hash {
									json!({
										"hash": block1_hash, "confirmations": 1, "height": 1,
										"mediantime": 1_800_000_000u64,
									})
								} else {
									return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}});
								}
							},
							"scantxoutset" => json!({"success": true, "unspents": []}),
							"getrawtransaction" => {
								let txid = call["params"][0].as_str().unwrap_or("").to_string();
								c.lock().unwrap().push(txid.clone());
								let wait = *d.lock().unwrap();
								if !wait.is_zero() {
									std::thread::sleep(wait);
								}
								if f.lock().unwrap().as_deref() == Some(txid.as_str()) {
									let fwait = *fd.lock().unwrap();
									if !fwait.is_zero() {
										std::thread::sleep(fwait);
									}
									return json!({"id": id, "result": null, "error": {"code": -28, "message": "Loading block index..."}});
								}
								if known.contains(&txid) {
									json!({"txid": txid, "blockhash": block1_hash})
								} else {
									return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such mempool or blockchain transaction"}});
								}
							},
							_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
						};
						json!({"id": id, "result": result, "error": null})
					};
					let out = match &req {
						Value::Array(calls) => Value::Array(calls.iter().map(answer).collect()),
						call => answer(call),
					}.to_string();
					let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						out.len(), out);
				}
			});
			Self { url: format!("http://{}/", addr), addr, delay, fail_tx, fail_tx_delay, fail_block, fail_all, raw_tx_calls, stop, handle: Some(handle) }
		}
	}

	/// A cryptographically valid out-of-round `transfer` coin resting on its
	/// own board base transaction, signed by the test wallet's pinned operator
	/// key (`[7; 32]`): resolves cleanly and yields two co-signed evidence
	/// lines (the board's salt and the checkpoint's salt).
	fn make_signed_transfer_coin(w: &Wallet, n: u8) -> (super::super::store::CoinRow, Transaction) {
		use arca_covenant::{BoardRecord, CoinRecord, MedianTime, NewLeaf, Pair, Template, Transfer, TransferInput, TransferPlan};
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let sender = Keypair::from_seckey_slice(&secp, &[n.wrapping_add(10); 32]).unwrap();
		let delay = w.exit_delay();
		let board = BoardRecord {
			template: Template::Board1,
			owner: sender.x_only_public_key().0,
			owner_nonce: [n ^ 0x80; 32],
			operator_nonce: [n ^ 0x40; 32],
			exit_delay: delay,
			asset: x(),
			value: 10_000,
			chain: w.genesis,
			operator: w.operator,
			landing: None,
		};
		let base_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::from_height(n as u32).unwrap(),
			input: vec![],
			output: vec![board.output().txout()],
		};
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let policy = w.followed_policy(u32::MAX, now);
		let board_record = CoinRecord::Board(board);
		let resolved_board = board_record.resolve(std::slice::from_ref(&base_tx), &policy).unwrap();
		let owner_nonce = [n; 32];
		let owner = w.keys.leaf_xonly(&owner_nonce).unwrap();
		let leaf = NewLeaf {
			lock_landing: None,
			owner,
			owner_nonce,
			creator_nonce: [n ^ 0x20; 32],
			exit_delay: delay,
			htlc: None,
			landing: None,
			v2: false,
			lock: None,
		};
		let outputs = vec![ExplicitOutput::new(x(), 9_800, leaf.policy(w.operator, w.genesis).script_pubkey())];
		let plan = TransferPlan { inputs: vec![(resolved_board, 9_900)], outputs: outputs.clone(), checkpoint_exit: false, locks: vec![] };
		let pair = |m: arca_covenant::CsfsMessage| Pair {
			operator: arca_covenant::sign::sign_digest(&op, &m.digest, &[n; 32]),
			owner: arca_covenant::sign::sign_digest(&sender, &m.digest, &[n ^ 1; 32]),
		};
		let record = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput {
				coin: board_record,
				checkpoint_value: 9_900,
				checkpoint: pair(plan.checkpoint_message(0).unwrap()),
				reassignment: pair(plan.reassignment_message(0).unwrap()),
				exit: false,
				lock: None,
			}],
			outputs,
			index: 0,
			leaf,
		}));
		let valid = record.resolve(std::slice::from_ref(&base_tx), &policy).unwrap();
		assert_eq!(bond::cosigned_by(&valid).len(), 2, "each transfer yields board + checkpoint evidence");
		let leaf_id = valid.id.to_string();
		let row = super::super::store::CoinRow {
			leaf_id,
			owner_nonce,
			kind: "transfer".into(),
			asset: x().to_string(),
			value: 9_800,
			record: record.to_bytes().unwrap(),
			salt: valid.leaf.salt,
			state: "live".into(),
			note: String::new(),
			expiry: u32::MAX,
			bases: vec![base_tx.txid().to_string()],
			spent_by: None,
		};
		(row, base_tx)
	}

	#[test]
	fn bond_evidence_reads_every_unread_coin_past_scan_slice() {
		use std::sync::atomic::Ordering;
		let seed_w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1/");
		let coins: Vec<_> = (1..=10u8).map(|n| make_signed_transfer_coin(&seed_w, n)).collect();
		let txs: Vec<Transaction> = coins.iter().map(|(_, tx)| tx.clone()).collect();
		let node = EvidenceNode::start(txs);
		// 700 ms per coin: 1 coin exceeds a 100 ms watch slice, and the remaining
		// 9 coins take 6.3 s, safely past the 5 s SCAN_SLICE.
		*node.delay.lock().unwrap() = std::time::Duration::from_millis(700);
		let w = super::super::wallet::wallet_at_for_tests("http://127.0.0.1:1/", &node.url);
		for (row, base_tx) in &coins {
			w.store.put_nonce(&row.owner_nonce, &w.keys.leaf_xonly(&row.owner_nonce).unwrap().serialize(), "receive").unwrap();
			w.store.use_nonce(&row.owner_nonce, &row.leaf_id).unwrap();
			w.store.put_tx(&base_tx.txid().to_string(), &elements::encode::serialize(base_tx), "base").unwrap();
			w.store.put_coin(row).unwrap();
		}

		// A single time-sliced watch pass reads only 1 of 10 coins and reports 9 unread.
		let (sliced, unread) = w.evidence_by_coin(Some(std::time::Duration::from_millis(100))).unwrap();
		assert_eq!(sliced.len(), 2, "one coin yields 2 co-signed lines");
		assert_eq!(unread, 9, "the other 9 coins remain unread for the next watch slice");

		// `bond_evidence_all` reads all 9 remaining coins past SCAN_SLICE (5 s) and leaves 0 unread.
		let (lines, unread) = w.bond_evidence_all().unwrap();
		assert_eq!(lines.len(), 20, "bond_evidence must read all 10 coins (20 lines), not stop at SCAN_SLICE");
		assert_eq!(unread, 0);

		// All 10 coins are now cached: `bond_evidence` answers completely without calling the node.
		node.raw_tx_calls.lock().unwrap().clear();
		node.fail_all.store(true, Ordering::SeqCst);
		let cached = w.bond_evidence().unwrap();
		assert_eq!(cached.len(), 20);
		assert!(node.raw_tx_calls.lock().unwrap().is_empty());
	}

	#[test]
	fn bond_evidence_reports_unread_for_missing_base_and_corrupt_record() {
		let seed_w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1/");
		let coins: Vec<_> = (1..=3u8).map(|n| make_signed_transfer_coin(&seed_w, n)).collect();
		// Node knows only the first 2 base transactions; coin 3's base is missing on-chain and not stored.
		let txs: Vec<Transaction> = coins[..2].iter().map(|(_, tx)| tx.clone()).collect();
		let node = EvidenceNode::start(txs);
		let mut w = super::super::wallet::wallet_at_for_tests("http://127.0.0.1:1/", &node.url);
		for (i, (row, base_tx)) in coins.iter().enumerate() {
			w.store.put_nonce(&row.owner_nonce, &w.keys.leaf_xonly(&row.owner_nonce).unwrap().serialize(), "receive").unwrap();
			w.store.use_nonce(&row.owner_nonce, &row.leaf_id).unwrap();
			if i < 2 {
				w.store.put_tx(&base_tx.txid().to_string(), &elements::encode::serialize(base_tx), "base").unwrap();
			}
			w.store.put_coin(row).unwrap();
		}
		// Add a 4th transfer coin with corrupt record bytes.
		let corrupt_nonce = [0xee; 32];
		let corrupt_id = "ee".repeat(32);
		w.store.put_nonce(&corrupt_nonce, &w.keys.leaf_xonly(&corrupt_nonce).unwrap().serialize(), "receive").unwrap();
		w.store.use_nonce(&corrupt_nonce, &corrupt_id).unwrap();
		w.store.put_coin(&super::super::store::CoinRow {
			leaf_id: corrupt_id.clone(),
			owner_nonce: corrupt_nonce,
			kind: "transfer".into(),
			asset: x().to_string(),
			value: 1_000,
			record: vec![0xff, 0x00, 0x01],
			salt: [0xee; 32],
			state: "live".into(),
			note: String::new(),
			expiry: u32::MAX,
			bases: vec![],
			spent_by: None,
		}).unwrap();

		let (lines, unread) = w.bond_evidence_all().unwrap();
		assert_eq!(lines.len(), 4, "2 valid coins yield 4 lines");
		assert_eq!(unread, 2, "missing-base coin and corrupt-record coin are reported as unread");
		assert!(w.store.meta(&format!("{}{}", EVIDENCE_KEY, coins[2].0.leaf_id)).unwrap().is_none());
		assert!(w.store.meta(&format!("{}{}", EVIDENCE_KEY, corrupt_id)).unwrap().is_none());

		let cmd = super::super::command::run(&mut w, "bond_evidence", &json!({})).unwrap();
		assert_eq!(cmd["result"]["lines"].as_array().unwrap().len(), 4);
		assert_eq!(cmd["result"]["unread"], json!(2));
	}

	#[test]
	fn bond_evidence_errors_on_transient_rpc_failure_and_keeps_progress() {
		let seed_w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1/");
		let coins: Vec<_> = (1..=5u8).map(|n| make_signed_transfer_coin(&seed_w, n)).collect();
		let txs: Vec<Transaction> = coins.iter().map(|(_, tx)| tx.clone()).collect();
		let node = EvidenceNode::start(txs);
		let w = super::super::wallet::wallet_at_for_tests("http://127.0.0.1:1/", &node.url);
		for (row, base_tx) in &coins {
			w.store.put_nonce(&row.owner_nonce, &w.keys.leaf_xonly(&row.owner_nonce).unwrap().serialize(), "receive").unwrap();
			w.store.use_nonce(&row.owner_nonce, &row.leaf_id).unwrap();
			w.store.put_tx(&base_tx.txid().to_string(), &elements::encode::serialize(base_tx), "base").unwrap();
			w.store.put_coin(row).unwrap();
		}
		// Order coins as `store.coins()` returns them, then fail on the 4th coin.
		let ordered: Vec<_> = w.store.coins().unwrap();
		let fail_leaf = ordered[3].leaf_id.clone();
		let fail_txid = coins.iter().find(|(r, _)| r.leaf_id == fail_leaf).unwrap().1.txid().to_string();
		*node.fail_tx.lock().unwrap() = Some(fail_txid);

		let err = w.bond_evidence().expect_err("transient RPC error must not silently return partial lines");
		assert!(matches!(err, Error::Node(_)), "expected Error::Node, got {:?}", err);

		// Coins read before the failure are cached so retrying resumes from the failed coin.
		for row in &ordered[..3] {
			assert!(w.store.meta(&format!("{}{}", EVIDENCE_KEY, row.leaf_id)).unwrap().is_some(),
				"coin {} read before RPC failure should be cached", row.leaf_id);
		}
		assert!(w.store.meta(&format!("{}{}", EVIDENCE_KEY, fail_leaf)).unwrap().is_none());

		node.raw_tx_calls.lock().unwrap().clear();
		*node.fail_tx.lock().unwrap() = None;
		let lines = w.bond_evidence().unwrap();
		assert_eq!(lines.len(), 10, "retry reads remaining coins and returns all 10 lines");
		assert_eq!(node.raw_tx_calls.lock().unwrap().len(), 2, "retry only fetches the 2 uncached coins");
	}

	#[test]
	fn watch_bond_slice_skips_failing_coin_and_reads_remaining_coins() {
		use std::sync::atomic::Ordering;
		let seed_w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1/");
		let coins: Vec<_> = (1..=3u8).map(|n| make_signed_transfer_coin(&seed_w, n)).collect();
		// Coin 0's base tx is missing locally and the node is pruned (block 0 unavailable),
		// returning RPC error on getblock; coins 1 and 2 are confirmed in block 1 and readable.
		let txs: Vec<Transaction> = coins[1..].iter().map(|(_, tx)| tx.clone()).collect();
		let node = EvidenceNode::start(txs);
		node.fail_block.store(true, Ordering::SeqCst);
		let w = super::super::wallet::wallet_at_for_tests("http://127.0.0.1:1/", &node.url);
		for (i, (row, base_tx)) in coins.iter().enumerate() {
			w.store.put_nonce(&row.owner_nonce, &w.keys.leaf_xonly(&row.owner_nonce).unwrap().serialize(), "receive").unwrap();
			w.store.use_nonce(&row.owner_nonce, &row.leaf_id).unwrap();
			if i > 0 {
				w.store.put_tx(&base_tx.txid().to_string(), &elements::encode::serialize(base_tx), "base").unwrap();
			}
			w.store.put_coin(row).unwrap();
		}

		// Periodic watch_bond (sliced) must NOT abort on one coin's pruned-node RPC error:
		// it skips that coin, collects and caches the 2 readable coins, and leaves slice-unread at 0.
		let (watched, unread) = w.evidence_by_coin(Some(SCAN_SLICE)).unwrap();
		assert_eq!(watched.len(), 4, "readable coins' evidence must still be collected for slashing");
		assert_eq!(unread, 0, "permanent coin failure must not loop watch_bond's unread counter forever");
		assert!(w.store.meta(&format!("{}{}", EVIDENCE_KEY, coins[0].0.leaf_id)).unwrap().is_none());
		assert!(w.store.meta(&format!("{}{}", EVIDENCE_KEY, coins[1].0.leaf_id)).unwrap().is_some());
		assert!(w.store.meta(&format!("{}{}", EVIDENCE_KEY, coins[2].0.leaf_id)).unwrap().is_some());

		// Explicit `bond_evidence_all` (unsliced) propagates the node error instead of silently omitting coin 0.
		let err = w.bond_evidence_all().expect_err("explicit export must report node failure");
		assert!(matches!(err, Error::Node(_)), "expected Error::Node, got {:?}", err);
	}

	#[test]
	fn watch_bond_slice_rotates_past_slow_failing_coin() {
		let seed_w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1/");
		let coins: Vec<_> = (1..=3u8).map(|n| make_signed_transfer_coin(&seed_w, n)).collect();
		let txs: Vec<Transaction> = coins.iter().map(|(_, tx)| tx.clone()).collect();
		let node = EvidenceNode::start(txs);
		let w = super::super::wallet::wallet_at_for_tests("http://127.0.0.1:1/", &node.url);
		for (row, base_tx) in &coins {
			w.store.put_nonce(&row.owner_nonce, &w.keys.leaf_xonly(&row.owner_nonce).unwrap().serialize(), "receive").unwrap();
			w.store.use_nonce(&row.owner_nonce, &row.leaf_id).unwrap();
			w.store.put_tx(&base_tx.txid().to_string(), &elements::encode::serialize(base_tx), "base").unwrap();
			w.store.put_coin(row).unwrap();
		}
		// Make ONLY the first coin in store order slow (250 ms > 150 ms slice) and failing;
		// coins 1 and 2 stay fast so without cursor rotation slice 2 would starve them again.
		let ordered = w.store.coins().unwrap();
		let first_leaf = ordered[0].leaf_id.clone();
		let first_txid = coins.iter().find(|(r, _)| r.leaf_id == first_leaf).unwrap().1.txid().to_string();
		*node.fail_tx.lock().unwrap() = Some(first_txid.clone());
		*node.fail_tx_delay.lock().unwrap() = std::time::Duration::from_millis(250);

		// Slice 1 attempts the slow failing first coin and defers the remaining 2 coins.
		let (s1, u1) = w.evidence_by_coin(Some(std::time::Duration::from_millis(150))).unwrap();
		assert!(s1.is_empty());
		assert_eq!(u1, 2);

		// Slice 2 rotates past coin 0 (which is STILL slow and failing), reads and caches coins 1 and 2 first.
		node.raw_tx_calls.lock().unwrap().clear();
		let (s2, u2) = w.evidence_by_coin(Some(std::time::Duration::from_millis(150))).unwrap();
		assert_eq!(s2.len(), 4, "coins after a slow failing first coin must not be starved");
		assert_eq!(u2, 0);
		assert_ne!(node.raw_tx_calls.lock().unwrap().first().map(String::as_str), Some(first_txid.as_str()),
			"slice 2 must rotate past the previously attempted failing coin");
	}

	#[test]
	fn bond_evidence_rebuilds_malformed_cached_entries() {
		use std::sync::atomic::Ordering;
		let seed_w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1/");
		let coins: Vec<_> = (1..=6u8).map(|n| make_signed_transfer_coin(&seed_w, n)).collect();
		let txs: Vec<Transaction> = coins.iter().map(|(_, tx)| tx.clone()).collect();
		let node = EvidenceNode::start(txs);
		let w = super::super::wallet::wallet_at_for_tests("http://127.0.0.1:1/", &node.url);
		for (row, base_tx) in &coins {
			w.store.put_nonce(&row.owner_nonce, &w.keys.leaf_xonly(&row.owner_nonce).unwrap().serialize(), "receive").unwrap();
			w.store.use_nonce(&row.owner_nonce, &row.leaf_id).unwrap();
			w.store.put_tx(&base_tx.txid().to_string(), &elements::encode::serialize(base_tx), "base").unwrap();
			w.store.put_coin(row).unwrap();
		}
		// Build clean cached entries first, then mutate ONLY the field under test on each coin.
		let (good_all, _) = w.bond_evidence_all().unwrap();
		assert_eq!(good_all.len(), 12);
		let raw_of = |i: usize| -> Value {
			serde_json::from_str(&w.store.meta(&format!("{}{}", EVIDENCE_KEY, coins[i].0.leaf_id)).unwrap().unwrap()).unwrap()
		};
		let mut c1_bad_base = raw_of(1);
		c1_bad_base["bases"] = json!(["not-a-txid"]);
		let mut c2_bad_root = raw_of(2);
		c2_bad_root["roots"] = json!(["not-an-outpoint"]);
		let mut c4_truncated = raw_of(4);
		c4_truncated["lines"].as_array_mut().unwrap().pop();
		let mut c5_bad_sig = raw_of(5);
		let mut sig_bytes = unhex(c5_bad_sig["lines"][0]["signature"].as_str().unwrap()).unwrap();
		sig_bytes[0] ^= 0xff;
		c5_bad_sig["lines"][0]["signature"] = json!(hex(&sig_bytes));

		// Seed 6 distinct forms of cache corruption:
		// 0: invalid line, 1: valid lines + invalid base txid, 2: valid lines + invalid root outpoint,
		// 3: empty arrays, 4: truncated evidence list, 5: syntactically valid bad signature.
		w.store.set_meta(&format!("{}{}", EVIDENCE_KEY, coins[0].0.leaf_id), r#"{"lines":[null],"bases":[],"roots":[]}"#).unwrap();
		w.store.set_meta(&format!("{}{}", EVIDENCE_KEY, coins[1].0.leaf_id), &c1_bad_base.to_string()).unwrap();
		w.store.set_meta(&format!("{}{}", EVIDENCE_KEY, coins[2].0.leaf_id), &c2_bad_root.to_string()).unwrap();
		w.store.set_meta(&format!("{}{}", EVIDENCE_KEY, coins[3].0.leaf_id), r#"{"lines":[],"bases":[],"roots":[]}"#).unwrap();
		w.store.set_meta(&format!("{}{}", EVIDENCE_KEY, coins[4].0.leaf_id), &c4_truncated.to_string()).unwrap();
		w.store.set_meta(&format!("{}{}", EVIDENCE_KEY, coins[5].0.leaf_id), &c5_bad_sig.to_string()).unwrap();

		let (lines, unread) = w.bond_evidence_all().unwrap();
		assert_eq!(lines.len(), 12, "all 6 corrupted/truncated cache entries must be reconstructed");
		assert_eq!(unread, 0);

		// All 6 cache entries were overwritten with valid data and now work offline.
		let mut verified = BTreeSet::new();
		for (row, _) in &coins {
			let raw = w.store.meta(&format!("{}{}", EVIDENCE_KEY, row.leaf_id)).unwrap().unwrap();
			let parsed = parse_cached_evidence(&raw, &w.genesis, &w.operator, Some(2), &mut verified)
				.expect("rebuilt cache entry must parse and verify cleanly");
			assert_eq!(parsed.0.len(), 2);
			assert_eq!(parsed.1.len(), 1);
			assert!(!parsed.2.is_empty());
		}
		node.fail_all.store(true, Ordering::SeqCst);
		assert_eq!(w.bond_evidence_all().unwrap(), (lines, 0));
	}
}
