//! Taking part in a round: the refresh.
//!
//! One request per asset, never interactive: a round carries one asset, so
//! the wallet refreshes each asset's coins in that asset's rounds. A request
//! names the coins given up, each attested by its key, the leaf wanted (under
//! a fresh key) and the fee the operator's schedule asks, in the coins' own
//! asset. Then, once the
//! round holding the participation is final, the wallet rebuilds each new
//! leaf from the published batch (a tree, or an accumulator batch, as it
//! names its kind), validates it against the round transaction
//! with the five checks on its sweep token and clock and every bound of its
//! policy, and requires the status to show exactly the leaves it asked for,
//! in order, all under the participation's one unlock hash, and exactly the
//! coins it gave up. Only then does it sign the forfeit of each coin it gave
//! up, built from the validated leaf of the coin's own asset and its round,
//! and its authorisations to take the leaf out (one per node of a tree's
//! branch; one exit from an accumulator batch). The server
//! answers with the preimage that opens the new leaves; the wallet checks it
//! against their unlock hash, keeps them, and releases the lowest node of each
//! old batch leaf, or its slot of an accumulator batch without a sweep
//! (`AccumulatorRelease`): the releases are signed with the forfeits and kept with
//! the participation, and handed to the server once the participation is
//! completed, however it completes (the server's answer, the preimage read
//! from the published tree or from a claim on the chain), retried at each
//! `sync` until the server takes them.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use elements::hashes::{sha256, Hash};
use elements::{AssetId, OutPoint, Transaction, Txid};
use serde_json::{json, Value};

use arca_covenant::encode::Encoding;
use arca_covenant::spend::{margin_for, FeeSource};
use arca_covenant::tree::{LeafSpec, ReserveRule, TreeParams};
use arca_covenant::accumulator::{AccumulatorRelease, ACCUMULATOR_RECORD_VERSION, ACCUMULATOR_RECORD_VERSION_NO_SWEEP};
use arca_covenant::{connector_asset, AccumulatorRecord, Batch, BatchKind, Chain, ClockSchedule, CoinRecord, ExplicitOutput, Forfeit,
	HtlcTerms, Landing, LeafId, LeafPolicy, LeafRecord, MedianTime, OffboardPolicy, OrderLeafTerms, Release, Pair, RelativeTime, SpendError,
	Template, ValidAccumulatorLeaf, ValidLeaf, WalletPolicy};

use super::chain::{hex, unhex, unhex32};
use super::store::ForfeitRow;
use super::client::{decline_digest, key_proof_digest, participation_id, withdraw_digest, Wanted};
use super::pay::MARGIN_MULTIPLE;
use super::wallet::{amount, sign, Wallet};
use super::Error;

/// The operator's refresh fee for a coin of `value` whose earliest expiry is
/// `expiry`, at `now`, by the schedule `fees` ([`schedule_of`]): its parts
/// per million of the coin and its fixed part a coin, both falling to
/// nothing in the free window.
pub fn refresh_fee(fees: &Value, value: u64, expiry: u32, now: u32) -> u64 {
	let ppm = fees["refresh_ppm"].as_u64().unwrap_or(0) as u128;
	let base = fees["refresh_base"].as_str().and_then(|b| b.parse::<u64>().ok()).unwrap_or(0) as u128;
	let free = fees["free_window_seconds"].as_u64().unwrap_or(0) as u32;
	let full = fees["full_after_seconds"].as_u64().unwrap_or(1).max(1) as u32;
	let left = expiry.saturating_sub(now).saturating_sub(free);
	let charged = left.min(full) as u128;
	((value as u128 * ppm + base * 1_000_000) * charged).div_ceil(full as u128 * 1_000_000).min(u64::MAX as u128) as u64
}

/// The schedule the operator charges in `asset` by what `info` publishes:
/// the asset's own (`assets[].fees`), with the free window `fees` states,
/// or, from an operator that publishes none for the asset, the one at the
/// top of `fees`.
pub fn schedule_of(info: &Value, asset: AssetId) -> Value {
	let mut s = info["fees"].clone();
	let own = info["assets"].as_array().into_iter().flatten().find(|a| a["asset"].as_str() == Some(&asset.to_string()))
		.map(|a| a["fees"].clone()).unwrap_or(Value::Null);
	if let Some(o) = own.as_object() {
		for (k, v) in o {
			s[k] = v.clone();
		}
	}
	s
}

/// A quote under way ([`Wallet::quoting`]), until dropped.
pub(crate) struct Quoting {
	flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
	was: bool,
}

impl Drop for Quoting {
	fn drop(&mut self) {
		self.flag.store(self.was, std::sync::atomic::Ordering::Relaxed);
	}
}

/// The most a refresh may cost, in millionths of a coin's value, unless the
/// user raises it for one command.
pub const DEFAULT_MAX_FEE_PPM: u64 = 10_000;

/// A refresh is free in the two days before a coin's exit deadline, three
/// days before its first expiry: the wallet pays nothing there unless the
/// user raises the bound for one command, whatever window the server
/// publishes.
pub const FREE_WINDOW: u32 = 2 * 86_400;

/// The most leaves of `piece` one participation cut into pieces makes: with
/// the rest, and the last piece split in two when the rest is below the
/// smallest leaf, at most the operator's 16 outputs.
pub const MAX_PIECES: usize = 14;

/// `value` cut into leaves for a refresh in pieces: `count` (at most
/// [`MAX_PIECES`]) leaves of `piece` while the value lasts, then one leaf of
/// the rest. A rest below the operator's smallest leaf `min` is not left
/// alone: the last piece and the rest are made two leaves of half their sum
/// each, so no leaf is above `piece` unless it is the rest after every
/// piece. A value below one piece stays one leaf. Refused when `piece` is
/// below twice `min`, which a split could not keep at the smallest leaf.
pub fn pieces_of(value: u64, piece: u64, count: usize, min: u64) -> Result<Vec<u64>, Error> {
	if piece < min.saturating_mul(2) || piece == 0 {
		return Err(Error::Refused(format!("pieces of {} are below twice the operator's smallest leaf, {}", piece, min)));
	}
	if value < min {
		return Err(Error::Refused(format!("the new leaf would hold {}, below the operator's smallest leaf {}", value, min)));
	}
	let n = (value / piece).min(count.min(MAX_PIECES) as u64);
	if n == 0 {
		return Ok(vec![value]);
	}
	let rest = value - n * piece;
	let mut out = vec![piece; n as usize];
	if rest >= min {
		out.push(rest);
	} else if rest > 0 {
		out.pop();
		let t = piece + rest;
		out.push(t - t / 2);
		out.push(t / 2);
	}
	Ok(out)
}

/// A refresh quote's coins in the participations that give them up: one per
/// asset, or one per [`MAX_GIVEN`] coins of an asset that has more, each
/// with its coins' value and fee as quoted (`coins[k]`'s `value` and `fee`,
/// `assets[k]` its asset); a channel leaf is one participation whatever it
/// gives up. Each part is its asset, value, fee and the indices of its coins.
pub(crate) fn participation_parts(per: &BTreeMap<AssetId, (u64, u64)>, assets: &[AssetId], coins: &[Value], channel: bool)
	-> Vec<(AssetId, u64, u64, Vec<usize>)>
{
	let mut parts = vec![];
	for (asset, (total, fee)) in per {
		let mine: Vec<usize> = (0..assets.len()).filter(|k| assets[*k] == *asset).collect();
		if channel || mine.len() <= MAX_GIVEN {
			parts.push((*asset, *total, *fee, mine));
			continue;
		}
		let of = |k: &usize, key: &str| coins[*k][key].as_str().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
		for chunk in mine.chunks(MAX_GIVEN) {
			let t = chunk.iter().map(|k| of(k, "value")).sum::<u64>();
			let f = chunk.iter().map(|k| of(k, "fee")).sum::<u64>();
			parts.push((*asset, t, f, chunk.to_vec()));
		}
	}
	parts
}

/// The most coins one participation, take or distribution gives up: the
/// operator refuses more (`MAX_INPUTS` in its participations). A refresh of
/// more coins of an asset is made in as many participations as it needs;
/// every other selection stops at this many coins, the largest first when
/// the wallet holds more.
pub const MAX_GIVEN: usize = arca_covenant::transfer::MAX_INPUTS;

/// Whether a coin whose first expiry is `expiry` is in its free window at
/// `now`.
pub fn in_free_window(expiry: u32, now: u32) -> bool {
	(expiry as u64).saturating_sub(now as u64) <= (WalletPolicy::EXIT_DEADLINE + FREE_WINDOW) as u64
}

/// Whether `fee` is at most `ppm` millionths of `value`.
pub fn fee_within(fee: u64, value: u64, ppm: u64) -> bool {
	(fee as u128) * 1_000_000 <= (value as u128) * (ppm as u128)
}

/// The longest refund delay the wallet signs a forfeit under, in seconds:
/// three days. The delay is the operator's to name, and it is how long the
/// owner of a coin brought on the chain waits for the refund when the
/// operator takes the forfeit and never claims it. An operator asks for its
/// longest exit delay, 48 hours by default.
pub const MAX_REFUND_SECONDS: u64 = 3 * 86_400;

/// The refund delay the operator's status `st` names for the forfeits.
fn refund_delay_of(st: &Value) -> Result<RelativeTime, Error> {
	let units = st["refund_delay_units"].as_u64().unwrap_or(0);
	let units = u16::try_from(units).map_err(|_| Error::Refused(format!("the operator names a refund delay of {} units for the forfeits, \
		which no relative lock can hold; nothing is signed", units)))?;
	RelativeTime::from_units(units).map_err(|e| Error::Parse(e.to_string()))
}

/// Refuses a refund delay past the wallet's own bound
/// ([`MAX_REFUND_SECONDS`]).
fn check_refund_delay(refund: RelativeTime) -> Result<(), Error> {
	if refund.seconds() > MAX_REFUND_SECONDS {
		return Err(Error::Refused(format!("the operator names a refund delay of {} s for the forfeits; the wallet signs none under more \
			than {} s", refund.seconds(), MAX_REFUND_SECONDS)));
	}
	Ok(())
}

/// The wallet leaves no more than a coin's value over this uncommitted in its
/// forfeit, whatever the fee: a quarter. A forfeit's fee does not shrink with
/// its coin, so a small coin's takes more of it than the hundredth a
/// transfer's margins are held to.
const FORFEIT_MARGIN_SHARE: u64 = 4;

/// The most atoms the wallet leaves uncommitted in the forfeit of a coin:
/// what `leaf`, holding `held`, needs for a forfeit of the size it is, at
/// `floor`, the relay floor of the wallet's own node in the coin's asset now
/// ([`super::chain::Chain::floor_per_kvb`]), times the multiple every
/// pre-signed spend leaves, and a third over for a rate the operator's node
/// and the wallet's do not hold alike; one atom where the wallet's node does
/// not take the asset for fees. Whatever that fee, no more than one part in
/// [`FORFEIT_MARGIN_SHARE`] of the coin. Nothing the operator says enters it:
/// the margin goes to whoever broadcasts the forfeit, and the operator holds
/// it whole.
fn forfeit_margin_most(leaf: LeafPolicy, held: (AssetId, u64), id: LeafId, refund: RelativeTime, floor: Option<u64>) -> Result<u64, SpendError> {
	let Some(floor) = floor else { return Ok(1) };
	let sig = super::pay::dummy_sig();
	let sized = Forfeit::new(leaf, held, id, [0; 32], connector_asset(Txid::all_zeros(), 0), refund, 1)?
		.tx(OutPoint::default(), &Pair { operator: sig, owner: sig }, &FeeSource::Reserve)?;
	let needed = margin_for(sized.tx.vsize(), floor, MARGIN_MULTIPLE);
	Ok(needed.saturating_add(needed.div_ceil(3)).max(1).min(held.1 / FORFEIT_MARGIN_SHARE))
}

fn ppm_of(fee: u64, value: u64) -> u64 {
	((fee as u128 * 1_000_000).div_ceil(value.max(1) as u128)).min(u64::MAX as u128) as u64
}

/// What the wallet says of a leaf in an asset the node does not accept for
/// fees, before it takes one.
const FEE_COIN_NOTE: &str = "the node does not accept these assets for fees, so the new leaves' reserves are one atom: every transaction \
	of an exit of them needs a fee coin of the wallet's in an asset the node accepts (exit --fee-asset)";

/// A refresh as [`Wallet::refresh_quote`] prices it: the coins it gives up
/// and what each costs, checked against the wallet's bound.
pub struct RefreshQuote {
	info: Value,
	/// The operator's side of a channel leaf wanted in place of a plain one
	/// ([`Wallet::channel_open`]); `None` for a refresh.
	pub(crate) channel: Option<u64>,
	/// With a channel: what the wallet keeps in a plain leaf of its own
	/// beside it, out of what the coins hold after the fee.
	pub(crate) keep: Option<u64>,
	/// In pieces: each asset's new value as at most this many leaves of
	/// this value and one leaf of the rest ([`pieces_of`]); `None` for one
	/// leaf per participation.
	pub(crate) pieces: Option<(u64, usize)>,
	rows: Vec<super::store::CoinRow>,
	ids: Vec<arca_covenant::LeafId>,
	/// The asset of each coin of `rows`.
	assets: Vec<AssetId>,
	per: BTreeMap<AssetId, (u64, u64)>,
	coins: Vec<Value>,
}

impl RefreshQuote {
	/// The refresh in pieces ([`pieces_of`]): each asset's new value as up
	/// to `count` leaves of `piece` and one leaf of the rest, so a program
	/// keeps coins of a size it chooses. Refused for a channel, and when an
	/// asset's value cannot be cut so (a piece below twice the operator's
	/// smallest leaf). Answers the leaves each asset's participations make.
	pub fn in_pieces(&mut self, piece: u64, count: usize) -> Result<Value, Error> {
		if self.channel.is_some() {
			return Err(Error::Refused("a channel's refresh is not cut into pieces".into()));
		}
		let mut out = serde_json::Map::new();
		for (asset, total, fee, _) in participation_parts(&self.per, &self.assets, &self.coins, false) {
			let min = Wallet::min_leaf(&self.info, asset)?;
			let value = total.checked_sub(fee).ok_or_else(|| Error::Refused("the refresh fee is more than the coins hold".into()))?;
			let leaves = pieces_of(value, piece, count, min)?;
			let e = out.entry(asset.to_string()).or_insert_with(|| json!([]));
			e.as_array_mut().expect("an array").extend(leaves.iter().map(|v| json!(v.to_string())));
		}
		self.pieces = Some((piece, count));
		Ok(Value::Object(out))
	}

	/// Each coin given up, its fee, that fee in millionths of the coin, and
	/// the bound it was checked against.
	pub fn coins(&self) -> &[Value] {
		&self.coins
	}

	/// What the coins of `asset` hold after the refresh fee.
	pub(crate) fn after(&self, asset: &AssetId) -> Option<u64> {
		self.per.get(asset).map(|(total, fee)| total.saturating_sub(*fee))
	}
}

/// A new leaf's batch against the profile the operator states for its asset
/// (`info`'s `assets[].issuer`): the batch of an asset served issuer-operated
/// is burn-only, its refresh liquidity minted for it and destroyed by its
/// sweep, and no other asset's batch is. A batch with an operator sweep in
/// an issuer-operated asset could hand minted units to the operator; a
/// burn-only batch in another is an operator whose statement and scripts
/// disagree. A round that mints the batch's asset is refused unless the
/// batch is burn-only whatever `info` says (check 5).
pub(crate) fn check_profile<R: LeafTerms>(info: &Value, record: &R) -> Result<(), String> {
	profile_agrees(info, record.asset(), record.burn())
}

/// The terms of a new leaf the wallet checks against what it asked for,
/// whichever kind of batch holds it.
pub(crate) trait LeafTerms {
	fn template(&self) -> Template;
	fn htlc(&self) -> Option<&HtlcTerms>;
	fn order(&self) -> Option<&OrderLeafTerms>;
	fn asset(&self) -> AssetId;
	fn burn(&self) -> bool;
	/// A `channel-1` leaf's terms; an accumulator batch takes none.
	fn channel(&self) -> Option<&arca_covenant::Channel>;
	/// A `claim-1` leaf's lapse; an accumulator batch takes none.
	fn lapse(&self) -> Option<&arca_covenant::Lapse>;
}

impl LeafTerms for LeafRecord {
	fn template(&self) -> Template { self.template }
	fn htlc(&self) -> Option<&HtlcTerms> { self.htlc.as_ref() }
	fn order(&self) -> Option<&OrderLeafTerms> { self.order.as_ref() }
	fn asset(&self) -> AssetId { self.asset }
	fn burn(&self) -> bool { self.burn }
	fn channel(&self) -> Option<&arca_covenant::Channel> { self.channel.as_ref() }
	fn lapse(&self) -> Option<&arca_covenant::Lapse> { self.claim.as_ref() }
}

/// A new leaf as the wallet rebuilds it from a published batch: a tree's
/// leaf record or an accumulator batch's. The two binary forms open with
/// different version bytes, so one reads back as the kind it was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NewRecord {
	Tree(LeafRecord),
	Accumulator(AccumulatorRecord),
}

impl LeafTerms for NewRecord {
	fn template(&self) -> Template {
		match self { NewRecord::Tree(r) => r.template, NewRecord::Accumulator(r) => r.template }
	}
	fn htlc(&self) -> Option<&HtlcTerms> {
		match self { NewRecord::Tree(r) => r.htlc.as_ref(), NewRecord::Accumulator(r) => r.htlc.as_ref() }
	}
	fn order(&self) -> Option<&OrderLeafTerms> {
		match self { NewRecord::Tree(r) => r.order.as_ref(), NewRecord::Accumulator(r) => r.order.as_ref() }
	}
	fn asset(&self) -> AssetId {
		match self { NewRecord::Tree(r) => r.asset, NewRecord::Accumulator(r) => r.asset }
	}
	fn burn(&self) -> bool {
		match self { NewRecord::Tree(r) => r.burn, NewRecord::Accumulator(r) => r.burn }
	}
	fn channel(&self) -> Option<&arca_covenant::Channel> {
		match self { NewRecord::Tree(r) => r.channel.as_ref(), NewRecord::Accumulator(_) => None }
	}
	fn lapse(&self) -> Option<&arca_covenant::Lapse> {
		match self { NewRecord::Tree(r) => r.claim.as_ref(), NewRecord::Accumulator(_) => None }
	}
}

impl NewRecord {
	/// Leaf `i` of `batch`.
	pub(crate) fn of(batch: &Batch, i: usize) -> NewRecord {
		match batch {
			Batch::Tree(t) => NewRecord::Tree(t.record(i)),
			Batch::Accumulator(a) => NewRecord::Accumulator(a.record(i)),
		}
	}

	pub(crate) fn value(&self) -> u64 {
		match self { NewRecord::Tree(r) => r.value, NewRecord::Accumulator(r) => r.value }
	}

	pub(crate) fn unlock_hash(&self) -> [u8; 32] {
		match self { NewRecord::Tree(r) => r.unlock_hash, NewRecord::Accumulator(r) => r.unlock_hash }
	}

	pub(crate) fn landing(&self) -> Option<&Landing> {
		match self { NewRecord::Tree(r) => r.landing.as_ref(), NewRecord::Accumulator(r) => r.landing.as_ref() }
	}

	pub(crate) fn owner(&self) -> elements::secp256k1_zkp::XOnlyPublicKey {
		match self { NewRecord::Tree(r) => r.owner, NewRecord::Accumulator(r) => r.owner }
	}

	pub(crate) fn owner_nonce(&self) -> [u8; 32] {
		match self { NewRecord::Tree(r) => r.owner_nonce, NewRecord::Accumulator(r) => r.owner_nonce }
	}

	pub(crate) fn operator_nonce(&self) -> [u8; 32] {
		match self { NewRecord::Tree(r) => r.operator_nonce, NewRecord::Accumulator(r) => r.operator_nonce }
	}

	pub(crate) fn exit_delay(&self) -> RelativeTime {
		match self { NewRecord::Tree(r) => r.exit_delay, NewRecord::Accumulator(r) => r.exit_delay }
	}

	pub(crate) fn schedule(&self) -> &ClockSchedule {
		match self { NewRecord::Tree(r) => &r.schedule, NewRecord::Accumulator(r) => &r.schedule }
	}

	/// The batch's first expiry.
	pub(crate) fn first_expiry(&self) -> u32 {
		self.schedule().expiries()[0].to_consensus_u32()
	}

	pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, Error> {
		match self {
			NewRecord::Tree(r) => r.to_bytes().map_err(|e| Error::Refused(e.to_string())),
			NewRecord::Accumulator(r) => r.to_bytes().map_err(|e| Error::Refused(e.to_string())),
		}
	}

	/// Reads [`NewRecord::to_bytes`], of either kind.
	pub(crate) fn from_bytes(b: &[u8]) -> Result<NewRecord, String> {
		match b.first() {
			Some(&ACCUMULATOR_RECORD_VERSION) | Some(&ACCUMULATOR_RECORD_VERSION_NO_SWEEP) =>
				AccumulatorRecord::from_bytes(b).map(NewRecord::Accumulator).map_err(|e| e.to_string()),
			_ => LeafRecord::from_bytes(b).map(NewRecord::Tree).map_err(|e| e.to_string()),
		}
	}

	/// The wallet's check of the leaf against `round`, for `owner` and the
	/// nonce it picked, within `policy`.
	pub(crate) fn validate(&self, round: &Transaction, policy: &WalletPolicy, owner: &elements::secp256k1_zkp::XOnlyPublicKey,
		nonce: &[u8; 32]) -> Result<NewValid, String>
	{
		match self {
			NewRecord::Tree(r) => r.validate(round, policy, owner, nonce).map(NewValid::Tree).map_err(|e| e.to_string()),
			NewRecord::Accumulator(r) => r.validate(round, policy, owner, nonce).map(NewValid::Accumulator).map_err(|e| e.to_string()),
		}
	}

	/// The coin record of the leaf, opened by `preimage`, with the owner's
	/// authorisations to take it out (one per node of a tree's branch; one
	/// exit for an accumulator batch).
	pub(crate) fn coin(&self, preimage: [u8; 32], auths: Vec<(elements::secp256k1_zkp::schnorr::Signature, MedianTime)>)
		-> Result<CoinRecord, Error>
	{
		Ok(match self {
			NewRecord::Tree(record) => CoinRecord::Leaf { record: record.clone(), preimage, auths },
			NewRecord::Accumulator(record) => {
				let [auth] = auths[..] else {
					return Err(Error::Refused(format!("an accumulator leaf is taken out by one authorisation, and {} are given", auths.len())));
				};
				CoinRecord::Accumulator { record: record.clone(), preimage, auth }
			},
		})
	}

	/// The leaf a coin record of a batch's leaf holds, its preimage and its
	/// authorisations as [`NewRecord::coin`] takes them; `None` for a coin of
	/// another kind.
	#[allow(clippy::type_complexity)]
	pub(crate) fn of_coin(c: &CoinRecord) -> Option<(NewRecord, [u8; 32], Vec<(elements::secp256k1_zkp::schnorr::Signature, MedianTime)>)> {
		match c {
			CoinRecord::Leaf { record, preimage, auths } => Some((NewRecord::Tree(record.clone()), *preimage, auths.clone())),
			CoinRecord::Accumulator { record, preimage, auth } => Some((NewRecord::Accumulator(record.clone()), *preimage, vec![*auth])),
			_ => None,
		}
	}
}

/// A new leaf the wallet validated, of either kind of batch.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum NewValid {
	Tree(ValidLeaf),
	Accumulator(ValidAccumulatorLeaf),
}

impl NewValid {
	pub(crate) fn leaf_id(&self) -> LeafId {
		match self { NewValid::Tree(v) => v.leaf_id, NewValid::Accumulator(v) => v.leaf_id }
	}

	/// The owner's authorisations to take the leaf out from `t`, signed with
	/// `key`: one per node of a tree's branch, or the one exit from an
	/// accumulator batch.
	pub(crate) fn sign_auths(&self, key: &elements::secp256k1_zkp::Keypair, t: MedianTime)
		-> Vec<(elements::secp256k1_zkp::schnorr::Signature, MedianTime)>
	{
		match self {
			NewValid::Tree(v) => v.branch.nodes.iter().map(|n| (sign(key, &n.unroll_authorisation(t).digest), t)).collect(),
			NewValid::Accumulator(v) => vec![(sign(key, &v.exit_digest(t)), t)],
		}
	}

	/// The forfeit of `old`, given up for this leaf of `round`.
	#[allow(clippy::too_many_arguments)]
	pub(crate) fn forfeit_for(&self, old: LeafPolicy, held: (AssetId, u64), old_id: LeafId, round: &Transaction, c: u32,
		refund: RelativeTime, margin: u64) -> Result<Forfeit, SpendError>
	{
		match self {
			NewValid::Tree(v) => Forfeit::for_refresh(old, held, old_id, v, round, c, refund, margin),
			NewValid::Accumulator(v) => v.forfeit_for(old, held, old_id, round, c, refund, margin),
		}
	}

	/// The release of the lowest node above `old`, given up for this leaf.
	pub(crate) fn release(&self, old: &ValidLeaf, round: &Transaction, c: u32) -> Result<Release, SpendError> {
		match self {
			NewValid::Tree(v) => Release::for_refresh(old, v, round, c),
			NewValid::Accumulator(v) => Release::for_accumulator_refresh(old, v, round, c),
		}
	}
}

/// [`check_profile`] for a batch of `asset` whose sweep burns (`burn`) or
/// pays the operator.
fn profile_agrees(info: &Value, asset: AssetId, burn: bool) -> Result<(), String> {
	let asset = asset.to_string();
	let served = info["assets"].as_array().and_then(|a| a.iter().find(|x| x["asset"].as_str() == Some(asset.as_str())).cloned());
	let issuer_operated = served.is_some_and(|a| !a["issuer"].is_null());
	match (issuer_operated, burn) {
		(true, false) => Err(format!("the operator serves asset {} issuer-operated, and this batch's sweep pays the operator: units minted for \
			its refresh could be kept rather than burned, so the wallet takes no leaf of it", asset)),
		(false, true) => Err(format!("this batch's sweep is burn-only, and the operator serves asset {} as no issuer-operated asset: its \
			statement and its scripts disagree", asset)),
		_ => Ok(()),
	}
}

/// How the wallet's refusal of a new leaf a round gives it begins: a refusal
/// that round cannot cure ([`Wallet::refused_round`]).
pub(crate) const LEAF_REFUSED: &str = "the new leaf in round ";

/// The batch a published batch describes, of the kind it names (a tree when
/// it names none), rebuilt by the wallet from the published parts alone and
/// refused unless it lists what they build ([`check_published`]).
pub fn rebuild_batch(t: &Value) -> Result<Batch, Error> {
	let kind = match t.get("kind").and_then(Value::as_str) {
		None => BatchKind::Tree,
		Some(k) => BatchKind::parse(k).ok_or_else(|| Error::Refused(format!("the published batch is of kind {}, which the wallet does not \
			know", k)))?,
	};
	let (params, leaves) = published_parts(t)?;
	let batch = Batch::build(kind, params, &leaves).map_err(|e| Error::Refused(format!("the published {} does not build: {}", kind, e)))?;
	check_published(t, &batch)?;
	Ok(batch)
}

/// A batch the operator published for a round, as one call of `sync` read
/// it ([`Wallet::trees_read`]). The batch of a round's output never changes:
/// the round commits to it, and each leaf taken from it is validated against
/// the round. Its preimages do: the operator publishes each as it releases
/// the participation it opens, so a read may lack one released since; and a
/// preimage opens only the leaves whose unlock hash is its hash, whenever it
/// was read.
#[derive(Default)]
pub(crate) struct TreeRead {
	/// The preimages its leaves carried when it was last read.
	preimages: Vec<[u8; 32]>,
	/// The batch rebuilt from a read of it whose signer's record was
	/// witnessed ([`Wallet::batch_read`]); none while it was read only for a
	/// preimage ([`Wallet::released_preimage`]).
	batch: Option<std::sync::Arc<Batch>>,
}

/// The preimages published tree `t` carries.
fn tree_preimages(t: &Value) -> Vec<[u8; 32]> {
	t["leaves"].as_array().into_iter().flatten().filter_map(|l| l["preimage"].as_str().and_then(|p| unhex32(p).ok())).collect()
}

/// Whether preimage `p` opens the leaves locked to `unlock`.
fn opens(p: &[u8; 32], unlock: &[u8; 32]) -> bool {
	sha256::Hash::hash(p).to_byte_array() == *unlock
}

const SYNC_TREE_CACHE_MAX: usize = 16;

/// Eviction only discards a memoized read; misses still fetch the tree.
fn bound_tree_cache(cache: &mut std::collections::HashMap<(String, String), TreeRead>, key: &(String, String)) {
	if cache.len() >= SYNC_TREE_CACHE_MAX && !cache.contains_key(key) {
		if let Some(old) = cache.keys().next().cloned() {
			cache.remove(&old);
		}
	}
}

#[test]
fn sync_tree_cache_is_bounded() {
	let mut cache = std::collections::HashMap::new();
	for n in 0..100 {
		let key = (n.to_string(), "0".to_string());
		bound_tree_cache(&mut cache, &key);
		cache.insert(key.clone(), TreeRead::default());
		assert!(cache.contains_key(&key));
		assert!(cache.len() <= SYNC_TREE_CACHE_MAX);
	}
}

impl Wallet {
	/// Batch `vout` of round `txid` as the operator publishes it: read, its
	/// round checked, its signer's record witnessed and the batch rebuilt,
	/// with the preimages it carried. In a call of `sync` it is read once and
	/// kept for the rest of the call ([`Self::trees_read`]), unless `fresh`;
	/// outside one it is read at every ask.
	pub(crate) fn batch_read(&self, txid: &str, vout: &Value, fresh: bool) -> Result<(std::sync::Arc<Batch>, Vec<[u8; 32]>), Error> {
		let key = (txid.to_string(), vout.to_string());
		if !fresh {
			if let Some(TreeRead { preimages, batch: Some(batch) }) = self.trees_read.borrow().as_ref().and_then(|m| m.get(&key)) {
				return Ok((batch.clone(), preimages.clone()));
			}
		}
		let tree = self.server.post("tree", &json!({"txid": txid, "vout": vout}))?;
		if tree["round_txid"].as_str() != Some(txid) {
			return Err(Error::Refused("the server published the tree of another round".into()));
		}
		self.witness_record(&tree["signer_record"], false)?;
		let preimages = tree_preimages(&tree);
		let batch = std::sync::Arc::new(rebuild_batch(&tree)?);
		if let Some(kept) = self.trees_read.borrow_mut().as_mut() {
			bound_tree_cache(kept, &key);
			kept.insert(key, TreeRead { preimages: preimages.clone(), batch: Some(batch.clone()) });
		}
		Ok((batch, preimages))
	}

	/// The preimage batch `vout` of round `txid` publishes for the leaves
	/// locked to `unlock`, if it publishes one: from the read of it this call
	/// of `sync` kept when that carries it, else from the tree read again, its
	/// round checked. Nothing else of the tree is taken: the preimage proves
	/// itself against `unlock`.
	pub(crate) fn released_preimage(&self, txid: &str, vout: u64, unlock: &[u8; 32]) -> Result<Option<[u8; 32]>, Error> {
		let key = (txid.to_string(), json!(vout).to_string());
		let kept = self.trees_read.borrow().as_ref().and_then(|m| m.get(&key))
			.and_then(|t| t.preimages.iter().copied().find(|p| opens(p, unlock)));
		if kept.is_some() {
			return Ok(kept);
		}
		let tree = self.server.post("tree", &json!({"txid": txid, "vout": vout}))?;
		if tree["round_txid"].as_str() != Some(txid) {
			return Err(Error::Refused("the server published the tree of another round".into()));
		}
		let preimages = tree_preimages(&tree);
		let found = preimages.iter().copied().find(|p| opens(p, unlock));
		if let Some(kept) = self.trees_read.borrow_mut().as_mut() {
			bound_tree_cache(kept, &key);
			kept.entry(key).or_default().preimages = preimages;
		}
		Ok(found)
	}
}

/// What a published batch is built from: its parameters (the radix read by
/// a tree alone) and its leaves.
fn published_parts(t: &Value) -> Result<(TreeParams, Vec<LeafSpec>), Error> {
	let s = |k: &str| t[k].as_str().map(|s| s.to_string()).ok_or_else(|| Error::Parse(format!("the published tree has no {}", k)));
	let reserve = if let Some(r) = t["reserve"].get("fee_rate") {
		ReserveRule::FeeRate { floor_per_kvb: amount(&r["floor_per_kvb"], "floor_per_kvb")?, multiple: amount(&r["multiple"], "multiple")? }
	} else {
		let r = &t["reserve"]["fixed"];
		ReserveRule::Fixed { node: amount(&r["node"], "node")?, entry: amount(&r["entry"], "entry")? }
	};
	let params = TreeParams {
		asset: AssetId::from_str(&s("asset")?).map_err(|e| Error::Parse(e.to_string()))?,
		chain: Chain::new(elements::BlockHash::from_str(&s("genesis_hash")?).map_err(|e| Error::Parse(e.to_string()))?),
		schedule: ClockSchedule::decode(&unhex(&s("schedule")?)?).map_err(|e| Error::Refused(format!("the published schedule: {}", e)))?,
		burn: t["burn"].as_bool().unwrap_or(false), delegated_reclaim: t["delegated_reclaim"].as_bool().unwrap_or(false),
		radix: t["radix"].as_u64().unwrap_or(0) as usize,
		reserve,
		min_leaf: amount(&t["min_leaf"], "min_leaf")?,
	};
	let mut leaves = vec![];
	for l in t["leaves"].as_array().cloned().unwrap_or_default() {
		// A resting order's terms (`order-3`, or `order-2`), another holder's
		// or the wallet's own: the tree does not build without them.
		let order = match l.get("order").filter(|o| !o.is_null()) {
			Some(o) => Some(arca_covenant::record_json::order_terms_from_json(o, params.asset)
				.map_err(|e| Error::Parse(format!("a published leaf's order terms: {}", e)))?),
			None => None,
		};
		leaves.push(LeafSpec {
			claim: match l.get("claim").filter(|c| !c.is_null()) {
				Some(c) => Some(arca_covenant::record_json::claim_from_json(c)
					.map_err(|e| Error::Parse(format!("a published leaf's lapse: {}", e)))?),
				None => None,
			},
			template: l["template"].as_str().unwrap_or("").parse().map_err(|e: arca_covenant::RecordError| Error::Parse(e.to_string()))?,
			owner: elements::secp256k1_zkp::XOnlyPublicKey::from_slice(&unhex(l["owner"].as_str().unwrap_or(""))?)
				.map_err(|e| Error::Parse(e.to_string()))?,
			value: amount(&l["value"], "a leaf's value")?,
			owner_nonce: unhex32(l["owner_nonce"].as_str().unwrap_or(""))?,
			operator_nonce: unhex32(l["operator_nonce"].as_str().unwrap_or(""))?,
			exit_delay: RelativeTime::from_units(l["exit_delay_units"].as_u64().unwrap_or(0) as u16).map_err(|e| Error::Parse(e.to_string()))?,
			unlock_hash: unhex32(l["unlock_hash"].as_str().unwrap_or(""))?,
			htlc: super::lightning::htlc_terms_of(&l["htlc"])?,
			order,
			landing: match l.get("landing").filter(|g| !g.is_null()) {
				Some(g) => Some(Landing {
					own_index: matches!(l["template"].as_str(), Some(arca_covenant::LANDING_2 | arca_covenant::HTLC_3)),
					..arca_covenant::record_json::landing_from_json(g)
						.map_err(|e| Error::Parse(format!("a published leaf's landing: {}", e)))? }),
				None => None,
			},
			// A channel leaf's terms, another holder's or the wallet's own:
			// its script, and so the tree, follow from them.
			channel: match l.get("channel").filter(|c| !c.is_null()) {
				Some(c) => Some(arca_covenant::record_json::channel_from_json(c)
					.map_err(|e| Error::Parse(format!("a published leaf's channel terms: {}", e)))?),
				None => None,
			},
		});
	}
	Ok((params, leaves))
}

/// Refuses a new leaf whose template is not the one the wallet asked for, or
/// whose terms are not the ones it asked for. The template is part of what
/// a leaf is: the same owner key, nonce, asset and value under another
/// template is another coin. An `htlc-1` leaf locked to a hash its operator
/// knows can be claimed out of the tree by the operator; an order leaf is
/// filled under the operator's signature alone. So a leaf is `vtxo-1` unless
/// the wallet asked for something else: `order-3` (or `order-2`, as the terms name) on the terms of a resting
/// order it asked for (`w["order"]`), a landing leaf for a supervised asset at
/// the landing it asked for (`w["landing"]`, which the caller compares with
/// the leaf's; `landing-2` where `w["template"]` names it, else `landing-1`), or `htlc-1` in the one participation that names one, a
/// payment received over Lightning, locked to that payment's hash
/// (`receive`) in the receiving direction.
pub(crate) fn leaf_as_asked<R: LeafTerms>(w: &Value, record: &R, receive: Option<&[u8; 32]>) -> Result<(), String> {
	let asked_order = w.get("order").is_some_and(|o| !o.is_null());
	let asked_landing = w.get("landing").is_some_and(|l| !l.is_null());
	let asked_channel = w.get("channel").filter(|c| !c.is_null());
	let asked_v2 = w.get("template").and_then(|t| t.as_str()) == Some("vtxo-2");
	// A claim leaf that lapses, on exactly the terms its distribution named:
	// the deadline, the allowance and the return script.
	let asked_lapse = w.get("lapse").filter(|l| !l.is_null());
	let served_lapse = record.lapse().map(arca_covenant::record_json::claim_json);
	if asked_lapse != served_lapse.as_ref() {
		return Err(format!("its lapse is {}, and the wallet asked for {}", served_lapse.map_or("none".into(), |l| l.to_string()),
			asked_lapse.map_or("none".into(), |l| l.to_string())));
	}
	if asked_lapse.is_some() {
		// A lapse with a vest time is a vest-1 leaf's, any other a claim-1 leaf's.
		let want = if record.lapse().is_some_and(|l| l.vest.is_some()) { Template::Vest1 } else { Template::Claim1 };
		return if record.template() == want && record.htlc().is_none() && record.order().is_none() {
			Ok(())
		} else {
			Err(format!("it is a leaf of template {}, and the wallet asked for a {} leaf", record.template(), want))
		};
	}
	let want = match (receive, asked_order, asked_landing, asked_channel) {
		(Some(_), _, true, _) => Template::Htlc3,
		(Some(_), _, false, _) => Template::Htlc1,
		// The terms name their version: order-3, or order-2 for a leaf from
		// before it, restored or taken up as it is.
		(None, true, ..) => w.get("order").and_then(|o| arca_covenant::record_json::order_terms_from_json(o, record.asset()).ok())
			.map_or(Template::Order3, |o| o.template()),
		(None, false, true, _) if w["template"].as_str() == Some(arca_covenant::LANDING_2) => Template::Landing2,
		(None, false, true, _) => Template::Landing1,
		(None, false, false, Some(_)) => Template::Channel1,
		(None, false, false, None) if asked_v2 => Template::Vtxo2,
		(None, false, false, None) => Template::Vtxo1,
	};
	// A channel leaf on exactly the terms asked: the operator's side and
	// the credit window; and no channel where none was asked.
	let served = record.channel().map(arca_covenant::record_json::channel_json);
	if asked_channel != served.as_ref() {
		return Err(format!("its channel terms are {}, and the wallet asked for {}", served.map_or("none".into(), |c| c.to_string()),
			asked_channel.map_or("none".into(), |c| c.to_string())));
	}
	if record.template() != want {
		return Err(format!("it is a leaf of template {}, and the wallet asked for one of template {}: the template is part of what a \
			coin is, and the wallet signs nothing for a leaf of another template than it asked", record.template(), want));
	}
	match want {
		Template::Htlc1 | Template::Htlc3 => {
			let hash = receive.expect("asked");
			match record.htlc() {
				Some(h) if h.direction == arca_covenant::HtlcDirection::Receive && &h.payment_hash == hash && record.order().is_none() => Ok(()),
				Some(h) => Err(format!("it is an {} leaf {} under hash {}, and the wallet asked for the leaf receiving payment hash {}",
					want, h.direction.name(), hex(&h.payment_hash), hex(hash))),
				None => Err(format!("it is an {} leaf with no terms", want)),
			}
		},
		_ if record.htlc().is_some() => Err(format!("it carries htlc-1 terms, and the wallet asked for a leaf of template {}", want)),
		_ => order_as_asked(w, record.template(), record.order()),
	}
}

/// A landing as the wallet names it to its user: the program and the
/// allowance, or that there is none.
pub(crate) fn landing_text(l: Option<&arca_covenant::Landing>) -> String {
	match l {
		Some(l) => format!("P2WPKH {} (allowance {})", hex(&l.program), l.allowance),
		None => "no landing (a plain leaf)".into(),
	}
}

/// Refuses a new leaf that is a resting order where the wallet's wanted leaf
/// `w` asked for none, or one on other terms than it asked: an order leaf
/// is filled under the operator's signature alone, at the price and to
/// the credit keys its terms name.
fn order_as_asked(w: &Value, template: Template, order: Option<&arca_covenant::OrderLeafTerms>) -> Result<(), String> {
	let asked = w.get("order").filter(|o| !o.is_null());
	let served = order.map(arca_covenant::record_json::order_terms_json);
	if asked == served.as_ref() && matches!(template, Template::Order2 | Template::Order3) == asked.is_some() {
		return Ok(());
	}
	let say = |o: Option<&Value>| o.map_or("no resting order".to_string(), |o| format!("a resting order on terms {}", o));
	Err(format!("it is {}, and the wallet asked for {}: it signs nothing for a leaf of other terms than it asked", say(served.as_ref()),
		say(asked)))
}

/// What a published batch says beyond the parts it is built from, against
/// the batch the wallet built from those parts: every node a tree lists (its
/// value, reserve, script and children, level by level; an accumulator
/// batch lists none), each leaf's id and script, and each preimage it
/// publishes, which must open its leaf's unlock hash. The wallet takes the
/// operator's word for none of it: a batch that says one thing and builds to
/// another is refused.
fn check_published(t: &Value, batch: &Batch) -> Result<(), Error> {
	let kind = batch.kind();
	let name = if kind == BatchKind::Tree { "tree" } else { "batch" };
	let wrong = |what: String| Error::Refused(format!("the published {} is not the {} its parts build: {}", name, name, what));
	let records: Vec<(Result<LeafId, String>, [u8; 32])> = match batch {
		Batch::Tree(tree) => tree.records().iter().map(|r| (r.leaf_id().map_err(|e| e.to_string()), r.unlock_hash)).collect(),
		Batch::Accumulator(acc) => acc.records().iter().map(|r| (r.leaf_id().map_err(|e| e.to_string()), r.unlock_hash)).collect(),
	};
	let tree = match batch {
		Batch::Tree(tree) => Some(tree),
		Batch::Accumulator(_) => {
			if t["nodes"].as_array().is_some_and(|n| !n.is_empty()) {
				return Err(wrong("it lists nodes, and an accumulator batch has none".into()));
			}
			None
		},
	};
	if let (Some(levels), Some(tree)) = (t["nodes"].as_array(), tree) {
		if levels.len() != tree.levels().len() {
			return Err(wrong(format!("it lists {} levels of nodes, its parts build {}", levels.len(), tree.levels().len())));
		}
		for (k, (shown, built)) in levels.iter().zip(tree.levels()).enumerate() {
			let shown = shown.as_array().cloned().unwrap_or_default();
			if shown.len() != built.len() {
				return Err(wrong(format!("level {} lists {} nodes, its parts build {}", k, shown.len(), built.len())));
			}
			for (j, (n, b)) in shown.iter().zip(built).enumerate() {
				let same = n["value"].as_str() == Some(&b.value.to_string()) && n["reserve"].as_str() == Some(&b.reserve.to_string())
					&& n["script_pubkey"].as_str() == Some(&hex(b.output().script_pubkey.as_bytes()))
					&& n["children"] == json!([b.children.start, b.children.end]);
				if !same {
					return Err(wrong(format!("node {} of level {} is listed as {}", j, k, n)));
				}
			}
		}
	}
	let shown = t["leaves"].as_array().cloned().unwrap_or_default();
	for (i, (l, (id_built, unlock_hash))) in shown.iter().zip(records).enumerate() {
		if let Some(id) = l["leaf_id"].as_str() {
			let built = id_built.map_err(Error::Refused)?;
			if id != built.to_string() {
				return Err(wrong(format!("leaf {} is named {}, its parts make it {}", i, id, built)));
			}
		}
		if let Some(spk) = l["script_pubkey"].as_str() {
			if spk != hex(batch.leaves()[i].leaf.script_pubkey().as_bytes()) {
				return Err(wrong(format!("leaf {}'s script is listed as {}", i, spk)));
			}
		}
		if let Some(p) = l["preimage"].as_str() {
			let p = unhex32(p)?;
			if sha256::Hash::hash(&p).to_byte_array() != unlock_hash {
				return Err(wrong(format!("the preimage published for leaf {} does not open its unlock hash", i)));
			}
		}
	}
	Ok(())
}

/// What the wallet counts, beyond a coin's exit delay and its forfeit's
/// refund delay, for bringing a coin it gave up for an offboard on the
/// chain should the operator withhold the preimage: a day.
pub const OFFBOARD_UNROLL_SECONDS: u64 = 86_400;

impl Wallet {
	/// The offboard the status's output `j` (`o`) shows for the wallet's
	/// wanted offboard `w` (`{asset, value, script}`): its policy rebuilt with
	/// the participation's unlock hash and the reclaim delay the status names,
	/// and found in `round` exactly once, at the index the status names,
	/// holding at least the destination's value.
	pub(crate) fn offboard_shown(&self, j: usize, o: &Value, w: &Value, unlock_hash: &[u8; 32], round: &Transaction)
		-> Result<(OffboardPolicy, u32), Error>
	{
		if o["kind"].as_str() != Some("offboard") || o["asset"] != w["asset"] || o["value"] != w["value"] {
			return Err(Error::Refused(format!("the status's output {} is {} {} of {}; the wallet asked for an offboard of {} of {}", j,
				o["kind"], o["value"], o["asset"], w["value"], w["asset"])));
		}
		let asset = AssetId::from_str(w["asset"].as_str().unwrap_or("")).map_err(|e| Error::Store(e.to_string()))?;
		let value = amount(&w["value"], "an offboard's value")?;
		let script = elements::Script::from(unhex(w["script"].as_str().unwrap_or(""))?);
		let units = o["reclaim_delay_units"].as_u64().and_then(|u| u16::try_from(u).ok())
			.ok_or_else(|| Error::Refused(format!("the status's offboard {} names no reclaim delay", j)))?;
		let policy = OffboardPolicy { unlock_hash: *unlock_hash, destination: ExplicitOutput::new(asset, value, script), operator: self.operator,
			reclaim_delay: RelativeTime::from_units(units).map_err(|e| Error::Refused(e.to_string()))? };
		let vout = policy.find(round).map_err(|e| Error::Refused(format!("round {}: the offboard of {} of asset {}: {}", round.txid(), value,
			asset, e)))?;
		if o["offboard_vout"].as_u64() != Some(vout as u64) {
			return Err(Error::Refused(format!("the status names output {} of round {} for the offboard, which the round pays at {}",
				o["offboard_vout"], round.txid(), vout)));
		}
		Ok((policy, vout))
	}

	/// What a refresh of `leaf_ids` (when empty, every live coin but a resting
	/// order's and those held out as spent by another device of the wallet,
	/// [`Self::spent_elsewhere`]) costs, coin by coin, by the schedule the
	/// server's `info` publishes, checked against the wallet's bound before
	/// anything is signed: a fee above
	/// `max_fee_ppm` of a coin (by default [`DEFAULT_MAX_FEE_PPM`]), or any fee
	/// for a coin in the free window (the [`FREE_WINDOW`] before its exit
	/// deadline) unless `max_fee_ppm` is given, is refused. The quote is what
	/// [`Wallet::participate`] submits.
	pub fn refresh_quote(&self, leaf_ids: &[String], max_fee_ppm: Option<u64>) -> Result<RefreshQuote, Error> {
		self.refresh_quote_as(leaf_ids, max_fee_ppm, false)
	}

	/// [`Self::refresh_quote`] of coins the operator names as alone keeping
	/// their node's fronted value out (`holding_back`): such a refresh
	/// serves the operator's capital, so the operator charges nothing for it
	/// and the wallet pays nothing, whatever the schedule says. An operator
	/// that asks a fee for it after all refuses the participation, and the
	/// coin stays live.
	pub(crate) fn named_refresh_quote(&self, leaf_ids: &[String]) -> Result<RefreshQuote, Error> {
		self.refresh_quote_as(leaf_ids, Some(0), true)
	}

	fn refresh_quote_as(&self, leaf_ids: &[String], max_fee_ppm: Option<u64>, waived: bool) -> Result<RefreshQuote, Error> {
		let rows: Vec<_> = if leaf_ids.is_empty() {
			// Every live coin but a resting order's: refreshing one cancels
			// the order, which only naming it does. Nor one held out as spent
			// by another device of the wallet: the operator would refuse the
			// whole participation it is in, its asset's other coins with it.
			let elsewhere = self.spent_elsewhere()?;
			self.store.coins_in("live")?.into_iter()
				.filter(|c| !super::resting::is_order_coin(c) && !elsewhere.contains(&c.leaf_id)).collect()
		} else {
			leaf_ids.iter().map(|l| {
				let c = self.store.coin(l)?.ok_or_else(|| Error::Refused(format!("no coin {}", l)))?;
				if c.state != "live" {
					return Err(Error::Refused(format!("coin {} is {}, not live", l, c.state)));
				}
				Ok(c)
			}).collect::<Result<_, _>>()?
		};
		if rows.is_empty() {
			return Err(Error::Refused("no live coin to refresh".into()));
		}
		self.refresh_quote_rows(rows, max_fee_ppm, waived)
	}

	/// Quotes a refresh of `rows` directly, without requiring them to be in
	/// state `live` (used both by [`Self::refresh_quote_as`] after checking
	/// live coins and by [`Wallet::swap_cancel`] when refreshing `offered`
	/// coins blocked by the operator's depth limit).
	pub(crate) fn refresh_quote_rows(&self, rows: Vec<super::store::CoinRow>, max_fee_ppm: Option<u64>, waived: bool)
		-> Result<RefreshQuote, Error>
	{
		if rows.is_empty() {
			return Err(Error::Refused("no coin to refresh".into()));
		}
		let info = self.server_info()?;
		let now = self.now()?;
		let mut per: BTreeMap<AssetId, (u64, u64)> = BTreeMap::new();
		let mut ids = vec![];
		let mut assets = vec![];
		let mut coins = vec![];
		for r in &rows {
			let (record, a) = self.held(r)?;
			if !a.all_final() {
				return Err(Error::Refused(format!("coin {} is not final: {}", r.leaf_id, a.waiting())));
			}
			// A coin resting on a board counts from the board's dates, and is
			// taken into a refresh until its exit deadline, three days before
			// the board's expiry.
			// A channel coin gives up the wallet's side of it: its latest
			// balance and every credit not folded, read from the operator
			// first, as the operator counts it.
			let value = match self.channel_worth(r)? {
				Some(_) => {
					self.channel_sync(&r.leaf_id)?;
					self.channel_worth(r)?.expect("a channel")
				},
				None => a.valid.value,
			};
			let expiry = self.service_expiry(&record, &a)?;
			if let Some(b) = self.board_expiry(&record, &a.bases)? {
				if now.to_consensus_u32() as u64 + WalletPolicy::EXIT_DEADLINE as u64 >= b as u64 {
					return Err(Error::Refused(format!("coin {} rests on a board whose service ends at median time {}: the operator takes \
						it into a refresh only until its exit deadline, three days before; exit it", r.leaf_id, b)));
				}
			}
			let schedule = schedule_of(&info, a.valid.asset);
			let fee = if waived { 0 } else { refresh_fee(&schedule, value, expiry, now.to_consensus_u32()) };
			let free = in_free_window(expiry, now.to_consensus_u32());
			let bound = max_fee_ppm.unwrap_or(if free { 0 } else { DEFAULT_MAX_FEE_PPM });
			if !fee_within(fee, value, bound) {
				return Err(Error::Refused(format!("the operator asks a refresh fee of {} of asset {} for coin {}: {} ppm of its {}{}; \
					the wallet pays at most {} ppm{} unless the bound is raised for this command (--max-fee-ppm)",
					fee, a.valid.asset, r.leaf_id, ppm_of(fee, value), value,
					if free { ", inside its free window (the two days before its exit deadline), where a refresh is free" } else { "" },
					bound, if max_fee_ppm.is_none() && !free { ", and nothing in a coin's free window," } else { "" })));
			}
			let e = per.entry(a.valid.asset).or_default();
			e.0 = e.0.checked_add(value).ok_or_else(|| Error::Refused("the coins' values overflow".into()))?;
			e.1 = e.1.checked_add(fee).ok_or_else(|| Error::Refused("the fees overflow".into()))?;
			ids.push(a.valid.id);
			assets.push(a.valid.asset);
			coins.push(json!({"leaf_id": r.leaf_id, "asset": a.valid.asset.to_string(), "value": value.to_string(), "fee": fee.to_string(),
				"ppm": ppm_of(fee, value), "free_window": free, "bound_ppm": bound,
				"schedule": {"refresh_ppm": schedule["refresh_ppm"], "refresh_base": schedule["refresh_base"]}}));
		}
		for (asset, (total, fee)) in &per {
			let value = total.checked_sub(*fee).ok_or_else(|| Error::Refused(format!("the refresh fee of {} in asset {} is more than the \
				coins hold, {}", fee, asset, total)))?;
			let min = Self::min_leaf(&info, *asset)?;
			if value < min {
				return Err(Error::Refused(format!("the new leaf in asset {} would hold {}, below the operator's smallest leaf {}", asset, value, min)));
			}
		}
		Ok(RefreshQuote { info, channel: None, keep: None, pieces: None, rows, ids, assets, per, coins })
	}

	/// What refreshing a coin of `value` of `asset` whose expiry is median
	/// time `expiry` into the operator's next round would cost now, priced as
	/// [`Self::refresh_quote`] prices a coin the wallet holds, before the
	/// wallet holds it: for a program that shows what a coin it is about to
	/// receive (a swap's, whose `swap_read` names its dates) costs to settle
	/// in a round. The fee only falls as time passes, so a quote of the coin
	/// once held is at most this one. Signs, asks and stores nothing but the
	/// operator's published schedule.
	pub fn settle_quote(&self, asset: AssetId, value: u64, expiry: u32) -> Result<Value, Error> {
		let info = self.server_info()?;
		let now = self.now()?.to_consensus_u32();
		let schedule = schedule_of(&info, asset);
		let fee = refresh_fee(&schedule, value, expiry, now);
		let after = value.checked_sub(fee).ok_or_else(|| Error::Refused(format!("the refresh fee of {} in asset {} is more than the \
			coin holds, {}", fee, asset, value)))?;
		let min = Self::min_leaf(&info, asset)?;
		if after < min {
			return Err(Error::Refused(format!("the new leaf in asset {} would hold {}, below the operator's smallest leaf {}", asset, after, min)));
		}
		Ok(json!({"asset": asset.to_string(), "value": value.to_string(), "expiry": expiry, "fee": fee.to_string(), "after": after.to_string(),
			"ppm": ppm_of(fee, value), "free_window": in_free_window(expiry, now),
			"schedule": {"refresh_ppm": schedule["refresh_ppm"], "refresh_base": schedule["refresh_base"]}}))
	}

	/// Gives up the coins of `quote` for a new leaf in each asset, in one
	/// participation per asset, or per [`MAX_GIVEN`] coins of an asset when
	/// it refreshes more: a round carries one asset, so each asset's coins
	/// are refreshed in that asset's rounds. Each pays the fee the quote
	/// states for its coins, in its own asset. Not before median time `not_before`, when
	/// given. Answers each participation (`participations`), one the server
	/// refused or did not take now with its `error` (one not taken stands,
	/// and sync posts it again); it is an error only when none was taken.
	pub fn participate(&mut self, quote: RefreshQuote, not_before: Option<u32>) -> Result<Value, Error> {
		let RefreshQuote { info, channel, keep, pieces, rows, ids, assets, per, coins } = quote;
		let mut out = vec![];
		let mut first_error = None;
		let parts = participation_parts(&per, &assets, &coins, channel.is_some());
		// A channel leaf is one participation, which the operator takes with
		// at most MAX_GIVEN coins: more is refused here, nothing signed.
		if channel.is_some() && parts.iter().any(|p| p.3.len() > MAX_GIVEN) {
			return Err(Error::Refused(format!("a channel opens from at most {} coins: {} are named", MAX_GIVEN, rows.len())));
		}
		for (asset, total, fee, mine) in &parts {
			let rows: Vec<&super::store::CoinRow> = mine.iter().map(|k| &rows[*k]).collect();
			let ids: Vec<arca_covenant::LeafId> = mine.iter().map(|k| ids[*k]).collect();
			let values = match pieces {
				Some((piece, count)) => match total.checked_sub(*fee).ok_or_else(|| Error::Refused("the refresh fee is more than the coins hold".into()))
					.and_then(|v| pieces_of(v, piece, count, Self::min_leaf(&info, *asset)?)) {
					Ok(v) => Some(v),
					Err(e) => {
						out.push(json!({"asset": asset.to_string(), "gives": rows.iter().map(|r| r.leaf_id.clone()).collect::<Vec<_>>(),
							"error": e.to_string(), "note": "refused: its coins are the wallet's again, live"}));
						first_error.get_or_insert(e);
						continue;
					},
				},
				None => None,
			};
			match self.participate_in(&info, *asset, *total, *fee, &rows, &ids, not_before, channel, keep, values) {
				Ok(v) => out.push(v),
				Err(e) => {
					let mut entry = json!({"asset": asset.to_string(), "gives": rows.iter().map(|r| r.leaf_id.clone()).collect::<Vec<_>>(),
						"error": e.to_string()});
					// Not taken now, and not refused: it stands, its coins
					// given, and sync posts it again. A refusal gives its
					// coins back. Every other asset's goes on either way.
					entry["note"] = json!(match e {
						Error::Unreachable(_) => self.spelling.say("not taken now: it stands, and {sync} posts it again"),
						_ => "refused: its coins are the wallet's again, live".into(),
					});
					out.push(entry);
					first_error.get_or_insert(e);
				},
			}
		}
		if let Some(e) = first_error {
			if out.iter().all(|p| p.get("error").is_some()) {
				return Err(e);
			}
		}
		Ok(json!({"participations": out, "quote": coins}))
	}

	/// Gives up `rows`, all of `asset` and worth `total`, for one new leaf of
	/// `asset` in a round, paying `fee` of it: a channel leaf with `capacity`
	/// on the operator's side when given, and then, with `keep`, a plain leaf
	/// of `keep` beside it, the channel taking the rest.
	#[allow(clippy::too_many_arguments)]
	fn participate_in(&mut self, info: &Value, asset: AssetId, total: u64, fee: u64, rows: &[&super::store::CoinRow],
		ids: &[arca_covenant::LeafId], not_before: Option<u32>, capacity: Option<u64>, keep: Option<u64>, pieces: Option<Vec<u64>>)
		-> Result<Value, Error>
	{
		let needs_fee_coin = self.chain.floor_per_kvb(asset)?.is_none();
		let value = total.checked_sub(fee).ok_or_else(|| Error::Refused("the refresh fee is more than the coins hold".into()))?;
		let min = Self::min_leaf(info, asset)?;
		if value < min {
			return Err(Error::Refused(format!("the new leaf in asset {} would hold {}, below the operator's smallest leaf {}", asset, value, min)));
		}
		// A leaf of a supervised asset is a landing leaf at the wallet's
		// landing key, landing-2 where the operator makes it; the operator's
		// statement is checked against the wallet's node.
		let landing = self.landing_rule(info, asset)?;
		let nonce = self.keys.owner_nonce()?;
		let owner = self.keys.leaf_xonly(&nonce)?;
		self.store.put_nonce(&nonce, &owner.serialize(), "refresh")?;
		// A channel leaf: the operator's side on top of the wallet's, with
		// the operator's credit window.
		let channel = match capacity {
			Some(c) => Some(Self::channel_terms(info, asset, c)?),
			None => None,
		};
		let template = if channel.is_some() {
			Template::Channel1
		} else if let Some(l) = &landing {
			l.template()
		} else if self.asks_vtxo2() {
			Template::Vtxo2
		} else {
			Template::Vtxo1
		};
		// In pieces: one plain leaf of each value, each under a key of its
		// own, adding up to what the coins hold after the fee.
		let (wanted, nonces) = if let Some(values) = pieces {
			if channel.is_some() || landing.is_some() {
				return Err(Error::Refused(format!("a refresh in asset {} is not cut into pieces: its new leaf is a channel's or a landing's", asset)));
			}
			if values.is_empty() || values.iter().any(|v| *v < min) || values.iter().try_fold(0u64, |a, v| a.checked_add(*v)) != Some(value) {
				return Err(Error::Refused(format!("pieces {:?} of asset {} do not make {}, each at least the operator's smallest leaf {}",
					values, asset, value, min)));
			}
			let mut wanted = vec![];
			let mut nonces = vec![];
			for (k, v) in values.iter().enumerate() {
				let (n, o) = if k == 0 {
					(nonce, owner)
				} else {
					let n = self.keys.owner_nonce()?;
					let o = self.keys.leaf_xonly(&n)?;
					self.store.put_nonce(&n, &o.serialize(), "refresh")?;
					(n, o)
				};
				wanted.push(Wanted::Leaf { asset, value: *v, template, owner: o, owner_nonce: n, exit_delay: self.exit_delay(),
					order: None, landing: None, channel: None });
				let mut e = json!({"nonce": hex(&n), "asset": asset.to_string(), "value": v.to_string()});
				if template == Template::Vtxo2 {
					e["template"] = json!("vtxo-2");
				}
				nonces.push(e);
			}
			(wanted, nonces)
		} else {
			// What stays in a plain leaf beside a channel: refused unless both
			// leaves hold at least the operator's smallest.
			let kept = match keep.filter(|_| channel.is_some()) {
				Some(k) if k >= min && value.saturating_sub(k) >= min => Some(k),
				Some(k) => return Err(Error::Refused(format!("keeping {} of {} beside the channel leaves a leaf below the operator's smallest, {}",
					k, value, min))),
				None => None,
			};
			let value = value - kept.unwrap_or(0);
			let value = value.checked_add(capacity.unwrap_or(0)).ok_or_else(|| Error::Refused("the channel's value overflows".into()))?;
			let mut wanted = vec![Wanted::Leaf { asset, value, template, owner, owner_nonce: nonce, exit_delay: self.exit_delay(),
				order: None, landing, channel }];
			let mut entry = json!({"nonce": hex(&nonce), "asset": asset.to_string(), "value": value.to_string()});
			if let Some(l) = &landing {
				entry["landing"] = arca_covenant::record_json::landing_json(l);
			}
			if let Some(c) = &channel {
				entry["channel"] = arca_covenant::record_json::channel_json(c);
			}
			if matches!(template, Template::Vtxo2 | Template::Landing2) {
				entry["template"] = json!(template.to_string());
			}
			let mut nonces = vec![entry];
			if let Some(k) = kept {
				let n2 = self.keys.owner_nonce()?;
				let o2 = self.keys.leaf_xonly(&n2)?;
				self.store.put_nonce(&n2, &o2.serialize(), "refresh")?;
				let t2 = if self.asks_vtxo2() { Template::Vtxo2 } else { Template::Vtxo1 };
				wanted.push(Wanted::Leaf { asset, value: k, template: t2, owner: o2, owner_nonce: n2, exit_delay: self.exit_delay(),
					order: None, landing: None, channel: None });
				let mut e2 = json!({"nonce": hex(&n2), "asset": asset.to_string(), "value": k.to_string()});
				if t2 == Template::Vtxo2 {
					e2["template"] = json!("vtxo-2");
				}
				nonces.push(e2);
			}
			(wanted, nonces)
		};
		let fees: Vec<(AssetId, u64)> = if fee > 0 { vec![(asset, fee)] } else { vec![] };
		let nb = not_before.map(MedianTime::from_consensus).transpose().map_err(|e| Error::Refused(e.to_string()))?;
		let id = participation_id(&self.genesis, &self.operator, ids, &wanted, &fees, nb);
		let mut inputs = vec![];
		for r in rows {
			let key = self.coin_key(&r.owner_nonce)?;
			inputs.push(json!({"leaf_id": r.leaf_id, "attestation": hex(sign(&key, &id).as_ref())}));
		}
		// Each leaf wanted under a key the wallet holds, and proves it holds.
		let mut outputs = vec![];
		for w in &wanted {
			let Wanted::Leaf { owner_nonce, .. } = w else { continue };
			let key = self.keys.leaf(owner_nonce)?;
			let mut j = w.json();
			j["leaf"]["key_proof"] = json!(hex(sign(&key, &key_proof_digest(&id)).as_ref()));
			// The new leaf is re-served to the wallet's mailbox key, which a
			// wallet restored from the mnemonic reads with; the binding is not
			// part of the participation's id.
			let (mailbox, proof) = self.binding(&key)?;
			j["leaf"]["mailbox"] = json!(mailbox);
			j["leaf"]["mailbox_proof"] = json!(proof);
			outputs.push(j);
		}
		let mut body = json!({
			"inputs": inputs, "outputs": outputs,
			"fees": fees.iter().map(|(a, v)| json!({"asset": a.to_string(), "amount": v.to_string()})).collect::<Vec<_>>(),
		});
		if let Some(t) = not_before {
			body["not_before"] = json!(t);
		}
		let pid = hex(&id);
		let given: Vec<String> = rows.iter().map(|r| r.leaf_id.clone()).collect();
		self.store.atomically(|s| {
			s.put_participation(&pid, &body.to_string(), &serde_json::to_string(&given).expect("strings"), &Value::Array(nonces.clone()).to_string())?;
			for l in &given {
				s.set_coin_state(l, "given", &format!("participation {}", pid))?;
			}
			Ok(())
		})?;
		let answer = match self.submit(&pid, &body, &given) {
			Ok(a) => a,
			// Not taken now and not refused (the server busy or unreachable,
			// or taking no new work in the asset while its rate is stale):
			// the participation stands, its coins given, and sync posts it
			// again.
			Err(Error::Unreachable(why)) => return Err(Error::Unreachable(format!("participation {}: {}", pid, why))),
			Err(e) => return Err(e),
		};
		let mut out = json!({"participation": pid, "asset": asset.to_string(), "state": answer["state"], "gives": given, "wants": nonces,
			"fees": fees.iter().map(|(a, v)| json!({"asset": a.to_string(), "amount": v.to_string()})).collect::<Vec<_>>()});
		if needs_fee_coin {
			out["exit_needs_fee_coin"] = json!({"assets": [asset.to_string()], "note": FEE_COIN_NOTE});
		}
		Ok(out)
	}

	/// Every participation the wallet made, from its own store, oldest
	/// first, asking nothing of the operator: its id, where it stands, the
	/// round it ran in (its transaction id, once known), whether it was
	/// released, each coin it gave up and each new leaf it wanted, with the
	/// state of each the wallet holds. `sync` reports a release once; a
	/// client that missed that report asks here, as often as it likes.
	pub fn participations(&self) -> Result<Value, Error> {
		let mut out = vec![];
		for (pid, _, given, wanted, state, preimage, round) in self.store.participations()? {
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			let wanted: Value = serde_json::from_str(&wanted).map_err(|e| Error::Store(e.to_string()))?;
			let mut gives = vec![];
			for l in &given {
				let c = self.store.coin(l)?;
				gives.push(json!({"leaf_id": l, "state": c.map(|c| c.state)}));
			}
			let mut new_leaves = vec![];
			for w in wanted.as_array().cloned().unwrap_or_default() {
				let leaf = match w["nonce"].as_str().and_then(|n| unhex32(n).ok()) {
					Some(n) => self.store.nonce(&n)?.and_then(|r| r.leaf_id),
					None => None,
				};
				let coin = match &leaf {
					Some(l) => self.store.coin(l)?,
					None => None,
				};
				let mut e = json!({"asset": w["asset"], "value": w["value"], "leaf_id": leaf, "state": coin.map(|c| c.state)});
				// A distribution's claim: the key it was named under; its leaf
				// is its holder's, which `distributions` follows.
				if let Some(k) = w.get("claim") {
					e["claim"] = k.clone();
				}
				new_leaves.push(e);
			}
			out.push(json!({"participation": pid, "state": state, "round": round, "released": preimage.is_some(), "gives": gives,
				"new_leaves": new_leaves}));
		}
		Ok(Value::Array(out))
	}

	/// Whether the operator takes a participation out of the round it is in
	/// for the owners of its coins (`info` `participations.decline`).
	pub(crate) fn operator_declines(info: &Value) -> bool {
		info["participations"]["decline"].as_bool() == Some(true)
	}

	/// What the wallet does when it refuses participation `pid`'s forfeit
	/// step for its round (`st`, the operator's status) with `e`. A refusal of
	/// the reserves of a new leaf the round gives ([`LEAF_REFUSED`],
	/// [`super::wallet::is_reserve_refusal`]) is one that round cannot cure:
	/// its reserves stay as built. So, where the operator takes
	/// participations out of their round ([`Self::operator_declines`]) and the
	/// wallet signed no forfeit for that round, the wallet declines it at once
	/// ([`Self::decline_round`]), says so in its refusals, and has its coins
	/// back: the participation void, its round dropped unbroadcast, when the
	/// round is held for its forfeits; expired when the round is out. Any
	/// other refusal, or an operator that takes no decline, is recorded, and
	/// the step is tried again at the next sync until the operator's
	/// forfeit deadline. Until a later step completes it, the participation
	/// is marked as in a round the wallet refused ([`round_refused_key`]):
	/// its coins come back from no round, and no spend counts them as
	/// arriving ([`Self::in_refused_rounds`]).
	pub(crate) fn refused_round(&mut self, pid: &str, st: &Value, given: &[String], e: Error) -> Result<Value, Error> {
		let why = e.to_string();
		self.store.refused(&format!("participation {}", pid), &why)?;
		let refused = json!({"participation": pid, "state": st["state"], "refused": why});
		let round = st["round"]["txid"].as_str().unwrap_or("").to_string();
		if !round.is_empty() {
			self.store.set_meta(&round_refused_key(pid), &round)?;
		}
		if !matches!(&e, Error::Refused(m) if m.starts_with(LEAF_REFUSED) && super::wallet::is_reserve_refusal(m)) || round.is_empty() {
			return Ok(refused);
		}
		match self.decline_round(pid, &round, given, &why) {
			Ok(Some(v)) => {
				self.store.refused(&format!("participation {}", pid), &format!("declined round {}: its coins are the wallet's again ({})",
					round, v["state"].as_str().unwrap_or("")))?;
				Ok(json!({"participation": pid, "state": v["state"], "refused": why, "declined": round, "given_back": v}))
			},
			Ok(None) => Ok(refused),
			Err(e2 @ Error::Unreachable(_)) => Err(e2),
			Err(e2) => {
				self.store.refused(&format!("participation {}", pid), &format!("could not decline round {}: {}", round, e2))?;
				Ok(json!({"participation": pid, "state": st["state"], "refused": why, "decline_error": e2.to_string()}))
			},
		}
	}

	/// Takes participation `pid` out of round `round`, whose new leaf the
	/// wallet refuses for `why`: each coin it gives up signs the decline
	/// digest for that round under its own key ([`decline_digest`]), and the
	/// operator answers the participation void or expired; each coin it gives
	/// back is live again ([`Self::give_back`]). `None`, and nothing asked,
	/// when the operator takes no decline, or when the wallet signed a
	/// forfeit of one of the coins for that round (the operator may hold it:
	/// the participation is completed or expires as any other), or when the
	/// operator answers `not_declined`.
	pub(crate) fn decline_round(&mut self, pid: &str, round: &str, given: &[String], why: &str) -> Result<Option<Value>, Error> {
		if !Self::operator_declines(&self.server_info()?) {
			return Ok(None);
		}
		for l in given {
			if self.store.forfeits_of(l)?.iter().any(|f| f.participation == pid && f.round == round) {
				return Ok(None);
			}
		}
		let id = unhex32(pid).map_err(|e| Error::Store(e.to_string()))?;
		let rtx = Txid::from_str(round).map_err(|e| Error::Parse(format!("round {}: {}", round, e)))?;
		let digest = decline_digest(&self.genesis, &self.operator, &id, &rtx);
		let mut sigs = vec![];
		for l in given {
			let row = self.store.coin(l)?.ok_or_else(|| Error::Store(format!("no coin {}", l)))?;
			sigs.push(hex(sign(&self.coin_key(&row.owner_nonce)?, &digest).as_ref()));
		}
		let reason: String = why.chars().take(400).collect();
		let st = match self.hand_over("decline_participation", &json!({"participation_id": pid, "round_txid": round, "signatures": sigs,
			"reason": reason})) {
			Ok(st) => st,
			Err(Error::Server { code, .. }) if code == "not_declined" => return Ok(None),
			Err(e) => return Err(e),
		};
		match st["state"].as_str().unwrap_or("") {
			s @ ("void" | "expired") => Ok(Some(self.give_back(pid, given, s, &st)?)),
			other => Err(Error::Refused(format!("the operator answers the decline of participation {} with its state {}, not void or \
				expired", pid, other))),
		}
	}

	/// Whether the operator takes back a pending participation for the owners
	/// of its coins (`info` `participations.withdraw`).
	pub(crate) fn operator_withdraws(info: &Value) -> bool {
		info["participations"]["withdraw"].as_bool() == Some(true)
	}

	/// Takes back the wallet's participation `pid` while the operator has not
	/// put it in a round: each coin it gives up signs the withdrawal digest
	/// under its own key ([`withdraw_digest`]), and the operator voids it
	/// under the lock its round builder holds, so a round either took it
	/// first or never takes it. Each coin the operator gives back is live
	/// again. One a round took is answered `in_round`, its coins still given
	/// up there, and is completed as any other. A participation a restore
	/// kept withdrawn, served with no forfeit of its owner's
	/// ([`super::restore::STALE_PARTICIPATION_NOTE`]), is taken back the same
	/// way: the withdrawal signs nothing that spends a coin. A coin comes
	/// back as one of any participation the operator will not run does
	/// ([`Self::give_back`]): one under a forfeit the wallet signed for a
	/// round that could still confirm is held until that round is gone, and
	/// one another participation of the wallet's still holds stays given up
	/// to it.
	pub fn withdraw_participation(&self, pid: &str) -> Result<Value, Error> {
		let Some((_, body, _, _, state, _, _)) = self.store.participation(pid)? else {
			return Err(Error::Refused(format!("the wallet made no participation {}", pid)));
		};
		let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
		let restored = state == "withdrawn" && body["restored"] == json!(true);
		if state != "pending" && !restored {
			return Err(Error::Refused(format!("participation {} is {}: only one the operator holds pending is withdrawn", pid, state)));
		}
		let id = unhex32(pid).map_err(|e| Error::Store(e.to_string()))?;
		let digest = withdraw_digest(&self.genesis, &self.operator, &id);
		let mut sigs = vec![];
		let mut leaves = vec![];
		for i in body["inputs"].as_array().into_iter().flatten() {
			// A restored participation names its coins by id alone.
			let l = i["leaf_id"].as_str().or_else(|| i.as_str())
				.ok_or_else(|| Error::Store(format!("participation {} names a coin without its id", pid)))?;
			let row = self.store.coin(l)?.ok_or_else(|| Error::Store(format!("no coin {}", l)))?;
			sigs.push(hex(sign(&self.coin_key(&row.owner_nonce)?, &digest).as_ref()));
			leaves.push(l.to_string());
		}
		let st = match self.hand_over("withdraw_participation", &json!({"participation_id": pid, "signatures": sigs})) {
			Ok(st) => st,
			Err(Error::Server { code, message, .. }) if code == "in_round" => {
				return Ok(json!({"participation": pid, "state": "in_round", "note": message}));
			},
			Err(e) => return Err(e),
		};
		if st["state"] != "void" {
			return Err(Error::Refused(format!("the operator answers participation {} as {}, not void", pid, st["state"])));
		}
		// Each coin it gave up comes back as one of a participation the
		// operator will not run does ([`Self::release_given`]): live again
		// only with no forfeit of it the wallet signed for a round not gone,
		// and no other participation of the wallet's holding it; its mark of
		// a refused round goes with it.
		let gb = self.release_given(pid, &leaves, &st)?;
		self.store.all_or_nothing(|s| write_given_back(s, pid, "void", &gb))?;
		let GivenBack { live_again, held_for_swap, until_gone, held, kept_elsewhere, note, reason, .. } = gb;
		let mut out = Self::given_back_json(pid, "void", &note, reason, live_again, held_for_swap, &until_gone, &held);
		if !kept_elsewhere.is_empty() {
			out["kept_elsewhere"] = json!(kept_elsewhere);
		}
		Ok(out)
	}

	/// The participation that gave up or spent coin `c`, as its `spent_by`
	/// or its note names it (`participation <id>…`).
	pub(crate) fn participation_of(c: &super::store::CoinRow) -> Option<String> {
		let named = |s: &str| s.strip_prefix("participation ")
			.map(|r| r.split([':', ';', ' ']).next().unwrap_or("").to_string())
			.filter(|p| !p.is_empty());
		c.spent_by.as_deref().and_then(named).or_else(|| named(&c.note))
	}

	/// What the new leaves participation `pid` validated before it signed
	/// its forfeits hold of `asset` that pays anything once taken (the
	/// wallet's own plain leaves: not an order's, a channel's or a claim's,
	/// not a payment held for its preimage): 0 before then.
	pub(crate) fn news_value(&self, pid: &str, asset: AssetId) -> Result<u64, Error> {
		let Some(news) = self.store.participation_news(pid)? else { return Ok(0) };
		let news: Value = serde_json::from_str(&news).map_err(|e| Error::Store(e.to_string()))?;
		let mut value = 0u64;
		for n in news["leaves"].as_array().cloned().unwrap_or_default() {
			let Ok(record) = NewRecord::from_bytes(&unhex(n["record"].as_str().unwrap_or(""))?) else { continue };
			let plain = record.htlc().is_none() && record.order().is_none() && record.channel().is_none() && record.lapse().is_none();
			if plain && record.asset() == asset {
				value = value.saturating_add(record.value());
			}
		}
		Ok(value)
	}

	/// What the wallet's own rounds still owe it of `asset`, each with the
	/// coins it gave up that are held `forfeited` and what comes back of
	/// `asset`. Neither those coins nor what comes back pays anything yet.
	/// - A participation whose forfeits the wallet signed and whose new
	///   leaves it has not taken yet (the operator has not handed their
	///   preimage over: its round is not final there yet, or its answer is
	///   still to come): what its new leaves hold of `asset`, which a sync
	///   takes once the operator releases them.
	/// - A participation that went back to waiting for a round, whose coins
	///   are held under a forfeit signed for a held round that went
	///   unbroadcast, or a void or expired one whose coins the operator gave
	///   back while such a forfeit stands (D75, [`Self::give_back`], marked
	///   by `given_back_key`): the coins themselves, the wallet's again once
	///   that round can no longer confirm. A coin the operator keeps under a
	///   forfeit is not among them: no round returns it.
	///
	/// What comes back of one waiting for a round again is what it wants,
	/// its fee taken, as [`Self::news_value`] counts it ([`plain_wanted`]).
	/// A participation whose round the wallet refused
	/// ([`Self::in_refused_rounds`]) owes nothing: that round makes the
	/// wallet no coin.
	pub(crate) fn owed_by_own_rounds(&self, asset: AssetId) -> Result<Vec<(String, Vec<String>, u64)>, Error> {
		let mut out = vec![];
		for (pid, body, given, _, state, _, _) in self.store.participations_in(&["issued", "forfeiting", "pending", "void", "expired"])? {
			if self.round_refused(&pid, &state)?.is_some() {
				continue;
			}
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			let mut held = vec![];
			let mut value = 0u64;
			let given_back = matches!(state.as_str(), "void" | "expired");
			for l in given {
				// A void or expired participation's coin comes back only when the
				// operator gave it back (D75, marked): one it keeps under a forfeit
				// goes home by the claim, the refund or its exit, never a round.
				if given_back && self.store.meta(&given_back_key(&l))?.is_none() {
					continue;
				}
				if let Some(c) = self.store.coin(&l)?.filter(|c| c.state == "forfeited") {
					if c.asset == asset.to_string() {
						value = value.saturating_add(self.channel_worth(&c)?.unwrap_or(c.value));
					}
					held.push(l);
				}
			}
			if held.is_empty() {
				continue;
			}
			let back = match state.as_str() {
				"issued" | "forfeiting" => self.news_value(&pid, asset)?,
				"pending" => plain_wanted(&serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?, asset).unwrap_or(value),
				_ => value,
			};
			if back > 0 {
				out.push((pid, held, back));
			}
		}
		Ok(out)
	}

	/// The round the wallet refused for participation `pid`, in `state`,
	/// while it is still open before its forfeits ([`round_refused_key`]).
	pub(crate) fn round_refused(&self, pid: &str, state: &str) -> Result<Option<String>, Error> {
		if !matches!(state, "pending" | "issued") {
			return Ok(None);
		}
		self.store.meta(&round_refused_key(pid))
	}

	/// The coins given up in participations of the wallet's own whose round
	/// it refused in the forfeit step and has not completed since
	/// ([`Self::refused_round`]), by leaf id, each with that round: still
	/// given (or held under a forfeit signed for an earlier round of it that
	/// was dropped) while the wallet tries the step again at each sync, until
	/// the operator voids the participation or lets it expire and gives them
	/// back. No round brings them back as new coins, so no spend counts
	/// them as arriving ([`Self::round_first`], [`Self::owed_by_own_rounds`]),
	/// and `settle_first` leaves them, saying why.
	pub(crate) fn in_refused_rounds(&self) -> Result<BTreeMap<String, String>, Error> {
		let mut out = BTreeMap::new();
		for (pid, _, given, _, state, _, _) in self.store.participations_in(&["pending", "issued"])? {
			let Some(round) = self.round_refused(&pid, &state)? else { continue };
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			for l in given {
				if self.store.coin(&l)?.is_some_and(|c| matches!(c.state.as_str(), "given" | "forfeited")) {
					out.insert(l, round.clone());
				}
			}
		}
		Ok(out)
	}

	/// Whether participation `body` is a refresh: not a take, a distribution
	/// or an offboard, its every output a leaf. Only a refresh is taken back
	/// for the owner of its coins ([`Self::withdraw_refreshes`],
	/// [`Self::withdraw_waited`]).
	pub(crate) fn is_refresh(body: &Value) -> bool {
		!Self::is_take(body) && body.get("claims").is_none()
			&& body["outputs"].as_array().is_some_and(|o| !o.is_empty() && o.iter().all(|o| o.get("leaf").is_some()))
	}

	/// Each coin given up in a refresh the store holds pending, by its leaf
	/// id: that refresh's id.
	pub(crate) fn refresh_waiting_coins(&self) -> Result<std::collections::BTreeMap<String, String>, Error> {
		let mut out = std::collections::BTreeMap::new();
		for (pid, body, given, _, state, _, _) in self.store.participations_in(&["pending"])? {
			if state != "pending" {
				continue;
			}
			let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
			if !Self::is_refresh(&body) {
				continue;
			}
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			for l in given {
				out.insert(l, pid.clone());
			}
		}
		Ok(out)
	}

	/// Keeps `coins`, given up just now by `settle_first`, among the coins a
	/// person asked to settle: a refresh that gives one of them up is never
	/// taken back for a payment or a trade ([`Self::pending_refreshes_of`]),
	/// so a spend that falls short meanwhile cannot undo a settle asked for.
	/// Only coins still given up in a refresh are kept.
	pub(crate) fn keep_settling(&self, coins: &[String]) -> Result<(), Error> {
		let mut keep = std::collections::BTreeSet::new();
		for l in self.settle_asked()?.into_iter().chain(coins.iter().cloned()) {
			if self.store.coin(&l)?.is_some_and(|c| c.state == "given") {
				keep.insert(l);
			}
		}
		self.store.set_meta(SETTLE_ASKED, &serde_json::to_string(&keep).expect("a set"))
	}

	/// The coins a person asked to settle that a refresh still gives up.
	pub(crate) fn settle_asked(&self) -> Result<std::collections::BTreeSet<String>, Error> {
		Ok(self.store.meta(SETTLE_ASKED)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default())
	}

	/// The wallet's refreshes the store holds pending that give up a coin of
	/// `asset`, oldest first: each one's id and the coins it gives up. None
	/// that gives up a coin a person asked to settle ([`Self::keep_settling`]):
	/// a spend never takes such a refresh back.
	fn pending_refreshes_of(&self, asset: AssetId) -> Result<Vec<(String, Vec<String>)>, Error> {
		let asked = self.settle_asked()?;
		let swap_held = self.accepted_swap_coins()?;
		let mut out = vec![];
		for (pid, body, given, _, state, _, _) in self.store.participations_in(&["pending"])? {
			if state != "pending" {
				continue;
			}
			let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
			if !Self::is_refresh(&body) {
				continue;
			}
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			if given.iter().any(|l| asked.contains(l) || swap_held.contains_key(l)) {
				continue;
			}
			let mut of_asset = false;
			for l in &given {
				of_asset |= self.store.coin(l)?.is_some_and(|c| c.asset == asset.to_string());
			}
			if of_asset {
				out.push((pid, given));
			}
		}
		Ok(out)
	}

	/// Total value of coins in pending refreshes of `asset` (which
	/// [`Self::free_refreshes`] may take back) whose leaves allow a
	/// checkpoint exit.
	pub(crate) fn exit_capable_pending_refresh_value(&self, asset: AssetId) -> Result<u64, Error> {
		let mut sum = 0u64;
		for (_, given) in self.pending_refreshes_of(asset)? {
			for l in given {
				if let Some(c) = self.store.coin(&l)?.filter(|c| c.asset == asset.to_string()) {
					if Self::record_of(&c).ok().and_then(|r| r.terms().ok()).is_none_or(|t| t.exit_allowed()) {
						sum = sum.saturating_add(c.value);
					}
				}
			}
		}
		Ok(sum)
	}

	/// Takes back every refresh of the wallet's in `asset` that the operator
	/// still holds pending (not a take, a distribution or an offboard), so a
	/// payment or a trade the live coins of `asset` cannot cover can use the
	/// coins it gave up. Answers what it took back; nothing when the operator
	/// takes no withdrawal, or while a quote runs.
	pub(crate) fn withdraw_refreshes(&self, asset: AssetId) -> Result<Vec<Value>, Error> {
		if self.quoting.load(std::sync::atomic::Ordering::Relaxed) || !Self::operator_withdraws(&self.server_info()?) {
			return Ok(vec![]);
		}
		let mut out = vec![];
		for (pid, _) in self.pending_refreshes_of(asset)? {
			match self.withdraw_participation(&pid) {
				Ok(v) => out.push(v),
				Err(e @ Error::Unreachable(_)) => return Err(e),
				Err(e) => out.push(json!({"participation": pid, "error": e.to_string()})),
			}
		}
		Ok(out)
	}

	/// What a payment or a trade the live coins of `asset` fall short for
	/// does first: it takes back every refresh of `asset` that waits
	/// ([`Self::withdraw_refreshes`]), answering whether any came back. While
	/// a quote runs it takes nothing back, and counts instead the coins of
	/// each such refresh the operator answers pending at its first attempt,
	/// which it always lets the wallet take back (a re-run only once its
	/// earlier round can never return, which its status does not say, so a
	/// quote does not count one), so the quote prices what the
	/// trade itself would pay with ([`Self::spendable_coins`]); the quote
	/// says which ([`Self::quoted`]).
	pub(crate) fn free_refreshes(&self, asset: AssetId) -> Result<bool, Error> {
		if !self.quoting.load(std::sync::atomic::Ordering::Relaxed) {
			return Ok(self.withdraw_refreshes(asset)?.iter().any(|v| v["state"] == "void"));
		}
		if !Self::operator_withdraws(&self.server_info()?) {
			return Ok(false);
		}
		let mut counted = false;
		for (pid, given) in self.pending_refreshes_of(asset)? {
			if self.quote_frees.borrow().iter().any(|(p, _)| *p == pid) {
				counted = true;
				continue;
			}
			let st = match self.server.post("participation_status", &json!({"participation_id": pid})) {
				Ok(st) => st,
				Err(e @ Error::Unreachable(_)) => return Err(e),
				Err(_) => continue,
			};
			if st["state"] == "pending" && st["attempt"].as_u64().unwrap_or(0) == 0 {
				self.quote_frees.borrow_mut().push((pid, given));
				counted = true;
			}
		}
		Ok(counted)
	}

	/// The coins of `asset` given up in refreshes the quote under way counts
	/// as the trade's to pay with ([`Self::free_refreshes`]); none outside a
	/// quote.
	pub(crate) fn counted_given(&self, asset: AssetId) -> Result<Vec<super::store::CoinRow>, Error> {
		if !self.quoting.load(std::sync::atomic::Ordering::Relaxed) {
			return Ok(vec![]);
		}
		let mut out = vec![];
		for (_, given) in self.quote_frees.borrow().iter() {
			for l in given {
				if let Some(c) = self.store.coin(l)?.filter(|c| c.state == "given" && c.asset == asset.to_string()) {
					out.push(c);
				}
			}
		}
		Ok(out)
	}

	/// Marks a quote under way until the guard is dropped: a quote takes back
	/// no refresh ([`Self::withdraw_refreshes`]); it counts the coins the
	/// trade would take back ([`Self::free_refreshes`]).
	pub(crate) fn quoting(&self) -> Quoting {
		let was = self.quoting.swap(true, std::sync::atomic::Ordering::Relaxed);
		if !was {
			self.quote_frees.borrow_mut().clear();
		}
		Quoting { flag: self.quoting.clone(), was }
	}

	/// A quote's answer `q`, saying which refreshes that wait the trade would
	/// take back first to pay with their coins (`takes_back`, each its
	/// participation and coins), when it counted any
	/// ([`Self::free_refreshes`]). The quote itself took nothing back.
	pub(crate) fn quoted(&self, q: Result<Value, Error>) -> Result<Value, Error> {
		let mut q = q?;
		let frees = self.quote_frees.borrow();
		if !frees.is_empty() && q.is_object() {
			q["takes_back"] = json!(frees.iter().map(|(p, g)| json!({"participation": p, "coins": g})).collect::<Vec<_>>());
			q["takes_back_note"] = json!("coins given up in a refresh that waits for a round count as the wallet's to pay with: the \
				trade takes that refresh back first, and is refused, the coins still given up, if a round has taken it meanwhile");
		}
		Ok(q)
	}

	/// [`Self::free_refreshes`] when the live coins of `asset` the wallet
	/// can pay with hold less than `need`: whether any came back (or, while
	/// a quote runs, were counted).
	pub(crate) fn free_when_short(&self, asset: AssetId, need: u64) -> Result<bool, Error> {
		let have: u64 = self.spendable_coins(asset)?.iter().map(|i| i.coin.value).sum();
		if have >= need {
			return Ok(false);
		}
		self.free_refreshes(asset)
	}

	/// Posts the participation `pid` of `body`, a take's to `take_order`.
	pub(crate) fn submit_participation_body(&mut self, pid: &str, body: &Value, given: &[String]) -> Result<Value, Error> {
		self.submit(pid, body, given)
	}

	fn submit(&mut self, pid: &str, body: &Value, given: &[String]) -> Result<Value, Error> {
		// The participation carries the wallet's signatures, made now or
		// kept from a post the operator never answered: a hand-over
		// ([`Self::hand_over`]), after the `info` read below. Without a
		// current witness it stands, and `sync` posts it again.
		let call = if Self::is_take(body) {
			"take_order"
		} else if body.get("claims").is_some() {
			"distribute"
		} else {
			"submit_participation"
		};
		// The forfeit window and whether rounds are held for forfeits, so
		// that the wallet keeps in touch until its round is built.
		let info = self.server_info().ok();
		if let Some(info) = &info {
			self.remember_fills(info)?;
		}
		// The wallet hands over its forfeits against the served round before
		// it is broadcast, and says so to an operator that reads it (one
		// that builds batches without a sweep refuses a participation that
		// does not). An older operator refuses fields it does not know, so it
		// is told only when it asks. Not part of the participation's id.
		//
		// It also names the leaf record formats it reads to an operator that
		// asks (`info.participations.record_formats`), which then puts its
		// new leaves only into batches whose records it reads: a wallet that
		// names none is never given a slot of an accumulator batch without a
		// sweep. Not part of the participation's id either.
		//
		// And, to an operator that reads it (`info.participations.arriving`),
		// which coins it gives up are payments arriving
		// ([`super::places`]): those another paid it, never its own change
		// ([`Wallet::arriving_names`]). An operator runs a refresh with a name
		// its records bear out ahead of the others, and the coins so named
		// past its in-flight cap within the asset's lane; a name they do not
		// bear out is judged as any coin, and takes nothing from the others.
		let told;
		let reads = |key: &str| info.as_ref().is_some_and(|i| i["participations"][key].as_bool() == Some(true));
		let arriving: Vec<String> = if reads("arriving") && call == "submit_participation" && self.own_instant_limit()?.is_some() {
			self.arriving_names(&self.places()?, given)
		} else {
			vec![]
		};
		let body = match (reads("forfeits_before_broadcast"), reads("record_formats")) {
			(before, formats) if (before || formats || !arriving.is_empty()) && call != "take_order" && body.is_object() => {
				let mut b = body.clone();
				if before {
					b["forfeits_before_broadcast"] = json!(true);
				}
				if formats && call == "submit_participation" {
					b["record_formats"] = json!(arca_covenant::RECORD_FORMATS);
				}
				if !arriving.is_empty() {
					b["arriving"] = json!(arriving);
				}
				told = b;
				&told
			},
			_ => body,
		};
		match self.hand_over(call, body) {
			Ok(a) => {
				self.store.set_participation(pid, a["state"].as_str().unwrap_or("pending"), None, None)?;
				Ok(a)
			},
			Err(e @ Error::Server { .. }) => {
				let swap_held = self.accepted_swap_coins()?;
				self.store.atomically(|s| {
					for l in given {
						if let Some(sid) = swap_held.get(l) {
							s.set_coin_state(l, "offered", &format!("swap {}", sid))?;
						} else {
							s.set_coin_state(l, "live", "")?;
						}
					}
					s.set_participation(pid, "refused", None, None)?;
					s.refused(&format!("participation {}", pid), &e.to_string())
				})?;
				if let Error::Server { code, message, .. } = &e
					&& matches!(code.as_str(), "double_spend" | "not_live" | "in_use")
					&& let Some(l) = super::pay::leaf_named(message).filter(|l| given.contains(l))
					&& (code != "in_use" || !self.given_in_open_participation(&l)?)
				{
					self.caught_up_after_spent(&l)?;
				}
				Err(e)
			},
			Err(e) => Err(e),
		}
	}

	/// Whether coin `leaf` is given up in a participation of this store's
	/// own that is still unfinished (including a submission whose reply was
	/// lost, or a withdrawal waiting on its exit): the operator's `in_use`
	/// for it then names this store's own participation, not another device's.
	fn given_in_open_participation(&self, leaf: &str) -> Result<bool, Error> {
		// The same terminal states as `progress_participations`.
		for (_, _, given, ..) in self.store.participations_not_in(&["released", "void", "expired", "refused", "lost"])? {
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			if given.iter().any(|g| g == leaf) {
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// Hands over the forfeits of each of the wallet's participations whose
	/// round the operator holds for them, and does nothing else. A round
	/// built without a sweep (or one that fills on-chain orders) goes out only
	/// once every participation in it that gives up a coin has handed over
	/// its forfeits, and is dropped, the participation voided, when one has
	/// not within the operator's window (`info.fills.forfeit_window_seconds`,
	/// ten minutes by default). This asks the status of each participation
	/// still open, and signs only for one the status serves an unbroadcast
	/// round for, once per round: a program whose `sync` runs long, or comes
	/// less often than the window, runs this (`hand_over_forfeits`) on a short
	/// timer of its own, and `sync` runs it first, before anything slower.
	pub(crate) fn progress_held(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		for (pid, body, given, wanted, state, _, _) in self.store.participations_in(&["pending", "issued", "forfeiting"])? {
			if !matches!(state.as_str(), "pending" | "issued" | "forfeiting") {
				continue;
			}
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
			// Only a participation that gives up a coin, or a take, has
			// forfeits to hand over; one with a coin on its way home on the
			// chain hands over no more.
			if given.is_empty() && !Self::is_take(&body) {
				continue;
			}
			if given.iter().any(|l| self.store.coin(l).ok().flatten().is_some_and(|c| c.state == "exiting")) {
				continue;
			}
			match self.slice_item(&pid) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				super::slice::Item::Stop => break,
			}
			let st = match self.server.post("participation_status", &json!({"participation_id": pid})) {
				Ok(st) => st,
				Err(e @ Error::Unreachable(_)) => return Err(e),
				Err(e) => {
					out.push(json!({"participation": pid, "state": state, "error": e.to_string()}));
					continue;
				},
			};
			if st["state"] != "issued" || !st["round"]["tx"].is_string() {
				self.statuses_read.borrow_mut().insert(pid.clone(), st);
				continue;
			}
			if self.handed_held(&pid, &st)? {
				out.push(Self::handed_note(&pid, &st));
				continue;
			}
			let wanted: Value = serde_json::from_str(&wanted).map_err(|e| Error::Store(e.to_string()))?;
			match self.complete(&pid, &st, &given, &wanted, &body) {
				Ok(v) => out.push(v),
				Err(e @ Error::Unreachable(_)) => return Err(e),
				Err(e) => out.push(self.refused_round(&pid, &st, &given, e)?),
			}
		}
		Ok(out)
	}

	/// The forfeits of every round the operator holds for them, handed over
	/// ([`Self::progress_held`]) once a witness of the operator's signer's
	/// record has succeeded, and nothing else: no re-check of the coins
	/// against the chain, which a forfeit of a coin already given up does not
	/// need. The command `hand_over_forfeits`.
	pub fn hand_over_forfeits(&mut self) -> Result<Value, Error> {
		self.witnessed_now()?;
		Ok(json!({"held": self.progress_held()?}))
	}

	/// Whether the server already holds the wallet's forfeits of `pid` for
	/// the unbroadcast round its status `st` serves: they were accepted for
	/// that round's txid, so nothing is signed or sent for it again until
	/// the round goes out (or is dropped, and the participation runs in
	/// another round).
	fn handed_held(&self, pid: &str, st: &Value) -> Result<bool, Error> {
		if !st["round"]["tx"].is_string() {
			return Ok(false);
		}
		let Some(news) = self.store.participation_news(pid)? else { return Ok(false) };
		let news: Value = serde_json::from_str(&news).map_err(|e| Error::Store(e.to_string()))?;
		Ok(news["handed_held"].as_str().is_some_and(|r| Some(r) == st["round"]["txid"].as_str()))
	}

	fn handed_note(pid: &str, st: &Value) -> Value {
		json!({"participation": pid, "state": "forfeiting", "round": st["round"]["txid"],
			"note": "the forfeits are in before the round is broadcast: the round goes out once every participation in it has handed \
			over its own, and the preimage comes once it is final"})
	}

	/// Moves every participation on as far as it can go now: submits one the
	/// server never answered, completes one whose round is final, and gives
	/// back the coins of one the server will not run (`void`, or `expired`
	/// after its forfeit day), except a coin under a forfeit the wallet
	/// signed that could still be claimed. One participation the server does
	/// not answer for stops no other.
	pub(crate) fn progress_participations(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		// A participation completed with its releases not yet taken (the
		// server was not reached, or its round not final there yet): only
		// those whose news holds releases not sent are read, not every
		// participation a wallet ever completed.
		for pid in self.store.released_with_releases_unsent()? {
			match self.slice_item(&format!("releases {}", pid)) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				super::slice::Item::Stop => break,
			}
			if let Some(r) = self.send_releases(&pid)? {
				out.push(json!({"participation": pid, "state": "released", "released": r}));
			}
		}
		const UNDONE: [&str; 5] = ["released", "void", "expired", "refused", "lost"];
		// Participations a restore found in their forfeit step, on the
		// wallet's own forfeits, whose new leaves it has not recorded yet: the
		// restore's own pass rebuilds them from the published tree and
		// completes those the operator released ([`Self::restore_participations`]),
		// once for all of them; one it cannot rebuild now stops no other.
		// Their forfeit step is not run again.
		let mut rebuilt = BTreeSet::new();
		for (pid, body, _, _, state, _, _) in self.store.participations_not_in(&UNDONE)? {
			if state == "forfeiting" && serde_json::from_str::<Value>(&body).is_ok_and(|b| b["restored"] == json!(true))
				&& self.store.participation_news(&pid)?.is_none()
			{
				rebuilt.insert(pid);
			}
		}
		if !rebuilt.is_empty() {
			let (mut restored, mut not_recovered) = (vec![], vec![]);
			let now = self.now()?;
			let notes = self.restore_participations(&mut BTreeMap::new(), now, &mut restored, &mut not_recovered)?;
			out.push(json!({"participations": rebuilt, "state": "forfeiting", "restored": notes, "not_recovered": not_recovered}));
		}
		for (pid, body, given, wanted, state, _, _) in self.store.participations_not_in(&UNDONE)? {
			match self.slice_item(&pid) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				super::slice::Item::Stop => break,
			}
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			if state == "released" {
				continue;
			}
			if matches!(state.as_str(), "void" | "expired" | "refused" | "lost") {
				continue;
			}
			if state == "submitting" {
				let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
				match self.submit(&pid, &body, &given) {
					Ok(a) => out.push(json!({"participation": pid, "state": a["state"]})),
					Err(e) => out.push(json!({"participation": pid, "error": e.to_string()})),
				}
				continue;
			}
			let read = self.statuses_read.borrow_mut().remove(&pid);
			let st = match read.map_or_else(|| self.server.post("participation_status", &json!({"participation_id": pid})), Ok) {
				Ok(st) => st,
				Err(e) => {
					out.push(json!({"participation": pid, "state": state, "error": e.to_string()}));
					continue;
				},
			};
			match st["state"].as_str().unwrap_or("") {
				// The server will not run it, or its forfeit day passed.
				s @ ("void" | "expired") => out.push(self.give_back(&pid, &given, s, &st)?),
				// One a restore kept withdrawn: completed once the chain alone
				// shows it ran (its new leaves held from a final round, or
				// rebuilt from its published tree; its offboards unlocked),
				// signing nothing, so a coin it gave up is not counted beside
				// the leaf it made; else left as it is.
				_ if state == "withdrawn" && serde_json::from_str::<Value>(&body).is_ok_and(|b| b["restored"] == json!(true)) => {
					let given_json = serde_json::to_string(&given).map_err(|e| Error::Store(e.to_string()))?;
					out.push(match self.settle_withdrawn(&pid, &body, &given_json, &wanted, &st) {
						Ok(Some(v)) => v,
						Ok(None) => json!({"participation": pid, "state": "withdrawn", "served": st["state"],
							"note": super::restore::STALE_PARTICIPATION_NOTE}),
						Err(e @ Error::Store(_)) => return Err(e),
						Err(e) => json!({"participation": pid, "state": "withdrawn", "served": st["state"], "error": e.to_string()}),
					});
				},
				_ if state == "withdrawn" => out.push(json!({"participation": pid, "state": "withdrawn",
					"note": "the wallet is taking a coin of it on-chain, and signs nothing for it"})),
				// A refresh of received coins that has waited too long for the
				// operator's funds or cap is taken back, its coins free to pay.
				"pending" => match self.withdraw_waited(&pid, &st) {
					Ok(Some(v)) => out.push(v),
					// Why the operator holds it back, in its words, when it says.
					Ok(None) => out.push(json!({"participation": pid, "state": "pending",
						"note": st["waiting"].as_str().map_or_else(|| "waiting for a round".to_string(), str::to_string)})),
					Err(e) => out.push(json!({"participation": pid, "state": "pending", "error": e.to_string()})),
				},
				// A coin of it on its way home on the chain: its forfeits are
				// not handed over again (the server would refuse them, the coin
				// being on the chain). Once the operator releases the
				// participation, which it does once it holds them whole or
				// claims one, the wallet takes the published preimage.
				"issued" if given.iter().any(|l| self.store.coin(l).ok().flatten().is_some_and(|c| c.state == "exiting")) => {
					out.push(json!({"participation": pid, "state": "issued", "note": "a coin of it is on its way home on the chain: the \
						wallet hands its forfeits over no more, and takes the new leaves once the operator releases the participation"}));
				},
				"issued" | "released" => {
					// Released by the server once it held the forfeits the wallet
					// handed over before: nothing is signed for it again.
					if st["state"] == "released" {
						match self.take_released(&pid, &st, &given) {
							Ok(Some(v)) => {
								out.push(v);
								continue;
							},
							Ok(None) => {},
							Err(e) => {
								self.store.refused(&format!("participation {}", pid), &e.to_string())?;
								out.push(json!({"participation": pid, "state": st["state"], "refused": e.to_string()}));
								continue;
							},
						}
					}
					// Rebuilt by the restore's pass above in this sync, and not
					// released: its forfeit step is not run again in the same sync.
					if rebuilt.contains(&pid) {
						out.push(json!({"participation": pid, "state": "forfeiting", "note": "a restore found it in its forfeit step; rebuilt \
							from the published tree in this sync"}));
						continue;
					}
					if self.handed_held(&pid, &st)? {
						out.push(Self::handed_note(&pid, &st));
						continue;
					}
					let wanted: Value = serde_json::from_str(&wanted).map_err(|e| Error::Store(e.to_string()))?;
					let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
					match self.complete(&pid, &st, &given, &wanted, &body) {
						Ok(v) => out.push(v),
						Err(e) => out.push(self.refused_round(&pid, &st, &given, e)?),
					}
				},
				other => out.push(json!({"participation": pid, "state": other})),
			}
		}
		Ok(out)
	}

	/// The server will not run participation `pid` (`why` is `void` or
	/// `expired`), and `st` is its status: each coin it gave up that the
	/// operator gave back (`returned`) is live again, unless the wallet
	/// signed a forfeit of it for a round that is not gone (D75: no input of
	/// that round spent by a final transaction of another), as a take signs
	/// its forfeits before its round is broadcast: such a forfeit could still
	/// be claimed, and the round still confirm, whatever the operator says, so
	/// the coin is held `forfeited` until the round is gone, and is live again
	/// then ([`Self::watch_forfeits`]). Any other is held
	/// under a forfeit the wallet signed: one for a round that is not gone,
	/// which the operator could still claim, or one the operator published,
	/// or handed to the node, for a round that is lost, which may
	/// still confirm (the status's `void_reason` says so). The coin stays
	/// given up, `forfeited`: the wallet follows its forfeit on the chain
	/// ([`Self::watch_forfeits`]) and refunds it once its delay has run, and
	/// a coin whose forfeit is for a lost round and is not
	/// on the chain is taken on the chain at once, by its exit, whichever of
	/// the two confirms first. An operator that does not say which coins it
	/// gave back is taken to give back every coin with no forfeit open.
	fn give_back(&mut self, pid: &str, given: &[String], why: &str, st: &Value) -> Result<Value, Error> {
		let gb = self.release_given(pid, given, st)?;
		self.store.atomically(|s| write_given_back(s, pid, why, &gb))?;
		let GivenBack { live_again, held_for_swap, until_gone, held, kept_elsewhere, note, reason, .. } = gb;
		let mut out_held = vec![];
		for (l, open) in &held {
			let mut h = json!({"leaf_id": l, "forfeit_for_round": open.iter().map(|f| f.round.clone()).collect::<Vec<_>>()});
			// A forfeit for a lost round, not on the chain:
			// the coin goes on the chain at once by its exit.
			let mut exit = !open.is_empty();
			for f in open {
				let row = self.store.coin(l)?.ok_or_else(|| Error::Store(format!("no coin {}", l)))?;
				let on_chain = self.chain.locate(std::slice::from_ref(&self.forfeit_of(&row, f)?.output().txout()))?[0].is_some();
				exit &= !on_chain && self.round_gone(f)?;
			}
			if exit {
				h["exit"] = self.exit(l, None).unwrap_or_else(|e| json!({"error": e.to_string(),
					"note": "exit the coin, naming an asset the wallet holds on the chain for the fees (--fee-asset)"}));
			}
			out_held.push(h);
		}
		let mut out = Self::given_back_json(pid, why, &note, reason, live_again, held_for_swap, &until_gone, &held);
		out["held"] = json!(out_held);
		if !kept_elsewhere.is_empty() {
			out["kept_elsewhere"] = json!(kept_elsewhere);
		}
		Ok(out)
	}

	/// What [`Self::give_back`] and [`Self::withdraw_participation`] say of
	/// the coins of participation `pid` the operator will not run, its coins
	/// as [`Self::release_given`] left them.
	#[allow(clippy::too_many_arguments)]
	fn given_back_json(pid: &str, why: &str, note: &str, reason: Option<String>, live_again: Vec<String>, held_for_swap: Vec<String>,
		until_gone: &[(String, Vec<ForfeitRow>)], held: &[(String, Vec<ForfeitRow>)]) -> Value
	{
		let until: Vec<Value> = until_gone.iter().map(|(l, standing)| json!({"leaf_id": l,
			"forfeit_for_round": standing.iter().map(|f| f.round.clone()).collect::<Vec<_>>(),
			"note": "given back by the operator; held until the round its forfeit was signed for is gone"})).collect();
		let mut out = json!({"participation": pid, "state": why, "live_again": live_again,
			"held": held.iter().map(|(l, open)| json!({"leaf_id": l, "forfeit_for_round": open.iter().map(|f| f.round.clone())
				.collect::<Vec<_>>()})).collect::<Vec<_>>(),
			"held_until_gone": until,
			"note": if held.is_empty() {
				if !held_for_swap.is_empty() && live_again.is_empty() {
					format!("{}; its coins stay held for their swap acceptance", note)
				} else {
					format!("{}; its coins are live again", note)
				}
			} else {
				format!("{}; a coin under a forfeit that may still be claimed or confirm stays given up: its forfeit is followed on \
				the chain and refunded once its delay has run, and one whose forfeit is not on the chain is exited", note)
			}});
		if !held_for_swap.is_empty() {
			out["held_for_swap"] = json!(held_for_swap);
		}
		if let Some(r) = reason {
			out["void_reason"] = json!(r);
		}
		out
	}

	/// How each coin of `given` stands once the operator will not run
	/// participation `pid` (`st` its status), as [`Self::give_back`] says:
	/// live again (or held for its swap) when the operator gave it back and
	/// no forfeit of it is open; held `forfeited` until the round of a
	/// forfeit of it the wallet signed is gone, should the operator have
	/// given it back while that round could still confirm; held under its
	/// forfeit when the operator keeps it. A coin another participation of
	/// the wallet's still holds open is left given up to that one
	/// (`kept_elsewhere`): this one's end does not make it live. Nothing is
	/// written: [`write_given_back`] writes it.
	fn release_given(&self, pid: &str, given: &[String], st: &Value) -> Result<GivenBack, Error> {
		let reason = st["void_reason"].as_str().map(str::to_string);
		let mut back = vec![];
		let mut held = vec![];
		// Given back, but under a forfeit for a round not gone.
		let mut until_gone: Vec<(String, Vec<ForfeitRow>)> = vec![];
		// The coins every other participation still open holds.
		let mut open_elsewhere: BTreeSet<String> = BTreeSet::new();
		for (other, _, others, _, _, _, _) in self.store.participations_not_in(&["released", "void", "expired", "refused", "lost"])? {
			if other != pid {
				open_elsewhere.extend(serde_json::from_str::<Vec<String>>(&others).unwrap_or_default());
			}
		}
		let mut kept_elsewhere = vec![];
		for l in given {
			let Some(c) = self.store.coin(l)? else { continue };
			if !matches!(c.state.as_str(), "given" | "forfeited") {
				continue;
			}
			if open_elsewhere.contains(l) {
				kept_elsewhere.push(l.clone());
				continue;
			}
			let followed: Vec<ForfeitRow> = self.store.forfeits_of(l)?.into_iter().filter(|f| FOLLOWED.contains(&f.state.as_str())).collect();
			let returned = st["inputs"].as_array().and_then(|a| a.iter().find(|i| i["leaf_id"].as_str() == Some(l.as_str())))
				.and_then(|i| i["returned"].as_bool());
			// A forfeit the wallet found void (never published, its round
			// gone) is followed again for a coin the operator keeps given up:
			// the operator holds it whole, and it may still confirm.
			let mut open = followed.clone();
			if returned == Some(false) {
				for f in self.store.forfeits_of(l)? {
					if f.state == "void" && self.round_gone(&f)? {
						open.push(f);
					}
				}
			}
			if returned.unwrap_or(followed.is_empty()) {
				let mut standing = vec![];
				for f in &followed {
					if !self.round_gone(f)? {
						standing.push(f.clone());
					}
				}
				if standing.is_empty() {
					back.push(l.clone());
				} else {
					until_gone.push((l.clone(), standing));
				}
			} else {
				held.push((l.clone(), open));
			}
		}
		let note = match &reason {
			Some(r) => format!("the server will not run participation {}: {}", pid, r),
			None => format!("the server will not run participation {}", pid),
		};
		let swap_held = self.accepted_swap_coins()?;
		let mut live_again = vec![];
		let mut held_for_swap = vec![];
		let mut swaps = BTreeMap::new();
		for l in &back {
			match swap_held.get(l) {
				Some(sid) => {
					held_for_swap.push(l.clone());
					swaps.insert(l.clone(), sid.clone());
				},
				None => live_again.push(l.clone()),
			}
		}
		Ok(GivenBack { live_again, held_for_swap, swaps, until_gone, held, kept_elsewhere, note, reason })
	}

	/// The forfeit swap of an issued participation, once its round is final.
	///
	/// Nothing is signed until the status shows exactly the leaves the wallet
	/// asked for, in the order it asked for them, each rebuilt from the
	/// published tree and validated against the round, every one under the
	/// participation's one unlock hash, and the coins given up are exactly
	/// the participation's. Each coin's forfeit and release is then built
	/// against the new leaf of the coin's own asset.
	fn complete(&mut self, pid: &str, st: &Value, given: &[String], wanted: &Value, body: &Value) -> Result<Value, Error> {
		if st["participation_id"].as_str() != Some(pid) {
			return Err(Error::Refused(format!("the server answers for participation {}, not {}", st["participation_id"], pid)));
		}
		let round_txid = Txid::from_str(st["round"]["txid"].as_str().unwrap_or("")).map_err(|e| Error::Parse(e.to_string()))?;
		let take = Self::is_take(body);
		// A round held for its forfeits (one that fills on-chain orders, or
		// holds a batch without a sweep) is broadcast only once every
		// participation in it has handed over its forfeits: until then its
		// status serves the transaction without its witnesses, its txid the
		// round's, which the wallet checks and validates its new leaves
		// against. A forfeit names the round's connector asset, which only
		// that transaction issues: signed for a round that never confirms, it
		// spends nothing, and a claim of it on the chain reveals the preimage
		// of the new leaves it was given up for.
		let unbroadcast = match st["round"]["tx"].as_str() {
			Some(t) if take || !given.is_empty() => {
				let tx: Transaction = elements::encode::deserialize(&unhex(t)?).map_err(|e| Error::Parse(format!("the round: {}", e)))?;
				if tx.txid() != round_txid {
					return Err(Error::Refused(format!("the server serves a transaction {} for round {}", tx.txid(), round_txid)));
				}
				Some(tx)
			},
			_ => None,
		};
		let now = self.now()?;
		let (round, as_of, finality) = match unbroadcast {
			Some(tx) => (tx, now, None),
			None => {
				let finality = self.chain.finality(&round_txid)?;
				if !finality.is_final() {
					return Ok(json!({"participation": pid, "state": "issued", "round": round_txid.to_string(),
						"note": format!("the round is {}; the wallet signs nothing for it before it is final", finality.word())}));
				}
				let round = self.chain.transaction(&round_txid)?
					.ok_or_else(|| Error::Node(format!("the node does not have round {}", round_txid)))?;
				let as_of = self.final_as_of(&finality, now)?;
				(round, as_of, Some(finality))
			},
		};
		// A take signs for no round that does not fill its order as it asked.
		if take {
			self.check_take_round(body, st, &round)?;
		}
		let info = self.server_info()?;
		self.remember_fills(&info)?;
		// The one participation whose new leaf is `htlc-1`: a payment the
		// wallet receives over Lightning, whose participation id its hash
		// gives. Every other new leaf is the template the wallet asked for.
		let mut receive = None;
		for hash in self.receives()?.keys() {
			let h = unhex32(hash)?;
			if hex(&super::lightning::receive_participation_id(&h)) == pid {
				receive = Some(h);
			}
		}
		let mut needs_fee_coin: Vec<String> = vec![];
		let unlock_hash = unhex32(st["unlock_hash"].as_str().unwrap_or(""))
			.map_err(|_| Error::Refused("the status names no unlock hash for the participation".into()))?;
		// The coins given up: exactly the participation's, each once.
		let inputs = st["inputs"].as_array().cloned().unwrap_or_default();
		if inputs.len() != given.len() || given.iter().any(|l| inputs.iter().filter(|i| i["leaf_id"].as_str() == Some(l.as_str())).count() != 1) {
			return Err(Error::Refused(format!("the status names {} coin(s) given up; the participation gives up exactly {}",
				inputs.len(), given.len())));
		}
		// Each new leaf, rebuilt from the published tree and validated
		// against the round before anything is signed for it: the leaves the
		// wallet asked for, all of them, in order, and nothing else.
		let mut news: Vec<(NewValid, NewRecord, [u8; 32])> = vec![];
		// Which of them are a distribution's claims, under keys the wallet
		// does not hold: it signs no authorisation for them and keeps none.
		let mut claim_leaf: Vec<bool> = vec![];
		let wanted = wanted.as_array().cloned().unwrap_or_default();
		let outputs = st["outputs"].as_array().cloned().unwrap_or_default();
		if outputs.len() != wanted.len() {
			return Err(Error::Refused(format!("the status shows {} new leaf/leaves and the wallet asked for {}: it signs nothing \
				until every leaf it asked for is shown and checked", outputs.len(), wanted.len())));
		}
		// Each offboard, found in the round where the status says, paying its
		// destination exactly under the participation's unlock hash.
		let mut offboards: Vec<(OffboardPolicy, u32)> = vec![];
		// Each batch's published tree, read, witnessed and rebuilt once for
		// every new leaf it holds: a refresh of many coins has all its new
		// leaves in one batch, and the tree is the whole batch's. In a call of
		// `sync`, once for every participation in the round too
		// ([`Self::batch_read`]).
		let mut batches: std::collections::HashMap<String, std::sync::Arc<Batch>> = std::collections::HashMap::new();
		// The batch outputs they were read at, as the status names them.
		let mut vouts: Vec<Value> = vec![];
		// Whether the wallet itself holds a forfeit it signed, for this
		// round, of every coin it gives up (as after a forfeit step that
		// completed before, or a restore that found its own signed
		// forfeits): taking the new leaves then gives up nothing more, and it
		// signs no forfeit but those again (checked below). What the operator
		// says of the participation counts for nothing here.
		let rtx = round_txid.to_string();
		let mut forfeited = !given.is_empty();
		for l in given {
			forfeited &= self.store.forfeits_of(l)?.iter().any(|f| f.participation == pid && f.round == rtx);
		}
		// The refusals of new leaves whose reserves fall short of the bound
		// in a round final at the wallet's node; and each published tree's
		// preimages, which open the new leaves once the operator releases
		// them.
		let mut short: Vec<String> = vec![];
		let mut preimages: Vec<[u8; 32]> = vec![];
		for (j, (o, w)) in outputs.iter().zip(&wanted).enumerate() {
			if let Some(ow) = w.get("offboard") {
				let policy = self.offboard_shown(j, o, ow, &unlock_hash, &round)?;
				offboards.push(policy);
				continue;
			}
			if o["kind"].as_str() != Some("leaf") || o["asset"] != w["asset"] || o["value"] != w["value"] {
				return Err(Error::Refused(format!("the status's output {} is {} {} of {}; the wallet asked for a leaf of {} of {}", j,
					o["kind"], o["value"], o["asset"], w["value"], w["asset"])));
			}
			let nonce = unhex32(w["nonce"].as_str().unwrap_or(""))?;
			let vout = o["batch_vout"].to_string();
			if !batches.contains_key(&vout) {
				let (batch, published) = self.batch_read(&rtx, &o["batch_vout"], false)?;
				preimages.extend(published);
				batches.insert(vout.clone(), batch);
				vouts.push(o["batch_vout"].clone());
			}
			let batch: &Batch = &batches[&vout];
			let index = o["leaf_index"].as_u64().ok_or_else(|| Error::Parse("no leaf_index".into()))? as usize;
			if index >= batch.len() {
				return Err(Error::Refused("the server names a leaf the published batch does not have".into()));
			}
			let record = NewRecord::of(&batch, index);
			// A distribution's leaves are its claims, owned by the claim key of
			// the key the wallet named and the nonce it drew; every other leaf
			// the wallet asks for is its own.
			let owner = match w["claim"].as_str() {
				Some(named) => {
					let named = elements::secp256k1_zkp::XOnlyPublicKey::from_slice(&unhex(named)?).map_err(|e| Error::Store(e.to_string()))?;
					arca_covenant::claim_key(&named, &nonce).map_err(|e| Error::Refused(e.to_string()))?
				},
				None => self.keys.leaf_xonly(&nonce)?,
			};
			// The reserves: built at the published rule's floor and multiple
			// (the batch rebuilt from it above, by the builder's own sizes),
			// a multiple of at least four and a floor that keeps three times
			// the node's floor in the leaf's asset now, each spend paying its
			// way at that floor, when the node accepts that asset for fees; one
			// atom when it does not. That bound is for what the wallet signs.
			let refused = |why: String| Error::Refused(format!("{}{} fails the wallet's checks: {}", LEAF_REFUSED, round_txid, why));
			let (fee_coin, reserves_short) = self.under_forfeit_bound(batch, &record, &round, &owner, &nonce, as_of).map_err(refused)?;
			if fee_coin {
				needs_fee_coin.push(record.asset().to_string());
			}
			let valid = match reserves_short {
				Ok(valid) => valid,
				// Reserves short of the bound: the leaf is checked again with
				// every other check and one-atom reserves, so the record is
				// matched against the round before the refusal is taken as one
				// of its reserves, which the round cannot cure and the wallet
				// declines. A record that fails then (a published tree that is
				// not the round's) is refused for that, and asked again.
				Err(why) => {
					let unsigned = self.unsigned_leaf_policy(record.asset(), as_of)?;
					let valid = record.validate(&round, &unsigned, &owner, &nonce).map_err(refused)?;
					// In a round that is final at the wallet's node, a leaf that
					// pays the wallet's key is the wallet's money whatever its
					// reserves: it is taken below if the operator has released
					// it, and nothing is signed for it. In a round that is not
					// final the refusal stands.
					if finality.is_none() {
						return Err(refused(why));
					}
					short.push(why);
					valid
				},
			};
			check_profile(&info, &record).map_err(|why| Error::Refused(format!("the new leaf in round {}: {}", round_txid, why)))?;
			// The supervised profile: a leaf of a supervised asset lands at the
			// wallet's own key, with the published allowance, and its round
			// keeps every output explicit; no other asset's leaf is a landing
			// leaf.
			// A claim's leaf names no landing of the wallet's.
			leaf_as_asked(w, &record, receive.as_ref()).map_err(|why| Error::Refused(format!("the new leaf in round {}: {}", round_txid, why)))?;
			// The supervised profile: a leaf of a supervised asset is asked
			// for as a landing leaf at the wallet's own key, and lands where it
			// was asked, at its own index where it asked for landing-2; its
			// round keeps every output explicit. No other asset's leaf is a
			// landing leaf, and a claim's leaf names no landing.
			let asked = match w.get("landing").filter(|l| !l.is_null()) {
				Some(l) => Some(Landing {
					own_index: matches!(w["template"].as_str(), Some(arca_covenant::LANDING_2 | arca_covenant::HTLC_3)),
					..arca_covenant::record_json::landing_from_json(l).map_err(|e| Error::Store(format!("a wanted landing: {}", e)))? }),
				None => None,
			};
			let supervised = self.chain.supervised_assets()?.contains(&record.asset());
			if w.get("claim").is_none() && supervised != asked.is_some() {
				return Err(Error::Refused(format!("the new leaf in round {} is of asset {}, which the wallet's node {} supervised, and the \
					wallet asked for {}: it signs nothing for it", round_txid, record.asset(), if supervised { "lists as" } else { "does not list as" },
					landing_text(asked.as_ref()))));
			}
			if record.landing() != asked.as_ref() {
				return Err(Error::Refused(format!("the new leaf in round {} lands at {}, and the wallet asked for {}: a leaf of a supervised \
					asset lands only where its owner asked", round_txid, landing_text(record.landing()), landing_text(asked.as_ref()))));
			}
			if asked.is_some() {
				arca_covenant::landing::check_explicit(&round).map_err(|e| Error::Refused(format!("round {}: {}", round_txid, e)))?;
			}
			if record.asset().to_string() != w["asset"].as_str().unwrap_or("") || record.value().to_string() != w["value"].as_str().unwrap_or("") {
				return Err(Error::Refused(format!("the new leaf holds {} of {}; the wallet asked for {} of {}", record.value(), record.asset(),
					w["value"], w["asset"])));
			}
			if Some(valid.leaf_id().to_string().as_str()) != o["leaf_id"].as_str() {
				return Err(Error::Refused("the server names the new leaf by another id than its record gives".into()));
			}
			// One unlock hash opens every new leaf of the participation: a
			// forfeit can be claimed only by releasing all of them.
			if record.unlock_hash() != unlock_hash {
				return Err(Error::Refused(format!("the new leaf in asset {} is locked to another unlock hash than the participation's \
					{}: a forfeit is claimable only by releasing every leaf the wallet asked for", record.asset(), hex(&unlock_hash))));
			}
			news.push((valid, record, nonce));
			claim_leaf.push(w.get("claim").is_some());
		}
		if news.is_empty() && offboards.is_empty() {
			return Err(Error::Refused("the participation has no new leaf".into()));
		}
		if !short.is_empty() {
			// A batch kept for this call of `sync` carries the preimages the
			// operator had released when it was read: when none opens these
			// new leaves, each batch is read again, as the operator publishes
			// it now.
			if self.trees_read.borrow().is_some() && !preimages.iter().any(|p| opens(p, &unlock_hash)) {
				for v in &vouts {
					preimages.extend(self.batch_read(&rtx, v, true)?.1);
				}
			}
			return self.take_unsigned(pid, &round_txid, &round, &news, &claim_leaf, &preimages, &unlock_hash, &offboards, &short, now);
		}
		// Every forfeit's refund must run out before the new leaves' exit
		// deadline, or withholding the preimage strands the owner.
		let refund = refund_delay_of(st)?;
		if !forfeited {
			check_refund_delay(refund)?;
		}
		if !news.is_empty() {
			let deadline = news.iter().map(|(_, r, _)| r.first_expiry()).min().unwrap_or(0)
				.saturating_sub(WalletPolicy::EXIT_DEADLINE);
			if now.to_consensus_u32() as u64 + refund.seconds() >= deadline as u64 {
				return Err(Error::Refused(format!("the forfeits' refund delay of {} s would end after the new leaves' exit deadline", refund.seconds())));
			}
		}
		// An offboard's reclaim must wait out what the owner needs if the
		// operator withholds the preimage: a day to bring the coin it gave up
		// on the chain, that coin's exit delay, and the forfeit's refund delay.
		// Otherwise the operator could reclaim the output and claim the
		// forfeit too.
		// What the reclaim leaves past that is how long after its round's
		// block the wallet can wait for the preimage before it must take the
		// coins on the chain ([`Self::offboard_waits`]); signed later than
		// that, a forfeit would leave no time for it.
		let mut slack = u64::MAX;
		if !offboards.is_empty() {
			let mut longest = 0u64;
			for l in given {
				let row = self.store.coin(l)?.ok_or_else(|| Error::Store(format!("coin {} is gone", l)))?;
				longest = longest.max(self.held(&row)?.1.valid.leaf.exit_delay.seconds());
			}
			for (p, _) in &offboards {
				let need = longest + refund.seconds() + OFFBOARD_UNROLL_SECONDS;
				if p.reclaim_delay.seconds() < need {
					return Err(Error::Refused(format!("the operator may reclaim the offboard {} s after its round, and the wallet needs at 						least {} s (a day to bring the coin it gives up on the chain, its exit delay of {} s and the forfeit's refund delay of 						{} s) before a reclaim cannot take the output from under it", p.reclaim_delay.seconds(), need, longest, refund.seconds())));
				}
				slack = slack.min(p.reclaim_delay.seconds() - need);
			}
			// Read from the wallet's own node, whether or not the status
			// serves the round as one not broadcast yet: a round in a block
			// runs its reclaim's delay whatever the operator says of it.
			if !forfeited {
				if let Some(t) = self.chain.coin_time(&round_txid)? {
					if now.to_consensus_u32() as u64 > t as u64 + slack {
						return Err(Error::Refused(format!("the operator's reclaim of the offboard opens too soon now: {} s of its delay have \
							run since round {}, and the wallet signs no forfeit for it past {} s, which leaves no time to bring the coin \
							back on the chain should the preimage not come", now.to_consensus_u32().saturating_sub(t), round_txid, slack)));
					}
				}
			}
		}
		let c = st["round"]["connector_vout"].as_u64().ok_or_else(|| Error::Parse("no connector_vout".into()))? as u32;
		let mut forfeits = vec![];
		let mut releases = vec![];
		let mut signed = vec![];
		for l in given {
			let row = self.store.coin(l)?.ok_or_else(|| Error::Store(format!("coin {} is gone", l)))?;
			let (record, a) = self.held(&row)?;
			let old = &a.valid;
			let input = inputs.iter().find(|i| i["leaf_id"].as_str() == Some(l.as_str())).expect("checked above");
			let margin = amount(&input["margin"], "a forfeit's margin")?;
			// The new leaf of the coin's own asset; a take's one leaf, in the
			// asset its order sells, for the coins it gives up in the asset the
			// order is paid in.
			let new = news.iter().find(|(_, r, _)| r.asset() == old.asset || take).map(|n| &n.0);
			let offboard = offboards.iter().find(|(p, _)| p.destination.asset == old.asset).map(|o| &o.0);
			if new.is_none() && offboard.is_none() {
				return Err(Error::Refused(format!("the participation has no new leaf and no offboard in the asset of coin {}", l)));
			}
			// The margin is the fee of a forfeit someone broadcasts, and more
			// is value handed to the broadcaster: the operator names it, and
			// the wallet bounds it by its own node's floor and by the coin's
			// value, never by the floor the operator publishes. A forfeit
			// signed before is the one signed again below, margin and all.
			if !forfeited {
				let ceiling = forfeit_margin_most(old.leaf, (old.asset, old.value), old.id, refund, self.chain.floor_per_kvb(old.asset)?)
					.map_err(|e| Error::Refused(format!("the forfeit of {}: {}", l, e)))?;
				if margin > ceiling {
					return Err(Error::Refused(format!("the forfeit of {} would leave {} atoms uncommitted; the wallet leaves at most {}", l,
						margin, ceiling)));
				}
			}
			// Against the new leaf of the coin's asset, or its offboard: one
			// unlock hash opens both.
			let f = match (new, offboard) {
				(Some(new), _) => new.forfeit_for(old.leaf, (old.asset, old.value), old.id, &round, c, refund, margin),
				(None, Some(p)) => Forfeit::for_offboard(old.leaf, (old.asset, old.value), old.id, p, &round, c, refund, margin),
				(None, None) => unreachable!("refused above"),
			}.map_err(|e| Error::Refused(format!("the forfeit of {}: {}", l, e)))?;
			// Leaves taken with one-atom reserves on the strength of forfeits
			// the wallet already signed: it signs only those forfeits again.
			if forfeited && !self.store.forfeits_of(l)?.iter().any(|h| h.participation == pid && h.round == rtx && h.connector_vout == c
				&& h.unlock_hash == hex(&unlock_hash) && h.refund_units == refund.units() && h.margin == margin) {
				return Err(Error::Refused(format!("the forfeit of {} for round {} is not the one the wallet signed before, and the wallet took \
					the new leaves on the strength of that one: it signs no other", l, rtx)));
			}
			let key = self.coin_key(&row.owner_nonce)?;
			forfeits.push(json!({"leaf_id": l, "signature": hex(sign(&key, &f.message().digest).as_ref())}));
			signed.push((l.clone(), margin));
			// A batch leaf's lowest node is released for this round alone: the
			// release names the round's connector asset, so it is void if the
			// round leaves the chain.
			if let (CoinRecord::Leaf { .. }, arca_covenant::ValidOrigin::Leaf { valid, .. }) = (&record, &old.origin) {
				if valid.branch.nodes.last().is_some_and(|n| n.reclaim.is_some()) {
					let rel = match (new, offboard) {
						(Some(new), _) => new.release(valid, &round, c),
						(None, Some(p)) => Release::for_offboard(valid, p, &round, c),
						(None, None) => unreachable!("refused above"),
					}.map_err(|e| Error::Refused(format!("the release of {}: {}", l, e)))?;
					releases.push(json!({"leaf_id": l, "signature": hex(sign(&key, &rel.message().digest).as_ref())}));
				}
			} else if let (CoinRecord::Accumulator { .. }, arca_covenant::ValidOrigin::Accumulator { valid, .. }) = (&record, &old.origin) {
				// A slot of an accumulator batch without a sweep is released
				// itself, for this round alone, as a lowest node is. One with
				// a sweep has no release.
				if valid.policy.no_sweep() {
					let rel = match (new, offboard) {
						(Some(NewValid::Tree(v)), _) => AccumulatorRelease::for_refresh(valid, v, &round, c),
						(Some(NewValid::Accumulator(v)), _) => AccumulatorRelease::for_accumulator_refresh(valid, v, &round, c),
						(None, Some(p)) => AccumulatorRelease::for_offboard(valid, p, &round, c),
						(None, None) => unreachable!("refused above"),
					}.map_err(|e| Error::Refused(format!("the release of {}: {}", l, e)))?;
					releases.push(json!({"leaf_id": l, "signature": hex(sign(&key, &rel.digest()).as_ref())}));
				}
			} else if matches!(record, CoinRecord::Transfer(_) | CoinRecord::Fill(_)) && !old.release_nodes().is_empty()
				// The order resting again after a fill carries the order
				// coin's own key, which delegated into the fill: a release by
				// it would release the order's slot alone, for every coin the
				// fill made. It is never signed.
				&& !matches!(&record, CoinRecord::Fill(f) if matches!(f.leaf, arca_covenant::transfer::FillLeaf::Rest { .. })) {
				// A coin a reassignment made, resting on lowest nodes with
				// RECLAIM-D: its holder releases each of them for this round,
				// whether it refreshes the coin or offboards it, so that a node
				// whose coins moved out of round comes back once every coin it
				// became has left it.
				let rels = match (new, offboard) {
					(Some(NewValid::Tree(v)), _) => Release::for_holder(old, v, &round, c),
					(None, Some(p)) => Release::for_holder_offboard(old, p, &round, c),
					_ => Ok(vec![]),
				}.map_err(|e| Error::Refused(format!("the releases of {}: {}", l, e)))?;
				for rel in rels {
					releases.push(json!({"leaf_id": l, "node": hex(&rel.node_hash),
						"signature": hex(sign(&key, &rel.message().digest).as_ref())}));
				}
			}
		}
		// Unroll authorisations an hour before now: usable at once.
		let t = MedianTime::from_consensus(now.to_consensus_u32().saturating_sub(3600)).map_err(|e| Error::Node(e.to_string()))?;
		let mut leaves = vec![];
		let mut auths_of = vec![];
		for ((valid, _, nonce), _) in news.iter().zip(&claim_leaf).filter(|(_, c)| !**c) {
			let key = self.keys.leaf(nonce)?;
			let sigs = valid.sign_auths(&key, t);
			leaves.push(json!({"leaf_id": valid.leaf_id().to_string(),
				"auths": sigs.iter().map(|(s, t)| json!({"signature": hex(s.as_ref()), "time": t.to_consensus_u32()})).collect::<Vec<_>>()}));
			auths_of.push(sigs);
		}
		// Before any forfeit leaves the wallet: each forfeit it signs, the
		// round it is bound to, and the new leaves it validated, so that it
		// can follow every forfeit on the chain and complete the leaves with a
		// preimage the chain publishes, whatever the server does next.
		let mine: Vec<&(NewValid, NewRecord, [u8; 32])> = news.iter().zip(&claim_leaf).filter(|(_, c)| !**c).map(|(n, _)| n).collect();
		let mut news_json = json!({"round": round_txid.to_string(), "leaves": mine.iter().zip(&auths_of).map(|((_, record, nonce), auths)| {
			Ok(json!({"record": hex(&record.to_bytes()?), "nonce": hex(nonce),
				"auths": auths.iter().map(|(s, t)| json!({"signature": hex(s.as_ref()), "time": t.to_consensus_u32()})).collect::<Vec<_>>()}))
		}).collect::<Result<Vec<_>, Error>>()?});
		// A distribution's claim leaves, as validated: the preimage that comes
		// back must open them.
		let claims_json: Vec<Value> = news.iter().zip(&claim_leaf).filter(|(_, c)| **c).map(|((v, r, n), _)| {
			Ok(json!({"record": hex(&r.to_bytes()?), "nonce": hex(n), "leaf_id": v.leaf_id().to_string()}))
		}).collect::<Result<Vec<_>, Error>>()?;
		if !claims_json.is_empty() {
			news_json["claims"] = json!(claims_json);
		}
		// The releases of the old leaves' lowest nodes, kept until the server
		// takes them: they go to it once the preimage is in hand and the
		// round final, by whichever way the participation completes.
		if !releases.is_empty() {
			news_json["releases"] = json!(releases);
		}
		if !offboards.is_empty() {
			news_json["offboards"] = json!(offboards.iter().map(|(p, vout)| json!({
				"vout": vout, "asset": p.destination.asset.to_string(), "value": p.destination.value.to_string(),
				"script": hex(p.destination.script_pubkey.as_bytes()), "reclaim_units": p.reclaim_delay.units(),
			})).collect::<Vec<_>>());
			// When the wallet must have the preimage or take the coins home
			// ([`Self::offboard_waits`]), from when its forfeits first left
			// for this round: handed over again, they move no date.
			let first = self.store.participation_news(pid)?.and_then(|n| serde_json::from_str::<Value>(&n).ok())
				.filter(|n| n["round"] == news_json["round"]).and_then(|n| n["offboard_handed_at"].as_u64());
			news_json["offboard_handed_at"] = json!(first.unwrap_or(now.to_consensus_u32() as u64));
			news_json["offboard_slack"] = json!(slack);
		}
		let from_height = match &finality {
			Some(f) => f.height().unwrap_or(0).saturating_sub(100),
			None => self.chain.tip()?.height.saturating_sub(100),
		};
		// The forfeits go to the operator below, after the tree's read and
		// the checks that took what time they took: on a witness asked anew
		// for them ([`Self::hand_over`]), whatever the age of the last one,
		// taken before the store marks them signed, so that without one the
		// participation stands as it was and the next sync completes it
		// again. Nothing but local work from here to the post.
		self.witnessed_anew()?;
		self.store.put_tx(&round_txid.to_string(), &elements::encode::serialize(&round), "round")?;
		self.store.atomically(|s| {
			for (l, margin) in &signed {
				s.put_forfeit(&ForfeitRow {
					leaf_id: l.clone(), participation: pid.to_string(), round: round_txid.to_string(), connector_vout: c,
					unlock_hash: hex(&unlock_hash), refund_units: refund.units(), margin: *margin, from_height,
					state: "signed".into(), note: String::new(),
				})?;
				if s.coin(l)?.is_some_and(|c| c.state == "given") {
					s.set_coin_state(l, "forfeited", &format!("participation {}: its forfeit for round {} is signed", pid, round_txid))?;
				}
			}
			s.set_participation_news(pid, &news_json.to_string())?;
			// A round of it the wallet refused before is behind it now.
			s.delete_meta(&round_refused_key(pid))?;
			s.set_participation(pid, "forfeiting", None, Some(&round_txid.to_string()))
		})?;
		let done = match self.server.post("forfeit_leaves", &json!({"participation_id": pid, "forfeits": forfeits, "leaves": leaves})) {
			Ok(d) => d,
			Err(e) => return Ok(json!({"participation": pid, "state": "forfeiting", "error": e.to_string(),
				"note": "the forfeits may have reached the server: the wallet follows each one's output on the chain"})),
		};
		let Some(pre) = done["preimage"].as_str() else {
			if finality.is_none() {
				// The server has them for this held round: a pass that finds
				// the round still held sends them again only for another
				// round ([`Self::handed_held`]).
				news_json["handed_held"] = json!(round_txid.to_string());
				self.store.set_participation_news(pid, &news_json.to_string())?;
				return Ok(json!({"participation": pid, "state": "forfeiting", "round": round_txid.to_string(),
					"note": "the forfeits are in before the round is broadcast: the round goes out once every participation in it has \
					handed over its own, and the preimage comes once it is final"}));
			}
			return Ok(json!({"participation": pid, "state": "forfeiting",
				"note": "forfeits in; the preimage is not out yet: the wallet follows each forfeit's output on the chain, takes the preimage \
				from a claim of it, and takes the refund when its delay passes with no claim"}));
		};
		let preimage = unhex32(pre)?;
		let kept = match self.finish(pid, preimage, "settled")? {
			Finish::Settled(kept) => kept,
			Finish::Deferred { round, finality } => {
				return Ok(json!({"participation": pid, "state": "forfeiting", "round": round,
					"note": format!("the round is {}; the wallet waits for finality before settling", finality)}));
			},
		};
		// The release of each old batch leaf's lowest node, now that the
		// preimage is in hand, the new leaves validated and their round final.
		let released = self.send_releases(pid)?.unwrap_or(Value::Array(vec![]));
		let mut out = json!({"participation": pid, "state": "released", "round": round_txid.to_string(), "new_leaves": kept, "released": released});
		if !needs_fee_coin.is_empty() {
			out["exit_needs_fee_coin"] = json!({"assets": needs_fee_coin, "note": FEE_COIN_NOTE});
		}
		Ok(out)
	}

	/// Participation `pid`, which the server answers `released` (status
	/// `st`), when `given` is empty or the wallet already signed and recorded
	/// the forfeit of at least one coin it gave up (`given`) for the recorded
	/// round, together with the new leaves it validated before signing: the
	/// server released it on those forfeits, so the wallet signs nothing for
	/// it again, and the checks it makes before signing, dated now, are not
	/// made again (they guard a forfeit about to leave the wallet, and these
	/// left it long ago). It takes the preimage from the published tree of
	/// the round it recorded, and completes the new leaves it validated then
	/// ([`Self::finish`], which checks the preimage opens them and settles
	/// each coin in `given` independently as `spent` with its own verified
	/// forfeit or `handed` without one). `None` when `given` is non-empty and
	/// the wallet holds no forfeit for any coin in `given` for that round,
	/// the server says it was released in another round, or the server
	/// publishes no preimage there: the participation is then completed as
	/// one not yet released.
	fn take_released(&mut self, pid: &str, st: &Value, given: &[String]) -> Result<Option<Value>, Error> {
		let Some(news) = self.store.participation_news(pid)? else { return Ok(None) };
		let news: Value = serde_json::from_str(&news).map_err(|e| Error::Store(e.to_string()))?;
		let round = news["round"].as_str().unwrap_or("").to_string();
		if !given.is_empty() && !given.iter().any(|l| {
			self.store.forfeits_of(l).ok().is_some_and(|fs| fs.iter().any(|f| f.participation == pid && f.round == round))
		}) {
			return Ok(None);
		}
		// Released in another round than the one the wallet signed for: the
		// participation is completed as one not yet released, every check
		// made.
		if st["round"]["txid"].as_str() != Some(round.as_str()) {
			return Ok(None);
		}
		// A restored participation settles only once its round is final in the
		// chain: provisional or rolled-back `participation_news` must not settle
		// given coins while new leaves would still be `pending`.
		let is_restored = self.store.participation(pid)?
			.and_then(|p| serde_json::from_str::<Value>(&p.1).ok())
			.is_some_and(|b| b["restored"] == json!(true));
		if is_restored {
			let rtx = Txid::from_str(&round).map_err(|e| Error::Store(e.to_string()))?;
			let finality = self.chain.finality(&rtx)?;
			if !finality.is_final() {
				return Ok(Some(json!({"participation": pid, "state": "forfeiting", "round": round,
					"note": format!("the round is {}; the wallet waits for finality before settling", finality.word())})));
			}
		}
		// The unlock hash the wallet's new leaves carry, as it validated them
		// (a distribution's claim leaves, for a distribution).
		let mut unlock = None;
		for n in news["leaves"].as_array().cloned().unwrap_or_default().into_iter().chain(news["claims"].as_array().cloned().unwrap_or_default()) {
			let record = NewRecord::from_bytes(&unhex(n["record"].as_str().unwrap_or(""))?).map_err(Error::Store)?;
			unlock = Some(record.unlock_hash());
		}
		let Some(unlock) = unlock else { return Ok(None) };
		let mut preimage = None;
		for o in st["outputs"].as_array().cloned().unwrap_or_default() {
			// An offboard pays the chain and sits in no batch: no tree of its
			// carries the preimage, and asking for one with no vout is refused.
			let Some(vout) = o["batch_vout"].as_u64() else { continue };
			// From the tree read for another participation of the round in
			// this call of `sync` when that read carries it.
			preimage = self.released_preimage(&round, vout, &unlock)?;
			if preimage.is_some() {
				break;
			}
		}
		let Some(preimage) = preimage else { return Ok(None) };
		let kept = match self.finish(pid, preimage, "settled")? {
			Finish::Settled(kept) => kept,
			Finish::Deferred { round, finality } => {
				return Ok(Some(json!({"participation": pid, "state": "forfeiting", "round": round,
					"note": format!("the round is {}; the wallet waits for finality before settling", finality)})));
			},
		};
		let released = self.send_releases(pid)?.unwrap_or(Value::Array(vec![]));
		Ok(Some(json!({"participation": pid, "state": "released", "round": round, "new_leaves": kept, "released": released,
			"note": "released by the server on the forfeits the wallet handed over before: the preimage taken from the published tree, \
				nothing signed again"})))
	}

	/// Hands the server the releases participation `pid` signed of the old
	/// leaves' lowest nodes, once it is completed (the preimage in hand), so
	/// the operator can reclaim a node every owner of which has moved on. They
	/// are kept with the participation until the server takes them or refuses
	/// them for good; a refusal for a round the server does not yet hold as
	/// final, or a server not reached, leaves them for the next `sync`. Each
	/// release names the round the participation completed in, so it is void
	/// should that round leave the chain. `None` when nothing waits to be
	/// sent; else what the server answered.
	pub(crate) fn send_releases(&mut self, pid: &str) -> Result<Option<Value>, Error> {
		let Some(news) = self.store.participation_news(pid)? else { return Ok(None) };
		// Most participations hold none, or sent them long ago: told apart
		// without reading the record.
		if !news.contains("\"releases\"") || news.contains("\"releases_sent\":true") {
			return Ok(None);
		}
		let mut news: Value = serde_json::from_str(&news).map_err(|e| Error::Store(e.to_string()))?;
		let pending = news["releases"].as_array().cloned().unwrap_or_default();
		if pending.is_empty() || news["releases_sent"].as_bool() == Some(true) {
			return Ok(None);
		}
		let later = |code: &str| matches!(code, "release_early" | "round_not_final" | "not_synced" | "internal");
		// The releases were signed when the participation completed: each
		// post of them, the set's and each one's alone after it, is a hand-over
		// ([`Self::hand_over`]); without a current witness they are kept for
		// the next sync.
		let answer = match self.hand_over("release_leaves", &json!({"participation_id": pid, "releases": pending})) {
			Ok(v) => v["released"].clone(),
			Err(Error::Server { code, .. }) if later(&code) => return Ok(Some(json!({"waiting": code}))),
			// Refused for good as a set (one coin of it, say, now under an
			// open reassignment): each is handed over alone, so the others
			// are still taken.
			Err(Error::Server { .. }) => {
				let mut taken = vec![];
				for r in &pending {
					match self.hand_over("release_leaves", &json!({"participation_id": pid, "releases": [r]})) {
						Ok(v) => taken.extend(v["released"].as_array().cloned().unwrap_or_default()),
						Err(Error::Server { code, .. }) if later(&code) => return Ok(Some(json!({"waiting": code}))),
						Err(e @ Error::Server { .. }) => taken.push(json!({"leaf_id": r["leaf_id"], "refused": e.to_string()})),
						Err(e) => return Ok(Some(json!({"error": e.to_string()}))),
					}
				}
				Value::Array(taken)
			},
			Err(e) => return Ok(Some(json!({"error": e.to_string()}))),
		};
		news["releases_sent"] = json!(true);
		self.store.set_participation_news(pid, &news.to_string())?;
		Ok(Some(answer))
	}

	/// Completes participation `pid` with `preimage`: its new leaves, as the
	/// wallet validated them before signing its forfeits, opened and kept;
	/// each coin it gave up of which the wallet holds its own verified forfeit
	/// for this round and unlock hash marked `spent` (its forfeit `how`:
	/// `settled` with the server's answer, `claimed` from a claim on the
	/// chain), and any other given coin held as `handed` (counted nowhere,
	/// still exitable).
	///
	/// A restored participation settles only once its round is final in the
	/// chain: while the round is not final, nothing is written and
	/// [`Finish::Deferred`] is returned.
	pub(crate) fn finish(&mut self, pid: &str, preimage: [u8; 32], how: &str) -> Result<Finish, Error> {
		let news: Value = serde_json::from_str(&self.store.participation_news(pid)?
			.ok_or_else(|| Error::Store(format!("participation {} has no new leaves recorded", pid)))?)
			.map_err(|e| Error::Store(e.to_string()))?;
		let (body, given, round) = self.store.participation(pid)?
			.map(|p| (p.1, p.2, news["round"].as_str().unwrap_or("").to_string()))
			.ok_or_else(|| Error::Store(format!("no participation {}", pid)))?;
		let is_restored = serde_json::from_str::<Value>(&body).is_ok_and(|b| b["restored"] == json!(true));
		if is_restored {
			let rtx = Txid::from_str(&round).map_err(|e| Error::Store(e.to_string()))?;
			let finality = self.chain.finality(&rtx)?;
			if !finality.is_final() {
				return Ok(Finish::Deferred { round, finality: finality.word().to_string() });
			}
		}
		let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
		let now = self.now()?;
		let unlock_bytes = sha256::Hash::hash(&preimage).to_byte_array();
		let unlock = hex(&unlock_bytes);
		for n in news["claims"].as_array().cloned().unwrap_or_default() {
			let record = NewRecord::from_bytes(&unhex(n["record"].as_str().unwrap_or(""))?).map_err(Error::Store)?;
			if unlock_bytes != record.unlock_hash() {
				return Err(Error::Refused("the preimage does not open the distribution's claim leaves".into()));
			}
		}
		let mut kept = vec![];
		// The fee assets the wallet holds on the chain, read once for every
		// new leaf's exit fee: they are the same for each.
		let mut fee_view = None;
		for n in news["leaves"].as_array().cloned().unwrap_or_default() {
			let record = NewRecord::from_bytes(&unhex(n["record"].as_str().unwrap_or(""))?).map_err(Error::Store)?;
			let nonce = unhex32(n["nonce"].as_str().unwrap_or(""))?;
			if unlock_bytes != record.unlock_hash() {
				return Err(Error::Refused("the preimage does not open the new leaves".into()));
			}
			let mut auths = vec![];
			for a in n["auths"].as_array().cloned().unwrap_or_default() {
				let sig = elements::secp256k1_zkp::schnorr::Signature::from_slice(&unhex(a["signature"].as_str().unwrap_or(""))?)
					.map_err(|e| Error::Store(e.to_string()))?;
				let t = MedianTime::from_consensus(a["time"].as_u64().unwrap_or(0) as u32).map_err(|e| Error::Store(e.to_string()))?;
				auths.push((sig, t));
			}
			let coin = record.coin(preimage, auths)?;
			// The leaf was accepted before any forfeit left the wallet. A
			// claim publishes the preimage at any time the forfeit's output
			// lives, and the operator takes the forfeits until the coins' exit
			// deadline, so the leaf is completed when it is, in its last days
			// or past its expiry as well: as an exit checks a coin held.
			let first = record.first_expiry();
			let a = self.assess(&coin, &self.followed_policy(first, now), Some((&record.owner(), &nonce)))?;
			// A leaf received over Lightning is held apart until its owner
			// claims it with the payment's preimage (`lightning`).
			let state = if record.htlc().is_some() { "receiving" } else if a.all_final() { "live" } else { "pending" };
			let row = self.row(&coin, &a, state, "")?;
			// Bound to the mailbox key when the act that wanted it named the
			// key: a refresh does; a receive over Lightning does when it was
			// asked for with the key.
			let bound = match record.htlc() {
				Some(t) => self.receives()?.get(&hex(&t.payment_hash)).is_some_and(|r| !r["request"]["mailbox"].is_null()),
				None => true,
			};
			if self.store.coin(&row.leaf_id)?.is_none() {
				let id = row.leaf_id.clone();
				let owner_key = record.owner().serialize();
				self.store.atomically(|s| {
					s.put_coin_bound(&row, bound)?;
					s.use_nonce(&nonce, &id)?;
					s.supersede_reopened_nonce_coins(&owner_key, &id)
				})?;
			}
			let mut k = json!({"leaf_id": row.leaf_id, "asset": record.asset().to_string(), "value": record.value().to_string(),
				"expiry": first});
			if let Some(f) = self.exit_fee(&row, &mut fee_view)? {
				k["exit_fee"] = f;
			}
			kept.push(k);
		}
		let mut own = BTreeSet::new();
		for l in &given {
			if self.store.forfeits_of(l)?.iter().any(|f| f.participation == pid && f.round == round && f.unlock_hash == unlock) {
				own.insert(l.clone());
			}
		}
		self.store.atomically(|s| {
			for l in &given {
				if !own.contains(l) {
					if !s.is_coin_superseded(l)? && s.coin(l)?.is_some_and(|c| !matches!(c.state.as_str(), "spent" | "exited" | "lost")) {
						s.set_coin_state(l, HANDED, &format!("participation {}: its new leaves in round {} were taken without a forfeit of the \
							wallet's own of this coin; held as given, and exitable", pid, round))?;
					}
					continue;
				}
				if !s.is_coin_superseded(l)? && s.coin(l)?.is_some_and(|c| !matches!(c.state.as_str(), "spent" | "exited" | "lost")) {
					s.set_coin_spent(l, &format!("participation {}", pid))?;
				}
				s.set_forfeit_state(l, &round, how, "")?;
			}
			s.set_participation(pid, "released", Some(&hex(&preimage)), Some(&round))
		})?;
		Ok(Finish::Settled(kept))
	}

	/// Participation `pid`, given up in a round final at the wallet's node,
	/// whose new leaves the wallet takes without signing anything for them:
	/// some of their reserves fall short of the bound it signs a forfeit
	/// under (`short`, each a refusal it would make), and in a final round a
	/// leaf that pays the wallet's key is the wallet's money whatever its
	/// reserves. Taken only once the operator has released them, by the
	/// preimage its published tree carries (`preimages`), which must open
	/// them ([`Self::finish`] checks it). Without it the refusal stands, and
	/// the round is declined ([`Self::refused_round`]); so it is for an
	/// offboard or a distribution's claim leaf, which this does not take.
	///
	/// Nothing is signed: no forfeit, no release. A coin given up for it of
	/// which the wallet holds its own forfeit for this round is spent, as
	/// [`Self::take_released`] spends it. Any other is held as given,
	/// `handed`: the operator's history says it went into this round, which
	/// the wallet does not take as spending it. It counts in no balance and
	/// pays nothing, and it can still be exited (D41). Should the round be
	/// lost, it is given up to the participation's next run again, as every
	/// coin of it is (`round_lost`), and given back or brought
	/// home as they are.
	#[allow(clippy::too_many_arguments)]
	fn take_unsigned(&mut self, pid: &str, round_txid: &Txid, round: &Transaction, news: &[(NewValid, NewRecord, [u8; 32])], claim_leaf: &[bool],
		preimages: &[[u8; 32]], unlock_hash: &[u8; 32], offboards: &[(OffboardPolicy, u32)], short: &[String], now: MedianTime)
		-> Result<Value, Error>
	{
		let refusal = || Error::Refused(format!("{}{} fails the wallet's checks: {}", LEAF_REFUSED, round_txid, short[0]));
		if !offboards.is_empty() || claim_leaf.iter().any(|c| *c) {
			return Err(refusal());
		}
		let Some(preimage) = preimages.iter().copied().find(|p| sha256::Hash::hash(p).to_byte_array() == *unlock_hash) else {
			return Err(refusal());
		};
		// Unroll authorisations of the new leaves, as a completed round's.
		let t = MedianTime::from_consensus(now.to_consensus_u32().saturating_sub(3600)).map_err(|e| Error::Node(e.to_string()))?;
		let mut leaves = vec![];
		for (valid, record, nonce) in news {
			let auths = valid.sign_auths(&self.keys.leaf(nonce)?, t);
			leaves.push(json!({"record": hex(&record.to_bytes()?), "nonce": hex(nonce),
				"auths": auths.iter().map(|(s, t)| json!({"signature": hex(s.as_ref()), "time": t.to_consensus_u32()})).collect::<Vec<_>>()}));
		}
		self.store.put_tx(&round_txid.to_string(), &elements::encode::serialize(round), "round")?;
		self.store.set_participation_news(pid, &json!({"round": round_txid.to_string(), "leaves": leaves, "unsigned": true}).to_string())?;
		let kept = match self.finish(pid, preimage, "settled")? {
			Finish::Settled(kept) => kept,
			Finish::Deferred { round, finality } => {
				return Ok(json!({"participation": pid, "state": "forfeiting", "round": round,
					"note": format!("the round is {}; the wallet waits for finality before settling", finality)}));
			},
		};
		Ok(json!({"participation": pid, "state": "released", "round": round_txid.to_string(), "new_leaves": kept, "unsigned": short,
			"note": "taken without signing anything: the round is final at the wallet's node and the operator released the new leaves, whose \
				reserves are short of what the wallet signs a forfeit for; a coin given up for them of which the wallet holds no forfeit of its \
				own is held as given (handed): counted nowhere, and exitable"}))
	}

	/// New leaf `record` of `batch` in `round`, under `owner` and `nonce`,
	/// checked against the bound the wallet signs a forfeit under, as of
	/// `as_of` ([`Self::batch_leaf_policy`]). `Ok` with whether each exit of
	/// the leaf needs a fee coin, and the leaf validated or, where only its
	/// reserves fall short of the bound, the refusal it would make, said with
	/// the batch's rule and the node's floor now; `Err` with any other
	/// refusal.
	pub(crate) fn under_forfeit_bound(&self, batch: &Batch, record: &NewRecord, round: &Transaction,
		owner: &elements::secp256k1_zkp::XOnlyPublicKey, nonce: &[u8; 32], as_of: MedianTime) -> Result<(bool, Result<NewValid, String>), String>
	{
		match self.batch_leaf_policy(batch, record.asset(), as_of) {
			Ok((accept, fee_coin, floor)) => match record.validate(round, &accept, owner, nonce) {
				Ok(valid) => Ok((fee_coin, Ok(valid))),
				Err(e) if super::wallet::is_reserve_refusal(&e) =>
					Ok((fee_coin, Err(format!("{} ({})", e, super::wallet::reserve_context(batch.reserve(), floor))))),
				Err(e) => Err(e),
			},
			Err(Error::Refused(m)) if super::wallet::is_reserve_refusal(&m) => Ok((false, Err(m))),
			Err(Error::Refused(m)) => Err(m),
			Err(e) => Err(e.to_string()),
		}
	}

	/// The time a new leaf of a round in a block is checked as of: the median
	/// time of the round's block, or `now` where that is earlier or cannot be
	/// read. The acceptance horizon counts from the round's block, not from
	/// this sync: the server takes the forfeits until the later of a day after
	/// the round is final and the coins' exit date, and a leaf completed then
	/// is as long-lived as one completed at once. The operator cannot date the
	/// block.
	pub(crate) fn final_as_of(&self, finality: &super::chain::Finality, now: MedianTime) -> Result<MedianTime, Error> {
		Ok(match finality.height() {
			Some(h) => self.chain.median_time_at(h)?.and_then(|t| MedianTime::from_consensus(t).ok()).map_or(now, |t| t.min(now)),
			None => now,
		})
	}
}

impl Wallet {
	/// The forfeit the wallet signed, as `f` records it, of the coin `row`.
	/// The coin is checked as of its expiry once that has passed, as an exit
	/// checks it: a forfeit is followed until a spend of its output is final,
	/// and the chain can decide it, or undo what it decided, at any time the
	/// output lives, past the coin's expiry as before it.
	pub(crate) fn forfeit_of(&self, row: &super::store::CoinRow, f: &ForfeitRow) -> Result<Forfeit, Error> {
		let record = Self::record_of(row)?;
		let policy = self.followed_policy(row.expiry, self.now()?);
		let coin = self.resolve(&record, &self.accepted_bases(&record, &row.bases)?, &policy).map_err(|e| Error::Refused(e.to_string()))?;
		let round = Txid::from_str(&f.round).map_err(|e| Error::Store(e.to_string()))?;
		let refund = RelativeTime::from_units(f.refund_units).map_err(|e| Error::Store(e.to_string()))?;
		Forfeit::new(coin.leaf, (coin.asset, coin.value), coin.id, unhex32(&f.unlock_hash)?, connector_asset(round, f.connector_vout), refund, f.margin)
			.map_err(|e| Error::Refused(e.to_string()))
	}

	/// Follows on the chain every forfeit the wallet signed whose output's
	/// fate is not yet decided, whatever the server says of it, until a spend
	/// of that output is final: a claim of the output publishes the preimage,
	/// which completes the new leaves at once, whatever the wallet broadcast
	/// itself; an output left unclaimed until the refund delay has run since
	/// it confirmed is the wallet's to refund, and the coin is the wallet's
	/// on the chain once that refund is final, unless the wallet holds the
	/// preimage of the new leaves the coin was given up for (read from a
	/// claim a rollback took out) and their round can return: the output is
	/// then the operator's to claim, and the wallet sends no refund and
	/// follows it, until the new leaves' batch has expired, sending the round
	/// again from its own copy whenever it is in no block and no mempool with
	/// its inputs unspent, so that its leaves are the wallet's in the chain
	/// whoever else is gone; a forfeit never published,
	/// whose round is lost, is void, and its coin is the wallet's
	/// again. A refund in the mempool, or a claim in a block not yet final,
	/// decides nothing: the other may still take the output.
	///
	/// A forfeit decided by a final spend is followed still, until the new
	/// leaves' batch has expired: Sequentia reorganises whenever its Bitcoin
	/// anchor does, with no depth limit, so a rollback can take a final
	/// refund or claim out, and the operator's claim can then confirm in
	/// place of the wallet's refund. When the spend that decided a forfeit is
	/// no longer final, the forfeit is undecided again and the chain decides
	/// it again ([`Self::recheck_decided`]).
	pub(crate) fn watch_forfeits(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		let mut decided = vec![];
		for state in DECIDED {
			decided.extend(self.store.forfeits_in(state)?);
		}
		// Read ahead finality for every decided forfeit spend whose new leaves
		// have not expired yet, avoiding O(N) unbatched RPC round-trips.
		// Stop prefetching on node transport errors so an outage does not
		// double per-forfeit retry traffic before `recheck_decided` runs.
		let mut transport_err = false;
		for decided_chunk in decided.chunks(super::chain::FINALITY_PREFETCH_CHUNK) {
			if !transport_err {
				let mut spends: Vec<Txid> = vec![];
				for f in decided_chunk {
					let Ok(spend) = Txid::from_str(&f.note) else { continue };
					match self.new_leaves_expired(&f.participation) {
						Ok(false) => spends.push(spend),
						Ok(true) => {},
						Err(Error::Node(_)) => {
							transport_err = true;
							break;
						},
						Err(_) => {},
					}
				}
				spends.sort();
				spends.dedup();
				if !spends.is_empty() {
					self.chain.read_ahead_finality(&spends);
				}
			}
			for f in decided_chunk {
				match self.recheck_decided(f) {
					Ok(Some(v)) => out.push(v),
					Ok(None) => {},
					Err(e) => out.push(json!({"leaf_id": f.leaf_id, "round": f.round, "error": e.to_string()})),
				}
			}
		}
		let mut followed = vec![];
		for state in FOLLOWED {
			followed.extend(self.store.forfeits_in(state)?);
		}
		// Where each followed forfeit's output is, one scan of the node's set
		// of unspent outputs for them all: each forfeit's own reading below
		// is answered from it in this view ([`super::chain::ChainSource::coins_at`]).
		let mut scripts = vec![];
		let mut followed_rounds = vec![];
		for f in &followed {
			let mut rounds: Vec<Txid> = Txid::from_str(&f.round).into_iter().collect();
			if let Ok(Some(p)) = self.store.participation(&f.participation) {
				if p.4 == "released" {
					rounds.extend(p.6.as_deref().and_then(|r| Txid::from_str(r).ok()));
				}
			}
			followed_rounds.push(rounds);
			if let Some(row) = self.store.coin(&f.leaf_id)? {
				if let Ok(forfeit) = self.forfeit_of(&row, f) {
					scripts.push(forfeit.output().txout().script_pubkey);
				}
			}
		}
		// Only a hint: a scan refused or failed leaves each forfeit to read
		// its own output below, as it does without the hint.
		if scripts.len() > 1 {
			let _ = self.chain.coins_at(&scripts);
		}
		// Each forfeit's rounds, its own and the one its participation was
		// released in, read ahead a window at a time.
		let mut ahead = super::chain::FinalityWindows::new(followed_rounds);
		for (i, f) in followed.iter().enumerate() {
			if let Some(rounds) = ahead.at(i).filter(|r| r.len() > 1) {
				self.chain.read_ahead_finality(&rounds);
			}
			match self.watch_forfeit(f) {
				Ok(Some(v)) => out.push(v),
				Ok(None) => {},
				Err(e) => out.push(json!({"leaf_id": f.leaf_id, "round": f.round, "error": e.to_string()})),
			}
		}
		Ok(out)
	}

	/// Whether the new leaves of participation `pid` have expired: the
	/// median time is past the last expiry of every batch they are in, after
	/// which no preimage opens anything. A participation with no new leaves
	/// recorded has not.
	pub(crate) fn new_leaves_expired(&self, pid: &str) -> Result<bool, Error> {
		// Its leaves in a round never change: their last expiry is read from
		// the news once a round, not decoded again at every re-check.
		let round = self.store.participation_round(pid)?.unwrap_or_default();
		let key = (pid.to_string(), round);
		let cached = self.expiry_cache.borrow().get(&key).copied();
		let last = match cached {
			Some(l) => l,
			None => {
				let Some(news) = self.store.participation_news(pid)? else { return Ok(false) };
				let news: Value = serde_json::from_str(&news).map_err(|e| Error::Store(e.to_string()))?;
				let mut last = 0u32;
				for n in news["leaves"].as_array().cloned().unwrap_or_default().into_iter()
					.chain(news["claims"].as_array().cloned().unwrap_or_default())
				{
					let record = NewRecord::from_bytes(&unhex(n["record"].as_str().unwrap_or(""))?).map_err(Error::Store)?;
					last = last.max(record.schedule().expiries().last().map(|e| e.to_consensus_u32()).unwrap_or(u32::MAX));
				}
				// Kept once the news names the round its leaves are of.
				if !key.1.is_empty() && news["round"].as_str() == Some(key.1.as_str()) {
					self.expiry_cache.borrow_mut().insert(key, last);
					let _ = self.store.set_participation_news_expiry(pid, last);
				}
				last
			},
		};
		Ok(last != 0 && self.now()?.to_consensus_u32() > last)
	}

	/// A forfeit decided by a final spend of its output (`refunded`, or
	/// `claimed` with the claim's txid recorded), looked at again until the
	/// new leaves' batch has expired: when that spend is no longer final (a
	/// rollback took its block out, however deep, or left it uncertified or
	/// its anchor unburied), the forfeit goes back to undecided (`refunding`,
	/// `claiming`) and the coin of a refund back under its forfeit, so the
	/// chain decides again: a claim that confirms in the refund's place
	/// publishes the preimage, which completes the new leaves.
	pub(crate) fn recheck_decided(&mut self, f: &ForfeitRow) -> Result<Option<Value>, Error> {
		let Ok(spend) = Txid::from_str(&f.note) else { return Ok(None) };
		if self.new_leaves_expired(&f.participation)? {
			return Ok(None);
		}
		let finality = self.chain.finality(&spend)?;
		if finality.is_final() {
			return Ok(None);
		}
		let (what, back) = if f.state == "refunded" { ("refund", "refunding") } else { ("claim", "claiming") };
		let why = format!("the {} {} that decided its forfeit is {} now: a rollback took it out of the final chain, and the wallet \
			follows the forfeit's output until a spend of it is final again", what, spend, finality.word());
		self.store.atomically(|s| {
			s.set_forfeit_state(&f.leaf_id, &f.round, back, &spend.to_string())?;
			if f.state == "refunded" && s.coin(&f.leaf_id)?.is_some_and(|c| c.state == "exited") {
				s.set_coin_state(&f.leaf_id, "forfeited", &why)?;
			}
			Ok(())
		})?;
		Ok(Some(json!({"leaf_id": f.leaf_id, "round": f.round, "state": back, "was": f.state, "note": why})))
	}

	/// [`Self::watch_forfeits`] for one forfeit, its outcome for people.
	pub(crate) fn watch_forfeit_now(&mut self, f: &ForfeitRow) -> Value {
		match self.watch_forfeit(f) {
			Ok(Some(v)) => v,
			Ok(None) => json!({"leaf_id": f.leaf_id, "round": f.round, "state": "signed"}),
			Err(e) => json!({"leaf_id": f.leaf_id, "round": f.round, "error": e.to_string()}),
		}
	}

	fn watch_forfeit(&mut self, f: &ForfeitRow) -> Result<Option<Value>, Error> {
		let row = self.store.coin(&f.leaf_id)?.ok_or_else(|| Error::Store(format!("no coin {}", f.leaf_id)))?;
		let forfeit = self.forfeit_of(&row, f)?;
		let out = forfeit.output().txout();
		// Published and unspent: the refund, once its delay has run (again,
		// when a refund the wallet sent left the mempool or a block), unless
		// the wallet holds the preimage its round's new leaves open and that
		// round can return. Then the coin was exchanged for those leaves, and
		// the output is the operator's claim to make: the wallet only
		// follows it.
		if let Some(at) = self.chain.locate(std::slice::from_ref(&out))?[0] {
			// The participation stands in another of its rounds: the coin was
			// exchanged for that round's leaves, whatever becomes of this
			// forfeit's.
			if let Some(other) = self.stands_elsewhere(f)? {
				return Ok(Some(json!({"leaf_id": f.leaf_id, "round": f.round, "forfeit": at.to_string(), "state": f.state,
					"note": format!("the forfeit's output is unspent, and the participation stands in round {}, whose leaves the wallet \
					holds for this coin: the wallet sends no refund of it while that round is in the chain", other)})));
			}
			// Withheld only until the new leaves' batch has expired, after which
			// no preimage opens anything and the coin is the wallet's to take
			// back. Until then, a round in no block and no mempool, its inputs
			// unspent, is sent again from the wallet's own copy: its leaves are
			// the wallet's once it is in the chain, and the operator's claim
			// can follow.
			if self.holds_preimage(f)? && !self.round_gone(f)? && !self.new_leaves_expired(&f.participation)? {
				let mut v = json!({"leaf_id": f.leaf_id, "round": f.round, "forfeit": at.to_string(), "state": f.state,
					"note": "the forfeit's output is unspent, and the wallet holds the preimage of the new leaves it was given up for, \
					read from the operator's claim: the output is the operator's to claim while its round can return, so the wallet \
					sends no refund and follows it until the new leaves' batch has expired"});
				if let Some(sent) = self.send_round_again(&f.round)? {
					v["round_sent"] = sent;
				}
				return Ok(Some(v));
			}
			return self.refund_forfeit(f, &forfeit, at, &row).map(Some);
		}
		// Published and spent: by a claim, which publishes the preimage, or by
		// the wallet's own refund. Only a final spend decides the coin.
		// Searched from above the block the last empty search reached, when
		// the stretch read now hangs from that very block (a hash names its
		// ancestors, so the blocks below are the ones read); after a
		// reorganisation below it, of any depth, from the forfeit's own
		// height ([`super::chain::ChainSource::find_forfeit_payment`]). So a
		// forfeit followed for days is read in the blocks since the last
		// sync, not from its round at every session. What is kept is the top
		// of the stretch the search itself read.
		let found = self.chain.find_forfeit_payment(&self.store, f, &out, || ())?;
		if let Some((ftx, h)) = found {
			let vout = ftx.output.iter().position(|o| *o == out).expect("pays it") as u32;
			let at = OutPoint::new(ftx.txid(), vout);
			if let Some((spender, _)) = self.chain.spender(&at, h)? {
				let spent_by = spender.txid();
				let finality = self.chain.finality(&spent_by)?;
				let unlock = unhex32(&f.unlock_hash)?;
				let preimage = spender.input.iter().filter(|i| i.previous_output == at)
					.find_map(|i| arca_covenant::witness::find_preimage(&i.witness.script_witness, &unlock));
				if let Some(pre) = preimage {
					// A restored participation settles only once its round is
					// final in the chain: while the round is not final, keep
					// the forfeit followed in `claiming` without storing
					// `pending` leaves or settling given coins.
					let is_restored = self.store.participation(&f.participation)?
						.and_then(|p| serde_json::from_str::<Value>(&p.1).ok())
						.is_some_and(|b| b["restored"] == json!(true));
					if is_restored {
						let rtx = Txid::from_str(&f.round).map_err(|e| Error::Store(e.to_string()))?;
						let rfin = self.chain.finality(&rtx)?;
						if !rfin.is_final() {
							self.store.set_forfeit_state(&f.leaf_id, &f.round, "claiming", &spent_by.to_string())?;
							return Ok(Some(json!({"leaf_id": f.leaf_id, "round": f.round, "state": "claiming",
								"claim": spent_by.to_string(), "finality": finality.word(), "round_finality": rfin.word(),
								"note": format!("the operator claimed the forfeit on the chain, and round {} is {}: the wallet waits \
									for the round to be final before settling", f.round, rfin.word())})));
						}
					}
					// The preimage is the wallet's from the moment it is seen,
					// whatever becomes of the claim: the new leaves are kept.
					let state = if finality.is_final() { "claimed" } else { "claiming" };
					match self.finish(&f.participation, pre, state)? {
						Finish::Settled(kept) => {
							// The claim is what decided this forfeit: followed while its
							// new leaves' batch lives.
							self.store.set_forfeit_state(&f.leaf_id, &f.round, state, &spent_by.to_string())?;
							return Ok(Some(json!({"leaf_id": f.leaf_id, "round": f.round, "state": state, "claim": spent_by.to_string(),
								"finality": finality.word(),
								"note": "the operator claimed the forfeit on the chain, which publishes the preimage: the new leaves are the wallet's",
								"new_leaves": kept})));
						},
						Finish::Deferred { round, finality: rfin } => {
							self.store.set_forfeit_state(&f.leaf_id, &f.round, "claiming", &spent_by.to_string())?;
							return Ok(Some(json!({"leaf_id": f.leaf_id, "round": f.round, "state": "claiming",
								"claim": spent_by.to_string(), "finality": finality.word(), "round_finality": rfin,
								"note": format!("the operator claimed the forfeit on the chain, and round {} is {}: the wallet waits \
									for the round to be final before settling", round, rfin)})));
						},
					}
				}
				if finality.is_final() {
					self.store.atomically(|s| {
						s.set_forfeit_state(&f.leaf_id, &f.round, "refunded", &spent_by.to_string())?;
						s.set_coin_state(&f.leaf_id, "exited", &format!("its forfeit's output refunded by {}, final", spent_by))
					})?;
					return Ok(Some(json!({"leaf_id": f.leaf_id, "round": f.round, "state": "refunded", "refund": spent_by.to_string()})));
				}
				let why = format!("its forfeit's output is spent by the refund {}, which is {}: the wallet follows the output until a \
					spend of it is final, the refund or the operator's claim", spent_by, finality.word());
				self.store.atomically(|s| {
					s.set_forfeit_state(&f.leaf_id, &f.round, "refunding", &spent_by.to_string())?;
					if s.coin(&f.leaf_id)?.is_some_and(|c| c.state != "spent") {
						s.set_coin_state(&f.leaf_id, "forfeited", &why)?;
					}
					Ok(())
				})?;
				return Ok(Some(json!({"leaf_id": f.leaf_id, "round": f.round, "state": "refunding", "refund": spent_by.to_string(),
					"finality": finality.word(), "note": why})));
			}
		}
		// Never published: void once its round is lost.
		if f.state != "signed" {
			return Ok(None);
		}
		if self.round_gone(f)? {
			let pstate = self.store.participation_state(&f.participation)?.unwrap_or_default();
			// A coin the operator keeps given up under this forfeit (its
			// participation will never run) is still to be taken on the
			// chain: the forfeit may still confirm, from any mempool that
			// saw it, and is followed until the coin is exited.
			if matches!(pstate.as_str(), "void" | "expired") && matches!(row.state.as_str(), "forfeited" | "exiting") {
				// D75: a coin the operator gave back, held while this
				// forfeit's round could confirm, is live again once that round
				// and every other its forfeits were signed for are gone.
				if row.state == "forfeited" && self.store.meta(&given_back_key(&f.leaf_id))?.is_some() {
					let mut standing = false;
					for g in self.store.forfeits_of(&f.leaf_id)? {
						if g.round != f.round && FOLLOWED.contains(&g.state.as_str()) && !self.round_gone(&g)? {
							standing = true;
						}
					}
					let why = format!("round {} is gone: an input of it is spent by a final transaction of another, so its forfeit can \
						never be claimed", f.round);
					let key = given_back_key(&f.leaf_id);
					let swap_held = if standing { BTreeMap::new() } else { self.accepted_swap_coins()? };
					let coin_state = if standing {
						"forfeited"
					} else if swap_held.contains_key(&f.leaf_id) {
						"offered"
					} else {
						"live"
					};
					self.store.atomically(|s| {
						s.set_forfeit_state(&f.leaf_id, &f.round, "void", &why)?;
						if !standing {
							if let Some(sid) = swap_held.get(&f.leaf_id) {
								s.set_coin_state(&f.leaf_id, "offered", &format!("swap {}", sid))?;
							} else {
								s.set_coin_state(&f.leaf_id, "live", "")?;
							}
							s.delete_meta(&key)?;
						}
						Ok(())
					})?;
					return Ok(Some(json!({"leaf_id": f.leaf_id, "round": f.round, "state": "void", "coin": coin_state,
						"note": if standing { format!("{}; the coin waits for another round its forfeit was signed for", why) } else if coin_state == "offered" {
							format!("{}; the operator gave the coin back, and it stays held for its swap acceptance", why)
						} else {
							format!("{}; the operator gave the coin back, so it is live again", why) }})));
				}
				return Ok(None);
			}
			// The coin follows its participation, which the operator runs
			// again: it is the wallet's again only once the operator says so.
			let why = format!("round {} is lost, so its forfeit cannot be claimed while it is", f.round);
			self.store.set_forfeit_state(&f.leaf_id, &f.round, "void", &why)?;
			return Ok(Some(json!({"leaf_id": f.leaf_id, "round": f.round, "state": "void", "note": why})));
		}
		Ok(None)
	}

	/// Follows each participation to the one of its rounds that stands. A
	/// participation can have been in several rounds: one that went out of
	/// the chain, and the round that ran it again, which spends a coin that
	/// cannot exist beside the first, so at most one of them is in the chain
	/// whatever the parent chain does. When one of them is final, and the
	/// wallet holds its new leaves (their preimage in their records), the
	/// participation is released in it: its leaves of that round are the
	/// wallet's again once their round is final, and its leaves of every
	/// other round are lost. Only a round whose forfeit of a coin given up
	/// the wallet refunded (that coin came back to it) or whose coin given up
	/// the wallet took on the chain itself is not followed: its leaves are
	/// the operator's, who sweeps them with their batch. Run by the re-check,
	/// so the wallet holds one leaf for each coin it gave up, whichever round
	/// stands. A coin paid to the wallet out of a leaf of a round that went
	/// out of the chain, lost with it, is the wallet's again once every round
	/// and board it rests on is final again. Returns what changed.
	pub(crate) fn follow_standing_rounds(&mut self) -> Result<Vec<Value>, Error> {
		let mut changes = vec![];
		// Read lost coins once: their `batch` bases identify any single-round
		// released participation whose leaves might be revived, and their
		// `transfer` coins are checked for revival below.
		let lost_coins = self.store.coins_in("lost")?;
		let mut lost_batch_rounds = BTreeSet::new();
		for c in &lost_coins {
			if c.kind == "batch" {
				lost_batch_rounds.extend(c.bases.iter().cloned());
			}
		}
		// Only participations that can actually act: non-single-round-released
		// participations with a forfeit whose round has a batch coin, plus
		// released participations whose round has a lost batch coin.
		let candidates = self.store.standing_round_candidates(&lost_batch_rounds)?;
		if !candidates.is_empty() {
			let mut candidate_forfeits: Vec<(super::store::ParticipationRow, Vec<String>, BTreeMap<String, String>, Vec<ForfeitRow>)> =
				Vec::with_capacity(candidates.len());
			let mut needed_rounds = BTreeSet::new();
			for p in candidates {
				let (pid, _, given_json, _, state, _, _) = &p;
				if matches!(state.as_str(), "submitting" | "withdrawn" | "refused") {
					continue;
				}
				let given: Vec<String> = serde_json::from_str(given_json).map_err(|e| Error::Store(e.to_string()))?;
				let mut rounds: BTreeMap<String, String> = BTreeMap::new();
				let mut forfeits: Vec<ForfeitRow> = vec![];
				for f in self.store.forfeits_for(pid)? {
					if given.contains(&f.leaf_id) {
						needed_rounds.insert(f.round.clone());
						rounds.insert(f.round.clone(), f.unlock_hash.clone());
						forfeits.push(f);
					}
				}
				if !rounds.is_empty() {
					candidate_forfeits.push((p, given, rounds, forfeits));
				}
			}
			// Load ONLY batch coins resting on the candidate participations' rounds
			// via `batch_coin_base`, rather than scanning every historical coin.
			let coins = self.store.batch_coins_for_bases(&needed_rounds)?;
			let mut opening: std::collections::HashMap<(&str, String), Vec<usize>> = std::collections::HashMap::new();
			{
				let mut memo = self.unlock_cache.borrow_mut();
				for (i, c) in coins.iter().enumerate() {
					if c.kind != "batch" {
						continue;
					}
					let unlock = memo.entry(c.leaf_id.clone()).or_insert_with(|| Self::record_of(c).ok().and_then(|r| NewRecord::of_coin(&r))
						.map(|(record, _, _)| hex(&record.unlock_hash()))).clone();
					let Some(unlock) = unlock else { continue };
					for b in &c.bases {
						let at = opening.entry((b.as_str(), unlock.clone())).or_default();
						if at.last() != Some(&i) {
							at.push(i);
						}
					}
				}
			}
			let opened = |round: &str, h: &str| -> Vec<usize> { opening.get(&(round, h.to_string())).cloned().unwrap_or_default() };
			for ((pid, body, _, _, state, _, pround), given, rounds, forfeits) in candidate_forfeits {
				let is_restored = serde_json::from_str::<Value>(&body).is_ok_and(|b| b["restored"] == json!(true));
				let held_of = |k: &str| -> Vec<&super::store::CoinRow> { opened(k, &rounds[k]).into_iter().map(|i| &coins[i]).collect() };
				// One round, released in it, its leaves not lost: nothing to follow.
				if rounds.len() == 1 && state == "released" && pround.as_deref().is_some_and(|r| rounds.contains_key(r))
					&& held_of(pround.as_deref().unwrap_or("")).iter().all(|c| c.state != "lost")
				{
					continue;
				}
				let mut standing = vec![];
				for k in rounds.keys() {
					let txid = Txid::from_str(k).map_err(|e| Error::Store(e.to_string()))?;
					if !held_of(k).is_empty() && self.chain.finality(&txid)?.is_final() {
						standing.push(k.clone());
					}
				}
				let [k] = standing.as_slice() else { continue };
				let leaves = held_of(k);
				let already = state == "released" && pround.as_deref() == Some(k.as_str());
				if !already || leaves.iter().any(|c| c.state == "lost") {
					// A coin given up for this round that came back to the wallet on
					// the chain while the round was out leaves its leaves to the
					// operator.
					let refunded = forfeits.iter().any(|f| &f.round == k && matches!(f.state.as_str(), "refunded" | "refunding"));
					let mut exited = false;
					for l in &given {
						if self.store.coin_state(l)?.as_deref() == Some("exited") {
							exited = true;
							break;
						}
					}
					if refunded || exited {
						let why = format!("round {} is in the chain again, but the coin given up for this leaf came back to the wallet on \
							the chain while it was out (by {}): the leaf is the operator's, who sweeps it with its batch", k,
							if refunded { "its forfeit's refund" } else { "its exit" });
						for c in leaves.iter().filter(|c| matches!(c.state.as_str(), "live" | "pending" | "lost") && c.note != why) {
							self.store.set_coin_state(&c.leaf_id, "lost", &why)?;
							changes.push(json!({"leaf_id": c.leaf_id, "from": c.state, "to": "lost", "why": why}));
						}
						continue;
					}
				}
				if !already && is_restored {
					// Restored participations settle only through paths that verify
					// every wanted leaf and offboard and apply per-coin `spent` /
					// `handed` rules (`try_complete_from_held_leaves`,
					// `rebuild_participation`).
					continue;
				}
				let Some((_, preimage, _)) = NewRecord::of_coin(&Self::record_of(leaves[0])?) else { continue };
				let other_round_leaves: BTreeSet<String> = rounds.iter().filter(|(j, _)| *j != k)
					.flat_map(|(j, h)| opened(j, h).into_iter().map(|i| coins[i].leaf_id.clone()))
					.collect();
				if !already {
					let mut news = vec![];
					for c in &leaves {
						let Some((record, _, auths)) = NewRecord::of_coin(&Self::record_of(c)?) else { continue };
						news.push(json!({"record": hex(&record.to_bytes()?), "nonce": hex(&c.owner_nonce),
							"auths": auths.iter().map(|(s, t)| json!({"signature": hex(s.as_ref()), "time": t.to_consensus_u32()})).collect::<Vec<_>>()}));
					}
					let news = json!({"round": k, "leaves": news});
					let why = format!("round {} of participation {} is final in the chain: the participation stands in it, and its leaves of \
						any other round it was in are out of the chain", k, pid);
					let given = given.clone();
					let unlock = hex(&sha256::Hash::hash(&preimage).to_byte_array());
					let leaves_ids: Vec<(String, [u8; 32])> = leaves.iter().map(|c| (c.leaf_id.clone(), c.owner_nonce)).collect();
					self.store.atomically(|s| {
						s.set_participation_news(&pid, &news.to_string())?;
						s.set_participation(&pid, "released", Some(&hex(&preimage)), Some(k))?;
						for l in &given {
							let own = s.forfeits_of(l)?.iter().any(|f| f.participation == pid && &f.round == k && f.unlock_hash == unlock);
							if !s.is_coin_superseded(l)? && s.coin(l)?.is_some_and(|c| matches!(c.state.as_str(), "given" | "forfeited")) {
								if own {
									s.set_coin_spent(l, &format!("participation {}", pid))?;
								} else {
									s.set_coin_state(l, HANDED, &format!("participation {}: its new leaves in round {} stand without a forfeit of the \
										wallet's own of this coin; held as given, and exitable", pid, k))?;
								}
							}
							for f in s.forfeits_of(l)? {
								if f.participation == pid && &f.round == k && f.state == "void" {
									s.set_forfeit_state(l, k, "signed", &why)?;
								}
							}
						}
						for (leaf, nonce) in &leaves_ids {
							if s.is_coin_superseded(leaf)? {
								continue;
							}
							if s.nonce(nonce)?.and_then(|n| n.leaf_id).is_some_and(|cur| cur != *leaf && !other_round_leaves.contains(&cur)) {
								continue;
							}
							s.wait_on_nonce(nonce)?;
							s.use_nonce(nonce, leaf)?;
						}
						Ok(())
					})?;
					changes.push(json!({"participation": pid, "from": state, "to": "released", "round": k, "why": why}));
				}
				// Mark leaves of every other round out of the chain FIRST so the
				// standing round's revival check never sees an out-of-chain sibling
				// as live under the same owner key.
				for (j, h) in rounds.iter().filter(|(j, _)| *j != k) {
					for c in opened(j, h).into_iter().map(|i| &coins[i]).filter(|c| matches!(c.state.as_str(), "live" | "pending")) {
						let why = format!("round {} is out of the chain: round {} of the same participation stands, and the wallet holds its \
							leaves in their place", j, k);
						self.store.set_coin_state(&c.leaf_id, "lost", &why)?;
						changes.push(json!({"leaf_id": c.leaf_id, "from": c.state, "to": "lost", "why": why}));
					}
				}
				// Its leaves of the round that stands, the wallet's again; of every
				// other round, out of the chain. A leaf read again past its expiry
				// is checked as of that expiry: the round that stands holds its
				// path, and its exit goes on until a sweep is final. One whose
				// path a final sweep, or another spend, has cut — or one
				// superseded under a reopened nonce — stays lost.
				let lost_leaves: Vec<&super::store::CoinRow> = leaves.iter().copied().filter(|c| c.state == "lost").collect();
				if !lost_leaves.is_empty() {
					let now = self.now()?;
					let swap_held = self.accepted_swap_coins()?;
					for c in lost_leaves {
						if !self.store.can_revive_lost_coin(c)? {
							continue;
						}
						let record = Self::record_of(c)?;
						let Ok(bases) = self.accepted_bases(&record, &c.bases) else { continue };
						let Ok(valid) = self.resolve(&record, &bases, &self.followed_policy(c.expiry, now)) else { continue };
						if self.cut_by_final_spend(&valid)? {
							continue;
						}
						let mut fin = true;
						for t in &bases {
							fin &= self.chain.finality(&t.txid())?.is_final();
						}
						let (to, note, why) = if fin {
							if let Some(sid) = swap_held.get(&c.leaf_id) {
								("offered", format!("swap {}", sid), format!("round {} is final in the chain again; coin stays held for swap {}", k, sid))
							} else {
								let why = format!("round {} is final in the chain again", k);
								("live", why.clone(), why)
							}
						} else {
							let why = format!("round {} is in the chain again, not yet final", k);
							("pending", why.clone(), why)
						};
						self.store.set_coin_state(&c.leaf_id, to, &note)?;
						changes.push(json!({"leaf_id": c.leaf_id, "from": "lost", "to": to, "why": why}));
					}
				}
			}
		}
		// A coin paid out of a leaf of a round that went out of the chain is
		// lost with it; once every round and board it rests on is final in the
		// chain again and its checks pass, it is the wallet's again, past its
		// expiry as before it (checked as of that expiry), unless a final
		// sweep, another spend, or supersession under a reopened nonce blocks
		// its revival.
		let lost_transfers: Vec<super::store::CoinRow> = lost_coins.into_iter().filter(|c| c.kind == "transfer").collect();
		if !lost_transfers.is_empty() {
			let now = self.now()?;
			let swap_held = self.accepted_swap_coins()?;
			for c in lost_transfers {
				if !self.store.can_revive_lost_coin(&c)? {
					continue;
				}
				let record = Self::record_of(&c)?;
				let Ok(bases) = self.accepted_bases(&record, &c.bases) else { continue };
				let Ok(valid) = self.resolve(&record, &bases, &self.followed_policy(c.expiry, now)) else { continue };
				let mut fin = true;
				for t in &bases {
					fin &= self.chain.finality(&t.txid())?.is_final();
				}
				if !fin || valid.check_boards(|op| self.chain.unspent(op).unwrap_or(false)).is_err() || self.cut_by_final_spend(&valid)? {
					continue;
				}
				let (to, note, why) = if let Some(sid) = swap_held.get(&c.leaf_id) {
					("offered", format!("swap {}", sid), format!("every round and board it rests on is final in the chain again; coin stays held for swap {}", sid))
				} else {
					let why = "every round and board it rests on is final in the chain again".to_string();
					("live", why.clone(), why)
				};
				self.store.set_coin_state(&c.leaf_id, to, &note)?;
				changes.push(json!({"leaf_id": c.leaf_id, "from": "lost", "to": to, "why": why}));
			}
		}
		Ok(changes)
	}

	/// The round, other than the one forfeit `f` was signed for, that the
	/// participation `f` belongs to stands in: released in it and in a
	/// block of the chain. The coin was exchanged for that round's leaves.
	fn stands_elsewhere(&self, f: &ForfeitRow) -> Result<Option<String>, Error> {
		let Some(p) = self.store.participation(&f.participation)? else { return Ok(None) };
		let Some(round) = p.6.filter(|r| p.4 == "released" && *r != f.round) else { return Ok(None) };
		let txid = Txid::from_str(&round).map_err(|e| Error::Store(e.to_string()))?;
		Ok(self.chain.finality(&txid)?.in_chain().then_some(round))
	}

	/// Whether the wallet holds the preimage of the participation forfeit
	/// `f` was signed for: the one that opens the new leaves of its round
	/// (`f`'s unlock hash).
	fn holds_preimage(&self, f: &ForfeitRow) -> Result<bool, Error> {
		let unlock = unhex32(&f.unlock_hash)?;
		Ok(self.store.participation(&f.participation)?.into_iter().filter_map(|p| p.5)
			.filter_map(|pre| unhex32(&pre).ok()).any(|pre| sha256::Hash::hash(&pre).to_byte_array() == unlock))
	}

	/// Sends the round `round` again from the wallet's own copy when it is in
	/// no block and not in the mempool and every coin it spends is unspent:
	/// what the node answered, or `None` when there was nothing to send.
	fn send_round_again(&self, round: &str) -> Result<Option<Value>, Error> {
		let Some(raw) = self.store.tx(round)? else { return Ok(None) };
		let tx: Transaction = elements::encode::deserialize(&raw).map_err(|e| Error::Store(e.to_string()))?;
		if self.chain.whereabouts(&tx.txid())? != (false, false) {
			return Ok(None);
		}
		let inputs: Vec<OutPoint> = tx.input.iter().map(|i| i.previous_output).collect();
		if !self.chain.all_unspent(&inputs)? {
			return Ok(None);
		}
		Ok(Some(match self.chain.broadcast(&tx) {
			Ok(txid) => json!({"txid": txid.to_string(), "note": "the round was in no block and no mempool, its inputs unspent: the wallet \
				sent it again from its own copy"}),
			Err(e) => json!({"txid": tx.txid().to_string(), "error": e.to_string()}),
		}))
	}

	/// Whether the round forfeit `f` is bound to is lost: out of the chain,
	/// and an input of it spent by another transaction that is final. Its
	/// connector asset is then not issued, so no claim of the forfeit can be
	/// made while that stands.
	pub(crate) fn round_gone(&self, f: &ForfeitRow) -> Result<bool, Error> {
		let Some(raw) = self.store.tx(&f.round)? else { return Ok(false) };
		let round: Transaction = elements::encode::deserialize(&raw).map_err(|e| Error::Store(e.to_string()))?;
		self.chain.gone(&round)
	}

	/// The owner's refund of the forfeit output at `at`, once the refund
	/// delay has run from its confirmation, to an address of the wallet's.
	fn refund_forfeit(&mut self, f: &ForfeitRow, forfeit: &Forfeit, at: OutPoint, row: &super::store::CoinRow) -> Result<Value, Error> {
		let base = json!({"leaf_id": f.leaf_id, "round": f.round, "forfeit": at.to_string()});
		if !self.chain.finality(&at.txid)?.in_chain() {
			let mut v = base;
			v["state"] = json!("published");
			v["note"] = json!("the operator's forfeit of the coin is in the mempool: its refund delay runs once it is in a block");
			return Ok(v);
		}
		let key = self.coin_key(&row.owner_nonce)?;
		let index_key = format!("refund_index_{}_{}", f.leaf_id, f.round);
		let index = match self.store.meta(&index_key)?.and_then(|v| v.parse().ok()) {
			Some(i) => i,
			None => {
				let i = self.store.take_index(super::keys::RECEIVE)?;
				self.store.set_meta(&index_key, &i.to_string())?;
				i
			},
		};
		let to = self.keys.onchain_script(super::keys::RECEIVE, index)?;
		let (asset, value) = (forfeit.asset, forfeit.value - forfeit.margin);
		let mut payer = super::exit::Payer::new(None);
		let built = self.key_spend(&mut payer, &key, &|fs| {
			let out = match fs {
				FeeSource::Coin { .. } => ExplicitOutput::new(asset, value, to.clone()),
				_ => {
					let fee = self.fee_for(asset, 220)?;
					if fee >= value {
						return Err(Error::Refused(format!("the forfeit's {} atoms do not cover its refund's fee", value)));
					}
					ExplicitOutput::new(asset, value - fee, to.clone())
				},
			};
			forfeit.refund(at, &[out], fs).map_err(|e| Error::Refused(e.to_string()))
		});
		let mut v = base;
		match built.and_then(|u| self.chain.broadcast(&u.tx).map(|txid| (txid, u))) {
			Ok((txid, u)) => {
				// Sent, which decides nothing: the operator's claim may still
				// take the output. The wallet follows it until a spend is final.
				let why = format!("its forfeit's refund {} is sent: the wallet follows the forfeit's output until a spend of it is \
					final, the refund or the operator's claim", txid);
				self.store.atomically(|s| {
					s.set_forfeit_state(&f.leaf_id, &f.round, "refunding", &txid.to_string())?;
					if s.coin(&f.leaf_id)?.is_some_and(|c| c.state != "spent") {
						s.set_coin_state(&f.leaf_id, "forfeited", &why)?;
					}
					Ok(())
				})?;
				v["state"] = json!("refunding");
				v["refund"] = json!({"txid": txid.to_string(), "vsize": u.tx.vsize(), "pays": u.tx.output[0].value.explicit().map(|x| x.to_string())});
				v["note"] = json!(why);
			},
			Err(e) if e.to_string().contains("non-BIP68-final") => {
				v["state"] = json!("published");
				v["note"] = json!(format!("the operator published the coin's forfeit and has not claimed it; the wallet takes the refund once \
					{} s have run from its confirmation", forfeit.policy.refund_delay.seconds()));
			},
			Err(e) => {
				v["state"] = json!("published");
				v["error"] = json!(e.to_string());
			},
		}
		Ok(v)
	}
}

/// Outcome of [`Wallet::finish`].
pub(crate) enum Finish {
	/// Participation settled; holds the kept new leaf summaries.
	Settled(Vec<Value>),
	/// Restored participation deferred because its round is not yet final.
	Deferred { round: String, finality: String },
}

/// The states of a forfeit whose output's fate is not decided yet, which the
/// wallet follows on the chain: `signed` (its preimage not in hand, the
/// output unpublished or unspent), `refunding` (spent by the wallet's
/// refund, not yet final), `claiming` (spent by the operator's claim, not yet
/// final; the preimage is in hand).
pub(crate) const FOLLOWED: [&str; 3] = ["signed", "refunding", "claiming"];

/// The store's key for the coins a person asked to settle
/// ([`Wallet::keep_settling`]).
const SETTLE_ASKED: &str = "settle_asked";

/// How the coins of a participation the operator will not run stand
/// ([`Wallet::release_given`]).
struct GivenBack {
	/// The wallet's again.
	live_again: Vec<String>,
	/// The wallet's again, held for the swap it accepted.
	held_for_swap: Vec<String>,
	/// The swap each of them is held for.
	swaps: BTreeMap<String, String>,
	/// Given back, held while a forfeit of it the wallet signed for a round
	/// not gone could still be claimed.
	until_gone: Vec<(String, Vec<ForfeitRow>)>,
	/// Kept by the operator, under a forfeit the wallet signed.
	held: Vec<(String, Vec<ForfeitRow>)>,
	/// Given up to another participation of the wallet's still open.
	kept_elsewhere: Vec<String>,
	note: String,
	reason: Option<String>,
}

/// Writes how the coins of participation `pid` stand once the operator will
/// not run it (`gb`, [`Wallet::release_given`]), and its state `why`; its
/// mark of a refused round goes.
fn write_given_back(s: &super::store::Store, pid: &str, why: &str, gb: &GivenBack) -> Result<(), Error> {
	for l in &gb.held_for_swap {
		s.set_coin_state(l, "offered", &format!("swap {}", gb.swaps[l]))?;
	}
	for l in &gb.live_again {
		s.set_coin_state(l, "live", "")?;
	}
	for (l, standing) in &gb.until_gone {
		s.set_coin_state(l, "forfeited", &format!("{}; the operator gave the coin back, but the wallet signed its forfeit for round {}, \
			which is not gone (no input of it is spent by a final transaction of another) and could still confirm: the coin is held until \
			that round is gone, and is live again then", gb.note, standing.iter().map(|f| f.round.clone()).collect::<Vec<_>>().join(", ")))?;
		s.set_meta(&given_back_key(l), pid)?;
	}
	for (l, open) in &gb.held {
		s.set_coin_state(l, "forfeited", &format!("{}; the coin is held under its forfeit, and is the wallet's on the chain, by that \
			forfeit's refund or its exit", gb.note))?;
		for f in open.iter().filter(|f| f.state == "void") {
			s.set_forfeit_state(l, &f.round, "signed", "the operator keeps the coin given up under this forfeit: followed until the coin's \
				exit or this forfeit's refund is final")?;
		}
	}
	s.delete_meta(&round_refused_key(pid))?;
	s.set_participation(pid, why, None, None)
}

/// Where the wallet marks a coin the operator gave back while a forfeit the
/// wallet signed for it could still be claimed (D75): held `forfeited` until
/// the round of that forfeit is gone. The value is the participation.
pub(crate) fn given_back_key(leaf_id: &str) -> String {
	format!("given_back_{}", leaf_id)
}

/// What participation `body` wants of `asset` in plain leaves of the
/// wallet's own, which pay anything once taken (not an order's or a
/// channel's): a refresh's new value after its fee; nothing for an
/// offboard's outputs, which leave the Arca. `None` when an output of
/// `asset` states no value the wallet can read.
pub(crate) fn plain_wanted(body: &Value, asset: AssetId) -> Option<u64> {
	let asset = asset.to_string();
	let plain = |l: &Value| ["order", "channel"].iter().all(|k| l.get(*k).is_none_or(Value::is_null));
	let value = |o: &Value| o["value"].as_str().and_then(|v| v.parse::<u64>().ok()).or_else(|| o["value"].as_u64());
	let mut wanted = 0u64;
	for o in body["outputs"].as_array().into_iter().flatten() {
		let (out, leaf) = match (o.get("leaf"), o.get("offboard")) {
			(Some(l), _) => (l, true),
			(None, Some(f)) => (f, false),
			_ => continue,
		};
		if out["asset"].as_str() != Some(asset.as_str()) {
			continue;
		}
		let v = value(out)?;
		if leaf && plain(out) {
			wanted = wanted.saturating_add(v);
		}
	}
	Some(wanted)
}

/// Where the wallet marks a participation of its own whose round it refused
/// in the forfeit step ([`Wallet::refused_round`]): the round's txid. Read
/// only while the participation is still open before its forfeits
/// (`pending`, or `issued` as a restore records it); the step that
/// completes it takes the mark away.
pub(crate) fn round_refused_key(pid: &str) -> String {
	format!("round_refused_{}", pid)
}

/// The states of a forfeit decided by a final spend of its output, which the
/// wallet still looks at until its new leaves' batch has expired: `refunded`
/// (the wallet's refund final), `claimed` (the operator's claim final). A
/// rollback that leaves that spend not final makes it undecided again.
pub(crate) const DECIDED: [&str; 2] = ["refunded", "claimed"];

/// The state of a coin given up in a participation whose new leaves the
/// wallet took without signing anything for them, and of which it holds no
/// forfeit of its own ([`Wallet::take_unsigned`]): the operator's history
/// says it went into that round, which the wallet does not take as spending
/// it. It counts in no balance and pays nothing; it can still be exited.
/// Should that round be lost, it is given up to the participation's next
/// run again (`given`), as every coin of it is.
pub const HANDED: &str = "handed";

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn an_open_participation_belongs_to_this_store_until_it_ends() {
		let _serial = super::super::chain::gap_serial();
		let (w, _, _, _, _, dir) = super::super::pay::tests::margin_bound_fixture_with(
			"in-use-own-participation", &[], 150, Some(5), None, 25, json!({}),
		);
		w.store.put_participation("own", "{}", "[\"coin\"]", "[]").unwrap();
		for state in ["submitting", "pending", "issued", "forfeiting", "withdrawn"] {
			w.store.set_participation("own", state, None, None).unwrap();
			assert!(w.given_in_open_participation("coin").unwrap(), "{}", state);
			assert!(!w.given_in_open_participation("other").unwrap(), "{}", state);
		}
		for state in ["released", "void", "expired", "refused", "lost"] {
			w.store.set_participation("own", state, None, None).unwrap();
			assert!(!w.given_in_open_participation("coin").unwrap(), "{}", state);
		}
		w.store.put_participation("broken", "{}", "invalid", "[]").unwrap();
		assert!(matches!(w.given_in_open_participation("coin"), Err(Error::Store(_))));
		let _ = std::fs::remove_dir_all(dir);
	}

	/// A tree the testnet's operator published, rebuilt by the wallet as it
	/// rebuilds one before its forfeits, with its one leaf's record and a
	/// policy whose terms that leaf meets, so that only the reserves decide.
	fn published_leaf(json: &str) -> (Batch, arca_covenant::LeafRecord, WalletPolicy) {
		let t: Value = serde_json::from_str(json).unwrap();
		let batch = rebuild_batch(&t).unwrap();
		let NewRecord::Tree(record) = NewRecord::of(&batch, 0) else { panic!("a tree leaf") };
		let Batch::Tree(tree) = &batch else { panic!("a tree") };
		let policy = WalletPolicy {
			horizon: 0,
			min_exit_delay: RelativeTime::from_units(1).unwrap(),
			max_exit_delay: RelativeTime::from_units(u16::MAX).unwrap(),
			min_notice: RelativeTime::from_units(1).unwrap(),
			..WalletPolicy::new(tree.params().chain, tree.params().schedule.operator, MedianTime::from_consensus(500_000_000).unwrap())
		};
		(batch, record, policy)
	}

	/// The wallet's rule now: the published rule checked against the wallet's
	/// floor `f`, then each reserve paying its spend at `f`.
	fn accepts(batch: &Batch, record: &arca_covenant::LeafRecord, policy: &WalletPolicy, f: u64) -> Result<(), String> {
		let min_reserve = super::super::wallet::round_leaf_floor(batch.reserve(), Some(f))?;
		WalletPolicy { min_reserve, ..policy.clone() }.check(record).map_err(|e| e.to_string())
	}

	/// The two trees a wallet refused on the testnet on 2026-11-12 (arca
	/// #868), as the operator publishes them. Round 58140a07…: built at 4
	/// times a floor of 571, so level 0 keeps 592 for its 259 vB unroll; the
	/// maker's node read 572 to 575 for three minutes, and its rule of 4 times
	/// its own floor asked 596. Round db07379a…: built on 2026-10-31 at 4 times
	/// 267, so 280; a restored wallet checked it on 2026-11-12 at that day's
	/// floor of 568 to 571 (the asset's rate had halved) and asked 592. Under
	/// the old rule both refuse exactly as on the testnet. Under the rule now
	/// the first passes while the wallet's floor is at most a third above 571,
	/// and is refused beyond; so is the same tree published at a floor of 143,
	/// which keeps 152 on level 0. The second, twelve days and a halving
	/// later, is beyond what the wallet signs a forfeit for, and passes every
	/// other check with one-atom reserves, which is how a final round's leaf
	/// is taken unsigned.
	#[test]
	fn the_two_refused_testnet_trees_against_the_wallets_floor_now() {
		use arca_covenant::{RecordError, ReserveFloor, ReserveRule};
		use super::super::wallet::RESERVE_MULTIPLE;
		let old = |policy: &WalletPolicy, f: u64| WalletPolicy { min_reserve: ReserveFloor::FeeRate { floor_per_kvb: f, multiple: RESERVE_MULTIPLE },
			..policy.clone() };

		let case1 = include_str!("testdata/round_58140a07_batch0.json");
		let (batch, record, policy) = published_leaf(case1);
		assert_eq!(batch.reserve(), ReserveRule::FeeRate { floor_per_kvb: 571, multiple: 4 });
		assert_eq!(record.upper.iter().map(|u| u.reserve).chain([record.lowest.reserve]).collect::<Vec<_>>(), vec![592]);
		assert!(old(&policy, 571).check(&record).is_ok(), "the operator's own floor");
		assert_eq!(old(&policy, 575).check(&record).unwrap_err(), RecordError::NodeReserve { level: 0, reserve: 592, min: 596 },
			"the refusal seen at 13:06Z");
		for f in [571, 572, 575, 600, 761] {
			accepts(&batch, &record, &policy, f).unwrap_or_else(|e| panic!("floor {}: {}", f, e));
		}
		let first = (571..10_000).find(|f| accepts(&batch, &record, &policy, *f).is_err()).unwrap();
		assert_eq!(first, 762, "a third above 571: 4 × 571 < 3 × 762");
		let e = accepts(&batch, &record, &policy, first).unwrap_err();
		assert!(e.contains("keeps less than 3 times"), "{}", e);
		assert!(super::super::wallet::is_reserve_refusal(&e), "declined as a reserve refusal: {}", e);

		// The same round published at a floor of 143: rebuilt, it keeps 152
		// on level 0, and a wallet whose floor is 571 refuses it.
		let mut low: Value = serde_json::from_str(case1).unwrap();
		low["reserve"]["fee_rate"]["floor_per_kvb"] = json!("143");
		low.as_object_mut().unwrap().remove("nodes");
		for l in low["leaves"].as_array_mut().unwrap() {
			l.as_object_mut().unwrap().remove("leaf_id");
		}
		let (batch, record, policy) = published_leaf(&low.to_string());
		assert_eq!(record.upper.iter().map(|u| u.reserve).chain([record.lowest.reserve]).collect::<Vec<_>>(), vec![152]);
		let e = accepts(&batch, &record, &policy, 571).unwrap_err();
		assert!(e.contains("built at 4 times a floor of 143") && e.contains("keeps less than 3 times"), "{}", e);
		assert!(accepts(&batch, &record, &policy, 190).is_ok(), "143 × 4 keeps 3 × 190");

		let (batch, record, policy) = published_leaf(include_str!("testdata/round_db07379a_batch0.json"));
		assert_eq!(batch.reserve(), ReserveRule::FeeRate { floor_per_kvb: 267, multiple: 4 });
		assert_eq!(old(&policy, 571).check(&record).unwrap_err(), RecordError::NodeReserve { level: 0, reserve: 280, min: 592 },
			"the refusal seen at 19:08Z");
		for f in [267, 300, 356] {
			accepts(&batch, &record, &policy, f).unwrap_or_else(|e| panic!("floor {}: {}", f, e));
		}
		let e = accepts(&batch, &record, &policy, 571).unwrap_err();
		assert!(super::super::wallet::is_reserve_refusal(&e), "a halving later, the wallet signs nothing for it: {}", e);
		// Nothing signed for it, the leaf is checked with one-atom reserves and
		// every other term, and passes: in a round final at the wallet's node
		// and released by the operator it is taken (`take_unsigned`).
		WalletPolicy { min_reserve: ReserveFloor::Atoms(1), ..policy.clone() }.check(&record).unwrap();
	}

	/// A record of a leaf the wallet takes, of each kind, read back by its
	/// first byte: an accumulator record of a batch with a sweep (version 1)
	/// and of one without (version 4), and a tree leaf record (version 2 or
	/// 3), none taken for another kind.
	#[test]
	fn records_of_every_kind_are_read_back_as_their_kind() {
		use arca_covenant::accumulator::{Accumulator, AccumulatorParams};
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		let secp = elements::secp256k1_zkp::Secp256k1::new();
		let key = |n: u8| elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[n; 32]).unwrap().x_only_public_key().0;
		let chain = Chain::new(elements::BlockHash::from_byte_array([9; 32]));
		let asset = AssetId::from_slice(&[3; 32]).unwrap();
		let delay = RelativeTime::from_seconds_ceil(36 * 3600).unwrap();
		let leaves: Vec<LeafSpec> = (0..4u8).map(|i| LeafSpec {
			template: arca_covenant::Template::Vtxo1, owner: key(10 + i), value: 100_000, owner_nonce: [20 + i; 32],
			operator_nonce: [30 + i; 32], exit_delay: delay, unlock_hash: [40 + i; 32], htlc: None, order: None, landing: None,
			channel: None, claim: None,
		}).collect();
		let s = key(1);
		let swept = ClockSchedule::new(AssetId::from_slice(&[5; 32]).unwrap(), s, delay, vec![MedianTime::from_consensus(1_800_000_000).unwrap()])
			.unwrap();
		let reserve = ReserveRule::Fixed { node: 1_000, entry: 1_000 };
		for (schedule, version) in [(swept.clone(), 1u8), (ClockSchedule::never(s), 4u8)] {
			let acc = Accumulator::build(AccumulatorParams { asset, chain, schedule, burn: false, reserve, min_leaf: 1 }, &leaves).unwrap();
			let b = acc.record(1).to_bytes().unwrap();
			assert_eq!(b[0], version);
			assert!(matches!(NewRecord::from_bytes(&b), Ok(NewRecord::Accumulator(r)) if r == acc.record(1)), "accumulator, version {}", version);
		}
		for (schedule, version) in [(swept, 2u8), (ClockSchedule::never(s), 3u8)] {
			let tree = Tree::build(TreeParams { asset, chain, schedule, burn: false, delegated_reclaim: false, radix: 4, reserve, min_leaf: 1 },
				&leaves).unwrap();
			let b = tree.record(1).to_bytes().unwrap();
			assert_eq!(b[0], version);
			assert!(matches!(NewRecord::from_bytes(&b), Ok(NewRecord::Tree(r)) if r == tree.record(1)), "tree, version {}", version);
		}
	}

	#[test]
	fn a_refresh_in_pieces_keeps_every_leaf_at_most_a_piece_but_the_rest() {
		// Four pieces and a reserve of the rest.
		assert_eq!(super::pieces_of(1_000, 100, 4, 10).unwrap(), vec![100, 100, 100, 100, 600]);
		// As many pieces as the value holds: the rest is below a piece.
		assert_eq!(super::pieces_of(450, 100, 14, 10).unwrap(), vec![100, 100, 100, 100, 50]);
		// A rest below the smallest leaf: the last piece and it are halved.
		assert_eq!(super::pieces_of(405, 100, 14, 10).unwrap(), vec![100, 100, 100, 53, 52]);
		// Exactly whole pieces.
		assert_eq!(super::pieces_of(300, 100, 14, 10).unwrap(), vec![100, 100, 100]);
		// Less than one piece: one leaf.
		assert_eq!(super::pieces_of(70, 100, 4, 10).unwrap(), vec![70]);
		// At most MAX_PIECES pieces, whatever is asked; never above 16 leaves.
		let v = super::pieces_of(10_000, 100, 99, 10).unwrap();
		assert_eq!(v.len(), super::MAX_PIECES + 1);
		assert_eq!(v.iter().sum::<u64>(), 10_000);
		// Every value adds up and no leaf but a reserve rest is above the piece.
		for value in [10u64, 99, 100, 101, 109, 110, 199, 200, 205, 1_401, 1_405, 1_499, 1_500, 1_509] {
			let v = super::pieces_of(value, 100, 14, 10).unwrap();
			assert_eq!(v.iter().sum::<u64>(), value, "{}", value);
			assert!(v.iter().all(|x| *x >= 10), "{} {:?}", value, v);
			assert!(v.len() <= 16, "{} {:?}", value, v);
			let whole = value / 100 <= 14;
			assert!(!whole || v.iter().all(|x| *x <= 100), "{} {:?}", value, v);
		}
		// A piece below twice the smallest leaf, or a value below it, is refused.
		assert!(super::pieces_of(1_000, 19, 4, 10).is_err());
		assert!(super::pieces_of(9, 100, 4, 10).is_err());
	}

	#[test]
	fn a_refresh_of_more_coins_than_one_participation_takes_is_split() {
		let a = AssetId::from_slice(&[1; 32]).unwrap();
		let b = AssetId::from_slice(&[2; 32]).unwrap();
		// 40 coins of a (value 100 + k, fee 1 each) and 3 of b.
		let mut assets = vec![];
		let mut coins = vec![];
		let mut per: BTreeMap<AssetId, (u64, u64)> = BTreeMap::new();
		for k in 0..43u64 {
			let asset = if k < 40 { a } else { b };
			assets.push(asset);
			coins.push(json!({"value": (100 + k).to_string(), "fee": "1"}));
			let e = per.entry(asset).or_default();
			e.0 += 100 + k;
			e.1 += 1;
		}
		let parts = participation_parts(&per, &assets, &coins, false);
		let sizes: Vec<(AssetId, usize)> = parts.iter().map(|p| (p.0, p.3.len())).collect();
		assert_eq!(sizes, vec![(a, 16), (a, 16), (a, 8), (b, 3)], "at most {} coins a participation", MAX_GIVEN);
		for (asset, total, fee, idx) in &parts {
			assert!(idx.iter().all(|k| assets[*k] == *asset));
			assert_eq!(*total, idx.iter().map(|k| 100 + *k as u64).sum::<u64>());
			assert_eq!(*fee, idx.len() as u64);
		}
		assert_eq!(parts.iter().filter(|p| p.0 == a).map(|p| p.1).sum::<u64>(), per[&a].0, "every coin given up once");
		// A channel leaf is one participation, whatever it gives up.
		assert_eq!(participation_parts(&per, &assets, &coins, true).len(), 2);
	}

	#[test]
	fn a_forfeits_margin_is_bounded_by_the_wallets_own_floor_and_the_coins_value() {
		let key = |b: u8| elements::secp256k1_zkp::Keypair::from_seckey_slice(&elements::secp256k1_zkp::Secp256k1::new(), &[b; 32])
			.unwrap().x_only_public_key().0;
		let units = |u: u16| RelativeTime::from_units(u).unwrap();
		let asset = AssetId::from_slice(&[1; 32]).unwrap();
		let leaf = arca_covenant::BoardRecord { template: Template::Board1, owner: key(3), owner_nonce: [4; 32], operator_nonce: [5; 32],
			exit_delay: units(254), asset, value: 1_000_000, chain: Chain::new(elements::BlockHash::all_zeros()), operator: key(6), landing: None }.leaf();
		let most = |value: u64, floor| forfeit_margin_most(leaf, (asset, value), LeafId([7; 32]), units(270), floor).unwrap();
		// The operator's price of the same forfeit at the same floor passes,
		// with a third over it and no more.
		let sig = super::super::pay::dummy_sig();
		let vsize = Forfeit::new(leaf, (asset, 1_000_000), LeafId([7; 32]), [0; 32], connector_asset(Txid::all_zeros(), 0), units(270), 1).unwrap()
			.tx(OutPoint::default(), &Pair { operator: sig, owner: sig }, &FeeSource::Reserve).unwrap().tx.vsize();
		let asked = margin_for(vsize, 1_000, MARGIN_MULTIPLE);
		assert_eq!(most(1_000_000, Some(1_000)), asked + asked.div_ceil(3));
		// The fee does not shrink with the coin: a small one's forfeit passes
		// at the same price, above a hundredth of it.
		assert_eq!(most(41_000, Some(1_000)), most(1_000_000, Some(1_000)));
		assert!(!fee_within(asked, 41_000, DEFAULT_MAX_FEE_PPM) && asked <= most(41_000, Some(1_000)));
		// Never past a quarter of the coin, whatever the floor.
		assert_eq!(most(1_000_000, Some(250_000)), 250_000);
		assert_eq!(most(1_000_000, Some(u64::MAX)), 250_000);
		assert_eq!(most(41_000, Some(u64::MAX)), 10_250);
		// So never the coin but an atom, however small it is.
		for value in (2..100).chain([1_000, 41_000, u64::MAX]) {
			for floor in [0, 1, 1_000, u64::MAX] {
				assert!(most(value, Some(floor)) < value - 1, "{} at {}", value, floor);
			}
		}
		// One atom where the node takes no fee in the asset.
		assert_eq!(most(1_000_000, None), 1);
		assert_eq!(most(50, None), 1);
	}

	#[test]
	fn a_batch_agrees_with_the_profile_its_operator_states() {
		let z = AssetId::from_slice(&[7; 32]).unwrap();
		let x = AssetId::from_slice(&[8; 32]).unwrap();
		let info = json!({"assets": [
			{"asset": z.to_string(), "issuer": {"limiter": "00"}},
			{"asset": x.to_string()},
		]});
		assert_eq!(profile_agrees(&info, z, true), Ok(()), "issuer-operated, burn-only");
		assert_eq!(profile_agrees(&info, x, false), Ok(()), "open, the operator's sweep");
		let e = profile_agrees(&info, z, false).unwrap_err();
		assert!(e.contains("issuer-operated") && e.contains("pays the operator"), "{}", e);
		let e = profile_agrees(&info, x, true).unwrap_err();
		assert!(e.contains("burn-only") && e.contains("no issuer-operated asset"), "{}", e);
		// An asset `info` does not list is served as no issuer-operated asset.
		let y = AssetId::from_slice(&[9; 32]).unwrap();
		assert_eq!(profile_agrees(&info, y, false), Ok(()));
		assert!(profile_agrees(&info, y, true).is_err());
		assert!(profile_agrees(&json!({}), z, true).is_err(), "no asset list at all");
		// `issuer: null` is no statement of the profile.
		let null = json!({"assets": [{"asset": z.to_string(), "issuer": null}]});
		assert!(profile_agrees(&null, z, true).is_err());
		assert_eq!(profile_agrees(&null, z, false), Ok(()));
	}

	#[test]
	fn a_new_leaf_is_a_resting_order_only_where_asked_and_on_its_terms() {
		use arca_covenant::order::{OrderLeafTerms, OrderTerms, SeqdexOrder};
		let key = |b: u8| elements::secp256k1_zkp::Keypair::from_seckey_slice(&elements::secp256k1_zkp::Secp256k1::new(), &[b; 32])
			.unwrap().x_only_public_key().0;
		let (a, b) = (AssetId::from_slice(&[1; 32]).unwrap(), AssetId::from_slice(&[2; 32]).unwrap());
		let terms = OrderLeafTerms {
			landed: SeqdexOrder { terms: OrderTerms { asset_a: a, asset_b: b, rate_num: 2, rate_den: 1, min_lot: 10 }, maker: [7; 32],
				expiry: 1_800_000_000, refund_key: key(3), version: arca_covenant::order::SeqdexVersion::V2 },
			credits: [key(4).serialize(), key(5).serialize(), key(6).serialize(), key(8).serialize()],
		};
		let plain = json!({"nonce": "00", "asset": a.to_string(), "value": "1"});
		let asked = json!({"nonce": "00", "asset": a.to_string(), "value": "1", "order": arca_covenant::record_json::order_terms_json(&terms)});
		assert!(order_as_asked(&plain, Template::Vtxo1, None).is_ok(), "a plain leaf where a plain leaf was asked for");
		assert!(order_as_asked(&asked, Template::Vtxo1, None).is_err(), "a plain leaf where an order was asked for");
		assert!(order_as_asked(&asked, Template::Order3, Some(&terms)).is_ok(), "the order asked for");
		let mut old = terms;
		old.landed.version = arca_covenant::order::SeqdexVersion::V1;
		assert!(order_as_asked(&asked, Template::Order2, Some(&old)).is_err(), "an order-2 leaf where order-3 was asked for");
		let e = order_as_asked(&plain, Template::Order3, Some(&terms)).unwrap_err();
		println!("an order the wallet did not ask for: {}", e);
		assert!(e.contains("a resting order on terms"), "{}", e);
		let mut other = terms;
		other.credits[0] = key(9).serialize();
		assert!(order_as_asked(&asked, Template::Order3, Some(&other)).is_err(), "an order with another credit key");
		other = terms;
		other.landed.terms.rate_num = 1;
		assert!(order_as_asked(&asked, Template::Order3, Some(&other)).is_err(), "an order at another price");
	}

	#[test]
	fn a_fee_is_bounded_in_millionths_of_its_coin() {
		assert!(fee_within(20_000, 2_000_000, DEFAULT_MAX_FEE_PPM));
		assert!(!fee_within(20_001, 2_000_000, DEFAULT_MAX_FEE_PPM));
		assert!(!fee_within(1_000_000, 2_000_000, DEFAULT_MAX_FEE_PPM));
		assert!(fee_within(1_000_000, 2_000_000, 500_000));
		// Nothing at all in the free window, unless raised.
		assert!(fee_within(0, 2_000_000, 0));
		assert!(!fee_within(1, 2_000_000, 0));
		// No overflow at the extremes.
		assert!(fee_within(u64::MAX, u64::MAX, 1_000_000));
		assert!(!fee_within(u64::MAX, 1, u64::MAX / 2));
		assert_eq!(ppm_of(1_000_000, 2_000_000), 500_000);
	}

	#[test]
	fn the_free_window_is_the_two_days_before_the_exit_deadline() {
		let e = 2_000_000_000u32;
		let deadline = WalletPolicy::EXIT_DEADLINE;
		assert!(!in_free_window(e, e - deadline - FREE_WINDOW - 1));
		assert!(in_free_window(e, e - deadline - FREE_WINDOW));
		assert!(in_free_window(e, e - deadline));
		// A coin with no expiry known yet: a board in no block.
		assert!(!in_free_window(u32::MAX, e));
	}

	#[test]
	fn a_published_fee_above_the_coin_is_capped_not_wrapped() {
		let fees = json!({"refresh_ppm": u64::MAX, "free_window_seconds": 0, "full_after_seconds": 1});
		let fee = refresh_fee(&fees, 2_000_000, u32::MAX, 0);
		assert!(fee > 2_000_000);
		assert!(!fee_within(fee, 2_000_000, DEFAULT_MAX_FEE_PPM));
		assert!(2_000_000u64.checked_sub(fee).is_none());
	}

	/// The tree of round 58140a07… as the testnet's operator published it,
	/// its signer's record without the signer's signature (no test wallet's
	/// signer made it), and the round's txid.
	fn published_tree() -> (Value, String) {
		let mut t: Value = serde_json::from_str(include_str!("testdata/round_58140a07_batch0.json")).unwrap();
		t["signer_record"].as_object_mut().unwrap().remove("signature");
		let txid = t["round_txid"].as_str().unwrap().to_string();
		(t, txid)
	}

	/// How many times the operator was asked for a tree, of the requests it
	/// answered (`asked`).
	fn trees_asked(asked: &std::sync::Mutex<Vec<String>>) -> usize {
		asked.lock().unwrap().iter().filter(|p| p.as_str() == "/v1/tree").count()
	}

	/// Each leaf of `batch`, as its record encodes it.
	fn records(batch: &Batch) -> Vec<Vec<u8>> {
		(0..batch.len()).map(|i| NewRecord::of(batch, i).to_bytes().unwrap()).collect()
	}

	/// A call of `sync` reads, witnesses and rebuilds a round's batch once
	/// for all the participations in the round, and outside one at every ask
	/// (arca #946: a refresh of hundreds of coins in one round read and
	/// rebuilt the round's whole tree once for each of its participations,
	/// minutes a `sync`, and half an hour of the catch-up scenario). A read
	/// again on purpose (`fresh`) asks the operator again; a tree of another
	/// round is refused, and nothing of it is kept.
	#[test]
	fn a_rounds_batch_is_read_once_a_call_of_sync_and_at_every_ask_outside_one() {
		let (t, txid) = published_tree();
		let built = records(&rebuild_batch(&t).unwrap());
		let (url, asked) = super::super::wallet::operator_counting(t.clone());
		let w = super::super::wallet::wallet_for_tests(&url);
		let vout = json!(0);
		// Outside a call of `sync`: read at every ask, nothing kept.
		for n in 1..=2 {
			let (batch, preimages) = w.batch_read(&txid, &vout, false).unwrap();
			assert_eq!(records(&batch), built);
			assert_eq!(preimages, tree_preimages(&t));
			assert_eq!(trees_asked(&asked), n);
		}
		assert!(w.trees_read.borrow().is_none());
		// In a call of `sync`, which keeps the reads for the call: the batch
		// of a round of a hundred participations is read once.
		*w.trees_read.borrow_mut() = Some(Default::default());
		for _ in 0..100 {
			let (batch, preimages) = w.batch_read(&txid, &vout, false).unwrap();
			assert_eq!(records(&batch), built);
			assert_eq!(preimages, tree_preimages(&t));
		}
		assert_eq!(trees_asked(&asked), 3, "one read for the call");
		w.batch_read(&txid, &vout, true).unwrap();
		assert_eq!(trees_asked(&asked), 4, "a read again on purpose");
		w.batch_read(&txid, &vout, false).unwrap();
		assert_eq!(trees_asked(&asked), 4, "and kept");
		// Another batch of the round is read for itself.
		w.batch_read(&txid, &json!(1), false).unwrap();
		assert_eq!(trees_asked(&asked), 5);
		// The tree served is of another round than the one asked.
		let other = "11".repeat(32);
		for n in 1..=2 {
			match w.batch_read(&other, &vout, false) {
				Err(Error::Refused(m)) => assert!(m.contains("another round"), "{}", m),
				r => panic!("a tree of another round taken: {:?}", r.map(|_| ())),
			}
			assert_eq!(trees_asked(&asked), 5 + n, "nothing kept of a refused read");
		}
	}

	/// A participation the operator released takes its preimage from the
	/// round's tree as read for another participation in the same call of
	/// `sync` when that read carries it, and reads the tree again when it
	/// does not (it was read before the operator released this one): a kept
	/// read never hides a preimage the operator publishes now, and lends
	/// none that does not open the leaves. Outside a call of `sync` the tree
	/// is read at every ask.
	#[test]
	fn a_released_preimage_comes_from_a_kept_read_that_carries_it_or_a_read_again() {
		let (t, txid) = published_tree();
		let preimage = unhex32(t["leaves"][0]["preimage"].as_str().unwrap()).unwrap();
		let unlock = sha256::Hash::hash(&preimage).to_byte_array();
		assert_eq!(hex(&unlock), t["leaves"][0]["unlock_hash"].as_str().unwrap(), "the published leaf's own unlock hash");
		let (url, asked) = super::super::wallet::operator_counting(t.clone());
		let w = super::super::wallet::wallet_for_tests(&url);
		*w.trees_read.borrow_mut() = Some(Default::default());
		// Kept from a read before the operator released this participation:
		// another's preimage alone.
		w.trees_read.borrow_mut().as_mut().unwrap().insert((txid.clone(), "0".into()), TreeRead { preimages: vec![[7; 32]], batch: None });
		assert_eq!(w.released_preimage(&txid, 0, &unlock).unwrap(), Some(preimage));
		assert_eq!(trees_asked(&asked), 1, "read again: the kept read lacks it");
		assert_eq!(w.released_preimage(&txid, 0, &unlock).unwrap(), Some(preimage));
		assert_eq!(trees_asked(&asked), 1, "the read kept now carries it");
		// A read for a preimage alone is neither witnessed nor rebuilt: the
		// batch is read for the forfeits all the same, then kept.
		w.batch_read(&txid, &json!(0), false).unwrap();
		w.batch_read(&txid, &json!(0), false).unwrap();
		assert_eq!(trees_asked(&asked), 2);
		assert_eq!(w.released_preimage(&txid, 0, &unlock).unwrap(), Some(preimage));
		assert_eq!(trees_asked(&asked), 2);
		// Leaves no published preimage opens: read again at every ask, and
		// nothing taken.
		for n in 1..=2 {
			assert_eq!(w.released_preimage(&txid, 0, &[9; 32]).unwrap(), None);
			assert_eq!(trees_asked(&asked), 2 + n);
		}
		assert!(matches!(w.released_preimage(&"11".repeat(32), 0, &unlock), Err(Error::Refused(m)) if m.contains("another round")));
		// A full cache must still resolve a missing tree and stay bounded.
		*w.trees_read.borrow_mut() = Some((0..SYNC_TREE_CACHE_MAX)
			.map(|n| ((format!("old-{n}"), "0".into()), TreeRead::default())).collect());
		assert_eq!(w.released_preimage(&txid, 0, &unlock).unwrap(), Some(preimage));
		assert_eq!(w.trees_read.borrow().as_ref().unwrap().len(), SYNC_TREE_CACHE_MAX);
		// Outside a call of `sync`: read at every ask.
		*w.trees_read.borrow_mut() = None;
		let before = trees_asked(&asked);
		for n in 1..=2 {
			assert_eq!(w.released_preimage(&txid, 0, &unlock).unwrap(), Some(preimage));
			assert_eq!(trees_asked(&asked), before + n);
		}
	}

	/// A call of `sync` keeps no read of a batch past its end, however it
	/// ended (here, an operator and a node it cannot reach): the next call,
	/// the next slice of the same pass, or another command reads the batch
	/// again.
	#[test]
	fn a_call_of_sync_keeps_no_read_of_a_batch_past_its_end() {
		let mut w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1");
		w.witness_patience = std::time::Duration::ZERO;
		*w.trees_read.borrow_mut() = Some([(("aa".repeat(32), "0".to_string()), TreeRead::default())].into_iter().collect());
		let _ = w.sync_parts(false, false);
		assert!(w.trees_read.borrow().is_none());
	}

	/// `watch_forfeits` prefetches finality in batched JSON-RPC requests for
	/// all decided forfeits whose new leaves have not expired yet, avoiding
	/// O(N) unbatched `getrawtransaction`/`getblockheader` round-trips while
	/// still flipping non-final spends back to undecided (`claiming`/`refunding`)
	/// and restoring an `exited` refunded coin back to `forfeited`.
	#[test]
	fn watch_forfeits_batches_decided_finality_prefetches() {
		let _serial = super::super::chain::gap_serial();
		use std::collections::HashMap;
		use std::io::{BufRead, BufReader, Read, Write};
		use std::sync::{Arc, Mutex};
		use elements::hashes::Hash;

		let make_block = |height: u32, prev: elements::BlockHash, nonce: u32| -> (elements::Block, elements::Txid) {
			let tx = elements::Transaction {
				version: 2,
				lock_time: elements::LockTime::from_consensus(nonce),
				input: vec![elements::TxIn {
					previous_output: elements::OutPoint::null(),
					is_pegin: false,
					script_sig: elements::Script::from(vec![0x04, (height & 0xff) as u8, ((height >> 8) & 0xff) as u8, (nonce & 0xff) as u8, 0x00]),
					sequence: elements::Sequence::MAX,
					asset_issuance: Default::default(),
					witness: Default::default(),
				}],
				output: vec![],
			};
			let txid = tx.txid();
			let blk = elements::Block {
				header: elements::BlockHeader {
					version: 0x20000000,
					prev_blockhash: prev,
					merkle_root: elements::TxMerkleNode::from_byte_array(txid.to_byte_array()),
					time: 1_800_000_000 + height * 60,
					height,
					ext: Default::default(),
					bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
					pos_witness: None,
				},
				txdata: vec![tx],
			};
			(blk, txid)
		};

		let genesis = elements::BlockHash::all_zeros();
		let (b1, tx1) = make_block(100, genesis, 1);
		let (b2, tx2) = make_block(101, b1.block_hash(), 2);
		let (b3, tx3) = make_block(102, b2.block_hash(), 3);
		let (b4, tx4) = make_block(103, b3.block_hash(), 4);
		let (b5, tx5) = make_block(104, b4.block_hash(), 5);
		let (btip, _) = make_block(105, b5.block_hash(), 6);
		let (h1, h2, h3, h4, h5, htip) = (b1.block_hash(), b2.block_hash(), b3.block_hash(), b4.block_hash(), b5.block_hash(), btip.block_hash());
		let tx_expired = elements::Txid::from_byte_array([0xee; 32]);

		let by_tx: HashMap<String, (String, i64)> = HashMap::from([
			(tx1.to_string(), (h1.to_string(), 6)),
			(tx2.to_string(), (h2.to_string(), 5)),
			(tx3.to_string(), (h3.to_string(), 4)),
			(tx4.to_string(), (h4.to_string(), 3)),
			(tx5.to_string(), (h5.to_string(), 2)),
		]);
		let by_blk: HashMap<String, (u64, bool, String, String)> = HashMap::from([
			(h1.to_string(), (100, true, hex(&elements::encode::serialize(&b1)), hex(&elements::encode::serialize(&b1.header)))),
			(h2.to_string(), (101, true, hex(&elements::encode::serialize(&b2)), hex(&elements::encode::serialize(&b2.header)))),
			(h3.to_string(), (102, true, hex(&elements::encode::serialize(&b3)), hex(&elements::encode::serialize(&b3.header)))),
			// tx4 (claimed) and tx5 (refunded) sit in non-final blocks: recheck_decided must revert both.
			(h4.to_string(), (103, false, hex(&elements::encode::serialize(&b4)), hex(&elements::encode::serialize(&b4.header)))),
			(h5.to_string(), (104, false, hex(&elements::encode::serialize(&b5)), hex(&elements::encode::serialize(&b5.header)))),
			(htip.to_string(), (105, true, String::new(), hex(&elements::encode::serialize(&btip.header)))),
		]);
		let by_height: HashMap<u64, String> = HashMap::from([
			(100, h1.to_string()), (101, h2.to_string()), (102, h3.to_string()),
			(103, h4.to_string()), (104, h5.to_string()), (105, htip.to_string()),
		]);
		let htip_s = htip.to_string();
		let expired_asked = Arc::new(Mutex::new(false));
		let expired_asked_srv = expired_asked.clone();
		let tx_expired_s = tx_expired.to_string();

		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let node_url = format!("http://{}", listener.local_addr().unwrap());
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
				let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let handle = |call: &Value| -> Value {
					let id = call["id"].clone();
					let method = call["method"].as_str().unwrap_or("");
					let params = call["params"].as_array().cloned().unwrap_or_default();
					let res = match method {
						"getblockchaininfo" => json!({
							"chain": "test", "blocks": 105u64, "headers": 105u64,
							"bestblockhash": htip_s, "mediantime": 1_800_006_300u64, "initialblockdownload": false,
						}),
						"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
						"getrawmempool" => json!([]),
						"getrawtransaction" => {
							let t = params[0].as_str().unwrap_or("");
							if t == tx_expired_s {
								*expired_asked_srv.lock().unwrap() = true;
							}
							if let Some((bh, confs)) = by_tx.get(t) {
								json!({"txid": t, "blockhash": bh, "confirmations": confs})
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							}
						},
						"getblockheader" => {
							let h = params[0].as_str().unwrap_or("");
							let verbose = params.get(1).and_then(|v| v.as_bool()).unwrap_or(true);
							if let Some((height, posfinal, _, hdr_hex)) = by_blk.get(h) {
								if verbose {
									json!({
										"hash": h, "height": height, "confirmations": (106u64 - height) as i64,
										"mediantime": 1_800_000_000u64 + height * 60,
										"posfinal": posfinal, "anchorstatus": "standing",
										"unresolvedconflict": false, "chain_operational": true, "anchordepth": 1u64,
									})
								} else {
									json!(hdr_hex)
								}
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							}
						},
						"getblock" => {
							let h = params[0].as_str().unwrap_or("");
							if let Some((_, _, blk_hex, _)) = by_blk.get(h) {
								json!(blk_hex)
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							}
						},
						"getblockhash" => {
							let h = params[0].as_u64().unwrap_or(0);
							if let Some(bh) = by_height.get(&h) {
								json!(bh)
							} else {
								return json!({"id": id, "result": null, "error": {"code": -8, "message": "out of range"}});
							}
						},
						_ => Value::Null,
					};
					json!({"id": id, "result": res, "error": null})
				};
				let resp = if let Some(arr) = parsed.as_array() {
					Value::Array(arr.iter().map(handle).collect())
				} else {
					handle(&parsed)
				};
				let s = resp.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", s.len(), s);
			}
		});

		let mut w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1");
		w.chain = super::super::chain::ChainSource::new(&node_url, None, None, None).held_still();
		let round_id = "aa".repeat(32);
		for (idx, (state, spend)) in [
			("refunded", tx1), ("refunded", tx2), ("claimed", tx3), ("claimed", tx4), ("refunded", tx5), ("claimed", tx_expired),
		].into_iter().enumerate() {
			let leaf = format!("{:064x}", idx + 1);
			let pid = format!("p{}", idx);
			w.store.put_participation(&pid, "{}", "[]", "[]").unwrap();
			w.store.put_forfeit(&super::super::store::ForfeitRow {
				leaf_id: leaf.clone(), participation: pid.clone(), round: round_id.clone(),
				connector_vout: 0, unlock_hash: "11".repeat(32), refund_units: 10, margin: 0,
				from_height: 100, state: "signed".into(), note: String::new(),
			}).unwrap();
			w.store.set_forfeit_state(&leaf, &round_id, state, &spend.to_string()).unwrap();
			if idx == 4 {
				// Record an exited coin for leaf 5 so refund rollback must restore it to `forfeited`.
				w.store.put_nonce(&[5; 32], &[5; 32], "board").unwrap();
				w.store.put_coin(&super::super::store::CoinRow {
					leaf_id: leaf.clone(), owner_nonce: [5; 32], kind: "board".into(),
					asset: "00".repeat(32), value: 10_000, record: vec![], salt: [0; 32],
					state: "exited".into(), note: String::new(), expiry: 2_000_000_000,
					bases: vec![], spent_by: None,
				}).unwrap();
			}
			if idx == 5 {
				// Mark the 6th participation's new leaves as already expired (last expiry < tip mediantime).
				w.expiry_cache.borrow_mut().insert((pid, String::new()), 1_700_000_000);
			}
		}

		let events = w.watch_forfeits().unwrap();
		let reverted: Vec<&Value> = events.iter().filter(|e| e.get("was").is_some()).collect();
		assert_eq!(reverted.len(), 2, "only tx4 (claimed->claiming) and tx5 (refunded->refunding) should revert: {:?}", events);
		assert!(reverted.iter().any(|e| e["leaf_id"] == format!("{:064x}", 4) && e["state"] == "claiming" && e["was"] == "claimed"));
		assert!(reverted.iter().any(|e| e["leaf_id"] == format!("{:064x}", 5) && e["state"] == "refunding" && e["was"] == "refunded"));
		// Final decided forfeits (leaves 1, 2, 3) and expired forfeit (leaf 6) must produce zero events and retain their states.
		for idx in [1usize, 2, 3, 6] {
			let leaf = format!("{:064x}", idx);
			assert!(!events.iter().any(|e| e["leaf_id"] == leaf), "unexpected event for leaf {}: {:?}", idx, events);
		}
		assert_eq!(w.store.forfeits_of(&format!("{:064x}", 1)).unwrap()[0].state, "refunded");
		assert_eq!(w.store.forfeits_of(&format!("{:064x}", 2)).unwrap()[0].state, "refunded");
		assert_eq!(w.store.forfeits_of(&format!("{:064x}", 3)).unwrap()[0].state, "claimed");
		assert_eq!(w.store.forfeits_of(&format!("{:064x}", 4)).unwrap()[0].state, "claiming");
		assert_eq!(w.store.forfeits_of(&format!("{:064x}", 5)).unwrap()[0].state, "refunding");
		assert_eq!(w.store.forfeits_of(&format!("{:064x}", 6)).unwrap()[0].state, "claimed");
		assert_eq!(w.store.coin(&format!("{:064x}", 5)).unwrap().unwrap().state, "forfeited",
			"non-final refunded forfeit must restore exited coin to forfeited");
		assert!(!*expired_asked.lock().unwrap(), "expired decided forfeit must not trigger RPC");
		let alone = w.chain.asked_by_method();
		assert_eq!(alone.get("getrawtransaction").copied().unwrap_or(0), 0, "finality lookup must be batched: {:?}", alone);
		assert_eq!(alone.get("getblockheader").copied().unwrap_or(0), 0, "header lookup must be batched: {:?}", alone);
		assert_eq!(alone.get("gettxout").copied().unwrap_or(0), 0, "recheck_decided must not call gettxout: {:?}", alone);
	}

	/// `watch_forfeits` prefetches followed forfeits' rounds in batched
	/// requests and batches multi-input `gone()` checks, avoiding O(N)
	/// unbatched `getrawtransaction`/`gettxout`/`getblockheader` calls while
	/// marking forfeits of lost rounds `void` and leaving standing rounds
	/// `signed`.
	#[test]
	fn watch_forfeits_batches_followed_round_prefetches() {
		let _serial = super::super::chain::gap_serial();
		use std::collections::HashMap;
		use std::io::{BufRead, BufReader, Read, Write};
		use elements::hashes::Hash;
		use arca_covenant::{BoardRecord, CoinRecord, RelativeTime, Template};

		let make_block = |height: u32, prev: elements::BlockHash, txs: Vec<elements::Transaction>| -> (elements::Block, elements::BlockHash) {
			let mut blk = elements::Block {
				header: elements::BlockHeader {
					version: 0x20000000,
					prev_blockhash: prev,
					merkle_root: elements::TxMerkleNode::all_zeros(),
					time: 1_800_000_000 + height * 60,
					height,
					ext: Default::default(),
					bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
					pos_witness: None,
				},
				txdata: txs,
			};
			// Single-tx or multi-tx merkle root via elements::Block::compute_merkle_root equivalent:
			let mut hashes: Vec<[u8; 32]> = blk.txdata.iter().map(|t| t.txid().to_byte_array()).collect();
			while hashes.len() > 1 {
				if hashes.len() % 2 == 1 {
					let last = *hashes.last().unwrap();
					hashes.push(last);
				}
				hashes = hashes.chunks(2).map(|pair| {
					let mut buf = [0u8; 64];
					buf[..32].copy_from_slice(&pair[0]);
					buf[32..].copy_from_slice(&pair[1]);
					elements::hashes::sha256d::Hash::hash(&buf).to_byte_array()
				}).collect();
			}
			blk.header.merkle_root = elements::TxMerkleNode::from_byte_array(hashes[0]);
			let h = blk.block_hash();
			(blk, h)
		};
		let coinbase_tx = |height: u32, nonce: u32| -> elements::Transaction {
			elements::Transaction {
				version: 2,
				lock_time: elements::LockTime::from_consensus(nonce),
				input: vec![elements::TxIn {
					previous_output: elements::OutPoint::null(),
					is_pegin: false,
					script_sig: elements::Script::from(vec![0x04, (height & 0xff) as u8, ((height >> 8) & 0xff) as u8, (nonce & 0xff) as u8, 0x00]),
					sequence: elements::Sequence::MAX,
					asset_issuance: Default::default(),
					witness: Default::default(),
				}],
				output: vec![],
			}
		};

		let mut prev = elements::BlockHash::all_zeros();
		let mut by_tx: HashMap<String, (String, u64)> = HashMap::new();
		let mut by_blk: HashMap<String, (u64, String, String)> = HashMap::new();
		let mut by_height: HashMap<u64, String> = HashMap::new();

		// 4 parent blocks (heights 100..103) feeding an off-chain round (round_lost).
		let mut parent_txids = Vec::new();
		for idx in 0..4u32 {
			let h = 100 + idx;
			let tx = coinbase_tx(h, idx + 1);
			let txid = tx.txid();
			let (blk, bh) = make_block(h, prev, vec![tx]);
			prev = bh;
			parent_txids.push(txid);
			by_tx.insert(txid.to_string(), (bh.to_string(), 108 - h as u64));
			by_blk.insert(bh.to_string(), (h as u64, hex(&elements::encode::serialize(&blk)), hex(&elements::encode::serialize(&blk.header))));
			by_height.insert(h as u64, bh.to_string());
		}
		// Two standing confirmed rounds (heights 104, 105).
		let round_ok_1 = coinbase_tx(104, 104);
		let (b104, h104) = make_block(104, prev, vec![round_ok_1.clone()]);
		prev = h104;
		by_tx.insert(round_ok_1.txid().to_string(), (h104.to_string(), 4));
		by_blk.insert(h104.to_string(), (104, hex(&elements::encode::serialize(&b104)), hex(&elements::encode::serialize(&b104.header))));
		by_height.insert(104, h104.to_string());

		let round_ok_2 = coinbase_tx(105, 105);
		let (b105, h105) = make_block(105, prev, vec![round_ok_2.clone()]);
		prev = h105;
		by_tx.insert(round_ok_2.txid().to_string(), (h105.to_string(), 3));
		by_blk.insert(h105.to_string(), (105, hex(&elements::encode::serialize(&b105)), hex(&elements::encode::serialize(&b105.header))));
		by_height.insert(105, h105.to_string());

		// Rival tx in block 106 spends parent_txids[2]:0, making round_lost permanently gone.
		let rival = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: elements::OutPoint::new(parent_txids[2], 0),
				is_pegin: false,
				script_sig: elements::Script::new(),
				sequence: elements::Sequence::MAX,
				asset_issuance: Default::default(),
				witness: Default::default(),
			}],
			output: vec![],
		};
		let rival_txid = rival.txid();
		let (b106, h106) = make_block(106, prev, vec![coinbase_tx(106, 106), rival]);
		prev = h106;
		by_tx.insert(rival_txid.to_string(), (h106.to_string(), 2));
		by_blk.insert(h106.to_string(), (106, hex(&elements::encode::serialize(&b106)), hex(&elements::encode::serialize(&b106.header))));
		by_height.insert(106, h106.to_string());

		let (btip, htip) = make_block(107, prev, vec![coinbase_tx(107, 107)]);
		by_blk.insert(htip.to_string(), (107, hex(&elements::encode::serialize(&btip)), hex(&elements::encode::serialize(&btip.header))));
		by_height.insert(107, htip.to_string());

		let round_lost = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::from_consensus(42),
			input: parent_txids.iter().map(|t| elements::TxIn {
				previous_output: elements::OutPoint::new(*t, 0),
				is_pegin: false,
				script_sig: elements::Script::new(),
				sequence: elements::Sequence::MAX,
				asset_issuance: Default::default(),
				witness: Default::default(),
			}).collect(),
			output: vec![],
		};
		// Off-chain round whose 3 inputs are all unspent: can still return (stays signed).
		let round_unspent = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::from_consensus(43),
			input: [parent_txids[0], parent_txids[1], parent_txids[3]].iter().map(|t| elements::TxIn {
				previous_output: elements::OutPoint::new(*t, 0),
				is_pegin: false,
				script_sig: elements::Script::new(),
				sequence: elements::Sequence::MAX,
				asset_issuance: Default::default(),
				witness: Default::default(),
			}).collect(),
			output: vec![],
		};

		let spent_parent_str = parent_txids[2].to_string();
		let htip_s = htip.to_string();
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let node_url = format!("http://127.0.0.1:{}/", listener.local_addr().unwrap().port());
		std::thread::spawn(move || {
			let handle = |call: &Value| -> Value {
				let id = call["id"].clone();
				let method = call["method"].as_str().unwrap_or("");
				let params = call["params"].as_array().cloned().unwrap_or_default();
				let res = match method {
					"getblockchaininfo" => json!({
						"chain": "test", "blocks": 107u64, "headers": 107u64,
						"bestblockhash": htip_s, "mediantime": 1_800_006_420u64,
						"initialblockdownload": false,
					}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => json!([]),
					"scantxoutset" => json!({"success": true, "unspents": []}),
					"getmempoolentry" => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not in mempool"}}),
					"gettxout" => {
						let t = params[0].as_str().unwrap_or("");
						if t == spent_parent_str {
							json!(null)
						} else {
							json!({"bestblock": htip_s, "confirmations": 5, "value": 1.0})
						}
					},
					"getrawtransaction" => {
						let t = params[0].as_str().unwrap_or("");
						if let Some((bh, confs)) = by_tx.get(t) {
							json!({"txid": t, "blockhash": bh, "confirmations": confs})
						} else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
						}
					},
					"getblockheader" => {
						let h = params[0].as_str().unwrap_or("");
						let verbose = params.get(1).and_then(|v| v.as_bool()).unwrap_or(true);
						if let Some((height, _, hdr_hex)) = by_blk.get(h) {
							if verbose {
								json!({
									"hash": h, "height": height, "confirmations": (108u64 - height) as i64,
									"mediantime": 1_800_000_000u64 + height * 60, "posfinal": true,
									"anchorstatus": "standing", "unresolvedconflict": false,
									"chain_operational": true, "anchordepth": 1u64,
								})
							} else {
								json!(hdr_hex)
							}
						} else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
						}
					},
					"getblock" => {
						let h = params[0].as_str().unwrap_or("");
						if let Some((_, bhex, _)) = by_blk.get(h) {
							json!(bhex)
						} else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
						}
					},
					"getblockhash" => {
						let height = params[0].as_u64().unwrap_or(0);
						if let Some(h) = by_height.get(&height) {
							json!(h)
						} else {
							return json!({"id": id, "result": null, "error": {"code": -8, "message": "out of range"}});
						}
					},
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
				};
				json!({"id": id, "result": res, "error": null})
			};
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut r = BufReader::new(stream.try_clone().unwrap());
				let mut line = String::new();
				let mut len = 0usize;
				loop {
					line.clear();
					if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" { break; }
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						len = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; len];
				let _ = r.read_exact(&mut body);
				let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let resp = if let Some(arr) = parsed.as_array() {
					Value::Array(arr.iter().map(handle).collect())
				} else {
					handle(&parsed)
				};
				let s = resp.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", s.len(), s);
			}
		});

		let mut w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1");
		w.chain = super::super::chain::ChainSource::new(&node_url, None, None, None).held_still();
		let asset = elements::AssetId::from_slice(&[0x11; 32]).unwrap();
		let delay = RelativeTime::from_seconds_ceil(36 * 3600).unwrap();

		for (idx, round_tx) in [&round_ok_1, &round_ok_2, &round_unspent, &round_lost].into_iter().enumerate() {
			let nonce = [(idx as u8) + 10; 32];
			let owner_x = w.keys.leaf(&nonce).unwrap().x_only_public_key().0;
			let board = BoardRecord {
				template: Template::Board1,
				owner: owner_x,
				owner_nonce: nonce,
				operator_nonce: [(idx as u8) + 20; 32],
				exit_delay: delay,
				asset,
				value: 50_000,
				chain: w.genesis,
				operator: w.operator,
				landing: None,
			};
			let leaf_id = board.leaf_id().to_string();
			let salt = board.salt();
			let board_tx = elements::Transaction {
				version: 2,
				lock_time: elements::LockTime::from_consensus(idx as u32 + 1),
				input: vec![],
				output: vec![board.output().txout()],
			};
			let board_txid = board_tx.txid().to_string();
			let pid = format!("pf{}", idx);
			let rid = round_tx.txid().to_string();
			w.store.put_tx(&board_txid, &elements::encode::serialize(&board_tx), "base").unwrap();
			w.store.put_tx(&rid, &elements::encode::serialize(round_tx), "round").unwrap();
			w.store.put_nonce(&nonce, &owner_x.serialize(), "board").unwrap();
			w.store.put_coin(&super::super::store::CoinRow {
				leaf_id: leaf_id.clone(), owner_nonce: nonce, kind: "board".into(),
				asset: asset.to_string(), value: 50_000,
				record: CoinRecord::Board(board).to_bytes().unwrap(), salt,
				state: "forfeited".into(), note: String::new(), expiry: 1_900_000_000,
				bases: vec![board_txid], spent_by: None,
			}).unwrap();
			w.store.put_participation(&pid, "{}", "[]", "[]").unwrap();
			w.store.put_forfeit(&super::super::store::ForfeitRow {
				leaf_id: leaf_id.clone(), participation: pid, round: rid.clone(),
				connector_vout: 0, unlock_hash: "22".repeat(32), refund_units: 10, margin: 0,
				from_height: 100, state: "signed".into(), note: String::new(),
			}).unwrap();
			// Anchor forfeit search at tip 107 so find_forfeit_payment sees no spend and falls through to round_gone().
			w.store.set_forfeit_searched(&leaf_id, &rid, 107, &htip.to_string()).unwrap();
		}

		let events = w.watch_forfeits().unwrap();
		assert_eq!(events.len(), 1, "only round_lost's forfeit should become void: {:?}", events);
		assert_eq!(events[0]["round"], round_lost.txid().to_string());
		assert_eq!(events[0]["state"], "void");

		let alone = w.chain.asked_by_method();
		// All 4 followed rounds and all 7 multi-input gone() lookups are batched;
		// only the single newly discovered rival tx from spender() + finality(&rival)
		// (plus the 1 tip-anchor check) may issue individual reads.
		assert!(alone.get("getrawtransaction").copied().unwrap_or(0) <= 1, "followed round and gone() tx reads must be batched: {:?}", alone);
		assert!(alone.get("gettxout").copied().unwrap_or(0) <= 1, "gone() input gettxout calls must be batched: {:?}", alone);
		assert!(alone.get("getblockheader").copied().unwrap_or(0) <= 1, "header lookups must be batched: {:?}", alone);
		assert!(alone.get("getblockhash").copied().unwrap_or(0) <= 2, "blockhash lookups must be batched: {:?}", alone);
	}
}
