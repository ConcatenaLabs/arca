//! Where each coin of the wallet stands, and the instant limit.
//!
//! A coin's **lineage** is read from its record, back to the rounds and
//! boards it rests on ([`Wallet::lineage`]):
//!
//! - `own`: every reassignment in it spends only the wallet's own coins: a
//!   round's or a board's coin, and the wallet's own change from paying out
//!   of one. Only the wallet's key spends it.
//! - `trade`: a reassignment in it is a trade the wallet took part in (a
//!   swap or an in-tree fill: an input of the wallet's own beside one of
//!   another's) in which every checkpoint has its owner's exit
//!   ([`arca_covenant::checkpoint`]), and nothing in it below the wallet's
//!   own inputs was received. If the trade dies, the coin the wallet gave
//!   comes home by that exit; what the trade paid it is void, and so is
//!   every coin made from it, so a chain of such trades unwinds with every
//!   honest party's coin home.
//! - `received`: anything else: a reassignment in it pays the wallet coins
//!   that are only someone else's (a payment received), or is a trade in
//!   which some checkpoint has no owner's exit. Its sender, with the
//!   operator, could void it until a round refreshes it.
//!
//! A wallet may set an **instant limit** ([`Wallet::set_instant_limit`]): in
//! atoms of the reference unit, at its own node's rates, the most it holds of
//! `received` coins and still counts as its own. The limit taken is the lower
//! of the wallet's own figure and what its operator suggests
//! (`info.bond.instant_limit_value`, and `info.bond.instant_budget_ppm` of
//! the bond's value); while the operator's bond does not stand, it is zero,
//! since nothing then deters a sender and the operator from voiding what was
//! paid. With a limit set, each coin has one **place**:
//!
//! - `settled`: of `own` lineage;
//! - `proceeds`: of `trade` lineage;
//! - `counted`: `received`, inside the limit;
//! - `arriving`: `received`, past the limit, or not valued by the node;
//!   and any coin not final yet (`pending`: its round, or a block it rests
//!   on, not certified with its anchor buried, as after an anchor
//!   rollback), and any coin on its way home on the chain (`exiting`),
//!   whatever its lineage; and a channel coin, which pays out of round
//!   only once its close has made it a plain coin (an offboard round
//!   settles a live final channel coin directly), counted at the wallet's
//!   side of it alone (`channel`).
//!
//! Received coins are counted oldest first (by the signer's record entry of
//! the transfer that made them, then by when the wallet stored them), until
//! the next would pass the limit; that one and every later one are arriving.
//! The change of the wallet's own payment (a transfer of its own coins
//! alone) stands where the received coins it was paid out of stood, the
//! latest of them, when the store holds them or their own payments' records
//! lead back to them ([`Wallet::arrival`]): paying out of a coin never moves
//! what is left of it behind a payment that came after it, even in a count
//! made afresh, with no note of what was counted (a restore into a new
//! store, or a limit set only now). A restore whose history does not yet
//! hold the coin paid out of places the change at its own transfer.
//! Once counted a coin stays counted while the wallet holds it, so a rise in
//! prices never moves a coin back from counted to arriving. A coin made from
//! counted coins keeps their place, counted, ahead of every coin arriving:
//! the change of the wallet's own payment out of one, at what is left of it,
//! and what a trade with its owner's exit on every checkpoint paid for one,
//! which takes the place of the coin given at that coin's position in the
//! order of arrival. It does so only when every received coin of the
//! wallet's that went into it was counted: one that was not (arriving, or
//! never placed) makes what came out of it a new arrival, judged against
//! the limit as any payment is (what a trade paid, last in line; the change
//! of an own payment, where the coin it was paid out of stood), so no trade
//! or payment carries an arriving coin's value into a counted place. What
//! one trade pays the wallet counts, all together, at most what the coins
//! given counted when it took their place (each its worth then, at most its
//! own bound); what the trade brought beyond that counts nothing against
//! the limit, and the wallet's own payments and further trades out of such
//! a coin carry that bound on, so no chain of trades counts more than the
//! counted coins it started from.
//!
//! A chain of trades or payments with no read of the places between its
//! hops ends where a read after each hop would have placed it. A coin of
//! the chain that was spent before a read placed it, or never stored (a
//! restore may bring only the end of a chain), is read back through its
//! record, hop by hop, to the counted coins the chain started from. Any
//! received coin along the chain that was not counted makes its end a new
//! arrival. The coins one transfer pays the wallet share the room of the
//! coins given. Once a read has placed them, that room is given up: a coin
//! of the same transfer the wallet first holds after that read arrives as
//! any payment does, so no room is counted twice. A coin made from a
//! counted coin the wallet still holds (one no catch-up has marked spent
//! yet) waits, arriving, while that coin counts itself; it takes the place
//! once the coin is spent. While the node gives no rate for a coin a trade
//! paid, or for a coin given for it, what that trade paid the wallet is
//! arriving and the room the coins given held stays taken; the next read
//! with rates places it. A coin that arrives is refreshed at the next round
//! ([`Wallet::refresh_needed`]), and is then `settled`. Of the coins such a
//! refresh gives up, the wallet names to an operator that reads it as
//! payments arriving only those another paid it ([`Wallet::arriving_names`]),
//! never its own change, which the operator's records show to be the
//! wallet's own.
//!
//! With a limit set, the wallet spends no `arriving` coin but in a refresh,
//! and no `proceeds` coin in the leg of a cross-chain swap paid to another
//! party, who could not give its money back if the trade died; when only
//! proceeds would pay that leg, they go into the next round at once and the
//! swap goes ahead after it. Proceeds pay everything else at once: a payment
//! inside the Arca, one over Lightning (through the operator's own node, so
//! the risk is the operator's, and its watcher's), one on the chain (made in
//! a round). Without a limit no place restricts anything, and every received
//! coin counts at once, as `counted`.
//!
//! The limit is the wallet's product setting: the library sets none.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;

use elements::AssetId;
use serde_json::{json, Value};

use arca_covenant::CoinRecord;

use super::store::CoinRow;
use super::wallet::{owner_of, record_hops};
use super::chain::Finality;
use super::{Error, Wallet};

/// What [`Wallet::final_within`] counts a round's wait in. The operator's
/// round interval, block time, window for a held round's forfeits and the
/// time its passes over the rounds take are read from its `info`
/// (`fills.round_interval_seconds`, `fills.block_seconds`,
/// `fills.forfeit_window_seconds`, `fills.round_pass_seconds`), and its
/// anchor depth from `finality.anchor_depth`; these three values stand only
/// for an operator that publishes none (one that publishes no pass time is
/// counted as in [`Wallet::final_within`]). A Bitcoin block is Bitcoin's target
/// interval, ten minutes, for each anchor block still to bury a round.
/// The most working pieces a refresh with `spread` cuts an asset's
/// holding into, beside one reserve coin ([`Wallet::spread_of`]): with a
/// trade every 15 s and a round about two minutes from asked to spendable,
/// four coins of an asset, each used up three trades at a time, keep one
/// with room while the others go through rounds.
pub const SPREAD_PIECES: usize = 3;
/// A working piece is at least this many times the operator's smallest
/// leaf in its asset.
pub const SPREAD_LEAF_MULTIPLE: u64 = 10;
/// A working piece is at least this many times what one coin's exit costs
/// on the chain: an exit never takes more than a hundredth of a piece.
pub const SPREAD_EXIT_MULTIPLE: u64 = 100;
/// The vbytes a coin's exit is counted at for [`SPREAD_EXIT_MULTIPLE`]: one
/// leaf's whole exit measured 1,119 to 1,792 vbytes on regtest.
pub const SPREAD_EXIT_VSIZE: u64 = 2_000;

/// [`Wallet::spread_of`] for a holding of `held` atoms, the operator's
/// smallest leaf `min`, one exit's cost `exit` (atoms) and `others` coins of
/// the asset the refresh leaves as they are: pieces of `held` / 6, but at
/// least the floor, as many as fit in half the holding, up to
/// [`SPREAD_PIECES`] less `others`, so the wallet holds at most
/// [`SPREAD_PIECES`] + 1 coins of it; `None` when not one fits.
pub(crate) fn spread_plan(held: u64, min: u64, exit: u64, others: usize) -> Option<(u64, usize)> {
	let floor = min.saturating_mul(SPREAD_LEAF_MULTIPLE).max(exit.saturating_mul(SPREAD_EXIT_MULTIPLE)).max(1);
	let piece = (held / (2 * SPREAD_PIECES as u64)).max(floor);
	let count = ((held / 2) / piece).min(SPREAD_PIECES.saturating_sub(others) as u64) as usize;
	(count > 0).then_some((piece, count))
}

const ROUND_SECONDS: u64 = 60;
const BLOCK_SECONDS: u64 = 60;
const FORFEIT_WINDOW_SECONDS: u64 = 600;
const BITCOIN_BLOCK_SECONDS: u64 = 600;

/// [`Wallet::final_within`]'s count, for a round where `finality` says
/// (`None` for a round not built yet) on an operator that publishes `info`
/// and counts finality at anchor depth `depth`.
pub(crate) fn wait_counts(info: &Value, depth: u64, finality: Option<&Finality>) -> Within {
	let round_s = info["fills"]["round_interval_seconds"].as_u64().filter(|s| *s > 0).unwrap_or(ROUND_SECONDS);
	let block_s = info["fills"]["block_seconds"].as_u64().filter(|s| *s > 0).unwrap_or(BLOCK_SECONDS);
	let forfeits_s = info["fills"]["forfeit_window_seconds"].as_u64().filter(|s| *s > 0).unwrap_or(FORFEIT_WINDOW_SECONDS);
	// The operator builds a round and releases its participations in its
	// passes over the rounds, which run at its round interval and on each
	// block. An operator that publishes how long its passes take
	// (`fills.round_pass_seconds`, its finality poll included) is counted one
	// pass to build the round and three to release it (a build and a pass
	// that may be under way when the round turns final, and the pass after
	// them); one that does not, a round interval and a block to release it.
	let pass_s = info["fills"]["round_pass_seconds"].as_u64().filter(|s| *s > 0);
	let build = pass_s.unwrap_or(0);
	let release = pass_s.map_or(round_s + block_s, |p| 3 * p);
	let bury = |have: u64| depth.saturating_sub(have).saturating_mul(BITCOIN_BLOCK_SECONDS);
	let held = info["batches"]["no_sweep"].as_bool() == Some(true);
	let after_block = 2 * block_s + bury(0) + release;
	let w = |most: u64, usual: u64, step: Wait| Within { most, usual, step };
	match finality {
		None if held => w(round_s + build + forfeits_s + after_block, 2 * round_s + build + after_block, Wait::Round),
		None => w(round_s + build + after_block, round_s + build + after_block, Wait::Round),
		Some(Finality::NotInChain { in_mempool: false }) => w(forfeits_s + after_block, round_s + after_block, Wait::Forfeits),
		Some(Finality::NotInChain { in_mempool: true }) => w(after_block, after_block, Wait::Block),
		Some(Finality::Unsettled { .. }) => w(block_s + bury(0) + release, block_s + bury(0) + release, Wait::Certificate),
		Some(Finality::Settled { depth: d, .. }) => w(bury(*d).max(block_s) + release, bury(*d).max(block_s) + release, Wait::Anchor),
		Some(Finality::Final { .. }) => w(release, release, Wait::Release),
	}
}

#[cfg(test)]
mod wait_tests {
	use super::*;

	fn info(extra: Value) -> Value {
		let mut v = json!({"fills": {"round_interval_seconds": 60, "block_seconds": 60, "forfeit_window_seconds": 600},
			"batches": {"no_sweep": true}});
		if let (Some(o), Some(e)) = (v["fills"].as_object_mut(), extra.as_object()) {
			for (k, x) in e {
				o.insert(k.clone(), x.clone());
			}
		}
		v
	}

	/// A spread keeps at most half the holding in up to three working pieces
	/// of a sixth, the rest one reserve coin; never a piece below ten
	/// smallest leaves or a hundred exits; never more than four coins with
	/// those the wallet keeps.
	#[test]
	fn a_spread_is_bounded_by_the_holding_the_smallest_leaf_and_an_exit() {
		// 6,000,000 held, smallest leaf 10,000, an exit 800: three pieces of 1,000,000.
		assert_eq!(spread_plan(6_000_000, 10_000, 800, 0), Some((1_000_000, 3)));
		// Two coins kept beside: one piece more makes four.
		assert_eq!(spread_plan(6_000_000, 10_000, 800, 2), Some((1_000_000, 1)));
		assert_eq!(spread_plan(6_000_000, 10_000, 800, 3), None, "four coins already");
		// A piece is at least ten smallest leaves (100,000): 300,000 held makes one.
		assert_eq!(spread_plan(300_000, 10_000, 800, 0), Some((100_000, 1)));
		// And at least a hundred exits (80,000 × 100 = 8,000,000).
		assert_eq!(spread_plan(6_000_000, 10_000, 80_000, 0), None, "a small holding stays one coin");
		assert_eq!(spread_plan(20_000_000, 10_000, 80_000, 0), Some((8_000_000, 1)));
		assert_eq!(spread_plan(150_000, 10_000, 800, 0), None);
	}

	#[test]
	fn the_testnets_wait_term_by_term() {
		// Round 60, held for forfeits 600 (usual: one round more), block 60,
		// certificate 60, depth 0, release a round and a block 120.
		let w = wait_counts(&info(json!({})), 0, None);
		assert_eq!((w.most, w.usual, w.step), (60 + 600 + 120 + 120, 60 + 60 + 120 + 120, Wait::Round));
		let w = wait_counts(&info(json!({})), 0, Some(&Finality::NotInChain { in_mempool: false }));
		assert_eq!((w.most, w.usual, w.step), (600 + 120 + 120, 60 + 120 + 120, Wait::Forfeits));
		let w = wait_counts(&info(json!({})), 0, Some(&Finality::NotInChain { in_mempool: true }));
		assert_eq!((w.most, w.step), (120 + 120, Wait::Block));
		let w = wait_counts(&info(json!({})), 0, Some(&Finality::Unsettled { height: 1 }));
		assert_eq!((w.most, w.step), (60 + 120, Wait::Certificate));
		let w = wait_counts(&info(json!({})), 0, Some(&Finality::Final { height: 1, depth: 0 }));
		assert_eq!((w.most, w.usual, w.step), (120, 120, Wait::Release));
		// Depth 2: two Bitcoin blocks more until buried.
		let w = wait_counts(&info(json!({})), 2, Some(&Finality::Settled { height: 1, depth: 1 }));
		assert_eq!((w.most, w.step), (600 + 120, Wait::Anchor));
	}

	#[test]
	fn a_published_pass_time_replaces_the_release_guess() {
		let fast = info(json!({"round_pass_seconds": 3}));
		let w = wait_counts(&fast, 0, Some(&Finality::Final { height: 1, depth: 0 }));
		assert_eq!(w.most, 9, "a build and a pass under way, and the next pass, 3 s each");
		let w = wait_counts(&fast, 0, None);
		assert_eq!(w.usual, 60 + 3 + 60 + 120 + 9, "a pass to build, the forfeits, block and certificate, three passes to release");
		let unheld = json!({"fills": {"round_interval_seconds": 30, "block_seconds": 60}});
		assert_eq!(wait_counts(&unheld, 0, None).most, 30 + 120 + 30 + 60, "a sweeping operator holds no round for forfeits");
	}
}

/// `settle_first`'s sorting of the coins it is asked for ([`Wallet::sorted`]).
struct Sorted {
	give: Vec<String>,
	waiting: Vec<String>,
	done: Vec<String>,
	rounds: Vec<Option<String>>,
	/// The most seconds left of the hold of a coin held out as spent
	/// elsewhere ([`Wallet::spent_elsewhere`]), when one is waiting: such a
	/// coin waits for no round of this store's, only for its hold to end.
	held_left: Option<u64>,
	/// Each coin given up in a refresh whose round the wallet refused
	/// ([`Wallet::in_refused_rounds`]), with that round: it waits for no
	/// round, and is counted in no wait.
	refused: Vec<(String, String)>,
	/// Coins held by an open trade (`offered` or `sending`): neither given up
	/// in a refresh nor ready until that trade is through.
	in_trade: Vec<String>,
}

/// What [`Wallet::final_within`] answers: the most seconds a round still
/// takes, what it usually takes, and the step it waits for.
pub(crate) struct Within {
	pub most: u64,
	pub usual: u64,
	pub step: Wait,
}

/// The step a settling round waits for, earliest first: the operator's
/// next round; a round held unbroadcast until every participation in it
/// has handed its forfeits over; its transaction's block; that block's
/// certificate; its anchor buried at the operator's depth; and the
/// operator's release of the new coins once it holds the round final.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Wait {
	Round,
	Forfeits,
	Block,
	Certificate,
	Anchor,
	Release,
}

impl Wait {
	pub(crate) fn name(self) -> &'static str {
		match self {
			Wait::Round => "round",
			Wait::Forfeits => "forfeits",
			Wait::Block => "block",
			Wait::Certificate => "certificate",
			Wait::Anchor => "anchor",
			Wait::Release => "release",
		}
	}
}

/// The store's note of the wallet's instant limit, in atoms of the
/// reference unit, or absent.
pub const INSTANT_LIMIT: &str = "instant_limit";
/// The received coins the wallet counted, by leaf id: counted once, a coin
/// stays counted while the wallet holds it.
pub const INSTANT_COUNTED: &str = "instant_counted";
/// For each counted coin a trade bought with counted coins, by leaf id, the
/// most it counts against the limit: what those coins were worth when it
/// took their place (atoms of the reference unit, as text).
pub const INSTANT_COUNTED_CAPS: &str = "instant_counted_caps";
/// The limit the operator side allowed when it was last read (its suggestion
/// and its bond's share, or zero for a bond that does not stand): taken while
/// the operator or the node cannot be read, so a sync that fails moves no
/// coin.
pub const INSTANT_CAP_SEEN: &str = "instant_cap_seen";

/// The states of a coin that still counts as the wallet's in a place.
pub const PLACED: [&str; 8] = ["live", "pending", "offered", "sending", "given", "forfeited", "exiting", super::lock::LOCK_IN];

/// A coin's lineage, back to the rounds and boards it rests on: see the
/// [module documentation](self). Ordered from the safest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Lineage {
	Own,
	Trade,
	Received,
}

/// A coin's place: see the [module documentation](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Place {
	Settled,
	Proceeds,
	Counted,
	Arriving,
}

impl Place {
	pub fn name(self) -> &'static str {
		match self {
			Place::Settled => "settled",
			Place::Proceeds => "proceeds",
			Place::Counted => "counted",
			Place::Arriving => "arriving",
		}
	}
}

/// What a selection of coins pays for, which decides the places it may
/// spend from while the wallet sets an instant limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Spend {
	/// A payment: inside the Arca, over Lightning through the operator's
	/// node, on the chain in a round, a claim, an order or a take.
	Pay,
	/// A trade: a swap or an in-tree fill.
	Trade,
	/// The leg of a cross-chain swap paid to another party.
	CrossChain,
}

/// The instant limit the wallet applies, in atoms of the reference unit.
#[derive(Debug, Clone)]
pub struct Limit {
	/// The wallet's own figure.
	pub own: u128,
	/// The operator's suggestion, as a figure (`info.bond.instant_limit_value`).
	pub operator: Option<u128>,
	/// The operator's suggested share of its bond, valued at the wallet's
	/// node's rate (`info.bond.instant_budget_ppm`).
	pub bond_share: Option<u128>,
	/// Where the bond stands, as [`Wallet::bond_standing`] says, or `seen`
	/// when the operator or the node could not be read and the last limit
	/// read is taken.
	pub bond: String,
	/// The limit taken: the lowest of them, zero while the bond does not
	/// stand.
	pub value: u128,
}

/// Every coin the wallet holds in a place, and what decided it.
#[derive(Debug, Clone)]
pub struct Places {
	/// `None` while the wallet sets no instant limit.
	pub limit: Option<Limit>,
	/// Each coin, in the store's order, with its lineage and place.
	pub coins: Vec<(CoinRow, Lineage, Place)>,
	/// What the counted coins are worth, in atoms of the reference unit.
	pub counted: u128,
	/// What each counted coin counts of `counted`, by leaf id (a coin
	/// waiting on a reserve for coins it was made from is in `counted` only
	/// through that reserve, and not here).
	pub counted_of: BTreeMap<String, u128>,
	/// The assets of received coins the node gives no rate for.
	pub unvalued: Vec<String>,
	/// The channel coins, by leaf id, each counted at the wallet's side.
	pub channels: BTreeSet<String>,
}

impl Places {
	/// The place of the coin `leaf_id`, when the wallet holds it in one.
	pub fn of(&self, leaf_id: &str) -> Option<Place> {
		self.coins.iter().find(|(c, ..)| c.leaf_id == leaf_id).map(|(_, _, p)| *p)
	}
}

/// What `value` atoms of `asset` are worth in atoms of the reference unit
/// at the node's `rates`; `None` while it gives no rate for the asset.
fn worth_at(rates: &BTreeMap<AssetId, u64>, asset: AssetId, value: u64) -> Option<u128> {
	rates.get(&asset).filter(|r| **r > 0).map(|r| value as u128 * *r as u128 / 100_000_000)
}

/// A coin's index among the outputs of the transfer or fill that made it
/// (0 for any other coin).
fn output_index(r: &CoinRecord) -> u8 {
	match r {
		CoinRecord::Transfer(t) => t.index,
		CoinRecord::Fill(f) => f.index,
		_ => 0,
	}
}

/// The asset and value of a coin a transfer or fill made, read from its
/// record alone.
fn output_of(r: &CoinRecord) -> Option<(AssetId, u64)> {
	let (outputs, index) = match r {
		CoinRecord::Transfer(t) => (&t.outputs, t.index),
		CoinRecord::Fill(f) => (&f.fill.outputs, f.index),
		_ => return None,
	};
	outputs.get(index as usize).map(|o| (o.asset, o.value))
}

/// What [`Wallet::inherit`] answers [`Wallet::places_under`].
#[derive(Default)]
struct Heirs {
	/// Whether a coin took a counted place.
	inherited: bool,
	/// The coins that wait, arriving, for a read that places them.
	deferred: BTreeSet<String>,
	/// The spent counted coins given for them, which stay noted until then.
	keep: BTreeSet<String>,
	/// What the coins kept count meanwhile.
	reserved: u128,
	/// Whether the node gives no rate for one of them.
	reserve_unknown: bool,
}

/// A coin [`Wallet::inherit`] reads. Either a received coin the wallet
/// holds unplaced, or a coin given in a transfer that made one, which the
/// wallet does not hold: spent before a read placed it, or never stored.
struct Line {
	/// For a coin the wallet holds, its index among the places' coins.
	held: Option<usize>,
	worth: Option<u128>,
	/// Where it falls among the coins of its transfer: the signer's record
	/// entry of the transfer, the store's order, its index among the outputs.
	order: (u64, usize, u8),
	/// The transfer that made it, among [`Wallet::inherit`]'s.
	from: Option<usize>,
	/// What it counts toward the coins made from it, once placed: its worth,
	/// at most its cap.
	room: Option<u128>,
}

/// A coin of the wallet's, given in a transfer, that brings received value in.
enum Given {
	/// A counted coin, noted. Carries its leaf id, whether the wallet still
	/// holds it in a place, and what it counts (its worth, at most its cap).
	Counted { leaf: String, held: bool, room: Option<u128> },
	/// A coin the wallet no longer holds, read in turn: a [`Line`].
	Line(usize),
}

/// A transfer, or a fill, that made coins [`Wallet::inherit`] reads.
struct Made {
	given: Vec<Given>,
	/// A trade, not the wallet's own payment.
	trade: bool,
	/// The coins it made that are read.
	lines: Vec<usize>,
	/// Its reassignments since a round ([`record_hops`]). A transfer that
	/// made a coin given has fewer.
	hops: usize,
	/// Received value that never passed the limit went in.
	uncounted: bool,
	/// What it paid carries a bound: a trade made it, or a coin given has one.
	capped: bool,
	/// It is not placed in this read.
	wait: bool,
}

impl Wallet {
	/// Whether `record` names a coin of the wallet's own key.
	pub(crate) fn is_mine(&self, record: &CoinRecord) -> bool {
		let (owner, nonce) = owner_of(record);
		if self.keys.leaf_xonly(&nonce).is_ok_and(|k| k == owner) {
			return true;
		}
		// A lock the wallet made as its payer is its own value by script:
		// nothing takes it before its timeout but its payee with the preimage,
		// which the wallet alone reveals, nor after it but the wallet. So what
		// its refund makes is of the lineage of the coins it locked.
		super::lock::lock_terms(record).is_some_and(|(t, _, _, creator)| {
			self.keys.leaf_xonly(&super::lock::refund_nonce(&creator)).is_ok_and(|k| k == t.refunder)
		})
	}

	/// The lineage of the coin `record` names: see the [module
	/// documentation](self).
	pub fn lineage(&self, record: &CoinRecord) -> Lineage {
		match record {
			CoinRecord::Transfer(t) => self.joint(t.inputs.iter().map(|i| (&i.coin, Some(i.exit))).collect()),
			// A fill's order coin goes into no checkpoint: it is spent only by
			// a fill that confirms, and comes home as its maker's order
			// otherwise. Its taker's coins go into checkpoints.
			CoinRecord::Fill(f) => self.joint(std::iter::once((&f.fill.order, None))
				.chain(f.fill.inputs.iter().map(|i| (&i.coin, Some(i.exit)))).collect()),
			CoinRecord::Leaf { .. } | CoinRecord::Board(_) | CoinRecord::Accumulator { .. } => Lineage::Own,
		}
	}

	/// The lineage of a coin a reassignment of `inputs` made, each input with
	/// whether its checkpoint has its owner's exit (`None`: it goes into no
	/// checkpoint). Another's input's own lineage is not read: whatever ends
	/// a trade, the wallet's coin comes home by its exit.
	fn joint(&self, inputs: Vec<(&CoinRecord, Option<bool>)>) -> Lineage {
		let (mine, theirs): (Vec<_>, Vec<_>) = inputs.iter().partition(|(c, _)| self.is_mine(c));
		let below = mine.iter().map(|(c, _)| self.lineage(c)).max().unwrap_or(Lineage::Own);
		if theirs.is_empty() {
			return below;
		}
		if mine.is_empty() || !inputs.iter().all(|(_, exit)| exit.unwrap_or(true)) {
			return Lineage::Received;
		}
		below.max(Lineage::Trade)
	}

	/// Whether `record` names a coin of the wallet's own payment: what a
	/// transfer of the wallet's coins alone paid it back, its change.
	fn own_payment(&self, record: &CoinRecord) -> bool {
		matches!(record, CoinRecord::Transfer(t) if t.inputs.iter().all(|i| self.is_mine(&i.coin)))
	}

	/// Where the received value in the change of the wallet's own payment
	/// `record` ([`Self::own_payment`]) stands in the order of arrival: the
	/// latest of the received coins it was paid out of, each where it stood
	/// itself (the signer's record entry of the transfer that made it and its
	/// position in the store's order, which breaks ties among the coins of one
	/// transfer, or,
	/// for the change of an earlier own payment, where its own coins stood).
	/// A coin given is found in the store (`by`: leaf ids by record), or read
	/// back through its record while it is the change of an own payment.
	/// `None` when a coin given stands nowhere the wallet can tell, as when a
	/// restore's history does not hold it yet: the change then stands at
	/// its own transfer.
	fn arrival(&self, record: &CoinRecord, by: &HashMap<Vec<u8>, (String, usize)>) -> Result<Option<(u64, usize)>, Error> {
		let CoinRecord::Transfer(t) = record else { return Ok(None) };
		let mut latest: Option<(u64, usize)> = None;
		for i in &t.inputs {
			if self.lineage(&i.coin) != Lineage::Received {
				continue;
			}
			let Ok(bytes) = i.coin.to_bytes() else { return Ok(None) };
			let entry = match by.get(&bytes) {
				Some((leaf, pos)) => self.store.coin_entry(leaf)?.map(|e| (e, *pos)),
				None => None,
			};
			let at = if self.own_payment(&i.coin) {
				match self.arrival(&i.coin, by)? {
					Some(a) => Some(entry.map_or(a, |e| e.min(a))),
					None => entry,
				}
			} else {
				entry
			};
			match at {
				Some(a) => latest = Some(latest.map_or(a, |l| l.max(a))),
				None => return Ok(None),
			}
		}
		Ok(latest)
	}

	/// Whether the coin `record` names was paid to the wallet by another:
	/// made out of round, by a transfer or a fill into which went a coin not
	/// the wallet's ([`Self::is_mine`]). The change of the wallet's own
	/// payment was not, whatever the coins it was paid out of were; nor was a
	/// round's coin or a board.
	pub(crate) fn paid_by_another(&self, record: &CoinRecord) -> bool {
		match record {
			CoinRecord::Transfer(t) => t.inputs.iter().any(|i| !self.is_mine(&i.coin)),
			CoinRecord::Fill(f) => std::iter::once(&f.fill.order).chain(f.fill.inputs.iter().map(|i| &i.coin)).any(|c| !self.is_mine(c)),
			_ => false,
		}
	}

	/// Of the coins `given` up in a refresh, those the wallet names to its
	/// operator as payments arriving (a participation's `arriving`), in the
	/// order given: each `arriving` in `places`, not a channel's, that
	/// another paid it ([`Self::paid_by_another`]). A coin of the wallet's
	/// own that arrives is never named: the change of its own payment that
	/// waits on the coin it was paid out of, or that a restore placed behind
	/// an older payment. The operator's records show such a coin the
	/// wallet's own, and it judges it as any coin.
	pub(crate) fn arriving_names(&self, places: &Places, given: &[String]) -> Vec<String> {
		given.iter().filter(|l| !places.channels.contains(*l) && places.coins.iter().any(|(c, _, p)| {
			c.leaf_id == **l && *p == Place::Arriving && Self::record_of(c).is_ok_and(|r| self.paid_by_another(&r))
		})).cloned().collect()
	}

	/// Sets the wallet's instant limit, in atoms of the reference unit at its
	/// node's rates; `None` sets none. See the [module documentation](self).
	pub fn set_instant_limit(&self, value: Option<u128>) -> Result<Value, Error> {
		match value {
			Some(v) => self.store.set_meta(INSTANT_LIMIT, &v.to_string())?,
			None => self.store.set_meta(INSTANT_LIMIT, "")?,
		}
		Ok(json!({"instant_limit": value.map(|v| v.to_string())}))
	}

	/// [`Self::set_instant_limit`] from atoms written as text, or `"off"`.
	pub fn set_instant_limit_text(&self, value: &str) -> Result<Value, Error> {
		if value == "off" {
			return self.set_instant_limit(None);
		}
		let v: u128 = value.parse().map_err(|_| Error::Parse(format!("an instant limit of {:?}: atoms of the reference unit, or off", value)))?;
		self.set_instant_limit(Some(v))
	}

	/// The instant limit the wallet set, in atoms of the reference unit.
	pub(crate) fn own_instant_limit(&self) -> Result<Option<u128>, Error> {
		Ok(self.store.meta(INSTANT_LIMIT)?.and_then(|v| v.parse::<u128>().ok()))
	}

	/// The instant limit the wallet applies, `None` while it sets none: the
	/// lowest of its own figure, the operator's suggested figure and the
	/// operator's suggested share of its bond; zero while the bond does not
	/// stand. When the operator or the node cannot be read, the operator's
	/// side as last read.
	pub fn instant_limit(&self) -> Result<Option<Limit>, Error> {
		let Some(own) = self.own_instant_limit()? else { return Ok(None) };
		let read = || -> Result<(String, Option<u128>, Option<u128>, u128), Error> {
			let info = self.server_info()?;
			let s = self.bond_standing(&info)?;
			let operator = info["bond"]["instant_limit_value"].as_str().and_then(|v| v.parse::<u128>().ok())
				.or_else(|| info["bond"]["instant_limit_value"].as_u64().map(u128::from));
			if s.state != "bonded" {
				return Ok((s.state.to_string(), operator, None, 0));
			}
			let rates = self.chain.fee_rates()?;
			let bond = rates.get(&s.asset.expect("bonded")).map(|r| s.value.expect("bonded") as u128 * *r as u128 / 100_000_000);
			let ppm = info["bond"]["instant_budget_ppm"].as_u64().filter(|p| *p > 0);
			let share = match (bond, ppm) {
				(Some(b), Some(p)) => Some(b * p as u128 / 1_000_000),
				_ => None,
			};
			// A bond the node cannot value backs nothing it can weigh.
			let cap = match bond {
				None => 0,
				Some(b) => [Some(b), operator, share].into_iter().flatten().min().unwrap_or(b),
			};
			Ok((s.state.to_string(), operator, share, cap))
		};
		let (bond, operator, share, cap) = match read() {
			Ok(r) => {
				self.store.set_meta(INSTANT_CAP_SEEN, &json!({"bond": r.0, "operator": r.1.map(|v| v.to_string()),
					"share": r.2.map(|v| v.to_string()), "cap": r.3.to_string()}).to_string())?;
				r
			},
			Err(_) => {
				let seen: Value = self.store.meta(INSTANT_CAP_SEEN)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or(Value::Null);
				let n = |k: &str| seen[k].as_str().and_then(|v| v.parse::<u128>().ok());
				("seen".to_string(), n("operator"), n("share"), n("cap").unwrap_or(0))
			},
		};
		Ok(Some(Limit { own, operator, bond_share: share, bond, value: own.min(cap) }))
	}

	/// Every coin the wallet holds in a place: see the [module
	/// documentation](self). The coins newly counted are noted, so they stay
	/// counted.
	pub fn places(&self) -> Result<Places, Error> {
		let limit = self.instant_limit()?;
		self.places_under(limit, || self.chain.fee_rates().unwrap_or_default())
	}

	/// [`Self::places`] under `limit` (`None`: the wallet sets none), as
	/// [`Self::instant_limit`] reads it, valuing coins at the node's rates
	/// `rates` reads (asked only while a limit is set).
	pub(crate) fn places_under(&self, limit: Option<Limit>, rates: impl FnOnce() -> BTreeMap<AssetId, u64>) -> Result<Places, Error> {
		let rows = self.store.coins_in_states(&PLACED)?;
		let mut coins: Vec<(CoinRow, Lineage, Place)> = Vec::with_capacity(rows.len());
		let mut received: Vec<(u64, usize)> = vec![];
		// A coin whose exit's claim is out is held as the claim's output on the
		// chain, not here.
		let rows: Vec<CoinRow> = rows.into_iter().filter(|c| !(c.state == "exiting" && c.note.starts_with("claimed by"))).collect();
		let mut channels: BTreeSet<String> = BTreeSet::new();
		for (i, mut c) in rows.into_iter().enumerate() {
			let lineage = Self::record_of(&c).map(|r| self.lineage(&r)).unwrap_or(Lineage::Received);
			// A channel coin counts the wallet's side of it alone, as the
			// balance does.
			let channel = match self.channel_worth(&c) {
				Ok(Some(w)) => {
					c.value = w;
					channels.insert(c.leaf_id.clone());
					true
				},
				_ => false,
			};
			// Not final yet, on its way home on the chain, or a channel's: with a
			// limit set, arriving, and outside the count, whatever it is.
			let place = if matches!(c.state.as_str(), "pending" | "exiting") || (channel && limit.is_some()) { Place::Arriving } else { match lineage {
				Lineage::Own => Place::Settled,
				Lineage::Trade => Place::Proceeds,
				Lineage::Received => {
					received.push((self.store.coin_entry(&c.leaf_id)?.unwrap_or(u64::MAX), i));
					Place::Counted
				},
			} };
			coins.push((c, lineage, place));
		}
		let Some(limit) = limit else {
			return Ok(Places { limit: None, coins, counted: 0, counted_of: BTreeMap::new(), unvalued: vec![], channels });
		};
		received.sort();
		let held: BTreeSet<String> = received.iter().map(|(_, i)| coins[*i].0.leaf_id.clone()).collect();
		let mut sticky: BTreeSet<String> = self.store.meta(INSTANT_COUNTED)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let rates = rates();
		let worth = |c: &CoinRow| AssetId::from_str(&c.asset).ok().and_then(|a| worth_at(&rates, a, c.value));
		// The most a counted coin bought in a trade counts, by leaf id: what the
		// counted coins given for it counted when it took their place.
		let mut caps: BTreeMap<String, u128> = self.store.meta(INSTANT_COUNTED_CAPS)?
			.and_then(|v| serde_json::from_str::<BTreeMap<String, String>>(&v).ok()).unwrap_or_default()
			.into_iter().filter_map(|(k, v)| v.parse::<u128>().ok().map(|v| (k, v))).collect();
		// A coin made from counted coins of the wallet's keeps their place,
		// ahead of every coin arriving: read while the coins given, spent now,
		// are still in the note ([`Self::inherit`]).
		let unplaced: Vec<usize> = received.iter().map(|(_, i)| *i).filter(|i| !sticky.contains(&coins[*i].0.leaf_id)).collect();
		let Heirs { inherited, deferred, keep, reserved, reserve_unknown } = if !unplaced.is_empty() && !sticky.is_empty() {
			self.inherit(&coins, &unplaced, &mut sticky, &mut caps, &rates)?
		} else {
			Heirs::default()
		};
		let before = sticky.len();
		sticky.retain(|id| held.contains(id) || keep.contains(id));
		caps.retain(|id, _| sticky.contains(id));
		let pruned = sticky.len() != before || inherited;
		// The change of the wallet's own payment that no note places, as in a
		// count made afresh, stands where the coins it was paid out of stood
		// ([`Self::arrival`]), never behind its own transfer. A coin counted
		// is counted wherever it stands, and one that waits arrives.
		let mut by_record: Option<HashMap<Vec<u8>, (String, usize)>> = None;
		let mut moved: Vec<Option<(u64, usize, usize)>> = vec![None; received.len()];
		let mut any = false;
		for (n, (entry, i)) in received.iter().enumerate() {
			let c = &coins[*i].0;
			if sticky.contains(&c.leaf_id) || deferred.contains(&c.leaf_id) {
				continue;
			}
			let Ok(record) = Self::record_of(c) else { continue };
			if !self.own_payment(&record) {
				continue;
			}
			if by_record.is_none() {
				by_record = Some(self.store.coins()?.into_iter().enumerate().map(|(k, c)| (c.record, (c.leaf_id, k))).collect());
			}
			let by = by_record.as_ref().expect("read above");
			let Some((_, own)) = by.get(&c.record) else { continue };
			if let Some(at) = self.arrival(&record, by)?.filter(|at| *at < (*entry, *own)) {
				moved[n] = Some((at.0, at.1, *own));
				any = true;
			}
		}
		if any {
			// Every coin by its place in the store's order, the change by its
			// ancestor's, then its own as the last tie-break.
			let by = by_record.as_ref().expect("read above");
			let pos = |i: usize| by.get(&coins[i].0.record).map_or(usize::MAX, |(_, k)| *k);
			let mut order: Vec<((u64, usize, usize), (u64, usize))> = received.iter().zip(moved)
				.map(|(&(entry, i), m)| (m.unwrap_or((entry, pos(i), pos(i))), (m.map_or(entry, |m| m.0), i))).collect();
			order.sort();
			received = order.into_iter().map(|(_, r)| r).collect();
		}
		let counts = |c: &CoinRow| {
			let w = worth(c).unwrap_or(0);
			caps.get(&c.leaf_id).map_or(w, |cap| w.min(*cap))
		};
		let mut counted = reserved;
		let mut counted_of: BTreeMap<String, u128> = BTreeMap::new();
		let mut unvalued: BTreeSet<String> = BTreeSet::new();
		for (_, i) in &received {
			let c = &coins[*i].0;
			if sticky.contains(&c.leaf_id) {
				let n = counts(c);
				counted += n;
				counted_of.insert(c.leaf_id.clone(), n);
			}
		}
		let mut grew = false;
		let mut open = !reserve_unknown;
		for (_, i) in &received {
			let c = &coins[*i].0;
			if sticky.contains(&c.leaf_id) {
				continue;
			}
			if deferred.contains(&c.leaf_id) {
				if worth(c).is_none() {
					unvalued.insert(c.asset.clone());
				}
				coins[*i].2 = Place::Arriving;
				continue;
			}
			let place = match worth(c) {
				None => {
					unvalued.insert(c.asset.clone());
					Place::Arriving
				},
				Some(v) if open && counted + v <= limit.value => {
					counted += v;
					counted_of.insert(c.leaf_id.clone(), v);
					sticky.insert(c.leaf_id.clone());
					grew = true;
					Place::Counted
				},
				Some(_) => {
					open = false;
					Place::Arriving
				},
			};
			coins[*i].2 = place;
		}
		if grew || pruned {
			// Both at once: a coin counted for a trade is never kept without
			// the most it counts.
			let caps: BTreeMap<String, String> = caps.into_iter().map(|(k, v)| (k, v.to_string())).collect();
			self.store.set_metas(&[(INSTANT_COUNTED, serde_json::to_string(&sticky).expect("a set")),
				(INSTANT_COUNTED_CAPS, serde_json::to_string(&caps).expect("a map"))])?;
		}
		Ok(Places { limit: Some(limit), coins, counted, counted_of, unvalued: unvalued.into_iter().collect(), channels })
	}

	/// The counted places that coins made from counted coins take, read
	/// before any coin arriving is admitted ([`Self::places_under`]). Each
	/// received coin the wallet holds unplaced (`unplaced`, indices into
	/// `coins`, in the order of arrival) and made from counted coins
	/// (`sticky`) is noted counted, with the most it counts in `caps`:
	///
	/// - the change of the wallet's own payment out of one;
	/// - what a trade with its owner's exit on every checkpoint paid the
	///   wallet for one. It takes the place of the coin given, and counts at
	///   most what that coin counted then. What it brought beyond that counts
	///   nothing against the limit: it is the trade's gain, which a dead
	///   trade takes back as the coin given comes home.
	///
	/// This holds only when every received coin of the wallet's that went in
	/// was counted. One that was not makes what came out a new arrival.
	///
	/// A coin given that no read placed is read in turn, back through the
	/// transfers that made it, each before any transfer that spends what it
	/// paid. Such a coin was traded or paid on before the next read, or was
	/// never stored (a restore may bring only the end of a chain). Each is
	/// placed as a read after its own transfer would have placed it. So a
	/// chain of trades between two reads ends in the place and with the
	/// bound it would have had read hop by hop. Any received coin along the
	/// chain that was not counted makes its end a new arrival.
	///
	/// The coins one transfer pays the wallet share the room of the coins
	/// given. Every coin drawing on one counted coin's room, through any
	/// chain, is placed in the same read or waits with the others. The coin
	/// given then leaves the note, and its room with it. A coin of the same
	/// transfer the wallet first holds after that read finds it gone, and
	/// arrives as any payment does, so no room is counted twice.
	fn inherit(&self, coins: &[(CoinRow, Lineage, Place)], unplaced: &[usize], sticky: &mut BTreeSet<String>,
		caps: &mut BTreeMap<String, u128>, rates: &BTreeMap<AssetId, u64>) -> Result<Heirs, Error> {
		let store = self.store.coins()?;
		let at: HashMap<&[u8], usize> = store.iter().enumerate().map(|(k, c)| (c.record.as_slice(), k)).collect();
		let worth = |c: &CoinRow| AssetId::from_str(&c.asset).ok().and_then(|a| worth_at(rates, a, c.value));
		let mut lines: Vec<Line> = vec![];
		let mut line_of: HashMap<Vec<u8>, usize> = HashMap::new();
		let mut made: Vec<Made> = vec![];
		let mut made_of: HashMap<Vec<Vec<u8>>, usize> = HashMap::new();
		let mut todo: Vec<(usize, CoinRecord)> = vec![];
		for &i in unplaced {
			let c = &coins[i].0;
			let Ok(record) = Self::record_of(c) else { continue };
			let entry = self.store.coin_entry(&c.leaf_id)?.unwrap_or(u64::MAX);
			let order = (entry, at.get(c.record.as_slice()).copied().unwrap_or(usize::MAX), output_index(&record));
			line_of.insert(c.record.clone(), lines.len());
			todo.push((lines.len(), record));
			lines.push(Line { held: Some(i), worth: worth(c), order, from: None, room: None });
		}
		// Each coin's transfer, and the coins of the wallet's given in it. A
		// received coin given that is no longer held is read in turn.
		while let Some((l, record)) = todo.pop() {
			let inputs: Vec<(&CoinRecord, Option<bool>)> = match &record {
				CoinRecord::Transfer(t) => t.inputs.iter().map(|x| (&x.coin, Some(x.exit))).collect(),
				CoinRecord::Fill(f) => std::iter::once((&f.fill.order, None)).chain(f.fill.inputs.iter().map(|x| (&x.coin, Some(x.exit)))).collect(),
				_ => continue,
			};
			// The coins of one transfer spend the same inputs.
			let Ok(key) = inputs.iter().map(|(c, _)| c.to_bytes()).collect::<Result<Vec<_>, _>>() else { continue };
			if let Some(&m) = made_of.get(&key) {
				made[m].lines.push(l);
				lines[l].from = Some(m);
				continue;
			}
			let mine: Vec<(&CoinRecord, &[u8])> = inputs.iter().zip(&key).filter(|((c, _), _)| self.is_mine(c))
				.map(|((c, _), b)| (*c, b.as_slice())).collect();
			let own_payment = mine.len() == inputs.len();
			let trade = !own_payment && !mine.is_empty() && inputs.iter().all(|(_, e)| e.unwrap_or(true));
			// The coins given that bring received value in. A coin of the
			// wallet's own lineage, or a trade's, brings none. A received one
			// that is held and not counted (arriving, or never placed) brings
			// value that never passed the limit, so the coins made take no
			// place of anything and arrive as any payment does. A counted one
			// still held waits until it is spent: until then it counts itself.
			let mut uncounted = !own_payment && !trade;
			let mut given: Vec<Given> = vec![];
			let mut walk: Vec<(&CoinRecord, &[u8], Option<(usize, &CoinRow)>)> = vec![];
			for &(c, bytes) in &mine {
				let row = at.get(bytes).map(|k| (*k, &store[*k]));
				let holds = row.is_some_and(|(_, r)| PLACED.contains(&r.state.as_str()));
				match row {
					Some((_, r)) if sticky.contains(&r.leaf_id) => given.push(Given::Counted { leaf: r.leaf_id.clone(), held: holds,
						room: worth(r).map(|w| caps.get(&r.leaf_id).map_or(w, |cap| w.min(*cap))) }),
					_ if self.lineage(c) != Lineage::Received => {},
					_ if holds => uncounted = true,
					_ => walk.push((c, bytes, row)),
				}
			}
			if !uncounted {
				for (c, bytes, row) in walk {
					let n = match line_of.get(bytes) {
						Some(n) => *n,
						None => {
							let (w, entry, pos) = match row {
								Some((k, r)) => (worth(r), self.store.coin_entry(&r.leaf_id)?.unwrap_or(u64::MAX), k),
								None => (output_of(c).and_then(|(a, v)| worth_at(rates, a, v)), u64::MAX, usize::MAX),
							};
							let n = lines.len();
							lines.push(Line { held: None, worth: w, order: (entry, pos, output_index(c)), from: None, room: None });
							line_of.insert(bytes.to_vec(), n);
							todo.push((n, c.clone()));
							n
						},
					};
					given.push(Given::Line(n));
				}
			}
			lines[l].from = Some(made.len());
			made_of.insert(key, made.len());
			made.push(Made { given, trade, lines: vec![l], hops: record_hops(&record), uncounted, capped: false, wait: false });
		}
		// Each transfer in turn, before any that spends what it paid: whether
		// received value that never passed the limit went in, whether what it
		// paid carries a bound (a trade, or a coin given has one), and whether
		// it waits. It waits while a counted coin given is still held, or
		// while the node gives no rate for a coin it paid, or for a coin
		// given, that a bound is read from. A cap is never written from a
		// missing rate.
		let mut order: Vec<usize> = (0..made.len()).collect();
		order.sort_by_key(|m| made[*m].hops);
		for &m in &order {
			let (mut uncounted, mut capped, mut counted, mut held, mut unvalued) = (made[m].uncounted, made[m].trade, false, false, false);
			for g in &made[m].given {
				match g {
					Given::Counted { leaf, held: h, room } => {
						counted = true;
						capped |= caps.contains_key(leaf);
						held |= *h;
						unvalued |= room.is_none();
					},
					Given::Line(n) => match lines[*n].from.map(|f| &made[f]) {
						Some(f) if !f.uncounted => {
							counted = true;
							capped |= f.capped;
							unvalued |= lines[*n].worth.is_none();
						},
						_ => uncounted = true,
					},
				}
			}
			let uncounted = uncounted || !counted;
			unvalued |= made[m].lines.iter().any(|l| lines[*l].worth.is_none());
			let mk = &mut made[m];
			mk.uncounted = uncounted;
			mk.capped = capped;
			mk.wait = !uncounted && (held || (capped && unvalued));
		}
		// The transfers drawing on one counted coin's room, through any chain,
		// are placed together or wait together: a read that placed some and
		// kept the coin given for the others would give its room twice.
		fn top(up: &mut [usize], mut x: usize) -> usize {
			while up[x] != x {
				up[x] = up[up[x]];
				x = up[x];
			}
			x
		}
		let mut up: Vec<usize> = (0..made.len()).collect();
		let mut first: HashMap<&str, usize> = HashMap::new();
		for (m, mk) in made.iter().enumerate() {
			if mk.uncounted {
				continue;
			}
			for g in &mk.given {
				let other = match g {
					Given::Counted { leaf, .. } => Some(*first.entry(leaf.as_str()).or_insert(m)),
					Given::Line(n) => lines[*n].from,
				};
				if let Some(o) = other {
					let (a, b) = (top(&mut up, m), top(&mut up, o));
					up[a] = b;
				}
			}
		}
		let waits: BTreeSet<usize> = (0..made.len()).filter(|m| made[*m].wait).map(|m| top(&mut up, m)).collect();
		let mut heirs = Heirs::default();
		// What is left of each coin given's room, by leaf id for a counted
		// coin noted and by line for one read in turn.
		let mut left_of: HashMap<&str, u128> = HashMap::new();
		let mut left_line: HashMap<usize, u128> = HashMap::new();
		for &m in &order {
			if made[m].uncounted {
				continue;
			}
			// While it waits, its coins arrive, and the counted coins given that
			// are spent stay noted so that a later read places them. The room
			// they held stays taken, so no payment counts in it meanwhile.
			if waits.contains(&top(&mut up, m)) {
				for l in &made[m].lines {
					if let Some(i) = lines[*l].held {
						heirs.deferred.insert(coins[i].0.leaf_id.clone());
					}
				}
				for g in &made[m].given {
					if let Given::Counted { leaf, held: false, room } = g && heirs.keep.insert(leaf.clone()) {
						match room {
							Some(v) => heirs.reserved += v,
							None => heirs.reserve_unknown = true,
						}
					}
				}
				continue;
			}
			// The coins one transfer pays the wallet share what the coins given
			// counted: each counts at most what is left of it, in the order the
			// wallet holds them. A trade's coins, and those of an own payment
			// out of a capped coin, carry on the caps of the coins given. So
			// neither paying itself nor trading on ever turns a trade's gain
			// into counted value. Every coin here is valued: one that is not
			// waits above.
			let mut sibs = made[m].lines.clone();
			sibs.sort_by_key(|l| lines[*l].order);
			for l in sibs {
				let worth = lines[l].worth;
				let room = if made[m].capped {
					let mut want = worth.unwrap_or(0);
					for g in &made[m].given {
						let left = match g {
							Given::Counted { leaf, room, .. } => left_of.entry(leaf.as_str()).or_insert(room.unwrap_or(0)),
							Given::Line(n) => left_line.entry(*n).or_insert(lines[*n].room.unwrap_or(0)),
						};
						let take = want.min(*left);
						*left -= take;
						want -= take;
					}
					Some(worth.unwrap_or(0) - want)
				} else {
					worth
				};
				lines[l].room = room;
				if let Some(i) = lines[l].held {
					let leaf = &coins[i].0.leaf_id;
					if made[m].capped {
						caps.insert(leaf.clone(), room.unwrap_or(0));
					}
					sticky.insert(leaf.clone());
					heirs.inherited = true;
				}
			}
		}
		Ok(heirs)
	}

	/// The coins a selection for `spend` may not take, by leaf id: none
	/// while the wallet sets no instant limit. When the places cannot be
	/// read, every coin of a lineage other than the wallet's own.
	pub(crate) fn unspendable(&self, spend: Spend) -> Result<BTreeSet<String>, Error> {
		// A coin another store of the mnemonic spent, which no catch-up has
		// settled yet, is never taken ([`Wallet::spent_elsewhere`]).
		let mut out = self.spent_elsewhere()?;
		if self.own_instant_limit()?.is_none() {
			return Ok(out);
		}
		out.extend(match self.places() {
			Ok(p) => Self::barred(&p, spend),
			Err(_) => self.store.coins_in("live")?.into_iter()
				.filter(|c| Self::record_of(c).map(|r| self.lineage(&r)).unwrap_or(Lineage::Received) != Lineage::Own)
				.map(|c| c.leaf_id).collect(),
		});
		Ok(out)
	}

	/// The coins of `places` a selection for `spend` may not take for their
	/// place, by leaf id: every coin `arriving`, and for the leg of a
	/// cross-chain swap paid to another party every coin of trade `proceeds`.
	pub(crate) fn barred(places: &Places, spend: Spend) -> Vec<String> {
		let barred = |p: Place| p == Place::Arriving || (spend == Spend::CrossChain && p == Place::Proceeds);
		places.coins.iter().filter(|(_, _, p)| barred(*p)).map(|(c, ..)| c.leaf_id.clone()).collect()
	}

	/// The coins of `places` placed as trade proceeds that a refresh may
	/// give up, of `asset` when named, by leaf id: live, and none of a
	/// resting order (a fill that rests the order again is of `trade`
	/// lineage, and refreshing its coin cancels the order), of a channel, or
	/// held out as spent by another device of the wallet (`elsewhere`,
	/// [`Wallet::spent_elsewhere`]), which is not the wallet's to move.
	#[cfg(test)]
	fn live_proceeds(places: &Places, asset: Option<AssetId>, elsewhere: &BTreeSet<String>) -> Vec<String> {
		let asset = asset.map(|a| a.to_string());
		places.coins.iter()
			.filter(|(c, _, pl)| *pl == Place::Proceeds && c.state == "live" && asset.as_ref().is_none_or(|a| c.asset == *a))
			.filter(|(c, ..)| !super::resting::is_order_coin(c) && !places.channels.contains(&c.leaf_id) && !elsewhere.contains(&c.leaf_id))
			.map(|(c, ..)| c.leaf_id.clone()).collect()
	}

	/// The trade proceeds of `asset` that [`Self::settle_proceeds`] gives up
	/// for a cross-chain leg whose refusal names `named`
	/// ([`Error::SettleFirst`]): those of them [`Self::live_proceeds`]
	/// allows. None with no limit set: nothing bars proceeds then.
	#[cfg(test)]
	pub(crate) fn proceeds_to_settle(&self, asset: AssetId, named: &[String]) -> Result<Vec<String>, Error> {
		if self.own_instant_limit()?.is_none() {
			return Ok(vec![]);
		}
		let p = self.places()?;
		Ok(Self::live_proceeds(&p, Some(asset), &self.spent_elsewhere()?).into_iter().filter(|l| named.contains(l)).collect())
	}

	/// Gives up in the next round the trade proceeds of `asset` that the
	/// refusal of a cross-chain leg names (`named`, [`Error::SettleFirst`]),
	/// as [`Self::proceeds_to_settle`] sorts them, so that the leg, which
	/// only settled and counted coins may pay, goes ahead after it: all in
	/// one refresh when the operator takes them so, else each alone, so one
	/// it refuses (above the wallet's fee bound, past its exit deadline)
	/// holds back no other. Their refresh is the wallet's own, so a payment
	/// that needs them takes it back while it waits, as any. Answers what it
	/// gave up (0 when none, or with no limit set) and each coin it could
	/// not, with why: a coin that fails holds back none of the others.
	#[cfg(test)]
	pub(crate) fn settle_proceeds(&mut self, asset: AssetId, named: &[String]) -> Result<(u64, Vec<(String, String)>), Error> {
		let ids = self.proceeds_to_settle(asset, named)?;
		if ids.is_empty() {
			return Ok((0, vec![]));
		}
		let (given, failed) = match self.refresh_quote(&ids, None) {
			// Once the whole is submitted nothing falls back to each alone.
			Ok(quote) => {
				self.participate(quote, None)?;
				(ids, vec![])
			},
			Err(_) => Self::give_each(ids, |id| {
				let quote = self.refresh_quote(&[id.to_string()], None)?;
				self.participate(quote, None).map(|_| ())
			}),
		};
		let mut value = 0u64;
		for l in &given {
			value = value.saturating_add(self.store.coin(l)?.map_or(0, |c| c.value));
		}
		Ok((value, failed))
	}

	/// Gives up each of `ids` alone by `give`, every one whatever another
	/// met: those given up, and those not with why (leaf id, reason).
	#[cfg(test)]
	fn give_each(ids: Vec<String>, mut give: impl FnMut(&str) -> Result<(), Error>) -> (Vec<String>, Vec<(String, String)>) {
		let (mut given, mut failed) = (vec![], vec![]);
		for id in ids {
			match give(&id) {
				Ok(()) => given.push(id),
				Err(e) => failed.push((id, e.to_string())),
			}
		}
		(given, failed)
	}

	/// `settle_first`: puts through the operator's next round the coins a
	/// spend waits for ([`Error::SettleFirst`] names them, as `coins`), or,
	/// with `asset` alone, every coin of it that pays out of round only
	/// after a round ([`Wallet::round_first`] for a payment) and every coin
	/// of it a round of the wallet's holds now (given up, not final yet, or
	/// final with its new coins not taken yet). Each coin still live is
	/// given up in a refresh for a coin of the wallet's own (`settling`).
	/// One already given up waits for its round as it is (`waiting`), and so
	/// does one whose round is through while the coins it made cannot be
	/// spent yet: their round not final, or final with the operator's
	/// preimage for them still to come. One the wallet no longer holds and
	/// whose round left it coins it can spend is through (`done`); one the
	/// operator would not take now stays live, with why (`left`), one
	/// given up in a refresh whose round the wallet refused is left too, with
	/// why (no round brings it back, and no wait counts it), and so is one
	/// held by an open trade (`offered` or `sending`), which is neither given
	/// up nor ready until that trade is through. Asked again
	/// it gives up nothing twice, so a program asks it again while it waits.
	/// `ready` once nothing named is settling, waiting or held by an open
	/// trade: the spend can be asked again, and pays. While a round or a
	/// hold is waited for, `final_in_seconds` is the
	/// most it should take from now, read from where each round stands on
	/// the chain, the operator's round interval and block time, and the
	/// anchor depth it counts finality at ([`Self::final_within`]), and
	/// `usual_in_seconds` what it usually takes (less than the most only
	/// while a round may be held for other participations' forfeits, which
	/// usually come within a round interval and may take the operator's
	/// whole window), and `waiting_for` the step the furthest of them waits
	/// for ([`Wait`]):
	/// `round`, `forfeits`, `block`, `certificate`, `anchor` or `release`. Each answer
	/// counts again from where things stand, so a wait past its time (an
	/// operator slow to release, a parent chain slow to bury) keeps
	/// answering the same step and its usual time: a program that told a
	/// person a time keeps it, and moves it on only when `waiting_for` goes
	/// back to an earlier step (a new round, an anchor rollback). Costs
	/// the refresh's fee per coin given up, within `max_fee_ppm` (by
	/// default the wallet's bound).
	pub fn settle_first(&mut self, coins: &[String], asset: Option<AssetId>, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		self.settle_first_spread(coins, asset, max_fee_ppm, false)
	}

	/// [`Self::settle_first`], and with `spread` each asset's refresh cut
	/// into pieces as [`Self::spread_of`] plans them (a small holding, or a
	/// supervised asset, stays one coin), so a wallet that trades on uses
	/// up one coin's room at a time while the others trade. The fee is the
	/// same: the operator charges for the coins given up, not for the
	/// leaves made.
	pub fn settle_first_spread(&mut self, coins: &[String], asset: Option<AssetId>, max_fee_ppm: Option<u64>, spread: bool)
		-> Result<Value, Error>
	{
		// Coins another store of the mnemonic spent are settled by a catch-up,
		// which this one runs while any is held out: one it settled is through.
		if let Err(e) = self.settle_spent_elsewhere() {
			self.store.refused("the catch-up for coins spent elsewhere", &e.to_string())?;
		}
		let info = self.server_info()?;
		let ids: Vec<String> = if !coins.is_empty() {
			coins.to_vec()
		} else if let Some(a) = asset {
			let mut ids: Vec<String> = self.round_first(&info, a, Spend::Pay, super::pay::depth_limit(&info), super::pay::Reads::ALL)?.into_iter().map(|(l, ..)| l).collect();
			// And every coin of it the wallet's own rounds hold now (given up in a
			// refresh, or not final yet), which a spend waits for as it is (one
			// given up in a refresh whose round the wallet refused is left,
			// saying why: [`Self::sorted`]).
			for c in self.store.coins_in_states(&["given", "pending"])? {
				// A board the operator holds lost waits for no round.
				let lost_board = c.kind == "board" && c.note.contains(super::wallet::BOARD_LOST);
				if c.asset == a.to_string() && !ids.contains(&c.leaf_id) && !lost_board {
					ids.push(c.leaf_id);
				}
			}
			ids
		} else {
			return Err(Error::Parse("name the coins to settle, or the asset".into()));
		};
		let Sorted { give, waiting, done, mut rounds, held_left, refused, in_trade } = self.sorted(ids)?;
		// A coin of a refresh whose round the wallet refused waits for no
		// round: it is the wallet's again once the operator gives it back.
		let mut left: Vec<Value> = refused.into_iter().map(|(id, round)| json!({"leaf_id": id, "why": format!("given up in a refresh \
			whose round {} the wallet refused: no round brings it back; it is live again once the operator voids that refresh or lets \
			it expire, and goes into a round anew then", round)})).collect();
		let open_trade = !in_trade.is_empty();
		left.extend(in_trade.into_iter().map(|id| json!({"leaf_id": id, "why": "held by an open trade"})));
		let mut settling = vec![];
		// With `spread`, each asset on its own, so each is cut by its own
		// plan; else all together.
		let groups: Vec<Vec<String>> = if spread {
			let mut by: BTreeMap<String, Vec<String>> = BTreeMap::new();
			for id in give {
				let a = self.store.coin(&id)?.map(|c| c.asset).unwrap_or_default();
				by.entry(a).or_default().push(id);
			}
			by.into_values().collect()
		} else if give.is_empty() {
			vec![]
		} else {
			vec![give]
		};
		for give in groups {
			let plan = match (spread, self.store.coin(&give[0])?) {
				(true, Some(c)) => self.spread_of(&info, AssetId::from_str(&c.asset).map_err(|e| Error::Store(e.to_string()))?, &give)?,
				_ => None,
			};
			let cut = |q: &mut super::round::RefreshQuote| {
				if let Some((piece, count)) = plan {
					// A plan the value cannot be cut by leaves it one coin.
					let _ = q.in_pieces(piece, count);
				}
			};
			// All in one refresh when the operator takes them so; else each
			// alone, so one it refuses holds back no other.
			match self.refresh_quote(&give, max_fee_ppm) {
				Ok(mut q) => {
					cut(&mut q);
					let answer = self.participate(q, None);
					self.sort_given(give, &answer, &mut settling, &mut left)?;
					answer?;
				},
				Err(_) => for id in give {
					match self.refresh_quote(std::slice::from_ref(&id), max_fee_ppm) {
						Ok(mut q) => {
							cut(&mut q);
							let answer = self.participate(q, None);
							self.sort_given(vec![id], &answer, &mut settling, &mut left)?;
						},
						Err(e) => left.push(json!({"leaf_id": id, "why": e.to_string()})),
					}
				},
			}
		}
		if !settling.is_empty() {
			rounds.push(None);
		}
		let ready = settling.is_empty() && waiting.is_empty() && !open_trade;
		let mut v = json!({"settling": settling, "waiting": waiting, "done": done, "left": left, "ready": ready});
		if !rounds.is_empty() || held_left.is_some() {
			let w = self.wait_with_holds(&info, &rounds, held_left)?;
			v["final_in_seconds"] = json!(w.most);
			v["usual_in_seconds"] = json!(w.usual);
			v["waiting_for"] = json!(w.step.name());
		}
		Ok(v)
	}

	/// Sorts `ids`, whose refresh [`Self::participate`] answered with
	/// `answer`, for [`Self::settle_first_spread`]: into `settling` those
	/// given up, kept at once from any payment or trade that would take them
	/// back ([`Self::keep_settling`]), whatever the coins after them meet;
	/// into `left`, with why, those the operator did not take. More than
	/// [`super::round::MAX_GIVEN`] coins go in several participations, and it
	/// may take some of them alone; one it could not be asked to take now
	/// stands, its coins given up.
	fn sort_given(&self, ids: Vec<String>, answer: &Result<Value, Error>, settling: &mut Vec<String>, left: &mut Vec<Value>)
		-> Result<(), Error>
	{
		let mut given = vec![];
		for id in ids {
			if self.store.coin(&id)?.is_some_and(|c| c.state == "given") {
				given.push(id);
				continue;
			}
			let why = match answer {
				Ok(v) => v["participations"].as_array().into_iter().flatten()
					.find(|p| p["gives"].as_array().is_some_and(|g| g.iter().any(|l| l.as_str() == Some(&id))))
					.and_then(|p| p["error"].as_str()).unwrap_or("the operator did not take it").to_string(),
				Err(e) => e.to_string(),
			};
			left.push(json!({"leaf_id": id, "why": why}));
		}
		self.keep_settling(&given)?;
		settling.extend(given);
		Ok(())
	}

	/// How [`Self::settle_first_spread`] cuts a refresh of `asset`: pieces
	/// of what size, and at most how many, the rest one reserve coin
	/// ([`super::round::pieces_of`]); `None` for one coin. The wallet's
	/// holding of the asset `h` (its own coins live, in a refresh or in a
	/// round) keeps at most half in up to [`SPREAD_PIECES`] working pieces
	/// of `h` / 6, and the rest in one reserve coin: at most
	/// [`SPREAD_PIECES`] + 1 coins with the wallet's others of the asset
	/// (`giving` are those the refresh gives up), as many as the makers
	/// keep working,
	/// and a trade of up to half the holding still goes from one coin. A
	/// piece is never below [`SPREAD_LEAF_MULTIPLE`] times the operator's
	/// smallest leaf, nor below [`SPREAD_EXIT_MULTIPLE`] times what one
	/// coin's exit costs on the chain at the reserves' cover of the node's
	/// floor ([`SPREAD_EXIT_VSIZE`] vbytes), so a small holding stays one
	/// coin and the pieces grow in number with the holding. A supervised
	/// asset's leaf is a landing leaf, which is not cut: one coin.
	pub(crate) fn spread_of(&self, info: &Value, asset: AssetId, giving: &[String]) -> Result<Option<(u64, usize)>, Error> {
		if self.landing_rule(info, asset)?.is_some() {
			return Ok(None);
		}
		let (mut held, mut others): (u64, usize) = (0, 0);
		// A coin held out as spent by another device is not the wallet's to count.
		let elsewhere = self.spent_elsewhere()?;
		for c in self.store.coins_in_states(&["live", "given", "pending", "forfeited"])? {
			if c.asset != asset.to_string() || super::resting::is_order_coin(&c) || self.channel_worth(&c)?.is_some()
				|| elsewhere.contains(&c.leaf_id)
			{
				continue;
			}
			held = held.saturating_add(c.value);
			others += usize::from(!giving.contains(&c.leaf_id));
		}
		let min = Self::min_leaf(info, asset)?;
		let exit = self.chain.floor_per_kvb(asset)?
			.map(|f| SPREAD_EXIT_VSIZE.saturating_mul(f).saturating_mul(super::wallet::RESERVE_MULTIPLE) / 1_000).unwrap_or(0);
		Ok(spread_plan(held, min, exit, others))
	}

	/// `ids` as `settle_first` sorts them: the live plain ones it gives up,
	/// the ones that wait for a round as they are (including a live channel
	/// coin whose round is not final yet), the ones that are through
	/// (including a live final channel coin, which an offboard round settles
	/// directly without refreshing or closing the channel), the ones left out
	/// of any round (a refused round's, or held by an open trade), and the
	/// round each waiting one waits for (`None` or empty for one not built
	/// yet; a live one, once given up, waits for one not built yet).
	fn sorted(&self, ids: Vec<String>) -> Result<Sorted, Error> {
		let (mut give, mut waiting, mut done) = (vec![], vec![], vec![]);
		let mut rounds: Vec<Option<String>> = vec![];
		let elsewhere = self.spent_elsewhere_until()?;
		let now = if elsewhere.is_empty() { 0 } else { self.now()?.to_consensus_u32() };
		let mut held_left: Option<u64> = None;
		let refused_rounds = self.in_refused_rounds()?;
		let mut refused = vec![];
		let mut in_trade = vec![];
		for id in ids {
			let Some(c) = self.store.coin(&id)? else {
				done.push(id);
				continue;
			};
			// Given up in a refresh whose round the wallet refused: no round
			// brings it back, so it waits for none.
			if let Some(round) = refused_rounds.get(&id) {
				refused.push((id, round.clone()));
				continue;
			}
			// Another store's round spends it: never given up here; it waits
			// for that round, which this store learns of only once a
			// catch-up finds it released, or for its hold to end, whichever
			// is first: the hold's end is the wait that really ends.
			if let Some(until) = elsewhere.get(&id) {
				let left = u64::from(until.saturating_sub(now));
				held_left = Some(held_left.map_or(left, |h| h.max(left)));
				waiting.push(id);
				continue;
			}
			match c.state.as_str() {
				"live" => {
					if self.channel_worth(&c)?.is_some() {
						let (_, held) = self.held(&c)?;
						if held.all_final() {
							done.push(id);
						} else {
							rounds.push(c.bases.last().cloned());
							waiting.push(id);
						}
					} else {
						give.push(id);
					}
				},
				"given" => {
					// The round the operator built for it, once the wallet has
					// read it (a held round, before its forfeits); else none yet.
					rounds.push(Self::participation_of(&c).and_then(|p| self.store.participation(&p).ok().flatten()).and_then(|p| p.6));
					waiting.push(id);
				},
				"pending" => {
					rounds.push(c.bases.last().cloned());
					waiting.push(id);
				},
				"forfeited" | "spent" => match self.made_by_round_waits(&c)? {
					Some(round) => {
						rounds.push(Some(round));
						waiting.push(id);
					},
					None => done.push(id),
				},
				"offered" | "sending" => in_trade.push(id),
				_ => done.push(id),
			}
		}
		Ok(Sorted { give, waiting, done, rounds, held_left, refused, in_trade })
	}

	/// The wait of `rounds` together: the round furthest from done names the
	/// step waited for, the most it takes and what it usually takes.
	/// [`Self::wait_of`] `rounds`, and `held_left` seconds for a coin held
	/// out as spent elsewhere, whose hold ends then at the latest.
	fn wait_with_holds(&self, info: &Value, rounds: &[Option<String>], held_left: Option<u64>) -> Result<Within, Error> {
		let mut w = if rounds.is_empty() { Within { most: 0, usual: 0, step: Wait::Release } } else { self.wait_of(info, rounds)? };
		if let Some(h) = held_left {
			w.most = w.most.max(h);
			w.usual = w.usual.max(h);
			w.step = w.step.min(Wait::Round);
		}
		Ok(w)
	}

	fn wait_of(&self, info: &Value, rounds: &[Option<String>]) -> Result<Within, Error> {
		let mut out = Within { most: 0, usual: 0, step: Wait::Release };
		for r in rounds {
			let w = self.final_within(info, r.as_deref())?;
			out.most = out.most.max(w.most);
			out.usual = out.usual.max(w.usual);
			out.step = out.step.min(w.step);
		}
		Ok(out)
	}

	/// How long the coins a [`Error::SettleFirst`] names wait, as
	/// `settle_first` would answer once asked for them: `(final_in_seconds,
	/// usual_in_seconds, waiting_for)`, the refusal's own reading of when the
	/// spend can be asked again. `None` when it cannot be read now.
	pub(crate) fn settle_wait(&self, coins: &[String]) -> Option<(u64, u64, &'static str)> {
		let info = self.server_info().ok()?;
		let Sorted { give, rounds, held_left, .. } = self.sorted(coins.to_vec()).ok()?;
		let mut rounds = rounds;
		if !give.is_empty() {
			rounds.push(None);
		}
		if rounds.is_empty() && held_left.is_none() {
			return None;
		}
		let w = self.wait_with_holds(&info, &rounds, held_left).ok()?;
		Some((w.most, w.usual, w.step.name()))
	}

	/// For a coin given up (`forfeited`) or spent (`spent`) by a
	/// participation of the wallet's own, while the coins that participation
	/// makes, or the coin itself, cannot be spent yet: the round they wait
	/// for, empty for a round not built yet.
	/// - The participation waits for a round (`submitting`, `pending`), as
	///   after a held round it was in was dropped: a round not built yet.
	/// - Its forfeits are signed and the operator's preimage is still to
	///   come (`issued`, `forfeiting`): its round, unless that round was held
	///   and is neither in a block nor in the mempool, and the operator says
	///   the participation waits for a round again (the held round dropped):
	///   a round not built yet.
	/// - It is released and a coin it made is `pending` (its round not
	///   final): its round.
	/// - It is void or expired, and the operator gave the coin back while a
	///   forfeit it signed for a round that is not gone stands (D75, marked
	///   by `given_back_key`): the coin is the wallet's again once that round
	///   can no longer confirm, and then goes into a round anew, so a round
	///   not built yet. A coin the operator keeps under its forfeit is not
	///   waiting for a round: it goes home by the claim, the refund or its
	///   exit.
	/// `None` once they can be spent, or for a coin spent otherwise.
	fn made_by_round_waits(&self, c: &CoinRow) -> Result<Option<String>, Error> {
		// The participation its note or `spent_by` names, else, for a coin
		// held under a forfeit, the one its latest forfeit was signed for.
		let pid = match Self::participation_of(c) {
			Some(p) => p,
			None if c.state == "forfeited" => match self.store.forfeits_of(&c.leaf_id)?.into_iter().last() {
				Some(f) => f.participation,
				None => return Ok(None),
			},
			None => return Ok(None),
		};
		let Some((_, _, _, _, state, _, round)) = self.store.participation(&pid)? else { return Ok(None) };
		let round = round.or_else(|| self.store.participation_news(&pid).ok().flatten()
			.and_then(|n| serde_json::from_str::<Value>(&n).ok()).and_then(|n| n["round"].as_str().map(str::to_string)));
		match state.as_str() {
			"submitting" | "pending" => Ok(Some(String::new())),
			"issued" | "forfeiting" => {
				let round = round.unwrap_or_default();
				// A held round neither in a block nor in the node's mempool may
				// have been dropped, the participation waiting for a round again:
				// the operator says which.
				if let Ok(txid) = elements::Txid::from_str(&round) {
					if matches!(self.chain.finality(&txid)?, Finality::NotInChain { in_mempool: false }) {
						if let Ok(st) = self.server.post("participation_status", &json!({"participation_id": pid})) {
							if st["state"] == "pending" {
								return Ok(Some(String::new()));
							}
						}
					}
				}
				Ok(Some(round))
			},
			"released" => {
				let Some(round) = round else { return Ok(None) };
				let made_pending = self.store.coins_in("pending")?.into_iter().any(|n| n.bases.contains(&round));
				Ok(made_pending.then_some(round))
			},
			"void" | "expired" if c.state == "forfeited" && self.store.meta(&super::round::given_back_key(&c.leaf_id))?.is_some() => {
				Ok(Some(String::new()))
			},
			_ => Ok(None),
		}
	}

	/// The most seconds until `round` (a txid; empty or `None` for a round
	/// not built yet) is final at the operator's anchor depth and its coins
	/// are the wallet's, and the step it waits for now. Each step counts
	/// every step after it: the operator's next round when it is not built
	/// (`fills.round_interval_seconds`); for a round built and held
	/// unbroadcast (neither in a block nor in the node's mempool), the
	/// operator's window for the other participations' forfeits
	/// (`fills.forfeit_window_seconds`); a block for its transaction to be
	/// mined and one more for the certificate a block above may carry
	/// (`fills.block_seconds`); a Bitcoin block for each anchor block still
	/// to bury it; and one round interval for the operator's release of the
	/// new coins, which it makes in its pass over the rounds once it holds
	/// the round final. An operator whose batches have no sweep
	/// (`batches.no_sweep`) holds every round so, so a round not built yet
	/// counts that window too. What it usually takes counts a round interval
	/// for the forfeits in place of the window.
	pub(crate) fn final_within(&self, info: &Value, round: Option<&str>) -> Result<Within, Error> {
		let txid = round.and_then(|t| elements::Txid::from_str(t).ok());
		let finality = match txid {
			Some(t) => Some(self.chain.finality(&t)?),
			None => None,
		};
		Ok(wait_counts(info, self.chain.anchor_depth(), finality.as_ref()))
	}

	/// `coin_places`: every coin the wallet holds in a place (with its kind:
	/// a `board` arriving waits on its board's block and anchor), the totals of
	/// each place by asset, what can be spent now by asset (`settled`,
	/// `proceeds` and `counted` coins that are live), and the instant limit.
	/// Each coin says whether the wallet counts it at risk out of round now
	/// (`at_risk`): what the operator, with someone other than the wallet,
	/// could take by signing twice, which the bond and the instant budget
	/// weigh ([`super::bond`]); the coins so marked sum, by asset, to the
	/// bond answer's `out_of_round`. A caller reads that mark, not the
	/// lineage and the state, to know what counts against the budget. When a
	/// coin's record cannot be read the mark is `null` for every coin and
	/// `at_risk_error` says why; the places still answer.
	/// See the [module documentation](self).
	pub fn coin_places(&self) -> Result<Value, Error> {
		self.coin_places_of(self.places()?)
	}

	/// [`Self::coin_places`] of the places `p`.
	pub(crate) fn coin_places_of(&self, p: Places) -> Result<Value, Error> {
		// Unknown (`null`) for every coin, with why, when it cannot be read: the
		// places still answer.
		let (at_risk, at_risk_error) = match self.at_risk_coins() {
			Ok(cs) => (Some(cs.into_iter().map(|c| c.leaf_id).collect::<BTreeSet<String>>()), None),
			Err(e) => (None, Some(e.to_string())),
		};
		// A coin held out as spent elsewhere is the wallet's still, and not
		// spendable now ([`Wallet::spent_elsewhere`]).
		let held = self.spent_elsewhere_until()?;
		let mut totals: BTreeMap<String, BTreeMap<&'static str, u128>> = BTreeMap::new();
		let mut spendable: BTreeMap<String, u128> = BTreeMap::new();
		let mut coins = vec![];
		for (c, lineage, place) in &p.coins {
			*totals.entry(c.asset.clone()).or_default().entry(place.name()).or_default() += c.value as u128;
			if c.state == "live" && *place != Place::Arriving && !p.channels.contains(&c.leaf_id) && !held.contains_key(&c.leaf_id) {
				*spendable.entry(c.asset.clone()).or_default() += c.value as u128;
			}
			let hops = Self::record_of(c).map(|r| record_hops(&r)).unwrap_or(0);
			let mut v = json!({"leaf_id": c.leaf_id, "asset": c.asset, "value": c.value.to_string(), "state": c.state, "kind": c.kind,
				"lineage": match lineage { Lineage::Own => "own", Lineage::Trade => "trade", Lineage::Received => "received" },
				"place": place.name(), "hops": hops, "at_risk": at_risk.as_ref().map(|a| a.contains(&c.leaf_id))});
			if p.channels.contains(&c.leaf_id) {
				v["channel"] = json!(true);
			}
			if let Some(until) = held.get(&c.leaf_id) {
				v["spent_elsewhere_until"] = json!(until);
			}
			coins.push(v);
		}
		let totals: serde_json::Map<String, Value> = totals.into_iter()
			.map(|(a, m)| (a, json!(m.into_iter().map(|(k, v)| (k.to_string(), json!(v.to_string()))).collect::<serde_json::Map<_, _>>())))
			.collect();
		let limit = p.limit.as_ref().map(|l| json!({"value": l.value.to_string(), "own": l.own.to_string(),
			"operator": l.operator.map(|v| v.to_string()), "bond_share": l.bond_share.map(|v| v.to_string()), "bond": l.bond,
			"counted": p.counted.to_string(), "room": l.value.saturating_sub(p.counted).to_string()}));
		Ok(json!({
			"instant_limit": limit, "coins": coins, "totals": totals,
			"spendable": spendable.into_iter().map(|(a, v)| (a, json!(v.to_string()))).collect::<serde_json::Map<_, _>>(),
			"unvalued": p.unvalued, "at_risk_error": at_risk_error,
		}))
	}
}

#[cfg(test)]
mod place_tests {
	//! Places under an instant limit, of coins written by hand: what
	//! [`Wallet::places_under`] makes of them at a limit and rates given, so
	//! that no bond need stand for the wallet to count.

	use elements::secp256k1_zkp::schnorr::Signature;
	use elements::secp256k1_zkp::{Keypair, Secp256k1, XOnlyPublicKey};
	use elements::Script;

	use arca_covenant::transfer::{FillCoin, FillLeaf, OrderFill};
	use arca_covenant::{BoardRecord, ExplicitOutput, NewLeaf, Pair, RelativeTime, Template, Transfer, TransferInput, WalletPolicy};

	use super::*;
	use super::super::chain::hex;

	/// The median time the mock node serves.
	const NOW: u32 = 1_800_000_000;
	/// An expiry far from it.
	const FAR: u32 = 1_900_000_000;

	/// Another party's key.
	fn party(k: u8) -> XOnlyPublicKey {
		Keypair::from_seckey_slice(&Secp256k1::new(), &[k; 32]).unwrap().x_only_public_key().0
	}

	/// Signatures no place reads.
	fn pair() -> Pair {
		let s = Signature::from_slice(&[1; 64]).unwrap();
		Pair { operator: s, owner: s }
	}

	/// The limit taken, `value` atoms of the reference unit.
	fn limit(value: u128) -> Limit {
		Limit { own: value, operator: None, bond_share: None, bond: "bonded".into(), value }
	}

	/// A wallet that sets an instant limit, its coins written by hand: two
	/// boards of its own in asset `x` (1,000,000 and 2,000,000, settled), and
	/// what [`Held::reassign`] pays it. X and Y are valued alike, an atom of
	/// either an atom of the reference unit.
	struct Held {
		w: Wallet,
		dir: std::path::PathBuf,
		x: AssetId,
		y: AssetId,
		boards: Vec<String>,
		rates: BTreeMap<AssetId, u64>,
		next: u8,
		/// The expiry of the next coin [`Held::reassign`] keeps.
		expiry: u32,
	}

	impl Drop for Held {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.dir);
		}
	}

	impl Held {
		fn new(tag: &str) -> Held {
			let (w, _, x, y, boards, dir) = super::super::pay::tests::margin_bound_fixture_with(tag, &[(1_000_000, FAR), (2_000_000, FAR)],
				150, None, Some(1), 25, json!({}));
			let rates = [(x, 100_000_000), (y, 100_000_000)].into_iter().collect();
			Held { w, dir, x, y, boards, rates, next: 0, expiry: FAR }
		}

		/// The places under an instant limit of `value`.
		fn places(&self, value: u128) -> Places {
			self.w.places_under(Some(limit(value)), || self.rates.clone()).unwrap()
		}

		fn nonce(&mut self) -> [u8; 32] {
			self.next += 1;
			let mut n = [0xc5; 32];
			n[0] = self.next;
			n
		}

		/// A coin of another party's (key `k`): a board of `value` of `asset`.
		fn theirs(&mut self, k: u8, asset: AssetId, value: u64) -> CoinRecord {
			let n = self.nonce();
			CoinRecord::Board(BoardRecord { template: Template::Board1, owner: party(k), owner_nonce: n, operator_nonce: n,
				exit_delay: RelativeTime::from_units(254).unwrap(), asset, value, chain: self.w.genesis, operator: self.w.operator, landing: None })
		}

		/// The record of the wallet's coin `leaf`.
		fn record(&self, leaf: &str) -> CoinRecord {
			Wallet::record_of(&self.w.store.coin(leaf).unwrap().unwrap()).unwrap()
		}

		/// A new leaf of the wallet's, under a nonce of its own.
		fn leaf(&mut self) -> NewLeaf {
			let n = self.nonce();
			NewLeaf { lock_landing: None, owner: self.w.keys.leaf_xonly(&n).unwrap(), owner_nonce: n, creator_nonce: n,
				exit_delay: RelativeTime::from_units(254).unwrap(), htlc: None, landing: None, v2: false, lock: None }
		}

		/// What a reassignment of `inputs`, each with whether its checkpoint has
		/// its owner's exit, into `outputs` pays the wallet: the record of each
		/// output marked `true`, in the order of `outputs`. Nothing is stored.
		fn reassignment(&mut self, inputs: &[(&CoinRecord, bool)], outputs: &[(AssetId, u64, bool)]) -> Vec<CoinRecord> {
			let outs: Vec<ExplicitOutput> = outputs.iter().map(|(a, v, _)| ExplicitOutput::new(*a, *v, Script::new())).collect();
			let ins: Vec<TransferInput> = inputs.iter().map(|(c, exit)| TransferInput { coin: (*c).clone(), checkpoint_value: 1,
				checkpoint: pair(), reassignment: pair(), exit: *exit, lock: None }).collect();
			let mut made = vec![];
			for (k, (_, _, mine)) in outputs.iter().enumerate() {
				if *mine {
					let leaf = self.leaf();
					made.push(CoinRecord::Transfer(Box::new(Transfer { inputs: ins.clone(), outputs: outs.clone(), index: k as u8, leaf })));
				}
			}
			made
		}

		/// What a fill of another party's resting order `order`, the wallet
		/// taking it with `inputs` (each with whether its checkpoint has its
		/// owner's exit), pays the wallet. `outputs` are the fill's: the
		/// maker's credit, for a partial fill the order resting again, then
		/// the taker's leaves, each marked `true` the wallet's. The record of
		/// each of the wallet's, in the order of `outputs`. Nothing is stored.
		fn fill(&mut self, order: &CoinRecord, inputs: &[(&CoinRecord, bool)], outputs: &[(AssetId, u64, bool)]) -> Vec<CoinRecord> {
			let outs: Vec<ExplicitOutput> = outputs.iter().map(|(a, v, _)| ExplicitOutput::new(*a, *v, Script::new())).collect();
			let ins: Vec<TransferInput> = inputs.iter().map(|(c, exit)| TransferInput { coin: (*c).clone(), checkpoint_value: 1,
				checkpoint: pair(), reassignment: pair(), exit: *exit, lock: None }).collect();
			let fill = OrderFill { order: order.clone(), signature: Signature::from_slice(&[1; 64]).unwrap(), partial: true, inputs: ins,
				outputs: outs };
			let mut made = vec![];
			for (k, (_, _, mine)) in outputs.iter().enumerate() {
				if *mine {
					let leaf = FillLeaf::New(self.leaf());
					made.push(CoinRecord::Fill(Box::new(FillCoin { fill: fill.clone(), index: k as u8, leaf })));
				}
			}
			made
		}

		/// A resting order of the wallet's own, made in a round: an `order-3`
		/// leaf of `value` of `asset`, selling it for `wants`. Its record.
		fn order(&mut self, asset: AssetId, wants: AssetId, value: u64) -> CoinRecord {
			use arca_covenant::order::{OrderLeafTerms, OrderTerms, SeqdexOrder, SeqdexVersion};
			use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
			let n = self.nonce();
			let delay = RelativeTime::from_units(254).unwrap();
			let terms = OrderLeafTerms {
				landed: SeqdexOrder { terms: OrderTerms { asset_a: asset, asset_b: wants, rate_num: 1, rate_den: 1, min_lot: 1_000 },
					maker: [0x61; 32], expiry: FAR, refund_key: party(62), version: SeqdexVersion::V2 },
				credits: [71u8, 72, 73, 74].map(|k| party(k).serialize()),
			};
			let schedule = arca_covenant::ClockSchedule::new(AssetId::from_slice(&[0x41; 32]).unwrap(), self.w.operator, delay,
				vec![arca_covenant::MedianTime::from_consensus(FAR).unwrap()]).unwrap();
			let leaf = LeafSpec { claim: None, template: Template::Order3, owner: self.w.keys.leaf_xonly(&n).unwrap(), value,
				owner_nonce: n, operator_nonce: n, exit_delay: delay, unlock_hash: [0x44; 32], htlc: None, order: Some(terms),
				landing: None, channel: None };
			let tree = Tree::build(TreeParams { asset, chain: self.w.genesis, schedule, burn: false, delegated_reclaim: false, radix: 4,
				reserve: ReserveRule::Fixed { node: 1_000, entry: 1_000 }, min_leaf: 1_000 }, &[leaf]).unwrap();
			CoinRecord::Leaf { record: tree.record(0), preimage: [0x44; 32], auths: vec![] }
		}

		/// Keeps the wallet's coin `record` live, its transfer recorded by the
		/// operator's signer at `entry`: its leaf id.
		fn keep(&mut self, record: &CoinRecord, entry: u64) -> String {
			let (asset, value) = output_of(record).unwrap();
			let n = match record {
				CoinRecord::Transfer(t) => t.leaf.owner_nonce,
				CoinRecord::Fill(f) => f.leaf.owner_nonce(),
				_ => unreachable!("a coin a transfer made"),
			};
			let kind = if matches!(record, CoinRecord::Fill(_)) { "fill" } else { "transfer" };
			let id = hex(&n);
			self.w.store.put_nonce(&n, &self.w.keys.leaf_xonly(&n).unwrap().serialize(), "receive").unwrap();
			self.w.store.use_nonce(&n, &id).unwrap();
			self.w.store.put_coin(&CoinRow { leaf_id: id.clone(), owner_nonce: n, kind: kind.into(), asset: asset.to_string(), value,
				record: record.to_bytes().unwrap(), salt: n, state: "live".into(), note: String::new(), expiry: self.expiry, bases: vec![],
				spent_by: None }).unwrap();
			self.w.store.put_coin_entry(&id, entry).unwrap();
			id
		}

		/// Spends the wallet's coins among `inputs`, as a transfer's answer or a
		/// receipt spends them.
		fn spend(&self, inputs: &[&CoinRecord]) {
			let rows = self.w.store.coins().unwrap();
			for c in inputs {
				let bytes = c.to_bytes().unwrap();
				if let Some(row) = rows.iter().find(|r| r.record == bytes) {
					self.w.store.set_coin_spent(&row.leaf_id, "the reassignment").unwrap();
				}
			}
		}

		/// A reassignment of `inputs`, each with whether its checkpoint has its
		/// owner's exit, into `outputs`: each marked `true` pays the wallet, and
		/// is kept live as a coin whose transfer the operator's signer recorded
		/// at `entry`; the wallet's own inputs are spent by it, as a transfer's
		/// answer or a receipt keeps them, all at once. The wallet's coins, by
		/// leaf id, in the order of `outputs`.
		fn reassign(&mut self, inputs: &[(&CoinRecord, bool)], outputs: &[(AssetId, u64, bool)], entry: u64) -> Vec<String> {
			let made: Vec<String> = self.reassignment(inputs, outputs).iter().map(|r| self.keep(r, entry)).collect();
			self.spend(&inputs.iter().map(|(c, _)| *c).collect::<Vec<_>>());
			made
		}
	}

	/// The leaf ids an answer of `refresh_received` names under `key`.
	fn named(v: &Value, key: &str) -> BTreeSet<String> {
		v[key].as_array().unwrap().iter().map(|l| l["leaf_id"].as_str().unwrap().to_string()).collect()
	}

	/// arca #756: the `arriving` rule's refresh gives up the arriving coins
	/// alone. The wallet holds a counted payment of Y and trade proceeds in
	/// Y, and a payment of X past its instant limit inside its refresh
	/// window, so that `expiry` names it beside `arriving` (a second rule
	/// once gave up every received coin). What goes now is that coin alone;
	/// acting on it gives up that coin alone, where the unscoped refresh
	/// would give up all three; and while its round has it, the counted
	/// coin and the proceeds are live and spendable still.
	#[test]
	fn the_arriving_rules_refresh_gives_up_the_arriving_coins_alone() {
		let _serial = super::super::chain::gap_serial();
		let mut h = Held::new("places-756-arriving-alone");
		let (x, y) = (h.x, h.y);
		let lim = 1_000_000;
		// A payment of 300,000 Y: counted.
		let s1 = h.theirs(31, y, 400_000);
		let counted = h.reassign(&[(&s1, false)], &[(y, 300_000, true), (y, 100_000, false)], 1).remove(0);
		// The wallet's settled board of X traded for 200,000 Y, every
		// checkpoint with its owner's exit: proceeds.
		let board = h.record(&h.boards[0]);
		let t = h.theirs(32, y, 200_000);
		let proceeds = h.reassign(&[(&board, true), (&t, true)], &[(y, 200_000, true), (x, 1_000_000, false)], 2).remove(0);
		// A payment of 900,000 X, past the limit, an hour before its exit deadline.
		h.expiry = NOW + WalletPolicy::EXIT_DEADLINE + 3_600;
		let s2 = h.theirs(33, x, 900_000);
		let arriving = h.reassign(&[(&s2, false)], &[(x, 900_000, true)], 3).remove(0);
		let p = h.places(lim);
		assert_eq!([p.of(&counted), p.of(&proceeds), p.of(&arriving)], [Some(Place::Counted), Some(Place::Proceeds), Some(Place::Arriving)]);
		assert_eq!(p.counted, 300_000, "under half the limit: no exposure");

		let rates = h.rates.clone();
		let need = h.w.refresh_needed_in(None, |w| w.places_under(Some(limit(lim)), || rates)).unwrap();
		let rules: BTreeMap<String, Value> = need["reasons"].as_array().unwrap().iter()
			.map(|r| (r["rule"].as_str().unwrap().to_string(), r["coins"].clone())).collect();
		assert_eq!(rules, [("arriving".to_string(), json!([arriving])), ("expiry".to_string(), json!([arriving]))].into_iter().collect(),
			"{}", need);
		let received: BTreeSet<String> = need["received"].as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect();
		assert_eq!(received, [counted.clone(), proceeds.clone(), arriving.clone()].into_iter().collect(), "{}", need);
		assert_eq!(need["give_up"], json!([arriving]), "the counted coin and the proceeds are no rule's: {}", need);
		assert_eq!(need["kept_back"], json!([]), "{}", need);

		// Acting on it. This operator takes back no refresh that waits, so
		// each coin a refresh would give up is left as it is, named with why:
		// the scoped refresh names the arriving coin alone, the unscoped one
		// every received coin.
		let give: Vec<String> = serde_json::from_value(need["give_up"].clone()).unwrap();
		let scoped = h.w.refresh_received_of(None, Some(&give)).unwrap();
		assert_eq!(named(&scoped, "left"), [arriving.clone()].into_iter().collect(), "{}", scoped);
		let every = h.w.refresh_received_of(None, None).unwrap();
		assert_eq!(named(&every, "left"), received, "{}", every);

		// Its round has it (`participate` gives it up): the counted coin and
		// the proceeds stay live, in their places, and spendable.
		h.w.store.set_coin_state(&arriving, "given", "participation of the arriving coin").unwrap();
		let cp = h.w.coin_places_of(h.places(lim)).unwrap();
		assert_eq!(cp["spendable"][y.to_string()], "500000", "{}", cp);
		assert_eq!(cp["spendable"][x.to_string()], "2000000", "the settled board left, not the arriving X: {}", cp);
		for (leaf, place) in [(&counted, "counted"), (&proceeds, "proceeds")] {
			let c = cp["coins"].as_array().unwrap().iter().find(|c| c["leaf_id"] == leaf.as_str()).unwrap();
			assert_eq!((c["state"].as_str(), c["place"].as_str()), (Some("live"), Some(place)), "{}", c);
		}
	}

	/// arca #757: trade proceeds the wallet receives while the person uses it
	/// (not left alone, far from the depth limit and from their expiry) can
	/// leave the Arca at once. A payment over Lightning, an offboard and an
	/// order on the chain are each a payment ([`Spend::Pay`]). No place bars
	/// proceeds from one, and no refusal names them as waiting for a round.
	/// They were once barred, and every such payment from them was refused
	/// until a round that no rule asked for. Only the leg of a cross-chain
	/// swap paid to another party waits for their round, and its refusal
	/// names them as proceeds. So the upkeep holds them in no round while
	/// the person uses the wallet: `refresh_needed` names no rule for them
	/// then, and they stay spendable.
	#[test]
	fn trade_proceeds_received_in_use_leave_the_arca_at_once() {
		let _serial = super::super::chain::gap_serial();
		let mut h = Held::new("places-757-in-use");
		let (x, y) = (h.x, h.y);
		let lim = 1_000_000;
		// The wallet's settled board of X traded for 400,000 Y, every
		// checkpoint with its owner's exit.
		let board = h.record(&h.boards[0]);
		let t = h.theirs(131, y, 400_000);
		let proceeds = h.reassign(&[(&board, true), (&t, true)], &[(y, 400_000, true), (x, 1_000_000, false)], 1).remove(0);
		let p = h.places(lim);
		assert_eq!(p.of(&proceeds), Some(Place::Proceeds));
		assert!(Wallet::barred(&p, Spend::Pay).is_empty(), "a payment out of the Arca takes them");
		assert!(Wallet::barred(&p, Spend::Trade).is_empty(), "so does a trade");
		assert_eq!(Wallet::barred(&p, Spend::CrossChain), vec![proceeds.clone()], "a leg paid to another party does not");
		let cp = h.w.coin_places_of(p).unwrap();
		assert_eq!(cp["spendable"][y.to_string()], "400000", "{}", cp);

		// The selection as a payment reads it: nothing bars them, and nothing
		// waits for their round; a cross-chain leg names them, as proceeds.
		let info = h.w.server_info().unwrap();
		let (deep, reads) = (super::super::pay::depth_limit(&info), super::super::pay::Reads::ALL);
		assert!(!h.w.unspendable(Spend::Pay).unwrap().contains(&proceeds));
		let pay = h.w.round_first(&info, y, Spend::Pay, deep, reads).unwrap();
		assert!(pay.is_empty(), "no payment out of the Arca waits for their round: {:?}", pay);
		let leg = h.w.round_first(&info, y, Spend::CrossChain, deep, reads).unwrap();
		assert_eq!(leg.iter().map(|(l, v, _)| (l.as_str(), *v)).collect::<Vec<_>>(), [(proceeds.as_str(), 400_000)]);
		assert!(leg[0].2.contains("trade proceeds"), "{}", leg[0].2);

		// In use, no upkeep refresh holds them in a round nobody asked for.
		let rates = h.rates.clone();
		let need = h.w.refresh_needed_in(None, |w| w.places_under(Some(limit(lim)), || rates)).unwrap();
		assert_eq!(need["received"], json!([proceeds]), "{}", need);
		assert_eq!((&need["needed"], &need["give_up"]), (&json!(false), &json!([])), "{}", need);
	}

	/// arca #757: a cross-chain leg that waits for proceeds gives up, in the
	/// next round, the live proceeds of its asset that its refusal names, and
	/// nothing else ([`Wallet::proceeds_to_settle`]). It never gives up the
	/// coin of a resting order of the wallet's that a fill rested again: that
	/// coin is of `trade` lineage, and refreshing it cancels the order. Nor a
	/// coin held out as spent by another device of the wallet, nor one in a
	/// round already, nor one of another asset, nor one the refusal does not
	/// name, nor anything but proceeds; and nothing with no instant limit
	/// set, as nothing bars proceeds then.
	#[test]
	fn a_cross_chain_leg_puts_through_a_round_the_proceeds_it_names_and_no_resting_order() {
		let _serial = super::super::chain::gap_serial();
		let mut h = Held::new("places-757-leg");
		let (x, y) = (h.x, h.y);
		// The first board for 600,000 Y in two coins, the second for 100,000 Y.
		let b0 = h.record(&h.boards[0]);
		let t = h.theirs(141, y, 600_000);
		let made = h.reassign(&[(&b0, true), (&t, true)], &[(y, 400_000, true), (y, 200_000, true), (x, 1_000_000, false)], 1);
		let (named_one, held_elsewhere) = (made[0].clone(), made[1].clone());
		let b1 = h.record(&h.boards[1]);
		let t = h.theirs(142, y, 100_000);
		let in_a_round = h.reassign(&[(&b1, true), (&t, true)], &[(y, 100_000, true), (x, 2_000_000, false)], 2).remove(0);
		// A resting order of the wallet's selling Y, filled in part: the
		// maker's credit in X, and the order resting again in Y.
		let order = h.order(y, x, 1_000_000);
		let taker = h.theirs(143, x, 300_000);
		let outs: Vec<ExplicitOutput> = [(x, 300_000), (y, 700_000), (y, 300_000)].iter()
			.map(|(a, v)| ExplicitOutput::new(*a, *v, Script::new())).collect();
		let ins = vec![TransferInput { coin: taker, checkpoint_value: 1, checkpoint: pair(), reassignment: pair(), exit: true,
			lock: None }];
		let fill = OrderFill { order, signature: Signature::from_slice(&[1; 64]).unwrap(), partial: true, inputs: ins, outputs: outs };
		let (cn, rn) = (h.nonce(), h.nonce());
		let credit = FillCoin { fill: fill.clone(), index: 0, leaf: FillLeaf::Credit { owner_nonce: cn } };
		let credit = h.keep(&CoinRecord::Fill(Box::new(credit)), 3);
		let rest = h.keep(&CoinRecord::Fill(Box::new(FillCoin { fill, index: 1, leaf: FillLeaf::Rest { owner_nonce: rn } })), 3);
		// A payment of Y from another: received, not proceeds.
		let s = h.theirs(144, y, 50_000);
		let paid = h.reassign(&[(&s, false)], &[(y, 50_000, true)], 4).remove(0);
		h.w.store.set_coin_state(&in_a_round, "given", "participation of a refresh").unwrap();
		h.w.store.set_meta("spent_elsewhere", &json!({ held_elsewhere.clone(): NOW + 3_600 }).to_string()).unwrap();

		let p = h.w.places().unwrap();
		for (l, place) in [(&named_one, Place::Proceeds), (&held_elsewhere, Place::Proceeds), (&in_a_round, Place::Proceeds),
			(&credit, Place::Proceeds), (&rest, Place::Proceeds), (&paid, Place::Arriving)]
		{
			assert_eq!(p.of(l), Some(place), "{}", l);
		}
		assert!(super::super::resting::is_order_coin(&h.w.store.coin(&rest).unwrap().unwrap()), "the order, resting again");

		let named = [&named_one, &held_elsewhere, &in_a_round, &credit, &rest, &paid].map(|l| l.to_string());
		assert_eq!(h.w.proceeds_to_settle(y, &named).unwrap(), [named_one.clone()]);
		assert_eq!(h.w.proceeds_to_settle(x, &named).unwrap(), [credit.clone()], "the maker's credit is proceeds of its own asset");
		assert!(h.w.proceeds_to_settle(y, &named[1..]).unwrap().is_empty(), "only what the refusal names");
		// No refresh can be quoted for these coins written by hand: none goes,
		// and the leg's refusal stands as it is.
		let (value, failed) = h.w.settle_proceeds(y, &named).unwrap();
		assert_eq!((value, failed.len()), (0, 1), "the coin it could not give up is reported");
		for l in [&named_one, &held_elsewhere, &rest] {
			assert_eq!(h.w.store.coin(l).unwrap().unwrap().state, "live", "{}", l);
		}
		h.w.set_instant_limit(None).unwrap();
		assert!(h.w.proceeds_to_settle(y, &named).unwrap().is_empty(), "with no limit set nothing bars proceeds");
	}

	/// arca #757: each coin is tried alone whatever another met, and each
	/// failure is reported, never a silent nothing.
	#[test]
	fn give_each_goes_on_and_reports() {
		let ids = || vec!["a".to_string(), "b".to_string()];
		let (given, failed) = Wallet::give_each(ids(), |id| if id == "a" { Err(Error::Refused("no quote".into())) } else { Ok(()) });
		assert_eq!(given, ["b"]);
		assert_eq!(failed.len(), 1);
		assert_eq!(failed[0].0, "a");
		assert!(failed[0].1.contains("no quote"));
		let (given, failed) = Wallet::give_each(ids(), |_| Err(Error::Refused("down".into())));
		assert!(given.is_empty());
		assert_eq!(failed.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), ["a", "b"]);
	}

	/// arca #769, review RV35-4: what a trade buys with counted money takes
	/// the place of the coin given, at that coin's position in the order of
	/// arrival, ahead of an older payment still arriving. The limit is what
	/// 1,000,000 X is worth; the wallet receives 600,000 X (counted), then
	/// 600,000 X more (arriving); it shapes a coin of 300,000 X out of the
	/// first (its change 299,000, a fee of 1,000) and trades it for 300,000 Y
	/// at equal prices. The Y is counted, the older payment still arriving,
	/// the count no more than the first payment's, and the Y trades on.
	#[test]
	fn rv35_4_proceeds_of_a_counted_coin_keep_its_place_beside_an_older_arriving_payment() {
		let _serial = super::super::chain::gap_serial();
		let mut h = Held::new("places-769-rv35-4");
		let (x, y) = (h.x, h.y);
		let lim = 1_000_000;
		let s1 = h.theirs(41, x, 600_000);
		let first = h.reassign(&[(&s1, false)], &[(x, 600_000, true)], 1).remove(0);
		let s2 = h.theirs(42, x, 600_000);
		let second = h.reassign(&[(&s2, false)], &[(x, 600_000, true)], 2).remove(0);
		let p = h.places(lim);
		assert_eq!((p.of(&first), p.of(&second)), (Some(Place::Counted), Some(Place::Arriving)));

		// The shaping: a payment to itself out of the first.
		let a = h.record(&first);
		let shaped = h.reassign(&[(&a, false)], &[(x, 300_000, true), (x, 299_000, true)], 3);
		let (give, change) = (shaped[0].clone(), shaped[1].clone());
		let p = h.places(lim);
		assert_eq!([p.of(&give), p.of(&change), p.of(&second)], [Some(Place::Counted), Some(Place::Counted), Some(Place::Arriving)]);

		// The trade: the 300,000 X for another's 300,000 Y.
		let g = h.record(&give);
		let t = h.theirs(43, y, 300_000);
		let bought = h.reassign(&[(&g, true), (&t, true)], &[(y, 300_000, true), (x, 300_000, false)], 4).remove(0);
		let p = h.places(lim);
		assert_eq!(p.of(&bought), Some(Place::Counted), "it takes the place of the counted X it was bought with");
		assert_eq!(p.of(&second), Some(Place::Arriving), "the older payment does not take the room the coin given held");
		assert_eq!(p.counted_of.get(&bought), Some(&300_000));
		assert_eq!(p.counted, 599_000, "the change and the Y: no more than the first payment, 600,000");
		assert_eq!(Wallet::barred(&p, Spend::Trade), vec![second.clone()], "the Y is the wallet's to trade on");
		let cp = h.w.coin_places_of(p).unwrap();
		assert_eq!(cp["spendable"][y.to_string()], "300000", "{}", cp);
		assert_eq!(cp["spendable"][x.to_string()], (3_000_000 + 299_000).to_string(), "the boards and the change: {}", cp);

		// It trades on: what the Y buys takes its place in turn.
		let b = h.record(&bought);
		let t2 = h.theirs(44, x, 300_000);
		let back = h.reassign(&[(&b, true), (&t2, true)], &[(x, 300_000, true), (y, 300_000, false)], 5).remove(0);
		let p = h.places(lim);
		assert_eq!((p.of(&back), p.of(&second)), (Some(Place::Counted), Some(Place::Arriving)));
		assert_eq!(p.counted, 599_000);
	}

	/// arca #769: a trade never counts more than the counted coins given
	/// counted. Proceeds worth twice the counted coin given (a settled coin
	/// beside it, which brings nothing received in) count what that coin
	/// counted; trading them on carries their bound, so the next proceeds,
	/// worth as much again, count no more (they once counted their whole
	/// worth, and a chain of trades grew the count past the limit); and the
	/// older payment stays arriving throughout.
	#[test]
	fn a_trade_counts_no_more_than_the_counted_coins_given_traded_on_or_not() {
		let _serial = super::super::chain::gap_serial();
		let mut h = Held::new("places-769-bound");
		let (x, y) = (h.x, h.y);
		let lim = 1_000_000;
		let s1 = h.theirs(51, x, 600_000);
		let first = h.reassign(&[(&s1, false)], &[(x, 600_000, true)], 1).remove(0);
		let s2 = h.theirs(52, x, 600_000);
		let second = h.reassign(&[(&s2, false)], &[(x, 600_000, true)], 2).remove(0);

		// The first and the settled board of 1,000,000 X, for 3,200,000 Y.
		assert_eq!(h.places(lim).of(&first), Some(Place::Counted));
		let (a, board) = (h.record(&first), h.record(&h.boards[0]));
		let t = h.theirs(53, y, 3_200_000);
		let bought = h.reassign(&[(&a, true), (&board, true), (&t, true)], &[(y, 3_200_000, true), (x, 1_600_000, false)], 3).remove(0);
		let p = h.places(lim);
		assert_eq!(p.of(&bought), Some(Place::Counted));
		assert_eq!(p.counted_of.get(&bought), Some(&600_000), "what the first counted, not the 3,200,000 the Y is worth");
		assert_eq!((p.counted, p.of(&second)), (600_000, Some(Place::Arriving)));

		// Traded on, for 3,200,000 X.
		let b = h.record(&bought);
		let t2 = h.theirs(54, x, 3_200_000);
		let next = h.reassign(&[(&b, true), (&t2, true)], &[(x, 3_200_000, true), (y, 3_200_000, false)], 4).remove(0);
		let p = h.places(lim);
		assert_eq!(p.of(&next), Some(Place::Counted));
		assert_eq!(p.counted_of.get(&next), Some(&600_000), "the bound of the coin given, not its worth");
		assert!(p.counted <= lim, "never past the limit: {}", p.counted);
		assert_eq!((p.counted, p.of(&second)), (600_000, Some(Place::Arriving)));
	}

	/// arca #769: an arriving coin passes into no counted place by a trade.
	/// A trade of the arriving payment alone pays a new arrival, last in
	/// line; one of a counted coin together with an arriving one takes no
	/// place of the counted coin either (it once did, and the arriving
	/// coin's value became spendable without passing the limit): what it
	/// pays arrives as any payment does, and is counted only once the limit
	/// has room for it.
	#[test]
	fn a_trade_of_an_arriving_coin_takes_no_counted_place() {
		let _serial = super::super::chain::gap_serial();
		let mut h = Held::new("places-769-arriving-trade");
		let (x, y) = (h.x, h.y);
		let lim = 1_000_000;
		let s1 = h.theirs(61, x, 600_000);
		let first = h.reassign(&[(&s1, false)], &[(x, 600_000, true)], 1).remove(0);
		let s2 = h.theirs(62, x, 600_000);
		let second = h.reassign(&[(&s2, false)], &[(x, 600_000, true)], 2).remove(0);
		assert_eq!(h.places(lim).of(&second), Some(Place::Arriving));

		// The arriving payment alone, for 600,000 Y.
		let b = h.record(&second);
		let t = h.theirs(63, y, 600_000);
		let paid = h.reassign(&[(&b, true), (&t, true)], &[(y, 600_000, true), (x, 600_000, false)], 3).remove(0);
		let p = h.places(lim);
		assert_eq!((p.of(&paid), p.counted), (Some(Place::Arriving), 600_000), "a new arrival, past the limit");
		assert!(h.w.paid_by_another(&h.record(&paid)), "another's coin went into the trade");
		assert_eq!(h.w.arriving_names(&p, &[paid.clone(), first.clone()]), vec![paid.clone()],
			"what the trade paid is named arriving; the counted first is not");

		// The counted first with that arriving Y, for 1,200,000 X.
		let (a, w) = (h.record(&first), h.record(&paid));
		let t2 = h.theirs(64, x, 1_200_000);
		let mixed = h.reassign(&[(&a, true), (&w, true), (&t2, true)], &[(x, 1_200_000, true), (y, 1_200_000, false)], 4).remove(0);
		let p = h.places(lim);
		assert_eq!(p.of(&mixed), Some(Place::Arriving), "no place of the counted coin for what an arriving coin paid for");
		assert!(!p.counted_of.contains_key(&mixed));
		assert_eq!(p.counted, 0, "the counted coin given frees its room, and 1,200,000 does not fit in it");
		assert_eq!(Wallet::barred(&p, Spend::Trade), vec![mixed.clone()]);
		let cp = h.w.coin_places_of(p).unwrap();
		assert_eq!(cp["spendable"][x.to_string()], "3000000", "the settled boards alone: {}", cp);
		assert!(cp["spendable"].get(y.to_string()).is_none(), "{}", cp);

		// Once the limit has room for it, it counts as any payment does.
		let p = h.places(1_200_000);
		assert_eq!((p.of(&mixed), p.counted), (Some(Place::Counted), 1_200_000));
	}

	/// arca #769: a chain of trades with no read between its hops keeps the
	/// counted place, and the bound, it would have had read hop by hop. The
	/// limit is what 1,000,000 X is worth. The wallet receives 600,000 X
	/// (counted), then 600,000 X more (arriving). It trades the first for
	/// 900,000 Y (a gain), and the Y for 1,000,000 X. Read only at the end,
	/// the Y in the middle is spent before any read placed it, and was once
	/// taken for a received coin never counted: the X at the end arrived
	/// behind the older payment. Now it takes the first's place ahead of
	/// that payment, counting 600,000, as a wallet read after each hop
	/// counts it, and it trades on at once.
	#[test]
	fn a_chain_of_trades_between_two_reads_keeps_its_counted_place_and_bound() {
		let _serial = super::super::chain::gap_serial();
		for read_between in [true, false] {
			let mut h = Held::new(if read_between { "places-769-chain-stepwise" } else { "places-769-chain" });
			let (x, y) = (h.x, h.y);
			let lim = 1_000_000;
			let s1 = h.theirs(71, x, 600_000);
			let first = h.reassign(&[(&s1, false)], &[(x, 600_000, true)], 1).remove(0);
			let s2 = h.theirs(72, x, 600_000);
			let second = h.reassign(&[(&s2, false)], &[(x, 600_000, true)], 2).remove(0);
			let p = h.places(lim);
			assert_eq!((p.of(&first), p.of(&second)), (Some(Place::Counted), Some(Place::Arriving)));

			let a = h.record(&first);
			let t = h.theirs(73, y, 900_000);
			let mid = h.reassign(&[(&a, true), (&t, true)], &[(y, 900_000, true), (x, 600_000, false)], 3).remove(0);
			if read_between {
				let p = h.places(lim);
				assert_eq!((p.of(&mid), p.counted_of.get(&mid)), (Some(Place::Counted), Some(&600_000)));
			}
			let b = h.record(&mid);
			let t2 = h.theirs(74, x, 1_000_000);
			let end = h.reassign(&[(&b, true), (&t2, true)], &[(x, 1_000_000, true), (y, 900_000, false)], 4).remove(0);
			assert_eq!(h.w.store.coin(&mid).unwrap().unwrap().state, "spent");
			let p = h.places(lim);
			assert_eq!(p.of(&end), Some(Place::Counted), "read between: {}; the end keeps the first's place", read_between);
			assert_eq!(p.of(&second), Some(Place::Arriving), "read between: {}; the older payment does not take its room", read_between);
			assert_eq!(p.counted_of.get(&end), Some(&600_000), "read between: {}; the first's bound, carried down the chain", read_between);
			assert_eq!(p.counted, 600_000, "read between: {}", read_between);
			assert_eq!(Wallet::barred(&p, Spend::Trade), vec![second.clone()], "read between: {}; it trades on at once", read_between);
			let cp = h.w.coin_places_of(p).unwrap();
			assert_eq!(cp["spendable"][x.to_string()], (3_000_000 + 1_000_000).to_string(), "the boards and the end: {}", cp);
		}
	}

	/// arca #769: a chain read at once takes no counted place when any hop
	/// along it took in a received coin that was not counted. The limit is
	/// what 1,000,000 X is worth, the first payment of 600,000 X counted and
	/// the second arriving, and two hops run with no read between:
	/// - the first and the second traded together, and what that bought
	///   traded on;
	/// - the first traded alone, and what that bought traded on together
	///   with the second.
	///
	/// Either way the end arrives, last in line, and the first's room is
	/// freed (1,200,000 does not fit in it).
	#[test]
	fn a_chain_read_at_once_that_took_in_an_arriving_coin_arrives() {
		let _serial = super::super::chain::gap_serial();
		for mixed_first in [true, false] {
			let mut h = Held::new(if mixed_first { "places-769-chain-mixed-first" } else { "places-769-chain-mixed-last" });
			let (x, y) = (h.x, h.y);
			let lim = 1_000_000;
			let s1 = h.theirs(81, x, 600_000);
			let first = h.reassign(&[(&s1, false)], &[(x, 600_000, true)], 1).remove(0);
			let s2 = h.theirs(82, x, 600_000);
			let second = h.reassign(&[(&s2, false)], &[(x, 600_000, true)], 2).remove(0);
			let p = h.places(lim);
			assert_eq!((p.of(&first), p.of(&second)), (Some(Place::Counted), Some(Place::Arriving)));

			let (a, b) = (h.record(&first), h.record(&second));
			let end = if mixed_first {
				let t = h.theirs(83, y, 1_200_000);
				let mid = h.reassign(&[(&a, true), (&b, true), (&t, true)], &[(y, 1_200_000, true), (x, 1_200_000, false)], 3).remove(0);
				let m = h.record(&mid);
				let t2 = h.theirs(84, x, 1_200_000);
				h.reassign(&[(&m, true), (&t2, true)], &[(x, 1_200_000, true), (y, 1_200_000, false)], 4).remove(0)
			} else {
				let t = h.theirs(83, y, 600_000);
				let mid = h.reassign(&[(&a, true), (&t, true)], &[(y, 600_000, true), (x, 600_000, false)], 3).remove(0);
				let m = h.record(&mid);
				let t2 = h.theirs(84, x, 1_200_000);
				h.reassign(&[(&m, true), (&b, true), (&t2, true)], &[(x, 1_200_000, true), (y, 600_000, false), (x, 600_000, false)], 4).remove(0)
			};
			let p = h.places(lim);
			assert_eq!(p.of(&end), Some(Place::Arriving), "mixed first: {}; no counted place for what an arriving coin went into", mixed_first);
			assert!(!p.counted_of.contains_key(&end), "mixed first: {}", mixed_first);
			assert_eq!(p.counted, 0, "mixed first: {}; the first's room is freed", mixed_first);
			assert_eq!(Wallet::barred(&p, Spend::Trade), vec![end.clone()], "mixed first: {}", mixed_first);
		}
	}

	/// arca #769: a chain whose middle the store never held is read through
	/// the record. A restore may bring the end of a chain alone. The end
	/// takes the place and bound of the counted coin the chain started
	/// from. While that coin is still held (no catch-up has marked it spent
	/// yet), it counts itself and the end waits, arriving, so its room is
	/// not counted twice. Once it is spent, the end takes its place ahead of
	/// the older payment.
	#[test]
	fn a_chain_whose_middle_the_store_never_held_takes_the_place_of_the_coin_given_once_it_is_spent() {
		let _serial = super::super::chain::gap_serial();
		let mut h = Held::new("places-769-chain-restored");
		let (x, y) = (h.x, h.y);
		let lim = 1_000_000;
		let s1 = h.theirs(91, x, 600_000);
		let first = h.reassign(&[(&s1, false)], &[(x, 600_000, true)], 1).remove(0);
		let s2 = h.theirs(92, x, 600_000);
		let second = h.reassign(&[(&s2, false)], &[(x, 600_000, true)], 2).remove(0);
		let p = h.places(lim);
		assert_eq!((p.of(&first), p.of(&second)), (Some(Place::Counted), Some(Place::Arriving)));

		// The first for 900,000 Y, and the Y for 1,000,000 X: only the X is stored.
		let a = h.record(&first);
		let t = h.theirs(93, y, 900_000);
		let mid = h.reassignment(&[(&a, true), (&t, true)], &[(y, 900_000, true), (x, 600_000, false)]).remove(0);
		let t2 = h.theirs(94, x, 1_000_000);
		let end = h.reassignment(&[(&mid, true), (&t2, true)], &[(x, 1_000_000, true), (y, 900_000, false)]).remove(0);
		let end = h.keep(&end, 4);
		let p = h.places(lim);
		assert_eq!([p.of(&first), p.of(&end), p.of(&second)], [Some(Place::Counted), Some(Place::Arriving), Some(Place::Arriving)],
			"the first is still held: it counts, and the end waits");
		assert_eq!(p.counted, 600_000, "the first's room, once");

		h.spend(&[&a]);
		let p = h.places(lim);
		assert_eq!((p.of(&end), p.of(&second)), (Some(Place::Counted), Some(Place::Arriving)));
		assert_eq!(p.counted_of.get(&end), Some(&600_000), "the first's bound, through the record of the middle");
		assert_eq!(p.counted, 600_000);
	}

	/// arca #769: the coins one transfer pays the wallet share the room of
	/// the counted coin given, read together or not. The limit is what
	/// 1,200,000 X is worth. The wallet holds two counted payments of
	/// 600,000 X and a third, arriving. Each counted payment is traded for
	/// two coins of 500,000 Y (a gain).
	/// - The first trade's coins, read together, count 600,000 between
	///   them.
	/// - Of the second trade's, one is read first and counts 500,000. The
	///   other comes after that read: the 100,000 left of the payment's
	///   room was freed then, and the other does not take the 600,000 again.
	///   It arrives as any payment does, behind the older payment still
	///   arriving.
	/// - The same with one coin traded on before the first read, and the
	///   other coming after it.
	#[test]
	fn the_coins_of_one_transfer_share_the_room_of_the_coin_given_across_reads() {
		let _serial = super::super::chain::gap_serial();
		let mut h = Held::new("places-769-siblings");
		let (x, y) = (h.x, h.y);
		let lim = 1_200_000;
		let mut paid = vec![];
		for (k, entry) in [(101, 1), (102, 2), (103, 3)] {
			let s = h.theirs(k, x, 600_000);
			paid.push(h.reassign(&[(&s, false)], &[(x, 600_000, true)], entry).remove(0));
		}
		let p = h.places(lim);
		assert_eq!(paid.iter().map(|c| p.of(c)).collect::<Vec<_>>(), [Some(Place::Counted), Some(Place::Counted), Some(Place::Arriving)]);
		let third = paid[2].clone();

		// Read together.
		let a = h.record(&paid[0]);
		let t = h.theirs(104, y, 1_000_000);
		let both = h.reassign(&[(&a, true), (&t, true)], &[(y, 500_000, true), (y, 500_000, true), (x, 600_000, false)], 4);
		let p = h.places(lim);
		assert_eq!(both.iter().map(|c| p.of(c)).collect::<Vec<_>>(), [Some(Place::Counted), Some(Place::Counted)]);
		assert_eq!(both.iter().map(|c| p.counted_of[c]).sum::<u128>(), 600_000, "{:?}", p.counted_of);
		assert_eq!((p.counted, p.of(&third)), (1_200_000, Some(Place::Arriving)));

		// One read first, the other after.
		let b = h.record(&paid[1]);
		let t = h.theirs(105, y, 1_000_000);
		let made = h.reassignment(&[(&b, true), (&t, true)], &[(y, 500_000, true), (y, 500_000, true), (x, 600_000, false)]);
		let one = h.keep(&made[0], 5);
		h.spend(&[&b]);
		let p = h.places(lim);
		assert_eq!((p.of(&one), p.counted_of.get(&one)), (Some(Place::Counted), Some(&500_000)));
		assert_eq!((p.counted, p.of(&third)), (1_100_000, Some(Place::Arriving)));
		let other = h.keep(&made[1], 5);
		let p = h.places(lim);
		assert_eq!(p.of(&other), Some(Place::Arriving), "the room the payment held is not counted twice");
		assert!(!p.counted_of.contains_key(&other));
		assert_eq!((p.counted, p.of(&third)), (1_100_000, Some(Place::Arriving)));
		assert!(p.counted <= lim);

		// The same, with the coin read first traded on before that read: its
		// end takes the room, and the other coin does not take it again.
		let mut h = Held::new("places-769-siblings-chain");
		let (x, y) = (h.x, h.y);
		let lim = 1_000_000;
		let s1 = h.theirs(111, x, 600_000);
		let first = h.reassign(&[(&s1, false)], &[(x, 600_000, true)], 1).remove(0);
		let s2 = h.theirs(112, x, 600_000);
		let second = h.reassign(&[(&s2, false)], &[(x, 600_000, true)], 2).remove(0);
		assert_eq!(h.places(lim).of(&second), Some(Place::Arriving));
		let a = h.record(&first);
		let t = h.theirs(113, y, 1_000_000);
		let made = h.reassignment(&[(&a, true), (&t, true)], &[(y, 500_000, true), (y, 500_000, true), (x, 600_000, false)]);
		let one = h.keep(&made[0], 3);
		h.spend(&[&a]);
		let t2 = h.theirs(114, x, 500_000);
		let end = h.reassign(&[(&made[0], true), (&t2, true)], &[(x, 500_000, true), (y, 500_000, false)], 4).remove(0);
		assert_eq!(h.w.store.coin(&one).unwrap().unwrap().state, "spent");
		let p = h.places(lim);
		assert_eq!((p.of(&end), p.counted_of.get(&end)), (Some(Place::Counted), Some(&500_000)));
		assert_eq!((p.counted, p.of(&second)), (500_000, Some(Place::Arriving)));
		let other = h.keep(&made[1], 3);
		let p = h.places(lim);
		assert_eq!(p.of(&other), Some(Place::Arriving), "the room the first held is not counted twice");
		assert_eq!((p.counted, p.of(&second)), (500_000, Some(Place::Arriving)));
	}

	/// arca #769: the coins a partial fill pays the wallet as its taker share
	/// the room of the counted coin given, read together or not. The limit is
	/// what 1,000,000 X is worth, a payment of 600,000 X counted and another
	/// arriving. The wallet takes another's resting order with the first,
	/// and the fill pays it 500,000 Y and 200,000 X (a gain), beside the
	/// maker's credit and the order resting again.
	/// - Read together, the two count 600,000 between them.
	/// - Read one after the other, the first counts 500,000 and the second
	///   arrives, behind the older payment: the room left was freed at the
	///   first read.
	#[test]
	fn the_coins_of_one_partial_fill_share_the_room_of_the_coin_given_across_reads() {
		let _serial = super::super::chain::gap_serial();
		for together in [true, false] {
			let mut h = Held::new(if together { "places-769-fill-together" } else { "places-769-fill-apart" });
			let (x, y) = (h.x, h.y);
			let lim = 1_000_000;
			let s1 = h.theirs(121, x, 600_000);
			let first = h.reassign(&[(&s1, false)], &[(x, 600_000, true)], 1).remove(0);
			let s2 = h.theirs(122, x, 600_000);
			let second = h.reassign(&[(&s2, false)], &[(x, 600_000, true)], 2).remove(0);
			assert_eq!(h.places(lim).of(&second), Some(Place::Arriving));

			let a = h.record(&first);
			let order = h.theirs(123, y, 1_500_000);
			let made = h.fill(&order, &[(&a, true)], &[(x, 400_000, false), (y, 1_000_000, false), (y, 500_000, true), (x, 200_000, true)]);
			let bought = h.keep(&made[0], 3);
			if together {
				let change = h.keep(&made[1], 3);
				h.spend(&[&a]);
				let p = h.places(lim);
				assert_eq!((p.of(&bought), p.of(&change)), (Some(Place::Counted), Some(Place::Counted)));
				assert_eq!((p.counted_of[&bought], p.counted_of[&change]), (500_000, 100_000));
				assert_eq!((p.counted, p.of(&second)), (600_000, Some(Place::Arriving)));
			} else {
				h.spend(&[&a]);
				let p = h.places(lim);
				assert_eq!((p.of(&bought), p.counted_of.get(&bought)), (Some(Place::Counted), Some(&500_000)));
				let change = h.keep(&made[1], 3);
				let p = h.places(lim);
				assert_eq!(p.of(&change), Some(Place::Arriving), "the room the first held is not counted twice");
				assert_eq!((p.counted, p.of(&second)), (500_000, Some(Place::Arriving)));
			}
		}
	}

	/// arca #754, as reported. The limit is what 1,000,000 X is worth; the
	/// wallet receives 600,000 X (counted), then 600,000 X more (arriving),
	/// and pays another 100,000 X out of the first (a fee of 480, its change
	/// 499,520). The change was once a new received entry, last in line: the
	/// older payment took the room, and the user's own money, in the balance
	/// a moment before, showed as arriving. Now the change keeps the first's
	/// counted place at what is left of it, and the older payment stays
	/// arriving: that payment alone arrives, for the `arriving` rule to
	/// refresh, and is alone named to the operator as a payment arriving.
	/// Paid out of again, read between the two payments or not, the change
	/// of the change keeps the place in turn.
	#[test]
	fn own_change_of_a_counted_coin_keeps_its_counted_place_beside_an_older_arriving_payment() {
		let _serial = super::super::chain::gap_serial();
		for read_between in [true, false] {
			let mut h = Held::new(if read_between { "places-754-own-change-stepwise" } else { "places-754-own-change" });
			let x = h.x;
			let lim = 1_000_000;
			let s1 = h.theirs(131, x, 600_000);
			let first = h.reassign(&[(&s1, false)], &[(x, 600_000, true)], 1).remove(0);
			let s2 = h.theirs(132, x, 600_000);
			let second = h.reassign(&[(&s2, false)], &[(x, 600_000, true)], 2).remove(0);
			let p = h.places(lim);
			assert_eq!((p.of(&first), p.of(&second), p.counted), (Some(Place::Counted), Some(Place::Arriving), 600_000));
			assert_eq!(Wallet::barred(&p, Spend::Pay), vec![second.clone()]);

			// 100,000 to another out of the first: the payee's, the change, the fee.
			let a = h.record(&first);
			let change = h.reassign(&[(&a, false)], &[(x, 100_000, false), (x, 499_520, true), (x, 480, false)], 3).remove(0);
			assert_eq!(h.w.store.coin(&first).unwrap().unwrap().state, "spent");
			assert!(!h.w.paid_by_another(&h.record(&change)), "the change of the wallet's own payment");
			if read_between {
				let p = h.places(lim);
				assert_eq!(p.of(&change), Some(Place::Counted), "the user's own change stays in the balance");
				assert_eq!(p.of(&second), Some(Place::Arriving), "the older payment does not take the room the change holds");
				assert_eq!((p.counted_of.get(&change), p.counted), (Some(&499_520), 499_520), "what is left of the first, no more");
				assert_eq!(Wallet::barred(&p, Spend::Pay), vec![second.clone()], "the change pays on at once, and arrives nowhere");
				assert_eq!(h.w.arriving_names(&p, &[change.clone(), second.clone()]), vec![second.clone()]);
				let cp = h.w.coin_places_of(p).unwrap();
				assert_eq!(cp["spendable"][x.to_string()], (3_000_000 + 499_520).to_string(), "the boards and the change: {}", cp);
			}

			// 50,000 more out of the change.
			let c = h.record(&change);
			let end = h.reassign(&[(&c, false)], &[(x, 50_000, false), (x, 449_040, true), (x, 480, false)], 4).remove(0);
			let p = h.places(lim);
			assert_eq!((p.of(&end), p.of(&second)), (Some(Place::Counted), Some(Place::Arriving)), "read between: {}", read_between);
			assert_eq!((p.counted_of.get(&end), p.counted), (Some(&449_040), 449_040), "read between: {}", read_between);
			assert_eq!(Wallet::barred(&p, Spend::Pay), vec![second.clone()], "read between: {}", read_between);
			assert_eq!(h.w.arriving_names(&p, &[end.clone(), second.clone()]), vec![second.clone()], "read between: {}", read_between);
		}
	}

	/// arca #754: two coins of one transfer (one entry of the signer's) are
	/// paid the wallet, A then B, and A is paid out of into change C. A count
	/// made afresh (after a restore, or a limit set later) places C where A
	/// stood, among the coins of that entry, not behind B by the rowid of its
	/// own: with room for one, C counts and B arrives.
	#[test]
	fn own_change_keeps_the_place_of_its_coin_among_coins_of_one_entry() {
		let _serial = super::super::chain::gap_serial();
		let mut h = Held::new("places-754-equal-entry");
		let x = h.x;
		let lim = 600_000;
		let s = h.theirs(151, x, 1_200_000);
		let ab = h.reassign(&[(&s, false)], &[(x, 600_000, true), (x, 600_000, true)], 1);
		let (a, b) = (ab[0].clone(), ab[1].clone());
		assert_eq!(h.w.store.coin_entry(&a).unwrap(), h.w.store.coin_entry(&b).unwrap());

		// No count is made before A is paid out of: the store holds no note of
		// what was counted, so the count below is a fresh one. A is stored
		// ahead of B, and C, made last, behind B: by the rowid alone B would
		// beat C.
		let ra = h.record(&a);
		let c = h.reassign(&[(&ra, false)], &[(x, 100_000, false), (x, 499_520, true), (x, 480, false)], 2).remove(0);
		assert!(h.w.paid_by_another(&h.record(&b)) && !h.w.paid_by_another(&h.record(&c)));
		let p = h.places(lim);
		assert_eq!((p.of(&c), p.of(&b)), (Some(Place::Counted), Some(Place::Arriving)), "a count made afresh");
		assert_eq!((p.counted_of.get(&c), p.counted), (Some(&499_520), 499_520));
		assert_eq!(h.w.arriving_names(&p, &[c.clone(), b.clone()]), vec![b.clone()]);
	}

	/// arca #754: the change of a payment another store of the mnemonic made
	/// out of a counted coin, caught up before the coin paid out of is marked
	/// spent, waits, arriving, while that coin counts itself. It is never
	/// named to the operator as a payment arriving meanwhile: the operator's
	/// records show it the wallet's own, and would judge it as any coin.
	/// Once the coin is spent the change takes its place, ahead of the older
	/// payment still arriving.
	#[test]
	fn own_change_caught_up_before_its_coin_is_spent_waits_and_is_never_named_arriving() {
		let _serial = super::super::chain::gap_serial();
		let mut h = Held::new("places-754-own-change-caught-up");
		let x = h.x;
		let lim = 1_000_000;
		let s1 = h.theirs(141, x, 600_000);
		let first = h.reassign(&[(&s1, false)], &[(x, 600_000, true)], 1).remove(0);
		let s2 = h.theirs(142, x, 600_000);
		let second = h.reassign(&[(&s2, false)], &[(x, 600_000, true)], 2).remove(0);
		assert_eq!(h.places(lim).of(&second), Some(Place::Arriving));

		let a = h.record(&first);
		let made = h.reassignment(&[(&a, false)], &[(x, 100_000, false), (x, 499_520, true), (x, 480, false)]).remove(0);
		let change = h.keep(&made, 3);
		let p = h.places(lim);
		assert_eq!([p.of(&first), p.of(&change), p.of(&second)], [Some(Place::Counted), Some(Place::Arriving), Some(Place::Arriving)],
			"the first still counts itself, and the change waits on it");
		assert_eq!(p.counted, 600_000, "the first's room, once");
		assert_eq!(h.w.arriving_names(&p, &[change.clone(), second.clone()]), vec![second.clone()],
			"the waiting change is the wallet's own: never named");
		assert_eq!(h.w.arriving_names(&p, &[change.clone()]), Vec::<String>::new());

		h.spend(&[&a]);
		let p = h.places(lim);
		assert_eq!((p.of(&change), p.of(&second)), (Some(Place::Counted), Some(Place::Arriving)));
		assert_eq!((p.counted_of.get(&change), p.counted), (Some(&499_520), 499_520));
	}

	/// arca #754: a count made afresh, with no note of what was counted (a
	/// restore into a new store, or a limit set only now), places the change
	/// of the wallet's own payment where the coin it was paid out of stood,
	/// ahead of the payment that came after that coin, read back through the
	/// record of a change between them that the store never held. While the
	/// store does not hold the coin paid out of (a restore whose history is
	/// still to come), the change stands at its own transfer, behind that
	/// payment: arriving so, it is still never named to the operator as a
	/// payment arriving.
	#[test]
	fn a_fresh_count_places_own_change_where_the_coin_it_was_paid_out_of_stood() {
		let _serial = super::super::chain::gap_serial();
		for history in [true, false] {
			let mut h = Held::new(if history { "places-754-fresh-count" } else { "places-754-fresh-count-no-history" });
			let x = h.x;
			let lim = 1_000_000;
			let s1 = h.theirs(151, x, 600_000);
			let paid = h.reassignment(&[(&s1, false)], &[(x, 600_000, true)]).remove(0);
			if history {
				h.keep(&paid, 1);
			}
			let s2 = h.theirs(152, x, 600_000);
			let second = h.reassign(&[(&s2, false)], &[(x, 600_000, true)], 2).remove(0);
			// Paid out of twice, the change between never stored.
			let mid = h.reassignment(&[(&paid, false)], &[(x, 100_000, false), (x, 499_520, true), (x, 480, false)]).remove(0);
			let end = h.reassignment(&[(&mid, false)], &[(x, 50_000, false), (x, 449_040, true), (x, 480, false)]).remove(0);
			let end = h.keep(&end, 4);
			h.spend(&[&paid]);
			assert_eq!(h.w.store.meta(INSTANT_COUNTED).unwrap(), None, "no note of what was counted");
			let p = h.places(lim);
			if history {
				assert_eq!((p.of(&end), p.of(&second)), (Some(Place::Counted), Some(Place::Arriving)), "where the first stood, ahead of the second");
				assert_eq!((p.counted_of.get(&end), p.counted), (Some(&449_040), 449_040));
				assert_eq!(h.w.arriving_names(&p, &[end.clone(), second.clone()]), vec![second.clone()]);
			} else {
				assert_eq!((p.of(&end), p.of(&second)), (Some(Place::Arriving), Some(Place::Counted)), "at its own transfer, behind the second");
				assert_eq!(p.counted, 600_000);
				assert_eq!(h.w.arriving_names(&p, &[end.clone(), second.clone()]), Vec::<String>::new(),
					"the change arrives, and is still the wallet's own");
			}
			// Read again, it stays where the first read placed it.
			let q = h.places(lim);
			assert_eq!((q.of(&end), q.of(&second), q.counted), (p.of(&end), p.of(&second), p.counted), "history: {}", history);
		}
	}

	/// arca #856: a coin held by an open trade (`offered` in a swap or
	/// `sending` in a transfer or fill) is reported under `left` as held by
	/// an open trade, never under `done`, and keeps `ready` `false` without
	/// stating a zero-second round release wait. Once the trade completes,
	/// the coin is `spent` and `done` (`ready: true`); if the trade is
	/// cancelled and the coin returns `live`, `settle_first` gives it up in
	/// a refresh. Existing `refused`, `live`, `given`, `pending`,
	/// `forfeited` and `spent` sorting stays intact.
	#[test]
	fn settle_first_leaves_open_trade_coins_not_ready_and_preserves_other_states() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, info, x, _, ids, dir) = super::super::pay::tests::margin_bound_fixture_with(
			"places-856-open-trade",
			&[(500_000, FAR), (600_000, FAR), (700_000, FAR), (800_000, FAR), (900_000, FAR), (1_000_000, FAR), (1_100_000, FAR), (1_200_000, FAR)],
			150, None, None, 25, json!({}),
		);
		{
			use std::io::{BufRead, BufReader, Read, Write};
			let op_key = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap();
			let genesis = w.genesis;
			let served_info = info.clone();
			let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
			let url = format!("http://{}", listener.local_addr().unwrap());
			std::thread::spawn(move || {
				for stream in listener.incoming() {
					let Ok(mut stream) = stream else { continue };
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
					if reader.read_exact(&mut body).is_err() {
						continue;
					}
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let out = if first.contains("/v1/info") {
						served_info.clone()
					} else if first.contains("/v1/witness") {
						let nonce: [u8; 32] = super::super::chain::unhex(req["nonce"].as_str().unwrap_or("")).unwrap().try_into().unwrap();
						let digest = super::super::client::record_end_digest(&genesis, 0, &[0; 32], &nonce);
						let sig = arca_covenant::sign::sign_digest(&op_key, &digest, &[1; 32]);
						json!({"end": {"entry": 0, "hash": hex(&[0; 32]), "signature": hex(sig.as_ref())}, "head": null, "hashes": [], "stopped": null})
					} else if first.contains("/v1/submit_participation") {
						json!({"state": "pending"})
					} else {
						json!({})
					};
					let out = out.to_string();
					let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						out.len(), out);
				}
			});
			w.server = super::super::client::ServerClient::new(&url).unwrap();
		}
		let offered = ids[0].clone();
		let sending = ids[1].clone();
		let live = ids[2].clone();
		let given = ids[3].clone();
		let pending = ids[4].clone();
		let forfeited = ids[5].clone();
		let spent_done = ids[6].clone();
		let refused = ids[7].clone();

		w.store.set_coin_state(&offered, "offered", "swap s_open").unwrap();
		w.store.set_coin_state(&sending, "sending", "transfer request 1").unwrap();

		// Each open-trade state alone, and both together: in `left` with why,
		// absent from `done`, `ready` is `false`, and no round wait is stated.
		for query in [vec![offered.clone()], vec![sending.clone()], vec![offered.clone(), sending.clone()]] {
			let s = w.settle_first(&query, None, None).unwrap();
			assert_eq!(s["settling"], json!([]), "{}", s);
			assert_eq!(s["waiting"], json!([]), "{}", s);
			assert_eq!(s["done"], json!([]), "{}", s);
			assert_eq!(s["ready"], json!(false), "{}", s);
			assert!(s.get("final_in_seconds").is_none(), "no round bounds an open trade: {}", s);
			assert!(s.get("usual_in_seconds").is_none(), "{}", s);
			assert!(s.get("waiting_for").is_none(), "{}", s);
			let expected_left: Vec<Value> = query.iter()
				.map(|id| json!({"leaf_id": id, "why": "held by an open trade"})).collect();
			assert_eq!(s["left"], json!(expected_left), "{}", s);
			assert_eq!(w.settle_wait(&query), None);
		}

		// Set up `given`, `pending`, `forfeited`, `spent` and `refused` coins.
		let pid_given = hex(&[0x31; 32]);
		let body_given = json!({"inputs": [{"leaf_id": given}], "outputs": [{"leaf": {"asset": x.to_string(), "value": "800000"}}]});
		w.store.put_participation(&pid_given, &body_given.to_string(), &json!([given]).to_string(), "[]").unwrap();
		w.store.set_participation(&pid_given, "pending", None, None).unwrap();
		w.store.set_coin_state(&given, "given", &format!("participation {}", pid_given)).unwrap();

		w.store.set_coin_state(&pending, "pending", "arriving").unwrap();

		let pid_forf = hex(&[0x32; 32]);
		let round_forf = hex(&[0x42; 32]);
		let body_forf = json!({"inputs": [{"leaf_id": forfeited}], "outputs": [{"leaf": {"asset": x.to_string(), "value": "1000000"}}]});
		w.store.put_participation(&pid_forf, &body_forf.to_string(), &json!([forfeited]).to_string(), "[]").unwrap();
		w.store.set_participation(&pid_forf, "forfeiting", None, Some(&round_forf)).unwrap();
		w.store.set_coin_state(&forfeited, "forfeited", &format!("participation {}", pid_forf)).unwrap();

		w.store.set_coin_spent(&spent_done, "completed trade").unwrap();

		let pid_ref = hex(&[0x33; 32]);
		let round_ref = hex(&[0x43; 32]);
		let body_ref = json!({"inputs": [{"leaf_id": refused}], "outputs": [{"leaf": {"asset": x.to_string(), "value": "1200000"}}]});
		w.store.put_participation(&pid_ref, &body_ref.to_string(), &json!([refused]).to_string(), "[]").unwrap();
		w.store.set_participation(&pid_ref, "pending", None, None).unwrap();
		w.store.set_coin_state(&refused, "given", &format!("participation {}", pid_ref)).unwrap();
		w.refused_round(&pid_ref, &json!({"state": "issued", "round": {"txid": round_ref}}), std::slice::from_ref(&refused),
			Error::Refused("the round fails the wallet's checks".into())).unwrap();

		// A refused-round coin alone stays in `left` with `ready: true` and no wait.
		let s_ref = w.settle_first(std::slice::from_ref(&refused), None, None).unwrap();
		assert_eq!(s_ref["ready"], json!(true), "{}", s_ref);
		assert_eq!(s_ref["done"], json!([]), "{}", s_ref);
		assert_eq!(s_ref["left"].as_array().unwrap().len(), 1, "{}", s_ref);
		assert!(s_ref["left"][0]["why"].as_str().unwrap().contains(&round_ref), "{}", s_ref);
		assert!(s_ref.get("final_in_seconds").is_none(), "{}", s_ref);

		// A refused-round coin together with an open-trade coin keeps `ready: false`
		// and still states no round wait while no round waits.
		let s_ref_open = w.settle_first(&[refused.clone(), offered.clone()], None, None).unwrap();
		assert_eq!(s_ref_open["ready"], json!(false), "{}", s_ref_open);
		assert_eq!(s_ref_open["done"], json!([]), "{}", s_ref_open);
		assert_eq!(s_ref_open["left"].as_array().unwrap().len(), 2, "{}", s_ref_open);
		assert!(s_ref_open.get("final_in_seconds").is_none(), "{}", s_ref_open);

		// All states together: `live` settles, `given`/`pending`/`forfeited` wait,
		// `spent` is done, `refused` and open-trade coins are left, `ready` is false
		// with the round wait stated.
		let all = vec![offered.clone(), sending.clone(), live.clone(), given.clone(), pending.clone(), forfeited.clone(), spent_done.clone(), refused.clone()];
		let s_all = w.settle_first(&all, None, None).unwrap();
		assert_eq!(s_all["settling"], json!([live]), "{}", s_all);
		assert_eq!(s_all["waiting"], json!([given, pending, forfeited]), "{}", s_all);
		assert_eq!(s_all["done"], json!([spent_done]), "{}", s_all);
		assert_eq!(s_all["ready"], json!(false), "{}", s_all);
		let one = w.final_within(&info, None).unwrap();
		let forf_wait = w.final_within(&info, Some(&round_forf)).unwrap();
		assert_eq!(s_all["final_in_seconds"], json!(one.most.max(forf_wait.most)), "{}", s_all);
		assert_eq!(s_all["usual_in_seconds"], json!(one.usual.max(forf_wait.usual)), "{}", s_all);
		assert_eq!(s_all["waiting_for"], json!("round"), "{}", s_all);
		let left_map: BTreeMap<String, String> = s_all["left"].as_array().unwrap().iter()
			.map(|v| (v["leaf_id"].as_str().unwrap().to_string(), v["why"].as_str().unwrap().to_string())).collect();
		assert_eq!(left_map.len(), 3, "{}", s_all);
		assert_eq!(left_map.get(&offered).map(String::as_str), Some("held by an open trade"));
		assert_eq!(left_map.get(&sending).map(String::as_str), Some("held by an open trade"));
		assert!(left_map.get(&refused).unwrap().contains(&round_ref));

		// Once `sending` completes (marked `spent`) while `offered` is still open,
		// `sending` moves to `done` and `offered` still holds `ready` false.
		w.store.set_coin_spent(&sending, "transfer completed").unwrap();
		let s_half = w.settle_first(&[offered.clone(), sending.clone()], None, None).unwrap();
		assert_eq!(s_half["done"], json!([sending]), "{}", s_half);
		assert_eq!(s_half["left"], json!([{"leaf_id": offered, "why": "held by an open trade"}]), "{}", s_half);
		assert_eq!(s_half["ready"], json!(false), "{}", s_half);

		// If the open swap is cancelled (`offered` returns `live`), `settle_first`
		// gives it up in a refresh; once its trade or round finishes (`spent`), it is
		// `done` and `ready` is `true`.
		w.store.set_coin_state(&offered, "live", "").unwrap();
		let s_cancelled = w.settle_first(std::slice::from_ref(&offered), None, None).unwrap();
		assert_eq!(s_cancelled["settling"], json!([offered]), "{}", s_cancelled);
		assert_eq!(s_cancelled["left"], json!([]), "{}", s_cancelled);
		assert_eq!(s_cancelled["ready"], json!(false), "{}", s_cancelled);
		assert_eq!(s_cancelled["waiting_for"], json!("round"), "{}", s_cancelled);

		// Release the participation so `made_by_round_waits` sees no waiting round.
		for (pid, _, g, ..) in w.store.participations().unwrap() {
			if g.contains(&offered) {
				w.store.set_participation(&pid, "released", None, Some(&hex(&[0x55; 32]))).unwrap();
			}
		}
		w.store.set_coin_spent(&offered, "round released").unwrap();
		let s_done = w.settle_first(&[offered.clone(), sending.clone()], None, None).unwrap();
		assert_eq!(s_done["done"], json!([offered, sending]), "{}", s_done);
		assert_eq!(s_done["left"], json!([]), "{}", s_done);
		assert_eq!(s_done["ready"], json!(true), "{}", s_done);

		drop(w);
		let _ = std::fs::remove_dir_all(&dir);
	}
}
