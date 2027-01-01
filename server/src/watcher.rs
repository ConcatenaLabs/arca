//! The watcher: everything the operator does on the chain after a round.
//!
//! A round leaves the operator holding signatures and rights it must use on
//! the chain, and a holder who breaks its word must be answered there within
//! a delay. The watcher acts on each pass in the order of the deadlines
//! (answers to stale exits, then claims, then new forfeits and the rest), and
//! never builds a second spend of an outpoint while a spend of its own is in
//! the nursery and not lost:
//!
//! 1. **Stale exits.** A coin the server holds as given up (by a
//!    participation whose forfeit it stored, or by a co-signed transfer) whose
//!    leaf is seen on the chain unspent, in a block or the mempool, is
//!    answered at once: by its forfeit for the round its participation is in
//!    now (never one for a lost round), or by its
//!    checkpoint; and a
//!    reassignment is published once every checkpoint it spends is on the
//!    chain. The answer confirms before the leaf's exit delay runs out, so
//!    the leaf's owner can no longer exit it. A board given up and then
//!    converted is the same case: its leaf appears. A resting order's coin
//!    that a co-signed fill spent ([`crate::orders`]) is answered by the
//!    fill: each taker's coin is brought on and checkpointed, then the fill
//!    spends the order's coin by its fill path before its landing delay
//!    runs out, so its maker cannot land it.
//! 2. **Boards given up in a round.** Once the round is final, the forfeit of
//!    a board is published from the board output: no batch sweeps a board, so
//!    this is how its value comes back to the operator. Every forfeit's
//!    refund clock starts when it confirms, so these go out no faster than
//!    they can be claimed: a new one is published only while the watcher's
//!    own transactions waiting for a block stay within `block_share_vbytes`,
//!    and only if its claim can follow within its refund delay. A coin of a
//!    transfer given up in a round whose lineage rests on boards alone is
//!    swept by no batch either: the watcher publishes each board's
//!    checkpoint, and 1 carries it through each reassignment to the coin's
//!    forfeit. That lineage is shared with every coin its reassignments
//!    made, so it is published at once only when none of those is a coin
//!    another holder may still hold; otherwise not before the latest board
//!    service expiry among them ([`Params::BOARD_LIFETIME`]).
//! 3. **Claims.** The forfeits the watcher published that are in a block are
//!    claimed, every one of a round in one transaction (up to
//!    `max_claim_inputs`), each with the preimage of its unlock hash, against
//!    one atom of the round's connector asset `M`, which every claim names
//!    and which goes back to the wallet for the next. The atom is issued
//!    from the round's connector output when the first board forfeit of the
//!    round is published, so it is held by the time the forfeits confirm.
//! 4. **Offboards.** A released participation's offboard output is unlocked
//!    to its destination with the preimage, which the owner already holds,
//!    by the unlock lane ([`Watcher::spawn_unlocks`]) within a chain poll of
//!    its release, whatever the rest of the pass is doing; the whole pass
//!    takes it too, under the same lock, should the lane miss it. One
//!    whose participation expired or was voided (its preimage never went out)
//!    is reclaimed once its reclaim delay has passed since it confirmed. An
//!    offboard whose preimage went out is never reclaimed.
//! 5. **Expiry.** At the expiry `E` of the clock that holds a batch's token,
//!    the release moves the token to `R`; once it has waited the notice `W`
//!    there, each sweep takes every unspent output of the batch whose own
//!    notice has passed (the batch output, a node or entry someone unrolled, a
//!    checkpoint of a coin from the batch) and returns the token to `R`.
//!    Once the token is at `R`, before any sweep, every live coin of the
//!    batch (a leaf of it, or a coin resting on one through transfers) that
//!    no participation is giving up is brought on the chain under its
//!    holder's key, one step a pass, paid from its path's reserves, as a
//!    watchtower brings a deposited coin (`unroll_at_release`); so a sweep
//!    takes only what no one could unroll. A coin an offline-refresh plan
//!    names whose holder is away on it is brought so whatever that setting
//!    ([`crate::plans::brought_at_release`]), and no sweep follows on a pass
//!    on which a coin's step failed.
//! 6. **Reclaim.** A lowest node every owner of which has released it is
//!    reclaimed with an atom of each `M` the releases name. With
//!    `reclaim_early`, the nodes above a released lowest node are unrolled
//!    first, by the authorisation of one of its owners from the server's
//!    records, so each released lowest node comes back before its batch
//!    expires, whoever else rests on the batch: an upper node on the chain
//!    shows no wallet a leaf or checkpoint of its coin. A lowest node with an
//!    owner who has not released is never unrolled by the watcher, since
//!    that would put the owner's leaf on the chain. The slots of an
//!    accumulator batch without a sweep whose owners released them are
//!    released from where the batch is now, up to
//!    [`arca_covenant::accumulator::RELEASE_PLACES`] in one transaction, with
//!    an atom of each `M` their releases name ([`Watcher::release_slots`]).
//! 7. **Absent makers' orders.** A resting order whose coin is live at its
//!    exit deadline (three days before the earliest expiry in its lineage),
//!    its maker not back to refresh or take it home, is landed by the
//!    operator: the coin is brought on the chain (its path unrolled by the
//!    authorisations of its record, and, for a coin a fill made, the fills
//!    published as their stale exits are answered), and once it has waited
//!    its exit delay in a block, the landing moves it whole into SeqDEX's
//!    order for the same terms, the fee from a coin of the wallet's. The
//!    order then rests on the chain, its maker's to refund, and is not swept
//!    with its batch. A coin the signer holds a spend of (a fill, a cancel,
//!    a forfeit) is left alone.
//! 8. **Returns.** A `claim-1` leaf no holder took up by its distribution's
//!    deadline is brought on the chain by the operator's own authorisations
//!    and lapsed to the distribution's return script once it has waited its
//!    exit delay, its fee from the leaf's allowance. A `vtxo-1` claim leaf of
//!    a distribution that a final sweep took with no spend of it recorded (its
//!    holder never took it up) is paid back to the distribution's return
//!    script, with every other such leaf of the distribution, from the
//!    operator's own coins (`returns.rs`).
//! 9. **Collection.** A batch without a sweep never expires, and the sweep
//!    above never acts on it. At its service horizon
//!    ([`Params::collect_after_seconds`] after its round) the watcher brings
//!    what is left of it on the chain, one step a coin a pass
//!    ([`Watcher::collect_batch`]): a lowest node every owner of which
//!    released or consented, while it is not unrolled, and an accumulator
//!    slot its owner released, is left to its reclaim or release (6);
//!    every other live coin lands as its holder's own leaf (a slot of an
//!    accumulator batch by the operator's own exit authorisation), every
//!    given-up coin is brought down
//!    to its leaf for its forfeit (1, 3), and every coin paid on out of round
//!    lands through its lineage's checkpoints and reassignments (1). A
//!    claim leaf of a distribution nobody took up is left to its lapse (8);
//!    a coin taken up from one lands as any coin paid on out of round. An
//!    `htlc-1` coin is brought on the chain once its outcome is the
//!    operator's (a receive past its timeout whose preimage never came, a
//!    send the operator paid), and refunded or claimed from there. With
//!    `[batches] collect_owed_after_seconds`, a tree batch without a sweep
//!    older than that has, before its horizon, only the paths to the coins
//!    the operator is owed collected so, and lands no live coin.
//!
//! A fee is paid from the value a transaction takes, or from the margin its
//! signers left, when the node accepts that asset for fees now (the fee the
//! transaction needs, the rest of a large margin back to the wallet);
//! otherwise by a coin of the wallet's: of the asset the transaction works in
//! (a batch's, for its token's release) when the node accepts it and the
//! wallet holds one, else in the first asset of the operator's `fee_assets`
//! the node accepts. No asset is assumed, the policy asset included. Every
//! transaction goes to the nursery, which broadcasts it again unchanged after
//! a rollback, however deep: an anchor-driven reorganisation that takes out a
//! round and the watcher's answers puts them back in the order they were
//! made, and the watcher answers again whatever does not return. A forfeit
//! naming a lost round is the exception: the log refuses one
//! ([`StoreError::RoundLost`]), and the nursery gives up every forfeit of the
//! round's coins when the round is retired ([`crate::rounds`]), so no path, a
//! restart included, publishes one while the round is lost. A lost round
//! that is final again is restored, and its forfeits are the operator's to
//! publish and claim again.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use elements::encode::{deserialize, serialize};
use elements::hashes::Hash;
use elements::secp256k1_zkp::schnorr::Signature;
use elements::{AssetId, OutPoint, Script, Transaction, Txid};
use tokio::sync::Mutex;

use arca_covenant::encode::Encoding;
use arca_covenant::node::{connector_index, reclaim_items};
use arca_covenant::sign::{script_spend_sighash, verify_digest};
use arca_covenant::spend::{FeeSource, KeySpend, Rebindable};
use arca_covenant::accumulator::{read_spend, Accumulator, AccumulatorParams, AccumulatorPolicy, ExitAuth, Released, RELEASE_PLACES};
use arca_covenant::tree::Tree;
use arca_covenant::{
	connector_asset, sweep_tx, ClaimTx, Clock, ClockSchedule, CoinRecord, ConnectorPolicy, ExplicitOutput, Forfeit, LeafId, MedianTime,
	OffboardPolicy, Pair, RelativeTime, Sweepable, TokenPlace, ValidCoin, ValidOrigin, WalletPolicy,
};
use sequentia_ext::AssetAmount;

use crate::chain::{ChainError, FinalityService};
use crate::coins;
use crate::fees;
use crate::nursery::Nursery;
use crate::params::Params;
use crate::rounds::Rounds;
use crate::signer::{hex, SignerClient, SignerError};
use crate::store::{
	BoardState, ForfeitRow, LeafState, NewWatcherTx, ParticipationState, RoundRow, RoundState, ScriptKind, Store,
	StoreError, TreeScriptKind, WalletCoin, WantedKind,
};
use crate::wallet::{Wallet, WalletError};

#[path = "returns.rs"]
mod returns;
#[path = "swept.rs"]
mod swept;

/// How the watcher works.
#[derive(Debug, Clone)]
pub struct WatcherConfig {
	/// Unroll the nodes above each released lowest node and reclaim it
	/// before the batch expires.
	pub reclaim_early: bool,
	/// The most outputs one sweep takes.
	pub max_sweep_inputs: usize,
	/// How often the recovery steps (claims of boards, offboards, expiry,
	/// reclaims) run when no block arrives; stale exits are answered on every
	/// pass of the finality service.
	pub recovery_interval: Duration,
	/// The most forfeits one claim takes.
	pub max_claim_inputs: usize,
	/// How many vbytes of the watcher's own transactions may wait for a
	/// block before it publishes no new forfeit of a board: the share of a
	/// block it takes, so every forfeit it publishes is claimed a block or two
	/// after it confirms.
	pub block_share_vbytes: u64,
	/// The chain's block interval, to tell whether a forfeit published now
	/// can be claimed within its refund delay.
	pub block_interval: Duration,
	/// Whether every live coin of a released batch is brought on the chain
	/// under its holder's key before the sweep. A coin a plan names whose
	/// holder is away on it is brought so either way.
	pub unroll_at_release: bool,
	/// How long after its round a tree batch without a sweep has the paths
	/// to the coins the operator is owed collected, before its service
	/// horizon (`[batches] collect_owed_after_seconds`; never when `None`):
	/// see [`Watcher::collect_batch`].
	pub collect_owed_after: Option<u32>,
	/// How many batches each whole pass reads in order beside those touched
	/// ([`SLICE`] by default).
	pub read_slice: i64,
	/// How many sweepable batches each whole pass checks in [`Watcher::expiries`]
	/// from the historical backlog in order ([`EXPIRY_SLICE`] by default; 0 checks
	/// every sweepable batch).
	pub expiry_slice: u32,
}

impl Default for WatcherConfig {
	fn default() -> WatcherConfig {
		WatcherConfig {
			reclaim_early: true, max_sweep_inputs: 50, recovery_interval: Duration::from_secs(30),
			max_claim_inputs: 200, block_share_vbytes: 45_000, block_interval: Duration::from_secs(60), unroll_at_release: true,
			collect_owed_after: None, read_slice: SLICE, expiry_slice: EXPIRY_SLICE,
		}
	}
}

/// What one more forfeit adds to its round's claim, in vbytes: a claim input
/// with its witness (the operator's signature, the preimage, `k`, the claim
/// script and its control block), measured at about 130 (`tests/claims.rs`).
pub const CLAIM_INPUT_VSIZE: u64 = 140;

/// A forfeit the watcher published, in a block, ready to be claimed.
struct Claimable {
	round_id: i64,
	forfeit: Forfeit,
	at: OutPoint,
	preimage: [u8; 32],
}

/// Why the watcher could not act.
#[derive(Debug, thiserror::Error)]
pub enum WatcherError {
	#[error(transparent)]
	Store(#[from] StoreError),
	#[error("the chain: {0}")]
	Chain(String),
	#[error("the wallet: {0}")]
	Wallet(#[from] WalletError),
	#[error("the signer: {0}")]
	Signer(#[from] SignerError),
	#[error("the nursery: {0}")]
	Nursery(String),
	#[error("{0}")]
	Build(String),
	#[error("the server has not followed the chain yet")]
	NotSynced,
}

fn build<E: std::fmt::Display>(what: &str) -> impl Fn(E) -> WatcherError + '_ {
	move |e| WatcherError::Build(format!("{}: {}", what, e))
}

/// A signature of the right length for sizing a transaction before it is
/// signed.
fn dummy_sig() -> Signature {
	Signature::from_slice(&[1; 64]).expect("64 bytes")
}

/// The virtual size of `tx` once the wallet's inputs at `wallet_inputs`
/// carry a P2WPKH witness; every other input already carries its witness or
/// one of the same size.
fn sized(mut tx: Transaction, wallet_inputs: &[usize]) -> u64 {
	for i in wallet_inputs {
		tx.input[*i].witness.script_witness = vec![vec![0; 72], vec![0; 33]];
	}
	tx.vsize() as u64
}

/// A burn of `value` of `asset`.
fn crate_burn(asset: AssetId, value: u64) -> ExplicitOutput {
	arca_covenant::issuer::burn(asset, value)
}

/// `src`, a fee coin, as one that burns the margin it leaves.
fn burning(src: &FeeSource) -> FeeSource {
	match src {
		FeeSource::Coin { outpoint, coin, fee, change } => FeeSource::Burning { outpoint: *outpoint, coin: coin.clone(), fee: *fee, change: change.clone() },
		other => other.clone(),
	}
}

/// The input of `tx` that a fee coin from `fee` holds.
fn fee_input(tx: &Transaction, fee: &FeeSource) -> Option<usize> {
	match fee {
		FeeSource::Coin { outpoint, .. } | FeeSource::Burning { outpoint, .. } => tx.input.iter().position(|i| i.previous_output == *outpoint),
		FeeSource::Reserve | FeeSource::Split { .. } => None,
	}
}

fn txid_of(b: &[u8; 32]) -> Txid {
	Txid::from_byte_array(*b)
}

/// A transaction built, every input but the wallet's signed.
struct Ready {
	tx: Transaction,
	/// The wallet's inputs: their index and coin.
	wallet: Vec<(usize, WalletCoin)>,
	fee: Option<AssetAmount>,
}

/// What a spend that pays out the value it takes was built with.
struct Payout<T> {
	made: T,
	fee_coin: Option<WalletCoin>,
	fee: AssetAmount,
}

/// What the watcher's fee pool stood at after its last pass over the boards:
/// its metric. Forfeits whose claim a coin of the wallet's must pay (their
/// asset not accepted for fees) are published only while the pool covers
/// what is outstanding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeeStatus {
	/// Per fee asset: what the pool holds, and what the forfeits waiting for
	/// their claim, and those published this pass, take of it. Empty after
	/// a pass in which no board needed the pool.
	pub pools: BTreeMap<AssetId, (u64, u64)>,
	/// Board forfeits held back for block space, and for the fee pool.
	pub held_for_space: usize,
	pub held_for_fees: usize,
	/// When the watcher's last pass ended, in Unix seconds, or when it
	/// started, before its first pass ends; 0 for a status made otherwise.
	/// The watcher answers an early checkpoint with its owner's exit within
	/// the coin's exit delay, so a watcher that stops passing, or never
	/// finishes its first, is an alert for the operator
	/// ([`FeeStatus::metrics`]).
	pub last_pass_at: u64,
	/// How long the watcher's last whole pass took, in milliseconds.
	pub last_pass_ms: u64,
}

impl FeeStatus {
	/// The metric in the text format Prometheus reads.
	pub fn metrics(&self) -> String {
		let mut out = String::new();
		out.push_str("# HELP arca_watcher_fee_pool What the watcher can pay fees with, in the asset's atoms.\n");
		out.push_str("# TYPE arca_watcher_fee_pool gauge\n");
		for (a, (pool, _)) in &self.pools {
			out.push_str(&format!("arca_watcher_fee_pool{{asset=\"{}\"}} {}\n", a, pool));
		}
		out.push_str("# HELP arca_watcher_fee_outstanding The fees the forfeits waiting for their claim will take, in the asset's atoms.\n");
		out.push_str("# TYPE arca_watcher_fee_outstanding gauge\n");
		for (a, (_, owed)) in &self.pools {
			out.push_str(&format!("arca_watcher_fee_outstanding{{asset=\"{}\"}} {}\n", a, owed));
		}
		out.push_str("# HELP arca_watcher_forfeits_held Board forfeits not published in the last pass, and why.\n");
		out.push_str("# TYPE arca_watcher_forfeits_held gauge\n");
		out.push_str(&format!("arca_watcher_forfeits_held{{reason=\"block_space\"}} {}\n", self.held_for_space));
		out.push_str(&format!("arca_watcher_forfeits_held{{reason=\"fee_pool\"}} {}\n", self.held_for_fees));
		out.push_str("# HELP arca_watcher_last_pass_age_seconds Seconds since the watcher's last pass ended, or since it started before \
			its first ended: the stale exits it answers, \
			early checkpoints with their owners' exit among them, wait on it; alert well within the shortest exit delay.\n");
		out.push_str("# TYPE arca_watcher_last_pass_age_seconds gauge\n");
		out.push_str(&format!("# HELP arca_watcher_last_pass_seconds How long the watcher's last whole pass took.\n\
			# TYPE arca_watcher_last_pass_seconds gauge\narca_watcher_last_pass_seconds {:.3}\n", self.last_pass_ms as f64 / 1000.0));
		if self.last_pass_at > 0 {
			let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
			out.push_str(&format!("arca_watcher_last_pass_age_seconds {}\n", now.saturating_sub(self.last_pass_at)));
		}
		out
	}
}

/// The participations released since the unlock lane last looked, each
/// with when it was released ([`Watcher::spawn_unlocks`]): the rounds and the
/// forfeits push each one they release, and the lane unlocks its offboard
/// outputs within a chain poll, whatever the rest of the watcher is doing.
#[derive(Default)]
pub struct Releases {
	ids: std::sync::Mutex<HashMap<[u8; 32], Instant>>,
	notify: tokio::sync::Notify,
}

impl Releases {
	pub fn new() -> Arc<Releases> {
		Arc::new(Releases::default())
	}

	/// The participation `id` is released now.
	pub fn push(&self, id: [u8; 32]) {
		self.ids.lock().unwrap_or_else(|e| e.into_inner()).entry(id).or_insert_with(Instant::now);
		self.notify.notify_one();
	}

	fn take(&self) -> HashMap<[u8; 32], Instant> {
		std::mem::take(&mut *self.ids.lock().unwrap_or_else(|e| e.into_inner()))
	}
}

/// How long the unlock lane keeps looking at a released participation whose
/// offboard outputs it has not unlocked, before it leaves them to the whole
/// pass: a day, longer than any round takes to be final.
const LANE_KEEPS: Duration = Duration::from_secs(86_400);

/// What the unlock lane allows itself, beyond a chain poll, from a release to
/// the unlock's broadcast: building, the signer, the node.
const LANE_SLACK: Duration = Duration::from_secs(10);

/// How many of the latest releases' times to the unlock's broadcast the
/// operator keeps, for the bound it publishes.
const LANE_MEASURED: usize = 64;

/// See the [module documentation](self).
pub struct Watcher {
	store: Store,
	finality: Arc<FinalityService>,
	params: Arc<Params>,
	wallet: Arc<Wallet>,
	nursery: Arc<Nursery>,
	signer: SignerClient,
	rounds: Arc<Rounds>,
	config: WatcherConfig,
	/// One pass at a time.
	running: Mutex<()>,
	/// Each batch's tree, rebuilt from its published form (bounded in memory).
	trees: Mutex<BoundedCache<(i64, u32), Arc<Tree>>>,
	/// Each accumulator batch, rebuilt from its published form (bounded in memory).
	accumulators: Mutex<BoundedCache<(i64, u32), Arc<Accumulator>>>,
	/// Immutable mapping `(channel leaf_id, sighted script_pubkey) -> state.number`
	/// for already-parsed channel states (bounded in memory).
	channel_state_numbers: std::sync::Mutex<BoundedCache<([u8; 32], Vec<u8>), u64>>,
	/// Immutable mapping `current_leaf -> first_expiry(record)` for live resting
	/// order coins whose non-empty `CoinRecord` was already parsed (bounded in
	/// memory).
	order_expiries: std::sync::Mutex<BoundedCache<[u8; 32], Option<u32>>>,
	/// The wallet's script everything the watcher takes for the operator
	/// is paid to, handed out once: a step the node refuses, and takes again
	/// on a later pass, hands out no new script each time.
	pay_to: Mutex<Option<Script>>,
	status: std::sync::Mutex<FeeStatus>,
	/// The forfeited coins resting on boards whose lineage waits, each with
	/// the median time it waits until ([`Self::recover_board_transfers`]):
	/// not walked again, nor logged, before then.
	lineage_waits: std::sync::Mutex<HashMap<[u8; 32], u32>>,
	/// One offboard at a time, between the unlock lane and the whole pass.
	offboarding: Mutex<()>,
	/// The released participations whose offboard outputs the unlock lane
	/// waits to unlock, each with when the lane learnt of it and whether that
	/// was its release (one the lane took over at its start is not timed).
	unlocking: std::sync::Mutex<HashMap<[u8; 32], (Instant, bool)>>,
	/// The latest releases' times to their unlock's broadcast.
	unlock_times: std::sync::Mutex<std::collections::VecDeque<Duration>>,
	/// The offboard outputs whose unlock the node refused, `(round id,
	/// output)`, each with the height of the tip it was refused at: the lane
	/// tries it again on a new block, not at every chain poll.
	refused: std::sync::Mutex<HashMap<(i64, u32), u64>>,
	/// Every transaction the watcher has tried to publish: a batch whose step
	/// tried one is read again on the next pass.
	acted: std::sync::atomic::AtomicU64,
	/// Where the whole pass's reads of the batches stand ([`Watcher::batches_to_read`]).
	reads: Mutex<PassReads>,
	/// Independent FIFO retry queue for [`Watcher::expiries`]: retries recently
	/// active/transiently-failing expiries promptly and fairly without coupling
	/// to [`Self::reclaims`] or accumulating permanently failing ancient batches.
	expiry_retries: Mutex<ExpiryRetryQueue>,
	/// Sightings already proven confirmed and spent in a confirmed block at or
	/// below the synced tip under `disconnect_gen`. Cleared automatically on
	/// any rollback (`FinalityService::disconnect_gen()` change) and pruned to
	/// currently-open sightings so memory stays bounded.
	dead_sightings: std::sync::Mutex<DeadSightings>,
	/// Multi-input transfers waiting in [`Watcher::publish_reassignment_transfer`] where
	/// no on-chain checkpoint has an open exit and every missing input
	/// checkpoint has zero sightings in `script_sighting`. Avoids repeating
	/// full `CoinRecord` lineage resolution on every watcher pass while still
	/// checking `script_sighting` live via `Store::sighted`.
	waiting_reassignments: std::sync::Mutex<WaitingReassignments>,
	/// Bounded per-generation cache mapping a spent checkpoint's `leaf_id` to
	/// its sweep token (`Option<AssetId>`), so `load_checkpoint_index` avoids
	/// re-resolving no-sweep and non-target checkpoint lineages on every pass.
	checkpoint_sweeps: std::sync::Mutex<CheckpointSweeps>,
	/// The batches the last whole pass read ([`Watcher::last_read`]).
	last_read: std::sync::Mutex<Vec<(i64, u32)>>,
}

/// Maximum time a confirmed-spent stale-exit sighting stays cached before it is
/// re-verified against the node, bounding any theoretical tip-ABA window far
/// below the exit/landing delay.
const DEAD_SIGHTING_TTL: Duration = Duration::from_secs(900);

/// Chunk size for batched `gettxout` checks in [`Watcher::answer_stale_exits`],
/// isolating any per-chunk RPC failure so earlier chunks still get answered.
const SIGHTING_BATCH: usize = 64;

/// Maximum uncached spent sightings verified via `getrawtransaction` per
/// `answer_stale_exits` call (in `SIGHTING_BATCH` sub-batches), keeping cache
/// warm-up fast enough to complete between blocks and committing progress
/// incrementally.
const DEAD_SIGHTING_FILL_CAP: usize = 512;

/// Maximum time a waiting multi-input reassignment stays cached before
/// re-resolving its `CoinRecord` even when no missing checkpoint was sighted.
const WAITING_REASSIGNMENT_TTL: Duration = Duration::from_secs(900);

/// Upper bound on cached waiting reassignments in memory.
const WAITING_REASSIGNMENT_CAP: usize = 8192;

/// Maximum transfer-lineage recursion depth inspected when certifying an
/// `exit_open` reassignment as confirmed-exhausted for [`WaitingReassignments`].
const MAX_EXHAUSTED_LINEAGE_DEPTH: usize = 16;

/// Maximum distinct coins visited when certifying an exhausted reassignment.
const MAX_EXHAUSTED_COINS: usize = 64;

/// Maximum candidate ancestor outpoints verified per exhausted reassignment.
const MAX_EXHAUSTED_OPS: usize = 128;

/// Maximum watched scripts recorded per exhausted reassignment cache entry.
const MAX_EXHAUSTED_WATCH_SCRIPTS: usize = 256;

/// Upper bound on cached rebuilt batch trees in memory.
const TREE_CACHE_CAP: usize = 512;

/// Upper bound on cached rebuilt accumulator batches in memory.
const ACCUMULATOR_CACHE_CAP: usize = 256;

/// Upper bound on cached `(channel leaf_id, script_pubkey) -> state.number` mappings.
const CHANNEL_STATE_CACHE_CAP: usize = 1024;

/// Upper bound on cached `current_leaf -> first_expiry(record)` mappings for
/// live resting orders.
const ORDER_EXPIRY_CACHE_CAP: usize = 4_096;

/// Whether a resting order whose current coin's earliest batch expiry is
/// `expiry` has reached its landing deadline (`EXIT_DEADLINE` before `expiry`)
/// at median time `now`. Coins with no batch expiry (`None`) never reach a
/// landing deadline.
fn order_due_to_land(now: u32, expiry: Option<u32>) -> bool {
	expiry.is_some_and(|e| now >= e.saturating_sub(WalletPolicy::EXIT_DEADLINE))
}

/// Bounded FIFO cache for immutable watcher derivations keyed by `K`.
struct BoundedCache<K, V> {
	cap: usize,
	entries: HashMap<K, V>,
	order: std::collections::VecDeque<K>,
}

impl<K: Eq + std::hash::Hash + Clone, V> BoundedCache<K, V> {
	fn new(cap: usize) -> Self {
		Self {
			cap,
			entries: HashMap::new(),
			order: std::collections::VecDeque::new(),
		}
	}

	fn get(&self, key: &K) -> Option<&V> {
		self.entries.get(key)
	}

	fn insert(&mut self, key: K, value: V) {
		if self.cap == 0 {
			return;
		}
		if self.entries.contains_key(&key) {
			self.entries.insert(key, value);
			return;
		}
		while self.entries.len() >= self.cap {
			let Some(oldest) = self.order.pop_front() else {
				self.entries.clear();
				break;
			};
			self.entries.remove(&oldest);
		}
		self.order.push_back(key.clone());
		self.entries.insert(key, value);
	}
}

/// Maximum time a checkpoint's resolved sweep token stays cached before
/// re-resolving its `CoinRecord`.
const CHECKPOINT_SWEEP_TTL: Duration = Duration::from_secs(900);

/// Upper bound on cached checkpoint sweep tokens in memory.
const CHECKPOINT_SWEEP_CAP: usize = 8192;

struct CheckpointSweepEntry {
	token: Option<AssetId>,
	cached_at: Instant,
}

/// Chunk-wide cap on unique coins prefetched into [`crate::store::CoinReads`]
/// during a single `reclaims` / `collections` chunk so cold-cache passes keep
/// memory strictly bounded; coins past this cap fall back to live scalar reads.
const MAX_DELEGATION_PREFETCH_COINS: usize = 8_192;

/// Pure bounded BFS frontier driver for [`Watcher::prefetch_delegation_coins`]:
/// fetches unread coins in chunks of `batch_size` (capped at `max_coins`
/// fetched unique coins total and [`crate::delegations::WALK_READS`] per unit),
/// aborting and returning `Ok(false)` if `disconnect_gen()` advances relative
/// to `gen_before`.
async fn prefetch_delegation_bfs<F, Fut, G>(
	mut next: BTreeMap<[u8; 32], BTreeSet<usize>>,
	mut given: HashMap<usize, usize>,
	batch_size: usize,
	max_coins: usize,
	gen_before: u64,
	mut disconnect_gen: G,
	mut fetch_chunk: F,
) -> Result<bool, WatcherError>
where
	G: FnMut() -> u64,
	F: FnMut(Vec<[u8; 32]>) -> Fut,
	Fut: std::future::Future<Output = Result<Vec<([u8; 32], Option<Vec<[u8; 32]>>)>, WatcherError>>,
{
	use crate::delegations::WALK_READS;
	if next.is_empty() || max_coins == 0 || disconnect_gen() != gen_before {
		return Ok(false);
	}
	let step_batch = batch_size.max(1);
	let mut steps_cache: HashMap<[u8; 32], Option<Vec<[u8; 32]>>> = HashMap::new();
	while !next.is_empty() {
		if disconnect_gen() != gen_before {
			return Ok(false);
		}
		let room = max_coins.saturating_sub(steps_cache.len());
		let unread: Vec<[u8; 32]> = next.keys()
			.filter(|c| !steps_cache.contains_key(*c))
			.take(room)
			.copied()
			.collect();
		for id_chunk in unread.chunks(step_batch) {
			if disconnect_gen() != gen_before {
				return Ok(false);
			}
			for (id, steps) in fetch_chunk(id_chunk.to_vec()).await? {
				steps_cache.insert(id, steps);
			}
		}
		if steps_cache.len() >= max_coins {
			break;
		}
		let mut after: BTreeMap<[u8; 32], BTreeSet<usize>> = BTreeMap::new();
		for (c, units) in &next {
			let Some(Some(steps)) = steps_cache.get(c) else { continue };
			for &uid in units {
				let n = given.entry(uid).or_default();
				if *n + steps.len() > WALK_READS {
					continue;
				}
				*n += steps.len();
				for s in steps {
					after.entry(*s).or_default().insert(uid);
				}
			}
		}
		next = after;
	}
	Ok(disconnect_gen() == gen_before)
}

/// Negative fast-path filter for delegated-consent resolution: uses a prefetched
/// check only to skip live queries when it returns `Ok(None)` and
/// `disconnect_gen()` stayed at `gen_before` across the entire walk; any
/// positive hit or disconnect advance falls back to `live_check`.
async fn resolve_delegated_consents<T, FPrefetch, FutPrefetch, FLive, FutLive, G>(
	has_prefetch: bool,
	gen_before: u64,
	mut disconnect_gen: G,
	mut prefetch_check: FPrefetch,
	mut live_check: FLive,
) -> Result<Option<T>, WatcherError>
where
	G: FnMut() -> u64,
	FPrefetch: FnMut() -> FutPrefetch,
	FutPrefetch: std::future::Future<Output = Result<Option<T>, WatcherError>>,
	FLive: FnMut() -> FutLive,
	FutLive: std::future::Future<Output = Result<Option<T>, WatcherError>>,
{
	if has_prefetch && disconnect_gen() == gen_before {
		match prefetch_check().await? {
			None if disconnect_gen() == gen_before => return Ok(None),
			_ => {},
		}
	}
	live_check().await
}

/// Chunk-scoped prefetched store and chain state for [`Watcher::reclaims`].
/// `confirmed_spent` and `delegation_coins` are gated by `gen_before`, and
/// `delegation_coins` is used strictly as a negative fast-path filter (any
/// positive consent hit is re-verified live against the store).
struct ReclaimPrefetch<'a> {
	gen_before: u64,
	fetched_nodes: &'a HashSet<[u8; 32]>,
	releases_by_node: &'a HashMap<[u8; 32], Vec<crate::store::ReleaseRow>>,
	confirmed_spent: &'a HashSet<([u8; 32], u32)>,
	delegation_coins: Option<&'a crate::store::CoinReads>,
}

/// Chunk-scoped prefetched store state for [`Watcher::collections`],
/// invalidated automatically if `disconnect_gen` advances mid-chunk.
struct CollectionPrefetch<'a> {
	gen_before: u64,
	tree_sightings: &'a HashMap<(i64, u32), Vec<crate::store::TreeOutput>>,
	queried_parts: &'a HashSet<[u8; 32]>,
	dist_ids: &'a HashSet<[u8; 32]>,
	queried_leaves: &'a HashSet<[u8; 32]>,
	leaves: &'a HashMap<[u8; 32], crate::store::LeafRow>,
	queried_spent: &'a HashSet<[u8; 32]>,
	forfeit_states: &'a HashMap<[u8; 32], (RoundState, bool)>,
	queried_transfers: &'a HashSet<[u8; 32]>,
	transfer_outputs: &'a HashMap<[u8; 32], Vec<[u8; 32]>>,
	queried_scripts: &'a HashSet<Vec<u8>>,
	script_sightings: &'a HashMap<Vec<u8>, bool>,
	delegation_coins: Option<&'a crate::store::CoinReads>,
}

/// Pass-scoped prefetched store and chain state for [`Watcher::expiries`],
/// invalidated automatically if `disconnect_gen` advances mid-pass.
struct ExpiryPrefetch {
	gen_before: u64,
	tip_mtp: Option<u64>,
	final_hops: HashSet<[u8; 32]>,
	clock_spending: HashSet<([u8; 32], u32)>,
	clock_unspent: HashMap<([u8; 32], u32), Option<u64>>,
	released_token_spending: HashSet<([u8; 32], u32)>,
	released_token_unspent: HashMap<([u8; 32], u32), Option<u64>>,
	released_token_confirmed_spent: HashSet<([u8; 32], u32)>,
	released_token_parent_mtp: HashMap<[u8; 32], u64>,
	released_queried_batches: HashSet<(i64, u32)>,
	released_leaves_by_batch: HashMap<(i64, u32), Vec<crate::store::BatchLeafRow>>,
	released_dist_ids: HashSet<[u8; 32]>,
	unroll_queried_leaves: HashSet<[u8; 32]>,
	unroll_leaves: HashMap<[u8; 32], crate::store::LeafRow>,
	unroll_queried_transfers: HashSet<[u8; 32]>,
	unroll_transfer_outputs: HashMap<[u8; 32], Vec<[u8; 32]>>,
	unroll_queried_live: HashSet<[u8; 32]>,
	unroll_live_forfeits: HashMap<[u8; 32], (RoundState, bool)>,
	unroll_queried_scripts: HashSet<Vec<u8>>,
	unroll_script_sightings: HashMap<Vec<u8>, bool>,
	released_queried_trees: HashSet<(i64, u32)>,
	released_tree_sightings: HashMap<(i64, u32), Vec<crate::store::TreeOutput>>,
	released_tree_confirmed_spent: HashSet<([u8; 32], u32)>,
}

/// Bounded transfer-DAG prefetch result for [`Watcher::unroll_live`].
struct UnrollDagPrefetch {
	queried_leaves: HashSet<[u8; 32]>,
	leaves: HashMap<[u8; 32], crate::store::LeafRow>,
	queried_transfers: HashSet<[u8; 32]>,
	transfer_outputs: HashMap<[u8; 32], Vec<[u8; 32]>>,
}

/// Runs up to `max_hops` breadth-first hops of `leaves_by_ids` +
/// `transfer_outputs_batch` starting from `seeds`, separating `discovered` from
/// `queried_leaves` / `queried_transfers` so unfetched leaves beyond `max_hops`
/// or after any transient chunk error remain unqueried and fall back to scalar
/// store reads inside [`Watcher::unroll_live`].
async fn prefetch_unroll_dag<FL, FT, FutL, FutT, E>(
	seeds: Vec<[u8; 32]>,
	max_hops: usize,
	batch_size: usize,
	mut fetch_leaves: FL,
	mut fetch_transfers: FT,
) -> UnrollDagPrefetch
where
	FL: FnMut(Vec<[u8; 32]>) -> FutL,
	FT: FnMut(Vec<[u8; 32]>) -> FutT,
	FutL: std::future::Future<Output = Result<HashMap<[u8; 32], crate::store::LeafRow>, E>>,
	FutT: std::future::Future<Output = Result<HashMap<[u8; 32], Vec<[u8; 32]>>, E>>,
	E: std::fmt::Display,
{
	let mut discovered: HashSet<[u8; 32]> = HashSet::new();
	let mut frontier: Vec<[u8; 32]> = Vec::new();
	for id in seeds {
		if discovered.insert(id) {
			frontier.push(id);
		}
	}
	let mut queried_leaves: HashSet<[u8; 32]> = HashSet::new();
	let mut leaves: HashMap<[u8; 32], crate::store::LeafRow> = HashMap::new();
	let mut queried_transfers: HashSet<[u8; 32]> = HashSet::new();
	let mut transfer_outputs: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::new();
	let step_size = batch_size.max(1);
	let mut bfs_ok = true;
	for _ in 0..max_hops {
		if frontier.is_empty() || !bfs_ok {
			break;
		}
		let mut spent_frontier: Vec<[u8; 32]> = Vec::new();
		let mut seen_spent: HashSet<[u8; 32]> = HashSet::new();
		for chunk in frontier.chunks(step_size) {
			match fetch_leaves(chunk.to_vec()).await {
				Ok(rows) => {
					queried_leaves.extend(chunk.iter().copied());
					for (id, row) in rows {
						if row.state == LeafState::Spent && seen_spent.insert(id) {
							spent_frontier.push(id);
						}
						leaves.insert(id, row);
					}
				},
				Err(e) => {
					log::warn!("watcher: expiry leaves_by_ids prefetch failed ({}); falling back to per-item checks", e);
					bfs_ok = false;
					break;
				},
			}
		}
		if !bfs_ok {
			break;
		}
		let mut next_frontier: Vec<[u8; 32]> = Vec::new();
		for chunk in spent_frontier.chunks(step_size) {
			match fetch_transfers(chunk.to_vec()).await {
				Ok(outputs_map) => {
					queried_transfers.extend(chunk.iter().copied());
					for outs in outputs_map.values() {
						for &out_id in outs {
							if discovered.insert(out_id) {
								next_frontier.push(out_id);
							}
						}
					}
					transfer_outputs.extend(outputs_map);
				},
				Err(e) => {
					log::warn!("watcher: expiry transfer_outputs_batch prefetch failed ({}); falling back to per-item checks", e);
					bfs_ok = false;
					break;
				},
			}
		}
		frontier = next_frontier;
	}
	UnrollDagPrefetch { queried_leaves, leaves, queried_transfers, transfer_outputs }
}

/// Returns whether a Tree batch's root and every relevant sighted output are
/// proven confirmed-spent under `confirmed_spent`. When `nodes_only` is `true`
/// (reclaims), only `TreeScriptKind::Node` sightings are required; when `false`
/// (sweeps), every sighting (`Node` and `Entry`) is required.
fn tree_outputs_all_confirmed_spent(
	root: ([u8; 32], u32),
	sightings: &[crate::store::TreeOutput],
	confirmed_spent: &HashSet<([u8; 32], u32)>,
	nodes_only: bool,
) -> bool {
	confirmed_spent.contains(&root)
		&& sightings.iter()
			.filter(|s| !nodes_only || s.kind == TreeScriptKind::Node)
			.all(|s| confirmed_spent.contains(&(s.txid, s.vout)))
}

/// Returns whether a batch in [`Watcher::collections`] can skip loading leaves,
/// building Taproot trees, and walking delegations under unchanged `reclaim_gen`.
///
/// Only `Tree` batches already proven in `spent_zero_entry_trees` (root and
/// every sighted `Node` confirmed-spent, zero `Entry` sightings) qualify:
/// - For early (`owed_only`) collection, no transfer spanning another batch is
///   followed, so `spent_zero_entry_trees` alone is sufficient.
/// - For full (`!owed_only`) collection, every `batch_leaf` must additionally
///   be in `fully_reclaimed` (`reclaimed_leaf` joined to a `final` `nursery_tx`),
///   ensuring every lowest node was finally reclaimed on-chain (so every leaf
///   would be placed in `left` and skipped by `collect_batch` anyway, and any
///   unroll racing ahead of `tree_sighting` sync cannot satisfy `fully_reclaimed`).
fn tree_collection_skippable(
	kind: arca_covenant::BatchKind,
	owed_only: bool,
	key: (i64, u32),
	spent_zero_entry_trees: &HashSet<(i64, u32)>,
	fully_reclaimed: &HashSet<(i64, u32)>,
) -> bool {
	kind == arca_covenant::BatchKind::Tree
		&& spent_zero_entry_trees.contains(&key)
		&& (owed_only || fully_reclaimed.contains(&key))
}

#[derive(Default)]
struct CheckpointSweeps {
	gen: u64,
	entries: HashMap<[u8; 32], CheckpointSweepEntry>,
	last_prune: Option<Instant>,
}

impl CheckpointSweeps {
	fn get(&mut self, gen: u64, now: Instant, leaf_id: &[u8; 32]) -> Option<Option<AssetId>> {
		if gen < self.gen {
			return None;
		}
		if self.gen != gen {
			self.gen = gen;
			self.entries.clear();
			self.last_prune = None;
			return None;
		}
		match self.entries.get(leaf_id) {
			Some(e) if now.saturating_duration_since(e.cached_at) < CHECKPOINT_SWEEP_TTL => {
				Some(e.token)
			},
			Some(_) => {
				self.entries.remove(leaf_id);
				None
			},
			None => None,
		}
	}

	fn insert(&mut self, gen: u64, now: Instant, leaf_id: [u8; 32], token: Option<AssetId>) {
		if gen < self.gen {
			return;
		}
		if self.gen != gen {
			self.gen = gen;
			self.entries.clear();
			self.last_prune = None;
		}
		if self.entries.len() >= CHECKPOINT_SWEEP_CAP && !self.entries.contains_key(&leaf_id) {
			let should_prune = self.last_prune
				.is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(60));
			if should_prune {
				self.last_prune = Some(now);
				self.entries.retain(|_, e| now.saturating_duration_since(e.cached_at) < CHECKPOINT_SWEEP_TTL);
			}
			if self.entries.len() >= CHECKPOINT_SWEEP_CAP {
				return;
			}
		}
		self.entries.insert(leaf_id, CheckpointSweepEntry { token, cached_at: now });
	}

	fn select_checkpoint_candidates(
		&mut self,
		gen: u64,
		now: Instant,
		live_candidates: Vec<([u8; 32], [u8; 32], u32)>,
		wanted_tokens: &HashSet<AssetId>,
	) -> Vec<([u8; 32], OutPoint)> {
		let mut checked_ops: HashSet<OutPoint> = HashSet::new();
		let mut to_check: Vec<([u8; 32], OutPoint)> = Vec::new();
		for (leaf_id, txid, vout) in live_candidates {
			let op = OutPoint::new(txid_of(&txid), vout);
			if !checked_ops.insert(op) {
				continue;
			}
			match self.get(gen, now, &leaf_id) {
				Some(None) => continue,
				Some(Some(token)) if !wanted_tokens.contains(&token) => continue,
				_ => to_check.push((leaf_id, op)),
			}
		}
		to_check
	}
}

struct WaitingReassignment {
	/// `(script_pubkey, expected_sighting_count)` baselines across both
	/// `script_sighting` and `tree_sighting` under `gen`: any count change
	/// (including a new outpoint on an already-sighted script) evicts the entry.
	watched_scripts: Vec<(Vec<u8>, u64)>,
	expires_at: Instant,
}

#[derive(Default)]
struct WaitingReassignments {
	gen: u64,
	insert_seq: u64,
	entries: HashMap<[u8; 32], WaitingReassignment>,
	last_prune: Option<Instant>,
}

impl WaitingReassignments {
	fn get(&mut self, gen: u64, now: Instant, transfer_id: &[u8; 32]) -> Option<Vec<(Vec<u8>, u64)>> {
		if gen < self.gen {
			return None;
		}
		if self.gen != gen {
			self.gen = gen;
			self.insert_seq = 0;
			self.entries.clear();
			self.last_prune = None;
			return None;
		}
		match self.entries.get(transfer_id) {
			Some(e) if now < e.expires_at => {
				Some(e.watched_scripts.clone())
			},
			Some(_) => {
				self.entries.remove(transfer_id);
				None
			},
			None => None,
		}
	}

	fn remove(&mut self, transfer_id: &[u8; 32]) {
		self.entries.remove(transfer_id);
	}

	/// Collects cached watched script baselines for non-fill transfers in
	/// `transfers` along with their deduplicated script union for a single
	/// batched `Store::sighting_counts` query.
	fn collect_cached(
		&mut self,
		gen: u64,
		now: Instant,
		transfers: &[[u8; 32]],
		signed_fills: &HashSet<[u8; 32]>,
	) -> (HashMap<[u8; 32], Vec<(Vec<u8>, u64)>>, Vec<Vec<u8>>) {
		if gen < self.gen {
			return (HashMap::new(), Vec::new());
		}
		if self.gen != gen {
			self.gen = gen;
			self.insert_seq = 0;
			self.entries.clear();
			self.last_prune = None;
			return (HashMap::new(), Vec::new());
		}
		let mut cached_waiting: HashMap<[u8; 32], Vec<(Vec<u8>, u64)>> = HashMap::new();
		let mut watch_union: Vec<Vec<u8>> = Vec::new();
		let mut seen_scripts: HashSet<Vec<u8>> = HashSet::new();
		for t in transfers {
			if signed_fills.contains(t) {
				continue;
			}
			if let Some(watched) = self.get(gen, now, t) {
				for (s, _) in &watched {
					if seen_scripts.insert(s.clone()) {
						watch_union.push(s.clone());
					}
				}
				cached_waiting.insert(*t, watched);
			}
		}
		(cached_waiting, watch_union)
	}

	/// Returns `true` if cached waiting transfer `transfer_id` can still be
	/// skipped (every watched script still has its exact expected sighting count
	/// across `script_sighting` and `tree_sighting`, and `disconnect_gen` has not
	/// changed); otherwise evicts it so the caller re-evaluates it.
	fn should_skip_cached(
		&mut self,
		transfer_id: &[u8; 32],
		watched_scripts: &[(Vec<u8>, u64)],
		current_counts: &HashMap<Vec<u8>, u64>,
		wait_gen: u64,
		current_gen: u64,
	) -> bool {
		if current_gen == wait_gen
			&& watched_scripts.iter().all(|(s, expected)| current_counts.get(s).copied().unwrap_or(0) == *expected)
		{
			return true;
		}
		self.remove(transfer_id);
		false
	}

	fn insert(&mut self, gen: u64, now: Instant, transfer_id: [u8; 32], watched_scripts: Vec<(Vec<u8>, u64)>) {
		if watched_scripts.is_empty() || gen < self.gen {
			return;
		}
		if self.gen != gen {
			self.gen = gen;
			self.insert_seq = 0;
			self.entries.clear();
			self.last_prune = None;
		}
		if self.entries.len() >= WAITING_REASSIGNMENT_CAP && !self.entries.contains_key(&transfer_id) {
			let should_prune = self.last_prune
				.is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(60));
			if should_prune {
				self.last_prune = Some(now);
				self.entries.retain(|_, e| now < e.expires_at);
			}
			if self.entries.len() >= WAITING_REASSIGNMENT_CAP {
				return;
			}
		}
		// Stagger expirations across 16 buckets in [TTL, 2 * TTL) so entries
		// warmed during startup do not expire in a single thundering-herd pass.
		const BUCKETS: u64 = 16;
		let bucket = self.insert_seq % BUCKETS;
		self.insert_seq = self.insert_seq.wrapping_add(1);
		let stagger_ms = (bucket * WAITING_REASSIGNMENT_TTL.as_millis() as u64) / BUCKETS;
		let expires_at = now + WAITING_REASSIGNMENT_TTL + Duration::from_millis(stagger_ms);
		self.entries.insert(transfer_id, WaitingReassignment { watched_scripts, expires_at });
	}
}

#[derive(Default)]
struct DeadSightings {
	gen: u64,
	fill_cursor: usize,
	spent: HashMap<([u8; 32], u32), Instant>,
}

impl DeadSightings {
	fn filter<T>(&mut self, gen: u64, now: Instant, sightings: Vec<T>, key: impl Fn(&T) -> ([u8; 32], u32)) -> Vec<T> {
		if gen < self.gen {
			return sightings;
		}
		if self.gen != gen {
			self.gen = gen;
			self.fill_cursor = 0;
			self.spent.clear();
			return sightings;
		}
		self.spent.retain(|_, &mut expires_at| now < expires_at);
		if self.spent.len() > sightings.len() {
			let live: HashSet<([u8; 32], u32)> = sightings.iter().map(&key).collect();
			self.spent.retain(|k, _| live.contains(k));
		}
		sightings.into_iter().filter(|item| !self.spent.contains_key(&key(item))).collect()
	}

	/// Filters a subset of sightings (such as checkpoint-only sightings in
	/// `load_checkpoint_index`) without pruning unrelated cached entries (such
	/// as dead leaf sightings).
	fn filter_subset<T>(&mut self, gen: u64, now: Instant, items: Vec<T>, key: impl Fn(&T) -> ([u8; 32], u32)) -> Vec<T> {
		if gen < self.gen {
			return items;
		}
		if self.gen != gen {
			self.gen = gen;
			self.fill_cursor = 0;
			self.spent.clear();
			return items;
		}
		self.spent.retain(|_, &mut expires_at| now < expires_at);
		items.into_iter().filter(|item| !self.spent.contains_key(&key(item))).collect()
	}

	/// Takes up to `cap` entries from `candidates` starting at the rotating
	/// `fill_cursor`, advancing the cursor so unconfirmed/uncacheable entries
	/// never starve confirmed-spent entries behind them.
	fn take_fill_window(&mut self, gen: u64, candidates: &[([u8; 32], u32)], cap: usize) -> Vec<([u8; 32], u32)> {
		if candidates.is_empty() || cap == 0 {
			return vec![];
		}
		if self.gen != gen {
			return vec![];
		}
		let n = candidates.len();
		let take = n.min(cap);
		let start = self.fill_cursor % n;
		let mut out = Vec::with_capacity(take);
		for i in 0..take {
			out.push(candidates[(start + i) % n]);
		}
		self.fill_cursor = (start + take) % n;
		out
	}

	fn insert_for_gen(&mut self, gen: u64, now: Instant, keys: impl IntoIterator<Item = ([u8; 32], u32)>) {
		if self.gen == gen {
			let keys: Vec<([u8; 32], u32)> = keys.into_iter().collect();
			let n = keys.len() as u64;
			let ttl_ms = DEAD_SIGHTING_TTL.as_millis() as u64;
			for (idx, k) in keys.into_iter().enumerate() {
				// Spread batch expirations evenly across [TTL, 2 * TTL) so a
				// cold-start fill batch does not expire all at once.
				let stagger_ms = if n <= 1 { 0 } else { ((idx as u64) * ttl_ms) / n };
				self.spent.insert(k, now + DEAD_SIGHTING_TTL + Duration::from_millis(stagger_ms));
			}
		}
	}
}

/// Where the whole pass's reads of the batches stand: the log of what touched
/// them read from `from_xid` on, and the batches a step acted on, failed on,
/// or left to try again ([`Step::Retry`]) in the last pass, read again in
/// this one.
#[derive(Default)]
struct PassReads {
	from_xid: u64,
	active: BTreeSet<(i64, u32)>,
}

/// What a batch's step (its reclaim, its collection) leaves for the passes
/// after it, beside what it published or failed on ([`Watcher::acted`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[must_use]
enum Step {
	/// Nothing, or only what a change that touches the batch brings back.
	Done,
	/// Work the step could not finish and nothing will touch the batch for:
	/// an item of it that failed and was carried past (a fee, the signer or
	/// the chain failing before anything was published), an item waiting
	/// on a date, or one waiting on an atom of a connector asset whose
	/// issuance is not in the chain yet, which touches no batch when it
	/// confirms. The batch is read again on the next pass.
	Retry,
}

/// How many batches each whole pass reads beside those touched, in order,
/// round after round: every batch is read again within a bounded number of
/// passes whatever touched it, a check under the log of touches.
pub const SLICE: i64 = 64;

/// How many sweepable batches each whole pass inspects in [`Watcher::expiries`]
/// from the historical backlog in order, so a large backlog of unswept batches
/// cannot starve [`Watcher::reclaims`] or delay operator float recovery.
pub const EXPIRY_SLICE: u32 = 32;

/// Maximum consecutive failed immediate retries in [`Watcher::expiries`] before
/// a batch yields back to the bounded round-robin expiry cursor.
const MAX_EXPIRY_IMMEDIATE_RETRIES: u8 = 3;

impl Watcher {
	#[allow(clippy::too_many_arguments)]
	pub fn new(store: Store, finality: Arc<FinalityService>, params: Arc<Params>, wallet: Arc<Wallet>, nursery: Arc<Nursery>,
		signer: SignerClient, rounds: Arc<Rounds>, config: WatcherConfig) -> Arc<Watcher>
	{
		Arc::new(Watcher {
			store, finality, params, wallet, nursery, signer, rounds, config,
			running: Mutex::new(()),
			trees: Mutex::new(BoundedCache::new(TREE_CACHE_CAP)),
			accumulators: Mutex::new(BoundedCache::new(ACCUMULATOR_CACHE_CAP)),
			channel_state_numbers: std::sync::Mutex::new(BoundedCache::new(CHANNEL_STATE_CACHE_CAP)),
			order_expiries: std::sync::Mutex::new(BoundedCache::new(ORDER_EXPIRY_CACHE_CAP)),
			pay_to: Mutex::new(None),
			status: std::sync::Mutex::new(FeeStatus {
				last_pass_at: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
				..FeeStatus::default()
			}),
			lineage_waits: std::sync::Mutex::new(HashMap::new()),
			offboarding: Mutex::new(()),
			unlocking: std::sync::Mutex::new(HashMap::new()),
			unlock_times: std::sync::Mutex::new(std::collections::VecDeque::new()),
			refused: std::sync::Mutex::new(HashMap::new()),
			acted: std::sync::atomic::AtomicU64::new(0),
			reads: Mutex::new(PassReads::default()),
			expiry_retries: Mutex::new(ExpiryRetryQueue::default()),
			dead_sightings: std::sync::Mutex::new(DeadSightings::default()),
			waiting_reassignments: std::sync::Mutex::new(WaitingReassignments::default()),
			checkpoint_sweeps: std::sync::Mutex::new(CheckpointSweeps::default()),
			last_read: std::sync::Mutex::new(vec![]),
		})
	}

	/// The most seconds from a participation's release to its offboard
	/// unlock being in a block, as the operator keeps it: the unlock lane
	/// answers a release within a chain poll and [`LANE_SLACK`], or within the
	/// longest of the latest releases' measured times if that is longer, and
	/// the unlock then waits for one block.
	pub fn unlock_within_seconds(&self) -> u32 {
		let kept = self.finality.config().poll_interval + LANE_SLACK;
		let measured = self.unlock_times.lock().unwrap_or_else(|e| e.into_inner()).iter().copied().max().unwrap_or_default();
		(kept.max(measured) + self.config.block_interval).as_secs_f64().ceil().min(u32::MAX as f64) as u32
	}

	/// The batches, `(round id, output)`, the last whole pass read.
	pub fn last_read(&self) -> Vec<(i64, u32)> {
		self.last_read.lock().unwrap_or_else(|e| e.into_inner()).clone()
	}

	/// The fee pool and what waits on it, after the last pass.
	pub fn fee_status(&self) -> FeeStatus {
		self.status.lock().unwrap_or_else(|e| e.into_inner()).clone()
	}

	/// The metrics of the passes' logs of open items
	/// ([`crate::store::open`]).
	pub fn open_metrics(&self) -> String {
		self.store.open_metrics()
	}

	pub fn config(&self) -> &WatcherConfig {
		&self.config
	}

	// -----------------------------------------------------------------------
	// Passes
	// -----------------------------------------------------------------------

	/// One whole pass, in the order of the deadlines: the stale exits (the
	/// exit delay), then the claims (the refund delay), then new forfeits
	/// and the rest, which have none.
	pub async fn pass(&self) -> Result<(), WatcherError> {
		let mut laps = crate::rounds::Laps::start_in("watcher", "pass");
		Box::pin(self.answer_stale_channel_states()).await?;
		laps.lap("channels");
		let _one = self.running.lock().await;
		laps.lap("wait");
		self.store.keep_open(&crate::store::open::WATCHER_PASSES).await?;
		laps.lap("open items");
		let now = self.now().await?;
		Box::pin(self.answer_stale_exits()).await?;
		laps.lap("stale exits");
		Box::pin(self.claim_paid_htlcs()).await?;
		Box::pin(self.refund_unclaimed_receives(now)).await?;
		laps.lap("htlcs");
		Box::pin(self.claim_forfeits()).await?;
		laps.lap("claims");
		Box::pin(self.recover_boards(now)).await?;
		laps.lap("boards");
		Box::pin(self.recover_board_transfers(now)).await?;
		laps.lap("board transfers");
		Box::pin(self.answer_stale_exits()).await?;
		laps.lap("stale exits again");
		Box::pin(self.offboards()).await?;
		laps.lap("offboards");
		Box::pin(self.land_orders(now)).await?;
		laps.lap("orders");
		Box::pin(self.lapses(now)).await?;
		laps.lap("lapses");
		let mut reads = self.reads.lock().await;
		let (set, next) = self.batches_to_read(&reads, now).await?;
		let batches = self.batch_rows(&set).await?;
		*self.last_read.lock().unwrap_or_else(|e| e.into_inner()) = set.iter().copied().collect();
		laps.lap(format!("{} batch(es) to read", batches.len()));
		// Run reclaims and collections BEFORE expiries, and keep their retry set
		// decoupled from expiries so an ancient sweepable-batch backlog never
		// blocks or starves active float reclaims.
		let (mut active, spent_zero_entry_trees, reclaim_gen) = Box::pin(self.reclaims(now, &batches)).await?;
		laps.lap("reclaims");
		active.extend(Box::pin(self.collections(now, &batches, &spent_zero_entry_trees, reclaim_gen)).await?);
		laps.lap("collections");
		let retry_batches: Vec<(i64, u32)> = active.iter().copied().collect();
		self.store.replace_touches(next, &retry_batches).await?;
		self.store.set_watch_cursor("due_mtp", now.to_consensus_u32() as i64).await?;
		*reads = PassReads { from_xid: next, active };
		drop(reads);
		Box::pin(self.expiries(now, &batches)).await?;
		laps.lap("expiries");
		Box::pin(self.returns()).await?;
		Box::pin(self.owed()).await?;
		laps.lap("returns and owed");
		self.status.lock().unwrap_or_else(|e| e.into_inner()).last_pass_at =
			std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
		let took = laps.done();
		self.status.lock().unwrap_or_else(|e| e.into_inner()).last_pass_ms = took.as_millis() as u64;
		Ok(())
	}

	/// The urgent part of a pass alone: the stale exits, and the claims.
	pub async fn urgent(&self) -> Result<(), WatcherError> {
		let _one = self.running.lock().await;
		Box::pin(self.answer_stale_exits()).await?;
		Box::pin(self.claim_paid_htlcs()).await?;
		Box::pin(self.claim_forfeits()).await
	}

	/// The unlock lane: unlocks the offboard outputs of the participations
	/// released since it last looked ([`Releases`]), and of those it waits
	/// on (a round not final yet, a node that refused), each by the whole
	/// pass's own rule ([`Self::offboard`]), so a released move to the chain
	/// goes out within a chain poll of its release, however long the whole
	/// pass takes. It reads only those participations' outputs: nothing when
	/// none waits.
	pub async fn unlocks(&self) -> Result<(), WatcherError> {
		let fresh = self.rounds.releases().take();
		let ids: Vec<[u8; 32]> = {
			let mut u = self.unlocking.lock().unwrap_or_else(|e| e.into_inner());
			for (id, at) in fresh {
				u.entry(id).or_insert((at, true));
			}
			u.retain(|_, (at, _)| at.elapsed() < LANE_KEEPS);
			u.keys().copied().collect()
		};
		if ids.is_empty() {
			return Ok(());
		}
		let (now, later) = self.store.offboards_to_unlock(&ids).await?;
		let mut open: HashSet<[u8; 32]> = later.keys().copied().collect();
		// An unlock the node refused (a destination its relay policy will not
		// take, say) is tried again on a new block, as the whole pass would,
		// not at every poll: one such output never slows the lane for the
		// others.
		let tip = self.store.tip_block().await?.map_or(0, |b| b.height);
		{
			let keys: HashSet<(i64, u32)> = now.iter().map(|o| (o.round_id, o.vout)).collect();
			self.refused.lock().unwrap_or_else(|e| e.into_inner()).retain(|k, _| keys.contains(k));
		}
		for o in &now {
			let key = (o.round_id, o.vout);
			if self.refused.lock().unwrap_or_else(|e| e.into_inner()).get(&key) == Some(&tip) {
				open.insert(o.participation_id);
				continue;
			}
			let r = self.offboard_one(o).await;
			match Self::item(&format!("the unlock of the offboard at output {} of round {}", o.vout, o.round_id), r)? {
				Some(Some(true)) => {
					let at = self.unlocking.lock().unwrap_or_else(|e| e.into_inner()).get(&o.participation_id).copied();
					if let Some((at, true)) = at {
						let mut t = self.unlock_times.lock().unwrap_or_else(|e| e.into_inner());
						t.push_back(at.elapsed());
						while t.len() > LANE_MEASURED {
							t.pop_front();
						}
					}
				},
				// Spent already, by the watcher or by another: done.
				Some(Some(false)) => {},
				_ => {
					self.refused.lock().unwrap_or_else(|e| e.into_inner()).insert(key, tip);
					open.insert(o.participation_id);
				},
			}
		}
		self.unlocking.lock().unwrap_or_else(|e| e.into_inner()).retain(|id, _| open.contains(id));
		Ok(())
	}

	/// Follows the chain and the releases with the unlock lane
	/// ([`Self::unlocks`]): after each pass of the finality service, and at
	/// each release, until the task is dropped. It takes over at its start
	/// every participation released whose offboard outputs no final
	/// transaction of the watcher's spends.
	pub fn spawn_unlocks(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
		let me = self.clone();
		let mut rx = self.finality.subscribe();
		tokio::spawn(async move {
			match me.store.released_with_offboards_open().await {
				Ok(ids) => {
					let mut u = me.unlocking.lock().unwrap_or_else(|e| e.into_inner());
					for id in ids {
						u.entry(id).or_insert((Instant::now(), false));
					}
				},
				Err(e) => log::warn!("watcher: the unlock lane could not read what waits: {}", e),
			}
			let releases = me.rounds.releases();
			loop {
				let closed = tokio::select! {
					d = crate::chain::drain(&mut rx) => d.closed,
					_ = releases.notify.notified() => false,
				};
				if let Err(e) = me.unlocks().await {
					log::warn!("watcher: the unlock lane: {}", e);
				}
				if closed {
					return;
				}
			}
		})
	}

	/// Follows the finality service: the urgent part after each of its
	/// passes, and a whole pass after each new block and at least every
	/// `recovery_interval`, until the task is dropped.
	pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
		let me = self.clone();
		let mut rx = self.finality.subscribe();
		tokio::spawn(async move {
			let mut last_whole = Instant::now() - me.config.recovery_interval;
			let mut block = false;
			loop {
				let d = crate::chain::drain(&mut rx).await;
				block |= !d.events.is_empty();
				if d.synced || d.lagged > 0 {
					let r = if block || last_whole.elapsed() >= me.config.recovery_interval {
						block = false;
						last_whole = Instant::now();
						me.pass().await
					} else {
						me.urgent().await
					};
					if let Err(e) = r {
						log::warn!("watcher: {}", e);
					}
				}
				if d.closed {
					return;
				}
			}
		})
	}

	// -----------------------------------------------------------------------
	// The chain, the fee, the signer, publishing
	// -----------------------------------------------------------------------

	async fn now(&self) -> Result<MedianTime, WatcherError> {
		let tip = self.store.tip_block().await?.ok_or(WatcherError::NotSynced)?;
		MedianTime::from_consensus(tip.median_time as u32).map_err(build("the tip's median time"))
	}

	/// Whether `op` is unspent, in the chain or the mempool: its
	/// confirmations.
	async fn unspent(&self, op: OutPoint) -> Result<Option<u64>, WatcherError> {
		self.finality.call(move |c| c.unspent(&op, true)).await.map_err(|e| WatcherError::Chain(e.to_string()))
	}

	/// Whether `op` is unspent in a block of the chain.
	async fn confirmed(&self, op: OutPoint) -> Result<bool, WatcherError> {
		Ok(self.unspent(op).await?.is_some_and(|c| c > 0))
	}

	/// Whether the watcher already has a spend of `op` in the nursery that is
	/// not lost.
	async fn spending(&self, op: &OutPoint) -> Result<bool, WatcherError> {
		Ok(self.store.watcher_spend(&op.txid.to_byte_array(), op.vout).await?.is_some())
	}

	/// Whether an output of `txid`, in a block, has waited `delay` since: the
	/// tip's median time is at least `delay` past that of the block before
	/// the one holding it (BIP68's time-based relative lock). Batched into a
	/// single finality chain call to avoid repeated actor/lock round-trips.
	async fn waited(&self, txid: Txid, delay: RelativeTime) -> Result<bool, WatcherError> {
		let delay_secs = delay.seconds();
		self.finality.call(move |c| {
			let Some(b) = c.tx_block(&txid)? else {
				return Ok(false);
			};
			let h = c.header(&b)?;
			let base = match h.prev {
				Some(p) => c.header(&p)?.median_time,
				None => h.median_time,
			};
			let tip = c.tip()?;
			let tip_mtp = c.header(&tip)?.median_time;
			Ok(tip_mtp >= base + delay_secs)
		}).await.map_err(|e| WatcherError::Chain(e.to_string()))
	}

	/// The wallet's script the watcher pays what it takes to.
	async fn to_wallet(&self) -> Result<Script, WatcherError> {
		let mut s = self.pay_to.lock().await;
		if let Some(script) = &*s {
			return Ok(script.clone());
		}
		let script = self.wallet.receive_script().await?;
		*s = Some(script.clone());
		Ok(script)
	}

	async fn accepted(&self, asset: AssetId) -> Result<Option<u64>, WatcherError> {
		fees::floor_per_kvb(&self.finality, asset).await.map_err(|e| WatcherError::Chain(e.to_string()))
	}

	/// The assets a wallet coin may pay a fee in: `prefer` first, then the
	/// operator's fee assets.
	fn fee_assets(&self, prefer: AssetId) -> Vec<AssetId> {
		let mut v = vec![prefer];
		v.extend(self.params.fee_assets().into_iter().filter(|a| *a != prefer));
		v
	}

	/// Whether the operator burns every unit of `asset` it takes in, and pays
	/// no fee in it: an issuer-operated asset ([`crate::issuer::burns`]).
	async fn burns(&self, asset: AssetId) -> Result<bool, WatcherError> {
		Ok(crate::issuer::burns(&self.params, &self.store, asset).await?)
	}

	/// Configured fee assets excluding `exclude` and any issuer-operated
	/// (burned) asset, optionally preferring assets not present in
	/// `prefer_not_in` ahead of non-burned assets that are.
	async fn non_burned_fee_assets(
		&self,
		exclude: Option<AssetId>,
		prefer_not_in: Option<&BTreeMap<AssetId, u64>>,
	) -> Result<Vec<AssetId>, WatcherError> {
		let configured = self.params.fee_assets();
		let mut burned = HashSet::new();
		for a in &configured {
			if exclude == Some(*a) || self.burns(*a).await? {
				burned.insert(*a);
			}
		}
		Ok(order_burn_sweep_fee_assets(&configured, &burned, prefer_not_in))
	}

	/// The assets a wallet coin may pay a fee in for a transaction that takes
	/// in `asset`, which the operator burns: the operator's fee assets but
	/// `asset`.
	fn fee_assets_but(&self, asset: AssetId) -> Vec<AssetId> {
		self.params.fee_assets().into_iter().filter(|a| *a != asset).collect()
	}

	/// `S`'s signature over input `input` of `tx` by `leaf`, checked against
	/// the signature hash the server computes itself. Every caller has
	/// reserved the wallet coins `tx` spends, and publishes it only once it
	/// is signed: when the signer gives no good signature (it is stopped,
	/// say), those coins are given back. A transaction never published would
	/// otherwise hold them from every later transaction and round, and each
	/// pass would reserve more.
	async fn operator_sig(&self, tx: &Transaction, prevouts: &[elements::TxOut], input: usize, leaf: &Script)
		-> Result<Signature, WatcherError>
	{
		let signed = self.checked_operator_sig(tx, prevouts, input, leaf).await;
		if signed.is_err() {
			self.wallet.release(&tx.txid()).await?;
		}
		signed
	}

	async fn checked_operator_sig(&self, tx: &Transaction, prevouts: &[elements::TxOut], input: usize, leaf: &Script)
		-> Result<Signature, WatcherError>
	{
		let sig = self.signer.spend(tx, prevouts, input, leaf).await?;
		let digest = script_spend_sighash(tx, input, prevouts, leaf, self.params.chain.genesis_hash()).map_err(build("the signature hash"))?;
		if !verify_digest(&sig, &digest, &self.params.operator) {
			return Err(WatcherError::Build("the signer signed another signature hash than the server computed".into()));
		}
		Ok(sig)
	}

	/// The operator's signature over a reclaim of a lowest node by `leaf`,
	/// its RECLAIM or RECLAIM-D, which the signer gives once it has recorded
	/// a release under the salt of every coin `slots` (every slot of the
	/// node, in owner order) releases ([`crate::signer::check_reclaim`]);
	/// `bases` are the transactions the coins of holders rest on. The
	/// wallet's coins the reclaim took are given back when it is refused.
	async fn reclaim_sig(&self, tx: &Transaction, prevouts: &[elements::TxOut], leaf: &Script, slots: &[crate::signer::WireReclaimSlot],
		bases: &[Transaction]) -> Result<Signature, WatcherError>
	{
		let signed = async {
			let sig = self.signer.reclaim(tx, prevouts, 0, leaf, slots, bases).await?;
			let digest = script_spend_sighash(tx, 0, prevouts, leaf, self.params.chain.genesis_hash()).map_err(build("the signature hash"))?;
			if !verify_digest(&sig, &digest, &self.params.operator) {
				return Err(WatcherError::Build("the signer signed another signature hash than the server computed".into()));
			}
			Ok(sig)
		}.await;
		if signed.is_err() {
			self.wallet.release(&tx.txid()).await?;
		}
		signed
	}

	/// Signs the wallet's inputs and publishes: the node must take the
	/// transaction now, or nothing is recorded and the wallet's coins are
	/// given back. Returns its txid, or `None` when the node refused it.
	async fn publish(&self, r: Ready, kind: &'static str, subject: Vec<u8>, detail: String) -> Result<Option<Txid>, WatcherError> {
		self.publish_naming(r, kind, subject, detail, None).await
	}

	/// [`Self::publish`] for the forfeit of the coin `subject` for the round
	/// `round_id`, which the log refuses, and the wallet's coins with it,
	/// while that round is lost or cannot confirm as the chain stands.
	async fn publish_forfeit(&self, r: Ready, round_id: i64, subject: Vec<u8>, detail: String) -> Result<Option<Txid>, WatcherError> {
		// A round the server has not found lost yet whose transaction cannot
		// confirm as the chain stands is lost all the same.
		let round = self.store.round(round_id).await?.ok_or_else(|| WatcherError::Build(format!("no round {}", round_id)))?;
		let gone = self.nursery.can_never_return(&txid_of(&round.txid)).await.map_err(|e| WatcherError::Nursery(e.to_string()))?;
		if gone {
			self.wallet.release(&r.tx.txid()).await?;
			log::info!("watcher: the forfeit of {} not published: round {} cannot confirm as the chain stands", hex(&subject), round_id);
			return Ok(None);
		}
		self.publish_naming(r, "forfeit", subject, detail, Some(round_id)).await
	}

	async fn publish_naming(&self, mut r: Ready, kind: &'static str, subject: Vec<u8>, detail: String, round: Option<i64>)
		-> Result<Option<Txid>, WatcherError>
	{
		self.acted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
		let txid = r.tx.txid();
		for (i, c) in &r.wallet {
			self.wallet.sign_input(&mut r.tx, *i, c)?;
		}
		let probe = r.tx.clone();
		let (ok, reason, vsize) = self.finality.call(move |c| c.test_accept(&probe)).await.map_err(|e| WatcherError::Chain(e.to_string()))?;
		if !ok {
			self.wallet.release(&txid).await?;
			log::info!("watcher: {} for {} not taken by the node yet: {}", kind, hex(&subject), reason.unwrap_or_default());
			return Ok(None);
		}
		let w = NewWatcherTx {
			txid: txid.to_byte_array(),
			tx: serialize(&r.tx),
			fee: r.fee.map(|f| (f.asset.into_inner().to_byte_array(), f.amount)),
			kind,
			subject,
			detail: detail.clone(),
			inputs: r.tx.input.iter().map(|i| (i.previous_output.txid.to_byte_array(), i.previous_output.vout)).collect(),
			round,
		};
		let result = match self.nursery.submit_watcher(&w).await {
			Ok(result) => result,
			Err(crate::nursery::NurseryError::Store(StoreError::RoundLost(round))) => {
				self.wallet.release(&txid).await?;
				log::info!("watcher: {} for {} not published: round {} is lost", kind, hex(&w.subject), round);
				return Ok(None);
			},
			// Whatever kept the transaction out of the nursery, the wallet's
			// coins it reserved are free again: kept, every such failure
			// would take a fee coin out of the wallet for good.
			Err(e) => {
				self.wallet.release(&txid).await?;
				return Err(WatcherError::Nursery(e.to_string()));
			},
		};
		// Its change, for the watcher's next transaction.
		self.store.record_pending_outputs(&r.tx).await?;
		log::info!("watcher: {} {} ({} vB): {}; {}", kind, txid, vsize.unwrap_or(0), detail, result);
		Ok(Some(txid))
	}

	/// Builds a spend of the operator's that pays what it takes of `asset`
	/// (`value`) to the wallet, less its fee: from that value when the node
	/// accepts the asset for fees now, else a wallet coin pays. `make` builds
	/// the spend for the outputs and fee source given, and returns it with a
	/// copy whose every input but the fee coin carries a witness of its final
	/// size (the wallet's inputs `wallet_inputs` aside).
	async fn payout<T, F>(&self, asset: AssetId, value: u64, wallet_inputs: &[usize], mut make: F) -> Result<Payout<T>, WatcherError>
	where
		F: FnMut(&[ExplicitOutput], &FeeSource) -> Result<(T, Transaction), String>,
	{
		// An issuer-operated asset: what the operator takes is burned whole,
		// and a coin of another asset pays the fee.
		if self.burns(asset).await? {
			let outs = [crate_burn(asset, value)];
			let (made, coin, fee) = self.wallet.with_fee_coin(&self.fee_assets_but(asset), |src| {
				let (made, dummy) = make(&outs, src)?;
				let mut w = wallet_inputs.to_vec();
				w.extend(fee_input(&dummy, src));
				let txid = dummy.txid();
				Ok((made, txid, sized(dummy, &w)))
			}).await?;
			return Ok(Payout { made, fee_coin: Some(coin), fee });
		}
		let to = self.to_wallet().await?;
		if self.accepted(asset).await?.is_some() {
			if let Ok((_, dummy)) = make(&[ExplicitOutput::new(asset, value, to.clone())], &FeeSource::Reserve) {
				// The fee output is not there yet: allow for it.
				let fee = self.wallet.fee_in(asset, sized(dummy, wallet_inputs) + 50).await?;
				if value > fee.saturating_mul(2) {
					// On a landing-constrained spend (htlc-3), `value - fee` may lie
					// below `min_value` when `fee > allowance`; fall through to an
					// external wallet fee coin landing the full `value`.
					if let Ok((made, _)) = make(&[ExplicitOutput::new(asset, value - fee, to.clone())], &FeeSource::Reserve) {
						return Ok(Payout { made, fee_coin: None, fee: AssetAmount::new(asset, fee) });
					}
				}
			}
		}
		let outs = [ExplicitOutput::new(asset, value, to)];
		let (made, coin, fee) = self.wallet.with_fee_coin(&self.fee_assets(asset), |src| {
			let (made, dummy) = make(&outs, src)?;
			let mut w = wallet_inputs.to_vec();
			w.extend(fee_input(&dummy, src));
			let txid = dummy.txid();
			Ok((made, txid, sized(dummy, &w)))
		}).await?;
		Ok(Payout { made, fee_coin: Some(coin), fee })
	}

	/// [`Watcher::payout`] for what a spend takes in several assets
	/// (`held`): each asset's value goes to the wallet, the fee from the
	/// first of them the node accepts for fees now whose value covers it
	/// twice over; otherwise a wallet coin pays.
	async fn payout_all<T, F>(&self, held: &BTreeMap<AssetId, u64>, wallet_inputs: &[usize], mut make: F) -> Result<Payout<T>, WatcherError>
	where
		F: FnMut(&[ExplicitOutput], &FeeSource) -> Result<(T, Transaction), String>,
	{
		// Any asset of them issuer-operated: each such asset's value is
		// burned whole, the others go to the wallet, and a coin of an asset
		// none of them burns pays the fee.
		let mut burned = vec![];
		for a in held.keys() {
			if self.burns(*a).await? {
				burned.push(*a);
			}
		}
		if !burned.is_empty() {
			let to = self.to_wallet().await?;
			let outs: Vec<ExplicitOutput> = held.iter().map(|(a, v)| if burned.contains(a) { crate_burn(*a, *v) } else {
				ExplicitOutput::new(*a, *v, to.clone())
			}).collect();
			let assets = self.non_burned_fee_assets(None, None).await?;
			let (made, coin, fee) = self.wallet.with_fee_coin(&assets, |src| {
				let (made, dummy) = make(&outs, src)?;
				let mut w = wallet_inputs.to_vec();
				w.extend(fee_input(&dummy, src));
				let txid = dummy.txid();
				Ok((made, txid, sized(dummy, &w)))
			}).await?;
			return Ok(Payout { made, fee_coin: Some(coin), fee });
		}
		let to = self.to_wallet().await?;
		let outs = |less: Option<(AssetId, u64)>| -> Vec<ExplicitOutput> {
			held.iter().map(|(a, v)| {
				let fee = less.filter(|(b, _)| b == a).map(|(_, f)| f).unwrap_or(0);
				ExplicitOutput::new(*a, v - fee, to.clone())
			}).collect()
		};
		for (asset, value) in held {
			if self.accepted(*asset).await?.is_none() {
				continue;
			}
			if let Ok((_, dummy)) = make(&outs(None), &FeeSource::Reserve) {
				// The fee output is not there yet: allow for it.
				let fee = self.wallet.fee_in(*asset, sized(dummy, wallet_inputs) + 50).await?;
				if *value > fee.saturating_mul(2) {
					if let Ok((made, _)) = make(&outs(Some((*asset, fee))), &FeeSource::Reserve) {
						return Ok(Payout { made, fee_coin: None, fee: AssetAmount::new(*asset, fee) });
					}
				}
			}
		}
		let first = *held.keys().next().ok_or_else(|| WatcherError::Build("nothing to pay out".into()))?;
		let mut fee_assets = vec![first];
		fee_assets.extend(self.non_burned_fee_assets(Some(first), None).await?);
		let all = outs(None);
		let (made, coin, fee) = self.wallet.with_fee_coin(&fee_assets, |src| {
			let (made, dummy) = make(&all, src)?;
			let mut w = wallet_inputs.to_vec();
			w.extend(fee_input(&dummy, src));
			let txid = dummy.txid();
			Ok((made, txid, sized(dummy, &w)))
		}).await?;
		Ok(Payout { made, fee_coin: Some(coin), fee })
	}

	/// Builds a spend whose outputs its signers committed to: the margin they
	/// left pays the fee when the node accepts its asset now and the margin
	/// covers the node's floor; otherwise a wallet coin pays, the margin
	/// going to the wallet's change. A margin of more than twice the fee the
	/// wallet pays for the transaction pays that fee, and the rest goes to
	/// the wallet: paid whole, a large margin would be a fee the node refuses
	/// (`max-fee-exceeded`). `make` is as for [`Watcher::payout`].
	async fn margin_or_coin<T, F>(&self, asset: AssetId, margin: u64, mut make: F) -> Result<(T, Option<WalletCoin>, Option<AssetAmount>), WatcherError>
	where
		F: FnMut(&FeeSource) -> Result<(T, Transaction), String>,
	{
		// An issuer-operated asset: a coin of another asset pays, and the
		// margin is burned, never paid as a fee nor kept.
		if self.burns(asset).await? {
			let (made, coin, fee) = self.wallet.with_fee_coin(&self.fee_assets_but(asset), |src| {
				let src = burning(src);
				let (made, dummy) = make(&src)?;
				let w: Vec<usize> = fee_input(&dummy, &src).into_iter().collect();
				let txid = dummy.txid();
				Ok((made, txid, sized(dummy, &w)))
			}).await?;
			return Ok((made, Some(coin), Some(fee)));
		}
		if let Some(floor) = self.accepted(asset).await? {
			let (made, dummy) = make(&FeeSource::Reserve).map_err(WatcherError::Build)?;
			if margin >= fees::atoms_for(floor, dummy.vsize() as u64, 1) {
				let to = self.to_wallet().await?;
				// Sized with the change output it would have.
				if let Ok((_, sized)) = make(&FeeSource::Split { fee: 1, change: to.clone() }) {
					let fee = self.wallet.fee_in(asset, sized.vsize() as u64).await?;
					if margin > fee.saturating_mul(2) {
						let (made, _) = make(&FeeSource::Split { fee, change: to }).map_err(WatcherError::Build)?;
						return Ok((made, None, Some(AssetAmount::new(asset, fee))));
					}
				}
				return Ok((made, None, Some(AssetAmount::new(asset, margin))));
			}
		}
		let (made, coin, fee) = self.wallet.with_fee_coin(&self.fee_assets(asset), |src| {
			let (made, dummy) = make(src)?;
			let w: Vec<usize> = fee_input(&dummy, src).into_iter().collect();
			let txid = dummy.txid();
			Ok((made, txid, sized(dummy, &w)))
		}).await?;
		Ok((made, Some(coin), Some(fee)))
	}

	/// A coin record resolved for building its transactions, at any time
	/// after it was taken: under the server's policy as at the latest unroll
	/// authorisation in the record (every honest record was usable then, and
	/// every batch in it unexpired), with no horizon, and with any exit delay
	/// ([`Params::taken_policy`]): a coin taken under bounds the operator has
	/// changed since is answered all the same.
	fn resolve(&self, record: &CoinRecord, bases: &[Transaction]) -> Result<ValidCoin, WatcherError> {
		let at = MedianTime::from_consensus(record.latest_time().max(arca_covenant::time::LOCKTIME_THRESHOLD)).map_err(build("a time"))?;
		let policy = WalletPolicy { horizon: 0, now: at, ..self.params.taken_policy(at) };
		record.resolve(bases, &policy).map_err(build("the coin record"))
	}

	/// The coin `leaf_id` the server holds, resolved.
	async fn coin(&self, leaf_id: &[u8; 32]) -> Result<ValidCoin, WatcherError> {
		let row = self.store.leaf(leaf_id).await?.ok_or_else(|| WatcherError::Build(format!("leaf {} is not known", hex(leaf_id))))?;
		let record = CoinRecord::from_bytes(&row.record).map_err(build("the coin record"))?;
		let mut bases = vec![];
		coins::bases(&self.store, &record, &mut bases).await.map_err(build("the coin's bases"))?;
		self.resolve(&record, &bases)
	}

	/// The batch's tree, rebuilt from its published form.
	async fn tree(&self, round: &RoundRow, vout: u32) -> Result<Arc<Tree>, WatcherError> {
		if let Some(t) = self.trees.lock().await.get(&(round.round_id, vout)) {
			return Ok(t.clone());
		}
		let p = self.rounds.tree(&txid_of(&round.txid), vout).await.map_err(build("the published tree"))?
			.ok_or_else(|| WatcherError::Build(format!("round {} has no batch at {}", round.round_id, vout)))?;
		if p.kind != arca_covenant::BatchKind::Tree {
			return Err(WatcherError::Build(format!("the batch at output {} of round {} is an accumulator batch, not a tree", vout,
				round.round_id)));
		}
		let t = Arc::new(Tree::build(p.params, &p.leaves).map_err(build("the tree"))?);
		self.trees.lock().await.insert((round.round_id, vout), t.clone());
		Ok(t)
	}

	/// The accumulator batch, rebuilt from its published form.
	async fn accumulator(&self, round: &RoundRow, vout: u32) -> Result<Arc<Accumulator>, WatcherError> {
		if let Some(a) = self.accumulators.lock().await.get(&(round.round_id, vout)) {
			return Ok(a.clone());
		}
		let p = self.rounds.tree(&txid_of(&round.txid), vout).await.map_err(build("the published batch"))?
			.ok_or_else(|| WatcherError::Build(format!("round {} has no batch at {}", round.round_id, vout)))?;
		if p.kind != arca_covenant::BatchKind::Accumulator {
			return Err(WatcherError::Build(format!("the batch at output {} of round {} is a tree", vout, round.round_id)));
		}
		let a = Arc::new(Accumulator::build(AccumulatorParams::from(&p.params), &p.leaves).map_err(build("the accumulator batch"))?);
		self.accumulators.lock().await.insert((round.round_id, vout), a.clone());
		Ok(a)
	}

	/// Where an accumulator batch is now: its output, the state it holds and
	/// its value, after every exit and release the chain (a block or the
	/// mempool) holds, followed from the round's output through each one's
	/// rest. A spend of the batch is found three ways: an exit pays a slot's
	/// entry, whose script the watcher sees; a release (and an exit of the
	/// watcher's own) is a transaction of the watcher's, which only the
	/// operator's signature makes; and any spend of an output the nursery
	/// watches is recorded as it is seen. Each one counts only while the node
	/// holds it, and its witness says which slots it took ([`read_spend`]).
	/// `None` once one took the last of it.
	async fn accumulator_now(&self, round: &RoundRow, vout: u32, acc: &Accumulator)
		-> Result<Option<(OutPoint, AccumulatorPolicy, u64)>, WatcherError>
	{
		let mut txids: Vec<Txid> = vec![];
		for s in self.store.tree_sightings(round.round_id, vout).await? {
			if s.kind == TreeScriptKind::Entry {
				let t = txid_of(&s.txid);
				if !txids.contains(&t) {
					txids.push(t);
				}
			}
		}
		let fetch = |t: Txid| async move {
			self.finality.call(move |c| c.transaction(&t)).await.map_err(|e| WatcherError::Chain(e.to_string()))
		};
		let mut spends: Vec<Transaction> = Vec::with_capacity(txids.len());
		for t in txids {
			spends.extend(fetch(t).await?);
		}
		let mut at = OutPoint::new(txid_of(&round.txid), vout);
		let mut state = *acc.policy();
		let mut value = acc.total();
		loop {
			let mut next = spends.iter().find_map(|t| t.input.iter().position(|i| i.previous_output == at).map(|k| (t.clone(), k)));
			if next.is_none() {
				let (t, v) = (at.txid.to_byte_array(), at.vout);
				let mut by = vec![];
				by.extend(self.store.watcher_spend(&t, v).await?.map(|w| txid_of(&w.txid)));
				by.extend(self.store.outpoint_spender(&t, v).await?.map(|b| txid_of(&b)));
				for b in by {
					if let Some(tx) = fetch(b).await? {
						if let Some(k) = tx.input.iter().position(|i| i.previous_output == at) {
							next = Some((tx, k));
							break;
						}
					}
				}
			}
			let Some((t, k)) = next else { break };
			let seen = read_spend(&t.input[k].witness.script_witness)
				.ok_or_else(|| WatcherError::Build(format!("{} spends the batch at {} and is no exit or release", t.txid(), at)))?;
			if seen.root() != state.root || seen.bitmap() != state.bitmap {
				return Err(WatcherError::Build(format!("{} spends the batch at {} from another state", t.txid(), at)));
			}
			if seen.last() {
				return Ok(None);
			}
			state = state.after_all(&seen.slots());
			let rest = 2 * k as u32 + 1;
			value = t.output.get(rest as usize).filter(|o| o.script_pubkey == state.script_pubkey()).and_then(|o| o.value.explicit())
				.ok_or_else(|| WatcherError::Build(format!("{} leaves no rest of the batch at {}", t.txid(), rest)))?;
			at = OutPoint::new(t.txid(), rest);
		}
		Ok(Some((at, state, value)))
	}

	/// Logs an item's failure and carries on with the next.
	fn item<T>(what: &str, r: Result<T, WatcherError>) -> Result<Option<T>, WatcherError> {
		match r {
			Ok(v) => Ok(Some(v)),
			Err(WatcherError::Store(e)) => Err(WatcherError::Store(e)),
			Err(e) => {
				log::warn!("watcher: {}: {}", what, e);
				Ok(None)
			},
		}
	}

	// -----------------------------------------------------------------------
	// 1. Stale exits
	// -----------------------------------------------------------------------

	/// The state of the channel coin `leaf_id` (of `policy`) whose output is
	/// at `op`: its opening, or a state recorded for it, matched by the
	/// script the chain's output at `op` pays.
	async fn channel_state_at(&self, leaf_id: &[u8; 32], policy: &arca_covenant::ChannelPolicy, op: OutPoint)
		-> Result<arca_covenant::State, WatcherError>
	{
		self.channel_state_at_for_script(leaf_id, policy, op, None).await
	}

	async fn channel_state_at_for_script(
		&self,
		leaf_id: &[u8; 32],
		policy: &arca_covenant::ChannelPolicy,
		op: OutPoint,
		sighted_spk: Option<&[u8]>,
	) -> Result<arca_covenant::State, WatcherError> {
		let states = self.store.channel_states(leaf_id).await?;
		// Search newest states first so already-latest resting channels match
		// immediately without deriving every historical state script.
		let iter = states.into_iter().rev().map(|r| r.state).chain(std::iter::once(policy.opening()));
		for s in iter {
			let spk = policy.script_pubkey(&s);
			if let Some(target_spk) = sighted_spk {
				if spk.as_bytes() == target_spk {
					self.channel_state_numbers
						.lock()
						.unwrap_or_else(|e| e.into_inner())
						.insert((*leaf_id, target_spk.to_vec()), s.number);
					return Ok(s);
				}
			} else {
				let at = self.store.sightings_of(spk.as_bytes()).await?;
				if at.iter().any(|(t, v)| txid_of(t) == op.txid && *v == op.vout) {
					self.channel_state_numbers
						.lock()
						.unwrap_or_else(|e| e.into_inner())
						.insert((*leaf_id, spk.as_bytes().to_vec()), s.number);
					return Ok(s);
				}
			}
		}
		Err(WatcherError::Build(format!("output {} of channel coin {} pays no state the operator knows", op, hex(leaf_id))))
	}

	/// Answers every live channel coin on the chain unspent at a state older
	/// than its latest, both sides signed: the latest published over it at
	/// once, the fee from the operator's wallet. An older state's settle pays
	/// the owner what it paid out since; the latest's waits the exit delay
	/// from its own block.
	async fn answer_stale_channel_states(&self) -> Result<(), WatcherError> {
		let sightings = self.store.live_channel_sightings().await?;
		if sightings.is_empty() {
			return Ok(());
		}
		for chunk in sightings.chunks(SIGHTING_BATCH) {
			let gen_before = self.finality.disconnect_gen();
			let raw_ops: Vec<([u8; 32], u32)> = chunk.iter().map(|(_, txid, vout, _)| (*txid, *vout)).collect();
			let spending = self.store.watcher_spends_batch(&raw_ops).await?;
			let check_ops: Vec<([u8; 32], u32)> = {
				let mut seen = HashSet::new();
				chunk.iter()
					.filter(|(_, txid, vout, _)| !spending.contains(&(*txid, *vout)))
					.filter_map(|(_, txid, vout, _)| seen.insert((*txid, *vout)).then_some((*txid, *vout)))
					.collect()
			};
			let mut unspent_map: HashMap<([u8; 32], u32), Option<u64>> = HashMap::with_capacity(check_ops.len());
			if !check_ops.is_empty() {
				let ops: Vec<OutPoint> = check_ops.iter().map(|(txid, vout)| OutPoint::new(txid_of(txid), *vout)).collect();
				match self.finality.call(move |c| c.unspent_batch(&ops, true)).await {
					Ok(v) if v.len() == check_ops.len() => {
						for (raw, status) in check_ops.into_iter().zip(v) {
							unspent_map.insert(raw, status);
						}
					},
					Ok(v) => {
						log::warn!(
							"watcher: channel unspent_batch returned {} entries for {} outpoints; falling back to per-item checks",
							v.len(), check_ops.len(),
						);
					},
					Err(e) => {
						log::warn!("watcher: channel unspent_batch failed ({}); falling back to per-item checks", e);
					},
				}
			}
			let mut live: Vec<([u8; 32], OutPoint, Vec<u8>)> = Vec::new();
			for (leaf_id, txid, vout, spk) in chunk {
				let raw = (*txid, *vout);
				let op = OutPoint::new(txid_of(txid), *vout);
				if spending.contains(&raw) {
					// Re-check live nursery state so a spend that became lost
					// mid-chunk (with or without a rollback) is never skipped.
					if self.spending(&op).await? {
						continue;
					}
					if self.unspent(op).await?.is_none() {
						continue;
					}
				} else {
					let unspent = if self.finality.disconnect_gen() == gen_before {
						match unspent_map.get(&raw) {
							Some(u) => *u,
							None => self.unspent(op).await?,
						}
					} else {
						self.unspent(op).await?
					};
					if unspent.is_none() || self.spending(&op).await? {
						continue;
					}
				}
				live.push((*leaf_id, op, spk.clone()));
			}
			if live.is_empty() {
				continue;
			}
			let live_leaves: Vec<[u8; 32]> = {
				let mut seen = HashSet::new();
				live.iter().filter_map(|(lid, _, _)| seen.insert(*lid).then_some(*lid)).collect()
			};
			let latest_states = self.store.channel_latest_batch(&live_leaves).await?;
			let pending_leaves = self.store.pending_participations_batch(&live_leaves).await?;
			for (leaf_id, op, spk) in live {
				let cached_num = self.channel_state_numbers
					.lock()
					.unwrap_or_else(|e| e.into_inner())
					.get(&(leaf_id, spk.clone()))
					.copied();
				if let Some(at_num) = cached_num {
					if !pending_leaves.contains(&leaf_id)
						&& latest_states.get(&leaf_id).is_some_and(|row| row.operator_sig.is_some() && at_num >= row.state.number)
					{
						continue;
					}
				}
				if self.finality.disconnect_gen() != gen_before && self.unspent(op).await?.is_none() {
					continue;
				}
				let r = self.answer_channel_state(&leaf_id, op, Some(&spk)).await;
				Self::item(&format!("the channel coin {} at {}", hex(&leaf_id), op), r)?;
			}
		}
		Ok(())
	}

	async fn answer_channel_state(&self, leaf_id: &[u8; 32], op: OutPoint, sighted_spk: Option<&[u8]>) -> Result<(), WatcherError> {
		if self.live_forfeit(leaf_id).await?.is_some() {
			return Ok(());
		}
		let coin = self.coin(leaf_id).await?;
		let Some(policy) = coin.leaf.channel_policy() else { return Ok(()) };
		// A channel coin sighted on the chain while held by a pending
		// participation (with no forfeit) can never complete that round; void
		// the participation so the coin returns to live alongside the state
		// update published below.
		if let Some(pid) = self.store.pending_participation_of(leaf_id).await? {
			let why = format!("channel coin {} was sighted on the chain at {}", hex(leaf_id), op);
			if self.store.void_participation(&pid, &why).await? {
				log::warn!("voided pending participation {} because {}", hex(&pid), why);
			}
		}
		// Complete any owner-signed state that was waiting on the signer before
		// judging which signed state is latest.
		if let Some(row) = self.store.channel_latest(leaf_id).await? {
			if row.operator_sig.is_none() {
				let owner_sig = Signature::from_slice(&row.owner_sig).map_err(build("a signature"))?;
				match self.signer.channel_state(&policy, &row.state, &owner_sig).await {
					Ok(s) => {
						self.store.set_channel_state_sig(leaf_id, row.state.number, s.as_ref().try_into().expect("64 bytes")).await?;
					},
					Err(e) if e.is_final() => {
						let _ = self.store.drop_channel_state(leaf_id, row.state.number).await;
					},
					Err(e) => return Err(e.into()),
				}
			}
		}
		let Some(latest) = self.store.channel_latest_signed(leaf_id).await? else { return Ok(()) };
		let at = self.channel_state_at_for_script(leaf_id, &policy, op, sighted_spk).await?;
		if at.number >= latest.state.number {
			return Ok(());
		}
		let operator_sig = Signature::from_slice(&latest.operator_sig.expect("signed")).map_err(build("a signature"))?;
		let owner_sig = Signature::from_slice(&latest.owner_sig).map_err(build("a signature"))?;
		let (u, fee_coin, fee) = self.margin_or_coin(coin.asset, 0, |fee| {
			let u = policy.update_tx(op, coin.asset, &at, &latest.state, &operator_sig, &owner_sig, fee).map_err(|e| e.to_string())?;
			let t = u.tx.clone();
			Ok((u, t))
		}).await?;
		let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
		self.publish(Ready { tx: u.tx, wallet, fee }, "channel_update", leaf_id.to_vec(),
			format!("state {} of channel coin {} over state {} on the chain at {}", latest.state.number, hex(leaf_id), at.number, op)).await?;
		Ok(())
	}

	/// Answers every coin given up whose leaf, or whose checkpoint, is on
	/// the chain unspent.
	async fn answer_stale_exits(&self) -> Result<(), WatcherError> {
		let tip_snapshot = match self.finality.synced_tip_and_disconnect_gen().await {
			Ok(pair) => Some(pair),
			Err(e) => {
				log::warn!("watcher: skipping dead-sighting cache (tip snapshot failed: {})", e);
				None
			},
		};
		let sightings = self.store.spent_coin_sightings().await?;
		if sightings.is_empty() {
			return Ok(());
		}
		let now = Instant::now();
		// Re-read disconnect_gen right before cache lookup so any rollback
		// occurring while querying the store clears the cache on this pass.
		// When tip_snapshot failed, bypass the cache entirely so a DB tip read
		// error can never skip stale-exit detection.
		let gen_now = self.finality.disconnect_gen();
		let candidates = if tip_snapshot.is_some() {
			let mut cache = self.dead_sightings.lock().unwrap_or_else(|e| e.into_inner());
			cache.filter(gen_now, now, sightings, |(_, _, txid, vout)| (*txid, *vout))
		} else {
			sightings
		};
		if candidates.is_empty() {
			return Ok(());
		}
		let mut maybe_dead: Vec<([u8; 32], u32)> = Vec::new();
		let mut seen_transfers: HashSet<[u8; 32]> = HashSet::new();
		for chunk in candidates.chunks(SIGHTING_BATCH) {
			let ops: Vec<OutPoint> = chunk.iter()
				.map(|(_, _, txid, vout)| OutPoint::new(txid_of(txid), *vout))
				.collect();
			let batch_res = self.finality.call(move |c| c.unspent_batch(&ops, true)).await;
			let statuses: Vec<Result<Option<u64>, WatcherError>> = match batch_res {
				Ok(v) if v.len() == chunk.len() => v.into_iter().map(Ok).collect(),
				Ok(v) => {
					log::warn!(
						"watcher: unspent_batch returned {} entries for {} outpoints; falling back to per-item checks",
						v.len(), chunk.len(),
					);
					let mut per_item = Vec::with_capacity(chunk.len());
					for (_, _, txid, vout) in chunk {
						per_item.push(self.unspent(OutPoint::new(txid_of(txid), *vout)).await);
					}
					per_item
				},
				Err(e) => {
					log::warn!("watcher: unspent_batch failed ({}); falling back to per-item checks", e);
					let mut per_item = Vec::with_capacity(chunk.len());
					for (_, _, txid, vout) in chunk {
						per_item.push(self.unspent(OutPoint::new(txid_of(txid), *vout)).await);
					}
					per_item
				},
			};
			let mut live: Vec<(ScriptKind, [u8; 32], [u8; 32], u32)> = Vec::new();
			for ((kind, leaf_id, txid, vout), status) in chunk.iter().zip(statuses) {
				let op = OutPoint::new(txid_of(txid), *vout);
				let label = format!("the {:?} of coin {} at {}", kind, hex(leaf_id), op);
				let unspent = match status {
					Ok(u) => u,
					Err(e) => {
						Self::item::<()>(&label, Err(e))?;
						continue;
					},
				};
				if unspent.is_none() {
					maybe_dead.push((*txid, *vout));
					continue;
				}
				live.push((*kind, *leaf_id, *txid, *vout));
			}
			if live.is_empty() {
				continue;
			}
			// Batch all per-sighting store lookups within this chunk so earlier
			// chunks still answer stale exits if a later chunk hits an RPC error:
			// 1) nursery spends, 2) checkpoint -> transfer_id, 3) signed fills,
			// 4) sighted missing scripts for cached waiting reassignments.
			let live_ops: Vec<([u8; 32], u32)> = live.iter().map(|(_, _, txid, vout)| (*txid, *vout)).collect();
			let spending_ops = self.store.watcher_spends_batch(&live_ops).await?;
			let cp_leaves: Vec<[u8; 32]> = {
				let mut seen = HashSet::new();
				live.iter()
					.filter(|(kind, _, txid, vout)| *kind == ScriptKind::Checkpoint && !spending_ops.contains(&(*txid, *vout)))
					.filter_map(|(_, leaf_id, _, _)| seen.insert(*leaf_id).then_some(*leaf_id))
					.collect()
			};
			let leaf_to_transfer = self.store.spent_by_transfer_batch(&cp_leaves).await?;
			let distinct_transfers: Vec<[u8; 32]> = {
				let mut seen = HashSet::new();
				live.iter()
					.filter(|(kind, _, txid, vout)| *kind == ScriptKind::Checkpoint && !spending_ops.contains(&(*txid, *vout)))
					.filter_map(|(_, leaf_id, _, _)| leaf_to_transfer.get(leaf_id).copied())
					.filter(|t| !seen_transfers.contains(t) && seen.insert(*t))
					.collect()
			};
			let signed_fills = self.store.signed_order_fills_batch(&distinct_transfers).await?;
			let wait_gen = self.finality.disconnect_gen();
			let wait_now = Instant::now();
			let (cached_waiting, watch_union) = {
				let mut cache = self.waiting_reassignments.lock().unwrap_or_else(|e| e.into_inner());
				cache.collect_cached(wait_gen, wait_now, &distinct_transfers, &signed_fills)
			};
			let sighting_counts = self.store.sighting_counts(&watch_union).await?;
			for (kind, leaf_id, txid, vout) in live {
				if spending_ops.contains(&(txid, vout)) {
					continue;
				}
				let op = OutPoint::new(txid_of(&txid), vout);
				let label = format!("the {:?} of coin {} at {}", kind, hex(&leaf_id), op);
				let r = match kind {
					ScriptKind::Leaf => {
						// Re-check live spending before answering a leaf so a
						// multi-input answer earlier in this pass (e.g.
						// answer_plan_coin) cannot trigger a conflicting spend.
						if self.spending(&op).await? {
							continue;
						}
						Box::pin(self.answer_leaf(&leaf_id, op)).await
					},
					ScriptKind::Checkpoint => {
						let Some(&t) = leaf_to_transfer.get(&leaf_id) else {
							continue;
						};
						if seen_transfers.contains(&t) {
							continue;
						}
						if signed_fills.contains(&t) {
							if self.spending(&op).await? {
								continue;
							}
							let res = Box::pin(self.answer_fill(&t, false)).await;
							if res.is_ok() {
								seen_transfers.insert(t);
							}
							res
						} else {
							if let Some(watched_scripts) = cached_waiting.get(&t) {
								let cur_gen = self.finality.disconnect_gen();
								let skip = self.waiting_reassignments
									.lock()
									.unwrap_or_else(|e| e.into_inner())
									.should_skip_cached(&t, watched_scripts, &sighting_counts, wait_gen, cur_gen);
								if skip {
									seen_transfers.insert(t);
									continue;
								}
							}
							let res = Box::pin(self.publish_reassignment_transfer(t)).await;
							if res.is_ok() {
								seen_transfers.insert(t);
							}
							res
						}
					},
					ScriptKind::Board | ScriptKind::Connector => Ok(()),
				};
				Self::item(&label, r)?;
			}
		}
		if !maybe_dead.is_empty() && tip_snapshot.is_some() {
			// Re-read the synced tip right before the bounded verification pass
			// so a normal block advancing during the unspent scan above does not
			// make `c.tip()? != tip_hash` abort every warm-up chunk. Requiring
			// `fill_gen == gen_now` still guarantees no rollback happened since
			// the cache lookup, and matching `c.tip()? == tip_hash` still
			// guarantees every verified spend sits in a stored block tracked by
			// `disconnect_gen`.
			let fill_snapshot = match self.finality.synced_tip_and_disconnect_gen().await {
				Ok(pair) => Some(pair),
				Err(e) => {
					log::warn!("watcher: skipping dead-sighting cache update (tip snapshot failed: {})", e);
					None
				},
			};
			if let Some((Some(tip_hash), fill_gen)) = fill_snapshot {
				if fill_gen == gen_now && self.finality.disconnect_gen() == fill_gen {
					let fill_window = {
						let mut cache = self.dead_sightings.lock().unwrap_or_else(|e| e.into_inner());
						cache.take_fill_window(fill_gen, &maybe_dead, DEAD_SIGHTING_FILL_CAP)
					};
					if !fill_window.is_empty() {
						let dead_res = self.finality.call(move |c| -> Result<Vec<([u8; 32], u32)>, ChainError> {
							let mut confirmed_dead = Vec::new();
							for chunk in fill_window.chunks(SIGHTING_BATCH) {
								if c.tip()? != tip_hash {
									break;
								}
								let check_ops: Vec<OutPoint> = chunk.iter()
									.map(|(txid, vout)| OutPoint::new(txid_of(txid), *vout))
									.collect();
								let chain_unspent = c.unspent_batch(&check_ops, false)?;
								if chain_unspent.len() != chunk.len() {
									return Err(ChainError::Answer(format!(
										"unspent_batch returned {} entries for {} outpoints",
										chain_unspent.len(), chunk.len(),
									)));
								}
								let spent_on_chain: Vec<([u8; 32], u32)> = chunk.iter().copied()
									.zip(chain_unspent)
									.filter_map(|(k, u)| u.is_none().then_some(k))
									.collect();
								if spent_on_chain.is_empty() {
									continue;
								}
								let mut unique_txids: Vec<Txid> = Vec::new();
								let mut seen_txids: HashSet<[u8; 32]> = HashSet::new();
								for (txid, _) in &spent_on_chain {
									if seen_txids.insert(*txid) {
										unique_txids.push(txid_of(txid));
									}
								}
								let confirmed_flags = c.confirmed_txs(&unique_txids)?;
								if confirmed_flags.len() != unique_txids.len() {
									return Err(ChainError::Answer(format!(
										"confirmed_txs returned {} entries for {} transactions",
										confirmed_flags.len(), unique_txids.len(),
									)));
								}
								let confirmed_set: HashSet<[u8; 32]> = unique_txids.into_iter()
									.zip(confirmed_flags)
									.filter_map(|(t, ok)| ok.then_some(t.to_byte_array()))
									.collect();
								if c.tip()? != tip_hash {
									break;
								}
								confirmed_dead.extend(
									spent_on_chain.into_iter().filter(|(txid, _)| confirmed_set.contains(txid)),
								);
							}
							Ok(confirmed_dead)
						}).await;
						match dead_res {
							Ok(dead) if !dead.is_empty() && self.finality.disconnect_gen() == fill_gen => {
								let mut cache = self.dead_sightings.lock().unwrap_or_else(|e| e.into_inner());
								cache.insert_for_gen(fill_gen, Instant::now(), dead);
							},
							Ok(_) => {},
							Err(e) => log::debug!("watcher: skipping dead-sighting cache update: {}", e),
						}
					}
				}
			}
		}
		Ok(())
	}

	/// The `htlc-1` coin of every payment over Lightning the operator paid,
	/// on the chain unspent: claimed with the preimage once the operator's
	/// delay has run since it confirmed, which is before the owner's refund
	/// can open (the coin's exit delay, longer). The coin comes on-chain
	/// when its owner takes the coin it gave up home: the stale exit is
	/// answered by its checkpoint and reassignment, which make it.
	async fn claim_paid_htlcs(&self) -> Result<(), WatcherError> {
		for s in self.store.sends_paid_sighted().await? {
			let r = self.claim_htlc(&s).await;
			Self::item(&format!("the htlc-1 coin {} of a paid payment", hex(&s.htlc_leaf_id)), r)?;
		}
		Ok(())
	}

	/// Refunds each received `htlc-1` leaf on the chain whose owner never
	/// handed over or revealed the preimage: once its timeout has passed and
	/// the operator's delay has run since the leaf confirmed. The payment it
	/// was issued against is failed back, or is to be.
	async fn refund_unclaimed_receives(&self, now: MedianTime) -> Result<(), WatcherError> {
		for leaf in self.store.receives_unclaimed_sighted().await? {
			let res = self.refund_receive(&leaf, now).await;
			Self::item(&format!("the received htlc-1 coin {}", hex(&leaf)), res)?;
		}
		Ok(())
	}

	async fn refund_receive(&self, leaf_id: &[u8; 32], now: MedianTime) -> Result<(), WatcherError> {
		let coin = self.coin(leaf_id).await?;
		let Some(terms) = coin.leaf.htlc else { return Ok(()) };
		if terms.direction != arca_covenant::HtlcDirection::Receive || now <= terms.timeout {
			return Ok(());
		}
		let spk = coin.leaf.script_pubkey();
		for (txid, vout) in self.store.sightings_of(spk.as_bytes()).await? {
			let op = OutPoint::new(txid_of(&txid), vout);
			if self.spending(&op).await? || self.unspent(op).await?.is_none() {
				continue;
			}
			if !self.waited(op.txid, terms.refund_delay(coin.leaf.exit_delay)).await? {
				continue;
			}
			let (leaf, asset, value) = (coin.leaf, coin.asset, coin.value);
			let pay = self.payout(asset, value, &[], |outs, fee| {
				let ks = leaf.refund_tx(op, asset, value, outs, fee).map_err(|e| e.to_string())?;
				let t = ks.clone().finish(vec![dummy_sig().as_ref().to_vec()]).tx;
				Ok((ks, t))
			}).await?;
			let ks = pay.made;
			let sig = self.operator_sig(&ks.tx, &ks.prevouts, 0, &ks.script).await?;
			let n = ks.tx.input.len();
			let u = ks.finish(vec![sig.as_ref().to_vec()]);
			let wallet = pay.fee_coin.map(|c| (n - 1, c)).into_iter().collect();
			self.publish(Ready { tx: u.tx, wallet, fee: Some(pay.fee) }, "htlc_refund", leaf_id.to_vec(),
				format!("the {} coin {} received under hash {}, never claimed, refunded at {}", leaf.template(), hex(leaf_id),
					hex(&terms.payment_hash), op)).await?;
		}
		Ok(())
	}

	async fn claim_htlc(&self, s: &crate::store::SendRow) -> Result<(), WatcherError> {
		let preimage = s.preimage.ok_or_else(|| WatcherError::Build("a paid payment without its preimage".into()))?;
		let coin = self.coin(&s.htlc_leaf_id).await?;
		let Some(terms) = coin.leaf.htlc else { return Ok(()) };
		let spk = coin.leaf.script_pubkey();
		for (txid, vout) in self.store.sightings_of(spk.as_bytes()).await? {
			let op = OutPoint::new(txid_of(&txid), vout);
			if self.spending(&op).await? || self.unspent(op).await?.is_none() {
				continue;
			}
			if !self.waited(op.txid, terms.claim_delay(coin.leaf.exit_delay)).await? {
				continue;
			}
			let (leaf, asset, value) = (coin.leaf, coin.asset, coin.value);
			let pay = self.payout(asset, value, &[], |outs, fee| {
				let ks = leaf.claim_tx(op, asset, value, outs, fee).map_err(|e| e.to_string())?;
				let t = ks.clone().finish(arca_covenant::HtlcTerms::claim_items(&dummy_sig(), &preimage)).tx;
				Ok((ks, t))
			}).await?;
			let ks = pay.made;
			let sig = self.operator_sig(&ks.tx, &ks.prevouts, 0, &ks.script).await?;
			let n = ks.tx.input.len();
			let u = ks.finish(arca_covenant::HtlcTerms::claim_items(&sig, &preimage));
			let wallet = pay.fee_coin.map(|c| (n - 1, c)).into_iter().collect();
			self.publish(Ready { tx: u.tx, wallet, fee: Some(pay.fee) }, "htlc_claim", s.htlc_leaf_id.to_vec(),
				format!("the {} coin {} of the payment of hash {}, paid, claimed with its preimage at {}", leaf.template(), hex(&s.htlc_leaf_id),
					hex(&s.payment_hash), op)).await?;
		}
		Ok(())
	}

	/// The forfeit of `leaf_id` the operator can claim: for the round of its
	/// participation's current attempt, that round not lost.
	async fn live_forfeit(&self, leaf_id: &[u8; 32]) -> Result<Option<ForfeitRow>, WatcherError> {
		for f in self.store.forfeits_of(leaf_id).await?.into_iter().rev() {
			let p = match self.store.participation(&f.participation_id).await? {
				Some(p) => p,
				None => continue,
			};
			if p.round_id != Some(f.round_id) || p.attempt != f.attempt {
				continue;
			}
			match self.store.round(f.round_id).await? {
				Some(r) if r.state != RoundState::Lost => return Ok(Some(f)),
				_ => continue,
			}
		}
		Ok(None)
	}

	/// Whether the watcher has already published a claim tx for any forfeit of
	/// participation `p` in `round_id`, meaning its preimage is already out.
	async fn participation_claimed(&self, p: &crate::store::ParticipationRow, round_id: i64) -> Result<bool, WatcherError> {
		let Some(round) = self.store.round(round_id).await? else { return Ok(false) };
		let m = connector_asset(txid_of(&round.txid), round.connector_vout);
		let claims = self.store.watcher_txs("claim", &m.into_inner().to_byte_array()).await?;
		if claims.is_empty() {
			return Ok(false);
		}
		let mut forfeits: HashSet<Txid> = HashSet::new();
		for i in &p.inputs {
			for w in self.store.watcher_txs("forfeit", &i.leaf_id).await? {
				forfeits.insert(txid_of(&w.txid));
			}
		}
		for c in claims {
			let tx: Transaction = deserialize(&c.tx).map_err(build("a claim transaction"))?;
			if tx.input.iter().any(|i| forfeits.contains(&i.previous_output.txid)) {
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// Whether the watcher may publish or claim forfeit `f` now.
	///
	/// If the participation is already `Released` or a claim transaction for
	/// it has already been published (preimage already out), recovery is
	/// unconditional. For an unreleased `Issued` participation, every input
	/// coin must pass the supervision freeze / lifting-hold gate, and in a
	/// multi-input participation no sibling coin may have been spent on-chain
	/// by anything other than a non-lost watcher forfeit of that sibling
	/// (missing sibling metadata fails closed). Terminal states (`Void`,
	/// `Expired`) are rejected when no claim has been published.
	async fn forfeit_allowed(&self, f: &ForfeitRow) -> Result<bool, WatcherError> {
		let Some(p) = self.store.participation(&f.participation_id).await? else {
			return Ok(false);
		};
		if p.round_id != Some(f.round_id) || p.attempt != f.attempt {
			return Ok(false);
		}
		if p.state == ParticipationState::Released || self.participation_claimed(&p, f.round_id).await? {
			return Ok(true);
		}
		if p.state != ParticipationState::Issued {
			return Ok(false);
		}
		if !p.inputs.iter().any(|i| i.leaf_id == f.forfeit.leaf_id) {
			return Ok(false);
		}
		let given: Vec<LeafId> = p.inputs.iter().map(|i| LeafId(i.leaf_id)).collect();
		match crate::supervision::gate(&self.store, &self.finality, &self.params, &given).await {
			Ok(()) => {},
			Err(crate::supervision::SupervisionError::Store(e)) => return Err(e.into()),
			Err(e) => {
				log::info!("watcher: deferring forfeit of unreleased participation {} (round {}): {}",
					hex(&f.participation_id), f.round_id, e);
				return Ok(false);
			},
		}
		// For a multi-input unreleased participation, refuse to reveal the
		// preimage if any sibling input was already spent on-chain by anything
		// other than a non-lost watcher forfeit of that sibling.
		if p.inputs.len() > 1 {
			for sib in &p.inputs {
				if sib.leaf_id == f.forfeit.leaf_id || sib.returned {
					continue;
				}
				let Some(row) = self.store.leaf(&sib.leaf_id).await? else {
					log::warn!("watcher: deferring forfeit of unreleased multi-input participation {} (round {}): \
						sibling coin {} missing from store", hex(&f.participation_id), f.round_id, hex(&sib.leaf_id));
					return Ok(false);
				};
				let live_forfeits: HashSet<[u8; 32]> = self.store.watcher_txs("forfeit", &sib.leaf_id).await?
					.into_iter()
					.filter(|w| w.state != crate::store::NurseryState::Lost)
					.map(|w| w.txid)
					.collect();
				for (txid, vout, seen_in) in self.store.sightings_with_source(&row.script_pubkey).await? {
					if seen_in == "mempool" {
						let t = txid_of(&txid);
						if self.finality.call(move |c| c.transaction(&t)).await.map_err(|e| WatcherError::Chain(e.to_string()))?.is_none() {
							continue;
						}
					}
					let op = OutPoint::new(txid_of(&txid), vout);
					if self.unspent(op).await?.is_none() {
						// Confirm the spend is a non-lost watcher forfeit of this
						// sibling AND its held forfeit output (vout 0) is still
						// unspent (not refunded back to the owner after
						// `refund_delay_units`). Already-claimed participations
						// returned `Ok(true)` above via `participation_claimed`.
						let forfeit_txid = self.store.outpoint_spender(&txid, vout).await?
							.filter(|spender| live_forfeits.contains(spender));
						let forfeit_still_held = match forfeit_txid {
							Some(ftx) => self.unspent(OutPoint::new(txid_of(&ftx), 0)).await?.is_some(),
							None => false,
						};
						if !forfeit_still_held {
							log::warn!("watcher: deferring forfeit of unreleased multi-input participation {} (round {}): \
								sibling coin {} was spent on-chain at {} and is not held in an unspent watcher forfeit",
								hex(&f.participation_id), f.round_id, hex(&sib.leaf_id), op);
							return Ok(false);
						}
					}
				}
			}
		}
		Ok(true)
	}

	/// The forfeit `f` of `coin`, rebuilt from what the server chose.
	fn forfeit(&self, coin: &ValidCoin, f: &ForfeitRow) -> Result<(Forfeit, Pair), WatcherError> {
		let refund = RelativeTime::from_units(f.forfeit.refund_delay_units).map_err(build("the refund delay"))?;
		let forfeit = Forfeit::new(coin.leaf, (coin.asset, coin.value), coin.id, f.forfeit.unlock_hash,
			AssetId::from_byte_array(f.forfeit.connector_asset), refund, f.forfeit.margin).map_err(build("the forfeit"))?;
		let pair = Pair {
			operator: Signature::from_slice(&f.forfeit.operator_sig).map_err(build("a signature"))?,
			owner: Signature::from_slice(&f.forfeit.owner_sig).map_err(build("a signature"))?,
		};
		forfeit.verify(&pair).map_err(build("the stored forfeit"))?;
		Ok((forfeit, pair))
	}

	/// Answers the leaf of the coin `leaf_id`, given up and on the chain
	/// unspent at `op`: its forfeit, or its checkpoint.
	async fn answer_leaf(&self, leaf_id: &[u8; 32], op: OutPoint) -> Result<(), WatcherError> {
		if self.answer_plan_coin(leaf_id, op).await? {
			return Ok(());
		}
		if let Some(f) = self.store.order_fill_of(leaf_id).await? {
			if f.signature.is_some() {
				return self.answer_fill(&f.transfer_id, true).await;
			}
		}
		let coin = self.coin(leaf_id).await?;
		if let Some(f) = self.live_forfeit(leaf_id).await? {
			if !self.forfeit_allowed(&f).await? {
				return Ok(());
			}
			let (forfeit, pair) = self.forfeit(&coin, &f)?;
			// A channel coin answered at whatever state output it reached: its
			// forfeit's pair spends any of them by the same collaborative leaf.
			let channel = match coin.leaf.channel_policy() {
				Some(p) => Some((p, self.channel_state_at(leaf_id, &p, op).await?)),
				None => None,
			};
			let (u, fee_coin, fee) = self.margin_or_coin(coin.asset, forfeit.margin, |fee| {
				let u = match &channel {
					Some((p, state)) => p.collab_tx(op, coin.asset, state, &[forfeit.output()], &pair, fee),
					None => forfeit.tx(op, &pair, fee),
				}.map_err(|e| e.to_string())?;
				let t = u.tx.clone();
				Ok((u, t))
			}).await?;
			let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
			self.publish_forfeit(Ready { tx: u.tx, wallet, fee }, f.round_id, leaf_id.to_vec(),
				format!("the forfeit of coin {} for round {}, on the chain at {}", hex(leaf_id), f.round_id, op)).await?;
			return Ok(());
		}
		if let Some(t) = self.store.spent_by_transfer(leaf_id).await? {
			let (inputs, _) = self.transfer_parts(&t).await?;
			let input = inputs.iter().find(|i| i.coin.id.0 == *leaf_id)
				.ok_or_else(|| WatcherError::Build(format!("transfer {} does not spend coin {}", hex(&t), hex(leaf_id))))?;
			let margin = coin.value - input.checkpoint_value;
			let (u, fee_coin, fee) = self.margin_or_coin(coin.asset, margin, |fee| {
				let u = input.checkpoint_tx(op, fee).map_err(|e| e.to_string())?;
				let t = u.tx.clone();
				Ok((u, t))
			}).await?;
			let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
			self.publish(Ready { tx: u.tx, wallet, fee }, "checkpoint", leaf_id.to_vec(),
				format!("the checkpoint of coin {}, paid on in transfer {}, its leaf on the chain at {}", hex(leaf_id), hex(&t), op)).await?;
			return Ok(());
		}
		// A spent channel coin with no plan, fill, live forfeit, or transfer
		// (e.g. held by a pending participation) must still have any stale
		// on-chain state answered with its latest co-signed state.
		self.answer_channel_state(leaf_id, op, None).await?;
		Ok(())
	}

	/// Answers the coin `leaf_id`, given up by a step of an offline-refresh
	/// plan and on the chain unspent at `op`, with the step's refund: the
	/// step's leaf brought on the chain first, one transaction a pass (its path
	/// unrolled by the operator's own authorisations, its entry opened with
	/// the plan's preimage), then both spent into the holder's `v(i)` and the
	/// operator's share. `false` when no step gave the coin up.
	async fn answer_plan_coin(&self, leaf_id: &[u8; 32], op: OutPoint) -> Result<bool, WatcherError> {
		let Some(r) = crate::plans::refund_for(&self.store, &self.params, leaf_id).await? else { return Ok(false) };
		let new_spk = r.refund.new.script_pubkey();
		let mut new_at = None;
		for (txid, vout) in self.store.sightings_of(new_spk.as_bytes()).await? {
			let at = OutPoint::new(txid_of(&txid), vout);
			if self.unspent(at).await?.is_some() {
				new_at = Some(at);
				break;
			}
		}
		let Some(new_at) = new_at else {
			let coin = self.plan_leaf_coin(&r.new_leaf, r.preimage).await?;
			let now = self.now().await?;
			self.bring_on_chain(&coin, now).await?;
			return Ok(true);
		};
		if self.spending(&op).await? || self.spending(&new_at).await? {
			return Ok(true);
		}
		let outs = r.refund.outputs();
		// A plan holds vtxo-1 coins alone (`Plans` refuses a vtxo-2 coin), so
		// neither pair names inputs.
		let s_old = self.signer.rebind(&r.refund.old.owner, &r.old_half, &r.refund.old.salt, crate::signer::After::of(&r.refund.old), r.refund.asset,
			r.refund.old_value, &outs, None).await?;
		let s_new = self.signer.rebind(&r.refund.new.owner, &r.new_half, &r.refund.new.salt, crate::signer::After::of(&r.refund.new), r.refund.asset,
			r.refund.new_value, &outs, None).await?;
		let old_pair = Pair { operator: s_old, owner: r.old_half };
		let new_pair = Pair { operator: s_new, owner: r.new_half };
		r.refund.old.verify(r.refund.asset, r.refund.old_value, &outs, &old_pair).map_err(build("the refund's first pair"))?;
		r.refund.new.verify(r.refund.asset, r.refund.new_value, &outs, &new_pair).map_err(build("the refund's second pair"))?;
		let margin = (r.refund.old_value + r.refund.new_value).saturating_sub(outs.iter().map(|o| o.value).sum::<u64>());
		let (u, fee_coin, fee) = self.margin_or_coin(r.refund.asset, margin, |fee| {
			let u = r.refund.tx(op, new_at, &old_pair, &new_pair, fee).map_err(|e| e.to_string())?;
			let t = u.tx.clone();
			Ok((u, t))
		}).await?;
		let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
		self.publish(Ready { tx: u.tx, wallet, fee }, "refund", leaf_id.to_vec(),
			format!("the refund of step {} of plan {}: coin {}, on the chain at {}, and the step's leaf at {}, the holder paid {}",
				r.idx, hex(&r.plan), hex(leaf_id), op, new_at, r.refund.new_value)).await?;
		Ok(true)
	}

	/// The leaf a step of a plan made, as a coin the watcher can bring on the
	/// chain: its record in the tree, validated against its round as of any
	/// time, the step's preimage, and the operator's own unroll authorisation
	/// for every node above it (the operator is member 0 of every node).
	async fn plan_leaf_coin(&self, leaf: &[u8; 32], preimage: [u8; 32]) -> Result<ValidCoin, WatcherError> {
		let b = self.store.batch_leaf(leaf).await?.ok_or_else(|| WatcherError::Build(format!("leaf {} is in no batch", hex(leaf))))?;
		let round = self.store.round(b.round_id).await?.ok_or_else(|| WatcherError::Build(format!("round {} is not recorded", b.round_id)))?;
		let round_tx: Transaction = deserialize(&round.tx).map_err(build("the round"))?;
		if b.kind == arca_covenant::BatchKind::Accumulator {
			// The operator's own exit authorisation: the operator's path out
			// of an accumulator batch.
			let record = arca_covenant::AccumulatorRecord::from_bytes(&b.record).map_err(build("the leaf's record"))?;
			let any_time = MedianTime::from_consensus(500_000_000).map_err(build("a time"))?;
			let policy = WalletPolicy { horizon: 0, ..self.params.taken_policy(any_time) };
			let valid = record.validate_round(&round_tx, &policy).map_err(build("the leaf's record"))?;
			let now = self.now().await?;
			let t = MedianTime::from_consensus(now.to_consensus_u32().saturating_sub(1)).map_err(build("a time"))?;
			let signature = self.signer.accumulator_exit(&valid.policy.root, &valid.exit.record.record(valid.exit.slot), t).await?;
			if !verify_digest(&signature, &valid.exit_digest(t), &self.params.operator) {
				return Err(WatcherError::Build("the signer signed another exit authorisation than the server built".into()));
			}
			return Ok(ValidCoin {
				id: valid.leaf_id, leaf: record.leaf(), asset: record.asset, value: record.value,
				sweep: record.schedule.sweep_path(true, record.burn), expiry: record.schedule.expiries()[0], hops: 0,
				origin: ValidOrigin::Accumulator { valid, preimage, auth: ExitAuth { by_operator: true, time: t, signature } },
			});
		}
		let record = arca_covenant::LeafRecord::from_bytes(&b.record).map_err(build("the leaf's record"))?;
		let any_time = MedianTime::from_consensus(500_000_000).map_err(build("a time"))?;
		let policy = WalletPolicy { horizon: 0, ..self.params.taken_policy(any_time) };
		let valid = record.validate_round(&round_tx, &policy).map_err(build("the leaf's record"))?;
		let tree = self.tree(&round, b.vout).await?;
		let now = self.now().await?;
		let t = MedianTime::from_consensus(now.to_consensus_u32().saturating_sub(1)).map_err(build("a time"))?;
		let mut auths = Vec::with_capacity(valid.branch.nodes.len());
		for ((node, _), bn) in tree.path(b.idx as usize).iter().zip(&valid.branch.nodes) {
			let signature = self.signer.unroll(&bn.children_hash(), t).await?;
			if !verify_digest(&signature, &bn.unroll_authorisation(t).digest, &self.params.operator) {
				return Err(WatcherError::Build("the signer signed another unroll authorisation than the server built".into()));
			}
			auths.push(arca_covenant::UnrollAuth { signature, time: t, key: self.params.operator, proof: node.members().proof(0) });
		}
		Ok(ValidCoin {
			id: valid.leaf_id, leaf: record.leaf(), asset: record.asset, value: record.value, sweep: record.schedule.sweep_path(true, record.burn),
			expiry: record.schedule.expiries().first().copied().unwrap_or(arca_covenant::transfer::NEVER), hops: 0,
			origin: ValidOrigin::Leaf { valid, preimage, auths },
		})
	}

	/// Takes the next step that brings a leaf of an accumulator batch onto
	/// the chain: its entry's unlock with the preimage, once an exit has paid
	/// the entry; otherwise the exit of its slot from where the batch is now
	/// (followed through every exit and release), by `auth`, its owner's
	/// authorisation, when it is usable now, else by the operator's own, an
	/// hour old (the operator is a member of every slot's exit, which pays
	/// only the slot's own entry).
	async fn bring_accumulator_leaf(&self, coin: &ValidCoin, valid: &arca_covenant::ValidAccumulatorLeaf, preimage: &[u8; 32],
		auth: Option<&ExitAuth>, now: MedianTime) -> Result<(), WatcherError>
	{
		for (txid, vout) in self.store.sightings_of(valid.leaf.script_pubkey().as_bytes()).await? {
			if self.unspent(OutPoint::new(txid_of(&txid), vout)).await?.is_some() {
				return Ok(());
			}
		}
		let round = self.store.round_by_txid(&valid.round_txid.to_byte_array()).await?
			.ok_or_else(|| WatcherError::Build("a leaf of a round the server did not build".into()))?;
		let entry = valid.entry_output();
		for s in self.store.tree_sightings(round.round_id, valid.batch_vout).await? {
			if s.script_pubkey != entry.script_pubkey.as_bytes() {
				continue;
			}
			let op = OutPoint::new(txid_of(&s.txid), s.vout);
			if self.unspent(op).await?.is_none() {
				continue;
			}
			if self.spending(&op).await? {
				return Ok(());
			}
			let (u, fee_coin, fee) = self.margin_or_coin(entry.asset, valid.entry_value - valid.entry.value, |fee| {
				let u = valid.entry_tx(op, preimage, fee).map_err(|e| e.to_string())?;
				let t = u.tx.clone();
				Ok((u, t))
			}).await?;
			let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
			self.publish(Ready { tx: u.tx, wallet, fee }, "entry", coin.id.0.to_vec(),
				format!("the entry of coin {} unlocked into its leaf", coin.id)).await?;
			return Ok(());
		}
		let auth = match auth.filter(|a| a.time.to_consensus_u32() <= now.to_consensus_u32()) {
			Some(a) => *a,
			None => {
				let t = MedianTime::from_consensus(now.to_consensus_u32().saturating_sub(3_600).max(arca_covenant::time::LOCKTIME_THRESHOLD))
					.map_err(build("a time"))?;
				let record = valid.exit.record.record(valid.exit.slot);
				let signature = self.signer.accumulator_exit(&valid.policy.root, &record, t).await?;
				if !verify_digest(&signature, &valid.exit_digest(t), &self.params.operator) {
					return Err(WatcherError::Build("the signer signed another exit authorisation than the server asked for".into()));
				}
				ExitAuth { by_operator: true, time: t, signature }
			},
		};
		let auth = &auth;
		let acc = self.accumulator(&round, valid.batch_vout).await?;
		let Some((at, state, held)) = self.accumulator_now(&round, valid.batch_vout, &acc).await? else {
			return Err(WatcherError::Build(format!("the accumulator batch of coin {} has no output left", coin.id)));
		};
		if state.bitmap.is_left(valid.exit.slot) || self.spending(&at).await? || self.unspent(at).await?.is_none() {
			return Ok(());
		}
		let (u, fee_coin, fee) = self.margin_or_coin(entry.asset, valid.exit.record.reserve, |fee| {
			let u = valid.exit_tx(&state, at, held, auth, fee).map_err(|e| e.to_string())?;
			let t = u.tx.clone();
			Ok((u, t))
		}).await?;
		let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
		self.publish(Ready { tx: u.tx, wallet, fee }, "unroll", state.root.to_vec(),
			format!("slot {} of coin {} out of its accumulator batch, by {}'s authorisation", valid.exit.slot, coin.id,
				if auth.by_operator { "the operator" } else { "its owner" })).await?;
		Ok(())
	}

	/// The inputs and committed outputs of the transfer `transfer_id`, from
	/// the record of a coin it made.
	async fn transfer_parts(&self, transfer_id: &[u8; 32]) -> Result<(Vec<arca_covenant::ValidInput>, Vec<ExplicitOutput>), WatcherError> {
		match self.transfer_coin(transfer_id).await?.origin {
			ValidOrigin::Transfer { inputs, outputs, .. } | ValidOrigin::Fill { inputs, outputs, .. } => Ok((inputs, outputs)),
			_ => Err(WatcherError::Build(format!("transfer {} made no coin of a transfer", hex(transfer_id)))),
		}
	}

	/// The first coin the transfer `transfer_id` made, resolved.
	async fn transfer_coin(&self, transfer_id: &[u8; 32]) -> Result<ValidCoin, WatcherError> {
		let t = self.store.transfer(transfer_id).await?.ok_or_else(|| WatcherError::Build(format!("transfer {} is not known", hex(transfer_id))))?;
		let first = t.outputs.first().ok_or_else(|| WatcherError::Build("a transfer with no outputs".into()))?;
		self.coin(&first.0).await
	}

	/// The first coin the fill `transfer_id` of a resting order made,
	/// resolved: its origin holds the order coin, the taker's inputs and the
	/// fill's outputs.
	async fn fill_coin(&self, transfer_id: &[u8; 32]) -> Result<ValidCoin, WatcherError> {
		let t = self.store.transfer(transfer_id).await?.ok_or_else(|| WatcherError::Build(format!("fill {} is not known", hex(transfer_id))))?;
		let first = t.outputs.first().ok_or_else(|| WatcherError::Build("a fill with no outputs".into()))?;
		let coin = self.coin(&first.0).await?;
		if !matches!(coin.origin, ValidOrigin::Fill { .. }) {
			return Err(WatcherError::Build(format!("coin {} is not an output of a fill", hex(&first.0))));
		}
		Ok(coin)
	}

	/// The first output paying `script` the chain holds unspent.
	async fn unspent_at(&self, script: &Script) -> Result<Option<OutPoint>, WatcherError> {
		for (txid, vout) in self.store.sightings_of(script.as_bytes()).await? {
			let op = OutPoint::new(txid_of(&txid), vout);
			if self.unspent(op).await?.is_some() {
				return Ok(Some(op));
			}
		}
		Ok(None)
	}

	/// Answers a resting order's coin that a fill the operator co-signed
	/// spent, on the chain: the fill is published once the order's coin and
	/// every taker's checkpoint are on the chain unspent, so the coin is
	/// spent by its fill path before its landing delay runs out and its maker
	/// cannot land it. Until then each taker coin is brought on (one step a
	/// pass; once its leaf is there, the answers to stale exits publish its
	/// checkpoint). `bring` is false when the answer is to a taker's
	/// checkpoint: the order's coin is then the maker's to bring, as each
	/// input of a transfer is its own holder's.
	async fn answer_fill(&self, transfer_id: &[u8; 32], bring: bool) -> Result<(), WatcherError> {
		let coin = self.fill_coin(transfer_id).await?;
		let ValidOrigin::Fill { order, inputs, outputs, .. } = &coin.origin else { unreachable!("a fill's coin") };
		let order_at = self.unspent_at(&order.leaf.script_pubkey()).await?;
		if let Some(o) = order_at {
			if self.spending(&o).await? {
				return Ok(());
			}
		}
		let now = self.now().await?;
		let mut at = vec![];
		let mut missing = vec![];
		let mut exit_open = false;
		for i in inputs {
			match self.unspent_at(&i.checkpoint_output().script_pubkey).await? {
				Some(op) if !self.spending(&op).await? => {
					exit_open |= i.checkpoint.exit.is_some();
					at.push(op);
				},
				Some(_) => return Ok(()),
				None => missing.push(i),
			}
		}
		// A taker's checkpoint with its owner's exit on the chain gives the
		// taker's coin back once its delay has run: the fill is then the
		// operator's to complete, every other taker coin brought on as for
		// a stale exit of the order's coin.
		if bring || exit_open {
			for i in &missing {
				if self.unspent_at(&i.coin.leaf.script_pubkey()).await?.is_none() {
					Box::pin(self.bring_on_chain(&i.coin, now)).await?;
				}
			}
		}
		let Some(order_at) = order_at else {
			if exit_open {
				Box::pin(self.bring_on_chain(order, now)).await?;
			}
			return Ok(());
		};
		if !missing.is_empty() {
			return Ok(());
		}
		// What the inputs hold beyond the outputs, per asset: the fill's
		// margin is in the asset the order is paid in.
		let mut margins: BTreeMap<AssetId, u64> = BTreeMap::new();
		*margins.entry(order.asset).or_default() += order.value;
		for i in inputs {
			*margins.entry(i.coin.asset).or_default() += i.checkpoint_value;
		}
		for o in outputs {
			let m = margins.entry(o.asset).or_default();
			*m = m.saturating_sub(o.value);
		}
		margins.retain(|_, v| *v > 0);
		let (asset, margin) = match margins.iter().next() {
			Some((a, m)) if margins.len() == 1 => (*a, *m),
			_ => (outputs[0].asset, 0),
		};
		let (u, fee_coin, fee) = self.margin_or_coin(asset, margin, |fee| {
			let u = coin.fill_tx(order_at, &at, fee).map_err(|e| e.to_string())?;
			let tx = u.tx.clone();
			Ok((u, tx))
		}).await?;
		let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
		self.publish(Ready { tx: u.tx, wallet, fee }, "fill", transfer_id.to_vec(),
			format!("the fill {} of resting order coin {}, on the chain at {}, every checkpoint on the chain", hex(transfer_id),
				order.id, order_at)).await?;
		Ok(())
	}

	/// Publishes the reassignment for non-fill transfer `t`, once every
	/// checkpoint it spends is on the chain unspent, caching `t` in
	/// `waiting_reassignments` when every missing input checkpoint is unsighted.
	///
	/// A checkpoint with its owner's exit ([`arca_covenant::checkpoint`])
	/// gives its coin back to its owner once its exit delay has run, so one
	/// on the chain is answered as a stale exit is: every other input is
	/// brought on (one step a pass; once its leaf is there, its checkpoint
	/// follows as the answer to its stale exit), and the reassignment goes
	/// out once all are there, inside the delay. Unanswered, the owner's exit
	/// would void every coin the reassignment made, those the operator holds
	/// (a forfeit, a payment to it) among them.
	async fn publish_reassignment_transfer(&self, t: [u8; 32]) -> Result<(), WatcherError> {
		let gen_before = self.finality.disconnect_gen();
		let made = self.transfer_coin(&t).await?;
		let (inputs, outputs) = match &made.origin {
			ValidOrigin::Transfer { inputs, outputs, .. } | ValidOrigin::Fill { inputs, outputs, .. } => (inputs, outputs),
			_ => return Err(WatcherError::Build(format!("transfer {} made no coin of a transfer", hex(&t)))),
		};
		let mut at = vec![];
		let mut missing = vec![];
		let mut missing_watch: HashMap<Vec<u8>, u64> = HashMap::new();
		let mut missing_spent_ops: Vec<OutPoint> = vec![];
		let mut missing_seen_ops: HashSet<OutPoint> = HashSet::new();
		let mut can_cache = true;
		let mut exit_open = false;
		for i in inputs {
			let script = i.checkpoint_output().script_pubkey;
			let sightings = self.store.sightings_of(script.as_bytes()).await?;
			let mut found = None;
			for &(txid, vout) in &sightings {
				let op = OutPoint::new(txid_of(&txid), vout);
				if self.unspent(op).await?.is_some() {
					found = Some(op);
				}
			}
			match found {
				Some(op) if !self.spending(&op).await? => {
					exit_open |= i.checkpoint.exit.is_some();
					at.push(op);
				},
				Some(_) => return Ok(()),
				None => {
					if can_cache {
						let key = script.as_bytes().to_vec();
						let cnt = sightings.len() as u64;
						match missing_watch.get(&key) {
							Some(&prev) if prev != cnt => can_cache = false,
							Some(_) => {},
							None if missing_watch.len() >= MAX_EXHAUSTED_WATCH_SCRIPTS => can_cache = false,
							None => {
								missing_watch.insert(key, cnt);
							},
						}
						if can_cache {
							for (txid, vout) in sightings {
								let op = OutPoint::new(txid_of(&txid), vout);
								if !missing_seen_ops.contains(&op) {
									if missing_spent_ops.len() >= MAX_EXHAUSTED_OPS {
										can_cache = false;
										break;
									}
									missing_seen_ops.insert(op);
									missing_spent_ops.push(op);
								}
							}
						}
					}
					missing.push(i);
				},
			}
		}
		if !missing.is_empty() {
			if exit_open {
				// Bring only the missing inputs on the chain: inputs already in
				// `at` have unspent checkpoints on the chain.
				let now = self.now().await?;
				let acted_before = self.acted.load(std::sync::atomic::Ordering::SeqCst);
				for i in &missing {
					Box::pin(self.bring_transfer_input(i, now)).await?;
				}
				if self.acted.load(std::sync::atomic::Ordering::SeqCst) == acted_before
					&& can_cache
					&& !missing_watch.is_empty()
					&& self.finality.disconnect_gen() == gen_before
				{
					self.maybe_cache_exhausted_reassignment(
						t,
						&missing,
						missing_watch,
						missing_spent_ops,
						missing_seen_ops,
						gen_before,
					).await;
				}
			} else if can_cache && !missing_watch.is_empty() && self.finality.disconnect_gen() == gen_before {
				let watch_list: Vec<(Vec<u8>, u64)> = missing_watch.into_iter().collect();
				if missing_spent_ops.is_empty() {
					let mut cache = self.waiting_reassignments.lock().unwrap_or_else(|e| e.into_inner());
					cache.insert(gen_before, Instant::now(), t, watch_list);
				} else {
					self.certify_and_cache_waiting_reassignment(
						t,
						watch_list,
						missing_spent_ops,
						vec![],
						gen_before,
					).await;
				}
			}
			return Ok(());
		}
		// The margins of every input, per asset: one pays the fee, or a
		// wallet coin pays and they go to its change.
		let mut margins: BTreeMap<AssetId, u64> = BTreeMap::new();
		for i in inputs {
			*margins.entry(i.coin.asset).or_default() += i.checkpoint_value;
		}
		for o in outputs {
			let m = margins.entry(o.asset).or_default();
			*m = m.saturating_sub(o.value);
		}
		margins.retain(|_, v| *v > 0);
		let (asset, margin) = match margins.iter().next() {
			Some((a, m)) if margins.len() == 1 => (*a, *m),
			_ => (outputs[0].asset, 0),
		};
		let (u, fee_coin, fee) = self.margin_or_coin(asset, margin, |fee| {
			let u = arca_covenant::transfer::reassignment_tx(inputs, outputs, &at, fee).map_err(|e| e.to_string())?;
			let tx = u.tx.clone();
			Ok((u, tx))
		}).await?;
		let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
		self.publish(Ready { tx: u.tx, wallet, fee }, "reassignment", t.to_vec(),
			format!("the reassignment of transfer {}, every checkpoint on the chain", hex(&t))).await?;
		Ok(())
	}

	/// Best-effort certification that an `exit_open` reassignment whose
	/// missing-input bring-on-chain pass published nothing has every ancestor
	/// output along its missing inputs' lineages confirmed spent (or
	/// confirmed exited in an accumulator bitmap) at the store's synced tip,
	/// allowing [`WaitingReassignments`] to skip redundant lineage re-walks until
	/// any watched script's sighting count changes across `script_sighting` or
	/// `tree_sighting`, `disconnect_gen` advances, or the staggered TTL elapses.
	async fn maybe_cache_exhausted_reassignment(
		&self,
		transfer_id: [u8; 32],
		missing: &[&arca_covenant::ValidInput],
		mut watch_counts: HashMap<Vec<u8>, u64>,
		mut candidate_ops: Vec<OutPoint>,
		mut seen_ops: HashSet<OutPoint>,
		gen_before: u64,
	) {
		let mut confirmed_only_txids = Vec::new();
		let mut visited_coins = HashSet::new();
		for i in missing {
			let exhausted = match self.collect_exhausted_lineage(
				&i.coin,
				1,
				&mut visited_coins,
				&mut watch_counts,
				&mut candidate_ops,
				&mut seen_ops,
				&mut confirmed_only_txids,
			).await {
				Ok(ok) => ok,
				Err(e) => {
					log::debug!("watcher: skipping exhausted-reassignment cache for {}: {}", hex(&transfer_id), e);
					return;
				},
			};
			if !exhausted {
				return;
			}
		}
		let watch_list: Vec<(Vec<u8>, u64)> = watch_counts.into_iter().collect();
		self.certify_and_cache_waiting_reassignment(
			transfer_id,
			watch_list,
			candidate_ops,
			confirmed_only_txids,
			gen_before,
		).await;
	}

	async fn certify_and_cache_waiting_reassignment(
		&self,
		transfer_id: [u8; 32],
		watch_list: Vec<(Vec<u8>, u64)>,
		candidate_ops: Vec<OutPoint>,
		confirmed_only_txids: Vec<Txid>,
		gen_before: u64,
	) {
		if (candidate_ops.is_empty() && confirmed_only_txids.is_empty())
			|| candidate_ops.len() > MAX_EXHAUSTED_OPS
			|| confirmed_only_txids.len() > MAX_EXHAUSTED_OPS
			|| watch_list.is_empty()
			|| watch_list.len() > MAX_EXHAUSTED_WATCH_SCRIPTS
		{
			return;
		}
		let tip_hash = match self.finality.synced_tip_and_disconnect_gen().await {
			Ok((Some(tip), tip_gen)) if tip_gen == gen_before => tip,
			_ => return,
		};
		// Require every candidate outpoint to be confirmed in a block and
		// confirmed spent on chain (and every confirmed-only txid to be
		// confirmed in a block) at the exact synced Postgres `tip_hash`,
		// pinning `c.tip() == tip_hash` before and after every RPC chunk.
		let mut unique_txids: Vec<Txid> = Vec::new();
		let mut seen_txids: HashSet<[u8; 32]> = HashSet::new();
		for op in &candidate_ops {
			if seen_txids.insert(op.txid.to_byte_array()) {
				unique_txids.push(op.txid);
			}
		}
		for &txid in &confirmed_only_txids {
			if seen_txids.insert(txid.to_byte_array()) {
				unique_txids.push(txid);
			}
		}
		let ops_for_rpc = candidate_ops;
		let all_confirmed = match self.finality.call(move |c| -> Result<bool, ChainError> {
			if c.tip()? != tip_hash {
				return Ok(false);
			}
			for tx_chunk in unique_txids.chunks(SIGHTING_BATCH) {
				let flags = c.confirmed_txs(tx_chunk)?;
				if flags.len() != tx_chunk.len() || !flags.iter().all(|&ok| ok) || c.tip()? != tip_hash {
					return Ok(false);
				}
			}
			for op_chunk in ops_for_rpc.chunks(SIGHTING_BATCH) {
				let statuses = c.unspent_batch(op_chunk, false)?;
				if statuses.len() != op_chunk.len() || !statuses.iter().all(Option::is_none) || c.tip()? != tip_hash {
					return Ok(false);
				}
			}
			Ok(true)
		}).await {
			Ok(true) => true,
			Ok(false) => false,
			Err(e) => {
				log::debug!("watcher: skipping exhausted-reassignment cache for {}: {}", hex(&transfer_id), e);
				return;
			},
		};
		if !all_confirmed {
			return;
		}
		let watch_keys: Vec<Vec<u8>> = watch_list.iter().map(|(s, _)| s.clone()).collect();
		let live_counts = match self.store.sighting_counts(&watch_keys).await {
			Ok(c) => c,
			Err(_) => return,
		};
		if !watch_list.iter().all(|(s, expected)| live_counts.get(s).copied().unwrap_or(0) == *expected) {
			return;
		}
		match self.finality.synced_tip_and_disconnect_gen().await {
			Ok((Some(tip_after), gen_after)) if tip_after == tip_hash && gen_after == gen_before => {},
			_ => return,
		}
		let mut cache = self.waiting_reassignments.lock().unwrap_or_else(|e| e.into_inner());
		cache.insert(gen_before, Instant::now(), transfer_id, watch_list);
	}

	/// Walks `coin`'s bring-on-chain lineage, collecting every sighted ancestor
	/// outpoint (plus batch roots and board outpoints) into `candidate_ops`,
	/// confirmed accumulator exit transactions into `confirmed_only_txids`, and
	/// every script along the lineage with its observed sighting count into
	/// `watch_counts`. Returns `Ok(false)` conservatively on any unsupported
	/// origin, depth/coin/op/script bound breach, missing round row, or count
	/// discrepancy.
	async fn collect_exhausted_lineage(
		&self,
		coin: &ValidCoin,
		depth: usize,
		visited_coins: &mut HashSet<[u8; 32]>,
		watch_counts: &mut HashMap<Vec<u8>, u64>,
		candidate_ops: &mut Vec<OutPoint>,
		seen_ops: &mut HashSet<OutPoint>,
		confirmed_only_txids: &mut Vec<Txid>,
	) -> Result<bool, WatcherError> {
		if depth > MAX_EXHAUSTED_LINEAGE_DEPTH
			|| visited_coins.len() >= MAX_EXHAUSTED_COINS
			|| candidate_ops.len() >= MAX_EXHAUSTED_OPS
			|| confirmed_only_txids.len() >= MAX_EXHAUSTED_OPS
			|| watch_counts.len() > MAX_EXHAUSTED_WATCH_SCRIPTS
		{
			return Ok(false);
		}
		if !visited_coins.insert(coin.id.0) {
			return Ok(true);
		}
		let record_watch = |spk: &[u8], count: u64, map: &mut HashMap<Vec<u8>, u64>| -> bool {
			match map.get(spk) {
				Some(&prev) => prev == count,
				None => {
					if map.len() >= MAX_EXHAUSTED_WATCH_SCRIPTS {
						return false;
					}
					map.insert(spk.to_vec(), count);
					true
				},
			}
		};
		let push_op = |op: OutPoint, ops: &mut Vec<OutPoint>, seen: &mut HashSet<OutPoint>| -> bool {
			if !seen.contains(&op) {
				if ops.len() >= MAX_EXHAUSTED_OPS {
					return false;
				}
				seen.insert(op);
				ops.push(op);
			}
			true
		};
		match &coin.origin {
			ValidOrigin::Board { .. } => {
				let Some((_, at)) = coin.board() else {
					return Ok(false);
				};
				Ok(push_op(at, candidate_ops, seen_ops))
			},
			ValidOrigin::Leaf { valid, .. } => {
				let branch = &valid.branch;
				let leaf_spk = branch.leaf.script_pubkey();
				let leaf_sightings = self.store.sightings_of(leaf_spk.as_bytes()).await?;
				if !record_watch(leaf_spk.as_bytes(), leaf_sightings.len() as u64, watch_counts) {
					return Ok(false);
				}
				for (txid, vout) in leaf_sightings {
					if !push_op(OutPoint::new(txid_of(&txid), vout), candidate_ops, seen_ops) {
						return Ok(false);
					}
				}
				let Some(round) = self.store.round_by_txid(&valid.round_txid.to_byte_array()).await? else {
					return Ok(false);
				};
				let seen = self.store.tree_sightings(round.round_id, valid.batch_vout).await?;
				// Always verify the batch root outpoint independently of `branch.nodes`.
				if !push_op(OutPoint::new(valid.round_txid, valid.batch_vout), candidate_ops, seen_ops) {
					return Ok(false);
				}
				let entry_spk = branch.entry_output().script_pubkey;
				let mut entry_count = 0u64;
				for s in &seen {
					if s.script_pubkey == entry_spk.as_bytes() {
						entry_count += 1;
						if !push_op(OutPoint::new(txid_of(&s.txid), s.vout), candidate_ops, seen_ops) {
							return Ok(false);
						}
					}
				}
				if !record_watch(entry_spk.as_bytes(), entry_count, watch_counts) {
					return Ok(false);
				}
				for node in &branch.nodes {
					let node_spk = node.output().script_pubkey;
					let mut node_count = 0u64;
					for s in &seen {
						if s.script_pubkey == node_spk.as_bytes() {
							node_count += 1;
							if !push_op(OutPoint::new(txid_of(&s.txid), s.vout), candidate_ops, seen_ops) {
								return Ok(false);
							}
						}
					}
					if !record_watch(node_spk.as_bytes(), node_count, watch_counts) {
						return Ok(false);
					}
				}
				Ok(true)
			},
			ValidOrigin::Accumulator { valid, .. } => {
				let leaf_spk = valid.leaf.script_pubkey();
				let leaf_sightings = self.store.sightings_of(leaf_spk.as_bytes()).await?;
				if !record_watch(leaf_spk.as_bytes(), leaf_sightings.len() as u64, watch_counts) {
					return Ok(false);
				}
				for (txid, vout) in leaf_sightings {
					if !push_op(OutPoint::new(txid_of(&txid), vout), candidate_ops, seen_ops) {
						return Ok(false);
					}
				}
				let Some(round) = self.store.round_by_txid(&valid.round_txid.to_byte_array()).await? else {
					return Ok(false);
				};
				let seen = self.store.tree_sightings(round.round_id, valid.batch_vout).await?;
				let entry_spk = valid.entry_output().script_pubkey;
				let mut entry_count = 0u64;
				for s in &seen {
					if s.script_pubkey == entry_spk.as_bytes() {
						entry_count += 1;
						if !push_op(OutPoint::new(txid_of(&s.txid), s.vout), candidate_ops, seen_ops) {
							return Ok(false);
						}
					}
				}
				if !record_watch(entry_spk.as_bytes(), entry_count, watch_counts) {
					return Ok(false);
				}
				let acc = self.accumulator(&round, valid.batch_vout).await?;
				let Some((at, state, _)) = self.accumulator_now(&round, valid.batch_vout, &acc).await? else {
					return Ok(false);
				};
				if !state.bitmap.is_left(valid.exit.slot) {
					return Ok(false);
				}
				if confirmed_only_txids.len() >= MAX_EXHAUSTED_OPS {
					return Ok(false);
				}
				confirmed_only_txids.push(at.txid);
				Ok(true)
			},
			ValidOrigin::Transfer { inputs, .. } => {
				if depth > 0 {
					let leaf_spk = coin.leaf.script_pubkey();
					let leaf_sightings = self.store.sightings_of(leaf_spk.as_bytes()).await?;
					if !record_watch(leaf_spk.as_bytes(), leaf_sightings.len() as u64, watch_counts) {
						return Ok(false);
					}
					for (txid, vout) in leaf_sightings {
						if !push_op(OutPoint::new(txid_of(&txid), vout), candidate_ops, seen_ops) {
							return Ok(false);
						}
					}
					for i in inputs {
						let cp_spk = i.checkpoint_output().script_pubkey;
						let cp_sightings = self.store.sightings_of(cp_spk.as_bytes()).await?;
						if !record_watch(cp_spk.as_bytes(), cp_sightings.len() as u64, watch_counts) {
							return Ok(false);
						}
						for (txid, vout) in cp_sightings {
							if !push_op(OutPoint::new(txid_of(&txid), vout), candidate_ops, seen_ops) {
								return Ok(false);
							}
						}
					}
				}
				for i in inputs {
					if !Box::pin(self.collect_exhausted_lineage(
						&i.coin,
						depth + 1,
						visited_coins,
						watch_counts,
						candidate_ops,
						seen_ops,
						confirmed_only_txids,
					)).await? {
						return Ok(false);
					}
				}
				Ok(true)
			},
			ValidOrigin::Fill { .. } => Ok(false),
		}
	}

	// -----------------------------------------------------------------------
	// 2. Boards given up in a round
	// -----------------------------------------------------------------------

	/// The vbytes of the watcher's own transactions the nursery holds that
	/// no block holds yet.
	async fn waiting_vbytes(&self) -> Result<u64, WatcherError> {
		let mut v = 0;
		for tx in self.store.watcher_unconfirmed().await? {
			let t: Transaction = deserialize(&tx).map_err(build("a watcher transaction"))?;
			v += t.vsize() as u64;
		}
		Ok(v)
	}

	/// Whether a forfeit published now, with `waiting` vbytes of the
	/// watcher's ahead of it, is claimed before its refund opens: it
	/// confirms once those are in blocks, and its claim a block or two
	/// after, each block about `block_interval` apart, while its refund
	/// opens `refund_delay` after the block that holds it.
	fn claimed_in_time(&self, waiting: u64, refund_delay_units: u16) -> bool {
		let share = self.config.block_share_vbytes.max(1);
		let blocks = waiting.div_ceil(share) + 2;
		let needed = blocks.saturating_mul(self.config.block_interval.as_secs());
		needed < u64::from(refund_delay_units) * 512
	}

	/// Publishes the forfeit of every credited board given up in a round
	/// that is final, from the board output, no faster than the forfeits can
	/// be claimed: see the [module documentation](self).
	async fn recover_boards(&self, _now: MedianTime) -> Result<(), WatcherError> {
		let board_ids = self.store.boards_to_recover().await?;
		// Read once, when a board first needs each: most passes have none that
		// does, and the fee pools are a read of every unspent wallet coin.
		let mut waiting: Option<u64> = None;
		let mut pools: Option<BTreeMap<AssetId, (u64, u64)>> = None;
		let mut held_back = 0usize;
		let mut held_for_fees = 0usize;
		let mut atoms: HashSet<i64> = HashSet::new();
		for chunk in board_ids.chunks(SIGHTING_BATCH) {
			let gen_before = self.finality.disconnect_gen();
			let boards_map = self.store.boards_by_ids(chunk).await?;
			let credited: Vec<crate::store::BoardRow> = chunk.iter()
				.filter_map(|id| boards_map.get(id))
				.filter(|b| b.state == BoardState::Credited)
				.cloned()
				.collect();
			if credited.is_empty() {
				continue;
			}
			let credited_ids: Vec<[u8; 32]> = credited.iter().map(|b| b.leaf_id).collect();
			let leaves_map = self.store.leaves_by_ids(&credited_ids).await?;
			let spent_boards: Vec<crate::store::BoardRow> = credited.into_iter()
				.filter(|b| leaves_map.get(&b.leaf_id).is_some_and(|l| l.state == LeafState::Spent))
				.collect();
			if spent_boards.is_empty() {
				continue;
			}
			let spent_ids: Vec<[u8; 32]> = spent_boards.iter().map(|b| b.leaf_id).collect();
			let forfeit_states = self.store.live_forfeit_round_states(&spent_ids).await?;
			let ready_boards: Vec<crate::store::BoardRow> = spent_boards.into_iter()
				.filter(|b| forfeit_states.get(&b.leaf_id) == Some(&(RoundState::Final, true)))
				.collect();
			if ready_boards.is_empty() {
				continue;
			}
			let raw_ops: Vec<([u8; 32], u32)> = ready_boards.iter().map(|b| (b.txid, b.vout)).collect();
			let spending_ops = self.store.watcher_spends_batch(&raw_ops).await?;
			let check_boards: Vec<&crate::store::BoardRow> = ready_boards.iter()
				.filter(|b| !spending_ops.contains(&(b.txid, b.vout)))
				.collect();
			let mut unspent_by_leaf: HashMap<[u8; 32], Option<u64>> = HashMap::with_capacity(check_boards.len());
			if !check_boards.is_empty() {
				let rpc_ops: Vec<OutPoint> = check_boards.iter()
					.map(|b| OutPoint::new(txid_of(&b.txid), b.vout))
					.collect();
				let batch_res = self.finality.call(move |c| c.unspent_batch(&rpc_ops, true)).await;
				let unspent_statuses: Vec<Option<u64>> = match batch_res {
					Ok(v) if v.len() == check_boards.len() => v,
					Ok(v) => {
						log::warn!(
							"watcher: recover_boards unspent_batch returned {} entries for {} outpoints; falling back to per-item checks",
							v.len(), check_boards.len(),
						);
						let mut per_item = Vec::with_capacity(check_boards.len());
						for b in &check_boards {
							per_item.push(self.unspent(OutPoint::new(txid_of(&b.txid), b.vout)).await?);
						}
						per_item
					},
					Err(e) => {
						log::warn!("watcher: recover_boards unspent_batch failed ({}); falling back to per-item checks", e);
						let mut per_item = Vec::with_capacity(check_boards.len());
						for b in &check_boards {
							per_item.push(self.unspent(OutPoint::new(txid_of(&b.txid), b.vout)).await?);
						}
						per_item
					},
				};
				for (b, status) in check_boards.into_iter().zip(unspent_statuses) {
					unspent_by_leaf.insert(b.leaf_id, status);
				}
			}
			for b_pref in ready_boards {
				let snap_valid = self.finality.disconnect_gen() == gen_before;
				if snap_valid
					&& (spending_ops.contains(&(b_pref.txid, b_pref.vout))
						|| unspent_by_leaf.get(&b_pref.leaf_id).copied().flatten().is_none())
				{
					continue;
				}
				// Re-verify live store and chain state before pacing, fee-pool
				// accounting, and publishing so mid-chunk spends, state changes,
				// or disconnects never act on stale prefetch data.
				let b = match self.store.board(&b_pref.leaf_id).await? {
					Some(b) if b.state == BoardState::Credited => b,
					_ => continue,
				};
				let leaf = match self.store.leaf(&b.leaf_id).await? {
					Some(l) if l.state == LeafState::Spent => l,
					_ => continue,
				};
				let f = match self.live_forfeit(&leaf.leaf_id).await? {
					Some(f) => f,
					None => continue,
				};
				let p = match self.store.participation(&f.participation_id).await? {
					Some(p) => p,
					None => continue,
				};
				let round_final = self.store.round(f.round_id).await?.is_some_and(|r| r.state == RoundState::Final);
				if p.state != ParticipationState::Released || !round_final {
					continue;
				}
				let op = OutPoint::new(txid_of(&b.txid), b.vout);
				if self.spending(&op).await? || self.unspent(op).await?.is_none() {
					continue;
				}
				// Paced: within the block share, and claimable in time.
				let waiting = match &mut waiting {
					Some(w) => w,
					None => waiting.insert(self.waiting_vbytes().await?),
				};
				if *waiting >= self.config.block_share_vbytes || !self.claimed_in_time(*waiting, f.forfeit.refund_delay_units) {
					held_back += 1;
					continue;
				}
				// Funded: a forfeit whose claim a wallet coin must pay goes out
				// only while the pool covers it and its claim beside what is
				// outstanding, twice over, since a coin pays a fee of at most
				// half its value. Evaluate live per surviving board so mid-pass
				// fee-rate or pause changes cannot bypass the pool check.
				let asset = AssetId::from_byte_array(leaf.asset);
				if let Some((fa, cost)) = self.coin_cost(asset).await? {
					let pools = match &mut pools {
						Some(p) => p,
						None => pools.insert(self.fee_pools().await?),
					};
					let (pool, owed) = pools.entry(fa).or_insert((0, 0));
					if owed.saturating_add(cost).saturating_mul(2) > *pool {
						held_for_fees += 1;
						continue;
					}
					*owed += cost;
				}
				let r = async {
					let coin = self.coin(&b.leaf_id).await?;
					let (board, _) = coin.board().ok_or_else(|| WatcherError::Build("a board's coin is not a board".into()))?;
					let (forfeit, pair) = self.forfeit(&coin, &f)?;
					let (u, fee_coin, fee) = self.margin_or_coin(coin.asset, forfeit.margin, |fee| {
						let u = forfeit.board_tx(&board, op, &pair, fee).map_err(|e| e.to_string())?;
						let t = u.tx.clone();
						Ok((u, t))
					}).await?;
					let vsize = u.tx.vsize() as u64;
					let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
					let done = self.publish_forfeit(Ready { tx: u.tx, wallet, fee }, f.round_id, b.leaf_id.to_vec(),
						format!("the forfeit of board {}, given up in round {}", hex(&b.leaf_id), f.round_id)).await?;
					Ok::<_, WatcherError>(done.map(|_| vsize))
				}.await;
				if let Some(Some(vsize)) = Self::item(&format!("the board {}", hex(&b.leaf_id)), r)? {
					*waiting += vsize + CLAIM_INPUT_VSIZE;
					// The round's atom of `M`, so the claim need not wait for it.
					if atoms.insert(f.round_id) {
						let r = self.connector_atom(f.round_id).await;
						Self::item(&format!("the connector atom of round {}", f.round_id), r)?;
					}
				}
			}
		}
		if held_back > 0 {
			log::info!("watcher: {} board forfeit(s) wait for block space: {} vB of the watcher's wait for a block (share {})",
				held_back, waiting.unwrap_or(0), self.config.block_share_vbytes);
		}
		let pools = pools.unwrap_or_default();
		for (fa, (pool, owed)) in &pools {
			if held_for_fees > 0 || owed.saturating_mul(2) > *pool {
				log::warn!("watcher: the fee pool cannot cover what is outstanding: it holds {} of {} and the claims of the forfeits \
					waiting take {}; {} board forfeit(s) are held back until the wallet is paid more of it", pool, fa, owed, held_for_fees);
			}
		}
		{
			let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
			let (last_pass_at, last_pass_ms) = (st.last_pass_at, st.last_pass_ms);
			*st = FeeStatus { pools, held_for_space: held_back, held_for_fees, last_pass_at, last_pass_ms };
		}
		Ok(())
	}

	/// The fee asset a wallet coin pays in for a forfeit of `asset` and its
	/// claim, and what the two take of it, when the node does not accept
	/// `asset` for fees now; `None` when it does (the margin pays the forfeit
	/// and the forfeited value its claim).
	async fn coin_cost(&self, asset: AssetId) -> Result<Option<(AssetId, u64)>, WatcherError> {
		if self.accepted(asset).await?.is_some() {
			return Ok(None);
		}
		for fa in self.fee_assets(asset) {
			if self.accepted(fa).await?.is_none() || self.wallet.asset_paused(fa).await? {
				continue;
			}
			// A forfeit with a fee coin, and its share of a claim with one.
			let forfeit = self.wallet.fee_in(fa, 450).await?;
			let claim = self.wallet.fee_in(fa, CLAIM_INPUT_VSIZE + 150).await?;
			return Ok(Some((fa, forfeit + claim)));
		}
		Err(WatcherError::Wallet(WalletError::NoFeeCoin(format!("no asset of {:?} is accepted for fees", self.fee_assets(asset)))))
	}

	/// Resolves the fallback fee asset for `asset` against a pass-scoped
	/// `fee_rates` snapshot, caching per-asset results and wallet pause checks
	/// for [`Self::fee_pools`].
	async fn fallback_fee_asset(
		&self,
		asset: AssetId,
		fee_rates: &BTreeMap<AssetId, u64>,
		paused_cache: &mut HashMap<AssetId, bool>,
		fallback_cache: &mut HashMap<AssetId, Option<AssetId>>,
	) -> Result<Option<AssetId>, WatcherError> {
		if let Some(cached) = fallback_cache.get(&asset) {
			return Ok(*cached);
		}
		if fee_rates.get(&asset).is_some_and(|&r| r > 0) {
			fallback_cache.insert(asset, None);
			return Ok(None);
		}
		for fa in self.fee_assets(asset) {
			if !fee_rates.get(&fa).is_some_and(|&r| r > 0) {
				continue;
			}
			let paused = match paused_cache.get(&fa) {
				Some(&p) => p,
				None => {
					let p = self.wallet.asset_paused(fa).await?;
					paused_cache.insert(fa, p);
					p
				},
			};
			if paused {
				continue;
			}
			fallback_cache.insert(asset, Some(fa));
			return Ok(Some(fa));
		}
		Err(WatcherError::Wallet(WalletError::NoFeeCoin(format!("no asset of {:?} is accepted for fees", self.fee_assets(asset)))))
	}

	/// Each fee asset's pool, and what the forfeits published and not yet
	/// claimed will take of it for their claims.
	async fn fee_pools(&self) -> Result<BTreeMap<AssetId, (u64, u64)>, WatcherError> {
		let mut pools: BTreeMap<AssetId, (u64, u64)> = BTreeMap::new();
		let unclaimed = self.store.unclaimed_forfeits().await?;
		let mut active_assets: Vec<AssetId> = Vec::new();
		let mut seen_assets: HashSet<AssetId> = HashSet::new();
		let mut check_assets: Vec<AssetId> = Vec::new();
		for chunk in unclaimed.chunks(SIGHTING_BATCH) {
			let ops: Vec<([u8; 32], u32)> = chunk.iter().map(|(txid, _)| (*txid, 0)).collect();
			let spending_ops = self.store.watcher_spends_batch(&ops).await?;
			let mut leaf_ids: Vec<[u8; 32]> = Vec::new();
			for (txid, subject) in chunk {
				if spending_ops.contains(&(*txid, 0)) {
					continue;
				}
				if let Ok(l) = <[u8; 32]>::try_from(subject.as_slice()) {
					leaf_ids.push(l);
				}
			}
			let leaves = self.store.leaves_by_ids(&leaf_ids).await?;
			for leaf in leaf_ids {
				if let Some(row) = leaves.get(&leaf) {
					let asset = AssetId::from_byte_array(row.asset);
					active_assets.push(asset);
					if seen_assets.insert(asset) {
						check_assets.push(asset);
					}
				}
			}
		}
		for fa in self.params.fee_assets() {
			if seen_assets.insert(fa) {
				check_assets.push(fa);
			}
		}
		let fee_rates = fees::rates_snapshot_for(&self.finality, &check_assets).await
			.map_err(|e| WatcherError::Chain(e.to_string()))?;
		let mut paused_cache: HashMap<AssetId, bool> = HashMap::new();
		let mut fallback_cache: HashMap<AssetId, Option<AssetId>> = HashMap::new();
		let mut claim_fee_cache: HashMap<AssetId, u64> = HashMap::new();
		for asset in active_assets {
			if let Some(fa) = self.fallback_fee_asset(asset, &fee_rates, &mut paused_cache, &mut fallback_cache).await? {
				let claim = match claim_fee_cache.get(&fa) {
					Some(&c) => c,
					None => {
						let c = self.wallet.fee_in(fa, CLAIM_INPUT_VSIZE + 150).await?;
						claim_fee_cache.insert(fa, c);
						c
					},
				};
				pools.entry(fa).or_insert((0, 0)).1 += claim;
			}
		}
		let accepted_assets: Vec<AssetId> = self.params.fee_assets()
			.into_iter()
			.filter(|fa| fee_rates.get(fa).is_some_and(|&r| r > 0))
			.collect();
		for (fa, pool) in self.wallet.fee_pools(&accepted_assets).await? {
			pools.entry(fa).or_insert((0, 0)).0 = pool;
		}
		Ok(pools)
	}

	/// Brings onto the chain every coin of a transfer given up in a round
	/// that is final, whose lineage rests on boards alone: no batch sweeps
	/// it, so the operator gets its value back only by publishing the lineage
	/// (each board's checkpoint; the answers to stale exits publish each
	/// reassignment, then the coin's forfeit) and claiming the forfeit. A coin
	/// resting on a batch leaf is left to that batch's sweep.
	///
	/// The lineage is shared: the reassignments it publishes make other coins
	/// too, which land on the chain with it, and so do the coins those were
	/// spent into, carried on by the answers to stale exits. So the lineage
	/// is published at once only when none of them is a coin another holder
	/// may still hold off-chain ([`Self::shared_until`]); otherwise not
	/// before the latest service expiry among those coins, a date each of
	/// their holders knew ([`Params::BOARD_LIFETIME`]). Before then only an
	/// exit puts it on the chain, and the answers to stale exits take it on.
	///
	/// A lineage that waits is walked again only once its date has come:
	/// the walk is a read per coin and transfer of the lineage, run on every
	/// pass, and the date is weeks away. Nothing is published early for it:
	/// the walk runs again at that date, before anything is published, and
	/// counts every coin resting on the lineage then. A holder who spends a
	/// coin meanwhile may bring the true date forward; the lineage then waits
	/// for the date it was given, no longer than if that holder had kept it.
	async fn recover_board_transfers(&self, now: MedianTime) -> Result<(), WatcherError> {
		/// Whether every base of the coin is a board.
		fn boards_alone(r: &CoinRecord) -> bool {
			match r {
				CoinRecord::Board(_) => true,
				CoinRecord::Leaf { .. } | CoinRecord::Accumulator { .. } => false,
				CoinRecord::Transfer(_) | CoinRecord::Fill(_) => r.parents().into_iter().all(boards_alone),
			}
		}
		let coins = self.store.forfeited_transfer_coins().await?;
		let waits: HashMap<[u8; 32], u32> = {
			let mut w = self.lineage_waits.lock().unwrap_or_else(|e| e.into_inner());
			let listed: HashSet<[u8; 32]> = coins.iter().map(|(l, _)| *l).collect();
			w.retain(|l, until| listed.contains(l) && now.to_consensus_u32() < *until);
			w.clone()
		};
		for (leaf_id, record) in coins {
			if waits.contains_key(&leaf_id) {
				continue;
			}
			if !CoinRecord::from_bytes(&record).is_ok_and(|r| boards_alone(&r)) {
				continue;
			}
			let f = match self.live_forfeit(&leaf_id).await? {
				Some(f) => f,
				None => continue,
			};
			let p = match self.store.participation(&f.participation_id).await? {
				Some(p) => p,
				None => continue,
			};
			let round_final = self.store.round(f.round_id).await?.is_some_and(|r| r.state == RoundState::Final);
			if p.state != ParticipationState::Released || !round_final {
				continue;
			}
			let r = async {
				let coin = self.coin(&leaf_id).await?;
				if coin.expiry != arca_covenant::transfer::NEVER {
					return Ok(());
				}
				if let Some(until) = self.shared_until(&leaf_id).await? {
					if now.to_consensus_u32() < until {
						log::info!("watcher: the lineage of coin {} waits until median time {}: another holder's coin rests on it",
							hex(&leaf_id), until);
						self.lineage_waits.lock().unwrap_or_else(|e| e.into_inner()).insert(leaf_id, until);
						return Ok(());
					}
				}
				self.bring_on_chain(&coin, now).await
			}.await;
			Self::item(&format!("the coin {} resting on boards", hex(&leaf_id)), r)?;
		}
		Ok(())
	}

	/// Whether publishing the lineage of the forfeited coin `leaf` would put
	/// on the chain a coin another holder may still hold off-chain, and if
	/// so the latest service expiry among such coins (`u32::MAX` when one of
	/// them has none known). The lineage publishes the transfer that made
	/// the coin, and for each of its inputs the transfers that made that
	/// input, down to the boards; every coin those transfers make lands on
	/// the chain. A coin spent by another transfer passes it on (counted as
	/// published, its own coins with it); one live or pending, or given up
	/// in a participation that holds no forfeit of it the operator can
	/// claim, is a coin someone may still hold. A coin under such a forfeit
	/// is the operator's.
	async fn shared_until(&self, leaf: &[u8; 32]) -> Result<Option<u32>, WatcherError> {
		let mut path: HashSet<[u8; 32]> = HashSet::new();
		let mut path_coins: HashSet<[u8; 32]> = HashSet::new();
		let mut todo = vec![*leaf];
		while let Some(c) = todo.pop() {
			if !path_coins.insert(c) {
				continue;
			}
			if let Some(t) = self.store.made_by_transfer(&c).await? {
				if path.insert(t) {
					let row = self.store.transfer(&t).await?
						.ok_or_else(|| WatcherError::Build(format!("transfer {} is not known", hex(&t))))?;
					todo.extend(row.inputs.iter().map(|i| i.0));
				}
			}
		}
		let mut transfers: Vec<[u8; 32]> = path.iter().copied().collect();
		let mut seen: HashSet<[u8; 32]> = path.clone();
		let mut until: Option<u32> = None;
		while let Some(t) = transfers.pop() {
			let row = self.store.transfer(&t).await?.ok_or_else(|| WatcherError::Build(format!("transfer {} is not known", hex(&t))))?;
			for (out, _) in row.outputs {
				if path_coins.contains(&out) {
					continue;
				}
				let Some(l) = self.store.leaf(&out).await? else { continue };
				let held = match l.state {
					LeafState::Live | LeafState::Pending => true,
					LeafState::Lost | LeafState::Expired => false,
					LeafState::Spent => match self.store.spent_by_transfer(&out).await? {
						Some(next) => {
							if seen.insert(next) {
								transfers.push(next);
							}
							false
						},
						None => self.live_forfeit(&out).await?.is_none(),
					},
				};
				if held {
					let record = CoinRecord::from_bytes(&l.record).map_err(build("a coin record"))?;
					let date = Self::service_expiry(&self.store, &record).await?.unwrap_or(u32::MAX);
					until = Some(until.map_or(date, |u| u.max(date)));
				}
			}
		}
		Ok(until)
	}

	/// When the coin of `record` expires as the operator serves it: the
	/// earliest first expiry of the batches it rests on, or service expiry
	/// of the boards ([`coins::board_expiry`]); `None` when none is known.
	async fn service_expiry(store: &Store, record: &CoinRecord) -> Result<Option<u32>, WatcherError> {
		fn batches(r: &CoinRecord, out: &mut Vec<u32>) {
			match r {
				CoinRecord::Leaf { record, .. } => out.extend(record.schedule.expiries().first().map(|e| e.to_consensus_u32())),
				CoinRecord::Accumulator { record, .. } => out.extend(record.schedule.expiries().first().map(|e| e.to_consensus_u32())),
				CoinRecord::Board(_) => {},
				CoinRecord::Transfer(_) | CoinRecord::Fill(_) => r.parents().into_iter().for_each(|p| batches(p, out)),
			}
		}
		let mut dates = vec![];
		batches(record, &mut dates);
		if let Some(b) = coins::board_expiry(store, record).await.map_err(|e| WatcherError::Build(e.to_string()))? {
			dates.push(b);
		}
		Ok(dates.into_iter().min())
	}

	/// Brings a single transfer input onto the chain: for a board input,
	/// publishes its checkpoint from the board output if unspent; otherwise
	/// advances its coin lineage via [`Self::bring_on_chain`].
	async fn bring_transfer_input(&self, i: &arca_covenant::ValidInput, now: MedianTime) -> Result<(), WatcherError> {
		if let Some((board, at)) = i.coin.board() {
			if self.unspent(at).await?.is_none() || self.spending(&at).await? {
				return Ok(());
			}
			let margin = i.coin.value - i.checkpoint_value;
			let (u, fee_coin, fee) = self.margin_or_coin(i.coin.asset, margin, |fee| {
				let u = i.board_checkpoint_tx(fee).map_err(|e| e.to_string())?;
				let t = u.tx.clone();
				Ok((u, t))
			}).await?;
			let _ = board;
			let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
			self.publish(Ready { tx: u.tx, wallet, fee }, "checkpoint", i.coin.id.0.to_vec(),
				format!("the checkpoint of board {}, from the board output", i.coin.id)).await?;
		} else {
			Box::pin(self.bring_on_chain(&i.coin, now)).await?;
		}
		Ok(())
	}

	/// Takes the next step that brings `coin` onto the chain: a node of a
	/// batch leaf's path by its owner's authorisation, or its entry with its
	/// preimage; the checkpoint of a board its lineage spent; the same for
	/// each coin a transfer in its lineage spent. A board itself is on the
	/// chain already; once a given-up leaf or a checkpoint is there, the
	/// answers to stale exits take it on.
	async fn bring_on_chain(&self, coin: &ValidCoin, now: MedianTime) -> Result<(), WatcherError> {
		match &coin.origin {
			ValidOrigin::Board { .. } => Ok(()),
			ValidOrigin::Accumulator { valid, preimage, auth } => self.bring_accumulator_leaf(coin, valid, preimage, Some(auth), now).await,
			ValidOrigin::Leaf { valid, preimage, auths } => {
				let branch = &valid.branch;
				// The leaf itself on the chain: the rest is the answer's.
				for (txid, vout) in self.store.sightings_of(branch.leaf.script_pubkey().as_bytes()).await? {
					if self.unspent(OutPoint::new(txid_of(&txid), vout)).await?.is_some() {
						return Ok(());
					}
				}
				let round = self.store.round_by_txid(&valid.round_txid.to_byte_array()).await?
					.ok_or_else(|| WatcherError::Build("a leaf of a round the server did not build".into()))?;
				let seen = self.store.tree_sightings(round.round_id, valid.batch_vout).await?;
				let on_chain = |script: &Script| -> Vec<OutPoint> {
					seen.iter().filter(|s| s.script_pubkey == script.as_bytes())
						.map(|s| OutPoint::new(txid_of(&s.txid), s.vout)).collect()
				};
				let entry = branch.entry_output();
				for op in on_chain(&entry.script_pubkey) {
					if self.unspent(op).await?.is_some() {
						if self.spending(&op).await? {
							return Ok(());
						}
						let (u, fee_coin, fee) = self.margin_or_coin(entry.asset, branch.entry_value - branch.entry.value, |fee| {
							let u = branch.entry_tx(op, preimage, fee).map_err(|e| e.to_string())?;
							let t = u.tx.clone();
							Ok((u, t))
						}).await?;
						let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
						self.publish(Ready { tx: u.tx, wallet, fee }, "entry", coin.id.0.to_vec(),
							format!("the entry of coin {} unlocked into its leaf", coin.id)).await?;
						return Ok(());
					}
				}
				for (k, node) in branch.nodes.iter().enumerate().rev() {
					let out = node.output();
					// The batch output is the round's own output.
					let mut candidates = on_chain(&out.script_pubkey);
					if k == 0 {
						candidates.push(OutPoint::new(valid.round_txid, valid.batch_vout));
					}
					for op in candidates {
						if self.unspent(op).await?.is_none() {
							continue;
						}
						if self.spending(&op).await? {
							return Ok(());
						}
						let auth = &auths[k];
						if auth.time.to_consensus_u32() > now.to_consensus_u32() {
							return Err(WatcherError::Build(format!("the authorisation for level {} is not usable yet", k)));
						}
						let (u, fee_coin, fee) = self.margin_or_coin(out.asset, node.reserve, |fee| {
							let u = node.unroll_tx(op, auth, fee).map_err(|e| e.to_string())?;
							let t = u.tx.clone();
							Ok((u, t))
						}).await?;
						let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
						self.publish(Ready { tx: u.tx, wallet, fee }, "unroll", node.children_hash().to_vec(),
							format!("level {} of coin {}'s path, by its owner's authorisation", k, coin.id)).await?;
						return Ok(());
					}
				}
				Ok(())
			},
			ValidOrigin::Transfer { inputs, .. } => {
				for i in inputs {
					Box::pin(self.bring_transfer_input(i, now)).await?;
				}
				Ok(())
			},
			// A fill's coins: the order coin and each taker's coin it spends,
			// each brought on the chain as its own coin; once they are there,
			// the answers to stale exits take the checkpoints and the fill on.
			ValidOrigin::Fill { order, inputs, .. } => {
				Box::pin(self.bring_on_chain(order, now)).await?;
				for i in inputs {
					Box::pin(self.bring_on_chain(&i.coin, now)).await?;
				}
				Ok(())
			},
		}
	}

	// -----------------------------------------------------------------------
	// Absent makers' orders
	// -----------------------------------------------------------------------

	/// Lands every resting order whose maker is not back by its coin's exit
	/// deadline: see the [module documentation](self).
	async fn land_orders(&self, now: MedianTime) -> Result<(), WatcherError> {
		let orders = self.store.live_resting_order_leaves().await?;
		if orders.is_empty() {
			return Ok(());
		}
		let mut resolved: HashMap<[u8; 32], Option<u32>> = HashMap::new();
		let mut missing: Vec<[u8; 32]> = Vec::new();
		let mut seen_missing: HashSet<[u8; 32]> = HashSet::new();
		{
			let cache = self.order_expiries.lock().unwrap_or_else(|e| e.into_inner());
			for &(_, leaf_id) in &orders {
				if let Some(&expiry) = cache.get(&leaf_id) {
					resolved.insert(leaf_id, expiry);
				} else if seen_missing.insert(leaf_id) {
					missing.push(leaf_id);
				}
			}
		}
		if !missing.is_empty() {
			let mut newly_cached: Vec<([u8; 32], Option<u32>)> = Vec::new();
			for chunk in missing.chunks(256) {
				let leaves = match self.store.leaves_by_ids(chunk).await {
					Ok(leaves) => leaves,
					Err(e) => {
						// Leave this chunk unresolved so each order falls
						// through to `land_order` where `Self::item` isolates
						// any single corrupt row or transient failure.
						log::warn!("watcher: order expiry prefetch failed ({}); falling back to per-order checks", e);
						continue;
					},
				};
				for (leaf_id, row) in leaves {
					if row.state == LeafState::Live && !row.record.is_empty() {
						if let Ok(record) = CoinRecord::from_bytes(&row.record) {
							let expiry = crate::cosign::first_expiry(&record);
							resolved.insert(leaf_id, expiry);
							newly_cached.push((leaf_id, expiry));
						}
					}
				}
			}
			if !newly_cached.is_empty() {
				let mut cache = self.order_expiries.lock().unwrap_or_else(|e| e.into_inner());
				for (leaf_id, expiry) in newly_cached {
					cache.insert(leaf_id, expiry);
				}
			}
		}
		let now_u32 = now.to_consensus_u32();
		for (order_id, current_leaf) in orders {
			if let Some(&expiry) = resolved.get(&current_leaf) {
				if !order_due_to_land(now_u32, expiry) {
					continue;
				}
			}
			let r = self.land_order(&order_id, &current_leaf, now).await;
			Self::item(&format!("the landing of resting order {}", hex(&order_id)), r)?;
		}
		Ok(())
	}

	/// One step of [`Watcher::land_orders`] for the resting order `order_id`
	/// resting at `current_leaf`: the coin it rests at brought a step nearer
	/// the chain, or, on the chain and its exit delay waited, landed.
	async fn land_order(&self, order_id: &[u8; 32], current_leaf: &[u8; 32], now: MedianTime) -> Result<(), WatcherError> {
		let Some(row) = self.store.leaf(current_leaf).await? else { return Ok(()) };
		if row.state != LeafState::Live {
			return Ok(());
		}
		let record = CoinRecord::from_bytes(&row.record).map_err(build("the coin record"))?;
		if !order_due_to_land(now.to_consensus_u32(), crate::cosign::first_expiry(&record)) {
			return Ok(());
		}
		let coin = self.coin(current_leaf).await?;
		let policy = coin.leaf.order_policy().ok_or_else(|| WatcherError::Build(format!("coin {} is not an order's", coin.id)))?;
		// A spend of the coin co-signed (a fill, a cancel, a forfeit) is its
		// own way on, answered as a stale exit should the coin come on.
		if !self.signer.under(&policy.salt).await?.is_empty() {
			return Ok(());
		}
		let script = coin.leaf.script_pubkey();
		let Some(at) = self.unspent_at(&script).await? else {
			// On the chain and spent (landed, or filled there): nothing more.
			if !self.store.sightings_of(script.as_bytes()).await?.is_empty() {
				return Ok(());
			}
			log::info!("resting order {}: its coin {} is live at its exit deadline, its maker away: brought on the chain to land",
				hex(order_id), coin.id);
			return self.bring_on_chain(&coin, now).await;
		};
		if self.spending(&at).await? || !self.confirmed(at).await? || !self.waited(at.txid, policy.exit_delay).await? {
			return Ok(());
		}
		let (u, fee_coin, fee) = self.margin_or_coin(coin.asset, 0, |fee| {
			let u = policy.landing_tx(at, coin.value, fee).map_err(|e| e.to_string())?;
			let t = u.tx.clone();
			Ok((u, t))
		}).await?;
		let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
		self.publish(Ready { tx: u.tx, wallet, fee }, "landing", order_id.to_vec(),
			format!("resting order {}, its maker away at its exit deadline: its coin {} at {} landed whole as SeqDEX's order", hex(order_id),
				coin.id, at)).await?;
		Ok(())
	}

	// -----------------------------------------------------------------------
	// 4. Claims
	// -----------------------------------------------------------------------

	/// An atom of the connector asset of the round `round_id` the wallet
	/// holds in the chain and has not spent; when there is none, its issuance
	/// is published (once) and `None` returned.
	async fn connector_atom(&self, round_id: i64) -> Result<Option<WalletCoin>, WatcherError> {
		let round = self.store.round(round_id).await?.ok_or_else(|| WatcherError::Build(format!("round {} is not recorded", round_id)))?;
		let m = AssetId::from_byte_array(round.connector_asset);
		if let Some(c) = self.wallet.coins_in_chain(m).await?.into_iter().next() {
			return Ok(Some(c));
		}
		let op = OutPoint::new(txid_of(&round.txid), round.connector_vout);
		if self.spending(&op).await? || self.unspent(op).await?.is_none() {
			return Ok(None);
		}
		let tx: Transaction = deserialize(&round.tx).map_err(build("the round"))?;
		let held = ExplicitOutput::from_txout(&tx.output[round.connector_vout as usize])
			.ok_or_else(|| WatcherError::Build("the connector output is not explicit".into()))?;
		let to = self.to_wallet().await?;
		let c = ConnectorPolicy { operator: self.params.operator };
		let (ks, fee_coin, fee) = self.margin_or_coin(held.asset, held.value, |fee| {
			let ks = c.issuance(op, (held.asset, held.value), to.clone(), &[], fee).map_err(|e| e.to_string())?;
			let t = ks.clone().finish(vec![dummy_sig().as_ref().to_vec()]).tx;
			Ok((ks, t))
		}).await?;
		let sig = self.operator_sig(&ks.tx, &ks.prevouts, 0, &ks.script).await?;
		let n = ks.tx.input.len();
		let u = ks.finish(vec![sig.as_ref().to_vec()]);
		let wallet = fee_coin.map(|c| (n - 1, c)).into_iter().collect();
		self.publish(Ready { tx: u.tx, wallet, fee }, "issue", m.into_inner().to_byte_array().to_vec(),
			format!("one atom of round {}'s connector asset {}", round_id, m)).await?;
		Ok(None)
	}

	/// Claims the forfeits the watcher published that are in a block and
	/// unspent: every one of a round in one transaction, up to
	/// `max_claim_inputs`, against one atom of the round's connector asset.
	async fn claim_forfeits(&self) -> Result<(), WatcherError> {
		let mut by_round: BTreeMap<i64, Vec<Claimable>> = BTreeMap::new();
		let unclaimed = self.store.unclaimed_forfeits().await?;
		for chunk in unclaimed.chunks(SIGHTING_BATCH) {
			let gen_before = self.finality.disconnect_gen();
			let parsed: Vec<([u8; 32], [u8; 32])> = chunk.iter()
				.filter_map(|(txid, subject)| <[u8; 32]>::try_from(subject.as_slice()).ok().map(|l| (*txid, l)))
				.collect();
			if parsed.is_empty() {
				continue;
			}
			let raw_ops: Vec<([u8; 32], u32)> = parsed.iter().map(|(txid, _)| (*txid, 0)).collect();
			let spending_ops = self.store.watcher_spends_batch(&raw_ops).await?;
			let check: Vec<([u8; 32], [u8; 32])> = parsed.iter()
				.copied()
				.filter(|(txid, _)| !spending_ops.contains(&(*txid, 0)))
				.collect();
			let mut unspent_by_txid: HashMap<[u8; 32], Option<u64>> = HashMap::with_capacity(check.len());
			if !check.is_empty() {
				let rpc_ops: Vec<OutPoint> = check.iter().map(|(txid, _)| OutPoint::new(txid_of(txid), 0)).collect();
				let batch_res = self.finality.call(move |c| c.unspent_batch(&rpc_ops, true)).await;
				let statuses: Vec<Option<u64>> = match batch_res {
					Ok(v) if v.len() == check.len() => v,
					Ok(v) => {
						log::warn!(
							"watcher: claim_forfeits unspent_batch returned {} entries for {} outpoints; falling back to per-item checks",
							v.len(), check.len(),
						);
						let mut per_item = Vec::with_capacity(check.len());
						for (txid, _) in &check {
							per_item.push(self.unspent(OutPoint::new(txid_of(txid), 0)).await?);
						}
						per_item
					},
					Err(e) => {
						log::warn!("watcher: claim_forfeits unspent_batch failed ({}); falling back to per-item checks", e);
						let mut per_item = Vec::with_capacity(check.len());
						for (txid, _) in &check {
							per_item.push(self.unspent(OutPoint::new(txid_of(txid), 0)).await?);
						}
						per_item
					},
				};
				for ((txid, _), status) in check.into_iter().zip(statuses) {
					unspent_by_txid.insert(txid, status);
				}
			}
			for (txid, leaf_id) in parsed {
				let op = OutPoint::new(txid_of(&txid), 0);
				if self.finality.disconnect_gen() == gen_before {
					if spending_ops.contains(&(txid, 0))
						|| !unspent_by_txid.get(&txid).copied().flatten().is_some_and(|c| c > 0)
					{
						continue;
					}
				} else if self.spending(&op).await? || !self.confirmed(op).await? {
					continue;
				}
				let r = self.claimable(&leaf_id, op).await;
				if let Some(Some(c)) = Self::item(&format!("the claim of coin {}'s forfeit", hex(&leaf_id)), r)? {
					by_round.entry(c.round_id).or_default().push(c);
				}
			}
		}
		for (round_id, list) in by_round {
			let n = list.len().min(self.config.max_claim_inputs.max(1));
			let r = self.claim(round_id, &list[..n]).await;
			Self::item(&format!("the claim of {} forfeit(s) of round {}", n, round_id), r)?;
			if list.len() > n {
				log::info!("watcher: {} more forfeit(s) of round {} wait for the next claim", list.len() - n, round_id);
			}
		}
		Ok(())
	}

	/// The forfeit of `leaf_id` at `op`, if it is the coin's live forfeit and
	/// may be claimed now.
	async fn claimable(&self, leaf_id: &[u8; 32], op: OutPoint) -> Result<Option<Claimable>, WatcherError> {
		let f = match self.live_forfeit(leaf_id).await? {
			Some(f) => f,
			None => return Ok(None),
		};
		if !self.forfeit_allowed(&f).await? {
			return Ok(None);
		}
		let coin = self.coin(leaf_id).await?;
		let (forfeit, _) = self.forfeit(&coin, &f)?;
		let held = forfeit.output();
		let spent = self.finality.call(move |c| c.transaction(&op.txid)).await.map_err(|e| WatcherError::Chain(e.to_string()))?
			.ok_or_else(|| WatcherError::Chain(format!("{} is not known to the node", op.txid)))?;
		if spent.output.get(op.vout as usize).map(|o| &o.script_pubkey) != Some(&held.script_pubkey) {
			return Err(WatcherError::Build(format!("{} is not the forfeit output of coin {}'s live forfeit", op, hex(leaf_id))));
		}
		let preimage = self.store.attempt_preimage(&f.participation_id, f.attempt).await?
			.ok_or_else(|| WatcherError::Build("no preimage for the forfeit's attempt".into()))?;
		Ok(Some(Claimable { round_id: f.round_id, forfeit, at: op, preimage }))
	}

	/// Claims `list`, forfeits of the round `round_id`, in one transaction
	/// against one atom of its connector asset, paying what they hold to the
	/// wallet less the fee.
	async fn claim(&self, round_id: i64, list: &[Claimable]) -> Result<(), WatcherError> {
		let atom = match self.connector_atom(round_id).await? {
			Some(a) => a,
			None => return Ok(()),
		};
		let m_op = OutPoint::new(txid_of(&atom.txid), atom.vout);
		let m_out = sequentia_ext::explicit_txout(AssetAmount::new(AssetId::from_byte_array(atom.asset), atom.value),
			Script::from(atom.script_pubkey.clone()));
		let back = self.to_wallet().await?;
		let set: Vec<(&Forfeit, OutPoint)> = list.iter().map(|c| (&c.forfeit, c.at)).collect();
		let preimages: Vec<[u8; 32]> = list.iter().map(|c| c.preimage).collect();
		let mut held: BTreeMap<AssetId, u64> = BTreeMap::new();
		for c in list {
			let o = c.forfeit.output();
			*held.entry(o.asset).or_default() += o.value;
		}
		let n = list.len();
		let dummies = vec![dummy_sig(); n];
		let pay = self.payout_all(&held, &[n], |outs, fee| {
			let ct = arca_covenant::batch_claim_tx(&set, (m_op, m_out.clone()), outs, back.clone(), fee).map_err(|e| e.to_string())?;
			let t = ct.clone().finish(&dummies, &preimages).map_err(|e| e.to_string())?.tx;
			Ok((ct, t))
		}).await?;
		let ct: ClaimTx = pay.made;
		let txid = ct.tx.txid();
		self.wallet.take(&[&atom], &txid).await?;
		let mut sigs = Vec::with_capacity(n);
		for i in 0..n {
			sigs.push(self.operator_sig(&ct.tx, &ct.prevouts, i, &ct.leaves[i]).await?);
		}
		let k = ct.connector_input() as usize;
		let tx = ct.finish(&sigs, &preimages).map_err(build("the claim"))?.tx;
		// What it acts for is the round, by its connector asset, as for the
		// atom's issuance; each forfeit it claims is an input of it.
		let subject = AssetId::from_byte_array(atom.asset).into_inner().to_byte_array().to_vec();
		let mut wallet = vec![(k, atom)];
		wallet.extend(pay.fee_coin.map(|c| (tx.input.len() - 1, c)));
		self.publish(Ready { tx, wallet, fee: Some(pay.fee) }, "claim", subject,
			format!("the claim of {} forfeit(s) of round {}, revealing their preimages", n, round_id)).await?;
		Ok(())
	}

	// -----------------------------------------------------------------------
	// 5. Offboards
	// -----------------------------------------------------------------------

	/// Unlocks every offboard output of a released participation, and
	/// reclaims every one whose participation expired or was voided once its
	/// delay has passed.
	async fn offboards(&self) -> Result<(), WatcherError> {
		for o in self.store.offboards_pending().await? {
			let r = self.offboard_one(&o).await;
			Self::item(&format!("the offboard at output {} of round {}", o.vout, o.round_id), r)?;
		}
		Ok(())
	}

	/// [`Self::offboard`] under the offboard lock, which the unlock lane and
	/// the whole pass share, so one output is never answered twice at once.
	/// `Some(true)` when it published an unlock, `Some(false)` when the output
	/// is spent already (by a transaction of the watcher's not lost, or
	/// another), `None` when it waits.
	async fn offboard_one(&self, o: &crate::store::OffboardRow) -> Result<Option<bool>, WatcherError> {
		let _one = self.offboarding.lock().await;
		self.offboard(o).await
	}

	async fn offboard(&self, o: &crate::store::OffboardRow) -> Result<Option<bool>, WatcherError> {
		let p = self.store.participation(&o.participation_id).await?
			.ok_or_else(|| WatcherError::Build("an offboard of no participation".into()))?;
		let round = self.store.round(o.round_id).await?.ok_or_else(|| WatcherError::Build("an offboard of no round".into()))?;
		let op = OutPoint::new(txid_of(&round.txid), o.vout);
		if self.spending(&op).await? || self.unspent(op).await?.is_none() {
			return Ok(Some(false));
		}
		let wanted = p.outputs.get(o.output_idx as usize).ok_or_else(|| WatcherError::Build("no such offboard output".into()))?;
		let (script, units) = match &wanted.kind {
			WantedKind::Offboard { script, reclaim_delay_units, .. } => (Script::from(script.clone()), *reclaim_delay_units),
			WantedKind::Leaf { .. } => return Err(WatcherError::Build("the output wanted is a leaf".into())),
		};
		let asset = AssetId::from_byte_array(wanted.asset);
		let unlock_hash = match self.store.attempt_preimage(&o.participation_id, o.attempt).await? {
			Some(pre) => (arca_covenant::script::sha256(&pre), pre),
			None => return Err(WatcherError::Build("no preimage for the offboard's attempt".into())),
		};
		let policy = OffboardPolicy {
			unlock_hash: unlock_hash.0,
			destination: ExplicitOutput::new(asset, wanted.value, script),
			operator: self.params.operator,
			reclaim_delay: RelativeTime::from_units(units).map_err(build("the reclaim delay"))?,
		};
		let current = p.attempt == o.attempt && p.round_id == Some(o.round_id);
		let subject = [round.txid.to_vec(), o.vout.to_le_bytes().to_vec()].concat();
		match p.state {
			ParticipationState::Released if current => {
				let preimage = unlock_hash.1;
				let (u, fee_coin, fee) = self.margin_or_coin(asset, o.value.saturating_sub(wanted.value), |fee| {
					let u = policy.unlock_tx(op, o.value, &preimage, fee).map_err(|e| e.to_string())?;
					let t = u.tx.clone();
					Ok((u, t))
				}).await?;
				let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
				let sent = self.publish(Ready { tx: u.tx, wallet, fee }, "unlock", subject,
					format!("the offboard of participation {} unlocked to its destination", hex(&o.participation_id))).await?;
				return Ok(sent.map(|_| true));
			},
			ParticipationState::Expired | ParticipationState::Void if current || p.state == ParticipationState::Void => {
				if !self.waited(op.txid, policy.reclaim_delay).await? {
					return Ok(None);
				}
				let pay = self.payout(asset, o.value, &[], |outs, fee| {
					let ks = policy.reclaim(op, o.value, outs, fee).map_err(|e| e.to_string())?;
					let t = ks.clone().finish(vec![dummy_sig().as_ref().to_vec()]).tx;
					Ok((ks, t))
				}).await?;
				let ks = pay.made;
				let sig = self.operator_sig(&ks.tx, &ks.prevouts, 0, &ks.script).await?;
				let n = ks.tx.input.len();
				let u = ks.finish(vec![sig.as_ref().to_vec()]);
				let wallet = pay.fee_coin.map(|c| (n - 1, c)).into_iter().collect();
				self.publish(Ready { tx: u.tx, wallet, fee: Some(pay.fee) }, "offboard_reclaim", subject,
					format!("the offboard of participation {}, which never released its preimage, reclaimed after its delay",
						hex(&o.participation_id))).await?;
			},
			_ => {},
		}
		Ok(None)
	}

	// -----------------------------------------------------------------------
	// The batches a pass reads
	// -----------------------------------------------------------------------

	/// The batches this pass reads, and the transaction id to read the log of
	/// touches from next: every batch something touched since the last pass
	/// ([`Store::touched_batches`]), every batch a step acted on, failed on
	/// or left work to try again for ([`Step::Retry`]) in the last pass,
	/// every batch a date of which came due since (its service horizon, or
	/// `collect_owed_after` after its round), and the next [`SLICE`] batches
	/// in order. A batch nothing touched and no date calls for is not read
	/// again: its steps would do as they did.
	async fn batches_to_read(&self, reads: &PassReads, now: MedianTime) -> Result<(BTreeSet<(i64, u32)>, u64), WatcherError> {
		let (touched, next) = self.store.touched_batches(reads.from_xid).await?;
		let mut set: BTreeSet<(i64, u32)> = touched.into_iter().collect();
		set.extend(reads.active.iter().copied());
		let now = now.to_consensus_u32() as i64;
		let due_from = self.store.watch_cursor("due_mtp").await?.unwrap_or(now);
		set.extend(self.store.batches_due(due_from, now, self.config.collect_owed_after).await?);
		let at = (self.store.watch_cursor("slice_round").await?.unwrap_or(0), self.store.watch_cursor("slice_vout").await?.unwrap_or(-1));
		let slice = self.store.batches_after((at.0, at.1 as i32), self.config.read_slice).await?;
		let last = slice.last().map_or((0, -1), |(r, v)| (*r, *v as i64));
		self.store.set_watch_cursor("slice_round", last.0).await?;
		self.store.set_watch_cursor("slice_vout", last.1).await?;
		set.extend(slice);
		Ok((set, next))
	}

	/// Each batch of `set` with its round, the round not lost, in order.
	/// Loaded in two bulk queries instead of two sequential queries per round.
	async fn batch_rows(&self, set: &BTreeSet<(i64, u32)>) -> Result<Vec<(RoundRow, crate::store::BatchRow)>, WatcherError> {
		if set.is_empty() {
			return Ok(vec![]);
		}
		let mut round_ids: Vec<i64> = Vec::with_capacity(set.len());
		for &(round_id, _) in set {
			if round_ids.last() != Some(&round_id) {
				round_ids.push(round_id);
			}
		}
		let rounds = self.store.rounds_by_ids(&round_ids).await?;
		let live_ids: Vec<i64> = rounds.keys().copied().collect();
		let batches = self.store.batches_for_rounds(&live_ids).await?;
		let mut out = Vec::with_capacity(set.len());
		for &(round_id, vout) in set {
			let Some(round) = rounds.get(&round_id) else { continue };
			if let Some(b) = batches.get(&(round_id, vout)) {
				out.push((round.clone(), b.clone()));
			}
		}
		Ok(out)
	}

	/// Runs `step` for one batch: whether it tried to publish anything,
	/// failed, or left work to try again ([`Step::Retry`]), so the next pass
	/// reads the batch again.
	async fn acted<F>(&self, what: String, step: F) -> Result<bool, WatcherError>
	where
		F: std::future::Future<Output = Result<Step, WatcherError>>,
	{
		let before = self.acted.load(std::sync::atomic::Ordering::SeqCst);
		let r = step.await;
		let again = !matches!(r, Ok(Step::Done));
		Self::item(&what, r)?;
		Ok(again || self.acted.load(std::sync::atomic::Ordering::SeqCst) != before)
	}

	// -----------------------------------------------------------------------
	// 6. Expiry
	// -----------------------------------------------------------------------

	/// Releases each batch's token at its expiry and sweeps the batch after
	/// the notice. Bounded to at most `expiry_slice` sweepable batches from the
	/// historical backlog per pass (bounded round-robin via atomic expiry cursors
	/// and a cycle high-water mark), plus bounded immediate retries of recently
	/// active/transiently-failing expiries, beside sweepable batches in `batches`.
	async fn expiries(&self, now: MedianTime, batches: &[(RoundRow, crate::store::BatchRow)]) -> Result<(), WatcherError> {
		// A batch without a sweep never expires; every batch with a sweep its
		// last sweep has not taken is visited in bounded slices as its clock runs.
		let no_sweep = arca_covenant::clock::no_sweep_token().into_inner().to_byte_array();
		let mut todo: Vec<(RoundRow, crate::store::BatchRow)> = batches.iter().filter(|(_, b)| b.token != no_sweep).cloned().collect();
		let have: BTreeSet<(i64, u32)> = todo.iter().map(|(r, b)| (r.round_id, b.vout)).collect();
		let mut next_cursor_state: Option<((i64, i32), (i64, i32))> = None;
		let (swept_keys, selected_retries): (Vec<(i64, u32)>, Vec<(i64, u32)>) = if self.config.expiry_slice > 0 {
			let limit = self.config.expiry_slice as i64;
			let (mut at, mut bound) = self.store.expiry_cursor().await?;
			if at == (0, -1) || bound == (0, -1) || at >= bound {
				at = (0, -1);
				bound = match self.store.max_batch_with_a_sweep(&no_sweep).await? {
					Some(b) => b,
					None => (0, -1),
				};
			}
			let (slice, next_at, next_bound) = if bound == (0, -1) {
				(vec![], (0, -1), (0, -1))
			} else {
				let first = self.store.batches_with_a_sweep_after(&no_sweep, at, bound, limit).await?;
				let wrapped = if at != (0, -1) && (first.len() as i64) < limit {
					let rem = limit - first.len() as i64;
					match self.store.max_batch_with_a_sweep(&no_sweep).await? {
						Some(fresh_bound) => {
							let head = self.store.batches_with_a_sweep_after(&no_sweep, (0, -1), fresh_bound, rem).await?;
							Some((head, fresh_bound))
						},
						None => None,
					}
				} else {
					None
				};
				advance_expiry_cursor(at, bound, limit, first, wrapped)
			};
			next_cursor_state = Some((next_at, next_bound));
			// Non-destructively snapshot FIFO retries so an aborted pass
			// (e.g. batch_rows DB error) never drops pending retries.
			let retries = self.expiry_retries.lock().await.select(Some(self.config.expiry_slice as usize));
			(slice, retries)
		} else {
			let retries = self.expiry_retries.lock().await.select(None);
			(self.store.batches_with_a_sweep(&no_sweep).await?, retries)
		};
		let mut swept: BTreeSet<(i64, u32)> = selected_retries.iter().copied().filter(|k| !have.contains(k)).collect();
		swept.extend(swept_keys.into_iter().filter(|k| !have.contains(k)));
		todo.extend(self.batch_rows(&swept).await?);
		let wanted_tokens: HashSet<AssetId> = todo.iter()
			.filter(|(r, _)| matches!(r.state, RoundState::Final | RoundState::Broadcast))
			.filter_map(|(_, b)| ClockSchedule::decode(&b.schedule).ok().map(|s| s.token))
			.collect();
		let mut checkpoint_index: Option<HashMap<AssetId, Vec<(OutPoint, ValidCoin)>>> = None;
		let active_batches: Vec<&(RoundRow, crate::store::BatchRow)> = todo.iter()
			.filter(|(r, _)| matches!(r.state, RoundState::Final | RoundState::Broadcast))
			.collect();
		// Atomically capture tip MTP together with disconnect_gen under the
		// shared chain lock BEFORE prefetching token locations and batched
		// unspent/store checks so both `tip_mtp` and prefetched rows belong to
		// the same chain generation and any rollback invalidates the entire
		// prefetch snapshot and falls back to scalar resolution.
		let (prefetch_tip_mtp, gen_before_expiry) = match self.finality.synced_tip_mtp_and_disconnect_gen().await {
			Ok(pair) => pair,
			Err(e) => {
				log::warn!("watcher: expiry tip_mtp snapshot failed ({}); falling back to per-item waited checks", e);
				(None, self.finality.disconnect_gen())
			},
		};
		let prefetched_tokens = self.prefetch_expiry_tokens(&active_batches, now).await?;
		// Batch-check which prefetched token hops are already `Final` in the
		// nursery: under unchanged `disconnect_gen`, a `Final` hop cannot
		// become `Lost` mid-pass, so batches whose hops are all `Final` skip
		// per-batch `nursery_txids_in_state` queries inside `expire()`, while
		// any batch with a non-`Final` (`Pending`) hop still checks live.
		let mut all_hops: Vec<[u8; 32]> = Vec::new();
		let mut seen_hops: HashSet<[u8; 32]> = HashSet::new();
		for (_, _, hops) in prefetched_tokens.values() {
			for &h in hops {
				if seen_hops.insert(h) {
					all_hops.push(h);
				}
			}
		}
		let mut final_hops: HashSet<[u8; 32]> = HashSet::new();
		for chunk in all_hops.chunks(SIGHTING_BATCH) {
			match self.store.nursery_txids_in_state(chunk, crate::store::NurseryState::Final).await {
				Ok(done) => final_hops.extend(done),
				Err(e) => {
					log::warn!("watcher: expiry final-hop prefetch failed ({}); falling back to per-item checks", e);
					final_hops.clear();
					break;
				},
			}
		}
		// Batch-check unspent + nursery spending for due Clock(j) tokens and
		// for Released tokens so already-spent or already-releasing tokens skip
		// per-item RPCs.
		let mut clock_ops_raw: Vec<([u8; 32], u32)> = Vec::new();
		let mut clock_seen: HashSet<([u8; 32], u32)> = HashSet::new();
		let mut released_ops_raw: Vec<([u8; 32], u32)> = Vec::new();
		let mut released_ops_seen: HashSet<([u8; 32], u32)> = HashSet::new();
		let mut released_batches: Vec<(&RoundRow, &crate::store::BatchRow, ([u8; 32], u32))> = Vec::new();
		for &(round, b) in &active_batches {
			let key = (round.round_id, b.vout);
			let Some((at, spk, _)) = prefetched_tokens.get(&key) else { continue };
			let Ok(schedule) = ClockSchedule::decode(&b.schedule) else { continue };
			let raw = (at.txid.to_byte_array(), at.vout);
			match schedule.place(spk) {
				Some(TokenPlace::Clock(j)) if now.to_consensus_u32() >= schedule.expiries()[j].to_consensus_u32() => {
					if clock_seen.insert(raw) {
						clock_ops_raw.push(raw);
					}
				},
				Some(TokenPlace::Released) => {
					if released_ops_seen.insert(raw) {
						released_ops_raw.push(raw);
					}
					released_batches.push((round, b, raw));
				},
				_ => {},
			}
		}
		let mut clock_spending: HashSet<([u8; 32], u32)> = HashSet::new();
		let mut clock_unspent: HashMap<([u8; 32], u32), Option<u64>> = HashMap::new();
		for chunk in clock_ops_raw.chunks(SIGHTING_BATCH) {
			let spent_in_nursery = match self.store.watcher_spends_batch(chunk).await {
				Ok(s) => s,
				Err(e) => {
					log::warn!("watcher: expiry clock-spend prefetch failed ({}); falling back to per-item checks", e);
					break;
				},
			};
			clock_spending.extend(spent_in_nursery.iter().copied());
			let live_check: Vec<([u8; 32], u32)> = chunk.iter().copied()
				.filter(|raw| !spent_in_nursery.contains(raw))
				.collect();
			if live_check.is_empty() {
				continue;
			}
			let ops: Vec<OutPoint> = live_check.iter()
				.map(|(txid, vout)| OutPoint::new(txid_of(txid), *vout))
				.collect();
			match self.finality.call(move |c| c.unspent_batch(&ops, true)).await {
				Ok(statuses) if statuses.len() == live_check.len() => {
					for (raw, status) in live_check.into_iter().zip(statuses) {
						clock_unspent.insert(raw, status);
					}
				},
				Ok(statuses) => {
					log::warn!(
						"watcher: expiry unspent_batch returned {} entries for {} outpoints; falling back to per-item checks",
						statuses.len(), live_check.len(),
					);
				},
				Err(e) => {
					log::warn!("watcher: expiry unspent_batch failed ({}); falling back to per-item checks", e);
				},
			}
		}
		let mut released_token_spending: HashSet<([u8; 32], u32)> = HashSet::new();
		let mut released_token_unspent: HashMap<([u8; 32], u32), Option<u64>> = HashMap::new();
		let mut released_token_confirmed_spent: HashSet<([u8; 32], u32)> = HashSet::new();
		for chunk in released_ops_raw.chunks(SIGHTING_BATCH) {
			let spent_in_nursery = match self.store.watcher_spends_batch(chunk).await {
				Ok(s) => s,
				Err(e) => {
					log::warn!("watcher: expiry released-spend prefetch failed ({}); falling back to per-item checks", e);
					break;
				},
			};
			released_token_spending.extend(spent_in_nursery.iter().copied());
			let live_check: Vec<([u8; 32], u32)> = chunk.iter().copied()
				.filter(|raw| !spent_in_nursery.contains(raw))
				.collect();
			if live_check.is_empty() {
				continue;
			}
			let ops: Vec<OutPoint> = live_check.iter()
				.map(|(txid, vout)| OutPoint::new(txid_of(txid), *vout))
				.collect();
			let mut absent_in_mempool_view: Vec<([u8; 32], u32)> = Vec::new();
			match self.finality.call(move |c| c.unspent_batch(&ops, true)).await {
				Ok(statuses) if statuses.len() == live_check.len() => {
					for (raw, status) in live_check.into_iter().zip(statuses) {
						if status.is_none() {
							absent_in_mempool_view.push(raw);
						}
						released_token_unspent.insert(raw, status);
					}
				},
				Ok(statuses) => {
					log::warn!(
						"watcher: expiry released-token unspent_batch returned {} entries for {} outpoints; falling back to per-item checks",
						statuses.len(), live_check.len(),
					);
				},
				Err(e) => {
					log::warn!("watcher: expiry released-token unspent_batch failed ({}); falling back to per-item checks", e);
				},
			}
			// Only classify a missing Released token as confirmed-spent when
			// proven confirmed-created and absent from the confirmed UTXO set,
			// so mempool-spend eviction can never cause a false-negative skip.
			if !absent_in_mempool_view.is_empty() {
				let mut unique_txids: Vec<Txid> = Vec::new();
				let mut seen_txids: HashSet<[u8; 32]> = HashSet::new();
				for &(txid, _) in &absent_in_mempool_view {
					if seen_txids.insert(txid) {
						unique_txids.push(txid_of(&txid));
					}
				}
				let mut confirmed_txids: HashSet<[u8; 32]> = HashSet::new();
				let tx_check = unique_txids.clone();
				if let Ok(v) = self.finality.call(move |c| c.confirmed_txs(&tx_check)).await {
					if v.len() == unique_txids.len() {
						for (txid, ok) in unique_txids.into_iter().zip(v) {
							if ok {
								confirmed_txids.insert(txid.to_byte_array());
							}
						}
					}
				}
				let conf_raw: Vec<([u8; 32], u32)> = absent_in_mempool_view.into_iter()
					.filter(|(txid, _)| confirmed_txids.contains(txid))
					.collect();
				if !conf_raw.is_empty() {
					let conf_ops: Vec<OutPoint> = conf_raw.iter()
						.map(|(txid, vout)| OutPoint::new(txid_of(txid), *vout))
						.collect();
					if let Ok(v) = self.finality.call(move |c| c.unspent_batch(&conf_ops, false)).await {
						if v.len() == conf_raw.len() {
							for (raw, status) in conf_raw.into_iter().zip(v) {
								if status.is_none() {
									released_token_confirmed_spent.insert(raw);
								}
							}
						}
					}
				}
			}
		}
		let mut released_token_parent_mtp: HashMap<[u8; 32], u64> = HashMap::new();
		let mut released_txids_unique: Vec<[u8; 32]> = Vec::new();
		let mut seen_rel_txids: HashSet<[u8; 32]> = HashSet::new();
		for &(txid, _) in &released_ops_raw {
			if seen_rel_txids.insert(txid) {
				released_txids_unique.push(txid);
			}
		}
		for chunk in released_txids_unique.chunks(SIGHTING_BATCH) {
			match self.store.tx_parent_mtp_batch(chunk).await {
				Ok(mtps) => released_token_parent_mtp.extend(mtps),
				Err(e) => {
					log::warn!("watcher: expiry tx_parent_mtp_batch prefetch failed ({}); falling back to per-item waited checks", e);
					break;
				},
			}
		}
		// Batch-prefetch `unroll_live` store state across all Released batches
		// (batches -> non-distribution leaves -> bounded transfer DAG -> live
		// sightings/forfeits) so already-reclaimed/spent batches incur zero
		// per-leaf queries inside `unroll_live`. Any store error leaves keys
		// unqueried so per-batch scalar fallback runs without aborting
		// unrelated Clock(j) releases.
		let mut released_queried_batches: HashSet<(i64, u32)> = HashSet::new();
		let mut released_leaves_by_batch: HashMap<(i64, u32), Vec<crate::store::BatchLeafRow>> = HashMap::new();
		let mut released_dist_ids: HashSet<[u8; 32]> = HashSet::new();
		let mut unroll_queried_leaves: HashSet<[u8; 32]> = HashSet::new();
		let mut unroll_leaves: HashMap<[u8; 32], crate::store::LeafRow> = HashMap::new();
		let mut unroll_queried_transfers: HashSet<[u8; 32]> = HashSet::new();
		let mut unroll_transfer_outputs: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::new();
		let mut unroll_queried_live: HashSet<[u8; 32]> = HashSet::new();
		let mut unroll_live_forfeits: HashMap<[u8; 32], (RoundState, bool)> = HashMap::new();
		let mut unroll_queried_scripts: HashSet<Vec<u8>> = HashSet::new();
		let mut unroll_script_sightings: HashMap<Vec<u8>, bool> = HashMap::new();
		let released_keys: Vec<(i64, u32)> = released_batches.iter().map(|(r, b, _)| (r.round_id, b.vout)).collect();
		let mut batch_prefetch_ok = true;
		for chunk in released_keys.chunks(SIGHTING_BATCH) {
			match self.store.batches_of(chunk).await {
				Ok(rows) => {
					released_queried_batches.extend(chunk.iter().copied());
					for (b, l) in rows {
						released_leaves_by_batch.insert((b.round_id, b.vout), l);
					}
				},
				Err(e) => {
					log::warn!("watcher: expiry batches_of prefetch failed ({}); falling back to per-item checks", e);
					released_queried_batches.clear();
					released_leaves_by_batch.clear();
					batch_prefetch_ok = false;
					break;
				},
			}
		}
		if batch_prefetch_ok {
			let mut all_part_ids: Vec<[u8; 32]> = Vec::new();
			let mut seen_parts: HashSet<[u8; 32]> = HashSet::new();
			for bls in released_leaves_by_batch.values() {
				for bl in bls {
					if seen_parts.insert(bl.participation_id) {
						all_part_ids.push(bl.participation_id);
					}
				}
			}
			let mut dist_ok = true;
			for chunk in all_part_ids.chunks(SIGHTING_BATCH) {
				match self.store.distribution_ids_batch(chunk).await {
					Ok(ids) => released_dist_ids.extend(ids),
					Err(e) => {
						log::warn!("watcher: expiry distribution_ids_batch prefetch failed ({}); falling back to per-item checks", e);
						released_queried_batches.clear();
						released_leaves_by_batch.clear();
						released_dist_ids.clear();
						dist_ok = false;
						break;
					},
				}
			}
			if dist_ok {
				let mut seeds: Vec<[u8; 32]> = Vec::new();
				for bls in released_leaves_by_batch.values() {
					for bl in bls {
						if !released_dist_ids.contains(&bl.participation_id) {
							seeds.push(bl.leaf_id);
						}
					}
				}
				const MAX_UNROLL_PREFETCH_HOPS: usize = 16;
				let dag = prefetch_unroll_dag(
					seeds,
					MAX_UNROLL_PREFETCH_HOPS,
					SIGHTING_BATCH,
					|chunk| async move { self.store.leaves_by_ids(&chunk).await },
					|chunk| async move { self.store.transfer_outputs_batch(&chunk).await },
				).await;
				unroll_queried_leaves = dag.queried_leaves;
				unroll_leaves = dag.leaves;
				unroll_queried_transfers = dag.queried_transfers;
				unroll_transfer_outputs = dag.transfer_outputs;
				let mut live_ids: Vec<[u8; 32]> = Vec::new();
				let mut seen_live: HashSet<[u8; 32]> = HashSet::new();
				let mut live_scripts: Vec<Vec<u8>> = Vec::new();
				let mut seen_scripts: HashSet<Vec<u8>> = HashSet::new();
				for row in unroll_leaves.values() {
					if row.state == LeafState::Live {
						if seen_live.insert(row.leaf_id) {
							live_ids.push(row.leaf_id);
						}
						if seen_scripts.insert(row.script_pubkey.clone()) {
							live_scripts.push(row.script_pubkey.clone());
						}
					}
				}
				for chunk in live_ids.chunks(SIGHTING_BATCH) {
					match self.store.live_forfeit_round_states(chunk).await {
						Ok(states) => {
							unroll_queried_live.extend(chunk.iter().copied());
							unroll_live_forfeits.extend(states);
						},
						Err(e) => {
							log::warn!("watcher: expiry live_forfeit_round_states prefetch failed ({}); falling back to per-item checks", e);
							break;
						},
					}
				}
				for chunk in live_scripts.chunks(SIGHTING_BATCH) {
					match self.store.script_sighting_presence_batch(chunk).await {
						Ok(presence) => {
							unroll_queried_scripts.extend(chunk.iter().cloned());
							unroll_script_sightings.extend(presence);
						},
						Err(e) => {
							log::warn!("watcher: expiry script_sighting_presence_batch prefetch failed ({}); falling back to per-item checks", e);
							break;
						},
					}
				}
			}
		}
		// Batch-prefetch confirmed-spent tree root + sightings for Released Tree
		// batches whose token is confirmed and not spending so `sweepable()` can
		// skip `self.tree()` and per-outpoint RPCs on already-reclaimed batches.
		let released_tree_batches: Vec<(&RoundRow, &crate::store::BatchRow)> = released_batches.iter()
			.filter(|(_, b, raw)| {
				b.kind == arca_covenant::BatchKind::Tree
					&& !released_token_spending.contains(raw)
					&& !released_token_confirmed_spent.contains(raw)
					&& released_token_unspent.get(raw).is_none_or(|opt| opt.is_some_and(|c| c > 0))
			})
			.map(|(r, b, _)| (*r, *b))
			.collect();
		let mut released_queried_trees: HashSet<(i64, u32)> = HashSet::new();
		let mut released_tree_sightings: HashMap<(i64, u32), Vec<crate::store::TreeOutput>> = HashMap::new();
		let mut released_tree_confirmed_spent: HashSet<([u8; 32], u32)> = HashSet::new();
		for chunk in released_tree_batches.chunks(SIGHTING_BATCH) {
			let keys: Vec<(i64, u32)> = chunk.iter().map(|(r, b)| (r.round_id, b.vout)).collect();
			let sightings = match self.store.tree_sightings_batch(&keys).await {
				Ok(s) => s,
				Err(e) => {
					log::warn!("watcher: expiry tree_sightings_batch prefetch failed ({}); falling back to per-item checks", e);
					break;
				},
			};
			released_queried_trees.extend(keys.iter().copied());
			let mut candidate_ops: Vec<OutPoint> = Vec::new();
			let mut seen_ops: HashSet<([u8; 32], u32)> = HashSet::new();
			let mut candidate_txids: Vec<Txid> = Vec::new();
			let mut seen_txids: HashSet<[u8; 32]> = HashSet::new();
			for &(round, b) in chunk {
				let root_raw = (round.txid, b.vout);
				if seen_ops.insert(root_raw) {
					let txid = txid_of(&round.txid);
					candidate_ops.push(OutPoint::new(txid, b.vout));
					if seen_txids.insert(round.txid) {
						candidate_txids.push(txid);
					}
				}
				if let Some(seen) = sightings.get(&(round.round_id, b.vout)) {
					for s in seen {
						let raw = (s.txid, s.vout);
						if seen_ops.insert(raw) {
							let txid = txid_of(&s.txid);
							candidate_ops.push(OutPoint::new(txid, s.vout));
							if seen_txids.insert(s.txid) {
								candidate_txids.push(txid);
							}
						}
					}
				}
			}
			released_tree_sightings.extend(sightings);
			let mut confirmed_txids: HashSet<[u8; 32]> = HashSet::new();
			for tx_chunk in candidate_txids.chunks(SIGHTING_BATCH) {
				let batch_txids = tx_chunk.to_vec();
				match self.finality.call(move |c| c.confirmed_txs(&batch_txids)).await {
					Ok(v) if v.len() == tx_chunk.len() => {
						for (txid, confirmed) in tx_chunk.iter().zip(v) {
							if confirmed {
								confirmed_txids.insert(txid.to_byte_array());
							}
						}
					},
					Ok(v) => {
						log::warn!(
							"watcher: expiry confirmed_txs returned {} entries for {} txids; falling back to per-item checks",
							v.len(), tx_chunk.len(),
						);
					},
					Err(e) => {
						log::warn!("watcher: expiry confirmed_txs failed ({}); falling back to per-item checks", e);
					},
				}
			}
			let confirmed_ops: Vec<OutPoint> = candidate_ops.into_iter()
				.filter(|op| confirmed_txids.contains(&op.txid.to_byte_array()))
				.collect();
			for op_chunk in confirmed_ops.chunks(SIGHTING_BATCH) {
				let batch_ops = op_chunk.to_vec();
				match self.finality.call(move |c| c.unspent_batch(&batch_ops, false)).await {
					Ok(v) if v.len() == op_chunk.len() => {
						for (op, status) in op_chunk.iter().zip(v) {
							if status.is_none() {
								released_tree_confirmed_spent.insert((op.txid.to_byte_array(), op.vout));
							}
						}
					},
					Ok(v) => {
						log::warn!(
							"watcher: expiry sweepable unspent_batch returned {} entries for {} outpoints; falling back to per-item checks",
							v.len(), op_chunk.len(),
						);
					},
					Err(e) => {
						log::warn!("watcher: expiry sweepable unspent_batch failed ({}); falling back to per-item checks", e);
					},
				}
			}
		}
		let expiry_prefetch = ExpiryPrefetch {
			gen_before: gen_before_expiry,
			tip_mtp: prefetch_tip_mtp,
			final_hops,
			clock_spending,
			clock_unspent,
			released_token_spending,
			released_token_unspent,
			released_token_confirmed_spent,
			released_token_parent_mtp,
			released_queried_batches,
			released_leaves_by_batch,
			released_dist_ids,
			unroll_queried_leaves,
			unroll_leaves,
			unroll_queried_transfers,
			unroll_transfer_outputs,
			unroll_queried_live,
			unroll_live_forfeits,
			unroll_queried_scripts,
			unroll_script_sightings,
			released_queried_trees,
			released_tree_sightings,
			released_tree_confirmed_spent,
		};
		let mut outcomes: Vec<((i64, u32), bool, bool)> = Vec::new();
		for &(round, b) in &active_batches {
			let key = (round.round_id, b.vout);
			let what = format!("the expiry of the batch at output {} of round {}", b.vout, round.round_id);
			let before = self.acted.load(std::sync::atomic::Ordering::SeqCst);
			let prefetched = prefetched_tokens.get(&key);
			let r = Box::pin(self.expire(
				round, b, now, &wanted_tokens, &mut checkpoint_index,
				prefetched, &expiry_prefetch,
			)).await.map(|()| Step::Done);
			let failed = !matches!(r, Ok(Step::Done));
			Self::item(&what, r)?;
			let published = self.acted.load(std::sync::atomic::Ordering::SeqCst) != before;
			outcomes.push((key, published, failed));
		}
		{
			let mut q = self.expiry_retries.lock().await;
			q.apply(&selected_retries, &outcomes, MAX_EXPIRY_IMMEDIATE_RETRIES);
		}
		// Persist the bounded cursor only after loading and processing the page
		// succeeds, so a mid-pass DB error or crash never skips unprocessed pages.
		if let Some((next_at, next_bound)) = next_cursor_state {
			self.store.set_expiry_cursor(next_at, next_bound).await?;
		}
		Ok(())
	}

	/// Where the batch's token is: the outpoint, and the script holding it,
	/// following the watcher's own moves from the round's token output.
	async fn token(&self, round: &RoundRow, b: &crate::store::BatchRow, token: AssetId) -> Result<(OutPoint, Script), WatcherError> {
		let tx: Transaction = deserialize(&round.tx).map_err(build("the round"))?;
		let mut op = OutPoint::new(txid_of(&round.txid), b.token_vout);
		let mut spk = tx.output.get(b.token_vout as usize)
			.ok_or_else(|| WatcherError::Build(format!(
				"token output {} missing from round {} batch {}",
				b.token_vout, round.round_id, b.vout,
			)))?
			.script_pubkey.clone();
		let mut visited = HashSet::new();
		visited.insert((op.txid.to_byte_array(), op.vout));
		while let Some(w) = self.store.watcher_spend(&op.txid.to_byte_array(), op.vout).await? {
			let t: Transaction = deserialize(&w.tx).map_err(build("a watcher transaction"))?;
			let i = match t.output.iter().position(|o| o.asset.explicit() == Some(token)) {
				Some(i) => i,
				None => break,
			};
			op = OutPoint::new(t.txid(), i as u32);
			if !visited.insert((op.txid.to_byte_array(), op.vout)) {
				return Err(WatcherError::Build(format!(
					"cycle following sweep token of round {} batch {} at {}",
					round.round_id, b.vout, op,
				)));
			}
			spk = t.output[i].script_pubkey.clone();
		}
		Ok((op, spk))
	}

	/// Batch-resolves the current `(OutPoint, Script, hop_txids)` of each due
	/// batch's sweep token across `batches`, matching [`Self::token`] in one
	/// batched SQL query per hop instead of per-batch queries. `hop_txids`
	/// records every watcher transaction followed so `expire()` can re-resolve
	/// via [`Self::token`] if any hop became `Lost` mid-pass.
	async fn prefetch_expiry_tokens(
		&self,
		batches: &[&(RoundRow, crate::store::BatchRow)],
		now: MedianTime,
	) -> Result<HashMap<(i64, u32), (OutPoint, Script, Vec<[u8; 32]>)>, WatcherError> {
		const MAX_TOKEN_HOPS: usize = 16;
		struct State {
			key: (i64, u32),
			token: AssetId,
			op: OutPoint,
			spk: Script,
			hop_txids: Vec<[u8; 32]>,
			visited: HashSet<([u8; 32], u32)>,
		}
		let mut active: Vec<State> = Vec::new();
		for &(round, b) in batches {
			let Ok(schedule) = ClockSchedule::decode(&b.schedule) else { continue };
			if now.to_consensus_u32() < schedule.expiries()[0].to_consensus_u32() {
				continue;
			}
			let Ok(tx) = deserialize::<Transaction>(&round.tx) else { continue };
			let Some(out) = tx.output.get(b.token_vout as usize) else { continue };
			let op = OutPoint::new(txid_of(&round.txid), b.token_vout);
			let mut visited = HashSet::new();
			visited.insert((op.txid.to_byte_array(), op.vout));
			active.push(State {
				key: (round.round_id, b.vout),
				token: schedule.token,
				op,
				spk: out.script_pubkey.clone(),
				hop_txids: Vec::new(),
				visited,
			});
		}
		let mut resolved: HashMap<(i64, u32), (OutPoint, Script, Vec<[u8; 32]>)> = HashMap::with_capacity(active.len());
		for _ in 0..MAX_TOKEN_HOPS {
			if active.is_empty() {
				break;
			}
			let mut ops: Vec<([u8; 32], u32)> = Vec::with_capacity(active.len());
			let mut seen: HashSet<([u8; 32], u32)> = HashSet::with_capacity(active.len());
			for st in &active {
				let raw = (st.op.txid.to_byte_array(), st.op.vout);
				if seen.insert(raw) {
					ops.push(raw);
				}
			}
			let mut spends: HashMap<([u8; 32], u32), crate::store::WatcherTxRow> = HashMap::new();
			for chunk in ops.chunks(SIGHTING_BATCH) {
				spends.extend(self.store.watcher_spends_tx_batch(chunk).await?);
			}
			let mut next_active = Vec::new();
			for mut st in active {
				let raw = (st.op.txid.to_byte_array(), st.op.vout);
				let Some(w) = spends.get(&raw) else {
					resolved.insert(st.key, (st.op, st.spk, st.hop_txids));
					continue;
				};
				let Ok(t) = deserialize::<Transaction>(&w.tx) else {
					// Let `expire()` -> `self.token()` surface the exact Build error.
					continue;
				};
				let Some(i) = t.output.iter().position(|o| o.asset.explicit() == Some(st.token)) else {
					resolved.insert(st.key, (st.op, st.spk, st.hop_txids));
					continue;
				};
				let next_op = OutPoint::new(t.txid(), i as u32);
				let next_raw = (next_op.txid.to_byte_array(), next_op.vout);
				if !st.visited.insert(next_raw) {
					continue;
				}
				st.hop_txids.push(w.txid);
				st.op = next_op;
				st.spk = t.output[i].script_pubkey.clone();
				next_active.push(st);
			}
			active = next_active;
		}
		Ok(resolved)
	}

	async fn expire(&self, round: &RoundRow, b: &crate::store::BatchRow, now: MedianTime,
		wanted_tokens: &HashSet<AssetId>,
		checkpoint_index: &mut Option<HashMap<AssetId, Vec<(OutPoint, ValidCoin)>>>,
		prefetched_token: Option<&(OutPoint, Script, Vec<[u8; 32]>)>,
		prefetch: &ExpiryPrefetch) -> Result<(), WatcherError>
	{
		let schedule = ClockSchedule::decode(&b.schedule).map_err(build("the schedule"))?;
		// Nothing moves the token before the first expiry: every clock's is
		// at least that.
		if now.to_consensus_u32() < schedule.expiries()[0].to_consensus_u32() {
			return Ok(());
		}
		let same_gen = self.finality.disconnect_gen() == prefetch.gen_before;
		let (at, spk, prefetched_valid) = match prefetched_token {
			Some((op, spk, hops)) if same_gen => {
				let all_hops_final = hops.is_empty()
					|| hops.iter().all(|h| prefetch.final_hops.contains(h));
				let lost_hop = if all_hops_final {
					false
				} else {
					!self.store.nursery_txids_in_state(hops, crate::store::NurseryState::Lost).await?.is_empty()
				};
				if lost_hop {
					let (live_op, live_spk) = self.token(round, b, schedule.token).await?;
					(live_op, live_spk, false)
				} else {
					(*op, spk.clone(), true)
				}
			},
			_ => {
				let (live_op, live_spk) = self.token(round, b, schedule.token).await?;
				(live_op, live_spk, false)
			},
		};
		let place = match schedule.place(&spk) {
			Some(p) => p,
			None => return Ok(()),
		};
		let subject = schedule.token.into_inner().to_byte_array().to_vec();
		match place {
			TokenPlace::Clock(j) => {
				let e = schedule.expiries()[j];
				if now.to_consensus_u32() < e.to_consensus_u32() {
					return Ok(());
				}
				let raw = (at.txid.to_byte_array(), at.vout);
				if prefetched_valid && prefetch.clock_spending.contains(&raw) {
					// Re-check live nursery state so a spend that became lost
					// mid-pass is never skipped; still avoids an unspent RPC
					// when the nursery spend is active.
					if self.spending(&at).await? {
						return Ok(());
					}
					if self.unspent(at).await?.is_none() {
						return Ok(());
					}
				} else {
					let is_unspent = if prefetched_valid && self.finality.disconnect_gen() == prefetch.gen_before {
						match prefetch.clock_unspent.get(&raw) {
							Some(opt) => opt.is_some(),
							None => self.unspent(at).await?.is_some(),
						}
					} else {
						self.unspent(at).await?.is_some()
					};
					if !is_unspent || self.spending(&at).await? {
						return Ok(());
					}
				}
				// A holder away on an offline-refresh plan finds its coin
				// unswept: the batch holding a plan's current coin waits.
				if let Some(why) = crate::plans::holds_batch(&self.store, round.round_id, b.vout, now.to_consensus_u32()).await? {
					log::info!("watcher: the batch at output {} of round {} is not released at clock {}'s expiry: {}", b.vout, round.round_id,
						j, why);
					return Ok(());
				}
				let asset = AssetId::from_byte_array(b.asset);
				let fee_assets = if self.burns(asset).await? { self.fee_assets_but(asset) } else { self.fee_assets(asset) };
				let (ks, coin, fee) = self.wallet.with_fee_coin(&fee_assets, |src| {
					let ks = schedule.release_tx(j, at, src).map_err(|e| e.to_string())?;
					let t = ks.clone().finish(Clock::witness_items(&dummy_sig())).tx;
					let w: Vec<usize> = fee_input(&t, src).into_iter().collect();
					Ok((ks, t.txid(), sized(t, &w)))
				}).await?;
				let sig = self.operator_sig(&ks.tx, &ks.prevouts, 0, &ks.script).await?;
				let n = ks.tx.input.len();
				let u = ks.finish(Clock::witness_items(&sig));
				self.publish(Ready { tx: u.tx, wallet: vec![(n - 1, coin)], fee: Some(fee) }, "release", subject,
					format!("the token of the batch at output {} of round {}, at clock {}'s expiry {}", b.vout, round.round_id, j,
						e.to_consensus_u32())).await?;
			},
			TokenPlace::Released => {
				// Every live coin where the operator unrolls at release, and a
				// coin a plan names whatever it does: its holder is away on the
				// plan. A pass on which a coin's step failed sweeps nothing: the
				// sweep would take the branch that coin is still on.
				let unrolled = self.unroll_live(round, b, now, !self.config.unroll_at_release, Some(prefetch)).await?;
				if !unrolled.sweep_may_follow() {
					log::warn!("watcher: the batch at output {} of round {} is not swept on this pass: the step of {} live coin(s) of it \
						failed, and a sweep would take what they rest on", b.vout, round.round_id, unrolled.failed);
					return Ok(());
				}
				let raw = (at.txid.to_byte_array(), at.vout);
				let mut token_live_verified = false;
				if prefetched_valid && self.finality.disconnect_gen() == prefetch.gen_before {
					if prefetch.released_token_spending.contains(&raw) {
						if self.spending(&at).await? {
							return Ok(());
						}
						if !self.confirmed(at).await? {
							return Ok(());
						}
						token_live_verified = true;
					} else if prefetch.released_token_confirmed_spent.contains(&raw) {
						return Ok(());
					} else if prefetch.released_token_unspent.get(&raw).is_some_and(|opt| opt.is_some_and(|c| c > 0)) {
						// Positive confirmation hint; re-verified live before any sweep publish.
					} else {
						if !self.confirmed(at).await? || self.spending(&at).await? {
							return Ok(());
						}
						token_live_verified = true;
					}
				} else {
					if !self.confirmed(at).await? || self.spending(&at).await? {
						return Ok(());
					}
					token_live_verified = true;
				}
				// Always require token notice maturity BEFORE entering `sweepable()`
				// (including `checkpoints_sweepable()`), using the same-generation
				// tip MTP and prefetched parent block MTP strictly as a fast positive
				// check for already-matured tokens under unchanged `disconnect_gen`
				// while falling back to live `self.waited()` for any immature,
				// unindexed, or rolled-back token.
				let notice_prefetched_met = prefetched_valid
					&& self.finality.disconnect_gen() == prefetch.gen_before
					&& prefetch.tip_mtp.zip(prefetch.released_token_parent_mtp.get(&at.txid.to_byte_array()))
						.is_some_and(|(tip_mtp, &base_mtp)| tip_mtp >= base_mtp.saturating_add(schedule.notice.seconds() as u64));
				if !notice_prefetched_met {
					if !token_live_verified && (!self.confirmed(at).await? || self.spending(&at).await?) {
						return Ok(());
					}
					if !self.waited(at.txid, schedule.notice).await? {
						return Ok(());
					}
				}
				let swept: Vec<_> = self.sweepable(round, b, &schedule, wanted_tokens, checkpoint_index, prefetch).await?
					.into_iter()
					.filter(|s| s.value > 0)
					.collect();
				if swept.is_empty() {
					return Ok(());
				}
				// Re-verify `unroll_live` strictly against live DB state right
				// before publishing any sweep (matching scalar unprefetched
				// traversal semantics). Abort this pass's sweep only if a live
				// coin's step failed or actually published a new transaction
				// (which may have spent an output already gathered in `swept`),
				// not merely when `bring_on_chain` returned `Ok(())` as a no-op
				// on an already-unrolling or already-spent branch.
				let acted_before_live = self.acted.load(std::sync::atomic::Ordering::SeqCst);
				let live_unrolled = self.unroll_live(round, b, now, !self.config.unroll_at_release, None).await?;
				let live_published = self.acted.load(std::sync::atomic::Ordering::SeqCst) != acted_before_live;
				if !live_unrolled.sweep_may_follow() || live_published {
					if !live_unrolled.sweep_may_follow() {
						log::warn!("watcher: the batch at output {} of round {} is not swept on this pass: the live re-check step of {} live coin(s) of it \
							failed, and a sweep would take what they rest on", b.vout, round.round_id, live_unrolled.failed);
					}
					return Ok(());
				}
				// Re-check token confirmation, spending, and notice live right
				// before sweep construction in case a rollback occurred during
				// `sweepable()` or the live unroll pass.
				if !self.confirmed(at).await? || self.spending(&at).await? || !self.waited(at.txid, schedule.notice).await? {
					return Ok(());
				}
				let held = swept_totals(&swept)?;
				// A burn-only batch: each swept output is burned whole at its
				// own index, and a coin of a non-burned asset pays the fee
				// (preferring assets outside `held`, falling back to non-burned
				// held fee assets so a cross-asset checkpoint never strands the batch).
				if b.burn {
					let batch_asset = AssetId::from_byte_array(b.asset);
					let fee_assets = self.non_burned_fee_assets(Some(batch_asset), Some(&held)).await?;
					let (sw, coin, fee) = self.wallet.with_fee_coin(&fee_assets, |src| {
						let sw = sweep_tx(&schedule, at, &swept, &[], src).map_err(|e| e.to_string())?;
						let t = sw.clone().finish(&vec![dummy_sig(); sw.leaves.len()]).map_err(|e| e.to_string())?.tx;
						let w: Vec<usize> = fee_input(&t, src).into_iter().collect();
						Ok((sw, t.txid(), sized(t, &w)))
					}).await?;
					let mut sigs = Vec::with_capacity(sw.leaves.len());
					for i in 0..sw.leaves.len() {
						sigs.push(self.operator_sig(&sw.tx, &sw.prevouts, i, &sw.leaves[i]).await?);
					}
					let n = sw.tx.input.len();
					let u = sw.finish(&sigs).map_err(build("the burn"))?;
					self.publish(Ready { tx: u.tx, wallet: vec![(n - 1, coin)], fee: Some(fee) }, "sweep", subject,
						format!("{} output(s) of the burn-only batch at output {} of round {}, {} burned", swept.len(), b.vout,
							round.round_id, format_held(&held))).await?;
					return Ok(());
				}
				// Swept checkpoints from cross-asset transfers or resting-order fills
				// inherit this batch's sweep token while holding another asset, so the
				// payout must preserve each asset's own total.
				let pay = self.payout_all(&held, &[], |outs, fee| {
					let sw = sweep_tx(&schedule, at, &swept, outs, fee).map_err(|e| e.to_string())?;
					let t = sw.clone().finish(&vec![dummy_sig(); sw.leaves.len()]).map_err(|e| e.to_string())?.tx;
					Ok((sw, t))
				}).await?;
				let sw = pay.made;
				let mut sigs = Vec::with_capacity(sw.leaves.len());
				for i in 0..sw.leaves.len() {
					sigs.push(self.operator_sig(&sw.tx, &sw.prevouts, i, &sw.leaves[i]).await?);
				}
				let n = sw.tx.input.len();
				let u = sw.finish(&sigs).map_err(build("the sweep"))?;
				let wallet = pay.fee_coin.map(|c| (n - 1, c)).into_iter().collect();
				self.publish(Ready { tx: u.tx, wallet, fee: Some(pay.fee) }, "sweep", subject,
					format!("{} output(s) of the batch at output {} of round {}, {}", swept.len(), b.vout, round.round_id,
						format_held(&held))).await?;
			},
		}
		Ok(())
	}

	/// Brings every live coin of the released batch on the chain under its
	/// holder's key, one step a coin a pass: each leaf of the batch, and each
	/// coin resting on one through transfers, that is live, not on the chain,
	/// not given up to a participation (its forfeit stored), not an `htlc-1`
	/// leaf (its payment's own paths settle it) and not a claim leaf of a
	/// distribution (which goes back to its payer). A leaf a plan's step made
	/// whose holder has not handed over its unroll authorisations is brought
	/// by the operator's own ([`Self::plan_leaf_coin`]). Paid from each
	/// output's reserve where the node accepts the batch's asset, else from a
	/// wallet coin.
	///
	/// With `plans_only` (the operator does not unroll at release), only the
	/// coins a plan names that way ([`crate::plans::brought_at_release`]):
	/// a sweep would leave their holders, away on the plan, to claim them as
	/// owed. Returns how many coins it brought, and how many of those it
	/// tried failed (a fee, the signer, the chain), for which no sweep
	/// follows on this pass ([`Unrolled::sweep_may_follow`]).
	async fn unroll_live(&self, round: &RoundRow, b: &crate::store::BatchRow, now: MedianTime, plans_only: bool,
		prefetch: Option<&ExpiryPrefetch>)
		-> Result<Unrolled, WatcherError>
	{
		let mut unrolled = Unrolled::default();
		let key = (round.round_id, b.vout);
		let owned_leaves;
		let (leaves, use_dist_prefetch) = match prefetch.filter(|p| {
			self.finality.disconnect_gen() == p.gen_before && p.released_queried_batches.contains(&key)
		}) {
			Some(p) => match p.released_leaves_by_batch.get(&key) {
				Some(l) => (l.as_slice(), true),
				None => return Ok(unrolled),
			},
			None => match self.store.batch(&round.txid, b.vout).await? {
				Some((_, l)) => {
					owned_leaves = l;
					(owned_leaves.as_slice(), false)
				},
				None => return Ok(unrolled),
			},
		};
		let mut stack = vec![];
		for bl in leaves {
			let is_dist = if use_dist_prefetch {
				prefetch.expect("checked above").released_dist_ids.contains(&bl.participation_id)
			} else {
				self.store.is_distribution(&bl.participation_id).await?
			};
			if !is_dist {
				stack.push(bl.leaf_id);
			}
		}
		let mut visited = HashSet::new();
		while let Some(leaf) = stack.pop() {
			if !visited.insert(leaf) {
				continue;
			}
			let active_prefetch = prefetch.filter(|p| self.finality.disconnect_gen() == p.gen_before);
			let mut used_prefetch = false;
			let owned_row;
			let row = if let Some(p) = active_prefetch.filter(|p| p.unroll_queried_leaves.contains(&leaf)) {
				match p.unroll_leaves.get(&leaf) {
					// Never trust prefetched `Pending` (can credit to `Live` mid-pass
					// without a disconnect); re-read live from the store.
					Some(r) if r.state != LeafState::Pending => {
						used_prefetch = true;
						r
					},
					_ => match self.store.leaf(&leaf).await? {
						Some(r) => {
							owned_row = r;
							&owned_row
						},
						None => continue,
					},
				}
			} else {
				match self.store.leaf(&leaf).await? {
					Some(r) => {
						owned_row = r;
						&owned_row
					},
					None => continue,
				}
			};
			match row.state {
				LeafState::Live => {},
				LeafState::Spent => {
					if let Some(p) = active_prefetch.filter(|p| p.unroll_queried_transfers.contains(&leaf)) {
						if let Some(outs) = p.unroll_transfer_outputs.get(&leaf) {
							stack.extend(outs.iter().copied());
						}
					} else {
						stack.extend(self.store.transfer_outputs_of(&leaf).await?);
					}
					continue;
				},
				_ => continue,
			}
			let sighted = if let Some(p) = active_prefetch.filter(|p| p.unroll_queried_scripts.contains(&row.script_pubkey)) {
				match p.unroll_script_sightings.get(&row.script_pubkey) {
					Some(&true) => true,
					None => {
						used_prefetch = true;
						false
					},
					Some(&false) => !self.store.sightings_of(&row.script_pubkey).await?.is_empty(),
				}
			} else {
				!self.store.sightings_of(&row.script_pubkey).await?.is_empty()
			};
			if sighted {
				continue;
			}
			let has_forfeit = if let Some(p) = active_prefetch.filter(|p| p.unroll_queried_live.contains(&leaf)) {
				match p.unroll_live_forfeits.get(&leaf) {
					// Only a Final + released forfeit cannot become Lost or Void without a disconnect.
					Some((RoundState::Final, true)) => true,
					Some(_) => self.live_forfeit(&leaf).await?.is_some(),
					None => {
						used_prefetch = true;
						false
					},
				}
			} else {
				self.live_forfeit(&leaf).await?.is_some()
			};
			if has_forfeit {
				continue;
			}
			let planned = plans_only && crate::plans::brought_at_release(&self.store, &leaf).await?;
			if !unrolls_at_release(!plans_only, planned) {
				if used_prefetch && plans_only {
					if let Some(live_row) = self.store.leaf(&leaf).await? {
						if live_row.state == LeafState::Spent {
							stack.extend(self.store.transfer_outputs_of(&leaf).await?);
						}
					}
				}
				continue;
			}
			// Prefetch is strictly a negative fast-path filter: re-verify live
			// state, sightings, and forfeits before bringing any coin on-chain.
			if used_prefetch {
				let Some(live_row) = self.store.leaf(&leaf).await? else { continue };
				if live_row.state != LeafState::Live {
					if live_row.state == LeafState::Spent {
						stack.extend(self.store.transfer_outputs_of(&leaf).await?);
					}
					continue;
				}
				if !self.store.sightings_of(&live_row.script_pubkey).await?.is_empty()
					|| self.live_forfeit(&leaf).await?.is_some()
				{
					continue;
				}
			}
			let r = async {
				let coin = self.coin_or_plan_leaf(&leaf).await?;
				if coin.leaf.htlc.is_some() {
					return Ok(false);
				}
				self.bring_on_chain(&coin, now).await.map(|_| true)
			}.await;
			unrolled.note(Self::item(&format!("the unroll of coin {} of the released batch at output {} of round {}", hex(&leaf), b.vout,
				round.round_id), r)?);
		}
		if unrolled.brought > 0 {
			log::info!("watcher: the batch at output {} of round {} is released: {} live coin(s) brought a step nearer the chain, \
				each under its holder's key", b.vout, round.round_id, unrolled.brought);
		}
		Ok(unrolled)
	}

	/// The coin `leaf` the server holds, resolved ([`Self::coin`]); a leaf a
	/// plan's step made whose holder has not handed over its unroll
	/// authorisations (its record empty) by the operator's own
	/// ([`Self::plan_leaf_coin`]).
	async fn coin_or_plan_leaf(&self, leaf: &[u8; 32]) -> Result<ValidCoin, WatcherError> {
		match crate::plans::unhanded_step_leaf(&self.store, leaf).await? {
			Some(preimage) => self.plan_leaf_coin(leaf, preimage).await,
			None => self.coin(leaf).await,
		}
	}

	/// The outputs of the batch a sweep can take now: the batch output, and
	/// every node, entry and checkpoint of it on the chain, unspent, past its
	/// own notice, that no transaction of the watcher's spends.
	async fn sweepable(&self, round: &RoundRow, b: &crate::store::BatchRow, schedule: &ClockSchedule,
		wanted_tokens: &HashSet<AssetId>,
		checkpoint_index: &mut Option<HashMap<AssetId, Vec<(OutPoint, ValidCoin)>>>,
		prefetch: &ExpiryPrefetch) -> Result<Vec<Sweepable>, WatcherError>
	{
		if b.kind == arca_covenant::BatchKind::Accumulator {
			return self.accumulator_sweepable(round, b, schedule, wanted_tokens, checkpoint_index).await;
		}
		let key = (round.round_id, b.vout);
		let mut out: Vec<Sweepable> = vec![];
		let mut seen: HashSet<OutPoint> = HashSet::new();
		let batch = OutPoint::new(txid_of(&round.txid), b.vout);
		let batch_raw = (round.txid, b.vout);
		let snap_valid = self.finality.disconnect_gen() == prefetch.gen_before
			&& prefetch.released_queried_trees.contains(&key);
		if snap_valid {
			let pref_seen = prefetch.released_tree_sightings.get(&key).map(Vec::as_slice).unwrap_or(&[]);
			let all_confirmed_spent = tree_outputs_all_confirmed_spent(
				batch_raw, pref_seen, &prefetch.released_tree_confirmed_spent, false,
			);
			if all_confirmed_spent {
				seen.insert(batch);
				for s in pref_seen {
					seen.insert(OutPoint::new(txid_of(&s.txid), s.vout));
				}
				self.checkpoints_sweepable(schedule, wanted_tokens, &mut out, &mut seen, checkpoint_index).await?;
				return Ok(out);
			}
		}
		let tree = self.tree(round, b.vout).await?;
		let root = tree.root();
		if !(self.finality.disconnect_gen() == prefetch.gen_before
			&& prefetch.released_tree_confirmed_spent.contains(&batch_raw))
			&& self.confirmed(batch).await? && !self.spending(&batch).await?
		{
			out.extend(root.policy.sweepable(batch, root.value));
		}
		seen.insert(batch);
		let fresh_sightings;
		let sightings = if self.finality.disconnect_gen() == prefetch.gen_before
			&& prefetch.released_queried_trees.contains(&key)
		{
			prefetch.released_tree_sightings.get(&key).map(Vec::as_slice).unwrap_or(&[])
		} else {
			fresh_sightings = self.store.tree_sightings(round.round_id, b.vout).await?;
			fresh_sightings.as_slice()
		};
		for s in sightings {
			let op = OutPoint::new(txid_of(&s.txid), s.vout);
			if out.len() >= self.config.max_sweep_inputs || !seen.insert(op) {
				continue;
			}
			if self.finality.disconnect_gen() == prefetch.gen_before
				&& prefetch.released_tree_confirmed_spent.contains(&(s.txid, s.vout))
			{
				continue;
			}
			if !self.confirmed(op).await? || self.spending(&op).await? || !self.waited(op.txid, schedule.notice).await? {
				continue;
			}
			let item = match s.kind {
				TreeScriptKind::Node => tree.levels().get(s.level as usize).and_then(|l| l.get(s.idx as usize))
					.and_then(|n| n.policy.sweepable(op, n.value)),
				TreeScriptKind::Entry => tree.leaves().get(s.idx as usize).and_then(|l| l.entry.sweepable(op, l.entry_value)),
			};
			out.extend(item);
		}
		self.checkpoints_sweepable(schedule, wanted_tokens, &mut out, &mut seen, checkpoint_index).await?;
		Ok(out)
	}

	/// The outputs of an accumulator batch a sweep can take now: the batch
	/// output where its exits have left it, and every entry an exit paid,
	/// unspent, past its own notice, and the checkpoints of its coins; none
	/// that a transaction of the watcher's spends.
	async fn accumulator_sweepable(&self, round: &RoundRow, b: &crate::store::BatchRow, schedule: &ClockSchedule,
		wanted_tokens: &HashSet<AssetId>,
		checkpoint_index: &mut Option<HashMap<AssetId, Vec<(OutPoint, ValidCoin)>>>)
		-> Result<Vec<Sweepable>, WatcherError>
	{
		let acc = self.accumulator(round, b.vout).await?;
		let mut out: Vec<Sweepable> = vec![];
		let mut seen: HashSet<OutPoint> = HashSet::new();
		if let Some((at, state, value)) = self.accumulator_now(round, b.vout, &acc).await? {
			if self.confirmed(at).await? && !self.spending(&at).await? {
				out.extend(state.sweepable(at, (acc.params().asset, value)));
			}
			seen.insert(at);
		}
		for s in self.store.tree_sightings(round.round_id, b.vout).await? {
			let op = OutPoint::new(txid_of(&s.txid), s.vout);
			if out.len() >= self.config.max_sweep_inputs || s.kind != TreeScriptKind::Entry || !seen.insert(op) {
				continue;
			}
			if !self.confirmed(op).await? || self.spending(&op).await? || !self.waited(op.txid, schedule.notice).await? {
				continue;
			}
			out.extend(acc.leaves().get(s.idx as usize).and_then(|l| l.entry.sweepable(op, l.entry_value)));
		}
		self.checkpoints_sweepable(schedule, wanted_tokens, &mut out, &mut seen, checkpoint_index).await?;
		Ok(out)
	}

	/// Builds the per-pass index of confirmed, unspent, non-spending spent-coin
	/// checkpoints grouped by their batch's sweep token so `checkpoints_sweepable`
	/// does O(1) lookup per batch instead of scanning every checkpoint sighting
	/// across the database on every batch in `expiries()`.
	///
	/// Filters out already-known dead sightings (via `dead_sightings` without
	/// pruning unrelated leaf entries), skips checkpoints cached as having no
	/// sweep or a non-target sweep token, and batches remaining `gettxout`
	/// confirmation checks in `SIGHTING_BATCH` chunks.
	async fn load_checkpoint_index(&self, wanted_tokens: &HashSet<AssetId>)
		-> Result<HashMap<AssetId, Vec<(OutPoint, ValidCoin)>>, WatcherError>
	{
		let mut by_token: HashMap<AssetId, Vec<(OutPoint, ValidCoin)>> = HashMap::new();
		if wanted_tokens.is_empty() {
			return Ok(by_token);
		}
		let tip_snapshot = match self.finality.synced_tip_and_disconnect_gen().await {
			Ok(pair) => Some(pair),
			Err(e) => {
				log::warn!("watcher: skipping dead-sighting cache in checkpoint index (tip snapshot failed: {})", e);
				None
			},
		};
		let checkpoints: Vec<([u8; 32], [u8; 32], u32)> = self.store.spent_coin_sightings().await?
			.into_iter()
			.filter_map(|(kind, leaf_id, txid, vout)| (kind == ScriptKind::Checkpoint).then_some((leaf_id, txid, vout)))
			.collect();
		if checkpoints.is_empty() {
			return Ok(by_token);
		}
		let now = Instant::now();
		let gen_now = self.finality.disconnect_gen();
		let live_candidates = if tip_snapshot.is_some() {
			let mut dead = self.dead_sightings.lock().unwrap_or_else(|e| e.into_inner());
			dead.filter_subset(gen_now, now, checkpoints, |(_, txid, vout)| (*txid, *vout))
		} else {
			checkpoints
		};
		let to_check = {
			let mut sweeps = self.checkpoint_sweeps.lock().unwrap_or_else(|e| e.into_inner());
			sweeps.select_checkpoint_candidates(gen_now, now, live_candidates, wanted_tokens)
		};
		if to_check.is_empty() {
			return Ok(by_token);
		}
		for chunk in to_check.chunks(SIGHTING_BATCH) {
			let ops: Vec<OutPoint> = chunk.iter().map(|(_, op)| *op).collect();
			let batch_res = self.finality.call(move |c| c.unspent_batch(&ops, true)).await;
			let confirmed_flags: Vec<bool> = match batch_res {
				Ok(v) if v.len() == chunk.len() => v.into_iter().map(|u| u.is_some_and(|c| c > 0)).collect(),
				Ok(v) => {
					log::warn!(
						"watcher: checkpoint index unspent_batch returned {} entries for {} outpoints; falling back to per-item checks",
						v.len(), chunk.len(),
					);
					let mut per_item = Vec::with_capacity(chunk.len());
					for (_, op) in chunk {
						per_item.push(self.confirmed(*op).await?);
					}
					per_item
				},
				Err(e) => {
					log::warn!("watcher: checkpoint index unspent_batch failed ({}); falling back to per-item checks", e);
					let mut per_item = Vec::with_capacity(chunk.len());
					for (_, op) in chunk {
						per_item.push(self.confirmed(*op).await?);
					}
					per_item
				},
			};
			for ((leaf_id, op), is_confirmed) in chunk.iter().zip(confirmed_flags) {
				if !is_confirmed || self.spending(op).await? {
					continue;
				}
				let coin = match self.coin(leaf_id).await {
					Ok(c) => c,
					Err(_) => continue,
				};
				let sweep_token = coin.checkpoint().sweep.map(|s| s.token);
				if self.finality.disconnect_gen() == gen_now {
					let mut sweeps = self.checkpoint_sweeps.lock().unwrap_or_else(|e| e.into_inner());
					sweeps.insert(gen_now, Instant::now(), *leaf_id, sweep_token);
				}
				if let Some(token) = sweep_token.filter(|t| wanted_tokens.contains(t)) {
					by_token.entry(token).or_default().push((*op, coin));
				}
			}
		}
		Ok(by_token)
	}

	/// Adds to `out` every checkpoint of a coin from the batch of
	/// `schedule`'s token that a sweep can take now.
	async fn checkpoints_sweepable(&self, schedule: &ClockSchedule, wanted_tokens: &HashSet<AssetId>,
		out: &mut Vec<Sweepable>, seen: &mut HashSet<OutPoint>,
		checkpoint_index: &mut Option<HashMap<AssetId, Vec<(OutPoint, ValidCoin)>>>)
		-> Result<(), WatcherError>
	{
		if out.len() >= self.config.max_sweep_inputs {
			return Ok(());
		}
		if checkpoint_index.is_none() {
			*checkpoint_index = Some(self.load_checkpoint_index(wanted_tokens).await?);
		}
		let Some(candidates) = checkpoint_index.as_ref().and_then(|m| m.get(&schedule.token)) else {
			return Ok(());
		};
		for (op, coin) in candidates {
			if out.len() >= self.config.max_sweep_inputs {
				break;
			}
			if !seen.insert(*op) {
				continue;
			}
			if self.spending(op).await? || !self.waited(op.txid, schedule.notice).await? {
				continue;
			}
			let op = *op;
			let t = self.finality.call(move |c| c.transaction(&op.txid)).await.map_err(|e| WatcherError::Chain(e.to_string()))?;
			let Some(o) = t.as_ref().and_then(|tx| tx.output.get(op.vout as usize)) else {
				continue;
			};
			let Some((a, v)) = o.asset.explicit().zip(o.value.explicit()) else {
				log::warn!("watcher: skipping checkpoint {} for coin {}: non-explicit asset or value", op, coin.id);
				continue;
			};
			if a != coin.asset || a == schedule.token || v == 0 {
				log::warn!(
					"watcher: skipping checkpoint {} for coin {}: unexpected output asset/value (got {} of {}, expected non-zero {})",
					op, coin.id, v, a, coin.asset,
				);
				continue;
			}
			let Some(cp) = self.checkpoint_policy_for_output(op, coin, &o.script_pubkey).await? else {
				continue;
			};
			out.extend(cp.sweepable(op, a, v));
		}
		Ok(())
	}

	/// Resolves the exact [`arca_covenant::CheckpointPolicy`] matching an
	/// on-chain checkpoint output `spk`, checking the plain checkpoint first
	/// and falling back to the spending transfer's `ValidInput` for
	/// `checkpoint_exit` or `lock` checkpoints. Logs a single warning when
	/// the output cannot be matched or resolved.
	async fn checkpoint_policy_for_output(
		&self,
		op: OutPoint,
		coin: &ValidCoin,
		spk: &Script,
	) -> Result<Option<arca_covenant::CheckpointPolicy>, WatcherError> {
		let plain = coin.checkpoint();
		if plain.script_pubkey() == *spk {
			return Ok(Some(plain));
		}
		let Some(transfer_id) = self.store.spent_by_transfer(&coin.id.0).await? else {
			log::warn!(
				"watcher: skipping checkpoint {} for coin {}: on-chain script does not match plain checkpoint and no spending transfer is recorded",
				op, coin.id,
			);
			return Ok(None);
		};
		match self.transfer_parts(&transfer_id).await {
			Ok((inputs, _)) => match inputs
				.into_iter()
				.find(|i| i.coin.id == coin.id && i.checkpoint.script_pubkey() == *spk)
			{
				Some(i) => Ok(Some(i.checkpoint)),
				None => {
					log::warn!(
						"watcher: skipping checkpoint {} for coin {}: on-chain script does not match spending transfer {} checkpoint policy",
						op, coin.id, hex(&transfer_id),
					);
					Ok(None)
				},
			},
			Err(WatcherError::Store(e)) => Err(WatcherError::Store(e)),
			Err(e) => {
				log::warn!(
					"watcher: skipping checkpoint {} for coin {}: failed to resolve spending transfer {}: {}",
					op, coin.id, hex(&transfer_id), e,
				);
				Ok(None)
			},
		}
	}

	// -----------------------------------------------------------------------
	// 7. Reclaim
	// -----------------------------------------------------------------------

	/// Prefetches all lowest-node releases for cached tree batches in `keys` in
	/// one SQL statement, returning the set of prefetched `node_hash`es and their
	/// release rows. Uncached trees fall back cleanly inside [`Self::slots`].
	async fn prefetch_tree_releases(&self, keys: &[(i64, u32)])
		-> Result<(HashSet<[u8; 32]>, HashMap<[u8; 32], Vec<crate::store::ReleaseRow>>), WatcherError>
	{
		let node_hashes: Vec<[u8; 32]> = {
			let trees = self.trees.lock().await;
			let mut hashes = Vec::new();
			let mut seen = HashSet::new();
			for key in keys {
				if let Some(tree) = trees.get(key) {
					for node in &tree.levels()[0] {
						let h = node.policy.children_hash();
						if seen.insert(h) {
							hashes.push(h);
						}
					}
				}
			}
			hashes
		};
		if node_hashes.is_empty() {
			return Ok((HashSet::new(), HashMap::new()));
		}
		let rows = self.store.releases_batch(&node_hashes).await?;
		let fetched: HashSet<[u8; 32]> = node_hashes.into_iter().collect();
		Ok((fetched, rows))
	}

	/// Chunk-scoped bounded BFS read-ahead of [`crate::store::CoinReads`] for
	/// delegated tree batches so [`Self::slots`] filters out non-consenting
	/// RECLAIM-D nodes via [`crate::delegations::node_consents_with`] without
	/// per-leaf DB round-trips. Returns `Ok(None)` if `disconnect_gen` advances
	/// relative to `gen_before` so callers fall back to live scalar reads.
	async fn prefetch_delegation_coins(
		&self,
		delegated_trees: &[((i64, u32), u16)],
		leaves_by_batch: &HashMap<(i64, u32), Vec<crate::store::BatchLeafRow>>,
		fetched_nodes: &HashSet<[u8; 32]>,
		releases_by_node: &HashMap<[u8; 32], Vec<crate::store::ReleaseRow>>,
		gen_before: u64,
	) -> Result<Option<crate::store::CoinReads>, WatcherError> {
		use crate::delegations::steps_from;
		if delegated_trees.is_empty() || self.finality.disconnect_gen() != gen_before {
			return Ok(None);
		}
		let (next, given): (BTreeMap<[u8; 32], BTreeSet<usize>>, HashMap<usize, usize>) = {
			let trees = self.trees.lock().await;
			let mut next: BTreeMap<[u8; 32], BTreeSet<usize>> = BTreeMap::new();
			let mut given: HashMap<usize, usize> = HashMap::new();
			let mut unit_id = 0usize;
			for &(key, radix) in delegated_trees {
				let Some(leaves) = leaves_by_batch.get(&key) else { continue };
				if let Some(tree) = trees.get(&key) {
					for node in &tree.levels()[0] {
						if !node.policy.delegated() {
							continue;
						}
						let hash = node.policy.children_hash();
						if fetched_nodes.contains(&hash) {
							let rows = releases_by_node.get(&hash).map(Vec::as_slice).unwrap_or(&[]);
							let all_direct = node.leaves.clone().all(|i| {
								leaves.get(i).is_some_and(|l| rows.iter().any(|r| r.leaf_id == l.leaf_id))
							});
							if all_direct {
								continue;
							}
						}
						let uid = unit_id;
						unit_id += 1;
						for i in node.leaves.clone() {
							if let Some(l) = leaves.get(i) {
								next.entry(l.leaf_id).or_default().insert(uid);
								*given.entry(uid).or_default() += 1;
							}
						}
					}
				} else {
					// Cold cache: group leaves into lowest-node-sized units by
					// batch radix so each node shares one `WALK_READS` budget.
					let width = (radix as usize).max(1);
					for group in leaves.chunks(width) {
						let uid = unit_id;
						unit_id += 1;
						for l in group {
							next.entry(l.leaf_id).or_default().insert(uid);
							*given.entry(uid).or_default() += 1;
						}
					}
				}
			}
			(next, given)
		};
		if next.is_empty() {
			return Ok(None);
		}
		let coins = std::sync::Mutex::new(crate::store::CoinReads::default());
		let ok = prefetch_delegation_bfs(
			next,
			given,
			SIGHTING_BATCH,
			MAX_DELEGATION_PREFETCH_COINS,
			gen_before,
			|| self.finality.disconnect_gen(),
			|ids| {
				let store = &self.store;
				let coins = &coins;
				async move {
					let fetched = store.coin_reads(&ids).await?;
					let mut guard = coins.lock().unwrap_or_else(|e| e.into_inner());
					guard.extend(fetched);
					let out = ids.into_iter().map(|id| {
						let steps = steps_from(&guard, &id);
						(id, steps)
					}).collect();
					Ok(out)
				}
			},
		).await?;
		if !ok {
			return Ok(None);
		}
		Ok(Some(coins.into_inner().unwrap_or_else(|e| e.into_inner())))
	}

	/// Reclaims every lowest node on the chain whose owners have all
	/// released it, and with `reclaim_early` unrolls toward them through
	/// nodes all of whose owners have. A reclaim (a tree's, or an
	/// accumulator batch's release of slots) that waits on an atom of a
	/// connector asset leaves [`Step::Retry`]: the atom's issuance, and its
	/// return to the wallet in a reclaim, confirm touching no batch waiting
	/// on it, so the batch is read again on every pass until the reclaim
	/// goes out.
	async fn reclaims(&self, now: MedianTime, batches: &[(RoundRow, crate::store::BatchRow)])
		-> Result<(BTreeSet<(i64, u32)>, HashSet<(i64, u32)>, u64), WatcherError>
	{
		let mut active = BTreeSet::new();
		let mut spent_zero_entry_trees: HashSet<(i64, u32)> = HashSet::new();
		let reclaim_gen = self.finality.disconnect_gen();
		let final_batches: Vec<&(RoundRow, crate::store::BatchRow)> = batches.iter().filter(|(r, _)| r.state == RoundState::Final).collect();
		for chunk in final_batches.chunks(SIGHTING_BATCH) {
			let tree_keys: Vec<(i64, u32)> = chunk.iter()
				.filter(|(_, b)| b.kind == arca_covenant::BatchKind::Tree)
				.map(|(r, b)| (r.round_id, b.vout))
				.collect();
			// Capture disconnect_gen BEFORE reading tree sightings and
			// batch-checking confirmed-spent candidate outpoints so any
			// rollback invalidates both snapshots and falls back to live
			// scalar checks. Only outputs proven confirmed on the active
			// chain (`confirmed_txs`) and absent from the confirmed UTXO
			// set (`unspent_batch(..., false)`) enter `confirmed_spent`, so
			// neither unconfirmed outputs nor mempool evictions can produce
			// a false-negative skip.
			let gen_before = self.finality.disconnect_gen();
			let sightings_by_batch = self.store.tree_sightings_batch(&tree_keys).await?;
			let mut candidate_ops: Vec<OutPoint> = Vec::new();
			let mut seen_ops: HashSet<([u8; 32], u32)> = HashSet::new();
			let mut candidate_txids: Vec<Txid> = Vec::new();
			let mut seen_txids: HashSet<[u8; 32]> = HashSet::new();
			for &(round, b) in chunk {
				if b.kind != arca_covenant::BatchKind::Tree {
					continue;
				}
				let root_raw = (round.txid, b.vout);
				if seen_ops.insert(root_raw) {
					let txid = txid_of(&round.txid);
					candidate_ops.push(OutPoint::new(txid, b.vout));
					if seen_txids.insert(round.txid) {
						candidate_txids.push(txid);
					}
				}
				if let Some(seen) = sightings_by_batch.get(&(round.round_id, b.vout)) {
					for s in seen {
						if s.kind == TreeScriptKind::Node {
							let raw = (s.txid, s.vout);
							if seen_ops.insert(raw) {
								let txid = txid_of(&s.txid);
								candidate_ops.push(OutPoint::new(txid, s.vout));
								if seen_txids.insert(s.txid) {
									candidate_txids.push(txid);
								}
							}
						}
					}
				}
			}
			let mut confirmed_txids: HashSet<[u8; 32]> = HashSet::new();
			for tx_chunk in candidate_txids.chunks(SIGHTING_BATCH) {
				let batch_txids = tx_chunk.to_vec();
				match self.finality.call(move |c| c.confirmed_txs(&batch_txids)).await {
					Ok(v) if v.len() == tx_chunk.len() => {
						for (txid, confirmed) in tx_chunk.iter().zip(v) {
							if confirmed {
								confirmed_txids.insert(txid.to_byte_array());
							}
						}
					},
					Ok(v) => {
						log::warn!(
							"watcher: reclaim confirmed_txs returned {} entries for {} txids; falling back to per-item checks",
							v.len(), tx_chunk.len(),
						);
					},
					Err(e) => {
						log::warn!("watcher: reclaim confirmed_txs failed ({}); falling back to per-item checks", e);
					},
				}
			}
			let confirmed_ops: Vec<OutPoint> = candidate_ops.into_iter()
				.filter(|op| confirmed_txids.contains(&op.txid.to_byte_array()))
				.collect();
			let mut confirmed_spent: HashSet<([u8; 32], u32)> = HashSet::new();
			for op_chunk in confirmed_ops.chunks(SIGHTING_BATCH) {
				let batch_ops = op_chunk.to_vec();
				match self.finality.call(move |c| c.unspent_batch(&batch_ops, false)).await {
					Ok(v) if v.len() == op_chunk.len() => {
						for (op, status) in op_chunk.iter().zip(v) {
							if status.is_none() {
								confirmed_spent.insert((op.txid.to_byte_array(), op.vout));
							}
						}
					},
					Ok(v) => {
						log::warn!(
							"watcher: reclaim unspent_batch returned {} entries for {} outpoints; falling back to per-item checks",
							v.len(), op_chunk.len(),
						);
					},
					Err(e) => {
						log::warn!("watcher: reclaim unspent_batch failed ({}); falling back to per-item checks", e);
					},
				}
			}
			// Tree batches whose root and every sighted Node are already
			// confirmed-spent cannot be reclaimed or unrolled further, so skip
			// loading their leaves, building their Taproot trees, and walking
			// delegated consents. Those with zero Entry sightings can also be
			// skipped by early (`owed_only`) collection in the same pass.
			let mut skip_reclaim: HashSet<(i64, u32)> = HashSet::new();
			if self.finality.disconnect_gen() == gen_before {
				for &(round, b) in chunk {
					if b.kind != arca_covenant::BatchKind::Tree {
						continue;
					}
					let key = (round.round_id, b.vout);
					let seen = sightings_by_batch.get(&key).map(Vec::as_slice).unwrap_or(&[]);
					let all_nodes_confirmed_spent = tree_outputs_all_confirmed_spent(
						(round.txid, b.vout), seen, &confirmed_spent, true,
					);
					if all_nodes_confirmed_spent {
						skip_reclaim.insert(key);
						if gen_before == reclaim_gen
							&& !seen.iter().any(|s| s.kind == TreeScriptKind::Entry)
						{
							spent_zero_entry_trees.insert(key);
						}
					}
				}
			}
			let live_tree_keys: Vec<(i64, u32)> = tree_keys.iter().copied()
				.filter(|k| !skip_reclaim.contains(k))
				.collect();
			let leaves_by_batch: HashMap<(i64, u32), Vec<crate::store::BatchLeafRow>> = if live_tree_keys.is_empty() {
				HashMap::new()
			} else {
				self.store.batches_of(&live_tree_keys).await?.into_iter()
					.map(|(b, l)| ((b.round_id, b.vout), l))
					.collect()
			};
			let (fetched_nodes, releases_by_node) = self.prefetch_tree_releases(&live_tree_keys).await?;
			let delegated_trees: Vec<((i64, u32), u16)> = chunk.iter()
				.filter(|(r, b)| {
					b.kind == arca_covenant::BatchKind::Tree
						&& b.delegated_reclaim
						&& !skip_reclaim.contains(&(r.round_id, b.vout))
				})
				.map(|(r, b)| ((r.round_id, b.vout), b.radix))
				.collect();
			let delegation_coins = match self.prefetch_delegation_coins(
				&delegated_trees, &leaves_by_batch, &fetched_nodes, &releases_by_node, gen_before,
			).await {
				Ok(coins) => coins,
				Err(e) => {
					log::warn!("watcher: reclaim delegation prefetch failed ({}); falling back to per-node reads", e);
					None
				},
			};
			let prefetch = ReclaimPrefetch {
				gen_before,
				fetched_nodes: &fetched_nodes,
				releases_by_node: &releases_by_node,
				confirmed_spent: &confirmed_spent,
				delegation_coins: delegation_coins.as_ref(),
			};
			for (round, b) in chunk {
				let key = (round.round_id, b.vout);
				if b.kind == arca_covenant::BatchKind::Tree
					&& self.finality.disconnect_gen() == gen_before
					&& skip_reclaim.contains(&key)
				{
					continue;
				}
				let what = format!("the reclaim of the batch at output {} of round {}", b.vout, round.round_id);
				let prefetched = leaves_by_batch.get(&key).map(Vec::as_slice);
				let prefetched_seen = sightings_by_batch.get(&key).map(Vec::as_slice).unwrap_or(&[]);
				if self.acted(what, self.reclaim_batch(
					round, b, now, prefetched, prefetched_seen, &prefetch,
				)).await? {
					active.insert(key);
				}
			}
		}
		Ok((active, spent_zero_entry_trees, reclaim_gen))
	}

	async fn reclaim_batch(
		&self,
		round: &RoundRow,
		b: &crate::store::BatchRow,
		now: MedianTime,
		prefetched_leaves: Option<&[crate::store::BatchLeafRow]>,
		prefetched_seen: &[crate::store::TreeOutput],
		prefetch: &ReclaimPrefetch<'_>,
	) -> Result<Step, WatcherError> {
		if b.kind == arca_covenant::BatchKind::Accumulator {
			return self.release_slots(round, b).await;
		}
		let owned_leaves;
		let leaves = match prefetched_leaves {
			Some(l) => l,
			None => match self.store.batch(&round.txid, b.vout).await? {
				Some((_, l)) => {
					owned_leaves = l;
					owned_leaves.as_slice()
				},
				None => return Ok(Step::Done),
			},
		};
		let tree = self.tree(round, b.vout).await?;
		let (released, consents) = self.slots(
			b, &tree, leaves, prefetch.fetched_nodes, prefetch.releases_by_node,
			prefetch.delegation_coins, prefetch.gen_before,
		).await?;
		if released.is_empty() && consents.is_empty() {
			return Ok(Step::Done);
		}
		// The lowest nodes every slot of which consents (its owner's release,
		// or its holders' through RECLAIM-D), by their leaf ranges: those the
		// watcher reclaims, and toward which it unrolls.
		let done = |n: &arca_covenant::tree::TreeNode| n.leaves.clone().all(|i| released.contains_key(&i) || consents.contains_key(&i));
		let complete: Vec<std::ops::Range<usize>> = tree.levels()[0].iter().filter(|n| done(n)).map(|n| n.leaves.clone()).collect();
		if complete.is_empty() {
			return Ok(Step::Done);
		}
		let leaf_ids: Vec<[u8; 32]> = leaves.iter().map(|l| l.leaf_id).collect();
		let fresh_seen;
		let seen = if self.finality.disconnect_gen() == prefetch.gen_before {
			prefetched_seen
		} else {
			fresh_seen = self.store.tree_sightings(round.round_id, b.vout).await?;
			fresh_seen.as_slice()
		};
		let depth = tree.levels().len();
		// A batch without a sweep never expires: its token is no output. Only
		// read the token when an upper node is actually eligible for early unroll.
		let mut expired: Option<bool> = None;
		let mut step = Step::Done;
		for level in (0..depth).rev() {
			for (k, node) in tree.levels()[level].iter().enumerate() {
				// A lowest node is reclaimed only once all of its slots
				// consent. A node above is unrolled toward any such lowest
				// node under it, whoever else rests on it: an upper node on
				// the chain puts no leaf or checkpoint of anyone's coin
				// there, so no wallet under it takes its coin home for it,
				// and each one's own exit is a step shorter.
				let toward = complete.iter().find(|c| node.leaves.start <= c.start && c.end <= node.leaves.end).map(|c| c.start);
				let wanted = if level == 0 { done(node) } else { toward.is_some() };
				if !wanted {
					continue;
				}
				let mut candidates: Vec<OutPoint> = seen.iter().filter(|s| s.kind == TreeScriptKind::Node && s.level as usize == level && s.idx as usize == k)
					.map(|s| OutPoint::new(txid_of(&s.txid), s.vout)).collect();
				if level + 1 == depth {
					candidates.push(OutPoint::new(txid_of(&round.txid), b.vout));
				}
				for op in candidates {
					let raw = (op.txid.to_byte_array(), op.vout);
					// Skip only outputs proven confirmed-created and
					// confirmed-spent under unchanged `disconnect_gen`; any
					// unconfirmed, mempool-spent, or uncached candidate
					// re-verifies both `spending` and `unspent` live right
					// before building a reclaim or unroll transaction.
					if self.finality.disconnect_gen() == prefetch.gen_before
						&& prefetch.confirmed_spent.contains(&raw)
					{
						continue;
					}
					if self.spending(&op).await? || self.unspent(op).await?.is_none() {
						continue;
					}
					if level == 0 {
						let ids = &leaf_ids[node.leaves.clone()];
						// Each slot's leaf record: the signer rebuilds the node
						// from them, and reads each coin's salt there.
						let records: Vec<Vec<u8>> = node.leaves.clone()
							.map(|i| tree.record(i).to_bytes().map_err(build("a leaf's record"))).collect::<Result<_, _>>()?;
						step = step.max(if node.leaves.clone().all(|i| released.contains_key(&i)) {
							self.reclaim_node(node, op, &released, ids, &records).await?
						} else {
							let cs: Vec<&crate::delegations::Consent> = node.leaves.clone().map(|i| &consents[&i]).collect();
							self.reclaim_node_delegated(node, op, &cs, ids, &records).await?
						});
					} else if let Some(by) = toward.filter(|_| self.config.reclaim_early) {
						let is_expired = match expired {
							Some(v) => v,
							None => {
								let schedule = ClockSchedule::decode(&b.schedule).map_err(build("the schedule"))?;
								let v = schedule.expires() && {
									let (_, spk) = self.token(round, b, schedule.token).await?;
									match schedule.place(&spk) {
										Some(TokenPlace::Clock(j)) => now.to_consensus_u32() >= schedule.expiries()[j].to_consensus_u32(),
										_ => true,
									}
								};
								expired = Some(v);
								v
							},
						};
						if !is_expired {
							self.unroll_released(node, level, depth, op, leaves, by).await?;
						}
					}
					break;
				}
			}
		}
		Ok(step)
	}

	/// Releases the slots of the accumulator batch `b` without a sweep whose
	/// owners released them, from where the batch is now: up to
	/// [`RELEASE_PLACES`] of them, lowest first, in one transaction, with an
	/// atom of each connector asset `M` their releases name, paid back to
	/// the wallet for the next. What the slots weigh is the operator's, paid
	/// to the wallet less the fee ([`Self::payout`]); a slot whose release
	/// names a round that is lost is not taken. More slots wait for the next
	/// pass, after this release.
	async fn release_slots(&self, round: &RoundRow, b: &crate::store::BatchRow) -> Result<Step, WatcherError> {
		let rows = self.store.slot_releases(round.round_id, b.vout).await?;
		if rows.is_empty() {
			return Ok(Step::Done);
		}
		let acc = self.accumulator(round, b.vout).await?;
		if !acc.policy().no_sweep() {
			return Ok(Step::Done);
		}
		let Some((at, state, held)) = self.accumulator_now(round, b.vout, &acc).await? else { return Ok(Step::Done) };
		if self.spending(&at).await? || self.unspent(at).await?.is_none() {
			return Ok(Step::Done);
		}
		// One release a slot, its latest round's first; only slots still in
		// the batch.
		let mut picked: Vec<(u16, crate::store::ReleaseRow)> = vec![];
		for (idx, r) in rows {
			let slot = u16::try_from(idx).map_err(|_| WatcherError::Build(format!("a slot {}", idx)))?;
			if state.bitmap.is_left(slot) || picked.last().is_some_and(|(s, _)| *s == slot) {
				continue;
			}
			if picked.len() == RELEASE_PLACES {
				break;
			}
			picked.push((slot, r));
		}
		if picked.is_empty() {
			return Ok(Step::Done);
		}
		let mut named: Vec<i64> = picked.iter().map(|(_, r)| r.round_id).collect();
		named.sort();
		named.dedup();
		let mut atoms: Vec<WalletCoin> = vec![];
		for r in named {
			match self.connector_atom(r).await? {
				Some(a) => atoms.push(a),
				// Its issuance out, or the atom on its way back to the
				// wallet: neither touches this batch when it confirms.
				None => return Ok(Step::Retry),
			}
		}
		let conns: Vec<(OutPoint, elements::TxOut)> = atoms.iter().map(|a| (
			OutPoint::new(txid_of(&a.txid), a.vout),
			sequentia_ext::explicit_txout(AssetAmount::new(AssetId::from_byte_array(a.asset), a.value), Script::from(a.script_pubkey.clone())),
		)).collect();
		let mut released = Vec::with_capacity(picked.len());
		for (slot, r) in &picked {
			released.push(Released {
				exit: acc.exit(*slot as usize), connector: AssetId::from_byte_array(r.connector_asset),
				signature: Signature::from_slice(&r.signature).map_err(build("a stored release"))?,
			});
		}
		let chain = self.params.chain;
		let weight = state.check_release_slots(&chain, &released).map_err(build("the releases"))?;
		let asset = acc.params().asset;
		let back = self.to_wallet().await?;
		let wallet_inputs: Vec<usize> = (1..=conns.len()).collect();
		let pay = self.payout(asset, weight, &wallet_inputs, |outs, fee| {
			let rs = state.release_tx(&chain, at, (asset, held), &released, &conns, outs, back.clone(), fee).map_err(|e| e.to_string())?;
			let t = rs.clone().finish(&dummy_sig());
			Ok((rs, t))
		}).await?;
		let rs = pay.made;
		let txid = rs.tx.txid();
		self.wallet.take(&atoms.iter().collect::<Vec<_>>(), &txid).await?;
		// Each slot's leaf record with its owner's release: the signer reads
		// each coin's salt there, and records the release under it.
		let mut named_slots = Vec::with_capacity(picked.len());
		for (slot, r) in &picked {
			named_slots.push(crate::signer::WireReleasedSlot {
				record: hex(&acc.record(*slot as usize).to_bytes().map_err(build("a slot's record"))?),
				connector: AssetId::from_byte_array(r.connector_asset).to_string(),
				signature: hex(&r.signature),
			});
		}
		let sig = match self.signer.accumulator_release(&rs.tx, &rs.prevouts, 0, &state, &named_slots).await {
			Ok(sig) if verify_digest(&sig, &rs.digest(&chain), &self.params.operator) => sig,
			Ok(_) => {
				self.wallet.release(&txid).await?;
				return Err(WatcherError::Build("the signer signed another release than the server built".into()));
			},
			Err(e) => {
				self.wallet.release(&txid).await?;
				return Err(e.into());
			},
		};
		let slots = rs.slots();
		let n = rs.tx.input.len();
		let tx = rs.finish(&sig);
		let mut wallet: Vec<(usize, WalletCoin)> = atoms.into_iter().enumerate().map(|(i, a)| (i + 1, a)).collect();
		wallet.extend(pay.fee_coin.map(|c| (n - 1, c)));
		let leaf_ids: Vec<[u8; 32]> = picked.iter().map(|(_, r)| r.leaf_id).collect();
		self.store.insert_reclaimed_leaves(&txid.to_byte_array(), &leaf_ids).await?;
		self.publish(Ready { tx, wallet, fee: Some(pay.fee) }, "reclaim", state.root.to_vec(),
			format!("slots {:?} of an accumulator batch, released by their owners, {} of {} back", slots, weight, asset)).await?;
		Ok(Step::Done)
	}

	/// Each leaf's release of its lowest node, by leaf index, and, on a node
	/// with RECLAIM-D one of whose leaves moved out of round, every slot's
	/// consent, by leaf index, once each has one.
	async fn slots(
		&self,
		b: &crate::store::BatchRow,
		tree: &Tree,
		leaves: &[crate::store::BatchLeafRow],
		fetched_nodes: &HashSet<[u8; 32]>,
		releases_by_node: &HashMap<[u8; 32], Vec<crate::store::ReleaseRow>>,
		delegation_coins: Option<&crate::store::CoinReads>,
		gen_before: u64,
	) -> Result<(HashMap<usize, crate::store::ReleaseRow>, HashMap<usize, crate::delegations::Consent>), WatcherError>
	{
		let missing_hashes: Vec<[u8; 32]> = tree.levels()[0].iter()
			.map(|n| n.policy.children_hash())
			.filter(|h| !fetched_nodes.contains(h))
			.collect();
		let fallback_releases = if missing_hashes.is_empty() {
			HashMap::new()
		} else {
			self.store.releases_batch(&missing_hashes).await?
		};
		let mut released: HashMap<usize, crate::store::ReleaseRow> = HashMap::new();
		let mut consents: HashMap<usize, crate::delegations::Consent> = HashMap::new();
		for node in &tree.levels()[0] {
			let hash = node.policy.children_hash();
			let rows = if fetched_nodes.contains(&hash) {
				releases_by_node.get(&hash).map(Vec::as_slice).unwrap_or(&[])
			} else {
				fallback_releases.get(&hash).map(Vec::as_slice).unwrap_or(&[])
			};
			for i in node.leaves.clone() {
				if let Some(r) = rows.iter().find(|r| leaves.get(i).is_some_and(|l| l.leaf_id == r.leaf_id)) {
					released.insert(i, r.clone());
				}
			}
			if b.delegated_reclaim && node.policy.delegated() && !node.leaves.clone().all(|i| released.contains_key(&i)) {
				let start = node.leaves.start;
				let slots: Option<Vec<([u8; 32], elements::secp256k1_zkp::XOnlyPublicKey)>> = node.leaves.clone()
					.map(|i| Some((leaves.get(i)?.leaf_id, *node.policy.owners().get(i - start)?))).collect();
				let Some(slots) = slots else { continue };
				// Use `delegation_coins` strictly as a negative fast-path filter
				// for delegated consents: when prefetched data shows no complete
				// consent and `disconnect_gen` did not advance across the walk,
				// skip live per-leaf queries; any positive consent hit or
				// disconnect advance re-verifies live against the store so stale
				// delegated consents cannot trigger on-chain reclaims or unrolls.
				let maybe_consents = resolve_delegated_consents(
					delegation_coins.is_some(),
					gen_before,
					|| self.finality.disconnect_gen(),
					|| async {
						let ahead = delegation_coins.expect("has_prefetch");
						Ok(crate::delegations::node_consents_with(
							crate::delegations::Reads::ahead(&self.store, ahead), &slots, hash,
						).await?)
					},
					|| async {
						Ok(crate::delegations::node_consents(&self.store, &slots, hash).await?)
					},
				).await?;
				if let Some(cs) = maybe_consents {
					for (i, c) in node.leaves.clone().zip(cs) {
						consents.insert(i, c);
					}
				}
			}
		}
		Ok((released, consents))
	}

	// -----------------------------------------------------------------------
	// Collection of batches without a sweep
	// -----------------------------------------------------------------------

	/// Collects every batch without a sweep past its service horizon
	/// ([`Params::collect_after_seconds`] after its round), and, with
	/// [`WatcherConfig::collect_owed_after`], the paths to the coins the
	/// operator is owed of each tree batch without a sweep older than that
	/// and not past its horizon yet: see [`Self::collect_batch`].
	async fn collections(&self, now: MedianTime, batches: &[(RoundRow, crate::store::BatchRow)],
		spent_zero_entry_trees: &HashSet<(i64, u32)>, reclaim_gen: u64) -> Result<BTreeSet<(i64, u32)>, WatcherError>
	{
		let no_sweep = arca_covenant::clock::no_sweep_token().into_inner().to_byte_array();
		let eligible: Vec<(&RoundRow, &crate::store::BatchRow, bool)> = batches.iter()
			.filter(|(r, _)| r.state == RoundState::Final)
			.filter_map(|(round, b)| {
				let at = b.collect_mtp?;
				let owed_only = if now.to_consensus_u32() >= at {
					// A batch with a sweep is only ever collected early.
					b.token != no_sweep
				} else if b.token == no_sweep && b.kind == arca_covenant::BatchKind::Tree
					&& self.config.collect_owed_after.is_some_and(|a| now.to_consensus_u32() >= round.created_mtp.saturating_add(a))
				{
					true
				} else {
					return None;
				};
				Some((round, b, owed_only))
			})
			.collect();
		let mut active = BTreeSet::new();
		for chunk in eligible.chunks(SIGHTING_BATCH) {
			// Capture `gen_before` BEFORE deciding which batches to skip so any
			// disconnect between chunk filtering and `tree_sightings_batch`
			// invalidates the chunk prefetch for all items.
			let gen_before = self.finality.disconnect_gen();
			let full_skip_candidates: Vec<(i64, u32)> = if gen_before == reclaim_gen {
				chunk.iter()
					.filter(|(r, b, owed_only)| {
						!*owed_only
							&& b.kind == arca_covenant::BatchKind::Tree
							&& spent_zero_entry_trees.contains(&(r.round_id, b.vout))
					})
					.map(|(r, b, _)| (r.round_id, b.vout))
					.collect()
			} else {
				Vec::new()
			};
			let fully_reclaimed: HashSet<(i64, u32)> = if full_skip_candidates.is_empty() {
				HashSet::new()
			} else {
				match self.store.fully_reclaimed_batches_batch(&full_skip_candidates).await {
					Ok(set) => set,
					Err(e) => {
						log::warn!("watcher: collection fully_reclaimed_batches_batch failed ({}); falling back to full collection checks", e);
						HashSet::new()
					},
				}
			};
			let can_skip_chunk = gen_before == reclaim_gen && self.finality.disconnect_gen() == reclaim_gen;
			let is_skippable = |r: &RoundRow, b: &crate::store::BatchRow, owed_only: bool| -> bool {
				tree_collection_skippable(b.kind, owed_only, (r.round_id, b.vout), spent_zero_entry_trees, &fully_reclaimed)
			};
			let live_chunk: Vec<&(&RoundRow, &crate::store::BatchRow, bool)> = chunk.iter()
				.filter(|(r, b, owed_only)| !(can_skip_chunk && is_skippable(r, b, *owed_only)))
				.collect();
			if live_chunk.is_empty() && self.finality.disconnect_gen() == reclaim_gen {
				continue;
			}
			let keys: Vec<(i64, u32)> = live_chunk.iter().map(|(r, b, _)| (r.round_id, b.vout)).collect();
			let tree_keys: Vec<(i64, u32)> = live_chunk.iter()
				.filter(|(_, b, _)| b.kind == arca_covenant::BatchKind::Tree)
				.map(|(r, b, _)| (r.round_id, b.vout))
				.collect();
			let leaves_by_batch: HashMap<(i64, u32), Vec<crate::store::BatchLeafRow>> = if keys.is_empty() {
				HashMap::new()
			} else {
				self.store.batches_of(&keys).await?
					.into_iter()
					.map(|(b, l)| ((b.round_id, b.vout), l))
					.collect()
			};
			let (fetched_nodes, releases_by_node) = self.prefetch_tree_releases(&tree_keys).await?;
			let delegated_trees: Vec<((i64, u32), u16)> = live_chunk.iter()
				.filter(|(_, b, _)| b.kind == arca_covenant::BatchKind::Tree && b.delegated_reclaim)
				.map(|(r, b, _)| ((r.round_id, b.vout), b.radix))
				.collect();
			let delegation_coins = match self.prefetch_delegation_coins(
				&delegated_trees, &leaves_by_batch, &fetched_nodes, &releases_by_node, gen_before,
			).await {
				Ok(coins) => coins,
				Err(e) => {
					log::warn!("watcher: collection delegation prefetch failed ({}); falling back to per-node reads", e);
					None
				},
			};
			let sightings_by_batch = self.store.tree_sightings_batch(&tree_keys).await?;
			let mut queried_parts: HashSet<[u8; 32]> = HashSet::new();
			let mut all_part_ids: Vec<[u8; 32]> = Vec::new();
			let mut queried_leaves: HashSet<[u8; 32]> = HashSet::new();
			let mut all_leaf_ids: Vec<[u8; 32]> = Vec::new();
			for bls in leaves_by_batch.values() {
				for bl in bls {
					if queried_parts.insert(bl.participation_id) {
						all_part_ids.push(bl.participation_id);
					}
					if queried_leaves.insert(bl.leaf_id) {
						all_leaf_ids.push(bl.leaf_id);
					}
				}
			}
			let dist_ids = self.store.distribution_ids_batch(&all_part_ids).await?;
			let leaves_map = self.store.leaves_by_ids(&all_leaf_ids).await?;
			let mut queried_spent: HashSet<[u8; 32]> = HashSet::new();
			let mut spent_ids: Vec<[u8; 32]> = Vec::new();
			let mut queried_scripts: HashSet<Vec<u8>> = HashSet::new();
			let mut scripts: Vec<Vec<u8>> = Vec::new();
			for row in leaves_map.values() {
				if row.state == LeafState::Spent && queried_spent.insert(row.leaf_id) {
					spent_ids.push(row.leaf_id);
				}
				if matches!(row.state, LeafState::Live | LeafState::Spent) && queried_scripts.insert(row.script_pubkey.clone()) {
					scripts.push(row.script_pubkey.clone());
				}
			}
			let forfeit_states = self.store.live_forfeit_round_states(&spent_ids).await?;
			let mut queried_transfers: HashSet<[u8; 32]> = HashSet::new();
			let mut transfer_ids: Vec<[u8; 32]> = Vec::new();
			for &id in &spent_ids {
				if !forfeit_states.contains_key(&id) && queried_transfers.insert(id) {
					transfer_ids.push(id);
				}
			}
			let transfer_outputs = self.store.transfer_outputs_batch(&transfer_ids).await?;
			let script_sightings = self.store.script_sighting_presence_batch(&scripts).await?;
			let prefetch = CollectionPrefetch {
				gen_before,
				tree_sightings: &sightings_by_batch,
				queried_parts: &queried_parts,
				dist_ids: &dist_ids,
				queried_leaves: &queried_leaves,
				leaves: &leaves_map,
				queried_spent: &queried_spent,
				forfeit_states: &forfeit_states,
				queried_transfers: &queried_transfers,
				transfer_outputs: &transfer_outputs,
				queried_scripts: &queried_scripts,
				script_sightings: &script_sightings,
				delegation_coins: delegation_coins.as_ref(),
			};
			for &(round, b, owed_only) in chunk {
				let key = (round.round_id, b.vout);
				if self.finality.disconnect_gen() == reclaim_gen && is_skippable(round, b, owed_only) {
					continue;
				}
				let what = format!("the collection of the batch at output {} of round {}", b.vout, round.round_id);
				let prefetched = leaves_by_batch.get(&key).map(Vec::as_slice);
				if Box::pin(self.acted(what, Box::pin(self.collect_batch(
					round, b, owed_only, now, prefetched, &fetched_nodes, &releases_by_node, &prefetch,
				)))).await? {
					active.insert(key);
				}
			}
		}
		Ok(active)
	}

	/// Collects the batch `b` without a sweep, past its service horizon, one
	/// step a coin a pass: what the operator fronted comes back on the chain,
	/// and every holder's coin lands there as its holder's own. A lowest node
	/// every owner of which has released it, or consented through a
	/// delegation, is left to its RECLAIM or RECLAIM-D ([`Self::reclaims`])
	/// while it is not unrolled; once an entry under it is on the chain it
	/// can no longer be reclaimed, and its coins are collected as any others.
	/// Every other leaf is brought on the chain by the operator's own
	/// authorisations and the entry's preimage: a live coin under its
	/// holder's key, as a coin of a released batch is brought
	/// ([`Self::unroll_live`]); a coin its owner gave up, its forfeit stored,
	/// down to its leaf, which the answer to stale exits then forfeits and the
	/// claim takes; and a coin paid on out of round, through its lineage, its
	/// checkpoints and reassignments published by the answers to stale exits,
	/// so its current holder's coin is an on-chain leaf of its own. A claim
	/// leaf of a distribution nobody took up is left to its lapse or return;
	/// one taken up is followed to the coin its holder took, which lands as
	/// any coin paid on out of round. An `htlc-1` leaf is brought on the
	/// chain once its outcome is the operator's ([`Self::htlc_decided`]),
	/// and its refund or claim then finishes it; one still open is left.
	///
	/// With `owed_only`, the collection takes only the paths to the coins
	/// the operator is owed, and lands no live coin. So it runs for a batch
	/// with a sweep collected early (`[batches]
	/// collect_sweep_batches_before`), still its holders' to refresh until
	/// its own expiry, and for a tree batch without a sweep before its
	/// service horizon (`[batches] collect_owed_after_seconds`), its holders'
	/// to refresh until then. It brings on the chain only the coins their
	/// owners gave up in a round that is final (their forfeits stored), down
	/// to their leaves, and a coin paid on out of round only where every coin
	/// its transfer made was given up so too, since its reassignment lands
	/// them all, and every coin it spent is a leaf of this batch, so nothing
	/// of another batch moves. A live coin's path may come on the chain as
	/// far as its entry, which only its own leaf can spend; the coin stays
	/// where it was, its holder's to refresh or pay on at the same fees.
	/// What is left comes back by RECLAIM, at the batch's expiry, or at its
	/// service horizon, as before.
	///
	/// [`Step::Retry`] while the step of a coin failed before anything of
	/// it was published (a fee, the signer, the chain), or a coin's outcome
	/// waits on what touches no batch ([`Self::htlc_waits`]): the batch is
	/// read again on the next pass, whatever touches it.
	async fn collect_batch(
		&self,
		round: &RoundRow,
		b: &crate::store::BatchRow,
		owed_only: bool,
		now: MedianTime,
		prefetched_leaves: Option<&[crate::store::BatchLeafRow]>,
		fetched_nodes: &HashSet<[u8; 32]>,
		releases_by_node: &HashMap<[u8; 32], Vec<crate::store::ReleaseRow>>,
		prefetch: &CollectionPrefetch<'_>,
	) -> Result<Step, WatcherError>
	{
		let owned_leaves;
		let leaves = match prefetched_leaves {
			Some(l) => l,
			None => match self.store.batch(&round.txid, b.vout).await? {
				Some((_, l)) => {
					owned_leaves = l;
					owned_leaves.as_slice()
				},
				None => return Ok(Step::Done),
			},
		};
		let early = owed_only;
		// Loaded lazily inside this batch only when an `htlc-1` coin reaches
		// collection, avoiding scanning `lightning_send` on non-HTLC batches
		// while keeping per-batch freshness.
		let mut paid_cache: Option<HashSet<[u8; 32]>> = None;
		// What is left to its reclaim: a tree's lowest nodes every slot of
		// which consents, an accumulator batch's slots whose owners released
		// them.
		let left: HashSet<usize> = match b.kind {
			arca_covenant::BatchKind::Tree => {
				let tree = self.tree(round, b.vout).await?;
				let (released, consents) = self.slots(
					b, &tree, leaves, fetched_nodes, releases_by_node,
					prefetch.delegation_coins, prefetch.gen_before,
				).await?;
				if released.is_empty() && consents.is_empty() {
					HashSet::new()
				} else {
					// A lowest node already unrolled (an entry under it seen, by a
					// holder's exit or an earlier collection) can no longer be
					// reclaimed: its coins are collected as any others, or none
					// of them would ever come back. Re-check live if the prefetched
					// sightings contain any Entry (in case a mempool-only entry was
					// evicted since chunk start) or if `disconnect_gen` advanced.
					let fresh_seen;
					let pref = prefetch.tree_sightings.get(&(round.round_id, b.vout)).map(Vec::as_slice).unwrap_or(&[]);
					let seen = if prefetched_leaves.is_some()
						&& self.finality.disconnect_gen() == prefetch.gen_before
						&& !pref.iter().any(|s| s.kind == TreeScriptKind::Entry)
					{
						pref
					} else {
						fresh_seen = self.store.tree_sightings(round.round_id, b.vout).await?;
						fresh_seen.as_slice()
					};
					let unrolled = |n: &arca_covenant::tree::TreeNode| seen.iter()
						.any(|s| s.kind == TreeScriptKind::Entry && n.leaves.contains(&(s.idx as usize)));
					tree.levels()[0].iter()
						.filter(|n| !unrolled(n) && n.leaves.clone().all(|j| released.contains_key(&j) || consents.contains_key(&j)))
						.flat_map(|n| n.leaves.clone()).collect()
				}
			},
			arca_covenant::BatchKind::Accumulator => {
				if !self.accumulator(round, b.vout).await?.policy().no_sweep() {
					return Ok(Step::Done);
				}
				self.store.slot_releases(round.round_id, b.vout).await?.into_iter().map(|(i, _)| i as usize).collect()
			},
		};
		let reclaimed = |i: usize| left.contains(&i);
		// A transfer's reassignment needs each coin it spends on the chain:
		// one collected early spends only this batch's leaves, so nothing of
		// another batch moves.
		let here: HashSet<[u8; 32]> = leaves.iter().map(|l| l.leaf_id).collect();
		let part_ids: Vec<[u8; 32]> = leaves.iter().enumerate()
			.filter(|(i, _)| !reclaimed(*i))
			.map(|(_, bl)| bl.participation_id)
			.collect();
		let owned_dist_ids;
		let dist_ids = if prefetched_leaves.is_some()
			&& self.finality.disconnect_gen() == prefetch.gen_before
			&& part_ids.iter().all(|id| prefetch.queried_parts.contains(id))
		{
			prefetch.dist_ids
		} else {
			owned_dist_ids = self.store.distribution_ids_batch(&part_ids).await?;
			&owned_dist_ids
		};
		let mut stack = vec![];
		let mut claims = HashSet::new();
		for (i, bl) in leaves.iter().enumerate() {
			if reclaimed(i) {
				continue;
			}
			if dist_ids.contains(&bl.participation_id) {
				claims.insert(bl.leaf_id);
			}
			stack.push(bl.leaf_id);
		}
		let mut visited = HashSet::new();
		let (mut live, mut given) = (0usize, 0usize);
		// A coin whose step failed before anything was published, or whose
		// outcome waits on what touches no batch, is tried again on the next
		// pass: the batch is read again for it.
		let mut step = Step::Done;
		/// One coin's step: brought a step nearer the chain, or left, an
		/// `htlc-1` coin whose outcome is not the operator's yet.
		enum Collected {
			Brought,
			Left(Step),
		}
		while let Some(leaf) = stack.pop() {
			if !visited.insert(leaf) {
				continue;
			}
			let snap_valid = self.finality.disconnect_gen() == prefetch.gen_before;
			let mut used_prefetch = false;
			let owned_row;
			let row = if snap_valid && prefetch.queried_leaves.contains(&leaf) {
				used_prefetch = true;
				match prefetch.leaves.get(&leaf) {
					Some(r) => r,
					None => continue,
				}
			} else {
				match self.store.leaf(&leaf).await? {
					Some(r) => {
						owned_row = r;
						&owned_row
					},
					None => continue,
				}
			};
			let mut forfeited = match row.state {
				// A claim leaf nobody took up: its lapse, or its return, pays
				// the payer.
				LeafState::Live if claims.contains(&leaf) => continue,
				LeafState::Live if early => continue,
				LeafState::Live => false,
				LeafState::Spent => {
					let forfeit_state = if snap_valid && prefetch.queried_spent.contains(&leaf) {
						used_prefetch = true;
						prefetch.forfeit_states.get(&leaf).copied()
					} else {
						self.live_forfeit_round_state(&leaf).await?
					};
					match (early, forfeit_state) {
						(true, Some((RoundState::Final, true))) => true,
						(true, Some(_)) => continue,
						(false, Some((_, true))) => true,
						(false, Some((_, false))) => continue,
						(_, None) => {
							// `transfer_outputs_batch` omits queried leaves with no
							// transfer outputs, so absence for a queried leaf equals `[]`.
							let outs = if snap_valid && prefetch.queried_transfers.contains(&leaf) {
								prefetch.transfer_outputs.get(&leaf).cloned().unwrap_or_default()
							} else {
								self.store.transfer_outputs_of(&leaf).await?
							};
							if early && !(self.all_given_up(&outs).await?
								&& self.store.transfer_inputs_beside(&leaf).await?.iter().all(|i| here.contains(i)))
							{
								continue;
							}
							stack.extend(outs);
							continue;
						},
					}
				},
				_ => continue,
			};
			let sighted = if snap_valid && prefetch.queried_scripts.contains(&row.script_pubkey) {
				match prefetch.script_sightings.get(&row.script_pubkey) {
					Some(&true) => true,
					None => {
						used_prefetch = true;
						false
					},
					// Mempool-only sighting at chunk start: re-check live in
					// case mempool pruning dropped it concurrently.
					Some(&false) => !self.store.sightings_of(&row.script_pubkey).await?.is_empty(),
				}
			} else {
				!self.store.sightings_of(&row.script_pubkey).await?.is_empty()
			};
			if sighted {
				continue;
			}
			// Prefetch is strictly a negative fast-path filter: before actually
			// bringing any coin on-chain, re-verify its live leaf state, forfeit
			// round state, and sightings so concurrent non-disconnect mutations
			// (round unfinalization/loss, new sightings, transfers) never act on
			// stale chunk state.
			if used_prefetch {
				let Some(live_row) = self.store.leaf(&leaf).await? else { continue };
				forfeited = match live_row.state {
					LeafState::Live if claims.contains(&leaf) => continue,
					LeafState::Live if early => continue,
					LeafState::Live => false,
					LeafState::Spent => match (early, self.live_forfeit_round_state(&leaf).await?) {
						(true, Some((RoundState::Final, true))) => true,
						(true, Some(_)) => continue,
						(false, Some((_, true))) => true,
						(false, Some((_, false))) => continue,
						(_, None) => {
							let outs = self.store.transfer_outputs_of(&leaf).await?;
							if early && !(self.all_given_up(&outs).await?
								&& self.store.transfer_inputs_beside(&leaf).await?.iter().all(|i| here.contains(i)))
							{
								continue;
							}
							stack.extend(outs);
							continue;
						},
					},
					_ => continue,
				};
				if !self.store.sightings_of(&live_row.script_pubkey).await?.is_empty() {
					continue;
				}
			} else if early && forfeited && !self.given_up_final(&leaf).await? {
				continue;
			}
			let r = async {
				let coin = self.coin_or_plan_leaf(&leaf).await?;
				if let Some(terms) = &coin.leaf.htlc {
					if paid_cache.is_none() {
						paid_cache = Some(self.store.sends_paid().await?.into_iter().map(|s| s.htlc_leaf_id).collect());
					}
					let paid = paid_cache.as_ref().expect("populated above");
					if !self.htlc_decided(&leaf, terms, paid, now).await? {
						return Ok(Collected::Left(if self.htlc_waits(terms).await? { Step::Retry } else { Step::Done }));
					}
				}
				// A slot of an accumulator batch goes out by the operator's own
				// exit authorisation, whatever the held one says.
				if let ValidOrigin::Accumulator { valid, preimage, .. } = &coin.origin {
					return Box::pin(self.bring_accumulator_leaf(&coin, valid, preimage, None, now)).await.map(|()| Collected::Brought);
				}
				Box::pin(self.bring_on_chain(&coin, now)).await.map(|()| Collected::Brought)
			}.await;
			match Self::item(&format!("the collection of coin {} of the batch at output {} of round {}", hex(&leaf), b.vout, round.round_id),
				r)?
			{
				Some(Collected::Brought) => if forfeited { given += 1 } else { live += 1 },
				Some(Collected::Left(s)) => step = step.max(s),
				// Failed (a fee, the signer, the chain), and carried past
				// before anything of it was published.
				None => step = Step::Retry,
			}
		}
		if live + given > 0 {
			log::info!("watcher: the batch at output {} of round {}, {}, is collected: {} live coin(s) brought a step \
				nearer the chain under their holders' keys, {} given-up coin(s) a step nearer their forfeits", b.vout, round.round_id,
				if early { "for the coins the operator is owed" } else { "past its service horizon" }, live, given);
		}
		Ok(step)
	}

	/// Whether every coin of `ids` was given up in a round that is final,
	/// its forfeit stored: none is live or paid on again.
	async fn all_given_up(&self, ids: &[[u8; 32]]) -> Result<bool, WatcherError> {
		if ids.is_empty() {
			return Ok(false);
		}
		let leaves = self.store.leaves_by_ids(ids).await?;
		if ids.iter().any(|id| !leaves.get(id).is_some_and(|row| row.state == LeafState::Spent)) {
			return Ok(false);
		}
		let states = self.store.live_forfeit_round_states(ids).await?;
		Ok(ids.iter().all(|id| states.get(id) == Some(&(RoundState::Final, true))))
	}

	/// The `(round_state, released)` of `leaf`'s latest live forfeit, if any.
	async fn live_forfeit_round_state(&self, leaf: &[u8; 32]) -> Result<Option<(RoundState, bool)>, WatcherError> {
		Ok(self.store.live_forfeit_round_states(&[*leaf]).await?.get(leaf).copied())
	}

	/// Whether the coin `leaf` was given up in a round that is final, its
	/// forfeit stored and its participation released: an early collection
	/// brings nothing down for a forfeit whose round could still be lost or
	/// whose participation has not yet released its preimage.
	async fn given_up_final(&self, leaf: &[u8; 32]) -> Result<bool, WatcherError> {
		Ok(self.live_forfeit_round_state(leaf).await? == Some((RoundState::Final, true)))
	}

	/// Whether the outcome of the `htlc-1` coin `leaf` under `terms` is the
	/// operator's, so the collection brings it on the chain for its own path
	/// to finish: a received payment past its timeout whose preimage never
	/// came (refunded, [`Self::refund_unclaimed_receives`]), or a sent one
	/// the operator paid (claimed, [`Self::claim_paid_htlcs`]). One still
	/// open, or its holder's (a receive claimed, a send failed), is left.
	async fn htlc_decided(&self, leaf: &[u8; 32], terms: &arca_covenant::HtlcTerms, paid: &HashSet<[u8; 32]>, now: MedianTime)
		-> Result<bool, WatcherError>
	{
		Ok(match terms.direction {
			arca_covenant::HtlcDirection::Send => paid.contains(leaf),
			arca_covenant::HtlcDirection::Receive => now > terms.timeout
				&& self.store.receive(&terms.payment_hash).await?.is_some_and(|r|
					matches!(r.state, crate::store::ReceiveState::Accepted | crate::store::ReceiveState::Cancelled)),
		})
	}

	/// Whether the outcome of an `htlc-1` coin under `terms` that is not the
	/// operator's yet ([`Self::htlc_decided`]) may become so with nothing
	/// touching its batch: a received payment not claimed, whose refund
	/// waits on its timeout passing and its receive being accepted or
	/// cancelled, neither of which touches a batch. A sent payment's comes
	/// with its send being paid, which touches the coin's batch.
	async fn htlc_waits(&self, terms: &arca_covenant::HtlcTerms) -> Result<bool, WatcherError> {
		Ok(match terms.direction {
			arca_covenant::HtlcDirection::Send => false,
			arca_covenant::HtlcDirection::Receive => self.store.receive(&terms.payment_hash).await?
				.is_some_and(|r| r.state != crate::store::ReceiveState::Claimed),
		})
	}

	/// Unrolls `node`, on the chain at `op`, toward a lowest node under it
	/// every slot of which consents, by the authorisation of that lowest
	/// node's first leaf (`by`), an owner who released it or a slot whose
	/// holders did.
	#[allow(clippy::too_many_arguments)]
	async fn unroll_released(&self, node: &arca_covenant::tree::TreeNode, level: usize, depth: usize, op: OutPoint,
		leaves: &[crate::store::BatchLeafRow], by: usize) -> Result<(), WatcherError>
	{
		let i = by;
		let leaf = leaves.get(i).ok_or_else(|| WatcherError::Build("a leaf the tree has and the store does not".into()))?;
		let coin = self.coin(&leaf.leaf_id).await?;
		let (branch, auths) = match &coin.origin {
			ValidOrigin::Leaf { valid, auths, .. } => (&valid.branch, auths),
			_ => return Err(WatcherError::Build("a batch leaf's coin is not a leaf".into())),
		};
		let k = depth - 1 - level;
		let bn = &branch.nodes[k];
		if bn.children_hash() != node.policy.children_hash() {
			return Err(WatcherError::Build("the leaf's path does not pass the node".into()));
		}
		let asset = bn.children[0].asset;
		let (u, fee_coin, fee) = self.margin_or_coin(asset, bn.reserve, |fee| {
			let u = bn.unroll_tx(op, &auths[k], fee).map_err(|e| e.to_string())?;
			let t = u.tx.clone();
			Ok((u, t))
		}).await?;
		let wallet = fee_coin.map(|c| (u.tx.input.len() - 1, c)).into_iter().collect();
		self.publish(Ready { tx: u.tx, wallet, fee }, "unroll", node.policy.children_hash().to_vec(),
			format!("a node at level {} toward a lowest node every slot of which consents, by coin {}'s authorisation", level,
				hex(&leaf.leaf_id))).await?;
		Ok(())
	}

	/// Reclaims the lowest node `node`, on the chain at `op`, with every
	/// owner's release and an atom of each connector asset they name.
	async fn reclaim_node(&self, node: &arca_covenant::tree::TreeNode, op: OutPoint,
		released: &HashMap<usize, crate::store::ReleaseRow>, leaf_ids: &[[u8; 32]], records: &[Vec<u8>]) -> Result<Step, WatcherError>
	{
		// The releases in owner order: the node's owners are its leaves'.
		let rows: Vec<&crate::store::ReleaseRow> = node.leaves.clone().map(|i| &released[&i]).collect();
		let mut atoms: Vec<WalletCoin> = vec![];
		let mut rounds_named: Vec<i64> = rows.iter().map(|r| r.round_id).collect();
		rounds_named.dedup();
		let mut by_round: BTreeMap<i64, ()> = BTreeMap::new();
		for r in rounds_named {
			if by_round.insert(r, ()).is_some() {
				continue;
			}
			match self.connector_atom(r).await? {
				Some(a) => atoms.push(a),
				// Its issuance out, or the atom on its way back to the
				// wallet: neither touches this batch when it confirms.
				None => return Ok(Step::Retry),
			}
		}
		let conns: Vec<(OutPoint, elements::TxOut)> = atoms.iter().map(|a| (
			OutPoint::new(txid_of(&a.txid), a.vout),
			sequentia_ext::explicit_txout(AssetAmount::new(AssetId::from_byte_array(a.asset), a.value), Script::from(a.script_pubkey.clone())),
		)).collect();
		let back = self.to_wallet().await?;
		let owners = node.policy.owners().len();
		let asset = node.policy.children()[0].asset;
		let wallet_inputs: Vec<usize> = (1..=conns.len()).collect();
		let sig_k = |ks: &KeySpend, sig: Signature| -> Result<Vec<Vec<u8>>, String> {
			let mut with_k = Vec::with_capacity(rows.len());
			for r in &rows {
				let k = connector_index(&ks.prevouts, AssetId::from_byte_array(r.connector_asset))
					.ok_or_else(|| "a release names a connector asset no input holds".to_string())?;
				with_k.push((Signature::from_slice(&r.signature).map_err(|e| e.to_string())?, k));
			}
			reclaim_items(&sig, &with_k, owners).map_err(|e| e.to_string())
		};
		let pay = self.payout(asset, node.value, &wallet_inputs, |outs, fee| {
			let ks = node.policy.reclaim_tx(op, node.value, &conns, outs, back.clone(), fee).map_err(|e| e.to_string())?;
			let t = ks.clone().finish(sig_k(&ks, dummy_sig())?).tx;
			Ok((ks, t))
		}).await?;
		let ks = pay.made;
		let txid = ks.tx.txid();
		self.wallet.take(&atoms.iter().collect::<Vec<_>>(), &txid).await?;
		let slots: Vec<crate::signer::WireReclaimSlot> = node.policy.owners().iter().zip(&rows).zip(records).map(|((key, r), record)| {
			crate::signer::WireReclaimSlot {
				record: hex(record),
				consent: crate::signer::WireConsent::Release {
					key: hex(&key.serialize()), signature: hex(&r.signature),
					connector: AssetId::from_byte_array(r.connector_asset).to_string(), coin: None,
				},
			}
		}).collect();
		let sig = self.reclaim_sig(&ks.tx, &ks.prevouts, &ks.script, &slots, &[]).await?;
		let below = sig_k(&ks, sig).map_err(WatcherError::Build)?;
		let n = ks.tx.input.len();
		let u = ks.finish(below);
		let mut wallet: Vec<(usize, WalletCoin)> = atoms.into_iter().enumerate().map(|(i, a)| (i + 1, a)).collect();
		wallet.extend(pay.fee_coin.map(|c| (n - 1, c)));
		self.store.insert_reclaimed_leaves(&txid.to_byte_array(), leaf_ids).await?;
		self.publish(Ready { tx: u.tx, wallet, fee: Some(pay.fee) }, "reclaim", node.policy.children_hash().to_vec(),
			format!("a lowest node of {} owner(s), every one of whom released it", owners)).await?;
		Ok(Step::Done)
	}

	/// Reclaims the lowest node `node`, on the chain at `op`, by RECLAIM-D:
	/// `consents` holds each owner's, in owner order, and the reclaim takes an
	/// atom of each connector asset their releases name.
	async fn reclaim_node_delegated(&self, node: &arca_covenant::tree::TreeNode, op: OutPoint,
		consents: &[&crate::delegations::Consent], leaf_ids: &[[u8; 32]], records: &[Vec<u8>]) -> Result<Step, WatcherError>
	{
		let mut rounds = vec![];
		for c in consents {
			c.rounds(&mut rounds);
		}
		let mut atoms: Vec<WalletCoin> = vec![];
		for r in rounds {
			match self.connector_atom(r).await? {
				Some(a) => atoms.push(a),
				// Its issuance out, or the atom on its way back to the
				// wallet: neither touches this batch when it confirms.
				None => return Ok(Step::Retry),
			}
		}
		let conns: Vec<(OutPoint, elements::TxOut)> = atoms.iter().map(|a| (
			OutPoint::new(txid_of(&a.txid), a.vout),
			sequentia_ext::explicit_txout(AssetAmount::new(AssetId::from_byte_array(a.asset), a.value), Script::from(a.script_pubkey.clone())),
		)).collect();
		let back = self.to_wallet().await?;
		let owners = node.policy.owners().len();
		let steps: usize = consents.iter().map(|c| c.steps()).sum();
		let asset = node.policy.children()[0].asset;
		let chain = self.params.chain;
		let wallet_inputs: Vec<usize> = (1..=conns.len()).collect();
		let items = |ks: &KeySpend, sig: Signature| -> Result<Vec<Vec<u8>>, String> {
			let trees = consents.iter().map(|c| c.tree(&ks.prevouts)).collect::<Result<Vec<_>, _>>()?;
			let prefix = node.policy.release_prefix().ok_or("a node without RECLAIM")?;
			arca_covenant::node::reclaim_delegated_items(&sig, &prefix, &chain.delegation_prefix(), &trees).map_err(|e| e.to_string())
		};
		let pay = self.payout(asset, node.value, &wallet_inputs, |outs, fee| {
			let ks = node.policy.reclaim_delegated_tx(op, node.value, &conns, outs, back.clone(), fee).map_err(|e| e.to_string())?;
			let t = ks.clone().finish(items(&ks, dummy_sig())?).tx;
			Ok((ks, t))
		}).await?;
		let ks = pay.made;
		let txid = ks.tx.txid();
		// The record of every coin whose holder releases the node, but a
		// slot's own leaf (its slot carries that), and the transactions those
		// coins rest on: the signer follows each from its slot.
		let mut holders = vec![];
		for c in consents.iter().filter(|c| !c.direct()) {
			c.released(&mut holders);
		}
		let mut coin_records: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
		let mut bases: Vec<Transaction> = vec![];
		for id in holders {
			let row = self.store.leaf(&id).await?.ok_or_else(|| WatcherError::Build(format!("leaf {} is not known", hex(&id))))?;
			let record = CoinRecord::from_bytes(&row.record).map_err(build("the coin record"))?;
			let mut of = vec![];
			coins::bases(&self.store, &record, &mut of).await.map_err(build("the coin's bases"))?;
			for t in of {
				if !bases.iter().any(|b| b.txid() == t.txid()) {
					bases.push(t);
				}
			}
			coin_records.insert(id, row.record);
		}
		let slots: Vec<crate::signer::WireReclaimSlot> = consents.iter().zip(records)
			.map(|(c, record)| crate::signer::WireReclaimSlot { record: hex(record), consent: c.wire(&coin_records) }).collect();
		self.wallet.take(&atoms.iter().collect::<Vec<_>>(), &txid).await?;
		let sig = self.reclaim_sig(&ks.tx, &ks.prevouts, &ks.script, &slots, &bases).await?;
		let below = items(&ks, sig).map_err(WatcherError::Build)?;
		let n = ks.tx.input.len();
		let u = ks.finish(below);
		let mut wallet: Vec<(usize, WalletCoin)> = atoms.into_iter().enumerate().map(|(i, a)| (i + 1, a)).collect();
		wallet.extend(pay.fee_coin.map(|c| (n - 1, c)));
		self.store.insert_reclaimed_leaves(&txid.to_byte_array(), leaf_ids).await?;
		self.publish(Ready { tx: u.tx, wallet, fee: Some(pay.fee) }, "reclaim", node.policy.children_hash().to_vec(),
			format!("a lowest node of {} owner(s) by RECLAIM-D, released by the current holders of its coins in {} step(s)", owners, steps))
			.await?;
		Ok(Step::Done)
	}
}

/// The connector asset of a round, for reports.
pub fn round_connector(round: &RoundRow) -> AssetId {
	connector_asset(txid_of(&round.txid), round.connector_vout)
}

/// The leaf id of a 32-byte subject.
pub fn subject_leaf(subject: &[u8]) -> Option<LeafId> {
	subject.try_into().ok().map(LeafId)
}

/// Whether the watcher brings a live coin of a released batch a step nearer
/// the chain under its holder's key: every one where it unrolls at release
/// (`unroll_at_release`), and otherwise a coin a plan names whose holder is
/// away on it (`planned`, [`crate::plans::brought_at_release`]).
fn unrolls_at_release(unroll_at_release: bool, planned: bool) -> bool {
	unroll_at_release || planned
}

/// What [`Watcher::unroll_live`] did with the live coins of a released
/// batch on one pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Unrolled {
	/// Coins brought a step nearer the chain.
	brought: usize,
	/// Coins whose step failed before anything of it was published (a fee,
	/// the signer, the chain): tried again on the next pass.
	failed: usize,
}

impl Unrolled {
	/// One coin's outcome, as [`Watcher::item`] gives it: brought
	/// (`Some(true)`), left to its own paths (`Some(false)`, an `htlc-1`
	/// leaf), or failed (`None`).
	fn note(&mut self, outcome: Option<bool>) {
		match outcome {
			Some(true) => self.brought += 1,
			Some(false) => {},
			None => self.failed += 1,
		}
	}

	/// Whether a sweep of the batch may follow on this pass: no coin's step
	/// failed, so none that should have been brought is still where the
	/// sweep would take it.
	fn sweep_may_follow(&self) -> bool {
		self.failed == 0
	}
}

/// Combines the page read after `at` with an optional wrap-around page from
/// `(0, -1)` and returns the deduplicated slice plus the next persisted cursor.
/// Advances the bounded round-robin expiry cursor from `first` (queried in
/// `(at, bound]`) and an optional wrap-around top-up `(head, fresh_bound)` from
/// `(0, -1)..=fresh_bound`. Fixing `bound` per cycle ensures continuous row
/// insertions cannot starve wrap-around. Returns `(keys_to_check, next_at, next_bound)`.
fn advance_expiry_cursor(
	at: (i64, i32),
	bound: (i64, i32),
	limit: i64,
	mut first: Vec<(i64, u32)>,
	wrapped: Option<(Vec<(i64, u32)>, (i64, i32))>,
) -> (Vec<(i64, u32)>, (i64, i32), (i64, i32)) {
	let to_coord = |(r, v): (i64, u32)| (r, i32::try_from(v).unwrap_or(i32::MAX));
	if (first.len() as i64) >= limit {
		let last = first.last().copied().map(to_coord).unwrap_or((0, -1));
		if last >= bound {
			return (first, (0, -1), (0, -1));
		}
		return (first, last, bound);
	}
	if at != (0, -1) {
		if let Some((head, fresh_bound)) = wrapped {
			let rem = limit - first.len() as i64;
			let head_len = head.len() as i64;
			let seen: BTreeSet<(i64, u32)> = first.iter().copied().collect();
			let mut overlapped = false;
			let mut last_new: Option<(i64, i32)> = None;
			for k in head {
				let coord = to_coord(k);
				if seen.contains(&k) || coord > at {
					overlapped = true;
					continue;
				}
				last_new = Some(coord);
				first.push(k);
			}
			if overlapped || head_len < rem {
				return (first, (0, -1), (0, -1));
			}
			let next = last_new.unwrap_or((0, -1));
			if next == (0, -1) || next >= fresh_bound {
				return (first, (0, -1), (0, -1));
			}
			return (first, next, fresh_bound);
		}
	}
	(first, (0, -1), (0, -1))
}

/// Fair FIFO retry queue for [`Watcher::expiries`]:
/// - `select()` non-destructively snapshots up to `limit` keys in FIFO order,
///   so an aborted pass never drops pending retries.
/// - `apply()` preserves existing failure counts for every processed key
///   (whether it entered via retries, the historical slice, or touched batches),
///   explicitly removes inactive/exhausted entries, and pushes re-queued entries
///   to the back of the queue so low-key batches cannot starve higher-key ones.
#[derive(Default)]
struct ExpiryRetryQueue {
	order: std::collections::VecDeque<(i64, u32)>,
	counts: HashMap<(i64, u32), u8>,
}

impl ExpiryRetryQueue {
	fn select(&self, limit: Option<usize>) -> Vec<(i64, u32)> {
		match limit {
			Some(n) => self.order.iter().take(n).copied().collect(),
			None => self.order.iter().copied().collect(),
		}
	}

	fn apply(&mut self, selected: &[(i64, u32)], outcomes: &[((i64, u32), bool, bool)], max_retries: u8) {
		let selected_set: HashSet<(i64, u32)> = selected.iter().copied().collect();
		let mut to_remove: HashSet<(i64, u32)> = selected_set.clone();
		let mut requeue: Vec<((i64, u32), u8)> = Vec::new();
		for &(key, published, failed) in outcomes {
			let prior = self.counts.get(&key).copied().unwrap_or(0);
			if published {
				if !selected_set.contains(&key) && self.counts.contains_key(&key) {
					self.counts.insert(key, 0);
				} else {
					to_remove.insert(key);
					requeue.push((key, 0));
				}
			} else if failed {
				let next = prior.saturating_add(1);
				if next <= max_retries {
					if !selected_set.contains(&key) && self.counts.contains_key(&key) {
						self.counts.insert(key, next);
					} else {
						to_remove.insert(key);
						requeue.push((key, next));
					}
				} else {
					to_remove.insert(key);
				}
			} else {
				to_remove.insert(key);
			}
		}
		if !to_remove.is_empty() {
			self.order.retain(|k| !to_remove.contains(k));
			for k in &to_remove {
				self.counts.remove(k);
			}
		}
		for (key, count) in requeue {
			if self.counts.insert(key, count).is_none() {
				self.order.push_back(key);
			}
		}
	}
}

/// Aggregates swept output totals per asset, failing on arithmetic overflow.
fn swept_totals(swept: &[Sweepable]) -> Result<BTreeMap<AssetId, u64>, WatcherError> {
	let mut held: BTreeMap<AssetId, u64> = BTreeMap::new();
	for s in swept {
		if s.value == 0 {
			continue;
		}
		let total = held.entry(s.asset).or_default();
		*total = total.checked_add(s.value)
			.ok_or_else(|| WatcherError::Build(format!("swept value overflow for asset {}", s.asset)))?;
	}
	Ok(held)
}

/// Orders configured fee assets excluding `burned`, placing assets absent from
/// `prefer_not_in` ahead of non-burned assets present in `prefer_not_in`.
fn order_burn_sweep_fee_assets(
	configured: &[AssetId],
	burned: &HashSet<AssetId>,
	prefer_not_in: Option<&BTreeMap<AssetId, u64>>,
) -> Vec<AssetId> {
	let eligible = configured.iter().copied().filter(|a| !burned.contains(a));
	match prefer_not_in {
		Some(held) => {
			let (mut free, shared): (Vec<_>, Vec<_>) = eligible.partition(|a| !held.contains_key(a));
			free.extend(shared);
			free
		},
		None => eligible.collect(),
	}
}

/// Formats per-asset swept totals deterministically for watcher logs.
fn format_held(held: &BTreeMap<AssetId, u64>) -> String {
	held.iter().map(|(a, v)| format!("{} of {}", v, a)).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
	use super::{advance_expiry_cursor, unrolls_at_release, ExpiryRetryQueue, Unrolled, WatcherConfig, EXPIRY_SLICE};

	/// A coin a plan names is brought on the chain at its batch's release
	/// whether or not the operator unrolls every coin there; any other only
	/// where it does.
	#[test]
	fn a_planned_coin_is_brought_at_release_whatever_the_configuration() {
		assert!(unrolls_at_release(true, false));
		assert!(unrolls_at_release(true, true));
		assert!(unrolls_at_release(false, true), "a coin a plan names, its holder away");
		assert!(!unrolls_at_release(false, false), "any other coin is left to the sweep, owed to its holder");
	}

	/// A pass on which one live coin's step failed sweeps nothing; one on
	/// which every coin was brought, or left to its own paths, may.
	#[test]
	fn a_failed_unroll_holds_the_sweep_back_for_the_pass() {
		let mut u = Unrolled::default();
		assert!(u.sweep_may_follow(), "nothing to bring");
		u.note(Some(true));
		u.note(Some(false));
		assert_eq!(u, Unrolled { brought: 1, failed: 0 });
		assert!(u.sweep_may_follow());
		u.note(None);
		assert_eq!(u, Unrolled { brought: 1, failed: 1 });
		assert!(!u.sweep_may_follow(), "a coin whose step failed is still where the sweep would take it");
		u.note(Some(true));
		assert!(!u.sweep_may_follow(), "however many others were brought");
	}

	#[test]
	fn expiry_cursor_caps_and_wraps_cleanly() {
		assert_eq!(WatcherConfig::default().expiry_slice, EXPIRY_SLICE);

		// Full page strictly before bound advances cursor while preserving cycle bound.
		let (slice, next, bound) = advance_expiry_cursor((0, -1), (5, 0), 2, vec![(1, 0), (2, 0)], None);
		assert_eq!(slice, vec![(1, 0), (2, 0)]);
		assert_eq!(next, (2, 0));
		assert_eq!(bound, (5, 0));

		// Full page ending exactly at cycle bound resets cursor and bound so continuous
		// insertions above (5, 0) cannot prevent wrap-around.
		let (slice, next, bound) = advance_expiry_cursor((3, 0), (5, 0), 2, vec![(4, 0), (5, 0)], None);
		assert_eq!(slice, vec![(4, 0), (5, 0)]);
		assert_eq!(next, (0, -1));
		assert_eq!(bound, (0, -1));

		// Partial page from start wraps cursor and bound back to (0, -1).
		let (slice, next, bound) = advance_expiry_cursor((0, -1), (2, 0), 4, vec![(1, 0), (2, 0)], None);
		assert_eq!(slice, vec![(1, 0), (2, 0)]);
		assert_eq!(next, (0, -1));
		assert_eq!(bound, (0, -1));

		// Partial page mid-cycle tops up from fresh cycle and advances into fresh_bound.
		let (slice, next, bound) = advance_expiry_cursor(
			(2, 0), (3, 0), 3, vec![(3, 0)], Some((vec![(1, 0), (2, 0)], (5, 0))),
		);
		assert_eq!(slice, vec![(3, 0), (1, 0), (2, 0)]);
		assert_eq!(next, (2, 0));
		assert_eq!(bound, (5, 0));

		// Partial page mid-cycle where total items < limit deduplicates and resets.
		let (slice, next, bound) = advance_expiry_cursor(
			(2, 0), (3, 0), 4, vec![(3, 0)], Some((vec![(1, 0), (2, 0), (3, 0)], (3, 0))),
		);
		assert_eq!(slice, vec![(3, 0), (1, 0), (2, 0)]);
		assert_eq!(next, (0, -1));
		assert_eq!(bound, (0, -1));
	}

	#[test]
	fn expiry_retries_preserve_active_rotate_fairly_and_survive_aborts() {
		let mut q = ExpiryRetryQueue::default();
		// Published tx stays queued at count 0; first failure enters at count 1; clean no-op stays out.
		q.apply(&[], &[((10, 0), true, false), ((20, 0), false, true), ((30, 0), false, false)], 3);
		assert_eq!(q.counts.get(&(10, 0)), Some(&0));
		assert_eq!(q.counts.get(&(20, 0)), Some(&1));
		assert_eq!(q.counts.get(&(30, 0)), None);

		// Non-destructive select: an aborted pass that never calls apply() leaves the queue intact.
		let sel = q.select(Some(1));
		assert_eq!(sel, vec![(10, 0)]);
		assert_eq!(q.select(None), vec![(10, 0), (20, 0)]);

		// FIFO rotation with limit=1 and historical overlap on non-selected key (20, 0):
		// - (10, 0) publishes again and rotates to the back so (20, 0) is selected next.
		// - (20, 0) arrives via historical slice, preserves its prior count (1 -> 2), and is NOT reset to 1!
		q.apply(&sel, &[((10, 0), true, false), ((20, 0), false, true)], 3);
		assert_eq!(q.select(Some(1)), vec![(20, 0)]);
		assert_eq!(q.counts.get(&(20, 0)), Some(&2));

		// Next pass: (20, 0) selected and fails (2 -> 3); (10, 0) becomes inactive no-op and is removed!
		let sel = q.select(Some(1));
		assert_eq!(sel, vec![(20, 0)]);
		q.apply(&sel, &[((20, 0), false, true), ((10, 0), false, false)], 3);
		assert_eq!(q.counts.get(&(10, 0)), None);
		assert_eq!(q.counts.get(&(20, 0)), Some(&3));

		// 4th consecutive failure evicts (20, 0) cleanly back to the round-robin cursor.
		let sel = q.select(Some(1));
		q.apply(&sel, &[((20, 0), false, true)], 3);
		assert_eq!(q.counts.get(&(20, 0)), None);
		assert!(q.select(None).is_empty());
	}

	#[test]
	fn dead_sightings_caches_per_gen_expires_ttl_prunes_and_clears_on_rollback() {
		let mut cache = super::DeadSightings::default();
		let a = ([0x11u8; 32], 0u32);
		let b = ([0x22u8; 32], 1u32);
		let c = ([0x33u8; 32], 2u32);
		let t0 = std::time::Instant::now();

		// First pass at gen 0 returns all sightings.
		assert_eq!(cache.filter(0, t0, vec![a, b], |x| *x), vec![a, b]);
		cache.insert_for_gen(0, t0, [a]);
		// Second pass within TTL at gen 0 skips `a`, keeps `b` and new `c`.
		assert_eq!(cache.filter(0, t0 + std::time::Duration::from_secs(60), vec![a, b, c], |x| *x), vec![b, c]);
		// Once TTL expires, `a` is re-verified even without a rollback.
		let after_ttl = t0 + super::DEAD_SIGHTING_TTL + std::time::Duration::from_secs(1);
		assert_eq!(cache.filter(0, after_ttl, vec![a, b], |x| *x), vec![a, b]);
		cache.insert_for_gen(0, after_ttl, [a]);
		// Rollback clears cache immediately and ignores stale inserts from older gen.
		assert_eq!(cache.filter(1, after_ttl, vec![a, b], |x| *x), vec![a, b]);
		cache.insert_for_gen(0, after_ttl, [a]);
		assert_eq!(cache.filter(1, after_ttl, vec![a, b], |x| *x), vec![a, b]);
		// Valid insert for gen 1 is retained, and pruned when sightings shrink.
		cache.insert_for_gen(1, after_ttl, [a, b]);
		assert_eq!(cache.filter(1, after_ttl, vec![b], |x| *x), vec![]);
		assert_eq!(cache.spent.len(), 1);
		assert!(cache.spent.contains_key(&b));

		// Rotating fill window advances across passes without starving later entries,
		// and a stale generation returns empty without perturbing the active cursor.
		let all = vec![a, b, c];
		assert_eq!(cache.take_fill_window(1, &all, 2), vec![a, b]);
		assert_eq!(cache.take_fill_window(0, &all, 2), vec![]);
		assert_eq!(cache.take_fill_window(1, &all, 2), vec![c, a]);
		assert_eq!(cache.take_fill_window(1, &[], 2), vec![]);
		assert_eq!(cache.take_fill_window(1, &all, 0), vec![]);
	}

	#[test]
	fn waiting_reassignments_caches_per_gen_expires_ttl_and_clears_on_rollback() {
		let mut cache = super::WaitingReassignments::default();
		let t1 = [0x11u8; 32];
		let t2 = [0x22u8; 32];
		let s1 = vec![(vec![0xaa, 0xbb], 0u64)];
		let s2 = vec![(vec![0xcc, 0xdd], 1u64)];
		let t0 = std::time::Instant::now();

		assert_eq!(cache.get(0, t0, &t1), None);
		cache.insert(0, t0, t1, s1.clone());
		assert_eq!(cache.get(0, t0 + std::time::Duration::from_secs(30), &t1), Some(s1.clone()));

		// Empty watched_scripts are ignored.
		cache.insert(0, t0, t2, vec![]);
		assert_eq!(cache.get(0, t0, &t2), None);

		// TTL expiration evicts the entry, and hits do not refresh TTL.
		assert_eq!(cache.get(0, t0 + super::WAITING_REASSIGNMENT_TTL - std::time::Duration::from_secs(1), &t1), Some(s1.clone()));
		let after_ttl = t0 + super::WAITING_REASSIGNMENT_TTL + std::time::Duration::from_secs(1);
		assert_eq!(cache.get(0, after_ttl, &t1), None);
		assert!(cache.entries.is_empty());

		// Rollback (disconnect_gen change) clears all entries immediately, and
		// stale-generation inserts/lookups are ignored.
		cache.insert(0, after_ttl, t1, s1.clone());
		cache.insert(0, after_ttl, t2, s2.clone());
		assert_eq!(cache.get(1, after_ttl, &t1), None);
		assert!(cache.entries.is_empty());
		cache.insert(0, after_ttl, t1, s1.clone());
		assert_eq!(cache.get(1, after_ttl, &t1), None);
		assert_eq!(cache.get(0, after_ttl, &t1), None);

		// Remove drops only the requested transfer.
		cache.insert(1, after_ttl, t1, s1.clone());
		cache.insert(1, after_ttl, t2, s2.clone());
		cache.remove(&t1);
		assert_eq!(cache.get(1, after_ttl, &t1), None);
		assert_eq!(cache.get(1, after_ttl, &t2), Some(s2));
	}

	#[test]
	fn dead_sightings_filter_subset_preserves_other_entries() {
		let mut cache = super::DeadSightings::default();
		let leaf_key = ([0x11u8; 32], 0u32);
		let cp_dead = ([0x22u8; 32], 1u32);
		let cp_live = ([0x33u8; 32], 2u32);
		let t0 = std::time::Instant::now();

		// Prime cache with both a dead leaf sighting and a dead checkpoint sighting.
		let _ = cache.filter(1, t0, vec![leaf_key, cp_dead, cp_live], |&k| k);
		cache.insert_for_gen(1, t0, [leaf_key, cp_dead]);

		// Filtering a checkpoint-only subset must filter cp_dead WITHOUT pruning leaf_key.
		let kept = cache.filter_subset(1, t0 + std::time::Duration::from_secs(10), vec![cp_dead, cp_live], |&k| k);
		assert_eq!(kept, vec![cp_live]);
		assert!(cache.spent.contains_key(&leaf_key), "subset filter must not evict unrelated dead leaf sightings");

		// Stale generation (gen < self.gen) returns items unfiltered without rolling back self.gen
		// for both `filter` and `filter_subset`.
		let stale = cache.filter_subset(0, t0 + std::time::Duration::from_secs(10), vec![cp_dead, cp_live], |&k| k);
		assert_eq!(stale, vec![cp_dead, cp_live]);
		let stale_full = cache.filter(0, t0 + std::time::Duration::from_secs(10), vec![leaf_key, cp_dead, cp_live], |&k| k);
		assert_eq!(stale_full, vec![leaf_key, cp_dead, cp_live]);
		assert!(cache.spent.contains_key(&leaf_key));

		// Forward generation bump clears the cache.
		let after_reorg = cache.filter_subset(2, t0 + std::time::Duration::from_secs(10), vec![cp_dead, cp_live], |&k| k);
		assert_eq!(after_reorg, vec![cp_dead, cp_live]);
		assert!(cache.spent.is_empty());
	}

	#[test]
	fn dead_sightings_and_waiting_reassignments_stagger_batch_expirations() {
		let t0 = std::time::Instant::now();
		let mut dead = super::DeadSightings::default();
		let keys: Vec<([u8; 32], u32)> = (0u8..8).map(|i| ([i; 32], i as u32)).collect();
		let _ = dead.filter(0, t0, keys.clone(), |&k| k);
		dead.insert_for_gen(0, t0, keys.clone());
		// At exact TTL, the earliest entry has expired while later staggered entries remain cached.
		let mid = dead.filter(0, t0 + super::DEAD_SIGHTING_TTL, keys.clone(), |&k| k);
		assert!(!mid.is_empty() && mid.len() < keys.len(), "expected partial staggered expiry, got {}/{}", mid.len(), keys.len());
		// By 2 * TTL, all entries have expired.
		let all = dead.filter(0, t0 + super::DEAD_SIGHTING_TTL * 2, keys.clone(), |&k| k);
		assert_eq!(all.len(), keys.len());

		let mut wait = super::WaitingReassignments::default();
		let t_a = [0x01u8; 32];
		let t_b = [0x02u8; 32];
		let s = vec![(vec![0xaa], 0u64)];
		wait.insert(0, t0, t_a, s.clone());
		wait.insert(0, t0, t_b, s.clone());
		// First insert expires at exact TTL; second insert is staggered past TTL and expires before 2 * TTL.
		let after_one = t0 + super::WAITING_REASSIGNMENT_TTL;
		assert_eq!(wait.get(0, after_one, &t_a), None);
		assert_eq!(wait.get(0, after_one, &t_b), Some(s));
		let after_two = t0 + super::WAITING_REASSIGNMENT_TTL * 2;
		assert_eq!(wait.get(0, after_two, &t_b), None);
	}

	#[test]
	fn checkpoint_sweeps_caches_none_and_some_expires_ttl_and_clears_on_rollback() {
		let mut cache = super::CheckpointSweeps::default();
		let l1 = [0x11u8; 32];
		let l2 = [0x22u8; 32];
		let tok = elements::AssetId::from_byte_array([0x44u8; 32]);
		let t0 = std::time::Instant::now();

		assert_eq!(cache.get(0, t0, &l1), None);
		cache.insert(0, t0, l1, None);
		cache.insert(0, t0, l2, Some(tok));
		assert_eq!(cache.get(0, t0 + std::time::Duration::from_secs(30), &l1), Some(None));
		assert_eq!(cache.get(0, t0 + std::time::Duration::from_secs(30), &l2), Some(Some(tok)));

		// TTL expiration evicts entries and hits do not refresh TTL.
		let near_ttl = t0 + super::CHECKPOINT_SWEEP_TTL - std::time::Duration::from_secs(1);
		assert_eq!(cache.get(0, near_ttl, &l1), Some(None));
		let after_ttl = t0 + super::CHECKPOINT_SWEEP_TTL + std::time::Duration::from_secs(1);
		assert_eq!(cache.get(0, after_ttl, &l1), None);
		assert_eq!(cache.get(0, after_ttl, &l2), None);
		assert!(cache.entries.is_empty());

		// Rollback clears all entries; stale-generation lookups/inserts neither roll back
		// `self.gen` nor evict gen-1 entries.
		cache.insert(0, after_ttl, l1, Some(tok));
		assert_eq!(cache.get(1, after_ttl, &l1), None);
		assert!(cache.entries.is_empty());
		cache.insert(1, after_ttl, l2, Some(tok));
		assert_eq!(cache.get(0, after_ttl, &l2), None);
		cache.insert(0, after_ttl, l1, Some(tok));
		assert_eq!(cache.gen, 1);
		assert_eq!(cache.get(1, after_ttl, &l1), None);
		assert_eq!(cache.get(1, after_ttl, &l2), Some(Some(tok)));

		// Candidate selection skips cached no-sweep and non-wanted tokens, deduplicates outpoints,
		// and admits cache misses and wanted tokens.
		let tok_other = elements::AssetId::from_byte_array([0x55u8; 32]);
		let l_none = [0x31u8; 32];
		let l_other = [0x32u8; 32];
		let l_wanted = [0x33u8; 32];
		let l_miss = [0x34u8; 32];
		let mut sel = super::CheckpointSweeps::default();
		sel.insert(1, after_ttl, l_none, None);
		sel.insert(1, after_ttl, l_other, Some(tok_other));
		sel.insert(1, after_ttl, l_wanted, Some(tok));
		let mut wanted = std::collections::HashSet::new();
		wanted.insert(tok);
		let op_wanted = ([0xaa; 32], 0u32);
		let op_miss = ([0xbb; 32], 1u32);
		let chosen = sel.select_checkpoint_candidates(1, after_ttl, vec![
			(l_none, [0x01; 32], 0),
			(l_other, [0x02; 32], 0),
			(l_wanted, op_wanted.0, op_wanted.1),
			(l_miss, op_wanted.0, op_wanted.1), // duplicate outpoint: ignored
			(l_miss, op_miss.0, op_miss.1),
		], &wanted);
		assert_eq!(chosen, vec![
			(l_wanted, elements::OutPoint::new(super::txid_of(&op_wanted.0), op_wanted.1)),
			(l_miss, elements::OutPoint::new(super::txid_of(&op_miss.0), op_miss.1)),
		]);

		// Capacity enforcement and 60s rate-limited TTL pruning on saturation.
		let mut cap_cache = super::CheckpointSweeps::default();
		let t_fill = std::time::Instant::now();
		for i in 0..super::CHECKPOINT_SWEEP_CAP {
			let mut key = [0u8; 32];
			key[..8].copy_from_slice(&(i as u64).to_le_bytes());
			cap_cache.insert(1, t_fill, key, None);
		}
		assert_eq!(cap_cache.entries.len(), super::CHECKPOINT_SWEEP_CAP);
		let overflow_a = [0xeeu8; 32];
		let overflow_b = [0xefu8; 32];
		let overflow_c = [0xffu8; 32];
		// Trigger the first saturation prune 10s before TTL expiry: entries are still live, so
		// overflow_a is dropped and `last_prune` is recorded.
		let t_pre_expiry = t_fill + super::CHECKPOINT_SWEEP_TTL - std::time::Duration::from_secs(10);
		cap_cache.insert(1, t_pre_expiry, overflow_a, Some(tok));
		assert_eq!(cap_cache.entries.len(), super::CHECKPOINT_SWEEP_CAP);
		assert_eq!(cap_cache.get(1, t_pre_expiry, &overflow_a), None);
		// 20s later (past TTL, but only 20s since `last_prune` < 60s cooldown): pruning is
		// suppressed, so overflow_b is still dropped.
		let t_cooldown = t_pre_expiry + std::time::Duration::from_secs(20);
		cap_cache.insert(1, t_cooldown, overflow_b, Some(tok));
		assert_eq!(cap_cache.entries.len(), super::CHECKPOINT_SWEEP_CAP);
		assert_eq!(cap_cache.get(1, t_cooldown, &overflow_b), None);
		// Once >=60s have elapsed since `last_prune`, saturation prunes expired entries and admits overflow_c.
		let t_after_cooldown = t_pre_expiry + std::time::Duration::from_secs(61);
		cap_cache.insert(1, t_after_cooldown, overflow_c, Some(tok));
		assert_eq!(cap_cache.entries.len(), 1);
		assert_eq!(cap_cache.get(1, t_after_cooldown, &overflow_c), Some(Some(tok)));
	}

	#[test]
	fn swept_totals_groups_by_asset_and_orders_burn_fee_assets() {
		use arca_covenant::{CheckpointExit, CheckpointPolicy, ClockSchedule, ExplicitOutput, FeeSource, MedianTime, RelativeTime, sweep_tx};
		use elements::hashes::Hash;
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		use std::collections::HashSet;

		let secp = Secp256k1::new();
		let kp_a = Keypair::from_seckey_slice(&secp, &[1u8; 32]).unwrap();
		let kp_s = Keypair::from_seckey_slice(&secp, &[2u8; 32]).unwrap();
		let asset_a = elements::AssetId::from_byte_array([0x11u8; 32]);
		let asset_b = elements::AssetId::from_byte_array([0x22u8; 32]);
		let asset_c = elements::AssetId::from_byte_array([0x33u8; 32]);
		let asset_z = elements::AssetId::from_byte_array([0x44u8; 32]);
		let token = elements::AssetId::from_byte_array([0x99u8; 32]);
		let sched = ClockSchedule::new(
			token,
			kp_s.x_only_public_key().0,
			RelativeTime::from_units(1).unwrap(),
			vec![MedianTime::from_consensus(1_700_000_000).unwrap()],
		).unwrap();
		let cp = CheckpointPolicy {
			owner: kp_a.x_only_public_key().0,
			operator: kp_s.x_only_public_key().0,
			salt: [0x44u8; 32],
			chain: arca_covenant::Chain::new(elements::BlockHash::all_zeros()),
			sweep: Some(sched.sweep(true, false)),
			v2: false,
			exit: None,
		};
		let cp_with_exit = CheckpointPolicy {
			exit: Some(CheckpointExit::plain(RelativeTime::from_units(2).unwrap())),
			..cp
		};
		assert_ne!(cp.script_pubkey(), cp_with_exit.script_pubkey());
		let op1 = elements::OutPoint::new(super::txid_of(&[0x01; 32]), 0);
		let op2 = elements::OutPoint::new(super::txid_of(&[0x02; 32]), 1);
		let op3 = elements::OutPoint::new(super::txid_of(&[0x03; 32]), 2);
		let token_op = elements::OutPoint::new(super::txid_of(&[0x04; 32]), 0);
		let swept = vec![
			cp.sweepable(op1, asset_a, 1000).unwrap(),
			cp_with_exit.sweepable(op2, asset_b, 2500).unwrap(),
			cp.sweepable(op3, asset_a, 500).unwrap(),
		];
		let held = super::swept_totals(&swept).unwrap();
		assert_eq!(held.len(), 2);
		assert_eq!(held[&asset_a], 1500);
		assert_eq!(held[&asset_b], 2500);

		// Burn-only fee ordering excludes batch/issuer-burned assets (including a secondary
		// issuer asset `asset_z` not in `held`), prefers non-held fee assets (`asset_c`),
		// and falls back to non-burned held fee assets (`asset_b`) rather than stranding.
		let burned: HashSet<_> = [asset_a, asset_z].into_iter().collect();
		assert_eq!(
			super::order_burn_sweep_fee_assets(&[asset_a, asset_b, asset_z, asset_c], &burned, Some(&held)),
			vec![asset_c, asset_b],
		);
		// When `held` covers every non-burned configured fee asset, `asset_b` remains usable.
		assert_eq!(
			super::order_burn_sweep_fee_assets(&[asset_a, asset_b], &burned, Some(&held)),
			vec![asset_b],
		);
		let formatted = super::format_held(&held);
		assert!(formatted.contains(&format!("1500 of {}", asset_a)));
		assert!(formatted.contains(&format!("2500 of {}", asset_b)));

		// Per-asset payouts assemble a valid multi-asset sweep_tx (including a checkpoint
		// with an owner exit), while single-asset total payout fails with Overspend.
		let dest = elements::Script::new_v0_wpkh(&elements::WPubkeyHash::all_zeros());
		let outs: Vec<ExplicitOutput> = held.iter().map(|(a, v)| {
			let paid = if *a == asset_a { v - 100 } else { *v };
			ExplicitOutput::new(*a, paid, dest.clone())
		}).collect();
		let sw = sweep_tx(&sched, token_op, &swept, &outs, &FeeSource::Reserve).unwrap();
		assert_eq!(sw.token_input(), 3);
		assert_eq!(sw.tx.output.len(), 4); // asset_a, asset_b, token, fee

		// Burn-only multi-asset sweep paid by a fee coin of one of the non-burned swept assets.
		let burn_cp = CheckpointPolicy { sweep: Some(sched.sweep(true, true)), ..cp };
		let burn_swept = vec![
			burn_cp.sweepable(op1, asset_a, 1000).unwrap(),
			burn_cp.sweepable(op2, asset_b, 2500).unwrap(),
		];
		let fee_coin = FeeSource::Coin {
			outpoint: elements::OutPoint::new(super::txid_of(&[0x05; 32]), 0),
			coin: sequentia_ext::explicit_txout(sequentia_ext::AssetAmount::new(asset_b, 5000), dest.clone()),
			fee: 500,
			change: dest.clone(),
		};
		let burn_sw = sweep_tx(&sched, token_op, &burn_swept, &[], &fee_coin).unwrap();
		assert_eq!(burn_sw.token_input(), 2);
		assert_eq!(burn_sw.tx.output.len(), 5); // burn A, burn B, token, fee change B, fee B
		assert_eq!(burn_sw.tx.output[0].asset.explicit(), Some(asset_a));
		assert_eq!(burn_sw.tx.output[0].value.explicit(), Some(1000));
		assert!(burn_sw.tx.output[0].script_pubkey.is_op_return());
		assert_eq!(burn_sw.tx.output[1].asset.explicit(), Some(asset_b));
		assert_eq!(burn_sw.tx.output[1].value.explicit(), Some(2500));
		assert!(burn_sw.tx.output[1].script_pubkey.is_op_return());
		assert_eq!(burn_sw.tx.output[2].asset.explicit(), Some(token));
		assert_eq!(burn_sw.tx.output[2].value.explicit(), Some(1));
		assert_eq!(burn_sw.tx.output[2].script_pubkey, sched.r().script_pubkey());
		assert_eq!(burn_sw.tx.output[3].asset.explicit(), Some(asset_b));
		assert_eq!(burn_sw.tx.output[3].value.explicit(), Some(4500));
		assert_eq!(burn_sw.tx.output[3].script_pubkey, dest);
		assert_eq!(burn_sw.tx.output[4].asset.explicit(), Some(asset_b));
		assert_eq!(burn_sw.tx.output[4].value.explicit(), Some(500));
		assert!(burn_sw.tx.output[4].is_fee());

		// Single-asset sum fails with Overspend, reproducing the pre-fix bug.
		let bad_total: u64 = swept.iter().map(|s| s.value).sum();
		let bad_outs = vec![ExplicitOutput::new(asset_a, bad_total - 100, dest.clone())];
		assert!(matches!(
			sweep_tx(&sched, token_op, &swept, &bad_outs, &FeeSource::Reserve),
			Err(arca_covenant::SpendError::Overspend { asset, outputs, available })
				if asset == asset_a && outputs == bad_total - 100 && available == 1500
		));

		// Overflow must return WatcherError::Build rather than wrapping.
		let overflow = vec![
			cp.sweepable(op1, asset_a, u64::MAX).unwrap(),
			cp.sweepable(op2, asset_a, 1).unwrap(),
		];
		assert!(matches!(super::swept_totals(&overflow), Err(super::WatcherError::Build(_))));

		// Distinct assets whose combined values exceed u64::MAX succeed because totals are per-asset.
		let multi_large = vec![
			cp.sweepable(op1, asset_a, u64::MAX).unwrap(),
			cp.sweepable(op2, asset_b, 1).unwrap(),
		];
		let held_large = super::swept_totals(&multi_large).unwrap();
		assert_eq!(held_large[&asset_a], u64::MAX);
		assert_eq!(held_large[&asset_b], 1);

		// Zero-value entries are ignored in `held`.
		let zero = vec![cp.sweepable(op1, asset_a, 0).unwrap()];
		assert!(super::swept_totals(&zero).unwrap().is_empty());
	}

	#[test]
	fn waiting_reassignments_collect_cached_skips_fills_dedups_and_handles_gen() {
		let mut cache = super::WaitingReassignments::default();
		let t0 = std::time::Instant::now();
		let tf_a = [0x01u8; 32];
		let tf_b = [0x02u8; 32];
		let tf_fill = [0x03u8; 32];
		let tf_miss = [0x04u8; 32];
		let s1 = vec![0x51, 0x20, 0xaa];
		let s2 = vec![0x51, 0x20, 0xbb];
		let s3 = vec![0x51, 0x20, 0xcc];

		cache.insert(2, t0, tf_a, vec![(s1.clone(), 0), (s2.clone(), 0)]);
		cache.insert(2, t0, tf_b, vec![(s2.clone(), 1), (s3.clone(), 0)]);
		cache.insert(2, t0, tf_fill, vec![(vec![0x51, 0x20, 0xdd], 0)]);

		let signed_fills = std::collections::HashSet::from([tf_fill]);
		let (cached, union) = cache.collect_cached(2, t0 + std::time::Duration::from_secs(10), &[tf_a, tf_b, tf_fill, tf_miss], &signed_fills);
		assert_eq!(cached.len(), 2);
		assert!(cached.contains_key(&tf_a));
		assert!(cached.contains_key(&tf_b));
		assert!(!cached.contains_key(&tf_fill));
		assert!(!cached.contains_key(&tf_miss));
		// Shared script `s2` appears once in the deduplicated union.
		assert_eq!(union, vec![s1.clone(), s2.clone(), s3.clone()]);

		// should_skip_cached: matching zero baseline + same gen -> skip and keep cached.
		let empty_counts = std::collections::HashMap::new();
		assert!(cache.should_skip_cached(&tf_a, &cached[&tf_a], &empty_counts, 2, 2));
		assert!(cache.get(2, t0, &tf_a).is_some());

		// should_skip_cached: unsighted script becomes sighted (0 -> 1) -> evict and do not skip.
		let count_s2_1 = std::collections::HashMap::from([(s2.clone(), 1u64)]);
		assert!(!cache.should_skip_cached(&tf_a, &cached[&tf_a], &count_s2_1, 2, 2));
		assert!(cache.get(2, t0, &tf_a).is_none());

		// should_skip_cached: previously-sighted script at exact baseline (1 == 1) -> skip.
		assert!(cache.should_skip_cached(&tf_b, &cached[&tf_b], &count_s2_1, 2, 2));
		assert!(cache.get(2, t0, &tf_b).is_some());

		// should_skip_cached: second outpoint on previously-sighted script (1 -> 2) -> evict.
		let count_s2_2 = std::collections::HashMap::from([(s2.clone(), 2u64)]);
		assert!(!cache.should_skip_cached(&tf_b, &cached[&tf_b], &count_s2_2, 2, 2));
		assert!(cache.get(2, t0, &tf_b).is_none());

		// should_skip_cached: baseline drop (1 -> 0) or disconnect_gen change -> evict.
		cache.insert(2, t0, tf_b, vec![(s2.clone(), 1), (s3.clone(), 0)]);
		let (cached_b, _) = cache.collect_cached(2, t0, &[tf_b], &signed_fills);
		assert!(!cache.should_skip_cached(&tf_b, &cached_b[&tf_b], &empty_counts, 2, 2));
		assert!(cache.get(2, t0, &tf_b).is_none());

		cache.insert(2, t0, tf_b, vec![(s2.clone(), 1), (s3.clone(), 0)]);
		let (cached_b2, _) = cache.collect_cached(2, t0, &[tf_b], &signed_fills);
		assert!(!cache.should_skip_cached(&tf_b, &cached_b2[&tf_b], &count_s2_1, 2, 3));
		assert!(cache.get(2, t0, &tf_b).is_none());

		// Stale generation returns empty without evicting gen-2 entries.
		cache.insert(2, t0, tf_a, vec![(s1.clone(), 0)]);
		let (stale_cached, stale_union) = cache.collect_cached(1, t0, &[tf_a], &signed_fills);
		assert!(stale_cached.is_empty());
		assert!(stale_union.is_empty());
		assert_eq!(cache.gen, 2);
		assert!(cache.get(2, t0, &tf_a).is_some());

		// Rollback generation clears cache even when transfer slice is empty.
		let (rolled_cached, rolled_union) = cache.collect_cached(3, t0, &[], &signed_fills);
		assert!(rolled_cached.is_empty());
		assert!(rolled_union.is_empty());
		assert_eq!(cache.gen, 3);
		assert!(cache.entries.is_empty());
	}

	#[tokio::test]
	async fn unroll_prefetch_dag_leaves_depth_16_plus_and_failed_chunks_unqueried() {
		// Exercises the production `prefetch_unroll_dag` BFS over a 20-hop transfer
		// chain L0 -> L1 -> ... -> L20 plus a fork at depth 15 (L15 -> [L16, L100],
		// L100 -> [L101]), plus a transient chunk failure scenario.
		let lid = |i: u8| -> [u8; 32] {
			let mut id = [0u8; 32];
			id[0] = i;
			id
		};
		let mk_row = |id: [u8; 32], state: crate::store::LeafState| crate::store::LeafRow {
			leaf_id: id,
			kind: crate::store::LeafKind::Batch,
			asset: [0x11; 32],
			value: 1_000,
			script_pubkey: vec![0x51, 0x20, id[0]],
			owner_key: [0x22; 32],
			hops: 0,
			record: vec![],
			state,
			spent_by: None,
		};
		let mut rows: std::collections::HashMap<[u8; 32], crate::store::LeafRow> = std::collections::HashMap::new();
		let mut graph: std::collections::HashMap<[u8; 32], Vec<[u8; 32]>> = std::collections::HashMap::new();
		for i in 0..20u8 {
			rows.insert(lid(i), mk_row(lid(i), crate::store::LeafState::Spent));
			graph.insert(lid(i), vec![lid(i + 1)]);
		}
		rows.insert(lid(20), mk_row(lid(20), crate::store::LeafState::Live));
		graph.get_mut(&lid(15)).unwrap().push(lid(100));
		rows.insert(lid(100), mk_row(lid(100), crate::store::LeafState::Spent));
		graph.insert(lid(100), vec![lid(101)]);
		rows.insert(lid(101), mk_row(lid(101), crate::store::LeafState::Live));

		let dag = super::prefetch_unroll_dag(
			vec![lid(0)],
			16,
			4,
			|chunk| {
				let res: std::collections::HashMap<_, _> = chunk.iter()
					.filter_map(|id| rows.get(id).cloned().map(|r| (*id, r)))
					.collect();
				async move { Ok::<_, &str>(res) }
			},
			|chunk| {
				let res: std::collections::HashMap<_, _> = chunk.iter()
					.filter_map(|id| graph.get(id).cloned().map(|v| (*id, v)))
					.collect();
				async move { Ok::<_, &str>(res) }
			},
		).await;
		for i in 0..=15u8 {
			assert!(dag.queried_leaves.contains(&lid(i)), "depth {} must be queried", i);
			assert!(dag.leaves.contains_key(&lid(i)), "depth {} row must be loaded", i);
			assert!(dag.queried_transfers.contains(&lid(i)), "depth {} transfer must be queried", i);
		}
		for i in [16u8, 17, 18, 19, 20, 100, 101] {
			assert!(!dag.queried_leaves.contains(&lid(i)), "depth/branch {} must NOT be marked queried", i);
			assert!(!dag.leaves.contains_key(&lid(i)), "depth/branch {} must NOT be loaded", i);
			assert!(!dag.queried_transfers.contains(&lid(i)), "depth/branch {} transfer must NOT be marked queried", i);
		}
		// Partial leaf-chunk failure: only succeeded chunk enters `queried_leaves`.
		let failed_dag = super::prefetch_unroll_dag(
			vec![lid(0), lid(1), lid(2)],
			16,
			2,
			|chunk| {
				let fail = chunk.contains(&lid(2));
				let res: std::collections::HashMap<_, _> = chunk.iter()
					.filter_map(|id| rows.get(id).cloned().map(|r| (*id, r)))
					.collect();
				async move { if fail { Err("transient") } else { Ok(res) } }
			},
			|_chunk| async move { Ok::<_, &str>(std::collections::HashMap::new()) },
		).await;
		assert!(failed_dag.queried_leaves.contains(&lid(0)));
		assert!(failed_dag.queried_leaves.contains(&lid(1)));
		assert!(!failed_dag.queried_leaves.contains(&lid(2)), "failed chunk leaf must remain unqueried");
		assert!(failed_dag.queried_transfers.is_empty(), "aborted hop must not mark transfers queried");
	}

	#[test]
	fn tree_outputs_all_confirmed_spent_respects_nodes_only_and_entries() {
		let root = ([0x01u8; 32], 0u32);
		let node_op = ([0x02u8; 32], 1u32);
		let entry_op = ([0x03u8; 32], 2u32);
		let sightings = vec![
			crate::store::TreeOutput {
				script_pubkey: vec![1],
				kind: crate::store::TreeScriptKind::Node,
				level: 0,
				idx: 0,
				value: 100,
				txid: node_op.0,
				vout: node_op.1,
			},
			crate::store::TreeOutput {
				script_pubkey: vec![2],
				kind: crate::store::TreeScriptKind::Entry,
				level: -1,
				idx: 0,
				value: 100,
				txid: entry_op.0,
				vout: entry_op.1,
			},
		];
		let mut spent = std::collections::HashSet::from([root, node_op]);
		// Reclaims (`nodes_only = true`) skip when root + all Nodes are confirmed-spent.
		assert!(super::tree_outputs_all_confirmed_spent(root, &sightings, &spent, true));
		// Sweeps (`nodes_only = false`) MUST NOT skip while an Entry sighting is not confirmed-spent.
		assert!(!super::tree_outputs_all_confirmed_spent(root, &sightings, &spent, false));
		// Once Entry is also confirmed-spent, sweeps can take the tree-exhausted fast path.
		spent.insert(entry_op);
		assert!(super::tree_outputs_all_confirmed_spent(root, &sightings, &spent, false));
		// Unspent root always blocks both.
		spent.remove(&root);
		assert!(!super::tree_outputs_all_confirmed_spent(root, &sightings, &spent, true));
		assert!(!super::tree_outputs_all_confirmed_spent(root, &sightings, &spent, false));
	}

	#[test]
	fn bounded_batch_cache_evicts_oldest_and_preserves_updates() {
		let mut zero = super::BoundedCache::<(i64, u32), u32>::new(0);
		zero.insert((1, 0), 10);
		assert_eq!(zero.get(&(1, 0)), None);

		let mut cache = super::BoundedCache::<(i64, u32), u32>::new(2);
		cache.insert((1, 0), 10);
		cache.insert((2, 0), 20);
		// Updating an existing key does not evict or duplicate its FIFO slot.
		cache.insert((1, 0), 11);
		assert_eq!(cache.get(&(1, 0)), Some(&11));
		assert_eq!(cache.get(&(2, 0)), Some(&20));
		assert_eq!(cache.entries.len(), 2);
		assert_eq!(cache.order.len(), 2);

		// Inserting a third key evicts the oldest key (1, 0).
		cache.insert((3, 0), 30);
		assert_eq!(cache.get(&(1, 0)), None);
		assert_eq!(cache.get(&(2, 0)), Some(&20));
		assert_eq!(cache.get(&(3, 0)), Some(&30));
		assert_eq!(cache.entries.len(), 2);
		assert_eq!(cache.order.len(), 2);
	}

	#[tokio::test]
	async fn prefetch_delegation_bfs_bounds_hops_cycles_shared_caps_and_disconnects() {
		use std::collections::{BTreeMap, BTreeSet, HashMap};
		use std::sync::atomic::{AtomicU64, Ordering};
		use std::sync::{Arc, Mutex};

		let id = |n: u32| -> [u8; 32] {
			let mut b = [0u8; 32];
			b[..4].copy_from_slice(&n.to_le_bytes());
			b
		};

		// 1. Multi-hop chain + shared descendant across two units: shared coin fetched once, chunked at batch_size=2.
		{
			let mut graph: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::new();
			graph.insert(id(1), vec![id(10)]);
			graph.insert(id(2), vec![id(10)]);
			graph.insert(id(10), vec![id(20), id(21)]);
			graph.insert(id(20), vec![id(30)]);
			let next = BTreeMap::from([
				(id(1), BTreeSet::from([0])),
				(id(2), BTreeSet::from([1])),
			]);
			let given = HashMap::from([(0, 1), (1, 1)]);
			let calls: Arc<Mutex<Vec<Vec<[u8; 32]>>>> = Arc::new(Mutex::new(Vec::new()));
			let calls_c = calls.clone();
			let ok = super::prefetch_delegation_bfs(
				next, given, 2, 100, 7, || 7,
				move |chunk| {
					let g = graph.clone();
					let calls_c = calls_c.clone();
					async move {
						calls_c.lock().unwrap().push(chunk.clone());
						Ok(chunk.into_iter().map(|c| (c, g.get(&c).cloned())).collect())
					}
				},
			).await.unwrap();
			assert!(ok);
			let fetched: Vec<[u8; 32]> = calls.lock().unwrap().iter().flatten().copied().collect();
			// Each of {1, 2, 10, 20, 21, 30} fetched exactly once.
			assert_eq!(fetched.len(), 6);
			assert_eq!(fetched.iter().copied().collect::<std::collections::HashSet<_>>().len(), 6);
			assert!(calls.lock().unwrap().iter().all(|c| c.len() <= 2));
		}

		// 2. 2-coin cycle terminates cleanly under WALK_READS without looping forever.
		{
			let graph = HashMap::from([
				(id(1), vec![id(2)]),
				(id(2), vec![id(1)]),
			]);
			let next = BTreeMap::from([(id(1), BTreeSet::from([0]))]);
			let given = HashMap::from([(0, 1)]);
			let fetches = Arc::new(AtomicU64::new(0));
			let f_c = fetches.clone();
			let ok = super::prefetch_delegation_bfs(
				next, given, 16, 100, 1, || 1,
				move |chunk| {
					let g = graph.clone();
					let f_c = f_c.clone();
					async move {
						f_c.fetch_add(chunk.len() as u64, Ordering::SeqCst);
						Ok(chunk.into_iter().map(|c| (c, g.get(&c).cloned())).collect())
					}
				},
			).await.unwrap();
			assert!(ok);
			assert_eq!(fetches.load(Ordering::SeqCst), 2);
		}

		// 3. Global max_coins cap strictly bounds total fetched coins even on wide fan-out.
		{
			let mut graph: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::new();
			graph.insert(id(1), (10..20).map(id).collect());
			let next = BTreeMap::from([(id(1), BTreeSet::from([0]))]);
			let given = HashMap::from([(0, 1)]);
			let fetched = Arc::new(AtomicU64::new(0));
			let f_c = fetched.clone();
			let ok = super::prefetch_delegation_bfs(
				next, given, 4, 5, 1, || 1,
				move |chunk| {
					let g = graph.clone();
					let f_c = f_c.clone();
					async move {
						f_c.fetch_add(chunk.len() as u64, Ordering::SeqCst);
						Ok(chunk.into_iter().map(|c| (c, g.get(&c).cloned())).collect())
					}
				},
			).await.unwrap();
			assert!(ok);
			assert_eq!(fetched.load(Ordering::SeqCst), 5);
		}

		// 4. Mid-BFS disconnect_gen advance aborts and returns Ok(false).
		{
			let graph = HashMap::from([(id(1), vec![id(2)])]);
			let next = BTreeMap::from([(id(1), BTreeSet::from([0]))]);
			let given = HashMap::from([(0, 1)]);
			let gen = Arc::new(AtomicU64::new(5));
			let gen_r = gen.clone();
			let gen_w = gen.clone();
			let ok = super::prefetch_delegation_bfs(
				next, given, 16, 100, 5,
				move || gen_r.load(Ordering::SeqCst),
				move |chunk| {
					let g = graph.clone();
					let gen_w = gen_w.clone();
					async move {
						gen_w.store(6, Ordering::SeqCst);
						Ok(chunk.into_iter().map(|c| (c, g.get(&c).cloned())).collect())
					}
				},
			).await.unwrap();
			assert!(!ok);
		}

		// 5. Store error propagates so caller logs warning and falls back to scalar reads.
		{
			let next = BTreeMap::from([(id(1), BTreeSet::from([0]))]);
			let given = HashMap::from([(0, 1)]);
			let res = super::prefetch_delegation_bfs(
				next, given, 16, 100, 1, || 1,
				|_chunk| async { Err(super::WatcherError::Build("simulated db err".into())) },
			).await;
			assert!(res.is_err());
		}

		// 6. Five-coin frontier splits into exact [2, 2, 1] fetch chunks at batch_size = 2.
		{
			let next: BTreeMap<[u8; 32], BTreeSet<usize>> = (1..=5).map(|i| (id(i), BTreeSet::from([0]))).collect();
			let given = HashMap::from([(0, 5)]);
			let sizes: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
			let sizes_c = sizes.clone();
			let ok = super::prefetch_delegation_bfs(
				next, given, 2, 100, 1, || 1,
				move |chunk| {
					let sizes_c = sizes_c.clone();
					async move {
						sizes_c.lock().unwrap().push(chunk.len());
						Ok(chunk.into_iter().map(|c| (c, None)).collect())
					}
				},
			).await.unwrap();
			assert!(ok);
			assert_eq!(*sizes.lock().unwrap(), vec![2, 2, 1]);
		}
	}

	#[tokio::test]
	async fn resolve_delegated_consents_filters_negatives_and_rechecks_positives_and_disconnects() {
		use std::sync::atomic::{AtomicU64, Ordering};
		use std::sync::Arc;

		// 1. Stable negative prefetch skips live check.
		{
			let live_calls = Arc::new(AtomicU64::new(0));
			let lc = live_calls.clone();
			let res = super::resolve_delegated_consents(
				true, 7, || 7,
				|| async { Ok::<Option<u32>, super::WatcherError>(None) },
				move || {
					let lc = lc.clone();
					async move {
						lc.fetch_add(1, Ordering::SeqCst);
						Ok(Some(99))
					}
				},
			).await.unwrap();
			assert_eq!(res, None);
			assert_eq!(live_calls.load(Ordering::SeqCst), 0);
		}

		// 2. Disconnect advancing during a negative prefetched walk falls back to live check.
		{
			let gen = Arc::new(AtomicU64::new(7));
			let gen_r = gen.clone();
			let gen_w = gen.clone();
			let live_calls = Arc::new(AtomicU64::new(0));
			let lc = live_calls.clone();
			let res = super::resolve_delegated_consents(
				true, 7,
				move || gen_r.load(Ordering::SeqCst),
				move || {
					let gen_w = gen_w.clone();
					async move {
						gen_w.store(8, Ordering::SeqCst);
						Ok::<Option<u32>, super::WatcherError>(None)
					}
				},
				move || {
					let lc = lc.clone();
					async move {
						lc.fetch_add(1, Ordering::SeqCst);
						Ok(Some(42))
					}
				},
			).await.unwrap();
			assert_eq!(res, Some(42));
			assert_eq!(live_calls.load(Ordering::SeqCst), 1);
		}

		// 3. Stale positive prefetch is re-verified live and rejected when live returns None.
		{
			let live_calls = Arc::new(AtomicU64::new(0));
			let lc = live_calls.clone();
			let res = super::resolve_delegated_consents(
				true, 7, || 7,
				|| async { Ok::<Option<u32>, super::WatcherError>(Some(1)) },
				move || {
					let lc = lc.clone();
					async move {
						lc.fetch_add(1, Ordering::SeqCst);
						Ok(None)
					}
				},
			).await.unwrap();
			assert_eq!(res, None);
			assert_eq!(live_calls.load(Ordering::SeqCst), 1);
		}

		// 4. Already-advanced disconnect_gen or absent prefetch skips prefetch and runs live check.
		for (has_prefetch, current_gen) in [(true, 8), (false, 7)] {
			let prefetch_calls = Arc::new(AtomicU64::new(0));
			let pc = prefetch_calls.clone();
			let live_calls = Arc::new(AtomicU64::new(0));
			let lc = live_calls.clone();
			let res = super::resolve_delegated_consents(
				has_prefetch, 7, move || current_gen,
				move || {
					let pc = pc.clone();
					async move {
						pc.fetch_add(1, Ordering::SeqCst);
						Ok::<Option<u32>, super::WatcherError>(None)
					}
				},
				move || {
					let lc = lc.clone();
					async move {
						lc.fetch_add(1, Ordering::SeqCst);
						Ok(Some(11))
					}
				},
			).await.unwrap();
			assert_eq!(res, Some(11));
			assert_eq!(prefetch_calls.load(Ordering::SeqCst), 0);
			assert_eq!(live_calls.load(Ordering::SeqCst), 1);
		}
	}

	#[test]
	fn tree_collection_skippable_requires_final_reclaim_for_full_collection() {
		use std::collections::HashSet;
		use arca_covenant::BatchKind;

		let k = (42i64, 0u32);
		let spent = HashSet::from([k]);
		let reclaimed = HashSet::from([k]);
		let empty: HashSet<(i64, u32)> = HashSet::new();

		// Early (`owed_only = true`) skips spent zero-entry trees without needing `fully_reclaimed`.
		assert!(super::tree_collection_skippable(BatchKind::Tree, true, k, &spent, &empty));
		assert!(!super::tree_collection_skippable(BatchKind::Tree, true, k, &empty, &reclaimed));

		// Full (`owed_only = false`) requires BOTH `spent_zero_entry_trees` AND `fully_reclaimed`.
		assert!(super::tree_collection_skippable(BatchKind::Tree, false, k, &spent, &reclaimed));
		assert!(!super::tree_collection_skippable(BatchKind::Tree, false, k, &spent, &empty));
		assert!(!super::tree_collection_skippable(BatchKind::Tree, false, k, &empty, &reclaimed));

		// Accumulator batches are never skipped by this fast path.
		assert!(!super::tree_collection_skippable(BatchKind::Accumulator, true, k, &spent, &reclaimed));
		assert!(!super::tree_collection_skippable(BatchKind::Accumulator, false, k, &spent, &reclaimed));
	}

	#[test]
	fn order_due_to_land_respects_exit_deadline_and_none() {
		let deadline = super::WalletPolicy::EXIT_DEADLINE;
		let expiry = deadline + 10_000;
		assert!(!super::order_due_to_land(expiry, None));
		assert!(!super::order_due_to_land(0, None));
		assert!(!super::order_due_to_land(expiry - deadline - 1, Some(expiry)));
		assert!(super::order_due_to_land(expiry - deadline, Some(expiry)));
		assert!(super::order_due_to_land(expiry + 1, Some(expiry)));
		// Saturating subtraction when expiry < EXIT_DEADLINE makes order immediately due.
		assert!(super::order_due_to_land(0, Some(deadline.saturating_sub(1))));
	}
}
