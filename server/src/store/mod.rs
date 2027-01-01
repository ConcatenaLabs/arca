//! The server's durable state, in PostgreSQL.
//!
//! The schema is `schema/V1__arca.sql` and the migrations after it
//! (`schema/V2__watcher.sql`, `schema/V3__operator_scripts.sql`,
//! `schema/V4__participation_waiting.sql`, `schema/V5__leaf_salt.sql`,
//! `schema/V6__signer_head.sql`, `schema/V7__signer_messages.sql`,
//! `schema/V8__stateless_challenges.sql`, `schema/V9__wanted_keys_freed.sql`,
//! `schema/V10__round_signer_head.sql`, `schema/V11__signed_record_heads.sql`,
//! `schema/V12__challenge_key.sql`, `schema/V13__reruns_are_ordinary.sql`,
//! `schema/V14__keeper_acks.sql`, `schema/V15__rerun_ties.sql`,
//! `schema/V16__keepers_pinned.sql`, `schema/V17__leaf_reserving.sql`,
//! `schema/V18__lightning_send.sql`, `schema/V19__lightning_receive.sql`,
//! `schema/V20__pending_coins.sql`, `schema/V21__takes.sql`,
//! `schema/V22__round_fills.sql`, `schema/V23__lightning_internal.sql`,
//! `schema/V24__distributions.sql`,
//! `schema/V25__shared_fills.sql`, `schema/V26__plans.sql`,
//! `schema/V27__resting_orders.sql`, `schema/V28__issuer_operated.sql`,
//! `schema/V29__fill_requests.sql`, `schema/V30__order_landings.sql`,
//! `schema/V31__supervised.sql`, `schema/V32__channels.sql`,
//! `schema/V33__accumulator_batches.sql`, `schema/V34__owed.sql`,
//! `schema/V35__release_delegation.sql`,
//! `schema/V36__paid_send_releases.sql`, `schema/V37__claim_lapse.sql`,
//! `schema/V38__no_sweep_batches.sql`, `schema/V39__claim_vest.sql`,
//! `schema/V40__held_strikes.sql`,
//! `schema/V41__strikes_on_dropped_coins.sql`, `schema/V42__slot_releases.sql`,
//! `schema/V43__record_formats.sql`, `schema/V44__watched_for_index.sql`,
//! `schema/V45__final_pass_indexes.sql`, `schema/V46__resting_order_reads.sql`,
//! `schema/V47__participation_arriving.sql`,
//! `schema/V48__offboard_by_participation.sql`, `schema/V49__leaf_made_xid.sql`,
//! `schema/V50__swap_lock.sql`, `schema/V51__resting_order_refresh.sql`,
//! `schema/V52__early_lightning_preimage.sql`, `schema/V53__pass_reads.sql`,
//! `schema/V54__lightning_send_retry.sql`, `schema/V55__round_held.sql`,
//! `schema/V56__plan_quote_terms.sql`, `schema/V57__supervised_htlc.sql`,
//! `schema/V58__active_state_and_mempool_indexes.sql`,
//! `schema/V59__wallet_coin_asset_value_index.sql`,
//! `schema/V60__board_not_credited_index.sql`,
//! `schema/V61__block_certified_height_index.sql`,
//! `schema/V62__leaf_live_index.sql`,
//! `schema/V63__lightning_receive_indexes.sql`,
//! `schema/V64__staker_fee_accrual.sql`),
//! built from
//! nothing by [`Store::connect`] and
//! applied in order, each once, under a lock. Every
//! rule that two requests could otherwise race past is held by the database
//! itself: a leaf script appears once ([`StoreError::ScriptReused`]), a leaf
//! salt is taken once, by one leaf or one leaf a participation wants
//! ([`StoreError::SaltReused`]), an
//! operator nonce is taken once ([`StoreError::NonceUsed`]), a key owns one leaf
//! ([`StoreError::KeyReused`]; a leaf of a participation that expired, never
//! credited, owns none, and a key a void or expired participation wanted is
//! free again), a leaf is given up once, by one transfer or by
//! one participation at a time (a participation that never runs, or whose
//! forfeits never come, gives back the coins no forfeit was signed for), and
//! no forfeit naming a lost round enters the watcher's log
//! ([`StoreError::RoundLost`]). Each
//! operation that changes more than one row runs in one transaction, so it
//! happens whole or not at all.
//!
//! Leaves are keyed by their leaf id, never by an outpoint.

use std::time::Duration;

use std::sync::Arc;

use bb8::PooledConnection;
use tokio_postgres::error::SqlState;

mod boards;
mod chain;
mod channels;
mod connections;
mod coins;
mod delegations;
mod distributions;
mod lightning;
mod locks;
mod mailbox;
mod nursery;
pub mod open;
mod orders;
mod owed;
mod participations;
mod plans;
mod pool;
mod reserving;
mod rounds;
mod staker_fees;
mod supervision;
mod transfers;
mod wallet;
mod watcher;

pub use boards::{BoardRow, BoardState};
pub use channels::{Begun, ChannelNoteRow, ChannelSeen, ChannelStateRow, NewChannelState};
pub use chain::{BlockRow, Scan, ScannedOutput};
pub use connections::{ConnError, PoolSettings, CHECK_WITHIN};
pub use coins::{LeafKind, LeafRow, LeafState, NewCoin, NewScript, ScriptKind};
pub(crate) use coins::leaf_on;
pub use delegations::{CoinReads, DelegationRow, HolderReleaseRow, SpentBy};
pub(crate) use delegations::{
	delegation_on, holder_releases_on, paid_send_releases_on, refresh_open_on, spent_by_for_steps_on, ReclaimStepCheck,
};
pub use distributions::{ClaimRow, DistributionRow, NewDistribution, ReturnRow};
pub use lightning::{NewReceive, ReceiveRow, ReceiveState, SendRow, SendState};
pub(crate) use lightning::send_of_leaf_on;
pub use locks::{LockRow, LockState, NewLock};
pub(crate) use locks::is_open_lock_on;
pub use mailbox::MailboxMessage;
pub use pool::{InFlightSlot, PoolFlow};
pub use plans::{NewPlan, NewPlanStep, PlanRow, PlanState, PlanStepRow, QuoteTerms, StepState};
pub use reserving::{ServedBatch, ServedBoard, ServedForfeit, ServedLeaf, ServedMadeBy, ServedTransferSpend};
pub use nursery::{NurseryRow, NurseryState};
pub use orders::{NewOrderFill, OrderFillRow, RestingOrderRow};
pub use owed::{ClaimOutcome, NewOwed, OwedRow, OwedState};
pub use participations::{
	AttemptRow, FillRow, ForfeitRow, NewForfeit, NewParticipation, ParticipationInput, ParticipationOutput, ParticipationRow,
	ParticipationState, ReleaseRow, Restored, WantedKind, Withdrawal,
};
pub use rounds::{
	BatchLeafRow, BatchRow, MintRow, NewBatch, NewBatchLeaf, NewOffboard, NewRerun, NewRound, NewRoundFill, OffboardRow, Placement,
	RoundRow, RoundState, StoredReserve,
};
pub(crate) use rounds::{batch_leaves_under_on, batches_on, rounds_on};
pub use staker_fees::{StakerFeeAccrualRow, StakerFeeAccrualState};
pub use supervision::HoldRow;
pub use transfers::{NewReassignment, NewTransferInput, NewTransferOutput, RecordHeadRow, StoredInput, TransferRow};
pub use wallet::{BalanceCoin, WalletCoin, WalletRefusal, WalletSteadySnapshot};
pub use watcher::{NewTreeScript, NewWatcherTx, TreeOutput, TreeScriptKind, WatcherTxRow};

/// The migrations, in order: `(version, SQL)`. The schema is squashed into the
/// first; a change to a schema a server has run is a new entry, never an edit
/// of an old one.
const MIGRATIONS: &[(i32, &str)] = &[
	(1, include_str!("../../schema/V1__arca.sql")),
	(2, include_str!("../../schema/V2__watcher.sql")),
	(3, include_str!("../../schema/V3__operator_scripts.sql")),
	(4, include_str!("../../schema/V4__participation_waiting.sql")),
	(5, include_str!("../../schema/V5__leaf_salt.sql")),
	(6, include_str!("../../schema/V6__signer_head.sql")),
	(7, include_str!("../../schema/V7__signer_messages.sql")),
	(8, include_str!("../../schema/V8__stateless_challenges.sql")),
	(9, include_str!("../../schema/V9__wanted_keys_freed.sql")),
	(10, include_str!("../../schema/V10__round_signer_head.sql")),
	(11, include_str!("../../schema/V11__signed_record_heads.sql")),
	(12, include_str!("../../schema/V12__challenge_key.sql")),
	(13, include_str!("../../schema/V13__reruns_are_ordinary.sql")),
	(14, include_str!("../../schema/V14__keeper_acks.sql")),
	(15, include_str!("../../schema/V15__rerun_ties.sql")),
	(16, include_str!("../../schema/V16__keepers_pinned.sql")),
	(17, include_str!("../../schema/V17__leaf_reserving.sql")),
	(18, include_str!("../../schema/V18__lightning_send.sql")),
	(19, include_str!("../../schema/V19__lightning_receive.sql")),
	(20, include_str!("../../schema/V20__pending_coins.sql")),
	(21, include_str!("../../schema/V21__takes.sql")),
	(22, include_str!("../../schema/V22__round_fills.sql")),
	(23, include_str!("../../schema/V23__lightning_internal.sql")),
	(24, include_str!("../../schema/V24__distributions.sql")),
	(25, include_str!("../../schema/V25__shared_fills.sql")),
	(26, include_str!("../../schema/V26__plans.sql")),
	(27, include_str!("../../schema/V27__resting_orders.sql")),
	(28, include_str!("../../schema/V28__issuer_operated.sql")),
	(29, include_str!("../../schema/V29__fill_requests.sql")),
	(30, include_str!("../../schema/V30__order_landings.sql")),
	(31, include_str!("../../schema/V31__supervised.sql")),
	(32, include_str!("../../schema/V32__channels.sql")),
	(33, include_str!("../../schema/V33__accumulator_batches.sql")),
	(34, include_str!("../../schema/V34__owed.sql")),
	(35, include_str!("../../schema/V35__release_delegation.sql")),
	(36, include_str!("../../schema/V36__paid_send_releases.sql")),
	(37, include_str!("../../schema/V37__claim_lapse.sql")),
	(38, include_str!("../../schema/V38__no_sweep_batches.sql")),
	(39, include_str!("../../schema/V39__claim_vest.sql")),
	(40, include_str!("../../schema/V40__held_strikes.sql")),
	(41, include_str!("../../schema/V41__strikes_on_dropped_coins.sql")),
	(42, include_str!("../../schema/V42__slot_releases.sql")),
	(43, include_str!("../../schema/V43__record_formats.sql")),
	(44, include_str!("../../schema/V44__watched_for_index.sql")),
	(45, include_str!("../../schema/V45__final_pass_indexes.sql")),
	(46, include_str!("../../schema/V46__resting_order_reads.sql")),
	(47, include_str!("../../schema/V47__participation_arriving.sql")),
	(48, include_str!("../../schema/V48__offboard_by_participation.sql")),
	(49, include_str!("../../schema/V49__leaf_made_xid.sql")),
	(50, include_str!("../../schema/V50__swap_lock.sql")),
	(51, include_str!("../../schema/V51__resting_order_refresh.sql")),
	(52, include_str!("../../schema/V52__early_lightning_preimage.sql")),
	(53, include_str!("../../schema/V53__pass_reads.sql")),
	(54, include_str!("../../schema/V54__lightning_send_retry.sql")),
	(55, include_str!("../../schema/V55__round_held.sql")),
	(56, include_str!("../../schema/V56__plan_quote_terms.sql")),
	(57, include_str!("../../schema/V57__supervised_htlc.sql")),
	(58, include_str!("../../schema/V58__active_state_and_mempool_indexes.sql")),
	(59, include_str!("../../schema/V59__wallet_coin_asset_value_index.sql")),
	(60, include_str!("../../schema/V60__board_not_credited_index.sql")),
	(61, include_str!("../../schema/V61__block_certified_height_index.sql")),
	(62, include_str!("../../schema/V62__leaf_live_index.sql")),
	(63, include_str!("../../schema/V63__lightning_receive_indexes.sql")),
	(64, include_str!("../../schema/V64__staker_fee_accrual.sql")),
];

/// A rebindable message the server asks the signer to sign, recorded before
/// it asks: the leaf it is for (its owner key and salt), its digest, and
/// whether it is a forfeit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerMessage {
	pub owner: [u8; 32],
	pub salt: [u8; 32],
	pub digest: [u8; 32],
	pub forfeit: bool,
}

/// Records `messages` inside `t`; one recorded before is left as it is.
pub(crate) async fn insert_messages(t: &tokio_postgres::Transaction<'_>, messages: &[SignerMessage]) -> Result<(), StoreError> {
	for m in messages {
		t.execute(
			"INSERT INTO signer_message (owner, salt, digest, kind) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
			&[&&m.owner[..], &&m.salt[..], &&m.digest[..], &if m.forfeit { "forfeit" } else { "spend" }],
		).await?;
	}
	Ok(())
}

/// An arbitrary key for the advisory lock that serialises migrations.
const MIGRATION_LOCK: i64 = 0x4172_6361_5363_6865;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
	#[error("cannot get a database connection: {0}")]
	Pool(String),
	/// Every connection was in use for the whole of the pool's wait: the
	/// server is busy, and the same request can be made again in a moment.
	#[error("the server is busy: no database connection came free within {0:?}; try again in a moment")]
	Busy(Duration),
	#[error("database error at {0}")]
	Db(DbFailure),
	#[error("the database holds a value this server cannot read: {0}")]
	Corrupt(String),
	#[error("an output script is already known to the server: a leaf script is never funded twice")]
	ScriptReused,
	#[error("the key already owns a leaf: every leaf has a key of its own")]
	KeyReused,
	/// A leaf's salt the server has seen before, on a leaf or promised to
	/// one: the salt, hex.
	#[error("salt {0} is already known to the server: every leaf has a salt of its own")]
	SaltReused(String),
	#[error("the operator nonce was not issued by this server")]
	NonceUnknown,
	#[error("the operator nonce has already been used")]
	NonceUsed,
	#[error("leaf {0} is already known")]
	LeafExists(String),
	#[error("leaf {0} is not known")]
	LeafUnknown(String),
	#[error("leaf {0} is already spent")]
	LeafSpent(String),
	#[error("leaf {0} is {1}, not live")]
	LeafNotLive(String, &'static str),
	/// The merge rule refused a reassignment.
	#[error("{0}")]
	Mergeable(String),
	/// Co-signing would push a completable RECLAIM-D lowest node past `RECLAIM_STEPS`.
	#[error("lowest node {} would need {steps} RECLAIM-D consent steps; the limit is {limit}", crate::signer::hex(node))]
	ReclaimSteps { node: [u8; 32], steps: usize, limit: usize },
	#[error("a participation with this id is already recorded")]
	ParticipationExists,
	/// A channel's state or note waits for the signer, or moved since it was
	/// read: the channel's coin, hex.
	#[error("channel {0} has a state or a note in flight, or moved since it was read: ask again")]
	ChannelBusy(String),
	/// A channel state that does not follow the channel's latest.
	#[error("{0}")]
	ChannelState(String),
	/// Another pending or issued participation takes the same order, and
	/// this take or that one takes it alone.
	#[error("order {0} is taken by participation {1}, which is pending or in a round: an order is taken by one participation at a time")]
	OrderTaken(String, String),
	/// The takes that share an order would together take more of it than
	/// its FILL leaf lets one round take: the order, what they take, and why.
	#[error("order {0}: {1}")]
	OrderFull(String, String),
	/// The participation is no longer in its round's forfeit step.
	#[error("the participation is {0}")]
	NotInRound(&'static str),
	/// A forfeit names a lost round: the server publishes none while the
	/// round is lost.
	#[error("round {0} is lost: no forfeit naming it is published while it is")]
	RoundLost(i64),
	#[error("a plan with this id is already recorded")]
	PlanExists,
	/// The coin starts an open plan already: the coin, hex.
	#[error("coin {0} starts an open plan already: a coin starts one open plan at a time")]
	CoinPlanned(String),
	#[error("the unlock hash is one the server knows already: every participation and plan step has a hash of its own")]
	UnlockHashReused,
	/// A lock ended by another transfer while recording a transfer.
	#[error("lock {0} was ended by another transfer")]
	LockEnded(String),
}

/// A database error with where the store met it: the place of the `?` that
/// raised it, which names the statement.
#[derive(Debug)]
pub struct DbFailure {
	error: tokio_postgres::Error,
	at: &'static std::panic::Location<'static>,
}

impl DbFailure {
	/// Where the store met it, `store/pool.rs:240`.
	pub fn at(&self) -> String {
		let file = self.at.file();
		format!("{}:{}", file.rsplit_once("src/").map_or(file, |(_, f)| f), self.at.line())
	}

	/// Whether PostgreSQL cancelled the statement: it ran past the
	/// statement limit, or an administrator cancelled it.
	pub fn cancelled(&self) -> bool {
		self.error.code() == Some(&SqlState::QUERY_CANCELED)
	}
}

impl std::ops::Deref for DbFailure {
	type Target = tokio_postgres::Error;

	fn deref(&self) -> &tokio_postgres::Error {
		&self.error
	}
}

impl std::fmt::Display for DbFailure {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "{}: ", self.at())?;
		match self.error.as_db_error() {
			Some(d) => write!(f, "{} {}: {}", d.severity(), d.code().code(), d.message()),
			None => match std::error::Error::source(&self.error) {
				Some(cause) => write!(f, "{}: {}", self.error, cause),
				None => write!(f, "{}", self.error),
			},
		}
	}
}

/// Statements PostgreSQL cancelled, as this process's store met them
/// ([`PoolStatus::statements_cancelled`]).
static STATEMENTS_CANCELLED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl From<tokio_postgres::Error> for StoreError {
	/// Keeps the place of the `?` that raised the error (`?` hands its own
	/// place on), and counts and logs a statement PostgreSQL cancelled: one
	/// that grew past the statement limit is named the first time it does.
	#[track_caller]
	fn from(error: tokio_postgres::Error) -> StoreError {
		let e = DbFailure { error, at: std::panic::Location::caller() };
		if e.cancelled() {
			STATEMENTS_CANCELLED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
			log::warn!("database: a statement was cancelled at {} (past the statement limit, `statement_timeout_seconds`, unless an \
				administrator cancelled it); its transaction is rolled back", e);
		}
		StoreError::Db(e)
	}
}

impl StoreError {
	pub(crate) fn is_deadlock(&self) -> bool {
		matches!(self, StoreError::Db(d) if d.code().is_some_and(|c| c.code() == "40P01"))
	}

	fn from_pool(e: bb8::RunError<ConnError>, waited: Duration) -> StoreError {
		match e {
			bb8::RunError::TimedOut => StoreError::Busy(waited),
			bb8::RunError::User(e) => StoreError::Pool(e.to_string()),
		}
	}

	/// Whether this is the pool's wait running out ([`StoreError::Busy`]):
	/// nothing failed, and the request can be made again.
	pub fn is_busy(&self) -> bool {
		matches!(self, StoreError::Busy(_))
	}

	/// Whether `e` is a violation of the unique constraint `constraint`.
	fn is_unique(e: &tokio_postgres::Error, constraint: &str) -> bool {
		e.as_db_error().is_some_and(|d| {
			*d.code() == SqlState::UNIQUE_VIOLATION && d.constraint() == Some(constraint)
		})
	}
}

type Conn<'a> = PooledConnection<'a, connections::Manager>;

/// Turns JIT compilation off for every connection of `config`, beside
/// whatever options it carries. The planner overestimates the recursive
/// lineage walks (the in-flight reading's estimate is hundreds of times its
/// row count), so PostgreSQL compiles them each time, and the compiling takes
/// seven times as long as the query (1.8 s against 0.26 s on the public
/// testnet's operator), on a path the rounds take for every round they build.
fn without_jit(config: &mut tokio_postgres::Config) {
	add_option(config, "-c jit=off");
}

/// Limits every statement of `config`'s connections to `limit`
/// (PostgreSQL's `statement_timeout`), beside whatever options it carries;
/// a zero `limit` leaves it as the server's own setting.
fn with_statement_timeout(config: &mut tokio_postgres::Config, limit: Duration) {
	if !limit.is_zero() {
		add_option(config, &format!("-c statement_timeout={}", limit.as_millis()));
	}
}

fn add_option(config: &mut tokio_postgres::Config, option: &str) {
	let options = match config.get_options() {
		Some(o) if !o.trim().is_empty() => format!("{} {}", o, option),
		_ => option.to_string(),
	};
	config.options(&options);
}

#[cfg(test)]
mod jit_tests {
	use super::without_jit;

	#[test]
	fn every_connection_string_form_gets_jit_off() {
		for (url, want) in [
			("host=/var/run/postgresql port=5432 user=arca dbname=arca", "-c jit=off"),
			("postgres://arca@127.0.0.1:5432/arca", "-c jit=off"),
			("host=/tmp user=arca dbname=arca options='-c statement_timeout=5000'", "-c statement_timeout=5000 -c jit=off"),
		] {
			let mut c: tokio_postgres::Config = url.parse().unwrap();
			without_jit(&mut c);
			assert_eq!(c.get_options(), Some(want), "{}", url);
		}
	}
}

/// The pool's settings and counters ([`Store::pool_status`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStatus {
	pub size: u32,
	pub wait_ms: u64,
	pub statement_timeout_ms: u64,
	/// Connections open now, and of them idle.
	pub connections: u32,
	pub idle: u32,
	/// Since the server started: tasks that asked for a connection, those
	/// that had to wait for one, those whose wait ran out, and the time
	/// spent waiting in all.
	pub gets: u64,
	pub waited: u64,
	pub timed_out: u64,
	pub wait_ms_total: u64,
	/// Connections taken out of the pool for not answering their check (a
	/// statement abandoned on them still running; closed once it ends), of
	/// them the ones still set aside now, connections found broken, and
	/// connections made.
	pub closed_stuck: u64,
	pub set_aside: u64,
	/// Statements PostgreSQL cancelled, by this process since it started:
	/// each ran past the statement limit, or was cancelled by an
	/// administrator. The log names each with where the store ran it.
	pub statements_cancelled: u64,
	pub closed_broken: u64,
	pub created: u64,
	/// The connections kept for mailbox reads
	/// ([`PoolSettings::mailbox_reads`]), counted as the pool's are; `None`
	/// when the reads draw from the pool, and are counted in it.
	pub mailbox_reads: Option<LaneStatus>,
}

/// The connections kept for mailbox reads ([`PoolStatus::mailbox_reads`]):
/// each count as the pool's of the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneStatus {
	pub size: u32,
	pub connections: u32,
	pub idle: u32,
	pub gets: u64,
	pub waited: u64,
	pub timed_out: u64,
	pub wait_ms_total: u64,
	pub closed_stuck: u64,
	pub set_aside: u64,
	pub closed_broken: u64,
	pub created: u64,
}

/// The server's database.
#[derive(Clone)]
pub struct Store {
	/// The pool every task and request shares, and the connections kept for
	/// mailbox reads ([`PoolSettings::mailbox_reads`]).
	lanes: connections::Lanes<connections::Manager>,
	settings: PoolSettings,
	counters: Arc<connections::Counters>,
	/// The mailbox lane's own: its connections open and set aside.
	mailbox_counters: Arc<connections::Counters>,
	/// The latest head of the signer's record this process gave the
	/// database or read from it ([`Store::signer_head_latest`]).
	head_seen: std::sync::Arc<std::sync::Mutex<Option<HeadSeen>>>,
	/// Striped locks serialising RECLAIM-D step checks with transfer and fill
	/// recording for the same lowest node.
	node_step_locks: Arc<crate::delegations::NodeStepLocks>,
	/// Where the logs of the passes over the whole history stand in this
	/// process ([`open`]).
	open: std::sync::Arc<std::sync::Mutex<open::OpenState>>,
	unfinal: chain::UnfinalCache,
}

/// A connection taken for reads from one snapshot ([`Store::reader`]).
pub struct Reader<'a> {
	conn: Conn<'a>,
	counters: &'a connections::Counters,
}

impl Reader<'_> {
	/// Completes a round-trip, including any rollback queued by a dropped snapshot.
	pub async fn ping(&self) -> Result<(), StoreError> {
		self.conn.simple_query("SELECT 1").await?;
		Ok(())
	}

	/// Opens a read-only transaction at `REPEATABLE READ`: every read of the
	/// [`Snapshot`] sees the store as it stood at its first statement, none
	/// a write committed after it. Dropped unended, it is rolled back.
	pub async fn snapshot(&mut self) -> Result<Snapshot<'_>, StoreError> {
		let tx = self.conn.build_transaction().isolation_level(tokio_postgres::IsolationLevel::RepeatableRead).read_only(true)
			.start().await?;
		Ok(Snapshot { tx, counters: self.counters })
	}
}

/// Reads of the store from one snapshot of it ([`Reader::snapshot`]), as
/// the store's own reads of the same name find the rows.
pub struct Snapshot<'a> {
	tx: tokio_postgres::Transaction<'a>,
	counters: &'a connections::Counters,
}

impl Snapshot<'_> {
	/// [`Store::batch_leaves_under`].
	pub async fn batch_leaves_under(&self, ids: &[[u8; 32]]) -> Result<Vec<([u8; 32], BatchLeafRow)>, StoreError> {
		rounds::batch_leaves_under_on(&self.tx, ids).await
	}

	/// [`Store::rounds`].
	pub async fn rounds(&self, round_ids: &[i64]) -> Result<Vec<RoundRow>, StoreError> {
		rounds::rounds_on(&self.tx, round_ids).await
	}

	/// [`Store::batches_of`].
	pub async fn batches(&self, outputs: &[(i64, u32)]) -> Result<Vec<(BatchRow, Vec<BatchLeafRow>)>, StoreError> {
		rounds::batches_on(&self.tx, outputs).await
	}

	/// [`Store::coin_reads`].
	pub async fn coin_reads(&self, ids: &[[u8; 32]]) -> Result<CoinReads, StoreError> {
		self.counters.read_ahead.fetch_add(ids.len() as u64, std::sync::atomic::Ordering::SeqCst);
		delegations::coin_reads_on(&self.tx, ids).await
	}

	/// [`Store::leaf`] within this snapshot.
	pub async fn leaf(&self, leaf: &[u8; 32]) -> Result<Option<LeafRow>, StoreError> {
		coins::leaf_on(&self.tx, leaf).await
	}

	/// [`Store::delegation`] within this snapshot.
	pub async fn delegation(&self, leaf: &[u8; 32]) -> Result<Option<DelegationRow>, StoreError> {
		delegations::delegation_on(&self.tx, leaf).await
	}

	/// [`Store::holder_releases`] within this snapshot.
	pub async fn holder_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32]) -> Result<Vec<HolderReleaseRow>, StoreError> {
		delegations::holder_releases_on(&self.tx, leaf, node_hash).await
	}

	/// [`Store::paid_send_releases`] within this snapshot.
	pub async fn paid_send_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32]) -> Result<Vec<HolderReleaseRow>, StoreError> {
		delegations::paid_send_releases_on(&self.tx, leaf, node_hash).await
	}

	/// [`Store::refresh_open`] within this snapshot.
	pub async fn refresh_open(&self, leaf: &[u8; 32]) -> Result<bool, StoreError> {
		delegations::refresh_open_on(&self.tx, leaf).await
	}

	/// [`Store::send_of_leaf`] within this snapshot.
	pub async fn send_of_leaf(&self, leaf: &[u8; 32]) -> Result<Option<SendRow>, StoreError> {
		lightning::send_of_leaf_on(&self.tx, leaf).await
	}

	/// The spending read, including inconsistent rows that must return a database error.
	pub(crate) async fn spent_by(&self, leaf_id: &[u8; 32]) -> Result<SpentBy, StoreError> {
		delegations::spent_by_on(&self.tx, leaf_id).await
	}

	/// Coins served to these keys within this snapshot.
	pub async fn served_among(&self, keys: &[[u8; 32]], ids: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, StoreError> {
		reserving::served_among_on(&self.tx, keys, ids).await
	}

	/// Ends the snapshot.
	pub async fn end(self) -> Result<(), StoreError> {
		Ok(self.tx.commit().await?)
	}
}

/// A head of the signer's record: its entry, running hash, and the signer's
/// signature over them when the signer gave one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadSeen {
	pub entry: u64,
	pub hash: [u8; 32],
	pub signature: Option<[u8; 64]>,
}

impl Store {
	/// Connects to the database at `url` (a PostgreSQL connection string,
	/// `postgres://user@host:port/db` or the key-value form) and brings its
	/// schema up to date.
	pub async fn connect(url: &str) -> Result<Store, StoreError> {
		Store::connect_with(url, PoolSettings::DEFAULT).await
	}

	/// [`Store::connect`] with a pool of `settings`.
	pub async fn connect_with(url: &str, settings: PoolSettings) -> Result<Store, StoreError> {
		let mut config: tokio_postgres::Config = url.parse()?;
		without_jit(&mut config);
		with_statement_timeout(&mut config, settings.statement_timeout);
		let counters = Arc::new(connections::Counters::default());
		let mailbox_counters = Arc::new(connections::Counters::default());
		let lanes = connections::Lanes::build(&settings, |lane, size| {
			let counters = match lane {
				connections::Lane::Shared => counters.clone(),
				connections::Lane::Mailbox => mailbox_counters.clone(),
			};
			connections::Manager::new(config.clone(), CHECK_WITHIN, size, counters)
		}, || Box::new(connections::LogSink)).await.map_err(|e| StoreError::Pool(e.to_string()))?;
		let store = Store {
			lanes,
			settings,
			counters,
			mailbox_counters,
			head_seen: Default::default(),
			node_step_locks: Arc::new(crate::delegations::NodeStepLocks::new()),
			open: Default::default(),
			unfinal: Default::default(),
		};
		store.migrate().await?;
		Ok(store)
	}

	async fn conn(&self) -> Result<Conn<'_>, StoreError> {
		self.lanes.shared.get().await.map_err(|e| StoreError::from_pool(e, self.settings.wait))
	}

	/// A connection for a mailbox read: one of those kept for the reads
	/// ([`PoolSettings::mailbox_reads`]), which no round, transfer or task
	/// holds, or the pool's when none are kept.
	async fn mailbox_conn(&self) -> Result<Conn<'_>, StoreError> {
		self.lanes.mailbox().get().await.map_err(|e| StoreError::from_pool(e, self.settings.wait))
	}

	/// A connection for a read from one snapshot of the store
	/// ([`Reader::snapshot`]).
	pub async fn reader(&self) -> Result<Reader<'_>, StoreError> {
		Ok(Reader { conn: self.conn().await?, counters: &self.counters })
	}

	/// The striped locks serialising RECLAIM-D step-bound checks with transfer
	/// and fill recording for the same lowest node.
	pub(crate) fn node_step_locks(&self) -> &crate::delegations::NodeStepLocks {
		&self.node_step_locks
	}

	/// The coins whose rows were read ahead of a walk since the server
	/// started ([`Store::coin_reads`], [`Snapshot::coin_reads`]): what a read
	/// ahead costs the database, in coins.
	pub fn coins_read_ahead(&self) -> u64 {
		self.counters.read_ahead.load(std::sync::atomic::Ordering::SeqCst)
	}

	/// The pool's settings and what it has been through since the server
	/// started: how many tasks waited for a connection, how many waited in
	/// vain ([`StoreError::Busy`]), how many connections were set aside for
	/// not answering their check ([`CHECK_WITHIN`]) and how many still are,
	/// and how many statements PostgreSQL cancelled; and the same of the
	/// connections kept for mailbox reads.
	pub fn pool_status(&self) -> PoolStatus {
		let state = self.lanes.shared.state();
		let s = &state.statistics;
		let mailbox_reads = self.lanes.mailbox.as_ref().map(|pool| {
			let state = pool.state();
			let s = &state.statistics;
			LaneStatus {
				size: self.settings.mailbox_reads,
				connections: state.connections,
				idle: state.idle_connections,
				gets: s.get_started,
				waited: s.get_waited,
				timed_out: s.get_timed_out,
				wait_ms_total: s.get_wait_time.as_millis() as u64,
				closed_stuck: self.mailbox_counters.stuck.load(std::sync::atomic::Ordering::SeqCst),
				set_aside: self.mailbox_counters.set_aside.load(std::sync::atomic::Ordering::SeqCst),
				closed_broken: s.connections_closed_broken,
				created: s.connections_created,
			}
		});
		PoolStatus {
			mailbox_reads,
			size: self.settings.size,
			wait_ms: self.settings.wait.as_millis() as u64,
			statement_timeout_ms: self.settings.statement_timeout.as_millis() as u64,
			connections: state.connections,
			idle: state.idle_connections,
			gets: s.get_started,
			waited: s.get_waited,
			timed_out: s.get_timed_out,
			wait_ms_total: s.get_wait_time.as_millis() as u64,
			closed_stuck: self.counters.stuck.load(std::sync::atomic::Ordering::SeqCst),
			set_aside: self.counters.set_aside.load(std::sync::atomic::Ordering::SeqCst),
			statements_cancelled: STATEMENTS_CANCELLED.load(std::sync::atomic::Ordering::SeqCst),
			closed_broken: s.connections_closed_broken,
			created: s.connections_created,
		}
	}

	/// Applies every migration the database has not seen, in order, each in
	/// its own transaction, under an advisory lock so two servers starting at
	/// once do not both apply one.
	pub async fn migrate(&self) -> Result<(), StoreError> {
		let mut conn = self.conn().await?;
		let tx = conn.transaction().await?;
		// A migration may rewrite a table, or wait for another server's:
		// it runs without the statement limit the pool sets.
		tx.batch_execute("SET LOCAL statement_timeout = 0").await?;
		tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK]).await?;
		tx.batch_execute(
			"CREATE TABLE IF NOT EXISTS arca_schema (
				version    INTEGER PRIMARY KEY,
				applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
			)",
		).await?;
		let row = tx.query_one("SELECT coalesce(max(version), 0) FROM arca_schema", &[]).await?;
		let current: i32 = row.get(0);
		for (version, sql) in MIGRATIONS {
			if *version > current {
				tx.batch_execute(sql).await?;
				tx.execute("INSERT INTO arca_schema (version) VALUES ($1)", &[version]).await?;
				log::info!("database schema migrated to version {}", version);
			}
		}
		tx.commit().await?;
		Ok(())
	}

	/// The key of every challenge's keyed check: drawn by the first server
	/// to ask, kept, and the same for every server on the database after.
	pub async fn challenge_key(&self) -> Result<[u8; 32], StoreError> {
		let mut fresh = [0u8; 32];
		rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut fresh);
		let conn = self.conn().await?;
		conn.execute("INSERT INTO challenge_key (one, key) VALUES (true, $1) ON CONFLICT (one) DO NOTHING", &[&&fresh[..]]).await?;
		let row = conn.query_one("SELECT key FROM challenge_key", &[]).await?;
		array32(row.get(0), "challenge key")
	}

	/// The keepers the server pinned the first time it read them from its
	/// signer (their keys, hex, in the record's order, and how many are
	/// required); `None` before.
	pub async fn pinned_keepers(&self) -> Result<Option<(Vec<String>, usize)>, StoreError> {
		let conn = self.conn().await?;
		let row = conn.query_opt("SELECT keys, required FROM keepers_pinned", &[]).await?;
		Ok(row.map(|r| {
			let keys: String = r.get(0);
			let required: i32 = r.get(1);
			(keys.split(',').filter(|k| !k.is_empty()).map(str::to_string).collect(), required.max(0) as usize)
		}))
	}

	/// Pins `keys` and `required` as the operator's keepers unless a set is
	/// pinned already; returns the set pinned, whichever it is.
	pub async fn pin_keepers(&self, keys: &[String], required: usize) -> Result<(Vec<String>, usize), StoreError> {
		let conn = self.conn().await?;
		let required = i32::try_from(required).map_err(|_| StoreError::Corrupt(format!("{} keepers required", required)))?;
		conn.execute("INSERT INTO keepers_pinned (one, keys, required) VALUES (true, $1, $2) ON CONFLICT (one) DO NOTHING",
			&[&keys.join(","), &required]).await?;
		drop(conn);
		self.pinned_keepers().await?.ok_or_else(|| StoreError::Corrupt("the keepers pinned are gone".into()))
	}

	/// The latest entry of the signer's record the server was given: its
	/// number and running hash; `None` before the first.
	pub async fn signer_head(&self) -> Result<Option<(u64, [u8; 32])>, StoreError> {
		let conn = self.conn().await?;
		let row = conn.query_opt("SELECT entry, hash FROM signer_head", &[]).await?;
		let head: Option<(u64, [u8; 32])> = row.map(|r| -> Result<_, StoreError> {
			let n: i64 = r.get(0);
			Ok((u64::try_from(n).map_err(|_| StoreError::Corrupt(format!("entry {}", n)))?, array32(r.get(1), "hash")?))
		}).transpose()?;
		if let Some((n, hash)) = head {
			self.saw_signer_head(n, &hash, None);
		}
		Ok(head)
	}

	/// The latest head of the signer's record this process gave the
	/// database ([`Store::set_signer_head_signed`]) or read from it
	/// ([`Store::signer_head`], [`Store::signer_head_signed`]), held in
	/// memory and kept as the database keeps it: a later entry replaces it,
	/// the same one adds a signature it lacked. What `info` must not show a
	/// head older than, known without a read; `None` before either.
	pub fn signer_head_latest(&self) -> Option<HeadSeen> {
		self.head_seen.lock().unwrap_or_else(|e| e.into_inner()).clone()
	}

	/// The entry of [`Store::signer_head_latest`]; 0 before any.
	pub fn signer_head_seen(&self) -> u64 {
		self.signer_head_latest().map_or(0, |h| h.entry)
	}

	fn saw_signer_head(&self, entry: u64, hash: &[u8; 32], signature: Option<[u8; 64]>) {
		let mut seen = self.head_seen.lock().unwrap_or_else(|e| e.into_inner());
		let replace = match seen.as_ref() {
			None => true,
			Some(h) => h.entry < entry || (h.entry == entry && h.hash == *hash && h.signature.is_none() && signature.is_some()),
		};
		if replace {
			*seen = Some(HeadSeen { entry, hash: *hash, signature });
		}
	}

	/// Remembers entry `entry` of the signer's record, with its running
	/// hash, when it is later than the one remembered.
	pub async fn set_signer_head(&self, entry: u64, hash: &[u8; 32]) -> Result<(), StoreError> {
		self.set_signer_head_signed(entry, hash, None).await
	}

	/// Remembers entry `entry` of the signer's record, with its running hash
	/// and the signer's signature over them, when it is later than the one
	/// remembered, or the same without a signature.
	pub async fn set_signer_head_signed(&self, entry: u64, hash: &[u8; 32], signature: Option<&elements::secp256k1_zkp::schnorr::Signature>)
		-> Result<(), StoreError>
	{
		let conn = self.conn().await?;
		let n = i64::try_from(entry).map_err(|_| StoreError::Corrupt(format!("entry {}", entry)))?;
		let sig: Option<Vec<u8>> = signature.map(|s| s.as_ref().to_vec());
		conn.execute(
			"INSERT INTO signer_head (one, entry, hash, signature) VALUES (true, $1, $2, $3)
			 ON CONFLICT (one) DO UPDATE SET entry = EXCLUDED.entry, hash = EXCLUDED.hash, signature = EXCLUDED.signature,
			   updated_at = now()
			 WHERE signer_head.entry < EXCLUDED.entry
			   OR (signer_head.entry = EXCLUDED.entry AND signer_head.hash = EXCLUDED.hash AND signer_head.signature IS NULL)",
			&[&n, &&hash[..], &sig],
		).await?;
		self.saw_signer_head(entry, hash, signature.map(|s| {
			let mut b = [0u8; 64];
			b.copy_from_slice(s.as_ref());
			b
		}));
		Ok(())
	}

	/// The latest entry of the signer's record the server was given, with
	/// the signer's signature over it when the signer gave one.
	pub async fn signer_head_signed(&self) -> Result<Option<(u64, [u8; 32], Option<[u8; 64]>)>, StoreError> {
		let conn = self.conn().await?;
		let row = conn.query_opt("SELECT entry, hash, signature FROM signer_head", &[]).await?;
		let head: Option<(u64, [u8; 32], Option<[u8; 64]>)> = row.map(|r| -> Result<_, StoreError> {
			let n: i64 = r.get(0);
			let sig: Option<Vec<u8>> = r.get(2);
			Ok((u64::try_from(n).map_err(|_| StoreError::Corrupt(format!("entry {}", n)))?, array32(r.get(1), "hash")?,
				sig.map(|s| s.try_into().map_err(|_| StoreError::Corrupt("a signature of another length".into()))).transpose()?))
		}).transpose()?;
		if let Some((n, hash, sig)) = head {
			self.saw_signer_head(n, &hash, sig);
		}
		Ok(head)
	}

	/// Keeps the keepers' acknowledgements `acks` of head `entry`, `hash` of
	/// the signer's record; one kept before is left as it is.
	pub async fn put_head_acks(&self, entry: u64, hash: &[u8; 32], acks: &[crate::keeper::WireAck]) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		let n = i64::try_from(entry).map_err(|_| StoreError::Corrupt(format!("entry {}", entry)))?;
		for a in acks {
			let bytes = |s: &str| crate::signer::unhex(s).map_err(StoreError::Corrupt);
			conn.execute(
				"INSERT INTO record_head_ack (entry, hash, keeper, nonce, signature) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
				&[&n, &&hash[..], &bytes(&a.key)?, &bytes(&a.nonce)?, &bytes(&a.signature)?],
			).await?;
		}
		Ok(())
	}

	/// The keepers' acknowledgements kept of head `entry`, `hash` of the
	/// signer's record.
	pub async fn head_acks(&self, entry: u64, hash: &[u8; 32]) -> Result<Vec<crate::keeper::WireAck>, StoreError> {
		let conn = self.conn().await?;
		let n = i64::try_from(entry).map_err(|_| StoreError::Corrupt(format!("entry {}", entry)))?;
		let rows = conn.query("SELECT keeper, nonce, signature FROM record_head_ack WHERE entry = $1 AND hash = $2 ORDER BY keeper",
			&[&n, &&hash[..]]).await?;
		Ok(rows.iter().map(|r| ack_of(r, 0)).collect())
	}

	/// Which of `messages` (the leaf's owner key, its salt, the digest) the
	/// server never recorded asking the signer for: their indices.
	pub async fn unknown_messages(&self, messages: &[([u8; 32], [u8; 32], [u8; 32])]) -> Result<Vec<usize>, StoreError> {
		let conn = self.conn().await?;
		let stmt = conn.prepare("SELECT 1 FROM signer_message WHERE owner = $1 AND salt = $2 AND digest = $3").await?;
		let mut unknown = vec![];
		for (i, (o, s, d)) in messages.iter().enumerate() {
			if conn.query_opt(&stmt, &[&&o[..], &&s[..], &&d[..]]).await?.is_none() {
				unknown.push(i);
			}
		}
		Ok(unknown)
	}

	/// The schema version the database is at.
	pub async fn schema_version(&self) -> Result<i32, StoreError> {
		let conn = self.conn().await?;
		Ok(conn.query_one("SELECT coalesce(max(version), 0) FROM arca_schema", &[]).await?.get(0))
	}
}

/// A keeper's acknowledgement of a head from its row, its keeper, nonce
/// and signature from column `at`, as it travels with the head.
fn ack_of(r: &tokio_postgres::Row, at: usize) -> crate::keeper::WireAck {
	let (k, nonce, s): (Vec<u8>, Vec<u8>, Vec<u8>) = (r.get(at), r.get(at + 1), r.get(at + 2));
	crate::keeper::WireAck { key: crate::signer::hex(&k), nonce: crate::signer::hex(&nonce), signature: crate::signer::hex(&s) }
}

/// Reads a fixed-length byte column.
fn array32(v: Vec<u8>, what: &str) -> Result<[u8; 32], StoreError> {
	v.try_into().map_err(|v: Vec<u8>| StoreError::Corrupt(format!("{} of {} bytes", what, v.len())))
}

fn hex(b: &[u8]) -> String {
	b.iter().map(|x| format!("{:02x}", x)).collect()
}
