//! The round: what turns pending participations into batches on-chain.
//!
//! A round carries one asset. Each asset the operator serves has rounds of
//! its own and a pool of its own, the operator's wallet's coins of that
//! asset, which fund its batches; a participation carries one asset too
//! (every coin it gives up, every output it wants and every fee it pays),
//! so the round builder never mixes assets, and one asset's round that
//! cannot be built (its pool short, the node refusing it) holds back no
//! other's. With `round_interval_seconds` above 0, the runner builds a round
//! for every asset whose participations wait ([`Rounds::run_rounds`]) right
//! after a block becomes final, keeping at least `round_interval_seconds`
//! between builds and falling back to a timer after a bounded grace when no
//! block becomes final: it gathers that
//! asset's pending participations whose earliest round time has come,
//! checks their coins again, takes those the operator's wallet can fund
//! (what the round pays for them, the batch output with its reserves and
//! offboard outputs, then its own fee and connector; one that does not fit
//! waits, saying why, and delays no other), and builds the asset's tree
//! with `arca-covenant`'s builder ([`arca_covenant::Tree::build`]): balanced
//! at radix 4, every node gated, RECLAIM on the lowest nodes, each leaf
//! behind its participation's hash-locked entry, the reserve at four times the
//! node's floor in the batch asset (one atom where the node does not accept
//! the asset for fees, so whoever unrolls attaches a fee coin). With
//! [`RoundConfig::accumulator_exit_rate_ppm`] set, a batch whose expected
//! exits cost less from one output is built as an accumulator batch instead
//! ([`BatchKind::choose`]): the same entries under one output, from which each
//! leaf leaves in one transaction. Only a participation whose wallet reads
//! that batch's record format gets a slot in it ([`Rounds::reads_accumulator`],
//! by the formats it names); the others' leaves rest in a tree beside it, in
//! the same round. Likewise a supervised asset's leaves wanted by a wallet
//! that does not name `landing-2` rest in a batch with no `landing-2` leaf,
//! since a wallet rebuilds the whole published batch to check its own leaf.
//! Each batch has
//! a sweep token of its own, issued as one explicit atom with no reissuance
//! token by one of the operator's coins, and a clock schedule of three steps
//! (28, 56 and 84 days after the round) with a notice of 36 hours; with
//! [`RoundConfig::no_sweep`], none (below).
//!
//! The round transaction pays, in order (after the orders' outputs in a round
//! that fills on-chain orders, below): each batch output followed by its
//! token's atom to the batch's first clock, then every offboard output, then
//! the connector output (`arca_covenant::ConnectorPolicy`), whose only spend
//! issues the round's connector asset, then change per asset and the one fee
//! output. A round of refreshes spends the operator's own coins and nothing
//! else: it takes no input of a third party, which could be spent elsewhere
//! and keep the round from returning after a rollback. Two kinds of round
//! spend one: a round of its own that fills on-chain orders (below), and a
//! round that mints an issuer-operated asset, whose input 0 is the asset's
//! mint limiter coin, which the limiter's `arm` path spends with the cold
//! key's signature alone. A round has
//! `nLockTime` 0 and final inputs, and is kept byte for byte, so the nursery
//! broadcasts it again unchanged after a rollback and it returns with its
//! txid, every forfeit signed for it still good.
//!
//! The fee is paid in one asset: the round's own, when the node accepts it
//! for fees now and it is among the operator's fee assets, else the first of
//! those the node accepts. Never another. A round in an asset the node does
//! not accept for fees therefore draws its fee, and its connector, from the
//! pool of the first fee asset the node accepts.
//!
//! Before anything is recorded the runner checks its own work as a wallet
//! would: every leaf's record validates against the transaction under the
//! acceptance policy (the five checks on the token and its clock among them),
//! the connector output is the operator's, each offboard output is paid once,
//! and the node would accept the transaction now. Then the round, its
//! batches, every leaf (a pending coin until its owner hands over its
//! forfeits) and every participation's move to issued are recorded in one
//! database transaction, and the round goes to the nursery.
//!
//! A participation's coins are checked again when a round is built, and at
//! every pass over the rounds, under the horizon they were accepted under,
//! their exit deadline ([`Params::round_policy`]): a pending participation
//! with a coin past its exit deadline can never run and is voided, its coins
//! given back, whether a round is being built or not. From that deadline the
//! coin's owner takes it on the chain.
//!
//! The owner of each participation in a round hands over its forfeits once
//! the round is final, and the signer co-signs them, until the later of a
//! day after the round was found final ([`Params::FORFEIT_DEADLINE`]) and
//! the exit deadline of the coins it gave up. A forfeit the operator can
//! claim ends in a release ([`Rounds::release_held`]): a participation one
//! of whose forfeits the watcher claimed, or every forfeit of which is whole
//! while every coin it gave up is off the chain, is released by the server
//! itself and its new leaves credited. Otherwise a participation not
//! released by its deadline expires, whether its forfeits never came or
//! came and were never co-signed (the signer away, or its keepers), but for
//! one with some forfeits whole and the rest waiting for the operator's
//! half, which waits for the signer. Each forfeit of an expired
//! participation without the operator's half is dropped, never to be asked
//! of the signer again; each coin it gave up for which no forfeit was ever
//! recorded is the owner's again, live (a coin whose forfeit was recorded,
//! every coin of a participation with a whole forfeit, and one under a
//! forfeit signed for an earlier, lost round stay given up, their owners'
//! on the chain); and its new leaves are never credited: their preimage
//! never goes out, and the operator sweeps them with their batch at expiry.
//!
//! After a rollback the nursery broadcasts a round again unchanged; while it
//! is out of the chain its new leaves are uncredited, and they are credited
//! again once it is final again. A round out of the chain whose input another
//! transaction took, final, is lost: its new leaves are lost, the releases
//! given for it retired, and its participations run again in a later round
//! under new unlock hashes and operator nonces. A lost round can still
//! return: the parent chain can take out the transaction that took its
//! input, however deep, and anyone holding the round can send it again.
//!
//! So a round that runs a lost round's participations again cannot stand in
//! the chain beside it. It spends a coin of the operator's that cannot exist
//! while the lost round is in the chain: an input of the lost round that is
//! still unspent, or, where there is none, an output of a transaction that
//! took one (or of one of the operator's descending from it). Whatever the
//! parent chain does, at most one of the two is in the chain. A re-run runs
//! only with such a coin for every lost round of its participation's; where
//! none of the operator's exists, the participation is voided, saying why,
//! and its coins are its owner's on the chain. The round that spends it
//! records the lost round it replaces and the coin.
//!
//! A round held as lost that is final in the chain again is restored: the
//! round is final, each participation it ran is back as it stood in it
//! (under its unlock hash and operator nonces, its new leaves credited, its
//! releases and its forfeits for the round good again), and each round that
//! ran them again, which can now never confirm beside it, is retired with it;
//! nothing runs a third time for a participation whose first round stands.
//! A participation one of whose coins' salts holds another message the
//! signer co-signed (a forfeit for the round that ran it again, given before
//! its forfeit for this one came) is not brought back: the signer co-signs
//! one message under a salt, ever, so its forfeit for this round can never be
//! signed; its leaves of the round are never credited and their preimage
//! never goes out, and the coin is its owner's on the chain.
//! A participation one of whose coins was spent on the chain otherwise than
//! by its forfeit for the round (that forfeit refunded while the round was
//! out, the coin exited by its owner, or taken by another round's forfeit
//! that came back with the reorganisation) is not brought back: its leaves
//! of the round are never credited, and the server serves them nothing. Their
//! owner holds their records, so they are its to take on the chain, and the
//! loss, one coin's worth, is the operator's; whatever the owner leaves of
//! them the operator sweeps with their batch.
//!
//! A coin with a forfeit for an earlier round in the watcher's log, or whose
//! output the server has seen spent, is never taken into a re-run: such a
//! forfeit may still confirm, from any mempool that saw it, and is its
//! owner's to refund once its delay has run, since no claim of a round out of
//! the chain can be made. The participation is voided, saying why; its coins
//! stay given up, as every coin with a forfeit signed does, and are their
//! owners' on the chain, by that forfeit's refund or by their exit, unless
//! the round returns first and the forfeit is claimed. Every forfeit of the
//! lost round's coins in the watcher's log is given up by the nursery while
//! the round is out, and the log refuses a new one naming it, so the server
//! publishes no forfeit naming a lost round, by any path, a restart
//! included. Nor is a coin under whose salt the signer has co-signed a
//! message, the lost round's forfeit among them: the signer co-signs one
//! message under a salt, ever, since two burn the operator's bond, so such a
//! participation is voided and its coins are their owners' on the chain, by
//! their exits, unless the round returns. Any other re-run (one whose forfeits
//! the signer never co-signed: the round lost before they were whole)
//! completes as an ordinary participation: its forfeit for the new round is
//! taken and checked, the preimage released
//! against it, and the coin left like any forfeited coin (a board lineage to
//! the board's dates, a batch leaf to its batch's expiry, either answered at
//! once if its owner exits). Nothing goes on the chain for a re-run that an
//! ordinary participation would not put there.
//!
//! # Batches without a sweep
//!
//! With [`RoundConfig::no_sweep`] (`[batches] no_sweep`, always on the main
//! chain) every batch is built with [`ClockSchedule::never`]: no token, no
//! clock, no sweep leaf anywhere, and each batch output followed by the next
//! with no token's atom between them. A batch is a tree, or, where
//! [`BatchKind::choose`] picks one, an accumulator batch without a sweep
//! (`arca/accumulator-2`), whose records are of their own format version;
//! a holder's own batch is always a tree. Its service
//! horizon, [`Params::collect_after_seconds`] after the round, is recorded
//! with it; the watcher collects it on the chain there ([`crate::watcher`]).
//! Nothing then takes back a new leaf whose owner never hands its forfeit
//! over, so such a round is held, built and unbroadcast, exactly as a round
//! that fills on-chain orders is (below): it goes out only once every
//! participation in it that gives up a coin has handed over its forfeits, and
//! one that does not within the window is voided, the round dropped, killed
//! on the chain and built again without it ([`Rounds::pass`]). A
//! participation that gives up no coin (a payment received over Lightning,
//! a repayment) has no forfeit to hand over, and runs in a round of its own
//! ([`Rounds::run_free_round_of`]) that goes out at the next pass: it never
//! waits on a holder's forfeits.
//!
//! A held round never waits on a participant that does not answer more than
//! once ([`Rounds::run_round_of`]):
//! - After a drop, the participations that did hand their forfeits over run
//!   again at once, in a round of their own: while any of them can run, the
//!   next round of the asset takes them and no newcomer. One that answered
//!   in [`ISOLATE_AFTER_DROPS`] such rounds in a row, each dropped for
//!   another's forfeits, runs only alone from then on, unstruck, in a round
//!   built beside the others' ([`SOLO_ROUNDS_PER_PASS`]). The server cannot
//!   tell holders apart (a fresh key per coin, and a mailbox binding that
//!   only the leaf's own key signs), so one holder's several coins could
//!   otherwise answer and drop out one at a time, a window each: an
//!   answering participation goes out at most two windows late, however
//!   many coins drop out beside it, whoever joins meanwhile.
//! - The window runs from when the round was built, or, for a round built
//!   before the server stopped, from when it serves again
//!   ([`forfeit_window_from`]): nobody can hand anything over while it is
//!   stopped, so a stop longer than the window voids nobody at the restart.
//! - A dropped round is killed on the chain at most [`KILLS_PER_WINDOW`]
//!   times in a window ([`KillBudget`]); a kill past that waits for a later
//!   pass, unless a round spends one of the coins the drop freed first.
//! - The coins a voided participation gave up are struck
//!   ([`Store::strike_coins`]), and a coin paid on from one out of round is
//!   caught through its lineage ([`Store::coin_lineage`]); a coin beside
//!   one, paid from the same parent (a payer's change), is not. A
//!   participation giving one up waits a back-off, the window at first and
//!   doubling with each strike up to a day, and then runs only in a round of
//!   its own ([`Rounds::run_solo_round_of`]), where it holds back nobody.
//!   Once a round with it goes out, the strike is cleared.
//! - A wallet that hands over its forfeits only after a round is broadcast
//!   would be voided from every such round: it is refused when it submits,
//!   saying why (`declined`, a code every installed wallet takes as a
//!   refusal, so its coins are live again), and never joins one. A wallet
//!   that hands them over before says so on the participation
//!   (`forfeits_before_broadcast`).
//!
//! # Rounds that fill on-chain orders
//!
//! A take ([`crate::participations::Participations::take`]) runs in a round
//! of its own kind, beside the refresh rounds: a fill round of the asset its
//! orders sell ([`Rounds::run_fill_round_of`]), which carries takes and
//! nothing else, so that an input a third party can spend first (an order
//! anyone may fill) never stands in a round that carries refreshes. It is
//! built under the rule every SeqDEX fill covenant reads: the order at input
//! `k`, its maker's credit at output `2k` (the price, in the asset the order
//! is paid in, to the maker's program, paid from the operator's coins of that
//! asset) and at `2k+1` the order resting again with its identical script, or,
//! for a full fill, an output to the operator in the asset the order is paid
//! in ([`gap_value`]); the orders at inputs `0..n-1`, so outputs `0..2n-1` are
//! theirs, and the batch, its token, the connector, change and the fee after
//! them. The orders' own value pays the takers' leaves; the operator's pool of
//! the asset pays the batch's reserves. Before anything is recorded the
//! builder follows each order's FILL leaf over the transaction
//! ([`arca_covenant::FillOrder::check`]), and the node is asked whether it
//! would take it.
//!
//! Each take's order is checked again when its round is built: one spent by
//! another transaction (in a block or the node's mempool), or whose maker can
//! refund it too soon, drops out, its take voided with the reason, and the
//! round is built without it; so is one the node finds spent when the round is
//! put to it. A round that goes out of the chain because an order of it was
//! taken by another transaction that is final is lost like any round: its
//! takes run again, each order checked again, the one taken voided.
//!
//! A fill round pays its makers on the chain from the operator's coins, and
//! what the operator gets for that is each take's forfeits. So it is held,
//! built and unbroadcast, until every take in it has handed over its forfeits
//! (the owner's half of each, which is all the operator needs to complete
//! them), and only then broadcast ([`Rounds::pass`]). A take sees its round,
//! the transaction without its witnesses, in its status, validates its new
//! leaf against it, and signs. A take whose forfeits have not come
//! [`Params::fill_forfeit_window_seconds`] after its round was built (by the
//! chain's median time; after the server serves again, for a round built
//! before it stopped) is voided, the round dropped unbroadcast and its
//! coins freed, and the takes that did hand theirs over run again in the
//! round built after it. Its preimage goes out once the round is final, as
//! any participation's.
//!
//! A held round goes out only with its orders unspent. At every pass, and
//! before it is handed to the nursery, each of its orders is checked again at
//! the node: one spent meanwhile (anyone may fill an order on the chain while
//! its round waits) drops the round unbroadcast, voids that take with the
//! reason, and runs the others again. When the node refuses a fill round
//! (an order taken between that check and its answer, or a round an older
//! server put to the node regardless), its order inputs are looked up at the
//! node, not in the store's index, which never saw a spend made before the
//! round was handed over: a round whose order another transaction took is
//! retired as lost, like any round another transaction took an input of
//! ([`Rounds::retire`]). The signer is asked for its half of a take's
//! forfeit only once the round is final
//! ([`crate::forfeits::Forfeits::fill_unsigned`]), so a forfeit for a round
//! that never reached finality is never whole. And a round dropped
//! unbroadcast dies on the chain: one of its own coins is spent at once in a
//! transaction of the wallet's ([`Rounds::void_on_chain`]), done again at
//! each pass until one is under way (within [`KILLS_PER_WINDOW`] a window),
//! so the round can never confirm, whoever holds it, and every wallet that
//! signed a forfeit for it sees it gone.
//!
//! Each batch is published ([`Rounds::tree`]): its round, its output, its
//! token's output, the round's connector output, its asset, schedule, radix,
//! reserve rule and smallest leaf, and every leaf as the builder took it, so
//! a wallet, or a mirror, rebuilds every script of the tree and checks it
//! against the round transaction from that alone.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use elements::encode::{deserialize, serialize};
use elements::hashes::Hash;
use elements::{AssetId, BlockHash, OutPoint, Transaction, Txid};
use tokio::sync::{broadcast, Mutex};

use arca_covenant::encode::Encoding;
use arca_covenant::spend::FeeSource;
use arca_covenant::tree::{LeafSpec, ReserveRule, TreeParams};
use arca_covenant::{
	connector_asset, AccumulatorRecord, Batch, BatchKind, ClockSchedule, CoinRecord, ConnectorPolicy, ExplicitOutput, FillOrder, FillPlan, LeafId,
	MedianTime, OffboardPolicy, RelativeTime, Template, WalletPolicy,
};
use elements::Script;
use sequentia_ext::AssetAmount;

use crate::chain::{Certification, ChainEvent, FinalityService};

/// Whether `what` is new for participation `id` under `topic`: a reason a
/// participation is held is logged when it starts or changes, not on every
/// pass of the loop that finds it again (one held across a day of rounds
/// wrote thousands of identical lines).
fn said_anew(id: &[u8; 32], topic: &'static str, what: &str) -> bool {
	static SAID: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<([u8; 32], &'static str), String>>> = std::sync::OnceLock::new();
	let mut said = SAID.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
	if said.len() > 10_000 {
		said.clear();
	}
	match said.get(&(*id, topic)) {
		Some(w) if w == what => false,
		_ => {
			said.insert((*id, topic), what.to_string());
			true
		},
	}
}
use crate::coins;
use crate::fees;
use crate::nursery::{Nursery, NurseryKind};
use crate::params::Params;
use crate::store::{
	BatchRow, FillRow, InFlightSlot, LeafKind, LeafState, MintRow, NewBatch, NewBatchLeaf, NewCoin, NewOffboard, NewRerun, NewRound, NewRoundFill,
	NewScript, NewTreeScript, ParticipationRow, NurseryState, ParticipationState, RoundRow, RoundState, ScriptKind, Store, StoreError, StoredReserve,
	TreeScriptKind, WalletCoin, WantedKind,
};
use crate::participations::{order_on_chain, outpoint_text, refund_too_soon, ParticipationError};
use crate::signer::SignerClient;
use crate::wallet::{Foreign, Wallet, WalletError};

/// How the runner builds its trees and clocks.
#[derive(Debug, Clone)]
pub struct RoundConfig {
	/// The most children a node has.
	pub radix: usize,
	/// The notice `W` the token waits at `R` before any sweep.
	pub notice: RelativeTime,
	/// The time from a round to its batches' first expiry, and between
	/// steps of the clock, in seconds.
	pub lifetime: u32,
	/// The clock's steps.
	pub steps: usize,
	/// The most leaves one batch holds.
	pub max_batch_leaves: usize,
	/// The share of a batch's leaves, in millionths, the operator expects to
	/// leave on the chain on their own. When it is set, a batch whose
	/// expected exits cost less as an accumulator batch than as a tree is
	/// built as one ([`BatchKind::choose`]); when it is not, every batch is a
	/// tree.
	pub accumulator_exit_rate_ppm: Option<u32>,
	/// The most batches of their own a round builds, one for each holder
	/// that moves its coins soon after it gets them ([`Rounds::holder_of`]),
	/// the largest by value first; 0 puts every leaf of an asset in one
	/// batch. Such a batch empties together: once its holder refreshes again
	/// and releases, the watcher unrolls and reclaims it, and its value is
	/// back in the pool long before it expires.
	pub holder_batches: usize,
	/// How young a coin given up must be, in seconds since its batch's round,
	/// for its holder to count as one that moves its coins soon.
	pub holder_window: u32,
	/// Whether a tree's lowest nodes carry RECLAIM-D beside RECLAIM, so that
	/// a node whose coins were paid on out of round comes back once their
	/// current holders refresh and release it ([`crate::delegations`]). A
	/// wallet that does not read the leaf record's flag refuses such a
	/// batch's leaves, so it is set only once every wallet its holders use
	/// reads it.
	pub delegated_reclaim: bool,
	/// Whether every batch is built without a sweep
	/// ([`ClockSchedule::never`]): no token issued, no clock paid, always a
	/// tree, and the round held unbroadcast until every participation in it
	/// has handed over its forfeits ([`Rounds::pass`]). Always on for the
	/// main chain ([`Params::no_sweep`]).
	pub no_sweep: bool,
}

/// Splits each planned batch by accumulator-record capability, supervised
/// `landing-2` and `htlc-3` capability, `vest-1` vest date, and `claim-1`
/// deadline (on no-sweep rounds).
fn split_planned_batches(
	planned: Vec<BatchPlan>,
	rows: &[&ParticipationRow],
	no_sweep: bool,
	may_accumulate: impl Fn(&AssetId) -> bool,
	is_supervised: impl Fn(&AssetId) -> bool,
	reads_accumulator: impl Fn(usize) -> bool,
) -> Vec<BatchPlan> {
	// vest-1 leaves rest in batches of their own, one for each vest
	// time: their lowest nodes' RECLAIM waits for it
	// ([`arca_covenant::tree::TreeError::VestBatch`]).
	let vest_of = |(k, j): (usize, usize)| match &rows[k].outputs[j].kind {
		WantedKind::Leaf { claim, .. } => claim.as_ref().and_then(|c| c.vest).map(|v| v.to_consensus_u32()),
		_ => None,
	};
	// Without a sweep, claim leaves rest in batches of their own, one for
	// each deadline: such a batch is served until its claims' deadline
	// and the service horizon after it ([`Params::collect_mtp`]), so that
	// a holder takes its claim up through the operator whenever it vests,
	// and no other leaf's batch is served longer for it.
	let deadline_of = |(k, j): (usize, usize)| match &rows[k].outputs[j].kind {
		WantedKind::Leaf { claim: Some(c), .. } if no_sweep => Some(c.deadline.to_consensus_u32()),
		_ => None,
	};
	// A supervised asset's leaves wanted by participations whose wallets
	// do not read landing-2 rest in a batch with no landing-2 leaf, and
	// any batch carrying an htlc-3 leaf splits away participations whose
	// wallets do not read htlc-3: every wallet in a batch rebuilds the
	// whole published batch to check its own leaf.
	let reads_landing_2 = |k: usize| arca_covenant::reads_format(&rows[k].record_formats, arca_covenant::LANDING_2);
	let reads_htlc_3 = |k: usize| arca_covenant::reads_format(&rows[k].record_formats, arca_covenant::HTLC_3);
	let mut out = vec![];
	for b in planned {
		let split = !b.own && may_accumulate(&b.asset);
		let supervised = is_supervised(&b.asset);
		let has_htlc_3 = supervised && b.leaves.iter().any(|&(k, j)| {
			matches!(&rows[k].outputs[j].kind, WantedKind::Leaf { template, .. } if template == arca_covenant::HTLC_3)
		});
		let mut by: BTreeMap<(bool, bool, bool, Option<u32>, Option<u32>), Vec<(usize, usize)>> = BTreeMap::new();
		for l in b.leaves {
			by.entry((
				split && !reads_accumulator(l.0),
				supervised && !reads_landing_2(l.0),
				has_htlc_3 && !reads_htlc_3(l.0),
				vest_of(l),
				deadline_of(l),
			)).or_default().push(l);
		}
		out.extend(by.into_iter().map(|((unread, _, _, _, _), leaves)| BatchPlan { asset: b.asset, leaves, own: b.own, tree: b.tree || unread }));
	}
	out
}

/// The lowest nodes of the batch leaves a coin rests on, each paired with its
/// batch leaf's asset: its own, or each up its lineage of reassignments and
/// order fills; `None` when it rests on an accumulator batch, which has none
/// (so no refresh of it completes a node).
fn lowest_nodes_with_assets(record: &CoinRecord) -> Option<Vec<([u8; 32], AssetId)>> {
	match record {
		CoinRecord::Leaf { record, .. } => Some(
			record.branch().ok()
				.and_then(|b| b.nodes.last().map(|n| (n.children_hash(), record.asset)))
				.into_iter().collect(),
		),
		CoinRecord::Accumulator { .. } => None,
		CoinRecord::Board(_) => Some(vec![]),
		_ => {
			let mut out = vec![];
			for p in record.parents() {
				out.extend(lowest_nodes_with_assets(p)?);
			}
			Some(out)
		},
	}
}

/// The lowest nodes of the batch leaves a coin rests on: its own, or each up
/// its lineage of reassignments; `None` when it rests on an accumulator
/// batch, which has none (so no refresh of it completes a node).
fn lowest_nodes(record: &CoinRecord) -> Option<Vec<[u8; 32]>> {
	lowest_nodes_with_assets(record).map(|v| v.into_iter().map(|(h, _)| h).collect())
}

/// Records every lowest node hash and batch leaf asset of `record` into
/// `relevant` and `query_assets` so cross-asset ancestors (e.g. from off-chain
/// order fills or multi-asset transfers) stay visible in [`InFlightPassCache`].
fn collect_relevant_nodes(
	record: &CoinRecord,
	relevant: &mut HashSet<[u8; 32]>,
	query_assets: &mut BTreeSet<AssetId>,
) {
	for (h, a) in lowest_nodes_with_assets(record).unwrap_or_default() {
		relevant.insert(h);
		query_assets.insert(a);
	}
}

use crate::delegations::lowest_of;

/// Of the coins `leaf_ids`, the ones that keep a lowest node's fronted value
/// from coming back, and nothing else does: each coin rests on the node,
/// directly as one of its batch leaves or through its lineage of
/// reassignments (a payment out of round, whose payee and payer's change
/// each rest on the payer's old node), the node can come back
/// ([`crate::delegations::can_complete`]), something on it is given up or
/// moved already, and every coin it still waits on
/// ([`crate::delegations::waiting_on`]) is among `leaf_ids` or is another
/// holder's coin at hand ([`ActiveCoins`]). Each with what
/// the nodes it is named for hold beyond the coins they wait on. The holder
/// brings that value back by refreshing those coins: such a refresh opens
/// nothing under the in-flight cap ([`Rounds::within_cap`]) and costs no
/// refresh fee ([`crate::participations`]), and once its round is final and
/// the coins released, the watcher reclaims the node. A node waiting on
/// coins of several holders is named to each of them once every one of
/// those coins is at hand, and to none while a holder is away.
pub async fn holding_back(store: &Store, leaf_ids: &[[u8; 32]], active: &ActiveCoins) -> Result<Vec<([u8; 32], u64)>, StoreError> {
	let asked: HashSet<[u8; 32]> = leaf_ids.iter().copied().collect();
	// Everything the walks below read, read ahead in a few statements from
	// one snapshot of the store: the batch leaves under the coins asked
	// after, the rounds and batches of their nodes, then the coins those
	// nodes' slots became, a step of reassignments at a time, as far as
	// each node's walk can follow ([`HoldingReads`]).
	let mut reader = store.reader().await?;
	let snapshot = reader.snapshot().await?;
	let under = snapshot.batch_leaves_under(leaf_ids).await?;
	let mut lowest: HashMap<[u8; 32], Option<[u8; 32]>> = HashMap::new();
	for (_, bl) in &under {
		lowest.entry(bl.leaf_id).or_insert_with(|| lowest_of(&bl.record));
	}
	let ahead = HoldingReads::read(&snapshot, &under, &mut lowest).await?;
	// Keep ownership checks and cache misses in this read-only transaction too.
	// Its RAII guard rolls back on errors or cancellation; no session settings change.
	let reads = crate::delegations::Reads::snapshot(store, &ahead.coins, &snapshot);
	let mut served: HashMap<Vec<[u8; 32]>, bool> = HashMap::new();
	let mut nodes: BTreeMap<[u8; 32], Option<(Vec<[u8; 32]>, u64)>> = BTreeMap::new();
	let mut seen: HashSet<([u8; 32], [u8; 32])> = HashSet::new();
	let mut back: BTreeMap<[u8; 32], u64> = BTreeMap::new();
	for (id, bl) in under {
		let Some(h) = lowest[&bl.leaf_id] else { continue };
		if !nodes.contains_key(&h) {
			let held = held_back_by(&snapshot, reads, &ahead, &lowest, &bl, h, leaf_ids, &asked, active, &mut served).await?;
			nodes.insert(h, held);
		}
		if let Some(Some((waits, b))) = nodes.get(&h) {
			if waits.contains(&id) && seen.insert((id, h)) {
				*back.entry(id).or_default() += b;
			}
		}
	}
	snapshot.end().await?;
	Ok(leaf_ids.iter().filter_map(|id| back.get(id).map(|b| (*id, *b))).collect())
}

/// What [`holding_back`] reads, read ahead of its walks from one snapshot
/// of the store: the rounds of the batch leaves under the coins asked after,
/// the batches (with their leaves) of the broadcast or final ones among them,
/// and the rows of the coins the slots of those batches' lowest nodes became
/// ([`crate::store::CoinReads`]), each step's statements sent together.
///
/// A step follows only what a node's walk can follow
/// ([`crate::delegations::steps_from`]): a coin no order resting again,
/// spent by the reassignment its delegation names; and no more coins for a
/// node, its slots included, than its walk can read
/// ([`crate::delegations::WALK_READS`], the steps of
/// [`arca_covenant::node::RECLAIM_STEPS`] being shared by the node's slots).
/// So a read ahead never costs more rows than the walks would read
/// themselves, however large a lineage below a node grows. A read of 64
/// coins costs some ten statements on one connection, where a statement for
/// each step of each walk, each on a connection of its own, cost several
/// hundred. A row a walk needs and that is not here is read by the walk
/// itself, so the answer never depends on what was read ahead; and every
/// row, including a fallback read, is of the one snapshot, so a write committed while it
/// reads (a round ending, a delegation signed) is seen whole or not at all.
struct HoldingReads {
	rounds: HashMap<i64, crate::store::RoundRow>,
	batches: HashMap<(i64, u32), (crate::store::BatchRow, Vec<crate::store::BatchLeafRow>)>,
	coins: crate::store::CoinReads,
}

trait HoldingSource {
	async fn rounds(&self, round_ids: &[i64]) -> Result<Vec<crate::store::RoundRow>, StoreError>;
	async fn batches(&self, outputs: &[(i64, u32)]) -> Result<Vec<(crate::store::BatchRow, Vec<crate::store::BatchLeafRow>)>, StoreError>;
	async fn coin_reads(&self, ids: &[[u8; 32]]) -> Result<crate::store::CoinReads, StoreError>;
}

impl HoldingSource for crate::store::Snapshot<'_> {
	async fn rounds(&self, round_ids: &[i64]) -> Result<Vec<crate::store::RoundRow>, StoreError> {
		self.rounds(round_ids).await
	}

	async fn batches(&self, outputs: &[(i64, u32)]) -> Result<Vec<(crate::store::BatchRow, Vec<crate::store::BatchLeafRow>)>, StoreError> {
		self.batches(outputs).await
	}

	async fn coin_reads(&self, ids: &[[u8; 32]]) -> Result<crate::store::CoinReads, StoreError> {
		self.coin_reads(ids).await
	}
}

impl HoldingReads {
	async fn read(snapshot: &crate::store::Snapshot<'_>, under: &[([u8; 32], crate::store::BatchLeafRow)],
		lowest: &mut HashMap<[u8; 32], Option<[u8; 32]>>)
		-> Result<HoldingReads, StoreError>
	{
		Self::read_from(snapshot, under, lowest).await
	}

	async fn read_from(snapshot: &impl HoldingSource, under: &[([u8; 32], crate::store::BatchLeafRow)],
		lowest: &mut HashMap<[u8; 32], Option<[u8; 32]>>)
		-> Result<HoldingReads, StoreError>
	{
		use crate::delegations::{steps_from, WALK_READS};
		let round_ids: Vec<i64> = under.iter().map(|(_, bl)| bl.round_id).collect::<BTreeSet<_>>().into_iter().collect();
		let rounds: HashMap<i64, crate::store::RoundRow> = if round_ids.is_empty() {
			HashMap::new()
		} else {
			snapshot.rounds(&round_ids).await?.into_iter().map(|r| (r.round_id, r)).collect()
		};
		// Read the rounds first, then only the batches of rounds broadcast or
		// final: a walk stops at any other round before reading its batch.
		let outputs: Vec<(i64, u32)> = under.iter()
			.filter(|(_, bl)| lowest.get(&bl.leaf_id).is_some_and(Option::is_some))
			.filter(|(_, bl)| rounds.get(&bl.round_id).is_some_and(|r| matches!(r.state, RoundState::Broadcast | RoundState::Final)))
			.map(|(_, bl)| (bl.round_id, bl.vout)).collect::<BTreeSet<_>>().into_iter().collect();
		let batches: HashMap<(i64, u32), _> = if outputs.is_empty() {
			HashMap::new()
		} else {
			snapshot.batches(&outputs).await?.into_iter().map(|(b, l)| ((b.round_id, b.vout), (b, l))).collect()
		};
		// Every slot of every node a walk may start from: the leaves of the
		// batches read (already only broadcast or final rounds) whose lowest
		// node is one under a coin asked after. `next` holds each coin to read
		// at the next step with the nodes whose walks may reach it, `given` the
		// coins each node's walks have been given so far, slots included.
		let starting: HashSet<[u8; 32]> = under.iter()
			.filter(|(_, bl)| rounds.get(&bl.round_id).is_some_and(|r| matches!(r.state, RoundState::Broadcast | RoundState::Final)))
			.filter_map(|(_, bl)| lowest[&bl.leaf_id]).collect();
		let mut next: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> = BTreeMap::new();
		let mut given: HashMap<[u8; 32], usize> = HashMap::new();
		for (_, leaves) in batches.values() {
			for l in leaves {
				let h = *lowest.entry(l.leaf_id).or_insert_with(|| lowest_of(&l.record));
				if let Some(h) = h.filter(|h| starting.contains(h)) {
					next.entry(l.leaf_id).or_default().insert(h);
					*given.entry(h).or_default() += 1;
				}
			}
		}
		let mut coins = crate::store::CoinReads::default();
		while !next.is_empty() {
			let unread: Vec<[u8; 32]> = next.keys().filter(|c| !coins.has(c)).copied().collect();
			if !unread.is_empty() {
				coins.extend(snapshot.coin_reads(&unread).await?);
			}
			let mut after: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> = BTreeMap::new();
			for (c, nodes) in &next {
				let Some(steps) = steps_from(&coins, c) else { continue };
				for h in nodes {
					// Past what the node's walk can read, its walk reads
					// the rest itself, and stops there.
					let n = given.entry(*h).or_default();
					if *n + steps.len() > WALK_READS {
						continue;
					}
					*n += steps.len();
					for s in &steps {
						after.entry(*s).or_default().insert(*h);
					}
				}
			}
			next = after;
		}
		Ok(HoldingReads { rounds, batches, coins })
	}
}

/// Of node `h` of `bl`'s batch, the coins it still waits on and what it holds
/// beyond them, when those are all among `asked` and it holds something
/// more ([`holding_back`]). Reads by `reads` and from `ahead`, each round,
/// batch and coin as the store holds it.
#[allow(clippy::too_many_arguments)]
async fn held_back_by(store: &crate::store::Snapshot<'_>, reads: crate::delegations::Reads<'_>, ahead: &HoldingReads,
	lowest: &HashMap<[u8; 32], Option<[u8; 32]>>, bl: &crate::store::BatchLeafRow, h: [u8; 32], leaf_ids: &[[u8; 32]],
	asked: &HashSet<[u8; 32]>, active: &ActiveCoins, served: &mut HashMap<Vec<[u8; 32]>, bool>)
	-> Result<Option<(Vec<[u8; 32]>, u64)>, StoreError>
{
	let Some(round) = ahead.rounds.get(&bl.round_id) else { return Ok(None) };
	if !matches!(round.state, RoundState::Broadcast | RoundState::Final) {
		return Ok(None);
	}
	let Some((batch, leaves)) = ahead.batches.get(&(bl.round_id, bl.vout)) else { return Ok(None) };
	let slots: Vec<&crate::store::BatchLeafRow> = leaves.iter()
		.filter(|l| lowest.get(&l.leaf_id).copied().unwrap_or_else(|| lowest_of(&l.record)) == Some(h)).collect();
	let ids: Vec<[u8; 32]> = slots.iter().map(|l| l.leaf_id).collect();
	if !crate::delegations::can_complete_with(reads, &ids, h).await? {
		return Ok(None);
	}
	let (mut value, mut waits) = (0u64, vec![]);
	for l in slots {
		value = value.saturating_add(l.value);
		let Some(w) = crate::delegations::waiting_on_with(reads, l.leaf_id, h, batch.delegated_reclaim, arca_covenant::node::RECLAIM_STEPS).await? else {
			return Ok(None);
		};
		for c in w {
			if !asked.contains(&c) && !at_hand(store, active, &c, leaf_ids, served).await? {
				return Ok(None);
			}
			if !waits.contains(&c) {
				waits.push(c);
			}
		}
	}
	let mut waited = 0u64;
	for c in &waits {
		let leaf = match ahead.coins.leaf(c) {
			Some(l) => l?,
			None => store.leaf(c).await?,
		};
		waited = waited.saturating_add(leaf.map_or(0, |l| l.value));
	}
	let back = value.saturating_sub(waited);
	Ok((!waits.is_empty() && back > 0).then_some((waits, back)))
}

/// How long a coin counts as its holder's at hand ([`ActiveCoins`]) after
/// its holder last asked after it or gave it up: ten minutes, a few times
/// what the wallet library's `sync` waits between asks on a timer.
pub const ACTIVE_FOR: std::time::Duration = std::time::Duration::from_secs(600);

/// The coins whose holders are at hand: asked after in a `holding_back`
/// read that proved their keys, or given up in a participation, within
/// [`ACTIVE_FOR`], each with the keys that did so. [`holding_back`] names a
/// node's coins to each of its holders once every coin the node waits on is
/// asked after or at hand: each holder then refreshes its own coins alone,
/// which opens nothing under the cap, and the node comes back once the last
/// has. A node with a coin whose holder is away is named to nobody, so no
/// refresh is fronted on it that waits for that holder. Kept in memory: it
/// fills again within a sync of a restart.
#[derive(Default)]
pub struct ActiveCoins(std::sync::Mutex<ActiveSeen>);

#[derive(Default)]
struct ActiveSeen {
	coins: std::collections::HashMap<[u8; 32], (std::time::Instant, Vec<[u8; 32]>)>,
	pruned: Option<std::time::Instant>,
}

impl ActiveCoins {
	/// Records `ids` as at hand now, by the holder proving `keys`; forgets
	/// what is older than [`ACTIVE_FOR`], at most once a minute.
	pub fn mark(&self, ids: impl IntoIterator<Item = [u8; 32]>, keys: &[[u8; 32]]) {
		let now = std::time::Instant::now();
		let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
		for id in ids {
			g.coins.insert(id, (now, keys.to_vec()));
		}
		if g.pruned.is_none_or(|p| now.duration_since(p) >= std::time::Duration::from_secs(60)) {
			g.coins.retain(|_, (t, _)| now.duration_since(*t) < ACTIVE_FOR);
			g.pruned = Some(now);
		}
	}

	/// The keys that last marked `id` at hand, within [`ACTIVE_FOR`].
	fn keys_of(&self, id: &[u8; 32]) -> Option<Vec<[u8; 32]>> {
		let g = self.0.lock().unwrap_or_else(|e| e.into_inner());
		g.coins.get(id).filter(|(t, _)| t.elapsed() < ACTIVE_FOR).map(|(_, k)| k.clone())
	}
}

/// Whether `c`, a coin a node waits on that is not among `asked`, is
/// another holder's at hand ([`ActiveCoins`]): marked by keys none of the
/// coins `asked` is served to. A coin marked by the asker's own keys does not
/// count: one holder's coins of a node are named, and refreshed for no fee,
/// together, never one without the other.
/// `served` keeps the answer for each set of keys, `asked` being the same
/// throughout one read.
async fn at_hand(store: &crate::store::Snapshot<'_>, active: &ActiveCoins, c: &[u8; 32], asked: &[[u8; 32]], served: &mut HashMap<Vec<[u8; 32]>, bool>)
	-> Result<bool, StoreError>
{
	match active.keys_of(c) {
		Some(keys) => {
			if let Some(none) = served.get(&keys) {
				return Ok(*none);
			}
			let none = store.served_among(&keys, asked).await?.is_empty();
			served.insert(keys, none);
			Ok(none)
		},
		None => Ok(false),
	}
}

/// A lowest node holding fronted value, as [`Rounds::within_cap`] reads it.
struct OpenNode {
	/// Its batch's asset.
	asset: AssetId,
	/// Whether its batch has RECLAIM-D.
	delegated: bool,
	/// Each slot's batch leaf, owner key and value, in owner order.
	slots: Vec<([u8; 32], [u8; 32], u64)>,
}

/// Of a lowest node holding fronted value that can come back, what it still
/// lacks ([`Rounds::within_cap`]).
struct Lacking {
	/// Its batch's asset.
	asset: AssetId,
	/// The slots without their consent yet.
	slots: Vec<[u8; 32]>,
}

/// What one participation asks of the in-flight cap ([`Rounds::within_cap`]).
#[derive(Default)]
struct CapAsk {
	/// What it gives up of each capped asset, which counts in flight once it runs.
	adds: BTreeMap<AssetId, u64>,
	/// Of that, what opens something new.
	opens: BTreeMap<AssetId, u64>,
	/// The coins it gives up.
	given: HashSet<[u8; 32]>,
	/// Whether the cap never holds it.
	exempt: bool,
	/// Of what it opens, what its payments arriving open, by asset: the
	/// coins it names as arriving that the operator's records bear out
	/// ([`Rounds::arriving_coins`]). That part may run past the cap within
	/// the asset's lane; the rest is judged as any refresh is.
	arriving: BTreeMap<AssetId, u64>,
}

/// What the in-flight cap makes of a participation.
#[derive(Debug, PartialEq, Eq)]
enum CapVerdict {
	Runs,
	/// It waits: `asset` has `in_flight`, and running would take it to `would`.
	Waits { asset: AssetId, in_flight: u64, would: u64 },
}

/// The in-flight cap's judgement of one pass ([`Rounds::within_cap`]); no
/// reads, so it is tested on its own.
struct CapJudge<'a> {
	caps: &'a BTreeMap<AssetId, u64>,
	/// In flight of each asset, with what the participations taken so far give up.
	flight: BTreeMap<AssetId, u64>,
	/// Each coin in flight: its asset, value and the lowest nodes it waits on.
	in_flight: &'a BTreeMap<[u8; 32], (AssetId, u64, Vec<Option<[u8; 32]>>)>,
	missing: &'a BTreeMap<[u8; 32], Lacking>,
	/// The coins given up by the participations taken so far.
	taken: HashSet<[u8; 32]>,
	/// The nodes those bring back.
	back: HashSet<[u8; 32]>,
	/// The participations taken together, each set only for the node it
	/// brings back with all of them: a round runs each set whole or not at
	/// all ([`Rounds::whole_sets`]).
	sets: Vec<Vec<usize>>,
	/// How far past each asset's cap payments arriving may run
	/// ([`crate::params::Params::arriving_lane`]); none when absent.
	lanes: BTreeMap<AssetId, u64>,
}

impl<'a> CapJudge<'a> {
	fn new(caps: &'a BTreeMap<AssetId, u64>, flight: BTreeMap<AssetId, u64>,
		in_flight: &'a BTreeMap<[u8; 32], (AssetId, u64, Vec<Option<[u8; 32]>>)>, missing: &'a BTreeMap<[u8; 32], Lacking>) -> Self {
		CapJudge { caps, flight, in_flight, missing, taken: HashSet::new(), back: HashSet::new(), sets: vec![], lanes: BTreeMap::new() }
	}

	/// The judge with each asset's lane for payments arriving.
	fn with_lanes(mut self, lanes: BTreeMap<AssetId, u64>) -> Self {
		self.lanes = lanes;
		self
	}

	/// The nodes not brought back yet of which `ask` gives up a lacking slot.
	fn touches<'b>(&'b self, ask: &'b CapAsk) -> impl Iterator<Item = &'a [u8; 32]> + 'b {
		self.missing.iter().filter(move |(h, m)| !self.back.contains(*h) && m.slots.iter().any(|l| ask.given.contains(l))).map(|(h, _)| h)
	}

	/// The nodes `group` brings back beside the participations taken so far.
	fn brings_back(&self, group: &[&CapAsk]) -> Vec<[u8; 32]> {
		self.missing.iter().filter(|(h, m)| {
			!self.back.contains(*h)
				&& m.slots.iter().any(|l| group.iter().any(|a| a.given.contains(l)))
				&& m.slots.iter().all(|l| self.taken.contains(l) || group.iter().any(|a| a.given.contains(l)))
		}).map(|(h, _)| *h).collect()
	}

	/// `None` when `group` fits under every cap together; else the asset it
	/// would take past its cap, what is in flight of it, and what running
	/// would take that to.
	fn over(&self, group: &[&CapAsk]) -> Option<(AssetId, u64, u64)> {
		self.over_with(group, false)
	}

	/// Whether `ask` fits by its payments arriving: in each asset, what it
	/// opens within the cap and the asset's lane together, and what it opens
	/// beside its payments arriving within the cap alone.
	fn fits_lane(&self, ask: &CapAsk) -> bool {
		!ask.arriving.is_empty() && self.over_with(&[ask], true).is_none()
	}

	/// [`Self::over`]; with `lane`, the lane of payments arriving counted
	/// beside the cap for what the group's payments arriving open.
	fn over_with(&self, group: &[&CapAsk], lane: bool) -> Option<(AssetId, u64, u64)> {
		let mut opens: BTreeMap<AssetId, u64> = BTreeMap::new();
		let mut assets: BTreeSet<AssetId> = BTreeSet::new();
		for a in group {
			assets.extend(a.adds.keys().copied());
			for (k, v) in &a.opens {
				*opens.entry(*k).or_default() += v;
			}
		}
		// What bringing those nodes back takes out of flight: each coin in
		// flight whose every node is then back, and one of them by `group`.
		// A coin that also rests on a node still held stays in flight.
		let new = self.brings_back(group);
		let mut returns: BTreeMap<AssetId, u64> = BTreeMap::new();
		if !new.is_empty() {
			for (a, v, ns) in self.in_flight.values() {
				let back = ns.iter().all(|n| n.is_some_and(|n| self.back.contains(&n) || new.contains(&n)));
				if back && ns.iter().any(|n| n.is_some_and(|n| new.contains(&n))) {
					*returns.entry(*a).or_default() += v;
				}
			}
		}
		assets.into_iter().find_map(|a| {
			let f = self.flight.get(&a).copied().unwrap_or(0);
			let cap = self.caps[&a];
			let net = opens.get(&a).copied().unwrap_or(0).saturating_sub(returns.get(&a).copied().unwrap_or(0));
			if lane {
				let arriving: u64 = group.iter().map(|g| g.arriving.get(&a).copied().unwrap_or(0)).sum();
				let ordinary = net.saturating_sub(arriving);
				let past_lane = f.saturating_add(net) > cap.saturating_add(self.lanes.get(&a).copied().unwrap_or(0));
				let past_cap = ordinary > 0 && f.saturating_add(ordinary) > cap;
				return (net > 0 && (past_lane || past_cap) && !(f == 0 && cap > 0)).then(|| (a, f, f.saturating_add(net)));
			}
			(net > 0 && f.saturating_add(net) > cap && !(f == 0 && cap > 0)).then(|| (a, f, f.saturating_add(net)))
		})
	}

	fn take(&mut self, group: &[&CapAsk]) {
		let back = self.brings_back(group);
		self.back.extend(back);
		for a in group {
			self.taken.extend(a.given.iter().copied());
			for (k, v) in &a.adds {
				*self.flight.entry(*k).or_default() += v;
			}
		}
	}

	/// `i` and the waiting participations that share a node it lacks with it,
	/// and so on through theirs.
	fn group(&self, asks: &[CapAsk], i: usize, waiting: &[usize]) -> Vec<usize> {
		let mut group = vec![i];
		let mut nodes: HashSet<[u8; 32]> = self.touches(&asks[i]).copied().collect();
		loop {
			let more: Vec<usize> = waiting.iter().copied()
				.filter(|j| !group.contains(j) && self.touches(&asks[*j]).any(|h| nodes.contains(h))).collect();
			if more.is_empty() {
				return group;
			}
			for j in more {
				nodes.extend(self.touches(&asks[j]).copied());
				group.push(j);
			}
		}
	}

	/// Tries each waiting participation in order, alone or with the others
	/// waiting that it brings a node back with; true when any ran.
	fn retry(&mut self, asks: &[CapAsk], waiting: &mut Vec<usize>, runs: &mut [bool]) -> bool {
		let mut any = false;
		let mut k = 0;
		while k < waiting.len() {
			let i = waiting[k];
			if self.over(&[&asks[i]]).is_none() || self.fits_lane(&asks[i]) {
				self.take(&[&asks[i]]);
				runs[i] = true;
				waiting.remove(k);
				any = true;
				continue;
			}
			let others: Vec<usize> = waiting.iter().copied().filter(|j| *j != i).collect();
			let group = self.group(asks, i, &others);
			let refs: Vec<&CapAsk> = group.iter().map(|j| &asks[*j]).collect();
			if group.len() > 1 && self.over(&refs).is_none() {
				self.take(&refs);
				for j in &group {
					runs[*j] = true;
				}
				self.sets.push(group.clone());
				waiting.retain(|j| !group.contains(j));
				any = true;
				k = 0;
				continue;
			}
			k += 1;
		}
		any
	}

	/// The nodes not brought back yet that the waiting participations, beside
	/// the ones taken, would bring back if they all ran, and that none of
	/// them brings back alone: each waits on another holder's coin. A node
	/// one participation brings back alone is that one's to bring back, as
	/// its holder can by refreshing the node's coins without fresh ones.
	fn stuck_nodes(&self, asks: &[CapAsk], waiting: &[usize]) -> HashSet<[u8; 32]> {
		let group: Vec<&CapAsk> = waiting.iter().map(|i| &asks[*i]).collect();
		let alone: HashSet<[u8; 32]> = waiting.iter().flat_map(|i| self.brings_back(&[&asks[*i]])).collect();
		self.brings_back(&group).into_iter().filter(|h| !alone.contains(h)).collect()
	}

	/// Of `asset`, what is in flight on `nodes` and comes back with them:
	/// each coin resting on one of them whose every node is one of them or
	/// back already. A coin that also rests on a node that lacks a coin
	/// nobody offers is not pinned on them.
	fn pinned(&self, nodes: &HashSet<[u8; 32]>, asset: AssetId) -> u64 {
		self.in_flight.values().filter(|(a, _, ns)| *a == asset
			&& ns.iter().any(|n| n.is_some_and(|n| nodes.contains(&n)))
			&& ns.iter().all(|n| n.is_some_and(|n| nodes.contains(&n) || self.back.contains(&n))))
			.map(|(_, v, _)| *v).sum()
	}

	/// Of `asset`, what is in flight now and what `group` would add beyond
	/// what the nodes it brings back return: its new value and that net.
	fn new_value(&self, group: &[&CapAsk], asset: AssetId) -> (u64, u64, u64) {
		let opens: u64 = group.iter().map(|a| a.opens.get(&asset).copied().unwrap_or(0)).sum();
		let new = self.brings_back(group);
		let returns: u64 = self.in_flight.values().filter(|(a, _, ns)| *a == asset
			&& ns.iter().all(|n| n.is_some_and(|n| self.back.contains(&n) || new.contains(&n)))
			&& ns.iter().any(|n| n.is_some_and(|n| new.contains(&n))))
			.map(|(_, v, _)| *v).sum();
		(self.flight.get(&asset).copied().unwrap_or(0), opens, opens.saturating_sub(returns))
	}

	/// A set of waiting participations that together bring back a node
	/// none of them brings back alone, and that the set rule runs past the
	/// cap: of each such node not yet back, of an asset not yet freed this
	/// pass, the waiting participations giving up a slot it lacks, when they
	/// open at most one cap of new value and, net of what the nodes they
	/// bring back return, leave at most twice the cap in flight. Of several,
	/// the one leaving the least in flight. With the set's asset.
	fn stuck_set(&self, asks: &[CapAsk], waiting: &[usize], freed: &HashSet<AssetId>) -> Option<(Vec<usize>, AssetId)> {
		let stuck = self.stuck_nodes(asks, waiting);
		let mut best: Option<(u64, Vec<usize>, AssetId)> = None;
		for (h, m) in self.missing.iter().filter(|(h, _)| stuck.contains(*h)) {
			let a = m.asset;
			let cap = self.caps.get(&a).copied().unwrap_or(0);
			if freed.contains(&a) || cap == 0 {
				continue;
			}
			let set: Vec<usize> = waiting.iter().copied().filter(|i| m.slots.iter().any(|l| asks[*i].given.contains(l))).collect();
			let refs: Vec<&CapAsk> = set.iter().map(|i| &asks[*i]).collect();
			if !self.brings_back(&refs).contains(h) {
				continue;
			}
			let (f, opens, net) = self.new_value(&refs, a);
			// Every other asset the set gives up stays within its own cap.
			let others = refs.iter().flat_map(|r| r.adds.keys()).filter(|b| **b != a).all(|b| {
				let (fb, _, nb) = self.new_value(&refs, *b);
				nb == 0 || fb.saturating_add(nb) <= self.caps[b]
			});
			let after = f.saturating_add(net);
			if others && opens <= cap && after <= cap.saturating_mul(2) && best.as_ref().is_none_or(|(b, _, _)| after < *b) {
				best = Some((after, set, a));
			}
		}
		best.map(|(_, set, a)| (set, a))
	}

	#[cfg(test)]
	fn judge(self, asks: &[CapAsk]) -> Vec<CapVerdict> {
		self.judge_sets(asks).0
	}

	/// [`Self::judge`], with the sets of participations taken together.
	fn judge_sets(mut self, asks: &[CapAsk]) -> (Vec<CapVerdict>, Vec<Vec<usize>>) {
		let mut runs = vec![false; asks.len()];
		let mut waiting = vec![];
		for (i, ask) in asks.iter().enumerate() {
			if ask.exempt || self.over(&[ask]).is_none() || self.fits_lane(ask) {
				self.take(&[ask]);
				runs[i] = true;
			} else {
				waiting.push(i);
				self.retry(asks, &mut waiting, &mut runs);
			}
		}
		// All that is in flight of an asset is on nodes that come back once
		// several of the participations waiting run, and on no others:
		// waiting frees nothing, so the first of them that would bring such
		// a node back runs, and the others are judged beside it. Value on a
		// node that lacks a coin nobody offers is not stuck on them, and
		// holds the cap as before. The one that runs so opens at most one
		// cap of new value: the rule frees a node, and never carries fresh
		// coins of any size past the cap beside it.
		//
		// Before it, the set rule: the waiting participations that together
		// bring back a node none of them brings back alone run together,
		// once a pass for each asset, whatever else is in flight, when they
		// open at most one cap of new value and leave at most twice the cap
		// in flight net of what the node returns ([`Self::stuck_set`]).
		// Without it a node shared by several holders, each refreshing its
		// coin beside fresh ones, stays out while anything else is in flight,
		// and the cap stays full with it. Both rules share the pass's one
		// freeing of each asset: a pass fronts at most one cap of new value
		// beyond the cap through them.
		let mut unstuck: HashSet<AssetId> = HashSet::new();
		while let Some((set, a)) = self.stuck_set(asks, &waiting, &unstuck) {
			unstuck.insert(a);
			let refs: Vec<&CapAsk> = set.iter().map(|i| &asks[*i]).collect();
			self.take(&refs);
			for i in &set {
				runs[*i] = true;
			}
			waiting.retain(|j| !set.contains(j));
			self.sets.push(set);
			self.retry(asks, &mut waiting, &mut runs);
		}
		while let Some((i, a)) = {
			let stuck = self.stuck_nodes(asks, &waiting);
			waiting.iter().find_map(|i| {
				let (a, f, _) = self.over(&[&asks[*i]])?;
				let it = !unstuck.contains(&a) && self.caps[&a] > 0
					&& asks[*i].opens.get(&a).copied().unwrap_or(0) <= self.caps[&a]
					&& self.touches(&asks[*i]).any(|h| stuck.contains(h) && self.missing[h].asset == a)
					&& f <= self.pinned(&stuck, a);
				it.then_some((*i, a))
			})
		} {
			unstuck.insert(a);
			self.take(&[&asks[i]]);
			runs[i] = true;
			waiting.retain(|j| *j != i);
			self.retry(asks, &mut waiting, &mut runs);
		}
		let verdicts = runs.iter().enumerate().map(|(i, r)| match r {
			true => CapVerdict::Runs,
			false => {
				// Every participation still waiting is over a cap: one that
				// fit would have been taken by the last retry.
				match self.over(&[&asks[i]]) {
					Some((asset, in_flight, would)) => CapVerdict::Waits { asset, in_flight, would },
					None => CapVerdict::Runs,
				}
			},
		}).collect();
		(verdicts, self.sets)
	}
}

/// Loads in-flight batch leaf slots for [`InFlightPassCache`], split out so
/// unit tests can verify query counts and per-asset invalidation directly.
trait InFlightSource {
	async fn in_flight_slots(&self) -> Result<Vec<InFlightSlot>, StoreError>;
	async fn in_flight_slots_of(&self, asset: &[u8; 32]) -> Result<Vec<InFlightSlot>, StoreError>;
}

impl InFlightSource for Store {
	async fn in_flight_slots(&self) -> Result<Vec<InFlightSlot>, StoreError> {
		Store::in_flight_slots(self).await
	}

	async fn in_flight_slots_of(&self, asset: &[u8; 32]) -> Result<Vec<InFlightSlot>, StoreError> {
		Store::in_flight_slots_of(self, asset).await
	}
}

/// One unique given coin in flight, with its value and the lowest node (`None`
/// for an accumulator slot) of every batch leaf it rests on.
#[derive(Clone, Debug)]
struct CachedCoin {
	value: u64,
	lowest: Vec<Option<[u8; 32]>>,
}

/// Cached in-flight state for a single asset within one round-building pass.
#[derive(Clone, Debug, Default)]
struct AssetInFlight {
	/// Total value in flight for this asset: each unique given coin counted once.
	total: u64,
	/// Each unique given coin in flight for this asset.
	coins: BTreeMap<[u8; 32], CachedCoin>,
	/// Batch `(round_id, vout)`s holding an in-flight slot under each lowest node.
	nodes: HashMap<[u8; 32], BTreeSet<(i64, u32)>>,
}

impl AssetInFlight {
	fn push(&mut self, slot: &InFlightSlot, lowest: Option<[u8; 32]>) {
		if let Some(h) = lowest {
			self.nodes.entry(h).or_default().insert((slot.round_id, slot.vout));
		}
		match self.coins.entry(slot.given) {
			std::collections::btree_map::Entry::Vacant(v) => {
				self.total = self.total.saturating_add(slot.value);
				v.insert(CachedCoin { value: slot.value, lowest: vec![lowest] });
			},
			std::collections::btree_map::Entry::Occupied(mut o) => {
				o.get_mut().lowest.push(lowest);
			},
		}
	}
}

type InFlightCoinMap = BTreeMap<[u8; 32], (AssetId, u64, Vec<Option<[u8; 32]>>)>;

/// Snapshot extracted from [`InFlightPassCache`] for one [`Rounds::within_cap`] check.
struct InFlightView {
	flight: BTreeMap<AssetId, u64>,
	open: HashSet<[u8; 32]>,
	batches: BTreeSet<(i64, u32)>,
	in_flight: InFlightCoinMap,
}

/// Per-pass cache of in-flight batch leaf slots and derived per-asset totals,
/// owned locally by [`Rounds::run_rounds`] and [`Rounds::run_round`].
///
/// The first cap check in a pass loads all in-flight slots once and derives
/// each asset's in-flight total directly from the unique given coins (each
/// `participation_input` is unique while active, so no separate `in_flight()`
/// walk is needed). Recording a round marks only the assets of the coins that
/// round gave up as dirty; subsequent cap checks in the same pass reuse cached
/// snapshots for untouched assets and reload only dirty assets via
/// [`Store::in_flight_slots_of`].
#[derive(Default)]
struct InFlightPassCache {
	loaded: bool,
	by_asset: BTreeMap<AssetId, AssetInFlight>,
	dirty: BTreeSet<AssetId>,
}

impl InFlightPassCache {
	fn new() -> Self {
		Self::default()
	}

	/// Loads only `assets` for a single uncached cap check (single-asset query
	/// when one asset is needed, full slot query otherwise).
	async fn load_once<S: InFlightSource>(source: &S, assets: &BTreeSet<AssetId>) -> Result<Self, StoreError> {
		Self::load_once_with(source, assets, lowest_of).await
	}

	async fn load_once_with<S: InFlightSource>(
		source: &S,
		assets: &BTreeSet<AssetId>,
		lowest: impl Fn(&[u8]) -> Option<[u8; 32]>,
	) -> Result<Self, StoreError> {
		let mut cache = Self::new();
		if assets.len() == 1 {
			let asset = *assets.iter().next().expect("non-empty");
			cache.loaded = true;
			cache.dirty.insert(asset);
		}
		cache.ensure_with(source, assets, lowest).await?;
		Ok(cache)
	}

	/// Marks `assets` dirty so the next cap check needing any of them reloads
	/// only those assets. Unrelated assets stay cached; before the first load,
	/// nothing needs marking.
	fn invalidate(&mut self, assets: impl IntoIterator<Item = AssetId>) {
		if !self.loaded {
			return;
		}
		for asset in assets {
			self.by_asset.remove(&asset);
			self.dirty.insert(asset);
		}
	}

	/// Ensures every asset in `assets` is populated and up to date in the
	/// cache, running at most one full load on first use and single-asset loads
	/// only for invalidated assets thereafter.
	async fn ensure<S: InFlightSource>(&mut self, source: &S, assets: &BTreeSet<AssetId>) -> Result<(), StoreError> {
		self.ensure_with(source, assets, lowest_of).await
	}

	async fn ensure_with<S: InFlightSource>(
		&mut self,
		source: &S,
		assets: &BTreeSet<AssetId>,
		lowest: impl Fn(&[u8]) -> Option<[u8; 32]>,
	) -> Result<(), StoreError> {
		if assets.is_empty() {
			return Ok(());
		}
		if !self.loaded {
			let slots = source.in_flight_slots().await?;
			self.by_asset.clear();
			self.dirty.clear();
			for s in &slots {
				let asset = AssetId::from_byte_array(s.asset);
				self.by_asset.entry(asset).or_default().push(s, lowest(&s.record));
			}
			self.loaded = true;
			return Ok(());
		}
		for &asset in assets {
			if self.dirty.contains(&asset) {
				let slots = source.in_flight_slots_of(&asset.into_inner().to_byte_array()).await?;
				let mut entry = AssetInFlight::default();
				for s in &slots {
					debug_assert_eq!(AssetId::from_byte_array(s.asset), asset);
					entry.push(s, lowest(&s.record));
				}
				if !entry.coins.is_empty() {
					self.by_asset.insert(asset, entry);
				} else {
					self.by_asset.remove(&asset);
				}
				self.dirty.remove(&asset);
			}
		}
		Ok(())
	}

	/// Extracts the per-asset totals (`flight`), open lowest nodes and batches
	/// intersecting `relevant`, and per-given-coin slot map (`in_flight`) for
	/// `assets`.
	fn view(&self, assets: &BTreeSet<AssetId>, relevant: &HashSet<[u8; 32]>) -> InFlightView {
		let mut flight = BTreeMap::new();
		let mut open = HashSet::new();
		let mut batches = BTreeSet::new();
		let mut in_flight = BTreeMap::new();
		for &asset in assets {
			let Some(entry) = self.by_asset.get(&asset) else { continue };
			if entry.total > 0 {
				flight.insert(asset, entry.total);
			}
			for h in relevant {
				if let Some(bs) = entry.nodes.get(h) {
					open.insert(*h);
					batches.extend(bs.iter().copied());
				}
			}
			for (given, coin) in &entry.coins {
				in_flight.insert(*given, (asset, coin.value, coin.lowest.clone()));
			}
		}
		InFlightView { flight, open, batches, in_flight }
	}
}

/// The assets of the non-returned coins `chosen` gives up: the only assets
/// whose in-flight state changes when a round of `chosen` is recorded.
fn given_assets(chosen: &[ParticipationRow]) -> BTreeSet<AssetId> {
	chosen.iter()
		.flat_map(|row| row.inputs.iter().filter(|i| !i.returned).map(|i| AssetId::from_byte_array(i.asset)))
		.collect()
}

/// The coins `row` names as payments arriving that it still gives up, each
/// once, in the order named. A name that is no leaf id, or names no input of
/// it still given up, is dropped on its own and takes nothing from the
/// others; each kept is then read in the operator's records
/// ([`Rounds::arriving_coins`]).
fn named_arriving(row: &ParticipationRow) -> Vec<[u8; 32]> {
	let mut out: Vec<[u8; 32]> = vec![];
	for named in &row.arriving {
		let Ok(id) = crate::signer::unhex32(named) else { continue };
		if row.inputs.iter().any(|i| i.leaf_id == id && !i.returned) && !out.contains(&id) {
			out.push(id);
		}
	}
	out
}

/// The members of each of `sets` some member of which is not among `ids`
/// ([`Rounds::whole_sets`]).
fn broken_sets(ids: &HashSet<[u8; 32]>, sets: &[Vec<[u8; 32]>]) -> HashSet<[u8; 32]> {
	sets.iter().filter(|s| s.iter().any(|i| !ids.contains(i))).flatten().copied().collect()
}

/// Why a participation the in-flight cap took beside others waits when one
/// of them cannot run in the round ([`Rounds::whole_sets`]).
const SET_WAITS: &str = "This refresh waits for a later round: it brings a node back together with other holders' refreshes, and one \
	of them cannot run in this round. Nothing is lost meanwhile.";

/// How close to its first expiry a coin given up must be for its refresh to
/// run whatever the in-flight cap ([`Rounds::within_cap`]): six days, a day
/// beyond the five before expiry from which a wallet asks for a refresh by
/// itself and the four from which it takes the coin on the chain instead.
pub const CAP_EXEMPT: u32 = 6 * 86_400;

/// The longest a struck coin waits before its round of its own: a day.
pub const STRIKE_CAP: u32 = 86_400;

/// How many held rounds a participation that answered may see dropped one
/// after another for others' missing forfeits before it runs only in a round
/// of its own ([`Standing::Isolated`]): two. The first drop's answering
/// participations run again together, which costs nobody a second window
/// when one holder dropped out; one dropped beside them again is no longer
/// trusted to share a round, as the server cannot tell holders apart.
pub const ISOLATE_AFTER_DROPS: usize = 2;

/// How many rounds of its own an asset gets at one build of the rounds
/// ([`Rounds::run_rounds`]) for participations that answered and run alone
/// ([`Standing::Isolated`]): each holds back nobody, so they are built side
/// by side, and one that waits for a round of its own waits behind at most
/// this many others. A participation that gives up a struck coin
/// ([`Standing::Solo`]) gets one round of its own an asset a build, after
/// those: its holder already held a round back once.
pub const SOLO_ROUNDS_PER_PASS: usize = 32;

/// How many spendable coins of its pool, of the round's asset and of its fee
/// asset, the operator keeps over for the rounds that share when it builds
/// a round of its own beyond the first of an asset in one build
/// ([`alone_room`]). The first is never held back by it: a pool of one coin
/// still runs one round of its own a build.
pub const MIN_POOL_UTXO_RESERVE_FOR_SOLO: usize = 1;

/// Whether a build of the rounds that has built `built` rounds of their own
/// of an asset builds another, its pool holding `spendable` coins it can
/// spend now of each asset the round pays from (the asset, and its fee asset
/// where that is another): the first always, and each after it only while
/// it would leave at least [`MIN_POOL_UTXO_RESERVE_FOR_SOLO`] of each, as
/// the round takes at least one.
pub fn alone_room(built: usize, spendable: &[usize]) -> bool {
	built == 0 || spendable.iter().all(|n| *n > MIN_POOL_UTXO_RESERVE_FOR_SOLO)
}

/// Which of the participations that run only alone a round of their own is
/// built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alone {
	/// The first that answered and runs alone, else the first that gives
	/// up a struck coin.
	Any,
	/// Only those that answered and run alone ([`Standing::Isolated`]).
	Isolated,
	/// Only those that give up a struck coin ([`Standing::Solo`]).
	Struck,
}

impl Alone {
	/// The candidates of `picks` for a round of their own, in turn.
	fn of(self, picks: &Picks) -> Vec<[u8; 32]> {
		match self {
			Alone::Any => picks.isolated.iter().chain(&picks.solo).copied().collect(),
			Alone::Isolated => picks.isolated.clone(),
			Alone::Struck => picks.solo.clone(),
		}
	}

	/// How many rounds of their own of one asset one build of the rounds
	/// makes for them ([`SOLO_ROUNDS_PER_PASS`]).
	fn most_per_pass(self) -> usize {
		match self {
			Alone::Any | Alone::Struck => 1,
			Alone::Isolated => SOLO_ROUNDS_PER_PASS,
		}
	}
}

/// One kind of round a build of the rounds tries for an asset
/// ([`pass_order`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PassRound {
	/// A round of the participations that give up nothing
	/// ([`Rounds::run_free_round_of`]).
	Free,
	/// A round the participations share ([`Rounds::run_round_of`]).
	Shared,
	/// A fill round the takes share ([`Rounds::run_fill_round_of`]).
	Fill,
	/// Rounds of their own ([`Rounds::run_solo_round_of`]), up to
	/// [`Alone::most_per_pass`] of them.
	Alone(Alone),
	/// Fill rounds of their own ([`Rounds::run_solo_fill_round_of`]).
	AloneFill(Alone),
}

impl PassRound {
	fn word(self) -> &'static str {
		match self {
			PassRound::Free => "free",
			PassRound::Shared => "shared",
			PassRound::Fill => "fill",
			PassRound::Alone(_) => "solo",
			PassRound::AloneFill(_) => "solo fill",
		}
	}
}

/// The rounds one build of the rounds tries, in turn, for the `assets` whose
/// participations wait and the `takes` assets whose takes wait: every
/// asset's free and shared rounds, then every fill round the takes share,
/// and only then the rounds of their own, the isolated before the struck,
/// so that no asset's rounds of their own take the pool's coins before
/// another asset's rounds that share are built.
fn pass_order(assets: &[AssetId], takes: &[AssetId]) -> Vec<(PassRound, AssetId)> {
	let mut out = vec![];
	for a in assets {
		out.push((PassRound::Free, *a));
		out.push((PassRound::Shared, *a));
	}
	out.extend(takes.iter().map(|a| (PassRound::Fill, *a)));
	for a in assets {
		out.push((PassRound::Alone(Alone::Isolated), *a));
		out.push((PassRound::Alone(Alone::Struck), *a));
	}
	for a in takes {
		out.push((PassRound::AloneFill(Alone::Isolated), *a));
		out.push((PassRound::AloneFill(Alone::Struck), *a));
	}
	out
}

/// How many dropped held rounds are killed on the chain
/// ([`Rounds::void_on_chain`]) in any forfeit window of median time
/// ([`Params::fill_forfeit_window_seconds`]). A kill past that waits for a
/// pass with room: the round's coins were freed when it was dropped, so a
/// round built meanwhile that spends one of them kills it in passing, and
/// one participant's many drops cost the operator no more than this many
/// spends a window.
pub const KILLS_PER_WINDOW: usize = 4;

/// The median time a held round's forfeit window runs from: when the round
/// was built, or, for a round built before this server started serving, when
/// it started (`serving_since`). No participant can hand anything over while
/// the server is stopped, so a stop eats nobody's window; a round built while
/// the server serves keeps its window from when it was built.
pub fn forfeit_window_from(created_mtp: u32, serving_since: u32) -> u32 {
	created_mtp.max(serving_since)
}

/// How many held rounds in a row a participation's attempts (`lost_held`, the
/// latest first, each whether its round was held and is lost) saw dropped.
pub fn held_drops(lost_held: &[bool]) -> usize {
	lost_held.iter().take_while(|d| **d).count()
}

/// The kill spends [`Rounds::void_on_chain`] made, by median time: at most
/// [`KILLS_PER_WINDOW`] in any window.
#[derive(Debug, Default)]
pub struct KillBudget {
	made: std::collections::VecDeque<u32>,
}

impl KillBudget {
	/// Whether a kill spend may be made at `now`, `cap` of them in any
	/// `window` seconds of median time.
	pub fn room(&mut self, now: u32, window: u32, cap: usize) -> bool {
		while self.made.front().is_some_and(|t| now >= t.saturating_add(window)) {
			self.made.pop_front();
		}
		self.made.len() < cap
	}

	/// A kill spend made at `now`.
	pub fn made(&mut self, now: u32) {
		self.made.push_back(now);
	}
}

/// How a pending participation stands toward a held round.
enum Standing {
	/// It has not been in a dropped round, and gives up no struck coin.
	Fresh,
	/// It handed its forfeits over for a held round dropped because another
	/// participation's did not come: it runs again first.
	Rerun,
	/// It handed its forfeits over for [`ISOLATE_AFTER_DROPS`] held rounds
	/// in a row, each dropped for another's: it runs only alone, unstruck,
	/// so no one dropping out beside it holds it back again.
	Isolated,
	/// It gives up a struck coin whose wait is over: it runs only alone.
	Solo,
	/// It gives up a struck coin still waiting, until this median time.
	Waits(u32),
}

/// The pending participations a round may take, by how they stand.
#[derive(Default)]
struct Picks {
	/// Every one that runs beside others, in the store's order.
	shared: Vec<[u8; 32]>,
	/// Those of `shared` that run again after a dropped round.
	reruns: Vec<[u8; 32]>,
	/// Those that give up a struck coin whose wait is over: they run only
	/// alone.
	solo: Vec<[u8; 32]>,
	/// Those that run only alone, unstruck ([`Standing::Isolated`]): built
	/// before `solo`.
	isolated: Vec<[u8; 32]>,
	/// Those that give up no coin, when every round is held for its
	/// forfeits ([`RoundConfig::no_sweep`]): they run in a round of their
	/// own ([`Rounds::run_free_round_of`]) and never in `shared`.
	free: Vec<[u8; 32]>,
}

impl Picks {
	/// The candidate lists to build a shared round from, in turn: the
	/// re-runs alone while there are any, then everyone shared (when no
	/// re-run can run now, so none of them holds newcomers back for good).
	fn shared_passes(&self) -> Vec<Vec<[u8; 32]>> {
		if self.reruns.is_empty() {
			vec![self.shared.clone()]
		} else {
			vec![self.reruns.clone(), self.shared.clone()]
		}
	}
}

impl Default for RoundConfig {
	/// The specification's: radix 4, a 36-hour notice, three steps of 28
	/// days, at most 1,024 leaves a batch.
	fn default() -> RoundConfig {
		RoundConfig {
			radix: 4,
			notice: RelativeTime::from_seconds_ceil(36 * 3600).expect("36 hours"),
			lifetime: 28 * 86_400,
			steps: 3,
			max_batch_leaves: 1024,
			accumulator_exit_rate_ppm: None,
			holder_batches: 8,
			holder_window: 3 * 86_400,
			delegated_reclaim: false,
			no_sweep: false,
		}
	}
}

/// Why a round could not be built or followed.
#[derive(Debug, thiserror::Error)]
pub enum RoundError {
	#[error(transparent)]
	Store(#[from] StoreError),
	#[error("the wallet: {0}")]
	Wallet(#[from] WalletError),
	#[error("the chain: {0}")]
	Chain(String),
	#[error("no asset of the round, and none of the operator's fee assets, is accepted for fees by the node now: {0}")]
	NoFeeAsset(String),
	#[error("the round does not check out as a wallet would check it: {0}")]
	Check(String),
	#[error("the node would not accept the round: {0}")]
	Refused(String),
	#[error("the server has not followed the chain yet")]
	NotSynced,
	/// An issuer-operated asset's mint limiter allows no mint of what the
	/// round would pay now, and why.
	#[error("the round's mint waits: {0}")]
	MintWaits(String),
	#[error("the signer did not sign the round's mint: {0}")]
	Mint(String),
	#[error("{0}")]
	Internal(String),
}

/// The witness a mint limiter's spend carries, for sizing a round's fee
/// before the limiter's tool makes it: the program's witness, its pruned
/// program (1,339 bytes for a mint within a window, 1,296 for one opening a
/// window), its commitment root and its control block, a little over.
const MINT_WITNESS: [usize; 4] = [240, 1_400, 32, 65];

/// A round the runner built and handed to the nursery.
#[derive(Debug, Clone)]
pub struct Built {
	pub round_id: i64,
	pub tx: Transaction,
	/// Each batch: its asset, its output's index and its leaf count.
	pub batches: Vec<(AssetId, u32, usize)>,
	pub offboards: usize,
	pub participations: usize,
	pub connector_vout: u32,
	/// Each on-chain order the round fills: its outpoint, at input `k`, in
	/// input order.
	pub fills: Vec<OutPoint>,
	/// What the nursery heard from the node.
	pub broadcast: String,
}

/// A batch as the operator publishes it: its kind and everything
/// [`Batch::build`] takes, and where the round put it.
#[derive(Debug, Clone)]
pub struct PublishedTree {
	pub round_txid: Txid,
	pub batch_vout: u32,
	pub token_vout: u32,
	pub connector_vout: u32,
	/// A tree, or an accumulator batch (whose `params.radix` is 0).
	pub kind: BatchKind,
	pub params: TreeParams,
	pub leaves: Vec<LeafSpec>,
	/// The latest entry of the signer's record, its running hash and the
	/// signer's signature over them, when the round was built: a witness of
	/// the record every wallet reading the tree keeps.
	pub signer_head: Option<(u64, [u8; 32], Option<[u8; 64]>)>,
	/// Where the round stands.
	pub round_state: RoundState,
	/// Each leaf's preimage, in tree order, once its participation's
	/// preimage went out: it opens the leaf's entry, which pays the leaf's
	/// own script and nothing else, so it lets an owner whose record is gone
	/// take the leaf on the chain from the published tree alone.
	pub preimages: Vec<Option<[u8; 32]>>,
}

/// One leaf the round builds: the participation, the output, the spec.
struct Planned {
	participation: usize,
	output: u16,
	spec: LeafSpec,
}

/// One offboard the round pays.
struct PlannedOffboard {
	participation: usize,
	output: u16,
	policy: OffboardPolicy,
	margin: u64,
}

/// An on-chain order a fill round fills: the takes that ask for it (their
/// indices among the round's participations, one or several), the order's
/// outpoint, terms and what it holds, and the fill, of all of them together.
struct PlannedFill {
	participations: Vec<usize>,
	order: OutPoint,
	terms: FillOrder,
	locked: u64,
	plan: FillPlan,
}

/// The most orders one round fills.
pub const MAX_FILLS: usize = 16;

/// The most takes one round runs, of all its orders together.
pub const MAX_TAKES: usize = 64;

/// The value of the output a full fill puts at its `2k+1`, which the FILL
/// leaf reads only for its asset, an explicit one other than the order's:
/// one atom of the asset the order is paid in, to the operator, or, where
/// that asset pays the round's fee, a value well above the node's dust
/// threshold for such an output in its fee asset (399 atoms at the default
/// dust relay fee).
pub fn gap_value(asset: AssetId, fee_asset: AssetId) -> u64 {
	if asset == fee_asset { 1_000 } else { 1 }
}

/// A coin a round spends to keep it apart from a lost round whose
/// participations it runs again: an input of the lost round, or an output of
/// a transaction descending from one that took an input of it (`via`, the
/// transaction that took it).
#[derive(Debug, Clone)]
struct Tie {
	replaces: i64,
	coin: WalletCoin,
	via: Option<Txid>,
}

/// The coins of the operator's that can keep a re-run apart from a lost
/// round: those spendable now, and whether any is unspent but not yet.
struct TieCoins {
	now: Vec<(WalletCoin, Option<Txid>)>,
	later: bool,
}

/// Why a participation run again after `round` is not taken when no coin of
/// the operator's can keep its re-run apart from that round.
fn no_tie(round: &Txid) -> String {
	format!("no coin of the operator's can keep a re-run apart from round {}, which went out of the chain: no input of it is \
		unspent and the operator's, and no transaction that took one paid the operator. That round can still return with the parent \
		chain, so the participation is not run again; its coins are its owner's on the chain, and if the round returns the server \
		restores it, and the participation as it stood in it", round)
}

/// See the [module documentation](self).
pub struct Rounds {
	store: Store,
	finality: Arc<FinalityService>,
	params: Arc<Params>,
	wallet: Arc<Wallet>,
	nursery: Arc<Nursery>,
	/// The signer, which signs an issuer-operated asset's mint
	/// ([`crate::issuer`]).
	signer: SignerClient,
	config: RoundConfig,
	/// One round at a time.
	running: Mutex<()>,
	/// One spend at a time of a dropped round's own coin
	/// ([`Rounds::void_on_chain`]), so a round is voided by one transaction.
	voiding: Mutex<()>,
	/// One pass at a time over the rounds built and not yet broadcast, so a
	/// round one pass hands to the node is never dropped by another.
	going_out: Mutex<()>,
	/// Serializes [`Rounds::release_ready`] between [`Rounds::pass`] and the
	/// concurrent wake-driven release worker so they never run duplicate DB
	/// queries simultaneously. Never acquired by [`Rounds::run_rounds`].
	releasing: Mutex<()>,
	/// What [`Rounds::fundable_now`] last answered, and when.
	fundable_seen: Mutex<Option<(std::time::Instant, BTreeMap<AssetId, u64>)>>,
	/// What [`Rounds::in_flight_now`] last read, and when.
	in_flight_seen: Mutex<Option<(std::time::Instant, BTreeMap<[u8; 32], u64>)>>,
	/// Each participation's holder, once read ([`Rounds::holder_of`]).
	holders: Mutex<std::collections::HashMap<[u8; 32], Option<[u8; 32]>>>,
	/// The coins whose holders are at hand ([`ActiveCoins`]).
	pub active: Arc<ActiveCoins>,
	/// Rung when something a pass acts on has come in between the chain's
	/// events and the round interval ([`Rounds::wake`]).
	wake: tokio::sync::Notify,
	/// Rung beside [`Self::wake`] so the dedicated release worker runs
	/// [`Self::release_ready`] concurrently without waiting on or suspending
	/// [`Self::run_rounds`].
	release_wake: tokio::sync::Notify,
	/// Each participation released, for the watcher's unlock lane.
	releases: Arc<crate::watcher::Releases>,
	/// Rung when a round held for its forfeits that spends only the operator
	/// wallet's own coins ([`Store::round_wakes_fill`]) is handed to the node,
	/// or when any round becomes final (or a lost round is restored as final)
	/// with unsigned forfeits: the operator's half of those forfeits is signed
	/// only once its round meets its chain requirement
	/// ([`crate::forfeits::Forfeits::fill_unsigned`]), and every release of
	/// the round waits for it.
	fill_due: Arc<tokio::sync::Notify>,
	/// How long the latest passes over the rounds and builds took
	/// ([`Rounds::pass_seconds`]).
	pass_times: std::sync::Mutex<std::collections::VecDeque<Duration>>,
	/// The chain's median time when this server first read it, once it
	/// followed the chain at its start: the earliest a held round's forfeit
	/// window runs from ([`forfeit_window_from`]).
	serving_since: std::sync::OnceLock<u32>,
	/// The kill spends of dropped held rounds made lately ([`KillBudget`]).
	kills: std::sync::Mutex<KillBudget>,
	/// Explicit-finality steady epoch for which [`Self::pass`] has completed a
	/// full recheck of post-activation final rounds.
	checked_explicit_epoch: std::sync::atomic::AtomicU64,
	/// Lost rounds that require no `void_on_chain` work under the recorded
	/// `(finality_epoch, invalidation_gen)` (either non-held, already in the
	/// nursery, or proven to have an input spent by a final transaction at or
	/// below the steady floor). Always bypassed in SQL if a lost round appears
	/// in `tx_block`, and invalidated (incrementing `invalidation_gen`) on
	/// disconnect, anchor loss, or epoch change.
	dead_lost_rounds: std::sync::Mutex<(u64, u64, HashSet<i64>)>,
}

/// How many of the latest passes and builds [`Rounds::pass_seconds`] keeps.
const PASSES_KEPT: usize = 64;

/// [`Rounds::pass_seconds`] for the longest pass `longest` and the chain poll
/// `poll`, in whole seconds, between 1 and `u32::MAX`: their sum saturates,
/// so no duration set however far out (a poll interval of `Duration::MAX`,
/// say) panics.
fn pass_seconds(longest: Duration, poll: Duration) -> u32 {
	longest.saturating_add(poll).as_secs_f64().ceil().clamp(1.0, u32::MAX as f64) as u32
}

/// A batch a round builds: its asset, its leaves (each a participation's
/// index among the round's and an output's index in it), whether it is a
/// holder's own, and whether it is built as a tree whatever the batch kind
/// rule says: a holder's own batch, and the leaves of participations whose
/// wallets do not read the record of the accumulator batch the round would
/// build ([`Rounds::reads_accumulator`]).
#[derive(Debug, Clone)]
pub struct BatchPlan {
	pub asset: AssetId,
	pub leaves: Vec<(usize, usize)>,
	pub own: bool,
	pub tree: bool,
}

/// The batches of a round, in order: per asset in asset order, a batch of
/// its own for each holder named in `holders` (the largest by value first,
/// at most `own_max` across the round), then one for every other leaf of the
/// asset, a holder's leaves side by side so that a lowest node's owners tend
/// to move together. `leaves` lists each leaf wanted as (asset, holder or
/// none, value, participation index, output index), in the round's order.
pub fn plan_batches(leaves: &[(AssetId, Option<[u8; 32]>, u64, usize, usize)], own_max: usize) -> Vec<BatchPlan> {
	let mut by_holder: BTreeMap<[u8; 32], (u64, usize)> = BTreeMap::new();
	for (k, (_, h, v, _, _)) in leaves.iter().enumerate() {
		if let Some(h) = h {
			let e = by_holder.entry(*h).or_insert((0, k));
			e.0 = e.0.saturating_add(*v);
		}
	}
	// The holders that get a batch of their own: the most value first, then
	// the first seen.
	let mut ranked: Vec<([u8; 32], (u64, usize))> = by_holder.into_iter().collect();
	ranked.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(a.1 .1.cmp(&b.1 .1)));
	let own: BTreeSet<[u8; 32]> = ranked.iter().take(own_max).map(|(h, _)| *h).collect();
	let mut out = vec![];
	let assets: BTreeSet<AssetId> = leaves.iter().map(|l| l.0).collect();
	for asset in assets {
		let of_asset: Vec<&(AssetId, Option<[u8; 32]>, u64, usize, usize)> = leaves.iter().filter(|l| l.0 == asset).collect();
		let mut seen: Vec<[u8; 32]> = vec![];
		for l in &of_asset {
			if let Some(h) = l.1.filter(|h| own.contains(h)) {
				if !seen.contains(&h) {
					seen.push(h);
				}
			}
		}
		for h in &seen {
			out.push(BatchPlan { asset, own: true, tree: true,
				leaves: of_asset.iter().filter(|l| l.1 == Some(*h)).map(|l| (l.3, l.4)).collect() });
		}
		// The rest, a holder's leaves side by side in the order its first
		// leaf came.
		let rest: Vec<&&(AssetId, Option<[u8; 32]>, u64, usize, usize)> = of_asset.iter().filter(|l| !l.1.is_some_and(|h| own.contains(&h))).collect();
		let mut order: Vec<Option<[u8; 32]>> = vec![];
		for l in &rest {
			let key = l.1.or(Some(participation_key(l.3)));
			if !order.contains(&key) {
				order.push(key);
			}
		}
		let mut shared = vec![];
		for key in order {
			shared.extend(rest.iter().filter(|l| l.1.or(Some(participation_key(l.3))) == key).map(|l| (l.3, l.4)));
		}
		if !shared.is_empty() {
			out.push(BatchPlan { asset, leaves: shared, own: false, tree: false });
		}
	}
	out
}

/// A stand-in holder for the leaves of a participation whose holder is not
/// known, which keeps them side by side and apart from every other's.
fn participation_key(k: usize) -> [u8; 32] {
	let mut b = [0xffu8; 32];
	b[..8].copy_from_slice(&(k as u64).to_le_bytes());
	b
}

/// What a declined participation came to ([`Rounds::decline`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Declined {
	/// Its round, held for its forfeits, was dropped unbroadcast: the
	/// participation is void, its coins given back, the others run again.
	Dropped,
	/// Its round is out: the participation expired, its coins given back.
	Expired,
	/// Void or expired already.
	Already,
	/// Not declined, and why.
	Refused(String),
}

/// Why a participation its owners withdrew is void.
pub const WITHDRAWN: &str = "withdrawn by the owners of its coins before a round took it: its coins are theirs again, live";

/// How long [`Rounds::fundable_now`] serves what it last read.
pub const FUNDABLE_FOR: Duration = Duration::from_secs(10);

/// A step of the rounds ([`Rounds::run_rounds`], [`Rounds::pass`], one
/// round's building, the in-flight cap's reading) that takes longer than this
/// is logged at info, `rounds: slow …`, with what each of its parts took.
pub const SLOW_STEP: Duration = Duration::from_secs(2);

/// Times the parts of one step of the rounds, for its `slow` line
/// ([`SLOW_STEP`]).
pub struct Laps {
	area: &'static str,
	what: String,
	start: std::time::Instant,
	last: std::time::Instant,
	parts: Vec<(String, Duration)>,
}

impl Laps {
	pub fn start(what: impl Into<String>) -> Laps {
		Laps::start_in("rounds", what)
	}

	/// [`Laps::start`] for a step of another part of the server, whose lines
	/// start with `area` (`watcher: slow pass: …`).
	pub fn start_in(area: &'static str, what: impl Into<String>) -> Laps {
		let now = std::time::Instant::now();
		Laps { area, what: what.into(), start: now, last: now, parts: vec![] }
	}

	/// Ends the part `part`, which ran since the last part ended.
	pub fn lap(&mut self, part: impl Into<String>) {
		let now = std::time::Instant::now();
		self.parts.push((part.into(), now - self.last));
		self.last = now;
	}

	/// Ends the step: logged at info when it took longer than [`SLOW_STEP`],
	/// at debug otherwise (`rounds: took …`), each part that took a
	/// millisecond or more named. Returns how long it took.
	pub fn done(self) -> Duration {
		let took = self.start.elapsed();
		let parts = || -> String {
			self.parts.iter().filter(|(_, d)| d.as_millis() > 0).map(|(p, d)| format!("{} {} ms", p, d.as_millis()))
				.collect::<Vec<_>>().join(", ")
		};
		if took > SLOW_STEP {
			log::info!("{}: slow {}: {} ms ({})", self.area, self.what, took.as_millis(), parts());
		} else if log::log_enabled!(log::Level::Debug) {
			log::debug!("{}: took {}: {} ms ({})", self.area, self.what, took.as_millis(), parts());
		}
		took
	}
}

/// How the orders of a fill round not yet broadcast stand at the node, each
/// checked again ([`Rounds::orders_now`]).
enum OrdersNow {
	/// Every one rests, unspent and final, its maker unable to refund it
	/// within the margin.
	Rest,
	/// One is out of finality after a rollback: the round waits.
	Wait(String),
	/// These takes' orders can no longer be filled (spent by another
	/// transaction, or refundable too soon), and why.
	Taken(Vec<([u8; 32], String)>),
}

/// Outcome of checking whether a dropped held round still needs an on-chain
/// kill spend ([`Rounds::void_on_chain_checked`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VoidCheck {
	/// A new kill transaction was submitted to the nursery.
	Spent(Txid),
	/// An input of the round is already spent by a transaction final at or
	/// below the verified steady floor, so no further kill work is needed
	/// while that finality epoch stands.
	DeadFinal,
	/// A competing spend is not yet final under the steady floor, or the kill
	/// budget deferred the spend; re-check on a subsequent pass.
	Pending,
}

/// Read-only context for classifying held unbroadcast lost rounds in batch,
/// matching [`Rounds::void_on_chain_checked`].
struct HeldLostVoidClassifier<'a> {
	order_spenders: &'a HashMap<([u8; 32], u32), [u8; 32]>,
	wallet_spenders: &'a HashMap<([u8; 32], u32), [u8; 32]>,
	spender_statuses: &'a HashMap<Txid, crate::chain::Finality>,
	certification: Certification,
	steady_floor: Option<u64>,
}

impl HeldLostVoidClassifier<'_> {
	/// Pure read-only classification matching [`Rounds::void_on_chain_checked`]:
	/// returns `Some(VoidCheck::DeadFinal | VoidCheck::Pending)` when prefetched
	/// order/wallet spends already decide the round without needing a live kill
	/// transaction, or `None` when the caller must fall through to
	/// [`Rounds::void_on_chain_checked`].
	fn classify(&self, round_txid: [u8; 32], inputs: &[([u8; 32], u32)], orders: usize) -> Option<VoidCheck> {
		let is_covered_final = |fin: crate::chain::Finality| match fin {
			crate::chain::Finality::Final { height, .. } => {
				self.certification == Certification::NotOnThisChain
					|| self.steady_floor.is_some_and(|f| height <= f)
			},
			_ => false,
		};
		for raw in inputs.iter().take(orders) {
			if let Some(&by) = self.order_spenders.get(raw) {
				if by != round_txid {
					let fin = self.spender_statuses.get(&Txid::from_byte_array(by)).copied()?;
					if fin.is_final() {
						return Some(if is_covered_final(fin) { VoidCheck::DeadFinal } else { VoidCheck::Pending });
					}
				}
			}
		}
		let check_wallet_final = self.steady_floor.is_some() || self.certification == Certification::NotOnThisChain;
		let mut already_spent = false;
		for raw in inputs.iter().skip(orders) {
			if let Some(&by) = self.wallet_spenders.get(raw) {
				if by != round_txid {
					already_spent = true;
					if check_wallet_final {
						let fin = self.spender_statuses.get(&Txid::from_byte_array(by)).copied()?;
						if is_covered_final(fin) {
							return Some(VoidCheck::DeadFinal);
						}
					}
				}
			}
		}
		if already_spent {
			Some(VoidCheck::Pending)
		} else {
			None
		}
	}
}

/// The size of the operator's issuance of a round's connector asset, with
/// the connector's own value as its fee: what the connector output holds the
/// fee for.
pub fn issuance_vsize(operator: elements::secp256k1_zkp::XOnlyPublicKey, asset: AssetId) -> u64 {
	let c = ConnectorPolicy { operator };
	c.issuance(OutPoint::default(), (asset, 1_000_000), c.script_pubkey(), &[], &FeeSource::Reserve)
		.map(|ks| ks.finish(vec![vec![0; 64]]).tx.vsize() as u64)
		.unwrap_or(400)
}

impl Rounds {
	pub fn new(store: Store, finality: Arc<FinalityService>, params: Arc<Params>, wallet: Arc<Wallet>, nursery: Arc<Nursery>,
		signer: SignerClient, config: RoundConfig, active: Arc<ActiveCoins>) -> Arc<Rounds>
	{
		Arc::new(Rounds { store, finality, params, wallet, nursery, signer, config, running: Mutex::new(()), voiding: Mutex::new(()),
			going_out: Mutex::new(()), releasing: Mutex::new(()), fundable_seen: Mutex::new(None), in_flight_seen: Mutex::new(None),
			holders: Mutex::new(Default::default()), active, wake: tokio::sync::Notify::new(), release_wake: tokio::sync::Notify::new(),
			releases: crate::watcher::Releases::new(), fill_due: Arc::new(tokio::sync::Notify::new()),
			pass_times: std::sync::Mutex::new(Default::default()), serving_since: std::sync::OnceLock::new(),
			kills: std::sync::Mutex::new(KillBudget::default()),
			checked_explicit_epoch: std::sync::atomic::AtomicU64::new(0),
			dead_lost_rounds: std::sync::Mutex::new((0, 0, HashSet::new())) })
	}

	/// Rung when a round held for its forfeits that spends only the operator
	/// wallet's own coins goes to the node, and when any broadcast round
	/// becomes final (or a lost round is restored as final) with unsigned
	/// forfeits, so the forfeits' operator halves are filled in then
	/// ([`crate::forfeits::Forfeits::fill_unsigned`]), not at the next minute.
	pub fn fill_due(&self) -> Arc<tokio::sync::Notify> {
		self.fill_due.clone()
	}

	/// Where the participations released are told, for the watcher's unlock
	/// lane ([`crate::watcher::Watcher::spawn_unlocks`]): the rounds and the
	/// forfeits push each one they release.
	pub fn releases(&self) -> Arc<crate::watcher::Releases> {
		self.releases.clone()
	}

	/// Asks for a pass over the rounds now ([`Self::pass`]) rather than at
	/// the next chain event or round interval: a held round's last forfeit is
	/// in, or forfeits have received the operator's half and are ready to
	/// release. Also wakes the independent release worker so
	/// [`Self::release_ready`] runs concurrently without waiting behind
	/// [`Self::run_rounds`], while a follow-up full pass still runs once
	/// building finishes. One pass serves every wake that came while another ran.
	pub fn wake(&self) {
		self.release_wake.notify_one();
		self.wake.notify_one();
	}

	/// The finality service this operator follows the chain with.
	pub fn finality(&self) -> &Arc<FinalityService> {
		&self.finality
	}

	/// The rounds broadcast and not yet final, oldest first, each with where
	/// the finality service has it: what an operator reads to see whether
	/// finality keeps up.
	/// What the operator's wallet holds of each asset, final or not: every unspent coin in a
	/// block of the active chain. A round's change is held from the block it is in; `fundable`
	/// counts it only once it is final.
	pub async fn holdings(&self) -> Result<BTreeMap<AssetId, u64>, RoundError> {
		self.wallet.holdings().await.map_err(|e| match e {
			crate::wallet::WalletError::Store(s) => RoundError::Store(s),
			e => RoundError::Chain(e.to_string()),
		})
	}

	pub async fn waiting(&self) -> Result<Vec<(Txid, crate::chain::Finality)>, RoundError> {
		let mut out = vec![];
		for r in self.store.rounds_in(RoundState::Broadcast).await? {
			let txid = Txid::from_byte_array(r.txid);
			out.push((txid, self.finality.status(&txid).await.map_err(|e| match e {
				crate::chain::finality::FinalityError::Store(s) => RoundError::Store(s),
				e => RoundError::Chain(e.to_string()),
			})?));
		}
		Ok(out)
	}

	/// What a round can pay now of each asset the operator serves, as a
	/// round's own check counts it ([`Self::fundable`]): what the wallet can
	/// spend of the asset, or, for an issuer-operated asset, what its mint
	/// limiter allows (0 while it allows none). A round that would pay more
	/// of an asset waits until it can; what other participations already
	/// wait for is not taken off. Read again at most every [`FUNDABLE_FOR`].
	pub async fn fundable_now(&self) -> Result<BTreeMap<AssetId, u64>, RoundError> {
		let mut seen = self.fundable_seen.lock().await;
		if let Some((at, m)) = seen.as_ref() {
			if at.elapsed() < FUNDABLE_FOR {
				return Ok(m.clone());
			}
		}
		let mut mint_rooms = BTreeMap::new();
		let mut wallet_assets = Vec::new();
		for (asset, _) in self.params.assets.all() {
			match self.mint_room(asset).await? {
				Some(r) => { mint_rooms.insert(asset, r); },
				None => wallet_assets.push(asset),
			}
		}
		let balance = self.wallet.balance_of(&wallet_assets).await?;
		let mut out = BTreeMap::new();
		for (asset, _) in self.params.assets.all() {
			let v = match mint_rooms.get(&asset) {
				Some(Ok(m)) => m.room,
				Some(Err(_)) => 0,
				None => balance.get(&asset).copied().unwrap_or(0),
			};
			out.insert(asset, v);
		}
		*seen = Some((std::time::Instant::now(), out.clone()));
		Ok(out)
	}

	/// What is in flight of each asset ([`Store::in_flight`]), read again at
	/// most every [`FUNDABLE_FOR`]: `info` publishes it, and on a long history
	/// the statement takes a second or more, too long to run for every reader.
	pub async fn in_flight_now(&self) -> Result<BTreeMap<[u8; 32], u64>, RoundError> {
		let mut seen = self.in_flight_seen.lock().await;
		if let Some((at, m)) = seen.as_ref() {
			if at.elapsed() < FUNDABLE_FOR {
				return Ok(m.clone());
			}
		}
		let m = self.store.in_flight().await?;
		*seen = Some((std::time::Instant::now(), m.clone()));
		Ok(m)
	}

	/// What the operator minted and burned of the issuer-operated `asset`,
	/// and what is live in its batches ([`crate::issuer::supply`]); `None`
	/// for an asset not served issuer-operated.
	pub async fn issuer_supply(&self, asset: AssetId) -> Result<Option<crate::api::IssuerSupply>, RoundError> {
		let Some(i) = self.params.assets.get(&asset).and_then(|a| a.issuer) else { return Ok(None) };
		crate::issuer::supply(&self.store, &self.finality, asset, &i).await.map(Some).map_err(|e| RoundError::Chain(e.to_string()))
	}

	/// Where `asset`'s mint limiter stands, and what it allows a round to
	/// mint now, when the asset is served issuer-operated: `None` for an
	/// asset the operator funds from its own coins; `Some(Err(why))` when it
	/// allows no mint now.
	async fn mint_room(&self, asset: AssetId) -> Result<Option<Result<crate::issuer::MintRoom, String>>, RoundError> {
		let Some(issuer) = self.params.assets.get(&asset).and_then(|a| a.issuer) else { return Ok(None) };
		let at = crate::issuer::limiter_now(&self.store, &self.finality, asset, &issuer).await
			.map_err(|e| RoundError::Chain(e.to_string()))?;
		Ok(Some(crate::issuer::MintRoom::of(&at, &issuer.limiter)))
	}

	pub fn config(&self) -> &RoundConfig {
		&self.config
	}

	/// The holder of participation `row` when it moves its coins soon after
	/// it gets them: a coin it gives up rests on a batch made within
	/// [`RoundConfig::holder_window`] of now. The holder is the mailbox key
	/// its new leaves are bound to (a wallet binds every leaf it asks for to
	/// one key), else the participation itself. `None` for any other: its
	/// leaves go to the asset's shared batch. Read once a participation.
	async fn holder_of(&self, row: &ParticipationRow, now: MedianTime) -> Result<Option<[u8; 32]>, RoundError> {
		if self.config.holder_batches == 0 {
			return Ok(None);
		}
		if let Some(h) = self.holders.lock().await.get(&row.id) {
			return Ok(*h);
		}
		// A coin whose first expiry lies this late came from a batch made
		// within the window.
		let soon = (now.to_consensus_u32() + self.config.lifetime).saturating_sub(self.config.holder_window);
		let mut young = false;
		for i in &row.inputs {
			let Some(l) = self.store.leaf(&i.leaf_id).await? else { continue };
			let Ok(record) = CoinRecord::from_bytes(&l.record) else { continue };
			if crate::cosign::first_expiry(&record).is_some_and(|e| e >= soon) {
				young = true;
				break;
			}
		}
		let mut holder = None;
		if young {
			holder = Some(row.id);
			for o in &row.outputs {
				if let WantedKind::Leaf { owner_key, .. } = &o.kind {
					if let Some(m) = self.store.mailbox_of(owner_key).await? {
						holder = Some(m);
						break;
					}
				}
			}
		}
		let mut seen = self.holders.lock().await;
		if seen.len() > 100_000 {
			seen.clear();
		}
		seen.insert(row.id, holder);
		Ok(holder)
	}

	/// The batches a round of `rows` builds ([`plan_batches`]): no batch of
	/// its own in an asset the operator mints, whose batches are burn-only,
	/// and no more than the wallet's coins can issue tokens for besides the
	/// shared batches.
	async fn batches_of(&self, rows: &[&ParticipationRow], now: MedianTime, reserved: usize) -> Result<Vec<BatchPlan>, RoundError> {
		let mut leaves = vec![];
		for (k, row) in rows.iter().enumerate() {
			let mut holder = None;
			for (j, o) in row.outputs.iter().enumerate() {
				if let WantedKind::Leaf { .. } = &o.kind {
					let asset = AssetId::from_byte_array(o.asset);
					if holder.is_none() && self.params.assets.get(&asset).is_some_and(|a| a.issuer.is_none()) {
						holder = Some(self.holder_of(row, now).await?);
					}
					leaves.push((asset, holder.flatten(), o.value, k, j));
				}
			}
		}
		let assets: BTreeSet<AssetId> = leaves.iter().map(|l| l.0).collect();
		// A batch without a sweep issues no token, so no coin bounds them.
		let room = if self.config.no_sweep {
			self.config.holder_batches
		} else {
			let cap = self.config.holder_batches.saturating_add(assets.len()).saturating_add(reserved);
			self.config.holder_batches.min(self.wallet.issuing_coins_up_to(None, cap).await?.saturating_sub(assets.len() + reserved))
		};
		let out = split_planned_batches(
			plan_batches(&leaves, room),
			rows,
			self.config.no_sweep,
			|asset| self.may_accumulate(asset),
			|asset| self.params.supervised(asset).is_some(),
			|k| self.reads_accumulator(rows[k]),
		);
		Ok(out)
	}

	/// Whether a shared batch of `asset` may be built as an accumulator
	/// batch: only when the operator sets
	/// [`RoundConfig::accumulator_exit_rate_ppm`], and never for an asset
	/// with an issuer, whose batches are trees ([`BatchKind::choose`]).
	pub fn may_accumulate(&self, asset: &AssetId) -> bool {
		self.config.accumulator_exit_rate_ppm.is_some() && !self.params.assets.get(asset).is_some_and(|a| a.issuer.is_some())
	}

	/// Whether the wallet of `row` reads the record of a leaf of the
	/// accumulator batches this operator builds: `accumulator-4` without a
	/// sweep, `accumulator-1` with one, by the formats it named
	/// ([`arca_covenant::reads_format`]). A participation that named none
	/// reads `accumulator-1` alone.
	pub fn reads_accumulator(&self, row: &ParticipationRow) -> bool {
		arca_covenant::reads_format(&row.record_formats, BatchKind::Accumulator.record_format(self.config.no_sweep))
	}

	/// A batch's kind: a tree when its plan says so (`tree`): a holder's own
	/// batch, so that its holder's next refresh takes the whole of it back by
	/// one reclaim, and the leaves of wallets that do not read an accumulator
	/// record; every other batch is what [`Self::kind_of`] chooses. A batch
	/// without a sweep may be an accumulator batch (`arca/accumulator-2`):
	/// the watcher releases each slot its owner released, and collects the
	/// rest at the service horizon.
	fn kind_for(&self, tree: bool, asset: &AssetId, specs: &[LeafSpec]) -> BatchKind {
		if tree { BatchKind::Tree } else { self.kind_of(asset, specs) }
	}

	/// A batch's schedule: [`ClockSchedule::never`] without a sweep, else the
	/// clock of `token` at `expiries`.
	fn schedule_for(&self, token: Option<AssetId>, expiries: &[MedianTime]) -> Result<ClockSchedule, String> {
		match (self.config.no_sweep, token) {
			(true, _) => Ok(ClockSchedule::never(self.params.operator)),
			(false, Some(t)) => ClockSchedule::new(t, self.params.operator, self.config.notice, expiries.to_vec()).map_err(|e| e.to_string()),
			(false, None) => Err("a batch with a sweep needs a token".into()),
		}
	}

	/// The kind of batch the runner builds `specs` of `asset` as: an
	/// accumulator batch when the operator expects few enough of them to
	/// leave on their own ([`BatchKind::choose`], with the larger exit of a
	/// batch without a sweep when it builds those); a tree for an
	/// issuer-operated asset, whose batches the mint's signer rebuilds as
	/// trees.
	fn kind_of(&self, asset: &AssetId, specs: &[LeafSpec]) -> BatchKind {
		let issuer = self.params.assets.get(asset).is_some_and(|a| a.issuer.is_some());
		BatchKind::choose(specs, self.config.radix, self.config.accumulator_exit_rate_ppm, issuer, self.config.no_sweep)
	}

	/// The chain's median time at the tip the server has followed. The first
	/// read is when this server started serving ([`Self::serving_since`]):
	/// the server follows the chain to its tip before its first pass over the
	/// rounds, and every round it builds reads it first.
	async fn now(&self) -> Result<MedianTime, RoundError> {
		let tip = self.store.tip_block().await?.ok_or(RoundError::NotSynced)?;
		let now = MedianTime::from_consensus(tip.median_time as u32).map_err(|e| RoundError::Internal(e.to_string()))?;
		self.serving_since.get_or_init(|| now.to_consensus_u32());
		Ok(now)
	}

	/// The chain's median time when this server started serving: the first
	/// [`Self::now`] it read, or `now` when it has read none.
	fn serving_since(&self, now: u32) -> u32 {
		*self.serving_since.get_or_init(|| now)
	}

	async fn floor(&self, asset: AssetId) -> Result<Option<u64>, RoundError> {
		fees::floor_per_kvb(&self.finality, asset).await.map_err(|e| RoundError::Chain(e.to_string()))
	}

	/// Whether every coin `p` gives up still passes the check it passed when
	/// it was accepted, under the round's horizon. A participation with a
	/// coin past that horizon can never run: it is voided, its coins given
	/// back. So is one that wants a leaf, or gives up a coin, outside the
	/// exit-delay bounds the operator takes now (they changed at a restart
	/// since it was accepted): no round of this operator makes that leaf or
	/// takes that coin.
	async fn still_good(&self, p: &ParticipationRow, now: MedianTime) -> Result<bool, RoundError> {
		// A coin of a supervised asset whose holder was frozen since the
		// participation was taken: nothing has moved, as no forfeit was
		// taken, and none is (`crate::supervision`). Its coins are given back.
		let given: Vec<LeafId> = p.inputs.iter().map(|i| LeafId(i.leaf_id)).collect();
		match crate::supervision::gate(&self.store, &self.finality, &self.params, &given).await {
			Ok(()) => {},
			Err(e @ (crate::supervision::SupervisionError::Frozen { .. } | crate::supervision::SupervisionError::NotLanding { .. })) => {
				let why = e.to_string();
				let voided = self.store.void_participation(&p.id, &why).await?;
				log::warn!("participation {} is voided (voided: {}): {}", crate::signer::hex(&p.id), voided, why);
				return Ok(false);
			},
			Err(crate::supervision::SupervisionError::Store(e)) => return Err(e.into()),
			Err(e) => {
				log::warn!("participation {} waits: {}", crate::signer::hex(&p.id), e);
				self.store.set_waiting(&p.id, Some(&format!("the freeze of its coins could not be read: {}", e))).await?;
				return Ok(false);
			},
		}
		if p.inputs.is_empty() {
			// A repayment participation has no input coins: re-check the swept
			// coin it repays against supervision freezes before including it in
			// a round, so a freeze after `owed_claim` cannot be bypassed.
			if let Some(owed) = self.store.owed_repaid_by(&p.id).await? {
				match crate::supervision::gate(&self.store, &self.finality, &self.params, &[LeafId(owed.leaf_id)]).await {
					Ok(()) => {},
					Err(e @ (crate::supervision::SupervisionError::Frozen { .. }
						| crate::supervision::SupervisionError::FrozenProgram { .. }
						| crate::supervision::SupervisionError::NotLanding { .. })) =>
					{
						let why = e.to_string();
						let voided = self.store.void_participation(&p.id, &why).await?;
						log::warn!("participation {} is voided (voided: {}): {}", crate::signer::hex(&p.id), voided, why);
						return Ok(false);
					},
					Err(crate::supervision::SupervisionError::Store(e)) => return Err(e.into()),
					Err(e) => {
						log::warn!("participation {} waits: {}", crate::signer::hex(&p.id), e);
						self.store.set_waiting(&p.id, Some(&format!("the freeze of its owed coin could not be read: {}", e))).await?;
						return Ok(false);
					},
				}
			}
			for o in &p.outputs {
				let asset = AssetId::from_byte_array(o.asset);
				if let WantedKind::Leaf { landing: Some(l), .. } = &o.kind {
					match crate::supervision::check_program(&self.store, &self.finality, &self.params, asset, &l.program).await {
						Ok(()) => {},
						Err(e @ (crate::supervision::SupervisionError::Frozen { .. }
							| crate::supervision::SupervisionError::FrozenProgram { .. }
							| crate::supervision::SupervisionError::NotLanding { .. })) =>
						{
							let why = e.to_string();
							let voided = self.store.void_participation(&p.id, &why).await?;
							log::warn!("participation {} is voided (voided: {}): {}", crate::signer::hex(&p.id), voided, why);
							return Ok(false);
						},
						Err(crate::supervision::SupervisionError::Store(e)) => return Err(e.into()),
						Err(e) => {
							log::warn!("participation {} waits: {}", crate::signer::hex(&p.id), e);
							self.store.set_waiting(&p.id, Some(&format!("the freeze of its landing could not be read: {}", e))).await?;
							return Ok(false);
						},
					}
				}
			}
		}
		if p.attempt > 0 {
			if let Some(why) = self.barred(p).await? {
				let voided = self.store.void_participation(&p.id, &why).await?;
				log::warn!("participation {} is never taken again (voided: {}): {}", crate::signer::hex(&p.id), voided, why);
				return Ok(false);
			}
		}
		let (min, max) = (self.params.min_exit_delay.units(), self.params.max_exit_delay.units());
		for o in &p.outputs {
			if let WantedKind::Leaf { exit_delay_units, .. } = &o.kind {
				if !(min..=max).contains(exit_delay_units) {
					let why = format!("it wants a leaf with an exit delay of {} units, and the operator takes {} to {} now",
						exit_delay_units, min, max);
					let voided = self.store.void_participation(&p.id, &why).await?;
					log::warn!("participation {} can never run: {} (voided: {})", crate::signer::hex(&p.id), why, voided);
					return Ok(false);
				}
			}
		}
		// A step of an offline-refresh plan gives up a coin whose holder is
		// away, a leaf a step made among them, whose record waits for that
		// holder's authorisations: it is taken while it is given up to the
		// step and nothing of it is on the chain, late as well, its batch
		// held unreleased meanwhile (`plans::holds_batch`).
		if self.store.plan_step_of(&p.id).await?.is_some() {
			if let Some(why) = crate::plans::step_coin_waits(&self.store, p).await? {
				log::warn!("participation {} (a plan's step) waits: {}", crate::signer::hex(&p.id), why);
				self.store.set_waiting(&p.id, Some(&why)).await?;
				return Ok(false);
			}
			return Ok(true);
		}
		let policy = self.params.round_policy(now);
		for i in &p.inputs {
			match coins::check(&self.store, &policy, &LeafId(i.leaf_id), &p.id, coins::BoardDates::Within(Params::PARTICIPATION_HORIZON)).await {
				Ok(_) => {},
				Err(coins::CoinError::Store(e)) => return Err(e.into()),
				Err(coins::CoinError::InvalidCoin {
					error: arca_covenant::TransferError::Record(arca_covenant::RecordError::ExpiryTooSoon { .. }), ..
				}) | Err(coins::CoinError::PastBoardDate { .. }) => {
					let why = format!("coin {} is past its exit deadline, the last time a round takes it", LeafId(i.leaf_id));
					let voided = self.store.void_participation(&p.id, &why).await?;
					log::warn!("participation {} can never run: {} (voided: {})", crate::signer::hex(&p.id), why, voided);
					return Ok(false);
				},
				Err(coins::CoinError::InvalidCoin {
					error: e @ (arca_covenant::TransferError::Record(arca_covenant::RecordError::ExitDelay { .. })
						| arca_covenant::TransferError::LineageExitDelay { .. }), ..
				}) => {
					let why = format!("coin {} lies outside the exit-delay bounds the operator takes now ({})", LeafId(i.leaf_id), e);
					let voided = self.store.void_participation(&p.id, &why).await?;
					log::warn!("participation {} can never run: {} (voided: {})", crate::signer::hex(&p.id), why, voided);
					return Ok(false);
				},
				Err(coins::CoinError::OnChain { leaf, what }) => {
					if self.store.channel_latest_signed(&leaf.0).await?.is_some() {
						let why = format!("channel coin {} is on the chain ({})", leaf, what);
						let voided = self.store.void_participation(&p.id, &why).await?;
						log::warn!("participation {} cannot run: {} (voided: {})", crate::signer::hex(&p.id), why, voided);
						return Ok(false);
					}
					let msg = format!("coin {} is on the chain ({})", leaf, what);
					log::warn!("participation {} waits: {}", crate::signer::hex(&p.id), msg);
					self.store.set_waiting(&p.id, Some(&format!("coin {} does not pass the check a round makes now: {}", leaf, msg)))
						.await?;
					return Ok(false);
				},
				Err(e) => {
					log::warn!("participation {} waits: {}", crate::signer::hex(&p.id), e);
					self.store.set_waiting(&p.id, Some(&format!("coin {} does not pass the check a round makes now: {}", LeafId(i.leaf_id), e)))
						.await?;
					return Ok(false);
				},
			}
		}
		Ok(true)
	}

	/// The one asset `row` carries: that of every coin it gives up, every
	/// output it wants and every fee it pays. `None` for a participation that
	/// carries several, which only a server from before a round carried one
	/// asset took.
	pub fn asset_of(row: &ParticipationRow) -> Option<AssetId> {
		let mut all = row.inputs.iter().map(|i| i.asset).chain(row.outputs.iter().map(|o| o.asset)).chain(row.fees.iter().map(|f| f.0));
		let first = all.next()?;
		all.all(|a| a == first).then(|| AssetId::from_byte_array(first))
	}

	/// The assets with a pending participation, in the order the operator
	/// serves them. A pending participation that carries several assets
	/// (taken by a server from before a round carried one asset) can never
	/// run and is voided, its coins given back; one in an asset the operator
	/// no longer serves waits, saying why.
	async fn assets_waiting(&self) -> Result<Vec<AssetId>, RoundError> {
		let served = self.params.assets.ids();
		let mut waiting: BTreeSet<AssetId> = BTreeSet::new();
		for id in self.store.participations_in(ParticipationState::Pending).await? {
			let row = match self.store.participation(&id).await? {
				Some(r) => r,
				None => continue,
			};
			// A take carries two assets by its nature, and runs in a round
			// of its own.
			if row.fill.is_some() {
				continue;
			}
			match Self::asset_of(&row) {
				Some(a) if served.contains(&a) => {
					waiting.insert(a);
				},
				Some(a) => {
					let why = format!("asset {} is not served by this operator now; it runs once it is", a);
					if row.waiting.as_deref() != Some(why.as_str()) {
						log::warn!("participation {} waits: {}", crate::signer::hex(&row.id), why);
						self.store.set_waiting(&row.id, Some(&why)).await?;
					}
				},
				None => {
					let why = "it carries several assets, and a round carries one: its coins are given back, to be refreshed one asset \
						at a time";
					let voided = self.store.void_participation(&row.id, why).await?;
					log::warn!("participation {} can never run: {} (voided: {})", crate::signer::hex(&row.id), why, voided);
				},
			}
		}
		Ok(served.into_iter().filter(|a| waiting.contains(a)).collect())
	}

	/// Builds a round for each asset whose participations wait, each its
	/// own: see the [module documentation](self). One asset's round that
	/// cannot be built (its pool short, no fee asset accepted, the node
	/// refusing it) holds back no other's; its error is logged and returned
	/// beside the rounds built.
	pub async fn run_rounds(&self) -> Result<(Vec<Built>, Vec<(AssetId, RoundError)>), RoundError> {
		let started = std::time::Instant::now();
		let r = self.run_rounds_reading_once().await;
		self.took(started.elapsed());
		r
	}

	fn took(&self, d: Duration) {
		let mut t = self.pass_times.lock().unwrap_or_else(|e| e.into_inner());
		t.push_back(d);
		while t.len() > PASSES_KEPT {
			t.pop_front();
		}
	}

	/// The most seconds one pass over the rounds or one build of them takes,
	/// as the operator measures its latest ones, and a chain poll: how long a
	/// release that comes due may wait on a pass under way and the poll that
	/// starts the next (`info.fills.round_pass_seconds`). At least 1.
	pub fn pass_seconds(&self) -> u32 {
		let longest = self.pass_times.lock().unwrap_or_else(|e| e.into_inner()).iter().copied().max().unwrap_or_default();
		pass_seconds(longest, self.finality.config().poll_interval)
	}

	/// [`Self::run_rounds`], untimed. Its rounds share one read of what is in
	/// flight ([`InFlightPassCache`]), read again only for the assets of a
	/// round recorded since.
	async fn run_rounds_reading_once(&self) -> Result<(Vec<Built>, Vec<(AssetId, RoundError)>), RoundError> {
		let mut built = vec![];
		let mut failed = vec![];
		let mut laps = Laps::start("run_rounds");
		self.store.keep_open(&[crate::store::open::Pass::Flight]).await?;
		laps.lap("open items");
		let mut cap_cache = InFlightPassCache::new();
		self.plans_due().await?;
		laps.lap("plans");
		let assets = self.assets_waiting().await?;
		laps.lap("assets waiting");
		let takes = self.takes_waiting().await?;
		laps.lap("takes waiting");
		// Rounds of their own built for an asset on this build, and the
		// assets whose rounds of their own stop here.
		let mut alone_built: BTreeMap<AssetId, usize> = BTreeMap::new();
		let mut alone_stopped: BTreeSet<(bool, AssetId)> = BTreeSet::new();
		for (kind, asset) in pass_order(&assets, &takes) {
			let short = asset.to_string()[..8].to_string();
			let alone = match kind {
				PassRound::Alone(a) | PassRound::AloneFill(a) => Some(a),
				PassRound::Free | PassRound::Shared | PassRound::Fill => None,
			};
			let fill = matches!(kind, PassRound::Fill | PassRound::AloneFill(_));
			if alone.is_some() && alone_stopped.contains(&(fill, asset)) {
				continue;
			}
			for _ in 0..alone.map_or(1, |a| a.most_per_pass()) {
				if alone.is_some() {
					let n = alone_built.get(&asset).copied().unwrap_or(0);
					if n > 0 && !alone_room(n, &self.pool_coins_for(asset).await?) {
						log::info!("rounds: no further round of its own of asset {} on this build: the pool keeps its last coin for the \
							rounds that share", asset);
						alone_stopped.insert((fill, asset));
						break;
					}
				}
				let run = match kind {
					PassRound::Free => self.run_free_round_of_with(asset, Some(&mut cap_cache)).await,
					PassRound::Shared => self.run_round_of_with(asset, Some(&mut cap_cache)).await,
					PassRound::Fill => self.fill_round_of(asset, None, Some(&mut cap_cache)).await,
					PassRound::Alone(a) => self.run_solo_round_of_with(asset, a, Some(&mut cap_cache)).await,
					PassRound::AloneFill(a) => self.fill_round_of(asset, Some(a), Some(&mut cap_cache)).await,
				};
				laps.lap(format!("{} {}", kind.word(), short));
				match run {
					Ok(Some(b)) => {
						built.push(b);
						if alone.is_some() {
							*alone_built.entry(asset).or_insert(0) += 1;
						}
					},
					Ok(None) => break,
					Err(e) => {
						log::warn!("rounds: the {} round of asset {}: {}", kind.word(), asset, e);
						failed.push((asset, e));
						if alone.is_some() {
							alone_stopped.insert((fill, asset));
						}
						break;
					},
				}
			}
		}
		laps.done();
		Ok((built, failed))
	}

	/// How many coins the pool can spend now of each asset a round of
	/// `asset` pays from ([`alone_room`]): the asset itself, unless the round
	/// mints it, and the fee asset the round would pay in (the asset itself
	/// when it is a fee asset, else the first fee asset), where that is
	/// another.
	async fn pool_coins_for(&self, asset: AssetId) -> Result<Vec<usize>, RoundError> {
		let minted = self.params.assets.get(&asset).and_then(|a| a.issuer).is_some();
		let fee_assets: Vec<AssetId> = self.params.fee_assets().into_iter().filter(|a| !(minted && *a == asset)).collect();
		let fee_asset = fee_assets.iter().find(|a| **a == asset).or_else(|| fee_assets.first()).copied();
		let mut counts = vec![];
		if !minted {
			counts.push(self.wallet.spendable_count(asset).await?);
		}
		if let Some(f) = fee_asset.filter(|f| minted || *f != asset) {
			counts.push(self.wallet.spendable_count(f).await?);
		}
		Ok(counts)
	}

	/// The assets with a pending take, by the asset of the leaf it wants (the
	/// asset its order sells), in the order the operator serves them. A take
	/// of an asset the operator no longer serves waits, saying why.
	async fn takes_waiting(&self) -> Result<Vec<AssetId>, RoundError> {
		let served = self.params.assets.ids();
		let mut waiting: BTreeSet<AssetId> = BTreeSet::new();
		for id in self.store.participations_in(ParticipationState::Pending).await? {
			let Some(row) = self.store.participation(&id).await? else { continue };
			if row.fill.is_none() {
				continue;
			}
			let Some(a) = row.outputs.first().map(|o| AssetId::from_byte_array(o.asset)) else { continue };
			if served.contains(&a) {
				waiting.insert(a);
			} else {
				let why = format!("asset {} is not served by this operator now; the take runs once it is", a);
				if row.waiting.as_deref() != Some(why.as_str()) {
					self.store.set_waiting(&row.id, Some(&why)).await?;
				}
			}
		}
		Ok(served.into_iter().filter(|a| waiting.contains(a)).collect())
	}

	/// Why the take `row`'s order cannot be filled by a round now, if it
	/// cannot: `Some((true, why))` when it never can (the order spent, its
	/// refund too near), and the take is voided; `Some((false, why))` when
	/// it waits (the order's transaction out of finality after a rollback).
	async fn order_unfit(&self, row: &ParticipationRow) -> Result<Option<(bool, String)>, RoundError> {
		let Some(f) = &row.fill else { return Ok(None) };
		let terms = f.order().map_err(RoundError::Store)?;
		let op = f.outpoint();
		match order_on_chain(&self.finality, &op, &terms, f.locked).await {
			Ok(()) => {},
			Err(ParticipationError::OrderSpent(m)) => return Ok(Some((true, format!("{}; a round fills an order only while it rests \
				unspent, so the take is void", m)))),
			Err(ParticipationError::OrderNotFinal(m)) => return Ok(Some((false, m))),
			Err(ParticipationError::Order(m)) => return Ok(Some((true, m))),
			Err(e) => return Err(RoundError::Chain(e.to_string())),
		}
		let tip = self.store.tip_block().await?.ok_or(RoundError::NotSynced)?;
		if let Some(why) = refund_too_soon(&terms, &self.params, tip.height, tip.median_time as u32) {
			return Ok(Some((true, format!("order {}: {}; the take is void", outpoint_text(&op), why))));
		}
		Ok(None)
	}

	/// Builds the next fill round of `asset`: a round of its own that fills
	/// the on-chain orders pending takes ask for, every one selling `asset`,
	/// and pays each take its leaf in a batch of `asset` (see the [module
	/// documentation](self)). Each take's order is checked again first: one
	/// spent by another transaction, or whose maker can refund it too soon,
	/// is voided, saying why, and the round is built without it; so is one
	/// the node finds spent when the round is put to it. Returns `None` when
	/// nothing of it waits.
	pub async fn run_fill_round_of(&self, asset: AssetId) -> Result<Option<Built>, RoundError> {
		self.fill_round_of(asset, None, None).await
	}

	/// Builds a fill round of `asset` for the first take that runs only
	/// alone, isolated or giving up a struck coin whose wait is over
	/// ([`Rounds::run_solo_round_of`]).
	pub async fn run_solo_fill_round_of(&self, asset: AssetId) -> Result<Option<Built>, RoundError> {
		self.fill_round_of(asset, Some(Alone::Any), None).await
	}

	/// A fill round of `asset`: of the takes that share a round, or, with
	/// `alone`, a round of its own for the first take of those that run only
	/// alone ([`Alone`]).
	async fn fill_round_of(&self, asset: AssetId, alone: Option<Alone>, mut cache: Option<&mut InFlightPassCache>)
		-> Result<Option<Built>, RoundError>
	{
		let _one = self.running.lock().await;
		let now = self.now().await?;
		if !self.params.assets.contains(&asset) {
			return Ok(None);
		}
		let picks = self.picks(now, |row| row.fill.is_some()
			&& row.outputs.first().map(|o| AssetId::from_byte_array(o.asset)) == Some(asset)).await?;
		if let Some(alone) = alone {
			for id in alone.of(&picks) {
				if let Some(b) = self.fill_round_from(asset, now, &[id], cache.as_deref_mut()).await? {
					return Ok(Some(b));
				}
			}
			return Ok(None);
		}
		for ids in picks.shared_passes() {
			if let Some(b) = self.fill_round_from(asset, now, &ids, cache.as_deref_mut()).await? {
				return Ok(Some(b));
			}
		}
		Ok(None)
	}

	/// Builds a fill round of `asset` from the pending takes `ids`.
	async fn fill_round_from(&self, asset: AssetId, now: MedianTime, ids: &[[u8; 32]], mut cache: Option<&mut InFlightPassCache>)
		-> Result<Option<Built>, RoundError>
	{
		let mut chosen: Vec<ParticipationRow> = vec![];
		for id in ids {
			let Some(row) = self.store.participation(id).await? else { continue };
			if row.state != ParticipationState::Pending || row.fill.is_none()
				|| row.outputs.first().map(|o| AssetId::from_byte_array(o.asset)) != Some(asset)
			{
				continue;
			}
			if row.not_before.is_some_and(|t| t > now.to_consensus_u32()) {
				continue;
			}
			if chosen.len() >= MAX_TAKES.min(self.config.max_batch_leaves) {
				continue;
			}
			// A new order needs an input of its own; a take of an order the
			// round fills already shares that order's.
			let orders: BTreeSet<OutPoint> = chosen.iter().filter_map(|c| c.fill.as_ref().map(|f| f.outpoint())).collect();
			if row.fill.as_ref().is_some_and(|f| !orders.contains(&f.outpoint())) && orders.len() >= MAX_FILLS {
				continue;
			}
			// Each buyer's own fill is at least the order's minimum lot: the
			// FILL leaf judges the round's fill of an order, every take of it
			// together, so a share below the lot is the round's to refuse.
			if let Some(why) = Self::below_min_lot(&row)? {
				let voided = self.store.void_participation(&row.id, &why).await?;
				log::warn!("take {} cannot run (voided: {}): {}", crate::signer::hex(&row.id), voided, why);
				continue;
			}
			// Takes of one order that run together all share it, and fill
			// no more of it than its FILL leaf takes; one that does not fit
			// beside those chosen before it waits for a later round.
			if let Some(why) = Self::does_not_fit(&chosen, &row)? {
				if row.waiting.as_deref() != Some(why.as_str()) {
					self.store.set_waiting(&row.id, Some(&why)).await?;
				}
				log::warn!("take {} waits: {}", crate::signer::hex(&row.id), why);
				continue;
			}
			if !self.still_good(&row, now).await? {
				continue;
			}
			let mut taken = false;
			for o in &row.outputs {
				if let WantedKind::Leaf { owner_key, .. } = &o.kind {
					taken |= self.store.key_owns_leaf(owner_key).await?;
				}
			}
			if taken {
				let why = self.paid_on(&row.id).await?.unwrap_or_else(|| "a key it wants a leaf under owns a leaf already".into());
				let voided = self.store.void_participation(&row.id, &why).await?;
				log::warn!("take {} cannot run: a key it wants owns a leaf (voided: {})", crate::signer::hex(&row.id), voided);
				continue;
			}
			match self.order_unfit(&row).await? {
				None => chosen.push(row),
				Some((true, why)) => {
					let voided = self.store.void_participation(&row.id, &why).await?;
					log::warn!("take {} drops out of the fill round (voided: {}): {}", crate::signer::hex(&row.id), voided, why);
				},
				Some((false, why)) => {
					log::warn!("take {} waits: {}", crate::signer::hex(&row.id), why);
					self.store.set_waiting(&row.id, Some(&why)).await?;
				},
			}
		}
		let (chosen, sets) = self.within_cap(chosen, now, cache.as_deref_mut()).await?;
		let chosen = self.fundable_fills(chosen, now).await?;
		let chosen = self.whole_sets(chosen, &sets).await?;
		let (mut chosen, mut ties) = self.tie_reruns(chosen).await?;
		// A re-run cut there may leave a set short: the rest of it waits, and
		// the ties are made again for what is left.
		loop {
			let kept = self.whole_sets(chosen.clone(), &sets).await?;
			if kept.len() == chosen.len() {
				break;
			}
			(chosen, ties) = self.tie_reruns(kept).await?;
		}
		loop {
			if chosen.is_empty() {
				return Ok(None);
			}
			let fills = Self::plan_fills(&chosen)?;
			match self.build_from(&chosen, &fills, now, &ties, cache.as_deref_mut()).await {
				Err(RoundError::Wallet(WalletError::Insufficient { asset: short, need, have })) => {
					let row = chosen.pop().expect("not empty");
					self.wait(&row, short, need, have).await?;
					chosen = self.whole_sets(chosen, &sets).await?;
				},
				// The node refused the round: an order spent since it was
				// checked drops out, and the round is built without it.
				Err(RoundError::Refused(reason)) => {
					let mut dropped = 0;
					let mut kept = vec![];
					for row in chosen {
						match self.order_unfit(&row).await? {
							Some((true, why)) => {
								self.store.void_participation(&row.id, &why).await?;
								log::warn!("take {} drops out of the fill round the node refused ({}): {}", crate::signer::hex(&row.id),
									reason, why);
								dropped += 1;
							},
							Some((false, why)) => {
								self.store.set_waiting(&row.id, Some(&why)).await?;
								dropped += 1;
							},
							None => kept.push(row),
						}
					}
					if dropped == 0 {
						return Err(RoundError::Refused(reason));
					}
					// A take dropped here may have been a member of a set the
					// cap took together: the rest of it waits.
					chosen = self.whole_sets(kept, &sets).await?;
				},
				other => return other,
			}
		}
	}

	/// Why the take `row`'s own fill is one no round runs, if it is: below
	/// its order's minimum lot. A take is refused that at its submission;
	/// the round builder holds the same rule, since the order's FILL leaf
	/// reads only what a round fills of the order, every take of it together.
	fn below_min_lot(row: &ParticipationRow) -> Result<Option<String>, RoundError> {
		let Some(f) = &row.fill else { return Ok(None) };
		let terms = f.order()?;
		Ok((f.filled < terms.min_lot).then(|| format!("order {}: the take fills {} atoms, below the order's min_lot of {}: the covenant \
			judges a round's whole fill of an order, so the operator holds each buyer's share to the minimum lot, and the take is void",
			outpoint_text(&f.outpoint()), f.filled, terms.min_lot)))
	}

	/// Why the take `row` cannot run in the round beside the takes of
	/// `chosen`, if it cannot: another take of its order is chosen and one of
	/// the two takes it alone, or they read different amounts resting there,
	/// or all of them together would fill more of the order than its FILL
	/// leaf takes.
	fn does_not_fit(chosen: &[ParticipationRow], row: &ParticipationRow) -> Result<Option<String>, RoundError> {
		let Some(f) = &row.fill else { return Ok(None) };
		let op = f.outpoint();
		let same: Vec<&FillRow> = chosen.iter().filter_map(|c| c.fill.as_ref()).filter(|g| g.outpoint() == op).collect();
		if same.is_empty() {
			return Ok(None);
		}
		if !f.shared || same.iter().any(|g| !g.shared) {
			return Ok(Some(format!("order {} is filled in this round for another take, and one of the two takes it alone: it runs in a \
				later round", outpoint_text(&op))));
		}
		if same.iter().any(|g| g.locked != f.locked) {
			return Ok(Some(format!("order {}: the takes of it read different amounts resting there", outpoint_text(&op))));
		}
		let total: u128 = same.iter().map(|g| g.filled as u128).sum::<u128>() + f.filled as u128;
		let terms = f.order()?;
		match u64::try_from(total).ok().map(|t| terms.plan(f.locked, t)) {
			Some(Ok(_)) => Ok(None),
			Some(Err(e)) => Ok(Some(format!("order {}: with the takes before it the round would fill {} of it: {}; it runs in a later round",
				outpoint_text(&op), total, e))),
			None => Ok(Some(format!("order {}: the takes of it fill more than it holds", outpoint_text(&op)))),
		}
	}

	/// The fills of `chosen`, a fill round's takes, in order: each order
	/// once, at the input of its first take, its fill the sum of every
	/// chosen take of it; the order at input `k` is the `k`-th order met.
	/// Each take's own price is its fill's, rounded up; the order's credit is
	/// the price of the sum, rounded up once, so the operator pays the maker
	/// at most what the takes pay it.
	fn plan_fills(chosen: &[ParticipationRow]) -> Result<Vec<PlannedFill>, RoundError> {
		let mut fills: Vec<(OutPoint, Vec<usize>)> = vec![];
		for (j, row) in chosen.iter().enumerate() {
			let f = row.fill.as_ref().ok_or_else(|| RoundError::Internal("a fill round runs takes only".into()))?;
			let terms = f.order()?;
			let own = terms.plan(f.locked, f.filled).map_err(|e| RoundError::Internal(format!("take {}: {}", crate::signer::hex(&row.id), e)))?;
			if own.credit.value != f.price {
				return Err(RoundError::Internal(format!("take {}: its order prices the fill at {}, the take at {}", crate::signer::hex(&row.id),
					own.credit.value, f.price)));
			}
			match fills.iter_mut().find(|(op, _)| *op == f.outpoint()) {
				Some((_, takes)) => takes.push(j),
				None => fills.push((f.outpoint(), vec![j])),
			}
		}
		fills.into_iter().map(|(order, takes)| {
			let first = chosen[takes[0]].fill.as_ref().expect("a take");
			let terms = first.order()?;
			let mut total: u64 = 0;
			for j in &takes {
				let f = chosen[*j].fill.as_ref().expect("a take");
				if f.locked != first.locked || f.order()? != terms {
					return Err(RoundError::Internal(format!("order {}: its takes read it differently", outpoint_text(&order))));
				}
				total = total.checked_add(f.filled).ok_or_else(|| RoundError::Internal("a fill overflows".into()))?;
			}
			let plan = terms.plan(first.locked, total)
				.map_err(|e| RoundError::Internal(format!("order {}, {} take(s): {}", outpoint_text(&order), takes.len(), e)))?;
			Ok(PlannedFill { participations: takes, order, terms, locked: first.locked, plan })
		}).collect()
	}

	/// What a fill round with `rows` pays of each asset from the operator's
	/// pool: the batch less what the orders fill (their own value pays the
	/// leaves), and in each asset an order is paid in, its credit and the
	/// output a full fill puts at its `2k+1`.
	async fn fill_pays(&self, rows: &[&ParticipationRow], now: MedianTime) -> Result<BTreeMap<AssetId, u64>, RoundError> {
		let mut pays = self.pays(rows, now).await?;
		let mut orders: BTreeMap<OutPoint, (FillOrder, u64, u64)> = BTreeMap::new();
		for row in rows {
			let Some(f) = &row.fill else { continue };
			let e = orders.entry(f.outpoint()).or_insert((f.order()?, f.locked, 0));
			e.2 = e.2.saturating_add(f.filled);
		}
		for (terms, locked, filled) in orders.values() {
			if let Some(a) = pays.get_mut(&terms.asset_a) {
				*a = a.saturating_sub(*filled);
			}
			let credit = terms.price(*filled).unwrap_or(u64::MAX);
			let gap = if filled == locked { gap_value(terms.asset_b, terms.asset_b) } else { 0 };
			*pays.entry(terms.asset_b).or_default() += credit.saturating_add(gap);
		}
		Ok(pays)
	}

	/// The takes of `chosen` the wallet can fund now, in order, as
	/// [`Self::fundable`] takes participations.
	async fn fundable_fills(&self, chosen: Vec<ParticipationRow>, now: MedianTime) -> Result<Vec<ParticipationRow>, RoundError> {
		if chosen.is_empty() {
			return Ok(chosen);
		}
		// Compute cumulative requirements across all prefixes of `chosen`. If a
		// single top-16 snapshot covers the per-asset maximum across every
		// prefix, every take is fundable and we avoid scanning all coins.
		let mut max_need: BTreeMap<AssetId, u64> = BTreeMap::new();
		let mut needed_assets: Vec<AssetId> = vec![];
		let mut prefix: Vec<&ParticipationRow> = Vec::with_capacity(chosen.len());
		for row in &chosen {
			prefix.push(row);
			let pays = self.fill_pays(&prefix, now).await?;
			for (a, v) in pays {
				let e = max_need.entry(a).or_insert(0);
				if v > *e {
					*e = v;
				}
				needed_assets.push(a);
			}
			for o in &row.outputs {
				needed_assets.push(AssetId::from_byte_array(o.asset));
			}
			if let Some(f) = &row.fill {
				let terms = f.order()?;
				needed_assets.push(terms.asset_a);
				needed_assets.push(terms.asset_b);
			}
		}
		if self.wallet.spendable_covers_all(&max_need).await? {
			return Ok(chosen);
		}
		let balance = self.wallet.balance_of(&needed_assets).await?;
		let have = |a: &AssetId| balance.get(a).copied().unwrap_or(0);
		let mut taken: Vec<ParticipationRow> = vec![];
		for row in chosen {
			let mut with: Vec<&ParticipationRow> = taken.iter().collect();
			with.push(&row);
			let pays = self.fill_pays(&with, now).await?;
			match pays.iter().find(|(a, v)| **v > have(a)) {
				Some((a, v)) => self.wait(&row, *a, *v, have(a)).await?,
				None => taken.push(row),
			}
		}
		Ok(taken)
	}

	/// The steps of offline-refresh plans whose time has come join the
	/// participations waiting, each its own participation
	/// ([`crate::plans::apply`]).
	async fn plans_due(&self) -> Result<usize, RoundError> {
		let now = self.now().await?;
		Ok(crate::plans::apply(&self.store, &self.params, now).await?)
	}

	/// Builds the next round: that of the first asset, in the order the
	/// operator serves them, whose participations wait and can run. Returns
	/// `None` when nothing waits.
	pub async fn run_round(&self) -> Result<Option<Built>, RoundError> {
		let mut cap_cache = InFlightPassCache::new();
		self.plans_due().await?;
		let assets = self.assets_waiting().await?;
		for asset in &assets {
			if let Some(b) = self.run_free_round_of_with(*asset, Some(&mut cap_cache)).await? {
				return Ok(Some(b));
			}
		}
		for asset in &assets {
			if let Some(b) = self.run_round_of_with(*asset, Some(&mut cap_cache)).await? {
				return Ok(Some(b));
			}
		}
		for asset in &assets {
			if let Some(b) = self.run_solo_round_of_with(*asset, Alone::Any, Some(&mut cap_cache)).await? {
				return Ok(Some(b));
			}
		}
		Ok(None)
	}

	/// Withdraws participation `id` for its owners ([`Store::withdraw_participation`])
	/// under the lock every round build holds from choosing its participations
	/// to recording the round: a round either took it before, and it is not
	/// withdrawn, or is built after, without it.
	///
	/// A participation run again after a held round that was dropped
	/// unbroadcast is withdrawn too, once that round can never return
	/// ([`Self::never_returns`]): it was never broadcast, and one of its own
	/// coins is spent by a final transaction.
	pub async fn withdraw(&self, id: &[u8; 32]) -> Result<crate::store::Withdrawal, RoundError> {
		let _one = self.running.lock().await;
		let mut gone = vec![];
		for a in self.store.attempts(id).await? {
			if self.never_returns(a.round_id).await? {
				gone.push(a.round_id);
			}
		}
		Ok(self.store.withdraw_participation(id, WITHDRAWN, &gone).await?)
	}

	/// Takes participation `id` out of the round `round_txid` at the request
	/// of the owners of its coins, whose wallet refuses a new leaf the round
	/// gives it for a reason that round cannot cure (its reserves do not pay
	/// the leaf's way out at the wallet's floor, a leaf not as asked): the
	/// coins are theirs again at once, rather than at the forfeit deadline.
	///
	/// A round held for its forfeits, not yet broadcast, is dropped
	/// unbroadcast with the participation void, as when its forfeits do not
	/// come within the window ([`Self::drop_held_round`]): every other
	/// participation of it runs again in the round built next. A round that
	/// went out, final, keeps its other participations: the declined one
	/// expires now, as it would at its deadline
	/// ([`Store::expire_participation`]), so long as no forfeit of it is
	/// recorded for that round (one that is may have reached the signer, and
	/// the coin stays given up under it). Refused for a distribution and a
	/// plan's step, which their payer or plan settle, and for a participation
	/// not in that round now.
	pub async fn decline(&self, id: &[u8; 32], round_txid: &Txid, why: &str) -> Result<Declined, RoundError> {
		let Some(p) = self.store.participation(id).await? else { return Ok(Declined::Refused("no such participation".into())) };
		if matches!(p.state, ParticipationState::Void | ParticipationState::Expired) {
			return Ok(Declined::Already);
		}
		if self.store.is_distribution(id).await? || self.store.plan_step_of(id).await?.is_some() {
			return Ok(Declined::Refused("a distribution or a plan's step is settled by its payer or its plan, not declined".into()));
		}
		let Some(r) = self.store.round_by_txid(&round_txid.to_byte_array()).await? else {
			return Ok(Declined::Refused(format!("no round {} is known", round_txid)));
		};
		if p.state != ParticipationState::Issued || p.round_id != Some(r.round_id) {
			return Ok(Declined::Refused(format!("the participation is {} and not in round {} now", p.state.as_str(), round_txid)));
		}
		let held = !self.store.round_fills(r.round_id).await?.is_empty() || self.store.round_held(r.round_id).await?;
		if r.state == RoundState::Built && held {
			// Under the lock the passes hold while rounds go out, so the
			// round is either out already or dropped here.
			let _going_out = self.going_out.lock().await;
			let mut reason = format!("the owners of its coins declined round {}: {}", round_txid, why);
			if self.drop_held_round(&r, &[(*id, reason.clone())]).await? {
				// As for one whose forfeits did not come: its coins run again
				// only in a round of their own for a while, so that a
				// participant who declines round after round holds back
				// nobody else.
				let now = self.now().await?.to_consensus_u32();
				let window = self.params.fill_forfeit_window_seconds;
				let until = self.store.strike_coins(&Self::given_up(&p), now, window.max(1), STRIKE_CAP).await?;
				reason.push_str(&format!("; its coins run again only in a round of their own, from median time {}", until));
				log::warn!("participation {}: {}", crate::signer::hex(id), reason);
				return Ok(Declined::Dropped);
			}
			return Ok(Declined::Refused(format!("round {} is no longer held: it went out meanwhile; decline it again once it is final",
				round_txid)));
		}
		if r.state != RoundState::Final {
			return Ok(Declined::Refused(format!("round {} is {}: a broadcast round is declined once it is final", round_txid, r.state.as_str())));
		}
		let (_, whole, unsigned) = self.store.forfeit_count(id, r.round_id).await?;
		if whole + unsigned > 0 {
			return Ok(Declined::Refused(format!("{} forfeit(s) of it are recorded for round {}: it is completed, or expires at its \
				deadline, as any other", whole + unsigned, round_txid)));
		}
		if self.store.expire_participation(id, u32::MAX).await? {
			if !p.inputs.is_empty() {
				let window = self.params.fill_forfeit_window_seconds;
				match self.now().await {
					Ok(now) => match self.store.strike_coins(&Self::given_up(&p), now.to_consensus_u32(), window.max(1), STRIKE_CAP).await {
						Ok(until) => log::warn!("participation {} expired at the request of the owners of its coins, who declined round {}: {}; \
							its coins are given back, its new leaves never credited, and its coins run again only in a round of their own, from median time {}",
							crate::signer::hex(id), round_txid, why, until),
						Err(e) => log::warn!("participation {} expired on decline of round {}, but striking its coins failed: {}",
							crate::signer::hex(id), round_txid, e),
					},
					Err(e) => log::warn!("participation {} expired on decline of round {}, but reading median time to strike its coins failed: {}",
						crate::signer::hex(id), round_txid, e),
				}
			} else {
				log::warn!("participation {} expired at the request of the owners of its coins, who declined round {}: {}; its coins are \
					given back, its new leaves never credited", crate::signer::hex(id), round_txid, why);
			}
			return Ok(Declined::Expired);
		}
		Ok(Declined::Refused("it was released or expired meanwhile".into()))
	}

	/// Whether the round `round_id` can never confirm: a held round dropped
	/// unbroadcast (lost, never handed to the nursery) one of whose inputs
	/// another transaction spends, final. Nothing then completes a forfeit
	/// signed for it, and nothing it would pay can exist.
	async fn never_returns(&self, round_id: i64) -> Result<bool, RoundError> {
		let Some(r) = self.store.round(round_id).await? else { return Ok(false) };
		if r.state != RoundState::Lost || !self.store.round_held(r.round_id).await? || self.store.nursery_get(&r.txid).await?.is_some() {
			return Ok(false);
		}
		let tx: Transaction = deserialize(&r.tx).map_err(|e| RoundError::Internal(e.to_string()))?;
		for i in &tx.input {
			let (t, v) = (i.previous_output.txid.to_byte_array(), i.previous_output.vout);
			let by = self.store.wallet_coin_at(&t, v).await?.and_then(|c| c.spent_by).filter(|b| *b != r.txid)
				.or(self.store.outpoint_spender(&t, v).await?.filter(|b| *b != r.txid));
			if let Some(by) = by {
				if self.finality.status(&Txid::from_byte_array(by)).await.map_err(|e| RoundError::Chain(e.to_string()))?.is_final() {
					return Ok(true);
				}
			}
		}
		Ok(false)
	}

	/// Builds the next round of `asset` from its pending participations, if
	/// any: see the [module documentation](self). The round carries `asset`
	/// alone. Returns `None` when nothing of it waits.
	///
	/// A participation that handed its forfeits over for a held round
	/// dropped for another's runs again first: while any such re-run of the
	/// asset can run, the round takes them alone. One giving up a struck
	/// coin never runs here ([`Self::run_solo_round_of`]).
	pub async fn run_round_of(&self, asset: AssetId) -> Result<Option<Built>, RoundError> {
		self.run_round_of_with(asset, None).await
	}

	async fn run_round_of_with(&self, asset: AssetId, mut cache: Option<&mut InFlightPassCache>) -> Result<Option<Built>, RoundError> {
		let _one = self.running.lock().await;
		let now = self.now().await?;
		if !self.params.assets.contains(&asset) {
			return Ok(None);
		}
		let picks = self.picks(now, |row| row.fill.is_none() && Self::asset_of(row) == Some(asset)).await?;
		for ids in picks.shared_passes() {
			if let Some(b) = self.round_from(asset, now, &ids, cache.as_deref_mut()).await? {
				return Ok(Some(b));
			}
		}
		Ok(None)
	}

	/// Builds a round of `asset` for its pending participations that give up
	/// no coin (a payment received over Lightning, a repayment), alone,
	/// when every round is held for its forfeits ([`RoundConfig::no_sweep`]).
	/// They have no forfeit to hand over, so their round goes out at the
	/// next pass ([`Self::pass`]), whoever else waits for a round: in a
	/// round with a holder's refresh they would wait for that holder's
	/// forfeits, and run again a window later if those never came. Returns
	/// `None` when none waits, or without batches without a sweep, where no
	/// round is held and they share the next round.
	pub async fn run_free_round_of(&self, asset: AssetId) -> Result<Option<Built>, RoundError> {
		self.run_free_round_of_with(asset, None).await
	}

	async fn run_free_round_of_with(&self, asset: AssetId, cache: Option<&mut InFlightPassCache>) -> Result<Option<Built>, RoundError> {
		if !self.config.no_sweep {
			return Ok(None);
		}
		let _one = self.running.lock().await;
		let now = self.now().await?;
		if !self.params.assets.contains(&asset) {
			return Ok(None);
		}
		let picks = self.picks(now, |row| row.fill.is_none() && Self::asset_of(row) == Some(asset)).await?;
		if picks.free.is_empty() {
			return Ok(None);
		}
		self.round_from(asset, now, &picks.free, cache).await
	}

	/// Builds a round of `asset` for the first participation that runs only
	/// alone, isolated ones first: one that answered in held rounds dropped
	/// for others' missing forfeits, [`ISOLATE_AFTER_DROPS`] in a row
	/// ([`Standing::Isolated`]), so that nobody dropping out beside it holds
	/// it back again; then one giving up a struck coin whose wait is over,
	/// whose coins' last participation was voided because its forfeits for a
	/// held round did not come, so it runs where it holds back nobody, and
	/// its strike is cleared once that round goes out. Returns `None` when
	/// none can run.
	pub async fn run_solo_round_of(&self, asset: AssetId) -> Result<Option<Built>, RoundError> {
		self.run_solo_round_of_with(asset, Alone::Any, None).await
	}

	/// [`Self::run_solo_round_of`] for the first participation of those of
	/// `alone`.
	async fn run_solo_round_of_with(&self, asset: AssetId, alone: Alone, mut cache: Option<&mut InFlightPassCache>)
		-> Result<Option<Built>, RoundError>
	{
		let _one = self.running.lock().await;
		let now = self.now().await?;
		if !self.params.assets.contains(&asset) {
			return Ok(None);
		}
		let picks = self.picks(now, |row| row.fill.is_none() && Self::asset_of(row) == Some(asset)).await?;
		for id in alone.of(&picks) {
			if let Some(b) = self.round_from(asset, now, &[id], cache.as_deref_mut()).await? {
				return Ok(Some(b));
			}
		}
		Ok(None)
	}

	/// The coins participation `row` gives up: what a strike names. The
	/// store reads a strike on any coin they were paid on from as well
	/// ([`Store::coin_lineage`]), never one on a coin beside them.
	fn given_up(row: &ParticipationRow) -> Vec<[u8; 32]> {
		let mut ids: Vec<[u8; 32]> = row.inputs.iter().map(|i| i.leaf_id).collect();
		ids.sort();
		ids.dedup();
		ids
	}

	/// How `row` stands toward a held round at `now`.
	async fn standing(&self, row: &ParticipationRow, now: MedianTime) -> Result<Standing, RoundError> {
		if !row.inputs.is_empty() {
			if let Some((_, until)) = self.store.strike_of(&Self::given_up(row)).await? {
				return Ok(if now.to_consensus_u32() < until { Standing::Waits(until) } else { Standing::Solo });
			}
		}
		if row.attempt > 0 {
			let mut lost_held = vec![];
			for a in self.store.attempts(&row.id).await? {
				let dropped = a.round_lost && self.store.round_held(a.round_id).await?;
				lost_held.push(dropped);
				if !dropped || lost_held.len() >= ISOLATE_AFTER_DROPS {
					break;
				}
			}
			match held_drops(&lost_held) {
				0 => {},
				n if n >= ISOLATE_AFTER_DROPS => return Ok(Standing::Isolated),
				_ => return Ok(Standing::Rerun),
			}
		}
		Ok(Standing::Fresh)
	}

	/// The pending participations `of` keeps, by how each stands at `now`.
	/// One giving up a struck coin still waiting is told why.
	async fn picks(&self, now: MedianTime, of: impl Fn(&ParticipationRow) -> bool) -> Result<Picks, RoundError> {
		let mut picks = Picks::default();
		for id in self.store.participations_in(ParticipationState::Pending).await? {
			let Some(row) = self.store.participation(&id).await? else { continue };
			if !of(&row) {
				continue;
			}
			// One that gives up no coin has no forfeit to hand over: with
			// every round held for forfeits, it runs apart, never waiting on
			// a holder's.
			if self.config.no_sweep && row.inputs.is_empty() {
				picks.free.push(id);
				continue;
			}
			match self.standing(&row, now).await? {
				Standing::Fresh => picks.shared.push(id),
				Standing::Rerun => {
					picks.shared.push(id);
					picks.reruns.push(id);
				},
				Standing::Solo => picks.solo.push(id),
				Standing::Isolated => picks.isolated.push(id),
				Standing::Waits(until) => {
					let why = format!("This waits until median time {}: an earlier participation giving up these coins was voided because \
						its forfeits did not reach the operator in time, and its round was dropped. They then run in a round of their own, \
						where nobody else waits on them; each time this repeats, the wait doubles, up to a day", until);
					self.wait_for(&row, &why).await?;
				},
			}
		}
		Ok(picks)
	}

	/// Builds a round of `asset` from the pending participations `ids`, in
	/// order, whole, within the batch size.
	async fn round_from(&self, asset: AssetId, now: MedianTime, ids: &[[u8; 32]], cache: Option<&mut InFlightPassCache>)
		-> Result<Option<Built>, RoundError>
	{
		let mut laps = Laps::start(format!("round of {} from {} participation(s)", &asset.to_string()[..8], ids.len()));
		let r = self.round_from_timed(asset, now, ids, &mut laps, cache).await;
		laps.done();
		r
	}

	async fn round_from_timed(&self, asset: AssetId, now: MedianTime, ids: &[[u8; 32]], laps: &mut Laps, mut cache: Option<&mut InFlightPassCache>)
		-> Result<Option<Built>, RoundError>
	{
		let mut chosen: Vec<ParticipationRow> = vec![];
		let mut count = 0usize;
		// A refresh of payments arriving, as the operator's records show them
		// ([`Self::arriving_coins`]), goes first: its owner waits on this
		// round to have the payment at all. The rest keep their order.
		let mut rows = Vec::with_capacity(ids.len());
		for id in ids {
			if let Some(r) = self.store.participation(id).await? {
				let first = !self.arriving_coins(&r).await?.is_empty();
				rows.push((!first, r));
			}
		}
		rows.sort_by_key(|(later, _)| *later);
		for (_, row) in rows {
			if row.state != ParticipationState::Pending || row.fill.is_some() || Self::asset_of(&row) != Some(asset) {
				continue;
			}
			if row.not_before.is_some_and(|t| t > now.to_consensus_u32()) {
				continue;
			}
			let adds = row.outputs.iter().filter(|o| matches!(o.kind, WantedKind::Leaf { .. })).count();
			if count + adds > self.config.max_batch_leaves {
				continue;
			}
			if !self.still_good(&row, now).await? {
				continue;
			}
			// A key a leaf of it wants that has come to own a leaf meanwhile
			// (which the store refuses, short of a race) would make the
			// round's record fail: the participation cannot run.
			let mut taken = false;
			for o in &row.outputs {
				if let WantedKind::Leaf { owner_key, .. } = &o.kind {
					taken |= self.store.key_owns_leaf(owner_key).await?;
				}
			}
			if taken {
				let why = self.paid_on(&row.id).await?.unwrap_or_else(|| "a key it wants a leaf under owns a leaf already".into());
				let voided = self.store.void_participation(&row.id, &why).await?;
				log::warn!("participation {} cannot run: a key it wants owns a leaf (voided: {})", crate::signer::hex(&row.id), voided);
				continue;
			}
			count += adds;
			chosen.push(row);
		}
		laps.lap("check");
		// What the wallet can fund: a participation whose outputs do not fit
		// waits, saying why, and delays no other.
		let (chosen, sets) = self.within_cap(chosen, now, cache.as_deref_mut()).await?;
		laps.lap("cap");
		let chosen = self.fundable(chosen, now).await?;
		laps.lap("fund");
		let chosen = self.whole_sets(chosen, &sets).await?;
		// A re-run spends a coin that keeps it apart from every lost round of
		// its participation's; one with no such coin is never taken.
		let (mut chosen, mut ties) = self.tie_reruns(chosen).await?;
		// A re-run cut there may leave a set short: the rest of it waits, and
		// the ties are made again for what is left.
		loop {
			let kept = self.whole_sets(chosen.clone(), &sets).await?;
			if kept.len() == chosen.len() {
				break;
			}
			(chosen, ties) = self.tie_reruns(kept).await?;
		}
		laps.lap("sets and ties");
		loop {
			if chosen.is_empty() {
				return Ok(None);
			}
			let built = self.build_from(&chosen, &[], now, &ties, cache.as_deref_mut()).await;
			laps.lap("build");
			match built {
				// Short of an asset once the round's own fee and connector are
				// counted: the last participation wanting that asset waits.
				// The fee asset may be another than the round's: then every
				// participation of the round waits on it, the last first.
				Err(RoundError::Wallet(WalletError::Insufficient { asset: short, need, have })) => {
					let a = short.into_inner().to_byte_array();
					let i = chosen.iter().rposition(|r| r.outputs.iter().any(|o| o.asset == a)).unwrap_or(chosen.len() - 1);
					let row = chosen.remove(i);
					self.wait(&row, short, need, have).await?;
					chosen = self.whole_sets(chosen, &sets).await?;
				},
				// The limiter allows no such mint now (it moved since the
				// participations were taken): they wait, saying why.
				Err(RoundError::MintWaits(why)) => {
					for row in &chosen {
						self.wait_for(row, &format!("a round of asset {} mints what it pays of it, and {}", asset, why)).await?;
					}
					return Ok(None);
				},
				other => return other,
			}
		}
	}

	/// The lost rounds participation `id` was in before: every one its
	/// re-run must be kept apart from.
	async fn lost_rounds(&self, id: &[u8; 32]) -> Result<BTreeSet<i64>, RoundError> {
		Ok(self.store.attempts(id).await?.into_iter().filter(|a| a.round_lost).map(|a| a.round_id).collect())
	}

	/// The coins of the operator's that keep a round apart from the lost
	/// round `l`: an input of it that is unspent, and, for an input another
	/// transaction took, every unspent coin of the operator's that
	/// transaction pays, or that a transaction of the operator's resting on
	/// one of those pays, and so on. None of them can exist while `l` is in
	/// the chain, so a round that spends one cannot stand beside it.
	async fn tie_coins(&self, l: &RoundRow) -> Result<TieCoins, RoundError> {
		let tx: Transaction = deserialize(&l.tx).map_err(|e| RoundError::Internal(e.to_string()))?;
		let mut frontier: Vec<(OutPoint, Option<Txid>)> = tx.input.iter().map(|i| (i.previous_output, None)).collect();
		let mut seen: HashSet<OutPoint> = HashSet::new();
		let mut out = TieCoins { now: vec![], later: false };
		for _ in 0..8 {
			let mut next = vec![];
			for (op, via) in frontier {
				if !seen.insert(op) {
					continue;
				}
				let Some(c) = self.store.wallet_coin_at(&op.txid.to_byte_array(), op.vout).await? else { continue };
				let by = c.spent_by.filter(|b| *b != l.txid).or(self.store.outpoint_spender(&op.txid.to_byte_array(), op.vout).await?
					.filter(|b| *b != l.txid));
				let unspent = self.finality.call(move |n| n.unspent(&op, true)).await.map_err(|e| RoundError::Chain(e.to_string()))?.is_some();
				if unspent && c.spent_by.is_none_or(|b| b == l.txid) {
					if c.spent_by.is_none() && self.wallet.spendable_now(&c).await? {
						out.now.push((c, via));
					} else {
						out.later = true;
					}
					continue;
				}
				let Some(by) = by else { continue };
				for o in self.store.wallet_coins_of_tx(&by).await? {
					next.push((OutPoint::new(Txid::from_byte_array(o.txid), o.vout), via.or(Some(Txid::from_byte_array(by)))));
				}
			}
			if next.is_empty() {
				break;
			}
			frontier = next;
		}
		Ok(out)
	}

	/// The participations of `chosen` with the coins that keep each re-run
	/// among them apart from every lost round of its participation's, one
	/// coin per lost round (one coin may serve several). A re-run whose lost
	/// round has no such coin is voided, saying why, or waits while one is
	/// unspent but not yet the wallet's to spend.
	async fn tie_reruns(&self, chosen: Vec<ParticipationRow>) -> Result<(Vec<ParticipationRow>, Vec<Tie>), RoundError> {
		let mut need: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
		for (k, p) in chosen.iter().enumerate() {
			if p.attempt == 0 {
				continue;
			}
			for l in self.lost_rounds(&p.id).await? {
				need.entry(l).or_default().push(k);
			}
		}
		let mut ties: Vec<Tie> = vec![];
		let mut cut: BTreeMap<usize, Option<String>> = BTreeMap::new();
		for (l, users) in &need {
			let round = self.store.round(*l).await?.ok_or_else(|| RoundError::Internal(format!("round {} is not recorded", l)))?;
			let coins = self.tie_coins(&round).await?;
			let held = coins.now.iter().find(|(c, _)| ties.iter().any(|t| (t.coin.txid, t.coin.vout) == (c.txid, c.vout))).cloned();
			match held.or_else(|| coins.now.first().cloned()) {
				Some((coin, via)) => ties.push(Tie { replaces: *l, coin, via }),
				None => {
					let why = (!coins.later).then(|| no_tie(&Txid::from_byte_array(round.txid)));
					for u in users {
						cut.entry(*u).or_insert(why.clone());
					}
				},
			}
		}
		let mut out = vec![];
		for (k, p) in chosen.into_iter().enumerate() {
			match cut.get(&k) {
				None => out.push(p),
				Some(Some(why)) => {
					let voided = self.store.void_participation(&p.id, why).await?;
					log::warn!("participation {} is never taken again (voided: {}): {}", crate::signer::hex(&p.id), voided, why);
				},
				Some(None) => {
					self.store.set_waiting(&p.id, Some("a coin that keeps its re-run apart from the round it was in is not yet the \
						operator's to spend; it runs once it is")).await?;
				},
			}
		}
		ties.retain(|t| need[&t.replaces].iter().any(|u| !cut.contains_key(u)));
		Ok((out, ties))
	}

	/// Records why `row` waits: a round with it would pay `need` of `asset`,
	/// and the wallet can spend `have`.
	async fn wait(&self, row: &ParticipationRow, asset: AssetId, need: u64, have: u64) -> Result<(), RoundError> {
		let why = format!("This refresh waits for a later round: the operator has too little of this asset free to refresh it with \
			right now. Nothing is lost meanwhile. (The operator's wallet cannot fund it in a round now: the round would pay {} of asset \
			{}, and the wallet can spend {} of it; it runs once the wallet can.)", need, asset, have);
		if row.waiting.as_deref() != Some(why.as_str()) {
			log::warn!("participation {} waits: {}", crate::signer::hex(&row.id), why);
		}
		self.store.set_waiting(&row.id, Some(&why)).await?;
		Ok(())
	}

	/// What a round with `rows` pays of each asset on their behalf: each
	/// batch output, its leaves and its reserves as the builder makes them,
	/// and each offboard output.
	async fn pays(&self, rows: &[&ParticipationRow], now: MedianTime) -> Result<BTreeMap<AssetId, u64>, RoundError> {
		let mut pays: BTreeMap<AssetId, u64> = BTreeMap::new();
		for row in rows {
			for o in &row.outputs {
				if let WantedKind::Offboard { margin, .. } = &o.kind {
					*pays.entry(AssetId::from_byte_array(o.asset)).or_default() += o.value + margin;
				}
			}
		}
		let expiries = self.expiries(now)?;
		for plan in self.batches_of(rows, now, 0).await? {
			let asset = plan.asset;
			let specs = plan.leaves.iter().map(|(k, j)| Self::spec(rows[*k], &rows[*k].outputs[*j])).collect::<Result<Vec<_>, _>>()?;
			let reserve = match self.floor(asset).await? {
				Some(f) => ReserveRule::FeeRate { floor_per_kvb: f, multiple: fees::MULTIPLE },
				None => ReserveRule::Fixed { node: 1, entry: 1 },
			};
			// The token's id changes no value: any asset stands in for it.
			let schedule = self.schedule_for(Some(AssetId::from_byte_array([0xee; 32])), &expiries).map_err(RoundError::Internal)?;
			let params = TreeParams {
				asset, chain: self.params.chain, schedule, burn: false, delegated_reclaim: self.config.delegated_reclaim, radix: self.config.radix, reserve,
				min_leaf: Self::tree_min_leaf(&self.params, &asset, &specs),
			};
			let kind = self.kind_for(plan.tree, &asset, &specs);
			let batch = Batch::build(kind, params, &specs)
				.map_err(|e| RoundError::Internal(format!("the batch of asset {}: {}", asset, e)))?;
			*pays.entry(asset).or_default() += batch.batch_output().value;
		}
		Ok(pays)
	}

	/// The participations of `chosen` the wallet can fund now, in order: per
	/// asset, what a round with them pays must fit in what the wallet can
	/// spend of that asset. One that does not fit waits, saying why, and the
	/// ones after it are taken if they fit.
	async fn fundable(&self, chosen: Vec<ParticipationRow>, now: MedianTime) -> Result<Vec<ParticipationRow>, RoundError> {
		if chosen.is_empty() {
			return Ok(chosen);
		}
		// A round of an issuer-operated asset mints what it pays of it: what
		// it may pay is what the asset's mint limiter allows now.
		let mut minting: BTreeMap<AssetId, Result<crate::issuer::MintRoom, String>> = BTreeMap::new();
		for row in &chosen {
			if let Some(a) = Self::asset_of(row) {
				if !minting.contains_key(&a) {
					if let Some(r) = self.mint_room(a).await? {
						minting.insert(a, r);
					}
				}
			}
		}
		let all: Vec<&ParticipationRow> = chosen.iter().collect();
		let whole = self.pays(&all, now).await?;
		let mut wallet_whole: BTreeMap<AssetId, u64> = BTreeMap::new();
		let mut mint_fits = true;
		for (a, v) in &whole {
			match minting.get(a) {
				Some(Ok(m)) => {
					if *v > m.room {
						mint_fits = false;
						break;
					}
				},
				Some(Err(_)) => {
					if *v > 0 {
						mint_fits = false;
						break;
					}
				},
				None => {
					wallet_whole.insert(*a, *v);
				},
			}
		}
		if mint_fits && self.wallet.spendable_covers_all(&wallet_whole).await? {
			return Ok(chosen);
		}
		let needed_wallet: Vec<AssetId> = whole.keys().copied()
			.chain(chosen.iter().flat_map(|row| row.outputs.iter().map(|o| AssetId::from_byte_array(o.asset))))
			.filter(|a| !minting.contains_key(a))
			.collect();
		let balance = self.wallet.balance_of(&needed_wallet).await?;
		let have = |a: &AssetId| match minting.get(a) {
			Some(Ok(m)) => m.room,
			Some(Err(_)) => 0,
			None => balance.get(a).copied().unwrap_or(0),
		};
		if whole.iter().all(|(a, v)| *v <= have(a)) {
			return Ok(chosen);
		}
		let mut taken: Vec<ParticipationRow> = vec![];
		for row in chosen {
			let mut with: Vec<&ParticipationRow> = taken.iter().collect();
			with.push(&row);
			let pays = self.pays(&with, now).await?;
			let mine: Vec<AssetId> = row.outputs.iter().map(|o| AssetId::from_byte_array(o.asset)).collect();
			match pays.iter().find(|(a, v)| mine.contains(a) && **v > have(a)) {
				Some((a, v)) => match minting.get(a) {
					Some(m) => {
						let why = match m {
							Ok(room) => room.wait(&self.params.assets.get(a).and_then(|x| x.issuer).expect("minting").limiter, *v)
								.unwrap_or_default(),
							Err(why) => why.clone(),
						};
						self.wait_for(&row, &format!("a round of asset {} mints what it pays of it, and {}; it runs once the limiter allows \
							it", a, why)).await?;
					},
					None => self.wait(&row, *a, *v, have(a)).await?,
				},
				None => taken.push(row),
			}
		}
		Ok(taken)
	}

	/// The participations of `chosen` within each asset's in-flight cap
	/// ([`crate::params::AssetParams::in_flight_cap`]), in order: what the
	/// operator has fronted for refreshes whose old coins have not come back
	/// ([`Store::in_flight`]), with what the ones taken before it give up, plus
	/// what it opens beyond what it brings back, must stay within the cap of
	/// every asset it gives up coins in. One that would not waits for a later
	/// round, saying so in plain words, and delays no other, whatever asset
	/// that is: a cap of 0 (an asset whose pool is empty) holds up none of a
	/// round's other assets. Coins resting on boards alone count for nothing,
	/// as the operator's forfeit of them pays it back at once.
	///
	/// What a participation opens: every coin it gives up but those resting
	/// only on lowest nodes that already hold fronted value and can still
	/// come back ([`crate::delegations::can_complete`]). Such a coin opens
	/// nothing new: its node comes back only once it runs, so holding it
	/// would keep the cap full for ever. What it brings back: each such node
	/// every slot of which has its consent but those given up by it and by
	/// the participations taken before it, credited with the value its other
	/// slots hold in flight (the slots given up now opened nothing, so they
	/// are not credited again). Once the round is final and the owners
	/// release, the watcher reclaims the node.
	///
	/// A participation that does not fit alone is judged again together with
	/// the ones already waiting that give up other last coins of the same
	/// nodes, and all of them run when together they fit. Waiting ones that
	/// together bring back a node none of them brings back alone run
	/// together whatever else is in flight, within one cap of new value and
	/// twice the cap in flight net of the node's return, once a pass for each
	/// asset ([`CapJudge::stuck_set`]); the round runs each such set whole or
	/// not at all ([`Rounds::whole_sets`]). And when every
	/// value of an asset in flight can come back only through refreshes the
	/// cap holds, waiting cannot free anything: the first of them runs
	/// whatever the cap (once a pass), and the others are judged again beside
	/// it. With nothing in flight that is any refresh larger than a cap above
	/// 0.
	///
	/// Never held by the cap: a participation with a coin within
	/// [`CAP_EXEMPT`] of its first expiry, or of its service horizon on a
	/// board or a batch without a sweep ([`coins::board_expiry`]), whose holder
	/// would otherwise take it on the chain; nor an offboard (a holder moving
	/// coins out of the Ark), which the float the cap keeps is for. What
	/// either gives up still counts in flight. Coins on accumulator batches
	/// count like any others, and never complete a node.
	async fn within_cap(
		&self,
		chosen: Vec<ParticipationRow>,
		now: MedianTime,
		cache: Option<&mut InFlightPassCache>,
	) -> Result<(Vec<ParticipationRow>, Vec<Vec<[u8; 32]>>), RoundError> {
		let caps: BTreeMap<AssetId, u64> = self.params.assets.ids().into_iter()
			.filter_map(|a| self.params.in_flight_cap(&a).map(|c| (a, c))).collect();
		if caps.is_empty() || chosen.is_empty() {
			return Ok((chosen, vec![]));
		}
		let needed: BTreeSet<AssetId> = chosen.iter()
			.flat_map(|row| row.inputs.iter().filter(|i| !i.returned).map(|i| AssetId::from_byte_array(i.asset)))
			.filter(|a| caps.contains_key(a))
			.collect();
		if needed.is_empty() {
			return Ok((chosen, vec![]));
		}
		let mut laps = Laps::start(format!("in-flight cap over {} participation(s)", chosen.len()));
		// The lowest nodes the coins `chosen` gives up rest on: the only
		// ones whose standing can change what the cap makes of them. The
		// judgement reads a node's slots only where one of them is a coin
		// given up here ([`CapJudge::touches`], [`CapJudge::brings_back`]),
		// and whether a node can come back only for a coin given up here
		// (`completes` below), so reading every node holding fronted value,
		// a few queries for each, costs a round time in proportion to all of
		// the operator's batches and changes nothing.
		let mut relevant: HashSet<[u8; 32]> = HashSet::new();
		let mut query_assets: BTreeSet<AssetId> = needed.clone();
		for row in &chosen {
			for i in row.inputs.iter().filter(|i| !i.returned && caps.contains_key(&AssetId::from_byte_array(i.asset))) {
				let Some(l) = self.store.leaf(&i.leaf_id).await? else { continue };
				let Ok(record) = CoinRecord::from_bytes(&l.record) else { continue };
				collect_relevant_nodes(&record, &mut relevant, &mut query_assets);
			}
		}
		// The lowest nodes already holding fronted value, each coin given up
		// that is in flight with the lowest nodes it waits on (`None` for an
		// accumulator slot), and each asset's in-flight total derived from
		// those same unique given coins (one query instead of two, and reused
		// across assets in the pass). `query_assets` includes every batch leaf
		// ancestor's asset so cross-asset transfer/fill descendants keep their
		// counterparty open nodes visible.
		let InFlightView { flight, open, batches, in_flight } = match cache {
			Some(c) => {
				c.ensure(&self.store, &query_assets).await?;
				c.view(&query_assets, &relevant)
			},
			None => {
				let c = InFlightPassCache::load_once(&self.store, &query_assets).await?;
				c.view(&query_assets, &relevant)
			},
		};
		laps.lap(format!("{} slot(s)", in_flight.len()));
		// Each open node of those, its slots in owner order, its asset, its
		// value and whether its batch has RECLAIM-D.
		let mut nodes: BTreeMap<[u8; 32], OpenNode> = BTreeMap::new();
		let batches_read = batches.len();
		for (round_id, vout) in batches {
			let Some(round) = self.store.round(round_id).await? else { continue };
			let Some((batch, leaves)) = self.store.batch(&round.txid, vout).await? else { continue };
			for l in leaves {
				if let Some(h) = lowest_of(&l.record).filter(|h| open.contains(h)) {
					let n = nodes.entry(h).or_insert_with(|| OpenNode {
						asset: AssetId::from_byte_array(batch.asset), delegated: batch.delegated_reclaim, slots: vec![],
					});
					n.slots.push((l.leaf_id, l.owner_key, l.value));
				}
			}
		}
		// The nodes that can come back by their holders' releases, and of
		// each the slots without their consent yet: once they are given up
		// and released, the watcher reclaims it. A node that cannot come back
		// (a coin on it moved without a delegation, say) holds its value
		// until expiry whatever runs, so a refresh on it is held by the cap
		// like any other.
		laps.lap(format!("{} batch(es)", batches_read));
		let mut completable: HashSet<[u8; 32]> = HashSet::new();
		let mut missing: BTreeMap<[u8; 32], Lacking> = BTreeMap::new();
		for (h, n) in &nodes {
			let ids: Vec<[u8; 32]> = n.slots.iter().map(|s| s.0).collect();
			if !crate::delegations::can_complete(&self.store, &ids, *h).await? {
				continue;
			}
			completable.insert(*h);
			let mut left = arca_covenant::node::RECLAIM_STEPS;
			let mut lacks = vec![];
			for (leaf, key, _) in &n.slots {
				let Ok(key) = elements::secp256k1_zkp::XOnlyPublicKey::from_slice(key) else {
					lacks.push(*leaf);
					continue;
				};
				match crate::delegations::consent(&self.store, *leaf, key, *h, left).await? {
					// Without RECLAIM-D a node comes back by its owners' own
					// releases only.
					Some(c) if n.delegated || c.direct() => left = left.saturating_sub(c.steps()),
					_ => lacks.push(*leaf),
				}
			}
			if !lacks.is_empty() {
				missing.insert(*h, Lacking { asset: n.asset, slots: lacks });
			}
		}
		laps.lap(format!("{} node(s)", nodes.len()));
		// What each participation gives up of every capped asset, what of it
		// opens something new, and whether the cap holds it at all.
		let mut asks = Vec::with_capacity(chosen.len());
		for row in &chosen {
			let mut ask = CapAsk::default();
			// The coins it names as payments arriving that the operator's
			// records bear out may run past the cap within the asset's lane,
			// where any other coin waits at the cap: their owner has the
			// payment only once a round refreshes it, and a coin out of round
			// is what the bond and its holder want refreshed soonest. A name
			// the records do not bear out (the wallet's own change, a round's
			// coin) is judged as any coin is, and the rest keep their lane.
			let arriving = self.arriving_coins(row).await?;
			for i in row.inputs.iter().filter(|i| !i.returned) {
				let asset = AssetId::from_byte_array(i.asset);
				if !caps.contains_key(&asset) {
					continue;
				}
				let Some(l) = self.store.leaf(&i.leaf_id).await? else { continue };
				let Ok(record) = CoinRecord::from_bytes(&l.record) else { continue };
				let Some(expiry) = crate::cosign::first_expiry(&record) else { continue };
				let soon = now.to_consensus_u32().saturating_add(CAP_EXEMPT);
				ask.exempt |= expiry < soon;
				// A coin on a batch without a sweep never expires: the date
				// its holder would take it on the chain is its service horizon.
				if expiry == u32::MAX {
					let horizon = coins::board_expiry(&self.store, &record).await.map_err(|e| match e {
						coins::CoinError::Store(e) => RoundError::from(e),
						e => RoundError::Internal(e.to_string()),
					})?;
					ask.exempt |= horizon.is_some_and(|h| h < soon);
				}
				let completes = lowest_nodes(&record).is_some_and(|ns| !ns.is_empty() && ns.iter().all(|h| completable.contains(h)));
				if !completes {
					*ask.opens.entry(asset).or_default() += i.value;
					if arriving.contains(&i.leaf_id) {
						*ask.arriving.entry(asset).or_default() += i.value;
					}
				}
				*ask.adds.entry(asset).or_default() += i.value;
				ask.given.insert(i.leaf_id);
			}
			// A holder moving coins out of the Ark (an offboard: a stake, a
			// withdrawal) is exempt from the cap only for the offboard's own
			// value: a pure offboard runs whatever the cap, while a mixed
			// refresh and offboard still counts the refreshed value against it.
			let mut offboard_by_asset: BTreeMap<AssetId, u64> = BTreeMap::new();
			for o in &row.outputs {
				if matches!(o.kind, WantedKind::Offboard { .. }) {
					let asset = AssetId::from_byte_array(o.asset);
					*offboard_by_asset.entry(asset).or_default() = offboard_by_asset.get(&asset).copied().unwrap_or(0).saturating_add(o.value);
				}
			}
			for (asset, off) in offboard_by_asset {
				let refreshed = ask.adds.get(&asset).copied().unwrap_or(0).saturating_sub(off);
				if let Some(v) = ask.adds.get_mut(&asset) {
					*v = refreshed;
				}
				if let Some(v) = ask.opens.get_mut(&asset) {
					*v = (*v).min(refreshed);
				}
				if let Some(v) = ask.arriving.get_mut(&asset) {
					*v = (*v).min(refreshed);
				}
			}
			ask.exempt |= !row.outputs.is_empty() && row.outputs.iter().all(|o| matches!(o.kind, WantedKind::Offboard { .. }));
			asks.push(ask);
		}
		laps.lap("asks");
		let lanes: BTreeMap<AssetId, u64> = caps.keys().map(|a| (*a, self.params.arriving_lane(a))).filter(|(_, l)| *l > 0).collect();
		let (judged, sets) = CapJudge::new(&caps, flight, &in_flight, &missing).with_lanes(lanes).judge_sets(&asks);
		laps.lap("judge");
		laps.done();
		let sets: Vec<Vec<[u8; 32]>> = sets.into_iter().map(|s| s.into_iter().map(|i| chosen[i].id).collect()).collect();
		let mut out = Vec::with_capacity(chosen.len());
		for (row, verdict) in chosen.into_iter().zip(judged) {
			match verdict {
				CapVerdict::Runs => out.push(row),
				CapVerdict::Waits { asset, in_flight, would } => {
					let why = format!("This refresh waits for a later round: the operator is refreshing as much of this asset as it \
						takes on at once, and takes more as earlier refreshes come back. Nothing is lost meanwhile. (Asset {}: {} of a \
						cap of {} in flight; this refresh would take it to {}.)", asset, in_flight, caps[&asset], would);
					self.wait_for(&row, &why).await?;
				},
			}
		}
		Ok((out, sets))
	}

	/// Of `chosen`, every participation but those of a set the in-flight cap
	/// took together ([`Rounds::within_cap`]) that has lost a member since
	/// (to the wallet's funds, a re-run's tie, the batch, a take the node
	/// refused in a fill round): the cap credited
	/// each member with a node that comes back only once all of them run,
	/// so the rest of the set waits for a round that takes it whole, and
	/// none of it is fronted on a return that does not come.
	async fn whole_sets(&self, chosen: Vec<ParticipationRow>, sets: &[Vec<[u8; 32]>]) -> Result<Vec<ParticipationRow>, RoundError> {
		let broken = broken_sets(&chosen.iter().map(|r| r.id).collect(), sets);
		if broken.is_empty() {
			return Ok(chosen);
		}
		let mut out = Vec::with_capacity(chosen.len());
		for row in chosen {
			if broken.contains(&row.id) {
				self.wait_for(&row, SET_WAITS).await?;
			} else {
				out.push(row);
			}
		}
		Ok(out)
	}

	/// [`holding_back`] in this server's store.
	pub async fn holding_back(&self, leaf_ids: &[[u8; 32]]) -> Result<Vec<([u8; 32], u64)>, StoreError> {
		holding_back(&self.store, leaf_ids, &self.active).await
	}

	/// The coins `row` names as payments arriving (`arriving`) that the
	/// operator's own records bear out, each on its own: one of its inputs
	/// ([`named_arriving`]), out of round (a reassignment's or a fill's
	/// coin), that a transfer paid to it from another's mailbox
	/// ([`Store::paid_by_another`]). A name they do not bear out (the
	/// wallet's own change, a round's coin) is logged and judged as any coin;
	/// it takes nothing from the others, which keep their lane.
	async fn arriving_coins(&self, row: &ParticipationRow) -> Result<HashSet<[u8; 32]>, RoundError> {
		let mut out = HashSet::new();
		for id in named_arriving(row) {
			let out_of_round = match self.store.leaf(&id).await? {
				Some(l) => CoinRecord::from_bytes(&l.record).is_ok_and(|r| matches!(r, CoinRecord::Transfer(_) | CoinRecord::Fill(_))),
				None => false,
			};
			if out_of_round && self.store.paid_by_another(&id).await? {
				out.insert(id);
			} else {
				log::warn!("participation {} names {} as arriving, which the operator's records do not show paid to it by another: \
					judged as any coin", crate::signer::hex(&row.id), crate::signer::hex(&id));
			}
		}
		Ok(out)
	}

	/// Records why `row` waits.
	async fn wait_for(&self, row: &ParticipationRow, why: &str) -> Result<(), RoundError> {
		if row.waiting.as_deref() != Some(why) {
			log::warn!("participation {} waits: {}", crate::signer::hex(&row.id), why);
		}
		self.store.set_waiting(&row.id, Some(why)).await?;
		Ok(())
	}

	/// The smallest leaf a batch of `asset` holding `specs` publishes: the
	/// operator's smallest leaf now, or the smallest of `specs` when that is
	/// less. Each leaf was within the bounds when its participation was
	/// taken; a smallest leaf set as a value moves with the asset's rate
	/// since, and the builder refuses a leaf below the batch's smallest.
	fn tree_min_leaf(params: &Params, asset: &AssetId, specs: &[LeafSpec]) -> u64 {
		let least = specs.iter().map(|l| l.value).min().unwrap_or(1);
		params.min_leaf(asset).unwrap_or(1).min(least).max(1)
	}

	/// The leaf `o` of `row` wants, as the tree builder takes it.
	fn spec(row: &ParticipationRow, o: &crate::store::ParticipationOutput) -> Result<LeafSpec, RoundError> {
		match &o.kind {
			WantedKind::Leaf { template, owner_key, owner_nonce, exit_delay_units, operator_nonce, htlc, order, landing, channel, claim } => Ok(LeafSpec {
				claim: claim.clone(),
				template: template.parse::<Template>().map_err(|e| RoundError::Internal(e.to_string()))?,
				owner: elements::secp256k1_zkp::XOnlyPublicKey::from_slice(owner_key).map_err(|e| RoundError::Internal(e.to_string()))?,
				value: o.value,
				owner_nonce: *owner_nonce,
				operator_nonce: *operator_nonce,
				exit_delay: RelativeTime::from_units(*exit_delay_units).map_err(|e| RoundError::Internal(e.to_string()))?,
				unlock_hash: row.unlock_hash,
				htlc: *htlc,
				order: *order,
				landing: *landing,
				channel: *channel,
			}),
			WantedKind::Offboard { .. } => Err(RoundError::Internal("an offboard is not a leaf".into())),
		}
	}

	/// The expiries of a round built at `now`.
	fn expiries(&self, now: MedianTime) -> Result<Vec<MedianTime>, RoundError> {
		(1..=self.config.steps as u32)
			.map(|k| MedianTime::from_consensus(now.to_consensus_u32() + k * self.config.lifetime))
			.collect::<Result<_, _>>().map_err(|e| RoundError::Internal(e.to_string()))
	}

	/// Builds, checks, records and broadcasts the round of `chosen`, spending
	/// every coin of `ties` a participation of `chosen` needs, and filling
	/// `fills`: the order at input `k` credited at output `2k` and resting
	/// again at `2k+1` (or, filled whole, an output of another asset there),
	/// the batches after them.
	async fn build_from(
		&self,
		chosen: &[ParticipationRow],
		fills: &[PlannedFill],
		now: MedianTime,
		ties: &[Tie],
		cache: Option<&mut InFlightPassCache>,
	) -> Result<Option<Built>, RoundError>
	{
		let p = self.params.clone();
		let s = p.operator;

		// The leaves of each batch ([`Rounds::batches_of`]), and the offboards.
		let rows: Vec<&ParticipationRow> = chosen.iter().collect();
		let plan = self.batches_of(&rows, now, ties.len()).await?;
		let mut groups: Vec<(AssetId, Vec<Planned>)> = Vec::with_capacity(plan.len());
		for b in &plan {
			let mut leaves = Vec::with_capacity(b.leaves.len());
			for (k, j) in &b.leaves {
				leaves.push(Planned { participation: *k, output: *j as u16, spec: Self::spec(&chosen[*k], &chosen[*k].outputs[*j])? });
			}
			groups.push((b.asset, leaves));
		}
		let mut offboards: Vec<PlannedOffboard> = vec![];
		for (k, row) in chosen.iter().enumerate() {
			for (j, o) in row.outputs.iter().enumerate() {
				let asset = AssetId::from_byte_array(o.asset);
				match &o.kind {
					WantedKind::Leaf { .. } => {},
					WantedKind::Offboard { script, margin, reclaim_delay_units } => {
						let policy = OffboardPolicy {
							unlock_hash: row.unlock_hash,
							destination: ExplicitOutput::new(asset, o.value, elements::Script::from(script.clone())),
							operator: s,
							reclaim_delay: RelativeTime::from_units(*reclaim_delay_units).map_err(|e| RoundError::Internal(e.to_string()))?,
						};
						offboards.push(PlannedOffboard { participation: k, output: j as u16, policy, margin: *margin });
					},
				}
			}
		}

		// A round of an issuer-operated asset mints what it pays in the asset
		// ([`crate::issuer`]): the limiter's coin at input 0, its successor at
		// output 0. It fills no order: the orders would hold the low inputs.
		let round_asset = groups.first().map(|g| g.0).or_else(|| offboards.first().map(|o| o.policy.destination.asset));
		let issuer = round_asset.and_then(|a| p.assets.get(&a).and_then(|x| x.issuer).map(|i| (a, i)));
		if issuer.is_some() && !fills.is_empty() {
			return Err(RoundError::Internal("an issuer-operated asset's round fills no on-chain order".into()));
		}
		let minted = issuer.map(|(a, _)| a);
		// Outputs 0..2n-1 are the orders', or output 0 the limiter's
		// successor; the batches start after them.
		let base = 2 * fills.len() as u32 + minted.is_some() as u32;

		// The fee asset: the round's own, when the node accepts it and it is
		// one of the operator's fee assets (and not paused under supervision),
		// else the first of those the node accepts; never an asset the round
		// mints, of which the operator keeps nothing.
		let mut fee_assets: Vec<AssetId> = vec![];
		for a in p.fee_assets().into_iter().filter(|a| Some(*a) != minted) {
			if !self.wallet.asset_paused(a).await? {
				fee_assets.push(a);
			}
		}
		let mut floors: BTreeMap<AssetId, Option<u64>> = BTreeMap::new();
		let round_assets: Vec<AssetId> = groups.iter().map(|g| g.0).chain(offboards.iter().map(|o| o.policy.destination.asset)).collect();
		for a in round_assets.iter().chain(fee_assets.iter()) {
			if !floors.contains_key(a) {
				let f = self.floor(*a).await?;
				floors.insert(*a, f);
			}
		}
		let accepted = |a: &AssetId| floors.get(a).copied().flatten().is_some();
		let fee_asset = fee_assets.iter().find(|a| round_assets.contains(a) && accepted(a))
			.or_else(|| fee_assets.iter().find(|a| accepted(a)))
			.copied()
			.ok_or_else(|| RoundError::NoFeeAsset(format!("asset(s) {:?}, fee assets {:?}", round_assets, fee_assets)))?;
		let fee_floor = floors[&fee_asset].expect("accepted");
		let connector = AssetAmount::new(fee_asset, fees::atoms_for(fee_floor, issuance_vsize(s, fee_asset), fees::MULTIPLE).max(1));

		// The schedule's times and each batch's reserve rule.
		let expiries = self.expiries(now)?;
		let reserves: BTreeMap<AssetId, ReserveRule> = groups.iter().map(|g| &g.0).map(|a| (*a, match floors[a] {
			Some(f) => ReserveRule::FeeRate { floor_per_kvb: f, multiple: fees::MULTIPLE },
			None => ReserveRule::Fixed { node: 1, entry: 1 },
		})).collect();
		let (radix, chain, delegated_reclaim) = (self.config.radix, p.chain, self.config.delegated_reclaim);

		// The transaction: the wallet issues the tokens, the trees are built
		// on them.
		// The coins that keep this round apart from every lost round of a
		// participation it runs again.
		let mut lost = BTreeSet::new();
		for row in chosen.iter().filter(|r| r.attempt > 0) {
			lost.extend(self.lost_rounds(&row.id).await?);
		}
		let ties: Vec<&Tie> = ties.iter().filter(|t| lost.contains(&t.replaces)).collect();
		let mut forced: Vec<WalletCoin> = vec![];
		for t in &ties {
			if !forced.iter().any(|c| (c.txid, c.vout) == (t.coin.txid, t.coin.vout)) {
				forced.push(t.coin.clone());
			}
		}
		if let Some(l) = lost.iter().find(|l| !ties.iter().any(|t| t.replaces == **l)) {
			return Err(RoundError::Internal(format!("no coin keeps the round apart from lost round {}", l)));
		}
		// The mint: exactly what the round pays in the asset, from the
		// limiter's coin, which must allow it.
		let mut foreign = vec![];
		let mut successor = None;
		let mut mint = None;
		if let Some((asset, i)) = &issuer {
			let rows: Vec<&ParticipationRow> = chosen.iter().collect();
			let amount = self.pays(&rows, now).await?.get(asset).copied().unwrap_or(0);
			let room = match self.mint_room(*asset).await? {
				Some(Ok(r)) => r,
				Some(Err(why)) => return Err(RoundError::MintWaits(why)),
				None => return Err(RoundError::Internal("an issuer-operated asset with no limiter".into())),
			};
			if let Some(why) = room.wait(&i.limiter, amount) {
				return Err(RoundError::MintWaits(why));
			}
			let next = i.limiter.mint(room.now.state, room.age, amount).map_err(|e| RoundError::MintWaits(e.to_string()))?;
			let token_amount = room.now.txout.value.explicit().ok_or_else(|| RoundError::Internal("the limiter's coin hides its value".into()))?;
			foreign.push(Foreign {
				outpoint: room.now.coin,
				txout: room.now.txout.clone(),
				witness: MINT_WITNESS.iter().map(|n| vec![0; *n]).collect(),
				sequence: arca_covenant::limiter::age_sequence(room.age),
				issuance: Some(arca_covenant::limiter::reissuance(i.entropy, amount)),
			});
			successor = Some(ExplicitOutput::new(i.limiter.token, token_amount, i.limiter.script_pubkey(next)));
			mint = Some((*asset, *i, room, amount, next));
		}
		// Each order's input, first, and the outputs its FILL leaf reads: the
		// credit at 2k, and at 2k+1 the order resting again or, for a full
		// fill, an output to the operator in the asset the order is paid in.
		let mut fill_outputs = vec![];
		for f in fills {
			foreign.push(Foreign::spent_by_script(f.order, ExplicitOutput::new(f.terms.asset_a, f.locked, f.terms.script_pubkey()).txout(),
				f.terms.witness()));
			fill_outputs.push(f.plan.credit.clone());
			fill_outputs.push(match &f.plan.rest {
				Some(rest) => rest.clone(),
				None => ExplicitOutput::new(f.terms.asset_b, gap_value(f.terms.asset_b, fee_asset), self.wallet.change_script().await?),
			});
		}
		// Each batch's kind, chosen before the tokens: a tree or an
		// accumulator batch.
		// A holder's own batch is a tree, so that it can be reclaimed.
		let kinds: Vec<BatchKind> = groups.iter().zip(&plan)
			.map(|((a, leaves), b)| self.kind_for(b.tree, a, &leaves.iter().map(|l| l.spec.clone()).collect::<Vec<_>>()))
			.collect();
		// A batch without a sweep issues no token: its output alone, where a
		// batch with one is followed by its token's atom.
		let no_sweep = self.config.no_sweep;
		let stride: u32 = if no_sweep { 1 } else { 2 };
		let mut staker_fee_claim_id: Option<[u8; 32]> = None;
		let mut claimed_staker_fees: Vec<(AssetId, u64)> = Vec::new();
		if p.staker_fee_bps > 0 {
			let mut excluded_assets: Vec<[u8; 32]> = p.assets.all().into_iter()
				.filter(|(_, ap)| ap.issuer.is_some())
				.map(|(a, _)| a.into_inner().to_byte_array())
				.collect();
			if let Some(m) = minted {
				let raw = m.into_inner().to_byte_array();
				if !excluded_assets.contains(&raw) {
					excluded_assets.push(raw);
				}
			}
			const PAGE_SIZE: usize = 64;
			let mut page = self.store.pending_staker_fee_assets(&excluded_assets, PAGE_SIZE).await?;
			if !page.is_empty() {
				let mut round_need = if fills.is_empty() {
					self.pays(&rows, now).await?
				} else {
					self.fill_pays(&rows, now).await?
				};
				let conn_entry = round_need.entry(connector.asset).or_default();
				*conn_entry = conn_entry.saturating_add(connector.amount);
				let mut budgets = Vec::new();
				loop {
					let ids: Vec<_> = page.iter().map(|(a, _)| AssetId::from_byte_array(*a)).collect();
					let balances = self.wallet.balance_of(&ids).await?;
					crate::staker_fee::add_fundable_assets(&mut budgets, &page, &balances, &round_need);
					if budgets.len() == crate::staker_fee::MAX_STAKER_FEE_ASSETS_PER_ROUND || page.len() < PAGE_SIZE {
						break;
					}
					excluded_assets.extend(page.into_iter().map(|(asset, _)| asset));
					page = self.store.pending_staker_fee_assets(&excluded_assets, PAGE_SIZE).await?;
				}
				if !budgets.is_empty() {
					let mut cid = [0u8; 32];
					rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut cid);
					let raw_claimed = self.store
						.claim_staker_fees(&cid, &budgets, crate::staker_fee::MAX_STAKER_FEE_ROWS_PER_ASSET)
						.await?;
					if !raw_claimed.is_empty() {
						claimed_staker_fees = raw_claimed.into_iter()
							.map(|(a, v)| (AssetId::from_byte_array(a), v))
							.collect();
						staker_fee_claim_id = Some(cid);
					}
				}
			}
		}
		let drip_spk = &p.staker_fee_drip_script;
		let (built, trees) = loop {
			let drip = crate::staker_fee::drip_outputs(&claimed_staker_fees, drip_spk);
			let res = self.wallet.build_round(if no_sweep { 0 } else { groups.len() }, fee_asset, connector, &forced, &foreign, minted, |tokens| {
				let mut outputs: Vec<ExplicitOutput> = successor.iter().cloned().collect();
				outputs.extend(fill_outputs.iter().cloned());
				let mut trees = vec![];
				for (bi, (asset, leaves)) in groups.iter().enumerate() {
					let token = tokens.get(bi).copied();
					let schedule = self.schedule_for(token, &expiries)?;
					let specs: Vec<LeafSpec> = leaves.iter().map(|l| l.spec.clone()).collect();
					// An issuer-operated asset's batch is burn-only.
					let params = TreeParams {
						asset: *asset, chain, schedule, burn: Some(*asset) == minted, delegated_reclaim, radix, reserve: reserves[asset],
						min_leaf: Self::tree_min_leaf(&p, asset, &specs),
					};
					let tree = Batch::build(kinds[bi], params.clone(), &specs).map_err(|e| format!("the batch of asset {}: {}", asset, e))?;
					outputs.push(tree.batch_output());
					match (tree.clock0_script_pubkey(), token) {
						(Some(clock0), Some(token)) => outputs.push(ExplicitOutput::new(token, 1, clock0)),
						(None, None) => {},
						_ => return Err(format!("the batch of asset {} and its token do not agree", asset)),
					}
					trees.push((tree, params));
				}
				for o in &offboards {
					outputs.push(o.policy.output(o.margin));
				}
				outputs.extend(drip);
				Ok((outputs, trees))
			}).await;
			match res {
				Ok(ok) => break ok,
				Err(WalletError::Insufficient { asset: short, .. })
					if claimed_staker_fees.iter().any(|(a, _)| *a == short) =>
				{
					let cid = staker_fee_claim_id.as_ref().expect("drip outputs have a claim");
					self.store.defer_staker_fee_asset(cid, &short.into_inner().to_byte_array()).await?;
					claimed_staker_fees.retain(|(a, _)| *a != short);
					if claimed_staker_fees.is_empty() {
						staker_fee_claim_id = None;
					}
					log::info!("round deferred staker fee flush for asset {} until wallet liquidity finalizes", short);
				},
				Err(e) => {
					if let Some(cid) = &staker_fee_claim_id {
						if let Err(re) = self.store.release_staker_fees_claim(cid).await {
							log::error!("releasing staker fee claim after round build failure: {}", re);
						}
					}
					return Err(e.into());
				},
			}
		};
		let mut tx = built.tx.clone();
		let txid = tx.txid();
		let c = built.connector_vout.expect("a round has a connector");
		let claim_to_release = staker_fee_claim_id;
		let release = |e: RoundError| async move {
			if let Err(w) = self.wallet.release(&txid).await {
				log::error!("round {}: its coins could not be freed: {}", txid, w);
			}
			if let Some(cid) = &claim_to_release {
				if let Err(s) = self.store.release_staker_fees_claim(cid).await {
					log::error!("round {}: its staker fee accruals could not be released: {}", txid, s);
				}
			}
			Err::<Option<Built>, RoundError>(e)
		};
		// The mint, signed by the signer once the round is whole: it checks
		// every unit of the asset goes to a burn-only batch or an offboard it
		// rebuilds, and the limiter's tool signs over the whole transaction.
		// The wallet's signatures are made already; neither covers the
		// other's witness.
		if let Some((asset, i, room, amount, _)) = &mint {
			let mut batches = vec![];
			for (k, ((tree, params), (_, leaves))) in trees.iter().zip(&groups).enumerate() {
				let specs: Vec<LeafSpec> = leaves.iter().map(|l| l.spec.clone()).collect();
				if tree.kind() != BatchKind::Tree {
					return release(RoundError::Internal("an issuer-operated asset's batch is a tree".into())).await;
				}
				match crate::issuer::WireBatch::of(base + stride * k as u32, params, &specs) {
					Ok(b) => batches.push(b),
					Err(e) => return release(RoundError::Internal(e)).await,
				}
			}
			let offs = offboards.iter().enumerate()
				.map(|(k, o)| crate::issuer::WireOffboard::of(base + stride * trees.len() as u32 + k as u32, &o.policy, o.margin)).collect();
			let req = crate::issuer::WireReissue::new(&tx, &built.prevouts, *asset, i.entropy, room.now.state, batches, offs);
			match self.signer.reissue(&req).await {
				Ok(w) => tx.input[0].witness.script_witness = w,
				Err(e) => return release(RoundError::Mint(e.to_string())).await,
			}
			let paid: u64 = tx.output.iter().filter(|o| o.asset.explicit() == Some(*asset)).filter_map(|o| o.value.explicit()).sum();
			if paid != *amount {
				return release(RoundError::Check(format!("the round mints {} of asset {} and pays {} of it", amount, asset, paid))).await;
			}
		}

		// Checked as a wallet would check it.
		let accept = WalletPolicy {
			min_exit_delay: p.min_exit_delay,
			max_exit_delay: p.max_exit_delay,
			..if no_sweep { WalletPolicy::no_sweep(chain, s, now) } else { WalletPolicy::new(chain, s, now) }
		};
		let mut new_batches = vec![];
		for (i, ((batch, tp), (asset, leaves))) in trees.iter().zip(&groups).enumerate() {
			let vout = base + stride * i as u32;
			// Each leaf's id, script and record, as its owner's wallet checks
			// it: a tree leaf's path, or an accumulator leaf's slot.
			let mut checked: Vec<(LeafId, Script, Result<Vec<u8>, String>)> = Vec::with_capacity(leaves.len());
			let mut failed = None;
			match batch {
				Batch::Tree(tree) => for (j, record) in tree.records().into_iter().enumerate() {
					match record.validate_round(&tx, &accept) {
						Ok(v) if v.batch_vout == vout =>
							checked.push((v.leaf_id, v.branch.leaf.script_pubkey(), record.to_bytes().map_err(|e| e.to_string()))),
						Ok(v) => failed = failed.or(Some(format!("batch {} is at output {}, not {}", i, v.batch_vout, vout))),
						Err(e) => failed = failed.or(Some(format!("leaf {} of batch {}: {}", j, i, e))),
					}
				},
				Batch::Accumulator(acc) => for (j, record) in acc.records().into_iter().enumerate() {
					match record.validate_round(&tx, &accept) {
						Ok(v) if v.batch_vout == vout =>
							checked.push((v.leaf_id, v.leaf.script_pubkey(), record.to_bytes().map_err(|e| e.to_string()))),
						Ok(v) => failed = failed.or(Some(format!("batch {} is at output {}, not {}", i, v.batch_vout, vout))),
						Err(e) => failed = failed.or(Some(format!("leaf {} of batch {}: {}", j, i, e))),
					}
				},
			}
			if let Some(why) = failed {
				return release(RoundError::Check(why)).await;
			}
			let mut new_leaves = vec![];
			for (j, ((leaf_id, leaf_spk, record), l)) in checked.into_iter().zip(leaves).enumerate() {
				let row = &chosen[l.participation];
				let record = match record {
					Ok(b) => b,
					Err(e) => return release(RoundError::Internal(e)).await,
				};
				new_leaves.push(NewBatchLeaf {
					coin: NewCoin {
						leaf_id: leaf_id.0,
						kind: LeafKind::Batch,
						asset: asset.into_inner().to_byte_array(),
						value: l.spec.value,
						owner_key: l.spec.owner.serialize(),
						script_pubkey: leaf_spk.to_bytes(),
						hops: 0,
						record: vec![],
						state: LeafState::Pending,
						// Promised to the participation when it took its
						// operator nonce.
						salt: arca_covenant::leaf::leaf_salt(&l.spec.owner_nonce, &l.spec.operator_nonce),
						promised_to: Some(row.id),
						// Taken when the participation was accepted.
						operator_nonce: None,
						scripts: vec![NewScript { script_pubkey: leaf_spk.to_bytes(), kind: ScriptKind::Leaf }],
						maker_coin: false,
					},
					idx: j as u32,
					participation_id: row.id,
					output_idx: l.output,
					attempt: row.attempt,
					template: l.spec.template.to_string(),
					owner_key: l.spec.owner.serialize(),
					owner_nonce: l.spec.owner_nonce,
					operator_nonce: l.spec.operator_nonce,
					exit_delay_units: l.spec.exit_delay.units(),
					value: l.spec.value,
					unlock_hash: l.spec.unlock_hash,
					record,
				});
			}
			// Every node and entry, so their outputs are seen once unrolled:
			// an accumulator batch has no nodes, and each exit pays an entry.
			let mut scripts = vec![];
			if let Batch::Tree(tree) = batch {
				for (level, nodes) in tree.levels().iter().enumerate() {
					for (k, nd) in nodes.iter().enumerate() {
						scripts.push(NewTreeScript {
							script_pubkey: nd.output().script_pubkey.to_bytes(), kind: TreeScriptKind::Node,
							level: level as i16, idx: k as u32, value: nd.value,
						});
					}
				}
			}
			for (k, l) in batch.leaves().iter().enumerate() {
				scripts.push(NewTreeScript {
					script_pubkey: l.entry.script_pubkey().to_bytes(), kind: TreeScriptKind::Entry,
					level: -1, idx: k as u32, value: l.entry_value,
				});
			}
			new_batches.push(NewBatch {
				batch: BatchRow {
					round_id: 0,
					vout,
					asset: asset.into_inner().to_byte_array(),
					value: batch.batch_output().value,
					token: tp.schedule.token.into_inner().to_byte_array(),
					// A batch without a sweep has no token output: its own
					// output stands in, and no token was issued, so the
					// round's first input of the operator's stands in for
					// the issuer. Neither is read for such a batch.
					token_vout: if no_sweep { vout } else { vout + 1 },
					issuer: if no_sweep {
						(tx.input[foreign.len()].previous_output.txid.to_byte_array(), tx.input[foreign.len()].previous_output.vout)
					} else {
						(tx.input[foreign.len() + i].previous_output.txid.to_byte_array(), tx.input[foreign.len() + i].previous_output.vout)
					},
					schedule: tp.schedule.encode(),
					burn: tp.burn,
					radix: if batch.kind() == BatchKind::Tree { tp.radix as u16 } else { 0 },
					reserve: match tp.reserve {
						ReserveRule::FeeRate { floor_per_kvb, multiple } => StoredReserve::FeeRate { floor_per_kvb, multiple },
						ReserveRule::Fixed { node, entry } => StoredReserve::Fixed { node, entry },
					},
					min_leaf: tp.min_leaf,
					kind: batch.kind(),
					delegated_reclaim: tp.delegated_reclaim,
					// Claim leaves rest in a batch of their own for each
					// deadline (`Self::batch_plan`), so one deadline holds for
					// all of them.
					collect_mtp: no_sweep.then(|| p.collect_mtp(now.to_consensus_u32(),
						leaves.iter().filter_map(|l| l.spec.claim.as_ref().map(|c| c.deadline.to_consensus_u32())).max())),
				},
				leaves: new_leaves,
				scripts,
			});
		}
		if let Err(e) = (ConnectorPolicy { operator: s }).check(&tx, c) {
			return release(RoundError::Check(e.to_string())).await;
		}
		// Each order as its FILL leaf reads the round: at input k, its credit
		// at 2k, at 2k+1 what was planned, the fill and the credit the take
		// was accepted for; and no batch output at an index any order reads.
		for (k, f) in fills.iter().enumerate() {
			if tx.input[k].previous_output != f.order || tx.input[k].witness.script_witness != f.terms.witness() {
				return release(RoundError::Check(format!("input {} is not order {} with its FILL witness", k, outpoint_text(&f.order)))).await;
			}
			let got = match f.terms.check(&tx, k, f.locked) {
				Ok(g) => g,
				Err(e) => return release(RoundError::Check(e.to_string())).await,
			};
			if (got.filled, got.remainder, got.credited) != (f.plan.filled, f.plan.remainder, f.plan.credit.value) {
				return release(RoundError::Check(format!("order {} at input {} fills {} and rests {} with a credit of {}; the take asked {}, {} \
					and {}", outpoint_text(&f.order), k, got.filled, got.remainder, got.credited, f.plan.filled, f.plan.remainder,
					f.plan.credit.value))).await;
			}
			let at = |i: u32| ExplicitOutput::from_txout(&tx.output[i as usize]);
			if at(2 * k as u32).as_ref() != Some(&f.plan.credit) || at(2 * k as u32 + 1).as_ref() != Some(&fill_outputs[2 * k + 1]) {
				return release(RoundError::Check(format!("outputs {} and {} are not order {}'s credit and what it planned at its 2k+1",
					2 * k, 2 * k + 1, outpoint_text(&f.order)))).await;
			}
		}
		for b in &new_batches {
			if b.batch.vout < base {
				return release(RoundError::Check(format!("a batch output at {}, among the outputs the orders read", b.batch.vout))).await;
			}
		}
		let mut new_offboards = vec![];
		for (k, o) in offboards.iter().enumerate() {
			let vout = base + stride * trees.len() as u32 + k as u32;
			match o.policy.find(&tx) {
				Ok(v) if v == vout => {},
				Ok(v) => return release(RoundError::Check(format!("offboard {} is at output {}, not {}", k, v, vout))).await,
				Err(e) => return release(RoundError::Check(format!("offboard {}: {}", k, e))).await,
			}
			let row = &chosen[o.participation];
			new_offboards.push(NewOffboard {
				vout, participation_id: row.id, output_idx: o.output, attempt: row.attempt, value: tx.output[vout as usize].value.explicit().unwrap_or(0),
			});
		}
		let first_drip = (base + stride * trees.len() as u32) as usize + offboards.len();
		let verified_drips = match crate::staker_fee::verified_drips(&tx.output, first_drip, &claimed_staker_fees, drip_spk) {
			Ok(paid) => paid,
			Err(e) => return release(RoundError::Check(e)).await,
		};
		if tx.lock_time != elements::LockTime::ZERO {
			return release(RoundError::Check("the lock time is not 0".into())).await;
		}
		let probe = tx.clone();
		match self.finality.call(move |src| src.test_accept(&probe)).await {
			Ok((true, _, _)) => {},
			Ok((false, reason, _)) => return release(RoundError::Refused(reason.unwrap_or_default())).await,
			Err(e) => return release(RoundError::Chain(e.to_string())).await,
		}

		// A round that fills orders, or without a sweep runs any participation
		// giving up coins (batches or offboards), waits, built, for its
		// participations' forfeits ([`Self::forfeits_ready`]); any other goes
		// out at once.
		let waits = !fills.is_empty() || (no_sweep && chosen.iter().any(|r| !r.inputs.is_empty()));
		let signer_head = match self.store.signer_head_signed().await {
			Ok(h) => h,
			Err(e) => return release(e.into()).await,
		};
		// Recorded, then broadcast.
		let new = NewRound {
			txid: txid.to_byte_array(),
			tx: serialize(&tx),
			fee_asset: fee_asset.into_inner().to_byte_array(),
			fee: built.fee.amount,
			created_mtp: now.to_consensus_u32(),
			connector: (c, connector.asset.into_inner().to_byte_array(), connector.amount,
				connector_asset(txid, c).into_inner().to_byte_array()),
			batches: new_batches,
			offboards: new_offboards,
			participations: chosen.iter().map(|r| (r.id, r.attempt)).collect(),
			signer_head,
			reruns: ties.iter().map(|t| NewRerun {
				replaces: t.replaces, tie: (t.coin.txid, t.coin.vout), via: t.via.map(|v| v.to_byte_array()),
			}).collect(),
			fills: fills.iter().enumerate().flat_map(|(k, f)| f.participations.iter().map(move |j| NewRoundFill {
				k: k as u32, participation_id: chosen[*j].id, attempt: chosen[*j].attempt,
			})).collect(),
			mint: mint.as_ref().map(|(asset, _, room, amount, next)| MintRow {
				round_id: 0,
				asset: asset.into_inner().to_byte_array(),
				coin: (room.now.coin.txid.to_byte_array(), room.now.coin.vout),
				minted: room.now.state.minted,
				elapsed: room.now.state.elapsed,
				age: room.age,
				amount: *amount,
				next_minted: next.minted,
				next_elapsed: next.elapsed,
			}),
			held: waits,
		};
		let claim = staker_fee_claim_id.as_ref().map(|id| (id, verified_drips.as_slice()));
		let round_id = match self.store.insert_round_with_staker_fees(&new, claim).await {
			Ok(id) => id,
			Err(e) => return release(e.into()).await,
		};
		if !claimed_staker_fees.is_empty() {
			log::info!("round {} ({}): flushing {} staker fee drip output(s)", round_id, txid, claimed_staker_fees.len());
		}
		if let Some(cache) = cache {
			cache.invalidate(given_assets(chosen));
		}
		let broadcast = if !waits {
			self.submit(round_id, &tx, built.fee).await?
		} else {
			"held: it is broadcast once every participation in it has handed over its forfeits".to_string()
		};
		let batches: Vec<(AssetId, u32, usize)> = groups.iter().enumerate().map(|(i, (a, l))| (*a, base + stride * i as u32, l.len())).collect();
		log::info!("round {} ({}): {} batch(es), {} offboard(s), {} participation(s), {} order(s) filled, {} vB, fee {} of {}: {}",
			round_id, txid, batches.len(), offboards.len(), chosen.len(), fills.len(), tx.vsize(), built.fee.amount, fee_asset, broadcast);
		for (k, f) in fills.iter().enumerate() {
			log::info!("round {}: order {} at input {}, filled by {} for {} take(s), its credit of {} at output {}, {} at output {}", round_id,
				outpoint_text(&f.order), k, f.plan.filled, f.participations.len(), f.plan.credit.value, 2 * k,
				if f.plan.rest.is_some() { "the order resting again" } else { "an output of another asset" }, 2 * k + 1);
		}
		for row in chosen {
			self.store.set_waiting(&row.id, None).await?;
		}
		Ok(Some(Built {
			round_id, tx, batches, offboards: offboards.len(), participations: chosen.len(), connector_vout: c,
			fills: fills.iter().map(|f| f.order).collect(), broadcast,
		}))
	}

	/// Hands the recorded round `round_id` to the nursery.
	async fn submit(&self, round_id: i64, tx: &Transaction, fee: AssetAmount) -> Result<String, RoundError> {
		let result = self.nursery.submit(tx, NurseryKind::Round, Some(fee)).await
			.map_err(|e| RoundError::Internal(format!("the nursery: {}", e)))?;
		self.store.set_round_state(round_id, RoundState::Built, RoundState::Broadcast).await?;
		Ok(result)
	}

	/// One pass: a round recorded but never handed to the nursery goes to
	/// it; a round held as lost that is final in the chain again is restored
	/// ([`Self::restore`]); one the nursery found lost is retired; one the
	/// finality service calls final is marked final, and the new leaves of
	/// its released participations are credited; one no longer final goes
	/// back to broadcast, its leaves uncredited. Then every participation
	/// whose forfeits are overdue expires, and every pending participation
	/// with a coin past its exit deadline is voided.
	pub async fn pass(&self) -> Result<(), RoundError> {
		let mut laps = Laps::start("pass");
		let going_out = self.going_out.lock().await;
		laps.lap("wait to go out");
		for r in self.store.rounds_in(RoundState::Built).await? {
			let fills = !self.store.round_fills(r.round_id).await?.is_empty();
			let held = fills || self.store.round_held(r.round_id).await?;
			if fills {
				// A round that fills orders goes out only with every order of
				// it unspent: each is checked again at the node first, and
				// one taken meanwhile drops the round unbroadcast.
				match self.orders_now(&r).await? {
					OrdersNow::Rest => {},
					OrdersNow::Wait(why) => {
						log::warn!("round {} ({}) waits before it goes out: {}", r.round_id, Txid::from_byte_array(r.txid), why);
						continue;
					},
					// An order spent by the round itself: the node holds the
					// round, handed to it before it was recorded as broadcast
					// (the server stopped in between). It is broadcast, and
					// goes on as any broadcast round.
					OrdersNow::Taken(_) if self.node_holds(&r).await? => {
						self.store.set_round_state(r.round_id, RoundState::Built, RoundState::Broadcast).await?;
						log::warn!("round {} ({}) is held by the node: recorded as broadcast", r.round_id, Txid::from_byte_array(r.txid));
						continue;
					},
					OrdersNow::Taken(voids) => {
						self.drop_held_round(&r, &voids).await?;
						continue;
					},
				}
			}
			// A held round goes out once every participation in it has
			// handed over its forfeits, and is dropped, unbroadcast, when one
			// has not within the window.
			if held && !self.forfeits_ready(&r).await? {
				continue;
			}
			let tx: Transaction = deserialize(&r.tx).map_err(|e| RoundError::Internal(e.to_string()))?;
			let fee = AssetAmount::new(AssetId::from_byte_array(r.fee_asset), r.fee);
			let answer = self.submit(r.round_id, &tx, fee).await?;
			// Not for a round with an input someone else can spend (an
			// order, a mint limiter's coin): its participations run again if
			// it is lost that way, but not one whose forfeit the signer has
			// co-signed ([`Store::round_wakes_fill`]).
			if self.store.round_wakes_fill(r.round_id).await? {
				self.fill_due.notify_one();
			}
			// An order taken between that check and the node's answer: the
			// node refused the round, and it is resolved from the node's view
			// of its orders at once.
			if fills && answer != "accepted" {
				if let Some(r) = self.store.round(r.round_id).await? {
					self.refused_fill_round(&r).await?;
				}
			}
		}
		drop(going_out);
		laps.lap("go out");
		// A round held as lost that is final again, before anything is
		// retired: the parent chain decides which round stands. Skip lost rounds
		// already proven dead under the current verified steady finality epoch
		// (unless they appear in `tx_block`, which the SQL query always returns).
		let lost_gen_before = self.finality.disconnect_gen();
		let (lost_floor, lost_epoch) = self.finality.verify_steady_explicit_floor().await;
		let lost_anchor_ok = self.finality.anchor_ok();
		let lost_can_cache = lost_anchor_ok
			&& lost_epoch != 0
			&& (lost_floor.is_some() || self.finality.config().certification == Certification::NotOnThisChain);
		let (lost_gen, skip_void_ids): (u64, Vec<i64>) = {
			let guard = self.dead_lost_rounds.lock().unwrap_or_else(|e| e.into_inner());
			let ids = if lost_can_cache && guard.0 == lost_epoch {
				guard.2.iter().copied().collect()
			} else {
				Vec::new()
			};
			(guard.1, ids)
		};
		let lost = self.store.rounds_lost_actionable(&skip_void_ids).await?;
		if !lost.is_empty() {
			let lost_txids: Vec<Txid> = lost.iter().map(|r| Txid::from_byte_array(r.txid)).collect();
			let lost_raw: Vec<[u8; 32]> = lost.iter().map(|r| r.txid).collect();
			let lost_statuses = self.finality.statuses_with_steady_floor(&lost_txids).await
				.map_err(|e| RoundError::Chain(e.to_string()))?;
			let lost_ids: Vec<i64> = lost.iter().map(|r| r.round_id).collect();
			let held_lost = self.store.rounds_held(&lost_ids).await?;
			let in_nursery = self.store.nursery_present(&lost_raw).await?;
			let held_unbroadcast: Vec<&RoundRow> = lost.iter()
				.filter(|r| {
					let txid = Txid::from_byte_array(r.txid);
					!lost_statuses.get(&txid).is_some_and(|fin| fin.is_final())
						&& held_lost.contains(&r.round_id)
						&& !in_nursery.contains(&r.txid)
				})
				.collect();
			let prefetched_void = match self.prefetch_held_lost_void_checks(
				&held_unbroadcast,
				lost_floor,
				lost_gen_before,
			).await {
				Ok(map) => map,
				Err(e) => {
					log::warn!("rounds: held lost void prefetch failed ({}); falling back to per-round checks", e);
					HashMap::new()
				},
			};
			let mut newly_dead = Vec::new();
			for r in lost {
				let txid = Txid::from_byte_array(r.txid);
				let fin = lost_statuses.get(&txid).copied()
					.ok_or_else(|| RoundError::Internal(format!("finality batch omitted lost round {}", txid)))?;
				if fin.is_final() {
					self.restore(&r).await?;
					continue;
				}
				// A held round dropped unbroadcast (one the nursery was never
				// handed) dies on the chain: one of its own coins spent in a
				// transaction of the wallet's, done again at each pass until one
				// is under way (after a restart, or when the wallet could not do
				// it at once).
				if held_lost.contains(&r.round_id) && !in_nursery.contains(&r.txid) {
					let check = if self.finality.disconnect_gen() == lost_gen_before {
						match prefetched_void.get(&r.round_id).copied() {
							Some(c) => Ok(c),
							None => self.void_on_chain_checked(&r, lost_floor).await,
						}
					} else {
						self.void_on_chain_checked(&r, lost_floor).await
					};
					match check {
						Ok(VoidCheck::DeadFinal) if !fin.in_chain() => newly_dead.push(r.round_id),
						Ok(_) => {},
						Err(e) => {
							let msg = e.to_string();
							if said_anew(&r.txid, "void", &msg) {
								log::warn!("round {} ({}), dropped unbroadcast: its own coin could not be spent now: {}", r.round_id,
									txid, msg);
							}
						},
					}
				} else if !fin.in_chain() {
					newly_dead.push(r.round_id);
				}
			}
			if lost_can_cache && !newly_dead.is_empty() {
				let (after_lost_floor, after_lost_epoch) = self.finality.verify_steady_explicit_floor().await;
				let floor_ok = self.finality.config().certification == Certification::NotOnThisChain
					|| (lost_floor.is_some() && after_lost_floor.is_some());
				if self.finality.anchor_ok() && after_lost_epoch == lost_epoch && floor_ok {
					let mut guard = self.dead_lost_rounds.lock().unwrap_or_else(|e| e.into_inner());
					if guard.1 == lost_gen {
						if guard.0 != lost_epoch {
							guard.0 = lost_epoch;
							guard.2.clear();
						}
						guard.2.extend(newly_dead);
					}
				}
			}
		}
		laps.lap("lost");
		// A round final while the tip's anchor is ok stays final until its
		// block leaves the chain (a disconnection uncredits it at once,
		// [`Self::on_chain_event`]): of those, only the ones the store no
		// longer places final are looked at, unless the anchor is not ok,
		// when none is final, as the nursery does.
		let mut anchor_dropped_mid_pass = false;
		for attempt in 0..2 {
			let (mut steady_floor, mut steady_epoch) = self.finality.verify_steady_explicit_floor().await;
			let checked_epoch = self.checked_explicit_epoch.load(std::sync::atomic::Ordering::Acquire);
			let mut fast_floor = if attempt == 0 && checked_epoch == steady_epoch { steady_floor } else { None };
			let mut rows = self.store.rounds_in(RoundState::Broadcast).await?;
			let mut queried_anchor_ok = self.finality.anchor_ok();
			if queried_anchor_ok {
				let c = self.finality.config();
				rows.extend(self.store.rounds_final_not_final_above(
					c.certification == Certification::Required,
					c.anchor_depth as u64,
					fast_floor,
				).await?);
				// Re-check that the steady epoch did not invalidate while running the
				// scoped query; if it did, fall back immediately to a full recheck.
				if fast_floor.is_some() {
					let (still_floor, still_epoch) = self.finality.verify_steady_explicit_floor().await;
					if still_floor.is_none() || still_epoch != steady_epoch {
						fast_floor = None;
						steady_floor = still_floor;
						steady_epoch = still_epoch;
						rows = self.store.rounds_in(RoundState::Broadcast).await?;
						queried_anchor_ok = self.finality.anchor_ok();
						if queried_anchor_ok {
							rows.extend(self.store.rounds_final_not_final_above(
								c.certification == Certification::Required,
								c.anchor_depth as u64,
								None,
							).await?);
						} else {
							rows.extend(self.store.rounds_in(RoundState::Final).await?);
						}
					}
				}
			} else {
				fast_floor = None;
				rows.extend(self.store.rounds_in(RoundState::Final).await?);
			}
			if !rows.is_empty() {
				let follow_txids: Vec<Txid> = rows.iter().map(|r| Txid::from_byte_array(r.txid)).collect();
				let follow_statuses = self.finality.statuses_with_steady_floor(&follow_txids).await
					.map_err(|e| RoundError::Chain(e.to_string()))?;
				let follow_raw: Vec<[u8; 32]> = rows.iter().map(|r| r.txid).collect();
				let nursery_lost = self.store.nursery_txids_in_state(&follow_raw, NurseryState::Lost).await?;
				let broadcast_ids: Vec<i64> = rows.iter()
					.filter(|r| r.state == RoundState::Broadcast)
					.map(|r| r.round_id)
					.collect();
				let fill_rounds = self.store.rounds_with_fills(&broadcast_ids).await?;
				// Buffer same-direction finality transitions in bounded chunks and
				// flush before any fallible per-round operation (`refused_fill_round`
				// or `retire`) or direction switch so earlier transitions always make
				// progress and preserve order.
				const ROUND_FINALITY_BATCH: usize = 256;
				let mut to_finalize: Vec<RoundRow> = Vec::new();
				let mut to_unfinalize: Vec<RoundRow> = Vec::new();
				for r in rows {
					// A fill round the node refused, because another transaction
					// took an order of it, is resolved from the node's view of its
					// orders, not the store's index, which never saw that spend.
					// `refused_fill_round` returns `false` when `round_fills` is empty,
					// so `fill_rounds` safely filters out non-fill broadcast rounds.
					if r.state == RoundState::Broadcast && fill_rounds.contains(&r.round_id) {
						self.flush_round_batches(&mut to_finalize, &mut to_unfinalize).await?;
						if self.refused_fill_round(&r).await? {
							continue;
						}
					}
					let txid = Txid::from_byte_array(r.txid);
					let fin = match follow_statuses.get(&txid).copied() {
						Some(fin) => fin,
						None => {
							self.flush_round_batches(&mut to_finalize, &mut to_unfinalize).await?;
							return Err(RoundError::Internal(format!("finality batch omitted followed round {}", txid)));
						},
					};
					if r.state == RoundState::Broadcast && fin.is_final() {
						if !to_unfinalize.is_empty() {
							self.flush_round_batches(&mut to_finalize, &mut to_unfinalize).await?;
						}
						to_finalize.push(r);
						if to_finalize.len() >= ROUND_FINALITY_BATCH {
							self.flush_round_batches(&mut to_finalize, &mut to_unfinalize).await?;
						}
						continue;
					}
					if r.state == RoundState::Final && !fin.is_final() {
						if !to_finalize.is_empty() {
							self.flush_round_batches(&mut to_finalize, &mut to_unfinalize).await?;
						}
						to_unfinalize.push(r);
						if to_unfinalize.len() >= ROUND_FINALITY_BATCH {
							self.flush_round_batches(&mut to_finalize, &mut to_unfinalize).await?;
						}
						continue;
					}
					// Unchanged rows reuse the batched `nursery_lost` snapshot
					// (any loss occurring mid-pass is picked up on the next pass).
					if nursery_lost.contains(&r.txid) {
						self.flush_round_batches(&mut to_finalize, &mut to_unfinalize).await?;
						self.retire(&r).await?;
					}
				}
				self.flush_round_batches(&mut to_finalize, &mut to_unfinalize).await?;
			}
			let (after_floor, after_epoch) = self.finality.verify_steady_explicit_floor().await;
			if fast_floor.is_some() {
				if after_floor.is_none() || after_epoch != steady_epoch {
					// Epoch invalidated while processing the scoped pass: rerun
					// immediately in full before proceeding to `release_ready`.
					continue;
				}
				break;
			}
			if attempt == 0 && after_epoch != steady_epoch {
				continue;
			}
			if steady_floor.is_some() && after_floor.is_some() && after_epoch == steady_epoch {
				self.checked_explicit_epoch.store(steady_epoch, std::sync::atomic::Ordering::Release);
			}
			anchor_dropped_mid_pass = queried_anchor_ok && !self.finality.anchor_ok();
			break;
		}
		laps.lap("follow");
		if !anchor_dropped_mid_pass {
			self.release_ready().await?;
			laps.lap("release");
			self.expire().await?;
			laps.lap("expire");
		}
		self.void_overdue().await?;
		laps.lap("void overdue");
		self.took(laps.done());
		Ok(())
	}

	/// Releases every participation issued in a final round whose forfeits are
	/// whole or claimed, and settles offline-refresh plans beside them: the
	/// release step of [`Self::pass`]. Serialized by [`Self::releasing`] and
	/// holds none of the round builder's locks, so the concurrent release
	/// worker runs it on a wake without waiting on or suspending
	/// [`Self::run_rounds`].
	async fn release_ready(&self) -> Result<(), RoundError> {
		let _releasing = self.releasing.lock().await;
		// A step of an offline-refresh plan in a final round is done: released
		// without forfeits (its refund stands in their place), its leaf credited.
		crate::plans::finish(&self.store).await?;
		self.release_held().await?;
		// A plan whose coin its holder gave up in a participation of its own,
		// now released, ends.
		crate::plans::release_given_up(&self.store).await?;
		Ok(())
	}

	/// Whether the round `r`, held unbroadcast ([`Store::round_held`]), may
	/// go out: every participation in it has handed over its forfeits (the
	/// owner's half of each, which is all the operator needs to complete
	/// it). A fill round's takes' forfeits are what the operator gets for
	/// paying their orders' makers on the chain: a round broadcast without
	/// them would pay a maker for a take that could then walk away with its
	/// coins. A batch without a sweep has nothing that takes back a new leaf
	/// whose owner never hands its forfeit over: broadcast without it, the
	/// operator's value under that leaf would be stranded for good, and the
	/// owner could take its old coin home as well. When the window
	/// ([`Params::fill_forfeit_window_seconds`], by the chain's median time
	/// from when the round was built, or from when this server started
	/// serving for a round built before it: [`forfeit_window_from`]) has
	/// passed without them, the round is dropped unbroadcast: its coins are
	/// freed, each participation whose forfeits did not come is voided, saying
	/// why, and the others run again.
	///
	/// Each coin a voided participation gave up is struck
	/// ([`Store::strike_coins`]): it then waits, and runs only alone. A
	/// round that goes out clears the strikes of every coin given up in it.
	async fn forfeits_ready(&self, r: &RoundRow) -> Result<bool, RoundError> {
		let ids = self.store.round_participations(r.round_id).await?;
		// Check supervision freezes and finality-gated lifting holds before
		// waiting on missing forfeits or broadcasting: a participant frozen
		// after the held round was built cannot submit forfeits and must be
		// voided promptly without stalling or striking co-participants.
		let mut frozen_voids: Vec<([u8; 32], String)> = vec![];
		let mut chain_wait = false;
		for id in &ids {
			let Some(p) = self.store.participation(id).await? else {
				log::error!("round {} ({}) waits before broadcast: participation {} missing",
					r.round_id, Txid::from_byte_array(r.txid), crate::signer::hex(id));
				chain_wait = true;
				continue;
			};
			let given: Vec<LeafId> = p.inputs.iter().map(|i| LeafId(i.leaf_id)).collect();
			match crate::supervision::gate(&self.store, &self.finality, &self.params, &given).await {
				Ok(()) => {},
				Err(e @ (crate::supervision::SupervisionError::Frozen { .. }
					| crate::supervision::SupervisionError::FrozenProgram { .. }
					| crate::supervision::SupervisionError::NotLanding { .. })) =>
				{
					frozen_voids.push((*id, e.to_string()));
					continue;
				},
				Err(crate::supervision::SupervisionError::Store(e)) => return Err(e.into()),
				Err(e) => {
					log::warn!("round {} ({}) waits before broadcast: freeze check for participation {} failed: {}",
						r.round_id, Txid::from_byte_array(r.txid), crate::signer::hex(id), e);
					chain_wait = true;
					continue;
				},
			}
			if p.inputs.is_empty() {
				if let Some(owed) = self.store.owed_repaid_by(id).await? {
					match crate::supervision::gate(&self.store, &self.finality, &self.params, &[LeafId(owed.leaf_id)]).await {
						Ok(()) => {},
						Err(e @ (crate::supervision::SupervisionError::Frozen { .. }
							| crate::supervision::SupervisionError::FrozenProgram { .. }
							| crate::supervision::SupervisionError::NotLanding { .. })) =>
						{
							frozen_voids.push((*id, e.to_string()));
							continue;
						},
						Err(crate::supervision::SupervisionError::Store(e)) => return Err(e.into()),
						Err(e) => {
							log::warn!("round {} ({}) waits before broadcast: freeze check for owed participation {} failed: {}",
								r.round_id, Txid::from_byte_array(r.txid), crate::signer::hex(id), e);
							chain_wait = true;
							continue;
						},
					}
				}
				for o in &p.outputs {
					let asset = AssetId::from_byte_array(o.asset);
					if let WantedKind::Leaf { landing: Some(l), .. } = &o.kind {
						match crate::supervision::check_program(&self.store, &self.finality, &self.params, asset, &l.program).await {
							Ok(()) => {},
							Err(e @ (crate::supervision::SupervisionError::Frozen { .. }
								| crate::supervision::SupervisionError::FrozenProgram { .. }
								| crate::supervision::SupervisionError::NotLanding { .. })) =>
							{
								frozen_voids.push((*id, e.to_string()));
								break;
							},
							Err(crate::supervision::SupervisionError::Store(e)) => return Err(e.into()),
							Err(e) => {
								log::warn!("round {} ({}) waits before broadcast: landing freeze check for participation {} failed: {}",
									r.round_id, Txid::from_byte_array(r.txid), crate::signer::hex(id), e);
								chain_wait = true;
								break;
							},
						}
					}
				}
			}
		}
		if !frozen_voids.is_empty() {
			if self.node_holds(r).await? {
				self.store.set_round_state(r.round_id, RoundState::Built, RoundState::Broadcast).await?;
				log::warn!("round {} ({}) is already held by the node: recorded as broadcast despite frozen participation(s)",
					r.round_id, Txid::from_byte_array(r.txid));
				return Ok(false);
			}
			self.drop_held_round(r, &frozen_voids).await?;
			return Ok(false);
		}
		if chain_wait {
			return Ok(false);
		}
		let mut missing = vec![];
		for id in &ids {
			let (n, whole, unsigned) = self.store.forfeit_count(id, r.round_id).await?;
			if whole + unsigned < n {
				missing.push(*id);
			}
		}
		if missing.is_empty() {
			for id in &ids {
				if let Some(p) = self.store.participation(id).await? {
					if !p.inputs.is_empty() {
						self.store.clear_strikes(&Self::given_up(&p)).await?;
					}
				}
			}
			return Ok(true);
		}
		let now = self.now().await?.to_consensus_u32();
		let window = self.params.fill_forfeit_window_seconds;
		let from = forfeit_window_from(r.created_mtp, self.serving_since(now));
		if (now as u64) < from as u64 + window as u64 {
			return Ok(false);
		}
		let mut voids: Vec<([u8; 32], String)> = vec![];
		for id in missing {
			let mut why = format!("its forfeits did not come within {} s of its round being built, or of the server serving again after a \
				stop: a round that fills orders, or holds a batch without a sweep, goes out only once every participation in it has handed \
				over its forfeits", window);
			if let Some(p) = self.store.participation(&id).await? {
				if !p.inputs.is_empty() {
					let until = self.store.strike_coins(&Self::given_up(&p), now, window.max(1), STRIKE_CAP).await?;
					why.push_str(&format!(". The coins it gave up run again only in a round of their own, from median time {}, so that \
						nobody else waits on them", until));
				}
			}
			voids.push((id, why));
		}
		self.drop_held_round(r, &voids).await?;
		Ok(false)
	}

	/// Each order of `r`, a fill round not yet broadcast, checked again at
	/// the node as when the round was built ([`Self::order_unfit`]): spent
	/// by another transaction, in a block or the node's mempool, or
	/// refundable by its maker within the margin, it can no longer be filled.
	async fn orders_now(&self, r: &RoundRow) -> Result<OrdersNow, RoundError> {
		let mut taken = vec![];
		let mut wait = None;
		for f in self.store.round_fills(r.round_id).await? {
			let Some(p) = self.store.participation(&f.participation_id).await? else { continue };
			match self.order_unfit(&p).await? {
				None => {},
				Some((true, why)) => taken.push((p.id, why)),
				Some((false, why)) => wait = Some(why),
			}
		}
		Ok(match (taken.is_empty(), wait) {
			(false, _) => OrdersNow::Taken(taken),
			(true, Some(why)) => OrdersNow::Wait(why),
			(true, None) => OrdersNow::Rest,
		})
	}

	/// Drops `r`, a held round built and never broadcast, whole or not at
	/// all ([`Store::drop_unbroadcast_round`]): every forfeit recorded for it
	/// deleted, its coins freed, each participation of `voids` voided with
	/// its reason, and every other participation of it run again in the
	/// round built after it. One of its own coins is then spent at once
	/// ([`Self::void_on_chain`]), so it can never confirm. Returns whether it
	/// was dropped: not when it is no longer built.
	async fn drop_held_round(&self, r: &RoundRow, voids: &[([u8; 32], String)]) -> Result<bool, RoundError> {
		let txid = Txid::from_byte_array(r.txid);
		let Some(again) = self.store.drop_unbroadcast_round(r.round_id).await? else { return Ok(false) };
		self.wallet.release(&txid).await?;
		let mut voided = 0;
		for (id, why) in voids {
			let why = format!("{}; its round {} was dropped unbroadcast, the participation is void and the coins it gave up are its owner's \
				again", why, txid);
			if self.store.void_participation(id, &why).await? {
				voided += 1;
			}
		}
		// Named, so that the participant whose forfeits did not come is found.
		let missing: Vec<String> = voids.iter().map(|(id, _)| crate::signer::hex(id)).collect();
		log::warn!("round {} ({}), held for its forfeits, dropped unbroadcast: {} participation(s) void ({}), {} run again", r.round_id,
			txid, voided, missing.join(", "), again.len().saturating_sub(voided));
		let dropped = self.store.round(r.round_id).await?.unwrap_or_else(|| r.clone());
		if let Err(e) = self.void_on_chain(&dropped).await {
			log::warn!("round {} ({}), dropped unbroadcast: its own coin could not be spent now ({}); the next pass tries again", r.round_id,
				txid, e);
		}
		Ok(true)
	}

	/// Spends one of the operator's own coins among the inputs of `r`, a fill
	/// round dropped unbroadcast, back to the wallet in a transaction of its
	/// own, handed to the nursery: once that is final the round can never
	/// confirm, whoever holds it, and every wallet whose take signed a
	/// forfeit for it finds it gone. At most [`KILLS_PER_WINDOW`] such spends
	/// are made in a forfeit window of median time ([`KillBudget`]); one past
	/// that waits for a later pass, and nothing is done meanwhile. Its fee is in the round's fee asset when
	/// the node still accepts it, else in another the node accepts. Nothing
	/// is done when a coin of the round is spent already by another
	/// transaction of the wallet's (that one voids it, or frees the coin
	/// again if it is dropped too), or when an order of it is spent by a
	/// transaction that is final (it is void already). Returns the spend.
	async fn void_on_chain(&self, r: &RoundRow) -> Result<Option<Txid>, RoundError> {
		match self.void_on_chain_checked(r, None).await? {
			VoidCheck::Spent(txid) => Ok(Some(txid)),
			VoidCheck::DeadFinal | VoidCheck::Pending => Ok(None),
		}
	}

	/// Batched read-only pre-check for [`Self::void_on_chain_checked`] across
	/// all held unbroadcast lost rounds in a pass: classifies rounds whose
	/// order or wallet inputs are already spent by another transaction into
	/// [`VoidCheck::DeadFinal`] or [`VoidCheck::Pending`] using chunked batched
	/// DB and finality calls instead of per-round queries. Rounds that still
	/// need a live kill spend (or fail deserialization / race a disconnect
	/// relative to `gen_before`) are omitted so the caller falls through to
	/// [`Self::void_on_chain_checked`].
	async fn prefetch_held_lost_void_checks(
		&self,
		held_unbroadcast: &[&RoundRow],
		steady_floor: Option<u64>,
		gen_before: u64,
	) -> Result<HashMap<i64, VoidCheck>, RoundError> {
		const BATCH: usize = 512;
		if held_unbroadcast.is_empty() || self.finality.disconnect_gen() != gen_before {
			return Ok(HashMap::new());
		}
		let mut parsed: Vec<(&RoundRow, Vec<([u8; 32], u32)>)> = Vec::with_capacity(held_unbroadcast.len());
		let mut round_ids: Vec<i64> = Vec::with_capacity(held_unbroadcast.len());
		for &r in held_unbroadcast {
			let Ok(tx) = deserialize::<Transaction>(&r.tx) else { continue };
			let inputs: Vec<([u8; 32], u32)> = tx.input.iter()
				.map(|i| (i.previous_output.txid.to_byte_array(), i.previous_output.vout))
				.collect();
			round_ids.push(r.round_id);
			parsed.push((r, inputs));
		}
		if parsed.is_empty() {
			return Ok(HashMap::new());
		}
		let mut orders_by_round: HashMap<i64, usize> = HashMap::new();
		for chunk in round_ids.chunks(BATCH) {
			orders_by_round.extend(self.store.round_orders_batch(chunk).await?);
		}
		let mut order_ops: Vec<([u8; 32], u32)> = Vec::new();
		let mut seen_order_ops: HashSet<([u8; 32], u32)> = HashSet::new();
		let mut wallet_ops: Vec<([u8; 32], u32)> = Vec::new();
		let mut seen_wallet_ops: HashSet<([u8; 32], u32)> = HashSet::new();
		for (r, inputs) in &parsed {
			let orders = orders_by_round.get(&r.round_id).copied().unwrap_or(0);
			for &op in inputs.iter().take(orders) {
				if seen_order_ops.insert(op) {
					order_ops.push(op);
				}
			}
			for &op in inputs.iter().skip(orders) {
				if seen_wallet_ops.insert(op) {
					wallet_ops.push(op);
				}
			}
		}
		let mut order_spenders: HashMap<([u8; 32], u32), [u8; 32]> = HashMap::new();
		for chunk in order_ops.chunks(BATCH) {
			order_spenders.extend(self.store.outpoint_spenders_batch(chunk).await?);
		}
		let mut wallet_spenders: HashMap<([u8; 32], u32), [u8; 32]> = HashMap::new();
		for chunk in wallet_ops.chunks(BATCH) {
			wallet_spenders.extend(self.store.wallet_coin_spenders_batch(chunk).await?);
		}
		let cert = self.finality.config().certification;
		let check_wallet_final = steady_floor.is_some() || cert == Certification::NotOnThisChain;
		let mut spender_txids: Vec<Txid> = Vec::new();
		let mut seen_spenders: HashSet<[u8; 32]> = HashSet::new();
		for (r, inputs) in &parsed {
			let orders = orders_by_round.get(&r.round_id).copied().unwrap_or(0);
			for op in inputs.iter().take(orders) {
				if let Some(&by) = order_spenders.get(op) {
					if by != r.txid && seen_spenders.insert(by) {
						spender_txids.push(Txid::from_byte_array(by));
					}
				}
			}
			if check_wallet_final {
				for op in inputs.iter().skip(orders) {
					if let Some(&by) = wallet_spenders.get(op) {
						if by != r.txid && seen_spenders.insert(by) {
							spender_txids.push(Txid::from_byte_array(by));
						}
					}
				}
			}
		}
		let spender_statuses = if spender_txids.is_empty() {
			HashMap::new()
		} else {
			self.finality.statuses_with_steady_floor(&spender_txids).await
				.map_err(|e| RoundError::Chain(e.to_string()))?
		};
		if self.finality.disconnect_gen() != gen_before {
			return Ok(HashMap::new());
		}
		let classifier = HeldLostVoidClassifier {
			order_spenders: &order_spenders,
			wallet_spenders: &wallet_spenders,
			spender_statuses: &spender_statuses,
			certification: cert,
			steady_floor,
		};
		let mut out = HashMap::with_capacity(parsed.len());
		for (r, inputs) in &parsed {
			let orders = orders_by_round.get(&r.round_id).copied().unwrap_or(0);
			if let Some(check) = classifier.classify(r.txid, inputs, orders) {
				out.insert(r.round_id, check);
			}
		}
		Ok(out)
	}

	async fn void_on_chain_checked(&self, r: &RoundRow, steady_floor: Option<u64>) -> Result<VoidCheck, RoundError> {
		let _one = self.voiding.lock().await;
		let is_covered_final = |fin: crate::chain::Finality| match fin {
			crate::chain::Finality::Final { height, .. } => {
				self.finality.config().certification == Certification::NotOnThisChain
					|| steady_floor.is_some_and(|f| height <= f)
			},
			_ => false,
		};
		let round_txid = Txid::from_byte_array(r.txid);
		let tx: Transaction = deserialize(&r.tx).map_err(|e| RoundError::Internal(e.to_string()))?;
		let orders = self.store.round_orders(r.round_id).await?;
		for i in tx.input.iter().take(orders) {
			let op = i.previous_output;
			if let Some(by) = self.store.outpoint_spender(&op.txid.to_byte_array(), op.vout).await? {
				if by != r.txid {
					let fin = self.finality.status(&Txid::from_byte_array(by)).await
						.map_err(|e| RoundError::Chain(e.to_string()))?;
					if fin.is_final() {
						return Ok(if is_covered_final(fin) { VoidCheck::DeadFinal } else { VoidCheck::Pending });
					}
				}
			}
		}
		let mut coins = vec![];
		let mut already_spent = false;
		for i in tx.input.iter().skip(orders) {
			let op = i.previous_output;
			let Some(c) = self.store.wallet_coin_at(&op.txid.to_byte_array(), op.vout).await? else { continue };
			match c.spent_by {
				Some(by) if by != r.txid => {
					already_spent = true;
					if steady_floor.is_some() || self.finality.config().certification == Certification::NotOnThisChain {
						let fin = self.finality.status(&Txid::from_byte_array(by)).await
							.map_err(|e| RoundError::Chain(e.to_string()))?;
						if is_covered_final(fin) {
							return Ok(VoidCheck::DeadFinal);
						}
					}
				},
				_ => coins.push(c),
			}
		}
		if already_spent {
			return Ok(VoidCheck::Pending);
		}
		// Within the kill budget: past it the kill waits for a pass with
		// room, unless a round spends one of the coins first.
		let now = self.now().await?.to_consensus_u32();
		let window = self.params.fill_forfeit_window_seconds.max(1);
		if !coins.is_empty() && !self.kills.lock().unwrap_or_else(|e| e.into_inner()).room(now, window, KILLS_PER_WINDOW) {
			if said_anew(&r.txid, "kill", "budget") {
				log::warn!("round {} ({}), dropped unbroadcast: its own coin is spent at a later pass, {} dropped rounds having been killed \
					in the last {} s of median time; a round built meanwhile that spends one of its coins kills it as well", r.round_id,
					round_txid, KILLS_PER_WINDOW, window);
			}
			return Ok(VoidCheck::Pending);
		}
		let fee_asset = AssetId::from_byte_array(r.fee_asset);
		coins.sort_by_key(|c| (AssetId::from_byte_array(c.asset) != fee_asset, c.value));
		let rates = self.finality.call(|c| c.fee_rates()).await.map_err(|e| RoundError::Chain(e.to_string()))?;
		let mut fee_assets = vec![fee_asset];
		fee_assets.extend(coins.iter().map(|c| AssetId::from_byte_array(c.asset)));
		fee_assets.extend(rates.keys().copied());
		let mut seen = HashSet::new();
		fee_assets.retain(|a| rates.get(a).is_some_and(|r| *r > 0) && seen.insert(*a));
		let reruns = self.store.pending_reruns_of(r.round_id).await?;
		let pieces = if reruns > 1 { reruns.saturating_add(1).min(8) } else { 1 };
		let mut last = String::from("no coin of the operator's among its inputs");
		for coin in &coins {
			for a in &fee_assets {
				match self.wallet.spend_back_split(coin, *a, pieces).await {
					Ok(built) => {
						let txid = built.tx.txid();
						let answer = self.nursery.submit(&built.tx, NurseryKind::Wallet, Some(built.fee)).await
							.map_err(|e| RoundError::Internal(format!("the nursery: {}", e)))?;
						self.kills.lock().unwrap_or_else(|e| e.into_inner()).made(now);
						log::warn!("round {} ({}), dropped unbroadcast: its coin {}:{} spent back to the wallet by {} (fee {} of {}): {}; once \
							that is final the round can never confirm", r.round_id, round_txid, Txid::from_byte_array(coin.txid), coin.vout, txid,
							built.fee.amount, built.fee.asset, answer);
						return Ok(VoidCheck::Spent(txid));
					},
					Err(e @ (WalletError::FeeAssetNotAccepted(_) | WalletError::Insufficient { .. })) => last = e.to_string(),
					Err(e @ WalletError::Raced) => {
						last = e.to_string();
						break;
					},
					Err(e) => return Err(e.into()),
				}
			}
		}
		Err(RoundError::Internal(format!("no coin of round {} could be spent back now: {}", round_txid, last)))
	}

	/// Whether the node holds the round `r` now: in a block of the chain the
	/// server follows, or in its mempool. (Not `getrawtransaction`, whose
	/// index can lag a block just connected.)
	async fn node_holds(&self, r: &RoundRow) -> Result<bool, RoundError> {
		let txid = Txid::from_byte_array(r.txid);
		Ok(self.finality.status(&txid).await.map_err(|e| RoundError::Chain(e.to_string()))?.in_chain()
			|| self.finality.call(|c| c.mempool()).await.map_err(|e| RoundError::Chain(e.to_string()))?.contains(&txid))
	}

	/// Retires `r`, a broadcast fill round, as lost when the node does not
	/// hold it (it refused it, or it left the mempool) because another
	/// transaction took an order of it: each order input is looked up at the
	/// node, not in the store's index of spends, which never saw a spend made
	/// before the round was handed over. The nursery gives the round up, the
	/// wallet's coins of it are freed, and it is retired like any round
	/// another transaction took an input of ([`Self::retire`]): its takes run
	/// again, each order checked again, and the take whose order was taken is
	/// voided then; a coin a take gave up whose forfeit it handed over stays
	/// given up, its owner's on the chain. The transaction that took the order
	/// is recorded where the nursery's check reads spends, so the round's
	/// loss is the chain's as for any round. It acts only once that
	/// transaction is found, in the mempool or a block the server follows,
	/// and is not the round itself: a round just mined, which the node's
	/// transaction index may not show yet, is left as it is. Returns whether
	/// it was retired.
	async fn refused_fill_round(&self, r: &RoundRow) -> Result<bool, RoundError> {
		let fills = self.store.round_fills(r.round_id).await?;
		if fills.is_empty() {
			return Ok(false);
		}
		let txid = Txid::from_byte_array(r.txid);
		let chain = |e: crate::chain::ChainError| RoundError::Chain(e.to_string());
		if self.node_holds(r).await? {
			return Ok(false);
		}
		let tx: Transaction = deserialize(&r.tx).map_err(|e| RoundError::Internal(e.to_string()))?;
		let mut taken = vec![];
		let ks: BTreeSet<u32> = fills.iter().map(|f| f.k).collect();
		for k in ks {
			let Some(op) = tx.input.get(k as usize).map(|i| i.previous_output) else { continue };
			if self.finality.call(move |c| c.unspent(&op, true)).await.map_err(chain)?.is_some() {
				continue;
			}
			match self.order_spender(&op).await? {
				// The round itself spends it, in a block the server has not
				// followed yet: the node holds the round.
				Some(by) if by == txid => return Ok(false),
				Some(by) => taken.push((op, by)),
				// Spent, by a transaction neither in the mempool nor in a
				// block the server has followed: looked up again at the next
				// pass.
				None => return Ok(false),
			}
		}
		if taken.is_empty() {
			return Ok(false);
		}
		// Read again: a pass that read the round before it was found final
		// leaves it as it stands.
		if self.store.round(r.round_id).await?.map(|x| x.state) != Some(RoundState::Broadcast) {
			return Ok(false);
		}
		for (op, by) in &taken {
			self.store.watch_outpoint(&op.txid.to_byte_array(), op.vout, "nursery", &r.txid).await?;
			self.store.set_outpoint_spender(&op.txid.to_byte_array(), op.vout, &by.to_byte_array()).await?;
			self.finality.watch(*by, "spend").await.map_err(|e| RoundError::Chain(e.to_string()))?;
			log::warn!("round {} ({}): the node does not hold it, and its order {} is spent by {}: retired as lost", r.round_id, txid,
				outpoint_text(op), by);
		}
		if self.store.nursery_get(&r.txid).await?.is_some_and(|n| n.state != NurseryState::Lost) {
			self.store.nursery_set_state(&r.txid, NurseryState::Lost).await?;
		}
		self.wallet.release(&txid).await?;
		self.retire(r).await?;
		Ok(true)
	}

	/// The transaction that spends `op` at the node: in its mempool, or in a
	/// block of the chain the server follows from the block of `op`'s own
	/// transaction up.
	async fn order_spender(&self, op: &OutPoint) -> Result<Option<Txid>, RoundError> {
		let chain = |e: crate::chain::ChainError| RoundError::Chain(e.to_string());
		let spends = |tx: &Transaction| tx.input.iter().any(|i| i.previous_output == *op);
		for t in self.finality.call(|c| c.mempool()).await.map_err(chain)? {
			if let Some(tx) = self.finality.call(move |c| c.transaction(&t)).await.map_err(chain)? {
				if spends(&tx) {
					return Ok(Some(t));
				}
			}
		}
		let Some(from) = self.store.tx_location(&op.txid.to_byte_array()).await?.map(|b| b.height) else { return Ok(None) };
		let tip = self.store.tip_block().await?.ok_or(RoundError::NotSynced)?.height;
		for h in from..=tip {
			let Some(b) = self.store.block_at(h).await? else { continue };
			let hash = elements::BlockHash::from_byte_array(b.hash);
			for tx in self.finality.call(move |c| c.block_txs(&hash)).await.map_err(chain)? {
				if spends(&tx) {
					return Ok(Some(tx.txid()));
				}
			}
		}
		Ok(None)
	}

	/// Releases every participation issued in a final round whose preimage
	/// is out, or which the operator can put out at will: one of its
	/// forfeits claimed by the watcher (whose claim reveals the preimage), or
	/// every forfeit of it whole while every coin it gave up is off the
	/// chain. Its new leaves are its owner's either way, so it is released
	/// and they are credited, as when the owner completes it itself; a
	/// forfeit step its owner can no longer finish (its coin on its way home
	/// on the chain, say) leaves nothing stranded. A coin given up whose own
	/// output is on the chain waits for the watcher's answer: until its
	/// forfeit is claimed, its owner may still take it by its exit once the
	/// exit delay has run, and a preimage handed out then would pay for the
	/// coin twice. Returns them.
	pub async fn release_held(&self) -> Result<Vec<[u8; 32]>, RoundError> {
		let mut released = vec![];
		for id in self.store.issued_in_final_rounds().await? {
			let Some(p) = self.store.participation(&id).await? else { continue };
			let Some(round_id) = p.round_id else { continue };
			let (n, whole, _) = self.store.forfeit_count(&id, round_id).await?;
			if whole == 0 {
				continue;
			}
			let why = if self.claimed(&p, round_id).await? {
				"the watcher claimed one of its forfeits, which put its preimage out".to_string()
			} else if whole == n {
				// Before voluntarily releasing the preimage of a held round,
				// re-check supervision freezes and finality-gated lifting
				// holds on every input coin so a freeze or pause between
				// forfeit signing and round finality cannot be bypassed.
				let given: Vec<LeafId> = p.inputs.iter().map(|i| LeafId(i.leaf_id)).collect();
				match crate::supervision::gate(&self.store, &self.finality, &self.params, &given).await {
					Ok(()) => {},
					Err(e @ (crate::supervision::SupervisionError::Frozen { .. }
						| crate::supervision::SupervisionError::FrozenProgram { .. }
						| crate::supervision::SupervisionError::NotLanding { .. })) =>
					{
						let msg = e.to_string();
						if said_anew(&id, "frozen", &msg) {
							log::info!("participation {}: every forfeit of it is whole, but its release waits on a supervision freeze: {}",
								crate::signer::hex(&id), msg);
						}
						continue;
					},
					Err(crate::supervision::SupervisionError::Store(e)) => return Err(e.into()),
					Err(e) => {
						log::warn!("participation {}: release waits: the freeze of its coins could not be read: {}",
							crate::signer::hex(&id), e);
						continue;
					},
				}
				match self.coin_on_chain(&p).await? {
					None => "every forfeit of it is whole and every coin it gave up off the chain, so the operator can put its \
						preimage out at will".to_string(),
					Some(at) => {
						// Said when it starts or its reason changes, not every pass.
						if said_anew(&id, "held", &at) {
							log::info!("participation {}: every forfeit of it is whole, but {}: it is released once the watcher has \
								claimed that coin's forfeit", crate::signer::hex(&id), at);
						}
						continue;
					},
				}
			} else {
				continue;
			};
			if self.store.release_participation(&id, p.attempt, round_id).await? {
				log::info!("participation {} released by the server: {}; its new leaves are credited", crate::signer::hex(&id), why);
				self.releases.push(id);
				released.push(id);
			}
		}
		Ok(released)
	}

	/// Whether the watcher has claimed a forfeit of participation `p` for the
	/// round `round_id`: a claim in its log, of that round, spending one.
	async fn claimed(&self, p: &ParticipationRow, round_id: i64) -> Result<bool, RoundError> {
		let round = self.store.round(round_id).await?.ok_or_else(|| RoundError::Internal(format!("round {} is not recorded", round_id)))?;
		let m = connector_asset(Txid::from_byte_array(round.txid), round.connector_vout);
		let claims = self.store.watcher_txs("claim", &m.into_inner().to_byte_array()).await?;
		if claims.is_empty() {
			return Ok(false);
		}
		let mut forfeits: HashSet<Txid> = HashSet::new();
		for i in &p.inputs {
			for w in self.store.watcher_txs("forfeit", &i.leaf_id).await? {
				forfeits.insert(Txid::from_byte_array(w.txid));
			}
		}
		for c in claims {
			let tx: Transaction = deserialize(&c.tx).map_err(|e| RoundError::Internal(e.to_string()))?;
			if tx.input.iter().any(|i| forfeits.contains(&i.previous_output.txid)) {
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// The first coin participation `p` gave up whose own output the chain
	/// has shown (in a block or a mempool: its owner's exit brought it there,
	/// or another step of its lineage), and where. `None` while every coin it
	/// gave up is off the chain.
	async fn coin_on_chain(&self, p: &ParticipationRow) -> Result<Option<String>, RoundError> {
		use sequentia_ext::TxOutExt;
		for i in p.inputs.iter().filter(|i| !i.returned) {
			let leaf = LeafId(i.leaf_id);
			let c = match coins::resolve_any_time(&self.store, |t| self.params.taken_policy(t), &leaf).await {
				Ok(c) => c,
				Err(coins::CoinError::Store(e)) => return Err(e.into()),
				Err(e) => return Ok(Some(format!("coin {} given up cannot be read ({})", leaf, e))),
			};
			let expected_out = c.coin.output();
			let script = expected_out.script_pubkey.to_bytes();
			for (t, v, seen_in) in self.store.sightings_with_source(&script).await? {
				let txid = Txid::from_byte_array(t);
				let tx_opt = self.finality.call(move |cl| cl.transaction(&txid)).await
					.map_err(|e| RoundError::Chain(e.to_string()))?;
				match tx_opt {
					Some(tx) => {
						let matches = tx.output.get(v as usize).is_some_and(|txout| {
							txout.is_explicit()
								&& txout.script_pubkey == expected_out.script_pubkey
								&& txout.asset_amount().is_some_and(|a| a.asset == c.coin.asset && a.amount == c.coin.value)
						});
						// Preserve any matching output whether currently unspent or
						// already spent on-chain: a spent exit MUST still block
						// releasing the held round until a forfeit claim lands.
						if matches {
							return Ok(Some(format!("coin {}'s own output is on the chain at {}:{}", leaf, txid, v)));
						}
					},
					// A mempool-only sighting whose tx has vanished from both
					// mempool and chain was evicted; a block sighting whose tx
					// could not be fetched is treated conservatively as on-chain.
					None if seen_in == "mempool" => continue,
					None => return Ok(Some(format!("coin {}'s own output was seen in a block at {}:{}", leaf, txid, v))),
				}
			}
		}
		Ok(None)
	}

	/// Expires every participation that is not released by the later of
	/// [`Params::FORFEIT_DEADLINE`] after its round was found final and its
	/// coins' exit deadline ([`Self::exit_deadline_of`]): its forfeits never
	/// came, or came and were never co-signed. So a wallet that asked for a
	/// refresh in its coin's free window completes it at any sync before the
	/// coin's exit date. Returns them.
	pub async fn expire(&self) -> Result<Vec<[u8; 32]>, RoundError> {
		let now = self.now().await?.to_consensus_u32();
		let cutoff = now.saturating_sub(Params::FORFEIT_DEADLINE);
		let mut expired = vec![];
		for id in self.store.overdue_participations(cutoff).await? {
			// A plan's step waits for no forfeit: it is released once its
			// round is final (`plans::finish`).
			if self.store.plan_step_of(&id).await?.is_some() {
				continue;
			}
			if self.exit_deadline_of(&id).await?.is_some_and(|d| now < d) {
				continue;
			}
			// Some forfeits whole and the rest recorded without the operator's
			// half: the signer may still sign the rest (`fill_unsigned`), and
			// the whole ones can reveal the preimage, so it waits. Likewise,
			// when every forfeit is whole but `release_held` is deferring
			// release for an active supervision freeze/hold, wait for the
			// freeze to lift rather than expiring with live signed forfeits.
			let mut expected_whole: Option<i64> = None;
			if let Some(p) = self.store.participation(&id).await? {
				if let Some(round_id) = p.round_id {
					let (n, whole, unsigned) = self.store.forfeit_count(&id, round_id).await?;
					expected_whole = Some(whole as i64);
					if whole > 0 && unsigned > 0 {
						log::warn!("participation {} is past its forfeit deadline with {} forfeit(s) whole and {} waiting for the operator's \
							half: it waits for the signer, and gives back no coin", crate::signer::hex(&id), whole, unsigned);
						continue;
					}
					if whole > 0 && whole == n && !p.inputs.is_empty() {
						let given: Vec<LeafId> = p.inputs.iter().map(|i| LeafId(i.leaf_id)).collect();
						match crate::supervision::gate(&self.store, &self.finality, &self.params, &given).await {
							Ok(()) => {
								// If the freeze just lifted between `release_held` and `expire`
								// and every coin is still off-chain, leave the participation
								// for `release_held` instead of expiring it.
								if self.coin_on_chain(&p).await?.is_none() {
									continue;
								}
							},
							Err(crate::supervision::SupervisionError::Store(e)) => return Err(e.into()),
							Err(e) => {
								let msg = e.to_string();
								if said_anew(&id, "expire_frozen", &msg) {
									log::info!("participation {} is past its forfeit deadline with all {} forfeit(s) whole, waiting on a \
										supervision freeze: {}", crate::signer::hex(&id), whole, msg);
								}
								continue;
							},
						}
					}
				}
			}
			let did_expire = match expected_whole {
				Some(w) => self.store.expire_participation_if_whole(&id, cutoff, w).await?,
				None => self.store.expire_participation(&id, cutoff).await?,
			};
			if did_expire {
				if let Some(p) = self.store.participation(&id).await? {
					if !p.inputs.is_empty() {
						let window = self.params.fill_forfeit_window_seconds;
						if let Err(e) = self.store.strike_coins(&Self::given_up(&p), now, window.max(1), STRIKE_CAP).await {
							log::warn!("participation {} expired, but striking its coins failed: {}", crate::signer::hex(&id), e);
						}
					}
				}
				log::warn!("participation {} expired: it was not released by the later of a day after its round was found final \
					and its coins' exit deadline (its forfeits did not come, or were not co-signed); each coin for which no forfeit was \
					recorded is given back, the others stay given up, and its new leaves are never credited", crate::signer::hex(&id));
				expired.push(id);
			}
		}
		Ok(expired)
	}

	/// The exit deadline of the coins participation `id` gave up: the
	/// earliest of their exit deadlines, [`Params::PARTICIPATION_HORIZON`]
	/// before each coin's first expiry, or before the service expiry of a
	/// board it rests on. `None` when no coin of it has a date, or one cannot
	/// be resolved (said in the log).
	pub async fn exit_deadline_of(&self, id: &[u8; 32]) -> Result<Option<u32>, RoundError> {
		let Some(p) = self.store.participation(id).await? else { return Ok(None) };
		// Whatever the time: only the coins' dates are asked for.
		let mut earliest: Option<u32> = None;
		for i in &p.inputs {
			let c = match coins::resolve_any_time(&self.store, |t| self.params.taken_policy(t), &LeafId(i.leaf_id)).await {
				Ok(c) => c,
				Err(coins::CoinError::Store(e)) => return Err(e.into()),
				Err(e) => {
					let why = format!("coin {} has no date the server can read: {}", LeafId(i.leaf_id), e);
					if said_anew(id, "date", &why) {
						log::error!("participation {}: {} (said once while it stands)", crate::signer::hex(id), why);
					}
					return Ok(None);
				},
			};
			let batch = c.coin.expiry.to_consensus_u32();
			let e = c.board_expiry.map_or(batch, |b| b.min(batch));
			if e != u32::MAX {
				let d = e.saturating_sub(Params::PARTICIPATION_HORIZON);
				earliest = Some(earliest.map_or(d, |x| x.min(d)));
			}
		}
		Ok(earliest)
	}

	/// Voids every pending participation with a coin past its exit deadline
	/// ([`Self::still_good`]), whether or not a round is being built: its
	/// coins are given back, and their owners take them on the chain. Holds
	/// the round builder's lock, so no round takes a participation this voids.
	/// Returns how many it voided.
	pub async fn void_overdue(&self) -> Result<usize, RoundError> {
		let _one = self.running.lock().await;
		let now = self.now().await?;
		let mut voided = 0;
		for id in self.store.participations_in(ParticipationState::Pending).await? {
			let Some(row) = self.store.participation(&id).await? else { continue };
			if !self.still_good(&row, now).await? && self.store.participation(&id).await?.is_some_and(|r| r.state == ParticipationState::Void) {
				voided += 1;
			}
		}
		Ok(voided)
	}

	/// Retires a round that went out of the chain and cannot return while
	/// another transaction that took one of its inputs stands
	/// ([`Store::retire_round`]): its unspent new leaves are lost, and its
	/// participations run again as ordinary ones. Every forfeit in the
	/// watcher's log of a coin they gave up names this round or an earlier
	/// one that went out of the chain: the nursery gives each up, never to
	/// broadcast it again while its round is out, and the wallet's coins of
	/// one not in the chain are freed. A participation with a coin
	/// [`Self::barred`], or whose re-run no coin of the operator's can keep
	/// apart from a round it was in ([`Self::tie_coins`]), is voided, saying
	/// why.
	async fn retire(&self, r: &RoundRow) -> Result<(), RoundError> {
		let mut again = self.store.retire_round(r.round_id).await?;
		// A step of an offline-refresh plan runs only under the leaf its plan
		// names: it is not run again, and its coin is its holder's.
		let voided = crate::plans::void_rerun(&self.store, &again, &Txid::from_byte_array(r.txid)).await?;
		again.retain(|id| !voided.contains(id));
		let never = self.rerun(r.round_id, &again).await?;
		log::warn!("round {} ({}) is out of the chain and another transaction that took one of its inputs is final: retired; \
			{} participation(s) run again, {} never taken", r.round_id, Txid::from_byte_array(r.txid), again.len() - never, never);
		Ok(())
	}

	/// Each participation of `again`, run again after the round `round_id`
	/// went out of the chain: every forfeit of a coin it gave up in the
	/// watcher's log given up, and the participation voided, saying why, when
	/// a coin of it is [`Self::barred`] or no coin of the operator's can keep
	/// its re-run apart from a lost round it was in. Returns how many were
	/// voided.
	async fn rerun(&self, round_id: i64, again: &[[u8; 32]]) -> Result<usize, RoundError> {
		let mut never = 0;
		let mut ties: BTreeMap<i64, bool> = BTreeMap::new();
		for id in again {
			for (txid, leaf) in self.store.logged_forfeits_of(id).await? {
				let t = Txid::from_byte_array(txid);
				let in_chain = self.finality.status(&t).await.map_err(|e| RoundError::Chain(e.to_string()))?.in_chain();
				self.store.nursery_set_state(&txid, NurseryState::Lost).await?;
				if !in_chain {
					self.wallet.release(&t).await?;
				}
				log::warn!("round {}: the forfeit {} of coin {} names a round out of the chain; it is not broadcast again while that \
					round is out", round_id, t, LeafId(leaf));
			}
			let Some(p) = self.store.participation(id).await? else { continue };
			let mut why = match self.paid_on(id).await? { Some(w) => Some(w), None => self.barred(&p).await? };
			if why.is_none() {
				for l in self.lost_rounds(id).await? {
					if !ties.contains_key(&l) {
						let round = self.store.round(l).await?.ok_or_else(|| RoundError::Internal(format!("round {} is not recorded", l)))?;
						let coins = self.tie_coins(&round).await?;
						ties.insert(l, !coins.now.is_empty() || coins.later);
					}
					if !ties[&l] {
						let round = self.store.round(l).await?.ok_or_else(|| RoundError::Internal(format!("round {} is not recorded", l)))?;
						why = Some(no_tie(&Txid::from_byte_array(round.txid)));
						break;
					}
				}
			}
			if let Some(why) = why {
				if self.store.void_participation(id, &why).await? {
					never += 1;
				}
				log::warn!("participation {} is never taken again: {}", crate::signer::hex(id), why);
			}
		}
		Ok(never)
	}

	/// Restores the round `r`, held as lost, which is final in the chain
	/// again ([`Store::restore_round`]): every round that ran its
	/// participations again and is not in the chain can now never confirm
	/// beside it, and is retired with it; each participation it ran is back
	/// as it stood in it, its leaves credited, its forfeits for it good
	/// again; what a retired round ran that was never in this one runs again
	/// as after any lost round. A round that ran its participations again and
	/// is in the chain too stays, and its participations with it.
	async fn restore(&self, r: &RoundRow) -> Result<(), RoundError> {
		self.dead_lost_rounds.lock().unwrap_or_else(|e| e.into_inner()).2.remove(&r.round_id);
		let txid = Txid::from_byte_array(r.txid);
		let mut candidates: BTreeSet<i64> = self.store.reruns_of(r.round_id).await?.into_iter().collect();
		for (_, now_in) in self.store.earlier_in(r.round_id).await? {
			candidates.extend(now_in.filter(|c| *c != r.round_id));
		}
		let mut retire = vec![];
		for y in candidates {
			let Some(row) = self.store.round(y).await? else { continue };
			if row.state == RoundState::Lost {
				continue;
			}
			let yt = Txid::from_byte_array(row.txid);
			if self.finality.status(&yt).await.map_err(|e| RoundError::Chain(e.to_string()))?.in_chain() {
				log::error!("round {} ({}) ran participations of round {} ({}) again, and both are in the chain: each participation \
					stays in the round it is in now", y, yt, r.round_id, txid);
				continue;
			}
			retire.push(y);
		}
		// A participation one of whose coins' salts holds another message the
		// signer co-signed (a re-run's forfeit) can never be given its
		// forfeit for this round; one whose coin was spent on the chain
		// otherwise than by its forfeit for the round is its owner's again.
		// The leaves of the round of either are never credited.
		let mut uncredited = self.cosigned_elsewhere(r).await?;
		for (p, why) in self.spent_otherwise(r.round_id).await? {
			if !uncredited.iter().any(|(q, _)| *q == p) {
				uncredited.push((p, why));
			}
		}
		let now = self.now().await?.to_consensus_u32();
		let Some(done) = self.store.restore_round(r.round_id, &retire, now, &uncredited).await? else { return Ok(()) };
		for y in &done.retired {
			if let Some(row) = self.store.round(*y).await? {
				self.store.nursery_set_state(&row.txid, NurseryState::Lost).await?;
				self.wallet.release(&Txid::from_byte_array(row.txid)).await?;
				log::warn!("round {} ({}) can never confirm beside round {} ({}), which is final again: retired", y,
					Txid::from_byte_array(row.txid), r.round_id, txid);
			}
		}
		for (id, why) in &done.left {
			log::warn!("participation {} is not brought back to round {}: {}", crate::signer::hex(id), r.round_id, why);
		}
		if !uncredited.is_empty() {
			log::error!("round {} ({}) is final again with {} participation(s) whose new leaves are their owners' to take on the chain \
				while the coins they gave up went otherwise: the operator's loss, one coin each", r.round_id, txid, uncredited.len());
		}
		let never = self.rerun(r.round_id, &done.rerun).await?;
		match self.store.round_has_unsigned_forfeits(r.round_id).await {
			Ok(true) => self.fill_due.notify_one(),
			Ok(false) => {},
			Err(e) => {
				log::warn!("round {} ({}): checking unsigned forfeits after restore: {}; waking filler", r.round_id, txid, e);
				self.fill_due.notify_one();
			},
		}
		log::warn!("round {} ({}) is final again: restored; {} participation(s) back as they stood in it, {} leaf/leaves credited, \
			{} coin(s) paid out of its leaves live again, {} round(s) retired, {} participation(s) of those run again, {} never taken",
			r.round_id, txid, done.restored.len(), done.credited, done.revived, done.retired.len(), done.rerun.len() - never, never);
		Ok(())
	}

	/// The participations of round `round_id`, final in the chain again, one
	/// of whose coins was spent on the chain otherwise than by its forfeit for
	/// that round, and why: that forfeit refunded while the round was out;
	/// or the coin's last output on the chain (its board output, or a leaf
	/// output of its script the chain shows) spent, in a block or a mempool,
	/// by anything but its forfeit for the round (its owner's exit, another
	/// round's forfeit that came back with the reorganisation). Their leaves
	/// of the round are never credited: their owners hold the records, so the
	/// leaves are theirs to take on the chain, and the loss is the operator's.
	/// The participations of round `r`, final in the chain again, one of
	/// whose coins' salts holds a message the signer co-signed other than
	/// its forfeit for `r` (a forfeit for a round that ran it again while `r`
	/// was out), each with why it is not brought back. The signer co-signs
	/// one message under a salt, ever, so that coin's forfeit for `r` can
	/// never be signed: the participation's new leaves of `r` are never
	/// credited and no preimage of them goes out, and the coin is its owner's
	/// on the chain, by its exit or by that other forfeit's refund.
	async fn cosigned_elsewhere(&self, r: &RoundRow) -> Result<Vec<([u8; 32], String)>, RoundError> {
		let m = arca_covenant::connector_asset(Txid::from_byte_array(r.txid), r.connector_vout).into_inner().to_byte_array();
		let mut out = vec![];
		'participation: for (pid, _) in self.store.earlier_in(r.round_id).await? {
			let Some(p) = self.store.participation(&pid).await? else { continue };
			for i in &p.inputs {
				let Some(salt) = self.store.salt_of_leaf(&i.leaf_id).await? else { continue };
				let held = self.signer.under(&salt).await.map_err(|e| RoundError::Internal(format!("the signer's record: {}", e)))?;
				// Its forfeit for `r`, and a release for `r` (the reclaim of the
				// place it left), are this round's own.
				if let Some(e) = held.iter().find(|e| e.kind.connector() != Some(m)) {
					out.push((pid, format!("coin {} it gave up is under {} {} the signer co-signed (entry {}) while round {} was out of the \
						chain, and the signer co-signs one message under a salt, ever: its forfeit for round {} can never be signed, so its \
						new leaves of the round are never credited and their preimage never goes out; the coin is its owner's on the chain, \
						by its exit or by that forfeit's refund", LeafId(i.leaf_id),
						match e.kind { crate::signer::Signed::Spend => "a spend", crate::signer::Signed::Forfeit(_) => "a forfeit",
							crate::signer::Signed::Release(_) => "a release" },
						crate::signer::hex(&e.digest), e.n, r.round_id, r.round_id)));
					continue 'participation;
				}
			}
		}
		Ok(out)
	}

	async fn spent_otherwise(&self, round_id: i64) -> Result<Vec<([u8; 32], String)>, RoundError> {
		let chain = |e: crate::chain::ChainError| RoundError::Chain(e.to_string());
		let forfeits = self.store.forfeits_naming(round_id).await?;
		let mempool: std::collections::HashSet<Txid> = self.finality.call(|c| c.mempool()).await.map_err(chain)?.into_iter().collect();
		let mut out: Vec<([u8; 32], String)> = vec![];
		let owners = "its new leaves of the round are never credited: they are its owner's to take on the chain, who holds their \
			records, and the loss is the operator's";
		// A forfeit for the round refunded while the round was out.
		for (f, leaf) in &forfeits {
			let at = OutPoint::new(Txid::from_byte_array(*f), 0);
			if !self.finality.status(&at.txid).await.map_err(|e| RoundError::Chain(e.to_string()))?.in_chain() {
				continue;
			}
			let unspent = self.finality.call(move |c| c.unspent(&at, true)).await.map_err(chain)?.is_some();
			if unspent || self.store.watcher_spend(f, 0).await?.is_some() {
				continue;
			}
			if let Some(p) = self.store.forfeit_participation(leaf, round_id).await? {
				if !out.iter().any(|(q, _)| *q == p) {
					out.push((p, format!("its forfeit {} for round {} of coin {} it gave up was refunded on the chain while that round was out \
						of it: {}", at.txid, round_id, LeafId(*leaf), owners)));
				}
			}
		}
		// A coin whose last output on the chain went otherwise.
		for (pid, _) in self.store.earlier_in(round_id).await? {
			if out.iter().any(|(q, _)| *q == pid) {
				continue;
			}
			let Some(p) = self.store.participation(&pid).await? else { continue };
			for i in &p.inputs {
				let mine: Vec<Txid> = forfeits.iter().filter(|(_, l)| *l == i.leaf_id).map(|(f, _)| Txid::from_byte_array(*f)).collect();
				if let Some(how) = self.taken_otherwise(&i.leaf_id, &mine, &mempool).await? {
					out.push((pid, format!("coin {} it gave up was spent on the chain {}, otherwise than by its forfeit for round {}, while \
						that round was out of it: {}", LeafId(i.leaf_id), how, round_id, owners)));
					break;
				}
			}
		}
		Ok(out)
	}

	/// How the coin `leaf_id` was spent on the chain otherwise than by one of
	/// `forfeits` (its forfeits for a round): its board output, or every
	/// leaf output of its script the chain shows, spent in a block or a
	/// mempool, and none of `forfeits` in a block or in `mempool`. `None`
	/// while any of those outputs is unspent (the coin is still to be
	/// claimed, or exited, a conversion or an unroll on its way included), or
	/// the chain shows none of them (it is still off the chain).
	async fn taken_otherwise(&self, leaf_id: &[u8; 32], forfeits: &[Txid], mempool: &std::collections::HashSet<Txid>)
		-> Result<Option<String>, RoundError>
	{
		let chain = |e: crate::chain::ChainError| RoundError::Chain(e.to_string());
		let Some(row) = self.store.leaf(leaf_id).await? else { return Ok(None) };
		// Its board output and the leaf its conversion makes, for a board;
		// every output of its script the chain shows, for a leaf.
		let mut outs: Vec<OutPoint> = vec![];
		let mut scripts = vec![row.script_pubkey.clone()];
		if row.kind == LeafKind::Board {
			if let Some(b) = self.store.board(leaf_id).await? {
				outs.push(OutPoint::new(Txid::from_byte_array(b.txid), b.vout));
				if let Ok(record) = arca_covenant::BoardRecord::from_bytes(&b.record) {
					scripts.push(record.policy().leaf.script_pubkey().to_bytes());
				}
			}
		}
		for s in &scripts {
			outs.extend(self.store.sightings_of(s).await?.into_iter().map(|(t, v)| OutPoint::new(Txid::from_byte_array(t), v)));
		}
		// The last of them the chain shows spent, and what spent it when the
		// server saw that.
		let mut last: Option<(OutPoint, Option<Txid>)> = None;
		for op in outs {
			let txid = op.txid;
			let exists = mempool.contains(&txid) || self.finality.call(move |c| c.tx_block(&txid)).await.map_err(chain)?.is_some();
			if !exists {
				continue;
			}
			if self.finality.call(move |c| c.unspent(&op, true)).await.map_err(chain)?.is_some() {
				return Ok(None);
			}
			let by = self.store.outpoint_spender(&op.txid.to_byte_array(), op.vout).await?.map(Txid::from_byte_array);
			last = Some((op, by));
		}
		let Some((op, spent_by)) = last else { return Ok(None) };
		for f in forfeits {
			let f = *f;
			if mempool.contains(&f) || self.finality.call(move |c| c.tx_block(&f)).await.map_err(chain)?.is_some() {
				return Ok(None);
			}
		}
		let what = match spent_by {
			Some(t) => match self.store.forfeit_round_id(&t.to_byte_array()).await? {
				Some(n) => format!("(its output {}:{}) by {}, a forfeit for round {}", op.txid, op.vout, t, n),
				None => format!("(its output {}:{}) by {}", op.txid, op.vout, t),
			},
			None => format!("(its output {}:{})", op.txid, op.vout),
		};
		Ok(Some(what))
	}

	/// Why the participation `id`, run again after a lost round, is not run
	/// again when its new leaf of a lost round was spent before the round was
	/// lost: paid on out of round, or given up in another participation. What
	/// that spend made rests on the round, and is lost while the round is out;
	/// a second leaf would leave its owner what it spent.
	async fn paid_on(&self, id: &[u8; 32]) -> Result<Option<String>, RoundError> {
		let Some((leaf, round, by)) = self.store.spent_leaf_of_lost_round(id).await? else { return Ok(None) };
		let how = if self.store.transfer(&by).await?.is_some() {
			format!("paid on out of round (transfer {})", crate::signer::hex(&by))
		} else {
			format!("given up in participation {}", crate::signer::hex(&by))
		};
		Ok(Some(format!("its new leaf {} of round {}, which went out of the chain, was {} before the round was lost: what that \
			spend made rests on the round, and is lost while the round is out of the chain. The participation is not run again, since \
			a second leaf would leave its owner what it spent; its coins are its owner's on the chain, and if the round returns the \
			participation is restored as it stood in it, and what the spend made with it", LeafId(leaf), Txid::from_byte_array(round), how)))
	}

	/// Why the participation `p`, run again after a round that could not
	/// return, is never taken: a coin it gave up with a forfeit in the
	/// watcher's log (one for an earlier round of it, which may still
	/// confirm, and is its owner's to refund once its delay has run), or
	/// whose output the server has seen spent on the chain. `None` when it
	/// runs as an ordinary participation.
	async fn barred(&self, p: &ParticipationRow) -> Result<Option<String>, RoundError> {
		for i in &p.inputs {
			let id = LeafId(i.leaf_id);
			if let Some(w) = self.store.watcher_txs("forfeit", &i.leaf_id).await?.first() {
				return Ok(Some(format!("coin {} has a forfeit for an earlier round of this participation, which went out of the \
					chain, in the operator's log ({}): that forfeit may confirm, and is its owner's to refund once its refund delay has \
					run while that round is out; the coin is not taken into a round again, and if the round returns the participation \
					is restored as it stood in it", id, Txid::from_byte_array(w.txid))));
			}
			if let Some(at) = self.spent_on_chain(&i.leaf_id).await? {
				return Ok(Some(format!("coin {}'s output {} is spent on the chain: the coin is not taken into a round again", id, at)));
			}
			// S signs one message under a salt, ever: a forfeit it signed for
			// a round that went out of the chain is that message, and a
			// forfeit for this re-run would be a second, which burns the
			// operator's bond whoever holds the two.
			if let Some(salt) = self.store.salt_of_leaf(&i.leaf_id).await? {
				let held = self.signer.under(&salt).await.map_err(|e| RoundError::Internal(format!("the signer's record: {}", e)))?;
				if let Some(e) = held.first() {
					return Ok(Some(format!("coin {}: the operator's signer has co-signed {} {} under its salt (entry {}), and co-signs \
						one message under a salt, ever: the coin is not given up again in a re-run; its owner's way home is its exit, \
						and if the round returns the participation is restored as it stood in it", id,
						match e.kind { crate::signer::Signed::Spend => "a spend", crate::signer::Signed::Forfeit(_) => "a forfeit",
							crate::signer::Signed::Release(_) => "a release" },
						crate::signer::hex(&e.digest), e.n)));
				}
			}
		}
		Ok(None)
	}

	/// The output of the coin `leaf_id` (its board output, for a board; its
	/// leaf, wherever the chain shows it) when the server has seen it spent
	/// on the chain.
	async fn spent_on_chain(&self, leaf_id: &[u8; 32]) -> Result<Option<OutPoint>, RoundError> {
		let Some(row) = self.store.leaf(leaf_id).await? else { return Ok(None) };
		let outs: Vec<OutPoint> = if row.kind == LeafKind::Board {
			match self.store.board(leaf_id).await? {
				Some(b) => vec![OutPoint::new(Txid::from_byte_array(b.txid), b.vout)],
				None => vec![],
			}
		} else {
			self.store.sightings_of(&row.script_pubkey).await?.into_iter().map(|(t, v)| OutPoint::new(Txid::from_byte_array(t), v)).collect()
		};
		for op in outs {
			if self.store.outpoint_spender(&op.txid.to_byte_array(), op.vout).await?.is_some() {
				return Ok(Some(op));
			}
			let in_chain = self.finality.status(&op.txid).await.map_err(|e| RoundError::Chain(e.to_string()))?.in_chain();
			let unspent = self.finality.call(move |c| c.unspent(&op, true)).await.map_err(|e| RoundError::Chain(e.to_string()))?;
			if in_chain && unspent.is_none() {
				return Ok(Some(op));
			}
		}
		Ok(None)
	}

	/// Flushes buffered same-direction finality transitions in [`Self::pass`],
	/// committing each contiguous non-lost run before retiring any newly-lost
	/// round so earlier transitions preserve order and survive a retire error.
	fn flush_round_batches<'a>(
		&'a self,
		to_finalize: &'a mut Vec<RoundRow>,
		to_unfinalize: &'a mut Vec<RoundRow>,
	) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RoundError>> + Send + 'a>> {
		Box::pin(async move {
			if !to_finalize.is_empty() {
				let batch = std::mem::take(to_finalize);
				let chunk_raw: Vec<[u8; 32]> = batch.iter().map(|r| r.txid).collect();
				let fresh_lost = self.store.nursery_txids_in_state(&chunk_raw, NurseryState::Lost).await?;
				let mut pos = 0;
				while pos < batch.len() {
					if fresh_lost.contains(&batch[pos].txid) {
						self.retire(&batch[pos]).await?;
						pos += 1;
						continue;
					}
					let start = pos;
					while pos < batch.len() && !fresh_lost.contains(&batch[pos].txid) {
						pos += 1;
					}
					let run = &batch[start..pos];
					let ids: Vec<i64> = run.iter().map(|r| r.round_id).collect();
					let txid_by_round: HashMap<i64, Txid> = run.iter()
						.map(|r| (r.round_id, Txid::from_byte_array(r.txid)))
						.collect();
					let mtp = self.now().await?.to_consensus_u32();
					let transitioned = self.store.finalize_rounds_batch(&ids, mtp).await?;
					if !transitioned.is_empty() {
						let mut transitioned_ids = Vec::with_capacity(transitioned.len());
						for (round_id, n) in transitioned {
							transitioned_ids.push(round_id);
							if let Some(txid) = txid_by_round.get(&round_id) {
								log::info!("round {} ({}) is final; {} leaf/leaves credited", round_id, txid, n);
							}
						}
						match self.store.rounds_have_unsigned_forfeits_batch(&transitioned_ids).await {
							Ok(true) => self.fill_due.notify_one(),
							Ok(false) => {},
							Err(e) => {
								log::warn!("rounds {:?}: checking unsigned forfeits after finality: {}; waking filler",
									transitioned_ids, e);
								self.fill_due.notify_one();
							},
						}
					}
				}
			}
			if !to_unfinalize.is_empty() {
				let batch = std::mem::take(to_unfinalize);
				let chunk_raw: Vec<[u8; 32]> = batch.iter().map(|r| r.txid).collect();
				let fresh_lost = self.store.nursery_txids_in_state(&chunk_raw, NurseryState::Lost).await?;
				let mut pos = 0;
				while pos < batch.len() {
					if fresh_lost.contains(&batch[pos].txid) {
						self.retire(&batch[pos]).await?;
						pos += 1;
						continue;
					}
					let start = pos;
					while pos < batch.len() && !fresh_lost.contains(&batch[pos].txid) {
						pos += 1;
					}
					let run = &batch[start..pos];
					let ids: Vec<i64> = run.iter().map(|r| r.round_id).collect();
					let txid_by_round: HashMap<i64, Txid> = run.iter()
						.map(|r| (r.round_id, Txid::from_byte_array(r.txid)))
						.collect();
					let transitioned = self.store.unfinalize_rounds_batch(&ids).await?;
					for (round_id, n) in transitioned {
						if let Some(txid) = txid_by_round.get(&round_id) {
							log::warn!("round {} ({}) is no longer final: {} leaf/leaves uncredited", round_id, txid, n);
						}
					}
				}
			}
			Ok(())
		})
	}

	/// A round that was final and no longer is: back to broadcast, its live
	/// new leaves uncredited until it is final again.
	async fn unfinal(&self, round_id: i64, txid: &Txid) -> Result<(), RoundError> {
		for (_, n) in self.store.unfinalize_rounds_batch(&[round_id]).await? {
			log::warn!("round {} ({}) is no longer final: {} leaf/leaves uncredited", round_id, txid, n);
		}
		Ok(())
	}

	/// Handles a change to the chain: a disconnection that takes a round out
	/// uncredits its leaves at once (the nursery broadcasts it again).
	pub async fn on_chain_event(&self, event: &ChainEvent) -> Result<(), RoundError> {
		if let ChainEvent::Disconnected { watched, .. } = event {
			{
				let mut guard = self.dead_lost_rounds.lock().unwrap_or_else(|e| e.into_inner());
				guard.0 = 0;
				guard.1 = guard.1.wrapping_add(1);
				guard.2.clear();
			}
			for (txid, kind) in watched {
				if kind != NurseryKind::Round.as_str() {
					continue;
				}
				if let Some(r) = self.store.round_by_txid(&txid.to_byte_array()).await? {
					self.unfinal(r.round_id, txid).await?;
				}
			}
		}
		Ok(())
	}

	/// The published tree of the batch paid by output `vout` of the round
	/// whose transaction is `txid`.
	pub async fn tree(&self, txid: &Txid, vout: u32) -> Result<Option<PublishedTree>, RoundError> {
		let (b, leaves) = match self.store.batch(&txid.to_byte_array(), vout).await? {
			Some(x) => x,
			None => return Ok(None),
		};
		let round = self.store.round(b.round_id).await?.ok_or_else(|| RoundError::Internal("a batch without its round".into()))?;
		let schedule = ClockSchedule::decode(&b.schedule).map_err(|e| RoundError::Internal(e.to_string()))?;
		let params = TreeParams {
			asset: AssetId::from_byte_array(b.asset),
			chain: self.params.chain,
			schedule,
			burn: b.burn, delegated_reclaim: b.delegated_reclaim,
			radix: b.radix as usize,
			reserve: match b.reserve {
				StoredReserve::FeeRate { floor_per_kvb, multiple } => ReserveRule::FeeRate { floor_per_kvb, multiple },
				StoredReserve::Fixed { node, entry } => ReserveRule::Fixed { node, entry },
			},
			min_leaf: b.min_leaf,
		};
		let mut specs = Vec::with_capacity(leaves.len());
		for l in &leaves {
			// An htlc-1, order-2, landing-1 or channel-1 leaf's terms, from the
			// record the builder gave it: a tree leaf record, or an
			// accumulator record (which carries no channel).
			let (htlc, order, landing, channel, claim) = match b.kind {
				BatchKind::Tree => {
					let r = arca_covenant::LeafRecord::from_bytes(&l.record).map_err(|e| RoundError::Internal(e.to_string()))?;
					(r.htlc, r.order, r.landing, r.channel, r.claim)
				},
				BatchKind::Accumulator => {
					let r = AccumulatorRecord::from_bytes(&l.record).map_err(|e| RoundError::Internal(e.to_string()))?;
					(r.htlc, r.order, r.landing, None, None)
				},
			};
			specs.push(LeafSpec { claim,
				template: l.template.parse::<Template>().map_err(|e| RoundError::Internal(e.to_string()))?,
				owner: elements::secp256k1_zkp::XOnlyPublicKey::from_slice(&l.owner_key).map_err(|e| RoundError::Internal(e.to_string()))?,
				value: l.value,
				owner_nonce: l.owner_nonce,
				operator_nonce: l.operator_nonce,
				exit_delay: RelativeTime::from_units(l.exit_delay_units).map_err(|e| RoundError::Internal(e.to_string()))?,
				unlock_hash: l.unlock_hash,
				htlc,
				order,
				landing,
				channel,
			});
		}
		let signer_head = self.store.round_signer_head(b.round_id).await?;
		let preimages = self.store.released_preimages(b.round_id, b.vout).await?;
		Ok(Some(PublishedTree {
			round_txid: *txid, batch_vout: b.vout, token_vout: b.token_vout, connector_vout: round.connector_vout, kind: b.kind, params,
			leaves: specs, signer_head, round_state: round.state, preimages,
		}))
	}

	/// Follows the finality service's events and, when `interval` is given,
	/// builds rounds right after each newly final block with at least
	/// `interval` between builds and a timer fallback when no block finalizes.
	/// A pass runs after each of the service's passes (before any round built
	/// on a newly final block so confirmed rounds free their UTXOs and cap
	/// first), after building rounds, and when woken ([`Self::wake`]).
	pub fn spawn(self: &Arc<Self>, interval: Option<Duration>) -> tokio::task::JoinHandle<()> {
		let me = self.clone();
		let rx = self.finality.subscribe();
		tokio::spawn(async move {
			run_loop(me, rx, interval, &RealClock).await;
		})
	}
}

/// Phase-locks automatic round building to newly final blocks while keeping at
/// least `min_interval` between actual round builds and falling back to a
/// timer when no block finalizes.
///
/// The no-block fallback waits `min_interval + fallback_grace` (up to 15 s
/// grace, or a quarter of `min_interval` for short intervals) so a block that
/// arrives slightly past `min_interval` still wins the race and keeps round
/// building phase-locked right after each block instead of firing just before
/// it.
#[derive(Debug, Clone)]
pub(crate) struct RoundSchedule {
	min_interval: Duration,
	fallback_grace: Duration,
	last_final: Option<(u64, BlockHash)>,
	disconnected_from: Option<u64>,
	last_built: Option<tokio::time::Instant>,
	deferred_block: bool,
	next_fallback: tokio::time::Instant,
}

impl RoundSchedule {
	/// Starts a schedule with minimum spacing `min_interval`, firing an
	/// initial startup check at `now`.
	pub(crate) fn new(min_interval: Duration, now: tokio::time::Instant) -> Self {
		let fallback_grace = (min_interval / 4).min(Duration::from_secs(15));
		RoundSchedule {
			min_interval,
			fallback_grace,
			last_final: None,
			disconnected_from: None,
			last_built: None,
			deferred_block: false,
			next_fallback: now,
		}
	}

	/// Records the highest block already final at startup so the first
	/// `Synced` pass at the same tip is not treated as a newly final block.
	pub(crate) fn seed_final(&mut self, final_tip: Option<(u64, BlockHash)>) {
		self.last_final = final_tip;
	}

	/// Notes that a block at `height` left the active chain.
	pub(crate) fn on_disconnected(&mut self, height: u64) {
		self.disconnected_from = Some(self.disconnected_from.map_or(height, |h| h.min(height)));
	}

	/// When the timer arm should next wake up: `last_built + min_interval`
	/// when a newly final block was deferred by minimum spacing, otherwise the
	/// no-block fallback deadline.
	pub(crate) fn next_deadline(&self) -> tokio::time::Instant {
		if self.deferred_block {
			if let Some(last) = self.last_built {
				return (last + self.min_interval).min(self.next_fallback);
			}
		}
		self.next_fallback
	}

	/// Handles the latest finalized tip observed after a finality pass at
	/// `now`. Returns `true` when `run_rounds` should run immediately.
	pub(crate) fn on_final_tip(&mut self, final_tip: Option<(u64, BlockHash)>, now: tokio::time::Instant) -> bool {
		let disc = self.disconnected_from.take();
		let Some((height, hash)) = final_tip else {
			if disc.is_some_and(|d| self.last_final.is_some_and(|(h, _)| h >= d)) {
				self.last_final = None;
			}
			return false;
		};
		let is_new = match self.last_final {
			None => true,
			Some((prev_h, _)) if height > prev_h => true,
			Some((prev_h, prev_hash)) if height == prev_h => {
				hash != prev_hash || disc.is_some_and(|d| d <= height)
			},
			Some(_) => {
				// Chain rolled back to an older already-final block: lower the
				// watermark without triggering so the next block at a higher
				// height is recognized when it finalizes.
				self.last_final = Some((height, hash));
				return false;
			},
		};
		if !is_new {
			return false;
		}
		self.last_final = Some((height, hash));
		match self.last_built {
			None => {
				self.deferred_block = false;
				true
			},
			Some(last) if now.saturating_duration_since(last) >= self.min_interval => {
				self.deferred_block = false;
				true
			},
			Some(_) => {
				self.deferred_block = true;
				false
			},
		}
	}

	/// Handles a timer wakeup at `now`. Returns `true` when `run_rounds`
	/// should run now (either a deferred block whose spacing elapsed or the
	/// no-block fallback).
	pub(crate) fn on_timer(&mut self, now: tokio::time::Instant) -> bool {
		if now < self.next_deadline() {
			return false;
		}
		self.deferred_block = false;
		true
	}

	/// Records a `run_rounds` attempt that started at `started` and finished at
	/// `finished`. When `arm_cooldown` is true (at least one round was built, or
	/// an error left the outcome uncertain), `last_built` is updated to `started`
	/// so subsequent final blocks wait out `min_interval`.
	///
	/// Clean idle attempts advance the fallback deadline so an idle server does
	/// not spin, without arming `last_built` so a subsequent final block still
	/// builds immediately when participations arrive.
	pub(crate) fn record_attempt(&mut self, started: tokio::time::Instant, finished: tokio::time::Instant, arm_cooldown: bool) {
		self.deferred_block = false;
		if arm_cooldown {
			self.last_built = Some(started);
		}
		let fallback = self.min_interval + self.fallback_grace;
		let candidate = started + fallback;
		self.next_fallback = if candidate > finished { candidate } else { finished + fallback };
	}
}

/// Summary of a [`Rounds::run_rounds`] call used by [`run_loop`] to decide
/// whether to arm the `min_interval` cooldown and run a follow-up pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RunOutcome {
	built: usize,
	errs: usize,
}

impl RunOutcome {
	fn arm_cooldown(self) -> bool {
		self.built > 0 || self.errs > 0
	}
}

/// Clock source for [`run_loop`], split out so unit tests can drive time
/// deterministically without wall-clock sleeps.
trait Clock {
	fn now(&self) -> tokio::time::Instant;
	fn sleep_until(&self, deadline: tokio::time::Instant) -> impl std::future::Future<Output = ()> + Send;
}

struct RealClock;

impl Clock for RealClock {
	fn now(&self) -> tokio::time::Instant {
		tokio::time::Instant::now()
	}

	async fn sleep_until(&self, deadline: tokio::time::Instant) {
		tokio::time::sleep_until(deadline).await;
	}
}

/// Operations driven by [`run_loop`], split out so the spawn loop itself can
/// be exercised with a mock runner in unit tests.
trait RoundRunner: Send + Sync + 'static {
	fn on_chain_event(&self, event: &ChainEvent) -> impl std::future::Future<Output = Result<(), RoundError>> + Send;
	fn pass(&self) -> impl std::future::Future<Output = Result<(), RoundError>> + Send;
	fn release_ready(&self) -> impl std::future::Future<Output = Result<(), RoundError>> + Send;
	fn run_rounds(&self) -> impl std::future::Future<Output = Result<RunOutcome, RoundError>> + Send;
	fn latest_final(&self) -> impl std::future::Future<Output = Result<Option<(u64, BlockHash)>, RoundError>> + Send;
	fn wake(&self) -> &tokio::sync::Notify;
	fn release_wake(&self) -> &tokio::sync::Notify;
}

impl RoundRunner for Rounds {
	async fn on_chain_event(&self, event: &ChainEvent) -> Result<(), RoundError> {
		Rounds::on_chain_event(self, event).await
	}

	async fn pass(&self) -> Result<(), RoundError> {
		Rounds::pass(self).await
	}

	async fn release_ready(&self) -> Result<(), RoundError> {
		Rounds::release_ready(self).await
	}

	async fn run_rounds(&self) -> Result<RunOutcome, RoundError> {
		let (built, errs) = Rounds::run_rounds(self).await?;
		Ok(RunOutcome { built: built.len(), errs: errs.len() })
	}

	async fn latest_final(&self) -> Result<Option<(u64, BlockHash)>, RoundError> {
		self.finality.latest_final().await.map_err(|e| RoundError::Chain(e.to_string()))
	}

	fn wake(&self) -> &tokio::sync::Notify {
		&self.wake
	}

	fn release_wake(&self) -> &tokio::sync::Notify {
		&self.release_wake
	}
}

/// Aborts its child task whenever the owning future exits or is aborted.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
	fn drop(&mut self) {
		self.0.abort();
	}
}

async fn run_loop<R: RoundRunner, C: Clock>(
	runner: Arc<R>,
	mut rx: broadcast::Receiver<ChainEvent>,
	interval: Option<Duration>,
	clock: &C,
) {
	// Releases run in an independent task so a wake never suspends
	// `run_rounds()` mid-transaction or checks out a second DB connection in
	// the same task. Dropping or aborting `run_loop` aborts this worker too.
	let _release_worker = AbortOnDrop(tokio::spawn({
		let runner = Arc::clone(&runner);
		async move {
			loop {
				runner.release_wake().notified().await;
				if let Err(e) = runner.release_ready().await {
					log::warn!("rounds: {}", e);
				}
			}
		}
	}));
	let mut schedule = interval.map(|d| RoundSchedule::new(d, clock.now()));
	if let Some(sched) = schedule.as_mut() {
		match runner.latest_final().await {
			Ok(fin) => sched.seed_final(fin),
			Err(e) => log::warn!("rounds: {}", e),
		}
	}
	loop {
		let deadline = schedule.as_ref().map(|s| s.next_deadline());
		let r = tokio::select! {
			d = crate::chain::drain(&mut rx) => {
				let mut r = Ok(());
				for e in d.events.iter() {
					if let ChainEvent::Disconnected { height, .. } = e {
						if let Some(sched) = schedule.as_mut() {
							sched.on_disconnected(*height);
						}
						if let Err(e) = runner.on_chain_event(e).await {
							log::warn!("rounds: {}", e);
						}
					}
				}
				if d.synced || d.lagged > 0 {
					r = runner.pass().await;
					if !d.closed && r.is_ok() {
						if let Some(sched) = schedule.as_mut() {
							match runner.latest_final().await {
								Ok(fin) => {
									let now = clock.now();
									if sched.on_final_tip(fin, now) {
										let res = runner.run_rounds().await;
										let finished = clock.now();
										let arm_cooldown = match &res {
											Ok(outcome) => outcome.arm_cooldown(),
											Err(_) => true,
										};
										sched.record_attempt(now, finished, arm_cooldown);
										r = match res {
											Ok(outcome) if outcome.arm_cooldown() => runner.pass().await,
											Ok(_) => Ok(()),
											Err(e) => Err(e),
										};
									}
								},
								Err(e) => r = Err(e),
							}
						}
					}
				}
				if d.closed {
					return;
				}
				r
			},
			_ = async {
				match deadline {
					Some(at) => clock.sleep_until(at).await,
					None => std::future::pending::<()>().await,
				}
			} => {
				let Some(sched) = schedule.as_mut() else { continue };
				let started = clock.now();
				if !sched.on_timer(started) {
					continue;
				}
				let res = runner.run_rounds().await;
				let finished = clock.now();
				let arm_cooldown = match &res {
					Ok(outcome) => outcome.arm_cooldown(),
					Err(_) => true,
				};
				sched.record_attempt(started, finished, arm_cooldown);
				match res {
					Ok(_) => runner.pass().await,
					Err(e) => Err(e),
				}
			},
			_ = runner.wake().notified() => runner.pass().await,
		};
		if let Err(e) = r {
			log::warn!("rounds: {}", e);
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A dropped round's coin that cannot be spent is said once while the
	/// reason stands, again when it changes, and for each round and topic
	/// apart.
	#[test]
	fn a_standing_reason_is_said_once_and_a_changed_one_again() {
		let (a, b) = ([0xa1; 32], [0xb2; 32]);
		let raced = RoundError::from(WalletError::Raced).to_string();
		let chain = RoundError::Chain("no answer".into()).to_string();
		assert!(said_anew(&a, "void", &raced), "the first time");
		assert!(!said_anew(&a, "void", &raced));
		assert!(!said_anew(&a, "void", &raced));
		assert!(said_anew(&a, "void", &chain), "another reason");
		assert!(!said_anew(&a, "void", &chain));
		assert!(said_anew(&a, "void", &raced), "the first reason again, after another");
		assert!(said_anew(&b, "void", &raced), "another round");
		assert!(said_anew(&a, "kill", &raced), "another topic");
		assert!(!said_anew(&a, "void", &raced), "neither disturbs the first");
	}

	/// A held round's forfeit window runs from when it was built while the
	/// server serves, so the chain's clock moving on while it runs ends it on
	/// time; for a round built before the server started serving, it runs
	/// from then, so a stop longer than the window ends nobody's at the
	/// restart.
	#[test]
	fn a_held_rounds_window_runs_from_when_the_server_serves_it() {
		let window = 600u32;
		let passed = |now: u32, created: u32, serving: u32| now >= forfeit_window_from(created, serving) + window;
		// Built while the server serves: the window from the build, the clock
		// moving on ends it on time.
		let (serving, built) = (1_800_000_000, 1_800_000_500);
		assert_eq!(forfeit_window_from(built, serving), built);
		assert!(!passed(built + window - 1, built, serving));
		assert!(passed(built + window, built, serving));
		assert!(passed(built + 700, built, serving), "a test's 700 s ends it");
		// Built before a stop of an hour: a whole window from the restart.
		let (built, restart) = (1_800_000_000, 1_800_003_600);
		assert!(!passed(restart, built, restart), "nobody is voided at the restart");
		assert!(!passed(restart + window - 1, built, restart));
		assert!(passed(restart + window, built, restart));
		// A stop shorter than the window: still a whole window from the
		// restart, never less than from the build.
		let restart = built + 60;
		assert_eq!(forfeit_window_from(built, restart), restart);
		assert!(!passed(built + window, built, restart));
	}

	/// A participation that answered in dropped held rounds runs again with
	/// the others after the first drop, and alone from the second in a row.
	#[test]
	fn an_answering_participation_runs_alone_after_two_drops_in_a_row() {
		assert_eq!(ISOLATE_AFTER_DROPS, 2);
		assert_eq!(held_drops(&[]), 0);
		assert_eq!(held_drops(&[false, true, true]), 0, "its last round was not a dropped held round");
		assert_eq!(held_drops(&[true]), 1);
		assert_eq!(held_drops(&[true, false, true]), 1, "in a row");
		assert_eq!(held_drops(&[true, true]), 2);
		assert_eq!(held_drops(&[true, true, true]), 3);
	}

	/// A build of the rounds tries every asset's free and shared rounds, and
	/// every shared fill round, before any round of its own; a struck
	/// coin's participation gets one round of its own an asset a build, an
	/// isolated one up to [`SOLO_ROUNDS_PER_PASS`]; and a round of its own
	/// past the first of an asset is built only while the pool keeps a coin
	/// of each asset the round pays from.
	#[test]
	fn rounds_of_their_own_come_last_and_a_struck_coin_gets_one_a_build() {
		let (a, b, t) = (AssetId::from_slice(&[1; 32]).unwrap(), AssetId::from_slice(&[2; 32]).unwrap(),
			AssetId::from_slice(&[3; 32]).unwrap());
		let order = pass_order(&[a, b], &[t]);
		let first_alone = order.iter().position(|(k, _)| matches!(k, PassRound::Alone(_) | PassRound::AloneFill(_))).unwrap();
		assert_eq!(&order[..first_alone], &[(PassRound::Free, a), (PassRound::Shared, a), (PassRound::Free, b), (PassRound::Shared, b),
			(PassRound::Fill, t)], "every asset's rounds that share come first");
		assert_eq!(&order[first_alone..], &[
			(PassRound::Alone(Alone::Isolated), a), (PassRound::Alone(Alone::Struck), a),
			(PassRound::Alone(Alone::Isolated), b), (PassRound::Alone(Alone::Struck), b),
			(PassRound::AloneFill(Alone::Isolated), t), (PassRound::AloneFill(Alone::Struck), t),
		], "then the rounds of their own, the isolated first");

		assert_eq!(Alone::Struck.most_per_pass(), 1, "a struck coin: one round of its own an asset a build");
		assert_eq!(Alone::Isolated.most_per_pass(), SOLO_ROUNDS_PER_PASS);
		assert_eq!(SOLO_ROUNDS_PER_PASS, 32);
		assert_eq!(Alone::Any.most_per_pass(), 1);
		let picks = Picks { isolated: vec![[1; 32], [2; 32]], solo: vec![[3; 32]], ..Picks::default() };
		assert_eq!(Alone::Isolated.of(&picks), vec![[1; 32], [2; 32]]);
		assert_eq!(Alone::Struck.of(&picks), vec![[3; 32]]);
		assert_eq!(Alone::Any.of(&picks), vec![[1; 32], [2; 32], [3; 32]], "the isolated first");

		assert_eq!(MIN_POOL_UTXO_RESERVE_FOR_SOLO, 1);
		assert!(alone_room(0, &[1]), "the first round of its own runs on a pool of one coin");
		assert!(alone_room(0, &[0]), "and is never held back by the reserve: the build itself finds the pool short");
		assert!(alone_room(1, &[2]), "a second leaves a coin");
		assert!(!alone_room(1, &[1]), "a second would take the last coin");
		assert!(!alone_room(5, &[9, 1]), "nor the fee asset's last coin");
		assert!(alone_room(5, &[9, 2]));
	}

	/// No more than [`KILLS_PER_WINDOW`] kill spends in any window of median
	/// time; room again as the oldest leaves the window.
	#[test]
	fn dropped_rounds_are_killed_within_a_budget_a_window() {
		let (window, cap) = (600u32, KILLS_PER_WINDOW);
		let mut b = KillBudget::default();
		let t = 1_800_000_000u32;
		for i in 0..cap as u32 {
			assert!(b.room(t + i, window, cap), "kill {}", i);
			b.made(t + i);
		}
		assert!(!b.room(t + cap as u32, window, cap), "the budget is spent");
		assert!(!b.room(t + window - 1, window, cap), "still within the window of the first");
		assert!(b.room(t + window, window, cap), "the first left the window");
		b.made(t + window);
		assert!(!b.room(t + window, window, cap), "and its room is taken again");
		assert!(b.room(t + 2 * window + cap as u32, window, cap), "a window later every kill has left it");
		// Room asked and not used takes none.
		let mut b = KillBudget::default();
		for _ in 0..10 {
			assert!(b.room(t, window, cap));
		}
	}

	/// The seconds a pass and a poll take: rounded up, at least 1, and at
	/// most `u32::MAX` however long either is, with no overflow.
	#[test]
	fn pass_seconds_round_up_and_saturate() {
		assert_eq!(pass_seconds(Duration::ZERO, Duration::ZERO), 1);
		assert_eq!(pass_seconds(Duration::from_millis(1_200), Duration::from_millis(200)), 2);
		assert_eq!(pass_seconds(Duration::from_secs(3), Duration::from_secs(2)), 5);
		assert_eq!(pass_seconds(Duration::MAX, Duration::from_millis(200)), u32::MAX);
		assert_eq!(pass_seconds(Duration::from_secs(1), Duration::MAX), u32::MAX);
		assert_eq!(pass_seconds(Duration::MAX, Duration::MAX), u32::MAX);
	}

	/// The cap's judgement on its own: one asset X, coins of 10, a cap of 15.
	mod cap {
		use super::*;

		const V: u64 = 10;

		fn x() -> AssetId {
			AssetId::from_slice(&[9; 32]).unwrap()
		}

		fn id(n: u8) -> [u8; 32] {
			[n; 32]
		}

		/// A participation giving up `pinning` (coins on open nodes that can
		/// come back) and `fresh` (coins opening something new).
		fn ask(pinning: &[u8], fresh: &[u8]) -> CapAsk {
			let mut a = CapAsk::default();
			for c in pinning.iter().chain(fresh) {
				*a.adds.entry(x()).or_default() += V;
				a.given.insert(id(*c));
			}
			if !fresh.is_empty() {
				a.opens.insert(x(), V * fresh.len() as u64);
			}
			a
		}

		/// Open nodes, each with the coins it lacks and the coin of 10 it
		/// holds in flight.
		fn world(nodes: &[(u8, &[u8])]) -> (BTreeMap<[u8; 32], Lacking>, BTreeMap<[u8; 32], (AssetId, u64, Vec<Option<[u8; 32]>>)>) {
			let mut missing = BTreeMap::new();
			let mut flight = BTreeMap::new();
			for (h, lacks) in nodes {
				missing.insert(id(*h), Lacking { asset: x(), slots: lacks.iter().map(|l| id(*l)).collect() });
				flight.insert(id(100 + *h), (x(), V, vec![Some(id(*h))]));
			}
			(missing, flight)
		}

		fn judge(nodes: &[(u8, &[u8])], extra: u64, asks: &[CapAsk]) -> Vec<bool> {
			let caps = BTreeMap::from([(x(), 15)]);
			let (missing, mut coins) = world(nodes);
			if extra > 0 {
				// In flight on a node no waiting participation holds back.
				coins.insert(id(250), (x(), extra, vec![Some(id(251))]));
			}
			let flight = BTreeMap::from([(x(), coins.values().map(|c| c.1).sum::<u64>())]);
			CapJudge::new(&caps, flight, &coins, &missing).judge(asks).into_iter().map(|v| v == CapVerdict::Runs).collect()
		}

		#[test]
		fn a_nodes_last_coin_is_credited_once() {
			// Node 1 lacks coin 11. Its last coin beside one fresh coin brings
			// back as much as it opens; beside two it opens more.
			assert_eq!(judge(&[(1, &[11])], 0, &[ask(&[11], &[20])]), vec![true]);
			assert_eq!(judge(&[(1, &[11])], 1, &[ask(&[11], &[20, 21])]), vec![false]);
			// So even when all in flight is node 1's: its holder brings it
			// back alone, by refreshing coin 11 without fresh ones.
			assert_eq!(judge(&[(1, &[11])], 0, &[ask(&[11], &[20, 21])]), vec![false]);
			assert_eq!(judge(&[(1, &[11])], 0, &[ask(&[11], &[20, 21]), ask(&[11], &[])]), vec![false, true]);
		}

		#[test]
		fn a_node_that_lacks_an_idle_coin_is_not_stuck_on_its_holders() {
			// Node 1 lacks 11 (refreshed beside a fresh coin) and 12, which
			// nobody offers: running 11 brings nothing back, so it waits.
			assert_eq!(judge(&[(1, &[11, 12])], 0, &[ask(&[11], &[20])]), vec![false]);
		}

		#[test]
		fn two_holders_of_a_nodes_last_coins_both_run() {
			// Node 1 lacks coins 11 (P's) and 12 (Q's), each beside a fresh one.
			assert_eq!(judge(&[(1, &[11, 12])], 0, &[ask(&[11], &[20]), ask(&[12], &[21])]), vec![true, true]);
			// With other value in flight that can come back without them,
			// they wait for it.
			assert_eq!(judge(&[(1, &[11, 12])], 1, &[ask(&[11], &[20]), ask(&[12], &[21])]), vec![false, false]);
		}

		#[test]
		fn holders_that_together_bring_a_node_back_run_together() {
			// Node 1 lacks 11 and 12, refreshed alone: neither fits on its
			// own beside other value in flight, both fit together.
			assert_eq!(judge(&[(1, &[11, 12])], 4, &[ask(&[11], &[]), ask(&[12], &[])]), vec![true, true]);
			// A refresh in between that fits runs too, in its turn.
			assert_eq!(judge(&[(1, &[11, 12])], 4, &[ask(&[11], &[]), ask(&[], &[]), ask(&[12], &[])]), vec![true, true, true]);
		}

		#[test]
		fn waiting_that_frees_nothing_unsticks_one_node_a_pass() {
			// Nodes 1 and 2, each lacking two holders' coins beside fresh
			// ones: all in flight comes back only through them. One holder
			// runs whatever the cap, its node's other holder beside it, and
			// the other node waits: in flight is no longer all theirs.
			let asks = [ask(&[11], &[20]), ask(&[12], &[21]), ask(&[13], &[22]), ask(&[14], &[23])];
			assert_eq!(judge(&[(1, &[11, 12]), (2, &[13, 14])], 0, &asks), vec![true, true, false, false]);
		}

		#[test]
		fn the_unstuck_participation_opens_at_most_one_cap() {
			// Node 1 holds 10 in flight and lacks 11 (P's) and 12 (Q's). P
			// gives up 11 beside a billion of fresh value: it waits, and Q,
			// beside one fresh coin, runs by the rule instead.
			let caps = BTreeMap::from([(x(), 15)]);
			let (missing, coins) = world(&[(1, &[11, 12])]);
			let huge = 1_000_000_000u64;
			let mut p = ask(&[11], &[]);
			*p.adds.get_mut(&x()).unwrap() += huge;
			p.opens.insert(x(), huge);
			p.given.insert(id(200));
			let verdicts = CapJudge::new(&caps, BTreeMap::from([(x(), V)]), &coins, &missing).judge(&[p, ask(&[12], &[21])]);
			// Q's run leaves 3V in flight; P would bring node 1 back (V) and open the rest.
			assert_eq!(verdicts[0], CapVerdict::Waits { asset: x(), in_flight: 3 * V, would: 2 * V + huge }, "{:?}", verdicts);
			assert_eq!(verdicts[1], CapVerdict::Runs);
			// One cap's worth of fresh value is the most it carries.
			let mut p = ask(&[11], &[]);
			*p.adds.get_mut(&x()).unwrap() += 15;
			p.opens.insert(x(), 15);
			let verdicts = CapJudge::new(&caps, BTreeMap::from([(x(), V)]), &coins, &missing).judge(&[p, ask(&[12], &[21])]);
			assert_eq!(verdicts, vec![CapVerdict::Runs, CapVerdict::Runs]);
		}

		#[test]
		fn a_coin_on_a_node_that_lacks_an_idle_coin_is_not_pinned() {
			// Node 1 lacks 11 and 12; coin 101 rests on node 1 AND node 2,
			// which lacks 13 that nobody offers. Bringing node 1 back frees
			// nothing of coin 101, so waiting is not futile: P and Q wait.
			let caps = BTreeMap::from([(x(), 15)]);
			let mut missing = BTreeMap::new();
			missing.insert(id(1), Lacking { asset: x(), slots: vec![id(11), id(12)] });
			missing.insert(id(2), Lacking { asset: x(), slots: vec![id(13)] });
			let mut coins = BTreeMap::new();
			coins.insert(id(101), (x(), 100, vec![Some(id(1)), Some(id(2))]));
			let verdicts = CapJudge::new(&caps, BTreeMap::from([(x(), 100)]), &coins, &missing)
				.judge(&[ask(&[11], &[20]), ask(&[12], &[23])]);
			assert!(verdicts.iter().all(|v| *v != CapVerdict::Runs), "{:?}", verdicts);
			// With node 2 lacking nothing the waiting frees, coin 101 rests
			// on node 1 alone as far as anyone can help: it is pinned there.
			coins.insert(id(101), (x(), 100, vec![Some(id(1))]));
			let verdicts = CapJudge::new(&caps, BTreeMap::from([(x(), 100)]), &coins, &missing)
				.judge(&[ask(&[11], &[20]), ask(&[12], &[23])]);
			assert_eq!(verdicts, vec![CapVerdict::Runs, CapVerdict::Runs]);
		}

		#[test]
		fn a_node_is_credited_with_what_leaves_flight() {
			// Node 1 lacks 11. Coin 101 (15) rests on node 1 and on node 2,
			// which lacks 13: node 1's reclaim leaves it in flight, so a
			// refresh of 11 beside a fresh coin is credited nothing and waits.
			let caps = BTreeMap::from([(x(), 15)]);
			let mut missing = BTreeMap::new();
			missing.insert(id(1), Lacking { asset: x(), slots: vec![id(11)] });
			missing.insert(id(2), Lacking { asset: x(), slots: vec![id(13)] });
			let mut coins = BTreeMap::new();
			coins.insert(id(101), (x(), 15, vec![Some(id(1)), Some(id(2))]));
			let verdicts = CapJudge::new(&caps, BTreeMap::from([(x(), 15)]), &coins, &missing).judge(&[ask(&[11], &[20])]);
			assert_eq!(verdicts, vec![CapVerdict::Waits { asset: x(), in_flight: 15, would: 25 }]);
			// Brought back with node 2 in the same pass, it is credited.
			let verdicts = CapJudge::new(&caps, BTreeMap::from([(x(), 15)]), &coins, &missing)
				.judge(&[ask(&[13], &[]), ask(&[11], &[20])]);
			assert_eq!(verdicts, vec![CapVerdict::Runs, CapVerdict::Runs]);
			// A coin resting on node 1 alone is credited at its value.
			coins.insert(id(101), (x(), 15, vec![Some(id(1))]));
			let verdicts = CapJudge::new(&caps, BTreeMap::from([(x(), 15)]), &coins, &missing).judge(&[ask(&[11], &[20])]);
			assert_eq!(verdicts, vec![CapVerdict::Runs]);
		}

		/// A cap of 100 with 10 in flight on node 1 and `extra` on a node no
		/// waiting participation holds back.
		fn judge_100(nodes: &[(u8, &[u8])], extra: u64, asks: &[CapAsk]) -> (Vec<CapVerdict>, Vec<Vec<usize>>) {
			let caps = BTreeMap::from([(x(), 100)]);
			let (missing, mut coins) = world(nodes);
			coins.insert(id(250), (x(), extra, vec![Some(id(251))]));
			let flight = BTreeMap::from([(x(), coins.values().map(|c| c.1).sum::<u64>())]);
			CapJudge::new(&caps, flight, &coins, &missing).judge_sets(asks)
		}

		#[test]
		fn holders_that_bring_a_node_back_run_beside_value_held_elsewhere() {
			// The testnet's tSEQ, 2026-11-05: node 1 lacks three holders'
			// coins, each refreshed beside a fresh one, and the asset is over
			// its cap with value nobody waiting can bring back (95 + 10 of a
			// cap of 100). The three run together and node 1 comes back; a
			// refresh beside them that brings nothing back still waits.
			let asks = [ask(&[11], &[20]), ask(&[], &[24]), ask(&[12], &[21]), ask(&[13], &[22])];
			let (v, sets) = judge_100(&[(1, &[11, 12, 13])], 95, &asks);
			assert_eq!(v[0], CapVerdict::Runs);
			assert_eq!(v[2], CapVerdict::Runs);
			assert_eq!(v[3], CapVerdict::Runs);
			// 105 in flight and the set's 60 given up (node 1's 10 and the
			// set's last coins to come back with it).
			assert_eq!(v[1], CapVerdict::Waits { asset: x(), in_flight: 165, would: 175 }, "{:?}", v);
			assert_eq!(sets, vec![vec![0, 2, 3]]);
			// One holder alone of the three brings nothing back: it waits.
			let (v, sets) = judge_100(&[(1, &[11, 12, 13])], 95, &[ask(&[11], &[20]), ask(&[12], &[21])]);
			assert!(v.iter().all(|v| *v != CapVerdict::Runs), "{:?}", v);
			assert!(sets.is_empty());
		}

		#[test]
		fn a_set_carries_at_most_one_cap_and_leaves_at_most_two() {
			// The set's own new value: P beside nine fresh coins and Q beside
			// two open 110, past one cap of 100.
			let p = ask(&[11], &[20, 21, 22, 23, 24, 25, 26, 27, 28]);
			let (v, _) = judge_100(&[(1, &[11, 12])], 95, &[p, ask(&[12], &[29, 30])]);
			assert!(v.iter().all(|v| *v != CapVerdict::Runs), "{:?}", v);
			// What it leaves in flight: 195 + 20 − 10 is past twice the cap.
			let (v, _) = judge_100(&[(1, &[11, 12])], 185, &[ask(&[11], &[20]), ask(&[12], &[21])]);
			assert!(v.iter().all(|v| *v != CapVerdict::Runs), "{:?}", v);
			// At twice the cap exactly it runs.
			let (v, _) = judge_100(&[(1, &[11, 12])], 180, &[ask(&[11], &[20]), ask(&[12], &[21])]);
			assert_eq!(v, vec![CapVerdict::Runs, CapVerdict::Runs]);
		}

		#[test]
		fn the_set_rule_frees_one_node_a_pass() {
			// Two nodes, each brought back by two holders: one set a pass.
			let asks = [ask(&[11], &[20]), ask(&[12], &[21]), ask(&[13], &[22]), ask(&[14], &[23])];
			let (v, sets) = judge_100(&[(1, &[11, 12]), (2, &[13, 14])], 95, &asks);
			assert_eq!(v.iter().filter(|v| **v == CapVerdict::Runs).count(), 2, "{:?}", v);
			assert_eq!(sets.len(), 1);
		}

		#[test]
		fn a_set_short_of_a_member_runs_none_of_it() {
			let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
			let sets = vec![vec![a, b]];
			assert!(broken_sets(&HashSet::from([a, b, c]), &sets).is_empty());
			assert_eq!(broken_sets(&HashSet::from([a, c]), &sets), HashSet::from([a, b]));
		}

		#[test]
		fn exempt_and_capless_participations_run() {
			let mut a = ask(&[], &[20, 21, 22]);
			a.exempt = true;
			assert_eq!(judge(&[(1, &[11])], 0, &[a, ask(&[], &[])]), vec![true, true]);
		}

		/// A refresh giving up fresh coins of 10: `arriving`, those it names
		/// that the operator's records bear out as payments arriving
		/// ([`Rounds::arriving_coins`]), and `other`, those judged as any coin
		/// (a name the records do not bear out, as the wallet's own change,
		/// and a coin not named).
		fn lane_ask(arriving: &[u8], other: &[u8]) -> CapAsk {
			let mut a = ask(&[], &[arriving, other].concat());
			if !arriving.is_empty() {
				a.arriving.insert(x(), V * arriving.len() as u64);
			}
			a
		}

		/// The cap of 15 with `in_flight` in flight on a node none of `asks`
		/// brings back, and payments arriving given a lane of `lane` (none for 0).
		fn judge_lane(in_flight: u64, lane: u64, asks: &[CapAsk]) -> Vec<CapVerdict> {
			let caps = BTreeMap::from([(x(), 15)]);
			let coins = BTreeMap::from([(id(250), (x(), in_flight, vec![Some(id(251))]))]);
			let lanes = if lane > 0 { BTreeMap::from([(x(), lane)]) } else { BTreeMap::new() };
			CapJudge::new(&caps, BTreeMap::from([(x(), in_flight)]), &coins, &BTreeMap::new()).with_lanes(lanes).judge(asks)
		}

		#[test]
		fn payments_arriving_the_records_bear_out_run_past_the_cap_within_the_lane() {
			// 10 in flight: a coin of 10 takes it to 20, past the cap of 15.
			assert_eq!(judge_lane(10, 10, &[lane_ask(&[20], &[])]), vec![CapVerdict::Runs], "within the cap and the lane of 10");
			assert_eq!(judge_lane(10, 10, &[lane_ask(&[], &[20])]), vec![CapVerdict::Waits { asset: x(), in_flight: 10, would: 20 }],
				"the same coin, not borne out: the cap alone");
			assert_eq!(judge_lane(10, 0, &[lane_ask(&[20], &[])]), vec![CapVerdict::Waits { asset: x(), in_flight: 10, would: 20 }],
				"no lane: the cap alone");
			// Two coins of payments arriving take it to 30, past the lane too.
			assert_eq!(judge_lane(10, 10, &[lane_ask(&[20, 21], &[])]), vec![CapVerdict::Waits { asset: x(), in_flight: 10, would: 30 }]);
			// The lane is shared: what one refresh of payments arriving took
			// counts in flight for the next.
			assert_eq!(judge_lane(10, 10, &[lane_ask(&[20], &[]), lane_ask(&[21], &[])]),
				vec![CapVerdict::Runs, CapVerdict::Waits { asset: x(), in_flight: 20, would: 30 }]);
		}

		/// arca #754: a refresh names a payment arriving that the operator's
		/// records bear out, and the wallet's own change, which they show the
		/// wallet's own. The change's name is dropped alone: the payment keeps
		/// its lane, where judging the whole refresh as any refresh would hold
		/// it at the cap. What the refresh opens beside the payment stays
		/// within the cap, so no lane is had by naming one payment beside
		/// coins of any size.
		#[test]
		fn a_name_the_records_do_not_bear_out_takes_nothing_from_the_others() {
			// 5 in flight, a lane of 20: the payment and the change open 20.
			assert_eq!(judge_lane(5, 20, &[lane_ask(&[20], &[21])]), vec![CapVerdict::Runs],
				"the payment in the lane, the change within the cap (5 + 10)");
			assert_eq!(judge_lane(5, 20, &[lane_ask(&[], &[20, 21])]), vec![CapVerdict::Waits { asset: x(), in_flight: 5, would: 25 }],
				"the whole refresh judged as any: what it would be had the change's name cost the payment its lane");
			// 10 in flight: the change alone would take it past the cap (10 +
			// 10), so the refresh waits whatever the lane; the payment alone runs.
			assert_eq!(judge_lane(10, 20, &[lane_ask(&[20], &[21])]), vec![CapVerdict::Waits { asset: x(), in_flight: 10, would: 30 }]);
			assert_eq!(judge_lane(10, 20, &[lane_ask(&[20], &[])]), vec![CapVerdict::Runs]);
			// Nothing borne out, nothing in the lane: a refresh naming only
			// its own change is judged as any.
			assert_eq!(judge_lane(10, 20, &[lane_ask(&[], &[21])]), vec![CapVerdict::Waits { asset: x(), in_flight: 10, would: 20 }]);
		}

		/// arca #754 as reported, at a cap of 1,000,000 with 900,000 in flight
		/// and a lane of 1,000,000: the refresh of the wallet's own change of
		/// 499,520, which the wallet once named arriving, is judged as any and
		/// waits (the operator's message, "900000 of a cap of 1000000 in
		/// flight; this refresh would take it to 1399520"), while the refresh
		/// of the older payment of 600,000, which the records bear out, runs.
		#[test]
		fn the_reported_refresh_of_own_change_waits_and_the_older_payment_runs() {
			let caps = BTreeMap::from([(x(), 1_000_000)]);
			let coins = BTreeMap::from([(id(250), (x(), 900_000, vec![Some(id(251))]))]);
			let refresh = |leaf: u8, value: u64, borne_out: bool| {
				let mut a = CapAsk::default();
				a.adds.insert(x(), value);
				a.opens.insert(x(), value);
				a.given.insert(id(leaf));
				if borne_out {
					a.arriving.insert(x(), value);
				}
				a
			};
			let judge = |a: CapAsk| CapJudge::new(&caps, BTreeMap::from([(x(), 900_000)]), &coins, &BTreeMap::new())
				.with_lanes(BTreeMap::from([(x(), 1_000_000)])).judge(&[a]);
			assert_eq!(judge(refresh(30, 499_520, false)), vec![CapVerdict::Waits { asset: x(), in_flight: 900_000, would: 1_399_520 }]);
			assert_eq!(judge(refresh(31, 600_000, true)), vec![CapVerdict::Runs]);
		}
	}

	/// arca #754: each name of a participation's `arriving` is taken or
	/// dropped on its own. A name that is no leaf id, names no input, or
	/// names an input given back is dropped, and the others are kept, each
	/// once, in the order named, for the operator's records to judge.
	#[test]
	fn each_arriving_name_is_dropped_on_its_own() {
		let input = |n: u8, returned: bool| crate::store::ParticipationInput { leaf_id: [n; 32], asset: [9; 32], value: 10, margin: 0,
			attestation: [0; 64], returned };
		let hex = |n: u8| crate::signer::hex(&[n; 32]);
		let row = |arriving: Vec<String>| ParticipationRow {
			record_formats: vec![], arriving,
			id: [1; 32], unlock_hash: [0; 32], preimage: [0; 32], attempt: 0, round_id: None, state: ParticipationState::Pending,
			not_before: None, refund_delay_units: 1, inputs: vec![input(11, false), input(12, false), input(13, true)], outputs: vec![],
			fees: vec![], waiting: None, void_reason: None, fill: None,
		};
		let named = named_arriving(&row(vec!["not hex".into(), hex(12), hex(40), hex(13), hex(11), hex(12), hex(11)[..62].to_string()]));
		assert_eq!(named, vec![[12; 32], [11; 32]], "the two inputs still given up, once each, in the order named");
		assert!(named_arriving(&row(vec![hex(13), hex(40)])).is_empty(), "nothing left to judge: no coin in the lane");
		assert!(named_arriving(&row(vec![])).is_empty());
	}

	#[test]
	fn a_holder_that_moves_soon_has_a_batch_of_its_own() {
		let a = AssetId::from_slice(&[1; 32]).unwrap();
		let b = AssetId::from_slice(&[2; 32]).unwrap();
		let (m, n) = (Some([7u8; 32]), Some([8u8; 32]));
		// A maker's four leaves over two participations, a smaller holder's
		// one, two leaves of nobody's, and one of another asset.
		let leaves = vec![(a, None, 10, 0, 0), (a, m, 100, 1, 0), (a, m, 100, 1, 1), (a, n, 5, 2, 0), (a, m, 100, 3, 0),
			(a, m, 100, 3, 1), (a, None, 10, 4, 0), (b, m, 50, 5, 0)];
		let p = plan_batches(&leaves, 8);
		let shape: Vec<(AssetId, bool, Vec<(usize, usize)>)> = p.iter().map(|b| (b.asset, b.own, b.leaves.clone())).collect();
		assert_eq!(shape, vec![
			(a, true, vec![(1, 0), (1, 1), (3, 0), (3, 1)]),
			(a, true, vec![(2, 0)]),
			(a, false, vec![(0, 0), (4, 0)]),
			(b, true, vec![(5, 0)]),
		]);
		// One batch of its own a round: the holder with the most value.
		let p = plan_batches(&leaves, 1);
		assert_eq!(p.iter().filter(|b| b.own).count(), 2, "the maker's, in both its assets");
		assert_eq!(p.iter().find(|b| b.asset == a && !b.own).unwrap().leaves, vec![(0, 0), (2, 0), (4, 0)]);
		// None: one batch an asset, every leaf in it, a holder's side by side.
		let p = plan_batches(&leaves, 0);
		assert_eq!(p.len(), 2);
		assert_eq!(p[0].leaves, vec![(0, 0), (1, 0), (1, 1), (3, 0), (3, 1), (2, 0), (4, 0)]);
	}

	#[test]
	fn batches_of_splits_htlc3_away_from_landing2_only_wallets_without_splitting_landing2_rounds() {
		let z = AssetId::from_byte_array([9; 32]);
		let mk_row = |id: u8, template: &str, formats: &[&str]| ParticipationRow {
			record_formats: formats.iter().map(|s| (*s).to_string()).collect(),
			arriving: vec![],
			id: [id; 32],
			unlock_hash: [0; 32],
			preimage: [0; 32],
			attempt: 0,
			round_id: None,
			state: ParticipationState::Pending,
			not_before: None,
			refund_delay_units: 1,
			inputs: vec![],
			outputs: vec![crate::store::ParticipationOutput {
				asset: z.into_inner().to_byte_array(),
				value: 100_000,
				leaf_id: None,
				kind: WantedKind::Leaf {
					template: template.to_string(),
					owner_key: [id; 32],
					owner_nonce: [id; 32],
					exit_delay_units: 10,
					operator_nonce: [id; 32],
					htlc: (template == arca_covenant::HTLC_3).then(|| arca_covenant::HtlcTerms {
						direction: arca_covenant::HtlcDirection::Receive,
						payment_hash: [33; 32],
						timeout: MedianTime::from_consensus(1_900_000_000).unwrap(),
						operator_delay: arca_covenant::RelativeTime::from_units(4).unwrap(),
					}),
					order: None,
					landing: Some(arca_covenant::Landing { program: [id; 20], allowance: 500, own_index: true }),
					channel: None,
					claim: None,
				},
			}],
			fees: vec![],
			waiting: None,
			void_reason: None,
			fill: None,
		};
		let older_l2 = mk_row(1, arca_covenant::LANDING_2, &[arca_covenant::LANDING_2]);
		let newer_l2 = mk_row(2, arca_covenant::LANDING_2, &[arca_covenant::LANDING_2, arca_covenant::HTLC_3]);
		let htlc3_rx = mk_row(3, arca_covenant::HTLC_3, &[arca_covenant::LANDING_2, arca_covenant::HTLC_3]);

		// When no htlc-3 leaf is in the round, landing-2-only and htlc-3-capable wallets share one batch.
		let rows_no_htlc3 = vec![&older_l2, &newer_l2];
		let base_no_htlc3 = plan_batches(&[(z, None, 100_000, 0, 0), (z, None, 100_000, 1, 0)], 0);
		let split_no_htlc3 = split_planned_batches(base_no_htlc3, &rows_no_htlc3, false, |_| false, |_| true, |_| true);
		assert_eq!(split_no_htlc3.len(), 1, "no unnecessary batch split when round carries no htlc-3 leaf");
		assert_eq!(split_no_htlc3[0].leaves, vec![(0, 0), (1, 0)]);

		// When an htlc-3 leaf is in the round, the landing-2-only wallet is isolated into its own batch
		// while the htlc-3 receiver and htlc-3-capable wallet share a batch; both batches build and validate cleanly.
		let rows_with_htlc3 = vec![&older_l2, &newer_l2, &htlc3_rx];
		let base_with_htlc3 = plan_batches(&[(z, None, 100_000, 0, 0), (z, None, 100_000, 1, 0), (z, None, 100_000, 2, 0)], 0);
		let split_with_htlc3 = split_planned_batches(base_with_htlc3, &rows_with_htlc3, false, |_| false, |_| true, |_| true);
		assert_eq!(split_with_htlc3.len(), 2, "landing-2-only wallet must split away from htlc-3 batch");
		assert!(split_with_htlc3.iter().any(|b| b.leaves == vec![(0, 0)]));
		assert!(split_with_htlc3.iter().any(|b| b.leaves == vec![(1, 0), (2, 0)]));

		use arca_covenant::{Batch, BatchKind, ClockSchedule, HtlcDirection, HtlcTerms, LeafSpec, RelativeTime, ReserveRule, Template, TreeParams};
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		let secp = Secp256k1::new();
		let key = |s: u8| Keypair::from_seckey_slice(&secp, &[s; 32]).unwrap().x_only_public_key().0;
		let tp = TreeParams {
			asset: z,
			chain: arca_covenant::Chain::new(BlockHash::from_byte_array([7; 32])),
			schedule: ClockSchedule::never(key(1)),
			burn: false,
			delegated_reclaim: false,
			radix: 4,
			reserve: ReserveRule::Fixed { node: 10, entry: 10 },
			min_leaf: 1_000,
		};
		let l2_spec = LeafSpec {
			template: Template::Landing2, owner: key(2), value: 100_000, owner_nonce: [2; 32], operator_nonce: [12; 32],
			exit_delay: RelativeTime::from_units(10).unwrap(), unlock_hash: [22; 32], htlc: None, order: None,
			landing: Some(arca_covenant::Landing { program: [2; 20], allowance: 500, own_index: true }), channel: None, claim: None,
		};
		let h3_spec = LeafSpec {
			template: Template::Htlc3, owner: key(3), value: 100_000, owner_nonce: [3; 32], operator_nonce: [13; 32],
			exit_delay: RelativeTime::from_units(10).unwrap(), unlock_hash: [23; 32],
			htlc: Some(HtlcTerms {
				direction: HtlcDirection::Receive,
				payment_hash: [33; 32],
				timeout: MedianTime::from_consensus(1_900_000_000).unwrap(),
				operator_delay: RelativeTime::from_units(4).unwrap(),
			}),
			order: None,
			landing: Some(arca_covenant::Landing { program: [3; 20], allowance: 500, own_index: true }), channel: None, claim: None,
		};
		let older_batch = Batch::build(BatchKind::Tree, tp.clone(), std::slice::from_ref(&l2_spec)).unwrap();
		assert_eq!(older_batch.leaves().len(), 1);
		let mixed_batch = Batch::build(BatchKind::Tree, tp, &[l2_spec, h3_spec]).unwrap();
		assert_eq!(mixed_batch.leaves()[0].spec.template, Template::Landing2);
		assert_eq!(mixed_batch.leaves()[1].spec.template, Template::Htlc3);
	}

	fn order() -> FillOrder {
		let key = |b: u8| {
			let sk = elements::secp256k1_zkp::SecretKey::from_slice(&[b; 32]).unwrap();
			elements::secp256k1_zkp::Keypair::from_secret_key(elements::secp256k1_zkp::SECP256K1, &sk).x_only_public_key().0.serialize()
		};
		FillOrder {
			asset_a: AssetId::from_byte_array([1; 32]), asset_b: AssetId::from_byte_array([2; 32]), rate_num: 3, rate_den: 2,
			min_lot: 10_000, maker_prog: key(3), expiry_locktime: 1_800_000_000, maker_x: key(4),
		}
	}

	fn take(n: u8, at: OutPoint, terms: &FillOrder, locked: u64, filled: u64, shared: bool) -> ParticipationRow {
		ParticipationRow {
			record_formats: vec![], arriving: vec![],
			id: [n; 32], unlock_hash: [0; 32], preimage: [0; 32], attempt: 0, round_id: None, state: ParticipationState::Pending,
			not_before: None, refund_delay_units: 1, inputs: vec![], outputs: vec![], fees: vec![], waiting: None, void_reason: None,
			fill: Some(FillRow {
				order_txid: at.txid.to_byte_array(), order_vout: at.vout, terms: terms.to_relay(&at).to_string(),
				script_pubkey: terms.script_pubkey().to_bytes(), locked, filled, price: terms.price(filled).unwrap(), shared,
			}),
		}
	}

	/// Ten takes of one order and one of another: one fill each order, at
	/// the input of its first take; the shared order's fill is the sum of its
	/// takes and its credit the order's price of that sum, rounded up once.
	#[test]
	fn takes_of_one_order_are_one_fill_of_their_sum() {
		let t = order();
		let sale = OutPoint::new(Txid::from_byte_array([7; 32]), 0);
		let other = OutPoint::new(Txid::from_byte_array([8; 32]), 1);
		let mut rows = vec![take(100, other, &t, 50_000, 50_000, true)];
		let shares: Vec<u64> = (0..10).map(|i| 100_001 + 10_000 * i).collect();
		for (i, f) in shares.iter().enumerate() {
			rows.push(take(i as u8, sale, &t, 2_000_000, *f, true));
		}
		let fills = Rounds::plan_fills(&rows).unwrap();
		assert_eq!(fills.len(), 2);
		assert_eq!((fills[0].order, fills[0].participations.clone()), (other, vec![0]));
		assert_eq!(fills[1].order, sale);
		assert_eq!(fills[1].participations, (1..=10).collect::<Vec<_>>());
		let sum: u64 = shares.iter().sum();
		assert_eq!((fills[1].plan.filled, fills[1].plan.remainder), (sum, 2_000_000 - sum));
		let own: u64 = shares.iter().map(|f| t.price(*f).unwrap()).sum();
		assert_eq!(fills[1].plan.credit.value, t.price(sum).unwrap());
		// Each odd share's own price rounds up half an atom; the sum's once.
		assert_eq!(own - fills[1].plan.credit.value, 5, "the takes pay {}, the maker is credited {}", own, fills[1].plan.credit.value);
	}

	/// The round builder's rules for a take of an order another chosen take
	/// fills: below the minimum lot, void; beside a take that takes it alone,
	/// or past what the FILL leaf lets one round take, a later round.
	#[test]
	fn the_round_builder_holds_each_share_to_the_order() {
		let t = order();
		let sale = OutPoint::new(Txid::from_byte_array([7; 32]), 0);
		let small = take(1, sale, &t, 2_000_000, 9_999, true);
		let why = Rounds::below_min_lot(&small).unwrap().expect("below the lot");
		assert!(why.contains("below the order's min_lot of 10000"), "{}", why);
		assert_eq!(Rounds::below_min_lot(&take(2, sale, &t, 2_000_000, 10_000, true)).unwrap(), None);

		let chosen = vec![take(3, sale, &t, 2_000_000, 1_000_000, true), take(4, sale, &t, 2_000_000, 900_000, true)];
		assert_eq!(Rounds::does_not_fit(&chosen, &take(5, sale, &t, 2_000_000, 100_000, true)).unwrap(), None, "fills it whole");
		let why = Rounds::does_not_fit(&chosen, &take(6, sale, &t, 2_000_000, 95_000, true)).unwrap().expect("leaves 5000");
		assert!(why.contains("below the order's min_lot of 10000"), "{}", why);
		let why = Rounds::does_not_fit(&chosen, &take(7, sale, &t, 2_000_000, 200_000, true)).unwrap().expect("more than it holds");
		assert!(why.contains("later round"), "{}", why);
		let why = Rounds::does_not_fit(&chosen, &take(8, sale, &t, 2_000_000, 50_000, false)).unwrap().expect("takes it alone");
		assert!(why.contains("takes it alone"), "{}", why);
		let alone = vec![take(9, sale, &t, 2_000_000, 50_000, false)];
		assert!(Rounds::does_not_fit(&alone, &take(10, sale, &t, 2_000_000, 50_000, true)).unwrap().is_some());
		let other = OutPoint::new(Txid::from_byte_array([8; 32]), 0);
		assert_eq!(Rounds::does_not_fit(&alone, &take(11, other, &t, 2_000_000, 50_000, false)).unwrap(), None, "another order");
	}

	mod holding_reads {
		use std::sync::Mutex;

		use super::*;
		use crate::store::{BatchLeafRow, BatchRow, CoinReads, RoundRow, StoredReserve};

		#[derive(Debug, PartialEq, Eq)]
		enum Call {
			Rounds(Vec<i64>),
			Batches(Vec<(i64, u32)>),
			Coins(Vec<[u8; 32]>),
		}

		struct RecordingSource {
			rounds: Vec<RoundRow>,
			batches: Vec<(BatchRow, Vec<BatchLeafRow>)>,
			calls: Mutex<Vec<Call>>,
		}

		impl HoldingSource for RecordingSource {
			async fn rounds(&self, round_ids: &[i64]) -> Result<Vec<RoundRow>, StoreError> {
				self.calls.lock().unwrap().push(Call::Rounds(round_ids.to_vec()));
				Ok(self.rounds.iter().filter(|r| round_ids.contains(&r.round_id)).cloned().collect())
			}

			async fn batches(&self, outputs: &[(i64, u32)]) -> Result<Vec<(BatchRow, Vec<BatchLeafRow>)>, StoreError> {
				self.calls.lock().unwrap().push(Call::Batches(outputs.to_vec()));
				Ok(self.batches.iter().filter(|(b, _)| outputs.contains(&(b.round_id, b.vout))).cloned().collect())
			}

			async fn coin_reads(&self, ids: &[[u8; 32]]) -> Result<CoinReads, StoreError> {
				self.calls.lock().unwrap().push(Call::Coins(ids.to_vec()));
				Ok(CoinReads::default())
			}
		}

		fn round_row(round_id: i64, state: RoundState) -> RoundRow {
			RoundRow {
				round_id, txid: [round_id as u8; 32], tx: vec![], state, fee_asset: [0; 32], fee: 0,
				created_mtp: 1_800_000_000, final_mtp: (state == RoundState::Final).then_some(1_800_000_100),
				connector_vout: 0, connector_asset: [0; 32],
			}
		}

		fn batch_row(round_id: i64, vout: u32) -> BatchRow {
			BatchRow {
				round_id, vout, asset: [1; 32], value: 1000, token: [2; 32], token_vout: vout + 1,
				issuer: ([3; 32], 0), schedule: vec![], burn: false, radix: 4,
				reserve: StoredReserve::Fixed { node: 1, entry: 1 }, min_leaf: 10,
				kind: arca_covenant::BatchKind::Tree, delegated_reclaim: false, collect_mtp: None,
			}
		}

		fn leaf_row(tag: u8, round_id: i64, vout: u32) -> BatchLeafRow {
			BatchLeafRow {
				leaf_id: [tag; 32], round_id, vout, idx: 0, participation_id: [tag; 32], output_idx: 0,
				attempt: 0, template: "leaf-1".into(), owner_key: [tag; 32], owner_nonce: [tag; 32],
				operator_nonce: [tag; 32], exit_delay_units: 1, value: 100, unlock_hash: [tag; 32],
				record: vec![], kind: arca_covenant::BatchKind::Tree,
			}
		}

		#[tokio::test]
		async fn reads_rounds_before_batches_and_skips_non_broadcast_rounds() {
			let under = vec![
				([10; 32], leaf_row(1, 1, 0)), // Built
				([11; 32], leaf_row(2, 2, 0)), // Lost
				([12; 32], leaf_row(3, 3, 0)), // Broadcast
				([13; 32], leaf_row(4, 3, 0)), // Broadcast, same batch output (deduped)
				([14; 32], leaf_row(5, 3, 9)), // Broadcast, lowest == None (accumulator)
				([15; 32], leaf_row(6, 4, 1)), // Final
				([16; 32], leaf_row(7, 5, 0)), // Missing round
			];
			let mut lowest = HashMap::from([
				([1; 32], Some([101; 32])),
				([2; 32], Some([102; 32])),
				([3; 32], Some([103; 32])),
				([4; 32], Some([103; 32])),
				([5; 32], None),
				([6; 32], Some([106; 32])),
				([7; 32], Some([107; 32])),
			]);
			let source = RecordingSource {
				rounds: vec![
					round_row(1, RoundState::Built),
					round_row(2, RoundState::Lost),
					round_row(3, RoundState::Broadcast),
					round_row(4, RoundState::Final),
				],
				batches: vec![
					(batch_row(1, 0), vec![leaf_row(1, 1, 0)]),
					(batch_row(2, 0), vec![leaf_row(2, 2, 0)]),
					(batch_row(3, 0), vec![leaf_row(3, 3, 0), leaf_row(4, 3, 0)]),
					(batch_row(4, 1), vec![leaf_row(6, 4, 1)]),
				],
				calls: Mutex::new(vec![]),
			};

			let ahead = HoldingReads::read_from(&source, &under, &mut lowest).await.unwrap();
			let calls = source.calls.lock().unwrap();
			assert_eq!(*calls, vec![
				Call::Rounds(vec![1, 2, 3, 4, 5]),
				Call::Batches(vec![(3, 0), (4, 1)]),
				Call::Coins(vec![[3; 32], [4; 32], [6; 32]]),
			]);
			assert!(ahead.batches.contains_key(&(3, 0)));
			assert!(ahead.batches.contains_key(&(4, 1)));
			assert!(!ahead.batches.contains_key(&(1, 0)));
			assert!(!ahead.batches.contains_key(&(2, 0)));
		}

		#[tokio::test]
		async fn skips_batch_query_when_no_round_is_broadcast_or_final() {
			let under = vec![
				([10; 32], leaf_row(1, 1, 0)),
				([11; 32], leaf_row(2, 2, 0)),
			];
			let mut lowest = HashMap::from([
				([1; 32], Some([101; 32])),
				([2; 32], Some([102; 32])),
			]);
			let source = RecordingSource {
				rounds: vec![round_row(1, RoundState::Built), round_row(2, RoundState::Lost)],
				batches: vec![(batch_row(1, 0), vec![]), (batch_row(2, 0), vec![])],
				calls: Mutex::new(vec![]),
			};

			let ahead = HoldingReads::read_from(&source, &under, &mut lowest).await.unwrap();
			assert_eq!(*source.calls.lock().unwrap(), vec![Call::Rounds(vec![1, 2])]);
			assert!(ahead.batches.is_empty());

			// Empty `under` issues neither round nor batch queries.
			let empty_source = RecordingSource { rounds: vec![], batches: vec![], calls: Mutex::new(vec![]) };
			let empty = HoldingReads::read_from(&empty_source, &[], &mut HashMap::new()).await.unwrap();
			assert!(empty_source.calls.lock().unwrap().is_empty());
			assert!(empty.rounds.is_empty() && empty.batches.is_empty());
		}
	}

	mod schedule {
		use std::sync::Mutex;

		use super::*;

		fn bh(tag: u8) -> BlockHash {
			BlockHash::from_byte_array([tag; 32])
		}

		fn secs(s: u64) -> Duration {
			Duration::from_secs(s)
		}

		#[test]
		fn new_final_block_triggers_immediately_when_idle_or_past_interval() {
			let t0 = tokio::time::Instant::from_std(std::time::Instant::now());
			let mut sched = RoundSchedule::new(secs(60), t0);
			sched.seed_final(Some((10, bh(10))));

			// Startup attempt runs at t0 and builds nothing (idle).
			assert!(sched.on_timer(t0));
			sched.record_attempt(t0, t0, false);

			// First new final block at t=20s triggers immediately because idle check
			// did not arm a cooldown.
			assert!(sched.on_final_tip(Some((11, bh(11))), t0 + secs(20)));
			sched.record_attempt(t0 + secs(20), t0 + secs(20), true);

			// Next final block 60s later triggers immediately.
			assert!(sched.on_final_tip(Some((12, bh(12))), t0 + secs(80)));
			sched.record_attempt(t0 + secs(80), t0 + secs(80), true);
		}

		#[test]
		fn burst_of_fast_blocks_defers_to_min_interval_without_spamming_or_dropping() {
			let t0 = tokio::time::Instant::from_std(std::time::Instant::now());
			let mut sched = RoundSchedule::new(secs(60), t0);
			sched.seed_final(Some((10, bh(10))));

			// Block 11 builds immediately at t=0.
			assert!(sched.on_final_tip(Some((11, bh(11))), t0));
			sched.record_attempt(t0, t0, true);
			assert_eq!(sched.next_deadline(), t0 + secs(75), "fallback includes 15s grace");

			// Burst of blocks within min_interval does not build immediately, and arms
			// a single deferred wakeup at last_built + min_interval (t=60s).
			assert!(!sched.on_final_tip(Some((12, bh(12))), t0 + secs(2)));
			assert_eq!(sched.next_deadline(), t0 + secs(60));
			assert!(!sched.on_final_tip(Some((13, bh(13))), t0 + secs(5)));
			assert!(!sched.on_final_tip(Some((14, bh(14))), t0 + secs(59)));
			assert_eq!(sched.next_deadline(), t0 + secs(60));

			// Before t=60s the timer does not fire; at t=60s the deferred build runs once.
			assert!(!sched.on_timer(t0 + secs(59)));
			assert!(sched.on_timer(t0 + secs(60)));
			sched.record_attempt(t0 + secs(60), t0 + secs(60), true);
			assert_eq!(sched.next_deadline(), t0 + secs(135), "back to fallback deadline");
		}

		#[test]
		fn slightly_late_block_beats_fallback_grace_and_stays_phase_locked() {
			let t0 = tokio::time::Instant::from_std(std::time::Instant::now());
			let mut sched = RoundSchedule::new(secs(60), t0);
			sched.seed_final(Some((10, bh(10))));

			assert!(sched.on_final_tip(Some((11, bh(11))), t0));
			sched.record_attempt(t0, t0 + secs(1), true);

			// Block 12 arrives 2s late (t=62s): fallback has not fired yet (t=75s),
			// so the block wins and triggers immediately, keeping phase locked.
			assert!(!sched.on_timer(t0 + secs(62)));
			assert!(sched.on_final_tip(Some((12, bh(12))), t0 + secs(62)));
			sched.record_attempt(t0 + secs(62), t0 + secs(63), true);
			assert_eq!(sched.next_deadline(), t0 + secs(137));

			// Block 13 arrives at t=120s (58s after t=62s): deferred by 2s to t=122s,
			// still right after block 13 instead of before it.
			assert!(!sched.on_final_tip(Some((13, bh(13))), t0 + secs(120)));
			assert_eq!(sched.next_deadline(), t0 + secs(122));
			assert!(sched.on_timer(t0 + secs(122)));
			sched.record_attempt(t0 + secs(122), t0 + secs(123), true);

			// Block 14 arrives at t=183s (61s after t=122s): re-locks immediately.
			assert!(sched.on_final_tip(Some((14, bh(14))), t0 + secs(183)));
		}

		#[test]
		fn stalled_chain_falls_back_on_timer_then_relocks_on_next_block() {
			let t0 = tokio::time::Instant::from_std(std::time::Instant::now());
			let mut sched = RoundSchedule::new(secs(60), t0);
			sched.seed_final(Some((10, bh(10))));

			assert!(sched.on_final_tip(Some((11, bh(11))), t0));
			sched.record_attempt(t0, t0, true);

			// No blocks arrive: fallback fires at t=75s.
			assert!(!sched.on_timer(t0 + secs(74)));
			assert!(sched.on_timer(t0 + secs(75)));
			sched.record_attempt(t0 + secs(75), t0 + secs(75), true);
			assert_eq!(sched.next_deadline(), t0 + secs(150));

			// When a block finally arrives 62s later (t=137s), phase re-locks to it.
			assert!(sched.on_final_tip(Some((12, bh(12))), t0 + secs(137)));
			sched.record_attempt(t0 + secs(137), t0 + secs(137), true);
			assert_eq!(sched.next_deadline(), t0 + secs(212));
		}

		#[test]
		fn reorg_triggers_while_duplicate_synced_and_rollback_drop_do_not() {
			let t0 = tokio::time::Instant::from_std(std::time::Instant::now());
			let mut sched = RoundSchedule::new(secs(60), t0);
			sched.seed_final(Some((10, bh(10))));
			assert!(sched.on_timer(t0));
			sched.record_attempt(t0, t0, false);

			// Duplicate Synced at the same final block does not re-trigger.
			assert!(!sched.on_final_tip(Some((10, bh(10))), t0 + secs(5)));

			// Transient anchor_ok=false (None without disconnect) does not clear
			// the watermark or trigger when the same block returns.
			assert!(!sched.on_final_tip(None, t0 + secs(6)));
			assert!(!sched.on_final_tip(Some((10, bh(10))), t0 + secs(7)));

			// Same-height different-hash reorg IS recognized as a newly final block.
			sched.on_disconnected(10);
			assert!(sched.on_final_tip(Some((10, bh(20))), t0 + secs(10)));
			sched.record_attempt(t0 + secs(10), t0 + secs(10), false);
			assert!(!sched.on_final_tip(Some((10, bh(20))), t0 + secs(15)));

			// Rollback to an older already-final block lowers the watermark without
			// triggering; when height 10 later finalizes again, it triggers.
			sched.on_disconnected(10);
			assert!(!sched.on_final_tip(Some((9, bh(9))), t0 + secs(20)));
			assert!(sched.on_final_tip(Some((10, bh(30))), t0 + secs(25)));
		}

		#[test]
		fn idle_check_does_not_suppress_next_newly_final_block() {
			let t0 = tokio::time::Instant::from_std(std::time::Instant::now());
			let mut sched = RoundSchedule::new(secs(60), t0);
			sched.seed_final(Some((10, bh(10))));

			// Startup idle check: builds 0 rounds, pushes fallback to 75s.
			assert!(sched.on_timer(t0));
			sched.record_attempt(t0, t0, false);
			assert_eq!(sched.next_deadline(), t0 + secs(75));

			// Block 11 arrives at t=10s: runs idle check (0 built).
			assert!(sched.on_final_tip(Some((11, bh(11))), t0 + secs(10)));
			sched.record_attempt(t0 + secs(10), t0 + secs(10), false);
			assert_eq!(sched.next_deadline(), t0 + secs(85));

			// A participation arrives and block 12 finalizes at t=25s (only 15s
			// after the idle check): builds immediately because nothing was built
			// at t=10s.
			assert!(sched.on_final_tip(Some((12, bh(12))), t0 + secs(25)));
			sched.record_attempt(t0 + secs(25), t0 + secs(25), true);

			// Now that a round WAS built at t=25s, block 13 at t=35s is deferred.
			assert!(!sched.on_final_tip(Some((13, bh(13))), t0 + secs(35)));
			assert_eq!(sched.next_deadline(), t0 + secs(85));
		}

		#[test]
		fn uncertain_or_failed_attempt_arms_cooldown_while_clean_idle_does_not() {
			let t0 = tokio::time::Instant::from_std(std::time::Instant::now());
			let mut sched = RoundSchedule::new(secs(60), t0);
			sched.seed_final(Some((10, bh(10))));

			// Clean idle attempt (built=0, errs=0 -> arm_cooldown=false) does not
			// suppress the next final block.
			assert!(!RunOutcome { built: 0, errs: 0 }.arm_cooldown());
			assert!(sched.on_timer(t0));
			sched.record_attempt(t0, t0, false);
			assert!(sched.on_final_tip(Some((11, bh(11))), t0 + secs(10)));

			// Per-asset error with 0 reported builds still arms cooldown.
			assert!(RunOutcome { built: 0, errs: 1 }.arm_cooldown());
			sched.record_attempt(t0 + secs(10), t0 + secs(11), true);
			assert_eq!(sched.next_deadline(), t0 + secs(85));

			// Next final block inside min_interval is deferred to started + min_interval.
			assert!(!sched.on_final_tip(Some((12, bh(12))), t0 + secs(15)));
			assert_eq!(sched.next_deadline(), t0 + secs(70));
			assert!(!sched.on_timer(t0 + secs(69)));
			assert!(sched.on_timer(t0 + secs(70)));
		}

		struct TestClock {
			now: tokio::sync::watch::Sender<tokio::time::Instant>,
			waiter: tokio::sync::watch::Sender<(u64, Option<tokio::time::Instant>)>,
		}

		struct WaiterClear<'a>(&'a tokio::sync::watch::Sender<(u64, Option<tokio::time::Instant>)>);

		impl Drop for WaiterClear<'_> {
			fn drop(&mut self) {
				self.0.send_modify(|(_, deadline)| *deadline = None);
			}
		}

		impl TestClock {
			fn new() -> Self {
				let t0 = tokio::time::Instant::from_std(std::time::Instant::now());
				TestClock {
					now: tokio::sync::watch::channel(t0).0,
					waiter: tokio::sync::watch::channel((0, None)).0,
				}
			}

			fn now(&self) -> tokio::time::Instant {
				*self.now.borrow()
			}

			fn advance(&self, delta: Duration) {
				self.now.send_modify(|t| *t += delta);
			}

			fn waiter_state(&self) -> (u64, Option<tokio::time::Instant>) {
				*self.waiter.borrow()
			}

			async fn wait_deadline(&self, after_seq: u64, expected: tokio::time::Instant) -> u64 {
				let mut rx = self.waiter.subscribe();
				let state = tokio::time::timeout(
					secs(3),
					rx.wait_for(|(seq, deadline)| *seq > after_seq && deadline.is_some()),
				)
				.await
				.expect("timed out waiting for run_loop to park on a deadline")
				.expect("clock waiter closed");
				assert_eq!(state.1, Some(expected), "unexpected logical deadline");
				state.0
			}
		}

		impl Clock for TestClock {
			fn now(&self) -> tokio::time::Instant {
				TestClock::now(self)
			}

			async fn sleep_until(&self, deadline: tokio::time::Instant) {
				let mut rx = self.now.subscribe();
				if *rx.borrow_and_update() >= deadline {
					return;
				}
				self.waiter.send_modify(|(seq, d)| {
					*seq += 1;
					*d = Some(deadline);
				});
				let _clear = WaiterClear(&self.waiter);
				let _ = rx.wait_for(|t| *t >= deadline).await;
			}
		}

		#[derive(Debug, PartialEq, Eq)]
		enum Step {
			Disconnected(u64),
			Pass,
			ReleaseReady,
			RunRounds,
		}

		struct NotifyOnDrop<'a>(&'a tokio::sync::Notify);

		impl Drop for NotifyOnDrop<'_> {
			fn drop(&mut self) {
				self.0.notify_one();
			}
		}

		struct MockRunner {
			final_tip: Mutex<Option<(u64, BlockHash)>>,
			outcome: Mutex<Result<RunOutcome, String>>,
			calls: Mutex<Vec<Step>>,
			step_done: tokio::sync::Notify,
			wake: tokio::sync::Notify,
			release_wake: tokio::sync::Notify,
			build_entered: tokio::sync::Notify,
			build_exited: tokio::sync::Notify,
			build_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
			release_entered: tokio::sync::Notify,
			release_dropped: tokio::sync::Notify,
			release_gate: Mutex<Option<Arc<tokio::sync::Notify>>>,
		}

		impl MockRunner {
			fn new(initial_final: Option<(u64, BlockHash)>, built: usize) -> Self {
				MockRunner {
					final_tip: Mutex::new(initial_final),
					outcome: Mutex::new(Ok(RunOutcome { built, errs: 0 })),
					calls: Mutex::new(vec![]),
					step_done: tokio::sync::Notify::new(),
					wake: tokio::sync::Notify::new(),
					release_wake: tokio::sync::Notify::new(),
					build_entered: tokio::sync::Notify::new(),
					build_exited: tokio::sync::Notify::new(),
					build_gate: Mutex::new(None),
					release_entered: tokio::sync::Notify::new(),
					release_dropped: tokio::sync::Notify::new(),
					release_gate: Mutex::new(None),
				}
			}

			fn trigger_wake(&self) {
				self.release_wake.notify_one();
				self.wake.notify_one();
			}

			fn set_build_gate(&self, gate: Option<Arc<tokio::sync::Notify>>) {
				*self.build_gate.lock().unwrap() = gate;
			}

			fn set_release_gate(&self, gate: Option<Arc<tokio::sync::Notify>>) {
				*self.release_gate.lock().unwrap() = gate;
			}

			fn set_final(&self, tip: Option<(u64, BlockHash)>) {
				*self.final_tip.lock().unwrap() = tip;
			}

			fn set_outcome(&self, outcome: Result<RunOutcome, &str>) {
				*self.outcome.lock().unwrap() = outcome.map_err(|s| s.to_string());
			}

			fn record(&self, step: Step) {
				self.calls.lock().unwrap().push(step);
				self.step_done.notify_one();
			}

			fn take_calls(&self) -> Vec<Step> {
				std::mem::take(&mut *self.calls.lock().unwrap())
			}

			async fn wait_calls(&self, n: usize) -> Vec<Step> {
				let deadline = tokio::time::Instant::now() + secs(3);
				loop {
					let notified = self.step_done.notified();
					{
						let mut calls = self.calls.lock().unwrap();
						if calls.len() >= n {
							return std::mem::take(&mut *calls);
						}
					}
					tokio::time::timeout_at(deadline, notified).await
						.expect("timed out waiting for expected runner steps");
				}
			}
		}

		impl RoundRunner for MockRunner {
			async fn on_chain_event(&self, event: &ChainEvent) -> Result<(), RoundError> {
				if let ChainEvent::Disconnected { height, .. } = event {
					self.record(Step::Disconnected(*height));
				}
				Ok(())
			}

			async fn pass(&self) -> Result<(), RoundError> {
				self.record(Step::Pass);
				Ok(())
			}

			async fn release_ready(&self) -> Result<(), RoundError> {
				self.record(Step::ReleaseReady);
				let gate = self.release_gate.lock().unwrap().clone();
				if let Some(g) = gate {
					let _drop_signal = NotifyOnDrop(&self.release_dropped);
					self.release_entered.notify_one();
					g.notified().await;
				}
				Ok(())
			}

			async fn run_rounds(&self) -> Result<RunOutcome, RoundError> {
				self.record(Step::RunRounds);
				let gate = self.build_gate.lock().unwrap().clone();
				if let Some(g) = gate {
					self.build_entered.notify_one();
					g.notified().await;
					self.build_exited.notify_one();
				}
				self.outcome.lock().unwrap().clone().map_err(RoundError::Internal)
			}

			async fn latest_final(&self) -> Result<Option<(u64, BlockHash)>, RoundError> {
				Ok(*self.final_tip.lock().unwrap())
			}

			fn wake(&self) -> &tokio::sync::Notify {
				&self.wake
			}

			fn release_wake(&self) -> &tokio::sync::Notify {
				&self.release_wake
			}
		}

		#[tokio::test]
		async fn spawn_loop_runs_pass_before_run_rounds_on_new_final_block_and_falls_back() {
			let clock = Arc::new(TestClock::new());
			let t0 = clock.now();
			let interval = secs(60);
			let runner = Arc::new(MockRunner::new(Some((10, bh(10))), 0));
			let (tx, rx) = broadcast::channel(32);
			let task = tokio::spawn({
				let runner = runner.clone();
				let clock = clock.clone();
				async move { run_loop(runner, rx, Some(interval), clock.as_ref()).await }
			});

			// Startup check runs immediately at t=0 (idle: 0 built, 0 errs).
			assert_eq!(runner.wait_calls(2).await, vec![Step::RunRounds, Step::Pass]);
			let seq = clock.wait_deadline(0, t0 + secs(75)).await;

			// Duplicate Synced at seeded block 10 runs pass() only, never run_rounds().
			tx.send(ChainEvent::Synced { height: 10, hash: bh(10) }).unwrap();
			assert_eq!(runner.wait_calls(1).await, vec![Step::Pass]);
			let seq = clock.wait_deadline(seq, t0 + secs(75)).await;

			// Newly final block 11 arrives at t=10s while idle: pass() runs FIRST
			// (marking confirmed rounds final & freeing UTXOs), then run_rounds(),
			// then pass() to broadcast the newly built round — well before the
			// fallback deadline at t=75s.
			clock.advance(secs(10));
			runner.set_outcome(Ok(RunOutcome { built: 1, errs: 0 }));
			runner.set_final(Some((11, bh(11))));
			tx.send(ChainEvent::Synced { height: 11, hash: bh(11) }).unwrap();
			assert_eq!(runner.wait_calls(3).await, vec![Step::Pass, Step::RunRounds, Step::Pass]);
			let seq = clock.wait_deadline(seq, t0 + secs(85)).await;

			// Slightly late block 12 arrives at t=72s (past min_interval=60s since
			// t=10s, inside the 15s fallback grace ending at t=85s): fallback has
			// not fired, and the block triggers immediately right after Synced.
			clock.advance(secs(62));
			tokio::task::yield_now().await;
			assert!(runner.take_calls().is_empty(), "fallback must not fire before grace expires");
			assert_eq!(clock.waiter_state(), (seq, Some(t0 + secs(85))));
			runner.set_final(Some((12, bh(12))));
			tx.send(ChainEvent::Synced { height: 12, hash: bh(12) }).unwrap();
			assert_eq!(runner.wait_calls(3).await, vec![Step::Pass, Step::RunRounds, Step::Pass]);
			let seq = clock.wait_deadline(seq, t0 + secs(147)).await;

			// Chain stalls: no blocks arrive -> nothing fires 1s before fallback,
			// then fallback fires at exactly t=147s (72s + 60s + 15s). Return clean
			// idle so last_built stays at t=72s and the reorg below fires immediately.
			runner.set_outcome(Ok(RunOutcome { built: 0, errs: 0 }));
			clock.advance(secs(74));
			tokio::task::yield_now().await;
			assert!(runner.take_calls().is_empty(), "fallback fired before exact deadline");
			clock.advance(secs(1));
			assert_eq!(runner.wait_calls(2).await, vec![Step::RunRounds, Step::Pass]);
			let seq = clock.wait_deadline(seq, t0 + secs(222)).await;

			// Reorg at same height with a different hash at t=152s triggers
			// Disconnected -> Pass -> RunRounds -> Pass and resets fallback to 152s + 75s.
			clock.advance(secs(5));
			runner.set_outcome(Ok(RunOutcome { built: 1, errs: 0 }));
			runner.set_final(Some((12, bh(99))));
			tx.send(ChainEvent::Disconnected { height: 12, hash: bh(12), watched: vec![] }).unwrap();
			tx.send(ChainEvent::Synced { height: 12, hash: bh(99) }).unwrap();
			assert_eq!(runner.wait_calls(4).await, vec![Step::Disconnected(12), Step::Pass, Step::RunRounds, Step::Pass]);
			let _seq = clock.wait_deadline(seq, t0 + secs(227)).await;

			drop(tx);
			task.await.unwrap();
		}

		#[tokio::test]
		async fn spawn_loop_error_arms_cooldown_and_defers_next_final_block() {
			let clock = Arc::new(TestClock::new());
			let t0 = clock.now();
			let interval = secs(60);
			let runner = Arc::new(MockRunner::new(Some((10, bh(10))), 0));
			let (tx, rx) = broadcast::channel(32);
			let task = tokio::spawn({
				let runner = runner.clone();
				let clock = clock.clone();
				async move { run_loop(runner, rx, Some(interval), clock.as_ref()).await }
			});

			assert_eq!(runner.wait_calls(2).await, vec![Step::RunRounds, Step::Pass]);
			let seq = clock.wait_deadline(0, t0 + secs(75)).await;

			// Block 11 at t=10s triggers run_rounds which returns Err (e.g. failure
			// after partial work): cooldown is armed from t=10s.
			clock.advance(secs(10));
			runner.set_outcome(Err("takes_waiting failed"));
			runner.set_final(Some((11, bh(11))));
			tx.send(ChainEvent::Synced { height: 11, hash: bh(11) }).unwrap();
			assert_eq!(runner.wait_calls(2).await, vec![Step::Pass, Step::RunRounds]);
			let seq = clock.wait_deadline(seq, t0 + secs(85)).await;

			// Block 12 at t=20s (inside min_interval=60s) must run pass() only and
			// defer the next run_rounds() until started + min_interval (t=70s).
			clock.advance(secs(10));
			runner.set_outcome(Ok(RunOutcome { built: 1, errs: 0 }));
			runner.set_final(Some((12, bh(12))));
			tx.send(ChainEvent::Synced { height: 12, hash: bh(12) }).unwrap();
			assert_eq!(runner.wait_calls(1).await, vec![Step::Pass]);
			let seq = clock.wait_deadline(seq, t0 + secs(70)).await;

			// Still deferred at t=69s; fires at exact deferred deadline t=70s.
			clock.advance(secs(49));
			tokio::task::yield_now().await;
			assert!(runner.take_calls().is_empty());
			clock.advance(secs(1));
			assert_eq!(runner.wait_calls(2).await, vec![Step::RunRounds, Step::Pass]);
			let _seq = clock.wait_deadline(seq, t0 + secs(145)).await;

			drop(tx);
			task.await.unwrap();
		}

		#[tokio::test]
		async fn spawn_loop_collected_asset_error_arms_cooldown_and_defers_next_final_block() {
			let clock = Arc::new(TestClock::new());
			let t0 = clock.now();
			let interval = secs(60);
			let runner = Arc::new(MockRunner::new(Some((10, bh(10))), 0));
			let (tx, rx) = broadcast::channel(32);
			let task = tokio::spawn({
				let runner = runner.clone();
				let clock = clock.clone();
				async move { run_loop(runner, rx, Some(interval), clock.as_ref()).await }
			});

			assert_eq!(runner.wait_calls(2).await, vec![Step::RunRounds, Step::Pass]);
			let seq = clock.wait_deadline(0, t0 + secs(75)).await;

			// Block 11 at t=10s triggers run_rounds returning Ok with built=0, errs=1
			// (e.g. a per-asset error after persisting a round): follow-up pass()
			// still runs and cooldown is armed from t=10s.
			clock.advance(secs(10));
			runner.set_outcome(Ok(RunOutcome { built: 0, errs: 1 }));
			runner.set_final(Some((11, bh(11))));
			tx.send(ChainEvent::Synced { height: 11, hash: bh(11) }).unwrap();
			assert_eq!(runner.wait_calls(3).await, vec![Step::Pass, Step::RunRounds, Step::Pass]);
			let seq = clock.wait_deadline(seq, t0 + secs(85)).await;

			// Block 12 at t=25s (inside min_interval=60s) runs pass() only and defers
			// run_rounds() until started + min_interval (t=70s).
			clock.advance(secs(15));
			runner.set_outcome(Ok(RunOutcome { built: 1, errs: 0 }));
			runner.set_final(Some((12, bh(12))));
			tx.send(ChainEvent::Synced { height: 12, hash: bh(12) }).unwrap();
			assert_eq!(runner.wait_calls(1).await, vec![Step::Pass]);
			let seq = clock.wait_deadline(seq, t0 + secs(70)).await;

			// Still deferred at t=69s; fires at t=70s.
			clock.advance(secs(44));
			tokio::task::yield_now().await;
			assert!(runner.take_calls().is_empty());
			clock.advance(secs(1));
			assert_eq!(runner.wait_calls(2).await, vec![Step::RunRounds, Step::Pass]);
			let _seq = clock.wait_deadline(seq, t0 + secs(145)).await;

			drop(tx);
			task.await.unwrap();
		}

		#[tokio::test]
		async fn spawn_loop_with_no_interval_never_auto_builds() {
			let clock = Arc::new(TestClock::new());
			let runner = Arc::new(MockRunner::new(Some((10, bh(10))), 1));
			let (tx, rx) = broadcast::channel(32);
			let task = tokio::spawn({
				let runner = runner.clone();
				let clock = clock.clone();
				async move { run_loop(runner, rx, None, clock.as_ref()).await }
			});

			runner.set_final(Some((11, bh(11))));
			tx.send(ChainEvent::Synced { height: 11, hash: bh(11) }).unwrap();
			assert_eq!(runner.wait_calls(1).await, vec![Step::Pass]);

			clock.advance(secs(3600));
			runner.set_final(Some((12, bh(12))));
			tx.send(ChainEvent::Synced { height: 12, hash: bh(12) }).unwrap();
			assert_eq!(runner.wait_calls(1).await, vec![Step::Pass]);

			drop(tx);
			task.await.unwrap();
		}

		#[tokio::test]
		async fn spawn_loop_wake_releases_do_not_wait_behind_run_rounds() {
			let clock = Arc::new(TestClock::new());
			let runner = Arc::new(MockRunner::new(Some((10, bh(10))), 0));
			let (tx, rx) = broadcast::channel(32);
			let task = tokio::spawn({
				let runner = runner.clone();
				let clock = clock.clone();
				async move { run_loop(runner, rx, Some(secs(60)), clock.as_ref()).await }
			});

			// Drain initial startup pass so we can test the newly-final-block
			// arm where a clean idle build (built=0, errs=0) would normally
			// skip the follow-up pass().
			assert_eq!(runner.wait_calls(2).await, vec![Step::RunRounds, Step::Pass]);

			let gate = Arc::new(tokio::sync::Notify::new());
			runner.set_build_gate(Some(gate.clone()));
			clock.advance(secs(10));
			runner.set_final(Some((11, bh(11))));
			tx.send(ChainEvent::Synced { height: 11, hash: bh(11) }).unwrap();

			// Wait until run_rounds() has started and is paused mid-build.
			runner.build_entered.notified().await;
			assert_eq!(runner.wait_calls(2).await, vec![Step::Pass, Step::RunRounds]);

			// Wakes while run_rounds() is still building other assets' rounds
			// run release_ready() concurrently without waiting for run_rounds().
			runner.trigger_wake();
			assert_eq!(runner.wait_calls(1).await, vec![Step::ReleaseReady]);
			runner.trigger_wake();
			assert_eq!(runner.wait_calls(1).await, vec![Step::ReleaseReady]);

			// Once run_rounds() finishes (even with built=0, errs=0), a full
			// follow-up pass() still runs because a wake arrived during build.
			gate.notify_one();
			assert_eq!(runner.wait_calls(1).await, vec![Step::Pass]);

			drop(tx);
			task.await.unwrap();
		}

		#[tokio::test]
		async fn spawn_loop_wake_during_failed_run_rounds_still_runs_pass() {
			let clock = Arc::new(TestClock::new());
			let runner = Arc::new(MockRunner::new(Some((10, bh(10))), 0));
			let gate = Arc::new(tokio::sync::Notify::new());
			runner.set_build_gate(Some(gate.clone()));
			runner.set_outcome(Err("transient error"));
			let (tx, rx) = broadcast::channel(32);
			let task = tokio::spawn({
				let runner = runner.clone();
				let clock = clock.clone();
				async move { run_loop(runner, rx, Some(secs(60)), clock.as_ref()).await }
			});

			runner.build_entered.notified().await;
			assert_eq!(runner.wait_calls(1).await, vec![Step::RunRounds]);

			runner.trigger_wake();
			assert_eq!(runner.wait_calls(1).await, vec![Step::ReleaseReady]);

			// Even when run_rounds() returns Err, the stored wake permit runs
			// pass() on the very next loop iteration.
			gate.notify_one();
			assert_eq!(runner.wait_calls(1).await, vec![Step::Pass]);

			drop(tx);
			task.await.unwrap();
		}

		#[tokio::test]
		async fn spawn_loop_run_rounds_and_release_ready_make_concurrent_progress() {
			let clock = Arc::new(TestClock::new());
			let runner = Arc::new(MockRunner::new(Some((10, bh(10))), 0));
			let (tx, rx) = broadcast::channel(32);
			let task = tokio::spawn({
				let runner = runner.clone();
				let clock = clock.clone();
				async move { run_loop(runner, rx, Some(secs(60)), clock.as_ref()).await }
			});

			// Drain startup pass cleanly.
			assert_eq!(runner.wait_calls(2).await, vec![Step::RunRounds, Step::Pass]);

			// Arm both gates: run_rounds() pauses mid-build (e.g. holding a DB
			// connection/transaction), wake fires release_ready() in its own
			// task which pauses mid-release (e.g. waiting on a DB pool slot or
			// row lock).
			let build_gate = Arc::new(tokio::sync::Notify::new());
			let release_gate = Arc::new(tokio::sync::Notify::new());
			runner.set_build_gate(Some(build_gate.clone()));
			runner.set_release_gate(Some(release_gate.clone()));

			clock.advance(secs(10));
			runner.set_final(Some((11, bh(11))));
			tx.send(ChainEvent::Synced { height: 11, hash: bh(11) }).unwrap();
			tokio::time::timeout(secs(3), runner.build_entered.notified()).await.expect("run_rounds entered");

			runner.trigger_wake();
			tokio::time::timeout(secs(3), runner.release_entered.notified()).await.expect("release_ready entered concurrently");

			// Opening build_gate while release_ready() is still blocked MUST
			// allow run_rounds() to finish immediately (no intra-task freeze).
			build_gate.notify_one();
			let progressed = tokio::time::timeout(Duration::from_millis(500), runner.build_exited.notified()).await;
			release_gate.notify_one();
			assert!(progressed.is_ok(), "run_rounds() must make forward progress while release_ready() is in flight");

			drop(tx);
			task.await.unwrap();
		}

		#[tokio::test]
		async fn spawn_loop_abort_stops_release_worker() {
			let clock = Arc::new(TestClock::new());
			let runner = Arc::new(MockRunner::new(Some((10, bh(10))), 0));
			let release_gate = Arc::new(tokio::sync::Notify::new());
			runner.set_release_gate(Some(release_gate));
			let (_tx, rx) = broadcast::channel(32);
			let task = tokio::spawn({
				let runner = runner.clone();
				let clock = clock.clone();
				async move { run_loop(runner, rx, None, clock.as_ref()).await }
			});

			// Trigger a release so the independent release worker is actively
			// blocked inside release_ready(), then abort the outer loop task.
			runner.trigger_wake();
			tokio::time::timeout(secs(3), runner.release_entered.notified()).await.expect("release_ready entered");

			task.abort();
			let _ = task.await;

			// AbortOnDrop must immediately abort the child release worker too.
			tokio::time::timeout(secs(3), runner.release_dropped.notified())
				.await
				.expect("aborting run_loop must abort its release worker");

			// Wait briefly for the runtime to release the aborted worker's Arc.
			let deadline = tokio::time::Instant::now() + secs(3);
			while Arc::strong_count(&runner) > 1 {
				assert!(tokio::time::Instant::now() < deadline, "release worker leaked runner Arc");
				tokio::task::yield_now().await;
			}
		}
	}

	mod in_flight_cache {
		use super::*;
		use std::sync::Mutex;

		fn asset(n: u8) -> AssetId {
			AssetId::from_byte_array([n; 32])
		}

		fn slot(given: u8, a: AssetId, value: u64, leaf: u8, round_id: i64, vout: u32, node: Option<u8>) -> InFlightSlot {
			InFlightSlot {
				given: [given; 32],
				asset: a.into_inner().to_byte_array(),
				value,
				leaf_id: [leaf; 32],
				round_id,
				vout,
				record: match node {
					Some(h) => vec![h; 32],
					None => vec![],
				},
			}
		}

		fn fake_lowest(record: &[u8]) -> Option<[u8; 32]> {
			(record.len() == 32).then(|| {
				let mut out = [0u8; 32];
				out.copy_from_slice(record);
				out
			})
		}

		#[derive(Debug, Clone, PartialEq, Eq)]
		enum Query {
			All,
			Of(AssetId),
		}

		struct MockInFlightSource {
			slots: Mutex<Vec<InFlightSlot>>,
			queries: Mutex<Vec<Query>>,
			fail_next_of: Mutex<Option<AssetId>>,
		}

		impl MockInFlightSource {
			fn new(slots: Vec<InFlightSlot>) -> Self {
				MockInFlightSource {
					slots: Mutex::new(slots),
					queries: Mutex::new(vec![]),
					fail_next_of: Mutex::new(None),
				}
			}

			fn push_slot(&self, s: InFlightSlot) {
				self.slots.lock().unwrap().push(s);
			}

			fn queries(&self) -> Vec<Query> {
				self.queries.lock().unwrap().clone()
			}
		}

		impl InFlightSource for MockInFlightSource {
			async fn in_flight_slots(&self) -> Result<Vec<InFlightSlot>, StoreError> {
				self.queries.lock().unwrap().push(Query::All);
				Ok(self.slots.lock().unwrap().clone())
			}

			async fn in_flight_slots_of(&self, a: &[u8; 32]) -> Result<Vec<InFlightSlot>, StoreError> {
				let id = AssetId::from_byte_array(*a);
				self.queries.lock().unwrap().push(Query::Of(id));
				if self.fail_next_of.lock().unwrap().take() == Some(id) {
					return Err(StoreError::Corrupt("injected reload error".into()));
				}
				Ok(self.slots.lock().unwrap().iter().filter(|s| s.asset == *a).cloned().collect())
			}
		}

		fn participation_with_inputs(inputs: &[(u8, AssetId, u64, bool)], out_asset: AssetId) -> ParticipationRow {
			use crate::store::{ParticipationInput, ParticipationOutput};
			ParticipationRow {
				id: [1; 32],
				unlock_hash: [2; 32],
				preimage: [3; 32],
				attempt: 0,
				round_id: None,
				state: ParticipationState::Pending,
				not_before: None,
				refund_delay_units: 1,
				inputs: inputs.iter().map(|(leaf, a, v, ret)| ParticipationInput {
					leaf_id: [*leaf; 32],
					asset: a.into_inner().to_byte_array(),
					value: *v,
					margin: 1,
					attestation: [0; 64],
					returned: *ret,
				}).collect(),
				outputs: vec![ParticipationOutput {
					asset: out_asset.into_inner().to_byte_array(),
					value: 100,
					kind: WantedKind::Leaf {
						template: "vtxo-2".into(),
						owner_key: [4; 32],
						owner_nonce: [5; 32],
						exit_delay_units: 1,
						operator_nonce: [6; 32],
						htlc: None,
						order: None,
						landing: None,
						channel: None,
						claim: None,
					},
					leaf_id: None,
				}],
				fees: vec![],
				waiting: None,
				void_reason: None,
				fill: None,
				record_formats: vec![],
				arriving: vec![],
			}
		}

		#[tokio::test]
		async fn four_assets_three_round_kinds_loads_once_and_invalidates_only_built_asset() {
			let (a, b, c, d) = (asset(1), asset(2), asset(3), asset(4));
			let source = MockInFlightSource::new(vec![
				slot(10, a, 100, 1, 1, 0, Some(101)),
				slot(20, b, 200, 2, 2, 0, Some(102)),
				slot(30, c, 300, 3, 3, 0, Some(103)),
				slot(40, d, 400, 4, 4, 0, Some(104)),
			]);
			let mut cache = InFlightPassCache::new();

			// Simulate 4 assets x 3 round kinds (free, shared, solo):
			// - free has no inputs (needed empty -> 0 queries, invalidates nothing)
			// - shared checks cap and builds 1 round for that asset, adding a new
			//   in-flight coin and invalidating ONLY that asset
			// - solo checks cap for that same asset right after shared built,
			//   reloading ONLY that asset via in_flight_slots_of (never full scan)
			for (i, &cur) in [a, b, c, d].iter().enumerate() {
				// free: no inputs
				cache.ensure_with(&source, &BTreeSet::new(), fake_lowest).await.unwrap();
				// shared: checks cur
				let set = BTreeSet::from([cur]);
				cache.ensure_with(&source, &set, fake_lowest).await.unwrap();
				let view = cache.view(&set, &HashSet::new());
				assert_eq!(view.flight.get(&cur).copied(), Some(((i as u64) + 1) * 100));
				// shared builds a round giving up a new coin of cur
				source.push_slot(slot(50 + i as u8, cur, 50, 50 + i as u8, 10 + i as i64, 0, Some(200 + i as u8)));
				cache.invalidate([cur]);
				// solo checks cur again -> reloads ONLY cur
				cache.ensure_with(&source, &set, fake_lowest).await.unwrap();
				let view_after = cache.view(&set, &HashSet::new());
				assert_eq!(view_after.flight.get(&cur).copied(), Some(((i as u64) + 1) * 100 + 50));
				// A second check of cur without another build does 0 queries.
				cache.ensure_with(&source, &set, fake_lowest).await.unwrap();
			}

			// Exactly 1 full load (not 12!), plus 1 targeted single-asset reload
			// per asset after its shared round built. No unrelated asset ever
			// reloaded for another asset's build.
			assert_eq!(source.queries(), vec![
				Query::All,
				Query::Of(a),
				Query::Of(b),
				Query::Of(c),
				Query::Of(d),
			]);
		}

		#[tokio::test]
		async fn no_round_built_invalidates_nothing_and_error_keeps_dirty() {
			let (a, b, c) = (asset(1), asset(2), asset(3));
			let source = MockInFlightSource::new(vec![
				slot(10, a, 100, 1, 1, 0, Some(101)),
				slot(20, b, 200, 2, 2, 0, Some(102)),
			]);
			let mut cache = InFlightPassCache::new();

			// Multiple assets checked with Ok(None) (no builds): only 1 query total.
			for cur in [a, b, c, a, b, c] {
				cache.ensure_with(&source, &BTreeSet::from([cur]), fake_lowest).await.unwrap();
			}
			// A free round with no inputs invalidates nothing.
			let free_row = participation_with_inputs(&[], a);
			assert!(given_assets(std::slice::from_ref(&free_row)).is_empty());
			cache.invalidate(given_assets(&[free_row]));
			cache.ensure_with(&source, &BTreeSet::from([a]), fake_lowest).await.unwrap();
			assert_eq!(source.queries(), vec![Query::All]);

			// If a single-asset reload fails, that asset stays dirty and retries.
			cache.invalidate([a]);
			*source.fail_next_of.lock().unwrap() = Some(a);
			assert!(cache.ensure_with(&source, &BTreeSet::from([a]), fake_lowest).await.is_err());
			source.push_slot(slot(11, a, 25, 11, 9, 0, Some(109)));
			cache.ensure_with(&source, &BTreeSet::from([a]), fake_lowest).await.unwrap();
			let view = cache.view(&BTreeSet::from([a]), &HashSet::new());
			assert_eq!(view.flight.get(&a).copied(), Some(125));
			assert_eq!(source.queries(), vec![Query::All, Query::Of(a), Query::Of(a)]);
		}

		#[tokio::test]
		async fn fill_round_invalidates_only_active_input_assets() {
			let (a, b, c) = (asset(1), asset(2), asset(3));
			let source = MockInFlightSource::new(vec![
				slot(10, a, 100, 1, 1, 0, Some(101)),
				slot(20, b, 200, 2, 2, 0, Some(102)),
				slot(30, c, 300, 3, 3, 0, Some(103)),
			]);
			let mut cache = InFlightPassCache::new();
			cache.ensure_with(&source, &BTreeSet::from([a, b, c]), fake_lowest).await.unwrap();

			// A fill round producing output leaves in asset A whose take gives up
			// an active input in asset B (and a returned input in C): invalidates
			// ONLY asset B, NOT A and NOT C.
			let take = participation_with_inputs(&[(1, b, 50, false), (2, c, 70, true)], a);
			let dirty = given_assets(&[take]);
			assert_eq!(dirty, BTreeSet::from([b]));
			source.push_slot(slot(21, b, 50, 21, 5, 0, Some(105)));
			cache.invalidate(dirty);

			// Checking A and C hits the cache (0 new queries); checking B reloads ONLY B.
			cache.ensure_with(&source, &BTreeSet::from([a, c]), fake_lowest).await.unwrap();
			assert_eq!(source.queries(), vec![Query::All]);
			cache.ensure_with(&source, &BTreeSet::from([b]), fake_lowest).await.unwrap();
			assert_eq!(source.queries(), vec![Query::All, Query::Of(b)]);
			let view = cache.view(&BTreeSet::from([a, b, c]), &HashSet::new());
			assert_eq!(view.flight.get(&a).copied(), Some(100));
			assert_eq!(view.flight.get(&b).copied(), Some(250));
			assert_eq!(view.flight.get(&c).copied(), Some(300));

			// When a fill round's takes give up inputs in both A and B, both invalidate.
			let take_both = participation_with_inputs(&[(3, a, 10, false), (4, b, 20, false)], a);
			assert_eq!(given_assets(&[take_both]), BTreeSet::from([a, b]));
		}

		#[tokio::test]
		async fn derived_totals_count_multi_slot_given_coins_once_and_load_once_uses_single_asset_query() {
			let (a, b) = (asset(1), asset(2));
			// Given coin 10 (value 100) rests on 3 batch leaves: two tree lowest
			// nodes (101, 102) and one accumulator slot (None). It must count
			// once (100), never 300.
			let source = MockInFlightSource::new(vec![
				slot(10, a, 100, 1, 1, 0, Some(101)),
				slot(10, a, 100, 2, 1, 1, Some(102)),
				slot(10, a, 100, 3, 2, 0, None),
				slot(11, a, 40, 4, 1, 0, Some(101)),
				slot(20, b, 250, 5, 3, 0, Some(201)),
				slot(20, b, 250, 6, 3, 1, Some(202)),
			]);

			// Full cache view derives exact unique-given totals and node batches.
			let mut cache = InFlightPassCache::new();
			cache.ensure_with(&source, &BTreeSet::from([a]), fake_lowest).await.unwrap();
			let relevant = HashSet::from([[101; 32]]);
			let view = cache.view(&BTreeSet::from([a]), &relevant);
			assert_eq!(view.flight, BTreeMap::from([(a, 140)]));
			assert_eq!(view.open, HashSet::from([[101; 32]]));
			assert_eq!(view.batches, BTreeSet::from([(1, 0)]));
			assert_eq!(view.in_flight.len(), 2);
			assert_eq!(view.in_flight[&[10; 32]], (a, 100, vec![Some([101; 32]), Some([102; 32]), None]));
			assert_eq!(view.in_flight[&[11; 32]], (a, 40, vec![Some([101; 32])]));

			// Asset B uses the same cached full load (0 extra queries).
			let view_b = cache.view(&BTreeSet::from([b]), &HashSet::from([[202; 32]]));
			assert_eq!(view_b.flight, BTreeMap::from([(b, 250)]));
			assert_eq!(view_b.open, HashSet::from([[202; 32]]));
			assert_eq!(view_b.batches, BTreeSet::from([(3, 1)]));
			assert_eq!(view_b.in_flight[&[20; 32]], (b, 250, vec![Some([201; 32]), Some([202; 32])]));
			assert_eq!(source.queries(), vec![Query::All]);

			// Uncached direct caller for a single asset uses in_flight_slots_of directly.
			let direct_source = MockInFlightSource::new(vec![
				slot(10, a, 100, 1, 1, 0, Some(101)),
				slot(10, a, 100, 2, 1, 1, Some(102)),
				slot(20, b, 250, 5, 3, 0, Some(201)),
			]);
			let single = InFlightPassCache::load_once_with(&direct_source, &BTreeSet::from([a]), fake_lowest).await.unwrap();
			let view_single = single.view(&BTreeSet::from([a]), &HashSet::new());
			assert_eq!(view_single.flight, BTreeMap::from([(a, 100)]));
			assert_eq!(direct_source.queries(), vec![Query::Of(a)]);
		}

		fn test_leaf_record(asset: AssetId, seed: u8) -> arca_covenant::LeafRecord {
			use arca_covenant::{ClockSchedule, LeafSpec, ReserveRule, Template, Tree, TreeParams};
			use elements::secp256k1_zkp::{Keypair, Secp256k1};
			let secp = Secp256k1::new();
			let key = |s: u8| Keypair::from_seckey_slice(&secp, &[s; 32]).unwrap().x_only_public_key().0;
			let params = TreeParams {
				asset,
				chain: arca_covenant::Chain::new(BlockHash::from_byte_array([7; 32])),
				schedule: ClockSchedule::never(key(1)),
				burn: false,
				delegated_reclaim: false,
				radix: 4,
				reserve: ReserveRule::Fixed { node: 10, entry: 10 },
				min_leaf: 100,
			};
			let leaves = vec![
				LeafSpec {
					template: Template::Vtxo2,
					owner: key(seed),
					value: 1_000,
					owner_nonce: [seed; 32],
					operator_nonce: [seed + 1; 32],
					exit_delay: arca_covenant::RelativeTime::from_units(1).unwrap(),
					unlock_hash: [seed + 2; 32],
					htlc: None,
					order: None,
					landing: None,
					channel: None,
					claim: None,
				},
				LeafSpec {
					template: Template::Vtxo2,
					owner: key(seed + 10),
					value: 1_000,
					owner_nonce: [seed + 10; 32],
					operator_nonce: [seed + 11; 32],
					exit_delay: arca_covenant::RelativeTime::from_units(1).unwrap(),
					unlock_hash: [seed + 12; 32],
					htlc: None,
					order: None,
					landing: None,
					channel: None,
					claim: None,
				},
			];
			Tree::build(params, &leaves).unwrap().record(0)
		}

		fn multi_asset_transfer_record(rec_a: arca_covenant::LeafRecord, rec_b: arca_covenant::LeafRecord) -> CoinRecord {
			use arca_covenant::spend::Pair;
			use arca_covenant::{ExplicitOutput, NewLeaf, Transfer, TransferInput};
			use elements::secp256k1_zkp::schnorr::Signature;
			let sig = Signature::from_slice(&[1u8; 64]).unwrap();
			let pair = Pair { operator: sig, owner: sig };
			let input = |record: arca_covenant::LeafRecord| TransferInput {
				coin: CoinRecord::Leaf { record, preimage: [0; 32], auths: vec![] },
				checkpoint_value: 900,
				checkpoint: pair,
				reassignment: pair,
				exit: false,
				lock: None,
			};
			let owner = rec_a.owner;
			let a = rec_a.asset;
			CoinRecord::Transfer(Box::new(Transfer {
				inputs: vec![input(rec_a), input(rec_b)],
				outputs: vec![ExplicitOutput { asset: a, value: 800, script_pubkey: elements::Script::new() }],
				index: 0,
				leaf: NewLeaf { lock_landing: None,
					owner,
					owner_nonce: [99; 32],
					creator_nonce: [98; 32],
					exit_delay: arca_covenant::RelativeTime::from_units(1).unwrap(),
					htlc: None,
					landing: None,
					v2: true,
					lock: None,
				},
			}))
		}

		#[tokio::test]
		async fn cross_asset_descendant_keeps_counterparty_open_node() {
			let (a, b) = (asset(1), asset(2));
			let rec_a = test_leaf_record(a, 10);
			let rec_b = test_leaf_record(b, 30);
			let bytes_a = rec_a.to_bytes().unwrap();
			let bytes_b = rec_b.to_bytes().unwrap();
			let h_a = lowest_of(&bytes_a).expect("lowest node A");
			let h_b = lowest_of(&bytes_b).expect("lowest node B");
			assert_ne!(h_a, h_b);

			let single_a = CoinRecord::Leaf { record: rec_a.clone(), preimage: [0; 32], auths: vec![] };
			let descendant = multi_asset_transfer_record(rec_a, rec_b);
			let needed = BTreeSet::from([a]);

			// Multi-asset descendant expands query_assets to {A, B}.
			let mut relevant = HashSet::new();
			let mut query_assets = needed.clone();
			collect_relevant_nodes(&descendant, &mut relevant, &mut query_assets);
			assert_eq!(query_assets, BTreeSet::from([a, b]));
			assert!(relevant.contains(&h_a) && relevant.contains(&h_b));

			let slots = vec![
				InFlightSlot { given: [10; 32], asset: a.into_inner().to_byte_array(), value: 100, leaf_id: [1; 32], round_id: 1, vout: 0, record: bytes_a },
				InFlightSlot { given: [20; 32], asset: b.into_inner().to_byte_array(), value: 200, leaf_id: [2; 32], round_id: 2, vout: 0, record: bytes_b },
			];

			// Pass-local cache loads both A and B and preserves H_B in open/batches/in_flight.
			let source = MockInFlightSource::new(slots.clone());
			let mut cache = InFlightPassCache::new();
			cache.ensure(&source, &query_assets).await.unwrap();
			let view = cache.view(&query_assets, &relevant);
			assert!(view.open.contains(&h_a), "own asset lowest node must be open");
			assert!(view.open.contains(&h_b), "counterparty asset lowest node must stay open");
			assert!(view.batches.contains(&(1, 0)) && view.batches.contains(&(2, 0)));
			assert!(view.in_flight.contains_key(&[10; 32]) && view.in_flight.contains_key(&[20; 32]));
			assert_eq!(source.queries(), vec![Query::All]);

			// If B is invalidated mid-pass, ensuring query_assets reloads B cleanly.
			cache.invalidate([b]);
			cache.ensure(&source, &query_assets).await.unwrap();
			let view_reloaded = cache.view(&query_assets, &relevant);
			assert!(view_reloaded.open.contains(&h_b) && view_reloaded.batches.contains(&(2, 0)));
			assert_eq!(source.queries(), vec![Query::All, Query::Of(b)]);

			// Uncached load_once with multi-asset query_assets loads both A and B.
			let direct_multi = MockInFlightSource::new(slots.clone());
			let once = InFlightPassCache::load_once(&direct_multi, &query_assets).await.unwrap();
			let view_once = once.view(&query_assets, &relevant);
			assert!(view_once.open.contains(&h_a) && view_once.open.contains(&h_b));
			assert!(view_once.batches.contains(&(2, 0)));
			assert_eq!(direct_multi.queries(), vec![Query::All]);

			// Normal single-asset coin keeps query_assets == needed == {A}: zero extra queries.
			let mut single_relevant = HashSet::new();
			let mut single_assets = needed.clone();
			collect_relevant_nodes(&single_a, &mut single_relevant, &mut single_assets);
			assert_eq!(single_assets, BTreeSet::from([a]));
			let direct_single = MockInFlightSource::new(slots);
			let once_single = InFlightPassCache::load_once(&direct_single, &single_assets).await.unwrap();
			let view_single = once_single.view(&single_assets, &single_relevant);
			assert!(view_single.open.contains(&h_a) && !view_single.open.contains(&h_b));
			assert_eq!(direct_single.queries(), vec![Query::Of(a)]);
		}
	}

	#[test]
	fn held_lost_void_classifier_matches_scalar_rules() {
		use crate::chain::Finality;
		use elements::BlockHash;
		use elements::hashes::Hash as _;

		let rtx = [0x01u8; 32];
		let rtx2 = [0x02u8; 32];
		let ord_op = ([0x10u8; 32], 0u32);
		let wal_op1 = ([0x20u8; 32], 0u32);
		let wal_op2 = ([0x21u8; 32], 1u32);
		let sp_ord = [0x30u8; 32];
		let sp_wal1 = [0x40u8; 32];
		let sp_wal2 = [0x41u8; 32];
		let bh = BlockHash::from_byte_array([0x55u8; 32]);
		let inputs = vec![ord_op, wal_op1, wal_op2];
		let empty = HashMap::new();

		let order_sp = HashMap::from([(ord_op, sp_ord)]);
		let wallet_sp = HashMap::from([(wal_op1, sp_wal1), (wal_op2, sp_wal2)]);
		let mixed_wallet_sp = HashMap::from([(wal_op1, sp_wal1)]);
		let mut statuses = HashMap::new();

		let run = |r: [u8; 32], ord: &HashMap<([u8; 32], u32), [u8; 32]>, wal: &HashMap<([u8; 32], u32), [u8; 32]>,
			st: &HashMap<Txid, Finality>, cert: Certification, floor: Option<u64>| {
			HeldLostVoidClassifier {
				order_spenders: ord,
				wallet_spenders: wal,
				spender_statuses: st,
				certification: cert,
				steady_floor: floor,
			}.classify(r, &inputs, 1)
		};

		// 1. Order spender final below or exactly at steady floor => DeadFinal.
		statuses.insert(Txid::from_byte_array(sp_ord), Finality::Final { height: 90, block: bh, depth: 5 });
		assert_eq!(run(rtx, &order_sp, &empty, &statuses, Certification::Required, Some(100)), Some(VoidCheck::DeadFinal));
		assert_eq!(run(rtx, &order_sp, &empty, &statuses, Certification::Required, Some(90)), Some(VoidCheck::DeadFinal));
		// 2. Order spender final above steady floor (or no floor under Required) => Pending; under NotOnThisChain => DeadFinal.
		assert_eq!(run(rtx, &order_sp, &empty, &statuses, Certification::Required, Some(80)), Some(VoidCheck::Pending));
		assert_eq!(run(rtx, &order_sp, &empty, &statuses, Certification::Required, None), Some(VoidCheck::Pending));
		assert_eq!(run(rtx, &order_sp, &empty, &statuses, Certification::NotOnThisChain, None), Some(VoidCheck::DeadFinal));
		// 3. Missing order spender status => conservative None fallback.
		assert_eq!(run(rtx, &order_sp, &empty, &HashMap::new(), Certification::Required, Some(100)), None);
		// 4. Order spender unfinal => falls through to wallet inputs; if wallet unspent => None (must run scalar kill).
		statuses.insert(Txid::from_byte_array(sp_ord), Finality::Unsettled { height: 90, block: bh });
		assert_eq!(run(rtx, &order_sp, &empty, &statuses, Certification::Required, Some(100)), None);
		// 5. Self-spent wallet coin (`by == rtx`) does NOT count as already_spent for rtx,
		//    while another round `rtx2` sharing the same wallet coin sees it as spent by `rtx`!
		let self_sp = HashMap::from([(wal_op1, rtx)]);
		statuses.insert(Txid::from_byte_array(rtx), Finality::Final { height: 85, block: bh, depth: 5 });
		assert_eq!(run(rtx, &order_sp, &self_sp, &statuses, Certification::Required, Some(100)), None);
		assert_eq!(run(rtx2, &order_sp, &self_sp, &statuses, Certification::Required, Some(100)), Some(VoidCheck::DeadFinal));
		// 6. Mixed spent + unspent wallet inputs (wal_op1 unfinal spent, wal_op2 unspent) => Pending (matches scalar `already_spent`).
		statuses.insert(Txid::from_byte_array(sp_wal1), Finality::NotInChain);
		assert_eq!(run(rtx, &order_sp, &mixed_wallet_sp, &statuses, Certification::Required, Some(100)), Some(VoidCheck::Pending));
		// 7. When steady_floor is None under Certification::Required, spent wallet coin resolves Pending without needing spender status.
		assert_eq!(run(rtx, &order_sp, &wallet_sp, &statuses, Certification::Required, None), Some(VoidCheck::Pending));
		// 8. Wallet input 1 unfinal, input 2 final at/below steady floor (or NotOnThisChain) => continues loop and returns DeadFinal.
		statuses.insert(Txid::from_byte_array(sp_wal2), Finality::Final { height: 100, block: bh, depth: 5 });
		assert_eq!(run(rtx, &order_sp, &wallet_sp, &statuses, Certification::Required, Some(100)), Some(VoidCheck::DeadFinal));
		assert_eq!(run(rtx, &order_sp, &wallet_sp, &statuses, Certification::NotOnThisChain, None), Some(VoidCheck::DeadFinal));
		// 9. Missing status for wallet spender when check_wallet_final is true => conservative None fallback.
		statuses.remove(&Txid::from_byte_array(sp_wal1));
		assert_eq!(run(rtx, &order_sp, &wallet_sp, &statuses, Certification::Required, Some(100)), None);
	}
}
