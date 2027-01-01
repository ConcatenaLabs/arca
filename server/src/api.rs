//! The JSON the server speaks: every request and answer of its interface.
//!
//! Conventions, as in the leaf record's JSON form: amounts are decimal
//! strings, asset ids and the genesis hash are in display order, keys,
//! nonces, signatures, leaf ids and records are lower-case hex. Records travel
//! in their binary form, which is canonical. Every object refuses a field it
//! does not know and a field given twice.

use serde::{Deserialize, Serialize};

/// An error: a stable code and a sentence for people.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
	pub error: ErrorDetail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorDetail {
	pub code: String,
	pub message: String,
}

/// One entry of a batched read's answer (`trees`, `participation_statuses`):
/// exactly what the call made alone answers for that item, its answer or its
/// refusal (an [`ErrorBody`], `{"error": …}`), so an item the server refuses
/// fails its own entry alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Each<T> {
	Refused(ErrorBody),
	Answered(Box<T>),
}

/// Every code a refusal carries (`ErrorDetail::code`), each answered with
/// the status `crate::http::status_of` gives it: a 4xx says the request was
/// not taken, and nothing it asked for was done; a 5xx (`internal`,
/// `signer_unavailable`, `not_synced`) and 429 (`rate_limited`) say nothing of
/// what was done, and the request is sent again as it was. A test reads the
/// codes out of the source and compares them with this list, and the wallet's
/// own test compares it with the codes the wallet knows.
pub const REFUSAL_CODES: &[&str] = &[
	"bad_attestation", "bad_forfeit", "bad_signature", "board_exists", "board_not_final", "board_output", "busy", "channel_state", "conflict",
	"declined", "delegated", "depth_limit", "double_spend", "fee", "forfeit_set", "frozen", "hash_reused", "htlc", "in_round", "in_use", "internal", "invalid_coin",
	"invalid_leaf", "invalid_record", "invoice",
	"invalid_transaction", "key_reused", "lapsed", "leaf_set", "lightning_unavailable", "lock", "malformed", "margin", "merge", "no_lightning",
	"no_lowest_node", "nonce_unknown",
	"nonce_used", "not_accepted", "not_an_order", "not_declined", "not_in_round", "not_live", "not_on_node", "not_participating", "not_synced", "not_withdrawable", "on_chain", "open_reassignment",
	"operator_key", "order", "order_expiring", "order_moved", "order_not_final", "order_spent", "order_taken", "out_of_bounds", "owed_claimed",
	"owed_withdrawn", "planned", "rate_limited", "rate_stale", "receive_cap", "release_early", "request_lapsed", "request_too_large",
	"round_not_final", "salt",
	"script_reused", "signer_replaced", "signer_unavailable", "template", "unauthenticated", "unbalanced", "unknown_batch", "unknown_board",
	"unknown_fill", "unknown_leaf", "unknown_lock", "unknown_order", "unknown_participation", "unknown_payment", "unknown_plan", "value", "vesting", "wrong_chain", "wrong_operator", "wrong_round",
];

/// `GET /v1/chain`: where the operator's finality service stands, so an
/// operator or a monitor can tell a follower that keeps up from one that has
/// fallen behind or stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainProgress {
	/// The height of the highest block the service has followed.
	pub height: u64,
	/// The node's tip height, as the service's last pass read it.
	pub node_height: u64,
	/// How long its last complete pass took.
	pub last_pass_ms: u64,
	/// Seconds since its last complete pass ended; `None` before the first.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub last_pass_age_seconds: Option<u64>,
	/// Whether the node reports its tip's anchor as validated and in the
	/// parent's active chain: nothing becomes final while it does not.
	pub anchor_ok: bool,
	/// Mempool transactions its scan has not reached yet.
	pub mempool_behind: u64,
	/// Passes that failed or panicked in a row: the error is in the server's
	/// log, and every pass is tried again.
	pub failing_passes: u32,
	/// The Bitcoin height the followed tip's anchor commits to.
	pub anchor_height: u64,
	/// How long the tip's anchor has stood at that height. Nothing new is
	/// buried while it stands still: it does while the parent chain is
	/// contested above it, the node anchoring at its last uncontested height.
	pub anchor_unchanged_seconds: u64,
	/// What finality waits on now, in this order: `follower` (the service
	/// trails the node, or its passes fail), `anchor_status` (the node does
	/// not report its tip's anchor as ok), `certificates` (a waiting round's
	/// block is not certified yet), `anchor` (each waiting round is
	/// certified and waits for Bitcoin blocks to bury its anchor), or
	/// `nothing`.
	pub waiting_on: String,
	/// What the operator's wallet holds of each asset it serves (atoms), final or not: its
	/// pool including the change of rounds not yet final, which `fundable` (in `/v1/info`)
	/// leaves out until they are.
	pub holdings: std::collections::BTreeMap<String, String>,
	/// Where each asset's value is besides the wallet, by asset: what its batches hold until
	/// they come back, and what flowed out of the pool and back in over the last hour.
	#[serde(default)]
	pub pool: std::collections::BTreeMap<String, PoolFlowInfo>,
	/// The rounds broadcast and not yet final, oldest first (at most 20).
	pub rounds_waiting: Vec<RoundWaiting>,
	/// How many rounds are broadcast and not yet final.
	pub rounds_waiting_count: u64,
	/// How old the figures read from the database are, and which of them
	/// could not be read again at the last try.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub reads: Option<ChainReads>,
	/// The database's connection pool: its settings, and how often tasks
	/// waited for a connection or were refused one since the server started.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub database_pool: Option<DatabasePoolInfo>,
	/// Age since the start of the write transaction holding back settled cursors, as in `info.leaf_data`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub cursor_lag_seconds: Option<u64>,
}

/// `chain`'s reads of the database: the age of each part in seconds
/// (`rounds_waiting`, `holdings`, `pool`), and the parts whose latest read
/// failed (`failed`). A part named there is shown as last read, however old
/// its age says it is; a part never read yet is not shown at all, the call
/// refused (`busy` when the database's pool was busy, else `internal`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainReads {
	pub rounds_waiting_age_seconds: u64,
	pub holdings_age_seconds: u64,
	pub pool_age_seconds: u64,
	pub failed: Vec<String>,
}

/// The database's connection pool, in `/v1/chain`: its settings, what is
/// open now, and counts since the server started. `timed_out` is the line to
/// watch: each is a task or a request refused because every connection was
/// in use for the whole of `wait_ms` (a request is answered `busy`).
/// `waited` and `wait_ms_total` rising faster than `gets` say the pool is
/// near that point before anyone is refused. `closed_stuck` counts
/// connections handed back with a statement still running on them and
/// taken out of the pool, `set_aside` those of them still waiting for
/// their statement to end (each keeps a place of `size`), and
/// `statements_cancelled` the statements PostgreSQL cancelled: past the
/// statement limit, unless an administrator cancelled them.
/// `mailbox_reads` is the same of the connections kept for mailbox reads,
/// apart from the pool's; absent when the reads draw from the pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabasePoolInfo {
	pub size: u32,
	pub wait_ms: u64,
	pub statement_timeout_ms: u64,
	pub connections: u32,
	pub idle: u32,
	pub gets: u64,
	pub waited: u64,
	pub timed_out: u64,
	pub wait_ms_total: u64,
	pub closed_stuck: u64,
	#[serde(default)]
	pub set_aside: u64,
	#[serde(default)]
	pub statements_cancelled: u64,
	pub closed_broken: u64,
	pub created: u64,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub mailbox_reads: Option<DatabaseLaneInfo>,
}

/// The connections kept for mailbox reads ([`DatabasePoolInfo::mailbox_reads`]),
/// each count as the pool's of the same name. `timed_out` above zero says
/// mailbox reads were refused `busy` for want of one; `waited` climbing
/// toward `gets` says the lane is near full.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseLaneInfo {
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

/// One asset's pool flow, in atoms as decimal strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolFlowInfo {
	/// What its live batches hold, less what reclaims paid back: value out of the pool until a
	/// reclaim or the batch's expiry brings it back.
	pub locked: String,
	/// Of `locked`, the leaves whose holders released them (their lowest node, or their slot of
	/// an accumulator batch), not reclaimed yet.
	pub released: String,
	/// Of `released`, the lowest nodes every leaf of which is released: the watcher unrolls
	/// toward them and reclaims them on its next passes, whoever else rests on their batch; and
	/// the released slots of accumulator batches, which it releases on its next pass.
	pub reclaimable: String,
	/// Of `locked`, the leaves paid on out of round, not reclaimed yet: their owner has moved on
	/// to another coin, so on a batch with RECLAIM-D they come back once every coin they became is
	/// refreshed and its holder released them, and otherwise at their batch's expiry.
	pub transferred: String,
	/// What the operator fronted for refreshes and offboards whose old coins have not come back
	/// yet (reclaimed or swept): the capital the asset's refreshes hold.
	#[serde(default)]
	pub in_flight: String,
	/// The most it fronts so ([`in_flight`](Self::in_flight)): a refresh beyond it waits for a
	/// later round. Absent when the operator sets no cap.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub in_flight_cap: Option<String>,
	/// What the rounds of the last hour took out of the pool (their batches and offboards).
	pub drawn_last_hour: String,
	/// What reclaims paid back in the last hour.
	pub reclaimed_last_hour: String,
	/// What sweeps of expired batches paid back in the last hour.
	pub swept_last_hour: String,
	/// The pool's turnover: what the last hour drew less what it brought back. Positive, the
	/// pool runs down by that much an hour; zero or less, it holds its level.
	pub net_drawn_last_hour: String,
}

/// A round broadcast and not yet final, and where finality has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundWaiting {
	pub txid: String,
	/// `not_in_chain`, `unsettled`, `settled` or `final`.
	pub finality: String,
	/// The height of its block, when it is in one.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub height: Option<u64>,
	/// The Bitcoin blocks burying its block's anchor, once it is certified.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub anchor_depth: Option<u64>,
}

/// `GET /v1/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Info {
	/// The operator key `S`.
	pub operator: String,
	pub genesis_hash: String,
	pub assets: Vec<AssetInfo>,
	pub exit_delay_units: Bounds,
	/// The most reassignments a coin may be from a round or a board.
	pub depth_limit: u32,
	pub finality: FinalityInfo,
	pub templates: TemplatesInfo,
	pub fees: FeesInfo,
	pub participations: ParticipationsInfo,
	pub boards: BoardsInfo,
	/// The signer's record's latest entry and running hash; absent while the
	/// signer does not answer.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signer_record: Option<RecordHead>,
	/// The keepers the signer hands every head of its record to, on other
	/// machines, and how many must hold a head before the signer answers an
	/// entry: a wallet pins them when it is created, as it pins the operator
	/// key. No keys and 0 for an operator with no keeper, whose record rests
	/// on its own machine alone.
	pub keepers: KeepersInfo,
	/// The largest request body the server reads.
	pub max_request_bytes: u64,
	/// The Lightning side beyond the assets' own legs (`assets[].lightning`).
	pub lightning: LightningInfo,
	/// How takes of on-chain orders are bounded (`take_order`).
	pub fills: FillsInfo,
	/// The operator's equivocation bond, as the server's node shows it now
	/// ([`crate::bond`]); absent when the operator configures none. A wallet
	/// checks it on its own node before it takes a payment out of round.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub bond: Option<BondInfo>,
	/// What becomes of a coin the operator's sweep takes from its holder.
	pub swept: SweptInfo,
	/// The watchtowers a holder who names none of its own deposits its coins
	/// with: base URLs.
	#[serde(default)]
	pub watchtowers: Vec<String>,
	/// How the operator builds its batches.
	#[serde(default)]
	pub batches: BatchesInfo,
	/// The most keys one `mailbox_reads` reads; 0 for a server without it,
	/// whose wallets read each key's mailbox with `mailbox_read`.
	#[serde(default)]
	pub mailbox_reads: u32,
	/// The most items one `trees` or `participation_statuses` names; 0 for a
	/// server without them, whose wallets ask for each item alone (`tree`,
	/// `participation_status`), as they do when one answers them 404.
	#[serde(default)]
	pub batched_reads: u32,
	/// What `leaf_data` reads past a settled cursor (`since`) take; zeros
	/// for a server without such reads, whose wallets read every leaf served
	/// to their mailbox key from the first page to catch up.
	#[serde(default)]
	pub leaf_data: LeafDataInfo,
	/// Whether the operator co-signs a transfer or a fill whose checkpoints
	/// carry their owners' exit (`checkpoint_exit` in the request): false
	/// for an operator that does not, or a server that predates it.
	#[serde(default)]
	pub checkpoint_exit: bool,
	/// Whether the operator makes `landing-2` leaves only: it refuses every
	/// participation, board and transfer that would make a `landing-1` leaf
	/// of a supervised asset, and `templates.list` leaves `landing-1` out.
	/// False for an operator that makes both, or a server that predates it.
	#[serde(default)]
	pub landing_2_only: bool,
	/// How the operator moves a released participation's offboard outputs
	/// to their destinations.
	#[serde(default)]
	pub offboards: OffboardsInfo,
	/// How the operator bounds `htlc-2` locks; it co-signs them when
	/// `templates.list` names `htlc-2`.
	#[serde(default)]
	pub locks: LocksInfo,
}

/// How the operator moves a released participation's offboard outputs to
/// their destinations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OffboardsInfo {
	/// The most seconds from a participation's release to the unlock of its
	/// offboard outputs being in a block, the block included: what the
	/// operator keeps from its chain poll and the block interval, or the
	/// longest it has measured over its latest releases if that is longer.
	/// 0 from an operator whose watcher does not act on its own, or a server
	/// that predates it.
	pub unlock_within_seconds: u32,
}

/// How the operator builds its batches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchesInfo {
	/// Whether its refresh rounds build batches without a sweep, whose coins
	/// never expire: such a round is held, built and unbroadcast, until every
	/// participation in it has handed over its forfeits (within
	/// `fills.forfeit_window_seconds` of the round being built, or it is
	/// voided), so a wallet stays in touch until its round is built and signs
	/// against the transaction its status serves. Always true on the main
	/// chain.
	pub no_sweep: bool,
	/// The service horizon: the seconds after its round's median time from
	/// which the operator collects a batch without a sweep on the chain and
	/// co-signs no off-chain spend of a coin resting on it. A holder
	/// refreshes such a coin before then, or finds it on the chain, its own.
	pub collect_after_seconds: u32,
}

/// The operator's equivocation bond ([`crate::bond`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BondInfo {
	/// `unposted`, `missing`, `unconfirmed`, `bonded`, `noticed` or `spent`.
	pub state: String,
	/// The bond coin, `txid:vout`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub outpoint: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub asset: Option<String>,
	/// In the asset's atoms.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub value: Option<String>,
	/// The value in atoms of the reference unit, at the operator's rate for
	/// the asset; absent without one.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub reference_value: Option<String>,
	/// The key it binds: the operator key `S`.
	pub operator: String,
	/// `W`, the only key that gives the notice and withdraws.
	pub withdraw_key: String,
	/// `D`, how long after the notice confirmed the bond can be withdrawn,
	/// in 512-second units.
	pub notice_units: u16,
	pub script_pubkey: String,
	pub notice_script_pubkey: String,
	/// In notice: the notice output, `txid:vout`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub notice: Option<String>,
	/// In notice: the median time from which a withdrawal can confirm.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub withdrawable_at: Option<u64>,
	/// Whether the coin that stands is final: certified, its anchor buried.
	#[serde(rename = "final")]
	pub final_: bool,
	/// The share of the bond's value, in millionths, the operator suggests
	/// a counterparty take on out of round at once (`[bond]
	/// instant_budget_fraction`); absent when it suggests none.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub instant_budget_ppm: Option<u32>,
	/// That share of `reference_value`, in atoms of the reference unit.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub instant_budget: Option<String>,
	/// The instant limit the operator suggests a wallet hold at most, in
	/// atoms of the reference unit (`[bond] instant_limit_value`): of coins
	/// paid to it out of round, what it counts as its own at once. Absent
	/// when it suggests none.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub instant_limit_value: Option<String>,
	/// What the state rests on.
	pub why: String,
}

/// How takes of on-chain orders are bounded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FillsInfo {
	/// No order is taken, or filled in a round, whose maker can refund it
	/// within this many seconds.
	pub order_margin_seconds: u32,
	/// The seconds a block is counted at for an order whose REFUND is locked
	/// to a height.
	pub block_seconds: u32,
	/// A round that fills orders goes out once every take in it has handed
	/// over its forfeits; one whose forfeits do not come within this many
	/// seconds of the round being built (by the chain's median time) is
	/// voided, and the round is built again without it.
	pub forfeit_window_seconds: u32,
	/// The minimum spacing in seconds between block-triggered rounds while
	/// participations wait, a fill round among them, with a bounded fallback
	/// grace when no block becomes final; 0 when it builds rounds only when
	/// asked. A wallet with a take pending wakes within this and within half
	/// the forfeit window, so it hands its forfeits over in time.
	#[serde(default)]
	pub round_interval_seconds: u64,
	/// The most seconds one pass over the rounds (following the chain,
	/// releasing what is due) or one build of rounds takes, as the operator
	/// measures its latest ones, and a chain poll: a release that comes due
	/// may wait on one under way and on the poll that starts the next. 0 from
	/// a server that predates it.
	#[serde(default)]
	pub round_pass_seconds: u32,
	/// Whether the server takes a take that shares its order
	/// (`take_order`'s `share`): several such takes of one order stand
	/// together, and one round fills their sum and pays each its own leaf.
	#[serde(default)]
	pub shared: bool,
	/// Whether a resting order's maker can give it a fresh coin in a round
	/// and keep it (the same id, terms and amount): a participation that
	/// gives up the coin it rests at for an `order-3` leaf of the same order,
	/// published once the round is final. A part fill is co-signed only
	/// while what rests stays short of the depth limit, so the order can
	/// always be cancelled.
	#[serde(default)]
	pub refresh_keeps_order: bool,
}

/// An asset's Lightning leg: the operator's SeqLN node in that asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningLegInfo {
	/// `up`: the node answered at the last check, on a network of the right
	/// chain, with at least one open channel in the asset; `down` otherwise,
	/// with the reason. A request over a leg that is down is refused
	/// `lightning_unavailable`.
	pub state: String,
	/// The node's id, while up.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub node: Option<String>,
	/// Its network, while up.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub network: Option<String>,
	/// Its open channels in the asset.
	pub channels: u32,
	/// What it can send and receive over them, in the asset's atoms.
	pub spendable: String,
	pub receivable: String,
	/// The most one payment may move over it now, each way, in the asset's
	/// atoms: `payment_limit`'s share of `spendable` (a payment out of the
	/// tree) or `receivable` (one into it), less its reserve. A payment
	/// above it is refused `out_of_bounds`; `0` while the node is down.
	pub max_payment: MaxPaymentInfo,
	/// How the operator sets `max_payment`.
	pub payment_limit: PaymentLimitInfo,
	/// Whether it can take a payment into a leaf: it runs the hold-invoice
	/// plugin.
	pub receives: bool,
	/// Why it is down.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub reason: Option<String>,
}

/// The most one payment may move over a Lightning node, each way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaxPaymentInfo {
	/// A payment out of the tree (the node sends it), in atoms.
	pub send: String,
	/// A payment into the tree (the node receives it), in atoms.
	pub receive: String,
}

/// The operator's limit on one payment over a Lightning node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentLimitInfo {
	/// The share of what the node can carry, less `reserve`, one payment may
	/// use, in parts per million.
	pub share_ppm: u32,
	/// What the node keeps for swaps' legs in each direction, in atoms.
	pub reserve: String,
}

/// The Lightning side `info` shows beside the assets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningInfo {
	/// The operator's Lightning node on Bitcoin, for native BTC; absent
	/// when it runs none.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub bitcoin: Option<BitcoinLightningInfo>,
	/// The terms of the `htlc-1` leaf a payment out of the tree gives its
	/// coins up into.
	pub send: LightningSendInfo,
	/// The terms of the `htlc-1` leaf a payment into the tree is received
	/// in.
	pub receive: LightningReceiveInfo,
}

/// The operator's terms for a payment into the tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningReceiveInfo {
	/// The delay on the operator's refund of the leaf, in 512-second units.
	pub operator_delay_units: u16,
	/// The time a wallet has, past its leaf's exit delay, to claim it once
	/// its round is final: the leaf's timeout leaves at least its exit delay
	/// and this.
	pub window_seconds: u32,
	/// How long an invoice is good for.
	pub invoice_expiry_seconds: u32,
	/// The chain's block interval, which turns the payment's lock times
	/// into time.
	pub block_seconds: u32,
	/// How long before the timeout of a payer's send leaf the leaf of a
	/// payment settled inside the operator times out: a payment out of the
	/// tree that pays this operator's own invoice.
	pub internal_gap_seconds: u64,
}

/// The operator's terms for a payment out of the tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningSendInfo {
	/// The delay on the operator's claim, in 512-second units.
	pub operator_delay_units: u16,
	/// The least exit delay the leaf takes, the owner's refund delay.
	pub owner_delay_units: u16,
	/// The leaf's timeout lies at least this far past the chain's median
	/// time, and at most twice as far.
	pub timeout_seconds: u32,
}

/// The Bitcoin side: native BTC, on Bitcoin, never in a Sequentia leaf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitcoinLightningInfo {
	pub node: LightningLegInfo,
	/// The Bitcoin ark the operator runs, which wallets join with Bark for
	/// native BTC; absent when it runs none.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub ark: Option<String>,
}

/// The keepers of the signer's record ([`crate::keeper`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepersInfo {
	/// Each keeper's own key (x-only, hex), which signs its acknowledgements.
	pub keys: Vec<String>,
	/// How many of them acknowledge every head the signer answers an entry
	/// with.
	pub required: u32,
}

/// The times a participation keeps to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipationsInfo {
	/// A coin is given up only while its first expiry lies at least this far
	/// ahead, and a later round time asked for must lie before that point:
	/// the exit deadline, three days.
	pub exit_deadline_seconds: u32,
	/// A participation's forfeits are taken until the later of this long
	/// after its round was found final, one day, and the exit deadline of
	/// the coins it gave up; otherwise it expires, its coins are the owner's
	/// again and its new leaves never are.
	pub forfeit_deadline_seconds: u32,
	/// The operator takes back a pending participation for the owners of
	/// its coins (`withdraw_participation`), so a wallet can give a coin up
	/// in a refresh that may wait and still pay with it.
	#[serde(default)]
	pub withdraw: bool,
	/// The operator takes a participation out of the round it is in for the
	/// owners of its coins (`decline_participation`), so a wallet that
	/// refuses a new leaf of that round has its coins back at once.
	#[serde(default)]
	pub decline: bool,
	/// The operator reads `forfeits_before_broadcast` on a participation:
	/// a wallet that hands over its forfeits against a round's transaction
	/// before it is broadcast says so, and one that does not is refused, in
	/// words, by an operator that holds its refresh rounds for them
	/// (`batches.no_sweep`).
	#[serde(default)]
	pub forfeits_before_broadcast: bool,
	/// The operator reads `record_formats` on a participation: the leaf
	/// record formats its wallet reads, of which it puts each leaf only in a
	/// batch whose record the wallet reads. A participation that names none
	/// is taken to read those every wallet reads
	/// (`arca_covenant::FORMATS_EVERY_WALLET_READS`), and so never gets a
	/// slot of an accumulator batch without a sweep (`accumulator-4`).
	#[serde(default)]
	pub record_formats: bool,
	/// The operator reads `arriving` on a participation: a refresh of
	/// payments arriving, as its records bear them out coin by coin, runs
	/// ahead of other refreshes, and what those coins open may run past the
	/// in-flight cap within the asset's lane (`assets[].arriving_lane`).
	#[serde(default)]
	pub arriving: bool,
}

/// The dates a board, and every coin resting on it, carries: those of a batch
/// made when the board confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardsInfo {
	/// A board's service expiry lies this long after the median time of the
	/// block that confirms it: 28 days, a batch's lifetime.
	pub lifetime_seconds: u32,
	/// Its exit deadline lies this long before the expiry, three days: up to
	/// it the operator co-signs spends of a coin resting on the board and
	/// takes it into a refresh; after it, the coin's owner takes it on the
	/// chain.
	pub exit_deadline_seconds: u32,
	/// A refresh takes the coin until this long before the expiry: the exit
	/// deadline, three days.
	pub refresh_until_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetInfo {
	pub asset: String,
	/// The smallest leaf taken now, in the asset's atoms; absent while it is
	/// a value the operator has no rate to convert yet.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub min_leaf: Option<String>,
	/// The smallest leaf as the operator sets it when it sets it as a value,
	/// in atoms of the reference unit: `min_leaf` is that at `rate`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub min_leaf_value: Option<String>,
	/// The operator's rate for the asset, when it names a source for one.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub rate: Option<RateInfo>,
	/// What the operator charges in the asset, in its atoms now; absent while
	/// a part set as a value has no rate to convert it at.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub fees: Option<AssetFeesInfo>,
	/// The asset's Lightning leg; absent when the operator runs no Lightning
	/// node in it.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub lightning: Option<LightningLegInfo>,
	/// Present when the operator serves the asset issuer-operated: every
	/// batch of it is funded by a reissue in its round, through the asset's
	/// mint limiter, and its sweep can only burn. A wallet refuses a batch
	/// of the asset whose sweep is not burn-only, and one of another asset
	/// whose sweep is.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub issuer: Option<IssuerInfo>,
	/// Present when the asset is supervised on the chain (its issuer can
	/// freeze holdings by consensus rule) and the operator serves it under
	/// the supervised profile: every leaf of it is a landing leaf
	/// (`landing-2`, or `landing-1` where `templates.list` names it),
	/// landing in its owner's own key with the allowance here; the operator co-signs
	/// nothing that spends a coin whose holder is frozen.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub supervised: Option<SupervisedInfo>,
	/// Present when the operator makes `channel-1` leaves of the asset: the
	/// most it puts on its own side of one, in the asset's atoms now, and the
	/// credit window every one carries.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub channels: Option<ChannelsInfo>,
	/// What a round can pay of the asset now, in its atoms: what the
	/// operator's wallet can spend of it, or what the mint limiter of an
	/// issuer-operated asset allows. A participation whose round would pay
	/// more waits until it can. Read every few seconds, and absent when the
	/// operator could not read it.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub fundable: Option<String>,
	/// What the operator owes in the asset for coins its final sweeps took
	/// from their holders, not repaid yet ([`crate::owed`]); absent when
	/// nothing is owed. `fundable` leaves it out.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub owed: Option<OwedInfo>,
	/// The most of the asset the operator fronts for refreshes whose old
	/// coins have not come back yet, and what it fronts now (`in_flight`):
	/// a refresh beyond the cap waits for a later round. Absent when the
	/// operator sets no cap.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub in_flight_cap: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub in_flight: Option<String>,
	/// How far past the cap refreshes of payments arriving may run, in
	/// atoms (the operator's `arriving_lane`); absent for no lane.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub arriving_lane: Option<String>,
}

/// What the operator owes in an asset for swept coins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwedInfo {
	/// The sum owed, in the asset's atoms, after the late-refresh fee.
	pub total: String,
	/// How many coins that is.
	pub coins: u64,
}

/// What the operator does with a coin its sweep takes from its holder
/// ([`crate::owed`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SweptInfo {
	/// `repaid`: a live coin a final sweep took is owed to its holder and
	/// repaid as a new leaf in the asset's next round, once the holder's
	/// wallet claims it; it is never kept.
	pub policy: String,
	/// The fee taken from it: `refresh`, the asset's refresh fee at its full
	/// charge (its `refresh_ppm` of the coin's value and its `refresh_base`).
	pub late_fee: String,
}

/// What the operator makes of `channel-1` leaves in an asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelsInfo {
	/// The most the operator puts on its own side of a channel leaf, in the
	/// asset's atoms.
	pub capacity: String,
	/// The credit window every channel leaf carries, in 512-second units.
	pub window_units: u16,
	/// The most the operator holds on its own side of all its channel leaves
	/// of the asset together, in its atoms; absent for no total. A channel
	/// past it opens only once others close.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub total: Option<String>,
}

/// What the operator serves of a supervised asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisedInfo {
	/// The fee allowance every landing leaf of the asset carries, in its
	/// atoms: the most of a leaf's value its landing may leave out of the
	/// output it pays its owner.
	pub landing_allowance: String,
}

/// An issuer-operated asset's mint limiter (sequentia-contracts
/// `templates/mint_limiter`), as its instance names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerInfo {
	/// The limiter's template hash.
	pub limiter: String,
	/// The asset's explicit reissuance token, which the limiter holds.
	pub token: String,
	/// The key that signs mints and the key that brakes them.
	pub operator_key: String,
	pub cold_key: String,
	/// The most minted in a window, in the asset's atoms, and the window in
	/// blocks.
	pub allowance: String,
	pub window_blocks: u16,
	pub recovery_delay_units: u16,
}

/// `POST /v1/issuer_supply`: what the operator mints and burns of an
/// issuer-operated asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerSupplyRequest {
	pub asset: String,
}

/// What the operator minted and burned of an issuer-operated asset, each
/// transaction named so a reader checks it against the chain, and what is
/// live in its batches now. Only transactions of the active chain count;
/// `state` says which are final.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerSupply {
	pub asset: String,
	/// The limiter's coin now, its state, and why it mints nothing now when
	/// it does not.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub limiter_coin: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub limiter_minted: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub limiter_elapsed: Option<u16>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub limiter_armed: Option<bool>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub limiter_unavailable: Option<String>,
	/// Every round's mint in the chain.
	pub mints: Vec<SupplyEntry>,
	/// Every burn of the operator's in the chain: a sweep, a claim, a
	/// reclaim, a refund, a margin.
	pub burns: Vec<SupplyEntry>,
	/// The sums of `mints` and `burns`, and of their final ones.
	pub minted: String,
	pub minted_final: String,
	pub burned: String,
	pub burned_final: String,
	/// The value under burn-only sweeps now: every unspent output of a
	/// burn-only batch of the asset (its batch output, a node or an entry on
	/// the chain) whose round is in the chain.
	pub in_batches: String,
	/// Each output `in_batches` counts, so a reader checks each against the
	/// chain and against its batch's published tree (`tree`).
	#[serde(default)]
	pub in_batches_outputs: Vec<BatchOutputEntry>,
	/// Of `in_batches`, the units of coins their owners gave up in batches
	/// without a sweep that the operator has not collected yet: each such
	/// coin's new units are live beside them until its forfeit's claim, or
	/// its node's reclaim, burns them. The operator collects them at the
	/// batch's service horizon at the latest.
	#[serde(default)]
	pub forfeited_uncollected: String,
	/// Each coin `forfeited_uncollected` counts.
	#[serde(default)]
	pub forfeited_uncollected_coins: Vec<ForfeitedCoin>,
}

/// A coin given up and not yet collected ([`IssuerSupply::forfeited_uncollected`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForfeitedCoin {
	pub leaf_id: String,
	pub value: String,
	pub round_txid: String,
}

/// An unspent output under a burn-only sweep: where it is, what it holds,
/// and where it sits in its batch's published tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchOutputEntry {
	/// `txid:vout`.
	pub outpoint: String,
	pub value: String,
	/// The batch's round and its output there, as `tree` takes them.
	pub round_txid: String,
	pub batch_vout: u32,
	/// `batch` (the round's batch output, the top level's one node), `node`
	/// (a node below it, on the chain once unrolled) or `entry` (a leaf's
	/// entry, below a lowest node).
	pub kind: String,
	/// A node's level in the published tree's `nodes`, the lowest nodes 0,
	/// and its index in that level; for an entry, -1 and its leaf's index.
	/// Absent for the batch output.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub level: Option<i16>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub index: Option<u32>,
}

/// A transaction that minted or burned an issuer-operated asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplyEntry {
	pub txid: String,
	/// `round`, or the watcher's kind of transaction (`sweep`, `claim`,
	/// `reclaim`, …).
	pub kind: String,
	pub amount: String,
	/// `final`, `settled` or `unsettled`.
	pub state: String,
}

/// What the operator charges in one asset: a refresh, falling to nothing in
/// the free window (`fees.free_window_seconds`, `fees.full_after_seconds`),
/// `refresh_ppm` of each coin given up plus `refresh_base` atoms a coin at
/// most; an offboard, `offboard_ppm` of what it pays out plus
/// `offboard_base` atoms and its output's margin. A fixed part the operator
/// sets as a value in the reference unit is shown as such beside it
/// (`refresh_base_value`, `offboard_base_value`), taken in atoms at the
/// asset's `rate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetFeesInfo {
	pub refresh_ppm: u64,
	pub refresh_base: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub refresh_base_value: Option<String>,
	pub offboard_ppm: u64,
	pub offboard_base: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub offboard_base_value: Option<String>,
	/// A payment over Lightning, either way: `lightning_ppm` of what it moves,
	/// rounded up, plus `lightning_base` atoms.
	pub lightning_ppm: u64,
	pub lightning_base: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub lightning_base_value: Option<String>,
}

/// The operator's rate for an asset ([`crate::rates`]): what 10^8 atoms of
/// the asset are worth in atoms of the reference unit, where it comes from,
/// and how old it is. While it is `stale` the server takes no new work in
/// the asset (`rate_stale`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateInfo {
	/// `node`, `file` or `command`.
	pub source: String,
	/// The last rate read; absent before the first.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub rate: Option<String>,
	/// When its price was taken, in unix seconds, and how long ago.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub time: Option<u64>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub age_seconds: Option<u64>,
	/// How long a rate is good for.
	pub max_age_seconds: u64,
	pub stale: bool,
	/// Why the last read of the source failed, when it did.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub failed: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bounds {
	pub min: u32,
	pub max: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalityInfo {
	/// `required` on a chain with a committee.
	pub certification: String,
	/// The Bitcoin blocks that bury a final block's anchor.
	pub anchor_depth: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplatesInfo {
	pub version: u32,
	pub list: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeesInfo {
	/// What the operator charges for an out-of-round transfer, in the asset
	/// moved.
	pub transfer: String,
	/// The refresh fee an asset takes where it sets none of its own (each
	/// asset's own is `assets[].fees`), in parts per million of a coin's value, for a coin
	/// whose expiry is `full_after_seconds` or more beyond the free window; it
	/// falls in proportion to the time left beyond the window, to nothing
	/// within it. A coin resting on a board counts from the board's service
	/// expiry when that comes first.
	pub refresh_ppm: u64,
	/// A refresh is free for a coin whose first expiry is at most this far
	/// ahead, five days: the window is the two days before the exit deadline.
	pub free_window_seconds: u32,
	pub full_after_seconds: u32,
	/// The offboard fee, in parts per million of what it pays out, on top of
	/// the margin the round's output holds for its unlock.
	pub offboard_ppm: u64,
	/// What a payment over Lightning costs, either way, where an asset sets
	/// none of its own (`assets[].fees.lightning_ppm`).
	pub lightning_ppm: u64,
	/// The least margin a transfer's checkpoint and reassignment leave for
	/// their fee, as a multiple of the node's floor in an asset it accepts
	/// for fees (one atom in one it does not), and the most, as a multiple of
	/// that least.
	pub margin_multiple: u64,
	pub max_margin_multiple: u64,
	/// The operator's node's relay floor in each asset served, now: what the
	/// operator prices every margin it bounds from. Absent when the node did
	/// not answer.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub floors: Option<Vec<FloorInfo>>,
}

/// The relay floor of the operator's node in one asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FloorInfo {
	pub asset: String,
	/// In the asset's own atoms per 1,000 vbytes; `null` when the node does
	/// not accept the asset for fees now (a margin is then one atom).
	pub floor_per_kvb: Option<String>,
}

/// `POST /v1/operator_nonce`: a fresh operator nonce for one leaf the
/// operator creates, a board's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NonceResponse {
	pub operator_nonce: String,
}

/// `POST /v1/challenge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeResponse {
	pub challenge: String,
	pub expires_in_seconds: u64,
}

/// Proof of a key, for the calls that need one: the key, a challenge the
/// server issued, and the key's signature over [`crate::auth::auth_digest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
	pub key: String,
	pub challenge: String,
	pub signature: String,
}

/// An empty request body, `{}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

/// `POST /v1/register_board`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterBoard {
	/// The board record, binary form.
	pub record: String,
	/// The board transaction.
	pub tx: String,
	/// The key the board is re-served to besides its own: its owner's
	/// mailbox key, which a wallet restored from its mnemonic derives
	/// (`leaf_data`), with the board's owner key's signature over the
	/// binding (`auth::mailbox_binding_digest`). Both or neither.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub mailbox: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub mailbox_proof: Option<String>,
}

/// `POST /v1/board_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardStatusRequest {
	pub leaf_id: String,
}

/// A board's state: `pending`, `credited` or `lost`, its transaction's
/// finality: `not_in_chain`, `unsettled`, `settled` or `final`, and, once its
/// transaction is in a block, its dates (median times): the exit deadline and
/// the service expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoardStatus {
	pub leaf_id: String,
	pub txid: String,
	pub vout: u32,
	pub state: String,
	pub finality: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub exit_deadline: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub expiry: Option<u32>,
}

/// `POST /v1/batch_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchStatusRequest {
	pub leaf_id: String,
}

/// Where a round leaf lies: the round whose batch output it is in (`rounds`
/// holds one entry; a list, so an answer can grow without a new call), with
/// that output and the round's state (`built`, `broadcast`, `final`,
/// `lost`). A wallet reads the round by its txid: once the batch
/// output is spent (the watcher unrolled the batch to reclaim nodes its
/// holders released) the node's set of unspent outputs no longer finds it.
/// Hints only: a wallet takes a round only if it pays the output the leaf's
/// record names and is in the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchStatus {
	pub leaf_id: String,
	pub rounds: Vec<BatchRound>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchRound {
	pub round_txid: String,
	pub vout: u32,
	pub state: String,
}

/// `POST /v1/cosign_transfer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CosignTransfer {
	pub inputs: Vec<TransferInput>,
	pub outputs: Vec<TransferOutput>,
	/// Each input's coin, where it is of a plain leaf, moves into a
	/// checkpoint with its owner's exit ([`Info::checkpoint_exit`]); the
	/// owners' signatures are over that checkpoint. Absent or false: none
	/// does.
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	pub checkpoint_exit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferInput {
	pub leaf_id: String,
	pub checkpoint_value: String,
	/// The owner's signatures over the checkpoint and the reassignment.
	pub checkpoint_sig: String,
	pub reassignment_sig: String,
	/// For a coin resting on a lowest node with RECLAIM-D: the owner's
	/// delegation of its release to the owner keys of every output, in
	/// output order, `SHA256("Arca/delegate" ‖ genesis_hash ‖ K_1 ‖ … ‖ K_m)`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub delegation_sig: Option<String>,
	/// For a coin that is an `htlc-2` lock, the ending it is given up by
	/// ([`crate::locks`]): `{"path": "claim", "preimage": hex}` or
	/// `{"path": "refund"}`. Its signatures are then that path's holder's.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub lock: Option<LockSpendJson>,
}

/// How an `htlc-2` lock is ended: its claim, with the preimage, or its refund.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockSpendJson {
	/// `claim` or `refund`.
	pub path: String,
	/// The claim's preimage; absent for a refund.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub preimage: Option<String>,
}

/// An `htlc-2` leaf's terms beside its owner's (the payee's) key, nonces
/// and exit delay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockTermsJson {
	pub payment_hash: String,
	/// `T`, the median time from which the refund opens.
	pub timeout: u32,
	/// The payer's key for this lock, x-only.
	pub refunder: String,
	pub refund_delay_units: u16,
	/// The mailbox the lock's record goes to for the payer, beside the
	/// payee's: the one its wallet and its restore read. The payer's key
	/// for the lock when absent. Not part of the leaf.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub payer_mailbox: Option<String>,
	/// For an `htlc-4` lock of a supervised asset: the payer's (refunder's)
	/// 20-byte P2WPKH landing program (hex). Absent for `htlc-2`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub payer_landing: Option<String>,
}

/// `POST /v1/lock_status`: the locks under a payment hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockStatusRequest {
	pub payment_hash: String,
}

/// `POST /v1/lock_preimage`: the preimage of a lock's hash, from anyone who
/// has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockPreimage {
	pub payment_hash: String,
	pub preimage: String,
}

/// The answer to `lock_status` and `lock_preimage`: every lock the operator
/// keeps under the hash, and the preimage once it knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockStatus {
	pub payment_hash: String,
	pub locks: Vec<LockInfo>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub preimage: Option<String>,
}

/// One lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockInfo {
	pub leaf_id: String,
	pub payee: String,
	pub payer: String,
	pub timeout: u32,
	/// `open`, `claimed` or `refunded`.
	pub state: String,
}

/// How the operator bounds `htlc-2` locks ([`crate::locks`]); zeros from a
/// server that predates them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocksInfo {
	/// The furthest a lock's timeout may lie, in seconds from now.
	pub max_seconds: u32,
	/// How long before its timeout a lock's claim is no longer co-signed.
	pub claim_margin_seconds: u32,
	/// What the operator allows for unrolling a lock's lineage on the chain:
	/// a lock's timeout lies at least its payee's delay and this out, and
	/// its timeout, its payer's delay and this fit before the batches' expiry.
	pub unroll_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferOutput {
	pub asset: String,
	pub value: String,
	/// The new leaf's owner key and nonce, as its receiver published them.
	pub owner: String,
	pub owner_nonce: String,
	/// The second nonce of the new leaf's salt: the sender draws it, fresh
	/// and at random, for every leaf it creates.
	pub creator_nonce: String,
	pub exit_delay_units: u16,
	/// The mailbox the new coin goes to; the owner key when absent.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub mailbox: Option<String>,
	/// When the receive request this output pays lapses, as the request
	/// carries it (`until`, a median time): its receiver waits for a payment
	/// to it until then. The server records no transfer once the chain's
	/// median time has reached it (`request_lapsed`); a transfer it recorded
	/// before completes. Absent for the sender's own change, and from a
	/// sender that does not name it.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub until: Option<u32>,
	/// The terms of an `htlc-1` leaf: only in a payment over Lightning
	/// (`lightning_send`).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub htlc: Option<HtlcTermsJson>,
	/// The landing of a landing leaf, for a leaf of a supervised asset,
	/// in the leaf record's JSON form (`{"program", "allowance"}`): the
	/// program of the receiver's landing key, as its receive request names
	/// it, and the operator's published allowance.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub landing: Option<serde_json::Value>,
	/// The new leaf's template, `vtxo-2` for a leaf whose collaborative path
	/// is `arca/collab-2` (its receive request asks for it); absent or
	/// `vtxo-1` for the tapscript path; `landing-2` for a landing leaf that
	/// lands at its own index (its receive request asks for it).
	/// `htlc-1`, `htlc-2` and `landing-1` are named by their terms.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub template: Option<String>,
	/// The terms of an `htlc-2` leaf, a lock between two holders whose
	/// payee is the owner ([`crate::locks`]).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub lock: Option<LockTermsJson>,
	/// Reserved: an output naming it is refused as malformed with
	/// [`arca_covenant::ENCLAVE_RETIRED`].
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub enclave: Option<serde_json::Value>,
}

/// An `htlc-1` leaf's terms beside its owner's key, nonces and exit delay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HtlcTermsJson {
	/// `send`: the operator claims with the preimage, the owner refunds.
	pub direction: String,
	pub payment_hash: String,
	/// The median time from which the refund opens.
	pub timeout: u32,
	pub operator_delay_units: u16,
}

impl HtlcTermsJson {
	pub fn of(t: &arca_covenant::HtlcTerms) -> HtlcTermsJson {
		HtlcTermsJson {
			direction: t.direction.name().into(),
			payment_hash: crate::signer::hex(&t.payment_hash),
			timeout: t.timeout.to_consensus_u32(),
			operator_delay_units: t.operator_delay.units(),
		}
	}
}

/// `POST /v1/lightning_send`: pay `invoice` with the transfer, whose outputs
/// make one `htlc-1` leaf of the payment and the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningSend {
	pub invoice: String,
	pub inputs: Vec<TransferInput>,
	pub outputs: Vec<TransferOutput>,
}

/// The answer to `lightning_send`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningSent {
	pub cosigned: Cosigned,
	pub payment: LightningPayment,
}

/// A payment out of the tree, as `lightning_send` and `lightning_send_status`
/// answer it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningPayment {
	pub payment_hash: String,
	pub asset: String,
	/// What the invoice asks, and the operator's fee, in the asset's atoms.
	pub amount: String,
	pub fee: String,
	/// The `htlc-1` coin the payment gave up.
	pub htlc_leaf_id: String,
	/// `paying`, `paid` (with the preimage) or `failed` (with the reason):
	/// once failed, the operator co-signs the coin back to its owner.
	pub state: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub preimage: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub reason: Option<String>,
}

/// `POST /v1/lightning_receive`: an invoice paid into the tree, under the
/// wallet's own payment hash, into an `htlc-1` leaf of `owner` in a round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningReceive {
	pub asset: String,
	/// What the invoice asks, in the asset's atoms; the leaf holds it less
	/// the operator's fee.
	pub amount: String,
	pub payment_hash: String,
	/// The key the leaf is asked under, its nonce, and its exit delay.
	pub owner: String,
	pub owner_nonce: String,
	pub exit_delay_units: u16,
	#[serde(default)]
	pub description: Option<String>,
	/// The owner key's BIP340 signature over the request:
	/// `SHA256(T ‖ T ‖ genesis_hash ‖ S ‖ asset ‖ amount ‖ payment_hash ‖
	/// owner ‖ owner_nonce ‖ exit_delay_units)`, `T =
	/// SHA256("Arca/lightning-receive")`.
	pub owner_sig: String,
	/// The mailbox key the leaf is bound to when it is made, and the owner
	/// key's signature over the binding (as a refresh's wanted leaves name
	/// it), both or neither: a restore from the mnemonic is then served the
	/// leaf before it is claimed.
	#[serde(default)]
	pub mailbox: Option<String>,
	#[serde(default)]
	pub mailbox_proof: Option<String>,
	/// For a supervised asset (`htlc-3`): the receiver's 20-byte P2WPKH
	/// landing program (hex), covered by `owner_sig`. Absent for `htlc-1`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub landing: Option<String>,
	/// The leaf record formats the receiver's wallet reads
	/// ([`arca_covenant::RECORD_FORMATS`]). Empty from older builds.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub record_formats: Vec<String>,
}

/// A payment into the tree, as `lightning_receive` and its status answer
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningReceived {
	pub payment_hash: String,
	pub asset: String,
	pub amount: String,
	pub fee: String,
	/// What the leaf holds: the amount less the fee.
	pub value: String,
	pub invoice: String,
	/// When the invoice expires (Unix time).
	pub expires_at: u64,
	/// `open`, `accepted` (held, the leaf wanted by `participation_id`),
	/// `claimed` (the preimage handed over) or `cancelled` (failed back).
	pub state: String,
	/// Whether the node has settled the payment.
	pub settled: bool,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub participation_id: Option<String>,
	/// The leaf's timeout, a median time.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub timeout: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub reason: Option<String>,
	/// The exit delay of the leaf asked for, in 512-second units.
	#[serde(default)]
	pub exit_delay_units: u16,
	/// What holds the payment once it is held: `node`, a Lightning payment
	/// held at the operator's node, or `send`, a payment out of the tree at
	/// this operator that pays the invoice, settled inside the operator.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub held_by: Option<String>,
	/// For a supervised `htlc-3` receive, on owner-authenticated responses:
	/// `{"program", "allowance"}` as negotiated when the invoice was recorded.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub landing: Option<serde_json::Value>,
	/// For a supervised `htlc-3` receive: the operator landing allowance (in
	/// atoms) persisted when the invoice was recorded.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub landing_allowance: Option<String>,
	/// For a payment held by a send: that send leaf's timeout, a median time.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub send_timeout: Option<u32>,
	/// The preimage, once the payment is claimed.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub preimage: Option<String>,
}

/// `POST /v1/lightning_preimage`: the preimage of a held payment into the tree,
/// from anyone who has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightningPreimage {
	pub payment_hash: String,
	pub preimage: String,
}

/// `POST /v1/lightning_receive_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningReceiveStatus {
	pub payment_hash: String,
}

/// `POST /v1/lightning_receive_claim`: the payment's preimage, and the
/// transfer of its leaf to a leaf of the owner's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningReceiveClaim {
	pub payment_hash: String,
	pub preimage: String,
	pub inputs: Vec<TransferInput>,
	pub outputs: Vec<TransferOutput>,
}

/// The answer to `lightning_receive_claim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningClaimed {
	pub cosigned: Cosigned,
	pub receive: LightningReceived,
}

/// What the sender of a paid payment out of the tree signs, answered by
/// `POST /v1/lightning_send_release_terms` (asked with a
/// [`LightningSendStatus`]): a release of each lowest node with RECLAIM-D
/// its `htlc-1` coin rests on (`nodes`, children hashes), each naming the
/// connector asset of `round`, the latest final round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningSendReleaseTerms {
	pub payment_hash: String,
	pub htlc_leaf_id: String,
	pub nodes: Vec<String>,
	/// The round to name, with its transaction; absent before any round is
	/// final.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub round: Option<RoundRef>,
	/// The nodes whose release is recorded, naming a round that is final.
	pub released: Vec<String>,
}

/// `POST /v1/lightning_send_release`: the paid payment's sender's releases,
/// each signed with the `htlc-1` coin's key over
/// `SHA256("Arca/release" ‖ genesis_hash ‖ H ‖ M)`, `M` the connector asset
/// of round `round_txid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningSendRelease {
	pub payment_hash: String,
	pub round_txid: String,
	pub releases: Vec<NodeRelease>,
}

/// One node's release: its children hash `H` and the signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRelease {
	pub node: String,
	pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningSendReleased {
	pub payment_hash: String,
	/// The nodes whose release is recorded.
	pub released: Vec<String>,
}

/// `POST /v1/lightning_send_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightningSendStatus {
	pub payment_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cosigned {
	pub transfer_id: String,
	/// The operator's signatures for each input.
	pub signatures: Vec<OperatorSignatures>,
	/// Each new coin, with its record as its receiver gets it.
	pub outputs: Vec<Coin>,
	/// The entry of the signer's record the transfer's last signature was
	/// recorded as, signed: what the coins it makes rest on.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signer_record: Option<RecordHead>,
}

/// `POST /v1/order_publish`: a maker publishes the resting order a round
/// made it, so that takers fill it while the maker is away.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderPublish {
	/// The record of the coin a round made of the order, binary form, as
	/// the maker holds it: with its entry's preimage and the maker's unroll
	/// authorisations.
	pub record: String,
	/// The nonces of the order's four credit keys, the first credit's first.
	pub credit_nonces: Vec<String>,
	/// The mailbox the order's credits and remainders go to.
	pub mailbox: String,
	/// The order's leaf key's signature over the publication.
	pub signature: String,
	/// The coin record formats the maker's wallet reads
	/// (`arca_covenant::RECORD_FORMATS`); absent from an older build.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub record_formats: Vec<String>,
}

/// `POST /v1/order_fill_delegation_terms`: a signed fill, by its transfer
/// id or by the order coin it spent (one fill spends an order coin), one of
/// the two.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FillRef {
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub transfer_id: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub order_coin: Option<String>,
}

/// What the maker of a filled order signs its order coin's delegation into
/// the fill over: the fill's order coin and the taker's leaves, in output
/// order after the maker's credit (and the order resting again, for a
/// partial fill). The maker checks them against the fill's outputs in a
/// coin of the fill it holds (`Delegation::for_filled_order`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FillDelegationTerms {
	pub transfer_id: String,
	pub order_coin: String,
	pub takers: Vec<FillTakerLeaf>,
	/// Whether the order coin's delegation into this fill is recorded.
	pub delegated: bool,
}

/// A taker's leaf of a fill, as its taker named it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FillTakerLeaf {
	pub owner: String,
	pub owner_nonce: String,
	pub creator_nonce: String,
	pub exit_delay_units: u16,
}

/// `POST /v1/order_fill_delegation`: the order coin's key's signature over
/// `SHA256("Arca/delegate" ‖ genesis_hash ‖ K_1 ‖ … ‖ K_m)`, the owner keys
/// of the fill's outputs in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FillDelegation {
	/// The fill, by its transfer id or by the order coin it spent.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub transfer_id: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub order_coin: Option<String>,
	pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FillDelegated {
	pub transfer_id: String,
	/// Whether the delegation is kept: only for an order coin resting on a
	/// lowest node with RECLAIM-D.
	pub kept: bool,
}

/// `POST /v1/order_fill`: a taker fills a resting order in the tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderFill {
	/// The order: the leaf id of the coin a round made of it.
	pub order: String,
	/// The coin it rests at, as `order_state` showed it.
	pub coin: String,
	/// What the taker takes of the order's asset, in atoms.
	pub filled: String,
	/// The taker's coins, in the asset the order is paid in, each with its
	/// owner's signatures over its checkpoint and over the fill's outputs.
	pub inputs: Vec<TransferInput>,
	/// The taker's leaves: of what it fills, then its change.
	pub outputs: Vec<TransferOutput>,
	/// Each taker coin of a plain leaf moves into a checkpoint with its
	/// owner's exit ([`Info::checkpoint_exit`]); absent or false: none does.
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	pub checkpoint_exit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderFilled {
	pub transfer_id: String,
	/// The operator's signature over the fill.
	pub fill_signature: String,
	/// The operator's signatures for each of the taker's coins.
	pub signatures: Vec<OperatorSignatures>,
	/// Each coin the fill makes, in output order: the maker's credit, the
	/// order resting again after a partial fill, then the taker's leaves.
	pub outputs: Vec<Coin>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signer_record: Option<RecordHead>,
}

/// `POST /v1/order_state`: how resting orders stand, by their ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderStateRequest {
	pub orders: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderStates {
	/// Each order asked for that is published here; one that is not is left
	/// out.
	pub orders: Vec<OrderState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderState {
	pub order: String,
	/// `resting` (a taker can fill it), `exhausted` (it rests, and fills no
	/// more: its credit keys are used, until its maker refreshes it),
	/// `refreshing` (a round gives it a fresh coin of the same order, at its
	/// maker's request: it takes no fill until it rests at that coin, under
	/// the same id), `lost` (the round of its refresh left the chain for
	/// good: the operator co-signs nothing of it, and `exit_coin` names the
	/// coin whose exit brings its value home whole), `filling` (a fill of the coin it
	/// rests at is recorded and not yet signed: it takes no other fill, and
	/// the fill is either signed or dropped), `filled` (filled whole, the fill
	/// signed), `cancelled` (its maker gave its coin up otherwise), `landed`
	/// (the coin it rests at is on the chain, brought there by its maker or
	/// by the operator at its exit deadline, and moves whole into SeqDEX's
	/// order for the same terms: it takes no fill in the tree), `pending`, or
	/// `unknown`.
	pub state: String,
	/// The coin it rests at now, and what of the asset it sells it holds.
	pub coin: String,
	pub asset: String,
	pub value: String,
	/// What a taker builds a fill from: the coin's leaf key, salt, exit delay
	/// and order terms (the leaf record's `order`, its credit keys the next
	/// first).
	pub owner: String,
	pub salt: String,
	pub exit_delay_units: u16,
	pub terms: serde_json::Value,
	pub fills_left: u8,
	/// How many reassignments the coin it rests at is from a round or a
	/// board.
	#[serde(default)]
	pub hops: u16,
	/// Whether the operator co-signs only a fill of the whole of what rests:
	/// a part fill would leave the rest at its depth limit, where the order
	/// could no longer be cancelled. Its maker's refresh lifts it.
	#[serde(default)]
	pub whole_only: bool,
	/// For a `lost` order: the coin whose exit brings its value home whole.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub exit_coin: Option<String>,
	/// The earliest first expiry of the batches the coin rests on.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub expiry: Option<u32>,
	/// The coin's record, binary form, while it rests: a taker checks the
	/// coin is in the tree before it signs a fill of it.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub record: Option<String>,
	pub fills: Vec<OrderFillState>,
	/// The coin record formats the order's maker reads, as it named them:
	/// a taker asks for checkpoints with their owners' exit, and gives a
	/// coin whose record is of the newer format, only where they include
	/// `coin-2`. Empty for an order an older build published.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub maker_reads: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderFillState {
	pub transfer_id: String,
	/// The order coin it spent.
	pub coin: String,
	pub filled: String,
	pub credited: String,
	pub partial: bool,
	pub signed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorSignatures {
	pub checkpoint: String,
	pub reassignment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coin {
	pub leaf_id: String,
	/// The coin record, binary form.
	pub record: String,
}

/// `POST /v1/mailbox_read`: messages after `after` (a cursor, decimal), up
/// to `limit`: coins, and with `notices` the notices of coins pending and
/// withdrawn too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxRead {
	pub auth: Auth,
	pub after: String,
	pub limit: u32,
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	pub notices: bool,
}

/// `POST /v1/mailbox_reads`: the mailboxes of several keys at once, each
/// after a cursor of its own, up to `limit` messages each, under one
/// challenge. Each key's proof is the one a `mailbox_read` of that key would
/// carry (the call `mailbox_read`, its cursor and `limit` the request), so a
/// batch authorises exactly the reads it is made of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxReads {
	pub challenge: String,
	pub limit: u32,
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	pub notices: bool,
	pub reads: Vec<MailboxReadOf>,
}

/// One key of a [`MailboxReads`]: the key, the cursor it reads after
/// (decimal) and its proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxReadOf {
	pub key: String,
	pub after: String,
	pub signature: String,
}

/// The answer to a [`MailboxReads`]: the keys it read, in the order asked,
/// each with its messages as a `mailbox_read` of it answers them. The keys
/// it answers run from the first to where the answer's bound ran out; a key
/// left out was not read, and is asked for again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mailboxes {
	pub mailboxes: Vec<MailboxOf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxOf {
	pub key: String,
	pub messages: Vec<MailboxMessage>,
}

/// A notice in a mailbox (D61): a transfer the server recorded and has not
/// signed yet will make the coin `leaf_id` of the mailbox's (`pending`:
/// its asset, value, owner key and nonce, and `until`, the median time from
/// which it can no longer complete, its earliest batch's expiry, absent for
/// coins resting on boards alone), or that transfer was dropped and the coin
/// will never come (`withdrawn`, with the reason).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxNotice {
	pub transfer_id: String,
	pub leaf_id: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub asset: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub value: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub owner: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub owner_nonce: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub until: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mailbox {
	pub messages: Vec<MailboxMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxMessage {
	pub cursor: String,
	pub kind: String,
	pub leaf_id: String,
	pub record: String,
	/// For a coin a transfer made, the entry of the signer's record that
	/// transfer's last signature was recorded as, signed.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signer_record: Option<RecordHead>,
	/// For a notice (`kind` `pending` or `withdrawn`), what it says; its
	/// `record` is then empty.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub notice: Option<MailboxNotice>,
}

/// `POST /v1/leaf_data`: the leaves served to the authenticated key, after
/// cursor `after` (decimal), up to `limit`: those it owns, those whose owner
/// key bound them to it, and the transfer outputs posted to it as a mailbox.
/// The proof binds the cursor and the page size as a `mailbox_read`'s does;
/// a request without them reads the first page, its proof over nothing.
///
/// With `since` in place of `after`, a read past a settled cursor (`"0"`,
/// or the `next` such a read answered). From `"0"` (or a cursor of another
/// epoch) it reads every leaf from the base tables in `seq` order, as the
/// `after` read does, its cursor `"<epoch>:W<xid>:<seq>"` while it reads on,
/// and ends on a settled cursor. Past a settled cursor: the leaves in the order they came
/// to be served to the key (the later of the transaction that made the leaf
/// and the one that bound its owner key to the key), only those of
/// transactions older than every one still running, so no leaf can still
/// appear behind the cursor (`leaf.made_xid`, `leaf_mailbox.bound_xid`). It also answers, for each coin of `held` served to the
/// key, its state, with the whole entry of each given up for good (in a
/// transfer the operator co-signed, or a participation it released); and
/// the whole entry of each leaf of `leaf_ids` served to the key. Its proof
/// binds all of it (`auth::leaf_since_request`). `info.leaf_data` says how
/// many of each a server reads; a server without it publishes zeros.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafDataRequest {
	pub auth: Auth,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub after: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub limit: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub since: Option<String>,
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub held: Vec<String>,
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub leaf_ids: Vec<String>,
}

/// A coin a `leaf_data` read past a settled cursor was asked about as held:
/// its state at the server, and whether it was given up for good, whose
/// whole entry the read then serves in `asked`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldLeaf {
	pub leaf_id: String,
	pub state: String,
	pub given: bool,
}

/// How many of each `leaf_data` reads past a settled cursor (`since`) take:
/// the leaves of a page, the held coins and the leaves asked for by id, and
/// the cursors' epoch. All zero for a server that reads no such cursor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafDataInfo {
	pub page: u32,
	pub held: u32,
	pub leaf_ids: u32,
	/// The epoch of the settled cursors (hex), which every cursor names: one
	/// of another epoch reads from the first leaf. After loading a dump the
	/// operator starts a new epoch with `arcad <config.toml> redraw-cursor-epoch`.
	#[serde(default)]
	pub epoch: String,
	/// Age since the start of the cluster write transaction holding back
	/// settled cursors at the last sample. Absent when none holds them back or it is unseen.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub cursor_lag_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafData {
	pub leaves: Vec<LeafEntry>,
	/// The cursor of the last leaf served, to ask for the next page after;
	/// absent when this page holds nothing.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub next: Option<String>,
	/// Committed leaves past the settled cursor that have yet to settle.
	/// Absent on reads from the first leaf and reads with `after`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub pending: Option<u64>,
	/// On the first page, and on every read past a settled cursor: every
	/// payment into the tree asked under a key bound to the authenticated
	/// key and not yet claimed or failed back (`open` or `accepted`), with
	/// the operator's participation for its leaf once held, so a wallet
	/// restored from its mnemonic takes the leaf up (D70).
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub receives: Vec<ServedReceive>,
	/// To a read past a settled cursor: each coin of `held` the server
	/// serves to the key.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub held: Vec<HeldLeaf>,
	/// To a read past a settled cursor: the whole entry of each leaf of
	/// `leaf_ids`, and of each coin of `held` given up for good, that the
	/// server serves to the key.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub asked: Vec<LeafEntry>,
}

/// A payment into the tree as `leaf_data` serves it to the mailbox key its
/// leaf's key is bound to: what was asked, the invoice, and how it stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedReceive {
	pub payment_hash: String,
	pub asset: String,
	pub amount: String,
	pub fee: String,
	pub invoice: String,
	pub owner: String,
	pub owner_nonce: String,
	pub exit_delay_units: u16,
	/// `open` or `accepted`.
	pub state: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub participation_id: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub timeout: Option<u32>,
	/// For a supervised `htlc-3` receive: `{"program", "allowance"}` as
	/// negotiated when the invoice was recorded.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub landing: Option<serde_json::Value>,
}

/// A leaf as the server re-serves it: its record, what it rests on, and
/// every way it was given up, each with the owner's own signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafEntry {
	pub leaf_id: String,
	/// `board`, `batch` or `transfer`.
	pub kind: String,
	/// `pending`, `live`, `spent`, `lost` or `expired`.
	pub state: String,
	pub asset: String,
	pub value: String,
	/// The coin record, binary form; empty while a transfer's output waits
	/// for its signatures, and for a round's leaf until its participation's
	/// preimage went out.
	pub record: String,
	/// Where the leaf lies in the order the server learned of leaves: the
	/// cursor of a next page.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub cursor: Option<String>,
	/// Its owner key, and the owner nonce it was derived from (absent for a
	/// transfer's output whose record is empty).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub owner: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub owner_nonce: Option<String>,
	/// A round's leaf: its round, its batch and its index in the published
	/// tree, the participation it was made for, and the head of the signer's
	/// record when the round was built, with the keepers' acknowledgements.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub batch: Option<LeafBatch>,
	/// A board: its transaction output and its state there.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub board: Option<LeafBoard>,
	/// For a coin made out of round, the outputs on the chain it rests on that
	/// the server knows: the batch output of each round leaf and the output
	/// of each board its record descends from. A wallet restored from its
	/// mnemonic reads these transactions by txid, never by searching blocks
	/// for them (a batch output reclaimed since is no longer in the node's set
	/// of unspent outputs). Hints only: the wallet takes a transaction only if
	/// it pays the output the record names, and is in the chain.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub bases: Vec<LeafBase>,
	/// A transfer's output: the transfer, and the head of the signer's
	/// record its last signature was recorded at, with the keepers'
	/// acknowledgements.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub made_by: Option<LeafMadeBy>,
	/// Every way the coin was given up, oldest first.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub given: Vec<LeafGiven>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafBatch {
	pub round_txid: String,
	/// `built`, `broadcast`, `final` or `lost`.
	pub round_state: String,
	pub batch_vout: u32,
	pub leaf_index: u32,
	pub participation_id: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signer_record: Option<RecordHead>,
}

/// An output on the chain a coin rests on: a round's batch output or a
/// board's output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafBase {
	pub txid: String,
	pub vout: u32,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafBoard {
	pub txid: String,
	pub vout: u32,
	/// `pending`, `credited` or `lost`.
	pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafMadeBy {
	pub transfer_id: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signer_record: Option<RecordHead>,
}

/// One way a coin was given up: `{"transfer": …}`, `{"participation": …}`,
/// or, for the `htlc-1` leaf of a payment out of the tree that is paid,
/// `{"payment": …}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LeafGiven {
	Transfer(GivenTransfer),
	Participation(GivenParticipation),
	Payment(GivenPayment),
}

/// A payment over Lightning out of the tree that paid with the coin, its
/// `htlc-1` leaf: its hash and the preimage that proves it paid, which its
/// owner checks opens the leaf's hash. The leaf is then the operator's,
/// which claims it with that preimage should it come on the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenPayment {
	pub payment_hash: String,
	pub state: String,
	pub preimage: String,
}

/// A transfer the coin is an input of: whether the operator signed it, the
/// coin's checkpoint value, and the owner's signature over the coin's move
/// into its checkpoint, which the owner checks is its own. A signed transfer
/// comes with the operator's signature over that same message: the owner
/// takes the coin as spent on that signature, which binds the operator to
/// the one spend under the coin's salt, and never on `state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenTransfer {
	pub transfer_id: String,
	/// `recorded` or `signed`.
	pub state: String,
	pub checkpoint_value: String,
	pub checkpoint_sig: String,
	/// The operator's signature over the coin's move into its checkpoint,
	/// once it signed the transfer.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub checkpoint_operator_sig: Option<String>,
}

/// A participation the coin was given up to: its state, every part its id
/// is a hash of, so the owner recomputes the id and checks the coin's
/// attestation over it is its own, whether the coin was given back, and
/// every forfeit of the coin recorded for it, each with the owner's half.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenParticipation {
	pub participation_id: String,
	pub state: String,
	pub attestation: String,
	pub returned: bool,
	pub inputs: Vec<String>,
	pub outputs: Vec<ServedOutput>,
	pub fees: Vec<FeeAmount>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub not_before: Option<u32>,
	pub unlock_hash: String,
	pub refund_delay_units: u16,
	pub forfeits: Vec<GivenForfeit>,
	/// For a take, the order its id covers besides these parts:
	/// `arca_covenant::Take::id` is recomputed from them.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub fill: Option<GivenFill>,
}

/// The order a take that gave a coin up takes, as its id covers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenFill {
	/// The order's terms in the relay's form, its outpoint among them.
	pub order: serde_json::Value,
	pub locked: String,
	pub filled: String,
	/// Whether the take shares its order with other takes of it.
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	pub shared: bool,
}

/// An output a participation wants, as its id covers it, with the leaf the
/// current attempt's round made of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ServedOutput {
	Leaf(ServedWantedLeaf),
	Offboard(WantedOffboard),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedWantedLeaf {
	pub asset: String,
	pub value: String,
	pub template: String,
	pub owner: String,
	pub owner_nonce: String,
	pub exit_delay_units: u16,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub leaf_id: Option<String>,
	/// An `htlc-1` leaf's terms (a payment received over Lightning).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub htlc: Option<HtlcTermsJson>,
	/// An order leaf's terms (`order-3`, or `order-2`), a resting order.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub order: Option<serde_json::Value>,
	/// A landing leaf's landing, a leaf of a supervised asset (`landing-1`
	/// or `landing-2`, as the template names).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub landing: Option<serde_json::Value>,
	/// A `channel-1` leaf's terms.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub channel: Option<serde_json::Value>,
}

/// A forfeit of the coin, for the round of one attempt: what its output
/// names and the owner's signature over the coin's move into it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GivenForfeit {
	pub participation_id: String,
	pub round_txid: String,
	pub connector_vout: u32,
	pub unlock_hash: String,
	pub refund_delay_units: u16,
	pub margin: String,
	pub owner_sig: String,
	/// Whether the operator's half is recorded too.
	pub cosigned: bool,
}

/// `POST /v1/bind_mailbox`: binds leaves to their owner's mailbox key, each
/// with its owner key's signature over the binding: for leaves made before
/// their wallet named the key when it asked for them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindMailbox {
	pub bindings: Vec<MailboxBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxBinding {
	pub owner: String,
	pub mailbox: String,
	pub proof: String,
}

/// What each binding came to: the mailbox the key is bound to (an earlier
/// binding stands), or none for a key the server knows no leaf of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxBound {
	pub bound: Vec<BoundKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundKey {
	pub owner: String,
	pub mailbox: Option<String>,
}

/// `POST /v1/submit_participation`: the coins given up, each with its
/// owner's attestation, the outputs wanted, the fee per asset, and the
/// earliest median time of a round it may run in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitParticipation {
	pub inputs: Vec<ParticipationInput>,
	pub outputs: Vec<WantedOutput>,
	pub fees: Vec<FeeAmount>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub not_before: Option<u32>,
	/// The wallet hands over its forfeits against the round's transaction
	/// served before broadcast (`info.participations.forfeits_before_broadcast`).
	/// An operator that builds batches without a sweep refuses a
	/// participation giving up coins without it (`declined`, saying why):
	/// such a wallet would hand them over only once its round is out, and
	/// that round is held until they are in.
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	pub forfeits_before_broadcast: bool,
	/// The leaf record formats the wallet reads, by name
	/// (`arca_covenant::RECORD_FORMATS`), when the operator reads them
	/// (`info.participations.record_formats`): each leaf it wants goes only
	/// into a batch whose record it reads. Naming none is reading only those
	/// every wallet reads (`arca_covenant::FORMATS_EVERY_WALLET_READS`). Not
	/// part of the participation's id.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub record_formats: Vec<String>,
	/// The coins among `inputs` the wallet names as payments arriving
	/// (received out of round, past what it counts as its own at once), by
	/// leaf id, when the operator reads them (`info.participations.arriving`).
	/// Each name is judged on its own: one the operator's records bear out
	/// runs its refresh ahead of other refreshes, and what that coin opens
	/// may run past the in-flight cap within the asset's lane
	/// (`assets[].arriving_lane`); one they do not (the wallet's own change,
	/// a round's coin) is judged as any coin, and takes nothing from the
	/// others. A name that is not one of `inputs` is refused. Not part of the
	/// participation's id.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub arriving: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipationInput {
	pub leaf_id: String,
	/// The coin's owner key's signature over the participation's id.
	pub attestation: String,
}

/// An output wanted: `{"leaf": …}` or `{"offboard": …}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WantedOutput {
	Leaf(WantedLeaf),
	Offboard(WantedOffboard),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WantedLeaf {
	pub asset: String,
	pub value: String,
	/// `vtxo-1`.
	pub template: String,
	pub owner: String,
	pub owner_nonce: String,
	pub exit_delay_units: u16,
	/// The owner key's BIP340 signature over the participation's key-proof
	/// digest (`participations::key_proof_digest`): a participation wants a
	/// leaf only under a key it holds. Required of a participation the
	/// server does not hold yet; one it holds is answered with its status
	/// whatever its body lacks (the id does not cover the proofs).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub key_proof: Option<String>,
	/// The key the leaf is re-served to besides its own: its owner's
	/// mailbox key, with the owner key's signature over the binding
	/// (`auth::mailbox_binding_digest`). Both or neither; not covered by the
	/// participation's id.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub mailbox: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub mailbox_proof: Option<String>,
	/// An order's terms, for a resting order (template `order-3`), in the
	/// leaf record's JSON form of them (`arca_covenant::record_json::order_terms_json`):
	/// covered by the participation's id.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub order: Option<serde_json::Value>,
	/// The landing, for a leaf of a supervised asset (template `landing-2`,
	/// or `landing-1`), in the leaf record's JSON form (`{"program", "allowance"}`,
	/// `arca_covenant::record_json::landing_json`): the program of the
	/// owner's landing key its exit pays, and the operator's published
	/// allowance. Covered by the participation's id.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub landing: Option<serde_json::Value>,
	/// `channel-1`'s terms, for a channel leaf (template `channel-1`), in the
	/// leaf record's JSON form (`{"capacity", "window_units"}`,
	/// `arca_covenant::record_json::channel_json`): the operator's side of the
	/// value, which the operator funds, and its credit window. Covered by the
	/// participation's id.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub channel: Option<serde_json::Value>,
}

/// A channel's state on the wire: its number, the owner's and the
/// operator's balances and the credit folded into the owner's, decimal
/// strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelStateJson {
	pub number: String,
	pub owner: String,
	pub operator: String,
	pub folded: String,
}

/// `POST /v1/channel_update`: state `state` of the channel `leaf_id`, signed
/// by its owner (`owner_sig`, over its state message), paying `pay` when it
/// names a payment, folding the channel's credit otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelUpdate {
	pub leaf_id: String,
	pub state: ChannelStateJson,
	pub owner_sig: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub pay: Option<ChannelPay>,
}

/// A payment into another channel of the operator, of `amount` atoms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelPay {
	pub to: String,
	pub amount: String,
}

/// A credit note: the channel, the cumulative credit, the operator's
/// signature over its note message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelNote {
	pub leaf_id: String,
	pub credit: String,
	pub signature: String,
}

/// The answer to a channel update: the operator's signature over the state
/// message, and for a payment the receiver's note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelUpdated {
	pub operator_sig: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub note: Option<ChannelNote>,
}

/// `POST /v1/channel_state`: what the server holds of the channel
/// `leaf_id`, for its owner's key (`auth`, over the leaf id's 32 bytes).
/// With `states_after` (a state number, a decimal string), the page of the
/// channel's signed states that follows that number
/// ([`ChannelView::states`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelStateRequest {
	pub auth: Auth,
	pub leaf_id: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub states_after: Option<String>,
}

/// The most signed states one answer of `channel_state` carries
/// ([`ChannelView::states`]).
pub const CHANNEL_STATES_PAGE: usize = 500;

/// A state of a channel both sides signed, with the owner's and the
/// operator's signatures over its state message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelSignedState {
	pub state: ChannelStateJson,
	pub owner_sig: String,
	pub operator_sig: String,
}

/// What the server holds of a channel: the asset, the terms, the latest
/// state both sides signed with their signatures (the opening, with none,
/// until there is one), the latest note, and whether a state or a note of
/// it waits for the operator's signer.
///
/// `states` is every state past the opening both sides signed, lowest
/// number first, from the first above the request's `states_after` (from
/// the first state when it names none), at most [`CHANNEL_STATES_PAGE`] of
/// them: a wallet restored from its mnemonic keeps each, so that it knows
/// whichever of them is published on the chain. `states_next`, when more
/// follow, is the number to ask `states_after` next. A server that keeps no
/// such list answers neither, and the wallet takes `state` alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelView {
	pub leaf_id: String,
	pub asset: String,
	pub value: String,
	pub capacity: String,
	pub window_units: u16,
	pub state: ChannelStateJson,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub owner_sig: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub operator_sig: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub note: Option<ChannelNote>,
	pub pending: bool,
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub states: Vec<ChannelSignedState>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub states_next: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WantedOffboard {
	pub asset: String,
	pub value: String,
	/// The destination's scriptPubKey.
	pub script: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeAmount {
	pub asset: String,
	pub amount: String,
}

/// `POST /v1/take_order`: a take of the on-chain order the relay serves as
/// `order`, by `filled` atoms of the asset it sells, giving up `inputs` in
/// the asset it is paid in for the one leaf `leaf`, and paying `fee` in that
/// asset. Its id is `arca_covenant::Take::id`, which each input's
/// attestation signs and the leaf's key proof covers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TakeOrder {
	/// The order's `CovenantTerms`, in the relay's JSON form, or an offer
	/// whose settlement is one.
	pub order: serde_json::Value,
	/// What the order holds at its outpoint, in atoms, as the taker read it.
	pub locked: String,
	pub filled: String,
	pub inputs: Vec<ParticipationInput>,
	pub leaf: WantedLeaf,
	pub fee: FeeAmount,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub not_before: Option<u32>,
	/// Whether the take accepts a round that fills its order together with
	/// other takes of it, each paid a leaf of its own fill (a server whose
	/// `info.fills.shared` is true takes it). Absent or false: the take takes
	/// the order alone.
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	pub share: bool,
}

/// The order a take takes, in its status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FillStatus {
	/// `txid:vout`.
	pub order: String,
	/// The asset it sells, and the one it is paid in.
	pub asset_a: String,
	pub asset_b: String,
	pub locked: String,
	pub filled: String,
	/// What rests again after the fill; 0 for a full fill.
	pub remainder: String,
	/// The maker's credit: the price of the fill, in `asset_b`.
	pub price: String,
	/// The maker's program, which the credit pays (`OP_1 <program>`).
	pub maker_script: String,
	/// The order's scriptPubKey.
	pub script: String,
	/// Once in a round: the order's input `k`, the maker's credit at `2k`,
	/// and at `2k+1` the order resting again, or, filled whole, an output of
	/// another asset.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub input: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub credit_vout: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub remainder_vout: Option<u32>,
	/// Once in a round: what the round fills of the order, every take of it
	/// together (this one's `filled` among them), what rests again after
	/// that, the maker's credit at `2k` for it, and how many takes share it.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub round_filled: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub round_remainder: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub round_credit: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub round_takes: Option<u32>,
}

/// `POST /v1/transfer_status`: how the transfer `transfer_id` stands, and
/// the output `leaf_id` of it, when it has one: what a wallet holding a
/// notice that the coin is pending for it (D61) checks the notice by (D69).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferStatusRequest {
	pub transfer_id: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub leaf_id: Option<String>,
}

/// A transfer: `recorded` (not yet co-signed), `signed`, or `unknown` (never
/// recorded, or dropped), and the output asked for when it is one of its
/// outputs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferStatus {
	pub transfer_id: String,
	pub state: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub output: Option<TransferOutputStatus>,
}

/// An output of a transfer, as the server holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferOutputStatus {
	pub leaf_id: String,
	pub owner: String,
	pub asset: String,
	pub value: String,
}

/// `POST /v1/withdraw_participation`: for each coin the participation gives
/// up, in its order, its owner key's BIP340 signature over the withdrawal
/// digest ([`crate::participations::withdraw_digest`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithdrawParticipation {
	pub participation_id: String,
	pub signatures: Vec<String>,
}

/// `POST /v1/decline_participation`: the owners of the coins a participation
/// gives up take it out of the round it is in, whose new leaf their wallet
/// refuses; each signs the decline digest for that round
/// (`participations::decline_digest`). `reason` is the wallet's, logged.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclineParticipation {
	pub participation_id: String,
	pub round_txid: String,
	pub signatures: Vec<String>,
	#[serde(default)]
	pub reason: String,
}

/// `POST /v1/holding_back`: of a wallet's coins ([`HOLDING_BACK_ASKED`] at
/// most), whether on a batch leaf or paid on out of round from one, the ones
/// that alone keep a lowest node's fronted value from coming back. `keys`
/// prove the keys the coins are served to (a wallet's mailbox key, or a
/// coin's owner key), each signing the authentication digest of the call
/// `holding_back`, the challenge and the key, with an empty request
/// ([`crate::auth`]); coins served to none of them are not asked after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldingBackRequest {
	pub leaf_ids: Vec<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub challenge: Option<String>,
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub keys: Vec<KeyProof>,
}

/// The most coins one `holding_back` call asks after.
pub const HOLDING_BACK_ASKED: usize = 64;

/// The answer to `POST /v1/holding_back`: each coin asked after that, once
/// refreshed and released with the others asked after on its node, brings
/// the node back, with what the node's other slots hold (`back`, atoms).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldingBack {
	pub leaves: Vec<HoldingBackLeaf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldingBackLeaf {
	pub leaf_id: String,
	pub back: String,
}

/// `POST /v1/participation_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipationStatusRequest {
	pub participation_id: String,
}

/// `POST /v1/participation_statuses`: how several participations stand at
/// once, each named by its id as `participation_status` names it, at most
/// `info.batched_reads` of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipationStatusesRequest {
	pub ids: Vec<String>,
}

/// The answer to a [`ParticipationStatusesRequest`]: for each id, in the
/// order asked, what `participation_status` answers for it alone ([`Each`]).
/// Entries are serialized from the first id until they reach the answer's
/// bound on bytes (`crate::http::BATCHED_READ_BYTES`), the first always
/// answered, or until the ids the reads' tokens taken for it pay for are
/// read; the answer stops before the entry that would pass either bound.
/// The ids left out, that entry's among them (it may have been read), are
/// asked for again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipationStatuses {
	pub statuses: Vec<Each<ParticipationStatus>>,
}

/// A participation: `pending` until a round takes it, `issued` once it is in
/// a round, `released` once its forfeits are in and its preimage handed over,
/// `void` if it will not run, `expired` if its forfeits did not come within a
/// day of its round being final (its coins are the owner's again).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipationStatus {
	pub participation_id: String,
	pub state: String,
	/// How often a round it was in could not return and it ran again.
	pub attempt: u32,
	pub unlock_hash: String,
	/// The refund delay every forfeit of it carries.
	pub refund_delay_units: u16,
	/// Its round, once issued.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub round: Option<RoundRef>,
	pub inputs: Vec<ParticipationInputStatus>,
	pub outputs: Vec<ParticipationOutputStatus>,
	pub fees: Vec<FeeAmount>,
	/// While pending: why the last round that could have taken it did not
	/// (the operator's wallet could not fund its outputs, say).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub waiting: Option<String>,
	/// Once void: why it will never run (a coin of it whose forfeit for a
	/// round that could not return the operator published, say).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub void_reason: Option<String>,
	/// For a take, the order it takes.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub fill: Option<FillStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundRef {
	pub txid: String,
	/// The round's connector output, whose asset every forfeit of the round names.
	pub connector_vout: u32,
	/// For a round held for its forfeits and not broadcast yet (one that
	/// fills on-chain orders, or holds a batch without a sweep), to a
	/// participation that gives up coins: the transaction without its
	/// witnesses (its txid the round's), which the participation validates
	/// its new leaves against before it hands over its forfeits; nobody but
	/// the operator can broadcast it.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub tx: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipationInputStatus {
	pub leaf_id: String,
	pub asset: String,
	pub value: String,
	/// What the forfeit of this coin leaves uncommitted for its own fee.
	pub margin: String,
	/// Once the participation is void or expired: whether the coin is its
	/// owner's again off the chain. A coin not given back has a forfeit
	/// signed, and is its owner's on the chain, by that forfeit's refund or by
	/// its exit.
	#[serde(default)]
	pub returned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticipationOutputStatus {
	/// `leaf` or `offboard`.
	pub kind: String,
	pub asset: String,
	pub value: String,
	/// A leaf: the operator nonce of its salt, and once in a round its id, its
	/// batch output's index in the round and its index among that batch's
	/// leaves.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub operator_nonce: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub leaf_id: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub batch_vout: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub leaf_index: Option<u32>,
	/// An offboard: what the round's output holds beyond the destination for
	/// its unlock, the operator's reclaim delay, and once in a round the
	/// output's index.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub margin: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub reclaim_delay_units: Option<u16>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub offboard_vout: Option<u32>,
}

/// `POST /v1/tree`: the published tree of the batch paid by output `vout` of
/// the round `txid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeRequest {
	pub txid: String,
	pub vout: u32,
}

/// `POST /v1/trees`: the published trees of several batches at once, each
/// named as `tree` names it, at most `info.batched_reads` of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreesRequest {
	pub batches: Vec<TreeRequest>,
}

/// The answer to a [`TreesRequest`]: for each batch, in the order asked,
/// what `tree` answers for it alone ([`Each`]). Entries are serialized from
/// the first batch until they reach the answer's bound on bytes
/// (`crate::http::BATCHED_READ_BYTES`), the first always answered, or until
/// the batches the reads' tokens taken for it pay for are read; the answer
/// stops before the entry that would pass either bound. The batches left
/// out, that entry's among them (it may have been read), are asked for
/// again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trees {
	pub trees: Vec<Each<PublishedTree>>,
}

/// A batch as the operator publishes it: its kind and everything its builder
/// takes, so anyone rebuilds every script of the batch, and where the round
/// put it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedTree {
	/// `tree`, or `accumulator` for an accumulator batch, whose radix is 0
	/// and which has no nodes; a reader that does not know the kind refuses
	/// the batch.
	#[serde(default = "tree_kind")]
	pub kind: String,
	pub round_txid: String,
	pub batch_vout: u32,
	/// The output holding the batch's sweep token, at its first clock.
	pub token_vout: u32,
	/// The round's connector output.
	pub connector_vout: u32,
	pub asset: String,
	pub genesis_hash: String,
	/// The clock schedule `(T, S, W, E_0 … E_K)`, in arca-covenant's
	/// canonical encoding.
	pub schedule: String,
	pub burn: bool,
	/// Whether its lowest nodes carry RECLAIM-D beside RECLAIM; absent when
	/// they do not. A reader that does not know it rebuilds other scripts
	/// and refuses the batch.
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	pub delegated_reclaim: bool,
	pub radix: u32,
	pub reserve: TreeReserve,
	pub min_leaf: String,
	/// Every leaf, in the tree's order.
	pub leaves: Vec<TreeLeaf>,
	/// The latest entry of the signer's record when the round was built.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signer_record: Option<RecordHead>,
	/// Where the round stands: `built`, `broadcast`, `final` or `lost`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub round_state: Option<String>,
	/// Every node of the tree as the server built it, level by level, the
	/// lowest nodes first; the last level holds the batch output alone. A
	/// reader rebuilds the tree from the leaves and the parameters and
	/// refuses one whose nodes differ from what it rebuilt.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub nodes: Vec<Vec<PublishedNode>>,
}

fn tree_kind() -> String {
	"tree".into()
}

/// A node of a published tree: its output (its value, the reserve in it,
/// its script) and its children, `[start, end)` in the level below (the
/// leaves' entries, for a lowest node).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedNode {
	pub value: String,
	pub reserve: String,
	pub script_pubkey: String,
	pub children: [u32; 2],
}

/// `POST /v1/rounds`: the rounds after `after` (a round's number,
/// decimal), up to `limit`, oldest first: what a mirror copies every
/// published tree by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundsRequest {
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub after: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub limit: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rounds {
	pub rounds: Vec<RoundEntry>,
	/// The cursor of the last round listed, to ask for the next page after;
	/// absent when this page holds nothing.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub next: Option<String>,
}

/// A round: its number (the cursor), its transaction, where it stands, and
/// the outputs of its batches, each a published tree (`tree`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoundEntry {
	pub cursor: String,
	pub txid: String,
	pub state: String,
	pub batches: Vec<u32>,
}

/// An entry of the signer's record: its number and running hash, with `S`'s
/// signature over them, and the keepers' acknowledgements of it. A wallet
/// keeps every one it is shown that carries that signature and, where the
/// operator has keepers, the acknowledgements the wallet requires, and hands
/// them back on every contact (`witness`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordHead {
	pub entry: u64,
	pub hash: String,
	/// `S`'s signature over the entry and its running hash
	/// (`signer::record_head_digest`); absent only for a round built before
	/// heads were signed.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signature: Option<String>,
	/// Each keeper's acknowledgement that it holds this head
	/// (`keeper::ack_digest`): its key, the nonce of the request it
	/// answered, and its signature.
	#[serde(default, skip_serializing_if = "Vec::is_empty")]
	pub acks: Vec<crate::keeper::WireAck>,
}

/// `POST /v1/witness`: the heads of the signer's record a wallet holds, each
/// with the signature it was handed out with, at most
/// [`crate::signer::MAX_WITNESS`], and a nonce the wallet draws fresh for the
/// call (32 bytes), which the signer signs the record's end together with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessRequest {
	pub heads: Vec<RecordHead>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub nonce: Option<String>,
}

/// The running hash the record holds at an entry a wallet named: `None` past
/// its end, or where a compaction kept no hash; with `S`'s signature over it
/// as a head when there is one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryHash {
	pub entry: u64,
	pub hash: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signature: Option<String>,
}

/// What a stopped signer shows of why it stopped: the head it was handed that
/// its record does not hold, signed by `S`, and the head the record holds at
/// that entry, signed, when it holds another there; when it holds none
/// there, the witness's `end` lies before it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopProof {
	pub head: RecordHead,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub held: Option<RecordHead>,
}

/// The answer to a witness: the record's latest entry, signed (none while the
/// signer is stopped), the running hash at each entry named, in order, each
/// signed, the record's latest entry signed together with the request's
/// nonce (`signer::record_end_digest`; absent when the request carried
/// none), and why the signer is stopped, if it is, with its proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
	pub head: Option<RecordHead>,
	pub hashes: Vec<EntryHash>,
	pub stopped: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub end: Option<RecordHead>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub proof: Option<StopProof>,
}

/// The tree's reserve rule: `{"fee_rate": …}` or `{"fixed": …}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TreeReserve {
	FeeRate(FeeRateReserve),
	Fixed(FixedReserve),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeeRateReserve {
	/// The floor per 1,000 vbytes, in the batch asset's atoms.
	pub floor_per_kvb: String,
	pub multiple: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedReserve {
	pub node: String,
	pub entry: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreeLeaf {
	pub template: String,
	pub owner: String,
	pub owner_nonce: String,
	pub operator_nonce: String,
	pub exit_delay_units: u16,
	pub value: String,
	pub unlock_hash: String,
	/// The leaf's id, and its output's script, as the tree gives them.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub leaf_id: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub script_pubkey: Option<String>,
	/// The preimage of the leaf's unlock hash, once its participation's
	/// preimage went out: it opens the leaf's entry, which pays the leaf's
	/// own script and nothing else, so it moves nothing but into the
	/// leaf, and lets an owner whose record is gone take the leaf on the
	/// chain from the published tree, its mnemonic and the chain.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub preimage: Option<String>,
	/// An `htlc-1` leaf's terms (a payment received over Lightning).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub htlc: Option<HtlcTermsJson>,
	/// An order leaf's terms (`order-3`, or `order-2`), a resting order.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub order: Option<serde_json::Value>,
	/// A landing leaf's landing (`{"program", "allowance"}`): where its
	/// owner's exit pays, the leaf of a supervised asset. Anyone, its issuer
	/// included, reads from it where each leaf of a batch lands.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub landing: Option<serde_json::Value>,
	/// A `channel-1` leaf's terms (`{"capacity", "window_units"}`): the
	/// operator's side of its value and its credit window.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub channel: Option<serde_json::Value>,
	/// A `claim-1` leaf's lapse (`{"deadline", "allowance",
	/// "return_script"}`): when, and where, a claim nobody took up goes back.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub claim: Option<serde_json::Value>,
}

/// `POST /v1/forfeit_leaves`: the owner's signature over the forfeit of each
/// coin the participation gave up, and its unroll authorisations for every
/// node above each new leaf, from the batch output down.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForfeitLeaves {
	pub participation_id: String,
	pub forfeits: Vec<ForfeitSignature>,
	pub leaves: Vec<LeafAuths>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForfeitSignature {
	pub leaf_id: String,
	pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeafAuths {
	pub leaf_id: String,
	pub auths: Vec<UnrollAuth>,
}

/// An unroll authorisation: the signature over
/// `SHA256("Arca/unroll" ‖ H ‖ t)` and its time `t`, a median time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnrollAuth {
	pub signature: String,
	pub time: u32,
}

/// What `forfeit_leaves` returns: the participation, released, and its
/// preimage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forfeited {
	pub participation_id: String,
	pub state: String,
	/// Absent for a take whose forfeits came before its round was
	/// broadcast: it goes out once the round is final.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub preimage: Option<String>,
}

/// `POST /v1/release_leaves`: the owner's release of the lowest node of each
/// coin given up, signed with that coin's key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseLeaves {
	pub participation_id: String,
	pub releases: Vec<ReleaseSignature>,
}

/// One coin's release: the signature over
/// `SHA256("Arca/release" ‖ genesis_hash ‖ H ‖ M)`, `M` the connector asset of
/// the participation's round, and, if the wallet names it, that `M` (display
/// order). A named `M` that is not the round's is refused (`wrong_round`); an
/// unnamed one is the round's, and the signature is checked over it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSignature {
	pub leaf_id: String,
	/// For a coin a reassignment made, resting on lowest nodes with
	/// RECLAIM-D: the children hash `H` of the node this release is of (one
	/// release for each such node). Absent for a batch leaf's own lowest node.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub node: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub connector_asset: Option<String>,
	pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Released {
	pub participation_id: String,
	/// The coins whose release is recorded.
	pub released: Vec<String>,
}

/// `POST /v1/distribute`: a distribution, one round paying many holders
/// (a claim tree). Each coin given up is attested over the distribution's id
/// ([`arca_covenant::Distribution::id`]); each claim names a key, the nonce
/// the payer drew for it and what its leaf holds, and the leaf is owned by
/// the claim key of the two ([`arca_covenant::claim_key`]). Answered as
/// `participation_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Distribute {
	pub inputs: Vec<ParticipationInput>,
	pub asset: String,
	pub exit_delay_units: u16,
	pub claims: Vec<ClaimWanted>,
	/// The script the unclaimed sum is paid to, hex.
	pub return_script: String,
	pub fees: Vec<FeeAmount>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub not_before: Option<u32>,
	/// The deadline its claims lapse at, a median time: each claim leaf is
	/// `claim-1`, and what its holder has not taken up by then goes back to
	/// the return script by the leaf's own lapse. With `lapse_allowance`.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub deadline: Option<u32>,
	/// What each lapse may leave out of its output for its fee, in the
	/// asset's atoms, decimal; below every claim.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub lapse_allowance: Option<String>,
	/// The vest time, a median time before the deadline: each claim leaf is
	/// `vest-1`, and nothing moves it before then. Only with a deadline.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub vest: Option<u32>,
	/// As for `submit_participation`: the payer hands over its forfeits
	/// before the round is broadcast.
	#[serde(default, skip_serializing_if = "std::ops::Not::not")]
	pub forfeits_before_broadcast: bool,
}

/// One claim of a distribution: the named key (x-only, hex), the payer's
/// nonce for it, and the leaf's value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimWanted {
	pub key: String,
	pub nonce: String,
	pub value: String,
}

/// `POST /v1/distribution_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistributionStatusRequest {
	pub distribution_id: String,
}

/// A distribution as its payer sees it: its participation's state, where
/// its leaves are, the deadline by which a holder takes a claim up through
/// the operator (for claims that lapse, the distribution's own deadline, or
/// the claim leaves' exit deadline, three days before their batch's first
/// expiry, when that comes first), each claim, each lapse and each payment of
/// unclaimed leaves back to the return script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistributionStatus {
	pub distribution_id: String,
	pub state: String,
	pub asset: String,
	pub return_script: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub round: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub expiry: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub deadline: Option<u32>,
	/// The deadline the claims lapse at, for a distribution whose claims
	/// are `claim-1` leaves.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub lapse_deadline: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub lapse_allowance: Option<String>,
	/// The vest time of a distribution whose claims are `vest-1` leaves.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub vest: Option<u32>,
	pub claims: Vec<ClaimStatus>,
	pub returns: Vec<ClaimReturn>,
	/// What the returns pay together.
	pub returned: String,
}

/// One claim's state: `pending` (its distribution not released), `open`
/// (its leaf live, not taken up), `claimed` (its leaf spent, by its holder's
/// take-up or refresh), `returned` (paid back to the payer after a final
/// sweep took it), `lapsing` (its deadline passed, not taken up: the watcher
/// brings it on the chain and lapses it), `lapsed` (its lapse published, back
/// to the payer by the leaf itself), or the state of a distribution that never released
/// (`void`, `expired`), or of a leaf lost with its round (`lost`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimStatus {
	pub index: u16,
	pub key: String,
	pub owner: String,
	pub value: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub leaf_id: Option<String>,
	pub state: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub returned_in: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub lapsed_in: Option<String>,
}

/// A payment of unclaimed leaves to the payer: its transaction, what it
/// pays, and where it stands in the nursery (`pending`, `final`, `lost`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimReturn {
	pub txid: String,
	pub value: String,
	pub state: String,
}

/// `POST /v1/claims`: the claims under each key, each key proven by its
/// signature over the authentication digest of the call `claims`, the
/// challenge and the key, with an empty request ([`crate::auth`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimsRequest {
	pub challenge: String,
	pub keys: Vec<KeyProof>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyProof {
	pub key: String,
	pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
	pub claims: Vec<ClaimFound>,
}

/// A claim found under a key: what its holder needs to check its leaf and
/// take it up. The record (the leaf's record in its tree, hex) and the
/// preimage come once the distribution is released.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimFound {
	pub distribution_id: String,
	pub index: u16,
	pub key: String,
	pub nonce: String,
	pub owner: String,
	pub asset: String,
	pub value: String,
	pub exit_delay_units: u16,
	pub state: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub leaf_id: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub round: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub batch_vout: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub leaf_index: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub record: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub preimage: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub expiry: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub deadline: Option<u32>,
	/// The deadline the claim lapses at, for a `claim-1` leaf: the operator
	/// takes it up only before then.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub lapse_deadline: Option<u32>,
	/// The vest time of a `vest-1` leaf: the operator co-signs no spend of
	/// it before then.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub vest: Option<u32>,
}

/// `POST /v1/claim_leaf`: a holder's unroll authorisations for a claim leaf,
/// one per node above it from the batch output down, signed by its claim key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimLeaf {
	pub leaf_id: String,
	pub auths: Vec<UnrollAuth>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimLeafAnswer {
	pub leaf_id: String,
	pub state: String,
}

/// `POST /v1/plan_quote`: a quote for an offline-refresh plan from the coin
/// `coin`, one step per owner nonce, its leaves under the exit delay given,
/// asked by the coin's owner (its signature over the quote digest,
/// [`crate::plans::quote_digest`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanQuoteRequest {
	pub coin: String,
	pub owner_nonces: Vec<String>,
	pub exit_delay_units: u16,
	pub attestation: String,
}

/// What `plan_quote` answers: the quote's id, the coin's asset, value and
/// first expiry, the earliest median time of step 1's round, the script the
/// operator's share of every refund pays to, and per step its operator
/// nonce, its fee and its refund's margin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanQuote {
	pub quote: String,
	pub coin: String,
	pub asset: String,
	pub value: String,
	pub expiry: u32,
	pub earliest: u32,
	pub operator_script: String,
	pub steps: Vec<PlanQuoteStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanQuoteStep {
	pub operator_nonce: String,
	pub fee: String,
	pub margin: String,
}

/// `POST /v1/submit_plan`: an offline-refresh plan, everything its holder
/// hands over with it ([`crate::plans`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitPlan {
	pub quote: String,
	pub coin: String,
	/// The mailbox key every leaf of the plan is bound to.
	pub mailbox: String,
	/// The coin's owner's signature over the plan's id.
	pub attestation: String,
	pub steps: Vec<SubmitPlanStep>,
}

/// One step of a plan: the leaf it makes, its refund, and what its key
/// signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitPlanStep {
	pub value: String,
	pub fee: String,
	pub owner: String,
	pub owner_nonce: String,
	pub operator_nonce: String,
	pub exit_delay_units: u16,
	pub unlock_hash: String,
	pub preimage: String,
	pub holder_script: String,
	pub operator_script: String,
	pub margin: String,
	pub key_proof: String,
	pub old_half: String,
	pub new_half: String,
	pub mailbox_proof: String,
}

/// `POST /v1/plan_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanStatusRequest {
	pub plan_id: String,
}

/// A plan as its holder sees it: `open`, `done`, `cancelled` or `stopped`
/// (with the reason), and each step. With `L(0)`'s owner's signature over
/// the plan's id, a wallet restored from its mnemonic recomputes the id from
/// its own coin's row and the steps served, and checks the signature under
/// that coin's key, before it takes the plan for its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanStatus {
	pub plan_id: String,
	pub coin: String,
	pub asset: String,
	pub value: String,
	/// `L(0)`'s owner's signature over the plan's id.
	pub attestation: String,
	pub state: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub reason: Option<String>,
	pub steps: Vec<PlanStepStatus>,
}

/// A step: `waiting`, `running`, `done` or `void` (with the reason); the leaf
/// it makes as the plan names it; the coin it gives up once known; its round
/// once in one; and its leaf, with the leaf's record in the tree once its
/// round is final.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanStepStatus {
	pub idx: u16,
	pub state: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub reason: Option<String>,
	/// The leaf the step makes, as the plan names it: what a wallet restored
	/// from its mnemonic derives the leaf's key and preimage from, and
	/// recognises the refund's output by; with the refund's operator script
	/// and margin, every field the plan's id commits to.
	pub value: String,
	pub fee: String,
	pub owner: String,
	pub owner_nonce: String,
	pub operator_nonce: String,
	pub exit_delay_units: u16,
	pub unlock_hash: String,
	pub holder_script: String,
	pub operator_script: String,
	pub margin: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub participation_id: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub gives_up: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub round_txid: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub round_state: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub leaf_id: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub batch_vout: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub leaf_index: Option<u32>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub record: Option<String>,
}

/// `POST /v1/plans`: every plan whose leaves are bound to the authenticated
/// key (a wallet's mailbox key), the newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlansRequest {
	pub auth: Auth,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanList {
	pub plans: Vec<PlanStatus>,
}

/// `POST /v1/cancel_plan`: the plan's mailbox key's signature over its
/// cancel digest ([`crate::plans::cancel_digest`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelPlan {
	pub plan_id: String,
	pub signature: String,
}

/// `POST /v1/plan_leaf`: the holder's unroll authorisations for a leaf a
/// step of a plan made, signed by the leaf's key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanLeaf {
	pub leaf_id: String,
	pub auths: Vec<UnrollAuth>,
}

/// `POST /v1/owed`: what the operator owes for swept coins of the keys
/// named, each proven by its signature over a fresh challenge (`auth`, as a
/// `claims` lookup): a mailbox key finds every coin bound or posted to it,
/// an owner key the coin it owns.
pub type OwedRequest = ClaimsRequest;

/// The answer to `owed`: every entry found, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owed {
	pub owed: Vec<OwedFound>,
}

/// One coin a final sweep took from its holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwedFound {
	/// The coin swept.
	pub leaf_id: String,
	pub owner: String,
	/// The nonce its owner key comes from.
	pub owner_nonce: String,
	pub asset: String,
	/// What the coin held.
	pub value: String,
	/// The late-refresh fee taken from it.
	pub fee: String,
	/// What is repaid: the value less the fee.
	pub owed: String,
	/// The sweep that took it.
	pub sweep_txid: String,
	/// `owed`, `claimed`, `repaid`, or `withdrawn` while its sweep is not
	/// final.
	pub state: String,
	/// The repayment participation, once claimed: its new leaf is the coin
	/// repaid ([`crate::owed`]).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub participation_id: Option<String>,
}

/// `POST /v1/owed_claim`: the holder of a swept coin claims what is owed for
/// it as the one new leaf it wants, signed by the swept coin's owner key over
/// `owed::claim_digest` of the coin and the repayment participation's id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwedClaim {
	pub leaf_id: String,
	/// The leaf wanted, as a participation's: in the coin's asset, holding
	/// exactly what is owed, with its key proof and, optionally, its binding
	/// to the wallet's mailbox key.
	pub leaf: WantedLeaf,
	pub signature: String,
}
