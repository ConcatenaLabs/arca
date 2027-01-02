//! The wallet's chain source: a `sequentiad` reached over JSON-RPC.
//!
//! The wallet never counts confirmations. A transaction it relies on (a round,
//! a board) is **final** when the active chain holds its block, the block
//! has the required PoS evidence and its Bitcoin anchor is buried.
//! A header reporting `posfinal` needs its own final proof, a standing
//! anchor, no unresolved conflict, an operational chain and an integer
//! `anchordepth` of at least 1. For a legacy block, a committee certificate
//! on it or a descendant suffices, as does a live final proof on the first
//! explicit descendant. Burial is the difference in anchor heights from the tip, capped by the node's
//! reported depth. The tip's anchor must also be validated and `ok`.
//! Sequentia follows Bitcoin reorganisations without a depth limit.
//! Only legacy certificates are kept by block hash. Explicit proofs are
//! read again at every look and command. The active chain, anchor burial
//! and the anchor status are checked in each view.
//!
//! **The anchor depth** is the operator's, above a floor of the wallet's own:
//! the wallet judges finality as the operator it uses does, from the
//! `finality.anchor_depth` its `info` publishes
//! ([`ChainSource::follow_anchor_depth`]), so that a coin the operator takes
//! into a round is one the wallet calls final, and the other way round. An
//! operator that publishes none is held to [`ANCHOR_DEPTH`], which is 0: a
//! coin is final once its block is certified while the node's anchor status
//! is `ok`. An operator may publish a deeper depth for its own protection,
//! and the wallet then waits for that many Bitcoin blocks too. The depth is
//! a number read from the operator at every contact, so the wallet bounds it
//! from below ([`ChainSource::set_anchor_floor`]): the operator's `info`
//! raises the depth the wallet counts, and never lowers it under the floor.
//! On the main chain the floor is [`MAIN_ANCHOR_FLOOR`] Bitcoin block
//! whatever the operator publishes; on any other chain (a test network,
//! where an operator at depth 0 is the usual setting) it is 0; and the
//! wallet's user may set a deeper one on either ([`anchor_floor_of`]). At
//! depth 0 a one-block Bitcoin reorganisation takes a round the wallet has
//! already called final out of the chain, and with it every coin paid out of
//! round from its leaves; a floor of one block is what a wallet holding
//! value asks for itself, whoever its operator is. Final is never
//! irreversible against Bitcoin: at any depth a Bitcoin reorganisation of
//! the anchored block still takes the block, and everything built on it,
//! out of the chain, and the wallet follows that as it follows any other.
//!
//! The node must run with `-txindex`, so the wallet can fetch any transaction
//! by its id, and with `-validateanchor`, without which it has no notion of
//! finality.
//!
//! **The blocks seen.** A search of the chain (who pays a script, who spends
//! an outpoint) reads each block it crosses once and keeps a summary of it
//! by its hash: short digests of what it pays and spends, its height, its
//! parent ([`BlockSeen`]). Each block's bytes are checked against the hash
//! asked before anything of it is kept. The wallet keeps the summaries in its
//! store too (`chain_seen`), so a new session (a page reloaded, a command of
//! its own process) reads only the blocks it has not seen. When every block
//! up to the view's tip is already in memory, a search walks that chain from
//! the tip down through each block's parent with no extra RPCs; otherwise it
//! advances from the start height in [`BATCH_MOST`]-block windows, verifying
//! parent-hash continuity across windows and stopping as soon as it is
//! answered, so a summary of a block a reorganisation took out, of any depth,
//! is never used. At most [`SEEN_MOST`] are kept, the lowest heights dropped
//! first.
//!
//! **The view.** Most answers the wallet reads of the chain is fixed by three
//! things: the tip of the active chain (`bestblockhash`), the node's view of
//! its anchors (`getanchorstatus`), and the transactions in its mempool
//! (`getrawmempool`). A reorganisation of any depth, an anchor-driven one
//! included, changes the tip; a parent chain the node can no longer follow
//! changes the anchor status; a broadcast, a replacement or an eviction
//! changes the mempool. While those three stand, the node gives the same
//! answer for most reads. Explicit proofs can change even at a fixed tip,
//! so they expire at each look and command. Other answers are kept for the
//! view they were read in ([`ChainSource::new_command`]): the reads of a block
//! header, a transaction, an output, a scan of the set of unspent outputs, a
//! block, an address. It looks at the three again before it answers anything
//! at the start of every command, after anything else may have moved the
//! chain (a request to the operator, who may broadcast; a pause; a broadcast
//! of the wallet's own; [`gap`]), and at least once a second; any change to
//! one of them drops every answer kept but those fixed by what they name (a
//! transaction's bytes by its id, a header's or a block's by its hash, a
//! script's address), which no view changes, and what a scan of the set of
//! unspent outputs found for a script, which a new block leaves as it was
//! unless it pays the script or spends an output found for it: such an answer
//! is carried into the next view while the chain only grew and the anchor
//! status stands ([`ChainSource::carry_scanned`]), so a wallet watching
//! scripts no block touches scans the node's whole set once, not at every
//! block. Every scan carries the scripts the wallet watches
//! ([`ChainSource::scan_also`]), so a view needs one at most. What the node values at broadcast
//! (its fee whitelist, its rates, its relay floor) can change while the view
//! stands, and is read again in every command. The wallet's checks run as
//! often as before; they read the chain as it is when they run, at the price
//! of one look (three calls) when it has not moved.
//!
//! **Reads at once.** The reads one check makes of many coins do not depend
//! on each other (where each round and board is, its block's header, each
//! board's output), so the re-check asks for them together, as a JSON-RPC
//! batch: two requests for a wallet's rounds and boards, and one for the look
//! at the view, where the node takes a batch ([`ChainSource::read_ahead_of`]).
//! A look that is due carries the read that made it due in the same request,
//! so over a link where every request costs a round trip a look costs none
//! of its own; what is kept within a command, or named by an id or a hash,
//! is answered without a look. A node behind a proxy that takes one call at
//! a time refuses the first batch, and the source makes each read on its own
//! from then on; one that refuses only some methods in a batch has those
//! asked on their own. Both are learnt only from an answer that says so,
//! and tried again after ten minutes ([`BATCH_AGAIN_AFTER`]): a route that
//! is busy, restarting or out of time has that batch's reads made alone and
//! the next batch sent as before. A read ahead changes no answer, only the
//! number of requests that make it.
//!
//! **A busy node.** The node runs one scan of its set of unspent outputs at
//! a time for all its clients, and refuses a scan while another runs (two
//! wallets on one node, or two commands of one wallet). That refusal is no
//! answer of the view: it is never kept, and the read waits for the other
//! scan to end and asks again, for two minutes at most.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use elements::{AssetId, BlockHash, OutPoint, Script, Transaction, TxOut, Txid};
use serde_json::{json, Value};

use serde::de::DeserializeOwned;

use sequentia_ext::rpc::{Auth, BlockchainInfo, Client, Error as RpcError, HeaderFinality};
use sequentia_ext::{Block, BlockHeader, BlockHeaderExt};

use super::Error;

/// The Bitcoin blocks that bury a final block's anchor when the operator
/// publishes no depth of its own: none, so a block is final once it is
/// certified ([`ChainSource::follow_anchor_depth`]).
pub const ANCHOR_DEPTH: u64 = 0;

/// The least anchor depth a wallet on the main chain counts, whatever its
/// operator publishes: one Bitcoin block on the anchor, so a round it calls
/// final is not undone by the reorganisation of the one block that anchors
/// it ([`anchor_floor_of`]).
pub const MAIN_ANCHOR_FLOOR: u64 = 1;

/// The deepest floor a user sets: a day of Bitcoin blocks. Past it nothing
/// would ever read as final in time to be of use.
pub const ANCHOR_FLOOR_MOST: u64 = 144;

/// The name the node gives the main chain.
pub const MAIN_CHAIN: &str = "sequentia";

/// The most transactions [`ChainSource::gone`] reads walking back through
/// parents that are off the chain.
pub const GONE_REACH: usize = 512;

/// What is left of one [`ChainSource::gone`] walk: the transactions it may
/// still read, and whether it was cut short.
struct GoneWalk {
	left: usize,
	cut: bool,
}

/// The seconds a block of the chain takes, nominally: what turns a coin's
/// exit delay into the blocks a search for a spend of its path reads
/// ([`ChainSource::spender_within`]).
pub const BLOCK_SECONDS: u64 = 60;

/// What a search of a bounded stretch of the chain found
/// ([`ChainSource::spender_within`], [`ChainSource::find_payment_within`]).
#[derive(Debug, Clone)]
pub enum Search<T> {
	/// What it looked for.
	Found(T),
	/// Nothing, wherever it could be: an output unspent in the chain and in
	/// the mempool, or a payment in no block from the search's start up to
	/// the tip.
	Absent,
	/// Not in the blocks read, which end at height `to`, below the tip: the
	/// search was cut short, as [`ChainSource::gone`] is past
	/// [`GONE_REACH`], and says nothing of the blocks above them.
	CutShort { to: u64 },
}

/// The most transactions [`ChainSource::rebroadcast_with_parents`] sends
/// for one.
pub const REDO_REACH: usize = 64;

/// The most times [`ChainSource::locate`] reads the chain for one answer: a
/// read that a transaction reached the node in the middle of is made again
/// on a new look, and each further one needs another to arrive meanwhile.
const LOCATE_READS: usize = 5;

/// The most looks at the view [`ChainSource::coins_at`] scans the set of
/// unspent outputs in when the scan names another block than the view's tip,
/// or the view moves while it runs: a scan that a block came before is made
/// again on a new look, and a node whose scans never agree with its tip, or
/// whose tip moves during every scan, is an error.
const SCAN_LOOKS: usize = 3;

/// How far above a block the wallet looks for a committee certificate.
const CERT_LOOKAHEAD: u64 = 200;

/// Where a transaction stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finality {
	/// Not in a block of the active chain (perhaps in the mempool).
	NotInChain { in_mempool: bool },
	/// In a block the committee has not certified.
	Unsettled { height: u64 },
	/// In a certified block, its anchor buried fewer than the anchor depth's
	/// Bitcoin blocks ([`ChainSource::anchor_depth`]).
	Settled { height: u64, depth: u64 },
	/// Certified, and its anchor buried.
	Final { height: u64, depth: u64 },
}

impl Finality {
	pub fn is_final(&self) -> bool {
		matches!(self, Finality::Final { .. })
	}

	pub fn in_chain(&self) -> bool {
		!matches!(self, Finality::NotInChain { .. })
	}

	pub fn height(&self) -> Option<u64> {
		match self {
			Finality::NotInChain { .. } => None,
			Finality::Unsettled { height } | Finality::Settled { height, .. } | Finality::Final { height, .. } => Some(*height),
		}
	}

	/// One word for people.
	pub fn word(&self) -> &'static str {
		match self {
			Finality::NotInChain { in_mempool: true } => "in_mempool",
			Finality::NotInChain { in_mempool: false } => "not_in_chain",
			Finality::Unsettled { .. } => "unsettled",
			Finality::Settled { .. } => "settled",
			Finality::Final { .. } => "final",
		}
	}
}

/// The tip of the active chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tip {
	pub height: u64,
	pub hash: BlockHash,
	pub median_time: u32,
}

/// How long the node's tip may remain unchanged before [`ChainSource::take_tip_stall_notice`]
/// emits a stalled-tip warning.
pub const TIP_STALL_WARN_AFTER: std::time::Duration = std::time::Duration::from_secs(600);

/// How often [`ChainSource::take_tip_stall_notice`] repeats a stalled-tip
/// warning while the tip stays unchanged.
pub const TIP_STALL_WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(600);

/// A stalled-tip warning or recovery notice produced by [`ChainSource::take_tip_stall_notice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TipStallNotice {
	Stalled {
		height: Option<u64>,
		hash: String,
		stalled_for: std::time::Duration,
	},
	Recovered {
		height: Option<u64>,
		hash: String,
		stalled_for: std::time::Duration,
	},
}

fn fmt_stall_duration(d: std::time::Duration) -> String {
	let secs = d.as_secs();
	let hours = secs / 3600;
	let mins = (secs % 3600) / 60;
	let rem = secs % 60;
	if hours > 0 {
		format!("{}h {}m {}s", hours, mins, rem)
	} else if mins > 0 {
		format!("{}m {}s", mins, rem)
	} else {
		format!("{}s", rem)
	}
}

impl std::fmt::Display for TipStallNotice {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Self::Stalled { height, hash, stalled_for } => match height {
				Some(h) => write!(
					f,
					"warning: node tip has not moved for {} (stuck at height {}, hash {})",
					fmt_stall_duration(*stalled_for), h, hash,
				),
				None => write!(
					f,
					"warning: node tip has not moved for {} (stuck at hash {})",
					fmt_stall_duration(*stalled_for), hash,
				),
			},
			Self::Recovered { height, hash, stalled_for } => match height {
				Some(h) => write!(
					f,
					"node tip changed again (height {}, hash {}, after {} stall)",
					h, hash, fmt_stall_duration(*stalled_for),
				),
				None => write!(
					f,
					"node tip changed again (hash {}, after {} stall)",
					hash, fmt_stall_duration(*stalled_for),
				),
			},
		}
	}
}

/// Bounds on the in-memory RPC and metadata caches held by [`ChainSource`],
/// preventing unbounded memory growth during long watchtower uptime or when
/// the node's tip stops advancing.
///
/// Pinned LOOK entries (`getblockchaininfo`, `getanchorstatus`, `getrawmempool`)
/// are kept for view consistency and accounted separately from the ordinary
/// cache budgets below.
pub const VIEW_CACHE_MOST: usize = 4_096;
pub const VIEW_CACHE_BYTES: usize = 16 * 1024 * 1024;
pub const POOL_CACHE_MOST: usize = 4_096;
pub const POOL_CACHE_BYTES: usize = 16 * 1024 * 1024;
pub const NAMED_CACHE_MOST: usize = 4_096;
pub const NAMED_CACHE_BYTES: usize = 32 * 1024 * 1024;
pub const PREFETCHED_CACHE_MOST: usize = 256;
pub const PREFETCHED_CACHE_BYTES: usize = 16 * 1024 * 1024;
pub const GONE_CACHE_MOST: usize = 16_384;
pub const SCANNED_CACHE_MOST: usize = 100_000;
pub const SCANNED_OUTPUTS_MOST: usize = 250_000;
pub const HEADERS_CACHE_MOST: usize = 100_000;
pub const VERIFIED_TX_BLOCKS_MOST: usize = 4_096;
pub const VERIFIED_TXIDS_MOST: usize = 250_000;
pub const CERTIFIED_CACHE_MOST: usize = 100_000;
pub const ACTIVE_TXS_MOST: usize = 65_536;

/// Maximum transactions prefetched in one finality chunk so neither
/// [`Memo::prefetched`] (`getblock`) nor [`Memo::view`] self-evicts before the
/// caller consumes the prefetched entries.
pub(crate) const FINALITY_PREFETCH_CHUNK: usize = BATCH_MOST;

/// What a pass over many items reads ahead of the chain, one window at a time:
/// the transactions of the item at hand and of as many after it as hold at most
/// [`FINALITY_PREFETCH_CHUNK`] distinct ones together, so each window is
/// consumed before the next is read.
pub(crate) struct FinalityWindows {
	items: Vec<Vec<Txid>>,
	/// The first item past the last window.
	next: usize,
}

impl FinalityWindows {
	/// `items`: the transactions each item of the pass reads, in its order.
	pub(crate) fn new(items: Vec<Vec<Txid>>) -> Self {
		Self { items, next: 0 }
	}

	/// The transactions to read ahead before item `i` is taken up; `None`
	/// while the last window covers it. An item that alone has more than a
	/// window holds has the first of them read ahead.
	pub(crate) fn at(&mut self, i: usize) -> Option<Vec<Txid>> {
		if i < self.next || i >= self.items.len() {
			return None;
		}
		let mut window: BTreeSet<Txid> = self.items[i].iter().copied().take(FINALITY_PREFETCH_CHUNK).collect();
		self.next = i + 1;
		for item in &self.items[i + 1..] {
			let new: BTreeSet<Txid> = item.iter().filter(|t| !window.contains(*t)).copied().collect();
			if window.len() + new.len() > FINALITY_PREFETCH_CHUNK {
				break;
			}
			window.extend(new);
			self.next += 1;
		}
		Some(window.into_iter().collect())
	}
}

fn json_approx_bytes(v: &Value) -> usize {
	let mut total = 0usize;
	let mut stack = vec![v];
	while let Some(cur) = stack.pop() {
		match cur {
			Value::Null | Value::Bool(_) | Value::Number(_) => total = total.saturating_add(16),
			Value::String(s) => total = total.saturating_add(s.len().saturating_add(24)),
			Value::Array(a) => {
				total = total.saturating_add(24);
				for item in a {
					stack.push(item);
				}
			},
			Value::Object(o) => {
				total = total.saturating_add(32);
				for (k, val) in o {
					total = total.saturating_add(k.len().saturating_add(24));
					stack.push(val);
				}
			},
		}
	}
	total
}

fn kept_approx_bytes(k: &str, a: &Kept) -> usize {
	let v = match a {
		Ok(val) => json_approx_bytes(val),
		Err((_, msg)) => msg.len().saturating_add(32),
	};
	// Charge for both the map key and the eviction ring key.
	k.len().saturating_mul(2).saturating_add(48).saturating_add(v)
}

fn value_entry_bytes(k: &str, v: &Value) -> usize {
	k.len().saturating_mul(2).saturating_add(48).saturating_add(json_approx_bytes(v))
}

fn is_pinned_view_key(k: &str) -> bool {
	k == "getblockchaininfo []" || k == "getanchorstatus []"
}

fn is_pinned_pool_key(k: &str) -> bool {
	k == "getrawmempool []"
}

/// Generation-tagged FIFO eviction ring: replacing or removing a key
/// invalidates prior queue entries so a re-inserted key is never prematurely
/// evicted by a stale queue record. Tracks approximate bytes of stale queue
/// entries so repeated replacement of large keys compacts promptly.
#[derive(Debug)]
struct FifoRing<K: Eq + std::hash::Hash + Clone> {
	order: VecDeque<(u64, K, usize)>,
	live: HashMap<K, (u64, usize)>,
	stale_bytes: usize,
	next_gen: u64,
}

impl<K: Eq + std::hash::Hash + Clone> Default for FifoRing<K> {
	fn default() -> Self {
		Self { order: VecDeque::new(), live: HashMap::new(), stale_bytes: 0, next_gen: 0 }
	}
}

const FIFO_STALE_BYTES_MAX: usize = 1024 * 1024;

impl<K: Eq + std::hash::Hash + Clone> FifoRing<K> {
	fn len(&self) -> usize {
		self.live.len()
	}

	fn push_sized(&mut self, k: K, key_bytes: usize) {
		self.next_gen = self.next_gen.wrapping_add(1);
		let g = self.next_gen;
		if let Some((_, old_bytes)) = self.live.remove(&k) {
			self.stale_bytes = self.stale_bytes.saturating_add(old_bytes);
		}
		self.live.insert(k.clone(), (g, key_bytes));
		self.order.push_back((g, k, key_bytes));
		self.maybe_compact();
	}

	fn push(&mut self, k: K) {
		self.push_sized(k, std::mem::size_of::<K>());
	}

	fn remove(&mut self, k: &K) {
		if let Some((_, old_bytes)) = self.live.remove(k) {
			self.stale_bytes = self.stale_bytes.saturating_add(old_bytes);
		}
		self.maybe_compact();
	}

	fn pop_oldest(&mut self) -> Option<K> {
		while let Some((g, k, bytes)) = self.order.pop_front() {
			if self.live.get(&k).is_some_and(|(cur, _)| *cur == g) {
				self.live.remove(&k);
				return Some(k);
			}
			self.stale_bytes = self.stale_bytes.saturating_sub(bytes);
		}
		self.stale_bytes = 0;
		None
	}

	fn clear(&mut self) {
		self.order.clear();
		self.live.clear();
		self.stale_bytes = 0;
	}

	fn maybe_compact(&mut self) {
		if self.stale_bytes > FIFO_STALE_BYTES_MAX || self.order.len() > self.live.len().saturating_mul(2).saturating_add(64) {
			let live = &self.live;
			self.order.retain(|(g, k, _)| live.get(k).is_some_and(|(cur, _)| *cur == *g));
			self.stale_bytes = 0;
		}
	}
}

/// The node, and the answers it gave in the view they were read in.
#[derive(Debug, Clone)]
pub struct ChainSource {
	client: Client,
	memo: Arc<Mutex<Memo>>,
	/// The anchor depth the operator asks for ([`ChainSource::anchor_depth`]).
	anchor_depth: Arc<AtomicU64>,
	/// The wallet's own floor under it ([`ChainSource::set_anchor_floor`]).
	anchor_floor: Arc<AtomicU64>,
	/// The most scripts one scan carries here: [`SCAN_WHOLE`] until the
	/// node's route refuses a scan of that many, then [`SCAN_MOST`]
	/// ([`ChainSource::coins_at`]).
	scan_most: Arc<AtomicU64>,
	#[cfg(test)]
	busy_patience: std::time::Duration,
}

/// How long a view stands, at most, before the source looks at the node again.
pub const VIEW_FOR: std::time::Duration = std::time::Duration::from_secs(1);

/// How long a look serves a command that reads only and asks to share the
/// view ([`ChainSource::share_view`]): a burst of such commands (a quote runs
/// several, one after the other) shares one look, so a wallet on a slow or far
/// link pays one round trip for the view rather than one a command. Every other
/// command looks when it starts, and a gap the wallet knows of (its own
/// broadcast, say) calls for a look at once.
pub const BURST_VIEW_FOR: std::time::Duration = std::time::Duration::from_secs(3);

/// The moments the chain may have moved without the wallet reading it: a
/// request to the operator, a pause, a broadcast. Each makes the next read
/// look at the view again ([`gap`]).
static GAPS: AtomicU64 = AtomicU64::new(0);

/// Something may have moved the chain: the next read of it looks at the
/// tip, the anchor status and the mempool again before it answers from what
/// it kept.
pub fn gap() {
	GAPS.fetch_add(1, Ordering::SeqCst);
}

/// How many gaps came since the program started: every request to the
/// operator is one ([`gap`]).
pub fn gaps() -> u64 {
	GAPS.load(Ordering::SeqCst)
}

/// The requests made of the operator since the program started, by call:
/// how many, and the milliseconds spent waiting for their answers. What tells
/// a slow step's wait for the operator from its own work.
static OPERATOR_CALLS: Mutex<BTreeMap<String, (u64, u64)>> = Mutex::new(BTreeMap::new());

/// A request to the operator's `call` took `took`.
pub fn operator_call(call: &str, took: std::time::Duration) {
	let mut m = OPERATOR_CALLS.lock().expect("the operator's calls");
	let e = m.entry(call.to_string()).or_default();
	e.0 += 1;
	e.1 += took.as_millis() as u64;
}

/// [`operator_call`]'s counts so far.
pub fn operator_calls() -> BTreeMap<String, (u64, u64)> {
	OPERATOR_CALLS.lock().expect("the operator's calls").clone()
}

/// The requests to the operator between `before` and `after`
/// ([`operator_calls`]): the milliseconds waited in all, and by call `[count,
/// ms]`.
pub fn operator_between(before: &BTreeMap<String, (u64, u64)>, after: &BTreeMap<String, (u64, u64)>) -> (u64, Value) {
	let mut total = 0;
	let mut by = serde_json::Map::new();
	for (k, (n, ms)) in after {
		let (n0, ms0) = before.get(k).copied().unwrap_or((0, 0));
		if n > &n0 {
			total += ms - ms0;
			by.insert(k.clone(), json!([n - n0, ms - ms0]));
		}
	}
	(total, Value::Object(by))
}

/// What fixes every answer kept for a view: the tip, the node's anchor
/// status, and the mempool's transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ViewKey {
	tip: String,
	anchors: String,
	mempool: Vec<String>,
}

/// An answer kept: the result, or the node's refusal (a transaction it does
/// not know, a height above the tip), which the same view gives again.
type Kept = Result<Value, (i64, String)>;

/// A block holding transactions of [`Memo::active_txs`].
#[derive(Debug)]
struct ActiveBlock {
	height: u64,
	/// How many of `active_txs` it holds.
	txs: usize,
	/// The count of looks ([`Memo::looks`]) when it was read, until the block
	/// is proven on the chain ending at `active_chain_tip`; `None` from then
	/// on.
	unproven_since: Option<u64>,
}

#[derive(Debug, Default)]
struct Memo {
	key: Option<ViewKey>,
	looked: Option<web_time::Instant>,
	gaps: u64,
	/// Whether the view has been looked at since the command started.
	looked_this_command: bool,
	/// The command started may answer from another command's look made
	/// within [`BURST_VIEW_FOR`].
	shared: bool,
	/// Answers fixed by the view.
	view: HashMap<String, Kept>,
	view_order: FifoRing<Arc<str>>,
	view_bytes: usize,
	/// Whether each transaction asked of [`ChainSource::gone`] can never
	/// return, in this view and its mempool: a walk back through parents
	/// off the chain reads each transaction once, however many coins rest on
	/// it.
	gone: HashMap<Txid, bool>,
	gone_order: FifoRing<Txid>,
	/// Answers fixed by the view's mempool as well (a mempool entry, an
	/// output looked up with the mempool's spends, a transaction in no
	/// block): dropped when the mempool changes, while what is fixed by the
	/// tip and the anchors alone stays ([`pooled`]).
	pool: HashMap<String, Kept>,
	pool_order: FifoRing<Arc<str>>,
	pool_bytes: usize,
	/// Answers fixed by what they name, whatever the view: a transaction's
	/// bytes by its id, a header's or a block's bytes by its hash, a script's
	/// address. Only what the node found (and, for raw blocks and headers,
	/// what decoded and verified against its hash, merkle root and witness
	/// commitment; for raw transactions, what decoded and verified against
	/// its txid) is kept so.
	named: HashMap<String, Value>,
	named_order: FifoRing<Arc<str>>,
	named_bytes: usize,
	/// Unverified answers to hash-addressed reads (`getblock`, raw
	/// `getblockheader`, raw `getrawtransaction`) prefetched in a batch
	/// ([`ChainSource::read_ahead`]): consumed once on read and moved to
	/// [`Memo::named`] only after decoding and hash verification succeed.
	prefetched: HashMap<String, Value>,
	prefetched_order: FifoRing<Arc<str>>,
	prefetched_bytes: usize,
	/// Answers the node may change while the view stands (its fee whitelist,
	/// rates and relay floor): kept within one command, between gaps.
	command: HashMap<String, Kept>,
	/// The answers [`Memo::command`] held when the last command ended: a
	/// command that shares that command's look ([`ChainSource::share_view`])
	/// shares them too.
	last_command: HashMap<String, Kept>,
	/// Whether the node takes a batch of calls in one request: unknown until
	/// one is tried; a proxy that takes one call at a time is asked one by one.
	/// Learnt only from an answer that says so ([`refuses_batch`]): a route
	/// that is busy, restarting or slow says nothing of batches.
	batch: Option<bool>,
	/// Methods the node refused in a batch although it takes batches (a
	/// proxy that allows some methods only on their own): asked alone.
	unbatched: std::collections::HashSet<String>,
	/// When the route last refused a batch or a method in one: after
	/// [`BATCH_AGAIN_AFTER`], batches are tried again ([`ChainSource::batch_again`]).
	refused_batch: Option<web_time::Instant>,
	/// Requests made of the node, and reads answered from what was kept.
	asked: u64,
	kept: u64,
	/// The requests made of the node one read at a time, by method: what a
	/// command's cost names when it made many ([`ChainSource::asked_by_method`]).
	alone: BTreeMap<String, u64>,
	/// Legacy blocks the node reported certified by the committee, by hash. A block's
	/// certificate is judged against the stake state its parent leaves, so every
	/// node answers alike for that hash, and the committee's countersignatures
	/// it counts are only ever added: once certified, a block of that hash stays
	/// certified. Whether it is still in the active chain is read in each view
	/// (by height, in [`ChainSource::finality`]), so a reorganisation of any
	/// depth is seen as before; only the header's re-read is spared.
	certified: std::collections::HashSet<BlockHash>,
	certified_order: FifoRing<BlockHash>,
	/// Blocks observed via verified verbose `getblockheader` to use explicit
	/// PoS finality (`!posfinal.is_null()`). When the live tip reports a
	/// node-global non-operational explicit-finality state (such as
	/// `escapestall: true`), every explicit block reports
	/// `chain_operational: false` and resolves as unfinalized without
	/// per-block header re-reads.
	explicit_blocks: std::collections::HashSet<BlockHash>,
	explicit_blocks_order: FifoRing<BlockHash>,
	/// Confirmed transactions verified on the active chain ending at
	/// `active_chain_tip`, retained across mempool churn, view refreshes, and
	/// verified hash-chained tip extensions (with exact fork-point eviction on
	/// reorganisations).
	active_chain_tip: Option<(u64, BlockHash)>,
	active_txs: HashMap<Txid, (BlockHash, u64)>,
	active_txs_order: FifoRing<Txid>,
	/// The blocks of `active_txs`, exactly those holding at least one of them
	/// (so the bound on `active_txs` bounds this too). The node answers from
	/// the chain it follows at that moment, which may already be another than
	/// the view's, so each block is unproven until its height is read again
	/// together with a later look ([`ChainSource::prove_active_txs`]).
	active_blocks: HashMap<BlockHash, ActiveBlock>,
	/// How many looks were made ([`ChainSource::look_with`]).
	looks: u64,
	/// Highest height `> 0` in `active_txs` whose raw header had an all-zero
	/// `prev_blockhash` (a header that commits to no parent): ancestry proofs
	/// never reach below this floor.
	active_unlinked_above: Option<u64>,
	/// Each block header read for its times, by hash: its median time and
	/// its parent's hash. Neither changes for a hash, whatever the active
	/// chain is (whether the block is in it is read in each view, by its
	/// transaction's confirmations), so each is read once.
	headers: HashMap<BlockHash, (u32, Option<BlockHash>)>,
	headers_order: FifoRing<BlockHash>,
	/// Verified header and transaction IDs of blocks checked via
	/// [`ChainSource::raw_block`] for transaction inclusion, keyed by block
	/// hash. Immutable once verified, so repeated checks across views need
	/// neither re-fetch the block nor keep its raw hex in [`Memo::named`].
	verified_tx_blocks: HashMap<BlockHash, (BlockHeader, std::collections::HashSet<Txid>)>,
	verified_tx_blocks_order: FifoRing<BlockHash>,
	verified_txids_count: usize,
	/// What each block read by a search of the chain pays and spends, by its
	/// hash ([`BlockSeen`]). Neither changes for a hash, whatever the active
	/// chain is; which blocks are in it is read in each view, from the hash
	/// at the top of a search down through each block's parent
	/// ([`ChainSource::seen_range`]). So a block is read and decoded once for
	/// every search that crosses it, in every later command too: a wallet with
	/// hundreds of coins resting on outputs spent long ago searched the same
	/// blocks once for each coin, in each command. The wallet keeps them in
	/// its store as well ([`ChainSource::seen_to_keep`]), so a new session
	/// reads only the blocks it has not seen; at most [`SEEN_MOST`].
	seen: HashMap<BlockHash, Arc<BlockSeen>>,
	/// Highest block height currently held in [`Memo::seen`], updated on
	/// inserts and evictions so searches can detect warm indexes near the tip.
	seen_max_height: Option<u64>,
	/// The blocks of [`Memo::seen`] read since the wallet last kept them.
	unkept: Vec<BlockHash>,
	/// Blocks decoded from the node's bytes ([`ChainSource::blocks_decoded`]).
	decoded: u64,
	/// What each script scanned for in this view's set of unspent outputs
	/// pays there (outpoint and height), whether found or not. A scan reads
	/// the set at the tip, so its answer for a script stands until the tip
	/// or the anchor status moves, when it is dropped with every answer of
	/// the view, and carried into the next view where the blocks between
	/// leave it standing ([`Memo::carried`]): a later scan for scripts all
	/// scanned before is answered from here, and one for some new ones scans
	/// only those.
	scanned: HashMap<Script, Vec<(OutPoint, u64)>>,
	scanned_order: FifoRing<Script>,
	scanned_outputs_count: usize,
	/// The block at whose tip each answer of [`Memo::scanned`] was read (the
	/// scan's `bestblock`, or the tip it was carried to): only an answer read
	/// at the view's own tip is carried to the next view.
	scanned_at: HashMap<Script, BlockHash>,
	/// What the views before scanned, when the tip moved and the anchor
	/// status did not: carried into the new view, script by script, where the
	/// blocks between pay nothing to the script and spend none of what it
	/// found ([`ChainSource::carry_scanned`]).
	carried: Option<Carried>,
	/// Scripts every scan carries beside the ones asked for
	/// ([`ChainSource::scan_also`]).
	also: Vec<Script>,
	/// Counts each drop of the view's answers: what tells a scan answered in
	/// one view from one answered in the next.
	view_drops: u64,
	/// How many scans of the set this source asked the node for, and how many
	/// scripts' answers it carried into a later view ([`ChainSource::scans`]).
	scans: u64,
	carried_count: u64,
	/// Tip-progress state kept across [`ChainSource::drop_view`] calls so a
	/// stalled node still triggers warnings even if passes drop the view.
	tip_observed_hash: Option<String>,
	tip_observed_height: Option<u64>,
	tip_observed_since: Option<web_time::Instant>,
	tip_stall_warned_at: Option<web_time::Instant>,
	tip_recovered: Option<(Option<u64>, String, std::time::Duration)>,
	/// Tests only: the source is held still ([`ChainSource::held_still`]).
	#[cfg(test)]
	still: Option<Still>,
}

/// Tests only: what holds a source still ([`ChainSource::held_still`]). It
/// counts only the gaps its own test calls for, never those other tests'
/// requests to an operator count in the process ([`GAPS`]), and its clock
/// stands until its test moves it. A test that counts a source's requests
/// then counts the same whatever else runs and however loaded the machine.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
struct Still {
	gaps: u64,
	now: Option<web_time::Instant>,
}

impl Memo {
	/// The gaps come so far ([`gaps`]); a source held still counts its own.
	fn gaps_now(&self) -> u64 {
		#[cfg(test)]
		if let Some(s) = self.still {
			return s.gaps;
		}
		GAPS.load(Ordering::SeqCst)
	}

	/// The instant now, on the source's clock.
	fn now(&self) -> web_time::Instant {
		#[cfg(test)]
		if let Some(now) = self.still.and_then(|s| s.now) {
			return now;
		}
		web_time::Instant::now()
	}

	/// How long ago `t` was, on the source's clock.
	fn since(&self, t: web_time::Instant) -> std::time::Duration {
		#[cfg(test)]
		if let Some(now) = self.still.and_then(|s| s.now) {
			return now.saturating_duration_since(t);
		}
		t.elapsed()
	}
}

/// What a view scanned, kept past it ([`Memo::carried`]): its tip, that
/// tip's height, the node's anchor status then, and each script's answer.
#[derive(Debug)]
struct Carried {
	tip: BlockHash,
	height: u64,
	anchors: String,
	scanned: HashMap<Script, Vec<(OutPoint, u64)>>,
}

/// The most blocks a scan's answers are carried across ([`ChainSource::carry_scanned`]):
/// past them the set is scanned again.
pub const CARRY_MOST: u64 = 120;

/// What a block pays and spends, as a search of the chain needs it: a short
/// digest ([`digest`]) of each output's script and of each input's outpoint;
/// the block's height; and its parent, which links the blocks of a search to
/// the hash at its top. A digest only says where to look: a block whose
/// digests match what a search looks for is read again and its transactions
/// compared in full, so a digest that matches by chance costs one read and
/// never a wrong answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BlockSeen {
	prev: BlockHash,
	height: u64,
	pays: Box<[u64]>,
	spends: Box<[u64]>,
}

/// The most blocks the wallet keeps a [`BlockSeen`] of, in memory and in its
/// store: 100,000, about 69 days of one-minute blocks. A block of ten
/// outputs and ten inputs costs about 315 bytes in the store and 200 to 330
/// bytes in memory, so the index holds some 30 MB at the bound, and more
/// where blocks are larger. Past it, the blocks of the
/// lowest heights are dropped first ([`ChainSource::seen_to_keep`]); a search
/// below them reads them again.
pub const SEEN_MOST: usize = 100_000;

/// The most off-chain headers [`ChainSource::fork_height`] walks before
/// giving up so a corrupt RPC reporting huge heights cannot spin forever.
pub const FORK_WALK_MAX: usize = SEEN_MOST;

/// The merkle root of `block`'s transactions, by their txids, as a header
/// commits to it (an odd last node paired with itself); `None` for an empty
/// block or a mutated merkle tree with duplicate adjacent hashes at any level
/// (CVE-2012-2459).
fn merkle_root(block: &Block) -> Option<elements::TxMerkleNode> {
	sequentia_ext::merkle_root(block)
}

/// The first eight bytes of the SHA-256 of `bytes`, as a number.
fn digest(bytes: &[u8]) -> u64 {
	use elements::hashes::{sha256, Hash};
	let h = sha256::Hash::hash(bytes);
	u64::from_le_bytes(h.to_byte_array()[..8].try_into().expect("eight bytes"))
}

/// [`digest`] of an output's script.
fn script_digest(script: &Script) -> u64 {
	digest(script.as_bytes())
}

/// [`digest`] of an outpoint, as a transaction's input serialises it.
fn outpoint_digest(o: &OutPoint) -> u64 {
	digest(&elements::encode::serialize(o))
}

impl BlockSeen {
	fn of(block: &Block, height: u64) -> BlockSeen {
		let mut pays = vec![];
		let mut spends = vec![];
		for tx in &block.txdata {
			pays.extend(tx.output.iter().map(|o| script_digest(&o.script_pubkey)));
			spends.extend(tx.input.iter().map(|i| outpoint_digest(&i.previous_output)));
		}
		pays.sort_unstable();
		pays.dedup();
		spends.sort_unstable();
		spends.dedup();
		BlockSeen { prev: block.header.prev_blockhash, height, pays: pays.into(), spends: spends.into() }
	}

	fn may_pay(&self, d: u64) -> bool {
		self.pays.binary_search(&d).is_ok()
	}

	fn may_spend(&self, d: u64) -> bool {
		self.spends.binary_search(&d).is_ok()
	}
}

/// A [`BlockSeen`] as the wallet's store keeps it: the block's hash, height
/// and parent, and its digests, eight bytes each, little-endian.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenRow {
	pub hash: BlockHash,
	pub height: u64,
	pub prev: BlockHash,
	pub pays: Vec<u8>,
	pub spends: Vec<u8>,
}

impl SeenRow {
	fn of(hash: BlockHash, b: &BlockSeen) -> SeenRow {
		let bytes = |d: &[u64]| d.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
		SeenRow { hash, height: b.height, prev: b.prev, pays: bytes(&b.pays), spends: bytes(&b.spends) }
	}

	/// The summary the row keeps; `None` for a row whose digests are not a
	/// whole number of eight bytes or not in order (a store damaged or of
	/// another kind): the block is then read again.
	fn seen(&self) -> Option<BlockSeen> {
		if self.prev == self.hash {
			return None;
		}
		let digests = |b: &[u8]| -> Option<Box<[u64]>> {
			if b.len() % 8 != 0 {
				return None;
			}
			let d: Vec<u64> = b.chunks(8).map(|c| u64::from_le_bytes(c.try_into().expect("eight bytes"))).collect();
			d.windows(2).all(|w| w[0] < w[1]).then(|| d.into())
		};
		Some(BlockSeen { prev: self.prev, height: self.height, pays: digests(&self.pays)?, spends: digests(&self.spends)? })
	}
}

impl Memo {
	// A conflict can arise or clear without a change of tip or anchor.
	fn forget_proofs(&mut self) {
		let mut dropped = Vec::new();
		for (k, a) in &self.view {
			if k.starts_with("getblockheader ") && matches!(a, Ok(v) if !v["posfinal"].is_null()) {
				dropped.push(k.clone());
			}
		}
		for k in dropped {
			self.remove_view(&k);
		}
		// Whether a transaction is gone rests on such proofs: the end of an
		// escape stall makes a conflicting spend final with no block added.
		if !self.explicit_blocks.is_empty() {
			self.clear_gone();
		}
	}

	fn insert_view(&mut self, k: String, a: Kept) {
		if is_pinned_view_key(&k) {
			self.view.insert(k, a);
			return;
		}
		let size = kept_approx_bytes(&k, &a);
		if size > VIEW_CACHE_BYTES / 2 {
			self.remove_view(&k);
			return;
		}
		let key_len = k.len();
		let ring_key: Arc<str> = Arc::from(k.as_str());
		if let Some(old) = self.view.insert(k.clone(), a) {
			self.view_bytes = self.view_bytes.saturating_sub(kept_approx_bytes(&k, &old));
		}
		self.view_bytes = self.view_bytes.saturating_add(size);
		self.view_order.push_sized(ring_key, key_len);
		while self.view_order.len() > VIEW_CACHE_MOST || self.view_bytes > VIEW_CACHE_BYTES {
			let Some(oldest) = self.view_order.pop_oldest() else { break };
			if let Some(removed) = self.view.remove(oldest.as_ref()) {
				self.view_bytes = self.view_bytes.saturating_sub(kept_approx_bytes(&oldest, &removed));
			}
		}
	}

	fn remove_view(&mut self, k: &str) {
		if let Some(removed) = self.view.remove(k) {
			if !is_pinned_view_key(k) {
				self.view_bytes = self.view_bytes.saturating_sub(kept_approx_bytes(k, &removed));
				self.view_order.remove(&Arc::<str>::from(k));
			}
		}
	}

	/// Drops the raw answers of `scans` (each by its read's key, with the
	/// block it names) that are not of the tip the view stands at now: a scan
	/// answered as the view moved may be kept in the new view though it read
	/// the set before it.
	fn remove_scans_off_tip(&mut self, scans: &[(String, Option<BlockHash>)]) {
		let tip = self.key.as_ref().and_then(|k| BlockHash::from_str(&k.tip).ok());
		for (k, best) in scans {
			if best.is_none() || *best != tip {
				self.remove_view(k);
			}
		}
	}

	fn clear_view(&mut self) {
		self.view.clear();
		self.view_order.clear();
		self.view_bytes = 0;
	}

	fn insert_pool(&mut self, k: String, a: Kept) {
		if is_pinned_pool_key(&k) {
			self.pool.insert(k, a);
			return;
		}
		let size = kept_approx_bytes(&k, &a);
		if size > POOL_CACHE_BYTES / 2 {
			self.remove_pool(&k);
			return;
		}
		let key_len = k.len();
		let ring_key: Arc<str> = Arc::from(k.as_str());
		if let Some(old) = self.pool.insert(k.clone(), a) {
			self.pool_bytes = self.pool_bytes.saturating_sub(kept_approx_bytes(&k, &old));
		}
		self.pool_bytes = self.pool_bytes.saturating_add(size);
		self.pool_order.push_sized(ring_key, key_len);
		while self.pool_order.len() > POOL_CACHE_MOST || self.pool_bytes > POOL_CACHE_BYTES {
			let Some(oldest) = self.pool_order.pop_oldest() else { break };
			if let Some(removed) = self.pool.remove(oldest.as_ref()) {
				self.pool_bytes = self.pool_bytes.saturating_sub(kept_approx_bytes(&oldest, &removed));
			}
		}
	}

	fn remove_pool(&mut self, k: &str) {
		if let Some(removed) = self.pool.remove(k) {
			if !is_pinned_pool_key(k) {
				self.pool_bytes = self.pool_bytes.saturating_sub(kept_approx_bytes(k, &removed));
				self.pool_order.remove(&Arc::<str>::from(k));
			}
		}
	}

	fn clear_pool(&mut self) {
		self.pool.clear();
		self.pool_order.clear();
		self.pool_bytes = 0;
	}

	fn insert_named(&mut self, k: String, v: Value) {
		let size = value_entry_bytes(&k, &v);
		if size > NAMED_CACHE_BYTES / 2 {
			self.remove_named(&k);
			return;
		}
		let key_len = k.len();
		let ring_key: Arc<str> = Arc::from(k.as_str());
		if let Some(old) = self.named.insert(k.clone(), v) {
			self.named_bytes = self.named_bytes.saturating_sub(value_entry_bytes(&k, &old));
		}
		self.named_bytes = self.named_bytes.saturating_add(size);
		self.named_order.push_sized(ring_key, key_len);
		while self.named.len() > NAMED_CACHE_MOST || self.named_bytes > NAMED_CACHE_BYTES {
			let Some(oldest) = self.named_order.pop_oldest() else { break };
			if let Some(removed) = self.named.remove(oldest.as_ref()) {
				self.named_bytes = self.named_bytes.saturating_sub(value_entry_bytes(&oldest, &removed));
			}
		}
	}

	fn remove_named(&mut self, k: &str) {
		if let Some(removed) = self.named.remove(k) {
			self.named_bytes = self.named_bytes.saturating_sub(value_entry_bytes(k, &removed));
			self.named_order.remove(&Arc::<str>::from(k));
		}
	}

	fn insert_prefetched(&mut self, k: String, v: Value) {
		let size = value_entry_bytes(&k, &v);
		if size > PREFETCHED_CACHE_BYTES / 2 {
			self.take_prefetched(&k);
			return;
		}
		let key_len = k.len();
		let ring_key: Arc<str> = Arc::from(k.as_str());
		if let Some(old) = self.prefetched.insert(k.clone(), v) {
			self.prefetched_bytes = self.prefetched_bytes.saturating_sub(value_entry_bytes(&k, &old));
		}
		self.prefetched_bytes = self.prefetched_bytes.saturating_add(size);
		self.prefetched_order.push_sized(ring_key, key_len);
		while self.prefetched.len() > PREFETCHED_CACHE_MOST || self.prefetched_bytes > PREFETCHED_CACHE_BYTES {
			let Some(oldest) = self.prefetched_order.pop_oldest() else { break };
			if let Some(removed) = self.prefetched.remove(oldest.as_ref()) {
				self.prefetched_bytes = self.prefetched_bytes.saturating_sub(value_entry_bytes(&oldest, &removed));
			}
		}
	}

	fn take_prefetched(&mut self, k: &str) -> Option<Value> {
		let removed = self.prefetched.remove(k)?;
		self.prefetched_bytes = self.prefetched_bytes.saturating_sub(value_entry_bytes(k, &removed));
		self.prefetched_order.remove(&Arc::<str>::from(k));
		Some(removed)
	}

	fn clear_prefetched(&mut self) {
		self.prefetched.clear();
		self.prefetched_order.clear();
		self.prefetched_bytes = 0;
	}

	fn insert_gone(&mut self, id: Txid, g: bool) {
		self.gone.insert(id, g);
		self.gone_order.push(id);
		while self.gone.len() > GONE_CACHE_MOST {
			let Some(oldest) = self.gone_order.pop_oldest() else { break };
			self.gone.remove(&oldest);
		}
	}

	fn clear_gone(&mut self) {
		self.gone.clear();
		self.gone_order.clear();
	}

	fn insert_certified(&mut self, hash: BlockHash) {
		if self.certified.insert(hash) {
			self.certified_order.push(hash);
			while self.certified.len() > CERTIFIED_CACHE_MOST {
				let Some(oldest) = self.certified_order.pop_oldest() else { break };
				self.certified.remove(&oldest);
			}
		}
	}

	fn insert_explicit_block(&mut self, hash: BlockHash) {
		if self.explicit_blocks.insert(hash) {
			self.explicit_blocks_order.push(hash);
			while self.explicit_blocks.len() > CERTIFIED_CACHE_MOST {
				let Some(oldest) = self.explicit_blocks_order.pop_oldest() else { break };
				self.explicit_blocks.remove(&oldest);
			}
		}
	}

	fn remove_explicit_block(&mut self, hash: &BlockHash) {
		if self.explicit_blocks.remove(hash) {
			self.explicit_blocks_order.remove(hash);
		}
	}

	fn clear_explicit_blocks(&mut self) {
		self.explicit_blocks.clear();
		self.explicit_blocks_order.clear();
	}

	/// Keeps where `txid` is, as read in the view of `tip` since the look
	/// numbered `look`.
	fn insert_active_tx(&mut self, tip: (u64, BlockHash), txid: Txid, hash: BlockHash, height: u64, linked: bool, look: u64) {
		if self.active_chain_tip != Some(tip) {
			self.clear_active_txs();
			self.active_chain_tip = Some(tip);
		}
		self.remove_active_tx(&txid);
		if height > 0 && !linked {
			self.active_unlinked_above = Some(self.active_unlinked_above.map_or(height, |cur| cur.max(height)));
		}
		// A block proven on the chain ending at `tip` stays so, whichever of
		// its transactions is read.
		self.active_blocks.entry(hash)
			.or_insert(ActiveBlock { height, txs: 0, unproven_since: (hash != tip.1).then_some(look) })
			.txs += 1;
		self.active_txs.insert(txid, (hash, height));
		self.active_txs_order.push(txid);
		while self.active_txs.len() > ACTIVE_TXS_MOST {
			let Some(oldest) = self.active_txs_order.pop_oldest() else { break };
			self.evict_active_tx(&oldest);
		}
	}

	/// Forgets where `txid` is, and its block once it holds no other.
	fn remove_active_tx(&mut self, txid: &Txid) {
		let Some((hash, _)) = self.active_txs.remove(txid) else { return };
		self.active_txs_order.remove(txid);
		if let Some(b) = self.active_blocks.get_mut(&hash) {
			b.txs -= 1;
			if b.txs == 0 {
				self.active_blocks.remove(&hash);
			}
		}
	}

	/// [`Self::remove_active_tx`] to make room. When its block is not proven,
	/// what the view keeps of where it is goes with it: nothing would have it
	/// read again.
	fn evict_active_tx(&mut self, txid: &Txid) {
		let unproven = self.active_txs.get(txid)
			.and_then(|(hash, _)| self.active_blocks.get(hash).map(|b| (*hash, b)))
			.filter(|(_, b)| b.unproven_since.is_some())
			.map(|(hash, b)| (hash, b.height));
		if let Some((hash, height)) = unproven {
			self.remove_view(&ChainSource::read_key("getrawtransaction", &[json!(txid.to_string()), json!(true)]));
			self.remove_view(&ChainSource::read_key("getblockheader", &[json!(hash.to_string()), json!(true)]));
			self.remove_view(&ChainSource::read_key("getblockhash", &[json!(height)]));
		}
		self.remove_active_tx(txid);
	}

	fn clear_active_txs(&mut self) {
		self.active_chain_tip = None;
		self.active_blocks.clear();
		self.active_txs.clear();
		self.active_txs_order.clear();
		self.active_unlinked_above = None;
	}

	fn insert_header(&mut self, hash: BlockHash, val: (u32, Option<BlockHash>)) {
		self.headers.insert(hash, val);
		self.headers_order.push(hash);
		while self.headers.len() > HEADERS_CACHE_MOST {
			let Some(oldest) = self.headers_order.pop_oldest() else { break };
			self.headers.remove(&oldest);
		}
	}

	fn insert_verified_tx_block(&mut self, hash: BlockHash, hdr: BlockHeader, txids: std::collections::HashSet<Txid>) {
		let count = txids.len();
		if count > VERIFIED_TXIDS_MOST {
			if let Some((_, old)) = self.verified_tx_blocks.remove(&hash) {
				self.verified_txids_count = self.verified_txids_count.saturating_sub(old.len());
				self.verified_tx_blocks_order.remove(&hash);
			}
			return;
		}
		if let Some((_, old)) = self.verified_tx_blocks.insert(hash, (hdr, txids)) {
			self.verified_txids_count = self.verified_txids_count.saturating_sub(old.len());
		}
		self.verified_txids_count = self.verified_txids_count.saturating_add(count);
		self.verified_tx_blocks_order.push(hash);
		while self.verified_tx_blocks.len() > VERIFIED_TX_BLOCKS_MOST || self.verified_txids_count > VERIFIED_TXIDS_MOST {
			let Some(oldest) = self.verified_tx_blocks_order.pop_oldest() else { break };
			if let Some((_, removed)) = self.verified_tx_blocks.remove(&oldest) {
				self.verified_txids_count = self.verified_txids_count.saturating_sub(removed.len());
			}
		}
	}

	fn insert_scanned(&mut self, script: Script, found: Vec<(OutPoint, u64)>, tip: Option<BlockHash>) {
		let count = found.len();
		if count > SCANNED_OUTPUTS_MOST {
			if let Some(old) = self.scanned.remove(&script) {
				self.scanned_outputs_count = self.scanned_outputs_count.saturating_sub(old.len());
				self.scanned_at.remove(&script);
				self.scanned_order.remove(&script);
			}
			return;
		}
		if let Some(old) = self.scanned.insert(script.clone(), found) {
			self.scanned_outputs_count = self.scanned_outputs_count.saturating_sub(old.len());
		}
		self.scanned_outputs_count = self.scanned_outputs_count.saturating_add(count);
		match tip {
			Some(t) => { self.scanned_at.insert(script.clone(), t); },
			None => { self.scanned_at.remove(&script); },
		}
		self.scanned_order.push(script);
		while self.scanned.len() > SCANNED_CACHE_MOST || self.scanned_outputs_count > SCANNED_OUTPUTS_MOST {
			let Some(oldest) = self.scanned_order.pop_oldest() else { break };
			if let Some(removed) = self.scanned.remove(&oldest) {
				self.scanned_outputs_count = self.scanned_outputs_count.saturating_sub(removed.len());
				self.scanned_at.remove(&oldest);
			}
		}
	}

	fn clear_scanned(&mut self) {
		self.scanned.clear();
		self.scanned_at.clear();
		self.scanned_order.clear();
		self.scanned_outputs_count = 0;
	}

	fn prune_seen_in_memory(&mut self) {
		if self.seen.len() <= SEEN_MOST {
			return;
		}
		let mut entries: Vec<(u64, BlockHash)> = self.seen.iter().map(|(h, b)| (b.height, *h)).collect();
		let drop = self.seen.len() - SEEN_MOST * 9 / 10;
		entries.select_nth_unstable(drop);
		for (_, h) in &entries[..drop] {
			self.seen.remove(h);
		}
		self.seen_max_height = self.seen.values().map(|b| b.height).max();
		let seen = &self.seen;
		self.unkept.retain(|h| seen.contains_key(h));
	}

	fn note_tip(&mut self, info: &Kept) {
		let Ok(v) = info else { return };
		let Some(hash) = v["bestblockhash"].as_str().filter(|s| !s.is_empty()) else { return };
		let height = v["blocks"].as_u64();
		let now = self.now();
		match self.tip_observed_hash.as_deref() {
			Some(prev) if prev == hash => {
				if self.tip_observed_height.is_none() {
					self.tip_observed_height = height;
				}
			},
			Some(_) => {
				if self.tip_stall_warned_at.is_some() {
					let stalled_for = self.tip_observed_since.map_or(std::time::Duration::ZERO, |t| self.since(t));
					self.tip_recovered = Some((height, hash.to_string(), stalled_for));
				}
				self.tip_observed_hash = Some(hash.to_string());
				self.tip_observed_height = height;
				self.tip_observed_since = Some(now);
				self.tip_stall_warned_at = None;
			},
			None => {
				self.tip_observed_hash = Some(hash.to_string());
				self.tip_observed_height = height;
				self.tip_observed_since = Some(now);
				self.tip_stall_warned_at = None;
			},
		}
	}
}

/// The reads a look at the view makes.
/// The three calls that define a view, in order: `getrawmempool` before
/// `getblockchaininfo` so a block mining a mempool spend between the two calls
/// advances `tip` (clearing `Memo::view`) rather than pairing an old tip with a
/// post-mine mempool.
const LOOK: [&str; 3] = ["getrawmempool", "getanchorstatus", "getblockchaininfo"];

/// The most calls one batch carries: the testnet's RPC proxy refuses a
/// batch of more.
pub const BATCH_MOST: usize = 64;

/// The most scripts one scan of the set of unspent outputs carries where the
/// node's route takes no more: the testnet's public node proxy refuses a
/// `scantxoutset` of more descriptors (`-32602`), so there a scan of more is
/// made in parts ([`ChainSource::coins_at`]).
pub const SCAN_MOST: usize = 256;

/// The most scripts one scan carries where the node's route takes them: a
/// node's own RPC (a program next to its node) reads its whole set of
/// unspent outputs once for any number of scripts, so a wallet of thousands
/// of on-chain scripts scans in one request rather than one a
/// [`SCAN_MOST`]. Each scan holds the node's one scan slot, which every
/// client of the node waits on. A request of this many descriptors is about
/// a megabyte.
pub const SCAN_WHOLE: usize = 20_000;

/// Whether `e` is a route's refusal of a scan for its size (the public
/// proxy's `-32602`, or an HTTP refusal of the request), after which the scan
/// is made again in parts of [`SCAN_MOST`]. The node itself refuses no
/// number of scripts; a node busy with another scan is not a refusal, nor is
/// a route that is busy, restarting or out of time ([`transient_status`]).
fn scan_too_large(e: &RpcError) -> bool {
	match e {
		RpcError::Rpc { code, message } => !busy(*code, message) && matches!(*code, -32602 | -32600),
		RpcError::Http { status, .. } => (400..500).contains(status) && !transient_status(*status),
		_ => false,
	}
}

/// Whether an HTTP status says the route could not answer now, not what it
/// makes of the request: a gateway or a proxy restarting or out of upstream
/// slots (5xx), a rate limit (429), a request that ran out of time (408), a
/// credential refused while a restarted node's cookie is read again (401).
pub(crate) fn transient_status(status: i32) -> bool {
	status >= 500 || matches!(status, 401 | 408 | 429)
}

/// Whether a batch's failure says that the route takes no batch, or not one
/// carrying these calls: a well-formed answer that is not a list (a proxy
/// that takes one call at a time answers a list with one error, `-32600`; one
/// that allows a method only alone, `-32601`), or a refusal of the request
/// itself (4xx). A route that is busy, restarting, rate limited or out of
/// time ([`transient_status`]), or unreachable, says nothing of batches: that
/// batch's reads are made alone, and the next batch is tried as before.
fn refuses_batch(e: &RpcError) -> bool {
	match e {
		RpcError::Http { status, body } => {
			if transient_status(*status) {
				return false;
			}
			if (400..500).contains(status) {
				return true;
			}
			serde_json::from_str::<Value>(body).is_ok()
		},
		_ => false,
	}
}

/// How long a route's refusal of batches is taken as its answer: a proxy
/// can change, and a refusal learnt from an answer that only looked like one
/// should not cost a wallet its batches until it restarts. A route that does
/// refuse them costs one request a period.
pub const BATCH_AGAIN_AFTER: std::time::Duration = std::time::Duration::from_secs(600);

/// How a read is kept.
enum Keep {
	/// Whatever the view, once the node found it: its answer is fixed by the
	/// id or hash it names.
	Named,
	/// Fixed by the view.
	View,
	/// Within one command, between gaps.
	Command,
	/// Never: a broadcast, and anything not named.
	Never,
}

/// Whether a `Keep::Named` read returns hash-addressed raw bytes that must be
/// decoded and verified against the requested hash or txid before entering
/// [`Memo::named`].
fn needs_hash_check(method: &str, params: &[Value]) -> bool {
	match method {
		"getrawtransaction" if params.len() == 1 => true,
		"getblockheader" if params.len() == 2 && params[1] == json!(false) => true,
		"getblock" if params.len() == 2 && params[1] == json!(0) => true,
		_ => false,
	}
}

fn keep_of(method: &str, params: &[Value]) -> Keep {
	// The bytes of a transaction or a block, a header's serialisation, a
	// script's address: what the id, hash or script names, whichever chain.
	match method {
		"getrawtransaction" if params.len() == 1 => return Keep::Named,
		"getblockheader" if params.len() == 2 && params[1] == json!(false) => return Keep::Named,
		"getblock" if params.len() == 2 && params[1] == json!(0) => return Keep::Named,
		"decodescript" | "validateaddress" => return Keep::Named,
		_ => {},
	}
	match method {
		"getblockchaininfo" | "getblockhash" | "getblockheader" | "getblock" | "getrawtransaction" | "gettxout" | "scantxoutset"
		| "getrawmempool" | "getmempoolentry" | "getanchorstatus" | "decodescript" | "validateaddress" | "getsupervisedassets" => Keep::View,
		"getfeeexchangerates" | "dumpassetlabels" | "getmempoolinfo" => Keep::Command,
		_ => Keep::Never,
	}
}

/// Whether the answer `a` to the read keyed `k` ([`ChainSource::read_key`])
/// depends on the mempool, not only on the tip and the anchors: the mempool
/// itself and its entries, an output looked up with the mempool's spends,
/// and a transaction the node holds in no block (or does not hold, while one
/// could enter the mempool).
fn pooled(k: &str, a: &Kept) -> bool {
	let method = k.split(' ').next().unwrap_or("");
	match method {
		"getrawmempool" | "getmempoolentry" => true,
		"gettxout" => k.ends_with(",true]"),
		"getrawtransaction" => match a {
			Ok(v) if k.ends_with(",true]") => !v["blockhash"].is_string(),
			Ok(_) => false,
			Err(_) => true,
		},
		_ => false,
	}
}

/// Whether the node refused a read only because it is busy: it runs one scan
/// of its set of unspent outputs at a time, for every client it has, and
/// refuses another while one runs; a proxy in front of it refuses a call
/// while its upstream slots are full or the scans before it run long ("…;
/// try again", HTTP 503), or for its rate limit. That says nothing of the
/// chain.
fn busy(code: i64, message: &str) -> bool {
	(code == -8 && message.starts_with("Scan already in progress")) || slow_down(code, message)
		|| (code == -32000 && message.ends_with("try again"))
}

/// Whether a proxy in front of the node refused a call for its rate limit,
/// which counts every call of a batch: the call is made again after a
/// pause, and says nothing of the chain.
fn slow_down(code: i64, message: &str) -> bool {
	code == -32000 && message.contains("slow down")
}

/// Whether a batch was refused whole because the node or the proxy in front
/// of it is busy ([`busy`]: its rate limit, its upstream slots full),
/// answered with one error for the whole batch.
fn batch_busy(e: &RpcError) -> bool {
	match e {
		RpcError::Rpc { code, message } => busy(*code, message),
		RpcError::Http { body, .. } => body.contains("slow down") || serde_json::from_str::<Value>(body).is_ok_and(|v|
			busy(v["error"]["code"].as_i64().unwrap_or(0), v["error"]["message"].as_str().unwrap_or(""))),
		_ => false,
	}
}

/// How long a read waits for the node to be free of another client's scan.
pub const BUSY_PATIENCE: std::time::Duration = std::time::Duration::from_secs(120);

fn kept_of(r: Result<Value, RpcError>) -> Result<Kept, RpcError> {
	match r {
		Ok(v) => Ok(Ok(v)),
		// Busy or warming up (-28) is no answer of the view: never kept.
		Err(RpcError::Rpc { code, message }) if busy(code, &message) || code == -28 => Err(RpcError::Rpc { code, message }),
		Err(RpcError::Rpc { code, message }) => Ok(Err((code, message))),
		Err(e) => Err(e),
	}
}

fn answer_of(k: &Kept) -> Result<Value, RpcError> {
	k.clone().map_err(|(code, message)| RpcError::Rpc { code, message })
}

fn decode<T: elements::encode::Decodable>(what: &'static str, hex: &str) -> Result<T, RpcError> {
	let bytes = unhex(hex).map_err(|e| RpcError::Decode { what, error: e.to_string() })?;
	elements::encode::deserialize(&bytes).map_err(|e| RpcError::Decode { what, error: e.to_string() })
}

fn node(e: RpcError) -> Error {
	Error::Node(e.to_string())
}

fn not_found(e: &RpcError) -> bool {
	match e {
		RpcError::Rpc { code, message } if busy(*code, message) => false,
		RpcError::Rpc { code: -5 | -8, .. } => true,
		_ => false,
	}
}

/// The anchor depth an operator that publishes `published` asks for: its
/// own, or [`ANCHOR_DEPTH`] when it publishes none. What the wallet counts is
/// this or its own floor, whichever is deeper
/// ([`ChainSource::follow_anchor_depth`]).
pub fn anchor_depth_of(published: Option<u64>) -> u64 {
	published.unwrap_or(ANCHOR_DEPTH)
}

/// The wallet's own floor under the anchor depth, on the chain the node
/// names `chain_name`, with `set` the floor its user set, if any:
/// [`MAIN_ANCHOR_FLOOR`] on the main chain and 0 on any other, or the user's
/// where that is deeper. A user's floor only ever deepens it: nothing set
/// in a store takes a wallet on the main chain below its one block.
pub fn anchor_floor_of(chain_name: &str, set: Option<u64>) -> u64 {
	let own = if chain_name == MAIN_CHAIN { MAIN_ANCHOR_FLOOR } else { 0 };
	own.max(set.unwrap_or(0))
}

/// Maximum windowed walk attempts before falling back to a single
/// [`ChainSource::seen_range`] call when consecutive windows encounter
/// mid-search reorganisations.
const WINDOW_ATTEMPTS: usize = 2;

/// Control flow returned by a [`ChainSource::walk_seen_windows`] visitor.
enum WalkStep {
	Continue,
	Done,
}

/// Outcome of an anchored windowed walk ([`ChainSource::walk_seen_windows_anchored`]).
enum AnchoredWalk<S> {
	/// Every visited block belongs to one unbroken chain hanging from the
	/// required anchor (when one is given).
	Complete(S, Option<(u64, BlockHash)>),
	/// No block was present at or above `from` (the chain shortened mid-view).
	Empty,
	/// The first block at `from` did not hang from the required anchor.
	AnchorMismatch,
}

/// How many blocks below the tip [`ChainSource::latest_final_ref`] looks
/// for a reference final block when the tip itself is not yet final.
const FINAL_REF_LOOKBACK: u64 = 16;

/// Finality health of the active chain at its tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FinalitySteady {
	/// A legacy chain without explicit finality proofs: monotonicity rests on
	/// no rollback and an unchanged [`ChainSource::anchor_word`].
	Legacy,
	/// An explicit-finality chain whose tip reports a standing anchor path,
	/// an operational chain, and no unresolved conflict.
	Explicit,
	/// An explicit-finality chain with an unresolved conflict, a non-standing
	/// anchor path, or an unoperational chain: every base must be checked in full.
	Unsteady,
}

/// Snapshot of a node-global non-operational explicit-finality tip state
/// (`escapestall == true`, `peers_synced == false`, or `anchorstatus == "standing"`
/// with `chain_operational == false`) with no unresolved conflict, under which
/// every post-activation explicit header reports `chain_operational == false`
/// and resolves deterministically as unfinalized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TipUnoperational {
	pub escape_stall: Option<bool>,
	pub peers_synced: Option<bool>,
	pub anchor_status: Option<String>,
	pub unresolved_conflict: Option<bool>,
	pub pos_final: Option<bool>,
	pub proof_height: Option<i64>,
	pub anchor_depth: Option<i64>,
}

fn zero_block_hash() -> BlockHash {
	use elements::hashes::Hash as _;
	BlockHash::all_zeros()
}

/// Whether the header `v` reports that state. An unresolved conflict, or a
/// header that does not say there is none, is not one: each block's own header
/// is read then.
fn header_node_unoperational(v: &Value) -> bool {
	!v["posfinal"].is_null()
		&& v["unresolvedconflict"].as_bool() == Some(false)
		&& matches!(HeaderFinality::from_header(v), HeaderFinality::Explicit { finalized: false, .. })
		&& (v["escapestall"].as_bool() == Some(true)
			|| v["peers_synced"].as_bool() == Some(false)
			|| (v["anchorstatus"].as_str() == Some("standing")
				&& v["chain_operational"].as_bool() == Some(false)))
}

impl ChainSource {
	/// The node at `url`, authenticated with `user` and `password`, or with
	/// its cookie file when `cookie` is given.
	pub fn new(url: &str, user: Option<&str>, password: Option<&str>, cookie: Option<&str>) -> ChainSource {
		let auth = match (cookie, user, password) {
			(Some(c), _, _) => Auth::CookieFile(c.into()),
			(None, Some(u), Some(p)) => Auth::UserPass(u.into(), p.into()),
			(None, Some(u), None) => Auth::UserPass(u.into(), String::new()),
			(None, None, _) => Auth::UserPass(String::new(), String::new()),
		};
		ChainSource {
			client: Client::new(url, auth).with_timeout(60), memo: Arc::new(Mutex::new(Memo::default())),
			anchor_depth: Arc::new(AtomicU64::new(ANCHOR_DEPTH)),
			anchor_floor: Arc::new(AtomicU64::new(0)),
			scan_most: Arc::new(AtomicU64::new(SCAN_WHOLE as u64)),
			#[cfg(test)]
			busy_patience: BUSY_PATIENCE,
		}
	}

	fn busy_patience(&self) -> std::time::Duration {
		#[cfg(test)]
		{ self.busy_patience }
		#[cfg(not(test))]
		{ BUSY_PATIENCE }
	}

	#[cfg(test)]
	fn with_busy_patience(mut self, patience: std::time::Duration) -> Self {
		self.busy_patience = patience;
		self
	}

	/// Tests only: the source held still ([`Still`]), its clock standing at
	/// the moment it is held.
	#[cfg(test)]
	pub(crate) fn held_still(self) -> Self {
		self.memo.lock().expect("the chain memo").still = Some(Still { gaps: 0, now: Some(web_time::Instant::now()) });
		self
	}

	/// Tests only: isolates this source from process-wide operator gaps while
	/// keeping the real wall clock running (for tests that verify view-window
	/// timing against a slow node).
	#[cfg(test)]
	fn with_own_gaps(self) -> Self {
		self.memo.lock().expect("the chain memo").still = Some(Still { gaps: 0, now: None });
		self
	}

	/// Tests only: a gap ([`gap`]) for a source held still.
	#[cfg(test)]
	pub(crate) fn still_gap(&self) {
		self.memo.lock().expect("the chain memo").still.as_mut().expect("a source held still").gaps += 1;
	}

	/// Tests only: moves the clock of a source held still on by `d`.
	#[cfg(test)]
	fn still_pass(&self, d: std::time::Duration) {
		let mut m = self.memo.lock().expect("the chain memo");
		let now = m.still.as_mut().expect("a source held still").now.as_mut().expect("a frozen clock");
		*now += d;
	}

	/// The Bitcoin blocks that must bury a certified block's anchor for the
	/// wallet to call it final: the operator's, once
	/// [`ChainSource::follow_anchor_depth`] has read it, and [`ANCHOR_DEPTH`]
	/// until then.
	pub fn anchor_depth(&self) -> u64 {
		self.anchor_depth.load(Ordering::SeqCst).max(self.anchor_floor())
	}

	/// The wallet's own floor under the anchor depth: 0 until it is set.
	pub fn anchor_floor(&self) -> u64 {
		self.anchor_floor.load(Ordering::SeqCst)
	}

	/// Sets the wallet's own floor under the anchor depth
	/// ([`anchor_floor_of`]): from now on finality counts at least `floor`
	/// Bitcoin blocks on a block's anchor, whatever the operator publishes
	/// now or later. Every clone of the source keeps to it.
	pub fn set_anchor_floor(&self, floor: u64) {
		self.anchor_floor.store(floor, Ordering::SeqCst);
	}

	/// Follows the anchor depth an operator publishes (`published`, its
	/// `info`'s `finality.anchor_depth`), and returns the depth finality
	/// counts from now on: the operator's ([`ANCHOR_DEPTH`] when it publishes
	/// none), or the wallet's own floor where that is deeper. The operator
	/// raises the depth and never takes it under the floor. Every clone of
	/// the source follows it.
	pub fn follow_anchor_depth(&self, published: Option<u64>) -> u64 {
		self.anchor_depth.store(anchor_depth_of(published), Ordering::SeqCst);
		self.anchor_depth()
	}

	pub fn client(&self) -> &Client {
		&self.client
	}

	/// A command starts: the view is looked at again before the first read
	/// answers, and what the node may change while it stands is read again
	/// (see the [module documentation](self)).
	pub fn new_command(&self) {
		let mut m = self.memo.lock().expect("the chain memo");
		m.looked_this_command = false;
		m.forget_proofs();
		m.shared = false;
		m.last_command = std::mem::take(&mut m.command);
	}

	/// Lets the command just started answer from another command's look made
	/// within [`BURST_VIEW_FOR`]: for a command that reads only, of a caller
	/// that runs it as one of a burst.
	pub fn share_view(&self) {
		let mut m = self.memo.lock().expect("the chain memo");
		m.shared = true;
		// The node's rates and whitelist read with that look, as the look
		// itself: while it serves (no gap since, younger than the burst's
		// window), so do they.
		if !Self::look_due(&m) {
			m.command = std::mem::take(&mut m.last_command);
		}
	}


	/// Drops all view-scoped answers cached in [`Memo`] (`view`, `pool`,
	/// `gone`, `scanned`, `scanned_at`, `carried`, `key`, `looked`) without
	/// disturbing immutable entries (`named`, `certified`, `headers`, `seen`).
	/// The next read looks at the node again and fetches fresh answers even
	/// when the tip hash has not changed.
	pub fn drop_view(&self) {
		let mut m = self.memo.lock().expect("the chain memo");
		m.key = None;
		m.looked = None;
		m.clear_view();
		m.clear_prefetched();
		m.clear_pool();
		m.clear_gone();
		m.clear_scanned();
		m.clear_active_txs();
		m.clear_explicit_blocks();
		m.carried = None;
		m.view_drops += 1;
	}

	/// Checks whether the node's chain tip has stopped advancing for at least
	/// `warn_after` (repeating at most once every `repeat_every`), or has just
	/// recovered after a prior stalled-tip warning.
	pub fn take_tip_stall_notice(
		&self,
		warn_after: std::time::Duration,
		repeat_every: std::time::Duration,
	) -> Option<TipStallNotice> {
		let mut guard = self.memo.lock().expect("the chain memo");
		let m = &mut *guard;
		let hash = m.tip_observed_hash.clone()?;
		let since = m.tip_observed_since?;
		let stalled_for = m.since(since);
		if stalled_for >= warn_after {
			// If the current tip has already stalled again, discard any older
			// unconsumed recovery notice and report the active stall.
			m.tip_recovered = None;
			if m.tip_stall_warned_at.is_some_and(|last| m.since(last) < repeat_every) {
				return None;
			}
			let notice = TipStallNotice::Stalled {
				height: m.tip_observed_height,
				hash,
				stalled_for,
			};
			m.tip_stall_warned_at = Some(m.now());
			return Some(notice);
		}
		if let Some((height, hash, prev_stalled)) = m.tip_recovered.take() {
			return Some(TipStallNotice::Recovered { height, hash, stalled_for: prev_stalled });
		}
		None
	}

	/// The requests this source made of the node (a batch is one), and the
	/// reads it answered from what it kept for the view, since it was made.
	pub fn calls(&self) -> (u64, u64) {
		let m = self.memo.lock().expect("the chain memo");
		(m.asked, m.kept)
	}

	/// The requests made of the node one read at a time since the source was
	/// made, by method (a batch, a look and a broadcast are not among them).
	pub fn asked_by_method(&self) -> BTreeMap<String, u64> {
		self.memo.lock().expect("the chain memo").alone.clone()
	}

	/// Whether the view is to be looked at again before the next answer: the
	/// command has just started (unless it shares the view and the last look
	/// is younger than [`BURST_VIEW_FOR`]), a gap came, or a second passed
	/// since the command's look.
	fn look_due(m: &Memo) -> bool {
		let window = if m.looked_this_command { VIEW_FOR } else if m.shared { BURST_VIEW_FOR } else { return true };
		!(m.gaps == m.gaps_now() && m.looked.is_some_and(|t| m.since(t) < window))
	}

	/// Looks at the view again when it is due ([`Self::look_due`]): the tip,
	/// the anchor status and the mempool. A change to any drops every answer
	/// kept.
	fn look(&self, m: &mut Memo) -> Result<(), RpcError> {
		self.look_with(m, &[]).map(|_| ())
	}

	/// [`Self::look`], with `reads` asked in the same request where the node
	/// takes a batch (and where it is not yet known whether it does): a look
	/// then costs no request of its own, which over a proxy that answers each
	/// request after a round trip halves a command's requests. Their answers
	/// come back when they were asked with the look (read at the same moment as
	/// the view they are kept for), `None` when no look was due or the node
	/// takes no batch, and the caller asks them itself.
	fn look_with(&self, m: &mut Memo, reads: &[(String, Vec<Value>)]) -> Result<Option<Vec<Result<Value, RpcError>>>, RpcError> {
		if !Self::look_due(m) {
			return Ok(None);
		}
		let gaps = m.gaps_now();
		if m.gaps != gaps {
			m.command.clear();
		}
		// One request where the node takes a batch, three where it does not.
		let mut calls: Vec<(String, Vec<Value>)> = LOOK.map(|c| (c.to_string(), vec![])).to_vec();
		calls.extend(reads.iter().cloned());
		let mut extra = None;
		Self::batch_again(m);
		let batched = match m.batch {
			Some(false) => None,
			_ => match self.batch_patiently(&calls) {
				Ok(mut a) if a.len() == calls.len() => {
					m.asked += 1;
					m.batch = Some(true);
					let rest = a.split_off(3);
					let info = kept_of(a.pop().expect("three"))?;
					let anchors = kept_of(a.pop().expect("three"))?;
					let pool = kept_of(a.pop().expect("three"))?;
					extra = Some(rest);
					Some((info, anchors, pool))
				},
				Err(RpcError::Transport(e)) => return Err(RpcError::Transport(e)),
				// A route busy, restarting or out of time: this look is made
				// alone, the reads are the caller's to ask, and what is known
				// of batches stands.
				Err(e) if !refuses_batch(&e) => {
					m.asked += 1;
					None
				},
				// The node took the look alone before: what it carried was
				// refused. One read carried alone is a method the node takes
				// only on its own, asked so from now on; the look is made
				// again, and the reads are the caller's to ask.
				_ if !reads.is_empty() && m.batch == Some(true) => {
					m.asked += 1;
					if reads.len() == 1 {
						m.unbatched.insert(reads[0].0.clone());
						m.refused_batch = Some(m.now());
					}
					return self.look_with(m, &[]).map(|_| None);
				},
				_ => {
					m.asked += 1;
					m.batch = Some(false);
					m.refused_batch = Some(m.now());
					None
				},
			},
		};
		let (info, anchors, pool) = match batched {
			Some(t) => t,
			None => {
				m.asked += 3;
				let pool = kept_of(self.client.call::<Value>("getrawmempool", &[]))?;
				let anchors = kept_of(self.client.call::<Value>("getanchorstatus", &[]))?;
				let info = kept_of(self.client.call::<Value>("getblockchaininfo", &[]))?;
				(info, anchors, pool)
			},
		};
		let tip = match &info {
			Ok(v) => v["bestblockhash"].as_str().unwrap_or("").to_string(),
			Err((c, e)) => format!("refused {} {}", c, e),
		};
		let anchors_word = match &anchors {
			Ok(v) => format!("{} {}", v["validateanchor"], v["anchorstatus"]),
			Err((c, e)) => format!("refused {} {}", c, e),
		};
		let mut mempool: Vec<String> = match &pool {
			Ok(v) => v.as_array().cloned().unwrap_or_default().iter().filter_map(|t| t.as_str().map(String::from)).collect(),
			Err((c, e)) => vec![format!("refused {} {}", c, e)],
		};
		mempool.sort();
		let key = ViewKey { tip, anchors: anchors_word, mempool };
		m.note_tip(&info);
		let clear_active = m.key.as_ref().is_some_and(|k| k.anchors != key.anchors);
		match &m.key {
			// The same tip and anchors, another mempool: only what the mempool
			// fixes is read again. On a busy chain the mempool changes between
			// nearly every two looks, and the headers and confirmed
			// transactions a command reads stay as they were.
			Some(k) if k.tip == key.tip && k.anchors == key.anchors => if k.mempool != key.mempool { m.clear_pool(); m.clear_gone() },
			_ => {
				let carried = Self::carried_of(m, &key);
				m.clear_view();
				m.clear_prefetched();
				m.clear_scanned();
				if clear_active {
					m.clear_active_txs();
				}
				m.carried = carried;
				m.view_drops += 1;
				m.clear_pool();
				m.clear_gone();
			},
		}
		m.forget_proofs();
		m.key = Some(key);
		m.insert_view(Self::read_key("getblockchaininfo", &[]), info);
		m.insert_view(Self::read_key("getanchorstatus", &[]), anchors);
		m.insert_pool(Self::read_key("getrawmempool", &[]), pool);
		m.looked = Some(m.now());
		m.looked_this_command = true;
		m.looks += 1;
		m.gaps = gaps;
		Ok(extra)
	}

	/// What the view `m` stands in keeps of its scans for the view `next`
	/// (a new tip): each answer read at the old tip, with that tip and its
	/// height. Nothing when the node's anchor status changed (a parent chain
	/// it can no longer follow is not a chain that only grew), and the
	/// answers an older view kept when this one scanned nothing.
	fn carried_of(m: &mut Memo, next: &ViewKey) -> Option<Carried> {
		let old = m.key.as_ref()?;
		if old.anchors != next.anchors {
			return None;
		}
		let kept = m.carried.take().filter(|c| c.anchors == next.anchors);
		let (Ok(tip), Some(height)) = (BlockHash::from_str(&old.tip), m.view.get(&Self::read_key("getblockchaininfo", &[]))
			.and_then(|a| a.as_ref().ok()).and_then(|v| v["blocks"].as_u64())) else { return kept };
		let scanned: HashMap<Script, Vec<(OutPoint, u64)>> = m.scanned.iter()
			.filter(|(s, _)| m.scanned_at.get(*s) == Some(&tip)).map(|(s, f)| (s.clone(), f.clone())).collect();
		if scanned.is_empty() {
			return kept;
		}
		Some(Carried { tip, height, anchors: old.anchors.clone(), scanned })
	}

	/// Carries what an earlier view scanned (`c`) into the view that stood
	/// when `drops` was read: each script's answer, where no block between
	/// that view's tip and this one's pays the script or spends an output it
	/// found ([`BlockSeen`]: a digest that matches by chance drops an answer,
	/// never keeps a wrong one). Such a block leaves the script's unspent
	/// outputs as they were, so the answer stands. Only along a chain that
	/// grew from that tip, by [`CARRY_MOST`] blocks at most, with the node's
	/// anchor status as it was: after a reorganisation of any depth, an
	/// anchor-driven one included, nothing is carried and the set is scanned
	/// again. Carries nothing when the view moved meanwhile.
	fn carry_scanned(&self, c: Carried, drops: u64) {
		let Ok(tip) = self.tip() else { return };
		if tip.height <= c.height || tip.height - c.height > CARRY_MOST {
			return;
		}
		let Ok(range) = self.seen_range(c.height + 1, tip.height) else { return };
		let grew = range.len() as u64 == tip.height - c.height && range.first().is_some_and(|(_, _, b)| b.prev == c.tip)
			&& range.last().is_some_and(|(h, hash, _)| *h == tip.height && *hash == tip.hash);
		if !grew {
			return;
		}
		let kept: Vec<(Script, Vec<(OutPoint, u64)>)> = c.scanned.into_iter().filter(|(s, found)| {
			let d = script_digest(s);
			!range.iter().any(|(_, _, b)| b.may_pay(d) || found.iter().any(|(op, _)| b.may_spend(outpoint_digest(op))))
		}).collect();
		let mut m = self.memo.lock().expect("the chain memo");
		if m.view_drops != drops || m.key.as_ref().is_none_or(|k| k.anchors != c.anchors || k.tip != tip.hash.to_string()) {
			return;
		}
		m.carried_count += kept.len() as u64;
		for (s, found) in kept {
			if !m.scanned.contains_key(&s) {
				m.insert_scanned(s, found, Some(tip.hash));
			}
		}
	}

	/// Scripts every scan of the set of unspent outputs carries from now on,
	/// beside the ones it is made for: what the wallet will ask of the set in
	/// any view (each exit's path, its on-chain windows). The node reads its
	/// whole set for a scan whatever it looks for, so the first scan of a
	/// view answers them all, and the next reads of them in that view ask
	/// the node nothing. Replaces the last call's scripts.
	pub fn scan_also(&self, scripts: Vec<Script>) {
		let mut scripts = scripts;
		scripts.sort();
		scripts.dedup();
		self.memo.lock().expect("the chain memo").also = scripts;
	}

	/// Whether `script` already has a cached scan result in the current view.
	pub fn is_scanned(&self, script: &Script) -> bool {
		self.memo.lock().expect("the chain memo").scanned.contains_key(script)
	}

	/// How many scans of the set of unspent outputs this source made (a scan
	/// in parts counts each part), and how many scripts' answers it carried
	/// into a later view instead of scanning for them again.
	pub fn scans(&self) -> (u64, u64) {
		let m = self.memo.lock().expect("the chain memo");
		(m.scans, m.carried_count)
	}

	fn read_key(method: &str, params: &[Value]) -> String {
		format!("{} {}", method, Value::Array(params.to_vec()))
	}

	/// One call of the node: answered from what the view keeps when the read
	/// is one the view fixes and was made in it, else asked of the node.
	fn read(&self, method: &str, params: &[Value]) -> Result<Value, RpcError> {
		let keep = keep_of(method, params);
		if matches!(keep, Keep::Never) {
			// A broadcast changes the mempool: the next read looks again,
			// whatever window the view stands in.
			let r = self.ask(method, params);
			let mut m = self.memo.lock().expect("the chain memo");
			m.asked += 1;
			m.looked = None;
			return r;
		}
		let k = Self::read_key(method, params);
		let verify_named = needs_hash_check(method, params);
		{
			let mut m = self.memo.lock().expect("the chain memo");
			// What an id or a hash names, found before, needs no look: no
			// view changes it.
			if matches!(keep, Keep::Named) {
				if let Some(v) = m.named.get(&k).cloned() {
					m.kept += 1;
					return Ok(v);
				}
				if verify_named {
					if let Some(v) = m.take_prefetched(&k) {
						m.kept += 1;
						return Ok(v);
					}
				}
			}
			// What is kept within a command needs no look either, only that
			// no gap came since it was read.
			if matches!(keep, Keep::Command) {
				if m.gaps != m.gaps_now() {
					m.command.clear();
				}
				if let Some(a) = m.command.get(&k).cloned() {
					m.kept += 1;
					return answer_of(&a);
				}
			}
			// A look that is due carries the read in its own request, unless
			// the node takes the read only on its own. The three reads of the
			// look are its own answers.
			// A read the view already holds goes in no look: the look alone
			// says whether that answer still stands.
			let held = m.view.contains_key(&k) || m.pool.contains_key(&k);
			let carried: Vec<(String, Vec<Value>)> = if held || m.batch != Some(true) || m.unbatched.contains(method) || LOOK.contains(&method) {
				vec![]
			} else {
				vec![(method.to_string(), params.to_vec())]
			};
			match self.look_with(&mut m, &carried)?.filter(|_| !carried.is_empty()) {
				Some(mut answers) => {
					if let Ok(a) = kept_of(answers.pop().expect("the read")) {
						if !(verify_named && a.is_ok()) {
							Self::keep(&mut m, &keep, k, &a);
						}
						return answer_of(&a);
					}
				},
				None => {
					let found = match keep {
						Keep::Named | Keep::View => m.view.get(&k).or_else(|| m.pool.get(&k)).cloned(),
						_ => m.command.get(&k).cloned(),
					};
					if let Some(a) = found {
						m.kept += 1;
						return answer_of(&a);
					}
				},
			}
		}
		let a = kept_of(self.ask(method, params))?;
		let mut m = self.memo.lock().expect("the chain memo");
		m.asked += 1;
		*m.alone.entry(method.to_string()).or_default() += 1;
		if !(verify_named && a.is_ok()) {
			Self::keep(&mut m, &keep, k, &a);
		}
		answer_of(&a)
	}

	/// Keeps `a`, the answer to the read `k`, as `keep` says.
	fn keep(m: &mut Memo, keep: &Keep, k: String, a: &Kept) {
		match (keep, a) {
			(Keep::Named, Ok(v)) => { m.insert_named(k, v.clone()); },
			(Keep::Named | Keep::View, _) if pooled(&k, a) => { m.insert_pool(k, a.clone()); },
			(Keep::Named | Keep::View, _) => { m.insert_view(k, a.clone()); },
			_ => { m.command.insert(k, a.clone()); },
		}
	}

	/// Reads a hash-addressed `Keep::Named` RPC (`getblock`, raw
	/// `getblockheader`, raw `getrawtransaction`), running `verify` before
	/// inserting the raw response into [`Memo::named`]. On any decode or hash
	/// verification error, nothing is kept in [`Memo::named`] (any poisoned
	/// entry already present is removed) and unverified [`Memo::prefetched`]
	/// entries are dropped so a subsequent retry queries the node cleanly.
	fn read_verified<T>(
		&self,
		method: &str,
		params: &[Value],
		verify: impl FnOnce(&Value) -> Result<T, RpcError>,
	) -> Result<T, RpcError> {
		let k = Self::read_key(method, params);
		let cached = {
			let mut m = self.memo.lock().expect("the chain memo");
			m.named.get(&k).cloned().inspect(|_| { m.kept += 1; })
		};
		let (val, from_named) = match cached {
			Some(v) => (v, true),
			None => (self.read(method, params)?, false),
		};
		match verify(&val) {
			Ok(parsed) => {
				if !from_named {
					self.memo.lock().expect("the chain memo").insert_named(k, val);
				}
				Ok(parsed)
			},
			Err(e) => {
				let mut m = self.memo.lock().expect("the chain memo");
				m.remove_named(&k);
				m.clear_prefetched();
				Err(e)
			},
		}
	}

	/// One batch of calls to the node; while a proxy in front of it refuses
	/// the batch as busy ([`batch_busy`]), the batch waits and is sent again,
	/// for [`BUSY_PATIENCE`] at most, as [`Self::ask`] does for one call.
	fn batch_patiently(&self, calls: &[(String, Vec<Value>)]) -> Result<Vec<Result<Value, RpcError>>, RpcError> {
		let start = web_time::Instant::now();
		let patience = self.busy_patience();
		let mut pause = std::time::Duration::from_millis(250);
		loop {
			match self.client.batch(calls) {
				Err(e) if batch_busy(&e) && start.elapsed() < patience => {
					sequentia_ext::platform::sleep(pause);
					pause = (pause * 2).min(std::time::Duration::from_secs(2));
				},
				r => return r,
			}
		}
	}

	/// One call to the node. While the node is busy with another client's
	/// scan of its set of unspent outputs ([`busy`]), the call waits for it
	/// and is made again, for [`BUSY_PATIENCE`] at most: two wallets, or two
	/// commands of one wallet, share a node.
	fn ask(&self, method: &str, params: &[Value]) -> Result<Value, RpcError> {
		let start = web_time::Instant::now();
		let patience = self.busy_patience();
		let mut pause = std::time::Duration::from_millis(50);
		loop {
			match self.client.call::<Value>(method, params) {
				Err(RpcError::Rpc { code, message }) if busy(code, &message) && start.elapsed() < patience => {
					sequentia_ext::platform::sleep(pause);
					pause = (pause * 2).min(std::time::Duration::from_secs(1));
				},
				r => return r,
			}
		}
	}

	/// Reads `reads` of the node at once, where it takes a batch (one request
	/// for up to [`BATCH_MOST`] of them), into what the view keeps; the reads
	/// a command then makes are answered from it. Where it takes none, or the
	/// batch fails, nothing is kept and each read is made on its own when it
	/// comes: a read ahead changes no answer, only how many requests make it.
	fn read_ahead(&self, reads: Vec<(String, Vec<Value>)>) {
		let mut m = self.memo.lock().expect("the chain memo");
		Self::batch_again(&mut m);
		if m.batch == Some(false) {
			drop(m);
			let _ = self.look(&mut self.memo.lock().expect("the chain memo"));
			return;
		}
		// Whether the node takes a batch is learnt from a look alone.
		if m.batch.is_none() && self.look(&mut m).is_err() {
			return;
		}
		if m.batch == Some(false) {
			return;
		}
		let due = Self::look_due(&m);
		let mut seen = std::collections::HashSet::new();
		let todo: Vec<(String, Vec<Value>)> = reads.into_iter().filter(|(method, params)| {
			let k = Self::read_key(method, params);
			// A look that is due may drop what the view keeps: read it again
			// in the same request.
			let kept = m.named.contains_key(&k) || (!due && (m.prefetched.contains_key(&k) || m.view.contains_key(&k) || m.pool.contains_key(&k) || m.command.contains_key(&k)));
			!matches!(keep_of(method, params), Keep::Never) && !m.unbatched.contains(method) && !kept && seen.insert(k)
		}).collect();
		let mut rest: &[(String, Vec<Value>)] = &todo;
		if due {
			// The look carries the first reads, within one batch's calls.
			let first = rest.len().min(BATCH_MOST - LOOK.len());
			match self.look_with(&mut m, &rest[..first]) {
				Ok(Some(answers)) => {
					Self::keep_all(&mut m, &rest[..first], answers);
					rest = &rest[first..];
				},
				Ok(None) if m.batch == Some(true) => {},
				_ => return,
			}
		}
		if rest.len() < 2 {
			return;
		}
		drop(m);
		for chunk in rest.chunks(BATCH_MOST) {
			let answers = self.batch_patiently(chunk);
			let mut m = self.memo.lock().expect("the chain memo");
			m.asked += 1;
			match answers {
				Ok(answers) => {
					m.batch = Some(true);
					Self::keep_all(&mut m, chunk, answers);
				},
				// A route busy, restarting or out of time: the reads are made
				// alone as they come, and the next read ahead batches again.
				Err(e) if !refuses_batch(&e) => return,
				Err(_) => {
					m.batch = Some(false);
					m.refused_batch = Some(m.now());
					return;
				},
			}
		}
	}

	/// Forgets a route's refusal of batches, and of methods in one, once it
	/// is [`BATCH_AGAIN_AFTER`] old: the next look tries a batch again.
	fn batch_again(m: &mut Memo) {
		if m.refused_batch.is_some_and(|t| m.since(t) >= BATCH_AGAIN_AFTER) {
			m.refused_batch = None;
			m.unbatched.clear();
			if m.batch == Some(false) {
				m.batch = None;
			}
		}
	}

	/// Keeps the answers to `reads`, each as its read is kept; a node busy
	/// with another scan gave no answer, and none is kept for it.
	fn keep_all(m: &mut Memo, reads: &[(String, Vec<Value>)], answers: Vec<Result<Value, RpcError>>) {
		for ((method, params), a) in reads.iter().zip(answers) {
			let Ok(a) = kept_of(a) else { continue };
			let k = Self::read_key(method, params);
			if needs_hash_check(method, params) {
				if let Ok(v) = a {
					m.insert_prefetched(k, v);
					continue;
				}
			}
			Self::keep(m, &keep_of(method, params), k, &a);
		}
	}

	/// Reads ahead what [`Self::finality`] and [`Self::median_time_at`] read
	/// of each of `txids` (its bytes, where it is, its block's header, its
	/// height's hash)
	/// and of the tip, in two batches ([`Self::read_ahead`]); and, for each
	/// of `outpoints`, whether it is unspent ([`Self::unspent`]).
	pub fn read_ahead_of(&self, txids: &[Txid], outpoints: &[OutPoint]) {
		let Ok(info) = self.info() else { return };
		let tip = json!(info.best_block_hash.to_string());
		let mut first = vec![("getblockheader".to_string(), vec![tip.clone(), json!(true)]), ("getblockheader".to_string(), vec![tip, json!(false)])];
		first.extend(txids.iter().map(|t| ("getrawtransaction".to_string(), vec![json!(t.to_string()), json!(true)])));
		first.extend(txids.iter().map(|t| ("getrawtransaction".to_string(), vec![json!(t.to_string())])));
		first.extend(outpoints.iter().map(|o| ("gettxout".to_string(), vec![json!(o.txid.to_string()), json!(o.vout), json!(true)])));
		self.read_ahead(first);
		self.read_ahead_tx_blocks(&info, txids);
	}

	/// Reads ahead what [`Self::finality`] and [`Self::whereabouts`] read of
	/// each of `txids` (its block location, verbose header, unverified block
	/// bytes, and height's hash) and of the tip, in two batches
	/// ([`Self::read_ahead`]), without fetching raw transaction hex or
	/// outpoints when the caller already holds the base transactions locally.
	pub fn read_ahead_finality(&self, txids: &[Txid]) {
		if txids.is_empty() {
			return;
		}
		let Ok(info) = self.info() else { return };
		let tip_struct = Tip {
			height: info.blocks,
			hash: info.best_block_hash,
			median_time: info.median_time.min(u32::MAX as u64) as u32,
		};
		let _ = self.reconcile_active_txs(&tip_struct);
		if self.prove_active_txs(&tip_struct).is_err() {
			return;
		}
		let tip = json!(info.best_block_hash.to_string());
		let mut first = vec![
			("getblockheader".to_string(), vec![tip.clone(), json!(true)]),
			("getblockheader".to_string(), vec![tip, json!(false)]),
		];
		let (uncached_txids, cached_blocks) = {
			let m = self.memo.lock().expect("the chain memo");
			let active_valid = m.key.as_ref().is_some_and(|k| k.tip == tip_struct.hash.to_string())
				&& m.active_chain_tip == Some((tip_struct.height, tip_struct.hash));
			let mut uncached = Vec::new();
			let mut blocks = Vec::new();
			let mut seen_blocks = std::collections::HashSet::new();
			for t in txids {
				if active_valid && let Some(&(bh, _)) = m.active_txs.get(t) {
					if seen_blocks.insert(bh) {
						blocks.push(bh);
					}
				} else {
					uncached.push(*t);
				}
			}
			(uncached, blocks)
		};
		first.extend(uncached_txids.iter().map(|t| ("getrawtransaction".to_string(), vec![json!(t.to_string()), json!(true)])));
		self.read_ahead(first);
		let unop = self.tip_is_node_unoperational().unwrap_or(false);
		if !cached_blocks.is_empty() {
			let extra = {
				let m = self.memo.lock().expect("the chain memo");
				let mut reads = Vec::new();
				for bh in cached_blocks {
					let need_proof = !m.certified.contains(&bh) && !(unop && m.explicit_blocks.contains(&bh));
					if !need_proof {
						continue;
					}
					let bh_s = bh.to_string();
					reads.push(("getblockheader".to_string(), vec![json!(bh_s.clone()), json!(true)]));
					if !m.verified_tx_blocks.contains_key(&bh) {
						reads.push(("getblockheader".to_string(), vec![json!(bh_s), json!(false)]));
					}
				}
				reads
			};
			if !extra.is_empty() {
				self.read_ahead(extra);
			}
		}
		if !uncached_txids.is_empty() {
			self.read_ahead_tx_blocks(&info, &uncached_txids);
		}
	}

	fn read_ahead_tx_blocks(&self, info: &BlockchainInfo, txids: &[Txid]) {
		if self.memo.lock().expect("the chain memo").batch != Some(true) {
			return;
		}
		let mut second = vec![];
		let mut seen_blocks = std::collections::HashSet::new();
		let mut seen_heights = std::collections::HashSet::new();
		let mut prefetched_blocks = 0usize;
		for t in txids {
			match self.call::<Value>("getrawtransaction", &[json!(t.to_string()), json!(true)]) {
				Ok(v) => if let Some(h) = v["blockhash"].as_str() {
					if seen_blocks.insert(h.to_string()) {
						second.push(("getblockheader".to_string(), vec![json!(h), json!(true)]));
						let verified = BlockHash::from_str(h).ok()
							.is_some_and(|bh| self.memo.lock().expect("the chain memo").verified_tx_blocks.contains_key(&bh));
						if !verified && prefetched_blocks < PREFETCHED_CACHE_MOST {
							second.push(("getblock".to_string(), vec![json!(h), json!(0)]));
							prefetched_blocks += 1;
						}
					}
					// Its height, from its confirmations in this view (tip height needs no getblockhash).
					if let Some(height) = v["confirmations"].as_u64().filter(|c| *c >= 2).and_then(|c| info.blocks.checked_sub(c - 1)) {
						if seen_heights.insert(height) {
							second.push(("getblockhash".to_string(), vec![json!(height)]));
						}
					}
				},
				Err(_) => second.push(("getmempoolentry".to_string(), vec![json!(t.to_string())])),
			}
		}
		self.read_ahead(second);
	}

	/// [`Self::read`], its answer as `T`. On JSON deserialisation failure, the
	/// offending cached entry is evicted so a same-view retry queries the node
	/// cleanly.
	fn call<T: DeserializeOwned>(&self, method: &str, params: &[Value]) -> Result<T, RpcError> {
		let v = self.read(method, params)?;
		serde_json::from_value(v).map_err(|e| {
			let k = Self::read_key(method, params);
			let mut m = self.memo.lock().expect("the chain memo");
			m.remove_view(&k);
			m.remove_pool(&k);
			m.command.remove(&k);
			m.remove_named(&k);
			RpcError::Json(e.to_string())
		})
	}

	/// Evicts a view- or pool-cached RPC entry so a same-view retry re-queries
	/// the node after a rejected response.
	fn evict_view_call(&self, method: &str, params: &[Value]) {
		let k = Self::read_key(method, params);
		let mut m = self.memo.lock().expect("the chain memo");
		m.remove_view(&k);
		m.remove_pool(&k);
	}

	/// Verbose `getblockheader` for `hash`, refusing any response whose `hash`
	/// field is missing, non-string, or unequal to `hash` and evicting the
	/// bad entry from [`Memo::view`] so a same-view retry recovers cleanly.
	fn verbose_header(&self, hash: &BlockHash) -> Result<Value, RpcError> {
		let params = [json!(hash.to_string()), json!(true)];
		let v: Value = self.call("getblockheader", &params)?;
		if v["hash"].as_str().and_then(|s| BlockHash::from_str(s).ok()) != Some(*hash) {
			self.evict_view_call("getblockheader", &params);
			return Err(RpcError::Decode {
				what: "block header",
				error: format!("the node served verbose header {:?} for block {}", v["hash"], hash),
			});
		}
		{
			let mut m = self.memo.lock().expect("the chain memo");
			if !v["posfinal"].is_null() {
				m.insert_explicit_block(*hash);
			} else {
				m.remove_explicit_block(hash);
			}
		}
		Ok(v)
	}

	/// The raw header of `hash`, refused unless its serialised bytes hash to
	/// `hash` ([`Self::read_verified`]). Reuses a header already verified by
	/// [`Self::verify_tx_in_block`] when present.
	fn raw_header(&self, hash: &BlockHash) -> Result<BlockHeader, Error> {
		if let Some((hdr, _)) = self.memo.lock().expect("the chain memo").verified_tx_blocks.get(hash) {
			return Ok(hdr.clone());
		}
		let params = [json!(hash.to_string()), json!(false)];
		self.read_verified("getblockheader", &params, |v| {
			let hex = v.as_str().ok_or_else(|| RpcError::Json(format!("expected hex string for block header {}", hash)))?;
			let raw: BlockHeader = decode("block header", hex)?;
			if raw.block_hash() != *hash {
				return Err(RpcError::Decode { what: "block header", error: format!("the node served block header {} for block {}", raw.block_hash(), hash) });
			}
			Ok(raw)
		}).map_err(node)
	}

	/// Verifies cryptographically that `txid` is included in block `hash` (via
	/// [`Self::raw_block`], caching the verified `(BlockHeader, HashSet<Txid>)`
	/// in [`Memo::verified_tx_blocks`] without retaining raw block hex in
	/// [`Memo::named`]).
	fn verify_tx_in_block(&self, hash: &BlockHash, txid: &Txid) -> Result<BlockHeader, Error> {
		if let Some((hdr, txids)) = self.memo.lock().expect("the chain memo").verified_tx_blocks.get(hash) {
			if !txids.contains(txid) {
				return Err(Error::Node(format!(
					"the node claimed transaction {} is in block {}, which does not contain it",
					txid, hash,
				)));
			}
			return Ok(hdr.clone());
		}
		let block_key = Self::read_key("getblock", &[json!(hash.to_string()), json!(0)]);
		let had_named = self.memo.lock().expect("the chain memo").named.contains_key(&block_key);
		let blk = self.raw_block(hash).map_err(node)?;
		let hdr = blk.header.clone();
		let height = u64::from(hdr.height);
		let seen_entry = Arc::new(BlockSeen::of(&blk, height));
		let txids: std::collections::HashSet<Txid> = blk.txdata.iter().map(Transaction::txid).collect();
		let included = txids.contains(txid);
		{
			let mut m = self.memo.lock().expect("the chain memo");
			if !had_named {
				m.remove_named(&block_key);
			}
			m.insert_verified_tx_block(*hash, hdr.clone(), txids);
			if !m.seen.contains_key(hash) {
				m.seen.insert(*hash, seen_entry);
				m.unkept.push(*hash);
				m.seen_max_height = Some(m.seen_max_height.map_or(height, |cur| cur.max(height)));
				m.prune_seen_in_memory();
			}
		}
		if !included {
			return Err(Error::Node(format!(
				"the node claimed transaction {} is in block {}, which does not contain it",
				txid, hash,
			)));
		}
		Ok(hdr)
	}

	fn info(&self) -> Result<BlockchainInfo, RpcError> {
		self.call("getblockchaininfo", &[])
	}

	/// The block of hash `hash`, as the node serves it, refused unless its
	/// bytes hash to `hash`: a node or a route serving another block's bytes
	/// for it would otherwise have the wallet take that block's payments and
	/// spends as this one's, and keep them ([`Memo::seen`]).
	fn raw_block(&self, hash: &BlockHash) -> Result<Block, RpcError> {
		let params = [json!(hash.to_string()), json!(0)];
		self.read_verified("getblock", &params, |v| {
			let hex = v.as_str().ok_or_else(|| RpcError::Json(format!("expected hex string for block {}", hash)))?;
			self.memo.lock().expect("the chain memo").decoded += 1;
			let block: Block = decode("block", hex)?;
			if block.block_hash() != *hash {
				return Err(RpcError::Decode { what: "block", error: format!("the node served block {} for block {}", block.block_hash(), hash) });
			}
			// The header's hash binds the header alone: the transactions are bound
			// to it by the merkle root of their txids, and witness data by the
			// coinbase witness commitment. A block served with a transaction left
			// out, added, duplicated or changed, or with stripped or altered
			// witnesses, is refused.
			if merkle_root(&block) != Some(block.header.merkle_root) {
				return Err(RpcError::Decode { what: "block", error: format!("the node served block {} with transactions its header does not commit to", hash) });
			}
			if !sequentia_ext::check_witness_commitment(&block) {
				return Err(RpcError::Decode { what: "block", error: format!("the node served block {} with invalid witness commitment", hash) });
			}
			Ok(block)
		})
	}

	/// Takes `rows`, the blocks a wallet's store kept ([`Self::seen_to_keep`]),
	/// as blocks seen: a search reaches each only through the parent hashes
	/// from the top of the active chain, so one a reorganisation took out is
	/// never used, however deep it was. A row that does not read is left out.
	pub fn see_kept(&self, rows: &[SeenRow]) {
		let mut m = self.memo.lock().expect("the chain memo");
		for r in rows {
			if let Some(b) = r.seen() {
				let h = m.seen.entry(r.hash).or_insert_with(|| Arc::new(b)).height;
				m.seen_max_height = Some(m.seen_max_height.map_or(h, |cur| cur.max(h)));
			}
		}
	}

	/// The blocks seen since the last call, for the wallet's store to keep;
	/// and, when more than [`SEEN_MOST`] are seen, the height below which
	/// every block is dropped, here and from the store, the lowest first (to
	/// nine tenths of the bound, so the drop is not made at every command).
	/// Run between commands, never in a search: a search holds what it walks.
	pub fn seen_to_keep(&self) -> (Vec<SeenRow>, Option<u64>) {
		let mut m = self.memo.lock().expect("the chain memo");
		let unkept = std::mem::take(&mut m.unkept);
		let mut below = None;
		if m.seen.len() > SEEN_MOST {
			let mut heights: Vec<u64> = m.seen.values().map(|b| b.height).collect();
			let drop = m.seen.len() - SEEN_MOST * 9 / 10;
			let (_, cut, _) = heights.select_nth_unstable(drop);
			let cut = *cut;
			m.seen.retain(|_, b| b.height >= cut);
			m.seen_max_height = m.seen.values().map(|b| b.height).max();
			below = Some(cut);
		}
		let rows = unkept.iter().filter_map(|h| m.seen.get(h).map(|b| SeenRow::of(*h, b))).collect();
		(rows, below)
	}

	/// How many blocks this source has decoded from the node's bytes: what a
	/// search of the chain costs in processor time, the requests apart.
	pub fn blocks_decoded(&self) -> u64 {
		self.memo.lock().expect("the chain memo").decoded
	}

	pub fn genesis(&self) -> Result<BlockHash, Error> {
		self.call("getblockhash", &[json!(0)]).map_err(node)
	}

	/// The node's chain name (`test`, `sequentia`, `elementsregtest`, …).
	pub fn chain_name(&self) -> Result<String, Error> {
		Ok(self.info().map_err(node)?.chain)
	}

	pub fn tip(&self) -> Result<Tip, Error> {
		let info = self.info().map_err(node)?;
		Ok(Tip { height: info.blocks, hash: info.best_block_hash, median_time: info.median_time as u32 })
	}

	/// The hash of the active chain's block at `height`, if the chain is that
	/// long.
	pub fn block_hash(&self, height: u64) -> Result<Option<BlockHash>, Error> {
		match self.call::<BlockHash>("getblockhash", &[json!(height)]) {
			Ok(h) => Ok(Some(h)),
			Err(e) if not_found(&e) => Ok(None),
			Err(e) => Err(node(e)),
		}
	}

	/// The height and hash of the highest ancestor of `hash` (or `hash` itself)
	/// in the active chain, walking back through `previousblockhash`; `None`
	/// when the node no longer holds an off-chain header along the way, when a
	/// header disagrees with the active chain or exceeds `max_height`, or when
	/// the header chain ends, exceeds [`FORK_WALK_MAX`] steps, or is malformed
	/// before reaching the active chain.
	pub fn fork_height(&self, hash: &BlockHash, max_height: Option<u64>) -> Result<Option<(u64, BlockHash)>, Error> {
		self.fork_height_bounded(hash, max_height, FORK_WALK_MAX)
	}

	fn fork_height_bounded(&self, hash: &BlockHash, max_height: Option<u64>, max_steps: usize) -> Result<Option<(u64, BlockHash)>, Error> {
		let mut cur = *hash;
		let mut last_height: Option<u64> = None;
		for _ in 0..max_steps {
			let v: Value = match self.verbose_header(&cur) {
				Ok(v) => v,
				Err(RpcError::Rpc { code, message }) if busy(code, &message) => return Err(node(RpcError::Rpc { code, message })),
				Err(e) if not_found(&e) => return Ok(None),
				Err(RpcError::Decode { what: "block header", .. }) => return Ok(None),
				Err(e) => return Err(node(e)),
			};
			let Some(height) = v["height"].as_u64() else {
				self.evict_view_call("getblockheader", &[json!(cur.to_string()), json!(true)]);
				return Ok(None);
			};
			if max_height.is_some_and(|max| height > max) {
				return Ok(None);
			}
			if last_height.is_some_and(|prev| height >= prev) {
				return Ok(None);
			}
			if self.block_hash(height)?.as_ref() == Some(&cur) {
				return Ok(Some((height, cur)));
			}
			if v["confirmations"].as_i64().is_some_and(|c| c >= 1) {
				// Header view disagrees with active chain (mid-reorg or corrupt RPC): do not trust.
				return Ok(None);
			}
			if height == 0 {
				return Ok(None);
			}
			last_height = Some(height);
			let Some(parent) = v["previousblockhash"].as_str().and_then(|s| BlockHash::from_str(s).ok()) else {
				self.evict_view_call("getblockheader", &[json!(cur.to_string()), json!(true)]);
				return Ok(None);
			};
			cur = parent;
		}
		Ok(None)
	}

	fn transaction_rpc(&self, txid: &Txid) -> Result<Option<Transaction>, RpcError> {
		let params = [json!(txid.to_string())];
		match self.read_verified("getrawtransaction", &params, |v| {
			let hex = v.as_str().ok_or_else(|| RpcError::Json(format!("expected hex string for transaction {}", txid)))?;
			let tx: Transaction = decode("transaction", hex)?;
			if tx.txid() != *txid {
				return Err(RpcError::Decode { what: "transaction", error: format!("the node served transaction {} for transaction {}", tx.txid(), txid) });
			}
			Ok(tx)
		}) {
			Ok(tx) => Ok(Some(tx)),
			Err(e) if not_found(&e) => Ok(None),
			Err(e) => Err(e),
		}
	}

	/// A transaction from the chain or the mempool, if the node has it,
	/// refused unless its decoded txid equals `txid`.
	pub fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, Error> {
		self.transaction_rpc(txid).map_err(node)
	}

	/// The median time of the active chain's block at `height`.
	pub fn median_time_at(&self, height: u64) -> Result<Option<u32>, Error> {
		let Some(hash) = self.block_hash(height)? else { return Ok(None) };
		let v = self.verbose_header(&hash).map_err(node)?;
		Ok(v["mediantime"].as_u64().map(|t| t.min(u32::MAX as u64) as u32))
	}

	/// Whether `txid` is in a block of the active chain, and whether it is in
	/// the mempool: a cheap look, without the finality of the block.
	pub fn whereabouts(&self, txid: &Txid) -> Result<(bool, bool), Error> {
		if self.tx_block(txid)?.is_some() {
			return Ok((true, false));
		}
		Ok((false, self.in_mempool(txid)?))
	}

	fn in_mempool(&self, txid: &Txid) -> Result<bool, Error> {
		match self.call::<Value>("getmempoolentry", &[json!(txid.to_string())]) {
			Ok(_) => Ok(true),
			Err(e) if not_found(&e) => Ok(false),
			Err(e) => Err(node(e)),
		}
	}

	/// Reconciles [`Memo::active_txs`] when the chain's tip moves: keeps the
	/// transactions at or below the highest common ancestor of the old tip and
	/// the new one ([`Self::common_active_ancestor`]), forgets every other, and
	/// forgets all when no common ancestor is proven. A block not proven on the
	/// old tip's chain may have come from another branch: it is never taken as
	/// evidence of where the branches part, and stays to be proven on the new
	/// tip's ([`Self::prove_active_txs`]).
	fn reconcile_active_txs(&self, tip: &Tip) -> Result<(), Error> {
		let (prev, floor) = {
			let m = self.memo.lock().expect("the chain memo");
			if m.key.as_ref().is_none_or(|k| k.tip != tip.hash.to_string()) || m.active_txs.is_empty() {
				return Ok(());
			}
			let Some(prev) = m.active_chain_tip.filter(|p| *p != (tip.height, tip.hash)) else { return Ok(()) };
			(prev, m.active_unlinked_above.unwrap_or(0))
		};
		let ancestor = self.common_active_ancestor(tip, prev, floor)?.map(|(h, _)| h);
		let mut m = self.memo.lock().expect("the chain memo");
		let Some(ancestor) = ancestor.filter(|_| m.key.as_ref().is_some_and(|k| k.tip == tip.hash.to_string())) else {
			m.clear_active_txs();
			return Ok(());
		};
		let dropped: Vec<Txid> = m.active_txs.iter()
			.filter(|(_, (_, h))| *h < floor || *h > ancestor)
			.map(|(txid, _)| *txid).collect();
		for txid in dropped {
			m.remove_active_tx(&txid);
		}
		m.active_chain_tip = Some((tip.height, tip.hash));
		Ok(())
	}

	/// Proves every block of [`Memo::active_txs`] read before the last look to
	/// be on the chain ending at `tip`: its height is read again, past what the
	/// view keeps, together with a look that still finds that tip. A node may
	/// follow another branch for less than a view stands and come back, with
	/// the same tip at both looks and a block of that branch read in between,
	/// so the same tip says nothing of such a block. One found off the chain
	/// drops the whole view, whose other answers may be of that branch too.
	///
	/// The node answers a batch's calls in turn and may move between two of
	/// them: heights carried behind the look are followed by the tip read once
	/// more, so that they stand between two reads of it, as those asked alone do.
	///
	/// Whether the tip stood and every such block was proven; an error when
	/// the node did not say.
	fn prove_active_txs(&self, tip: &Tip) -> Result<bool, Error> {
		let due: Vec<(BlockHash, u64)> = {
			let m = self.memo.lock().expect("the chain memo");
			if m.key.as_ref().is_none_or(|k| k.tip != tip.hash.to_string()) {
				return Ok(false);
			}
			if m.active_chain_tip != Some((tip.height, tip.hash)) {
				return Ok(true);
			}
			m.active_blocks.iter().filter(|(_, b)| b.unproven_since.is_some_and(|l| l < m.looks))
				.map(|(hash, b)| (*hash, b.height)).collect()
		};
		for chunk in due.chunks(BATCH_MOST - LOOK.len() - 1) {
			let mut reads: Vec<(String, Vec<Value>)> = chunk.iter().map(|(_, h)| ("getblockhash".to_string(), vec![json!(*h)])).collect();
			let tip_again = ("getblockchaininfo".to_string(), vec![]);
			let mut m = self.memo.lock().expect("the chain memo");
			let drops = m.view_drops;
			let carry = m.batch == Some(true) && !m.unbatched.contains("getblockhash");
			m.looked = None;
			if carry {
				reads.push(tip_again);
			}
			let answers = match self.look_with(&mut m, if carry { &reads } else { &[] }).map_err(node)? {
				Some(mut answers) if carry => {
					let after = kept_of(answers.pop().expect("the tip read last")).map_err(node)?;
					if !after.is_ok_and(|v| v["bestblockhash"].as_str() == Some(tip.hash.to_string().as_str())) {
						drop(m);
						self.drop_view();
						return Ok(false);
					}
					answers
				},
				// Asked alone: between two looks that find the same tip.
				_ => {
					reads.truncate(chunk.len());
					let answers: Vec<_> = reads.iter().map(|(method, params)| self.ask(method, params)).collect();
					m.asked += answers.len() as u64;
					m.looked = None;
					self.look_with(&mut m, &[]).map_err(node)?;
					answers
				},
			};
			if m.view_drops != drops {
				return Ok(false);
			}
			for ((hash, _), answer) in chunk.iter().zip(answers) {
				let on = match kept_of(answer).map_err(node)? {
					Ok(v) => v.as_str().and_then(|s| BlockHash::from_str(s).ok()) == Some(*hash),
					Err(_) => false,
				};
				if !on {
					drop(m);
					self.drop_view();
					return Ok(false);
				}
				if let Some(b) = m.active_blocks.get_mut(hash) {
					b.unproven_since = None;
				}
			}
		}
		Ok(true)
	}

	/// How many times the view was dropped: the same count at two moments, and
	/// [`Self::still_stands`] at the second, say that what was read between
	/// them is of one view.
	pub(super) fn view_drops(&self) -> u64 {
		self.memo.lock().expect("the chain memo").view_drops
	}

	/// Whether everything read since the view was dropped `drops` times is of
	/// the chain ending at `tip`, as far as the node says now: a new look finds
	/// that tip and the anchor word `anchors`, no look between found another,
	/// and every block a transaction was found in is proven on that chain.
	pub(super) fn still_stands(&self, tip: &Tip, anchors: &str, drops: u64) -> Result<bool, Error> {
		self.memo.lock().expect("the chain memo").looked = None;
		Ok(self.tip()?.hash == tip.hash
			&& self.anchor_word()? == anchors
			&& self.prove_active_txs(tip)?
			&& self.view_drops() == drops)
	}

	/// Whether `hash`'s verified raw header commits to a non-zero parent hash
	/// (or is height 0).
	pub(super) fn raw_header_is_linked(&self, hash: &BlockHash) -> Result<bool, Error> {
		let hdr = self.raw_header(hash)?;
		Ok(u64::from(hdr.height) == 0 || hdr.prev_blockhash != zero_block_hash())
	}

	/// The active-chain block holding `txid` and its height, and whether the
	/// block's header commits to a parent, when the block is proven on the
	/// chain ending at `tip` ([`Self::prove_active_txs`]); `None` otherwise, or
	/// when that view no longer stands.
	pub(super) fn verified_active_block(&self, tip: &Tip, txid: &Txid) -> Option<(BlockHash, u64, bool)> {
		let m = self.memo.lock().expect("the chain memo");
		if m.active_chain_tip != Some((tip.height, tip.hash)) {
			return None;
		}
		let &(bh, height) = m.active_txs.get(txid)?;
		if m.active_blocks.get(&bh).is_none_or(|b| b.unproven_since.is_some()) {
			return None;
		}
		let linked = height == 0 || m.verified_tx_blocks.get(&bh)
			.is_some_and(|(hdr, _)| hdr.prev_blockhash != zero_block_hash());
		Some((bh, height, linked))
	}

	/// The highest block both the chain ending at `tip` and the one ending at
	/// `prev` hold, each walked back by the parent its raw header commits to,
	/// [`CARRY_MOST`] blocks at most, and found by height in the active chain.
	/// `None` when a header is missing or commits to no parent.
	fn linked_ancestor(&self, tip: &Tip, prev: (u64, BlockHash)) -> Result<Option<(u64, BlockHash)>, Error> {
		if tip.height.abs_diff(prev.0) > CARRY_MOST {
			return Ok(None);
		}
		let (mut new, mut old) = ((tip.height, tip.hash), prev);
		for _ in 0..=2 * CARRY_MOST {
			if new == old {
				return Ok((self.block_hash(new.0)? == Some(new.1)).then_some(new));
			}
			let side = if new.0 >= old.0 { &mut new } else { &mut old };
			let Ok(hdr) = self.raw_header(&side.1) else { return Ok(None) };
			if side.0 == 0 || u64::from(hdr.height) != side.0 || (side.0 > 1 && hdr.prev_blockhash == zero_block_hash()) {
				return Ok(None);
			}
			*side = (side.0 - 1, hdr.prev_blockhash);
		}
		Ok(None)
	}

	/// Highest verified active-chain common ancestor between `tip` and a
	/// previously verified active tip `prev`, provided no unlinked synthetic
	/// block lies above that ancestor (`unlinked_floor`).
	pub(super) fn common_active_ancestor(
		&self,
		tip: &Tip,
		prev: (u64, BlockHash),
		unlinked_floor: u64,
	) -> Result<Option<(u64, BlockHash)>, Error> {
		if prev == (tip.height, tip.hash) {
			return Ok((unlinked_floor <= tip.height).then_some(prev));
		}
		if let Some(found) = self.linked_ancestor(tip, prev)? {
			return Ok((unlinked_floor <= found.0).then_some(found));
		}
		if prev.0 <= tip.height
			&& unlinked_floor == 0
			&& self.block_hash(prev.0)? == Some(prev.1)
			&& self.raw_header_is_linked(&prev.1).unwrap_or(false)
		{
			return Ok(Some(prev));
		}
		if let Some((fork_h, fork_hash)) = self.fork_height(&prev.1, Some(tip.height))? {
			if unlinked_floor <= fork_h
				&& (fork_h == 0 || self.raw_header_is_linked(&fork_hash).unwrap_or(false))
			{
				return Ok(Some((fork_h, fork_hash)));
			}
		}
		Ok(None)
	}

	/// Batch-prefetches `getblockhash` for `heights` in [`BATCH_MOST`] chunks.
	pub(super) fn read_ahead_block_hashes(&self, heights: &[u64]) {
		if heights.len() < 2 {
			return;
		}
		let calls: Vec<(String, Vec<Value>)> = heights.iter()
			.map(|h| ("getblockhash".to_string(), vec![json!(*h)]))
			.collect();
		self.read_ahead(calls);
	}

	/// The active-chain block holding `txid`, and its height, verified against
	/// the block's own bytes (hash, merkle root, witness commitment, txid
	/// inclusion, and committed header height) and the active chain.
	pub(crate) fn tx_block(&self, txid: &Txid) -> Result<Option<(BlockHash, u64)>, Error> {
		if let Ok(tip) = self.tip() {
			let _ = self.reconcile_active_txs(&tip);
			// Not answered from the view either when the node does not say.
			self.prove_active_txs(&tip)?;
			let mut m = self.memo.lock().expect("the chain memo");
			if m.key.as_ref().is_some_and(|k| k.tip == tip.hash.to_string())
				&& m.active_chain_tip == Some((tip.height, tip.hash))
				&& let Some(&(hash, height)) = m.active_txs.get(txid)
			{
				m.kept += 1;
				return Ok(Some((hash, height)));
			}
		}
		// The look the reads below start from: one made among them has the
		// block proven again.
		let look = self.memo.lock().expect("the chain memo").looks;
		let params = [json!(txid.to_string()), json!(true)];
		let v: Value = match self.call("getrawtransaction", &params) {
			Ok(v) => v,
			Err(e) if not_found(&e) => return Ok(None),
			Err(e) => return Err(node(e)),
		};
		if v["txid"].as_str().and_then(|s| Txid::from_str(s).ok()) != Some(*txid) {
			self.evict_view_call("getrawtransaction", &params);
			return Err(Error::Node(format!(
				"the node served verbose transaction {:?} for transaction {}", v["txid"], txid,
			)));
		}
		if !v["hex"].is_null() {
			let Some(tx_hex) = v["hex"].as_str() else {
				self.evict_view_call("getrawtransaction", &params);
				return Err(Error::Node(format!("the node served non-string hex for transaction {}", txid)));
			};
			let tx: Transaction = decode("transaction", tx_hex).map_err(|e| {
				self.evict_view_call("getrawtransaction", &params);
				node(e)
			})?;
			if tx.txid() != *txid {
				self.evict_view_call("getrawtransaction", &params);
				return Err(Error::Node(format!(
					"the node served transaction {} inside verbose response for transaction {}",
					tx.txid(), txid,
				)));
			}
		}
		if v["blockhash"].is_null() {
			return Ok(None);
		}
		let Some(hash) = v["blockhash"].as_str().and_then(|s| BlockHash::from_str(s).ok()) else {
			self.evict_view_call("getrawtransaction", &params);
			return Err(Error::Node(format!(
				"the node served invalid blockhash {:?} for transaction {}", v["blockhash"], txid,
			)));
		};
		let hdr_params = [json!(hash.to_string()), json!(true)];
		let h = self.verbose_header(&hash).map_err(node)?;
		// A block the node holds off its active chain reports -1.
		if h["confirmations"].as_i64().unwrap_or(-1) < 1 {
			return Ok(None);
		}
		let Some(height) = h["height"].as_u64() else {
			self.evict_view_call("getblockheader", &hdr_params);
			return Err(Error::Node(format!("the verbose header of block {} names no height", hash)));
		};
		let raw_hdr = self.verify_tx_in_block(&hash, txid).map_err(|e| {
			self.evict_view_call("getrawtransaction", &params);
			e
		})?;
		if u64::from(raw_hdr.height) != height {
			self.evict_view_call("getblockheader", &hdr_params);
			return Err(Error::Node(format!(
				"the node reported height {} for block {} whose header commits to height {}",
				height, hash, raw_hdr.height,
			)));
		}
		let tip = self.tip()?;
		if height == tip.height {
			if hash != tip.hash {
				self.evict_view_call("getblockchaininfo", &[]);
				self.evict_view_call("getblockheader", &hdr_params);
				self.evict_view_call("getrawtransaction", &params);
				return Err(Error::Node(format!(
					"the active tip at height {} ({}) disagrees with block {} for transaction {}",
					height, tip.hash, hash, txid,
				)));
			}
		} else if self.block_hash(height)? != Some(hash) {
			self.evict_view_call("getblockhash", &[json!(height)]);
			self.evict_view_call("getblockheader", &hdr_params);
			self.evict_view_call("getrawtransaction", &params);
			return Err(Error::Node(format!(
				"the active chain at height {} disagrees with block {} for transaction {}",
				height, hash, txid,
			)));
		}
		{
			let linked = height == 0 || raw_hdr.prev_blockhash != zero_block_hash();
			let mut m = self.memo.lock().expect("the chain memo");
			if m.key.as_ref().is_some_and(|k| k.tip == tip.hash.to_string()) {
				m.insert_active_tx((tip.height, tip.hash), *txid, hash, height, linked, look);
			}
		}
		Ok(Some((hash, height)))
	}

	/// Whether the active tip currently reports a node-global non-operational
	/// explicit-finality state (`escapestall: true`, `peers_synced: false`, or
	/// `anchorstatus: "standing"` with `chain_operational: false`) and no
	/// unresolved conflict, under which no post-activation explicit block can
	/// report `finalized: true`.
	pub(super) fn tip_is_node_unoperational(&self) -> Result<bool, Error> {
		let tip = self.tip()?;
		let v = self.verbose_header(&tip.hash).map_err(node)?;
		Ok(header_node_unoperational(&v))
	}

	/// Node-global non-operational explicit-finality snapshot at `tip_hash`
	/// when the tip is active and free of unresolved conflicts; `None`
	/// otherwise.
	pub(super) fn tip_unoperational(&self, tip_hash: &BlockHash) -> Result<Option<TipUnoperational>, Error> {
		let v = self.verbose_header(tip_hash).map_err(node)?;
		if v["confirmations"].as_i64().is_some_and(|c| c < 1)
			|| !header_node_unoperational(&v)
		{
			return Ok(None);
		}
		Ok(Some(TipUnoperational {
			escape_stall: v["escapestall"].as_bool(),
			peers_synced: v["peers_synced"].as_bool(),
			anchor_status: v["anchorstatus"].as_str().map(str::to_string),
			unresolved_conflict: v["unresolvedconflict"].as_bool(),
			pos_final: v["posfinal"].as_bool(),
			proof_height: v["proofheight"].as_i64(),
			anchor_depth: v["anchordepth"].as_i64(),
		}))
	}

	fn header_finality(&self, hash: &BlockHash) -> Result<HeaderFinality, Error> {
		// A legacy certificate persists by block hash. Explicit proofs never enter this set.
		let known_explicit_uncached = {
			let m = self.memo.lock().expect("the chain memo");
			if m.certified.contains(hash) {
				return Ok(HeaderFinality::Legacy(Some(true)));
			}
			let view_key = Self::read_key("getblockheader", &[json!(hash.to_string()), json!(true)]);
			m.explicit_blocks.contains(hash) && !m.view.contains_key(&view_key)
		};
		if known_explicit_uncached && self.tip_is_node_unoperational()? {
			return Ok(HeaderFinality::Explicit { finalized: false, anchor_depth: None });
		}
		let v = self.verbose_header(hash).map_err(node)?;
		let proof = HeaderFinality::from_header(&v);
		if proof == HeaderFinality::Legacy(Some(true)) {
			self.memo.lock().expect("the chain memo").insert_certified(*hash);
		}
		Ok(proof)
	}

	pub(super) fn finality_steady(&self, tip_hash: &BlockHash) -> Result<FinalitySteady, Error> {
		let v = self.verbose_header(tip_hash).map_err(node)?;
		if v["posfinal"].is_null() {
			return Ok(FinalitySteady::Legacy);
		}
		let standing = v["anchorstatus"].as_str() == Some("standing")
			&& v["unresolvedconflict"].as_bool() == Some(false)
			&& v["chain_operational"].as_bool() == Some(true);
		Ok(if standing { FinalitySteady::Explicit } else { FinalitySteady::Unsteady })
	}

	/// The current `anchordepth` of an active-chain explicit-final reference
	/// block, or `None` when the block is no longer found, no longer active,
	/// or no longer reports a valid standing explicit-finality proof.
	pub(super) fn final_ref_depth(&self, hash: &BlockHash) -> Result<Option<u64>, Error> {
		let v = match self.verbose_header(hash) {
			Ok(v) => v,
			Err(e) if not_found(&e) => return Ok(None),
			Err(e) => return Err(node(e)),
		};
		if v["confirmations"].as_i64().is_some_and(|c| c < 1) {
			return Ok(None);
		}
		match HeaderFinality::from_header(&v) {
			HeaderFinality::Explicit { finalized: true, anchor_depth: Some(d) } if d >= 1 => Ok(Some(d as u64)),
			_ => Ok(None),
		}
	}

	/// The highest active-chain block within [`FINAL_REF_LOOKBACK`] blocks of
	/// `tip` (inclusive) that reports a valid standing explicit-finality proof,
	/// together with its reported `anchordepth`.
	pub(super) fn latest_final_ref(&self, tip: &Tip) -> Result<Option<(BlockHash, u64)>, Error> {
		let mut cur = tip.hash;
		let floor = tip.height.saturating_sub(FINAL_REF_LOOKBACK);
		for h in (floor..=tip.height).rev() {
			let v = match self.verbose_header(&cur) {
				Ok(v) => v,
				Err(e) if not_found(&e) => return Ok(None),
				Err(e) => return Err(node(e)),
			};
			if !v["confirmations"].as_i64().is_some_and(|c| c < 1) {
				if let HeaderFinality::Explicit { finalized: true, anchor_depth: Some(d) } = HeaderFinality::from_header(&v) {
					if d >= 1 {
						return Ok(Some((cur, d as u64)));
					}
				}
			}
			if h == floor || h == 0 {
				break;
			}
			match v["previousblockhash"].as_str().and_then(|s| BlockHash::from_str(s).ok()) {
				Some(prev) => cur = prev,
				None => match self.block_hash(h - 1)? {
					Some(prev) => cur = prev,
					None => break,
				},
			}
		}
		Ok(None)
	}

	#[cfg(test)]
	fn header(&self, hash: &BlockHash) -> Result<(u64, HeaderFinality), Error> {
		let raw = self.raw_header(hash)?;
		Ok((raw.bitcoin_anchor().height as u64, self.header_finality(hash)?))
	}

	/// An explicit verdict is conclusive even if a descendant has a proof.
	fn certified(&self, proof: HeaderFinality, height: u64, tip: u64) -> Result<bool, Error> {
		match proof {
			HeaderFinality::Explicit { finalized, .. } => return Ok(finalized),
			HeaderFinality::Legacy(None | Some(true)) => return Ok(true),
			HeaderFinality::Legacy(Some(false)) => {},
		}
		for h in (height + 1)..=tip.min(height + CERT_LOOKAHEAD) {
			let Some(hash) = self.block_hash(h)? else { break };
			match self.header_finality(&hash)? {
				HeaderFinality::Legacy(Some(true)) => return Ok(true),
				HeaderFinality::Explicit { finalized, .. } => return Ok(finalized),
				_ => {},
			}
		}
		Ok(false)
	}

	/// Where `txid` stands now. See the [module documentation](self).
	pub fn finality(&self, txid: &Txid) -> Result<Finality, Error> {
		let Some((block, height)) = self.tx_block(txid)? else {
			return Ok(Finality::NotInChain { in_mempool: self.in_mempool(txid)? });
		};
		let tip = self.tip()?;
		let raw = self.raw_header(&block)?;
		let anchor = raw.bitcoin_anchor().height as u64;
		let proof = self.header_finality(&block)?;
		if !self.certified(proof, height, tip.height)? {
			return Ok(Finality::Unsettled { height });
		}
		let tip_raw = self.raw_header(&tip.hash)?;
		if u64::from(tip_raw.height) != tip.height {
			self.evict_view_call("getblockchaininfo", &[]);
			return Err(Error::Node(format!(
				"the node reported tip height {} for block {} whose header commits to height {}",
				tip.height, tip.hash, tip_raw.height,
			)));
		}
		let tip_anchor = tip_raw.bitcoin_anchor().height as u64;
		let Some(depth) = proof.depth(tip_anchor.saturating_sub(anchor)) else {
			return Ok(Finality::Unsettled { height });
		};
		let anchor_ok = {
			let v: Value = self.call("getanchorstatus", &[]).map_err(node)?;
			v["validateanchor"].as_bool().unwrap_or(false) && v["anchorstatus"].as_str() == Some("ok")
		};
		if depth >= self.anchor_depth() && anchor_ok {
			Ok(Finality::Final { height, depth })
		} else {
			Ok(Finality::Settled { height, depth })
		}
	}

	/// The node's anchor status in a word (whether it validates anchors and
	/// how it finds them), with the anchor depth finality counts: a block's
	/// finality counts on both, so a change of either is a change of what the
	/// wallet read as final.
	pub fn anchor_word(&self) -> Result<String, Error> {
		let v: Value = self.call("getanchorstatus", &[]).map_err(node)?;
		Ok(format!("{} {} depth {}", v["validateanchor"], v["anchorstatus"], self.anchor_depth()))
	}

	/// Whether the node validates its anchors against the parent chain.
	pub fn validates_anchors(&self) -> Result<bool, Error> {
		let v: Value = self.call("getanchorstatus", &[]).map_err(node)?;
		Ok(v["validateanchor"].as_bool().unwrap_or(false))
	}

	/// Broadcasts `tx` again, with every transaction it rests on that is in
	/// no block of the active chain and not in the mempool, parents first: a
	/// chain an anchor-driven reorganisation took out of the chain, which the
	/// node did not keep. Each parent comes from the node's own index; at most
	/// [`REDO_REACH`] of them. Answers each transaction sent, with the node's
	/// refusal when it refused one (the rest are sent all the same).
	pub fn rebroadcast_with_parents(&self, tx: &Transaction) -> Result<Vec<Value>, Error> {
		let mut order: Vec<Transaction> = vec![];
		let mut seen: BTreeSet<Txid> = BTreeSet::new();
		let mut stack: Vec<(Transaction, bool)> = vec![(tx.clone(), false)];
		while let Some((t, expanded)) = stack.pop() {
			if expanded {
				order.push(t);
				continue;
			}
			if !seen.insert(t.txid()) || seen.len() > REDO_REACH {
				continue;
			}
			if self.whereabouts(&t.txid())? != (false, false) {
				continue;
			}
			let parents: Vec<Txid> = t.input.iter().map(|i| i.previous_output.txid).collect();
			stack.push((t, true));
			for p in parents {
				if seen.contains(&p) || self.tx_block(&p)?.is_some() {
					continue;
				}
				if let Some(parent) = self.transaction(&p)? {
					stack.push((parent, false));
				}
			}
		}
		let mut out = vec![];
		for t in order {
			out.push(match self.broadcast(&t) {
				Ok(id) => json!({"txid": id.to_string()}),
				Err(e) => json!({"txid": t.txid().to_string(), "refused": e.to_string()}),
			});
		}
		gap();
		Ok(out)
	}

	/// Broadcasts `tx`. One the node already holds is not an error.
	pub fn broadcast(&self, tx: &Transaction) -> Result<Txid, Error> {
		match self.call::<Txid>("sendrawtransaction", &[json!(hex(&elements::encode::serialize(tx)))]) {
			Ok(txid) => Ok(txid),
			Err(RpcError::Rpc { message, .. }) if message.contains("txn-already-in-mempool")
				|| message.contains("txn-already-known")
				|| message.contains("already in utxo set")
				|| message.contains("already in block chain") => Ok(tx.txid()),
			Err(RpcError::Rpc { message, .. }) => Err(Error::Refused(format!("the node refused {}: {}", tx.txid(), message))),
			Err(e) => Err(node(e)),
		}
	}

	/// Broadcasts `tx` whatever fee rate it pays: a claim racing a refund for
	/// a received leaf may pay most of the leaf in fees, above the ceiling
	/// `sendrawtransaction` puts on a fee rate unless told otherwise. One the
	/// node already holds is not an error.
	pub fn broadcast_any_fee(&self, tx: &Transaction) -> Result<Txid, Error> {
		match self.call::<String>("sendrawtransaction", &[json!(hex(&elements::encode::serialize(tx))), json!(0)]) {
			Ok(t) => Txid::from_str(&t).map_err(|e| Error::Node(e.to_string())),
			Err(RpcError::Rpc { message, .. }) if message.contains("txn-already-in-mempool")
				|| message.contains("txn-already-known")
				|| message.contains("already in utxo set")
				|| message.contains("already in block chain") => Ok(tx.txid()),
			Err(RpcError::Rpc { message, .. }) => Err(Error::Refused(format!("the node refused {}: {}", tx.txid(), message))),
			Err(e) => Err(node(e)),
		}
	}

	/// The node's fee whitelist now: each accepted fee asset and its rate.
	pub fn fee_rates(&self) -> Result<BTreeMap<AssetId, u64>, Error> {
		// What the node values at broadcast, read together: a relay floor
		// asks all three.
		self.read_ahead(["getfeeexchangerates", "dumpassetlabels", "getmempoolinfo"].map(|c| (c.to_string(), vec![])).to_vec());
		let rates: BTreeMap<String, u64> = self.call("getfeeexchangerates", &[]).map_err(node)?;
		let labels: BTreeMap<String, AssetId> = self.call("dumpassetlabels", &[]).map_err(node)?;
		rates.into_iter().map(|(name, rate)| {
			let asset = match labels.get(&name) {
				Some(a) => *a,
				None => AssetId::from_str(&name).map_err(|e| Error::Node(format!("the node's fee whitelist names {}: {}", name, e)))?,
			};
			Ok((asset, rate))
		}).collect()
	}

	/// The supervised assets the node lists now (`getsupervisedassets`):
	/// assets whose issuer can freeze holdings by consensus rule, committed
	/// in their ids. A node without the supervision registry lists none.
	pub fn supervised_assets(&self) -> Result<BTreeSet<AssetId>, Error> {
		let v: Value = match self.call("getsupervisedassets", &[]) {
			Ok(v) => v,
			Err(RpcError::Rpc { code: -32601, .. }) => return Ok(BTreeSet::new()),
			Err(e) => return Err(node(e)),
		};
		v.as_array().cloned().unwrap_or_default().iter()
			.map(|a| AssetId::from_str(a["asset"].as_str().unwrap_or("")).map_err(|e| Error::Node(format!("getsupervisedassets: {}", e))))
			.collect()
	}

	/// Whether `script`, a single-owner script (a landing's P2WPKH), is
	/// frozen for the supervised `asset` at the node's tip, and whether the
	/// asset is paused (`isassetfrozen`). Never asked of an Arca script: the
	/// node calls one frozen once it is named, although its script-path
	/// spends confirm.
	pub fn freeze_status(&self, asset: AssetId, script: &Script) -> Result<(bool, bool), Error> {
		let v: Value = self.call("isassetfrozen", &[json!(asset.to_string()), json!(hex(script.as_bytes()))]).map_err(node)?;
		let frozen = v["frozen"].as_bool().ok_or_else(|| Error::Node(format!("isassetfrozen for {}: missing boolean frozen", asset)))?;
		let paused = v["paused"].as_bool().ok_or_else(|| Error::Node(format!("isassetfrozen for {}: missing boolean paused", asset)))?;
		Ok((frozen, paused))
	}

	/// The node's relay floor in `asset`'s own atoms per 1,000 vbytes, now;
	/// `None` when the node does not accept `asset` for fees.
	pub fn floor_per_kvb(&self, asset: AssetId) -> Result<Option<u64>, Error> {
		let rates = self.fee_rates()?;
		let rate = match rates.get(&asset) {
			Some(r) if *r > 0 => *r as u128,
			_ => return Ok(None),
		};
		let v: Value = self.call("getmempoolinfo", &[]).map_err(node)?;
		let units = v["minrelaytxfee"].as_f64().ok_or_else(|| Error::Node("no minrelaytxfee".into()))?;
		let floor = (units * 100_000_000.0).round() as u128;
		// The node values a atoms at a × rate / 10^8 reference units.
		Ok(Some((floor * 100_000_000).div_ceil(rate).max(1).min(u64::MAX as u128) as u64))
	}

	/// The fee `txid` pays as the node values it, in atoms of the node's
	/// reference unit (`getmempoolentry`'s `fees.value`; `fees.base` is the
	/// amount in the fee asset's own atoms, and is the value only on a node
	/// without fees in any asset); `None` when it is not in the mempool. A
	/// replacement outbids it on that value, whatever the fee asset's rate.
	pub fn mempool_fee_value(&self, txid: &Txid) -> Result<Option<u64>, Error> {
		match self.call::<Value>("getmempoolentry", &[json!(txid.to_string())]) {
			Ok(v) => Ok(v["fees"]["value"].as_f64().or_else(|| v["fees"]["base"].as_f64())
				.map(|f| (f * 100_000_000.0).round().max(0.0) as u64)),
			Err(e) if not_found(&e) => Ok(None),
			Err(e) => Err(node(e)),
		}
	}

	/// What the node's mempool holds of `txid` for ranking it in a block
	/// ([`MempoolEntry`]); `None` when it is not in the mempool.
	pub fn mempool_entry(&self, txid: &Txid) -> Result<Option<MempoolEntry>, Error> {
		let rfa = |v: &Value| v.as_f64().map(|f| (f * 100_000_000.0).round().max(0.0) as u64).unwrap_or(0);
		match self.call::<Value>("getmempoolentry", &[json!(txid.to_string())]) {
			Ok(v) => Ok(Some(MempoolEntry {
				vsize: v["vsize"].as_u64().unwrap_or(0),
				fee_value: rfa(&v["fees"]["value"]).max(rfa(&v["fees"]["modified"])),
				ancestor_vsize: v["ancestorsize"].as_u64().unwrap_or(0),
				ancestor_fee_value: rfa(&v["fees"]["ancestor"]),
				height: v["height"].as_u64().unwrap_or(0),
			})),
			Err(e) if not_found(&e) => Ok(None),
			Err(e) => Err(node(e)),
		}
	}

	/// The transactions in the mempool that descend from `txid`, which is in
	/// it; none when it is not.
	pub fn mempool_descendants(&self, txid: &Txid) -> Result<Vec<Txid>, Error> {
		match self.call::<Vec<String>>("getmempooldescendants", &[json!(txid.to_string())]) {
			Ok(ids) => ids.iter().map(|t| Txid::from_str(t).map_err(|e| Error::Node(e.to_string()))).collect(),
			Err(e) if not_found(&e) => Ok(vec![]),
			Err(e) => Err(node(e)),
		}
	}

	/// The least fee rate the node relays now, in atoms of the reference unit
	/// per 1,000 vbytes: the larger of its relay floor and its mempool's own
	/// minimum.
	pub fn relay_floor_value(&self) -> Result<u64, Error> {
		let v: Value = self.call("getmempoolinfo", &[]).map_err(node)?;
		let rfa = |k: &str| v[k].as_f64().map(|f| (f * 100_000_000.0).round().max(0.0) as u64).unwrap_or(0);
		Ok(rfa("minrelaytxfee").max(rfa("mempoolminfee")).max(1))
	}

	/// Evicts a height-to-hash mapping and any cached error for `hash` when
	/// block acquisition or height verification fails, so a same-view retry
	/// recovers cleanly once the node serves the right answer.
	fn evict_height_lookup(&self, height: u64, hash: &BlockHash) {
		let mut m = self.memo.lock().expect("the chain memo");
		m.remove_view(&Self::read_key("getblockhash", &[json!(height)]));
		m.remove_view(&Self::read_key("getblock", &[json!(hash.to_string()), json!(0)]));
		m.clear_prefetched();
	}

	/// The active chain's block at `height`, if the chain is that long.
	pub fn block_at(&self, height: u64) -> Result<Option<Block>, Error> {
		let Some(hash) = self.block_hash(height)? else { return Ok(None) };
		let block = match self.raw_block(&hash) {
			Ok(block) => block,
			Err(e) => {
				self.evict_height_lookup(height, &hash);
				return Err(node(e));
			},
		};
		if u64::from(block.header.height) != height {
			self.evict_height_lookup(height, &hash);
			return Err(Error::Node(format!(
				"the node served block {} at height {} for height {}",
				hash, block.header.height, height,
			)));
		}
		Ok(Some(block))
	}

	/// The txids in the node's mempool.
	pub fn mempool(&self) -> Result<Vec<Txid>, Error> {
		self.call("getrawmempool", &[]).map_err(node)
	}

	/// The median time a relative lock on an output of `txid` counts from:
	/// that of the block before the one holding `txid` (BIP68); `None` while
	/// `txid` is in no block of the active chain.
	pub fn coin_time(&self, txid: &Txid) -> Result<Option<u32>, Error> {
		let Some((hash, height)) = self.tx_block(txid)? else { return Ok(None) };
		if height == 0 {
			return Ok(None);
		}
		let Some(parent) = self.header_times(&hash)?.1 else { return Ok(None) };
		Ok(Some(self.header_times(&parent)?.0))
	}

	/// The median time of the block of the active chain holding `txid`;
	/// `None` while it is in none. Read through [`Self::header_times`], so a
	/// wallet that dates each of its coins from its board's or batch's block
	/// at every complete re-check reads each block's header once, not a
	/// block hash by height and a header in every view.
	pub fn block_time(&self, txid: &Txid) -> Result<Option<u32>, Error> {
		let Some((hash, _)) = self.tx_block(txid)? else { return Ok(None) };
		Ok(Some(self.header_times(&hash)?.0))
	}

	/// A block's median time and its parent's hash, by its hash, read once
	/// ([`Memo::headers`]), cross-checking the verbose header's `previousblockhash`,
	/// `height`, and `time` against the hash-verified raw header before caching.
	fn header_times(&self, hash: &BlockHash) -> Result<(u32, Option<BlockHash>), Error> {
		if let Some(t) = self.memo.lock().expect("the chain memo").headers.get(hash) {
			return Ok(*t);
		}
		let v = self.verbose_header(hash).map_err(node)?;
		let raw = self.raw_header(hash)?;
		let verbose_params = [json!(hash.to_string()), json!(true)];
		if let Some(h) = v["height"].as_u64() && h != u64::from(raw.height) {
			self.evict_view_call("getblockheader", &verbose_params);
			return Err(Error::Node(format!(
				"the node reported height {} for block {} whose header commits to height {}",
				h, hash, raw.height,
			)));
		}
		if let Some(t) = v["time"].as_u64() && t != u64::from(raw.time) {
			self.evict_view_call("getblockheader", &verbose_params);
			return Err(Error::Node(format!(
				"the node reported time {} for block {} whose header commits to time {}",
				t, hash, raw.time,
			)));
		}
		let time = v["mediantime"].as_u64().map(|t| t.min(u32::MAX as u64) as u32)
			.ok_or_else(|| {
				self.evict_view_call("getblockheader", &verbose_params);
				Error::Node(format!("the header of block {} names no median time", hash))
			})?;
		let expected_parent = (raw.height > 0).then_some(raw.prev_blockhash);
		if !v["previousblockhash"].is_null() {
			let Some(parent) = v["previousblockhash"].as_str().and_then(|h| BlockHash::from_str(h).ok()) else {
				self.evict_view_call("getblockheader", &verbose_params);
				return Err(Error::Node(format!(
					"the header of block {} names an invalid previousblockhash {:?}",
					hash, v["previousblockhash"],
				)));
			};
			if Some(parent) != expected_parent {
				self.evict_view_call("getblockheader", &verbose_params);
				return Err(Error::Node(format!(
					"the node reported previousblockhash {} for block {} whose header commits to {:?}",
					parent, hash, expected_parent,
				)));
			}
		}
		self.memo.lock().expect("the chain memo").insert_header(*hash, (time, expected_parent));
		Ok((time, expected_parent))
	}

	/// Whether `outpoint` is unspent, the mempool's spends included.
	pub fn unspent(&self, outpoint: &OutPoint) -> Result<bool, Error> {
		let v: Value = self.call("gettxout", &[json!(outpoint.txid.to_string()), json!(outpoint.vout), json!(true)])
			.map_err(node)?;
		Ok(!v.is_null())
	}

	/// Whether `outpoint` is unspent in the active chain, ignoring spends in the mempool.
	pub fn unspent_in_chain(&self, outpoint: &OutPoint) -> Result<bool, Error> {
		let v: Value = self.call("gettxout", &[json!(outpoint.txid.to_string()), json!(outpoint.vout), json!(false)])
			.map_err(node)?;
		Ok(!v.is_null())
	}

	/// The most scripts one scan carries now ([`SCAN_WHOLE`], or
	/// [`SCAN_MOST`] once the node's route refused that many).
	pub fn scan_most(&self) -> u64 {
		self.scan_most.load(Ordering::SeqCst)
	}

	/// The unspent outputs of the active chain paying any of `scripts`, each
	/// with its height, read from the node's UTXO set.
	///
	/// Scripts scanned for before in this view are answered from what that
	/// scan found ([`Memo::scanned`]); only the others are scanned for.
	///
	/// A scan another client of the node aborted (`success` not true) holds
	/// only part of the set: an error, never kept, so the next call scans
	/// again (arca #684). One that names another block than the view's tip, or
	/// that the view moved during, is made again, in [`SCAN_LOOKS`] looks at
	/// most.
	pub fn coins_at(&self, scripts: &[Script]) -> Result<Vec<(OutPoint, TxOut, u64)>, Error> {
		if scripts.is_empty() {
			return Ok(vec![]);
		}
		let mut looks = 1;
		// Every restart of the scan but the one that carries an earlier view's
		// answers takes one of the looks.
		let mut look_again = |why: &dyn Fn() -> String| {
			if looks == SCAN_LOOKS {
				return Err(Error::Node(why()));
			}
			looks += 1;
			Ok(())
		};
		let moved = || format!("the view of the chain moved while its unspent outputs were scanned, in the last of {} looks", SCAN_LOOKS);
		let found = 'view: loop {
			// The view as it stands now: a look that is due is made first, and
			// drops what an earlier view scanned.
			let (drops, missing, tip, carried, pre_cached) = {
				let mut m = self.memo.lock().expect("the chain memo");
				self.look(&mut m).map_err(node)?;
				let mut pre_cached: HashMap<Script, Vec<(OutPoint, u64)>> = HashMap::new();
				let mut missing: Vec<Script> = vec![];
				for s in scripts {
					if let Some(v) = m.scanned.get(s) {
						pre_cached.entry(s.clone()).or_insert_with(|| v.clone());
					} else {
						missing.push(s.clone());
					}
				}
				// What an earlier view scanned is carried first, where the
				// blocks since leave it standing ([`Self::carry_scanned`]).
				let carried = if missing.is_empty() { None } else { m.carried.take() };
				// A scan carries the scripts the wallet will ask for in this
				// view as well ([`Self::scan_also`]).
				if !missing.is_empty() && carried.is_none() {
					missing.extend(m.also.iter().filter(|s| !m.scanned.contains_key(*s)).cloned());
				}
				missing.sort();
				missing.dedup();
				(m.view_drops, missing, m.key.as_ref().and_then(|k| BlockHash::from_str(&k.tip).ok()), carried, pre_cached)
			};
			if let Some(c) = carried {
				self.carry_scanned(c, drops);
				continue;
			}
			let mut fresh_by: HashMap<Script, Vec<(OutPoint, u64)>> = HashMap::new();
			if !missing.is_empty() {
				// The tip every part of the scan read the set at: an answer is
				// carried to a later view only when it is the view's own.
				let mut at: Option<Option<BlockHash>> = None;
				// The raw answer each part's read kept, and the block it names.
				let mut raw: Vec<(String, Option<BlockHash>)> = vec![];
				let mut by: HashMap<Script, Vec<(OutPoint, u64)>> = missing.iter().map(|s| (s.clone(), vec![])).collect();
				// In parts of at most `scan_most` scripts, each part a scan of
				// its own: all in one where the node's route takes it, else
				// SCAN_MOST a part, from the first refusal on. Every part's
				// answer is taken only if the view stood through all of them
				// (below).
				let mut parts: std::collections::VecDeque<&[Script]> = missing.chunks(self.scan_most() as usize).collect();
				while let Some(part) = parts.pop_front() {
					let descs: Vec<Value> = part.iter().map(|s| json!(format!("raw({})", hex(s.as_bytes())))).collect();
					self.memo.lock().expect("the chain memo").scans += 1;
					let params = [json!("start"), Value::Array(descs)];
					let v: Value = match self.call("scantxoutset", &params) {
						Ok(v) => v,
						Err(e) if part.len() > SCAN_MOST && scan_too_large(&e) => {
							self.scan_most.store(SCAN_MOST as u64, Ordering::SeqCst);
							for p in part.chunks(SCAN_MOST).rev() {
								parts.push_front(p);
							}
							continue;
						},
						Err(e) => return Err(node(e)),
					};
					// A scan another client aborted answers part of the set
					// (`success` false, arca #684): no answer of the view, so
					// the raw answer the read kept goes as well, unless another
					// caller's scan has replaced it since.
					let key = Self::read_key("scantxoutset", &params);
					if v["success"] != json!(true) {
						let mut m = self.memo.lock().expect("the chain memo");
						if matches!(m.view.get(&key), Some(Ok(kept)) if *kept == v) {
							m.remove_view(&key);
						}
						if m.view_drops != drops {
							m.remove_scans_off_tip(&raw);
						}
						return Err(Error::Node(format!(
							"the node did not complete the scan of its unspent outputs (success: {})", v["success"],
						)));
					}
					let best = v["bestblock"].as_str().and_then(|h| BlockHash::from_str(h).ok());
					raw.push((key, best));
					if let (Some(best), Some(tip)) = (best, tip) && best != tip {
						let mut m = self.memo.lock().expect("the chain memo");
						// Where the view moved meanwhile, the scan may be the
						// new view's own: it is read again there as it is.
						if m.view_drops != drops {
							m.remove_scans_off_tip(&raw);
							look_again(&moved)?;
						} else {
							m.remove_scans_off_tip(&raw[raw.len() - 1..]);
							m.looked = None;
							look_again(&|| format!("the node scanned its unspent outputs at block {} while its tip is {}", best, tip))?;
						}
						continue 'view;
					}
					at = Some(match at {
						None => best,
						Some(a) if a == best => a,
						Some(_) => None,
					});
					for u in v["unspents"].as_array().cloned().unwrap_or_default() {
						let txid = Txid::from_str(u["txid"].as_str().unwrap_or("")).map_err(|e| Error::Node(e.to_string()))?;
						let vout = u["vout"].as_u64().unwrap_or(0) as u32;
						let script = Script::from(unhex(u["scriptPubKey"].as_str().unwrap_or("")).map_err(|e| Error::Node(e.to_string()))?);
						if let Some(e) = by.get_mut(&script) {
							e.push((OutPoint::new(txid, vout), u["height"].as_u64().unwrap_or(0)));
						}
					}
				}
				let mut m = self.memo.lock().expect("the chain memo");
				// The view moved while the scan ran: what it found may be of
				// the next view, the rest of the last. Read again.
				if m.view_drops != drops {
					m.remove_scans_off_tip(&raw);
					look_again(&moved)?;
					continue;
				}
				let best_tip = match (at, tip) {
					(Some(Some(best)), Some(tip)) if best == tip => Some(tip),
					_ => None,
				};
				// Retain results in the bounded cache, while keeping `fresh_by`
				// so the current caller receives every requested script even if
				// bounded eviction drops entries from `m.scanned`.
				for (s, v) in &by {
					m.insert_scanned(s.clone(), v.clone(), best_tip);
				}
				fresh_by = by;
			}
			let m = self.memo.lock().expect("the chain memo");
			if m.view_drops != drops {
				look_again(&moved)?;
				continue;
			}
			let mut seen = std::collections::HashSet::new();
			let mut found = vec![];
			for s in scripts {
				if seen.insert(s) {
					if let Some(v) = fresh_by.get(s).or_else(|| pre_cached.get(s)).or_else(|| m.scanned.get(s)) {
						found.extend(v.iter().cloned());
					}
				}
			}
			break found;
		};
		// The transactions that pay them, read ahead: a wallet's on-chain
		// coins can number thousands, and each transaction is kept by its id.
		let mut txids: Vec<Txid> = found.iter().map(|(op, _)| op.txid).collect();
		txids.sort();
		txids.dedup();
		if txids.len() > 1 {
			self.read_ahead(txids.iter().map(|t| ("getrawtransaction".to_string(), vec![json!(t.to_string())])).collect());
		}
		let mut out = vec![];
		for (op, height) in found {
			let Some(tx) = self.transaction(&op.txid)? else { continue };
			let Some(o) = tx.output.get(op.vout as usize) else { continue };
			out.push((op, o.clone(), height));
		}
		Ok(out)
	}

	/// The largest mempool for which [`Self::unspent_many`] combines
	/// tip-cached confirmed UTXO reads (`gettxout(..., false)`) with the
	/// mempool's transactions instead of querying `gettxout(..., true)`.
	const MEMPOOL_UNSPENT_MOST: usize = BATCH_MOST;

	/// A complete, hash-verified snapshot of the mempool's spent and created
	/// outpoints for the current view, when the mempool has at most
	/// [`Self::MEMPOOL_UNSPENT_MOST`] transactions and does not amplify RPC
	/// traffic relative to `outpoint_count`. Returns `Ok(None)` to fall back
	/// cleanly to live `gettxout(..., true)`, and propagates transport errors.
	fn mempool_snapshot(&self, outpoint_count: usize) -> Result<Option<(ViewKey, std::collections::HashSet<OutPoint>, std::collections::HashSet<OutPoint>)>, Error> {
		match self.call::<Value>("getrawmempool", &[]) {
			Ok(_) => {},
			Err(e @ RpcError::Transport(_)) => return Err(node(e)),
			Err(_) => return Ok(None),
		}
		let key_before = {
			let m = self.memo.lock().expect("the chain memo");
			let Some(key_ref) = m.key.as_ref() else { return Ok(None) };
			if BlockHash::from_str(&key_ref.tip).is_err() {
				return Ok(None);
			}
			let pool_key = Self::read_key("getrawmempool", &[]);
			let Some(Ok(Value::Array(arr))) = m.pool.get(&pool_key) else { return Ok(None) };
			if arr.len() != key_ref.mempool.len() || key_ref.mempool.len() > Self::MEMPOOL_UNSPENT_MOST {
				return Ok(None);
			}
			if !key_ref.mempool.is_empty() {
				let uncached = key_ref.mempool.iter()
					.filter(|id| !m.named.contains_key(&Self::read_key("getrawtransaction", &[json!(id)])))
					.count();
				// Avoid RPC/bandwidth amplification when fetching uncached
				// mempool transactions would cost at least as many reads as
				// querying the outpoints directly.
				if uncached >= outpoint_count {
					return Ok(None);
				}
			}
			key_ref.clone()
		};
		if key_before.mempool.is_empty() {
			return Ok(Some((key_before, std::collections::HashSet::new(), std::collections::HashSet::new())));
		}
		let Some(parsed) = key_before.mempool.iter().map(|s| Txid::from_str(s).ok()).collect::<Option<Vec<_>>>() else {
			return Ok(None);
		};
		self.read_ahead(key_before.mempool.iter().map(|t| ("getrawtransaction".to_string(), vec![json!(t)])).collect());
		let mut spent = std::collections::HashSet::new();
		let mut created = std::collections::HashSet::new();
		for txid in parsed {
			let tx = match self.transaction_rpc(&txid) {
				Ok(Some(tx)) => tx,
				Ok(None) => return Ok(None),
				Err(e @ RpcError::Transport(_)) => return Err(node(e)),
				Err(_) => return Ok(None),
			};
			for i in &tx.input {
				if !i.is_pegin {
					spent.insert(i.previous_output);
				}
			}
			for vout in 0..tx.output.len() {
				created.insert(OutPoint::new(txid, vout as u32));
			}
		}
		if self.memo.lock().expect("the chain memo").key.as_ref() != Some(&key_before) {
			return Ok(None);
		}
		Ok(Some((key_before, spent, created)))
	}

	/// Queries `gettxout(outpoint, false)` and verifies that any reported
	/// `"bestblock"` matches `expected_tip`. Returns `Ok(None)` (evicting the
	/// mismatched view entry and clearing `looked`) if the node's tip moved
	/// ahead of `expected_tip`.
	fn unspent_in_chain_at(&self, outpoint: &OutPoint, expected_tip: &str) -> Result<Option<bool>, Error> {
		let params = [json!(outpoint.txid.to_string()), json!(outpoint.vout), json!(false)];
		let v: Value = self.call("gettxout", &params).map_err(node)?;
		if v.is_null() {
			return Ok(Some(false));
		}
		if let Some(bb) = v["bestblock"].as_str() {
			if bb != expected_tip {
				self.evict_view_call("gettxout", &params);
				self.memo.lock().expect("the chain memo").looked = None;
				return Ok(None);
			}
		}
		Ok(Some(true))
	}

	/// Fallback path for [`Self::unspent_many`]: queries `gettxout(..., true)`
	/// a chunk at a time.
	fn unspent_many_live(&self, outpoints: &[OutPoint], mut out: Vec<bool>, refresh_first: bool) -> Result<Vec<bool>, Error> {
		for (k, chunk) in outpoints.chunks(BATCH_MOST - LOOK.len()).enumerate() {
			if chunk.len() > 1 {
				// After the first, a chunk that would find the view more than
				// half spent takes a look of its own, carried in the same request
				// as the chunk: the view then stands while its answers are used.
				// The first (all of a wallet's few) reads in the view the
				// command stands in, as any read does, and keeps what a burst
				// of commands shares.
				if k > 0 || refresh_first {
					let mut m = self.memo.lock().expect("the chain memo");
					if m.batch != Some(false) && m.looked.is_none_or(|t| m.since(t) > VIEW_FOR / 2) {
						m.looked = None;
					}
				}
				self.read_ahead(chunk.iter().map(|o| ("gettxout".to_string(), vec![json!(o.txid.to_string()), json!(o.vout), json!(true)])).collect());
			}
			for o in chunk {
				out.push(self.unspent(o)?);
			}
		}
		Ok(out)
	}

	/// Whether each of `outpoints` is unspent ([`Self::unspent`]), read a
	/// batch at a time where the node takes one, each batch's answers used
	/// at once: read ahead all together, a few thousand of them take longer
	/// than a view stands, and the next look on a busy chain drops the
	/// answers that depend on the mempool before they are used.
	///
	/// When the mempool is small and loads cleanly, confirmed UTXO reads
	/// (`gettxout(..., false)`, kept in `Memo::view` for the whole block tip)
	/// are combined with the mempool's spent/created outpoints so repeat checks
	/// on the same tip avoid re-querying every output after unrelated mempool
	/// churn.
	pub fn unspent_many(&self, outpoints: &[OutPoint]) -> Result<Vec<bool>, Error> {
		let mut out = Vec::with_capacity(outpoints.len());
		let mut snap = if outpoints.len() > 1 { self.mempool_snapshot(outpoints.len())? } else { None };
		let mut pos = 0usize;
		for (k, chunk) in outpoints.chunks(BATCH_MOST - LOOK.len()).enumerate() {
			let Some((ref snap_key, _, _)) = snap else {
				return self.unspent_many_live(&outpoints[pos..], out, k > 0);
			};
			if chunk.len() > 1 {
				if k > 0 {
					let mut m = self.memo.lock().expect("the chain memo");
					if m.batch != Some(false) && m.looked.is_none_or(|t| m.since(t) > VIEW_FOR / 2) {
						m.looked = None;
					}
				}
				self.read_ahead(chunk.iter().map(|o| ("gettxout".to_string(), vec![json!(o.txid.to_string()), json!(o.vout), json!(false)])).collect());
			}
			if self.memo.lock().expect("the chain memo").key.as_ref() != Some(snap_key) {
				snap = self.mempool_snapshot(outpoints.len() - pos)?;
				if snap.is_none() {
					return self.unspent_many_live(&outpoints[pos..], out, k > 0);
				}
			}
			let mut live_needed: Vec<(usize, OutPoint)> = vec![];
			for (idx, o) in chunk.iter().enumerate() {
				let expected_tip = snap.as_ref().expect("checked").0.tip.as_str();
				let confirmed = self.unspent_in_chain_at(o, expected_tip)?;
				let stale = confirmed.is_none() || {
					let m = self.memo.lock().expect("the chain memo");
					snap.as_ref().is_none_or(|(sk, _, _)| m.key.as_ref() != Some(sk))
				};
				if stale {
					// Flush any deferred mempool-created slots in this chunk
					// before handing the rest off to the batched live path.
					if live_needed.len() > 1 {
						self.read_ahead(live_needed.iter().map(|(_, lo)| ("gettxout".to_string(), vec![json!(lo.txid.to_string()), json!(lo.vout), json!(true)])).collect());
					}
					for (slot, lo) in live_needed.drain(..) {
						out[slot] = self.unspent(&lo)?;
					}
					out.push(self.unspent(o)?);
					let next = pos + idx + 1;
					if next >= outpoints.len() {
						return Ok(out);
					}
					return self.unspent_many_live(&outpoints[next..], out, true);
				}
				let (_, spent, created) = snap.as_ref().expect("checked");
				if confirmed == Some(true) {
					out.push(!spent.contains(o));
				} else if created.contains(o) && !spent.contains(o) {
					let slot = out.len();
					out.push(false);
					live_needed.push((slot, *o));
				} else {
					out.push(false);
				}
			}
			if live_needed.len() > 1 {
				self.read_ahead(live_needed.iter().map(|(_, lo)| ("gettxout".to_string(), vec![json!(lo.txid.to_string()), json!(lo.vout), json!(true)])).collect());
			}
			for (slot, lo) in live_needed {
				out[slot] = self.unspent(&lo)?;
			}
			pos += chunk.len();
		}
		Ok(out)
	}

	/// Whether every output in `outpoints` is unspent in the active chain and
	/// mempool, reading ahead in chunks and stopping at the first spent output
	/// without prefetching later chunks or exposing later-input RPC errors.
	pub fn all_unspent(&self, outpoints: &[OutPoint]) -> Result<bool, Error> {
		for (k, chunk) in outpoints.chunks(BATCH_MOST - LOOK.len()).enumerate() {
			if chunk.len() > 1 {
				if k > 0 {
					let mut m = self.memo.lock().expect("the chain memo");
					if m.batch != Some(false) && m.looked.is_none_or(|t| m.since(t) > VIEW_FOR / 2) {
						m.looked = None;
					}
				}
				self.read_ahead(chunk.iter().map(|o| ("gettxout".to_string(), vec![json!(o.txid.to_string()), json!(o.vout), json!(true)])).collect());
			}
			for o in chunk {
				if !self.unspent(o)? {
					return Ok(false);
				}
			}
		}
		Ok(true)
	}

	/// Where each of `outputs` is now: an output equal to it (asset, value and
	/// script) that is unspent in the active chain's set of unspent outputs or
	/// made by a transaction in the mempool, and spent by nothing in the
	/// mempool; `None` where there is none. Outputs are found by script, so
	/// one paying the script another amount is not taken for it.
	///
	/// The mempool's transactions are those of the last look, while whether
	/// an output is spent is asked of the node as it stands. A step of the
	/// path that reached the node between the two (the operator's watcher
	/// publishing it, say) leaves the output it spends spent and the one it
	/// pays unseen, as if nothing of the path were unspent (arca #881). An
	/// output spent by nothing the look holds tells such a read: it is made
	/// again on a new look, [`LOCATE_READS`] times at most.
	pub fn locate(&self, outputs: &[TxOut]) -> Result<Vec<Option<OutPoint>>, Error> {
		let mut reads = 1;
		loop {
			let (found, unseen) = self.locate_once(outputs)?;
			if unseen.is_empty() || reads == LOCATE_READS {
				return Ok(found);
			}
			for op in &unseen {
				self.evict_view_call("gettxout", &[json!(op.txid.to_string()), json!(op.vout), json!(true)]);
			}
			self.memo.lock().expect("the chain memo").looked = None;
			reads += 1;
		}
	}

	/// One read of [`Self::locate`], and the outputs it found spent whose
	/// spender is not among the mempool's transactions it read.
	fn locate_once(&self, outputs: &[TxOut]) -> Result<(Vec<Option<OutPoint>>, Vec<OutPoint>), Error> {
		let mut found: Vec<Option<OutPoint>> = vec![None; outputs.len()];
		let mut spent: Vec<OutPoint> = vec![];
		if outputs.is_empty() {
			return Ok((found, spent));
		}
		let mut scripts: Vec<Script> = outputs.iter().map(|o| o.script_pubkey.clone()).collect();
		scripts.sort();
		scripts.dedup();
		// Whether each output found is spent in the mempool, a batch at a
		// time; and the mempool's transactions read ahead in batches
		// ([`Self::mempool_txs`]), not one request each: a wallet following
		// many forfeits locates each, and a busy mempool holds dozens.
		let paying: Vec<(OutPoint, TxOut)> = self.coins_at(&scripts)?.into_iter().map(|(op, o, _)| (op, o)).collect();
		let unspent = self.unspent_many(&paying.iter().map(|(op, _)| *op).collect::<Vec<_>>())?;
		for ((op, o), unspent) in paying.into_iter().zip(unspent) {
			if let Some(i) = outputs.iter().enumerate().position(|(i, w)| *w == o && found[i].is_none()) {
				if unspent {
					found[i] = Some(op);
				} else {
					spent.push(op);
				}
			}
		}
		let mempool = self.mempool_txs()?;
		for tx in &mempool {
			let txid = tx.txid();
			for (j, o) in tx.output.iter().enumerate() {
				if let Some(i) = outputs.iter().enumerate().position(|(i, w)| w == o && found[i].is_none()) {
					let op = OutPoint::new(txid, j as u32);
					if self.unspent(&op)? {
						found[i] = Some(op);
					} else {
						spent.push(op);
					}
				}
			}
		}
		spent.retain(|op| !mempool.iter().any(|tx| tx.input.iter().any(|i| !i.is_pegin && i.previous_output == *op)));
		Ok((found, spent))
	}

	/// Which of `scripts`, the lineage of a coin that descends from `roots`
	/// ([`arca_covenant::ValidCoin::roots`]), an output of the active chain or
	/// of the mempool pays. Every output of the lineage is made only by a
	/// chain of spends that starts at a root, so a root unspent in the chain
	/// and in the mempool has nothing of it on-chain, and no block is read for
	/// it: one batch of `gettxout` answers a coin whose roots all stand, as a
	/// received coin's do. The blocks are read only from the lowest block
	/// holding a spent root, where its spender and every descendant are; and
	/// from `from_height` when a spent root's transaction is in no block of
	/// the active chain (the node read it for no root it holds).
	pub fn lineage_seen(&self, scripts: &BTreeSet<Script>, roots: &[OutPoint], from_height: u64) -> Result<BTreeSet<Script>, Error> {
		if scripts.is_empty() {
			return Ok(BTreeSet::new());
		}
		match self.descendants_from(roots, from_height)? {
			None => Ok(BTreeSet::new()),
			Some(from) => self.scripts_seen(scripts, from),
		}
	}

	/// Which of `outpoints` are unspent on the active chain, read in as
	/// few requests as the node takes, and answered from those reads at once.
	pub fn unspent_of(&self, outpoints: &[OutPoint]) -> Result<std::collections::BTreeSet<OutPoint>, Error> {
		self.read_ahead(outpoints.iter().map(|o| ("gettxout".to_string(), vec![json!(o.txid.to_string()), json!(o.vout), json!(true)])).collect());
		let mut out = std::collections::BTreeSet::new();
		for o in outpoints {
			if self.unspent(o)? {
				out.insert(*o);
			}
		}
		Ok(out)
	}

	/// The lowest height of the active chain at which an output descending
	/// from `roots` can be, `None` when none can: every root unspent, in the
	/// chain and in the mempool, has nothing made from it anywhere. A spent
	/// root's descendants are at or above its own block, or in the mempool
	/// alone (above the tip) when the root was made there; `from_height`
	/// where its transaction is in no block of the active chain.
	pub fn descendants_from(&self, roots: &[OutPoint], from_height: u64) -> Result<Option<u64>, Error> {
		self.read_ahead(roots.iter().map(|o| ("gettxout".to_string(), vec![json!(o.txid.to_string()), json!(o.vout), json!(true)])).collect());
		let mut from: Option<u64> = None;
		for root in roots {
			if self.unspent(root)? {
				continue;
			}
			let at = match self.tx_block(&root.txid)? {
				Some((_, h)) => h,
				None if self.in_mempool(&root.txid)? => self.tip()?.height.saturating_add(1),
				None => from_height,
			};
			from = Some(from.map_or(at, |f| f.min(at)));
		}
		Ok(from)
	}

	/// Which of `scripts` an output of the active chain from `from_height` up,
	/// or of the mempool, pays: the index of the chain the lineage check asks.
	/// Stops as soon as every requested script has been seen, and checks the
	/// mempool only when some scripts remain unseen on-chain.
	pub fn scripts_seen(&self, scripts: &BTreeSet<Script>, from_height: u64) -> Result<BTreeSet<Script>, Error> {
		if scripts.is_empty() {
			return Ok(BTreeSet::new());
		}
		let digests: Vec<(u64, &Script)> = scripts.iter().map(|s| (script_digest(s), s)).collect();
		let (mut seen, _) = self.walk_seen_windows(from_height, BTreeSet::new, |seen, window| {
			for (_, hash, b) in window {
				if !digests.iter().any(|(d, s)| !seen.contains(*s) && b.may_pay(*d)) {
					continue;
				}
				for tx in self.raw_block(hash).map_err(node)?.txdata {
					for o in tx.output {
						if scripts.contains(&o.script_pubkey) {
							seen.insert(o.script_pubkey);
						}
					}
				}
				if seen.len() == scripts.len() {
					return Ok(WalkStep::Done);
				}
			}
			Ok(WalkStep::Continue)
		})?;
		if seen.len() < scripts.len() {
			for tx in self.mempool_txs()? {
				for o in &tx.output {
					if scripts.contains(&o.script_pubkey) {
						seen.insert(o.script_pubkey.clone());
					}
				}
			}
		}
		Ok(seen)
	}

	/// The first transaction of the active chain from `from_height` up that
	/// pays `output` (asset, value and script), if any: what a wallet re-checks
	/// a leaf against when its round is gone.
	pub fn find_payment(&self, output: &TxOut, from_height: u64) -> Result<Option<(Transaction, u64)>, Error> {
		Ok(self.find_payments(&[(output.clone(), from_height)])?.pop().flatten())
	}

	/// [`Self::find_payment`], reading at most `reach` blocks from
	/// `from_height`: a payment in them is found as [`Self::find_payment`]
	/// finds it; the answer says the search was cut short
	/// ([`Search::CutShort`]) when they end below the tip and none of them
	/// pays it.
	pub fn find_payment_within(&self, output: &TxOut, from_height: u64, reach: u64) -> Result<Search<(Transaction, u64)>, Error> {
		let wanted = [(output.clone(), from_height)];
		let (by_script, by_digest) = Self::index_wanted(&wanted);
		let to = Some(from_height.saturating_add(reach.max(1) - 1));
		let ((mut found, _), _) = self.walk_seen_windows_to(
			from_height,
			to,
			|| (vec![None], 1usize),
			|(found, left), window| self.payments_in_indexed(&wanted, &by_script, &by_digest, window, found.as_mut_slice(), left),
		)?;
		match found.pop().flatten() {
			Some(f) => Ok(Search::Found(f)),
			None => self.not_found_to(to),
		}
	}

	/// [`Self::find_payment`] of each of `wanted` (an output, and the height
	/// it is looked for from), in one pass over the blocks: from the lowest
	/// of those heights up in [`BATCH_MOST`]-block windows, each block read
	/// and decoded once for all of them, ending as soon as every one is found.
	/// Each answer is the one [`Self::find_payment`] gives for it alone: the
	/// first transaction from its own height up that pays it.
	pub fn find_payments(&self, wanted: &[(TxOut, u64)]) -> Result<Vec<Option<(Transaction, u64)>>, Error> {
		let Some(from) = wanted.iter().map(|(_, h)| *h).min() else { return Ok(vec![]) };
		let (by_script, by_digest) = Self::index_wanted(wanted);
		let ((found, _), _) = self.walk_seen_windows(
			from,
			|| (vec![None; wanted.len()], wanted.len()),
			|(found, left), window| self.payments_in_indexed(wanted, &by_script, &by_digest, window, found.as_mut_slice(), left),
		)?;
		Ok(found)
	}

	/// [`Self::find_payment`] from `from_height`, or, when `after` names a
	/// block (height and hash) an earlier search of it read up to and found
	/// nothing, from the block above it, provided the stretch read now hangs
	/// from that very block: its lowest block's parent is it. Every block the
	/// earlier search read is then this chain's, since a hash names all its
	/// ancestors; otherwise (a reorganisation below it, of any depth) the
	/// search reads from `from_height`. With the answer, the block at the top
	/// of the stretch read: every block read is it or one of its ancestors,
	/// so it is what a later search may start above.
	/// The payment of forfeit `f`'s output `output` in the active chain, as
	/// `watch_forfeit` follows it across sessions: searched from above the
	/// block the store says the last empty search reached
	/// (`forfeit.searched`), on the terms of [`Self::find_payment_after`],
	/// and, when none is found, the top of the stretch read kept as the next
	/// search's start. `between` runs after the mark is read and before the
	/// search (a test's node moving meanwhile; `watch_forfeit` passes
	/// nothing).
	pub(crate) fn find_forfeit_payment(&self, store: &super::store::Store, f: &super::store::ForfeitRow, output: &TxOut,
		between: impl FnOnce()) -> Result<Option<(Transaction, u64)>, Error>
	{
		let after = store.forfeit_searched(&f.leaf_id, &f.round)?
			.and_then(|(h, hash)| BlockHash::from_str(&hash).ok().map(|b| (h, b)));
		between();
		let (found, top) = self.find_payment_after(output, f.from_height, after)?;
		if let (None, Some((h, hash))) = (&found, top) {
			store.set_forfeit_searched(&f.leaf_id, &f.round, h, &hash.to_string())?;
		}
		Ok(found)
	}

	pub fn find_payment_after(&self, output: &TxOut, from_height: u64, after: Option<(u64, BlockHash)>)
		-> Result<(Option<(Transaction, u64)>, Option<(u64, BlockHash)>), Error>
	{
		let wanted = [(output.clone(), from_height)];
		let (by_script, by_digest) = Self::index_wanted(&wanted);
		let tip = self.tip()?;
		if let Some((h, hash)) = after.filter(|(h, _)| *h >= from_height) {
			if h >= tip.height {
				// Nothing above it: the block itself must still stand.
				if self.block_hash(h)? == Some(hash) {
					return Ok((None, Some((h, hash))));
				}
				self.drop_view();
			} else {
				let res = self.walk_seen_windows_anchored(
					h + 1,
					Some((h, hash)),
					None,
					|| (vec![None], 1usize),
					|(found, left), window| self.payments_in_indexed(&wanted, &by_script, &by_digest, window, found.as_mut_slice(), left),
				)?;
				match res {
					AnchoredWalk::Complete((mut found, _), top) => return Ok((found.pop().flatten(), top)),
					AnchoredWalk::Empty if self.block_hash(h)? == Some(hash) => return Ok((None, Some((h, hash)))),
					AnchoredWalk::Empty | AnchoredWalk::AnchorMismatch => {
						self.drop_view();
					},
				}
			}
		}
		let ((mut found, _), top) = self.walk_seen_windows(
			from_height,
			|| (vec![None], 1usize),
			|(found, left), window| self.payments_in_indexed(&wanted, &by_script, &by_digest, window, found.as_mut_slice(), left),
		)?;
		Ok((found.pop().flatten(), top))
	}

	/// Groups `wanted` indices by script and by script digest for fast lookup
	/// across every window of a payment search.
	fn index_wanted(wanted: &[(TxOut, u64)]) -> (HashMap<&Script, Vec<usize>>, HashMap<u64, Vec<usize>>) {
		let mut by_script: HashMap<&Script, Vec<usize>> = HashMap::new();
		let mut by_digest: HashMap<u64, Vec<usize>> = HashMap::new();
		for (i, (o, _)) in wanted.iter().enumerate() {
			by_script.entry(&o.script_pubkey).or_default().push(i);
			by_digest.entry(script_digest(&o.script_pubkey)).or_default().push(i);
		}
		(by_script, by_digest)
	}

	/// The first payment of each of `wanted` in the blocks of `range` (lowest
	/// first), into `found`, returning [`WalkStep::Done`] once every wanted
	/// output has been found (`*left == 0`).
	fn payments_in_indexed(
		&self,
		wanted: &[(TxOut, u64)],
		by_script: &HashMap<&Script, Vec<usize>>,
		by_digest: &HashMap<u64, Vec<usize>>,
		range: &[(u64, BlockHash, Arc<BlockSeen>)],
		found: &mut [Option<(Transaction, u64)>],
		left: &mut usize,
	) -> Result<WalkStep, Error> {
		if *left == 0 {
			return Ok(WalkStep::Done);
		}
		for (h, hash, b) in range {
			let h = *h;
			// A script that one of them pays is in this block: the block is
			// decoded and its outputs compared in full, in order.
			if !by_digest.iter().any(|(d, ix)| ix.iter().any(|&i| found[i].is_none() && h >= wanted[i].1) && b.may_pay(*d)) {
				continue;
			}
			let block = self.raw_block(hash).map_err(node)?;
			for tx in &block.txdata {
				for o in &tx.output {
					let Some(ix) = by_script.get(&o.script_pubkey) else { continue };
					for &i in ix {
						if found[i].is_none() && h >= wanted[i].1 && *o == wanted[i].0 {
							found[i] = Some((tx.clone(), h));
							*left -= 1;
						}
					}
				}
			}
			if *left == 0 {
				return Ok(WalkStep::Done);
			}
		}
		Ok(WalkStep::Continue)
	}

	/// The transaction that spends `outpoint`, in the mempool or in a block
	/// of the active chain from `from_height` up, and its height (`None` for
	/// the mempool). An output unspent in the chain and in the mempool has
	/// none, and no block is read for it; a spent one's spender is in no
	/// block below the one holding the output.
	pub fn spender(&self, outpoint: &OutPoint, from_height: u64) -> Result<Option<(Transaction, Option<u64>)>, Error> {
		Ok(match self.spender_to(outpoint, from_height, None)? {
			Search::Found(s) => Some(s),
			Search::Absent | Search::CutShort { .. } => None,
		})
	}

	/// [`Self::spender`], reading at most `reach` blocks from where its
	/// search starts (the higher of `from_height` and the block holding the
	/// output): a spender in the mempool or in those blocks is found as
	/// [`Self::spender`] finds it, and one above them is not looked for; the
	/// answer says so ([`Search::CutShort`]) when they end below the tip. An
	/// output unspent is [`Search::Absent`], and no block is read for it.
	pub fn spender_within(&self, outpoint: &OutPoint, from_height: u64, reach: u64) -> Result<Search<(Transaction, Option<u64>)>, Error> {
		self.spender_to(outpoint, from_height, Some(reach))
	}

	fn spender_to(&self, outpoint: &OutPoint, from_height: u64, reach: Option<u64>) -> Result<Search<(Transaction, Option<u64>)>, Error> {
		if self.unspent(outpoint)? {
			return Ok(Search::Absent);
		}
		let spends = |tx: &Transaction| tx.input.iter().any(|i| i.previous_output == *outpoint);
		if let Some(tx) = self.mempool_txs()?.into_iter().find(|tx| spends(tx)) {
			return Ok(Search::Found((tx, None)));
		}
		let from = match self.tx_block(&outpoint.txid)? {
			Some((_, h)) => from_height.max(h),
			None => from_height,
		};
		let to = reach.map(|r| from.saturating_add(r.max(1) - 1));
		let wanted = outpoint_digest(outpoint);
		let (found, _) = self.walk_seen_windows_to(from, to, || None, |found, window| {
			for (h, hash, b) in window {
				if !b.may_spend(wanted) {
					continue;
				}
				// A digest that matched by chance: the block holds no such spend.
				if let Some(tx) = self.raw_block(hash).map_err(node)?.txdata.into_iter().find(|tx| spends(tx)) {
					*found = Some((tx, Some(*h)));
					return Ok(WalkStep::Done);
				}
			}
			Ok(WalkStep::Continue)
		})?;
		match found {
			Some(s) => Ok(Search::Found(s)),
			None => self.not_found_to(to),
		}
	}

	/// What a search that read up to height `to` (to the tip, without one)
	/// and found nothing says: [`Search::CutShort`] when `to` is below the
	/// tip, else [`Search::Absent`].
	fn not_found_to<T>(&self, to: Option<u64>) -> Result<Search<T>, Error> {
		Ok(match to {
			Some(to) if to < self.tip()?.height => Search::CutShort { to },
			_ => Search::Absent,
		})
	}

	/// Returns the verified chain `from..=top_height` ending at `top_hash`
	/// directly from [`Memo::seen`] when every block in the stretch is already
	/// cached in memory with matching heights and acyclic parent links, making
	/// zero RPCs and zero block decodes.
	fn cached_seen_range(&self, from: u64, top_height: u64, top_hash: BlockHash) -> Option<Vec<(u64, BlockHash, Arc<BlockSeen>)>> {
		if from > top_height {
			return Some(vec![]);
		}
		let m = self.memo.lock().expect("the chain memo");
		let Some(need) = (top_height - from).checked_add(1) else {
			return None;
		};
		if (m.seen.len() as u64) < need || m.seen.get(&top_hash).is_none_or(|b| b.height != top_height || b.prev == top_hash) {
			return None;
		}
		let mut out = Vec::with_capacity(need as usize);
		let mut h = top_height;
		let mut hash = top_hash;
		loop {
			let b = m.seen.get(&hash)?.clone();
			if b.height != h || b.prev == hash {
				return None;
			}
			let prev = b.prev;
			out.push((h, hash, b));
			if h == from {
				break;
			}
			hash = prev;
			h -= 1;
		}
		out.reverse();
		Some(out)
	}

	/// Walks the active chain from `from` up to the tip in bottom-up windows
	/// of at most [`BATCH_MOST`] blocks, stopping as soon as `visit` returns
	/// [`WalkStep::Done`]. Reuses [`Memo::seen`] directly with zero extra RPCs
	/// when `from..=tip` is already cached, catches up a warm index in O(1)
	/// RPCs when the tip advances within one window, batches warm window-top
	/// hashes, and prefetches each cold window in a single hash batch before
	/// fetching its blocks. Verifies parent-hash continuity across window
	/// boundaries and restarts cleanly on a mid-search reorganisation or
	/// shortening (bounded by [`WINDOW_ATTEMPTS`] before falling back to a
	/// single [`Self::seen_range`] call).
	fn walk_seen_windows<S>(
		&self,
		from: u64,
		make_state: impl Fn() -> S,
		visit: impl FnMut(&mut S, &[(u64, BlockHash, Arc<BlockSeen>)]) -> Result<WalkStep, Error>,
	) -> Result<(S, Option<(u64, BlockHash)>), Error> {
		self.walk_seen_windows_to(from, None, make_state, visit)
	}

	/// [`Self::walk_seen_windows`], up to height `to` at most when it is
	/// given: the blocks above it are not read, and the top of the stretch
	/// read is the block at `to` (or the tip, when lower).
	fn walk_seen_windows_to<S>(
		&self,
		from: u64,
		to: Option<u64>,
		make_state: impl Fn() -> S,
		visit: impl FnMut(&mut S, &[(u64, BlockHash, Arc<BlockSeen>)]) -> Result<WalkStep, Error>,
	) -> Result<(S, Option<(u64, BlockHash)>), Error> {
		match self.walk_seen_windows_anchored(from, None, to, &make_state, visit)? {
			AnchoredWalk::Complete(state, top) => Ok((state, top)),
			AnchoredWalk::Empty | AnchoredWalk::AnchorMismatch => Ok((make_state(), None)),
		}
	}

	/// Walks the active chain from `from` up to the view's tip in bottom-up
	/// windows of at most [`BATCH_MOST`] blocks, stopping as soon as `visit`
	/// returns [`WalkStep::Done`].
	///
	/// When `anchor` is `Some((ah, ahash))`, the first block at `from` must sit
	/// at `ah + 1` with `prev == ahash`; otherwise [`AnchoredWalk::AnchorMismatch`]
	/// is returned immediately without reading higher windows, and an empty
	/// stretch returns [`AnchoredWalk::Empty`].
	///
	/// Uses [`Self::cached_seen_range`] directly when `from..=tip` is already in
	/// [`Memo::seen`], catches up only the top window when a warm index is within
	/// [`BATCH_MOST`] blocks of the tip, batches up to [`BATCH_MOST`] warm
	/// window-top `getblockhash` calls per request when walking warm history, and
	/// prefetches each cold window's `getblockhash` range in one batch so cold
	/// windows cost two RPCs each. Verifies parent-hash continuity across window
	/// boundaries, retries with [`Self::drop_view`] on mid-search reorgs or
	/// shortening below visited windows (up to [`WINDOW_ATTEMPTS`] attempts),
	/// drops any view proven stale on completion, and falls back to a single
	/// [`Self::seen_range`] call if retries are exhausted.
	///
	/// With `limit`, the walk ends at that height when it is below the tip:
	/// no block above it is read.
	fn walk_seen_windows_anchored<S>(
		&self,
		from: u64,
		anchor: Option<(u64, BlockHash)>,
		limit: Option<u64>,
		make_state: impl Fn() -> S,
		mut visit: impl FnMut(&mut S, &[(u64, BlockHash, Arc<BlockSeen>)]) -> Result<WalkStep, Error>,
	) -> Result<AnchoredWalk<S>, Error> {
		let contradicts_tip = |top: Option<(u64, BlockHash)>, hi: u64, tip: &Tip| -> bool {
			top.is_some_and(|(h, hash)| h < hi || (h == tip.height && hash != tip.hash))
		};
		for _ in 0..WINDOW_ATTEMPTS {
			let mut state = make_state();
			let tip = self.tip()?;
			let top = limit.map_or(tip.height, |l| l.min(tip.height));
			if from > top {
				return Ok(if anchor.is_some() { AnchoredWalk::Empty } else { AnchoredWalk::Complete(state, None) });
			}
			let mut cached = self.cached_seen_range(from, tip.height, tip.hash);
			if cached.is_none() {
				let catch_lo = from.max(tip.height.saturating_sub(BATCH_MOST as u64 - 1));
				let catch_up = {
					let m = self.memo.lock().expect("the chain memo");
					(m.seen.len() as u64) >= catch_lo.saturating_sub(from)
						&& !m.seen.is_empty()
						&& m.seen_max_height.is_some_and(|max_h| {
							max_h >= from && tip.height.saturating_sub(max_h) <= BATCH_MOST as u64
						})
				};
				// The tail caught up ends at `top`: a walk within a limit below
				// the tip reads no block above it, the tail's top named by its
				// height rather than by the tip's hash.
				let top_hash = if !catch_up || top < catch_lo {
					None
				} else if top == tip.height {
					Some(tip.hash)
				} else {
					self.block_hash(top)?
				};
				if let Some(top_hash) = top_hash {
					if self.cached_seen_range(catch_lo, top, top_hash).is_none() {
						self.see_blocks(catch_lo, top, &top_hash)?;
					}
					cached = self.cached_seen_range(from, top, top_hash);
				}
			}
			if let Some(mut range) = cached {
				// Below the limit only: the range runs from `from` up, a block a height.
				range.truncate((top - from + 1) as usize);
				if let Some((ah, ahash)) = anchor {
					match range.first() {
						None => return Ok(AnchoredWalk::Empty),
						Some((first_h, _, first_b)) if *first_h == ah + 1 && first_b.prev == ahash => {},
						Some(_) => return Ok(AnchoredWalk::AnchorMismatch),
					}
				}
				let top = range.last().map(|(h, hash, _)| (*h, *hash));
				if !range.is_empty() {
					let _ = visit(&mut state, &range)?;
				}
				return Ok(AnchoredWalk::Complete(state, top));
			}
			let (seen_max, seen_len) = {
				let m = self.memo.lock().expect("the chain memo");
				(m.seen_max_height, m.seen.len() as u64)
			};
			let mut warm_prefetched_to: Option<u64> = None;
			let mut lo = from;
			let mut prev_top: Option<(u64, BlockHash)> = None;
			let mut last_hi = from;
			let mut broke = false;
			while lo <= top {
				let hi = lo.saturating_add(BATCH_MOST as u64 - 1).min(top);
				last_hi = hi;
				if seen_max.is_none_or(|max_h| hi > max_h) || seen_len < (hi - lo) + 1 {
					// Cold window: prefetch all hashes in lo..=hi so seen_range's
					// block_hash(hi) and see_blocks's lo..=hi share one batch RPC.
					self.read_ahead((lo..=hi).map(|x| ("getblockhash".to_string(), vec![json!(x)])).collect());
				} else if let Some(max_h) = seen_max {
					// Warm window: batch up to BATCH_MOST warm window-top hashes
					// in a single RPC (covers up to 4,096 warm blocks per round trip).
					if warm_prefetched_to.is_none_or(|to| hi > to) {
						let mut tops = Vec::new();
						let mut w_lo = lo;
						while tops.len() < BATCH_MOST && w_lo <= top {
							let w_hi = w_lo.saturating_add(BATCH_MOST as u64 - 1).min(top);
							if w_hi > max_h {
								break;
							}
							tops.push(("getblockhash".to_string(), vec![json!(w_hi)]));
							warm_prefetched_to = Some(w_hi);
							if w_hi == top {
								break;
							}
							w_lo = w_hi + 1;
						}
						if tops.len() >= 2 {
							self.read_ahead(tops);
						}
					}
				}
				let window = self.seen_range(lo, hi)?;
				let Some((first_h, _, first_b)) = window.first() else {
					if prev_top.is_some() {
						broke = true;
						break;
					}
					self.drop_view();
					if anchor.is_some() {
						return Ok(AnchoredWalk::Empty);
					}
					return Ok(AnchoredWalk::Complete(state, None));
				};
				if let Some((prev_h, prev_hash)) = prev_top {
					if *first_h != prev_h + 1 || first_b.prev != prev_hash {
						broke = true;
						break;
					}
				} else if let Some((ah, ahash)) = anchor {
					if *first_h != ah + 1 || first_b.prev != ahash {
						if contradicts_tip(window.last().map(|(h, hash, _)| (*h, *hash)), hi, &tip) {
							self.drop_view();
						}
						return Ok(AnchoredWalk::AnchorMismatch);
					}
				} else if *first_h != lo {
					broke = true;
					break;
				}
				let win_top = window.last().map(|(h, hash, _)| (*h, *hash));
				prev_top = win_top;
				if matches!(visit(&mut state, &window)?, WalkStep::Done) {
					if contradicts_tip(prev_top, hi, &tip) {
						self.drop_view();
					}
					return Ok(AnchoredWalk::Complete(state, prev_top));
				}
				if win_top.is_none_or(|(h, _)| h < hi) || hi == top {
					break;
				}
				lo = hi + 1;
			}
			if !broke {
				if contradicts_tip(prev_top, last_hi, &tip) {
					self.drop_view();
				}
				return Ok(AnchoredWalk::Complete(state, prev_top));
			}
			self.drop_view();
		}
		let mut state = make_state();
		let tip = self.tip()?;
		let to = limit.map_or(tip.height, |l| l.min(tip.height));
		let range = self.seen_range(from, to)?;
		let top = range.last().map(|(h, hash, _)| (*h, *hash));
		if (range.is_empty() && from <= to) || contradicts_tip(top, to, &tip) {
			self.drop_view();
		}
		if let Some((ah, ahash)) = anchor {
			match range.first() {
				None => return Ok(AnchoredWalk::Empty),
				Some((first_h, _, first_b)) if *first_h == ah + 1 && first_b.prev == ahash => {},
				Some(_) => return Ok(AnchoredWalk::AnchorMismatch),
			}
		}
		if !range.is_empty() {
			let _ = visit(&mut state, &range)?;
		}
		Ok(AnchoredWalk::Complete(state, top))
	}

	/// The blocks of the active chain from `from` to `to` (the tip at most),
	/// lowest first, each with its hash and what it pays and spends
	/// ([`BlockSeen`]). Only the hash at the top is read in this view: every
	/// block below it is its parent's child, so each is reached from the one
	/// above through its parent's hash, and a block seen in any earlier search
	/// is not read again. One not seen yet is read with the blocks below it,
	/// [`BATCH_MOST`] at a time, where the node takes a batch.
	pub(crate) fn seen_range(&self, from: u64, to: u64) -> Result<Vec<(u64, BlockHash, Arc<BlockSeen>)>, Error> {
		let mut out = vec![];
		let tip = self.tip()?;
		let to = to.min(tip.height);
		if from > to {
			return Ok(out);
		}
		if to == tip.height {
			if let Some(cached) = self.cached_seen_range(from, tip.height, tip.hash) {
				return Ok(cached);
			}
		}
		// The node's chain may be shorter than the view's tip (a
		// reorganisation since the look): start at the highest height it
		// still has, as the block-by-block search ran up to the first height
		// missing.
		let mut h = to;
		let mut hash = loop {
			match self.block_hash(h)? {
				Some(hash) => break hash,
				None if h > from => h -= 1,
				None => return Ok(out),
			}
		};
		loop {
			let known = self.memo.lock().expect("the chain memo").seen.get(&hash).cloned()
				.filter(|b| b.height == h && b.prev != hash);
			let b = match known {
				Some(b) => b,
				None => {
					self.see_blocks(from.max(h.saturating_sub(BATCH_MOST as u64 - 1)), h, &hash)?;
					self.memo.lock().expect("the chain memo").seen.get(&hash).cloned()
						.filter(|b| b.height == h && b.prev != hash)
						.ok_or_else(|| Error::Node(format!("block {} at height {} could not be read", hash, h)))?
				},
			};
			let prev = b.prev;
			out.push((h, hash, b));
			if h == from {
				break;
			}
			hash = prev;
			h -= 1;
		}
		out.reverse();
		Ok(out)
	}

	/// Reads the blocks at heights `lo` to `hi` not seen yet, in one batch of
	/// hashes and one of blocks, and keeps what each pays and spends; and the
	/// block `top` (the one a search reached at `hi` through its child) by
	/// its hash, should the chain have moved since and the height name
	/// another.
	fn see_blocks(&self, lo: u64, hi: u64, top: &BlockHash) -> Result<(), Error> {
		self.read_ahead((lo..=hi).map(|x| ("getblockhash".to_string(), vec![json!(x)])).collect());
		let mut wanted: Vec<(BlockHash, u64)> = vec![(*top, hi)];
		for x in lo..=hi {
			if let Some(hash) = self.block_hash(x)? {
				if hash != *top {
					wanted.push((hash, x));
				}
			}
		}
		{
			let m = self.memo.lock().expect("the chain memo");
			wanted.retain(|(hash, height)| m.seen.get(hash).is_none_or(|b| b.height != *height || b.prev == *hash));
		}
		self.read_ahead(wanted.iter().map(|(hash, _)| ("getblock".to_string(), vec![json!(hash.to_string()), json!(0)])).collect());
		for (hash, height) in wanted {
			let block = match self.raw_block(&hash) {
				Ok(block) => block,
				Err(e) => {
					self.evict_height_lookup(height, &hash);
					return Err(node(e));
				},
			};
			if u64::from(block.header.height) != height {
				self.evict_height_lookup(height, &hash);
				self.memo.lock().expect("the chain memo").remove_named(&Self::read_key("getblock", &[json!(hash.to_string()), json!(0)]));
				return Err(Error::Node(format!(
					"the node served block {} at height {} for height {}",
					hash, block.header.height, height,
				)));
			}
			let b = Arc::new(BlockSeen::of(&block, height));
			// What a search needs of the block is kept; its bytes are not, so a
			// long search holds a few bytes a transaction rather than every
			// block it crossed. A search that finds what it looks for in it
			// reads the block again.
			let mut m = self.memo.lock().expect("the chain memo");
			m.remove_named(&Self::read_key("getblock", &[json!(hash.to_string()), json!(0)]));
			let prev_entry = m.seen.insert(hash, b);
			if prev_entry.is_none() || prev_entry.as_ref().is_some_and(|old| old.height != height || old.prev == hash) {
				m.unkept.push(hash);
			}
			if prev_entry.as_ref().is_some_and(|old| Some(old.height) == m.seen_max_height && old.height > height) {
				m.seen_max_height = m.seen.values().map(|v| v.height).max();
			} else {
				m.seen_max_height = Some(m.seen_max_height.map_or(height, |cur| cur.max(height)));
			}
			m.prune_seen_in_memory();
		}
		Ok(())
	}

	/// Every block of the active chain from `from_height` to `to_height` (the
	/// tip at most), in order, handed to `f` until it answers `true`. Read
	/// [`BATCH_MOST`] at a time, where the node takes a batch: a node behind a
	/// proxy answers each request after a round trip, and one read per block
	/// made a scan of an hour of blocks take minutes. A search for what blocks
	/// pay or spend uses [`Self::seen_range`], which reads each block once.
	pub fn each_block_to(&self, from_height: u64, to_height: u64, mut f: impl FnMut(u64, Block) -> Result<bool, Error>) -> Result<(), Error> {
		let tip = Tip { height: to_height.min(self.tip()?.height), ..self.tip()? };
		let mut h = from_height;
		while h <= tip.height {
			let end = h.saturating_add(BATCH_MOST as u64 - 1).min(tip.height);
			self.read_ahead((h..=end).map(|x| ("getblockhash".to_string(), vec![json!(x)])).collect());
			let mut hashes = Vec::with_capacity((end - h + 1) as usize);
			for x in h..=end {
				match self.block_hash(x)? {
					Some(hash) => hashes.push((x, hash)),
					None => break,
				}
			}
			self.read_ahead(hashes.iter().map(|(_, hash)| ("getblock".to_string(), vec![json!(hash.to_string()), json!(0)])).collect());
			let short = hashes.len() as u64 != end - h + 1;
			for (x, hash) in hashes {
				let block_key = Self::read_key("getblock", &[json!(hash.to_string()), json!(0)]);
				let had_named = self.memo.lock().expect("the chain memo").named.contains_key(&block_key);
				let block = match self.raw_block(&hash) {
					Ok(block) => block,
					Err(e) => {
						self.evict_height_lookup(x, &hash);
						return Err(node(e));
					},
				};
				if !had_named {
					self.memo.lock().expect("the chain memo").remove_named(&block_key);
				}
				if u64::from(block.header.height) != x {
					self.evict_height_lookup(x, &hash);
					return Err(Error::Node(format!(
						"the node served block {} at height {} for height {}",
						hash, block.header.height, x,
					)));
				}
				if f(x, block)? {
					return Ok(());
				}
			}
			if short {
				break;
			}
			h = end + 1;
		}
		Ok(())
	}

	/// The transactions in the node's mempool, read at once where the node
	/// takes a batch.
	pub fn mempool_txs(&self) -> Result<Vec<Transaction>, Error> {
		let ids: Vec<String> = self.call("getrawmempool", &[]).map_err(node)?;
		self.read_ahead(ids.iter().map(|t| ("getrawtransaction".to_string(), vec![json!(t)])).collect());
		let mut txs = Vec::with_capacity(ids.len());
		for id in ids {
			let txid = Txid::from_str(&id).map_err(|e| Error::Node(e.to_string()))?;
			if let Some(tx) = self.transaction(&txid)? {
				txs.push(tx);
			}
		}
		Ok(txs)
	}

	/// Whether `tx` can never return to the chain: it is in no block of the
	/// active chain and not in the mempool, and one of the coins it spends is
	/// spent by another transaction that is final, or is made by a
	/// transaction that can never return either (a chain of transactions left
	/// on a branch an anchor-driven reorganisation invalidated, whose first
	/// transaction lost its coins to another that is final). One that is
	/// merely out of the chain, its coins unspent or spent only in blocks not
	/// yet final, can still return. The walk back reads at most
	/// [`GONE_REACH`] transactions; past that, it says the transaction can
	/// return.
	pub fn gone(&self, tx: &Transaction) -> Result<bool, Error> {
		let mut walk = GoneWalk { left: GONE_REACH, cut: false };
		self.gone_in(tx, &mut walk)
	}

	/// [`Self::gone`] of `tx`, answered from what this view already found of
	/// it, or found now and kept: a walk cut short by [`GONE_REACH`] keeps no
	/// "can return" it could not finish.
	fn gone_in(&self, tx: &Transaction, walk: &mut GoneWalk) -> Result<bool, Error> {
		let id = tx.txid();
		if let Some(g) = self.memo.lock().expect("the chain memo").gone.get(&id) {
			return Ok(*g);
		}
		if walk.left == 0 {
			walk.cut = true;
			return Ok(false);
		}
		walk.left -= 1;
		let cut_before = walk.cut;
		walk.cut = false;
		let g = self.gone_found(tx, walk)?;
		if g || !walk.cut {
			self.memo.lock().expect("the chain memo").insert_gone(id, g);
		}
		walk.cut |= cut_before;
		Ok(g)
	}

	/// How many transaction inputs [`Self::gone_found`] reads ahead at a time:
	/// each input needs at most one `getrawtransaction` and one `gettxout`, so
	/// a chunk fits inside a single JSON-RPC batch alongside [`LOOK`].
	const GONE_INPUT_CHUNK: usize = (BATCH_MOST - LOOK.len()) / 2;

	/// Reads ahead the parent transaction status, confirmed UTXO state
	/// (`include_mempool = false`), and confirming block headers/hashes for a
	/// chunk of inputs checked by [`Self::gone_found`].
	fn read_ahead_gone_inputs(&self, chunk: &[elements::TxIn], refresh_view: bool) {
		if refresh_view {
			let mut m = self.memo.lock().expect("the chain memo");
			if m.batch != Some(false) && m.looked.is_none_or(|t| m.since(t) > VIEW_FOR / 2) {
				m.looked = None;
			}
		}
		let mut seen_txids = std::collections::HashSet::with_capacity(chunk.len());
		let mut txids = Vec::with_capacity(chunk.len());
		let mut first = Vec::with_capacity(chunk.len() * 2);
		for i in chunk {
			let op = i.previous_output;
			if seen_txids.insert(op.txid) {
				txids.push(op.txid);
				first.push(("getrawtransaction".to_string(), vec![json!(op.txid.to_string()), json!(true)]));
			}
			first.push(("gettxout".to_string(), vec![json!(op.txid.to_string()), json!(op.vout), json!(false)]));
		}
		self.read_ahead(first);
		let second = {
			let m = self.memo.lock().expect("the chain memo");
			if m.batch != Some(true) || m.looked.is_none() {
				return;
			}
			let info_blocks = m.view.get(&Self::read_key("getblockchaininfo", &[]))
				.and_then(|r| r.as_ref().ok())
				.and_then(|v| v["blocks"].as_u64());
			let mut second = vec![];
			for t in &txids {
				let k = Self::read_key("getrawtransaction", &[json!(t.to_string()), json!(true)]);
				let Some(Ok(v)) = m.view.get(&k).or_else(|| m.pool.get(&k)) else { continue };
				if let Some(h) = v["blockhash"].as_str() {
					second.push(("getblockheader".to_string(), vec![json!(h), json!(true)]));
					let verified = BlockHash::from_str(h).ok()
						.is_some_and(|bh| m.verified_tx_blocks.contains_key(&bh));
					if !verified {
						second.push(("getblock".to_string(), vec![json!(h), json!(0)]));
					}
					if let Some(blocks) = info_blocks {
						if let Some(h) = v["confirmations"].as_u64().filter(|c| *c >= 2).and_then(|c| blocks.checked_sub(c - 1)) {
							second.push(("getblockhash".to_string(), vec![json!(h)]));
						}
					}
				} else if v["blockhash"].is_null() {
					second.push(("getrawtransaction".to_string(), vec![json!(t.to_string())]));
				}
			}
			second
		};
		if !second.is_empty() {
			self.read_ahead(second);
		}
	}

	fn gone_found(&self, tx: &Transaction, walk: &mut GoneWalk) -> Result<bool, Error> {
		if self.whereabouts(&tx.txid())? != (false, false) {
			return Ok(false);
		}
		let drops = self.memo.lock().expect("the chain memo").view_drops;
		for (k, chunk) in tx.input.chunks(Self::GONE_INPUT_CHUNK).enumerate() {
			if tx.input.len() > 1 {
				self.read_ahead_gone_inputs(chunk, k > 0);
			}
			for i in chunk {
				let op = i.previous_output;
				let Some((_, height)) = self.tx_block(&op.txid)? else {
					// Made by a transaction off the chain: this one returns only
					// if that one does.
					if let Some(parent) = self.transaction(&op.txid)? {
						if self.gone_in(&parent, walk)? {
							return Ok(true);
						}
					}
					continue;
				};
				let v: Value = self.call("gettxout", &[json!(op.txid.to_string()), json!(op.vout), json!(false)]).map_err(node)?;
				if !v.is_null() {
					continue;
				}
				if let Some((other, Some(_))) = self.spender(&op, height)? {
					if other.txid() != tx.txid() && self.finality(&other.txid())?.is_final() {
						return Ok(true);
					}
				}
			}
		}
		if self.memo.lock().expect("the chain memo").view_drops != drops {
			walk.cut = true;
		}
		Ok(false)
	}

	/// The script the node reads `address` as, on its own chain: refused for
	/// a text that is no address of it.
	pub fn script_of(&self, address: &str) -> Result<Script, Error> {
		let v: Value = self.call("validateaddress", &[json!(address)]).map_err(node)?;
		if v["isvalid"].as_bool() != Some(true) {
			return Err(Error::Parse(format!("{} is no address of this chain", address)));
		}
		let spk = v["scriptPubKey"].as_str().ok_or_else(|| Error::Node(format!("the node reads {} as no script", address)))?;
		Ok(Script::from(unhex(spk)?))
	}

	/// Whether `address` is a confidential (blinded) address of the chain the
	/// node follows: one carrying a blinding key.
	pub fn is_confidential(&self, address: &str) -> Result<bool, Error> {
		let v: Value = self.call("validateaddress", &[json!(address)]).map_err(node)?;
		Ok(v["confidential_key"].as_str().is_some_and(|k| !k.is_empty()) || v["isconfidential"].as_bool() == Some(true))
	}

	/// The node's address for `script`, unblinded, on its own chain.
	pub fn address(&self, script: &Script) -> Result<Option<String>, Error> {
		let v: Value = self.call("decodescript", &[json!(hex(script.as_bytes()))]).map_err(node)?;
		Ok(v["address"].as_str().or_else(|| v["segwit"]["address"].as_str()).map(|s| s.to_string()))
	}
}

/// Lower-case hex.
/// A transaction in the node's mempool, as the node ranks it for a block:
/// its size, its fee's value in atoms of the reference unit, the same for it
/// with every ancestor still in the mempool, and the height it entered at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MempoolEntry {
	pub vsize: u64,
	pub fee_value: u64,
	pub ancestor_vsize: u64,
	pub ancestor_fee_value: u64,
	pub height: u64,
}

pub fn hex(b: &[u8]) -> String {
	b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// Bytes from hex.
pub fn unhex(s: &str) -> Result<Vec<u8>, Error> {
	if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
		return Err(Error::Parse(format!("not hex: {}", s)));
	}
	// A block is hundreds of kilobytes of hex: each pair is read by value,
	// not parsed as a string.
	let nibble = |c: u8| match c { b'0'..=b'9' => c - b'0', b'a'..=b'f' => c - b'a' + 10, _ => c - b'A' + 10 };
	Ok(s.as_bytes().chunks_exact(2).map(|p| nibble(p[0]) << 4 | nibble(p[1])).collect())
}

/// 32 bytes from hex.
pub fn unhex32(s: &str) -> Result<[u8; 32], Error> {
	unhex(s)?.try_into().map_err(|_| Error::Parse(format!("not 32 bytes: {}", s)))
}

#[cfg(test)]
pub(crate) fn gap_serial() -> std::sync::MutexGuard<'static, ()> {
	test::serial()
}

/// Tests only: a block of a [`ForkNode`], and the transaction it holds beside
/// its coinbase.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct ForkBlock {
	pub(crate) hash: BlockHash,
	pub(crate) txid: Txid,
	pub(crate) tx: Transaction,
	block_hex: String,
	header_hex: String,
}

/// Tests only: a node following one of two branches, `a` and `b`, that share
/// heights 0 and 1, and told when to go from one to the other.
#[cfg(test)]
pub(crate) struct ForkNode {
	pub(crate) url: String,
	pub(crate) a: Vec<ForkBlock>,
	pub(crate) b: Vec<ForkBlock>,
	state: Arc<Mutex<ForkState>>,
}

#[cfg(test)]
struct ForkState {
	active: Vec<ForkBlock>,
	/// The moves to come, in order: at the next call of a method, before it is
	/// answered or after.
	moves: VecDeque<(&'static str, bool, Vec<ForkBlock>)>,
}

#[cfg(test)]
impl ForkNode {
	/// On branch `a`, whose tip is at height `top_a`; `b`'s is at `top_b`.
	/// With `stall`, every header reports an escape stall; without, a
	/// committee certificate.
	pub(crate) fn start(top_a: u32, top_b: u32, stall: bool) -> Self {
		use elements::hashes::Hash as _;
		let block = |height: u32, prev: BlockHash, tag: u8| -> ForkBlock {
			let tx = |previous_output: OutPoint| Transaction {
				version: 2,
				lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output,
					script_sig: Script::from(vec![0x03, height as u8, tag, 0x01]),
					sequence: elements::Sequence::MAX,
					..Default::default()
				}],
				output: vec![TxOut::default()],
			};
			let held = tx(OutPoint::new(Txid::from_byte_array([tag; 32]), height));
			let mut blk = Block {
				header: BlockHeader {
					version: 0x20000000,
					prev_blockhash: prev,
					merkle_root: elements::TxMerkleNode::all_zeros(),
					time: 1_800_000_000 + height * 60,
					height,
					bitcoin_anchor: Some((50 + 20 * height, BlockHash::from_byte_array([height as u8 + 1; 32]))),
					pos_witness: None,
					ext: elements::BlockExtData::Proof { challenge: Script::new(), solution: Script::new() },
				},
				txdata: vec![tx(OutPoint::null()), held.clone()],
			};
			commit_block_witnesses(&mut blk);
			ForkBlock {
				hash: blk.block_hash(),
				txid: held.txid(),
				tx: held,
				block_hex: hex(&elements::encode::serialize(&blk)),
				header_hex: hex(&elements::encode::serialize(&blk.header)),
			}
		};
		let mut shared = vec![block(0, BlockHash::all_zeros(), 1)];
		shared.push(block(1, shared[0].hash, 1));
		let branch = |tag: u8, to: u32| {
			let mut b = shared.clone();
			for h in 2..=to {
				b.push(block(h, b[h as usize - 1].hash, tag));
			}
			b
		};
		let (a, b) = (branch(0xaa, top_a), branch(0xbb, top_b));
		let every: Vec<(u64, ForkBlock)> = a.iter().enumerate().chain(b.iter().enumerate()).map(|(h, x)| (h as u64, x.clone())).collect();
		let state = Arc::new(Mutex::new(ForkState { active: a.clone(), moves: VecDeque::new() }));
		let served = state.clone();
		let (url, _) = test::spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let p = |i: usize| call["params"][i].clone();
			let method = call["method"].as_str().unwrap_or("");
			let chain = {
				let mut s = served.lock().unwrap();
				let due = |s: &ForkState, before: bool| s.moves.front().is_some_and(|(m, b, _)| *m == method && *b == before);
				if due(&s, true) {
					s.active = s.moves.pop_front().expect("due").2;
				}
				let chain = s.active.clone();
				if due(&s, false) {
					s.active = s.moves.pop_front().expect("due").2;
				}
				chain
			};
			let top = chain.len() as u64 - 1;
			let refused = |code: i64| json!({"id": id, "result": null, "error": {"code": code, "message": "not found"}});
			let of = |hash: &Value| every.iter().find(|(_, x)| hash.as_str() == Some(&x.hash.to_string())).cloned();
			let result = match method {
				"getblockchaininfo" => json!({"chain": "test", "blocks": top, "headers": top, "bestblockhash": chain[top as usize].hash.to_string(),
					"mediantime": 1_800_000_000u64 + top * 60, "initialblockdownload": false}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!([]),
				"getblockhash" => match p(0).as_u64().and_then(|h| chain.get(h as usize)) {
					Some(x) => json!(x.hash.to_string()),
					None => return refused(-8),
				},
				"getblock" => match of(&p(0)) { Some((_, x)) => json!(x.block_hex), None => return refused(-5) },
				"getblockheader" => match of(&p(0)) {
					Some((_, x)) if p(1) == json!(false) => json!(x.header_hex),
					Some((h, x)) => {
						let on = chain.get(h as usize).is_some_and(|c| c.hash == x.hash);
						let mut v = json!({"hash": x.hash.to_string(), "height": h, "confirmations": if on { (top - h) as i64 + 1 } else { -1 }});
						let proof = if stall {
							json!({"posfinal": false, "anchordepth": 0, "proofheight": -1, "anchorstatus": "undecided", "unresolvedconflict": false,
								"escapestall": true, "peers_synced": true, "chain_operational": false})
						} else {
							json!({"poscertified": true})
						};
						v.as_object_mut().expect("an object").extend(proof.as_object().expect("an object").clone());
						v
					},
					None => return refused(-5),
				},
				"getrawtransaction" => match chain.iter().enumerate().find(|(_, x)| p(0).as_str() == Some(&x.txid.to_string())) {
					Some((h, x)) => json!({"txid": p(0), "blockhash": x.hash.to_string(), "confirmations": top - h as u64 + 1}),
					None => return refused(-5),
				},
				"getfeeexchangerates" => json!({}),
				"getsupervisedassets" => json!([]),
				_ => return refused(-5),
			};
			json!({"id": id, "result": result, "error": null})
		});
		Self { url, a, b, state }
	}

	/// The node follows `chain` from now on.
	pub(crate) fn follow(&self, chain: &[ForkBlock]) {
		self.state.lock().unwrap().active = chain.to_vec();
	}

	/// After the moves already to come, the node goes to `chain` at the next
	/// call of `method`, which it answers from there.
	pub(crate) fn then_at(&self, method: &'static str, chain: &[ForkBlock]) {
		self.state.lock().unwrap().moves.push_back((method, true, chain.to_vec()));
	}

	/// As [`Self::then_at`], the call answered from the chain it leaves.
	pub(crate) fn then_after(&self, method: &'static str, chain: &[ForkBlock]) {
		self.state.lock().unwrap().moves.push_back((method, false, chain.to_vec()));
	}

	/// Whether every move was made.
	pub(crate) fn settled(&self) -> bool {
		self.state.lock().unwrap().moves.is_empty()
	}
}

/// Test helper: ensures `block` begins with a coinbase transaction, adds a
/// valid Elements witness commitment output and 32-byte witness nonce when any
/// transaction carries witness data, and updates `block.header.merkle_root`.
#[cfg(test)]
pub(crate) fn commit_block_witnesses(block: &mut Block) {
	use elements::hashes::{sha256d, Hash};
	if !block.txdata.first().is_some_and(Transaction::is_coinbase) {
		block.txdata.insert(0, Transaction {
			version: 2,
			lock_time: elements::LockTime::from_consensus(block.header.height),
			input: vec![elements::TxIn {
				previous_output: OutPoint::null(),
				script_sig: Script::from(block.header.height.to_le_bytes().to_vec()),
				sequence: elements::Sequence::MAX,
				..Default::default()
			}],
			output: vec![],
		});
	}
	if block.txdata.iter().any(Transaction::has_witness) {
		block.txdata[0].input[0].witness.script_witness = vec![vec![0u8; 32]];
		block.txdata[0].output.push(TxOut::default());
		let wroot = sequentia_ext::witness_merkle_root(block);
		let mut buf = [0u8; 64];
		buf[..32].copy_from_slice(&wroot);
		let commit = sha256d::Hash::hash(&buf).to_byte_array();
		let mut spk = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
		spk.extend_from_slice(&commit);
		*block.txdata[0].output.last_mut().unwrap() = TxOut {
			script_pubkey: Script::from(spk),
			..Default::default()
		};
	}
	block.header.merkle_root = sequentia_ext::merkle_root(block).expect("non-empty block");
}

#[cfg(test)]
mod test {
	use super::*;

	/// The gaps are counted for the whole process: the tests that count a
	/// source's requests, or call for a gap, run one at a time.
	static GAPS_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

	pub(super) fn serial() -> std::sync::MutexGuard<'static, ()> {
		GAPS_SERIAL.lock().unwrap_or_else(|e| e.into_inner())
	}

	#[test]
	fn posfinal_requires_the_blocks_own_standing_proof() {
		let _serial = serial();
		let chain = ChainSource::new("http://127.0.0.1:1/", None, None, None);
		let check = |v: &Value| {
			let proof = HeaderFinality::from_header(v);
			if !v["posfinal"].is_null() {
				// A lookup of a descendant would reach the unavailable node.
				assert_eq!(chain.certified(proof, 1, 2).unwrap(), proof.certified().unwrap());
			}
			proof.certified()
		};
		assert_eq!(check(&json!({"poscertified": true})), Some(true));
		assert_eq!(check(&json!({"poscertified": true, "posfinal": null})), Some(true));
		assert_eq!(check(&json!({"poscertified": false})), Some(false));
		assert_eq!(check(&json!({})), None);
		let mut header = json!({
			"poscertified": false, "posfinal": false, "anchorstatus": "standing",
			"unresolvedconflict": false, "chain_operational": true, "anchordepth": 1
		});
		assert_eq!(check(&header), Some(false));
		header["posfinal"] = json!(true);
		assert_eq!(check(&header), Some(true));
		header["poscertified"] = json!(true);
		for (field, bad) in [
			("posfinal", json!(false)),
			("chain_operational", json!(false)),
			("unresolvedconflict", json!(true)),
			("anchorstatus", json!("undecided")),
			("anchorstatus", json!("replaced")),
		] {
			let mut v = header.clone();
			v[field] = bad;
			assert_eq!(check(&v), Some(false), "{}", v);
			v[field] = json!(1);
			assert_eq!(check(&v), Some(false), "{}", v);
			if field != "posfinal" {
				v.as_object_mut().unwrap().remove(field);
				assert_eq!(check(&v), Some(false), "{}", v);
			}
		}
	}

	#[test]
	fn legacy_tail_uses_the_live_activation_proof() {
		let _serial = serial();
		let chain = ChainSource::new("http://127.0.0.1:1/", None, None, None).held_still();
		let hash = json!("01".repeat(32));
		let key = ChainSource::read_key("getblockheader", &[hash.clone(), json!(true)]);
		for operational in [true, false, true] {
			chain.new_command();
			{
				let mut m = chain.memo.lock().unwrap();
				assert!(!m.view.contains_key(&key));
				m.looked = Some(m.now());
				m.looked_this_command = true;
				m.gaps = m.gaps_now();
				m.view.insert(ChainSource::read_key("getblockhash", &[json!(11)]), Ok(hash.clone()));
				m.view.insert(key.clone(), Ok(json!({
					"hash": hash, "posfinal": true, "anchorstatus": "standing", "anchordepth": 2,
					"chain_operational": operational, "unresolvedconflict": false
				})));
			}
			let legacy = HeaderFinality::Legacy(Some(false));
			assert_eq!(chain.certified(legacy, 10, 11).unwrap(), operational);
		}
	}

	#[test]
	fn invalid_activation_depth_cannot_release_the_legacy_tail_at_zero() {
		let _serial = serial();
		use elements::hashes::Hash;

		let chain = ChainSource::new("http://127.0.0.1:1/", None, None, None).held_still();
		assert_eq!(chain.follow_anchor_depth(Some(0)), 0);
		let txs: Vec<Transaction> = [1u8, 2u8].into_iter().map(|tag| Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
				script_sig: Script::from(vec![0x01, tag]),
				sequence: elements::Sequence::MAX,
				..Default::default()
			}],
			output: vec![TxOut::default()],
		}).collect();
		let txids = [txs[0].txid(), txs[1].txid()];
		let mut prev = BlockHash::all_zeros();
		let blocks: Vec<Block> = (1..=3u32).map(|height| {
			let mut blk = Block {
				header: BlockHeader {
					version: 0x20000000, prev_blockhash: prev, merkle_root: elements::TxMerkleNode::all_zeros(),
					time: 0, height, bitcoin_anchor: Some((100, BlockHash::all_zeros())), pos_witness: None,
					ext: elements::BlockExtData::Proof { challenge: Script::new(), solution: Script::new() },
				},
				txdata: txs.get((height - 1) as usize).cloned().into_iter().collect(),
			};
			commit_block_witnesses(&mut blk);
			prev = blk.block_hash();
			blk
		}).collect();
		let hashes: Vec<_> = blocks.iter().map(|b| json!(b.block_hash())).collect();
		let mut first = json!({"height": 2, "confirmations": 2, "posfinal": true, "anchorstatus": "standing",
			"unresolvedconflict": false, "chain_operational": true});
		for depth in [None, Some(Value::Null), Some(json!("1")), Some(json!(true)),
			Some(json!(1.5)), Some(json!(0)), Some(json!(-1)), Some(json!(1)), Some(json!(2))] {
			if let Some(depth) = &depth {
				first["anchordepth"] = depth.clone();
			} else {
				first.as_object_mut().unwrap().remove("anchordepth");
			}
			chain.new_command();
			{
				let mut m = chain.memo.lock().unwrap();
				m.looked = Some(m.now());
				m.looked_this_command = true;
				m.gaps = m.gaps_now();
				m.view.insert(ChainSource::read_key("getblockchaininfo", &[]), Ok(json!({
					"chain": "test", "blocks": 3, "headers": 3, "bestblockhash": hashes[2], "mediantime": 0,
					"initialblockdownload": false
				})));
				m.view.insert(ChainSource::read_key("getanchorstatus", &[]), Ok(json!({
					"validateanchor": true, "anchorstatus": "ok"
				})));
				for (i, blk) in blocks.iter().enumerate() {
					let header = &blk.header;
					let hash = hashes[i].clone();
					let verbose = match i {
						0 => json!({"hash": hash, "height": 1, "confirmations": 3, "poscertified": false}),
						1 => {
							let mut v = first.clone();
							v["hash"] = hash.clone();
							v
						},
						_ => json!({"hash": hash, "height": 3, "confirmations": 1, "posfinal": true, "anchorstatus": "standing",
							"unresolvedconflict": false, "chain_operational": true, "anchordepth": 1}),
					};
					m.view.insert(ChainSource::read_key("getblockhash", &[json!(header.height)]), Ok(hash.clone()));
					m.view.insert(ChainSource::read_key("getblockheader", &[hash.clone(), json!(true)]), Ok(verbose));
					m.named.insert(ChainSource::read_key("getblockheader", &[hash.clone(), json!(false)]),
						json!(hex(&elements::encode::serialize(header))));
					m.named.insert(ChainSource::read_key("getblock", &[hash, json!(0)]),
						json!(hex(&elements::encode::serialize(blk))));
				}
				for (i, txid) in txids.iter().enumerate() {
					m.view.insert(ChainSource::read_key("getrawtransaction", &[json!(txid), json!(true)]),
						Ok(json!({"txid": txid, "blockhash": hashes[i]})));
				}
			}
			let valid = first["anchordepth"].as_i64().is_some_and(|d| d >= 1);
			for (i, txid) in txids.iter().enumerate() {
				let height = i as u64 + 1;
				let expected = if valid { Finality::Final { height, depth: 0 } }
					else { Finality::Unsettled { height } };
				assert_eq!(chain.finality(txid).unwrap(), expected, "{depth:?} at height {height}");
			}
		}
	}

	#[test]
	fn posfinal_expires_even_when_the_tip_stands() {
		let mut memo = Memo::default();
		for (key, value) in [
			("getblockheader legacy", json!({"poscertified": true})),
			("getblockheader explicit", json!({"posfinal": true})),
		] {
			ChainSource::keep(&mut memo, &Keep::View, key.into(), &Ok(value));
		}
		memo.forget_proofs();
		assert!(memo.view.contains_key("getblockheader legacy"));
		assert!(!memo.view.contains_key("getblockheader explicit"));
	}

	#[test]
	fn finality_steady_tracks_explicit_health_and_ref_depth() {
		use elements::hashes::Hash as _;
		let _serial = serial();
		let h_prev = BlockHeader {
			version: 0x20000000, prev_blockhash: BlockHash::all_zeros(), merkle_root: elements::TxMerkleNode::all_zeros(),
			time: 0, height: 9, bitcoin_anchor: Some((41, BlockHash::all_zeros())), pos_witness: None,
			ext: elements::BlockExtData::Proof { challenge: Script::new(), solution: Script::new() },
		};
		let prev_hash = h_prev.block_hash();
		let h_tip = BlockHeader {
			version: 0x20000000, prev_blockhash: prev_hash, merkle_root: elements::TxMerkleNode::all_zeros(),
			time: 0, height: 10, bitcoin_anchor: Some((42, BlockHash::all_zeros())), pos_witness: None,
			ext: elements::BlockExtData::Proof { challenge: Script::new(), solution: Script::new() },
		};
		let hash = h_tip.block_hash();
		let hash_s = json!(hash.to_string());
		let prev_s = json!(prev_hash.to_string());
		let chain = ChainSource::new("http://127.0.0.1:1/", None, None, None).held_still();
		let seed = |mut tip_verbose: Value, prev_verbose: Option<Value>| {
			tip_verbose["hash"] = hash_s.clone();
			chain.new_command();
			let mut m = chain.memo.lock().unwrap();
			m.looked = Some(m.now());
			m.looked_this_command = true;
			m.gaps = m.gaps_now();
			m.view.insert(ChainSource::read_key("getblockchaininfo", &[]), Ok(json!({
				"chain": "test", "blocks": 10, "headers": 10, "bestblockhash": hash_s, "mediantime": 0,
				"initialblockdownload": false
			})));
			m.view.insert(ChainSource::read_key("getblockhash", &[json!(9)]), Ok(prev_s.clone()));
			m.view.insert(ChainSource::read_key("getblockheader", &[hash_s.clone(), json!(true)]), Ok(tip_verbose));
			if let Some(mut pv) = prev_verbose {
				pv["hash"] = prev_s.clone();
				m.view.insert(ChainSource::read_key("getblockheader", &[prev_s.clone(), json!(true)]), Ok(pv));
			}
		};

		// Legacy chain: always Legacy.
		seed(json!({"height": 10, "confirmations": 1, "poscertified": true}), None);
		assert_eq!(chain.finality_steady(&hash).unwrap(), FinalitySteady::Legacy);

		// Healthy explicit finality chain (even before tip itself gets posfinal: true).
		seed(json!({"height": 10, "confirmations": 1, "posfinal": false, "anchorstatus": "standing",
			"unresolvedconflict": false, "finalityconflict": false, "chain_operational": true}), None);
		assert_eq!(chain.finality_steady(&hash).unwrap(), FinalitySteady::Explicit);

		// An acknowledged finality conflict (finalityconflict: true, unresolvedconflict: false)
		// stays steady and keeps its reference depth.
		seed(json!({"height": 10, "confirmations": 1, "posfinal": true, "anchordepth": 3,
			"anchorstatus": "standing", "unresolvedconflict": false, "finalityconflict": true,
			"chain_operational": true}), None);
		assert_eq!(chain.finality_steady(&hash).unwrap(), FinalitySteady::Explicit);
		assert_eq!(chain.final_ref_depth(&hash).unwrap(), Some(3));

		// Unresolved conflict, non-standing anchor, unoperational chain, or missing/wrong-typed
		// health fields are Unsteady.
		for (label, verbose) in [
			("unresolved conflict", json!({"posfinal": true, "anchorstatus": "standing", "unresolvedconflict": true, "finalityconflict": true, "chain_operational": true})),
			("missing unresolvedconflict", json!({"posfinal": true, "anchorstatus": "standing", "chain_operational": true})),
			("wrong-type unresolvedconflict", json!({"posfinal": true, "anchorstatus": "standing", "unresolvedconflict": 0, "chain_operational": true})),
			("non-standing anchor", json!({"posfinal": true, "anchorstatus": "replaced", "unresolvedconflict": false, "chain_operational": true})),
			("undecided anchor", json!({"posfinal": true, "anchorstatus": "undecided", "unresolvedconflict": false, "chain_operational": true})),
			("missing anchorstatus", json!({"posfinal": true, "unresolvedconflict": false, "chain_operational": true})),
			("not operational", json!({"posfinal": true, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": false})),
			("missing chain_operational", json!({"posfinal": true, "anchorstatus": "standing", "unresolvedconflict": false})),
			("wrong-type chain_operational", json!({"posfinal": true, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": 1})),
		] {
			seed(verbose, None);
			assert_eq!(chain.finality_steady(&hash).unwrap(), FinalitySteady::Unsteady, "{label}");
		}

		// final_ref_depth requires an active explicit-final header with anchordepth >= 1.
		for (label, verbose, expected) in [
			("final depth 4", json!({"confirmations": 1, "posfinal": true, "anchordepth": 4, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": true}), Some(4)),
			("posfinal false", json!({"confirmations": 1, "posfinal": false, "anchordepth": 4, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": true}), None),
			("anchordepth 0", json!({"confirmations": 1, "posfinal": true, "anchordepth": 0, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": true}), None),
			("anchordepth -1", json!({"confirmations": 1, "posfinal": true, "anchordepth": -1, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": true}), None),
			("missing anchordepth", json!({"confirmations": 1, "posfinal": true, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": true}), None),
			("orphaned confirmations -1", json!({"confirmations": -1, "posfinal": true, "anchordepth": 4, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": true}), None),
			("unresolved conflict", json!({"confirmations": 1, "posfinal": true, "anchordepth": 4, "anchorstatus": "standing", "unresolvedconflict": true, "chain_operational": true}), None),
			("non-standing anchor", json!({"confirmations": 1, "posfinal": true, "anchordepth": 4, "anchorstatus": "replaced", "unresolvedconflict": false, "chain_operational": true}), None),
			("not operational", json!({"confirmations": 1, "posfinal": true, "anchordepth": 4, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": false}), None),
		] {
			seed(verbose, None);
			assert_eq!(chain.final_ref_depth(&hash).unwrap(), expected, "{label}");
		}

		// latest_final_ref prefers tip when final and otherwise walks back to tip - 1.
		let tip = Tip { height: 10, hash, median_time: 0 };
		seed(
			json!({"height": 10, "confirmations": 1, "posfinal": true, "anchordepth": 5, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": true}),
			None,
		);
		assert_eq!(chain.latest_final_ref(&tip).unwrap(), Some((hash, 5)));

		seed(
			json!({"height": 10, "confirmations": 1, "previousblockhash": prev_hash.to_string(), "posfinal": false, "anchordepth": 0, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": true}),
			Some(json!({"height": 9, "confirmations": 2, "posfinal": true, "anchordepth": 2, "anchorstatus": "standing", "unresolvedconflict": false, "chain_operational": true})),
		);
		assert_eq!(chain.latest_final_ref(&tip).unwrap(), Some((prev_hash, 2)));
	}

	#[test]
	fn the_anchor_depth_is_the_operators_on_every_chain_and_zero_when_it_publishes_none() {
		assert_eq!(ANCHOR_DEPTH, 0, "a block is final once certified unless the operator asks for more");
		assert_eq!(anchor_depth_of(None), 0, "an operator that publishes none is held to 0");
		assert_eq!(anchor_depth_of(Some(0)), 0, "an operator's 0 is followed, the main chain's included");
		assert_eq!(anchor_depth_of(Some(5)), 5, "a deeper depth is followed");
		let chain = ChainSource::new("http://127.0.0.1:1/", None, None, None);
		let other = chain.clone();
		assert_eq!(chain.anchor_depth(), 0, "0 until the operator's is read");
		assert_eq!(chain.follow_anchor_depth(Some(3)), 3);
		assert_eq!(other.anchor_depth(), 3, "every clone follows it");
		assert_eq!(chain.follow_anchor_depth(Some(0)), 0, "with no floor set, an operator's 0 is followed after a deeper one");
		assert_eq!(chain.follow_anchor_depth(None), 0);
	}

	/// The wallet's own floor under the operator's depth: one Bitcoin block
	/// on the main chain, none on a test chain, the user's where that is
	/// deeper. The operator's `info` raises the depth the wallet counts and
	/// never takes it under the floor, at any read and in any order.
	#[test]
	fn the_operators_anchor_depth_never_goes_under_the_wallets_own_floor() {
		assert_eq!(MAIN_ANCHOR_FLOOR, 1);
		assert_eq!(anchor_floor_of(MAIN_CHAIN, None), 1, "the main chain: one block, whatever is published");
		assert_eq!(anchor_floor_of(MAIN_CHAIN, Some(0)), 1, "a user's 0 does not take the main chain under its block");
		assert_eq!(anchor_floor_of(MAIN_CHAIN, Some(6)), 6, "a user's deeper floor stands");
		for test_chain in ["elementsregtest", "test", "liquidtestnet", ""] {
			assert_eq!(anchor_floor_of(test_chain, None), 0, "{:?}: an operator at depth 0 is followed", test_chain);
			assert_eq!(anchor_floor_of(test_chain, Some(2)), 2, "{:?}: the user's floor stands there too", test_chain);
		}
		let chain = ChainSource::new("http://127.0.0.1:1/", None, None, None);
		let other = chain.clone();
		chain.set_anchor_floor(anchor_floor_of(MAIN_CHAIN, None));
		assert_eq!((chain.anchor_floor(), chain.anchor_depth()), (1, 1), "the floor before any info is read");
		assert_eq!(other.anchor_depth(), 1, "every clone keeps to it");
		assert_eq!(chain.follow_anchor_depth(Some(0)), 1, "an operator's 0 is raised to the floor");
		assert_eq!(chain.follow_anchor_depth(None), 1, "and so is one that publishes none");
		assert_eq!(chain.follow_anchor_depth(Some(4)), 4, "a deeper depth is followed");
		assert_eq!(chain.follow_anchor_depth(Some(0)), 1, "and lowered again only to the floor");
		// A floor set later holds against the depth already read.
		chain.follow_anchor_depth(Some(2));
		chain.set_anchor_floor(3);
		assert_eq!(other.anchor_depth(), 3);
		chain.set_anchor_floor(0);
		assert_eq!(other.anchor_depth(), 2, "with the floor gone, the operator's own");
	}

	/// `fork_height` walks off-chain headers back to the active fork point,
	/// returns `Ok(None)` when headers are missing, cyclic, malformed, or
	/// exceed height/step bounds, and propagates transient `-28` RPC errors
	/// without caching them in `Memo::view`.
	#[test]
	fn fork_height_walks_to_active_ancestor_and_handles_edge_cases() {
		let _serial = gap_serial();
		use elements::hashes::Hash;
		use std::io::{BufRead, BufReader, Read, Write};
		let h = |b: u8| BlockHash::from_byte_array([b; 32]);
		let (fork, a1, a2, missing, cyc1, cyc2, no_prev, transient) = (h(1), h(2), h(3), h(4), h(5), h(6), h(7), h(8));
		let bogus_start = h(9);
		let transient_calls = Arc::new(AtomicU64::new(0));
		let transient_calls_srv = transient_calls.clone();
		let bogus_calls = Arc::new(AtomicU64::new(0));
		let bogus_calls_srv = bogus_calls.clone();
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let result = match method {
					"getblockchaininfo" => json!({"bestblockhash": fork.to_string(), "blocks": 50}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => json!([]),
					"getblockhash" => match call["params"][0].as_u64() {
						Some(50) => json!(fork.to_string()),
						_ => return json!({"id": id, "result": null, "error": {"code": -8, "message": "Block height out of range"}}),
					},
					"getblockheader" => {
						let q = call["params"][0].as_str().unwrap_or("");
						if q == fork.to_string() {
							json!({"hash": fork.to_string(), "confirmations": 1, "height": 50})
						} else if q == a1.to_string() {
							json!({"hash": a1.to_string(), "confirmations": -1, "height": 51, "previousblockhash": fork.to_string()})
						} else if q == a2.to_string() {
							json!({"hash": a2.to_string(), "confirmations": -1, "height": 52, "previousblockhash": a1.to_string()})
						} else if q == cyc1.to_string() {
							json!({"hash": cyc1.to_string(), "confirmations": -1, "height": 100, "previousblockhash": cyc2.to_string()})
						} else if q == cyc2.to_string() {
							json!({"hash": cyc2.to_string(), "confirmations": -1, "height": 100, "previousblockhash": cyc1.to_string()})
						} else if q == no_prev.to_string() {
							json!({"hash": no_prev.to_string(), "confirmations": -1, "height": 10})
						} else if q == transient.to_string() {
							let n = transient_calls_srv.fetch_add(1, Ordering::SeqCst);
							if n == 0 {
								return json!({"id": id, "result": null, "error": {"code": -28, "message": "Loading block index..."}});
							}
							json!({"hash": transient.to_string(), "confirmations": -1, "height": 51, "previousblockhash": fork.to_string()})
						} else if let Some(cur) = BlockHash::from_str(q).ok().filter(|bh| bh.to_byte_array()[0] == 9) {
							let step = bogus_calls_srv.fetch_add(1, Ordering::SeqCst);
							let mut next_bytes = [0u8; 32];
							next_bytes[0] = 9;
							next_bytes[1..9].copy_from_slice(&(step + 1).to_le_bytes());
							let next = BlockHash::from_byte_array(next_bytes);
							json!({"hash": cur.to_string(), "confirmations": -1, "height": u64::MAX - step, "previousblockhash": next.to_string()})
						} else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}});
						}
					},
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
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
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None);
		assert_eq!(chain.fork_height(&a2, Some(52)).unwrap(), Some((50, fork)));
		assert_eq!(chain.fork_height(&a2, Some(51)).unwrap(), None, "header height exceeding max_height must return None");
		assert_eq!(chain.fork_height(&fork, Some(50)).unwrap(), Some((50, fork)));
		assert_eq!(chain.fork_height(&missing, None).unwrap(), None);
		assert_eq!(chain.fork_height(&cyc1, None).unwrap(), None);
		assert_eq!(chain.fork_height(&no_prev, None).unwrap(), None);
		assert!(matches!(chain.fork_height(&transient, None), Err(Error::Node(_))));
		assert_eq!(transient_calls.load(Ordering::SeqCst), 1);
		// Second call in the same view must hit the node again (proving -28 was not cached in Memo::view).
		assert_eq!(chain.fork_height(&transient, None).unwrap(), Some((50, fork)));
		assert_eq!(transient_calls.load(Ordering::SeqCst), 2, "-28 warmup error must not be cached in Memo::view");
		// Bogus u64::MAX height is rejected immediately when max_height is given,
		// and terminates cleanly at the step bound when max_height is None.
		assert_eq!(chain.fork_height(&bogus_start, Some(50)).unwrap(), None);
		assert_eq!(bogus_calls.load(Ordering::SeqCst), 1, "max_height must reject bogus u64::MAX on first header");
		chain.drop_view();
		bogus_calls.store(0, Ordering::SeqCst);
		assert_eq!(chain.fork_height_bounded(&bogus_start, None, 8).unwrap(), None);
		assert_eq!(bogus_calls.load(Ordering::SeqCst), 8, "standalone walk must stop cleanly at step bound");
		// drop_view clears view-scoped entries while preserving named and certified.
		{
			let mut m = chain.memo.lock().unwrap();
			m.named.insert("getrawtransaction [\"abc\"]".into(), json!("deadbeef"));
			m.certified.insert(fork);
			m.view.insert("getblockhash [50]".into(), Ok(json!(fork.to_string())));
		}
		chain.drop_view();
		{
			let m = chain.memo.lock().unwrap();
			assert!(m.view.is_empty() && m.pool.is_empty() && m.key.is_none() && m.looked.is_none(), "drop_view must clear view state");
			assert!(m.named.contains_key("getrawtransaction [\"abc\"]"), "drop_view must preserve named");
			assert!(m.certified.contains(&fork), "drop_view must preserve certified");
		}
	}

	/// `fork_height` validates the returned header `"hash"`, proves active-chain
	/// membership via `getblockhash` (rejecting stale `confirmations: 1` and
	/// handling `confirmations: 0` on both active and off-chain blocks), and
	/// never treats `-8` busy errors as not-found.
	#[test]
	fn fork_height_verifies_hash_active_chain_confirmations_and_busy_errors() {
		let _serial = gap_serial();
		use elements::hashes::Hash;
		use std::io::{BufRead, BufReader, Read, Write};
		let h = |b: u8| BlockHash::from_byte_array([b; 32]);
		let (fork, other, wrong_hash, stale_conf1, active_conf0, offchain_conf0, parent_unused, busy_hdr) =
			(h(10), h(11), h(12), h(13), h(14), h(15), h(16), h(17));
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let result = match method {
					"getblockchaininfo" => json!({"bestblockhash": fork.to_string(), "blocks": 50}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => json!([]),
					"getblockhash" => match call["params"][0].as_u64() {
						Some(50) => json!(fork.to_string()),
						Some(49) => json!(active_conf0.to_string()),
						_ => return json!({"id": id, "result": null, "error": {"code": -8, "message": "Block height out of range"}}),
					},
					"getblockheader" => {
						let q = call["params"][0].as_str().unwrap_or("");
						if q == fork.to_string() {
							json!({"hash": fork.to_string(), "confirmations": 1, "height": 50})
						} else if q == wrong_hash.to_string() {
							json!({"hash": other.to_string(), "confirmations": 1, "height": 50})
						} else if q == stale_conf1.to_string() {
							json!({"hash": stale_conf1.to_string(), "confirmations": 1, "height": 50, "previousblockhash": active_conf0.to_string()})
						} else if q == active_conf0.to_string() {
							json!({"hash": active_conf0.to_string(), "confirmations": 0, "height": 49, "previousblockhash": parent_unused.to_string()})
						} else if q == offchain_conf0.to_string() {
							json!({"hash": offchain_conf0.to_string(), "confirmations": 0, "height": 51, "previousblockhash": fork.to_string()})
						} else if q == busy_hdr.to_string() {
							return json!({"id": id, "result": null, "error": {"code": -8, "message": "Scan already in progress, use action \"abort\" or \"status\""}});
						} else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}});
						}
					},
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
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
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None).with_busy_patience(std::time::Duration::ZERO);
		assert_eq!(chain.fork_height(&wrong_hash, None).unwrap(), None, "header hash mismatch must return None");
		assert_eq!(chain.fork_height(&stale_conf1, None).unwrap(), None, "stale confirmations=1 disagreeing with getblockhash must return None");
		assert_eq!(chain.fork_height(&active_conf0, None).unwrap(), Some((49, active_conf0)), "active block with confirmations=0 must match via getblockhash");
		assert_eq!(chain.fork_height(&offchain_conf0, None).unwrap(), Some((50, fork)), "off-chain block with confirmations=0 must keep walking to fork");
		assert!(matches!(chain.fork_height(&busy_hdr, None), Err(Error::Node(_))), "-8 busy error must return Err(Error::Node(_)), not Ok(None)");
	}

	/// A command that shares the view answers from another's look made within
	/// BURST_VIEW_FOR; one that does not looks when it starts; one started
	/// later looks again, and a gap calls for a look at once.
	#[test]
	fn a_burst_of_commands_shares_one_look() {
		let _serial = serial();
		let now = web_time::Instant::now();
		let mut m = Memo { looked: Some(now), still: Some(Still { gaps: 0, now: Some(now) }), ..Default::default() };
		m.looked_this_command = true;
		assert!(!ChainSource::look_due(&m), "this command's own fresh look stands");
		m.looked_this_command = false;
		assert!(ChainSource::look_due(&m), "a command that does not share the view looks when it starts");
		m.shared = true;
		assert!(!ChainSource::look_due(&m), "the next command that shares it answers from it");
		m.looked = Some(now - BURST_VIEW_FOR - std::time::Duration::from_millis(1));
		assert!(ChainSource::look_due(&m), "a look older than the burst window is not shared");
		m.looked = Some(now - VIEW_FOR - std::time::Duration::from_millis(1));
		m.looked_this_command = true;
		assert!(ChainSource::look_due(&m), "within a command, a view stands a second at most");
		m.looked = Some(now);
		m.looked_this_command = false;
		assert!(!ChainSource::look_due(&m));
		m.still.as_mut().unwrap().gaps += 1;
		assert!(ChainSource::look_due(&m), "a gap calls for a look at once");
		// A source not held still counts the process's gaps: every request
		// to the operator is one.
		let m = Memo { looked: Some(web_time::Instant::now()), gaps: gaps(), looked_this_command: true, ..Default::default() };
		gap();
		assert!(ChainSource::look_due(&m), "a request to the operator calls for a look at once");
	}

	/// A broadcast calls for a look before the next read, within a command
	/// and in a burst alike: a command that sends one exit step and then the
	/// next must see its own transaction in the mempool.
	#[test]
	fn a_broadcast_calls_for_a_look_before_the_next_read() {
		let _serial = serial();
		let (url, requests) = picky_proxy();
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		let sent = || requests.load(Ordering::SeqCst);
		assert!(chain.validates_anchors().unwrap());
		let n = sent();
		chain.new_command();
		chain.share_view();
		let _ = chain.read("sendrawtransaction", &[json!("00")]);
		assert_eq!(sent(), n + 1, "the broadcast itself");
		assert!(chain.validates_anchors().unwrap());
		assert_eq!(sent(), n + 2, "a look before the next read, though the last was a moment ago");
	}

	/// A burst of commands that only read shares one look, and the node's
	/// rates read with it: a page that reads the balance, the coins and the
	/// rest one after another asks the node once.
	#[test]
	fn a_burst_shares_the_rates_read_with_its_look() {
		let _serial = serial();
		let (url, requests) = picky_proxy();
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		let sent = || requests.load(Ordering::SeqCst);
		chain.new_command();
		chain.fee_rates().unwrap();
		let n = sent();
		assert!(n >= 1);
		chain.new_command();
		chain.share_view();
		chain.fee_rates().unwrap();
		assert!(chain.validates_anchors().unwrap());
		assert_eq!(sent(), n, "the next command of the burst asks the node nothing");
		chain.new_command();
		chain.fee_rates().unwrap();
		assert!(sent() > n, "a command that does not share the view reads them again");
		let m = sent();
		chain.still_gap();
		chain.new_command();
		chain.share_view();
		chain.fee_rates().unwrap();
		assert!(sent() > m, "and so does one after a gap");
	}

	#[test]
	fn what_a_view_keeps_and_what_it_never_keeps() {
		let txid = json!("00".repeat(32));
		// Fixed by the id, hash or script they name, whatever the view.
		assert!(matches!(keep_of("getrawtransaction", &[txid.clone()]), Keep::Named));
		assert!(matches!(keep_of("getblockheader", &[txid.clone(), json!(false)]), Keep::Named));
		assert!(matches!(keep_of("getblock", &[txid.clone(), json!(0)]), Keep::Named));
		assert!(matches!(keep_of("decodescript", &[json!("51")]), Keep::Named));
		// Fixed by the view: where a transaction is, a header's confirmations
		// and certificate, an output, the set of unspent outputs, the tip.
		assert!(matches!(keep_of("getrawtransaction", &[txid.clone(), json!(true)]), Keep::View));
		assert!(matches!(keep_of("getblockheader", &[txid.clone(), json!(true)]), Keep::View));
		for m in ["getblockchaininfo", "getblockhash", "gettxout", "scantxoutset", "getrawmempool", "getmempoolentry", "getanchorstatus",
			"getsupervisedassets"] {
			assert!(matches!(keep_of(m, &[]), Keep::View), "{}", m);
		}
		// What the node values at broadcast changes while the view stands:
		// read again in every command.
		for m in ["getfeeexchangerates", "dumpassetlabels", "getmempoolinfo"] {
			assert!(matches!(keep_of(m, &[]), Keep::Command), "{}", m);
		}
		// A broadcast, and anything not named, is never kept.
		for m in ["sendrawtransaction", "testmempoolaccept", "getnewaddress"] {
			assert!(matches!(keep_of(m, &[]), Keep::Never), "{}", m);
		}
	}

	#[test]
	fn the_nodes_refusals_are_kept_and_its_silence_is_not() {
		assert_eq!(kept_of(Err(RpcError::Rpc { code: -5, message: "No such transaction".into() })).unwrap(), Err((-5, "No such transaction".into())));
		assert!(kept_of(Err(RpcError::Transport("refused".into()))).is_err(), "no answer is no answer of the view");
		assert!(matches!(answer_of(&Err((-8, "out of range".into()))), Err(RpcError::Rpc { code: -8, .. })));
		let busy = RpcError::Rpc { code: -8, message: "Scan already in progress, use action \"abort\" or \"status\"".into() };
		assert!(kept_of(Err(busy)).is_err(), "a node busy with another scan gave no answer of the view");
		let warmup = RpcError::Rpc { code: -28, message: "Loading block index...".into() };
		assert!(kept_of(Err(warmup)).is_err(), "a node warming up gave no answer of the view");
	}

	/// A node on a local port that answers the view's three reads the same
	/// every time and refuses the first `busy` scans of its set of unspent
	/// outputs as a node does while another client's scan runs; it counts
	/// the scans it was asked for. In front of it, a route that refuses a
	/// scan of more than SCAN_MOST descriptors, as the testnet's public proxy
	/// does.
	fn busy_node(busy: u64) -> (String, Arc<AtomicU64>) {
		let (url, scans, _) = scan_node(busy, Some(SCAN_MOST));
		(url, scans)
	}

	/// [`busy_node`], behind a route that refuses a scan of more than
	/// `bound` descriptors (none: a node's own RPC); also counts those
	/// refusals.
	fn scan_node(busy: u64, bound: Option<usize>) -> (String, Arc<AtomicU64>, Arc<AtomicU64>) {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let scans = Arc::new(AtomicU64::new(0));
		let counted = scans.clone();
		let refusals = Arc::new(AtomicU64::new(0));
		let refused = refusals.clone();
		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let result = match method {
					"getblockchaininfo" => json!({"bestblockhash": "11".repeat(32), "blocks": 1}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => json!([]),
					"scantxoutset" => {
						// As the testnet's public proxy: no more than its bound.
						if call["params"][1].as_array().is_some_and(|d| bound.is_some_and(|b| d.len() > b)) {
							refused.fetch_add(1, Ordering::SeqCst);
							return json!({"id": id, "result": null, "error": {"code": -32602, "message": "scantxoutset: arguments not allowed here"}});
						}
						if counted.fetch_add(1, Ordering::SeqCst) < busy {
							return json!({"id": id, "result": null, "error": {"code": -8,
								"message": "Scan already in progress, use action \"abort\" or \"status\""}});
						}
						json!({"success": true, "unspents": []})
					},
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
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
					Value::Array(calls) => Value::Array(calls.iter().map(|c| answer(c)).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		(url, scans, refusals)
	}

	/// The node runs one scan of its set of unspent outputs at a time, for
	/// every client it has: while another wallet's scan runs, it refuses
	/// this one. That refusal says nothing of the chain, so it is never kept
	/// as the view's answer: the scan waits for the other one to end and is
	/// asked again, and the answer is the chain's.
	#[test]
	fn a_scan_waits_while_another_clients_scan_runs() {
		let (url, scans) = busy_node(3);
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None);
		let script = Script::from(vec![0x51]);
		let found = chain.coins_at(std::slice::from_ref(&script));
		assert!(matches!(found, Ok(ref v) if v.is_empty()), "the scan answers once the other one is over: {:?}", found);
		assert_eq!(scans.load(Ordering::SeqCst), 4, "three refused while busy, then the one answered");
		// The view stands: the answer is kept, and the node not asked again.
		assert!(chain.coins_at(std::slice::from_ref(&script)).is_ok());
		assert_eq!(scans.load(Ordering::SeqCst), 4);
	}

	/// Scripts scanned for once in a view are answered from that scan: a
	/// later scan for a subset asks the node nothing, and one with new
	/// scripts asks only for those; a new tip drops them all
	/// ([`Memo::scanned`]).
	#[test]
	fn a_script_is_scanned_for_once_a_view() {
		let (url, scans) = busy_node(0);
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None);
		let (a, b, c) = (Script::from(vec![0x51]), Script::from(vec![0x52]), Script::from(vec![0x53]));
		chain.coins_at(&[a.clone(), b.clone()]).unwrap();
		assert_eq!(scans.load(Ordering::SeqCst), 1);
		for _ in 0..3 {
			chain.new_command();
			chain.coins_at(std::slice::from_ref(&a)).unwrap();
			chain.coins_at(&[b.clone(), a.clone()]).unwrap();
		}
		assert_eq!(scans.load(Ordering::SeqCst), 1, "every script already scanned for in this view");
		chain.coins_at(&[b.clone(), c.clone()]).unwrap();
		assert_eq!(scans.load(Ordering::SeqCst), 2, "the new script only");
		chain.coins_at(&[a, b, c]).unwrap();
		assert_eq!(scans.load(Ordering::SeqCst), 2);
		// A new view (here: the memo dropped as a new tip drops it).
		{
			let mut m = chain.memo.lock().unwrap();
			m.scanned.clear();
			m.view_drops += 1;
		}
		chain.coins_at(&[Script::from(vec![0x51])]).unwrap();
		assert_eq!(scans.load(Ordering::SeqCst), 3);
	}

	/// What a scan found is not kept past the view it was read in: at a new
	/// tip (a block, or a reorganisation of any depth) the same scripts are
	/// scanned for again.
	#[test]
	fn a_new_tip_scans_again() {
		let _serial = serial();
		let (url, counts) = moving_tip();
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		let asked = |m: &str| counts.lock().unwrap().get(m).copied().unwrap_or(0);
		let a = Script::from(vec![0x51]);
		for n in 1..=3 {
			chain.new_command();
			chain.coins_at(std::slice::from_ref(&a)).unwrap();
			chain.coins_at(std::slice::from_ref(&a)).unwrap();
			assert_eq!(asked("scantxoutset"), n, "once in each view, each at a new tip");
		}
	}

	/// A scan of more scripts than a proxy takes in one ([`SCAN_MOST`]) is
	/// made in parts, each answered, and kept for the view as one scan is.
	/// The proxy's refusal comes once: every later scan goes in parts at once.
	#[test]
	fn a_scan_of_many_scripts_goes_in_parts() {
		let (url, scans, refusals) = scan_node(0, Some(SCAN_MOST));
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None);
		let scripts: Vec<Script> = (0..600u32).map(|i| Script::from(i.to_be_bytes().to_vec())).collect();
		assert!(chain.coins_at(&scripts).is_ok(), "600 scripts answered");
		assert_eq!(scans.load(Ordering::SeqCst), 3, "256, 256 and 88");
		assert_eq!(refusals.load(Ordering::SeqCst), 1, "the whole scan, refused once");
		assert_eq!(chain.scan_most(), SCAN_MOST as u64);
		assert!(chain.coins_at(&scripts[100..400]).is_ok());
		assert_eq!(scans.load(Ordering::SeqCst), 3, "kept for the view");
		let more: Vec<Script> = (600..1200u32).map(|i| Script::from(i.to_be_bytes().to_vec())).collect();
		assert!(chain.coins_at(&more).is_ok());
		assert_eq!(scans.load(Ordering::SeqCst), 6, "in parts at once");
		assert_eq!(refusals.load(Ordering::SeqCst), 1, "not refused again");
		// The mock refuses a scan past the bound, as the proxy does.
		let one = Value::Array((0..=SCAN_MOST).map(|i| json!(format!("raw({:04x})", i))).collect());
		assert!(chain.call::<Value>("scantxoutset", &[json!("start"), one]).is_err());
	}

	/// Where the node's route takes any number of scripts (a node's own
	/// RPC), a wallet's thousands of on-chain scripts are one scan, not one a
	/// SCAN_MOST: each scan reads the node's whole set of unspent outputs,
	/// and holds the one scan every client of the node waits on.
	#[test]
	fn a_node_that_takes_every_script_scans_once() {
		let (url, scans, refusals) = scan_node(0, None);
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None);
		let scripts: Vec<Script> = (0..14_000u32).map(|i| Script::from(i.to_be_bytes().to_vec())).collect();
		assert!(chain.coins_at(&scripts).is_ok());
		assert_eq!(scans.load(Ordering::SeqCst), 1, "14,000 scripts in one scan");
		let more: Vec<Script> = (14_000..39_000u32).map(|i| Script::from(i.to_be_bytes().to_vec())).collect();
		assert!(chain.coins_at(&more).is_ok());
		assert_eq!(scans.load(Ordering::SeqCst), 3, "25,000 more: SCAN_WHOLE, then the rest");
		assert_eq!(refusals.load(Ordering::SeqCst), 0);
		assert_eq!(chain.scan_most(), SCAN_WHOLE as u64);
	}

	/// A transaction spending `from` (an output at a bare `OP_TRUE` of
	/// `asset` holding `value`) into one output at `script`, less a fee.
	fn spend_to(from: OutPoint, asset: AssetId, value: u64, script: Script) -> Transaction {
		use elements::confidential;
		let fee = 10_000;
		Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: from, sequence: elements::Sequence::MAX, ..Default::default() }],
			output: vec![
				TxOut { asset: confidential::Asset::Explicit(asset), value: confidential::Value::Explicit(value - fee),
					nonce: confidential::Nonce::Null, script_pubkey: script, witness: Default::default() },
				TxOut::new_fee(fee, asset),
			],
		}
	}

	/// A node whose mempool holds `txs`, served by id, in batches or one at
	/// a time; it counts the requests it was sent, and the calls of each
	/// method that came alone (not in a batch).
	fn mempool_node(txs: Vec<Transaction>) -> (String, Arc<AtomicU64>, Arc<Mutex<HashMap<String, u64>>>) {
		mempool_route(txs, Arc::new(|_, _| None))
	}

	/// How a route answers a batch instead of passing it on: given how many
	/// batches of more than a look's three calls came before it and how many
	/// calls it carries, an HTTP status and a body, or `None` to answer it.
	type Refusal = Arc<dyn Fn(u64, usize) -> Option<(u16, String)> + Send + Sync>;

	/// [`mempool_node`], behind a route that answers some batches with
	/// `refuse`; the calls that came alone are counted by method, and the
	/// batches it was sent under `"batch"`.
	fn mempool_route(txs: Vec<Transaction>, refuse: Refusal) -> (String, Arc<AtomicU64>, Arc<Mutex<HashMap<String, u64>>>) {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let requests = Arc::new(AtomicU64::new(0));
		let alone: Arc<Mutex<HashMap<String, u64>>> = Default::default();
		let (counted, single) = (requests.clone(), alone.clone());
		let by_id: HashMap<String, String> = txs.iter().map(|t| (t.txid().to_string(), hex(&elements::encode::serialize(t)))).collect();
		std::thread::spawn(move || {
			let mut big = 0u64;
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let result = match method {
					"getblockchaininfo" => json!({"bestblockhash": "11".repeat(32), "blocks": 1}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => json!(by_id.keys().collect::<Vec<_>>()),
					"getrawtransaction" => match by_id.get(call["params"][0].as_str().unwrap_or("")) {
						Some(h) => json!(h),
						None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such mempool or blockchain transaction"}}),
					},
					"gettxout" => json!({"value": 1}),
					"scantxoutset" => json!({"success": true, "unspents": []}),
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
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
				counted.fetch_add(1, Ordering::SeqCst);
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let (status, out) = match &req {
					Value::Array(calls) => {
						*single.lock().unwrap().entry("batch".into()).or_default() += 1;
						let refusal = refuse(big, calls.len());
						if calls.len() > LOOK.len() {
							big += 1;
						}
						match refusal {
							Some(r) => r,
							None => (200, Value::Array(calls.iter().map(|c| answer(c)).collect()).to_string()),
						}
					},
					call => {
						*single.lock().unwrap().entry(call["method"].as_str().unwrap_or("").to_string()).or_default() += 1;
						(200, answer(call).to_string())
					},
				};
				let _ = write!(stream, "HTTP/1.1 {} Answer\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, out.len(), out);
			}
		});
		(url, requests, alone)
	}

	/// The proxy's refusal of a request as a whole (`node-rpc-proxy`'s own).
	fn proxy_refusal(status: u16, code: i64, message: &str) -> (u16, String) {
		(status, json!({"result": null, "error": {"code": code, "message": message}, "id": null}).to_string())
	}

	/// A route that fails a wallet's first batch of more than a look's three
	/// calls as a busy or restarting one does, and answers every request after
	/// it, keeps the wallet's batches: that batch's reads are made alone, and
	/// later reads go in batches again. Before, any such failure turned
	/// batching off until the process restarted, and every later read was a
	/// request of its own. Each failure is met first by the read ahead of a
	/// mempool's transactions (a sync's forfeits step), then by a look that
	/// carries one read.
	#[test]
	fn a_route_busy_once_keeps_its_batches() {
		let _serial = serial();
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let txs: Vec<Transaction> = (0..40u8).map(|i| spend_to(OutPoint::new(Txid::from_str(&format!("{:02x}", i + 1).repeat(32)).unwrap(), 0),
			asset, 100_000, Script::from(vec![0x51, i]))).collect();
		let wanted = txs[17].output[0].clone();
		let ops: Vec<OutPoint> = (0..40u32).map(|i| OutPoint::new(Txid::from_str(&format!("{:064x}", i + 1)).unwrap(), 0)).collect();
		let failures: Vec<(&str, (u16, String))> = vec![
			("the proxy's upstream slots full", proxy_refusal(503, -32000, "the node is busy; try again")),
			("the node behind the proxy not answering", proxy_refusal(502, -32000, "the node did not answer: TimeoutError")),
			("Caddy while the proxy restarts", (502, String::new())),
			("a gateway's own page", (504, "<html><body>Gateway Timeout</body></html>".into())),
			("a rate limit with no JSON", (429, "Too Many Requests".into())),
		];
		for (what, failure) in failures {
			// The read ahead of the mempool's 40 transactions fails once.
			let first = failure.clone();
			let (url, _, alone) = mempool_route(txs.clone(), Arc::new(move |big, n| (big == 0 && n > LOOK.len()).then(|| first.clone())));
			let chain = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
			let asked = |m: &str| alone.lock().unwrap().get(m).copied().unwrap_or(0);
			assert_eq!(chain.locate(std::slice::from_ref(&wanted)).unwrap(), vec![Some(OutPoint::new(txs[17].txid(), 0))], "{}", what);
			let (lone, outputs) = (asked("getrawtransaction"), asked("gettxout"));
			assert!(lone <= 40, "{}: the failed batch's reads made alone, at most once each: {}", what, lone);
			chain.new_command();
			assert!(chain.unspent_many(&ops).unwrap().iter().all(|u| *u), "{}", what);
			assert_eq!(asked("gettxout"), outputs, "{}: a later command's 40 outputs read in a batch", what);
			chain.new_command();
			let more: Vec<TxOut> = txs[20..30].iter().map(|t| t.output[0].clone()).collect();
			assert!(chain.locate(&more).unwrap().iter().all(|o| o.is_some()), "{}", what);
			assert_eq!(asked("getrawtransaction"), lone, "{}: the mempool read in batches again", what);

			// A look carrying one read fails once: the method stays batched.
			let first = failure.clone();
			let (url, _, alone) = mempool_route(txs.clone(), Arc::new(move |big, n| (big == 0 && n > LOOK.len()).then(|| first.clone())));
			let chain = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
			let asked = |m: &str| alone.lock().unwrap().get(m).copied().unwrap_or(0);
			assert!(chain.validates_anchors().unwrap(), "{}", what);
			chain.new_command();
			assert!(chain.unspent(&ops[0]).unwrap(), "{}", what);
			chain.new_command();
			assert!(chain.unspent_many(&ops).unwrap().iter().all(|u| *u), "{}", what);
			assert!(asked("gettxout") <= 1, "{}: gettxout still carried in batches: {} asked alone", what, asked("gettxout"));
		}
	}

	/// A route that takes no batch at all (a proxy that takes one call at a
	/// time answers a list with one error) is asked one call at a time after
	/// its first refusal, and asked for a batch again only after
	/// [`BATCH_AGAIN_AFTER`].
	#[test]
	fn a_route_that_takes_no_batch_is_asked_one_call_at_a_time() {
		let _serial = serial();
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let txs: Vec<Transaction> = (0..10u8).map(|i| spend_to(OutPoint::new(Txid::from_str(&format!("{:02x}", i + 1).repeat(32)).unwrap(), 0),
			asset, 100_000, Script::from(vec![0x51, i]))).collect();
		let ops: Vec<OutPoint> = (0..20u32).map(|i| OutPoint::new(Txid::from_str(&format!("{:064x}", i + 1)).unwrap(), 0)).collect();
		let refusals: Vec<(&str, (u16, String))> = vec![
			("a list refused as no call", proxy_refusal(400, -32600, "a call is a JSON object")),
			("a server answering an object", (200, json!({"result": null, "error": {"code": -32700, "message": "Parse error"}, "id": null}).to_string())),
		];
		for (what, refusal) in refusals {
			let (url, requests, alone) = mempool_route(txs.clone(), Arc::new(move |_, _| Some(refusal.clone())));
			let chain = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
			let asked = |m: &str| alone.lock().unwrap().get(m).copied().unwrap_or(0);
			assert_eq!(chain.mempool_txs().unwrap().len(), 10, "{}", what);
			chain.new_command();
			assert!(chain.unspent_many(&ops).unwrap().iter().all(|u| *u), "{}", what);
			assert_eq!(asked("batch"), 1, "{}: one batch tried, then none", what);
			assert_eq!((asked("getrawtransaction"), asked("gettxout")), (10, 20), "{}: each read alone", what);
			let n = requests.load(Ordering::SeqCst);
			// Ten minutes on, a batch is tried once again.
			chain.still_pass(BATCH_AGAIN_AFTER);
			chain.new_command();
			assert!(chain.unspent_many(&ops).unwrap().iter().all(|u| *u), "{}", what);
			assert_eq!(asked("batch"), 2, "{}: tried again after a while", what);
			assert_eq!(requests.load(Ordering::SeqCst), n + 4, "{}: the batch and the look alone; the outputs are kept for the view", what);
		}
	}

	/// What tells a refusal of batches from a route that could not answer.
	#[test]
	fn a_batch_refused_is_told_from_a_route_that_could_not_answer() {
		let http = |status: i32, body: &str| RpcError::Http { status, body: body.into() };
		let (_, busy) = proxy_refusal(503, -32000, "the node is busy; try again");
		for e in [http(503, &busy), http(502, ""), http(504, "<html></html>"), http(429, "slow down"), http(408, ""), http(401, ""),
			RpcError::Transport("timed out".into())] {
			assert!(!refuses_batch(&e), "{:?}", e);
			assert!(!scan_too_large(&e), "{:?}", e);
		}
		let (_, list) = proxy_refusal(400, -32600, "a call is a JSON object");
		let (_, only_alone) = proxy_refusal(403, -32601, "in a batch: getsupervisedassets is taken one call at a time");
		for e in [http(400, &list), http(403, &only_alone), http(200, "{\"result\": 1}"), http(404, "")] {
			assert!(refuses_batch(&e), "{:?}", e);
		}
		assert!(batch_busy(&http(503, &busy)), "the proxy's busy refusal is waited out");
		assert!(!batch_busy(&http(502, "")));
		assert!(kept_of(Err(RpcError::Rpc { code: -32000, message: "the node is busy; try again".into() })).is_err(),
			"a busy route's refusal is no answer of the view");
	}

	/// Locating an output reads the mempool's transactions in batches, not
	/// one request each: a wallet's sync locates the output of every forfeit
	/// it follows, and before this a busy mempool's few dozen transactions
	/// were as many requests in a row (seconds over a phone's link). The
	/// output paid in the mempool is found there.
	#[test]
	fn locating_an_output_reads_the_mempool_in_batches() {
		let _serial = serial();
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let txs: Vec<Transaction> = (0..40u8).map(|i| spend_to(OutPoint::new(Txid::from_str(&format!("{:02x}", i + 1).repeat(32)).unwrap(), 0),
			asset, 100_000, Script::from(vec![0x51, i]))).collect();
		let wanted = txs[17].output[0].clone();
		let (url, requests, alone) = mempool_node(txs.clone());
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		let found = chain.locate(std::slice::from_ref(&wanted)).unwrap();
		assert_eq!(found, vec![Some(OutPoint::new(txs[17].txid(), 0))]);
		let alone = alone.lock().unwrap().clone();
		assert_eq!(alone.get("getrawtransaction"), None, "no transaction asked alone: {:?}", alone);
		assert!(requests.load(Ordering::SeqCst) <= 5, "{} requests for 40 transactions", requests.load(Ordering::SeqCst));
	}

	/// A step of a path that reaches the node after the wallet looked at the
	/// mempool, and before it asks whether the output that step spends is
	/// unspent, is found where it stands: the read is made again on a new
	/// look. Before, nothing of the path was found, and the exit of a coin
	/// whose next step the operator's watcher had just published was refused
	/// as if another spend had cut its path (arca #881). Met with the output
	/// spent in a block, then in the mempool. A node that never shows the
	/// spender is asked a bounded number of times.
	#[test]
	fn locating_a_path_whose_next_step_arrives_mid_read_finds_that_step() {
		let _serial = serial();
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let checkpoint = spend_to(OutPoint::new(Txid::from_str(&"01".repeat(32)).unwrap(), 0), asset, 100_000, Script::from(vec![0x51, 1]));
		let at = OutPoint::new(checkpoint.txid(), 0);
		let reassignment = spend_to(at, asset, 90_000, Script::from(vec![0x51, 2]));
		let leaf = OutPoint::new(reassignment.txid(), 0);
		let path = [checkpoint.output[0].clone(), reassignment.output[0].clone()];
		for (mined, shown) in [(true, true), (false, true), (true, false), (false, false)] {
			let what = format!("the checkpoint {}, its spender {}", if mined { "in a block" } else { "in the mempool" },
				if shown { "shown at the next look" } else { "never shown" });
			// The reassignment arrives as the node is first asked of the
			// checkpoint's output, the look at its mempool made.
			let arrived = Arc::new(std::sync::atomic::AtomicBool::new(false));
			let looks = Arc::new(AtomicU64::new(0));
			let (here, looked) = (arrived.clone(), looks.clone());
			let raw: HashMap<String, String> = [&checkpoint, &reassignment].into_iter()
				.map(|t| (t.txid().to_string(), hex(&elements::encode::serialize(t)))).collect();
			let (cp, re, script) = (checkpoint.txid().to_string(), reassignment.txid().to_string(), hex(path[0].script_pubkey.as_bytes()));
			let (url, _) = spawn_mock_rpc(move |call| {
				let (id, p) = (call["id"].clone(), &call["params"]);
				let result = match call["method"].as_str().unwrap_or("") {
					"getblockchaininfo" => json!({"bestblockhash": "11".repeat(32), "blocks": 1}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => {
						looked.fetch_add(1, Ordering::SeqCst);
						let mut ids = if mined { vec![] } else { vec![cp.clone()] };
						if shown && here.load(Ordering::SeqCst) {
							ids.push(re.clone());
						}
						json!(ids)
					},
					"getrawtransaction" => json!(raw[p[0].as_str().unwrap()]),
					"gettxout" if p[0] == cp.as_str() => {
						here.store(true, Ordering::SeqCst);
						Value::Null
					},
					"gettxout" => json!({"value": 1}),
					"scantxoutset" => json!({"success": true, "bestblock": "11".repeat(32), "unspents": if mined {
						vec![json!({"txid": cp, "vout": 0, "scriptPubKey": script, "height": 1})]
					} else {
						vec![]
					}}),
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
				};
				json!({"id": id, "result": result, "error": null})
			});
			let chain = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
			// The look a command makes first: the reassignment is not there.
			chain.validates_anchors().unwrap();
			assert!(!arrived.load(Ordering::SeqCst), "{}", what);
			let found = chain.locate(&path).unwrap();
			assert!(arrived.load(Ordering::SeqCst), "{}", what);
			assert_eq!(found, vec![None, shown.then_some(leaf)], "{}", what);
			assert_eq!(looks.load(Ordering::SeqCst), if shown { 2 } else { LOCATE_READS as u64 }, "{}: looks", what);
		}
	}

	/// A node behind a proxy that takes batches but refuses `getsupervisedassets`
	/// in one, answering the whole batch with a single error as the testnet's
	/// does; it counts the requests it was sent.
	fn picky_proxy() -> (String, Arc<AtomicU64>) {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let requests = Arc::new(AtomicU64::new(0));
		let counted = requests.clone();
		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let result = match method {
					"getblockchaininfo" => json!({"bestblockhash": "11".repeat(32), "blocks": 1}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => json!([]),
					"getsupervisedassets" => json!([]),
					"getfeeexchangerates" | "dumpassetlabels" => json!({}),
					"getmempoolinfo" => json!({"minrelaytxfee": 0.00001}),
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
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
				counted.fetch_add(1, Ordering::SeqCst);
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let out = match &req {
					Value::Array(calls) if calls.iter().any(|c| c["method"] == "getsupervisedassets") =>
						json!({"id": 2, "result": null, "error": {"code": -32601, "message": "in a batch: method not allowed here: getsupervisedassets"}}),
					Value::Array(calls) => Value::Array(calls.iter().map(|c| answer(c)).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		(url, requests)
	}

	/// Over a link where each request is a round trip, a look at the view
	/// rides in the request of the read that made it due; a method the node
	/// refuses in a batch is learnt and asked on its own, and the node is
	/// still asked in batches for the rest.
	#[test]
	fn a_look_rides_with_a_read_and_a_refused_method_is_asked_alone() {
		let _serial = serial();
		let (url, requests) = picky_proxy();
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		let sent = || requests.load(Ordering::SeqCst);
		// The first look learns that the node takes a batch: one request.
		assert!(chain.validates_anchors().unwrap());
		assert_eq!(sent(), 1);
		// A new command: the look is due and carries the fee reads.
		chain.new_command();
		assert!(chain.fee_rates().unwrap().is_empty());
		assert_eq!(sent(), 2, "the look and the three fee reads in one request");
		// Kept within the command: no look, no request.
		assert!(chain.floor_per_kvb(AssetId::from_slice(&[7; 32]).unwrap()).unwrap().is_none());
		assert_eq!(sent(), 2);
		// A look carrying the supervised assets is refused whole; the look is
		// made again on its own and the read alone.
		chain.new_command();
		assert!(chain.supervised_assets().unwrap().is_empty());
		assert_eq!(sent(), 5, "the refused batch, the look again, the read alone");
		// From then on it is never carried, and batches go on.
		chain.new_command();
		assert!(chain.supervised_assets().unwrap().is_empty());
		assert_eq!(sent(), 6, "a look alone; the read is kept for the view");
		chain.new_command();
		assert!(chain.fee_rates().unwrap().is_empty());
		assert_eq!(sent(), 7, "the node is still asked in batches");
	}

	/// A node whose mempool changes at every look and whose tip does not; it
	/// counts the calls of each method it was asked.
	fn busy_mempool() -> (String, Arc<Mutex<HashMap<String, u64>>>) {
		busy_mempool_slow(0)
	}

	/// [`busy_mempool`], answering each request after `ms` milliseconds.
	fn busy_mempool_slow(ms: u64) -> (String, Arc<Mutex<HashMap<String, u64>>>) {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let counts: Arc<Mutex<HashMap<String, u64>>> = Default::default();
		let counted = counts.clone();
		std::thread::spawn(move || {
			let mut looks = 0u64;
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
				std::thread::sleep(std::time::Duration::from_millis(ms));
				let mut answer = |call: &Value| -> Value {
					let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or("").to_string());
					*counted.lock().unwrap().entry(method.clone()).or_default() += 1;
					let result = match method.as_str() {
						"getblockchaininfo" => json!({"bestblockhash": "11".repeat(32), "blocks": 1}),
						"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
						"getrawmempool" => { looks += 1; json!([format!("{:064x}", looks)]) },
						"getblockheader" => json!({"confirmations": 1, "height": 1}),
						"gettxout" => json!({"value": 1}),
						_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
					};
					json!({"id": id, "result": result, "error": null})
				};
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(|c| answer(c)).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		(url, counts)
	}

	/// On a busy chain the mempool changes between nearly every two looks:
	/// what the tip fixes (a block's header) is kept across such a change,
	/// and what the mempool fixes (an output looked up with its spends) is
	/// read again.
	#[test]
	fn a_change_of_the_mempool_keeps_what_the_tip_fixes() {
		let _serial = serial();
		let (url, counts) = busy_mempool();
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		let asked = |m: &str| counts.lock().unwrap().get(m).copied().unwrap_or(0);
		let hash = BlockHash::from_str(&"22".repeat(32)).unwrap();
		let op = OutPoint::new(Txid::from_str(&"33".repeat(32)).unwrap(), 0);
		for _ in 0..3 {
			chain.new_command();
			let h: Value = chain.call("getblockheader", &[json!(hash.to_string()), json!(true)]).unwrap();
			assert_eq!(h["height"], 1);
			assert!(chain.unspent(&op).unwrap());
		}
		assert!(asked("getrawmempool") >= 3, "a look in each command, the mempool another each time");
		assert_eq!(asked("getblockheader"), 1, "the header is read once: the tip did not move");
		assert_eq!(asked("gettxout"), 3, "the output with the mempool's spends is read again in each view");
	}

	/// A node whose tip moves at every look, so nothing the view keeps
	/// outlives a command, with two blocks: CERTIFIED, which it reports
	/// certified, and the other, which it does not. Counts each method asked.
	fn moving_tip() -> (String, Arc<Mutex<HashMap<String, u64>>>) {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let counts: Arc<Mutex<HashMap<String, u64>>> = Default::default();
		let counted = counts.clone();
		std::thread::spawn(move || {
			let mut looks = 0u64;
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
				let yes_hdr: BlockHeader = elements::encode::deserialize(&unhex(HEADER_HEX).unwrap()).unwrap();
				let mut no_hdr = yes_hdr.clone();
				no_hdr.height += 1;
				let yes_hash = yes_hdr.block_hash().to_string();
				let no_hex = hex(&elements::encode::serialize(&no_hdr));
				let mut answer = |call: &Value| -> Value {
					let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or("").to_string());
					let verbose = call["params"][1] == json!(true);
					*counted.lock().unwrap().entry(format!("{}{}", method, if verbose { " verbose" } else { "" })).or_default() += 1;
					let result = match method.as_str() {
						"getblockchaininfo" => { looks += 1; json!({"bestblockhash": format!("{:064x}", looks), "blocks": looks}) },
						"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
						"getrawmempool" => json!([]),
						"getblockheader" if !verbose => {
							if call["params"][0] == json!(yes_hash) { json!(HEADER_HEX) } else { json!(no_hex) }
						},
						"getblockheader" => json!({"hash": call["params"][0], "confirmations": 1, "height": 1, "poscertified": call["params"][0] == json!(yes_hash)}),
						"scantxoutset" => json!({"success": true, "unspents": []}),
						_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
					};
					json!({"id": id, "result": result, "error": null})
				};
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(|c| answer(c)).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		(url, counts)
	}

	/// A testnet block header (height 200,000), as the node serialises it.
	const HEADER_HEX: &str = "00000020f3618ae0c56f9a5ab4c159d69e139f9e70c73074294609b020041a3b74dc6c46ddaddc61d69d046efbbe8e990c42ddc121e6672fa7ec23cecc8ee0daad8be39b0183ec6a400d0300be6d02003cfa44d44b51f6006b0923d068b931ac204c1f303703dce70016f20a00000000235221020cde0a7aa5dbfeadfecfce3a125ad2973ab5e6d6da85a2fc3ebff21369904b52ac463044022034b82df0d37459d534ba489758a92c35062d7be40c6154601e8afd5901da6da502207433c92b91b8771767124a81c0a77d0017d1a4088fd001b1eba68fbd01f478694c608544a9782ca886fda71d6c80344df162aff5515373f714fe011c27f4f7e6f0f08d56eedf4ab956e6ecffa68c423478aa1634e59a17f7d890094224cb20e052287e39c6f5799bf2cecb9918bc7b75f78250c5db92fba96ed12043e947b5859c74010559";

	/// A block found certified is not asked again in a later view, whatever
	/// the tip; a block not certified is asked again in every view, as a
	/// certificate may come for it. Requests made one at a time are counted
	/// by method.
	#[test]
	fn a_certified_block_is_not_asked_again() {
		let _serial = serial();
		let (url, counts) = moving_tip();
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		let asked = |m: &str| counts.lock().unwrap().get(m).copied().unwrap_or(0);
		let yes_hdr: BlockHeader = elements::encode::deserialize(&unhex(HEADER_HEX).unwrap()).unwrap();
		let mut no_hdr = yes_hdr.clone();
		no_hdr.height += 1;
		let (yes, no) = (yes_hdr.block_hash(), no_hdr.block_hash());
		let before = chain.asked_by_method();
		for _ in 0..3 {
			chain.new_command();
			assert_eq!(chain.header(&yes).unwrap().1, HeaderFinality::Legacy(Some(true)));
			assert_eq!(chain.header(&no).unwrap().1, HeaderFinality::Legacy(Some(false)));
		}
		assert!(asked("getblockchaininfo") >= 3, "a look in each command, at a new tip each time");
		assert_eq!(asked("getblockheader"), 2, "each header's bytes once: named by its hash");
		assert_eq!(asked("getblockheader verbose"), 1 + 3, "the certified block once, the other in each view");
		// Those not carried in a look's batch were asked one at a time, and
		// counted so, by method.
		let after = chain.asked_by_method();
		let alone = after.get("getblockheader").copied().unwrap_or(0) - before.get("getblockheader").copied().unwrap_or(0);
		assert!(alone >= 1 && alone <= 2 + 1 + 3, "{} of the headers asked alone", alone);
	}

	/// Hundreds of outputs looked up unspent, on a slow node whose mempool
	/// changes at every look: read ahead all at once, most answers are
	/// dropped by the next look (a second later) before they are used, and
	/// each is asked again alone; read a batch at a time and used at once
	/// ([`ChainSource::unspent_many`]), none is.
	#[test]
	fn many_outputs_are_read_unspent_a_batch_at_a_time() {
		let _serial = serial();
		let ops: Vec<OutPoint> = (0..600u32).map(|i| OutPoint::new(Txid::from_str(&format!("{:064x}", i + 1)).unwrap(), i % 3)).collect();
		let alone = |c: &ChainSource| c.asked_by_method().get("gettxout").copied().unwrap_or(0);
		// As before: one read ahead, then each looked up.
		let (url, _) = busy_mempool_slow(40);
		let before = ChainSource::new(&url, Some("u"), Some("p"), None);
		before.new_command();
		before.read_ahead_of(&[], &ops);
		for o in &ops {
			assert!(before.unspent(o).unwrap());
		}
		assert!(alone(&before) > 300, "the read ahead lost to the next look: {} asked alone", alone(&before));
		let (url, counts) = busy_mempool_slow(40);
		let chain = ChainSource::new(&url, Some("u"), Some("p"), None).with_own_gaps();
		chain.new_command();
		assert!(chain.unspent_many(&ops).unwrap().iter().all(|u| *u));
		assert_eq!(alone(&chain), 0, "every answer used in the view it was read in");
		assert_eq!(counts.lock().unwrap().get("gettxout").copied(), Some(600), "each asked once");
	}

	/// A coin's dates read again at every complete re-check, in a view after
	/// each new block: a block's times are read by its hash once, so the
	/// second view asks the node for no header and no block hash by height
	/// (a wallet with hundreds of coins asked both for each, one at a time,
	/// in every view: 436 s before a command on the testnet).
	///
	/// Needs `SEQUENTIAD_EXEC`.
	#[cfg(not(target_arch = "wasm32"))]
	#[test]
	fn a_blocks_times_are_read_once_by_its_hash() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::pos_from_env(dir.path(), &["-acceptnonstdtxn=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let chain = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let op_true = Script::from(vec![0x51]);
		let genesis = chain.genesis().unwrap();
		let block = chain.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 1_000_000)).expect("free coins");
		let tx = spend_to(free, coin.asset.explicit().unwrap(), coin.value.explicit().unwrap(), op_true);
		r.node.client().send_raw_transaction(&tx).unwrap();
		r.produce_block().unwrap();
		r.produce_block().unwrap();
		chain.new_command();
		let (hash, height) = chain.tx_block(&tx.txid()).unwrap().expect("in a block");
		let first = (chain.block_time(&tx.txid()).unwrap(), chain.coin_time(&tx.txid()).unwrap());
		assert_eq!(first.0, chain.median_time_at(height).unwrap(), "the block's own median time");
		assert_eq!(first.1, chain.median_time_at(height - 1).unwrap(), "its parent's");
		// A new block, a new view: the times again, with no header read and
		// no block hash asked by height.
		r.produce_block().unwrap();
		chain.new_command();
		let headers = |c: &ChainSource| c.asked_by_method().get("getblockheader").copied().unwrap_or(0);
		let hashes = |c: &ChainSource| c.asked_by_method().get("getblockhash").copied().unwrap_or(0);
		assert!(chain.tx_block(&tx.txid()).unwrap().is_some_and(|(h, _)| h == hash));
		let (h0, b0) = (headers(&chain), hashes(&chain));
		for _ in 0..5 {
			assert_eq!((chain.block_time(&tx.txid()).unwrap(), chain.coin_time(&tx.txid()).unwrap()), first);
		}
		assert_eq!((headers(&chain) - h0, hashes(&chain) - b0), (0, 0), "no header, no block hash read again");
	}

	/// What a receiver asks of the chain for a coin's lineage, on a regtest
	/// node: while the batch output the lineage descends from is unspent,
	/// no block is read and nothing is found; once a transaction spending
	/// it publishes a lineage output, in the mempool and then in a block, it
	/// is found, and the batch output's spender with it. The blocks are
	/// read only from the batch output's own block, a batch at a time.
	///
	/// Needs `SEQUENTIAD_EXEC`.
	#[cfg(not(target_arch = "wasm32"))]
	/// A parent and its child left in no block and out of the mempool by an
	/// anchor-driven reorganisation, their coin unspent: broadcast again from
	/// the child, the parent goes first, and both are mined.
	#[test]
	fn a_chain_a_reorganisation_dropped_is_broadcast_again_parents_first() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let mut r = Regtest::pos_from_env(dir.path(), &["-acceptnonstdtxn=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let chain = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let op_true = Script::from(vec![0x51]);
		let genesis = chain.genesis().unwrap();
		let block = chain.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 1_000_000)).expect("free coins");
		let asset = coin.asset.explicit().unwrap();
		let value = coin.value.explicit().unwrap();
		r.mine_parent(1).unwrap();
		r.anchor_to_parent_tip().unwrap();
		let parent = spend_to(free, asset, value, op_true.clone());
		let child = spend_to(OutPoint::new(parent.txid(), 0), asset, value - 10_000, op_true.clone());
		r.mine_parent(1).unwrap();
		r.anchor_to_parent_tip().unwrap();
		let anchored = r.parent.client().block_count().unwrap();
		r.node.client().send_raw_transaction(&parent).unwrap();
		r.node.client().send_raw_transaction(&child).unwrap();
		r.produce_block().unwrap();
		r.orphan_parent_from(anchored).unwrap();
		r.node.restart(&["-persistmempool=0"]).unwrap();
		gap();
		chain.new_command();
		assert_eq!(chain.whereabouts(&child.txid()).unwrap(), (false, false));
		assert!(!chain.gone(&child).unwrap(), "its coin is unspent: it can return");
		let sent = chain.rebroadcast_with_parents(&child).unwrap();
		println!("broadcast again: {}", serde_json::to_string(&sent).unwrap());
		assert_eq!(sent.iter().map(|v| v["txid"].as_str().unwrap().to_string()).collect::<Vec<_>>(),
			vec![parent.txid().to_string(), child.txid().to_string()], "the parent first");
		assert!(sent.iter().all(|v| v.get("refused").is_none()), "{:?}", sent);
		chain.new_command();
		assert_eq!(chain.whereabouts(&child.txid()).unwrap(), (false, true), "in the mempool again");
		r.produce_block().unwrap();
		gap();
		chain.new_command();
		assert!(chain.tx_block(&child.txid()).unwrap().is_some() && chain.tx_block(&parent.txid()).unwrap().is_some(), "both mined");
		// Asked again, nothing is sent: both are in the chain.
		assert!(chain.rebroadcast_with_parents(&child).unwrap().is_empty());
	}

	/// A chain of transactions left off the chain by an anchor-driven
	/// reorganisation, and gone from the mempool: the child can return while
	/// its parent can, and can never return once another transaction, final,
	/// takes the parent's coin, although the child's own coin is made by a
	/// transaction in no block.
	#[test]
	fn a_transaction_whose_parent_can_never_return_is_gone() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let mut r = Regtest::pos_from_env(dir.path(), &["-acceptnonstdtxn=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let chain = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let op_true = Script::from(vec![0x51]);
		let genesis = chain.genesis().unwrap();
		let block = chain.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 1_000_000)).expect("free coins");
		let asset = coin.asset.explicit().unwrap();
		let value = coin.value.explicit().unwrap();
		// Blocks anchored below the parent block the reorganisation takes,
		// for the chain to fall back to.
		r.mine_parent(1).unwrap();
		r.anchor_to_parent_tip().unwrap();
		// A parent and its child, in one block anchored to a parent block of
		// its own.
		let parent = spend_to(free, asset, value, op_true.clone());
		let child = spend_to(OutPoint::new(parent.txid(), 0), asset, value - 10_000, op_true.clone());
		r.mine_parent(1).unwrap();
		r.anchor_to_parent_tip().unwrap();
		let anchored = r.parent.client().block_count().unwrap();
		r.node.client().send_raw_transaction(&parent).unwrap();
		r.node.client().send_raw_transaction(&child).unwrap();
		r.produce_block().unwrap();
		gap();
		chain.new_command();
		assert!(chain.tx_block(&child.txid()).unwrap().is_some());
		// Bitcoin reorganises that parent block away; the node forgets its
		// mempool.
		r.orphan_parent_from(anchored).unwrap();
		r.node.restart(&["-persistmempool=0"]).unwrap();
		gap();
		chain.new_command();
		assert_eq!(chain.whereabouts(&child.txid()).unwrap(), (false, false), "in no block and not in the mempool");
		assert!(chain.tx_block(&parent.txid()).unwrap().is_none(), "the child's coin is made by a transaction in no block");
		assert!(!chain.gone(&child).unwrap(), "the parent's coin is unspent: both can return");
		println!("the parent {} and the child {} are off the chain; both can return", parent.txid(), child.txid());
		// Another transaction takes the parent's coin, and is final.
		let other = spend_to(free, asset, value, Script::from(vec![0x52]));
		r.node.client().send_raw_transaction(&other).unwrap();
		r.produce_block().unwrap();
		r.mine_parent(2).unwrap();
		r.anchor_to_parent_tip().unwrap();
		gap();
		chain.new_command();
		assert!(chain.finality(&other.txid()).unwrap().is_final(), "{:?}", chain.finality(&other.txid()).unwrap());
		assert!(chain.gone(&parent).unwrap(), "its coin is spent by a final transaction");
		assert!(chain.gone(&child).unwrap(), "its parent can never return, so neither can it");
		// What the walk found is kept for the view: asked again, it reads
		// nothing but, at most, a look at the view.
		let (before, _) = chain.calls();
		assert!(chain.gone(&child).unwrap() && chain.gone(&parent).unwrap());
		let (after, _) = chain.calls();
		println!("asked again: {} request(s) of the node", after - before);
		assert!(after - before <= 1, "{} requests", after - before);
		println!("{} took the parent's coin and is final: the parent and the child are gone", other.txid());
	}

	/// A source that has a certified block kept ([`Memo::certified`])
	/// answers, after every reorganisation, as a source opened afresh does,
	/// and never `Final` for a block a reorganisation took or left unburied:
	/// a Sequentia reorganisation that takes the block, a Bitcoin one above
	/// its anchor, and a Bitcoin one that orphans its anchor, with the node
	/// restarted while its index still names the orphaned block. The kept
	/// certificate stands for nothing but the certificate.
	///
	/// Needs `SEQUENTIAD_EXEC`.
	#[cfg(not(target_arch = "wasm32"))]
	#[test]
	fn a_kept_certificate_follows_every_reorganisation() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		const DEPTH: u64 = 2;
		let dir = tempfile::tempdir().unwrap();
		let mut r = Regtest::pos_from_env(dir.path(), &["-acceptnonstdtxn=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let open = |_: ()| { let c = ChainSource::new(&url, Some("arca"), Some("arca"), None); c.follow_anchor_depth(Some(DEPTH)); c };
		let a = open(());
		let op_true = Script::from(vec![0x51]);
		let genesis = a.genesis().unwrap();
		let block = a.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 1_000_000)).expect("free coins");
		let (asset, value) = (coin.asset.explicit().unwrap(), coin.value.explicit().unwrap());
		r.mine_parent(1).unwrap();
		r.anchor_to_parent_tip().unwrap();
		r.mine_parent(1).unwrap();
		r.anchor_to_parent_tip().unwrap();
		let t = spend_to(free, asset, value, op_true.clone());
		r.node.client().send_raw_transaction(&t).unwrap();
		let b = r.produce_block().unwrap();
		let (b_anchor, b_cert) = a.header(&b).unwrap();
		assert_eq!(b_cert, HeaderFinality::Legacy(Some(true)), "the committee certified it");
		r.mine_parent(3).unwrap();
		r.anchor_to_parent_tip().unwrap();
		// Reads `t` in the open source A (memo kept), and in one closed and
		// opened again (a fresh source): both must agree.
		let step = |label: &str| -> Finality {
			gap();
			a.new_command();
			let held = a.memo.lock().unwrap().certified.contains(&b);
			let fa = a.finality(&t.txid()).unwrap();
			let reopened = open(());
			let fc = reopened.finality(&t.txid()).unwrap();
			let block_now = a.tx_block(&t.txid()).unwrap();
			println!("{:<46} memo holds B: {:<5} open: {:?}  reopened: {:?}  block: {:?}", label, held, fa, fc,
				block_now.map(|(h, n)| (if h == b { "B".to_string() } else { h.to_string()[..8].to_string() }, n)));
			assert_eq!(fa, fc, "{}: the open source answers as a reopened one", label);
			fa
		};
		let f = step("0 B certified, anchor buried 3");
		assert!(f.is_final(), "{:?}", f);
		assert!(a.memo.lock().unwrap().certified.contains(&b), "the certificate is memoised");
		// A closed wallet, opened and filled before the reorganisation.
		let closed = open(()); assert!(closed.finality(&t.txid()).unwrap().is_final()); drop(closed);

		// R1: a Sequentia reorganisation that takes B (B invalidated).
		let _: Value = r.node.client().call("invalidateblock", &[json!(b.to_string())]).unwrap();
		let f = step("R1 Sequentia reorg takes B");
		assert!(matches!(f, Finality::NotInChain { .. }), "{:?}", f);
		let _: Value = r.node.client().call("reconsiderblock", &[json!(b.to_string())]).unwrap();
		let f = step("R1' B reconsidered, back in the chain");
		assert!(f.is_final(), "{:?}", f);

		// R2: a Bitcoin reorganisation above B's anchor: B stays, its anchor
		// is no longer buried at the depth asked.
		r.orphan_parent_from(b_anchor + 1).unwrap();
		let f = step("R2 Bitcoin reorg above B's anchor");
		assert!(!f.is_final(), "B's anchor is not buried {} deep now: {:?}", DEPTH, f);
		r.anchor_to_parent_tip().unwrap();
		let f = step("R2' new parent blocks bury it again");
		assert!(f.is_final(), "{:?}", f);

		// R3: a Bitcoin reorganisation that orphans B's anchor: B goes.
		let closed = open(()); assert!(closed.finality(&t.txid()).unwrap().is_final()); drop(closed);
		assert!(a.memo.lock().unwrap().certified.contains(&b));
		r.orphan_parent_from(b_anchor).unwrap();
		let f = step("R3 Bitcoin reorg orphans B's anchor");
		assert!(matches!(f, Finality::NotInChain { .. }), "{:?}", f);
		// The node restarts without its mempool: the index may still name B.
		r.node.restart(&["-persistmempool=0"]).unwrap();
		let raw: Value = r.node.client().call("getrawtransaction", &[json!(t.txid().to_string()), json!(true)]).unwrap_or(Value::Null);
		println!("after restart the node gives T's blockhash {:?} (B {})", raw["blockhash"], b);
		let f = step("R3 restarted, T out of the mempool");
		assert!(matches!(f, Finality::NotInChain { .. }), "{:?}", f);
		// T is mined again, in another block.
		if matches!(f, Finality::NotInChain { in_mempool: false }) {
			r.node.client().send_raw_transaction(&t).unwrap();
		}
		r.produce_block().unwrap();
		let f = step("R3' T mined again in another block");
		assert!(!f.is_final(), "its new block's anchor is not buried yet: {:?}", f);
		r.mine_parent(3).unwrap();
		r.anchor_to_parent_tip().unwrap();
		let f = step("R3'' buried again");
		assert!(f.is_final(), "{:?}", f);
		assert_ne!(a.tx_block(&t.txid()).unwrap().unwrap().0, b, "another block");
	}

	#[test]
	fn a_lineage_is_read_from_the_chain_only_once_its_root_is_spent() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::from_env(dir.path(), &["-acceptnonstdtxn=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let chain = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let op_true = Script::from(vec![0x51]);
		// The genesis block's free coins, at a bare `OP_TRUE`.
		let genesis = chain.genesis().unwrap();
		let block = chain.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 1_000_000)).expect("free coins");
		let asset = coin.asset.explicit().unwrap();
		let value = coin.value.explicit().unwrap();
		// The batch output: a round's, standing in for one.
		let round = spend_to(free, asset, value, op_true.clone());
		r.node.client().send_raw_transaction(&round).unwrap();
		r.produce_block().unwrap();
		let root = OutPoint::new(round.txid(), 0);
		for _ in 0..(BATCH_MOST as u64 + 6) {
			r.produce_block().unwrap();
		}
		// Blocks made outside the source: its next read looks again.
		gap();
		chain.new_command();
		let round_height = chain.tx_block(&round.txid()).unwrap().unwrap().1;
		let tip = chain.tip().unwrap().height;
		println!("the round at height {}, the tip {} blocks above it", round_height, tip - round_height);
		// A lineage output: what an unroll of the batch's tree publishes.
		let leaf = Script::from(vec![0x01, 0xab, 0x75, 0x51]);
		let lineage: BTreeSet<Script> = [leaf.clone()].into();

		// BEFORE: the root stands, so no block is read and nothing is found.
		chain.new_command();
		let (asked, _) = chain.calls();
		assert!(chain.lineage_seen(&lineage, &[root], round_height).unwrap().is_empty());
		assert!(chain.spender(&root, round_height).unwrap().is_none());
		let (after, _) = chain.calls();
		println!("BEFORE: the root unspent; lineage_seen and spender took {} requests of the node", after - asked);
		// A look at the view (three calls, the node not yet asked for a
		// batch) and one gettxout: no block.
		assert!(after - asked <= 4, "{} requests", after - asked);
		// What reading every block from the round up costs, for the record.
		chain.new_command();
		let (asked, _) = chain.calls();
		assert!(chain.scripts_seen(&lineage, round_height).unwrap().is_empty());
		let (after, _) = chain.calls();
		println!("reading the {} blocks from the round up: {} requests (batches of {})", tip - round_height + 1, after - asked, BATCH_MOST);
		assert!(after - asked <= 2 * ((tip - round_height) / BATCH_MOST as u64 + 1) + 4, "{} requests", after - asked);

		// AFTER, in the mempool: the root's spender publishes the lineage output.
		let unroll = spend_to(root, asset, value - 10_000, leaf.clone());
		r.node.client().send_raw_transaction(&unroll).unwrap();
		gap();
		chain.new_command();
		assert_eq!(chain.lineage_seen(&lineage, &[root], round_height).unwrap(), lineage, "found in the mempool");
		let (by, at) = chain.spender(&root, round_height).unwrap().expect("the root's spender, in the mempool");
		assert_eq!((by.txid(), at), (unroll.txid(), None));
		println!("AFTER (mempool): the lineage output {} is found, the root's spender {}", hex(leaf.as_bytes()), by.txid());

		// AFTER, in a block.
		r.produce_block().unwrap();
		gap();
		chain.new_command();
		let height = chain.tip().unwrap().height;
		assert_eq!(chain.lineage_seen(&lineage, &[root], round_height).unwrap(), lineage, "found in a block");
		assert_eq!(chain.spender(&root, round_height).unwrap().map(|(t, h)| (t.txid(), h)), Some((unroll.txid(), Some(height))));
		assert_eq!(chain.find_payment(&unroll.output[0], round_height).unwrap().map(|(t, h)| (t.txid(), h)), Some((unroll.txid(), height)));
		// A spender is found whatever height it is asked from below the
		// root's block: never below it.
		assert_eq!(chain.spender(&root, 0).unwrap().map(|(t, _)| t.txid()), Some(unroll.txid()));
		println!("AFTER (block {}): the lineage output is found, the root's spender {}", height, unroll.txid());
	}

	/// A scan's answers stand across blocks that pay none of its scripts and
	/// spend none of what it found: they are carried into the next view, and
	/// only the scripts a block touched are scanned for again, with what the
	/// wallet watches ([`ChainSource::scan_also`]), in one scan. After a
	/// reorganisation nothing is carried. Every answer is the one a source
	/// opened afresh gives, which scans everything.
	#[test]
	fn a_scan_is_carried_across_blocks_that_touch_none_of_its_scripts() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::from_env(dir.path(), &["-acceptnonstdtxn=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let chain = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let op_true = Script::from(vec![0x51]);
		let genesis = chain.genesis().unwrap();
		let block = chain.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 1_000_000)).expect("free coins");
		let asset = coin.asset.explicit().unwrap();
		let value = coin.value.explicit().unwrap();
		// Bare scripts anyone spends: `<b> OP_DROP OP_TRUE`.
		let (b, c, d) = (Script::from(vec![0x01, 0xbb, 0x75, 0x51]), Script::from(vec![0x01, 0xcc, 0x75, 0x51]),
			Script::from(vec![0x01, 0xdd, 0x75, 0x51]));
		let all = [op_true.clone(), b.clone(), c.clone()];
		let answer = |src: &ChainSource, s: &[Script]| -> Vec<(OutPoint, u64)> {
			let mut v: Vec<(OutPoint, u64)> = src.coins_at(s).unwrap().into_iter().map(|(op, _, h)| (op, h)).collect();
			v.sort();
			v
		};
		let fresh = |s: &[Script]| answer(&ChainSource::new(&url, Some("arca"), Some("arca"), None), s);
		// A new view: blocks made outside the source.
		let next_view = || {
			gap();
			chain.new_command();
		};
		let scans = || chain.scans();
		let check = |what: &str, scans_made: u64, carried: u64, s: &[Script]| {
			let (s0, c0) = scans();
			let got = answer(&chain, s);
			let (s1, c1) = scans();
			println!("{}: {} scans, {} answers carried, {} outputs", what, s1 - s0, c1 - c0, got.len());
			assert_eq!(got, fresh(s), "{}: the answer is the chain's", what);
			assert_eq!(s1 - s0, scans_made, "{}: scans", what);
			assert_eq!(c1 - c0, carried, "{}: answers carried", what);
			got
		};

		// The node's anchor status is `not_validated` at genesis and `ok` from
		// the first block on: a change of it carries nothing, so the views
		// below start past it.
		r.produce_block().unwrap();
		next_view();
		check("the first view", 1, 0, &all);
		check("the same view", 0, 0, &all);

		for k in 0..3 {
			r.produce_block().unwrap();
			next_view();
			check(&format!("an empty block ({})", k), 0, 3, &all);
		}
		// A block spending the free coin (found at OP_TRUE) to b: both are
		// scanned again, c is carried, in one scan. (A block's coinbase pays
		// its fees to OP_TRUE here: every block with a transaction touches it.)
		let to_b = spend_to(free, asset, value, b.clone());
		r.node.client().send_raw_transaction(&to_b).unwrap();
		r.produce_block().unwrap();
		next_view();
		let got = check("a block spending OP_TRUE's coin to b", 1, 1, &all);
		assert!(got.iter().any(|(op, _)| op.txid == to_b.txid()), "b's new output found");
		// Several blocks at once, one of them paying c from b's output.
		let to_c = spend_to(OutPoint::new(to_b.txid(), 0), asset, value - 10_000, c.clone());
		r.produce_block().unwrap();
		r.node.client().send_raw_transaction(&to_c).unwrap();
		r.produce_block().unwrap();
		r.produce_block().unwrap();
		next_view();
		check("three blocks, one paying c from b", 1, 0, &all);
		// What the wallet watches rides with the next scan; read alone after,
		// it asks the node nothing.
		chain.scan_also(vec![d.clone()]);
		r.produce_block().unwrap();
		let again_c = spend_to(OutPoint::new(to_c.txid(), 0), asset, value - 20_000, c.clone());
		r.node.client().send_raw_transaction(&again_c).unwrap();
		r.produce_block().unwrap();
		next_view();
		check("a block paying c, with d watched", 1, 1, &all);
		check("d, watched", 0, 0, std::slice::from_ref(&d));
		// A reorganisation: the tip replaced by another block at its height.
		// Nothing is carried, whatever the blocks hold.
		let tip = chain.tip().unwrap();
		let _: Value = r.node.client().call("invalidateblock", &[json!(tip.hash.to_string())]).unwrap();
		// Another block in its place: the one taken out held `again_c`, which
		// is back in the mempool; this one holds a spend of it to d as well.
		r.node.client().send_raw_transaction(&spend_to(OutPoint::new(again_c.txid(), 0), asset, value - 30_000, d.clone())).unwrap();
		r.produce_block().unwrap();
		next_view();
		assert_ne!(chain.tip().unwrap().hash, tip.hash);
		check("after a reorganisation", 1, 0, &all);
		r.produce_block().unwrap();
		next_view();
		check("an empty block after it, d watched", 0, 4, &all);
	}

	// ---- What a carried scan answer must not outlive (against a regtest node) ----
	fn regtest_node() -> Option<(tempfile::TempDir, sequentia_ext::regtest::Regtest, String)> {
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return None;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::from_env(dir.path(), &["-acceptnonstdtxn=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		Some((dir, r, url))
	}
	fn free_coin(chain: &ChainSource) -> (OutPoint, AssetId, u64) {
		let op_true = Script::from(vec![0x51]);
		let block = chain.raw_block(&chain.genesis().unwrap()).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 1_000_000)).expect("free coins");
		(free, coin.asset.explicit().unwrap(), coin.value.explicit().unwrap())
	}
	fn coins_of(src: &ChainSource, s: &[Script]) -> Vec<(OutPoint, u64)> {
		let mut v: Vec<(OutPoint, u64)> = src.coins_at(s).unwrap().into_iter().map(|(op, _, h)| (op, h)).collect();
		v.sort();
		v
	}

	/// A reorganisation to a LONGER chain whose replaced block pays the script:
	/// the carry's height guard does not apply, only the link to the scan's tip.
	#[test]
	fn a_reorg_to_a_longer_chain_carries_nothing() {
		let _serial = serial();
		let Some((_dir, r, url)) = regtest_node() else { return };
		let chain = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let (free, asset, value) = free_coin(&chain);
		let c = Script::from(vec![0x01, 0xcc, 0x75, 0x51]);
		r.produce_block().unwrap();
		gap(); chain.new_command();
		assert!(coins_of(&chain, std::slice::from_ref(&c)).is_empty());
		let t1 = chain.tip().unwrap();
		let _: Value = r.node.client().call("invalidateblock", &[json!(t1.hash.to_string())]).unwrap();
		let to_c = spend_to(free, asset, value, c.clone());
		r.node.client().send_raw_transaction(&to_c).unwrap();
		r.produce_block().unwrap();
		r.produce_block().unwrap();
		gap(); chain.new_command();
		let tip = chain.tip().unwrap();
		assert_eq!(tip.height, t1.height + 1);
		let (s0, c0) = chain.scans();
		let got = coins_of(&chain, std::slice::from_ref(&c));
		let (s1, c1) = chain.scans();
		let fresh = coins_of(&ChainSource::new(&url, Some("arca"), Some("arca"), None), std::slice::from_ref(&c));
				assert!(fresh.iter().any(|(op, _)| op.txid == to_c.txid()), "the fresh answer has the coin");
		assert_eq!(got, fresh, "a carried answer hid the coin paid in the replaced block");
	}

	/// The anchor status changes (not_validated at genesis, ok from the first
	/// block): nothing is carried across it.
	#[test]
	fn an_anchor_status_change_carries_nothing() {
		let _serial = serial();
		let Some((_dir, r, url)) = regtest_node() else { return };
		let chain = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let c = Script::from(vec![0x01, 0xcc, 0x75, 0x51]);
		gap(); chain.new_command();
		let a0: Value = r.node.client().call("getanchorstatus", &[]).unwrap();
		coins_of(&chain, std::slice::from_ref(&c));
		r.produce_block().unwrap();
		gap(); chain.new_command();
		let a1: Value = r.node.client().call("getanchorstatus", &[]).unwrap();
		let (s0, c0) = chain.scans();
		coins_of(&chain, std::slice::from_ref(&c));
		let (s1, c1) = chain.scans();
				assert_ne!(a0["anchorstatus"], a1["anchorstatus"], "the status changed");
		assert_eq!((s1 - s0, c1 - c0), (1, 0), "nothing carried across an anchor status change");
	}

	/// A node's RPC behind a proxy that answers the first `n` scans of the
	/// set of unspent outputs as a scan another client aborted: `success`
	/// false and no unspents.
	fn aborting_proxy(upstream: String, n: u64) -> String {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let upstream = upstream.trim_start_matches("http://").trim_end_matches('/').to_string();
		std::thread::spawn(move || {
			let left = AtomicU64::new(n);
			// One HTTP message off a stream: its head and its body.
			let read_message = |r: &mut BufReader<std::net::TcpStream>| -> Option<(String, Vec<u8>)> {
				let (mut head, mut length) = (String::new(), 0usize);
				loop {
					let mut line = String::new();
					if r.read_line(&mut line).ok()? == 0 {
						return None;
					}
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						length = v.trim().parse().ok()?;
					}
					if line == "\r\n" {
						break;
					}
					head.push_str(&line);
				}
				let mut body = vec![0u8; length];
				r.read_exact(&mut body).ok()?;
				Some((head, body))
			};
			let abort = |call: &Value, answer: &mut Value| {
				if call["method"] == json!("scantxoutset") && answer["result"].is_object()
					&& left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |l| l.checked_sub(1)).is_ok() {
					answer["result"]["success"] = json!(false);
					answer["result"]["unspents"] = json!([]);
				}
			};
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { continue };
				let Some((head, body)) = read_message(&mut BufReader::new(stream.try_clone().unwrap())) else { continue };
				let Ok(mut up) = std::net::TcpStream::connect(&upstream) else { continue };
				let _ = write!(up, "{}Content-Length: {}\r\nConnection: close\r\n\r\n", head, body.len());
				let _ = up.write_all(&body);
				let Some((_, reply)) = read_message(&mut BufReader::new(up)) else { continue };
				let mut out: Value = serde_json::from_slice(&reply).unwrap_or(Value::Null);
				match (serde_json::from_slice::<Value>(&body), &mut out) {
					(Ok(Value::Array(calls)), Value::Array(answers)) => calls.iter().zip(answers.iter_mut()).for_each(|(c, a)| abort(c, a)),
					(Ok(call), answer) => abort(&call, answer),
					_ => {},
				}
				let out = out.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", out.len(), out);
			}
		});
		url
	}

	/// A scan answered `success: false` (another client aborted it, arca
	/// #684) is an error, kept neither for its own view nor for the next one.
	#[test]
	fn an_aborted_scan_is_never_kept() {
		let _serial = serial();
		let Some((_dir, r, url)) = regtest_node() else { return };
		let direct = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let (free, asset, value) = free_coin(&direct);
		let c = Script::from(vec![0x01, 0xcc, 0x75, 0x51]);
		let to_c = spend_to(free, asset, value, c.clone());
		r.produce_block().unwrap();
		r.node.client().send_raw_transaction(&to_c).unwrap();
		r.produce_block().unwrap();
		let chain = ChainSource::new(&aborting_proxy(url.clone(), 1), Some("arca"), Some("arca"), None);
		gap(); chain.new_command();
		assert!(chain.coins_at(std::slice::from_ref(&c)).is_err(), "the first scan was answered as aborted");
		assert!(coins_of(&chain, std::slice::from_ref(&c)).iter().any(|(op, _)| op.txid == to_c.txid()), "asked again in the same view");
		r.produce_block().unwrap();
		gap(); chain.new_command();
		let got = coins_of(&chain, std::slice::from_ref(&c));
		let fresh = coins_of(&ChainSource::new(&url, Some("arca"), Some("arca"), None), std::slice::from_ref(&c));
		assert!(fresh.iter().any(|(op, _)| op.txid == to_c.txid()), "the fresh answer has the coin");
		assert_eq!(got, fresh, "an aborted scan's answer was carried into the next view");
	}

	/// A node holding one coin that pays `script`, at the tip `tip` names,
	/// whose scans of the set of unspent outputs answer what `scan` makes of
	/// how many came before and of the coin.
	fn scans_answered(
		script: &Script,
		tip: impl Fn() -> String + Send + Sync + 'static,
		scan: impl Fn(u64, Value) -> Value + Send + Sync + 'static,
	) -> (ChainSource, OutPoint, Arc<Mutex<(usize, HashMap<String, usize>)>>) {
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let tx = spend_to(OutPoint::new(Txid::from_str(&"01".repeat(32)).unwrap(), 0), asset, 100_000, script.clone());
		let (raw, coin) = (hex(&elements::encode::serialize(&tx)), OutPoint::new(tx.txid(), 0));
		let unspent = json!({"txid": coin.txid.to_string(), "vout": 0, "scriptPubKey": hex(script.as_bytes()), "height": 1});
		let scans = AtomicU64::new(0);
		let (url, counts) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let result = match call["method"].as_str().unwrap_or("") {
				"getblockchaininfo" => json!({"bestblockhash": tip(), "blocks": 1}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!([]),
				"getrawtransaction" => json!(raw),
				"scantxoutset" => scan(scans.fetch_add(1, Ordering::SeqCst), unspent.clone()),
				_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
			};
			json!({"id": id, "result": result, "error": null})
		});
		(ChainSource::new(&url, Some("u"), Some("p"), None).held_still(), coin, counts)
	}

	/// A scan whose `success` is anything but `true` (another client aborted
	/// it, arca #684) is an error, whatever part of the set it names, and is
	/// kept nowhere: the next call in the same view scans again and finds the
	/// coin. Before, its part of the set was the view's answer until the tip
	/// moved.
	#[test]
	fn a_scan_that_did_not_succeed_is_an_error_and_is_not_kept() {
		let script = Script::from(vec![0x51]);
		let tip = "11".repeat(32);
		for (what, success, partial) in [
			("aborted, nothing found", Some(json!(false)), false),
			("aborted, part of the set found", Some(json!(false)), true),
			("no success named", None, false),
			("no success named, a coin found", None, true),
			("success a string", Some(json!("true")), true),
			("success null", Some(Value::Null), true),
			("success a number", Some(json!(1)), true),
		] {
			let best = tip.clone();
			let tip = tip.clone();
			let (chain, coin, counts) = scans_answered(&script, move || tip.clone(), move |n, unspent| {
				if n > 0 {
					return json!({"success": true, "bestblock": best, "unspents": [unspent]});
				}
				let mut v = json!({"bestblock": best, "unspents": if partial { vec![unspent] } else { vec![] }});
				if let Some(s) = &success {
					v["success"] = s.clone();
				}
				v
			});
			let asked = |m: &str| counts.lock().unwrap().1.get(m).copied().unwrap_or(0);
			let first = chain.coins_at(std::slice::from_ref(&script));
			assert!(matches!(first, Err(Error::Node(_))), "{}: {:?}", what, first);
			assert!(!chain.is_scanned(&script), "{}: kept for the view", what);
			let drops = chain.view_drops();
			let again = chain.coins_at(std::slice::from_ref(&script)).unwrap();
			assert_eq!(again.iter().map(|(op, _, h)| (*op, *h)).collect::<Vec<_>>(), vec![(coin, 1)], "{}", what);
			assert_eq!(chain.view_drops(), drops, "{}: the same view", what);
			assert_eq!((asked("scantxoutset"), asked("getblockchaininfo")), (2, 1), "{}", what);
			// The answer that succeeded is kept.
			assert!(chain.is_scanned(&script), "{}", what);
			chain.coins_at(std::slice::from_ref(&script)).unwrap();
			assert_eq!(asked("scantxoutset"), 2, "{}", what);
		}
		// An empty answer, as from a route that drops the node's fields.
		let (chain, _, _) = scans_answered(&script, move || tip.clone(), |_, _| json!({}));
		assert!(matches!(chain.coins_at(std::slice::from_ref(&script)), Err(Error::Node(_))));
		assert!(!chain.is_scanned(&script));
	}

	/// A block that comes between the look at the view and the scan: the scan
	/// names the new block, so it is not kept for the old view but made again
	/// on a new look, and kept for the view it is of.
	#[test]
	fn a_scan_at_another_block_is_made_again_on_a_new_look() {
		let script = Script::from(vec![0x51]);
		let (old, new) = ("11".repeat(32), "22".repeat(32));
		let moved = Arc::new(std::sync::atomic::AtomicBool::new(false));
		let (at, best) = (moved.clone(), new.clone());
		let now = new.clone();
		let (chain, coin, counts) = scans_answered(&script, move || if at.load(Ordering::SeqCst) { now.clone() } else { old.clone() },
			move |_, unspent| {
				moved.store(true, Ordering::SeqCst);
				json!({"success": true, "bestblock": best, "unspents": [unspent]})
			});
		let found = chain.coins_at(std::slice::from_ref(&script)).unwrap();
		assert_eq!(found.iter().map(|(op, _, _)| *op).collect::<Vec<_>>(), vec![coin]);
		let asked = |m: &str| counts.lock().unwrap().1.get(m).copied().unwrap_or(0);
		assert_eq!((asked("scantxoutset"), asked("getblockchaininfo")), (2, 2), "one scan and one look more");
		let m = chain.memo.lock().unwrap();
		assert_eq!(m.key.as_ref().unwrap().tip, new);
		assert_eq!(m.scanned_at.get(&script), Some(&BlockHash::from_str(&new).unwrap()), "kept at the block it was read at");
	}

	/// A node whose scans never name its tip is asked in [`SCAN_LOOKS`] looks,
	/// then is an error; nothing it answered is kept, and the next call finds
	/// the coin once its scans agree with its tip.
	#[test]
	fn a_scan_that_never_names_the_tip_is_a_bounded_error() {
		let script = Script::from(vec![0x51]);
		let (chain, coin, counts) = scans_answered(&script, || "11".repeat(32), |n, unspent| {
			let best = if n < SCAN_LOOKS as u64 { "22".repeat(32) } else { "11".repeat(32) };
			json!({"success": true, "bestblock": best, "unspents": [unspent]})
		});
		let first = chain.coins_at(std::slice::from_ref(&script));
		assert!(matches!(first, Err(Error::Node(_))), "{:?}", first);
		assert!(!chain.is_scanned(&script));
		assert_eq!(counts.lock().unwrap().1["scantxoutset"], SCAN_LOOKS);
		let again = chain.coins_at(std::slice::from_ref(&script)).unwrap();
		assert_eq!(again.iter().map(|(op, _, _)| *op).collect::<Vec<_>>(), vec![coin]);
		assert_eq!(counts.lock().unwrap().1["scantxoutset"], SCAN_LOOKS + 1);
	}

	/// [`SCAN_MOST`] scripts and two more, `script` in the second of the two
	/// parts a scan of them goes in where the route takes [`SCAN_MOST`].
	fn two_parts(script: &Script) -> Vec<Script> {
		let mut scripts: Vec<Script> = (0..=SCAN_MOST as u32).map(|i| Script::from(i.to_be_bytes().to_vec())).collect();
		scripts.push(script.clone());
		assert!(scripts.iter().max() == Some(script) && scripts.len() > SCAN_MOST);
		scripts
	}

	/// The blocks the raw scans kept in the view name, and the view's tip.
	fn raw_scans(chain: &ChainSource) -> (Vec<Value>, String) {
		let m = chain.memo.lock().unwrap();
		let named = m.view.iter().filter(|(k, _)| k.starts_with("scantxoutset "))
			.map(|(_, a)| a.as_ref().unwrap()["bestblock"].clone()).collect();
		(named, m.key.as_ref().unwrap().tip.clone())
	}

	/// A scan in two parts whose second did not complete is an error as a
	/// whole: what the first found is not kept among the scanned scripts, and
	/// the next call in the same view scans the second again and finds the
	/// coin.
	#[test]
	fn a_scan_in_parts_with_one_aborted_is_an_error_and_is_not_kept() {
		let script = Script::from(vec![0x51]);
		let scripts = two_parts(&script);
		let tip = "11".repeat(32);
		let best = tip.clone();
		let (chain, coin, counts) = scans_answered(&script, move || tip.clone(), move |n, unspent| {
			json!({"success": n != 1, "bestblock": best, "unspents": if n == 0 { vec![] } else { vec![unspent] }})
		});
		chain.scan_most.store(SCAN_MOST as u64, Ordering::SeqCst);
		let first = chain.coins_at(&scripts);
		assert!(matches!(first, Err(Error::Node(_))), "{:?}", first);
		assert!(chain.memo.lock().unwrap().scanned.is_empty(), "a part was kept for the view");
		assert_eq!(raw_scans(&chain).0.len(), 1, "the raw answer of the part that completed");
		let drops = chain.view_drops();
		let again = chain.coins_at(&scripts).unwrap();
		assert_eq!(again.iter().map(|(op, _, h)| (*op, *h)).collect::<Vec<_>>(), vec![(coin, 1)]);
		assert_eq!(chain.view_drops(), drops, "the same view");
		assert!(scripts.iter().all(|s| chain.is_scanned(s)));
		assert_eq!(counts.lock().unwrap().1["scantxoutset"], 3, "only the part that was aborted is scanned again");
	}

	/// A tip that moves between the two parts of every scan: the call is an
	/// error after [`SCAN_LOOKS`] looks, whatever block the second part
	/// names, and never goes on for as long as the tip moves. No raw answer
	/// of another block than the view's tip is left in the view, so the next
	/// call, the tip at rest, scans in that view only what it lacks.
	#[test]
	fn a_scan_in_parts_under_a_moving_tip_is_a_bounded_error() {
		/// The scans after which the tip rests whatever happens, so that a
		/// call without a bound fails the test and does not hang it.
		const REST: u64 = 40;
		let script = Script::from(vec![0x51]);
		let scripts = two_parts(&script);
		// The second part names the new tip, the tip before it or no block.
		for (what, behind, left) in [("the new tip", Some(0), 1), ("the tip before", Some(1), 0), ("no block", None, 0)] {
			let source: Arc<std::sync::OnceLock<ChainSource>> = Default::default();
			let moving = Arc::new(std::sync::atomic::AtomicBool::new(true));
			let height = Arc::new(AtomicU64::new(1));
			let (held, moves, at) = (source.clone(), moving.clone(), height.clone());
			let (chain, coin, counts) = scans_answered(&script, move || format!("{:064x}", height.load(Ordering::SeqCst)), move |n, unspent| {
				let moves = moves.load(Ordering::SeqCst) && n < REST;
				let now = at.load(Ordering::SeqCst);
				let found = if n % 2 == 0 { vec![] } else { vec![unspent] };
				let mut v = json!({"success": true, "bestblock": format!("{:064x}", now), "unspents": found});
				if moves && n % 2 == 0 {
					// After the first part: a block, and a gap that makes
					// the second part's read look at the tip again.
					at.store(now + 1, Ordering::SeqCst);
					held.get().unwrap().still_gap();
				} else if moves {
					v["bestblock"] = behind.map_or(Value::Null, |b| json!(format!("{:064x}", now - b)));
				}
				v
			});
			chain.scan_most.store(SCAN_MOST as u64, Ordering::SeqCst);
			source.set(chain.clone()).unwrap();
			let scans = || counts.lock().unwrap().1["scantxoutset"];
			let first = chain.coins_at(&scripts);
			assert!(matches!(first, Err(Error::Node(_))), "{}: {:?}", what, first);
			assert_eq!(scans(), 2 * SCAN_LOOKS, "{}: two parts a look", what);
			assert!(chain.memo.lock().unwrap().scanned.is_empty(), "{}: kept for the view", what);
			let (named, tip) = raw_scans(&chain);
			assert_eq!(named, vec![json!(tip); left], "{}: the raw answers left in the view", what);
			// The tip at rest.
			moving.store(false, Ordering::SeqCst);
			let drops = chain.view_drops();
			let again = chain.coins_at(&scripts).unwrap();
			assert_eq!(again.iter().map(|(op, _, _)| *op).collect::<Vec<_>>(), vec![coin], "{}", what);
			assert_eq!(chain.view_drops(), drops, "{}: the same view", what);
			assert_eq!(scans(), 2 * SCAN_LOOKS + 2 - left, "{}: no look more", what);
		}
	}

	// ---- The searches over the block index, against the searches they replaced ----
	//
	// `find_payment`, `find_payments`, `spender` and `scripts_seen` read a
	// stretch of the chain through the source's index of the blocks it has
	// decoded, walked from the top hash of each view. The searches they
	// replaced read each block of the stretch in turn (`each_block_to`, which
	// is unchanged): they are kept here as the reference every answer is
	// compared with.

	/// The hex parse `unhex` replaced: two characters at a time.
	fn unhex_by_pairs(s: &str) -> Result<Vec<u8>, Error> {
		if s.len() % 2 != 0 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
			return Err(Error::Parse(format!("not hex: {}", s)));
		}
		Ok((0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("checked")).collect())
	}

	#[test]
	fn unhex_answers_as_a_parse_by_pairs() {
		let mut n = 0u64;
		let mut valid = 0u64;
		let mut same = |s: &str| {
			let (a, b) = (unhex(s).ok(), unhex_by_pairs(s).ok());
			assert_eq!(a, b, "{:?}", s);
			n += 1;
			if a.is_some() {
				valid += 1;
			}
		};
		same("");
		let mut chars: Vec<char> = (0u32..0x250).filter_map(char::from_u32).collect();
		chars.extend(['\u{ff10}', '\u{0663}', '\u{ff21}', '\u{1d7d8}', '\u{feff}']);
		for &a in &chars {
			same(&a.to_string());
			for &b in &chars {
				same(&format!("{}{}", a, b));
			}
		}
		let alphabet: Vec<char> = "0123456789abcdefABCDEF0123456789abcdefABCDEFgGxz -+\u{e9}\u{ff10}".chars().collect();
		let mut seed = 0x2545_F491_4F6C_DD1Du64;
		let mut next = || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
		for _ in 0..200_000 {
			let len = (next() % 41) as usize;
			let s: String = (0..len).map(|_| alphabet[(next() % alphabet.len() as u64) as usize]).collect();
			same(&s);
			let h: String = s.chars().map(|c| if c.is_ascii_hexdigit() { c } else { 'F' }).collect();
			same(&h);
		}
		let all: Vec<u8> = (0..=255u8).collect();
		assert_eq!(unhex(&hex(&all)).unwrap(), all);
		assert_eq!(unhex(&hex(&all).to_uppercase()).unwrap(), all);
		println!("unhex: {} strings, {} of them hex, answered as the old parse answered", n, valid);
	}

	fn test_script(k: u8) -> Script {
		Script::from(vec![0x01, k, 0x75, 0x51])
	}

	fn explicit_out(asset: AssetId, value: u64, script: Script) -> TxOut {
		use elements::confidential;
		TxOut { asset: confidential::Asset::Explicit(asset), value: confidential::Value::Explicit(value), nonce: confidential::Nonce::Null,
			script_pubkey: script, witness: Default::default() }
	}

	fn spending_tx(inputs: &[(OutPoint, u32)], output: Vec<TxOut>) -> Transaction {
		Transaction { version: 2, lock_time: elements::LockTime::ZERO, output,
			input: inputs.iter().map(|(o, s)| elements::TxIn { previous_output: *o, sequence: elements::Sequence(*s), ..Default::default() }).collect() }
	}

	/// The block-by-block searches: each block of the stretch read in turn
	/// through `each_block_to`.
	fn find_block_by_block(c: &ChainSource, output: &TxOut, from_height: u64) -> Option<(Txid, u64)> {
		let tip = c.tip().unwrap().height;
		let mut found = None;
		c.each_block_to(from_height, tip, |h, block| {
			found = block.txdata.into_iter().find(|tx| tx.output.iter().any(|o| o == output)).map(|tx| (tx.txid(), h));
			Ok(found.is_some())
		}).unwrap();
		found
	}

	fn spender_block_by_block(c: &ChainSource, outpoint: &OutPoint, from_height: u64) -> Option<(Txid, Option<u64>)> {
		if c.unspent(outpoint).unwrap() {
			return None;
		}
		let spends = |tx: &Transaction| tx.input.iter().any(|i| i.previous_output == *outpoint);
		if let Some(tx) = c.mempool_txs().unwrap().into_iter().find(|tx| spends(tx)) {
			return Some((tx.txid(), None));
		}
		let from = match c.tx_block(&outpoint.txid).unwrap() {
			Some((_, h)) => from_height.max(h),
			None => from_height,
		};
		let tip = c.tip().unwrap().height;
		let mut found = None;
		c.each_block_to(from, tip, |h, block| {
			found = block.txdata.into_iter().find(|tx| spends(tx)).map(|tx| (tx.txid(), Some(h)));
			Ok(found.is_some())
		}).unwrap();
		found
	}

	fn seen_block_by_block(c: &ChainSource, scripts: &BTreeSet<Script>, from_height: u64) -> BTreeSet<Script> {
		let mut seen = BTreeSet::new();
		if scripts.is_empty() {
			return seen;
		}
		let tip = c.tip().unwrap().height;
		c.each_block_to(from_height, tip, |_, block| {
			for tx in &block.txdata {
				for o in &tx.output {
					if scripts.contains(&o.script_pubkey) {
						seen.insert(o.script_pubkey.clone());
					}
				}
			}
			Ok(false)
		}).unwrap();
		for tx in c.mempool_txs().unwrap() {
			for o in &tx.output {
				if scripts.contains(&o.script_pubkey) {
					seen.insert(o.script_pubkey.clone());
				}
			}
		}
		seen
	}

	/// Every search of `c`, new against old, for each output, outpoint and
	/// script from each height; and `find_payments` of every output from
	/// every height at once. The number of answers compared.
	fn compare_with_block_by_block(c: &ChainSource, label: &str, outs: &[(&str, TxOut)], points: &[(&str, OutPoint)], scripts: &BTreeSet<Script>,
		froms: &[u64]) -> usize
	{
		let mut n = 0;
		for (name, o) in outs {
			for &f in froms {
				let new = c.find_payment(o, f).unwrap().map(|(t, h)| (t.txid(), h));
				assert_eq!(new, find_block_by_block(c, o, f), "{}: find_payment {} from {}", label, name, f);
				n += 1;
			}
		}
		let wanted: Vec<(TxOut, u64)> = outs.iter().flat_map(|(_, o)| froms.iter().map(move |f| (o.clone(), *f))).collect();
		let all = c.find_payments(&wanted).unwrap();
		for ((o, f), got) in wanted.iter().zip(all) {
			assert_eq!(got.map(|(t, h)| (t.txid(), h)), find_block_by_block(c, o, *f), "{}: find_payments of {:?} from {}", label, o.script_pubkey, f);
			n += 1;
		}
		for (name, p) in points {
			for &f in froms {
				let new = c.spender(p, f).unwrap().map(|(t, h)| (t.txid(), h));
				assert_eq!(new, spender_block_by_block(c, p, f), "{}: spender of {} from {}", label, name, f);
				n += 1;
			}
		}
		for &f in froms {
			assert_eq!(c.scripts_seen(scripts, f).unwrap(), seen_block_by_block(c, scripts, f), "{}: scripts_seen from {}", label, f);
			n += 1;
		}
		n
	}

	#[test]
	fn every_search_answers_as_the_block_by_block_search_through_reorganisations() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::from_env(dir.path(), &["-acceptnonstdtxn=1", "-par=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let open = || ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let chain = open();
		let node = r.node.client();
		let op_true = Script::from(vec![0x51]);
		let genesis = chain.genesis().unwrap();
		let block = chain.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 100_000_000)).expect("free coins");
		let (asset, value) = (coin.asset.explicit().unwrap(), coin.value.explicit().unwrap());
		let send = |tx: &Transaction| { node.send_raw_transaction(tx).unwrap(); };
		let mine = |n: u64| for _ in 0..n { r.produce_block().unwrap(); };
		const V: u64 = 1_000_000;
		let fee = 10_000;
		let pay = |from: OutPoint, out: TxOut, seq: u32, fee: u64| spending_tx(&[(from, seq)], vec![out, TxOut::new_fee(fee, asset)]);

		let mut fan_out: Vec<TxOut> = (0..10u8).map(|i| explicit_out(asset, V, test_script(0x20 + i))).collect();
		fan_out.push(explicit_out(asset, value - 10 * V - fee, op_true.clone()));
		fan_out.push(TxOut::new_fee(fee, asset));
		let fan = spending_tx(&[(free, u32::MAX)], fan_out);
		send(&fan);
		mine(1);
		let u = |i: u32| OutPoint::new(fan.txid(), i);
		// D is paid twice, by tA and, a batch of blocks later, by tB.
		let d = explicit_out(asset, V - fee, test_script(0xd0));
		mine(3);
		let ta = pay(u(0), d.clone(), u32::MAX, fee);
		send(&ta);
		mine(1);
		mine(BATCH_MOST as u64 + 5);
		let tb = pay(u(1), d.clone(), u32::MAX, fee);
		send(&tb);
		mine(1);
		// E is paid twice in one block.
		let e = explicit_out(asset, V - fee, test_script(0xe0));
		let (tc, td) = (pay(u(2), e.clone(), u32::MAX, fee), pay(u(3), e.clone(), u32::MAX, fee));
		send(&tc);
		send(&td);
		mine(1);
		let ts = pay(OutPoint::new(ta.txid(), 0), explicit_out(asset, V - 2 * fee, test_script(0xe1)), u32::MAX, fee);
		send(&ts);
		mine(2);
		// D's script, another value.
		let tv = pay(u(6), explicit_out(asset, V - 2 * fee, test_script(0xd0)), u32::MAX, 2 * fee);
		send(&tv);
		mine(1);
		// What an anchor reorganisation takes: blocks anchored to a parent
		// block that is then orphaned.
		r.mine_parent(1).unwrap();
		r.anchor_to_parent_tip().unwrap();
		let parent_h = r.parent.client().block_count().unwrap();
		mine(2);
		let tr = pay(u(4), explicit_out(asset, V - fee, test_script(0xf0)), 0xffff_fffd, fee);
		let tk = pay(u(5), explicit_out(asset, V - fee, test_script(0xf1)), u32::MAX, fee);
		send(&tr);
		send(&tk);
		mine(1);
		let tr2 = pay(OutPoint::new(tr.txid(), 0), explicit_out(asset, V - 2 * fee, test_script(0xf2)), u32::MAX, fee);
		send(&tr2);
		mine(1);
		mine(BATCH_MOST as u64 + 10);
		gap();
		chain.new_command();
		let tip0 = chain.tip().unwrap().height;
		let at = |c: &ChainSource, t: &Transaction| c.tx_block(&t.txid()).unwrap().map(|(_, h)| h);
		let (h_fan, h_a, h_b, h_c, h_s, h_v, h_r, h_r2) = (at(&chain, &fan).unwrap(), at(&chain, &ta).unwrap(), at(&chain, &tb).unwrap(),
			at(&chain, &tc).unwrap(), at(&chain, &ts).unwrap(), at(&chain, &tv).unwrap(), at(&chain, &tr).unwrap(), at(&chain, &tr2).unwrap());
		assert_eq!(at(&chain, &tc), at(&chain, &td), "tC and tD in one block");
		println!("heights: fan {} tA {} tB {} tC/tD {} tS {} tV {} tR/tK {} tR2 {} tip {}", h_fan, h_a, h_b, h_c, h_s, h_v, h_r, h_r2, tip0);
		let outs = vec![("D", d.clone()), ("E", e.clone()), ("S", ts.output[0].clone()), ("V", tv.output[0].clone()), ("R", tr.output[0].clone()),
			("K", tk.output[0].clone()), ("R2", tr2.output[0].clone()), ("absent", explicit_out(asset, 1, test_script(0xaa)))];
		let points = vec![("u0", u(0)), ("tA:0", OutPoint::new(ta.txid(), 0)), ("tS:0", OutPoint::new(ts.txid(), 0)), ("u4", u(4)),
			("u5", u(5)), ("tR:0", OutPoint::new(tr.txid(), 0)), ("u7 unspent", u(7))];
		let scripts: BTreeSet<Script> = [0xd0u8, 0xe0, 0xe1, 0xf0, 0xf1, 0xf2, 0xf3, 0xaa].into_iter().map(test_script).collect();
		let froms = |tip: u64| -> Vec<u64> {
			let mut v = vec![0, 1, h_fan, h_a - 1, h_a, h_a + 1, h_b - 1, h_b, h_b + 1, h_c, h_c + 1, h_s, h_v, h_r - 1, h_r, h_r + 1, h_r2,
				tip0 - 1, tip0, tip0 + 1, tip - 1, tip, tip + 1, tip + 100];
			v.sort();
			v.dedup();
			v
		};

		// Stage 0: the long-lived source fills its index; a fresh source too.
		let n = compare_with_block_by_block(&chain, "stage 0", &outs, &points, &scripts, &froms(tip0));
		let n2 = compare_with_block_by_block(&open(), "stage 0, fresh", &outs, &points, &scripts, &froms(tip0));
		println!("stage 0 (tip {}): {} + {} answers agree", tip0, n, n2);
		assert_eq!(chain.find_payment(&d, 0).unwrap().map(|(t, h)| (t.txid(), h)), Some((ta.txid(), h_a)));
		assert_eq!(chain.find_payment(&d, h_a + 1).unwrap().map(|(t, h)| (t.txid(), h)), Some((tb.txid(), h_b)));
		assert_eq!(chain.find_payment(&d, h_b + 1).unwrap(), None);

		let mut stage_s: Option<String> = None;
		// Stage S: the tip moves down after the look and before the search
		// reads the top of its range, within one view.
		{
			// A new tip first, so the view this stage reads in holds no
			// answer of an earlier one.
			mine(1);
			gap();
			chain.new_command();
			let started = std::time::Instant::now();
			let t = chain.tip().unwrap().height;
			let cut = node.block_hash(t - 3).unwrap();
			let _: Value = node.call("invalidateblock", &[json!(cut.to_string())]).unwrap();
			let new_sp = chain.spender(&u(0), 0).unwrap().map(|(t, h)| (t.txid(), h));
			let new_seen = chain.scripts_seen(&scripts, 0).unwrap();
			let new_find = chain.find_payment(&d, 0).unwrap().map(|(t, h)| (t.txid(), h));
			let old_sp = spender_block_by_block(&chain, &u(0), 0);
			let old_seen = seen_block_by_block(&chain, &scripts, 0);
			let old_find = find_block_by_block(&chain, &d, 0);
			let took = started.elapsed();
			let _: Value = node.call("reconsiderblock", &[json!(cut.to_string())]).unwrap();
			println!("stage S (view tip {}, node tip {} after the cut, {} ms within the view): spender of u0 new {:?} old {:?}; \
				scripts_seen new {} old {}; find_payment D new {:?} old {:?}", t, t - 4, took.as_millis(), new_sp, old_sp, new_seen.len(),
				old_seen.len(), new_find, old_find);
			if took < VIEW_FOR {
				assert_eq!(old_sp, Some((ta.txid(), Some(h_a))), "the old search finds the spend below the cut");
				if new_sp != old_sp || new_find != old_find || new_seen != old_seen {
					stage_s = Some(format!("spender {:?} vs old {:?}; find_payment {:?} vs old {:?}; scripts_seen {} vs old {}", new_sp, old_sp,
						new_find, old_find, new_seen.len(), old_seen.len()));
				}
			}
		}

		// Stage 1: an anchor reorganisation takes every block anchored to the
		// orphaned parent block, below the index's top.
		r.orphan_parent_from(parent_h).unwrap();
		gap();
		chain.new_command();
		let tip1 = chain.tip().unwrap().height;
		println!("stage 1: the parent orphaned from {}; tip {} -> {}; tR in the chain {:?}, in the mempool {}", parent_h, tip0, tip1,
			at(&chain, &tr), chain.mempool().unwrap().contains(&tr.txid()));
		assert!(tip1 < h_r, "the blocks holding tR are gone");
		let n = compare_with_block_by_block(&chain, "stage 1", &outs, &points, &scripts, &froms(tip1));
		println!("stage 1 (tip {}): {} answers agree", tip1, n);
		assert_eq!(chain.find_payment(&tr.output[0], 0).unwrap().map(|(t, _)| t.txid()), None, "tR is in no block of the active chain");

		// Stage 2: tR replaced by tR' paying another script; a shorter branch.
		let trx = pay(u(4), explicit_out(asset, V - 3 * fee, test_script(0xf3)), 0xffff_fffd, 3 * fee);
		send(&trx);
		mine(5);
		gap();
		chain.new_command();
		let tip2 = chain.tip().unwrap().height;
		assert!(tip2 < tip0, "a branch shorter than the one taken");
		let n = compare_with_block_by_block(&chain, "stage 2", &outs, &points, &scripts, &froms(tip2));
		let h_rx = at(&chain, &trx).unwrap();
		println!("stage 2 (tip {}): tR' at {}, tK at {:?}; {} answers agree", tip2, h_rx, at(&chain, &tk), n);
		assert_eq!(chain.spender(&u(4), 0).unwrap().map(|(t, h)| (t.txid(), h)), Some((trx.txid(), Some(h_rx))));
		assert_eq!(chain.find_payment(&tr.output[0], 0).unwrap(), None);
		assert!(!chain.scripts_seen(&[test_script(0xf0)].into(), 0).unwrap().contains(&test_script(0xf0)), "tR's script is gone");

		// Stage 3: the new branch grows past the old tip.
		mine(tip0 - tip2 + 20);
		gap();
		chain.new_command();
		let tip3 = chain.tip().unwrap().height;
		let n = compare_with_block_by_block(&chain, "stage 3", &outs, &points, &scripts, &froms(tip3));
		let n2 = compare_with_block_by_block(&open(), "stage 3, fresh", &outs, &points, &scripts, &froms(tip3));
		println!("stage 3 (tip {}): {} + {} answers agree", tip3, n, n2);

		// Stage 4: a plain reorganisation of the top: invalidate and replace
		// the last 30 blocks with 31 others.
		let cut = node.block_hash(tip3 - 29).unwrap();
		let _: Value = node.call("invalidateblock", &[json!(cut.to_string())]).unwrap();
		let tz = pay(u(8), explicit_out(asset, V - fee, test_script(0xaa)), u32::MAX, fee);
		send(&tz);
		mine(31);
		gap();
		chain.new_command();
		let tip4 = chain.tip().unwrap().height;
		let n = compare_with_block_by_block(&chain, "stage 4", &outs, &points, &scripts, &froms(tip4));
		println!("stage 4 (tip {}): {} answers agree", tip4, n);

		assert!(stage_s.is_none(), "STAGE S: the tip moved down within one view: {}", stage_s.unwrap_or_default());
	}

	/// The index a wallet keeps in its store serves a new source, as a new
	/// session of the wallet (a page reloaded) starts one (#838): the new
	/// source reads only the blocks above what was kept, and answers every
	/// search as the block-by-block search does, through a reorganisation
	/// that takes kept blocks out of the active chain. A block the node
	/// serves for another hash is refused, never kept (#836).
	#[test]
	fn a_kept_index_serves_a_new_source_and_follows_every_reorganisation() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::from_env(dir.path(), &["-acceptnonstdtxn=1", "-par=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let open = || ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let node = r.node.client();
		let op_true = Script::from(vec![0x51]);
		let first = open();
		let genesis = first.genesis().unwrap();
		let block = first.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 100_000_000)).expect("free coins");
		let (asset, value) = (coin.asset.explicit().unwrap(), coin.value.explicit().unwrap());
		let mine = |n: u64| for _ in 0..n { r.produce_block().unwrap(); };
		const V: u64 = 1_000_000;
		let fee = 10_000;
		let fan = spending_tx(&[(free, u32::MAX)], vec![explicit_out(asset, V, test_script(0x31)), explicit_out(asset, V, test_script(0x32)),
			explicit_out(asset, value - 2 * V - fee, op_true.clone()), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&fan).unwrap();
		mine(5);
		let pay = spending_tx(&[(OutPoint::new(fan.txid(), 0), u32::MAX)], vec![explicit_out(asset, V - fee, test_script(0x33)), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&pay).unwrap();
		mine(150);
		gap();
		first.new_command();
		let paid = explicit_out(asset, V - fee, test_script(0x33));
		let scripts: BTreeSet<Script> = [0x31u8, 0x32, 0x33, 0x34].into_iter().map(test_script).collect();
		let outs = vec![("paid", paid.clone()), ("absent", explicit_out(asset, 1, test_script(0x3f)))];
		let points = vec![("fan:0", OutPoint::new(fan.txid(), 0)), ("fan:1", OutPoint::new(fan.txid(), 1))];
		assert!(first.spender(&OutPoint::new(fan.txid(), 0), 0).unwrap().is_some());
		assert!(first.find_payment(&paid, 0).unwrap().is_some());
		let tip = first.tip().unwrap().height;
		let early_seen = first.memo.lock().unwrap().seen.len();
		assert!(early_seen <= BATCH_MOST + 1, "early spender and find_payment stop in the first window: saw {} of {}", early_seen, tip + 1);
		// Searching an absent output walks the remaining windows to tip so the
		// kept index covers the full chain before persisting to the store.
		assert!(first.find_payment(&outs[1].1, 0).unwrap().is_none());
		let (rows, below) = first.seen_to_keep();
		println!("kept: {} blocks of a chain of {} (first window saw {})", rows.len(), tip + 1, early_seen);
		assert_eq!(rows.len() as u64, tip + 1, "every block the searches read, once");
		assert!(below.is_none());
		assert!(first.seen_to_keep().0.is_empty(), "each block is handed over once");

		// The store keeps them as they are.
		let store = super::super::store::Store::open(&dir.path().join("kept.sqlite")).unwrap();
		store.keep_chain_seen(&rows, None).unwrap();
		let mut back = store.chain_seen().unwrap();
		back.sort_by_key(|r| r.height);
		let mut sorted = rows.clone();
		sorted.sort_by_key(|r| r.height);
		assert_eq!(back, sorted);

		// A new source over what was kept, five blocks later: it reads the
		// five, and the blocks a search finds something in, no more.
		mine(5);
		let second = open();
		second.see_kept(&store.chain_seen().unwrap());
		gap();
		second.new_command();
		let (n, decoded) = compare_with_block_by_block_new_only(&second, &outs, &points, &scripts);
		println!("a new source over the kept index: {} answers agree; blocks decoded by its searches {} (5 new)", n, decoded);
		let fresh = open();
		let (_, fresh_decoded) = compare_with_block_by_block_new_only(&fresh, &outs, &points, &scripts);
		println!("a fresh source without it: blocks decoded {}", fresh_decoded);
		// The five, and the blocks a search finds something in: a payment, a
		// spend, the funding block verified once by `tx_block` before the
		// spend search, and the two blocks paying the scripts.
		assert!(decoded <= 5 + 5, "{} blocks decoded over a kept index, 5 new", decoded);
		assert!(fresh_decoded > tip, "a fresh source reads the whole chain: {}", fresh_decoded);
		store.keep_chain_seen(&second.seen_to_keep().0, None).unwrap();

		// A reorganisation of the top: thirty blocks, the kept ones among
		// them, replaced by thirty-one others, one of which pays 0x34.
		let tip = second.tip().unwrap().height;
		let cut = node.block_hash(tip - 29).unwrap();
		let _: Value = node.call("invalidateblock", &[json!(cut.to_string())]).unwrap();
		let later = spending_tx(&[(OutPoint::new(fan.txid(), 1), u32::MAX)], vec![explicit_out(asset, V - fee, test_script(0x34)), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&later).unwrap();
		mine(31);
		let third = open();
		third.see_kept(&store.chain_seen().unwrap());
		gap();
		third.new_command();
		let outs2 = vec![("paid", paid.clone()), ("later", later.output[0].clone())];
		let (n, decoded) = compare_with_block_by_block_new_only(&third, &outs2, &points, &scripts);
		println!("after a reorganisation of 30 blocks by 31: {} answers agree; blocks decoded {}", n, decoded);
		// The 31 new blocks, and each block a search finds what it looks for
		// in, read again for its transactions: two payments, two spends, the
		// funding block verified once by `tx_block`, and the three blocks
		// paying the scripts.
		assert!(decoded <= 31 + 8, "{} decoded: the 31 new blocks and the ones found in", decoded);
		assert_eq!(third.find_payment(&later.output[0], 0).unwrap().map(|(t, _)| t.txid()), Some(later.txid()));

		// #836: the bytes of another block served for a hash are refused,
		// and nothing of them is kept.
		let liar = open();
		let h = node.block_hash(10).unwrap();
		let other = node.block_hash(11).unwrap();
		let wrong: String = node.call("getblock", &[json!(other.to_string()), json!(0)]).unwrap();
		let key = ChainSource::read_key("getblock", &[json!(h.to_string()), json!(0)]);
		liar.memo.lock().unwrap().named.insert(key.clone(), json!(wrong));
		let e = liar.raw_block(&h).unwrap_err().to_string();
		println!("a block served for another hash: {}", e);
		assert!(e.contains(&format!("served block {} for block {}", other, h)), "{}", e);
		assert!(!liar.memo.lock().unwrap().named.contains_key(&key), "its bytes are not kept");
		liar.memo.lock().unwrap().named.insert(key, json!(wrong));
		assert!(liar.seen_range(5, 20).is_err(), "a search over it stops");
		assert!(!liar.memo.lock().unwrap().seen.contains_key(&h), "and nothing of it is kept");
	}

	/// Every search of `c` against the block-by-block search, from height 0;
	/// with the blocks `c`'s own searches decoded, before the block-by-block
	/// ones read anything.
	fn compare_with_block_by_block_new_only(c: &ChainSource, outs: &[(&str, TxOut)], points: &[(&str, OutPoint)], scripts: &BTreeSet<Script>) -> (usize, u64) {
		let d0 = c.blocks_decoded();
		for (_, o) in outs {
			c.find_payment(o, 0).unwrap();
		}
		for (_, p) in points {
			c.spender(p, 0).unwrap();
		}
		c.scripts_seen(scripts, 0).unwrap();
		let decoded = c.blocks_decoded() - d0;
		let mut n = 0;
		for (name, o) in outs {
			assert_eq!(c.find_payment(o, 0).unwrap().map(|(t, h)| (t.txid(), h)), find_block_by_block(c, o, 0), "find_payment {}", name);
			n += 1;
		}
		for (name, p) in points {
			assert_eq!(c.spender(p, 0).unwrap().map(|(t, h)| (t.txid(), h)), spender_block_by_block(c, p, 0), "spender of {}", name);
			n += 1;
		}
		assert_eq!(c.scripts_seen(scripts, 0).unwrap(), seen_block_by_block(c, scripts, 0), "scripts_seen");
		(n + 1, decoded)
	}

	/// The index is bounded (#835): past [`SEEN_MOST`] blocks, those of the
	/// lowest heights are dropped first, to nine tenths of the bound, here
	/// and, by the height returned, from the store.
	#[test]
	fn the_kept_index_drops_its_lowest_blocks_past_its_bound() {
		use elements::hashes::Hash;
		let chain = ChainSource::new("http://127.0.0.1:1/", None, None, None);
		{
			let mut m = chain.memo.lock().unwrap();
			for h in 0..(SEEN_MOST as u64 + 10) {
				let mut b = [0u8; 32];
				b[..8].copy_from_slice(&h.to_le_bytes());
				let hash = BlockHash::from_byte_array(b);
				let mut pb = [0u8; 32];
				pb[..8].copy_from_slice(&h.wrapping_sub(1).to_le_bytes());
				let prev = BlockHash::from_byte_array(pb);
				m.seen.insert(hash, Arc::new(BlockSeen { prev, height: h, pays: vec![h].into(), spends: vec![].into() }));
				m.unkept.push(hash);
			}
		}
		let (rows, below) = chain.seen_to_keep();
		let m = chain.memo.lock().unwrap();
		println!("{} blocks kept of {}, below {:?}; {} rows handed to the store", m.seen.len(), SEEN_MOST + 10, below, rows.len());
		assert_eq!(m.seen.len(), SEEN_MOST * 9 / 10);
		let cut = below.expect("a height to drop below");
		assert!(m.seen.values().all(|b| b.height >= cut), "the lowest dropped first");
		assert_eq!(cut, (SEEN_MOST as u64 + 10) - (SEEN_MOST * 9 / 10) as u64);
		assert_eq!(rows.len(), SEEN_MOST * 9 / 10, "only what is kept goes to the store");
		assert_eq!(rows.iter().map(|r| r.seen().unwrap()).filter(|b| b.may_pay(b.height)).count(), rows.len(), "each row reads back");
	}


	/// A search resumed above the block an earlier one reached
	/// ([`ChainSource::find_payment_after`]) reads only the blocks above it
	/// while the chain still hangs from that block, and never misses a
	/// payment a reorganisation put at or below it: it then reads from the
	/// start again. The case a forfeit followed across sessions meets.
	#[test]
	fn a_resumed_search_reads_only_new_blocks_and_misses_no_payment_after_a_reorganisation() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::from_env(dir.path(), &["-acceptnonstdtxn=1", "-par=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let open = || ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let node = r.node.client();
		let op_true = Script::from(vec![0x51]);
		let c = open();
		let genesis = c.genesis().unwrap();
		let block = c.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 100_000_000)).expect("free coins");
		let (asset, value) = (coin.asset.explicit().unwrap(), coin.value.explicit().unwrap());
		let mine = |n: u64| for _ in 0..n { r.produce_block().unwrap(); };
		const V: u64 = 1_000_000;
		let fee = 10_000;
		let fan = spending_tx(&[(free, u32::MAX)], vec![explicit_out(asset, V, test_script(0x41)), explicit_out(asset, V, test_script(0x42)),
			explicit_out(asset, value - 2 * V - fee, op_true.clone()), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&fan).unwrap();
		mine(100);
		let wanted = explicit_out(asset, V - fee, test_script(0x4f));
		let fresh = || { gap(); let s = open(); s.new_command(); s };

		// The first search finds nothing and reaches the tip.
		let s1 = fresh();
		let (none, top) = s1.find_payment_after(&wanted, 1, None).unwrap();
		assert!(none.is_none());
		let (h, hash) = top.expect("a stretch was read");
		assert_eq!((h, hash), (s1.tip().unwrap().height, s1.tip().unwrap().hash));

		// Five blocks later, a new source resumed above it reads the five.
		mine(5);
		let s2 = fresh();
		let d0 = s2.blocks_decoded();
		let (none, top2) = s2.find_payment_after(&wanted, 1, Some((h, hash))).unwrap();
		println!("resumed above {}: {} blocks decoded, top {:?}", h, s2.blocks_decoded() - d0, top2.map(|t| t.0));
		assert!(none.is_none());
		assert_eq!(s2.blocks_decoded() - d0, 5, "only the blocks above the one reached");
		let (h2, hash2) = top2.unwrap();
		assert_eq!(h2, h + 5);

		// No block since: nothing read, the same top.
		let s3 = fresh();
		let d0 = s3.blocks_decoded();
		assert_eq!(s3.find_payment_after(&wanted, 1, Some((h2, hash2))).unwrap(), (None, Some((h2, hash2))));
		assert_eq!(s3.blocks_decoded() - d0, 0);

		// A reorganisation below the block reached: the last 20 blocks
		// replaced by 25, the first of them, 19 below the old top, paying the
		// output. The resumed search does not hang from the block it reached
		// any more, reads from the start, and finds the payment.
		let cut = node.block_hash(h2 - 19).unwrap();
		let _: Value = node.call("invalidateblock", &[json!(cut.to_string())]).unwrap();
		let pay = spending_tx(&[(OutPoint::new(fan.txid(), 0), u32::MAX)], vec![wanted.clone(), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&pay).unwrap();
		mine(25);
		let s4 = fresh();
		let (got, _) = s4.find_payment_after(&wanted, 1, Some((h2, hash2))).unwrap();
		let at = s4.tx_block(&pay.txid()).unwrap().map(|(_, x)| x).unwrap();
		println!("after the reorganisation: the payment at {} (the block reached was {}): found {:?}", at, h2, got.as_ref().map(|(_, x)| *x));
		assert!(at <= h2, "the payment sits at or below the height reached");
		assert_eq!(got.map(|(t, x)| (t.txid(), x)), Some((pay.txid(), at)), "a resumed search misses no payment a reorganisation put below it");
		assert_eq!(s4.find_payment(&wanted, 1).unwrap().map(|(t, x)| (t.txid(), x)), Some((pay.txid(), at)));
	}


	// ---- From review RV50 of arca #854. ----

	/// `watch_forfeit`'s resumed search (bark/src/arca/round.rs), the very
	/// helper it calls ([`ChainSource::find_forfeit_payment`]), over the
	/// store's `forfeit.searched`: the search resumes above the block the
	/// last empty search reached only when the stretch it reads hangs from
	/// that block, and keeps the top of the stretch it read. `between` runs
	/// before the search: the node moving while a command runs.
	fn rv50_watch_forfeit_resume(c: &ChainSource, store: &super::super::store::Store, f: &super::super::store::ForfeitRow, out: &TxOut,
		between: impl FnOnce()) -> Option<(Txid, u64)> {
		c.find_forfeit_payment(store, f, out, between).unwrap().map(|(t, h)| (t.txid(), h))
	}

	fn rv50_forfeit_row(from_height: u64) -> super::super::store::ForfeitRow {
		super::super::store::ForfeitRow { leaf_id: "rv50-leaf".into(), participation: "rv50-p".into(), round: "rv50-round".into(),
			connector_vout: 0, unlock_hash: "00".repeat(32), refund_units: 0, margin: 0, from_height, state: "signed".into(), note: String::new() }
	}

	/// A session of the wallet: a new source over what the store kept, as
	/// `Wallet::open` makes one.
	fn rv50_session(url: &str, store: &super::super::store::Store) -> ChainSource {
		let c = ChainSource::new(url, Some("arca"), Some("arca"), None);
		c.see_kept(&store.chain_seen().unwrap());
		gap();
		c.new_command();
		c
	}

	fn rv50_keep(c: &ChainSource, store: &super::super::store::Store) {
		let (rows, below) = c.seen_to_keep();
		store.keep_chain_seen(&rows, below).unwrap();
	}

	/// Brief RV50, item 1: a resumed search answers as the search from the
	/// forfeit's own height. Here the node moves to another branch while the
	/// command runs (after the wallet read the tip, before its search walked
	/// the chain), and later moves back, as a Bitcoin reorganisation that is
	/// itself undone moves a Sequentia node. The search walked branch B and
	/// found nothing; the wallet keeps branch A's tip, which it never walked,
	/// as searched. Once A is the active chain again, every later search
	/// starts above A's old tip, and the forfeit's payment in A is never seen.
	#[test]
	fn rv50_a_resumed_forfeit_search_never_skips_a_branch_it_did_not_walk() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::from_env(dir.path(), &["-acceptnonstdtxn=1", "-par=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let node = r.node.client();
		let op_true = Script::from(vec![0x51]);
		let first = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let genesis = first.genesis().unwrap();
		let block = first.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 100_000_000)).expect("free coins");
		let (asset, value) = (coin.asset.explicit().unwrap(), coin.value.explicit().unwrap());
		let mine = |n: u64| for _ in 0..n { r.produce_block().unwrap(); };
		let empty = |n: u64| -> Vec<BlockHash> { (0..n).map(|_| node.generate_block("raw(51)", &[]).unwrap()).collect() };
		const V: u64 = 1_000_000;
		let fee = 10_000;
		let fan = spending_tx(&[(free, u32::MAX)], vec![explicit_out(asset, V, test_script(0x41)),
			explicit_out(asset, value - V - fee, op_true.clone()), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&fan).unwrap();
		mine(3);
		let from_height = first.tip().unwrap().height;
		// The forfeit's output: what the claim's transaction pays.
		let out = explicit_out(asset, V - fee, test_script(0x42));
		let pay = spending_tx(&[(OutPoint::new(fan.txid(), 0), u32::MAX)], vec![out.clone(), TxOut::new_fee(fee, asset)]);

		let store = super::super::store::Store::open(&dir.path().join("w.sqlite")).unwrap();
		let f = rv50_forfeit_row(from_height);
		store.put_forfeit(&f).unwrap();

		// Session 1: nothing pays the output yet.
		mine(4);
		let s1 = rv50_session(&url, &store);
		assert_eq!(rv50_watch_forfeit_resume(&s1, &store, &f, &out, || {}), None);
		rv50_keep(&s1, &store);
		println!("session 1: searched {:?}", store.forfeit_searched(&f.leaf_id, &f.round).unwrap());

		// Branch A: the payment, then three more blocks.
		let fork = s1.tip().unwrap().height;
		node.send_raw_transaction(&pay).unwrap();
		mine(1);
		let a_first = node.block_hash(fork + 1).unwrap();
		mine(3);
		let a_tip = node.block_hash(fork + 4).unwrap();

		// Session 2: the wallet reads A's tip; while it runs, the node moves
		// to branch B (longer, the payment back in the mempool, not mined).
		let s2 = rv50_session(&url, &store);
		let mut b_first = None;
		let found = rv50_watch_forfeit_resume(&s2, &store, &f, &out, || {
			let _: Value = node.call("invalidateblock", &[json!(a_first.to_string())]).unwrap();
			let b = empty(6);
			b_first = Some(b[0]);
			// The view is looked at again, as it is a second later.
			gap();
		});
		rv50_keep(&s2, &store);
		let kept = store.forfeit_searched(&f.leaf_id, &f.round).unwrap();
		println!("session 2: found {:?}; the node's tip is now {} at {}; searched kept {:?}; A's tip was {} at {}",
			found, node.best_block_hash().unwrap(), node.block_count().unwrap(), kept, a_tip, fork + 4);

		// Branch A comes back: B leaves, A is the active chain again.
		let _: Value = node.call("invalidateblock", &[json!(b_first.unwrap().to_string())]).unwrap();
		let _: Value = node.call("reconsiderblock", &[json!(a_first.to_string())]).unwrap();
		assert_eq!(node.best_block_hash().unwrap(), a_tip, "A is the active chain again");
		mine(2);

		// Session 3 and later: the resumed search against the block-by-block
		// search from the forfeit's height.
		for n in 3..5 {
			let s = rv50_session(&url, &store);
			let resumed = rv50_watch_forfeit_resume(&s, &store, &f, &out, || {});
			let whole = find_block_by_block(&s, &out, from_height);
			rv50_keep(&s, &store);
			println!("session {}: resumed search {:?}; block-by-block from height {} {:?}", n, resumed, from_height, whole);
			assert_eq!(resumed, whole, "session {}: the resumed search must find the claim's payment the whole search finds", n);
		}
	}

	/// Brief RV50, item 1: with the node still between two sessions (its
	/// moves made between commands), a resumed search answers as the search
	/// from the forfeit's height through every place of a reorganisation:
	/// above the resume point, at it (its block replaced by another at the
	/// same height), below it; a branch that leaves and comes back; the store
	/// reopened in a new process's way for every session.
	#[test]
	fn rv50_resumed_searches_agree_with_the_whole_search_through_reorganisations_between_sessions() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::from_env(dir.path(), &["-acceptnonstdtxn=1", "-par=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let node = r.node.client();
		let op_true = Script::from(vec![0x51]);
		let first = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let genesis = first.genesis().unwrap();
		let block = first.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 100_000_000)).expect("free coins");
		let (asset, value) = (coin.asset.explicit().unwrap(), coin.value.explicit().unwrap());
		// Each block to another coinbase script, so a block made in place of
		// one taken out is never that block again.
		let made = std::cell::Cell::new(0u32);
		// Sequentia's coinbase pays no subsidy, so the script alone does not
		// tell two blocks apart: each block also gets a time of its own.
		let clock = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).unwrap().as_secs() + 600;
		let mine = |n: u64| for _ in 0..n {
			made.set(made.get() + 1);
			let _: Value = node.call("setmocktime", &[json!(clock + made.get() as u64)]).unwrap();
			if let Err(e) = node.generate_to_descriptor(1, &format!("raw(02{:04x})", made.get())) {
				let log = std::fs::read_to_string(r.node.datadir().join("elementsregtest/debug.log")).or_else(|_| std::fs::read_to_string(r.node.datadir().join("debug.log"))).unwrap_or_default();
				let tail: Vec<&str> = log.lines().rev().take(15).collect();
				panic!("{}: {:#?}", e, tail);
			}
		};
		let empty = |n: u64| -> Vec<BlockHash> { (0..n).map(|_| { made.set(made.get() + 1);
			let _: Value = node.call("setmocktime", &[json!(clock + made.get() as u64)]).unwrap(); node.generate_block(&format!("raw(02{:04x})", made.get()), &[]).unwrap() }).collect() };
		let _ = &r;
		const V: u64 = 1_000_000;
		let fee = 10_000;
		// Four coins, each to pay one forfeit's output in one stage.
		let mut outs = vec![explicit_out(asset, V, test_script(0x50)), explicit_out(asset, V, test_script(0x51)),
			explicit_out(asset, V, test_script(0x52)), explicit_out(asset, V, test_script(0x53))];
		outs.push(explicit_out(asset, value - 4 * V - fee, op_true.clone()));
		outs.push(TxOut::new_fee(fee, asset));
		let fan = spending_tx(&[(free, u32::MAX)], outs);
		node.send_raw_transaction(&fan).unwrap();
		mine(3);
		let from_height = first.tip().unwrap().height;
		let path = dir.path().join("w.sqlite");
		let pays: Vec<(TxOut, Transaction)> = (0..4u32).map(|i| {
			let out = explicit_out(asset, V - fee, test_script(0x60 + i as u8));
			(out.clone(), spending_tx(&[(OutPoint::new(fan.txid(), i), u32::MAX)], vec![out, TxOut::new_fee(fee, asset)]))
		}).collect();
		let rows: Vec<super::super::store::ForfeitRow> = (0..4).map(|i| super::super::store::ForfeitRow { leaf_id: format!("rv50-{}", i),
			..rv50_forfeit_row(from_height) }).collect();
		{
			let store = super::super::store::Store::open(&path).unwrap();
			for f in &rows {
				store.put_forfeit(f).unwrap();
			}
		}
		// One session: the store opened anew, a new source over its index,
		// every forfeit's resumed search against the whole search.
		let session = |stage: &str| {
			let store = super::super::store::Store::open(&path).unwrap();
			let s = rv50_session(&url, &store);
			let mut answers = vec![];
			for (f, (out, _)) in rows.iter().zip(&pays) {
				let resumed = rv50_watch_forfeit_resume(&s, &store, f, out, || {});
				let whole = find_block_by_block(&s, out, from_height);
				assert_eq!(resumed, whole, "{}: forfeit {}", stage, f.leaf_id);
				answers.push(resumed.map(|(_, h)| h));
			}
			rv50_keep(&s, &store);
			println!("{}: tip {}; answers {:?}; searched {:?}", stage, s.tip().unwrap().height, answers,
				rows.iter().map(|f| store.forfeit_searched(&f.leaf_id, &f.round).unwrap().map(|(h, _)| h)).collect::<Vec<_>>());
		};
		mine(5);
		session("start");
		let h0 = node.block_count().unwrap();

		// Above the resume point: the top two blocks replaced, the first
		// payment in the replacement.
		let _: Value = node.call("invalidateblock", &[json!(node.block_hash(h0).unwrap().to_string())]).unwrap();
		mine(2);
		session("growth");
		let h1 = node.block_count().unwrap();
		let top = node.block_hash(h1 - 1).unwrap();
		let _: Value = node.call("invalidateblock", &[json!(top.to_string())]).unwrap();
		node.send_raw_transaction(&pays[0].1).unwrap();
		mine(3);
		session("above the resume point, payment 0 in the new top");

		// At the resume point: its block replaced by another at the same
		// height, which carries payment 1.
		let h2 = node.block_count().unwrap();
		let _: Value = node.call("invalidateblock", &[json!(node.block_hash(h2).unwrap().to_string())]).unwrap();
		node.send_raw_transaction(&pays[1].1).unwrap();
		mine(1);
		assert_eq!(node.block_count().unwrap(), h2, "the same height, another block");
		session("at the resume point, payment 1 in its replacement");

		// Below the resume point: five blocks taken out, payment 2 at the
		// lowest of their replacements.
		mine(4);
		session("growth 2");
		let h3 = node.block_count().unwrap();
		let a_first = node.block_hash(h3 - 4).unwrap();
		let a_tip = node.block_hash(h3).unwrap();
		let _: Value = node.call("invalidateblock", &[json!(a_first.to_string())]).unwrap();
		node.send_raw_transaction(&pays[2].1).unwrap();
		mine(7);
		session("below the resume point, payment 2 in the new branch");

		// The old branch comes back (it holds none of the payments the new
		// one had above its fork: payment 2 goes back to the mempool and is
		// mined again on it), payment 3 with it.
		let b_first = node.block_hash(h3 - 4).unwrap();
		let _: Value = node.call("invalidateblock", &[json!(b_first.to_string())]).unwrap();
		let _: Value = node.call("reconsiderblock", &[json!(a_first.to_string())]).unwrap();
		assert_eq!(node.best_block_hash().unwrap(), a_tip, "the old branch is back");
		node.send_raw_transaction(&pays[3].1).unwrap();
		mine(2);
		session("the old branch back, payments 2 and 3 above it");
		empty(3);
		session("three empty blocks later");
	}

	/// Brief RV50, item 2: an input's outpoint digest is the outpoint's,
	/// whatever flags the input's serialisation carries in its index (an
	/// issuance, a peg-in): the digest of a spend read back from a block's
	/// bytes is the digest of the outpoint the wallet watches.
	#[test]
	fn rv50_an_inputs_digest_ignores_the_flags_its_serialisation_carries() {
		use elements::hashes::Hash;
		let watched = OutPoint::new(Txid::from_byte_array([7u8; 32]), 3);
		let mut issuing = elements::TxIn { previous_output: watched, ..Default::default() };
		issuing.asset_issuance = elements::AssetIssuance { asset_entropy: [1u8; 32], amount: elements::confidential::Value::Explicit(5),
			..Default::default() };
		let mut pegin = elements::TxIn { previous_output: OutPoint::new(Txid::from_byte_array([8u8; 32]), 1), ..Default::default() };
		pegin.is_pegin = true;
		let tx = Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![issuing, pegin],
			output: vec![TxOut::new_fee(1, AssetId::from_slice(&[9u8; 32]).unwrap())] };
		let bytes = elements::encode::serialize(&tx);
		let back: Transaction = elements::encode::deserialize(&bytes).unwrap();
		assert!(back.input[0].has_issuance() && back.input[1].is_pegin, "the flags are read back");
		let header = first_header();
		let block = Block { header: header.clone(), txdata: vec![back] };
		let seen = BlockSeen::of(&block, 1);
		assert!(seen.may_spend(outpoint_digest(&watched)), "a spend with an issuance is seen by its outpoint");
		assert!(seen.may_spend(outpoint_digest(&OutPoint::new(Txid::from_byte_array([8u8; 32]), 1))), "a peg-in's outpoint likewise");
		// And as a store row read back.
		let row = SeenRow::of(header.block_hash(), &seen);
		assert_eq!(row.seen().unwrap(), seen);
		println!("issuance and peg-in inputs: digests {:?}", seen.spends);
	}

	fn first_header() -> elements::BlockHeader {
		use elements::hashes::Hash;
		elements::BlockHeader { version: 0x20000000, prev_blockhash: BlockHash::all_zeros(), merkle_root: elements::TxMerkleNode::all_zeros(),
			time: 0, height: 1, ext: Default::default(), bitcoin_anchor: Some((0, BlockHash::all_zeros())), pos_witness: None }
	}

	/// Brief RV50, item 4: what a store holding the whole bound costs: its
	/// size on disk, the time a session takes to load it (`Wallet::open`
	/// reads every row), and the heap the loaded index holds. Rows of ten
	/// outputs and ten inputs a block, a busier block than the testnet's
	/// usual.
	#[test]
	fn rv50_what_a_full_kept_index_costs_a_session() {
		use elements::hashes::Hash;
		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("w.sqlite");
		let store = super::super::store::Store::open(&path).unwrap();
		let mut rows = vec![];
		for h in 0..SEEN_MOST as u64 {
			let mut b = [0u8; 32];
			b[..8].copy_from_slice(&h.to_le_bytes());
			let hash = BlockHash::from_byte_array(b);
			let mut p = [0u8; 32];
			p[..8].copy_from_slice(&h.wrapping_sub(1).to_le_bytes());
			let mut pays: Vec<u64> = (0..10).map(|i| digest(&[h.to_le_bytes(), [i; 8]].concat())).collect();
			pays.sort_unstable();
			let mut spends: Vec<u64> = (10..20).map(|i| digest(&[h.to_le_bytes(), [i; 8]].concat())).collect();
			spends.sort_unstable();
			rows.push(SeenRow::of(hash, &BlockSeen { prev: BlockHash::from_byte_array(p), height: h, pays: pays.into(), spends: spends.into() }));
		}
		let t = std::time::Instant::now();
		store.keep_chain_seen(&rows, None).unwrap();
		let write_ms = t.elapsed().as_millis();
		drop(store);
		let size = std::fs::metadata(&path).unwrap().len();
		let t = std::time::Instant::now();
		let store = super::super::store::Store::open(&path).unwrap();
		let back = store.chain_seen().unwrap();
		let read_ms = t.elapsed().as_millis();
		let c = ChainSource::new("http://127.0.0.1:1/", None, None, None);
		let t = std::time::Instant::now();
		c.see_kept(&back);
		let see_ms = t.elapsed().as_millis();
		assert_eq!(c.memo.lock().unwrap().seen.len(), SEEN_MOST);
		let rss = std::fs::read_to_string("/proc/self/status").unwrap().lines().find(|l| l.starts_with("VmRSS")).unwrap_or("").to_string();
		drop(back);
		let rss_after = std::fs::read_to_string("/proc/self/status").unwrap().lines().find(|l| l.starts_with("VmRSS")).unwrap_or("").to_string();
		println!("{} rows (10 pays, 10 spends each): written in {} ms; store file {} bytes ({} a block); loaded in {} ms; taken as seen in {} ms; {} with the rows, {} without",
			SEEN_MOST, write_ms, size, size / SEEN_MOST as u64, read_ms, see_ms, rss, rss_after);
	}

	/// Brief RV50, item 3 (#836): the block's bytes are checked against the
	/// hash asked by the header alone. A node or route that serves the right
	/// header with a transaction left out of its list is not refused; the
	/// summary of that list is kept in the store, and a later session, with
	/// an honest node, answers from it: the spend is never seen while the
	/// block is kept.
	#[test]
	fn rv50_a_block_served_without_one_of_its_transactions_is_refused() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::from_env(dir.path(), &["-acceptnonstdtxn=1", "-par=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let node = r.node.client();
		let op_true = Script::from(vec![0x51]);
		let first = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let genesis = first.genesis().unwrap();
		let block = first.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 100_000_000)).expect("free coins");
		let (asset, value) = (coin.asset.explicit().unwrap(), coin.value.explicit().unwrap());
		let mine = |n: u64| for _ in 0..n { r.produce_block().unwrap(); };
		const V: u64 = 1_000_000;
		let fee = 10_000;
		let fan = spending_tx(&[(free, u32::MAX)], vec![explicit_out(asset, V, test_script(0x71)),
			explicit_out(asset, value - V - fee, op_true.clone()), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&fan).unwrap();
		mine(2);
		let watched = OutPoint::new(fan.txid(), 0);
		let claim = spending_tx(&[(watched, u32::MAX)], vec![explicit_out(asset, V - fee, test_script(0x72)), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&claim).unwrap();
		mine(1);
		let h = node.block_count().unwrap();
		let hash = node.block_hash(h).unwrap();
		mine(3);

		// The route serves block `hash` with its header and without the claim.
		let liar = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let mut real = liar.raw_block(&hash).unwrap();
		assert!(real.txdata.iter().any(|t| t.txid() == claim.txid()));
		real.txdata.retain(|t| t.txid() != claim.txid());
		let forged = elements::encode::serialize_hex(&real);
		let key = ChainSource::read_key("getblock", &[json!(hash.to_string()), json!(0)]);
		liar.memo.lock().unwrap().named.insert(key, json!(forged));
		let served = liar.raw_block(&hash);
		println!("a block served with its header and without the claim: {}", match &served { Ok(_) => "taken".to_string(), Err(e) => e.to_string() });
		let store = super::super::store::Store::open(&dir.path().join("w.sqlite")).unwrap();
		if served.is_ok() {
			let liar = ChainSource::new(&url, Some("arca"), Some("arca"), None);
			liar.memo.lock().unwrap().named.insert(ChainSource::read_key("getblock", &[json!(hash.to_string()), json!(0)]), json!(forged));
			gap();
			liar.new_command();
			let _ = liar.spender(&watched, 0);
			rv50_keep(&liar, &store);
		}

		// A later session, the node honest: the kept index against the
		// block-by-block search.
		let s = rv50_session(&url, &store);
		let kept = s.spender(&watched, 0).unwrap().map(|(t, h)| (t.txid(), h));
		let whole = spender_block_by_block(&s, &watched, 0);
		println!("a later session with an honest node: spender over the kept index {:?}; block by block {:?}", kept, whole);
		assert_eq!(kept, whole, "the spend in block {} must be seen", hash);
		assert!(served.is_err(), "a block whose transactions do not make its header's merkle root must be refused");
	}

	/// The fault of `rv50_a_resumed_forfeit_search_never_skips_a_branch_it_did_not_walk`,
	/// driven by Bitcoin: the blocks of branch A leave the chain because the
	/// parent block they are anchored to is orphaned, during the command,
	/// and come back when the parent chain reorganises back to it.
	#[test]
	fn rv50_a_resumed_forfeit_search_through_an_anchor_reorganisation_undone() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::from_env(dir.path(), &["-acceptnonstdtxn=1", "-par=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let node = r.node.client();
		let parent = r.parent.client();
		let op_true = Script::from(vec![0x51]);
		let first = ChainSource::new(&url, Some("arca"), Some("arca"), None);
		let genesis = first.genesis().unwrap();
		let block = first.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 100_000_000)).expect("free coins");
		let (asset, value) = (coin.asset.explicit().unwrap(), coin.value.explicit().unwrap());
		const V: u64 = 1_000_000;
		let fee = 10_000;
		let fan = spending_tx(&[(free, u32::MAX)], vec![explicit_out(asset, V, test_script(0x41)),
			explicit_out(asset, value - V - fee, op_true.clone()), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&fan).unwrap();
		r.mine_parent(3).unwrap();
		r.anchor_to_parent_tip().unwrap();
		let from_height = first.tip().unwrap().height;
		let out = explicit_out(asset, V - fee, test_script(0x42));
		let pay = spending_tx(&[(OutPoint::new(fan.txid(), 0), u32::MAX)], vec![out.clone(), TxOut::new_fee(fee, asset)]);
		let store = super::super::store::Store::open(&dir.path().join("w.sqlite")).unwrap();
		let f = rv50_forfeit_row(from_height);
		store.put_forfeit(&f).unwrap();
		let s1 = rv50_session(&url, &store);
		assert_eq!(rv50_watch_forfeit_resume(&s1, &store, &f, &out, || {}), None);
		rv50_keep(&s1, &store);

		// Branch A, anchored to a new parent block T: the payment in it.
		r.mine_parent(1).unwrap();
		let t = parent.block_count().unwrap();
		r.anchor_to_parent_tip().unwrap();
		let anchored_at = |h: u64| sequentia_ext::BlockHeaderExt::bitcoin_anchor(&node.block_header(&node.block_hash(h).unwrap()).unwrap()).height as u64;
		node.send_raw_transaction(&pay).unwrap();
		for _ in 0..3 { r.produce_block().unwrap(); }
		let a_tip = node.best_block_hash().unwrap();
		let a_height = node.block_count().unwrap();
		let at = (from_height..=a_height).find(|h| first.raw_block(&node.block_hash(*h).unwrap()).map(|b| b.txdata.iter().any(|x| x.txid() == pay.txid())).unwrap_or(false));
		println!("branch A: tip {} at {}; payment at {:?}, anchored to parent height {:?} (T = {})", a_tip, a_height, at, at.map(anchored_at), t);

		// Session 2: while it runs, Bitcoin orphans T, and A leaves the chain.
		let s2 = rv50_session(&url, &store);
		let mut orphaned = vec![];
		let found = rv50_watch_forfeit_resume(&s2, &store, &f, &out, || {
			orphaned = r.orphan_parent_from(t).unwrap();
			gap();
		});
		rv50_keep(&s2, &store);
		println!("session 2: found {:?}; the node's tip now {} at {}; searched kept {:?}", found, node.best_block_hash().unwrap(),
			node.block_count().unwrap(), store.forfeit_searched(&f.leaf_id, &f.round).unwrap());

		// Bitcoin reorganises back to T's branch, longer.
		let new_first = parent.block_hash(t).unwrap();
		let _: Value = parent.call("invalidateblock", &[json!(new_first.to_string())]).unwrap();
		let _: Value = parent.call("reconsiderblock", &[json!(orphaned[0].to_string())]).unwrap();
		r.mine_parent(4).unwrap();
		let start = std::time::Instant::now();
		while node.best_block_hash().unwrap() != a_tip && node.block_count().unwrap() <= a_height && start.elapsed() < std::time::Duration::from_secs(20) {
			std::thread::sleep(std::time::Duration::from_millis(250));
		}
		let came_back = node.block_hash(a_height).ok() == Some(a_tip);
		println!("A back by itself after Bitcoin's reorganisation back: {} (tip {} at {})", came_back, node.best_block_hash().unwrap(), node.block_count().unwrap());
		if !came_back {
			// The anchor watcher marked A's blocks invalid: the node takes
			// them back when told to, as an operator does.
			let first_a = (from_height..=a_height).find(|h| anchored_at(*h) >= t);
			println!("A's first block anchored to T: {:?}", first_a);
			let tips: Value = node.call("getchaintips", &[]).unwrap();
			for tip in tips.as_array().unwrap() {
				if tip["status"] == "invalid" {
					let _: Value = node.call("reconsiderblock", &[tip["hash"].clone()]).unwrap();
				}
			}
			let _: Value = node.call("reconsiderblock", &[json!(a_tip.to_string())]).unwrap();
			println!("after reconsiderblock: tip {} at {}; A's tip at its height: {}", node.best_block_hash().unwrap(), node.block_count().unwrap(),
				node.block_hash(a_height).ok() == Some(a_tip));
		}
		for n in 3..5 {
			let s = rv50_session(&url, &store);
			let resumed = rv50_watch_forfeit_resume(&s, &store, &f, &out, || {});
			let whole = find_block_by_block(&s, &out, from_height);
			rv50_keep(&s, &store);
			println!("session {}: resumed search {:?}; block-by-block from height {} {:?}", n, resumed, from_height, whole);
			assert_eq!(resumed, whole, "session {}: the resumed search must find the claim's payment the whole search finds", n);
		}
	}

	/// Build a valid synthetic Sequentia chain of `len` blocks (heights
	/// `start_height..start_height + len`) hanging from `prev`, with optional
	/// extra transactions at given heights and `salt` in the header time to
	/// distinguish forks.
	fn make_synthetic_chain(
		start_height: u64,
		len: u64,
		mut prev: BlockHash,
		salt: u32,
		extra_txs: &HashMap<u64, Vec<Transaction>>,
	) -> Vec<(u64, BlockHash, String)> {
		use elements::hashes::Hash;
		let mut out = Vec::with_capacity(len as usize);
		for i in 0..len {
			let h = start_height + i;
			let mut coinbase_script = vec![0x01, (salt & 0xff) as u8];
			coinbase_script.extend_from_slice(&h.to_le_bytes());
			let coinbase = Transaction {
				version: 2,
				lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output: OutPoint::null(),
					script_sig: Script::from(coinbase_script),
					sequence: elements::Sequence::MAX,
					..Default::default()
				}],
				output: vec![TxOut::default()],
			};
			let mut txdata = vec![coinbase];
			if let Some(txs) = extra_txs.get(&h) {
				txdata.extend(txs.iter().cloned());
			}
			let mut block = Block {
				header: elements::BlockHeader {
					version: 0x20000000,
					prev_blockhash: prev,
					merkle_root: elements::TxMerkleNode::all_zeros(),
					time: salt.wrapping_mul(100_000).wrapping_add(h as u32),
					height: h as u32,
					ext: Default::default(),
					bitcoin_anchor: Some((0, BlockHash::all_zeros())),
					pos_witness: None,
				},
				txdata,
			};
			block.header.merkle_root = merkle_root(&block).expect("coinbase present");
			let hash = block.block_hash();
			let hex = elements::encode::serialize_hex(&block);
			out.push((h, hash, hex));
			prev = hash;
		}
		out
	}

	/// Bottom-up 64-block windowed chain searches stop in the first window
	/// containing the spend, payment, or scripts, and reuse a warm `seen`
	/// cache with zero extra `getblockhash` RPCs and zero block decodes.
	#[test]
	fn windowed_search_stops_early_and_warm_cache_uses_zero_extra_rpcs() {
		let _serial = serial();
		use sequentia_ext::regtest::Regtest;
		if std::env::var_os("SEQUENTIAD_EXEC").is_none() {
			eprintln!("SEQUENTIAD_EXEC is not set: skipped");
			return;
		}
		let dir = tempfile::tempdir().unwrap();
		let r = Regtest::from_env(dir.path(), &["-acceptnonstdtxn=1", "-par=1"]);
		let url = format!("http://127.0.0.1:{}/", r.node.rpc_port());
		let open = || {
			gap();
			let c = ChainSource::new(&url, Some("arca"), Some("arca"), None);
			c.new_command();
			c
		};
		let node = r.node.client();
		let op_true = Script::from(vec![0x51]);
		let setup = open();
		let genesis = setup.genesis().unwrap();
		let block = setup.raw_block(&genesis).unwrap();
		let (free, coin) = block.txdata.iter().flat_map(|t| t.output.iter().enumerate().map(move |(i, o)| (OutPoint::new(t.txid(), i as u32), o.clone())))
			.find(|(_, o)| o.script_pubkey == op_true && o.value.explicit().is_some_and(|v| v > 100_000_000)).expect("free coins");
		let (asset, value) = (coin.asset.explicit().unwrap(), coin.value.explicit().unwrap());
		let mine = |n: u64| for _ in 0..n { r.produce_block().unwrap(); };
		const V: u64 = 1_000_000;
		let fee = 10_000;
		let fan = spending_tx(&[(free, u32::MAX)], vec![
			explicit_out(asset, V, test_script(0x71)),
			explicit_out(asset, V, test_script(0x72)),
			explicit_out(asset, V, test_script(0x73)),
			explicit_out(asset, V, test_script(0x74)),
			explicit_out(asset, V, test_script(0x75)),
			explicit_out(asset, value - 5 * V - fee, op_true.clone()),
			TxOut::new_fee(fee, asset),
		]);
		node.send_raw_transaction(&fan).unwrap();
		mine(1);
		let h_fan = node.block_count().unwrap();
		mine(3);
		// Early spend/payment (~4 blocks above h_fan): sits in window 1.
		let out1 = explicit_out(asset, V - fee, test_script(0x76));
		let pay1 = spending_tx(&[(OutPoint::new(fan.txid(), 0), u32::MAX)], vec![out1.clone(), TxOut::new_fee(fee, asset)]);
		// Also pay out2 early (below its own from_height later) to prove per-output from_height filtering.
		let out2 = explicit_out(asset, V - fee, test_script(0x77));
		let pay2_early = spending_tx(&[(OutPoint::new(fan.txid(), 1), u32::MAX)], vec![out2.clone(), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&pay1).unwrap();
		node.send_raw_transaction(&pay2_early).unwrap();
		mine(1);
		let h_pay1 = node.block_count().unwrap();
		assert_eq!(h_pay1, h_fan + 4);

		// Mine past window 1, then confirm pay2 in window 2.
		mine(BATCH_MOST as u64 + 10);
		let h_after = node.block_count().unwrap();
		let hash_after = node.block_hash(h_after).unwrap();
		mine(4);
		let pay2 = spending_tx(&[(OutPoint::new(fan.txid(), 2), u32::MAX)], vec![out2.clone(), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&pay2).unwrap();
		mine(1);
		let h_pay2 = node.block_count().unwrap();
		assert_eq!(h_pay2, h_after + 5);

		// Mine >= 200 blocks on top so tip is far above both pay1 and pay2.
		mine(210);
		let tip_h = node.block_count().unwrap();
		let tip_hash = node.block_hash(tip_h).unwrap();
		assert!(tip_h >= h_pay2 + 200);

		let mut bound_failures: Vec<String> = vec![];
		let mut check_bound = |cond: bool, msg: String| {
			if !cond {
				bound_failures.push(msg);
			}
		};

		// 1. Fresh process early stop: spender.
		let s_sp = open();
		let sp = s_sp.spender(&OutPoint::new(fan.txid(), 0), h_fan).unwrap();
		let (sp_calls, _) = s_sp.calls();
		let sp_decoded = s_sp.blocks_decoded();
		println!("fresh spender (pay1 at {}, tip {}): decoded={}, rpc_calls={}", h_pay1, tip_h, sp_decoded, sp_calls);
		assert_eq!(sp.map(|(t, h)| (t.txid(), h)), Some((pay1.txid(), Some(h_pay1))));
		check_bound(sp_decoded <= BATCH_MOST as u64 + 1, format!("spender should stop in window 1, decoded {} (tip {})", sp_decoded, tip_h));

		// 2. Fresh process early stop: find_payment.
		let s_fp = open();
		let fp = s_fp.find_payment(&out1, h_fan).unwrap();
		let (fp_calls, _) = s_fp.calls();
		let fp_decoded = s_fp.blocks_decoded();
		println!("fresh find_payment (pay1 at {}, tip {}): decoded={}, rpc_calls={}", h_pay1, tip_h, fp_decoded, fp_calls);
		assert_eq!(fp.map(|(t, h)| (t.txid(), h)), Some((pay1.txid(), h_pay1)));
		check_bound(fp_decoded <= BATCH_MOST as u64 + 1, format!("find_payment should stop in window 1, decoded {} (tip {})", fp_decoded, tip_h));

		// 3. Multi-output find_payments with different from_heights stops once all found.
		let s_fps = open();
		let wanted = [(out1.clone(), h_fan), (out2.clone(), h_after)];
		let fps = s_fps.find_payments(&wanted).unwrap();
		let (fps_calls, _) = s_fps.calls();
		let fps_decoded = s_fps.blocks_decoded();
		println!("fresh find_payments (pay1 at {}, pay2 at {}, tip {}): decoded={}, rpc_calls={}", h_pay1, h_pay2, tip_h, fps_decoded, fps_calls);
		assert_eq!(fps[0].as_ref().map(|(t, h)| (t.txid(), *h)), Some((pay1.txid(), h_pay1)));
		assert_eq!(fps[1].as_ref().map(|(t, h)| (t.txid(), *h)), Some((pay2.txid(), h_pay2)), "out2 must match at >= h_after, not pay2_early");
		check_bound(fps_decoded <= 2 * BATCH_MOST as u64 + 2, format!("find_payments should stop in window 2, decoded {} (tip {})", fps_decoded, tip_h));

		// 4. scripts_seen stops early once every script is found.
		let s_ss = open();
		let early_scripts: BTreeSet<Script> = [test_script(0x76)].into();
		let got_ss = s_ss.scripts_seen(&early_scripts, h_fan).unwrap();
		let (ss_calls, _) = s_ss.calls();
		let ss_decoded = s_ss.blocks_decoded();
		println!("fresh scripts_seen (1 script at {}, tip {}): decoded={}, rpc_calls={}", h_pay1, tip_h, ss_decoded, ss_calls);
		assert_eq!(got_ss, early_scripts);
		check_bound(ss_decoded <= BATCH_MOST as u64 + 1, format!("scripts_seen should stop in window 1, decoded {} (tip {})", ss_decoded, tip_h));

		// 5a. find_payment_after early stop when payment is in window 1 above after.
		let s_fpa = open();
		let (got_fpa, top_fpa) = s_fpa.find_payment_after(&out2, h_fan, Some((h_after, hash_after))).unwrap();
		let (fpa_calls, _) = s_fpa.calls();
		let fpa_decoded = s_fpa.blocks_decoded();
		println!("fresh find_payment_after (after {}, pay2 at {}, tip {}): decoded={}, rpc_calls={}, top={:?}",
			h_after, h_pay2, tip_h, fpa_decoded, fpa_calls, top_fpa.map(|(h, _)| h));
		assert_eq!(got_fpa.map(|(t, h)| (t.txid(), h)), Some((pay2.txid(), h_pay2)));
		let expected_win_top_h = (h_after + BATCH_MOST as u64).min(tip_h);
		check_bound(top_fpa == Some((expected_win_top_h, node.block_hash(expected_win_top_h).unwrap())),
			format!("find_payment_after top {:?} != expected window top {}", top_fpa.map(|(h, _)| h), expected_win_top_h));
		check_bound(fpa_decoded <= BATCH_MOST as u64 + 1,
			format!("find_payment_after should stop in window 1 above after, decoded {} (tip {})", fpa_decoded, tip_h));

		// 5b. find_payment_after empty search returns exact top at tip and next call resumes cleanly.
		let absent = explicit_out(asset, 1, test_script(0x7f));
		let s_empty = open();
		let (none_empty, top_empty) = s_empty.find_payment_after(&absent, h_fan, Some((h_after, hash_after))).unwrap();
		assert!(none_empty.is_none());
		assert_eq!(top_empty, Some((tip_h, tip_hash)));
		let s_resume = open();
		let d0 = s_resume.blocks_decoded();
		assert_eq!(s_resume.find_payment_after(&absent, h_fan, top_empty).unwrap(), (None, Some((tip_h, tip_hash))));
		assert_eq!(s_resume.blocks_decoded() - d0, 0);

		// 6. Warm-cache fast path: after drop_view() + tip(), m.view holds no getblockhash,
		//    yet m.seen covers 0..=tip; searches must do 0 getblockhash/getblock RPCs and 0 block decodes.
		let warm = open();
		assert!(warm.find_payment(&absent, 0).unwrap().is_none());
		warm.drop_view();
		assert_eq!(warm.tip().unwrap().hash, tip_hash);
		warm.new_command();
		warm.share_view();
		let (calls_before, _) = warm.calls();
		let hashes_before = warm.asked_by_method().get("getblockhash").copied().unwrap_or(0);
		let blocks_before = warm.asked_by_method().get("getblock").copied().unwrap_or(0);
		let dec_before = warm.blocks_decoded();
		assert!(warm.find_payment(&absent, 0).unwrap().is_none());
		assert_eq!(warm.find_payments(&[(absent.clone(), 0), (absent.clone(), h_after)]).unwrap(), vec![None, None]);
		assert_eq!(warm.find_payment_after(&absent, 0, Some((h_after, hash_after))).unwrap(), (None, Some((tip_h, tip_hash))));
		assert!(warm.scripts_seen(&[test_script(0x7f)].into(), 0).unwrap().is_empty());
		let (calls_after, _) = warm.calls();
		let hashes_after = warm.asked_by_method().get("getblockhash").copied().unwrap_or(0);
		let blocks_after = warm.asked_by_method().get("getblock").copied().unwrap_or(0);
		let dec_after = warm.blocks_decoded();
		println!("warm cache (0..={}): extra_rpc_calls={}, extra_getblockhash={}, extra_getblock={}, extra_decoded={}",
			tip_h, calls_after - calls_before, hashes_after - hashes_before, blocks_after - blocks_before, dec_after - dec_before);
		check_bound(hashes_after == hashes_before, format!("warm cache made {} extra getblockhash RPCs", hashes_after - hashes_before));
		check_bound(blocks_after == blocks_before, format!("warm cache made {} extra getblock RPCs", blocks_after - blocks_before));
		check_bound(dec_after == dec_before, format!("warm cache decoded {} blocks", dec_after - dec_before));

		// Mempool script still found when not all scripts are seen on-chain.
		let mp_script = test_script(0x78);
		let mp_tx = spending_tx(&[(OutPoint::new(fan.txid(), 3), u32::MAX)], vec![explicit_out(asset, V - fee, mp_script.clone()), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&mp_tx).unwrap();
		let s_mp = open();
		let both_scripts: BTreeSet<Script> = [test_script(0x76), mp_script.clone()].into();
		assert_eq!(s_mp.scripts_seen(&both_scripts, h_fan).unwrap(), both_scripts, "mempool script must still be seen when unseen on-chain");

		// 5c. find_payment_after reorg below `after`: detected on window 1 above `after`,
		//     immediately falls back to from_height without decoding higher windows.
		let cut_h = h_fan + 8;
		let cut = node.block_hash(cut_h).unwrap();
		let _: Value = node.call("invalidateblock", &[json!(cut.to_string())]).unwrap();
		let out_reorg = explicit_out(asset, V - fee, test_script(0x79));
		let pay_reorg = spending_tx(&[(OutPoint::new(fan.txid(), 4), u32::MAX)], vec![out_reorg.clone(), TxOut::new_fee(fee, asset)]);
		node.send_raw_transaction(&pay_reorg).unwrap();
		mine(220);
		let tip_reorg = node.block_count().unwrap();
		assert!(tip_reorg > h_after + 2 * BATCH_MOST as u64, "tip {} must be > 2 windows above old h_after {}", tip_reorg, h_after);
		let s_reorg = open();
		let (got_r, top_r) = s_reorg.find_payment_after(&out_reorg, h_fan, Some((h_after, hash_after))).unwrap();
		let (reorg_calls, _) = s_reorg.calls();
		let reorg_decoded = s_reorg.blocks_decoded();
		let h_reorg = s_reorg.tx_block(&pay_reorg.txid()).unwrap().unwrap().1;
		println!("find_payment_after reorg below after (old after {}, pay_reorg at {}, tip {}): decoded={}, rpc_calls={}, top={:?}",
			h_after, h_reorg, tip_reorg, reorg_decoded, reorg_calls, top_r.map(|(h, _)| h));
		assert_eq!(got_r.map(|(t, h)| (t.txid(), h)), Some((pay_reorg.txid(), h_reorg)));
		let expected_fallback_top_h = h_fan + BATCH_MOST as u64 - 1;
		check_bound(top_r == Some((expected_fallback_top_h, node.block_hash(expected_fallback_top_h).unwrap())),
			format!("reorg fallback top {:?} != expected {}", top_r.map(|(h, _)| h), expected_fallback_top_h));
		// At most 1 failed window above `after` (64) + 1 fallback window from `h_fan` (64) + 1 matching block = 129.
		check_bound(reorg_decoded <= 2 * BATCH_MOST as u64 + 1,
			format!("reorg below after decoded {} (tip {})", reorg_decoded, tip_reorg));

		assert!(bound_failures.is_empty(), "windowed search bounds failed:\n{}", bound_failures.join("\n"));
	}

	/// Mid-search reorg between window 1 and window 2 (mock HTTP JSON-RPC server):
	/// - detects parent-hash discontinuity on window 2,
	/// - resets caller state and retries cleanly on the new fork,
	/// - finds a payment that moved into window 1 on the new fork,
	/// - never stitches outputs from two forks together,
	/// - never returns a dishonest `top` for `find_payment_after`,
	/// - terminates cleanly via bounded retry + fallback under repeated reorgs,
	/// - stops cleanly without looping into missing heights when the chain shortens mid-search.
	#[test]
	fn windowed_search_handles_mid_search_reorg_and_shortening_safely() {
		let _serial = serial();
		use elements::hashes::Hash;
		use std::io::{BufRead, BufReader, Read, Write};
		let asset = AssetId::from_slice(&[0x11; 32]).unwrap();
		let out_a = explicit_out(asset, 50_000, test_script(0xa1));
		let out_1 = explicit_out(asset, 60_000, test_script(0xa2));
		let out_2 = explicit_out(asset, 70_000, test_script(0xa3));
		let out_c = explicit_out(asset, 80_000, test_script(0xa4));
		let absent = explicit_out(asset, 90_000, test_script(0xaf));

		let mk_tx = |tag: u8, out: TxOut| spending_tx(&[(OutPoint::new(Txid::from_byte_array([tag; 32]), 0), u32::MAX)], vec![out]);
		let tx_a_out1 = mk_tx(1, out_1.clone());
		let tx_b_out_a = mk_tx(2, out_a.clone());
		let tx_b_out2 = mk_tx(3, out_2.clone());
		let tx_c_out_c = mk_tx(4, out_c.clone());

		// Shared prefix 0..=10, then three diverging forks 11..=150.
		let prefix = make_synthetic_chain(0, 11, BlockHash::all_zeros(), 1, &HashMap::new());
		let fork_prev = prefix.last().unwrap().1;

		let mut extra_a: HashMap<u64, Vec<Transaction>> = HashMap::new();
		extra_a.insert(20, vec![tx_a_out1.clone()]);
		let mut fork_a = prefix.clone();
		fork_a.extend(make_synthetic_chain(11, 140, fork_prev, 2, &extra_a));

		let mut extra_b: HashMap<u64, Vec<Transaction>> = HashMap::new();
		extra_b.insert(20, vec![tx_b_out_a.clone()]);
		extra_b.insert(80, vec![tx_b_out2.clone()]);
		let mut fork_b = prefix.clone();
		fork_b.extend(make_synthetic_chain(11, 140, fork_prev, 3, &extra_b));

		let mut extra_c: HashMap<u64, Vec<Transaction>> = HashMap::new();
		extra_c.insert(30, vec![tx_c_out_c.clone()]);
		let mut fork_c = prefix.clone();
		fork_c.extend(make_synthetic_chain(11, 140, fork_prev, 4, &extra_c));

		// Shared block map by hash (all forks serve honest block bytes for any hash).
		let mut all_blocks: HashMap<String, String> = HashMap::new();
		for chain in [&fork_a, &fork_b, &fork_c] {
			for (_, hash, hex) in chain {
				all_blocks.insert(hash.to_string(), hex.clone());
			}
		}

		#[derive(Clone)]
		enum Mode {
			/// Serve `chains[idx]`; whenever `getblockhash(h)` with `h >= trigger` is asked
			/// and `idx + 1 < chains.len()`, advance `idx` before answering.
			SwitchOnHigh { chains: Vec<Vec<(u64, BlockHash, String)>>, trigger: u64, idx: usize },
			/// Serve `chain`, reporting tip `reported_tip`, then once `getblockhash(h >= trigger)`
			/// is asked, shorten active chain to `short_tip` (heights above `short_tip` return -8).
			ShortenOnHigh { chain: Vec<(u64, BlockHash, String)>, trigger: u64, short_tip: u64, shortened: bool },
		}

		let state = Arc::new(Mutex::new(Mode::SwitchOnHigh {
			chains: vec![fork_a.clone(), fork_b.clone()],
			trigger: BATCH_MOST as u64,
			idx: 0,
		}));
		let state_srv = state.clone();
		let blocks_srv = Arc::new(all_blocks);
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let result = match method {
					"getblockchaininfo" => {
						let st = state_srv.lock().unwrap();
						let (tip_h, tip_hash) = match &*st {
							Mode::SwitchOnHigh { chains, idx, .. } => {
								let last = chains[*idx].last().unwrap();
								(last.0, last.1)
							},
							Mode::ShortenOnHigh { chain, short_tip, shortened, .. } => {
								let top = if *shortened { *short_tip as usize } else { chain.len() - 1 };
								(chain[top].0, chain[top].1)
							},
						};
						json!({
							"chain": "elementsregtest",
							"blocks": tip_h,
							"headers": tip_h,
							"bestblockhash": tip_hash.to_string(),
							"mediantime": 1_700_000_000u64,
							"initialblockdownload": false,
						})
					},
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => json!([]),
					"getblockhash" => {
						let h = call["params"][0].as_u64().unwrap_or(u64::MAX);
						let mut st = state_srv.lock().unwrap();
						match &mut *st {
							Mode::SwitchOnHigh { chains, trigger, idx } => {
								if h >= *trigger && *idx + 1 < chains.len() {
									*idx += 1;
								}
								match chains[*idx].get(h as usize) {
									Some((_, hash, _)) => json!(hash.to_string()),
									None => return json!({"id": id, "result": null, "error": {"code": -8, "message": "Block height out of range"}}),
								}
							},
							Mode::ShortenOnHigh { chain, trigger, short_tip, shortened } => {
								if h >= *trigger {
									*shortened = true;
								}
								if *shortened && h > *short_tip {
									return json!({"id": id, "result": null, "error": {"code": -8, "message": "Block height out of range"}});
								}
								match chain.get(h as usize) {
									Some((_, hash, _)) => json!(hash.to_string()),
									None => return json!({"id": id, "result": null, "error": {"code": -8, "message": "Block height out of range"}}),
								}
							},
						}
					},
					"getblock" => {
						let hash = call["params"][0].as_str().unwrap_or("");
						match blocks_srv.get(hash) {
							Some(hex) => json!(hex),
							None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}}),
						}
					},
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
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

		let fresh = || {
			gap();
			let c = ChainSource::new(&url, Some("u"), Some("p"), None);
			c.new_command();
			c
		};

		// Case 1: Mid-search reorg Fork A -> Fork B between window 1 and window 2.
		// `out_a` is absent on Fork A, sits at height 20 (window 1) on Fork B.
		*state.lock().unwrap() = Mode::SwitchOnHigh { chains: vec![fork_a.clone(), fork_b.clone()], trigger: BATCH_MOST as u64, idx: 0 };
		let c1 = fresh();
		let res1 = c1.find_payment(&out_a, 0).unwrap();
		assert_eq!(res1.map(|(t, h)| (t.txid(), h)), Some((tx_b_out_a.txid(), 20)),
			"mid-search reorg between windows must retry on Fork B and find out_a at height 20");

		// Case 2: No fork stitching in find_payments.
		// Fork A has out_1 at height 20 (window 1) and no out_2;
		// Fork B has NO out_1 and has out_2 at height 80 (window 2).
		*state.lock().unwrap() = Mode::SwitchOnHigh { chains: vec![fork_a.clone(), fork_b.clone()], trigger: BATCH_MOST as u64, idx: 0 };
		let c2 = fresh();
		let res2 = c2.find_payments(&[(out_1.clone(), 0), (out_2.clone(), 0)]).unwrap();
		assert_eq!(res2[0].as_ref().map(|(t, h)| (t.txid(), *h)), None,
			"stale out_1 from Fork A must be discarded on mid-search reorg retry");
		assert_eq!(res2[1].as_ref().map(|(t, h)| (t.txid(), *h)), Some((tx_b_out2.txid(), 80)),
			"out_2 from Fork B must be found cleanly");

		// Case 3: find_payment_after never returns a dishonest `top` after mid-search reorg.
		*state.lock().unwrap() = Mode::SwitchOnHigh { chains: vec![fork_a.clone(), fork_b.clone()], trigger: BATCH_MOST as u64, idx: 0 };
		let c3 = fresh();
		let (found3, top3) = c3.find_payment_after(&out_a, 0, None).unwrap();
		assert_eq!(found3.map(|(t, h)| (t.txid(), h)), Some((tx_b_out_a.txid(), 20)));
		assert_eq!(top3, Some((63, fork_b[63].1)), "top must be Fork B's window-1 top, never Fork A's");

		*state.lock().unwrap() = Mode::SwitchOnHigh { chains: vec![fork_a.clone(), fork_b.clone()], trigger: BATCH_MOST as u64, idx: 0 };
		let c3b = fresh();
		let (found3b, top3b) = c3b.find_payment_after(&absent, 0, None).unwrap();
		assert!(found3b.is_none());
		assert_eq!(top3b, Some((150, fork_b[150].1)), "empty search top must be Fork B's tip");

		// Case 4: Repeated reorgs exhaust bounded retries and fall back to single seen_range cleanly.
		*state.lock().unwrap() = Mode::SwitchOnHigh { chains: vec![fork_a.clone(), fork_b.clone(), fork_c.clone()], trigger: BATCH_MOST as u64, idx: 0 };
		let c4 = fresh();
		let res4 = c4.find_payment(&out_c, 0).unwrap();
		assert_eq!(res4.map(|(t, h)| (t.txid(), h)), Some((tx_c_out_c.txid(), 30)),
			"bounded retries must fall back to single seen_range and find out_c on Fork C");

		// Case 5a: Chain shortens mid-search below window 2 (empty window 2).
		*state.lock().unwrap() = Mode::ShortenOnHigh { chain: fork_a.clone(), trigger: BATCH_MOST as u64, short_tip: 63, shortened: false };
		let c5a = fresh();
		let (found5a, top5a) = c5a.find_payment_after(&absent, 0, None).unwrap();
		assert!(found5a.is_none());
		assert_eq!(top5a, Some((63, fork_a[63].1)), "shortening to 63 must stop cleanly at 63");

		// Case 5b: Chain shortens mid-search inside window 2 (ends below hi=127 at 90).
		*state.lock().unwrap() = Mode::ShortenOnHigh { chain: fork_a.clone(), trigger: BATCH_MOST as u64, short_tip: 90, shortened: false };
		let c5b = fresh();
		let (found5b, top5b) = c5b.find_payment_after(&absent, 0, None).unwrap();
		assert!(found5b.is_none());
		assert_eq!(top5b, Some((90, fork_a[90].1)), "shortening to 90 must stop cleanly at 90");
	}

	/// Start a minimal local mock HTTP JSON-RPC server driven by `handler`
	/// (called per JSON-RPC call inside single or batch requests), returning
	/// its URL and shared `(http_requests, method_counts)` counters.
	pub(super) fn spawn_mock_rpc<F>(handler: F) -> (String, Arc<Mutex<(usize, HashMap<String, usize>)>>)
	where
		F: Fn(&Value) -> Value + Send + Sync + 'static,
	{
		use std::io::{BufRead, BufReader, Read, Write};
		let counts = Arc::new(Mutex::new((0usize, HashMap::<String, usize>::new())));
		let counts_srv = counts.clone();
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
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
				let mut record = |call: &Value| -> Value {
					let method = call["method"].as_str().unwrap_or("").to_string();
					*counts_srv.lock().unwrap().1.entry(method).or_default() += 1;
					handler(call)
				};
				counts_srv.lock().unwrap().0 += 1;
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(&mut record).collect()),
					call => record(call),
				}.to_string();
				let _ = write!(
					stream,
					"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(),
					out,
				);
			}
		});
		(url, counts)
	}

	/// Standard JSON-RPC answer for a single active chain plus block map.
	fn mock_chain_answer(
		call: &Value,
		chain: &[(u64, BlockHash, String)],
		blocks: &HashMap<String, String>,
		spent: &std::collections::HashSet<OutPoint>,
		tx_blocks: &HashMap<Txid, (BlockHash, u64)>,
	) -> Value {
		let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
		let result = match method {
			"getblockchaininfo" => {
				let last = chain.last().unwrap();
				json!({
					"chain": "elementsregtest",
					"blocks": last.0,
					"headers": last.0,
					"bestblockhash": last.1.to_string(),
					"mediantime": 1_700_000_000u64,
					"initialblockdownload": false,
				})
			},
			"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
			"getrawmempool" => json!([]),
			"getblockhash" => {
				let h = call["params"][0].as_u64().unwrap_or(u64::MAX);
				match chain.get(h as usize) {
					Some((_, hash, _)) => json!(hash.to_string()),
					None => return json!({"id": id, "result": null, "error": {"code": -8, "message": "Block height out of range"}}),
				}
			},
			"getblock" => {
				let hash = call["params"][0].as_str().unwrap_or("");
				match blocks.get(hash) {
					Some(hex) => json!(hex),
					None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}}),
				}
			},
			"gettxout" => {
				let txid = Txid::from_str(call["params"][0].as_str().unwrap_or("")).ok();
				let vout = call["params"][1].as_u64().unwrap_or(0) as u32;
				let is_spent = txid.is_some_and(|t| spent.contains(&OutPoint::new(t, vout)));
				if is_spent { Value::Null } else { json!({"bestblock": chain.last().unwrap().1.to_string(), "confirmations": 1}) }
			},
			"getrawtransaction" => {
				let txid = Txid::from_str(call["params"][0].as_str().unwrap_or("")).ok();
				match txid.and_then(|t| tx_blocks.get(&t).map(|b| (t, b))) {
					Some((t, (bh, _))) => json!({"txid": t.to_string(), "blockhash": bh.to_string()}),
					None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such mempool or blockchain transaction"}}),
				}
			},
			"getblockheader" => {
				let bh = BlockHash::from_str(call["params"][0].as_str().unwrap_or("")).ok();
				match bh.and_then(|h| chain.iter().find(|(_, ch, _)| *ch == h)) {
					Some((height, hash, _)) => json!({
						"hash": hash.to_string(),
						"confirmations": (chain.len() as i64) - (*height as i64),
						"height": height,
						"mediantime": 1_700_000_000u64,
					}),
					None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}}),
				}
			},
			_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
		};
		json!({"id": id, "result": result, "error": null})
	}

	/// Warm index with a moved tip catches up in O(1) RPCs (and batches warm
	/// window tops when offline > BATCH_MOST blocks), while a cold full walk
	/// costs 2 RPCs per 64-block window rather than 3.
	#[test]
	fn windowed_search_warm_index_tip_advance_and_cold_walk_rpc_bounds() {
		let _serial = serial();
		use elements::hashes::Hash;
		let asset = AssetId::from_slice(&[0x21; 32]).unwrap();
		let absent = explicit_out(asset, 1, test_script(0x6f));

		let full = make_synthetic_chain(0, 721, BlockHash::all_zeros(), 11, &HashMap::new());
		let blocks: HashMap<String, String> = full.iter().map(|(_, h, hex)| (h.to_string(), hex.clone())).collect();
		let active_len = Arc::new(Mutex::new(301usize));
		let active_srv = active_len.clone();
		let full_srv = Arc::new(full.clone());
		let blocks_srv = Arc::new(blocks);
		let empty_spent = Arc::new(std::collections::HashSet::new());
		let empty_tx = Arc::new(HashMap::new());

		let (url, counts) = spawn_mock_rpc(move |call| {
			let len = *active_srv.lock().unwrap();
			mock_chain_answer(call, &full_srv[..len], &blocks_srv, &empty_spent, &empty_tx)
		});

		let open = || {
			gap();
			let c = ChainSource::new(&url, Some("u"), Some("p"), None);
			c.new_command();
			c
		};

		// 1. Cold full walk across 300 blocks (0..=300, 5 windows): <= 2*(300/64+1)+4 RPCs.
		*active_len.lock().unwrap() = 301;
		counts.lock().unwrap().0 = 0;
		counts.lock().unwrap().1.clear();
		let cold = open();
		assert!(cold.find_payment(&absent, 0).unwrap().is_none());
		let (cold_calls, _) = cold.calls();
		let cold_http = counts.lock().unwrap().0;
		let cold_bound = 2 * (300 / BATCH_MOST as u64 + 1) + 4;
		println!("cold walk 0..=300: calls={}, http={}, bound={}", cold_calls, cold_http, cold_bound);
		assert!(cold_calls <= cold_bound, "cold walk made {} RPCs (bound {} for 2 RPCs/window)", cold_calls, cold_bound);
		assert!(cold_http as u64 <= cold_bound, "cold walk made {} HTTP requests (bound {})", cold_http, cold_bound);

		// Keep rows covering 0..=300.
		let (kept_rows, _) = cold.seen_to_keep();
		assert_eq!(kept_rows.len(), 301);

		// 2. Warm index covering 0..=300, chain advances by 5 blocks to 305:
		//    must catch up in O(1) RPCs (<= 4 requests) and <= 5 blocks decoded.
		*active_len.lock().unwrap() = 306;
		counts.lock().unwrap().0 = 0;
		counts.lock().unwrap().1.clear();
		let warm5 = open();
		warm5.see_kept(&kept_rows);
		assert!(warm5.find_payment(&absent, 0).unwrap().is_none());
		let (warm5_calls, _) = warm5.calls();
		let warm5_http = counts.lock().unwrap().0;
		let warm5_dec = warm5.blocks_decoded();
		println!("warm index 0..=300 -> 305: calls={}, http={}, decoded={}", warm5_calls, warm5_http, warm5_dec);
		assert!(warm5_calls <= 4, "warm index +5 blocks made {} RPCs (expected <= 4)", warm5_calls);
		assert!(warm5_http <= 4, "warm index +5 blocks made {} HTTP requests (expected <= 4)", warm5_http);
		assert!(warm5_dec <= 5, "warm index +5 blocks decoded {} blocks (expected <= 5)", warm5_dec);

		// 3. Warm index covering 0..=640, chain advances by 80 blocks (> BATCH_MOST) to 720:
		//    warm window-top hashes are batched in ONE RPC rather than 10 sequential calls.
		*active_len.lock().unwrap() = 641;
		let seed_640 = open();
		assert!(seed_640.find_payment(&absent, 0).unwrap().is_none());
		let (kept_640, _) = seed_640.seen_to_keep();
		assert_eq!(kept_640.len(), 641);

		*active_len.lock().unwrap() = 721;
		counts.lock().unwrap().0 = 0;
		counts.lock().unwrap().1.clear();
		let warm80 = open();
		warm80.see_kept(&kept_640);
		assert!(warm80.find_payment(&absent, 0).unwrap().is_none());
		let (warm80_calls, _) = warm80.calls();
		let warm80_http = counts.lock().unwrap().0;
		let warm80_dec = warm80.blocks_decoded();
		println!("warm index 0..=640 -> 720: calls={}, http={}, decoded={}", warm80_calls, warm80_http, warm80_dec);
		// 1 look + 1 warm window-top batch + 2 cold windows * 2 RPCs = 6 RPCs (vs >= 14 unbatched).
		assert!(warm80_calls <= 8, "warm index +80 blocks made {} RPCs (expected <= 8)", warm80_calls);
		assert!(warm80_http <= 8, "warm index +80 blocks made {} HTTP requests (expected <= 8)", warm80_http);
		assert!(warm80_dec <= 80, "warm index +80 blocks decoded {} blocks (expected <= 80)", warm80_dec);
	}

	/// Deterministic mock-RPC proof of fresh early stop across every search
	/// method and warm-cache zero `getblockhash` / `getblock` RPCs without
	/// relying on `VIEW_FOR` wall-clock timing.
	#[test]
	fn windowed_search_early_stop_and_warm_cache_zero_rpcs_mock() {
		let _serial = serial();
		use elements::hashes::Hash;
		let asset = AssetId::from_slice(&[0x22; 32]).unwrap();
		let out1 = explicit_out(asset, 10_000, test_script(0x51));
		let out2 = explicit_out(asset, 20_000, test_script(0x52));
		let absent = explicit_out(asset, 30_000, test_script(0x5f));

		let watched_funding = spending_tx(
			&[(OutPoint::new(Txid::from_byte_array([0x31; 32]), 0), u32::MAX)],
			vec![explicit_out(asset, 5_000, test_script(0x50))],
		);
		let watched_op = OutPoint::new(watched_funding.txid(), 0);
		let pay1 = spending_tx(&[(watched_op, u32::MAX)], vec![out1.clone()]);
		let pay2_early = spending_tx(&[(OutPoint::new(Txid::from_byte_array([0x32; 32]), 0), u32::MAX)], vec![out2.clone()]);
		let pay2 = spending_tx(&[(OutPoint::new(Txid::from_byte_array([0x33; 32]), 0), u32::MAX)], vec![out2.clone()]);

		let mut extra: HashMap<u64, Vec<Transaction>> = HashMap::new();
		extra.insert(1, vec![watched_funding]);
		extra.insert(5, vec![pay1.clone(), pay2_early.clone()]);
		extra.insert(85, vec![pay2.clone()]);
		let chain = make_synthetic_chain(0, 301, BlockHash::all_zeros(), 21, &extra);
		let blocks: HashMap<String, String> = chain.iter().map(|(_, h, hex)| (h.to_string(), hex.clone())).collect();
		let mut spent = std::collections::HashSet::new();
		spent.insert(watched_op);
		let mut tx_blocks = HashMap::new();
		tx_blocks.insert(watched_op.txid, (chain[1].1, 1));

		let chain_srv = Arc::new(chain.clone());
		let blocks_srv = Arc::new(blocks);
		let spent_srv = Arc::new(spent);
		let tx_srv = Arc::new(tx_blocks);
		let (url, counts) = spawn_mock_rpc(move |call| {
			mock_chain_answer(call, &chain_srv, &blocks_srv, &spent_srv, &tx_srv)
		});

		let open = || {
			gap();
			let c = ChainSource::new(&url, Some("u"), Some("p"), None);
			c.new_command();
			c
		};

		// 1. spender early stop in window 1.
		let s_sp = open();
		assert_eq!(s_sp.spender(&watched_op, 1).unwrap().map(|(t, h)| (t.txid(), h)), Some((pay1.txid(), Some(5))));
		assert!(s_sp.blocks_decoded() <= BATCH_MOST as u64 + 1, "spender decoded {}", s_sp.blocks_decoded());

		// 2. find_payment early stop in window 1.
		let s_fp = open();
		assert_eq!(s_fp.find_payment(&out1, 1).unwrap().map(|(t, h)| (t.txid(), h)), Some((pay1.txid(), 5)));
		assert!(s_fp.blocks_decoded() <= BATCH_MOST as u64 + 1, "find_payment decoded {}", s_fp.blocks_decoded());

		// 3. find_payments stops in window 2 and respects per-output from_height.
		let s_fps = open();
		let res = s_fps.find_payments(&[(out1.clone(), 1), (out2.clone(), 70)]).unwrap();
		assert_eq!(res[0].as_ref().map(|(t, h)| (t.txid(), *h)), Some((pay1.txid(), 5)));
		assert_eq!(res[1].as_ref().map(|(t, h)| (t.txid(), *h)), Some((pay2.txid(), 85)));
		assert!(s_fps.blocks_decoded() <= 2 * BATCH_MOST as u64 + 2, "find_payments decoded {}", s_fps.blocks_decoded());

		// 4. scripts_seen stops in window 1.
		let s_ss = open();
		let set: BTreeSet<Script> = [test_script(0x51)].into();
		assert_eq!(s_ss.scripts_seen(&set, 1).unwrap(), set);
		assert!(s_ss.blocks_decoded() <= BATCH_MOST as u64 + 1, "scripts_seen decoded {}", s_ss.blocks_decoded());

		// 5. find_payment_after stops in window 1 above after.
		let s_fpa = open();
		let (got, top) = s_fpa.find_payment_after(&out2, 1, Some((70, chain[70].1))).unwrap();
		assert_eq!(got.map(|(t, h)| (t.txid(), h)), Some((pay2.txid(), 85)));
		assert_eq!(top, Some((70 + BATCH_MOST as u64, chain[70 + BATCH_MOST].1)));
		assert!(s_fpa.blocks_decoded() <= BATCH_MOST as u64 + 1, "find_payment_after decoded {}", s_fpa.blocks_decoded());

		// 6. Warm-cache 0 getblockhash / 0 getblock / 0 decodes, immune to VIEW_FOR wall-clock.
		let warm = open();
		assert!(warm.find_payment(&absent, 0).unwrap().is_none());
		warm.drop_view();
		assert_eq!(warm.tip().unwrap().hash, chain[300].1);
		counts.lock().unwrap().1.clear();
		let dec0 = warm.blocks_decoded();
		assert!(warm.find_payment(&absent, 0).unwrap().is_none());
		assert_eq!(warm.find_payments(&[(absent.clone(), 0), (absent.clone(), 70)]).unwrap(), vec![None, None]);
		assert_eq!(warm.find_payment_after(&absent, 0, Some((70, chain[70].1))).unwrap(), (None, Some((300, chain[300].1))));
		assert!(warm.scripts_seen(&[test_script(0x5f)].into(), 0).unwrap().is_empty());
		let method_counts = counts.lock().unwrap().1.clone();
		assert_eq!(method_counts.get("getblockhash").copied().unwrap_or(0), 0, "warm cache issued getblockhash RPCs: {:?}", method_counts);
		assert_eq!(method_counts.get("getblock").copied().unwrap_or(0), 0, "warm cache issued getblock RPCs: {:?}", method_counts);
		assert_eq!(warm.blocks_decoded() - dec0, 0, "warm cache decoded blocks");
	}

	/// Mid-search shortening below window 1 (`short_tip = 50 < 63`) and reorg
	/// onto a shorter fork (`short_tip = 50` Fork B) discard stale window-1
	/// results, search the true active fork, and return an honest `top`.
	#[test]
	fn windowed_search_shortening_below_window_and_shorter_fork_reorg() {
		let _serial = serial();
		use elements::hashes::Hash;
		let asset = AssetId::from_slice(&[0x23; 32]).unwrap();
		let out_a20 = explicit_out(asset, 10_000, test_script(0x41));
		let out_a55 = explicit_out(asset, 20_000, test_script(0x42));
		let out_b20 = explicit_out(asset, 30_000, test_script(0x43));
		let absent = explicit_out(asset, 40_000, test_script(0x4f));
		let mk_tx = |tag: u8, out: TxOut| spending_tx(&[(OutPoint::new(Txid::from_byte_array([tag; 32]), 0), u32::MAX)], vec![out]);
		let tx_a20 = mk_tx(0x41, out_a20.clone());
		let tx_a55 = mk_tx(0x42, out_a55.clone());
		let tx_b20 = mk_tx(0x43, out_b20.clone());

		let prefix = make_synthetic_chain(0, 11, BlockHash::all_zeros(), 31, &HashMap::new());
		let fork_prev = prefix.last().unwrap().1;
		let mut extra_a = HashMap::new();
		extra_a.insert(20, vec![tx_a20.clone()]);
		extra_a.insert(55, vec![tx_a55.clone()]);
		let mut fork_a = prefix.clone();
		fork_a.extend(make_synthetic_chain(11, 140, fork_prev, 32, &extra_a));

		let mut extra_b = HashMap::new();
		extra_b.insert(20, vec![tx_b20.clone()]);
		let mut fork_b_short = prefix.clone();
		fork_b_short.extend(make_synthetic_chain(11, 40, fork_prev, 33, &extra_b));
		assert_eq!(fork_b_short.last().unwrap().0, 50);

		let mut all_blocks = HashMap::new();
		for chain in [&fork_a, &fork_b_short] {
			for (_, h, hex) in chain {
				all_blocks.insert(h.to_string(), hex.clone());
			}
		}

		#[derive(Clone)]
		struct SwitchState {
			first: Vec<(u64, BlockHash, String)>,
			second: Vec<(u64, BlockHash, String)>,
			trigger: u64,
			switched: bool,
		}

		let st = Arc::new(Mutex::new(SwitchState {
			first: fork_a.clone(),
			second: fork_a[..=50].to_vec(),
			trigger: BATCH_MOST as u64,
			switched: false,
		}));
		let st_srv = st.clone();
		let blocks_srv = Arc::new(all_blocks);
		let empty_spent = Arc::new(std::collections::HashSet::new());
		let empty_tx = Arc::new(HashMap::new());

		let (url, _) = spawn_mock_rpc(move |call| {
			let method = call["method"].as_str().unwrap_or("");
			if method == "getblockhash" {
				let h = call["params"][0].as_u64().unwrap_or(u64::MAX);
				let mut s = st_srv.lock().unwrap();
				if h >= s.trigger {
					s.switched = true;
				}
			}
			let s = st_srv.lock().unwrap();
			let active = if s.switched { &s.second } else { &s.first };
			mock_chain_answer(call, active, &blocks_srv, &empty_spent, &empty_tx)
		});

		let fresh = || {
			gap();
			let c = ChainSource::new(&url, Some("u"), Some("p"), None);
			c.new_command();
			c
		};

		// 1. Pure shortening below window 1 (short_tip = 50 < 63):
		//    orphaned out_a55 from window 1 must be discarded, top must be 50.
		*st.lock().unwrap() = SwitchState {
			first: fork_a.clone(),
			second: fork_a[..=50].to_vec(),
			trigger: BATCH_MOST as u64,
			switched: false,
		};
		let c1 = fresh();
		let res1 = c1.find_payments(&[(out_a55.clone(), 0), (absent.clone(), 0)]).unwrap();
		assert_eq!(res1, vec![None, None], "orphaned output at height 55 must be discarded when chain shortens to 50");

		*st.lock().unwrap() = SwitchState {
			first: fork_a.clone(),
			second: fork_a[..=50].to_vec(),
			trigger: BATCH_MOST as u64,
			switched: false,
		};
		let c1b = fresh();
		let (found1b, top1b) = c1b.find_payment_after(&absent, 0, None).unwrap();
		assert!(found1b.is_none());
		assert_eq!(top1b, Some((50, fork_a[50].1)), "top must reflect shortened tip 50, not orphaned 63");

		// 2. Reorg onto shorter Fork B (short_tip = 50, out_b20 at B_20):
		//    stale Fork A out_a20 discarded, out_b20 found, top is (50, B_50).
		*st.lock().unwrap() = SwitchState {
			first: fork_a.clone(),
			second: fork_b_short.clone(),
			trigger: BATCH_MOST as u64,
			switched: false,
		};
		let c2 = fresh();
		let res2 = c2.find_payments(&[(out_a20.clone(), 0), (out_b20.clone(), 0)]).unwrap();
		assert_eq!(res2[0], None, "orphaned Fork A output at height 20 must be discarded");
		assert_eq!(res2[1].as_ref().map(|(t, h)| (t.txid(), *h)), Some((tx_b20.txid(), 20)), "Fork B output at B_20 must be found");

		*st.lock().unwrap() = SwitchState {
			first: fork_a.clone(),
			second: fork_b_short.clone(),
			trigger: BATCH_MOST as u64,
			switched: false,
		};
		let c2b = fresh();
		let (found2b, top2b) = c2b.find_payment_after(&out_b20, 0, None).unwrap();
		assert_eq!(found2b.map(|(t, h)| (t.txid(), h)), Some((tx_b20.txid(), 20)));
		assert_eq!(top2b, Some((50, fork_b_short[50].1)), "top must be Fork B tip at height 50");

		// 3. Mid-search shortening inside window 2 (short_tip = 90) drops stale view
		//    so the next tip() call within VIEW_FOR sees 90, not stale 150.
		*st.lock().unwrap() = SwitchState {
			first: fork_a.clone(),
			second: fork_a[..=90].to_vec(),
			trigger: BATCH_MOST as u64,
			switched: false,
		};
		let c3 = fresh();
		let (found3, top3) = c3.find_payment_after(&absent, 0, None).unwrap();
		assert!(found3.is_none());
		assert_eq!(top3, Some((90, fork_a[90].1)));
		assert_eq!(c3.tip().unwrap().height, 90, "stale view must be dropped after mid-search shortening");
	}

	/// `find_payment_after` drops a stale view before falling back to a full
	/// search when a warm-cache mid-view reorg occurs between `tip()` and
	/// `block_hash(h)` (for `h == tip`) or on `AnchorMismatch`.
	#[test]
	fn find_payment_after_drops_stale_view_on_warm_mid_view_reorg() {
		let _serial = serial();
		use elements::hashes::Hash;
		let asset = AssetId::from_slice(&[0x24; 32]).unwrap();
		let out_b60 = explicit_out(asset, 50_000, test_script(0x31));
		let out_b160 = explicit_out(asset, 60_000, test_script(0x32));
		let absent = explicit_out(asset, 70_000, test_script(0x3f));
		let mk_tx = |tag: u8, out: TxOut| spending_tx(&[(OutPoint::new(Txid::from_byte_array([tag; 32]), 0), u32::MAX)], vec![out]);
		let tx_b60 = mk_tx(0x51, out_b60.clone());
		let tx_b160 = mk_tx(0x52, out_b160.clone());

		let prefix = make_synthetic_chain(0, 11, BlockHash::all_zeros(), 41, &HashMap::new());
		let fork_prev = prefix.last().unwrap().1;
		let mut fork_a = prefix.clone();
		fork_a.extend(make_synthetic_chain(11, 140, fork_prev, 42, &HashMap::new()));

		let mut extra_b = HashMap::new();
		extra_b.insert(60, vec![tx_b60.clone()]);
		extra_b.insert(160, vec![tx_b160.clone()]);
		let mut fork_b = prefix.clone();
		fork_b.extend(make_synthetic_chain(11, 170, fork_prev, 43, &extra_b));

		let mut all_blocks = HashMap::new();
		for chain in [&fork_a, &fork_b] {
			for (_, h, hex) in chain {
				all_blocks.insert(h.to_string(), hex.clone());
			}
		}

		struct FlipState {
			first: Vec<(u64, BlockHash, String)>,
			second: Vec<(u64, BlockHash, String)>,
			flip_after_info: bool,
			flipped: bool,
		}
		let st = Arc::new(Mutex::new(FlipState {
			first: fork_a[..=100].to_vec(),
			second: fork_b[..=100].to_vec(),
			flip_after_info: false,
			flipped: false,
		}));
		let st_srv = st.clone();
		let blocks_srv = Arc::new(all_blocks);
		let empty_spent = Arc::new(std::collections::HashSet::new());
		let empty_tx = Arc::new(HashMap::new());

		let (url, _) = spawn_mock_rpc(move |call| {
			let method = call["method"].as_str().unwrap_or("");
			let resp = {
				let s = st_srv.lock().unwrap();
				let active = if s.flipped { &s.second } else { &s.first };
				mock_chain_answer(call, active, &blocks_srv, &empty_spent, &empty_tx)
			};
			if method == "getblockchaininfo" {
				let mut s = st_srv.lock().unwrap();
				if s.flip_after_info && !s.flipped {
					s.flipped = true;
				}
			}
			resp
		});

		// Case 1: h == tip (100), warm Memo::seen loaded via see_kept holds A_0..=A_100;
		// node flips to Fork B (height 100, out_b60 at B_60) between tip() and block_hash(100).
		let seed = ChainSource::new(&url, Some("u"), Some("p"), None);
		gap();
		seed.new_command();
		assert!(seed.find_payment(&absent, 0).unwrap().is_none());
		let (kept_a, _) = seed.seen_to_keep();
		assert_eq!(kept_a.len(), 101);
		{
			let mut s = st.lock().unwrap();
			s.flip_after_info = true;
			s.flipped = false;
		}
		let c1 = ChainSource::new(&url, Some("u"), Some("p"), None);
		c1.see_kept(&kept_a);
		gap();
		c1.new_command();
		let (found1, top1) = c1.find_payment_after(&out_b60, 0, Some((100, fork_a[100].1))).unwrap();
		assert_eq!(found1.map(|(t, h)| (t.txid(), h)), Some((tx_b60.txid(), 60)),
			"drop_view() must run on h == tip mismatch so Fork B is searched instead of warm dead Fork A");
		assert_eq!(top1, Some((63, fork_b[63].1)), "top must be on Fork B");

		// Case 2: AnchorMismatch mid-view reorg when hi < tip.height (after = 40,
		// stale tip = 150 on Fork A, true tip = 180 on Fork B with payment at B_160).
		*st.lock().unwrap() = FlipState {
			first: fork_a.clone(),
			second: fork_b.clone(),
			flip_after_info: true,
			flipped: false,
		};
		let c2 = ChainSource::new(&url, Some("u"), Some("p"), None);
		gap();
		c2.new_command();
		let (found2, top2) = c2.find_payment_after(&out_b160, 0, Some((40, fork_a[40].1))).unwrap();
		assert_eq!(found2.map(|(t, h)| (t.txid(), h)), Some((tx_b160.txid(), 160)),
			"drop_view() must run on AnchorMismatch so fallback refreshes tip to 180 and finds payment at B_160");
		assert_eq!(top2, Some((180, fork_b[180].1)), "fallback top must reach Fork B's true tip 180");
	}

	/// `cached_seen_range` rejects corrupt `BlockSeen` entries with wrong
	/// `height` or a `prev` self-loop, and `seen_range` treats them as cache
	/// misses so `see_blocks` re-reads and overwrites them cleanly from RPC.
	#[test]
	fn seen_range_rejects_corrupt_height_and_prev_cycle() {
		let _serial = serial();
		use elements::hashes::Hash;
		let chain = make_synthetic_chain(0, 81, BlockHash::all_zeros(), 51, &HashMap::new());
		let blocks: HashMap<String, String> = chain.iter().map(|(_, h, hex)| (h.to_string(), hex.clone())).collect();
		let chain_srv = Arc::new(chain.clone());
		let blocks_srv = Arc::new(blocks);
		let empty_spent = Arc::new(std::collections::HashSet::new());
		let empty_tx = Arc::new(HashMap::new());
		let (url, _) = spawn_mock_rpc(move |call| {
			mock_chain_answer(call, &chain_srv, &blocks_srv, &empty_spent, &empty_tx)
		});

		let c = ChainSource::new(&url, Some("u"), Some("p"), None);
		gap();
		c.new_command();
		let initial = c.seen_range(0, 80).unwrap();
		assert_eq!(initial.len(), 81);

		// Subcase 1: Corrupt height at block 50 (height = 999 instead of 50).
		let h50 = chain[50].1;
		let h49 = chain[49].1;
		let _ = c.seen_to_keep();
		{
			let mut m = c.memo.lock().unwrap();
			m.seen.insert(h50, Arc::new(BlockSeen {
				prev: h49,
				height: 999,
				pays: vec![].into(),
				spends: vec![].into(),
			}));
			m.seen_max_height = Some(999);
		}
		assert!(c.cached_seen_range(0, 80, chain[80].1).is_none(), "cached_seen_range must reject wrong height");
		let repaired1 = c.seen_range(0, 80).unwrap();
		assert_eq!(repaired1.len(), 81);
		assert_eq!(repaired1[50].1, h50);
		assert_eq!(repaired1[50].2.height, 50, "seen_range must re-read and heal corrupt height");
		assert_eq!(c.memo.lock().unwrap().seen.get(&h50).unwrap().height, 50);
		assert_eq!(c.memo.lock().unwrap().seen_max_height, Some(80), "seen_max_height must recompute after corrupt overwrite");
		let (requeued, _) = c.seen_to_keep();
		assert!(requeued.iter().any(|r| r.hash == h50 && r.height == 50), "healed row must be re-queued for store persistence");

		// Subcase 2: Corrupt prev self-loop at block 50 (prev == h50) & SeenRow::seen() rejection.
		let bad_row = SeenRow { hash: h50, height: 999, prev: h50, pays: vec![], spends: vec![] };
		assert!(bad_row.seen().is_none(), "SeenRow::seen must reject self-looping prev == hash");
		{
			let mut m = c.memo.lock().unwrap();
			m.seen.insert(h50, Arc::new(BlockSeen {
				prev: h50,
				height: 50,
				pays: vec![].into(),
				spends: vec![].into(),
			}));
		}
		assert!(c.cached_seen_range(0, 80, chain[80].1).is_none(), "cached_seen_range must reject prev self-loop");
		let repaired2 = c.seen_range(0, 80).unwrap();
		assert_eq!(repaired2.len(), 81);
		assert_eq!(repaired2[50].2.prev, h49, "seen_range must re-read and heal prev self-loop");
		assert_eq!(c.memo.lock().unwrap().seen.get(&h50).unwrap().prev, h49);
	}

	#[test]
	fn sparse_tail_cache_does_not_trigger_catch_up_or_defeat_early_stop() {
		let _serial = serial();
		use elements::hashes::Hash;
		let asset = AssetId::from_slice(&[0x55; 32]).unwrap();
		let pay_out = explicit_out(asset, 5000, test_script(0x56));
		let tx = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![],
			output: vec![pay_out.clone()],
		};
		let mut extra = HashMap::new();
		extra.insert(5u64, vec![tx.clone()]);
		let chain = make_synthetic_chain(0, 260, BlockHash::all_zeros(), 61, &extra);
		let blocks: HashMap<String, String> = chain.iter().map(|(_, h, hex)| (h.to_string(), hex.clone())).collect();
		let chain_srv = Arc::new(chain.clone());
		let blocks_srv = Arc::new(blocks);
		let empty_spent = Arc::new(std::collections::HashSet::new());
		let empty_tx = Arc::new(HashMap::new());
		let (url, _) = spawn_mock_rpc(move |call| {
			mock_chain_answer(call, &chain_srv, &blocks_srv, &empty_spent, &empty_tx)
		});

		let c = ChainSource::new(&url, Some("u"), Some("p"), None);
		// Simulate carry_scanned populating only 1 tail block near tip (height 258).
		{
			let mut m = c.memo.lock().unwrap();
			let b258 = BlockSeen { prev: chain[257].1, height: 258, pays: vec![].into(), spends: vec![].into() };
			m.seen.insert(chain[258].1, Arc::new(b258));
			m.seen_max_height = Some(258);
		}
		gap();
		c.new_command();
		let d0 = c.blocks_decoded();
		let found = c.find_payment(&pay_out, 0).unwrap();
		let decoded = c.blocks_decoded() - d0;
		assert_eq!(found.map(|(t, h)| (t.txid(), h)), Some((tx.txid(), 5)));
		assert!(decoded <= BATCH_MOST as u64 + 1, "sparse tail must not trigger top catch-up: decoded {} blocks", decoded);
		assert!(!c.memo.lock().unwrap().seen.contains_key(&chain[259].1), "tip block must not be fetched when match is in window 1");
	}

	/// Issue #780: a board spent thousands of blocks below the tip has its
	/// spender looked for within a reach of blocks, never every block to the
	/// tip. A spender in the reach is found as the whole search finds it; one
	/// far above it is not looked for, and the search says it was cut short
	/// having read the reach alone; an unspent output reads no block; and a
	/// reach that covers the tip answers as the whole search does.
	#[test]
	fn a_search_within_a_reach_reads_no_block_above_it() {
		let _serial = serial();
		use elements::hashes::Hash;
		let asset = AssetId::from_slice(&[0x23; 32]).unwrap();
		let funding = |k: u8, value: u64, script: u8| spending_tx(&[(OutPoint::new(Txid::from_byte_array([k; 32]), 0), u32::MAX)],
			vec![explicit_out(asset, value, test_script(script))]);
		// Three boards at height 100: one spent at 150, in reach; one spent
		// at 5,000, far above it; one unspent. And an output spent by no
		// transaction of the chain (a spend the node holds nowhere).
		let near_board = funding(0x41, 50_000, 0x61);
		let far_board = funding(0x42, 60_000, 0x62);
		let standing_board = funding(0x43, 70_000, 0x63);
		let ghost_board = funding(0x44, 80_000, 0x64);
		let (near_op, far_op) = (OutPoint::new(near_board.txid(), 0), OutPoint::new(far_board.txid(), 0));
		let (standing_op, ghost_op) = (OutPoint::new(standing_board.txid(), 0), OutPoint::new(ghost_board.txid(), 0));
		let near_spend = spending_tx(&[(near_op, u32::MAX)], vec![explicit_out(asset, 49_000, test_script(0x71))]);
		let far_spend = spending_tx(&[(far_op, u32::MAX)], vec![explicit_out(asset, 59_000, test_script(0x72))]);
		let never_paid = explicit_out(asset, 1, test_script(0x7f));

		let mut extra: HashMap<u64, Vec<Transaction>> = HashMap::new();
		extra.insert(100, vec![near_board.clone(), far_board.clone(), standing_board.clone(), ghost_board.clone()]);
		extra.insert(150, vec![near_spend.clone()]);
		extra.insert(5_000, vec![far_spend.clone()]);
		let chain = make_synthetic_chain(0, 6_001, BlockHash::all_zeros(), 17, &extra);
		let tip = chain.last().unwrap().0;
		let blocks: HashMap<String, String> = chain.iter().map(|(_, h, hex)| (h.to_string(), hex.clone())).collect();
		let height_of: HashMap<String, u64> = chain.iter().map(|(h, hash, _)| (hash.to_string(), *h)).collect();
		let mut tx_blocks: HashMap<Txid, (BlockHash, u64)> = HashMap::new();
		for (h, txs) in &extra {
			for t in txs {
				tx_blocks.insert(t.txid(), (chain[*h as usize].1, *h));
			}
		}
		let spent: std::collections::HashSet<OutPoint> = [near_op, far_op, ghost_op].into_iter().collect();
		// The highest block any request named, by height or by hash.
		let top_read = Arc::new(AtomicU64::new(0));
		let (chain_srv, top_srv) = (Arc::new(chain.clone()), top_read.clone());
		let (url, counts) = spawn_mock_rpc(move |call| {
			let named = match call["method"].as_str() {
				Some("getblockhash") => call["params"][0].as_u64(),
				Some("getblock") => call["params"][0].as_str().and_then(|h| height_of.get(h).copied()),
				_ => None,
			};
			if let Some(h) = named {
				top_srv.fetch_max(h, Ordering::SeqCst);
			}
			mock_chain_answer(call, &chain_srv, &blocks, &spent, &tx_blocks)
		});
		let open = || {
			gap();
			counts.lock().unwrap().1.clear();
			top_read.store(0, Ordering::SeqCst);
			let c = ChainSource::new(&url, Some("u"), Some("p"), None);
			c.new_command();
			c
		};
		let asked = |m: &str| counts.lock().unwrap().1.get(m).copied().unwrap_or(0);
		const REACH: u64 = 512;

		// In reach: found in the first window above the board, as the whole
		// search finds it, nothing above that window read.
		let c = open();
		match c.spender_within(&near_op, 0, REACH).unwrap() {
			Search::Found((t, h)) => assert_eq!((t.txid(), h), (near_spend.txid(), Some(150))),
			other => panic!("the spender in reach is found: {:?}", other),
		}
		assert!(top_read.load(Ordering::SeqCst) < 100 + BATCH_MOST as u64, "read above the window holding the spend: {}", top_read.load(Ordering::SeqCst));
		assert_eq!(c.spender(&near_op, 0).unwrap().map(|(t, h)| (t.txid(), h)), Some((near_spend.txid(), Some(150))));

		// Far above the reach: cut short at the reach's top, having read its
		// blocks and none above them, nowhere near the tip.
		let c = open();
		match c.spender_within(&far_op, 0, REACH).unwrap() {
			Search::CutShort { to } => assert_eq!(to, 100 + REACH - 1),
			other => panic!("a spender above the reach is not looked for: {:?}", other),
		}
		assert_eq!(top_read.load(Ordering::SeqCst), 100 + REACH - 1, "the reach's blocks are read, none above them");
		assert!(c.blocks_decoded() <= REACH, "decoded {} blocks for a reach of {}", c.blocks_decoded(), REACH);
		assert!(asked("getblock") as u64 <= REACH, "{} getblock for a reach of {}", asked("getblock"), REACH);
		// The same search, warm, reads no block again.
		let before = asked("getblock");
		assert!(matches!(c.spender_within(&far_op, 0, REACH).unwrap(), Search::CutShort { to } if to == 100 + REACH - 1));
		assert_eq!(asked("getblock"), before, "a warm search within its reach reads no block again");

		// The whole search still finds it (what an exit reads), and a reach
		// covering the tip answers as it does.
		let c = open();
		assert_eq!(c.spender(&far_op, 0).unwrap().map(|(t, h)| (t.txid(), h)), Some((far_spend.txid(), Some(5_000))));
		match c.spender_within(&far_op, 0, tip).unwrap() {
			Search::Found((t, h)) => assert_eq!((t.txid(), h), (far_spend.txid(), Some(5_000))),
			other => panic!("a reach covering the spend finds it: {:?}", other),
		}
		// Once every block to the tip is known, a search within a reach is
		// answered from them with no request, cut at its reach: the spend
		// at 5,000 among them is not taken.
		assert!(c.find_payment(&never_paid, 100).unwrap().is_none());
		let before = (asked("getblock"), asked("getblockhash"));
		assert!(matches!(c.spender_within(&far_op, 0, REACH).unwrap(), Search::CutShort { to } if to == 100 + REACH - 1));
		assert!(matches!(c.find_payment_within(&far_spend.output[0], 100, REACH).unwrap(), Search::CutShort { to } if to == 100 + REACH - 1));
		assert_eq!((asked("getblock"), asked("getblockhash")), before);

		// Unspent: no block read at all.
		let c = open();
		assert!(matches!(c.spender_within(&standing_op, 0, REACH).unwrap(), Search::Absent));
		assert_eq!((asked("getblock"), asked("getblockhash")), (0, 0), "an unspent output reads no block");

		// Spent by nothing the chain holds: cut short within a reach below
		// the tip, absent for one that reaches it.
		let c = open();
		assert!(matches!(c.spender_within(&ghost_op, 0, REACH).unwrap(), Search::CutShort { .. }));
		assert!(matches!(c.spender_within(&ghost_op, 0, 10 * tip).unwrap(), Search::Absent));

		// A payment: found in reach, cut short past it, absent when the
		// reach covers the tip.
		let c = open();
		match c.find_payment_within(&near_spend.output[0], 100, REACH).unwrap() {
			Search::Found((t, h)) => assert_eq!((t.txid(), h), (near_spend.txid(), 150)),
			other => panic!("the payment in reach is found: {:?}", other),
		}
		let c = open();
		assert!(matches!(c.find_payment_within(&far_spend.output[0], 100, REACH).unwrap(), Search::CutShort { to } if to == 100 + REACH - 1));
		assert_eq!(top_read.load(Ordering::SeqCst), 100 + REACH - 1);
		assert!(matches!(c.find_payment_within(&never_paid, 100, tip).unwrap(), Search::Absent));
	}

	/// Issue #780: a search within a reach whose top lies in the tail a warm
	/// index catches up (the index kept to 360, the tip at 400 since, the
	/// reach ending at 379) reads the tail up to its top alone: no block
	/// above it is asked for, by its height or by its hash, and what the
	/// reach holds is found as before.
	#[test]
	fn a_warm_tail_crossing_the_reach_reads_no_block_above_it() {
		let _serial = serial();
		use elements::hashes::Hash;
		let asset = AssetId::from_slice(&[0x24; 32]).unwrap();
		let funding = |k: u8, script: u8| spending_tx(&[(OutPoint::new(Txid::from_byte_array([k; 32]), 0), u32::MAX)],
			vec![explicit_out(asset, 10_000, test_script(script))]);
		// Two outputs made at 100: one spent at 370, in the tail below the
		// reach's top; one at 390, in the tail above it.
		let near_fund = funding(0x45, 0x65);
		let far_fund = funding(0x46, 0x66);
		let (near_op, far_op) = (OutPoint::new(near_fund.txid(), 0), OutPoint::new(far_fund.txid(), 0));
		let near_spend = spending_tx(&[(near_op, u32::MAX)], vec![explicit_out(asset, 9_000, test_script(0x75))]);
		let far_spend = spending_tx(&[(far_op, u32::MAX)], vec![explicit_out(asset, 9_000, test_script(0x76))]);
		let absent = explicit_out(asset, 1, test_script(0x7e));
		let mut extra: HashMap<u64, Vec<Transaction>> = HashMap::new();
		extra.insert(100, vec![near_fund.clone(), far_fund.clone()]);
		extra.insert(370, vec![near_spend.clone()]);
		extra.insert(390, vec![far_spend.clone()]);
		let full = make_synthetic_chain(0, 401, BlockHash::all_zeros(), 23, &extra);
		let blocks: HashMap<String, String> = full.iter().map(|(_, h, hex)| (h.to_string(), hex.clone())).collect();
		let height_of: HashMap<String, u64> = full.iter().map(|(h, hash, _)| (hash.to_string(), *h)).collect();
		let mut tx_blocks: HashMap<Txid, (BlockHash, u64)> = HashMap::new();
		for (h, txs) in &extra {
			for t in txs {
				tx_blocks.insert(t.txid(), (full[*h as usize].1, *h));
			}
		}
		let spent: std::collections::HashSet<OutPoint> = [near_op, far_op].into_iter().collect();
		let active_len = Arc::new(Mutex::new(361usize));
		let top_read = Arc::new(AtomicU64::new(0));
		let (active_srv, full_srv, top_srv) = (active_len.clone(), Arc::new(full.clone()), top_read.clone());
		let (url, counts) = spawn_mock_rpc(move |call| {
			let len = *active_srv.lock().unwrap();
			let named = match call["method"].as_str() {
				Some("getblockhash") => call["params"][0].as_u64(),
				Some("getblock") => call["params"][0].as_str().and_then(|h| height_of.get(h).copied()),
				_ => None,
			};
			if let Some(h) = named {
				top_srv.fetch_max(h, Ordering::SeqCst);
			}
			mock_chain_answer(call, &full_srv[..len], &blocks, &spent, &tx_blocks)
		});
		let open = || {
			gap();
			let c = ChainSource::new(&url, Some("u"), Some("p"), None);
			c.new_command();
			c
		};

		// The index kept from a walk of 0..=360, the tip then.
		let seed = open();
		assert!(seed.find_payment(&absent, 0).unwrap().is_none());
		let (kept, _) = seed.seen_to_keep();
		assert_eq!(kept.len(), 361);

		// The tip at 400 since: the tail a warm index catches up starts at
		// 337, below each reach's top, 379, and runs to the tip above it.
		*active_len.lock().unwrap() = 401;
		const TOP: u64 = 379;
		let warm = || {
			let c = open();
			c.see_kept(&kept);
			counts.lock().unwrap().1.clear();
			top_read.store(0, Ordering::SeqCst);
			c
		};
		let asked = |m: &str| counts.lock().unwrap().1.get(m).copied().unwrap_or(0) as u64;

		// A payment above the reach's top: cut short at it, the tail read
		// up to it and no further, the kept index read again for nothing.
		let c = warm();
		assert!(matches!(c.find_payment_within(&far_spend.output[0], 0, TOP + 1).unwrap(), Search::CutShort { to } if to == TOP));
		assert_eq!(top_read.load(Ordering::SeqCst), TOP, "the tail is read to the reach's top, no block above it");
		assert!(asked("getblock") <= TOP - 360, "{} blocks read for the {} of the tail above the index", asked("getblock"), TOP - 360);

		// A spender above it, the same (tail plus the base transaction's own block).
		let c = warm();
		assert!(matches!(c.spender_within(&far_op, 0, TOP - 100 + 1).unwrap(), Search::CutShort { to } if to == TOP));
		assert_eq!(top_read.load(Ordering::SeqCst), TOP, "the tail is read to the reach's top, no block above it");
		assert!(asked("getblock") <= TOP - 360 + 1);

		// What the tail holds below the reach's top is found, nothing above
		// the top read.
		let c = warm();
		match c.find_payment_within(&near_spend.output[0], 0, TOP + 1).unwrap() {
			Search::Found((t, h)) => assert_eq!((t.txid(), h), (near_spend.txid(), 370)),
			other => panic!("the payment below the reach's top is found: {:?}", other),
		}
		assert!(top_read.load(Ordering::SeqCst) <= TOP, "read up to {}", top_read.load(Ordering::SeqCst));
		let c = warm();
		match c.spender_within(&near_op, 0, TOP - 100 + 1).unwrap() {
			Search::Found((t, h)) => assert_eq!((t.txid(), h), (near_spend.txid(), Some(370))),
			other => panic!("the spender below the reach's top is found: {:?}", other),
		}
		assert!(top_read.load(Ordering::SeqCst) <= TOP, "read up to {}", top_read.load(Ordering::SeqCst));

		// A reach to the tip catches the whole tail up, as ever, and finds
		// what is above 379.
		let c = warm();
		assert_eq!(c.spender(&far_op, 0).unwrap().map(|(t, h)| (t.txid(), h)), Some((far_spend.txid(), Some(390))));
		assert_eq!(top_read.load(Ordering::SeqCst), 400);
	}

	/// Offline unit test for #836 and `Memo::named` verification:
	/// - valid blocks, headers, and transactions are accepted and cached;
	/// - mismatched hashes, tampered tx bodies, CVE-2012-2459 duplicated-tail
	///   merkle trees, invalid hex, corrupt bytes, and non-string JSON are
	///   refused without poisoning `Memo::named`, `Memo::prefetched`, or
	///   `Memo::seen`;
	/// - a subsequent retry with the genuine response succeeds cleanly;
	/// - `see_blocks` refuses a valid block whose `header.height` disagrees
	///   with the requested height and does not insert it into `Memo::seen`.
	#[test]
	fn named_reads_refuse_forged_or_corrupt_answers_without_poisoning_cache() {
		use elements::hashes::Hash;
		let _serial = serial();

		let mk_tx = |tag: u8| Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
				script_sig: Script::from(vec![0x01, tag]),
				sequence: elements::Sequence::MAX,
				..Default::default()
			}],
			output: vec![TxOut::default()],
		};
		let tx0 = mk_tx(10);
		let tx1 = mk_tx(11);

		let mut extra = HashMap::new();
		extra.insert(1u64, vec![tx0.clone(), tx1.clone()]);
		let chain_blocks = make_synthetic_chain(0, 3, BlockHash::all_zeros(), 7, &extra);
		let (h0, hash0, hex0) = &chain_blocks[0];
		let (h1, hash1, hex1) = &chain_blocks[1];
		let (h2, hash2, hex2) = &chain_blocks[2];
		assert_eq!((*h0, *h1, *h2), (0, 1, 2));

		let block1: Block = elements::encode::deserialize(&unhex(hex1).unwrap()).unwrap();
		assert_eq!(block1.txdata.len(), 3, "coinbase + 2 extra txs for odd-tail merkle test");
		let mut tampered_block1 = block1.clone();
		tampered_block1.txdata.pop();
		let tampered_hex1 = elements::encode::serialize_hex(&tampered_block1);

		let mut mutated_block1 = block1.clone();
		mutated_block1.txdata.push(block1.txdata[2].clone());
		assert_eq!(mutated_block1.block_hash(), *hash1);
		let mutated_hex1 = elements::encode::serialize_hex(&mutated_block1);

		let hdr1_hex = hex(&elements::encode::serialize(&block1.header));
		let block2: Block = elements::encode::deserialize(&unhex(hex2).unwrap()).unwrap();
		let hdr2_hex = hex(&elements::encode::serialize(&block2.header));
		let tx0_hex = hex(&elements::encode::serialize(&tx0));
		let tx1_hex = hex(&elements::encode::serialize(&tx1));

		#[derive(Clone)]
		struct FakeReplies {
			block1: Value,
			header1: Value,
			header1_verbose_hash: Option<Value>,
			tx0: Value,
			hash_at_1: Value,
		}
		let replies = Arc::new(Mutex::new(FakeReplies {
			block1: json!(hex1),
			header1: json!(hdr1_hex),
			header1_verbose_hash: Some(json!(hash1.to_string())),
			tx0: json!(tx0_hex),
			hash_at_1: json!(hash1.to_string()),
		}));
		let r_srv = replies.clone();
		let (h0_s, h1_s, h2_s) = (hash0.to_string(), hash1.to_string(), hash2.to_string());
		let (h0_srv, h1_srv, h2_srv) = (h0_s.clone(), h1_s.clone(), h2_s.clone());
		let (hex0_s, hex2_s, hdr2_srv) = (hex0.clone(), hex2.clone(), hdr2_hex.clone());
		let tx0_id = tx0.txid().to_string();
		let tx0_id_srv = tx0_id.clone();
		let (url, _) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let method = call["method"].as_str().unwrap_or("");
			let r = r_srv.lock().unwrap().clone();
			let res = match method {
				"getblockchaininfo" => json!({
					"chain": "elementsregtest", "blocks": 2, "headers": 2,
					"bestblockhash": h2_srv, "mediantime": 1_800_000_000u64, "initialblockdownload": false,
				}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!([]),
				"getblockhash" => match call["params"][0].as_u64() {
					Some(0) => json!(h0_srv),
					Some(1) => r.hash_at_1,
					Some(2) => json!(h2_srv),
					_ => return json!({"id": id, "result": null, "error": {"code": -8, "message": "out of range"}}),
				},
				"getblock" => {
					let q = call["params"][0].as_str().unwrap_or("");
					if q == h0_srv { json!(hex0_s) }
					else if q == h1_srv { r.block1 }
					else if q == h2_srv { json!(hex2_s) }
					else { return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}}) }
				},
				"getblockheader" => {
					let q = call["params"][0].as_str().unwrap_or("");
					if call["params"][1] == json!(false) {
						if q == h1_srv { r.header1 } else { json!(hdr2_srv) }
					} else {
						let mut v = json!({"confirmations": 1, "height": 1, "mediantime": 1_800_000_000u64, "poscertified": true});
						if q == h1_srv {
							if let Some(h) = r.header1_verbose_hash {
								v["hash"] = h;
							}
						} else {
							v["hash"] = json!(q);
						}
						v
					}
				},
				"getrawtransaction" => {
					if call["params"][0].as_str() == Some(tx0_id_srv.as_str()) {
						r.tx0
					} else {
						return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such transaction"}});
					}
				},
				_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
			};
			json!({"id": id, "result": res, "error": null})
		});

		let block_key = ChainSource::read_key("getblock", &[json!(h1_s), json!(0)]);
		let header_key = ChainSource::read_key("getblockheader", &[json!(h1_s), json!(false)]);
		let tx_key = ChainSource::read_key("getrawtransaction", &[json!(tx0_id)]);

		// 1. Every invalid block response is refused and leaves Memo::named and Memo::seen clean.
		let bad_blocks: Vec<(&str, Value)> = vec![
			("wrong block hash", json!(hex2)),
			("tampered tx body", json!(tampered_hex1)),
			("cve-2012-2459 duplicated tail", json!(mutated_hex1)),
			("non-string json", json!(12345)),
			("invalid hex", json!("zzzz")),
			("corrupt block bytes", json!("deadbeef")),
		];
		let c = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		for (label, bad) in bad_blocks {
			replies.lock().unwrap().block1 = bad;
			assert!(c.raw_block(hash1).is_err(), "{label}: raw_block must refuse");
			assert!(!c.memo.lock().unwrap().named.contains_key(&block_key), "{label}: must not poison named");
			assert!(!c.memo.lock().unwrap().seen.contains_key(hash1), "{label}: must not poison seen");
		}
		// Prefetched batch with forged block must not poison named or leave stale prefetched entries.
		replies.lock().unwrap().block1 = json!(mutated_hex1);
		c.read_ahead(vec![
			("getblock".into(), vec![json!(h0_s), json!(0)]),
			("getblock".into(), vec![json!(h1_s), json!(0)]),
		]);
		assert!(!c.memo.lock().unwrap().named.contains_key(&block_key), "read_ahead must not insert unverified block into named");
		assert!(c.seen_range(0, 2).is_err(), "seen_range over forged prefetched block must fail");
		assert!(!c.memo.lock().unwrap().named.contains_key(&block_key), "named must stay clean after failed seen_range");
		assert!(c.memo.lock().unwrap().prefetched.is_empty(), "unverified prefetched batch must be cleared on failure");
		assert!(!c.memo.lock().unwrap().seen.contains_key(hash1), "forged block must not enter seen");

		// Genuine retry succeeds and caches cleanly.
		replies.lock().unwrap().block1 = json!(hex1);
		assert_eq!(c.raw_block(hash1).unwrap().block_hash(), *hash1);
		assert!(c.memo.lock().unwrap().named.contains_key(&block_key), "genuine block is cached in named");
		let seen = c.seen_range(0, 2).unwrap();
		assert_eq!(seen.len(), 3);
		assert_eq!(seen[1].1, *hash1);

		// 2. Wrong header hash, non-string JSON, invalid hex, and corrupt header bytes are refused without poisoning named.
		let bad_headers: Vec<(&str, Value)> = vec![
			("wrong header hash", json!(hdr2_hex)),
			("non-string json", Value::Null),
			("invalid hex", json!("not-hex")),
			("corrupt header bytes", json!("00112233")),
		];
		for (label, bad) in bad_headers {
			replies.lock().unwrap().header1 = bad;
			assert!(c.header(hash1).is_err(), "{label}: header() must refuse");
			assert!(!c.memo.lock().unwrap().named.contains_key(&header_key), "{label}: must not poison named");
		}
		replies.lock().unwrap().header1 = json!(hdr1_hex);
		assert!(c.header(hash1).is_ok(), "genuine header retry must succeed");
		assert!(c.memo.lock().unwrap().named.contains_key(&header_key), "genuine header is cached in named");

		// 3. Wrong txid, non-string JSON, invalid hex, and corrupt tx bytes are refused without poisoning named.
		let bad_txs: Vec<(&str, Value)> = vec![
			("wrong txid", json!(tx1_hex)),
			("non-string json", json!({"hex": tx0_hex})),
			("invalid hex", json!("gggg")),
			("corrupt tx bytes", json!("deadbeef")),
		];
		for (label, bad) in bad_txs {
			replies.lock().unwrap().tx0 = bad;
			assert!(c.transaction(&tx0.txid()).is_err(), "{label}: transaction() must refuse");
			assert!(!c.memo.lock().unwrap().named.contains_key(&tx_key), "{label}: must not poison named");
		}
		replies.lock().unwrap().tx0 = json!(tx0_hex);
		assert_eq!(c.transaction(&tx0.txid()).unwrap().unwrap().txid(), tx0.txid());
		assert!(c.memo.lock().unwrap().named.contains_key(&tx_key), "genuine tx is cached in named");

		// 4. see_blocks, block_at, and each_block_to reject a genuine block whose
		//    header.height disagrees with the requested height, evict the bad
		//    getblockhash answer from Memo::view (and the raw block from Memo::named
		//    in see_blocks), and recover in the same view without drop_view().
		let c2 = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		let block0_key = ChainSource::read_key("getblock", &[json!(h0_s), json!(0)]);
		replies.lock().unwrap().hash_at_1 = json!(h0_s);
		assert!(c2.seen_range(1, 2).is_err(), "block at header.height=0 served for height=1 must be refused");
		assert!(!c2.memo.lock().unwrap().seen.contains_key(hash0), "mismatched height block must not enter seen");
		assert!(!c2.memo.lock().unwrap().named.contains_key(&block0_key), "mismatched height block must not linger in named");
		replies.lock().unwrap().hash_at_1 = json!(h1_s);
		assert_eq!(c2.seen_range(1, 2).unwrap().len(), 2, "same-view retry after height mismatch succeeds without drop_view");

		let c3 = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		replies.lock().unwrap().hash_at_1 = json!(h0_s);
		assert!(c3.block_at(1).is_err(), "block_at must reject mismatched header.height");
		assert!(c3.each_block_to(1, 2, |_, _| Ok(false)).is_err(), "each_block_to must reject mismatched header.height");
		// Malformed getblockhash JSON / invalid hash string is also evicted and recovers in the same view.
		for bad_bh in [json!(12345), json!("not-a-block-hash")] {
			replies.lock().unwrap().hash_at_1 = bad_bh;
			assert!(c3.block_hash(1).is_err(), "malformed getblockhash must fail");
		}
		// Syntactically valid bogus hash whose getblock returns -5 is also evicted and recovers in the same view.
		replies.lock().unwrap().hash_at_1 = json!("ff".repeat(32));
		assert!(c3.block_at(1).is_err(), "bogus getblockhash followed by -5 getblock must fail");
		replies.lock().unwrap().hash_at_1 = json!(h1_s);
		assert_eq!(c3.block_at(1).unwrap().unwrap().block_hash(), *hash1, "block_at recovers in same view");
		let mut visited = vec![];
		c3.each_block_to(1, 2, |h, b| { visited.push((h, b.block_hash())); Ok(false) }).unwrap();
		assert_eq!(visited, vec![(1, *hash1), (2, *hash2)], "each_block_to recovers in same view");

		// 5. Verbose header with mismatched, missing, or non-string `hash` is
		//    refused, evicted from Memo::view, and recovers in the same view.
		let c4 = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		for bad_vh in [Some(json!(h2_s)), None, Some(json!(42))] {
			replies.lock().unwrap().header1_verbose_hash = bad_vh;
			assert!(c4.header_finality(hash1).is_err(), "header_finality must reject bad verbose hash");
			assert!(!c4.memo.lock().unwrap().certified.contains(hash1), "rejected verbose header must not enter certified");
			assert!(c4.header_times(hash1).is_err(), "header_times must reject bad verbose hash");
			assert!(!c4.memo.lock().unwrap().headers.contains_key(hash1), "rejected verbose header must not enter headers");
		}
		replies.lock().unwrap().header1_verbose_hash = Some(json!(h1_s));
		assert_eq!(c4.header_finality(hash1).unwrap(), HeaderFinality::Legacy(Some(true)), "header_finality recovers in same view");
		assert_eq!(c4.header_times(hash1).unwrap().0, 1_800_000_000, "header_times recovers in same view");
	}

	/// Offline unit test verifying that verbose RPC responses in `tx_block`,
	/// `finality`, `header_times`, and `fork_height_bounded` cross-check
	/// against hash-verified headers/txids, evict bad `Memo::view` entries,
	/// never poison `Memo::headers`, and recover cleanly in the same view.
	#[test]
	fn verbose_reads_reject_mismatched_metadata_without_poisoning_cache() {
		use elements::hashes::Hash;
		let _serial = serial();

		let mk_tx = |tag: u8| Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), 0),
				script_sig: Script::from(vec![0x01, tag]),
				sequence: elements::Sequence::MAX,
				..Default::default()
			}],
			output: vec![TxOut::default()],
		};
		let tx0 = mk_tx(20);
		let tx1 = mk_tx(21);
		let tx0_id = tx0.txid();
		let tx1_id = tx1.txid();
		let tx0_hex = hex(&elements::encode::serialize(&tx0));
		let tx1_hex = hex(&elements::encode::serialize(&tx1));

		let mut extra = HashMap::new();
		extra.insert(1u64, vec![tx0.clone()]);
		let chain_blocks = make_synthetic_chain(0, 3, BlockHash::all_zeros(), 19, &extra);
		let (_, hash0, _) = &chain_blocks[0];
		let (_, hash1, hex1) = &chain_blocks[1];
		let (_, hash2, hex2) = &chain_blocks[2];
		let block1: Block = elements::encode::deserialize(&unhex(hex1).unwrap()).unwrap();
		let block2: Block = elements::encode::deserialize(&unhex(hex2).unwrap()).unwrap();
		let hdr1_hex = hex(&elements::encode::serialize(&block1.header));
		let hdr2_hex = hex(&elements::encode::serialize(&block2.header));
		let (h0_s, h1_s, h2_s) = (hash0.to_string(), hash1.to_string(), hash2.to_string());

		#[derive(Clone)]
		struct Replies {
			tip_blocks: u64,
			tip_hash: String,
			hash_at_1: String,
			tx0_verbose: Value,
			hdr1_verbose: Value,
			hdr2_verbose: Value,
		}

		let good_hdr1 = json!({
			"hash": h1_s,
			"height": 1,
			"confirmations": 2,
			"time": block1.header.time,
			"mediantime": 1_800_000_000u64,
			"previousblockhash": h0_s,
			"poscertified": true,
		});
		let good_hdr2 = json!({
			"hash": h2_s,
			"height": 2,
			"confirmations": 1,
			"time": block2.header.time,
			"mediantime": 1_800_000_060u64,
			"previousblockhash": h1_s,
			"poscertified": true,
		});
		let good_tx0 = json!({
			"txid": tx0_id.to_string(),
			"hex": tx0_hex,
			"blockhash": h1_s,
			"confirmations": 2,
		});
		let good = Replies {
			tip_blocks: 2,
			tip_hash: h2_s.clone(),
			hash_at_1: h1_s.clone(),
			tx0_verbose: good_tx0.clone(),
			hdr1_verbose: good_hdr1.clone(),
			hdr2_verbose: good_hdr2.clone(),
		};

		let replies = Arc::new(Mutex::new(good.clone()));
		let r_srv = replies.clone();
		let (h0_srv, h1_srv, h2_srv) = (h0_s.clone(), h1_s.clone(), h2_s.clone());
		let (hdr1_srv, hdr2_srv) = (hdr1_hex.clone(), hdr2_hex.clone());
		let (blk1_srv, blk2_srv) = (hex1.clone(), hex2.clone());
		let (url, _) = spawn_mock_rpc(move |call| {
			let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
			let r = r_srv.lock().unwrap().clone();
			let res = match method {
				"getblockchaininfo" => json!({
					"chain": "elementsregtest",
					"blocks": r.tip_blocks,
					"headers": r.tip_blocks,
					"bestblockhash": r.tip_hash,
					"mediantime": 1_800_000_060u64,
					"initialblockdownload": false,
				}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getblockhash" => match call["params"][0].as_u64() {
					Some(0) => json!(h0_srv),
					Some(1) => json!(r.hash_at_1),
					Some(2) => json!(h2_srv),
					_ => return json!({"id": id, "result": null, "error": {"code": -8, "message": "out of range"}}),
				},
				"getblock" => {
					let q = call["params"][0].as_str().unwrap_or("");
					if q == h1_srv {
						json!(blk1_srv)
					} else if q == h2_srv {
						json!(blk2_srv)
					} else {
						return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}});
					}
				},
				"getblockheader" => {
					let q = call["params"][0].as_str().unwrap_or("");
					if call["params"][1] == json!(false) {
						if q == h1_srv { json!(hdr1_srv) } else { json!(hdr2_srv) }
					} else if q == h1_srv {
						r.hdr1_verbose
					} else {
						r.hdr2_verbose
					}
				},
				"getrawtransaction" => r.tx0_verbose,
				_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
			};
			json!({"id": id, "result": res, "error": null})
		});

		// 1. tx_block refuses missing/mismatched txid, mismatched hex, genuine txid+hex
		//    paired with a real active-chain block that does NOT contain txid, and missing
		//    verbose height, evicting Memo::view so a same-view retry recovers cleanly.
		let c = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		for bad_tx in [
			json!({"blockhash": h1_s, "confirmations": 2}),
			json!({"txid": tx1_id.to_string(), "hex": tx0_hex, "blockhash": h1_s, "confirmations": 2}),
			json!({"txid": tx0_id.to_string(), "hex": tx1_hex, "blockhash": h1_s, "confirmations": 2}),
			// Genuine tx0 id + hex falsely attributed to active-chain block2 (which does not contain tx0).
			json!({"txid": tx0_id.to_string(), "hex": tx0_hex, "blockhash": h2_s, "confirmations": 1}),
		] {
			replies.lock().unwrap().tx0_verbose = bad_tx;
			assert!(c.tx_block(&tx0_id).is_err(), "tx_block must refuse mismatched verbose tx or forged block inclusion");
			assert!(c.finality(&tx0_id).is_err(), "finality must refuse mismatched verbose tx or forged block inclusion");
		}
		replies.lock().unwrap().tx0_verbose = good_tx0.clone();
		replies.lock().unwrap().hdr1_verbose = json!({"hash": h1_s, "confirmations": 2});
		assert!(c.tx_block(&tx0_id).is_err(), "tx_block must refuse verbose header missing height");
		replies.lock().unwrap().hdr1_verbose = good_hdr1.clone();
		assert_eq!(c.tx_block(&tx0_id).unwrap(), Some((*hash1, 1)), "tx_block recovers in same view");
		assert!(
			!c.memo.lock().unwrap().named.contains_key(&ChainSource::read_key("getblock", &[json!(h1_s), json!(0)])),
			"verify_tx_in_block must not retain raw block hex in Memo::named",
		);
		assert!(
			c.memo.lock().unwrap().verified_tx_blocks.contains_key(hash1),
			"verified block membership is cached in Memo::verified_tx_blocks",
		);

		// 2. finality refuses verbose header height != raw header height, active-chain mismatch,
		//    and tip height != tip raw header height, recovering cleanly in the same view.
		let c2 = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		{
			let mut r = good.clone();
			r.hdr1_verbose["height"] = json!(99);
			*replies.lock().unwrap() = r;
		}
		assert!(c2.finality(&tx0_id).is_err(), "finality must refuse verbose height != raw header height");

		{
			let mut r = good.clone();
			r.hash_at_1 = h2_s.clone();
			*replies.lock().unwrap() = r;
		}
		assert!(c2.finality(&tx0_id).is_err(), "finality must refuse block hash disagreeing with active chain");

		let c2b = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		{
			let mut r = good.clone();
			r.tip_blocks = 50;
			*replies.lock().unwrap() = r;
		}
		assert!(c2b.finality(&tx0_id).is_err(), "finality must refuse tip height != tip raw header height");

		*replies.lock().unwrap() = good.clone();
		assert!(matches!(c2.finality(&tx0_id).unwrap(), Finality::Settled { height: 1, .. } | Finality::Final { height: 1, .. }));
		assert!(matches!(c2b.finality(&tx0_id).unwrap(), Finality::Settled { height: 1, .. } | Finality::Final { height: 1, .. }));

		// 3. header_times refuses mismatched previousblockhash, height, or time without poisoning Memo::headers.
		let c3 = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		for mutator in [
			Box::new(|v: &mut Value| v["previousblockhash"] = json!(h2_s)) as Box<dyn Fn(&mut Value)>,
			Box::new(|v: &mut Value| v["height"] = json!(7)),
			Box::new(|v: &mut Value| v["time"] = json!(999_999_999u64)),
		] {
			let mut bad = good_hdr1.clone();
			mutator(&mut bad);
			replies.lock().unwrap().hdr1_verbose = bad;
			assert!(c3.header_times(hash1).is_err(), "header_times must reject header metadata mismatch");
			assert!(!c3.memo.lock().unwrap().headers.contains_key(hash1), "header_times must not poison Memo::headers");
		}
		replies.lock().unwrap().hdr1_verbose = good_hdr1.clone();
		assert_eq!(c3.header_times(hash1).unwrap(), (1_800_000_000, Some(*hash0)));

		// 4. fork_height_bounded evicts bad verbose header hash from Memo::view so same-view retry succeeds.
		let c4 = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		{
			let mut bad = good_hdr1.clone();
			bad["hash"] = json!(h2_s);
			replies.lock().unwrap().hdr1_verbose = bad;
		}
		assert_eq!(c4.fork_height(hash1, None).unwrap(), None, "mismatched verbose hash yields None");
		replies.lock().unwrap().hdr1_verbose = good_hdr1;
		assert_eq!(c4.fork_height(hash1, None).unwrap(), Some((1, *hash1)), "fork_height recovers in same view after eviction");
	}

	#[test]
	fn memo_caches_stay_bounded_on_stalled_tip_and_preserve_pinned_look_keys() {
		use elements::hashes::Hash;
		let c = ChainSource::new("http://127.0.0.1:1/", None, None, None).held_still();
		{
			let mut m = c.memo.lock().unwrap();
			// Pinned LOOK entries must survive eviction even when view/pool overflow.
			m.insert_view(
				ChainSource::read_key("getblockchaininfo", &[]),
				Ok(json!({"blocks": 265_499, "bestblockhash": "00".repeat(32)})),
			);
			m.insert_view(
				ChainSource::read_key("getanchorstatus", &[]),
				Ok(json!({"validateanchor": true, "anchorstatus": "ok"})),
			);
			m.insert_pool(ChainSource::read_key("getrawmempool", &[]), Ok(json!([])));

			// Overfill Memo::view past VIEW_CACHE_MOST (2 pinned keys live outside ordinary cap).
			for i in 0..(VIEW_CACHE_MOST + 128) {
				m.insert_view(format!("gettxout [\"tx{}\",0,false]", i), Ok(json!({"value": i})));
			}
			assert!(m.view_order.len() <= VIEW_CACHE_MOST, "ordinary view entries must stay bounded: {}", m.view_order.len());
			assert!(m.view_bytes <= VIEW_CACHE_BYTES, "view bytes must stay bounded: {}", m.view_bytes);
			assert!(m.view.contains_key("getblockchaininfo []"), "getblockchaininfo must remain pinned");
			assert!(m.view.contains_key("getanchorstatus []"), "getanchorstatus must remain pinned");

			// Re-inserting an existing key refreshes its FIFO generation so it is not evicted prematurely.
			let refreshed = "gettxout [\"refreshed\",0,false]".to_string();
			m.insert_view(refreshed.clone(), Ok(json!({"value": 1})));
			m.insert_view(refreshed.clone(), Ok(json!({"value": 2})));
			for i in 0..(VIEW_CACHE_MOST - 1) {
				m.insert_view(format!("gettxout [\"after{}\",0,false]", i), Ok(json!({"value": i})));
			}
			assert!(m.view.contains_key(&refreshed), "refreshed key must survive eviction of older entries");

			// Oversized single entry (> half budget) is skipped without wiping existing entries.
			let before_len = m.view.len();
			let huge = "x".repeat(VIEW_CACHE_BYTES / 2 + 1024);
			m.insert_view("scantxoutset [\"huge\"]".to_string(), Ok(json!(huge)));
			assert!(!m.view.contains_key("scantxoutset [\"huge\"]"), "oversized single entry must not be cached");
			assert_eq!(m.view.len(), before_len, "oversized entry must not evict existing view entries");

			// forget_proofs reconciles view_bytes accurately against recomputed ordinary bytes.
			let mut fresh = Memo::default();
			fresh.insert_view("getblockchaininfo []".to_string(), Ok(json!({"blocks": 1})));
			fresh.insert_view("gettxout [\"k1\",0,false]".to_string(), Ok(json!({"value": 1})));
			let bytes_before = fresh.view_bytes;
			fresh.insert_view("getblockheader [\"aa\",true]".to_string(), Ok(json!({"posfinal": true})));
			assert!(fresh.view_bytes > bytes_before);
			fresh.forget_proofs();
			assert_eq!(fresh.view_bytes, bytes_before, "forget_proofs must reconcile view_bytes");
			let recomputed: usize = fresh.view.iter()
				.filter(|(k, _)| !is_pinned_view_key(k))
				.map(|(k, a)| kept_approx_bytes(k, a))
				.sum();
			assert_eq!(fresh.view_bytes, recomputed);

			// Repeatedly replacing a large key compacts stale ring entries promptly
			// and shares the same Arc<str> allocation between `live` and `order`.
			let big_key = format!("scantxoutset [\"{}\"]", "k".repeat(256 * 1024));
			for i in 0..20 {
				fresh.insert_view(big_key.clone(), Ok(json!({"i": i})));
			}
			assert!(fresh.view_order.stale_bytes <= FIFO_STALE_BYTES_MAX, "stale ring bytes must stay bounded");
			assert!(fresh.view_order.order.len() <= 8, "stale large-key ring entries must compact promptly");
			let (live_key, (live_gen, _)) = fresh.view_order.live.get_key_value(big_key.as_str()).expect("big_key live");
			let (_, order_key, _) = fresh.view_order.order.iter().rev()
				.find(|(g, k, _)| g == live_gen && k.as_ref() == big_key.as_str())
				.expect("big_key in order");
			assert!(Arc::ptr_eq(live_key, order_key), "live and order must share the same Arc<str> allocation");

			// Byte-bounded eviction in Memo::named with large payloads.
			let chunk = "a".repeat(512 * 1024);
			for i in 0..96 {
				m.insert_named(format!("getrawtransaction [\"{}\"]", i), json!(chunk));
			}
			assert!(m.named.len() <= NAMED_CACHE_MOST);
			assert!(m.named_bytes <= NAMED_CACHE_BYTES, "named bytes must stay bounded: {}", m.named_bytes);
			assert!(m.named.len() < 96, "byte cap must evict older large named entries");

			// Pool (with pinned getrawmempool accounted separately), prefetched, gone,
			// certified, headers, scanned outputs, seen tie-heights, and verified_tx_blocks stay bounded.
			m.insert_pool(ChainSource::read_key("getrawmempool", &[]), Ok(json!(vec!["ff".repeat(32); 5000])));
			for i in 0..(POOL_CACHE_MOST + 64) {
				m.insert_pool(format!("getmempoolentry [\"{}\"]", i), Ok(json!({"size": i})));
			}
			assert!(m.pool_order.len() <= POOL_CACHE_MOST);
			assert!(m.pool_bytes <= POOL_CACHE_BYTES);
			assert!(m.pool.contains_key("getrawmempool []"), "getrawmempool must remain pinned");

			for i in 0..(PREFETCHED_CACHE_MOST + 32) {
				m.insert_prefetched(format!("getrawtransaction [\"p{}\"]", i), json!("deadbeef"));
			}
			assert!(m.prefetched.len() <= PREFETCHED_CACHE_MOST);

			for i in 0..(GONE_CACHE_MOST + 64) {
				let mut b = [0u8; 32];
				b[..8].copy_from_slice(&(i as u64).to_le_bytes());
				m.insert_gone(Txid::from_byte_array(b), true);
			}
			assert!(m.gone.len() <= GONE_CACHE_MOST);

			for i in 0..(VERIFIED_TX_BLOCKS_MOST + 32) {
				let mut b = [0u8; 32];
				b[..8].copy_from_slice(&(i as u64).to_le_bytes());
				let bh = BlockHash::from_byte_array(b);
				let mut txids = std::collections::HashSet::new();
				txids.insert(Txid::from_byte_array(b));
				m.insert_verified_tx_block(bh, first_header(), txids);
			}
			assert!(m.verified_tx_blocks.len() <= VERIFIED_TX_BLOCKS_MOST);
			assert!(m.verified_txids_count <= VERIFIED_TXIDS_MOST);

			// Scanned output-count bound evicts older scripts when aggregate outpoints exceed cap.
			let txid0 = Txid::from_byte_array([1u8; 32]);
			for i in 0..6u32 {
				let s = Script::from(vec![0x51, (i & 0xff) as u8]);
				let outs: Vec<(OutPoint, u64)> = (0..60_000u32).map(|v| (OutPoint::new(txid0, v), 1)).collect();
				m.insert_scanned(s, outs, None);
			}
			assert!(m.scanned_outputs_count <= SCANNED_OUTPUTS_MOST, "scanned outputs must stay bounded: {}", m.scanned_outputs_count);

			// prune_seen_in_memory enforces exact 90% retention even when all entries share the same height.
			let prev0 = BlockHash::from_byte_array([0u8; 32]);
			for i in 0..(SEEN_MOST + 10) {
				let mut b = [0u8; 32];
				b[..8].copy_from_slice(&(i as u64).to_le_bytes());
				let bh = BlockHash::from_byte_array(b);
				m.seen.insert(bh, Arc::new(BlockSeen { prev: prev0, height: 42, pays: vec![].into(), spends: vec![].into() }));
				m.unkept.push(bh);
			}
			m.prune_seen_in_memory();
			assert_eq!(m.seen.len(), SEEN_MOST * 9 / 10, "equal-height seen pruning must still drop to 90%");
			assert_eq!(m.unkept.len(), SEEN_MOST * 9 / 10, "unkept must drop evicted hashes");
		}
	}

	#[test]
	fn stalled_tip_warns_rate_limits_survives_drop_view_and_reports_recovery() {
		let tip_state = Arc::new(Mutex::new((265_499u64, "11".repeat(32))));
		let srv_tip = tip_state.clone();
		let (url, _srv) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let (height, hash) = srv_tip.lock().unwrap().clone();
			let res = match call["method"].as_str().unwrap_or("") {
				"getblockchaininfo" => json!({
					"chain": "test",
					"blocks": height,
					"headers": height,
					"bestblockhash": hash,
					"mediantime": 1_800_000_000u64,
					"initialblockdownload": false,
				}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!([]),
				_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
			};
			json!({"id": id, "result": res, "error": null})
		});

		let c = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		let warn_after = std::time::Duration::from_secs(600);
		let repeat_every = std::time::Duration::from_secs(600);

		assert_eq!(c.tip().unwrap().height, 265_499);
		assert_eq!(c.take_tip_stall_notice(warn_after, repeat_every), None);

		// Below threshold: no warning yet.
		c.still_pass(std::time::Duration::from_secs(599));
		assert_eq!(c.tip().unwrap().height, 265_499);
		assert_eq!(c.take_tip_stall_notice(warn_after, repeat_every), None);

		// Dropping the view (e.g. after a failed pass) must not reset the stall clock.
		c.drop_view();
		c.still_pass(std::time::Duration::from_secs(1));
		assert_eq!(c.tip().unwrap().height, 265_499);
		let notice = c.take_tip_stall_notice(warn_after, repeat_every).expect("must warn once threshold reached");
		assert!(matches!(
			notice,
			TipStallNotice::Stalled { height: Some(265_499), ref hash, stalled_for }
			if hash == &"11".repeat(32) && stalled_for == std::time::Duration::from_secs(600)
		), "unexpected notice: {:?}", notice);
		assert!(notice.to_string().contains("265499"));

		// Rate-limited within repeat_every.
		c.still_pass(std::time::Duration::from_secs(300));
		assert_eq!(c.tip().unwrap().height, 265_499);
		assert_eq!(c.take_tip_stall_notice(warn_after, repeat_every), None);

		// Emits again after repeat_every.
		c.still_pass(std::time::Duration::from_secs(300));
		assert_eq!(c.tip().unwrap().height, 265_499);
		assert!(matches!(
			c.take_tip_stall_notice(warn_after, repeat_every),
			Some(TipStallNotice::Stalled { height: Some(265_499), .. })
		));

		// Tip advances: emits a single recovery notice and resets stall state.
		*tip_state.lock().unwrap() = (265_500, "22".repeat(32));
		c.still_pass(std::time::Duration::from_secs(10));
		assert_eq!(c.tip().unwrap().height, 265_500);
		let rec = c.take_tip_stall_notice(warn_after, repeat_every).expect("must emit recovery notice");
		assert!(matches!(
			rec,
			TipStallNotice::Recovered { height: Some(265_500), ref hash, .. } if hash == &"22".repeat(32)
		), "unexpected recovery notice: {:?}", rec);
		assert_eq!(c.take_tip_stall_notice(warn_after, repeat_every), None);
	}

	#[test]
	fn read_ahead_finality_batches_tx_and_header_reads_without_raw_tx_hex() {
		use elements::hashes::Hash as _;
		let make_block = |height: u32, prev: BlockHash, nonce: u32| -> (elements::Block, BlockHash, Txid, String, String) {
			let tx = elements::Transaction {
				version: 2,
				lock_time: elements::LockTime::from_consensus(nonce),
				input: vec![elements::TxIn {
					previous_output: OutPoint::null(),
					is_pegin: false,
					script_sig: Script::from(vec![0x04, (height & 0xff) as u8, ((height >> 8) & 0xff) as u8, (nonce & 0xff) as u8, 0x00]),
					sequence: elements::Sequence::MAX,
					asset_issuance: elements::AssetIssuance::default(),
					witness: elements::TxInWitness::default(),
				}],
				output: vec![],
			};
			let txid = tx.txid();
			let mut blk = elements::Block {
				header: elements::BlockHeader {
					version: 0x20000000,
					prev_blockhash: prev,
					merkle_root: elements::TxMerkleNode::all_zeros(),
					time: 1_800_000_000 + height * 60,
					height,
					ext: Default::default(),
					bitcoin_anchor: Some((0, BlockHash::all_zeros())),
					pos_witness: None,
				},
				txdata: vec![tx],
			};
			blk.header.merkle_root = merkle_root(&blk).expect("coinbase present");
			let hash = blk.block_hash();
			let blk_hex = hex(&elements::encode::serialize(&blk));
			let hdr_hex = hex(&elements::encode::serialize(&blk.header));
			(blk, hash, txid, blk_hex, hdr_hex)
		};

		let (_, h1, tx1, b1_hex, hdr1_hex) = make_block(100, BlockHash::all_zeros(), 1);
		let (_, h2, tx2, b2_hex, hdr2_hex) = make_block(101, h1, 2);
		let (_, h3, tx3, b3_hex, hdr3_hex) = make_block(102, h2, 3);
		let (_, htip, _, _, tip_hdr_hex) = make_block(105, h3, 99);

		let by_tx: HashMap<String, (String, u64)> = HashMap::from([
			(tx1.to_string(), (h1.to_string(), 6)),
			(tx2.to_string(), (h2.to_string(), 5)),
			(tx3.to_string(), (h3.to_string(), 4)),
		]);
		let by_blk: HashMap<String, (u64, String, String)> = HashMap::from([
			(h1.to_string(), (100, b1_hex, hdr1_hex)),
			(h2.to_string(), (101, b2_hex, hdr2_hex)),
			(h3.to_string(), (102, b3_hex, hdr3_hex)),
			(htip.to_string(), (105, String::new(), tip_hdr_hex)),
		]);
		let by_height: HashMap<u64, String> = HashMap::from([
			(100, h1.to_string()),
			(101, h2.to_string()),
			(102, h3.to_string()),
			(105, htip.to_string()),
		]);

		let raw_tx_1arg = Arc::new(Mutex::new(0usize));
		let raw_tx_1arg_srv = raw_tx_1arg.clone();
		let txout_calls = Arc::new(Mutex::new(0usize));
		let txout_calls_srv = txout_calls.clone();
		let htip_s = htip.to_string();

		let (url, counts) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let method = call["method"].as_str().unwrap_or("");
			let params = call["params"].as_array().cloned().unwrap_or_default();
			let res = match method {
				"getblockchaininfo" => json!({
					"chain": "test",
					"blocks": 105u64,
					"headers": 105u64,
					"bestblockhash": htip_s,
					"mediantime": 1_800_006_300u64,
					"initialblockdownload": false,
				}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!([]),
				"gettxout" => {
					*txout_calls_srv.lock().unwrap() += 1;
					json!(null)
				},
				"getrawtransaction" => {
					if params.len() == 1 {
						*raw_tx_1arg_srv.lock().unwrap() += 1;
					}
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
								"hash": h,
								"height": height,
								"confirmations": (106u64 - height) as i64,
								"mediantime": 1_800_000_000u64 + height * 60,
								"posfinal": true,
								"anchorstatus": "standing",
								"unresolvedconflict": false,
								"chain_operational": true,
								"anchordepth": 1u64,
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
		});

		let c = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();

		// Empty input performs no RPCs.
		c.read_ahead_finality(&[]);
		assert_eq!(counts.lock().unwrap().0, 0, "empty read_ahead_finality must make no RPCs");

		// Warm all three txids' finality in batched requests.
		c.read_ahead_finality(&[tx1, tx2, tx3]);
		let http_after_prefetch = counts.lock().unwrap().0;
		for tx in [tx1, tx2, tx3] {
			assert!(c.finality(&tx).unwrap().is_final(), "tx {} must be final", tx);
		}
		// Calling read_ahead_finality again on individual txids (as held() does
		// per coin) must hit the memo with zero additional HTTP requests.
		for tx in [tx1, tx2, tx3] {
			c.read_ahead_finality(&[tx]);
			assert!(c.finality(&tx).unwrap().is_final(), "tx {} must remain final", tx);
		}
		let http_after_finality = counts.lock().unwrap().0;
		let alone = c.asked_by_method();

		assert_eq!(*raw_tx_1arg.lock().unwrap(), 0, "read_ahead_finality must not request 1-arg raw tx hex");
		assert_eq!(*txout_calls.lock().unwrap(), 0, "read_ahead_finality must not request gettxout");
		assert_eq!(http_after_finality, http_after_prefetch, "subsequent finality() and per-coin read_ahead_finality() calls must hit memo without extra HTTP requests");
		assert!(!alone.contains_key("getrawtransaction"), "no unbatched getrawtransaction expected, got {:?}", alone);
		assert!(!alone.contains_key("getblockheader"), "no unbatched getblockheader expected, got {:?}", alone);
		assert!(!alone.contains_key("getblock"), "no unbatched getblock expected, got {:?}", alone);
		assert!(http_after_prefetch <= 3, "expected at most 3 batched HTTP requests, got {}", http_after_prefetch);
	}

	#[test]
	fn gone_batches_multi_input_lookups_and_handles_early_exit_and_tip_change() {
		use elements::hashes::Hash as _;
		let make_block = |height: u32, prev: BlockHash, txs: Vec<Transaction>| -> (elements::Block, BlockHash, String, String) {
			let mut blk = elements::Block {
				header: elements::BlockHeader {
					version: 0x20000000,
					prev_blockhash: prev,
					merkle_root: elements::TxMerkleNode::all_zeros(),
					time: 1_800_000_000 + height * 60,
					height,
					ext: Default::default(),
					bitcoin_anchor: Some((0, BlockHash::all_zeros())),
					pos_witness: None,
				},
				txdata: txs,
			};
			blk.header.merkle_root = merkle_root(&blk).expect("tx present");
			let hash = blk.block_hash();
			let blk_hex = hex(&elements::encode::serialize(&blk));
			let hdr_hex = hex(&elements::encode::serialize(&blk.header));
			(blk, hash, blk_hex, hdr_hex)
		};
		let coinbase_tx = |height: u32, nonce: u32| -> Transaction {
			Transaction {
				version: 2,
				lock_time: elements::LockTime::from_consensus(nonce),
				input: vec![elements::TxIn {
					previous_output: OutPoint::null(),
					is_pegin: false,
					script_sig: Script::from(vec![0x04, (height & 0xff) as u8, ((height >> 8) & 0xff) as u8, (nonce & 0xff) as u8, 0x00]),
					sequence: elements::Sequence::MAX,
					asset_issuance: elements::AssetIssuance::default(),
					witness: elements::TxInWitness::default(),
				}],
				output: vec![],
			}
		};

		// Build 35 distinct parent blocks so a 35-input transaction spans 2 chunks (30 + 5).
		let mut prev = BlockHash::all_zeros();
		let mut parent_txids = Vec::new();
		let mut by_tx: HashMap<String, (String, u64)> = HashMap::new();
		let mut by_blk: HashMap<String, (u64, String, String)> = HashMap::new();
		let mut by_height: HashMap<u64, String> = HashMap::new();
		for idx in 0..35u32 {
			let h = 100 + idx;
			let tx = coinbase_tx(h, idx + 1);
			let txid = tx.txid();
			let (_, bh, bhex, hdr_hex) = make_block(h, prev, vec![tx]);
			prev = bh;
			parent_txids.push(txid);
			by_tx.insert(txid.to_string(), (bh.to_string(), 141 - h as u64));
			by_blk.insert(bh.to_string(), (h as u64, bhex, hdr_hex));
			by_height.insert(h as u64, bh.to_string());
		}

		// Block 135 before block 136 so prev_blockhash links strictly in height order.
		let (_, h135, b135_hex, hdr135_hex) = make_block(135, prev, vec![coinbase_tx(135, 1035)]);
		prev = h135;
		by_blk.insert(h135.to_string(), (135, b135_hex, hdr135_hex));
		by_height.insert(135, h135.to_string());

		// Rival tx spending parent_txids[1]:0 in block 136 (used in Case B).
		let rival_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: OutPoint::new(parent_txids[1], 0),
				is_pegin: false,
				script_sig: Script::new(),
				sequence: elements::Sequence::MAX,
				asset_issuance: elements::AssetIssuance::default(),
				witness: elements::TxInWitness::default(),
			}],
			output: vec![],
		};
		let rival_txid = rival_tx.txid();
		let (_, h136, b136_hex, hdr136_hex) = make_block(136, prev, vec![coinbase_tx(136, 900), rival_tx.clone()]);
		prev = h136;
		by_tx.insert(rival_txid.to_string(), (h136.to_string(), 5));
		by_blk.insert(h136.to_string(), (136, b136_hex, hdr136_hex));
		by_height.insert(136, h136.to_string());

		for h in [137u32, 138, 139] {
			let (_, bh, bhex, hdr_hex) = make_block(h, prev, vec![coinbase_tx(h, 900 + h)]);
			prev = bh;
			by_blk.insert(bh.to_string(), (h as u64, bhex, hdr_hex));
			by_height.insert(h as u64, bh.to_string());
		}
		let (_, htip1, btip1_hex, tip1_hdr_hex) = make_block(140, prev, vec![coinbase_tx(140, 140)]);
		by_blk.insert(htip1.to_string(), (140, btip1_hex, tip1_hdr_hex));
		by_height.insert(140, htip1.to_string());
		let (_, htip2, btip2_hex, tip2_hdr_hex) = make_block(141, htip1, vec![coinbase_tx(141, 141)]);
		by_blk.insert(htip2.to_string(), (141, btip2_hex, tip2_hdr_hex));
		by_height.insert(141, htip2.to_string());

		let round_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::from_consensus(777),
			input: parent_txids.iter().map(|t| elements::TxIn {
				previous_output: OutPoint::new(*t, 0),
				is_pegin: false,
				script_sig: Script::new(),
				sequence: elements::Sequence::MAX,
				asset_issuance: elements::AssetIssuance::default(),
				witness: elements::TxInWitness::default(),
			}).collect(),
			output: vec![],
		};

		let spent_idx1 = Arc::new(Mutex::new(false));
		let spent_idx1_srv = spent_idx1.clone();
		let requested_txids = Arc::new(Mutex::new(Vec::<String>::new()));
		let requested_txids_srv = requested_txids.clone();
		let parent1_str = parent_txids[1].to_string();
		let htip1_str = htip1.to_string();

		let by_tx_1 = by_tx.clone();
		let by_blk_1 = by_blk.clone();
		let by_height_1 = by_height.clone();
		let (url, counts) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let method = call["method"].as_str().unwrap_or("");
			let params = call["params"].as_array().cloned().unwrap_or_default();
			let (tip_h, tip_hash) = (140u64, htip1_str.clone());
			let res = match method {
				"getblockchaininfo" => json!({
					"chain": "test",
					"blocks": tip_h,
					"headers": tip_h,
					"bestblockhash": tip_hash,
					"mediantime": 1_800_000_000u64 + tip_h * 60,
					"initialblockdownload": false,
				}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!([]),
				"getmempoolentry" => return json!({"id": id, "result": null, "error": {"code": -5, "message": "Transaction not in mempool"}}),
				"gettxout" => {
					let t = params[0].as_str().unwrap_or("");
					if *spent_idx1_srv.lock().unwrap() && t == parent1_str {
						json!(null)
					} else {
						json!({"bestblock": tip_hash, "confirmations": 10, "value": 1.0})
					}
				},
				"getrawtransaction" => {
					let t = params[0].as_str().unwrap_or("").to_string();
					requested_txids_srv.lock().unwrap().push(t.clone());
					if let Some((bh, confs)) = by_tx_1.get(&t) {
						json!({"txid": t, "blockhash": bh, "confirmations": confs})
					} else {
						return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
					}
				},
				"getblockheader" => {
					let h = params[0].as_str().unwrap_or("");
					let verbose = params.get(1).and_then(|v| v.as_bool()).unwrap_or(true);
					if let Some((height, _, hdr_hex)) = by_blk_1.get(h) {
						if verbose {
							json!({
								"hash": h,
								"height": height,
								"confirmations": (tip_h + 1 - height) as i64,
								"mediantime": 1_800_000_000u64 + height * 60,
								"posfinal": true,
								"anchorstatus": "standing",
								"unresolvedconflict": false,
								"chain_operational": true,
								"anchordepth": 1u64,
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
					if let Some((_, bhex, _)) = by_blk_1.get(h) {
						json!(bhex)
					} else {
						return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
					}
				},
				"getblockhash" => {
					let height = params[0].as_u64().unwrap_or(0);
					if let Some(h) = by_height_1.get(&height) {
						json!(h)
					} else {
						return json!({"id": id, "result": null, "error": {"code": -8, "message": "out of range"}});
					}
				},
				_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
			};
			json!({"id": id, "result": res, "error": null})
		});

		// Case A: all 35 inputs unspent across 2 chunks — batched, zero unbatched input RPCs.
		let c = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		assert!(!c.gone(&round_tx).unwrap(), "all inputs unspent: tx can still return");
		let http_case_a = counts.lock().unwrap().0;
		let alone_a = c.asked_by_method();
		assert!(http_case_a <= 10, "expected <= 10 batched HTTP requests for 35 inputs, got {}", http_case_a);
		assert_eq!(alone_a.get("gettxout").copied().unwrap_or(0), 0, "gettxout must be batched: {:?}", alone_a);
		assert_eq!(alone_a.get("getblockheader").copied().unwrap_or(0), 0, "getblockheader must be batched: {:?}", alone_a);
		assert_eq!(alone_a.get("getblockhash").copied().unwrap_or(0), 0, "getblockhash must be batched: {:?}", alone_a);
		assert_eq!(alone_a.get("getblock").copied().unwrap_or(0), 0, "getblock must be batched: {:?}", alone_a);
		// Only whereabouts(&round_tx.txid()) runs before the batched input loop.
		assert!(alone_a.get("getrawtransaction").copied().unwrap_or(0) <= 1, "input getrawtransaction must be batched: {:?}", alone_a);

		// Case B: input #1 is spent by a final rival tx — gone() returns true early without prefetching chunk 2.
		*spent_idx1.lock().unwrap() = true;
		requested_txids.lock().unwrap().clear();
		let c2 = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		assert!(c2.gone(&round_tx).unwrap(), "input #1 spent by final rival: tx is gone");
		let reqs_b = requested_txids.lock().unwrap().clone();
		assert!(!reqs_b.contains(&parent_txids[30].to_string()), "chunk 2 input must not be prefetched after chunk 1 early exit");

		// Case C: tip advances during the walk — false result must NOT be cached in memo.gone.
		let tip_flipped = Arc::new(Mutex::new(false));
		let tip_flipped_srv = tip_flipped.clone();
		let parent0_str = parent_txids[0].to_string();
		let (url2, _) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let method = call["method"].as_str().unwrap_or("");
			let params = call["params"].as_array().cloned().unwrap_or_default();
			let (tip_h, tip_hash) = if *tip_flipped_srv.lock().unwrap() {
				(141u64, htip2.to_string())
			} else {
				(140u64, htip1.to_string())
			};
			let res = match method {
				"getblockchaininfo" => json!({
					"chain": "test",
					"blocks": tip_h,
					"headers": tip_h,
					"bestblockhash": tip_hash,
					"mediantime": 1_800_000_000u64 + tip_h * 60,
					"initialblockdownload": false,
				}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!([]),
				"getmempoolentry" => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not in mempool"}}),
				"gettxout" => json!({"bestblock": tip_hash, "confirmations": 10, "value": 1.0}),
				"getrawtransaction" => {
					let t = params[0].as_str().unwrap_or("");
					if t == parent0_str {
						*tip_flipped_srv.lock().unwrap() = true;
						gap();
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
					if let Some((height, _, hdr_hex)) = by_blk.get(h) {
						if verbose {
							json!({
								"hash": h,
								"height": height,
								"confirmations": (tip_h + 1 - height) as i64,
								"mediantime": 1_800_000_000u64 + height * 60,
								"posfinal": true,
								"anchorstatus": "standing",
								"unresolvedconflict": false,
								"chain_operational": true,
								"anchordepth": 1u64,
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
		});
		let _serial = gap_serial();
		let c4 = ChainSource::new(&url2, Some("u"), Some("p"), None);
		assert!(!c4.gone(&round_tx).unwrap());
		assert!(c4.memo.lock().unwrap().gone.get(&round_tx.txid()).is_none(),
			"mixed-tip false result must not be cached in memo.gone");

		// Case D: hostile u64::MAX block height must not overflow or poison memo in read_ahead_finality / read_ahead_gone_inputs.
		let (url_max, _) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let method = call["method"].as_str().unwrap_or("");
			let params = call["params"].as_array().cloned().unwrap_or_default();
			let res = match method {
				"getblockchaininfo" => json!({
					"chain": "test", "blocks": u64::MAX, "headers": u64::MAX,
					"bestblockhash": htip1.to_string(), "mediantime": 1_800_000_000u64,
					"initialblockdownload": false,
				}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!([]),
				"gettxout" => json!(null),
				"getrawtransaction" => {
					let t = params[0].as_str().unwrap_or("");
					json!({"txid": t, "blockhash": htip1.to_string(), "confirmations": 2u64})
				},
				"getblockheader" => json!({
					"hash": htip1.to_string(), "height": 140u64, "confirmations": 2i64,
					"mediantime": 1_800_000_000u64,
				}),
				"getblock" => json!(""),
				"getblockhash" => json!(htip1.to_string()),
				_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
			};
			json!({"id": id, "result": res, "error": null})
		});
		let c_max = ChainSource::new(&url_max, Some("u"), Some("p"), None).held_still();
		c_max.read_ahead_finality(&[parent_txids[0], parent_txids[1]]);
		c_max.read_ahead_gone_inputs(&round_tx.input[..2], false);
		assert!(c_max.memo.lock().is_ok(), "u64::MAX blocks must not poison the chain memo");
	}

	#[test]
	fn all_unspent_batches_and_short_circuits_before_later_error() {
		use elements::hashes::Hash as _;
		let outpoints: Vec<OutPoint> = (0..70u8)
			.map(|i| OutPoint::new(Txid::from_byte_array([i + 1; 32]), 0))
			.collect();
		let spent_txid = outpoints[1].txid.to_string();
		let error_txid = outpoints[65].txid.to_string();
		let seen_txids = Arc::new(Mutex::new(Vec::<String>::new()));
		let seen_txids_srv = seen_txids.clone();

		let (url, _) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let method = call["method"].as_str().unwrap_or("");
			let params = call["params"].as_array().cloned().unwrap_or_default();
			let res = match method {
				"getblockchaininfo" => json!({
					"chain": "test", "blocks": 100u64, "headers": 100u64,
					"bestblockhash": "11".repeat(32), "mediantime": 1_800_000_000u64,
					"initialblockdownload": false,
				}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!([]),
				"gettxout" => {
					let t = params[0].as_str().unwrap_or("").to_string();
					seen_txids_srv.lock().unwrap().push(t.clone());
					if t == error_txid {
						return json!({"id": id, "result": null, "error": {"code": -1, "message": "injected failure"}});
					}
					if t == spent_txid {
						json!(null)
					} else {
						json!({"bestblock": "11".repeat(32), "confirmations": 1, "value": 1.0})
					}
				},
				_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
			};
			json!({"id": id, "result": res, "error": null})
		});
		let c = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		assert!(!c.all_unspent(&outpoints).unwrap(), "must short-circuit to false on spent output in chunk 0");
		assert!(!seen_txids.lock().unwrap().contains(&outpoints[65].txid.to_string()),
			"later chunk must not be queried after early spent output");
		assert_eq!(c.asked_by_method().get("gettxout").copied().unwrap_or(0), 0,
			"chunk 0 gettxout calls must be batched");
	}

	#[test]
	fn unspent_many_reuses_confirmed_utxo_cache_across_mempool_churn() {
		use elements::hashes::Hash as _;
		let _serial = gap_serial();

		// 6 confirmed outpoints (index 0..5); index 5 is already spent on-chain.
		let confirmed_ops: Vec<OutPoint> = (0..6u8)
			.map(|i| OutPoint::new(Txid::from_byte_array([i + 1; 32]), 0))
			.collect();
		let dummy_tx = |nonce: u32, inputs: Vec<OutPoint>, n_outputs: usize| -> Transaction {
			Transaction {
				version: 2,
				lock_time: elements::LockTime::from_consensus(nonce),
				input: inputs.into_iter().map(|op| elements::TxIn {
					previous_output: op,
					is_pegin: false,
					script_sig: Script::new(),
					sequence: elements::Sequence::MAX,
					asset_issuance: elements::AssetIssuance::default(),
					witness: elements::TxInWitness::default(),
				}).collect(),
				output: (0..n_outputs).map(|_| elements::TxOut::default()).collect(),
			}
		};

		let mp_unrelated_1 = dummy_tx(1, vec![OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0)], 1);
		let mp_unrelated_2 = dummy_tx(2, vec![OutPoint::new(Txid::from_byte_array([0xbb; 32]), 0)], 1);
		let mp_create = dummy_tx(3, vec![OutPoint::new(Txid::from_byte_array([0xcc; 32]), 0)], 2);
		let mp_spend_op2 = dummy_tx(4, vec![confirmed_ops[2]], 1);
		let mp_created_op0 = OutPoint::new(mp_create.txid(), 0);
		let mp_created_op1 = OutPoint::new(mp_create.txid(), 1);
		// Mempool tx spending mp_created_op1 (created AND spent in mempool -> false without live gettxout).
		let mp_spend_created = dummy_tx(5, vec![mp_created_op1], 1);
		// Mempool pegin tx whose parent-chain input collides with confirmed_ops[0] — must NOT mark op0 spent.
		let mp_pegin = Transaction {
			version: 2,
			lock_time: elements::LockTime::from_consensus(6),
			input: vec![elements::TxIn {
				previous_output: confirmed_ops[0],
				is_pegin: true,
				script_sig: Script::new(),
				sequence: elements::Sequence::MAX,
				asset_issuance: elements::AssetIssuance::default(),
				witness: elements::TxInWitness::default(),
			}],
			output: vec![elements::TxOut::default()],
		};

		let mut all_ops = confirmed_ops.clone();
		all_ops.push(mp_created_op0);
		all_ops.push(mp_created_op1);

		let tx_map: HashMap<String, String> = [
			&mp_unrelated_1, &mp_unrelated_2, &mp_create, &mp_spend_op2, &mp_spend_created, &mp_pegin,
		].into_iter().map(|t| (t.txid().to_string(), hex(&elements::encode::serialize(t)))).collect();

		let tip_hash = Arc::new(Mutex::new("11".repeat(32)));
		let tip_hash_srv = tip_hash.clone();
		let mempool_ids = Arc::new(Mutex::new(vec![
			mp_unrelated_1.txid().to_string(),
			mp_create.txid().to_string(),
			mp_spend_created.txid().to_string(),
			mp_pegin.txid().to_string(),
		]));
		let mempool_ids_srv = mempool_ids.clone();
		let spent_confirmed = Arc::new(Mutex::new(vec![confirmed_ops[5].txid.to_string()]));
		let spent_confirmed_srv = spent_confirmed.clone();
		let gettxout_false_calls = Arc::new(Mutex::new(0usize));
		let gettxout_false_calls_srv = gettxout_false_calls.clone();
		let gettxout_true_calls = Arc::new(Mutex::new(0usize));
		let gettxout_true_calls_srv = gettxout_true_calls.clone();
		let mp_create_txid = mp_create.txid().to_string();
		let mp_spend_op2_txid = confirmed_ops[2].txid.to_string();
		let mp_spend_txid = mp_spend_op2.txid().to_string();
		let mp_spend_txid_srv = mp_spend_txid.clone();

		let (url, _) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let method = call["method"].as_str().unwrap_or("");
			let params = call["params"].as_array().cloned().unwrap_or_default();
			let tip = tip_hash_srv.lock().unwrap().clone();
			let mp = mempool_ids_srv.lock().unwrap().clone();
			let res = match method {
				"getblockchaininfo" => json!({
					"chain": "test", "blocks": 200u64, "headers": 200u64,
					"bestblockhash": tip, "mediantime": 1_800_000_000u64,
					"initialblockdownload": false,
				}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!(mp),
				"getrawtransaction" => {
					let t = params[0].as_str().unwrap_or("");
					if let Some(raw) = tx_map.get(t) {
						json!(raw)
					} else {
						return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
					}
				},
				"gettxout" => {
					let t = params[0].as_str().unwrap_or("");
					let vout = params[1].as_u64().unwrap_or(0);
					let include_mp = params.get(2).and_then(|v| v.as_bool()).unwrap_or(true);
					if include_mp {
						*gettxout_true_calls_srv.lock().unwrap() += 1;
					} else {
						*gettxout_false_calls_srv.lock().unwrap() += 1;
					}
					if t == mp_create_txid {
						if include_mp && vout == 0 && mp.contains(&mp_create_txid) {
							json!({"bestblock": tip, "confirmations": 0, "value": 1.0})
						} else {
							json!(null)
						}
					} else if spent_confirmed_srv.lock().unwrap().iter().any(|s| s == t) {
						json!(null)
					} else if include_mp && t == mp_spend_op2_txid && mp.contains(&mp_spend_txid_srv) {
						json!(null)
					} else {
						json!({"bestblock": tip, "confirmations": 10, "value": 1.0})
					}
				},
				_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
			};
			json!({"id": id, "result": res, "error": null})
		});

		let c = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();

		// Pass 1: op0..4 unspent (pegin input must not mark op0 spent), op5 spent on-chain,
		// mp_created_op0 unspent in mempool, mp_created_op1 created+spent in mempool (false without live call).
		let r1 = c.unspent_many(&all_ops).unwrap();
		assert_eq!(r1, vec![true, true, true, true, true, false, true, false]);
		let false_after_p1 = *gettxout_false_calls.lock().unwrap();
		assert_eq!(false_after_p1, all_ops.len(), "pass 1 queries confirmed UTXO state once per outpoint");
		assert_eq!(*gettxout_true_calls.lock().unwrap(), 1, "only unspent mempool-created output checks gettxout(..., true)");

		// Pass 2: mempool changes at the SAME tip (new unrelated tx + spend of op2).
		*mempool_ids.lock().unwrap() = vec![
			mp_unrelated_2.txid().to_string(),
			mp_create.txid().to_string(),
			mp_spend_created.txid().to_string(),
			mp_spend_op2.txid().to_string(),
		];
		c.still_gap();
		let r2 = c.unspent_many(&all_ops).unwrap();
		assert_eq!(r2, vec![true, true, false, true, true, false, true, false],
			"must detect mempool spend of op2 while preserving all other outputs");
		assert_eq!(*gettxout_false_calls.lock().unwrap(), false_after_p1,
			"mempool-only change at same tip must reuse Memo::view with zero new gettxout(..., false) calls");

		// Pass 3: tip advances (op3 now spent on-chain, mp_create left mempool).
		*tip_hash.lock().unwrap() = "22".repeat(32);
		spent_confirmed.lock().unwrap().push(confirmed_ops[3].txid.to_string());
		*mempool_ids.lock().unwrap() = vec![
			mp_unrelated_2.txid().to_string(),
			mp_spend_op2.txid().to_string(),
		];
		c.still_gap();
		let r3 = c.unspent_many(&all_ops).unwrap();
		assert_eq!(r3, vec![true, true, false, false, true, false, false, false],
			"tip change must refresh confirmed cache and detect op3 spent + mp_create gone");
		assert!(*gettxout_false_calls.lock().unwrap() > false_after_p1,
			"tip change must re-read confirmed UTXOs");

		// Pass 4: mempool exceeds MEMPOOL_UNSPENT_MOST — falls back cleanly to gettxout(..., true).
		let true_before_p4 = *gettxout_true_calls.lock().unwrap();
		*mempool_ids.lock().unwrap() = (0..(ChainSource::MEMPOOL_UNSPENT_MOST + 1))
			.map(|i| format!("{:064x}", i + 1000))
			.collect();
		c.still_gap();
		let r4 = c.unspent_many(&all_ops).unwrap();
		assert_eq!(r4, vec![true, true, true, false, true, false, false, false]);
		assert_eq!(*gettxout_true_calls.lock().unwrap() - true_before_p4, all_ops.len(),
			"oversized mempool must fall back to gettxout(..., true)");
	}

	#[test]
	fn unspent_many_handles_multichunk_bestblock_mismatch_and_nonbatch_guard() {
		use elements::hashes::Hash as _;
		let _serial = gap_serial();

		// Case 1: 70 outpoints (2 chunks: 61 + 9); outpoint #5 reports a newer bestblock T2
		// and is actually spent in T2's mempool, while outpoint #65 is spent on-chain.
		let ops: Vec<OutPoint> = (0..70u8)
			.map(|i| OutPoint::new(Txid::from_byte_array([i + 1; 32]), 0))
			.collect();
		let tip1 = "11".repeat(32);
		let tip2 = "22".repeat(32);
		let op5_str = ops[5].txid.to_string();
		let op65_str = ops[65].txid.to_string();
		let node_tip = Arc::new(Mutex::new(tip1.clone()));
		let node_tip_srv = node_tip.clone();
		let tip2_srv = tip2.clone();

		let (url, _) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let method = call["method"].as_str().unwrap_or("");
			let params = call["params"].as_array().cloned().unwrap_or_default();
			let res = match method {
				"getblockchaininfo" => {
					let t = node_tip_srv.lock().unwrap().clone();
					json!({
						"chain": "test", "blocks": if t == tip2_srv { 201u64 } else { 200u64 },
						"headers": 201u64, "bestblockhash": t, "mediantime": 1_800_000_000u64,
						"initialblockdownload": false,
					})
				},
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!([]),
				"gettxout" => {
					let t = params[0].as_str().unwrap_or("");
					let include_mp = params.get(2).and_then(|v| v.as_bool()).unwrap_or(true);
					if t == op5_str {
						// Advance node tip to T2 right when op5 is queried: confirmed at T2, spent in T2 mempool.
						*node_tip_srv.lock().unwrap() = tip2_srv.clone();
						if include_mp {
							json!(null)
						} else {
							json!({"bestblock": tip2_srv, "confirmations": 1, "value": 1.0})
						}
					} else if t == op65_str {
						json!(null)
					} else {
						let cur = node_tip_srv.lock().unwrap().clone();
						json!({"bestblock": cur, "confirmations": 5, "value": 1.0})
					}
				},
				_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
			};
			json!({"id": id, "result": res, "error": null})
		});

		let c = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		let res = c.unspent_many(&ops).unwrap();
		assert_eq!(res.len(), 70);
		for (i, u) in res.iter().enumerate() {
			let expected = i != 5 && i != 65;
			assert_eq!(*u, expected, "mismatch at index {}", i);
		}
		// Remaining 64 outpoints after op5 were handed off cleanly to batched unspent_many_live.
		assert!(c.asked_by_method().get("gettxout").copied().unwrap_or(0) <= 1,
			"tail after bestblock mismatch must be batched: {:?}", c.asked_by_method());

		// Case 2: non-batching node with 5 uncached mempool txs and 3 outpoints must skip snapshot (0 getrawtransaction).
		let raw_tx_calls = Arc::new(Mutex::new(0usize));
		let raw_tx_calls_srv = raw_tx_calls.clone();
		let (url2, _) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let method = call["method"].as_str().unwrap_or("");
			let res = match method {
				"getblockchaininfo" => json!({
					"chain": "test", "blocks": 200u64, "headers": 200u64,
					"bestblockhash": "11".repeat(32), "mediantime": 1_800_000_000u64,
					"initialblockdownload": false,
				}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!((0..5u8).map(|i| format!("{:064x}", i + 50)).collect::<Vec<_>>()),
				"getrawtransaction" => {
					*raw_tx_calls_srv.lock().unwrap() += 1;
					return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
				},
				"gettxout" => json!({"bestblock": "11".repeat(32), "confirmations": 5, "value": 1.0}),
				_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
			};
			json!({"id": id, "result": res, "error": null})
		});
		let c2 = ChainSource::new(&url2, Some("u"), Some("p"), None).held_still();
		c2.memo.lock().unwrap().batch = Some(false);
		let r_nb = c2.unspent_many(&ops[..3]).unwrap();
		assert_eq!(r_nb, vec![true, true, true]);
		assert_eq!(*raw_tx_calls.lock().unwrap(), 0,
			"non-batching node with more uncached mempool txs than outpoints must skip snapshot");

		// Case 3: batching node with 5 uncached mempool txs and 3 outpoints must also skip snapshot.
		let c3 = ChainSource::new(&url2, Some("u"), Some("p"), None).held_still();
		let r_b = c3.unspent_many(&ops[..3]).unwrap();
		assert_eq!(r_b, vec![true, true, true]);
		assert_eq!(*raw_tx_calls.lock().unwrap(), 0,
			"batching node with more uncached mempool txs than outpoints must skip snapshot");
	}

	/// `Memo::active_txs` and node-global unoperational explicit tip detection
	/// (`escapestall: true`, `peers_synced: false`, untrusted clock) eliminate
	/// redundant `getrawtransaction`, `getblock`, and explicit `getblockheader`
	/// RPCs across commands, mempool churn, and chain growth while preserving
	/// certified legacy finality and evicting reorged heights immediately.
	#[test]
	fn active_txs_and_unoperational_tip_cache_across_growth_and_evict_on_reorg() {
		use elements::hashes::Hash as _;

		let make_block = |height: u32, anchor_h: u32, prev: BlockHash, tag: u8| {
			let coinbase = Transaction {
				version: 2,
				lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output: OutPoint::null(),
					script_sig: Script::from(vec![0x04, (height & 0xff) as u8, tag, 0x77, 0x01]),
					sequence: elements::Sequence::MAX,
					..Default::default()
				}],
				output: vec![TxOut::default()],
			};
			let tx = Transaction {
				version: 2,
				lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([tag; 32]), height),
					sequence: elements::Sequence::MAX,
					..Default::default()
				}],
				output: vec![TxOut { value: elements::confidential::Value::Explicit(1_000 + u64::from(height)), ..Default::default() }],
			};
			let txid = tx.txid();
			let mut blk = Block {
				header: BlockHeader {
					version: 0x20000000,
					prev_blockhash: prev,
					merkle_root: elements::TxMerkleNode::all_zeros(),
					time: 1_800_000_000 + height * 60,
					height,
					bitcoin_anchor: Some((anchor_h, BlockHash::from_byte_array([anchor_h as u8; 32]))),
					pos_witness: None,
					ext: elements::BlockExtData::Proof {
						challenge: Script::new(),
						solution: Script::new(),
					},
				},
				txdata: vec![coinbase, tx.clone()],
			};
			commit_block_witnesses(&mut blk);
			let hash = blk.block_hash();
			(
				tx,
				hash,
				txid,
				hex(&elements::encode::serialize(&blk)),
				hex(&elements::encode::serialize(&blk.header)),
			)
		};

		let (_, h0, tx_leg, b0_hex, hdr0_hex) = make_block(0, 50, BlockHash::all_zeros(), 0x10);
		let (_, h1, tx1, b1_hex, hdr1_hex) = make_block(1, 51, h0, 0x11);
		let (tx2_raw, h2, tx2, b2_hex, hdr2_hex) = make_block(2, 52, h1, 0x12);
		let (_, h3, tx3, b3_hex, hdr3_hex) = make_block(3, 53, h2, 0x13);
		let (_, h4, _, b4_hex, hdr4_hex) = make_block(4, 54, h3, 0x14);

		// Reorg branch forking at height 1 (`h2_fork` -> `h3_fork`, re-mining `tx2` at height 3 and dropping `tx3`).
		let (_, h2_fork, _, b2_fork_hex, hdr2_fork_hex) = make_block(2, 55, h1, 0x22);

		let mut b3_fork_blk = Block {
			header: BlockHeader {
				version: 0x20000000,
				prev_blockhash: h2_fork,
				merkle_root: elements::TxMerkleNode::all_zeros(),
				time: 1_800_000_000 + 3 * 60,
				height: 3,
				bitcoin_anchor: Some((56, BlockHash::from_byte_array([56; 32]))),
				pos_witness: None,
				ext: elements::BlockExtData::Proof {
					challenge: Script::new(),
					solution: Script::new(),
				},
			},
			txdata: vec![
				Transaction {
					version: 2,
					lock_time: elements::LockTime::ZERO,
					input: vec![elements::TxIn {
						previous_output: OutPoint::null(),
						script_sig: Script::from(vec![0x04, 0x03, 0x33, 0x88, 0x01]),
						sequence: elements::Sequence::MAX,
						..Default::default()
					}],
					output: vec![TxOut::default()],
				},
				tx2_raw,
			],
		};
		commit_block_witnesses(&mut b3_fork_blk);
		let h3_fork = b3_fork_blk.block_hash();
		let b3_fork_hex = hex(&elements::encode::serialize(&b3_fork_blk));
		let hdr3_fork_hex = hex(&elements::encode::serialize(&b3_fork_blk.header));

		#[derive(Clone, Copy)]
		enum UnopKind {
			Operational,
			EscapeStall,
			PeersUnsynced,
			UntrustedClock,
		}

		struct MockState {
			tip_h: u64,
			tip_hash: BlockHash,
			mode: UnopKind,
			mempool: Vec<String>,
			by_height: HashMap<u64, BlockHash>,
			by_tx: HashMap<String, BlockHash>,
			rawtx_queried: Vec<String>,
			hdr_verbose_queried: Vec<String>,
			blk_queried: Vec<String>,
		}

		let mut by_blk: HashMap<String, (u64, Option<BlockHash>, String, String, bool)> = HashMap::new();
		by_blk.insert(h0.to_string(), (0, None, b0_hex, hdr0_hex, false));
		by_blk.insert(h1.to_string(), (1, Some(h0), b1_hex, hdr1_hex, true));
		by_blk.insert(h2.to_string(), (2, Some(h1), b2_hex, hdr2_hex, true));
		by_blk.insert(h3.to_string(), (3, Some(h2), b3_hex, hdr3_hex, true));
		by_blk.insert(h4.to_string(), (4, Some(h3), b4_hex, hdr4_hex, true));
		by_blk.insert(h2_fork.to_string(), (2, Some(h1), b2_fork_hex, hdr2_fork_hex, true));
		by_blk.insert(h3_fork.to_string(), (3, Some(h2_fork), b3_fork_hex, hdr3_fork_hex, true));

		let st = Arc::new(Mutex::new(MockState {
			tip_h: 3,
			tip_hash: h3,
			mode: UnopKind::Operational,
			mempool: vec![],
			by_height: HashMap::from([(0, h0), (1, h1), (2, h2), (3, h3)]),
			by_tx: HashMap::from([
				(tx_leg.to_string(), h0),
				(tx1.to_string(), h1),
				(tx2.to_string(), h2),
				(tx3.to_string(), h3),
			]),
			rawtx_queried: vec![],
			hdr_verbose_queried: vec![],
			blk_queried: vec![],
		}));
		let st_srv = st.clone();

		let (url, _) = spawn_mock_rpc(move |call| {
			let id = call["id"].clone();
			let method = call["method"].as_str().unwrap_or("");
			let params = call["params"].as_array().cloned().unwrap_or_default();
			let mut s = st_srv.lock().unwrap();
			let res = match method {
				"getblockchaininfo" => json!({
					"chain": "test", "blocks": s.tip_h, "headers": s.tip_h,
					"bestblockhash": s.tip_hash.to_string(),
					"mediantime": 1_800_000_000u64 + s.tip_h * 60,
					"initialblockdownload": false,
				}),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getrawmempool" => json!(s.mempool),
				"getmempoolentry" => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not in mempool"}}),
				"getblockhash" => {
					let h = params[0].as_u64().unwrap_or(u64::MAX);
					match s.by_height.get(&h) {
						Some(bh) => json!(bh.to_string()),
						None => return json!({"id": id, "result": null, "error": {"code": -8, "message": "out of range"}}),
					}
				},
				"getblock" => {
					let q = params[0].as_str().unwrap_or("").to_string();
					s.blk_queried.push(q.clone());
					match by_blk.get(&q) {
						Some((_, _, bhex, _, _)) => json!(bhex),
						None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}}),
					}
				},
				"getblockheader" => {
					let q = params[0].as_str().unwrap_or("").to_string();
					let verbose = params.get(1) == Some(&json!(true));
					let Some((h, prev_bh, _, hdr_hex, is_explicit)) = by_blk.get(&q) else {
						return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
					};
					if !verbose {
						json!(hdr_hex)
					} else {
						s.hdr_verbose_queried.push(q.clone());
						let active = s.by_height.get(h).is_some_and(|bh| bh.to_string() == q);
						let confs: i64 = if active { (s.tip_h.saturating_sub(*h) + 1) as i64 } else { -1 };
						let mut out = if !*is_explicit {
							json!({"hash": q, "height": *h, "confirmations": confs, "poscertified": true, "mediantime": 1_800_000_000u64})
						} else {
							let (anchor_st, stall, peers, op) = match s.mode {
								UnopKind::Operational => ("standing", false, true, true),
								UnopKind::EscapeStall => ("undecided", true, true, false),
								UnopKind::PeersUnsynced => ("undecided", false, false, false),
								UnopKind::UntrustedClock => ("standing", false, true, false),
							};
							json!({
								"hash": q, "height": *h, "confirmations": confs,
								"posfinal": true, "anchordepth": 3, "proofheight": s.tip_h,
								"anchorstatus": anchor_st, "unresolvedconflict": false,
								"escapestall": stall, "peers_synced": peers, "chain_operational": op,
								"mediantime": 1_800_000_000u64 + *h * 60,
							})
						};
						if let Some(p) = prev_bh {
							out["previousblockhash"] = json!(p.to_string());
						}
						out
					}
				},
				"getrawtransaction" => {
					let t = params[0].as_str().unwrap_or("").to_string();
					s.rawtx_queried.push(t.clone());
					match s.by_tx.get(&t) {
						Some(bh) => {
							let &(h, _, _, _, _) = &by_blk[&bh.to_string()];
							json!({"txid": t, "blockhash": bh.to_string(), "confirmations": s.tip_h.saturating_sub(h) + 1})
						},
						None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}}),
					}
				},
				_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
			};
			json!({"id": id, "result": res, "error": null})
		});

		let c = ChainSource::new(&url, Some("u"), Some("p"), None).held_still();
		let all_txs = [tx_leg, tx1, tx2, tx3];

		// 1. Warm on operational chain: legacy block (h0) and explicit blocks (h1..=h3) are all Final.
		c.read_ahead_finality(&all_txs);
		for tx in all_txs {
			assert!(c.finality(&tx).unwrap().is_final(), "{} must be final when operational", tx);
		}

		// 2. Under all three node-global unoperational modes + mempool churn:
		//    - legacy block h0 stays Final (0 header re-reads via Memo::certified);
		//    - explicit blocks h1..=h3 resolve as Unsettled with ONLY 1 tip getblockheader call
		//      and 0 getrawtransaction / 0 getblock calls.
		for (idx, mode) in [UnopKind::EscapeStall, UnopKind::PeersUnsynced, UnopKind::UntrustedClock].into_iter().enumerate() {
			{
				let mut s = st.lock().unwrap();
				s.mode = mode;
				s.mempool = vec![format!("{:064x}", idx + 1)];
				s.rawtx_queried.clear();
				s.hdr_verbose_queried.clear();
				s.blk_queried.clear();
			}
			c.new_command();
			c.read_ahead_finality(&all_txs);
			assert!(c.finality(&tx_leg).unwrap().is_final(), "certified legacy block must stay Final under node-unoperational tip");
			for (eh, etx) in [(1, tx1), (2, tx2), (3, tx3)] {
				assert_eq!(c.finality(&etx).unwrap(), Finality::Unsettled { height: eh });
			}
			let s = st.lock().unwrap();
			assert!(s.rawtx_queried.is_empty(), "active_txs must serve tx locations across mempool churn: {:?}", s.rawtx_queried);
			assert!(s.blk_queried.is_empty(), "verified_tx_blocks must prevent block re-fetch: {:?}", s.blk_queried);
			assert_eq!(s.hdr_verbose_queried, vec![h3.to_string()], "only tip verbose header should be read");
		}

		// 3. Chain grows to height 4 under EscapeStall: active_txs carries across growth with 0 rawtx / 0 block calls.
		{
			let mut s = st.lock().unwrap();
			s.mode = UnopKind::EscapeStall;
			s.tip_h = 4;
			s.tip_hash = h4;
			s.by_height.insert(4, h4);
			s.rawtx_queried.clear();
			s.hdr_verbose_queried.clear();
			s.blk_queried.clear();
		}
		c.new_command();
		c.read_ahead_finality(&all_txs);
		assert!(c.finality(&tx_leg).unwrap().is_final());
		for (eh, etx) in [(1, tx1), (2, tx2), (3, tx3)] {
			assert_eq!(c.finality(&etx).unwrap(), Finality::Unsettled { height: eh });
		}
		{
			let s = st.lock().unwrap();
			assert!(s.rawtx_queried.is_empty(), "active_txs must carry across chain growth: {:?}", s.rawtx_queried);
			assert!(s.blk_queried.is_empty());
			assert_eq!(s.hdr_verbose_queried, vec![h4.to_string()]);
		}

		// 4. Reorg replaces heights 2..=4 with `h2_fork -> h3_fork` (`tx2` moved to height 3, `tx3` dropped):
		//    evicts heights > 1 while preserving `tx_leg` (height 0) and `tx1` (height 1) with 0 rawtx calls for them.
		{
			let mut s = st.lock().unwrap();
			s.tip_h = 3;
			s.tip_hash = h3_fork;
			s.by_height.remove(&4);
			s.by_height.insert(2, h2_fork);
			s.by_height.insert(3, h3_fork);
			s.by_tx.insert(tx2.to_string(), h3_fork);
			s.by_tx.remove(&tx3.to_string());
			s.rawtx_queried.clear();
			s.hdr_verbose_queried.clear();
			s.blk_queried.clear();
		}
		c.new_command();
		c.read_ahead_finality(&all_txs);
		assert!(c.finality(&tx_leg).unwrap().is_final());
		assert_eq!(c.finality(&tx1).unwrap(), Finality::Unsettled { height: 1 });
		assert_eq!(c.finality(&tx2).unwrap(), Finality::Unsettled { height: 3 });
		assert_eq!(c.finality(&tx3).unwrap(), Finality::NotInChain { in_mempool: false });
		{
			let s = st.lock().unwrap();
			assert!(!s.rawtx_queried.contains(&tx_leg.to_string()), "height 0 below fork must not be re-queried");
			assert!(!s.rawtx_queried.contains(&tx1.to_string()), "height 1 at fork ancestor must not be re-queried");
			assert!(s.rawtx_queried.contains(&tx2.to_string()), "reorged tx2 above fork must be re-queried live");
			assert!(s.rawtx_queried.contains(&tx3.to_string()), "reorged tx3 above fork must be re-queried live");
		}
	}

	/// A view stands for up to [`VIEW_FOR`] while the node's own reads answer
	/// from whatever chain it follows by then. A transaction read in a view of
	/// the old tip, after the node reorganised, names a block of the new
	/// branch: it must not pass for evidence that what was read below it on
	/// the old branch is still in the chain.
	#[test]
	fn active_txs_read_across_a_reorg_within_one_view_keep_no_stale_ancestor() {
		// Heights 0 and 1 shared, then two branches: 2a..=4a and 2b..=5b.
		let node = ForkNode::start(4, 5, true);
		let (tx_shared, tx_a2, tx_b3) = (node.a[1].txid, node.a[2].txid, node.b[3].txid);

		let c = ChainSource::new(&node.url, Some("u"), Some("p"), None).held_still();
		assert!(c.finality(&tx_shared).unwrap().in_chain());
		assert!(c.finality(&tx_a2).unwrap().in_chain());
		// The node reorganises; the view of 4a still stands.
		node.follow(&node.b);
		assert_eq!(c.finality(&tx_b3).unwrap(), Finality::Unsettled { height: 3 });
		assert_eq!(c.tip().unwrap().hash, node.a[4].hash, "the old view still stands");
		// The next command sees 5b.
		c.new_command();
		assert_eq!(c.finality(&tx_a2).unwrap(), Finality::NotInChain { in_mempool: false },
			"a transaction only the old branch held must be seen out of the chain at once");
		assert_eq!(c.finality(&tx_shared).unwrap(), Finality::Unsettled { height: 1 });
		assert_eq!(c.finality(&tx_b3).unwrap(), Finality::Unsettled { height: 3 });
	}

	/// The node goes to another branch and comes back to the same tip (or to
	/// a block on top of it) within one view: what was read of the other
	/// branch meanwhile, kept under a tip that never seemed to move, is never
	/// taken as proven, and is not answered once the view is looked at again.
	#[test]
	fn active_txs_read_on_a_branch_the_node_came_back_from_are_not_kept() {
		for batch in [true, false] {
			for grown in [false, true] {
				let node = ForkNode::start(5, 5, true);
				let a4 = &node.a[..=4];
				node.follow(a4);
				let (tx_shared, tx_a2, tx_b3) = (node.a[1].txid, node.a[2].txid, node.b[3].txid);
				let c = ChainSource::new(&node.url, Some("u"), Some("p"), None).held_still();
				if !batch {
					let mut m = c.memo.lock().unwrap();
					m.batch = Some(false);
					m.refused_batch = Some(m.now());
				}
				let ctx = format!("batch {}, grown {}", batch, grown);

				// The view of 4a, a transaction of it proven by a second look.
				assert_eq!(c.tx_block(&tx_shared).unwrap(), Some((node.a[1].hash, 1)), "{}", ctx);
				let tip = c.tip().unwrap();
				assert_eq!(c.verified_active_block(&tip, &tx_shared), None, "read, not proven: {}", ctx);
				let (anchors, drops) = (c.anchor_word().unwrap(), c.view_drops());
				assert!(c.still_stands(&tip, &anchors, drops).unwrap(), "{}", ctx);
				assert_eq!(c.verified_active_block(&tip, &tx_shared), Some((node.a[1].hash, 1, true)), "{}", ctx);

				// 4a -> b: read within the view of 4a.
				node.follow(&node.b);
				assert_eq!(c.tx_block(&tx_b3).unwrap(), Some((node.b[3].hash, 3)), "{}", ctx);
				assert_eq!(c.tip().unwrap(), tip, "the view of 4a still stands: {}", ctx);
				assert_eq!(c.verified_active_block(&tip, &tx_b3), None, "{}", ctx);

				// b -> 4a (or 5a, on top of it).
				node.follow(if grown { &node.a } else { a4 });
				c.new_command();
				assert_eq!(c.tip().unwrap().hash, if grown { node.a[5].hash } else { tip.hash }, "{}", ctx);
				assert_eq!(c.tx_block(&tx_b3).unwrap(), None, "a block of the branch left is not in the chain: {}", ctx);
				let tip = c.tip().unwrap();
				assert_eq!(c.verified_active_block(&tip, &tx_b3), None, "{}", ctx);
				assert_eq!(c.finality(&tx_b3).unwrap(), Finality::NotInChain { in_mempool: false }, "{}", ctx);
				assert!(!c.still_stands(&tip, &anchors, drops).unwrap(), "what was read since then is of two branches: {}", ctx);
				assert_eq!(c.tx_block(&tx_a2).unwrap(), Some((node.a[2].hash, 2)), "{}", ctx);
				assert_eq!(c.tx_block(&tx_shared).unwrap(), Some((node.a[1].hash, 1)), "{}", ctx);

				// The same, found by the look that ends a pass.
				c.drop_view();
				assert_eq!(c.tip().unwrap(), tip, "{}", ctx);
				let drops = c.view_drops();
				node.follow(&node.b);
				assert!(c.tx_block(&node.b[2].txid).unwrap().is_some(), "{}", ctx);
				node.follow(if grown { &node.a } else { a4 });
				assert!(!c.still_stands(&tip, &anchors, drops).unwrap(), "{}", ctx);
				assert_eq!(c.verified_active_block(&tip, &node.b[2].txid), None, "{}", ctx);
			}
		}
	}

	/// The node goes to another branch between two calls of the batch that
	/// proves a block: the look at its head finds the old tip, the height after
	/// it the other branch's block, which is not proven on the old tip's chain.
	#[test]
	fn a_block_is_not_proven_by_a_batch_the_node_moved_within() {
		let node = ForkNode::start(4, 5, true);
		let tx_b3 = node.b[3].txid;
		let c = ChainSource::new(&node.url, Some("u"), Some("p"), None).held_still();
		let tip = c.tip().unwrap();
		let (anchors, drops) = (c.anchor_word().unwrap(), c.view_drops());
		assert_eq!(c.memo.lock().unwrap().batch, Some(true));
		node.follow(&node.b);
		assert_eq!(c.tx_block(&tx_b3).unwrap(), Some((node.b[3].hash, 3)));
		// On a for the look, and for the one the heights are carried with; on
		// b from the call after that one.
		node.follow(&node.a);
		node.then_after("getblockchaininfo", &node.a);
		node.then_after("getblockchaininfo", &node.b);
		assert!(!c.still_stands(&tip, &anchors, drops).unwrap());
		assert!(node.settled(), "the node moved within the batch");
		assert_eq!(c.verified_active_block(&tip, &tx_b3), None);
	}

	/// The blocks of `active_txs` are those holding one of them: making room
	/// among the transactions makes room among the blocks, and drops what the
	/// view keeps of a transaction whose block was not proven.
	#[test]
	fn active_blocks_are_bounded_with_active_txs() {
		use elements::hashes::Hash as _;
		let id = |i: u32| { let mut b = [0u8; 32]; b[..4].copy_from_slice(&i.to_le_bytes()); b };
		let tx = |i: u32| Txid::from_byte_array(id(i));
		let block = |i: u32| BlockHash::from_byte_array(id(i));
		let tip = (9_999_999, block(u32::MAX));
		let mut m = Memo::default();
		let kept = |i: u32| ChainSource::read_key("getrawtransaction", &[json!(tx(i).to_string()), json!(true)]);
		m.insert_view(kept(0), Ok(json!({"blockhash": "x"})));
		m.insert_view(kept(1), Ok(json!({"blockhash": "x"})));
		// Two transactions in each of the first two blocks, one in every other.
		for i in 0..4 {
			m.insert_active_tx(tip, tx(i), block(i / 2), 1, true, 0);
		}
		m.insert_active_tx(tip, tx(0), block(0), 1, true, 0);
		assert_eq!((m.active_blocks.len(), m.active_blocks[&block(0)].txs), (2, 2), "read again, counted once");
		let most = ACTIVE_TXS_MOST as u32;
		for i in 4..most {
			m.insert_active_tx(tip, tx(i), block(i), 1, true, 0);
		}
		assert_eq!((m.active_txs.len(), m.active_blocks.len()), (ACTIVE_TXS_MOST, ACTIVE_TXS_MOST - 2));
		// The oldest is tx 1 (tx 0 was read again since).
		m.insert_active_tx(tip, tx(most), block(most), 1, true, 0);
		assert_eq!(m.active_blocks[&block(0)].txs, 1);
		assert!(!m.view.contains_key(&kept(1)) && m.view.contains_key(&kept(0)));
		for i in 1..=100 {
			m.insert_active_tx(tip, tx(most + i), block(most + i), 1, true, 0);
		}
		assert!(!m.active_blocks.contains_key(&block(0)) && !m.active_blocks.contains_key(&block(1)));
		assert_eq!(m.active_txs.len(), ACTIVE_TXS_MOST);
		assert_eq!(m.active_blocks.values().map(|b| b.txs).sum::<usize>(), ACTIVE_TXS_MOST);
		m.clear_active_txs();
		assert!(m.active_blocks.is_empty());
	}

	/// Every window holds at most [`FINALITY_PREFETCH_CHUNK`] distinct
	/// transactions, covers each item it reaches whole, and the next is asked
	/// for only once it is consumed.
	#[test]
	fn finality_windows_hold_a_chunk_of_distinct_transactions() {
		use elements::hashes::Hash as _;
		let tx = |i: usize| { let mut b = [0u8; 32]; b[..8].copy_from_slice(&(i as u64).to_le_bytes()); Txid::from_byte_array(b) };
		// Two each, one of them shared by three items; some with none.
		let items: Vec<Vec<Txid>> = (0..300).map(|i| if i % 50 == 7 { vec![] } else { vec![tx(i), tx(1_000 + i / 3), tx(i)] }).collect();
		let mut windows = FinalityWindows::new(items.clone());
		let (mut held, mut asked) = (BTreeSet::new(), 0);
		for (i, item) in items.iter().enumerate() {
			if let Some(w) = windows.at(i) {
				assert_eq!(w.iter().collect::<BTreeSet<_>>().len(), w.len(), "each once");
				assert!(w.len() <= FINALITY_PREFETCH_CHUNK, "{} at {}", w.len(), i);
				held = w.into_iter().collect();
				asked += 1;
			}
			assert!(item.iter().all(|t| held.contains(t)), "item {} is read ahead", i);
		}
		assert!(asked <= 8, "{} windows for some 400 transactions", asked);
		// Items passed over are read ahead for no one; one larger than a
		// window fills one.
		let mut windows = FinalityWindows::new(vec![vec![tx(1)], (0..200).map(tx).collect(), vec![tx(500)]]);
		assert_eq!(windows.at(0), Some(vec![tx(1)]));
		assert_eq!(windows.at(1).map(|w| w.len()), Some(FINALITY_PREFETCH_CHUNK));
		assert_eq!(windows.at(2), Some(vec![tx(500)]));
		assert_eq!((windows.at(2), windows.at(3)), (None, None));
	}

	/// No header stands for every block's verdict while it reports an
	/// unresolved conflict, or does not say there is none.
	#[test]
	fn an_unresolved_conflict_is_no_node_wide_stall() {
		let header = json!({"posfinal": false, "anchordepth": 0, "proofheight": -1, "anchorstatus": "undecided",
			"unresolvedconflict": false, "escapestall": true, "peers_synced": true, "chain_operational": false});
		assert!(header_node_unoperational(&header));
		for conflict in [json!(true), Value::Null] {
			let mut h = header.clone();
			h["unresolvedconflict"] = conflict;
			assert!(!header_node_unoperational(&h), "{}", h);
		}
	}
}
