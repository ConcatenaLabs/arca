//! The finality service: the server's one answer to "is this final".
//!
//! Sequentia reorganises whenever its Bitcoin anchor does, with no depth
//! limit, so nothing in the server counts confirmations or does height
//! arithmetic of its own. It asks this service, which follows the node's
//! active chain block by block into the database and answers, for any
//! transaction it was asked to watch, one of [`Finality`]:
//!
//! - not in the active chain;
//! - in a block the committee has not certified;
//! - settled: in a certified block, its anchor not yet buried enough;
//! - final: certified, and its anchor buried `anchor_depth` Bitcoin blocks.
//!
//! A block reporting `posfinal` needs its own standing proof, no unresolved
//! conflict and an operational chain each time it is checked. A legacy
//! block can inherit a stored certificate or the live verdict of its first
//! explicit descendant. Burial is the difference in anchor heights
//! from the tip, capped by the depth reported for that block. The node
//! must validate its anchors against the parent chain (`-validateanchor`), and
//! nothing becomes final while it reports its tip's anchor as anything but
//! `ok`.
//!
//! Each pass connects new blocks in order and disconnects, tip first, every
//! block the node's chain no longer holds, however deep. Each change is
//! published as a [`ChainEvent`]: a disconnection names every watched
//! transaction the block held, so whatever relied on one can check again, and
//! a pass ends with [`ChainEvent::Synced`], after which finality may have
//! advanced. A subscriber that falls behind the channel's capacity is told it
//! lagged and checks everything it relies on.
//!
//! Each pass also scans every new block, and the mempool, for outputs paying
//! an Arca script the server knows and for spends of the outpoints it
//! watches, recording each sighting for good. The mempool's share of a pass is
//! bounded in time ([`MEMPOOL_BUDGET`]): what it did not reach is read on the
//! next pass, so a busy mempool or a slow node delays a sighting, never the
//! blocks or finality.
//!
//! The service says where it is ([`FinalityService::progress`]): the height it
//! has followed to, the node's, how long its last pass took and whether the
//! tip's anchor was ok. A pass that takes longer than [`SLOW_PASS`], or that
//! starts more than [`LAG_BLOCKS`] blocks behind the node, is logged.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use elements::hashes::Hash;
use elements::{BlockHash, Txid};
use tokio::sync::{broadcast, Mutex, RwLock};

use super::{ChainError, ChainSource, HeaderFinality, HeaderInfo};
use crate::store::{BlockRow, Scan, Store, StoreError};

/// Whether the chain's blocks carry a committee's certificate, and so whether
/// finality waits for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Certification {
	/// Every live Sequentia chain: a block is settled once certified.
	Required,
	/// A chain without a committee (a custom test chain): only the anchor
	/// decides. The service refuses this on a chain whose node reports
	/// certificates.
	NotOnThisChain,
}

#[derive(Debug, Clone)]
pub struct FinalityConfig {
	/// The Bitcoin blocks that must bury a block's anchor for it to be final:
	/// the operator's `[finality] anchor_depth`, 0 unless it asks for more.
	pub anchor_depth: u32,
	pub certification: Certification,
	/// The height to start following from on an empty database; the node's
	/// tip when `None`.
	pub start_height: Option<u64>,
	/// How often the service looks at the node.
	pub poll_interval: Duration,
	/// How far below the tip a block not yet certified is asked about again.
	pub cert_lookback: u64,
}

impl FinalityConfig {
	/// Certified, and the anchor buried two Bitcoin blocks: a deeper depth
	/// than the default, which an operator may ask for. The service's tests
	/// run at it so that the burial is proven.
	pub fn buried_two() -> FinalityConfig {
		FinalityConfig {
			anchor_depth: 2,
			certification: Certification::Required,
			start_height: None,
			poll_interval: Duration::from_secs(1),
			cert_lookback: 144,
		}
	}
}

/// Where a transaction stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finality {
	/// Not in a block of the active chain.
	NotInChain,
	/// In a block the committee has not certified.
	Unsettled { height: u64, block: BlockHash },
	/// In a certified block whose anchor is buried `depth` Bitcoin blocks,
	/// fewer than the rule asks.
	Settled { height: u64, block: BlockHash, depth: u64 },
	/// Certified, and its anchor buried `depth` Bitcoin blocks, at least the
	/// rule's.
	Final { height: u64, block: BlockHash, depth: u64 },
}

impl Finality {
	pub fn is_final(&self) -> bool {
		matches!(self, Finality::Final { .. })
	}

	pub fn in_chain(&self) -> bool {
		!matches!(self, Finality::NotInChain)
	}

	/// A short name for the state.
	pub fn name(&self) -> &'static str {
		match self {
			Finality::NotInChain => "not_in_chain",
			Finality::Unsettled { .. } => "unsettled",
			Finality::Settled { .. } => "settled",
			Finality::Final { .. } => "final",
		}
	}
}

/// A change to the active chain, as the service saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainEvent {
	/// A block joined the active chain.
	Connected { height: u64, hash: BlockHash },
	/// A block left the active chain. `watched` lists every watched
	/// transaction it held, with what it was watched for: each is no longer in
	/// the chain, and anything that relied on it is checked again.
	Disconnected { height: u64, hash: BlockHash, watched: Vec<(Txid, String)> },
	/// A pass is complete and the service is at the node's tip.
	Synced { height: u64, hash: BlockHash },
}

/// What a follower of [`FinalityService::subscribe`] takes in at once
/// ([`drain`]): the event it waited for and every one queued behind it.
#[derive(Debug, Default)]
pub struct Drained {
	/// The connections and disconnections, in order.
	pub events: Vec<ChainEvent>,
	/// Whether a pass of the service ended among them.
	pub synced: bool,
	/// How many events the receiver missed for falling behind.
	pub lagged: u64,
	/// Whether the service is gone.
	pub closed: bool,
}

impl Drained {
	fn take(&mut self, e: ChainEvent) {
		match e {
			ChainEvent::Synced { .. } => self.synced = true,
			e => self.events.push(e),
		}
	}
}

/// Waits for the service's next event and takes every one queued behind it,
/// so that one pass of a follower serves every pass of the service that
/// ended meanwhile. The service ends a pass every poll interval; a follower
/// that ran one pass per event would, once its passes take longer, fall
/// further behind with each, run them back to back for ever and miss events
/// once its queue is full.
pub async fn drain(rx: &mut broadcast::Receiver<ChainEvent>) -> Drained {
	let mut d = Drained::default();
	match rx.recv().await {
		Ok(e) => d.take(e),
		Err(broadcast::error::RecvError::Lagged(n)) => d.lagged += n,
		Err(broadcast::error::RecvError::Closed) => {
			d.closed = true;
			return d;
		},
	}
	loop {
		match rx.try_recv() {
			Ok(e) => d.take(e),
			Err(broadcast::error::TryRecvError::Lagged(n)) => d.lagged += n,
			Err(broadcast::error::TryRecvError::Empty) => break,
			Err(broadcast::error::TryRecvError::Closed) => {
				d.closed = true;
				break;
			},
		}
	}
	d
}

#[derive(Debug, thiserror::Error)]
pub enum FinalityError {
	#[error(transparent)]
	Store(#[from] StoreError),
	#[error(transparent)]
	Chain(#[from] ChainError),
	#[error("{0}")]
	Config(String),
}

#[derive(Debug, Default)]
struct ChainState {
	/// Highest stored `certified = true` block height confirmed to still report
	/// `HeaderFinality::Legacy(_)` during the last completed [`FinalityService::sync`]
	/// pass. `None` before the first pass or if the node now reports that block
	/// as `HeaderFinality::Explicit`.
	verified_legacy: Option<u64>,
}

/// See the [module documentation](self).
pub struct FinalityService {
	store: Store,
	source: Arc<dyn ChainSource>,
	config: FinalityConfig,
	events: broadcast::Sender<ChainEvent>,
	/// Whether the node last reported its tip's anchor as validated and in
	/// the parent's active chain.
	anchor_ok: AtomicBool,
	/// Held exclusively for a whole pass and while a transaction is added to
	/// the watch list, and shared while finality queries inspect the chain, so
	/// a pass cannot interleave with a watch or split a snapshot across a
	/// reorg while concurrent readers run in parallel.
	chain_lock: RwLock<ChainState>,
	/// Mempool transactions already scanned in recent passes; owned by
	/// [`Self::sync`].
	seen: Mutex<HashSet<Txid>>,
	/// Where the service stands, for [`FinalityService::progress`].
	progress: std::sync::Mutex<Progress>,
}

/// Where the service stands: what an operator reads to tell a follower that
/// keeps up from one that has fallen behind or stopped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Progress {
	/// The height of the highest block the service has followed.
	pub height: u64,
	/// The node's tip height, as the last pass read it.
	pub node_height: u64,
	/// How long the last complete pass took.
	pub last_pass_ms: u64,
	/// When the last complete pass ended, in unix seconds.
	pub last_pass_at: u64,
	/// Whether the node last reported its tip's anchor as validated and in
	/// the parent's active chain.
	pub anchor_ok: bool,
	/// Transactions in the node's mempool the scan has not reached yet.
	pub mempool_behind: u64,
	/// Passes that failed or panicked in a row, the last one included.
	pub failing_passes: u32,
	/// The Bitcoin height the followed tip's anchor commits to.
	pub anchor_height: u64,
	/// Since when (unix seconds) the tip's anchor has stood at that height:
	/// while it does not move, nothing new is buried and nothing new becomes
	/// final. It stands still while the parent chain is contested above it,
	/// the node anchoring at its last uncontested height.
	pub anchor_since: u64,
}

/// The longest a pass spends reading the mempool; the rest waits for the next.
pub const MEMPOOL_BUDGET: Duration = Duration::from_secs(5);
/// A pass that takes longer than this is logged.
pub const SLOW_PASS: Duration = Duration::from_secs(10);
/// A pass that starts this many blocks or more behind the node is logged.
pub const LAG_BLOCKS: u64 = 3;

/// The most transactions a pass reads from the mempool.
const MEMPOOL_BATCH: usize = 2_000;

impl FinalityService {
	/// A service following `source` into `store`. Refuses a node that does
	/// not validate its anchors, and a certification setting the node
	/// contradicts.
	pub async fn new(store: Store, source: Arc<dyn ChainSource>, config: FinalityConfig)
		-> Result<Arc<FinalityService>, FinalityError>
	{
		let s = Arc::new(FinalityService {
			store, source, config,
			events: broadcast::channel(4096).0,
			anchor_ok: AtomicBool::new(false),
			chain_lock: RwLock::new(ChainState::default()),
			seen: Mutex::new(HashSet::new()),
			progress: std::sync::Mutex::new(Progress::default()),
		});
		let anchor = s.call(|c| c.anchor_status()).await?;
		// The anchor's status from the start, so that what is final is final
		// before the first pass ends, however long it takes.
		s.anchor_ok.store(anchor.ok(), Ordering::SeqCst);
		if !anchor.validated {
			return Err(FinalityError::Config(
				"the node does not validate its anchors against the parent chain (-validateanchor), \
				 so it has no notion of finality".into(),
			));
		}
		let tip = s.call(|c| c.tip()).await?;
		let header = s.call(move |c| c.header(&tip)).await?;
		match (s.config.certification, header.certified) {
			(Certification::Required, None) => return Err(FinalityError::Config(
				"finality requires certification, and the node reports no committee certificate for its blocks".into(),
			)),
			(Certification::NotOnThisChain, Some(_)) => return Err(FinalityError::Config(
				"the node reports committee certificates; certification cannot be left out of finality on this chain".into(),
			)),
			_ => {},
		}
		Ok(s)
	}

	pub fn config(&self) -> &FinalityConfig {
		&self.config
	}

	pub fn source(&self) -> &Arc<dyn ChainSource> {
		&self.source
	}

	/// Where the service stands now.
	pub fn progress(&self) -> Progress {
		let mut p = self.progress.lock().map(|p| p.clone()).unwrap_or_default();
		p.anchor_ok = self.anchor_ok.load(Ordering::SeqCst);
		p
	}

	/// Whether the node last reported its tip's anchor as ok: while it does
	/// not, nothing is final.
	pub fn anchor_ok(&self) -> bool {
		self.anchor_ok.load(Ordering::SeqCst)
	}

	/// Changes to the active chain from now on.
	pub fn subscribe(&self) -> broadcast::Receiver<ChainEvent> {
		self.events.subscribe()
	}

	/// Runs a blocking call on the chain source.
	pub(crate) async fn call<T, F>(&self, f: F) -> Result<T, ChainError>
	where
		T: Send + 'static,
		F: FnOnce(&dyn ChainSource) -> Result<T, ChainError> + Send + 'static,
	{
		let source = self.source.clone();
		tokio::task::spawn_blocking(move || f(source.as_ref()))
			.await
			.map_err(|e| ChainError::Node(format!("the chain call did not finish: {}", e)))?
	}

	/// Follows the node at `poll_interval` until the task is dropped. Each
	/// pass runs as a task of its own, so a pass that fails, or panics, is
	/// logged and the next one runs: the follower never stops while the
	/// server runs.
	pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
		let me = self.clone();
		tokio::spawn(async move {
			let mut failing = 0u32;
			loop {
				let pass = me.clone();
				match tokio::spawn(async move { pass.sync().await }).await {
					Ok(Ok(())) => {
						if failing > 0 {
							log::info!("finality service: following again after {} failed pass(es)", failing);
						}
						failing = 0;
					},
					Ok(Err(e)) => {
						failing += 1;
						log::warn!("finality service: {}", e);
					},
					Err(e) => {
						failing += 1;
						log::error!("finality service: a pass panicked ({}); the next one runs in {:?}", e, me.config.poll_interval);
					},
				}
				if let Ok(mut p) = me.progress.lock() {
					p.failing_passes = failing;
				}
				tokio::time::sleep(me.config.poll_interval).await;
			}
		})
	}

	fn row(h: &HeaderInfo) -> BlockRow {
		BlockRow {
			hash: h.hash.to_byte_array(),
			height: h.height,
			prev_hash: h.prev.map(|p| p.to_byte_array()).unwrap_or([0; 32]),
			anchor_height: h.anchor.height as u64,
			anchor_hash: h.anchor.block_hash.to_byte_array(),
			median_time: h.median_time,
			certified: h.certified.unwrap_or(false),
		}
	}

	/// One pass: brings the stored chain to the node's tip, disconnecting and
	/// connecting as needed, refreshes certificates and the anchor's status,
	/// and scans the mempool.
	pub async fn sync(&self) -> Result<(), FinalityError> {
		let wait_started = Instant::now();
		let mut seen = self.seen.lock().await;
		let mut chain = self.chain_lock.write().await;
		let lock_wait = wait_started.elapsed();
		let started = Instant::now();
		let tip = self.call(|c| c.tip()).await?;
		let stored = self.store.tip_block().await?;

		// The node's chain from its tip down to the first block the store
		// holds, or to the lowest stored height.
		let lowest = match &stored {
			Some(_) => self.lowest_stored().await?,
			None => None,
		};
		let mut path: Vec<HeaderInfo> = vec![];
		let mut fork: Option<BlockRow> = None;
		let mut at = Some(tip);
		while let Some(hash) = at {
			if let Some(b) = self.store.block_by_hash(&hash.to_byte_array()).await? {
				fork = Some(b);
				break;
			}
			let (mut h, proof) = self.call(move |c| c.header_with_finality(&hash)).await?;
			// Only legacy certificates belong in the inheritable store.
			if matches!(proof, HeaderFinality::Explicit { .. }) {
				h.certified = None;
			}
			let start = match (lowest, self.config.start_height) {
				(Some(l), _) => l,
				(None, Some(s)) => s,
				(None, None) => path.first().map(|t: &HeaderInfo| t.height).unwrap_or(h.height),
			};
			if h.height < start {
				break;
			}
			at = h.prev;
			let done = h.height == start;
			path.push(h);
			if done {
				break;
			}
		}

		let node_height = path.first().map(|h| h.height).or(stored.as_ref().map(|s| s.height)).unwrap_or(0);
		let behind = node_height.saturating_sub(stored.as_ref().map(|s| s.height).unwrap_or(node_height));
		if behind >= LAG_BLOCKS {
			log::info!("finality service: {} block(s) behind the node (at {}, the node at {}); connecting them",
				behind, node_height - behind, node_height);
		}

		// Disconnect, tip first, every stored block above the fork.
		let was_ok = self.anchor_ok.load(Ordering::SeqCst);
		let keep = fork.as_ref().map(|f| f.height);
		while let Some(top) = self.store.tip_block().await? {
			if keep.is_some_and(|k| top.height <= k) {
				break;
			}
			chain.verified_legacy = None;
			self.anchor_ok.store(false, Ordering::SeqCst);
			let held = self.store.disconnect_block(&top.hash).await?;
			let watched = held.into_iter().map(|(t, k)| (Txid::from_byte_array(t), k)).collect::<Vec<_>>();
			log::info!("disconnected block {} at height {}; it held {} watched transaction(s)",
				BlockHash::from_byte_array(top.hash), top.height, watched.len());
			let _ = self.events.send(ChainEvent::Disconnected {
				height: top.height, hash: BlockHash::from_byte_array(top.hash), watched,
			});
		}

		// Connect the node's blocks above it, lowest first.
		for h in path.into_iter().rev() {
			let hash = h.hash;
			let txs = self.call(move |c| c.block_txs(&hash)).await?;
			let mut scan = Scan::default();
			for tx in &txs {
				scan.add_tx(tx);
			}
			self.anchor_ok.store(false, Ordering::SeqCst);
			self.store.connect_block(&Self::row(&h), &scan).await?;
			let _ = self.events.send(ChainEvent::Connected { height: h.height, hash: h.hash });
		}

		// Certificates can arrive after their block.
		if let Some(top) = self.store.tip_block().await? {
			for hash in self.store.uncertified_from(top.height.saturating_sub(self.config.cert_lookback)).await? {
				let bh = BlockHash::from_byte_array(hash);
				// Lowest first. From activation on, proofs are read at release.
				match self.call(move |c| c.header_finality(&bh)).await? {
					HeaderFinality::Legacy(Some(true)) => self.store.set_certified(&hash, true).await?,
					HeaderFinality::Legacy(_) => {},
					HeaderFinality::Explicit { .. } => break,
				}
			}
		}

		// Confirm once per pass that the highest stored legacy certificate is
		// still reported as a legacy header by the node before allowing
		// readers to short-circuit blocks at or below it.
		chain.verified_legacy = match self.config.certification {
			Certification::NotOnThisChain => None,
			Certification::Required => match self.store.highest_certified().await? {
				Some(h) => match self.store.block_at(h).await? {
					Some(row) => {
						let bh = BlockHash::from_byte_array(row.hash);
						match self.call(move |c| c.header_finality(&bh)).await? {
							HeaderFinality::Legacy(_) => Some(h),
							HeaderFinality::Explicit { .. } => None,
						}
					},
					None => None,
				},
				None => None,
			},
		};

		let anchor = self.call(|c| c.anchor_status()).await?;
		if !anchor.ok() && was_ok {
			log::warn!("the node reports its tip's anchor as {:?}; nothing becomes final until it is ok", anchor.status);
		} else if anchor.ok() && !was_ok {
			log::info!("finality service: the node reports its tip's anchor as ok");
		}
		self.anchor_ok.store(anchor.ok(), Ordering::SeqCst);

		let tip_connected = self.store.tip_block().await?.map(|b| b.hash);
		let (scanned, left) = self.scan_mempool(&mut seen, tip_connected).await?;

		let top = self.store.tip_block().await?;
		if let Some(top) = &top {
			let _ = self.events.send(ChainEvent::Synced { height: top.height, hash: BlockHash::from_byte_array(top.hash) });
		}
		let took = started.elapsed();
		if took > SLOW_PASS || lock_wait > SLOW_PASS {
			log::info!("finality service: a pass took {} ms (waited {} ms for lock; at height {}, {} block(s) connected; {} mempool transaction(s) read, {} left \
				for the next pass)", took.as_millis(), lock_wait.as_millis(), top.as_ref().map_or(0, |t| t.height), behind, scanned, left);
		}
		if let Ok(mut p) = self.progress.lock() {
			let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
			let anchor_height = top.as_ref().map_or(0, |t| t.anchor_height);
			let anchor_since = if anchor_height == p.anchor_height && p.anchor_since > 0 { p.anchor_since } else { now };
			*p = Progress {
				height: top.as_ref().map_or(0, |t| t.height), node_height, last_pass_ms: took.as_millis() as u64,
				last_pass_at: now, anchor_ok: anchor.ok(), mempool_behind: left as u64, failing_passes: p.failing_passes,
				anchor_height, anchor_since,
			};
		}
		Ok(())
	}

	async fn lowest_stored(&self) -> Result<Option<u64>, StoreError> {
		self.store.lowest_block_height().await
	}

	/// Scans transactions new to the mempool for sightings and spends, for at
	/// most [`MEMPOOL_BUDGET`]: those it does not reach are new on the next
	/// pass. Returns how many it read and how many it left.
	async fn scan_mempool(&self, seen: &mut HashSet<Txid>, tip_connected: Option<[u8; 32]>) -> Result<(usize, usize), FinalityError> {
		let now: HashSet<Txid> = self.call(|c| c.mempool()).await?.into_iter().collect();
		seen.retain(|t| now.contains(t));
		// Only prune mempool-only sightings if the node's chain tip did not
		// advance past the block we just connected: otherwise a tx that
		// confirmed in the new block left the mempool before connect_block
		// promoted its sighting to `block`.
		if let Some(connected) = tip_connected {
			let tip_now = self.call(|c| c.tip()).await?;
			if tip_now.to_byte_array() == connected {
				let live: Vec<[u8; 32]> = now.iter().map(|t| t.to_byte_array()).collect();
				self.store.prune_mempool_sightings(&live).await?;
			}
		}
		let fresh: Vec<Txid> = now.iter().filter(|t| !seen.contains(*t)).copied().collect();
		if fresh.is_empty() {
			return Ok((0, 0));
		}
		let started = Instant::now();
		let mut scan = Scan::default();
		let mut read = 0;
		for txid in fresh.iter().take(MEMPOOL_BATCH).copied() {
			if started.elapsed() > MEMPOOL_BUDGET {
				break;
			}
			if let Some(tx) = self.call(move |c| c.transaction(&txid)).await? {
				scan.add_tx(&tx);
			}
			seen.insert(txid);
			read += 1;
		}
		self.store.record_mempool_scan(&scan).await?;
		Ok((read, fresh.len() - read))
	}

	/// Watches `txid` for `kind` and returns where it stands. A transaction
	/// already in a block of the followed chain is found at once; one that
	/// confirms later is found as its block is connected.
	pub async fn watch(&self, txid: Txid, kind: &str) -> Result<Finality, FinalityError> {
		{
			let _chain = self.chain_lock.write().await;
			self.store.watch_tx(&txid.to_byte_array(), kind).await?;
			if let Some(block) = self.call(move |c| c.tx_block(&txid)).await? {
				self.store.record_tx_block(&txid.to_byte_array(), &block.to_byte_array()).await?;
			}
		}
		self.status(&txid).await
	}

	/// Whether the block `hash` of the followed chain is final: certified,
	/// its anchor buried, the tip's anchor checked. `None` when the followed
	/// chain does not hold it.
	pub async fn block_final(&self, hash: &[u8; 32]) -> Result<Option<bool>, FinalityError> {
		let chain = self.chain_lock.read().await;
		let block = match self.store.block_by_hash(hash).await? {
			Some(b) => b,
			None => return Ok(None),
		};
		Ok(Some(self.block_status(block, chain.verified_legacy).await?.is_final()))
	}

	/// The highest block of the followed chain that is final now: certified,
	/// its anchor buried `anchor_depth` Bitcoin blocks, and the tip's anchor
	/// ok. `None` while the anchor is not ok or no followed block meets the
	/// rule.
	pub async fn latest_final(&self) -> Result<Option<(u64, BlockHash)>, FinalityError> {
		let _chain = self.chain_lock.read().await;
		if !self.anchor_ok.load(Ordering::SeqCst) {
			return Ok(None);
		}
		let Some(tip) = self.store.tip_block().await? else {
			return Ok(None);
		};
		let highest = match self.config.certification {
			Certification::NotOnThisChain => None,
			Certification::Required => self.store.highest_certified().await?,
		};
		let max_anchor = if self.config.anchor_depth == 0 {
			None
		} else {
			match tip.anchor_height.checked_sub(self.config.anchor_depth as u64) {
				Some(a) => Some(a),
				None => return Ok(None),
			}
		};
		let hash = BlockHash::from_byte_array(tip.hash);
		let tip_proof = self.call(move |c| c.header_finality(&hash)).await?;
		let mut max_height = match (tip_proof, self.config.certification) {
			(HeaderFinality::Explicit { .. }, _) | (_, Certification::NotOnThisChain) => tip.height,
			(_, Certification::Required) => match highest {
				Some(h) => h.min(tip.height),
				None => return Ok(None),
			},
		};
		loop {
			let candidate = if max_anchor.is_none() && max_height == tip.height {
				Some((tip.height, tip.hash))
			} else {
				self.store.highest_block_within(max_height, max_anchor).await?
			};
			let Some((height, hash)) = candidate else { return Ok(None) };
			let hash = BlockHash::from_byte_array(hash);
			// The SQL filter checks local burial. Explicit proofs can be withdrawn
			// independently of the proof on any other block.
			let proof = if height == tip.height { tip_proof }
				else { self.call(move |c| c.header_finality(&hash)).await? };
			match proof {
				HeaderFinality::Explicit { finalized, .. } => {
					if finalized && proof.depth(u64::MAX).is_some_and(|d| d >= self.config.anchor_depth as u64) {
						return Ok(Some((height, hash)));
					}
					let Some(previous) = height.checked_sub(1) else { return Ok(None) };
					max_height = previous;
				},
				HeaderFinality::Legacy(_) => {
					if self.config.certification == Certification::NotOnThisChain || highest.is_some_and(|h| h >= height)
						|| self.activation_final(height, &tip).await? {
						return Ok(Some((height, hash)));
					}
					let Some(highest) = highest else { return Ok(None) };
					return Ok(self.store.highest_block_within(highest, max_anchor).await?
						.map(|(h, hash)| (h, BlockHash::from_byte_array(hash))));
				},
			}
		}
	}

	/// [`Self::status`] for each of `txids`, sharing the location, tip and
	/// legacy certificate queries. Legacy blocks already covered by a stored
	/// certificate need no node read; the remaining distinct blocks are read
	/// in one batched chain call and share the first explicit descendant's
	/// verdict within this call. On success, the returned map contains an
	/// entry for every input txid.
	pub async fn statuses(&self, txids: &[Txid]) -> Result<std::collections::HashMap<Txid, Finality>, FinalityError> {
		let chain = self.chain_lock.read().await;
		let verified_legacy = chain.verified_legacy;
		let ids: Vec<[u8; 32]> = txids.iter().map(|t| t.to_byte_array()).collect();
		let located = self.store.tx_locations(&ids).await?;
		let mut out = std::collections::HashMap::with_capacity(txids.len());
		if located.is_empty() {
			for t in txids {
				out.insert(*t, Finality::NotInChain);
			}
			return Ok(out);
		}
		let tip = self.store.tip_block().await?.ok_or_else(|| StoreError::Corrupt("a located block with no tip".into()))?;
		let mut checked = std::collections::HashMap::new();
		let mut to_fetch = Vec::new();
		let mut seen_fetch = HashSet::new();
		for t in txids {
			let Some(block) = located.get(&t.to_byte_array()) else {
				continue;
			};
			if checked.contains_key(&block.hash) {
				continue;
			}
			if self.covered_by_legacy_cert(block, verified_legacy) {
				checked.insert(block.hash, self.legacy_certified_finality(block, &tip));
			} else if seen_fetch.insert(block.hash) {
				to_fetch.push(block);
			}
		}
		if !to_fetch.is_empty() {
			let highest = match self.config.certification {
				Certification::NotOnThisChain => None,
				Certification::Required => self.store.highest_certified().await?,
			};
			let hashes: Vec<BlockHash> = to_fetch.iter().map(|b| BlockHash::from_byte_array(b.hash)).collect();
			let proofs = self.call(move |c| c.header_finalities(&hashes)).await?;
			if proofs.len() != to_fetch.len() {
				return Err(ChainError::Answer(format!(
					"header_finalities returned {} proof(s) for {} block(s)",
					proofs.len(), to_fetch.len(),
				)).into());
			}
			let mut activation = None;
			for (block, proof) in to_fetch.into_iter().zip(proofs) {
				let f = self.block_status_from_proof(block, proof, &tip, highest, &mut activation).await?;
				checked.insert(block.hash, f);
			}
		}
		for t in txids {
			let f = match located.get(&t.to_byte_array()) {
				Some(block) => checked[&block.hash],
				None => Finality::NotInChain,
			};
			out.insert(*t, f);
		}
		Ok(out)
	}

	/// Where the watched transaction `txid` stands. A transaction never
	/// watched is reported as not in the chain.
	pub async fn status(&self, txid: &Txid) -> Result<Finality, FinalityError> {
		let chain = self.chain_lock.read().await;
		let block = match self.store.tx_location(&txid.to_byte_array()).await? {
			Some(b) => b,
			None => return Ok(Finality::NotInChain),
		};
		self.block_status(block, chain.verified_legacy).await
	}

	/// Find the first explicit descendant of an uncertified legacy block.
	/// The tip may still be waiting for its own proof. Only the header
	/// format changes once at activation, so search by format, never by verdict.
	async fn activation_final(&self, mut legacy: u64, tip: &BlockRow) -> Result<bool, FinalityError> {
		if tip.height <= legacy {
			return Ok(false);
		}
		let hash = BlockHash::from_byte_array(tip.hash);
		let HeaderFinality::Explicit { mut finalized, .. } = self.call(move |c| c.header_finality(&hash)).await? else {
			return Ok(false);
		};
		let mut explicit = tip.height;
		while explicit - legacy > 1 {
			let height = legacy + (explicit - legacy) / 2;
			let Some(row) = self.store.block_at(height).await? else { return Ok(false) };
			let hash = BlockHash::from_byte_array(row.hash);
			match self.call(move |c| c.header_finality(&hash)).await? {
				HeaderFinality::Legacy(_) => legacy = height,
				HeaderFinality::Explicit { finalized: verdict, .. } => {
					explicit = height;
					finalized = verdict;
				},
			}
		}
		Ok(finalized)
	}

	/// Only legacy certificates are stored in `block.certified`, and explicit
	/// finality activates monotonically once, so any block at or below a
	/// `verified_legacy` height confirmed as `HeaderFinality::Legacy(_)` on the
	/// last `sync()` pass is a certified legacy block whose depth is its local
	/// anchor burial.
	fn covered_by_legacy_cert(&self, block: &BlockRow, verified_legacy: Option<u64>) -> bool {
		self.config.certification == Certification::Required && verified_legacy.is_some_and(|h| block.height <= h)
	}

	fn legacy_certified_finality(&self, block: &BlockRow, tip: &BlockRow) -> Finality {
		let hash = BlockHash::from_byte_array(block.hash);
		let depth = tip.anchor_height.saturating_sub(block.anchor_height);
		if depth >= self.config.anchor_depth as u64 && self.anchor_ok.load(Ordering::SeqCst) {
			Finality::Final { height: block.height, block: hash, depth }
		} else {
			Finality::Settled { height: block.height, block: hash, depth }
		}
	}

	async fn block_status(&self, block: BlockRow, verified_legacy: Option<u64>) -> Result<Finality, FinalityError> {
		let tip = self.store.tip_block().await?.ok_or_else(|| StoreError::Corrupt("a located block with no tip".into()))?;
		if self.covered_by_legacy_cert(&block, verified_legacy) {
			return Ok(self.legacy_certified_finality(&block, &tip));
		}
		let highest = match self.config.certification {
			Certification::NotOnThisChain => None,
			Certification::Required => self.store.highest_certified().await?,
		};
		self.block_status_at(&block, &tip, highest, &mut None).await
	}

	async fn block_status_at(&self, block: &BlockRow, tip: &BlockRow, highest: Option<u64>,
		activation: &mut Option<bool>) -> Result<Finality, FinalityError>
	{
		let hash = BlockHash::from_byte_array(block.hash);
		let proof = self.call(move |c| c.header_finality(&hash)).await?;
		self.block_status_from_proof(block, proof, tip, highest, activation).await
	}

	async fn block_status_from_proof(&self, block: &BlockRow, proof: HeaderFinality, tip: &BlockRow,
		highest: Option<u64>, activation: &mut Option<bool>) -> Result<Finality, FinalityError>
	{
		let hash = BlockHash::from_byte_array(block.hash);
		let certified = match proof {
			HeaderFinality::Explicit { finalized, .. } => finalized,
			HeaderFinality::Legacy(_) => match self.config.certification {
				Certification::NotOnThisChain => true,
				Certification::Required if highest.is_some_and(|h| h >= block.height) => true,
				Certification::Required => match *activation {
					Some(finalized) => finalized,
					None => {
						let finalized = self.activation_final(block.height, tip).await?;
						*activation = Some(finalized);
						finalized
					},
				},
			},
		};
		if !certified {
			return Ok(Finality::Unsettled { height: block.height, block: hash });
		}
		let Some(depth) = proof.depth(tip.anchor_height.saturating_sub(block.anchor_height)) else {
			return Ok(Finality::Unsettled { height: block.height, block: hash });
		};
		if depth >= self.config.anchor_depth as u64 && self.anchor_ok.load(Ordering::SeqCst) {
			Ok(Finality::Final { height: block.height, block: hash, depth })
		} else {
			Ok(Finality::Settled { height: block.height, block: hash, depth })
		}
	}
}

#[cfg(test)]
mod drain_tests {
	use super::*;

	fn synced(h: u64) -> ChainEvent {
		ChainEvent::Synced { height: h, hash: BlockHash::all_zeros() }
	}

	/// Everything queued is taken in one go: one pass serves every pass of
	/// the service that ended meanwhile, and a slow follower stops missing
	/// events once it reads this way.
	#[tokio::test]
	async fn takes_everything_queued() {
		let (tx, mut rx) = broadcast::channel(8);
		for h in 0..5 {
			tx.send(synced(h)).unwrap();
		}
		tx.send(ChainEvent::Connected { height: 5, hash: BlockHash::all_zeros() }).unwrap();
		tx.send(synced(5)).unwrap();
		let d = drain(&mut rx).await;
		assert!(d.synced && d.lagged == 0 && !d.closed);
		assert_eq!(d.events.len(), 1, "the connection, in order");
		assert!(rx.try_recv().is_err(), "nothing left queued");
		// Twelve into a queue of eight: four missed, said once.
		for h in 0..12 {
			tx.send(synced(h)).unwrap();
		}
		let d = drain(&mut rx).await;
		assert_eq!(d.lagged, 4);
		assert!(d.synced);
		drop(tx);
		assert!(drain(&mut rx).await.closed);
	}
}
