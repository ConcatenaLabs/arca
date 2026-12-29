//! Board registration and crediting.
//!
//! An owner brings its own coins into Arca with a board (`board-1`): it asks
//! the server for an operator nonce, builds its board record with it, pays its
//! coins to the board output and registers the record with the transaction.
//! The server checks the record under its own policy (its chain, its key, its
//! exit-delay bounds, an asset it serves, a value within the bounds, the board
//! output paid exactly once, an owner key other than `S`), the leaf's salt,
//! which it must never have seen on a leaf or promised to one, and the
//! nonce, which it must have handed out and never seen taken. Then the node must
//! take the transaction: it is in a block or the mempool already, or the
//! node's `testmempoolaccept` allows it. A transaction the node refuses (an
//! input that does not exist, say) registers nothing, so no board nobody can
//! pay sits in the database or the nursery. Only then does the server take
//! the nonce, which it never hands out twice, record the board's scripts,
//! which it never accepts twice, and take the transaction into the nursery.
//!
//! The board is credited, and its leaf becomes live, only once the finality
//! service calls its transaction final: certified, and its anchor buried
//! `[finality] anchor_depth` Bitcoin blocks (none by default). The operator
//! carries the risk of a rolled-back board once it has given value against the
//! coin (in a round, an offboard, or a Lightning payment); until then, the
//! receiver of an out-of-round transfer whose coin rests on someone's board
//! carries the risk of a Bitcoin reorganisation letting the board's payer
//! double-spend the board's funding input. A deeper `[finality] anchor_depth`
//! narrows both; independently, a receiving wallet enforces at least one
//! Bitcoin block on mainnet and may set a deeper `anchor-depth-floor` (up to
//! 144 blocks) so it does not treat such a coin as final until buried to that
//! depth. A rollback that takes a credited board out
//! uncredits it at once; the nursery broadcasts it again, unchanged, and it is
//! credited again when final again. A board whose transaction can no longer
//! confirm is lost, and so is one never credited whose transaction is in no
//! block a set time after it was registered (`board_unconfirmed_seconds`):
//! the nursery stops broadcasting it.

use std::sync::Arc;
use std::time::Duration;

use elements::encode::serialize;
use elements::hashes::Hash;
use elements::{Transaction, Txid};

use arca_covenant::{BoardRecord, CoinRecord, LeafId, MedianTime, RecordError};

use crate::chain::{Certification, ChainEvent, Finality, FinalityService};
use crate::nursery::{Nursery, NurseryKind};
use crate::params::Params;
use crate::store::{BoardRow, BoardState, LeafKind, LeafState, NewCoin, NewScript, NurseryState, ScriptKind, Store, StoreError};

/// Why a board was refused, or could not be handled.
#[derive(Debug, thiserror::Error)]
pub enum BoardError {
	#[error("the board record is refused: {0}")]
	Record(#[from] RecordError),
	#[error("the board is outside the operator's published bounds: {0}")]
	OutOfBounds(String),
	#[error("the board transaction is refused: {0}")]
	Transaction(String),
	#[error("the node does not take the board transaction: {0}")]
	NotAccepted(String),
	#[error("another board is registered for this leaf")]
	Exists,
	#[error("the board's key is the operator's own key S: a leaf has its owner's key, never the operator's")]
	OperatorKey,
	#[error("the board's salt {0} is already known to the server: every leaf has a salt of its own")]
	SaltReused(String),
	#[error("the server has not followed the chain yet")]
	NotSynced,
	/// The operator's rate for the board's asset is stale, or missing: no
	/// new work in the asset.
	#[error(transparent)]
	Rate(#[from] crate::rates::RateError),
	#[error(transparent)]
	Store(#[from] StoreError),
	#[error("{0}")]
	Internal(String),
}

impl BoardError {
	/// A stable name for the refusal.
	pub fn code(&self) -> &'static str {
		match self {
			BoardError::Store(e) if e.is_busy() => "busy",
			BoardError::Record(e) => match e {
				RecordError::WrongChain => "wrong_chain",
				RecordError::WrongOperator => "wrong_operator",
				RecordError::ExitDelay { .. } => "out_of_bounds",
				RecordError::BoardOutputMissing | RecordError::BoardOutputRepeated(_) => "board_output",
				_ => "invalid_record",
			},
			BoardError::OutOfBounds(_) => "out_of_bounds",
			BoardError::Transaction(_) => "invalid_transaction",
			BoardError::NotAccepted(_) => "not_accepted",
			BoardError::Exists => "board_exists",
			BoardError::OperatorKey => "operator_key",
			BoardError::SaltReused(_) | BoardError::Store(StoreError::SaltReused(_)) => "salt",
			BoardError::NotSynced => "not_synced",
			BoardError::Rate(_) => "rate_stale",
			BoardError::Store(StoreError::NonceUnknown) => "nonce_unknown",
			BoardError::Store(StoreError::NonceUsed) => "nonce_used",
			BoardError::Store(StoreError::ScriptReused) => "script_reused",
			BoardError::Store(StoreError::KeyReused) => "key_reused",
			BoardError::Store(_) | BoardError::Internal(_) => "internal",
		}
	}
}

/// Where a board stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardStatus {
	pub leaf_id: LeafId,
	pub txid: Txid,
	pub vout: u32,
	pub state: BoardState,
	pub finality: Finality,
	/// The board's service expiry, [`Params::BOARD_LIFETIME`] after the
	/// median time of the block that holds its transaction; `None` while it
	/// is in no block of the followed chain.
	pub expiry: Option<u32>,
}

/// See the [module documentation](self).
pub struct Boards {
	store: Store,
	finality: Arc<FinalityService>,
	nursery: Arc<Nursery>,
	params: Arc<Params>,
	/// How long a board never credited may stay out of every block.
	unconfirmed: Duration,
	/// Explicit-finality steady epoch for which [`Self::pass`] has completed a
	/// full recheck of post-activation credited boards.
	checked_explicit_epoch: std::sync::atomic::AtomicU64,
}

impl Boards {
	/// The boards, each dropped when never credited and out of every block
	/// `unconfirmed` after it was registered.
	pub fn new(store: Store, finality: Arc<FinalityService>, nursery: Arc<Nursery>, params: Arc<Params>, unconfirmed: Duration)
		-> Arc<Boards>
	{
		Arc::new(Boards {
			store, finality, nursery, params, unconfirmed,
			checked_explicit_epoch: std::sync::atomic::AtomicU64::new(0),
		})
	}

	/// The median time of the tip the finality service follows.
	async fn now(&self) -> Result<MedianTime, BoardError> {
		let tip = self.store.tip_block().await?.ok_or(BoardError::NotSynced)?;
		MedianTime::from_consensus(tip.median_time as u32).map_err(|e| BoardError::Internal(e.to_string()))
	}

	/// Registers the board `record` paid by `tx`: see the [module
	/// documentation](self). Registering the same board again returns its
	/// status.
	pub async fn register(&self, record: &BoardRecord, tx: &Transaction) -> Result<BoardStatus, BoardError> {
		let policy = self.params.policy(self.now().await?);
		record.check()?;
		// The same board again gets its status, whatever the bounds and the
		// smallest leaf are now: it was taken under those of the time.
		let record_bytes = record.to_bytes()?;
		if let Some(b) = self.store.board(&record.leaf_id().0).await? {
			if b.record == record_bytes && b.txid == tx.txid().to_byte_array() {
				return self.status(&record.leaf_id()).await?.ok_or(BoardError::Internal("a board vanished".into()));
			}
		}
		if record.owner == self.params.operator {
			return Err(BoardError::OperatorKey);
		}
		self.params.check_value(record.asset, record.value).map_err(BoardError::OutOfBounds)?;
		// A board of a supervised asset converts into a landing leaf with
		// the published allowance, and no other asset's does.
		self.params.check_landing(record.asset, record.value, record.landing.as_ref()).map_err(BoardError::OutOfBounds)?;
		let valid = record.validate(tx, &policy)?;
		let leaf_id = valid.leaf_id;
		if self.store.board(&leaf_id.0).await?.is_some() {
			return Err(BoardError::Exists);
		}
		// A new board is new work in its asset: its rate, if the operator
		// prices the asset from one, must be fresh.
		self.params.fresh_rate(&record.asset)?;
		// The salt, then the nonce, before anything is asked of the node.
		if let Some(known) = self.store.known_salts(&[record.salt()]).await?.first() {
			return Err(BoardError::SaltReused(crate::signer::hex(known)));
		}
		self.store.check_nonce(&record.operator_nonce).await?;
		self.accepted(tx).await?;
		let board = record.policy();
		let coin = NewCoin {
			leaf_id: leaf_id.0,
			kind: LeafKind::Board,
			asset: record.asset.into_inner().to_byte_array(),
			value: record.value,
			owner_key: record.owner.serialize(),
			script_pubkey: board.script_pubkey().to_bytes(),
			hops: 0,
			record: CoinRecord::Board(*record).to_bytes().map_err(|e| BoardError::Internal(e.to_string()))?,
			state: LeafState::Pending,
			salt: record.salt(),
			promised_to: None,
			operator_nonce: Some(record.operator_nonce),
			scripts: vec![
				NewScript { script_pubkey: board.script_pubkey().to_bytes(), kind: ScriptKind::Board },
				NewScript { script_pubkey: board.leaf.script_pubkey().to_bytes(), kind: ScriptKind::Leaf },
			],
			maker_coin: false,
		};
		self.store.insert_board(&coin, &record_bytes, &valid.txid.to_byte_array(), valid.vout, &serialize(tx)).await?;
		log::info!("board {} registered, paid by {}:{}", leaf_id, valid.txid, valid.vout);
		self.nursery.submit(tx, NurseryKind::Board, None).await.map_err(|e| BoardError::Internal(e.to_string()))?;
		self.check(&leaf_id.0).await?;
		self.status(&leaf_id).await?.ok_or(BoardError::Internal("a board vanished".into()))
	}

	/// Whether the node takes `tx`: it holds it already, in a block or its
	/// mempool, or would take it into its mempool now.
	async fn accepted(&self, tx: &Transaction) -> Result<(), BoardError> {
		let txid = tx.txid();
		let known = self.finality.call(move |c| c.transaction(&txid)).await.map_err(|e| BoardError::Internal(e.to_string()))?;
		if known.is_some() {
			return Ok(());
		}
		let probe = tx.clone();
		let (allowed, reason, _) = self.finality.call(move |c| c.test_accept(&probe)).await
			.map_err(|e| BoardError::Internal(e.to_string()))?;
		if !allowed {
			return Err(BoardError::NotAccepted(reason.unwrap_or_else(|| "no reason given".into())));
		}
		Ok(())
	}

	/// Where the board `leaf_id` stands.
	pub async fn status(&self, leaf_id: &LeafId) -> Result<Option<BoardStatus>, BoardError> {
		let b = match self.store.board(&leaf_id.0).await? {
			Some(b) => b,
			None => return Ok(None),
		};
		let txid = Txid::from_byte_array(b.txid);
		let finality = self.finality.status(&txid).await.map_err(|e| BoardError::Internal(e.to_string()))?;
		let expiry = self.store.tx_location(&b.txid).await?.map(|block| Params::board_expiry(block.median_time.min(u32::MAX as u64) as u32));
		Ok(Some(BoardStatus { leaf_id: *leaf_id, txid, vout: b.vout, state: b.state, finality, expiry }))
	}

	/// Credits the board if final, uncredits it if it no longer is, marks it
	/// lost if the nursery says its transaction can no longer confirm.
	/// Flushes a bounded same-direction chunk of board candidates, committing
	/// each contiguous non-lost run before applying any newly-lost board.
	fn flush_board_chunk<'a>(
		&'a self,
		chunk: &'a mut Vec<BoardRow>,
	) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), BoardError>> + Send + 'a>> {
		Box::pin(async move {
			if chunk.is_empty() {
				return Ok(());
			}
			let batch = std::mem::take(chunk);
			let want_credit = batch[0].state == BoardState::Pending;
			let batch_raw: Vec<[u8; 32]> = batch.iter().map(|b| b.txid).collect();
			let fresh_lost = self.store.nursery_txids_in_state(&batch_raw, NurseryState::Lost).await?;
			let mut pos = 0;
			while pos < batch.len() {
				if fresh_lost.contains(&batch[pos].txid) {
					self.apply_row(&batch[pos], true, Finality::NotInChain).await?;
					pos += 1;
					continue;
				}
				let start = pos;
				while pos < batch.len() && !fresh_lost.contains(&batch[pos].txid) {
					pos += 1;
				}
				let run = &batch[start..pos];
				let run_txids: Vec<Txid> = run.iter().map(|b| Txid::from_byte_array(b.txid)).collect();
				match self.finality.statuses_with_steady_floor(&run_txids).await {
					Ok(fresh_statuses) => {
						let mut ready: Vec<(&BoardRow, Finality)> = Vec::new();
						let mut omitted: Option<Txid> = None;
						for b in run {
							let txid = Txid::from_byte_array(b.txid);
							let Some(fin) = fresh_statuses.get(&txid).copied() else {
								omitted = Some(txid);
								break;
							};
							if (want_credit && fin.is_final()) || (!want_credit && !fin.is_final()) {
								ready.push((b, fin));
							}
						}
						if !ready.is_empty() {
							let ids: Vec<[u8; 32]> = ready.iter().map(|(b, _)| b.leaf_id).collect();
							let (updated, what) = if want_credit {
								(self.store.credit_boards_batch(&ids).await?, "credited")
							} else {
								(self.store.uncredit_boards_batch(&ids).await?, "uncredited")
							};
							for (b, fin) in ready {
								if updated.contains(&b.leaf_id) {
									log::info!("board {} {}: its transaction is {:?}", LeafId(b.leaf_id), what, fin);
								}
							}
						}
						if let Some(txid) = omitted {
							return Err(BoardError::Internal(format!("finality batch omitted board {}", txid)));
						}
					},
					Err(_) => {
						for b in run {
							self.check_row(b).await?;
						}
					},
				}
			}
			Ok(())
		})
	}

	async fn check_row(&self, b: &BoardRow) -> Result<(), BoardError> {
		if b.state == BoardState::Lost {
			return Ok(());
		}
		let txid = Txid::from_byte_array(b.txid);
		let lost = self.store.nursery_get(&b.txid).await?.is_some_and(|n| n.state == NurseryState::Lost);
		if lost {
			return self.apply_row(b, true, Finality::NotInChain).await;
		}
		let fin = self.finality.status(&txid).await.map_err(|e| BoardError::Internal(e.to_string()))?;
		self.apply_row(b, false, fin).await
	}

	async fn apply_row(&self, b: &BoardRow, nursery_lost: bool, fin: Finality) -> Result<(), BoardError> {
		if b.state == BoardState::Lost {
			return Ok(());
		}
		let txid = Txid::from_byte_array(b.txid);
		if nursery_lost {
			self.store.lose_board(&b.leaf_id).await?;
			log::warn!("board {} lost: its transaction {} can no longer confirm", LeafId(b.leaf_id), txid);
			return Ok(());
		}
		let changed = match (b.state, fin.is_final()) {
			(BoardState::Pending, true) => self.store.credit_board(&b.leaf_id).await?.then_some("credited"),
			(BoardState::Credited, false) => self.store.uncredit_board(&b.leaf_id).await?.then_some("uncredited"),
			_ => None,
		};
		if let Some(what) = changed {
			log::info!("board {} {}: its transaction is {:?}", LeafId(b.leaf_id), what, fin);
		}
		Ok(())
	}

	async fn check(&self, leaf_id: &[u8; 32]) -> Result<(), BoardError> {
		if let Some(b) = self.store.board(leaf_id).await? {
			self.check_row(&b).await?;
		}
		Ok(())
	}

	/// One pass over every board pending and every board credited the store
	/// no longer places final; then each board never credited
	/// whose transaction is still in no block `unconfirmed` after it was
	/// registered is dropped: marked lost, its transaction no longer
	/// broadcast.
	pub async fn pass(&self) -> Result<(), BoardError> {
		for attempt in 0..2 {
			let (mut steady_floor, mut steady_epoch) = self.finality.verify_steady_explicit_floor().await;
			let checked_epoch = self.checked_explicit_epoch.load(std::sync::atomic::Ordering::Acquire);
			let mut fast_floor = if attempt == 0 && checked_epoch == steady_epoch { steady_floor } else { None };
			let mut rows = self.store.boards_in(BoardState::Pending).await?;
			// A board credited while the tip's anchor is ok stays final until its
			// block leaves the chain (a disconnection uncredits it at once,
			// [`Self::on_chain_event`]): of those, only the ones the store no
			// longer places final are looked at, unless the anchor is not ok,
			// when none is final, as the nursery does.
			if self.finality.anchor_ok() {
				let c = self.finality.config();
				rows.extend(self.store.boards_credited_not_final_above(
					c.certification == Certification::Required,
					c.anchor_depth as u64,
					fast_floor,
				).await?);
				if fast_floor.is_some() {
					let (still_floor, still_epoch) = self.finality.verify_steady_explicit_floor().await;
					if still_floor.is_none() || still_epoch != steady_epoch {
						fast_floor = None;
						steady_floor = still_floor;
						steady_epoch = still_epoch;
						rows = self.store.boards_in(BoardState::Pending).await?;
						if self.finality.anchor_ok() {
							rows.extend(self.store.boards_credited_not_final_above(
								c.certification == Certification::Required,
								c.anchor_depth as u64,
								None,
							).await?);
						} else {
							rows.extend(self.store.boards_in(BoardState::Credited).await?);
						}
					}
				}
			} else {
				fast_floor = None;
				rows.extend(self.store.boards_in(BoardState::Credited).await?);
			}
			if !rows.is_empty() {
				let raw_txids: Vec<[u8; 32]> = rows.iter().map(|b| b.txid).collect();
				let nursery_lost = self.store.nursery_txids_in_state(&raw_txids, NurseryState::Lost).await?;
				let mut live = Vec::new();
				for b in rows {
					if b.state == BoardState::Lost {
						continue;
					}
					if nursery_lost.contains(&b.txid) {
						self.apply_row(&b, true, Finality::NotInChain).await?;
						continue;
					}
					live.push(b);
				}
				if !live.is_empty() {
					let live_txids: Vec<Txid> = live.iter().map(|b| Txid::from_byte_array(b.txid)).collect();
					match self.finality.statuses_with_steady_floor(&live_txids).await {
						Ok(statuses) => {
							// Stream same-direction candidates into bounded chunks, re-verifying
							// nursery loss and finality right before crediting or uncrediting,
							// and committing each contiguous non-lost run before applying any
							// newly-lost board so ordering and error isolation are preserved.
							const BOARD_FINALITY_BATCH: usize = 256;
							let mut chunk: Vec<BoardRow> = Vec::new();
							for b in live {
								let txid = Txid::from_byte_array(b.txid);
								let fin = match statuses.get(&txid).copied() {
									Some(fin) => fin,
									None => {
										self.flush_board_chunk(&mut chunk).await?;
										return Err(BoardError::Internal(format!("finality batch omitted board {}", txid)));
									},
								};
								if matches!((b.state, fin.is_final()), (BoardState::Pending, true) | (BoardState::Credited, false)) {
									if let Some(first) = chunk.first() {
										if (first.state == BoardState::Pending) != (b.state == BoardState::Pending) {
											self.flush_board_chunk(&mut chunk).await?;
										}
									}
									chunk.push(b);
									if chunk.len() >= BOARD_FINALITY_BATCH {
										self.flush_board_chunk(&mut chunk).await?;
									}
								}
							}
							self.flush_board_chunk(&mut chunk).await?;
						},
						Err(_) => {
							// Fall back to per-row checks on batch failure so a single
							// failing lookup does not block earlier boards' transitions.
							for b in live {
								self.check_row(&b).await?;
							}
						},
					}
				}
			}
			let (after_floor, after_epoch) = self.finality.verify_steady_explicit_floor().await;
			if fast_floor.is_some() {
				if after_floor.is_none() || after_epoch != steady_epoch {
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
			break;
		}
		for b in self.store.boards_never_credited(self.unconfirmed.as_secs()).await? {
			let txid = Txid::from_byte_array(b.txid);
			let fin = self.finality.status(&txid).await.map_err(|e| BoardError::Internal(e.to_string()))?;
			if fin.in_chain() {
				continue;
			}
			self.store.lose_board(&b.leaf_id).await?;
			self.store.nursery_set_state(&b.txid, NurseryState::Lost).await?;
			log::warn!("board {} dropped: its transaction {} is in no block {} s after it was registered",
				LeafId(b.leaf_id), txid, self.unconfirmed.as_secs());
		}
		Ok(())
	}

	/// Handles a change to the chain: a disconnection uncredits, at once,
	/// every board whose transaction the block held.
	pub async fn on_chain_event(&self, event: &ChainEvent) -> Result<(), BoardError> {
		if let ChainEvent::Disconnected { watched, .. } = event {
			for (txid, kind) in watched {
				if kind != NurseryKind::Board.as_str() {
					continue;
				}
				for b in self.store.boards_by_txid(&txid.to_byte_array()).await? {
					if self.store.uncredit_board(&b.leaf_id).await? {
						log::warn!("board {} uncredited: a rollback took {} out", LeafId(b.leaf_id), txid);
					}
				}
			}
		}
		Ok(())
	}

	/// Follows the finality service's events until the task is dropped.
	pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
		let me = self.clone();
		let mut rx = self.finality.subscribe();
		tokio::spawn(async move {
			loop {
				let d = crate::chain::drain(&mut rx).await;
				for e in &d.events {
					if let Err(e) = me.on_chain_event(e).await {
						log::warn!("boards: {}", e);
					}
				}
				if d.synced || d.lagged > 0 {
					if let Err(e) = me.pass().await {
						log::warn!("boards: {}", e);
					}
				}
				if d.closed {
					return;
				}
			}
		})
	}
}
