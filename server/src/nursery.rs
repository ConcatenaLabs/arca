//! The nursery: keeps the transactions the server relies on broadcast until
//! the finality service calls them final, and broadcasts them again,
//! unchanged, whenever a rollback takes them out.
//!
//! A transaction enters the nursery byte for byte and is only ever broadcast
//! again as those same bytes: the nursery never builds a replacement, so a
//! round returns with its txid and every forfeit signed for it still holds,
//! and a board returns as the board the owner signed. It holds the server's
//! own transactions (a round, a wallet transaction, each naming its fee asset)
//! and the ones it relies on without having built them (a board).
//!
//! What the nursery does, and when:
//!
//! - **On a disconnection.** The finality service names the watched
//!   transactions a disconnected block held; each the nursery holds goes back
//!   to pending and is broadcast again at once, before anything else, oldest
//!   first, so a parent precedes its child.
//! - **On each pass.** A pending transaction the finality service calls final
//!   is marked final. One not in the chain is broadcast again, at most every
//!   `rebroadcast_interval`. One whose input a final transaction of another
//!   txid has spent can never confirm: it is marked lost, and its wallet
//!   coins, if the wallet built it, are freed. For a board refused for a
//!   missing input, the nursery also checks (pinned to the followed tip)
//!   whether an input of the board or of an unconfirmed ancestor is already
//!   spent in the active chain's UTXO set: once that observed tip is final
//!   (and the spend re-verifies on the finalized chain), the board can never
//!   confirm and is marked lost without freeing wallet coins, letting
//!   [`crate::boards::Boards`] mark the board lost. While no permanent
//!   invalidity is proven (for example, a parent merely evicted from the
//!   mempool), the board stays pending with exponential rebroadcast backoff so
//!   it recovers if its parent returns. So can a transaction of the
//!   watcher's the node refuses for a missing input whose transaction is in
//!   no active block and not the mempool, and is not one the nursery holds as
//!   pending, which could bring it back (a claim whose atom's issuance an
//!   anchor-driven reorganisation took out and another spend replaced, say):
//!   no final transaction ever spends that input, so the first rule never
//!   catches it. It is marked lost the same way, and the watcher does its work
//!   again. A final transaction stays watched: a rollback can take it out
//!   again, and then it is pending.
//! - **A forfeit of a round out of the chain for good, as the chain stands.**
//!   A forfeit of the watcher's that names a round lost, or whose round
//!   transaction cannot confirm as the chain stands (lost here, an input of
//!   it spent by another transaction that is final, or a lost round it runs
//!   participations of again final in the chain), is given up once it is not
//!   final, on a pass or a disconnection, before anything could broadcast it
//!   again: marked lost, its wallet coins freed when it is in no block, and
//!   not broadcast again. No claim of it can be made, and it is its coin
//!   owner's to refund if it is on the chain. Should its round be restored
//!   (final in the chain again), the nursery follows it again.
//!
//! The nursery decides nothing about finality itself; it asks the finality
//! service.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use elements::encode::{deserialize, serialize};
use elements::hashes::Hash;
use elements::{BlockHash, OutPoint, Transaction, Txid};
use tokio::sync::{broadcast, Mutex};

use sequentia_ext::AssetAmount;

use crate::chain::{Certification, ChainEvent, FinalityService};
use crate::store::{NurseryRow, NurseryState, Store, StoreError};
use crate::wallet::Wallet;

/// What a transaction in the nursery is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NurseryKind {
	/// A board an owner paid, relied on until final.
	Board,
	/// A transaction the operator's wallet built.
	Wallet,
	/// A round transaction.
	Round,
	/// A transaction the watcher built: an answer to a stale exit, a claim,
	/// a release, a sweep, a reclaim, an offboard's unlock or reclaim.
	Watcher,
}

impl NurseryKind {
	pub fn as_str(self) -> &'static str {
		match self {
			NurseryKind::Board => "board",
			NurseryKind::Wallet => "wallet",
			NurseryKind::Round => "round",
			NurseryKind::Watcher => "watcher",
		}
	}
}

/// Something the nursery did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NurseryEvent {
	/// It broadcast `txid` (again), and the node answered `result`.
	Broadcast { txid: Txid, result: String },
	Final { txid: Txid },
	/// A rollback took `txid` out of the chain after it was final.
	Unfinal { txid: Txid },
	/// `txid` can no longer confirm: `by`, final, spent one of its inputs.
	Lost { txid: Txid, kind: String, by: Txid },
	/// `txid` can no longer confirm: either a watcher transaction whose input
	/// `missing` is of a transaction no active block, no mempool and nothing in
	/// the nursery holds, or a board whose input or ancestor `missing` is
	/// proven permanently spent under a final block.
	Orphaned { txid: Txid, missing: OutPoint },
}

#[derive(Debug, thiserror::Error)]
pub enum NurseryError {
	#[error(transparent)]
	Store(#[from] StoreError),
	#[error("the finality service: {0}")]
	Finality(String),
	#[error("a stored transaction does not decode: {0}")]
	Decode(String),
}

/// Maximum rebroadcast backoff for a board whose node refusal indicates a
/// missing input while permanent invalidity is not yet proven.
const MAX_MISSING_BACKOFF: Duration = Duration::from_secs(3600);
/// Maximum ancestor transactions visited when checking whether a board's
/// missing-input ancestor has a confirmed spend on the active chain.
const BOARD_ANCESTOR_LIMIT: usize = 32;
/// Maximum total inputs inspected across one board's ancestor walk so wide
/// transactions cannot stall a nursery pass.
const BOARD_INPUT_LIMIT: usize = 64;

fn is_missing_input_refusal(result: Option<&str>) -> bool {
	result.is_some_and(|r| r.to_ascii_lowercase().contains("missing"))
}

fn next_missing_backoff(base: Duration, previous: Option<Duration>) -> Duration {
	if base.is_zero() {
		return Duration::ZERO;
	}
	let cap = MAX_MISSING_BACKOFF.max(base);
	match previous {
		Some(d) => d.saturating_mul(2).clamp(base, cap),
		None => base.min(cap),
	}
}

/// Outcome of a single tip-pinned active-chain spend check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SpentCheck {
	/// `board_txid` and `cur_txid` are unconfirmed, `spent_op.txid` is
	/// confirmed, and `spent_op` is absent from the active UTXO set at
	/// `expected_tip`.
	Spent,
	/// At `expected_tip`, the spend condition does not hold (`board_txid` or
	/// `cur_txid` confirmed, `spent_op.txid` unconfirmed, or `spent_op` still
	/// unspent).
	NotSpent,
	/// The node tip no longer matched `expected_tip` (inconclusive; retry on
	/// the next synced pass).
	TipMoved,
}

/// See the [module documentation](self).
pub struct Nursery {
	store: Store,
	finality: Arc<FinalityService>,
	wallet: Option<Arc<Wallet>>,
	rebroadcast_interval: Duration,
	/// When each transaction was last broadcast by this process.
	last: Mutex<HashMap<Txid, Instant>>,
	/// Exponential rebroadcast wait for boards refused for missing inputs while
	/// permanent invalidity is not yet proven.
	missing_backoff: Mutex<HashMap<Txid, Duration>>,
	/// Observed active tip at which a board's input or unconfirmed ancestor
	/// `(obs_tip, cur_txid, spent_op)` was proven spent on the active chain
	/// (not yet final at observation time). Once `block_final(obs_tip)` becomes
	/// `Some(true)` and the spend re-verifies, the conflicting spend is
	/// guaranteed final and the board can never confirm.
	spent_at_tip: Mutex<HashMap<Txid, (BlockHash, Txid, OutPoint)>>,
	events: broadcast::Sender<NurseryEvent>,
	/// Explicit-finality steady epoch for which [`Self::pass`] has completed a
	/// full recheck of post-activation final nursery transactions.
	checked_explicit_epoch: std::sync::atomic::AtomicU64,
}

impl Nursery {
	pub fn new(store: Store, finality: Arc<FinalityService>, wallet: Option<Arc<Wallet>>, rebroadcast_interval: Duration)
		-> Arc<Nursery>
	{
		Arc::new(Nursery {
			store, finality, wallet, rebroadcast_interval,
			last: Mutex::new(Default::default()),
			missing_backoff: Mutex::new(Default::default()),
			spent_at_tip: Mutex::new(Default::default()),
			events: broadcast::channel(4096).0,
			checked_explicit_epoch: std::sync::atomic::AtomicU64::new(0),
		})
	}

	pub fn subscribe(&self) -> broadcast::Receiver<NurseryEvent> {
		self.events.subscribe()
	}

	/// Takes `tx` into the nursery and broadcasts it. `fee` names the fee
	/// asset and amount of a transaction the server built.
	pub async fn submit(&self, tx: &Transaction, kind: NurseryKind, fee: Option<AssetAmount>) -> Result<String, NurseryError> {
		let txid = tx.txid();
		let inputs: Vec<([u8; 32], u32)> = tx.input.iter()
			.map(|i| (i.previous_output.txid.to_byte_array(), i.previous_output.vout)).collect();
		let fee = fee.map(|f| (f.asset.into_inner().to_byte_array(), f.amount));
		self.store.nursery_insert(&txid.to_byte_array(), &serialize(tx), kind.as_str(), fee, &inputs).await?;
		self.finality.watch(txid, kind.as_str()).await.map_err(|e| NurseryError::Finality(e.to_string()))?;
		let row = self.store.nursery_get(&txid.to_byte_array()).await?.expect("just stored");
		self.broadcast(&row).await
	}

	/// Takes a transaction of the watcher's into the nursery with its log
	/// entry, whole ([`Store::insert_watcher_tx`]), and broadcasts it.
	pub async fn submit_watcher(&self, w: &crate::store::NewWatcherTx) -> Result<String, NurseryError> {
		self.store.insert_watcher_tx(w).await?;
		let txid = Txid::from_byte_array(w.txid);
		self.finality.watch(txid, NurseryKind::Watcher.as_str()).await.map_err(|e| NurseryError::Finality(e.to_string()))?;
		let row = self.store.nursery_get(&w.txid).await?.expect("just stored");
		self.broadcast(&row).await
	}

	/// Broadcasts the stored bytes of `row` and records the answer.
	async fn broadcast(&self, row: &NurseryRow) -> Result<String, NurseryError> {
		let tx: Transaction = deserialize(&row.tx).map_err(|e| NurseryError::Decode(e.to_string()))?;
		let txid = tx.txid();
		let result = match self.finality.call(move |c| c.broadcast(&tx)).await {
			Ok(_) => "accepted".to_string(),
			Err(e) => e.to_string(),
		};
		self.store.nursery_broadcast(&row.txid, &result).await?;
		self.last.lock().await.insert(txid, Instant::now());
		if row.kind == NurseryKind::Board.as_str() {
			let mut backoff = self.missing_backoff.lock().await;
			if is_missing_input_refusal(Some(&result)) {
				let next = next_missing_backoff(self.rebroadcast_interval, backoff.get(&txid).copied());
				backoff.insert(txid, next);
			} else {
				backoff.remove(&txid);
			}
		}
		log::info!("nursery: broadcast {} ({}): {}", txid, row.kind, result);
		let _ = self.events.send(NurseryEvent::Broadcast { txid, result: result.clone() });
		Ok(result)
	}

	async fn clear_tracking(&self, txid: &Txid) {
		self.last.lock().await.remove(txid);
		self.missing_backoff.lock().await.remove(txid);
		self.spent_at_tip.lock().await.remove(txid);
	}

	/// Handles a change to the chain: a disconnection sends each transaction
	/// of the nursery's it held back out, unchanged, at once.
	pub async fn on_chain_event(&self, event: &ChainEvent) -> Result<(), NurseryError> {
		if let ChainEvent::Disconnected { hash, watched, .. } = event {
			// A rollback can un-spend a conflicting input or drop an unfinal
			// observed tip, so reset missing-input backoff and prune any
			// proofs pinned to the disconnected block.
			self.missing_backoff.lock().await.clear();
			self.spent_at_tip.lock().await.retain(|_, (tip, _, _)| tip != hash);
			for (txid, _) in watched {
				self.spent_at_tip.lock().await.remove(txid);
				if let Some(row) = self.store.nursery_get(&txid.to_byte_array()).await? {
					if row.state == NurseryState::Lost {
						continue;
					}
					if self.names_a_round_gone(&row).await? {
						self.give_up(&row).await?;
						continue;
					}
					if row.state == NurseryState::Final {
						let _ = self.events.send(NurseryEvent::Unfinal { txid: *txid });
					}
					self.store.nursery_set_state(&row.txid, NurseryState::Pending).await?;
					self.broadcast(&row).await?;
				}
			}
		}
		Ok(())
	}

	/// One pass over every transaction not lost: see the [module
	/// documentation](self).
	pub async fn pass(&self) -> Result<(), NurseryError> {
		for attempt in 0..2 {
			let (mut steady_floor, mut steady_epoch) = self.finality.verify_steady_explicit_floor().await;
			let checked_epoch = self.checked_explicit_epoch.load(std::sync::atomic::Ordering::Acquire);
			let mut fast_floor = if attempt == 0 && checked_epoch == steady_epoch { steady_floor } else { None };
			let mut rows = self.store.nursery_in(NurseryState::Pending).await?;
			// A transaction final while the tip's anchor is ok stays final until
			// its block leaves the chain: only those the store no longer places
			// final are looked at, unless the anchor is not ok, when none is.
			if self.finality.anchor_ok() {
				let c = self.finality.config();
				rows.extend(self.store.nursery_final_not_final_above(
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
						rows = self.store.nursery_in(NurseryState::Pending).await?;
						if self.finality.anchor_ok() {
							rows.extend(self.store.nursery_final_not_final_above(
								c.certification == Certification::Required,
								c.anchor_depth as u64,
								None,
							).await?);
						} else {
							rows.extend(self.store.nursery_in(NurseryState::Final).await?);
						}
					}
				}
			} else {
				fast_floor = None;
				rows.extend(self.store.nursery_in(NurseryState::Final).await?);
			}
			let txids: Vec<Txid> = rows.iter().map(|r| Txid::from_byte_array(r.txid)).collect();
			let statuses = self.finality.statuses_with_steady_floor(&txids).await.map_err(|e| NurseryError::Finality(e.to_string()))?;
			const NURSERY_STATE_BATCH: usize = 512;
			let mut pending_to_final: Vec<(Txid, [u8; 32], String)> = Vec::new();
			let mut pending_to_pending: Vec<(Txid, [u8; 32])> = Vec::new();
			// Process rows in bounded chunks so forfeit -> round prefetches are
			// chunk-scoped (earlier chunks commit before later lookups) and
			// `can_never_return` is always evaluated freshly for non-lost rounds.
			let mut iter = rows.into_iter().peekable();
			while iter.peek().is_some() {
				let chunk: Vec<NurseryRow> = iter.by_ref().take(NURSERY_STATE_BATCH).collect();
				let watcher_in_chain_non_final: Vec<[u8; 32]> = chunk.iter()
					.filter(|r| {
						r.kind == NurseryKind::Watcher.as_str()
							&& statuses.get(&Txid::from_byte_array(r.txid)).copied()
								.is_some_and(|s| !s.is_final() && s.in_chain())
					})
					.map(|r| r.txid)
					.collect();
				let forfeit_rounds: Option<HashMap<[u8; 32], ([u8; 32], bool)>> = if watcher_in_chain_non_final.is_empty() {
					Some(HashMap::new())
				} else {
					match self.store.forfeit_rounds_batch(&watcher_in_chain_non_final).await {
						Ok(m) => Some(m),
						Err(e) => {
							log::warn!("nursery: batched forfeit_rounds lookup failed ({}); falling back to per-row checks", e);
							None
						},
					}
				};
				for row in chunk {
					let txid = Txid::from_byte_array(row.txid);
					let status = match statuses.get(&txid).copied() {
						Some(s) => s,
						None => {
							self.flush_state_batches(&mut pending_to_final, &mut pending_to_pending).await?;
							return Err(NurseryError::Finality(format!("finality batch omitted nursery transaction {}", txid)));
						},
					};
					if status.is_final() {
						if row.state != NurseryState::Final {
							if !pending_to_pending.is_empty() {
								self.flush_state_batches(&mut pending_to_final, &mut pending_to_pending).await?;
							}
							pending_to_final.push((txid, row.txid, row.kind));
							if pending_to_final.len() >= NURSERY_STATE_BATCH {
								self.flush_state_batches(&mut pending_to_final, &mut pending_to_pending).await?;
							}
						}
						continue;
					}
					if status.in_chain() {
						let round_gone = if row.kind == NurseryKind::Watcher.as_str() {
							match &forfeit_rounds {
								Some(map) => match map.get(&row.txid).copied() {
									Some((_, true)) => true,
									Some((round, false)) => {
										self.flush_state_batches(&mut pending_to_final, &mut pending_to_pending).await?;
										self.can_never_return(&Txid::from_byte_array(round)).await?
									},
									None => false,
								},
								None => {
									self.flush_state_batches(&mut pending_to_final, &mut pending_to_pending).await?;
									self.names_a_round_gone(&row).await?
								},
							}
						} else {
							false
						};
						if round_gone {
							self.flush_state_batches(&mut pending_to_final, &mut pending_to_pending).await?;
							self.give_up(&row).await?;
							continue;
						}
						if row.state == NurseryState::Final {
							if !pending_to_final.is_empty() {
								self.flush_state_batches(&mut pending_to_final, &mut pending_to_pending).await?;
							}
							pending_to_pending.push((txid, row.txid));
							if pending_to_pending.len() >= NURSERY_STATE_BATCH {
								self.flush_state_batches(&mut pending_to_final, &mut pending_to_pending).await?;
							}
						}
						continue;
					}
					self.flush_state_batches(&mut pending_to_final, &mut pending_to_pending).await?;
					// Before anything that could broadcast it again, check freshly.
					if self.names_a_round_gone(&row).await? {
						self.give_up(&row).await?;
						continue;
					}
					if row.state == NurseryState::Final {
						// Out of finality without a disconnection seen (the service
						// lagged): back to pending.
						self.store.nursery_set_state(&row.txid, NurseryState::Pending).await?;
						let _ = self.events.send(NurseryEvent::Unfinal { txid });
					}
					if let Some(by) = self.final_conflict(&row).await? {
						self.store.nursery_set_state(&row.txid, NurseryState::Lost).await?;
						self.clear_tracking(&txid).await;
						log::warn!("nursery: {} ({}) is lost: {} spent its input and is final", txid, row.kind, by);
						if row.kind != NurseryKind::Board.as_str() {
							if let Some(w) = &self.wallet {
								w.release(&txid).await.map_err(|e| NurseryError::Finality(e.to_string()))?;
							}
						}
						let _ = self.events.send(NurseryEvent::Lost { txid, kind: row.kind.clone(), by });
						continue;
					}
					if row.kind == NurseryKind::Watcher.as_str() {
						if let Some(missing) = self.orphaned(&row).await? {
							self.store.nursery_set_state(&row.txid, NurseryState::Lost).await?;
							self.clear_tracking(&txid).await;
							log::warn!("nursery: {} ({}) is lost: its input {} is of a transaction in no block, not in the mempool, and none \
								the nursery could bring back; its work is done again", txid, row.kind, missing);
							if let Some(w) = &self.wallet {
								w.release(&txid).await.map_err(|e| NurseryError::Finality(e.to_string()))?;
							}
							let _ = self.events.send(NurseryEvent::Orphaned { txid, missing });
							continue;
						}
					}
					let wait = if row.kind == NurseryKind::Board.as_str() {
						self.missing_backoff.lock().await.get(&txid).copied().unwrap_or(self.rebroadcast_interval)
					} else {
						self.rebroadcast_interval
					};
					let due = match self.last.lock().await.get(&txid) {
						Some(at) => at.elapsed() >= wait,
						None => true,
					};
					if row.kind == NurseryKind::Board.as_str() {
						let has_pending_proof = self.spent_at_tip.lock().await.contains_key(&txid);
						if has_pending_proof || due {
							match self.board_ancestor_conflict(&row).await {
								Ok(Some(missing)) => {
									self.store.nursery_set_state(&row.txid, NurseryState::Lost).await?;
									self.clear_tracking(&txid).await;
									log::warn!("nursery: {} ({}) is lost: input or ancestor {} is permanently spent under a final block",
										txid, row.kind, missing);
									let _ = self.events.send(NurseryEvent::Orphaned { txid, missing });
									continue;
								},
								Ok(None) => {},
								Err(e) => {
									log::warn!("nursery: ancestor conflict check for {} ({}) failed: {}", txid, row.kind, e);
								},
							}
						}
					}
					if due {
						self.broadcast(&row).await?;
					}
				}
				self.flush_state_batches(&mut pending_to_final, &mut pending_to_pending).await?;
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
		Ok(())
	}

	/// Flushes buffered same-direction nursery state transitions in [`Self::pass`].
	fn flush_state_batches<'a>(
		&'a self,
		pending_to_final: &'a mut Vec<(Txid, [u8; 32], String)>,
		pending_to_pending: &'a mut Vec<(Txid, [u8; 32])>,
	) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), NurseryError>> + Send + 'a>> {
		Box::pin(async move {
			if !pending_to_final.is_empty() {
				let batch = std::mem::take(pending_to_final);
				let raw: Vec<[u8; 32]> = batch.iter().map(|(_, r, _)| *r).collect();
				let mut updated = self.store.nursery_set_states_batch(&raw, NurseryState::Pending, NurseryState::Final).await?;
				for (txid, r, kind) in batch {
					if updated.remove(&r) {
						self.clear_tracking(&txid).await;
						log::info!("nursery: {} ({}) is final", txid, kind);
						let _ = self.events.send(NurseryEvent::Final { txid });
					}
				}
			}
			if !pending_to_pending.is_empty() {
				let batch = std::mem::take(pending_to_pending);
				let raw: Vec<[u8; 32]> = batch.iter().map(|(_, r)| *r).collect();
				let mut updated = self.store.nursery_set_states_batch(&raw, NurseryState::Final, NurseryState::Pending).await?;
				for (txid, r) in batch {
					if updated.remove(&r) {
						let _ = self.events.send(NurseryEvent::Unfinal { txid });
					}
				}
			}
			Ok(())
		})
	}

	/// Whether the transaction `txid`, a round, cannot confirm while the
	/// chain stands as it does: lost here, an input of it spent by another
	/// transaction that is final, or a lost round it runs participations of
	/// again final in the chain (the round spends a coin that cannot exist
	/// beside that one).
	pub async fn can_never_return(&self, txid: &Txid) -> Result<bool, NurseryError> {
		match self.store.nursery_get(&txid.to_byte_array()).await? {
			Some(r) if r.state == NurseryState::Lost => Ok(true),
			Some(r) => {
				if self.final_conflict(&r).await?.is_some() {
					return Ok(true);
				}
				for l in self.store.replaced_txids(&txid.to_byte_array()).await? {
					if self.finality.status(&Txid::from_byte_array(l)).await.map_err(|e| NurseryError::Finality(e.to_string()))?.is_final() {
						return Ok(true);
					}
				}
				Ok(false)
			},
			None => Ok(false),
		}
	}

	/// Whether `row` is a forfeit of the watcher's naming a round that is
	/// lost, or cannot confirm as the chain stands: see the [module
	/// documentation](self).
	async fn names_a_round_gone(&self, row: &NurseryRow) -> Result<bool, NurseryError> {
		if row.kind != NurseryKind::Watcher.as_str() {
			return Ok(false);
		}
		match self.store.forfeit_round(&row.txid).await? {
			Some((_, true)) => Ok(true),
			Some((round, false)) => self.can_never_return(&Txid::from_byte_array(round)).await,
			None => Ok(false),
		}
	}

	/// Gives up `row`, a forfeit naming a round that is lost or cannot confirm
	/// as the chain stands: lost, its wallet coins freed when it is in no
	/// block.
	async fn give_up(&self, row: &NurseryRow) -> Result<(), NurseryError> {
		let txid = Txid::from_byte_array(row.txid);
		let in_chain = self.finality.status(&txid).await.map_err(|e| NurseryError::Finality(e.to_string()))?.in_chain();
		self.store.nursery_set_state(&row.txid, NurseryState::Lost).await?;
		if !in_chain {
			if let Some(w) = &self.wallet {
				w.release(&txid).await.map_err(|e| NurseryError::Finality(e.to_string()))?;
			}
		}
		log::warn!("nursery: {} is a forfeit of a round that is out of the chain for good as the chain stands: given up, not broadcast \
			again unless that round is restored", txid);
		Ok(())
	}

	/// An input of `row`'s (a watcher transaction), which the node last refused
	/// for a missing input, whose transaction is in no active block and not in
	/// the mempool, and is not one the nursery holds as pending: it will not
	/// come back.
	async fn orphaned(&self, row: &NurseryRow) -> Result<Option<OutPoint>, NurseryError> {
		// `sendrawtransaction` says "Missing inputs"; the mempool's own checks
		// say `missing-inputs` or `bad-txns-inputs-missingorspent`.
		if !is_missing_input_refusal(row.last_result.as_deref()) {
			return Ok(None);
		}
		let tx: Transaction = deserialize(&row.tx).map_err(|e| NurseryError::Decode(e.to_string()))?;
		let mut pool: Option<HashSet<Txid>> = None;
		for i in &tx.input {
			let op = i.previous_output;
			let call = |e: crate::chain::ChainError| NurseryError::Finality(e.to_string());
			// There, unspent, in the chain or the mempool.
			if self.finality.call(move |c| c.unspent(&op, true)).await.map_err(call)?.is_some() {
				continue;
			}
			let parent = op.txid;
			// Snapshot the mempool before checking chain confirmation so a
			// parent transitioning mempool -> block cannot slip through.
			if pool.is_none() {
				pool = Some(self.finality.call(|c| c.mempool()).await.map_err(call)?.into_iter().collect());
			}
			if pool.as_ref().is_some_and(|p| p.contains(&parent)) {
				continue;
			}
			// Its transaction in a block of the active chain (followed in our
			// store, or confirmed on the node outside our stored block range:
			// the output spent there, by something that may not stay), or one
			// the nursery may yet bring back.
			if let Some(b) = self.finality.call(move |c| c.tx_block(&parent)).await.map_err(call)? {
				if self.store.block_by_hash(&b.to_byte_array()).await?.is_some() {
					continue;
				}
				let confirmed = self.finality.call(move |c| c.confirmed_txs(&[parent])).await.map_err(call)?;
				if confirmed.len() != 1 {
					return Err(NurseryError::Finality(format!(
						"confirmed_txs returned {} entries for 1 transaction", confirmed.len(),
					)));
				}
				if confirmed[0] {
					continue;
				}
			}
			if self.store.nursery_get(&parent.to_byte_array()).await?.is_some_and(|p| p.state != NurseryState::Lost) {
				continue;
			}
			// Re-check the mempool once before declaring orphaned so a parent
			// disconnected from a block into the mempool mid-check is not lost.
			let fresh_pool: HashSet<Txid> = self.finality.call(|c| c.mempool()).await.map_err(call)?.into_iter().collect();
			if fresh_pool.contains(&parent) {
				pool = Some(fresh_pool);
				continue;
			}
			return Ok(Some(op));
		}
		Ok(None)
	}

	/// Verifies in a single chain call against the synced followed tip
	/// `expected_tip` whether `board_txid` and `cur_txid` are unconfirmed,
	/// `spent_op.txid` is confirmed, `spent_op` is absent from the active
	/// chain's UTXO set (`mempool = false`), and the node tip matched
	/// `expected_tip` at both endpoints.
	async fn verify_spent_at_synced_tip(
		&self,
		expected_tip: BlockHash,
		board_txid: Txid,
		cur_txid: Txid,
		spent_op: OutPoint,
	) -> Result<SpentCheck, NurseryError> {
		let call = |e: crate::chain::ChainError| NurseryError::Finality(e.to_string());
		let parent = spent_op.txid;
		self.finality.call(move |c| {
			if c.tip()? != expected_tip {
				return Ok(SpentCheck::TipMoved);
			}
			let conf = c.confirmed_txs(&[board_txid, cur_txid, parent])?;
			if conf.len() != 3 {
				return Err(crate::chain::ChainError::Answer(format!(
					"confirmed_txs returned {} entries for 3 transactions", conf.len(),
				)));
			}
			if conf[0] || conf[1] || !conf[2] {
				return Ok(if c.tip()? == expected_tip { SpentCheck::NotSpent } else { SpentCheck::TipMoved });
			}
			if c.unspent(&spent_op, false)?.is_some() {
				return Ok(if c.tip()? == expected_tip { SpentCheck::NotSpent } else { SpentCheck::TipMoved });
			}
			Ok(if c.tip()? == expected_tip { SpentCheck::Spent } else { SpentCheck::TipMoved })
		}).await.map_err(call)
	}

	/// Proves whether a board refused for a missing input can never confirm:
	/// an input of the board or of an unconfirmed ancestor (bounded by
	/// [`BOARD_ANCESTOR_LIMIT`] total visited transactions including the board
	/// and [`BOARD_INPUT_LIMIT`] inspected inputs) references an active-chain
	/// transaction whose output is already spent in the active chain's UTXO
	/// set (`unspent(op, false) == None`) at the synced followed tip `obs_tip`
	/// that is (or later becomes) final (`block_final(obs_tip) == Some(true)`),
	/// and the spend re-verifies once `obs_tip` is final.
	///
	/// Merely observing an orphaned parent block, unavailable ancestor
	/// transactions, or traversal-limit exhaustion returns `Ok(None)`, leaving
	/// the board pending (with backoff) so it recovers if its parent returns.
	async fn board_ancestor_conflict(&self, row: &NurseryRow) -> Result<Option<OutPoint>, NurseryError> {
		let txid = Txid::from_byte_array(row.txid);
		if !is_missing_input_refusal(row.last_result.as_deref()) {
			self.spent_at_tip.lock().await.remove(&txid);
			return Ok(None);
		}
		let call = |e: crate::chain::ChainError| NurseryError::Finality(e.to_string());
		let (synced_tip, gen_before) = self.finality.synced_tip_and_disconnect_gen().await
			.map_err(|e| NurseryError::Finality(e.to_string()))?;
		let Some(synced_tip) = synced_tip else {
			return Ok(None);
		};

		// 1. Check whether a previously observed spent-at-tip proof has now
		// become final (or was invalidated by a rollback). Drop the mutex guard
		// before awaiting any async operation.
		let observed = self.spent_at_tip.lock().await.get(&txid).copied();
		if let Some((obs_tip, cur_txid, spent_op)) = observed {
			match self.finality.block_final(&obs_tip.to_byte_array()).await
				.map_err(|e| NurseryError::Finality(e.to_string()))?
			{
				Some(true) => {
					match self.verify_spent_at_synced_tip(synced_tip, txid, cur_txid, spent_op).await? {
						SpentCheck::TipMoved => return Ok(None),
						SpentCheck::NotSpent => {
							let mut map = self.spent_at_tip.lock().await;
							if map.get(&txid).copied() == Some((obs_tip, cur_txid, spent_op)) {
								map.remove(&txid);
							}
							return Ok(None);
						},
						SpentCheck::Spent => {
							if self.finality.disconnect_gen() != gen_before {
								return Ok(None);
							}
							let still_final = self.finality.block_final(&obs_tip.to_byte_array()).await
								.map_err(|e| NurseryError::Finality(e.to_string()))? == Some(true);
							if !still_final {
								return Ok(None);
							}
							let mut map = self.spent_at_tip.lock().await;
							if map.get(&txid).copied() == Some((obs_tip, cur_txid, spent_op)) {
								map.remove(&txid);
							}
							return Ok(Some(spent_op));
						},
					}
				},
				Some(false) => return Ok(None),
				None => {
					let mut map = self.spent_at_tip.lock().await;
					if map.get(&txid).copied() == Some((obs_tip, cur_txid, spent_op)) {
						map.remove(&txid);
					}
				},
			}
		}

		// 2. Pin the entire ancestor inspection to the synced followed tip so
		// finality checks never read stale store state after a node rollback.
		let tip_matches_and_unconfirmed = self.finality.call(move |c| {
			if c.tip()? != synced_tip {
				return Ok(false);
			}
			let conf = c.confirmed_txs(&[txid])?;
			if conf.len() != 1 {
				return Err(crate::chain::ChainError::Answer(format!(
					"confirmed_txs returned {} entries for 1 transaction", conf.len(),
				)));
			}
			Ok(!conf[0] && c.tip()? == synced_tip)
		}).await.map_err(call)?;
		if !tip_matches_and_unconfirmed || self.finality.disconnect_gen() != gen_before {
			return Ok(None);
		}

		let board_tx: Transaction = deserialize(&row.tx).map_err(|e| NurseryError::Decode(e.to_string()))?;
		let mut visited: HashSet<Txid> = HashSet::new();
		visited.insert(txid);
		let mut confirmed_cache: HashMap<Txid, bool> = HashMap::new();
		confirmed_cache.insert(txid, false);
		let mut queue: VecDeque<(Txid, Transaction)> = VecDeque::new();
		queue.push_back((txid, board_tx));
		let mut inputs_checked: usize = 0;

		while let Some((cur_txid, cur)) = queue.pop_front() {
			if cur.is_coinbase() {
				continue;
			}
			for i in &cur.input {
				if inputs_checked >= BOARD_INPUT_LIMIT {
					return Ok(None);
				}
				inputs_checked += 1;
				let op = i.previous_output;
				if i.is_pegin || op.is_null() {
					continue;
				}
				let parent = op.txid;
				let parent_confirmed = match confirmed_cache.get(&parent).copied() {
					Some(v) => v,
					None => {
						let res = self.finality.call(move |c| {
							if c.tip()? != synced_tip {
								return Ok(None);
							}
							let conf = c.confirmed_txs(&[parent])?;
							if conf.len() != 1 {
								return Err(crate::chain::ChainError::Answer(format!(
									"confirmed_txs returned {} entries for 1 transaction", conf.len(),
								)));
							}
							Ok(Some(conf[0]))
						}).await.map_err(call)?;
						let Some(v) = res else {
							return Ok(None);
						};
						confirmed_cache.insert(parent, v);
						v
					},
				};
				if parent_confirmed {
					// `parent` is confirmed on the active chain. Verify in one
					// chain call against `synced_tip` that `txid` and
					// `cur_txid` are unconfirmed, `parent` is confirmed, and
					// `op` is absent from the active chain UTXO set.
					match self.verify_spent_at_synced_tip(synced_tip, txid, cur_txid, op).await? {
						SpentCheck::TipMoved => return Ok(None),
						SpentCheck::NotSpent => continue,
						SpentCheck::Spent => {},
					}
					if self.finality.disconnect_gen() != gen_before {
						return Ok(None);
					}
					match self.finality.block_final(&synced_tip.to_byte_array()).await
						.map_err(|e| NurseryError::Finality(e.to_string()))?
					{
						Some(true) => {
							// Re-verify once more under the confirmed-final tip.
							if self.verify_spent_at_synced_tip(synced_tip, txid, cur_txid, op).await? == SpentCheck::Spent
								&& self.finality.disconnect_gen() == gen_before
								&& self.finality.block_final(&synced_tip.to_byte_array()).await
									.map_err(|e| NurseryError::Finality(e.to_string()))? == Some(true)
							{
								return Ok(Some(op));
							}
							return Ok(None);
						},
						Some(false) => {
							self.spent_at_tip.lock().await.insert(txid, (synced_tip, cur_txid, op));
							return Ok(None);
						},
						None => return Ok(None),
					}
				}
				if visited.len() >= BOARD_ANCESTOR_LIMIT || !visited.insert(parent) {
					continue;
				}
				let parent_tx = match self.store.nursery_get(&parent.to_byte_array()).await? {
					Some(nr) => Some(deserialize::<Transaction>(&nr.tx).map_err(|e| NurseryError::Decode(e.to_string()))?),
					None => self.finality.call(move |c| c.transaction(&parent)).await.map_err(call)?,
				};
				if let Some(ptx) = parent_tx {
					if !ptx.is_coinbase() {
						queue.push_back((parent, ptx));
					}
				}
			}
		}
		Ok(None)
	}

	/// A final transaction of another txid spending one of `row`'s inputs:
	/// any spend the finality service recorded of an outpoint it spends,
	/// whatever watched that outpoint first (a board output the watcher's
	/// forfeit spends is watched for its board).
	async fn final_conflict(&self, row: &NurseryRow) -> Result<Option<Txid>, NurseryError> {
		let tx: Transaction = deserialize(&row.tx).map_err(|e| NurseryError::Decode(e.to_string()))?;
		let mut spenders = self.store.conflicting_spends(&row.txid).await?;
		for i in &tx.input {
			if let Some(by) = self.store.outpoint_spender(&i.previous_output.txid.to_byte_array(), i.previous_output.vout).await? {
				if by != row.txid && !spenders.contains(&by) {
					spenders.push(by);
				}
			}
		}
		for by in spenders {
			let by = Txid::from_byte_array(by);
			let s = self.finality.status(&by).await.map_err(|e| NurseryError::Finality(e.to_string()))?;
			if s.is_final() {
				return Ok(Some(by));
			}
		}
		Ok(None)
	}

	/// Follows the finality service's events until the task is dropped: each
	/// disconnection at once, a pass after each sync, and a pass over
	/// everything if the events lagged.
	pub fn spawn(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
		let me = self.clone();
		let mut rx = self.finality.subscribe();
		tokio::spawn(async move {
			loop {
				let d = crate::chain::drain(&mut rx).await;
				for e in &d.events {
					if let Err(e) = me.on_chain_event(e).await {
						log::warn!("nursery: {}", e);
					}
				}
				if d.lagged > 0 {
					log::warn!("nursery: {} chain events missed; checking everything", d.lagged);
				}
				if d.synced || d.lagged > 0 {
					if let Err(e) = me.pass().await {
						log::warn!("nursery: {}", e);
					}
				}
				if d.closed {
					return;
				}
			}
		})
	}
}

#[cfg(test)]
mod tests {
	use std::time::Duration;

	use super::{is_missing_input_refusal, next_missing_backoff, MAX_MISSING_BACKOFF};

	#[test]
	fn missing_input_refusal_matches_node_messages() {
		assert!(is_missing_input_refusal(Some("the node refused it: bad-txns-inputs-missingorspent")));
		assert!(is_missing_input_refusal(Some("Missing inputs")));
		assert!(is_missing_input_refusal(Some("missing-inputs")));
		assert!(!is_missing_input_refusal(Some("accepted")));
		assert!(!is_missing_input_refusal(Some("txn-mempool-conflict")));
		assert!(!is_missing_input_refusal(None));
	}

	#[test]
	fn missing_input_backoff_doubles_and_caps() {
		let base = Duration::from_secs(30);
		let mut wait = next_missing_backoff(base, None);
		assert_eq!(wait, Duration::from_secs(30));
		wait = next_missing_backoff(base, Some(wait));
		assert_eq!(wait, Duration::from_secs(60));
		wait = next_missing_backoff(base, Some(wait));
		assert_eq!(wait, Duration::from_secs(120));
		for _ in 0..10 {
			wait = next_missing_backoff(base, Some(wait));
		}
		assert_eq!(wait, MAX_MISSING_BACKOFF);
		// Zero base interval (tests) stays zero.
		assert_eq!(next_missing_backoff(Duration::ZERO, None), Duration::ZERO);
		assert_eq!(next_missing_backoff(Duration::ZERO, Some(Duration::ZERO)), Duration::ZERO);
	}
}
