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
//!   coins, if the wallet built it, are freed. So can a transaction of the
//!   watcher's the node refuses for a missing input whose transaction is in
//!   no block and not the mempool, and is not one the nursery holds as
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

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use elements::encode::{deserialize, serialize};
use elements::hashes::Hash;
use elements::{Transaction, Txid};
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
	/// `txid`, the watcher's, can no longer confirm: its input `missing` is
	/// of a transaction no block, no mempool and nothing in the nursery holds.
	Orphaned { txid: Txid, missing: elements::OutPoint },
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

/// See the [module documentation](self).
pub struct Nursery {
	store: Store,
	finality: Arc<FinalityService>,
	wallet: Option<Arc<Wallet>>,
	rebroadcast_interval: Duration,
	/// When each transaction was last broadcast by this process.
	last: Mutex<std::collections::HashMap<Txid, Instant>>,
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
		log::info!("nursery: broadcast {} ({}): {}", txid, row.kind, result);
		let _ = self.events.send(NurseryEvent::Broadcast { txid, result: result.clone() });
		Ok(result)
	}

	/// Handles a change to the chain: a disconnection sends each transaction
	/// of the nursery's it held back out, unchanged, at once.
	pub async fn on_chain_event(&self, event: &ChainEvent) -> Result<(), NurseryError> {
		if let ChainEvent::Disconnected { watched, .. } = event {
			for (txid, _) in watched {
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
							log::warn!("nursery: {} ({}) is lost: its input {} is of a transaction in no block, not in the mempool, and none \
								the nursery could bring back; its work is done again", txid, row.kind, missing);
							if let Some(w) = &self.wallet {
								w.release(&txid).await.map_err(|e| NurseryError::Finality(e.to_string()))?;
							}
							let _ = self.events.send(NurseryEvent::Orphaned { txid, missing });
							continue;
						}
					}
					let due = match self.last.lock().await.get(&txid) {
						Some(at) => at.elapsed() >= self.rebroadcast_interval,
						None => true,
					};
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

	/// An input of `row`'s, which the node last refused for a missing input,
	/// whose transaction is in no block and not in the mempool, and is not
	/// one the nursery holds as pending: it will not come back.
	async fn orphaned(&self, row: &NurseryRow) -> Result<Option<elements::OutPoint>, NurseryError> {
		// `sendrawtransaction` says "Missing inputs"; the mempool's own checks
		// say `missing-inputs` or `bad-txns-inputs-missingorspent`.
		let refused = row.last_result.as_deref().is_some_and(|r| r.to_ascii_lowercase().contains("missing"));
		if !refused {
			return Ok(None);
		}
		let tx: Transaction = deserialize(&row.tx).map_err(|e| NurseryError::Decode(e.to_string()))?;
		let mut pool: Option<std::collections::HashSet<Txid>> = None;
		for i in &tx.input {
			let op = i.previous_output;
			let call = |e: crate::chain::ChainError| NurseryError::Finality(e.to_string());
			// There, unspent, in the chain or the mempool.
			if self.finality.call(move |c| c.unspent(&op, true)).await.map_err(call)?.is_some() {
				continue;
			}
			let parent = op.txid;
			// Its transaction in a block of the chain the server follows (the
			// output spent there, by something that may not stay), or in the
			// mempool, or one the nursery may yet bring back.
			if let Some(b) = self.finality.call(move |c| c.tx_block(&parent)).await.map_err(call)? {
				if self.store.block_by_hash(&b.to_byte_array()).await?.is_some() {
					continue;
				}
			}
			if pool.is_none() {
				pool = Some(self.finality.call(|c| c.mempool()).await.map_err(call)?.into_iter().collect());
			}
			if pool.as_ref().is_some_and(|p| p.contains(&parent)) {
				continue;
			}
			if self.store.nursery_get(&parent.to_byte_array()).await?.is_some_and(|p| p.state != NurseryState::Lost) {
				continue;
			}
			return Ok(Some(op));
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
