//! Resting orders and their fills in the tree ([`crate::orders`]).
//!
//! A resting order is recorded when its maker publishes it: the coin a round
//! made of it, the record of that coin as the maker handed it over, the
//! nonces of its credit keys, its mailbox, and the coin it rests at now. A
//! fill is a transfer (the taker's coins through their checkpoints, the
//! fill's outputs as the transfer's) recorded together with the spend of the
//! order's coin and a row naming the order coin it spends, in one database
//! transaction, before anything of it is signed ([`Store::record_order_fill`]);
//! the order coin is spent by one fill at most, which the database's unique
//! key holds whatever the timing.
//!
//! A resting order refreshed in a round is bound, when the participation is
//! taken in, to the exact leaf that participation wants for it
//! ([`bind_refreshes`]); once that leaf is published the order goes on there
//! ([`Store::continue_resting_order`]): its row takes that coin's record,
//! credit keys and mailbox, keeps its id, and counts the fills made before
//! (`fills_before`), so the new coin's credit keys are counted from its own
//! first fill.

use super::transfers::{record_transfer_in, NewReassignment, NewTransferInput, NewTransferOutput};
use super::{array32, Store, StoreError};

/// A resting order as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestingOrderRow {
	/// The leaf id of the coin a round made of the order.
	pub order_id: [u8; 32],
	pub maker_key: [u8; 32],
	pub mailbox_key: [u8; 32],
	/// The record of the first coin of its current lineage (the coin a round
	/// made of it, first or at its latest refresh), as the maker handed it
	/// over.
	pub record: Vec<u8>,
	/// The nonces of that coin's four credit keys, the first credit's first.
	pub credit_nonces: [[u8; 32]; 4],
	/// The coin it rests at now: a coin a round made of it, or a fill's
	/// remainder.
	pub current_leaf: [u8; 32],
	/// The coin record formats its maker's wallet reads, as it named them
	/// when it published the order; none for an older build.
	pub record_formats: Vec<String>,
	/// How many fills the order made before its current lineage began (at
	/// its latest refresh): the current lineage's fills are counted from
	/// there.
	pub fills_before: u32,
}

impl RestingOrderRow {
	/// The leaf id of the first coin of the order's current lineage: the coin
	/// whose record [`RestingOrderRow::record`] is.
	pub fn record_leaf(&self) -> Option<[u8; 32]> {
		match arca_covenant::CoinRecord::from_bytes(&self.record).ok()? {
			arca_covenant::CoinRecord::Leaf { record, .. } => record.leaf_id().ok().map(|l| l.0),
			_ => None,
		}
	}
}

/// A fill of a resting order made in the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderFillRow {
	/// The id of the transfer that is the fill.
	pub transfer_id: [u8; 32],
	pub order_id: [u8; 32],
	/// The order coin it spends.
	pub order_leaf: [u8; 32],
	/// Its place along the order's lineage, from 0.
	pub seq: u32,
	pub filled: u64,
	pub credited: u64,
	pub partial: bool,
	/// The outputs the operator's signature commits to.
	pub m: u8,
	/// The operator's fill signature, once made.
	pub signature: Option<[u8; 64]>,
}

/// A fill to record.
#[derive(Debug, Clone)]
pub struct NewOrderFill {
	pub order_id: [u8; 32],
	pub order_leaf: [u8; 32],
	pub seq: u32,
	pub filled: u64,
	pub credited: u64,
	pub partial: bool,
	pub m: u8,
	/// The fill's request as its taker sent it
	/// ([`crate::orders::FillRequest::to_bytes`]).
	pub request: Vec<u8>,
}

fn nonces(b: Vec<u8>) -> Result<[[u8; 32]; 4], StoreError> {
	if b.len() != 128 {
		return Err(StoreError::Corrupt(format!("credit nonces of {} bytes", b.len())));
	}
	let mut out = [[0u8; 32]; 4];
	for (i, c) in b.chunks(32).enumerate() {
		out[i].copy_from_slice(c);
	}
	Ok(out)
}

fn order_row(r: &tokio_postgres::Row) -> Result<RestingOrderRow, StoreError> {
	Ok(RestingOrderRow {
		order_id: array32(r.get(0), "order id")?,
		maker_key: array32(r.get(1), "maker key")?,
		mailbox_key: array32(r.get(2), "mailbox key")?,
		record: r.get(3),
		credit_nonces: nonces(r.get(4))?,
		current_leaf: array32(r.get(5), "current leaf")?,
		record_formats: r.get(6),
		fills_before: r.get::<_, i32>(7) as u32,
	})
}

fn fill_row(r: &tokio_postgres::Row) -> Result<OrderFillRow, StoreError> {
	let sig: Option<Vec<u8>> = r.get(8);
	Ok(OrderFillRow {
		transfer_id: array32(r.get(0), "transfer id")?,
		order_id: array32(r.get(1), "order id")?,
		order_leaf: array32(r.get(2), "order leaf")?,
		seq: r.get::<_, i32>(3) as u32,
		filled: r.get::<_, i64>(4) as u64,
		credited: r.get::<_, i64>(5) as u64,
		partial: r.get(6),
		m: r.get::<_, i16>(7) as u8,
		signature: sig.map(|s| s.try_into().map_err(|_| StoreError::Corrupt("a fill signature".into()))).transpose()?,
	})
}

const ORDER_COLUMNS: &str = "order_id, maker_key, mailbox_key, record, credit_nonces, current_leaf, record_formats, fills_before";
const FILL_COLUMNS: &str = "transfer_id, order_id, order_leaf, seq, filled, credited, partial, m, signature";

impl Store {
	/// Records the resting order whose first coin is `order_id`, unless it is
	/// recorded already; returns it as recorded.
	pub async fn insert_resting_order(&self, order_id: &[u8; 32], maker_key: &[u8; 32], mailbox_key: &[u8; 32], record: &[u8],
		credit_nonces: &[[u8; 32]; 4], record_formats: &[String]) -> Result<RestingOrderRow, StoreError>
	{
		let conn = self.conn().await?;
		let n: Vec<u8> = credit_nonces.iter().flatten().copied().collect();
		conn.execute(
			"INSERT INTO resting_order (order_id, maker_key, mailbox_key, record, credit_nonces, current_leaf, record_formats)
			 VALUES ($1, $2, $3, $4, $5, $1, $6) ON CONFLICT (order_id) DO NOTHING",
			&[&&order_id[..], &&maker_key[..], &&mailbox_key[..], &record, &n, &record_formats],
		).await?;
		drop(conn);
		self.resting_order(order_id).await?.ok_or_else(|| StoreError::Corrupt("a resting order just recorded is gone".into()))
	}

	/// The resting order `order_id`.
	pub async fn resting_order(&self, order_id: &[u8; 32]) -> Result<Option<RestingOrderRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(&format!("SELECT {} FROM resting_order WHERE order_id = $1", ORDER_COLUMNS), &[&&order_id[..]]).await?;
		r.map(|r| order_row(&r)).transpose()
	}

	/// Every resting order whose coin it rests at now is live: one a taker
	/// could fill, and one its maker could still cancel, refresh or land.
	pub async fn live_resting_orders(&self) -> Result<Vec<RestingOrderRow>, StoreError> {
		let conn = self.conn().await?;
		let cols: Vec<String> = ORDER_COLUMNS.split(", ").map(|c| format!("r.{}", c)).collect();
		let rows = conn.query(&format!(
			"SELECT {} FROM leaf l JOIN resting_order r ON r.current_leaf = l.leaf_id
			 WHERE l.state = 'live'::leaf_state
			 ORDER BY r.order_id", cols.join(", ")), &[]).await?;
		rows.iter().map(order_row).collect()
	}

	/// `(order_id, current_leaf)` for every resting order whose current leaf is
	/// live, ordered by `order_id`, without fetching serialized coin records.
	pub async fn live_resting_order_leaves(&self) -> Result<Vec<([u8; 32], [u8; 32])>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT r.order_id, r.current_leaf
			 FROM leaf l JOIN resting_order r ON r.current_leaf = l.leaf_id
			 WHERE l.state = 'live'::leaf_state
			 ORDER BY r.order_id",
			&[],
		).await?;
		rows.iter().map(|r| Ok((array32(r.get(0), "order id")?, array32(r.get(1), "current leaf")?))).collect()
	}

	/// Every live resting order paired with its current live leaf's serialized
	/// coin record so callers can inspect the coin record in one query.
	pub async fn live_resting_orders_with_records(&self) -> Result<Vec<(RestingOrderRow, Vec<u8>)>, StoreError> {
		let conn = self.conn().await?;
		let r_cols: Vec<String> = ORDER_COLUMNS.split(", ").map(|c| format!("r.{}", c)).collect();
		let lo_cols: Vec<String> = ORDER_COLUMNS.split(", ").map(|c| format!("lo.{}", c)).collect();
		let rec_idx = lo_cols.len();
		// Keep the live-order join separate from `leaf.record` retrieval so the
		// planner can match live orders via `leaf_live` and `resting_order_current`,
		// then fetch `leaf.record` only for the matched orders.
		let rows = conn.query(&format!(
			"WITH live_orders AS MATERIALIZED (
				SELECT {} FROM leaf l JOIN resting_order r ON r.current_leaf = l.leaf_id
				WHERE l.state = 'live'::leaf_state
			)
			SELECT {}, l.record FROM live_orders lo JOIN leaf l ON l.leaf_id = lo.current_leaf
			ORDER BY lo.order_id", r_cols.join(", "), lo_cols.join(", ")), &[]).await?;
		rows.iter().map(|r| Ok((order_row(r)?, r.get::<_, Vec<u8>>(rec_idx)))).collect()
	}

	/// The resting order a coin is a coin of: its first coin, a coin a fill of
	/// it spent, a coin a refresh of it gave up or made, or the coin it rests
	/// at now.
	pub async fn resting_order_of_leaf(&self, leaf_id: &[u8; 32]) -> Result<Option<RestingOrderRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(&format!(
			"SELECT {} FROM resting_order WHERE order_id = $1 OR current_leaf = $1
			 OR order_id = (SELECT order_id FROM order_fill WHERE order_leaf = $1)
			 OR order_id = (SELECT order_id FROM resting_order_refresh WHERE to_leaf = $1 OR from_leaf = $1 LIMIT 1)", ORDER_COLUMNS),
			&[&&leaf_id[..]]).await?;
		r.map(|r| order_row(&r)).transpose()
	}

	/// Whether a refresh of the order resting at `leaf_id` is under way: a
	/// participation that may still run, or ran (none void or expired),
	/// bound it when it was taken in, and the order has not gone on at the
	/// bound leaf yet.
	pub async fn refresh_under_way(&self, leaf_id: &[u8; 32]) -> Result<bool, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			"SELECT 1 FROM resting_order_refresh b JOIN participation p USING (participation_id)
			 WHERE b.from_leaf = $1 AND b.to_leaf IS NULL AND p.state NOT IN ('void', 'expired') LIMIT 1",
			&[&&leaf_id[..]]).await?;
		Ok(r.is_some())
	}

	/// The coin a refresh of a resting order gave up for the coin `to_leaf`,
	/// when the order went on at `to_leaf`.
	pub async fn refresh_into(&self, to_leaf: &[u8; 32]) -> Result<Option<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt("SELECT from_leaf FROM resting_order_refresh WHERE to_leaf = $1", &[&&to_leaf[..]]).await?;
		r.map(|r| array32(r.get(0), "from leaf")).transpose()
	}

	/// The refresh bound to the leaf `leaf_id`: when a participation's round
	/// made `leaf_id` of an output that participation bound to a resting
	/// order when it was taken in ([`bind_refreshes`]), the participation,
	/// the output's index, the order and the coin it gave up.
	pub async fn refresh_bound_to(&self, leaf_id: &[u8; 32]) -> Result<Option<([u8; 32], i16, [u8; 32], [u8; 32])>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			"SELECT b.participation_id, b.output_idx, b.order_id, b.from_leaf FROM participation_output o
			 JOIN resting_order_refresh b ON b.participation_id = o.participation_id AND b.output_idx = o.idx
			 WHERE o.leaf_id = $1", &[&&leaf_id[..]]).await?;
		r.map(|r| Ok((array32(r.get(0), "participation id")?, r.get(1), array32(r.get(2), "order id")?, array32(r.get(3), "from leaf")?)))
			.transpose()
	}

	/// The resting order `order_id`, resting at `from_leaf`, goes on at
	/// `to_leaf`, the leaf a round made of output `output_idx` of the
	/// participation `participation_id`, which that participation bound to
	/// the order: its row takes that coin's record, credit nonces, maker key,
	/// mailbox and record formats, the fills made so far are counted as
	/// before its new lineage, and the binding records where the order went
	/// on. All or nothing; refused when the order rests elsewhere by now
	/// ([`StoreError::LeafSpent`] of `from_leaf`). Returns the row.
	#[allow(clippy::too_many_arguments)]
	pub async fn continue_resting_order(&self, (participation_id, output_idx): (&[u8; 32], i16), order_id: &[u8; 32], from_leaf: &[u8; 32],
		to_leaf: &[u8; 32], maker_key: &[u8; 32], mailbox_key: &[u8; 32], record: &[u8], credit_nonces: &[[u8; 32]; 4],
		record_formats: &[String]) -> Result<RestingOrderRow, StoreError>
	{
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let fills: i64 = t.query_one("SELECT count(*) FROM order_fill WHERE order_id = $1", &[&&order_id[..]]).await?.get(0);
		let fills = fills as i32;
		let n: Vec<u8> = credit_nonces.iter().flatten().copied().collect();
		let moved = t.execute(
			"UPDATE resting_order SET maker_key = $3, mailbox_key = $4, record = $5, credit_nonces = $6, current_leaf = $7,
			 record_formats = $8, fills_before = $9, updated_at = now() WHERE order_id = $1 AND current_leaf = $2",
			&[&&order_id[..], &&from_leaf[..], &&maker_key[..], &&mailbox_key[..], &record, &n, &&to_leaf[..], &record_formats, &fills],
		).await?;
		if moved != 1 {
			return Err(StoreError::LeafSpent(super::hex(from_leaf)));
		}
		let bound = t.execute(
			"UPDATE resting_order_refresh SET to_leaf = $3, fills_before = $4, continued_at = now()
			 WHERE participation_id = $1 AND output_idx = $2 AND order_id = $5 AND from_leaf = $6 AND to_leaf IS NULL",
			&[&&participation_id[..], &output_idx, &&to_leaf[..], &fills, &&order_id[..], &&from_leaf[..]]).await?;
		if bound != 1 {
			return Err(StoreError::Corrupt("a refresh continued without its binding".into()));
		}
		t.commit().await?;
		self.resting_order(order_id).await?.ok_or_else(|| StoreError::Corrupt("a resting order just continued is gone".into()))
	}

	/// Every fill of the resting order `order_id`, in the order they were made.
	pub async fn order_fills(&self, order_id: &[u8; 32]) -> Result<Vec<OrderFillRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(&format!("SELECT {} FROM order_fill WHERE order_id = $1 ORDER BY seq", FILL_COLUMNS),
			&[&&order_id[..]]).await?;
		rows.iter().map(fill_row).collect()
	}

	/// Every fill recorded and not signed, the oldest first: its transfer's
	/// id and the request it was recorded from, when it was kept.
	pub async fn unsigned_order_fills(&self) -> Result<Vec<([u8; 32], Option<Vec<u8>>)>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT transfer_id, request FROM order_fill WHERE signature IS NULL ORDER BY created_at, transfer_id", &[]).await?;
		rows.iter().map(|r| Ok((super::array32(r.get(0), "transfer id")?, r.get(1)))).collect()
	}

	/// The fill that spends the order coin `order_leaf`, if any.
	pub async fn order_fill_of(&self, order_leaf: &[u8; 32]) -> Result<Option<OrderFillRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(&format!("SELECT {} FROM order_fill WHERE order_leaf = $1", FILL_COLUMNS), &[&&order_leaf[..]]).await?;
		r.map(|r| fill_row(&r)).transpose()
	}

	/// The fill that is the transfer `transfer_id`, if it is one.
	pub async fn order_fill_by_transfer(&self, transfer_id: &[u8; 32]) -> Result<Option<OrderFillRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(&format!("SELECT {} FROM order_fill WHERE transfer_id = $1", FILL_COLUMNS), &[&&transfer_id[..]]).await?;
		r.map(|r| fill_row(&r)).transpose()
	}

	/// Subset of `transfer_ids` that belong to a signed `order_fill` row.
	pub async fn signed_order_fills_batch(&self, transfer_ids: &[[u8; 32]]) -> Result<std::collections::HashSet<[u8; 32]>, StoreError> {
		if transfer_ids.is_empty() {
			return Ok(std::collections::HashSet::new());
		}
		let ids: Vec<&[u8]> = transfer_ids.iter().map(|t| &t[..]).collect();
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT transfer_id FROM order_fill WHERE transfer_id = ANY($1) AND signature IS NOT NULL",
			&[&ids],
		).await?;
		let mut out = std::collections::HashSet::with_capacity(rows.len());
		for r in rows {
			out.insert(array32(r.get(0), "transfer id")?);
		}
		Ok(out)
	}

	/// Records a fill before anything of it is signed: first acquires the
	/// two-argument RECLAIM-D node advisory locks and runs the final
	/// in-transaction step-bound check when `steps.check` is set, then records
	/// its transfer (as [`Store::record_transfer`] records one), the order
	/// coin spent by it, its row, and its taker delegations, all or nothing.
	/// Refuses an order coin that is not live or already spent, by this fill
	/// or another.
	#[allow(clippy::too_many_arguments)]
	pub(crate) async fn record_order_fill<F>(&self, transfer_id: &[u8; 32], reassignment: &NewReassignment, admit: F,
		inputs: &[NewTransferInput], outputs: &[NewTransferOutput], messages: &[super::SignerMessage], fill: &NewOrderFill,
		delegations: &[([u8; 32], [u8; 64])], steps: &super::ReclaimStepCheck<'_>) -> Result<(), StoreError>
	where
		F: Fn(&[(Vec<u8>, Vec<u8>)]) -> Result<(), String>,
	{
		for attempt in 0..2 {
			let mut conn = self.conn().await?;
			let t = conn.transaction().await?;
			let res: Result<(), StoreError> = async {
				super::delegations::lock_reclaim_nodes(&t, steps.lock_nodes).await?;
				if let Some((coins, cost)) = steps.check {
					if !coins.is_empty() {
						if let Some(v) = crate::delegations::check_reclaim_steps_on(&t, coins, cost).await? {
							return Err(StoreError::ReclaimSteps { node: v.node, steps: v.steps, limit: v.limit });
						}
					}
				}
				// Lock the order coin and all taker inputs in canonical leaf_id
				// order to reduce lock-order deadlocks across concurrent
				// fills, transfers, and participations, failing fast on any
				// non-live coin before holding further locks.
				let mut all_ids: Vec<[u8; 32]> = Vec::with_capacity(inputs.len() + 1);
				all_ids.push(fill.order_leaf);
				all_ids.extend(inputs.iter().map(|i| i.leaf_id));
				all_ids.sort_unstable();
				all_ids.dedup();
				for leaf_id in &all_ids {
					let r = t.query_opt("SELECT state::text FROM leaf WHERE leaf_id = $1 FOR UPDATE", &[&&leaf_id[..]]).await?;
					match r.as_ref().map(|r| r.get::<_, &str>(0)) {
						Some("live") => {},
						Some("spent") => return Err(StoreError::LeafSpent(super::hex(leaf_id))),
						Some(other) => {
							let s = match other {
								"pending" => "pending",
								"exiting" => "exiting",
								"exited" => "exited",
								"lost" => "lost",
								_ => "not live",
							};
							return Err(StoreError::LeafNotLive(super::hex(leaf_id), s));
						},
						None => return Err(StoreError::LeafUnknown(super::hex(leaf_id))),
					}
				}
				let spent = t.execute("UPDATE leaf SET state = 'spent', spent_by = $2, updated_at = now() WHERE leaf_id = $1 AND state = 'live'",
					&[&&fill.order_leaf[..], &&transfer_id[..]]).await?;
				if spent != 1 {
					return Err(StoreError::LeafSpent(super::hex(&fill.order_leaf)));
				}
				record_transfer_in(&t, transfer_id, reassignment, &admit, inputs, outputs, messages).await?;
				let r = t.execute(
					"INSERT INTO order_fill (transfer_id, order_id, order_leaf, seq, filled, credited, partial, m, request)
					 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
					&[&&transfer_id[..], &&fill.order_id[..], &&fill.order_leaf[..], &(fill.seq as i32), &(fill.filled as i64),
						&(fill.credited as i64), &fill.partial, &(fill.m as i16), &fill.request],
				).await;
				if let Err(e) = r {
					if StoreError::is_unique(&e, "order_fill_order_leaf_key") || StoreError::is_unique(&e, "order_fill_order_id_seq_key") {
						return Err(StoreError::LeafSpent(super::hex(&fill.order_leaf)));
					}
					return Err(e.into());
				}
				super::delegations::insert_delegations_in(&t, transfer_id, delegations).await?;
				t.commit().await?;
				Ok(())
			}.await;
			match res {
				Err(e) if attempt == 0 && e.is_deadlock() => {
					log::warn!("record_order_fill {}: deadlock detected, retrying once", super::hex(transfer_id));
					continue;
				},
				other => return other,
			}
		}
		unreachable!()
	}

	/// The operator's signature over the fill `transfer_id`, once made; the
	/// order now rests at `rests_at` (the fill's remainder) when the fill was
	/// partial.
	pub async fn sign_order_fill(&self, transfer_id: &[u8; 32], signature: &[u8; 64], rests_at: Option<[u8; 32]>) -> Result<(), StoreError> {
		self.sign_order_fill_with_staker_fee(transfer_id, signature, rests_at, None).await
	}

	/// Like [`Self::sign_order_fill`], atomically accruing an opt-in
	/// `(payment_asset, fee_atoms)` staker fee row keyed by `transfer_id` in the
	/// same database transaction when `staker_fee` is `Some`.
	pub async fn sign_order_fill_with_staker_fee(
		&self,
		transfer_id: &[u8; 32],
		signature: &[u8; 64],
		rests_at: Option<[u8; 32]>,
		staker_fee: Option<([u8; 32], u64)>,
	) -> Result<(), StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let r = t.query_one("UPDATE order_fill SET signature = $2 WHERE transfer_id = $1 RETURNING order_id",
			&[&&transfer_id[..], &&signature[..]]).await?;
		let order_id: Vec<u8> = r.get(0);
		if let Some(leaf) = rests_at {
			t.execute("UPDATE resting_order SET current_leaf = $2, updated_at = now() WHERE order_id = $1",
				&[&order_id, &&leaf[..]]).await?;
		}
		if let Some((asset, amount)) = staker_fee {
			super::staker_fees::accrue_staker_fee_in(&t, transfer_id, &asset, amount).await?;
		}
		t.commit().await?;
		Ok(())
	}

	/// Drops a fill recorded and never signed: its transfer (and so its
	/// taker's coins back) as [`Store::drop_transfer`] drops one, the order
	/// coin given back, and its row.
	/// What a maker's delegation of its order coin into fill `transfer_id`
	/// is checked against: the request kept with the fill, when it was kept,
	/// and the outputs its reassignment commits to, as `cosign` encodes them.
	pub async fn order_fill_terms(&self, transfer_id: &[u8; 32]) -> Result<Option<(Option<Vec<u8>>, Vec<u8>)>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			"SELECT f.request, r.outputs FROM order_fill f JOIN reassignment r USING (transfer_id) WHERE f.transfer_id = $1",
			&[&&transfer_id[..]]).await?;
		Ok(r.map(|r| (r.get(0), r.get(1))))
	}

	pub async fn drop_order_fill(&self, transfer_id: &[u8; 32], reason: &str) -> Result<(), StoreError> {
		for attempt in 0..2 {
			let mut conn = self.conn().await?;
			let t = conn.transaction().await?;
			let res: Result<(), StoreError> = async {
				// Lock transfer first (matching `complete_transfer`) so a
				// concurrent replay cannot delete `order_fill` or revive the
				// order coin after `complete_transfer` has already committed
				// `state = 'signed'` before `sign_order_fill` runs.
				let t_state = t.query_opt("SELECT state FROM transfer WHERE transfer_id = $1 FOR UPDATE", &[&&transfer_id[..]]).await?;
				if t_state.as_ref().map(|r| r.get::<_, &str>(0)) != Some("recorded") {
					return Ok(());
				}
				let row = t.query_opt(
					"SELECT order_leaf, signature FROM order_fill WHERE transfer_id = $1 FOR UPDATE",
					&[&&transfer_id[..]],
				).await?;
				let Some(r) = row else { return Ok(()) };
				let sig: Option<Vec<u8>> = r.get(1);
				if sig.is_some() {
					return Ok(());
				}
				let order_leaf: Vec<u8> = r.get(0);
				t.execute("DELETE FROM order_fill WHERE transfer_id = $1 AND signature IS NULL", &[&&transfer_id[..]]).await?;
				t.execute("UPDATE leaf SET state = 'live', spent_by = NULL, updated_at = now() WHERE leaf_id = $1 AND spent_by = $2",
					&[&order_leaf, &&transfer_id[..]]).await?;
				super::transfers::drop_transfer_in(&t, transfer_id, reason).await?;
				t.commit().await?;
				Ok(())
			}.await;
			match res {
				Err(e) if attempt == 0 && e.is_deadlock() => {
					log::warn!("drop_order_fill {}: deadlock detected, retrying once", super::hex(transfer_id));
					continue;
				},
				other => return other,
			}
		}
		unreachable!()
	}
}

/// Binds each resting order the participation `p` refreshes to the exact
/// leaf it wants for it, as the participation is taken in, inside its
/// transaction `t`: the coins it gives up that are order coins (`order-3` or
/// `order-2` leaves, published or not) are paired with the order leaves it
/// wants by position among those of the same landed terms and value, the
/// j-th such coin with the j-th such leaf; each pair whose coin a published
/// order rests at is recorded. A coin with no leaf to pair with, or that no
/// published order rests at, binds nothing. Publication of a leaf then
/// continues the order bound to it, or none: nothing is worked out again
/// later from what is published by then.
pub(super) async fn bind_refreshes(t: &tokio_postgres::Transaction<'_>, p: &super::NewParticipation) -> Result<(), StoreError> {
	use arca_covenant::CoinRecord;
	let outs: Vec<(usize, arca_covenant::order::SeqdexOrder, u64)> = p.outputs.iter().enumerate().filter_map(|(k, o)| match &o.kind {
		super::WantedKind::Leaf { order: Some(terms), .. } => Some((k, terms.landed, o.value)),
		_ => None,
	}).collect();
	if outs.is_empty() {
		return Ok(());
	}
	let mut taken = vec![false; outs.len()];
	for i in &p.inputs {
		let Some(r) = t.query_opt("SELECT record, value FROM leaf WHERE leaf_id = $1", &[&&i.leaf_id[..]]).await? else { continue };
		let record: Vec<u8> = r.get(0);
		let value = r.get::<_, i64>(1) as u64;
		let Some(policy) = CoinRecord::from_bytes(&record).ok().and_then(|c| c.order_policy()) else { continue };
		let Some(j) = outs.iter().enumerate().position(|(j, (_, landed, v))| !taken[j] && *landed == policy.landed && *v == value) else {
			continue;
		};
		taken[j] = true;
		let Some(o) = t.query_opt("SELECT order_id FROM resting_order WHERE current_leaf = $1", &[&&i.leaf_id[..]]).await? else { continue };
		let order_id: Vec<u8> = o.get(0);
		t.execute("INSERT INTO resting_order_refresh (participation_id, output_idx, order_id, from_leaf) VALUES ($1, $2, $3, $4)",
			&[&&p.id[..], &(outs[j].0 as i16), &order_id, &&i.leaf_id[..]]).await?;
	}
	Ok(())
}
