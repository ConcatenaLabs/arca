//! PostgreSQL persistence for opt-in `StakerFeeDrip` accruals
//! (`schema/V64__staker_fee_accrual.sql`).

use super::{array32, Store, StoreError};

/// Lifecycle state of an accrued staker fee row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StakerFeeAccrualState {
	Pending,
	Claimed,
	Flushed,
}

impl StakerFeeAccrualState {
	pub fn as_str(self) -> &'static str {
		match self {
			StakerFeeAccrualState::Pending => "pending",
			StakerFeeAccrualState::Claimed => "claimed",
			StakerFeeAccrualState::Flushed => "flushed",
		}
	}

	pub(super) fn parse(s: &str) -> Result<StakerFeeAccrualState, StoreError> {
		match s {
			"pending" => Ok(StakerFeeAccrualState::Pending),
			"claimed" => Ok(StakerFeeAccrualState::Claimed),
			"flushed" => Ok(StakerFeeAccrualState::Flushed),
			other => Err(StoreError::Corrupt(format!("staker_fee_accrual state {}", other))),
		}
	}
}

/// A row in `staker_fee_accrual`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StakerFeeAccrualRow {
	pub transfer_id: [u8; 32],
	pub asset: [u8; 32],
	pub amount: u64,
	pub state: StakerFeeAccrualState,
	pub claim_id: Option<[u8; 32]>,
	pub round_txid: Option<[u8; 32]>,
}

const ACCRUAL_COLUMNS: &str = "transfer_id, asset, amount, state, claim_id, round_txid";

fn accrual_row(r: &tokio_postgres::Row) -> Result<StakerFeeAccrualRow, StoreError> {
	let amount_raw: i64 = r.get(2);
	let amount = u64::try_from(amount_raw)
		.map_err(|_| StoreError::Corrupt(format!("staker_fee_accrual amount {}", amount_raw)))?;
	let claim: Option<Vec<u8>> = r.get(4);
	let round: Option<Vec<u8>> = r.get(5);
	Ok(StakerFeeAccrualRow {
		transfer_id: array32(r.get(0), "staker_fee_accrual.transfer_id")?,
		asset: array32(r.get(1), "staker_fee_accrual.asset")?,
		amount,
		state: StakerFeeAccrualState::parse(r.get(3))?,
		claim_id: claim.map(|b| array32(b, "staker_fee_accrual.claim_id")).transpose()?,
		round_txid: round.map(|b| array32(b, "staker_fee_accrual.round_txid")).transpose()?,
	})
}

/// Idempotently records a pending staker fee accrual inside transaction `t` for
/// completed resting-order fill `transfer_id`. Zero-atom accruals write no row.
pub(super) async fn accrue_staker_fee_in(
	t: &tokio_postgres::Transaction<'_>,
	transfer_id: &[u8; 32],
	asset: &[u8; 32],
	amount: u64,
) -> Result<bool, StoreError> {
	if amount == 0 {
		return Ok(false);
	}
	let bounded = i64::try_from(amount).unwrap_or(i64::MAX);
	let n = t
		.execute(
			"INSERT INTO staker_fee_accrual (transfer_id, asset, amount, state)
			 VALUES ($1, $2, $3, 'pending')
			 ON CONFLICT (transfer_id) DO NOTHING",
			&[&&transfer_id[..], &&asset[..], &bounded],
		)
		.await?;
	Ok(n == 1)
}

/// Binds every row claimed under `claim_id` to `round_txid` inside `insert_round`.
pub(super) async fn bind_staker_fees_to_round_in(
	t: &tokio_postgres::Transaction<'_>,
	claim_id: &[u8; 32],
	round_txid: &[u8; 32],
) -> Result<Vec<([u8; 32], u64)>, StoreError> {
	let rows = t.query(
		"WITH bound AS (
			UPDATE staker_fee_accrual SET round_txid = $2, updated_at = now()
			WHERE claim_id = $1 AND state = 'claimed' AND round_txid IS NULL
			RETURNING asset, amount
		 )
		 SELECT asset, SUM(amount)::bigint FROM bound GROUP BY asset ORDER BY asset",
		&[&&claim_id[..], &&round_txid[..]],
	).await?;
	rows.iter().map(|r| {
		let asset = array32(r.get(0), "staker_fee_accrual.asset")?;
		// Each amount is positive and the sum fits BIGINT or the query fails.
		Ok((asset, r.get::<_, i64>(1) as u64))
	}).collect()
}

/// Marks claimed accruals for `round_ids` as `flushed` when their rounds finalize.
pub(super) async fn flush_staker_fees_for_rounds_in(
	t: &tokio_postgres::Transaction<'_>,
	round_ids: &[i64],
) -> Result<u64, StoreError> {
	if round_ids.is_empty() {
		return Ok(0);
	}
	let n = t
		.execute(
			"UPDATE staker_fee_accrual SET state = 'flushed', updated_at = now()
			 WHERE state = 'claimed'
			   AND round_txid IN (SELECT txid FROM round WHERE round_id = ANY($1::bigint[]))",
			&[&round_ids],
		)
		.await?;
	Ok(n)
}

/// Moves `flushed` accruals back to `claimed` when a round leaves finality back
/// to `broadcast` on an anchor disconnection.
pub(super) async fn unflush_staker_fees_for_rounds_in(
	t: &tokio_postgres::Transaction<'_>,
	round_ids: &[i64],
) -> Result<u64, StoreError> {
	if round_ids.is_empty() {
		return Ok(0);
	}
	let n = t
		.execute(
			"UPDATE staker_fee_accrual SET state = 'claimed', updated_at = now()
			 WHERE state = 'flushed'
			   AND round_txid IN (SELECT txid FROM round WHERE round_id = ANY($1::bigint[]))",
			&[&round_ids],
		)
		.await?;
	Ok(n)
}

/// Releases accruals bound to `round_id` back to `pending` when `round_id` is
/// dropped unbroadcast or retired as lost.
pub(super) async fn release_staker_fees_for_round_in(
	t: &tokio_postgres::Transaction<'_>,
	round_id: i64,
) -> Result<u64, StoreError> {
	let n = t
		.execute(
			"UPDATE staker_fee_accrual
			 SET state = 'pending', claim_id = NULL, round_txid = NULL, updated_at = now()
			 WHERE state IN ('claimed', 'flushed')
			   AND round_txid = (SELECT txid FROM round WHERE round_id = $1)",
			&[&round_id],
		)
		.await?;
	Ok(n)
}

impl Store {
	/// Idempotently accrues `amount` atoms of `asset` for completed fill
	/// `transfer_id` (`false` if `amount == 0` or already accrued).
	pub async fn accrue_staker_fee(
		&self,
		transfer_id: &[u8; 32],
		asset: &[u8; 32],
		amount: u64,
	) -> Result<bool, StoreError> {
		if amount == 0 {
			return Ok(false);
		}
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let inserted = accrue_staker_fee_in(&t, transfer_id, asset, amount).await?;
		t.commit().await?;
		Ok(inserted)
	}

	/// Reads the staker fee accrual recorded for `transfer_id`, if any.
	pub async fn staker_fee_accrual(
		&self,
		transfer_id: &[u8; 32],
	) -> Result<Option<StakerFeeAccrualRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn
			.query_opt(
				&format!(
					"SELECT {} FROM staker_fee_accrual WHERE transfer_id = $1",
					ACCRUAL_COLUMNS
				),
				&[&&transfer_id[..]],
			)
			.await?;
		r.as_ref().map(accrual_row).transpose()
	}

	/// Reads all staker fee accrual rows in `state`, oldest first.
	pub async fn staker_fee_accruals_in(
		&self,
		state: StakerFeeAccrualState,
	) -> Result<Vec<StakerFeeAccrualRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn
			.query(
				&format!(
					"SELECT {} FROM staker_fee_accrual WHERE state = $1 ORDER BY created_at, transfer_id",
					ACCRUAL_COLUMNS
				),
				&[&state.as_str()],
			)
			.await?;
		rows.iter().map(accrual_row).collect()
	}

	/// Up to `max_assets` distinct assets (excluding `exclude`) that currently
	/// have `pending` staker fee accruals, with the smallest pending amount for each.
	/// Pass previous pages in `exclude` to continue in oldest-first order.
	pub async fn pending_staker_fee_assets(
		&self,
		exclude: &[[u8; 32]],
		max_assets: usize,
	) -> Result<Vec<([u8; 32], u64)>, StoreError> {
		if max_assets == 0 {
			return Ok(vec![]);
		}
		let conn = self.conn().await?;
		let excluded: Vec<&[u8]> = exclude.iter().map(|a| &a[..]).collect();
		let limit = i64::try_from(max_assets).unwrap_or(i64::MAX);
		let rows = conn
			.query(
				"SELECT asset, MIN(amount)
				 FROM staker_fee_accrual
				 WHERE state = 'pending' AND NOT (asset = ANY($1::bytea[]))
				 GROUP BY asset
				 ORDER BY MIN(created_at), asset
				 LIMIT $2",
				&[&excluded, &limit],
			)
			.await?;
		rows.iter().map(|r| {
			Ok((array32(r.get(0), "staker_fee_accrual.asset")?, r.get::<_, i64>(1) as u64))
		}).collect()
	}

	/// Atomically claims pending staker fee accruals per `(asset, budget)` under
	/// `claim_id`, locking rows in ascending `asset` order with `SKIP LOCKED`
	/// and capping each asset's claimed total at `budget` (and consensus
	/// `MAX_VALUE` / `i64::MAX`). Returns `(asset, total_claimed_atoms)` sorted
	/// by `asset`.
	pub async fn claim_staker_fees(
		&self,
		claim_id: &[u8; 32],
		budgets: &[([u8; 32], u64)],
		max_rows_per_asset: usize,
	) -> Result<Vec<([u8; 32], u64)>, StoreError> {
		if budgets.is_empty() || max_rows_per_asset == 0 {
			return Ok(vec![]);
		}
		let mut sorted: Vec<([u8; 32], u64)> = budgets
			.iter()
			.copied()
			.filter(|(_, b)| *b > 0)
			.collect();
		if sorted.is_empty() {
			return Ok(vec![]);
		}
		sorted.sort_by_key(|(a, _)| *a);
		sorted.dedup_by_key(|(a, _)| *a);

		let row_limit = i64::try_from(max_rows_per_asset).unwrap_or(i64::MAX);
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let mut claimed = Vec::new();
		for (asset, budget) in sorted {
			let cap = budget
				.min(arca_covenant::record::MAX_VALUE)
				.min(i64::MAX as u64);
			if cap == 0 {
				continue;
			}
			let rows = t
				.query(
					"SELECT transfer_id, amount
					 FROM staker_fee_accrual
					 WHERE state = 'pending' AND asset = $1 AND amount <= $3
					 ORDER BY created_at, transfer_id
					 LIMIT $2
					 FOR UPDATE SKIP LOCKED",
					&[&&asset[..], &row_limit, &(cap as i64)],
				)
				.await?;
			let mut sum = 0u64;
			let mut picked: Vec<[u8; 32]> = Vec::new();
			for r in &rows {
				let tid = array32(r.get(0), "staker_fee_accrual.transfer_id")?;
				let raw_amt: i64 = r.get(1);
				let amt = u64::try_from(raw_amt)
					.map_err(|_| StoreError::Corrupt(format!("staker_fee_accrual amount {}", raw_amt)))?;
				if amt == 0 {
					continue;
				}
				if let Some(next) = sum.checked_add(amt) {
					if next <= cap {
						sum = next;
						picked.push(tid);
					}
				}
			}
			if !picked.is_empty() && sum > 0 {
				let ids: Vec<&[u8]> = picked.iter().map(|id| &id[..]).collect();
				t.execute(
					"UPDATE staker_fee_accrual
					 SET state = 'claimed', claim_id = $1, round_txid = NULL, updated_at = now()
					 WHERE transfer_id = ANY($2::bytea[]) AND state = 'pending'",
					&[&&claim_id[..], &ids],
				)
				.await?;
				claimed.push((asset, sum));
			}
		}
		t.commit().await?;
		Ok(claimed)
	}

	/// Releases every row claimed under `claim_id` back to `pending` (called
	/// when round building fails before `insert_round`).
	pub async fn release_staker_fees_claim(&self, claim_id: &[u8; 32]) -> Result<u64, StoreError> {
		let conn = self.conn().await?;
		let n = conn
			.execute(
				"UPDATE staker_fee_accrual
				 SET state = 'pending', claim_id = NULL, round_txid = NULL, updated_at = now()
				 WHERE claim_id = $1 AND state = 'claimed' AND round_txid IS NULL",
				&[&&claim_id[..]],
			)
			.await?;
		Ok(n)
	}

	/// Releases only `asset`'s rows claimed under `claim_id` back to `pending`
	/// when wallet coin selection reports insufficient spendable liquidity for
	/// `asset` during round construction.
	pub async fn release_staker_fees_claim_asset(
		&self,
		claim_id: &[u8; 32],
		asset: &[u8; 32],
	) -> Result<u64, StoreError> {
		let conn = self.conn().await?;
		let n = conn
			.execute(
				"UPDATE staker_fee_accrual
				 SET state = 'pending', claim_id = NULL, round_txid = NULL, updated_at = now()
				 WHERE claim_id = $1 AND asset = $2 AND state = 'claimed' AND round_txid IS NULL",
				&[&&claim_id[..], &&asset[..]],
			)
			.await?;
		Ok(n)
	}

	/// A build may omit an asset only after releasing its rows. On failure
	/// abandon the entire claim, even if cleanup itself has to wait for startup.
	pub async fn defer_staker_fee_asset(
		&self,
		claim_id: &[u8; 32],
		asset: &[u8; 32],
	) -> Result<(), StoreError> {
		let error = match self.release_staker_fees_claim_asset(claim_id, asset).await {
			Ok(0) => StoreError::Corrupt("missing unbound staker fee asset claim".into()),
			Ok(_) => return Ok(()),
			Err(e) => e,
		};
		if let Err(e) = self.release_staker_fees_claim(claim_id).await {
			log::error!("releasing remaining staker fee claim after {}: {}", error, e);
		}
		Err(error)
	}

	/// Recover interrupted builds at startup. Only round transitions may
	/// release rows that have already been bound.
	pub async fn release_unrecorded_staker_fee_claims(&self) -> Result<u64, StoreError> {
		let conn = self.conn().await?;
		let n = conn
			.execute(
				"UPDATE staker_fee_accrual
				 SET state = 'pending', claim_id = NULL, round_txid = NULL, updated_at = now()
				 WHERE state = 'claimed' AND round_txid IS NULL",
				&[],
			)
			.await?;
		Ok(n)
	}
}
