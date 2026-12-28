//! The nursery's transactions, and the outpoints watched for spends.

use std::collections::{HashMap, HashSet};
use super::{array32, Store, StoreError};

/// Where a transaction in the nursery stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NurseryState {
	/// Kept broadcast until final.
	Pending,
	/// Certified and its anchor buried; watched still, since a rollback can
	/// take it out again.
	Final,
	/// An input is spent by another transaction that is final: it can no
	/// longer confirm.
	Lost,
}

impl NurseryState {
	pub(crate) fn as_str(self) -> &'static str {
		match self {
			NurseryState::Pending => "pending",
			NurseryState::Final => "final",
			NurseryState::Lost => "lost",
		}
	}

	/// Static SQL literal so PostgreSQL proves partial-index predicates
	/// (`nursery_tx_not_final`, `nursery_tx_final`), which a STABLE
	/// `$1::text::nursery_state` cast prevents.
	fn sql_literal(self) -> &'static str {
		match self {
			NurseryState::Pending => "'pending'::nursery_state",
			NurseryState::Final => "'final'::nursery_state",
			NurseryState::Lost => "'lost'::nursery_state",
		}
	}

	pub(crate) fn parse(s: &str) -> Result<NurseryState, StoreError> {
		Ok(match s {
			"pending" => NurseryState::Pending,
			"final" => NurseryState::Final,
			"lost" => NurseryState::Lost,
			other => return Err(StoreError::Corrupt(format!("nursery state {}", other))),
		})
	}
}

/// A transaction in the nursery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NurseryRow {
	pub txid: [u8; 32],
	/// The transaction, byte for byte as it was taken in.
	pub tx: Vec<u8>,
	pub kind: String,
	/// The fee asset and amount a transaction the server built names.
	pub fee: Option<([u8; 32], u64)>,
	pub state: NurseryState,
	pub broadcasts: i32,
	pub last_result: Option<String>,
}

const NURSERY_COLUMNS: &str = "txid, tx, kind, fee_asset, fee, state::text, broadcasts, last_result";

fn nursery_row(r: &tokio_postgres::Row) -> Result<NurseryRow, StoreError> {
	let fee_asset: Option<Vec<u8>> = r.get(3);
	let fee: Option<i64> = r.get(4);
	Ok(NurseryRow {
		txid: array32(r.get(0), "txid")?,
		tx: r.get(1),
		kind: r.get(2),
		fee: match (fee_asset, fee) {
			(Some(a), Some(f)) => Some((array32(a, "fee asset")?, f as u64)),
			_ => None,
		},
		state: NurseryState::parse(r.get(5))?,
		broadcasts: r.get(6),
		last_result: r.get(7),
	})
}

impl Store {
	/// Takes a transaction into the nursery, with the outpoints it spends
	/// watched for spends. A transaction already there keeps the bytes it was
	/// first taken in with; returns whether it was new.
	pub async fn nursery_insert(&self, txid: &[u8; 32], tx: &[u8], kind: &str, fee: Option<([u8; 32], u64)>,
		inputs: &[([u8; 32], u32)]) -> Result<bool, StoreError>
	{
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let (fee_asset, fee) = match fee {
			Some((a, f)) => (Some(a.to_vec()), Some(i64::try_from(f).map_err(|_| StoreError::Corrupt(format!("fee {}", f)))?)),
			None => (None, None),
		};
		let n = t.execute(
			"INSERT INTO nursery_tx (txid, tx, kind, fee_asset, fee) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
			&[&&txid[..], &tx, &kind, &fee_asset, &fee],
		).await?;
		for (pt, pv) in inputs {
			t.execute(
				"INSERT INTO watched_outpoint (txid, vout, kind, watched_for) VALUES ($1, $2, 'nursery', $3)
				 ON CONFLICT DO NOTHING",
				&[&&pt[..], &(*pv as i32), &&txid[..]],
			).await?;
		}
		t.commit().await?;
		Ok(n == 1)
	}

	pub async fn nursery_get(&self, txid: &[u8; 32]) -> Result<Option<NurseryRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(&format!("SELECT {} FROM nursery_tx WHERE txid = $1", NURSERY_COLUMNS), &[&&txid[..]]).await?;
		r.as_ref().map(nursery_row).transpose()
	}

	/// The subset of `txids` present in the nursery with state `state`.
	pub async fn nursery_txids_in_state(&self, txids: &[[u8; 32]], state: NurseryState) -> Result<HashSet<[u8; 32]>, StoreError> {
		if txids.is_empty() {
			return Ok(HashSet::new());
		}
		let conn = self.conn().await?;
		let ids: Vec<&[u8]> = txids.iter().map(|t| t.as_slice()).collect();
		let rows = conn.query(
			&format!("SELECT txid FROM nursery_tx WHERE txid = ANY($1) AND state = {}", state.sql_literal()),
			&[&ids],
		).await?;
		let mut out = HashSet::with_capacity(rows.len());
		for r in rows {
			out.insert(array32(r.get(0), "nursery_tx.txid")?);
		}
		Ok(out)
	}

	/// The subset of `txids` present in the nursery in any state.
	pub async fn nursery_present(&self, txids: &[[u8; 32]]) -> Result<HashSet<[u8; 32]>, StoreError> {
		if txids.is_empty() {
			return Ok(HashSet::new());
		}
		let conn = self.conn().await?;
		let ids: Vec<&[u8]> = txids.iter().map(|t| t.as_slice()).collect();
		let rows = conn.query(
			"SELECT txid FROM nursery_tx WHERE txid = ANY($1)",
			&[&ids],
		).await?;
		let mut out = HashSet::with_capacity(rows.len());
		for r in rows {
			out.insert(array32(r.get(0), "nursery_tx.txid")?);
		}
		Ok(out)
	}

	/// The transactions in `state`, oldest first, so a parent goes out
	/// before its child.
	pub async fn nursery_in(&self, state: NurseryState) -> Result<Vec<NurseryRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!(
				"SELECT {} FROM nursery_tx WHERE state = {} ORDER BY created_at, txid",
				NURSERY_COLUMNS, state.sql_literal(),
			),
			&[],
		).await?;
		rows.iter().map(nursery_row).collect()
	}

	/// The transactions held as final that are not final as the store
	/// follows the chain: in no block, in one no certified block is at or
	/// above (when `certification` is required), or with the anchor of their
	/// block buried fewer than `anchor_depth` Bitcoin blocks under the tip's
	/// ([`crate::chain::FinalityService::status`] while the tip's anchor is
	/// ok). One statement, which reads the recent blocks and indexes only
	/// (`chain::unfinal_with`).
	pub async fn nursery_final_not_final(&self, certification: bool, anchor_depth: u64) -> Result<Vec<NurseryRow>, StoreError> {
		self.nursery_final_not_final_above(certification, anchor_depth, None).await
	}

	/// Like [`Self::nursery_final_not_final`], treating blocks at or below
	/// `steady_floor` as covered when a steady explicit-finality floor has been
	/// verified by [`crate::chain::FinalityService::steady_explicit_floor`].
	pub async fn nursery_final_not_final_above(&self, certification: bool, anchor_depth: u64, steady_floor: Option<u64>)
		-> Result<Vec<NurseryRow>, StoreError>
	{
		let conn = self.conn().await?;
		let floor = steady_floor.map(|h| i64::try_from(h).unwrap_or(i64::MAX));
		let rows = conn.query(
			&format!("WITH {} SELECT {} FROM nursery_tx WHERE state = 'final' AND txid IN (SELECT txid FROM unfinal)
				ORDER BY created_at, txid",
				super::chain::unfinal_with("SELECT txid FROM nursery_tx WHERE state = 'final'"), NURSERY_COLUMNS),
			&[&certification, &i64::try_from(anchor_depth).unwrap_or(i64::MAX), &floor],
		).await?;
		rows.iter().map(nursery_row).collect()
	}

	pub async fn nursery_set_state(&self, txid: &[u8; 32], state: NurseryState) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		conn.execute("UPDATE nursery_tx SET state = $2::text::nursery_state WHERE txid = $1", &[&&txid[..], &state.as_str()]).await?;
		Ok(())
	}

	/// Batched guarded state transition for many nursery transactions at once:
	/// locks and moves every transaction in `txids` currently in state `from`
	/// to `to` in ascending `txid` order, returning the set of txids that
	/// actually transitioned.
	pub async fn nursery_set_states_batch(&self, txids: &[[u8; 32]], from: NurseryState, to: NurseryState)
		-> Result<HashSet<[u8; 32]>, StoreError>
	{
		if txids.is_empty() || from == to {
			return Ok(HashSet::new());
		}
		let mut unique: Vec<[u8; 32]> = txids.to_vec();
		unique.sort_unstable();
		unique.dedup();
		let slices: Vec<&[u8]> = unique.iter().map(|t| &t[..]).collect();
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let locked = t.query(
			&format!(
				"SELECT txid FROM nursery_tx WHERE txid = ANY($1::bytea[]) AND state = {} ORDER BY txid FOR NO KEY UPDATE",
				from.sql_literal(),
			),
			&[&slices],
		).await?;
		if locked.is_empty() {
			t.commit().await?;
			return Ok(HashSet::new());
		}
		let mut locked_ids = Vec::with_capacity(locked.len());
		for r in locked {
			locked_ids.push(array32(r.get(0), "nursery_tx.txid")?);
		}
		let locked_slices: Vec<&[u8]> = locked_ids.iter().map(|id| &id[..]).collect();
		let rows = t.query(
			&format!(
				"UPDATE nursery_tx SET state = {} WHERE txid = ANY($1::bytea[]) AND state = {} RETURNING txid",
				to.sql_literal(), from.sql_literal(),
			),
			&[&locked_slices],
		).await?;
		let mut updated = HashSet::with_capacity(rows.len());
		for r in rows {
			updated.insert(array32(r.get(0), "nursery_tx.txid")?);
		}
		t.commit().await?;
		Ok(updated)
	}

	/// Records a broadcast of `txid` and what the node said.
	pub async fn nursery_broadcast(&self, txid: &[u8; 32], result: &str) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		conn.execute(
			"UPDATE nursery_tx SET broadcasts = broadcasts + 1, last_broadcast_at = now(), last_result = $2 WHERE txid = $1",
			&[&&txid[..], &result],
		).await?;
		Ok(())
	}

	/// The transactions seen spending `txid`'s inputs that are not `txid`.
	pub async fn conflicting_spends(&self, txid: &[u8; 32]) -> Result<Vec<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT DISTINCT spent_by FROM watched_outpoint WHERE kind = 'nursery' AND watched_for = $1
			 AND spent_by IS NOT NULL AND spent_by <> $1",
			&[&&txid[..]],
		).await?;
		rows.iter().map(|r| array32(r.get(0), "spending txid")).collect()
	}

	/// Watches the outpoint `txid:vout` for a spend, on behalf of `watched_for`.
	pub async fn watch_outpoint(&self, txid: &[u8; 32], vout: u32, kind: &str, watched_for: &[u8; 32]) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		conn.execute(
			"INSERT INTO watched_outpoint (txid, vout, kind, watched_for) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
			&[&&txid[..], &(vout as i32), &kind, &&watched_for[..]],
		).await?;
		Ok(())
	}

	/// Records `by` as the transaction spending the watched outpoint
	/// `txid:vout`, found on the chain after the spend was scanned.
	pub async fn set_outpoint_spender(&self, txid: &[u8; 32], vout: u32, by: &[u8; 32]) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		conn.execute("UPDATE watched_outpoint SET spent_by = $3, spent_at = now() WHERE txid = $1 AND vout = $2 AND spent_by IS NULL",
			&[&&txid[..], &(vout as i32), &&by[..]]).await?;
		Ok(())
	}

	/// The transaction seen spending `txid:vout`, if any.
	pub async fn outpoint_spender(&self, txid: &[u8; 32], vout: u32) -> Result<Option<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt("SELECT spent_by FROM watched_outpoint WHERE txid = $1 AND vout = $2", &[&&txid[..], &(vout as i32)]).await?;
		match r {
			Some(r) => r.get::<_, Option<Vec<u8>>>(0).map(|v| array32(v, "spending txid")).transpose(),
			None => Ok(None),
		}
	}

	/// Batched [`Self::outpoint_spender`]: returns `(txid, vout) -> spent_by`
	/// for every queried outpoint with a recorded non-NULL `spent_by`.
	pub async fn outpoint_spenders_batch(
		&self,
		outpoints: &[([u8; 32], u32)],
	) -> Result<HashMap<([u8; 32], u32), [u8; 32]>, StoreError> {
		if outpoints.is_empty() {
			return Ok(HashMap::new());
		}
		let mut txids: Vec<&[u8]> = Vec::with_capacity(outpoints.len());
		let mut vouts: Vec<i32> = Vec::with_capacity(outpoints.len());
		for (t, v) in outpoints {
			if let Ok(vi) = i32::try_from(*v) {
				txids.push(&t[..]);
				vouts.push(vi);
			}
		}
		if txids.is_empty() {
			return Ok(HashMap::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT DISTINCT w.txid, w.vout, w.spent_by
			 FROM unnest($1::bytea[], $2::int4[]) AS q(txid, vout)
			 JOIN watched_outpoint w ON w.txid = q.txid AND w.vout = q.vout
			 WHERE w.spent_by IS NOT NULL",
			&[&txids, &vouts],
		).await?;
		let mut out = HashMap::with_capacity(rows.len());
		for r in rows {
			let txid = array32(r.get(0), "watched_outpoint txid")?;
			let vout = u32::try_from(r.get::<_, i32>(1))
				.map_err(|_| StoreError::Corrupt("negative watched_outpoint vout".into()))?;
			let spent_by = array32(r.get(2), "spending txid")?;
			out.insert((txid, vout), spent_by);
		}
		Ok(out)
	}
}
