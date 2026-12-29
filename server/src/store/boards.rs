//! Boards: registered, credited when final, uncredited when a rollback takes
//! them out.

use super::coins::insert_coin;
use super::{array32, NewCoin, Store, StoreError};

/// Where a board stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardState {
	/// Registered; its transaction is not final.
	Pending,
	/// Final: its leaf is live.
	Credited,
	/// Its transaction can no longer confirm.
	Lost,
}

impl BoardState {
	/// Static SQL literal so PostgreSQL proves partial-index predicates
	/// (`board_not_credited`, `board_credited`), which a STABLE
	/// `$1::text::board_state` cast prevents.
	fn sql_literal(self) -> &'static str {
		match self {
			BoardState::Pending => "'pending'::board_state",
			BoardState::Credited => "'credited'::board_state",
			BoardState::Lost => "'lost'::board_state",
		}
	}

	fn parse(s: &str) -> Result<BoardState, StoreError> {
		Ok(match s {
			"pending" => BoardState::Pending,
			"credited" => BoardState::Credited,
			"lost" => BoardState::Lost,
			other => return Err(StoreError::Corrupt(format!("board state {}", other))),
		})
	}
}

/// A board as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardRow {
	pub leaf_id: [u8; 32],
	/// The board record, binary form.
	pub record: Vec<u8>,
	pub txid: [u8; 32],
	pub vout: u32,
	/// The board transaction.
	pub tx: Vec<u8>,
	pub state: BoardState,
	pub credits: i32,
	pub uncredits: i32,
}

const BOARD_COLUMNS: &str = "leaf_id, record, txid, vout, tx, state::text, credits, uncredits";

fn board_row(r: &tokio_postgres::Row) -> Result<BoardRow, StoreError> {
	Ok(BoardRow {
		leaf_id: array32(r.get(0), "leaf id")?,
		record: r.get(1),
		txid: array32(r.get(2), "txid")?,
		vout: r.get::<_, i32>(3) as u32,
		tx: r.get(4),
		state: BoardState::parse(r.get(5))?,
		credits: r.get(6),
		uncredits: r.get(7),
	})
}

impl Store {
	/// The coins the retired `enclave-1` left in the database, each as its
	/// leaf id and what it is: every board of record version 4 (whatever its
	/// state, since the watcher defends a board paid away as long as its
	/// holder can convert it), and every coin not spent or expired whose
	/// record is the retired transfer output (coin record tag 7) or such a
	/// board (tag 2, its board record version 4). This build reads none of
	/// them, so its watcher could not defend them and its holder's own
	/// conversion would stop a later start ([`crate::server`]).
	pub async fn retired_enclave_coins(&self) -> Result<Vec<([u8; 32], String)>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT b.leaf_id, 'an enclave-1 board, ' || b.state::text || ', its coin ' || l.state::text
			 FROM board b JOIN leaf l ON l.leaf_id = b.leaf_id
			 WHERE length(b.record) >= 1 AND get_byte(b.record, 0) = 4
			 UNION ALL
			 SELECT l.leaf_id, 'an enclave-1 coin, ' || l.state::text
			 FROM leaf l
			 WHERE l.state NOT IN ('spent', 'expired') AND length(l.record) >= 2
			   AND (get_byte(l.record, 1) = 7 OR (get_byte(l.record, 1) = 2 AND length(l.record) >= 5 AND get_byte(l.record, 4) = 4))
			   AND NOT EXISTS (SELECT 1 FROM board b WHERE b.leaf_id = l.leaf_id AND length(b.record) >= 1 AND get_byte(b.record, 0) = 4)
			 ORDER BY 1",
			&[],
		).await?;
		rows.iter().map(|r| Ok((array32(r.get(0), "leaf id")?, r.get(1)))).collect()
	}

	/// Registers a board: its coin (taking its operator nonce and recording
	/// its scripts), the board with its transaction, and its output watched
	/// for a spend. All or nothing.
	pub async fn insert_board(&self, coin: &NewCoin, record: &[u8], txid: &[u8; 32], vout: u32, tx: &[u8])
		-> Result<(), StoreError>
	{
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		insert_coin(&t, coin).await?;
		t.execute(
			"INSERT INTO board (leaf_id, record, txid, vout, tx, state) VALUES ($1, $2, $3, $4, $5, 'pending')",
			&[&&coin.leaf_id[..], &record, &&txid[..], &(vout as i32), &tx],
		).await?;
		t.execute(
			"INSERT INTO watched_outpoint (txid, vout, kind, watched_for) VALUES ($1, $2, 'board', $3) ON CONFLICT DO NOTHING",
			&[&&txid[..], &(vout as i32), &&coin.leaf_id[..]],
		).await?;
		t.commit().await?;
		Ok(())
	}

	pub async fn board(&self, leaf_id: &[u8; 32]) -> Result<Option<BoardRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(&format!("SELECT {} FROM board WHERE leaf_id = $1", BOARD_COLUMNS), &[&&leaf_id[..]]).await?;
		r.as_ref().map(board_row).transpose()
	}

	/// Batched equivalent of [`Store::board`]: returns every board whose
	/// `leaf_id` appears in `leaf_ids`.
	pub async fn boards_by_ids(&self, leaf_ids: &[[u8; 32]]) -> Result<std::collections::HashMap<[u8; 32], BoardRow>, StoreError> {
		if leaf_ids.is_empty() {
			return Ok(std::collections::HashMap::new());
		}
		let mut unique: Vec<&[u8]> = Vec::with_capacity(leaf_ids.len());
		let mut seen: std::collections::HashSet<&[u8; 32]> = std::collections::HashSet::with_capacity(leaf_ids.len());
		for id in leaf_ids {
			if seen.insert(id) {
				unique.push(&id[..]);
			}
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!("SELECT {} FROM board WHERE leaf_id = ANY($1::bytea[])", BOARD_COLUMNS),
			&[&unique],
		).await?;
		let mut out = std::collections::HashMap::with_capacity(rows.len());
		for r in &rows {
			let b = board_row(r)?;
			out.insert(b.leaf_id, b);
		}
		Ok(out)
	}

	pub async fn boards_by_txid(&self, txid: &[u8; 32]) -> Result<Vec<BoardRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(&format!("SELECT {} FROM board WHERE txid = $1", BOARD_COLUMNS), &[&&txid[..]]).await?;
		rows.iter().map(board_row).collect()
	}

	pub async fn boards_in(&self, state: BoardState) -> Result<Vec<BoardRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!("SELECT {} FROM board WHERE state = {} ORDER BY created_at", BOARD_COLUMNS, state.sql_literal()),
			&[],
		).await?;
		rows.iter().map(board_row).collect()
	}

	/// The boards credited whose transaction is not final as the store
	/// follows the chain: in no block, in one no certified block is at or
	/// above (when `certification` is required), or with the anchor of its
	/// block buried fewer than `anchor_depth` Bitcoin blocks under the tip's
	/// ([`crate::chain::FinalityService::status`] while the tip's anchor is
	/// ok), oldest first. One statement, which reads the recent blocks and
	/// indexes only (`chain::unfinal_with`).
	pub async fn boards_credited_not_final(&self, certification: bool, anchor_depth: u64) -> Result<Vec<BoardRow>, StoreError> {
		let conn = self.conn().await?;
		let floor: Option<i64> = None;
		let rows = conn.query(
			&format!("WITH {} SELECT {} FROM board WHERE state = 'credited' AND txid IN (SELECT txid FROM unfinal)
				ORDER BY created_at",
				super::chain::unfinal_with("SELECT txid FROM board WHERE state = 'credited'"), BOARD_COLUMNS),
			&[&certification, &i64::try_from(anchor_depth).unwrap_or(i64::MAX), &floor],
		).await?;
		rows.iter().map(board_row).collect()
	}

	/// Like [`Self::boards_credited_not_final`], treating blocks at or below
	/// `steady_floor` as covered when a steady explicit-finality floor has been
	/// verified, and always surfacing credited boards whose nursery transaction
	/// is marked `lost` regardless of `steady_floor`.
	pub async fn boards_credited_not_final_above(&self, certification: bool, anchor_depth: u64, steady_floor: Option<u64>)
		-> Result<Vec<BoardRow>, StoreError>
	{
		let conn = self.conn().await?;
		let floor = steady_floor.map(|h| i64::try_from(h).unwrap_or(i64::MAX));
		let rows = conn.query(
			&format!("WITH {} SELECT {} FROM board WHERE state = 'credited'
				AND txid IN (
				  SELECT txid FROM unfinal
				  UNION
				  SELECT txid FROM nursery_tx WHERE state = 'lost'
				)
				ORDER BY created_at",
				super::chain::unfinal_with("SELECT txid FROM board WHERE state = 'credited'"), BOARD_COLUMNS),
			&[&certification, &i64::try_from(anchor_depth).unwrap_or(i64::MAX), &floor],
		).await?;
		rows.iter().map(board_row).collect()
	}

	/// Credits a pending board: its leaf becomes live, unless spent already.
	/// Returns whether it was pending.
	pub async fn credit_board(&self, leaf_id: &[u8; 32]) -> Result<bool, StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let n = t.execute(
			"UPDATE board SET state = 'credited', credits = credits + 1, credited_at = now()
			 WHERE leaf_id = $1 AND state = 'pending'",
			&[&&leaf_id[..]],
		).await?;
		if n == 1 {
			t.execute("UPDATE leaf SET state = 'live', updated_at = now() WHERE leaf_id = $1 AND state = 'pending'",
				&[&&leaf_id[..]]).await?;
		}
		t.commit().await?;
		Ok(n == 1)
	}

	/// Takes the credit back from a board a rollback took out: its leaf is no
	/// longer live, unless spent already. Returns whether it was credited.
	pub async fn uncredit_board(&self, leaf_id: &[u8; 32]) -> Result<bool, StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let n = t.execute(
			"UPDATE board SET state = 'pending', uncredits = uncredits + 1, credited_at = NULL
			 WHERE leaf_id = $1 AND state = 'credited'",
			&[&&leaf_id[..]],
		).await?;
		if n == 1 {
			t.execute("UPDATE leaf SET state = 'pending', updated_at = now() WHERE leaf_id = $1 AND state = 'live'",
				&[&&leaf_id[..]]).await?;
		}
		t.commit().await?;
		Ok(n == 1)
	}

	/// Atomically credits every pending board in `leaf_ids` and promotes its
	/// pending leaf to `live`, locking `board` and `leaf` rows in ascending
	/// `leaf_id` order to stay deadlock-free against multi-input spenders.
	/// Returns the set of `leaf_id`s that actually transitioned.
	pub async fn credit_boards_batch(&self, leaf_ids: &[[u8; 32]]) -> Result<std::collections::HashSet<[u8; 32]>, StoreError> {
		if leaf_ids.is_empty() {
			return Ok(std::collections::HashSet::new());
		}
		let mut unique: Vec<[u8; 32]> = leaf_ids.to_vec();
		unique.sort_unstable();
		unique.dedup();
		let slices: Vec<&[u8]> = unique.iter().map(|id| &id[..]).collect();
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let locked = t.query(
			"SELECT leaf_id FROM board WHERE leaf_id = ANY($1::bytea[]) AND state = 'pending'
			 ORDER BY leaf_id FOR NO KEY UPDATE",
			&[&slices],
		).await?;
		if locked.is_empty() {
			t.commit().await?;
			return Ok(std::collections::HashSet::new());
		}
		let mut locked_ids = Vec::with_capacity(locked.len());
		for r in locked {
			locked_ids.push(array32(r.get(0), "board.leaf_id")?);
		}
		let locked_slices: Vec<&[u8]> = locked_ids.iter().map(|id| &id[..]).collect();
		let rows = t.query(
			"UPDATE board SET state = 'credited', credits = credits + 1, credited_at = now()
			 WHERE leaf_id = ANY($1::bytea[]) AND state = 'pending'
			 RETURNING leaf_id",
			&[&locked_slices],
		).await?;
		let mut transitioned = Vec::with_capacity(rows.len());
		for r in rows {
			transitioned.push(array32(r.get(0), "board.leaf_id")?);
		}
		if !transitioned.is_empty() {
			transitioned.sort_unstable();
			let updated_slices: Vec<&[u8]> = transitioned.iter().map(|id| &id[..]).collect();
			let locked_leaves = t.query(
				"SELECT leaf_id FROM leaf WHERE leaf_id = ANY($1::bytea[]) AND state = 'pending'
				 ORDER BY leaf_id FOR NO KEY UPDATE",
				&[&updated_slices],
			).await?;
			if !locked_leaves.is_empty() {
				let mut leaf_vec = Vec::with_capacity(locked_leaves.len());
				for r in locked_leaves {
					leaf_vec.push(array32(r.get(0), "leaf.leaf_id")?);
				}
				let leaf_slices: Vec<&[u8]> = leaf_vec.iter().map(|id| &id[..]).collect();
				t.execute(
					"UPDATE leaf SET state = 'live', updated_at = now()
					 WHERE leaf_id = ANY($1::bytea[]) AND state = 'pending'",
					&[&leaf_slices],
				).await?;
			}
		}
		t.commit().await?;
		Ok(transitioned.into_iter().collect())
	}

	/// Atomically uncredits every credited board in `leaf_ids` and moves its
	/// live leaf back to `pending`, locking `board` and `leaf` rows in
	/// ascending `leaf_id` order to stay deadlock-free against multi-input
	/// spenders. Returns the set of `leaf_id`s that actually transitioned.
	pub async fn uncredit_boards_batch(&self, leaf_ids: &[[u8; 32]]) -> Result<std::collections::HashSet<[u8; 32]>, StoreError> {
		if leaf_ids.is_empty() {
			return Ok(std::collections::HashSet::new());
		}
		let mut unique: Vec<[u8; 32]> = leaf_ids.to_vec();
		unique.sort_unstable();
		unique.dedup();
		let slices: Vec<&[u8]> = unique.iter().map(|id| &id[..]).collect();
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let locked = t.query(
			"SELECT leaf_id FROM board WHERE leaf_id = ANY($1::bytea[]) AND state = 'credited'
			 ORDER BY leaf_id FOR NO KEY UPDATE",
			&[&slices],
		).await?;
		if locked.is_empty() {
			t.commit().await?;
			return Ok(std::collections::HashSet::new());
		}
		let mut locked_ids = Vec::with_capacity(locked.len());
		for r in locked {
			locked_ids.push(array32(r.get(0), "board.leaf_id")?);
		}
		let locked_slices: Vec<&[u8]> = locked_ids.iter().map(|id| &id[..]).collect();
		let rows = t.query(
			"UPDATE board SET state = 'pending', uncredits = uncredits + 1, credited_at = NULL
			 WHERE leaf_id = ANY($1::bytea[]) AND state = 'credited'
			 RETURNING leaf_id",
			&[&locked_slices],
		).await?;
		let mut transitioned = Vec::with_capacity(rows.len());
		for r in rows {
			transitioned.push(array32(r.get(0), "board.leaf_id")?);
		}
		if !transitioned.is_empty() {
			transitioned.sort_unstable();
			let updated_slices: Vec<&[u8]> = transitioned.iter().map(|id| &id[..]).collect();
			let locked_leaves = t.query(
				"SELECT leaf_id FROM leaf WHERE leaf_id = ANY($1::bytea[]) AND state = 'live'
				 ORDER BY leaf_id FOR NO KEY UPDATE",
				&[&updated_slices],
			).await?;
			if !locked_leaves.is_empty() {
				let mut leaf_vec = Vec::with_capacity(locked_leaves.len());
				for r in locked_leaves {
					leaf_vec.push(array32(r.get(0), "leaf.leaf_id")?);
				}
				let leaf_slices: Vec<&[u8]> = leaf_vec.iter().map(|id| &id[..]).collect();
				t.execute(
					"UPDATE leaf SET state = 'pending', updated_at = now()
					 WHERE leaf_id = ANY($1::bytea[]) AND state = 'live'",
					&[&leaf_slices],
				).await?;
			}
		}
		t.commit().await?;
		Ok(transitioned.into_iter().collect())
	}

	/// The boards registered more than `seconds` ago, still pending and never
	/// credited: their transaction has not been final once since.
	pub async fn boards_never_credited(&self, seconds: u64) -> Result<Vec<BoardRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(&format!(
			"SELECT {} FROM board WHERE state = 'pending' AND credits = 0 AND created_at < now() - make_interval(secs => $1)
			 ORDER BY created_at", BOARD_COLUMNS), &[&(seconds as f64)]).await?;
		rows.iter().map(board_row).collect()
	}

	/// Marks a board lost: its transaction can no longer confirm.
	pub async fn lose_board(&self, leaf_id: &[u8; 32]) -> Result<(), StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		t.execute("UPDATE board SET state = 'lost', credited_at = NULL WHERE leaf_id = $1", &[&&leaf_id[..]]).await?;
		t.execute("UPDATE leaf SET state = 'lost', updated_at = now() WHERE leaf_id = $1 AND state IN ('pending', 'live')",
			&[&&leaf_id[..]]).await?;
		t.commit().await?;
		Ok(())
	}
}
