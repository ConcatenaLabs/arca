//! What the watcher reads and writes: the outputs above every leaf of a
//! batch and their sightings, and the transactions the watcher publishes.

use std::collections::{HashMap, HashSet};

use super::coins::ScriptKind;
use super::nursery::NurseryState;
use super::participations::{ForfeitRow, NewForfeit};
use super::rounds::RoundState;
use super::{array32, Store, StoreError};

/// What an output above a leaf is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeScriptKind {
	/// A node: the batch output, an inner node or a lowest node.
	Node,
	/// A leaf's hash-locked entry.
	Entry,
}

impl TreeScriptKind {
	pub fn as_str(self) -> &'static str {
		match self {
			TreeScriptKind::Node => "node",
			TreeScriptKind::Entry => "entry",
		}
	}

	fn parse(s: &str) -> Result<TreeScriptKind, StoreError> {
		match s {
			"node" => Ok(TreeScriptKind::Node),
			"entry" => Ok(TreeScriptKind::Entry),
			other => Err(StoreError::Corrupt(format!("tree script kind {}", other))),
		}
	}
}

/// A node or an entry of a batch, to record with the batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTreeScript {
	pub script_pubkey: Vec<u8>,
	pub kind: TreeScriptKind,
	/// A node's level, the lowest nodes 0; -1 for an entry.
	pub level: i16,
	/// A node's index in its level; an entry's leaf index.
	pub idx: u32,
	pub value: u64,
}

/// An output seen paying a node or an entry of a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeOutput {
	pub script_pubkey: Vec<u8>,
	pub kind: TreeScriptKind,
	pub level: i16,
	pub idx: u32,
	pub value: u64,
	pub txid: [u8; 32],
	pub vout: u32,
}

/// The outpoint `t.v` is spent by a transaction of the watcher's the nursery
/// calls final: nothing more to do for it until a rollback takes that out.
pub(super) fn spent_final(t: &str, v: &str) -> String {
	format!("EXISTS (SELECT 1 FROM watcher_input wi JOIN nursery_tx wn ON wn.txid = wi.txid
		WHERE wi.prev_txid = {} AND wi.prev_vout = {} AND wn.state = 'final')", t, v)
}

/// A transaction the watcher publishes, with what it is and acts for.
#[derive(Debug, Clone)]
pub struct NewWatcherTx {
	pub txid: [u8; 32],
	/// The transaction, in Sequentia's encoding.
	pub tx: Vec<u8>,
	/// The fee asset and amount it pays.
	pub fee: Option<([u8; 32], u64)>,
	pub kind: &'static str,
	pub subject: Vec<u8>,
	pub detail: String,
	/// The outpoints it spends.
	pub inputs: Vec<([u8; 32], u32)>,
	/// For a forfeit, the round it names: a lost round refuses it
	/// ([`StoreError::RoundLost`]).
	pub round: Option<i64>,
}

/// A transaction the watcher published, and where the nursery has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatcherTxRow {
	pub txid: [u8; 32],
	pub kind: String,
	pub subject: Vec<u8>,
	pub detail: String,
	pub state: NurseryState,
	pub tx: Vec<u8>,
}

const WATCHER_COLUMNS: &str = "w.txid, w.kind, w.subject, w.detail, n.state::text, n.tx";

fn watcher_row(r: &tokio_postgres::Row) -> Result<WatcherTxRow, StoreError> {
	Ok(WatcherTxRow {
		txid: array32(r.get(0), "txid")?,
		kind: r.get(1),
		subject: r.get(2),
		detail: r.get(3),
		state: NurseryState::parse(r.get(4))?,
		tx: r.get(5),
	})
}

fn i64_of(v: u64) -> Result<i64, StoreError> {
	i64::try_from(v).map_err(|_| StoreError::Corrupt(format!("amount {}", v)))
}

impl Store {
	/// Every output seen paying a node or an entry of the batch at output
	/// `batch_vout` of the round `round_id`, in a block or the mempool: the
	/// candidates for what of the batch is on-chain.
	pub async fn tree_sightings(&self, round_id: i64, batch_vout: u32) -> Result<Vec<TreeOutput>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT t.script_pubkey, t.kind, t.level, t.idx, t.value, s.txid, s.vout
			 FROM tree_script t JOIN tree_sighting s ON s.script_pubkey = t.script_pubkey
			 WHERE t.round_id = $1 AND t.batch_vout = $2 ORDER BY t.level DESC, t.idx, s.seen_at, s.txid, s.vout",
			&[&round_id, &(batch_vout as i32)],
		).await?;
		rows.iter().map(|r| Ok(TreeOutput {
			script_pubkey: r.get(0),
			kind: TreeScriptKind::parse(r.get(1))?,
			level: r.get(2),
			idx: r.get::<_, i32>(3) as u32,
			value: r.get::<_, i64>(4) as u64,
			txid: array32(r.get(5), "txid")?,
			vout: r.get::<_, i32>(6) as u32,
		})).collect()
	}

	/// Batched form of [`Self::tree_sightings`] for many `(round_id, batch_vout)`
	/// batches in a single query, preserving the same per-batch order.
	pub async fn tree_sightings_batch(&self, keys: &[(i64, u32)]) -> Result<HashMap<(i64, u32), Vec<TreeOutput>>, StoreError> {
		if keys.is_empty() {
			return Ok(HashMap::new());
		}
		let mut seen = HashSet::with_capacity(keys.len());
		let mut round_ids: Vec<i64> = Vec::with_capacity(keys.len());
		let mut vouts: Vec<i32> = Vec::with_capacity(keys.len());
		for &(round_id, batch_vout) in keys {
			if let Ok(v) = i32::try_from(batch_vout) {
				if seen.insert((round_id, batch_vout)) {
					round_ids.push(round_id);
					vouts.push(v);
				}
			}
		}
		if round_ids.is_empty() {
			return Ok(HashMap::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT t.round_id, t.batch_vout, t.script_pubkey, t.kind, t.level, t.idx, t.value, s.txid, s.vout
			 FROM UNNEST($1::bigint[], $2::int4[]) AS q(round_id, batch_vout)
			 JOIN tree_script t ON t.round_id = q.round_id AND t.batch_vout = q.batch_vout
			 JOIN tree_sighting s ON s.script_pubkey = t.script_pubkey
			 ORDER BY t.round_id, t.batch_vout, t.level DESC, t.idx, s.seen_at, s.txid, s.vout",
			&[&round_ids, &vouts],
		).await?;
		let mut out: HashMap<(i64, u32), Vec<TreeOutput>> = HashMap::new();
		for r in &rows {
			let key = (r.get::<_, i64>(0), r.get::<_, i32>(1) as u32);
			out.entry(key).or_default().push(TreeOutput {
				script_pubkey: r.get(2),
				kind: TreeScriptKind::parse(r.get(3))?,
				level: r.get(4),
				idx: r.get::<_, i32>(5) as u32,
				value: r.get::<_, i64>(6) as u64,
				txid: array32(r.get(7), "txid")?,
				vout: r.get::<_, i32>(8) as u32,
			});
		}
		Ok(out)
	}

	/// Takes a transaction of the watcher's into the nursery (kind
	/// `watcher`), its inputs watched for spends, with its log entry and the
	/// outpoints it spends, whole or not at all. A transaction already there
	/// is left as it was; returns whether it is new. A forfeit naming a lost
	/// round is refused ([`StoreError::RoundLost`]).
	pub async fn insert_watcher_tx(&self, w: &NewWatcherTx) -> Result<bool, StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		// Under the round's row lock, which retiring the round takes too:
		// a forfeit naming it is logged before it is lost, or never.
		if let Some(round) = w.round {
			let live = t.query_opt("SELECT 1 FROM round WHERE round_id = $1 AND state <> 'lost' FOR SHARE", &[&round]).await?;
			if live.is_none() {
				return Err(StoreError::RoundLost(round));
			}
		}
		let (fee_asset, fee) = match w.fee {
			Some((a, f)) => (Some(a.to_vec()), Some(i64_of(f)?)),
			None => (None, None),
		};
		let n = t.execute(
			"INSERT INTO nursery_tx (txid, tx, kind, fee_asset, fee) VALUES ($1, $2, 'watcher', $3, $4) ON CONFLICT DO NOTHING",
			&[&&w.txid[..], &w.tx, &fee_asset, &fee],
		).await?;
		if n == 0 {
			return Ok(false);
		}
		t.execute("INSERT INTO watcher_tx (txid, kind, subject, detail, round_id) VALUES ($1, $2, $3, $4, $5)",
			&[&&w.txid[..], &w.kind, &w.subject, &w.detail, &w.round]).await?;
		for (pt, pv) in &w.inputs {
			t.execute(
				"INSERT INTO watched_outpoint (txid, vout, kind, watched_for) VALUES ($1, $2, 'nursery', $3) ON CONFLICT DO NOTHING",
				&[&&pt[..], &(*pv as i32), &&w.txid[..]],
			).await?;
			t.execute("INSERT INTO watcher_input (prev_txid, prev_vout, txid) VALUES ($1, $2, $3)",
				&[&&pt[..], &(*pv as i32), &&w.txid[..]]).await?;
		}
		t.commit().await?;
		Ok(true)
	}

	/// For a forfeit in the watcher's log that names its round: that round's
	/// transaction, and whether the round is lost.
	pub async fn forfeit_round(&self, txid: &[u8; 32]) -> Result<Option<([u8; 32], bool)>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			"SELECT r.txid, r.state = 'lost' FROM watcher_tx w JOIN round r ON r.round_id = w.round_id
			 WHERE w.txid = $1 AND w.kind = 'forfeit'",
			&[&&txid[..]],
		).await?;
		r.map(|r| Ok((array32(r.get(0), "round txid")?, r.get(1)))).transpose()
	}

	/// Batched equivalent of [`Self::forfeit_round`] for many watcher
	/// transactions at once, keyed by forfeit txid.
	pub async fn forfeit_rounds_batch(&self, txids: &[[u8; 32]])
		-> Result<std::collections::HashMap<[u8; 32], ([u8; 32], bool)>, StoreError>
	{
		if txids.is_empty() {
			return Ok(std::collections::HashMap::new());
		}
		let mut unique: Vec<&[u8]> = Vec::with_capacity(txids.len());
		let mut seen: std::collections::HashSet<&[u8; 32]> = std::collections::HashSet::with_capacity(txids.len());
		for t in txids {
			if seen.insert(t) {
				unique.push(&t[..]);
			}
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT w.txid, r.txid, r.state = 'lost' FROM watcher_tx w JOIN round r ON r.round_id = w.round_id
			 WHERE w.txid = ANY($1::bytea[]) AND w.kind = 'forfeit'",
			&[&unique],
		).await?;
		let mut out = std::collections::HashMap::with_capacity(rows.len());
		for r in rows {
			out.insert(array32(r.get(0), "forfeit txid")?, (array32(r.get(1), "round txid")?, r.get(2)));
		}
		Ok(out)
	}

	/// The forfeits in the watcher's log naming the round `round_id`, lost
	/// or not: `(txid, the coin's leaf id)`.
	pub async fn forfeits_naming(&self, round_id: i64) -> Result<Vec<([u8; 32], [u8; 32])>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT txid, subject FROM watcher_tx WHERE kind = 'forfeit' AND round_id = $1 ORDER BY created_at, txid",
			&[&round_id]).await?;
		rows.iter().map(|r| Ok((array32(r.get(0), "txid")?, array32(r.get(1), "leaf id")?))).collect()
	}

	/// The round the forfeit `txid` in the watcher's log names, if it is one.
	pub async fn forfeit_round_id(&self, txid: &[u8; 32]) -> Result<Option<i64>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt("SELECT round_id FROM watcher_tx WHERE txid = $1 AND kind = 'forfeit'", &[&&txid[..]]).await?;
		Ok(r.and_then(|r| r.get::<_, Option<i64>>(0)))
	}

	/// The watcher's transaction spending `txid:vout` that the nursery holds
	/// and has not found lost, if any.
	pub async fn watcher_spend(&self, txid: &[u8; 32], vout: u32) -> Result<Option<WatcherTxRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			&format!("SELECT {} FROM watcher_input i JOIN watcher_tx w ON w.txid = i.txid JOIN nursery_tx n ON n.txid = w.txid
				WHERE i.prev_txid = $1 AND i.prev_vout = $2 AND n.state <> 'lost' ORDER BY w.created_at DESC, w.txid DESC LIMIT 1", WATCHER_COLUMNS),
			&[&&txid[..], &(vout as i32)],
		).await?;
		r.as_ref().map(watcher_row).transpose()
	}

	/// Subset of `ops` currently spent by a non-lost watcher transaction in the
	/// nursery, matching [`Self::watcher_spend`] in a single batched query.
	pub async fn watcher_spends_batch(&self, ops: &[([u8; 32], u32)]) -> Result<std::collections::HashSet<([u8; 32], u32)>, StoreError> {
		let mut txids: Vec<&[u8]> = Vec::with_capacity(ops.len());
		let mut vouts: Vec<i32> = Vec::with_capacity(ops.len());
		for (txid, vout) in ops {
			if let Ok(v) = i32::try_from(*vout) {
				txids.push(&txid[..]);
				vouts.push(v);
			}
		}
		if txids.is_empty() {
			return Ok(std::collections::HashSet::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT DISTINCT i.prev_txid, i.prev_vout
			 FROM UNNEST($1::bytea[], $2::int4[]) AS q(txid, vout)
			 JOIN watcher_input i ON i.prev_txid = q.txid AND i.prev_vout = q.vout
			 JOIN watcher_tx w ON w.txid = i.txid
			 JOIN nursery_tx n ON n.txid = w.txid
			 WHERE n.state <> 'lost'",
			&[&txids, &vouts],
		).await?;
		let mut out = std::collections::HashSet::with_capacity(rows.len());
		for r in rows {
			out.insert((array32(r.get(0), "prev txid")?, r.get::<_, i32>(1) as u32));
		}
		Ok(out)
	}

	/// Latest non-lost watcher transaction spending each outpoint in `ops`,
	/// matching [`Self::watcher_spend`] in a single batched query.
	pub async fn watcher_spends_tx_batch(&self, ops: &[([u8; 32], u32)]) -> Result<std::collections::HashMap<([u8; 32], u32), WatcherTxRow>, StoreError> {
		let mut txids: Vec<&[u8]> = Vec::with_capacity(ops.len());
		let mut vouts: Vec<i32> = Vec::with_capacity(ops.len());
		for (txid, vout) in ops {
			if let Ok(v) = i32::try_from(*vout) {
				txids.push(&txid[..]);
				vouts.push(v);
			}
		}
		if txids.is_empty() {
			return Ok(std::collections::HashMap::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!(
				"SELECT DISTINCT ON (i.prev_txid, i.prev_vout)
				        {}, i.prev_txid AS batch_prev_txid, i.prev_vout AS batch_prev_vout
				 FROM UNNEST($1::bytea[], $2::int4[]) AS q(txid, vout)
				 JOIN watcher_input i ON i.prev_txid = q.txid AND i.prev_vout = q.vout
				 JOIN watcher_tx w ON w.txid = i.txid
				 JOIN nursery_tx n ON n.txid = w.txid
				 WHERE n.state <> 'lost'
				 ORDER BY i.prev_txid, i.prev_vout, w.created_at DESC, w.txid DESC",
				WATCHER_COLUMNS,
			),
			&[&txids, &vouts],
		).await?;
		let mut out = std::collections::HashMap::with_capacity(rows.len());
		for r in &rows {
			let row = watcher_row(r)?;
			let prev_txid = array32(r.get("batch_prev_txid"), "prev txid")?;
			let raw_vout: i32 = r.get("batch_prev_vout");
			let prev_vout = u32::try_from(raw_vout)
				.map_err(|_| StoreError::Corrupt(format!("negative watcher_input prev_vout {}", raw_vout)))?;
			out.insert((prev_txid, prev_vout), row);
		}
		Ok(out)
	}

	/// The watcher's transactions of `kind` acting for `subject`, oldest
	/// first, lost ones included.
	pub async fn watcher_txs(&self, kind: &str, subject: &[u8]) -> Result<Vec<WatcherTxRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!("SELECT {} FROM watcher_tx w JOIN nursery_tx n ON n.txid = w.txid
				WHERE w.kind = $1 AND w.subject = $2 ORDER BY w.created_at, w.txid", WATCHER_COLUMNS),
			&[&kind, &subject],
		).await?;
		rows.iter().map(watcher_row).collect()
	}

	/// The transactions of the watcher's the nursery holds as pending that no
	/// block of the active chain holds: those waiting for a block.
	pub async fn watcher_unconfirmed(&self) -> Result<Vec<Vec<u8>>, StoreError> {
		let conn = self.conn().await?;
		// Use LATERAL primary-key probes from `nursery_tx` so stale
		// `nursery_tx.state` MCV estimates after a backlog spike cannot push
		// PostgreSQL into a full hash join against `watcher_tx` or a full
		// sequential scan of `tx_block`.
		let rows = conn.query(
			"SELECT n.tx
			 FROM nursery_tx n
			 JOIN LATERAL (SELECT 1 FROM watcher_tx w WHERE w.txid = n.txid LIMIT 1) w ON true
			 LEFT JOIN LATERAL (SELECT 1 AS hit FROM tx_block t WHERE t.txid = n.txid LIMIT 1) tb ON true
			 WHERE n.state = 'pending' AND tb.hit IS NULL",
			&[],
		).await?;
		Ok(rows.iter().map(|r| r.get(0)).collect())
	}

	/// Every transaction the watcher has published, oldest first.
	pub async fn watcher_log(&self) -> Result<Vec<WatcherTxRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!("SELECT {} FROM watcher_tx w JOIN nursery_tx n ON n.txid = w.txid ORDER BY w.created_at, w.txid", WATCHER_COLUMNS),
			&[],
		).await?;
		rows.iter().map(watcher_row).collect()
	}

	/// Every output seen paying the leaf or the checkpoint of a coin the
	/// server holds as spent off-chain (given up in a transfer or a
	/// participation), but those a final transaction of the watcher's
	/// spends: what a stale exit, or an answer to one, puts on the chain and
	/// may still need answering. `(kind, the coin's leaf id, txid, vout)`,
	/// oldest first.
	pub async fn spent_coin_sightings(&self) -> Result<Vec<(ScriptKind, [u8; 32], [u8; 32], u32)>, StoreError> {
		self.open_ready(super::open::Pass::Sighting).await?;
		let conn = self.conn().await?;
		let (_, from) = super::open::Pass::Sighting.body(true);
		let rows = conn.query(&format!("SELECT a.kind, a.leaf_id, s.txid, s.vout {} ORDER BY s.seen_at, s.txid, s.vout", from), &[]).await?;
		rows.iter().map(|r| {
			let kind = match r.get::<_, &str>(0) {
				"leaf" => ScriptKind::Leaf,
				"checkpoint" => ScriptKind::Checkpoint,
				other => return Err(StoreError::Corrupt(format!("script kind {}", other))),
			};
			Ok((kind, array32(r.get(1), "leaf id")?, array32(r.get(2), "txid")?, r.get::<_, i32>(3) as u32))
		}).collect()
	}

	/// The outputs seen paying `script_pubkey`, an Arca script the server
	/// knows: `(txid, vout)`, oldest first.
	pub async fn sightings_of(&self, script_pubkey: &[u8]) -> Result<Vec<([u8; 32], u32)>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT txid, vout FROM script_sighting WHERE script_pubkey = $1 ORDER BY seen_at, txid, vout",
			&[&script_pubkey]).await?;
		rows.iter().map(|r| Ok((array32(r.get(0), "txid")?, r.get::<_, i32>(1) as u32))).collect()
	}

	/// [`Self::sightings_of`], with each row's `seen_in` (`"mempool"` or `"block"`).
	pub async fn sightings_with_source(&self, script_pubkey: &[u8]) -> Result<Vec<([u8; 32], u32, String)>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT txid, vout, seen_in FROM script_sighting WHERE script_pubkey = $1 ORDER BY seen_at, txid, vout",
			&[&script_pubkey]).await?;
		rows.iter().map(|r| Ok((array32(r.get(0), "txid")?, r.get::<_, i32>(1) as u32, r.get(2)))).collect()
	}

	/// Whether `script_sighting` currently holds at least one row for any
	/// script in `scripts` (probed through `script_sighting_pkey`).
	pub async fn any_script_sighted(&self, scripts: &[Vec<u8>]) -> Result<bool, StoreError> {
		if scripts.is_empty() {
			return Ok(false);
		}
		let conn = self.conn().await?;
		let row = conn.query_one(
			"SELECT EXISTS (SELECT 1 FROM script_sighting WHERE script_pubkey = ANY($1))",
			&[&scripts],
		).await?;
		Ok(row.get(0))
	}

	/// The leaves whose forfeits the database holds whole (the operator's
	/// half in) for more than one round: each two operator signatures under
	/// one salt, which a signer that let a lost round's participation run
	/// again made before it kept one message per salt. At most `limit`, and
	/// how many there are.
	pub async fn leaves_forfeited_twice(&self, limit: i64) -> Result<(Vec<[u8; 32]>, i64), StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT leaf_id, count(*) OVER () FROM forfeit WHERE operator_sig IS NOT NULL
			 GROUP BY leaf_id HAVING count(*) > 1 ORDER BY leaf_id LIMIT $1",
			&[&limit],
		).await?;
		let total = rows.first().map(|r| r.get::<_, i64>(1)).unwrap_or(0);
		let ids = rows.iter().map(|r| array32(r.get(0), "leaf id")).collect::<Result<Vec<_>, _>>()?;
		Ok((ids, total))
	}

	/// Every forfeit stored whole (the operator's half in) for `leaf_id`,
	/// for any round.
	pub async fn forfeits_of(&self, leaf_id: &[u8; 32]) -> Result<Vec<ForfeitRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT leaf_id, owner_sig, operator_sig, refund_delay_units, margin, unlock_hash, connector_asset, round_id,
			        participation_id, attempt
			 FROM forfeit WHERE leaf_id = $1 AND operator_sig IS NOT NULL ORDER BY created_at, round_id",
			&[&&leaf_id[..]],
		).await?;
		rows.iter().map(|r| {
			let a: Vec<u8> = r.get(1);
			let b: Vec<u8> = r.get(2);
			Ok(ForfeitRow {
				forfeit: NewForfeit {
					leaf_id: array32(r.get(0), "leaf id")?,
					owner_sig: a.try_into().map_err(|_| StoreError::Corrupt("signature".into()))?,
					operator_sig: b.try_into().map_err(|_| StoreError::Corrupt("signature".into()))?,
					refund_delay_units: r.get::<_, i32>(3) as u16,
					margin: r.get::<_, i64>(4) as u64,
					unlock_hash: array32(r.get(5), "unlock hash")?,
					connector_asset: array32(r.get(6), "connector asset")?,
				},
				round_id: r.get(7),
				participation_id: array32(r.get(8), "participation id")?,
				attempt: r.get::<_, i32>(9) as u32,
			})
		}).collect()
	}

	/// For each leaf in `leaf_ids`, returns `(round_state, released)` of its
	/// latest live forfeit (matching `Watcher::live_forfeit`: the participation's
	/// current `round_id` and `attempt`, `operator_sig IS NOT NULL`, and the
	/// round not `lost`), where `released` is `p.state = 'released'`. Leaves
	/// with no live forfeit are omitted.
	pub async fn live_forfeit_round_states(&self, leaf_ids: &[[u8; 32]]) -> Result<HashMap<[u8; 32], (RoundState, bool)>, StoreError> {
		if leaf_ids.is_empty() {
			return Ok(HashMap::new());
		}
		let conn = self.conn().await?;
		let list: Vec<&[u8]> = leaf_ids.iter().map(|id| &id[..]).collect();
		let rows = conn.query(
			"SELECT DISTINCT ON (f.leaf_id) f.leaf_id, r.state, (p.state = 'released')
			 FROM forfeit f
			 JOIN participation p ON p.participation_id = f.participation_id
			   AND p.round_id = f.round_id AND p.attempt = f.attempt
			 JOIN round r ON r.round_id = f.round_id
			 WHERE f.leaf_id = ANY($1::bytea[])
			   AND f.operator_sig IS NOT NULL
			   AND r.state <> 'lost'
			 ORDER BY f.leaf_id, f.created_at DESC, f.round_id DESC",
			&[&list],
		).await?;
		let mut out = HashMap::with_capacity(rows.len());
		for r in &rows {
			out.insert(array32(r.get(0), "leaf id")?, (RoundState::parse(r.get(1))?, r.get::<_, bool>(2)));
		}
		Ok(out)
	}

	/// For each script in `scripts` that currently has at least one row in
	/// `script_sighting`, returns whether at least one sighting was confirmed
	/// in a block (`seen_in = 'block'`). Scripts absent from the map have zero
	/// sightings.
	pub async fn script_sighting_presence_batch(&self, scripts: &[Vec<u8>]) -> Result<HashMap<Vec<u8>, bool>, StoreError> {
		if scripts.is_empty() {
			return Ok(HashMap::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT script_pubkey, COALESCE(bool_or(seen_in = 'block'), false)
			 FROM script_sighting
			 WHERE script_pubkey = ANY($1::bytea[])
			 GROUP BY script_pubkey",
			&[&scripts],
		).await?;
		let mut out = HashMap::with_capacity(rows.len());
		for r in &rows {
			out.insert(r.get(0), r.get(1));
		}
		Ok(out)
	}

	/// The preimage participation `id` had at `attempt`: its current one, or
	/// one of an earlier attempt.
	pub async fn attempt_preimage(&self, id: &[u8; 32], attempt: u32) -> Result<Option<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			"SELECT preimage FROM participation WHERE participation_id = $1 AND attempt = $2
			 UNION ALL SELECT preimage FROM participation_attempt WHERE participation_id = $1 AND attempt = $2",
			&[&&id[..], &(attempt as i32)],
		).await?;
		r.map(|r| array32(r.get(0), "preimage")).transpose()
	}


	/// Every coin a transfer made that is given up in a participation and
	/// has a forfeit stored, but those whose forfeit the watcher published
	/// and a claim of its own spent, final: with its record. A claim's
	/// subject is its round's connector asset, so the claim is found as the
	/// spender of the forfeit's output.
	pub async fn forfeited_transfer_coins(&self) -> Result<Vec<([u8; 32], Vec<u8>)>, StoreError> {
		self.open_ready(super::open::Pass::TransferForfeit).await?;
		let conn = self.conn().await?;
		let (with, from) = super::open::Pass::TransferForfeit.body(true);
		let rows = conn.query(&format!("{} SELECT DISTINCT l.leaf_id, l.record {} ORDER BY l.leaf_id", with, from), &[]).await?;
		rows.iter().map(|r| Ok((array32(r.get(0), "leaf id")?, r.get(1)))).collect()
	}

	/// The forfeits the watcher published, not lost, whose output no final
	/// transaction of the watcher's spends: what may still be claimed.
	/// `(txid, the coin's leaf id)`, oldest first.
	pub async fn unclaimed_forfeits(&self) -> Result<Vec<([u8; 32], Vec<u8>)>, StoreError> {
		self.open_ready(super::open::Pass::Forfeit).await?;
		let conn = self.conn().await?;
		let (_, from) = super::open::Pass::Forfeit.body(true);
		let rows = conn.query(&format!("SELECT w.txid, w.subject {} ORDER BY w.created_at, w.txid", from), &[]).await?;
		rows.iter().map(|r| Ok((array32(r.get(0), "txid")?, r.get(1)))).collect()
	}

	/// The credited boards whose coin is given up with a forfeit stored and
	/// whose board output no final transaction of the watcher's spends: the
	/// boards the operator may still have to recover. Their leaf ids.
	pub async fn boards_to_recover(&self) -> Result<Vec<[u8; 32]>, StoreError> {
		self.open_ready(super::open::Pass::Board).await?;
		let conn = self.conn().await?;
		let (_, from) = super::open::Pass::Board.body(true);
		let rows = conn.query(&format!("SELECT b.leaf_id {} ORDER BY b.created_at, b.leaf_id", from), &[]).await?;
		rows.iter().map(|r| array32(r.get(0), "leaf id")).collect()
	}

	/// The batches, `(round id, output)`, whose leaves include one whose
	/// owner released its lowest node, for a round not lost: those a reclaim
	/// may be due in.
	pub async fn batches_with_releases(&self) -> Result<Vec<(i64, u32)>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT DISTINCT bl.round_id, bl.vout FROM node_release nr JOIN batch_leaf bl ON bl.leaf_id = nr.leaf_id
			 JOIN round r ON r.round_id = bl.round_id
			 WHERE NOT nr.retired AND r.state = 'final' ORDER BY bl.round_id, bl.vout",
			&[],
		).await?;
		Ok(rows.iter().map(|r| (r.get::<_, i64>(0), r.get::<_, i32>(1) as u32)).collect())
	}

	/// The batches, `(round id, output)`, of rounds not lost holding a leaf
	/// whose owner released its slot of an accumulator batch: those a release
	/// may be due in.
	pub async fn batches_with_slot_releases(&self) -> Result<Vec<(i64, u32)>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT DISTINCT bl.round_id, bl.vout FROM slot_release sr JOIN batch_leaf bl ON bl.leaf_id = sr.leaf_id
			 JOIN round r ON r.round_id = bl.round_id
			 WHERE NOT sr.retired AND r.state = 'final' ORDER BY bl.round_id, bl.vout",
			&[],
		).await?;
		Ok(rows.iter().map(|r| (r.get::<_, i64>(0), r.get::<_, i32>(1) as u32)).collect())
	}

	/// The batches something touched since `from` (a transaction id, 0 for
	/// all the log holds), `(round id, output)`, and the transaction id to
	/// read from next: the oldest transaction still running, whose changes
	/// may yet come in under ids already passed ([`Self::forget_touches`]).
	pub async fn touched_batches(&self, from: u64) -> Result<(Vec<(i64, u32)>, u64), StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"WITH s AS (SELECT pg_snapshot_xmin(pg_current_snapshot())::text AS x)
			 SELECT s.x, t.round_id, t.vout FROM s LEFT JOIN (
			   SELECT DISTINCT round_id, vout FROM watch_touch WHERE xid >= $1::text::xid8) t ON true",
			&[&from.to_string()],
		).await?;
		let next = rows.first().map(|r| r.get::<_, String>(0)).unwrap_or_default().parse::<u64>()
			.map_err(|e| StoreError::Corrupt(format!("a transaction id: {}", e)))?;
		let batches = rows.iter().filter_map(|r| Some((r.get::<_, Option<i64>>(1)?, r.get::<_, Option<i32>>(2)? as u32))).collect();
		Ok((batches, next))
	}

	/// Forgets the touches logged by transactions older than `below`, which
	/// a pass has read and acted on, while durably re-recording `retry` batches
	/// so pending retry work survives a restart.
	pub async fn forget_touches(&self, below: u64) -> Result<(), StoreError> {
		self.replace_touches(below, &[]).await
	}

	/// Atomically forgets touches older than `below` and inserts fresh touch
	/// rows for every batch in `retry`.
	pub async fn replace_touches(&self, below: u64, retry: &[(i64, u32)]) -> Result<(), StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		t.execute("DELETE FROM watch_touch WHERE xid < $1::text::xid8", &[&below.to_string()]).await?;
		for &(round_id, vout) in retry {
			t.execute("INSERT INTO watch_touch (round_id, vout) VALUES ($1, $2)", &[&round_id, &(vout as i32)]).await?;
		}
		t.commit().await?;
		Ok(())
	}

	/// A value the watcher keeps across restarts ([`Self::set_watch_cursor`]).
	pub async fn watch_cursor(&self, name: &str) -> Result<Option<i64>, StoreError> {
		let conn = self.conn().await?;
		Ok(conn.query_opt("SELECT value FROM watch_cursor WHERE name = $1", &[&name]).await?.map(|r| r.get(0)))
	}

	pub async fn set_watch_cursor(&self, name: &str, value: i64) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		conn.execute("INSERT INTO watch_cursor (name, value) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value",
			&[&name, &value]).await?;
		Ok(())
	}

	/// The batches of final rounds a date of which falls after `from` and at
	/// or before `to` (median times): their service horizon, or, with
	/// `owed_after`, that long after their round.
	pub async fn batches_due(&self, from: i64, to: i64, owed_after: Option<u32>) -> Result<Vec<(i64, u32)>, StoreError> {
		let conn = self.conn().await?;
		let mut rows = conn.query(
			"SELECT b.round_id, b.vout FROM batch b JOIN round r ON r.round_id = b.round_id
			 WHERE r.state = 'final' AND b.collect_mtp > $1 AND b.collect_mtp <= $2", &[&from, &to]).await?;
		if let Some(a) = owed_after {
			let a = a as i64;
			rows.extend(conn.query(
				"SELECT b.round_id, b.vout FROM round r JOIN batch b ON b.round_id = r.round_id
				 WHERE r.state = 'final' AND r.created_mtp > $1 AND r.created_mtp <= $2", &[&(from - a), &(to - a)]).await?);
		}
		Ok(rows.iter().map(|r| (r.get::<_, i64>(0), r.get::<_, i32>(1) as u32)).collect())
	}

	/// Up to `limit` batches of rounds not lost after `(round_id, vout)`, in
	/// order: the watcher's round of every batch, a few each pass.
	pub async fn batches_after(&self, at: (i64, i32), limit: i64) -> Result<Vec<(i64, u32)>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT b.round_id, b.vout FROM batch b JOIN round r ON r.round_id = b.round_id
			 WHERE (b.round_id, b.vout) > ($1, $2) AND r.round_id >= $1 AND r.state <> 'lost'
			 ORDER BY b.round_id, b.vout LIMIT $3",
			&[&at.0, &at.1, &limit]).await?;
		Ok(rows.iter().map(|r| (r.get::<_, i64>(0), r.get::<_, i32>(1) as u32)).collect())
	}

	/// The batches with a sweep of rounds broadcast or final whose token no
	/// final sweep has taken: those an expiry may still act on.
	pub async fn batches_with_a_sweep(&self, no_sweep: &[u8; 32]) -> Result<Vec<(i64, u32)>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT b.round_id, b.vout FROM batch b JOIN round r ON r.round_id = b.round_id
			 WHERE b.token <> $1 AND r.state IN ('broadcast', 'final')
			   AND NOT EXISTS (SELECT 1 FROM watcher_tx w JOIN nursery_tx n USING (txid)
			                   WHERE w.kind = 'sweep' AND w.subject = b.token AND n.state = 'final')
			 ORDER BY 1, 2", &[&&no_sweep[..]]).await?;
		Ok(rows.iter().map(|r| (r.get::<_, i64>(0), r.get::<_, i32>(1) as u32)).collect())
	}

	/// Reads the persisted expiry pagination cursor `(cursor, bound)` atomically
	/// in one query, validating that vouts fit in `i32` (`-1` sentinel for start).
	pub async fn expiry_cursor(&self) -> Result<((i64, i32), (i64, i32)), StoreError> {
		let conn = self.conn().await?;
		let names: [&str; 4] = ["expiry_round", "expiry_vout", "expiry_bound_round", "expiry_bound_vout"];
		let rows = conn.query("SELECT name, value FROM watch_cursor WHERE name = ANY($1)", &[&&names[..]]).await?;
		let mut vals = std::collections::HashMap::with_capacity(4);
		for r in rows {
			vals.insert(r.get::<_, String>(0), r.get::<_, i64>(1));
		}
		let parse_vout = |name: &str| -> Result<i32, StoreError> {
			match vals.get(name).copied() {
				None => Ok(-1),
				Some(v) => i32::try_from(v)
					.ok()
					.filter(|&n| n >= -1)
					.ok_or_else(|| StoreError::Corrupt(format!("invalid {name} cursor: {v}"))),
			}
		};
		let at = (vals.get("expiry_round").copied().unwrap_or(0), parse_vout("expiry_vout")?);
		let bound = (vals.get("expiry_bound_round").copied().unwrap_or(0), parse_vout("expiry_bound_vout")?);
		Ok((at, bound))
	}

	/// Persists the expiry pagination cursor and cycle high-water mark atomically
	/// inside a single transaction so a crash cannot expose mixed coordinates.
	pub async fn set_expiry_cursor(&self, cursor: (i64, i32), bound: (i64, i32)) -> Result<(), StoreError> {
		let mut conn = self.conn().await?;
		let tx = conn.transaction().await?;
		for (name, val) in [
			("expiry_round", cursor.0),
			("expiry_vout", cursor.1 as i64),
			("expiry_bound_round", bound.0),
			("expiry_bound_vout", bound.1 as i64),
		] {
			tx.execute(
				"INSERT INTO watch_cursor (name, value) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value",
				&[&name, &val],
			).await?;
		}
		tx.commit().await?;
		Ok(())
	}

	/// Highest `(round_id, vout)` among sweepable batches whose token no final
	/// sweep has taken: fixes the upper bound of one bounded expiry cycle so
	/// continuous insertions cannot starve wrap-around.
	pub async fn max_batch_with_a_sweep(&self, no_sweep: &[u8; 32]) -> Result<Option<(i64, i32)>, StoreError> {
		let conn = self.conn().await?;
		let row = conn.query_opt(
			"SELECT b.round_id, b.vout FROM batch b JOIN round r ON r.round_id = b.round_id
			 WHERE b.token <> $1 AND r.state IN ('broadcast', 'final')
			   AND NOT EXISTS (SELECT 1 FROM watcher_tx w JOIN nursery_tx n USING (txid)
			                   WHERE w.kind = 'sweep' AND w.subject = b.token AND n.state = 'final')
			 ORDER BY 1 DESC, 2 DESC LIMIT 1",
			&[&&no_sweep[..]],
		).await?;
		Ok(row.map(|r| (r.get::<_, i64>(0), r.get::<_, i32>(1))))
	}

	/// Up to `limit` batches with a sweep in `(at, bound]` whose token no final
	/// sweep has taken, in order: bounds expiry work per watcher pass and ensures
	/// each traversal cycle finishes even under continuous insertion.
	pub async fn batches_with_a_sweep_after(&self, no_sweep: &[u8; 32], at: (i64, i32), bound: (i64, i32), limit: i64)
		-> Result<Vec<(i64, u32)>, StoreError>
	{
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT b.round_id, b.vout FROM batch b JOIN round r ON r.round_id = b.round_id
			 WHERE b.token <> $1 AND r.state IN ('broadcast', 'final')
			   AND (b.round_id, b.vout) > ($2, $3)
			   AND (b.round_id, b.vout) <= ($4, $5)
			   AND r.round_id >= $2 AND r.round_id <= $4
			   AND NOT EXISTS (SELECT 1 FROM watcher_tx w JOIN nursery_tx n USING (txid)
			                   WHERE w.kind = 'sweep' AND w.subject = b.token AND n.state = 'final')
			 ORDER BY 1, 2 LIMIT $6",
			&[&&no_sweep[..], &at.0, &at.1, &bound.0, &bound.1, &limit],
		).await?;
		Ok(rows.iter().map(|r| (r.get::<_, i64>(0), r.get::<_, i32>(1) as u32)).collect())
	}

	/// Subset of candidate `(round_id, vout)` batches that have at least one
	/// `batch_leaf` row and whose every `batch_leaf` is already recorded in
	/// `reclaimed_leaf` under a `final` `nursery_tx`. Empty batches or batches
	/// with any unreclaimed, pending-reclaim, or lost-reclaim leaf are omitted.
	pub async fn fully_reclaimed_batches_batch(&self, keys: &[(i64, u32)])
		-> Result<std::collections::HashSet<(i64, u32)>, StoreError>
	{
		if keys.is_empty() {
			return Ok(std::collections::HashSet::new());
		}
		let mut round_ids = Vec::with_capacity(keys.len());
		let mut vouts = Vec::with_capacity(keys.len());
		for &(round_id, vout) in keys {
			let Ok(v) = i32::try_from(vout) else { continue };
			round_ids.push(round_id);
			vouts.push(v);
		}
		if round_ids.is_empty() {
			return Ok(std::collections::HashSet::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT DISTINCT k.round_id, k.vout
			 FROM unnest($1::bigint[], $2::int4[]) AS k(round_id, vout)
			 WHERE EXISTS (
			     SELECT 1 FROM batch_leaf bl
			     WHERE bl.round_id = k.round_id AND bl.vout = k.vout
			   )
			   AND NOT EXISTS (
			     SELECT 1 FROM batch_leaf bl
			     WHERE bl.round_id = k.round_id AND bl.vout = k.vout
			       AND NOT EXISTS (
			         SELECT 1
			         FROM reclaimed_leaf rl
			         JOIN nursery_tx n ON n.txid = rl.txid
			         WHERE rl.leaf_id = bl.leaf_id
			           AND n.state = 'final'
			       )
			   )",
			&[&round_ids, &vouts],
		).await?;
		let mut out = std::collections::HashSet::with_capacity(rows.len());
		for r in rows {
			let vout = u32::try_from(r.get::<_, i32>(1))
				.map_err(|_| StoreError::Corrupt(format!("negative batch vout {}", r.get::<_, i32>(1))))?;
			out.insert((r.get::<_, i64>(0), vout));
		}
		Ok(out)
	}

	/// The offboard outputs of the participations `ids` that may be unlocked
	/// now: the participation released, at the attempt and in the round the
	/// output is of, that round final, and no final transaction of the
	/// watcher's spending the output; with each participation's offboard
	/// outputs that may be unlocked later (its round not final yet, or its
	/// participation not released yet) counted, by participation. The
	/// unlock lane reads only these, so it costs what was released, never
	/// the history.
	pub async fn offboards_to_unlock(&self, ids: &[[u8; 32]])
		-> Result<(Vec<super::rounds::OffboardRow>, std::collections::HashMap<[u8; 32], u64>), StoreError>
	{
		let conn = self.conn().await?;
		let ids: Vec<Vec<u8>> = ids.iter().map(|i| i.to_vec()).collect();
		let rows = conn.query(
			&format!("SELECT o.round_id, o.vout, o.participation_id, o.output_idx, o.attempt, o.value,
			   r.state = 'final' AND p.state = 'released' AND p.attempt = o.attempt AND p.round_id = o.round_id
			 FROM participation p JOIN round_offboard o ON o.participation_id = p.participation_id
			 JOIN round r ON r.round_id = o.round_id
			 WHERE p.participation_id = ANY($1) AND r.state <> 'lost' AND p.state IN ('issued', 'released') AND NOT {}
			 ORDER BY o.round_id, o.vout", spent_final("r.txid", "o.vout")),
			&[&ids],
		).await?;
		let mut now = vec![];
		let mut later: std::collections::HashMap<[u8; 32], u64> = std::collections::HashMap::new();
		for r in &rows {
			let o = super::rounds::OffboardRow {
				round_id: r.get(0),
				vout: r.get::<_, i32>(1) as u32,
				participation_id: array32(r.get(2), "participation id")?,
				output_idx: r.get::<_, i16>(3) as u16,
				attempt: r.get::<_, i32>(4) as u32,
				value: r.get::<_, i64>(5) as u64,
			};
			if r.get::<_, bool>(6) {
				now.push(o);
			} else {
				*later.entry(o.participation_id).or_default() += 1;
			}
		}
		Ok((now, later))
	}

	/// The participations released whose offboard outputs in a final round
	/// no final transaction of the watcher's spends: what the unlock lane
	/// takes over when it starts.
	pub async fn released_with_offboards_open(&self) -> Result<Vec<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!("SELECT DISTINCT o.participation_id FROM round_offboard o JOIN round r ON r.round_id = o.round_id
			 JOIN participation p ON p.participation_id = o.participation_id
			 WHERE r.state = 'final' AND p.state = 'released' AND p.attempt = o.attempt AND p.round_id = o.round_id AND NOT {}",
				spent_final("r.txid", "o.vout")),
			&[],
		).await?;
		rows.iter().map(|r| array32(r.get(0), "participation id")).collect()
	}

	/// The offboard outputs of final rounds whose participation is released,
	/// expired or void and that no final transaction of the watcher's
	/// spends: those that may still be unlocked or reclaimed.
	pub async fn offboards_pending(&self) -> Result<Vec<super::rounds::OffboardRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!("SELECT o.round_id, o.vout, o.participation_id, o.output_idx, o.attempt, o.value
			 FROM round_offboard o JOIN round r ON r.round_id = o.round_id
			 JOIN participation p ON p.participation_id = o.participation_id
			 WHERE r.state = 'final' AND p.state IN ('released', 'expired', 'void') AND NOT {}
			 ORDER BY o.round_id, o.vout", spent_final("r.txid", "o.vout")),
			&[],
		).await?;
		rows.iter().map(|r| Ok(super::rounds::OffboardRow {
			round_id: r.get(0),
			vout: r.get::<_, i32>(1) as u32,
			participation_id: array32(r.get(2), "participation id")?,
			output_idx: r.get::<_, i16>(3) as u16,
			attempt: r.get::<_, i32>(4) as u32,
			value: r.get::<_, i64>(5) as u64,
		})).collect()
	}
}
