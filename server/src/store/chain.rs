//! The chain as the finality service follows it: the active chain's blocks,
//! the watched transactions they hold, and what a scan of each block found.
//!
//! A block is connected in one database transaction with everything its scan
//! found, and disconnected in one with everything that rested on it, so a
//! crash between two blocks leaves the record whole and the next pass picks
//! up where it stopped.

use super::{array32, Store, StoreError};

/// One block of the active chain, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockRow {
	pub hash: [u8; 32],
	pub height: u64,
	pub prev_hash: [u8; 32],
	pub anchor_height: u64,
	pub anchor_hash: [u8; 32],
	pub median_time: u64,
	pub certified: bool,
}

/// One output a scan saw.
#[derive(Debug, Clone)]
pub struct ScannedOutput {
	pub txid: [u8; 32],
	pub vout: u32,
	pub script_pubkey: Vec<u8>,
	/// Asset and value, when both are explicit and the nonce is empty; `None`
	/// for an output that hides either.
	pub explicit: Option<([u8; 32], u64)>,
}

/// What a scan of a block (or of the mempool) collects: every txid, every
/// output, every input's previous output.
#[derive(Debug, Clone, Default)]
pub struct Scan {
	pub txids: Vec<[u8; 32]>,
	pub outputs: Vec<ScannedOutput>,
	/// `(spent txid, spent vout, spending txid)` of every input.
	pub spends: Vec<([u8; 32], u32, [u8; 32])>,
}

impl Scan {
	pub fn add_tx(&mut self, tx: &elements::Transaction) {
		use elements::hashes::Hash;
		use sequentia_ext::TxOutExt;
		let txid = tx.txid().to_byte_array();
		self.txids.push(txid);
		for (i, o) in tx.output.iter().enumerate() {
			let explicit = match (o.is_explicit(), o.asset_amount()) {
				(true, Some(a)) => Some((a.asset.into_inner().to_byte_array(), a.amount)),
				_ => None,
			};
			self.outputs.push(ScannedOutput { txid, vout: i as u32, script_pubkey: o.script_pubkey.to_bytes(), explicit });
		}
		for i in &tx.input {
			if !i.is_coinbase() {
				self.spends.push((i.previous_output.txid.to_byte_array(), i.previous_output.vout, txid));
			}
		}
	}
}

const BLOCK_COLUMNS: &str = "hash, height, prev_hash, anchor_height, anchor_hash, median_time, certified";

fn block_row(r: &tokio_postgres::Row) -> Result<BlockRow, StoreError> {
	let n = |i: usize, what: &str| -> Result<u64, StoreError> {
		let v: i64 = r.get(i);
		u64::try_from(v).map_err(|_| StoreError::Corrupt(format!("{} {}", what, v)))
	};
	Ok(BlockRow {
		hash: array32(r.get(0), "block hash")?,
		height: n(1, "height")?,
		prev_hash: array32(r.get(2), "previous block hash")?,
		anchor_height: n(3, "anchor height")?,
		anchor_hash: array32(r.get(4), "anchor hash")?,
		median_time: n(5, "median time")?,
		certified: r.get(6),
	})
}

fn i64_of(v: u64) -> i64 {
	i64::try_from(v).expect("a chain height or time fits in i64")
}

/// The common table expressions, for a statement's `WITH`, that end in
/// `unfinal (txid)`: of the transactions `finals` selects (a query of one
/// column, `txid`), those not final as the store follows the chain. A
/// transaction is final when the lowest block of the followed chain that
/// holds it passes both tests: it is at or under the highest certified block
/// (when `$1`, a boolean, says certification is required), and the tip's
/// anchor is at least `$2` (the anchor depth) Bitcoin blocks above its own.
/// One in no block is not final.
///
/// The statement reads what can fail a test, not the whole history:
///
/// - The blocks that fail a test are those above the highest certified one
///   (every block, when none is) and those whose anchor is fewer than `$2`
///   under the tip's, found through `block (height)` and
///   `block (anchor_height)`. They are taken as one array first, so the
///   planner sizes what follows by its length.
/// - A transaction whose lowest block fails is held by one of those blocks,
///   so the candidates are what they hold (`tx_block (block_hash)`). Each
///   one's lowest block is then looked up over all its blocks, through
///   `tx_block`'s key: a transaction also held by a lower block that passes
///   is final.
/// - A transaction in no block is one of `tx_unblocked`: the triggers of
///   schema step 53 write there, in the same transaction, every transaction
///   a block's disconnection takes out of the chain (a rollback cascades to
///   `tx_block`, whose foreign key names only stored blocks) and every one
///   written final while no block holds it, whichever code path writes it.
///   So the transactions of `finals` in no block are those of
///   `tx_unblocked` that are in `finals` and in no block now, read through
///   the indexes of the finals, rather than every final transaction there
///   is ([`Store::prune_unblocked`] keeps it short).
///
pub(super) fn unfinal_with(finals: &str) -> String {
	format!(
		"tip AS (SELECT anchor_height AS a FROM block ORDER BY height DESC LIMIT 1),
		 cert AS (SELECT CASE WHEN $3::bigint IS NOT NULL THEN $3::bigint
		                      ELSE (SELECT height FROM block WHERE certified = true ORDER BY height DESC LIMIT 1) END AS h),
		 near AS (SELECT DISTINCT t.txid FROM tx_block t WHERE t.block_hash = ANY (ARRAY(
		           SELECT hash FROM block WHERE $1 AND height > coalesce((SELECT h FROM cert), -1)
		           UNION ALL SELECT hash FROM block WHERE anchor_height > (SELECT a FROM tip) - $2))),
		 loc AS (SELECT near.txid, l.height, l.anchor_height FROM near, LATERAL (
		           SELECT b.height, b.anchor_height FROM tx_block t JOIN block b ON b.hash = t.block_hash
		           WHERE t.txid = near.txid ORDER BY b.height LIMIT 1) l),
		 unfinal AS (SELECT loc.txid FROM loc, tip, cert
		             WHERE ((NOT $1 OR loc.height <= cert.h) AND GREATEST(tip.a - loc.anchor_height, 0) >= $2) IS NOT TRUE
		             UNION ALL
		             SELECT u.txid FROM (SELECT DISTINCT txid FROM tx_unblocked) u
		             WHERE u.txid IN ({}) AND NOT EXISTS (SELECT 1 FROM tx_block t WHERE t.txid = u.txid))",
		finals,
	)
}

/// Records what `scan` found inside `tx`: sightings of Arca scripts and of
/// the nodes and entries of every batch, and spends of watched outpoints,
/// `seen_in` the mempool or a block.
async fn record_scan(tx: &tokio_postgres::Transaction<'_>, scan: &Scan, seen_in: &str) -> Result<(), StoreError> {
	let txids: Vec<Vec<u8>> = scan.outputs.iter().map(|o| o.txid.to_vec()).collect();
	let vouts: Vec<i32> = scan.outputs.iter().map(|o| o.vout as i32).collect();
	let scripts: Vec<Vec<u8>> = scan.outputs.iter().map(|o| o.script_pubkey.clone()).collect();
	let assets: Vec<Option<Vec<u8>>> = scan.outputs.iter().map(|o| o.explicit.map(|(a, _)| a.to_vec())).collect();
	let values: Vec<Option<i64>> = scan.outputs.iter().map(|o| o.explicit.and_then(|(_, v)| i64::try_from(v).ok())).collect();
	// Only record a sighting when the output is explicit and matches the
	// expected asset and value for the watched script, so third-party dust or
	// wrong-asset sends to public leaf scripts cannot freeze coins or strand
	// held rounds.
	tx.execute(
		"INSERT INTO script_sighting (script_pubkey, txid, vout, seen_in)
		 SELECT o.s, o.t, o.v, $6
		 FROM unnest($1::bytea[], $2::bytea[], $3::int4[], $4::bytea[], $5::int8[]) AS o(s, t, v, asset, val)
		 JOIN arca_script a ON a.script_pubkey = o.s
		 LEFT JOIN leaf l ON l.leaf_id = a.leaf_id
		 WHERE o.asset IS NOT NULL AND o.val IS NOT NULL AND o.val > 0
		   AND (
		     (a.kind IN ('leaf', 'board') AND l.leaf_id IS NOT NULL AND o.asset = l.asset AND o.val = l.value)
		     OR (a.kind = 'checkpoint' AND l.leaf_id IS NOT NULL AND o.asset = l.asset
		         AND EXISTS (SELECT 1 FROM transfer_input ti WHERE ti.leaf_id = a.leaf_id AND ti.checkpoint_value = o.val))
		     OR a.kind = 'connector'
		   )
		 ON CONFLICT (script_pubkey, txid, vout) DO UPDATE SET seen_in = 'block'
		 WHERE EXCLUDED.seen_in = 'block'",
		&[&scripts, &txids, &vouts, &assets, &values, &seen_in],
	).await?;
	tx.execute(
		"INSERT INTO tree_sighting (script_pubkey, txid, vout, seen_in)
		 SELECT o.s, o.t, o.v, $4 FROM unnest($1::bytea[], $2::bytea[], $3::int4[]) AS o(s, t, v)
		 JOIN tree_script a ON a.script_pubkey = o.s
		 ON CONFLICT (script_pubkey, txid, vout) DO UPDATE SET seen_in = 'block'
		 WHERE EXCLUDED.seen_in = 'block'",
		&[&scripts, &txids, &vouts, &seen_in],
	).await?;
	let prev_txids: Vec<Vec<u8>> = scan.spends.iter().map(|(t, _, _)| t.to_vec()).collect();
	let prev_vouts: Vec<i32> = scan.spends.iter().map(|(_, v, _)| *v as i32).collect();
	let spenders: Vec<Vec<u8>> = scan.spends.iter().map(|(_, _, s)| s.to_vec()).collect();
	// A spend seen in a block replaces one seen in the mempool, and its
	// spender is watched, so the finality service can say whether the spend
	// is final.
	let in_block = seen_in == "block";
	let spent = tx.query(
		"UPDATE watched_outpoint w SET spent_by = s.by, spent_at = now()
		 FROM unnest($1::bytea[], $2::int4[], $3::bytea[]) AS s(t, v, by)
		 WHERE w.txid = s.t AND w.vout = s.v AND (w.spent_by IS NULL OR ($4 AND w.spent_by <> s.by))
		 RETURNING s.by",
		&[&prev_txids, &prev_vouts, &spenders, &in_block],
	).await?;
	if in_block {
		for r in spent {
			let by: Vec<u8> = r.get(0);
			tx.execute("INSERT INTO watched_tx (txid, kind) VALUES ($1, 'spend') ON CONFLICT DO NOTHING", &[&by]).await?;
		}
		// The wallet's own coins, spent in a block by whatever spent them.
		tx.execute(
			"UPDATE wallet_coin c SET spent_by = s.by
			 FROM unnest($1::bytea[], $2::int4[], $3::bytea[]) AS s(t, v, by)
			 WHERE c.txid = s.t AND c.vout = s.v AND c.spent_by IS DISTINCT FROM s.by",
			&[&prev_txids, &prev_vouts, &spenders],
		).await?;
	}
	Ok(())
}

/// Records the wallet's coins a block holds: each explicit output paying one
/// of the wallet's scripts becomes a coin (again, if its transaction returns
/// in another block after a rollback), its transaction watched so the
/// finality service can say when the coin is final. An output paying the
/// wallet that hides its asset or value is refused, and recorded as refused:
/// the server is transparent at its boundary.
async fn record_wallet_coins(tx: &tokio_postgres::Transaction<'_>, scan: &Scan, block: &[u8; 32]) -> Result<(), StoreError> {
	let scripts: Vec<Vec<u8>> = scan.outputs.iter().map(|o| o.script_pubkey.clone()).collect();
	let ours = tx.query("SELECT script_pubkey FROM wallet_key WHERE script_pubkey = ANY($1)", &[&scripts]).await?;
	if ours.is_empty() {
		return Ok(());
	}
	let ours: std::collections::HashSet<Vec<u8>> = ours.iter().map(|r| r.get(0)).collect();
	for o in scan.outputs.iter().filter(|o| ours.contains(&o.script_pubkey)) {
		match o.explicit {
			Some((asset, value)) if value > 0 => {
				let value = i64::try_from(value).map_err(|_| StoreError::Corrupt(format!("value {}", value)))?;
				tx.execute(
					"INSERT INTO wallet_coin (txid, vout, asset, value, script_pubkey, found_in)
					 VALUES ($1, $2, $3, $4, $5, $6)
					 ON CONFLICT (txid, vout) DO UPDATE SET found_in = EXCLUDED.found_in",
					&[&&o.txid[..], &(o.vout as i32), &&asset[..], &value, &o.script_pubkey, &&block[..]],
				).await?;
				tx.execute("INSERT INTO watched_tx (txid, kind) VALUES ($1, 'wallet') ON CONFLICT DO NOTHING", &[&&o.txid[..]]).await?;
			},
			Some(_) => {},
			None => {
				tx.execute(
					"INSERT INTO wallet_refused (txid, vout, script_pubkey, reason) VALUES ($1, $2, $3, $4)
					 ON CONFLICT DO NOTHING",
					&[&&o.txid[..], &(o.vout as i32), &o.script_pubkey,
						&"blinded: the server takes explicit coins only"],
				).await?;
			},
		}
	}
	Ok(())
}

impl Store {
	/// The highest block of the followed chain.
	pub async fn tip_block(&self) -> Result<Option<BlockRow>, StoreError> {
		let conn = self.conn().await?;
		let row = conn.query_opt(&format!("SELECT {} FROM block ORDER BY height DESC LIMIT 1", BLOCK_COLUMNS), &[]).await?;
		row.as_ref().map(block_row).transpose()
	}

	/// The lowest height the store follows from.
	pub async fn lowest_block_height(&self) -> Result<Option<u64>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_one("SELECT min(height) FROM block", &[]).await?;
		Ok(r.get::<_, Option<i64>>(0).map(|h| h as u64))
	}

	pub async fn block_by_hash(&self, hash: &[u8; 32]) -> Result<Option<BlockRow>, StoreError> {
		let conn = self.conn().await?;
		let row = conn.query_opt(&format!("SELECT {} FROM block WHERE hash = $1", BLOCK_COLUMNS), &[&&hash[..]]).await?;
		row.as_ref().map(block_row).transpose()
	}

	pub async fn block_at(&self, height: u64) -> Result<Option<BlockRow>, StoreError> {
		let conn = self.conn().await?;
		let row = conn.query_opt(&format!("SELECT {} FROM block WHERE height = $1", BLOCK_COLUMNS), &[&i64_of(height)]).await?;
		row.as_ref().map(block_row).transpose()
	}

	/// Connects `block` with what its scan found: the watched transactions it
	/// holds, the Arca scripts it pays, the watched outpoints it spends.
	pub async fn connect_block(&self, block: &BlockRow, scan: &Scan) -> Result<(), StoreError> {
		let mut conn = self.conn().await?;
		let tx = conn.transaction().await?;
		tx.execute(
			&format!("INSERT INTO block ({}) VALUES ($1, $2, $3, $4, $5, $6, $7)", BLOCK_COLUMNS),
			&[
				&&block.hash[..], &i64_of(block.height), &&block.prev_hash[..], &i64_of(block.anchor_height),
				&&block.anchor_hash[..], &i64_of(block.median_time), &block.certified,
			],
		).await?;
		// Coins first, so a coin created and spent in one block is found spent.
		record_wallet_coins(&tx, scan, &block.hash).await?;
		record_scan(&tx, scan, "block").await?;
		// Every watched transaction the block holds, those the scan has just
		// begun to watch included.
		let txids: Vec<Vec<u8>> = scan.txids.iter().map(|t| t.to_vec()).collect();
		tx.execute(
			"INSERT INTO tx_block (txid, block_hash) SELECT txid, $2 FROM watched_tx WHERE txid = ANY($1)
			 ON CONFLICT DO NOTHING",
			&[&txids, &&block.hash[..]],
		).await?;
		tx.execute("INSERT INTO chain_event (kind, height, hash) VALUES ('connected', $1, $2)",
			&[&i64_of(block.height), &&block.hash[..]]).await?;
		tx.commit().await?;
		Ok(())
	}

	/// Disconnects the block `hash`, which must be the tip, and returns the
	/// watched transactions it held, with what each was watched for.
	pub async fn disconnect_block(&self, hash: &[u8; 32]) -> Result<Vec<([u8; 32], String)>, StoreError> {
		let mut conn = self.conn().await?;
		let tx = conn.transaction().await?;
		let row = tx.query_opt(&format!("SELECT {} FROM block WHERE hash = $1 FOR UPDATE", BLOCK_COLUMNS), &[&&hash[..]]).await?;
		let block = match row {
			Some(r) => block_row(&r)?,
			None => return Err(StoreError::Corrupt("disconnecting a block that is not stored".into())),
		};
		let held = tx.query(
			"SELECT t.txid, w.kind FROM tx_block t JOIN watched_tx w ON w.txid = t.txid WHERE t.block_hash = $1",
			&[&&hash[..]],
		).await?;
		let held = held.iter().map(|r| Ok((array32(r.get(0), "txid")?, r.get::<_, String>(1)))).collect::<Result<Vec<_>, StoreError>>()?;
		let higher = tx.query_one("SELECT count(*) FROM block WHERE height > $1", &[&i64_of(block.height)]).await?;
		if higher.get::<_, i64>(0) != 0 {
			return Err(StoreError::Corrupt("disconnecting a block below the tip".into()));
		}
		tx.execute("DELETE FROM block WHERE hash = $1", &[&&hash[..]]).await?;
		tx.execute("INSERT INTO chain_event (kind, height, hash) VALUES ('disconnected', $1, $2)",
			&[&i64_of(block.height), &&hash[..]]).await?;
		tx.commit().await?;
		Ok(held)
	}

	/// Sets whether the committee has certified the block `hash`.
	pub async fn set_certified(&self, hash: &[u8; 32], certified: bool) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		conn.execute("UPDATE block SET certified = $2 WHERE hash = $1", &[&&hash[..], &certified]).await?;
		Ok(())
	}

	/// The blocks at `from` and above not yet certified, lowest first.
	pub async fn uncertified_from(&self, from: u64) -> Result<Vec<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT hash FROM block WHERE height >= $1 AND NOT certified ORDER BY height",
			&[&i64_of(from)]).await?;
		rows.iter().map(|r| array32(r.get(0), "block hash")).collect()
	}

	/// The highest certified block at `height` or above, if any: a certified
	/// block certifies its ancestors too, since the chain cannot leave them
	/// without leaving it.
	pub async fn certified_at_or_above(&self, height: u64) -> Result<bool, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_one("SELECT EXISTS (SELECT 1 FROM block WHERE certified = true AND height >= $1)", &[&i64_of(height)]).await?;
		Ok(r.get(0))
	}

	/// [`Store::tx_location`] for each of `txids` at once: the lowest block
	/// of the followed chain holding each one that a block holds. One
	/// statement for any number of transactions.
	pub async fn tx_locations(&self, txids: &[[u8; 32]]) -> Result<std::collections::HashMap<[u8; 32], BlockRow>, StoreError> {
		if txids.is_empty() {
			return Ok(Default::default());
		}
		let conn = self.conn().await?;
		let columns = BLOCK_COLUMNS.split(", ").map(|c| format!("b.{}", c)).collect::<Vec<_>>().join(", ");
		let ids: Vec<&[u8]> = txids.iter().map(|t| &t[..]).collect();
		let rows = conn.query(
			&format!("SELECT DISTINCT ON (t.txid) {}, t.txid FROM block b JOIN tx_block t ON t.block_hash = b.hash
				WHERE t.txid = ANY($1) ORDER BY t.txid, b.height", columns),
			&[&ids],
		).await?;
		rows.iter().map(|r| Ok((array32(r.get(7), "txid")?, block_row(r)?))).collect()
	}

	/// For each transaction in `txids` recorded in `tx_block`, returns the
	/// median time of the parent of the lowest stored block holding it
	/// (falling back to the block's own median time when the parent is below
	/// the store's start height or genesis — conservative for BIP68 relative
	/// locktime since MTP is monotonically non-decreasing).
	pub async fn tx_parent_mtp_batch(&self, txids: &[[u8; 32]]) -> Result<std::collections::HashMap<[u8; 32], u64>, StoreError> {
		if txids.is_empty() {
			return Ok(Default::default());
		}
		let conn = self.conn().await?;
		let ids: Vec<&[u8]> = txids.iter().map(|t| &t[..]).collect();
		let rows = conn.query(
			"SELECT DISTINCT ON (t.txid) t.txid, COALESCE(p.median_time, b.median_time)
			 FROM tx_block t
			 JOIN block b ON b.hash = t.block_hash
			 LEFT JOIN block p ON p.hash = b.prev_hash
			 WHERE t.txid = ANY($1)
			 ORDER BY t.txid, b.height",
			&[&ids],
		).await?;
		rows.iter().map(|r| {
			let v: i64 = r.get(1);
			let mtp = u64::try_from(v).map_err(|_| StoreError::Corrupt(format!("median time {}", v)))?;
			Ok((array32(r.get(0), "txid")?, mtp))
		}).collect()
	}

	/// The height of the highest certified block the store follows, if any.
	pub async fn highest_certified(&self) -> Result<Option<u64>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt("SELECT height FROM block WHERE certified = true ORDER BY height DESC LIMIT 1", &[]).await?;
		Ok(r.map(|r| r.get::<_, i64>(0).max(0) as u64))
	}

	/// The highest block at `max_height` or below, and with `anchor_height` at
	/// `max_anchor` or below when given: `(height, hash)`.
	pub async fn highest_block_within(&self, max_height: u64, max_anchor: Option<u64>)
		-> Result<Option<(u64, [u8; 32])>, StoreError>
	{
		Ok(self.blocks_within_desc(max_height, max_anchor, 1).await?.into_iter().next())
	}

	/// Up to `limit` blocks at `max_height` or below (and `anchor_height` at
	/// `max_anchor` or below when given), ordered by height descending.
	pub async fn blocks_within_desc(&self, max_height: u64, max_anchor: Option<u64>, limit: usize)
		-> Result<Vec<(u64, [u8; 32])>, StoreError>
	{
		if limit == 0 {
			return Ok(vec![]);
		}
		let conn = self.conn().await?;
		let lim = i64::try_from(limit).unwrap_or(i64::MAX);
		let rows = match max_anchor {
			Some(a) => conn.query(
				"SELECT height, hash FROM block WHERE height <= $1 AND anchor_height <= $2 ORDER BY height DESC LIMIT $3",
				&[&i64_of(max_height), &i64_of(a), &lim],
			).await?,
			None => conn.query(
				"SELECT height, hash FROM block WHERE height <= $1 ORDER BY height DESC LIMIT $2",
				&[&i64_of(max_height), &lim],
			).await?,
		};
		rows.into_iter()
			.map(|r| Ok((r.get::<_, i64>(0) as u64, array32(r.get(1), "block hash")?)))
			.collect()
	}

	/// Watches `txid` for `kind`. Watching it again changes nothing.
	pub async fn watch_tx(&self, txid: &[u8; 32], kind: &str) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		conn.execute("INSERT INTO watched_tx (txid, kind) VALUES ($1, $2) ON CONFLICT DO NOTHING", &[&&txid[..], &kind]).await?;
		Ok(())
	}

	/// Records that the stored block `block` holds the watched `txid`.
	pub async fn record_tx_block(&self, txid: &[u8; 32], block: &[u8; 32]) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		conn.execute(
			"INSERT INTO tx_block (txid, block_hash) SELECT $1, $2
			 WHERE EXISTS (SELECT 1 FROM block WHERE hash = $2) AND EXISTS (SELECT 1 FROM watched_tx WHERE txid = $1)
			 ON CONFLICT DO NOTHING",
			&[&&txid[..], &&block[..]],
		).await?;
		Ok(())
	}

	/// The block of the followed chain that holds the watched `txid`.
	pub async fn tx_location(&self, txid: &[u8; 32]) -> Result<Option<BlockRow>, StoreError> {
		let conn = self.conn().await?;
		let columns = BLOCK_COLUMNS.split(", ").map(|c| format!("b.{}", c)).collect::<Vec<_>>().join(", ");
		let row = conn.query_opt(
			&format!("SELECT {} FROM block b JOIN tx_block t ON t.block_hash = b.hash WHERE t.txid = $1
				ORDER BY b.height LIMIT 1", columns),
			&[&&txid[..]],
		).await?;
		row.as_ref().map(block_row).transpose()
	}

	/// Records what a scan of the mempool found: sightings of Arca scripts
	/// and spends of watched outpoints.
	pub async fn record_mempool_scan(&self, scan: &Scan) -> Result<(), StoreError> {
		let mut conn = self.conn().await?;
		let tx = conn.transaction().await?;
		record_scan(&tx, scan, "mempool").await?;
		tx.commit().await?;
		Ok(())
	}

	/// Drops sightings that were seen only in the mempool whose transactions
	/// are no longer present in `live_txids` (evicted or replaced without
	/// confirming), and notifies affected batches via `watch_touch`. Confirmed
	/// sightings (`seen_in = 'block'`) and transactions recorded in `tx_block`
	/// are never removed.
	pub async fn prune_mempool_sightings(&self, live_txids: &[[u8; 32]]) -> Result<u64, StoreError> {
		let live: Vec<Vec<u8>> = live_txids.iter().map(|t| t.to_vec()).collect();
		let mut conn = self.conn().await?;
		let tx = conn.transaction().await?;
		let a_rows = tx.query(
			"WITH del AS (
			   DELETE FROM script_sighting s
			   WHERE s.seen_in = 'mempool'
			     AND NOT (s.txid = ANY($1::bytea[]))
			     AND NOT EXISTS (SELECT 1 FROM tx_block tb WHERE tb.txid = s.txid)
			   RETURNING s.script_pubkey
			 )
			 SELECT DISTINCT a.leaf_id FROM del d JOIN arca_script a ON a.script_pubkey = d.script_pubkey",
			&[&live],
		).await?;
		let a_leaves: Vec<Vec<u8>> = a_rows.iter().map(|r| r.get(0)).collect();
		if !a_leaves.is_empty() {
			tx.execute("SELECT watch_touch_leaves($1::bytea[])", &[&a_leaves]).await?;
		}
		let b = tx.execute(
			"WITH del AS (
			   DELETE FROM tree_sighting s
			   WHERE s.seen_in = 'mempool'
			     AND NOT (s.txid = ANY($1::bytea[]))
			     AND NOT EXISTS (SELECT 1 FROM tx_block tb WHERE tb.txid = s.txid)
			   RETURNING s.script_pubkey
			 )
			 INSERT INTO watch_touch (round_id, vout)
			 SELECT DISTINCT ts.round_id, ts.batch_vout FROM del d JOIN tree_script ts ON ts.script_pubkey = d.script_pubkey",
			&[&live],
		).await?;
		tx.commit().await?;
		Ok(a_leaves.len() as u64 + b)
	}

	/// Every connection and disconnection, in order: `(kind, height, hash)`.
	pub async fn chain_events(&self) -> Result<Vec<(String, u64, [u8; 32])>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT kind, height, hash FROM chain_event ORDER BY seq", &[]).await?;
		rows.iter().map(|r| Ok((r.get(0), r.get::<_, i64>(1) as u64, array32(r.get(2), "block hash")?))).collect()
	}

	/// Records the operator's connector script, which every round pays, so
	/// the chain is watched for it from now on.
	pub async fn watch_connector(&self, script_pubkey: &[u8]) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		conn.execute(
			"INSERT INTO arca_script (script_pubkey, kind, leaf_id) VALUES ($1, 'connector', $2) ON CONFLICT DO NOTHING",
			&[&script_pubkey, &&[0u8; 32][..]],
		).await?;
		Ok(())
	}

	/// The transactions seen paying the connector script `script_pubkey`, in
	/// a block or the mempool, that are not a round the database knows.
	pub async fn unknown_rounds(&self, script_pubkey: &[u8]) -> Result<Vec<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT DISTINCT s.txid FROM script_sighting s
			 WHERE s.script_pubkey = $1 AND NOT EXISTS (SELECT 1 FROM round r WHERE r.txid = s.txid)",
			&[&script_pubkey],
		).await?;
		rows.iter().map(|r| array32(r.get(0), "txid")).collect()
	}

	/// Each board output seen spent by a transaction the nursery does not
	/// hold: the board's record, its outpoint, the spender, and the
	/// checkpoint script of the transfer of the board the operator co-signed,
	/// if any. Such a spend is the owner's conversion, or the checkpoint of
	/// that transfer; anything else is a spend the database does not know.
	pub async fn board_spends_unbuilt(&self) -> Result<Vec<(Vec<u8>, [u8; 32], u32, [u8; 32], Option<Vec<u8>>)>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT b.record, b.txid, b.vout, w.spent_by,
			        (SELECT a.script_pubkey FROM arca_script a
			         JOIN transfer_input ti ON ti.leaf_id = a.leaf_id JOIN transfer t ON t.transfer_id = ti.transfer_id
			         WHERE a.leaf_id = b.leaf_id AND a.kind = 'checkpoint' AND t.state = 'signed' LIMIT 1)
			 FROM board b JOIN watched_outpoint w ON w.txid = b.txid AND w.vout = b.vout
			 WHERE w.spent_by IS NOT NULL AND NOT EXISTS (SELECT 1 FROM nursery_tx n WHERE n.txid = w.spent_by)",
			&[],
		).await?;
		rows.iter().map(|r| Ok((r.get(0), array32(r.get(1), "txid")?, r.get::<_, i32>(2) as u32, array32(r.get(3), "txid")?, r.get(4))))
			.collect()
	}
}

impl Store {
	/// Removes from `tx_unblocked` the transactions a block holds again and
	/// those nothing holds final (or credited) any more: what the passes of
	/// [`unfinal_with`] need not read. A row it removes can matter again only
	/// through a block's disconnection or a row written final, each of which
	/// writes a new one in its own transaction, which this statement's
	/// snapshot does not see and so does not remove.
	pub async fn prune_unblocked(&self) -> Result<u64, StoreError> {
		let conn = self.conn().await?;
		Ok(conn.execute(
			"DELETE FROM tx_unblocked u WHERE EXISTS (SELECT 1 FROM tx_block t WHERE t.txid = u.txid)
			 OR NOT (EXISTS (SELECT 1 FROM nursery_tx n WHERE n.txid = u.txid AND n.state = 'final')
			      OR EXISTS (SELECT 1 FROM round r WHERE r.txid = u.txid AND r.state = 'final')
			      OR EXISTS (SELECT 1 FROM board b WHERE b.txid = u.txid AND b.state = 'credited'))",
			&[],
		).await?)
	}
}
