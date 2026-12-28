//! The on-chain wallet's keys and coins.

use std::collections::{BTreeMap, HashMap};

use tokio_postgres::GenericClient;

use super::{array32, Store, StoreError};

/// Single-snapshot read of unspent in-chain wallet totals plus only the coins
/// whose holding block falls outside a verified steady finality horizon.
#[derive(Debug, Clone)]
pub struct WalletSteadySnapshot {
	/// `(sum_value_u128, coin_count)` across all unspent in-chain coins
	/// (`spent_by IS NULL AND found_in IS NOT NULL`) for the requested assets.
	pub totals: BTreeMap<[u8; 32], (u128, usize)>,
	/// Unspent in-chain coins whose `found_in` block lies outside the horizon
	/// (`height > ref_height OR anchor_height > max_anchor_height`).
	pub unfinal_coins: Vec<BalanceCoin>,
	/// Pending watcher change coins for the requested assets (populated only
	/// when `include_pending` is true and `assets` is `Some`).
	pub pending_change: Vec<(WalletCoin, u32)>,
}

/// Lightweight projection of an unspent in-chain wallet coin used for balance
/// and coverage checks without joining `wallet_key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BalanceCoin {
	pub txid: [u8; 32],
	pub vout: u32,
	pub asset: [u8; 32],
	pub value: u64,
	pub script_pubkey: Vec<u8>,
}

/// A coin of the wallet's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletCoin {
	pub txid: [u8; 32],
	pub vout: u32,
	pub asset: [u8; 32],
	pub value: u64,
	pub script_pubkey: Vec<u8>,
	/// The derivation chain and index of the key that owns it.
	pub chain: u8,
	pub index: u32,
	/// Whether its transaction is in a block of the active chain.
	pub in_chain: bool,
	pub spent_by: Option<[u8; 32]>,
}

/// An output paying the wallet that it would not take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletRefusal {
	pub txid: [u8; 32],
	pub vout: u32,
	pub reason: String,
}

fn coin(r: &tokio_postgres::Row) -> Result<WalletCoin, StoreError> {
	let value: i64 = r.get(3);
	let spent: Option<Vec<u8>> = r.get(8);
	Ok(WalletCoin {
		txid: array32(r.get(0), "txid")?,
		vout: r.get::<_, i32>(1) as u32,
		asset: array32(r.get(2), "asset")?,
		value: value as u64,
		script_pubkey: r.get(4),
		chain: r.get::<_, i16>(5) as u8,
		index: r.get::<_, i32>(6) as u32,
		in_chain: r.get(7),
		spent_by: spent.map(|s| array32(s, "spending txid")).transpose()?,
	})
}

fn balance_coin(r: &tokio_postgres::Row) -> Result<BalanceCoin, StoreError> {
	let vout: i32 = r.get(1);
	let vout = u32::try_from(vout).map_err(|_| StoreError::Corrupt(format!("negative wallet coin vout {}", vout)))?;
	let value: i64 = r.get(3);
	let value = u64::try_from(value).map_err(|_| StoreError::Corrupt(format!("negative wallet coin value {}", value)))?;
	Ok(BalanceCoin {
		txid: array32(r.get(0), "txid")?,
		vout,
		asset: array32(r.get(2), "asset")?,
		value,
		script_pubkey: r.get(4),
	})
}

fn parse_u64_sum(text: &str) -> Result<u64, StoreError> {
	if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
		return Ok(text.parse::<u64>().unwrap_or(u64::MAX));
	}
	Err(StoreError::Corrupt(format!("wallet sum {:?}", text)))
}

fn parse_u128_sum(text: &str) -> Result<u128, StoreError> {
	if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
		return Ok(text.parse::<u128>().unwrap_or(u128::MAX));
	}
	Err(StoreError::Corrupt(format!("wallet sum {:?}", text)))
}

const COIN_QUERY: &str = "SELECT c.txid, c.vout, c.asset, c.value, c.script_pubkey, k.chain, k.idx, c.found_in IS NOT NULL, c.spent_by
	FROM wallet_coin c JOIN wallet_key k ON k.script_pubkey = c.script_pubkey";

impl Store {
	/// Records the script of key `index` on derivation chain `chain` as
	/// handed out. Recording it again changes nothing.
	pub async fn add_wallet_key(&self, chain: u8, index: u32, script_pubkey: &[u8]) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		conn.execute(
			"INSERT INTO wallet_key (chain, idx, script_pubkey) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
			&[&(chain as i16), &(index as i32), &script_pubkey],
		).await?;
		Ok(())
	}

	/// The next index not yet handed out on derivation chain `chain`.
	pub async fn next_wallet_index(&self, chain: u8) -> Result<u32, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_one("SELECT coalesce(max(idx) + 1, 0) FROM wallet_key WHERE chain = $1", &[&(chain as i16)]).await?;
		Ok(r.get::<_, i32>(0) as u32)
	}

	/// The wallet's coins not spent by any transaction it built, of `asset`
	/// or of every asset, in the active chain or not.
	pub async fn wallet_coins(&self, asset: Option<&[u8; 32]>) -> Result<Vec<WalletCoin>, StoreError> {
		let conn = self.conn().await?;
		let rows = match asset {
			Some(a) => conn.query(&format!("{} WHERE c.spent_by IS NULL AND c.asset = $1 ORDER BY c.value DESC", COIN_QUERY), &[&&a[..]]).await?,
			None => conn.query(&format!("{} WHERE c.spent_by IS NULL ORDER BY c.asset, c.value DESC", COIN_QUERY), &[]).await?,
		};
		rows.iter().map(coin).collect()
	}

	/// Total unspent in-chain value held by the wallet per asset, without
	/// joining `wallet_key` (`wallet_coin.script_pubkey` references `wallet_key`).
	pub async fn wallet_holdings(&self) -> Result<BTreeMap<[u8; 32], u64>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT asset, SUM(value)::TEXT FROM wallet_coin WHERE spent_by IS NULL AND found_in IS NOT NULL GROUP BY asset",
			&[],
		).await?;
		let mut out = BTreeMap::new();
		for r in &rows {
			let asset = array32(r.get(0), "asset")?;
			let total: String = r.get(1);
			out.insert(asset, parse_u64_sum(&total)?);
		}
		Ok(out)
	}

	/// Total unspent in-chain value held by the wallet for one `asset`.
	pub async fn wallet_holdings_of(&self, asset: &[u8; 32]) -> Result<u64, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_one(
			"SELECT COALESCE(SUM(value), 0)::TEXT FROM wallet_coin WHERE spent_by IS NULL AND found_in IS NOT NULL AND asset = $1",
			&[&&asset[..]],
		).await?;
		let total: String = r.get(0);
		parse_u64_sum(&total)
	}

	/// Total unspent value of `asset` in the wallet, whether in a block or pending.
	pub async fn wallet_unspent_sum(&self, asset: &[u8; 32]) -> Result<u64, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_one(
			"SELECT COALESCE(SUM(value), 0)::TEXT FROM wallet_coin WHERE spent_by IS NULL AND asset = $1",
			&[&&asset[..]],
		).await?;
		let total: String = r.get(0);
		parse_u64_sum(&total)
	}

	/// Single-snapshot (`REPEATABLE READ`) read of wallet totals + only the
	/// unspent coins in blocks outside `(ref_height, max_anchor_height)` (and
	/// optionally pending watcher change for `assets`).
	///
	/// Verifies inside the same snapshot that `block(ref_height).hash == ref_hash`;
	/// returns `Ok(None)` if not (e.g. a concurrent reorg moved the tip).
	pub async fn wallet_steady_snapshot(
		&self,
		ref_height: u64,
		ref_hash: &[u8; 32],
		max_anchor_height: u64,
		assets: Option<&[[u8; 32]]>,
		include_pending: bool,
	) -> Result<Option<WalletSteadySnapshot>, StoreError> {
		if let Some([]) = assets {
			return Ok(Some(WalletSteadySnapshot {
				totals: BTreeMap::new(),
				unfinal_coins: vec![],
				pending_change: vec![],
			}));
		}
		let (Ok(ref_h), Ok(max_a)) = (i64::try_from(ref_height), i64::try_from(max_anchor_height)) else {
			return Ok(None);
		};
		let mut conn = self.conn().await?;
		let tx = conn.build_transaction()
			.isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
			.read_only(true)
			.start().await?;
		let ref_row = tx.query_opt("SELECT hash FROM block WHERE height = $1", &[&ref_h]).await?;
		let Some(ref_row) = ref_row else {
			return Ok(None);
		};
		if array32(ref_row.get(0), "block hash")? != *ref_hash {
			return Ok(None);
		}
		let outside_rows = tx.query(
			"SELECT hash FROM block WHERE height > $1 OR anchor_height > $2",
			&[&ref_h, &max_a],
		).await?;
		let outside_hashes: Vec<Vec<u8>> = outside_rows.iter().map(|r| r.get(0)).collect();

		let total_rows = match assets {
			Some(list) => {
				let raw: Vec<&[u8]> = list.iter().map(|a| &a[..]).collect();
				tx.query(
					"SELECT asset, COALESCE(SUM(value), 0)::TEXT, COUNT(*)
					 FROM wallet_coin
					 WHERE spent_by IS NULL AND found_in IS NOT NULL AND asset = ANY($1)
					 GROUP BY asset",
					&[&raw],
				).await?
			},
			None => {
				tx.query(
					"SELECT asset, COALESCE(SUM(value), 0)::TEXT, COUNT(*)
					 FROM wallet_coin
					 WHERE spent_by IS NULL AND found_in IS NOT NULL
					 GROUP BY asset",
					&[],
				).await?
			},
		};
		let mut totals = BTreeMap::new();
		for r in &total_rows {
			let asset = array32(r.get(0), "asset")?;
			let sum_text: String = r.get(1);
			let count = usize::try_from(r.get::<_, i64>(2))
				.map_err(|_| StoreError::Corrupt("negative wallet coin count".into()))?;
			totals.insert(asset, (parse_u128_sum(&sum_text)?, count));
		}

		let unfinal_coins = if outside_hashes.is_empty() {
			vec![]
		} else {
			let rows = match assets {
				Some(list) => {
					let raw: Vec<&[u8]> = list.iter().map(|a| &a[..]).collect();
					tx.query(
						"SELECT c.txid, c.vout, c.asset, c.value, c.script_pubkey
						 FROM tx_block tb
						 JOIN wallet_coin c ON c.txid = tb.txid AND c.found_in = tb.block_hash
						 WHERE tb.block_hash = ANY($1) AND c.spent_by IS NULL AND c.asset = ANY($2)",
						&[&outside_hashes, &raw],
					).await?
				},
				None => {
					tx.query(
						"SELECT c.txid, c.vout, c.asset, c.value, c.script_pubkey
						 FROM tx_block tb
						 JOIN wallet_coin c ON c.txid = tb.txid AND c.found_in = tb.block_hash
						 WHERE tb.block_hash = ANY($1) AND c.spent_by IS NULL",
						&[&outside_hashes],
					).await?
				},
			};
			rows.iter().map(balance_coin).collect::<Result<Vec<_>, _>>()?
		};

		let pending_change = if include_pending {
			if let Some(list) = assets {
				pending_change_batch_on(&tx, list).await?
			} else {
				vec![]
			}
		} else {
			vec![]
		};

		tx.commit().await?;
		Ok(Some(WalletSteadySnapshot { totals, unfinal_coins, pending_change }))
	}

	/// Unspent in-chain coins for `assets` (or all assets when `None`),
	/// projected without joining `wallet_key`.
	pub async fn wallet_balance_coins(&self, assets: Option<&[[u8; 32]]>) -> Result<Vec<BalanceCoin>, StoreError> {
		if let Some([]) = assets {
			return Ok(vec![]);
		}
		let conn = self.conn().await?;
		let rows = match assets {
			Some(list) => {
				let raw: Vec<&[u8]> = list.iter().map(|a| &a[..]).collect();
				conn.query(
					"SELECT txid, vout, asset, value, script_pubkey FROM wallet_coin
					 WHERE spent_by IS NULL AND found_in IS NOT NULL AND asset = ANY($1)",
					&[&raw],
				).await?
			},
			None => {
				conn.query(
					"SELECT txid, vout, asset, value, script_pubkey FROM wallet_coin
					 WHERE spent_by IS NULL AND found_in IS NOT NULL",
					&[],
				).await?
			},
		};
		rows.iter().map(balance_coin).collect()
	}

	/// Up to `limit` largest unspent in-chain coins of `asset`, projected
	/// without joining `wallet_key`, ordered `(value DESC, txid DESC, vout DESC)`.
	pub async fn wallet_balance_coins_largest(&self, asset: &[u8; 32], limit: i64) -> Result<Vec<BalanceCoin>, StoreError> {
		if limit <= 0 {
			return Ok(vec![]);
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT txid, vout, asset, value, script_pubkey FROM wallet_coin
			 WHERE spent_by IS NULL AND found_in IS NOT NULL AND asset = $1
			 ORDER BY value DESC, txid DESC, vout DESC
			 LIMIT $2",
			&[&&asset[..], &limit],
		).await?;
		rows.iter().map(balance_coin).collect()
	}

	/// Up to `limit_per_asset` largest unspent in-chain coins for each asset in
	/// `assets`, read in one SQL statement without joining `wallet_key`.
	pub async fn wallet_balance_coins_largest_many(&self, assets: &[[u8; 32]], limit_per_asset: i64)
		-> Result<Vec<BalanceCoin>, StoreError>
	{
		if assets.is_empty() || limit_per_asset <= 0 {
			return Ok(vec![]);
		}
		let conn = self.conn().await?;
		let raw: Vec<&[u8]> = assets.iter().map(|a| &a[..]).collect();
		let rows = conn.query(
			"SELECT c.txid, c.vout, c.asset, c.value, c.script_pubkey
			 FROM (SELECT DISTINCT unnest($1::bytea[]) AS asset) AS a
			 CROSS JOIN LATERAL (
			   SELECT txid, vout, asset, value, script_pubkey
			   FROM wallet_coin
			   WHERE spent_by IS NULL AND found_in IS NOT NULL AND asset = a.asset
			   ORDER BY value DESC, txid DESC, vout DESC
			   LIMIT $2
			 ) c",
			&[&raw, &limit_per_asset],
		).await?;
		rows.iter().map(balance_coin).collect()
	}

	/// Up to `limit` smallest unspent in-chain coins of `asset` with
	/// `value >= min_value`, ordered `(value ASC, txid ASC, vout ASC)`.
	pub async fn wallet_coins_at_least(&self, asset: &[u8; 32], min_value: u64, limit: i64) -> Result<Vec<WalletCoin>, StoreError> {
		if limit <= 0 {
			return Ok(vec![]);
		}
		let Ok(min_v) = i64::try_from(min_value) else {
			return Ok(vec![]);
		};
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT c.txid, c.vout, c.asset, c.value, c.script_pubkey, k.chain, k.idx, true, c.spent_by
			 FROM (
			   SELECT txid, vout, asset, value, script_pubkey, spent_by
			   FROM wallet_coin
			   WHERE spent_by IS NULL AND found_in IS NOT NULL AND asset = $1 AND value >= $2
			   ORDER BY value ASC, txid ASC, vout ASC
			   LIMIT $3
			 ) c
			 JOIN wallet_key k ON k.script_pubkey = c.script_pubkey
			 ORDER BY c.value ASC, c.txid ASC, c.vout ASC",
			&[&&asset[..], &min_v, &limit],
		).await?;
		rows.iter().map(coin).collect()
	}

	/// Up to `limit` largest unspent in-chain coins of `asset`, ordered
	/// `(value DESC, txid DESC, vout DESC)`.
	pub async fn wallet_coins_largest(&self, asset: &[u8; 32], limit: i64) -> Result<Vec<WalletCoin>, StoreError> {
		if limit <= 0 {
			return Ok(vec![]);
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT c.txid, c.vout, c.asset, c.value, c.script_pubkey, k.chain, k.idx, true, c.spent_by
			 FROM (
			   SELECT txid, vout, asset, value, script_pubkey, spent_by
			   FROM wallet_coin
			   WHERE spent_by IS NULL AND found_in IS NOT NULL AND asset = $1
			   ORDER BY value DESC, txid DESC, vout DESC
			   LIMIT $2
			 ) c
			 JOIN wallet_key k ON k.script_pubkey = c.script_pubkey
			 ORDER BY c.value DESC, c.txid DESC, c.vout DESC",
			&[&&asset[..], &limit],
		).await?;
		rows.iter().map(coin).collect()
	}

	/// Up to `limit` unspent in-chain coins whose asset is not in `exclude_assets`.
	pub async fn wallet_unspent_candidates_limit(&self, exclude_assets: &[[u8; 32]], limit: i64) -> Result<Vec<WalletCoin>, StoreError> {
		if limit <= 0 {
			return Ok(vec![]);
		}
		let conn = self.conn().await?;
		let rows = if exclude_assets.is_empty() {
			conn.query(
				"SELECT c.txid, c.vout, c.asset, c.value, c.script_pubkey, k.chain, k.idx, true, c.spent_by
				 FROM (
				   SELECT txid, vout, asset, value, script_pubkey, spent_by
				   FROM wallet_coin
				   WHERE spent_by IS NULL AND found_in IS NOT NULL
				   LIMIT $1
				 ) c
				 JOIN wallet_key k ON k.script_pubkey = c.script_pubkey",
				&[&limit],
			).await?
		} else {
			let raw: Vec<&[u8]> = exclude_assets.iter().map(|a| &a[..]).collect();
			conn.query(
				"SELECT c.txid, c.vout, c.asset, c.value, c.script_pubkey, k.chain, k.idx, true, c.spent_by
				 FROM (
				   SELECT txid, vout, asset, value, script_pubkey, spent_by
				   FROM wallet_coin
				   WHERE spent_by IS NULL AND found_in IS NOT NULL AND NOT (asset = ANY($1))
				   LIMIT $2
				 ) c
				 JOIN wallet_key k ON k.script_pubkey = c.script_pubkey",
				&[&raw, &limit],
			).await?
		};
		rows.iter().map(coin).collect()
	}

	/// The wallet's coin at `txid:vout`, spent or not, if it is one.
	pub async fn wallet_coin_at(&self, txid: &[u8; 32], vout: u32) -> Result<Option<WalletCoin>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(&format!("{} WHERE c.txid = $1 AND c.vout = $2", COIN_QUERY), &[&&txid[..], &(vout as i32)]).await?;
		r.as_ref().map(coin).transpose()
	}

	/// Batched `spent_by` lookup on `wallet_coin`: returns `(txid, vout) -> spent_by`
	/// for every queried wallet coin that already has a non-NULL `spent_by`.
	pub async fn wallet_coin_spenders_batch(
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
			"SELECT DISTINCT c.txid, c.vout, c.spent_by
			 FROM unnest($1::bytea[], $2::int4[]) AS q(txid, vout)
			 JOIN wallet_coin c ON c.txid = q.txid AND c.vout = q.vout
			 WHERE c.spent_by IS NOT NULL",
			&[&txids, &vouts],
		).await?;
		let mut out = HashMap::with_capacity(rows.len());
		for r in rows {
			let txid = array32(r.get(0), "wallet_coin txid")?;
			let vout = u32::try_from(r.get::<_, i32>(1))
				.map_err(|_| StoreError::Corrupt("negative wallet_coin vout".into()))?;
			let spent_by = array32(r.get(2), "wallet_coin spent_by")?;
			out.insert((txid, vout), spent_by);
		}
		Ok(out)
	}

	/// The wallet's coins that `txid` pays, spent or not.
	pub async fn wallet_coins_of_tx(&self, txid: &[u8; 32]) -> Result<Vec<WalletCoin>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(&format!("{} WHERE c.txid = $1 ORDER BY c.vout", COIN_QUERY), &[&&txid[..]]).await?;
		rows.iter().map(coin).collect()
	}

	/// Marks `coins` spent by `txid`, all or none: a coin another
	/// transaction already took is refused.
	pub async fn spend_wallet_coins(&self, coins: &[([u8; 32], u32)], txid: &[u8; 32]) -> Result<bool, StoreError> {
		let mut conn = self.conn().await?;
		let tx = conn.transaction().await?;
		for (t, v) in coins {
			let n = tx.execute(
				"UPDATE wallet_coin SET spent_by = $3 WHERE txid = $1 AND vout = $2 AND spent_by IS NULL",
				&[&&t[..], &(*v as i32), &&txid[..]],
			).await?;
			if n != 1 {
				return Ok(false);
			}
		}
		tx.commit().await?;
		Ok(true)
	}

	/// Records the outputs of `tx`, a transaction of the watcher's the nursery
	/// holds, that pay the wallet: its change, spendable by the watcher's
	/// next transaction before any block holds it. A block that holds the
	/// transaction finds the coin there already.
	pub async fn record_pending_outputs(&self, tx: &elements::Transaction) -> Result<(), StoreError> {
		use elements::hashes::Hash;
		let conn = self.conn().await?;
		let txid = tx.txid().to_byte_array();
		for (vout, o) in tx.output.iter().enumerate() {
			let (asset, value) = match (o.asset.explicit(), o.value.explicit()) {
				(Some(a), Some(v)) if v > 0 && o.nonce.is_null() => (a.into_inner().to_byte_array(), v),
				_ => continue,
			};
			let value = i64::try_from(value).map_err(|_| StoreError::Corrupt(format!("value {}", value)))?;
			conn.execute(
				"INSERT INTO wallet_coin (txid, vout, asset, value, script_pubkey)
				 SELECT $1, $2, $3, $4, k.script_pubkey FROM wallet_key k WHERE k.script_pubkey = $5
				 ON CONFLICT (txid, vout) DO NOTHING",
				&[&&txid[..], &(vout as i32), &&asset[..], &value, &o.script_pubkey.as_bytes()],
			).await?;
		}
		Ok(())
	}

	/// The wallet's coins of `asset` that nothing spends whose transaction is
	/// the watcher's and pending in the nursery (in no block yet, or in one
	/// not final), each with how many of the watcher's transactions it rests
	/// on, its own included, whether or not a block holds them.
	pub async fn pending_change(&self, asset: &[u8; 32]) -> Result<Vec<(WalletCoin, u32)>, StoreError> {
		self.pending_change_batch(&[*asset]).await
	}

	/// Batched form of [`Self::pending_change`] across all requested `assets`,
	/// deduplicating ancestor-depth queries by `txid`.
	pub async fn pending_change_batch(&self, assets: &[[u8; 32]]) -> Result<Vec<(WalletCoin, u32)>, StoreError> {
		if assets.is_empty() {
			return Ok(vec![]);
		}
		let conn = self.conn().await?;
		pending_change_batch_on(&**conn, assets).await
	}

	/// Forgets the coins `txid` made that no block holds: the transaction
	/// can never confirm.
	pub async fn forget_pending_outputs(&self, txid: &[u8; 32]) -> Result<u64, StoreError> {
		let conn = self.conn().await?;
		Ok(conn.execute("DELETE FROM wallet_coin WHERE txid = $1 AND found_in IS NULL", &[&&txid[..]]).await?)
	}

	/// Frees the coins `txid` spent: the transaction will never confirm.
	pub async fn release_wallet_coins(&self, txid: &[u8; 32]) -> Result<u64, StoreError> {
		let conn = self.conn().await?;
		Ok(conn.execute("UPDATE wallet_coin SET spent_by = NULL WHERE spent_by = $1", &[&&txid[..]]).await?)
	}

	/// Returns `(txid, vout, spent_by)` for wallet coins marked `spent_by` a
	/// transaction not tracked in any server table (`round`, `nursery_tx`,
	/// `watcher_tx`, `distribution_return`, `watched_tx`, `tx_block`). Callers
	/// must still verify with the node (`unspent(..., true)`) before freeing,
	/// because spends such as `withdraw` or confirmed no-change spends are not
	/// recorded in those tables.
	pub async fn orphaned_wallet_coin_candidates(&self) -> Result<Vec<([u8; 32], u32, [u8; 32])>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT c.txid, c.vout, c.spent_by FROM wallet_coin c
			 WHERE c.spent_by IS NOT NULL
			   AND NOT EXISTS (SELECT 1 FROM round r WHERE r.txid = c.spent_by)
			   AND NOT EXISTS (SELECT 1 FROM nursery_tx n WHERE n.txid = c.spent_by)
			   AND NOT EXISTS (SELECT 1 FROM watcher_tx w WHERE w.txid = c.spent_by)
			   AND NOT EXISTS (SELECT 1 FROM distribution_return d WHERE d.txid = c.spent_by)
			   AND NOT EXISTS (SELECT 1 FROM watched_tx x WHERE x.txid = c.spent_by)
			   AND NOT EXISTS (SELECT 1 FROM tx_block b WHERE b.txid = c.spent_by)",
			&[],
		).await?;
		rows.iter().map(|r| {
			Ok((array32(r.get(0), "txid")?, r.get::<_, i32>(1) as u32, array32(r.get(2), "spent_by")?))
		}).collect()
	}

	/// Clears `spent_by` on a single wallet coin only if it still matches
	/// `expected_spent_by` (guarding against concurrent reservations).
	pub async fn release_wallet_coin_if_spent_by(&self, txid: &[u8; 32], vout: u32, expected_spent_by: &[u8; 32]) -> Result<bool, StoreError> {
		let conn = self.conn().await?;
		let n = conn.execute(
			"UPDATE wallet_coin SET spent_by = NULL WHERE txid = $1 AND vout = $2 AND spent_by = $3",
			&[&&txid[..], &(vout as i32), &&expected_spent_by[..]],
		).await?;
		Ok(n == 1)
	}

	/// The outputs paying the wallet that it refused.
	pub async fn wallet_refusals(&self) -> Result<Vec<WalletRefusal>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT txid, vout, reason FROM wallet_refused ORDER BY seen_at", &[]).await?;
		rows.iter().map(|r| Ok(WalletRefusal {
			txid: array32(r.get(0), "txid")?, vout: r.get::<_, i32>(1) as u32, reason: r.get(2),
		})).collect()
	}

	/// Every round's connector asset.
	pub async fn connector_assets(&self) -> Result<std::collections::HashSet<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT connector_asset FROM connector_output", &[]).await?;
		rows.iter().map(|r| super::array32(r.get(0), "connector asset")).collect()
	}

	/// Which of `tokens` already name a batch of some round, whatever that
	/// round's state: a token is a function of its issuing coin's outpoint,
	/// so a coin whose token names a batch never issues again (a retired or
	/// lost round's issuing coin, freed again, would issue the same token).
	pub async fn tokens_naming_batches(&self, tokens: &[[u8; 32]]) -> Result<std::collections::HashSet<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let list: Vec<&[u8]> = tokens.iter().map(|t| &t[..]).collect();
		let rows = conn.query("SELECT DISTINCT token FROM batch WHERE token = ANY($1)", &[&list]).await?;
		rows.iter().map(|r| super::array32(r.get(0), "token")).collect()
	}
}

async fn pending_change_batch_on<C: GenericClient>(
	conn: &C,
	assets: &[[u8; 32]],
) -> Result<Vec<(WalletCoin, u32)>, StoreError> {
	if assets.is_empty() {
		return Ok(vec![]);
	}
	let raw: Vec<&[u8]> = assets.iter().map(|a| &a[..]).collect();
	let rows = conn.query(
		&format!("{} JOIN watcher_tx w ON w.txid = c.txid JOIN nursery_tx n ON n.txid = c.txid
			WHERE c.spent_by IS NULL AND c.asset = ANY($1) AND n.state = 'pending'
			ORDER BY c.value DESC", COIN_QUERY),
		&[&raw],
	).await?;
	let mut depths: HashMap<[u8; 32], u32> = HashMap::new();
	let mut out = Vec::with_capacity(rows.len());
	for r in &rows {
		let c = coin(r)?;
		let depth = if let Some(&d) = depths.get(&c.txid) {
			d
		} else {
			let row = conn.query_one(
				"WITH RECURSIVE anc(txid, d) AS (
				   SELECT $1::bytea, 0
				   UNION
				   SELECT wi.prev_txid, anc.d + 1 FROM anc
				   JOIN watcher_input wi ON wi.txid = anc.txid
				   JOIN nursery_tx n ON n.txid = wi.prev_txid AND n.state = 'pending'
				   WHERE anc.d < 50 AND NOT EXISTS (SELECT 1 FROM tx_block t WHERE t.txid = wi.prev_txid))
				 SELECT count(DISTINCT txid) FROM anc",
				&[&&c.txid[..]],
			).await?;
			let d = row.get::<_, i64>(0) as u32;
			depths.insert(c.txid, d);
			d
		};
		out.push((c, depth));
	}
	Ok(out)
}
