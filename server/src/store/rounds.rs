//! Rounds: the transactions the operator built, their batches with every leaf
//! the tree builder took, their offboard outputs, and their connector output.

use std::collections::{HashMap, HashSet};
use super::coins::{insert_coin, NewCoin};
use super::{array32, hex, Store, StoreError};
use tokio_postgres::GenericClient;

/// Where a round stands. See the schema for each state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundState {
	Built,
	Broadcast,
	Final,
	Lost,
}

impl RoundState {
	pub fn as_str(self) -> &'static str {
		match self {
			RoundState::Built => "built",
			RoundState::Broadcast => "broadcast",
			RoundState::Final => "final",
			RoundState::Lost => "lost",
		}
	}

	fn sql_literal(self) -> &'static str {
		match self {
			RoundState::Built => "'built'",
			RoundState::Broadcast => "'broadcast'",
			RoundState::Final => "'final'",
			RoundState::Lost => "'lost'",
		}
	}

	pub(super) fn parse(s: &str) -> Result<RoundState, StoreError> {
		Ok(match s {
			"built" => RoundState::Built,
			"broadcast" => RoundState::Broadcast,
			"final" => RoundState::Final,
			"lost" => RoundState::Lost,
			other => return Err(StoreError::Corrupt(format!("round state {}", other))),
		})
	}
}

/// A round as the database holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundRow {
	pub round_id: i64,
	pub txid: [u8; 32],
	pub tx: Vec<u8>,
	pub state: RoundState,
	pub fee_asset: [u8; 32],
	pub fee: u64,
	pub created_mtp: u32,
	/// The tip's median time when the round was last found final; `None`
	/// while it is not final.
	pub final_mtp: Option<u32>,
	/// The connector output: its index, asset, value and the connector asset.
	pub connector_vout: u32,
	pub connector_asset: [u8; 32],
}

/// A leaf of a batch to record: its coin (pending, its record empty), its
/// place in the tree, the participation output it is, the parts the builder
/// took and the leaf record it gave.
#[derive(Debug, Clone)]
pub struct NewBatchLeaf {
	pub coin: NewCoin,
	pub idx: u32,
	pub participation_id: [u8; 32],
	pub output_idx: u16,
	pub attempt: u32,
	pub template: String,
	pub owner_key: [u8; 32],
	pub owner_nonce: [u8; 32],
	pub operator_nonce: [u8; 32],
	pub exit_delay_units: u16,
	pub value: u64,
	pub unlock_hash: [u8; 32],
	pub record: Vec<u8>,
}

/// A tree's reserve rule, as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredReserve {
	FeeRate { floor_per_kvb: u64, multiple: u64 },
	Fixed { node: u64, entry: u64 },
}

/// A batch: its output, its token and schedule, the builder's parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRow {
	pub round_id: i64,
	pub vout: u32,
	pub asset: [u8; 32],
	pub value: u64,
	pub token: [u8; 32],
	pub token_vout: u32,
	pub issuer: ([u8; 32], u32),
	/// The schedule, in arca-covenant's canonical encoding.
	pub schedule: Vec<u8>,
	pub burn: bool,
	pub radix: u16,
	pub reserve: StoredReserve,
	pub min_leaf: u64,
	/// A tree, or an accumulator batch (whose radix is 0).
	pub kind: arca_covenant::BatchKind,
	/// Whether its lowest nodes carry RECLAIM-D beside RECLAIM.
	pub delegated_reclaim: bool,
	/// For a batch without a sweep, its service horizon: the median time
	/// from which the operator collects it on the chain and co-signs no
	/// off-chain spend of a coin resting on it. `None` for a batch with a
	/// sweep.
	pub collect_mtp: Option<u32>,
}

/// A batch to record, with its leaves in tree order and the scripts of its
/// nodes and entries.
#[derive(Debug, Clone)]
pub struct NewBatch {
	pub batch: BatchRow,
	pub leaves: Vec<NewBatchLeaf>,
	pub scripts: Vec<super::NewTreeScript>,
}

/// A leaf of a batch, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchLeafRow {
	pub leaf_id: [u8; 32],
	pub round_id: i64,
	pub vout: u32,
	pub idx: u32,
	pub participation_id: [u8; 32],
	pub output_idx: u16,
	pub attempt: u32,
	pub template: String,
	pub owner_key: [u8; 32],
	pub owner_nonce: [u8; 32],
	pub operator_nonce: [u8; 32],
	pub exit_delay_units: u16,
	pub value: u64,
	pub unlock_hash: [u8; 32],
	/// The leaf's record: a tree leaf record, or an accumulator record in a
	/// batch of that kind.
	pub record: Vec<u8>,
	/// The kind of the leaf's batch.
	pub kind: arca_covenant::BatchKind,
}

/// An offboard output of a round, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffboardRow {
	pub round_id: i64,
	pub vout: u32,
	pub participation_id: [u8; 32],
	pub output_idx: u16,
	pub attempt: u32,
	/// The output's value: the destination's and the margin for its unlock.
	pub value: u64,
}

/// An offboard output a round pays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOffboard {
	pub vout: u32,
	pub participation_id: [u8; 32],
	pub output_idx: u16,
	pub attempt: u32,
	pub value: u64,
}

/// A round to record.
#[derive(Debug, Clone)]
pub struct NewRound {
	pub txid: [u8; 32],
	pub tx: Vec<u8>,
	pub fee_asset: [u8; 32],
	pub fee: u64,
	pub created_mtp: u32,
	/// The connector output: index, asset, value, and the connector asset.
	pub connector: (u32, [u8; 32], u64, [u8; 32]),
	pub batches: Vec<NewBatch>,
	pub offboards: Vec<NewOffboard>,
	/// Every participation the round runs, with the attempt it runs.
	pub participations: Vec<([u8; 32], u32)>,
	/// The latest entry of the signer's record the database knew when the
	/// round was built, its running hash, and the signer's signature over
	/// them when it gave one.
	pub signer_head: Option<(u64, [u8; 32], Option<[u8; 64]>)>,
	/// Each lost round whose participations it runs again, and the coin it
	/// spends that keeps the two apart.
	pub reruns: Vec<NewRerun>,
	/// Each on-chain order it fills, at its input.
	pub fills: Vec<NewRoundFill>,
	/// For a round of an issuer-operated asset, its mint at input 0.
	pub mint: Option<MintRow>,
	/// Whether the round is held unbroadcast until every participation in it
	/// has handed over its forfeits.
	pub held: bool,
}

/// A round's mint of an issuer-operated asset: the limiter coin it spends at
/// input 0, the limiter's state before and after, the age the input
/// declares, and the amount it reissues; the limiter's successor is output 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintRow {
	pub round_id: i64,
	pub asset: [u8; 32],
	pub coin: ([u8; 32], u32),
	pub minted: u64,
	pub elapsed: u16,
	pub age: u16,
	pub amount: u64,
	pub next_minted: u64,
	pub next_elapsed: u16,
}

/// An on-chain order a round fills: the covenant at input `k`, for the take
/// `participation_id` at `attempt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewRoundFill {
	pub k: u32,
	pub participation_id: [u8; 32],
	pub attempt: u32,
}

/// A lost round a round runs participations of again, and the coin of the
/// round's that keeps them apart: an input of the lost round that was still
/// unspent, or an output of a transaction descending from one that took an
/// input of it (`via`, the transaction that took it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRerun {
	pub replaces: i64,
	pub tie: ([u8; 32], u32),
	pub via: Option<[u8; 32]>,
}

/// Where a participation's outputs are in the round of its current attempt.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Placement {
	/// `(output index, leaf id, batch output index, index among the batch's leaves)`.
	pub leaves: Vec<(u16, [u8; 32], u32, u32)>,
	/// `(output index, the offboard output's index)`.
	pub offboards: Vec<(u16, u32)>,
}

fn i64_of(v: u64) -> Result<i64, StoreError> {
	i64::try_from(v).map_err(|_| StoreError::Corrupt(format!("amount {}", v)))
}

fn u64_of(v: i64, what: &str) -> Result<u64, StoreError> {
	u64::try_from(v).map_err(|_| StoreError::Corrupt(format!("{} {}", what, v)))
}

const ROUND_COLUMNS: &str = "r.round_id, r.txid, r.tx, r.state, r.fee_asset, r.fee, r.created_mtp, c.vout, c.connector_asset, r.final_mtp";

fn round_row(r: &tokio_postgres::Row) -> Result<RoundRow, StoreError> {
	Ok(RoundRow {
		round_id: r.get(0),
		txid: array32(r.get(1), "txid")?,
		tx: r.get(2),
		state: RoundState::parse(r.get(3))?,
		fee_asset: array32(r.get(4), "fee asset")?,
		fee: u64_of(r.get(5), "fee")?,
		created_mtp: r.get::<_, i64>(6) as u32,
		connector_vout: r.get::<_, i32>(7) as u32,
		connector_asset: array32(r.get(8), "connector asset")?,
		final_mtp: r.get::<_, Option<i64>>(9).map(|t| t as u32),
	})
}

const BATCH_COLUMNS: &str = "round_id, vout, asset, value, token, token_vout, issuer_txid, issuer_vout, schedule, burn, radix,
	reserve_kind, reserve_a, reserve_b, min_leaf, kind, delegated_reclaim, collect_mtp";

fn batch_kind(s: &str) -> Result<arca_covenant::BatchKind, StoreError> {
	arca_covenant::BatchKind::parse(s).ok_or_else(|| StoreError::Corrupt(format!("batch kind {}", s)))
}

fn mint_row(r: &tokio_postgres::Row) -> Result<MintRow, StoreError> {
	let n = |i: usize, what: &str| -> Result<u64, StoreError> {
		let v: i64 = r.get(i);
		u64::try_from(v).map_err(|_| StoreError::Corrupt(format!("{} {}", what, v)))
	};
	Ok(MintRow {
		round_id: r.get(0),
		asset: array32(r.get(1), "asset")?,
		coin: (array32(r.get(2), "coin txid")?, r.get::<_, i32>(3) as u32),
		minted: n(4, "minted")?,
		elapsed: r.get::<_, i32>(5) as u16,
		age: r.get::<_, i32>(6) as u16,
		amount: n(7, "amount")?,
		next_minted: n(8, "next minted")?,
		next_elapsed: r.get::<_, i32>(9) as u16,
	})
}

fn batch_row(r: &tokio_postgres::Row) -> Result<BatchRow, StoreError> {
	let (a, b) = (u64_of(r.get(12), "reserve")?, u64_of(r.get(13), "reserve")?);
	Ok(BatchRow {
		round_id: r.get(0),
		vout: r.get::<_, i32>(1) as u32,
		asset: array32(r.get(2), "asset")?,
		value: u64_of(r.get(3), "value")?,
		token: array32(r.get(4), "token")?,
		token_vout: r.get::<_, i32>(5) as u32,
		issuer: (array32(r.get(6), "issuer txid")?, r.get::<_, i32>(7) as u32),
		schedule: r.get(8),
		burn: r.get(9),
		radix: r.get::<_, i16>(10) as u16,
		reserve: match r.get::<_, &str>(11) {
			"fee_rate" => StoredReserve::FeeRate { floor_per_kvb: a, multiple: b },
			"fixed" => StoredReserve::Fixed { node: a, entry: b },
			other => return Err(StoreError::Corrupt(format!("reserve kind {}", other))),
		},
		min_leaf: u64_of(r.get(14), "min leaf")?,
		kind: batch_kind(r.get(15))?,
		collect_mtp: r.get::<_, Option<i64>>(17).map(|t| t as u32),
		delegated_reclaim: r.get(16),
	})
}

const LEAF_COLUMNS: &str = "leaf_id, round_id, vout, idx, participation_id, output_idx, attempt, template, owner_key, owner_nonce,
	operator_nonce, exit_delay_units, value, unlock_hash, record,
	(SELECT b.kind FROM batch b WHERE b.round_id = batch_leaf.round_id AND b.vout = batch_leaf.vout)";

fn batch_leaf_row(r: &tokio_postgres::Row) -> Result<BatchLeafRow, StoreError> {
	Ok(BatchLeafRow {
		leaf_id: array32(r.get(0), "leaf id")?,
		round_id: r.get(1),
		vout: r.get::<_, i32>(2) as u32,
		idx: r.get::<_, i32>(3) as u32,
		participation_id: array32(r.get(4), "participation id")?,
		output_idx: r.get::<_, i16>(5) as u16,
		attempt: r.get::<_, i32>(6) as u32,
		template: r.get(7),
		owner_key: array32(r.get(8), "owner key")?,
		owner_nonce: array32(r.get(9), "owner nonce")?,
		operator_nonce: array32(r.get(10), "operator nonce")?,
		exit_delay_units: r.get::<_, i32>(11) as u16,
		value: u64_of(r.get(12), "value")?,
		unlock_hash: array32(r.get(13), "unlock hash")?,
		record: r.get(14),
		kind: batch_kind(r.get(15))?,
	})
}

impl Store {
	/// The latest entry of the signer's record the database knew when round
	/// `round_id` was built, its running hash and the signer's signature over
	/// them; `None` for a round built before rounds kept it, and no
	/// signature for one built before they were signed.
	pub async fn round_signer_head(&self, round_id: i64) -> Result<Option<(u64, [u8; 32], Option<[u8; 64]>)>, StoreError> {
		let conn = self.conn().await?;
		let row = conn.query_opt("SELECT signer_entry, signer_hash, signer_sig FROM round WHERE round_id = $1", &[&round_id]).await?;
		match row.map(|r| (r.get::<_, Option<i64>>(0), r.get::<_, Option<Vec<u8>>>(1), r.get::<_, Option<Vec<u8>>>(2))) {
			Some((Some(n), Some(h), sig)) => Ok(Some((n as u64, super::array32(h, "signer hash")?,
				sig.map(|s| s.try_into().map_err(|_| StoreError::Corrupt("a signature of another length".into()))).transpose()?))),
			_ => Ok(None),
		}
	}

	/// Records a round, whole or not at all: the round (built), its connector
	/// output, each batch with each of its leaves as a pending coin (its
	/// script new to the server, its key owning no other leaf), each offboard
	/// output, and every participation it runs moved from pending to issued
	/// in it. A participation no longer pending at its attempt refuses the
	/// whole round. Returns the round's id.
	pub async fn insert_round(&self, r: &NewRound) -> Result<i64, StoreError> {
		self.insert_round_with_staker_fees(r, None).await
	}

	/// Like [`Self::insert_round`], atomically binding any staker fee accruals
	/// claimed under `staker_fee_claim` to `r.txid` in the same transaction.
	pub async fn insert_round_with_staker_fees(
		&self,
		r: &NewRound,
		staker_fee_claim: Option<(&[u8; 32], &[([u8; 32], u64)])>,
	) -> Result<i64, StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		super::coins::claim_keys(&t, r.batches.iter().flat_map(|b| b.leaves.iter().map(|l| l.coin.owner_key.to_vec())).collect()).await?;
		let row = t.query_one(
			"INSERT INTO round (txid, tx, state, fee_asset, fee, created_mtp, signer_entry, signer_hash, signer_sig, held)
			 VALUES ($1, $2, 'built', $3, $4, $5, $6, $7, $8, $9) RETURNING round_id",
			&[&&r.txid[..], &r.tx, &&r.fee_asset[..], &i64_of(r.fee)?, &(r.created_mtp as i64),
				&r.signer_head.map(|h| h.0 as i64), &r.signer_head.map(|h| h.1.to_vec()), &r.signer_head.and_then(|h| h.2).map(|s| s.to_vec()),
				&r.held],
		).await?;
		let round_id: i64 = row.get(0);
		let (cv, ca, cval, cm) = &r.connector;
		t.execute(
			"INSERT INTO connector_output (round_id, vout, asset, value, connector_asset) VALUES ($1, $2, $3, $4, $5)",
			&[&round_id, &(*cv as i32), &&ca[..], &i64_of(*cval)?, &&cm[..]],
		).await?;
		for (pid, attempt) in &r.participations {
			let n = t.execute(
				"UPDATE participation SET state = 'issued', round_id = $2, updated_at = now()
				 WHERE participation_id = $1 AND state = 'pending' AND attempt = $3",
				&[&&pid[..], &round_id, &(*attempt as i32)],
			).await?;
			if n != 1 {
				return Err(StoreError::Corrupt(format!("participation {} is no longer pending at attempt {}", hex(pid), attempt)));
			}
		}
		for b in &r.batches {
			let x = &b.batch;
			let (kind, a, bb) = match x.reserve {
				StoredReserve::FeeRate { floor_per_kvb, multiple } => ("fee_rate", floor_per_kvb, multiple),
				StoredReserve::Fixed { node, entry } => ("fixed", node, entry),
			};
			t.execute(
				"INSERT INTO batch (round_id, vout, asset, value, token, token_vout, issuer_txid, issuer_vout, schedule, burn,
				 radix, reserve_kind, reserve_a, reserve_b, min_leaf, kind, delegated_reclaim, collect_mtp)
				 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)",
				&[&round_id, &(x.vout as i32), &&x.asset[..], &i64_of(x.value)?, &&x.token[..], &(x.token_vout as i32),
					&&x.issuer.0[..], &(x.issuer.1 as i32), &x.schedule, &x.burn, &(x.radix as i16), &kind, &i64_of(a)?,
					&i64_of(bb)?, &i64_of(x.min_leaf)?, &x.kind.as_str(), &x.delegated_reclaim, &x.collect_mtp.map(|t| t as i64)],
			).await?;
			for sc in &b.scripts {
				t.execute(
					"INSERT INTO tree_script (script_pubkey, round_id, batch_vout, kind, level, idx, value)
					 VALUES ($1, $2, $3, $4, $5, $6, $7)",
					&[&sc.script_pubkey, &round_id, &(x.vout as i32), &sc.kind.as_str(), &sc.level, &(sc.idx as i32), &i64_of(sc.value)?],
				).await?;
			}
			for l in &b.leaves {
				insert_coin(&t, &l.coin).await?;
				t.execute(
					"INSERT INTO batch_leaf (leaf_id, round_id, vout, idx, participation_id, output_idx, attempt, template,
					 owner_key, owner_nonce, operator_nonce, exit_delay_units, value, unlock_hash, record)
					 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
					&[&&l.coin.leaf_id[..], &round_id, &(x.vout as i32), &(l.idx as i32), &&l.participation_id[..],
						&(l.output_idx as i16), &(l.attempt as i32), &l.template, &&l.owner_key[..], &&l.owner_nonce[..],
						&&l.operator_nonce[..], &(l.exit_delay_units as i32), &i64_of(l.value)?, &&l.unlock_hash[..], &l.record],
				).await?;
				t.execute(
					"UPDATE participation_output SET leaf_id = $3 WHERE participation_id = $1 AND idx = $2",
					&[&&l.participation_id[..], &(l.output_idx as i16), &&l.coin.leaf_id[..]],
				).await?;
			}
		}
		for o in &r.offboards {
			t.execute(
				"INSERT INTO round_offboard (round_id, vout, participation_id, output_idx, attempt, value) VALUES ($1, $2, $3, $4, $5, $6)",
				&[&round_id, &(o.vout as i32), &&o.participation_id[..], &(o.output_idx as i16), &(o.attempt as i32), &i64_of(o.value)?],
			).await?;
		}
		for x in &r.reruns {
			t.execute(
				"INSERT INTO round_rerun (round_id, replaces, tie_txid, tie_vout, via_txid) VALUES ($1, $2, $3, $4, $5)",
				&[&round_id, &x.replaces, &&x.tie.0[..], &(x.tie.1 as i32), &x.via.map(|v| v.to_vec())],
			).await?;
		}
		for f in &r.fills {
			t.execute(
				"INSERT INTO round_fill (round_id, k, participation_id, attempt) VALUES ($1, $2, $3, $4)",
				&[&round_id, &(f.k as i32), &&f.participation_id[..], &(f.attempt as i32)],
			).await?;
		}
		if let Some(m) = &r.mint {
			t.execute(
				"INSERT INTO round_mint (round_id, asset, coin_txid, coin_vout, minted, elapsed, age, amount, next_minted, next_elapsed)
				 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
				&[&round_id, &&m.asset[..], &&m.coin.0[..], &(m.coin.1 as i32), &i64_of(m.minted)?, &(m.elapsed as i32), &(m.age as i32),
					&i64_of(m.amount)?, &i64_of(m.next_minted)?, &(m.next_elapsed as i32)],
			).await?;
		}
		if let Some((claim_id, outputs)) = staker_fee_claim {
			let bound = super::staker_fees::bind_staker_fees_to_round_in(&t, claim_id, &r.txid).await?;
			let mut expected = outputs.to_vec();
			expected.sort_unstable_by_key(|(asset, _)| *asset);
			if bound.is_empty() || bound != expected {
				return Err(StoreError::Corrupt("staker fee claim does not match round outputs".into()));
			}
		}
		t.commit().await?;
		Ok(round_id)
	}

	/// The txids of the rounds whose mint spends the limiter coin at
	/// `txid:vout`: one, unless a round was lost and run again from the same
	/// coin.
	pub async fn round_mints_spending(&self, txid: &[u8; 32], vout: u32) -> Result<Vec<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT r.txid FROM round_mint m JOIN round r ON r.round_id = m.round_id WHERE m.coin_txid = $1 AND m.coin_vout = $2
			 ORDER BY m.round_id", &[&&txid[..], &(vout as i32)]).await?;
		rows.iter().map(|r| array32(r.get(0), "round txid")).collect()
	}

	/// Every mint of `asset`'s rounds, oldest first.
	pub async fn round_mints(&self, asset: &[u8; 32]) -> Result<Vec<MintRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT round_id, asset, coin_txid, coin_vout, minted, elapsed, age, amount, next_minted, next_elapsed FROM round_mint
			 WHERE asset = $1 ORDER BY round_id", &[&&asset[..]]).await?;
		rows.iter().map(mint_row).collect()
	}

	/// The mint of the round `round_id`, if it has one.
	pub async fn round_mint(&self, round_id: i64) -> Result<Option<MintRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			"SELECT round_id, asset, coin_txid, coin_vout, minted, elapsed, age, amount, next_minted, next_elapsed FROM round_mint
			 WHERE round_id = $1", &[&round_id]).await?;
		r.as_ref().map(mint_row).transpose()
	}

	/// Whether a batch of `asset` was ever made burn-only.
	pub async fn has_burn_batches(&self, asset: &[u8; 32]) -> Result<bool, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_one("SELECT EXISTS (SELECT 1 FROM batch WHERE asset = $1 AND burn)", &[&&asset[..]]).await?;
		Ok(r.get(0))
	}

	/// Every burn-only batch of `asset`, with its round.
	pub async fn burn_batches(&self, asset: &[u8; 32]) -> Result<Vec<BatchRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(&format!("SELECT {} FROM batch WHERE asset = $1 AND burn ORDER BY round_id, vout", BATCH_COLUMNS),
			&[&&asset[..]]).await?;
		rows.iter().map(batch_row).collect()
	}

	/// The leaves of burn-only batches without a sweep of `asset` whose
	/// owners gave them up (a forfeit of each whole in the operator's hands)
	/// and that are not yet collected: no forfeit of theirs published, no
	/// reclaim of their node recorded. Each leaf id, value and round txid.
	pub async fn forfeited_uncollected(&self, asset: &[u8; 32]) -> Result<Vec<([u8; 32], u64, [u8; 32])>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT l.leaf_id, l.value, r.txid FROM batch_leaf l
			 JOIN batch b ON b.round_id = l.round_id AND b.vout = l.vout
			 JOIN round r ON r.round_id = l.round_id
			 WHERE b.asset = $1 AND b.burn AND b.collect_mtp IS NOT NULL
			   AND EXISTS (SELECT 1 FROM forfeit f JOIN round fr ON fr.round_id = f.round_id
			               WHERE f.leaf_id = l.leaf_id AND fr.state <> 'lost' AND f.operator_sig IS NOT NULL)
			   AND NOT EXISTS (SELECT 1 FROM watcher_tx w WHERE w.kind = 'forfeit' AND w.subject = l.leaf_id)
			   AND NOT EXISTS (SELECT 1 FROM reclaimed_leaf x WHERE x.leaf_id = l.leaf_id)
			 ORDER BY l.round_id, l.vout, l.idx",
			&[&&asset[..]]).await?;
		rows.iter().map(|r| Ok((array32(r.get(0), "leaf id")?, u64_of(r.get(1), "value")?, array32(r.get(2), "txid")?))).collect()
	}

	/// Where the take `id` fills its order in a round, at `attempt`: the
	/// round and the covenant's input `k`.
	pub async fn fill_in_round(&self, id: &[u8; 32], attempt: u32) -> Result<Option<(i64, u32)>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt("SELECT round_id, k FROM round_fill WHERE participation_id = $1 AND attempt = $2 ORDER BY round_id DESC LIMIT 1",
			&[&&id[..], &(attempt as i32)]).await?;
		Ok(r.map(|r| (r.get(0), r.get::<_, i32>(1) as u32)))
	}

	/// Every take the round `round_id` runs of an order it fills: the
	/// covenant's input and the take, in input order (several takes of one
	/// order share its input).
	pub async fn round_fills(&self, round_id: i64) -> Result<Vec<NewRoundFill>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT k, participation_id, attempt FROM round_fill WHERE round_id = $1 ORDER BY k, participation_id",
			&[&round_id]).await?;
		rows.iter().map(|r| Ok(NewRoundFill {
			k: r.get::<_, i32>(0) as u32,
			participation_id: array32(r.get(1), "participation id")?,
			attempt: r.get::<_, i32>(2) as u32,
		})).collect()
	}

	/// The subset of `round_ids` that have at least one `round_fill` row.
	pub async fn rounds_with_fills(&self, round_ids: &[i64]) -> Result<HashSet<i64>, StoreError> {
		if round_ids.is_empty() {
			return Ok(HashSet::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query("SELECT DISTINCT round_id FROM round_fill WHERE round_id = ANY($1)", &[&round_ids]).await?;
		Ok(rows.iter().map(|r| r.get(0)).collect())
	}

	/// Whether the round `round_id` is held, built and unbroadcast, until
	/// every participation in it has handed over its forfeits: one that
	/// fills on-chain orders, which pays their makers from the operator's
	/// coins, and one holding a batch without a sweep, whose new leaves
	/// nothing would take back from an owner that never hands its forfeits
	/// over.
	pub async fn round_held(&self, round_id: i64) -> Result<bool, StoreError> {
		Ok(self.rounds_held(&[round_id]).await?.contains(&round_id))
	}

	/// The subset of `round_ids` that are held rounds: flagged `held`, filling
	/// an on-chain order (`round_fill`), or carrying a no-sweep batch.
	pub async fn rounds_held(&self, round_ids: &[i64]) -> Result<HashSet<i64>, StoreError> {
		if round_ids.is_empty() {
			return Ok(HashSet::new());
		}
		let conn = self.conn().await?;
		let token = arca_covenant::clock::no_sweep_token().into_inner().to_byte_array();
		let rows = conn.query(
			"SELECT r.round_id FROM round r
			 WHERE r.round_id = ANY($1)
			   AND (r.held
			        OR EXISTS (SELECT 1 FROM round_fill rf WHERE rf.round_id = r.round_id)
			        OR EXISTS (SELECT 1 FROM batch b WHERE b.round_id = r.round_id AND b.token = $2))",
			&[&round_ids, &&token[..]],
		).await?;
		Ok(rows.iter().map(|r| r.get(0)).collect())
	}

	/// Whether the operator's half of the forfeits of the round `round_id` is
	/// asked of the signer as soon as the node holds the round in its mempool
	/// or a block, rather than waiting for finality: a round held for its
	/// forfeits (a batch without a sweep) that fills no order, mints nothing,
	/// and spends nothing but the operator wallet's own coins, each input
	/// checked against the wallet's record. All of it is read from the server's
	/// own record of the round (its batches, its `round_fill` and `round_mint`
	/// rows, its stored transaction and the wallet's coins), never from what a
	/// participant sent; a round with any fill or mint counts out, whatever
	/// else it holds. No one but the operator can spend an input of such a
	/// round first. A coin whose forfeit the signer co-signed is not run again
	/// if its round is lost, and a round with an input someone else can spend
	/// (an order anyone may fill, an issuer's mint limiter, which its cold
	/// key's arm signature spends) can be lost that way before finality:
	/// such a round's forfeits wait until the round is final.
	pub async fn round_wakes_fill(&self, round_id: i64) -> Result<bool, StoreError> {
		use elements::hashes::Hash;
		let conn = self.conn().await?;
		let token = arca_covenant::clock::no_sweep_token().into_inner().to_byte_array();
		let Some(row) = conn.query_opt("SELECT tx FROM round WHERE round_id = $1", &[&round_id]).await? else {
			return Ok(false);
		};
		let tx: elements::Transaction = elements::encode::deserialize(&row.get::<_, Vec<u8>>(0))
			.map_err(|e| StoreError::Corrupt(format!("round {}'s transaction: {}", round_id, e)))?;
		let txids: Vec<Vec<u8>> = tx.input.iter().map(|i| i.previous_output.txid.to_byte_array().to_vec()).collect();
		let vouts: Vec<i32> = tx.input.iter().map(|i| i.previous_output.vout as i32).collect();
		let r = conn.query_one(
			"SELECT NOT EXISTS (SELECT 1 FROM round_fill WHERE round_id = $1)
			    AND NOT EXISTS (SELECT 1 FROM round_mint WHERE round_id = $1)
			    AND (COALESCE((SELECT held FROM round WHERE round_id = $1), FALSE)
			         OR EXISTS (SELECT 1 FROM batch WHERE round_id = $1 AND token = $2))
			    AND $5::bigint > 0
			    AND (SELECT count(*) FROM unnest($3::bytea[], $4::int[]) o(txid, vout)
			         WHERE EXISTS (SELECT 1 FROM wallet_coin c WHERE c.txid = o.txid AND c.vout = o.vout)) = $5::bigint",
			&[&round_id, &&token[..], &txids, &vouts, &(tx.input.len() as i64)]).await?;
		Ok(r.get(0))
	}

	/// The coins of `ids` and every coin each was paid on from out of round,
	/// back to the batch leaf or board it rests on: a reassignment's output
	/// names the coins its transaction spends, and so on up. A fill's outputs
	/// belong to two holders, so each names the coins it was paid from and
	/// the coins its own holder gave up, and never the other side's alone:
	/// the maker's credit and the taker's bought leaf name both the order
	/// coin and the taker's coins (one side paid the other); the order
	/// resting again (output 1 of a partial fill) names the order coin
	/// alone, and the taker's change (a taker's output in the asset the
	/// order is paid in, which `Orders::fill` keeps apart from the asset it
	/// sells) the taker's coins alone. A coin beside one of them, paid from
	/// the same parent (a payer's change, the other side's own coin of a
	/// fill), is not among them.
	pub async fn coin_lineage(&self, ids: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		lineage_in(&**conn, ids).await
	}

	/// Strikes each coin of `ids` ([`Rounds`]' held-round back-off): each
	/// comes to one strike more than the most on any coin of their lineage
	/// ([`Self::coin_lineage`]), so a coin paid on from a struck coin that
	/// drops out too counts on from it, and waits until `now` plus `base`
	/// doubled for each strike before this one, at most `cap`. Only the coins
	/// of `ids` are written. Returns the latest wait.
	pub async fn strike_coins(&self, ids: &[[u8; 32]], now: u32, base: u32, cap: u32) -> Result<u32, StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let lineage = lineage_in(&t, ids).await?;
		let all: Vec<&[u8]> = lineage.iter().map(|i| &i[..]).collect();
		let r = t.query_one("SELECT COALESCE(MAX(strikes), 0) FROM held_strike WHERE leaf_id = ANY($1)", &[&all]).await?;
		let before: i32 = r.get(0);
		let strikes = before.max(0).saturating_add(1);
		let mut latest = 0u32;
		for id in ids {
			let r = t.query_one(
				"INSERT INTO held_strike (leaf_id, strikes, until_mtp)
				 VALUES ($1, $2, $3::BIGINT + LEAST($4::BIGINT * POWER(2, LEAST($2 - 1, 30))::BIGINT, $5::BIGINT))
				 ON CONFLICT (leaf_id) DO UPDATE SET strikes = EXCLUDED.strikes, until_mtp = EXCLUDED.until_mtp
				 RETURNING until_mtp",
				&[&&id[..], &strikes, &(now as i64), &(base as i64), &(cap as i64)]).await?;
			let until: i64 = r.get(0);
			latest = latest.max(u32::try_from(until).unwrap_or(u32::MAX));
		}
		t.commit().await?;
		Ok(latest)
	}

	/// The strike on any coin of `ids` or of their lineage
	/// ([`Self::coin_lineage`]): the most strikes, and the latest median time
	/// they wait until. `None` when none is struck.
	pub async fn strike_of(&self, ids: &[[u8; 32]]) -> Result<Option<(u32, u32)>, StoreError> {
		let conn = self.conn().await?;
		let lineage = lineage_in(&**conn, ids).await?;
		let ids: Vec<&[u8]> = lineage.iter().map(|i| &i[..]).collect();
		let r = conn.query_one("SELECT MAX(strikes), MAX(until_mtp) FROM held_strike WHERE leaf_id = ANY($1)", &[&ids]).await?;
		let n: Option<i32> = r.get(0);
		let until: Option<i64> = r.get(1);
		Ok(n.zip(until).map(|(n, u)| (n.max(0) as u32, u32::try_from(u).unwrap_or(u32::MAX))))
	}

	/// Clears the strikes on `ids` and their lineage ([`Self::coin_lineage`]):
	/// a round with them went out.
	pub async fn clear_strikes(&self, ids: &[[u8; 32]]) -> Result<u64, StoreError> {
		let conn = self.conn().await?;
		let lineage = lineage_in(&**conn, ids).await?;
		let ids: Vec<&[u8]> = lineage.iter().map(|i| &i[..]).collect();
		Ok(conn.execute("DELETE FROM held_strike WHERE leaf_id = ANY($1)", &[&ids]).await?)
	}

	/// The service horizon of the batch leaf `leaf_id` rests on, if that
	/// batch has no sweep ([`BatchRow::collect_mtp`]).
	pub async fn leaf_collect_mtp(&self, leaf_id: &[u8; 32]) -> Result<Option<u32>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			"SELECT b.collect_mtp FROM batch_leaf l JOIN batch b ON b.round_id = l.round_id AND b.vout = l.vout WHERE l.leaf_id = $1",
			&[&&leaf_id[..]]).await?;
		Ok(r.and_then(|r| r.get::<_, Option<i64>>(0)).map(|t| t as u32))
	}

	/// Each batch without a sweep that holds claim leaves: its round, its
	/// output, its service horizon and the latest deadline of its claims
	/// ([`crate::params::Params::collect_mtp`]).
	pub async fn claim_batch_deadlines(&self) -> Result<Vec<(i64, i32, u32, u32)>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT b.round_id, b.vout, b.collect_mtp, o.claim FROM batch b
			   JOIN batch_leaf l ON l.round_id = b.round_id AND l.vout = b.vout
			   JOIN participation_output o ON o.participation_id = l.participation_id AND o.idx = l.output_idx
			  WHERE b.collect_mtp IS NOT NULL AND o.claim IS NOT NULL AND b.token = $1",
			&[&&arca_covenant::clock::no_sweep_token().into_inner().to_byte_array()[..]]).await?;
		let mut out: std::collections::BTreeMap<(i64, i32), (u32, u32)> = std::collections::BTreeMap::new();
		for r in rows {
			let d = super::participations::claim_of(&r.get::<_, Vec<u8>>(3))?.deadline.to_consensus_u32();
			let e = out.entry((r.get(0), r.get(1))).or_insert((r.get::<_, i64>(2) as u32, d));
			e.1 = e.1.max(d);
		}
		Ok(out.into_iter().map(|((round, vout), (at, d))| (round, vout, at, d)).collect())
	}

	/// Gives the batches with a sweep collected early their service horizon,
	/// and takes it off every other batch with a sweep
	/// (`[batches] collect_sweep_batches_before`): with `early` =
	/// `Some((before, after))`, each tree batch with a sweep, not burn-only,
	/// of a round broadcast or final made before median time `before` and
	/// before the first round that built a batch without a sweep, gets the
	/// horizon `after` seconds after its round; with `None`, none does. A
	/// batch with a sweep has a horizon only from here. Returns how many
	/// horizons were set or moved, how many taken off, and the cut applied
	/// (`before`, or the first such round's median time if earlier).
	pub async fn sweep_batch_horizons(&self, early: Option<(u32, u32)>) -> Result<(u64, u64, Option<u32>), StoreError> {
		let token = arca_covenant::clock::no_sweep_token().into_inner().to_byte_array();
		let mut conn = self.conn().await?;
		let tx = conn.transaction().await?;
		let first: Option<i64> = tx.query_one(
			"SELECT min(r.created_mtp) FROM round r WHERE EXISTS (SELECT 1 FROM batch b WHERE b.round_id = r.round_id AND b.token = $1)",
			&[&&token[..]]).await?.get(0);
		let (cut, after) = match early {
			Some((before, after)) => (first.map_or(before as i64, |f| f.min(before as i64)), after as i64),
			None => (0, 0),
		};
		let set = if early.is_some() {
			tx.execute(
				"UPDATE batch b SET collect_mtp = r.created_mtp + $3 FROM round r
				  WHERE r.round_id = b.round_id AND b.token <> $1 AND b.kind = 'tree' AND NOT b.burn
				    AND r.state IN ('broadcast', 'final') AND r.created_mtp < $2
				    AND b.collect_mtp IS DISTINCT FROM r.created_mtp + $3",
				&[&&token[..], &cut, &after]).await?
		} else { 0 };
		let cleared = tx.execute(
			"UPDATE batch b SET collect_mtp = NULL FROM round r
			  WHERE r.round_id = b.round_id AND b.token <> $1 AND b.collect_mtp IS NOT NULL
			    AND NOT ($3 AND b.kind = 'tree' AND NOT b.burn AND r.state IN ('broadcast', 'final') AND r.created_mtp < $2)",
			&[&&token[..], &cut, &early.is_some()]).await?;
		tx.commit().await?;
		Ok((set, cleared, early.map(|_| cut as u32)))
	}

	/// Moves the service horizon of the batch at output `vout` of round
	/// `round_id` to `at`, if it was earlier.
	pub async fn raise_collect_mtp(&self, round_id: i64, vout: i32, at: u32) -> Result<u64, StoreError> {
		let conn = self.conn().await?;
		Ok(conn.execute("UPDATE batch SET collect_mtp = $3 WHERE round_id = $1 AND vout = $2 AND collect_mtp < $3",
			&[&round_id, &vout, &(at as i64)]).await?)
	}

	/// The participations issued in the round `round_id`, in id order.
	pub async fn round_participations(&self, round_id: i64) -> Result<Vec<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT participation_id FROM participation WHERE round_id = $1 AND state = 'issued' ORDER BY participation_id",
			&[&round_id]).await?;
		rows.iter().map(|r| array32(r.get(0), "participation id")).collect()
	}

	/// How many participations that were in the lost round `round_id` are
	/// still pending a re-run.
	pub async fn pending_reruns_of(&self, round_id: i64) -> Result<u32, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_one(
			"SELECT count(DISTINCT a.participation_id)
			 FROM participation_attempt a
			 JOIN participation p ON p.participation_id = a.participation_id
			 WHERE a.round_id = $1 AND p.state = 'pending'",
			&[&round_id],
		).await?;
		Ok(r.get::<_, i64>(0).max(0) as u32)
	}

	/// How many orders the round `round_id` fills: its covenant inputs,
	/// `0..n`, whatever the number of takes of each.
	pub async fn round_orders(&self, round_id: i64) -> Result<usize, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_one("SELECT count(DISTINCT k) FROM round_fill WHERE round_id = $1", &[&round_id]).await?;
		Ok(r.get::<_, i64>(0) as usize)
	}

	/// Batched [`Self::round_orders`]: returns `round_id -> distinct order count`
	/// for every round in `round_ids` that has at least one `round_fill` row
	/// (rounds absent from the map fill zero orders).
	pub async fn round_orders_batch(&self, round_ids: &[i64]) -> Result<HashMap<i64, usize>, StoreError> {
		if round_ids.is_empty() {
			return Ok(HashMap::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT round_id, count(DISTINCT k) FROM round_fill
			 WHERE round_id = ANY($1) GROUP BY round_id",
			&[&round_ids],
		).await?;
		let mut out = HashMap::with_capacity(rows.len());
		for r in rows {
			let rid: i64 = r.get(0);
			let cnt: i64 = r.get(1);
			out.insert(rid, cnt.max(0) as usize);
		}
		Ok(out)
	}

	/// The lost rounds round `round_id` runs participations of again, each
	/// with the coin that keeps it apart from them.
	pub async fn replaced_by(&self, round_id: i64) -> Result<Vec<NewRerun>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT replaces, tie_txid, tie_vout, via_txid FROM round_rerun WHERE round_id = $1 ORDER BY replaces",
			&[&round_id]).await?;
		rows.iter().map(|r| Ok(NewRerun {
			replaces: r.get(0),
			tie: (array32(r.get(1), "tie txid")?, r.get::<_, i32>(2) as u32),
			via: r.get::<_, Option<Vec<u8>>>(3).map(|v| array32(v, "via txid")).transpose()?,
		})).collect()
	}

	/// The transactions of the lost rounds the round whose transaction is
	/// `txid` runs participations of again.
	pub async fn replaced_txids(&self, txid: &[u8; 32]) -> Result<Vec<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT l.txid FROM round y JOIN round_rerun x ON x.round_id = y.round_id JOIN round l ON l.round_id = x.replaces
			 WHERE y.txid = $1 ORDER BY l.round_id",
			&[&&txid[..]],
		).await?;
		rows.iter().map(|r| array32(r.get(0), "round txid")).collect()
	}

	/// The rounds that run participations of the round `round_id` again.
	pub async fn reruns_of(&self, round_id: i64) -> Result<Vec<i64>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT round_id FROM round_rerun WHERE replaces = $1 ORDER BY round_id", &[&round_id]).await?;
		Ok(rows.iter().map(|r| r.get(0)).collect())
	}

	/// The round `round_id`.
	pub async fn round(&self, round_id: i64) -> Result<Option<RoundRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			&format!("SELECT {} FROM round r JOIN connector_output c ON c.round_id = r.round_id WHERE r.round_id = $1", ROUND_COLUMNS),
			&[&round_id],
		).await?;
		r.as_ref().map(round_row).transpose()
	}

	/// Every non-lost round whose id is in `round_ids`, in one statement.
	pub async fn rounds_by_ids(&self, round_ids: &[i64]) -> Result<std::collections::HashMap<i64, RoundRow>, StoreError> {
		if round_ids.is_empty() {
			return Ok(std::collections::HashMap::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!(
				"SELECT {} FROM round r JOIN connector_output c ON c.round_id = r.round_id \
				 WHERE r.round_id = ANY($1) AND r.state <> 'lost'",
				ROUND_COLUMNS,
			),
			&[&round_ids],
		).await?;
		let mut out = std::collections::HashMap::with_capacity(rows.len());
		for r in &rows {
			let row = round_row(r)?;
			out.insert(row.round_id, row);
		}
		Ok(out)
	}

	/// The round whose transaction is `txid`.
	pub async fn round_by_txid(&self, txid: &[u8; 32]) -> Result<Option<RoundRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			&format!("SELECT {} FROM round r JOIN connector_output c ON c.round_id = r.round_id WHERE r.txid = $1", ROUND_COLUMNS),
			&[&&txid[..]],
		).await?;
		r.as_ref().map(round_row).transpose()
	}

	/// The rounds held as final that are not final as the store follows the
	/// chain: the transaction in no block, in one no certified block is at or
	/// above (when `certification` is required), or with the anchor of its
	/// block buried fewer than `anchor_depth` Bitcoin blocks under the tip's
	/// ([`crate::chain::FinalityService::status`] while the tip's anchor is
	/// ok), oldest first. One statement, which reads the recent blocks and
	/// indexes only (`chain::unfinal_with`).
	pub async fn rounds_final_not_final(&self, certification: bool, anchor_depth: u64) -> Result<Vec<RoundRow>, StoreError> {
		self.prune_unblocked().await?;
		let conn = self.conn().await?;
		let floor: Option<i64> = None;
		let rows = conn.query(
			&format!("WITH {} SELECT {} FROM round r JOIN connector_output c ON c.round_id = r.round_id
				WHERE r.state = 'final' AND r.txid IN (SELECT txid FROM unfinal) ORDER BY r.round_id",
				super::chain::unfinal_with("SELECT txid FROM round WHERE state = 'final'"), ROUND_COLUMNS),
			&[&certification, &i64::try_from(anchor_depth).unwrap_or(i64::MAX), &floor],
		).await?;
		rows.iter().map(round_row).collect()
	}

	/// Like [`Self::rounds_final_not_final`], treating blocks at or below
	/// `steady_floor` as covered when a steady explicit-finality floor has been
	/// verified, and always surfacing final rounds whose nursery transaction is
	/// marked `lost` regardless of `steady_floor`.
	pub async fn rounds_final_not_final_above(&self, certification: bool, anchor_depth: u64, steady_floor: Option<u64>)
		-> Result<Vec<RoundRow>, StoreError>
	{
		self.prune_unblocked().await?;
		let conn = self.conn().await?;
		let floor = steady_floor.map(|h| i64::try_from(h).unwrap_or(i64::MAX));
		let rows = conn.query(
			&format!("WITH {} SELECT {} FROM round r JOIN connector_output c ON c.round_id = r.round_id
				WHERE r.state = 'final'
				  AND r.txid IN (
				    SELECT txid FROM unfinal
				    UNION
				    SELECT txid FROM nursery_tx WHERE state = 'lost'
				  )
				ORDER BY r.round_id",
				super::chain::unfinal_with("SELECT txid FROM round WHERE state = 'final'"), ROUND_COLUMNS),
			&[&certification, &i64::try_from(anchor_depth).unwrap_or(i64::MAX), &floor],
		).await?;
		rows.iter().map(round_row).collect()
	}

	/// The rounds in `state`, oldest first.
	pub async fn rounds_in(&self, state: RoundState) -> Result<Vec<RoundRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!(
				"SELECT {} FROM round r JOIN connector_output c ON c.round_id = r.round_id WHERE r.state = {} ORDER BY r.round_id",
				ROUND_COLUMNS, state.sql_literal(),
			),
			&[],
		).await?;
		rows.iter().map(round_row).collect()
	}

	/// Lost rounds that still need attention in [`crate::rounds::Rounds::pass`]:
	/// every lost round whose transaction is recorded in `tx_block` (so it may
	/// be restored if final again), plus any lost round not in `skip_void_ids`.
	pub async fn rounds_lost_actionable(&self, skip_void_ids: &[i64]) -> Result<Vec<RoundRow>, StoreError> {
		if skip_void_ids.is_empty() {
			return self.rounds_in(RoundState::Lost).await;
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!(
				"SELECT {} FROM round r JOIN connector_output c ON c.round_id = r.round_id
				 WHERE r.state = 'lost'
				   AND (EXISTS (SELECT 1 FROM tx_block tb WHERE tb.txid = r.txid)
				        OR NOT (r.round_id = ANY($1)))
				 ORDER BY r.round_id",
				ROUND_COLUMNS,
			),
			&[&skip_void_ids],
		).await?;
		rows.iter().map(round_row).collect()
	}

	/// Moves the round `round_id` from `from` to `to`; returns whether it was
	/// in `from`. A round leaving final forgets when it was found final.
	pub async fn set_round_state(&self, round_id: i64, from: RoundState, to: RoundState) -> Result<bool, StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let n = t.execute(
			"UPDATE round SET state = $3, final_mtp = CASE WHEN $3 = 'final' THEN final_mtp END, updated_at = now()
			 WHERE round_id = $1 AND state = $2",
			&[&round_id, &from.as_str(), &to.as_str()],
		).await?;
		if n == 1 {
			// Historical claims follow their round even when new accrual is disabled.
			match (from, to) {
				(_, RoundState::Final) => {
					super::staker_fees::flush_staker_fees_for_rounds_in(&t, &[round_id]).await?;
				},
				(_, RoundState::Lost) => {
					super::staker_fees::release_staker_fees_for_round_in(&t, round_id).await?;
				},
				(RoundState::Final, _) => {
					super::staker_fees::unflush_staker_fees_for_rounds_in(&t, &[round_id]).await?;
				},
				_ => {},
			}
		}
		t.commit().await?;
		Ok(n == 1)
	}

	/// Moves the round `round_id` from broadcast to final, found so at the
	/// tip's median time `mtp`; returns whether it was broadcast.
	pub async fn mark_round_final(&self, round_id: i64, mtp: u32) -> Result<bool, StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let n = t.execute(
			"UPDATE round SET state = 'final', final_mtp = $2, updated_at = now() WHERE round_id = $1 AND state = 'broadcast'",
			&[&round_id, &(mtp as i64)],
		).await?;
		if n == 1 {
			super::staker_fees::flush_staker_fees_for_rounds_in(&t, &[round_id]).await?;
		}
		t.commit().await?;
		Ok(n == 1)
	}

	/// The batch paid by output `vout` of the round whose transaction is
	/// `txid`, with its leaves in tree order.
	pub async fn batch(&self, txid: &[u8; 32], vout: u32) -> Result<Option<(BatchRow, Vec<BatchLeafRow>)>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			&format!("SELECT {} FROM batch WHERE round_id = (SELECT round_id FROM round WHERE txid = $1) AND vout = $2", BATCH_COLUMNS),
			&[&&txid[..], &(vout as i32)],
		).await?;
		let batch = match r {
			Some(r) => batch_row(&r)?,
			None => return Ok(None),
		};
		let rows = conn.query(
			&format!("SELECT {} FROM batch_leaf WHERE round_id = $1 AND vout = $2 ORDER BY idx", LEAF_COLUMNS),
			&[&batch.round_id, &(vout as i32)],
		).await?;
		let leaves = rows.iter().map(batch_leaf_row).collect::<Result<_, _>>()?;
		Ok(Some((batch, leaves)))
	}

	/// The rounds of `round_ids` there are, as [`Store::round`] reads each:
	/// one statement, however many.
	pub async fn rounds(&self, round_ids: &[i64]) -> Result<Vec<RoundRow>, StoreError> {
		let conn = self.conn().await?;
		rounds_on(&**conn, round_ids).await
	}

	/// The batches paid by the outputs `outputs` (a round's id and an output)
	/// there are, each with its leaves in tree order, as [`Store::batch`]
	/// reads each: two statements, sent together, however many.
	pub async fn batches_of(&self, outputs: &[(i64, u32)]) -> Result<Vec<(BatchRow, Vec<BatchLeafRow>)>, StoreError> {
		let conn = self.conn().await?;
		batches_on(&**conn, outputs).await
	}

	/// The batches of the round `round_id`.
	pub async fn batches(&self, round_id: i64) -> Result<Vec<BatchRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(&format!("SELECT {} FROM batch WHERE round_id = $1 ORDER BY vout", BATCH_COLUMNS), &[&round_id]).await?;
		rows.iter().map(batch_row).collect()
	}

	/// Every batch of each round in `round_ids`, keyed by `(round_id, vout)`, in one statement.
	pub async fn batches_for_rounds(&self, round_ids: &[i64]) -> Result<std::collections::HashMap<(i64, u32), BatchRow>, StoreError> {
		if round_ids.is_empty() {
			return Ok(std::collections::HashMap::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!("SELECT {} FROM batch WHERE round_id = ANY($1) ORDER BY round_id, vout", BATCH_COLUMNS),
			&[&round_ids],
		).await?;
		let mut out = std::collections::HashMap::with_capacity(rows.len());
		for r in &rows {
			let row = batch_row(r)?;
			out.insert((row.round_id, row.vout), row);
		}
		Ok(out)
	}

	/// The leaf of a batch whose id is `leaf_id`.
	pub async fn batch_leaf(&self, leaf_id: &[u8; 32]) -> Result<Option<BatchLeafRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(&format!("SELECT {} FROM batch_leaf WHERE leaf_id = $1", LEAF_COLUMNS), &[&&leaf_id[..]]).await?;
		r.as_ref().map(batch_leaf_row).transpose()
	}

	/// Of the coins `ids`, the ones that are batch leaves themselves, in the
	/// order asked.
	pub async fn batch_leaves_among(&self, ids: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, StoreError> {
		if ids.is_empty() {
			return Ok(vec![]);
		}
		let conn = self.conn().await?;
		let asked: Vec<&[u8]> = ids.iter().map(|i| &i[..]).collect();
		let rows = conn.query("SELECT leaf_id FROM batch_leaf WHERE leaf_id = ANY($1::bytea[])", &[&asked]).await?;
		let found: std::collections::HashSet<[u8; 32]> = rows.iter().map(|r| array32(r.get(0), "coin id")).collect::<Result<_, _>>()?;
		Ok(ids.iter().copied().filter(|i| found.contains(i)).collect())
	}

	/// The batch leaves each coin of `ids` rests on: itself when it is one,
	/// else each batch leaf up its lineage of reassignments (a payment out of
	/// round, a swap), eight steps at most as in flight is counted. Each with
	/// the coin of `ids` it was found for, once, ordered by batch leaf and
	/// then by that coin.
	///
	/// A statement for each step up, over every coin reached at that step,
	/// then one for the batch leaves among all the coins reached: each reads
	/// by its indexes, for exactly the coins it names. (A recursive statement
	/// over the same lineage is planned for some fifty times the rows it
	/// finds, and a read of a few hundred coins then sorted every batch leaf
	/// the server holds.)
	pub async fn batch_leaves_under(&self, ids: &[[u8; 32]]) -> Result<Vec<([u8; 32], BatchLeafRow)>, StoreError> {
		if ids.is_empty() {
			return Ok(vec![]);
		}
		let conn = self.conn().await?;
		batch_leaves_under_on(&**conn, ids).await
	}

	/// The leaves of batches of the round `round_id`.
	pub async fn round_leaves(&self, round_id: i64) -> Result<Vec<BatchLeafRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(&format!("SELECT {} FROM batch_leaf WHERE round_id = $1 ORDER BY vout, idx", LEAF_COLUMNS), &[&round_id]).await?;
		rows.iter().map(batch_leaf_row).collect()
	}

	/// The preimage of each leaf of the batch paid by output `vout` of round
	/// `round_id`, in tree order, once it went out: the participation the
	/// leaf was made for released at the attempt that made it (now, or at an
	/// earlier attempt kept when a round it was in was lost). `None` for a
	/// leaf whose preimage never went out.
	pub async fn released_preimages(&self, round_id: i64, vout: u32) -> Result<Vec<Option<[u8; 32]>>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT CASE WHEN p.attempt = b.attempt AND p.state = 'released' THEN p.preimage
			             WHEN a.released THEN a.preimage END
			 FROM batch_leaf b JOIN participation p ON p.participation_id = b.participation_id
			 LEFT JOIN participation_attempt a ON a.participation_id = b.participation_id AND a.attempt = b.attempt
			 WHERE b.round_id = $1 AND b.vout = $2 ORDER BY b.idx",
			&[&round_id, &(vout as i32)],
		).await?;
		rows.iter().map(|r| r.get::<_, Option<Vec<u8>>>(0).map(|p| super::array32(p, "preimage")).transpose()).collect()
	}

	/// Up to `limit` rounds after `after` (a round's number), oldest first,
	/// each with its txid, its state and the outputs of its batches: what
	/// the operator publishes, so a mirror can copy every tree.
	pub async fn rounds_page(&self, after: i64, limit: i64) -> Result<Vec<(i64, [u8; 32], RoundState, Vec<u32>)>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT r.round_id, r.txid, r.state,
			        COALESCE((SELECT array_agg(b.vout ORDER BY b.vout) FROM batch b WHERE b.round_id = r.round_id), '{}')
			 FROM round r WHERE r.round_id > $1 ORDER BY r.round_id LIMIT $2",
			&[&after, &limit],
		).await?;
		rows.iter().map(|r| {
			let vouts: Vec<i32> = r.get(3);
			Ok((r.get(0), super::array32(r.get(1), "txid")?, RoundState::parse(r.get(2))?, vouts.into_iter().map(|v| v as u32).collect()))
		}).collect()
	}

	/// Where the outputs of participation `id` are in the round of its
	/// attempt `attempt`.
	pub async fn placement(&self, id: &[u8; 32], attempt: u32) -> Result<Placement, StoreError> {
		let conn = self.conn().await?;
		let mut p = Placement::default();
		for r in conn.query(
			"SELECT output_idx, leaf_id, vout, idx FROM batch_leaf WHERE participation_id = $1 AND attempt = $2 ORDER BY output_idx",
			&[&&id[..], &(attempt as i32)],
		).await? {
			p.leaves.push((r.get::<_, i16>(0) as u16, array32(r.get(1), "leaf id")?, r.get::<_, i32>(2) as u32, r.get::<_, i32>(3) as u32));
		}
		for r in conn.query(
			"SELECT output_idx, vout FROM round_offboard WHERE participation_id = $1 AND attempt = $2 ORDER BY output_idx",
			&[&&id[..], &(attempt as i32)],
		).await? {
			p.offboards.push((r.get::<_, i16>(0) as u16, r.get::<_, i32>(1) as u32));
		}
		Ok(p)
	}

	/// Every offboard output of the rounds in `state`.
	pub async fn offboards_in(&self, state: RoundState) -> Result<Vec<OffboardRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(
			&format!(
				"SELECT o.round_id, o.vout, o.participation_id, o.output_idx, o.attempt, o.value
				 FROM round_offboard o JOIN round r ON r.round_id = o.round_id WHERE r.state = {} ORDER BY o.round_id, o.vout",
				state.sql_literal(),
			),
			&[],
		).await?;
		rows.iter().map(|r| Ok(OffboardRow {
			round_id: r.get(0),
			vout: r.get::<_, i32>(1) as u32,
			participation_id: array32(r.get(2), "participation id")?,
			output_idx: r.get::<_, i16>(3) as u16,
			attempt: r.get::<_, i32>(4) as u32,
			value: r.get::<_, i64>(5) as u64,
		})).collect()
	}
}

/// [`Store::coin_lineage`] on `c`, a connection or a transaction.
async fn lineage_in<C: tokio_postgres::GenericClient>(c: &C, ids: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, StoreError> {
	let ids: Vec<&[u8]> = ids.iter().map(|i| &i[..]).collect();
	let rows = c.query(
		"WITH RECURSIVE up (leaf_id) AS (
			SELECT unnest($1::BYTEA[])
			UNION
			SELECT p.parent FROM up
			JOIN transfer_output o ON o.leaf_id = up.leaf_id
			JOIN leaf ol ON ol.leaf_id = o.leaf_id
			LEFT JOIN (order_fill f JOIN leaf fl ON fl.leaf_id = f.order_leaf) ON f.transfer_id = o.transfer_id
			CROSS JOIN LATERAL (
				-- The coins spent, but for the order resting again.
				SELECT i.leaf_id AS parent FROM transfer_input i
				WHERE i.transfer_id = o.transfer_id AND NOT (f.transfer_id IS NOT NULL AND f.partial AND o.idx = 1)
				UNION ALL
				-- A fill's order coin, but for the taker's change.
				SELECT f.order_leaf WHERE f.transfer_id IS NOT NULL
					AND NOT (o.idx > (CASE WHEN f.partial THEN 1 ELSE 0 END) AND ol.asset <> fl.asset)
			) p
		 )
		 SELECT leaf_id FROM up ORDER BY leaf_id",
		&[&ids],
	).await?;
	rows.iter().map(|r| array32(r.get(0), "leaf id")).collect()
}

/// [`Store::rounds`] on `conn`: a connection, or a transaction whose snapshot
/// every read of it sees ([`super::Snapshot`]).
pub(crate) async fn rounds_on(conn: &(impl GenericClient + Sync), round_ids: &[i64]) -> Result<Vec<RoundRow>, StoreError> {
	if round_ids.is_empty() {
		return Ok(vec![]);
	}
	let round_sql = format!("SELECT {} FROM round r JOIN connector_output c ON c.round_id = r.round_id WHERE r.round_id = ANY($1::bigint[])",
		ROUND_COLUMNS);
	let round_rows = conn.query(round_sql.as_str(), &[&round_ids]).await?;
	round_rows.iter().map(round_row).collect()
}

/// [`Store::batches_of`] on `conn`: a connection, or a transaction whose
/// snapshot every read of it sees ([`super::Snapshot`]).
pub(crate) async fn batches_on(conn: &(impl GenericClient + Sync), outputs: &[(i64, u32)])
	-> Result<Vec<(BatchRow, Vec<BatchLeafRow>)>, StoreError>
{
	if outputs.is_empty() {
		return Ok(vec![]);
	}
	let (rounds, vouts): (Vec<i64>, Vec<i32>) = outputs.iter().map(|(r, v)| (*r, *v as i32)).unzip();
	let batch_sql = format!("SELECT {} FROM batch WHERE (round_id, vout) IN (SELECT * FROM unnest($1::bigint[], $2::int[]))", BATCH_COLUMNS);
	let leaf_sql = format!("SELECT {} FROM batch_leaf WHERE (round_id, vout) IN (SELECT * FROM unnest($1::bigint[], $2::int[]))
		ORDER BY round_id, vout, idx", LEAF_COLUMNS);
	let by_output: [&(dyn tokio_postgres::types::ToSql + Sync); 2] = [&rounds, &vouts];
	let (batch_rows, leaf_rows) = tokio::try_join!(
		conn.query(batch_sql.as_str(), &by_output),
		conn.query(leaf_sql.as_str(), &by_output),
	)?;
	let mut batches: Vec<(BatchRow, Vec<BatchLeafRow>)> = batch_rows.iter().map(|r| Ok((batch_row(r)?, vec![])))
		.collect::<Result<_, StoreError>>()?;
	let at: std::collections::HashMap<(i64, u32), usize> = batches.iter().enumerate().map(|(i, (b, _))| ((b.round_id, b.vout), i)).collect();
	for r in &leaf_rows {
		let l = batch_leaf_row(r)?;
		if let Some(i) = at.get(&(l.round_id, l.vout)) {
			batches[*i].1.push(l);
		}
	}
	Ok(batches)
}

/// [`Store::batch_leaves_under`] on `conn`: a connection, or a transaction
/// whose snapshot every read of it sees ([`super::Snapshot`]).
pub(crate) async fn batch_leaves_under_on(conn: &(impl GenericClient + Sync), ids: &[[u8; 32]])
	-> Result<Vec<([u8; 32], BatchLeafRow)>, StoreError>
{
	use std::collections::{BTreeMap, BTreeSet};
	if ids.is_empty() {
		return Ok(vec![]);
	}
	// Each coin reached, with the coins of `ids` it was reached for, at
	// each step: every step from every coin, as the lineage branches and
	// joins again.
	let mut reached: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> = BTreeMap::new();
	let mut step: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> = BTreeMap::new();
	for id in ids {
		step.entry(*id).or_default().insert(*id);
	}
	for depth in 0..=8 {
		for (lid, roots) in &step {
			reached.entry(*lid).or_default().extend(roots.iter().copied());
		}
		if depth == 8 {
			break;
		}
		let at: Vec<&[u8]> = step.keys().map(|l| &l[..]).collect();
		let rows = conn.query(
			"SELECT o.leaf_id, ti.leaf_id FROM transfer_output o JOIN transfer_input ti ON ti.transfer_id = o.transfer_id
			 WHERE o.leaf_id = ANY($1::bytea[])",
			&[&at]).await?;
		let mut up: BTreeMap<[u8; 32], BTreeSet<[u8; 32]>> = BTreeMap::new();
		for r in &rows {
			let (from, to) = (array32(r.get(0), "coin id")?, array32(r.get(1), "coin id")?);
			if let Some(roots) = step.get(&from) {
				up.entry(to).or_default().extend(roots.iter().copied());
			}
		}
		if up.is_empty() {
			break;
		}
		step = up;
	}
	let all: Vec<&[u8]> = reached.keys().map(|l| &l[..]).collect();
	let rows = conn.query(&format!("SELECT {} FROM batch_leaf WHERE leaf_id = ANY($1::bytea[]) ORDER BY leaf_id", LEAF_COLUMNS),
		&[&all]).await?;
	let mut out = vec![];
	for r in &rows {
		let leaf = batch_leaf_row(r)?;
		for root in reached.get(&leaf.leaf_id).into_iter().flatten() {
			out.push((*root, leaf.clone()));
		}
	}
	Ok(out)
}
