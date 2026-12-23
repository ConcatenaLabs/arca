//! The `htlc-2` locks the operator co-signed, and how each ended
//! ([`crate::cosign`]).

use tokio_postgres::GenericClient;

use super::{array32, Store, StoreError};

/// How a lock stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockState {
	/// Neither ending co-signed.
	Open,
	/// The payee's claim co-signed, with the preimage.
	Claimed,
	/// The payer's refund co-signed.
	Refunded,
}

impl LockState {
	pub fn as_str(self) -> &'static str {
		match self {
			LockState::Open => "open",
			LockState::Claimed => "claimed",
			LockState::Refunded => "refunded",
		}
	}

	fn parse(s: &str) -> Result<LockState, StoreError> {
		Ok(match s {
			"open" => LockState::Open,
			"claimed" => LockState::Claimed,
			"refunded" => LockState::Refunded,
			other => return Err(StoreError::Corrupt(format!("a lock in state {:?}", other))),
		})
	}
}

/// One lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockRow {
	pub leaf_id: [u8; 32],
	pub payment_hash: [u8; 32],
	pub payee: [u8; 32],
	pub payer: [u8; 32],
	/// `T`, a median time.
	pub timeout: u32,
	/// The transfer that made it.
	pub made_by: [u8; 32],
	pub state: LockState,
	/// The transfer that ended it.
	pub ended_by: Option<[u8; 32]>,
	pub preimage: Option<[u8; 32]>,
}

/// A lock to keep, as the transfer making it is recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLock {
	pub leaf_id: [u8; 32],
	pub payment_hash: [u8; 32],
	pub payee: [u8; 32],
	pub payer: [u8; 32],
	/// The mailbox the lock's record goes to for the payer.
	pub payer_mailbox: [u8; 32],
	pub timeout: u32,
}

const COLUMNS: &str = "leaf_id, payment_hash, payee, payer, timeout, made_by, state, ended_by, preimage";

fn row_of(r: &tokio_postgres::Row) -> Result<LockRow, StoreError> {
	let opt = |v: Option<Vec<u8>>, what: &str| v.map(|b| array32(b, what)).transpose();
	Ok(LockRow {
		leaf_id: array32(r.get(0), "lock leaf id")?,
		payment_hash: array32(r.get(1), "lock payment hash")?,
		payee: array32(r.get(2), "lock payee")?,
		payer: array32(r.get(3), "lock payer")?,
		timeout: r.get::<_, i64>(4) as u32,
		made_by: array32(r.get(5), "lock transfer")?,
		state: LockState::parse(r.get(6))?,
		ended_by: opt(r.get(7), "lock ending")?,
		preimage: opt(r.get(8), "lock preimage")?,
	})
}

impl Store {
	/// Keeps the locks transfer `made_by` makes; one kept already stays as
	/// it is, so a repeated request keeps nothing twice.
	pub async fn insert_locks(&self, made_by: &[u8; 32], locks: &[NewLock]) -> Result<(), StoreError> {
		let conn = self.conn().await?;
		insert_locks_on(&**conn, made_by, locks).await
	}

	/// The lock whose leaf is `leaf_id`.
	pub async fn lock(&self, leaf_id: &[u8; 32]) -> Result<Option<LockRow>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(&format!("SELECT {} FROM swap_lock WHERE leaf_id = $1", COLUMNS), &[&&leaf_id[..]]).await?;
		r.as_ref().map(row_of).transpose()
	}

	/// Every lock under `payment_hash`, oldest first.
	pub async fn locks_by_hash(&self, payment_hash: &[u8; 32]) -> Result<Vec<LockRow>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query(&format!("SELECT {} FROM swap_lock WHERE payment_hash = $1 ORDER BY created_at, leaf_id", COLUMNS),
			&[&&payment_hash[..]]).await?;
		rows.iter().map(row_of).collect()
	}

	/// Ensures every lock in `ended_locks` is marked ended by `transfer` inside
	/// a single transaction while `transfer` is still `'recorded'`: handles
	/// replaying a transfer recorded by an earlier binary that crashed between
	/// `record_transfer` and `end_lock` without ever re-ending a lock on a
	/// dropped transfer.
	pub async fn ensure_locks_ended(&self, transfer: &[u8; 32],
		ended_locks: &[([u8; 32], LockState, Option<[u8; 32]>)]) -> Result<(), StoreError>
	{
		if ended_locks.is_empty() {
			return Ok(());
		}
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let state = t.query_opt("SELECT state FROM transfer WHERE transfer_id = $1 FOR UPDATE", &[&&transfer[..]]).await?;
		if state.as_ref().map(|r| r.get::<_, &str>(0)) != Some("recorded") {
			return Ok(());
		}
		let mut sorted: Vec<&([u8; 32], LockState, Option<[u8; 32]>)> = ended_locks.iter().collect();
		sorted.sort_unstable_by_key(|(id, ..)| *id);
		for (leaf_id, lock_state, preimage) in sorted {
			if !end_lock_in(&t, leaf_id, *lock_state, preimage.as_ref(), transfer).await? {
				return Err(StoreError::LockEnded(super::hex(leaf_id)));
			}
		}
		t.commit().await?;
		Ok(())
	}

	/// Keeps `preimage` for every lock under its hash that has none: the
	/// caller checked that it opens the hash. Returns how many it kept it for.
	pub async fn lock_preimage(&self, payment_hash: &[u8; 32], preimage: &[u8; 32]) -> Result<u64, StoreError> {
		let conn = self.conn().await?;
		Ok(conn.execute(
			"UPDATE swap_lock SET preimage = $2, updated_at = now() WHERE payment_hash = $1 AND preimage IS NULL",
			&[&&payment_hash[..], &&preimage[..]],
		).await?)
	}
}

impl Store {
	/// Whether `key` owns a leaf the server knows, or refunds a lock it keeps.
	pub async fn key_owns_or_refunds(&self, key: &[u8; 32]) -> Result<bool, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_one(
			"SELECT EXISTS (SELECT 1 FROM leaf WHERE owner_key = $1) OR EXISTS (SELECT 1 FROM swap_lock WHERE payer = $1)",
			&[&&key[..]],
		).await?;
		Ok(r.get(0))
	}
}

/// Keeps `locks` made by `made_by` on `conn`: a connection, or an open
/// transaction ([`Store::record_transfer`]).
pub(crate) async fn insert_locks_on(conn: &(impl GenericClient + Sync), made_by: &[u8; 32], locks: &[NewLock]) -> Result<(), StoreError> {
	for l in locks {
		conn.execute(
			"INSERT INTO swap_lock (leaf_id, payment_hash, payee, payer, payer_mailbox, timeout, made_by)
			 VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (leaf_id) DO NOTHING",
			&[&&l.leaf_id[..], &&l.payment_hash[..], &&l.payee[..], &&l.payer[..], &&l.payer_mailbox[..], &(l.timeout as i64),
				&&made_by[..]],
		).await?;
	}
	Ok(())
}

/// Whether `leaf_id` is an open `htlc-2` lock recorded in `swap_lock`
/// (including a pending `'recorded'` transfer output whose coin record is
/// still empty).
pub(crate) async fn is_open_lock_on(conn: &(impl GenericClient + Sync), leaf_id: &[u8; 32]) -> Result<bool, StoreError> {
	let r = conn.query_one("SELECT EXISTS (SELECT 1 FROM swap_lock WHERE leaf_id = $1 AND state = 'open')", &[&&leaf_id[..]]).await?;
	Ok(r.get(0))
}

/// Ends lock `leaf_id` inside transaction `t` as `state` by `transfer`.
pub(super) async fn end_lock_in(t: &tokio_postgres::Transaction<'_>, leaf_id: &[u8; 32], state: LockState,
	preimage: Option<&[u8; 32]>, transfer: &[u8; 32]) -> Result<bool, StoreError>
{
	let n = t.execute(
		"UPDATE swap_lock SET state = $2, ended_by = $3, preimage = COALESCE($4, preimage), updated_at = now()
		 WHERE leaf_id = $1 AND (state = 'open' OR (state = $2 AND ended_by = $3))",
		&[&&leaf_id[..], &state.as_str(), &&transfer[..], &preimage.map(|p| p.to_vec())],
	).await?;
	Ok(n == 1)
}
