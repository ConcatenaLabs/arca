//! Out-of-round transfers, in two steps around the operator's signature.
//!
//! [`Store::record_transfer`] runs before any signature exists: it marks every
//! input spent by the transfer, takes the output leaves' operator nonces, and
//! reserves their keys and every new script, in one database transaction.
//! Only then does the server ask for `S`'s signatures, so a spend it signs is
//! always one it has durably recorded, and a second spend of the same leaf is
//! refused by the database whatever the timing. It posts each output to its
//! mailbox as pending in the same transaction, so a receiver knows of the
//! coin while the sender's post waits for the signer or its keepers.
//! [`Store::complete_transfer`] stores the signatures and the receivers' coin
//! records and posts them to their mailboxes; [`Store::drop_transfer`]
//! withdraws the pending outputs, naming why. A request repeated byte for
//! byte finds its transfer and gets the same answer.

use std::collections::{HashMap, HashSet};

use super::coins::{insert_coin, leaf_row};
use super::{array32, LeafRow, NewCoin, Store, StoreError};

/// One input of a transfer to record.
#[derive(Debug, Clone)]
pub struct NewTransferInput {
	pub leaf_id: [u8; 32],
	pub checkpoint_value: u64,
	pub checkpoint_owner_sig: [u8; 64],
	pub reassignment_owner_sig: [u8; 64],
	/// The checkpoint the input moves into: a new Arca script.
	pub checkpoint_script: Vec<u8>,
}

/// A reassignment as the merge rule keeps it: the hash of its output 0's
/// record, and its inputs and outputs, encoded by the caller.
#[derive(Debug, Clone)]
pub struct NewReassignment {
	pub first_output: [u8; 32],
	pub inputs: Vec<u8>,
	pub outputs: Vec<u8>,
}

/// One output of a transfer to record: its coin (pending, its record empty
/// until signed), the mailbox it goes to, and the notice posted there as
/// pending when the transfer is recorded (its JSON).
#[derive(Debug, Clone)]
pub struct NewTransferOutput {
	pub coin: NewCoin,
	pub mailbox_key: [u8; 32],
	pub notice: Vec<u8>,
}

/// An input of a stored transfer: its leaf id, its checkpoint's value, and
/// the operator's checkpoint and reassignment signatures once made.
pub type StoredInput = ([u8; 32], u64, Option<([u8; 64], [u8; 64])>);

/// A transfer as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRow {
	pub transfer_id: [u8; 32],
	pub signed: bool,
	/// In order.
	pub inputs: Vec<StoredInput>,
	/// `(leaf id, mailbox key)`, in order.
	pub outputs: Vec<([u8; 32], [u8; 32])>,
	/// The entry of the signer's record its last signature was recorded as,
	/// that entry's running hash, and the signer's signature over them: once
	/// signed, by a server that kept it.
	pub signer_head: Option<RecordHeadRow>,
}

/// A head of the signer's record as the database keeps it: the entry, its
/// running hash, and the signer's signature over them.
pub type RecordHeadRow = (u64, [u8; 32], [u8; 64]);

/// The head a transfer's row keeps, from its three columns.
pub(crate) fn head_of(entry: Option<i64>, hash: Option<Vec<u8>>, sig: Option<Vec<u8>>) -> Result<Option<RecordHeadRow>, StoreError> {
	match (entry, hash, sig) {
		(Some(n), Some(h), Some(s)) => Ok(Some((n as u64, array32(h, "signer hash")?, sig64(s)?))),
		_ => Ok(None),
	}
}

fn sig64(v: Vec<u8>) -> Result<[u8; 64], StoreError> {
	v.try_into().map_err(|v: Vec<u8>| StoreError::Corrupt(format!("a signature of {} bytes", v.len())))
}

impl Store {
	/// Whether the coin `leaf` is the output of a transfer that paid it to
	/// a mailbox other than its inputs': a payment from someone else, as the
	/// operator's own records show it (each input's mailbox is the one its
	/// owner key is bound to, or the one the transfer that made it posted it
	/// to). A wallet's change from its own payment goes back to its own
	/// mailbox, so it is not; nor is a coin no transfer made. An input whose
	/// mailbox the records do not hold counts as another's.
	pub async fn paid_by_another(&self, leaf: &[u8; 32]) -> Result<bool, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt(
			"SELECT o.mailbox_key, lo.owner_key,
			        ARRAY(SELECT COALESCE(m.mailbox_key, io.mailbox_key)
			              FROM transfer_input i JOIN leaf l ON l.leaf_id = i.leaf_id
			              LEFT JOIN leaf_mailbox m ON m.owner_key = l.owner_key
			              LEFT JOIN transfer_output io ON io.leaf_id = i.leaf_id
			              WHERE i.transfer_id = o.transfer_id)
			 FROM transfer_output o JOIN leaf lo ON lo.leaf_id = o.leaf_id WHERE o.leaf_id = $1",
			&[&&leaf[..]],
		).await?;
		let Some(r) = r else { return Ok(false) };
		let out: Vec<u8> = r.get(0);
		let owner: Vec<u8> = r.get(1);
		let ins: Vec<Option<Vec<u8>>> = r.get(2);
		// An output that named no mailbox is posted to its leaf's own key: a
		// key its sender chose, which proves nothing about who holds it.
		if out == owner {
			return Ok(false);
		}
		Ok(ins.is_empty() || ins.iter().any(|m| m.as_deref() != Some(&out[..])))
	}

	/// The transfer `transfer_id`, if recorded.
	pub async fn transfer(&self, transfer_id: &[u8; 32]) -> Result<Option<TransferRow>, StoreError> {
		let conn = self.conn().await?;
		let row = conn.query_opt("SELECT state, signer_entry, signer_hash, signer_sig FROM transfer WHERE transfer_id = $1",
			&[&&transfer_id[..]]).await?;
		let (signed, signer_head) = match row {
			Some(r) => (r.get::<_, &str>(0) == "signed", head_of(r.get(1), r.get(2), r.get(3))?),
			None => return Ok(None),
		};
		let ins = conn.query(
			"SELECT leaf_id, checkpoint_value, checkpoint_operator_sig, reassignment_operator_sig
			 FROM transfer_input WHERE transfer_id = $1 ORDER BY idx",
			&[&&transfer_id[..]],
		).await?;
		let inputs = ins.iter().map(|r| {
			let cp: Option<Vec<u8>> = r.get(2);
			let re: Option<Vec<u8>> = r.get(3);
			let sigs = match (cp, re) {
				(Some(a), Some(b)) => Some((sig64(a)?, sig64(b)?)),
				_ => None,
			};
			Ok((array32(r.get(0), "leaf id")?, r.get::<_, i64>(1) as u64, sigs))
		}).collect::<Result<Vec<_>, StoreError>>()?;
		let outs = conn.query("SELECT leaf_id, mailbox_key FROM transfer_output WHERE transfer_id = $1 ORDER BY idx",
			&[&&transfer_id[..]]).await?;
		let outputs = outs.iter().map(|r| Ok((array32(r.get(0), "leaf id")?, array32(r.get(1), "mailbox key")?)))
			.collect::<Result<Vec<_>, StoreError>>()?;
		Ok(Some(TransferRow { transfer_id: *transfer_id, signed, inputs, outputs, signer_head }))
	}

	/// Records a transfer before it is signed: see the [module
	/// documentation](self). First acquires the two-argument RECLAIM-D node
	/// advisory locks and runs the final in-transaction step-bound check when
	/// `steps.check` is set. Then `admit` is given every reassignment
	/// already recorded with the same output 0 (`(inputs, outputs)` as
	/// encoded), under a lock on that output, and refuses the transfer when
	/// one transaction could satisfy it and one of them. Then refuses an input
	/// that is not live or is spent already, a nonce not issued or taken, a
	/// key or script already known. `messages`, the ones the signer is to
	/// sign for it, `delegations`, and `locks` are recorded atomically in the
	/// same transaction, and each output's notice is posted to its mailbox as
	/// pending.
	#[allow(clippy::too_many_arguments)]
	pub(crate) async fn record_transfer<F>(&self, transfer_id: &[u8; 32], reassignment: &NewReassignment, admit: F,
		inputs: &[NewTransferInput], outputs: &[NewTransferOutput], messages: &[super::SignerMessage],
		delegations: &[([u8; 32], [u8; 64])], locks: &[super::NewLock],
		ended_locks: &[([u8; 32], super::LockState, Option<[u8; 32]>)], steps: &super::ReclaimStepCheck<'_>)
		-> Result<(), StoreError>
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
				record_transfer_in(&t, transfer_id, reassignment, &admit, inputs, outputs, messages).await?;
				super::delegations::insert_delegations_in(&t, transfer_id, delegations).await?;
				super::locks::insert_locks_on(&t, transfer_id, locks).await?;
				let mut sorted_ended: Vec<&([u8; 32], super::LockState, Option<[u8; 32]>)> = ended_locks.iter().collect();
				sorted_ended.sort_unstable_by_key(|(id, ..)| *id);
				for (leaf_id, state, preimage) in sorted_ended {
					if !super::locks::end_lock_in(&t, leaf_id, *state, preimage.as_ref(), transfer_id).await? {
						return Err(StoreError::LockEnded(super::hex(leaf_id)));
					}
				}
				t.commit().await?;
				Ok(())
			}.await;
			match res {
				Err(e) if attempt == 0 && e.is_deadlock() => {
					log::warn!("record_transfer {}: deadlock detected, retrying once", super::hex(transfer_id));
					continue;
				},
				other => return other,
			}
		}
		unreachable!()
	}

	/// Completes a recorded transfer: the operator's signatures, each output's
	/// coin record, live, and posted to its mailbox, and the head of the
	/// signer's record its last signature was recorded as. All or nothing.
	pub async fn complete_transfer(&self, transfer_id: &[u8; 32], sigs: &[([u8; 64], [u8; 64])], records: &[([u8; 32], Vec<u8>)],
		head: Option<RecordHeadRow>) -> Result<(), StoreError>
	{
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		let state = t.query_one("SELECT state FROM transfer WHERE transfer_id = $1 FOR UPDATE", &[&&transfer_id[..]]).await?;
		if state.get::<_, &str>(0) == "signed" {
			return Ok(());
		}
		let destinations = t.query(
			"SELECT mailbox_key FROM transfer_output WHERE transfer_id = $1
			 UNION SELECT payer_mailbox FROM swap_lock WHERE made_by = $1",
			&[&&transfer_id[..]],
		).await?;
		let mailboxes: Vec<Vec<u8>> = destinations.iter().map(|r| r.get(0)).collect();
		super::mailbox::lock_mailboxes(&t, mailboxes.iter().map(Vec::as_slice)).await?;
		for (k, (cp, re)) in sigs.iter().enumerate() {
			t.execute(
				"UPDATE transfer_input SET checkpoint_operator_sig = $3, reassignment_operator_sig = $4
				 WHERE transfer_id = $1 AND idx = $2",
				&[&&transfer_id[..], &(k as i16), &&cp[..], &&re[..]],
			).await?;
		}
		for (leaf_id, record) in records {
			t.execute("UPDATE leaf SET record = $2, state = 'live', updated_at = now() WHERE leaf_id = $1 AND state = 'pending'",
				&[&&leaf_id[..], &record]).await?;
			t.execute(
				"INSERT INTO mailbox_message (mailbox_key, kind, leaf_id, payload)
				 SELECT mailbox_key, 'coin', leaf_id, $2 FROM transfer_output WHERE transfer_id = $1 AND leaf_id = $3",
				&[&&transfer_id[..], &record, &&leaf_id[..]],
			).await?;
			// A lock's record goes to its payer too, to the mailbox it names
			// (its key for the lock when it names none), so that a restore
			// of either holder finds it.
			t.execute(
				"INSERT INTO mailbox_message (mailbox_key, kind, leaf_id, payload)
				 SELECT payer_mailbox, 'coin', leaf_id, $2 FROM swap_lock WHERE made_by = $1 AND leaf_id = $3",
				&[&&transfer_id[..], &record, &&leaf_id[..]],
			).await?;
		}
		t.execute("UPDATE transfer SET state = 'signed', signer_entry = $2, signer_hash = $3, signer_sig = $4 WHERE transfer_id = $1",
			&[&&transfer_id[..], &head.map(|h| h.0 as i64), &head.map(|h| h.1.to_vec()), &head.map(|h| h.2.to_vec())]).await?;
		t.commit().await?;
		Ok(())
	}

	/// Drops the record of transfer `transfer_id`, recorded and never signed:
	/// its new coins (pending, never posted but as pending), its
	/// reassignment, its inputs' checkpoint scripts and delegations, and the
	/// transfer itself,
	/// and gives each of its inputs back to its owner, live again, all or
	/// nothing. Each output's pending notice is withdrawn in its mailbox,
	/// naming `reason`. For a transfer the signer refused before signing
	/// anything of it. Returns the inputs given back; none when the transfer
	/// is not recorded or was signed.
	pub async fn drop_transfer(&self, transfer_id: &[u8; 32], reason: &str) -> Result<Vec<[u8; 32]>, StoreError> {
		for attempt in 0..2 {
			let mut conn = self.conn().await?;
			let t = conn.transaction().await?;
			let res: Result<Vec<[u8; 32]>, StoreError> = async {
				let back = drop_transfer_in(&t, transfer_id, reason).await?;
				t.commit().await?;
				Ok(back)
			}.await;
			match res {
				Err(e) if attempt == 0 && e.is_deadlock() => {
					log::warn!("drop_transfer {}: deadlock detected, retrying once", super::hex(transfer_id));
					continue;
				},
				other => return other,
			}
		}
		unreachable!()
	}

	/// Every transfer recorded and not yet signed, oldest first.
	pub async fn recorded_transfers(&self) -> Result<Vec<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let rows = conn.query("SELECT transfer_id FROM transfer WHERE state = 'recorded' ORDER BY created_at", &[]).await?;
		rows.iter().map(|r| array32(r.get(0), "transfer id")).collect()
	}

	/// Posts `notice` to `mailbox` as pending for the coin `leaf_id` unless a
	/// notice of that coin, pending or withdrawn, is in the mailbox already.
	/// Returns whether it posted one.
	pub async fn post_notice_once(&self, mailbox: &[u8; 32], leaf_id: &[u8; 32], notice: &[u8]) -> Result<bool, StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		super::mailbox::lock_mailboxes(&t, [&mailbox[..]]).await?;
		let n = t.execute(
			"INSERT INTO mailbox_message (mailbox_key, kind, leaf_id, payload)
			 SELECT $1, 'pending', NULL, $3 WHERE NOT EXISTS (
			     SELECT 1 FROM mailbox_message WHERE mailbox_key = $1
			     AND CASE WHEN kind IN ('pending', 'withdrawn') THEN convert_from(payload, 'UTF8')::jsonb->>'leaf_id' END = $2)",
			&[&&mailbox[..], &super::hex(leaf_id), &notice],
		).await?;
		t.commit().await?;
		Ok(n == 1)
	}

	/// Which of `scripts` have been seen paid by an output, in the mempool or a
	/// block.
	pub async fn sighted(&self, scripts: &[Vec<u8>]) -> Result<HashSet<Vec<u8>>, StoreError> {
		if scripts.is_empty() {
			return Ok(HashSet::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query("SELECT DISTINCT script_pubkey FROM script_sighting WHERE script_pubkey = ANY($1)", &[&scripts]).await?;
		Ok(rows.iter().map(|r| r.get(0)).collect())
	}

	/// Total sighting counts for each script in `scripts` across both
	/// `script_sighting` (leaf/checkpoint/board/connector scripts) and
	/// `tree_sighting` (tree node/entry scripts). Scripts with zero sightings
	/// are omitted from the returned map.
	pub async fn sighting_counts(&self, scripts: &[Vec<u8>]) -> Result<HashMap<Vec<u8>, u64>, StoreError> {
		if scripts.is_empty() {
			return Ok(HashMap::new());
		}
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT script_pubkey, COUNT(*)::bigint
			 FROM (
			     SELECT script_pubkey FROM script_sighting WHERE script_pubkey = ANY($1)
			     UNION ALL
			     SELECT script_pubkey FROM tree_sighting WHERE script_pubkey = ANY($1)
			 ) s
			 GROUP BY script_pubkey",
			&[&scripts],
		).await?;
		rows.iter().map(|r| {
			let n: i64 = r.get(1);
			let count = u64::try_from(n).map_err(|_| StoreError::Corrupt(format!("sighting count {}", n)))?;
			Ok((r.get(0), count))
		}).collect()
	}

	/// The transfer that made the coin `leaf_id`, when a transfer did.
	pub async fn made_by_transfer(&self, leaf_id: &[u8; 32]) -> Result<Option<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt("SELECT transfer_id FROM transfer_output WHERE leaf_id = $1", &[&&leaf_id[..]]).await?;
		r.map(|r| array32(r.get(0), "transfer id")).transpose()
	}

	/// Whether `leaf_id` is the input of a transfer: an open out-of-round
	/// reassignment, until a round takes the coins it made.
	pub async fn spent_by_transfer(&self, leaf_id: &[u8; 32]) -> Result<Option<[u8; 32]>, StoreError> {
		let conn = self.conn().await?;
		let r = conn.query_opt("SELECT transfer_id FROM transfer_input WHERE leaf_id = $1", &[&&leaf_id[..]]).await?;
		r.map(|r| array32(r.get(0), "transfer id")).transpose()
	}

	/// Batched [`Self::spent_by_transfer`]: maps each `leaf_id` in `leaf_ids`
	/// that appears in `transfer_input` to its `transfer_id`.
	pub async fn spent_by_transfer_batch(&self, leaf_ids: &[[u8; 32]]) -> Result<std::collections::HashMap<[u8; 32], [u8; 32]>, StoreError> {
		if leaf_ids.is_empty() {
			return Ok(std::collections::HashMap::new());
		}
		let ids: Vec<&[u8]> = leaf_ids.iter().map(|l| &l[..]).collect();
		let conn = self.conn().await?;
		let rows = conn.query(
			"SELECT leaf_id, transfer_id FROM transfer_input WHERE leaf_id = ANY($1)",
			&[&ids],
		).await?;
		let mut out = std::collections::HashMap::with_capacity(rows.len());
		for r in rows {
			out.insert(array32(r.get(0), "leaf id")?, array32(r.get(1), "transfer id")?);
		}
		Ok(out)
	}
}

/// Drops recorded transfer `transfer_id` inside an open database transaction
/// `t`: shared by [`Store::drop_transfer`] and [`Store::drop_order_fill`].
pub(super) async fn drop_transfer_in(t: &tokio_postgres::Transaction<'_>, transfer_id: &[u8; 32], reason: &str)
	-> Result<Vec<[u8; 32]>, StoreError>
{
	let state = t.query_opt("SELECT state FROM transfer WHERE transfer_id = $1 FOR UPDATE", &[&&transfer_id[..]]).await?;
	if state.as_ref().map(|r| r.get::<_, &str>(0)) != Some("recorded") {
		return Ok(vec![]);
	}
	let inputs: Vec<Vec<u8>> = t.query("SELECT leaf_id FROM transfer_input WHERE transfer_id = $1", &[&&transfer_id[..]]).await?
		.iter().map(|r| r.get(0)).collect();
	let posted = t.query("SELECT leaf_id, mailbox_key FROM transfer_output WHERE transfer_id = $1 ORDER BY idx",
		&[&&transfer_id[..]]).await?;
	let outputs: Vec<Vec<u8>> = posted.iter().map(|r| r.get(0)).collect();
	let mailboxes: Vec<Vec<u8>> = posted.iter().map(|r| r.get(1)).collect();
	super::mailbox::lock_mailboxes(t, mailboxes.iter().map(Vec::as_slice)).await?;
	for r in &posted {
		let leaf: Vec<u8> = r.get(0);
		let mailbox: Vec<u8> = r.get(1);
		let notice = serde_json::json!({"leaf_id": super::hex(&leaf), "transfer_id": super::hex(transfer_id), "reason": reason});
		t.execute("INSERT INTO mailbox_message (mailbox_key, kind, leaf_id, payload) VALUES ($1, 'withdrawn', NULL, $2)",
			&[&mailbox, &notice.to_string().into_bytes()]).await?;
	}
	t.execute("DELETE FROM reassignment WHERE transfer_id = $1", &[&&transfer_id[..]]).await?;
	t.execute("DELETE FROM transfer_output WHERE transfer_id = $1", &[&&transfer_id[..]]).await?;
	t.execute("DELETE FROM leaf WHERE leaf_id = ANY($1) AND state = 'pending'", &[&outputs]).await?;
	t.execute(
		"DELETE FROM arca_script a WHERE ((a.kind = 'checkpoint' AND a.leaf_id = ANY($1)) OR a.leaf_id = ANY($2))
		 AND NOT EXISTS (SELECT 1 FROM script_sighting s WHERE s.script_pubkey = a.script_pubkey)
		 AND NOT EXISTS (SELECT 1 FROM leaf l WHERE l.script_pubkey = a.script_pubkey)",
		&[&inputs, &outputs],
	).await?;
	t.execute("DELETE FROM transfer_input WHERE transfer_id = $1", &[&&transfer_id[..]]).await?;
	// The inputs' delegations into it go with it: they name outputs that
	// will never exist, and each coin given back may delegate again.
	t.execute("DELETE FROM delegation WHERE transfer_id = $1", &[&&transfer_id[..]]).await?;
	t.execute("DELETE FROM transfer WHERE transfer_id = $1", &[&&transfer_id[..]]).await?;
	// A lock it made goes with it; one it ended is open again.
	t.execute("DELETE FROM swap_lock WHERE made_by = $1", &[&&transfer_id[..]]).await?;
	t.execute("UPDATE swap_lock SET state = 'open', ended_by = NULL, updated_at = now() WHERE ended_by = $1",
		&[&&transfer_id[..]]).await?;
	let back = t.query(
		"UPDATE leaf SET state = 'live', spent_by = NULL, updated_at = now()
		 WHERE leaf_id = ANY($1) AND state = 'spent' AND spent_by = $2 RETURNING leaf_id",
		&[&inputs, &&transfer_id[..]],
	).await?;
	back.iter().map(|r| array32(r.get(0), "leaf id")).collect()
}

/// [`Store::record_transfer`] inside the database transaction `t`, which the
/// caller commits: a fill of a resting order records its transfer, the order
/// coin's spend and the fill together.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_transfer_in<F>(t: &tokio_postgres::Transaction<'_>, transfer_id: &[u8; 32], reassignment: &NewReassignment,
	admit: F, inputs: &[NewTransferInput], outputs: &[NewTransferOutput], messages: &[super::SignerMessage]) -> Result<(), StoreError>
where
	F: FnOnce(&[(Vec<u8>, Vec<u8>)]) -> Result<(), String>,
{
	super::coins::claim_keys(t, outputs.iter().map(|o| o.coin.owner_key.to_vec()).collect()).await?;
	// One reassignment at a time per output 0: two that could be merged
	// always agree there.
	let lock = i64::from_le_bytes(reassignment.first_output[..8].try_into().expect("8 bytes"));
	t.execute("SELECT pg_advisory_xact_lock($1)", &[&lock]).await?;
	let seen = t.query("SELECT inputs, outputs FROM reassignment WHERE first_output = $1",
		&[&&reassignment.first_output[..]]).await?;
	let seen: Vec<(Vec<u8>, Vec<u8>)> = seen.iter().map(|r| (r.get(0), r.get(1))).collect();
	admit(&seen).map_err(StoreError::Mergeable)?;
	// Lock input leaf rows in canonical leaf_id order to prevent lock-order
	// deadlocks across concurrent requests sharing inputs.
	let mut lock_order: Vec<[u8; 32]> = inputs.iter().map(|i| i.leaf_id).collect();
	lock_order.sort_unstable();
	lock_order.dedup();
	for leaf_id in &lock_order {
		let r = t.query_opt(
			"SELECT leaf_id, kind::text, asset, value, owner_key, script_pubkey, hops, record, state::text, spent_by
			 FROM leaf WHERE leaf_id = $1 FOR UPDATE",
			&[&&leaf_id[..]],
		).await?;
		let leaf: LeafRow = match r {
			Some(r) => leaf_row(&r)?,
			None => return Err(StoreError::LeafUnknown(super::hex(leaf_id))),
		};
		match leaf.state {
			super::LeafState::Live => {},
			super::LeafState::Spent => return Err(StoreError::LeafSpent(super::hex(leaf_id))),
			other => return Err(StoreError::LeafNotLive(super::hex(leaf_id), other.as_str())),
		}
	}
	t.execute("INSERT INTO transfer (transfer_id, request_hash, state) VALUES ($1, $1, 'recorded')",
		&[&&transfer_id[..]]).await?;
	for (k, i) in inputs.iter().enumerate() {
		let value = i64::try_from(i.checkpoint_value).map_err(|_| StoreError::Corrupt("value".into()))?;
		let r = t.execute(
			"INSERT INTO transfer_input (transfer_id, idx, leaf_id, checkpoint_value, checkpoint_owner_sig, reassignment_owner_sig)
			 VALUES ($1, $2, $3, $4, $5, $6)",
			&[&&transfer_id[..], &(k as i16), &&i.leaf_id[..], &value, &&i.checkpoint_owner_sig[..], &&i.reassignment_owner_sig[..]],
		).await;
		if let Err(e) = r {
			if StoreError::is_unique(&e, "transfer_input_leaf_id_key") {
				return Err(StoreError::LeafSpent(super::hex(&i.leaf_id)));
			}
			return Err(e.into());
		}
		t.execute("UPDATE leaf SET state = 'spent', spent_by = $2, updated_at = now() WHERE leaf_id = $1",
			&[&&i.leaf_id[..], &&transfer_id[..]]).await?;
		let r = t.execute("INSERT INTO arca_script (script_pubkey, kind, leaf_id) VALUES ($1, 'checkpoint', $2)",
			&[&i.checkpoint_script, &&i.leaf_id[..]]).await;
		if let Err(e) = r {
			if StoreError::is_unique(&e, "arca_script_pkey") {
				return Err(StoreError::ScriptReused);
			}
			return Err(e.into());
		}
	}
	super::mailbox::lock_mailboxes(t, outputs.iter().map(|o| &o.mailbox_key[..])).await?;
	for (k, o) in outputs.iter().enumerate() {
		insert_coin(&t, &o.coin).await?;
		t.execute("INSERT INTO transfer_output (transfer_id, idx, leaf_id, mailbox_key) VALUES ($1, $2, $3, $4)",
			&[&&transfer_id[..], &(k as i16), &&o.coin.leaf_id[..], &&o.mailbox_key[..]]).await?;
		t.execute("INSERT INTO mailbox_message (mailbox_key, kind, leaf_id, payload) VALUES ($1, 'pending', NULL, $2)",
			&[&&o.mailbox_key[..], &o.notice]).await?;
	}
	t.execute("INSERT INTO reassignment (transfer_id, first_output, inputs, outputs) VALUES ($1, $2, $3, $4)",
		&[&&transfer_id[..], &&reassignment.first_output[..], &reassignment.inputs, &reassignment.outputs]).await?;
	super::insert_messages(&t, messages).await?;
	Ok(())
}
