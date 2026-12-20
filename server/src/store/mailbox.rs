//! Mailboxes: coin records waiting for receivers who may be offline.
//!
//! A read takes one connection, from those kept for mailbox reads
//! ([`super::PoolSettings::mailbox_reads`]), and asks it at most two
//! statements whatever it finds: the messages, and the keepers'
//! acknowledgements of every head of the signer's record they carry. It
//! takes no lock, advisory or other, and waits for no round, transfer or
//! task of the pool (arca#690).

use std::collections::{BTreeMap, BTreeSet};

use crate::keeper::WireAck;

use super::{Store, StoreError};

// Separate from RECLAIM_LOCK_NS and PostgreSQL's single-bigint lock space.
const MAILBOX_LOCK_NS: i32 = 0x4D42_4F58;
const LOCK_SQL: &str = "SELECT pg_advisory_xact_lock($1, $2)";

fn lock_keys<'a>(mailboxes: impl IntoIterator<Item = &'a [u8]>) -> Vec<i32> {
	let mut keys: Vec<_> = mailboxes.into_iter().map(|key| {
		let hash = arca_covenant::script::sha256(key);
		i32::from_be_bytes(hash[..4].try_into().expect("four bytes"))
	}).collect();
	// Order the actual lock identities: even hash collisions cannot introduce
	// a lock-order inversion. Collisions only serialize unrelated mailboxes.
	keys.sort_unstable();
	keys.dedup();
	keys
}

/// Acquire the entire transaction's mailbox lock set before its first post.
/// Locks last through commit, so sequence allocation follows visibility order.
pub(super) async fn lock_mailboxes<'a>(
	t: &tokio_postgres::Transaction<'_>,
	mailboxes: impl IntoIterator<Item = &'a [u8]>,
) -> Result<(), StoreError> {
	for key in lock_keys(mailboxes) {
		t.execute(LOCK_SQL, &[&MAILBOX_LOCK_NS, &key]).await?;
	}
	Ok(())
}

/// One mailbox's messages after a cursor, oldest first: an index scan of
/// `mailbox_message_by_key (mailbox_key, cursor)` that stops at the page.
const READ_SQL: &str =
	"SELECT m.cursor, m.kind, m.leaf_id, m.payload, t.signer_entry, t.signer_hash, t.signer_sig FROM mailbox_message m
	 LEFT JOIN transfer_output o ON o.leaf_id = m.leaf_id
	 LEFT JOIN transfer t ON t.transfer_id = o.transfer_id
	 WHERE m.mailbox_key = $1 AND m.cursor > $2 AND (m.kind = 'coin' OR $4) ORDER BY m.cursor LIMIT $3";

/// Several mailboxes' messages, each after its own cursor: `page` picks the
/// cursors of the messages served (each read's page, an index scan of
/// `mailbox_message_by_key` as [`READ_SQL`]'s, the reads in order, cut at
/// the bound on rows) and only those rows are read whole, so a batch costs
/// the rows it serves and not every read's whole page. One statement, so
/// one snapshot: every cursor `page` found is there to read.
const READ_MANY_SQL: &str =
	"WITH page AS (
		SELECT q.i, m.cursor FROM unnest($1::bytea[], $2::bigint[]) WITH ORDINALITY AS q(key, after, i)
		LEFT JOIN LATERAL (
			SELECT m.cursor FROM mailbox_message m
			WHERE m.mailbox_key = q.key AND m.cursor > q.after AND (m.kind = 'coin' OR $4) ORDER BY m.cursor LIMIT $3
		) m ON true
		ORDER BY q.i, m.cursor LIMIT $5
	 )
	 SELECT p.i, m.cursor, m.kind, m.leaf_id, m.payload, t.signer_entry, t.signer_hash, t.signer_sig FROM page p
	 LEFT JOIN mailbox_message m ON m.cursor = p.cursor
	 LEFT JOIN transfer_output o ON o.leaf_id = m.leaf_id
	 LEFT JOIN transfer t ON t.transfer_id = o.transfer_id
	 ORDER BY p.i, p.cursor";

/// The keepers' acknowledgements of several heads of the signer's record,
/// each head's by keeper, as [`Store::head_acks`] reads one head's: probes
/// of `record_head_ack`'s key.
const ACKS_SQL: &str =
	"SELECT a.entry, a.hash, a.keeper, a.nonce, a.signature
	 FROM unnest($1::bigint[], $2::bytea[]) AS h(entry, hash)
	 JOIN record_head_ack a ON a.entry = h.entry AND a.hash = h.hash
	 ORDER BY a.entry, a.hash, a.keeper";

/// One message in a mailbox: a coin (`kind` `coin`, its record the payload),
/// or a notice of one (`pending`, a transfer recorded and not yet signed;
/// `withdrawn`, that transfer dropped), its JSON the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxMessage {
	/// Increases with every message the server stores; a reader passes the
	/// last cursor it read to get what came after.
	pub cursor: i64,
	pub kind: String,
	pub leaf_id: Option<[u8; 32]>,
	pub payload: Vec<u8>,
	/// For a coin a transfer made, the head of the signer's record that
	/// transfer's last signature was recorded as.
	pub signer_head: Option<super::transfers::RecordHeadRow>,
	/// The keepers' acknowledgements of `signer_head` the database held when
	/// the message was read, by keeper, as [`Store::head_acks`] reads them:
	/// read with the messages, on the same connection. None without a head.
	pub acks: Vec<WireAck>,
}

impl Store {
	/// Posts a coin record for `leaf_id` to the mailbox of `mailbox_key`.
	pub async fn mailbox_post(&self, mailbox_key: &[u8; 32], leaf_id: &[u8; 32], record: &[u8]) -> Result<i64, StoreError> {
		let mut conn = self.conn().await?;
		let t = conn.transaction().await?;
		lock_mailboxes(&t, [&mailbox_key[..]]).await?;
		let row = t.query_one(
			"INSERT INTO mailbox_message (mailbox_key, kind, leaf_id, payload) VALUES ($1, 'coin', $2, $3) RETURNING cursor",
			&[&&mailbox_key[..], &&leaf_id[..], &record],
		).await?;
		t.commit().await?;
		Ok(row.get(0))
	}

	/// Up to `limit` messages of `mailbox_key` after `after`, oldest first:
	/// coins, and when `notices`, the notices of coins pending and withdrawn
	/// too (a reader that does not ask for them reads coins alone). Each
	/// coin with a head of the signer's record carries the keepers'
	/// acknowledgements of it.
	pub async fn mailbox_read(&self, mailbox_key: &[u8; 32], after: i64, limit: i64, notices: bool)
		-> Result<Vec<MailboxMessage>, StoreError>
	{
		let conn = self.mailbox_conn().await?;
		let rows = conn.query(READ_SQL, &[&&mailbox_key[..], &after, &limit, &notices]).await?;
		let mut msgs = rows.iter().map(|r| message_of(r, 0)).collect::<Result<Vec<_>, _>>()?;
		read_acks(&conn, msgs.iter_mut()).await?;
		Ok(msgs)
	}

	/// The mailboxes of several keys in one statement, each read as
	/// [`Self::mailbox_read`] reads it after its own cursor: for each
	/// `(key, after)` of `reads`, in order, up to `limit` messages after
	/// `after`, oldest first. At most `rows` rows are read in all, a key
	/// whose mailbox is empty counting one: the answer holds the keys from
	/// the first up to where they ran out, the last of them with as many of
	/// its messages as fitted (a page shorter than `limit`, which its reader
	/// reads on from), and none of the keys after it, which its reader asks
	/// for again. A key named twice is read twice, each after its own cursor.
	pub async fn mailbox_read_many(&self, reads: &[([u8; 32], i64)], limit: i64, notices: bool, rows: i64)
		-> Result<Vec<([u8; 32], Vec<MailboxMessage>)>, StoreError>
	{
		let keys: Vec<&[u8]> = reads.iter().map(|(k, _)| &k[..]).collect();
		let afters: Vec<i64> = reads.iter().map(|(_, a)| *a).collect();
		let conn = self.mailbox_conn().await?;
		let found = conn.query(READ_MANY_SQL, &[&keys, &afters, &limit, &notices, &rows]).await?;
		let answered = found.iter().map(|r| -> Result<(i64, Option<MailboxMessage>), StoreError> {
			let cursor: Option<i64> = r.get(1);
			Ok((r.get(0), cursor.map(|_| message_of(r, 1)).transpose()?))
		}).collect::<Result<Vec<_>, _>>()?;
		let mut out = by_read(reads, answered)?;
		read_acks(&conn, out.iter_mut().flat_map(|(_, msgs)| msgs.iter_mut())).await?;
		Ok(out)
	}
}

/// One message of a mailbox from its row, its columns from `at`: the
/// cursor, kind, leaf, payload and the signer's head. Its acknowledgements
/// are read after ([`read_acks`]).
fn message_of(r: &tokio_postgres::Row, at: usize) -> Result<MailboxMessage, StoreError> {
	let leaf: Option<Vec<u8>> = r.get(at + 2);
	Ok(MailboxMessage {
		cursor: r.get(at),
		kind: r.get(at + 1),
		leaf_id: leaf.map(|l| super::array32(l, "leaf id")).transpose()?,
		payload: r.get(at + 3),
		signer_head: super::transfers::head_of(r.get(at + 4), r.get(at + 5), r.get(at + 6))?,
		acks: vec![],
	})
}

/// The answer of [`READ_MANY_SQL`], `(i, message)` for each row in the
/// order it came, as the messages of each read: `i` the read's place in
/// `reads` from 1, and a read whose mailbox held nothing after its cursor
/// one row without a message. Grouped by the read and never by its key, so
/// that two reads of one key stay two. The reads answered are always the
/// first of `reads`, in order, each once: anything else is a statement gone
/// wrong, and refused.
fn by_read(reads: &[([u8; 32], i64)], rows: impl IntoIterator<Item = (i64, Option<MailboxMessage>)>)
	-> Result<Vec<([u8; 32], Vec<MailboxMessage>)>, StoreError>
{
	let mut out: Vec<([u8; 32], Vec<MailboxMessage>)> = vec![];
	let mut at = 0i64;
	for (i, message) in rows {
		if out.is_empty() || i != at {
			let key = (i == at + 1).then(|| usize::try_from(i - 1).ok().and_then(|j| reads.get(j))).flatten()
				.ok_or_else(|| StoreError::Corrupt(format!("a mailbox read answered key {} of {} after key {}", i, reads.len(), at)))?;
			out.push((key.0, vec![]));
			at = i;
		}
		if let Some(m) = message {
			out.last_mut().expect("a read").1.push(m);
		}
	}
	Ok(out)
}

/// The heads of the signer's record `msgs` carry, each once.
fn heads_of<'m>(msgs: impl IntoIterator<Item = &'m MailboxMessage>) -> Vec<(u64, [u8; 32])> {
	let heads: BTreeSet<(u64, [u8; 32])> = msgs.into_iter().filter_map(|m| m.signer_head.map(|(entry, hash, _)| (entry, hash))).collect();
	heads.into_iter().collect()
}

/// Gives each of `msgs` with a head the acknowledgements `acks` holds of
/// that head, none when it holds none.
fn give_acks(msgs: &mut [&mut MailboxMessage], acks: &BTreeMap<(u64, [u8; 32]), Vec<WireAck>>) {
	for m in msgs.iter_mut() {
		if let Some((entry, hash, _)) = m.signer_head {
			m.acks = acks.get(&(entry, hash)).cloned().unwrap_or_default();
		}
	}
}

/// Reads into each of `msgs` the keepers' acknowledgements of its head of
/// the signer's record, every head's in one statement on `conn`, and
/// nothing when no message has a head (no coin, or only coins no transfer
/// made).
async fn read_acks<'m>(conn: &tokio_postgres::Client, msgs: impl Iterator<Item = &'m mut MailboxMessage>) -> Result<(), StoreError> {
	let mut msgs: Vec<&mut MailboxMessage> = msgs.collect();
	let heads = heads_of(msgs.iter().map(|m| &**m));
	if heads.is_empty() {
		return Ok(());
	}
	let entries = heads.iter().map(|(entry, _)| i64::try_from(*entry).map_err(|_| StoreError::Corrupt(format!("entry {}", entry))))
		.collect::<Result<Vec<i64>, _>>()?;
	let hashes: Vec<&[u8]> = heads.iter().map(|(_, hash)| &hash[..]).collect();
	let rows = conn.query(ACKS_SQL, &[&entries, &hashes]).await?;
	let mut acks: BTreeMap<(u64, [u8; 32]), Vec<WireAck>> = BTreeMap::new();
	for r in &rows {
		let entry: i64 = r.get(0);
		let entry = u64::try_from(entry).map_err(|_| StoreError::Corrupt(format!("entry {}", entry)))?;
		acks.entry((entry, super::array32(r.get(1), "head hash")?)).or_default().push(super::ack_of(r, 2));
	}
	give_acks(&mut msgs, &acks);
	Ok(())
}


#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn stable_lock_identity_and_namespace() {
		assert_eq!(lock_keys([&b""[..]]), vec![0xe3b0c442u32 as i32]);
		assert_ne!(MAILBOX_LOCK_NS, crate::delegations::RECLAIM_LOCK_NS);
		assert_eq!(LOCK_SQL, "SELECT pg_advisory_xact_lock($1, $2)");
	}

	#[test]
	fn lock_set_is_sorted_unique_and_order_independent() {
		let a = [0; 32];
		let b = [255; 32];
		let keys = lock_keys([&a[..], &b[..], &a[..]]);
		assert_eq!(keys.len(), 2);
		assert!(keys[0] < keys[1]);
		assert_eq!(keys, lock_keys([&b[..], &a[..]]));
		assert!(lock_keys(std::iter::empty()).is_empty());
	}

	fn coin(cursor: i64, head: Option<u64>) -> MailboxMessage {
		MailboxMessage {
			cursor,
			kind: "coin".into(),
			leaf_id: Some([cursor as u8; 32]),
			payload: vec![cursor as u8],
			signer_head: head.map(|e| (e, [e as u8; 32], [0x5e; 64])),
			acks: vec![],
		}
	}

	fn notice(cursor: i64) -> MailboxMessage {
		MailboxMessage { cursor, kind: "pending".into(), leaf_id: None, payload: b"{}".to_vec(), signer_head: None, acks: vec![] }
	}

	fn ack(keeper: u8) -> WireAck {
		WireAck { key: format!("{:02x}", keeper).repeat(32), nonce: "00".repeat(32), signature: "11".repeat(64) }
	}

	/// The rows of one statement come back as each read's messages, in the
	/// order of the reads and of the cursors: an empty mailbox as a read
	/// with nothing, a read cut by the bound on rows as the messages that
	/// fitted, and the reads after where the rows ran out left out.
	#[test]
	fn the_rows_come_back_by_read() {
		let (a, b, c, d) = ([0xa; 32], [0xb; 32], [0xc; 32], [0xd; 32]);
		let reads = [(a, 0), (b, 5), (c, 0), (d, 0)];
		let rows = vec![(1, Some(coin(3, None))), (1, Some(coin(9, Some(2)))), (2, None), (3, Some(notice(11)))];
		let got = by_read(&reads, rows).unwrap();
		assert_eq!(got, vec![(a, vec![coin(3, None), coin(9, Some(2))]), (b, vec![]), (c, vec![notice(11)])]);

		let empty = by_read(&reads, vec![(1, None), (2, None), (3, None), (4, None)]).unwrap();
		assert_eq!(empty, reads.iter().map(|(k, _)| (*k, vec![])).collect::<Vec<_>>(), "four empty mailboxes, each read");
		assert!(by_read(&reads, vec![]).unwrap().is_empty(), "no row, no read answered");
	}

	/// Two reads of one key, each after its own cursor, stay two: grouped
	/// by key, the second would have been folded into the first.
	#[test]
	fn two_reads_of_one_key_stay_two() {
		let k = [0x77; 32];
		let reads = [(k, 0), (k, 4)];
		let got = by_read(&reads, vec![(1, Some(coin(2, None))), (1, Some(coin(5, None))), (2, Some(coin(5, None)))]).unwrap();
		assert_eq!(got, vec![(k, vec![coin(2, None), coin(5, None)]), (k, vec![coin(5, None)])]);
		let got = by_read(&reads, vec![(1, None), (2, None)]).unwrap();
		assert_eq!(got, vec![(k, vec![]), (k, vec![])]);
	}

	/// Rows that skip a read, go back to one, or name one not asked are a
	/// statement gone wrong, and refused rather than served out of order.
	#[test]
	fn rows_out_of_their_reads_order_are_refused() {
		let reads = [([1; 32], 0), ([2; 32], 0), ([3; 32], 0)];
		for rows in [
			vec![(2, None)],
			vec![(1, None), (3, None)],
			vec![(1, None), (2, None), (1, None)],
			vec![(0, None)],
			vec![(1, None), (2, None), (3, None), (4, None)],
			vec![(-1, None)],
			vec![(0, Some(coin(1, None)))],
		] {
			let e = by_read(&reads, rows.clone()).expect_err("refused");
			assert!(matches!(e, StoreError::Corrupt(_)), "{:?}: {}", rows, e);
		}
	}

	/// Every head the messages carry is asked for once, whatever the
	/// messages sharing it; notices and coins without a head ask nothing.
	#[test]
	fn each_head_is_asked_for_once() {
		let msgs = [coin(1, Some(7)), coin(2, None), coin(3, Some(4)), notice(4), coin(5, Some(7)), coin(6, Some(4))];
		assert_eq!(heads_of(&msgs), vec![(4, [4; 32]), (7, [7; 32])]);
		assert!(heads_of(&[coin(1, None), notice(2)]).is_empty(), "nothing to ask: no second statement");
		assert!(heads_of(&[]).is_empty());
	}

	/// Each coin gets its own head's acknowledgements, in the keepers' order
	/// the statement read them in, a head without any none; notices and
	/// coins without a head none.
	#[test]
	fn each_coin_gets_its_own_heads_acks() {
		let mut msgs = vec![coin(1, Some(7)), coin(2, None), coin(3, Some(4)), notice(4), coin(5, Some(7)), coin(6, Some(9))];
		let acks = BTreeMap::from([((7, [7; 32]), vec![ack(1), ack(2), ack(3)]), ((4, [4; 32]), vec![ack(2)])]);
		give_acks(&mut msgs.iter_mut().collect::<Vec<_>>(), &acks);
		let got: Vec<_> = msgs.iter().map(|m| (m.cursor, m.acks.clone())).collect();
		assert_eq!(got, vec![
			(1, vec![ack(1), ack(2), ack(3)]),
			(2, vec![]),
			(3, vec![ack(2)]),
			(4, vec![]),
			(5, vec![ack(1), ack(2), ack(3)]),
			(6, vec![]),
		]);
		// A head's acknowledgements are its own: one of the same entry and
		// another hash has none of them.
		let mut other = vec![MailboxMessage { signer_head: Some((7, [8; 32], [0x5e; 64])), ..coin(8, None) }];
		give_acks(&mut other.iter_mut().collect::<Vec<_>>(), &acks);
		assert!(other[0].acks.is_empty());
	}

	/// The statements a read makes: the many-keys read picks its page by
	/// cursor alone, reads whole only the rows it serves, and reads them in
	/// the order of the reads and their cursors; the acknowledgements of
	/// every head are one statement, by keeper as `head_acks` reads them.
	#[test]
	fn the_statements_read_what_they_serve() {
		let page = READ_MANY_SQL.split("SELECT p.i").next().unwrap();
		assert!(!page.contains("payload"), "the page is picked by cursor, payloads unread");
		assert!(page.contains("ORDER BY m.cursor LIMIT $3") && page.contains("ORDER BY q.i, m.cursor LIMIT $5"));
		assert!(READ_MANY_SQL.trim_end().ends_with("ORDER BY p.i, p.cursor"));
		assert!(READ_SQL.contains("WHERE m.mailbox_key = $1 AND m.cursor > $2") && READ_SQL.trim_end().ends_with("ORDER BY m.cursor LIMIT $3"));
		assert!(ACKS_SQL.trim_end().ends_with("ORDER BY a.entry, a.hash, a.keeper"));
		for sql in [READ_SQL, READ_MANY_SQL, ACKS_SQL] {
			assert!(!sql.contains("pg_advisory") && !sql.contains("FOR UPDATE") && !sql.contains("FOR SHARE"), "a read locks nothing");
		}
	}
}
