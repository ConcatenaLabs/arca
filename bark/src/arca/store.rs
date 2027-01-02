//! The wallet's store: one SQLite database in the wallet's directory.
//!
//! It keeps what the specification says a client stores, and the wallet's own
//! bookkeeping:
//!
//! - **every owner nonce the wallet has drawn**, with the key it gives and what
//!   it was for. A nonce is written before its key is handed out or signs
//!   anything, and is never deleted: a key signs for one leaf only, and a
//!   nonce used twice would give two leaves one key;
//! - **every coin it holds or has held**, by leaf id, with its coin record
//!   (from which its lineage and every transaction that brings it on-chain
//!   follow), its state and its salt. A salt is unique: the wallet refuses a
//!   coin at a salt it has held a coin under, since its old pairs would spend
//!   it;
//! - **every forfeit it signs**, written before the signature leaves the
//!   wallet: the coin, the round and connector output it is bound to, the
//!   unlock hash, the refund delay and the margin, so the wallet can find the
//!   forfeit's output on the chain, read a preimage from its claim, or take
//!   the refund, whatever the server says;
//! - **every head of the operator's signer's record it was shown**, by
//!   entry, with its running hash and the signer's signature over them: a
//!   witness of the record outside the server, which the wallet hands back
//!   on every contact and checks every later showing against; and for each
//!   coin a transfer made, the entry of the record that transfer was
//!   recorded at;
//! - the transactions its coins rest on (rounds, boards), its participations
//!   with the new leaves it validated for them, its board registrations and
//!   transfer requests, each kept until the server answers it, its
//!   swaps, its mailbox cursor, its exits, the refusals it made, and its
//!   on-chain derivation indices;
//! - **every order it places on the chain**, by the participation that
//!   offboards it: its terms, the index of its order key, its amount, and
//!   once its round's offboard output is known, that output. Where the order
//!   rests and what filled it are read from the chain each time, never kept,
//!   so a rollback undoes a fill in what the wallet says as it does on the
//!   chain;
//! - **every channel leaf's latest state** ([`super::channel`]): the state
//!   both sides signed with both signatures, the latest credit note with the
//!   operator's signature, and a state it signed and sent whose answer it has
//!   not seen, so the same request goes again.
//!
//! The mnemonic is not here; it is the `mnemonic` file beside the database.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};

use super::Error;

// Eligibility is indexed too: even many historical participations naming the
// same leaf cannot turn a membership check into a scan of those participations.
const GIVEN_IN_ROUND: &str = "SELECT participation_given.leaf_id FROM participation_given
    CROSS JOIN participation ON participation.id = participation_given.pid
    WHERE participation_given.leaf_id = ?1 AND participation_given.in_round = 1
      AND participation.state NOT IN ('released', 'withdrawn', 'refused', 'lost') LIMIT 1";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS nonce (
	nonce BLOB PRIMARY KEY,
	owner_key BLOB NOT NULL UNIQUE,
	purpose TEXT NOT NULL,
	state TEXT NOT NULL,
	leaf_id TEXT,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS coin (
	leaf_id TEXT PRIMARY KEY,
	owner_nonce BLOB NOT NULL REFERENCES nonce(nonce),
	kind TEXT NOT NULL,
	asset TEXT NOT NULL,
	value INTEGER NOT NULL,
	record BLOB NOT NULL,
	salt BLOB NOT NULL UNIQUE,
	state TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	expiry INTEGER NOT NULL,
	bases TEXT NOT NULL,
	spent_by TEXT,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS coin_state ON coin(state);
CREATE INDEX IF NOT EXISTS coin_kind ON coin(kind);
CREATE INDEX IF NOT EXISTS coin_owner_nonce ON coin(owner_nonce);
CREATE INDEX IF NOT EXISTS coin_active_state ON coin(state, leaf_id) WHERE state NOT IN ('spent', 'exited');
CREATE TABLE IF NOT EXISTS tx (txid TEXT PRIMARY KEY, raw BLOB NOT NULL, role TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS participation (
	id TEXT PRIMARY KEY,
	body TEXT NOT NULL,
	given TEXT NOT NULL,
	wanted TEXT NOT NULL,
	state TEXT NOT NULL,
	preimage TEXT,
	round TEXT,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS participation_state ON participation(state);
CREATE INDEX IF NOT EXISTS participation_round ON participation(round);
CREATE TABLE IF NOT EXISTS transfer (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	body TEXT NOT NULL,
	inputs TEXT NOT NULL,
	state TEXT NOT NULL,
	answer TEXT,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS transfer_state ON transfer(state);
CREATE TABLE IF NOT EXISTS board_request (
	leaf_id TEXT PRIMARY KEY,
	body TEXT NOT NULL,
	state TEXT NOT NULL,
	answer TEXT,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS board_request_state ON board_request(state);
CREATE TABLE IF NOT EXISTS swap (
	id TEXT PRIMARY KEY,
	role TEXT NOT NULL,
	offer TEXT NOT NULL,
	accept TEXT,
	state TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS swap_state ON swap(state);
CREATE INDEX IF NOT EXISTS swap_open ON swap(created_at, id) WHERE state NOT IN ('done', 'cancelled', 'returned');
CREATE TABLE IF NOT EXISTS mailbox (key BLOB PRIMARY KEY, cursor INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mailbox_retry (leaf_id TEXT PRIMARY KEY, record BLOB NOT NULL, reason TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS exit (leaf_id TEXT PRIMARY KEY, state TEXT NOT NULL, txs TEXT NOT NULL, claim TEXT);
CREATE TABLE IF NOT EXISTS forfeit (
	leaf_id TEXT NOT NULL,
	participation TEXT NOT NULL,
	round TEXT NOT NULL,
	connector_vout INTEGER NOT NULL,
	unlock_hash TEXT NOT NULL,
	refund_units INTEGER NOT NULL,
	margin INTEGER NOT NULL,
	from_height INTEGER NOT NULL,
	state TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	PRIMARY KEY (leaf_id, round)
);
CREATE TABLE IF NOT EXISTS refusal (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, what TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS signer_seen (entry INTEGER PRIMARY KEY, hash TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS coin_entry (leaf_id TEXT PRIMARY KEY, entry INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS fill_spent (spent_leaf_id TEXT PRIMARY KEY, by_leaf_id TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS fill_spent_by ON fill_spent(by_leaf_id);
CREATE TABLE IF NOT EXISTS fill_indexed (by_leaf_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS plan (
	id TEXT PRIMARY KEY,
	coin TEXT NOT NULL,
	body TEXT NOT NULL,
	state TEXT NOT NULL,
	status TEXT,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS maker_order (
	id TEXT PRIMARY KEY,
	terms TEXT NOT NULL,
	key_index INTEGER NOT NULL,
	amount INTEGER NOT NULL,
	placed_at TEXT,
	unlock_after INTEGER,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS channel (leaf_id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS resting_order (
	id TEXT PRIMARY KEY,
	nonce BLOB NOT NULL,
	terms TEXT NOT NULL,
	amount INTEGER NOT NULL,
	credit_nonces TEXT NOT NULL,
	order_leaf TEXT,
	state TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS deposit (leaf_id TEXT PRIMARY KEY, id TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS deposit_sent (leaf_id TEXT NOT NULL, tower TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY (leaf_id, tower));
CREATE TABLE IF NOT EXISTS tower_deposit (
	id TEXT PRIMARY KEY,
	owner TEXT NOT NULL,
	leaf_id TEXT NOT NULL,
	record BLOB NOT NULL,
	bases TEXT NOT NULL,
	state TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	txs TEXT NOT NULL DEFAULT '[]',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	rev INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS tower_deposit_owner ON tower_deposit(owner);
CREATE INDEX IF NOT EXISTS forfeit_participation ON forfeit(participation);
CREATE INDEX IF NOT EXISTS forfeit_round ON forfeit(round);
CREATE INDEX IF NOT EXISTS forfeit_state ON forfeit(state);
CREATE TABLE IF NOT EXISTS used_salt (salt BLOB PRIMARY KEY, leaf_id TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS used_salt_leaf_id ON used_salt(leaf_id);
CREATE TABLE IF NOT EXISTS final_round (round TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS round_block (
	round TEXT PRIMARY KEY,
	block_hash TEXT NOT NULL,
	height INTEGER NOT NULL,
	chain_linked INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS round_block_height ON round_block(height);
CREATE TABLE IF NOT EXISTS anchored_round (round TEXT PRIMARY KEY) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS tower_sealed (id TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tower_hint (hint TEXT NOT NULL, id TEXT NOT NULL, k INTEGER NOT NULL, PRIMARY KEY (hint, id));
CREATE TABLE IF NOT EXISTS tower_lock (id TEXT PRIMARY KEY, hash TEXT NOT NULL, body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS tower_lock_hash ON tower_lock(hash);
CREATE TABLE IF NOT EXISTS chain_seen (hash BLOB PRIMARY KEY, height INTEGER NOT NULL, prev BLOB NOT NULL, pays BLOB NOT NULL, spends BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS chain_seen_height ON chain_seen(height);
CREATE TABLE IF NOT EXISTS refused_writes (id INTEGER PRIMARY KEY CHECK (id = 1), n INTEGER NOT NULL);
INSERT OR IGNORE INTO refused_writes (id, n) VALUES (1, 0);
CREATE TRIGGER IF NOT EXISTS refused_writes_insert AFTER INSERT ON participation
	WHEN NEW.state IN ('refused', 'void', 'expired')
	BEGIN UPDATE refused_writes SET n = n + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS refused_writes_update AFTER UPDATE OF id, state, given, created_at ON participation
	WHEN OLD.state IN ('refused', 'void', 'expired') OR NEW.state IN ('refused', 'void', 'expired')
	BEGIN UPDATE refused_writes SET n = n + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS refused_writes_delete AFTER DELETE ON participation
	WHEN OLD.state IN ('refused', 'void', 'expired')
	BEGIN UPDATE refused_writes SET n = n + 1 WHERE id = 1; END;
";

/// A deposit a watchtower holds ([`super::tower`]).
#[derive(Debug, Clone)]
pub struct TowerRow {
	/// The deposit's id, hex: the SHA256 of its record, or for a sealed
	/// deposit of its withdrawal key, salt and blob.
	pub id: String,
	/// The key that withdraws it, hex: the coin's owner key, or for a sealed
	/// deposit the key derived for it.
	pub owner: String,
	pub leaf_id: String,
	/// The coin record, binary form.
	pub record: Vec<u8>,
	/// The transactions it rests on, a JSON array of hex.
	pub bases: String,
	/// `sealed`, `held`, `brought`, `on_chain`, `gone` or `invalid`.
	pub state: String,
	pub note: String,
	/// What the watchtower broadcast for it, a JSON array.
	pub txs: String,
	/// Monotonic durable incarnation/revision counter bumped on every insert
	/// and replacement so pass-side actions and state transitions can require
	/// the exact incarnation they inspected.
	pub rev: i64,
}

/// A resting order the wallet made ([`super::resting`]), as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestingRow {
	/// The participation that rests it.
	pub id: String,
	/// The owner nonce of its leaf key.
	pub nonce: [u8; 32],
	/// Its terms, as the leaf record's JSON gives them.
	pub terms: String,
	pub amount: u64,
	/// The nonces of its credit keys, hex, the first credit's first: four
	/// for each coin a round made of it (at resting, and at each refresh),
	/// the current coin's four last.
	pub credit_nonces: Vec<String>,
	/// The coin its round made, once the wallet holds it: the order's id.
	pub order_leaf: Option<String>,
	/// `participating`, `published`, `refreshing`, `lost`, `cancelled` or
	/// `not_rested`.
	pub state: String,
}

/// The states a coin never leaves on its own: what the wallet holds no more.
pub const GONE: [&str; 3] = ["spent", "exited", "lost"];

/// A participation as the store holds it: `(id, body, given, wanted,
/// state, preimage, round)`.
pub type ParticipationRow = (String, String, String, String, String, Option<String>, Option<String>);

/// A coin as the store holds it.
#[derive(Debug, Clone)]
pub struct CoinRow {
	pub leaf_id: String,
	pub owner_nonce: [u8; 32],
	/// `board`, `batch` or `transfer`.
	pub kind: String,
	pub asset: String,
	pub value: u64,
	/// The coin record, binary form.
	pub record: Vec<u8>,
	pub salt: [u8; 32],
	/// `pending`, `live`, `offered`, `sending`, `given` (in a participation,
	/// no forfeit signed), `forfeited` (a forfeit signed, its preimage not in
	/// hand), `spent`, `exiting`, `exited` or `lost`.
	pub state: String,
	pub note: String,
	/// When the coin expires as the operator serves it (median time): the
	/// earliest first expiry of the batches it rests on, or the service
	/// expiry of a board it rests on (28 days after the median time of the
	/// block that confirms the board), whichever comes first; `u32::MAX`
	/// while a coin from boards alone has none of its boards in a block.
	pub expiry: u32,
	/// The txids of the rounds and boards it rests on.
	pub bases: Vec<String>,
	pub spent_by: Option<String>,
}

/// A forfeit the wallet signed, as the store holds it.
#[derive(Debug, Clone)]
pub struct ForfeitRow {
	/// The coin given up.
	pub leaf_id: String,
	pub participation: String,
	/// The round it is bound to, and that round's connector output: the
	/// forfeit can be claimed only while that round is in the chain.
	pub round: String,
	pub connector_vout: u32,
	pub unlock_hash: String,
	pub refund_units: u16,
	pub margin: u64,
	/// The height the wallet reads the chain from for it.
	pub from_height: u64,
	/// `signed` (its preimage not in hand), `settled` (the preimage in hand:
	/// the coin was exchanged for the new leaves), `claiming` (the operator's
	/// claim spends its output, publishing the preimage, not yet final),
	/// `claimed` (that claim final), `refunding` (the wallet's refund spends
	/// its output, not yet final), `refunded` (that refund final: the coin is
	/// the wallet's on the chain) or `void` (its round can never return).
	/// `claimed` and `refunded` go back to `claiming` and `refunding` when a
	/// rollback leaves the spend that decided them not final.
	pub state: String,
	/// For a forfeit whose output is spent, the txid of the spend: the refund,
	/// or the claim that published the preimage.
	pub note: String,
}

/// A nonce as the store holds it.
#[derive(Debug, Clone)]
pub struct NonceRow {
	pub nonce: [u8; 32],
	pub owner_key: [u8; 32],
	pub purpose: String,
	pub state: String,
	pub leaf_id: Option<String>,
}

pub struct Store {
	conn: Connection,
	base_gen: std::cell::Cell<u64>,
}

fn db(e: rusqlite::Error) -> Error {
	Error::Store(e.to_string())
}

fn now() -> i64 {
	web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn arr32(v: Vec<u8>) -> Result<[u8; 32], Error> {
	v.try_into().map_err(|_| Error::Store("a 32-byte column holds another length".into()))
}

impl Store {
	/// Opens (creating if needed) the database at `path`.
	pub fn open(path: &Path) -> Result<Store, Error> {
		Store::open_connection(Connection::open(path).map_err(db)?)
	}

	/// Opens the store at `path` to read only: no table is made or changed,
	/// and SQLite writes nothing to the file ([`super::size`]).
	pub fn open_read_only(path: &std::path::Path) -> Result<Store, Error> {
		let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI
			| rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(db)?;
		conn.execute_batch("PRAGMA busy_timeout = 30000;").map_err(db)?;
		Ok(Store { conn, base_gen: std::cell::Cell::new(0) })
	}

	/// [`Self::open_read_only`] for a connection a program opened itself (a
	/// browser worker's, on its own storage).
	pub fn read_only_connection(conn: Connection) -> Store {
		Store { conn, base_gen: std::cell::Cell::new(0) }
	}

	/// The store's size and the rows of its largest tables.
	pub fn shape(&self) -> Result<serde_json::Value, Error> {
		let one = |q: &str| -> Result<i64, Error> { self.conn.query_row(q, [], |r| r.get(0)).map_err(db) };
		let mut rows = serde_json::Map::new();
		for t in ["coin", "participation", "transfer", "swap", "nonce", "forfeit", "refusal", "tx"] {
			if let Ok(n) = one(&format!("SELECT count(*) FROM {}", t)) {
				rows.insert(t.into(), n.into());
			}
		}
		let live = one("SELECT count(*) FROM coin WHERE state = 'live'")?;
		Ok(serde_json::json!({"bytes": one("PRAGMA page_count")? * one("PRAGMA page_size")?, "rows": rows, "live_coins": live}))
	}

	/// Opens the database `conn` holds (creating its tables if needed): a
	/// program that opens the file itself, as a browser worker does on its
	/// own storage, hands the connection here.
	pub fn open_connection(conn: Connection) -> Result<Store, Error> {
		// A page cache of 32 MiB (the default is 2 MiB): a wallet's commands read its coins again and
		// again, and in a browser worker every page missing from the cache is a read through script.
		// A 30 s busy timeout lets concurrent WAL readers and writers (such as `arca watchtower serve`
		// handling HTTP requests alongside a background pass) wait cleanly instead of failing with SQLITE_BUSY.
		conn.execute_batch("PRAGMA busy_timeout = 30000; PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA cache_size = -32768;")
			.map_err(db)?;
		conn.execute_batch(SCHEMA).map_err(db)?;
		let mut store = Store { conn, base_gen: std::cell::Cell::new(0) };
		store.add_column("participation", "news", "TEXT")?;
		store.add_column("participation", "news_expiry", "INTEGER")?;
		store.add_column("signer_seen", "signature", "TEXT")?;
		store.add_column("mailbox_retry", "head", "TEXT")?;
		store.add_column("coin", "bound", "INTEGER")?;
		store.add_column("forfeit", "searched", "TEXT")?;
		store.add_column("tower_deposit", "rev", "INTEGER NOT NULL DEFAULT 1")?;
		store.conn.execute_batch(
			"CREATE INDEX IF NOT EXISTS participation_released_expiry ON participation(news_expiry, round, id) WHERE state = 'released';"
		).map_err(db)?;
		store.follow_lost_participations()?;
		store.index_participation_givens()?;
		store.index_batch_coin_bases()?;
		store.index_standing_participations()?;
		store.migrate_final_rounds()?;
		Ok(store)
	}

	/// One-time transactional backfill of `batch_coin_base`: maps each round/base
	/// txid of a `batch` coin to its `leaf_id` without scanning coin record BLOBs.
	fn index_batch_coin_bases(&mut self) -> Result<(), Error> {
		self.atomically(|s| {
			let exists: i64 = s.conn.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'batch_coin_base'",
				[], |r| r.get(0)).map_err(db)?;
			if exists != 0 { return Ok(()); }
			s.conn.execute_batch("CREATE TABLE batch_coin_base (
				base TEXT NOT NULL, leaf_id TEXT NOT NULL,
				PRIMARY KEY (base, leaf_id)) WITHOUT ROWID;
				CREATE INDEX batch_coin_base_leaf ON batch_coin_base(leaf_id);
				CREATE TRIGGER batch_coin_base_delete AFTER DELETE ON coin BEGIN
				  DELETE FROM batch_coin_base WHERE leaf_id = OLD.leaf_id;
				END;").map_err(db)?;
			let mut st = s.conn.prepare("SELECT leaf_id, bases FROM coin WHERE kind = 'batch'").map_err(db)?;
			let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(db)?;
			for row in rows {
				let (leaf_id, bases) = row.map_err(db)?;
				let list: Vec<String> = serde_json::from_str(&bases)
					.map_err(|e| Error::Store(format!("coin {} has unreadable bases JSON: {}", leaf_id, e)))?;
				s.index_batch_bases(&leaf_id, &list)?;
			}
			Ok(())
		})
	}

	fn index_batch_bases(&self, leaf_id: &str, bases: &[String]) -> Result<(), Error> {
		let mut st = self.conn.prepare("INSERT OR IGNORE INTO batch_coin_base (base, leaf_id) VALUES (?1, ?2)").map_err(db)?;
		for b in bases {
			st.execute(params![b, leaf_id]).map_err(db)?;
		}
		Ok(())
	}

	/// One-time transactional backfill of `standing_participation`: every
	/// participation with at least one forfeit that is NOT a single-round
	/// `released` participation matching its forfeit's round. Kept in sync by
	/// SQLite triggers on `forfeit` and `participation`.
	fn index_standing_participations(&mut self) -> Result<(), Error> {
		self.atomically(|s| {
			let exists: i64 = s.conn.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'standing_participation'",
				[], |r| r.get(0)).map_err(db)?;
			if exists != 0 { return Ok(()); }
			s.conn.execute_batch("CREATE TABLE standing_participation (
				pid TEXT PRIMARY KEY) WITHOUT ROWID;
				CREATE TRIGGER standing_participation_forfeit_ins AFTER INSERT ON forfeit BEGIN
				  INSERT OR IGNORE INTO standing_participation (pid)
				  SELECT p.id FROM participation p
				  WHERE p.id = NEW.participation
				    AND p.state NOT IN ('submitting', 'withdrawn', 'refused')
				    AND NOT (p.state = 'released' AND p.round IS NOT NULL
				             AND NOT EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = p.id AND f.round != p.round));
				  DELETE FROM standing_participation
				  WHERE pid = NEW.participation
				    AND NOT EXISTS (
				      SELECT 1 FROM participation p
				      WHERE p.id = NEW.participation
				        AND p.state NOT IN ('submitting', 'withdrawn', 'refused')
				        AND EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = p.id)
				        AND NOT (p.state = 'released' AND p.round IS NOT NULL
				                 AND NOT EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = p.id AND f.round != p.round))
				    );
				END;
				CREATE TRIGGER standing_participation_forfeit_del AFTER DELETE ON forfeit BEGIN
				  DELETE FROM standing_participation
				  WHERE pid = OLD.participation
				    AND (
				      NOT EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = OLD.participation)
				      OR EXISTS (
				        SELECT 1 FROM participation p
				        WHERE p.id = OLD.participation
				          AND (p.state IN ('submitting', 'withdrawn', 'refused')
				               OR (p.state = 'released' AND p.round IS NOT NULL
				                   AND NOT EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = p.id AND f.round != p.round)))
				      )
				    );
				END;
				CREATE TRIGGER standing_participation_forfeit_upd AFTER UPDATE OF participation, round ON forfeit BEGIN
				  DELETE FROM standing_participation
				  WHERE pid IN (OLD.participation, NEW.participation)
				    AND NOT EXISTS (
				      SELECT 1 FROM participation p
				      WHERE p.id = standing_participation.pid
				        AND p.state NOT IN ('submitting', 'withdrawn', 'refused')
				        AND EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = p.id)
				        AND NOT (p.state = 'released' AND p.round IS NOT NULL
				                 AND NOT EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = p.id AND f.round != p.round))
				    );
				  INSERT OR IGNORE INTO standing_participation (pid)
				  SELECT p.id FROM participation p
				  WHERE p.id IN (OLD.participation, NEW.participation)
				    AND p.state NOT IN ('submitting', 'withdrawn', 'refused')
				    AND EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = p.id)
				    AND NOT (p.state = 'released' AND p.round IS NOT NULL
				             AND NOT EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = p.id AND f.round != p.round));
				END;
				CREATE TRIGGER standing_participation_part_ins AFTER INSERT ON participation BEGIN
				  INSERT OR IGNORE INTO standing_participation (pid)
				  SELECT NEW.id
				  WHERE NEW.state NOT IN ('submitting', 'withdrawn', 'refused')
				    AND EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = NEW.id)
				    AND NOT (NEW.state = 'released' AND NEW.round IS NOT NULL
				             AND NOT EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = NEW.id AND f.round != NEW.round));
				END;
				CREATE TRIGGER standing_participation_part_upd AFTER UPDATE OF state, round ON participation BEGIN
				  DELETE FROM standing_participation
				  WHERE pid = NEW.id
				    AND (NEW.state IN ('submitting', 'withdrawn', 'refused')
				         OR NOT EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = NEW.id)
				         OR (NEW.state = 'released' AND NEW.round IS NOT NULL
				             AND NOT EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = NEW.id AND f.round != NEW.round)));
				  INSERT OR IGNORE INTO standing_participation (pid)
				  SELECT NEW.id
				  WHERE NEW.state NOT IN ('submitting', 'withdrawn', 'refused')
				    AND EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = NEW.id)
				    AND NOT (NEW.state = 'released' AND NEW.round IS NOT NULL
				             AND NOT EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = NEW.id AND f.round != NEW.round));
				END;
				CREATE TRIGGER standing_participation_part_del AFTER DELETE ON participation BEGIN
				  DELETE FROM standing_participation WHERE pid = OLD.id;
				END;
				INSERT OR IGNORE INTO standing_participation (pid)
				SELECT DISTINCT p.id
				FROM participation p
				WHERE p.state NOT IN ('submitting', 'withdrawn', 'refused')
				  AND EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = p.id)
				  AND NOT (p.state = 'released' AND p.round IS NOT NULL
				           AND NOT EXISTS (SELECT 1 FROM forfeit f WHERE f.participation = p.id AND f.round != p.round));").map_err(db)?;
			Ok(())
		})
	}

	/// One-time migration of legacy `meta('final_rounds')` JSON array into the
	/// indexed `final_round` table. If legacy JSON is malformed, preserves the
	/// raw value under `final_rounds_corrupt` for diagnostics before clearing.
	fn migrate_final_rounds(&mut self) -> Result<(), Error> {
		let Some(raw) = self.meta("final_rounds")? else { return Ok(()); };
		match serde_json::from_str::<Vec<String>>(&raw) {
			Ok(rounds) => self.atomically(|s| {
				let mut st = s.conn.prepare("INSERT OR IGNORE INTO final_round (round) VALUES (?1)").map_err(db)?;
				for r in &rounds {
					st.execute(params![r]).map_err(db)?;
				}
				s.delete_meta("final_rounds")
			}),
			Err(_) => self.atomically(|s| {
				s.set_meta("final_rounds_corrupt", &raw)?;
				s.delete_meta("final_rounds")
			}),
		}
	}

	/// One-time, transactional backfill. Preserve the store's acceptance of
	/// opaque/malformed JSON; only string arrays contribute indexed leaf IDs.
	/// The older lost-participation migration runs first and still validates
	/// data it needs to revive a participation.
	fn index_participation_givens(&mut self) -> Result<(), Error> {
		self.atomically(|s| {
			let exists: i64 = s.conn.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'participation_given'",
				[], |r| r.get(0)).map_err(db)?;
			if exists != 0 { return Ok(()); }
			s.conn.execute_batch("CREATE TABLE participation_given (
				leaf_id TEXT NOT NULL, pid TEXT NOT NULL, in_round INTEGER NOT NULL,
				PRIMARY KEY (leaf_id, pid)) WITHOUT ROWID;
				CREATE INDEX participation_given_pid ON participation_given(pid);
				CREATE INDEX participation_given_round ON participation_given(leaf_id, in_round, pid);
				CREATE TRIGGER participation_given_state AFTER UPDATE OF state ON participation
				WHEN (OLD.state NOT IN ('released', 'withdrawn', 'refused', 'lost')) !=
				     (NEW.state NOT IN ('released', 'withdrawn', 'refused', 'lost')) BEGIN
				  UPDATE participation_given SET in_round = NEW.state NOT IN ('released', 'withdrawn', 'refused', 'lost') WHERE pid = NEW.id;
				END;
				CREATE TRIGGER participation_given_delete AFTER DELETE ON participation BEGIN
				  DELETE FROM participation_given WHERE pid = OLD.id;
				END;").map_err(db)?;
			let mut st = s.conn.prepare("SELECT id, given, state NOT IN ('released', 'withdrawn', 'refused', 'lost') FROM participation").map_err(db)?;
			let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, bool>(2)?))).map_err(db)?;
			for row in rows {
				let (pid, given, in_round) = row.map_err(db)?;
				s.index_given(&pid, &given, in_round)?;
			}
			Ok(())
		})
	}

	fn index_given(&self, pid: &str, given: &str, in_round: bool) -> Result<(), Error> {
		if let Ok(leaves) = serde_json::from_str::<Vec<String>>(given) {
			let mut st = self.conn.prepare("INSERT OR IGNORE INTO participation_given (leaf_id, pid, in_round) VALUES (?1, ?2, ?3)").map_err(db)?;
			for leaf in leaves { st.execute(params![leaf, pid, in_round]).map_err(db)?; }
		}
		Ok(())
	}

	/// One bounded index seek per requested coin, with no bind-count limit
	/// and no dependence on the number of participations naming that coin.
	pub fn given_coins_in_rounds(&self, leaf_ids: &[&str]) -> Result<BTreeSet<String>, Error> {
		let mut st = self.conn.prepare(GIVEN_IN_ROUND).map_err(db)?;
		let mut out = BTreeSet::new();
		for leaf in leaf_ids {
			if let Some(found) = st.query_row(params![leaf], |r| r.get::<_, String>(0)).optional().map_err(db)? { out.insert(found); }
		}
		Ok(out)
	}

	/// A participation a wallet held as `lost` (its round could never
	/// return, and the wallet stopped following it, a state no wallet sets
	/// now) is followed again, as the operator runs it again: `pending`, each
	/// coin it gave up that the wallet still holds (`live`, `forfeited`)
	/// `given` to it, and the owner nonce of each leaf it wants waiting again.
	/// Done once.
	fn follow_lost_participations(&mut self) -> Result<(), Error> {
		if self.meta("lost_participations_followed")?.is_some() {
			return Ok(());
		}
		let lost: Vec<(String, String, String)> = {
			let mut st = self.conn.prepare("SELECT id, given, wanted FROM participation WHERE state = 'lost'").map_err(db)?;
			let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(db)?;
			rows.collect::<Result<Vec<_>, _>>().map_err(db)?
		};
		self.atomically(|s| {
			for (id, given, wanted) in &lost {
				let given: Vec<String> = serde_json::from_str(given).map_err(|e| Error::Store(e.to_string()))?;
				let wanted: serde_json::Value = serde_json::from_str(wanted).map_err(|e| Error::Store(e.to_string()))?;
				s.conn.execute("UPDATE participation SET state = 'pending' WHERE id = ?1", params![id]).map_err(db)?;
				for l in &given {
					s.conn.execute("UPDATE coin SET state = 'given', note = ?2 WHERE leaf_id = ?1 AND state IN ('live', 'forfeited')",
						params![l, format!("given up to participation {}, which the operator runs again", id)]).map_err(db)?;
				}
				for w in wanted.as_array().cloned().unwrap_or_default() {
					if let Some(n) = w["nonce"].as_str().and_then(|n| super::chain::unhex32(n).ok()) {
						s.wait_on_nonce(&n)?;
					}
				}
			}
			s.set_meta("lost_participations_followed", &lost.len().to_string())
		})
	}

	/// Adds `column` to `table` in a store made before it existed.
	fn add_column(&self, table: &str, column: &str, kind: &str) -> Result<(), Error> {
		let has: bool = self.conn.prepare(&format!("SELECT 1 FROM pragma_table_info('{}') WHERE name = ?1", table)).map_err(db)?
			.exists(params![column]).map_err(db)?;
		if !has {
			self.conn.execute_batch(&format!("ALTER TABLE {} ADD COLUMN {} {}", table, column, kind)).map_err(db)?;
		}
		Ok(())
	}

	// --- watchtower deposits: the holder's ---

	/// The deposit built for `leaf_id`: its id and its body.
	pub fn deposit(&self, leaf_id: &str) -> Result<Option<(String, String)>, Error> {
		self.conn.query_row("SELECT id, body FROM deposit WHERE leaf_id = ?1", params![leaf_id], |r| Ok((r.get(0)?, r.get(1)?)))
			.optional().map_err(db)
	}

	pub fn put_deposit(&self, leaf_id: &str, id: &str, body: &str) -> Result<(), Error> {
		self.conn.execute("INSERT OR REPLACE INTO deposit (leaf_id, id, body) VALUES (?1, ?2, ?3)", params![leaf_id, id, body]).map_err(db)?;
		Ok(())
	}

	/// Every deposit built: leaf id and deposit id.
	pub fn deposits(&self) -> Result<Vec<(String, String)>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id, id FROM deposit ORDER BY leaf_id").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	pub fn delete_deposit(&self, leaf_id: &str) -> Result<(), Error> {
		self.conn.execute("DELETE FROM deposit WHERE leaf_id = ?1", params![leaf_id]).map_err(db)?;
		Ok(())
	}

	/// The watchtowers `leaf_id`'s deposit went to.
	pub fn deposit_sent_to(&self, leaf_id: &str) -> Result<Vec<String>, Error> {
		let mut st = self.conn.prepare("SELECT tower FROM deposit_sent WHERE leaf_id = ?1 ORDER BY tower").map_err(db)?;
		let rows = st.query_map(params![leaf_id], |r| r.get(0)).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	pub fn put_deposit_sent(&self, leaf_id: &str, tower: &str) -> Result<(), Error> {
		self.conn.execute("INSERT OR REPLACE INTO deposit_sent (leaf_id, tower, at) VALUES (?1, ?2, ?3)", params![leaf_id, tower, now()])
			.map_err(db)?;
		Ok(())
	}

	pub fn delete_deposit_sent(&self, leaf_id: &str, tower: &str) -> Result<(), Error> {
		self.conn.execute("DELETE FROM deposit_sent WHERE leaf_id = ?1 AND tower = ?2", params![leaf_id, tower]).map_err(db)?;
		Ok(())
	}

	// --- watchtower deposits: the watchtower's ---

	pub fn tower_count(&self) -> Result<u64, Error> {
		self.conn.query_row("SELECT COUNT(*) FROM tower_deposit", [], |r| r.get::<_, i64>(0)).map(|n| n as u64).map_err(db)
	}

	/// Allocates a strictly increasing durable revision for a watchtower
	/// deposit incarnation. Must be called inside a `BEGIN IMMEDIATE`
	/// transaction; starts at 2 so every post-migration insert or replacement
	/// is strictly greater than migrated rows defaulting to 1.
	fn next_tower_rev(&self) -> Result<i64, Error> {
		self.conn.execute(
			"INSERT INTO meta (key, value) VALUES ('tower_rev', '2') \
				ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)",
			[],
		).map_err(db)?;
		let raw: String = self.conn.query_row("SELECT value FROM meta WHERE key = 'tower_rev'", [], |r| r.get(0)).map_err(db)?;
		raw.parse::<i64>().map_err(|e| Error::Store(e.to_string()))
	}

	/// Takes a plain deposit under its id, and touches no other: a deposit
	/// leaves a watchtower only by its own withdrawal, signed by its owner
	/// key ([`Self::tower_delete`]). A plain deposit asks for no signature,
	/// so one that removed or replaced another would let whoever holds a
	/// coin's record (its sender, the other side of a lock, the operator)
	/// take away the deposit its holder relies on: a lock's, an offboard's,
	/// or an earlier one of the same coin. One already held under the id
	/// stays as it is.
	pub fn tower_put(&self, id: &str, owner: &str, leaf_id: &str, record: &[u8], bases: &str) -> Result<(), Error> {
		self.all_or_nothing(|s| {
			let rev = s.next_tower_rev()?;
			s.conn.execute("INSERT INTO tower_deposit (id, owner, leaf_id, record, bases, state, note, txs, created_at, updated_at, rev) \
				VALUES (?1, ?2, ?3, ?4, ?5, 'held', '', '[]', ?6, ?6, ?7) ON CONFLICT(id) DO NOTHING", params![id, owner, leaf_id, record, bases, now(), rev])
				.map_err(db)?;
			Ok(())
		})
	}

	fn tower_row(r: &rusqlite::Row) -> rusqlite::Result<TowerRow> {
		Ok(TowerRow { id: r.get(0)?, owner: r.get(1)?, leaf_id: r.get(2)?, record: r.get(3)?, bases: r.get(4)?, state: r.get(5)?,
			note: r.get(6)?, txs: r.get(7)?, rev: r.get(8)? })
	}

	pub fn tower_get(&self, id: &str) -> Result<Option<TowerRow>, Error> {
		self.conn.query_row("SELECT id, owner, leaf_id, record, bases, state, note, txs, rev FROM tower_deposit WHERE id = ?1", params![id],
			Self::tower_row).optional().map_err(db)
	}

	/// Reads a deposit and its optional `tower_lock` JSON in a single
	/// consistent SQL snapshot so callers always observe matching `rev` and
	/// lock metadata.
	pub fn tower_get_with_lock(&self, id: &str) -> Result<Option<(TowerRow, Option<String>)>, Error> {
		self.conn.query_row(
			"SELECT d.id, d.owner, d.leaf_id, d.record, d.bases, d.state, d.note, d.txs, d.rev, l.body \
				FROM tower_deposit d LEFT JOIN tower_lock l ON l.id = d.id WHERE d.id = ?1",
			params![id],
			|r| Ok((Self::tower_row(r)?, r.get(9)?)),
		).optional().map_err(db)
	}

	/// Returns whether deposit `id` currently exists with revision `rev`.
	pub fn tower_has_rev(&self, id: &str, rev: i64) -> Result<bool, Error> {
		let exists: Option<i64> = self.conn.query_row(
			"SELECT 1 FROM tower_deposit WHERE id = ?1 AND rev = ?2",
			params![id, rev],
			|r| r.get(0),
		).optional().map_err(db)?;
		Ok(exists.is_some())
	}

	pub fn tower_all(&self) -> Result<Vec<TowerRow>, Error> {
		let mut st = self.conn.prepare("SELECT id, owner, leaf_id, record, bases, state, note, txs, rev FROM tower_deposit ORDER BY created_at, id")
			.map_err(db)?;
		let rows = st.query_map([], Self::tower_row).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	pub fn tower_delete(&self, id: &str) -> Result<(), Error> {
		self.all_or_nothing(|s| {
			s.conn.execute("DELETE FROM tower_deposit WHERE id = ?1", params![id]).map_err(db)?;
			s.conn.execute("DELETE FROM tower_sealed WHERE id = ?1", params![id]).map_err(db)?;
			s.conn.execute("DELETE FROM tower_hint WHERE id = ?1", params![id]).map_err(db)?;
			s.conn.execute("DELETE FROM tower_lock WHERE id = ?1", params![id]).map_err(db)?;
			Ok(())
		})
	}

	/// Takes a sealed deposit: its row (`sealed`, no record yet, its owner
	/// the withdrawal key), its body, and one hint row per hint it carries.
	pub fn tower_put_sealed(&self, id: &str, withdraw: &str, body: &str, hints: &[String]) -> Result<(), Error> {
		self.all_or_nothing(|s| {
			let rev = s.next_tower_rev()?;
			let fresh = s.conn.execute("INSERT INTO tower_deposit (id, owner, leaf_id, record, bases, state, note, txs, created_at, updated_at, rev) \
				VALUES (?1, ?2, '', x'', '[]', 'sealed', '', '[]', ?3, ?3, ?4) ON CONFLICT(id) DO NOTHING", params![id, withdraw, now(), rev]).map_err(db)?;
			if fresh > 0 {
				s.conn.execute("INSERT OR REPLACE INTO tower_sealed (id, body) VALUES (?1, ?2)", params![id, body]).map_err(db)?;
				for (k, h) in hints.iter().enumerate() {
					s.conn.execute("INSERT OR IGNORE INTO tower_hint (hint, id, k) VALUES (?1, ?2, ?3)", params![h, id, k as i64]).map_err(db)?;
				}
			}
			Ok(())
		})
	}

	/// The sealed deposits a hint names, each with the index of its hint.
	pub fn tower_hinted(&self, hint: &str) -> Result<Vec<(String, usize)>, Error> {
		let mut st = self.conn.prepare("SELECT id, k FROM tower_hint WHERE hint = ?1 ORDER BY id").map_err(db)?;
		let rows = st.query_map(params![hint], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	pub fn tower_sealed_body(&self, id: &str) -> Result<Option<String>, Error> {
		self.conn.query_row("SELECT body FROM tower_sealed WHERE id = ?1", params![id], |r| r.get(0)).optional().map_err(db)
	}

	/// Reads a sealed deposit's body and its durable revision in a single
	/// consistent SQL snapshot so opening or invalidating it can require the
	/// exact incarnation inspected.
	pub fn tower_sealed_with_rev(&self, id: &str) -> Result<Option<(String, i64)>, Error> {
		self.conn.query_row(
			"SELECT s.body, d.rev FROM tower_sealed s JOIN tower_deposit d ON d.id = s.id WHERE s.id = ?1",
			params![id],
			|r| Ok((r.get(0)?, r.get(1)?)),
		).optional().map_err(db)
	}

	pub fn tower_sealed_count(&self) -> Result<u64, Error> {
		self.conn.query_row("SELECT COUNT(*) FROM tower_sealed", [], |r| r.get::<_, i64>(0)).map(|n| n as u64).map_err(db)
	}

	/// A sealed deposit opened: its record and bases in its row, held from
	/// now on as any deposit is, and its body and hints dropped. A channel's
	/// deposit keeps its channel (`kept`, `{"channel": …}`) beside it, where a
	/// lock's deposit keeps its lock. Only transitions a row currently in
	/// `sealed` or `invalid` state (allowing prior invalid rows whose sealed
	/// body remains to recover on a later trigger) while matching
	/// `expected_rev` when given; returns `false` if the deposit was withdrawn,
	/// replaced, or already opened concurrently so no orphan `tower_lock` row
	/// is ever created.
	pub fn tower_opened(&self, id: &str, leaf_id: &str, record: &[u8], bases: &str, note: &str, kept: Option<&str>) -> Result<bool, Error> {
		self.tower_opened_rev(id, None, leaf_id, record, bases, note, kept)
	}

	pub fn tower_opened_rev(
		&self,
		id: &str,
		expected_rev: Option<i64>,
		leaf_id: &str,
		record: &[u8],
		bases: &str,
		note: &str,
		kept: Option<&str>,
	) -> Result<bool, Error> {
		self.all_or_nothing(|s| {
			let changed = match expected_rev {
				Some(rev) => s.conn.execute(
					"UPDATE tower_deposit SET leaf_id = ?2, record = ?3, bases = ?4, state = 'held', note = ?5, updated_at = ?6 \
						WHERE id = ?1 AND rev = ?7 AND state IN ('sealed', 'invalid')",
					params![id, leaf_id, record, bases, note, now(), rev],
				).map_err(db)?,
				None => s.conn.execute(
					"UPDATE tower_deposit SET leaf_id = ?2, record = ?3, bases = ?4, state = 'held', note = ?5, updated_at = ?6 \
						WHERE id = ?1 AND state IN ('sealed', 'invalid')",
					params![id, leaf_id, record, bases, note, now()],
				).map_err(db)?,
			};
			if changed == 0 {
				return Ok(false);
			}
			if let Some(k) = kept {
				s.conn.execute("INSERT OR REPLACE INTO tower_lock (id, hash, body) VALUES (?1, '', ?2)", params![id, k]).map_err(db)?;
			}
			s.conn.execute("DELETE FROM tower_sealed WHERE id = ?1", params![id]).map_err(db)?;
			s.conn.execute("DELETE FROM tower_hint WHERE id = ?1", params![id]).map_err(db)?;
			Ok(true)
		})
	}

	/// Sets a deposit's state and note, and what was broadcast for it when
	/// given. Returns `true` if the deposit row existed and was updated.
	pub fn tower_set(&self, id: &str, state: &str, note: &str, txs: Option<&str>) -> Result<bool, Error> {
		let changed = match txs {
			Some(t) => self.conn.execute("UPDATE tower_deposit SET state = ?2, note = ?3, txs = ?4, updated_at = ?5 WHERE id = ?1",
				params![id, state, note, t, now()]),
			None => self.conn.execute("UPDATE tower_deposit SET state = ?2, note = ?3, updated_at = ?4 WHERE id = ?1",
				params![id, state, note, now()]),
		}.map_err(db)?;
		Ok(changed > 0)
	}

	/// Sets a deposit's state and note only if its current revision matches
	/// `expected_rev`. Returns `true` if updated, `false` if the deposit was
	/// withdrawn or replaced by a newer incarnation concurrently.
	pub fn tower_set_rev(&self, id: &str, expected_rev: i64, state: &str, note: &str, txs: Option<&str>) -> Result<bool, Error> {
		let changed = match txs {
			Some(t) => self.conn.execute("UPDATE tower_deposit SET state = ?2, note = ?3, txs = ?4, updated_at = ?5 WHERE id = ?1 AND rev = ?6",
				params![id, state, note, t, now(), expected_rev]),
			None => self.conn.execute("UPDATE tower_deposit SET state = ?2, note = ?3, updated_at = ?4 WHERE id = ?1 AND rev = ?5",
				params![id, state, note, now(), expected_rev]),
		}.map_err(db)?;
		Ok(changed > 0)
	}

	/// Sets a deposit's state and note only if its current state and revision
	/// match `expected_state` and `expected_rev`. Returns `true` if updated.
	pub fn tower_set_if_state_rev(
		&self,
		id: &str,
		expected_rev: i64,
		expected_state: &str,
		state: &str,
		note: &str,
		txs: Option<&str>,
	) -> Result<bool, Error> {
		let changed = match txs {
			Some(t) => self.conn.execute("UPDATE tower_deposit SET state = ?2, note = ?3, txs = ?4, updated_at = ?5 WHERE id = ?1 AND rev = ?6 AND state = ?7",
				params![id, state, note, t, now(), expected_rev, expected_state]),
			None => self.conn.execute("UPDATE tower_deposit SET state = ?2, note = ?3, updated_at = ?4 WHERE id = ?1 AND rev = ?5 AND state = ?6",
				params![id, state, note, now(), expected_rev, expected_state]),
		}.map_err(db)?;
		Ok(changed > 0)
	}

	/// Takes or replaces a lock's deposit ([`super::tower`]): the coin as a
	/// plain deposit, and `lock`, the lock's JSON (its side, its endings,
	/// when the watchtower acts). A replacement keeps the deposit's state and
	/// takes `lock` as it is: the caller carries over what the watchtower
	/// learnt and did (`preimage`, `ending`) and the date it acts from
	/// (`act_from`), which no signature covers. It replaces only a deposit of
	/// the same kind, key and record: an id held by any other deposit (a
	/// plain or a sealed one, or another key's) is refused, so no deposit is
	/// ever written over by one of another kind.
	pub fn tower_put_lock(&self, id: &str, owner: &str, leaf_id: &str, record: &[u8], bases: &str, hash: &str, lock: &str) -> Result<(), Error> {
		let lock_str = lock.to_string();
		self.tower_upsert_lock_with(id, owner, leaf_id, record, bases, hash, None, |_, _| Ok((lock_str, false, ())))?;
		Ok(())
	}

	/// Atomically inserts or replaces a lock/offboard deposit inside a single
	/// `BEGIN IMMEDIATE` transaction, passing the current stored `(lock_json,
	/// bases)` (if the deposit already exists) to `build_lock` so concurrent
	/// updates to `preimage`, `ending`, `act_from`, or offboard `seq` are
	/// merged without lost writes.
	///
	/// `build_lock` returns `(kept_json, bump_rev_on_update, out)`. Fresh
	/// inserts always allocate a new durable `rev` (so withdraw + redeposit
	/// always invalidates stale passes); updates to an existing row bump `rev`
	/// only when `bump_rev_on_update` is `true` (e.g. a strictly higher
	/// owner-signed offboard `seq`), preventing replayed identical deposits
	/// from stalling an active pass. When `max_deposits` is `Some(cap)`, new
	/// inserts are refused once the table reaches `cap`.
	pub fn tower_upsert_lock_with<T, F>(
		&self,
		id: &str,
		owner: &str,
		leaf_id: &str,
		record: &[u8],
		bases: &str,
		hash: &str,
		max_deposits: Option<u64>,
		build_lock: F,
	) -> Result<T, Error>
	where
		F: FnOnce(Option<&str>, Option<&str>) -> Result<(String, bool, T), Error>,
	{
		self.all_or_nothing(|s| {
			let held: Option<(String, Vec<u8>, String, Option<String>)> = s.conn.query_row(
				"SELECT owner, record, bases, (SELECT body FROM tower_lock WHERE tower_lock.id = tower_deposit.id) \
					FROM tower_deposit WHERE id = ?1",
				params![id],
				|r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
			).optional().map_err(db)?;
			let is_update = held.is_some();
			let (existing_lock, existing_bases) = match held {
				Some((o, r, b, lock_body)) => {
					if lock_body.is_none() || o != owner || r != record {
						return Err(Error::Refused(format!("invalid_record: deposit {} is held as another kind of deposit, or for another key: it is \
							not replaced", id)));
					}
					(lock_body, Some(b))
				},
				None => {
					if let Some(cap) = max_deposits {
						if s.tower_count()? >= cap {
							return Err(Error::Refused("request_too_large: the watchtower holds as many deposits as it takes".into()));
						}
					}
					(None, None)
				},
			};
			let (kept_str, bump_rev_on_update, out) = build_lock(existing_lock.as_deref(), existing_bases.as_deref())?;
			let t = now();
			if !is_update {
				let rev = s.next_tower_rev()?;
				s.conn.execute("INSERT INTO tower_deposit (id, owner, leaf_id, record, bases, state, note, txs, created_at, updated_at, rev) \
					VALUES (?1, ?2, ?3, ?4, ?5, 'held', '', '[]', ?6, ?6, ?7)",
					params![id, owner, leaf_id, record, bases, t, rev]).map_err(db)?;
			} else if bump_rev_on_update {
				let rev = s.next_tower_rev()?;
				s.conn.execute("UPDATE tower_deposit SET bases = ?2, updated_at = ?3, rev = ?4 WHERE id = ?1",
					params![id, bases, t, rev]).map_err(db)?;
			} else {
				s.conn.execute("UPDATE tower_deposit SET bases = ?2, updated_at = ?3 WHERE id = ?1",
					params![id, bases, t]).map_err(db)?;
			}
			s.conn.execute("INSERT OR REPLACE INTO tower_lock (id, hash, body) VALUES (?1, ?2, ?3)", params![id, hash, kept_str]).map_err(db)?;
			Ok(out)
		})
	}

	/// Atomically reads, mutates, and writes back the `tower_lock` JSON for
	/// `id` inside a `BEGIN IMMEDIATE` transaction. Returns `Ok(false)` if
	/// the deposit was withdrawn or `f` returned `Ok(false)`.
	pub fn tower_update_lock<F>(&self, id: &str, f: F) -> Result<bool, Error>
	where
		F: FnOnce(&mut serde_json::Value) -> Result<bool, Error>,
	{
		self.all_or_nothing(|s| {
			let Some(raw) = s.tower_lock(id)? else { return Ok(false) };
			let mut v: serde_json::Value = serde_json::from_str(&raw).map_err(|e| Error::Store(e.to_string()))?;
			if !f(&mut v)? {
				return Ok(false);
			}
			let changed = s.conn.execute("UPDATE tower_lock SET body = ?2 WHERE id = ?1", params![id, v.to_string()]).map_err(db)?;
			Ok(changed > 0)
		})
	}

	/// Like [`Self::tower_update_lock`], but requires the deposit's durable
	/// revision to match `expected_rev` inside the same `BEGIN IMMEDIATE`
	/// transaction so a stale pass cannot mutate a replaced or redeposited
	/// incarnation.
	pub fn tower_update_lock_rev<F>(&self, id: &str, expected_rev: i64, f: F) -> Result<bool, Error>
	where
		F: FnOnce(&mut serde_json::Value) -> Result<bool, Error>,
	{
		self.all_or_nothing(|s| {
			if !s.tower_has_rev(id, expected_rev)? {
				return Ok(false);
			}
			let Some(raw) = s.tower_lock(id)? else { return Ok(false) };
			let mut v: serde_json::Value = serde_json::from_str(&raw).map_err(|e| Error::Store(e.to_string()))?;
			if !f(&mut v)? {
				return Ok(false);
			}
			let changed = s.conn.execute("UPDATE tower_lock SET body = ?2 WHERE id = ?1", params![id, v.to_string()]).map_err(db)?;
			Ok(changed > 0)
		})
	}

	/// The lock JSON of deposit `id`, when it is a lock's.
	pub fn tower_lock(&self, id: &str) -> Result<Option<String>, Error> {
		self.conn.query_row("SELECT body FROM tower_lock WHERE id = ?1", params![id], |r| r.get(0)).optional().map_err(db)
	}

	pub fn tower_set_lock(&self, id: &str, lock: &str) -> Result<(), Error> {
		self.conn.execute("UPDATE tower_lock SET body = ?2 WHERE id = ?1", params![id, lock]).map_err(db)?;
		Ok(())
	}

	/// Every lock deposit under payment hash `hash`: its id and lock JSON.
	pub fn tower_locks_of(&self, hash: &str) -> Result<Vec<(String, String)>, Error> {
		let mut st = self.conn.prepare("SELECT id, body FROM tower_lock WHERE hash = ?1 ORDER BY id").map_err(db)?;
		let rows = st.query_map(params![hash], |r| Ok((r.get(0)?, r.get(1)?))).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	/// Forgets which watchtowers hold `leaf_id`'s deposit: it is sent to
	/// each again, as when its body changed.
	pub fn delete_deposit_sent_all(&self, leaf_id: &str) -> Result<(), Error> {
		self.conn.execute("DELETE FROM deposit_sent WHERE leaf_id = ?1", params![leaf_id]).map_err(db)?;
		Ok(())
	}

	// --- the blocks the chain's searches have seen ([`super::chain::SeenRow`]) ---

	/// Every block kept.
	pub fn chain_seen(&self) -> Result<Vec<super::chain::SeenRow>, Error> {
		use elements::hashes::Hash;
		let mut st = self.conn.prepare("SELECT hash, height, prev, pays, spends FROM chain_seen").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?,
			r.get::<_, Vec<u8>>(4)?))).map_err(db)?;
		let mut out = vec![];
		for row in rows {
			let (hash, height, prev, pays, spends) = row.map_err(db)?;
			// A row that does not read is left out: the block is read again.
			let (Ok(hash), Ok(prev)) = (elements::BlockHash::from_slice(&hash), elements::BlockHash::from_slice(&prev)) else { continue };
			out.push(super::chain::SeenRow { hash, height: height.max(0) as u64, prev, pays, spends });
		}
		Ok(out)
	}

	/// Keeps `rows`, and drops every block kept below height `below`, in one
	/// transaction.
	pub fn keep_chain_seen(&self, rows: &[super::chain::SeenRow], below: Option<u64>) -> Result<(), Error> {
		use elements::hashes::Hash;
		if rows.is_empty() && below.is_none() {
			return Ok(());
		}
		let tx = self.conn.unchecked_transaction().map_err(db)?;
		if let Some(b) = below {
			tx.execute("DELETE FROM chain_seen WHERE height < ?1", params![b as i64]).map_err(db)?;
		}
		for r in rows {
			tx.execute("INSERT OR REPLACE INTO chain_seen (hash, height, prev, pays, spends) VALUES (?1, ?2, ?3, ?4, ?5)",
				params![r.hash.to_byte_array().to_vec(), r.height as i64, r.prev.to_byte_array().to_vec(), r.pays, r.spends]).map_err(db)?;
		}
		tx.commit().map_err(db)
	}

	// --- meta ---

	pub fn meta(&self, key: &str) -> Result<Option<String>, Error> {
		self.conn.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| r.get(0)).optional().map_err(db)
	}

	pub fn set_meta(&self, key: &str, value: &str) -> Result<(), Error> {
		self.conn.execute("INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2", params![key, value])
			.map_err(db)?;
		Ok(())
	}

	/// Sets every `(key, value)` of `entries` in one transaction: all of them or,
	/// should any write fail or the program stop part way, none.
	pub fn set_metas(&self, entries: &[(&str, String)]) -> Result<(), Error> {
		self.all_or_nothing(|s| {
			for (k, v) in entries {
				s.conn.execute("INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2", params![k, v])
					.map_err(db)?;
			}
			Ok(())
		})
	}

	/// Sets every `(key, value)` of `entries` atomically only when `check_key`
	/// is absent from `meta`. Returns `true` if inserted, `false` if already set.
	pub fn set_metas_if_absent(&self, check_key: &str, entries: &[(&str, String)]) -> Result<bool, Error> {
		self.all_or_nothing(|s| {
			if s.meta(check_key)?.is_some() {
				return Ok(false);
			}
			for (k, v) in entries {
				s.conn.execute("INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2", params![k, v])
					.map_err(db)?;
			}
			Ok(true)
		})
	}

	#[cfg(test)]
	pub(crate) fn conn_for_tests(&self) -> &Connection {
		&self.conn
	}

	pub fn delete_meta(&self, key: &str) -> Result<(), Error> {
		self.conn.execute("DELETE FROM meta WHERE key = ?1", params![key]).map_err(db)?;
		Ok(())
	}

	/// The next index of on-chain `chain`, taken, in one statement: two
	/// processes on one store never take the same index.
	pub fn take_index(&self, chain: u32) -> Result<u32, Error> {
		let key = format!("onchain_next_{}", chain);
		let next: i64 = self.conn.query_row(
			"INSERT INTO meta (key, value) VALUES (?1, '1') ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1
			 RETURNING CAST(value AS INTEGER) - 1",
			params![key], |r| r.get(0)).map_err(db)?;
		u32::try_from(next).map_err(|_| Error::Store(format!("on-chain index {} out of range", next)))
	}

	/// Moves the next index of on-chain `chain` to at least `next`: past an
	/// index found in use on the chain, which the store never handed out.
	pub fn bump_index(&self, chain: u32, next: u32) -> Result<(), Error> {
		self.conn.execute("INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key)
			DO UPDATE SET value = MAX(CAST(value AS INTEGER), CAST(?2 AS INTEGER))",
			params![format!("onchain_next_{}", chain), next.to_string()]).map_err(db)?;
		Ok(())
	}

	/// How many indices of on-chain `chain` have been taken.
	pub fn indices(&self, chain: u32) -> Result<u32, Error> {
		Ok(self.meta(&format!("onchain_next_{}", chain))?.map(|v| v.parse().unwrap_or(0)).unwrap_or(0))
	}

	// --- nonces ---

	/// Records a nonce drawn for `purpose`, with its key, before the key is
	/// used. A nonce or key the store already holds is refused.
	pub fn put_nonce(&self, nonce: &[u8; 32], owner_key: &[u8; 32], purpose: &str) -> Result<(), Error> {
		self.conn.execute("INSERT INTO nonce (nonce, owner_key, purpose, state, created_at) VALUES (?1, ?2, ?3, 'pending', ?4)",
			params![&nonce[..], &owner_key[..], purpose, now()])
			.map_err(|e| Error::Store(format!("a nonce or key the wallet already holds: {}", e)))?;
		Ok(())
	}

	fn nonce_row(r: &rusqlite::Row) -> rusqlite::Result<(Vec<u8>, Vec<u8>, String, String, Option<String>)> {
		Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
	}

	fn to_nonce(t: (Vec<u8>, Vec<u8>, String, String, Option<String>)) -> Result<NonceRow, Error> {
		Ok(NonceRow { nonce: arr32(t.0)?, owner_key: arr32(t.1)?, purpose: t.2, state: t.3, leaf_id: t.4 })
	}

	pub fn nonce(&self, nonce: &[u8; 32]) -> Result<Option<NonceRow>, Error> {
		let t = self.conn.query_row("SELECT nonce, owner_key, purpose, state, leaf_id FROM nonce WHERE nonce = ?1",
			params![&nonce[..]], Self::nonce_row).optional().map_err(db)?;
		t.map(Self::to_nonce).transpose()
	}

	/// The nonce row owning `owner_key`, if the store holds one.
	pub fn nonce_by_owner_key(&self, owner_key: &[u8; 32]) -> Result<Option<NonceRow>, Error> {
		let t = self.conn.query_row("SELECT nonce, owner_key, purpose, state, leaf_id FROM nonce WHERE owner_key = ?1",
			params![&owner_key[..]], Self::nonce_row).optional().map_err(db)?;
		t.map(Self::to_nonce).transpose()
	}

	/// `(leaf_id, state)` of every coin the store already holds under
	/// `owner_key`, apart from `leaf_id`.
	pub fn other_coins_for_owner_key(&self, owner_key: &[u8; 32], leaf_id: &str) -> Result<Vec<(String, String)>, Error> {
		let mut st = self.conn.prepare(
			"SELECT c.leaf_id, c.state FROM coin c JOIN nonce n ON c.owner_nonce = n.nonce \
			 WHERE n.owner_key = ?1 AND c.leaf_id != ?2 ORDER BY c.created_at",
		).map_err(db)?;
		let rows = st.query_map(params![&owner_key[..], leaf_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
			.map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// Marks every earlier coin under `owner_key` (other than `new_leaf_id`) as
	/// durably superseded in the current transaction, transitioning any `given`
	/// or `forfeited` predecessor to `lost`, so accepting a replacement coin
	/// under a reopened `pending` nonce can never leave a predecessor that a
	/// voided participation, exit, or standing-round follow could later revive
	/// to `live` or `pending`.
	pub fn supersede_reopened_nonce_coins(&self, owner_key: &[u8; 32], new_leaf_id: &str) -> Result<(), Error> {
		let note = format!("superseded by replacement coin {} under reopened nonce", new_leaf_id);
		for (prev_id, prev_state) in self.other_coins_for_owner_key(owner_key, new_leaf_id)? {
			if matches!(prev_state.as_str(), "given" | "forfeited") {
				self.set_coin_state(&prev_id, "lost", &note)?;
			}
			self.set_meta(&superseded_coin_key(&prev_id), new_leaf_id)?;
		}
		Ok(())
	}

	/// Whether `leaf_id` was permanently superseded by a replacement coin under
	/// a reopened nonce.
	pub fn is_coin_superseded(&self, leaf_id: &str) -> Result<bool, Error> {
		Ok(self.meta(&superseded_coin_key(leaf_id))?.is_some())
	}

	/// Whether `coin` is `lost` by its own exit: a channel settled on the
	/// chain with nothing at its owner's key, its credit taken by the
	/// operator, final ([`super::channel`]). Its leaf is spent by its own
	/// settle, past undoing, whatever its round does: it is as done as a coin
	/// `exited` or `spent`, unlike a coin `lost` with its round, which comes
	/// back with it.
	pub fn is_exit_lost(&self, coin: &CoinRow) -> Result<bool, Error> {
		Ok(coin.state == "lost" && self.exit(&coin.leaf_id)?.is_some_and(|(state, ..)| state == "lost"))
	}

	/// Whether a `lost` coin may be revived to `live` or `pending` without
	/// reviving a permanently superseded or fill-spent coin or creating two
	/// spendable coins under one owner key. A coin whose own exit ended it
	/// lost on the chain ([`Self::is_exit_lost`]) is never revived.
	pub fn can_revive_lost_coin(&self, coin: &CoinRow) -> Result<bool, Error> {
		if coin.state != "lost" || self.is_coin_superseded(&coin.leaf_id)? || self.fill_spent_by(&coin.leaf_id)?.is_some() {
			return Ok(false);
		}
		if self.is_exit_lost(coin)? {
			return Ok(false);
		}
		if let Some(n) = self.nonce(&coin.owner_nonce)? {
			if n.leaf_id.as_deref().is_some_and(|id| id != coin.leaf_id) {
				return Ok(false);
			}
			for (_, state) in self.other_coins_for_owner_key(&n.owner_key, &coin.leaf_id)? {
				if !matches!(state.as_str(), "lost" | "spent" | "exited") {
					return Ok(false);
				}
			}
		}
		Ok(true)
	}

	/// Persists that each leaf id in `spent_ids` is spent by the verified fill
	/// lineage of `by_leaf_id`, so any ancestor input arriving later lands
	/// `spent` atomically rather than `live`.
	pub fn record_fill_spends(&self, spent_ids: &[String], by_leaf_id: &str) -> Result<(), Error> {
		if spent_ids.is_empty() {
			return Ok(());
		}
		for sid in spent_ids {
			self.conn.execute(
				"INSERT OR IGNORE INTO fill_spent (spent_leaf_id, by_leaf_id) VALUES (?1, ?2)",
				params![sid, by_leaf_id],
			).map_err(db)?;
		}
		self.conn.execute(
			"INSERT OR IGNORE INTO fill_indexed (by_leaf_id) VALUES (?1)",
			params![by_leaf_id],
		).map_err(db)?;
		Ok(())
	}

	/// Returns the fill coin id recorded as spending `leaf_id`, if any.
	pub fn fill_spent_by(&self, leaf_id: &str) -> Result<Option<String>, Error> {
		self.conn.query_row(
			"SELECT by_leaf_id FROM fill_spent WHERE spent_leaf_id = ?1",
			params![leaf_id],
			|r| r.get::<_, String>(0),
		).optional().map_err(db)
	}

	/// Whether fill coin `by_leaf_id` has already been indexed in `fill_indexed`
	/// or `fill_spent`.
	pub fn has_fill_spends_by(&self, by_leaf_id: &str) -> Result<bool, Error> {
		self.conn.query_row(
			"SELECT 1 FROM fill_indexed WHERE by_leaf_id = ?1 \
			 UNION ALL \
			 SELECT 1 FROM fill_spent WHERE by_leaf_id = ?1 \
			 LIMIT 1",
			params![by_leaf_id],
			|_| Ok(()),
		).optional().map(|r| r.is_some()).map_err(db)
	}

	/// When nonce `nonce` was stored, in seconds since the epoch.
	pub fn nonce_created_at(&self, nonce: &[u8; 32]) -> Result<Option<i64>, Error> {
		self.conn.query_row("SELECT created_at FROM nonce WHERE nonce = ?1", params![&nonce[..]], |r| r.get::<_, i64>(0))
			.optional().map_err(db)
	}

	pub fn nonces(&self) -> Result<Vec<NonceRow>, Error> {
		let mut st = self.conn.prepare("SELECT nonce, owner_key, purpose, state, leaf_id FROM nonce ORDER BY created_at").map_err(db)?;
		let rows = st.query_map([], Self::nonce_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		rows.into_iter().map(Self::to_nonce).collect()
	}

	/// Marks a nonce used by `leaf_id`. A nonce is used once.
	/// The owner nonce `nonce`, whose leaf a round that can never return
	/// made, waiting again: the participation that wanted it runs again
	/// under the same owner nonce.
	pub fn wait_on_nonce(&self, nonce: &[u8; 32]) -> Result<(), Error> {
		self.conn.execute("UPDATE nonce SET state = 'pending', leaf_id = NULL WHERE nonce = ?1 AND state = 'used'", params![&nonce[..]])
			.map_err(db)?;
		Ok(())
	}

	/// Retargets a used nonce to `leaf_id`: a resting order resting again
	/// after a fill (`FillLeaf::Rest`), under the order's own key, once the
	/// caller has verified the fill spends its predecessor coin.
	pub fn move_nonce(&self, nonce: &[u8; 32], leaf_id: &str) -> Result<(), Error> {
		let n = self.conn.execute("UPDATE nonce SET leaf_id = ?2 WHERE nonce = ?1 AND state = 'used'",
			params![&nonce[..], leaf_id]).map_err(db)?;
		if n != 1 {
			return Err(Error::Refused(format!("the owner nonce {} is not in use", super::chain::hex(nonce))));
		}
		Ok(())
	}

	pub fn use_nonce(&self, nonce: &[u8; 32], leaf_id: &str) -> Result<(), Error> {
		let n = self.conn.execute("UPDATE nonce SET state = 'used', leaf_id = ?2 WHERE nonce = ?1 AND state = 'pending'",
			params![&nonce[..], leaf_id]).map_err(db)?;
		if n != 1 {
			return Err(Error::Refused(format!("the owner nonce {} is not one the wallet is waiting on a leaf for", super::chain::hex(nonce))));
		}
		Ok(())
	}

	// --- coins ---

	/// Keeps a coin. Every coin the wallet keeps is bound to its mailbox key
	/// at the server when it is made (a board's registration and a refresh
	/// name the key; a coin paid out of round is posted to it), so it is
	/// marked bound; one kept before wallets named the key is not, and
	/// `sync` binds it ([`Store::unbound_coins`]).
	pub fn put_coin(&self, c: &CoinRow) -> Result<(), Error> {
		self.put_coin_bound(c, true)
	}

	/// Keeps coin `c`, marked bound to the wallet's mailbox key only when the
	/// act that made it named the key (`bound`): one that did not (a leaf
	/// received over Lightning asked for before receives named the key) is
	/// bound by the next `sync`.
	pub fn put_coin_bound(&self, c: &CoinRow, bound: bool) -> Result<(), Error> {
		self.all_or_nothing(|s| {
			s.conn.execute(
				"INSERT INTO coin (leaf_id, owner_nonce, kind, asset, value, record, salt, state, note, expiry, bases, spent_by, created_at, bound)
				 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
				params![c.leaf_id, &c.owner_nonce[..], c.kind, c.asset, c.value as i64, c.record, &c.salt[..], c.state, c.note,
					c.expiry as i64, serde_json::to_string(&c.bases).expect("strings"), c.spent_by, now(), if bound { Some(1i64) } else { None }],
			).map_err(|e| Error::Store(format!("cannot keep coin {}: {}", c.leaf_id, e)))?;
			if c.kind == "batch" {
				s.index_batch_bases(&c.leaf_id, &c.bases)?;
			}
			Ok(())
		})?;
		if self.bases_need_index_refresh(&c.bases) {
			self.bump_base_gen();
		}
		Ok(())
	}

	fn coin_row(r: &rusqlite::Row) -> rusqlite::Result<CoinRow> {
		let nonce: Vec<u8> = r.get(1)?;
		let salt: Vec<u8> = r.get(6)?;
		let bases: String = r.get(10)?;
		Ok(CoinRow {
			leaf_id: r.get(0)?,
			owner_nonce: nonce.try_into().unwrap_or([0; 32]),
			kind: r.get(2)?,
			asset: r.get(3)?,
			value: r.get::<_, i64>(4)? as u64,
			record: r.get(5)?,
			salt: salt.try_into().unwrap_or([0; 32]),
			state: r.get(7)?,
			note: r.get(8)?,
			expiry: r.get::<_, i64>(9)? as u32,
			bases: serde_json::from_str(&bases).unwrap_or_default(),
			spent_by: r.get(11)?,
		})
	}

	const COIN_COLS: &'static str = "leaf_id, owner_nonce, kind, asset, value, record, salt, state, note, expiry, bases, spent_by";

	pub fn coin(&self, leaf_id: &str) -> Result<Option<CoinRow>, Error> {
		self.conn.query_row(&format!("SELECT {} FROM coin WHERE leaf_id = ?1", Self::COIN_COLS), params![leaf_id], Self::coin_row)
			.optional().map_err(db)
	}

	/// The ids of every coin held, in any state.
	pub fn coin_ids(&self) -> Result<BTreeSet<String>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id FROM coin").map_err(db)?;
		let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?.collect::<Result<BTreeSet<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// The ids of the coins the store took (or wrote again) after the one of
	/// row `since` ([`Self::coin_row_last`]): an order the store keeps, not a
	/// clock that can step back.
	pub fn coin_ids_since(&self, since: i64) -> Result<BTreeSet<String>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id FROM coin WHERE rowid > ?1").map_err(db)?;
		let rows = st.query_map(params![since], |r| r.get::<_, String>(0)).map_err(db)?.collect::<Result<BTreeSet<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// The row of the coin the store took (or wrote again) last; 0 for none.
	pub fn coin_row_last(&self) -> Result<i64, Error> {
		self.conn.query_row("SELECT COALESCE(MAX(rowid), 0) FROM coin", [], |r| r.get(0)).map_err(db)
	}

	/// Deletes every key of `keys` in one transaction: all of them or, should
	/// any write fail or the program stop part way, none.
	pub fn delete_metas(&self, keys: &[&str]) -> Result<(), Error> {
		self.all_or_nothing(|s| {
			for k in keys {
				s.conn.execute("DELETE FROM meta WHERE key = ?1", params![k]).map_err(db)?;
			}
			Ok(())
		})
	}

	pub fn coin_by_salt(&self, salt: &[u8; 32]) -> Result<Option<CoinRow>, Error> {
		self.conn.query_row(&format!("SELECT {} FROM coin WHERE salt = ?1", Self::COIN_COLS), params![&salt[..]], Self::coin_row)
			.optional().map_err(db)
	}

	/// The leaf id of any coin the wallet holds or previously held (before
	/// compaction) under `salt`, enforcing salt uniqueness across pruning.
	pub fn salt_used(&self, salt: &[u8; 32]) -> Result<Option<String>, Error> {
		if let Some(id) = self.conn.query_row("SELECT leaf_id FROM coin WHERE salt = ?1", params![&salt[..]], |r| r.get::<_, String>(0))
			.optional().map_err(db)?
		{
			return Ok(Some(id));
		}
		self.salt_pruned(salt)
	}

	/// The leaf id of a pruned coin whose `salt` is recorded in `used_salt`.
	pub fn salt_pruned(&self, salt: &[u8; 32]) -> Result<Option<String>, Error> {
		self.conn.query_row("SELECT leaf_id FROM used_salt WHERE salt = ?1", params![&salt[..]], |r| r.get::<_, String>(0))
			.optional().map_err(db)
	}

	/// Whether `leaf_id` belongs to a coin this wallet previously held and
	/// pruned into `used_salt`.
	pub fn pruned_leaf(&self, leaf_id: &str) -> Result<bool, Error> {
		if leaf_id.is_empty() {
			return Ok(false);
		}
		Ok(self.conn.query_row("SELECT 1 FROM used_salt WHERE leaf_id = ?1 LIMIT 1", params![leaf_id], |_| Ok(()))
			.optional().map_err(db)?.is_some())
	}

	/// The state of coin `leaf_id`, without reading its record BLOB.
	pub fn coin_state(&self, leaf_id: &str) -> Result<Option<String>, Error> {
		self.conn.query_row("SELECT state FROM coin WHERE leaf_id = ?1", params![leaf_id], |r| r.get(0))
			.optional().map_err(db)
	}

	/// Every active coin's state (`state NOT IN ('spent', 'exited')`), read
	/// through the covering partial index `coin_active_state` in O(active).
	pub fn active_coin_states(&self) -> Result<BTreeMap<String, String>, Error> {
		let mut st = self.conn.prepare(
			"SELECT leaf_id, state FROM coin INDEXED BY coin_active_state WHERE state NOT IN ('spent', 'exited')"
		).map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(db)?;
		rows.collect::<Result<BTreeMap<_, _>, _>>().map_err(db)
	}

	/// Every coin's state for coins NOT in `states`, read via `coin_state`.
	pub fn coin_states_not_in(&self, states: &[&str]) -> Result<BTreeMap<String, String>, Error> {
		if states.is_empty() {
			return self.coin_states();
		}
		let marks = vec!["?"; states.len()].join(", ");
		let mut st = self.conn.prepare(&format!("SELECT leaf_id, state FROM coin INDEXED BY coin_state WHERE state NOT IN ({})", marks))
			.map_err(db)?;
		let rows = st.query_map(rusqlite::params_from_iter(states.iter()), |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(db)?;
		rows.collect::<Result<BTreeMap<_, _>, _>>().map_err(db)
	}

	/// Every `batch` coin whose `bases` intersects `bases`, ordered as
	/// [`Self::coins`] gives (`created_at, leaf_id`), via `batch_coin_base`.
	pub fn batch_coins_for_bases(&self, bases: &BTreeSet<String>) -> Result<Vec<CoinRow>, Error> {
		if bases.is_empty() {
			return Ok(vec![]);
		}
		let mut ids = BTreeSet::new();
		let mut st = self.conn.prepare("SELECT leaf_id FROM batch_coin_base WHERE base = ?1").map_err(db)?;
		for base in bases {
			let rows = st.query_map(params![base], |r| r.get::<_, String>(0)).map_err(db)?;
			for r in rows {
				ids.insert(r.map_err(db)?);
			}
		}
		let mut st_coin = self.conn.prepare(&format!("SELECT {}, created_at FROM coin WHERE leaf_id = ?1 AND kind = 'batch'", Self::COIN_COLS))
			.map_err(db)?;
		let mut out: Vec<(i64, CoinRow)> = Vec::with_capacity(ids.len());
		for id in ids {
			if let Some(pair) = st_coin.query_row(params![id], |r| Ok((r.get::<_, i64>(12)?, Self::coin_row(r)?))).optional().map_err(db)? {
				out.push(pair);
			}
		}
		out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.leaf_id.cmp(&b.1.leaf_id)));
		Ok(out.into_iter().map(|(_, c)| c).collect())
	}

	/// Every coin, oldest first.
	pub fn coins(&self) -> Result<Vec<CoinRow>, Error> {
		let mut st = self.conn.prepare(&format!("SELECT {} FROM coin ORDER BY created_at, leaf_id", Self::COIN_COLS)).map_err(db)?;
		let rows = st.query_map([], Self::coin_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// The coins not known to be bound to the wallet's mailbox key at the
	/// server: kept before the wallet named the key.
	pub fn unbound_coins(&self) -> Result<Vec<CoinRow>, Error> {
		let mut st = self.conn.prepare(&format!("SELECT {} FROM coin WHERE bound IS NULL ORDER BY created_at, leaf_id", Self::COIN_COLS))
			.map_err(db)?;
		let rows = st.query_map([], Self::coin_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// Marks coin `leaf_id` not known to be bound to the wallet's mailbox key,
	/// so `sync` binds it.
	pub fn clear_bound(&self, leaf_id: &str) -> Result<(), Error> {
		self.conn.execute("UPDATE coin SET bound = NULL WHERE leaf_id = ?1", params![leaf_id]).map_err(db)?;
		Ok(())
	}

	/// Marks coin `leaf_id` bound (`true`: the server re-serves it to the
	/// wallet's mailbox key) or not to be bound (`false`: the server knows no
	/// leaf of its key, or it is bound elsewhere).
	pub fn set_bound(&self, leaf_id: &str, bound: bool) -> Result<(), Error> {
		self.conn.execute("UPDATE coin SET bound = ?2 WHERE leaf_id = ?1", params![leaf_id, bound as i64]).map_err(db)?;
		Ok(())
	}

	/// The coins in `state`, in the order [`Self::coins`] gives: read by the
	/// state's index, so the coins a wallet spent long ago, and their
	/// records, are not read at all.
	pub fn coins_in(&self, state: &str) -> Result<Vec<CoinRow>, Error> {
		self.coins_in_states(&[state])
	}

	/// The coins in any of `states`, in the order [`Self::coins`] gives.
	pub fn coins_in_states(&self, states: &[&str]) -> Result<Vec<CoinRow>, Error> {
		if states.is_empty() {
			return Ok(vec![]);
		}
		let marks = vec!["?"; states.len()].join(", ");
		let mut st = self.conn.prepare(&format!("SELECT {} FROM coin WHERE state IN ({}) ORDER BY created_at, leaf_id", Self::COIN_COLS, marks))
			.map_err(db)?;
		let rows = st.query_map(rusqlite::params_from_iter(states.iter()), Self::coin_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// The coins of `kind` (`board`, `batch`, `transfer`, `fill`: the kind
	/// of the coin's record), in the order [`Self::coins`] gives, read by
	/// the kind's index.
	pub fn coins_of_kind(&self, kind: &str) -> Result<Vec<CoinRow>, Error> {
		let mut st = self.conn.prepare(&format!("SELECT {} FROM coin INDEXED BY coin_kind WHERE kind = ?1 ORDER BY created_at, leaf_id",
			Self::COIN_COLS)).map_err(db)?;
		let rows = st.query_map(params![kind], Self::coin_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// The coins in none of `states`, in the order [`Self::coins`] gives:
	/// found through the state's index, so that a coin in one of `states`
	/// (one the wallet spent long ago, say) is not read, nor its record.
	pub fn coins_not_in(&self, states: &[&str]) -> Result<Vec<CoinRow>, Error> {
		if states.is_empty() {
			return self.coins();
		}
		let marks = vec!["?"; states.len()].join(", ");
		let mut st = self.conn.prepare(&format!("SELECT {} FROM coin WHERE rowid IN (SELECT rowid FROM coin INDEXED BY coin_state \
			WHERE state NOT IN ({})) ORDER BY created_at, leaf_id", Self::COIN_COLS, marks)).map_err(db)?;
		let rows = st.query_map(rusqlite::params_from_iter(states.iter()), Self::coin_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// The coins with an exit recorded.
	pub fn exit_ids(&self) -> Result<std::collections::HashSet<String>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id FROM exit").map_err(db)?;
		let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
		rows.collect::<Result<_, _>>().map_err(db)
	}

	/// Every coin's state, by leaf id, without the coins' records.
	pub fn coin_states(&self) -> Result<BTreeMap<String, String>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id, state FROM coin").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(db)?;
		rows.collect::<Result<BTreeMap<_, _>, _>>().map_err(db)
	}

	pub fn set_coin_state(&self, leaf_id: &str, state: &str, note: &str) -> Result<(), Error> {
		self.all_or_nothing(|s| {
			s.conn.execute("UPDATE coin SET state = ?2, note = ?3 WHERE leaf_id = ?1", params![leaf_id, state, note]).map_err(db)?;
			if GONE.contains(&state) {
				s.conn.execute("DELETE FROM meta WHERE key = ?1", params![format!("refresh-withdrawn:{}", leaf_id)]).map_err(db)?;
			}
			Ok(())
		})
	}

	/// A coin marked spent by `by` is the wallet's again, `live`, saying why:
	/// what spent it did not happen. `false` when it was not so marked.
	pub fn unspend_coin(&self, leaf_id: &str, by: &str, note: &str) -> Result<bool, Error> {
		let n = self.conn.execute("UPDATE coin SET state = 'live', spent_by = NULL, note = ?3 WHERE leaf_id = ?1 AND state = 'spent' AND spent_by = ?2",
			params![leaf_id, by, note]).map_err(db)?;
		Ok(n == 1)
	}

	pub fn set_coin_spent(&self, leaf_id: &str, by: &str) -> Result<(), Error> {
		self.all_or_nothing(|s| {
			s.conn.execute("UPDATE coin SET state = 'spent', spent_by = ?2, note = '' WHERE leaf_id = ?1", params![leaf_id, by]).map_err(db)?;
			s.conn.execute("DELETE FROM meta WHERE key = ?1", params![format!("refresh-withdrawn:{}", leaf_id)]).map_err(db)?;
			Ok(())
		})
	}

	pub fn set_coin_expiry(&self, leaf_id: &str, expiry: u32) -> Result<(), Error> {
		self.conn.execute("UPDATE coin SET expiry = ?2 WHERE leaf_id = ?1", params![leaf_id, expiry as i64]).map_err(db)?;
		Ok(())
	}

	/// The txids of the rounds and boards a coin rests on.
	pub fn set_coin_bases(&self, leaf_id: &str, bases: &[String]) -> Result<(), Error> {
		self.all_or_nothing(|s| {
			s.conn.execute("UPDATE coin SET bases = ?2 WHERE leaf_id = ?1", params![leaf_id, serde_json::to_string(bases).expect("strings")])
				.map_err(db)?;
			let kind: Option<String> = s.conn.query_row("SELECT kind FROM coin WHERE leaf_id = ?1", params![leaf_id], |r| r.get(0))
				.optional().map_err(db)?;
			if kind.as_deref() == Some("batch") {
				s.conn.execute("DELETE FROM batch_coin_base WHERE leaf_id = ?1", params![leaf_id]).map_err(db)?;
				s.index_batch_bases(leaf_id, bases)?;
			}
			Ok(())
		})?;
		self.bump_base_gen();
		Ok(())
	}

	pub fn set_coin_record(&self, leaf_id: &str, record: &[u8]) -> Result<(), Error> {
		self.conn.execute("UPDATE coin SET record = ?2 WHERE leaf_id = ?1", params![leaf_id, record]).map_err(db)?;
		Ok(())
	}

	// --- transactions ---

	fn bump_base_gen(&self) {
		self.base_gen.set(self.base_gen.get().wrapping_add(1));
	}

	/// True when any txid in `bases` is not already stored with `role = 'base'`
	/// (so a coin write referencing a `role = 'round'` or pre-inserted tx must
	/// trigger a `base_index` reload, whereas coins whose bases were already
	/// indexed via `put_tx(..., "base")` avoid quadratic rebuilds).
	fn bases_need_index_refresh(&self, bases: &[String]) -> bool {
		bases.iter().any(|txid| {
			!matches!(
				self.conn.query_row("SELECT role FROM tx WHERE txid = ?1", params![txid], |r| r.get::<_, String>(0)),
				Ok(ref role) if role == "base"
			)
		})
	}

	pub fn put_tx(&self, txid: &str, raw: &[u8], role: &str) -> Result<(), Error> {
		let changed = if role == "base" {
			// Refresh rowid and role so a re-confirmed replacement base
			// (including A -> B -> A reorgs or a tx earlier stored under
			// another role) becomes the newest base row on reload, while
			// preserving any previously stored raw bytes (witness/proofs).
			self.conn.execute(
				"INSERT OR REPLACE INTO tx (txid, raw, role) VALUES (?1, COALESCE((SELECT raw FROM tx WHERE txid = ?1), ?2), ?3)",
				params![txid, raw, role],
			).map_err(db)?
		} else {
			self.conn.execute("INSERT OR IGNORE INTO tx (txid, raw, role) VALUES (?1, ?2, ?3)", params![txid, raw, role]).map_err(db)?
		};
		if changed > 0 {
			self.bump_base_gen();
		}
		Ok(())
	}

	pub fn tx(&self, txid: &str) -> Result<Option<Vec<u8>>, Error> {
		self.conn.query_row("SELECT raw FROM tx WHERE txid = ?1", params![txid], |r| r.get(0)).optional().map_err(db)
	}

	pub fn has_tx(&self, txid: &str) -> Result<bool, Error> {
		self.conn.query_row("SELECT 1 FROM tx WHERE txid = ?1", params![txid], |_| Ok(()))
			.optional().map(|r| r.is_some()).map_err(db)
	}

	/// O(1) watermark detecting same-connection mutations (`base_gen`) and
	/// cross-connection commits (`PRAGMA data_version`) without table scans.
	pub fn base_watermark(&self) -> Result<(u64, i64), Error> {
		let data_version: i64 = self.conn.query_row("PRAGMA data_version", [], |r| r.get(0)).map_err(db)?;
		Ok((self.base_gen.get(), data_version))
	}

	/// Every stored `role = 'base'` transaction, newest first so a replacement
	/// base recorded after a reorg takes precedence over an older one.
	pub fn base_txs(&self) -> Result<Vec<(String, Vec<u8>)>, Error> {
		let mut st = self.conn.prepare("SELECT txid, raw FROM tx WHERE role = 'base' ORDER BY rowid DESC").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))).map_err(db)?
			.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// Every base txid listed on rows in `coin`, read without deserializing
	/// coin record blobs.
	pub fn coin_base_txids(&self) -> Result<Vec<String>, Error> {
		let mut st = self.conn.prepare("SELECT bases FROM coin ORDER BY rowid DESC").map_err(db)?;
		let mut out = vec![];
		let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
		for row in rows {
			let s = row.map_err(db)?;
			let list: Vec<String> = serde_json::from_str(&s).map_err(|e| Error::Store(format!("corrupt coin bases JSON: {}", e)))?;
			out.extend(list);
		}
		Ok(out)
	}

	// --- participations ---

	pub fn put_participation(&self, id: &str, body: &str, given: &str, wanted: &str) -> Result<(), Error> {
		// A savepoint also works inside the caller's atomically transaction.
		self.conn.execute_batch("SAVEPOINT put_participation").map_err(db)?;
		let result = (|| {
			self.conn.execute("INSERT INTO participation (id, body, given, wanted, state, created_at) VALUES (?1, ?2, ?3, ?4, 'submitting', ?5)",
				params![id, body, given, wanted, now()]).map_err(db)?;
			self.index_given(id, given, true)?;
			self.conn.execute_batch("RELEASE put_participation").map_err(db)
		})();
		if result.is_err() {
			let _ = self.conn.execute_batch("ROLLBACK TO put_participation; RELEASE put_participation");
		}
		result
	}

	/// When the wallet recorded participation `id` (its wall-clock seconds).
	pub fn participation_created(&self, id: &str) -> Result<Option<u64>, Error> {
		self.conn.query_row("SELECT created_at FROM participation WHERE id = ?1", params![id], |r| r.get::<_, i64>(0)).optional()
			.map(|t| t.map(|t| t.max(0) as u64)).map_err(db)
	}

	/// `(id, body, given, wanted, state, preimage, round)` of every participation, oldest first.
	pub fn participations(&self) -> Result<Vec<ParticipationRow>, Error> {
		let mut st = self.conn.prepare("SELECT id, body, given, wanted, state, preimage, round FROM participation ORDER BY created_at").map_err(db)?;
		let rows = st.query_map([], Self::participation_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	fn participation_row(r: &rusqlite::Row) -> rusqlite::Result<ParticipationRow> {
		Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
	}

	/// Participation `id`, as [`Self::participations`] gives it.
	pub fn participation(&self, id: &str) -> Result<Option<ParticipationRow>, Error> {
		self.conn.query_row("SELECT id, body, given, wanted, state, preimage, round FROM participation WHERE id = ?1", params![id],
			Self::participation_row).optional().map_err(db)
	}

	/// The round participation `id` was released in, if any.
	pub fn participation_round(&self, id: &str) -> Result<Option<String>, Error> {
		Ok(self.conn.query_row("SELECT round FROM participation WHERE id = ?1", params![id], |r| r.get::<_, Option<String>>(0))
			.optional().map_err(db)?.flatten())
	}

	/// The participations released whose news holds releases not yet sent
	/// (`releases`, without `"releases_sent":true`), oldest first: the test
	/// [`super::Wallet::send_releases`] makes of the news, made by the
	/// database over the released participations alone.
	pub fn released_with_releases_unsent(&self) -> Result<Vec<String>, Error> {
		let mut st = self.conn.prepare("SELECT id FROM participation WHERE rowid IN (SELECT rowid FROM participation INDEXED BY \
			participation_state WHERE state = 'released') AND instr(news, '\"releases\"') > 0 AND instr(news, '\"releases_sent\":true') = 0 \
			ORDER BY created_at").map_err(db)?;
		let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
		rows.collect::<Result<_, _>>().map_err(db)
	}

	/// The state of participation `id`, if the wallet holds it.
	pub fn participation_state(&self, id: &str) -> Result<Option<String>, Error> {
		self.conn.query_row("SELECT state FROM participation WHERE id = ?1", params![id], |r| r.get(0)).optional().map_err(db)
	}

	/// The participations in any of `states`, in the order
	/// [`Self::participations`] gives: read by the state's index.
	pub fn participations_in(&self, states: &[&str]) -> Result<Vec<ParticipationRow>, Error> {
		if states.is_empty() {
			return Ok(vec![]);
		}
		let marks = vec!["?"; states.len()].join(", ");
		let mut st = self.conn.prepare(&format!("SELECT id, body, given, wanted, state, preimage, round FROM participation WHERE state IN ({}) \
			ORDER BY created_at", marks)).map_err(db)?;
		let rows = st.query_map(rusqlite::params_from_iter(states.iter()), Self::participation_row).map_err(db)?
			.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// The participations in none of `states`, in the order
	/// [`Self::participations`] gives: found through the state's index.
	pub fn participations_not_in(&self, states: &[&str]) -> Result<Vec<ParticipationRow>, Error> {
		if states.is_empty() {
			return self.participations();
		}
		let marks = vec!["?"; states.len()].join(", ");
		let mut st = self.conn.prepare(&format!("SELECT id, body, given, wanted, state, preimage, round FROM participation WHERE rowid IN \
			(SELECT rowid FROM participation INDEXED BY participation_state WHERE state NOT IN ({})) ORDER BY created_at", marks)).map_err(db)?;
		let rows = st.query_map(rusqlite::params_from_iter(states.iter()), Self::participation_row).map_err(db)?
			.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// How many times a participation has entered, left or changed within
	/// the states `refused`, `void` and `expired`, as the store's own
	/// triggers count it (`refused_writes`): whatever writes the store, this
	/// library, an older one or another process, moves it. What is read from
	/// those participations alone ([`Self::refused_givens`]) stands while it
	/// does not move.
	pub fn refused_writes(&self) -> Result<i64, Error> {
		self.conn.query_row("SELECT n FROM refused_writes WHERE id = 1", [], |r| r.get(0)).map_err(db)
	}

	/// The participations in `refused`, `void` or `expired`, in the order
	/// [`Self::participations`] gives: each id, its coins given up (the JSON
	/// list as stored) and its state, nothing else of the row.
	pub fn refused_givens(&self) -> Result<Vec<(String, String, String)>, Error> {
		let mut st = self.conn.prepare("SELECT id, given, state FROM participation WHERE state IN ('refused', 'void', 'expired') \
			ORDER BY created_at").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// The ids of the coins in `state`, read by the state's index (no record).
	pub fn coin_ids_in(&self, state: &str) -> Result<BTreeSet<String>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id FROM coin WHERE state = ?1").map_err(db)?;
		let rows = st.query_map(params![state], |r| r.get::<_, String>(0)).map_err(db)?.collect::<Result<BTreeSet<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	// --- orders placed ---

	/// Records an order placed by participation `id`: its terms (the relay's
	/// form, without an outpoint), the index of its order key, its amount.
	/// Records an offline-refresh plan the wallet made, `open`; one recorded
	/// before stays as it is.
	pub fn put_plan(&self, id: &str, coin: &str, body: &str, state: &str) -> Result<(), Error> {
		self.conn.execute("INSERT OR IGNORE INTO plan (id, coin, body, state, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
			params![id, coin, body, state, now()]).map_err(db)?;
		Ok(())
	}

	/// Every plan: `(id, coin, body, state, status)`, oldest first.
	pub fn plans(&self) -> Result<Vec<(String, String, String, String, Option<String>)>, Error> {
		let mut st = self.conn.prepare("SELECT id, coin, body, state, status FROM plan ORDER BY created_at, id").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).map_err(db)?;
		rows.collect::<Result<_, _>>().map_err(db)
	}

	/// What the wallet keeps of a plan, its steps' leaves as taken up.
	pub fn update_plan_body(&self, id: &str, body: &str) -> Result<(), Error> {
		self.conn.execute("UPDATE plan SET body = ?2 WHERE id = ?1", params![id, body]).map_err(db)?;
		Ok(())
	}

	/// A plan's state, and the status the operator last served for it.
	pub fn set_plan(&self, id: &str, state: &str, status: Option<&str>) -> Result<(), Error> {
		self.conn.execute("UPDATE plan SET state = ?2, status = coalesce(?3, status) WHERE id = ?1", params![id, state, status]).map_err(db)?;
		Ok(())
	}

	pub fn put_order(&self, id: &str, terms: &str, key_index: u32, amount: u64) -> Result<(), Error> {
		self.conn.execute("INSERT INTO maker_order (id, terms, key_index, amount, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
			params![id, terms, key_index, amount as i64, now()]).map_err(db)?;
		Ok(())
	}

	/// `(id, terms, key_index, amount, placed_at, unlock_after)` of every
	/// order placed, oldest first.
	#[allow(clippy::type_complexity)]
	pub fn orders(&self) -> Result<Vec<(String, String, u32, u64, Option<String>, Option<u32>)>, Error> {
		let mut st = self.conn.prepare("SELECT id, terms, key_index, amount, placed_at, unlock_after FROM maker_order ORDER BY created_at")
			.map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)? as u32,
			r.get::<_, i64>(3)? as u64, r.get::<_, Option<String>>(4)?, r.get::<_, Option<i64>>(5)?.map(|v| v as u32))))
			.map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	pub fn put_resting(&self, r: &RestingRow) -> Result<(), Error> {
		self.conn.execute("INSERT INTO resting_order (id, nonce, terms, amount, credit_nonces, order_leaf, state, created_at)
			VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
			params![r.id, &r.nonce[..], r.terms, r.amount as i64, serde_json::to_string(&r.credit_nonces).expect("strings"), r.order_leaf,
				r.state, now()]).map_err(db)?;
		Ok(())
	}

	/// Every resting order the wallet made, oldest first.
	pub fn restings(&self) -> Result<Vec<RestingRow>, Error> {
		let mut st = self.conn.prepare("SELECT id, nonce, terms, amount, credit_nonces, order_leaf, state FROM resting_order ORDER BY created_at")
			.map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?,
			r.get::<_, String>(4)?, r.get::<_, Option<String>>(5)?, r.get::<_, String>(6)?))).map_err(db)?
			.collect::<Result<Vec<_>, _>>().map_err(db)?;
		rows.into_iter().map(|(id, nonce, terms, amount, credits, order_leaf, state)| Ok(RestingRow {
			id, nonce: nonce.try_into().map_err(|_| Error::Store("a resting order's nonce".into()))?, terms, amount: amount as u64,
			credit_nonces: serde_json::from_str(&credits).map_err(|e| Error::Store(e.to_string()))?, order_leaf, state,
		})).collect()
	}

	/// Resting order `id` rests at its round's coin `order_leaf` (once the
	/// wallet holds it), and stands at `state`.
	pub fn set_resting(&self, id: &str, order_leaf: Option<&str>, state: &str) -> Result<(), Error> {
		self.conn.execute("UPDATE resting_order SET order_leaf = COALESCE(?2, order_leaf), state = ?3 WHERE id = ?1",
			params![id, order_leaf, state]).map_err(db)?;
		Ok(())
	}

	/// Resting order `id` goes on at a coin a refresh made: the owner nonce
	/// of that coin's key, and its credit nonces after the earlier ones.
	pub fn set_resting_keys(&self, id: &str, nonce: &[u8; 32], credit_nonces: &[String]) -> Result<(), Error> {
		self.conn.execute("UPDATE resting_order SET nonce = ?2, credit_nonces = ?3 WHERE id = ?1",
			params![id, &nonce[..], serde_json::to_string(credit_nonces).expect("strings")]).map_err(db)?;
		Ok(())
	}

	/// The offboard output order `id` was paid to (`txid:vout`), and the
	/// median time after which the wallet unlocks it itself.
	pub fn set_order_offboard(&self, id: &str, at: &str, unlock_after: u32) -> Result<(), Error> {
		self.conn.execute("UPDATE maker_order SET placed_at = ?2, unlock_after = ?3 WHERE id = ?1", params![id, at, unlock_after as i64])
			.map_err(db)?;
		Ok(())
	}

	pub fn set_participation(&self, id: &str, state: &str, preimage: Option<&str>, round: Option<&str>) -> Result<(), Error> {
		self.all_or_nothing(|s| {
			s.conn.execute("UPDATE participation SET state = ?2, preimage = COALESCE(?3, preimage), round = COALESCE(?4, round) WHERE id = ?1",
				params![id, state, preimage, round]).map_err(db)?;
			if matches!(state, "released" | "void" | "expired" | "refused" | "withdrawn") {
				s.conn.execute("DELETE FROM meta WHERE key = ?1", params![format!("refresh-received:{}", id)]).map_err(db)?;
			}
			Ok(())
		})
	}

	/// The new leaves validated for participation `id`, with their nonces
	/// and the authorisations signed for them, before its forfeits went out.
	pub fn set_participation_news(&self, id: &str, news: &str) -> Result<(), Error> {
		let expiry = compute_news_expiry(news).map(i64::from);
		self.conn.execute("UPDATE participation SET news = ?2, news_expiry = ?3 WHERE id = ?1", params![id, news, expiry]).map_err(db)?;
		Ok(())
	}

	/// Caches the computed last batch expiry of participation `id`'s new leaves
	/// (`0` when `news` holds no leaves).
	pub fn set_participation_news_expiry(&self, id: &str, expiry: u32) -> Result<(), Error> {
		self.conn.execute("UPDATE participation SET news_expiry = ?2 WHERE id = ?1", params![id, expiry as i64]).map_err(db)?;
		Ok(())
	}

	pub fn participation_news(&self, id: &str) -> Result<Option<String>, Error> {
		Ok(self.conn.query_row("SELECT news FROM participation WHERE id = ?1", params![id], |r| r.get::<_, Option<String>>(0))
			.optional().map_err(db)?.flatten())
	}

	/// Candidate participations for [`super::Wallet::follow_standing_rounds`]:
	/// 1. Every standing participation (not a single-round `released`
	///    participation matching its forfeit's round) that has a forfeit whose
	///    round exists in `batch_coin_base`.
	/// 2. Every `released` participation whose `round` is in `lost_batch_rounds`.
	/// Ordered by `created_at` (matching [`Self::participations`]).
	pub fn standing_round_candidates(&self, lost_batch_rounds: &BTreeSet<String>) -> Result<Vec<ParticipationRow>, Error> {
		let mut seen = BTreeSet::new();
		let mut rows: Vec<(i64, ParticipationRow)> = vec![];
		{
			let mut st = self.conn.prepare(
				"SELECT p.id, p.body, p.given, p.wanted, p.state, p.preimage, p.round, p.created_at
				 FROM standing_participation sp
				 JOIN participation p ON p.id = sp.pid
				 WHERE EXISTS (
				   SELECT 1 FROM forfeit f
				   JOIN batch_coin_base b ON b.base = f.round
				   WHERE f.participation = sp.pid
				 )"
			).map_err(db)?;
			let iter = st.query_map([], |r| Ok((r.get::<_, i64>(7)?, Self::participation_row(r)?))).map_err(db)?;
			for item in iter {
				let (created_at, row) = item.map_err(db)?;
				if seen.insert(row.0.clone()) {
					rows.push((created_at, row));
				}
			}
		}
		if !lost_batch_rounds.is_empty() {
			let mut st = self.conn.prepare(
				"SELECT id, body, given, wanted, state, preimage, round, created_at
				 FROM participation
				 WHERE state = 'released' AND round = ?1"
			).map_err(db)?;
			for round in lost_batch_rounds {
				let iter = st.query_map(params![round], |r| Ok((r.get::<_, i64>(7)?, Self::participation_row(r)?))).map_err(db)?;
				for item in iter {
					let (created_at, row) = item.map_err(db)?;
					if seen.insert(row.0.clone()) {
						rows.push((created_at, row));
					}
				}
			}
		}
		rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.0.cmp(&b.1.0)));
		Ok(rows.into_iter().map(|(_, r)| r).collect())
	}

	/// `(id, round, news_expiry)` of every `released` participation with a round
	/// whose new leaves have not expired as of `now` (or whose `news_expiry` is
	/// not yet cached), PLUS any `released` participation spending a `board`
	/// coin (whose on-chain board UTXO has no consensus batch expiry). When
	/// `skip_final` is true, rows with a cached expiry whose round is already in
	/// `final_round` are excluded in SQL.
	/// Written as four indexed `UNION` seeks on `participation_released_expiry`
	/// and `coin_kind` so expired batch-only released participations are never
	/// scanned.
	pub fn released_unexpired_rounds(&self, now: u32, skip_final: bool) -> Result<Vec<(String, String, Option<u32>)>, Error> {
		let sql = if skip_final {
			"SELECT id, round, news_expiry FROM (
			   SELECT id, round, news_expiry, created_at FROM participation INDEXED BY participation_released_expiry
			   WHERE state = 'released' AND news_expiry IS NULL AND round IS NOT NULL
			   UNION
			   SELECT id, round, news_expiry, created_at FROM participation INDEXED BY participation_released_expiry
			   WHERE state = 'released' AND news_expiry = 0 AND round IS NOT NULL
			     AND NOT EXISTS (SELECT 1 FROM final_round fr WHERE fr.round = participation.round)
			   UNION
			   SELECT id, round, news_expiry, created_at FROM participation INDEXED BY participation_released_expiry
			   WHERE state = 'released' AND news_expiry >= ?1 AND round IS NOT NULL
			     AND NOT EXISTS (SELECT 1 FROM final_round fr WHERE fr.round = participation.round)
			   UNION
			   SELECT p.id, p.round, p.news_expiry, p.created_at
			   FROM coin c INDEXED BY coin_kind
			   CROSS JOIN participation_given pg ON pg.leaf_id = c.leaf_id
			   CROSS JOIN participation p ON p.id = pg.pid
			   WHERE c.kind = 'board'
			     AND p.state = 'released' AND p.round IS NOT NULL
			     AND p.news_expiry > 0 AND p.news_expiry < ?1
			     AND NOT EXISTS (SELECT 1 FROM final_round fr WHERE fr.round = p.round)
			 ) ORDER BY created_at"
		} else {
			"SELECT id, round, news_expiry FROM (
			   SELECT id, round, news_expiry, created_at FROM participation INDEXED BY participation_released_expiry
			   WHERE state = 'released' AND news_expiry IS NULL AND round IS NOT NULL
			   UNION
			   SELECT id, round, news_expiry, created_at FROM participation INDEXED BY participation_released_expiry
			   WHERE state = 'released' AND news_expiry = 0 AND round IS NOT NULL
			   UNION
			   SELECT id, round, news_expiry, created_at FROM participation INDEXED BY participation_released_expiry
			   WHERE state = 'released' AND news_expiry >= ?1 AND round IS NOT NULL
			   UNION
			   SELECT p.id, p.round, p.news_expiry, p.created_at
			   FROM coin c INDEXED BY coin_kind
			   CROSS JOIN participation_given pg ON pg.leaf_id = c.leaf_id
			   CROSS JOIN participation p ON p.id = pg.pid
			   WHERE c.kind = 'board'
			     AND p.state = 'released' AND p.round IS NOT NULL
			     AND p.news_expiry > 0 AND p.news_expiry < ?1
			 ) ORDER BY created_at"
		};
		let mut st = self.conn.prepare(sql).map_err(db)?;
		let rows = st.query_map(params![now as i64], |r| {
			Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<i64>>(2)?.map(|v| v.max(0) as u32)))
		}).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	/// Whether participation `pid` gives up any `board` coin still present in `coin`.
	pub fn participation_has_board_coin(&self, pid: &str) -> Result<bool, Error> {
		self.conn.query_row(
			"SELECT 1 FROM participation_given pg
			 JOIN coin c ON c.leaf_id = pg.leaf_id
			 WHERE pg.pid = ?1 AND c.kind = 'board'
			 LIMIT 1",
			params![pid], |_| Ok(()),
		).optional().map(|r| r.is_some()).map_err(db)
	}

	/// Whether `round` is recorded in `final_round`.
	pub fn is_final_round(&self, round: &str) -> Result<bool, Error> {
		self.conn.query_row("SELECT 1 FROM final_round WHERE round = ?1", params![round], |_| Ok(()))
			.optional().map(|r| r.is_some()).map_err(db)
	}

	/// Distinct unexpired (or board-spending) `released` rounds already present
	/// in `final_round`, read via indexed seeks on `participation_released_expiry`
	/// and `coin_kind`.
	pub fn count_final_unexpired_released_rounds(&self, now: u32) -> Result<usize, Error> {
		let n: i64 = self.conn.query_row(
			"SELECT COUNT(DISTINCT round) FROM (
			   SELECT p.round FROM participation p INDEXED BY participation_released_expiry
			   JOIN final_round fr ON fr.round = p.round
			   WHERE p.state = 'released' AND p.news_expiry = 0 AND p.round IS NOT NULL
			   UNION ALL
			   SELECT p.round FROM participation p INDEXED BY participation_released_expiry
			   JOIN final_round fr ON fr.round = p.round
			   WHERE p.state = 'released' AND p.news_expiry >= ?1 AND p.round IS NOT NULL
			   UNION ALL
			   SELECT p.round
			   FROM coin c INDEXED BY coin_kind
			   CROSS JOIN participation_given pg ON pg.leaf_id = c.leaf_id
			   CROSS JOIN participation p ON p.id = pg.pid
			   CROSS JOIN final_round fr ON fr.round = p.round
			   WHERE c.kind = 'board'
			     AND p.state = 'released' AND p.round IS NOT NULL
			     AND p.news_expiry > 0 AND p.news_expiry < ?1
			 )",
			params![now as i64], |r| r.get(0),
		).map_err(db)?;
		Ok(n.max(0) as usize)
	}

	/// Set of distinct unexpired (or board-spending) `released` rounds already
	/// present in `final_round`, read via indexed seeks on
	/// `participation_released_expiry` and `coin_kind`.
	pub fn final_unexpired_released_rounds(&self, now: u32) -> Result<BTreeSet<String>, Error> {
		let mut st = self.conn.prepare(
			"SELECT DISTINCT round FROM (
			   SELECT p.round FROM participation p INDEXED BY participation_released_expiry
			   JOIN final_round fr ON fr.round = p.round
			   WHERE p.state = 'released' AND p.news_expiry = 0 AND p.round IS NOT NULL
			   UNION ALL
			   SELECT p.round FROM participation p INDEXED BY participation_released_expiry
			   JOIN final_round fr ON fr.round = p.round
			   WHERE p.state = 'released' AND p.news_expiry >= ?1 AND p.round IS NOT NULL
			   UNION ALL
			   SELECT p.round
			   FROM coin c INDEXED BY coin_kind
			   CROSS JOIN participation_given pg ON pg.leaf_id = c.leaf_id
			   CROSS JOIN participation p ON p.id = pg.pid
			   CROSS JOIN final_round fr ON fr.round = p.round
			   WHERE c.kind = 'board'
			     AND p.state = 'released' AND p.round IS NOT NULL
			     AND p.news_expiry > 0 AND p.news_expiry < ?1
			 )"
		).map_err(db)?;
		let rows = st.query_map(params![now as i64], |r| r.get::<_, String>(0)).map_err(db)?;
		rows.collect::<Result<BTreeSet<_>, _>>().map_err(db)
	}

	/// Inserts `rounds` into `final_round` (incremental update when the chain
	/// has only grown).
	pub fn add_final_rounds(&self, rounds: &BTreeSet<String>) -> Result<(), Error> {
		if rounds.is_empty() {
			return Ok(());
		}
		let mut st = self.conn.prepare("INSERT OR IGNORE INTO final_round (round) VALUES (?1)").map_err(db)?;
		for r in rounds {
			st.execute(params![r]).map_err(db)?;
		}
		Ok(())
	}

	/// Replaces `final_round` with `rounds` (full rebuild after a reorg or
	/// unsteady finality).
	pub fn replace_final_rounds(&self, rounds: &BTreeSet<String>) -> Result<(), Error> {
		self.conn.execute("DELETE FROM final_round", []).map_err(db)?;
		self.add_final_rounds(rounds)
	}

	/// Whether `final_round` holds any round not yet recorded in `round_block`
	/// or `anchored_round`.
	pub fn has_untracked_final_rounds(&self) -> Result<bool, Error> {
		self.conn.query_row(
			"SELECT 1 FROM final_round fr
			 WHERE NOT EXISTS (SELECT 1 FROM round_block rb WHERE rb.round = fr.round)
			   AND NOT EXISTS (SELECT 1 FROM anchored_round ar WHERE ar.round = fr.round)
			 LIMIT 1",
			[], |_| Ok(()),
		).optional().map(|r| r.is_some()).map_err(db)
	}

	/// Copies every `final_round` row not yet present in `round_block` into
	/// `anchored_round`.
	pub fn anchor_untracked_final_rounds(&self) -> Result<(), Error> {
		self.conn.execute(
			"INSERT OR IGNORE INTO anchored_round (round)
			 SELECT fr.round FROM final_round fr
			 WHERE NOT EXISTS (SELECT 1 FROM round_block rb WHERE rb.round = fr.round)",
			[],
		).map_err(db)?;
		Ok(())
	}

	/// Whether `anchored_round` holds any rows.
	pub fn has_anchored_rounds(&self) -> Result<bool, Error> {
		self.conn.query_row("SELECT 1 FROM anchored_round LIMIT 1", [], |_| Ok(()))
			.optional().map(|r| r.is_some()).map_err(db)
	}

	/// Clears `anchored_round` and its tip anchor metadata.
	pub fn clear_anchored_rounds(&self) -> Result<(), Error> {
		self.conn.execute("DELETE FROM anchored_round", []).map_err(db)?;
		self.delete_meta("anchored_round_tip")
	}

	/// Whether `round_block` holds any rows.
	pub fn has_round_blocks(&self) -> Result<bool, Error> {
		self.conn.query_row("SELECT 1 FROM round_block LIMIT 1", [], |_| Ok(()))
			.optional().map(|r| r.is_some()).map_err(db)
	}

	/// Highest height `> 0` in `round_block` with `chain_linked = 0`, if any.
	pub fn round_block_unlinked_floor(&self) -> Result<u64, Error> {
		let v: Option<i64> = self.conn.query_row(
			"SELECT MAX(height) FROM round_block WHERE height > 0 AND chain_linked = 0",
			[], |r| r.get(0),
		).map_err(db)?;
		Ok(v.unwrap_or(0).max(0) as u64)
	}

	/// Deletes `round_block` entries outside `[floor, max_height]`.
	pub fn retain_round_blocks_within(&self, floor: u64, max_height: u64) -> Result<(), Error> {
		self.conn.execute(
			"DELETE FROM round_block WHERE height < ?1 OR height > ?2",
			params![floor as i64, max_height as i64],
		).map_err(db)?;
		Ok(())
	}

	/// Distinct `(height, block_hash)` pairs recorded in `round_block`.
	pub fn round_block_distinct_blocks(&self) -> Result<Vec<(u64, String)>, Error> {
		let mut st = self.conn.prepare("SELECT DISTINCT height, block_hash FROM round_block ORDER BY height").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, String>(1)?))).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	/// Deletes all `round_block` rows matching `(height, block_hash)`.
	pub fn delete_round_block_at(&self, height: u64, block_hash: &str) -> Result<(), Error> {
		self.conn.execute(
			"DELETE FROM round_block WHERE height = ?1 AND block_hash = ?2",
			params![height as i64, block_hash],
		).map_err(db)?;
		Ok(())
	}

	/// Clears `round_block` and its tip anchor metadata.
	pub fn clear_round_blocks(&self) -> Result<(), Error> {
		self.conn.execute("DELETE FROM round_block", []).map_err(db)?;
		self.delete_meta("round_block_tip")
	}

	/// Every round recorded in `round_block` or `anchored_round`.
	pub fn located_rounds(&self) -> Result<BTreeSet<String>, Error> {
		let mut st = self.conn.prepare("SELECT round FROM round_block UNION SELECT round FROM anchored_round").map_err(db)?;
		let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
		rows.collect::<Result<BTreeSet<_>, _>>().map_err(db)
	}

	/// Upserts verified `(round, block_hash, height, chain_linked)`
	/// rows into `round_block` and removes them from `anchored_round`.
	pub fn put_round_blocks(&self, rows: &[(String, String, u64, bool)]) -> Result<(), Error> {
		if rows.is_empty() {
			return Ok(());
		}
		let mut up = self.conn.prepare(
			"INSERT INTO round_block (round, block_hash, height, chain_linked)
			 VALUES (?1, ?2, ?3, ?4)
			 ON CONFLICT(round) DO UPDATE SET
			   block_hash = excluded.block_hash,
			   height = excluded.height,
			   chain_linked = excluded.chain_linked"
		).map_err(db)?;
		let mut rm_anchor = self.conn.prepare("DELETE FROM anchored_round WHERE round = ?1").map_err(db)?;
		for (round, bh, height, linked) in rows {
			up.execute(params![round, bh, *height as i64, i64::from(*linked)]).map_err(db)?;
			rm_anchor.execute(params![round]).map_err(db)?;
		}
		Ok(())
	}

	/// Removes `rounds` from `round_block` and `anchored_round` when observed off-chain.
	pub fn remove_round_locations(&self, rounds: &[String]) -> Result<(), Error> {
		if rounds.is_empty() {
			return Ok(());
		}
		let mut rm_rb = self.conn.prepare("DELETE FROM round_block WHERE round = ?1").map_err(db)?;
		let mut rm_ar = self.conn.prepare("DELETE FROM anchored_round WHERE round = ?1").map_err(db)?;
		for r in rounds {
			rm_rb.execute(params![r]).map_err(db)?;
			rm_ar.execute(params![r]).map_err(db)?;
		}
		Ok(())
	}

	/// Participations in `round` whose state is in `states`, read via
	/// `participation_round`.
	pub fn participations_in_round(&self, round: &str, states: &[&str]) -> Result<Vec<ParticipationRow>, Error> {
		if states.is_empty() {
			return Ok(vec![]);
		}
		let marks = vec!["?"; states.len()].join(", ");
		let mut st = self.conn.prepare(&format!(
			"SELECT id, body, given, wanted, state, preimage, round FROM participation WHERE round = ?1 AND state IN ({}) ORDER BY created_at",
			marks
		)).map_err(db)?;
		let mut params_vec: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(states.len() + 1);
		params_vec.push(&round);
		for s in states {
			params_vec.push(s);
		}
		let rows = st.query_map(params_vec.as_slice(), Self::participation_row).map_err(db)?
			.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// Released participations naming any coin of `leaf_ids` in `given`, read
	/// via `participation_given` instead of scanning all released history.
	pub fn released_participations_for_leaves(&self, leaf_ids: &[String]) -> Result<Vec<ParticipationRow>, Error> {
		if leaf_ids.is_empty() {
			return Ok(vec![]);
		}
		let mut seen = BTreeSet::new();
		let mut rows: Vec<(i64, ParticipationRow)> = vec![];
		let mut st = self.conn.prepare(
			"SELECT p.id, p.body, p.given, p.wanted, p.state, p.preimage, p.round, p.created_at
			 FROM participation_given pg
			 JOIN participation p ON p.id = pg.pid
			 WHERE pg.leaf_id = ?1 AND p.state = 'released'"
		).map_err(db)?;
		for leaf in leaf_ids {
			let iter = st.query_map(params![leaf], |r| Ok((r.get::<_, i64>(7)?, Self::participation_row(r)?))).map_err(db)?;
			for item in iter {
				let (created_at, row) = item.map_err(db)?;
				if seen.insert(row.0.clone()) {
					rows.push((created_at, row));
				}
			}
		}
		rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.0.cmp(&b.1.0)));
		Ok(rows.into_iter().map(|(_, r)| r).collect())
	}

	// --- forfeits ---

	/// Records a forfeit about to be signed. One coin has one forfeit per
	/// round.
	pub fn put_forfeit(&self, f: &ForfeitRow) -> Result<(), Error> {
		self.conn.execute("INSERT OR IGNORE INTO forfeit (leaf_id, participation, round, connector_vout, unlock_hash, refund_units, margin,
			from_height, state, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'signed', ?9)",
			params![f.leaf_id, f.participation, f.round, f.connector_vout, f.unlock_hash, f.refund_units, f.margin as i64, f.from_height as i64, now()])
			.map_err(db)?;
		Ok(())
	}

	fn forfeit_row(r: &rusqlite::Row) -> rusqlite::Result<ForfeitRow> {
		Ok(ForfeitRow {
			leaf_id: r.get(0)?, participation: r.get(1)?, round: r.get(2)?, connector_vout: r.get(3)?, unlock_hash: r.get(4)?,
			refund_units: r.get(5)?, margin: r.get::<_, i64>(6)? as u64, from_height: r.get::<_, i64>(7)? as u64, state: r.get(8)?,
			note: r.get(9)?,
		})
	}

	/// Every forfeit signed for coin `leaf_id`.
	pub fn forfeits_of(&self, leaf_id: &str) -> Result<Vec<ForfeitRow>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id, participation, round, connector_vout, unlock_hash, refund_units, margin, from_height,
			state, note FROM forfeit WHERE leaf_id = ?1 ORDER BY created_at").map_err(db)?;
		let rows = st.query_map(params![leaf_id], Self::forfeit_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// The forfeits signed for participation `pid`.
	pub fn forfeits_for(&self, pid: &str) -> Result<Vec<ForfeitRow>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id, participation, round, connector_vout, unlock_hash, refund_units, margin, from_height,
			state, note FROM forfeit WHERE participation = ?1 ORDER BY created_at").map_err(db)?;
		let rows = st.query_map(params![pid], Self::forfeit_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// Every forfeit in `state`.
	pub fn forfeits_in(&self, state: &str) -> Result<Vec<ForfeitRow>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id, participation, round, connector_vout, unlock_hash, refund_units, margin, from_height,
			state, note FROM forfeit WHERE state = ?1 ORDER BY created_at").map_err(db)?;
		let rows = st.query_map(params![state], Self::forfeit_row).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// How far the chain was searched for the forfeit's output and found
	/// none: the height and hash of the block the search reached.
	pub fn forfeit_searched(&self, leaf_id: &str, round: &str) -> Result<Option<(u64, String)>, Error> {
		let v: Option<Option<String>> = self.conn.query_row("SELECT searched FROM forfeit WHERE leaf_id = ?1 AND round = ?2",
			params![leaf_id, round], |r| r.get(0)).optional().map_err(db)?;
		Ok(v.flatten().and_then(|s| {
			let (h, hash) = s.split_once(' ')?;
			Some((h.parse().ok()?, hash.to_string()))
		}))
	}

	/// Keeps how far the chain was searched for the forfeit's output
	/// ([`Self::forfeit_searched`]).
	pub fn set_forfeit_searched(&self, leaf_id: &str, round: &str, height: u64, hash: &str) -> Result<(), Error> {
		self.conn.execute("UPDATE forfeit SET searched = ?3 WHERE leaf_id = ?1 AND round = ?2",
			params![leaf_id, round, format!("{} {}", height, hash)]).map_err(db)?;
		Ok(())
	}

	pub fn set_forfeit_state(&self, leaf_id: &str, round: &str, state: &str, note: &str) -> Result<(), Error> {
		self.conn.execute("UPDATE forfeit SET state = ?3, note = ?4 WHERE leaf_id = ?1 AND round = ?2", params![leaf_id, round, state, note])
			.map_err(db)?;
		Ok(())
	}

	// --- transfers ---

	pub fn put_transfer(&self, body: &str, inputs: &str) -> Result<i64, Error> {
		self.conn.execute("INSERT INTO transfer (body, inputs, state, created_at) VALUES (?1, ?2, 'requested', ?3)", params![body, inputs, now()])
			.map_err(db)?;
		Ok(self.conn.last_insert_rowid())
	}

	pub fn transfers_in(&self, state: &str) -> Result<Vec<(i64, String, String)>, Error> {
		let mut st = self.conn.prepare("SELECT id, body, inputs FROM transfer WHERE state = ?1 ORDER BY id").map_err(db)?;
		let rows = st.query_map(params![state], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(db)?
			.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// Each transfer request in `state`, newest first, with its body and the
	/// answer kept for it (empty when none was).
	pub fn transfer_answers_in(&self, state: &str) -> Result<Vec<(i64, String, String)>, Error> {
		let mut st = self.conn.prepare("SELECT id, body, COALESCE(answer, '') FROM transfer WHERE state = ?1 ORDER BY id DESC").map_err(db)?;
		let rows = st.query_map(params![state], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(db)?
			.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	pub fn set_transfer(&self, id: i64, state: &str, answer: &str) -> Result<(), Error> {
		self.conn.execute("UPDATE transfer SET state = ?2, answer = ?3 WHERE id = ?1", params![id, state, answer]).map_err(db)?;
		Ok(())
	}

	// --- board registrations ---

	/// Records the registration of board `leaf_id`, before it is posted.
	pub fn put_board_request(&self, leaf_id: &str, body: &str) -> Result<(), Error> {
		self.conn.execute("INSERT INTO board_request (leaf_id, body, state, created_at) VALUES (?1, ?2, 'requested', ?3)",
			params![leaf_id, body, now()]).map_err(db)?;
		Ok(())
	}

	/// `(leaf_id, body)` of every board registration in `state`
	/// (`requested`: posted, no answer yet; `done`; `refused`).
	pub fn board_requests_in(&self, state: &str) -> Result<Vec<(String, String)>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id, body FROM board_request WHERE state = ?1 ORDER BY created_at").map_err(db)?;
		let rows = st.query_map(params![state], |r| Ok((r.get(0)?, r.get(1)?))).map_err(db)?
			.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	pub fn set_board_request(&self, leaf_id: &str, state: &str, answer: &str) -> Result<(), Error> {
		self.conn.execute("UPDATE board_request SET state = ?2, answer = ?3 WHERE leaf_id = ?1", params![leaf_id, state, answer])
			.map_err(db)?;
		Ok(())
	}

	// --- swaps ---

	pub fn put_swap(&self, id: &str, role: &str, offer: &str) -> Result<(), Error> {
		self.conn.execute("INSERT INTO swap (id, role, offer, state, created_at) VALUES (?1, ?2, ?3, 'open', ?4)", params![id, role, offer, now()])
			.map_err(db)?;
		Ok(())
	}

	/// `(role, offer, accept, state)` of swap `id`.
	pub fn swap(&self, id: &str) -> Result<Option<(String, String, Option<String>, String)>, Error> {
		self.conn.query_row("SELECT role, offer, accept, state FROM swap WHERE id = ?1", params![id],
			|r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional().map_err(db)
	}

	/// `(id, role, offer, state)` of every swap, oldest first.
	pub fn swaps(&self) -> Result<Vec<(String, String, String, String)>, Error> {
		let mut st = self.conn.prepare("SELECT id, role, offer, state FROM swap ORDER BY created_at, rowid").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	/// `(id, role, offer, state)` of every non-terminal swap (`state NOT IN
	/// ('done', 'cancelled', 'returned')`), read through the partial index
	/// `swap_open` in O(open swaps) without scanning terminal swap history.
	pub fn open_swaps(&self) -> Result<Vec<(String, String, String, String)>, Error> {
		let mut st = self.conn.prepare(
			"SELECT id, role, offer, state FROM swap INDEXED BY swap_open \
			 WHERE state NOT IN ('done', 'cancelled', 'returned') ORDER BY created_at, rowid"
		).map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	/// `(id, role, offer, state)` of swaps whose state is NOT in `states`,
	/// read through `swap_state` so historical `done`/`cancelled` swaps are
	/// skipped on hot paths.
	pub fn swaps_not_in(&self, states: &[&str]) -> Result<Vec<(String, String, String, String)>, Error> {
		if states.is_empty() {
			return self.swaps();
		}
		let marks = vec!["?"; states.len()].join(", ");
		let mut st = self.conn.prepare(&format!(
			"SELECT id, role, offer, state FROM swap WHERE rowid IN \
			 (SELECT rowid FROM swap INDEXED BY swap_state WHERE state NOT IN ({})) ORDER BY created_at, rowid",
			marks
		)).map_err(db)?;
		let rows = st.query_map(rusqlite::params_from_iter(states.iter()), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	/// `(id, accept)` of every standing taker acceptance (`state = 'accepted'`
	/// and `role = 'taker'`), read via `swap_state` without scanning completed
	/// or cancelled swaps.
	pub fn accepted_taker_swaps(&self) -> Result<Vec<(String, Option<String>)>, Error> {
		let mut st = self.conn.prepare(
			"SELECT id, accept FROM swap INDEXED BY swap_state WHERE state = 'accepted' AND role = 'taker' ORDER BY created_at, rowid"
		).map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	/// Swap ids whose state is neither `returned` nor `exclude_state` and whose
	/// `offer` or `accept` references `leaf_id`.
	pub fn swaps_referencing_leaf(&self, leaf_id: &str, exclude_state: &str) -> Result<Vec<String>, Error> {
		let mut st = self.conn.prepare(
			"SELECT id FROM swap WHERE state NOT IN ('returned', ?1) AND (instr(offer, ?2) > 0 OR instr(COALESCE(accept, ''), ?2) > 0)"
		).map_err(db)?;
		let rows = st.query_map(params![exclude_state, leaf_id], |r| r.get::<_, String>(0)).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	/// `(id, role, offer, state)` of every swap (in any state, including
	/// `returned`, `cancelled`, and `done`) whose `offer` or `accept` references
	/// `leaf_id`. Prefers `returned` swaps over `cancelled`/`done` when a leaf
	/// was re-offered after cancellation.
	pub fn swaps_referencing_leaf_all(&self, leaf_id: &str) -> Result<Vec<(String, String, String, String)>, Error> {
		let mut st = self.conn.prepare(
			"SELECT id, role, offer, state FROM swap \
			 WHERE instr(offer, ?1) > 0 OR instr(COALESCE(accept, ''), ?1) > 0 \
			 ORDER BY CASE state WHEN 'returned' THEN 0 ELSE 1 END, created_at, rowid"
		).map_err(db)?;
		let rows = st.query_map(params![leaf_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	pub fn set_swap(&self, id: &str, state: &str, accept: Option<&str>) -> Result<(), Error> {
		self.conn.execute("UPDATE swap SET state = ?2, accept = COALESCE(?3, accept) WHERE id = ?1", params![id, state, accept]).map_err(db)?;
		Ok(())
	}

	// --- mailbox ---

	pub fn cursor(&self, key: &[u8; 32]) -> Result<i64, Error> {
		Ok(self.conn.query_row("SELECT cursor FROM mailbox WHERE key = ?1", params![&key[..]], |r| r.get(0)).optional().map_err(db)?.unwrap_or(0))
	}

	pub fn set_cursor(&self, key: &[u8; 32], cursor: i64) -> Result<(), Error> {
		self.conn.execute("INSERT INTO mailbox (key, cursor) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET cursor = ?2",
			params![&key[..], cursor]).map_err(db)?;
		Ok(())
	}

	/// A coin from the mailbox refused for a passing reason, kept to be
	/// checked again, with the head of the signer's record it came with.
	pub fn keep_for_retry(&self, leaf_id: &str, record: &[u8], reason: &str, head: Option<&str>) -> Result<(), Error> {
		self.conn.execute("INSERT INTO mailbox_retry (leaf_id, record, reason, at, head) VALUES (?1, ?2, ?3, ?4, ?5)
			ON CONFLICT(leaf_id) DO UPDATE SET reason = ?3, at = ?4, head = COALESCE(?5, head)",
			params![leaf_id, record, reason, now(), head]).map_err(db)?;
		Ok(())
	}

	/// `(leaf_id, record, head)` of every coin kept for another check.
	#[allow(clippy::type_complexity)]
	pub fn kept_for_retry(&self) -> Result<Vec<(String, Vec<u8>, Option<String>)>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id, record, head FROM mailbox_retry ORDER BY at").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	pub fn drop_retry(&self, leaf_id: &str) -> Result<(), Error> {
		self.conn.execute("DELETE FROM mailbox_retry WHERE leaf_id = ?1", params![leaf_id]).map_err(db)?;
		Ok(())
	}

	// --- exits ---

	/// `(state, txs, claim)` of the exit of `leaf_id`.
	pub fn exit(&self, leaf_id: &str) -> Result<Option<(String, String, Option<String>)>, Error> {
		self.conn.query_row("SELECT state, txs, claim FROM exit WHERE leaf_id = ?1", params![leaf_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
			.optional().map_err(db)
	}

	/// `(leaf_id, state, txs, claim)` of every exit that takes home a coin
	/// given into a trade that can never complete (its `txs` names the coin
	/// `via` whose record shows the trade), in the order they started.
	#[allow(clippy::type_complexity)]
	pub fn returns(&self) -> Result<Vec<(String, String, String, Option<String>)>, Error> {
		let mut st = self.conn.prepare("SELECT leaf_id, state, txs, claim FROM exit WHERE txs LIKE '%\"via\":%' ORDER BY rowid").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	pub fn set_exit(&self, leaf_id: &str, state: &str, txs: &str, claim: Option<&str>) -> Result<(), Error> {
		self.conn.execute("INSERT INTO exit (leaf_id, state, txs, claim) VALUES (?1, ?2, ?3, ?4)
			ON CONFLICT(leaf_id) DO UPDATE SET state = ?2, txs = ?3, claim = COALESCE(?4, claim)",
			params![leaf_id, state, txs, claim]).map_err(db)?;
		Ok(())
	}

	// --- channel leaves ---

	/// What the wallet keeps of channel `leaf_id` ([`super::channel`]), as
	/// JSON; `None` before its first state.
	pub fn channel(&self, leaf_id: &str) -> Result<Option<String>, Error> {
		self.conn.query_row("SELECT data FROM channel WHERE leaf_id = ?1", params![leaf_id], |r| r.get(0)).optional().map_err(db)
	}

	pub fn put_channel(&self, leaf_id: &str, data: &str) -> Result<(), Error> {
		self.conn.execute("INSERT INTO channel (leaf_id, data) VALUES (?1, ?2) ON CONFLICT(leaf_id) DO UPDATE SET data = ?2",
			params![leaf_id, data]).map_err(db)?;
		Ok(())
	}

	// --- the operator's signer's record ---

	/// The running hash the operator showed for entry `entry` of its
	/// signer's record, if it showed one.
	pub fn seen_entry(&self, entry: u64) -> Result<Option<String>, Error> {
		self.conn.query_row("SELECT hash FROM signer_seen WHERE entry = ?1", params![entry as i64], |r| r.get(0)).optional().map_err(db)
	}

	/// The head the wallet keeps at `entry`: its running hash, and the
	/// signer's signature over them when it was shown one.
	pub fn seen_at(&self, entry: u64) -> Result<Option<(String, Option<String>)>, Error> {
		self.conn.query_row("SELECT hash, signature FROM signer_seen WHERE entry = ?1", params![entry as i64], |r| Ok((r.get(0)?, r.get(1)?)))
			.optional().map_err(db)
	}

	/// The latest entry of the signer's record the operator showed, and its
	/// running hash.
	pub fn seen_latest(&self) -> Result<Option<(u64, String)>, Error> {
		self.conn.query_row("SELECT entry, hash FROM signer_seen ORDER BY entry DESC LIMIT 1", [], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))
			.optional().map_err(db)
	}

	/// Keeps the head `entry` of the signer's record, its running hash and
	/// the signer's signature over them; a head kept before without a
	/// signature gains it.
	pub fn put_seen(&self, entry: u64, hash: &str, signature: Option<&str>) -> Result<(), Error> {
		self.conn.execute("INSERT INTO signer_seen (entry, hash, at, signature) VALUES (?1, ?2, ?3, ?4)
			ON CONFLICT(entry) DO UPDATE SET signature = ?4 WHERE signer_seen.hash = ?2 AND signer_seen.signature IS NULL AND ?4 IS NOT NULL",
			params![entry as i64, hash, now(), signature]).map_err(db)?;
		Ok(())
	}

	/// Every head of the signer's record the wallet keeps, latest first:
	/// `(entry, hash, signature)`.
	pub fn seen_heads(&self) -> Result<Vec<(u64, String, Option<String>)>, Error> {
		let mut st = self.conn.prepare("SELECT entry, hash, signature FROM signer_seen ORDER BY entry DESC").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?))).map_err(db)?
			.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// The entry of the signer's record the transfer that made coin `leaf_id`
	/// was recorded at.
	pub fn put_coin_entry(&self, leaf_id: &str, entry: u64) -> Result<(), Error> {
		self.conn.execute("INSERT OR IGNORE INTO coin_entry (leaf_id, entry) VALUES (?1, ?2)", params![leaf_id, entry as i64]).map_err(db)?;
		Ok(())
	}

	/// The entry the transfer that made coin `leaf_id` was recorded at, when
	/// the wallet was given it.
	pub fn coin_entry(&self, leaf_id: &str) -> Result<Option<u64>, Error> {
		Ok(self.conn.query_row("SELECT entry FROM coin_entry WHERE leaf_id = ?1", params![leaf_id], |r| r.get::<_, i64>(0)).optional()
			.map_err(db)?.map(|n| n as u64))
	}

	// --- refusals ---

	pub fn refused(&self, what: &str, reason: &str) -> Result<(), Error> {
		self.conn.execute("INSERT INTO refusal (at, what, reason) VALUES (?1, ?2, ?3)", params![now(), what, reason]).map_err(db)?;
		Ok(())
	}

	pub fn refusals(&self) -> Result<Vec<(i64, String, String)>, Error> {
		let mut st = self.conn.prepare("SELECT at, what, reason FROM refusal ORDER BY id").map_err(db)?;
		let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(db)?.collect::<Result<Vec<_>, _>>().map_err(db)?;
		Ok(rows)
	}

	/// Runs `f` in one database transaction.
	pub fn atomically<T>(&mut self, f: impl FnOnce(&Store) -> Result<T, Error>) -> Result<T, Error> {
		self.conn.execute_batch("BEGIN IMMEDIATE").map_err(db)?;
		match f(self).and_then(|v| self.conn.execute_batch("COMMIT").map_err(db).map(|_| v)) {
			Ok(v) => Ok(v),
			Err(e) => {
				let _ = self.conn.execute_batch("ROLLBACK");
				self.bump_base_gen();
				Err(e)
			},
		}
	}

	/// Runs `f` whole or not at all, as [`Self::atomically`] does, for a
	/// caller that holds the store shared: in a transaction of its own, or
	/// under a savepoint within one already open.
	pub fn all_or_nothing<T>(&self, f: impl FnOnce(&Store) -> Result<T, Error>) -> Result<T, Error> {
		let (begin, commit, rollback) = match self.conn.is_autocommit() {
			true => ("BEGIN IMMEDIATE", "COMMIT", "ROLLBACK"),
			false => ("SAVEPOINT all_or_nothing", "RELEASE all_or_nothing", "ROLLBACK TO all_or_nothing; RELEASE all_or_nothing"),
		};
		self.conn.execute_batch(begin).map_err(db)?;
		match f(self).and_then(|v| self.conn.execute_batch(commit).map_err(db).map(|_| v)) {
			Ok(v) => Ok(v),
			Err(e) => {
				let _ = self.conn.execute_batch(rollback);
				self.bump_base_gen();
				Err(e)
			},
		}
	}

	/// Current SQLite database size in bytes (`page_count * page_size`).
	pub fn size_bytes(&self) -> Result<u64, Error> {
		let pages: i64 = self.conn.query_row("PRAGMA page_count", [], |r| r.get(0)).map_err(db)?;
		let page_size: i64 = self.conn.query_row("PRAGMA page_size", [], |r| r.get(0)).map_err(db)?;
		Ok((pages.max(0) as u64).saturating_mul(page_size.max(0) as u64))
	}

	/// Safely prunes terminal historical records older than `opts.retain_seconds`
	/// (and past chain median-time expiry for coins/participations/forfeits/txs)
	/// and optionally runs `VACUUM` + WAL checkpoint to reclaim space.
	///
	/// Safety invariants (never violated):
	/// - 100% of `nonce`, `used_salt`, `fill_spent`, `fill_indexed`, `mailbox`,
	///   `mailbox_retry`, `exit`, `channel`, `plan`, `maker_order`, `deposit`,
	///   `deposit_sent`, and `tower_*` rows are preserved.
	/// - Every pruned coin's `salt` is recorded in `used_salt` before deletion
	///   so salt-reuse rejection remains permanent.
	/// - 100% of active/non-terminal/unfinalized/unexpired coins, participations,
	///   forfeits, swaps, transfers, board requests, and resting orders are preserved.
	/// - Every parent coin in the transitive `CoinRecord::parents()` lineage of
	///   any preserved coin (even if spent/expired) and every `tx` row referenced
	///   by any preserved row is preserved.
	/// - Latest witness heads (`signer_seen`) and every `signer_seen` entry
	///   referenced by any remaining coin (`coin_entry`) are preserved.
	pub fn compact(&mut self, opts: &CompactOptions) -> Result<CompactReport, Error> {
		self.compact_with_finality(opts, None, None)
	}

	/// [`Self::compact`], using `check_final_round(round_txid, cached_final)`
	/// when provided to verify round finality live (rather than trusting
	/// potentially stale `final_round` rows after a reorg, or leaving
	/// offline-expired rounds unprunable when absent from `final_round`).
	/// When `view_consistent` is provided, it is invoked after pre-verifying
	/// candidate rounds and immediately before starting the deletion
	/// transaction; if it returns `false` (e.g. a reorg happened midway through
	/// pre-verification), all finality-gated pruning is aborted fail-closed.
	pub fn compact_with_finality(
		&mut self,
		opts: &CompactOptions,
		mut check_final_round: Option<&mut dyn FnMut(&str, bool) -> Result<bool, Error>>,
		mut view_consistent: Option<&mut dyn FnMut() -> Result<bool, Error>>,
	) -> Result<CompactReport, Error> {
		let bytes_before = self.size_bytes()?;
		let cutoff_wall = opts.now_wall.saturating_sub(opts.retain_seconds.min(i64::MAX as u64) as i64);
		let retain_u32 = opts.retain_seconds.min(u32::MAX as u64) as u32;
		let expiry_is_past = |exp: u32| -> bool {
			let Some(nc) = opts.now_chain else { return false };
			if exp == 0 || exp == u32::MAX {
				return false;
			}
			exp < nc && exp <= nc.saturating_sub(retain_u32)
		};

		// Pre-verify candidate rounds before opening the SQLite write transaction
		// so live node RPCs never hold a SQLite write lock.
		let mut finality_cache: BTreeMap<String, bool> = BTreeMap::new();
		let mut finality_aborted = false;
		if opts.now_chain.is_some() && let Some(ref mut checker) = check_final_round {
			let mut candidate_rounds: BTreeSet<String> = BTreeSet::new();
			{
				let mut st = self.conn.prepare(
					"SELECT DISTINCT round FROM participation
					 WHERE state = 'released' AND created_at < ?1 AND round IS NOT NULL"
				).map_err(db)?;
				let rows = st.query_map(params![cutoff_wall], |r| r.get::<_, String>(0)).map_err(db)?;
				for row in rows {
					candidate_rounds.insert(row.map_err(db)?);
				}
			}
			if let Some(nc) = opts.now_chain {
				let exp_cutoff = nc.saturating_sub(retain_u32);
				let mut st = self.conn.prepare(
					"SELECT spent_by FROM coin
					 WHERE kind = 'board' AND state = 'spent' AND spent_by IS NOT NULL
					   AND created_at < ?1 AND expiry > 0 AND expiry < ?2 AND expiry <= ?3"
				).map_err(db)?;
				let rows = st.query_map(params![cutoff_wall, nc as i64, exp_cutoff as i64], |r| r.get::<_, String>(0)).map_err(db)?;
				for row in rows {
					let sb = row.map_err(db)?;
					if let Some(r) = sb.strip_prefix("round ") {
						candidate_rounds.insert(r.to_string());
					} else if let Some(pid) = sb.strip_prefix("participation ") {
						if let Some(r) = self.participation_round(pid)? {
							candidate_rounds.insert(r);
						}
					}
				}
			}
			for r in candidate_rounds {
				let cached = self.is_final_round(&r)?;
				let ok = checker(&r, cached)?;
				finality_cache.insert(r, ok);
			}
			if let Some(ref mut consistent) = view_consistent {
				if !consistent()? {
					finality_aborted = true;
					finality_cache.clear();
				}
			}
		}

		let mut is_round_final = |s: &Store, round: &str| -> Result<bool, Error> {
			if finality_aborted {
				return Ok(false);
			}
			if let Some(&v) = finality_cache.get(round) {
				return Ok(v);
			}
			let cached = s.is_final_round(round)?;
			let v = match check_final_round.as_deref_mut() {
				Some(f) => f(round, cached)?,
				None => cached,
			};
			finality_cache.insert(round.to_string(), v);
			Ok(v)
		};

		let (mut deleted, preserved) = self.atomically(|s| {
			let mut del = CompactDeleted::default();

			// Protect lightning receive claim transfers that `claimed_leaf` may look up.
			let mut protected_ln_hashes = BTreeSet::new();
			if let Some(raw) = s.meta(super::lightning::RECEIVES)? {
				if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&raw) {
					for k in map.keys() {
						protected_ln_hashes.insert(k.clone());
					}
				}
			}

			// Protect swaps referenced by any recorded exit (for `returns_of`).
			let mut exit_refs = BTreeSet::new();
			{
				let mut st = s.conn.prepare("SELECT leaf_id, txs, claim FROM exit").map_err(db)?;
				let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))).map_err(db)?;
				for row in rows {
					let (leaf, txs, claim) = row.map_err(db)?;
					exit_refs.insert(leaf);
					collect_hex64(&txs, &mut exit_refs);
					if let Some(c) = claim {
						collect_hex64(&c, &mut exit_refs);
					}
				}
			}

			// 1. Terminal history tables: transfer, board_request, swap, resting_order, refusal.
			{
				let mut to_del = vec![];
				let mut st = s.conn.prepare("SELECT id, body FROM transfer WHERE state IN ('done', 'refused') AND created_at < ?1").map_err(db)?;
				let rows = st.query_map(params![cutoff_wall], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))).map_err(db)?;
				for row in rows {
					let (id, body) = row.map_err(db)?;
					if !protected_ln_hashes.is_empty() && protected_ln_hashes.iter().any(|h| body.contains(h.as_str())) {
						continue;
					}
					to_del.push(id);
				}
				drop(st);
				let mut st_del = s.conn.prepare("DELETE FROM transfer WHERE id = ?1").map_err(db)?;
				for id in to_del {
					del.transfer += st_del.execute(params![id]).map_err(db)? as u64;
				}
			}
			del.board_request += s.conn.execute(
				"DELETE FROM board_request WHERE state IN ('done', 'refused') AND created_at < ?1",
				params![cutoff_wall],
			).map_err(db)? as u64;
			{
				let mut to_del = vec![];
				let mut st = s.conn.prepare("SELECT id, offer, accept FROM swap WHERE state IN ('done', 'cancelled') AND created_at < ?1").map_err(db)?;
				let rows = st.query_map(params![cutoff_wall], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)))
					.map_err(db)?;
				for row in rows {
					let (id, offer, accept) = row.map_err(db)?;
					if !exit_refs.is_empty()
						&& exit_refs.iter().any(|l| offer.contains(l.as_str()) || accept.as_deref().unwrap_or("").contains(l.as_str()))
					{
						continue;
					}
					to_del.push(id);
				}
				drop(st);
				let mut st_del = s.conn.prepare("DELETE FROM swap WHERE id = ?1").map_err(db)?;
				for id in to_del {
					del.swap += st_del.execute(params![id]).map_err(db)? as u64;
				}
			}
			del.resting_order += s.conn.execute(
				"DELETE FROM resting_order WHERE state IN ('cancelled', 'not_rested') AND created_at < ?1",
				params![cutoff_wall],
			).map_err(db)? as u64;
			del.refusal += s.conn.execute("DELETE FROM refusal WHERE at < ?1", params![cutoff_wall]).map_err(db)? as u64;

			let mut restore_history_pending = false;
			for k in [super::restore::RESTORE_HISTORY, super::restore::RESTORE_HISTORY_IDS] {
				if let Some(v) = s.meta(k)? {
					let t = v.trim();
					if !t.is_empty() && t != "[]" {
						restore_history_pending = true;
						break;
					}
				}
			}

			// 2. Terminal participations and their forfeits.
			let mut protected_pids = BTreeSet::new();
			for q in ["SELECT id FROM maker_order", "SELECT id FROM resting_order"] {
				let mut st = s.conn.prepare(q).map_err(db)?;
				let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
				for row in rows {
					protected_pids.insert(row.map_err(db)?);
				}
			}
			for key in ["offboards", super::resting::REFRESHES, super::lightning::RECEIVES, super::owed::OWED_META] {
				if let Some(val) = s.meta(key)? {
					collect_hex64(&val, &mut protected_pids);
				}
			}
			{
				let mut st = s.conn.prepare("SELECT value FROM meta WHERE key LIKE 'given_back_%'").map_err(db)?;
				let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
				for row in rows {
					protected_pids.insert(row.map_err(db)?);
				}
			}
			let non_gone_coins: BTreeSet<String> = {
				let mut st = s.conn.prepare("SELECT leaf_id FROM coin INDEXED BY coin_state WHERE state NOT IN ('spent', 'exited', 'lost')").map_err(db)?;
				let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
				rows.collect::<Result<_, _>>().map_err(db)?
			};

			let mut prune_pids = vec![];
			let mut final_pruned_pids = BTreeSet::new();
			// Board-bearing finalized `released` participations are deferred until
			// `protected_coins` is computed in step 3 so a participation and its
			// spent `board` coin(s) are always pruned together in one transaction.
			let mut deferred_board_pids: Vec<(String, Vec<String>, Vec<String>, String)> = vec![];
			{
				let mut st = s.conn.prepare(
					"SELECT id, body, given, wanted, state, round, news, news_expiry
					 FROM participation
					 WHERE state IN ('withdrawn', 'refused', 'void', 'expired', 'released')
					   AND created_at < ?1"
				).map_err(db)?;
				let rows = st.query_map(params![cutoff_wall], |r| {
					Ok((
						r.get::<_, String>(0)?,
						r.get::<_, String>(1)?,
						r.get::<_, String>(2)?,
						r.get::<_, String>(3)?,
						r.get::<_, String>(4)?,
						r.get::<_, Option<String>>(5)?,
						r.get::<_, Option<String>>(6)?,
						r.get::<_, Option<i64>>(7)?,
					))
				}).map_err(db)?;
				let candidates: Vec<_> = rows.collect::<Result<_, _>>().map_err(db)?;
				drop(st);

				for (pid, body_json, given_json, wanted_json, state, round, news, news_expiry) in candidates {
					if protected_pids.contains(&pid) {
						continue;
					}
					let Ok(body_val) = serde_json::from_str::<serde_json::Value>(&body_json) else { continue };
					// Protect distribution participations (`claims`) so `Wallet::distributions()`
					// never loses active/open/vesting distributions or their input coins.
					if body_val.get("claims").is_some() {
						protected_pids.insert(pid);
						continue;
					}
					if let Some(deadline) = body_val["deadline"].as_u64() {
						if !expiry_is_past(deadline.min(u32::MAX as u64) as u32) {
							continue;
						}
					}
					let Ok(given) = serde_json::from_str::<Vec<String>>(&given_json) else { continue };
					if given.iter().any(|l| non_gone_coins.contains(l)) {
						continue;
					}
					let forfeits = s.forfeits_for(&pid)?;
					if forfeits.iter().any(|f| matches!(f.state.as_str(), "signed" | "refunding" | "claiming" | "refunded")) {
						continue;
					}
					let has_claimed_forfeit = forfeits.iter().any(|f| f.state == "claimed");
					let mut is_final_released = false;
					let mut given_boards: Vec<String> = vec![];
					let can_prune = match state.as_str() {
						"withdrawn" | "refused" => forfeits.is_empty(),
						"void" | "expired" => {
							if forfeits.is_empty() && news.is_none() {
								true
							} else if opts.now_chain.is_none() {
								false
							} else {
								let news_ok = match &news {
									None => !has_claimed_forfeit,
									Some(n) => {
										let exp = match news_expiry {
											Some(v) if v > 0 => Some(v as u32),
											_ => compute_news_expiry(n),
										};
										match exp {
											Some(0) => !has_claimed_forfeit,
											Some(e) => expiry_is_past(e),
											None => false,
										}
									},
								};
								let mut given_ok = true;
								for l in &given {
									if let Some((st_c, exp_c, _, _)) = s.coin_state_expiry_kind_created(l)? {
										if !GONE.contains(&st_c.as_str()) || !expiry_is_past(exp_c) {
											given_ok = false;
											break;
										}
									}
								}
								let mut rounds_ok = true;
								for f in &forfeits {
									if s.round_has_active_batch_coin(&f.round)? {
										rounds_ok = false;
										break;
									}
								}
								news_ok && given_ok && rounds_ok
							}
						},
						"released" => {
							if opts.now_chain.is_none() {
								false
							} else if news.as_deref().is_some_and(|n| n.contains("\"releases\"") && !n.contains("\"releases_sent\":true")) {
								false
							} else {
								let exp = match news_expiry {
									Some(v) if v > 0 => Some(v as u32),
									_ => news.as_deref().and_then(compute_news_expiry),
								};
								let exp_ok = match exp {
									Some(e) if e > 0 => expiry_is_past(e),
									Some(0) if !has_claimed_forfeit => {
										// Offboard-only participation with no new leaves:
										// require all given coins still present to be expired.
										let mut all_exp = !given.is_empty();
										for l in &given {
											if let Some((st_c, exp_c, _, _)) = s.coin_state_expiry_kind_created(l)? {
												if !GONE.contains(&st_c.as_str()) || !expiry_is_past(exp_c) {
													all_exp = false;
													break;
												}
											}
										}
										all_exp
									},
									_ => false,
								};
								let mut given_boards_ok = true;
								if exp_ok {
									for l in &given {
										if let Some((st_c, exp_c, kind_c, created_c)) = s.coin_state_expiry_kind_created(l)? {
											if kind_c == "board" {
												if restore_history_pending
													|| !GONE.contains(&st_c.as_str())
													|| !expiry_is_past(exp_c)
													|| created_c >= cutoff_wall
												{
													given_boards_ok = false;
													break;
												}
												given_boards.push(l.clone());
											}
										}
									}
								}
								if !exp_ok || !given_boards_ok {
									false
								} else {
									let round_final = match round.as_deref() {
										Some(r) => is_round_final(s, r)?,
										None => false,
									};
									if !round_final {
										false
									} else {
										// Every wanted leaf still in `coin` must be terminal (not active or revivable `lost`),
										// and any wanted entry naming a claim or a nonce not owned/created by this wallet
										// must never vacuously pass.
										let mut wanted_ok = true;
										match serde_json::from_str::<serde_json::Value>(&wanted_json) {
											Ok(serde_json::Value::Array(arr)) => {
												for w in arr {
													if w.get("claim").is_some() {
														wanted_ok = false;
														break;
													}
													if w.get("nonce").is_some() {
														let Some(n) = w["nonce"].as_str().and_then(|h| super::chain::unhex32(h).ok()) else {
															wanted_ok = false;
															break;
														};
														let Some(leaf_id) = s.nonce(&n)?.and_then(|nr| nr.leaf_id) else {
															wanted_ok = false;
															break;
														};
														if let Some((st_c, _, _, _)) = s.coin_state_expiry_kind_created(&leaf_id)? {
															let terminal = match st_c.as_str() {
																"spent" | "exited" => true,
																"lost" => s.is_terminal_lost_coin(&leaf_id)?,
																_ => false,
															};
															if !terminal {
																wanted_ok = false;
																break;
															}
														}
													}
												}
											},
											_ => {
												wanted_ok = false;
											},
										}
										if wanted_ok {
											is_final_released = true;
										}
										wanted_ok
									}
								}
							}
						},
						_ => false,
					};
					if can_prune {
						if is_final_released && !given_boards.is_empty() {
							deferred_board_pids.push((pid, given_boards, given, wanted_json));
						} else {
							if is_final_released {
								final_pruned_pids.insert(pid.clone());
							}
							prune_pids.push(pid);
						}
					}
				}
			}
			for pid in &prune_pids {
				del.forfeit += s.conn.execute("DELETE FROM forfeit WHERE participation = ?1", params![pid]).map_err(db)? as u64;
				del.participation += s.conn.execute("DELETE FROM participation WHERE id = ?1", params![pid]).map_err(db)? as u64;
				del.meta += s.conn.execute("DELETE FROM meta WHERE key = ?1 OR key = ?2",
					params![format!("refresh-received:{}", pid), format!("round_refused_{}", pid)]).map_err(db)? as u64;
			}

			// 3. Expired terminal coins (only when chain median time is known and no
			//    incremental restore history is pending, so `held_records_spend` keeps
			//    spent Transfer/Fill records), preserving all referenced coins, transitive
			//    parent lineage, and every pruned coin's salt.
			if !restore_history_pending && let Some(nc) = opts.now_chain {
				let exp_cutoff = nc.saturating_sub(retain_u32);
				let mut protected_coins = BTreeSet::new();
				let deferred_set: BTreeSet<String> = deferred_board_pids.iter().map(|(pid, ..)| pid.clone()).collect();

				// Non-terminal, recent, or unexpired coins.
				{
					let mut st = s.conn.prepare(
						"SELECT leaf_id FROM coin
						 WHERE state NOT IN ('spent', 'exited', 'lost')
						    OR created_at >= ?1
						    OR expiry <= 0 OR expiry >= ?2 OR expiry > ?3"
					).map_err(db)?;
					let rows = st.query_map(params![cutoff_wall, nc as i64, exp_cutoff as i64], |r| r.get::<_, String>(0)).map_err(db)?;
					for row in rows {
						protected_coins.insert(row.map_err(db)?);
					}
				}
				// `lost` coins that could still be revived on reorg.
				{
					let mut st = s.conn.prepare("SELECT leaf_id FROM coin WHERE state = 'lost'").map_err(db)?;
					let lost_ids: Vec<String> = st.query_map([], |r| r.get(0)).map_err(db)?.collect::<Result<_, _>>().map_err(db)?;
					drop(st);
					for lid in lost_ids {
						if !s.is_terminal_lost_coin(&lid)? {
							protected_coins.insert(lid);
						}
					}
				}

				// Coins referenced by any remaining table or meta entry (excluding
				// `deferred_board_pids` until we check whether their board coins are
				// externally protected).
				protected_coins.extend(exit_refs.iter().cloned());
				{
					let mut st = s.conn.prepare("SELECT id, given, wanted FROM participation").map_err(db)?;
					let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))).map_err(db)?;
					let parts: Vec<_> = rows.collect::<Result<_, _>>().map_err(db)?;
					drop(st);
					for (pid, given, wanted) in parts {
						if deferred_set.contains(&pid) {
							continue;
						}
						if let Ok(list) = serde_json::from_str::<Vec<String>>(&given) {
							protected_coins.extend(list);
						}
						collect_hex64(&given, &mut protected_coins);
						if let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(&wanted) {
							for w in arr {
								if let Some(n) = w["nonce"].as_str().and_then(|h| super::chain::unhex32(h).ok()) {
									if let Some(lid) = s.nonce(&n)?.and_then(|nr| nr.leaf_id) {
										protected_coins.insert(lid);
									}
								}
							}
						}
					}
				}
				for q in [
					"SELECT pid, leaf_id FROM participation_given",
					"SELECT participation, leaf_id FROM forfeit",
				] {
					let mut st = s.conn.prepare(q).map_err(db)?;
					let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(db)?;
					for row in rows {
						let (pid, lid) = row.map_err(db)?;
						if !deferred_set.contains(&pid) {
							protected_coins.insert(lid);
						}
					}
				}
				for q in [
					"SELECT leaf_id FROM channel",
					"SELECT leaf_id FROM tower_deposit",
					"SELECT coin FROM plan",
					"SELECT order_leaf FROM resting_order WHERE order_leaf IS NOT NULL",
					"SELECT leaf_id FROM board_request",
					"SELECT leaf_id FROM mailbox_retry",
				] {
					let mut st = s.conn.prepare(q).map_err(db)?;
					let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
					for row in rows {
						protected_coins.insert(row.map_err(db)?);
					}
				}
				for q in [
					"SELECT leaf_id, body FROM deposit",
					"SELECT leaf_id, tower FROM deposit_sent",
				] {
					let mut st = s.conn.prepare(q).map_err(db)?;
					let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(db)?;
					for row in rows {
						let (k, body) = row.map_err(db)?;
						protected_coins.insert(k.clone());
						for prefix in ["offboard:", "channel:"] {
							if let Some(stripped) = k.strip_prefix(prefix) {
								protected_coins.insert(stripped.to_string());
							}
						}
						collect_hex64(&body, &mut protected_coins);
					}
				}
				for q in [
					"SELECT body FROM plan",
					"SELECT data FROM channel",
					"SELECT inputs FROM transfer",
					"SELECT body FROM transfer",
					"SELECT offer FROM swap",
					"SELECT accept FROM swap WHERE accept IS NOT NULL",
				] {
					let mut st = s.conn.prepare(q).map_err(db)?;
					let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
					for row in rows {
						let txt = row.map_err(db)?;
						if let Ok(list) = serde_json::from_str::<Vec<String>>(&txt) {
							protected_coins.extend(list);
						}
						collect_hex64(&txt, &mut protected_coins);
					}
				}
				for key in [
					"locks", super::lightning::SENDS, super::lightning::RECEIVES, "btc_swaps",
					"offboards", "settle_asked", "spent_elsewhere", "restore_history_ids", "restore_history",
					super::resting::REFRESHES, super::resting::PENDING_FILLS, super::owed::OWED_META,
				] {
					if let Some(val) = s.meta(key)? {
						collect_hex64(&val, &mut protected_coins);
					}
				}
				// Protect nonce-resolved coins for resting orders, resting refreshes,
				// pending fills, lightning receives, locks, and owed repayments.
				{
					let mut st_by_nonce = s.conn.prepare("SELECT leaf_id FROM coin WHERE owner_nonce = ?1").map_err(db)?;
					let mut protect_nonce = |n: &[u8; 32]| -> Result<(), Error> {
						if let Some(lid) = s.nonce(n)?.and_then(|nr| nr.leaf_id) {
							protected_coins.insert(lid);
						}
						let rows = st_by_nonce.query_map(params![&n[..]], |r| r.get::<_, String>(0)).map_err(db)?;
						for row in rows {
							protected_coins.insert(row.map_err(db)?);
						}
						Ok(())
					};
					for r in s.restings()? {
						protect_nonce(&r.nonce)?;
						for cn in &r.credit_nonces {
							if let Ok(n) = super::chain::unhex32(cn) {
								protect_nonce(&n)?;
							}
						}
					}
					if let Some(refreshes) = s.meta(super::resting::REFRESHES)? {
						if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&refreshes) {
							for entry in map.values() {
								if let Some(n) = entry["nonce"].as_str().and_then(|h| super::chain::unhex32(h).ok()) {
									protect_nonce(&n)?;
								}
								if let Some(arr) = entry["credit_nonces"].as_array() {
									for cn in arr {
										if let Some(n) = cn.as_str().and_then(|h| super::chain::unhex32(h).ok()) {
											protect_nonce(&n)?;
										}
									}
								}
							}
						}
					}
					if let Some(pending_fills) = s.meta(super::resting::PENDING_FILLS)? {
						if let Ok(serde_json::Value::Array(entries)) = serde_json::from_str::<serde_json::Value>(&pending_fills) {
							for entry in entries {
								if let Some(outs) = entry["body"]["outputs"].as_array() {
									for o in outs {
										if let Some(n) = o["owner_nonce"].as_str().and_then(|h| super::chain::unhex32(h).ok()) {
											protect_nonce(&n)?;
										}
									}
								}
							}
						}
					}
					if let Some(receives) = s.meta(super::lightning::RECEIVES)? {
						if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&receives) {
							for rec in map.values() {
								if let Some(n) = rec["nonce"].as_str().and_then(|h| super::chain::unhex32(h).ok()) {
									protect_nonce(&n)?;
								}
							}
						}
					}
					if let Some(locks) = s.meta(super::lock::LOCKS)? {
						if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&locks) {
							for rec in map.values() {
								for field in ["nonce", "refund_nonce"] {
									if let Some(n) = rec[field].as_str().and_then(|h| super::chain::unhex32(h).ok()) {
										protect_nonce(&n)?;
									}
								}
							}
						}
					}
					if let Some(owed) = s.meta(super::owed::OWED_META)? {
						if let Ok(serde_json::Value::Array(entries)) = serde_json::from_str::<serde_json::Value>(&owed) {
							for entry in entries {
								if let Some(n) = entry["owner_nonce"].as_str().and_then(|h| super::chain::unhex32(h).ok()) {
									protect_nonce(&n)?;
								}
							}
						}
					}
				}
				{
					let mut st = s.conn.prepare("SELECT key FROM meta WHERE key LIKE 'given_back_%'").map_err(db)?;
					let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
					for row in rows {
						if let Some(lid) = row.map_err(db)?.strip_prefix("given_back_") {
							protected_coins.insert(lid.to_string());
						}
					}
				}

				// Transitive lineage protection: walk CoinRecord::parents() and fill_spent
				// for every protected coin so no active coin ever loses a parent coin row.
				let mut queue: Vec<String> = protected_coins.iter().cloned().collect();
				let mut visited: BTreeSet<String> = protected_coins.clone();
				let mut st_rec = s.conn.prepare("SELECT record FROM coin WHERE leaf_id = ?1").map_err(db)?;
				let mut st_salt = s.conn.prepare("SELECT leaf_id FROM coin WHERE salt = ?1").map_err(db)?;
				let mut st_nonce = s.conn.prepare("SELECT leaf_id FROM coin WHERE owner_nonce = ?1").map_err(db)?;
				let mut st_fill = s.conn.prepare("SELECT spent_leaf_id FROM fill_spent WHERE by_leaf_id = ?1").map_err(db)?;
				let mut expand_lineage = |protected_coins: &mut BTreeSet<String>, visited: &mut BTreeSet<String>, queue: &mut Vec<String>|
					-> Result<(), Error>
				{
					while let Some(lid) = queue.pop() {
						let fill_rows = st_fill.query_map(params![&lid], |r| r.get::<_, String>(0)).map_err(db)?;
						for r in fill_rows {
							let spent_id = r.map_err(db)?;
							if visited.insert(spent_id.clone()) {
								protected_coins.insert(spent_id.clone());
								queue.push(spent_id);
							}
						}
						let Some(raw) = st_rec.query_row(params![&lid], |r| r.get::<_, Vec<u8>>(0)).optional().map_err(db)? else {
							continue;
						};
						let Ok(record) = arca_covenant::CoinRecord::from_bytes(&raw) else { continue };
						let mut parent_salts = vec![];
						let mut parent_ids = vec![];
						let mut parent_nonces = vec![];
						collect_coin_parents(&record, &mut parent_salts, &mut parent_ids, &mut parent_nonces);
						for salt in parent_salts {
							if let Some(pid) = st_salt.query_row(params![&salt[..]], |r| r.get::<_, String>(0)).optional().map_err(db)? {
								if visited.insert(pid.clone()) {
									protected_coins.insert(pid.clone());
									queue.push(pid);
								}
							}
						}
						for pid in parent_ids {
							if visited.insert(pid.clone()) {
								protected_coins.insert(pid.clone());
								queue.push(pid);
							}
						}
						for nonce in parent_nonces {
							let n_rows = st_nonce.query_map(params![&nonce[..]], |r| r.get::<_, String>(0)).map_err(db)?;
							for r in n_rows {
								let pid = r.map_err(db)?;
								if visited.insert(pid.clone()) {
									protected_coins.insert(pid.clone());
									queue.push(pid);
								}
							}
						}
					}
					Ok(())
				};
				expand_lineage(&mut protected_coins, &mut visited, &mut queue)?;

				// Resolve deferred board-bearing finalized `released` participations:
				// first include any board-coin `spent_by` retention rules in `protected_coins`
				// so a participation is NEVER deleted while its board coin would be retained
				// by the subsequent coin-deletion loop (e.g. `spent_by = NULL` or another
				// unfinalized spending round).
				if !deferred_board_pids.is_empty() {
					let mut st_board_sb = s.conn.prepare("SELECT state, spent_by FROM coin WHERE leaf_id = ?1").map_err(db)?;
					let mut board_retained = vec![];
					for (_, board_leaves, _, _) in &deferred_board_pids {
						for b in board_leaves {
							if protected_coins.contains(b) {
								continue;
							}
							if let Some((st_b, sb_b)) = st_board_sb.query_row(params![b],
								|r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))).optional().map_err(db)?
							{
								if st_b == "spent" {
									let keep_board = match sb_b.as_deref() {
										None => true,
										Some(sb) if sb.starts_with("participation ") => {
											let pid = &sb["participation ".len()..];
											let confirmed = final_pruned_pids.contains(pid)
												|| deferred_set.contains(pid)
												|| match s.participation_round(pid)? {
													Some(r) => is_round_final(s, &r)?,
													None => false,
												};
											!confirmed
										},
										Some(sb) if sb.starts_with("round ") => {
											let r = &sb["round ".len()..];
											!is_round_final(s, r)?
										},
										Some(_) => false,
									};
									if keep_board {
										board_retained.push(b.clone());
									}
								}
							}
						}
					}
					drop(st_board_sb);
					if !board_retained.is_empty() {
						for b in board_retained {
							if visited.insert(b.clone()) {
								protected_coins.insert(b.clone());
								queue.push(b);
							}
						}
						expand_lineage(&mut protected_coins, &mut visited, &mut queue)?;
					}

					let mut keep_deferred: BTreeSet<String> = BTreeSet::new();
					loop {
						let mut newly_kept = vec![];
						for (pid, board_leaves, given, wanted_json) in &deferred_board_pids {
							if keep_deferred.contains(pid) {
								continue;
							}
							if board_leaves.iter().any(|b| protected_coins.contains(b)) {
								keep_deferred.insert(pid.clone());
								newly_kept.push((pid.clone(), given.clone(), wanted_json.clone()));
							}
						}
						if newly_kept.is_empty() {
							break;
						}
						for (pid, given, wanted_json) in newly_kept {
							let mut extra = given;
							for f in s.forfeits_for(&pid)? {
								extra.push(f.leaf_id);
							}
							if let Ok(serde_json::Value::Array(arr)) = serde_json::from_str::<serde_json::Value>(&wanted_json) {
								for w in arr {
									if let Some(n) = w["nonce"].as_str().and_then(|h| super::chain::unhex32(h).ok()) {
										if let Some(lid) = s.nonce(&n)?.and_then(|nr| nr.leaf_id) {
											extra.push(lid);
										}
									}
								}
							}
							for lid in extra {
								if visited.insert(lid.clone()) {
									protected_coins.insert(lid.clone());
									queue.push(lid);
								}
							}
						}
						expand_lineage(&mut protected_coins, &mut visited, &mut queue)?;
					}
					for (pid, _, _, _) in &deferred_board_pids {
						if keep_deferred.contains(pid) {
							continue;
						}
						del.forfeit += s.conn.execute("DELETE FROM forfeit WHERE participation = ?1", params![pid]).map_err(db)? as u64;
						del.participation += s.conn.execute("DELETE FROM participation WHERE id = ?1", params![pid]).map_err(db)? as u64;
						del.meta += s.conn.execute("DELETE FROM meta WHERE key = ?1 OR key = ?2",
							params![format!("refresh-received:{}", pid), format!("round_refused_{}", pid)]).map_err(db)? as u64;
						final_pruned_pids.insert(pid.clone());
					}
				}
				drop(expand_lineage);
				drop(st_rec);
				drop(st_salt);
				drop(st_nonce);
				drop(st_fill);

				let prunable_coins: Vec<(String, Vec<u8>, String, String, Option<String>)> = {
					let mut st = s.conn.prepare(
						"SELECT leaf_id, salt, kind, state, spent_by FROM coin
						 WHERE state IN ('spent', 'exited', 'lost')
						   AND created_at < ?1 AND expiry > 0 AND expiry < ?2 AND expiry <= ?3"
					).map_err(db)?;
					let rows = st.query_map(params![cutoff_wall, nc as i64, exp_cutoff as i64],
						|r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, String>(2)?,
							r.get::<_, String>(3)?, r.get::<_, Option<String>>(4)?))).map_err(db)?;
					rows.collect::<Result<_, _>>().map_err(db)?
				};
				let mut st_ins_salt = s.conn.prepare("INSERT OR IGNORE INTO used_salt (salt, leaf_id) VALUES (?1, ?2)").map_err(db)?;
				let mut st_del_entry = s.conn.prepare("DELETE FROM coin_entry WHERE leaf_id = ?1").map_err(db)?;
				let mut st_del_meta = s.conn.prepare("DELETE FROM meta WHERE key = ?1").map_err(db)?;
				let mut st_del_coin = s.conn.prepare("DELETE FROM coin WHERE leaf_id = ?1").map_err(db)?;
				for (leaf_id, salt, kind, state, spent_by) in prunable_coins {
					if protected_coins.contains(&leaf_id) {
						continue;
					}
					// Board coins have no consensus batch expiry: never prune a `spent` board coin
					// whose spending round was not confirmed final.
					if kind == "board" && state == "spent" {
						let keep_board = match spent_by.as_deref() {
							None => true,
							Some(sb) if sb.starts_with("participation ") => {
								let pid = &sb["participation ".len()..];
								let confirmed = final_pruned_pids.contains(pid)
									|| match s.participation_round(pid)? {
										Some(r) => is_round_final(s, &r)?,
										None => false,
									};
								!confirmed
							},
							Some(sb) if sb.starts_with("round ") => {
								let r = &sb["round ".len()..];
								!is_round_final(s, r)?
							},
							Some(_) => false,
						};
						if keep_board {
							continue;
						}
					}
					st_ins_salt.execute(params![salt, &leaf_id]).map_err(db)?;
					st_del_entry.execute(params![&leaf_id]).map_err(db)?;
					del.meta += st_del_meta.execute(params![format!("refresh-withdrawn:{}", leaf_id)]).map_err(db)? as u64;
					del.meta += st_del_meta.execute(params![format!("{}{}", super::bond::EVIDENCE_KEY, leaf_id)]).map_err(db)? as u64;
					del.coin += st_del_coin.execute(params![&leaf_id]).map_err(db)? as u64;
				}
			}
			// Deleting coins can reassign SQLite rowids on `coin`, which would make
			// the incremental restore rowid cursor (`HISTORY_LOOKED`) skip newly
			// inserted coins. Reset it atomically inside the transaction when coins
			// were deleted; if `del.coin == 0`, reset only after `VACUUM` succeeds.
			if del.coin > 0 {
				del.meta += s.conn.execute("DELETE FROM meta WHERE key = ?1", params![super::restore::HISTORY_LOOKED]).map_err(db)? as u64;
			}

			// 4. Unreferenced `tx` rows (protect every txid referenced by any remaining row).
			if opts.now_chain.is_some() {
				let mut protected_txs = BTreeSet::new();
				for q in [
					"SELECT bases FROM coin",
					"SELECT round FROM participation WHERE round IS NOT NULL",
					"SELECT news FROM participation WHERE news IS NOT NULL",
					"SELECT round FROM forfeit",
					"SELECT note FROM forfeit WHERE note != ''",
					"SELECT bases FROM tower_deposit",
					"SELECT txs FROM tower_deposit WHERE txs != '[]'",
					"SELECT body FROM plan",
					"SELECT txs FROM exit",
					"SELECT claim FROM exit WHERE claim IS NOT NULL",
					"SELECT placed_at FROM maker_order WHERE placed_at IS NOT NULL",
					"SELECT body FROM board_request",
					"SELECT body FROM transfer",
					"SELECT answer FROM transfer WHERE answer IS NOT NULL",
					"SELECT data FROM channel",
					"SELECT body FROM deposit",
				] {
					let mut st = s.conn.prepare(q).map_err(db)?;
					let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
					for row in rows {
						let txt = row.map_err(db)?;
						if let Ok(list) = serde_json::from_str::<Vec<String>>(&txt) {
							protected_txs.extend(list);
						}
						collect_hex64(&txt, &mut protected_txs);
					}
				}
				for key in [
					"offboards", "locks", super::lightning::SENDS, super::lightning::RECEIVES,
					"btc_swaps", "restore_history", super::resting::REFRESHES, super::resting::PENDING_FILLS,
					super::owed::OWED_META,
				] {
					if let Some(val) = s.meta(key)? {
						collect_hex64(&val, &mut protected_txs);
					}
				}
				let all_txs: Vec<String> = {
					let mut st = s.conn.prepare("SELECT txid FROM tx").map_err(db)?;
					let rows = st.query_map([], |r| r.get(0)).map_err(db)?;
					rows.collect::<Result<_, _>>().map_err(db)?
				};
				let mut st_del_tx = s.conn.prepare("DELETE FROM tx WHERE txid = ?1").map_err(db)?;
				for txid in all_txs {
					if !protected_txs.contains(&txid) {
						del.tx += st_del_tx.execute(params![txid]).map_err(db)? as u64;
					}
				}
			}

			// 5. Prune `final_round`, `round_block`, and `anchored_round` rows no longer referenced by any released participation.
			del.final_round += s.conn.execute(
				"DELETE FROM final_round WHERE round NOT IN (SELECT DISTINCT round FROM participation WHERE state = 'released' AND round IS NOT NULL)",
				[],
			).map_err(db)? as u64;
			s.conn.execute(
				"DELETE FROM round_block WHERE round NOT IN (SELECT DISTINCT round FROM participation WHERE state = 'released' AND round IS NOT NULL)",
				[],
			).map_err(db)?;
			s.conn.execute(
				"DELETE FROM anchored_round WHERE round NOT IN (SELECT DISTINCT round FROM participation WHERE state = 'released' AND round IS NOT NULL)",
				[],
			).map_err(db)?;
			del.meta += s.conn.execute("DELETE FROM meta WHERE key = 'final_rounds'", []).map_err(db)? as u64;

			// 6. Prune old unreferenced `signer_seen` heads while preserving latest witness heads
			//    (top 64 overall, top MAX_WITNESS signed, all within retention, and all referenced by `coin_entry`).
			{
				let mut keep_entries = BTreeSet::new();
				for q in [
					"SELECT entry FROM signer_seen ORDER BY entry DESC LIMIT 64",
					"SELECT entry FROM signer_seen WHERE signature IS NOT NULL ORDER BY entry DESC LIMIT 32",
					"SELECT DISTINCT entry FROM coin_entry",
				] {
					let mut st = s.conn.prepare(q).map_err(db)?;
					let rows = st.query_map([], |r| r.get::<_, i64>(0)).map_err(db)?;
					for row in rows {
						keep_entries.insert(row.map_err(db)?);
					}
				}
				{
					let mut st = s.conn.prepare("SELECT entry FROM signer_seen WHERE at >= ?1").map_err(db)?;
					let rows = st.query_map(params![cutoff_wall], |r| r.get::<_, i64>(0)).map_err(db)?;
					for row in rows {
						keep_entries.insert(row.map_err(db)?);
					}
				}
				let all_entries: Vec<i64> = {
					let mut st = s.conn.prepare("SELECT entry FROM signer_seen").map_err(db)?;
					let rows = st.query_map([], |r| r.get(0)).map_err(db)?;
					rows.collect::<Result<_, _>>().map_err(db)?
				};
				let mut st_del_seen = s.conn.prepare("DELETE FROM signer_seen WHERE entry = ?1").map_err(db)?;
				for e in all_entries {
					if !keep_entries.contains(&e) {
						del.signer_seen += st_del_seen.execute(params![e]).map_err(db)? as u64;
					}
				}
			}

			// 7. Prune old `chain_seen` rows below the retention block window and any active forfeit's start height.
			{
				let max_h: Option<i64> = s.conn.query_row("SELECT MAX(height) FROM chain_seen", [], |r| r.get(0)).map_err(db)?;
				if let Some(max_h) = max_h.filter(|h| *h > 0) {
					let mut keep_from = (max_h as u64).saturating_sub(opts.chain_seen_keep_blocks);
					let min_fh: Option<i64> = s.conn.query_row(
						"SELECT MIN(from_height) FROM forfeit WHERE state IN ('signed', 'refunding', 'claiming')",
						[], |r| r.get(0),
					).map_err(db)?;
					if let Some(fh) = min_fh {
						keep_from = keep_from.min(fh.max(0) as u64);
					}
					del.chain_seen += s.conn.execute("DELETE FROM chain_seen WHERE height < ?1", params![keep_from as i64]).map_err(db)? as u64;
				}
			}

			// 8. Clean stale `meta` keys (`refresh-received:*`, `refresh-withdrawn:*`, `round_refused_*`,
			//    `given_back_*`, orphaned `bond_evidence:*`, and stale entries inside `refresh_asked` / `settle_asked`).
			{
				let active_pids: BTreeSet<String> = {
					let mut st = s.conn.prepare(
						"SELECT id FROM participation WHERE state IN ('submitting', 'pending', 'issued', 'forfeiting', 'queued')"
					).map_err(db)?;
					let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
					rows.collect::<Result<_, _>>().map_err(db)?
				};
				let live_coins = s.coin_ids_in("live")?;
				let forfeited_coins = s.coin_ids_in("forfeited")?;
				let forfeit_coins: BTreeSet<String> = {
					let mut st = s.conn.prepare("SELECT DISTINCT leaf_id FROM forfeit").map_err(db)?;
					let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
					rows.collect::<Result<_, _>>().map_err(db)?
				};
				let mut stale_keys = vec![];
				{
					let mut st = s.conn.prepare(
						"SELECT key, value FROM meta
						 WHERE key LIKE 'refresh-received:%'
						    OR key LIKE 'refresh-withdrawn:%'
						    OR key LIKE 'round_refused_%'
						    OR key LIKE 'given_back_%'
						    OR key LIKE 'bond_evidence:%'"
					).map_err(db)?;
					let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(db)?;
					let meta_entries: Vec<_> = rows.collect::<Result<_, _>>().map_err(db)?;
					drop(st);
					let mut st_has_coin = s.conn.prepare("SELECT 1 FROM coin WHERE leaf_id = ?1").map_err(db)?;
					for (k, v) in meta_entries {
						let stale = if let Some(pid) = k.strip_prefix("refresh-received:") {
							!active_pids.contains(pid)
						} else if let Some(lid) = k.strip_prefix("refresh-withdrawn:") {
							!live_coins.contains(lid)
								|| v.parse::<i64>().is_ok_and(|t| t.saturating_add(super::speed::RETRY_AFTER as i64) <= opts.now_wall)
						} else if let Some(pid) = k.strip_prefix("round_refused_") {
							!active_pids.contains(pid)
						} else if let Some(lid) = k.strip_prefix("given_back_") {
							!forfeited_coins.contains(lid) && !forfeit_coins.contains(lid)
						} else if let Some(lid) = k.strip_prefix(super::bond::EVIDENCE_KEY) {
							st_has_coin.query_row(params![lid], |_| Ok(())).optional().map_err(db)?.is_none()
						} else {
							false
						};
						if stale {
							stale_keys.push(k);
						}
					}
				}
				let mut st_del_meta = s.conn.prepare("DELETE FROM meta WHERE key = ?1").map_err(db)?;
				for k in stale_keys {
					del.meta += st_del_meta.execute(params![k]).map_err(db)? as u64;
				}
				let remaining_non_gone: BTreeSet<String> = {
					let mut st = s.conn.prepare("SELECT leaf_id FROM coin INDEXED BY coin_state WHERE state NOT IN ('spent', 'exited', 'lost')").map_err(db)?;
					let rows = st.query_map([], |r| r.get::<_, String>(0)).map_err(db)?;
					rows.collect::<Result<_, _>>().map_err(db)?
				};
				if let Some(raw) = s.meta(super::wallet::REFRESH_ASKED)? {
					if let Ok(mut map) = serde_json::from_str::<BTreeMap<String, u32>>(&raw) {
						let before = map.len();
						map.retain(|k, _| remaining_non_gone.contains(k));
						if map.len() != before {
							s.set_meta(super::wallet::REFRESH_ASKED, &serde_json::to_string(&map).expect("map"))?;
						}
					}
				}
				if let Some(raw) = s.meta("settle_asked")? {
					if let Ok(mut set) = serde_json::from_str::<BTreeSet<String>>(&raw) {
						let before = set.len();
						set.retain(|k| remaining_non_gone.contains(k));
						if set.len() != before {
							s.set_meta("settle_asked", &serde_json::to_string(&set).expect("set"))?;
						}
					}
				}
			}

			let count = |q: &str| -> Result<u64, Error> {
				s.conn.query_row(q, [], |r| r.get::<_, i64>(0)).map(|n| n.max(0) as u64).map_err(db)
			};
			let preserved = CompactPreserved {
				nonces: count("SELECT count(*) FROM nonce")?,
				used_salts: count("SELECT count(*) FROM used_salt")?,
				coins: count("SELECT count(*) FROM coin")?,
				participations: count("SELECT count(*) FROM participation")?,
				forfeits: count("SELECT count(*) FROM forfeit")?,
				swaps: count("SELECT count(*) FROM swap")?,
				transfers: count("SELECT count(*) FROM transfer")?,
				txs: count("SELECT count(*) FROM tx")?,
			};
			Ok((del, preserved))
		})?;
		self.bump_base_gen();

		let (vacuumed, vacuum_error) = if opts.vacuum {
			match self.conn.execute_batch("VACUUM;") {
				Ok(()) => {
					if deleted.coin == 0 {
						deleted.meta += self.conn.execute("DELETE FROM meta WHERE key = ?1", params![super::restore::HISTORY_LOOKED]).map_err(db)? as u64;
					}
					let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
					(true, None)
				},
				Err(e) => (false, Some(e.to_string())),
			}
		} else {
			(false, None)
		};
		let bytes_after = self.size_bytes().unwrap_or(bytes_before);
		Ok(CompactReport {
			bytes_before,
			bytes_after,
			bytes_freed: bytes_before.saturating_sub(bytes_after),
			deleted,
			preserved,
			vacuumed,
			vacuum_error,
		})
	}

	fn coin_state_expiry_kind_created(&self, leaf_id: &str) -> Result<Option<(String, u32, String, i64)>, Error> {
		self.conn.query_row("SELECT state, expiry, kind, created_at FROM coin WHERE leaf_id = ?1", params![leaf_id],
			|r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u32, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)))
			.optional().map_err(db)
	}

	fn is_terminal_lost_coin(&self, leaf_id: &str) -> Result<bool, Error> {
		if self.is_coin_superseded(leaf_id)? || self.fill_spent_by(leaf_id)?.is_some() {
			return Ok(true);
		}
		Ok(self.exit(leaf_id)?.is_some_and(|(state, ..)| state == "lost"))
	}

	fn round_has_active_batch_coin(&self, round: &str) -> Result<bool, Error> {
		self.conn.query_row(
			"SELECT 1 FROM batch_coin_base b
			 JOIN coin c ON c.leaf_id = b.leaf_id
			 WHERE b.base = ?1 AND c.state NOT IN ('spent', 'exited')
			 LIMIT 1",
			params![round], |_| Ok(()),
		).optional().map(|r| r.is_some()).map_err(db)
	}
}

/// Default retention window for store compaction: 48 hours.
pub const DEFAULT_COMPACT_RETAIN_SECONDS: u64 = 48 * 3600;
/// Default number of recent `chain_seen` block heights retained during compaction.
pub const DEFAULT_CHAIN_SEEN_KEEP_BLOCKS: u64 = 2048;

/// Options controlling [`Store::compact`].
#[derive(Debug, Clone)]
pub struct CompactOptions {
	/// Terminal rows newer than `now_wall - retain_seconds` (and expiry-gated rows
	/// within `retain_seconds` of expiry) are kept.
	pub retain_seconds: u64,
	/// Current wall-clock time in UNIX seconds.
	pub now_wall: i64,
	/// Current chain median time in consensus seconds. When `None`, expiry-gated
	/// pruning (`coin`, `participation` with forfeits/leaves, `tx`) is skipped.
	pub now_chain: Option<u32>,
	/// Whether to run `VACUUM` + WAL checkpoint after deleting rows.
	pub vacuum: bool,
	/// Minimum number of recent block heights to keep in `chain_seen`.
	pub chain_seen_keep_blocks: u64,
}

impl Default for CompactOptions {
	fn default() -> Self {
		Self {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall: now(),
			now_chain: None,
			vacuum: true,
			chain_seen_keep_blocks: DEFAULT_CHAIN_SEEN_KEEP_BLOCKS,
		}
	}
}

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct CompactDeleted {
	pub transfer: u64,
	pub board_request: u64,
	pub swap: u64,
	pub resting_order: u64,
	pub refusal: u64,
	pub participation: u64,
	pub forfeit: u64,
	pub coin: u64,
	pub tx: u64,
	pub final_round: u64,
	pub signer_seen: u64,
	pub chain_seen: u64,
	pub meta: u64,
}

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct CompactPreserved {
	pub nonces: u64,
	pub used_salts: u64,
	pub coins: u64,
	pub participations: u64,
	pub forfeits: u64,
	pub swaps: u64,
	pub transfers: u64,
	pub txs: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CompactReport {
	pub bytes_before: u64,
	pub bytes_after: u64,
	pub bytes_freed: u64,
	pub deleted: CompactDeleted,
	pub preserved: CompactPreserved,
	pub vacuumed: bool,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub vacuum_error: Option<String>,
}

/// Computes the latest batch expiry across all new leaves and distribution
/// claim leaves in a participation's `news` JSON, matching
/// [`super::Wallet::new_leaves_expired`]. Returns `Some(0)` when `news` parses
/// cleanly with no leaves/claims, or `None` if `news` is malformed.
pub(crate) fn compute_news_expiry(news: &str) -> Option<u32> {
	let v: serde_json::Value = serde_json::from_str(news).ok()?;
	let mut last = 0u32;
	for key in ["leaves", "claims"] {
		if let Some(arr) = v[key].as_array() {
			for n in arr {
				let bytes = super::chain::unhex(n["record"].as_str()?).ok()?;
				let record = super::round::NewRecord::from_bytes(&bytes).ok()?;
				last = last.max(record.schedule().expiries().last().map(|e| e.to_consensus_u32()).unwrap_or(u32::MAX));
			}
		}
	}
	Some(last)
}

/// Collects every 64-character lowercase hexadecimal token (leaf IDs and txids)
/// embedded in `text` so compaction never drops a row referenced inside JSON.
fn collect_hex64(text: &str, out: &mut BTreeSet<String>) {
	let bytes = text.as_bytes();
	let mut i = 0;
	while i < bytes.len() {
		if bytes[i].is_ascii_hexdigit() {
			let start = i;
			while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
				i += 1;
			}
			if i - start == 64 {
				out.insert(text[start..i].to_ascii_lowercase());
			}
		} else {
			i += 1;
		}
	}
}

/// Recursively collects parent salts, leaf IDs, and fill owner nonces from a
/// coin's [`arca_covenant::CoinRecord`] lineage so compaction preserves all
/// ancestor coin rows referenced by any active coin.
fn collect_coin_parents(
	record: &arca_covenant::CoinRecord,
	salts: &mut Vec<[u8; 32]>,
	ids: &mut Vec<String>,
	nonces: &mut Vec<[u8; 32]>,
) {
	for parent in record.parents() {
		match parent {
			arca_covenant::CoinRecord::Leaf { record, .. } => {
				salts.push(record.salt());
				if let Ok(id) = record.leaf_id() {
					ids.push(id.to_string());
				}
			},
			arca_covenant::CoinRecord::Accumulator { record, .. } => {
				salts.push(record.salt());
				if let Ok(id) = record.leaf_id() {
					ids.push(id.to_string());
				}
			},
			arca_covenant::CoinRecord::Board(b) => {
				salts.push(b.salt());
				ids.push(b.leaf_id().to_string());
			},
			arca_covenant::CoinRecord::Transfer(t) => {
				salts.push(t.leaf.salt());
			},
			arca_covenant::CoinRecord::Fill(f) => {
				if let arca_covenant::transfer::FillLeaf::New(l) = &f.leaf {
					salts.push(l.salt());
				}
				nonces.push(f.leaf.owner_nonce());
			},
		}
		collect_coin_parents(parent, salts, ids, nonces);
	}
}

fn superseded_coin_key(leaf_id: &str) -> String {
	format!("superseded_coin_{}", leaf_id)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn given_membership_backfills_once_and_preserves_insert_semantics() {
		let conn = Connection::open_in_memory().unwrap();
		conn.execute_batch(SCHEMA).unwrap();
		// An older database whose lost-participation migration already ran.
		conn.execute("INSERT INTO meta VALUES ('lost_participations_followed', '1')", []).unwrap();
		let states = ["submitting", "pending", "issued", "forfeiting", "void", "expired", "queued",
			"released", "withdrawn", "refused", "lost"];
		for state in states {
			conn.execute("INSERT INTO participation (id, body, given, wanted, state, created_at) VALUES (?1, '{}', ?2, '[]', ?1, 0)",
				params![state, serde_json::json!([state, state]).to_string()]).unwrap();
			conn.execute("INSERT INTO participation (id, body, given, wanted, state, created_at) VALUES (?1, '{}', 'invalid', '[]', ?2, 0)",
				params![format!("bad-{}", state), state]).unwrap();
		}
		let mut s = Store::open_connection(conn).unwrap();
		let expected: BTreeSet<String> = states[..7].iter().map(|s| s.to_string()).collect();
		assert_eq!(s.given_coins_in_rounds(&states).unwrap(), expected);
		assert_eq!(s.conn.query_row("SELECT count(*) FROM participation_given", [], |r| r.get::<_, i64>(0)).unwrap(), 11);
		// put is INSERT, not replacement: duplicate IDs must fail atomically.
		assert!(s.put_participation("void", "{}", "[\"replacement\"]", "[]").is_err());
		assert!(s.given_coins_in_rounds(&["replacement"]).unwrap().is_empty());
		assert_eq!(s.given_coins_in_rounds(&states).unwrap(), expected);
		s.atomically(|s| {
			s.put_participation("nested", "{}", "[\"nested\"]", "[]")?;
			Err::<(), _>(Error::Store("rollback".into()))
		}).unwrap_err();
		assert!(s.participation("nested").unwrap().is_none());
		assert!(s.given_coins_in_rounds(&["nested"]).unwrap().is_empty());
		// Prove reopening does not repeat the backfill.
		s.conn.execute("DELETE FROM participation_given WHERE pid = 'void'", []).unwrap();
		let s = Store::open_connection(s.conn).unwrap();
		assert!(s.given_coins_in_rounds(&["void"]).unwrap().is_empty());
	}

	#[test]
	fn given_membership_seeks_through_history_and_state_changes() {
		let mut s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let measure = |s: &Store| {
			let mut st = s.conn.prepare(GIVEN_IN_ROUND).unwrap();
			assert_eq!(st.query_row(["shared"], |r| r.get::<_, String>(0)).unwrap(), "shared");
			assert_eq!(st.get_status(rusqlite::StatementStatus::FullscanStep), 0);
			st.get_status(rusqlite::StatementStatus::VmStep)
		};
		s.put_participation("first", "{}", "[\"shared\"]", "[]").unwrap();
		let before = measure(&s);
		s.atomically(|s| {
			for n in 0..12_000 {
				let id = format!("old-{}", n);
				s.put_participation(&id, "{}", &serde_json::json!(["shared", id]).to_string(), "[]")?;
				s.set_participation(&id, if n % 2 == 0 { "void" } else { "expired" }, None, None)?;
			}
			Ok(())
		}).unwrap();
		assert_eq!(measure(&s), before);
		let mut plan = s.conn.prepare(&format!("EXPLAIN QUERY PLAN {}", GIVEN_IN_ROUND)).unwrap();
		let plan = plan.query_map(["shared"], |r| r.get::<_, String>(3)).unwrap().collect::<Result<Vec<_>, _>>().unwrap().join("\n");
		assert!(plan.contains("SEARCH participation_given") && plan.contains("SEARCH participation USING"), "{}", plan);
		assert!(!plan.contains("SCAN"), "{}", plan);
		// State updates use the pid index, even when every row names one leaf.
		let mut update = s.conn.prepare("UPDATE participation SET state = 'released' WHERE id = ?1").unwrap();
		update.execute(["first"]).unwrap();
		assert_eq!(update.get_status(rusqlite::StatementStatus::FullscanStep), 0);
		assert_eq!(measure(&s), before);
		for state in ["released", "withdrawn", "refused", "lost", "pending", "void", "expired", "unknown"] {
			s.set_participation("old-0", state, None, None).unwrap();
			assert_eq!(!s.given_coins_in_rounds(&["old-0"]).unwrap().is_empty(), !matches!(state, "released" | "withdrawn" | "refused" | "lost"));
		}
		s.conn.execute("DELETE FROM participation WHERE id = 'old-0'", []).unwrap();
		assert!(s.given_coins_in_rounds(&["old-0"]).unwrap().is_empty());
	}

	/// The coins in some states, read by the state's index: in the order
	/// `coins` gives, none in another state, and the query planner uses the
	/// index (a wallet's spent coins and their records are never read).
	#[test]
	fn coins_by_state_read_only_those_coins() {
		let s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let states = ["spent", "live", "spent", "pending", "offered", "spent", "live", "exited"];
		for (i, st) in states.iter().enumerate() {
			let n = [i as u8 + 1; 32];
			s.put_nonce(&n, &[i as u8 + 100; 32], "test").unwrap();
			s.put_coin(&CoinRow { leaf_id: format!("leaf{}", i), owner_nonce: n, kind: "transfer".into(), asset: "aa".into(), value: 1,
				record: vec![7; 4096], salt: [i as u8 + 50; 32], state: st.to_string(), note: String::new(), expiry: 1, bases: vec![], spent_by: None })
				.unwrap();
		}
		let ids = |v: Vec<CoinRow>| v.into_iter().map(|c| c.leaf_id).collect::<Vec<_>>();
		let all = ids(s.coins().unwrap());
		assert_eq!(ids(s.coins_in("live").unwrap()), all.iter().filter(|l| ["leaf1", "leaf6"].contains(&l.as_str())).cloned().collect::<Vec<_>>());
		let some = ids(s.coins_in_states(&["pending", "live", "offered"]).unwrap());
		assert_eq!(some, all.iter().filter(|l| ["leaf1", "leaf3", "leaf4", "leaf6"].contains(&l.as_str())).cloned().collect::<Vec<_>>());
		assert!(s.coins_in_states(&[]).unwrap().is_empty());
		assert_eq!(s.coin_states().unwrap().len(), states.len());
		assert_eq!(s.coin_states().unwrap()["leaf7"], "exited");
		let plan: String = s.conn.query_row("EXPLAIN QUERY PLAN SELECT leaf_id FROM coin WHERE state IN ('live', 'pending')", [], |r| r.get(3)).unwrap();
		assert!(plan.contains("coin_state"), "the query plan reads {}", plan);
		// The coins held: every coin but those spent, exited or lost, in the
		// same order, found through the index.
		let held = ids(s.coins_not_in(&GONE).unwrap());
		assert_eq!(held, all.iter().filter(|l| ["leaf1", "leaf3", "leaf4", "leaf6"].contains(&l.as_str())).cloned().collect::<Vec<_>>());
		assert_eq!(ids(s.coins_not_in(&[]).unwrap()), all);
		assert_eq!(ids(s.coins_of_kind("transfer").unwrap()), all);
		assert!(s.coins_of_kind("fill").unwrap().is_empty());
	}

	/// Participations by id and by state, and the forfeits of one, read
	/// without reading every participation.
	#[test]
	fn participations_are_read_by_id_and_by_state() {
		let s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		for (id, st) in [("p0", "released"), ("p1", "pending"), ("p2", "void"), ("p3", "released"), ("p4", "issued")] {
			s.put_participation(id, "{}", &format!("[\"{}-coin\"]", id), "[]").unwrap();
			s.set_participation(id, st, None, (st == "released").then_some("r1")).unwrap();
		}
		let ids = |v: Vec<ParticipationRow>| v.into_iter().map(|p| p.0).collect::<Vec<_>>();
		let all = ids(s.participations().unwrap());
		assert_eq!(all.len(), 5);
		assert_eq!(ids(s.participations_in(&["released"]).unwrap()), all.iter().filter(|p| ["p0", "p3"].contains(&p.as_str())).cloned()
			.collect::<Vec<_>>());
		assert_eq!(ids(s.participations_not_in(&["void", "released"]).unwrap()), all.iter().filter(|p| ["p1", "p4"].contains(&p.as_str()))
			.cloned().collect::<Vec<_>>());
		assert!(s.participations_in(&[]).unwrap().is_empty());
		assert_eq!(s.participation("p4").unwrap().unwrap().4, "issued");
		assert!(s.participation("nope").unwrap().is_none());
		assert_eq!(s.participation_state("p2").unwrap().as_deref(), Some("void"));
		assert_eq!(s.participation_round("p3").unwrap().as_deref(), Some("r1"));
		assert_eq!(s.participation_round("p1").unwrap(), None);
		// Releases still to send: of the released participations, those whose
		// news holds releases not yet sent.
		s.set_participation_news("p0", r#"{"releases":[{"leaf_id":"a"}]}"#).unwrap();
		s.set_participation_news("p3", r#"{"releases":[{"leaf_id":"b"}],"releases_sent":true}"#).unwrap();
		s.set_participation_news("p1", r#"{"releases":[{"leaf_id":"c"}]}"#).unwrap();
		assert_eq!(s.released_with_releases_unsent().unwrap(), vec!["p0".to_string()]);
		s.set_participation_news("p0", r#"{"releases":[{"leaf_id":"a"}],"releases_sent":true}"#).unwrap();
		assert!(s.released_with_releases_unsent().unwrap().is_empty());
		let plan: String = s.conn.query_row("EXPLAIN QUERY PLAN SELECT id FROM participation WHERE state IN ('released')", [], |r| r.get(3))
			.unwrap();
		assert!(plan.contains("participation_state"), "the query plan reads {}", plan);
		let plan: String = s.conn.query_row("EXPLAIN QUERY PLAN SELECT leaf_id FROM forfeit WHERE participation = 'p1'", [], |r| r.get(3))
			.unwrap();
		assert!(plan.contains("forfeit_participation"), "the query plan reads {}", plan);
	}

	#[test]
	fn two_stores_on_one_file_never_take_one_index() {
		let dir = std::env::temp_dir().join(format!("arca-store-index-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let path = dir.join("arca.sqlite");
		drop(Store::open(&path).unwrap());
		let threads: Vec<_> = (0..8).map(|_| {
			let path = path.clone();
			std::thread::spawn(move || {
				let s = Store::open(&path).unwrap();
				s.conn.busy_timeout(std::time::Duration::from_secs(30)).unwrap();
				(0..50).map(|_| s.take_index(0).unwrap()).collect::<Vec<_>>()
			})
		}).collect();
		let mut all: Vec<u32> = threads.into_iter().flat_map(|t| t.join().unwrap()).collect();
		all.sort();
		let n = all.len();
		all.dedup();
		assert_eq!(all.len(), n, "an index was handed out twice");
		assert_eq!(all, (0..400).collect::<Vec<_>>());
		let s = Store::open(&path).unwrap();
		s.bump_index(0, 1000).unwrap();
		s.bump_index(0, 10).unwrap();
		assert_eq!(s.take_index(0).unwrap(), 1000);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A store an earlier wallet left with a participation held as `lost`
	/// opens with it followed again: `pending`, its coin `given`, the nonce of
	/// its leaf waiting; once, so a later open changes nothing.
	#[test]
	fn a_participation_held_as_lost_is_followed_again() {
		let dir = std::env::temp_dir().join(format!("arca-store-lost-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let path = dir.join("arca.sqlite");
		let s = Store::open(&path).unwrap();
		s.conn.execute("DELETE FROM meta WHERE key = 'lost_participations_followed'", []).unwrap();
		for (n, k, state, leaf) in [([1u8; 32], [2u8; 32], "used", Some("old leaf")), ([3u8; 32], [4u8; 32], "used", Some("lost leaf"))] {
			s.conn.execute("INSERT INTO nonce (nonce, owner_key, purpose, state, leaf_id, created_at) VALUES (?1, ?2, 'leaf', ?3, ?4, 0)",
				params![&n[..], &k[..], state, leaf]).unwrap();
		}
		s.conn.execute("INSERT INTO coin (leaf_id, owner_nonce, kind, asset, value, record, salt, state, expiry, bases, created_at)
			VALUES ('old leaf', ?1, 'board', 'x', 1, x'00', x'01', 'live', 0, '[]', 0)", params![&[1u8; 32][..]]).unwrap();
		s.conn.execute("INSERT INTO participation (id, body, given, wanted, state, round, created_at)
			VALUES ('p', '{}', '[\"old leaf\"]', ?1, 'lost', 'r', 0)",
			params![serde_json::json!([{"asset": "x", "value": "1", "nonce": super::super::chain::hex(&[3u8; 32])}]).to_string()]).unwrap();
		drop(s);
		let s = Store::open(&path).unwrap();
		let p = s.participations().unwrap().into_iter().find(|p| p.0 == "p").unwrap();
		assert_eq!(p.4, "pending");
		assert_eq!(s.coin("old leaf").unwrap().unwrap().state, "given");
		assert_eq!(s.nonce(&[3u8; 32]).unwrap().unwrap().state, "pending");
		assert_eq!(s.meta("lost_participations_followed").unwrap().as_deref(), Some("1"));
		s.conn.execute("UPDATE coin SET state = 'live' WHERE leaf_id = 'old leaf'", []).unwrap();
		drop(s);
		let s = Store::open(&path).unwrap();
		assert_eq!(s.coin("old leaf").unwrap().unwrap().state, "live", "done once");
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// What a shared store runs whole or not at all is written whole, or
	/// not at all when any of it fails: on its own, and within a transaction
	/// already open, whose own writes it leaves as they are.
	#[test]
	fn all_or_nothing_writes_whole_or_not_at_all() {
		let mut s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let fail = |s: &Store, k: &str| -> Result<(), Error> {
			s.set_meta(k, "1")?;
			Err(Error::Store("stopped".into()))
		};
		assert!(s.all_or_nothing(|s| fail(s, "a")).is_err());
		assert_eq!(s.meta("a").unwrap(), None, "nothing of it written");
		assert!(s.conn.is_autocommit(), "no transaction left open");
		s.all_or_nothing(|s| {
			s.set_meta("b", "1")?;
			s.set_meta("c", "1")
		}).unwrap();
		assert_eq!((s.meta("b").unwrap(), s.meta("c").unwrap()), (Some("1".into()), Some("1".into())));

		// Within a transaction: its failure undoes it alone.
		s.atomically(|s| {
			s.set_meta("d", "1")?;
			assert!(s.all_or_nothing(|s| fail(s, "e")).is_err());
			s.all_or_nothing(|s| s.set_meta("f", "1"))
		}).unwrap();
		assert_eq!((s.meta("d").unwrap(), s.meta("e").unwrap(), s.meta("f").unwrap()), (Some("1".into()), None, Some("1".into())));
		assert!(s.conn.is_autocommit());

		// `delete_metas` runs whole or not at all on its own and within an open transaction.
		s.atomically(|s| {
			assert!(s.all_or_nothing(|s| {
				s.delete_metas(&["b", "c"])?;
				Err::<(), _>(Error::Store("stopped".into()))
			}).is_err());
			assert_eq!((s.meta("b").unwrap(), s.meta("c").unwrap()), (Some("1".into()), Some("1".into())));
			s.delete_metas(&["b", "c"])
		}).unwrap();
		assert_eq!((s.meta("b").unwrap(), s.meta("c").unwrap()), (None, None));
		assert!(s.conn.is_autocommit());
	}

	/// With thousands of historical spent coins, released/void participations,
	/// and done/cancelled swaps, hot-path queries (`standing_round_candidates`,
	/// `released_unexpired_rounds`, `accepted_taker_swaps`, `swaps_not_in`) do
	/// not scan historical rows and keep O(active) complexity.
	#[test]
	fn hot_path_queries_skip_large_terminal_history() {
		let mut s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let now_chain = 1_800_000_000u32;
		let expired = now_chain - 100_000;
		let active_exp = now_chain + 86_400;

		let seed_history = |s: &mut Store, range: std::ops::Range<u32>| {
			s.atomically(|s| {
				for i in range {
					let mut nonce = [0u8; 32];
					nonce[..4].copy_from_slice(&i.to_le_bytes());
					let mut owner_key = [0u8; 32];
					owner_key[..4].copy_from_slice(&i.to_le_bytes());
					owner_key[31] = 0x55;
					let mut salt = [0u8; 32];
					salt[..4].copy_from_slice(&i.to_le_bytes());
					salt[31] = 0xaa;
					let leaf_id = format!("{:064x}", i + 1);
					let round_id = format!("{:064x}", i + 10_000_000);
					let pid = format!("p-{:06}", i);
					s.put_nonce(&nonce, &owner_key, "leaf")?;
					s.use_nonce(&nonce, &leaf_id)?;
					s.put_coin(&CoinRow {
						leaf_id: leaf_id.clone(),
						owner_nonce: nonce,
						kind: "batch".into(),
						asset: "aa".repeat(32),
						value: 1000,
						record: vec![0x42; 512],
						salt,
						state: "spent".into(),
						note: String::new(),
						expiry: expired,
						bases: vec![round_id.clone()],
						spent_by: Some(format!("participation {}", pid)),
					})?;
					s.put_participation(&pid, "{}", &serde_json::json!([leaf_id]).to_string(), "[]")?;
					if i % 3 == 0 {
						s.set_participation(&pid, "void", None, None)?;
					} else {
						s.put_forfeit(&ForfeitRow {
							leaf_id: leaf_id.clone(),
							participation: pid.clone(),
							round: round_id.clone(),
							connector_vout: 0,
							unlock_hash: "11".repeat(32),
							refund_units: 10,
							margin: 100,
							from_height: 10,
							state: "settled".into(),
							note: String::new(),
						})?;
						s.set_participation(&pid, "released", Some(&"22".repeat(32)), Some(&round_id))?;
						s.set_participation_news_expiry(&pid, expired)?;
					}
					s.put_swap(&format!("sw-{:06}", i), "maker", r#"{"give":{"value":"1"},"want":{"value":"1"}}"#)?;
					s.set_swap(&format!("sw-{:06}", i), if i % 2 == 0 { "done" } else { "cancelled" }, None)?;
				}
				Ok(())
			}).unwrap();
		};

		// Add 1 active open swap, 1 accepted taker swap, 1 unexpired final released
		// participation, and 1 unexpired unchecked released participation.
		s.put_swap("sw-open", "maker", r#"{"give":{"value":"1"},"want":{"value":"1"}}"#).unwrap();
		s.put_swap("sw-acc", "taker", r#"{"give":{"value":"1"},"want":{"value":"1"}}"#).unwrap();
		s.set_swap("sw-acc", "accepted", Some(r#"{"inputs":[]}"#)).unwrap();
		s.put_participation("p-unexp-final", "{}", "[]", "[]").unwrap();
		s.set_participation("p-unexp-final", "released", Some(&"33".repeat(32)), Some(&"cc".repeat(32))).unwrap();
		s.set_participation_news_expiry("p-unexp-final", active_exp).unwrap();
		s.add_final_rounds(&BTreeSet::from(["cc".repeat(32)])).unwrap();
		s.put_participation("p-unexp-new", "{}", "[]", "[]").unwrap();
		s.set_participation("p-unexp-new", "released", Some(&"44".repeat(32)), Some(&"dd".repeat(32))).unwrap();
		s.set_participation_news_expiry("p-unexp-new", active_exp).unwrap();

		let measure_vm = |s: &Store, sql: &str, bind: Option<i64>, allow_partial_scan: bool| -> (i32, i32) {
			let mut st = s.conn.prepare(sql).unwrap();
			let count = match bind {
				Some(v) => st.query_map(params![v], |_| Ok(())).unwrap().count(),
				None => st.query_map([], |_| Ok(())).unwrap().count(),
			};
			assert!(count <= 2, "unexpected count {}", count);
			let full = st.get_status(rusqlite::StatementStatus::FullscanStep);
			if !allow_partial_scan {
				assert_eq!(full, 0, "full scan on {}", sql);
			}
			(st.get_status(rusqlite::StatementStatus::VmStep), full)
		};

		let standing_sql = "SELECT p.id FROM standing_participation sp JOIN participation p ON p.id = sp.pid \
			WHERE EXISTS (SELECT 1 FROM forfeit f JOIN batch_coin_base b ON b.base = f.round WHERE f.participation = sp.pid)";
		let released_sql = "SELECT id FROM (
			SELECT id FROM participation INDEXED BY participation_released_expiry
			WHERE state = 'released' AND news_expiry IS NULL AND round IS NOT NULL
			UNION
			SELECT id FROM participation INDEXED BY participation_released_expiry
			WHERE state = 'released' AND news_expiry = 0 AND round IS NOT NULL
			  AND NOT EXISTS (SELECT 1 FROM final_round fr WHERE fr.round = participation.round)
			UNION
			SELECT id FROM participation INDEXED BY participation_released_expiry
			WHERE state = 'released' AND news_expiry >= ?1 AND round IS NOT NULL
			  AND NOT EXISTS (SELECT 1 FROM final_round fr WHERE fr.round = participation.round)
			UNION
			SELECT p.id FROM coin c INDEXED BY coin_kind
			CROSS JOIN participation_given pg ON pg.leaf_id = c.leaf_id
			CROSS JOIN participation p ON p.id = pg.pid
			WHERE c.kind = 'board'
			  AND p.state = 'released' AND p.round IS NOT NULL
			  AND p.news_expiry > 0 AND p.news_expiry < ?1
			  AND NOT EXISTS (SELECT 1 FROM final_round fr WHERE fr.round = p.round)
		)";
		// Prove the 4th (board) branch drives from `coin_kind`, never `participation_state`.
		{
			let mut st = s.conn.prepare(&format!("EXPLAIN QUERY PLAN {}", released_sql)).unwrap();
			let plan: String = st.query_map(params![now_chain as i64], |r| r.get::<_, String>(3))
				.unwrap().collect::<Result<Vec<_>, _>>().unwrap().join("\n");
			assert!(plan.contains("SEARCH c USING COVERING INDEX coin_kind") || plan.contains("SEARCH c USING INDEX coin_kind"),
				"board branch must drive from coin_kind: {}", plan);
			assert!(!plan.contains("participation_state"),
				"released_unexpired_rounds must never scan participation_state: {}", plan);
		}
		let accepted_swap_sql = "SELECT id, accept FROM swap INDEXED BY swap_state WHERE state = 'accepted' AND role = 'taker'";
		let open_swap_sql = "SELECT id, role, offer, state FROM swap INDEXED BY swap_open WHERE state NOT IN ('done', 'cancelled', 'returned') ORDER BY created_at, rowid";
		let active_coin_sql = "SELECT leaf_id, state FROM coin INDEXED BY coin_active_state WHERE state NOT IN ('spent', 'exited')";
		let fill_by_sql = "SELECT spent_leaf_id FROM fill_spent WHERE by_leaf_id = 'nonexistent'";
		let coin_nonce_sql = "SELECT leaf_id FROM coin WHERE owner_nonce = x'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'";

		seed_history(&mut s, 0..100);
		let (vm_standing_small, _) = measure_vm(&s, standing_sql, None, false);
		let (vm_released_small, _) = measure_vm(&s, released_sql, Some(now_chain as i64), false);
		let (vm_swap_small, _) = measure_vm(&s, accepted_swap_sql, None, false);
		let (vm_open_swap_small, full_open_swap_small) = measure_vm(&s, open_swap_sql, None, true);
		let (vm_active_coin_small, full_active_coin_small) = measure_vm(&s, active_coin_sql, None, true);
		let (vm_fill_small, _) = measure_vm(&s, fill_by_sql, None, false);
		let (vm_nonce_small, _) = measure_vm(&s, coin_nonce_sql, None, false);

		// Grow history 30x (3,000 more historical spent coins, participations, swaps).
		seed_history(&mut s, 100..3100);
		let (vm_standing_large, _) = measure_vm(&s, standing_sql, None, false);
		let (vm_released_large, _) = measure_vm(&s, released_sql, Some(now_chain as i64), false);
		let (vm_swap_large, _) = measure_vm(&s, accepted_swap_sql, None, false);
		let (vm_open_swap_large, full_open_swap_large) = measure_vm(&s, open_swap_sql, None, true);
		let (vm_active_coin_large, full_active_coin_large) = measure_vm(&s, active_coin_sql, None, true);
		let (vm_fill_large, _) = measure_vm(&s, fill_by_sql, None, false);
		let (vm_nonce_large, _) = measure_vm(&s, coin_nonce_sql, None, false);

		// O(active): VM steps (and partial-index scan steps) stay constant across 30x history growth.
		assert_eq!(vm_standing_large, vm_standing_small, "standing_participation must stay O(1) across history");
		assert!(vm_released_large <= vm_released_small + 40,
			"released_unexpired_rounds grew too much: {} vs {}", vm_released_large, vm_released_small);
		assert!(vm_swap_large <= vm_swap_small + 40,
			"accepted_taker_swaps grew too much: {} vs {}", vm_swap_large, vm_swap_small);
		assert_eq!(full_open_swap_large, full_open_swap_small, "open_swaps partial index scan must not grow with terminal swaps");
		assert!(vm_open_swap_large <= vm_open_swap_small + 40,
			"open_swaps grew too much: {} vs {}", vm_open_swap_large, vm_open_swap_small);
		assert_eq!(full_active_coin_large, full_active_coin_small, "active_coin_states partial index scan must not grow with spent coins");
		assert!(vm_active_coin_large <= vm_active_coin_small + 40,
			"active_coin_states grew too much: {} vs {}", vm_active_coin_large, vm_active_coin_small);
		assert!(vm_fill_large <= vm_fill_small + 20, "fill_spent lookup grew too much: {} vs {}", vm_fill_large, vm_fill_small);
		assert!(vm_nonce_large <= vm_nonce_small + 20, "coin(owner_nonce) lookup grew too much: {} vs {}", vm_nonce_large, vm_nonce_small);

		// Functional assertions on the scoped helpers.
		assert!(s.standing_round_candidates(&BTreeSet::new()).unwrap().is_empty());
		let unexp = s.released_unexpired_rounds(now_chain, true).unwrap();
		assert_eq!(unexp.len(), 1);
		assert_eq!(unexp[0].0, "p-unexp-new");
		assert_eq!(s.count_final_unexpired_released_rounds(now_chain).unwrap(), 1);
		assert_eq!(s.accepted_taker_swaps().unwrap().len(), 1);
		assert_eq!(s.open_swaps().unwrap().len(), 2);
		assert!(s.active_coin_states().unwrap().is_empty());

		// Multi-round participation (2nd forfeit for a different round) enters standing_participation immediately.
		s.put_forfeit(&ForfeitRow {
			leaf_id: format!("{:064x}", 2),
			participation: "p-000001".into(),
			round: "ee".repeat(32),
			connector_vout: 0,
			unlock_hash: "11".repeat(32),
			refund_units: 10,
			margin: 100,
			from_height: 10,
			state: "signed".into(),
			note: String::new(),
		}).unwrap();
		let cands = s.standing_round_candidates(&BTreeSet::new()).unwrap();
		assert_eq!(cands.len(), 1);
		assert_eq!(cands[0].0, "p-000001");

		// Lost batch coin triggers single-round released participation lookup via `lost_batch_rounds`.
		let lost_round = format!("{:064x}", 10_000_002);
		let cands_lost = s.standing_round_candidates(&BTreeSet::from([lost_round])).unwrap();
		assert!(cands_lost.iter().any(|p| p.0 == "p-000002"));
	}

	/// `set_participation` clears `refresh-received:<pid>` when terminal, and
	/// `set_coin_spent` / `set_coin_state(GONE)` clears `refresh-withdrawn:<leaf_id>`.
	#[test]
	fn terminal_transitions_clean_refresh_meta_keys() {
		let s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		s.put_participation("p1", "{}", "[]", "[]").unwrap();
		s.set_meta("refresh-received:p1", "12345").unwrap();
		s.set_participation("p1", "pending", None, None).unwrap();
		assert_eq!(s.meta("refresh-received:p1").unwrap().as_deref(), Some("12345"));
		s.set_participation("p1", "released", Some(&"11".repeat(32)), Some(&"22".repeat(32))).unwrap();
		assert_eq!(s.meta("refresh-received:p1").unwrap(), None);

		let n = [9u8; 32];
		s.put_nonce(&n, &[8u8; 32], "leaf").unwrap();
		s.put_coin(&CoinRow {
			leaf_id: "c1".into(), owner_nonce: n, kind: "transfer".into(), asset: "aa".repeat(32), value: 10,
			record: vec![1, 2, 3], salt: [7u8; 32], state: "live".into(), note: String::new(), expiry: 100, bases: vec![], spent_by: None,
		}).unwrap();
		s.set_meta("refresh-withdrawn:c1", "12345").unwrap();
		s.set_coin_spent("c1", "tx1").unwrap();
		assert_eq!(s.meta("refresh-withdrawn:c1").unwrap(), None);
	}

	/// `compact` shrinks a large file-backed store dramatically with VACUUM while
	/// preserving 100% of nonces, salt uniqueness (`used_salt`), active/unfinalized/
	/// unexpired rows, revivable lost coins, parent lineage coins, referenced txs,
	/// latest/referenced witness heads, unsent releases, and lightning claim transfers.
	#[test]
	fn compact_prunes_terminal_history_and_preserves_all_safety_invariants() {
		let dir = std::env::temp_dir().join(format!("arca-store-compact-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let path = dir.join("arca.sqlite");
		let mut s = Store::open(&path).unwrap();

		let now_wall = 1_800_500_000i64;
		let now_chain = 1_800_500_000u32;
		let old_wall = now_wall - 7 * 86_400; // 7 days ago (> 48h retention)
		let recent_wall = now_wall - 3600;    // 1 hour ago (< 48h retention)
		let old_exp = now_chain - 7 * 86_400;
		let future_exp = now_chain + 7 * 86_400;

		let seed_coin = |s: &Store, idx: u32, state: &str, expiry: u32, created_at: i64, bases: Vec<String>, record: Vec<u8>| -> (String, [u8; 32], [u8; 32]) {
			let mut nonce = [0u8; 32];
			nonce[..4].copy_from_slice(&idx.to_le_bytes());
			let mut key = [0u8; 32];
			key[..4].copy_from_slice(&idx.to_le_bytes());
			key[31] = 0x33;
			let mut salt = [0u8; 32];
			salt[..4].copy_from_slice(&idx.to_le_bytes());
			salt[31] = 0x77;
			let leaf_id = format!("{:064x}", idx);
			s.put_nonce(&nonce, &key, "leaf").unwrap();
			s.use_nonce(&nonce, &leaf_id).unwrap();
			s.put_coin(&CoinRow {
				leaf_id: leaf_id.clone(),
				owner_nonce: nonce,
				kind: "batch".into(),
				asset: "aa".repeat(32),
				value: 10_000,
				record,
				salt,
				state: state.into(),
				note: String::new(),
				expiry,
				bases,
				spent_by: (state == "spent").then(|| "old".into()),
			}).unwrap();
			s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![leaf_id, created_at]).unwrap();
			(leaf_id, nonce, salt)
		};

		// 1. Seed 500 old terminal coins, participations, forfeits, txs, transfers, swaps,
		//    board_requests, resting_orders, refusals, signer_seen, chain_seen, stale meta.
		let mut first_pruned_salt = [0u8; 32];
		let mut first_pruned_id = String::new();
		s.atomically(|s| {
			for i in 1u32..=500 {
				let round_tx = format!("{:064x}", 1_000_000 + i);
				s.put_tx(&round_tx, &vec![0xab; 2048], "round")?;
				let (lid, _, salt) = seed_coin(s, i, "spent", old_exp, old_wall, vec![round_tx.clone()], vec![0xcd; 2048]);
				if i == 1 {
					first_pruned_salt = salt;
					first_pruned_id = lid.clone();
				}
				let pid = format!("old-p-{:04}", i);
				s.put_participation(&pid, &format!(r#"{{"pad":"{}"}}"#, "x".repeat(512)), &serde_json::json!([lid]).to_string(), "[]")?;
				s.put_forfeit(&ForfeitRow {
					leaf_id: lid.clone(), participation: pid.clone(), round: round_tx.clone(), connector_vout: 0,
					unlock_hash: "11".repeat(32), refund_units: 10, margin: 100, from_height: 10, state: "settled".into(), note: String::new(),
				})?;
				s.set_forfeit_state(&lid, &round_tx, "settled", "")?;
				s.set_participation(&pid, "released", Some(&"22".repeat(32)), Some(&round_tx))?;
				s.set_participation_news_expiry(&pid, old_exp)?;
				s.conn.execute("UPDATE participation SET created_at = ?2 WHERE id = ?1", params![pid, old_wall]).map_err(db)?;
				s.set_meta(&format!("refresh-received:{}", pid), "1000")?;
				s.set_meta(&format!("refresh-withdrawn:{}", lid), "1000")?;
				s.add_final_rounds(&BTreeSet::from([round_tx]))?;

				let tid = s.put_transfer(&format!(r#"{{"pad":"{}"}}"#, "y".repeat(2048)), "[]")?;
				s.set_transfer(tid, if i % 2 == 0 { "done" } else { "refused" }, "{}")?;
				s.conn.execute("UPDATE transfer SET created_at = ?2 WHERE id = ?1", params![tid, old_wall]).map_err(db)?;

				let sid = format!("old-sw-{:04}", i);
				s.put_swap(&sid, "maker", &format!(r#"{{"pad":"{}"}}"#, "z".repeat(2048)))?;
				s.set_swap(&sid, if i % 2 == 0 { "done" } else { "cancelled" }, None)?;
				s.conn.execute("UPDATE swap SET created_at = ?2 WHERE id = ?1", params![sid, old_wall]).map_err(db)?;

				let bid = format!("old-br-{:04}", i);
				s.put_board_request(&bid, "{}")?;
				s.set_board_request(&bid, "done", "{}")?;
				s.conn.execute("UPDATE board_request SET created_at = ?2 WHERE leaf_id = ?1", params![bid, old_wall]).map_err(db)?;

				s.put_resting(&RestingRow {
					id: format!("old-ro-{:04}", i), nonce: [1u8; 32], terms: "{}".into(), amount: 100,
					credit_nonces: vec![], order_leaf: None, state: "cancelled".into(),
				})?;
				s.conn.execute("UPDATE resting_order SET created_at = ?2 WHERE id = ?1", params![format!("old-ro-{:04}", i), old_wall]).map_err(db)?;

				s.refused("test", "old refusal")?;
				s.conn.execute("UPDATE refusal SET at = ?1", params![old_wall]).map_err(db)?;

				s.put_seen(i as u64, &format!("{:064x}", i), Some("sig"))?;
				s.conn.execute("UPDATE signer_seen SET at = ?2 WHERE entry = ?1", params![i as i64, old_wall]).map_err(db)?;
				s.put_coin_entry(&lid, i as u64)?;
			}
			// 3000 chain_seen blocks (heights 1..=3000).
			for h in 1u64..=3000 {
				let mut bh = [0u8; 32];
				bh[..8].copy_from_slice(&h.to_le_bytes());
				s.conn.execute(
					"INSERT INTO chain_seen (hash, height, prev, pays, spends) VALUES (?1, ?2, ?1, x'', x'')",
					params![&bh[..], h as i64],
				).map_err(db)?;
			}
			Ok(())
		}).unwrap();

		// 2. Seed PROTECTED records that MUST ALL survive compaction 100%:
		// (a) Live coin + its tx + its coin_entry pointing to old signer_seen entry 5!
		let live_tx = format!("{:064x}", 9_000_001u32);
		s.put_tx(&live_tx, &[1, 2, 3], "round").unwrap();
		let (live_id, _, _) = seed_coin(&s, 9001, "live", future_exp, old_wall, vec![live_tx.clone()], vec![1; 64]);
		s.put_coin_entry(&live_id, 5).unwrap();

		// (b) Recent spent coin (< 48h) + its tx.
		let recent_tx = format!("{:064x}", 9_000_002u32);
		s.put_tx(&recent_tx, &[4, 5, 6], "round").unwrap();
		let (recent_spent_id, _, _) = seed_coin(&s, 9002, "spent", old_exp, recent_wall, vec![recent_tx.clone()], vec![2; 64]);

		// (c) Unexpired spent coin (expiry > now_chain).
		let (unexp_spent_id, _, _) = seed_coin(&s, 9003, "spent", future_exp, old_wall, vec![], vec![3; 64]);

		// (d) Revivable `lost` coin (not superseded, not fill-spent, not exit-lost) -> MUST survive!
		let (revivable_lost_id, _, _) = seed_coin(&s, 9004, "lost", old_exp, old_wall, vec![], vec![4; 64]);

		// (e) Superseded `lost` coin (expired, old) -> CAN be pruned!
		let (superseded_lost_id, _, _) = seed_coin(&s, 9005, "lost", old_exp, old_wall, vec![], vec![5; 64]);
		s.set_meta(&superseded_coin_key(&superseded_lost_id), &live_id).unwrap();

		// (f) Spent parent coin referenced via `fill_spent` by the active live coin -> MUST survive!
		let parent_tx = format!("{:064x}", 9_000_006u32);
		s.put_tx(&parent_tx, &[7, 8, 9], "round").unwrap();
		let (parent_id, _, _) = seed_coin(&s, 9006, "spent", old_exp, old_wall, vec![parent_tx.clone()], vec![6; 64]);
		s.record_fill_spends(std::slice::from_ref(&parent_id), &live_id).unwrap();

		// (g) Released participation with unsent releases -> MUST survive (along with its given coin & round tx)!
		let unsent_tx = format!("{:064x}", 9_000_007u32);
		s.put_tx(&unsent_tx, &[9, 9], "round").unwrap();
		let (unsent_given_id, _, _) = seed_coin(&s, 9007, "spent", old_exp, old_wall, vec![], vec![7; 64]);
		s.put_participation("p-unsent", "{}", &serde_json::json!([unsent_given_id]).to_string(), "[]").unwrap();
		s.set_participation_news("p-unsent", r#"{"round":"00","releases":[{"leaf_id":"a"}]}"#).unwrap();
		s.set_participation("p-unsent", "released", Some(&"22".repeat(32)), Some(&unsent_tx)).unwrap();
		s.set_participation_news_expiry("p-unsent", old_exp).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-unsent'", params![old_wall]).unwrap();

		// (h) Active `forfeiting` participation + `signed` forfeit (from_height = 500) -> protects coin, tx, chain_seen >= 500!
		let active_f_tx = format!("{:064x}", 9_000_008u32);
		s.put_tx(&active_f_tx, &[8, 8], "round").unwrap();
		let (forf_coin_id, _, _) = seed_coin(&s, 9008, "forfeited", old_exp, old_wall, vec![], vec![8; 64]);
		s.put_participation("p-active-forf", "{}", &serde_json::json!([forf_coin_id]).to_string(), "[]").unwrap();
		s.put_forfeit(&ForfeitRow {
			leaf_id: forf_coin_id.clone(), participation: "p-active-forf".into(), round: active_f_tx.clone(), connector_vout: 0,
			unlock_hash: "11".repeat(32), refund_units: 10, margin: 100, from_height: 500, state: "signed".into(), note: String::new(),
		}).unwrap();
		s.set_participation("p-active-forf", "forfeiting", None, Some(&active_f_tx)).unwrap();
		s.set_meta("refresh-received:p-active-forf", "999999").unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-active-forf'", params![old_wall]).unwrap();

		// (i) Active open swap, requested transfer, lightning receive claim transfer, active resting order, channel, exit.
		s.put_swap("sw-active", "maker", "{}").unwrap();
		s.conn.execute("UPDATE swap SET created_at = ?1 WHERE id = 'sw-active'", params![old_wall]).unwrap();
		let req_tid = s.put_transfer("{}", "[]").unwrap();
		s.conn.execute("UPDATE transfer SET created_at = ?1 WHERE id = ?2", params![old_wall, req_tid]).unwrap();
		let ln_hash = "fe".repeat(32);
		s.set_meta(super::super::lightning::RECEIVES, &serde_json::json!({ &ln_hash: {"state": "open"} }).to_string()).unwrap();
		let ln_tid = s.put_transfer(&serde_json::json!({"payment_hash": ln_hash, "preimage": "00"}).to_string(), "[]").unwrap();
		s.set_transfer(ln_tid, "done", "{}").unwrap();
		s.conn.execute("UPDATE transfer SET created_at = ?1 WHERE id = ?2", params![old_wall, ln_tid]).unwrap();
		s.put_resting(&RestingRow {
			id: "ro-active".into(), nonce: [2u8; 32], terms: "{}".into(), amount: 50,
			credit_nonces: vec![], order_leaf: Some(live_id.clone()), state: "published".into(),
		}).unwrap();
		s.conn.execute("UPDATE resting_order SET created_at = ?1 WHERE id = 'ro-active'", params![old_wall]).unwrap();
		let (ch_coin_id, _, _) = seed_coin(&s, 9009, "spent", old_exp, old_wall, vec![], vec![9; 64]);
		s.put_channel(&ch_coin_id, "{}").unwrap();
		let (ex_coin_id, _, _) = seed_coin(&s, 9010, "exited", old_exp, old_wall, vec![], vec![10; 64]);
		s.set_exit(&ex_coin_id, "claimed", "{}", Some(&live_tx)).unwrap();

		let nonces_before = s.nonces().unwrap().len();
		assert_eq!(nonces_before, 510);

		// First: test compact with `now_chain: None` — skips expiry-gated coin/tx pruning,
		// but prunes terminal transfers/swaps/board_requests/resting_orders/refusals.
		let rep_no_chain = s.compact(&CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: None,
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		}).unwrap();
		assert_eq!(rep_no_chain.deleted.coin, 0, "no coins pruned without chain median time");
		assert_eq!(rep_no_chain.deleted.tx, 0, "no txs pruned without chain median time");
		assert_eq!(rep_no_chain.deleted.transfer, 500);
		assert_eq!(rep_no_chain.deleted.swap, 500);
		assert_eq!(rep_no_chain.deleted.board_request, 500);
		assert_eq!(rep_no_chain.deleted.resting_order, 500);
		assert_eq!(rep_no_chain.deleted.refusal, 500);

		// Second: full compact with `now_chain` + `vacuum: true`.
		let rep = s.compact(&CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: true,
			chain_seen_keep_blocks: 2048,
		}).unwrap();

		assert!(rep.vacuumed);
		assert_eq!(rep.deleted.participation, 500);
		assert_eq!(rep.deleted.forfeit, 500);
		assert_eq!(rep.deleted.coin, 501, "500 old spent + 1 superseded lost coin pruned");
		assert_eq!(rep.deleted.tx, 500);
		assert_eq!(rep.deleted.final_round, 500);
		assert!(rep.bytes_after < rep.bytes_before / 3,
			"expected dramatic compaction: before={} after={}", rep.bytes_before, rep.bytes_after);

		// 100% of nonces preserved!
		assert_eq!(s.nonces().unwrap().len(), nonces_before);
		assert_eq!(rep.preserved.nonces, nonces_before as u64);

		// Salt uniqueness preserved for pruned coin!
		assert!(s.coin(&first_pruned_id).unwrap().is_none());
		assert_eq!(s.salt_used(&first_pruned_salt).unwrap().as_deref(), Some(first_pruned_id.as_str()));

		// Every protected coin, tx, participation, forfeit, swap, transfer, witness head, chain_seen preserved!
		for keep_id in [&live_id, &recent_spent_id, &unexp_spent_id, &revivable_lost_id, &parent_id, &unsent_given_id, &forf_coin_id, &ch_coin_id, &ex_coin_id] {
			assert!(s.coin(keep_id).unwrap().is_some(), "protected coin {} must survive", keep_id);
		}
		assert!(s.coin(&superseded_lost_id).unwrap().is_none(), "expired superseded lost coin pruned");
		for keep_tx in [&live_tx, &recent_tx, &parent_tx, &unsent_tx, &active_f_tx] {
			assert!(s.tx(keep_tx).unwrap().is_some(), "protected tx {} must survive", keep_tx);
		}
		assert!(s.participation("p-unsent").unwrap().is_some());
		assert!(s.participation("p-active-forf").unwrap().is_some());
		assert_eq!(s.forfeits_for("p-active-forf").unwrap().len(), 1);
		assert!(s.swap("sw-active").unwrap().is_some());
		assert_eq!(s.transfers_in("requested").unwrap().len(), 1);
		assert_eq!(s.transfer_answers_in("done").unwrap().len(), 1, "lightning receive claim transfer preserved");
		assert_eq!(s.restings().unwrap().len(), 1);
		assert!(s.channel(&ch_coin_id).unwrap().is_some());
		assert!(s.exit(&ex_coin_id).unwrap().is_some());

		// Witness heads: latest 64 + entry 5 (referenced by live coin's coin_entry) preserved!
		assert_eq!(s.seen_latest().unwrap().map(|(e, _)| e), Some(500));
		assert!(s.seen_entry(5).unwrap().is_some(), "coin_entry-referenced signer_seen preserved");
		assert!(s.seen_entry(1).unwrap().is_none(), "old unreferenced signer_seen pruned");

		// chain_seen respected active forfeit's from_height = 500!
		let min_seen_h: i64 = s.conn.query_row("SELECT MIN(height) FROM chain_seen", [], |r| r.get(0)).unwrap();
		assert_eq!(min_seen_h, 500);

		// Stale refresh-received:* cleaned, active refresh-received:p-active-forf preserved!
		assert!(s.meta("refresh-received:old-p-0001").unwrap().is_none());
		assert!(s.meta("refresh-received:p-active-forf").unwrap().is_some());

		drop(s);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Compaction resets `HISTORY_LOOKED` whenever coins are deleted or VACUUM
	/// runs so SQLite rowid reuse cannot hide newly inserted coins from
	/// incremental restore (`coin_ids_since`).
	#[test]
	fn compact_resets_restore_history_cursor_preventing_rowid_reuse_skip() {
		for vacuum in [false, true] {
			let mut s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
			let now_wall = 1_800_500_000i64;
			let now_chain = 1_800_500_000u32;
			let old_wall = now_wall - 7 * 86_400;
			let old_exp = now_chain - 7 * 86_400;

			for (idx, state, exp) in [(1u8, "live", now_chain + 86_400), (2u8, "spent", old_exp)] {
				let n = [idx; 32];
				let k = [idx + 100; 32];
				let salt = [idx + 50; 32];
				let lid = format!("{:064x}", idx);
				s.put_nonce(&n, &k, "leaf").unwrap();
				s.use_nonce(&n, &lid).unwrap();
				s.put_coin(&CoinRow {
					leaf_id: lid.clone(), owner_nonce: n, kind: "batch".into(), asset: "aa".repeat(32), value: 100,
					record: vec![1; 32], salt, state: state.into(), note: String::new(), expiry: exp, bases: vec![], spent_by: None,
				}).unwrap();
				s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![lid, old_wall]).unwrap();
			}
			let cursor = s.coin_row_last().unwrap();
			assert_eq!(cursor, 2);
			s.set_meta(super::super::restore::HISTORY_LOOKED, &cursor.to_string()).unwrap();

			let rep = s.compact(&CompactOptions {
				retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
				now_wall,
				now_chain: Some(now_chain),
				vacuum,
				chain_seen_keep_blocks: 2048,
			}).unwrap();
			assert_eq!(rep.deleted.coin, 1);
			assert!(s.meta(super::super::restore::HISTORY_LOOKED).unwrap().is_none(),
				"HISTORY_LOOKED must be cleared on coin deletion / VACUUM (vacuum={})", vacuum);

			// Insert a 3rd coin which reuses rowid 2 in SQLite.
			let n3 = [3u8; 32];
			let lid3 = format!("{:064x}", 3u8);
			s.put_nonce(&n3, &[103u8; 32], "leaf").unwrap();
			s.use_nonce(&n3, &lid3).unwrap();
			s.put_coin(&CoinRow {
				leaf_id: lid3.clone(), owner_nonce: n3, kind: "batch".into(), asset: "aa".repeat(32), value: 100,
				record: vec![1; 32], salt: [53u8; 32], state: "live".into(), note: String::new(), expiry: now_chain + 86_400, bases: vec![], spent_by: None,
			}).unwrap();
			// Because HISTORY_LOOKED was reset, the next restore reads `since = 0` and sees `lid3`!
			let since = s.meta(super::super::restore::HISTORY_LOOKED).unwrap().and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
			assert!(s.coin_ids_since(since).unwrap().contains(&lid3));
		}
	}

	/// `index_batch_coin_bases` fails loudly on corrupt `bases` JSON instead of
	/// silently committing an incomplete index, and `migrate_final_rounds`
	/// preserves corrupt legacy metadata under `final_rounds_corrupt`.
	#[test]
	fn migrations_handle_corrupt_legacy_json_safely() {
		// 1. Corrupt `coin.bases` on a batch coin fails `open_connection` cleanly.
		let conn = Connection::open_in_memory().unwrap();
		conn.execute_batch(SCHEMA).unwrap();
		conn.execute("INSERT INTO meta VALUES ('lost_participations_followed', '1')", []).unwrap();
		conn.execute("INSERT INTO nonce (nonce, owner_key, purpose, state, leaf_id, created_at) VALUES (?1, ?2, 'leaf', 'used', 'bad-coin', 0)",
			params![&[1u8; 32][..], &[2u8; 32][..]]).unwrap();
		conn.execute("INSERT INTO coin (leaf_id, owner_nonce, kind, asset, value, record, salt, state, expiry, bases, created_at)
			VALUES ('bad-coin', ?1, 'batch', 'x', 1, x'00', x'01', 'live', 0, 'not-json', 0)", params![&[1u8; 32][..]]).unwrap();
		let err = Store::open_connection(conn).err().expect("must fail on corrupt batch bases JSON");
		assert!(err.to_string().contains("bad-coin"), "{}", err);

		// 2. Corrupt legacy `meta('final_rounds')` is preserved under `final_rounds_corrupt`.
		let conn2 = Connection::open_in_memory().unwrap();
		conn2.execute_batch(SCHEMA).unwrap();
		conn2.execute("INSERT INTO meta VALUES ('lost_participations_followed', '1')", []).unwrap();
		conn2.execute("INSERT INTO meta VALUES ('final_rounds', 'corrupt-json{')", []).unwrap();
		let s2 = Store::open_connection(conn2).unwrap();
		assert!(s2.meta("final_rounds").unwrap().is_none());
		assert_eq!(s2.meta("final_rounds_corrupt").unwrap().as_deref(), Some("corrupt-json{"));
	}

	/// An unfinalized `"released"` participation and its `Board` input coin (as
	/// well as a standalone `Board` coin whose spending round is not confirmed
	/// final) MUST NOT be pruned even past `expiry + retain_seconds`. Once the
	/// round IS confirmed final, both can be pruned past retention.
	#[test]
	fn compact_preserves_unfinalized_released_participation_and_board_coin() {
		let mut s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let now_wall = 1_800_500_000i64;
		let now_chain = 1_800_500_000u32;
		let old_wall = now_wall - 7 * 86_400;
		let old_exp = now_chain - 7 * 86_400;

		let seed_board = |s: &Store, idx: u8, spent_by: Option<&str>| -> String {
			let n = [idx; 32];
			let k = [idx.wrapping_add(100); 32];
			let salt = [idx.wrapping_add(50); 32];
			let lid = format!("{:064x}", idx as u32);
			s.put_nonce(&n, &k, "board").unwrap();
			s.use_nonce(&n, &lid).unwrap();
			s.put_coin(&CoinRow {
				leaf_id: lid.clone(), owner_nonce: n, kind: "board".into(), asset: "aa".repeat(32), value: 50_000,
				record: vec![1; 64], salt, state: "spent".into(), note: String::new(), expiry: old_exp,
				bases: vec![], spent_by: spent_by.map(String::from),
			}).unwrap();
			s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![lid, old_wall]).unwrap();
			lid
		};

		// 1. Unfinalized `"released"` participation + its `Board` input coin.
		let r_unfinal = "11".repeat(32);
		let board_unfinal = seed_board(&s, 1, Some("participation p-unfinal"));
		s.put_participation("p-unfinal", "{}", &serde_json::json!([board_unfinal]).to_string(), "[]").unwrap();
		s.set_participation("p-unfinal", "released", Some(&"aa".repeat(32)), Some(&r_unfinal)).unwrap();
		s.set_participation_news_expiry("p-unfinal", old_exp).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-unfinal'", params![old_wall]).unwrap();

		// 2. Standalone `Board` coin marked spent by a participation with no confirmed final round.
		let board_orphan = seed_board(&s, 2, Some("participation p-missing"));

		// 3. Finalized `"released"` participation + its `Board` input coin.
		let r_final = "22".repeat(32);
		let board_final = seed_board(&s, 3, Some("participation p-final"));
		s.put_participation("p-final", "{}", &serde_json::json!([board_final]).to_string(), "[]").unwrap();
		s.set_participation("p-final", "released", Some(&"bb".repeat(32)), Some(&r_final)).unwrap();
		s.set_participation_news_expiry("p-final", old_exp).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-final'", params![old_wall]).unwrap();
		s.add_final_rounds(&BTreeSet::from([r_final.clone()])).unwrap();

		let rep = s.compact(&CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		}).unwrap();

		assert!(s.participation("p-unfinal").unwrap().is_some(), "unfinalized released participation must survive");
		assert!(s.coin(&board_unfinal).unwrap().is_some(), "board coin of unfinalized round must survive");
		assert!(s.coin(&board_orphan).unwrap().is_some(), "board coin with unconfirmed spending round must survive");
		assert!(s.participation("p-final").unwrap().is_none(), "finalized expired released participation should prune");
		assert!(s.coin(&board_final).unwrap().is_none(), "board coin of finalized expired round should prune");
		assert_eq!(rep.deleted.participation, 1);
		assert_eq!(rep.deleted.coin, 1);
	}

	/// `compute_news_expiry` inspects `v["claims"]` schedule expiries,
	/// distribution participations (`body.claims`) and their input coins are
	/// always preserved across `compact`, and `wanted_ok` never vacuously passes
	/// on recipient nonces absent from the payer's `nonce` table.
	#[test]
	fn compact_preserves_distribution_participations_and_computes_claim_news_expiry() {
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::hashes::Hash as _;
		use elements::secp256k1_zkp::{Keypair, Secp256k1};

		let mut s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let now_wall = 1_800_500_000i64;
		let now_chain = 1_800_500_000u32;
		let old_wall = now_wall - 7 * 86_400;
		let old_exp = now_chain - 7 * 86_400;
		let future_claim_exp = now_chain + 30 * 86_400;

		// Build a real `NewRecord` for a claim leaf so we exercise `compute_news_expiry` on `v["claims"]`.
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[11u8; 32]).unwrap().x_only_public_key().0;
		let owner = Keypair::from_seckey_slice(&secp, &[22u8; 32]).unwrap().x_only_public_key().0;
		let genesis = elements::BlockHash::all_zeros();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = elements::AssetId::from_slice(&[0xaa; 32]).unwrap();
		let token = elements::AssetId::from_slice(&[0xbb; 32]).unwrap();
		let delay = arca_covenant::RelativeTime::from_units(254).unwrap();
		let schedule = arca_covenant::ClockSchedule::new(
			token, op, delay, vec![arca_covenant::MedianTime::from_consensus(future_claim_exp).unwrap()],
		).unwrap();
		let unlock_hash = [0x33u8; 32];
		let recipient_nonce = [0x44u8; 32];
		let tree = Tree::build(
			TreeParams {
				asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
				radix: 4, reserve: ReserveRule::Fixed { node: 1_000, entry: 1_000 }, min_leaf: 1_000,
			},
			&[LeafSpec {
				template: arca_covenant::Template::Vtxo1, owner, value: 10_000, owner_nonce: recipient_nonce,
				operator_nonce: [0x55u8; 32], exit_delay: delay, unlock_hash, htlc: None, order: None,
				landing: None, channel: None, claim: None,
			}],
		).unwrap();
		let new_rec = super::super::round::NewRecord::Tree(tree.record(0));
		let claim_news = serde_json::json!({
			"round": "33".repeat(32),
			"leaves": [],
			"claims": [{"record": super::super::chain::hex(&new_rec.to_bytes().unwrap()), "nonce": super::super::chain::hex(&recipient_nonce), "leaf_id": "44".repeat(32)}],
		}).to_string();
		assert_eq!(compute_news_expiry(&claim_news), Some(future_claim_exp),
			"compute_news_expiry must inspect v[\"claims\"] schedule expiries");

		// Seed a finalized distribution participation (`body` has `"claims"` & `"deadline"`)
		// and its old spent input coin.
		let dist_round = "33".repeat(32);
		let in_nonce = [1u8; 32];
		let in_lid = format!("{:064x}", 1u32);
		s.put_nonce(&in_nonce, &[101u8; 32], "leaf").unwrap();
		s.use_nonce(&in_nonce, &in_lid).unwrap();
		s.put_coin(&CoinRow {
			leaf_id: in_lid.clone(), owner_nonce: in_nonce, kind: "batch".into(), asset: "aa".repeat(32), value: 10_000,
			record: vec![1; 32], salt: [51u8; 32], state: "spent".into(), note: String::new(), expiry: old_exp,
			bases: vec![], spent_by: Some("participation p-dist".into()),
		}).unwrap();
		s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![in_lid, old_wall]).unwrap();
		let dist_body = serde_json::json!({
			"claims": [{"key": "aa".repeat(32), "nonce": super::super::chain::hex(&recipient_nonce), "value": "10000"}],
			"deadline": old_exp,
		}).to_string();
		let dist_wanted = serde_json::json!([{
			"asset": "aa".repeat(32), "value": "10000", "nonce": super::super::chain::hex(&recipient_nonce), "claim": "aa".repeat(32),
		}]).to_string();
		s.put_participation("p-dist", &dist_body, &serde_json::json!([in_lid]).to_string(), &dist_wanted).unwrap();
		s.set_participation_news("p-dist", &claim_news).unwrap();
		s.set_participation("p-dist", "released", Some(&"ee".repeat(32)), Some(&dist_round)).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-dist'", params![old_wall]).unwrap();
		s.add_final_rounds(&BTreeSet::from([dist_round.clone()])).unwrap();

		// Also verify `wanted_ok` does NOT vacuously pass when `wanted` names a nonce absent from `nonce`.
		let vac_round = "44".repeat(32);
		let vac_in_nonce = [2u8; 32];
		let vac_in_lid = format!("{:064x}", 2u32);
		s.put_nonce(&vac_in_nonce, &[102u8; 32], "leaf").unwrap();
		s.use_nonce(&vac_in_nonce, &vac_in_lid).unwrap();
		s.put_coin(&CoinRow {
			leaf_id: vac_in_lid.clone(), owner_nonce: vac_in_nonce, kind: "batch".into(), asset: "aa".repeat(32), value: 1000,
			record: vec![1; 32], salt: [52u8; 32], state: "spent".into(), note: String::new(), expiry: old_exp,
			bases: vec![], spent_by: Some("participation p-vac".into()),
		}).unwrap();
		s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![vac_in_lid, old_wall]).unwrap();
		let missing_nonce = [0x99u8; 32];
		let vac_wanted = serde_json::json!([{"asset": "aa".repeat(32), "value": "1000", "nonce": super::super::chain::hex(&missing_nonce)}]).to_string();
		s.put_participation("p-vac", "{}", &serde_json::json!([vac_in_lid]).to_string(), &vac_wanted).unwrap();
		s.set_participation("p-vac", "released", Some(&"ff".repeat(32)), Some(&vac_round)).unwrap();
		s.set_participation_news_expiry("p-vac", old_exp).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-vac'", params![old_wall]).unwrap();
		s.add_final_rounds(&BTreeSet::from([vac_round])).unwrap();

		let rep = s.compact(&CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		}).unwrap();

		assert_eq!(rep.deleted.participation, 0);
		assert_eq!(rep.deleted.coin, 0);
		assert!(s.participation("p-dist").unwrap().is_some(), "distribution participation must survive compact");
		assert!(s.coin(&in_lid).unwrap().is_some(), "distribution input coin must survive compact");
		assert!(s.participation("p-vac").unwrap().is_some(), "wanted_ok must not vacuously pass on missing nonce");
		assert!(s.coin(&vac_in_lid).unwrap().is_some());
	}

	/// `"refunded"` forfeits (along with their `"exited"` coins, `participation`
	/// rows, refund `note` txids, and `given_back_<lid>` meta) and `"claimed"`
	/// forfeits with `news = None` or `leaves = []` (`exp == 0`) MUST survive
	/// `compact` so `recheck_decided` anchor-reorg recovery works.
	#[test]
	fn compact_preserves_refunded_and_unexpired_claimed_forfeits_for_recheck_decided() {
		let mut s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let now_wall = 1_800_500_000i64;
		let now_chain = 1_800_500_000u32;
		let old_wall = now_wall - 7 * 86_400;
		let old_exp = now_chain - 7 * 86_400;

		let seed_coin = |s: &Store, idx: u8, state: &str| -> String {
			let n = [idx; 32];
			let lid = format!("{:064x}", idx as u32);
			s.put_nonce(&n, &[idx + 100; 32], "leaf").unwrap();
			s.use_nonce(&n, &lid).unwrap();
			s.put_coin(&CoinRow {
				leaf_id: lid.clone(), owner_nonce: n, kind: "batch".into(), asset: "aa".repeat(32), value: 10_000,
				record: vec![1; 32], salt: [idx + 50; 32], state: state.into(), note: String::new(), expiry: old_exp,
				bases: vec![], spent_by: None,
			}).unwrap();
			s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![lid, old_wall]).unwrap();
			lid
		};

		// 1. `"void"` participation with `"refunded"` forfeit + `"exited"` coin + refund tx + `given_back_<lid>`.
		let lid_ref = seed_coin(&s, 1, "exited");
		let round_ref = "11".repeat(32);
		let refund_tx = "a1".repeat(32);
		s.put_tx(&refund_tx, &[1, 2, 3], "refund").unwrap();
		s.put_participation("p-refunded", "{}", &serde_json::json!([lid_ref]).to_string(), "[]").unwrap();
		s.put_forfeit(&ForfeitRow {
			leaf_id: lid_ref.clone(), participation: "p-refunded".into(), round: round_ref.clone(), connector_vout: 0,
			unlock_hash: "22".repeat(32), refund_units: 10, margin: 100, from_height: 10, state: "signed".into(), note: String::new(),
		}).unwrap();
		s.set_forfeit_state(&lid_ref, &round_ref, "refunded", &refund_tx).unwrap();
		s.set_participation("p-refunded", "void", None, None).unwrap();
		s.set_meta(&format!("given_back_{}", lid_ref), "p-refunded").unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-refunded'", params![old_wall]).unwrap();

		// 2. `"expired"` participation with `"claimed"` forfeit and `news = None` + `given_back_<lid>`.
		let lid_cl_none = seed_coin(&s, 2, "spent");
		let round_cl_none = "12".repeat(32);
		let claim_tx_none = "a2".repeat(32);
		s.put_tx(&claim_tx_none, &[4, 5], "claim").unwrap();
		s.put_participation("p-claimed-none", "{}", &serde_json::json!([lid_cl_none]).to_string(), "[]").unwrap();
		s.put_forfeit(&ForfeitRow {
			leaf_id: lid_cl_none.clone(), participation: "p-claimed-none".into(), round: round_cl_none.clone(), connector_vout: 0,
			unlock_hash: "22".repeat(32), refund_units: 10, margin: 100, from_height: 10, state: "signed".into(), note: String::new(),
		}).unwrap();
		s.set_forfeit_state(&lid_cl_none, &round_cl_none, "claimed", &claim_tx_none).unwrap();
		s.set_participation("p-claimed-none", "expired", None, None).unwrap();
		s.set_meta(&format!("given_back_{}", lid_cl_none), "p-claimed-none").unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-claimed-none'", params![old_wall]).unwrap();

		// 3. `"void"` participation with `"claimed"` forfeit and `news = {"leaves":[]}` (`exp == Some(0)`).
		let lid_cl_zero = seed_coin(&s, 3, "spent");
		let round_cl_zero = "13".repeat(32);
		let claim_tx_zero = "a3".repeat(32);
		s.put_tx(&claim_tx_zero, &[6, 7], "claim").unwrap();
		s.put_participation("p-claimed-zero", "{}", &serde_json::json!([lid_cl_zero]).to_string(), "[]").unwrap();
		s.put_forfeit(&ForfeitRow {
			leaf_id: lid_cl_zero.clone(), participation: "p-claimed-zero".into(), round: round_cl_zero.clone(), connector_vout: 0,
			unlock_hash: "22".repeat(32), refund_units: 10, margin: 100, from_height: 10, state: "signed".into(), note: String::new(),
		}).unwrap();
		s.set_forfeit_state(&lid_cl_zero, &round_cl_zero, "claimed", &claim_tx_zero).unwrap();
		s.set_participation_news("p-claimed-zero", r#"{"leaves":[]}"#).unwrap();
		s.set_participation("p-claimed-zero", "void", None, None).unwrap();
		s.set_meta(&format!("given_back_{}", lid_cl_zero), "p-claimed-zero").unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-claimed-zero'", params![old_wall]).unwrap();

		// 4. `"released"` finalized participation with `"claimed"` forfeit and `news = {"leaves":[]}` (`exp == Some(0)`).
		let lid_rel_zero = seed_coin(&s, 4, "spent");
		let round_rel_zero = "14".repeat(32);
		s.put_participation("p-rel-claimed-zero", "{}", &serde_json::json!([lid_rel_zero]).to_string(), "[]").unwrap();
		s.put_forfeit(&ForfeitRow {
			leaf_id: lid_rel_zero.clone(), participation: "p-rel-claimed-zero".into(), round: round_rel_zero.clone(), connector_vout: 0,
			unlock_hash: "22".repeat(32), refund_units: 10, margin: 100, from_height: 10, state: "signed".into(), note: String::new(),
		}).unwrap();
		s.set_forfeit_state(&lid_rel_zero, &round_rel_zero, "claimed", &"a4".repeat(32)).unwrap();
		s.set_participation_news("p-rel-claimed-zero", r#"{"leaves":[]}"#).unwrap();
		s.set_participation("p-rel-claimed-zero", "released", Some(&"ee".repeat(32)), Some(&round_rel_zero)).unwrap();
		s.add_final_rounds(&BTreeSet::from([round_rel_zero])).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-rel-claimed-zero'", params![old_wall]).unwrap();

		// 5. `"void"` participation with `"claimed"` forfeit whose `news_expiry` IS positive and expired -> CAN prune!
		let lid_cl_exp = seed_coin(&s, 5, "spent");
		let round_cl_exp = "15".repeat(32);
		s.put_participation("p-claimed-exp", "{}", &serde_json::json!([lid_cl_exp]).to_string(), "[]").unwrap();
		s.put_forfeit(&ForfeitRow {
			leaf_id: lid_cl_exp.clone(), participation: "p-claimed-exp".into(), round: round_cl_exp.clone(), connector_vout: 0,
			unlock_hash: "22".repeat(32), refund_units: 10, margin: 100, from_height: 10, state: "signed".into(), note: String::new(),
		}).unwrap();
		s.set_forfeit_state(&lid_cl_exp, &round_cl_exp, "claimed", &"a5".repeat(32)).unwrap();
		s.set_participation_news("p-claimed-exp", r#"{"leaves":[]}"#).unwrap();
		s.set_participation_news_expiry("p-claimed-exp", old_exp).unwrap();
		s.set_participation("p-claimed-exp", "void", None, None).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-claimed-exp'", params![old_wall]).unwrap();

		let rep = s.compact(&CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		}).unwrap();

		assert_eq!(rep.deleted.participation, 1);
		assert_eq!(rep.deleted.forfeit, 1);
		assert_eq!(rep.deleted.coin, 1);
		assert!(s.participation("p-claimed-exp").unwrap().is_none());

		// All 4 protected cases survive intact!
		for (pid, lid, gb) in [
			("p-refunded", &lid_ref, true),
			("p-claimed-none", &lid_cl_none, true),
			("p-claimed-zero", &lid_cl_zero, true),
			("p-rel-claimed-zero", &lid_rel_zero, false),
		] {
			assert!(s.participation(pid).unwrap().is_some(), "participation {} must survive", pid);
			assert_eq!(s.forfeits_for(pid).unwrap().len(), 1, "forfeit for {} must survive", pid);
			assert!(s.coin(lid).unwrap().is_some(), "coin {} must survive", lid);
			if gb {
				assert!(s.meta(&format!("given_back_{}", lid)).unwrap().is_some(), "given_back_{} must survive", lid);
			}
		}
		assert!(s.tx(&refund_tx).unwrap().is_some(), "refund txid in forfeit.note must survive");
		assert!(s.tx(&claim_tx_none).unwrap().is_some(), "claim txid must survive");
		assert!(s.tx(&claim_tx_zero).unwrap().is_some(), "claim txid must survive");
	}

	/// `compact` protects `resting_refreshes` (pids & coins),
	/// `resting_fills_pending` (coins & output nonces), and every remaining
	/// `resting_order`'s current `nonce` coin and `credit_nonces` coins.
	#[test]
	fn compact_protects_resting_order_refreshes_pending_fills_and_credit_coins() {
		let mut s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let now_wall = 1_800_500_000i64;
		let now_chain = 1_800_500_000u32;
		let old_wall = now_wall - 7 * 86_400;
		let old_exp = now_chain - 7 * 86_400;

		let seed_spent = |s: &Store, idx: u8| -> (String, [u8; 32]) {
			let n = [idx; 32];
			let lid = format!("{:064x}", idx as u32);
			s.put_nonce(&n, &[idx + 100; 32], "leaf").unwrap();
			s.use_nonce(&n, &lid).unwrap();
			s.put_coin(&CoinRow {
				leaf_id: lid.clone(), owner_nonce: n, kind: "batch".into(), asset: "aa".repeat(32), value: 5000,
				record: vec![1; 32], salt: [idx + 50; 32], state: "spent".into(), note: String::new(), expiry: old_exp,
				bases: vec![], spent_by: Some("old".into()),
			}).unwrap();
			s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![lid, old_wall]).unwrap();
			(lid, n)
		};

		// 1. `resting_refreshes`: protects refresh participation id and `from` coin.
		let refresh_pid = "ab".repeat(32);
		let (refresh_from, _) = seed_spent(&s, 1);
		let (refresh_new_coin, refresh_new_nonce) = seed_spent(&s, 2);
		s.put_participation(&refresh_pid, "{}", "[]", "[]").unwrap();
		s.set_participation(&refresh_pid, "void", None, None).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?2 WHERE id = ?1", params![refresh_pid, old_wall]).unwrap();
		s.set_meta(super::super::resting::REFRESHES, &serde_json::json!({
			"ro-1": {
				"participation": refresh_pid,
				"from": refresh_from,
				"nonce": super::super::chain::hex(&refresh_new_nonce),
				"credit_nonces": [],
			}
		}).to_string()).unwrap();

		// 2. `resting_fills_pending`: protects referenced order/input coins AND output owner_nonce coins.
		let (pending_fill_coin, _) = seed_spent(&s, 3);
		let (pending_fill_out_coin, pending_fill_out_nonce) = seed_spent(&s, 8);
		s.set_meta(super::super::resting::PENDING_FILLS, &serde_json::json!([
			{"body": {"order": pending_fill_coin, "outputs": [{"owner_nonce": super::super::chain::hex(&pending_fill_out_nonce)}]}, "given": []}
		]).to_string()).unwrap();

		// 3. Refreshed `resting_order`: `order_leaf` names an older leaf, while `r.nonce`
		//    names the refreshed current coin and `r.credit_nonces` names credit coins.
		let (old_order_leaf, _) = seed_spent(&s, 4);
		let (refreshed_order_coin, refreshed_nonce) = seed_spent(&s, 5);
		let (credit_coin, credit_nonce) = seed_spent(&s, 6);
		s.put_resting(&RestingRow {
			id: "ro-refreshed".into(),
			nonce: refreshed_nonce,
			terms: "{}".into(),
			amount: 5000,
			credit_nonces: vec![super::super::chain::hex(&credit_nonce)],
			order_leaf: Some(old_order_leaf.clone()),
			state: "published".into(),
		}).unwrap();
		s.conn.execute("UPDATE resting_order SET created_at = ?1 WHERE id = 'ro-refreshed'", params![old_wall]).unwrap();

		// 4. Unrelated old spent coin should still be pruned.
		let (unrelated_coin, _) = seed_spent(&s, 7);

		let rep = s.compact(&CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		}).unwrap();

		assert_eq!(rep.deleted.participation, 0);
		assert_eq!(rep.deleted.coin, 1);
		assert!(s.participation(&refresh_pid).unwrap().is_some(), "resting_refreshes pid must survive");
		for keep in [&refresh_from, &refresh_new_coin, &pending_fill_coin, &pending_fill_out_coin, &old_order_leaf, &refreshed_order_coin, &credit_coin] {
			assert!(s.coin(keep).unwrap().is_some(), "resting-protected coin {} must survive", keep);
		}
		assert!(s.coin(&unrelated_coin).unwrap().is_none(), "unrelated expired coin should prune");
	}

	/// While `meta("restore_history")` (or `restore_history_ids`) is non-empty,
	/// `compact` skips coin pruning so spent `Transfer` coins remain available
	/// to `held_records_spend`.
	#[test]
	fn compact_skips_coin_pruning_while_restore_history_non_empty() {
		let mut s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let now_wall = 1_800_500_000i64;
		let now_chain = 1_800_500_000u32;
		let old_wall = now_wall - 7 * 86_400;
		let old_exp = now_chain - 7 * 86_400;

		let n = [0x21u8; 32];
		let lid = format!("{:064x}", 21u32);
		s.put_nonce(&n, &[0x91u8; 32], "transfer").unwrap();
		s.use_nonce(&n, &lid).unwrap();
		s.put_coin(&CoinRow {
			leaf_id: lid.clone(), owner_nonce: n, kind: "transfer".into(), asset: "aa".repeat(32), value: 5000,
			record: vec![9; 64], salt: [0x61u8; 32], state: "spent".into(), note: String::new(), expiry: old_exp,
			bases: vec![], spent_by: Some("transfer 1".into()),
		}).unwrap();
		s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![lid, old_wall]).unwrap();

		let opts = CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		};

		// Non-empty `restore_history` -> coin pruning skipped!
		s.set_meta(super::super::restore::RESTORE_HISTORY, r#"[{"leaf_id":"other"}]"#).unwrap();
		let rep1 = s.compact(&opts).unwrap();
		assert_eq!(rep1.deleted.coin, 0);
		assert!(s.coin(&lid).unwrap().is_some(), "spent Transfer coin must survive while restore_history is non-empty");

		// Empty `restore_history` (`"[]"`) but non-empty `restore_history_ids` -> still skipped!
		s.set_meta(super::super::restore::RESTORE_HISTORY, "[]").unwrap();
		s.set_meta(super::super::restore::RESTORE_HISTORY_IDS, r#"["other"]"#).unwrap();
		let rep2 = s.compact(&opts).unwrap();
		assert_eq!(rep2.deleted.coin, 0);
		assert!(s.coin(&lid).unwrap().is_some(), "spent Transfer coin must survive while restore_history_ids is non-empty");

		// Once both are cleared -> coin is pruned normally!
		s.delete_metas(&[super::super::restore::RESTORE_HISTORY, super::super::restore::RESTORE_HISTORY_IDS]).unwrap();
		let rep3 = s.compact(&opts).unwrap();
		assert_eq!(rep3.deleted.coin, 1);
		assert!(s.coin(&lid).unwrap().is_none());
	}

	/// `compact` prunes `bond_evidence:<leaf_id>` when its coin is pruned (and
	/// cleans orphaned `bond_evidence:*` keys), and when `del.coin == 0` only
	/// resets `HISTORY_LOOKED` after `VACUUM` succeeds.
	#[test]
	fn compact_prunes_bond_evidence_and_defers_history_looked_reset_on_zero_coin_delete() {
		let dir = std::env::temp_dir().join(format!("arca-store-bond-history-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let path = dir.join("arca.sqlite");
		let mut s = Store::open(&path).unwrap();
		let now_wall = 1_800_500_000i64;
		let now_chain = 1_800_500_000u32;
		let old_wall = now_wall - 7 * 86_400;
		let old_exp = now_chain - 7 * 86_400;
		let future_exp = now_chain + 7 * 86_400;

		let live_n = [1u8; 32];
		let live_id = format!("{:064x}", 1u32);
		s.put_nonce(&live_n, &[101u8; 32], "transfer").unwrap();
		s.use_nonce(&live_n, &live_id).unwrap();
		s.put_coin(&CoinRow {
			leaf_id: live_id.clone(), owner_nonce: live_n, kind: "transfer".into(), asset: "aa".repeat(32), value: 100,
			record: vec![1; 32], salt: [51u8; 32], state: "live".into(), note: String::new(), expiry: future_exp,
			bases: vec![], spent_by: None,
		}).unwrap();

		let old_n = [2u8; 32];
		let old_id = format!("{:064x}", 2u32);
		s.put_nonce(&old_n, &[102u8; 32], "transfer").unwrap();
		s.use_nonce(&old_n, &old_id).unwrap();
		s.put_coin(&CoinRow {
			leaf_id: old_id.clone(), owner_nonce: old_n, kind: "transfer".into(), asset: "aa".repeat(32), value: 100,
			record: vec![2; 32], salt: [52u8; 32], state: "spent".into(), note: String::new(), expiry: old_exp,
			bases: vec![], spent_by: Some("old".into()),
		}).unwrap();
		s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![old_id, old_wall]).unwrap();

		s.set_meta(&format!("{}{}", super::super::bond::EVIDENCE_KEY, live_id), r#"{"lines":[]}"#).unwrap();
		s.set_meta(&format!("{}{}", super::super::bond::EVIDENCE_KEY, old_id), r#"{"lines":[]}"#).unwrap();
		s.set_meta(&format!("{}orphan_leaf", super::super::bond::EVIDENCE_KEY), r#"{"lines":[]}"#).unwrap();

		let rep1 = s.compact(&CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		}).unwrap();
		assert_eq!(rep1.deleted.coin, 1);
		assert!(s.meta(&format!("{}{}", super::super::bond::EVIDENCE_KEY, live_id)).unwrap().is_some(),
			"bond_evidence for preserved coin must survive");
		assert!(s.meta(&format!("{}{}", super::super::bond::EVIDENCE_KEY, old_id)).unwrap().is_none(),
			"bond_evidence for pruned coin must be deleted");
		assert!(s.meta(&format!("{}orphan_leaf", super::super::bond::EVIDENCE_KEY)).unwrap().is_none(),
			"orphaned bond_evidence key must be deleted");

		// Now `del.coin == 0`: set `HISTORY_LOOKED` and verify:
		// (a) `vacuum: false` preserves `HISTORY_LOOKED`.
		s.set_meta(super::super::restore::HISTORY_LOOKED, "42").unwrap();
		let rep2 = s.compact(&CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		}).unwrap();
		assert_eq!(rep2.deleted.coin, 0);
		assert_eq!(s.meta(super::super::restore::HISTORY_LOOKED).unwrap().as_deref(), Some("42"));

		// (b) When `VACUUM` fails (filling all 10 attached DB slots lets the delete
		//     transaction commit cleanly while forcing `VACUUM;`'s internal temp attach
		//     to fail), `HISTORY_LOOKED` is NOT cleared.
		for i in 0..10 {
			s.conn.execute_batch(&format!("ATTACH DATABASE ':memory:' AS a{};", i)).unwrap();
		}
		let rep_fail = s.compact(&CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: true,
			chain_seen_keep_blocks: 2048,
		}).unwrap();
		for i in 0..10 {
			s.conn.execute_batch(&format!("DETACH DATABASE a{};", i)).unwrap();
		}
		assert_eq!(rep_fail.deleted.coin, 0);
		assert!(!rep_fail.vacuumed);
		assert!(rep_fail.vacuum_error.is_some());
		assert_eq!(s.meta(super::super::restore::HISTORY_LOOKED).unwrap().as_deref(), Some("42"),
			"HISTORY_LOOKED must NOT be cleared when del.coin == 0 and VACUUM fails");

		// (c) When `VACUUM` succeeds with `del.coin == 0`, `HISTORY_LOOKED` IS cleared.
		let rep_ok = s.compact(&CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: true,
			chain_seen_keep_blocks: 2048,
		}).unwrap();
		assert_eq!(rep_ok.deleted.coin, 0);
		assert!(rep_ok.vacuumed);
		assert!(s.meta(super::super::restore::HISTORY_LOOKED).unwrap().is_none(),
			"HISTORY_LOOKED must be cleared once VACUUM succeeds");

		drop(s);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `released_unexpired_rounds` keeps expired `released` participations that
	/// spent a `board` coin (whose on-chain board UTXO has no batch expiry)
	/// until their round is confirmed final, while skipping expired batch-only
	/// participations.
	#[test]
	fn released_unexpired_rounds_keeps_expired_board_participations_until_final() {
		let s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let now_chain = 1_800_500_000u32;
		let old_exp = now_chain - 7 * 86_400;

		let seed = |idx: u8, kind: &str| -> String {
			let n = [idx; 32];
			let lid = format!("{:064x}", idx as u32);
			s.put_nonce(&n, &[idx + 100; 32], kind).unwrap();
			s.use_nonce(&n, &lid).unwrap();
			s.put_coin(&CoinRow {
				leaf_id: lid.clone(), owner_nonce: n, kind: kind.into(), asset: "aa".repeat(32), value: 10_000,
				record: vec![1; 32], salt: [idx + 50; 32], state: "spent".into(), note: String::new(), expiry: old_exp,
				bases: vec![], spent_by: None,
			}).unwrap();
			lid
		};

		let board_lid = seed(1, "board");
		let batch_lid = seed(2, "batch");
		let r_board = "b1".repeat(32);
		let r_batch = "b2".repeat(32);

		s.put_participation("p-board-exp", "{}", &serde_json::json!([board_lid]).to_string(), "[]").unwrap();
		s.set_participation("p-board-exp", "released", Some(&"ee".repeat(32)), Some(&r_board)).unwrap();
		s.set_participation_news_expiry("p-board-exp", old_exp).unwrap();

		s.put_participation("p-batch-exp", "{}", &serde_json::json!([batch_lid]).to_string(), "[]").unwrap();
		s.set_participation("p-batch-exp", "released", Some(&"ff".repeat(32)), Some(&r_batch)).unwrap();
		s.set_participation_news_expiry("p-batch-exp", old_exp).unwrap();

		// Unfinalized: `p-board-exp` is returned for both `skip_final = false` and `true`;
		// `p-batch-exp` is skipped.
		let full = s.released_unexpired_rounds(now_chain, false).unwrap();
		assert_eq!(full.len(), 1);
		assert_eq!(full[0].0, "p-board-exp");
		let steady = s.released_unexpired_rounds(now_chain, true).unwrap();
		assert_eq!(steady.len(), 1);
		assert_eq!(steady[0].0, "p-board-exp");
		assert_eq!(s.count_final_unexpired_released_rounds(now_chain).unwrap(), 0);

		// Once `r_board` is recorded in `final_round`, `skip_final = true` skips it
		// and `count_final_unexpired_released_rounds` counts it; `skip_final = false`
		// still returns it for full re-verification.
		s.add_final_rounds(&BTreeSet::from([r_board.clone()])).unwrap();
		assert!(s.released_unexpired_rounds(now_chain, true).unwrap().is_empty());
		assert_eq!(s.released_unexpired_rounds(now_chain, false).unwrap().len(), 1);
		assert_eq!(s.count_final_unexpired_released_rounds(now_chain).unwrap(), 1);
		assert!(s.final_unexpired_released_rounds(now_chain).unwrap().contains(&r_board));
	}

	/// A finalized `"released"` participation spending a `Board` coin is never
	/// unpaired from its `Board` coin if the `Board` coin survives due to
	/// recency (`created_at >= cutoff_wall`) or external protection; once the
	/// board coin is eligible too, both prune together in one transaction.
	#[test]
	fn compact_keeps_released_participation_paired_with_surviving_board_coin() {
		let mut s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let now_wall = 1_800_500_000i64;
		let now_chain = 1_800_500_000u32;
		let old_wall = now_wall - 7 * 86_400;
		let recent_wall = now_wall - 3600;
		let old_exp = now_chain - 7 * 86_400;

		let seed_board = |s: &Store, idx: u8, created_at: i64, pid: &str| -> String {
			let n = [idx; 32];
			let lid = format!("{:064x}", idx as u32);
			s.put_nonce(&n, &[idx + 100; 32], "board").unwrap();
			s.use_nonce(&n, &lid).unwrap();
			s.put_coin(&CoinRow {
				leaf_id: lid.clone(), owner_nonce: n, kind: "board".into(), asset: "aa".repeat(32), value: 50_000,
				record: vec![1; 64], salt: [idx + 50; 32], state: "spent".into(), note: String::new(), expiry: old_exp,
				bases: vec![], spent_by: Some(format!("participation {}", pid)),
			}).unwrap();
			s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![lid, created_at]).unwrap();
			lid
		};

		// 1. Recent board coin (`created_at >= cutoff_wall`) with old finalized participation.
		let r1 = "c1".repeat(32);
		let b_recent = seed_board(&s, 1, recent_wall, "p-recent-board");
		s.put_participation("p-recent-board", "{}", &serde_json::json!([b_recent]).to_string(), "[]").unwrap();
		s.set_participation("p-recent-board", "released", Some(&"e1".repeat(32)), Some(&r1)).unwrap();
		s.set_participation_news_expiry("p-recent-board", old_exp).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-recent-board'", params![old_wall]).unwrap();

		// 2. Old board coin externally protected by an open swap, with old finalized participation.
		let r2 = "c2".repeat(32);
		let b_ext = seed_board(&s, 2, old_wall, "p-ext-board");
		s.put_participation("p-ext-board", "{}", &serde_json::json!([b_ext]).to_string(), "[]").unwrap();
		s.set_participation("p-ext-board", "released", Some(&"e2".repeat(32)), Some(&r2)).unwrap();
		s.set_participation_news_expiry("p-ext-board", old_exp).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-ext-board'", params![old_wall]).unwrap();
		s.put_swap("sw-hold-b2", "maker", &serde_json::json!({"give":{"inputs":[b_ext]}}).to_string()).unwrap();

		// 3. Old board coin with `spent_by = NULL` (unknown spender retained by coin-deletion guard):
		//    must keep its finalized released participation paired instead of deleting the participation alone!
		let r3 = "c3".repeat(32);
		let b_null_sb = {
			let n = [3u8; 32];
			let lid = format!("{:064x}", 3u32);
			s.put_nonce(&n, &[103u8; 32], "board").unwrap();
			s.use_nonce(&n, &lid).unwrap();
			s.put_coin(&CoinRow {
				leaf_id: lid.clone(), owner_nonce: n, kind: "board".into(), asset: "aa".repeat(32), value: 50_000,
				record: vec![1; 64], salt: [53u8; 32], state: "spent".into(), note: String::new(), expiry: old_exp,
				bases: vec![], spent_by: None,
			}).unwrap();
			s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![lid, old_wall]).unwrap();
			lid
		};
		s.put_participation("p-null-sb-board", "{}", &serde_json::json!([b_null_sb]).to_string(), "[]").unwrap();
		s.set_participation("p-null-sb-board", "released", Some(&"e3".repeat(32)), Some(&r3)).unwrap();
		s.set_participation_news_expiry("p-null-sb-board", old_exp).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-null-sb-board'", params![old_wall]).unwrap();

		s.add_final_rounds(&BTreeSet::from([r1.clone(), r2.clone(), r3.clone()])).unwrap();

		let opts = CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		};
		let rep1 = s.compact(&opts).unwrap();
		assert_eq!(rep1.deleted.participation, 0);
		assert_eq!(rep1.deleted.coin, 0);
		assert!(s.participation("p-recent-board").unwrap().is_some());
		assert!(s.coin(&b_recent).unwrap().is_some());
		assert!(s.participation("p-ext-board").unwrap().is_some());
		assert!(s.coin(&b_ext).unwrap().is_some());
		assert!(s.participation("p-null-sb-board").unwrap().is_some(),
			"participation must stay paired when its spent board coin has spent_by = NULL");
		assert!(s.coin(&b_null_sb).unwrap().is_some());

		// Remove the external swap protection on `b_ext`: now BOTH `p-ext-board` and `b_ext`
		// prune cleanly together in one transaction (while `p-recent-board` + `b_recent` still wait).
		s.conn.execute("DELETE FROM swap WHERE id = 'sw-hold-b2'", []).unwrap();
		let rep2 = s.compact(&opts).unwrap();
		assert_eq!(rep2.deleted.participation, 1);
		assert_eq!(rep2.deleted.coin, 1);
		assert!(s.participation("p-ext-board").unwrap().is_none());
		assert!(s.coin(&b_ext).unwrap().is_none());
		assert!(s.participation("p-recent-board").unwrap().is_some());
		assert!(s.coin(&b_recent).unwrap().is_some());
	}

	/// `compact` protects `lightning_receives`, `owed`, and `locks` participation
	/// IDs, referenced coins, nonce-resolved coins, and referenced transactions.
	#[test]
	fn compact_protects_lightning_receives_owed_and_lock_nonces() {
		let mut s = Store::open_connection(Connection::open_in_memory().unwrap()).unwrap();
		let now_wall = 1_800_500_000i64;
		let now_chain = 1_800_500_000u32;
		let old_wall = now_wall - 7 * 86_400;
		let old_exp = now_chain - 7 * 86_400;

		let seed_spent = |s: &Store, idx: u8| -> (String, [u8; 32]) {
			let n = [idx; 32];
			let lid = format!("{:064x}", idx as u32);
			s.put_nonce(&n, &[idx + 100; 32], "leaf").unwrap();
			s.use_nonce(&n, &lid).unwrap();
			s.put_coin(&CoinRow {
				leaf_id: lid.clone(), owner_nonce: n, kind: "batch".into(), asset: "aa".repeat(32), value: 2000,
				record: vec![1; 32], salt: [idx + 50; 32], state: "spent".into(), note: String::new(), expiry: old_exp,
				bases: vec![], spent_by: Some("old".into()),
			}).unwrap();
			s.conn.execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1", params![lid, old_wall]).unwrap();
			(lid, n)
		};

		// 1. `lightning_receives`: protects participation id and nonce-resolved coin.
		let ln_pid = "d1".repeat(32);
		let (ln_coin, ln_nonce) = seed_spent(&s, 1);
		s.put_participation(&ln_pid, "{}", "[]", "[]").unwrap();
		s.set_participation(&ln_pid, "void", None, None).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?2 WHERE id = ?1", params![ln_pid, old_wall]).unwrap();
		s.set_meta(super::super::lightning::RECEIVES, &serde_json::json!({
			"e1".repeat(32): {
				"state": "issuing",
				"participation": ln_pid,
				"nonce": super::super::chain::hex(&ln_nonce),
			}
		}).to_string()).unwrap();

		// 2. `owed`: protects participation id, swept leaf id, owner_nonce coin, and sweep txid.
		let owed_pid = "d2".repeat(32);
		let (owed_leaf, _) = seed_spent(&s, 2);
		let (owed_nonce_coin, owed_owner_nonce) = seed_spent(&s, 3);
		let sweep_tx = "d3".repeat(32);
		s.put_tx(&sweep_tx, &[9, 9], "sweep").unwrap();
		s.put_participation(&owed_pid, "{}", "[]", "[]").unwrap();
		s.set_participation(&owed_pid, "void", None, None).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?2 WHERE id = ?1", params![owed_pid, old_wall]).unwrap();
		s.set_meta(super::super::owed::OWED_META, &serde_json::json!([{
			"state": "claimed",
			"leaf_id": owed_leaf,
			"participation_id": owed_pid,
			"owner_nonce": super::super::chain::hex(&owed_owner_nonce),
			"sweep_txid": sweep_tx,
		}]).to_string()).unwrap();

		// 3. `locks`: protects `nonce` and `refund_nonce` resolved coins.
		let (lock_coin, lock_nonce) = seed_spent(&s, 4);
		let (refund_coin, refund_nonce) = seed_spent(&s, 5);
		s.set_meta(super::super::lock::LOCKS, &serde_json::json!({
			"payer:00": {
				"nonce": super::super::chain::hex(&lock_nonce),
				"refund_nonce": super::super::chain::hex(&refund_nonce),
			}
		}).to_string()).unwrap();

		// 4. Unrelated old void participation and old spent coin should prune cleanly.
		let (unrelated_coin, _) = seed_spent(&s, 6);
		let unrelated_pid = "d9".repeat(32);
		s.put_participation(&unrelated_pid, "{}", "[]", "[]").unwrap();
		s.set_participation(&unrelated_pid, "void", None, None).unwrap();
		s.conn.execute("UPDATE participation SET created_at = ?2 WHERE id = ?1", params![unrelated_pid, old_wall]).unwrap();

		let rep = s.compact(&CompactOptions {
			retain_seconds: DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: false,
			chain_seen_keep_blocks: 2048,
		}).unwrap();

		assert_eq!(rep.deleted.participation, 1);
		assert_eq!(rep.deleted.coin, 1);
		assert!(s.participation(&ln_pid).unwrap().is_some(), "lightning_receives participation must survive");
		assert!(s.participation(&owed_pid).unwrap().is_some(), "owed participation must survive");
		assert!(s.participation(&unrelated_pid).unwrap().is_none());
		for keep in [&ln_coin, &owed_leaf, &owed_nonce_coin, &lock_coin, &refund_coin] {
			assert!(s.coin(keep).unwrap().is_some(), "protected coin {} must survive", keep);
		}
		assert!(s.coin(&unrelated_coin).unwrap().is_none());
		assert!(s.tx(&sweep_tx).unwrap().is_some(), "owed sweep_txid must survive");
	}
}
