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
CREATE TABLE IF NOT EXISTS transfer (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	body TEXT NOT NULL,
	inputs TEXT NOT NULL,
	state TEXT NOT NULL,
	answer TEXT,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS board_request (
	leaf_id TEXT PRIMARY KEY,
	body TEXT NOT NULL,
	state TEXT NOT NULL,
	answer TEXT,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS swap (
	id TEXT PRIMARY KEY,
	role TEXT NOT NULL,
	offer TEXT NOT NULL,
	accept TEXT,
	state TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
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
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tower_deposit_owner ON tower_deposit(owner);
CREATE INDEX IF NOT EXISTS forfeit_participation ON forfeit(participation);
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
		Ok(Store { conn })
	}

	/// [`Self::open_read_only`] for a connection a program opened itself (a
	/// browser worker's, on its own storage).
	pub fn read_only_connection(conn: Connection) -> Store {
		Store { conn }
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
		conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA cache_size = -32768;")
			.map_err(db)?;
		conn.execute_batch(SCHEMA).map_err(db)?;
		let mut store = Store { conn };
		store.add_column("participation", "news", "TEXT")?;
		store.add_column("signer_seen", "signature", "TEXT")?;
		store.add_column("mailbox_retry", "head", "TEXT")?;
		store.add_column("coin", "bound", "INTEGER")?;
		store.add_column("forfeit", "searched", "TEXT")?;
		store.follow_lost_participations()?;
		store.index_participation_givens()?;
		Ok(store)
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

	/// Takes a plain deposit under its id, and touches no other: a deposit
	/// leaves a watchtower only by its own withdrawal, signed by its owner
	/// key ([`Self::tower_delete`]). A plain deposit asks for no signature,
	/// so one that removed or replaced another would let whoever holds a
	/// coin's record (its sender, the other side of a lock, the operator)
	/// take away the deposit its holder relies on: a lock's, an offboard's,
	/// or an earlier one of the same coin. One already held under the id
	/// stays as it is.
	pub fn tower_put(&self, id: &str, owner: &str, leaf_id: &str, record: &[u8], bases: &str) -> Result<(), Error> {
		self.conn.execute("INSERT INTO tower_deposit (id, owner, leaf_id, record, bases, state, note, txs, created_at, updated_at) \
			VALUES (?1, ?2, ?3, ?4, ?5, 'held', '', '[]', ?6, ?6) ON CONFLICT(id) DO NOTHING", params![id, owner, leaf_id, record, bases, now()])
			.map_err(db)?;
		Ok(())
	}

	fn tower_row(r: &rusqlite::Row) -> rusqlite::Result<TowerRow> {
		Ok(TowerRow { id: r.get(0)?, owner: r.get(1)?, leaf_id: r.get(2)?, record: r.get(3)?, bases: r.get(4)?, state: r.get(5)?,
			note: r.get(6)?, txs: r.get(7)? })
	}

	pub fn tower_get(&self, id: &str) -> Result<Option<TowerRow>, Error> {
		self.conn.query_row("SELECT id, owner, leaf_id, record, bases, state, note, txs FROM tower_deposit WHERE id = ?1", params![id],
			Self::tower_row).optional().map_err(db)
	}

	pub fn tower_all(&self) -> Result<Vec<TowerRow>, Error> {
		let mut st = self.conn.prepare("SELECT id, owner, leaf_id, record, bases, state, note, txs FROM tower_deposit ORDER BY created_at, id")
			.map_err(db)?;
		let rows = st.query_map([], Self::tower_row).map_err(db)?;
		rows.collect::<Result<Vec<_>, _>>().map_err(db)
	}

	pub fn tower_delete(&self, id: &str) -> Result<(), Error> {
		let tx = self.conn.unchecked_transaction().map_err(db)?;
		tx.execute("DELETE FROM tower_deposit WHERE id = ?1", params![id]).map_err(db)?;
		tx.execute("DELETE FROM tower_sealed WHERE id = ?1", params![id]).map_err(db)?;
		tx.execute("DELETE FROM tower_hint WHERE id = ?1", params![id]).map_err(db)?;
		tx.execute("DELETE FROM tower_lock WHERE id = ?1", params![id]).map_err(db)?;
		tx.commit().map_err(db)
	}

	/// Takes a sealed deposit: its row (`sealed`, no record yet, its owner
	/// the withdrawal key), its body, and one hint row per hint it carries.
	pub fn tower_put_sealed(&self, id: &str, withdraw: &str, body: &str, hints: &[String]) -> Result<(), Error> {
		let tx = self.conn.unchecked_transaction().map_err(db)?;
		let fresh = tx.execute("INSERT INTO tower_deposit (id, owner, leaf_id, record, bases, state, note, txs, created_at, updated_at) \
			VALUES (?1, ?2, '', x'', '[]', 'sealed', '', '[]', ?3, ?3) ON CONFLICT(id) DO NOTHING", params![id, withdraw, now()]).map_err(db)?;
		if fresh > 0 {
			tx.execute("INSERT OR REPLACE INTO tower_sealed (id, body) VALUES (?1, ?2)", params![id, body]).map_err(db)?;
			for (k, h) in hints.iter().enumerate() {
				tx.execute("INSERT OR IGNORE INTO tower_hint (hint, id, k) VALUES (?1, ?2, ?3)", params![h, id, k as i64]).map_err(db)?;
			}
		}
		tx.commit().map_err(db)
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

	pub fn tower_sealed_count(&self) -> Result<u64, Error> {
		self.conn.query_row("SELECT COUNT(*) FROM tower_sealed", [], |r| r.get::<_, i64>(0)).map(|n| n as u64).map_err(db)
	}

	/// A sealed deposit opened: its record and bases in its row, held from
	/// now on as any deposit is, and its body and hints dropped. A channel's
	/// deposit keeps its channel (`kept`, `{"channel": …}`) beside it, where a
	/// lock's deposit keeps its lock.
	pub fn tower_opened(&self, id: &str, leaf_id: &str, record: &[u8], bases: &str, note: &str, kept: Option<&str>) -> Result<(), Error> {
		let tx = self.conn.unchecked_transaction().map_err(db)?;
		tx.execute("UPDATE tower_deposit SET leaf_id = ?2, record = ?3, bases = ?4, state = 'held', note = ?5, updated_at = ?6 WHERE id = ?1",
			params![id, leaf_id, record, bases, note, now()]).map_err(db)?;
		if let Some(k) = kept {
			tx.execute("INSERT OR REPLACE INTO tower_lock (id, hash, body) VALUES (?1, '', ?2)", params![id, k]).map_err(db)?;
		}
		tx.execute("DELETE FROM tower_sealed WHERE id = ?1", params![id]).map_err(db)?;
		tx.execute("DELETE FROM tower_hint WHERE id = ?1", params![id]).map_err(db)?;
		tx.commit().map_err(db)
	}

	/// Sets a deposit's state and note, and what was broadcast for it when
	/// given.
	pub fn tower_set(&self, id: &str, state: &str, note: &str, txs: Option<&str>) -> Result<(), Error> {
		match txs {
			Some(t) => self.conn.execute("UPDATE tower_deposit SET state = ?2, note = ?3, txs = ?4, updated_at = ?5 WHERE id = ?1",
				params![id, state, note, t, now()]),
			None => self.conn.execute("UPDATE tower_deposit SET state = ?2, note = ?3, updated_at = ?4 WHERE id = ?1",
				params![id, state, note, now()]),
		}.map_err(db)?;
		Ok(())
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
		let tx = self.conn.unchecked_transaction().map_err(db)?;
		let held: Option<(String, Vec<u8>, bool)> = tx.query_row(
			"SELECT owner, record, EXISTS (SELECT 1 FROM tower_lock WHERE tower_lock.id = tower_deposit.id) FROM tower_deposit WHERE id = ?1",
			params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().map_err(db)?;
		if held.is_some_and(|(o, r, timed)| !timed || o != owner || r != record) {
			return Err(Error::Refused(format!("invalid_record: deposit {} is held as another kind of deposit, or for another key: it is \
				not replaced", id)));
		}
		let t = now();
		tx.execute("INSERT INTO tower_deposit (id, owner, leaf_id, record, bases, state, note, txs, created_at, updated_at) \
			VALUES (?1, ?2, ?3, ?4, ?5, 'held', '', '[]', ?6, ?6) ON CONFLICT(id) DO UPDATE SET bases = ?5, updated_at = ?6",
			params![id, owner, leaf_id, record, bases, t]).map_err(db)?;
		tx.execute("INSERT OR REPLACE INTO tower_lock (id, hash, body) VALUES (?1, ?2, ?3)", params![id, hash, lock]).map_err(db)?;
		tx.commit().map_err(db)?;
		Ok(())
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
		let tx = self.conn.unchecked_transaction().map_err(db)?;
		for (k, v) in entries {
			tx.execute("INSERT INTO meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2", params![k, v])
				.map_err(db)?;
		}
		tx.commit().map_err(db)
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
		self.conn.execute(
			"INSERT INTO coin (leaf_id, owner_nonce, kind, asset, value, record, salt, state, note, expiry, bases, spent_by, created_at, bound)
			 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
			params![c.leaf_id, &c.owner_nonce[..], c.kind, c.asset, c.value as i64, c.record, &c.salt[..], c.state, c.note,
				c.expiry as i64, serde_json::to_string(&c.bases).expect("strings"), c.spent_by, now(), if bound { Some(1i64) } else { None }],
		).map_err(|e| Error::Store(format!("cannot keep coin {}: {}", c.leaf_id, e)))?;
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

	/// Deletes every key of `keys` in one transaction: all of them or none.
	pub fn delete_metas(&self, keys: &[&str]) -> Result<(), Error> {
		let tx = self.conn.unchecked_transaction().map_err(db)?;
		for k in keys {
			tx.execute("DELETE FROM meta WHERE key = ?1", params![k]).map_err(db)?;
		}
		tx.commit().map_err(db)
	}

	pub fn coin_by_salt(&self, salt: &[u8; 32]) -> Result<Option<CoinRow>, Error> {
		self.conn.query_row(&format!("SELECT {} FROM coin WHERE salt = ?1", Self::COIN_COLS), params![&salt[..]], Self::coin_row)
			.optional().map_err(db)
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
		self.conn.execute("UPDATE coin SET state = ?2, note = ?3 WHERE leaf_id = ?1", params![leaf_id, state, note]).map_err(db)?;
		Ok(())
	}

	/// A coin marked spent by `by` is the wallet's again, `live`, saying why:
	/// what spent it did not happen. `false` when it was not so marked.
	pub fn unspend_coin(&self, leaf_id: &str, by: &str, note: &str) -> Result<bool, Error> {
		let n = self.conn.execute("UPDATE coin SET state = 'live', spent_by = NULL, note = ?3 WHERE leaf_id = ?1 AND state = 'spent' AND spent_by = ?2",
			params![leaf_id, by, note]).map_err(db)?;
		Ok(n == 1)
	}

	pub fn set_coin_spent(&self, leaf_id: &str, by: &str) -> Result<(), Error> {
		self.conn.execute("UPDATE coin SET state = 'spent', spent_by = ?2, note = '' WHERE leaf_id = ?1", params![leaf_id, by]).map_err(db)?;
		Ok(())
	}

	pub fn set_coin_expiry(&self, leaf_id: &str, expiry: u32) -> Result<(), Error> {
		self.conn.execute("UPDATE coin SET expiry = ?2 WHERE leaf_id = ?1", params![leaf_id, expiry as i64]).map_err(db)?;
		Ok(())
	}

	/// The txids of the rounds and boards a coin rests on.
	pub fn set_coin_bases(&self, leaf_id: &str, bases: &[String]) -> Result<(), Error> {
		self.conn.execute("UPDATE coin SET bases = ?2 WHERE leaf_id = ?1", params![leaf_id, serde_json::to_string(bases).expect("strings")])
			.map_err(db)?;
		Ok(())
	}

	pub fn set_coin_record(&self, leaf_id: &str, record: &[u8]) -> Result<(), Error> {
		self.conn.execute("UPDATE coin SET record = ?2 WHERE leaf_id = ?1", params![leaf_id, record]).map_err(db)?;
		Ok(())
	}

	// --- transactions ---

	pub fn put_tx(&self, txid: &str, raw: &[u8], role: &str) -> Result<(), Error> {
		self.conn.execute("INSERT OR IGNORE INTO tx (txid, raw, role) VALUES (?1, ?2, ?3)", params![txid, raw, role]).map_err(db)?;
		Ok(())
	}

	pub fn tx(&self, txid: &str) -> Result<Option<Vec<u8>>, Error> {
		self.conn.query_row("SELECT raw FROM tx WHERE txid = ?1", params![txid], |r| r.get(0)).optional().map_err(db)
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
		self.conn.execute("UPDATE participation SET state = ?2, preimage = COALESCE(?3, preimage), round = COALESCE(?4, round) WHERE id = ?1",
			params![id, state, preimage, round]).map_err(db)?;
		Ok(())
	}

	/// The new leaves validated for participation `id`, with their nonces
	/// and the authorisations signed for them, before its forfeits went out.
	pub fn set_participation_news(&self, id: &str, news: &str) -> Result<(), Error> {
		self.conn.execute("UPDATE participation SET news = ?2 WHERE id = ?1", params![id, news]).map_err(db)?;
		Ok(())
	}

	pub fn participation_news(&self, id: &str) -> Result<Option<String>, Error> {
		Ok(self.conn.query_row("SELECT news FROM participation WHERE id = ?1", params![id], |r| r.get::<_, Option<String>>(0))
			.optional().map_err(db)?.flatten())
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
		match f(self) {
			Ok(v) => {
				self.conn.execute_batch("COMMIT").map_err(db)?;
				Ok(v)
			},
			Err(e) => {
				let _ = self.conn.execute_batch("ROLLBACK");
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
				Err(e)
			},
		}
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
	}
}
