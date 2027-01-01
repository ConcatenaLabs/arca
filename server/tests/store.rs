//! The store against a real PostgreSQL: the schema builds from nothing, and
//! each rule the database holds refuses what breaks it.

mod common;

use common::db::TestDb;
use server::store::{LeafKind, LeafState, NewCoin, NewScript, ScriptKind};
use server::StoreError;

fn coin(n: u8, nonce: [u8; 32]) -> NewCoin {
	let script = vec![0x51, 0x20, n, n, n];
	NewCoin {
		leaf_id: [n; 32],
		kind: LeafKind::Board,
		asset: [0xaa; 32],
		value: 1_000,
		owner_key: [n; 32],
		script_pubkey: script.clone(),
		hops: 0,
		record: vec![n],
		state: LeafState::Pending,
		salt: [n; 32],
		promised_to: None,
		operator_nonce: Some(nonce),
		scripts: vec![NewScript { script_pubkey: script, kind: ScriptKind::Board }],
		maker_coin: false,
	}
}

/// The newest schema.
const SCHEMA: i32 = 64;

/// What V17 and every migration after it add, taken away again, the latest
/// first: with it, a test makes a database of an older schema from a new
/// one, as a server before V17 left it.
const UNDO_V17: &str = "DROP TABLE IF EXISTS staker_fee_accrual; DROP INDEX IF EXISTS lightning_receive_unresolved, lightning_receive_active_state, leaf_live, block_by_certified_height, board_not_credited, wallet_coin_by_asset_value, participation_active_state, round_open_state, script_sighting_mempool, tree_sighting_mempool;
	ALTER TABLE round DROP COLUMN held; ALTER TABLE lightning_send DROP COLUMN retry_seconds; ALTER TABLE lightning_receive DROP COLUMN early_preimage; DROP TABLE leaf_cursor_epoch; DROP TRIGGER leaf_served_on_leaf ON leaf; DROP TRIGGER leaf_served_on_binding ON leaf_mailbox;
	DROP TRIGGER leaf_served_on_output ON transfer_output; DROP FUNCTION leaf_served_of_leaf(); DROP FUNCTION leaf_served_of_binding();
	DROP FUNCTION leaf_served_of_output(); DROP TABLE leaf_served; DROP TABLE leaf_served_claim; DROP FUNCTION leaf_served_claim_done();
	DROP FUNCTION leaf_served_claim_all(BYTEA[]); DROP FUNCTION leaf_served_claim(BYTEA);
	ALTER TABLE leaf_mailbox DROP COLUMN bound_xid; ALTER TABLE leaf DROP COLUMN made_xid;
	DROP INDEX tx_block_by_block, block_by_anchor, nursery_tx_final, board_credited, round_final;
	DROP INDEX watched_outpoint_watched_for; ALTER TABLE participation_output DROP COLUMN vest; DROP INDEX batch_token_issued; ALTER TABLE batch DROP COLUMN collect_mtp;
	ALTER TABLE batch ADD CONSTRAINT batch_token_key UNIQUE (token);
	ALTER TABLE distribution_claim DROP COLUMN lapsed_in; ALTER TABLE participation_output DROP COLUMN claim;
	DROP TABLE reclaimed_leaf; DROP TABLE delegation;
	ALTER TABLE node_release DROP CONSTRAINT node_release_pkey; ALTER TABLE node_release ADD PRIMARY KEY (leaf_id, round_id);
	ALTER TABLE batch DROP COLUMN delegated_reclaim;
	DROP TABLE owed; DROP TABLE owed_sweep;
	ALTER TABLE batch DROP COLUMN kind;
	DROP TABLE channel_note; DROP TABLE channel_state; ALTER TABLE participation_output DROP COLUMN channel;
	DROP TABLE supervision_hold; ALTER TABLE participation_output DROP COLUMN landing;
	DROP TABLE round_mint; ALTER TABLE watched_outpoint DROP CONSTRAINT watched_outpoint_kind_check;
	ALTER TABLE watched_outpoint ADD CONSTRAINT watched_outpoint_kind_check CHECK (kind IN ('board', 'nursery', 'receive'));
	DROP TABLE order_fill; DROP TABLE resting_order_refresh; DROP TABLE resting_order; ALTER TABLE participation_output DROP COLUMN order_terms;
	DROP INDEX leaf_owner_key_key; ALTER TABLE leaf DROP COLUMN maker_coin;
	CREATE UNIQUE INDEX leaf_owner_key_key ON leaf (owner_key) WHERE state NOT IN ('lost', 'expired');
	DROP TABLE plan_step; DROP TABLE plan; DROP TABLE plan_quote; DROP TYPE plan_step_state; DROP TYPE plan_state;
	DROP TABLE distribution_claim; DROP TABLE distribution_return; DROP TABLE distribution;
	DROP TABLE round_fill; DROP TABLE participation_fill;
	ALTER TABLE mailbox_message DROP CONSTRAINT mailbox_message_notice_has_no_leaf;
	ALTER TABLE mailbox_message DROP CONSTRAINT mailbox_message_kind_check;
	ALTER TABLE mailbox_message ADD CONSTRAINT mailbox_message_kind_check CHECK (kind IN ('coin'));
	DROP TABLE lightning_receive;
	ALTER TABLE participation_output DROP COLUMN htlc;
	ALTER TABLE watched_outpoint DROP CONSTRAINT watched_outpoint_kind_check;
	ALTER TABLE watched_outpoint ADD CONSTRAINT watched_outpoint_kind_check CHECK (kind IN ('board', 'nursery'));
	DROP TABLE lightning_send;
	ALTER TABLE watcher_tx DROP CONSTRAINT watcher_tx_kind_check;
	ALTER TABLE watcher_tx ADD CONSTRAINT watcher_tx_kind_check CHECK (kind IN ('forfeit', 'issue', 'claim', 'checkpoint',
		'reassignment', 'release', 'sweep', 'reclaim', 'unroll', 'entry', 'unlock', 'offboard_reclaim'));
	DROP TABLE leaf_mailbox; DROP INDEX transfer_output_by_mailbox; DROP INDEX leaf_by_owner;
	ALTER TABLE leaf DROP COLUMN seq;";

#[tokio::test]
async fn schema_from_nothing() {
	let db = TestDb::new().await;
	assert_eq!(db.store.schema_version().await.unwrap(), SCHEMA);
	// Migrating again changes nothing.
	db.store.migrate().await.unwrap();
	let again = server::Store::connect(&db.url).await.unwrap();
	assert_eq!(again.schema_version().await.unwrap(), SCHEMA);
}

/// The planner's statistics of what schema step 53 makes are there when the
/// step is done, and the log of open items is analyzed again once a pass
/// first fills it: no pass after a move is planned on a table never
/// analyzed (`reltuples` -1) or on the empty log the step left.
#[tokio::test]
async fn the_pass_logs_are_analyzed_by_the_step_and_after_their_fill() {
	let db = TestDb::new().await;
	let (c, conn) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move {
		let _ = conn.await;
	});
	let tuples = |t: &'static str| {
		let c = &c;
		async move { c.query_one("SELECT reltuples::float8 FROM pg_class WHERE relname = $1", &[&t]).await.unwrap().get::<_, f64>(0) }
	};
	for t in ["watch_touch", "tx_unblocked", "watch_cursor", "pass_open"] {
		assert!(tuples(t).await >= 0.0, "{} analyzed by the step ({})", t, tuples(t).await);
	}
	// An item logged before the first fill (of another pass than the one
	// filled): the analysis after the fill counts it.
	c.batch_execute("INSERT INTO pass_open (pass, k) VALUES ('flight', '\\x01')").await.unwrap();
	assert_eq!(tuples("pass_open").await, 0.0, "as the step left it");
	db.store.keep_open(&[server::store::open::Pass::Sighting]).await.unwrap();
	assert_eq!(tuples("pass_open").await, 1.0, "analyzed after the fill");
}

/// A database of schema 16 moves to 17 in place: every leaf it holds is
/// numbered for `leaf_data`'s cursor, in the order the leaves lie, and no
/// leaf is bound to a mailbox key.
#[tokio::test]
async fn a_schema_16_database_moves_in_place_numbering_its_leaves() {
	let db = TestDb::new().await;
	let (client, conn) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move {
		let _ = conn.await;
	});
	client.batch_execute(&format!("{} DELETE FROM arca_schema WHERE version >= 17;", UNDO_V17)).await.unwrap();
	assert_eq!(db.store.schema_version().await.unwrap(), 16);
	let s = &db.store;
	for n in 1..=3u8 {
		let c = coin(n, [n; 32]);
		client.execute(
			"INSERT INTO arca_script (script_pubkey, kind, leaf_id) VALUES ($1, 'board', $2)",
			&[&c.script_pubkey, &&c.leaf_id[..]],
		).await.unwrap();
		client.execute(
			"INSERT INTO leaf (leaf_id, kind, asset, value, owner_key, script_pubkey, hops, record, state, spent_by)
			 VALUES ($1, 'board', $2, $3, $4, $5, 0, $6, 'pending', NULL)",
			&[&&c.leaf_id[..], &&c.asset[..], &(c.value as i64), &&c.owner_key[..], &c.script_pubkey, &c.record],
		).await.unwrap();
	}
	s.migrate().await.unwrap();
	assert_eq!(s.schema_version().await.unwrap(), SCHEMA);
	let rows = client.query("SELECT seq FROM leaf ORDER BY seq", &[]).await.unwrap();
	let seqs: Vec<i64> = rows.iter().map(|r| r.get(0)).collect();
	assert_eq!(seqs.len(), 3, "every leaf numbered");
	assert!(seqs.windows(2).all(|w| w[0] < w[1]), "each number its own: {:?}", seqs);
	let bound: i64 = client.query_one("SELECT count(*) FROM leaf_mailbox", &[]).await.unwrap().get(0);
	assert_eq!(bound, 0);
	// A leaf the server learns of after the move is numbered after them.
	let nonce = s.issue_nonce().await.unwrap();
	s.insert_coins(&[coin(4, nonce)]).await.unwrap();
	let last: i64 = client.query_one("SELECT seq FROM leaf WHERE leaf_id = $1", &[&&[4u8; 32][..]]).await.unwrap().get(0);
	assert!(last > *seqs.last().unwrap(), "{} after {:?}", last, seqs);
	println!("schema 16 -> 17: the leaves numbered {:?}, the next {}", seqs, last);
}

/// The keepers are pinned once: the first set the server reads stays, and a
/// pin of another set returns the first. A database of schema 15 moves to
/// the newest with no set pinned, pinned at the server's next start.
#[tokio::test]
async fn the_keepers_are_pinned_once() {
	let db = TestDb::new().await;
	let (client, conn) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move {
		let _ = conn.await;
	});
	client.batch_execute(&format!("{} DROP TABLE keepers_pinned; DELETE FROM arca_schema WHERE version >= 16;", UNDO_V17)).await.unwrap();
	assert_eq!(db.store.schema_version().await.unwrap(), 15);
	db.store.migrate().await.unwrap();
	assert_eq!(db.store.schema_version().await.unwrap(), SCHEMA);
	assert_eq!(db.store.pinned_keepers().await.unwrap(), None, "nothing pinned before the server reads its signer");
	let k = vec!["aa".repeat(32), "bb".repeat(32)];
	assert_eq!(db.store.pin_keepers(&k, 2).await.unwrap(), (k.clone(), 2));
	assert_eq!(db.store.pin_keepers(&[], 0).await.unwrap(), (k.clone(), 2), "the first set stays");
	assert_eq!(db.store.pinned_keepers().await.unwrap(), Some((k, 2)));
	let none = TestDb::new().await;
	assert_eq!(none.store.pin_keepers(&[], 0).await.unwrap(), (vec![], 0), "an operator with no keeper pins none");
}

/// A database of schema 13 moves to the newest in place: the table of the
/// keepers' acknowledgements is made, empty, and what the database held
/// stays.
#[tokio::test]
async fn a_schema_13_database_moves_in_place_to_keep_the_keepers_acks() {
	let db = TestDb::new().await;
	let (client, conn) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move {
		let _ = conn.await;
	});
	client.batch_execute(&format!("{} DROP TABLE record_head_ack; DROP TABLE round_rerun; DROP TABLE keepers_pinned; \
		DELETE FROM arca_schema WHERE version >= 14;", UNDO_V17)).await.unwrap();
	assert_eq!(db.store.schema_version().await.unwrap(), 13);
	db.store.set_signer_head_signed(3, &[3; 32], None).await.unwrap();
	db.store.migrate().await.unwrap();
	assert_eq!(db.store.schema_version().await.unwrap(), SCHEMA);
	assert_eq!(db.store.signer_head().await.unwrap(), Some((3, [3; 32])), "what the database held stays");
	assert!(db.store.head_acks(3, &[3; 32]).await.unwrap().is_empty());
	let ack = server::keeper::WireAck { key: "11".repeat(32), nonce: "22".repeat(32), signature: "33".repeat(64) };
	db.store.put_head_acks(3, &[3; 32], std::slice::from_ref(&ack)).await.unwrap();
	db.store.put_head_acks(3, &[3; 32], std::slice::from_ref(&ack)).await.unwrap();
	assert_eq!(db.store.head_acks(3, &[3; 32]).await.unwrap(), vec![ack], "kept once");
	println!("schema 13 -> {}: the keepers' acknowledgements kept by head", SCHEMA);
}

/// A database of schema 12, with a participation running again
/// forfeit-first, moves to the newest in place: the participation is an ordinary
/// re-run, pending, with no reason to be void, and the table of the coins
/// that keep re-runs apart from their lost rounds is there, empty.
#[tokio::test]
async fn a_schema_12_database_with_a_forfeit_first_run_moves_in_place() {
	let db = TestDb::new().await;
	let (client, conn) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move {
		let _ = conn.await;
	});
	// Schema 12 as a server before it left it.
	client.batch_execute(&format!(
		"{} ALTER TABLE participation ADD COLUMN forfeit_first BOOLEAN NOT NULL DEFAULT false;
		 ALTER TABLE participation DROP COLUMN void_reason;
		 ALTER TABLE watcher_tx DROP COLUMN round_id;
		 DROP TABLE record_head_ack;
		 DROP TABLE round_rerun;
		 DROP TABLE keepers_pinned;
		 DELETE FROM arca_schema WHERE version >= 13;", UNDO_V17
	)).await.unwrap();
	assert_eq!(db.store.schema_version().await.unwrap(), 12);
	let id = [7u8; 32];
	client.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, attempt, state, forfeit_first, refund_delay_units)
		 VALUES ($1, $2, $3, 1, 'pending', true, 338)",
		&[&&id[..], &&[8u8; 32][..], &&[9u8; 32][..]],
	).await.unwrap();
	db.store.migrate().await.unwrap();
	assert_eq!(db.store.schema_version().await.unwrap(), SCHEMA);
	let p = db.store.participation(&id).await.unwrap().unwrap();
	assert_eq!((p.state, p.attempt, p.void_reason.clone()), (server::store::ParticipationState::Pending, 1, None));
	println!("schema 12 -> {}: the forfeit-first run is now {:?} at attempt {}, void_reason {:?}", SCHEMA, p.state, p.attempt, p.void_reason);
	let ties: i64 = client.query_one("SELECT count(*) FROM round_rerun", &[]).await.unwrap().get(0);
	assert_eq!(ties, 0);
	let cols: Vec<String> = client.query("SELECT column_name FROM information_schema.columns WHERE table_name = 'participation'", &[])
		.await.unwrap().iter().map(|r| r.get(0)).collect();
	assert!(!cols.contains(&"forfeit_first".to_string()) && cols.contains(&"void_reason".to_string()));
}

#[tokio::test]
async fn nonce_is_taken_once() {
	let db = TestDb::new().await;
	let s = &db.store;
	let n1 = s.issue_nonce().await.unwrap();
	let n2 = s.issue_nonce().await.unwrap();
	assert_ne!(n1, n2);

	s.insert_coins(&[coin(1, n1)]).await.unwrap();
	// The same nonce for another leaf.
	let e = s.insert_coins(&[coin(2, n1)]).await.unwrap_err();
	assert!(matches!(e, StoreError::NonceUsed), "{:?}", e);
	// A nonce the server never issued.
	let e = s.insert_coins(&[coin(3, [7; 32])]).await.unwrap_err();
	assert!(matches!(e, StoreError::NonceUnknown), "{:?}", e);
	// Nothing of a refused coin was written: its scripts are free and n2
	// still is.
	assert!(s.leaf(&[2; 32]).await.unwrap().is_none());
	assert!(s.arca_script(&[0x51, 0x20, 2, 2, 2]).await.unwrap().is_none());
	s.insert_coins(&[coin(2, n2)]).await.unwrap();
}

#[tokio::test]
async fn script_and_key_are_unique() {
	let db = TestDb::new().await;
	let s = &db.store;
	let n1 = s.issue_nonce().await.unwrap();
	s.insert_coins(&[coin(1, n1)]).await.unwrap();

	// Another leaf paying the same script.
	let mut c = coin(2, s.issue_nonce().await.unwrap());
	c.scripts[0].script_pubkey = vec![0x51, 0x20, 1, 1, 1];
	c.script_pubkey = c.scripts[0].script_pubkey.clone();
	let e = s.insert_coins(&[c]).await.unwrap_err();
	assert!(matches!(e, StoreError::ScriptReused), "{:?}", e);

	// Another leaf of the same key.
	let mut c = coin(3, s.issue_nonce().await.unwrap());
	c.owner_key = [1; 32];
	let e = s.insert_coins(&[c]).await.unwrap_err();
	assert!(matches!(e, StoreError::KeyReused), "{:?}", e);

	// The same leaf id twice.
	let mut c = coin(4, s.issue_nonce().await.unwrap());
	c.leaf_id = [1; 32];
	let e = s.insert_coins(&[c]).await.unwrap_err();
	assert!(matches!(e, StoreError::LeafExists(_)), "{:?}", e);

	// Two coins in one call are written together or not at all: the second
	// reuses the first's script, so neither is written.
	let a = coin(5, s.issue_nonce().await.unwrap());
	let mut b = coin(6, s.issue_nonce().await.unwrap());
	b.scripts.push(NewScript { script_pubkey: a.script_pubkey.clone(), kind: ScriptKind::Checkpoint });
	let e = s.insert_coins(&[a, b]).await.unwrap_err();
	assert!(matches!(e, StoreError::ScriptReused), "{:?}", e);
	assert!(s.leaf(&[5; 32]).await.unwrap().is_none());

	let row = s.leaf(&[1; 32]).await.unwrap().unwrap();
	assert_eq!(row.kind, LeafKind::Board);
	assert_eq!(row.state, LeafState::Pending);
	assert_eq!(row.value, 1_000);
	assert_eq!(s.leaves_by_owner(&[1; 32]).await.unwrap(), vec![row]);
	assert_eq!(s.arca_script(&[0x51, 0x20, 1, 1, 1]).await.unwrap(), Some((ScriptKind::Board, [1; 32])));
}

/// A leaf salt is taken once, whatever the leaf (D44): a second leaf under a
/// salt the server knows is refused, and nothing of it is written.
#[tokio::test]
async fn salt_is_unique() {
	let db = TestDb::new().await;
	let s = &db.store;
	s.insert_coins(&[coin(1, s.issue_nonce().await.unwrap())]).await.unwrap();
	assert_eq!(s.known_salts(&[[1; 32], [2; 32]]).await.unwrap(), vec![[1; 32]]);

	// Another leaf, its own key, script and id, under the first one's salt.
	let mut c = coin(2, s.issue_nonce().await.unwrap());
	c.salt = [1; 32];
	let e = s.insert_coins(&[c]).await.unwrap_err();
	assert!(matches!(&e, StoreError::SaltReused(h) if *h == "01".repeat(32)), "{:?}", e);
	assert!(s.leaf(&[2; 32]).await.unwrap().is_none());
	assert!(s.arca_script(&[0x51, 0x20, 2, 2, 2]).await.unwrap().is_none());

	// A leaf of a batch may take only the salt promised to its own
	// participation; a promise of another's is no use to it.
	let mut c = coin(3, s.issue_nonce().await.unwrap());
	c.salt = [1; 32];
	c.promised_to = Some([9; 32]);
	let e = s.insert_coins(&[c]).await.unwrap_err();
	assert!(matches!(e, StoreError::SaltReused(_)), "{:?}", e);

	// Two coins in one call under one salt: neither is written.
	let a = coin(4, s.issue_nonce().await.unwrap());
	let mut b = coin(5, s.issue_nonce().await.unwrap());
	b.salt = a.salt;
	let e = s.insert_coins(&[a, b]).await.unwrap_err();
	assert!(matches!(e, StoreError::SaltReused(_)), "{:?}", e);
	assert!(s.leaf(&[4; 32]).await.unwrap().is_none());
	assert!(s.known_salts(&[[4; 32]]).await.unwrap().is_empty());
}

#[tokio::test]
async fn mailbox_by_cursor() {
	let db = TestDb::new().await;
	let s = &db.store;
	s.insert_coins(&[coin(1, s.issue_nonce().await.unwrap()), coin(2, s.issue_nonce().await.unwrap())]).await.unwrap();
	let c1 = s.mailbox_post(&[9; 32], &[1; 32], b"one").await.unwrap();
	let _other = s.mailbox_post(&[8; 32], &[2; 32], b"elsewhere").await.unwrap();
	let c2 = s.mailbox_post(&[9; 32], &[2; 32], b"two").await.unwrap();
	let all = s.mailbox_read(&[9; 32], 0, 10, false).await.unwrap();
	assert_eq!(all.iter().map(|m| m.payload.clone()).collect::<Vec<_>>(), vec![b"one".to_vec(), b"two".to_vec()]);
	assert_eq!(all[0].cursor, c1);
	let rest = s.mailbox_read(&[9; 32], c1, 10, false).await.unwrap();
	assert_eq!(rest.len(), 1);
	assert_eq!(rest[0].cursor, c2);
	assert_eq!(rest[0].leaf_id, Some([2; 32]));
	assert!(s.mailbox_read(&[9; 32], c2, 10, false).await.unwrap().is_empty());
	assert_eq!(s.mailbox_read(&[9; 32], 0, 1, false).await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_challenge_is_checked_and_stored_nowhere() {
	use server::auth::{check_challenge, issue_challenge, ChallengeError};
	let db = TestDb::new().await;
	let (client, conn) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(conn);
	let tables: i64 = client.query_one("SELECT count(*) FROM information_schema.tables WHERE table_name = 'auth_challenge'", &[])
		.await.unwrap().get(0);
	assert_eq!(tables, 0, "the schema keeps no challenge");
	let key = [5u8; 32];
	let c = issue_challenge(&key, 1_800_000_000, [3; 12]);
	assert_eq!(check_challenge(&key, &c, 1_800_000_060, 120), Ok(()));
	assert_eq!(check_challenge(&key, &[1; 32], 1_800_000_060, 120), Err(ChallengeError::Unknown));
	assert_eq!(check_challenge(&key, &c, 1_800_000_121, 120), Err(ChallengeError::Expired));
}

/// `Store::in_flight_slots_of(&asset)` matches `Store::in_flight_slots()`
/// filtered by `asset`, and summing `slot.value` once per unique `slot.given`
/// matches `Store::in_flight()`, including multi-slot given coins, multi-asset
/// rounds, swept batches and collected no-sweep batch leaves.
#[tokio::test]
async fn in_flight_slots_of_matches_unfiltered_and_totals() {
	use std::collections::{BTreeMap, BTreeSet};
	use server::store::InFlightSlot;

	let db = TestDb::new().await;
	let s = &db.store;
	let (client, conn) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move {
		let _ = conn.await;
	});

	let asset_a = [0xa1u8; 32];
	let asset_b = [0xb2u8; 32];
	let asset_c = [0xc3u8; 32];

	// Round 1 (final): holds batches for asset A and asset B, plus one swept
	// batch of asset A and one no-sweep collected batch of asset B.
	let r1: i64 = client.query_one(
		"INSERT INTO round (txid, tx, state, fee_asset, fee, created_mtp)
		 VALUES ($1, $2, 'final', $3, 1000, 1000) RETURNING round_id",
		&[&&[0x10u8; 32][..], &&[1u8][..], &&asset_a[..]],
	).await.unwrap().get(0);

	// Participation that originally received Round 1's batch leaves.
	let p0 = [0x20u8; 32];
	client.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, attempt, round_id, state, refund_delay_units)
		 VALUES ($1, $2, $3, 0, $4, 'released', 338)",
		&[&&p0[..], &&[0x21u8; 32][..], &&[0x22u8; 32][..], &r1],
	).await.unwrap();

	let insert_batch = |vout: i32, asset: [u8; 32], value: i64, token: [u8; 32], collect_mtp: Option<i64>| {
		let client = &client;
		async move {
			client.execute(
				"INSERT INTO batch (round_id, vout, asset, value, token, token_vout, issuer_txid, issuer_vout,
				                    schedule, burn, radix, reserve_kind, reserve_a, reserve_b, min_leaf, collect_mtp)
				 VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8, false, 4, 'fixed', 10, 10, 100, $9)",
				&[&r1, &vout, &&asset[..], &value, &&token[..], &(vout + 10), &&[0x30u8; 32][..], &&[0u8][..], &collect_mtp],
			).await.unwrap();
		}
	};
	let token_swept = [0x42u8; 32];
	insert_batch(0, asset_a, 300, [0x40u8; 32], None).await;
	insert_batch(1, asset_b, 700, [0x41u8; 32], None).await;
	insert_batch(2, asset_a, 500, token_swept, None).await;
	insert_batch(3, asset_b, 600, [0x43u8; 32], Some(100)).await;

	let make_leaf = |n: u8, asset: [u8; 32], value: u64, kind: LeafKind, nonce: Option<[u8; 32]>| -> NewCoin {
		let script = vec![0x51, 0x20, n, n, n];
		NewCoin {
			leaf_id: [n; 32],
			kind,
			asset,
			value,
			owner_key: [n; 32],
			script_pubkey: script.clone(),
			hops: 0,
			record: vec![n; 8],
			state: LeafState::Live,
			salt: [n; 32],
			promised_to: None,
			operator_nonce: nonce,
			scripts: vec![NewScript { script_pubkey: script, kind: ScriptKind::Leaf }],
			maker_coin: false,
		}
	};

	let insert_batch_leaf = |n: u8, asset: [u8; 32], value: u64, vout: i32, idx: i32| {
		let client = &client;
		async move {
			let nonce = s.issue_nonce().await.unwrap();
			s.insert_coins(&[make_leaf(n, asset, value, LeafKind::Batch, Some(nonce))]).await.unwrap();
			client.execute(
				"INSERT INTO batch_leaf (leaf_id, round_id, vout, idx, participation_id, output_idx, attempt,
				                         template, owner_key, owner_nonce, operator_nonce, exit_delay_units,
				                         value, unlock_hash, record)
				 VALUES ($1, $2, $3, $4, $5, $6, 0, 'vtxo-2', $7, $8, $9, 10, $10, $11, $12)",
				&[&&[n; 32][..], &r1, &vout, &idx, &&p0[..], &(idx as i16), &&[n; 32][..], &&[n; 32][..],
				  &&nonce[..], &(value as i64), &&[n; 32][..], &&vec![n; 8][..]],
			).await.unwrap();
		}
	};

	// Asset A: two live leaves (1, 2) merged into transfer leaf (7), plus one swept leaf (3).
	insert_batch_leaf(1, asset_a, 100, 0, 0).await;
	insert_batch_leaf(2, asset_a, 200, 0, 1).await;
	insert_batch_leaf(3, asset_a, 500, 2, 0).await;
	// Asset B: two live leaves (4, 5), plus one collected no-sweep leaf (6).
	insert_batch_leaf(4, asset_b, 300, 1, 0).await;
	insert_batch_leaf(5, asset_b, 400, 1, 1).await;
	insert_batch_leaf(6, asset_b, 600, 3, 0).await;

	// Mark batch (r1, 2) swept and leaf 6 collected (forfeit final on collect_mtp batch).
	let sweep_txid = [0x50u8; 32];
	client.execute("INSERT INTO nursery_tx (txid, tx, kind, state) VALUES ($1, $2, 'watcher', 'final')",
		&[&&sweep_txid[..], &&[1u8][..]]).await.unwrap();
	client.execute("INSERT INTO watcher_tx (txid, kind, subject, detail) VALUES ($1, 'sweep', $2, 'swept')",
		&[&&sweep_txid[..], &&token_swept[..]]).await.unwrap();

	let forfeit_txid = [0x51u8; 32];
	client.execute("INSERT INTO nursery_tx (txid, tx, kind, state) VALUES ($1, $2, 'watcher', 'final')",
		&[&&forfeit_txid[..], &&[1u8][..]]).await.unwrap();
	client.execute("INSERT INTO watcher_tx (txid, kind, subject, detail) VALUES ($1, 'forfeit', $2, 'collected')",
		&[&&forfeit_txid[..], &&[6u8; 32][..]]).await.unwrap();

	// Transfer merging batch leaves 1 and 2 into leaf 7 (a multi-slot given coin of asset A).
	s.insert_coins(&[make_leaf(7, asset_a, 300, LeafKind::Transfer, None)]).await.unwrap();
	let tx_id = [0x60u8; 32];
	let sig = [0u8; 64];
	client.execute("INSERT INTO transfer (transfer_id, request_hash, state) VALUES ($1, $2, 'signed')",
		&[&&tx_id[..], &&[0x61u8; 32][..]]).await.unwrap();
	client.execute(
		"INSERT INTO transfer_input (transfer_id, idx, leaf_id, checkpoint_value, checkpoint_owner_sig, reassignment_owner_sig)
		 VALUES ($1, 0, $2, 100, $3, $3), ($1, 1, $4, 200, $3, $3)",
		&[&&tx_id[..], &&[1u8; 32][..], &&sig[..], &&[2u8; 32][..]],
	).await.unwrap();
	client.execute("INSERT INTO transfer_output (transfer_id, idx, leaf_id, mailbox_key) VALUES ($1, 0, $2, $3)",
		&[&&tx_id[..], &&[7u8; 32][..], &&[0x62u8; 32][..]]).await.unwrap();

	// Round 2 (built / held): multi-asset participations giving up leaf 7 (2 slots in A),
	// leaf 3 (swept in A -> excluded), leaf 4 (1 slot in B), leaf 5 (1 slot in B),
	// and leaf 6 (collected in B -> excluded).
	let r2: i64 = client.query_one(
		"INSERT INTO round (txid, tx, state, fee_asset, fee, created_mtp)
		 VALUES ($1, $2, 'built', $3, 1000, 2000) RETURNING round_id",
		&[&&[0x11u8; 32][..], &&[2u8][..], &&asset_a[..]],
	).await.unwrap().get(0);

	let p1 = [0x70u8; 32];
	let p2 = [0x71u8; 32];
	client.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, attempt, round_id, state, refund_delay_units)
		 VALUES ($1, $2, $3, 0, $4, 'issued', 338), ($5, $6, $7, 0, $4, 'released', 338)",
		&[&&p1[..], &&[0x72u8; 32][..], &&[0x73u8; 32][..], &r2, &&p2[..], &&[0x74u8; 32][..], &&[0x75u8; 32][..]],
	).await.unwrap();

	client.execute(
		"INSERT INTO participation_input (participation_id, idx, leaf_id, active, asset, value, margin, attestation)
		 VALUES ($1, 0, $2, true, $3, 300, 10, $9),
		        ($1, 1, $4, true, $3, 500, 10, $9),
		        ($1, 2, $5, true, $6, 300, 10, $9),
		        ($7, 0, $8, true, $6, 400, 10, $9),
		        ($7, 1, $10, true, $6, 600, 10, $9)",
		&[&&p1[..], &&[7u8; 32][..], &&asset_a[..], &&[3u8; 32][..], &&[4u8; 32][..], &&asset_b[..],
		  &&p2[..], &&[5u8; 32][..], &&sig[..], &&[6u8; 32][..]],
	).await.unwrap();

	let key = |slot: &InFlightSlot| (slot.given, slot.asset, slot.value, slot.leaf_id, slot.round_id, slot.vout, slot.record.clone());
	let sorted = |slots: &[InFlightSlot]| {
		let mut out: Vec<_> = slots.iter().map(key).collect();
		out.sort();
		out
	};

	let all_slots = s.in_flight_slots().await.unwrap();
	let slots_a = s.in_flight_slots_of(&asset_a).await.unwrap();
	let slots_b = s.in_flight_slots_of(&asset_b).await.unwrap();
	let slots_c = s.in_flight_slots_of(&asset_c).await.unwrap();

	for (asset, got) in [(asset_a, &slots_a), (asset_b, &slots_b), (asset_c, &slots_c)] {
		let expected: Vec<InFlightSlot> = all_slots.iter().filter(|slot| slot.asset == asset).cloned().collect();
		assert_eq!(sorted(got), sorted(&expected), "in_flight_slots_of must match filtered in_flight_slots");
	}

	// Leaf 7 expands to both of its ancestor batch leaves (1 and 2); swept leaf 3 is absent.
	assert_eq!(slots_a.len(), 2);
	assert!(slots_a.iter().all(|slot| slot.given == [7u8; 32] && slot.value == 300));
	let leaves_a: BTreeSet<[u8; 32]> = slots_a.iter().map(|slot| slot.leaf_id).collect();
	assert_eq!(leaves_a, BTreeSet::from([[1u8; 32], [2u8; 32]]));

	// Leaves 4 and 5 are held; collected leaf 6 is absent.
	assert_eq!(slots_b.len(), 2);
	let leaves_b: BTreeSet<[u8; 32]> = slots_b.iter().map(|slot| slot.leaf_id).collect();
	assert_eq!(leaves_b, BTreeSet::from([[4u8; 32], [5u8; 32]]));
	assert!(slots_c.is_empty());

	// Summing slot.value once per unique slot.given must match Store::in_flight()
	// (300 for asset A, never double-counted as 600; 700 for asset B).
	let mut derived: BTreeMap<[u8; 32], u64> = BTreeMap::new();
	let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
	for slot in &all_slots {
		if seen.insert(slot.given) {
			*derived.entry(slot.asset).or_default() += slot.value;
		}
	}
	let expected_totals = BTreeMap::from([(asset_a, 300), (asset_b, 700)]);
	assert_eq!(derived, expected_totals);
	assert_eq!(s.in_flight().await.unwrap(), derived);
}

/// #695: a second writer must not allocate a cursor while an earlier
/// message for the same mailbox is still invisible.
#[tokio::test]
async fn mailbox_cursor_follows_commit_order() {
	use std::time::Duration;
	let db = TestDb::new().await;
	let mailbox = [42u8; 32];
	let leaf = [43u8; 32];
	let (mut client, connection) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { connection.await.unwrap(); });
	let t = client.transaction().await.unwrap();
	let hash = arca_covenant::script::sha256(&mailbox);
	let key = i32::from_be_bytes(hash[..4].try_into().unwrap());
	t.execute("SELECT pg_advisory_xact_lock($1, $2)", &[&0x4D42_4F58i32, &key]).await.unwrap();
	let first: i64 = t.query_one(
		"INSERT INTO mailbox_message (mailbox_key, kind, leaf_id, payload) VALUES ($1, 'pending', NULL, $2) RETURNING cursor",
		&[&&mailbox[..], &&b"{}"[..]],
	).await.unwrap().get(0);
	let later = db.store.post_notice_once(&mailbox, &leaf, b"{}");
	tokio::pin!(later);
	assert!(tokio::time::timeout(Duration::from_millis(200), &mut later).await.is_err());
	assert!(db.store.mailbox_read(&mailbox, 0, 10, true).await.unwrap().is_empty());
	t.commit().await.unwrap();
	let visible = db.store.mailbox_read(&mailbox, 0, 10, true).await.unwrap();
	assert_eq!(visible[0].cursor, first);
	assert!(tokio::time::timeout(Duration::from_secs(5), &mut later).await.unwrap().unwrap());
	let next = db.store.mailbox_read(&mailbox, first, 10, true).await.unwrap();
	assert_eq!(next.len(), 1);
	assert!(next[0].cursor > first);
}

/// Sightings require an explicit output matching the watched leaf's asset and
/// value, and mempool-only sightings expire once evicted from the mempool while
/// confirmed block sightings remain.
#[tokio::test]
async fn script_sightings_require_matching_asset_and_value_and_expire_when_evicted() {
	let db = TestDb::new().await;
	let s = &db.store;
	let asset_x = [0x11u8; 32];
	let asset_y = [0x22u8; 32];
	let value = 100_000u64;
	let script = vec![0x51, 0x20, 0xaa, 0xbb];
	let mut leaf = coin(77, s.issue_nonce().await.unwrap());
	leaf.asset = asset_x;
	leaf.value = value;
	leaf.script_pubkey = script.clone();
	leaf.scripts = vec![NewScript { script_pubkey: script.clone(), kind: ScriptKind::Leaf }];
	s.insert_coins(&[leaf]).await.unwrap();

	// Dust (1 atom of X), wrong asset (100_000 of Y), and blinded (explicit: None)
	// outputs paying the leaf script must NOT record any sighting.
	let mut bad_scan = server::store::Scan::default();
	bad_scan.outputs.push(server::store::ScannedOutput {
		txid: [0x81; 32], vout: 0, script_pubkey: script.clone(), explicit: Some((asset_x, 1)),
	});
	bad_scan.outputs.push(server::store::ScannedOutput {
		txid: [0x82; 32], vout: 0, script_pubkey: script.clone(), explicit: Some((asset_y, value)),
	});
	bad_scan.outputs.push(server::store::ScannedOutput {
		txid: [0x83; 32], vout: 0, script_pubkey: script.clone(), explicit: None,
	});
	let other_script = vec![0x51, 0x20, 0xcc, 0xdd];
	s.record_mempool_scan(&bad_scan).await.unwrap();
	assert!(s.sighted(&[script.clone()]).await.unwrap().is_empty(), "fake/dust/wrong-asset/blinded outputs must not create sightings");
	assert!(!s.any_script_sighted(&[]).await.unwrap());
	assert!(!s.any_script_sighted(&[script.clone(), other_script.clone()]).await.unwrap());

	// A matching explicit mempool output IS recorded, and lapses once evicted.
	let mem_txid = [0x84; 32];
	let mut mem_scan = server::store::Scan::default();
	mem_scan.outputs.push(server::store::ScannedOutput {
		txid: mem_txid, vout: 0, script_pubkey: script.clone(), explicit: Some((asset_x, value)),
	});
	s.record_mempool_scan(&mem_scan).await.unwrap();
	assert!(s.sighted(&[script.clone()]).await.unwrap().contains(&script));
	assert!(s.any_script_sighted(&[other_script.clone(), script.clone()]).await.unwrap());
	assert!(!s.any_script_sighted(&[other_script.clone()]).await.unwrap());
	// Still live in mempool -> kept.
	s.prune_mempool_sightings(&[mem_txid]).await.unwrap();
	assert!(s.sighted(&[script.clone()]).await.unwrap().contains(&script));
	// Evicted from mempool -> pruned.
	s.prune_mempool_sightings(&[]).await.unwrap();
	assert!(s.sighted(&[script.clone()]).await.unwrap().is_empty(), "evicted mempool sighting must lapse");
	assert!(!s.any_script_sighted(&[script.clone()]).await.unwrap());

	// A confirmed block sighting survives mempool pruning.
	let blk_txid = [0x85; 32];
	let mut blk_scan = server::store::Scan::default();
	blk_scan.txids.push(blk_txid);
	blk_scan.outputs.push(server::store::ScannedOutput {
		txid: blk_txid, vout: 0, script_pubkey: script.clone(), explicit: Some((asset_x, value)),
	});
	s.connect_block(&server::store::BlockRow {
		hash: [0x90; 32], height: 1, prev_hash: [0; 32], anchor_height: 1, anchor_hash: [0x91; 32], median_time: 1_800_000_000, certified: true,
	}, &blk_scan).await.unwrap();
	s.prune_mempool_sightings(&[]).await.unwrap();
	assert!(s.sighted(&[script.clone()]).await.unwrap().contains(&script), "confirmed block sighting must persist");
	assert!(s.any_script_sighted(&[other_script, script]).await.unwrap());
}

#[tokio::test]
async fn batch_pass_lookups_and_v58_indexes() {
	let db = TestDb::new().await;
	let s = &db.store;

	// V58 partial indexes are installed, valid, ready, and carry their partial predicates.
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });
	let idxs: Vec<(String, String, bool, bool, String)> = conn
		.query(
			"SELECT c.relname, t.relname, i.indisvalid, i.indisready, COALESCE(pg_get_expr(i.indpred, i.indrelid), '')
			 FROM pg_index i
			 JOIN pg_class c ON c.oid = i.indexrelid
			 JOIN pg_class t ON t.oid = i.indrelid
			 JOIN pg_namespace n ON n.oid = c.relnamespace
			 WHERE n.nspname = 'public' AND c.relname = ANY($1)
			 ORDER BY c.relname",
			&[&vec![
				"participation_active_state",
				"round_open_state",
				"script_sighting_mempool",
				"tree_sighting_mempool",
			]],
		)
		.await
		.unwrap()
		.into_iter()
		.map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
		.collect();
	assert_eq!(idxs.len(), 4);
	assert_eq!(idxs[0].0, "participation_active_state");
	assert_eq!(idxs[0].1, "participation");
	assert!(idxs[0].2 && idxs[0].3 && idxs[0].4.contains("'pending'") && idxs[0].4.contains("'issued'"));
	assert_eq!(idxs[1].0, "round_open_state");
	assert_eq!(idxs[1].1, "round");
	assert!(idxs[1].2 && idxs[1].3 && idxs[1].4.contains("<> 'final'"));
	assert_eq!(idxs[2].0, "script_sighting_mempool");
	assert_eq!(idxs[2].1, "script_sighting");
	assert!(idxs[2].2 && idxs[2].3 && idxs[2].4.contains("= 'mempool'"));
	assert_eq!(idxs[3].0, "tree_sighting_mempool");
	assert_eq!(idxs[3].1, "tree_sighting");
	assert!(idxs[3].2 && idxs[3].3 && idxs[3].4.contains("= 'mempool'"));

	// Empty-slice short-circuits return empty sets without error.
	assert!(s.nursery_txids_in_state(&[], server::store::NurseryState::Lost).await.unwrap().is_empty());
	assert!(s.rounds_held(&[]).await.unwrap().is_empty());

	// nursery_txids_in_state filters strictly by state.
	let tx_pending = [0x11u8; 32];
	let tx_final = [0x22u8; 32];
	let tx_lost = [0x33u8; 32];
	let tx_missing = [0x44u8; 32];
	for tx in [tx_pending, tx_final, tx_lost] {
		s.nursery_insert(&tx, &[1, 2, 3], "round", None, &[]).await.unwrap();
	}
	s.nursery_set_state(&tx_final, server::store::NurseryState::Final).await.unwrap();
	s.nursery_set_state(&tx_lost, server::store::NurseryState::Lost).await.unwrap();
	let all = [tx_pending, tx_final, tx_lost, tx_missing];
	let lost_set = s.nursery_txids_in_state(&all, server::store::NurseryState::Lost).await.unwrap();
	assert_eq!(lost_set.len(), 1);
	assert!(lost_set.contains(&tx_lost));
	let pending_set = s.nursery_txids_in_state(&all, server::store::NurseryState::Pending).await.unwrap();
	assert_eq!(pending_set.len(), 1);
	assert!(pending_set.contains(&tx_pending));

	// rounds_held matches round_held across plain, held=true, no-sweep batch, and round_fill rounds.
	let insert_round = |txid: [u8; 32], held: bool| {
		let conn = &conn;
		async move {
			let tx_bytes: &[u8] = &[0u8; 4];
			let fee_asset: &[u8] = &[0xaa; 32];
			let txid_ref: &[u8] = &txid;
			let r = conn.query_one(
				"INSERT INTO round (txid, tx, state, fee_asset, fee, created_mtp, held)
				 VALUES ($1, $2, 'lost', $3, 100, 1000, $4) RETURNING round_id",
				&[&txid_ref, &tx_bytes, &fee_asset, &held],
			).await.unwrap();
			r.get::<_, i64>(0)
		}
	};
	let r_plain = insert_round([0x51; 32], false).await;
	let r_held = insert_round([0x52; 32], true).await;
	let r_nosweep = insert_round([0x53; 32], false).await;
	let r_fill = insert_round([0x54; 32], false).await;
	let nosweep_tok = arca_covenant::clock::no_sweep_token().into_inner().to_byte_array();
	let tok_ref: &[u8] = &nosweep_tok;
	let asset_bytes: &[u8] = &[0xaa; 32];
	let issuer_bytes: &[u8] = &[0x53; 32];
	let sched_bytes: &[u8] = &[1u8];
	conn.execute(
		"INSERT INTO batch (round_id, vout, asset, value, token, token_vout, issuer_txid, issuer_vout, schedule, burn, radix, reserve_kind, reserve_a, reserve_b, min_leaf)
		 VALUES ($1, 0, $2, 1000, $3, 1, $4, 0, $5, false, 4, 'fixed', 0, 0, 1)",
		&[&r_nosweep, &asset_bytes, &tok_ref, &issuer_bytes, &sched_bytes],
	).await.unwrap();
	let part_id: &[u8] = &[0x61; 32];
	let unlock_hash: &[u8] = &[0x62; 32];
	let preimage: &[u8] = &[0x63; 32];
	conn.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, state, refund_delay_units)
		 VALUES ($1, $2, $3, 'pending', 10)",
		&[&part_id, &unlock_hash, &preimage],
	).await.unwrap();
	conn.execute(
		"INSERT INTO round_fill (round_id, k, participation_id, attempt) VALUES ($1, 0, $2, 0)",
		&[&r_fill, &part_id],
	).await.unwrap();

	let held_set = s.rounds_held(&[r_plain, r_held, r_nosweep, r_fill, 999_999]).await.unwrap();
	assert!(!held_set.contains(&r_plain));
	assert!(held_set.contains(&r_held));
	assert!(held_set.contains(&r_nosweep));
	assert!(held_set.contains(&r_fill));
	assert_eq!(held_set.len(), 3);
	for rid in [r_plain, r_held, r_nosweep, r_fill, 999_999] {
		assert_eq!(held_set.contains(&rid), s.round_held(rid).await.unwrap());
	}
}

#[tokio::test]
async fn wallet_scoped_queries_and_v59_index() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	// Verify V59 partial index on wallet_coin exists and is valid.
	let idx = conn.query_one(
		"SELECT c.relname, t.relname, i.indisvalid, i.indisready, COALESCE(pg_get_expr(i.indpred, i.indrelid), '')
		 FROM pg_index i
		 JOIN pg_class c ON c.oid = i.indexrelid
		 JOIN pg_class t ON t.oid = i.indrelid
		 JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = 'public' AND c.relname = 'wallet_coin_by_asset_value'",
		&[],
	).await.unwrap();
	let pred: String = idx.get(4);
	assert_eq!(idx.get::<_, String>(0), "wallet_coin_by_asset_value");
	assert_eq!(idx.get::<_, String>(1), "wallet_coin");
	assert!(idx.get::<_, bool>(2) && idx.get::<_, bool>(3));
	assert!(pred.contains("spent_by IS NULL") && pred.contains("found_in IS NOT NULL"));

	// Seed keys, a block, and coins across two assets (in-chain, pending, spent).
	let spk_a = vec![0x00, 0x14, 0x01, 0x02];
	let spk_b = vec![0x00, 0x14, 0x03, 0x04];
	s.add_wallet_key(0, 0, &spk_a).await.unwrap();
	s.add_wallet_key(1, 7, &spk_b).await.unwrap();
	let block_hash = [0x99u8; 32];
	let prev_hash = [0x00u8; 32];
	let anchor_hash = [0x88u8; 32];
	let bh_ref: &[u8] = &block_hash;
	let ph_ref: &[u8] = &prev_hash;
	let ah_ref: &[u8] = &anchor_hash;
	conn.execute(
		"INSERT INTO block (hash, height, prev_hash, anchor_height, anchor_hash, median_time, certified)
		 VALUES ($1, 1, $2, 100, $3, 1700000000, true)",
		&[&bh_ref, &ph_ref, &ah_ref],
	).await.unwrap();

	let asset_a = [0xaau8; 32];
	let asset_b = [0xbbu8; 32];
	let insert_coin = |txid: [u8; 32], vout: i32, asset: [u8; 32], val: i64, spk: Vec<u8>, in_chain: bool, spent: Option<[u8; 32]>| {
		let conn = &conn;
		async move {
			let tx_r: &[u8] = &txid;
			let a_r: &[u8] = &asset;
			let spk_r: &[u8] = &spk;
			let found: Option<&[u8]> = if in_chain { Some(bh_ref) } else { None };
			let spent_v: Option<Vec<u8>> = spent.map(|x| x.to_vec());
			conn.execute(
				"INSERT INTO wallet_coin (txid, vout, asset, value, script_pubkey, found_in, spent_by)
				 VALUES ($1, $2, $3, $4, $5, $6, $7)",
				&[&tx_r as &(dyn tokio_postgres::types::ToSql + Sync), &vout, &a_r, &val, &spk_r, &found, &spent_v],
			).await.unwrap();
		}
	};
	insert_coin([0x02; 32], 0, asset_a, 100, spk_a.clone(), true, None).await;
	insert_coin([0x01; 32], 1, asset_a, 100, spk_b.clone(), true, None).await;
	insert_coin([0x01; 32], 0, asset_a, 100, spk_a.clone(), true, None).await;
	insert_coin([0x03; 32], 0, asset_a, 500, spk_b.clone(), true, None).await;
	insert_coin([0x04; 32], 0, asset_a, 250, spk_a.clone(), false, None).await; // pending
	insert_coin([0x05; 32], 0, asset_a, 999, spk_a.clone(), true, Some([0xff; 32])).await; // spent
	insert_coin([0x10; 32], 0, asset_b, 42, spk_b.clone(), true, None).await;

	// Holdings exclude pending and spent coins.
	let holdings = s.wallet_holdings().await.unwrap();
	assert_eq!(holdings.get(&asset_a).copied(), Some(800));
	assert_eq!(holdings.get(&asset_b).copied(), Some(42));
	assert_eq!(s.wallet_holdings_of(&asset_a).await.unwrap(), 800);
	assert_eq!(s.wallet_holdings_of(&asset_b).await.unwrap(), 42);
	assert_eq!(s.wallet_holdings_of(&[0xcc; 32]).await.unwrap(), 0);

	// Unspent sum includes pending (matches wallet_coins sum) and excludes spent.
	assert_eq!(s.wallet_unspent_sum(&asset_a).await.unwrap(), 1050);

	// Scoped balance coins filter strictly by asset, spent_by IS NULL, found_in IS NOT NULL.
	assert!(s.wallet_balance_coins(Some(&[])).await.unwrap().is_empty());
	let bal_a = s.wallet_balance_coins(Some(&[asset_a])).await.unwrap();
	assert_eq!(bal_a.len(), 4);
	assert_eq!(bal_a.iter().map(|c| c.value).sum::<u64>(), 800);
	let bal_all = s.wallet_balance_coins(None).await.unwrap();
	assert_eq!(bal_all.len(), 5);

	// Largest balance coins order: (value DESC, txid DESC, vout DESC).
	let largest_bal = s.wallet_balance_coins_largest(&asset_a, 2).await.unwrap();
	assert_eq!(largest_bal.len(), 2);
	assert_eq!((largest_bal[0].value, largest_bal[0].txid), (500, [0x03; 32]));
	assert_eq!((largest_bal[1].value, largest_bal[1].txid), (100, [0x02; 32]));
	let largest_many = s.wallet_balance_coins_largest_many(&[asset_a, asset_b, asset_a], 2).await.unwrap();
	assert_eq!(largest_many.len(), 3, "duplicate asset IDs must not return duplicate coins");
	assert_eq!(largest_many.iter().filter(|c| c.asset == asset_a).map(|c| c.value).collect::<Vec<_>>(), vec![500, 100]);
	assert_eq!(largest_many.iter().filter(|c| c.asset == asset_b).map(|c| c.value).collect::<Vec<_>>(), vec![42]);
	assert!(s.wallet_balance_coins_largest_many(&[], 2).await.unwrap().is_empty());

	// wallet_coins_at_least orders by (value ASC, txid ASC, vout ASC), matching Rust byte order.
	let asc = s.wallet_coins_at_least(&asset_a, 100, 10).await.unwrap();
	let asc_keys: Vec<(u64, [u8; 32], u32, u8, u32)> = asc.iter().map(|c| (c.value, c.txid, c.vout, c.chain, c.index)).collect();
	assert_eq!(asc_keys, vec![
		(100, [0x01; 32], 0, 0, 0),
		(100, [0x01; 32], 1, 1, 7),
		(100, [0x02; 32], 0, 0, 0),
		(500, [0x03; 32], 0, 1, 7),
	]);
	let ge_200 = s.wallet_coins_at_least(&asset_a, 200, 10).await.unwrap();
	assert_eq!(ge_200.len(), 1);
	assert_eq!(ge_200[0].value, 500);
	assert!(s.wallet_coins_at_least(&asset_a, u64::MAX, 10).await.unwrap().is_empty());

	// wallet_coins_largest orders by (value DESC, txid DESC, vout DESC).
	let desc = s.wallet_coins_largest(&asset_a, 3).await.unwrap();
	let desc_keys: Vec<(u64, [u8; 32], u32)> = desc.iter().map(|c| (c.value, c.txid, c.vout)).collect();
	assert_eq!(desc_keys, vec![
		(500, [0x03; 32], 0),
		(100, [0x02; 32], 0),
		(100, [0x01; 32], 1),
	]);

	// wallet_unspent_candidates_limit respects exclusions and limit.
	let excl_a = s.wallet_unspent_candidates_limit(&[asset_a], 10).await.unwrap();
	assert_eq!(excl_a.len(), 1);
	assert_eq!(excl_a[0].asset, asset_b);
	let excl_none = s.wallet_unspent_candidates_limit(&[], 2).await.unwrap();
	assert_eq!(excl_none.len(), 2);
}

#[tokio::test]
async fn rounds_lost_actionable_and_nursery_present() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	let block_hash = [0x44u8; 32];
	let prev_hash = [0x00u8; 32];
	let anchor_hash = [0x55u8; 32];
	let bh: &[u8] = &block_hash;
	let ph: &[u8] = &prev_hash;
	let ah: &[u8] = &anchor_hash;
	conn.execute(
		"INSERT INTO block (hash, height, prev_hash, anchor_height, anchor_hash, median_time, certified)
		 VALUES ($1, 1, $2, 100, $3, 1700000000, true)",
		&[&bh, &ph, &ah],
	).await.unwrap();

	let fee_asset = [0x11u8; 32];
	let tx1 = [0xa1u8; 32];
	let tx2 = [0xa2u8; 32];
	let tx3 = [0xa3u8; 32];
	let mut ids = Vec::new();
	for (i, txid) in [tx1, tx2, tx3].into_iter().enumerate() {
		let conn_asset = [0xb0u8 + (i as u8); 32];
		let r = s.insert_round(&server::store::NewRound {
			txid,
			tx: vec![1, 2, 3],
			fee_asset,
			fee: 100,
			created_mtp: 1700000000,
			connector: (0, fee_asset, 1000, conn_asset),
			batches: vec![],
			offboards: vec![],
			participations: vec![],
			signer_head: None,
			reruns: vec![],
			fills: vec![],
			mint: None,
			held: true,
		}).await.unwrap();
		s.set_round_state(r, server::store::RoundState::Built, server::store::RoundState::Lost).await.unwrap();
		ids.push(r);
	}

	// Put tx2 into tx_block and tx1 into nursery_tx.
	s.watch_tx(&tx2, "round").await.unwrap();
	s.record_tx_block(&tx2, &block_hash).await.unwrap();
	s.nursery_insert(&tx1, &[1, 2, 3], "round", None, &[]).await.unwrap();

	// nursery_present returns only tx1.
	let present = s.nursery_present(&[tx1, tx2, tx3]).await.unwrap();
	assert_eq!(present.len(), 1);
	assert!(present.contains(&tx1));
	assert!(s.nursery_present(&[]).await.unwrap().is_empty());

	// Skipping all three still surfaces tx2 because it is in tx_block.
	let actionable = s.rounds_lost_actionable(&ids).await.unwrap();
	assert_eq!(actionable.len(), 1);
	assert_eq!(actionable[0].round_id, ids[1]);

	// Skipping only tx1 surfaces tx2 and tx3.
	let actionable2 = s.rounds_lost_actionable(&[ids[0]]).await.unwrap();
	let got: Vec<i64> = actionable2.iter().map(|r| r.round_id).collect();
	assert_eq!(got, vec![ids[1], ids[2]]);

	// Empty skip list returns all lost rounds.
	let all = s.rounds_lost_actionable(&[]).await.unwrap();
	assert_eq!(all.len(), 3);

	// rounds_with_fills returns only rounds that have at least one round_fill row.
	assert!(s.rounds_with_fills(&[]).await.unwrap().is_empty());
	assert!(s.rounds_with_fills(&ids).await.unwrap().is_empty());
	let part_id = [0xeeu8; 32];
	let unlock_hash = [0xefu8; 32];
	let preimage = [0xf0u8; 32];
	conn.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, attempt, round_id, state, refund_delay_units)
		 VALUES ($1, $2, $3, 1, $4, 'issued', 338)",
		&[&&part_id[..], &&unlock_hash[..], &&preimage[..], &ids[1]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO round_fill (round_id, k, participation_id, attempt) VALUES ($1, 0, $2, 1)",
		&[&ids[1], &&part_id[..]],
	).await.unwrap();
	let fills = s.rounds_with_fills(&ids).await.unwrap();
	assert_eq!(fills.len(), 1);
	assert!(fills.contains(&ids[1]));
}

#[tokio::test]
async fn state_queries_and_v60_board_index() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	// Verify V60 partial index on board exists and is valid/ready.
	let valid: bool = conn.query_one(
		"SELECT i.indisvalid AND i.indisready
		 FROM pg_index i
		 JOIN pg_class c ON c.oid = i.indexrelid
		 JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = 'public' AND c.relname = 'board_not_credited'",
		&[],
	).await.unwrap().get(0);
	assert!(valid, "board_not_credited must be valid and ready");

	// Verify PostgreSQL proves the partial-index predicates for the literal enum queries.
	conn.batch_execute("SET enable_seqscan = off;").await.unwrap();
	for (sql, expected_idx) in [
		(
			"EXPLAIN SELECT participation_id FROM participation WHERE state = 'pending'::participation_state ORDER BY created_at, participation_id",
			"participation_active_state",
		),
		(
			"EXPLAIN SELECT txid FROM nursery_tx WHERE state = 'pending'::nursery_state ORDER BY created_at, txid",
			"nursery_tx_not_final",
		),
		(
			"EXPLAIN SELECT leaf_id FROM board WHERE state = 'pending'::board_state ORDER BY created_at",
			"board_not_credited",
		),
		(
			"EXPLAIN SELECT round_id FROM round WHERE state = 'broadcast' ORDER BY round_id",
			"round_open_state",
		),
	] {
		let plan: String = conn.query(sql, &[]).await.unwrap()
			.iter().map(|r| r.get::<_, String>(0)).collect::<Vec<_>>().join("\n");
		assert!(plan.contains(expected_idx), "expected {expected_idx} in plan:\n{plan}");
	}

	// Exercise literal-enum state queries for nursery, board, and participation.
	let n_pend = [0xd1u8; 32];
	let n_fin = [0xd2u8; 32];
	let n_lost = [0xd3u8; 32];
	s.nursery_insert(&n_pend, &[1], "round", None, &[]).await.unwrap();
	s.nursery_insert(&n_fin, &[2], "round", None, &[]).await.unwrap();
	s.nursery_insert(&n_lost, &[3], "round", None, &[]).await.unwrap();
	s.nursery_set_state(&n_fin, server::store::NurseryState::Final).await.unwrap();
	s.nursery_set_state(&n_lost, server::store::NurseryState::Lost).await.unwrap();
	assert_eq!(s.nursery_in(server::store::NurseryState::Pending).await.unwrap().len(), 1);
	assert_eq!(s.nursery_in(server::store::NurseryState::Final).await.unwrap().len(), 1);
	assert_eq!(s.nursery_in(server::store::NurseryState::Lost).await.unwrap().len(), 1);
	let fin_set = s.nursery_txids_in_state(&[n_pend, n_fin, n_lost], server::store::NurseryState::Final).await.unwrap();
	assert_eq!(fin_set.len(), 1);
	assert!(fin_set.contains(&n_fin));

	// Exercise boards_in across all states.
	assert!(s.boards_in(server::store::BoardState::Pending).await.unwrap().is_empty());
	assert!(s.boards_in(server::store::BoardState::Credited).await.unwrap().is_empty());
	assert!(s.boards_in(server::store::BoardState::Lost).await.unwrap().is_empty());

	// Exercise participations_in and rounds_in/offboards_in across all states.
	for st in [
		server::store::ParticipationState::Pending,
		server::store::ParticipationState::Issued,
		server::store::ParticipationState::Released,
		server::store::ParticipationState::Void,
		server::store::ParticipationState::Expired,
	] {
		assert!(s.participations_in(st).await.unwrap().is_empty());
	}
	for st in [
		server::store::RoundState::Built,
		server::store::RoundState::Broadcast,
		server::store::RoundState::Final,
		server::store::RoundState::Lost,
	] {
		assert!(s.rounds_in(st).await.unwrap().is_empty());
		assert!(s.offboards_in(st).await.unwrap().is_empty());
	}
}

/// `Pass::TransferForfeit` keeps forfeited transfer leaves whose bases are
/// boards alone and prunes transfer leaves rooted in any batch leaf (pure
/// batch or mixed board+batch), keeping `pass_open` bounded to board-only
/// transfer recoveries.
#[tokio::test]
async fn transfer_forfeit_pass_prunes_batch_rooted_and_keeps_board_rooted_transfers() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, bg) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = bg.await; });

	let insert_leaf = |id: u8, kind: &'static str, spent: bool| {
		let conn = &conn;
		async move {
			let leaf_id = [id; 32];
			let mut spk = vec![0x51, 0x20];
			spk.extend_from_slice(&[id; 32]);
			let asset = [0xaau8; 32];
			let owner = [id.wrapping_add(0x40); 32];
			let script_kind = if kind == "board" { "board" } else { "leaf" };
			conn.execute(
				"INSERT INTO arca_script (script_pubkey, kind, leaf_id) VALUES ($1, $2, $3)",
				&[&spk, &script_kind, &&leaf_id[..]],
			).await.unwrap();
			let state = if spent { "spent" } else { "live" };
			let spent_by: Option<Vec<u8>> = spent.then(|| vec![0xee; 32]);
			conn.execute(
				"INSERT INTO leaf (leaf_id, kind, asset, value, owner_key, script_pubkey, hops, record, state, spent_by)
				 VALUES ($1, $2::text::leaf_kind, $3, 1000, $4, $5, 1, $6, $7::text::leaf_state, $8)",
				&[&&leaf_id[..], &kind, &&asset[..], &&owner[..], &spk, &&vec![id][..], &state, &spent_by],
			).await.unwrap();
			leaf_id
		}
	};

	let insert_transfer = |tx_byte: u8, inputs: &[[u8; 32]], out: [u8; 32]| {
		let conn = &conn;
		let inputs = inputs.to_vec();
		async move {
			let tid = [tx_byte; 32];
			let req_hash = [tx_byte.wrapping_add(1); 32];
			conn.execute(
				"INSERT INTO transfer (transfer_id, request_hash, state) VALUES ($1, $2, 'signed')",
				&[&&tid[..], &&req_hash[..]],
			).await.unwrap();
			let sig = [0x44u8; 64];
			for (idx, inp) in inputs.iter().enumerate() {
				conn.execute(
					"INSERT INTO transfer_input (transfer_id, idx, leaf_id, checkpoint_value, checkpoint_owner_sig, reassignment_owner_sig)
					 VALUES ($1, $2, $3, 1000, $4, $4)",
					&[&&tid[..], &(idx as i16), &&inp[..], &&sig[..]],
				).await.unwrap();
			}
			let mailbox = [tx_byte.wrapping_add(2); 32];
			conn.execute(
				"INSERT INTO transfer_output (transfer_id, idx, leaf_id, mailbox_key) VALUES ($1, 0::smallint, $2, $3)",
				&[&&tid[..], &&out[..], &&mailbox[..]],
			).await.unwrap();
		}
	};

	// Distinct base leaves (transfer_input.leaf_id is unique).
	let board_base = insert_leaf(0x11, "board", true).await;
	let batch_base = insert_leaf(0x12, "batch", true).await;
	let board_base2 = insert_leaf(0x13, "board", true).await;
	let batch_base2 = insert_leaf(0x14, "batch", true).await;
	// Three spent transfer leaves with forfeits:
	// 1. pure board-rooted (2 hops: board -> hop1 -> board_tf)
	let hop1 = insert_leaf(0x21, "transfer", true).await;
	let board_tf = insert_leaf(0x22, "transfer", true).await;
	insert_transfer(0x81, &[board_base], hop1).await;
	insert_transfer(0x83, &[hop1], board_tf).await;
	// 2. pure batch-rooted
	let batch_tf = insert_leaf(0x23, "transfer", true).await;
	insert_transfer(0x85, &[batch_base], batch_tf).await;
	// 3. mixed board + batch
	let mixed_tf = insert_leaf(0x24, "transfer", true).await;
	insert_transfer(0x87, &[board_base2, batch_base2], mixed_tf).await;

	// Create a minimal round + participation + forfeit for all three transfers.
	conn.execute(
		"INSERT INTO round (round_id, txid, tx, fee_asset, fee, state, created_mtp)
		 VALUES (1, $1, $2, $3, 100, 'final', 1000)",
		&[&&[0x99u8; 32][..], &&vec![1u8][..], &&[0xaau8; 32][..]],
	).await.unwrap();
	let pid = [0x77u8; 32];
	let uhash = [0x78u8; 32];
	let preimage = [0x79u8; 32];
	conn.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, round_id, state, refund_delay_units)
		 VALUES ($1, $2, $3, 1, 'released', 10)",
		&[&&pid[..], &&uhash[..], &&preimage[..]],
	).await.unwrap();
	let conn_asset = [0xbbu8; 32];
	for leaf in [board_tf, batch_tf, mixed_tf] {
		conn.execute(
			"INSERT INTO forfeit (leaf_id, round_id, participation_id, attempt, owner_sig, refund_delay_units, margin, unlock_hash, connector_asset)
			 VALUES ($1, 1, $2, 0, $3, 10, 100, $4, $5)",
			&[&&leaf[..], &&pid[..], &&[0x55u8; 64][..], &&uhash[..], &&conn_asset[..]],
		).await.unwrap();
	}

	let pass = server::store::open::Pass::TransferForfeit;
	s.keep_open(&[pass]).await.unwrap();
	let (whole, missing) = s.recount_open(pass).await.unwrap();
	assert_eq!(missing, 0, "recount must find zero missing rows");
	assert_eq!(whole, 1, "only the board-only transfer belongs in TransferForfeit");

	let coins = s.forfeited_transfer_coins().await.unwrap();
	assert_eq!(coins.len(), 1);
	assert_eq!(coins[0].0, board_tf);

	let remaining: i64 = conn.query_one(
		"SELECT count(*) FROM pass_open WHERE pass = 'transfer_forfeit'", &[],
	).await.unwrap().get(0);
	assert_eq!(remaining, 1, "batch-rooted and mixed transfers must be pruned from pass_open");
}

#[tokio::test]
async fn v61_block_certified_index_and_sighted_htlcs() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	// Verify V61 index on block (certified, height DESC) exists and is valid/ready.
	let valid: bool = conn.query_one(
		"SELECT i.indisvalid AND i.indisready
		 FROM pg_index i
		 JOIN pg_class c ON c.oid = i.indexrelid
		 JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = 'public' AND c.relname = 'block_by_certified_height'",
		&[],
	).await.unwrap().get(0);
	assert!(valid, "block_by_certified_height must be valid and ready");

	// Seed legacy certified blocks followed by explicit-finality uncertified blocks
	// and verify highest_certified / certified_at_or_above results and index plan.
	assert_eq!(s.highest_certified().await.unwrap(), None);
	let mut prev = [0u8; 32];
	for h in 1u64..=30 {
		let mut hash = [0u8; 32];
		hash[0..8].copy_from_slice(&h.to_be_bytes());
		let certified = h <= 10;
		s.connect_block(&server::store::BlockRow {
			hash, height: h, prev_hash: prev, anchor_height: h, anchor_hash: hash,
			median_time: 1_800_000_000 + h, certified,
		}, &server::store::Scan::default()).await.unwrap();
		prev = hash;
	}
	assert_eq!(s.highest_certified().await.unwrap(), Some(10));
	assert!(s.certified_at_or_above(10).await.unwrap());
	assert!(!s.certified_at_or_above(11).await.unwrap());

	conn.batch_execute("ANALYZE block; SET enable_seqscan = off;").await.unwrap();
	for sql in [
		"EXPLAIN SELECT height FROM block WHERE certified >= TRUE ORDER BY certified, height DESC LIMIT 1",
		"EXPLAIN SELECT EXISTS (SELECT 1 FROM block WHERE certified = true AND height >= 20)",
	] {
		let plan: String = conn.query(sql, &[]).await.unwrap()
			.iter().map(|r| r.get::<_, String>(0)).collect::<Vec<_>>().join("\n");
		assert!(plan.contains("block_by_certified_height"), "expected block_by_certified_height in plan:\n{plan}");
	}

	// Verify sends_paid_sighted excludes unsighted paid sends and those already
	// spent by a final watcher transaction, while re-surfacing them on demotion.
	let asset = [0x11u8; 32];
	let spk_send = vec![0x51, 0x20, 0x01, 0x02];
	let mut send_leaf = coin(91, s.issue_nonce().await.unwrap());
	send_leaf.asset = asset;
	send_leaf.value = 50_000;
	send_leaf.script_pubkey = spk_send.clone();
	send_leaf.scripts = vec![NewScript { script_pubkey: spk_send.clone(), kind: ScriptKind::Leaf }];
	let send_leaf_id = send_leaf.leaf_id;
	s.insert_coins(&[send_leaf]).await.unwrap();
	let ph = [0x44u8; 32];
	let pre = [0x45u8; 32];
	s.record_send(&server::store::SendRow {
		payment_hash: ph, asset, invoice: "ln1test".into(), amount: 50_000, fee: 0,
		transfer_id: [0x46; 32], htlc_leaf_id: send_leaf_id,
		state: server::store::SendState::Paying, preimage: None, reason: None, retry_seconds: None,
	}).await.unwrap();
	assert!(s.decide_send(&ph, Some(&pre), None).await.unwrap());
	assert!(s.sends_paid_sighted().await.unwrap().is_empty(), "unsighted paid send must be skipped");

	let sight_tx = [0x88u8; 32];
	let mut scan = server::store::Scan::default();
	scan.outputs.push(server::store::ScannedOutput {
		txid: sight_tx, vout: 0, script_pubkey: spk_send.clone(), explicit: Some((asset, 50_000)),
	});
	s.record_mempool_scan(&scan).await.unwrap();
	assert_eq!(s.sends_paid_sighted().await.unwrap().len(), 1, "sighted paid send must be returned");

	let claim_tx = [0x89u8; 32];
	s.insert_watcher_tx(&server::store::NewWatcherTx {
		txid: claim_tx, tx: vec![1, 2, 3], fee: None, kind: "htlc_claim",
		subject: send_leaf_id.to_vec(), detail: "test".into(),
		inputs: vec![(sight_tx, 0)], round: None,
	}).await.unwrap();
	assert_eq!(s.sends_paid_sighted().await.unwrap().len(), 1, "pending watcher claim must still keep send visible");
	s.nursery_set_state(&claim_tx, server::store::NurseryState::Final).await.unwrap();
	assert!(s.sends_paid_sighted().await.unwrap().is_empty(), "final watcher claim must filter out paid send");

	// A second unspent sighting for the same script still surfaces the send.
	let sight_tx2 = [0x8au8; 32];
	let mut scan2 = server::store::Scan::default();
	scan2.outputs.push(server::store::ScannedOutput {
		txid: sight_tx2, vout: 1, script_pubkey: spk_send.clone(), explicit: Some((asset, 50_000)),
	});
	s.record_mempool_scan(&scan2).await.unwrap();
	assert_eq!(s.sends_paid_sighted().await.unwrap().len(), 1, "second unspent sighting must still surface send");
	s.prune_mempool_sightings(&[sight_tx]).await.unwrap();
	assert!(s.sends_paid_sighted().await.unwrap().is_empty());

	// Demoting the final watcher claim re-surfaces the original sighting.
	s.nursery_set_state(&claim_tx, server::store::NurseryState::Pending).await.unwrap();
	assert_eq!(s.sends_paid_sighted().await.unwrap().len(), 1, "demoted watcher claim must re-surface paid send");

	// Verify receives_unclaimed_sighted covers first-output selection, record
	// presence, sighting filtering, and final/demoted refund watcher txs.
	let spk_recv = vec![0x51, 0x20, 0x03, 0x04];
	let mut recv_leaf = coin(92, s.issue_nonce().await.unwrap());
	recv_leaf.asset = asset;
	recv_leaf.value = 60_000;
	recv_leaf.script_pubkey = spk_recv.clone();
	recv_leaf.scripts = vec![NewScript { script_pubkey: spk_recv.clone(), kind: ScriptKind::Leaf }];
	let recv_leaf_id = recv_leaf.leaf_id;
	s.insert_coins(&[recv_leaf]).await.unwrap();
	conn.execute("UPDATE leaf SET record = $2 WHERE leaf_id = $1", &[&&recv_leaf_id[..], &&vec![1u8, 2, 3][..]]).await.unwrap();

	let part_id = [0x51u8; 32];
	let r_ph = [0x52u8; 32];
	let uhash = [0x53u8; 32];
	let op_nonce1 = s.issue_nonce().await.unwrap();
	conn.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, state, refund_delay_units)
		 VALUES ($1, $2, $3, 'pending', 10)",
		&[&&part_id[..], &&uhash[..], &&[0x59u8; 32][..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO participation_output (participation_id, idx, kind, asset, value, template, owner_key, owner_nonce, exit_delay_units, operator_nonce, leaf_id)
		 VALUES ($1, 0, 'leaf', $2, 60000, 'htlc-1', $3, $4, 10, $5, $6)",
		&[&&part_id[..], &&asset[..], &&[0x61u8; 32][..], &&[0x62u8; 32][..], &&op_nonce1[..], &&recv_leaf_id[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO lightning_receive (payment_hash, asset, amount, fee, invoice, expires_at, owner_key, owner_nonce, exit_delay_units, state, participation_id, timeout, htlc_expiry)
		 VALUES ($1, $2, 60000, 0, 'ln1recv', 1800003600, $3, $4, 10, 'cancelled', $5, 1800000000, 1800003600)",
		&[&&r_ph[..], &&asset[..], &&[0x61u8; 32][..], &&[0x62u8; 32][..], &&part_id[..]],
	).await.unwrap();

	// Also add a participation whose idx=0 output has NULL leaf_id and idx=1 has a
	// distinct sighted leaf; LATERAL ORDER BY idx LIMIT 1 must NOT pick idx=1.
	let spk_recv2 = vec![0x51, 0x20, 0x05, 0x06];
	let mut recv_leaf2 = coin(93, s.issue_nonce().await.unwrap());
	recv_leaf2.asset = asset;
	recv_leaf2.value = 60_000;
	recv_leaf2.script_pubkey = spk_recv2.clone();
	recv_leaf2.scripts = vec![NewScript { script_pubkey: spk_recv2.clone(), kind: ScriptKind::Leaf }];
	let recv_leaf2_id = recv_leaf2.leaf_id;
	s.insert_coins(&[recv_leaf2]).await.unwrap();
	conn.execute("UPDATE leaf SET record = $2 WHERE leaf_id = $1", &[&&recv_leaf2_id[..], &&vec![1u8, 2, 3][..]]).await.unwrap();

	let part_null0 = [0x55u8; 32];
	let r_ph2 = [0x56u8; 32];
	let op_nonce2 = s.issue_nonce().await.unwrap();
	let op_nonce3 = s.issue_nonce().await.unwrap();
	conn.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, state, refund_delay_units)
		 VALUES ($1, $2, $3, 'pending', 10)",
		&[&&part_null0[..], &&[0x57u8; 32][..], &&[0x5au8; 32][..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO participation_output (participation_id, idx, kind, asset, value, template, owner_key, owner_nonce, exit_delay_units, operator_nonce, leaf_id)
		 VALUES ($1, 0, 'leaf', $2, 60000, 'htlc-1', $3, $4, 10, $5, NULL),
		        ($1, 1, 'leaf', $2, 60000, 'htlc-1', $6, $7, 10, $8, $9)",
		&[&&part_null0[..], &&asset[..], &&[0x63u8; 32][..], &&[0x64u8; 32][..], &&op_nonce2[..], &&[0x65u8; 32][..], &&[0x66u8; 32][..], &&op_nonce3[..], &&recv_leaf2_id[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO lightning_receive (payment_hash, asset, amount, fee, invoice, expires_at, owner_key, owner_nonce, exit_delay_units, state, participation_id, timeout, htlc_expiry)
		 VALUES ($1, $2, 60000, 0, 'ln1recv2', 1800003600, $3, $4, 10, 'accepted', $5, 1800000000, 1800003600)",
		&[&&r_ph2[..], &&asset[..], &&[0x63u8; 32][..], &&[0x64u8; 32][..], &&part_null0[..]],
	).await.unwrap();

	assert!(s.receives_unclaimed_sighted().await.unwrap().is_empty(), "unsighted receive must be skipped");

	let recv_sight_tx = [0x8bu8; 32];
	let mut recv_scan = server::store::Scan::default();
	recv_scan.outputs.push(server::store::ScannedOutput {
		txid: recv_sight_tx, vout: 0, script_pubkey: spk_recv.clone(), explicit: Some((asset, 60_000)),
	});
	recv_scan.outputs.push(server::store::ScannedOutput {
		txid: recv_sight_tx, vout: 1, script_pubkey: spk_recv2.clone(), explicit: Some((asset, 60_000)),
	});
	s.record_mempool_scan(&recv_scan).await.unwrap();
	assert_eq!(s.receives_unclaimed_sighted().await.unwrap(), vec![recv_leaf_id]);

	// Empty record must be skipped.
	conn.execute("UPDATE leaf SET record = $2 WHERE leaf_id = $1", &[&&recv_leaf_id[..], &&Vec::<u8>::new()[..]]).await.unwrap();
	assert!(s.receives_unclaimed_sighted().await.unwrap().is_empty(), "empty record receive must be skipped");
	conn.execute("UPDATE leaf SET record = $2 WHERE leaf_id = $1", &[&&recv_leaf_id[..], &&vec![1u8, 2, 3][..]]).await.unwrap();

	// Final refund filters out the receive; demoting re-surfaces it.
	let refund_tx = [0x8cu8; 32];
	s.insert_watcher_tx(&server::store::NewWatcherTx {
		txid: refund_tx, tx: vec![4, 5, 6], fee: None, kind: "htlc_refund",
		subject: recv_leaf_id.to_vec(), detail: "test".into(),
		inputs: vec![(recv_sight_tx, 0)], round: None,
	}).await.unwrap();
	s.nursery_set_state(&refund_tx, server::store::NurseryState::Final).await.unwrap();
	assert!(s.receives_unclaimed_sighted().await.unwrap().is_empty(), "final watcher refund must filter out receive");
	s.nursery_set_state(&refund_tx, server::store::NurseryState::Pending).await.unwrap();
	assert_eq!(s.receives_unclaimed_sighted().await.unwrap(), vec![recv_leaf_id]);
}

#[tokio::test]
async fn v62_leaf_live_index_and_live_resting_orders() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	// Verify V62 partial index on leaf (leaf_id) WHERE state = 'live' matches exact catalog structure.
	let valid: bool = conn.query_one(
		"SELECT EXISTS (
			SELECT 1
			FROM pg_index i
			JOIN pg_class c ON c.oid = i.indexrelid
			JOIN pg_am am ON am.oid = c.relam
			WHERE i.indexrelid = to_regclass('leaf_live')
			  AND i.indrelid = to_regclass('leaf')
			  AND i.indisvalid
			  AND i.indisready
			  AND NOT i.indisunique
			  AND am.amname = 'btree'
			  AND i.indnkeyatts = 1
			  AND i.indnatts = 1
			  AND i.indexprs IS NULL
			  AND pg_get_indexdef(i.indexrelid, 1, false) = 'leaf_id'
			  AND pg_get_expr(i.indpred, i.indrelid, false) = '(state = ''live''::leaf_state)'
		)",
		&[],
	).await.unwrap().get(0);
	assert!(valid, "leaf_live must exist, be valid/ready, and match exact btree partial index spec");

	// Verify V62 migration SQL is idempotent on a valid pre-created index and rejects a mismatched one.
	const V62_SQL: &str = include_str!("../schema/V62__leaf_live_index.sql");
	conn.batch_execute("BEGIN;").await.unwrap();
	conn.batch_execute(V62_SQL).await.expect("V62 must succeed when valid leaf_live already exists");
	conn.batch_execute("ROLLBACK;").await.unwrap();

	conn.batch_execute("BEGIN; DROP INDEX leaf_live; CREATE INDEX leaf_live ON leaf (leaf_id);").await.unwrap();
	assert!(conn.batch_execute(V62_SQL).await.is_err(), "V62 must reject a non-partial leaf_live");
	conn.batch_execute("ROLLBACK;").await.unwrap();

	conn.batch_execute("BEGIN; DROP INDEX leaf_live; CREATE UNIQUE INDEX leaf_live ON leaf (leaf_id) WHERE state = 'live';").await.unwrap();
	assert!(conn.batch_execute(V62_SQL).await.is_err(), "V62 must reject a UNIQUE leaf_live");
	conn.batch_execute("ROLLBACK;").await.unwrap();

	// Seed live, partially-filled (current_leaf != order_id), spent, pending resting orders
	// plus an unrelated live non-order leaf.
	let mut c_live = coin(101, s.issue_nonce().await.unwrap());
	c_live.state = LeafState::Live;
	c_live.record = vec![0xaa, 0x01];

	let mut c_orig = coin(102, s.issue_nonce().await.unwrap());
	c_orig.state = LeafState::Live;
	c_orig.record = vec![0xbb, 0x00];

	let mut c_cur = coin(103, s.issue_nonce().await.unwrap());
	c_cur.state = LeafState::Live;
	c_cur.record = vec![0xbb, 0x02];

	let mut c_spent = coin(104, s.issue_nonce().await.unwrap());
	c_spent.state = LeafState::Live;
	c_spent.record = vec![0xcc, 0x03];

	let mut c_pending = coin(105, s.issue_nonce().await.unwrap());
	c_pending.state = LeafState::Pending;
	c_pending.record = vec![0xdd, 0x04];

	let mut c_non_order = coin(106, s.issue_nonce().await.unwrap());
	c_non_order.state = LeafState::Live;
	c_non_order.record = vec![0xee, 0x05];

	s.insert_coins(&[
		c_live.clone(), c_orig.clone(), c_cur.clone(),
		c_spent.clone(), c_pending.clone(), c_non_order.clone(),
	]).await.unwrap();
	for (lid, sb) in [(c_orig.leaf_id, [0x71u8; 32]), (c_spent.leaf_id, [0x72u8; 32])] {
		conn.execute(
			"UPDATE leaf SET state = 'spent', spent_by = $2 WHERE leaf_id = $1",
			&[&&lid[..], &&sb[..]],
		).await.unwrap();
	}

	let credit_nonces = [0x44u8; 128];
	let order_rec = vec![0x01u8, 0x02, 0x03];
	for (oid, cur) in [
		(c_live.leaf_id, c_live.leaf_id),
		(c_orig.leaf_id, c_cur.leaf_id),
		(c_spent.leaf_id, c_spent.leaf_id),
		(c_pending.leaf_id, c_pending.leaf_id),
	] {
		conn.execute(
			"INSERT INTO resting_order (order_id, maker_key, mailbox_key, record, credit_nonces, current_leaf)
			 VALUES ($1, $2, $3, $4, $5, $6)",
			&[&&oid[..], &&[0x81u8; 32][..], &&[0x82u8; 32][..], &&order_rec[..], &&credit_nonces[..], &&cur[..]],
		).await.unwrap();
	}

	let mut expected = vec![
		(c_live.leaf_id, c_live.leaf_id, c_live.record.clone()),
		(c_orig.leaf_id, c_cur.leaf_id, c_cur.record.clone()),
	];
	expected.sort_by_key(|(oid, _, _)| *oid);

	let live = s.live_resting_orders().await.unwrap();
	let live_ids: Vec<_> = live.iter().map(|r| (r.order_id, r.current_leaf)).collect();
	assert_eq!(live_ids, expected.iter().map(|(o, c, _)| (*o, *c)).collect::<Vec<_>>());

	let live_leaves = s.live_resting_order_leaves().await.unwrap();
	assert_eq!(live_leaves, expected.iter().map(|(o, c, _)| (*o, *c)).collect::<Vec<_>>());

	let with_rec = s.live_resting_orders_with_records().await.unwrap();
	let got_rec: Vec<_> = with_rec.iter().map(|(r, rec)| (r.order_id, r.current_leaf, rec.clone())).collect();
	assert_eq!(got_rec, expected);

	// Verify PostgreSQL uses the V62 partial index for all three production live resting-order queries.
	conn.batch_execute("ANALYZE leaf; ANALYZE resting_order; SET enable_seqscan = off;").await.unwrap();
	for sql in [
		"EXPLAIN SELECT r.order_id, r.maker_key, r.mailbox_key, r.record, r.credit_nonces, r.current_leaf, r.record_formats, r.fills_before
		 FROM leaf l JOIN resting_order r ON r.current_leaf = l.leaf_id
		 WHERE l.state = 'live'::leaf_state ORDER BY r.order_id",
		"EXPLAIN SELECT r.order_id, r.current_leaf
		 FROM leaf l JOIN resting_order r ON r.current_leaf = l.leaf_id
		 WHERE l.state = 'live'::leaf_state ORDER BY r.order_id",
		"EXPLAIN WITH live_orders AS MATERIALIZED (
			SELECT r.order_id, r.maker_key, r.mailbox_key, r.record, r.credit_nonces, r.current_leaf, r.record_formats, r.fills_before
			FROM leaf l JOIN resting_order r ON r.current_leaf = l.leaf_id
			WHERE l.state = 'live'::leaf_state
		)
		SELECT lo.order_id, lo.maker_key, lo.mailbox_key, lo.record, lo.credit_nonces, lo.current_leaf, lo.record_formats, lo.fills_before, l.record
		FROM live_orders lo JOIN leaf l ON l.leaf_id = lo.current_leaf ORDER BY lo.order_id",
	] {
		let plan: String = conn.query(sql, &[]).await.unwrap()
			.iter().map(|r| r.get::<_, String>(0)).collect::<Vec<_>>().join("\n");
		assert!(plan.contains("leaf_live"), "expected leaf_live in plan:\n{plan}");
	}
}

#[tokio::test]
async fn v63_lightning_receive_indexes_and_receives_queries() {
	use server::store::{NewReceive, ReceiveState};

	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	// Verify both V63 partial indexes match their exact catalog structures.
	for (name, col, pred) in [
		(
			"lightning_receive_active_state",
			"state",
			"(state = ANY (ARRAY['open'::text, 'accepted'::text]))",
		),
		(
			"lightning_receive_unresolved",
			"created_at",
			"(((state = 'claimed'::text) AND (NOT settled)) OR ((state = 'cancelled'::text) AND (NOT failed_back)))",
		),
	] {
		let valid: bool = conn.query_one(
			"SELECT EXISTS (
				SELECT 1
				FROM pg_index i
				JOIN pg_class c ON c.oid = i.indexrelid
				JOIN pg_am am ON am.oid = c.relam
				JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
				JOIN pg_opclass oc ON oc.oid = i.indclass[0]
				WHERE i.indexrelid = to_regclass($1)
				  AND i.indrelid = to_regclass('lightning_receive')
				  AND i.indisvalid
				  AND i.indisready
				  AND NOT i.indisunique
				  AND am.amname = 'btree'
				  AND i.indnkeyatts = 1
				  AND i.indnatts = 1
				  AND i.indexprs IS NULL
				  AND i.indoption[0] = 0
				  AND i.indcollation[0] = a.attcollation
				  AND oc.opcdefault
				  AND oc.opcmethod = c.relam
				  AND oc.opcintype = a.atttypid
				  AND pg_get_indexdef(i.indexrelid, 1, false) = $2
				  AND pg_get_expr(i.indpred, i.indrelid, false) = $3
			)",
			&[&name, &col, &pred],
		).await.unwrap().get(0);
		assert!(valid, "{name} must exist, be valid/ready, and match exact btree partial index spec");
	}

	// Verify V63 migration SQL is idempotent on valid pre-created indexes and rejects mismatched ones.
	const V63_SQL: &str = include_str!("../schema/V63__lightning_receive_indexes.sql");
	conn.batch_execute("BEGIN;").await.unwrap();
	conn.batch_execute(V63_SQL).await.expect("V63 must succeed when both valid indexes already exist");
	conn.batch_execute("ROLLBACK;").await.unwrap();

	for (label, drop_name, bad_ddl) in [
		("active-non-partial", "lightning_receive_active_state",
			"CREATE INDEX lightning_receive_active_state ON lightning_receive (state);"),
		("active-desc", "lightning_receive_active_state",
			"CREATE INDEX lightning_receive_active_state ON lightning_receive (state DESC) WHERE state IN ('open', 'accepted');"),
		("active-collation", "lightning_receive_active_state",
			"CREATE INDEX lightning_receive_active_state ON lightning_receive (state COLLATE \"C\") WHERE state IN ('open', 'accepted');"),
		("active-opclass", "lightning_receive_active_state",
			"CREATE INDEX lightning_receive_active_state ON lightning_receive (state text_pattern_ops) WHERE state IN ('open', 'accepted');"),
		("unresolved-non-partial", "lightning_receive_unresolved",
			"CREATE INDEX lightning_receive_unresolved ON lightning_receive (created_at);"),
		("unresolved-unique", "lightning_receive_unresolved",
			"CREATE UNIQUE INDEX lightning_receive_unresolved ON lightning_receive (created_at) WHERE (state = 'claimed' AND NOT settled) OR (state = 'cancelled' AND NOT failed_back);"),
		("unresolved-wrong-predicate", "lightning_receive_unresolved",
			"CREATE INDEX lightning_receive_unresolved ON lightning_receive (created_at) WHERE state = 'claimed' AND NOT settled;"),
		("unresolved-wrong-column", "lightning_receive_unresolved",
			"CREATE INDEX lightning_receive_unresolved ON lightning_receive (payment_hash) WHERE (state = 'claimed' AND NOT settled) OR (state = 'cancelled' AND NOT failed_back);"),
		("unresolved-desc", "lightning_receive_unresolved",
			"CREATE INDEX lightning_receive_unresolved ON lightning_receive (created_at DESC) WHERE (state = 'claimed' AND NOT settled) OR (state = 'cancelled' AND NOT failed_back);"),
	] {
		conn.batch_execute(&format!("BEGIN; DROP INDEX {drop_name}; {bad_ddl}")).await.unwrap();
		let err = conn.batch_execute(V63_SQL).await.expect_err(&format!("V63 must reject {label}"));
		let msg = err.as_db_error().map(|d| d.message()).unwrap_or("");
		assert!(msg.contains(&format!("V63 index {drop_name} missing, invalid, or mismatched")),
			"unexpected error for {label}: {err} ({msg})");
		conn.batch_execute("ROLLBACK;").await.unwrap();
	}

	let mk_recv = |tag: u8| NewReceive {
		payment_hash: [tag; 32],
		asset: [0xaa; 32],
		amount: 10_000,
		fee: 100,
		invoice: format!("lnbc1test{tag}"),
		expires_at: 1_900_000_000,
		owner_key: [tag; 32],
		owner_nonce: [tag; 32],
		exit_delay_units: 12,
		landing: None,
		landing_allowance: None,
		record_formats: vec![],
	};

	let h_open = [0x11u8; 32];
	let h_accepted = [0x12u8; 32];
	let h_claimed_unsettled = [0x13u8; 32];
	let h_claimed_settled = [0x14u8; 32];
	let h_cancelled_unfailed = [0x15u8; 32];
	let h_cancelled_failed = [0x16u8; 32];

	for tag in [0x11u8, 0x12, 0x13, 0x14, 0x15, 0x16] {
		s.insert_receive(&mk_recv(tag)).await.unwrap();
	}
	for pid_tag in [0x22u8, 0x23, 0x24] {
		conn.execute(
			"INSERT INTO participation (participation_id, unlock_hash, preimage, state, refund_delay_units)
			 VALUES ($1, $2, $3, 'pending', 10)",
			&[&&[pid_tag; 32][..], &&[pid_tag + 0x40; 32][..], &&[pid_tag + 0x50; 32][..]],
		).await.unwrap();
	}
	assert!(s.accept_receive(&h_accepted, &[0x22; 32], 1_800_000_000, 100).await.unwrap());
	assert!(s.accept_receive(&h_claimed_unsettled, &[0x23; 32], 1_800_000_000, 100).await.unwrap());
	assert!(s.claim_receive(&h_claimed_unsettled, &[0x33; 32]).await.unwrap());
	assert!(s.accept_receive(&h_claimed_settled, &[0x24; 32], 1_800_000_000, 100).await.unwrap());
	assert!(s.claim_receive(&h_claimed_settled, &[0x34; 32]).await.unwrap());
	s.set_receive_settled(&h_claimed_settled).await.unwrap();
	assert!(s.cancel_receive(&h_cancelled_unfailed, "timeout").await.unwrap());
	assert!(s.cancel_receive(&h_cancelled_failed, "timeout").await.unwrap());
	s.set_receive_failed_back(&h_cancelled_failed).await.unwrap();

	let hashes = |rows: Vec<server::store::ReceiveRow>| -> Vec<[u8; 32]> {
		rows.into_iter().map(|r| r.new.payment_hash).collect()
	};
	assert_eq!(hashes(s.receives_in(ReceiveState::Open).await.unwrap()), vec![h_open]);
	assert_eq!(hashes(s.receives_in(ReceiveState::Accepted).await.unwrap()), vec![h_accepted]);
	let mut claimed = hashes(s.receives_in(ReceiveState::Claimed).await.unwrap());
	claimed.sort();
	assert_eq!(claimed, vec![h_claimed_unsettled, h_claimed_settled]);
	let mut cancelled = hashes(s.receives_in(ReceiveState::Cancelled).await.unwrap());
	cancelled.sort();
	assert_eq!(cancelled, vec![h_cancelled_unfailed, h_cancelled_failed]);
	let mut unresolved = hashes(s.receives_unresolved().await.unwrap());
	unresolved.sort();
	assert_eq!(unresolved, vec![h_claimed_unsettled, h_cancelled_unfailed]);

	// Verify PostgreSQL uses both partial indexes for production queries.
	conn.batch_execute("ANALYZE lightning_receive; SET enable_seqscan = off;").await.unwrap();
	for (sql, expected_idx) in [
		("EXPLAIN SELECT payment_hash FROM lightning_receive WHERE (state = 'claimed' AND NOT settled) OR (state = 'cancelled' AND NOT failed_back) ORDER BY created_at",
			"lightning_receive_unresolved"),
		("EXPLAIN SELECT payment_hash FROM lightning_receive WHERE state = 'open' ORDER BY created_at",
			"lightning_receive_active_state"),
		("EXPLAIN SELECT payment_hash FROM lightning_receive WHERE state = 'accepted' ORDER BY created_at",
			"lightning_receive_active_state"),
	] {
		let plan: String = conn.query(sql, &[]).await.unwrap()
			.iter().map(|r| r.get::<_, String>(0)).collect::<Vec<_>>().join("\n");
		assert!(plan.contains(expected_idx), "expected {expected_idx} in plan:\n{plan}");
	}
}

#[tokio::test]
async fn stale_exit_batch_store_queries_match_single_lookups() {
	let db = TestDb::new().await;
	let s = &db.store;

	assert!(s.watcher_spends_batch(&[]).await.unwrap().is_empty());
	assert!(s.spent_by_transfer_batch(&[]).await.unwrap().is_empty());
	assert!(s.signed_order_fills_batch(&[]).await.unwrap().is_empty());
	assert!(s.sighted(&[]).await.unwrap().is_empty());

	// watcher_spends_batch: includes pending and final spends, excludes lost-only
	// spends and out-of-range vouts, and matches single-row watcher_spend on every key.
	let prev_pending = [0x11u8; 32];
	let prev_lost_only = [0x12u8; 32];
	let prev_final = [0x13u8; 32];
	let prev_lost_and_pending = [0x14u8; 32];
	let prev_absent = [0x15u8; 32];
	let wtx_pending = [0x21u8; 32];
	let wtx_lost = [0x22u8; 32];
	let wtx_final = [0x23u8; 32];
	let wtx_lost2 = [0x24u8; 32];
	let wtx_pending2 = [0x25u8; 32];
	s.insert_watcher_tx(&server::store::NewWatcherTx {
		txid: wtx_pending, tx: vec![1, 2, 3], fee: None, kind: "forfeit",
		subject: vec![0xaa; 32], detail: "pending".into(),
		inputs: vec![(prev_pending, 0)], round: None,
	}).await.unwrap();
	s.insert_watcher_tx(&server::store::NewWatcherTx {
		txid: wtx_lost, tx: vec![4, 5, 6], fee: None, kind: "forfeit",
		subject: vec![0xbb; 32], detail: "lost".into(),
		inputs: vec![(prev_lost_only, 1)], round: None,
	}).await.unwrap();
	s.nursery_set_state(&wtx_lost, server::store::NurseryState::Lost).await.unwrap();
	s.insert_watcher_tx(&server::store::NewWatcherTx {
		txid: wtx_final, tx: vec![7, 8, 9], fee: None, kind: "forfeit",
		subject: vec![0xcc; 32], detail: "final".into(),
		inputs: vec![(prev_final, 2)], round: None,
	}).await.unwrap();
	s.nursery_set_state(&wtx_final, server::store::NurseryState::Final).await.unwrap();
	s.insert_watcher_tx(&server::store::NewWatcherTx {
		txid: wtx_lost2, tx: vec![10, 11], fee: None, kind: "forfeit",
		subject: vec![0xdd; 32], detail: "lost2".into(),
		inputs: vec![(prev_lost_and_pending, 0)], round: None,
	}).await.unwrap();
	s.nursery_set_state(&wtx_lost2, server::store::NurseryState::Lost).await.unwrap();
	s.insert_watcher_tx(&server::store::NewWatcherTx {
		txid: wtx_pending2, tx: vec![12, 13], fee: None, kind: "forfeit",
		subject: vec![0xdd; 32], detail: "pending2".into(),
		inputs: vec![(prev_lost_and_pending, 0)], round: None,
	}).await.unwrap();

	let spend_probes = [
		(prev_pending, 0),
		(prev_pending, 0), // duplicate
		(prev_lost_only, 1),
		(prev_final, 2),
		(prev_lost_and_pending, 0),
		(prev_absent, 0),
		(prev_pending, u32::MAX), // > i32::MAX -> skipped safely
	];
	let spending = s.watcher_spends_batch(&spend_probes).await.unwrap();
	assert_eq!(spending, std::collections::HashSet::from([
		(prev_pending, 0),
		(prev_final, 2),
		(prev_lost_and_pending, 0),
	]));
	for &(txid, vout) in &spend_probes {
		assert_eq!(
			spending.contains(&(txid, vout)),
			s.watcher_spend(&txid, vout).await.unwrap().is_some(),
			"watcher_spends_batch mismatch for vout {}", vout,
		);
	}

	// spent_by_transfer_batch & signed_order_fills_batch against exact V1/V27 schema,
	// with differential parity against spent_by_transfer and order_fill_by_transfer.
	let c1 = coin(110, s.issue_nonce().await.unwrap());
	let c2 = coin(111, s.issue_nonce().await.unwrap());
	let c3 = coin(112, s.issue_nonce().await.unwrap());
	let c_ord1 = coin(113, s.issue_nonce().await.unwrap());
	let c_ord2 = coin(114, s.issue_nonce().await.unwrap());
	let (l1, l2, l3, ord1, ord2) = (c1.leaf_id, c2.leaf_id, c3.leaf_id, c_ord1.leaf_id, c_ord2.leaf_id);
	let spk_sighted = c1.script_pubkey.clone();
	let spk_unsighted = c2.script_pubkey.clone();
	let asset = c1.asset;
	let value = c1.value;
	s.insert_coins(&[c1, c2, c3, c_ord1, c_ord2]).await.unwrap();

	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });
	let t1 = [0x31u8; 32];
	let t2 = [0x32u8; 32];
	let t_absent = [0x33u8; 32];
	for t in [t1, t2] {
		conn.execute(
			"INSERT INTO transfer (transfer_id, request_hash, state) VALUES ($1, $1, 'recorded')",
			&[&&t[..]],
		).await.unwrap();
	}
	conn.execute(
		"INSERT INTO transfer_input (transfer_id, idx, leaf_id, checkpoint_value, checkpoint_owner_sig, reassignment_owner_sig)
		 VALUES ($1, 0, $2, 1000, $3, $3), ($4, 0, $5, 1000, $3, $3)",
		&[&&t1[..], &&l1[..], &&[0x77u8; 64][..], &&t2[..], &&l2[..]],
	).await.unwrap();

	let leaf_probes = [l1, l2, l3, l1];
	let map = s.spent_by_transfer_batch(&leaf_probes).await.unwrap();
	assert_eq!(map.len(), 2);
	for &lid in &leaf_probes {
		assert_eq!(map.get(&lid).copied(), s.spent_by_transfer(&lid).await.unwrap());
	}

	let credit_nonces = [0x44u8; 128];
	conn.execute(
		"INSERT INTO resting_order (order_id, maker_key, mailbox_key, record, credit_nonces, current_leaf)
		 VALUES ($1, $2, $3, $4, $5, $1), ($6, $2, $3, $4, $5, $6)",
		&[&&ord1[..], &&[0x88u8; 32][..], &&[0x89u8; 32][..], &&vec![1u8, 2, 3][..], &&credit_nonces[..], &&ord2[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO order_fill (transfer_id, order_id, order_leaf, seq, filled, credited, partial, m, signature)
		 VALUES ($1, $2, $2, 0, 100, 100, false, 2, $3), ($4, $5, $5, 0, 100, 100, false, 2, NULL)",
		&[&&t1[..], &&ord1[..], &&[0x99u8; 64][..], &&t2[..], &&ord2[..]],
	).await.unwrap();

	let fill_probes = [t1, t2, t_absent, t1];
	let fills = s.signed_order_fills_batch(&fill_probes).await.unwrap();
	assert_eq!(fills, std::collections::HashSet::from([t1]));
	for &tid in &fill_probes {
		assert_eq!(
			fills.contains(&tid),
			s.order_fill_by_transfer(&tid).await.unwrap().is_some_and(|f| f.signature.is_some()),
		);
	}

	// sighted() vs any_script_sighted() parity on sighted + unsighted scripts.
	let mut scan = server::store::Scan::default();
	scan.outputs.push(server::store::ScannedOutput {
		txid: [0x8eu8; 32], vout: 0, script_pubkey: spk_sighted.clone(), explicit: Some((asset, value)),
	});
	s.record_mempool_scan(&scan).await.unwrap();
	let got_sighted = s.sighted(&[spk_sighted.clone(), spk_unsighted.clone(), spk_sighted.clone()]).await.unwrap();
	assert_eq!(got_sighted, std::collections::HashSet::from([spk_sighted.clone()]));
	assert_eq!(got_sighted.contains(&spk_sighted), s.any_script_sighted(&[spk_sighted]).await.unwrap());
	assert_eq!(got_sighted.contains(&spk_unsighted), s.any_script_sighted(&[spk_unsighted]).await.unwrap());
}

#[tokio::test]
async fn reclaim_and_collection_batch_store_queries_match_single_lookups() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	// Empty inputs return empty collections cleanly.
	assert!(s.releases_batch(&[]).await.unwrap().is_empty());
	assert!(s.distribution_ids_batch(&[]).await.unwrap().is_empty());

	// Seed a round + two participations (one distribution, one non-distribution) + leaves + node_release rows.
	let round_id: i64 = conn.query_one(
		"INSERT INTO round (txid, tx, fee_asset, fee, state, created_mtp)
		 VALUES ($1, $2, $3, 100, 'final', 1000) RETURNING round_id",
		&[&&[0x11u8; 32][..], &&vec![0x02u8, 0x00][..], &&[0x12u8; 32][..]],
	).await.unwrap().get(0);
	let p_dist = [0x21u8; 32];
	let p_plain = [0x22u8; 32];
	let p_absent = [0x23u8; 32];
	for (pid, uh, pre) in [(p_dist, [0x31u8; 32], [0x41u8; 32]), (p_plain, [0x32u8; 32], [0x42u8; 32])] {
		conn.execute(
			"INSERT INTO participation (participation_id, unlock_hash, preimage, attempt, round_id, state, refund_delay_units)
			 VALUES ($1, $2, $3, 1, $4, 'issued', 338)",
			&[&&pid[..], &&uh[..], &&pre[..], &round_id],
		).await.unwrap();
	}
	conn.execute(
		"INSERT INTO distribution (participation_id, return_script) VALUES ($1, $2)",
		&[&&p_dist[..], &&vec![0x51u8, 0x20, 0x01][..]],
	).await.unwrap();

	let dist_probes = [p_dist, p_plain, p_absent, p_dist];
	let got_dists = s.distribution_ids_batch(&dist_probes).await.unwrap();
	assert_eq!(got_dists, std::collections::HashSet::from([p_dist]));
	for &pid in &dist_probes {
		assert_eq!(got_dists.contains(&pid), s.is_distribution(&pid).await.unwrap());
	}

	let mut c1 = coin(120, s.issue_nonce().await.unwrap());
	let mut c2 = coin(121, s.issue_nonce().await.unwrap());
	let mut c_ret = coin(122, s.issue_nonce().await.unwrap());
	let mut c_b = coin(123, s.issue_nonce().await.unwrap());
	c1.leaf_id = [0xf2u8; 32];
	c2.leaf_id = [0x01u8; 32];
	c_ret.leaf_id = [0x05u8; 32];
	c_b.leaf_id = [0x99u8; 32];
	let (leaf_hi, leaf_lo, leaf_ret, leaf_b) = (c1.leaf_id, c2.leaf_id, c_ret.leaf_id, c_b.leaf_id);
	s.insert_coins(&[c1, c2, c_ret, c_b]).await.unwrap();

	let node_a = [0xa1u8; 32];
	let node_b = [0xa2u8; 32];
	let node_empty = [0xa3u8; 32];
	let conn_asset = [0xccu8; 32];
	let sig = [0x77u8; 64];
	conn.execute(
		"INSERT INTO node_release (leaf_id, round_id, participation_id, node_hash, connector_asset, signature, retired)
		 VALUES ($1, $2, $3, $4, $5, $6, false),
		        ($7, $2, $3, $4, $5, $6, false),
		        ($8, $2, $3, $4, $5, $6, true),
		        ($9, $2, $3, $10, $5, $6, true)",
		&[
			&&leaf_hi[..], &round_id, &&p_plain[..], &&node_a[..], &&conn_asset[..], &&sig[..],
			&&leaf_lo[..], &&leaf_ret[..], &&leaf_b[..], &&node_b[..],
		],
	).await.unwrap();

	let rel_probes = [node_a, node_b, node_empty, node_a];
	let got_rels = s.releases_batch(&rel_probes).await.unwrap();
	assert_eq!(got_rels.len(), 1);
	for &nh in &rel_probes {
		let batched = got_rels.get(&nh).map(Vec::as_slice).unwrap_or(&[]);
		let single = s.releases(&nh).await.unwrap();
		assert_eq!(batched.len(), single.len());
		for (a, b) in batched.iter().zip(single.iter()) {
			assert_eq!(a.leaf_id, b.leaf_id);
			assert_eq!(a.round_id, b.round_id);
			assert_eq!(a.connector_asset, b.connector_asset);
			assert_eq!(a.signature, b.signature);
		}
	}
	assert_eq!(got_rels[&node_a][0].leaf_id, leaf_lo);
	assert_eq!(got_rels[&node_a][1].leaf_id, leaf_hi);
}

#[tokio::test]
async fn finality_transition_batch_store_methods_match_single_transitions() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	// Empty inputs return empty collections cleanly.
	assert!(s.nursery_set_states_batch(&[], server::store::NurseryState::Pending, server::store::NurseryState::Final).await.unwrap().is_empty());
	assert!(s.forfeit_rounds_batch(&[]).await.unwrap().is_empty());
	assert!(s.finalize_rounds_batch(&[], 1234).await.unwrap().is_empty());
	assert!(!s.rounds_have_unsigned_forfeits_batch(&[]).await.unwrap());
	assert!(s.unfinalize_rounds_batch(&[]).await.unwrap().is_empty());
	assert!(s.credit_boards_batch(&[]).await.unwrap().is_empty());
	assert!(s.uncredit_boards_batch(&[]).await.unwrap().is_empty());

	// 1. nursery_set_states_batch guarded transitions & deduplication.
	let n_p1 = [0x11u8; 32];
	let n_p2 = [0x12u8; 32];
	let n_fin = [0x13u8; 32];
	let n_lost = [0x14u8; 32];
	let n_absent = [0x15u8; 32];
	for txid in [n_p1, n_p2, n_fin, n_lost] {
		s.nursery_insert(&txid, &[0x02, 0x00], "watcher", None, &[]).await.unwrap();
	}
	s.nursery_set_state(&n_fin, server::store::NurseryState::Final).await.unwrap();
	s.nursery_set_state(&n_lost, server::store::NurseryState::Lost).await.unwrap();

	let moved = s.nursery_set_states_batch(
		&[n_p1, n_p2, n_fin, n_lost, n_absent, n_p1],
		server::store::NurseryState::Pending,
		server::store::NurseryState::Final,
	).await.unwrap();
	assert_eq!(moved, std::collections::HashSet::from([n_p1, n_p2]));
	assert_eq!(s.nursery_get(&n_p1).await.unwrap().unwrap().state, server::store::NurseryState::Final);
	assert_eq!(s.nursery_get(&n_lost).await.unwrap().unwrap().state, server::store::NurseryState::Lost);
	assert!(s.nursery_set_states_batch(&[n_p1], server::store::NurseryState::Final, server::store::NurseryState::Final).await.unwrap().is_empty());

	let back = s.nursery_set_states_batch(
		&[n_p1, n_fin, n_lost, n_absent],
		server::store::NurseryState::Final,
		server::store::NurseryState::Pending,
	).await.unwrap();
	assert_eq!(back, std::collections::HashSet::from([n_p1, n_fin]));
	assert_eq!(s.nursery_get(&n_p1).await.unwrap().unwrap().state, server::store::NurseryState::Pending);
	assert_eq!(s.nursery_get(&n_p2).await.unwrap().unwrap().state, server::store::NurseryState::Final);
	assert_eq!(s.nursery_get(&n_lost).await.unwrap().unwrap().state, server::store::NurseryState::Lost);

	// 2. forfeit_rounds_batch parity with forfeit_round.
	let asset_bytes: &[u8] = &[0xaau8; 32];
	let tx_bytes: &[u8] = &[0x02u8, 0x00];
	let insert_round_with_connector = |txid: [u8; 32], state: &'static str, final_mtp: Option<i64>, conn_byte: u8| {
		let conn = &conn;
		async move {
			let txid_ref: &[u8] = &txid;
			let rid: i64 = conn.query_one(
				"INSERT INTO round (txid, tx, fee_asset, fee, state, created_mtp, final_mtp)
				 VALUES ($1, $2, $3, 100, $4, 1000, $5) RETURNING round_id",
				&[&txid_ref, &tx_bytes, &asset_bytes, &state, &final_mtp],
			).await.unwrap().get(0);
			let conn_asset: &[u8] = &[conn_byte; 32];
			conn.execute(
				"INSERT INTO connector_output (round_id, vout, asset, value, connector_asset)
				 VALUES ($1, 0, $2, 100, $3)",
				&[&rid, &asset_bytes, &conn_asset],
			).await.unwrap();
			rid
		}
	};
	let r_live_tx = [0x21u8; 32];
	let r_lost_tx = [0x22u8; 32];
	let r_live_id = insert_round_with_connector(r_live_tx, "broadcast", None, 0xc1).await;
	let r_lost_id = insert_round_with_connector(r_lost_tx, "lost", None, 0xc2).await;

	let f_live = [0x31u8; 32];
	let f_lost = [0x32u8; 32];
	let w_reclaim = [0x33u8; 32];
	for (txid, kind, rid) in [(f_live, "forfeit", Some(r_live_id)), (f_lost, "forfeit", Some(r_lost_id)), (w_reclaim, "reclaim", None)] {
		s.nursery_insert(&txid, &[0x02, 0x00], "watcher", None, &[]).await.unwrap();
		conn.execute(
			"INSERT INTO watcher_tx (txid, kind, subject, detail, round_id) VALUES ($1, $2, $1, 'test', $3)",
			&[&&txid[..], &kind, &rid],
		).await.unwrap();
	}
	let f_probes = [f_live, f_lost, w_reclaim, n_absent, f_live];
	let f_map = s.forfeit_rounds_batch(&f_probes).await.unwrap();
	assert_eq!(f_map.len(), 2);
	for &txid in &f_probes {
		assert_eq!(f_map.get(&txid).copied(), s.forfeit_round(&txid).await.unwrap());
	}
	assert_eq!(f_map[&f_live], (r_live_tx, false));
	assert_eq!(f_map[&f_lost], (r_lost_tx, true));

	// 3. finalize_rounds_batch, rounds_have_unsigned_forfeits_batch, and
	//    unfinalize_rounds_batch (atomic round + leaf transitions).
	let r_b2_tx = [0x23u8; 32];
	let r_fin_tx = [0x24u8; 32];
	let r_b2_id = insert_round_with_connector(r_b2_tx, "broadcast", None, 0xc3).await;
	let r_fin_id = insert_round_with_connector(r_fin_tx, "final", Some(1000), 0xc4).await;
	let sched_bytes: &[u8] = &[1u8];
	for (rid, tok_byte) in [(r_live_id, 0xb1u8), (r_b2_id, 0xb2u8)] {
		let tok: &[u8] = &[tok_byte; 32];
		let issuer: &[u8] = &[tok_byte; 32];
		conn.execute(
			"INSERT INTO batch (round_id, vout, asset, value, token, token_vout, issuer_txid, issuer_vout, schedule, burn, radix, reserve_kind, reserve_a, reserve_b, min_leaf)
			 VALUES ($1, 0, $2, 1000, $3, 1, $4, 0, $5, false, 4, 'fixed', 0, 0, 1)",
			&[&rid, &asset_bytes, &tok, &issuer, &sched_bytes],
		).await.unwrap();
	}
	let p_rel = [0x41u8; 32];
	let p_iss = [0x42u8; 32];
	let uh_rel: &[u8] = &[0x43u8; 32];
	let pre_rel: &[u8] = &[0x44u8; 32];
	let uh_iss: &[u8] = &[0x45u8; 32];
	let pre_iss: &[u8] = &[0x46u8; 32];
	conn.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, attempt, round_id, state, refund_delay_units)
		 VALUES ($1, $2, $3, 1, $4, 'released', 338),
		        ($5, $6, $7, 1, $8, 'issued', 338)",
		&[&&p_rel[..], &uh_rel, &pre_rel, &r_live_id,
		  &&p_iss[..], &uh_iss, &pre_iss, &r_b2_id],
	).await.unwrap();

	let nonce1 = s.issue_nonce().await.unwrap();
	let nonce2 = s.issue_nonce().await.unwrap();
	let nonce3 = s.issue_nonce().await.unwrap();
	let mut l_credit = coin(201, nonce1);
	l_credit.kind = LeafKind::Batch;
	l_credit.state = LeafState::Pending;
	l_credit.record = vec![1, 2, 3];
	let mut l_empty_rec = coin(202, nonce2);
	l_empty_rec.kind = LeafKind::Batch;
	l_empty_rec.state = LeafState::Pending;
	l_empty_rec.record = vec![];
	let mut l_issued = coin(203, nonce3);
	l_issued.kind = LeafKind::Batch;
	l_issued.state = LeafState::Pending;
	l_issued.record = vec![4, 5, 6];
	let (id_credit, id_empty_rec, id_issued) = (l_credit.leaf_id, l_empty_rec.leaf_id, l_issued.leaf_id);
	s.insert_coins(&[l_credit, l_empty_rec, l_issued]).await.unwrap();
	let owner_key: &[u8] = &[0x55u8; 32];
	let owner_nonce: &[u8] = &[0x56u8; 32];
	let rec_bytes: &[u8] = &[1u8];
	for (lid, rid, idx, out_idx, pid, nonce, uh) in [
		(id_credit, r_live_id, 0i32, 0i16, p_rel, nonce1, uh_rel),
		(id_empty_rec, r_live_id, 1i32, 1i16, p_rel, nonce2, uh_rel),
		(id_issued, r_b2_id, 0i32, 0i16, p_iss, nonce3, uh_iss),
	] {
		conn.execute(
			"INSERT INTO batch_leaf (leaf_id, round_id, vout, idx, participation_id, output_idx, attempt, template, owner_key, owner_nonce, operator_nonce, exit_delay_units, value, unlock_hash, record)
			 VALUES ($1, $2, 0, $3, $4, $5, 1, 'leaf', $6, $7, $8, 338, 500, $9, $10)",
			&[&&lid[..], &rid, &idx, &&pid[..], &out_idx, &owner_key, &owner_nonce, &&nonce[..], &uh, &rec_bytes],
		).await.unwrap();
	}

	let finalized = s.finalize_rounds_batch(&[r_b2_id, r_live_id, r_fin_id, r_lost_id, r_live_id], 4242).await.unwrap();
	assert_eq!(finalized, vec![(r_live_id, 1), (r_b2_id, 0)]);
	assert!(s.finalize_rounds_batch(&[r_live_id, r_b2_id], 4242).await.unwrap().is_empty(), "idempotent second call");
	assert!(!s.rounds_have_unsigned_forfeits_batch(&[r_live_id, r_b2_id]).await.unwrap(), "no unsigned forfeits yet");

	// Add an unsigned forfeit on r_b2_id (issued participation) and confirm has_unsigned flips true.
	let mut c_in = coin(204, s.issue_nonce().await.unwrap());
	c_in.state = LeafState::Live;
	let id_in = c_in.leaf_id;
	s.insert_coins(&[c_in]).await.unwrap();
	let sig_bytes: &[u8] = &[0x66u8; 64];
	let conn_bytes: &[u8] = &[0xc3u8; 32];
	conn.execute(
		"INSERT INTO forfeit (leaf_id, round_id, participation_id, attempt, owner_sig, operator_sig, refund_delay_units, margin, unlock_hash, connector_asset)
		 VALUES ($1, $2, $3, 1, $4, NULL, 338, 10, $5, $6)",
		&[&&id_in[..], &r_b2_id, &&p_iss[..], &sig_bytes, &uh_iss, &conn_bytes],
	).await.unwrap();
	assert!(s.rounds_have_unsigned_forfeits_batch(&[r_live_id, r_b2_id]).await.unwrap());
	assert!(!s.rounds_have_unsigned_forfeits_batch(&[r_live_id]).await.unwrap());
	assert_eq!(s.leaf(&id_credit).await.unwrap().unwrap().state, LeafState::Live);
	assert_eq!(s.leaf(&id_empty_rec).await.unwrap().unwrap().state, LeafState::Pending);
	assert_eq!(s.leaf(&id_issued).await.unwrap().unwrap().state, LeafState::Pending);
	assert_eq!(s.round(r_live_id).await.unwrap().unwrap().final_mtp, Some(4242));

	let unfinalized = s.unfinalize_rounds_batch(&[r_b2_id, r_live_id, r_lost_id, r_live_id]).await.unwrap();
	assert_eq!(unfinalized, vec![(r_live_id, 1), (r_b2_id, 0)]);
	assert!(s.unfinalize_rounds_batch(&[r_live_id, r_b2_id]).await.unwrap().is_empty(), "idempotent second unfinalize");
	assert_eq!(s.leaf(&id_credit).await.unwrap().unwrap().state, LeafState::Pending);
	let r_live_after = s.round(r_live_id).await.unwrap().unwrap();
	assert_eq!(r_live_after.state, server::store::RoundState::Broadcast);
	assert_eq!(r_live_after.final_mtp, None, "leaving final clears final_mtp");
	assert_eq!(s.round(r_lost_id).await.unwrap().unwrap().state, server::store::RoundState::Lost);

	// Helper: wait until PostgreSQL reports a backend blocked on `holder_pid`.
	let wait_blocked = |holder_pid: i32| {
		let conn = &conn;
		async move {
			for _ in 0..100 {
				let blocked: bool = conn.query_one(
					"SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))",
					&[&holder_pid],
				).await.unwrap().get(0);
				if blocked {
					return;
				}
				tokio::time::sleep(std::time::Duration::from_millis(20)).await;
			}
			panic!("expected a backend to block on pid {}", holder_pid);
		}
	};

	// Deterministic lock-serialization test 1: an in-flight release holding FOR SHARE
	// on `round` blocks `finalize_rounds_batch` until commit, after which
	// `finalize_rounds_batch` observes the committed `'released'` state and credits the leaf.
	let (mut conn2, task2) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task2.await; });
	let holder_pid: i32 = conn2.query_one("SELECT pg_backend_pid()", &[]).await.unwrap().get(0);
	let tx2 = conn2.transaction().await.unwrap();
	tx2.query_one("SELECT 1 FROM round WHERE round_id = $1 FOR SHARE", &[&r_b2_id]).await.unwrap();
	tx2.execute("UPDATE participation SET state = 'released' WHERE participation_id = $1", &[&&p_iss[..]]).await.unwrap();
	let store_clone = s.clone();
	let fin_task = tokio::spawn(async move { store_clone.finalize_rounds_batch(&[r_b2_id], 4300).await });
	wait_blocked(holder_pid).await;
	assert!(!fin_task.is_finished(), "finalize_rounds_batch must wait on FOR SHARE round lock");
	tx2.commit().await.unwrap();
	let fin_res = tokio::time::timeout(std::time::Duration::from_secs(5), fin_task).await.unwrap().unwrap().unwrap();
	assert_eq!(fin_res, vec![(r_b2_id, 1)]);
	assert_eq!(s.round(r_b2_id).await.unwrap().unwrap().state, server::store::RoundState::Final);
	assert_eq!(s.leaf(&id_issued).await.unwrap().unwrap().state, LeafState::Live);

	// Deterministic lock-serialization test 2: real `release_participation` takes
	// FOR SHARE on `round` and therefore waits on an in-flight finalization holding
	// FOR NO KEY UPDATE, then observes the committed `'final'` state and credits the leaf.
	conn.execute("UPDATE participation SET state = 'issued' WHERE participation_id = $1", &[&&p_rel[..]]).await.unwrap();
	let tx3 = conn2.transaction().await.unwrap();
	tx3.query_one("SELECT 1 FROM round WHERE round_id = $1 FOR NO KEY UPDATE", &[&r_live_id]).await.unwrap();
	tx3.execute("UPDATE round SET state = 'final', final_mtp = 4350 WHERE round_id = $1", &[&r_live_id]).await.unwrap();
	let store_clone2 = s.clone();
	let rel_task = tokio::spawn(async move { store_clone2.release_participation(&p_rel, 1, r_live_id).await });
	wait_blocked(holder_pid).await;
	assert!(!rel_task.is_finished(), "release_participation must wait on FOR NO KEY UPDATE round lock");
	tx3.commit().await.unwrap();
	assert!(tokio::time::timeout(std::time::Duration::from_secs(5), rel_task).await.unwrap().unwrap().unwrap());
	assert_eq!(s.leaf(&id_credit).await.unwrap().unwrap().state, LeafState::Live);

	// Deterministic lock-serialization test 3: on an already-final round, `set_claim_record`
	// takes FOR NO KEY UPDATE on `round` and waits on an in-flight FOR SHARE release,
	// observing the committed `'released'` state and crediting the newly-recorded leaf to Live.
	conn.execute("UPDATE participation SET state = 'issued' WHERE participation_id = $1", &[&&p_rel[..]]).await.unwrap();
	let tx4 = conn2.transaction().await.unwrap();
	tx4.query_one("SELECT 1 FROM round WHERE round_id = $1 FOR SHARE", &[&r_live_id]).await.unwrap();
	tx4.execute("UPDATE participation SET state = 'released' WHERE participation_id = $1", &[&&p_rel[..]]).await.unwrap();
	let store_clone3 = s.clone();
	let claim_task = tokio::spawn(async move { store_clone3.set_claim_record(&id_empty_rec, r_live_id, &[9u8, 8, 7]).await });
	wait_blocked(holder_pid).await;
	assert!(!claim_task.is_finished(), "set_claim_record must wait on FOR SHARE round lock");
	tx4.commit().await.unwrap();
	assert!(tokio::time::timeout(std::time::Duration::from_secs(5), claim_task).await.unwrap().unwrap().unwrap());
	assert_eq!(s.leaf(&id_empty_rec).await.unwrap().unwrap().state, LeafState::Live);

	// 4. credit_boards_batch & uncredit_boards_batch parity with single board transitions.
	let mut b_p1 = coin(210, s.issue_nonce().await.unwrap());
	b_p1.state = LeafState::Pending;
	let mut b_p2 = coin(211, s.issue_nonce().await.unwrap());
	b_p2.state = LeafState::Pending;
	let mut b_lost = coin(212, s.issue_nonce().await.unwrap());
	b_lost.state = LeafState::Pending;
	let (bid1, bid2, bid_lost) = (b_p1.leaf_id, b_p2.leaf_id, b_lost.leaf_id);
	s.insert_board(&b_p1, &[1], &[0x81u8; 32], 0, &[2]).await.unwrap();
	s.insert_board(&b_p2, &[1], &[0x82u8; 32], 0, &[2]).await.unwrap();
	s.insert_board(&b_lost, &[1], &[0x83u8; 32], 0, &[2]).await.unwrap();
	s.lose_board(&bid_lost).await.unwrap();

	let credited_boards = s.credit_boards_batch(&[bid1, bid2, bid_lost, bid1]).await.unwrap();
	assert_eq!(credited_boards, std::collections::HashSet::from([bid1, bid2]));
	assert!(s.credit_boards_batch(&[bid1, bid2]).await.unwrap().is_empty(), "idempotent second credit");
	assert_eq!(s.board(&bid1).await.unwrap().unwrap().state, server::store::BoardState::Credited);
	assert_eq!(s.leaf(&bid1).await.unwrap().unwrap().state, LeafState::Live);
	assert_eq!(s.board(&bid_lost).await.unwrap().unwrap().state, server::store::BoardState::Lost);
	assert!(s.boards_by_ids(&[]).await.unwrap().is_empty());
	let by_ids = s.boards_by_ids(&[bid1, bid2, bid_lost, bid1, [0xeeu8; 32]]).await.unwrap();
	assert_eq!(by_ids.len(), 3);
	for id in [bid1, bid2, bid_lost] {
		let scalar = s.board(&id).await.unwrap().unwrap();
		let batched = by_ids.get(&id).expect("board present in boards_by_ids");
		assert_eq!(batched, &scalar);
	}
	let (credits_b1, credited_at_is_some): (i32, bool) = conn.query_one(
		"SELECT credits, credited_at IS NOT NULL FROM board WHERE leaf_id = $1",
		&[&&bid1[..]],
	).await.map(|r| (r.get(0), r.get(1))).unwrap();
	assert_eq!(credits_b1, 1);
	assert!(credited_at_is_some);

	// Spend bid2's leaf so uncredit_boards_batch must leave its leaf spent while uncrediting the board.
	let spent_by_bytes: &[u8] = &[0x99u8; 32];
	conn.execute("UPDATE leaf SET state = 'spent', spent_by = $2 WHERE leaf_id = $1", &[&&bid2[..], &spent_by_bytes]).await.unwrap();
	let uncredited_boards = s.uncredit_boards_batch(&[bid1, bid2, bid_lost, bid1]).await.unwrap();
	assert_eq!(uncredited_boards, std::collections::HashSet::from([bid1, bid2]));
	assert!(s.uncredit_boards_batch(&[bid1, bid2]).await.unwrap().is_empty(), "idempotent second uncredit");
	assert_eq!(s.board(&bid1).await.unwrap().unwrap().state, server::store::BoardState::Pending);
	assert_eq!(s.leaf(&bid1).await.unwrap().unwrap().state, LeafState::Pending);
	assert_eq!(s.board(&bid2).await.unwrap().unwrap().state, server::store::BoardState::Pending);
	assert_eq!(s.leaf(&bid2).await.unwrap().unwrap().state, LeafState::Spent);
	assert_eq!(s.board(&bid_lost).await.unwrap().unwrap().state, server::store::BoardState::Lost);
	let (uncredits_b1, credited_at_is_null): (i32, bool) = conn.query_one(
		"SELECT uncredits, credited_at IS NULL FROM board WHERE leaf_id = $1",
		&[&&bid1[..]],
	).await.map(|r| (r.get(0), r.get(1))).unwrap();
	assert_eq!(uncredits_b1, 1);
	assert!(credited_at_is_null);
}

#[tokio::test]
async fn pool_flow_counts_active_reclaimed_swept_and_orphaned_batches_accurately() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	let wallet_spk = vec![0x00u8, 0x14, 0xaa, 0xbb];
	s.add_wallet_key(0, 0, &wallet_spk).await.unwrap();
	let block_hash = [0x99u8; 32];
	conn.execute(
		"INSERT INTO block (hash, height, prev_hash, anchor_height, anchor_hash, median_time, certified)
		 VALUES ($1, 1, $2, 100, $3, 1700000000, true)",
		&[&&block_hash[..], &&[0x00u8; 32][..], &&[0x88u8; 32][..]],
	).await.unwrap();

	let asset_a = [0xaau8; 32];
	let asset_b = [0xbbu8; 32];
	let round_id: i64 = conn.query_one(
		"INSERT INTO round (txid, tx, fee_asset, fee, state, created_mtp)
		 VALUES ($1, $2, $3, 100, 'final', 1000) RETURNING round_id",
		&[&&[0x11u8; 32][..], &&vec![0x02u8, 0x00][..], &&asset_a[..]],
	).await.unwrap().get(0);
	let pid = [0x21u8; 32];
	conn.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, attempt, round_id, state, refund_delay_units)
		 VALUES ($1, $2, $3, 1, $4, 'released', 338)",
		&[&&pid[..], &&[0x22u8; 32][..], &&[0x23u8; 32][..], &round_id],
	).await.unwrap();

	// Batches for asset_a:
	// 0 (tree, radix 2, 1000): 2 leaves — fully reclaimed (overlapping node_release + reclaimed_leaf).
	// 1 (tree, radix 2, 4000): 4 leaves — node A (idx 0,1) pending-reclaimed; node B (idx 2,3) released + orphaned rows.
	// 2 (tree, radix 2, 6000): 4 leaves — transferred, lost-reclaim released, signed order_fill + retired release, unsigned order_fill; pending sweep.
	// 3 (accumulator, radix 0, 4000): 2 leaves — active slot_release + retired slot_release.
	// 4 (tree, radix 2, 5000): swept by final sweep -> excluded from live.
	// Batch for asset_b:
	// 5 (tree, radix 2, 2000): 1 leaf — fully reclaimed via reclaimed_leaf.
	for (vout, asset, value, tok, radix, kind) in [
		(0i32, asset_a, 1000i64, [0xb0u8; 32], 2i16, "tree"),
		(1i32, asset_a, 4000i64, [0xb1u8; 32], 2i16, "tree"),
		(2i32, asset_a, 6000i64, [0xb2u8; 32], 2i16, "tree"),
		(3i32, asset_a, 4000i64, [0xb3u8; 32], 0i16, "accumulator"),
		(4i32, asset_a, 5000i64, [0xb4u8; 32], 2i16, "tree"),
		(5i32, asset_b, 2000i64, [0xb5u8; 32], 2i16, "tree"),
	] {
		conn.execute(
			"INSERT INTO batch (round_id, vout, asset, value, token, token_vout, issuer_txid, issuer_vout, schedule, burn, radix, reserve_kind, reserve_a, reserve_b, min_leaf, kind)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8, false, $9, 'fixed', 0, 0, 1, $10)",
			&[&round_id, &vout, &&asset[..], &value, &&tok[..], &(vout + 10), &&[0x19u8; 32][..], &&vec![0u8][..], &radix, &kind],
		).await.unwrap();
	}

	let leaf_specs: &[(u8, [u8; 32], i32, i32, i64)] = &[
		(210, asset_a, 0, 0, 500),  // 0: batch 0 idx 0
		(211, asset_a, 0, 1, 500),  // 1: batch 0 idx 1
		(212, asset_a, 1, 0, 1000), // 2: batch 1 idx 0 (node A)
		(213, asset_a, 1, 1, 1000), // 3: batch 1 idx 1 (node A)
		(214, asset_a, 1, 2, 1000), // 4: batch 1 idx 2 (node B)
		(215, asset_a, 1, 3, 1000), // 5: batch 1 idx 3 (node B)
		(216, asset_a, 2, 0, 1500), // 6: batch 2 idx 0 (transferred)
		(217, asset_a, 2, 1, 1500), // 7: batch 2 idx 1 (released, lost reclaim)
		(218, asset_a, 2, 2, 1500), // 8: batch 2 idx 2 (signed order_fill, retired release)
		(219, asset_a, 2, 3, 1500), // 9: batch 2 idx 3 (unsigned order_fill)
		(220, asset_a, 3, 0, 2500), // 10: batch 3 idx 0 (active slot_release)
		(221, asset_a, 3, 1, 1500), // 11: batch 3 idx 1 (retired slot_release)
		(222, asset_b, 5, 0, 2000), // 12: batch 5 idx 0 (asset_b fully reclaimed)
	];
	let mut coins = Vec::new();
	let mut nonces = Vec::new();
	for &(tag, asset, _, _, val) in leaf_specs {
		let op_nonce = s.issue_nonce().await.unwrap();
		let mut c = coin(tag, op_nonce);
		c.kind = LeafKind::Batch;
		c.asset = asset;
		c.value = val as u64;
		c.state = LeafState::Live;
		c.scripts = vec![NewScript { script_pubkey: c.script_pubkey.clone(), kind: ScriptKind::Leaf }];
		nonces.push(op_nonce);
		coins.push(c);
	}
	let ids: Vec<[u8; 32]> = coins.iter().map(|c| c.leaf_id).collect();
	s.insert_coins(&coins).await.unwrap();
	for (i, &(_, _, vout, idx, val)) in leaf_specs.iter().enumerate() {
		conn.execute(
			"INSERT INTO batch_leaf (leaf_id, round_id, vout, idx, participation_id, output_idx, attempt, template, owner_key, owner_nonce, operator_nonce, exit_delay_units, value, unlock_hash, record)
			 VALUES ($1, $2, $3, $4, $5, $6, 1, 'pay', $7, $8, $9, 10, $10, $11, $12)",
			&[
				&&ids[i][..], &round_id, &vout, &idx, &&pid[..], &(i as i16),
				&&coins[i].owner_key[..], &&[0x56u8; 32][..], &&nonces[i][..],
				&val, &&[0x57u8; 32][..], &&vec![1u8][..],
			],
		).await.unwrap();
	}

	// Batch 0: reclaimed via BOTH node_release + final reclaim watcher_tx AND overlapping reclaimed_leaf
	// sharing rec_tx0 -> wallet_coin (950) must be subtracted once, not doubled.
	let node0 = [0xc0u8; 32];
	let rec_tx0 = [0xd0u8; 32];
	s.nursery_insert(&rec_tx0, &[0x02, 0x00], "watcher", None, &[]).await.unwrap();
	s.nursery_set_state(&rec_tx0, server::store::NurseryState::Final).await.unwrap();
	conn.execute(
		"INSERT INTO watcher_tx (txid, kind, subject, detail) VALUES ($1, 'reclaim', $2, 'test')",
		&[&&rec_tx0[..], &&node0[..]],
	).await.unwrap();
	for lid in [ids[0], ids[1]] {
		conn.execute(
			"INSERT INTO node_release (leaf_id, round_id, participation_id, node_hash, connector_asset, signature)
			 VALUES ($1, $2, $3, $4, $5, $6)",
			&[&&lid[..], &round_id, &&pid[..], &&node0[..], &&[0xeeu8; 32][..], &&[0x77u8; 64][..]],
		).await.unwrap();
	}
	conn.execute("INSERT INTO reclaimed_leaf (txid, leaf_id) VALUES ($1, $2)", &[&&rec_tx0[..], &&ids[0][..]]).await.unwrap();
	conn.execute(
		"INSERT INTO wallet_coin (txid, vout, asset, value, script_pubkey, found_in)
		 VALUES ($1, 0, $2, 950, $3, $4)",
		&[&&rec_tx0[..], &&asset_a[..], &wallet_spk, &&block_hash[..]],
	).await.unwrap();

	// Batch 1: partially reclaimed multi-node tree.
	// Node A (ids[2], ids[3]) reclaimed via PENDING nursery_tx returning 1900 (unconfirmed -> reduces locked, not reclaimed_last_hour).
	let node1a = [0xc1u8; 32];
	let rec_tx1_pend = [0xd1u8; 32];
	s.nursery_insert(&rec_tx1_pend, &[0x02, 0x00], "watcher", None, &[]).await.unwrap();
	conn.execute(
		"INSERT INTO watcher_tx (txid, kind, subject, detail) VALUES ($1, 'reclaim', $2, 'pending')",
		&[&&rec_tx1_pend[..], &&node1a[..]],
	).await.unwrap();
	for lid in [ids[2], ids[3]] {
		conn.execute(
			"INSERT INTO node_release (leaf_id, round_id, participation_id, node_hash, connector_asset, signature)
			 VALUES ($1, $2, $3, $4, $5, $6)",
			&[&&lid[..], &round_id, &&pid[..], &&node1a[..], &&[0xeeu8; 32][..], &&[0x77u8; 64][..]],
		).await.unwrap();
	}
	conn.execute(
		"INSERT INTO wallet_coin (txid, vout, asset, value, script_pubkey, found_in)
		 VALUES ($1, 0, $2, 1900, $3, NULL)",
		&[&&rec_tx1_pend[..], &&asset_a[..], &wallet_spk],
	).await.unwrap();
	// Node B (ids[4], ids[5]) released, with ORPHANED reclaimed_leaf and ORPHANED watcher_tx (no nursery_tx)
	// which MUST NOT be treated as reclaimed.
	let node1b = [0xc2u8; 32];
	for lid in [ids[4], ids[5]] {
		conn.execute(
			"INSERT INTO node_release (leaf_id, round_id, participation_id, node_hash, connector_asset, signature)
			 VALUES ($1, $2, $3, $4, $5, $6)",
			&[&&lid[..], &round_id, &&pid[..], &&node1b[..], &&[0xeeu8; 32][..], &&[0x77u8; 64][..]],
		).await.unwrap();
	}
	conn.execute("INSERT INTO reclaimed_leaf (txid, leaf_id) VALUES ($1, $2)", &[&&[0xd2u8; 32][..], &&ids[5][..]]).await.unwrap();
	conn.execute(
		"INSERT INTO watcher_tx (txid, kind, subject, detail) VALUES ($1, 'reclaim', $2, 'orphan')",
		&[&&[0xd3u8; 32][..], &&node1b[..]],
	).await.unwrap();

	// Batch 2: idx 0 transferred; idx 1 released with LOST reclaim; idx 2 signed order_fill + retired release;
	// idx 3 unsigned order_fill; plus a PENDING sweep that must NOT exclude batch 2 from live.
	let t_xfer = [0xe0u8; 32];
	let t_signed_fill = [0xe1u8; 32];
	let t_unsigned_fill = [0xe2u8; 32];
	for tid in [t_xfer, t_signed_fill, t_unsigned_fill] {
		conn.execute("INSERT INTO transfer (transfer_id, request_hash, state) VALUES ($1, $1, 'signed')", &[&&tid[..]]).await.unwrap();
	}
	conn.execute(
		"INSERT INTO transfer_input (transfer_id, idx, leaf_id, checkpoint_value, checkpoint_owner_sig, reassignment_owner_sig)
		 VALUES ($1, 0, $2, 1500, $3, $3)",
		&[&&t_xfer[..], &&ids[6][..], &&[0x77u8; 64][..]],
	).await.unwrap();
	let node2a = [0xc3u8; 32];
	let rec_tx_lost = [0xd4u8; 32];
	s.nursery_insert(&rec_tx_lost, &[0x02, 0x00], "watcher", None, &[]).await.unwrap();
	s.nursery_set_state(&rec_tx_lost, server::store::NurseryState::Lost).await.unwrap();
	conn.execute(
		"INSERT INTO watcher_tx (txid, kind, subject, detail) VALUES ($1, 'reclaim', $2, 'lost')",
		&[&&rec_tx_lost[..], &&node2a[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO node_release (leaf_id, round_id, participation_id, node_hash, connector_asset, signature)
		 VALUES ($1, $2, $3, $4, $5, $6)",
		&[&&ids[7][..], &round_id, &&pid[..], &&node2a[..], &&[0xeeu8; 32][..], &&[0x77u8; 64][..]],
	).await.unwrap();
	let node2b = [0xc4u8; 32];
	conn.execute(
		"INSERT INTO node_release (leaf_id, round_id, participation_id, node_hash, connector_asset, signature, retired)
		 VALUES ($1, $2, $3, $4, $5, $6, true)",
		&[&&ids[8][..], &round_id, &&pid[..], &&node2b[..], &&[0xeeu8; 32][..], &&[0x77u8; 64][..]],
	).await.unwrap();
	let credit_nonces = [0x44u8; 128];
	conn.execute(
		"INSERT INTO resting_order (order_id, maker_key, mailbox_key, record, credit_nonces, current_leaf)
		 VALUES ($1, $2, $3, $4, $5, $1), ($6, $2, $3, $4, $5, $6)",
		&[&&ids[8][..], &&[0x88u8; 32][..], &&[0x89u8; 32][..], &&vec![1u8, 2, 3][..], &&credit_nonces[..], &&ids[9][..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO order_fill (transfer_id, order_id, order_leaf, seq, filled, credited, partial, m, signature)
		 VALUES ($1, $2, $2, 0, 100, 100, false, 2, $3), ($4, $5, $5, 0, 100, 100, false, 2, NULL)",
		&[&&t_signed_fill[..], &&ids[8][..], &&[0x99u8; 64][..], &&t_unsigned_fill[..], &&ids[9][..]],
	).await.unwrap();
	let sweep_pend = [0xd5u8; 32];
	s.nursery_insert(&sweep_pend, &[0x02, 0x00], "watcher", None, &[]).await.unwrap();
	conn.execute(
		"INSERT INTO watcher_tx (txid, kind, subject, detail) VALUES ($1, 'sweep', $2, 'pending-sweep')",
		&[&&sweep_pend[..], &&[0xb2u8; 32][..]],
	).await.unwrap();

	// Batch 3 (accumulator): active slot_release (+2500 released & reclaimable) + retired slot_release (+0).
	conn.execute(
		"INSERT INTO slot_release (leaf_id, round_id, participation_id, connector_asset, signature, retired)
		 VALUES ($1, $2, $3, $4, $5, false), ($6, $2, $3, $4, $5, true)",
		&[&&ids[10][..], &round_id, &&pid[..], &&[0xeeu8; 32][..], &&[0x77u8; 64][..], &&ids[11][..]],
	).await.unwrap();

	// Batch 4: swept by FINAL sweep -> excluded from live, counted in drawn_last_hour and swept_last_hour.
	let sweep_fin = [0xd6u8; 32];
	s.nursery_insert(&sweep_fin, &[0x02, 0x00], "watcher", None, &[]).await.unwrap();
	s.nursery_set_state(&sweep_fin, server::store::NurseryState::Final).await.unwrap();
	conn.execute(
		"INSERT INTO watcher_tx (txid, kind, subject, detail) VALUES ($1, 'sweep', $2, 'final-sweep')",
		&[&&sweep_fin[..], &&[0xb4u8; 32][..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO wallet_coin (txid, vout, asset, value, script_pubkey, found_in)
		 VALUES ($1, 0, $2, 4900, $3, $4)",
		&[&&sweep_fin[..], &&asset_a[..], &wallet_spk, &&block_hash[..]],
	).await.unwrap();

	// Batch 5 (asset_b): single leaf fully reclaimed via reclaimed_leaf + final nursery_tx.
	let rec_tx_b = [0xd7u8; 32];
	s.nursery_insert(&rec_tx_b, &[0x02, 0x00], "watcher", None, &[]).await.unwrap();
	s.nursery_set_state(&rec_tx_b, server::store::NurseryState::Final).await.unwrap();
	conn.execute(
		"INSERT INTO watcher_tx (txid, kind, subject, detail) VALUES ($1, 'reclaim', $2, 'reclaim-b')",
		&[&&rec_tx_b[..], &&ids[12][..]],
	).await.unwrap();
	conn.execute("INSERT INTO reclaimed_leaf (txid, leaf_id) VALUES ($1, $2)", &[&&rec_tx_b[..], &&ids[12][..]]).await.unwrap();
	conn.execute(
		"INSERT INTO wallet_coin (txid, vout, asset, value, script_pubkey, found_in)
		 VALUES ($1, 0, $2, 1950, $3, $4)",
		&[&&rec_tx_b[..], &&asset_b[..], &wallet_spk, &&block_hash[..]],
	).await.unwrap();

	let flow = s.pool_flow().await.unwrap();
	assert_eq!(flow.len(), 2);

	let fa = &flow[&asset_a];
	// live batches = 1000 + 4000 + 6000 + 4000 = 15000; back = 950 + 1900 = 2850 -> locked = 12150.
	assert_eq!(fa.locked, 12_150);
	// released (unreclaimed) = batch1 nodeB (2000) + batch2 idx1 (1500) + batch3 idx0 (2500) = 6000.
	assert_eq!(fa.released, 6_000);
	// reclaimable = batch1 nodeB (2000) + batch3 idx0 (2500) = 4500.
	assert_eq!(fa.reclaimable, 4_500);
	// transferred (unreclaimed) = batch2 idx0 (1500) + batch2 idx2 signed order_fill (1500) = 3000.
	assert_eq!(fa.transferred, 3_000);
	// drawn_last_hour = all 5 asset_a batches = 20000.
	assert_eq!(fa.drawn_last_hour, 20_000);
	// reclaimed_last_hour = confirmed rec_tx0 only (950; rec_tx1_pend has found_in = NULL).
	assert_eq!(fa.reclaimed_last_hour, 950);
	assert_eq!(fa.swept_last_hour, 4_900);

	let fb = &flow[&asset_b];
	assert_eq!(fb.locked, 50);
	assert_eq!(fb.released, 0);
	assert_eq!(fb.reclaimable, 0);
	assert_eq!(fb.transferred, 0);
	assert_eq!(fb.drawn_last_hour, 2_000);
	assert_eq!(fb.reclaimed_last_hour, 1_950);
	assert_eq!(fb.swept_last_hour, 0);
}

#[tokio::test]
async fn channel_owner_share_from_terms_uses_signed_state_and_clamps_to_value() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	let leaf_id = [0xc1u8; 32];
	let payer = [0xc2u8; 32];
	let sig = [0x77u8; 64];
	let terms = arca_covenant::channel::Channel {
		capacity: 400,
		window: arca_covenant::RelativeTime::from_units(10).unwrap(),
	}.terms(1_000);

	// 1. No signed state or note yet -> opening balance (value - capacity = 600).
	let (share, seen) = server::channels::owner_share_from_terms(s, &arca_covenant::LeafId(leaf_id), &terms).await.unwrap();
	assert_eq!(share, 600);
	assert_eq!((seen.number, seen.credit), (0, 0));

	// 2. Unsigned state & unsigned note are ignored.
	conn.execute(
		"INSERT INTO channel_state (leaf_id, number, owner_balance, operator_balance, folded, owner_sig, operator_sig)
		 VALUES ($1, 1, 800, 200, 0, $2, NULL)",
		&[&&leaf_id[..], &&sig[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO channel_note (leaf_id, credit, signature, by_leaf, by_number)
		 VALUES ($1, 150, NULL, $2, 1)",
		&[&&leaf_id[..], &&payer[..]],
	).await.unwrap();
	let (share, _) = server::channels::owner_share_from_terms(s, &arca_covenant::LeafId(leaf_id), &terms).await.unwrap();
	assert_eq!(share, 600);

	// 3. Signed state (owner=550, folded=50) + signed note (credit=150) -> 550 + (150 - 50) = 650.
	conn.execute(
		"UPDATE channel_state SET owner_balance = 550, operator_balance = 450, folded = 50, operator_sig = $2
		 WHERE leaf_id = $1 AND number = 1",
		&[&&leaf_id[..], &&sig[..]],
	).await.unwrap();
	conn.execute(
		"UPDATE channel_note SET signature = $2 WHERE leaf_id = $1 AND credit = 150",
		&[&&leaf_id[..], &&sig[..]],
	).await.unwrap();
	let (share, seen) = server::channels::owner_share_from_terms(s, &arca_covenant::LeafId(leaf_id), &terms).await.unwrap();
	assert_eq!(share, 650);
	assert_eq!((seen.number, seen.credit), (1, 150));

	// 4. Signed credit exceeding remaining operator balance is clamped to terms.value (1_000).
	conn.execute(
		"INSERT INTO channel_note (leaf_id, credit, signature, by_leaf, by_number)
		 VALUES ($1, 900, $2, $3, 2)",
		&[&&leaf_id[..], &&sig[..], &&payer[..]],
	).await.unwrap();
	let (share, _) = server::channels::owner_share_from_terms(s, &arca_covenant::LeafId(leaf_id), &terms).await.unwrap();
	assert_eq!(share, 1_000);
}

#[tokio::test]
async fn watcher_pass_batch_queries_match_per_item_semantics() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	// 1. watcher_spends_tx_batch: empty input, latest non-lost spend wins,
	//    equal-timestamp tie-break by txid DESC matches watcher_spend,
	//    duplicate requested outpoints & vout > i32::MAX handled cleanly, lost excluded.
	assert!(s.watcher_spends_tx_batch(&[]).await.unwrap().is_empty());
	let prev_a = ([0x11u8; 32], 0u32);
	let prev_tie = ([0x12u8; 32], 1u32);
	let prev_b = ([0x22u8; 32], 2u32);
	let prev_c = ([0x33u8; 32], 1u32);
	let prev_oob = ([0x44u8; 32], u32::MAX);
	let tx_old = [0xa1u8; 32];
	let tx_new = [0xa2u8; 32];
	let tx_lost = [0xa3u8; 32];
	let tx_b_only_lost = [0xa4u8; 32];
	let tx_tie_lo = [0xb1u8; 32];
	let tx_tie_hi = [0xb9u8; 32];
	for (txid, state) in [
		(tx_old, server::store::NurseryState::Pending),
		(tx_new, server::store::NurseryState::Final),
		(tx_lost, server::store::NurseryState::Lost),
		(tx_b_only_lost, server::store::NurseryState::Lost),
		(tx_tie_lo, server::store::NurseryState::Pending),
		(tx_tie_hi, server::store::NurseryState::Pending),
	] {
		s.nursery_insert(&txid, &[0x02, 0x00, txid[0]], "watcher", None, &[]).await.unwrap();
		if state != server::store::NurseryState::Pending {
			s.nursery_set_state(&txid, state).await.unwrap();
		}
	}
	conn.execute(
		"INSERT INTO watcher_tx (txid, kind, subject, detail, created_at)
		 VALUES ($1, 'release', $7, 'old', '2026-01-01T00:00:00Z'::timestamptz),
		        ($2, 'release', $7, 'new', '2026-01-01T00:00:05Z'::timestamptz),
		        ($3, 'release', $7, 'lost', '2026-01-01T00:00:10Z'::timestamptz),
		        ($4, 'release', $7, 'lost-b', '2026-01-01T00:00:10Z'::timestamptz),
		        ($5, 'release', $7, 'tie-lo', '2026-01-01T00:00:20Z'::timestamptz),
		        ($6, 'release', $7, 'tie-hi', '2026-01-01T00:00:20Z'::timestamptz)",
		&[
			&&tx_old[..], &&tx_new[..], &&tx_lost[..], &&tx_b_only_lost[..],
			&&tx_tie_lo[..], &&tx_tie_hi[..], &&[0x55u8; 32][..],
		],
	).await.unwrap();
	for (txid, (ptx, pv)) in [
		(tx_old, prev_a),
		(tx_new, prev_a),
		(tx_lost, prev_a),
		(tx_b_only_lost, prev_b),
		(tx_tie_lo, prev_tie),
		(tx_tie_hi, prev_tie),
	] {
		conn.execute(
			"INSERT INTO watcher_input (prev_txid, prev_vout, txid) VALUES ($1, $2, $3)",
			&[&&ptx[..], &(pv as i32), &&txid[..]],
		).await.unwrap();
	}
	let batch = s.watcher_spends_tx_batch(&[prev_a, prev_a, prev_tie, prev_b, prev_c, prev_oob]).await.unwrap();
	assert_eq!(batch.len(), 2);
	let got_a = batch.get(&prev_a).expect("prev_a has non-lost spend");
	let single_a = s.watcher_spend(&prev_a.0, prev_a.1).await.unwrap().expect("single prev_a");
	assert_eq!(got_a.txid, tx_new);
	assert_eq!(got_a.txid, single_a.txid);
	assert_eq!(got_a.tx, single_a.tx);
	let got_tie = batch.get(&prev_tie).expect("prev_tie has deterministic winner");
	let single_tie = s.watcher_spend(&prev_tie.0, prev_tie.1).await.unwrap().expect("single prev_tie");
	assert_eq!(got_tie.txid, tx_tie_hi);
	assert_eq!(got_tie.txid, single_tie.txid);
	assert!(!batch.contains_key(&prev_b));
	assert!(s.watcher_spend(&prev_b.0, prev_b.1).await.unwrap().is_none());
	assert!(!batch.contains_key(&prev_c));
	assert!(!batch.contains_key(&prev_oob));

	// 2. live_resting_orders_with_records: pairs live orders with exact leaf.record and excludes spent orders.
	let mut c_live = coin(61, s.issue_nonce().await.unwrap());
	c_live.state = LeafState::Live;
	c_live.record = vec![0xde, 0xad, 0xbe, 0xef];
	let mut c_spent = coin(62, s.issue_nonce().await.unwrap());
	c_spent.state = LeafState::Live;
	c_spent.record = vec![0xca, 0xfe];
	s.insert_coins(&[c_live.clone(), c_spent.clone()]).await.unwrap();
	conn.execute(
		"UPDATE leaf SET state = 'spent', spent_by = $2 WHERE leaf_id = $1",
		&[&&c_spent.leaf_id[..], &&[0x63u8; 32][..]],
	).await.unwrap();
	let credit_nonces = [0x44u8; 128];
	conn.execute(
		"INSERT INTO resting_order (order_id, maker_key, mailbox_key, record, credit_nonces, current_leaf)
		 VALUES ($1, $2, $3, $4, $5, $1), ($6, $2, $3, $4, $5, $6)",
		&[
			&&c_live.leaf_id[..], &&[0x71u8; 32][..], &&[0x72u8; 32][..],
			&&vec![1u8, 2, 3][..], &&credit_nonces[..], &&c_spent.leaf_id[..],
		],
	).await.unwrap();
	let with_records = s.live_resting_orders_with_records().await.unwrap();
	assert_eq!(with_records.len(), 1);
	assert_eq!(with_records[0].0.order_id, c_live.leaf_id);
	assert_eq!(with_records[0].1, c_live.record);

	// 3. wallet_balance_coins & largest projections: preserve distinct vout indices on multi-output txs.
	let asset = [0xeeu8; 32];
	let blk = [0xfau8; 32];
	let anchor = [0xfbu8; 32];
	conn.execute(
		"INSERT INTO block (hash, height, prev_hash, anchor_height, anchor_hash, median_time, certified)
		 VALUES ($1, 1, $2, 1, $3, 1800000000, true)",
		&[&&blk[..], &&[0u8; 32][..], &&anchor[..]],
	).await.unwrap();
	let wtx = [0xf1u8; 32];
	let spk = vec![0x51u8, 0x20, 0x01];
	s.add_wallet_key(0, 0, &spk).await.unwrap();
	conn.execute(
		"INSERT INTO wallet_coin (txid, vout, asset, value, script_pubkey, found_in)
		 VALUES ($1, 0, $2, 700, $3, $4), ($1, 3, $2, 700, $3, $4), ($1, 1, $2, 500, $3, $4)",
		&[&&wtx[..], &&asset[..], &spk, &&blk[..]],
	).await.unwrap();
	let mut vouts: Vec<(u32, u64)> = s.wallet_balance_coins(Some(&[asset])).await.unwrap()
		.into_iter().map(|c| (c.vout, c.value)).collect();
	vouts.sort();
	assert_eq!(vouts, vec![(0, 700), (1, 500), (3, 700)]);
	let largest: Vec<(u32, u64)> = s.wallet_balance_coins_largest(&asset, 2).await.unwrap()
		.into_iter().map(|c| (c.vout, c.value)).collect();
	assert_eq!(largest, vec![(3, 700), (0, 700)]);
	let mut largest_many: Vec<(u32, u64)> = s.wallet_balance_coins_largest_many(&[asset], 2).await.unwrap()
		.into_iter().map(|c| (c.vout, c.value)).collect();
	largest_many.sort();
	assert_eq!(largest_many, vec![(0, 700), (3, 700)]);
}

#[tokio::test]
async fn reclaim_and_collection_batch_queries_match_scalar_semantics() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	// Empty inputs return empty maps.
	assert!(s.leaves_by_ids(&[]).await.unwrap().is_empty());
	assert!(s.tree_sightings_batch(&[]).await.unwrap().is_empty());
	assert!(s.live_forfeit_round_states(&[]).await.unwrap().is_empty());
	assert!(s.script_sighting_presence_batch(&[]).await.unwrap().is_empty());

	// 1. leaves_by_ids & script_sighting_presence_batch (none / mempool-only / block / mixed).
	let c_none = coin(210, s.issue_nonce().await.unwrap());
	let c_mem = coin(211, s.issue_nonce().await.unwrap());
	let c_blk = coin(212, s.issue_nonce().await.unwrap());
	let c_mix = coin(213, s.issue_nonce().await.unwrap());
	let c_fin_unrel = coin(214, s.issue_nonce().await.unwrap());
	let absent_leaf = [0x99u8; 32];
	s.insert_coins(&[c_none.clone(), c_mem.clone(), c_blk.clone(), c_mix.clone(), c_fin_unrel.clone()]).await.unwrap();

	let leaves = s.leaves_by_ids(&[c_none.leaf_id, c_mem.leaf_id, absent_leaf, c_none.leaf_id]).await.unwrap();
	assert_eq!(leaves.len(), 2);
	assert_eq!(leaves[&c_none.leaf_id].script_pubkey, s.leaf(&c_none.leaf_id).await.unwrap().unwrap().script_pubkey);
	assert_eq!(leaves[&c_mem.leaf_id].value, s.leaf(&c_mem.leaf_id).await.unwrap().unwrap().value);

	let tx_a = [0xa1u8; 32];
	let tx_b = [0xa2u8; 32];
	conn.execute(
		"INSERT INTO script_sighting (script_pubkey, txid, vout, seen_in)
		 VALUES ($1, $4, 0, 'mempool'),
		        ($2, $4, 1, 'block'),
		        ($3, $4, 2, 'mempool'),
		        ($3, $5, 0, 'block')",
		&[&c_mem.script_pubkey, &c_blk.script_pubkey, &c_mix.script_pubkey, &&tx_a[..], &&tx_b[..]],
	).await.unwrap();
	let presence = s.script_sighting_presence_batch(&[
		c_none.script_pubkey.clone(),
		c_mem.script_pubkey.clone(),
		c_blk.script_pubkey.clone(),
		c_mix.script_pubkey.clone(),
	]).await.unwrap();
	assert_eq!(presence.get(&c_none.script_pubkey), None);
	assert_eq!(presence.get(&c_mem.script_pubkey), Some(&false));
	assert_eq!(presence.get(&c_blk.script_pubkey), Some(&true));
	assert_eq!(presence.get(&c_mix.script_pubkey), Some(&true));
	for spk in [&c_none.script_pubkey, &c_mem.script_pubkey, &c_blk.script_pubkey, &c_mix.script_pubkey] {
		let rows = s.sightings_with_source(spk).await.unwrap();
		let expected = (!rows.is_empty()).then(|| rows.iter().any(|(_, _, seen_in)| seen_in == "block"));
		assert_eq!(presence.get(spk).copied(), expected);
	}

	// 2. tree_sightings_batch matches scalar tree_sightings in exact order (including seen_at ties) & deduplicates keys.
	let asset_bytes: &[u8] = &[0xeeu8; 32];
	let raw_tx: &[u8] = &[0x02u8, 0x00];
	let r_bcast: i64 = conn.query_one(
		"INSERT INTO round (txid, tx, state, fee_asset, fee, created_mtp)
		 VALUES ($1, $2, 'broadcast', $3, 1, 1000) RETURNING round_id",
		&[&&[0xb2u8; 32][..], &raw_tx, &asset_bytes],
	).await.unwrap().get(0);
	let r_fin: i64 = conn.query_one(
		"INSERT INTO round (txid, tx, state, fee_asset, fee, created_mtp)
		 VALUES ($1, $2, 'final', $3, 1, 1001) RETURNING round_id",
		&[&&[0xb1u8; 32][..], &raw_tx, &asset_bytes],
	).await.unwrap().get(0);
	let r_lost: i64 = conn.query_one(
		"INSERT INTO round (txid, tx, state, fee_asset, fee, created_mtp)
		 VALUES ($1, $2, 'lost', $3, 1, 1002) RETURNING round_id",
		&[&&[0xb3u8; 32][..], &raw_tx, &asset_bytes],
	).await.unwrap().get(0);
	let sched_bytes: &[u8] = &[1u8];
	for (rid, tok_byte) in [(r_fin, 0xc1u8), (r_bcast, 0xc2u8)] {
		let tok: &[u8] = &[tok_byte; 32];
		conn.execute(
			"INSERT INTO batch (round_id, vout, asset, value, token, token_vout, issuer_txid, issuer_vout, schedule, burn, radix, reserve_kind, reserve_a, reserve_b, min_leaf)
			 VALUES ($1, 0, $2, 1000, $3, 1, $3, 0, $4, false, 4, 'fixed', 0, 0, 1)",
			&[&rid, &asset_bytes, &tok, &sched_bytes],
		).await.unwrap();
	}
	let spk_hi = vec![0x51u8, 0x20, 0x10];
	let spk_lo = vec![0x51u8, 0x20, 0x11];
	let spk_b2 = vec![0x51u8, 0x20, 0x12];
	conn.execute(
		"INSERT INTO tree_script (script_pubkey, round_id, batch_vout, kind, level, idx, value)
		 VALUES ($1, $4, 0, 'node', 1, 0, 1000),
		        ($2, $4, 0, 'node', 0, 0, 500),
		        ($3, $5, 0, 'entry', -1, 0, 500)",
		&[&spk_hi, &spk_lo, &spk_b2, &r_fin, &r_bcast],
	).await.unwrap();
	conn.execute(
		"INSERT INTO tree_sighting (script_pubkey, txid, vout, seen_in, seen_at)
		 VALUES ($1, $5, 0, 'block', '2026-01-01T00:00:00Z'),
		        ($1, $4, 3, 'block', '2026-01-01T00:00:00Z'),
		        ($1, $4, 1, 'block', '2026-01-01T00:00:00Z'),
		        ($2, $5, 1, 'block', '2026-01-01T00:00:01Z'),
		        ($3, $5, 2, 'mempool', '2026-01-01T00:00:02Z')",
		&[&spk_hi, &spk_lo, &spk_b2, &&tx_a[..], &&tx_b[..]],
	).await.unwrap();
	let ts_batch = s.tree_sightings_batch(&[(r_fin, 0), (r_bcast, 0), (r_fin, 0), (r_lost, 0)]).await.unwrap();
	for key in [(r_fin, 0u32), (r_bcast, 0), (r_lost, 0)] {
		let got = ts_batch.get(&key).map(Vec::as_slice).unwrap_or(&[]);
		let single = s.tree_sightings(key.0, key.1).await.unwrap();
		assert_eq!(got.len(), single.len());
		for (a, b) in got.iter().zip(single.iter()) {
			assert_eq!((&a.script_pubkey, a.kind, a.level, a.idx, a.value, a.txid, a.vout),
				(&b.script_pubkey, b.kind, b.level, b.idx, b.value, b.txid, b.vout));
		}
	}
	assert_eq!((ts_batch[&(r_fin, 0)][0].txid, ts_batch[&(r_fin, 0)][0].vout), (tx_a, 1), "seen_at + txid tie breaks deterministically by vout");
	assert_eq!((ts_batch[&(r_fin, 0)][1].txid, ts_batch[&(r_fin, 0)][1].vout), (tx_a, 3));
	assert_eq!((ts_batch[&(r_fin, 0)][2].txid, ts_batch[&(r_fin, 0)][2].vout), (tx_b, 0));

	// 3. live_forfeit_round_states: matches scalar forfeits_of/participation/round selection,
	//    skips newer lost/unsigned/attempt-mismatched forfeits, and picks latest eligible round.
	let p_fin = [0xd1u8; 32];
	let p_bcast = [0xd2u8; 32];
	let p_lost = [0xd3u8; 32];
	let p_mismatch = [0xd4u8; 32];
	let p_fin_unrel = [0xd5u8; 32];
	let uh1 = [0x51u8; 32];
	let uh2 = [0x52u8; 32];
	let uh3 = [0x53u8; 32];
	let uh4 = [0x54u8; 32];
	let uh5 = [0x55u8; 32];
	conn.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, attempt, round_id, state, refund_delay_units)
		 VALUES ($1, $6, $6, 1, $11, 'released', 338),
		        ($2, $7, $7, 1, $12, 'issued', 338),
		        ($3, $8, $8, 1, $13, 'issued', 338),
		        ($4, $9, $9, 2, $11, 'issued', 338),
		        ($5, $10, $10, 1, $11, 'issued', 338)",
		&[&&p_fin[..], &&p_bcast[..], &&p_lost[..], &&p_mismatch[..], &&p_fin_unrel[..],
		  &&uh1[..], &&uh2[..], &&uh3[..], &&uh4[..], &&uh5[..],
		  &r_fin, &r_bcast, &r_lost],
	).await.unwrap();
	let sig = [0x77u8; 64];
	let hash32 = [0x88u8; 32];
	// c_none: two eligible forfeits with identical created_at (r_bcast < r_fin) -> tie breaks by round_id DESC -> picks (Final, true)
	// c_mem: older eligible broadcast forfeit + newer lost forfeit -> filters lost before DISTINCT ON -> picks (Broadcast, false)
	// c_blk: unsigned forfeit (operator_sig IS NULL) in final round + lost forfeit -> None
	// c_mix: forfeit on attempt 1 while participation is at attempt 2 -> None
	// c_fin_unrel: signed forfeit in Final round whose participation is still 'issued' -> picks (Final, false)
	conn.execute(
		"INSERT INTO forfeit (leaf_id, round_id, participation_id, attempt, owner_sig, operator_sig, refund_delay_units, margin, unlock_hash, connector_asset, created_at)
		 VALUES ($1, $7, $10, 1, $14, $14, 10, 100, $15, $15, '2026-01-01T00:00:10Z'),
		        ($1, $6, $9, 1, $14, $14, 10, 100, $15, $15, '2026-01-01T00:00:10Z'),
		        ($2, $7, $10, 1, $14, $14, 10, 100, $15, $15, '2026-01-01T00:00:00Z'),
		        ($2, $8, $11, 1, $14, $14, 10, 100, $15, $15, '2026-01-01T00:00:10Z'),
		        ($3, $6, $9, 1, $14, NULL, 10, 100, $15, $15, '2026-01-01T00:00:10Z'),
		        ($3, $8, $11, 1, $14, $14, 10, 100, $15, $15, '2026-01-01T00:00:10Z'),
		        ($4, $6, $12, 1, $14, $14, 10, 100, $15, $15, '2026-01-01T00:00:10Z'),
		        ($5, $6, $13, 1, $14, $14, 10, 100, $15, $15, '2026-01-01T00:00:10Z')",
		&[
			&&c_none.leaf_id[..], &&c_mem.leaf_id[..], &&c_blk.leaf_id[..], &&c_mix.leaf_id[..], &&c_fin_unrel.leaf_id[..],
			&r_fin, &r_bcast, &r_lost,
			&&p_fin[..], &&p_bcast[..], &&p_lost[..], &&p_mismatch[..], &&p_fin_unrel[..],
			&&sig[..], &&hash32[..],
		],
	).await.unwrap();
	let probe_leaves = [c_none.leaf_id, c_mem.leaf_id, c_blk.leaf_id, c_mix.leaf_id, c_fin_unrel.leaf_id, absent_leaf];
	let fstates = s.live_forfeit_round_states(&probe_leaves).await.unwrap();
	assert_eq!(fstates.get(&c_none.leaf_id), Some(&(server::store::RoundState::Final, true)));
	assert_eq!(fstates.get(&c_mem.leaf_id), Some(&(server::store::RoundState::Broadcast, false)));
	assert_eq!(fstates.get(&c_blk.leaf_id), None);
	assert_eq!(fstates.get(&c_mix.leaf_id), None);
	assert_eq!(fstates.get(&c_fin_unrel.leaf_id), Some(&(server::store::RoundState::Final, false)));
	assert_eq!(fstates.get(&absent_leaf), None);
	// Direct scalar equivalence check mirroring Watcher::live_forfeit + round/participation lookup.
	for lid in probe_leaves {
		let mut scalar = None;
		for f in s.forfeits_of(&lid).await.unwrap().into_iter().rev() {
			let Some(p) = s.participation(&f.participation_id).await.unwrap() else { continue };
			if p.round_id != Some(f.round_id) || p.attempt != f.attempt {
				continue;
			}
			let r_state: Option<String> = conn.query_opt("SELECT state FROM round WHERE round_id = $1", &[&f.round_id]).await.unwrap().map(|r| r.get(0));
			if let Some(st) = r_state.filter(|st| st != "lost") {
				let rs = match st.as_str() {
					"final" => server::store::RoundState::Final,
					"broadcast" => server::store::RoundState::Broadcast,
					_ => server::store::RoundState::Built,
				};
				scalar = Some((rs, p.state == server::store::ParticipationState::Released));
				break;
			}
		}
		assert_eq!(fstates.get(&lid).copied(), scalar, "mismatch for leaf {:?}", lid);
	}

	// 4. transfer_outputs_batch: empty input, duplicate leaves, multi-output idx ordering,
	//    and scalar equivalence against transfer_outputs_of.
	assert!(s.transfer_outputs_batch(&[]).await.unwrap().is_empty());
	let tx_tr1 = [0xf1u8; 32];
	let tx_tr2 = [0xf2u8; 32];
	let mb = [0x99u8; 32];
	conn.execute(
		"INSERT INTO transfer (transfer_id, request_hash, state)
		 VALUES ($1, $1, 'recorded'), ($2, $2, 'recorded')",
		&[&&tx_tr1[..], &&tx_tr2[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO transfer_input (transfer_id, idx, leaf_id, checkpoint_value, checkpoint_owner_sig, reassignment_owner_sig)
		 VALUES ($1, 0, $3, 100, $6, $6),
		        ($1, 1, $4, 100, $6, $6),
		        ($2, 0, $5, 100, $6, $6)",
		&[&&tx_tr1[..], &&tx_tr2[..], &&c_none.leaf_id[..], &&c_mem.leaf_id[..], &&c_blk.leaf_id[..], &&sig[..]],
	).await.unwrap();
	// Insert idx=1 before idx=0 to verify deterministic ORDER BY o.idx.
	conn.execute(
		"INSERT INTO transfer_output (transfer_id, idx, leaf_id, mailbox_key)
		 VALUES ($1, 1, $4, $6),
		        ($1, 0, $3, $6),
		        ($2, 0, $5, $6)",
		&[&&tx_tr1[..], &&tx_tr2[..], &&c_blk.leaf_id[..], &&c_mix.leaf_id[..], &&c_none.leaf_id[..], &&mb[..]],
	).await.unwrap();
	let batch_outs = s.transfer_outputs_batch(&[c_none.leaf_id, c_mem.leaf_id, c_blk.leaf_id, c_mix.leaf_id, absent_leaf, c_none.leaf_id]).await.unwrap();
	for lid in [c_none.leaf_id, c_mem.leaf_id, c_blk.leaf_id, c_mix.leaf_id, absent_leaf] {
		let got = batch_outs.get(&lid).cloned().unwrap_or_default();
		let scalar = s.transfer_outputs_of(&lid).await.unwrap();
		assert_eq!(got, scalar, "transfer_outputs_batch mismatch for leaf {:?}", lid);
	}
	assert_eq!(batch_outs[&c_none.leaf_id], vec![c_blk.leaf_id, c_mix.leaf_id]);
	assert_eq!(batch_outs[&c_mem.leaf_id], vec![c_blk.leaf_id, c_mix.leaf_id]);
	assert_eq!(batch_outs[&c_blk.leaf_id], vec![c_none.leaf_id]);
	assert!(!batch_outs.contains_key(&c_mix.leaf_id));
	assert!(!batch_outs.contains_key(&absent_leaf));

	// 5. tx_parent_mtp_batch: empty input, block with parent (uses parent's MTP),
	//    lowest stored block without parent (falls back conservatively to own MTP),
	//    and absent txid.
	assert!(s.tx_parent_mtp_batch(&[]).await.unwrap().is_empty());
	let bh0 = [0x10u8; 32];
	let bh1 = [0x11u8; 32];
	let bh2 = [0x12u8; 32];
	let ah = [0x20u8; 32];
	conn.execute(
		"INSERT INTO block (hash, height, prev_hash, anchor_height, anchor_hash, median_time, certified)
		 VALUES ($1, 100, $4, 50, $4, 1700000100, true),
		        ($2, 101, $1, 50, $4, 1700000200, true),
		        ($3, 102, $2, 50, $4, 1700000300, true)",
		&[&&bh0[..], &&bh1[..], &&bh2[..], &&ah[..]],
	).await.unwrap();
	let wtx0 = [0x30u8; 32];
	let wtx1 = [0x31u8; 32];
	let wtx_absent = [0x32u8; 32];
	conn.execute(
		"INSERT INTO watched_tx (txid, kind) VALUES ($1, 'watcher'), ($2, 'watcher')",
		&[&&wtx0[..], &&wtx1[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO tx_block (txid, block_hash) VALUES ($1, $3), ($2, $4), ($2, $5)",
		&[&&wtx0[..], &&wtx1[..], &&bh0[..], &&bh1[..], &&bh2[..]],
	).await.unwrap();
	let mtps = s.tx_parent_mtp_batch(&[wtx0, wtx1, wtx_absent, wtx1]).await.unwrap();
	for txid in [wtx0, wtx1, wtx_absent] {
		let scalar = match s.tx_location(&txid).await.unwrap() {
			Some(loc) => Some(
				s.block_by_hash(&loc.prev_hash).await.unwrap()
					.map(|p| p.median_time)
					.unwrap_or(loc.median_time),
			),
			None => None,
		};
		assert_eq!(mtps.get(&txid).copied(), scalar, "tx_parent_mtp_batch mismatch for {:?}", txid);
	}
	assert_eq!(mtps.get(&wtx0), Some(&1700000100), "missing parent falls back conservatively to block MTP");
	assert_eq!(mtps.get(&wtx1), Some(&1700000100), "lowest holding block (101) uses parent block (100) MTP");
	assert!(!mtps.contains_key(&wtx_absent));

	// 6. sighting_counts: combines script_sighting and tree_sighting counts,
	//    counts multiple outpoints per script, tolerates duplicate input scripts,
	//    and omits unsighted scripts.
	assert!(s.sighting_counts(&[]).await.unwrap().is_empty());
	let spk_tree_seen = vec![0x51u8, 0x20, 0xaa, 0xbb, 0x01];
	let spk_tree_unseen = vec![0x51u8, 0x20, 0xaa, 0xbb, 0x02];
	let spk_absent = vec![0x51u8, 0x20, 0xaa, 0xbb, 0x03];
	conn.execute(
		"INSERT INTO tree_script (script_pubkey, round_id, batch_vout, kind, level, idx, value)
		 VALUES ($1, $3, 0, 'node', 0, 1, 500), ($2, $3, 0, 'entry', -1, 1, 500)",
		&[&spk_tree_seen, &spk_tree_unseen, &r_fin],
	).await.unwrap();
	let ts_tx1 = [0x91u8; 32];
	let ts_tx2 = [0x92u8; 32];
	conn.execute(
		"INSERT INTO tree_sighting (script_pubkey, txid, vout, seen_in)
		 VALUES ($1, $2, 0, 'block'), ($1, $3, 1, 'mempool')",
		&[&spk_tree_seen, &&ts_tx1[..], &&ts_tx2[..]],
	).await.unwrap();
	let counts = s.sighting_counts(&[
		c_none.script_pubkey.clone(),
		c_mem.script_pubkey.clone(),
		c_mix.script_pubkey.clone(),
		spk_tree_seen.clone(),
		spk_tree_unseen.clone(),
		spk_absent.clone(),
		spk_tree_seen.clone(),
	]).await.unwrap();
	assert_eq!(counts.get(&c_none.script_pubkey), None);
	assert_eq!(counts.get(&c_mem.script_pubkey), Some(&1));
	assert_eq!(counts.get(&c_mix.script_pubkey), Some(&2));
	assert_eq!(counts.get(&spk_tree_seen), Some(&2));
	assert_eq!(counts.get(&spk_tree_unseen), None);
	assert_eq!(counts.get(&spk_absent), None);

	// 7. channel_latest_batch & pending_participations_batch & pending_change_batch
	//    match scalar equivalents cleanly.
	assert!(s.channel_latest_batch(&[]).await.unwrap().is_empty());
	assert!(s.pending_participations_batch(&[]).await.unwrap().is_empty());
	assert!(s.pending_change_batch(&[]).await.unwrap().is_empty());
	let ch_sig = [0x42u8; 64];
	conn.execute(
		"INSERT INTO channel_state (leaf_id, number, owner_balance, operator_balance, folded, owner_sig, operator_sig)
		 VALUES ($1, 1, 100, 100, 0, $3, $3),
		        ($1, 2, 120, 80, 0, $3, NULL),
		        ($2, 1, 50, 50, 0, $3, $3)",
		&[&&c_none.leaf_id[..], &&c_mem.leaf_id[..], &&ch_sig[..]],
	).await.unwrap();
	let latest_batch = s.channel_latest_batch(&[c_none.leaf_id, c_mem.leaf_id, c_blk.leaf_id, absent_leaf, c_none.leaf_id]).await.unwrap();
	for lid in [c_none.leaf_id, c_mem.leaf_id, c_blk.leaf_id, absent_leaf] {
		assert_eq!(latest_batch.get(&lid).cloned(), s.channel_latest(&lid).await.unwrap(), "channel_latest_batch mismatch for {:?}", lid);
	}
	assert_eq!(latest_batch[&c_none.leaf_id].state.number, 2);
	assert!(latest_batch[&c_none.leaf_id].operator_sig.is_none());
	assert_eq!(latest_batch[&c_mem.leaf_id].state.number, 1);
	assert!(latest_batch[&c_mem.leaf_id].operator_sig.is_some());

	let p_pend_ch = [0xd9u8; 32];
	let uh_pend_ch = [0x59u8; 32];
	conn.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, attempt, round_id, state, refund_delay_units)
		 VALUES ($1, $2, $2, 1, NULL, 'pending', 338)",
		&[&&p_pend_ch[..], &&uh_pend_ch[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO participation_input (participation_id, idx, leaf_id, asset, value, margin, attestation, active)
		 VALUES ($1, 0, $2, $4, 1000, 100, $5, true), ($1, 1, $3, $4, 1000, 100, $5, false)",
		&[&&p_pend_ch[..], &&c_none.leaf_id[..], &&c_mem.leaf_id[..], &asset_bytes, &&ch_sig[..]],
	).await.unwrap();
	let pend_set = s.pending_participations_batch(&[c_none.leaf_id, c_mem.leaf_id, absent_leaf, c_none.leaf_id]).await.unwrap();
	for lid in [c_none.leaf_id, c_mem.leaf_id, absent_leaf] {
		assert_eq!(pend_set.contains(&lid), s.pending_participation_of(&lid).await.unwrap().is_some(), "pending_participations_batch mismatch for {:?}", lid);
	}
	assert!(pend_set.contains(&c_none.leaf_id));
	assert!(!pend_set.contains(&c_mem.leaf_id));

	// Populate multi-asset pending watcher change coins (including shared-txid outputs,
	// a 2-hop pending parent chain, a confirmed ancestor stopping recursion, a spent coin,
	// and a non-pending nursery tx) and verify exact depths, value-DESC ordering,
	// duplicate-asset deduplication, and normalized equivalence with scalar pending_change.
	let pc_asset1 = [0xeeu8; 32];
	let pc_asset2 = [0xefu8; 32];
	let wk_spk = vec![0x51u8, 0x20, 0xfe, 0x01];
	let tx_p1 = [0x61u8; 32];
	let tx_p2 = [0x62u8; 32];
	let tx_done = [0x63u8; 32];
	conn.execute(
		"INSERT INTO wallet_key (chain, idx, script_pubkey) VALUES (0, 999, $1)",
		&[&wk_spk],
	).await.unwrap();
	conn.execute(
		"INSERT INTO watcher_tx (txid, kind, subject, detail)
		 VALUES ($1, 'sweep', $1, 'p1'), ($2, 'sweep', $2, 'p2'), ($3, 'sweep', $3, 'done')",
		&[&&tx_p1[..], &&tx_p2[..], &&tx_done[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO nursery_tx (txid, tx, kind, state)
		 VALUES ($1, $5, 'watcher', 'pending'),
		        ($2, $5, 'watcher', 'pending'),
		        ($3, $5, 'watcher', 'pending'),
		        ($4, $5, 'watcher', 'final')",
		&[&&wtx0[..], &&tx_p1[..], &&tx_p2[..], &&tx_done[..], &raw_tx],
	).await.unwrap();
	conn.execute(
		"INSERT INTO watcher_input (prev_txid, prev_vout, txid)
		 VALUES ($1, 0, $2), ($2, 0, $3)",
		&[&&wtx0[..], &&tx_p1[..], &&tx_p2[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO wallet_coin (txid, vout, asset, value, script_pubkey, found_in, spent_by)
		 VALUES ($1, 0, $4, 500,  $6, NULL, NULL),
		        ($1, 1, $5, 900,  $6, NULL, NULL),
		        ($2, 0, $4, 700,  $6, NULL, NULL),
		        ($2, 1, $5, 1200, $6, NULL, $3),
		        ($3, 0, $4, 2000, $6, NULL, NULL)",
		&[&&tx_p1[..], &&tx_p2[..], &&tx_done[..], &&pc_asset1[..], &&pc_asset2[..], &wk_spk],
	).await.unwrap();

	let pc_batch = s.pending_change_batch(&[pc_asset1, pc_asset2]).await.unwrap();
	let pc_dup = s.pending_change_batch(&[pc_asset1, pc_asset2, pc_asset1]).await.unwrap();
	assert_eq!(pc_batch, pc_dup, "duplicate assets must not duplicate pending_change_batch rows");
	let summary = |rows: &[(server::store::WalletCoin, u32)]| -> Vec<([u8; 32], u32, [u8; 32], u64, u32)> {
		rows.iter().map(|(c, d)| (c.txid, c.vout, c.asset, c.value, *d)).collect()
	};
	assert_eq!(
		summary(&pc_batch),
		vec![
			(tx_p1, 1, pc_asset2, 900, 1),
			(tx_p2, 0, pc_asset1, 700, 2),
			(tx_p1, 0, pc_asset1, 500, 1),
		],
		"pending_change_batch must order globally by value DESC with exact ancestor depths",
	);
	let mut batch_norm = summary(&pc_batch);
	batch_norm.sort();
	let mut scalar_norm = summary(&s.pending_change(&pc_asset1).await.unwrap());
	scalar_norm.extend(summary(&s.pending_change(&pc_asset2).await.unwrap()));
	scalar_norm.sort();
	assert_eq!(batch_norm, scalar_norm);

	// 8. wallet_steady_snapshot: verifies ref_height/ref_hash, partitions
	//    unfinal coins by both height > ref_height and anchor_height > max_anchor_height,
	//    excludes spent coins, and includes pending_change when requested.
	let bh3 = [0x13u8; 32];
	let wtx2 = [0x33u8; 32];
	conn.execute(
		"INSERT INTO block (hash, height, prev_hash, anchor_height, anchor_hash, median_time, certified)
		 VALUES ($1, 103, $2, 60, $3, 1700000400, true)",
		&[&&bh3[..], &&bh2[..], &&ah[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO watched_tx (txid, kind) VALUES ($1, 'wallet')",
		&[&&wtx2[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO tx_block (txid, block_hash) VALUES ($1, $2)",
		&[&&wtx2[..], &&bh3[..]],
	).await.unwrap();
	conn.execute(
		"INSERT INTO wallet_coin (txid, vout, asset, value, script_pubkey, found_in, spent_by)
		 VALUES ($1, 0, $4, 1000, $6, $7, NULL),
		        ($2, 0, $4, 400,  $6, $8, NULL),
		        ($3, 0, $5, 600,  $6, $9, NULL),
		        ($2, 1, $5, 300,  $6, $8, $10)",
		&[
			&&wtx0[..], &&wtx1[..], &&wtx2[..],
			&&pc_asset1[..], &&pc_asset2[..], &wk_spk,
			&&bh0[..], &&bh1[..], &&bh3[..], &&tx_done[..],
		],
	).await.unwrap();

	assert!(s.wallet_steady_snapshot(100, &bh1, 50, Some(&[pc_asset1, pc_asset2]), false).await.unwrap().is_none());
	assert!(s.wallet_steady_snapshot(999, &bh0, 50, Some(&[pc_asset1, pc_asset2]), false).await.unwrap().is_none());

	let snap = s.wallet_steady_snapshot(100, &bh0, 50, Some(&[pc_asset1, pc_asset2]), true).await.unwrap().unwrap();
	assert_eq!(snap.totals.get(&pc_asset1), Some(&(1400, 2)));
	assert_eq!(snap.totals.get(&pc_asset2), Some(&(600, 1)));
	let mut unfinal_ids: Vec<([u8; 32], u32, [u8; 32], u64)> = snap.unfinal_coins
		.iter().map(|c| (c.txid, c.vout, c.asset, c.value)).collect();
	unfinal_ids.sort();
	assert_eq!(unfinal_ids, vec![(wtx1, 0, pc_asset1, 400), (wtx2, 0, pc_asset2, 600)]);
	let mut snap_pc_norm = summary(&snap.pending_change);
	snap_pc_norm.sort();
	assert_eq!(snap_pc_norm, batch_norm);

	let snap_anchor = s.wallet_steady_snapshot(103, &bh3, 55, None, false).await.unwrap().unwrap();
	assert_eq!(snap_anchor.totals.get(&pc_asset1), Some(&(1400, 2)));
	assert_eq!(snap_anchor.totals.get(&pc_asset2), Some(&(600, 1)));
	let anchor_unfinal: Vec<([u8; 32], u32, [u8; 32], u64)> = snap_anchor.unfinal_coins
		.iter().map(|c| (c.txid, c.vout, c.asset, c.value)).collect();
	assert_eq!(anchor_unfinal, vec![(wtx2, 0, pc_asset2, 600)]);
	assert!(snap_anchor.pending_change.is_empty());

	// 9. round_orders_batch, outpoint_spenders_batch, and wallet_coin_spenders_batch:
	//    empty slices, duplicate inputs, NULL spent_by exclusion, and scalar equivalence.
	assert!(s.round_orders_batch(&[]).await.unwrap().is_empty());
	assert!(s.outpoint_spenders_batch(&[]).await.unwrap().is_empty());
	assert!(s.wallet_coin_spenders_batch(&[]).await.unwrap().is_empty());

	let rf_p1 = [0x91u8; 32];
	let rf_p2 = [0x92u8; 32];
	let rf_p3 = [0x93u8; 32];
	for (pid, pre) in [(rf_p1, [0xa1u8; 32]), (rf_p2, [0xa2u8; 32]), (rf_p3, [0xa3u8; 32])] {
		conn.execute(
			"INSERT INTO participation (participation_id, state, unlock_hash, preimage, refund_delay_units, round_id, attempt)
			 VALUES ($1, 'released', $2, $3, 144, $4, 1)",
			&[&&pid[..], &&pre[..], &&pre[..], &r_fin],
		).await.unwrap();
	}
	// Two participations sharing order k=0 plus one on k=1 => 2 distinct orders on r_fin, 0 on r_bcast.
	conn.execute(
		"INSERT INTO round_fill (round_id, k, participation_id, attempt)
		 VALUES ($1, 0, $2, 1), ($1, 0, $3, 1), ($1, 1, $4, 1)",
		&[&r_fin, &&rf_p1[..], &&rf_p2[..], &&rf_p3[..]],
	).await.unwrap();
	let orders_batch = s.round_orders_batch(&[r_fin, r_bcast, r_fin]).await.unwrap();
	assert_eq!(orders_batch.get(&r_fin).copied().unwrap_or(0), s.round_orders(r_fin).await.unwrap());
	assert_eq!(orders_batch.get(&r_fin), Some(&2));
	assert_eq!(orders_batch.get(&r_bcast), None);
	assert_eq!(s.round_orders(r_bcast).await.unwrap(), 0);

	let wo_spent_tx = [0xb1u8; 32];
	let wo_unspent_tx = [0xb2u8; 32];
	let wo_by = [0xb3u8; 32];
	conn.execute(
		"INSERT INTO watched_outpoint (txid, vout, kind, watched_for, spent_by)
		 VALUES ($1, 0, 'nursery', $1, $3), ($2, 1, 'nursery', $2, NULL)",
		&[&&wo_spent_tx[..], &&wo_unspent_tx[..], &&wo_by[..]],
	).await.unwrap();
	let wo_query = vec![(wo_spent_tx, 0), (wo_spent_tx, 0), (wo_unspent_tx, 1), ([0xbf; 32], 0)];
	let wo_batch = s.outpoint_spenders_batch(&wo_query).await.unwrap();
	assert_eq!(wo_batch.len(), 1);
	assert_eq!(wo_batch.get(&(wo_spent_tx, 0)).copied(), s.outpoint_spender(&wo_spent_tx, 0).await.unwrap());
	assert_eq!(wo_batch.get(&(wo_spent_tx, 0)), Some(&wo_by));
	assert_eq!(wo_batch.get(&(wo_unspent_tx, 1)).copied(), s.outpoint_spender(&wo_unspent_tx, 1).await.unwrap());

	// wallet_coin: (wtx1, 1) has spent_by = tx_done; (wtx1, 0) and (wtx0, 0) have spent_by = NULL.
	let wc_query = vec![(wtx1, 1), (wtx1, 1), (wtx1, 0), (wtx0, 0), ([0xcf; 32], 0)];
	let wc_batch = s.wallet_coin_spenders_batch(&wc_query).await.unwrap();
	assert_eq!(wc_batch.len(), 1);
	assert_eq!(wc_batch.get(&(wtx1, 1)), Some(&tx_done));
	assert_eq!(wc_batch.get(&(wtx1, 1)).copied(), s.wallet_coin_at(&wtx1, 1).await.unwrap().and_then(|c| c.spent_by));
	assert_eq!(wc_batch.get(&(wtx1, 0)).copied(), s.wallet_coin_at(&wtx1, 0).await.unwrap().and_then(|c| c.spent_by));

	// 10. node_consents_with(Reads::ahead(&s, &coins), ...) matches scalar node_consents(&s, ...)
	//     across a 2-hop delegation chain + direct release with multiple releases per coin,
	//     ignoring decoy-node and retired releases, and serves the identical consent from
	//     prefetched CoinReads after deleting both node_release and delegation rows.
	let secp = elements::secp256k1_zkp::Secp256k1::new();
	let xonly = |seed: u8| {
		elements::secp256k1_zkp::SecretKey::from_slice(&[seed; 32]).unwrap()
			.x_only_public_key(&secp).0
	};
	let nc_node = [0xd1u8; 32];
	let nc_decoy_node = [0xd2u8; 32];
	let nc_key0 = xonly(11);
	let nc_key_mid = xonly(12);
	let nc_key_out = xonly(13);
	let nc_key1 = xonly(14);
	let mut nc_c0 = coin(240, s.issue_nonce().await.unwrap());
	let mut nc_cmid = coin(241, s.issue_nonce().await.unwrap());
	let mut nc_cout = coin(242, s.issue_nonce().await.unwrap());
	let mut nc_c1 = coin(243, s.issue_nonce().await.unwrap());
	for (c, k) in [
		(&mut nc_c0, nc_key0),
		(&mut nc_cmid, nc_key_mid),
		(&mut nc_cout, nc_key_out),
		(&mut nc_c1, nc_key1),
	] {
		c.owner_key = k.serialize();
		c.record = vec![];
	}
	s.insert_coins(&[nc_c0.clone(), nc_cmid.clone(), nc_cout.clone(), nc_c1.clone()]).await.unwrap();
	let nc_slot0 = nc_c0.leaf_id;
	let nc_mid0 = nc_cmid.leaf_id;
	let nc_out0 = nc_cout.leaf_id;
	let nc_slot1 = nc_c1.leaf_id;
	let nc_tid1 = [0xd5u8; 32];
	let nc_tid2 = [0xd6u8; 32];
	let nc_req1 = [0xd7u8; 32];
	let nc_req2 = [0xd8u8; 32];
	let nc_conn_old = [0xd9u8; 32];
	let nc_conn_new = [0xdau8; 32];
	let nc_conn_decoy = [0xdbu8; 32];
	let nc_sig_del1 = [0x03u8; 64];
	let nc_sig_del2 = [0x04u8; 64];
	let nc_sig_rel_old = [0x05u8; 64];
	let nc_sig_rel_new = [0x06u8; 64];
	for (lid, sb) in [(nc_slot0, nc_tid1), (nc_mid0, nc_tid2), (nc_out0, [0xdeu8; 32]), (nc_slot1, [0xdfu8; 32])] {
		conn.execute(
			"UPDATE leaf SET state = 'spent', spent_by = $2 WHERE leaf_id = $1",
			&[&&lid[..], &&sb[..]],
		).await.unwrap();
	}
	// 2-hop signed transfer chain: nc_slot0 -tid1-> nc_mid0 -tid2-> nc_out0.
	for (tid, req, inp, out, out_key, sig) in [
		(nc_tid1, nc_req1, nc_slot0, nc_mid0, nc_key_mid.serialize(), nc_sig_del1),
		(nc_tid2, nc_req2, nc_mid0, nc_out0, nc_key_out.serialize(), nc_sig_del2),
	] {
		conn.execute(
			"INSERT INTO transfer (transfer_id, request_hash, state) VALUES ($1, $2, 'signed')",
			&[&&tid[..], &&req[..]],
		).await.unwrap();
		conn.execute(
			"INSERT INTO transfer_input (transfer_id, idx, leaf_id, checkpoint_value, checkpoint_owner_sig, reassignment_owner_sig)
			 VALUES ($1, 0, $2, 1000, $3, $3)",
			&[&&tid[..], &&inp[..], &&sig[..]],
		).await.unwrap();
		conn.execute(
			"INSERT INTO transfer_output (transfer_id, idx, leaf_id, mailbox_key) VALUES ($1, 0, $2, $3)",
			&[&&tid[..], &&out[..], &&out_key[..]],
		).await.unwrap();
		conn.execute(
			"INSERT INTO delegation (leaf_id, transfer_id, signature) VALUES ($1, $2, $3)",
			&[&&inp[..], &&tid[..], &&sig[..]],
		).await.unwrap();
	}
	// Two non-retired releases on nc_out0 (r_bcast < r_fin -> must pick latest r_fin),
	// a newer retired release (r_lost > r_fin) on nc_node and a newer decoy-node release
	// on nc_decoy_node (both must be ignored), plus one active release on nc_slot1.
	conn.execute(
		"INSERT INTO node_release (leaf_id, round_id, participation_id, node_hash, connector_asset, signature, retired)
		 VALUES ($1, $2, $3, $6, $7, $8, false),
		        ($1, $4, $3, $6, $9, $10, false),
		        ($1, $15, $12, $6, $13, $8, true),
		        ($1, $15, $12, $14, $13, $8, false),
		        ($5, $4, $11, $6, $9, $10, false)",
		&[
			&&nc_out0[..], &r_bcast, &&rf_p1[..], &r_fin, &&nc_slot1[..],
			&&nc_node[..], &&nc_conn_old[..], &&nc_sig_rel_old[..], &&nc_conn_new[..], &&nc_sig_rel_new[..],
			&&rf_p2[..], &&rf_p3[..], &&nc_conn_decoy[..], &&nc_decoy_node[..], &r_lost,
		],
	).await.unwrap();
	let mut nc_coins = s.coin_reads(&[nc_slot0, nc_slot1]).await.unwrap();
	let hop1 = server::delegations::steps_from(&nc_coins, &nc_slot0).expect("hop 1 from slot0");
	assert_eq!(hop1, vec![nc_mid0]);
	nc_coins.extend(s.coin_reads(&hop1).await.unwrap());
	let hop2 = server::delegations::steps_from(&nc_coins, &nc_mid0).expect("hop 2 from mid0");
	assert_eq!(hop2, vec![nc_out0]);
	nc_coins.extend(s.coin_reads(&hop2).await.unwrap());
	for cid in [nc_slot0, nc_mid0, nc_out0, nc_slot1] {
		assert!(nc_coins.has(&cid));
	}
	let nc_slots = [(nc_slot0, nc_key0), (nc_slot1, nc_key1)];
	let scalar_consents = server::delegations::node_consents(&s, &nc_slots, nc_node).await.unwrap();
	let ahead_consents = server::delegations::node_consents_with(
		server::delegations::Reads::ahead(&s, &nc_coins), &nc_slots, nc_node,
	).await.unwrap();
	let expected_conn = elements::AssetId::from_slice(&nc_conn_new).unwrap();
	let consents = scalar_consents.as_ref().expect("both slots consent on nc_node");
	assert_eq!(consents.len(), 2);
	match &consents[0] {
		server::delegations::Consent::Delegation { to: hop1_to, .. } => match &hop1_to[0] {
			server::delegations::Consent::Delegation { to: hop2_to, .. } => match &hop2_to[0] {
				server::delegations::Consent::Release { leaf_id, round_id, connector, .. } => {
					assert_eq!(*leaf_id, nc_out0);
					assert_eq!(*round_id, r_fin);
					assert_eq!(*connector, expected_conn);
				},
				other => panic!("expected terminal Release on nc_out0, got {other:?}"),
			},
			other => panic!("expected hop-2 Delegation, got {other:?}"),
		},
		other => panic!("expected hop-1 Delegation, got {other:?}"),
	}
	match &consents[1] {
		server::delegations::Consent::Release { leaf_id, round_id, connector, .. } => {
			assert_eq!(*leaf_id, nc_slot1);
			assert_eq!(*round_id, r_fin);
			assert_eq!(*connector, expected_conn);
		},
		other => panic!("expected direct Release on nc_slot1, got {other:?}"),
	}
	assert_eq!(ahead_consents, scalar_consents);
	// Delete both node_release and delegation rows and re-run Reads::ahead:
	// identical result proves zero scalar DB fallback on releases or delegations,
	// while live scalar node_consents now returns None.
	conn.execute("DELETE FROM node_release WHERE node_hash = $1", &[&&nc_node[..]]).await.unwrap();
	conn.execute(
		"DELETE FROM delegation WHERE leaf_id IN ($1, $2)",
		&[&&nc_slot0[..], &&nc_mid0[..]],
	).await.unwrap();
	let cached_after_delete = server::delegations::node_consents_with(
		server::delegations::Reads::ahead(&s, &nc_coins), &nc_slots, nc_node,
	).await.unwrap();
	assert_eq!(cached_after_delete, scalar_consents);
	assert_eq!(server::delegations::node_consents(&s, &nc_slots, nc_node).await.unwrap(), None);
}

#[tokio::test]
async fn fully_reclaimed_batches_batch_and_bounded_batch_pagination() {
	let db = TestDb::new().await;
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	let asset = [0x61u8; 32];
	let no_sweep = arca_covenant::clock::no_sweep_token().into_inner().to_byte_array();
	let r1: i64 = conn.query_one(
		"INSERT INTO round (txid, tx, fee_asset, fee, state, created_mtp)
		 VALUES ($1, $2, $3, 100, 'final', 1000) RETURNING round_id",
		&[&&[0x11u8; 32][..], &&vec![0x02u8, 0x00][..], &&asset[..]],
	).await.unwrap().get(0);
	let r_lost: i64 = conn.query_one(
		"INSERT INTO round (txid, tx, fee_asset, fee, state, created_mtp)
		 VALUES ($1, $2, $3, 100, 'lost', 1001) RETURNING round_id",
		&[&&[0x12u8; 32][..], &&vec![0x02u8, 0x00][..], &&asset[..]],
	).await.unwrap().get(0);
	let r2: i64 = conn.query_one(
		"INSERT INTO round (txid, tx, fee_asset, fee, state, created_mtp)
		 VALUES ($1, $2, $3, 100, 'final', 1002) RETURNING round_id",
		&[&&[0x13u8; 32][..], &&vec![0x02u8, 0x00][..], &&asset[..]],
	).await.unwrap().get(0);

	let pid = [0x21u8; 32];
	conn.execute(
		"INSERT INTO participation (participation_id, unlock_hash, preimage, attempt, round_id, state, refund_delay_units)
		 VALUES ($1, $2, $3, 1, $4, 'released', 338)",
		&[&&pid[..], &&[0x22u8; 32][..], &&[0x23u8; 32][..], &r1],
	).await.unwrap();

	// Batches:
	// (r1, 0): 2 leaves, both reclaimed by a final nursery_tx -> INCLUDED
	// (r1, 1): 2 leaves, 1 final + 1 pending reclaim -> EXCLUDED
	// (r1, 2): 1 leaf, reclaimed only by a lost nursery_tx -> EXCLUDED
	// (r1, 3): 1 leaf, never reclaimed -> EXCLUDED
	// (r1, 4): 0 leaves (empty) -> EXCLUDED
	// (r_lost, 0): lost round batch -> excluded from batches_after / batches_with_a_sweep_after
	// (r2, 0): 1 leaf, final-reclaimed, sweep token -> INCLUDED
	// (r2, 1): 1 leaf, final-reclaimed, sweep token -> INCLUDED
	let batch_rows: &[(i64, i32, [u8; 32])] = &[
		(r1, 0, [0xa0u8; 32]),
		(r1, 1, [0xa1u8; 32]),
		(r1, 2, no_sweep),
		(r1, 3, no_sweep),
		(r1, 4, no_sweep),
		(r_lost, 0, [0xa5u8; 32]),
		(r2, 0, [0xa6u8; 32]),
		(r2, 1, [0xa7u8; 32]),
	];
	for &(rid, vout, tok) in batch_rows {
		conn.execute(
			"INSERT INTO batch (round_id, vout, asset, value, token, token_vout, issuer_txid, issuer_vout, schedule, burn, radix, reserve_kind, reserve_a, reserve_b, min_leaf, kind)
			 VALUES ($1, $2, $3, 1000, $4, $5, $6, 0, $7, false, 2, 'fixed', 0, 0, 1, 'tree')",
			&[&rid, &vout, &&asset[..], &&tok[..], &(vout + 10), &&[0x19u8; 32][..], &&vec![0u8][..]],
		).await.unwrap();
	}

	let leaf_specs: &[(u8, i64, i32, i32)] = &[
		(10, r1, 0, 0), // 0
		(11, r1, 0, 1), // 1
		(12, r1, 1, 0), // 2
		(13, r1, 1, 1), // 3
		(14, r1, 2, 0), // 4
		(15, r1, 3, 0), // 5
		(16, r2, 0, 0), // 6
		(17, r2, 1, 0), // 7
	];
	let mut coins = Vec::new();
	let mut nonces = Vec::new();
	for &(tag, _, _, _) in leaf_specs {
		let op_nonce = s.issue_nonce().await.unwrap();
		let mut c = coin(tag, op_nonce);
		c.kind = LeafKind::Batch;
		c.asset = asset;
		c.value = 500;
		c.state = LeafState::Live;
		c.scripts = vec![NewScript { script_pubkey: c.script_pubkey.clone(), kind: ScriptKind::Leaf }];
		nonces.push(op_nonce);
		coins.push(c);
	}
	let ids: Vec<[u8; 32]> = coins.iter().map(|c| c.leaf_id).collect();
	s.insert_coins(&coins).await.unwrap();
	for (i, &(_, rid, vout, idx)) in leaf_specs.iter().enumerate() {
		conn.execute(
			"INSERT INTO batch_leaf (leaf_id, round_id, vout, idx, participation_id, output_idx, attempt, template, owner_key, owner_nonce, operator_nonce, exit_delay_units, value, unlock_hash, record)
			 VALUES ($1, $2, $3, $4, $5, $6, 1, 'pay', $7, $8, $9, 10, 500, $10, $11)",
			&[
				&&ids[i][..], &rid, &vout, &idx, &&pid[..], &(i as i16),
				&&coins[i].owner_key[..], &&[0x56u8; 32][..], &&nonces[i][..],
				&&[0x57u8; 32][..], &&vec![1u8][..],
			],
		).await.unwrap();
	}

	let tx_final = [0xd1u8; 32];
	let tx_pending = [0xd2u8; 32];
	let tx_lost = [0xd3u8; 32];
	for txid in [tx_final, tx_pending, tx_lost] {
		s.nursery_insert(&txid, &[0x02, 0x00], "watcher", None, &[]).await.unwrap();
	}
	s.nursery_set_state(&tx_final, server::store::NurseryState::Final).await.unwrap();
	s.nursery_set_state(&tx_lost, server::store::NurseryState::Lost).await.unwrap();

	s.insert_reclaimed_leaves(&tx_final, &[ids[0], ids[1], ids[2], ids[6], ids[7]]).await.unwrap();
	s.insert_reclaimed_leaves(&tx_pending, &[ids[3]]).await.unwrap();
	s.insert_reclaimed_leaves(&tx_lost, &[ids[4]]).await.unwrap();
	// Retry success: a leaf that failed once (lost) and later succeeded (final) must qualify.
	s.insert_reclaimed_leaves(&tx_lost, &[ids[0]]).await.unwrap();
	// Orphan reclaimed_leaf with no matching nursery_tx (publish rejected) must not qualify.
	let tx_orphan = [0xd4u8; 32];
	s.insert_reclaimed_leaves(&tx_orphan, &[ids[5]]).await.unwrap();

	assert!(s.fully_reclaimed_batches_batch(&[]).await.unwrap().is_empty());
	assert!(s.fully_reclaimed_batches_batch(&[(r1, u32::MAX)]).await.unwrap().is_empty());
	let all_keys = vec![
		(r1, 0), (r1, 0), // duplicate key
		(r1, 1), (r1, 2), (r1, 3), (r1, 4), (r2, 0), (r2, 1), (r1, u32::MAX), (99999, 0),
	];
	let got = s.fully_reclaimed_batches_batch(&all_keys).await.unwrap();
	assert_eq!(got, std::collections::HashSet::from([(r1, 0), (r2, 0), (r2, 1)]));

	// Reorg/demotion: moving tx_final back to Pending immediately removes its batches.
	s.nursery_set_state(&tx_final, server::store::NurseryState::Pending).await.unwrap();
	assert!(s.fully_reclaimed_batches_batch(&all_keys).await.unwrap().is_empty());
	s.nursery_set_state(&tx_final, server::store::NurseryState::Final).await.unwrap();
	assert_eq!(
		s.fully_reclaimed_batches_batch(&all_keys).await.unwrap(),
		std::collections::HashSet::from([(r1, 0), (r2, 0), (r2, 1)]),
	);

	// Verify bounded `batches_after` handles the (0, -1) sentinel, same-round higher-vout continuation, and skips lost rounds.
	assert_eq!(
		s.batches_after((0, -1), 10).await.unwrap(),
		vec![(r1, 0), (r1, 1), (r1, 2), (r1, 3), (r1, 4), (r2, 0), (r2, 1)],
	);
	assert_eq!(
		s.batches_after((r1, 0), 10).await.unwrap(),
		vec![(r1, 1), (r1, 2), (r1, 3), (r1, 4), (r2, 0), (r2, 1)],
	);
	assert_eq!(s.batches_after((r1, 4), 10).await.unwrap(), vec![(r2, 0), (r2, 1)]);

	// Verify bounded `batches_with_a_sweep_after` respects `(at, bound]` across sentinel, equal bounds, same-round vouts, and round boundaries.
	assert_eq!(
		s.batches_with_a_sweep_after(&no_sweep, (0, -1), (r2, 1), 10).await.unwrap(),
		vec![(r1, 0), (r1, 1), (r2, 0), (r2, 1)],
	);
	assert!(s.batches_with_a_sweep_after(&no_sweep, (r1, 1), (r1, 1), 10).await.unwrap().is_empty());
	assert_eq!(
		s.batches_with_a_sweep_after(&no_sweep, (r1, 0), (r2, 0), 10).await.unwrap(),
		vec![(r1, 1), (r2, 0)],
	);
	assert_eq!(
		s.batches_with_a_sweep_after(&no_sweep, (r2, 0), (r2, 1), 10).await.unwrap(),
		vec![(r2, 1)],
	);
}

async fn staker_fee_fills(db: &TestDb, count: u8) -> tokio_postgres::Client {
	let s = &db.store;
	let (conn, task) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move { let _ = task.await; });

	let mut coins = Vec::new();
	for i in 0..count {
		coins.push(coin(0x61 + i, s.issue_nonce().await.unwrap()));
	}
	s.insert_coins(&coins).await.unwrap();
	let order_id = coins[0].leaf_id;
	s.insert_resting_order(&order_id, &[0x71; 32], &[0x72; 32], &[1, 2, 3], &[[0x73; 32]; 4], &[])
		.await
		.unwrap();
	for (seq, coin) in coins.iter().enumerate() {
		let tf = [0x81 + seq as u8; 32];
		let leaf = coin.leaf_id;
		let tid: &[u8] = &tf;
		let oid: &[u8] = &order_id;
		let ol: &[u8] = &leaf;
		conn.execute("INSERT INTO transfer (transfer_id, request_hash, state) VALUES ($1, $1, 'signed')", &[&tid])
			.await
			.unwrap();
		conn.execute(
			"UPDATE leaf SET state = 'spent', spent_by = $2 WHERE leaf_id = $1",
			&[&ol, &tid],
		).await.unwrap();
		conn.execute(
			"INSERT INTO order_fill (transfer_id, order_id, order_leaf, seq, filled, credited, partial, m)
			 VALUES ($1, $2, $3, $4, 100000, 1000000, false, 2)",
			&[&tid, &oid, &ol, &(seq as i32)],
		)
		.await
		.unwrap();
	}

	conn
}

#[tokio::test]
async fn staker_fee_accrual_lifecycle() {
	let db = TestDb::new().await;
	let s = &db.store;
	staker_fee_fills(&db, 3).await;
	let tf1 = [0x81; 32];
	let tf2 = [0x82; 32];
	let usd = [0x91u8; 32];
	let eur = [0x92u8; 32];

	// Zero-atom accrual is a no-op; sign_order_fill_with_staker_fee accrues idempotently.
	assert!(!s.accrue_staker_fee(&tf1, &usd, 0).await.unwrap());
	s.sign_order_fill_with_staker_fee(&tf1, &[0xaa; 64], None, Some((usd, 500)))
		.await
		.unwrap();
	assert!(!s.accrue_staker_fee(&tf1, &usd, 500).await.unwrap(), "duplicate accrual ignored");
	s.sign_order_fill_with_staker_fee(&tf2, &[0xbb; 64], None, Some((eur, 250)))
		.await
		.unwrap();

	assert_eq!(s.pending_staker_fee_assets(&[], 8).await.unwrap().len(), 2);

	// Claim -> pre-insert round failure -> release_staker_fees_claim -> back to pending.
	let claim1 = [0xc1u8; 32];
	let claimed1 = s.claim_staker_fees(&claim1, &[(usd, 10_000), (eur, 10_000)], 64).await.unwrap();
	assert_eq!(claimed1, vec![(usd, 500), (eur, 250)]);
	assert!(s.pending_staker_fee_assets(&[], 8).await.unwrap().is_empty());
	assert_eq!(s.release_staker_fees_claim(&claim1).await.unwrap(), 2);
	assert_eq!(s.pending_staker_fee_assets(&[], 8).await.unwrap().len(), 2);

	// The binder must aggregate multiple transfers into the same output.
	assert!(s.accrue_staker_fee(&[0x83; 32], &usd, 25).await.unwrap());

	// Claim -> insert_round_with_staker_fees -> drop_unbroadcast_round -> released back to pending.
	let claim2 = [0xc2u8; 32];
	assert_eq!(
		s.claim_staker_fees(&claim2, &[(usd, 10_000), (eur, 10_000)], 64).await.unwrap(),
		vec![(usd, 525), (eur, 250)],
	);
	let mut round = server::store::NewRound {
		txid: [0xd1; 32],
		tx: vec![1, 2],
		fee_asset: usd,
		fee: 10,
		created_mtp: 1_700_000_000,
		connector: (0, usd, 100, [0xe1; 32]),
		batches: vec![],
		offboards: vec![],
		participations: vec![],
		signer_head: None,
		reruns: vec![],
		fills: vec![],
		mint: None,
		held: true,
	};
	let outputs = [(usd, 525), (eur, 250)];
	for wrong in [vec![], vec![(usd, 525)], vec![(usd, 526), (eur, 249)], vec![(usd, 525), ([7; 32], 250)]] {
		assert!(matches!(
			s.insert_round_with_staker_fees(&round, Some((&claim2, &wrong))).await,
			Err(StoreError::Corrupt(_))
		));
		assert!(s.round_by_txid(&round.txid).await.unwrap().is_none());
		for tf in [tf1, tf2, [0x83; 32]] {
			let row = s.staker_fee_accrual(&tf).await.unwrap().unwrap();
			assert_eq!((row.claim_id, row.round_txid), (Some(claim2), None));
		}
	}
	let r_drop = s.insert_round_with_staker_fees(&round, Some((&claim2, &outputs))).await.unwrap();
	assert_eq!(s.release_staker_fees_claim_asset(&claim2, &usd).await.unwrap(), 0);
	assert_eq!(s.release_staker_fees_claim(&claim2).await.unwrap(), 0);
	assert_eq!(s.release_unrecorded_staker_fee_claims().await.unwrap(), 0);
	round.txid = [0xd2; 32];
	round.connector.3 = [0xe2; 32];
	assert!(matches!(
		s.insert_round_with_staker_fees(&round, Some((&claim2, &outputs))).await,
		Err(StoreError::Corrupt(_))
	));
	assert_eq!(s.staker_fee_accrual(&tf1).await.unwrap().unwrap().round_txid, Some([0xd1; 32]));
	s.drop_unbroadcast_round(r_drop).await.unwrap();
	assert_eq!(
		s.staker_fee_accrual(&tf1).await.unwrap().unwrap().state,
		server::store::StakerFeeAccrualState::Pending,
	);

	// Second round claims, broadcasts, and finalizes -> marked flushed!
	let claim3 = [0xc3u8; 32];
	assert_eq!(
		s.claim_staker_fees(&claim3, &[(usd, 10_000), (eur, 10_000)], 64).await.unwrap(),
		vec![(usd, 525), (eur, 250)],
	);
	round.held = false;
	let r_ok = s.insert_round_with_staker_fees(&round, Some((&claim3, &outputs))).await.unwrap();
	s.set_round_state(r_ok, server::store::RoundState::Built, server::store::RoundState::Broadcast)
		.await
		.unwrap();
	s.finalize_rounds_batch(&[r_ok], 1_700_000_200).await.unwrap();
	let row1 = s.staker_fee_accrual(&tf1).await.unwrap().unwrap();
	let row2 = s.staker_fee_accrual(&tf2).await.unwrap().unwrap();
	assert_eq!(row1.state, server::store::StakerFeeAccrualState::Flushed);
	assert_eq!(row1.round_txid, Some([0xd2; 32]));
	assert_eq!(row2.state, server::store::StakerFeeAccrualState::Flushed);
	assert_eq!(row2.round_txid, Some([0xd2; 32]));

	s.unfinalize_rounds_batch(&[r_ok]).await.unwrap();
	let row = s.staker_fee_accrual(&tf1).await.unwrap().unwrap();
	assert_eq!(row.state, server::store::StakerFeeAccrualState::Claimed);
	assert_eq!(row.round_txid, Some(round.txid));
	assert!(s.mark_round_final(r_ok, 1_700_000_300).await.unwrap());
	assert_eq!(s.staker_fee_accrual(&tf1).await.unwrap().unwrap(), row1);
	// Any non-Final, non-Lost exit from Final must unflush back to Claimed.
	assert!(s.set_round_state(r_ok, server::store::RoundState::Final, server::store::RoundState::Built).await.unwrap());
	let row_built = s.staker_fee_accrual(&tf1).await.unwrap().unwrap();
	assert_eq!(row_built.state, server::store::StakerFeeAccrualState::Claimed);
	assert_eq!(row_built.round_txid, Some(round.txid));
	assert!(s.set_round_state(r_ok, server::store::RoundState::Built, server::store::RoundState::Final).await.unwrap());
	assert_eq!(s.staker_fee_accrual(&tf1).await.unwrap().unwrap(), row1);
	assert!(s.set_round_state(r_ok, server::store::RoundState::Final, server::store::RoundState::Lost).await.unwrap());
	assert_eq!(s.claim_staker_fees(&[0xc4; 32], &outputs, 64).await.unwrap(), outputs);
}

#[tokio::test]
async fn staker_fee_failed_asset_release_aborts_and_releases_entire_claim() {
	let db = TestDb::new().await;
	let conn = staker_fee_fills(&db, 2).await;
	let s = &db.store;
	let id = [1; 32];
	let budgets = [([2; 32], 10), ([3; 32], 20)];
	for (i, (asset, amount)) in budgets.iter().enumerate() {
		s.accrue_staker_fee(&[0x81 + i as u8; 32], asset, *amount).await.unwrap();
	}
	assert_eq!(s.claim_staker_fees(&id, &budgets, 1).await.unwrap(), budgets);
	// Sequence increments survive rollback, so the full release can succeed.
	conn.batch_execute("
		CREATE SEQUENCE releases;
		CREATE FUNCTION fail_once() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF nextval('releases') = 1 THEN RAISE EXCEPTION 'asset release failed'; END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER reject_release BEFORE UPDATE ON staker_fee_accrual
		FOR EACH ROW WHEN (NEW.state = 'pending') EXECUTE FUNCTION fail_once();
	").await.unwrap();
	assert!(s.defer_staker_fee_asset(&id, &budgets[0].0).await.is_err());
	assert_eq!(s.claim_staker_fees(&[4; 32], &budgets, 1).await.unwrap(), budgets);

	// If both releases fail, the build must still fail. Startup can recover
	// the unbound rows after the database is writable again.
	conn.batch_execute("
		CREATE OR REPLACE FUNCTION fail_once() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'all releases failed'; END $$;
	").await.unwrap();
	assert!(s.defer_staker_fee_asset(&[4; 32], &budgets[0].0).await.is_err());
	conn.batch_execute("DROP TRIGGER reject_release ON staker_fee_accrual").await.unwrap();
	assert_eq!(s.release_unrecorded_staker_fee_claims().await.unwrap(), 2);
}

#[tokio::test]
async fn staker_fee_skips_locked_rows_across_concurrent_claims() {
	let db = TestDb::new().await;
	let mut conn = staker_fee_fills(&db, 3).await;
	let s = &db.store;
	let asset = [1; 32];
	for i in 0..3 {
		s.accrue_staker_fee(&[0x81 + i; 32], &asset, 10).await.unwrap();
	}
	let t = conn.transaction().await.unwrap();
	t.query_one("SELECT transfer_id FROM staker_fee_accrual WHERE transfer_id = $1 FOR UPDATE",
		&[&&[0x81u8; 32][..]]).await.unwrap();
	let budgets = [(asset, 10)];
	let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
		tokio::join!(
			s.claim_staker_fees(&[2; 32], &budgets, 1),
			s.claim_staker_fees(&[3; 32], &budgets, 1)
		)
	}).await.unwrap();
	assert_eq!(a.unwrap(), budgets);
	assert_eq!(b.unwrap(), budgets);
	t.rollback().await.unwrap();
	assert_eq!(s.claim_staker_fees(&[4; 32], &budgets, 1).await.unwrap(), budgets);
	assert_eq!(s.staker_fee_accrual(&[0x81; 32]).await.unwrap().unwrap().claim_id, Some([4; 32]));
}

#[tokio::test]
async fn staker_fee_skips_unfunded_assets_and_oversized_first_row() {
	let db = TestDb::new().await;
	staker_fee_fills(&db, 10).await;
	let s = &db.store;
	for i in 0..10 {
		let amount = if i == 8 { 101 } else { 10 };
		s.accrue_staker_fee(&[0x81 + i; 32], &[i.min(8); 32], amount).await.unwrap();
	}
	let balances = std::collections::BTreeMap::from([(elements::AssetId::from_byte_array([8; 32]), 100)]);
	let mut budgets = vec![];
	let mut exclude = vec![];
	for _ in 0..2 {
		let page = s.pending_staker_fee_assets(&exclude, 8).await.unwrap();
		server::staker_fee::add_fundable_assets(&mut budgets, &page, &balances, &Default::default());
		exclude.extend(page.into_iter().map(|(asset, _)| asset));
	}
	assert_eq!(budgets, vec![([8; 32], 100)]);
	assert_eq!(s.claim_staker_fees(&[1; 32], &budgets, 1).await.unwrap(), vec![([8; 32], 10)]);
	assert_eq!(s.staker_fee_accrual(&[0x89; 32]).await.unwrap().unwrap().state,
		server::store::StakerFeeAccrualState::Pending);
}
