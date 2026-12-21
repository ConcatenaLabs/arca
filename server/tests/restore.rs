//! A database restored from an older copy: reviews R7's P1 and R7b's P5
//! turned around. The server records every message it asks the signer to
//! sign before it asks, so it refuses to start on a database that has
//! forgotten a transfer or a forfeit the signer signed, naming each entry of
//! the signer's record it does not know; and on a database that does not
//! know what the chain shows of the operator's: a round, or a board spent by
//! its collaborative path. A forfeit recorded and never given the
//! operator's half is completed at start. A board its owner converted is the
//! owner's own spend, whatever its witness ends with: one whose witness ends
//! with an annex (BIP341), which the owner's signature covers and a block
//! producer that takes non-standard transactions mines, does not stop the
//! start.
//!
//! The copy is taken as an operator's backup would be, with the server
//! stopped, by PostgreSQL itself (`CREATE DATABASE … TEMPLATE`), so the test
//! needs no client tools beyond the server named by `ARCA_TEST_POSTGRES`.
//!
//! Needs `SEQUENTIAD_EXEC` and `ARCA_TEST_POSTGRES`.

mod common;

use elements::OutPoint;

use arca_covenant::spend::FeeSource;
use arca_covenant::{CoinRecord, ValidOrigin};
use common::client::{new_leaf, participation_body, transfer_body, unhex, want_leaf};
use common::keys::{keypair, xonly};
use common::rounds::{credited_board, start, VALUE};
use common::running::Running;
use server::server::Server;

const MARGIN: u64 = 2_000;

async fn admin() -> tokio_postgres::Client {
	let url = std::env::var("ARCA_TEST_POSTGRES").unwrap();
	let (client, conn) = tokio_postgres::connect(&url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(conn);
	client
}

fn db_name(r: &Running) -> String {
	r.config.database.rsplit_once('/').unwrap().1.to_string()
}

/// Forbids new sessions on `db` and waits for every existing one to end, so it
/// can be copied as a template without racing a reconnecting pool.
async fn disconnect(a: &tokio_postgres::Client, db: &str) {
	a.batch_execute(&format!("ALTER DATABASE {} WITH ALLOW_CONNECTIONS false", db)).await.unwrap();
	for _ in 0..250 {
		a.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()", &[&db])
			.await.unwrap();
		let left: i64 = a.query_one(
			"SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
			&[&db],
		).await.unwrap().get(0);
		if left == 0 {
			return;
		}
		tokio::time::sleep(std::time::Duration::from_millis(20)).await;
	}
	panic!("sessions on {} did not end", db);
}

/// The operator's backup, the server stopped: a copy of the database.
async fn backup(r: &mut Running) -> String {
	r.server.stop();
	let a = admin().await;
	let db = db_name(r);
	static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
	let copy = format!("{}_backup{}", db, N.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
	disconnect(&a, &db).await;
	a.batch_execute(&format!("CREATE DATABASE {} WITH TEMPLATE {} ALLOW_CONNECTIONS true", copy, db)).await.unwrap();
	a.batch_execute(&format!("ALTER DATABASE {} WITH ALLOW_CONNECTIONS true", db)).await.unwrap();
	println!("backup: {} copied to {}", db, copy);
	r.server = Server::start(&r.config).await.unwrap();
	r.http = common::client::Http { base: format!("http://{}", r.server.addr) };
	r.synced().await;
	copy
}

/// The database lost and restored from `copy`; the server not started.
async fn restore(r: &mut Running, copy: &str) {
	r.server.stop();
	let a = admin().await;
	let db = db_name(r);
	disconnect(&a, copy).await;
	a.batch_execute(&format!("DROP DATABASE {} WITH (FORCE)", db)).await.unwrap();
	a.batch_execute(&format!("CREATE DATABASE {} WITH TEMPLATE {} ALLOW_CONNECTIONS true", db, copy)).await.unwrap();
	a.batch_execute(&format!("DROP DATABASE {} WITH (FORCE)", copy)).await.unwrap();
	println!("restore: {} dropped and made again from {}", db, copy);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restored_database_that_forgot_a_transfer_does_not_start() {
	let mut r = Running::start().await;
	let s = xonly(&r.s);
	let x = r.x;
	let a = keypair("A");
	let (a_held, board_tx) = credited_board(&mut r, &a, x).await;
	let bases = vec![board_tx.clone()];
	let policy = r.policy();
	let a_valid = a_held.record.resolve(&bases, &policy).unwrap();
	let copy = backup(&mut r).await;

	// A pays B: co-signed. A second spend to C is refused by the database.
	let b = keypair("B");
	let (b_leaf, b_nonce) = new_leaf(&b);
	let kept = VALUE - MARGIN;
	let done_b = r.http.post("cosign_transfer", &transfer_body(&[(&a_held, a_valid.clone(), kept)], &[(x, kept - MARGIN, b_leaf)], s, r.chain)).ok();
	let c = keypair("C");
	let (c_leaf, _) = new_leaf(&c);
	let to_c = transfer_body(&[(&a_held, a_valid.clone(), kept)], &[(x, kept - MARGIN, c_leaf)], s, r.chain);
	let before = r.http.post("cosign_transfer", &to_c);
	println!("A -> C before the restore: {} {}", before.status, before.json);
	assert_eq!((before.status, before.refusal().0.as_str()), (409, "double_spend"));

	// The database is restored from the backup, which knows nothing of B:
	// the server does not start on it, naming the two entries of the
	// signer's record A -> B made (A's checkpoint, its reassignment).
	restore(&mut r, &copy).await;
	let e = Server::start(&r.config).await.err().expect("the server refuses to start on a copy older than the signer's record");
	println!("start on the restored database: {}", e);
	let a_key: String = xonly(&a).serialize().iter().map(|b| format!("{:02x}", b)).collect();
	assert!(e.to_string().contains("entry 1, the spend") && e.to_string().contains("entry 2, the spend"), "{}", e);
	assert!(e.to_string().contains(&format!("of the leaf of {}", a_key)), "it names A's leaf: {}", e);

	// B's coin stays valid: as B checks it, and on the chain, where its
	// checkpoint and reassignment are taken.
	let rec_b = CoinRecord::from_bytes(&unhex(done_b["outputs"][0]["record"].as_str().unwrap())).unwrap();
	let vb = rec_b.validate(&bases, &policy, &xonly(&b), &b_nonce).unwrap();
	let inputs_b = match &vb.origin { ValidOrigin::Transfer { inputs, .. } => inputs.clone(), _ => unreachable!() };
	let cp = inputs_b[0].board_checkpoint_tx(&FeeSource::Reserve).unwrap();
	let cpt = r.rt.client().send_raw_transaction(&cp.tx).unwrap();
	let re_b = vb.reassignment_tx(&[OutPoint::new(cpt, 0)], &FeeSource::Reserve).unwrap();
	let rbt = r.rt.client().send_raw_transaction(&re_b.tx).unwrap();
	println!("B's coin {} validates ({} atoms); its checkpoint {} and reassignment {} are taken by the node", vb.id, vb.value, cpt, rbt);
	r.produce().await;
	assert!(r.unspent(&OutPoint::new(rbt, 0)), "B's leaf is on the chain");

	// The chain now shows A's board spent by its collaborative path, which
	// the restored database holds unspent. Behind the record's check the
	// chain's refuses the start as well: reached here by a database made by
	// hand to know the signer's messages and not the transfer, which the
	// server never writes (it records both in one transaction).
	r.bury().await;
	let (pg, conn) = tokio_postgres::connect(&r.config.database, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(conn);
	for entry in r.signer_entries().await {
		pg.execute("INSERT INTO signer_message (owner, salt, digest, kind) VALUES ($1, $2, $3, 'spend')",
			&[&&entry.owner[..], &&entry.salt[..], &&entry.digest[..]]).await.unwrap();
	}
	let e = Server::start(&r.config).await.err().expect("the server refuses to start");
	println!("start after the chain shows the forgotten spend: {}", e);
	assert!(e.to_string().contains(&format!("spends board {} by its collaborative path, which the database has no record", a_held.id)), "{}", e);
	assert!(e.to_string().contains(&cpt.to_string()), "it names the spend: {}", e);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owners_conversion_with_an_annex_does_not_stop_the_start() {
	use elements::hashes::Hash;
	use elements::sighash::{Annex, Prevouts, SighashCache};
	// A block producer that takes non-standard transactions: the annexed
	// conversion reaches a block through its mempool.
	let mut r = Running::start_on(&["-acceptnonstdtxn=1"], |_, _| {}).await;
	let x = r.x;
	let a = keypair("A converts with an annex");
	let (held, board_tx) = credited_board(&mut r, &a, x).await;
	let CoinRecord::Board(board) = &held.record else { unreachable!() };
	let bp = board.policy();
	let vout = board_tx.output.iter().position(|o| o.script_pubkey == bp.script_pubkey()).unwrap() as u32;
	let fee_coin = r.purse.take_coin(x);
	let ks = bp.conversion(OutPoint::new(board_tx.txid(), vout), &FeeSource::Coin {
		outpoint: fee_coin.0, coin: fee_coin.1.clone(), fee: 2_000, change: common::node::op_true(),
	}).unwrap();
	// The owner signs over the annex it adds.
	let annex = vec![0x50, 0xc0, 0x4e];
	let h = SighashCache::new(&ks.tx).taproot_sighash(0, &Prevouts::All(&ks.prevouts), Some(Annex::new(&annex).unwrap()),
		Some((arca_covenant::taptree::leaf_hash(&ks.script), 0xFFFF_FFFF)), elements::SchnorrSighashType::Default,
		r.chain.genesis_hash()).unwrap();
	let sig = arca_covenant::sign::sign_digest(&a, &h.to_byte_array(), &[0; 32]);
	let mut u = ks.finish(vec![sig.as_ref().to_vec()]);
	u.tx.input[0].witness.script_witness.push(annex.clone());
	let conv = r.rt.client().send_raw_transaction(&u.tx).unwrap();
	r.produce().await;
	r.bury().await;
	r.synced().await;
	let w = r.rt.client().raw_transaction(&conv).unwrap().input[0].witness.script_witness.clone();
	assert_eq!((w.len(), w[w.len() - 1].clone()), (4, annex), "the block carries the annex");
	println!("A converted its board {} by {}, the witness {} items, the last 50c04e", held.id, conv, w.len());
	r.server.stop();
	let started = Server::start(&r.config).await;
	println!("the server started again: {}", match &started { Ok(_) => "started".to_string(), Err(e) => e.to_string() });
	let s = started.expect("the owner's annexed conversion is the owner's own spend");
	s.stop();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restored_database_that_forgot_a_round_does_not_start() {
	let mut r = start().await;
	let x = r.x;
	let a = keypair("A");
	let (a_held, _) = credited_board(&mut r, &a, x).await;
	let copy = backup(&mut r).await;
	let (w, _) = want_leaf(&keypair("A new"), x, VALUE);
	let (body, _) = participation_body(&[&a_held], &[w], &[], None, xonly(&r.s), r.chain);
	assert_eq!(r.http.post("submit_participation", &body).ok()["state"], "pending");
	let built = r.server.rounds.run_round().await.unwrap().unwrap();
	// Held for its forfeits where batches have no sweep: handed over, and out.
	common::rounds::send_held(&r, &built.tx.txid()).await;
	r.produce().await;
	r.bury().await;
	r.synced().await;
	println!("round {} built and buried after the backup", built.tx.txid());

	restore(&mut r, &copy).await;
	let e = Server::start(&r.config).await.err().expect("the server refuses to start");
	println!("start on the restored database: {}", e);
	assert!(e.to_string().contains(&format!("transaction {} pays the operator's connector script", built.tx.txid())), "{}", e);
}

/// D49's start check against the chain, with the signer's record rolled back
/// together with the database: the record then agrees with the database, so
/// only the chain shows what both lost. After the backup a round is built and
/// final and A hands over its forfeit (an entry of the record); database
/// and record are restored together, and the server does not start, naming
/// the round the chain holds and the database does not.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_and_record_rolled_back_past_a_round_do_not_start() {
	use common::client::{auths_json, forfeit_sig};
	use common::flow::forfeit_for;
	use common::rounds::{created, round_final, status, validate_new_leaf};
	let mut r = start().await;
	let x = r.x;
	let a = keypair("A");
	let (a_held, a_tx) = credited_board(&mut r, &a, x).await;
	let record_copy = std::fs::read(r.signer.record()).unwrap();
	let copy = backup(&mut r).await;
	let a2 = keypair("A new");
	let (w, nonce) = want_leaf(&a2, x, VALUE);
	let (body, pid) = participation_body(&[&a_held], &[w], &[], None, xonly(&r.s), r.chain);
	assert_eq!(r.http.post("submit_participation", &body).ok()["state"], "pending");
	let built = r.server.rounds.run_round().await.unwrap().unwrap();
	r.produce().await;
	r.bury().await;
	round_final(&r, &built.tx.txid()).await;
	let st = status(&r, &pid);
	let (new, rec, round) = validate_new_leaf(&r, &pid, 0, &a2, &nonce);
	let old = a_held.record.resolve(std::slice::from_ref(&a_tx), &r.policy()).unwrap();
	let f = forfeit_for(&old, &new, &round, &st);
	let done = r.http.post("forfeit_leaves", &serde_json::json!({"participation_id": common::client::hex(&pid),
		"forfeits": [{"leaf_id": a_held.id.to_string(), "signature": forfeit_sig(&f, &a)}],
		"leaves": [auths_json(&new, &a2, created(&rec))]})).ok();
	assert_eq!(done["state"], "released");
	let entries = r.signer_entries().await.len();
	println!("round {} built, final, and A's forfeit signed after the backup: the record holds {} entries", built.tx.txid(), entries);

	// Database and record rolled back together.
	restore(&mut r, &copy).await;
	let genesis = r.chain.genesis_hash();
	r.signer.kill();
	std::fs::write(r.signer.record(), &record_copy).unwrap();
	r.signer.restart(&r.s, genesis);
	assert!(r.signer_entries().await.len() < entries, "the record is rolled back");
	let e = Server::start(&r.config).await.err().expect("the server refuses to start");
	println!("start on the database and record rolled back together: {}", e);
	assert!(e.to_string().contains(&format!("transaction {} pays the operator's connector script", built.tx.txid())), "{}", e);
}

/// A participation of one board, run in a round made final; returns the
/// running server, the board, its owner, the participation and what the
/// owner needs to hand over its forfeit.
async fn round_awaiting_forfeit() -> (Running, common::client::Held, elements::secp256k1_zkp::Keypair, [u8; 32],
	elements::secp256k1_zkp::Keypair, [u8; 32])
{
	use common::rounds::round_final;
	let mut r = start().await;
	let x = r.x;
	let s = xonly(&r.s);
	let a = keypair("A board");
	let (a_held, _) = credited_board(&mut r, &a, x).await;
	let a_new = keypair("A new");
	let (want, nonce) = want_leaf(&a_new, x, VALUE);
	let (body, pid) = participation_body(&[&a_held], &[want], &[], None, s, r.chain);
	assert_eq!(r.http.post("submit_participation", &body).ok()["state"], "pending");
	let built = r.server.rounds.run_round().await.unwrap().unwrap();
	r.produce().await;
	r.bury().await;
	round_final(&r, &built.tx.txid()).await;
	(r, a_held, a, pid, a_new, nonce)
}

/// The owner hands over its forfeit and gets its preimage.
async fn hand_over(r: &Running, a_held: &common::client::Held, a: &elements::secp256k1_zkp::Keypair, pid: &[u8; 32],
	a_new: &elements::secp256k1_zkp::Keypair, nonce: &[u8; 32])
{
	use common::client::{auths_json, forfeit_sig, hex};
	use common::flow::forfeit_for;
	use common::rounds::{created, status, validate_new_leaf};
	use serde_json::json;
	let st = status(r, pid);
	let (new_valid, record, round) = validate_new_leaf(r, pid, 0, a_new, nonce);
	let board_txid = match &a_held.record {
		CoinRecord::Board(b) => r.server.store.board(&b.leaf_id().0).await.unwrap()
			.map(|row| elements::Txid::from_raw_hash(elements::hashes::Hash::from_byte_array(row.txid))).unwrap(),
		_ => unreachable!(),
	};
	let old = a_held.record.resolve(&[r.rt.client().raw_transaction(&board_txid).unwrap()], &r.policy()).unwrap();
	let f = forfeit_for(&old, &new_valid, &round, &st);
	let done = r.http.post("forfeit_leaves", &json!({"participation_id": hex(pid),
		"forfeits": [{"leaf_id": a_held.id.to_string(), "signature": forfeit_sig(&f, a)}],
		"leaves": [auths_json(&new_valid, a_new, created(&record))]})).ok();
	assert_eq!(done["state"], "released");
	println!("A's forfeit taken, its preimage handed over");
}

/// R7b's P5 turned around: a copy taken mid-round, after the round is final
/// and before the owners hand over their forfeits. Nothing on the chain
/// shows what the copy forgot, but the signer's record does: the server
/// refuses to start on it, naming the forfeit. On the database's latest
/// state it starts.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_taken_mid_round_does_not_start() {
	let (mut r, a_held, a, pid, a_new, nonce) = round_awaiting_forfeit().await;
	// The operator's copy, the round final, no forfeit handed over yet.
	let copy = backup(&mut r).await;
	hand_over(&r, &a_held, &a, &pid, &a_new, &nonce).await;
	let latest = backup(&mut r).await;

	// Restored from the copy taken before: refused, naming A's forfeit.
	restore(&mut r, &copy).await;
	let started = Server::start(&r.config).await;
	let e = started.err().expect("no start on the mid-round copy");
	println!("start on the copy taken mid-round: {}", e);
	let a_key: String = xonly(&a).serialize().iter().map(|b| format!("{:02x}", b)).collect();
	assert!(e.to_string().contains("entry 1, the forfeit") && e.to_string().contains(&format!("of the leaf of {}", a_key)), "{}", e);

	// Restored to its latest state: it starts, the forfeit there.
	restore(&mut r, &latest).await;
	r.server = Server::start(&r.config).await.unwrap();
	assert_eq!(r.server.store.forfeits_of(&a_held.id.0).await.unwrap().len(), 1, "the latest state holds A's forfeit");
	println!("start on the latest state: started, A's forfeit held");
}

/// A forfeit left without the operator's half (a server stopped between
/// asking the signer and storing its answer, or a database restored to a
/// point between the two) is given it at start; the signer signs again what
/// it signed, so its record does not grow.
#[tokio::test(flavor = "multi_thread")]
async fn a_forfeit_without_the_operators_half_is_completed_at_start() {
	let (mut r, a_held, a, pid, a_new, nonce) = round_awaiting_forfeit().await;
	hand_over(&r, &a_held, &a, &pid, &a_new, &nonce).await;
	r.server.stop();
	let (pg, conn) = tokio_postgres::connect(&r.config.database, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(conn);
	assert_eq!(pg.execute("UPDATE forfeit SET operator_sig = NULL WHERE leaf_id = $1", &[&&a_held.id.0[..]]).await.unwrap(), 1);
	let entries = r.signer_entries().await.len();
	r.server = Server::start(&r.config).await.unwrap();
	let fs = r.server.store.forfeits_of(&a_held.id.0).await.unwrap();
	assert_eq!(fs.len(), 1, "the forfeit is whole again");
	let left: i64 = pg.query_one("SELECT count(*) FROM forfeit WHERE operator_sig IS NULL", &[]).await.unwrap().get(0);
	assert_eq!(left, 0);
	assert_eq!(r.signer_entries().await.len(), entries, "the signer's record did not grow");
	println!("a forfeit without the operator's half: given it at start; the signer's record still {} entries", entries);
}

/// A copy taken before twelve messages were signed (six transfers, two each)
/// is refused, naming the first ten entries it does not know and saying there
/// may be more: the check stops there, rather than read the whole of a long
/// record against a database far older than it.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_far_older_than_the_record_is_named_by_its_first_entries() {
	let mut r = Running::start().await;
	let s = xonly(&r.s);
	let x = r.x;
	let mut coins = vec![];
	for who in ["E", "F", "G"] {
		let (held, tx) = credited_board(&mut r, &keypair(who), x).await;
		coins.push((held, tx));
	}
	let copy = backup(&mut r).await;
	let policy = r.policy();
	for (k, (held, tx)) in coins.into_iter().enumerate() {
		let mut held = held;
		let bases = vec![tx];
		for hop in 0..2 {
			let valid = held.record.resolve(&bases, &policy).unwrap();
			let key = keypair(&format!("hop {} {}", k, hop));
			let (leaf, nonce) = new_leaf(&key);
			let kept = valid.value - MARGIN;
			let done = r.http.post("cosign_transfer", &transfer_body(&[(&held, valid, kept)], &[(x, kept - MARGIN, leaf)], s, r.chain)).ok();
			let record = CoinRecord::from_bytes(&unhex(done["outputs"][0]["record"].as_str().unwrap())).unwrap();
			held = common::client::Held { key, nonce, id: done["outputs"][0]["leaf_id"].as_str().unwrap().parse().unwrap(), record };
		}
	}
	assert_eq!(r.signer_entries().await.len(), 12);
	restore(&mut r, &copy).await;
	let e = Server::start(&r.config).await.err().expect("no start on a copy older than twelve entries");
	println!("start on a copy older than twelve entries: {}", e);
	let e = e.to_string();
	assert!(e.contains("entry 1,") && e.contains("entry 10,") && !e.contains("entry 11,"), "{}", e);
	assert!(e.ends_with("; and maybe more"), "{}", e);
}
