//! The watcher's whole pass reads only the batches something touched (the
//! log the triggers of `V53__pass_reads.sql` fill), those a date called for,
//! and those a step acted on, failed on or left to try again in the last
//! pass: what is settled is not read again. Each test runs with no slice of
//! batches read in order (`[watcher] read_slice = 0`), so nothing but the
//! log and the passes' own retention brings a batch back, at the public
//! testnet's settings (batches without a sweep, but in case 6; finality at
//! certification with `anchor_depth` 0), the watcher driven a pass at a time.
//!
//! 1. A late change to a batch it stopped reading: a lowest node of two
//!    owners, one of whom released it, is read and left; the batch is then
//!    not read again. The other owner releases a day's worth of passes later
//!    and the next pass reads the batch and reclaims the node.
//! 2. A transaction final yesterday that a reorganisation un-mines today: the
//!    reclaim is final and its batch no longer read; its block is
//!    disconnected, and the next pass reads the batch again. The nursery puts
//!    the same reclaim back; no second reclaim is built.
//! 3. A late commit by a transaction older than the log's read point, and a
//!    batch that changes while a pass reads it: a transaction touches a
//!    batch and stays open across a whole pass; the pass does not read the
//!    batch, nor forget the touch; once it commits, the next pass reads it.
//! 4. A collection that fails before it publishes anything: an accumulator
//!    batch's service horizon passes while the signer drops every request
//!    for the operator's exit authorisations, so each slot's step fails and
//!    is carried past. The next passes read the batch though nothing touches
//!    it, and once the signer answers again, the collection goes out.
//! 5. A reclaim waiting on an atom of its connector asset: a tree's lowest
//!    node both of whose owners released it, and a slot of an accumulator
//!    batch its owner released. The reclaim issues the atom; the issuance
//!    stays out of the chain over several passes, then confirms, which
//!    touches no batch. Every pass reads the batch, nothing touching it,
//!    until the reclaim goes out.
//! 6. A service horizon set, or moved, behind the date the passes have taken
//!    the batches due up to: a batch with a sweep is given one already past
//!    (`collect_sweep_batches_before`, `Store::sweep_batch_horizons`), and
//!    another one moved there from a horizon in the future. The change
//!    touches the batch, and the next pass collects it early: the path to a
//!    coin of it given up comes on the chain.
//!
//! Needs `SEQUENTIAD_EXEC` and `ARCA_TEST_POSTGRES`.

mod common;

use std::time::Duration;

use elements::hashes::Hash;
use elements::{AssetId, Txid};
use serde_json::{json, Value};

use common::accumulator;
use common::flow::{log, of_kind, refresh, release, settle, txid, Coin, Refreshed};
use common::keys::keypair;
use common::node;
use common::rounds::{advance_mtp, credited_board, mtp};
use common::running::Running;
use common::signer::SignerTap;
use server::server::{AssetSection, Config};
use server::store::WatcherTxRow;

/// The service horizon of the batches without a sweep in the accumulator
/// cases: five days, so a coin of the first round is still taken for two
/// days before its exit deadline.
const HORIZON: u32 = 5 * 86_400;

async fn start() -> Running {
	start_tuned(|_| {}).await
}

/// [`start`] with its configuration then changed by `tune`.
async fn start_tuned<F: FnOnce(&mut Config)>(tune: F) -> Running {
	let mut r = Running::start_with(|c, y| {
		c.assets.push(AssetSection::new(y, common::running::MIN_LEAF));
		c.batches.no_sweep = true;
		c.finality.anchor_depth = 0;
		c.watcher.read_slice = 0;
		tune(c);
	}).await;
	let x = r.x;
	for _ in 0..4 {
		r.fund_wallet_in(x, 50_000_000).await;
	}
	r.produce().await;
	r.bury().await;
	r.synced().await;
	r
}

async fn db(r: &Running) -> tokio_postgres::Client {
	let (client, conn) = tokio_postgres::connect(&r.db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(async move {
		let _ = conn.await;
	});
	client
}

/// [`start`] building accumulator batches without a sweep (1 % of their
/// leaves expected to leave on their own), served for [`HORIZON`].
async fn start_accumulators() -> Running {
	start_tuned(|c| {
		c.batches.holder_batches = Some(0);
		c.batches.accumulator_exit_rate_ppm = Some(10_000);
		c.batches.collect_after_seconds = Some(HORIZON);
	}).await
}

/// A whole pass, then everything it published settled: the batches it read.
async fn pass(r: &Running) -> Vec<(i64, u32)> {
	let read = pass_alone(r).await;
	settle(r).await;
	read
}

/// A whole pass, no block after it: the batches it read.
async fn pass_alone(r: &Running) -> Vec<(i64, u32)> {
	r.synced().await;
	r.server.watcher.pass().await.unwrap();
	r.server.watcher.last_read()
}

/// Passes until one does not read `batch`: what touched it acted on and
/// settled.
async fn settled(r: &Running, batch: (i64, u32)) {
	for _ in 0..12 {
		if !pass(r).await.contains(&batch) {
			return;
		}
	}
	panic!("the batch {:?} settles", batch);
}

/// Takes every touch of `batch` out of the log, whatever logged it, so only
/// the passes' own retention of the batch can bring it back: how many there
/// were.
async fn untouched(c: &tokio_postgres::Client, batch: (i64, u32)) -> u64 {
	c.execute("DELETE FROM watch_touch WHERE round_id = $1 AND vout = $2", &[&batch.0, &(batch.1 as i32)]).await.unwrap()
}

/// The batch of the round `round` (its one batch in X).
async fn batch_of(c: &tokio_postgres::Client, round: &Txid) -> (i64, u32) {
	let row = c.query_one("SELECT b.round_id, b.vout FROM batch b JOIN round r USING (round_id) WHERE r.txid = $1",
		&[&round.to_byte_array().to_vec()]).await.unwrap();
	(row.get(0), row.get::<_, i32>(1) as u32)
}

async fn reclaims(r: &Running) -> Vec<server::store::WatcherTxRow> {
	log(r).await.into_iter().filter(|w| w.kind == "reclaim").collect()
}

/// Two boards refreshed into one round: their two leaves under one lowest
/// node, and the round.
async fn two_leaves(r: &mut Running) -> (Vec<Refreshed>, Txid) {
	let x = r.x;
	let mut coins = vec![];
	for i in 0..2 {
		let (held, tx) = credited_board(r, &keypair(&format!("PR board {}", i)), x).await;
		coins.push(Coin { held, bases: vec![tx] });
	}
	let keys: Vec<_> = (0..2).map(|i| keypair(&format!("PR leaf {}", i))).collect();
	let pairs: Vec<(&Coin, &_)> = coins.iter().zip(keys.iter()).collect();
	let out = refresh(r, &pairs).await;
	let round = out[0].round.txid();
	(out, round)
}

/// Refreshes `x`'s coin and releases its lowest node.
async fn refresh_and_release(r: &mut Running, x: &Refreshed, tag: &str) {
	let k = keypair(tag);
	let done = refresh(r, &[(&x.new, &k)]).await;
	release(r, &done[0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_release_and_a_reorganisation_are_read_again() {
	let mut r = start().await;
	let c = db(&r).await;
	let (leaves, round) = two_leaves(&mut r).await;
	let batch = batch_of(&c, &round).await;
	println!("round {}: batch {:?}, two leaves", round, batch);

	// 1. One owner releases; the node waits for the other.
	refresh_and_release(&mut r, &leaves[0], "PR leaf 0, again").await;
	let first = pass(&r).await;
	assert!(first.contains(&batch), "the release touched the batch: {:?}", first);
	// Settled: what the passes published for it (or for the round, its
	// boards' forfeits) final, nothing touches it any more.
	let mut settled = false;
	for _ in 0..8 {
		if !pass(&r).await.contains(&batch) {
			settled = true;
			break;
		}
	}
	assert!(settled, "the batch settles");
	for _ in 0..3 {
		let read = pass(&r).await;
		assert!(!read.contains(&batch), "a batch nothing touched is not read again: {:?}", read);
	}
	assert!(reclaims(&r).await.is_empty(), "no reclaim while one owner has not released");
	println!("one release: the batch read once, then not again over 3 passes; no reclaim");

	// The other owner, late.
	refresh_and_release(&mut r, &leaves[1], "PR leaf 1, again").await;
	if std::env::var("OP9_MUTANT").is_ok_and(|v| v == "no_release_trigger") {
		// The mutant: the release's touch lost.
		c.batch_execute("DELETE FROM watch_touch").await.unwrap();
	}
	let mut found = false;
	for _ in 0..4 {
		let read = pass(&r).await;
		if !reclaims(&r).await.is_empty() {
			assert!(read.contains(&batch) || found, "the reclaim came from a pass that read the batch");
			found = true;
			break;
		}
	}
	assert!(found, "the late release was read and the node reclaimed");
	for _ in 0..3 {
		pass(&r).await;
	}
	let rc = reclaims(&r).await;
	assert_eq!(rc.len(), 1);
	assert_eq!(rc[0].state, server::store::NurseryState::Final);
	let rtx = Txid::from_byte_array(rc[0].txid);
	let mut settled = false;
	for _ in 0..8 {
		if !pass(&r).await.contains(&batch) {
			settled = true;
			break;
		}
	}
	assert!(settled, "the reclaim final: the batch is not read again");
	println!("the late release: the batch read, the node reclaimed by {} (final), then not read again", rtx);

	// 2. The reclaim's block disconnected: final yesterday, un-mined today.
	let v: Value = r.rt.client().call("getrawtransaction", &[json!(rtx.to_string()), json!(true)]).unwrap();
	let block: elements::BlockHash = v["blockhash"].as_str().unwrap().parse().unwrap();
	node::invalidate(&r.rt, &block);
	tokio::task::block_in_place(|| r.rt.node.restart(&["-persistmempool=0"])).unwrap();
	let store = r.server.store.clone();
	let t = rtx.to_byte_array();
	let mut gone = false;
	for _ in 0..100 {
		r.server.nursery.pass().await.unwrap();
		if store.nursery_get(&t).await.unwrap().is_some_and(|n| n.state != server::store::NurseryState::Final) {
			gone = true;
			break;
		}
		tokio::time::sleep(Duration::from_millis(200)).await;
	}
	assert!(gone, "the nursery no longer holds the reclaim final");
	r.server.watcher.pass().await.unwrap();
	let read = r.server.watcher.last_read();
	assert!(read.contains(&batch), "the disconnection touched the batch, and the pass read it: {:?}", read);
	println!("the reclaim's block disconnected: the next pass read the batch again");
	// The nursery puts the reclaim back, trying again every 30 s
	// (`rebroadcast_interval`) when the node refuses it (its parent, out of
	// the chain with it, not back yet): three intervals is enough.
	let until = std::time::Instant::now() + Duration::from_secs(90);
	while std::time::Instant::now() < until {
		pass(&r).await;
		if reclaims(&r).await.iter().all(|w| w.state == server::store::NurseryState::Final) {
			break;
		}
		tokio::time::sleep(Duration::from_millis(500)).await;
	}
	let rc = reclaims(&r).await;
	assert!(rc.iter().all(|w| w.state == server::store::NurseryState::Final), "the reclaim put back and final again: {:?}",
		rc.iter().map(|w| w.state).collect::<Vec<_>>());
	assert_eq!(rc.len(), 1, "no second reclaim was built");
	assert_eq!(Txid::from_byte_array(rc[0].txid), rtx, "the same reclaim, put back");
	let n = store.nursery_get(&t).await.unwrap().unwrap();
	println!("the same reclaim {}, no second one; the nursery holds it {:?} after {} broadcast(s), last: {:?}", rtx, n.state,
		n.broadcasts, n.last_result);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_touch_committed_after_the_read_point_is_read_by_the_next_pass() {
	let mut r = start().await;
	let c = db(&r).await;
	let (_, round) = two_leaves(&mut r).await;
	let batch = batch_of(&c, &round).await;
	let mut settled = false;
	for _ in 0..8 {
		if !pass(&r).await.contains(&batch) {
			settled = true;
			break;
		}
	}
	assert!(settled, "settled: not read");

	// A transaction touches the batch and stays open across a whole pass,
	// which reads while it runs.
	let late = db(&r).await;
	late.batch_execute("BEGIN;").await.unwrap();
	let late_xid: String = late.query_one("INSERT INTO watch_touch (round_id, vout) VALUES ($1, $2) RETURNING xid::text",
		&[&batch.0, &(batch.1 as i32)]).await.unwrap().get(0);
	let during = pass(&r).await;
	assert!(!during.contains(&batch), "an uncommitted touch is not seen: {:?}", during);
	let kept: i64 = c.query_one("SELECT count(*) FROM watch_touch", &[]).await.unwrap().get(0);
	println!("a pass while the touching transaction is open: the batch not read; touches the log keeps (others cannot see it): {}", kept);
	late.batch_execute("COMMIT;").await.unwrap();
	// Older transactions in tests sharing the cluster can pin pg_snapshot_xmin.
	// Wait until the next pass can forget this touch as soon as it reads it.
	let advanced = tokio::time::timeout(Duration::from_secs(30), async {
		loop {
			let row = c.query_one("SELECT pg_snapshot_xmin(pg_current_snapshot()) > $1::text::xid8", &[&late_xid]).await.unwrap();
			if row.get::<_, bool>(0) {
				break;
			}
			tokio::time::sleep(Duration::from_millis(50)).await;
		}
	}).await;
	assert!(advanced.is_ok(), "pg_snapshot_xmin did not advance past late xid {} within 30 seconds", late_xid);
	let after = pass(&r).await;
	assert!(after.contains(&batch), "the touch committed after the read point is read by the next pass: {:?}", after);
	let next = pass(&r).await;
	assert!(!next.contains(&batch), "read once, then forgotten: {:?}", next);
	println!("committed late: read by the next pass, then forgotten");
}

/// `n` boards refreshed into one accumulator batch without a sweep: the
/// coins refreshed, the batch, and its root.
async fn one_accumulator(r: &mut Running, tag: &str, n: usize) -> (Vec<accumulator::Out>, (i64, u32), [u8; 32]) {
	let x = r.x;
	let mut boards = vec![];
	for i in 0..n {
		let (held, tx) = credited_board(r, &keypair(&format!("{} board {}", tag, i)), x).await;
		boards.push(Coin { held, bases: vec![tx] });
	}
	let out = accumulator::refresh(r, tag, &boards.iter().collect::<Vec<_>>(), &vec![false; n]).await;
	let accumulator::New::Acc(v) = &out[0].new else { panic!("a slot of an accumulator batch: the operator built a tree") };
	let row = r.server.store.round_by_txid(&v.round_txid.to_byte_array()).await.unwrap().unwrap();
	let (batch, root) = ((row.round_id, v.batch_vout), v.policy.root);
	println!("round {}: an accumulator batch without a sweep {:?} of {} slots", v.round_txid, batch, n);
	(out, batch, root)
}

/// The watcher's exits of slots of the accumulator batch of root `root`.
async fn exits(r: &Running, root: &[u8; 32]) -> Vec<WatcherTxRow> {
	of_kind(r, "unroll").await.into_iter().filter(|w| w.subject == root.to_vec()).collect()
}

/// Whether a block of the active chain holds `txid`.
fn in_a_block(r: &Running, txid: &Txid) -> bool {
	r.rt.client().call::<Value>("getrawtransaction", &[json!(txid.to_string()), json!(true)]).ok()
		.and_then(|v| v["confirmations"].as_u64()).unwrap_or(0) > 0
}

#[tokio::test(flavor = "multi_thread")]
async fn a_collection_failed_before_publishing_is_tried_again() {
	let mut r = start_accumulators().await;
	let c = db(&r).await;
	let (_, batch, root) = one_accumulator(&mut r, "PR collected", 6).await;
	settled(&r, batch).await;
	let created = r.server.store.round(batch.0).await.unwrap().unwrap().created_mtp;

	// The signer drops every request for the operator's exit
	// authorisations, which take a slot out at the horizon: the collection
	// of each slot fails, and is carried past, before anything is published.
	let tap = SignerTap::on(&r.signer);
	tap.cut(Some("accumulator_exit"));
	let now = mtp(&r).to_consensus_u32();
	advance_mtp(&r, (created + HORIZON + 600).saturating_sub(now)).await;
	let first = pass(&r).await;
	assert!(first.contains(&batch), "the horizon came due: the pass read the batch: {:?}", first);
	assert!(exits(&r, &root).await.is_empty(), "nothing goes out without the operator's exit authorisation");
	for n in 1..=2 {
		let gone = untouched(&c, batch).await;
		let read = pass(&r).await;
		assert!(read.contains(&batch), "pass {} after the failed collection reads the batch, nothing touching it ({} touch(es) \
			taken out): {:?}", n, gone, read);
		assert!(exits(&r, &root).await.is_empty(), "still nothing out while the signer drops the requests");
	}
	println!("the collection failed before publishing: the batch read by the next two passes, nothing touching it");

	// The signer answers again: the next pass, which reads the batch for
	// nothing but its failed collection, takes a slot out.
	tap.cut(None);
	let gone = untouched(&c, batch).await;
	let read = pass(&r).await;
	assert!(read.contains(&batch), "the batch is read once the signer answers ({} touch(es) taken out): {:?}", gone, read);
	let out = exits(&r, &root).await;
	assert!(!out.is_empty(), "the collection, tried again, took a slot out");
	assert!(out[0].detail.contains("by the operator's authorisation"), "{}", out[0].detail);
	println!("the signer back: {} {}", txid(&out[0]), out[0].detail);
	drop(tap);
}

/// The issuances of an atom of the connector asset `m` in the watcher's log.
async fn issues_of(r: &Running, m: AssetId) -> Vec<WatcherTxRow> {
	let subject = m.into_inner().to_byte_array().to_vec();
	of_kind(r, "issue").await.into_iter().filter(|w| w.subject == subject).collect()
}

/// `batch`, released, waits for its reclaim (`reclaim` picks it out of the
/// log) on an atom of the connector asset `m` its releases name, which
/// nothing has issued. The first pass reads the batch, which the releases
/// touched, and issues the atom. The issuance stays out of the chain over
/// three more passes, each of which reads the batch, nothing touching it
/// (whatever did is taken out of the log before each); then it confirms,
/// touching no batch, and the passes go on reading the batch until the
/// reclaim goes out.
async fn waits_on_its_connector<F: Fn(&WatcherTxRow) -> bool>(r: &Running, c: &tokio_postgres::Client, batch: (i64, u32), m: AssetId,
	reclaim: F)
{
	let first = pass_alone(r).await;
	assert!(first.contains(&batch), "the releases touched the batch: {:?}", first);
	let issued = issues_of(r, m).await;
	assert_eq!(issued.len(), 1, "the reclaim issued an atom of {}", m);
	let issue = txid(&issued[0]);
	assert!(!log(r).await.iter().any(&reclaim), "no reclaim without the atom");
	println!("the releases read: an atom of {} issued by {}", m, issue);
	for n in 1..=3 {
		let gone = untouched(c, batch).await;
		let read = pass_alone(r).await;
		assert!(read.contains(&batch), "pass {} with the issuance out of the chain reads the batch, nothing touching it ({} touch(es) \
			taken out): {:?}", n, gone, read);
		assert!(!in_a_block(r, &issue), "the issuance is out of the chain still");
		assert_eq!(issues_of(r, m).await.len(), 1, "the atom is issued once");
		assert!(!log(r).await.iter().any(&reclaim), "no reclaim without the atom");
	}
	println!("the issuance {} out of the chain over three passes: each read the batch", issue);

	// The issuance confirms: nothing touches the batch for it.
	settle(r).await;
	assert!(in_a_block(r, &issue), "the issuance is in a block");
	let mut done = None;
	for n in 1..=4 {
		let gone = untouched(c, batch).await;
		let read = pass(r).await;
		assert!(read.contains(&batch), "pass {} after the issuance confirmed reads the batch, nothing touching it ({} touch(es) \
			taken out): {:?}", n, gone, read);
		if let Some(w) = log(r).await.into_iter().find(|w| reclaim(w)) {
			done = Some(w);
			break;
		}
	}
	let w = done.expect("the reclaim went out once its atom was in the chain");
	println!("the atom in the chain: the reclaim {} went out: {}", txid(&w), w.detail);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tree_reclaim_waiting_on_its_connector_atom_is_read_until_it_goes_out() {
	let mut r = start().await;
	let c = db(&r).await;
	let (leaves, round) = two_leaves(&mut r).await;
	let batch = batch_of(&c, &round).await;
	settled(&r, batch).await;
	// Both owners refresh in one round and release the lowest node: its
	// reclaim takes an atom of that round's connector asset.
	let keys = [keypair("PR connector 0"), keypair("PR connector 1")];
	let done = refresh(&mut r, &[(&leaves[0].new, &keys[0]), (&leaves[1].new, &keys[1])]).await;
	for x in &done {
		release(&r, x);
	}
	let m = arca_covenant::connector_asset(done[0].round.txid(), done[0].connector_vout);
	println!("both owners released the lowest node of {:?} in round {}, naming {}", batch, done[0].round.txid(), m);
	waits_on_its_connector(&r, &c, batch, m, |w| w.kind == "reclaim").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_accumulator_release_waiting_on_its_connector_atom_is_read_until_it_goes_out() {
	let mut r = start_accumulators().await;
	let c = db(&r).await;
	let (out, batch, root) = one_accumulator(&mut r, "PR slot", 6).await;
	settled(&r, batch).await;
	// Slot 0's owner refreshes and releases it: its release takes an atom of
	// that round's connector asset.
	let again = accumulator::refresh(&mut r, "PR slot, again", &[&out[0].coin], &[true]).await;
	let m = arca_covenant::connector_asset(again[0].round.txid(), again[0].c);
	println!("slot 0 of {:?} released in round {}, naming {}", batch, again[0].round.txid(), m);
	waits_on_its_connector(&r, &c, batch, m, |w| w.kind == "reclaim" && w.subject == root.to_vec()).await;
}

/// The service horizon of the batch `batch`.
async fn horizon_of(r: &Running, batch: (i64, u32)) -> Option<u32> {
	r.server.store.batches(batch.0).await.unwrap().into_iter().find(|b| b.vout == batch.1).unwrap().collect_mtp
}

/// A batch with a sweep: leaf 0's coin given up in a round that is final,
/// its forfeit stored, what a collection takes early. With `first`, its
/// service horizon is set that long after its round, in the future, and
/// read. The passes then take the batches due an hour on; its horizon is set
/// (or moved) to a minute after its round, behind that. The change touches
/// the batch, and the next pass collects it early: the path to the coin
/// given up comes on the chain.
async fn a_horizon_behind_the_passes(first: Option<u32>) {
	let mut r = start_tuned(|c| c.batches.no_sweep = false).await;
	let c = db(&r).await;
	let (leaves, round) = two_leaves(&mut r).await;
	let batch = batch_of(&c, &round).await;
	let given = leaves[0].new.held.id;
	refresh(&mut r, &[(&leaves[0].new, &keypair("PR horizon, given up"))]).await;
	settled(&r, batch).await;
	assert_eq!(horizon_of(&r, batch).await, None, "a batch with a sweep has no horizon of its own");
	let created = r.server.store.round(batch.0).await.unwrap().unwrap().created_mtp;
	if let Some(after) = first {
		let (set, _, _) = r.server.store.sweep_batch_horizons(Some((u32::MAX, after))).await.unwrap();
		assert!(set >= 1);
		assert_eq!(horizon_of(&r, batch).await, Some(created + after));
		let read = pass(&r).await;
		assert!(read.contains(&batch), "the horizon set touched the batch: {:?}", read);
		settled(&r, batch).await;
		println!("the horizon set {} s after the round, in the future: read once", after);
	}
	advance_mtp(&r, 3_600).await;
	pass(&r).await;
	let due = r.server.store.watch_cursor("due_mtp").await.unwrap().expect("the passes' date");
	let (set, _, _) = r.server.store.sweep_batch_horizons(Some((u32::MAX, 60))).await.unwrap();
	assert!(set >= 1);
	let at = horizon_of(&r, batch).await.expect("a horizon");
	assert_eq!(at, created + 60);
	assert!((at as i64) <= due, "the horizon {} is behind the date the passes took the batches due up to, {}", at, due);
	let read = pass(&r).await;
	assert!(read.contains(&batch), "the horizon {} behind the passes' date {} touched the batch: {:?}", at, due, read);
	let unrolled = of_kind(&r, "unroll").await.into_iter().find(|w| w.detail.contains(&given.to_string()));
	let w = unrolled.expect("the early collection brings the path to the coin given up on the chain");
	println!("the horizon {} behind the passes' date {}: the batch read and collected early: {}", at, due, w.detail);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_horizon_set_behind_the_passes_touches_its_batch() {
	a_horizon_behind_the_passes(None).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_horizon_moved_behind_the_passes_touches_its_batch() {
	a_horizon_behind_the_passes(Some(30 * 86_400)).await;
}
