//! The finality service: through a chain held in memory for the cases a live
//! chain will not produce on demand, and against an anchored proof-of-stake
//! regtest chain for the real thing.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use elements::hashes::Hash;
use elements::Txid;
use serde_json::{json, Value};

use common::db::TestDb;
use common::fake::{tx, FakeChain};
use server::chain::finality::{FinalityError, MEMPOOL_BUDGET};
use server::chain::{Certification, ChainEvent, ChainSource, Finality, FinalityConfig, FinalityService};

fn config(certification: Certification) -> FinalityConfig {
	FinalityConfig {
		anchor_depth: 2, certification, start_height: Some(0), poll_interval: Duration::from_millis(50),
		cert_lookback: 144,
	}
}

async fn service(db: &TestDb, chain: &Arc<FakeChain>) -> Arc<FinalityService> {
	FinalityService::new(db.store.clone(), chain.clone() as Arc<dyn ChainSource>, config(Certification::Required))
		.await.unwrap()
}

/// Drains the events received so far.
fn drain(rx: &mut tokio::sync::broadcast::Receiver<ChainEvent>) -> Vec<ChainEvent> {
	let mut v = vec![];
	while let Ok(e) = rx.try_recv() {
		v.push(e);
	}
	v
}

/// Asserts that `statuses` and `status` both answer `expected` for every
/// txid: with all of them in one batch, in either order, and each in a batch
/// of its own.
async fn assert_statuses_as_status(f: &FinalityService, expected: &[(Txid, Finality)], when: &str) {
	let mut ids: Vec<Txid> = expected.iter().map(|(txid, _)| *txid).collect();
	let mut batches: Vec<Vec<Txid>> = ids.iter().map(|txid| vec![*txid]).collect();
	batches.push(ids.clone());
	ids.reverse();
	batches.push(ids);
	for batch in batches {
		let many = f.statuses(&batch).await.unwrap();
		assert_eq!(many.len(), batch.len(), "{when}: one answer for each txid");
		for (txid, want) in expected.iter().filter(|(txid, _)| batch.contains(txid)) {
			let one = f.status(txid).await.unwrap();
			assert_eq!(many[txid], one, "{when}: statuses answers as status, in a batch of {}", batch.len());
			assert_eq!(one, *want, "{when}");
		}
	}
}

#[tokio::test]
async fn unsettled_settled_final() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let f = service(&db, &chain).await;
	let t = tx("board");
	let txid = t.txid();

	assert_eq!(f.watch(txid, "board").await.unwrap(), Finality::NotInChain);
	let b1 = chain.mine(100, false, vec![t]);
	f.sync().await.unwrap();
	assert_eq!(f.status(&txid).await.unwrap(), Finality::Unsettled { height: 1, block: b1 });

	// Its anchor buried, but no certificate yet: still not final.
	chain.mine(102, false, vec![]);
	f.sync().await.unwrap();
	assert!(matches!(f.status(&txid).await.unwrap(), Finality::Unsettled { .. }));

	// The certificate arrives after its block.
	chain.certify(&b1);
	f.sync().await.unwrap();
	assert_eq!(f.status(&txid).await.unwrap(), Finality::Final { height: 1, block: b1, depth: 2 });

	// The node reports its tip's anchor stale: nothing is final.
	chain.set_anchor_status(true, "stale");
	f.sync().await.unwrap();
	assert_eq!(f.status(&txid).await.unwrap(), Finality::Settled { height: 1, block: b1, depth: 2 });
	chain.set_anchor_status(true, "ok");
	f.sync().await.unwrap();
	assert!(f.status(&txid).await.unwrap().is_final());
}

#[tokio::test]
async fn anchor_depth_counts_parent_blocks() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let f = service(&db, &chain).await;
	let t = tx("round");
	let txid = t.txid();
	f.watch(txid, "round").await.unwrap();
	let b = chain.mine(100, true, vec![t]);
	// Many Sequentia blocks on one parent block bury nothing.
	for _ in 0..5 {
		chain.mine(100, true, vec![]);
	}
	f.sync().await.unwrap();
	assert_eq!(f.status(&txid).await.unwrap(), Finality::Settled { height: 1, block: b, depth: 0 });
	chain.mine(101, true, vec![]);
	f.sync().await.unwrap();
	assert_eq!(f.status(&txid).await.unwrap(), Finality::Settled { height: 1, block: b, depth: 1 });
	chain.mine(102, true, vec![]);
	f.sync().await.unwrap();
	assert_eq!(f.status(&txid).await.unwrap(), Finality::Final { height: 1, block: b, depth: 2 });
}

#[tokio::test]
async fn a_certified_descendant_certifies() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let f = service(&db, &chain).await;
	let t = tx("transfer");
	let txid = t.txid();
	f.watch(txid, "wallet").await.unwrap();
	let b1 = chain.mine(100, false, vec![t]);
	chain.mine(101, false, vec![]);
	f.sync().await.unwrap();
	assert!(matches!(f.status(&txid).await.unwrap(), Finality::Unsettled { .. }));
	chain.mine(102, true, vec![]);
	f.sync().await.unwrap();
	assert_eq!(f.status(&txid).await.unwrap(), Finality::Final { height: 1, block: b1, depth: 2 });
}

#[tokio::test]
async fn explicit_finality_and_the_legacy_tail_change_at_a_fixed_tip() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let genesis = chain.tip().unwrap();
	let f = service(&db, &chain).await;
	let legacy = tx("legacy");
	let activated = tx("activated");
	let (a, b) = (legacy.txid(), activated.txid());
	f.watch(a, "board").await.unwrap();
	f.watch(b, "round").await.unwrap();
	let tail = chain.mine(100, false, vec![legacy]);
	chain.mine(101, false, vec![]);
	let first = chain.mine(102, false, vec![activated]);
	let tip = chain.mine(103, false, vec![]);
	chain.set_explicit(&tip, false, 1);
	chain.set_explicit(&first, true, 2);
	f.sync().await.unwrap();
	assert_eq!(f.status(&b).await.unwrap(), Finality::Settled { height: 3, block: first, depth: 1 });
	assert!(!db.store.block_at(3).await.unwrap().unwrap().certified);
	assert_eq!(f.status(&a).await.unwrap(), Finality::Final { height: 1, block: tail, depth: 3 });
	let statuses = f.statuses(&[a, b]).await.unwrap();
	assert_eq!(statuses[&a], f.status(&a).await.unwrap());
	assert_eq!(statuses[&b], f.status(&b).await.unwrap());
	assert_eq!(f.latest_final().await.unwrap().unwrap().0, 2);

	// A conflict withdraws the proof without disconnecting either block.
	chain.set_explicit(&first, false, 2);
	f.sync().await.unwrap();
	assert_eq!(chain.tip().unwrap(), tip);
	assert_eq!(f.status(&b).await.unwrap(), Finality::Unsettled { height: 3, block: first });
	assert_eq!(f.status(&a).await.unwrap(), Finality::Unsettled { height: 1, block: tail });
	let statuses = f.statuses(&[a, b]).await.unwrap();
	assert_eq!(statuses[&a], f.status(&a).await.unwrap());
	assert_eq!(statuses[&b], f.status(&b).await.unwrap());
	assert_eq!(f.latest_final().await.unwrap(), Some((0, genesis)));

	// A later proof cannot substitute for the explicit target's own proof.
	chain.set_explicit(&tip, true, 1);
	f.sync().await.unwrap();
	assert!(matches!(f.status(&b).await.unwrap(), Finality::Unsettled { .. }));
	chain.set_explicit(&first, true, 2);
	assert!(f.status(&a).await.unwrap().is_final());
	for height in 1..=4 {
		assert!(!db.store.block_at(height).await.unwrap().unwrap().certified);
	}
}

#[tokio::test]
async fn invalid_activation_depth_cannot_release_the_legacy_tail_at_zero() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let genesis = chain.tip().unwrap();
	let mut cfg = config(Certification::Required);
	cfg.anchor_depth = 0;
	let f = FinalityService::new(db.store.clone(), chain.clone() as Arc<dyn ChainSource>, cfg).await.unwrap();
	let legacy = tx("legacy");
	let activated = tx("activation");
	let (a, b) = (legacy.txid(), activated.txid());
	f.watch(a, "board").await.unwrap();
	f.watch(b, "round").await.unwrap();
	let tail = chain.mine(100, false, vec![legacy]);
	chain.mine(100, false, vec![]);
	let first = chain.mine(100, false, vec![activated]);
	let tip = chain.mine(100, false, vec![]);
	chain.set_explicit(&tip, true, 1);
	let mut header = json!({"posfinal": true, "anchorstatus": "standing",
		"unresolvedconflict": false, "chain_operational": true});
	for depth in [None, Some(Value::Null), Some(json!("1")), Some(json!(true)),
		Some(json!(1.5)), Some(json!(0)), Some(json!(-1)), Some(json!(1)), Some(json!(2))] {
		if let Some(depth) = &depth {
			header["anchordepth"] = depth.clone();
		} else {
			header.as_object_mut().unwrap().remove("anchordepth");
		}
		chain.set_explicit_header(&first, &header);
		f.sync().await.unwrap();
		let valid = header["anchordepth"].as_i64().is_some_and(|d| d >= 1);
		for (txid, height, block) in [(a, 1, tail), (b, 3, first)] {
			let expected = if valid { Finality::Final { height, block, depth: 0 } }
				else { Finality::Unsettled { height, block } };
			assert_eq!(f.status(&txid).await.unwrap(), expected, "{depth:?} at height {height}");
			assert_eq!(f.block_final(&block.to_byte_array()).await.unwrap(), Some(valid));
		}
		assert!(!db.store.block_at(3).await.unwrap().unwrap().certified);
		let statuses = f.statuses(&[a, b]).await.unwrap();
		assert_eq!(statuses[&a], f.status(&a).await.unwrap());
		assert_eq!(statuses[&b], f.status(&b).await.unwrap());
		assert_eq!(f.latest_final().await.unwrap(), Some((4, tip)));
		chain.set_explicit(&tip, false, 1);
		assert_eq!(f.latest_final().await.unwrap(), if valid { Some((3, first)) } else { Some((0, genesis)) });
		chain.set_explicit(&tip, true, 1);
	}
}

#[tokio::test]
async fn statuses_answers_as_status_on_certificates() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let f = service(&db, &chain).await;
	let [first, second, twin, third, fourth, fifth, pending, unwatched] =
		["first", "second", "twin", "third", "fourth", "fifth", "pending", "unwatched"].map(tx);
	let [a, b, b_twin, c, d, e, p, u] =
		[&first, &second, &twin, &third, &fourth, &fifth, &pending, &unwatched].map(|t| t.txid());
	for txid in [a, b, b_twin, c, d, e, p] {
		f.watch(txid, "wallet").await.unwrap();
	}
	let absent = |txid| (txid, Finality::NotInChain);
	assert_statuses_as_status(&f, &[a, b, b_twin, c, d, e, p, u].map(absent), "nothing mined").await;

	// Blocks 2 and 3 are not certified, though the anchor of block 2 is buried.
	chain.to_mempool(pending);
	let b1 = chain.mine(100, true, vec![first]);
	let b2 = chain.mine(101, false, vec![second.clone(), twin]);
	let b3 = chain.mine(103, false, vec![third.clone()]);
	f.sync().await.unwrap();
	assert_statuses_as_status(&f, &[
		(a, Finality::Final { height: 1, block: b1, depth: 3 }),
		(b, Finality::Unsettled { height: 2, block: b2 }),
		(b_twin, Finality::Unsettled { height: 2, block: b2 }),
		(c, Finality::Unsettled { height: 3, block: b3 }),
		absent(d), absent(e), absent(p), absent(u),
	], "two blocks not certified").await;

	// The certificate of block 2 arrives late, and says nothing of block 3.
	chain.certify(&b2);
	f.sync().await.unwrap();
	assert_statuses_as_status(&f, &[
		(a, Finality::Final { height: 1, block: b1, depth: 3 }),
		(b, Finality::Final { height: 2, block: b2, depth: 2 }),
		(b_twin, Finality::Final { height: 2, block: b2, depth: 2 }),
		(c, Finality::Unsettled { height: 3, block: b3 }),
		absent(d), absent(e), absent(p), absent(u),
	], "a late certificate").await;

	// Block 4 is certified, and block 3 by it, without a certificate of its own.
	let b4 = chain.mine(105, true, vec![fourth]);
	f.sync().await.unwrap();
	assert!(!db.store.block_at(3).await.unwrap().unwrap().certified);
	assert_statuses_as_status(&f, &[
		(a, Finality::Final { height: 1, block: b1, depth: 5 }),
		(b, Finality::Final { height: 2, block: b2, depth: 4 }),
		(b_twin, Finality::Final { height: 2, block: b2, depth: 4 }),
		(c, Finality::Final { height: 3, block: b3, depth: 2 }),
		(d, Finality::Settled { height: 4, block: b4, depth: 0 }),
		absent(e), absent(p), absent(u),
	], "a certified descendant").await;

	// The tip's anchor goes stale: however deep, nothing is final.
	let b5 = chain.mine(107, false, vec![fifth]);
	chain.set_anchor_status(true, "stale");
	f.sync().await.unwrap();
	assert!(!f.anchor_ok());
	assert_statuses_as_status(&f, &[
		(a, Finality::Settled { height: 1, block: b1, depth: 7 }),
		(b, Finality::Settled { height: 2, block: b2, depth: 6 }),
		(b_twin, Finality::Settled { height: 2, block: b2, depth: 6 }),
		(c, Finality::Settled { height: 3, block: b3, depth: 4 }),
		(d, Finality::Settled { height: 4, block: b4, depth: 2 }),
		(e, Finality::Unsettled { height: 5, block: b5 }),
		absent(p), absent(u),
	], "a stale anchor").await;
	chain.set_anchor_status(true, "ok");
	f.sync().await.unwrap();
	assert!(f.anchor_ok());
	assert_statuses_as_status(&f, &[
		(a, Finality::Final { height: 1, block: b1, depth: 7 }),
		(b, Finality::Final { height: 2, block: b2, depth: 6 }),
		(b_twin, Finality::Final { height: 2, block: b2, depth: 6 }),
		(c, Finality::Final { height: 3, block: b3, depth: 4 }),
		(d, Finality::Final { height: 4, block: b4, depth: 2 }),
		(e, Finality::Unsettled { height: 5, block: b5 }),
		absent(p), absent(u),
	], "the anchor ok again").await;

	// Blocks 3 to 5 go, certified and not. The third transaction confirms
	// again, in a block nothing certifies.
	chain.rewind_to(2);
	let c3 = chain.mine(104, false, vec![third]);
	f.sync().await.unwrap();
	let after_reorg = [
		(a, Finality::Final { height: 1, block: b1, depth: 4 }),
		(b, Finality::Final { height: 2, block: b2, depth: 3 }),
		(b_twin, Finality::Final { height: 2, block: b2, depth: 3 }),
		(c, Finality::Unsettled { height: 3, block: c3 }),
		absent(d), absent(e), absent(p), absent(u),
	];
	assert_statuses_as_status(&f, &after_reorg, "a reorg").await;

	// A service started again over the same store, before and after its first
	// pass.
	drop(f);
	let f = service(&db, &chain).await;
	assert_statuses_as_status(&f, &after_reorg, "a restart, before the first pass").await;
	f.sync().await.unwrap();
	assert_statuses_as_status(&f, &after_reorg, "a restart").await;

	// Started again while the anchor is stale.
	drop(f);
	chain.set_anchor_status(true, "stale");
	let f = service(&db, &chain).await;
	assert!(!f.anchor_ok());
	let stale = [
		(a, Finality::Settled { height: 1, block: b1, depth: 4 }),
		(b, Finality::Settled { height: 2, block: b2, depth: 3 }),
		(b_twin, Finality::Settled { height: 2, block: b2, depth: 3 }),
		(c, Finality::Unsettled { height: 3, block: c3 }),
		absent(d), absent(e), absent(p), absent(u),
	];
	assert_statuses_as_status(&f, &stale, "a restart on a stale anchor, before the first pass").await;
	f.sync().await.unwrap();
	assert_statuses_as_status(&f, &stale, "a restart on a stale anchor").await;

	// The chain reorganises while no service runs.
	drop(f);
	chain.set_anchor_status(true, "ok");
	chain.rewind_to(1);
	let d2 = chain.mine(105, true, vec![second]);
	let f = service(&db, &chain).await;
	f.sync().await.unwrap();
	assert_statuses_as_status(&f, &[
		(a, Finality::Final { height: 1, block: b1, depth: 5 }),
		(b, Finality::Settled { height: 2, block: d2, depth: 0 }),
		absent(b_twin), absent(c), absent(d), absent(e), absent(p), absent(u),
	], "a reorg while stopped").await;
}

#[tokio::test]
async fn statuses_answers_as_status_on_explicit_proofs() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let f = service(&db, &chain).await;
	let [certified, tail, first, second, third, unwatched] =
		["certified", "tail", "first", "second", "third", "unwatched"].map(tx);
	let [l, t, a, b, c, u] = [&certified, &tail, &first, &second, &third, &unwatched].map(|t| t.txid());
	for txid in [l, t, a, b, c] {
		f.watch(txid, "wallet").await.unwrap();
	}

	// A certified legacy block, one left without a certificate, and three
	// explicit blocks whose proofs are still to come.
	let b1 = chain.mine(100, true, vec![certified]);
	let b2 = chain.mine(101, false, vec![tail]);
	let b3 = chain.mine(102, false, vec![first]);
	let b4 = chain.mine(103, false, vec![second.clone()]);
	let b5 = chain.mine(104, false, vec![third]);
	for (block, depth) in [(&b3, 3), (&b4, 2), (&b5, 1)] {
		chain.set_explicit(block, false, depth);
	}
	f.sync().await.unwrap();
	assert_statuses_as_status(&f, &[
		(l, Finality::Final { height: 1, block: b1, depth: 4 }),
		(t, Finality::Unsettled { height: 2, block: b2 }),
		(a, Finality::Unsettled { height: 3, block: b3 }),
		(b, Finality::Unsettled { height: 4, block: b4 }),
		(c, Finality::Unsettled { height: 5, block: b5 }),
		(u, Finality::NotInChain),
	], "no explicit proof yet").await;

	// The first explicit block's proof arrives late, and settles the legacy
	// block below it. The tip's proof settles no explicit block but its own.
	chain.set_explicit(&b3, true, 3);
	chain.set_explicit(&b5, true, 1);
	f.sync().await.unwrap();
	assert_statuses_as_status(&f, &[
		(l, Finality::Final { height: 1, block: b1, depth: 4 }),
		(t, Finality::Final { height: 2, block: b2, depth: 3 }),
		(a, Finality::Final { height: 3, block: b3, depth: 2 }),
		(b, Finality::Unsettled { height: 4, block: b4 }),
		(c, Finality::Settled { height: 5, block: b5, depth: 0 }),
		(u, Finality::NotInChain),
	], "a late explicit proof").await;

	chain.set_anchor_status(true, "stale");
	f.sync().await.unwrap();
	assert!(!f.anchor_ok());
	assert_statuses_as_status(&f, &[
		(l, Finality::Settled { height: 1, block: b1, depth: 4 }),
		(t, Finality::Settled { height: 2, block: b2, depth: 3 }),
		(a, Finality::Settled { height: 3, block: b3, depth: 2 }),
		(b, Finality::Unsettled { height: 4, block: b4 }),
		(c, Finality::Settled { height: 5, block: b5, depth: 0 }),
		(u, Finality::NotInChain),
	], "a stale anchor").await;
	chain.set_anchor_status(true, "ok");

	// Blocks 4 and 5 go, and the second transaction confirms again in a block
	// without its proof.
	chain.rewind_to(3);
	let c4 = chain.mine(105, false, vec![second]);
	chain.set_explicit(&c4, false, 1);
	f.sync().await.unwrap();
	let after_reorg = [
		(l, Finality::Final { height: 1, block: b1, depth: 5 }),
		(t, Finality::Final { height: 2, block: b2, depth: 4 }),
		(a, Finality::Final { height: 3, block: b3, depth: 3 }),
		(b, Finality::Unsettled { height: 4, block: c4 }),
		(c, Finality::NotInChain),
		(u, Finality::NotInChain),
	];
	assert_statuses_as_status(&f, &after_reorg, "a reorg").await;

	drop(f);
	let f = service(&db, &chain).await;
	assert_statuses_as_status(&f, &after_reorg, "a restart, before the first pass").await;
	f.sync().await.unwrap();
	assert_statuses_as_status(&f, &after_reorg, "a restart").await;
}

#[tokio::test]
async fn rollback_disconnects_and_reports() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let f = service(&db, &chain).await;
	let mut rx = f.subscribe();
	let t = tx("board");
	let txid = t.txid();
	f.watch(txid, "board").await.unwrap();
	chain.mine(100, true, vec![]);
	let b2 = chain.mine(101, true, vec![t.clone()]);
	chain.mine(103, true, vec![]);
	chain.mine(104, true, vec![]);
	f.sync().await.unwrap();
	assert_eq!(f.status(&txid).await.unwrap(), Finality::Final { height: 2, block: b2, depth: 3 });
	let gen_before = f.disconnect_gen();
	drain(&mut rx);

	// The anchor of block 2 is orphaned: the node drops blocks 2 to 4, final
	// as block 2 was.
	chain.rewind_to(1);
	let c2 = chain.mine(102, true, vec![]);
	f.sync().await.unwrap();
	assert!(f.disconnect_gen() > gen_before, "disconnect_gen must increment on rollback");
	let events = drain(&mut rx);
	let disconnected: Vec<u64> = events.iter().filter_map(|e| match e {
		ChainEvent::Disconnected { height, .. } => Some(*height),
		_ => None,
	}).collect();
	assert_eq!(disconnected, vec![4, 3, 2], "tip first: {:?}", events);
	let held: Vec<_> = events.iter().filter_map(|e| match e {
		ChainEvent::Disconnected { watched, .. } if !watched.is_empty() => Some(watched.clone()),
		_ => None,
	}).collect();
	assert_eq!(held, vec![vec![(txid, "board".to_string())]]);
	assert!(events.contains(&ChainEvent::Connected { height: 2, hash: c2 }));
	assert!(matches!(events.last(), Some(ChainEvent::Synced { height: 2, .. })));
	assert_eq!(f.status(&txid).await.unwrap(), Finality::NotInChain);

	// It confirms again on the new branch, and is final again once buried.
	let c3 = chain.mine(102, true, vec![t]);
	chain.mine(104, true, vec![]);
	f.sync().await.unwrap();
	assert_eq!(f.status(&txid).await.unwrap(), Finality::Final { height: 3, block: c3, depth: 2 });
	let kinds: Vec<String> = db.store.chain_events().await.unwrap().into_iter()
		.map(|(k, h, _)| format!("{}{}", &k[..1], h)).collect();
	assert_eq!(kinds.join(" "), "c0 c1 c2 c3 c4 d4 d3 d2 c2 c3 c4");
}

#[tokio::test]
async fn rollback_below_where_it_started() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	for a in 101..=105 {
		chain.mine(a, true, vec![]);
	}
	// Following from height 4 only.
	let mut c = config(Certification::Required);
	c.start_height = Some(4);
	let f = FinalityService::new(db.store.clone(), chain.clone() as Arc<dyn ChainSource>, c).await.unwrap();
	f.sync().await.unwrap();
	assert_eq!(db.store.lowest_block_height().await.unwrap(), Some(4));
	let mut rx = f.subscribe();
	chain.rewind_to(2);
	let t = tx("late");
	f.watch(t.txid(), "board").await.unwrap();
	for a in 106..=108 {
		chain.mine(a, true, vec![t.clone()].into_iter().filter(|_| a == 108).collect());
	}
	f.sync().await.unwrap();
	let events = drain(&mut rx);
	assert!(events.iter().any(|e| matches!(e, ChainEvent::Disconnected { height: 5, .. })));
	assert!(events.iter().any(|e| matches!(e, ChainEvent::Disconnected { height: 4, .. })));
	let tip = db.store.tip_block().await.unwrap().unwrap();
	assert_eq!(tip.height, 5);
	assert_eq!(f.status(&t.txid()).await.unwrap().name(), "settled");
}

#[tokio::test]
async fn rollback_while_stopped() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let t = tx("board");
	{
		let f = service(&db, &chain).await;
		f.watch(t.txid(), "board").await.unwrap();
		chain.mine(100, true, vec![t.clone()]);
		chain.mine(102, true, vec![]);
		f.sync().await.unwrap();
		assert!(f.status(&t.txid()).await.unwrap().is_final());
	}
	// The chain rolls back while no service runs; the next one to start sees
	// it on its first pass.
	chain.rewind_to(0);
	chain.mine(100, true, vec![]);
	let f = service(&db, &chain).await;
	let mut rx = f.subscribe();
	f.sync().await.unwrap();
	let events = drain(&mut rx);
	assert!(events.iter().any(|e| matches!(e, ChainEvent::Disconnected { height: 1, watched, .. } if watched.len() == 1)),
		"{:?}", events);
	assert_eq!(f.status(&t.txid()).await.unwrap(), Finality::NotInChain);
}

#[tokio::test]
async fn watched_after_it_confirmed() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let f = service(&db, &chain).await;
	let t = tx("earlier");
	let b = chain.mine(100, true, vec![t.clone()]);
	chain.mine(102, true, vec![]);
	f.sync().await.unwrap();
	// Not watched when its block was scanned: found from the node at once.
	assert_eq!(f.watch(t.txid(), "board").await.unwrap(), Finality::Final { height: 1, block: b, depth: 2 });
	// A transaction never watched is not reported as in the chain.
	let u = tx("unwatched");
	chain.mine(102, true, vec![u.clone()]);
	f.sync().await.unwrap();
	assert_eq!(f.status(&u.txid()).await.unwrap(), Finality::NotInChain);
}

#[tokio::test]
async fn refuses_a_node_without_finality() {
	let db = TestDb::new().await;
	// No anchor validation.
	let chain = Arc::new(FakeChain::new(true));
	chain.set_anchor_status(false, "not_validated");
	let e = FinalityService::new(db.store.clone(), chain.clone() as Arc<dyn ChainSource>, config(Certification::Required))
		.await.err().unwrap();
	assert!(matches!(&e, FinalityError::Config(m) if m.contains("does not validate its anchors")), "{}", e);
	println!("no anchor validation: {}", e);
	// A chain with no committee, where certification is required.
	let chain = Arc::new(FakeChain::new(false));
	let e = FinalityService::new(db.store.clone(), chain.clone() as Arc<dyn ChainSource>, config(Certification::Required))
		.await.err().unwrap();
	assert!(matches!(&e, FinalityError::Config(m) if m.contains("no committee certificate")), "{}", e);
	println!("no committee: {}", e);
	// Waiving certification on a chain that has a committee.
	let chain = Arc::new(FakeChain::new(true));
	let e = FinalityService::new(db.store.clone(), chain.clone() as Arc<dyn ChainSource>, config(Certification::NotOnThisChain))
		.await.err().unwrap();
	assert!(matches!(&e, FinalityError::Config(m) if m.contains("cannot be left out")), "{}", e);
	println!("waived on a committee chain: {}", e);
	// On a chain without a committee, waived, the anchor alone decides.
	let chain = Arc::new(FakeChain::new(false));
	let f = FinalityService::new(db.store.clone(), chain.clone() as Arc<dyn ChainSource>, config(Certification::NotOnThisChain))
		.await.unwrap();
	let t = tx("no committee");
	f.watch(t.txid(), "board").await.unwrap();
	chain.mine(100, false, vec![t.clone()]);
	chain.mine(102, false, vec![]);
	f.sync().await.unwrap();
	assert!(f.status(&t.txid()).await.unwrap().is_final());
}

/// A mempool of thousands of transactions behind a slow node delays only the
/// sightings: each pass reads the mempool for at most its budget, so blocks
/// are followed and finality advances in every pass, the rest of the mempool
/// is read over the next ones, and the service says how far behind it is.
#[tokio::test]
async fn a_flooded_mempool_never_holds_finality_back() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let f = service(&db, &chain).await;
	for i in 0..5_000 {
		chain.to_mempool(tx(&format!("flood {}", i)));
	}
	// 5 ms a read: 25 s to read the whole mempool.
	chain.set_transaction_delay(Duration::from_millis(5));
	let t = tx("round");
	let txid = t.txid();
	f.watch(txid, "round").await.unwrap();
	chain.mine(100, true, vec![t]);
	chain.mine(102, true, vec![]);

	let t0 = Instant::now();
	f.sync().await.unwrap();
	let took = t0.elapsed();
	assert!(took < MEMPOOL_BUDGET + Duration::from_secs(3), "a pass took {:?}", took);
	assert!(f.status(&txid).await.unwrap().is_final(), "the round is final after the first pass");
	let p = f.progress();
	assert_eq!((p.height, p.node_height, p.anchor_ok), (2, 2, true));
	assert!(p.mempool_behind > 1_000 && p.mempool_behind < 5_000, "{} left of the mempool", p.mempool_behind);
	assert!(p.last_pass_ms >= MEMPOOL_BUDGET.as_millis() as u64);

	// A block mined while the mempool is still being read is followed by the
	// next pass, at once.
	let t2 = tx("round 2");
	f.watch(t2.txid(), "round").await.unwrap();
	chain.mine(104, true, vec![t2.clone()]);
	f.sync().await.unwrap();
	assert_eq!(f.progress().height, 3);
	assert!(matches!(f.status(&t2.txid()).await.unwrap(), Finality::Settled { .. }));

	for _ in 0..10 {
		if f.progress().mempool_behind == 0 {
			break;
		}
		f.sync().await.unwrap();
	}
	assert_eq!(f.progress().mempool_behind, 0, "the whole mempool is read over the following passes");
}

/// While the tip's anchor stands at one Bitcoin height (the parent chain
/// contested above it, the node anchoring at its last uncontested height), a
/// certified round stays settled and the service says since when the anchor
/// has not moved; once it moves two blocks the round is final.
#[tokio::test]
async fn an_anchor_standing_still_is_reported() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let f = service(&db, &chain).await;
	let t = tx("round in a contested hour");
	f.watch(t.txid(), "round").await.unwrap();
	chain.mine(158096, true, vec![t.clone()]);
	f.sync().await.unwrap();
	let first = f.progress();
	assert_eq!(first.anchor_height, 158096);
	// many Sequentia blocks, every one anchored at the same Bitcoin height
	for _ in 0..5 {
		chain.mine(158096, true, vec![]);
		tokio::time::sleep(Duration::from_millis(1100)).await;
		f.sync().await.unwrap();
	}
	let p = f.progress();
	assert_eq!((p.height, p.anchor_height), (6, 158096));
	assert_eq!(p.anchor_since, first.anchor_since, "the anchor has not moved since the round's block");
	assert!(matches!(f.status(&t.txid()).await.unwrap(), Finality::Settled { depth: 0, .. }));
	// Bitcoin settles: two blocks over the anchor
	chain.mine(158098, true, vec![]);
	f.sync().await.unwrap();
	assert!(f.progress().anchor_since > first.anchor_since);
	assert!(f.status(&t.txid()).await.unwrap().is_final());
}

struct CountingSource {
	inner: Arc<FakeChain>,
	single_calls: std::sync::atomic::AtomicUsize,
	batch_calls: std::sync::atomic::AtomicUsize,
	batch_sizes: std::sync::Mutex<Vec<usize>>,
	gate: std::sync::Mutex<Option<Arc<(std::sync::Mutex<usize>, std::sync::Condvar)>>>,
	fail_steady: std::sync::atomic::AtomicBool,
	fail_anchor: std::sync::atomic::AtomicBool,
}

impl CountingSource {
	fn new(inner: Arc<FakeChain>) -> Arc<Self> {
		Arc::new(Self {
			inner,
			single_calls: std::sync::atomic::AtomicUsize::new(0),
			batch_calls: std::sync::atomic::AtomicUsize::new(0),
			batch_sizes: std::sync::Mutex::new(vec![]),
			gate: std::sync::Mutex::new(None),
			fail_steady: std::sync::atomic::AtomicBool::new(false),
			fail_anchor: std::sync::atomic::AtomicBool::new(false),
		})
	}

	fn set_fail_steady(&self, fail: bool) {
		self.fail_steady.store(fail, std::sync::atomic::Ordering::SeqCst);
	}

	fn set_fail_anchor(&self, fail: bool) {
		self.fail_anchor.store(fail, std::sync::atomic::Ordering::SeqCst);
	}

	fn reset(&self) {
		self.single_calls.store(0, std::sync::atomic::Ordering::SeqCst);
		self.batch_calls.store(0, std::sync::atomic::Ordering::SeqCst);
		self.batch_sizes.lock().unwrap().clear();
	}

	fn single_calls(&self) -> usize {
		self.single_calls.load(std::sync::atomic::Ordering::SeqCst)
	}

	fn batch_calls(&self) -> usize {
		self.batch_calls.load(std::sync::atomic::Ordering::SeqCst)
	}

	fn batch_sizes(&self) -> Vec<usize> {
		self.batch_sizes.lock().unwrap().clone()
	}

	fn set_gate(&self, gate: Option<Arc<(std::sync::Mutex<usize>, std::sync::Condvar)>>) {
		*self.gate.lock().unwrap() = gate;
	}

	/// Waits until two callers arrive concurrently (or times out so a failing
	/// test never hangs the blocking pool).
	fn wait_gate(&self) -> Result<(), server::chain::ChainError> {
		let gate = self.gate.lock().unwrap().clone();
		if let Some(g) = gate {
			let (lock, cv) = &*g;
			let mut arrived = lock.lock().unwrap();
			*arrived += 1;
			if *arrived >= 2 {
				cv.notify_all();
			} else {
				let (guard, _) = cv.wait_timeout_while(arrived, Duration::from_secs(3), |n| *n < 2).unwrap();
				if *guard < 2 {
					return Err(server::chain::ChainError::Node("timed out waiting for concurrent reader".into()));
				}
			}
		}
		Ok(())
	}
}

impl ChainSource for CountingSource {
	fn tip(&self) -> Result<elements::BlockHash, server::chain::ChainError> { self.inner.tip() }
	fn header(&self, hash: &elements::BlockHash) -> Result<server::chain::HeaderInfo, server::chain::ChainError> {
		self.inner.header(hash)
	}
	fn header_with_finality(&self, hash: &elements::BlockHash)
		-> Result<(server::chain::HeaderInfo, sequentia_ext::rpc::HeaderFinality), server::chain::ChainError>
	{
		self.inner.header_with_finality(hash)
	}
	fn header_finality(&self, hash: &elements::BlockHash)
		-> Result<sequentia_ext::rpc::HeaderFinality, server::chain::ChainError>
	{
		self.single_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
		self.wait_gate()?;
		self.inner.header_finality(hash)
	}
	fn header_finality_at_tip(&self, hash: &elements::BlockHash)
		-> Result<(sequentia_ext::rpc::HeaderFinality, bool), server::chain::ChainError>
	{
		self.single_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
		self.wait_gate()?;
		self.inner.header_finality_at_tip(hash)
	}
	fn tip_finality_steady(&self, hash: &elements::BlockHash)
		-> Result<server::chain::FinalitySteady, server::chain::ChainError>
	{
		if self.fail_steady.load(std::sync::atomic::Ordering::SeqCst) {
			return Err(server::chain::ChainError::Node("injected rpc error".into()));
		}
		self.inner.tip_finality_steady(hash)
	}
	fn explicit_final_ref_depth(&self, hash: &elements::BlockHash)
		-> Result<Option<u64>, server::chain::ChainError>
	{
		self.inner.explicit_final_ref_depth(hash)
	}
	fn header_finalities(&self, hashes: &[elements::BlockHash])
		-> Result<Vec<sequentia_ext::rpc::HeaderFinality>, server::chain::ChainError>
	{
		self.batch_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
		self.batch_sizes.lock().unwrap().push(hashes.len());
		self.wait_gate()?;
		hashes.iter().map(|h| self.inner.header_finality(h)).collect()
	}
	fn block_txs(&self, hash: &elements::BlockHash) -> Result<Vec<elements::Transaction>, server::chain::ChainError> {
		self.inner.block_txs(hash)
	}
	fn tx_block(&self, txid: &elements::Txid) -> Result<Option<elements::BlockHash>, server::chain::ChainError> {
		self.inner.tx_block(txid)
	}
	fn anchor_status(&self) -> Result<server::chain::AnchorStatus, server::chain::ChainError> {
		if self.fail_anchor.load(std::sync::atomic::Ordering::SeqCst) {
			return Err(server::chain::ChainError::Node("injected anchor rpc error".into()));
		}
		self.inner.anchor_status()
	}
	fn mempool(&self) -> Result<Vec<elements::Txid>, server::chain::ChainError> { self.inner.mempool() }
	fn transaction(&self, txid: &elements::Txid) -> Result<Option<elements::Transaction>, server::chain::ChainError> {
		self.inner.transaction(txid)
	}
	fn broadcast(&self, tx: &elements::Transaction) -> Result<elements::Txid, server::chain::ChainError> {
		self.inner.broadcast(tx)
	}
	fn genesis(&self) -> Result<elements::BlockHash, server::chain::ChainError> { self.inner.genesis() }
	fn fee_rates(&self) -> Result<std::collections::BTreeMap<elements::AssetId, u64>, server::chain::ChainError> {
		self.inner.fee_rates()
	}
	fn relay_floor_per_kvb(&self) -> Result<u64, server::chain::ChainError> { self.inner.relay_floor_per_kvb() }
	fn test_accept(&self, tx: &elements::Transaction)
		-> Result<(bool, Option<String>, Option<u64>), server::chain::ChainError>
	{
		self.inner.test_accept(tx)
	}
	fn unspent(&self, outpoint: &elements::OutPoint, mempool: bool) -> Result<Option<u64>, server::chain::ChainError> {
		self.inner.unspent(outpoint, mempool)
	}
}

#[tokio::test]
async fn legacy_certified_blocks_skip_header_finality_rpc() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let counted = CountingSource::new(chain.clone());
	let f = FinalityService::new(
		db.store.clone(),
		counted.clone() as Arc<dyn ChainSource>,
		config(Certification::Required),
	).await.unwrap();

	let t1 = tx("legacy-uncertified-ancestor");
	let t2 = tx("legacy-certified");
	let t3 = tx("legacy-shallow");
	f.watch(t1.txid(), "wallet").await.unwrap();
	f.watch(t2.txid(), "wallet").await.unwrap();
	f.watch(t3.txid(), "wallet").await.unwrap();

	// Height 1 is uncertified, height 2 is certified (certifies height 1 too),
	// height 3 is certified with anchor depth 0.
	let b1 = chain.mine(100, false, vec![t1.clone()]);
	let b2 = chain.mine(101, true, vec![t2.clone()]);
	let b3 = chain.mine(103, true, vec![t3.clone()]);
	f.sync().await.unwrap();

	counted.reset();
	let all = f.statuses(&[t1.txid(), t2.txid(), t3.txid()]).await.unwrap();
	assert_eq!(all[&t1.txid()], Finality::Final { height: 1, block: b1, depth: 3 });
	assert_eq!(all[&t2.txid()], Finality::Final { height: 2, block: b2, depth: 2 });
	assert_eq!(all[&t3.txid()], Finality::Settled { height: 3, block: b3, depth: 0 });
	assert_eq!(f.status(&t1.txid()).await.unwrap(), Finality::Final { height: 1, block: b1, depth: 3 });
	assert_eq!(f.status(&t3.txid()).await.unwrap(), Finality::Settled { height: 3, block: b3, depth: 0 });
	assert_eq!(f.block_final(&b2.to_byte_array()).await.unwrap(), Some(true));
	assert_eq!(f.block_final(&b3.to_byte_array()).await.unwrap(), Some(false));
	assert_eq!(counted.single_calls(), 0, "legacy certified blocks must not call header_finality");
	assert_eq!(counted.batch_calls(), 0, "legacy certified blocks must not call header_finalities");

	// Stale anchor still downgrades legacy certified blocks to Settled with zero RPCs.
	chain.set_anchor_status(true, "stale");
	f.sync().await.unwrap();
	counted.reset();
	let stale = f.statuses(&[t1.txid(), t2.txid()]).await.unwrap();
	assert_eq!(stale[&t1.txid()], Finality::Settled { height: 1, block: b1, depth: 3 });
	assert_eq!(stale[&t2.txid()], Finality::Settled { height: 2, block: b2, depth: 2 });
	assert_eq!(f.status(&t1.txid()).await.unwrap(), Finality::Settled { height: 1, block: b1, depth: 3 });
	assert_eq!(counted.single_calls(), 0);
	assert_eq!(counted.batch_calls(), 0);
}

#[tokio::test]
async fn statuses_batches_explicit_blocks_and_preserves_per_block_proofs() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let counted = CountingSource::new(chain.clone());
	let f = FinalityService::new(
		db.store.clone(),
		counted.clone() as Arc<dyn ChainSource>,
		config(Certification::Required),
	).await.unwrap();

	let leg = tx("legacy-cert");
	let tail_tx = tx("legacy-tail");
	let e1a = tx("explicit-1a");
	let e1b = tx("explicit-1b");
	let e2 = tx("explicit-2");
	let e3 = tx("explicit-3");
	for t in [&leg, &tail_tx, &e1a, &e1b, &e2, &e3] {
		f.watch(t.txid(), "wallet").await.unwrap();
	}

	let b_leg = chain.mine(100, true, vec![leg.clone()]);
	let b_tail = chain.mine(101, false, vec![tail_tx.clone()]);
	let b_e1 = chain.mine(102, false, vec![e1a.clone(), e1b.clone()]);
	let b_e2 = chain.mine(103, false, vec![e2.clone()]);
	let b_e3 = chain.mine(105, false, vec![e3.clone()]);
	chain.set_explicit(&b_e1, true, 5);
	chain.set_explicit(&b_e2, true, 5);
	chain.set_explicit(&b_e3, true, 1);
	f.sync().await.unwrap();

	counted.reset();
	let res = f.statuses(&[leg.txid(), tail_tx.txid(), e1a.txid(), e1b.txid(), e2.txid(), e3.txid()]).await.unwrap();
	// Only the 4 distinct blocks above highest_certified (b_tail, b_e1, b_e2, b_e3)
	// are read in a single batch; b_leg is skipped and b_e1 is deduplicated.
	assert_eq!(counted.batch_calls(), 1);
	assert_eq!(counted.batch_sizes(), vec![4]);
	// Single calls come only from activation_final binary search for b_tail, never per-block.
	assert!(counted.single_calls() <= 3, "unexpected serial calls: {}", counted.single_calls());
	assert_eq!(res[&leg.txid()], Finality::Final { height: 1, block: b_leg, depth: 5 });
	assert_eq!(res[&tail_tx.txid()], Finality::Final { height: 2, block: b_tail, depth: 4 });
	assert_eq!(res[&e1a.txid()], Finality::Final { height: 3, block: b_e1, depth: 3 });
	assert_eq!(res[&e1b.txid()], Finality::Final { height: 3, block: b_e1, depth: 3 });
	assert_eq!(res[&e2.txid()], Finality::Final { height: 4, block: b_e2, depth: 2 });
	assert_eq!(res[&e3.txid()], Finality::Settled { height: 5, block: b_e3, depth: 0 });

	// Withdrawing b_e1's explicit proof marks b_e1 (and b_tail) Unsettled even
	// though b_e2 and b_e3 remain finalized; b_leg stays Final.
	chain.set_explicit(&b_e1, false, 5);
	counted.reset();
	let res = f.statuses(&[leg.txid(), e1a.txid(), e2.txid(), e3.txid()]).await.unwrap();
	assert_eq!(counted.batch_calls(), 1);
	assert_eq!(counted.batch_sizes(), vec![3]);
	assert_eq!(counted.single_calls(), 0);
	assert_eq!(res[&leg.txid()], Finality::Final { height: 1, block: b_leg, depth: 5 });
	assert_eq!(res[&e1a.txid()], Finality::Unsettled { height: 3, block: b_e1 });
	assert_eq!(res[&e2.txid()], Finality::Final { height: 4, block: b_e2, depth: 2 });
	assert_eq!(res[&e3.txid()], Finality::Settled { height: 5, block: b_e3, depth: 0 });
}

#[tokio::test]
async fn concurrent_readers_do_not_block_each_other() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let counted = CountingSource::new(chain.clone());
	let f = FinalityService::new(
		db.store.clone(),
		counted.clone() as Arc<dyn ChainSource>,
		config(Certification::Required),
	).await.unwrap();

	let ta = tx("reader-a");
	let tb = tx("reader-b");
	f.watch(ta.txid(), "wallet").await.unwrap();
	f.watch(tb.txid(), "wallet").await.unwrap();

	let ba = chain.mine(100, false, vec![ta.clone()]);
	let bb = chain.mine(103, false, vec![tb.clone()]);
	chain.set_explicit(&ba, true, 3);
	chain.set_explicit(&bb, true, 3);
	f.sync().await.unwrap();

	// Both readers must enter ChainSource concurrently to pass the gate;
	// an exclusive lock would serialize them and hit the gate timeout.
	counted.set_gate(Some(Arc::new((std::sync::Mutex::new(0), std::sync::Condvar::new()))));
	let ta_id = [ta.txid()];
	let tb_id = tb.txid();
	let (s_batch, s_one) = tokio::join!(f.statuses(&ta_id), f.status(&tb_id));
	counted.set_gate(None);

	assert_eq!(s_batch.unwrap()[&ta.txid()], Finality::Final { height: 1, block: ba, depth: 3 });
	assert_eq!(s_one.unwrap(), Finality::Settled { height: 2, block: bb, depth: 0 });
}

#[tokio::test]
async fn stored_legacy_certificate_reverts_when_node_reports_explicit() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let genesis = chain.tip().unwrap();
	let counted = CountingSource::new(chain.clone());
	let f = FinalityService::new(
		db.store.clone(),
		counted.clone() as Arc<dyn ChainSource>,
		config(Certification::Required),
	).await.unwrap();

	let t = tx("formerly-legacy");
	f.watch(t.txid(), "wallet").await.unwrap();
	let b = chain.mine(100, true, vec![t.clone()]);
	let tip = chain.mine(102, false, vec![]);
	f.sync().await.unwrap();

	// Initially a certified legacy block: Final with zero RPCs on status/statuses/block_final.
	counted.reset();
	assert_eq!(f.status(&t.txid()).await.unwrap(), Finality::Final { height: 1, block: b, depth: 2 });
	assert_eq!(f.statuses(&[t.txid()]).await.unwrap()[&t.txid()], Finality::Final { height: 1, block: b, depth: 2 });
	assert_eq!(f.block_final(&b.to_byte_array()).await.unwrap(), Some(true));
	assert_eq!(counted.single_calls(), 0);
	assert_eq!(counted.batch_calls(), 0);
	assert_eq!(f.latest_final().await.unwrap(), Some((1, b)));

	// The node restarts with a lowered explicit-finality activation height:
	// `b` (stored with `certified = true`) now reports an unfinalized explicit proof.
	chain.set_explicit(&b, false, 1);
	chain.set_explicit(&tip, false, 1);
	f.sync().await.unwrap();

	assert_eq!(f.status(&t.txid()).await.unwrap(), Finality::Unsettled { height: 1, block: b });
	assert_eq!(f.statuses(&[t.txid()]).await.unwrap()[&t.txid()], Finality::Unsettled { height: 1, block: b });
	assert_eq!(f.block_final(&b.to_byte_array()).await.unwrap(), Some(false));
	assert_eq!(f.latest_final().await.unwrap(), Some((0, genesis)));
}

#[tokio::test]
async fn explicit_steady_floor_tracks_health_and_fails_closed_on_regressions() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let f = service(&db, &chain).await;

	// Legacy chain: no explicit steady floor.
	let b1 = chain.mine(100, true, vec![]);
	let _ = b1;
	f.sync().await.unwrap();
	let (floor, ep0) = f.steady_explicit_floor().await;
	assert_eq!(floor, None);

	// Activate explicit finality: b2 (height 2, anchor 101) and b3 (height 3, anchor 103)
	// with anchor_depth = 2 -> b2 is locally buried by 2 and explicit-final with depth 3.
	let t2 = tx("exp-steady-2");
	let t3 = tx("exp-steady-3");
	f.watch(t2.txid(), "nursery").await.unwrap();
	f.watch(t3.txid(), "nursery").await.unwrap();
	let b2 = chain.mine(101, false, vec![t2.clone()]);
	let b3 = chain.mine(103, false, vec![t3.clone()]);
	chain.set_explicit(&b2, true, 3);
	chain.set_explicit(&b3, true, 1);
	f.sync().await.unwrap();
	let (floor, ep1) = f.steady_explicit_floor().await;
	assert_eq!(floor, Some(2));
	assert_eq!(ep1, ep0);

	// Record both txs as final in nursery_tx: with steady_floor = None (unverified),
	// both post-activation rows are returned; with steady_floor = Some(2), only b3 (unburied) is returned.
	db.store.nursery_insert(&t2.txid().to_byte_array(), &[1, 2, 3], "round", None, &[]).await.unwrap();
	db.store.nursery_insert(&t3.txid().to_byte_array(), &[4, 5, 6], "round", None, &[]).await.unwrap();
	db.store.nursery_set_state(&t2.txid().to_byte_array(), server::store::NurseryState::Final).await.unwrap();
	db.store.nursery_set_state(&t3.txid().to_byte_array(), server::store::NurseryState::Final).await.unwrap();

	let full = db.store.nursery_final_not_final_above(true, 2, None).await.unwrap();
	assert_eq!(full.len(), 2, "without steady floor both post-activation final rows are rechecked");
	let scoped = db.store.nursery_final_not_final_above(true, 2, floor).await.unwrap();
	assert_eq!(scoped.len(), 1);
	assert_eq!(scoped[0].txid, t3.txid().to_byte_array());

	// Advance chain steadily: b4 (height 4, anchor 105) buries b3 by 2 -> floor advances to 3 on same epoch.
	let b4 = chain.mine(105, false, vec![]);
	chain.set_explicit(&b2, true, 5);
	chain.set_explicit(&b3, true, 3);
	chain.set_explicit(&b4, true, 1);
	f.sync().await.unwrap();
	let (floor2, ep2) = f.steady_explicit_floor().await;
	assert_eq!(floor2, Some(3));
	assert_eq!(ep2, ep1, "monotone advance preserves epoch");
	assert!(db.store.nursery_final_not_final_above(true, 2, floor2).await.unwrap().is_empty());

	// 1. Drop reference block's anchordepth (3 -> 2): fails closed and bumps epoch.
	chain.set_explicit(&b3, true, 2);
	f.sync().await.unwrap();
	let (floor3, ep3) = f.steady_explicit_floor().await;
	assert_eq!(floor3, None);
	assert!(ep3 > ep2, "anchordepth regression must bump epoch");

	// Next healthy pass re-seeds steady floor on ep3 (still > ep2 so consumers recheck once).
	f.sync().await.unwrap();
	let (floor4, ep4) = f.steady_explicit_floor().await;
	assert_eq!(floor4, Some(3));
	assert_eq!(ep4, ep3);

	// 2. Unresolved conflict on tip: fails closed and bumps epoch.
	chain.set_explicit_header(&b4, &json!({
		"posfinal": true, "anchorstatus": "standing",
		"unresolvedconflict": true, "chain_operational": true, "anchordepth": 1
	}));
	f.sync().await.unwrap();
	let (floor5, ep5) = f.steady_explicit_floor().await;
	assert_eq!(floor5, None);
	assert!(ep5 > ep4, "unresolved conflict must bump epoch");

	// Restore tip health and re-seed.
	chain.set_explicit(&b4, true, 1);
	f.sync().await.unwrap();
	let (floor6, ep6) = f.steady_explicit_floor().await;
	assert_eq!(floor6, Some(3));
	assert_eq!(ep6, ep5);

	// 3. Stale anchor status: fails closed and bumps epoch.
	chain.set_anchor_status(true, "stale");
	f.sync().await.unwrap();
	let (floor7, ep7) = f.steady_explicit_floor().await;
	assert_eq!(floor7, None);
	assert!(ep7 > ep6, "non-ok anchor must bump epoch");
	chain.set_anchor_status(true, "ok");
	f.sync().await.unwrap();
	let (floor8, ep8) = f.steady_explicit_floor().await;
	assert_eq!(floor8, Some(3));
	assert_eq!(ep8, ep7);

	// 4. Rollback disconnects blocks above height 2: fails closed and bumps epoch.
	chain.rewind_to(2);
	let b3_fork = chain.mine(104, false, vec![]);
	chain.set_explicit(&b3_fork, true, 1);
	f.sync().await.unwrap();
	let (floor9, ep9) = f.steady_explicit_floor().await;
	assert!(ep9 > ep8, "rollback must bump epoch");
	assert_eq!(floor9, Some(2));

	// 5. Non-standing anchorstatus and non-operational chain fail closed and bump epoch.
	chain.set_explicit_header(&b3_fork, &json!({
		"posfinal": true, "anchorstatus": "replaced",
		"unresolvedconflict": false, "chain_operational": true, "anchordepth": 1
	}));
	f.sync().await.unwrap();
	let (floor10, ep10) = f.steady_explicit_floor().await;
	assert_eq!(floor10, None);
	assert!(ep10 > ep9, "non-standing tip must bump epoch");

	chain.set_explicit(&b3_fork, true, 1);
	f.sync().await.unwrap();
	assert_eq!(f.steady_explicit_floor().await, (Some(2), ep10));

	chain.set_explicit_header(&b3_fork, &json!({
		"posfinal": true, "anchorstatus": "standing",
		"unresolvedconflict": false, "chain_operational": false, "anchordepth": 1
	}));
	f.sync().await.unwrap();
	let (floor11, ep11) = f.steady_explicit_floor().await;
	assert_eq!(floor11, None);
	assert!(ep11 > ep10, "non-operational tip must bump epoch");

	// 6. Explicit-to-legacy transition clears steady floor and bumps epoch.
	chain.set_explicit(&b3_fork, true, 1);
	f.sync().await.unwrap();
	assert_eq!(f.steady_explicit_floor().await, (Some(2), ep11));
	// An ancestor (non-tip) block must fail tip_finality_steady even when active and explicit-final.
	assert_eq!(chain.tip_finality_steady(&b2).unwrap(), server::chain::FinalitySteady::Unsteady);
	assert_eq!(chain.tip_finality_steady(&b3_fork).unwrap(), server::chain::FinalitySteady::Explicit);
	chain.clear_explicit(&b3_fork, true);
	f.sync().await.unwrap();
	let (floor12, ep12) = f.steady_explicit_floor().await;
	assert_eq!(floor12, None);
	assert!(ep12 > ep11, "explicit-to-legacy transition must bump epoch");
}

#[tokio::test]
async fn nursery_pass_uses_explicit_steady_epoch_and_fails_closed_on_sync_error() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let counted = CountingSource::new(chain.clone());
	let f = FinalityService::new(
		db.store.clone(),
		counted.clone() as Arc<dyn ChainSource>,
		config(Certification::Required),
	).await.unwrap();
	let nursery = server::nursery::Nursery::new(
		db.store.clone(),
		f.clone(),
		None,
		std::time::Duration::from_secs(60),
	);

	let t1 = tx("nursery-explicit-1");
	let t2 = tx("nursery-explicit-2");
	f.watch(t1.txid(), "round").await.unwrap();
	f.watch(t2.txid(), "round").await.unwrap();
	let b1 = chain.mine(100, false, vec![t1.clone()]);
	let b2 = chain.mine(102, false, vec![t2.clone()]);
	let b3 = chain.mine(104, false, vec![]);
	chain.set_explicit(&b1, true, 4);
	chain.set_explicit(&b2, true, 2);
	chain.set_explicit(&b3, true, 1);
	f.sync().await.unwrap();
	let (floor, ep1) = f.steady_explicit_floor().await;
	assert_eq!(floor, Some(2));

	let raw1 = elements::encode::serialize(&t1);
	let raw2 = elements::encode::serialize(&t2);
	db.store.nursery_insert(&t1.txid().to_byte_array(), &raw1, "round", None, &[]).await.unwrap();
	db.store.nursery_insert(&t2.txid().to_byte_array(), &raw2, "round", None, &[]).await.unwrap();
	db.store.nursery_set_state(&t1.txid().to_byte_array(), server::store::NurseryState::Final).await.unwrap();
	db.store.nursery_set_state(&t2.txid().to_byte_array(), server::store::NurseryState::Final).await.unwrap();

	// First pass must perform a full recheck (checked_explicit_epoch == 0 != ep1),
	// reading both post-activation blocks in statuses().
	counted.reset();
	nursery.pass().await.unwrap();
	assert_eq!(counted.batch_calls(), 1, "first pass must check all post-activation final rows");
	assert_eq!(counted.batch_sizes(), vec![2]);

	// Second pass in the same steady epoch skips all rows <= steady_floor (zero RPCs).
	counted.reset();
	nursery.pass().await.unwrap();
	assert_eq!(counted.batch_calls(), 0, "second steady pass must skip covered final rows");
	assert_eq!(counted.single_calls(), 0);

	// Benign tip advance on the node before sync() catches up preserves the
	// steady epoch and avoids spurious full rechecks.
	let b4 = chain.mine(105, false, vec![]);
	chain.set_explicit(&b4, true, 1);
	counted.reset();
	nursery.pass().await.unwrap();
	assert_eq!(counted.batch_calls(), 0, "benign tip advance before sync must not break steady epoch");
	assert_eq!(f.steady_explicit_floor().await, (Some(2), ep1));
	f.sync().await.unwrap();

	// Live proof withdrawal between sync() passes is caught immediately on the next pass.
	chain.set_explicit(&b2, false, 2);
	counted.reset();
	nursery.pass().await.unwrap();
	assert_eq!(counted.batch_calls(), 1, "live withdrawal between syncs must trigger immediate full recheck");
	assert_eq!(counted.batch_sizes(), vec![2]);
	assert_eq!(db.store.nursery_get(&t2.txid().to_byte_array()).await.unwrap().unwrap().state, server::store::NurseryState::Pending);
	// Restore b2 and re-sync to continue testing probe and sync error handling.
	chain.set_explicit(&b2, true, 2);
	f.sync().await.unwrap();
	db.store.nursery_set_state(&t2.txid().to_byte_array(), server::store::NurseryState::Final).await.unwrap();
	nursery.pass().await.unwrap();
	let (_, ep_live) = f.steady_explicit_floor().await;
	assert!(ep_live > ep1, "live invalidation must bump epoch");

	// A probe RPC error during update_explicit_steady must disable only the
	// steady optimization (bumping epoch) while letting sync() succeed and
	// preserving anchor_ok.
	counted.set_fail_steady(true);
	f.sync().await.unwrap();
	assert!(f.anchor_ok(), "steady probe failure must not clear anchor_ok");
	let (floor_probe_err, ep_probe_err) = f.steady_explicit_floor().await;
	assert_eq!(floor_probe_err, None);
	assert!(ep_probe_err > ep_live, "steady probe failure must invalidate floor and bump epoch");
	counted.set_fail_steady(false);

	// Next pass after steady probe error runs full recheck again.
	counted.reset();
	nursery.pass().await.unwrap();
	assert_eq!(counted.batch_calls(), 1, "pass after probe error must recheck in full");
	assert_eq!(counted.batch_sizes(), vec![2]);

	// A core sync RPC failure (anchor_status) must fail sync(), invalidate
	// explicit_steady, and bump epoch without falsely clearing anchor_ok.
	f.sync().await.unwrap();
	assert_eq!(f.steady_explicit_floor().await, (Some(2), ep_probe_err));
	counted.set_fail_anchor(true);
	assert!(f.sync().await.is_err());
	assert!(f.anchor_ok(), "transient sync RPC error must not falsely clear anchor_ok");
	let (floor_err, ep_err) = f.steady_explicit_floor().await;
	assert_eq!(floor_err, None);
	assert!(ep_err > ep_probe_err, "sync error must invalidate steady floor and bump epoch");

	// Recovery re-seeds steady floor on ep_err; nursery still runs one full pass
	// under ep_err before re-entering the fast path.
	counted.set_fail_anchor(false);
	f.sync().await.unwrap();
	assert_eq!(f.steady_explicit_floor().await, (Some(2), ep_err));
	counted.reset();
	nursery.pass().await.unwrap();
	assert_eq!(counted.batch_calls(), 1, "first pass after recovery must complete full recheck");
	counted.reset();
	nursery.pass().await.unwrap();
	assert_eq!(counted.batch_calls(), 0, "subsequent pass in recovered epoch uses fast path");
}

#[tokio::test]
async fn latest_final_short_circuits_node_unoperational_and_batches_explicit_scan() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let genesis = chain.tip().unwrap();
	let counted = CountingSource::new(chain.clone());
	let f = FinalityService::new(
		db.store.clone(),
		counted.clone() as Arc<dyn ChainSource>,
		config(Certification::Required),
	).await.unwrap();

	// Height 1: certified legacy block.
	let b_legacy = chain.mine(100, true, vec![]);
	// Heights 2..=16: 15 post-activation explicit blocks.
	let mut explicit_blocks = Vec::new();
	for i in 0..15u32 {
		let b = chain.mine(101 + i, false, vec![]);
		explicit_blocks.push((2 + u64::from(i), b));
	}
	let tip = explicit_blocks.last().unwrap().1;

	// 1. `peers_synced: false` on tip (with non-standing `anchorstatus` so only
	// `peers_synced` can trigger the shortcut): node-global non-operational state
	// jumps directly to `highest_certified` (height 1) without walking heights 16..=2.
	let unop_peers = json!({
		"posfinal": true, "anchorstatus": "undecided", "unresolvedconflict": false,
		"peers_synced": false, "escapestall": false, "chain_operational": false, "anchordepth": 10
	});
	for (_, b) in &explicit_blocks {
		chain.set_explicit_header(b, &unop_peers);
	}
	f.sync().await.unwrap();

	counted.reset();
	assert_eq!(f.latest_final().await.unwrap(), Some((1, b_legacy)));
	assert_eq!(counted.single_calls(), 1, "only tip header_finality_at_tip should be a single call");
	assert_eq!(counted.batch_calls(), 1, "should jump straight to highest_certified");
	assert_eq!(counted.batch_sizes(), vec![1]);

	// 2. `escapestall: true` (with non-standing `anchorstatus` and `peers_synced: true`)
	// also short-circuits cleanly.
	let unop_stall = json!({
		"posfinal": true, "anchorstatus": "undecided", "unresolvedconflict": false,
		"peers_synced": true, "escapestall": true, "chain_operational": false, "anchordepth": 10
	});
	for (_, b) in &explicit_blocks {
		chain.set_explicit_header(b, &unop_stall);
	}
	counted.reset();
	assert_eq!(f.latest_final().await.unwrap(), Some((1, b_legacy)));
	assert_eq!(counted.single_calls(), 1);
	assert_eq!(counted.batch_calls(), 1);
	assert_eq!(counted.batch_sizes(), vec![1]);

	// 3. Untrusted clock (`anchorstatus: "standing"` + `chain_operational: false`)
	// also short-circuits cleanly.
	let unop_clock = json!({
		"posfinal": true, "anchorstatus": "standing", "unresolvedconflict": false,
		"peers_synced": true, "escapestall": false, "chain_operational": false, "anchordepth": 10
	});
	for (_, b) in &explicit_blocks {
		chain.set_explicit_header(b, &unop_clock);
	}
	counted.reset();
	assert_eq!(f.latest_final().await.unwrap(), Some((1, b_legacy)));
	assert_eq!(counted.single_calls(), 1);
	assert_eq!(counted.batch_calls(), 1);
	assert_eq!(counted.batch_sizes(), vec![1]);

	// 4. Per-block `anchorstatus: "undecided"` on tip (while `peers_synced: true`
	// and `escapestall: false`) MUST NOT short-circuit past a finalized explicit
	// ancestor; instead it finds the ancestor via batched `header_finalities`.
	let (target_h, target_hash) = explicit_blocks[2]; // height 4
	for (h, b) in &explicit_blocks {
		if *h <= target_h {
			chain.set_explicit(b, true, 10);
		} else {
			chain.set_explicit(b, false, 1);
		}
	}
	chain.set_explicit_header(&tip, &json!({
		"posfinal": false, "anchorstatus": "undecided", "unresolvedconflict": false,
		"peers_synced": true, "escapestall": false, "chain_operational": false, "anchordepth": 1
	}));
	counted.reset();
	assert_eq!(f.latest_final().await.unwrap(), Some((target_h, target_hash)));
	assert_eq!(counted.single_calls(), 1, "only tip should use single call");
	// Height 14 (anchor 113 <= 115 - 2) is first candidate (batch 1), then heights 13..=6 (batch 8),
	// then heights 5..=0 (batch 6 capped by available rows) finds height 4.
	assert_eq!(counted.batch_sizes(), vec![1, 8, 6]);

	// 5. Normal operational chain with unfinalized suffix also batches reads.
	chain.set_explicit(&tip, false, 1);
	counted.reset();
	assert_eq!(f.latest_final().await.unwrap(), Some((target_h, target_hash)));
	assert_eq!(counted.single_calls(), 1);
	assert_eq!(counted.batch_sizes(), vec![1, 8, 6]);

	// 6. Lowered activation height with `peers_synced: false`: even when
	// `highest_certified` (height 1) itself reports unfinalized explicit proof,
	// jumping to `highest_certified` still verifies it and walks down to genesis.
	for (_, b) in &explicit_blocks {
		chain.set_explicit_header(b, &unop_peers);
	}
	chain.set_explicit_header(&b_legacy, &unop_peers);
	counted.reset();
	assert_eq!(f.latest_final().await.unwrap(), Some((0, genesis)));
	assert_eq!(counted.single_calls(), 1);
	assert_eq!(counted.batch_sizes(), vec![1, 1]);
}

#[tokio::test]
async fn statuses_short_circuits_node_unoperational_and_preserves_legacy_boundary() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let counted = CountingSource::new(chain.clone());
	let f = FinalityService::new(
		db.store.clone(),
		counted.clone() as Arc<dyn ChainSource>,
		config(Certification::Required),
	).await.unwrap();

	let t_leg = tx("status-leg");
	let id_leg = t_leg.txid();
	f.watch(id_leg, "round").await.unwrap();
	let b_legacy = chain.mine(100, true, vec![t_leg]);

	let mut post_txs = Vec::new();
	let mut explicit_blocks = Vec::new();
	for i in 0..10u32 {
		let t = tx(&format!("status-exp-{i}"));
		let tid = t.txid();
		f.watch(tid, "round").await.unwrap();
		let b = chain.mine(101 + i, false, vec![t]);
		post_txs.push((tid, 2 + u64::from(i), b));
		explicit_blocks.push(b);
	}

	// 1. Node-global `escapestall: true`: all 10 post-activation txs resolve as
	// `Unsettled` via a single `header_finality_at_tip` probe and 0 batch RPCs.
	let unop_stall = json!({
		"posfinal": true, "anchorstatus": "undecided", "unresolvedconflict": false,
		"peers_synced": true, "escapestall": true, "chain_operational": false, "anchordepth": 10
	});
	for b in &explicit_blocks {
		chain.set_explicit_header(b, &unop_stall);
	}
	f.sync().await.unwrap();

	let all_post: Vec<_> = post_txs.iter().map(|(tid, _, _)| *tid).collect();
	counted.reset();
	let got = f.statuses(&all_post).await.unwrap();
	assert_eq!(counted.single_calls(), 1, "only one tip probe should run");
	assert_eq!(counted.batch_calls(), 0, "no header_finalities batch needed above highest_certified");
	for (tid, h, b) in &post_txs {
		assert_eq!(got[tid], Finality::Unsettled { height: *h, block: *b });
	}

	// 2. Same for `peers_synced: false` and `standing` + `!chain_operational`.
	for unop in [
		json!({
			"posfinal": true, "anchorstatus": "undecided", "unresolvedconflict": false,
			"peers_synced": false, "escapestall": false, "chain_operational": false, "anchordepth": 10
		}),
		json!({
			"posfinal": true, "anchorstatus": "standing", "unresolvedconflict": false,
			"peers_synced": true, "escapestall": false, "chain_operational": false, "anchordepth": 10
		}),
	] {
		for b in &explicit_blocks {
			chain.set_explicit_header(b, &unop);
		}
		counted.reset();
		let got = f.statuses(&all_post).await.unwrap();
		assert_eq!(counted.single_calls(), 1);
		assert_eq!(counted.batch_calls(), 0);
		for (tid, h, b) in &post_txs {
			assert_eq!(got[tid], Finality::Unsettled { height: *h, block: *b });
		}
	}

	// 3. Lowered activation height on a fresh service (`verified_legacy == None`):
	// a block at `highest_certified` (height 1) MUST still be queried via
	// `header_finalities`, while blocks above `highest_certified` short-circuit.
	let f_fresh = FinalityService::new(
		db.store.clone(),
		counted.clone() as Arc<dyn ChainSource>,
		config(Certification::Required),
	).await.unwrap();
	chain.set_explicit_header(&b_legacy, &unop_stall);
	for b in &explicit_blocks {
		chain.set_explicit_header(b, &unop_stall);
	}
	let mut mixed = vec![id_leg];
	mixed.extend_from_slice(&all_post);
	counted.reset();
	let got = f_fresh.statuses(&mixed).await.unwrap();
	assert_eq!(counted.single_calls(), 1, "one tip probe");
	assert_eq!(counted.batch_calls(), 1, "only block at highest_certified fetched");
	assert_eq!(counted.batch_sizes(), vec![1]);
	assert_eq!(got[&id_leg], Finality::Unsettled { height: 1, block: b_legacy });
	for (tid, h, b) in &post_txs {
		assert_eq!(got[tid], Finality::Unsettled { height: *h, block: *b });
	}

	// 4. Operational explicit chain: `tip` is included in `post_txs` and must
	// reuse `tip_proof` without double-fetching it, matching single-tx `status()`.
	for b in &explicit_blocks {
		chain.set_explicit(b, true, 10);
	}
	f.sync().await.unwrap();
	counted.reset();
	let got = f.statuses(&all_post).await.unwrap();
	assert_eq!(counted.single_calls(), 1, "tip probe reused");
	assert_eq!(counted.batch_calls(), 1);
	assert_eq!(counted.batch_sizes(), vec![9], "9 non-tip blocks fetched; tip reused from probe");
	for (tid, h, b) in &post_txs {
		let depth = 11 - *h;
		let expected = if depth >= 2 {
			Finality::Final { height: *h, block: *b, depth }
		} else {
			Finality::Settled { height: *h, block: *b, depth }
		};
		assert_eq!(got[tid], expected);
		assert_eq!(got[tid], f.status(tid).await.unwrap());
	}

	// 5. Certification::NotOnThisChain must NOT short-circuit legacy blocks as
	// Unsettled even when the explicit tip reports node-global non-operational.
	let db_nocert = TestDb::new().await;
	let chain_nocert = Arc::new(FakeChain::new(false));
	let counted_nocert = CountingSource::new(chain_nocert.clone());
	let f_nocert = FinalityService::new(
		db_nocert.store.clone(),
		counted_nocert.clone() as Arc<dyn ChainSource>,
		config(Certification::NotOnThisChain),
	).await.unwrap();
	let t1 = tx("nocert-leg");
	let t2 = tx("nocert-exp");
	let (id1, id2) = (t1.txid(), t2.txid());
	f_nocert.watch(id1, "round").await.unwrap();
	f_nocert.watch(id2, "round").await.unwrap();
	let b1 = chain_nocert.mine(100, false, vec![t1]);
	let b2 = chain_nocert.mine(103, false, vec![t2]);
	chain_nocert.set_explicit_header(&b2, &unop_stall);
	f_nocert.sync().await.unwrap();
	let got_nc = f_nocert.statuses(&[id1, id2]).await.unwrap();
	assert_eq!(got_nc[&id1], Finality::Final { height: 1, block: b1, depth: 3 });
	assert_eq!(got_nc[&id2], Finality::Unsettled { height: 2, block: b2 });
}

#[tokio::test]
async fn statuses_with_steady_floor_skips_covered_blocks_and_fails_closed() {
	let db = TestDb::new().await;
	let chain = Arc::new(FakeChain::new(true));
	let counted = CountingSource::new(chain.clone());
	let f = FinalityService::new(
		db.store.clone(),
		counted.clone() as Arc<dyn ChainSource>,
		config(Certification::Required),
	).await.unwrap();

	let t_leg_cert = tx("sf-leg-cert");
	let t_leg_tail = tx("sf-leg-tail");
	f.watch(t_leg_cert.txid(), "wallet").await.unwrap();
	f.watch(t_leg_tail.txid(), "wallet").await.unwrap();
	let b_leg_cert = chain.mine(100, true, vec![t_leg_cert.clone()]);
	let b_leg_tail = chain.mine(101, false, vec![t_leg_tail.clone()]);

	let mut exp = Vec::new();
	for i in 0..8u32 {
		let t = tx(&format!("sf-exp-{i}"));
		let tid = t.txid();
		f.watch(tid, "wallet").await.unwrap();
		let b = chain.mine(102 + i, false, vec![t]);
		exp.push((tid, 3 + u64::from(i), b, 102 + u64::from(i)));
	}
	// Tip is at height 10 with anchor 109. With anchor_depth = 2, heights <= 8
	// (anchor <= 107) are locally buried; steady ref is height 8 (exp[5]) with depth 2.
	for &(_, _, b, anchor) in &exp {
		let d = (109 - anchor).max(1) as i64;
		chain.set_explicit(&b, true, d);
	}
	f.sync().await.unwrap();
	assert_eq!(f.steady_explicit_floor().await.0, Some(8));

	let mut all_ids = vec![t_leg_cert.txid(), t_leg_tail.txid()];
	all_ids.extend(exp.iter().map(|(tid, _, _, _)| *tid));

	// 1. Healthy steady chain: blocks <= height 8 (b_leg_tail + exp[0..=5])
	// resolve via the live-verified steady horizon with zero per-block header
	// RPCs; only the 2 blocks above the horizon (heights 9 and 10) are fetched.
	counted.reset();
	let got = f.statuses_with_steady_floor(&all_ids).await.unwrap();
	assert_eq!(counted.single_calls(), 0, "no serial header_finality or tip probe needed for 2 remaining blocks");
	assert_eq!(counted.batch_calls(), 1);
	assert_eq!(counted.batch_sizes(), vec![2], "only heights 9 and 10 should be fetched");
	assert_eq!(got[&t_leg_cert.txid()], Finality::Final { height: 1, block: b_leg_cert, depth: 9 });
	assert_eq!(got[&t_leg_tail.txid()], Finality::Final { height: 2, block: b_leg_tail, depth: 2 });
	for &(tid, h, b, anchor) in &exp {
		let local_depth = 109 - anchor;
		if h <= 8 {
			assert_eq!(got[&tid], Finality::Final { height: h, block: b, depth: local_depth.min(2) });
		} else {
			assert_eq!(got[&tid], Finality::Settled { height: h, block: b, depth: local_depth.min(1) });
		}
	}

	// 2. Below STEADY_STATUSES_MIN_COVERED (only 2 explicit blocks): skips
	// steady short-circuit and fetches exact per-block depths directly.
	counted.reset();
	let small = f.statuses_with_steady_floor(&[exp[0].0, exp[1].0]).await.unwrap();
	assert_eq!(counted.batch_calls(), 1);
	assert_eq!(counted.batch_sizes(), vec![2]);
	assert_eq!(small[&exp[0].0], Finality::Final { height: 3, block: exp[0].2, depth: 7 });
	assert_eq!(small[&exp[1].0], Finality::Final { height: 4, block: exp[1].2, depth: 6 });

	// 3. Tip becomes non-operational (escapestall): live steady check fails
	// closed, bumps epoch, and falls back to the unoperational short-circuit.
	let unop = json!({
		"posfinal": true, "anchorstatus": "undecided", "unresolvedconflict": false,
		"peers_synced": true, "escapestall": true, "chain_operational": false, "anchordepth": 10
	});
	for &(_, _, b, _) in &exp {
		chain.set_explicit_header(&b, &unop);
	}
	counted.reset();
	let got_unop = f.statuses_with_steady_floor(&all_ids).await.unwrap();
	assert_eq!(counted.single_calls(), 1, "tip probe catches node-global unoperational state");
	assert_eq!(counted.batch_calls(), 0);
	assert_eq!(got_unop[&t_leg_cert.txid()], Finality::Final { height: 1, block: b_leg_cert, depth: 9 });
	assert_eq!(got_unop[&t_leg_tail.txid()], Finality::Unsettled { height: 2, block: b_leg_tail });
	for &(tid, h, b, _) in &exp {
		assert_eq!(got_unop[&tid], Finality::Unsettled { height: h, block: b });
	}

	// Restore healthy steady state.
	for &(_, _, b, anchor) in &exp {
		let d = (109 - anchor).max(1) as i64;
		chain.set_explicit(&b, true, d);
	}
	f.sync().await.unwrap();
	assert_eq!(f.steady_explicit_floor().await.0, Some(8));

	// 4. Stale anchor degrades live check: clears anchor_ok, falls back to
	// per-block proofs, and returns Settled (never Final, and still in_chain
	// for SpendFrom::Confirmed) for all blocks.
	chain.set_anchor_status(true, "stale");
	counted.reset();
	let got_stale = f.statuses_with_steady_floor(&all_ids).await.unwrap();
	assert!(!f.anchor_ok(), "stale anchor must clear anchor_ok");
	assert_eq!(counted.batch_calls(), 1);
	assert_eq!(got_stale.len(), all_ids.len());
	for (tid, fin) in &got_stale {
		assert!(matches!(fin, Finality::Settled { .. }), "tx {} must be Settled under stale anchor: {:?}", tid, fin);
		assert!(fin.in_chain());
	}

	// Restore anchor + steady state.
	chain.set_anchor_status(true, "ok");
	f.sync().await.unwrap();
	assert_eq!(f.steady_explicit_floor().await.0, Some(8));

	// 5. Reference depth regression (ref height 8 drops from depth 2 to 1):
	// live check fails closed and falls back to exact per-block proofs.
	chain.set_explicit(&exp[5].2, true, 1);
	counted.reset();
	let got_reg = f.statuses_with_steady_floor(&all_ids).await.unwrap();
	assert_eq!(counted.batch_calls(), 1);
	assert_eq!(got_reg[&exp[5].0], Finality::Settled { height: 8, block: exp[5].2, depth: 1 });
	assert_eq!(got_reg[&exp[0].0], Finality::Final { height: 3, block: exp[0].2, depth: 7 });

	// 6. Stale-epoch horizon with 5 distinct blocks (4..7 range) still triggers
	// the node-global non-operational tip probe without fetching all 5 headers.
	for &(_, _, b, _) in &exp {
		chain.set_explicit_header(&b, &unop);
	}
	let five_ids: Vec<_> = exp[0..5].iter().map(|(tid, _, _, _)| *tid).collect();
	counted.reset();
	let got_five_unop = f.statuses_with_steady_floor(&five_ids).await.unwrap();
	assert_eq!(counted.single_calls(), 1);
	assert_eq!(counted.batch_calls(), 0);
	for &(tid, h, b, _) in &exp[0..5] {
		assert_eq!(got_five_unop[&tid], Finality::Unsettled { height: h, block: b });
	}

	// 7. Restore and verify RPC failure on live steady check falls back cleanly.
	for &(_, _, b, anchor) in &exp {
		let d = (109 - anchor).max(1) as i64;
		chain.set_explicit(&b, true, d);
	}
	f.sync().await.unwrap();
	assert_eq!(f.steady_explicit_floor().await.0, Some(8));
	counted.set_fail_steady(true);
	counted.reset();
	let got_err = f.statuses_with_steady_floor(&all_ids).await.unwrap();
	counted.set_fail_steady(false);
	assert_eq!(counted.batch_calls(), 1);
	assert_eq!(got_err[&exp[0].0], Finality::Final { height: 3, block: exp[0].2, depth: 7 });
	assert_eq!(got_err[&exp[5].0], Finality::Final { height: 8, block: exp[5].2, depth: 2 });

	// 8. Mid-call concurrent epoch invalidation while residual blocks are being
	// fetched triggers the `Ok(None)` retry via full per-block `statuses()`.
	f.sync().await.unwrap();
	assert_eq!(f.steady_explicit_floor().await.0, Some(8));
	let gate = Arc::new((std::sync::Mutex::new(0usize), std::sync::Condvar::new()));
	counted.set_gate(Some(gate.clone()));
	counted.reset();
	let f_bg = f.clone();
	let ids_bg = all_ids.clone();
	let handle = tokio::spawn(async move {
		f_bg.statuses_with_steady_floor(&ids_bg).await.unwrap()
	});
	// Wait until the residual batch (heights 9 and 10) enters `header_finalities`
	// at the gate, then downgrade the node and invalidate the epoch via a
	// concurrent `verify_steady_explicit_floor()` before releasing the gate.
	loop {
		if *gate.0.lock().unwrap() >= 1 {
			break;
		}
		tokio::task::yield_now().await;
	}
	chain.set_explicit(&exp[5].2, true, 1);
	let (floor_after, _) = f.verify_steady_explicit_floor().await;
	assert_eq!(floor_after, None, "concurrent verifier must invalidate epoch");
	// Release the gate without blocking the retry call.
	counted.set_gate(None);
	{
		let mut arrived = gate.0.lock().unwrap();
		*arrived = 2;
		gate.1.notify_all();
	}
	let retried = handle.await.unwrap();
	assert_eq!(counted.batch_calls(), 2, "first residual batch + full retry batch");
	assert_eq!(retried[&exp[5].0], Finality::Settled { height: 8, block: exp[5].2, depth: 1 });
	assert_eq!(retried[&exp[0].0], Finality::Final { height: 3, block: exp[0].2, depth: 7 });

	// 9. `anchor_depth == 0`: steady horizon still requires positive node
	// `anchordepth >= 1` and resolves covered blocks as `Final`.
	let db_zero = TestDb::new().await;
	let chain_zero = Arc::new(FakeChain::new(true));
	let counted_zero = CountingSource::new(chain_zero.clone());
	let mut cfg_zero = config(Certification::Required);
	cfg_zero.anchor_depth = 0;
	let f_zero = FinalityService::new(
		db_zero.store.clone(),
		counted_zero.clone() as Arc<dyn ChainSource>,
		cfg_zero,
	).await.unwrap();
	let mut zero_ids = Vec::new();
	for i in 0..5u32 {
		let t = tx(&format!("sf-zero-{i}"));
		let tid = t.txid();
		f_zero.watch(tid, "wallet").await.unwrap();
		let b = chain_zero.mine(200, false, vec![t]);
		chain_zero.set_explicit(&b, true, 1);
		zero_ids.push((tid, 1 + u64::from(i), b));
	}
	f_zero.sync().await.unwrap();
	assert_eq!(f_zero.steady_explicit_floor().await.0, Some(5));
	counted_zero.reset();
	let got_zero = f_zero.statuses_with_steady_floor(&zero_ids.iter().map(|(t, _, _)| *t).collect::<Vec<_>>()).await.unwrap();
	assert_eq!(counted_zero.batch_calls(), 0, "all 5 blocks covered by steady floor at anchor_depth = 0");
	for &(tid, h, b) in &zero_ids {
		assert_eq!(got_zero[&tid], Finality::Final { height: h, block: b, depth: 0 });
	}
}
