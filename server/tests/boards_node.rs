//! Board registration and crediting on an anchored proof-of-stake regtest
//! chain: a board registered, final, credited; uncredited by a rollback that
//! takes it out, broadcast again by the server alone and credited again; and
//! every board outside the operator's policy refused, for its reason, leaving
//! nothing behind.
//!
//! Needs `SEQUENTIAD_EXEC` and `ARCA_TEST_POSTGRES`.

mod common;

use elements::hashes::Hash;
use elements::{BlockHash, Txid};

use arca_covenant::{BoardRecord, Chain, RelativeTime};
use common::client::{board_record, board_tx};
use common::keys::{keypair, xonly};
use common::node::{self, op_true};
use common::stack::{Stack, MIN_LEAF};
use server::boards::BoardError;
use server::chain::Finality;
use server::store::{BoardState, LeafState};

const VALUE: u64 = 2_000_000;

fn refused(e: BoardError, code: &str) {
	assert_eq!(e.code(), code, "{}", e);
	println!("refused, {}: {}", code, e);
}

#[tokio::test(flavor = "multi_thread")]
async fn boards_on_regtest() {
	let mut st = Stack::start().await;
	let s = xonly(&st.s);

	// A board: the owner gets the operator's nonce, pays its coins and
	// broadcasts, then registers.
	let owner = keypair("board owner 1");
	let nonce = st.db.store.issue_nonce().await.unwrap();
	let record = board_record(&owner, nonce, st.x, VALUE, st.chain, s);
	let coin = st.purse.take_coin(st.x);
	let tx = board_tx(&record, &coin, 2_000, op_true());
	st.rt.client().send_raw_transaction(&tx).unwrap();
	st.purse.put((elements::OutPoint::new(tx.txid(), 1), tx.output[1].clone()));
	let status = st.boards.register(&record, &tx).await.unwrap();
	assert_eq!(status.state, BoardState::Pending);
	assert_eq!(status.finality, Finality::NotInChain);
	let id = record.leaf_id();
	assert_eq!(status.leaf_id, id);
	assert_eq!(st.db.store.leaf(&id.0).await.unwrap().unwrap().state, LeafState::Pending);
	println!("registered {} paid by {}: {:?}, {}", id, tx.txid(), status.state, status.finality.name());

	st.produce().await;
	let status = st.boards.status(&id).await.unwrap().unwrap();
	assert_eq!(status.state, BoardState::Pending, "settled is not final: {:?}", status.finality);
	assert!(matches!(status.finality, Finality::Settled { depth: 0, .. }));
	st.bury().await;
	let status = st.boards.status(&id).await.unwrap().unwrap();
	assert_eq!(status.state, BoardState::Credited);
	assert!(status.finality.is_final());
	assert_eq!(st.db.store.leaf(&id.0).await.unwrap().unwrap().state, LeafState::Live);
	println!("credited once final: {:?}", status.finality);

	// Registering it again changes nothing.
	assert_eq!(st.boards.register(&record, &tx).await.unwrap().state, BoardState::Credited);

	// A rollback below it, and a node that forgot it: uncredited at once,
	// broadcast again by the server, credited again once final again.
	let block = st.db.store.tx_location(&tx.txid().to_byte_array()).await.unwrap().unwrap();
	node::invalidate(&st.rt, &BlockHash::from_byte_array(block.hash));
	tokio::task::block_in_place(|| st.rt.node.restart(&["-persistmempool=0"])).unwrap();
	assert!(!node::in_mempool(&st.rt, &tx.txid()));
	st.follow().await;
	let status = st.boards.status(&id).await.unwrap().unwrap();
	assert_eq!(status.state, BoardState::Pending);
	assert_eq!(st.db.store.leaf(&id.0).await.unwrap().unwrap().state, LeafState::Pending);
	assert!(node::in_mempool(&st.rt, &tx.txid()), "the server broadcast it again");
	let nursery = st.db.store.nursery_get(&tx.txid().to_byte_array()).await.unwrap().unwrap();
	println!("after the rollback: {:?}, {}; nursery broadcast it again: {}", status.state, status.finality.name(),
		nursery.last_result.unwrap());
	st.produce().await;
	assert_eq!(st.boards.status(&id).await.unwrap().unwrap().state, BoardState::Pending);
	st.bury().await;
	let b = st.db.store.board(&id.0).await.unwrap().unwrap();
	assert_eq!((b.state, b.credits, b.uncredits), (BoardState::Credited, 2, 1));
	assert_eq!(Txid::from_byte_array(b.txid), tx.txid(), "the same transaction");
	assert_eq!(st.db.store.leaf(&id.0).await.unwrap().unwrap().state, LeafState::Live);
	println!("credited again: credits {}, uncredits {}", b.credits, b.uncredits);

	// Refusals. Each builds the transaction the record asks for, from a coin
	// it does not spend.
	let coin2 = st.purse.take_coin(st.x);
	let try_board = |r: &BoardRecord| board_tx(r, &coin2, 2_000, op_true());

	let other = keypair("board owner 2");
	let n2 = st.db.store.issue_nonce().await.unwrap();
	let mut r = board_record(&other, n2, st.x, VALUE, st.chain, xonly(&keypair("another operator")));
	refused(st.boards.register(&r, &try_board(&r)).await.unwrap_err(), "wrong_operator");
	r = board_record(&other, n2, st.x, VALUE, Chain::new(BlockHash::from_byte_array([7; 32])), s);
	refused(st.boards.register(&r, &try_board(&r)).await.unwrap_err(), "wrong_chain");
	r = board_record(&other, n2, st.x, VALUE, st.chain, s);
	r.exit_delay = RelativeTime::from_units(1).unwrap();
	refused(st.boards.register(&r, &try_board(&r)).await.unwrap_err(), "out_of_bounds");
	r = board_record(&other, n2, st.y, VALUE, st.chain, s);
	refused(st.boards.register(&r, &board_tx(&r, &st.purse.take_coin(st.y), 0, op_true())).await.unwrap_err(), "out_of_bounds");
	r = board_record(&other, n2, st.x, MIN_LEAF - 1, st.chain, s);
	refused(st.boards.register(&r, &try_board(&r)).await.unwrap_err(), "out_of_bounds");
	r = board_record(&other, [9; 32], st.x, VALUE, st.chain, s);
	refused(st.boards.register(&r, &try_board(&r)).await.unwrap_err(), "nonce_unknown");
	r = board_record(&other, nonce, st.x, VALUE, st.chain, s);
	refused(st.boards.register(&r, &try_board(&r)).await.unwrap_err(), "nonce_used");
	// The transaction does not pay the board output, or pays it twice.
	r = board_record(&other, n2, st.x, VALUE, st.chain, s);
	let wrong = board_tx(&board_record(&keypair("someone else"), n2, st.x, VALUE, st.chain, s), &coin2, 2_000, op_true());
	refused(st.boards.register(&r, &wrong).await.unwrap_err(), "board_output");
	let mut twice = try_board(&r);
	twice.output.insert(1, twice.output[0].clone());
	refused(st.boards.register(&r, &twice).await.unwrap_err(), "board_output");
	// The key of a leaf the server already knows, with a fresh nonce.
	let n3 = st.db.store.issue_nonce().await.unwrap();
	r = board_record(&owner, n3, st.x, VALUE, st.chain, s);
	refused(st.boards.register(&r, &try_board(&r)).await.unwrap_err(), "key_reused");
	// Another transaction paying a board already registered.
	let other_tx = board_tx(&record, &coin2, 3_000, op_true());
	refused(st.boards.register(&record, &other_tx).await.unwrap_err(), "board_exists");

	// Nothing refused was kept: the nonces refused above are still free, and
	// a valid board takes one.
	r = board_record(&other, n2, st.x, VALUE, st.chain, s);
	let ok = try_board(&r);
	st.rt.client().send_raw_transaction(&ok).unwrap();
	assert_eq!(st.boards.register(&r, &ok).await.unwrap().state, BoardState::Pending);
	st.produce().await;
	st.bury().await;
	assert_eq!(st.boards.status(&r.leaf_id()).await.unwrap().unwrap().state, BoardState::Credited);
	println!("a valid board on the nonce the refusals were given: credited");
}

#[tokio::test(flavor = "multi_thread")]
async fn board_stays_pending_when_orphaned_parent_is_still_valid_and_loses_only_on_final_ancestor_spend() {
	use elements::OutPoint;
	use sequentia_ext::{explicit_txout, AssetAmount};
	use server::store::NurseryState;

	let mut st = Stack::start().await;
	let s = xonly(&st.s);

	// 1. Fund a coin `c0`, spend `c0` in parent tx `P` (confirmed in its own
	// block), then build board `B1` spending `P:0` and chained board `B2`
	// spending `B1:1`.
	let funding = tokio::task::block_in_place(|| {
		st.purse.pay(&st.rt, vec![explicit_txout(AssetAmount::new(st.x, 3 * VALUE), op_true())])
	});
	st.produce().await;
	st.bury().await;
	let c0 = (OutPoint::new(funding.txid(), 0), funding.output[0].clone());

	let parent = {
		let out = explicit_txout(AssetAmount::new(st.x, 3 * VALUE - 2_000), op_true());
		let fee = sequentia_ext::fee_txout(AssetAmount::new(st.x, 2_000));
		elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: c0.0, ..Default::default() }],
			output: vec![out, fee],
		}
	};
	st.rt.client().send_raw_transaction(&parent).unwrap();
	st.produce().await;
	let parent_block = st.db.store.tip_block().await.unwrap().unwrap();
	let parent_coin = (OutPoint::new(parent.txid(), 0), parent.output[0].clone());

	let owner1 = keypair("orphan board owner 1");
	let n1 = st.db.store.issue_nonce().await.unwrap();
	let r1 = board_record(&owner1, n1, st.x, VALUE, st.chain, s);
	let b1 = board_tx(&r1, &parent_coin, 2_000, op_true());
	st.rt.client().send_raw_transaction(&b1).unwrap();
	assert_eq!(st.boards.register(&r1, &b1).await.unwrap().state, BoardState::Pending);

	let owner2 = keypair("orphan board owner 2");
	let n2 = st.db.store.issue_nonce().await.unwrap();
	let r2 = board_record(&owner2, n2, st.x, VALUE, st.chain, s);
	let b1_change = (OutPoint::new(b1.txid(), 1), b1.output[1].clone());
	let b2 = board_tx(&r2, &b1_change, 2_000, op_true());
	st.rt.client().send_raw_transaction(&b2).unwrap();
	assert_eq!(st.boards.register(&r2, &b2).await.unwrap().state, BoardState::Pending);

	st.produce().await;
	st.bury().await;
	assert_eq!(st.boards.status(&r1.leaf_id()).await.unwrap().unwrap().state, BoardState::Credited);
	assert_eq!(st.boards.status(&r2.leaf_id()).await.unwrap().unwrap().state, BoardState::Credited);

	// 2. Orphan `P`'s block and wipe the mempool WITHOUT double-spending `c0`,
	// then advance and bury the replacement chain so finality passes `P`'s old
	// block height. Because `c0` is still unspent, `P` can still confirm: both
	// boards MUST stay Pending (never marked Lost), and rebroadcasting `P`
	// recovers and re-credits both boards.
	node::invalidate(&st.rt, &BlockHash::from_byte_array(parent_block.hash));
	tokio::task::block_in_place(|| st.rt.node.restart(&["-persistmempool=0"])).unwrap();
	st.produce().await;
	st.bury().await;
	st.nursery.pass().await.unwrap();
	st.boards.pass().await.unwrap();

	let n1_row = st.db.store.nursery_get(&b1.txid().to_byte_array()).await.unwrap().unwrap();
	let n2_row = st.db.store.nursery_get(&b2.txid().to_byte_array()).await.unwrap().unwrap();
	assert!(n1_row.last_result.as_deref().is_some_and(|r| r.to_ascii_lowercase().contains("missing")),
		"expected missing-input refusal for B1: {:?}", n1_row.last_result);
	assert!(n2_row.last_result.as_deref().is_some_and(|r| r.to_ascii_lowercase().contains("missing")),
		"expected missing-input refusal for B2: {:?}", n2_row.last_result);
	assert_eq!(n1_row.state, NurseryState::Pending, "B1 must stay pending while P's input c0 is still unspent");
	assert_eq!(n2_row.state, NurseryState::Pending, "B2 must stay pending while P's input c0 is still unspent");
	assert_eq!(st.boards.status(&r1.leaf_id()).await.unwrap().unwrap().state, BoardState::Pending);
	assert_eq!(st.boards.status(&r2.leaf_id()).await.unwrap().unwrap().state, BoardState::Pending);
	assert_eq!(st.db.store.leaf(&r1.leaf_id().0).await.unwrap().unwrap().state, LeafState::Pending);
	assert_eq!(st.db.store.leaf(&r2.leaf_id().0).await.unwrap().unwrap().state, LeafState::Pending);

	// Rebroadcast `P` and verify both `B1` and `B2` recover and re-credit.
	st.rt.client().send_raw_transaction(&parent).unwrap();
	st.nursery.pass().await.unwrap();
	st.produce().await;
	let parent_block_2 = st.db.store.tip_block().await.unwrap().unwrap();
	st.bury().await;
	assert_eq!(st.boards.status(&r1.leaf_id()).await.unwrap().unwrap().state, BoardState::Credited);
	assert_eq!(st.boards.status(&r2.leaf_id()).await.unwrap().unwrap().state, BoardState::Credited);

	// 3. Now orphan `parent_block_2`, wipe the mempool, and double-spend `c0`
	// in a conflicting transaction `C` mined in an UNBURIED (non-final) block.
	// Both boards must stay Pending until `C`'s block becomes final.
	node::invalidate(&st.rt, &BlockHash::from_byte_array(parent_block_2.hash));
	tokio::task::block_in_place(|| st.rt.node.restart(&["-persistmempool=0"])).unwrap();
	let conflict = {
		let out = explicit_txout(AssetAmount::new(st.x, 3 * VALUE - 3_000), op_true());
		let fee = sequentia_ext::fee_txout(AssetAmount::new(st.x, 3_000));
		elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: c0.0, ..Default::default() }],
			output: vec![out, fee],
		}
	};
	assert_ne!(conflict.txid(), parent.txid());
	st.rt.client().send_raw_transaction(&conflict).unwrap();
	st.produce().await;
	let conflict_block = st.db.store.tip_block().await.unwrap().unwrap();
	// Second pass ensures `last_result` already holds the missing-input refusal
	// and `board_ancestor_conflict` caches the non-final `obs_tip` proof.
	st.nursery.pass().await.unwrap();
	st.boards.pass().await.unwrap();
	let n1_unfinal = st.db.store.nursery_get(&b1.txid().to_byte_array()).await.unwrap().unwrap();
	let n2_unfinal = st.db.store.nursery_get(&b2.txid().to_byte_array()).await.unwrap().unwrap();
	assert!(n1_unfinal.last_result.as_deref().is_some_and(|r| r.to_ascii_lowercase().contains("missing")),
		"expected missing-input refusal for B1: {:?}", n1_unfinal.last_result);
	assert!(n2_unfinal.last_result.as_deref().is_some_and(|r| r.to_ascii_lowercase().contains("missing")),
		"expected missing-input refusal for B2: {:?}", n2_unfinal.last_result);
	assert_eq!(n1_unfinal.state, NurseryState::Pending, "B1 must stay pending while conflicting spend C is not final");
	assert_eq!(n2_unfinal.state, NurseryState::Pending, "B2 must stay pending while conflicting spend C is not final");
	assert_eq!(st.boards.status(&r1.leaf_id()).await.unwrap().unwrap().state, BoardState::Pending);
	assert_eq!(st.boards.status(&r2.leaf_id()).await.unwrap().unwrap().state, BoardState::Pending);

	// 3b. Roll back the unfinal block holding `C` and wipe the mempool so `c0`
	// becomes unspent again: cached proofs are invalidated and rebroadcasting
	// `P` recovers and re-credits both `B1` and `B2`.
	node::invalidate(&st.rt, &BlockHash::from_byte_array(conflict_block.hash));
	tokio::task::block_in_place(|| st.rt.node.restart(&["-persistmempool=0"])).unwrap();
	st.rt.client().send_raw_transaction(&parent).unwrap();
	st.follow().await;
	st.nursery.pass().await.unwrap();
	st.produce().await;
	let parent_block_3 = st.db.store.tip_block().await.unwrap().unwrap();
	st.bury().await;
	assert_eq!(st.boards.status(&r1.leaf_id()).await.unwrap().unwrap().state, BoardState::Credited);
	assert_eq!(st.boards.status(&r2.leaf_id()).await.unwrap().unwrap().state, BoardState::Credited);

	// 4. Orphan `parent_block_3`, mine conflicting `C` unburied, and run a
	// nursery with a 1-hour rebroadcast interval so that after caching the
	// non-final `obs_tip` proof and recording a missing-input refusal, `due`
	// stays false for the next hour: burying `C`'s block then transitions both
	// `B1` and chained `B2` to `Lost` specifically through the cached-proof
	// finalization path without another broadcast.
	node::invalidate(&st.rt, &BlockHash::from_byte_array(parent_block_3.hash));
	tokio::task::block_in_place(|| st.rt.node.restart(&["-persistmempool=0"])).unwrap();
	st.rt.client().send_raw_transaction(&conflict).unwrap();
	st.produce().await;
	let slow_nursery = server::nursery::Nursery::new(
		st.db.store.clone(),
		st.finality.clone(),
		None,
		std::time::Duration::from_secs(3600),
	);
	// First pass on `slow_nursery` observes unfinal `C` (populating
	// `spent_at_tip`) and sets `last` + 1h `missing_backoff`, making `due`
	// false on subsequent passes.
	slow_nursery.pass().await.unwrap();
	st.boards.pass().await.unwrap();
	let n1_cached = st.db.store.nursery_get(&b1.txid().to_byte_array()).await.unwrap().unwrap();
	let n2_cached = st.db.store.nursery_get(&b2.txid().to_byte_array()).await.unwrap().unwrap();
	assert_eq!(n1_cached.state, NurseryState::Pending);
	assert_eq!(n2_cached.state, NurseryState::Pending);
	let b1_pre_bury = n1_cached.broadcasts;
	let b2_pre_bury = n2_cached.broadcasts;

	// Bury `C`'s block so `obs_tip` becomes final, then drive `slow_nursery`
	// directly while `due == false`: both boards must become `Lost` via their
	// cached proofs with zero extra broadcasts.
	tokio::task::block_in_place(|| node::bury(&st.rt));
	st.finality.sync().await.unwrap();
	slow_nursery.pass().await.unwrap();
	st.boards.pass().await.unwrap();
	let n1_lost = st.db.store.nursery_get(&b1.txid().to_byte_array()).await.unwrap().unwrap();
	let n2_lost = st.db.store.nursery_get(&b2.txid().to_byte_array()).await.unwrap().unwrap();
	assert_eq!(n1_lost.state, NurseryState::Lost);
	assert_eq!(n2_lost.state, NurseryState::Lost);
	assert_eq!(n1_lost.broadcasts, b1_pre_bury, "B1 transitioned via cached proof without rebroadcasting");
	assert_eq!(n2_lost.broadcasts, b2_pre_bury, "B2 transitioned via cached proof without rebroadcasting");
	assert_eq!(st.boards.status(&r1.leaf_id()).await.unwrap().unwrap().state, BoardState::Lost);
	assert_eq!(st.boards.status(&r2.leaf_id()).await.unwrap().unwrap().state, BoardState::Lost);
	assert_eq!(st.db.store.leaf(&r1.leaf_id().0).await.unwrap().unwrap().state, LeafState::Lost);
	assert_eq!(st.db.store.leaf(&r2.leaf_id().0).await.unwrap().unwrap().state, LeafState::Lost);

	st.nursery.pass().await.unwrap();
	assert_eq!(st.db.store.nursery_get(&b1.txid().to_byte_array()).await.unwrap().unwrap().broadcasts, b1_pre_bury);
	assert_eq!(st.db.store.nursery_get(&b2.txid().to_byte_array()).await.unwrap().unwrap().broadcasts, b2_pre_bury);
}
