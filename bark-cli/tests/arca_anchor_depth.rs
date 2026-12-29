//! The wallet judges finality by the anchor depth its operator publishes.
//!
//! An operator at depth 0 (the public testnet's setting) calls a round final
//! once its block is certified, its anchor buried by no Bitcoin block, and
//! the wallet does too: the coin it takes from the round is live, and
//! spendable, at once. Bitcoin anchoring stays supreme: when the parent
//! chain reorganises the block the round's block anchors to, the round
//! leaves the chain with it, and the wallet shows the coin as being redone,
//! still counted in its balance; once the round is in a block again and
//! certified, the coin is live again, the balance the same throughout.
//!
//! Needs `SEQUENTIAD_EXEC`, `ARCA_TEST_POSTGRES` and `arca-signer` (see
//! `tests/common/mod.rs`).

mod common;

use elements::{AssetId, Script};
use serde_json::{json, Value};

use common::cli::Arca;
use common::running::Running;
use server::store::RoundState;

fn unhex(h: &str) -> Vec<u8> {
	(0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
}

fn coin_of(w: &Arca, leaf: &str) -> Value {
	w.ok(&["coins"]).as_array().unwrap().iter().find(|c| c["leaf_id"] == leaf).cloned().unwrap_or(Value::Null)
}

fn rpc(r: &Running, method: &str, params: &[Value]) -> Value {
	r.rt.client().call(method, params).unwrap()
}

/// The Bitcoin height the anchor of Sequentia block `hash` commits to.
fn anchor_of(r: &Running, hash: &str) -> u64 {
	let hash: elements::BlockHash = hash.parse().unwrap();
	sequentia_ext::BlockHeaderExt::bitcoin_anchor(&r.rt.client().block_header(&hash).unwrap()).height as u64
}

/// Where `txid` is: its block's hash and its confirmations, or none and 0.
fn block_of(r: &Running, txid: &elements::Txid) -> (Option<String>, i64) {
	let v = rpc(r, "getrawtransaction", &[json!(txid.to_string()), json!(true)]);
	(v["blockhash"].as_str().map(str::to_string), v["confirmations"].as_i64().unwrap_or(0))
}

/// Creates `w` and boards `amount` of `asset`, the fee in the asset boarded;
/// waits until the board is credited.
async fn boarded(r: &mut Running, w: &Arca, server: &str, asset: AssetId, amount: u64) -> String {
	w.ok(&["create", "--server", server, "--node-url", &r.node_url(), "--node-user", "arca",
		"--exit-delay-units", "1", "--min-exit-delay-units", "1"]);
	let s = Script::from(unhex(w.ok(&["address"])["script_pubkey"].as_str().unwrap()));
	r.pay_to(s, asset, amount + 3_000_000);
	r.produce().await;
	let board = w.ok(&["board", &asset.to_string(), &amount.to_string()])["leaf_id"].as_str().unwrap().to_string();
	r.produce().await;
	r.bury().await;
	r.synced().await;
	r.wait("the board to be credited", || w.ok(&["boards"]).as_array().unwrap().iter().all(|b| b["server"]["state"] == "credited")).await;
	w.ok(&["sync"]);
	assert_eq!(coin_of(w, &board)["state"], "live");
	board
}

/// Produces Sequentia blocks until the server calls round `txid` final, and
/// returns the block holding it. No parent block is mined: a block is final
/// at depth 0 once it is certified.
async fn certified(r: &Running, txid: &elements::Txid) -> String {
	for _ in 0..10 {
		r.produce().await;
		r.synced().await;
		r.server.rounds.pass().await.unwrap();
		if r.server.store.round_by_txid(&elements::hashes::Hash::to_byte_array(*txid)).await.unwrap().map(|x| x.state) == Some(RoundState::Final) {
			return block_of(r, txid).0.expect("a final round is in a block");
		}
	}
	panic!("round {} did not become final at depth 0", txid);
}

#[tokio::test(flavor = "multi_thread")]
async fn at_depth_zero_a_certified_coin_is_live_and_a_bitcoin_reorg_redoes_it() {
	let mut r = Running::start_with(|cfg, _, _| cfg.finality.anchor_depth = 0).await;
	let url = r.url();
	let x = r.x;
	let c = Arca::new("FD1");
	let board = boarded(&mut r, &c, &url, x, 2_000_000).await;
	let info = c.ok(&["info"]);
	println!("FD1 the operator publishes {}; the wallet counts anchor depth {}", info["server_info"]["finality"], info["anchor_depth"]);
	assert_eq!(info["server_info"]["finality"]["anchor_depth"], 0);
	assert_eq!(info["anchor_depth"], 0, "the wallet follows the operator's depth");

	// Round R, in a block anchored to a parent block of its own; nothing
	// buries that anchor.
	let pid = c.ok(&["participate", "--leaf", &board])["participations"][0]["participation"].as_str().unwrap().to_string();
	tokio::task::block_in_place(|| {
		r.rt.mine_parent(1).unwrap();
		r.rt.anchor_to_parent_tip().unwrap();
	});
	let p_r = r.rt.parent.client().block_count().unwrap();
	let started = std::time::Instant::now();
	let built = r.server.rounds.run_round().await.unwrap().unwrap();
	let rtx = built.tx.txid();
	let block = certified(&r, &rtx).await;
	let tip = rpc(&r, "getbestblockhash", &[]);
	let depth = anchor_of(&r, tip.as_str().unwrap()) - anchor_of(&r, &block);
	println!("FD1 round {} final at the server in block {} (anchored at parent {}), anchor buried {} block(s)", rtx, block, p_r, depth);
	assert_eq!(depth, 0, "final with its anchor buried by no Bitcoin block");
	let s = c.ok(&["sync"]);
	let p = s["participations"].as_array().unwrap().iter().find(|p| p["participation"] == pid.as_str()).cloned().unwrap();
	let leaf = p["new_leaves"][0]["leaf_id"].as_str().unwrap().to_string();
	let coin = coin_of(&c, &leaf);
	println!("FD1 the wallet's coin of R, {} ms after the round: {}", started.elapsed().as_millis(), coin);
	assert_eq!(coin["state"], "live", "certified is final at depth 0: {}", coin);
	assert_eq!(coin["redoing"], false);
	let held = c.ok(&["balance"])["held"][x.to_string()].clone();
	println!("FD1 balance before the reorganisation: {}", c.ok(&["balance"]));

	// The parent chain reorganises the block R's block anchors to: the node
	// disconnects R's block and every block above it, and R is in its
	// mempool again.
	let orphaned = tokio::task::block_in_place(|| r.rt.orphan_parent_from(p_r)).unwrap();
	let (at, confs) = block_of(&r, &rtx);
	println!("FD1 parent block(s) {:?} orphaned: R in block {:?}, {} confirmation(s), in the mempool: {}", orphaned, at, confs,
		rpc(&r, "getrawmempool", &[]).as_array().unwrap().iter().any(|t| t == &json!(rtx.to_string())));
	assert!(confs < 1, "R left the chain with its anchor");
	let re = c.ok(&["recheck"]);
	println!("FD1 the wallet's re-check after the reorganisation: {}", re["changes"]);
	let coin = coin_of(&c, &leaf);
	println!("FD1 the coin while R is out of the chain: {}", coin);
	assert_eq!(coin["state"], "pending", "not final while its round is out of the chain: {}", coin);
	assert_eq!(coin["redoing"], true, "shown as being redone, not lost: {}", coin);
	assert!(coin["note"].as_str().unwrap().starts_with(bark::arca::REDOING), "{}", coin);
	let bal = c.ok(&["balance"]);
	println!("FD1 balance while R is redone: {}", bal);
	assert_eq!(bal["held"][x.to_string()], held, "still counted in what the wallet holds");

	// R is mined again and certified: the coin is live again.
	r.synced().await;
	let again = certified(&r, &rtx).await;
	println!("FD1 R in block {} again", again);
	assert_ne!(again, block);
	let s = c.ok(&["sync"]);
	println!("FD1 the wallet's sync: recheck {}", s["recheck"]["changes"]);
	let coin = coin_of(&c, &leaf);
	println!("FD1 the coin after R is redone: {}", coin);
	assert_eq!(coin["state"], "live", "{}", coin);
	assert_eq!(coin["redoing"], false);
	assert_eq!(c.ok(&["balance"])["held"][x.to_string()], held);
	let _ = std::fs::remove_dir_all(&c.dir);
}

fn sign_p2wpkh(tx: &mut elements::Transaction, i: usize, prev: &elements::TxOut, key: &elements::secp256k1_zkp::Keypair) {
	use elements::hashes::Hash;
	let pk = key.public_key();
	let h = elements::hashes::hash160::Hash::hash(&pk.serialize());
	let code = Script::new_p2pkh(&elements::PubkeyHash::from_raw_hash(h));
	let sighash = elements::sighash::SighashCache::new(&*tx).segwitv0_sighash(i, &code, prev.value, elements::EcdsaSighashType::All);
	let msg = elements::secp256k1_zkp::Message::from_digest(sighash.to_byte_array());
	let sig = elements::secp256k1_zkp::Secp256k1::new().sign_ecdsa_low_r(&msg, &key.secret_key());
	let mut der = sig.serialize_der().to_vec();
	der.push(elements::EcdsaSighashType::All as u8);
	tx.input[i].witness.script_witness = vec![der, pk.serialize().to_vec()];
}

/// Boards `amount` from a fresh wallet's first on-chain address (pre-buried
/// funding UTXO) into a block anchored to a brand-new parent block (anchor
/// buried 0 Bitcoin blocks), waits for the depth-0 operator to credit it, and
/// returns `(leaf_id, board_txid, board_block_hash, parent_height,
/// funding_outpoint, funding_txout, funding_key)`.
async fn board_at_depth_zero(
	r: &mut Running,
	w: &Arca,
	asset: AssetId,
	amount: u64,
) -> (String, elements::Txid, String, u64, elements::OutPoint, elements::TxOut, elements::secp256k1_zkp::Keypair) {
	let addr = w.ok(&["address"]);
	let s = Script::from(unhex(addr["script_pubkey"].as_str().unwrap()));
	let mnemonic = std::fs::read_to_string(w.dir.join("mnemonic")).unwrap();
	let key = bark::arca::keys::Keys::new(mnemonic.trim(), 0, 1).unwrap().onchain(0, 0).unwrap();
	assert_eq!(bark::arca::keys::p2wpkh(&key), s, "first receive key must match wallet address");

	let funded = r.pay_to(s, asset, amount + 3_000_000);
	r.produce().await;
	r.bury().await;
	r.synced().await;
	let vout = funded.output.iter().position(|o| o.script_pubkey == bark::arca::keys::p2wpkh(&key)).unwrap();
	let funded_op = elements::OutPoint::new(funded.txid(), vout as u32);
	let funded_out = funded.output[vout].clone();

	// Anchor the board's block to a fresh parent block so its anchor depth is 0.
	tokio::task::block_in_place(|| {
		r.rt.mine_parent(1).unwrap();
		r.rt.anchor_to_parent_tip().unwrap();
	});
	let p_b = r.rt.parent.client().block_count().unwrap();
	let board = w.ok(&["board", &asset.to_string(), &amount.to_string()])["leaf_id"].as_str().unwrap().to_string();
	let board_txid_bytes = r.server.store.board(&unhex(&board).try_into().unwrap()).await.unwrap().expect("board registered").txid;
	let board_txid = elements::hashes::Hash::from_byte_array(board_txid_bytes);
	let credited = |w: &Arca| {
		let v = w.ok(&["boards"]);
		let list = v.as_array().unwrap();
		!list.is_empty() && list.iter().all(|b| b["server"]["state"] == "credited")
	};
	for _ in 0..10 {
		r.produce().await;
		r.synced().await;
		r.server.boards.pass().await.unwrap();
		if credited(w) {
			break;
		}
	}
	assert!(credited(w), "board must be credited at operator anchor_depth=0");
	let (bhash, confs) = block_of(r, &board_txid);
	assert!(confs >= 1, "board must be mined");
	let bhash = bhash.expect("mined board has a block hash");
	let board_anchor = anchor_of(r, &bhash);
	assert_eq!(board_anchor, p_b, "board block must anchor to parent height p_b");
	let tip = rpc(r, "getbestblockhash", &[]);
	let depth = anchor_of(r, tip.as_str().unwrap()) - board_anchor;
	assert_eq!(depth, 0, "board must be credited with 0 Bitcoin blocks burying its anchor");
	w.ok(&["sync"]);
	assert_eq!(coin_of(w, &board)["state"], "live");
	(board, board_txid, bhash, p_b, funded_op, funded_out, key)
}

/// Proves the #960 receiver risk and mitigation end-to-end:
/// At operator `anchor_depth = 0`, an out-of-round transfer resting on a
/// freshly-boarded coin (0 Bitcoin blocks burying its anchor) is accepted as
/// `live` by a depth-0 receiver, so a Bitcoin reorganisation that lets the
/// payer double-spend the board's funding input flips that receiver's `live`
/// coin to `lost`. A receiver with `anchor-depth-floor 1` keeps the coin
/// `pending` (never `live`) while anchor depth is 0, avoiding false finality
/// on the double-spend and transitioning to `live` only once 1 Bitcoin block
/// buries the board's anchor.
#[tokio::test(flavor = "multi_thread")]
async fn a_receivers_anchor_depth_floor_holds_a_board_backed_transfer_against_double_spend() {
	let mut r = Running::start_with(|cfg, _, _| cfg.finality.anchor_depth = 0).await;
	let url = r.url();
	let x = r.x;
	let a1 = Arca::new("FD2A1");
	let a2 = Arca::new("FD2A2");
	let b_zero = Arca::new("FD2Z");
	let b_floor = Arca::new("FD2F");

	for w in [&a1, &a2, &b_zero, &b_floor] {
		w.ok(&["create", "--server", &url, "--node-url", &r.node_url(), "--node-user", "arca",
			"--exit-delay-units", "1", "--min-exit-delay-units", "1"]);
	}
	let floor_res = b_floor.ok(&["anchor-depth-floor", "1"]);
	assert_eq!(floor_res["anchor_depth_floor"], 1);
	assert_eq!(floor_res["anchor_depth"], 1);
	assert_eq!(b_zero.ok(&["info"])["anchor_depth"], 0);
	assert_eq!(b_floor.ok(&["info"])["anchor_depth"], 1);

	// Part 1: Honest burial — receiver with floor=1 holds a depth-0 board-backed
	// transfer pending even across `sync` until exactly 1 Bitcoin block buries
	// the board's anchor.
	let (_board1, btx1, b1_hash, _p_b1, _, _, _) = board_at_depth_zero(&mut r, &a1, x, 1_500_000).await;
	let req_f1 = b_floor.ok(&["receive"])["request"].as_str().unwrap().to_string();
	a1.ok(&["send", &req_f1, "--amount", "500000", "--asset", &x.to_string()]);
	let c_f1 = b_floor.ok(&["mailbox"])["accepted"][0]["leaf_id"].as_str().unwrap().to_string();
	let f1_before = coin_of(&b_floor, &c_f1);
	assert_eq!(f1_before["state"], "pending",
		"floor=1 receiver must not mark depth-0 board-backed coin live: {}", f1_before);
	assert_eq!(f1_before["rests_on_board"], true);
	assert!(f1_before["note"].as_str().unwrap().contains(&btx1.to_string()),
		"pending note should name the unburied board txid: {}", f1_before);
	b_floor.ok(&["sync"]);
	assert_eq!(coin_of(&b_floor, &c_f1)["state"], "pending",
		"sync before burial must keep floor=1 coin pending");

	// Bury the board's anchor by exactly 1 Bitcoin block.
	tokio::task::block_in_place(|| {
		r.rt.mine_parent(1).unwrap();
		r.rt.anchor_to_parent_tip().unwrap();
	});
	r.produce().await;
	r.synced().await;
	let tip = rpc(&r, "getbestblockhash", &[]);
	let depth_after = anchor_of(&r, tip.as_str().unwrap()) - anchor_of(&r, &b1_hash);
	assert_eq!(depth_after, 1, "board anchor must be buried by exactly 1 Bitcoin block");
	b_floor.ok(&["sync"]);
	assert_eq!(coin_of(&b_floor, &c_f1)["state"], "live",
		"floor=1 receiver must mark coin live once 1 Bitcoin block buries the board's anchor");

	// Part 2: Double-spend across a Bitcoin reorganisation of a fresh depth-0
	// board from a separate payer `a2` so both transfers rest solely on `board2`.
	let (_board2, board2_txid, _b2_hash, p_b2, funded_op, funded_out, fund_key) = board_at_depth_zero(&mut r, &a2, x, 2_000_000).await;
	let board2_tx = r.rt.client().raw_transaction(&board2_txid).unwrap();
	assert!(board2_tx.input.iter().any(|i| i.previous_output == funded_op),
		"board tx must spend the tracked funding UTXO");

	// Pay both receivers out-of-round from the depth-0 board (and its change).
	let req_z = b_zero.ok(&["receive"])["request"].as_str().unwrap().to_string();
	a2.ok(&["send", &req_z, "--amount", "500000", "--asset", &x.to_string()]);
	let req_f2 = b_floor.ok(&["receive"])["request"].as_str().unwrap().to_string();
	a2.ok(&["send", &req_f2, "--amount", "500000", "--asset", &x.to_string()]);

	let c_z = b_zero.ok(&["mailbox"])["accepted"][0]["leaf_id"].as_str().unwrap().to_string();
	let c_f2 = b_floor.ok(&["mailbox"])["accepted"][0]["leaf_id"].as_str().unwrap().to_string();
	assert_ne!(c_f2, c_f1);
	let z_before = coin_of(&b_zero, &c_z);
	let f2_before = coin_of(&b_floor, &c_f2);
	assert_eq!(z_before["state"], "live",
		"depth-0 receiver treats the unburied board-backed coin as live");
	assert_eq!(z_before["rests_on_board"], true);
	assert_eq!(f2_before["state"], "pending",
		"floor=1 receiver holds the unburied board-backed coin pending");
	assert_eq!(f2_before["rests_on_board"], true);
	assert!(f2_before["note"].as_str().unwrap().contains(&board2_txid.to_string()),
		"pending note should name the unburied board2 txid: {}", f2_before);
	b_floor.ok(&["sync"]);
	assert_eq!(coin_of(&b_floor, &c_f2)["state"], "pending",
		"sync before reorg must keep floor=1 coin pending");

	// Reorganise Bitcoin past the board's anchor, clear the orphaned board tx
	// from the mempool, and double-spend the board's funding input to the payer.
	r.server.stop();
	tokio::task::block_in_place(|| r.rt.orphan_parent_from(p_b2)).unwrap();
	let (_, confs) = block_of(&r, &board2_txid);
	assert!(confs < 1, "board tx must leave the chain when its anchor is orphaned");
	tokio::task::block_in_place(|| r.rt.node.restart(&["-persistmempool=0"])).unwrap();

	let val = funded_out.value.explicit().unwrap();
	let fee = 10_000u64;
	let mut double_spend = elements::Transaction {
		version: 2,
		lock_time: elements::LockTime::ZERO,
		input: vec![elements::TxIn {
			previous_output: funded_op,
			sequence: elements::Sequence::MAX,
			..Default::default()
		}],
		output: vec![
			elements::TxOut {
				asset: elements::confidential::Asset::Explicit(x),
				value: elements::confidential::Value::Explicit(val - fee),
				nonce: elements::confidential::Nonce::Null,
				script_pubkey: bark::arca::keys::p2wpkh(&fund_key),
				witness: Default::default(),
			},
			elements::TxOut::new_fee(fee, x),
		],
	};
	sign_p2wpkh(&mut double_spend, 0, &funded_out, &fund_key);
	let ds_txid = r.rt.client().send_raw_transaction(&double_spend).expect("double-spend relays");
	r.produce().await;
	r.bury().await;
	let (_, ds_confs) = block_of(&r, &ds_txid);
	assert!(ds_confs >= 1, "double-spend must confirm");

	b_zero.ok(&["recheck"]);
	b_floor.ok(&["recheck"]);
	assert_eq!(coin_of(&b_zero, &c_z)["state"], "lost",
		"depth-0 receiver's previously live coin is now lost: {}", coin_of(&b_zero, &c_z));
	assert_eq!(coin_of(&b_floor, &c_f2)["state"], "lost",
		"floor=1 receiver's never-live coin is now lost: {}", coin_of(&b_floor, &c_f2));
	assert_eq!(coin_of(&b_floor, &c_f1)["state"], "live",
		"earlier buried board-backed coin remains live");

	for w in [&a1, &a2, &b_zero, &b_floor] {
		let _ = std::fs::remove_dir_all(&w.dir);
	}
}
