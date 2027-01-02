//! The supervised profile on a whole server: an asset Z issued under the
//! supervision descriptor (with the pause capability) on an anchored
//! proof-of-stake regtest chain, served under the profile because the node
//! lists it; boarded and refreshed into a supervised batch, every leaf
//! `landing-1`; paid out of round between two holders; a targeted freeze of
//! one holder's landing and a pause of the asset, each mirrored by the
//! operator; every path refused for the frozen holder with `frozen`
//! (transfer, swap, refresh, offboard, take, resting-order fill,
//! distribution, plan, Lightning payment), and by the signer on its own
//! reading; a lifting taken only once final, a freeze no request met while it
//! lasted included; a participation taken before a freeze voided when its
//! round is built.

mod common;

use std::str::FromStr;

use elements::encode::{deserialize, serialize};
use elements::hashes::{hash160, Hash};
use elements::hex::FromHex;
use elements::secp256k1_zkp::{Keypair, XOnlyPublicKey};
use elements::{AssetId, OutPoint, Script, Transaction, TxIn};
use serde_json::{json, Value};

use arca_covenant::sign::sign_digest;
use arca_covenant::{BoardRecord, CoinRecord, Landing, LandingTerms, LeafId, NewLeaf, Template, ValidCoin};
use common::client::{
	auths_json, exit_delay, forfeit_sig, hex, participation_body, random32, resolve, take_body, transfer_body, try_rebuild, want_landing,
	want_leaf, Held,
};
use common::flow::{forfeit_for, held_by};
use common::keys::{keypair, xonly};
use common::node::{self, op_true};
use common::rounds::{created, round_final, status, validate_new_leaf};
use common::running::{Running, MIN_LEAF};
use server::server::{AssetSection, SupervisedSection};
use server::signer::{SignerClient, SignerError};

const VALUE: u64 = 1_000_000;

/// The issuer's two supervision keys.
struct Issuer {
	z: AssetId,
	op: Keypair,
}

fn tx_of(hex: &str) -> Transaction {
	deserialize(&Vec::<u8>::from_hex(hex).unwrap()).unwrap()
}

/// The node's address for `spk`.
fn address(r: &Running, spk: &Script) -> String {
	let d: Value = r.rt.client().call("decodescript", &[json!(hex(spk.as_bytes()))]).unwrap();
	d["address"].as_str().or_else(|| d["segwit"]["address"].as_str()).unwrap().to_string()
}

/// Issues Z supervised, with the pause capability, 10^10 atoms of it and its
/// reissuance token into the purse.
fn issue_supervised(r: &mut Running) -> Issuer {
	let op = keypair("Z operational");
	let rec = keypair("Z recovery");
	let coin = r.purse.take_coin(r.purse.policy);
	let tx = node::spend_op_true(&coin, vec![], 20_000);
	let to = address(r, &Script::new_v0_wpkh(&elements::WPubkeyHash::from_byte_array([1; 20])));
	let issued: Value = r.rt.client().call("rawissueasset", &[json!(hex(&serialize(&tx))), json!([{
		"asset_amount": 100, "asset_address": to, "token_amount": 1, "token_address": to, "blind": false,
		"supervision": {"operationalkey": hex(&xonly(&op).serialize()), "recoverykey": hex(&xonly(&rec).serialize()), "pause": true},
	}])]).unwrap();
	let mut tx = tx_of(issued[0]["hex"].as_str().unwrap());
	let z = AssetId::from_str(issued[0]["asset"].as_str().unwrap()).unwrap();
	// The issued coins to the purse's OP_TRUE: the declaration binds the
	// issuance, not where its outputs pay.
	for o in tx.output.iter_mut() {
		if o.script_pubkey == Script::new_v0_wpkh(&elements::WPubkeyHash::from_byte_array([1; 20])) {
			o.script_pubkey = op_true();
		}
	}
	let txid = r.rt.client().send_raw_transaction(&tx).unwrap();
	r.rt.produce_block().unwrap();
	for (j, o) in tx.output.iter().enumerate() {
		if o.script_pubkey == op_true() && !o.is_fee() {
			r.purse.put((OutPoint::new(txid, j as u32), o.clone()));
		}
	}
	let listed: Value = r.rt.client().call("getsupervisedassets", &[]).unwrap();
	assert!(listed.as_array().unwrap().iter().any(|a| a["asset"] == json!(z.to_string()) && a["pauseallowed"] == json!(true)));
	node::list_fee_asset(&r.rt, z, 100_000_000);
	println!("Z {} issued under the supervision descriptor, pause allowed; listed for fees at 1:1", z);
	Issuer { z, op }
}

impl Issuer {
	/// A record of `kind` (freeze naming `target`, or pause), signed by the
	/// operational key and mined: its outpoint and target hash.
	fn record(&self, r: &mut Running, kind: &str, target: Option<&Script>) -> (OutPoint, String) {
		let coin = r.purse.take_coin(r.purse.policy);
		let t = target.map(|s| json!(hex(s.as_bytes()))).unwrap_or(Value::Null);
		let h: Value = r.rt.client().call("getsupervisionrecordhash", &[json!(kind), json!(self.z.to_string()), t.clone(), Value::Null,
			json!(coin.0.txid.to_string()), json!(coin.0.vout)]).unwrap();
		let digest: [u8; 32] = Vec::<u8>::from_hex(h["sighash"].as_str().unwrap()).unwrap().try_into().unwrap();
		let sig = sign_digest(&self.op, &digest, &[0; 32]);
		let built: Value = r.rt.client().call("buildsupervisionrecord", &[json!(kind), json!(self.z.to_string()), t, Value::Null,
			json!(hex(sig.as_ref()))]).unwrap();
		let tx = node::spend_op_true(&coin, vec![], 20_000);
		let raw: Value = r.rt.client().call("addsupervisionrecordoutput", &[json!(hex(&serialize(&tx))), built["script"].clone(),
			json!(self.z.to_string())]).unwrap();
		let tx = tx_of(raw.as_str().unwrap());
		let txid = r.rt.client().send_raw_transaction(&tx).unwrap();
		r.rt.produce_block().unwrap();
		let script = Vec::<u8>::from_hex(built["script"].as_str().unwrap()).unwrap();
		let mut at = None;
		for (j, o) in tx.output.iter().enumerate() {
			if o.script_pubkey.as_bytes() == &script[..] {
				at = Some(OutPoint::new(txid, j as u32));
			} else if o.script_pubkey == op_true() {
				r.purse.put((OutPoint::new(txid, j as u32), o.clone()));
			}
		}
		(at.expect("the record's output"), built["targethash"].as_str().unwrap().to_string())
	}

	/// Spends the record at `at`, lifting what it froze, and mines it.
	fn lift(&self, r: &mut Running, at: OutPoint, target: &str) {
		let h: Value = r.rt.client().call("getsupervisionunfreezehash", &[json!(at.txid.to_string()), json!(at.vout),
			json!(self.z.to_string()), json!(target)]).unwrap();
		let digest: [u8; 32] = Vec::<u8>::from_hex(h.as_str().unwrap()).unwrap().try_into().unwrap();
		let sig = sign_digest(&self.op, &digest, &[0; 32]);
		let coin = r.purse.take_coin(r.purse.policy);
		let record_tx = r.rt.client().raw_transaction(&at.txid).unwrap();
		let mut tx = node::spend_op_true(&coin, vec![], 20_000);
		tx.input.insert(0, TxIn { previous_output: at, ..Default::default() });
		let _ = &record_tx;
		let raw: Value = r.rt.client().call("setsupervisionunfreezesig", &[json!(hex(&serialize(&tx))), json!(0), json!(hex(sig.as_ref()))])
			.unwrap();
		let tx = tx_of(raw.as_str().unwrap());
		let txid = r.rt.client().send_raw_transaction(&tx).unwrap();
		r.rt.produce_block().unwrap();
		for (j, o) in tx.output.iter().enumerate() {
			if o.script_pubkey == op_true() {
				r.purse.put((OutPoint::new(txid, j as u32), o.clone()));
			}
		}
	}

	fn status(&self, r: &Running, spk: &Script) -> Value {
		r.rt.client().call("isassetfrozen", &[json!(self.z.to_string()), json!(hex(spk.as_bytes()))]).unwrap()
	}
}

/// A holder: its leaf keys come and go, its landing key stays.
struct Holder {
	landing_key: Keypair,
}

impl Holder {
	fn new(name: &'static str) -> Holder {
		Holder { landing_key: keypair(&format!("{} landing", name)) }
	}

	fn program(&self) -> [u8; 20] {
		hash160::Hash::hash(&self.landing_key.public_key().serialize()).to_byte_array()
	}

	fn landing(&self, allowance: u64) -> Landing {
		Landing { program: self.program(), allowance, own_index: false }
	}

	/// The same landing, `landing-2`'s: at the spending input's own index.
	fn landing2(&self, allowance: u64) -> Landing {
		Landing { own_index: true, ..self.landing(allowance) }
	}

	fn script(&self) -> Script {
		self.landing(0).script_pubkey()
	}
}

/// The refusal `answer` gives, asserting its code, printed.
fn refused(what: &str, answer: common::client::Answer, code: &str) -> String {
	let (c, m) = answer.refusal();
	println!("REFUSED {:<60} {}: {}", what, c, m);
	assert_eq!(c, code, "{}: {}", what, m);
	m
}

/// A coin a holder holds, with the transactions its bases came from.
struct Coin {
	held: Held,
	bases: Vec<Transaction>,
}

impl Coin {
	fn valid(&self, r: &Running) -> ValidCoin {
		resolve(&self.held, &self.bases, &r.policy())
	}
}

/// A board of `value` of Z for `owner`, converting into a landing-1 leaf at
/// `landing` (none: a plain board, which the profile refuses).
fn board_z(r: &mut Running, z: AssetId, owner: &Keypair, value: u64, landing: Option<Landing>) -> (BoardRecord, Transaction, common::client::Answer) {
	let nonce = r.http.operator_nonce();
	let mut record = common::client::board_record(owner, nonce, z, value, r.chain, r.s.x_only_public_key().0);
	record.landing = landing;
	let coins = vec![r.purse.take_coin(z), r.purse.take_coin(r.x)];
	let tx = record.tx(&coins, r.x, 2_000, &op_true()).unwrap().tx;
	for (j, o) in tx.output.iter().enumerate().skip(1) {
		if !o.is_fee() {
			r.purse.put((OutPoint::new(tx.txid(), j as u32), o.clone()));
		}
	}
	r.rt.client().send_raw_transaction(&tx).unwrap();
	let answer = r.http.register_board(&record, &tx);
	(record, tx, answer)
}

/// A new leaf of Z for `key`, landing at `landing`, holding `value`.
fn landing_leaf(key: &Keypair, z: AssetId, value: u64, landing: &Landing) -> NewLeaf {
	NewLeaf { lock_landing: None, lock: None,
		owner: xonly(key), owner_nonce: random32(), creator_nonce: random32(), exit_delay: exit_delay(), htlc: None,
		landing: Some(landing.terms(z, value).unwrap()), v2: false,
	}
}

/// Refreshes `coin` into a leaf of `key` landing at `landing`: one
/// participation, its round, the forfeit handed over. The new coin.
async fn refresh_landing(r: &mut Running, coin: &Coin, key: &Keypair, landing: Landing) -> (Coin, Transaction) {
	let v = coin.valid(r);
	let (w, nonce) = want_landing(key, v.asset, v.value, landing);
	let (body, id) = participation_body(&[&coin.held], &[w], &[], None, xonly(&r.s), r.chain);
	assert_eq!(r.http.post("submit_participation", &body).ok()["state"], "pending");
	let built = r.server.rounds.run_round().await.unwrap().unwrap();
	r.produce().await;
	r.bury().await;
	round_final(r, &built.tx.txid()).await;
	let st = status(r, &id);
	let (new_valid, record, round) = validate_new_leaf(r, &id, 0, key, &nonce);
	assert_eq!(record.template, landing.template());
	assert_eq!(record.landing, Some(landing));
	// The whole batch, as anyone reads it from the published tree: every
	// leaf a landing leaf; and every output of its round explicit.
	let published = r.http.post("tree", &json!({"txid": round.txid().to_string(), "vout": st["outputs"][0]["batch_vout"]})).ok();
	let tree = try_rebuild(&published).unwrap();
	assert!(tree.leaves().iter().all(|l| matches!(l.spec.template, Template::Landing1 | Template::Landing2) && l.spec.landing.is_some()));
	assert!(tree.leaves().iter().any(|l| l.spec.template == landing.template()));
	for l in published["leaves"].as_array().unwrap() {
		assert!(l["template"] == "landing-1" || l["template"] == "landing-2", "{}", l);
		assert!(l["landing"]["program"].is_string(), "{}", l);
	}
	arca_covenant::landing::check_explicit(&round).unwrap();
	let f = forfeit_for(&v, &new_valid, &round, &st);
	let done = r.http.post("forfeit_leaves", &json!({"participation_id": hex(&id),
		"forfeits": [{"leaf_id": coin.held.id.to_string(), "signature": forfeit_sig(&f, &coin.held.key)}],
		"leaves": [auths_json(&new_valid, key, created(&record))]})).ok();
	assert_eq!(done["state"], "released", "{}", done);
	(Coin { held: held_by(r, key, nonce, new_valid.leaf_id), bases: vec![round.clone()] }, round)
}

/// A transfer of `coins` into `outputs`, as its owners sign it.
fn transfer(r: &Running, coins: &[&Coin], outputs: &[(AssetId, u64, NewLeaf)], margin: u64) -> common::client::Answer {
	let parts: Vec<(&Held, ValidCoin, u64)> = coins.iter().map(|c| {
		let v = c.valid(r);
		let keep = v.value - margin;
		(&c.held, v, keep)
	}).collect();
	let body = transfer_body(&parts, outputs, xonly(&r.s), r.chain);
	r.http.post("cosign_transfer", &body)
}

/// The coin a transfer co-signed made for `key`, from its answer.
fn coin_from(r: &Running, cosigned: &Value, j: usize, key: &Keypair, nonce: [u8; 32], bases: Vec<Transaction>) -> Coin {
	let id = LeafId::from_str(cosigned["outputs"][j]["leaf_id"].as_str().unwrap()).unwrap();
	Coin { held: held_by(r, key, nonce, id), bases }
}

/// The transfer's margin: four times the floor for a two-input, two-output
/// reassignment, with room.
const MARGIN: u64 = 1_000;

#[tokio::test(flavor = "multi_thread")]
async fn a_frozen_holder_cannot_move_or_escape() {
	let mut r = Running::start().await;
	let iss = tokio::task::block_in_place(|| issue_supervised(&mut r));
	let z = iss.z;
	// The operator's signer reads freezes from a node of its own: without
	// one it signs nothing for a landing-1 coin.
	let cookie = r.signer.dir.join("node.cookie");
	std::fs::write(&cookie, "arca:arca").unwrap();
	let genesis = r.chain.genesis_hash();
	let node_url = format!("http://127.0.0.1:{}/", r.rt.node.rpc_port());
	tokio::task::block_in_place(|| r.signer.restart_with(genesis, &["--supervision-node".into(), node_url.clone(),
		"--supervision-cookie".into(), cookie.to_str().unwrap().into()]));

	// ---- The profile, read from the node --------------------------------
	let mut config = r.config.clone();
	let mut named = AssetSection::new(r.x, MIN_LEAF);
	named.supervised = Some(SupervisedSection::default());
	config.assets = vec![named];
	let e = r.server.reload(&config).await.unwrap_err();
	println!("REFUSED reload naming X supervised: {}", e);
	assert!(e.to_string().contains("does not list it as supervised"), "{}", e);
	let mut config = r.config.clone();
	config.assets.push(AssetSection::new(z, MIN_LEAF));
	r.server.reload(&config).await.unwrap();
	r.config = config;
	let info = r.http.get("info").ok();
	let zi = info["assets"].as_array().unwrap().iter().find(|a| a["asset"] == json!(z.to_string())).unwrap().clone();
	let allowance: u64 = zi["supervised"]["landing_allowance"].as_str().unwrap().parse().unwrap();
	println!("info: Z is served supervised, landing allowance {}; X: {}", allowance,
		info["assets"][0].get("supervised").map(|v| v.to_string()).unwrap_or("not supervised".into()));
	assert!(allowance > 0 && info["assets"][0].get("supervised").is_none());
	assert!(info["templates"]["list"].as_array().unwrap().contains(&json!("landing-1")));
	r.fund_wallet_in(z, 50_000_000).await;
	r.produce().await;
	r.bury().await;
	r.synced().await;

	// ---- Boarded and refreshed into a supervised batch -------------------
	let (alice, bob) = (Holder::new("alice"), Holder::new("bob"));
	let a_board_key = keypair("alice board");
	let (_, _, plain) = board_z(&mut r, z, &a_board_key, VALUE, None);
	refused("a board of Z into a vtxo-1 leaf", plain, "out_of_bounds");
	let (_, _, other) = board_z(&mut r, z, &a_board_key, VALUE, Some(alice.landing(allowance + 1)));
	refused("a board of Z with another allowance", other, "out_of_bounds");
	let (record, board_tx, ok) = board_z(&mut r, z, &a_board_key, VALUE, Some(alice.landing(allowance)));
	ok.ok();
	r.produce().await;
	r.bury().await;
	let id = record.leaf_id();
	let http = r.http.clone();
	r.wait("alice's board to be credited", || http.board_status(&id).json["state"] == "credited").await;
	let a_board = Coin { held: Held { key: a_board_key, nonce: record.owner_nonce, id, record: CoinRecord::Board(record) }, bases: vec![board_tx] };
	assert_eq!(a_board.held.record.landing().map(|t| t.program), Some(alice.program()));
	// A vtxo-1 leaf of Z is refused, as is a landing-1 leaf of X.
	let (w, _) = want_leaf(&keypair("alice vtxo"), z, VALUE, );
	let (body, _) = participation_body(&[&a_board.held], &[w], &[], None, xonly(&r.s), r.chain);
	refused("a refresh of Z into a vtxo-1 leaf", r.http.post("submit_participation", &body), "out_of_bounds");
	let a1_key = keypair("alice leaf 1");
	let (a1, round) = refresh_landing(&mut r, &a_board, &a1_key, alice.landing(allowance)).await;
	println!("round {} of Z: its batch rebuilt from the published tree, every leaf landing-1, alice's at her landing; every output \
		explicit ({} outputs)", round.txid(), round.output.len());

	// ---- Paid out of round, both holders landing-1 -----------------------
	let b1_key = keypair("bob leaf 1");
	let a2_key = keypair("alice leaf 2");
	let v = a1.valid(&r).value;
	let pay = 300_000;
	let to_bob = landing_leaf(&b1_key, z, pay, &bob.landing(allowance));
	let change = landing_leaf(&a2_key, z, v - MARGIN - pay - MARGIN, &alice.landing(allowance));
	// The profile on a transfer's outputs: no vtxo-1 leaf of Z, no other allowance.
	let plain = NewLeaf { landing: None, ..to_bob };
	refused("a transfer of Z into a vtxo-1 leaf", transfer(&r, &[&a1], &[(z, pay, plain), (z, v - MARGIN - pay - MARGIN, change)], MARGIN),
		"out_of_bounds");
	let skewed = NewLeaf { landing: Some(LandingTerms { min_value: pay - allowance - 1, ..to_bob.landing.unwrap() }), ..to_bob };
	refused("a transfer of Z with another allowance", transfer(&r, &[&a1], &[(z, pay, skewed), (z, v - MARGIN - pay - MARGIN, change)], MARGIN),
		"out_of_bounds");
	let paid = transfer(&r, &[&a1], &[(z, pay, to_bob), (z, v - MARGIN - pay - MARGIN, change)], MARGIN).ok();
	let bob1 = coin_from(&r, &paid, 0, &b1_key, to_bob.owner_nonce, a1.bases.clone());
	let alice2 = coin_from(&r, &paid, 1, &a2_key, change.owner_nonce, a1.bases.clone());
	println!("alice paid bob {} of Z out of round; both coins land at their holders' own keys", pay);

	// ---- A targeted freeze of alice's landing, mirrored ------------------
	let (freeze_at, freeze_target) = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&alice.script())));
	r.produce().await;
	r.synced().await;
	println!("freeze record {} names alice's landing: isassetfrozen {}", freeze_at, iss.status(&r, &alice.script()));
	// Every path that would move alice's coin.
	let to_bob2 = landing_leaf(&keypair("bob leaf 2"), z, 100_000, &bob.landing(allowance));
	let a3 = landing_leaf(&keypair("alice leaf 3"), z, alice2.valid(&r).value - MARGIN - 100_000 - MARGIN, &alice.landing(allowance));
	let m = refused("transfer by the frozen holder", transfer(&r, &[&alice2], &[(z, 100_000, to_bob2), (z, a3.landing.unwrap().min_value
		+ allowance, a3)], MARGIN), "frozen");
	assert!(m.contains("a freeze record of the asset's issuer names its landing"), "{}", m);
	let swap_a = landing_leaf(&keypair("swap to bob"), z, alice2.valid(&r).value - MARGIN, &bob.landing(allowance));
	let swap_b = landing_leaf(&keypair("swap to alice"), z, bob1.valid(&r).value - MARGIN, &alice.landing(allowance));
	refused("swap with the frozen holder", transfer(&r, &[&alice2, &bob1], &[(z, alice2.valid(&r).value - MARGIN, swap_a),
		(z, bob1.valid(&r).value - MARGIN, swap_b)], MARGIN), "frozen");
	let (w, _) = want_landing(&keypair("alice refresh"), z, alice2.valid(&r).value, alice.landing(allowance));
	let (body, _) = participation_body(&[&alice2.held], &[w], &[], None, xonly(&r.s), r.chain);
	refused("refresh by the frozen holder", r.http.post("submit_participation", &body), "frozen");
	let off = server::participations::OutputRequest::Offboard { asset: z, value: alice2.valid(&r).value, script: common::node::offboard_dest() };
	let (body, _) = participation_body(&[&alice2.held], &[off], &[], None, xonly(&r.s), r.chain);
	refused("offboard by the frozen holder", r.http.post("submit_participation", &body), "frozen");
	let terms = arca_covenant::FillOrder {
		asset_a: r.x, asset_b: z, rate_num: 1, rate_den: 1, maker_prog: xonly(&keypair("maker payout")).serialize(), min_lot: 1_000,
		expiry_locktime: 2_000_000_000, maker_x: xonly(&keypair("maker")).serialize(),
	};
	let (leaf, _) = want_leaf(&keypair("alice take"), r.x, 50_000);
	let (body, _) = take_body(&[&alice2.held], OutPoint::new(round.txid(), 5), &terms, 100_000, 50_000, &leaf, (z, 0), xonly(&r.s), r.chain);
	refused("take of an on-chain order by the frozen holder", r.http.post("take_order", &body), "frozen");
	let fill_input = {
		let parts = vec![(&alice2.held, alice2.valid(&r), alice2.valid(&r).value - MARGIN)];
		transfer_body(&parts, &[(z, alice2.valid(&r).value - 2 * MARGIN, landing_leaf(&keypair("alice fill"), z,
			alice2.valid(&r).value - 2 * MARGIN, &alice.landing(allowance)))], xonly(&r.s), r.chain)
	};
	refused("resting-order fill by the frozen holder", r.http.post("order_fill", &json!({
		"order": LeafId([7; 32]).to_string(), "coin": LeafId([7; 32]).to_string(), "filled": "1000",
		"inputs": fill_input["inputs"], "outputs": fill_input["outputs"]})), "frozen");
	let att = |id: &[u8; 32]| hex(sign_digest(&alice2.held.key, id, &random32()).as_ref());
	let claims = vec![json!({"key": hex(&xonly(&keypair("claimer")).serialize()), "nonce": hex(&random32()), "value": "100000"})];
	refused("distribution by the frozen holder", r.http.post("distribute", &json!({
		"inputs": [{"leaf_id": alice2.held.id.to_string(), "attestation": att(&[0; 32])}], "asset": z.to_string(),
		"exit_delay_units": exit_delay().units(), "claims": claims, "return_script": hex(op_true().as_bytes()), "fees": []})), "frozen");
	// An operator whose batches have no sweep takes no plan at all
	// (`server::plans::NO_SWEEP_PLANS`), frozen or not.
	let plan_refusal = if r.config.batches.no_sweep { "out_of_bounds" } else { "frozen" };
	refused("plan by the frozen holder", r.http.post("plan_quote", &json!({"coin": alice2.held.id.to_string(),
		"owner_nonces": [hex(&random32())], "exit_delay_units": exit_delay().units(), "attestation": att(&[0; 32])})), plan_refusal);
	let htlc = arca_covenant::HtlcTerms {
		direction: arca_covenant::HtlcDirection::Send, payment_hash: [9; 32],
		timeout: arca_covenant::MedianTime::from_consensus(2_000_000_000).unwrap(), operator_delay: arca_covenant::RelativeTime::from_units(36).unwrap(),
	};
	let ln = NewLeaf { lock_landing: None, lock: None, v2: false, owner: xonly(&keypair("alice ln")), owner_nonce: random32(), creator_nonce: random32(), exit_delay: exit_delay(),
		htlc: Some(htlc), landing: None };
	let send = transfer_body(&[(&alice2.held, alice2.valid(&r), alice2.valid(&r).value - MARGIN)],
		&[(z, alice2.valid(&r).value - 2 * MARGIN, ln)], xonly(&r.s), r.chain);
	refused("Lightning payment by the frozen holder", r.http.post("lightning_send", &json!({"invoice": "lnbcrt1",
		"inputs": send["inputs"], "outputs": send["outputs"]})), "frozen");

	// The signer refuses on its own reading, through its own node.
	let v2 = alice2.valid(&r);
	let out = arca_covenant::ExplicitOutput::new(z, v2.value - MARGIN, op_true());
	let msg = v2.leaf.collab_message(z, v2.value, std::slice::from_ref(&out)).unwrap();
	let owner_sig = sign_digest(&alice2.held.key, &msg.digest, &[0; 32]);
	let client = SignerClient::new(&r.signer.socket);
	let e = client.rebind(&v2.leaf.owner, &owner_sig, &v2.leaf.salt, server::signer::After::landing(alice.program()), z, v2.value, std::slice::from_ref(&out), None).await
		.unwrap_err();
	println!("REFUSED by the signer, on its own node: {}", e);
	assert!(matches!(e, SignerError::Frozen(_)), "{}", e);
	// Naming no landing gets a signature over the plain constant, never over
	// a landing-1 leaf's: shown under a salt of no coin, as the signer
	// records what it signs under a salt (the covenant's test spends a
	// landing-1 leaf with such a pair and is refused in a block).
	let salt = random32();
	let throwaway = arca_covenant::LeafPolicy { salt, ..v2.leaf };
	let landing_msg = throwaway.collab_message(z, v2.value, std::slice::from_ref(&out)).unwrap();
	let plain_msg = arca_covenant::message::rebind_message(&r.chain.leaf_constant(&salt), z, v2.value, std::slice::from_ref(&out)).unwrap();
	assert_ne!(plain_msg.digest, landing_msg.digest);
	let plain_sig = client.rebind(&v2.leaf.owner, &sign_digest(&alice2.held.key, &plain_msg.digest, &[0; 32]), &salt, server::signer::After::NONE, z, v2.value,
		std::slice::from_ref(&out), None).await.unwrap();
	assert!(arca_covenant::sign::verify_digest(&plain_sig, &plain_msg.digest, &xonly(&r.s)));
	assert!(!arca_covenant::sign::verify_digest(&plain_sig, &landing_msg.digest, &xonly(&r.s)),
		"a signature over the plain constant is not one over landing-1's");
	println!("the signer, asked with no landing, signs the plain constant's message, which no landing-1 leaf's script checks");
	// A signer that reads no node signs nothing for a landing-1 coin.
	let lone = tokio::task::block_in_place(|| common::signer::SignerProcess::start(&keypair("a second operator"), genesis));
	let e = SignerClient::new(&lone.socket).rebind(&v2.leaf.owner, &owner_sig, &v2.leaf.salt, server::signer::After::landing(alice.program()), z, v2.value,
		std::slice::from_ref(&out), None).await.unwrap_err();
	println!("REFUSED by a signer that reads no node: {}", e);
	assert!(e.to_string().contains("reads freezes from no node"), "{}", e);

	// bob is not frozen: he moves, and may pay alice, whose coin arrives frozen.
	let b2_key = keypair("bob leaf 2b");
	let to_alice = landing_leaf(&keypair("alice leaf from bob"), z, 50_000, &alice.landing(allowance));
	let bob_change = landing_leaf(&b2_key, z, bob1.valid(&r).value - MARGIN - 50_000 - MARGIN, &bob.landing(allowance));
	let paid = transfer(&r, &[&bob1], &[(z, 50_000, to_alice), (z, bob1.valid(&r).value - MARGIN - 50_000 - MARGIN, bob_change)], MARGIN).ok();
	let bob2 = coin_from(&r, &paid, 1, &b2_key, bob_change.owner_nonce, bob1.bases.clone());
	println!("bob, not frozen, paid alice 50000 of Z: the payment to a frozen landing is co-signed, and arrives frozen");

	// ---- A pause of Z, mirrored; its lifting taken once final ------------
	let (pause_at, _) = tokio::task::block_in_place(|| iss.record(&mut r, "pause", None));
	r.produce().await;
	r.synced().await;
	let to_x = landing_leaf(&keypair("bob leaf 3"), z, bob2.valid(&r).value - 2 * MARGIN, &bob.landing(allowance));
	let m = refused("transfer by bob under the pause", transfer(&r, &[&bob2], &[(z, bob2.valid(&r).value - 2 * MARGIN, to_x)], MARGIN), "frozen");
	assert!(m.contains("paused"), "{}", m);
	tokio::task::block_in_place(|| iss.lift(&mut r, pause_at, &"00".repeat(32)));
	r.produce().await;
	r.synced().await;
	let m = refused("transfer by bob, the pause lifted on the chain but not final", transfer(&r, &[&bob2],
		&[(z, bob2.valid(&r).value - 2 * MARGIN, to_x)], MARGIN), "frozen");
	assert!(m.contains("takes the lifting only once that block is final"), "{}", m);
	r.produce().await;
	r.bury().await;
	r.synced().await;
	let paid = transfer(&r, &[&bob2], &[(z, bob2.valid(&r).value - 2 * MARGIN, to_x)], MARGIN).ok();
	println!("the pause's lifting final: bob's transfer co-signed ({} output)", paid["outputs"].as_array().unwrap().len());

	// ---- A freeze no request met while it lasted, held all the same -----
	// The operator reads every freeze after each pass over the chain: bob's
	// landing frozen for one block and lifted, no coin of his asked about
	// meanwhile, still binds until the lifting is final.
	let bob3 = coin_from(&r, &paid, 0, &keypair("bob leaf 3"), to_x.owner_nonce, bob2.bases.clone());
	let z_bytes = z.into_inner().to_byte_array();
	let holds = |r: &Running| {
		let store = r.server.store.clone();
		tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(store.supervision_holds_of(&z_bytes))).unwrap()
	};
	let (bob_at, bob_target) = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&bob.script())));
	r.produce().await;
	r.synced().await;
	let bob_hash: [u8; 32] = Vec::<u8>::from_hex(iss.status(&r, &bob.script())["targethash"].as_str().unwrap()).unwrap().try_into().unwrap();
	let bobs = |r: &Running| holds(r).into_iter().find(|h| h.target == bob_hash);
	r.wait("the operator to hold bob's freeze", || bobs(&r).is_some_and(|h| h.lifted.is_none())).await;
	tokio::task::block_in_place(|| iss.lift(&mut r, bob_at, &bob_target));
	r.produce().await;
	r.synced().await;
	r.wait("the operator to count the lifting", || bobs(&r).is_some_and(|h| h.lifted.is_some())).await;
	println!("bob's freeze, never met by a request, held by the operator: {:?}", bobs(&r));
	let to_y = landing_leaf(&keypair("bob leaf 4"), z, bob3.valid(&r).value - 2 * MARGIN, &bob.landing(allowance));
	let m = refused("transfer by bob, a freeze no request met lifted but not final", transfer(&r, &[&bob3],
		&[(z, bob3.valid(&r).value - 2 * MARGIN, to_y)], MARGIN), "frozen");
	assert!(m.contains("takes the lifting only once that block is final"), "{}", m);
	r.produce().await;
	r.bury().await;
	r.synced().await;
	transfer(&r, &[&bob3], &[(z, bob3.valid(&r).value - 2 * MARGIN, to_y)], MARGIN).ok();
	assert!(bobs(&r).is_none(), "the hold dropped once its lifting is final: {:?}", bobs(&r));
	println!("its lifting final: bob's transfer co-signed, the hold dropped");

	// ---- alice's freeze lifted, final: alice moves again -----------------
	tokio::task::block_in_place(|| iss.lift(&mut r, freeze_at, &freeze_target));
	r.produce().await;
	r.synced().await;
	refused("transfer by alice, her freeze lifted but not final", transfer(&r, &[&alice2], &[(z, 100_000, to_bob2),
		(z, a3.landing.unwrap().min_value + allowance, a3)], MARGIN), "frozen");
	r.produce().await;
	r.bury().await;
	r.synced().await;
	transfer(&r, &[&alice2], &[(z, 100_000, to_bob2), (z, a3.landing.unwrap().min_value + allowance, a3)], MARGIN).ok();
	println!("alice's freeze lifted and final: her transfer co-signed");

	// ---- A participation taken before a freeze, voided at its round ------
	let a_board_key2 = keypair("alice board 2");
	let (record, board_tx, ok) = board_z(&mut r, z, &a_board_key2, VALUE, Some(alice.landing(allowance)));
	ok.ok();
	r.produce().await;
	r.bury().await;
	let id = record.leaf_id();
	let http = r.http.clone();
	r.wait("alice's second board to be credited", || http.board_status(&id).json["state"] == "credited").await;
	let board2 = Coin { held: Held { key: a_board_key2, nonce: record.owner_nonce, id, record: CoinRecord::Board(record) }, bases: vec![board_tx] };
	let (w, _) = want_landing(&keypair("alice leaf 4"), z, VALUE, alice.landing(allowance));
	let (body, pid) = participation_body(&[&board2.held], &[w], &[], None, xonly(&r.s), r.chain);
	assert_eq!(r.http.post("submit_participation", &body).ok()["state"], "pending");
	let _ = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&alice.script())));
	r.produce().await;
	r.synced().await;
	let built = r.server.rounds.run_round().await.unwrap();
	let st = status(&r, &pid);
	println!("alice frozen after her participation was taken: the round {} it; participation {}: {}",
		if built.is_some() { "ran without" } else { "was not built for" }, st["state"], st["void_reason"]);
	assert_eq!(st["state"], "void", "{}", st);
	assert!(st["void_reason"].as_str().unwrap_or("").contains("frozen"), "{}", st);
	let _: (Value, XOnlyPublicKey) = (Value::Null, xonly(&a1_key));
}

/// `landing-2` on a whole server, and the operator's switch that stops it
/// making `landing-1`.
///
/// With the switch off (the default) the operator makes both: `info` lists
/// `landing-1` and `landing-2`; a board converts into a `landing-2` leaf
/// (board record format 5); a refresh asks for `landing-2`, refused for a
/// wallet that does not name `landing-2` among the formats it reads; a
/// transfer pays a `landing-2` leaf, named by its template, and a
/// `landing-1` one for an older receiver. With the switch on, `info` says so
/// and leaves `landing-1` out, and a board, a refresh and a transfer that
/// would make a `landing-1` leaf are refused (`out_of_bounds`), while a
/// `landing-1` coin already made is still refreshed into `landing-2` and
/// paid out of round into `landing-2` leaves. Off again, `landing-1` is
/// made again.
#[tokio::test(flavor = "multi_thread")]
async fn landing_2_and_the_switch_that_stops_landing_1() {
	let mut r = Running::start().await;
	let iss = tokio::task::block_in_place(|| issue_supervised(&mut r));
	let z = iss.z;
	let cookie = r.signer.dir.join("node.cookie");
	std::fs::write(&cookie, "arca:arca").unwrap();
	let genesis = r.chain.genesis_hash();
	let node_url = format!("http://127.0.0.1:{}/", r.rt.node.rpc_port());
	tokio::task::block_in_place(|| r.signer.restart_with(genesis, &["--supervision-node".into(), node_url.clone(),
		"--supervision-cookie".into(), cookie.to_str().unwrap().into()]));
	let mut config = r.config.clone();
	config.assets.push(AssetSection::new(z, MIN_LEAF));
	r.server.reload(&config).await.unwrap();
	r.config = config;
	let info = r.http.get("info").ok();
	let zi = info["assets"].as_array().unwrap().iter().find(|a| a["asset"] == json!(z.to_string())).unwrap().clone();
	let allowance: u64 = zi["supervised"]["landing_allowance"].as_str().unwrap().parse().unwrap();
	let list = info["templates"]["list"].as_array().unwrap().clone();
	println!("info, switch off: landing_2_only {}, templates {:?}", info["landing_2_only"], list);
	assert_eq!(info["landing_2_only"], json!(false));
	assert!(list.contains(&json!("landing-1")) && list.contains(&json!("landing-2")));
	r.fund_wallet_in(z, 50_000_000).await;
	r.produce().await;
	r.bury().await;
	r.synced().await;

	// ---- switch off: landing-2 by board, refresh and transfer --------------
	let (alice, bob, carol) = (Holder::new("l2 alice"), Holder::new("l2 bob"), Holder::new("l2 carol"));
	let a_board_key = keypair("l2 alice board");
	let (record, board_tx, ok) = board_z(&mut r, z, &a_board_key, VALUE, Some(alice.landing2(allowance)));
	ok.ok();
	assert_eq!(record.version(), arca_covenant::board::BOARD_LANDING2_RECORD_VERSION);
	r.produce().await;
	r.bury().await;
	let id = record.leaf_id();
	let http = r.http.clone();
	r.wait("alice's landing-2 board to be credited", || http.board_status(&id).json["state"] == "credited").await;
	let a_board = Coin { held: Held { key: a_board_key, nonce: record.owner_nonce, id, record: CoinRecord::Board(record) }, bases: vec![board_tx] };
	assert_eq!(a_board.valid(&r).leaf.template(), Template::Landing2);
	// A wallet that does not name landing-2 is given none.
	let (w, _) = want_landing(&keypair("l2 alice no name"), z, VALUE, alice.landing2(allowance));
	let (mut body, _) = participation_body(&[&a_board.held], &[w], &[], None, xonly(&r.s), r.chain);
	body["record_formats"] = json!(["leaf-2", "leaf-3", "accumulator-1", "accumulator-4", "coin-2"]);
	let m = refused("a landing-2 leaf for a wallet not naming landing-2", r.http.post("submit_participation", &body), "out_of_bounds");
	assert!(m.contains("does not name landing-2"), "{}", m);
	let a1_key = keypair("l2 alice leaf 1");
	let (a1, round) = refresh_landing(&mut r, &a_board, &a1_key, alice.landing2(allowance)).await;
	println!("round {} of Z: alice's leaf landing-2, the batch rebuilt from the published tree", round.txid());
	// Out of round: bob gets a landing-2 leaf, carol (an older wallet) a
	// landing-1 leaf, alice's change landing-2.
	let v = a1.valid(&r).value;
	let (b1_key, c1_key, a2_key) = (keypair("l2 bob leaf 1"), keypair("l2 carol leaf 1"), keypair("l2 alice leaf 2"));
	let (pay_b, pay_c) = (200_000, 150_000);
	let to_bob = landing_leaf(&b1_key, z, pay_b, &bob.landing2(allowance));
	let to_carol = landing_leaf(&c1_key, z, pay_c, &carol.landing(allowance));
	let change_v = v - MARGIN - pay_b - pay_c - 2 * MARGIN;
	let change = landing_leaf(&a2_key, z, change_v, &alice.landing2(allowance));
	let paid = transfer(&r, &[&a1], &[(z, pay_b, to_bob), (z, pay_c, to_carol), (z, change_v, change)], MARGIN).ok();
	let bob1 = coin_from(&r, &paid, 0, &b1_key, to_bob.owner_nonce, a1.bases.clone());
	let carol1 = coin_from(&r, &paid, 1, &c1_key, to_carol.owner_nonce, a1.bases.clone());
	let alice2 = coin_from(&r, &paid, 2, &a2_key, change.owner_nonce, a1.bases.clone());
	assert_eq!(bob1.valid(&r).leaf.template(), Template::Landing2);
	assert_eq!(carol1.valid(&r).leaf.template(), Template::Landing1);
	assert_eq!(alice2.valid(&r).leaf.template(), Template::Landing2);
	println!("switch off: a transfer paid bob landing-2 and carol landing-1, alice's change landing-2");

	// ---- switch on ----------------------------------------------------------
	r.config.landing_2_only = true;
	r.restart_server().await;
	let info = r.http.get("info").ok();
	let list = info["templates"]["list"].as_array().unwrap().clone();
	println!("info, switch on: landing_2_only {}, templates {:?}", info["landing_2_only"], list);
	assert_eq!(info["landing_2_only"], json!(true));
	assert!(!list.contains(&json!("landing-1")) && list.contains(&json!("landing-2")));
	// No landing-1 leaf by board, refresh or transfer.
	let (_, _, b1) = board_z(&mut r, z, &keypair("l2 dave board"), VALUE, Some(Holder::new("l2 dave").landing(allowance)));
	let m = refused("switch on: a board into a landing-1 leaf", b1, "out_of_bounds");
	assert!(m.contains("landing_2_only"), "{}", m);
	let (w, _) = want_landing(&keypair("l2 carol refresh 1"), z, carol1.valid(&r).value, carol.landing(allowance));
	let (body, _) = participation_body(&[&carol1.held], &[w], &[], None, xonly(&r.s), r.chain);
	let m = refused("switch on: a refresh into a landing-1 leaf", r.http.post("submit_participation", &body), "out_of_bounds");
	assert!(m.contains("landing_2_only"), "{}", m);
	let bv = bob1.valid(&r).value;
	let to_carol = landing_leaf(&keypair("l2 carol leaf 2"), z, bv - 2 * MARGIN, &carol.landing(allowance));
	let m = refused("switch on: a transfer into a landing-1 leaf", transfer(&r, &[&bob1], &[(z, bv - 2 * MARGIN, to_carol)], MARGIN),
		"out_of_bounds");
	assert!(m.contains("landing_2_only"), "{}", m);
	// The old coin is still spent: carol's landing-1 coin moved into a
	// landing-2 leaf of hers, and bob's landing-2 coin paid on in landing-2.
	let cv = carol1.valid(&r).value;
	let c2_key = keypair("l2 carol leaf 2b");
	let into_2 = landing_leaf(&c2_key, z, cv - 2 * MARGIN, &carol.landing2(allowance));
	let moved = transfer(&r, &[&carol1], &[(z, cv - 2 * MARGIN, into_2)], MARGIN).ok();
	let carol2 = coin_from(&r, &moved, 0, &c2_key, into_2.owner_nonce, carol1.bases.clone());
	assert_eq!(carol2.valid(&r).leaf.template(), Template::Landing2);
	let to_carol = landing_leaf(&keypair("l2 carol leaf 3"), z, bv - 2 * MARGIN, &carol.landing2(allowance));
	transfer(&r, &[&bob1], &[(z, bv - 2 * MARGIN, to_carol)], MARGIN).ok();
	println!("switch on: carol's landing-1 coin moved into a landing-2 leaf; bob paid carol landing-2");

	// ---- switch off again ---------------------------------------------------
	r.config.landing_2_only = false;
	r.restart_server().await;
	assert_eq!(r.http.get("info").ok()["landing_2_only"], json!(false));
	let av = alice2.valid(&r).value;
	let to_dave = landing_leaf(&keypair("l2 dave leaf"), z, av - 2 * MARGIN, &Holder::new("l2 dave").landing(allowance));
	transfer(&r, &[&alice2], &[(z, av - 2 * MARGIN, to_dave)], MARGIN).ok();
	println!("switch off again: a transfer into a landing-1 leaf is co-signed");
}

/// Supervised `htlc-3` and `htlc-4` on a whole server, including counterparty
/// freeze fault isolation on `htlc-4` `CLAIM-C` and `REFUND-C`:
/// - `info` advertises `htlc-3` and `htlc-4`;
/// - `htlc-2` on supervised Z and `htlc-4` on unsupervised X are refused, as is
///   an `htlc-4` leaf with the wrong allowance or a frozen payer/payee landing;
/// - freezing payer `P` mid-flight never blocks unfrozen payee `Q` from
///   claiming `CLAIM-C` into `P_Q`;
/// - freezing payee `Q` mid-flight blocks `Q`'s `CLAIM-C` with `frozen`, and
///   never blocks unfrozen payer `P` from refunding `REFUND-C` into `P_P` once
///   the timeout arrives;
/// - an `htlc-3` HTLC leaf on supervised Z is co-signed when unfrozen and
///   refused with `frozen` when its holder's landing is frozen.
#[tokio::test(flavor = "multi_thread")]
async fn supervised_htlc3_and_htlc4_counterparty_freeze_isolation() {
	use arca_covenant::script::sha256;
	use arca_covenant::{HtlcTerms, LockLanding, LockSpend, LockTerms, MedianTime, RelativeTime};
	use common::client::transfer_body_locks;
	use common::rounds::{advance_mtp, mtp};

	let mut r = Running::start().await;
	let iss = tokio::task::block_in_place(|| issue_supervised(&mut r));
	let z = iss.z;
	let cookie = r.signer.dir.join("node.cookie");
	std::fs::write(&cookie, "arca:arca").unwrap();
	let genesis = r.chain.genesis_hash();
	let node_url = format!("http://127.0.0.1:{}/", r.rt.node.rpc_port());
	tokio::task::block_in_place(|| r.signer.restart_with(genesis, &["--supervision-node".into(), node_url,
		"--supervision-cookie".into(), cookie.to_str().unwrap().into()]));
	let mut config = r.config.clone();
	config.assets.push(AssetSection::new(z, MIN_LEAF));
	r.server.reload(&config).await.unwrap();
	r.config = config;

	let info = r.http.get("info").ok();
	let list = info["templates"]["list"].as_array().unwrap().clone();
	assert!(list.contains(&json!("htlc-3")) && list.contains(&json!("htlc-4")), "{:?}", list);
	let zi = info["assets"].as_array().unwrap().iter().find(|a| a["asset"] == json!(z.to_string())).unwrap().clone();
	let allowance: u64 = zi["supervised"]["landing_allowance"].as_str().unwrap().parse().unwrap();

	r.fund_wallet_in(z, 50_000_000).await;
	r.produce().await;
	r.bury().await;
	r.synced().await;

	let (alice, bob, carol, dave) = (
		Holder::new("h4 alice"),
		Holder::new("h4 bob"),
		Holder::new("h4 carol"),
		Holder::new("h4 dave"),
	);
	let board_and_credit = |r: &mut Running, name: &'static str, holder: &Holder| {
		let k = keypair(name);
		let (rec, tx, ok) = board_z(r, z, &k, VALUE, Some(holder.landing2(allowance)));
		ok.ok();
		(k, rec, tx)
	};
	let (ak, arec, atx) = board_and_credit(&mut r, "h4 alice board", &alice);
	let (ck, crec, ctx) = board_and_credit(&mut r, "h4 carol board", &carol);
	r.produce().await;
	r.bury().await;
	let (aid, cid) = (arec.leaf_id(), crec.leaf_id());
	let http = r.http.clone();
	r.wait("alice and carol boards credited", || {
		http.board_status(&aid).json["state"] == "credited" && http.board_status(&cid).json["state"] == "credited"
	}).await;
	let a_coin = Coin { held: Held { key: ak, nonce: arec.owner_nonce, id: aid, record: CoinRecord::Board(arec) }, bases: vec![atx] };
	let c_coin = Coin { held: Held { key: ck, nonce: crec.owner_nonce, id: cid, record: CoinRecord::Board(crec) }, bases: vec![ctx] };

	let refund_delay = RelativeTime::from_units(exit_delay().units() + arca_covenant::REFUND_DELAY_MARGIN_UNITS).unwrap();
	let now = mtp(&r).to_consensus_u32();
	let t1 = now + exit_delay().seconds() as u32 + 3_600 + 1_800;

	// Refusal checks: htlc-2 on supervised Z, wrong allowance on htlc-4, and frozen payee on creation.
	let pre1 = random32();
	let q1_key = keypair("h4 bob lock 1");
	let p1_ref = keypair("h4 alice refund 1");
	let htlc2_on_z = NewLeaf {
		owner: xonly(&q1_key), owner_nonce: random32(), creator_nonce: random32(), exit_delay: exit_delay(),
		htlc: None, landing: None, v2: false,
		lock: Some(LockTerms { payment_hash: sha256(&pre1), timeout: MedianTime::from_consensus(t1).unwrap(),
			refunder: xonly(&p1_ref), refund_delay }),
		lock_landing: None,
	};
	let av = a_coin.valid(&r).value;
	let a_chg = landing_leaf(&keypair("h4 alice chg 0"), z, av - 400_000 - 2 * MARGIN, &alice.landing2(allowance));
	refused("htlc-2 on supervised Z", transfer(&r, &[&a_coin], &[(z, 400_000, htlc2_on_z), (z, av - 400_000 - 2 * MARGIN, a_chg)], MARGIN),
		"out_of_bounds");
	let bad_allow = NewLeaf {
		lock_landing: Some(LockLanding {
			payer_program: alice.program(),
			payee_program: bob.program(),
			asset: z,
			min_value: 400_000 - (allowance + 1),
		}),
		..htlc2_on_z
	};
	let a_chg = landing_leaf(&keypair("h4 alice chg 0b"), z, av - 400_000 - 2 * MARGIN, &alice.landing2(allowance));
	refused("htlc-4 with wrong allowance", transfer(&r, &[&a_coin], &[(z, 400_000, bad_allow), (z, av - 400_000 - 2 * MARGIN, a_chg)], MARGIN),
		"out_of_bounds");

	// Freeze dave and refuse creating an htlc-4 lock to frozen dave.
	let _ = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&dave.script())));
	r.produce().await;
	r.synced().await;
	let to_frozen_dave = NewLeaf {
		lock_landing: Some(LockLanding {
			payer_program: alice.program(),
			payee_program: dave.program(),
			asset: z,
			min_value: 400_000 - allowance,
		}),
		..htlc2_on_z
	};
	let a_chg = landing_leaf(&keypair("h4 alice chg 0c"), z, av - 400_000 - 2 * MARGIN, &alice.landing2(allowance));
	refused("htlc-4 lock to frozen payee", transfer(&r, &[&a_coin], &[(z, 400_000, to_frozen_dave), (z, av - 400_000 - 2 * MARGIN, a_chg)], MARGIN),
		"frozen");

	// Lock 1 (alice -> bob): created cleanly, then alice (payer P_P) is frozen mid-flight;
	// unfrozen bob (payee P_Q) still claims CLAIM-C into landing-2 of bob.
	let htlc4_1 = NewLeaf {
		lock_landing: Some(LockLanding {
			payer_program: alice.program(),
			payee_program: bob.program(),
			asset: z,
			min_value: 400_000 - allowance,
		}),
		..htlc2_on_z
	};
	let a_chg_key = keypair("h4 alice chg 1");
	let a_chg = landing_leaf(&a_chg_key, z, av - 400_000 - 2 * MARGIN, &alice.landing2(allowance));
	let made1 = transfer(&r, &[&a_coin], &[(z, 400_000, htlc4_1), (z, av - 400_000 - 2 * MARGIN, a_chg)], MARGIN).ok();
	let lock1 = coin_from(&r, &made1, 0, &q1_key, htlc4_1.owner_nonce, a_coin.bases.clone());
	assert_eq!(lock1.valid(&r).leaf.template(), Template::Htlc4);
	let _ = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&alice.script())));
	r.produce().await;
	r.synced().await;
	let l1v = lock1.valid(&r);
	let bob_claim_key = keypair("h4 bob claimed 1");
	let bob_claim_leaf = landing_leaf(&bob_claim_key, z, l1v.value - 2 * MARGIN, &bob.landing2(allowance));
	let claim1_body = transfer_body_locks(
		&[(&lock1.held, l1v.clone(), l1v.value - MARGIN)],
		&[Some((LockSpend::Claim { preimage: pre1 }, q1_key))],
		&[(z, l1v.value - 2 * MARGIN, bob_claim_leaf)],
		xonly(&r.s), r.chain, false,
	);
	let claimed1 = r.http.post("cosign_transfer", &claim1_body).ok();
	let bob_coin = coin_from(&r, &claimed1, 0, &bob_claim_key, bob_claim_leaf.owner_nonce, lock1.bases.clone());
	assert_eq!(bob_coin.valid(&r).leaf.template(), Template::Landing2);

	// Lock 2 (carol -> bob): created cleanly, then bob (payee P_Q) is frozen mid-flight;
	// bob's CLAIM-C is refused with `frozen`, and after timeout T unfrozen carol (payer P_P)
	// refunds REFUND-C into landing-2 of carol.
	let pre2 = random32();
	let q2_key = keypair("h4 bob lock 2");
	let p2_ref = keypair("h4 carol refund 2");
	let t2 = mtp(&r).to_consensus_u32() + exit_delay().seconds() as u32 + 3_600 + 1_800;
	let htlc4_2 = NewLeaf {
		owner: xonly(&q2_key), owner_nonce: random32(), creator_nonce: random32(), exit_delay: exit_delay(),
		htlc: None, landing: None, v2: false,
		lock: Some(LockTerms { payment_hash: sha256(&pre2), timeout: MedianTime::from_consensus(t2).unwrap(),
			refunder: xonly(&p2_ref), refund_delay }),
		lock_landing: Some(LockLanding {
			payer_program: carol.program(),
			payee_program: bob.program(),
			asset: z,
			min_value: 400_000 - allowance,
		}),
	};
	let cv = c_coin.valid(&r).value;
	let c_chg_key = keypair("h4 carol chg 2");
	let c_chg = landing_leaf(&c_chg_key, z, cv - 400_000 - 2 * MARGIN, &carol.landing2(allowance));
	let made2 = transfer(&r, &[&c_coin], &[(z, 400_000, htlc4_2), (z, cv - 400_000 - 2 * MARGIN, c_chg)], MARGIN).ok();
	let lock2 = coin_from(&r, &made2, 0, &q2_key, htlc4_2.owner_nonce, c_coin.bases.clone());
	let carol_rem = coin_from(&r, &made2, 1, &c_chg_key, c_chg.owner_nonce, c_coin.bases.clone());

	// Verify generic `cosign_transfer` still rejects any HTLC output (`htlc-3` is made
	// only through Lightning `cosign_htlc` or receive rounds), while `cosign_htlc`
	// co-signs unfrozen carol's `htlc-3` output and refuses frozen alice's with `frozen`!
	let crv = carol_rem.valid(&r);
	let h3_key = keypair("h3 carol send");
	let htlc3_out = NewLeaf {
		owner: xonly(&h3_key), owner_nonce: random32(), creator_nonce: random32(), exit_delay: exit_delay(),
		htlc: Some(HtlcTerms {
			direction: arca_covenant::HtlcDirection::Send,
			payment_hash: sha256(&random32()),
			timeout: MedianTime::from_consensus(t2).unwrap(),
			operator_delay: RelativeTime::from_units((exit_delay().units() / 2).max(1)).unwrap(),
		}),
		landing: Some(carol.landing2(allowance).terms(z, 200_000).unwrap()),
		v2: false, lock: None, lock_landing: None,
	};
	let c_chg2_key = keypair("h3 carol chg");
	let c_chg2 = landing_leaf(&c_chg2_key, z, crv.value - 200_000 - 2 * MARGIN, &carol.landing2(allowance));
	assert!(transfer(&r, &[&carol_rem], &[(z, 200_000, htlc3_out), (z, crv.value - 200_000 - 2 * MARGIN, c_chg2)], MARGIN).status >= 400,
		"generic cosign_transfer must refuse HTLC outputs");
	let h3_plan = arca_covenant::TransferPlan {
		inputs: vec![(crv.clone(), crv.value - MARGIN)],
		outputs: vec![
			arca_covenant::ExplicitOutput::new(z, 200_000, htlc3_out.policy(xonly(&r.s), r.chain).script_pubkey()),
			arca_covenant::ExplicitOutput::new(z, crv.value - 200_000 - 2 * MARGIN, c_chg2.policy(xonly(&r.s), r.chain).script_pubkey()),
		],
		checkpoint_exit: false,
		locks: vec![None],
	};
	let h3_req = server::cosign::TransferRequest {
		checkpoint_exit: false,
		inputs: vec![server::cosign::InputRequest {
			leaf_id: carol_rem.held.id,
			checkpoint_value: crv.value - MARGIN,
			checkpoint_sig: sign_digest(&carol_rem.held.key, &h3_plan.checkpoint_message(0).unwrap().digest, &[0; 32]),
			reassignment_sig: sign_digest(&carol_rem.held.key, &h3_plan.reassignment_message(0).unwrap().digest, &[0; 32]),
			delegation_sig: None,
			lock: None,
		}],
		outputs: vec![
			server::cosign::OutputRequest { asset: z, value: 200_000, leaf: htlc3_out, mailbox: Some(xonly(&h3_key)), until: None, payer_mailbox: None },
			server::cosign::OutputRequest { asset: z, value: crv.value - 200_000 - 2 * MARGIN, leaf: c_chg2, mailbox: Some(xonly(&c_chg2_key)), until: None, payer_mailbox: None },
		],
	};
	let cosigned_h3 = r.server.cosigner.cosign_htlc(&h3_req).await.expect("cosign_htlc succeeds for unfrozen carol");
	let h3_coin = Coin { held: held_by(&r, &h3_key, htlc3_out.owner_nonce, cosigned_h3.outputs[0].0), bases: carol_rem.bases.clone() };
	assert_eq!(h3_coin.valid(&r).leaf.template(), Template::Htlc3);

	// Creating an htlc-3 leaf landing at frozen dave via `cosign_htlc` is refused with `frozen`!
	let carol_rem2 = Coin { held: held_by(&r, &c_chg2_key, c_chg2.owner_nonce, cosigned_h3.outputs[1].0), bases: carol_rem.bases.clone() };
	let cr2v = carol_rem2.valid(&r);
	let frozen_h3_out = NewLeaf {
		landing: Some(dave.landing2(allowance).terms(z, 150_000).unwrap()),
		owner: xonly(&keypair("h3 frozen dave")), owner_nonce: random32(), creator_nonce: random32(),
		..htlc3_out
	};
	let c_chg3 = landing_leaf(&keypair("h3 carol chg 3"), z, cr2v.value - 150_000 - 2 * MARGIN, &carol.landing2(allowance));
	let fh3_plan = arca_covenant::TransferPlan {
		inputs: vec![(cr2v.clone(), cr2v.value - MARGIN)],
		outputs: vec![
			arca_covenant::ExplicitOutput::new(z, 150_000, frozen_h3_out.policy(xonly(&r.s), r.chain).script_pubkey()),
			arca_covenant::ExplicitOutput::new(z, cr2v.value - 150_000 - 2 * MARGIN, c_chg3.policy(xonly(&r.s), r.chain).script_pubkey()),
		],
		checkpoint_exit: false,
		locks: vec![None],
	};
	let fh3_req = server::cosign::TransferRequest {
		checkpoint_exit: false,
		inputs: vec![server::cosign::InputRequest {
			leaf_id: carol_rem2.held.id,
			checkpoint_value: cr2v.value - MARGIN,
			checkpoint_sig: sign_digest(&carol_rem2.held.key, &fh3_plan.checkpoint_message(0).unwrap().digest, &[0; 32]),
			reassignment_sig: sign_digest(&carol_rem2.held.key, &fh3_plan.reassignment_message(0).unwrap().digest, &[0; 32]),
			delegation_sig: None,
			lock: None,
		}],
		outputs: vec![
			server::cosign::OutputRequest { asset: z, value: 150_000, leaf: frozen_h3_out, mailbox: Some(xonly(&h3_key)), until: None, payer_mailbox: None },
			server::cosign::OutputRequest { asset: z, value: cr2v.value - 150_000 - 2 * MARGIN, leaf: c_chg3, mailbox: Some(xonly(&h3_key)), until: None, payer_mailbox: None },
		],
	};
	let fh3_err = r.server.cosigner.cosign_htlc(&fh3_req).await.unwrap_err();
	assert_eq!(fh3_err.code(), "frozen", "{}", fh3_err);

	// Now freeze bob: bob's CLAIM-C on lock2 is refused (`frozen`), while carol's REFUND-C after t2 succeeds!
	let _ = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&bob.script())));
	r.produce().await;
	r.synced().await;
	let l2v = lock2.valid(&r);
	let bob_try_leaf = landing_leaf(&keypair("h4 bob frozen claim"), z, l2v.value - 2 * MARGIN, &bob.landing2(allowance));
	let frozen_claim = transfer_body_locks(
		&[(&lock2.held, l2v.clone(), l2v.value - MARGIN)],
		&[Some((LockSpend::Claim { preimage: pre2 }, q2_key))],
		&[(z, l2v.value - 2 * MARGIN, bob_try_leaf)],
		xonly(&r.s), r.chain, false,
	);
	refused("frozen payee Q attempting CLAIM-C", r.http.post("cosign_transfer", &frozen_claim), "frozen");

	advance_mtp(&r, t2 - mtp(&r).to_consensus_u32() + 60).await;
	r.synced().await;
	let carol_ref_key = keypair("h4 carol refunded 2");
	let carol_ref_leaf = landing_leaf(&carol_ref_key, z, l2v.value - 2 * MARGIN, &carol.landing2(allowance));
	let refund2_body = transfer_body_locks(
		&[(&lock2.held, l2v.clone(), l2v.value - MARGIN)],
		&[Some((LockSpend::Refund, p2_ref))],
		&[(z, l2v.value - 2 * MARGIN, carol_ref_leaf)],
		xonly(&r.s), r.chain, false,
	);
	let refunded2 = r.http.post("cosign_transfer", &refund2_body).ok();
	let carol_refunded = coin_from(&r, &refunded2, 0, &carol_ref_key, carol_ref_leaf.owner_nonce, lock2.bases.clone());
	assert_eq!(carol_refunded.valid(&r).leaf.template(), Template::Landing2);
}

/// Exercises:
/// 1. Non-final unfreeze + anchor-driven reorganization rollback + subsequent
///    cooperative `htlc-3` / `htlc-4` spending once buried final.
/// 2. End-to-end mixed round splitting a legacy `landing-2`-only wallet away
///    from a supervised `htlc-3` receive participation into two published
///    batch outputs.
/// 3. Voiding of a pending 0-input `htlc-3` receive participation when `Z` is
///    paused before the round runs (`Rounds::still_good`).
/// 4. Operator watcher payout fallback (`FeeSource::Coin` in `X`) claiming a
///    paid on-chain `htlc-3` `Send` leaf and refunding an expired unclaimed
///    on-chain `htlc-3` `Receive` leaf with `allowance == 0` into full-value
///    operator P2WPKH outputs.
#[tokio::test(flavor = "multi_thread")]
async fn supervised_htlc3_mixed_round_pause_reorg_and_watcher_payout_fallback() {
	use arca_covenant::landing::is_p2wpkh;
	use arca_covenant::script::sha256;
	use arca_covenant::spend::FeeSource;
	use arca_covenant::{HtlcDirection, HtlcTerms, LockLanding, LockSpend, LockTerms, MedianTime, RelativeTime, ValidOrigin};
	use common::client::transfer_body_locks;
	use common::rounds::{advance_mtp, mtp};
	use server::store::{
		NewParticipation, NewReceive, ParticipationOutput, ParticipationState, SendRow, SendState, WantedKind,
	};

	let mut r = Running::start().await;
	let iss = tokio::task::block_in_place(|| issue_supervised(&mut r));
	let z = iss.z;
	let cookie = r.signer.dir.join("node.cookie");
	std::fs::write(&cookie, "arca:arca").unwrap();
	let genesis = r.chain.genesis_hash();
	let node_url = format!("http://127.0.0.1:{}/", r.rt.node.rpc_port());
	tokio::task::block_in_place(|| r.signer.restart_with(genesis, &["--supervision-node".into(), node_url,
		"--supervision-cookie".into(), cookie.to_str().unwrap().into()]));
	let mut config = r.config.clone();
	let mut z_sec = AssetSection::new(z, MIN_LEAF);
	z_sec.supervised = Some(SupervisedSection { landing_allowance: Some("0".into()) });
	config.assets.push(z_sec);
	r.server.reload(&config).await.unwrap();
	r.config = config;

	// Fund the operator wallet in both Z and multiple X coins so rounds and concurrent external-fee watcher payouts are funded.
	r.fund_wallet_in(z, 50_000_000).await;
	for _ in 0..5 {
		r.fund_wallet_in(r.x, 10_000_000).await;
	}
	r.produce().await;
	r.bury().await;
	r.synced().await;

	let (alice, bob) = (Holder::new("m2 alice"), Holder::new("m2 bob"));
	let ak = keypair("m2 alice board");
	let (arec, atx, aok) = board_z(&mut r, z, &ak, VALUE, Some(alice.landing2(0)));
	aok.ok();
	let bk = keypair("m2 bob board");
	let (brec, btx, bok) = board_z(&mut r, z, &bk, VALUE, Some(bob.landing2(0)));
	bok.ok();
	r.produce().await;
	r.bury().await;
	let (aid, bid) = (arec.leaf_id(), brec.leaf_id());
	let http = r.http.clone();
	r.wait("alice and bob boards credited", || {
		http.board_status(&aid).json["state"] == "credited" && http.board_status(&bid).json["state"] == "credited"
	}).await;
	let a_coin = Coin { held: Held { key: ak, nonce: arec.owner_nonce, id: aid, record: CoinRecord::Board(arec) }, bases: vec![atx] };
	let b_coin = Coin { held: Held { key: bk, nonce: brec.owner_nonce, id: bid, record: CoinRecord::Board(brec) }, bases: vec![btx] };

	// ---- 1. Non-final unfreeze + anchor-driven reorg rollback + final cooperative CLAIM-C ----
	let refund_delay = RelativeTime::from_units(exit_delay().units() + arca_covenant::REFUND_DELAY_MARGIN_UNITS).unwrap();
	let pre_lock = random32();
	let q_lock_key = keypair("m2 bob lock");
	let p_ref_key = keypair("m2 alice refund");
	let lock_timeout = mtp(&r).to_consensus_u32() + exit_delay().seconds() as u32 + 7_200;
	let htlc4_leaf = NewLeaf {
		owner: xonly(&q_lock_key), owner_nonce: random32(), creator_nonce: random32(), exit_delay: exit_delay(),
		htlc: None, landing: None, v2: false,
		lock: Some(LockTerms {
			payment_hash: sha256(&pre_lock),
			timeout: MedianTime::from_consensus(lock_timeout).unwrap(),
			refunder: xonly(&p_ref_key),
			refund_delay,
		}),
		lock_landing: Some(LockLanding {
			payer_program: alice.program(),
			payee_program: bob.program(),
			asset: z,
			min_value: 300_000,
		}),
	};
	let av = a_coin.valid(&r).value;
	let a_chg_key = keypair("m2 alice chg");
	let a_chg = landing_leaf(&a_chg_key, z, av - 300_000 - 2 * MARGIN, &alice.landing2(0));
	let made_lock = transfer(&r, &[&a_coin], &[(z, 300_000, htlc4_leaf), (z, av - 300_000 - 2 * MARGIN, a_chg)], MARGIN).ok();
	let lock_coin = coin_from(&r, &made_lock, 0, &q_lock_key, htlc4_leaf.owner_nonce, a_coin.bases.clone());
	let alice_rem = coin_from(&r, &made_lock, 1, &a_chg_key, a_chg.owner_nonce, a_coin.bases.clone());

	let (freeze_op, freeze_target) = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&bob.script())));
	r.produce().await;
	r.bury().await;
	r.synced().await;
	let lkv = lock_coin.valid(&r);
	let bob_claim_key = keypair("m2 bob claim");
	let bob_claim_leaf = landing_leaf(&bob_claim_key, z, lkv.value - 2 * MARGIN, &bob.landing2(0));
	let claim_body = transfer_body_locks(
		&[(&lock_coin.held, lkv.clone(), lkv.value - MARGIN)],
		&[Some((LockSpend::Claim { preimage: pre_lock }, q_lock_key))],
		&[(z, lkv.value - 2 * MARGIN, bob_claim_leaf)],
		xonly(&r.s), r.chain, false,
	);
	refused("CLAIM-C while bob frozen", r.http.post("cosign_transfer", &claim_body), "frozen");

	// Anchor a fresh parent block, lift bob's freeze in 1 non-final block: still refused while lifting!
	r.rt.mine_parent(1).unwrap();
	tokio::task::block_in_place(|| r.rt.anchor_to_parent_tip()).unwrap();
	let parent_h = r.rt.parent.client().block_count().unwrap();
	tokio::task::block_in_place(|| iss.lift(&mut r, freeze_op, &freeze_target));
	r.synced().await;
	refused("CLAIM-C while bob unfreeze is non-final (lifting)", r.http.post("cosign_transfer", &claim_body), "frozen");

	// Orphan the parent block so the unfreeze block disconnects: the unfreeze
	// tx stays unconfirmed in the mempool and bob is frozen again on-chain.
	let _ = tokio::task::block_in_place(|| r.rt.orphan_parent_from(parent_h)).unwrap();
	r.synced().await;
	assert_eq!(iss.status(&r, &bob.script())["frozen"], json!(true), "unfreeze block reorged out: bob must be frozen again");
	refused("CLAIM-C after unfreeze block reorged out", r.http.post("cosign_transfer", &claim_body), "frozen");

	// Mine the mempool unfreeze tx, observe the non-final lifting, then bury to finality: bob's CLAIM-C now succeeds!
	r.produce().await;
	r.synced().await;
	assert_eq!(iss.status(&r, &bob.script())["frozen"], json!(false), "unfreeze re-mined on chain");
	refused("CLAIM-C while re-mined unfreeze is non-final", r.http.post("cosign_transfer", &claim_body), "frozen");
	r.produce().await;
	r.bury().await;
	r.synced().await;
	let claimed_ok = r.http.post("cosign_transfer", &claim_body).ok();
	let bob_claimed = coin_from(&r, &claimed_ok, 0, &bob_claim_key, bob_claim_leaf.owner_nonce, lock_coin.bases.clone());
	assert_eq!(bob_claimed.valid(&r).leaf.template(), Template::Landing2);

	// ---- 2. Mixed legacy (`landing-2`-only) & modern (`htlc-3` receive) round ----
	let b_v = b_coin.valid(&r);
	let legacy_key = keypair("m2 legacy landing2");
	let (w_leg, legacy_nonce) = want_landing(&legacy_key, z, b_v.value, bob.landing2(0));
	let (mut leg_body, leg_pid) = participation_body(&[&b_coin.held], &[w_leg], &[], None, xonly(&r.s), r.chain);
	leg_body["record_formats"] = json!(["landing-2"]);
	assert_eq!(r.http.post("submit_participation", &leg_body).ok()["state"], "pending");

	let rx1_pre = random32();
	let rx1_hash = sha256(&rx1_pre);
	let rx1_key = keypair("m2 htlc3 rx1");
	let rx1_nonce = random32();
	let rx1_pid = sha256(&[b"m2-rx1".as_slice(), &rx1_hash].concat());
	// Locked as long as the operator locks a received leaf: the server's own pass over
	// its payments voids a pending one with less than its exit delay and half the window left.
	let rx1_lock = r.server.receives.config().needed_lock_seconds(exit_delay());
	let rx1_timeout = mtp(&r).to_consensus_u32() + u32::try_from(rx1_lock).unwrap();
	let op_delay = RelativeTime::from_units(1).unwrap();
	r.server.store.insert_receive(&NewReceive {
		payment_hash: rx1_hash,
		asset: z.into_inner().to_byte_array(),
		amount: 200_000,
		fee: 0,
		invoice: "lnsqrt2000u1m2rx1".into(),
		expires_at: rx1_timeout as u64,
		owner_key: xonly(&rx1_key).serialize(),
		owner_nonce: rx1_nonce,
		exit_delay_units: exit_delay().units(),
		landing: Some(bob.program()),
		landing_allowance: Some(0),
		record_formats: arca_covenant::RECORD_FORMATS.iter().map(|s| (*s).to_string()).collect(),
	}).await.unwrap();
	let rx1_u_pre = random32();
	r.server.store.insert_participation(&NewParticipation {
		id: rx1_pid,
		unlock_hash: sha256(&rx1_u_pre),
		preimage: rx1_u_pre,
		not_before: None,
		refund_delay_units: exit_delay().units(),
		inputs: vec![],
		outputs: vec![ParticipationOutput {
			asset: z.into_inner().to_byte_array(),
			value: 200_000,
			leaf_id: None,
			kind: WantedKind::Leaf {
				template: arca_covenant::HTLC_3.into(),
				owner_key: xonly(&rx1_key).serialize(),
				owner_nonce: rx1_nonce,
				exit_delay_units: exit_delay().units(),
				operator_nonce: [0; 32],
				htlc: Some(HtlcTerms {
					direction: HtlcDirection::Receive,
					payment_hash: rx1_hash,
					timeout: MedianTime::from_consensus(rx1_timeout).unwrap(),
					operator_delay: op_delay,
				}),
				order: None,
				landing: Some(bob.landing2(0)),
				channel: None,
				claim: None,
			},
		}],
		fees: vec![],
		fill: None,
		distribution: None,
		record_formats: arca_covenant::RECORD_FORMATS.iter().map(|s| (*s).to_string()).collect(),
		arriving: vec![],
	}).await.unwrap();
	assert!(r.server.store.accept_receive(&rx1_hash, &rx1_pid, rx1_timeout, 500).await.unwrap());

	// The pass the server makes on its own every two seconds, made here between the
	// payment's acceptance and its round: the leaf must still be wanted after it.
	r.server.receives.pass().await.unwrap();
	let rx1_p = r.server.store.participation(&rx1_pid).await.unwrap().expect("rx1 participation");
	assert_eq!((rx1_p.state, rx1_p.void_reason), (ParticipationState::Pending, None),
		"a pass over the payments must leave an accepted receive pending for its round");

	let mixed_round = r.server.rounds.run_round().await.unwrap().expect("mixed round built");
	r.produce().await;
	r.bury().await;
	round_final(&r, &mixed_round.tx.txid()).await;
	let leg_st = status(&r, &leg_pid);
	let rx1_st = status(&r, &rx1_pid);
	assert_ne!(leg_st["outputs"][0]["batch_vout"], rx1_st["outputs"][0]["batch_vout"],
		"landing-2-only participation must be isolated into a separate batch from htlc-3");
	let leg_pub = r.http.post("tree", &json!({"txid": mixed_round.tx.txid().to_string(), "vout": leg_st["outputs"][0]["batch_vout"]})).ok();
	let leg_tree = try_rebuild(&leg_pub).unwrap();
	assert!(leg_tree.leaves().iter().all(|l| l.spec.template != Template::Htlc3),
		"legacy batch must contain zero htlc-3 leaves");
	let rx1_pub = r.http.post("tree", &json!({"txid": mixed_round.tx.txid().to_string(), "vout": rx1_st["outputs"][0]["batch_vout"]})).ok();
	let rx1_tree = try_rebuild(&rx1_pub).unwrap();
	assert!(rx1_tree.leaves().iter().any(|l| l.spec.template == Template::Htlc3),
		"modern batch must contain the htlc-3 receive leaf");
	let _ = legacy_nonce;
	let (rx1_valid, rx1_rec, rx1_round_tx) = validate_new_leaf(&r, &rx1_pid, 0, &rx1_key, &rx1_nonce);
	assert_eq!(rx1_rec.template, Template::Htlc3);
	r.http.post("forfeit_leaves", &json!({
		"participation_id": hex(&rx1_pid),
		"forfeits": [],
		"leaves": [auths_json(&rx1_valid, &rx1_key, created(&rx1_rec))],
	})).ok();
	let rx1_coin = Coin { held: held_by(&r, &rx1_key, rx1_nonce, rx1_valid.leaf_id), bases: vec![rx1_round_tx] };

	// ---- 3. Pending 0-input `htlc-3` receive participation voided during asset pause ----
	let rx_pause_pid = sha256(b"m2-rx-paused");
	let rx_pause_pre = random32();
	r.server.store.insert_participation(&NewParticipation {
		id: rx_pause_pid,
		unlock_hash: sha256(&rx_pause_pre),
		preimage: rx_pause_pre,
		not_before: None,
		refund_delay_units: exit_delay().units(),
		inputs: vec![],
		outputs: vec![ParticipationOutput {
			asset: z.into_inner().to_byte_array(),
			value: 150_000,
			leaf_id: None,
			kind: WantedKind::Leaf {
				template: arca_covenant::HTLC_3.into(),
				owner_key: xonly(&keypair("m2 paused rx")).serialize(),
				owner_nonce: random32(),
				exit_delay_units: exit_delay().units(),
				operator_nonce: [0; 32],
				htlc: Some(HtlcTerms {
					direction: HtlcDirection::Receive,
					payment_hash: sha256(&random32()),
					timeout: MedianTime::from_consensus(rx1_timeout).unwrap(),
					operator_delay: op_delay,
				}),
				order: None,
				landing: Some(bob.landing2(0)),
				channel: None,
				claim: None,
			},
		}],
		fees: vec![],
		fill: None,
		distribution: None,
		record_formats: arca_covenant::RECORD_FORMATS.iter().map(|s| (*s).to_string()).collect(),
		arriving: vec![],
	}).await.unwrap();
	let (pause_op, pause_target) = tokio::task::block_in_place(|| iss.record(&mut r, "pause", None));
	r.produce().await;
	r.synced().await;
	let _ = r.server.rounds.run_round().await.unwrap();
	let paused_p = r.server.store.participation(&rx_pause_pid).await.unwrap().expect("paused participation");
	assert_eq!(paused_p.state, ParticipationState::Void, "0-input htlc-3 participation must be voided when Z is paused");
	tokio::task::block_in_place(|| iss.lift(&mut r, pause_op, &pause_target));
	r.produce().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();

	// ---- 4. Watcher payout fallback (`FeeSource::Coin` in X) on `allowance == 0` `htlc-3` Send claim & Receive refund ----
	let arv = alice_rem.valid(&r);
	let send_pre = random32();
	let send_hash = sha256(&send_pre);
	let send_key = keypair("m2 h3 paid send");
	let send_timeout = mtp(&r).to_consensus_u32() + 14_400;
	let h3_send_leaf = NewLeaf {
		owner: xonly(&send_key), owner_nonce: random32(), creator_nonce: random32(), exit_delay: exit_delay(),
		htlc: Some(HtlcTerms {
			direction: HtlcDirection::Send,
			payment_hash: send_hash,
			timeout: MedianTime::from_consensus(send_timeout).unwrap(),
			operator_delay: op_delay,
		}),
		landing: Some(alice.landing2(0).terms(z, 200_000).unwrap()),
		v2: false, lock: None, lock_landing: None,
	};
	let a_chg2 = landing_leaf(&keypair("m2 alice chg2"), z, arv.value - 200_000 - 2 * MARGIN, &alice.landing2(0));
	let h3_plan = arca_covenant::TransferPlan {
		inputs: vec![(arv.clone(), arv.value - MARGIN)],
		outputs: vec![
			arca_covenant::ExplicitOutput::new(z, 200_000, h3_send_leaf.policy(xonly(&r.s), r.chain).script_pubkey()),
			arca_covenant::ExplicitOutput::new(z, arv.value - 200_000 - 2 * MARGIN, a_chg2.policy(xonly(&r.s), r.chain).script_pubkey()),
		],
		checkpoint_exit: false,
		locks: vec![None],
	};
	let cosigned_send = r.server.cosigner.cosign_htlc(&server::cosign::TransferRequest {
		checkpoint_exit: false,
		inputs: vec![server::cosign::InputRequest {
			leaf_id: alice_rem.held.id,
			checkpoint_value: arv.value - MARGIN,
			checkpoint_sig: sign_digest(&alice_rem.held.key, &h3_plan.checkpoint_message(0).unwrap().digest, &[0; 32]),
			reassignment_sig: sign_digest(&alice_rem.held.key, &h3_plan.reassignment_message(0).unwrap().digest, &[0; 32]),
			delegation_sig: None,
			lock: None,
		}],
		outputs: vec![
			server::cosign::OutputRequest { asset: z, value: 200_000, leaf: h3_send_leaf, mailbox: Some(xonly(&send_key)), until: None, payer_mailbox: None },
			server::cosign::OutputRequest { asset: z, value: arv.value - 200_000 - 2 * MARGIN, leaf: a_chg2, mailbox: Some(xonly(&send_key)), until: None, payer_mailbox: None },
		],
	}).await.unwrap();
	let send_id = cosigned_send.outputs[0].0;
	r.server.store.record_send(&SendRow {
		payment_hash: send_hash,
		asset: z.into_inner().to_byte_array(),
		invoice: "lnsqrt2000u1m2send".into(),
		amount: 200_000,
		fee: 0,
		transfer_id: cosigned_send.transfer_id,
		htlc_leaf_id: send_id.0,
		state: SendState::Paying,
		preimage: None,
		reason: None,
		retry_seconds: None,
	}).await.unwrap();
	r.server.store.decide_send(&send_hash, Some(&send_pre), None).await.unwrap();

	// Also put the paid `htlc-3` Send leaf on-chain via its board conversion -> checkpoint -> reassignment
	// so the watcher claims `htlc_claim` via `FeeSource::Coin` in the same pass!
	let send_coin = Coin { held: held_by(&r, &send_key, h3_send_leaf.owner_nonce, send_id), bases: alice_rem.bases.clone() };
	let send_v = send_coin.valid(&r);
	let pay_on_chain = |r: &mut Running, mut u_tx: Transaction| -> elements::Txid {
		for inp in u_tx.input.iter_mut().skip(1) {
			inp.witness.script_witness = vec![];
		}
		let tid = r.rt.client().send_raw_transaction(&u_tx).unwrap();
		for (j, o) in u_tx.output.iter().enumerate() {
			if o.script_pubkey == op_true() && !o.is_fee() {
				r.purse.put((OutPoint::new(tid, j as u32), o.clone()));
			}
		}
		tid
	};
	// Bring `alice_rem` (and `send_coin`) on-chain from `a_coin`'s board -> lock reassignment -> send reassignment:
	let ValidOrigin::Transfer { inputs: ref s_ins, .. } = send_v.origin else { unreachable!() };
	let ValidOrigin::Transfer { inputs: ref ar_ins, index: ar_idx, .. } = s_ins[0].coin.origin else { unreachable!() };
	let fc0 = r.purse.take_coin(r.x);
	let a_cp = pay_on_chain(&mut r, ar_ins[0].board_checkpoint_tx(&FeeSource::Coin { outpoint: fc0.0, coin: fc0.1, fee: 1_000, change: op_true() }).unwrap().tx);
	let fc1 = r.purse.take_coin(r.x);
	let ar_tx = pay_on_chain(&mut r, s_ins[0].coin.reassignment_tx(&[OutPoint::new(a_cp, 0)], &FeeSource::Coin { outpoint: fc1.0, coin: fc1.1, fee: 1_000, change: op_true() }).unwrap().tx);
	let fc2 = r.purse.take_coin(r.x);
	let s_cp = pay_on_chain(&mut r, s_ins[0].checkpoint_tx(OutPoint::new(ar_tx, ar_idx as u32), &FeeSource::Coin { outpoint: fc2.0, coin: fc2.1, fee: 1_000, change: op_true() }).unwrap().tx);
	let fc3 = r.purse.take_coin(r.x);
	let _send_leaf_tx = pay_on_chain(&mut r, send_v.reassignment_tx(&[OutPoint::new(s_cp, 0)], &FeeSource::Coin { outpoint: fc3.0, coin: fc3.1, fee: 1_000, change: op_true() }).unwrap().tx);

	// Unroll the zero-allowance `htlc-3` Receive leaf (`rx1_coin`) on-chain using X fee coins,
	// advance past `rx1_timeout` + `op_delay`, and verify the watcher claims `Send` AND refunds `Receive` via `FeeSource::Coin` into P2WPKH!
	let rx1_v = rx1_coin.valid(&r);
	let ValidOrigin::Leaf { valid: ref rx_vl, preimage: ref rx_upre, auths: ref rx_auths } = rx1_v.origin else { unreachable!() };
	let mut cur_at = OutPoint::new(rx_vl.round_txid, rx_vl.batch_vout);
	for (node, auth) in rx_vl.branch.nodes.iter().zip(rx_auths) {
		let fc = r.purse.take_coin(r.x);
		let u = node.unroll_tx(cur_at, auth, &FeeSource::Coin { outpoint: fc.0, coin: fc.1, fee: 1_000, change: op_true() }).unwrap();
		let tid = pay_on_chain(&mut r, u.tx);
		cur_at = OutPoint::new(tid, node.index as u32);
	}
	let fc = r.purse.take_coin(r.x);
	let _rx_leaf_txid = pay_on_chain(&mut r, rx_vl.branch.entry_tx(cur_at, rx_upre, &FeeSource::Coin { outpoint: fc.0, coin: fc.1, fee: 1_000, change: op_true() }).unwrap().tx);
	r.produce().await;
	advance_mtp(&r, rx1_timeout.saturating_sub(mtp(&r).to_consensus_u32()) + op_delay.seconds() as u32 + 600).await;
	r.produce().await;
	r.synced().await;
	r.server.watcher.pass().await.unwrap();
	r.server.nursery.pass().await.unwrap();
	r.produce().await;
	let claim_entries = r.server.store.watcher_txs("htlc_claim", &send_id.0).await.unwrap();
	let claim_entry = claim_entries.first().expect("watcher must claim paid zero-allowance htlc-3 send via FeeSource::Coin");
	let claim_tx = r.rt.client().raw_transaction(&elements::Txid::from_byte_array(claim_entry.txid)).unwrap();
	assert!(is_p2wpkh(&claim_tx.output[0].script_pubkey), "watcher htlc-3 claim must pay operator P2WPKH");
	assert_eq!(claim_tx.output[0].asset.explicit(), Some(z));
	assert_eq!(claim_tx.output[0].value.explicit(), Some(200_000), "zero-allowance htlc-3 claim lands full Z value");

	let refund_entries = r.server.store.watcher_txs("htlc_refund", &rx1_coin.held.id.0).await.unwrap();
	let refund_entry = refund_entries.first().expect("watcher must refund expired zero-allowance htlc-3 receive via FeeSource::Coin");
	let refund_tx = r.rt.client().raw_transaction(&elements::Txid::from_byte_array(refund_entry.txid)).unwrap();
	assert!(is_p2wpkh(&refund_tx.output[0].script_pubkey), "watcher htlc-3 refund must pay operator P2WPKH");
	assert_eq!(refund_tx.output[0].asset.explicit(), Some(z));
	assert_eq!(refund_tx.output[0].value.explicit(), Some(200_000), "zero-allowance htlc-3 refund lands full Z value");
}

/// A swept coin of a supervised asset cannot bypass a freeze through
/// `owed_claim`, round construction (`Rounds::still_good`), or preimage
/// release (`Forfeits::forfeit_leaves`), and an unfrozen swept coin cannot be
/// repaid into a frozen landing. Once the freeze is lifted and the lifting
/// block is final, the claim completes normally.
#[tokio::test(flavor = "multi_thread")]
async fn swept_supervised_coin_respects_freezes_across_claim_round_and_release() {
	use common::client::output_json;
	use common::rounds::advance_mtp;

	let mut r = Running::start_with(|c, _| {
		c.watcher.unroll_at_release = false;
		c.batches.no_sweep = false;
	}).await;
	let iss = tokio::task::block_in_place(|| issue_supervised(&mut r));
	let z = iss.z;
	let cookie = r.signer.dir.join("node.cookie");
	std::fs::write(&cookie, "arca:arca").unwrap();
	let genesis = r.chain.genesis_hash();
	let node_url = format!("http://127.0.0.1:{}/", r.rt.node.rpc_port());
	tokio::task::block_in_place(|| r.signer.restart_with(genesis, &["--supervision-node".into(), node_url,
		"--supervision-cookie".into(), cookie.to_str().unwrap().into()]));
	let mut config = r.config.clone();
	let mut z_sec = AssetSection::new(z, MIN_LEAF);
	z_sec.supervised = Some(SupervisedSection { landing_allowance: Some("0".into()) });
	config.assets.push(z_sec);
	r.server.reload(&config).await.unwrap();
	r.config = config;

	r.fund_wallet_in(z, 50_000_000).await;
	for _ in 0..4 {
		r.fund_wallet_in(r.x, 10_000_000).await;
	}
	r.produce().await;
	r.bury().await;
	r.synced().await;

	let (alice, bob, carol) = (Holder::new("owed alice"), Holder::new("owed bob"), Holder::new("owed carol"));
	let ak0 = keypair("owed alice board");
	let (arec, atx, aok) = board_z(&mut r, z, &ak0, VALUE, Some(alice.landing2(0)));
	aok.ok();
	let ck0 = keypair("owed carol board");
	let (crec, ctx, cok) = board_z(&mut r, z, &ck0, VALUE, Some(carol.landing2(0)));
	cok.ok();
	r.produce().await;
	r.bury().await;
	let (aid, cid) = (arec.leaf_id(), crec.leaf_id());
	let http = r.http.clone();
	r.wait("alice and carol boards credited", || {
		http.board_status(&aid).json["state"] == "credited" && http.board_status(&cid).json["state"] == "credited"
	}).await;
	let a_board = Coin { held: Held { key: ak0, nonce: arec.owner_nonce, id: aid, record: CoinRecord::Board(arec) }, bases: vec![atx] };
	let c_board = Coin { held: Held { key: ck0, nonce: crec.owner_nonce, id: cid, record: CoinRecord::Board(crec) }, bases: vec![ctx] };

	// Refresh Alice and Carol into round batch leaves, then stay away past expiry so the batch is swept.
	let ak1 = keypair("owed alice leaf");
	let (a_leaf, _) = refresh_landing(&mut r, &a_board, &ak1, alice.landing2(0)).await;
	let ck1 = keypair("owed carol leaf");
	let (c_leaf, _) = refresh_landing(&mut r, &c_board, &ck1, carol.landing2(0)).await;

	// Advance past batch expiry, release, and sweep notice; run watcher + bury so both coins become owed.
	advance_mtp(&r, 32 * 86_400).await;
	r.produce().await;
	for _ in 0..6 {
		r.synced().await;
		r.server.watcher.pass().await.unwrap();
		common::flow::broadcast_all(&r).await;
		r.produce().await;
		r.bury().await;
		r.synced().await;
		r.server.nursery.pass().await.unwrap();
		r.server.watcher.pass().await.unwrap();
		if r.server.store.owed_entry(&a_leaf.held.id.0).await.unwrap().is_some()
			&& r.server.store.owed_entry(&c_leaf.held.id.0).await.unwrap().is_some()
		{
			break;
		}
		advance_mtp(&r, 2 * 86_400).await;
		r.produce().await;
	}
	let a_owed = r.server.store.owed_entry(&a_leaf.held.id.0).await.unwrap().expect("alice swept coin must be owed");
	let c_owed = r.server.store.owed_entry(&c_leaf.held.id.0).await.unwrap().expect("carol swept coin must be owed");
	assert_eq!(a_owed.state, server::store::OwedState::Owed, "alice swept coin must be in owed state");
	assert_eq!(c_owed.state, server::store::OwedState::Owed, "carol swept coin must be in owed state");

	let make_claim = |r: &Running, coin: &LeafId, signer: &Keypair, leaf: &server::participations::OutputRequest, leaf_key: &Keypair| {
		let id = server::owed::repayment_id(&r.chain, &xonly(&r.s), leaf);
		let mut l = output_json(leaf)["leaf"].clone();
		l["key_proof"] = json!(hex(sign_digest(leaf_key, &server::participations::key_proof_digest(&id), &random32()).as_ref()));
		let digest = server::owed::claim_digest(&r.chain, &xonly(&r.s), coin, &id);
		(json!({"leaf_id": coin.to_string(), "leaf": l, "signature": hex(sign_digest(signer, &digest, &random32()).as_ref())}), id)
	};

	// 1. Freeze Alice: Alice cannot claim her swept coin into Bob's unfrozen landing,
	//    and unfrozen Carol cannot claim into Alice's frozen landing.
	let (f1_op, f1_target) = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&alice.script())));
	r.produce().await;
	r.bury().await;
	r.synced().await;

	let ak_try1 = keypair("owed alice bypass");
	let (w_bypass, _) = want_landing(&ak_try1, z, a_owed.owed(), bob.landing2(0));
	let (body_bypass, _) = make_claim(&r, &a_leaf.held.id, &ak1, &w_bypass, &ak_try1);
	refused("frozen alice claiming swept coin into bob's unfrozen landing", r.http.post("owed_claim", &body_bypass), "frozen");

	let ck_try1 = keypair("owed carol to frozen alice");
	let (w_to_frozen, _) = want_landing(&ck_try1, z, c_owed.owed(), alice.landing2(0));
	let (body_to_frozen, _) = make_claim(&r, &c_leaf.held.id, &ck1, &w_to_frozen, &ck_try1);
	refused("unfrozen carol claiming swept coin into alice's frozen landing", r.http.post("owed_claim", &body_to_frozen), "frozen");

	// 2. Lift Alice's freeze: while the lifting block is NOT yet final, the
	//    supervision_hold must still refuse `owed_claim`. Once buried final,
	//    Alice's claim succeeds (pending).
	tokio::task::block_in_place(|| iss.lift(&mut r, f1_op, &f1_target));
	r.produce().await;
	r.synced().await;
	// First observe records the lifting block height while it is not yet buried final.
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	refused("alice claiming swept coin during non-final lifting hold", r.http.post("owed_claim", &body_bypass), "frozen");
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();

	let ak_claim1 = keypair("owed alice claim1");
	let (w_c1, _) = want_landing(&ak_claim1, z, a_owed.owed(), bob.landing2(0));
	let (body_c1, pid1) = make_claim(&r, &a_leaf.held.id, &ak1, &w_c1, &ak_claim1);
	assert_eq!(r.http.post("owed_claim", &body_c1).ok()["state"], "pending");

	// 3. Re-freeze Alice BEFORE round build: idempotent retry is refused (`frozen`)
	//    and `run_round` voids the repayment participation (`Rounds::still_good`),
	//    after which `watcher.pass()` (`settle_owed`) returns the entry to `owed`.
	let (f2_op, f2_target) = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&alice.script())));
	r.produce().await;
	r.bury().await;
	r.synced().await;
	refused("idempotent retry of claimed owed coin after re-freeze", r.http.post("owed_claim", &body_c1), "frozen");
	let _ = r.server.rounds.run_round().await.unwrap();
	assert_eq!(status(&r, &pid1)["state"], "void", "re-frozen swept coin repayment must be voided by still_good");
	r.server.watcher.pass().await.unwrap();
	assert_eq!(r.server.store.owed_entry(&a_leaf.held.id.0).await.unwrap().unwrap().state, server::store::OwedState::Owed);

	// 4. Lift freeze (final), claim again, build and finalize the round, then re-freeze
	//    BEFORE `forfeit_leaves`: preimage release must be refused (`frozen`).
	tokio::task::block_in_place(|| iss.lift(&mut r, f2_op, &f2_target));
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();

	let ak_claim2 = keypair("owed alice claim2");
	let (w_c2, nonce_c2) = want_landing(&ak_claim2, z, a_owed.owed(), bob.landing2(0));
	let (body_c2, pid2) = make_claim(&r, &a_leaf.held.id, &ak1, &w_c2, &ak_claim2);
	assert_eq!(r.http.post("owed_claim", &body_c2).ok()["state"], "pending");
	let built = r.server.rounds.run_round().await.unwrap().expect("round builds for unfrozen repayment");
	r.produce().await;
	r.bury().await;
	round_final(&r, &built.tx.txid()).await;
	let (valid2, record2, _) = validate_new_leaf(&r, &pid2, 0, &ak_claim2, &nonce_c2);

	let (f3_op, f3_target) = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&alice.script())));
	r.produce().await;
	r.bury().await;
	r.synced().await;
	let release_body = json!({"participation_id": hex(&pid2), "forfeits": [],
		"leaves": [auths_json(&valid2, &ak_claim2, created(&record2))]});
	refused("forfeit_leaves on repayment after swept coin re-frozen", r.http.post("forfeit_leaves", &release_body), "frozen");

	// 5. Lift Alice's freeze (final), then freeze Bob's OUTPUT landing before
	//    `forfeit_leaves`: preimage release must STILL be refused (`frozen`) by
	//    the zero-input output-landing check. Once Bob is unfrozen (final),
	//    `forfeit_leaves` releases the preimage and `watcher.pass()` marks the
	//    owed entry `repaid`.
	tokio::task::block_in_place(|| iss.lift(&mut r, f3_op, &f3_target));
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();

	let (f4_op, f4_target) = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&bob.script())));
	r.produce().await;
	r.bury().await;
	r.synced().await;
	refused("forfeit_leaves on repayment after output landing (bob) frozen", r.http.post("forfeit_leaves", &release_body), "frozen");

	tokio::task::block_in_place(|| iss.lift(&mut r, f4_op, &f4_target));
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();

	let done = r.http.post("forfeit_leaves", &release_body).ok();
	assert_eq!(done["state"], "released", "{}", done);
	r.server.watcher.pass().await.unwrap();
	assert_eq!(r.server.store.owed_entry(&a_leaf.held.id.0).await.unwrap().unwrap().state, server::store::OwedState::Repaid);
}

/// Held (`no_sweep`) rounds enforce supervision freezes and finality-gated
/// `supervision_hold` entries across all four post-acceptance gates:
/// 1. `Rounds::forfeits_ready` drops an unbroadcast held round if a participant
///    is frozen after handing over its forfeits (voiding it without broadcasting).
/// 2. `Forfeits::fill_unsigned` / `sign_forfeit` refuses to co-sign a held
///    round's forfeit while a non-final freeze lifting hold is active (even
///    though live `isassetfrozen` is false).
/// 3. `Rounds::release_held` refuses to voluntarily release the preimage of a
///    finalized held round whose forfeits were already signed if the holder is
///    frozen or under a non-final lifting hold.
/// 4. `Watcher::answer_leaf` / `claimable` / `collect_batch` refuse to publish
///    or claim a forfeit (which would reveal the preimage on-chain) while an
///    unreleased participation's input coin is frozen or under a lifting hold;
///    once the lift is final, the participation releases cleanly.
#[tokio::test(flavor = "multi_thread")]
async fn held_round_supervised_coin_respects_freeze_and_supervision_hold() {
	let mut r = Running::start_with(|c, _| {
		c.watcher.unroll_at_release = false;
		c.batches.no_sweep = true;
	}).await;
	let iss = tokio::task::block_in_place(|| issue_supervised(&mut r));
	let z = iss.z;
	let cookie = r.signer.dir.join("node.cookie");
	std::fs::write(&cookie, "arca:arca").unwrap();
	let genesis = r.chain.genesis_hash();
	let node_url = format!("http://127.0.0.1:{}/", r.rt.node.rpc_port());
	tokio::task::block_in_place(|| r.signer.restart_with(genesis, &["--supervision-node".into(), node_url,
		"--supervision-cookie".into(), cookie.to_str().unwrap().into()]));
	let mut config = r.config.clone();
	let mut z_sec = AssetSection::new(z, MIN_LEAF);
	z_sec.supervised = Some(SupervisedSection { landing_allowance: Some("0".into()) });
	config.assets.push(z_sec);
	r.server.reload(&config).await.unwrap();
	r.config = config;

	r.fund_wallet_in(z, 50_000_000).await;
	for _ in 0..4 {
		r.fund_wallet_in(r.x, 10_000_000).await;
	}
	r.produce().await;
	r.bury().await;
	r.synced().await;

	let (alice, bob) = (Holder::new("held alice"), Holder::new("held bob"));
	let ak0 = keypair("held alice board");
	let (arec, atx, aok) = board_z(&mut r, z, &ak0, VALUE, Some(alice.landing2(0)));
	aok.ok();
	let bk0 = keypair("held bob board");
	let (brec, btx, bok) = board_z(&mut r, z, &bk0, VALUE, Some(bob.landing2(0)));
	bok.ok();
	r.produce().await;
	r.bury().await;
	let aid = arec.leaf_id();
	let bid = brec.leaf_id();
	let http = r.http.clone();
	r.wait("alice board credited", || http.board_status(&aid).json["state"] == "credited").await;
	r.wait("bob board credited", || http.board_status(&bid).json["state"] == "credited").await;
	let a_board = Coin { held: Held { key: ak0, nonce: arec.owner_nonce, id: aid, record: CoinRecord::Board(arec) }, bases: vec![atx] };
	let b_board = Coin { held: Held { key: bk0, nonce: brec.owner_nonce, id: bid, record: CoinRecord::Board(brec) }, bases: vec![btx] };

	let submit_held = |r: &Running, coin: &Held, new_key: &Keypair, to: Landing| -> [u8; 32] {
		let (w, _) = want_landing(new_key, z, VALUE, to);
		let (mut body, id) = participation_body(&[coin], &[w], &[], None, xonly(&r.s), r.chain);
		body["forfeits_before_broadcast"] = json!(true);
		assert_eq!(r.http.post("submit_participation", &body).ok()["state"], "pending");
		id
	};

	// 1. Pre-broadcast freeze: Alice and Bob join held round 1; Alice hands over
	//    her forfeit while Bob has not yet handed his over (keeping background
	//    `rounds.spawn()` from broadcasting before the freeze lands), then the
	//    issuer freezes Alice. `forfeits_ready` checks supervision before missing
	//    forfeits, drops the held round unbroadcast, voids Alice's participation,
	//    and returns Bob's participation to `pending` without striking it.
	let ak1 = keypair("held alice out 1");
	let bk1 = keypair("held bob out 1");
	let pid1 = submit_held(&r, &a_board.held, &ak1, bob.landing2(0));
	let pid1_bob = submit_held(&r, &b_board.held, &bk1, bob.landing2(0));
	let built1 = r.server.rounds.run_round().await.unwrap().expect("held round 1 built");
	assert!(built1.broadcast.starts_with("held"), "{}", built1.broadcast);
	assert!(!node::in_mempool(&r.rt, &built1.tx.txid()));
	common::rounds::hand_over(&r, &pid1, &common::client::made(&pid1).unwrap()).await;

	let (f1_op, f1_target) = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&alice.script())));
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();

	r.server.rounds.pass().await.unwrap();
	assert!(!node::in_mempool(&r.rt, &built1.tx.txid()), "frozen held round must never be broadcast");
	assert_eq!(status(&r, &pid1)["state"], "void", "pre-broadcast frozen participation must be voided");
	assert_eq!(status(&r, &pid1_bob)["state"], "pending", "unfrozen co-participant must return to pending");
	let r1_row = r.server.store.round_by_txid(&built1.tx.txid().to_byte_array()).await.unwrap().unwrap();
	assert_eq!(r1_row.state, server::store::RoundState::Lost);
	// Clear Bob's rerun participation (`Standing::Rerun`) so Section 2 starts
	// with both Alice and Bob at `Standing::Fresh` in the same held round.
	assert!(r.server.store.void_participation(&pid1_bob, "section 1 cleanup").await.unwrap());

	// Lift freeze 1 and bury to finality so Alice's board coin can run again.
	tokio::task::block_in_place(|| iss.lift(&mut r, f1_op, &f1_target));
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();

	// 2. Post-broadcast `supervision_hold` in `fill_unsigned` (deterministic,
	//    isolated from background `rounds.spawn()` and `fill_due`): build held
	//    round 2 with fresh Alice (`pid2`) and fresh Bob (`pid2_bob`), hand over
	//    ONLY Alice's forfeit so `rounds.spawn()` cannot broadcast `built2`
	//    early, watch its txid and mark it `Broadcast` (still not in mempool)
	//    BEFORE freezing Alice so `forfeits_ready` cannot drop it and
	//    `fill_unsigned` sees `WaitsForBroadcast`. Then freeze + unfinalized-lift
	//    Alice, broadcast round 2 into mempool, and verify `fill_unsigned` still
	//    holds back while live `isassetfrozen` is false and `supervision_hold`
	//    is active.
	let ak2 = keypair("held alice leaf 2");
	let bk2 = keypair("held bob out 2");
	let pid2 = submit_held(&r, &a_board.held, &ak2, alice.landing2(0));
	let pid2_bob = submit_held(&r, &b_board.held, &bk2, bob.landing2(0));
	let built2 = r.server.rounds.run_round().await.unwrap().expect("held round 2 built");
	assert!(built2.broadcast.starts_with("held"), "{}", built2.broadcast);
	let r2_row = r.server.store.round_by_txid(&built2.tx.txid().to_byte_array()).await.unwrap().unwrap();
	let r2_parts = r.server.store.round_participations(r2_row.round_id).await.unwrap();
	assert!(r2_parts.contains(&pid2) && r2_parts.contains(&pid2_bob),
		"built2 must include both Alice and Bob to keep it unbroadcast until marked Broadcast");
	common::rounds::hand_over(&r, &pid2, &common::client::made(&pid2).unwrap()).await;
	r.server.finality.watch(built2.tx.txid(), "round").await.unwrap();
	r.server.store.set_round_state(r2_row.round_id, server::store::RoundState::Built, server::store::RoundState::Broadcast).await.unwrap();
	assert!(!node::in_mempool(&r.rt, &built2.tx.txid()), "round 2 must remain unbroadcast until lifting hold is active");

	let (f2_op, f2_target) = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&alice.script())));
	r.produce().await;
	r.synced().await;
	let alice_hash: [u8; 32] = Vec::<u8>::from_hex(iss.status(&r, &alice.script())["targethash"].as_str().unwrap()).unwrap().try_into().unwrap();
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	tokio::task::block_in_place(|| iss.lift(&mut r, f2_op, &f2_target));
	r.produce().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	// Confirm live node says unfrozen while server holds the non-final lifting block.
	let live_st = iss.status(&r, &alice.script());
	assert_eq!(live_st["frozen"], json!(false), "live node must report unfrozen during lifting hold: {}", live_st);
	assert_eq!(live_st["paused"], json!(false), "live node must report unpaused during lifting hold: {}", live_st);
	assert!(r.server.store.supervision_hold(&z.into_inner().to_byte_array(), &alice_hash).await.unwrap().is_some(),
		"supervision_hold must be active for non-final lift");

	// Broadcast round 2 into mempool now that the non-final lifting hold is active.
	r.rt.client().send_raw_transaction(&built2.tx).unwrap();
	assert_eq!(r.server.forfeits.fill_unsigned().await.unwrap(), 0,
		"fill_unsigned must respect non-final supervision_hold even when live isassetfrozen is false");
	assert_eq!(r.server.store.forfeit_count(&pid2, r2_row.round_id).await.unwrap(), (1, 0, 1));

	// Finalize the lift: round 2's forfeit signs and pid2 releases into Alice's
	// batch leaf `a_leaf` (wait cleanly regardless of whether background or
	// explicit pass finishes first).
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	let _ = r.server.forfeits.fill_unsigned().await.unwrap();
	let _ = r.server.rounds.pass().await.unwrap();
	r.wait("pid2 released after lift finalizes", || status(&r, &pid2)["state"] == "released").await;
	assert_eq!(r.server.store.forfeit_count(&pid2, r2_row.round_id).await.unwrap(), (1, 1, 0));
	let m2 = common::client::made(&pid2).unwrap();
	let nonce2 = m2.leaves[0].unwrap().1;
	let (valid2, _, _) = validate_new_leaf(&r, &pid2, 0, &ak2, &nonce2);
	let a_leaf = Coin { held: held_by(&r, &ak2, nonce2, valid2.leaf_id), bases: vec![built2.tx.clone()] };

	// 3. Post-signing freeze before `release_held` + Watcher preimage-bypass guard:
	//    Build held round 3 refreshing `a_leaf` to Bob, broadcast into mempool,
	//    and wait for its forfeit to be co-signed (`(1, 1, 0)`) while round 3 is
	//    still unfinalized in the mempool.
	let ak3 = keypair("held alice out 3");
	let pid3 = submit_held(&r, &a_leaf.held, &ak3, bob.landing2(0));
	let built3 = r.server.rounds.run_round().await.unwrap().expect("held round 3 built");
	assert!(built3.broadcast.starts_with("held"), "{}", built3.broadcast);
	assert_eq!(common::rounds::hand_over_held(&r, &built3.tx.txid()).await, 1);
	r.server.rounds.pass().await.unwrap();
	assert!(node::in_mempool(&r.rt, &built3.tx.txid()), "held round 3 enters mempool");
	let r3_row = r.server.store.round_by_txid(&built3.tx.txid().to_byte_array()).await.unwrap().unwrap();
	let _ = r.server.forfeits.fill_unsigned().await.unwrap();
	assert_eq!(r.server.store.forfeit_count(&pid3, r3_row.round_id).await.unwrap(), (1, 1, 0),
		"forfeit co-signed while held round 3 is still in mempool");
	assert_eq!(status(&r, &pid3)["state"], "issued", "unfinalized held round 3 is not yet released");

	// Freeze Alice BEFORE round 3 reaches finality (mining both in the same
	// block, then burying to finality). `rounds.pass()` marks round 3 `Final`,
	// but `release_held()` must keep `pid3` `issued` while Alice is frozen.
	let (f3_op, f3_target) = tokio::task::block_in_place(|| iss.record(&mut r, "freeze", Some(&alice.script())));
	r.produce().await;
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	r.server.rounds.pass().await.unwrap();
	let r3_final = r.server.store.round(r3_row.round_id).await.unwrap().unwrap();
	assert_eq!(r3_final.state, server::store::RoundState::Final, "round 3 must be Final");
	assert!(r.server.rounds.release_held().await.unwrap().is_empty(),
		"release_held must not release preimage while input holder is frozen");
	assert_eq!(status(&r, &pid3)["state"], "issued");

	// Even if frozen Alice unrolls `a_leaf` on-chain to try to trigger
	// `answer_stale_exits` -> `claim_forfeits` (which would reveal the
	// preimage on-chain), the watcher must defer publishing/claiming the
	// unreleased participation's forfeit while Alice is frozen.
	let pay_on_chain = |r: &mut Running, mut u_tx: Transaction| -> elements::Txid {
		for inp in u_tx.input.iter_mut().skip(1) {
			inp.witness.script_witness = vec![];
		}
		let tid = r.rt.client().send_raw_transaction(&u_tx).unwrap();
		for (j, o) in u_tx.output.iter().enumerate() {
			if o.script_pubkey == op_true() && !o.is_fee() {
				r.purse.put((OutPoint::new(tid, j as u32), o.clone()));
			}
		}
		tid
	};
	let a_leaf_v = a_leaf.valid(&r);
	let arca_covenant::ValidOrigin::Leaf { valid: ref a_vl, preimage: ref a_upre, auths: ref a_auths } = a_leaf_v.origin else { unreachable!() };
	let mut cur_at = OutPoint::new(a_vl.round_txid, a_vl.batch_vout);
	for (node, auth) in a_vl.branch.nodes.iter().zip(a_auths) {
		let fc = r.purse.take_coin(r.x);
		let u = node.unroll_tx(cur_at, auth, &arca_covenant::FeeSource::Coin { outpoint: fc.0, coin: fc.1, fee: 1_000, change: op_true() }).unwrap();
		let tid = pay_on_chain(&mut r, u.tx);
		cur_at = OutPoint::new(tid, node.index as u32);
	}
	let fc = r.purse.take_coin(r.x);
	let entry_tx = a_vl.branch.entry_tx(cur_at, a_upre,
		&arca_covenant::FeeSource::Coin { outpoint: fc.0, coin: fc.1, fee: 1_000, change: op_true() }).unwrap().tx;
	let _ = pay_on_chain(&mut r, entry_tx);
	r.produce().await;
	r.synced().await;
	r.server.watcher.pass().await.unwrap();
	assert!(r.server.store.watcher_txs("forfeit", &a_leaf.held.id.0).await.unwrap().is_empty(),
		"watcher must not publish forfeit of unreleased frozen participation");
	assert_eq!(status(&r, &pid3)["state"], "issued");

	// Non-final lift: still held by `supervision_hold` in both `release_held` and watcher.
	tokio::task::block_in_place(|| iss.lift(&mut r, f3_op, &f3_target));
	r.produce().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	assert!(r.server.rounds.release_held().await.unwrap().is_empty(),
		"release_held must respect non-final supervision_hold");
	r.server.watcher.pass().await.unwrap();
	assert!(r.server.store.watcher_txs("forfeit", &a_leaf.held.id.0).await.unwrap().is_empty(),
		"watcher must not publish forfeit during non-final lifting hold");
	assert_eq!(status(&r, &pid3)["state"], "issued");

	// Finalize the lift: now watcher answers `a_leaf` with its forfeit and
	// claims it, releasing `pid3` cleanly.
	r.bury().await;
	r.synced().await;
	server::supervision::observe(&r.server.store, &r.server.finality, &[z]).await.unwrap();
	for _ in 0..4 {
		r.server.watcher.pass().await.unwrap();
		common::flow::broadcast_all(&r).await;
		r.produce().await;
		r.bury().await;
		r.synced().await;
		r.server.nursery.pass().await.unwrap();
		r.server.rounds.pass().await.unwrap();
		if status(&r, &pid3)["state"] == "released" {
			break;
		}
	}
	assert!(!r.server.store.watcher_txs("forfeit", &a_leaf.held.id.0).await.unwrap().is_empty(),
		"watcher must publish forfeit once lifting block is final");
	assert_eq!(status(&r, &pid3)["state"], "released", "pid3 must release once lifting block is final");
}
