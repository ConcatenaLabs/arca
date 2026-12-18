//! Resting orders in the tree ([`server::orders`]), against a whole server on
//! an anchored proof-of-stake regtest chain: `arca-signer` in its own process,
//! PostgreSQL, the minimal client playing every maker and taker, the watcher
//! driven a pass at a time.
//!
//! One round makes two `order-3` leaves (makers M and N, each selling X for
//! Y at 2 Y an X, lots of 10,000) and the takers' coins. Then:
//!
//! 1. M publishes its order and stops; the state view shows it resting. A
//!    publication not signed by the order's key, and one of a coin that is
//!    not an order, are refused.
//! 2. Taker T1 fills 300,000 X of it from a leaf of Y, T2 then 200,000 of the
//!    remainder, each validating the coins the fill makes. Every way a fill
//!    is refused before it is signed is tried first (an unknown order, the
//!    coin it no longer rests at, payment in the wrong asset, a leaf of
//!    another value than the fill, below the lot, a bad signature, no
//!    margin), and a fill sent twice gets the same answer.
//! 3. M comes back: its mailbox holds both credits and both remainders, each
//!    valid under its own key. It cancels the order resting at the second
//!    remainder by a transfer into a leaf of its own; a fill of it after is
//!    refused.
//! 4. M brings its order's first coin to the chain anyway. The watcher
//!    answers before the landing delay runs out: it brings each taker's coin
//!    on, checkpoints it, and publishes both fills and the cancel's
//!    reassignment; M's landing after the delay is refused, the coin spent.
//! 5. N's order, never filled, is brought on by N and lands after the delay
//!    as SeqDEX's own order (refused before it), which a taker on the chain
//!    fills by SeqDEX's program, with no signature.
//!
//! The refusals of transactions are the mempool's: a proof-of-stake chain
//! takes no block its committee did not make. The covenant's regtest suite
//! (`covenant/tests/order_resting.rs`) forces every negative of the scripts
//! into blocks on a chain that can.
//!
//! Needs `SEQUENTIAD_EXEC` and `ARCA_TEST_POSTGRES`.

mod common;

use elements::secp256k1_zkp::Keypair;
use elements::{OutPoint, Transaction, TxOut};
use serde_json::{json, Value};

use arca_covenant::order::{OrderLeafTerms, OrderPolicy, OrderTerms, SeqdexOrder};
use arca_covenant::record_json::order_terms_from_json;
use arca_covenant::script::sha256;
use arca_covenant::sign::sign_digest;
use arca_covenant::spend::FeeSource;
use arca_covenant::{CoinRecord, ExplicitOutput, LeafId, NewLeaf, Rebindable, RelativeTime, Template, TransferPlan, ValidCoin, ValidOrigin};
use common::client::{auths_json, exit_delay, forfeit_sig, hex, hold_key, new_leaf, participation_body, random32, transfer_body, unhex, Held};
use common::flow::{drive, final_of, forfeit_for, held_by, log, settle, txid, verdict, Coin};
use common::keys::{keypair, xonly};
use common::node;
use common::rounds::{advance_mtp, created, credited_board, mtp, round_final, start, start_depth_limit, status, validate_new_leaf, VALUE};
use common::running::Running;
use server::participations::OutputRequest;

const HOUR: u32 = 3_600;
const LOT: u64 = 10_000;

/// A maker: its order's leaf key, its four credit keys, its mailbox, and
/// the order's terms.
struct Maker {
	key: Keypair,
	credits: Vec<Keypair>,
	credit_nonces: [[u8; 32]; 4],
	mailbox: Keypair,
	terms: OrderLeafTerms,
}

fn maker(r: &Running, label: &str) -> Maker {
	let credits: Vec<Keypair> = (0..4).map(|i| keypair(&format!("{}, credit {}", label, i))).collect();
	let mut keys = [[0u8; 32]; 4];
	for (i, c) in credits.iter().enumerate() {
		keys[i] = xonly(c).serialize();
	}
	let landed = SeqdexOrder {
		terms: OrderTerms { asset_a: r.x, asset_b: r.y, rate_num: 2, rate_den: 1, min_lot: LOT },
		// Every fill of the landed order on the chain pays this script.
		maker: sha256(node::op_true().as_bytes()),
		expiry: mtp(r).to_consensus_u32() + 60 * 86_400,
		refund_key: xonly(&keypair(&format!("{}, refund", label))),
		version: arca_covenant::order::SeqdexVersion::V2,
	};
	Maker {
		key: keypair(label), credits, credit_nonces: [random32(), random32(), random32(), random32()],
		mailbox: keypair(&format!("{}, mailbox", label)), terms: OrderLeafTerms { landed, credits: keys },
	}
}

/// The wanted leaf of an order of `value` of X.
fn want_order(m: &Maker, value: u64, asset: elements::AssetId) -> (OutputRequest, [u8; 32]) {
	hold_key(&m.key);
	let nonce = random32();
	(OutputRequest::Leaf {
		asset, value, template: Template::Order3, owner: xonly(&m.key), owner_nonce: nonce, exit_delay: exit_delay(),
		order: Some(m.terms),
		landing: None,
		channel: None,
	}, nonce)
}

fn want_leaf(key: &Keypair, asset: elements::AssetId, value: u64) -> (OutputRequest, [u8; 32]) {
	common::client::want_leaf(key, asset, value)
}

/// Each coin given up for the leaf wanted beside it, each in its own
/// participation, in one round, made final; every owner validates its new
/// leaf from the published tree and hands over its forfeit.
async fn one_round(r: &mut Running, wants: &[(&Coin, &Keypair, OutputRequest, [u8; 32])]) -> Vec<Coin> {
	let mut ids = vec![];
	for (coin, _, w, _) in wants {
		let (body, id) = participation_body(&[&coin.held], std::slice::from_ref(w), &[], None, xonly(&r.s), r.chain);
		let a = r.http.post("submit_participation", &body).ok();
		assert_eq!(a["state"], "pending", "{}", a);
		ids.push(id);
	}
	// A round carries one asset: X's first, so every coin of Y a taker pays
	// with expires no earlier than the orders.
	let mut built = vec![];
	while let Some(b) = r.server.rounds.run_round().await.unwrap() {
		r.produce().await;
		built.push(b.tx.txid());
	}
	r.bury().await;
	for t in &built {
		round_final(r, t).await;
	}
	println!("{} rounds: {:?}", built.len(), built);
	let mut out = vec![];
	for ((coin, key, _, nonce), id) in wants.iter().zip(ids) {
		let st = status(r, &id);
		assert!(st["outputs"][0]["batch_vout"].is_u64(), "the participation is in the round: {}", st);
		let (new_valid, record, round) = validate_new_leaf(r, &id, 0, key, nonce);
		let old = coin.valid(r);
		let f = forfeit_for(&old, &new_valid, &round, &st);
		let done = r.http.post("forfeit_leaves", &json!({"participation_id": hex(&id),
			"forfeits": [{"leaf_id": coin.held.id.to_string(), "signature": forfeit_sig(&f, &coin.held.key)}],
			"leaves": [auths_json(&new_valid, key, created(&record))]})).ok();
		assert_eq!(done["state"], "released", "{}", done);
		let held = held_by(r, key, *nonce, new_valid.leaf_id);
		out.push(Coin { held, bases: vec![round.clone()] });
	}
	let all: Vec<Transaction> = built.iter().map(|t| r.rt.client().raw_transaction(t).unwrap()).collect();
	out.into_iter().map(|c| Coin { bases: all.clone(), ..c }).collect()
}

fn publish_body(r: &Running, m: &Maker, coin: &Coin, signer: &Keypair) -> Value {
	let digest = server::orders::publish_digest(&r.chain, &xonly(&r.s), &coin.held.id, &m.credit_nonces, &xonly(&m.mailbox));
	json!({
		"record": hex(&coin.held.record.to_bytes().unwrap()),
		"credit_nonces": m.credit_nonces.iter().map(|n| hex(n)).collect::<Vec<_>>(),
		"mailbox": hex(&xonly(&m.mailbox).serialize()),
		"signature": hex(sign_digest(signer, &digest, &random32()).as_ref()),
	})
}

fn order_state(r: &Running, ids: &[LeafId]) -> Vec<Value> {
	let a = r.http.post("order_state", &json!({"orders": ids.iter().map(|i| i.to_string()).collect::<Vec<_>>()})).ok();
	a["orders"].as_array().unwrap().clone()
}

/// The policy of the coin an order rests at, as a taker rebuilds it from the
/// state view; checked against the coin's record, which the taker resolves
/// against its round first: the coin is in the tree.
fn policy_of(r: &Running, st: &Value, bases: &[Transaction]) -> OrderPolicy {
	let terms = order_terms_from_json(&st["terms"], st["asset"].as_str().unwrap().parse().unwrap()).unwrap();
	let owner = elements::secp256k1_zkp::XOnlyPublicKey::from_slice(&unhex(st["owner"].as_str().unwrap())).unwrap();
	let salt: [u8; 32] = unhex(st["salt"].as_str().unwrap()).try_into().unwrap();
	let delay = RelativeTime::from_units(st["exit_delay_units"].as_u64().unwrap() as u16).unwrap();
	let p = terms.policy(owner, xonly(&r.s), salt, r.chain, delay);
	let record = CoinRecord::from_bytes(&unhex(st["record"].as_str().expect("a resting order's record"))).unwrap();
	let coin = record.resolve(bases, &r.policy()).unwrap();
	assert_eq!(coin.id.to_string(), st["coin"].as_str().unwrap());
	assert_eq!(coin.leaf.script_pubkey(), p.script_pubkey(), "the state view's terms are the coin's");
	p
}

/// What a taker sends: its coin `paid` (its checkpoint keeping `kept`) for
/// `filled` of the order at `st`, a leaf of it and a leaf of its change, the
/// fill keeping `margin` beyond its outputs; every signature by `signer`.
#[allow(clippy::too_many_arguments)]
fn fill_body(r: &Running, st: &Value, p: &OrderPolicy, paid: (&Coin, ValidCoin), kept: u64, filled: u64, leaves: (&NewLeaf, &NewLeaf),
	margin: u64, signer: &Keypair, taker_value: Option<u64>) -> Value
{
	let s = xonly(&r.s);
	let value: u64 = st["value"].as_str().unwrap().parse().unwrap();
	let plan = p.plan(value, filled).unwrap();
	let price = plan.credit.value;
	let change = kept - price - margin;
	let taker_value = taker_value.unwrap_or(filled);
	let mut outputs = vec![plan.credit.clone()];
	outputs.extend(plan.rest.clone());
	outputs.push(ExplicitOutput::new(p.terms().asset_a, taker_value, leaves.0.policy(s, r.chain).script_pubkey()));
	outputs.push(ExplicitOutput::new(paid.1.asset, change, leaves.1.policy(s, r.chain).script_pubkey()));
	let tplan = TransferPlan { locks: vec![], checkpoint_exit: false, inputs: vec![(paid.1.clone(), kept)], outputs };
	let cp = sign_digest(signer, &tplan.checkpoint_message(0).unwrap().digest, &random32());
	let re = sign_digest(signer, &tplan.reassignment_message(0).unwrap().digest, &random32());
	let leaf_json = |asset: elements::AssetId, v: u64, l: &NewLeaf| json!({
		"asset": asset.to_string(), "value": v.to_string(), "owner": hex(&l.owner.serialize()), "owner_nonce": hex(&l.owner_nonce),
		"creator_nonce": hex(&l.creator_nonce), "exit_delay_units": l.exit_delay.units(),
	});
	json!({
		"order": st["order"], "coin": st["coin"], "filled": filled.to_string(),
		"inputs": [{"leaf_id": paid.0.held.id.to_string(), "checkpoint_value": kept.to_string(), "checkpoint_sig": hex(cp.as_ref()),
			"reassignment_sig": hex(re.as_ref())}],
		"outputs": [leaf_json(p.terms().asset_a, taker_value, leaves.0), leaf_json(paid.1.asset, change, leaves.1)],
	})
}

/// Posts a fill that must be refused, and returns its code and message.
fn refused(r: &Running, what: &str, body: &Value) -> (i32, String, String) {
	let a = r.http.post("order_fill", body);
	assert_ne!(a.status, 200, "{}: co-signed: {}", what, a.json);
	let (code, message) = a.refusal();
	println!("refused, {}: {} {}: {}", what, a.status, code, message);
	(a.status, code, message)
}

fn send(r: &Running, what: &str, tx: &Transaction) -> elements::Txid {
	let txid = r.rt.client().send_raw_transaction(tx).unwrap_or_else(|e| panic!("{}: {}", what, e));
	println!("{}: {} ({} vB)", what, txid, tx.vsize());
	txid
}

/// The unroll of `coin`, a batch leaf, from its batch output down by its
/// owner's own authorisations, and its entry with its preimage, each
/// broadcast and mined; a level already on the chain (another leaf's unroll
/// put it there) is left as it is. The leaf's outpoint.
async fn unroll_to_leaf(r: &Running, coin: &Coin, label: &str) -> OutPoint {
	let v = coin.valid(r);
	let ValidOrigin::Leaf { valid, preimage, auths } = &v.origin else { panic!("not a batch leaf") };
	let txs = valid.branch.unroll(OutPoint::new(valid.round_txid, valid.batch_vout), auths, &vec![FeeSource::Reserve; auths.len()]).unwrap();
	for (level, u) in txs.iter().enumerate() {
		let on_chain: Value = r.rt.client().call("gettxout", &[json!(u.tx.txid().to_string()), json!(0), json!(true)]).unwrap();
		let spent_in = !r.unspent(&u.tx.input[0].previous_output);
		if !on_chain.is_null() || spent_in {
			println!("{}: level {} is on the chain already", label, level);
			continue;
		}
		send(r, &format!("{}: unroll, level {}, by the owner's authorisation", label, level), &u.tx);
	}
	r.produce().await;
	let entry = valid.branch.entry_tx(valid.branch.entry_outpoint(&txs).unwrap(), preimage, &FeeSource::Reserve).unwrap();
	let at = send(r, &format!("{}: its entry, with its preimage", label), &entry.tx);
	r.produce().await;
	OutPoint::new(at, 0)
}

/// The landing of an order on the chain at `at` holding `value`, a purse
/// coin of X paying a fee of 3,000. The coin goes back to the purse unless
/// `sent`; then the landing is broadcast and its change goes back instead.
fn land(r: &mut Running, p: &OrderPolicy, at: OutPoint, value: u64, what: &str, sent: bool) -> Result<Transaction, String> {
	let (outpoint, coin) = r.purse.take_coin(r.x);
	let fee = FeeSource::Coin { outpoint, coin: coin.clone(), fee: 3_000, change: node::op_true() };
	let tx = p.landing_tx(at, value, &fee).unwrap().tx;
	if !sent {
		r.purse.put((outpoint, coin));
		return verdict(r, &tx).map(|_| tx.clone());
	}
	let txid = send(r, what, &tx);
	r.purse.put((OutPoint::new(txid, 1), tx.output[1].clone()));
	Ok(tx)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resting_order_fills_with_its_maker_away_and_every_exit_of_it_is_answered() {
	let mut r = start().await;
	let (x, y, s) = (r.x, r.y, xonly(&r.s));
	let (m, n) = (maker(&r, "M"), maker(&r, "N"));
	let (t1, t2, t3) = (keypair("T1"), keypair("T2"), keypair("T3"));
	let mut boards = vec![];
	for (label, asset) in [("M, board", x), ("N, board", x), ("T1, board", y), ("T2, board", y), ("T3, board", x)] {
		let (held, tx) = credited_board(&mut r, &keypair(label), asset).await;
		boards.push(Coin { held, bases: vec![tx] });
	}
	let (bm, bn, bt1, bt2, bt3) = (&boards[0], &boards[1], &boards[2], &boards[3], &boards[4]);

	// An order whose REFUND opens within the operator's margin takes no fill:
	// the round refuses to make it.
	let mut late = maker(&r, "M, late");
	late.terms.landed.expiry = mtp(&r).to_consensus_u32() + 3_600;
	let (w, _) = want_order(&late, VALUE, x);
	let (body, _) = participation_body(&[&bm.held], &[w], &[], None, s, r.chain);
	let a = r.http.post("submit_participation", &body);
	println!("refused, an order whose REFUND opens within the margin: {} {:?}", a.status, a.refusal());
	assert_eq!(a.refusal().0, "order");

	// An order-2 leaf, whose fill takes an annex nobody signs: the round
	// refuses to make one. Leaves already resting as order-2 are still filled.
	let mut old = maker(&r, "M, order-2");
	old.terms.landed.version = arca_covenant::order::SeqdexVersion::V1;
	let (mut w, _) = want_order(&old, VALUE, x);
	if let OutputRequest::Leaf { template, .. } = &mut w {
		*template = Template::Order2;
	}
	let (body, _) = participation_body(&[&bm.held], &[w], &[], None, s, r.chain);
	let a = r.http.post("submit_participation", &body);
	println!("refused, a new order-2 leaf: {} {:?}", a.status, a.refusal());
	let templates = r.http.get("info").ok()["templates"]["list"].clone();
	assert!(templates.as_array().unwrap().contains(&json!("order-3")) && !templates.as_array().unwrap().contains(&json!("order-2")),
		"{}", templates);
	assert_eq!(a.refusal().0, "order");
	assert!(a.refusal().1.contains("order-2") && a.refusal().1.contains("order-3"), "{:?}", a.refusal());

	let (wm, nm) = want_order(&m, VALUE, x);
	let (wn, nn) = want_order(&n, VALUE, x);
	let (w1, n1) = want_leaf(&t1, y, VALUE);
	let (w2, n2) = want_leaf(&t2, y, VALUE);
	let (w3, n3) = want_leaf(&t3, x, VALUE);
	let got = one_round(&mut r, &[(bm, &m.key, wm, nm), (bn, &n.key, wn, nn), (bt1, &t1, w1, n1), (bt2, &t2, w2, n2), (bt3, &t3, w3, n3)])
		.await;
	let (om, on, c1, c2, c3) = (&got[0], &got[1], &got[2], &got[3], &got[4]);
	let bases = om.bases.clone();
	println!("round: orders {} (M) and {} (N), 1,000,000 X each; takers' coins {} and {} of Y, {} of X", om.held.id, on.held.id,
		c1.held.id, c2.held.id, c3.held.id);

	// 1. M publishes, and stops.
	let a = r.http.post("order_publish", &publish_body(&r, &m, om, &t1));
	println!("refused, a publication not signed by the order's key: {} {:?}", a.status, a.refusal());
	assert_eq!((a.status, a.refusal().0.as_str()), (400, "malformed"));
	let not_order = Maker { key: t1, ..maker(&r, "T1 as a maker") };
	let a = r.http.post("order_publish", &publish_body(&r, &not_order, c1, &t1));
	println!("refused, a publication of a vtxo-1 coin: {} {:?}", a.status, a.refusal());
	assert_eq!(a.refusal().0, "not_an_order");
	let st = r.http.post("order_publish", &publish_body(&r, &m, om, &m.key)).ok();
	assert_eq!((st["state"].as_str(), st["value"].as_str(), st["fills_left"].as_u64()), (Some("resting"), Some("1000000"), Some(4)));
	let again = r.http.post("order_publish", &publish_body(&r, &m, om, &m.key)).ok();
	assert_eq!(again["coin"], st["coin"], "a publication sent again gets the order's state");
	r.http.post("order_publish", &publish_body(&r, &n, on, &n.key)).ok();
	let unknown = LeafId(random32());
	let view = order_state(&r, &[om.held.id, on.held.id, unknown]);
	assert_eq!(view.len(), 2, "an order not published is left out of the view");
	println!("M published its order and stopped: {}", serde_json::to_string(&view[0]).unwrap().chars().take(400).collect::<String>());

	// 2. T1 fills 300,000 X, paying 600,000 Y. Each refusal first.
	let st = &view[0];
	let p = policy_of(&r, st, &bases);
	let v1 = c1.valid(&r);
	let t1x_key = keypair("T1, X");
	let (l1, l1n) = new_leaf(&t1x_key);
	let (ch1, ch1n) = new_leaf(&keypair("T1, change"));
	let good = fill_body(&r, st, &p, (c1, v1.clone()), VALUE - 1, 300_000, (&l1, &ch1), 1, &t1, None);

	let mut b = good.clone();
	b["order"] = json!(unknown.to_string());
	assert_eq!(refused(&r, "an order not published", &b).1, "unknown_order");
	let mut b = good.clone();
	b["coin"] = json!(on.held.id.to_string());
	assert_eq!(refused(&r, "a coin the order does not rest at", &b).1, "order_moved");
	let v3 = c3.valid(&r);
	let (l3, _) = new_leaf(&keypair("T3, X"));
	let (ch3, _) = new_leaf(&keypair("T3, change"));
	let mut wrong = fill_body(&r, st, &p, (c3, v3), VALUE - 1, 300_000, (&l3, &ch3), 1, &t3, None);
	// Its change named in Y, as a fill's is: the coin it pays with is what is wrong.
	wrong["outputs"][1]["asset"] = json!(y.to_string());
	let (_, code, msg) = refused(&r, "paid in X, not the order's Y", &wrong);
	assert!(code == "order" && msg.contains("paid in"), "{}", msg);
	let short = fill_body(&r, st, &p, (c1, v1.clone()), VALUE - 1, 300_000, (&l1, &ch1), 1, &t1, Some(299_999));
	assert_eq!(refused(&r, "the taker's leaf holds less than the fill", &short).1, "order");
	let mut small = good.clone();
	small["filled"] = json!((LOT - 1).to_string());
	assert_eq!(refused(&r, "a fill below the lot", &small).1, "order");
	let forged = fill_body(&r, st, &p, (c1, v1.clone()), VALUE - 1, 300_000, (&l1, &ch1), 1, &t2, None);
	assert_eq!(refused(&r, "signed by another key than the coin's", &forged).1, "bad_signature");
	let free = fill_body(&r, st, &p, (c1, v1.clone()), VALUE - 1, 300_000, (&l1, &ch1), 0, &t1, None);
	assert_eq!(refused(&r, "no margin for the fill's fee", &free).1, "margin");

	let done = r.http.post("order_fill", &good).ok();
	let again = r.http.post("order_fill", &good).ok();
	for k in ["transfer_id", "fill_signature", "signatures", "outputs"] {
		assert_eq!(again[k], done[k], "a fill sent twice gets the same answer: {}", k);
	}
	let outs = done["outputs"].as_array().unwrap();
	assert_eq!(outs.len(), 4, "the credit, the order resting again, the taker's leaf and its change");
	let fill1: [u8; 32] = unhex(done["transfer_id"].as_str().unwrap()).try_into().unwrap();
	let rec = |j: usize| CoinRecord::from_bytes(&unhex(outs[j]["record"].as_str().unwrap())).unwrap();
	let t1x = rec(2).validate(&bases, &r.policy(), &xonly(&t1x_key), &l1n).unwrap();
	let t1y = rec(3).validate(&bases, &r.policy(), &xonly(&keypair("T1, change")), &ch1n).unwrap();
	assert_eq!((t1x.asset, t1x.value, t1y.asset, t1y.value), (x, 300_000, y, VALUE - 1 - 600_000 - 1));
	println!("T1 filled 300,000 X for 600,000 Y: its leaf {} and change {}, each valid; the fill {}", t1x.id, t1y.id, hex(&fill1));
	let view = order_state(&r, &[om.held.id]);
	let st = &view[0];
	assert_eq!((st["state"].as_str(), st["value"].as_str(), st["fills_left"].as_u64()), (Some("resting"), Some("700000"), Some(3)));
	assert_eq!(st["coin"].as_str().unwrap(), outs[1]["leaf_id"].as_str().unwrap(), "the order rests at the remainder");
	let mut stale = good.clone();
	stale["coin"] = json!(om.held.id.to_string());
	stale["filled"] = json!("100000");
	assert_eq!(refused(&r, "the coin the order rested at before the fill", &stale).1, "order_moved");

	// T2 fills 200,000 of the remainder.
	let p = policy_of(&r, st, &bases);
	let v2 = c2.valid(&r);
	let t2x_key = keypair("T2, X");
	let (l2, l2n) = new_leaf(&t2x_key);
	let (ch2, _) = new_leaf(&keypair("T2, change"));
	let done2 = r.http.post("order_fill", &fill_body(&r, st, &p, (c2, v2), VALUE - 1, 200_000, (&l2, &ch2), 1, &t2, None)).ok();
	let fill2: [u8; 32] = unhex(done2["transfer_id"].as_str().unwrap()).try_into().unwrap();
	let outs2 = done2["outputs"].as_array().unwrap();
	let t2x = CoinRecord::from_bytes(&unhex(outs2[2]["record"].as_str().unwrap())).unwrap()
		.validate(&bases, &r.policy(), &xonly(&t2x_key), &l2n).unwrap();
	assert_eq!((t2x.asset, t2x.value), (x, 200_000));
	let view = order_state(&r, &[om.held.id]);
	assert_eq!((view[0]["value"].as_str(), view[0]["fills"].as_array().unwrap().len()), (Some("500000"), 2));
	println!("T2 filled 200,000 X of the remainder: fill {}, the order resting at {} with 500,000", hex(&fill2), view[0]["coin"]);

	// 3. M comes back: two credits, two remainders.
	let mail = r.http.mailbox(&m.mailbox, &r.chain, 0);
	assert_eq!(mail.len(), 4, "the maker's mailbox: a credit and a remainder per fill");
	let mut credits = vec![];
	let mut rests = vec![];
	for (_, id, record) in &mail {
		let CoinRecord::Fill(f) = record else { panic!("a fill's coin") };
		match f.leaf {
			arca_covenant::transfer::FillLeaf::Credit { owner_nonce } => {
				let k = credits.len();
				assert_eq!(owner_nonce, m.credit_nonces[k], "credit {} under its own nonce", k);
				credits.push(record.validate(&bases, &r.policy(), &xonly(&m.credits[k]), &owner_nonce).unwrap());
			},
			arca_covenant::transfer::FillLeaf::Rest { owner_nonce } => {
				rests.push((record.clone(), record.validate(&bases, &r.policy(), &xonly(&m.key), &owner_nonce).unwrap()));
			},
			_ => panic!("the maker gets no taker's leaf"),
		}
		println!("M's mailbox: {} ({:?})", id, match f.leaf { arca_covenant::transfer::FillLeaf::Credit { .. } => "credit", _ => "remainder" });
	}
	assert_eq!(credits.iter().map(|c| (c.asset, c.value)).collect::<Vec<_>>(), vec![(y, 600_000), (y, 400_000)]);
	assert_eq!(rests.iter().map(|(_, c)| c.value).collect::<Vec<_>>(), vec![700_000, 500_000]);

	// M cancels the rest: a transfer of the order's coin into its own leaf.
	let (rest_record, rest) = rests.pop().unwrap();
	let rest_held = common::client::Held { key: m.key, nonce: [0; 32], id: rest.id, record: rest_record };
	let (back, back_nonce) = new_leaf(&keypair("M, after the cancel"));
	let cancel = r.http.post("cosign_transfer", &transfer_body(&[(&rest_held, rest.clone(), 500_000 - 2_000)],
		&[(x, 500_000 - 4_000, back)], s, r.chain)).ok();
	let cancel_id: Vec<u8> = unhex(cancel["transfer_id"].as_str().unwrap());
	let back_coin = CoinRecord::from_bytes(&unhex(cancel["outputs"][0]["record"].as_str().unwrap())).unwrap()
		.validate(&bases, &r.policy(), &xonly(&keypair("M, after the cancel")), &back_nonce).unwrap();
	println!("M cancelled: transfer {}, the 500,000 X back in its leaf {}", hex(&cancel_id), back_coin.id);
	let view = order_state(&r, &[om.held.id]);
	assert_eq!(view[0]["state"], "cancelled");
	assert!(view[0]["record"].is_null(), "a cancelled order's coin is not served for a fill");
	let p = rest.leaf.order_policy().unwrap();
	let mut late_st = view[0].clone();
	late_st["record"] = Value::Null;
	let v1b = c1.valid(&r);
	let after = fill_body(&r, &late_st, &p, (c1, v1b), VALUE - 1, 100_000, (&new_leaf(&t1).0, &new_leaf(&t1).0), 1, &t1, None);
	let (_, code, _) = refused(&r, "a fill of the coin its maker cancelled", &after);
	assert!(["double_spend", "not_live", "in_use"].contains(&code.as_str()), "{}", code);

	// 4. M brings its order's first coin on the chain anyway.
	let o_at = unroll_to_leaf(&r, om, "M's stale exit").await;
	let o_policy = om.valid(&r).leaf.order_policy().unwrap();
	let e = land(&mut r, &o_policy, o_at, VALUE, "", false).unwrap_err();
	println!("M's landing of its filled order before the delay: refused, {}", e);
	assert!(e.contains("non-BIP68-final"), "{}", e);
	drive(&r, "the answer to M's stale exit", 40, |l| l.iter().any(|w| w.kind == "reassignment" && w.subject == cancel_id)).await;
	settle(&r).await;
	let l = log(&r).await;
	assert!(final_of(&l, "fill", &fill1) && final_of(&l, "fill", &fill2), "both fills are final");
	assert!(final_of(&l, "reassignment", &cancel_id), "the cancel's reassignment is final");
	let f1 = l.iter().find(|w| w.kind == "fill" && w.subject == fill1).unwrap();
	let f1tx: Transaction = elements::encode::deserialize(&f1.tx).unwrap();
	assert_eq!(f1tx.input[0].previous_output, o_at, "the fill spends the coin where M put it");
	assert_eq!(f1tx.output[2].script_pubkey, t1x.leaf.script_pubkey(), "T1's leaf is on the chain");
	println!("watcher: fill {} ({} vB) and fill {}; T1's leaf at {}:2", txid(f1), f1tx.vsize(),
		txid(l.iter().find(|w| w.kind == "fill" && w.subject == fill2).unwrap()), txid(f1));
	advance_mtp(&r, 37 * HOUR).await;
	let e = land(&mut r, &o_policy, o_at, VALUE, "", false).unwrap_err();
	println!("M's landing of its filled order after the delay: refused, {}", e);
	assert!(e.contains("missingorspent") || e.contains("missing-inputs"), "{}", e);

	// 5. N's order, never filled, lands as SeqDEX's own and is filled there.
	let n_at = unroll_to_leaf(&r, on, "N brings its resting order on").await;
	let n_policy = on.valid(&r).leaf.order_policy().unwrap();
	let e = land(&mut r, &n_policy, n_at, VALUE, "", false).unwrap_err();
	println!("N's landing before the delay: refused, {}", e);
	assert!(e.contains("non-BIP68-final"), "{}", e);
	advance_mtp(&r, 37 * HOUR).await;
	let landing = land(&mut r, &n_policy, n_at, VALUE, "N's landing after the delay, as SeqDEX's order", true).unwrap();
	let landed_at = OutPoint::new(landing.txid(), 0);
	r.produce().await;
	assert_eq!(landing.output[0].script_pubkey, n_policy.landed.script_pubkey());
	let lf = 100_000u64;
	let (pay_at, pay) = r.purse.take_coin(y);
	let (fee_at, fee) = r.purse.take_coin(x);
	let (pv, fv) = (pay.value.explicit().unwrap(), fee.value.explicit().unwrap());
	let explicit = |a, v, spk: elements::Script| ExplicitOutput::new(a, v, spk).txout();
	let mut tx = Transaction {
		version: 2, lock_time: elements::LockTime::ZERO,
		input: [landed_at, pay_at, fee_at].iter().map(|o| elements::TxIn { previous_output: *o, ..Default::default() }).collect(),
		output: vec![
			explicit(y, 2 * lf, node::op_true()), explicit(x, VALUE - lf, n_policy.landed.script_pubkey()), explicit(x, lf, node::op_true()),
			explicit(y, pv - 2 * lf, node::op_true()), explicit(x, fv - 3_000, node::op_true()), TxOut::new_fee(3_000, x),
		],
	};
	for i in &mut tx.input {
		i.sequence = elements::Sequence(0xffff_ffff);
	}
	tx.input[0].witness.script_witness = n_policy.landed.fill_witness(true);
	send(&r, "a taker on the chain fills 100,000 X of N's landed order by SeqDEX's program", &tx);
	r.produce().await;
	assert!(r.rt.client().confirmations(&tx.txid()).unwrap() >= 1);
}

/// The order rests at M's coin; T1's fill of 300,000 X reaches the signer,
/// which signs T1's checkpoint and reassignment and then goes away before it
/// signs the fill. Returns the running server, the order's id, the taker's
/// fill request and the tap on the signer's socket, still cutting fills.
async fn a_fill_left_half_signed() -> (Running, LeafId, Value, common::signer::SignerTap) {
	let mut r = start().await;
	let (x, y) = (r.x, r.y);
	let m = maker(&r, "M");
	let t1 = keypair("T1");
	let mut boards = vec![];
	for (label, asset) in [("M, board", x), ("T1, board", y)] {
		let (held, tx) = credited_board(&mut r, &keypair(label), asset).await;
		boards.push(Coin { held, bases: vec![tx] });
	}
	let (wm, nm) = want_order(&m, VALUE, x);
	let (w1, n1) = want_leaf(&t1, y, VALUE);
	let got = one_round(&mut r, &[(&boards[0], &m.key, wm, nm), (&boards[1], &t1, w1, n1)]).await;
	let (om, c1) = (&got[0], &got[1]);
	r.http.post("order_publish", &publish_body(&r, &m, om, &m.key)).ok();
	let st = order_state(&r, &[om.held.id])[0].clone();
	let p = policy_of(&r, &st, &om.bases);
	let (l1, _) = new_leaf(&keypair("T1, X"));
	let (ch1, _) = new_leaf(&keypair("T1, change"));
	let good = fill_body(&r, &st, &p, (c1, c1.valid(&r)), VALUE - 1, 300_000, (&l1, &ch1), 1, &t1, None);
	let tap = common::signer::SignerTap::on(&r.signer);
	tap.cut(Some("order_fill"));
	let a = r.http.post("order_fill", &good);
	println!("T1's fill with the signer gone before the fill's signature: {} {}", a.status, a.json);
	assert_ne!(a.status, 200, "the fill is not signed: {}", a.json);
	(r, om.held.id, good, tap)
}

/// A fill the signer declines for what it asks is refused for good, 422
/// `declined`, before anything of it is recorded: the order rests where it
/// was with no fill, the taker's coin is its own, and the signer recorded
/// nothing. The signer here gets every owner's signature with one character
/// changed (a tap in front of it), so none verifies. Once the signer signs
/// again, the same fill completes. A fill the signer cannot reach is
/// recorded and completed later (`a_fill_the_signer_left_half_done_is_completed_by_the_server`).
#[tokio::test(flavor = "multi_thread")]
async fn a_fill_the_signer_declines_is_refused_for_good() {
	let mut r = start().await;
	let (x, y) = (r.x, r.y);
	let m = maker(&r, "M");
	let t1 = keypair("T1");
	let mut boards = vec![];
	for (label, asset) in [("M, board", x), ("T1, board", y)] {
		let (held, tx) = credited_board(&mut r, &keypair(label), asset).await;
		boards.push(Coin { held, bases: vec![tx] });
	}
	let (wm, nm) = want_order(&m, VALUE, x);
	let (w1, n1) = want_leaf(&t1, y, VALUE);
	let got = one_round(&mut r, &[(&boards[0], &m.key, wm, nm), (&boards[1], &t1, w1, n1)]).await;
	let (om, c1) = (&got[0], &got[1]);
	r.http.post("order_publish", &publish_body(&r, &m, om, &m.key)).ok();
	let st = order_state(&r, &[om.held.id])[0].clone();
	let p = policy_of(&r, &st, &om.bases);
	let (l1, _) = new_leaf(&keypair("T1, X"));
	let (ch1, _) = new_leaf(&keypair("T1, change"));
	let good = fill_body(&r, &st, &p, (c1, c1.valid(&r)), VALUE - 1, 300_000, (&l1, &ch1), 1, &t1, None);
	let entries = r.signer_entries().await.len();
	let tap = common::signer::SignerTap::on(&r.signer);
	tap.garble(true);
	for _ in 0..2 {
		let a = r.http.post("order_fill", &good);
		let (code, message) = a.refusal();
		println!("T1's fill, the signer declining it: {} {}: {}", a.status, code, message);
		assert_eq!((a.status, code.as_str()), (422, "declined"), "{}", a.json);
	}
	let st = order_state(&r, &[om.held.id])[0].clone();
	println!("after the refusals: state {} value {} fills {}", st["state"], st["value"], st["fills"]);
	assert_eq!((st["state"].as_str(), st["value"].as_str()), (Some("resting"), Some("1000000")));
	assert!(st["fills"].as_array().is_none_or(|f| f.is_empty()), "no fill recorded: {}", st);
	let taker = r.server.store.leaf(&c1.held.id.0).await.unwrap().unwrap();
	assert_eq!(taker.state, server::store::LeafState::Live, "the taker's coin is its own");
	assert_eq!(r.signer_entries().await.len(), entries, "the signer recorded nothing");
	// The signer as it was: the same fill completes.
	drop(tap);
	let done = r.http.post("order_fill", &good).ok();
	let st = order_state(&r, &[om.held.id])[0].clone();
	println!("the same fill once the signer signs: transfer {}, the order resting at {} of value {}", done["transfer_id"], st["coin"],
		st["value"]);
	assert_eq!((st["state"].as_str(), st["value"].as_str()), (Some("resting"), Some("700000")));
}

/// While a fill of the coin an order rests at is recorded and not signed,
/// `order_state` reads `filling`, not `filled`: the fill is either signed
/// (and the order rests at its remainder) or dropped (and it rests where it
/// was). Each fill names whether it is signed. Once the taker sends the fill
/// again and it is signed, the order rests at the remainder.
#[tokio::test(flavor = "multi_thread")]
async fn an_order_reads_filling_while_a_fill_of_it_is_not_signed() {
	let (r, order, good, tap) = a_fill_left_half_signed().await;
	let st = order_state(&r, &[order])[0].clone();
	println!("mid fill, order_state: state {} coin {} value {} fills {}", st["state"], st["coin"], st["value"], st["fills"]);
	assert_eq!(st["fills"].as_array().unwrap().len(), 1);
	assert_eq!(st["fills"][0]["signed"], false, "the fill is recorded and not signed");
	assert_eq!(st["state"], "filling", "a fill not yet signed is not a fill: the order is not filled");
	tap.cut(None);
	let done = r.http.post("order_fill", &good).ok();
	let st = order_state(&r, &[order])[0].clone();
	println!("the fill sent again and signed: state {} coin {} value {}", st["state"], st["coin"], st["value"]);
	assert_eq!((st["state"].as_str(), st["value"].as_str()), (Some("resting"), Some("700000")));
	assert_eq!(st["coin"], done["outputs"][1]["leaf_id"], "the order rests at the fill's remainder");
	assert_eq!(st["fills"][0]["signed"], true);
	drop(tap);
}

/// A fill the signer left half done (the taker's pairs signed, the fill not)
/// is completed by the server once the signer is back, with no call from
/// the taker: within the server's minute pass the fill is signed, its coins
/// live with their records, the taker's leaves and the maker's credit and
/// remainder in their mailboxes, and the order resting at the remainder.
#[tokio::test(flavor = "multi_thread")]
async fn a_fill_the_signer_left_half_done_is_completed_by_the_server() {
	let (r, order, good, tap) = a_fill_left_half_signed().await;
	let transfer: [u8; 32] = unhex(order_state(&r, &[order])[0]["fills"][0]["transfer_id"].as_str().unwrap()).try_into().unwrap();
	let id = LeafId(transfer);
	println!("fill {} recorded, unsigned; the signer is back, and the taker does not call again", id);
	tap.cut(None);
	let start = std::time::Instant::now();
	let mut st = order_state(&r, &[order])[0].clone();
	while st["fills"][0]["signed"] != true && start.elapsed() < std::time::Duration::from_secs(150) {
		tokio::time::sleep(std::time::Duration::from_secs(5)).await;
		st = order_state(&r, &[order])[0].clone();
	}
	println!("after {} s: state {} coin {} value {} fill signed {}", start.elapsed().as_secs(), st["state"], st["coin"], st["value"],
		st["fills"][0]["signed"]);
	assert_eq!(st["fills"][0]["signed"], true, "the server completed the fill its signer left half done");
	assert_eq!((st["state"].as_str(), st["value"].as_str()), (Some("resting"), Some("700000")), "the order rests at the remainder");
	let t = r.server.store.transfer(&transfer).await.unwrap().unwrap();
	assert_eq!(t.outputs.len(), 4, "the credit, the remainder, the taker's leaf and its change");
	for (leaf, _) in &t.outputs {
		let row = r.server.store.leaf(leaf).await.unwrap().unwrap();
		println!("  coin {}: {:?}, record of {} bytes", LeafId(*leaf), row.state, row.record.len());
		assert_eq!(row.state, server::store::LeafState::Live);
		assert!(!row.record.is_empty());
	}
	let maker = r.http.mailbox(&keypair("M, mailbox"), &r.chain, 0);
	let taker = r.http.mailbox(&keypair("T1, X"), &r.chain, 0);
	println!("the maker's mailbox: {} coin(s); the taker's leaf's: {}", maker.len(), taker.len());
	assert_eq!(maker.len(), 2, "the credit and the remainder");
	assert!(!taker.is_empty(), "the taker's leaf");
	// The taker sending it again gets the same fill.
	let again = r.http.post("order_fill", &good).ok();
	assert_eq!(again["transfer_id"].as_str(), Some(id.to_string().as_str()));
	drop(tap);
}

/// M rests an order, T1 fills 300,000 X of it, and M never comes back. At
/// the remainder's exit deadline the operator brings it on the chain (the
/// order's first coin unrolled, T1's coin brought on and checkpointed, the
/// fill published), and once the remainder has waited its exit delay in a
/// block, lands it whole as SeqDEX's order for the same terms: the order
/// rests on the chain, its maker's, and is not swept with its batch.
#[tokio::test(flavor = "multi_thread")]
async fn an_absent_makers_order_is_landed_by_the_operator_at_its_exit_deadline() {
	let mut r = start().await;
	let (x, y) = (r.x, r.y);
	let m = maker(&r, "M");
	let t1 = keypair("T1");
	let mut boards = vec![];
	for (label, asset) in [("M, board", x), ("T1, board", y)] {
		let (held, tx) = credited_board(&mut r, &keypair(label), asset).await;
		boards.push(Coin { held, bases: vec![tx] });
	}
	let (wm, nm) = want_order(&m, VALUE, x);
	let (w1, n1) = want_leaf(&t1, y, VALUE);
	let got = one_round(&mut r, &[(&boards[0], &m.key, wm, nm), (&boards[1], &t1, w1, n1)]).await;
	let (om, c1) = (&got[0], &got[1]);
	r.http.post("order_publish", &publish_body(&r, &m, om, &m.key)).ok();
	let st = order_state(&r, &[om.held.id])[0].clone();
	let p = policy_of(&r, &st, &om.bases);
	let (l1, _) = new_leaf(&keypair("T1, X"));
	let (ch1, _) = new_leaf(&keypair("T1, change"));
	let done = r.http.post("order_fill", &fill_body(&r, &st, &p, (c1, c1.valid(&r)), VALUE - 1, 300_000, (&l1, &ch1), 1, &t1, None)).ok();
	let fill1: Vec<u8> = unhex(done["transfer_id"].as_str().unwrap());
	let st = order_state(&r, &[om.held.id])[0].clone();
	assert_eq!((st["state"].as_str(), st["value"].as_str()), (Some("resting"), Some("700000")));
	let rest = st["coin"].as_str().unwrap().to_string();
	let rest_policy = p.next();
	let expiry = st["expiry"].as_u64().unwrap() as u32;
	let deadline = expiry - arca_covenant::WalletPolicy::EXIT_DEADLINE;
	println!("M rests 700,000 X at {} after T1's fill, and goes away; the coin's expiry {}, its exit deadline {}", rest, expiry, deadline);

	// Before the exit deadline the operator leaves the order where it rests.
	drive(&r, "a pass before the exit deadline", 1, |_| true).await;
	assert!(!log(&r).await.iter().any(|w| w.kind == "unroll" || w.kind == "landing"), "nothing is brought on before the deadline");
	let now = mtp(&r).to_consensus_u32();
	advance_mtp(&r, deadline + 600 - now).await;
	r.bury().await;
	r.synced().await;
	println!("the median time is past the exit deadline: {}", mtp(&r).to_consensus_u32());
	drive(&r, "the operator brings M's order on the chain, with T1's fill", 60, |l| l.iter().any(|w| w.kind == "fill" && w.subject == fill1)).await;
	settle(&r).await;
	assert!(!log(&r).await.iter().any(|w| w.kind == "landing"), "no landing before the remainder has waited its exit delay");
	advance_mtp(&r, 37 * HOUR).await;
	r.bury().await;
	r.synced().await;
	drive(&r, "the operator lands M's order", 30, |l| l.iter().any(|w| w.kind == "landing")).await;
	settle(&r).await;
	let l = log(&r).await;
	let w = l.iter().find(|w| w.kind == "landing").unwrap();
	assert!(final_of(&l, "landing", &om.held.id.0), "the landing is final");
	let tx: Transaction = elements::encode::deserialize(&w.tx).unwrap();
	println!("the landing {} ({} vB): output 0 {} of {} to SeqDEX's order", tx.txid(), tx.vsize(), tx.output[0].value.explicit().unwrap(),
		tx.output[0].asset.explicit().unwrap());
	assert_eq!(tx.output[0].script_pubkey, rest_policy.landed.script_pubkey(), "SeqDEX's order for the same terms");
	assert_eq!((tx.output[0].asset.explicit(), tx.output[0].value.explicit()), (Some(x), Some(700_000)), "the remainder, whole");
	let landed = OutPoint::new(tx.txid(), 0);
	let out: Value = r.rt.client().call("gettxout", &[json!(landed.txid.to_string()), json!(landed.vout), json!(false)]).unwrap();
	assert!(!out.is_null(), "the landed order rests on the chain");
	let st = order_state(&r, &[om.held.id])[0].clone();
	println!("order_state after the landing: {}", st["state"]);
	assert_eq!(st["state"], "landed", "the order takes no fill in the tree");
	let _ = y;
}

/// A fill asks for checkpoints with their owners' exit only against a maker
/// that reads the record format it makes: the order's publication names the
/// formats its maker's wallet reads, its state serves them (`maker_reads`),
/// and the operator refuses an exit fill of an order whose maker names none,
/// before anything is recorded or signed, as from an older build. The same
/// fill without the exit is co-signed; an exit fill of an order whose maker
/// names `coin-2` is co-signed, its records of format 2.
#[tokio::test(flavor = "multi_thread")]
async fn an_exit_fill_goes_only_to_a_maker_that_reads_its_records() {
	let mut r = start().await;
	let (x, y) = (r.x, r.y);
	let (m, n) = (maker(&r, "XM"), maker(&r, "XN"));
	let (t1, t2) = (keypair("XT1"), keypair("XT2"));
	let mut boards = vec![];
	for (label, asset) in [("XM, board", x), ("XN, board", x), ("XT1, board", y), ("XT2, board", y)] {
		let (held, tx) = credited_board(&mut r, &keypair(label), asset).await;
		boards.push(Coin { held, bases: vec![tx] });
	}
	let (wm, nm) = want_order(&m, VALUE, x);
	let (wn, nn) = want_order(&n, VALUE, x);
	let (w1, n1) = want_leaf(&t1, y, VALUE);
	let (w2, n2) = want_leaf(&t2, y, VALUE);
	let got = one_round(&mut r, &[(&boards[0], &m.key, wm, nm), (&boards[1], &n.key, wn, nn), (&boards[2], &t1, w1, n1),
		(&boards[3], &t2, w2, n2)]).await;
	let (om, on, c1, c2) = (&got[0], &got[1], &got[2], &got[3]);
	let bases = om.bases.clone();
	// M publishes as an older build does, naming no format; N names its own.
	r.http.post("order_publish", &publish_body(&r, &m, om, &m.key)).ok();
	let mut body = publish_body(&r, &n, on, &n.key);
	body["record_formats"] = json!(arca_covenant::RECORD_FORMATS);
	r.http.post("order_publish", &body).ok();
	let view = order_state(&r, &[om.held.id, on.held.id]);
	let (sm, sn) = (view.iter().find(|v| v["order"] == om.held.id.to_string()).unwrap(), view.iter().find(|v| v["order"] == on.held.id.to_string()).unwrap());
	println!("XF: M's order serves maker_reads {}, N's {}", sm["maker_reads"], sn["maker_reads"]);
	assert!(sm["maker_reads"].is_null(), "an older build's order names nothing");
	assert!(sn["maker_reads"].as_array().unwrap().contains(&json!("coin-2")));
	let exit_body = |st: &Value, coin: &Coin, key: &Keypair, label: &str| {
		let p = policy_of(&r, st, &bases);
		let v = coin.valid(&r);
		let (l, _) = new_leaf(&keypair(&format!("{} X", label)));
		let (ch, _) = new_leaf(&keypair(&format!("{} change", label)));
		let mut b = fill_body(&r, st, &p, (coin, v.clone()), VALUE - 1, 300_000, (&l, &ch), 1, key, None);
		// Signed again over the checkpoint with its owner's exit.
		let value: u64 = st["value"].as_str().unwrap().parse().unwrap();
		let plan = p.plan(value, 300_000).unwrap();
		let mut outputs = vec![plan.credit.clone()];
		outputs.extend(plan.rest.clone());
		outputs.push(ExplicitOutput::new(p.terms().asset_a, 300_000, l.policy(xonly(&r.s), r.chain).script_pubkey()));
		outputs.push(ExplicitOutput::new(v.asset, VALUE - 1 - plan.credit.value - 1, ch.policy(xonly(&r.s), r.chain).script_pubkey()));
		let tplan = TransferPlan { locks: vec![], checkpoint_exit: true, inputs: vec![(v.clone(), VALUE - 1)], outputs: outputs.clone() };
		let order_out = ExplicitOutput::new(p.terms().asset_a, value, p.script_pubkey()).txout();
		let named = vec![order_out, tplan.checkpoint_output(0).txout()];
		let cp = sign_digest(key, &tplan.checkpoint_message(0).unwrap().digest, &random32());
		let re = sign_digest(key, &tplan.checkpoint(0).message_in(1, &named, &outputs).unwrap().digest, &random32());
		b["inputs"][0]["checkpoint_sig"] = json!(hex(cp.as_ref()));
		b["inputs"][0]["reassignment_sig"] = json!(hex(re.as_ref()));
		b["checkpoint_exit"] = json!(true);
		b
	};
	let a = r.http.post("order_fill", &exit_body(sm, c1, &t1, "XT1"));
	println!("XF: an exit fill of M's order (its maker an older build): {} {:?}", a.status, a.refusal());
	assert_eq!(a.status, 422, "{}", a.json);
	assert!(a.refusal().1.contains("reads no coin record"), "{:?}", a.refusal());
	let done = r.http.post("order_fill", &exit_body(sn, c2, &t2, "XT2")).ok();
	let rec = arca_covenant::CoinRecord::from_bytes(&unhex(done["outputs"][0]["record"].as_str().unwrap())).unwrap();
	println!("XF: an exit fill of N's order: co-signed, transfer {}, its records format {}", done["transfer_id"], rec.to_bytes().unwrap()[0]);
	assert_eq!(rec.to_bytes().unwrap()[0], arca_covenant::transfer::COIN_RECORD_VERSION_EXIT);
	// T2's change from that fill has a record of format 2: given to M's
	// order, whose maker reads none, it is refused though the fill does not
	// ask for the exit.
	let ck = keypair("XT2 change");
	let ld = r.http.post("leaf_data", &json!({"auth": r.http.auth("leaf_data", &ck, &r.chain)})).ok();
	let entry = ld["leaves"].as_array().unwrap()[0].clone();
	let held = common::client::Held { key: ck, nonce: [0; 32], id: LeafId(unhex(entry["leaf_id"].as_str().unwrap()).try_into().unwrap()),
		record: CoinRecord::from_bytes(&unhex(entry["record"].as_str().unwrap())).unwrap() };
	let change = Coin { held, bases: bases.clone() };
	let cv = change.valid(&r);
	println!("XF: T2's change, {} of Y, record format {}", cv.value, change.held.record.to_bytes().unwrap()[0]);
	let p = policy_of(&r, sm, &bases);
	let (l, _) = new_leaf(&keypair("XT2 second X"));
	let (ch, _) = new_leaf(&keypair("XT2 second change"));
	let body = fill_body(&r, sm, &p, (&change, cv.clone()), cv.value, 100_000, (&l, &ch), 1, &ck, None);
	let (status, _, why) = refused(&r, "a fill of M's order giving a coin of format 2", &body);
	assert_eq!(status, 422);
	assert!(why.contains("past holds a checkpoint with its owner's exit"), "{}", why);
}

/// The operator co-signs a fill that leaves part of an order resting only
/// while what rests stays short of its depth limit (here 2), so the order's
/// maker can always cancel it, one reassignment more. A part fill that would
/// land the rest at the limit, sent by hand past any wallet's check, is
/// refused under `order` (a code every wallet library knows, so an older one
/// gives the taker's coins back), naming the whole remainder; the whole
/// remainder is co-signed, its coins at
/// the limit and no deeper. The state view says how deep the order's coin is
/// and whether only the whole is taken.
#[tokio::test(flavor = "multi_thread")]
async fn a_part_fill_that_would_leave_the_rest_at_the_depth_limit_is_refused() {
	let mut r = start_depth_limit(2).await;
	let (x, y) = (r.x, r.y);
	let mut m = maker(&r, "WM");
	// One Y an X, so one taker coin pays for the whole remainder.
	m.terms.landed.terms.rate_num = 1;
	let (t1, t2) = (keypair("WT1"), keypair("WT2"));
	let mut boards = vec![];
	for (label, asset) in [("WM, board", x), ("WT1, board", y), ("WT2, board", y)] {
		let (held, tx) = credited_board(&mut r, &keypair(label), asset).await;
		boards.push(Coin { held, bases: vec![tx] });
	}
	let (wm, nm) = want_order(&m, VALUE, x);
	let (w1, n1) = want_leaf(&t1, y, VALUE);
	let (w2, n2) = want_leaf(&t2, y, VALUE);
	let got = one_round(&mut r, &[(&boards[0], &m.key, wm, nm), (&boards[1], &t1, w1, n1), (&boards[2], &t2, w2, n2)]).await;
	let (om, c1, c2) = (&got[0], &got[1], &got[2]);
	let bases = om.bases.clone();
	assert_eq!(r.http.get("info").ok()["fills"]["refresh_keeps_order"], true);
	let st = r.http.post("order_publish", &publish_body(&r, &m, om, &m.key)).ok();
	println!("WM's order: hops {} whole_only {}", st["hops"], st["whole_only"]);
	assert_eq!((st["hops"].as_u64(), st["whole_only"].as_bool()), (Some(0), Some(false)), "{}", st);

	// T1 fills 300,000: what rests is one reassignment deep, short of the limit.
	let p = policy_of(&r, &st, &bases);
	let (l1, _) = new_leaf(&keypair("WT1, X"));
	let (ch1, _) = new_leaf(&keypair("WT1, change"));
	r.http.post("order_fill", &fill_body(&r, &st, &p, (c1, c1.valid(&r)), VALUE - 1, 300_000, (&l1, &ch1), 1, &t1, None)).ok();
	let st = order_state(&r, &[om.held.id])[0].clone();
	println!("after a part fill: hops {} whole_only {} value {}", st["hops"], st["whole_only"], st["value"]);
	assert_eq!((st["hops"].as_u64(), st["whole_only"].as_bool(), st["value"].as_str()), (Some(1), Some(true), Some("700000")), "{}", st);

	// T2's part fill would leave the rest two deep, at the limit, where no
	// cancel could follow: refused, nothing signed, T2's coin its own.
	let p = policy_of(&r, &st, &bases);
	let (l2, _) = new_leaf(&keypair("WT2, X"));
	let (ch2, _) = new_leaf(&keypair("WT2, change"));
	let part = fill_body(&r, &st, &p, (c2, c2.valid(&r)), VALUE - 1, 200_000, (&l2, &ch2), 1, &t2, None);
	let (status, code, msg) = refused(&r, "a part fill that would leave the rest at the depth limit", &part);
	assert_eq!((status, code.as_str()), (422, "order"), "{}", msg);
	assert!(msg.contains("whole remainder, 700000 atoms"), "{}", msg);
	assert_eq!(order_state(&r, &[om.held.id])[0]["state"], "resting", "the order rests where it was");

	// The whole remainder is co-signed.
	let whole = fill_body(&r, &st, &p, (c2, c2.valid(&r)), VALUE - 1, 700_000, (&l2, &ch2), 1, &t2, None);
	let done = r.http.post("order_fill", &whole).ok();
	assert_eq!(done["outputs"].as_array().unwrap().len(), 3, "the credit, the taker's leaf and its change: nothing rests");
	let st = order_state(&r, &[om.held.id])[0].clone();
	println!("the whole remainder taken: {}", st["state"]);
	assert_eq!(st["state"], "filled");
}

/// Orders of `makers`, each `VALUE` of X, made in one round; each whose
/// `publish` is true published. The coins, in `makers`' order.
async fn orders_of(r: &mut Running, makers: &[&Maker], publish: &[bool]) -> Vec<Coin> {
	let x = r.x;
	let mut boards = vec![];
	for m in makers {
		let (held, tx) = credited_board(r, &keypair(&format!("{:?}, board", xonly(&m.key))), x).await;
		boards.push(Coin { held, bases: vec![tx] });
	}
	let wants: Vec<(OutputRequest, [u8; 32])> = makers.iter().map(|m| want_order(m, VALUE, x)).collect();
	let entries: Vec<(&Coin, &Keypair, OutputRequest, [u8; 32])> = boards.iter().zip(makers).zip(wants)
		.map(|((b, m), (w, n))| (b, &m.key, w, n)).collect();
	let got = one_round(r, &entries).await;
	for ((c, m), p) in got.iter().zip(makers).zip(publish) {
		if *p {
			let st = r.http.post("order_publish", &publish_body(r, m, c, &m.key)).ok();
			assert_eq!(st["state"], "resting", "{}", st);
		}
	}
	got
}

/// One participation gives up `olds` for an order leaf of each of `fresh`
/// (in that order, each of `VALUE`), run in a round made final with every
/// forfeit handed over: the participation and the new coins, in `fresh`'s
/// order.
async fn refresh_in_one(r: &mut Running, olds: &[&Coin], fresh: &[&Maker]) -> ([u8; 32], Vec<Coin>) {
	let x = r.x;
	let wants: Vec<(OutputRequest, [u8; 32])> = fresh.iter().map(|m| want_order(m, VALUE, x)).collect();
	let held: Vec<&Held> = olds.iter().map(|c| &c.held).collect();
	let (body, id) = participation_body(&held, &wants.iter().map(|w| w.0.clone()).collect::<Vec<_>>(), &[], None, xonly(&r.s), r.chain);
	let a = r.http.post("submit_participation", &body).ok();
	assert_eq!(a["state"], "pending", "{}", a);
	let mut built = vec![];
	while let Some(b) = r.server.rounds.run_round().await.unwrap() {
		r.produce().await;
		built.push(b.tx.txid());
	}
	r.bury().await;
	for t in &built {
		round_final(r, t).await;
	}
	let st = status(r, &id);
	let mut news = vec![];
	for (k, (m, (_, n))) in fresh.iter().zip(&wants).enumerate() {
		news.push(validate_new_leaf(r, &id, k, &m.key, n));
	}
	let round = news[0].2.clone();
	let forfeits: Vec<Value> = olds.iter().map(|c| {
		let f = forfeit_for(&c.valid(r), &news[0].0, &round, &st);
		json!({"leaf_id": c.held.id.to_string(), "signature": forfeit_sig(&f, &c.held.key)})
	}).collect();
	let leaves: Vec<Value> = fresh.iter().zip(&news).map(|(m, (v, rec, _))| auths_json(v, &m.key, created(rec))).collect();
	let done = r.http.post("forfeit_leaves", &json!({"participation_id": hex(&id), "forfeits": forfeits, "leaves": leaves})).ok();
	assert_eq!(done["state"], "released", "{}", done);
	let all: Vec<Transaction> = built.iter().map(|t| r.rt.client().raw_transaction(t).unwrap()).collect();
	let coins = fresh.iter().zip(&wants).zip(&news)
		.map(|((m, (_, n)), (v, _, _))| Coin { held: held_by(r, &m.key, *n, v.leaf_id), bases: all.clone() }).collect();
	(id, coins)
}

/// A maker with new leaf and credit keys for the landed terms of `like`.
fn refreshed(r: &Running, label: &str, like: &Maker) -> Maker {
	let mut m = maker(r, label);
	m.terms.landed = like.terms.landed;
	m
}

/// Publishes `coin` as `m`: the order it answers, and the coin it rests at.
fn publish_as(r: &Running, m: &Maker, coin: &Coin) -> (String, String) {
	let st = r.http.post("order_publish", &publish_body(r, m, coin, &m.key)).ok();
	(st["order"].as_str().unwrap().to_string(), st["coin"].as_str().unwrap().to_string())
}

/// Asserts the order `order` rests at `coin`, whole, a round's leaf with four
/// fills ahead, under the key of `m`.
fn assert_rests_at(r: &Running, tag: &str, order: LeafId, coin: &Coin, m: &Maker) {
	let o = order_state(r, &[order])[0].clone();
	println!("{}: order {} {} at {} hops {} fills_left {} owner {}", tag, order, o["state"], o["coin"], o["hops"], o["fills_left"], o["owner"]);
	assert_eq!((o["state"].as_str(), o["coin"].as_str(), o["value"].as_str(), o["hops"].as_u64(), o["fills_left"].as_u64()),
		(Some("resting"), Some(coin.held.id.to_string().as_str()), Some(VALUE.to_string().as_str()), Some(0), Some(4)), "{}: {}", tag, o);
	assert_eq!(o["owner"].as_str(), Some(hex(&xonly(&m.key).serialize()).as_str()), "{}: the new leaf's key", tag);
}

/// One participation refreshes two orders of one landed terms and value (a
/// maker that rests one level twice). Which leaf continues which order is
/// bound when the participation is taken in: each order goes on at its own
/// leaf under its own id as that leaf is published. While the round runs
/// both read `refreshing`; after, neither does, and nothing is published
/// under a new id.
#[tokio::test(flavor = "multi_thread")]
async fn two_orders_of_one_terms_refreshed_in_one_participation_each_go_on() {
	let mut r = start().await;
	let m1 = maker(&r, "PM1");
	let mut m2 = maker(&r, "PM2");
	m2.terms.landed = m1.terms.landed;
	let got = orders_of(&mut r, &[&m1, &m2], &[true, true]).await;
	let ids = [got[0].held.id, got[1].held.id];
	let (f1, f2) = (refreshed(&r, "PM1, refreshed", &m1), refreshed(&r, "PM2, refreshed", &m1));
	let (_, news) = refresh_in_one(&mut r, &[&got[0], &got[1]], &[&f1, &f2]).await;
	let during: Vec<String> = order_state(&r, &ids).iter().map(|o| o["state"].as_str().unwrap().to_string()).collect();
	println!("PM before either new leaf is published: {:?}", during);
	assert_eq!(during, vec!["refreshing", "refreshing"]);
	assert_eq!(publish_as(&r, &f1, &news[0]).0, ids[0].to_string());
	assert_eq!(order_state(&r, &[ids[1]])[0]["state"], "refreshing", "the second waits for its own leaf");
	assert_eq!(publish_as(&r, &f2, &news[1]).0, ids[1].to_string());
	assert_rests_at(&r, "PM order 1", ids[0], &news[0], &f1);
	assert_rests_at(&r, "PM order 2", ids[1], &news[1], &f2);
	assert!(order_state(&r, &[news[0].held.id, news[1].held.id]).is_empty(), "no order is published under a new leaf's id");
	assert_eq!(publish_as(&r, &f1, &news[0]).0, ids[0].to_string(), "the same publication again gets the order's state");
}

/// Two orders of one landed terms and value given up in one participation,
/// the first never published (KR67): the binding counts the unpublished
/// coin's place, so its leaf continues nothing and publishes as an order of
/// its own, and the second's leaf continues the second order, under the
/// second's new key. Published in either order, the answer is the same.
#[tokio::test(flavor = "multi_thread")]
async fn an_unpublished_order_in_a_refresh_keeps_its_place() {
	let mut r = start().await;
	let m1 = maker(&r, "UM1");
	let mut m2 = maker(&r, "UM2");
	m2.terms.landed = m1.terms.landed;
	let got = orders_of(&mut r, &[&m1, &m2], &[false, true]).await;
	let second = got[1].held.id;
	assert!(order_state(&r, &[got[0].held.id]).is_empty(), "the first order is not published");
	let (f1, f2) = (refreshed(&r, "UM1, refreshed", &m1), refreshed(&r, "UM2, refreshed", &m1));
	let (_, news) = refresh_in_one(&mut r, &[&got[0], &got[1]], &[&f1, &f2]).await;
	assert_eq!(order_state(&r, &[second])[0]["state"], "refreshing");
	let (o1, c1) = publish_as(&r, &f1, &news[0]);
	println!("UM the first new leaf published: order {} at {}", o1, c1);
	assert_eq!((o1.as_str(), c1.as_str()), (news[0].held.id.to_string().as_str(), news[0].held.id.to_string().as_str()),
		"the unpublished order's leaf is an order of its own");
	assert_eq!(order_state(&r, &[second])[0]["state"], "refreshing", "the second order is not taken by the first leaf");
	let (o2, _) = publish_as(&r, &f2, &news[1]);
	println!("UM the second new leaf published: order {}", o2);
	assert_eq!(o2, second.to_string(), "the second order goes on at its own leaf");
	assert_rests_at(&r, "UM the second order", second, &news[1], &f2);
	let own = order_state(&r, &[news[0].held.id])[0].clone();
	assert_eq!((own["state"].as_str(), own["owner"].as_str()), (Some("resting"), Some(hex(&xonly(&f1.key).serialize()).as_str())));
}

/// Three orders of one landed terms and value refreshed in one participation,
/// their leaves published out of order (the third, the first, the second):
/// each goes on at its own leaf; until its own is published each reads
/// `refreshing`.
#[tokio::test(flavor = "multi_thread")]
async fn three_orders_refreshed_together_go_on_whatever_order_they_publish_in() {
	let mut r = start().await;
	let m1 = maker(&r, "TM1");
	let mut m2 = maker(&r, "TM2");
	let mut m3 = maker(&r, "TM3");
	m2.terms.landed = m1.terms.landed;
	m3.terms.landed = m1.terms.landed;
	let got = orders_of(&mut r, &[&m1, &m2, &m3], &[true, true, true]).await;
	let ids: Vec<LeafId> = got.iter().map(|c| c.held.id).collect();
	let fresh = [refreshed(&r, "TM1, refreshed", &m1), refreshed(&r, "TM2, refreshed", &m1), refreshed(&r, "TM3, refreshed", &m1)];
	let (_, news) = refresh_in_one(&mut r, &[&got[0], &got[1], &got[2]], &[&fresh[0], &fresh[1], &fresh[2]]).await;
	for (k, j) in [2usize, 0, 1].iter().enumerate() {
		let (o, _) = publish_as(&r, &fresh[*j], &news[*j]);
		println!("TM leaf {} published {}: order {}", j + 1, k + 1, o);
		assert_eq!(o, ids[*j].to_string());
		let states: Vec<String> = order_state(&r, &ids).iter().map(|o| o["state"].as_str().unwrap().to_string()).collect();
		println!("TM states after it: {:?}", states);
	}
	for j in 0..3 {
		assert_rests_at(&r, &format!("TM order {}", j + 1), ids[j], &news[j], &fresh[j]);
	}
}

/// Two makers' orders of different terms refreshed in one participation,
/// the leaves wanted in the other order (B's first): each order goes on at
/// the leaf of its own terms.
#[tokio::test(flavor = "multi_thread")]
async fn two_makers_refreshed_in_one_participation_each_get_their_own_leaf() {
	let mut r = start().await;
	let a = maker(&r, "MA");
	let mut b = maker(&r, "MB");
	b.terms.landed.terms.rate_num = 3;
	let got = orders_of(&mut r, &[&a, &b], &[true, true]).await;
	let (fa, fb) = (refreshed(&r, "MA, refreshed", &a), refreshed(&r, "MB, refreshed", &b));
	let (_, news) = refresh_in_one(&mut r, &[&got[0], &got[1]], &[&fb, &fa]).await;
	let (ob, _) = publish_as(&r, &fb, &news[0]);
	let (oa, _) = publish_as(&r, &fa, &news[1]);
	println!("MB's leaf answered order {}, MA's leaf order {}", ob, oa);
	assert_eq!((oa, ob), (got[0].held.id.to_string(), got[1].held.id.to_string()));
	assert_rests_at(&r, "MA", got[0].held.id, &news[1], &fa);
	assert_rests_at(&r, "MB", got[1].held.id, &news[0], &fb);
	assert_eq!(order_state(&r, &[got[1].held.id])[0]["terms"]["rate_num"], json!("3"), "B's terms, unchanged");
}

/// A resting order refreshed into a new coin, partially filled once or twice
/// at that new coin, and whose refresh round later leaves the chain for good
/// reports `state: "lost"` with `exit_coin` naming the coin the lost refresh
/// gave up (never `resting` with `exit_coin: null`), and its remainder leaves
/// move to `lost`.
#[tokio::test(flavor = "multi_thread")]
async fn a_refreshed_order_partially_filled_before_its_round_is_lost_reports_lost() {
	let mut r = start().await;
	let (x, y) = (r.x, r.y);
	// Two makers selling X for Y at 1 Y per X, so one taker coin covers fills.
	let mut m1 = maker(&r, "RL1");
	m1.terms.landed.terms.rate_num = 1;
	let mut m2 = maker(&r, "RL2");
	m2.terms.landed.terms.rate_num = 1;
	// Board and place the two makers' orders in the first round.
	let mut boards = vec![];
	for label in ["RL1 board", "RL2 board"] {
		let (held, tx) = credited_board(&mut r, &keypair(label), x).await;
		boards.push(Coin { held, bases: vec![tx] });
	}
	let (wm1, nm1) = want_order(&m1, VALUE, x);
	let (wm2, nm2) = want_order(&m2, VALUE, x);
	let initial = one_round(&mut r, &[
		(&boards[0], &m1.key, wm1, nm1),
		(&boards[1], &m2.key, wm2, nm2),
	]).await;
	let (o1_orig, o2_orig) = (&initial[0], &initial[1]);
	assert_eq!(r.http.post("order_publish", &publish_body(&r, &m1, o1_orig, &m1.key)).ok()["state"], "resting");
	assert_eq!(r.http.post("order_publish", &publish_body(&r, &m2, o2_orig, &m2.key)).ok()["state"], "resting");

	// Refresh both orders in one round (round R_refresh) and publish the new coins.
	let (f1, f2) = (refreshed(&r, "RL1 refreshed", &m1), refreshed(&r, "RL2 refreshed", &m2));
	let wants = [want_order(&f1, VALUE, x), want_order(&f2, VALUE, x)];
	let (body, pid) = participation_body(&[&o1_orig.held, &o2_orig.held], &[wants[0].0.clone(), wants[1].0.clone()], &[], None, xonly(&r.s), r.chain);
	assert_eq!(r.http.post("submit_participation", &body).ok()["state"], "pending");
	let built_refresh = r.server.rounds.run_round().await.unwrap().expect("refresh round");
	let refresh_txid = built_refresh.tx.txid();
	r.produce().await;
	r.bury().await;
	round_final(&r, &refresh_txid).await;
	let st_p = status(&r, &pid);
	let (v1, rec1, round_tx) = validate_new_leaf(&r, &pid, 0, &f1.key, &wants[0].1);
	let (v2, rec2, _) = validate_new_leaf(&r, &pid, 1, &f2.key, &wants[1].1);
	let forfeits = vec![
		json!({"leaf_id": o1_orig.held.id.to_string(), "signature": forfeit_sig(&forfeit_for(&o1_orig.valid(&r), &v1, &round_tx, &st_p), &o1_orig.held.key)}),
		json!({"leaf_id": o2_orig.held.id.to_string(), "signature": forfeit_sig(&forfeit_for(&o2_orig.valid(&r), &v2, &round_tx, &st_p), &o2_orig.held.key)}),
	];
	let leaves_auth = vec![auths_json(&v1, &f1.key, created(&rec1)), auths_json(&v2, &f2.key, created(&rec2))];
	let done = r.http.post("forfeit_leaves", &json!({"participation_id": hex(&pid), "forfeits": forfeits, "leaves": leaves_auth})).ok();
	assert_eq!(done["state"], "released", "{}", done);
	let mut bases = initial[0].bases.clone();
	bases.push(round_tx.clone());
	let o1_new = Coin { held: held_by(&r, &f1.key, wants[0].1, v1.leaf_id), bases: bases.clone() };
	let o2_new = Coin { held: held_by(&r, &f2.key, wants[1].1, v2.leaf_id), bases: bases.clone() };
	assert_eq!(publish_as(&r, &f1, &o1_new).0, o1_orig.held.id.to_string());
	assert_eq!(publish_as(&r, &f2, &o2_new).0, o2_orig.held.id.to_string());

	// Three taker coins of Y minted after the refresh so they expire no earlier than the refreshed orders.
	let (t1, t2, t3) = (keypair("RLT1"), keypair("RLT2"), keypair("RLT3"));
	let mut taker_boards = vec![];
	for label in ["RLT1 board", "RLT2 board", "RLT3 board"] {
		let (held, tx) = credited_board(&mut r, &keypair(label), y).await;
		taker_boards.push(Coin { held, bases: vec![tx] });
	}
	let (wt1, nt1) = want_leaf(&t1, y, VALUE);
	let (wt2, nt2) = want_leaf(&t2, y, VALUE);
	let (wt3, nt3) = want_leaf(&t3, y, VALUE);
	let takers = one_round(&mut r, &[
		(&taker_boards[0], &t1, wt1, nt1),
		(&taker_boards[1], &t2, wt2, nt2),
		(&taker_boards[2], &t3, wt3, nt3),
	]).await;
	for t in &takers {
		bases.extend(t.bases.clone());
	}
	let (c1, c2, c3) = (&takers[0], &takers[1], &takers[2]);

	// Order 1: 1 partial fill at its refreshed coin (C_new -> R1).
	let st1 = order_state(&r, &[o1_orig.held.id])[0].clone();
	let p1 = policy_of(&r, &st1, &bases);
	let (l1, _) = new_leaf(&keypair("RLT1 X"));
	let (ch1, _) = new_leaf(&keypair("RLT1 change"));
	r.http.post("order_fill", &fill_body(&r, &st1, &p1, (c1, c1.valid(&r)), VALUE - 1, 200_000, (&l1, &ch1), 1, &t1, None)).ok();
	let st1_after = order_state(&r, &[o1_orig.held.id])[0].clone();
	assert_eq!(st1_after["state"], "resting");
	let rem1_id: LeafId = st1_after["coin"].as_str().unwrap().parse().unwrap();

	// Order 2: 2 chained partial fills at its refreshed coin (C_new -> R2a -> R2b).
	let st2 = order_state(&r, &[o2_orig.held.id])[0].clone();
	let p2 = policy_of(&r, &st2, &bases);
	let (l2, _) = new_leaf(&keypair("RLT2 X"));
	let (ch2, _) = new_leaf(&keypair("RLT2 change"));
	r.http.post("order_fill", &fill_body(&r, &st2, &p2, (c2, c2.valid(&r)), VALUE - 1, 200_000, (&l2, &ch2), 1, &t2, None)).ok();
	let st2_mid = order_state(&r, &[o2_orig.held.id])[0].clone();
	let p2_mid = policy_of(&r, &st2_mid, &bases);
	let (l3, _) = new_leaf(&keypair("RLT3 X"));
	let (ch3, _) = new_leaf(&keypair("RLT3 change"));
	r.http.post("order_fill", &fill_body(&r, &st2_mid, &p2_mid, (c3, c3.valid(&r)), VALUE - 1, 300_000, (&l3, &ch3), 1, &t3, None)).ok();
	let st2_after = order_state(&r, &[o2_orig.held.id])[0].clone();
	assert_eq!(st2_after["state"], "resting");
	let rem2_id: LeafId = st2_after["coin"].as_str().unwrap().parse().unwrap();

	// Roll back the refresh round and double-spend its input so it leaves the chain for good.
	r.server.stop();
	let w_in = built_refresh.tx.input[0].previous_output;
	let w_out = r.rt.client().raw_transaction(&w_in.txid).unwrap().output[w_in.vout as usize].clone();
	let refresh_block: elements::BlockHash = r.rt.client()
		.call::<Value>("getrawtransaction", &[json!(refresh_txid.to_string()), json!(true)]).unwrap()["blockhash"]
		.as_str().unwrap().parse().unwrap();
	node::invalidate(&r.rt, &refresh_block);
	tokio::task::block_in_place(|| r.rt.node.restart(&["-persistmempool=0"])).unwrap();
	let (_, to) = server::wallet::Wallet::hand_out_receive_script(&r.db.store, common::keys::MNEMONIC).await.unwrap();
	let back = sequentia_ext::explicit_txout(
		sequentia_ext::AssetAmount::new(w_out.asset.explicit().unwrap(), w_out.value.explicit().unwrap() - 3_000), to,
	);
	let elsewhere = common::rounds::spend_wallet_coin(w_in, &w_out, vec![back], 2_000);
	r.rt.client().send_raw_transaction(&elsewhere).unwrap();
	r.produce().await;
	r.bury().await;
	r.restart_server().await;
	common::rounds::round_state(&r, &refresh_txid, server::store::RoundState::Lost).await;

	// Both orders must report `lost` naming their pre-refresh coin as `exit_coin`.
	let lost = order_state(&r, &[o1_orig.held.id, o2_orig.held.id]);
	let v_o1 = lost.iter().find(|o| o["order"] == o1_orig.held.id.to_string()).unwrap();
	let v_o2 = lost.iter().find(|o| o["order"] == o2_orig.held.id.to_string()).unwrap();
	assert_eq!((v_o1["state"].as_str(), v_o1["exit_coin"].as_str()),
		(Some("lost"), Some(o1_orig.held.id.to_string().as_str())), "1-fill refreshed order: {}", v_o1);
	assert_eq!((v_o2["state"].as_str(), v_o2["exit_coin"].as_str()),
		(Some("lost"), Some(o2_orig.held.id.to_string().as_str())), "2-fill refreshed order: {}", v_o2);
	assert_eq!(r.server.store.leaf(&rem1_id.0).await.unwrap().unwrap().state, server::store::LeafState::Lost);
	assert_eq!(r.server.store.leaf(&rem2_id.0).await.unwrap().unwrap().state, server::store::LeafState::Lost);
	assert!(r.server.store.live_resting_orders().await.unwrap().is_empty());
}

/// Whole fill, unsigned fill in flight, and cancel at a refreshed resting
/// order's coin all report `state: "lost"` with `exit_coin` naming the
/// pre-refresh coin once the refresh round leaves the chain for good.
#[tokio::test(flavor = "multi_thread")]
async fn a_refreshed_order_filled_cancelled_or_filling_before_its_round_is_lost_reports_lost() {
	let mut r = start().await;
	let (x, y) = (r.x, r.y);
	// Three makers selling X for Y at 1 Y per 2 X so one taker coin covers a whole fill.
	let mut m1 = maker(&r, "RLS1");
	let mut m2 = maker(&r, "RLS2");
	let mut m3 = maker(&r, "RLS3");
	for m in [&mut m1, &mut m2, &mut m3] {
		m.terms.landed.terms.rate_num = 1;
		m.terms.landed.terms.rate_den = 2;
	}
	let mut boards = vec![];
	for label in ["RLS1 board", "RLS2 board", "RLS3 board"] {
		let (held, tx) = credited_board(&mut r, &keypair(label), x).await;
		boards.push(Coin { held, bases: vec![tx] });
	}
	let (wm1, nm1) = want_order(&m1, VALUE, x);
	let (wm2, nm2) = want_order(&m2, VALUE, x);
	let (wm3, nm3) = want_order(&m3, VALUE, x);
	let initial = one_round(&mut r, &[
		(&boards[0], &m1.key, wm1, nm1),
		(&boards[1], &m2.key, wm2, nm2),
		(&boards[2], &m3.key, wm3, nm3),
	]).await;
	let (o1_orig, o2_orig, o3_orig) = (&initial[0], &initial[1], &initial[2]);
	assert_eq!(r.http.post("order_publish", &publish_body(&r, &m1, o1_orig, &m1.key)).ok()["state"], "resting");
	assert_eq!(r.http.post("order_publish", &publish_body(&r, &m2, o2_orig, &m2.key)).ok()["state"], "resting");
	assert_eq!(r.http.post("order_publish", &publish_body(&r, &m3, o3_orig, &m3.key)).ok()["state"], "resting");

	// Refresh all three orders in one round and publish the new coins.
	let (f1, f2, f3) = (
		refreshed(&r, "RLS1 refreshed", &m1),
		refreshed(&r, "RLS2 refreshed", &m2),
		refreshed(&r, "RLS3 refreshed", &m3),
	);
	let wants = [want_order(&f1, VALUE, x), want_order(&f2, VALUE, x), want_order(&f3, VALUE, x)];
	let (body, pid) = participation_body(
		&[&o1_orig.held, &o2_orig.held, &o3_orig.held],
		&[wants[0].0.clone(), wants[1].0.clone(), wants[2].0.clone()],
		&[], None, xonly(&r.s), r.chain,
	);
	assert_eq!(r.http.post("submit_participation", &body).ok()["state"], "pending");
	let built_refresh = r.server.rounds.run_round().await.unwrap().expect("refresh round");
	let refresh_txid = built_refresh.tx.txid();
	r.produce().await;
	r.bury().await;
	round_final(&r, &refresh_txid).await;
	let st_p = status(&r, &pid);
	let (v1, rec1, round_tx) = validate_new_leaf(&r, &pid, 0, &f1.key, &wants[0].1);
	let (v2, rec2, _) = validate_new_leaf(&r, &pid, 1, &f2.key, &wants[1].1);
	let (v3, rec3, _) = validate_new_leaf(&r, &pid, 2, &f3.key, &wants[2].1);
	let forfeits = vec![
		json!({"leaf_id": o1_orig.held.id.to_string(), "signature": forfeit_sig(&forfeit_for(&o1_orig.valid(&r), &v1, &round_tx, &st_p), &o1_orig.held.key)}),
		json!({"leaf_id": o2_orig.held.id.to_string(), "signature": forfeit_sig(&forfeit_for(&o2_orig.valid(&r), &v2, &round_tx, &st_p), &o2_orig.held.key)}),
		json!({"leaf_id": o3_orig.held.id.to_string(), "signature": forfeit_sig(&forfeit_for(&o3_orig.valid(&r), &v3, &round_tx, &st_p), &o3_orig.held.key)}),
	];
	let leaves_auth = vec![
		auths_json(&v1, &f1.key, created(&rec1)),
		auths_json(&v2, &f2.key, created(&rec2)),
		auths_json(&v3, &f3.key, created(&rec3)),
	];
	let done = r.http.post("forfeit_leaves", &json!({"participation_id": hex(&pid), "forfeits": forfeits, "leaves": leaves_auth})).ok();
	assert_eq!(done["state"], "released", "{}", done);
	let mut bases = initial[0].bases.clone();
	bases.push(round_tx.clone());
	let o1_new = Coin { held: held_by(&r, &f1.key, wants[0].1, v1.leaf_id), bases: bases.clone() };
	let o2_new = Coin { held: held_by(&r, &f2.key, wants[1].1, v2.leaf_id), bases: bases.clone() };
	let o3_new = Coin { held: held_by(&r, &f3.key, wants[2].1, v3.leaf_id), bases: bases.clone() };
	assert_eq!(publish_as(&r, &f1, &o1_new).0, o1_orig.held.id.to_string());
	assert_eq!(publish_as(&r, &f2, &o2_new).0, o2_orig.held.id.to_string());
	assert_eq!(publish_as(&r, &f3, &o3_new).0, o3_orig.held.id.to_string());

	// Taker coins of Y minted after the refresh so they expire no earlier than the refreshed orders.
	let (t1, t2) = (keypair("RLST1"), keypair("RLST2"));
	let mut taker_boards = vec![];
	for label in ["RLST1 board", "RLST2 board"] {
		let (held, tx) = credited_board(&mut r, &keypair(label), y).await;
		taker_boards.push(Coin { held, bases: vec![tx] });
	}
	let (wt1, nt1) = want_leaf(&t1, y, VALUE);
	let (wt2, nt2) = want_leaf(&t2, y, VALUE);
	let takers = one_round(&mut r, &[
		(&taker_boards[0], &t1, wt1, nt1),
		(&taker_boards[1], &t2, wt2, nt2),
	]).await;
	for t in &takers {
		bases.extend(t.bases.clone());
	}
	let (c1, c2) = (&takers[0], &takers[1]);

	// Order 1: whole fill at its refreshed coin.
	let st1 = order_state(&r, &[o1_orig.held.id])[0].clone();
	let p1 = policy_of(&r, &st1, &bases);
	let (l1, _) = new_leaf(&keypair("RLST1 X"));
	let (ch1, _) = new_leaf(&keypair("RLST1 change"));
	r.http.post("order_fill", &fill_body(&r, &st1, &p1, (c1, c1.valid(&r)), VALUE - 1, VALUE, (&l1, &ch1), 1, &t1, None)).ok();
	assert_eq!(order_state(&r, &[o1_orig.held.id])[0]["state"], "filled");

	// Order 3: cancel at its refreshed coin before cutting the signer.
	let (back, _) = new_leaf(&keypair("RLS3 cancel back"));
	r.http.post("cosign_transfer", &transfer_body(&[(&o3_new.held, o3_new.valid(&r), VALUE - 2_000)],
		&[(x, VALUE - 4_000, back)], xonly(&r.s), r.chain)).ok();
	assert_eq!(order_state(&r, &[o3_orig.held.id])[0]["state"], "cancelled");

	// Order 2: unsigned fill in flight at its refreshed coin.
	let st2 = order_state(&r, &[o2_orig.held.id])[0].clone();
	let p2 = policy_of(&r, &st2, &bases);
	let (l2, _) = new_leaf(&keypair("RLST2 X"));
	let (ch2, _) = new_leaf(&keypair("RLST2 change"));
	let tap = common::signer::SignerTap::on(&r.signer);
	tap.cut(Some("order_fill"));
	let half = r.http.post("order_fill", &fill_body(&r, &st2, &p2, (c2, c2.valid(&r)), VALUE - 1, VALUE, (&l2, &ch2), 1, &t2, None));
	assert_ne!(half.status, 200, "unsigned fill must not complete while signer is cut: {}", half.json);
	assert_eq!(order_state(&r, &[o2_orig.held.id])[0]["state"], "filling");

	// Roll back the refresh round and double-spend its input so it leaves the chain for good.
	r.server.stop();
	let w_in = built_refresh.tx.input[0].previous_output;
	let w_out = r.rt.client().raw_transaction(&w_in.txid).unwrap().output[w_in.vout as usize].clone();
	let refresh_block: elements::BlockHash = r.rt.client()
		.call::<Value>("getrawtransaction", &[json!(refresh_txid.to_string()), json!(true)]).unwrap()["blockhash"]
		.as_str().unwrap().parse().unwrap();
	node::invalidate(&r.rt, &refresh_block);
	tokio::task::block_in_place(|| r.rt.node.restart(&["-persistmempool=0"])).unwrap();
	let (_, to) = server::wallet::Wallet::hand_out_receive_script(&r.db.store, common::keys::MNEMONIC).await.unwrap();
	let back_txout = sequentia_ext::explicit_txout(
		sequentia_ext::AssetAmount::new(w_out.asset.explicit().unwrap(), w_out.value.explicit().unwrap() - 3_000), to,
	);
	let elsewhere = common::rounds::spend_wallet_coin(w_in, &w_out, vec![back_txout], 2_000);
	r.rt.client().send_raw_transaction(&elsewhere).unwrap();
	r.produce().await;
	r.bury().await;
	r.restart_server().await;
	common::rounds::round_state(&r, &refresh_txid, server::store::RoundState::Lost).await;

	let lost = order_state(&r, &[o1_orig.held.id, o2_orig.held.id, o3_orig.held.id]);
	for (label, orig) in [("whole fill", o1_orig.held.id), ("unsigned fill", o2_orig.held.id), ("cancel", o3_orig.held.id)] {
		let v = lost.iter().find(|o| o["order"] == orig.to_string()).unwrap();
		assert_eq!((v["state"].as_str(), v["exit_coin"].as_str()),
			(Some("lost"), Some(orig.to_string().as_str())), "{} at lost refreshed coin: {}", label, v);
	}
	drop(tap);
}
