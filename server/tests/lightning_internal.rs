//! A payment between two wallets of one operator: one wallet asks to receive
//! in asset A over Lightning, and another pays the invoice out of its coins
//! in A. The operator's node in A would be paying its own invoice, which it
//! cannot (its self-payment looks the hash up in its own invoice table, and
//! a receive's hash is held by the hold-invoice plugin), so the operator
//! settles it inside the tree: the payer's `htlc-1` send leaf is the held
//! payment, the hold invoice on the node is cancelled, the receiver's
//! `htlc-1` leaf comes in A's next round timing out a gap before the send
//! leaf, and the receiver's preimage decides both. Nothing crosses the
//! node's channels.
//!
//! Needs what the other end-to-end tests need, and `LIGHTNINGD_EXEC`.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use elements::hashes::Hash;
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::Keypair;
use elements::{AssetId, OutPoint, Script, Transaction};
use serde_json::{json, Value};

use arca_covenant::sign::sign_digest;
use arca_covenant::{CoinRecord, HtlcDirection, HtlcTerms, LeafRecord, MedianTime, RelativeTime, ValidCoin, ValidLeaf, WalletPolicy};
use sequentia_ext::lightning::{call_at, LightningNode};
use sequentia_ext::{explicit_txout, AssetAmount};
use server::chain::{ChainSource, FinalityConfig, FinalityService};
use server::cosign::Cosigner;
use server::lightning::receive::{ReceiveConfig, Receives};
use server::lightning::{GatewayConfig, LegConfig, PaymentLimit};
use server::params::Params;
use server::signer::SignerClient;
use server::store::{NewReceive, ReceiveState};
use server::wallet::{SpendFrom, Wallet, WalletConfig, POOL_COINS};

use common::client::{hex, new_leaf, random32, transfer_body, unhex, Answer, Held};
use common::db::TestDb;
use common::fake::{tx, FakeChain};
use common::keys::{keypair, xonly, MNEMONIC};
use common::lightning::{channel_balance, gateway, Gateway};
use common::rounds::{advance_mtp, created, credited_board, mtp, round_final};

const MARGIN: u64 = 2_000;
const PPM: u64 = 1_000;
const BASE: u64 = 10;
/// The leaves' exit delay: four units, 2,048 seconds.
const EXIT_UNITS: u16 = 4;
const WINDOW: u32 = 600;

fn fee(amount: u64) -> u64 {
	(amount * PPM).div_ceil(1_000_000) + BASE
}

fn tune(c: &mut server::server::Config, _: AssetId) {
	c.exit_delay_units = Some((1, 338));
	c.fees.max_margin_multiple = Some(1_000_000);
	c.fees.lightning_ppm = PPM;
	for a in c.assets.iter_mut() {
		a.lightning_base = Some(BASE.to_string());
	}
	c.lightning.receive_window_seconds = WINDOW;
	c.lightning.invoice_expiry_seconds = 900;
	c.lightning.owner_delay_units = 3;
}

fn fresh() -> Keypair {
	common::keys::keypair(&hex(&random32()))
}

fn refused(what: &str, a: Answer, code: &str) -> String {
	let (c, m) = a.refusal();
	assert_eq!(c, code, "{}: {}", what, a.json);
	println!("refused [{}] {}: {}", code, what, m);
	m
}

fn policy(g: &Gateway) -> WalletPolicy {
	let d = RelativeTime::from_units(EXIT_UNITS).unwrap();
	WalletPolicy { min_exit_delay: RelativeTime::from_units(1).unwrap(), max_exit_delay: d, ..WalletPolicy::new(g.r.chain, xonly(&g.r.s), mtp(&g.r)) }
}

// ---------------------------------------------------------------------------
// The receiving wallet
// ---------------------------------------------------------------------------

struct Receiving {
	asset: AssetId,
	amount: u64,
	key: Keypair,
	nonce: [u8; 32],
	preimage: [u8; 32],
	hash: [u8; 32],
}

impl Receiving {
	fn new(asset: AssetId, amount: u64) -> Receiving {
		let preimage = random32();
		Receiving { asset, amount, key: fresh(), nonce: random32(), hash: arca_covenant::script::sha256(&preimage), preimage }
	}

	fn ask(&self, g: &Gateway) -> Answer {
		let digest = server::auth::lightning_receive_digest(&g.r.chain, &xonly(&g.r.s), &self.asset, self.amount, &self.hash,
			&xonly(&self.key), &self.nonce, EXIT_UNITS, None);
		g.r.http.post("lightning_receive", &json!({
			"asset": self.asset.to_string(), "amount": self.amount.to_string(), "payment_hash": hex(&self.hash),
			"owner": hex(&xonly(&self.key).serialize()), "owner_nonce": hex(&self.nonce), "exit_delay_units": EXIT_UNITS,
			"description": "between two wallets", "owner_sig": hex(sign_digest(&self.key, &digest, &random32()).as_ref()),
		}))
	}
}

fn receive_status(g: &Gateway, hash: &[u8; 32]) -> Value {
	g.r.http.post("lightning_receive_status", &json!({ "payment_hash": hex(hash) })).ok()
}

/// The leaf of `w` once its round is final, as its owner holds it.
async fn take_leaf(g: &Gateway, w: &Receiving) -> (Held, ValidLeaf, Transaction) {
	let st = receive_status(g, &w.hash);
	let pid: [u8; 32] = unhex(st["participation_id"].as_str().unwrap()).try_into().unwrap();
	let ps = common::rounds::status(&g.r, &pid);
	let o = &ps["outputs"][0];
	let txid = ps["round"]["txid"].as_str().unwrap().to_string();
	let published = g.r.http.post("tree", &json!({"txid": txid, "vout": o["batch_vout"]})).ok();
	let tree = common::client::rebuild(&published);
	let round = g.r.rt.client().raw_transaction(&common::client::txid(&txid)).unwrap();
	let record: LeafRecord = tree.record(o["leaf_index"].as_u64().unwrap() as usize);
	let valid = record.validate(&round, &policy(g), &xonly(&w.key), &w.nonce).unwrap();
	let t = record.htlc.expect("an htlc-1 leaf");
	assert_eq!((t.direction, t.payment_hash, record.value), (HtlcDirection::Receive, w.hash, w.amount - fee(w.amount)));
	let at = created(&record);
	let auths: Vec<(Signature, MedianTime)> = valid.branch.nodes.iter()
		.map(|n| (sign_digest(&w.key, &n.unroll_authorisation(at).digest, &random32()), at)).collect();
	let done = g.r.http.post("forfeit_leaves", &json!({"participation_id": hex(&pid), "forfeits": [],
		"leaves": [{"leaf_id": valid.leaf_id.to_string(), "auths": auths.iter().map(|(s, t)| json!({"signature": hex(s.as_ref()),
			"time": t.to_consensus_u32()})).collect::<Vec<_>>()}]})).ok();
	assert_eq!(done["state"], "released", "{}", done);
	let unlock: [u8; 32] = unhex(done["preimage"].as_str().unwrap()).try_into().unwrap();
	let coin = CoinRecord::Leaf { record, preimage: unlock, auths };
	(Held { key: w.key, nonce: w.nonce, id: valid.leaf_id, record: coin }, valid, round)
}

fn claim_body(g: &Gateway, w: &Receiving, held: &Held, round: &Transaction, preimage: &[u8; 32]) -> Value {
	let coin = held.record.resolve(std::slice::from_ref(round), &policy(g)).unwrap();
	let (mut leaf, _) = new_leaf(&fresh());
	leaf.exit_delay = RelativeTime::from_units(EXIT_UNITS).unwrap();
	let v = coin.value;
	let mut body = transfer_body(&[(held, coin, v - MARGIN)], &[(w.asset, v - 2 * MARGIN, leaf)], xonly(&g.r.s), g.r.chain);
	body["payment_hash"] = json!(hex(&w.hash));
	body["preimage"] = json!(hex(preimage));
	body
}

// ---------------------------------------------------------------------------
// The paying wallet
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Coin {
	held: Held,
	valid: ValidCoin,
	bases: Vec<Transaction>,
}

async fn coin(g: &mut Gateway, asset: AssetId) -> Coin {
	let key = fresh();
	let (held, tx) = credited_board(&mut g.r, &key, asset).await;
	let bases = vec![tx];
	let valid = held.record.resolve(&bases, &g.r.policy()).unwrap();
	Coin { held, valid, bases }
}

/// The send terms of `hash`, timing out `ahead` seconds past the chain's
/// median time.
fn send_terms(g: &Gateway, hash: [u8; 32], ahead: u32) -> HtlcTerms {
	HtlcTerms {
		direction: HtlcDirection::Send,
		payment_hash: hash,
		timeout: MedianTime::from_consensus(mtp(&g.r).to_consensus_u32() + ahead).unwrap(),
		operator_delay: RelativeTime::from_units(1).unwrap(),
	}
}

struct Payment {
	body: Value,
	key: Keypair,
	nonce: [u8; 32],
}

fn payment(g: &Gateway, c: &Coin, value: u64, t: HtlcTerms, inv: &str) -> Payment {
	let key = fresh();
	let (mut leaf, nonce) = new_leaf(&key);
	leaf.htlc = Some(t);
	let (change, _) = new_leaf(&fresh());
	let kept = c.valid.value - MARGIN;
	let asset = c.valid.asset;
	let outs = vec![(asset, value, leaf), (asset, kept - value - MARGIN, change)];
	let mut body = transfer_body(&[(&c.held, c.valid.clone(), kept)], &outs, xonly(&g.r.s), g.r.chain);
	body["invoice"] = json!(inv);
	Payment { body, key, nonce }
}

fn send_status(g: &Gateway, hash: &[u8; 32]) -> Value {
	g.r.http.post("lightning_send_status", &json!({ "payment_hash": hex(hash) })).ok()
}

fn htlc_coin(g: &Gateway, c: &Coin, p: &Payment, answer: &Value) -> (Held, ValidCoin) {
	let out = &answer["cosigned"]["outputs"][0];
	let record = CoinRecord::from_bytes(&unhex(out["record"].as_str().unwrap())).unwrap();
	let valid = record.validate(&c.bases, &g.r.policy(), &xonly(&p.key), &p.nonce).unwrap();
	(Held { key: p.key, nonce: p.nonce, id: valid.id, record }, valid)
}

/// The payer's `htlc-1` coin back into a leaf of its own, co-signed.
fn take_back(g: &Gateway, held: &Held, valid: &ValidCoin) -> Answer {
	let (back, _) = new_leaf(&fresh());
	let body = transfer_body(&[(held, valid.clone(), valid.value - MARGIN)], &[(valid.asset, valid.value - 2 * MARGIN, back)],
		xonly(&g.r.s), g.r.chain);
	g.r.http.post("cosign_transfer", &body)
}

/// `node` pays `invoice` on a thread of its own.
fn pay_from(node: &LightningNode, invoice: &str) -> JoinHandle<Result<Value, String>> {
	let (rpc, inv) = (node.rpc_path(), invoice.to_string());
	std::thread::spawn(move || call_at(&rpc, "pay", json!({ "bolt11": inv, "retry_for": 20 })))
}

async fn wait_receive(g: &Gateway, hash: &[u8; 32], what: &str, state: &'static str) {
	let (http, h) = (g.r.http.clone(), hex(hash));
	g.r.wait(what, || http.post("lightning_receive_status", &json!({"payment_hash": h})).json["state"] == state).await;
}

async fn wait_send(g: &Gateway, hash: &[u8; 32], what: &str, state: &'static str) {
	let (http, h) = (g.r.http.clone(), hex(hash));
	g.r.wait(what, || http.post("lightning_send_status", &json!({"payment_hash": h})).json["state"] == state).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_payment_between_two_wallets_of_the_operator_is_settled_inside_it() {
	let Some(mut g) = gateway("a_payment_between_two_wallets_of_the_operator_is_settled_inside_it", tune).await else { return };
	let x = g.r.x;
	let books0 = (channel_balance(&g.ox, x), channel_balance(&g.px, x));

	// The receiver asks; the payer pays its invoice out of a coin in X.
	let w = Receiving::new(x, 100_000);
	let r = w.ask(&g).ok();
	let invoice = r["invoice"].as_str().unwrap().to_string();
	println!("the receive: {}", r);
	let c = coin(&mut g, x).await;
	let ahead = g.r.config.lightning.send_timeout_seconds + 600;
	let p = payment(&g, &c, 100_000 + fee(100_000), send_terms(&g, w.hash, ahead), &invoice);
	let answer = g.r.http.post("lightning_send", &p.body).ok();
	println!("the payment: {}", answer["payment"]);
	assert_eq!(answer["payment"]["state"], "paying");

	// Held inside the operator: the receive accepted, held by the send, the
	// hold invoice gone from the node.
	let (http, h) = (g.r.http.clone(), hex(&w.hash));
	g.r.wait("the receive held, or the payment decided", || {
		http.post("lightning_receive_status", &json!({"payment_hash": h})).json["state"] != "open"
			|| http.post("lightning_send_status", &json!({"payment_hash": h})).json["state"] != "paying"
	}).await;
	let st = receive_status(&g, &w.hash);
	let sent = send_status(&g, &w.hash);
	println!("the receive: {}\nthe payment: {}", st, sent);
	assert_eq!((st["state"].as_str(), sent["state"].as_str()), (Some("accepted"), Some("paying")),
		"the payment is held inside the operator, not paid through its node");
	assert_eq!(st["held_by"], "send");
	let hold = g.ox.ok("holdinvoicelookup", json!({ "payment_hash": hex(&w.hash) }));
	println!("the node's hold invoice: {}", hold["state"]);
	assert!(matches!(hold["state"].as_str(), Some("cancelled") | Some("unknown")), "{}", hold);
	// The receiver's leaf times out the gap before the payer's.
	let t_s = send_terms(&g, w.hash, ahead).timeout.to_consensus_u32() as u64;
	let gap = 512 + g.r.config.lightning.send_stall_margin_seconds as u64 + 3600;
	assert!(st["timeout"].as_u64().unwrap() + gap <= t_s + 120, "{} + {} vs {}", st["timeout"], gap, t_s);

	// An outside payer cannot pay the invoice too.
	let outside = pay_from(&g.px, &invoice).join().unwrap();
	println!("an outside payer paying the same invoice: {:?}", outside.as_ref().map(|v| v["status"].clone()));
	assert!(outside.is_err(), "{:?}", outside);

	// The round makes the receiver's leaf; final, the receiver takes it and
	// claims it with its preimage.
	let built = g.r.server.rounds.run_round_of(x).await.unwrap().expect("a round");
	g.r.produce().await;
	g.r.bury().await;
	round_final(&g.r, &built.tx.txid()).await;
	let (held, _, round) = take_leaf(&g, &w).await;
	assert_eq!(send_status(&g, &w.hash)["state"], "paying", "not decided before the preimage");
	let claimed = g.r.http.post("lightning_receive_claim", &claim_body(&g, &w, &held, &round, &w.preimage)).ok();
	println!("claimed: transfer {}", claimed["cosigned"]["transfer_id"]);
	wait_send(&g, &w.hash, "the payment decided", "paid").await;
	let sent = send_status(&g, &w.hash);
	println!("the payment: {}", sent);
	assert_eq!(sent["preimage"].as_str(), Some(hex(&w.preimage).as_str()), "decided by the receiver's preimage");
	let st = receive_status(&g, &w.hash);
	assert_eq!((st["state"].as_str(), st["settled"].as_bool()), (Some("claimed"), Some(true)), "{}", st);
	assert_eq!(st["preimage"].as_str(), Some(hex(&w.preimage).as_str()));

	// Nothing crossed the node's channel; the paid leaf is the operator's.
	assert_eq!((channel_balance(&g.ox, x), channel_balance(&g.px, x)), books0, "no Lightning traffic");
	let (ph, pv) = htlc_coin(&g, &c, &p, &answer);
	refused("the paid htlc-1 coin back to its owner", take_back(&g, &ph, &pv), "htlc");
}

/// What the operator refuses before it signs anything of an internal
/// payment: a send leaf whose timeout leaves the receiver's leaf less than
/// its least lock, and an invoice an outside payer's payment already holds.
#[tokio::test(flavor = "multi_thread")]
async fn an_internal_payment_the_receive_cannot_take_is_refused() {
	let Some(mut g) = gateway("an_internal_payment_the_receive_cannot_take_is_refused", |c, y| {
		tune(c, y);
		c.lightning.send_timeout_seconds = 3600;
		c.lightning.send_stall_margin_seconds = 600;
	}).await else { return };
	let x = g.r.x;

	// Too short: the send's timeout less the gap (512 + 600 + 3,600 s) is
	// under the receive's least lock (eight sevenths of 2,048 + 600 s).
	let w = Receiving::new(x, 100_000);
	let r = w.ask(&g).ok();
	let c = coin(&mut g, x).await;
	let p = payment(&g, &c, 100_000 + fee(100_000), send_terms(&g, w.hash, 3600 + 300), r["invoice"].as_str().unwrap());
	let m = refused("an internal payment whose receive's leaf would be too short", g.r.http.post("lightning_send", &p.body), "htlc");
	assert!(m.contains("inside the operator"), "{}", m);
	assert_eq!(receive_status(&g, &w.hash)["state"], "open", "the receive untouched");
	assert_eq!(g.r.http.post("lightning_send_status", &json!({"payment_hash": hex(&w.hash)})).refusal().0, "unknown_payment");

	// Held already by an outside payer: the internal payment is refused.
	let w2 = Receiving::new(x, 100_000);
	let r2 = w2.ask(&g).ok();
	let inv2 = r2["invoice"].as_str().unwrap().to_string();
	let outside = pay_from(&g.px, &inv2);
	wait_receive(&g, &w2.hash, "the outside payment held", "accepted").await;
	let c2 = coin(&mut g, x).await;
	let p2 = payment(&g, &c2, 100_000 + fee(100_000), send_terms(&g, w2.hash, 2 * 3600), &inv2);
	let m = refused("an internal payment of an invoice an outside payer holds", g.r.http.post("lightning_send", &p2.body), "in_use");
	println!("{}", m);
	assert_eq!(receive_status(&g, &w2.hash)["held_by"], "node");
	drop(outside);
}

/// A receiver's leaf never claimed: the receive is failed back once its time
/// to claim is over, and the internal payment with it, and the payer takes
/// its `htlc-1` coin back.
#[tokio::test(flavor = "multi_thread")]
async fn a_leaf_never_claimed_fails_the_internal_payment_back() {
	let Some(mut g) = gateway("a_leaf_never_claimed_fails_the_internal_payment_back", tune).await else { return };
	let x = g.r.x;
	let w = Receiving::new(x, 100_000);
	let r = w.ask(&g).ok();
	let c = coin(&mut g, x).await;
	let ahead = g.r.config.lightning.send_timeout_seconds + 600;
	let p = payment(&g, &c, 100_000 + fee(100_000), send_terms(&g, w.hash, ahead), r["invoice"].as_str().unwrap());
	let answer = g.r.http.post("lightning_send", &p.body).ok();
	wait_receive(&g, &w.hash, "held inside the operator", "accepted").await;
	let built = g.r.server.rounds.run_round_of(x).await.unwrap().expect("a round");
	g.r.produce().await;
	g.r.bury().await;
	round_final(&g.r, &built.tx.txid()).await;
	let (held, _, round) = take_leaf(&g, &w).await;

	// Not claimed. Before the time to claim is over the payment stands, and
	// the payer's coin is not co-signed back.
	let (ph, pv) = htlc_coin(&g, &c, &p, &answer);
	refused("the payer's coin back while the payment stands", take_back(&g, &ph, &pv), "htlc");
	let timeout = receive_status(&g, &w.hash)["timeout"].as_u64().unwrap() as u32;
	advance_mtp(&g.r, timeout.saturating_sub(mtp(&g.r).to_consensus_u32()) + 512 + 3_700).await;
	g.r.synced().await;
	wait_receive(&g, &w.hash, "the receive failed back", "cancelled").await;
	wait_send(&g, &w.hash, "the payment failed back", "failed").await;
	println!("the receive: {}\nthe payment: {}", receive_status(&g, &w.hash), send_status(&g, &w.hash));

	// The payer takes its coin back, whole but the margins; a late claim of
	// the receiver's leaf is refused.
	let back = take_back(&g, &ph, &pv).ok();
	assert!(back["outputs"][0]["record"].is_string(), "{}", back);
	println!("the payer's coin of {} back as a leaf of {}, co-signed (transfer {})", pv.value, pv.value - 2 * MARGIN,
		back["transfer_id"]);
	assert_eq!(pv.value, 100_000 + fee(100_000));
	refused("the receiver's claim once failed back", g.r.http.post("lightning_receive_claim", &claim_body(&g, &w, &held, &round,
		&w.preimage)), "htlc");
}

/// A preimage handed to the operator by anyone who has it is accepted once the
/// payment is held (whether its participation is pending, issued, or released),
/// held privately without settling while pending/issued, and immediately
/// promotes to `claimed` — serving the preimage and deciding the internal
/// payment — once the receiver's leaf is released; the receiver can still claim
/// its leaf with the served preimage.
#[tokio::test(flavor = "multi_thread")]
async fn a_preimage_handed_to_the_operator_decides_the_internal_payment() {
	let Some(mut g) = gateway("a_preimage_handed_to_the_operator_decides_the_internal_payment", tune).await else { return };
	let x = g.r.x;
	let w = Receiving::new(x, 100_000);
	let r = w.ask(&g).ok();
	let post = |g: &Gateway, hash: &[u8; 32], pre: &[u8; 32]| g.r.http.post("lightning_preimage", &json!({"payment_hash": hex(hash),
		"preimage": hex(pre)}));
	refused("a preimage for a receive with nothing held", post(&g, &w.hash, &w.preimage), "htlc");
	let c = coin(&mut g, x).await;
	let ahead = g.r.config.lightning.send_timeout_seconds + 600;
	let p = payment(&g, &c, 100_000 + fee(100_000), send_terms(&g, w.hash, ahead), r["invoice"].as_str().unwrap());
	g.r.http.post("lightning_send", &p.body).ok();
	wait_receive(&g, &w.hash, "held inside the operator", "accepted").await;

	// While the participation is pending: wrong preimage and unknown hash are
	// still refused; a valid preimage is accepted and stored privately without
	// settling or exposing `preimage` in status.
	refused("a preimage of another hash while pending", post(&g, &w.hash, &random32()), "htlc");
	refused("a preimage for a hash nobody receives under", post(&g, &random32(), &w.preimage), "unknown_payment");
	let early = post(&g, &w.hash, &w.preimage).ok();
	println!("early post (pending): {}", early);
	assert_eq!((early["state"].as_str(), early["preimage"].as_str()), (Some("accepted"), None));
	assert_eq!(send_status(&g, &w.hash)["state"], "paying", "internal send must not settle before release");
	let st = receive_status(&g, &w.hash);
	assert_eq!((st["state"].as_str(), st["preimage"].as_str()), (Some("accepted"), None));
	// Idempotent re-post while pending.
	let early2 = post(&g, &w.hash, &w.preimage).ok();
	assert_eq!((early2["state"].as_str(), early2["preimage"].as_str()), (Some("accepted"), None));

	// Once the round confirms (participation is `issued`, not yet `released`):
	// still held privately as `accepted`, send still `paying`.
	let built = g.r.server.rounds.run_round_of(x).await.unwrap().expect("a round");
	g.r.produce().await;
	g.r.bury().await;
	round_final(&g.r, &built.tx.txid()).await;
	refused("a preimage of another hash while issued", post(&g, &w.hash, &random32()), "htlc");
	let issued_post = post(&g, &w.hash, &w.preimage).ok();
	assert_eq!((issued_post["state"].as_str(), issued_post["preimage"].as_str()), (Some("accepted"), None));
	assert_eq!(send_status(&g, &w.hash)["state"], "paying", "internal send must not settle while issued");

	// Once the receiver completes `forfeit_leaves` (participation `released`),
	// the very first `lightning_receive_status` immediately promotes to
	// `claimed`, serves the preimage, and decides the internal send `paid`.
	let (held, _, round) = take_leaf(&g, &w).await;
	let st = receive_status(&g, &w.hash);
	println!("status immediately after release: {}", st);
	assert_eq!((st["state"].as_str(), st["preimage"].as_str()), (Some("claimed"), Some(hex(&w.preimage).as_str())));
	wait_send(&g, &w.hash, "the payment decided by the stored preimage", "paid").await;
	assert_eq!(send_status(&g, &w.hash)["preimage"].as_str(), Some(hex(&w.preimage).as_str()));
	assert_eq!(post(&g, &w.hash, &w.preimage).ok()["state"], "claimed", "posted again, answered the same");

	// The receiver (or a second store with no local preimage) claims its leaf
	// using the served preimage.
	let served_pre: [u8; 32] = unhex(st["preimage"].as_str().unwrap()).try_into().unwrap();
	let claimed = g.r.http.post("lightning_receive_claim", &claim_body(&g, &w, &held, &round, &served_pre)).ok();
	println!("the receiver's claim using served preimage: transfer {}", claimed["cosigned"]["transfer_id"]);
}

/// An early-posted preimage while the participation is pending must never
/// settle the payment or expose `preimage` if the participation later becomes
/// void or expired: both the receive and internal send fail back cleanly, and
/// posting against a void participation is refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_preimage_does_not_settle_a_voided_receive() {
	let Some(mut g) = gateway("an_early_preimage_does_not_settle_a_voided_receive", tune).await else { return };
	let x = g.r.x;
	let post = |g: &Gateway, hash: &[u8; 32], pre: &[u8; 32]| g.r.http.post("lightning_preimage", &json!({"payment_hash": hex(hash),
		"preimage": hex(pre)}));

	// Receive 1: post preimage while pending, then advance MTP so the pending
	// participation is voided for missing its round in time.
	let w = Receiving::new(x, 100_000);
	let r = w.ask(&g).ok();
	let c = coin(&mut g, x).await;
	let ahead = g.r.config.lightning.send_timeout_seconds + 600;
	let p = payment(&g, &c, 100_000 + fee(100_000), send_terms(&g, w.hash, ahead), r["invoice"].as_str().unwrap());
	let answer = g.r.http.post("lightning_send", &p.body).ok();
	wait_receive(&g, &w.hash, "held inside the operator", "accepted").await;

	let early = post(&g, &w.hash, &w.preimage).ok();
	assert_eq!((early["state"].as_str(), early["preimage"].as_str()), (Some("accepted"), None));
	assert_eq!(send_status(&g, &w.hash)["state"], "paying");
	let row = g.r.server.store.receive(&w.hash).await.unwrap().unwrap();
	assert_eq!(row.early_preimage, Some(w.preimage));
	assert!(row.preimage.is_none());

	// Advance past the pending-too-late threshold (`now + exit + window/2 > timeout`)
	// while still before the leaf's timeout + operator_delay.
	let timeout = receive_status(&g, &w.hash)["timeout"].as_u64().unwrap() as u32;
	let target = timeout.saturating_sub(2_000);
	let cur = mtp(&g.r).to_consensus_u32();
	if target > cur {
		advance_mtp(&g.r, target - cur).await;
		g.r.synced().await;
	}
	wait_receive(&g, &w.hash, "voided receive cancelled", "cancelled").await;
	wait_send(&g, &w.hash, "internal send failed back", "failed").await;

	let st = receive_status(&g, &w.hash);
	assert_eq!((st["state"].as_str(), st["settled"].as_bool(), st["preimage"].as_str()), (Some("cancelled"), Some(false), None),
		"cancelled receive must never settle or expose preimage: {}", st);
	let sent = send_status(&g, &w.hash);
	assert_eq!((sent["state"].as_str(), sent["preimage"].as_str()), (Some("failed"), None), "{}", sent);
	let row = g.r.server.store.receive(&w.hash).await.unwrap().unwrap();
	assert!(row.early_preimage.is_none(), "early_preimage must be cleared on cancellation");
	assert!(row.preimage.is_none(), "preimage must remain None on cancellation");
	refused("a preimage after cancellation", post(&g, &w.hash, &w.preimage), "htlc");

	// The payer takes its coin back cleanly.
	let (ph, pv) = htlc_coin(&g, &c, &p, &answer);
	let back = take_back(&g, &ph, &pv).ok();
	assert!(back["outputs"][0]["record"].is_string(), "{}", back);

	// Receive 2: posting `lightning_preimage` directly against an `accepted`
	// receive whose participation is already `void` is refused with `htlc`.
	let w2 = Receiving::new(x, 100_000);
	let r2 = w2.ask(&g).ok();
	let c2 = coin(&mut g, x).await;
	let p2 = payment(&g, &c2, 100_000 + fee(100_000), send_terms(&g, w2.hash, ahead), r2["invoice"].as_str().unwrap());
	g.r.http.post("lightning_send", &p2.body).ok();
	wait_receive(&g, &w2.hash, "second receive held", "accepted").await;
	let pid2: [u8; 32] = unhex(receive_status(&g, &w2.hash)["participation_id"].as_str().unwrap()).try_into().unwrap();
	g.r.server.store.void_participation(&pid2, "voided in test").await.unwrap();
	refused("a preimage for a void participation", post(&g, &w2.hash, &w2.preimage), "htlc");
	wait_receive(&g, &w2.hash, "second voided receive cancelled", "cancelled").await;
	assert!(receive_status(&g, &w2.hash)["preimage"].is_null());
	let row2 = g.r.server.store.receive(&w2.hash).await.unwrap().unwrap();
	assert!(row2.early_preimage.is_none());
	assert!(row2.preimage.is_none());
}

/// An early-posted preimage while the participation is issued must never
/// settle the payment or expose `preimage` if the participation expires:
/// both the receive and internal send fail back cleanly with `early_preimage`
/// cleared, and posting against an expired participation is refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_preimage_does_not_settle_an_expired_receive() {
	let Some(mut g) = gateway("an_early_preimage_does_not_settle_an_expired_receive", tune).await else { return };
	let x = g.r.x;
	let post = |g: &Gateway, hash: &[u8; 32], pre: &[u8; 32]| g.r.http.post("lightning_preimage", &json!({"payment_hash": hex(hash),
		"preimage": hex(pre)}));

	// Receive 1: post preimage while issued, then expire the participation.
	let w = Receiving::new(x, 100_000);
	let r = w.ask(&g).ok();
	let c = coin(&mut g, x).await;
	let ahead = g.r.config.lightning.send_timeout_seconds + 600;
	let p = payment(&g, &c, 100_000 + fee(100_000), send_terms(&g, w.hash, ahead), r["invoice"].as_str().unwrap());
	let answer = g.r.http.post("lightning_send", &p.body).ok();
	wait_receive(&g, &w.hash, "held inside the operator", "accepted").await;

	let built = g.r.server.rounds.run_round_of(x).await.unwrap().expect("a round");
	g.r.produce().await;
	g.r.bury().await;
	round_final(&g.r, &built.tx.txid()).await;

	let early = post(&g, &w.hash, &w.preimage).ok();
	assert_eq!((early["state"].as_str(), early["preimage"].as_str()), (Some("accepted"), None));
	assert_eq!(send_status(&g, &w.hash)["state"], "paying");
	let row = g.r.server.store.receive(&w.hash).await.unwrap().unwrap();
	assert_eq!(row.early_preimage, Some(w.preimage));
	assert!(row.preimage.is_none());

	let pid: [u8; 32] = unhex(receive_status(&g, &w.hash)["participation_id"].as_str().unwrap()).try_into().unwrap();
	assert!(g.r.server.store.expire_participation(&pid, u32::MAX).await.unwrap());
	wait_receive(&g, &w.hash, "expired receive cancelled", "cancelled").await;
	wait_send(&g, &w.hash, "internal send failed back", "failed").await;

	let st = receive_status(&g, &w.hash);
	assert_eq!((st["state"].as_str(), st["settled"].as_bool(), st["preimage"].as_str()), (Some("cancelled"), Some(false), None),
		"expired receive must never settle or expose preimage: {}", st);
	let sent = send_status(&g, &w.hash);
	assert_eq!((sent["state"].as_str(), sent["preimage"].as_str()), (Some("failed"), None), "{}", sent);
	let row = g.r.server.store.receive(&w.hash).await.unwrap().unwrap();
	assert!(row.early_preimage.is_none(), "early_preimage must be cleared when expired");
	assert!(row.preimage.is_none(), "preimage must remain None when expired");
	refused("a preimage after expiration cancellation", post(&g, &w.hash, &w.preimage), "htlc");

	let (ph, pv) = htlc_coin(&g, &c, &p, &answer);
	let back = take_back(&g, &ph, &pv).ok();
	assert!(back["outputs"][0]["record"].is_string(), "{}", back);

	// Receive 2: posting `lightning_preimage` directly against an `accepted`
	// receive whose participation is already `expired` is refused with `htlc`.
	let w2 = Receiving::new(x, 100_000);
	let r2 = w2.ask(&g).ok();
	let c2 = coin(&mut g, x).await;
	let p2 = payment(&g, &c2, 100_000 + fee(100_000), send_terms(&g, w2.hash, ahead), r2["invoice"].as_str().unwrap());
	g.r.http.post("lightning_send", &p2.body).ok();
	wait_receive(&g, &w2.hash, "second receive held", "accepted").await;
	let built2 = g.r.server.rounds.run_round_of(x).await.unwrap().expect("a round");
	g.r.produce().await;
	g.r.bury().await;
	round_final(&g.r, &built2.tx.txid()).await;
	let pid2: [u8; 32] = unhex(receive_status(&g, &w2.hash)["participation_id"].as_str().unwrap()).try_into().unwrap();
	assert!(g.r.server.store.expire_participation(&pid2, u32::MAX).await.unwrap());
	refused("a preimage for an expired participation", post(&g, &w2.hash, &w2.preimage), "htlc");
	wait_receive(&g, &w2.hash, "second expired receive cancelled", "cancelled").await;
	let row2 = g.r.server.store.receive(&w2.hash).await.unwrap().unwrap();
	assert!(row2.early_preimage.is_none());
	assert!(row2.preimage.is_none());
}

/// An early-posted preimage whose participation is released only after the
/// claim deadline (`timeout + operator_delay`) must NOT promote to `claimed`
/// or expose `preimage`, and is eventually cancelled without settling.
#[tokio::test(flavor = "multi_thread")]
async fn an_early_preimage_is_not_promoted_when_released_after_deadline() {
	let Some(mut g) = gateway("an_early_preimage_is_not_promoted_when_released_after_deadline", tune).await else { return };
	let x = g.r.x;
	let post = |g: &Gateway, hash: &[u8; 32], pre: &[u8; 32]| g.r.http.post("lightning_preimage", &json!({"payment_hash": hex(hash),
		"preimage": hex(pre)}));

	let w = Receiving::new(x, 100_000);
	let r = w.ask(&g).ok();
	let c = coin(&mut g, x).await;
	let ahead = g.r.config.lightning.send_timeout_seconds + 600;
	let p = payment(&g, &c, 100_000 + fee(100_000), send_terms(&g, w.hash, ahead), r["invoice"].as_str().unwrap());
	let answer = g.r.http.post("lightning_send", &p.body).ok();
	wait_receive(&g, &w.hash, "held inside the operator", "accepted").await;

	// Post early preimage while pending, well within the claim deadline.
	let early = post(&g, &w.hash, &w.preimage).ok();
	assert_eq!((early["state"].as_str(), early["preimage"].as_str()), (Some("accepted"), None));
	let row = g.r.server.store.receive(&w.hash).await.unwrap().unwrap();
	assert_eq!(row.early_preimage, Some(w.preimage));
	assert!(row.preimage.is_none());

	let built = g.r.server.rounds.run_round_of(x).await.unwrap().expect("a round");
	g.r.produce().await;
	g.r.bury().await;
	round_final(&g.r, &built.tx.txid()).await;

	// Advance past `timeout + operator_delay` (512 s), still before the
	// cancellation grace period (`+ 3600 s`) and forfeit deadline (86400 s).
	let timeout = receive_status(&g, &w.hash)["timeout"].as_u64().unwrap() as u32;
	let cur = mtp(&g.r).to_consensus_u32();
	advance_mtp(&g.r, (timeout + 512).saturating_sub(cur) + 300).await;
	g.r.synced().await;

	// Release the participation after the claim deadline: neither `pass()` nor
	// `lightning_receive_status` may promote it or expose `preimage`.
	let (held, _, round) = take_leaf(&g, &w).await;
	g.r.server.receives.pass().await.unwrap();
	let st = receive_status(&g, &w.hash);
	assert_eq!((st["state"].as_str(), st["preimage"].as_str()), (Some("accepted"), None),
		"late release must not promote or expose preimage: {}", st);
	assert_eq!(send_status(&g, &w.hash)["state"], "paying", "internal send must not settle on late release");
	let row = g.r.server.store.receive(&w.hash).await.unwrap().unwrap();
	assert_eq!(row.state, server::store::ReceiveState::Accepted);
	assert!(row.preimage.is_none());
	refused("a preimage posted past the claim deadline", post(&g, &w.hash, &w.preimage), "htlc");

	// Advance past the cancellation threshold (`timeout + operator_delay + 3600`):
	// the receive and internal send fail back cleanly without settling.
	advance_mtp(&g.r, 3_700).await;
	g.r.synced().await;
	wait_receive(&g, &w.hash, "late-released receive cancelled", "cancelled").await;
	wait_send(&g, &w.hash, "internal send failed back", "failed").await;

	let st = receive_status(&g, &w.hash);
	assert_eq!((st["state"].as_str(), st["settled"].as_bool(), st["preimage"].as_str()), (Some("cancelled"), Some(false), None),
		"cancelled receive must never settle or expose preimage: {}", st);
	let sent = send_status(&g, &w.hash);
	assert_eq!((sent["state"].as_str(), sent["preimage"].as_str()), (Some("failed"), None), "{}", sent);
	let row = g.r.server.store.receive(&w.hash).await.unwrap().unwrap();
	assert!(row.early_preimage.is_none(), "early_preimage must be cleared on cancellation");
	assert!(row.preimage.is_none(), "preimage must remain None on cancellation");

	let (ph, pv) = htlc_coin(&g, &c, &p, &answer);
	let back = take_back(&g, &ph, &pv).ok();
	assert!(back["outputs"][0]["record"].is_string(), "{}", back);
	refused("the receiver's claim once failed back", g.r.http.post("lightning_receive_claim", &claim_body(&g, &w, &held, &round,
		&w.preimage)), "htlc");
}

/// A status promotes an early-posted preimage whose participation is released
/// while another step holds the payments' gate: here a pass waiting on a node
/// that took its call and does not answer. The background resolution needs no
/// gate either. Needs only `ARCA_TEST_POSTGRES`: the chain and the node are
/// the test's own.
#[tokio::test(flavor = "multi_thread")]
async fn a_status_promotes_an_early_preimage_while_a_pass_holds_the_gate() {
	let db = TestDb::new().await;
	let store = &db.store;
	let chain = Arc::new(FakeChain::new(true));
	let finality = FinalityService::new(store.clone(), chain.clone(), FinalityConfig::buried_two()).await.unwrap();
	finality.sync().await.unwrap();
	let now = store.tip_block().await.unwrap().expect("a block followed").median_time as u32;

	let asset = AssetId::from_byte_array([0xaa; 32]);
	let socket = std::env::temp_dir().join(format!("arca-silent-node-{}.sock", hex(&random32()[..8])));
	let node = tokio::net::UnixListener::bind(&socket).unwrap();
	let gateway = server::lightning::Gateway::new(&GatewayConfig {
		legs: vec![LegConfig { asset, rpc: socket.clone(), limit: PaymentLimit::default() }],
		bitcoin: None, poll: Duration::from_secs(3600), policy_asset: None,
	});
	let operator = xonly(&keypair("operator"));
	let params = Arc::new(Params::new(arca_covenant::Chain::new(chain.genesis().unwrap()), operator, BTreeMap::new()));
	let wallet = Arc::new(Wallet::new(store.clone(), finality.clone(), operator, WalletConfig {
		mnemonic: MNEMONIC.into(), fee_multiple: 1, spend_from: SpendFrom::Final, pool_coins: POOL_COINS,
	}).unwrap());
	// No signer listens: nothing here is co-signed.
	let cosigner = Cosigner::new(store.clone(), finality.clone(), params.clone(), SignerClient::new(socket.with_extension("signer")));
	let receives = Receives::new(store.clone(), params, gateway, cosigner, finality, wallet, ReceiveConfig {
		operator_delay: RelativeTime::from_units(1).unwrap(), window_seconds: WINDOW, invoice_expiry_seconds: 900, block_seconds: 60,
		cap_ppm: 100_000, stall_seconds: 3600,
	});

	// One payment held by a send, its preimage posted early and its
	// participation released since; another still open, which a pass asks the
	// node about.
	let (preimage, open) = (random32(), random32());
	let hash = arca_covenant::script::sha256(&preimage);
	for payment_hash in [hash, open] {
		store.insert_receive(&NewReceive {
			payment_hash, asset: [0xaa; 32], amount: 100_000, fee: fee(100_000), invoice: hex(&payment_hash), expires_at: u32::MAX as u64,
			owner_key: random32(), owner_nonce: random32(), exit_delay_units: EXIT_UNITS, landing: None, landing_allowance: None,
			record_formats: vec![],
		}).await.unwrap();
	}
	let (sql, conn) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(conn);
	let round: i64 = sql.query_one("INSERT INTO round (txid, tx, state, fee_asset, fee, created_mtp) VALUES ($1, $2, 'final', $3, 1, $4)
		RETURNING round_id", &[&&random32()[..], &&[0u8][..], &&[0xaau8; 32][..], &(now as i64)]).await.unwrap().get(0);
	let pid = server::lightning::receive::participation_id(&hash);
	sql.execute("INSERT INTO participation (participation_id, unlock_hash, preimage, round_id, state, refund_delay_units)
		VALUES ($1, $2, $3, $4, 'released', 1)", &[&&pid[..], &&random32()[..], &&random32()[..], &round]).await.unwrap();
	assert!(store.accept_receive_held_by_send(&hash, &pid, now + 10_000, now + 20_000).await.unwrap());
	assert!(store.store_receive_preimage(&hash, &preimage).await.unwrap());

	// The pass takes the gate before it calls the node, so it holds the gate
	// from the node's side of the call on, until the call ends.
	let passing = receives.clone();
	let pass = tokio::spawn(async move { passing.pass().await });
	let (call, _) = tokio::time::timeout(Duration::from_secs(10), node.accept()).await.expect("the pass calls the node").unwrap();

	let r = receives.status(&hash).await.unwrap().unwrap();
	assert!(!pass.is_finished(), "the pass must hold the gate throughout the status");
	assert_eq!((r.state, r.preimage, r.early_preimage), (ReceiveState::Claimed, Some(preimage), None),
		"a status must promote the early preimage while the gate is held");
	let mut settled = r.settled;
	for _ in 0..100 {
		if settled {
			break;
		}
		tokio::time::sleep(Duration::from_millis(20)).await;
		settled = receives.status(&hash).await.unwrap().unwrap().settled;
	}
	assert!(settled, "the promoted payment must be resolved in the background");
	assert!(!pass.is_finished(), "the pass must hold the gate until the payment is resolved");

	// The node hangs up: the pass ends, the promoted payment left as it was.
	drop((call, node));
	pass.await.unwrap().unwrap();
	let r = store.receive(&hash).await.unwrap().unwrap();
	assert_eq!((r.state, r.preimage), (ReceiveState::Claimed, Some(preimage)));
	assert_eq!(store.receive(&open).await.unwrap().unwrap().state, ReceiveState::Open);
	let _ = std::fs::remove_file(&socket);
}

/// Where the leaf of a payment into the tree stands on the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leaf {
	OffChain,
	Unspent,
	/// Claimed by its owner, which reveals the preimage.
	Claimed,
	/// Spent with no preimage revealed, as the operator's refund spends it.
	Refunded,
}

/// A pass promotes the early preimage of a released payment only while a
/// preimage is taken: until the timeout and the operator's delay with the
/// leaf off the chain, until the timeout alone once it was seen there. Past
/// that, a claim on the chain still decides the payment, and the payment
/// whose leaf can no longer be claimed is failed back. Needs only
/// `ARCA_TEST_POSTGRES`: the chain is the test's own, and payments held by a
/// send ask no node.
#[tokio::test(flavor = "multi_thread")]
async fn a_pass_promotes_an_early_preimage_only_while_it_is_taken() {
	use ReceiveState::{Accepted, Cancelled, Claimed};
	const VALUE: u64 = 1_000;
	let delay = RelativeTime::from_units(1).unwrap();
	let d = delay.seconds();
	// What the leaf is, how long past its timeout the chain is, and the state
	// a pass leaves the payment in.
	let cases = [
		(Leaf::OffChain, 0, Claimed),
		(Leaf::OffChain, d - 1, Claimed),
		(Leaf::OffChain, d, Accepted),
		(Leaf::Unspent, 0, Claimed),
		(Leaf::Unspent, 1, Accepted),
		(Leaf::Unspent, d - 1, Accepted),
		(Leaf::Unspent, d + 3_601, Accepted),
		(Leaf::Claimed, 1, Claimed),
		(Leaf::Claimed, d + 3_601, Claimed),
		(Leaf::Refunded, 1, Accepted),
		(Leaf::Refunded, d + 3_601, Cancelled),
	];

	let db = TestDb::new().await;
	let store = &db.store;
	let chain = Arc::new(FakeChain::new(true));
	let finality = FinalityService::new(store.clone(), chain.clone(), FinalityConfig::buried_two()).await.unwrap();
	finality.sync().await.unwrap();
	let operator = xonly(&keypair("operator"));
	let params = Arc::new(Params::new(arca_covenant::Chain::new(chain.genesis().unwrap()), operator, BTreeMap::new()));
	let gateway = server::lightning::Gateway::new(&GatewayConfig {
		legs: vec![], bitcoin: None, poll: Duration::from_secs(3600), policy_asset: None,
	});
	let wallet = Arc::new(Wallet::new(store.clone(), finality.clone(), operator, WalletConfig {
		mnemonic: MNEMONIC.into(), fee_multiple: 1, spend_from: SpendFrom::Final, pool_coins: POOL_COINS,
	}).unwrap());
	// No signer listens: nothing here is co-signed.
	let cosigner = Cosigner::new(store.clone(), finality.clone(), params.clone(), SignerClient::new("/nonexistent/arca-signer.sock"));
	let receives = Receives::new(store.clone(), params, gateway, cosigner, finality.clone(), wallet, ReceiveConfig {
		operator_delay: delay, window_seconds: WINDOW, invoice_expiry_seconds: 900, block_seconds: 60, cap_ppm: 100_000, stall_seconds: 3600,
	});

	// Each payment's leaf, made by a final round and released to its owner.
	let (sql, conn) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(conn);
	let asset = [0xaa; 32];
	let round: i64 = sql.query_one("INSERT INTO round (txid, tx, state, fee_asset, fee, created_mtp) VALUES ($1, '\\x00', 'final', $2, 1, 1)
		RETURNING round_id", &[&&random32()[..], &&asset[..]]).await.unwrap().get(0);
	let mut payments = vec![];
	let (mut made, mut spends) = (vec![], vec![]);
	for (i, (at, _, _)) in cases.iter().enumerate() {
		let preimage = random32();
		let hash = arca_covenant::script::sha256(&preimage);
		let (leaf, owner, nonce, spk) = (random32(), random32(), store.issue_nonce().await.unwrap(), random32());
		let pid = server::lightning::receive::participation_id(&hash);
		store.insert_receive(&NewReceive {
			payment_hash: hash, asset, amount: VALUE + 1, fee: 1, invoice: hex(&hash), expires_at: u32::MAX as u64, owner_key: owner,
			owner_nonce: random32(), exit_delay_units: EXIT_UNITS, landing: None, landing_allowance: None, record_formats: vec![],
		}).await.unwrap();
		sql.execute("INSERT INTO arca_script (script_pubkey, kind, leaf_id) VALUES ($1, 'leaf', $2)",
			&[&&spk[..], &&leaf[..]]).await.unwrap();
		sql.execute("INSERT INTO leaf (leaf_id, kind, asset, value, owner_key, script_pubkey, hops, record, state)
			VALUES ($1, 'batch', $2, $3, $4, $5, 0, '\\x00', 'live')",
			&[&&leaf[..], &&asset[..], &(VALUE as i64), &&owner[..], &&spk[..]]).await.unwrap();
		sql.execute("INSERT INTO participation (participation_id, unlock_hash, preimage, round_id, state, refund_delay_units)
			VALUES ($1, $2, $3, $4, 'released', 1)", &[&&pid[..], &&random32()[..], &&random32()[..], &round]).await.unwrap();
		sql.execute("INSERT INTO participation_output (participation_id, idx, kind, asset, value, template, owner_key, owner_nonce,
			exit_delay_units, operator_nonce, leaf_id) VALUES ($1, 0, 'leaf', $2, $3, 'htlc-1', $4, $5, $6, $7, $8)",
			&[&&pid[..], &&asset[..], &(VALUE as i64), &&owner[..], &&random32()[..], &(EXIT_UNITS as i32), &&nonce[..],
				&&leaf[..]]).await.unwrap();

		let mut exit = tx(&format!("exit {}", i));
		let value = AssetAmount { asset: AssetId::from_byte_array(asset), amount: VALUE };
		exit.output = vec![explicit_txout(value, Script::from(spk.to_vec()))];
		let out = OutPoint::new(exit.txid(), 0);
		let mut spend = tx(&format!("spend {}", i));
		spend.input[0].previous_output = out;
		spend.input[0].witness.script_witness = match at {
			Leaf::Claimed => vec![vec![1; 64], preimage.to_vec()],
			_ => vec![vec![1; 64]],
		};
		payments.push((hash, preimage, pid, spk, out, spend.txid()));
		if *at != Leaf::OffChain {
			made.push(exit);
		}
		if matches!(at, Leaf::Claimed | Leaf::Refunded) {
			spends.push(spend);
		}
	}

	// The service sights the leaves itself as it follows the chain.
	chain.mine(101, true, made);
	chain.mine(102, true, spends);
	finality.sync().await.unwrap();
	let now = store.tip_block().await.unwrap().expect("a block followed").median_time;
	for ((at, past, _), (hash, preimage, pid, spk, ..)) in cases.iter().zip(&payments) {
		assert_eq!(store.sightings_of(spk).await.unwrap().len(), (*at != Leaf::OffChain) as usize, "sightings of a leaf {:?}", at);
		assert!(store.accept_receive_held_by_send(hash, pid, (now - past) as u32, now as u32 + 20_000).await.unwrap());
		assert!(store.store_receive_preimage(hash, preimage).await.unwrap());
	}

	receives.pass().await.unwrap();

	for ((at, past, want), (hash, preimage, _, _, out, spender)) in cases.iter().zip(&payments) {
		let what = format!("a leaf {:?}, {} s past its timeout", at, past);
		let r = store.receive(hash).await.unwrap().unwrap();
		assert_eq!(r.state, *want, "{}", what);
		assert_eq!((r.preimage, r.settled), ((*want == Claimed).then_some(*preimage), *want == Claimed), "{}", what);
		assert_eq!(r.early_preimage, (*want == Accepted).then_some(*preimage), "{}", what);
		assert_eq!(r.failed_back, *want == Cancelled, "{}", what);
		// The early preimage and the one a claim reveals are the same: that
		// the chain was asked shows in the spender it recorded.
		let seen = store.outpoint_spender(&out.txid.to_byte_array(), out.vout).await.unwrap();
		let spent = matches!(at, Leaf::Claimed | Leaf::Refunded);
		assert_eq!(seen, spent.then_some(spender.to_byte_array()), "the spender of {}", what);
	}
}
