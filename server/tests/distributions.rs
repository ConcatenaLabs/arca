//! Claim trees against a whole server on an anchored proof-of-stake regtest
//! chain: a payer's distribution of five claims in one round, each leaf owned
//! by the claim key of a key the payer named; holders that find their claims
//! by a lookup proven with their named keys; one holder that takes its claim
//! up (its unroll authorisations, then a transfer to a fresh leaf of its own)
//! and refreshes the coin in its free window; one that hands over its
//! authorisations and stops there; three that do nothing. After the claim
//! batch's expiry, the release, the notice and the sweep, the watcher pays the
//! four claims nobody took up back to the payer's return script, exactly, in
//! one transaction; the holder that took its claim up still holds its coin.
//! Every refusal the server makes of a distribution, a claims lookup and a
//! claim leaf's authorisations is printed verbatim.
//!
//! A distribution with a deadline: its three claim leaves are claim-1; one
//! holder takes its claim up before the deadline, one hands over its
//! authorisations and stops, one does nothing. From the deadline on, the
//! server takes no claim's authorisations and co-signs no take-up; its
//! watcher brings the two leaves nobody took up on the chain by its own
//! authorisations and lapses each to the payer's return script, the fee from
//! the allowance, before any batch expiry and with nothing of the operator's.
//!
//! Needs `SEQUENTIAD_EXEC` and `ARCA_TEST_POSTGRES`.

mod common;

use elements::secp256k1_zkp::Keypair;
use elements::{AssetId, Script, Transaction};
use serde_json::{json, Value};

use arca_covenant::claim::{claim_key, claim_keypair};
use arca_covenant::sign::sign_digest;
use arca_covenant::{Claim, CoinRecord, Distribution, DistributionLapse, LeafId, LeafRecord, MedianTime, RelativeTime, Template, ValidLeaf};

use common::client::{exit_delay, forfeit_sig, hex, new_leaf, random32, rebuild, transfer_body, unhex, Held};
use common::flow::{drive, forfeit_for, held_by, refresh, settle, Coin};
use common::keys::{keypair, xonly};
use common::rounds::{accept_policy, advance_mtp, credited_board, mtp, round_final, status, VALUE};
use common::running::Running;

const HOUR: u32 = 3_600;
const DAY: u32 = 86_400;

/// A distribution's request body and its id: `coins` given up, each attested
/// by its owner over the id, for `claims` of `asset`, returning to `ret`.
fn distribute_body(r: &Running, coins: &[&Held], asset: AssetId, claims: &[Claim], ret: &Script, fees: &[(AssetId, u64)],
	delay: RelativeTime) -> (Value, [u8; 32])
{
	distribute_lapsing(r, coins, asset, claims, ret, fees, delay, None)
}

/// [`distribute_body`] for claims that lapse at `lapse`.
#[allow(clippy::too_many_arguments)]
fn distribute_lapsing(r: &Running, coins: &[&Held], asset: AssetId, claims: &[Claim], ret: &Script, fees: &[(AssetId, u64)],
	delay: RelativeTime, lapse: Option<DistributionLapse>) -> (Value, [u8; 32])
{
	let d = Distribution {
		inputs: coins.iter().map(|h| h.id).collect(), asset, exit_delay: delay, claims: claims.to_vec(), return_script: ret.clone(),
		fees: fees.to_vec(), not_before: None, lapse,
	};
	let id = d.id(&r.chain, &xonly(&r.s));
	common::client::remember_given(id, coins);
	let mut body = json!({
		"inputs": coins.iter().map(|h| json!({"leaf_id": h.id.to_string(), "attestation": hex(sign_digest(&h.key, &id, &random32()).as_ref())}))
			.collect::<Vec<_>>(),
		"asset": asset.to_string(),
		"exit_delay_units": delay.units(),
		"claims": claims.iter().map(|c| json!({"key": hex(&c.named.serialize()), "nonce": hex(&c.nonce), "value": c.value.to_string()}))
			.collect::<Vec<_>>(),
		"return_script": hex(ret.as_bytes()),
		"fees": fees.iter().map(|(a, v)| json!({"asset": a.to_string(), "amount": v.to_string()})).collect::<Vec<_>>(),
	});
	if let Some(l) = lapse {
		body["deadline"] = json!(l.deadline.to_consensus_u32());
		body["lapse_allowance"] = json!(l.allowance.to_string());
		if let Some(v) = l.vest {
			body["vest"] = json!(v.to_consensus_u32());
		}
	}
	(body, id)
}

/// A claims lookup proven by each of `keys`, under one challenge.
fn lookup(r: &Running, keys: &[&Keypair]) -> common::client::Answer {
	let v = r.http.post("challenge", &json!({})).ok();
	let challenge: [u8; 32] = unhex(v["challenge"].as_str().unwrap()).try_into().unwrap();
	let proofs: Vec<Value> = keys.iter().map(|k| {
		let d = server::auth::auth_digest(&r.chain, "claims", &challenge, &xonly(k), &[]);
		json!({"key": hex(&xonly(k).serialize()), "signature": hex(sign_digest(k, &d, &random32()).as_ref())})
	}).collect();
	r.http.post("claims", &json!({"challenge": hex(&challenge), "keys": proofs}))
}

/// A claim leaf as its holder checks it: the leaf the lookup `found` names,
/// rebuilt from the published tree and validated against the round under the
/// claim key of `named` and the claim's nonce.
fn checked(r: &Running, found: &Value, named: &Keypair) -> (ValidLeaf, LeafRecord, Transaction) {
	let nonce: [u8; 32] = unhex(found["nonce"].as_str().unwrap()).try_into().unwrap();
	let tree = rebuild(&r.http.post("tree", &json!({"txid": found["round"], "vout": found["batch_vout"]})).ok());
	let record = tree.record(found["leaf_index"].as_u64().unwrap() as usize);
	assert_eq!(hex(&record.to_bytes().unwrap()), found["record"].as_str().unwrap(), "the lookup serves the published record");
	let round = r.rt.client().raw_transaction(&common::client::txid(found["round"].as_str().unwrap())).unwrap();
	let owner = claim_key(&xonly(named), &nonce).unwrap();
	let valid = record.validate(&round, &accept_policy(r), &owner, &nonce).unwrap();
	(valid, record, round)
}

/// The holder's unroll authorisations for `valid`, signed by `key` at `t`.
fn auths(valid: &ValidLeaf, key: &Keypair, t: MedianTime) -> Vec<(elements::secp256k1_zkp::schnorr::Signature, MedianTime)> {
	valid.branch.nodes.iter().map(|n| (sign_digest(key, &n.unroll_authorisation(t).digest, &random32()), t)).collect()
}

fn auths_body(leaf: &LeafId, a: &[(elements::secp256k1_zkp::schnorr::Signature, MedianTime)]) -> Value {
	json!({"leaf_id": leaf.to_string(), "auths": a.iter().map(|(s, t)| json!({"signature": hex(s.as_ref()), "time": t.to_consensus_u32()}))
		.collect::<Vec<_>>()})
}

fn refused(a: common::client::Answer, code: &str, what: &str) -> String {
	let (c, m) = a.refusal();
	println!("refused, {}: {} {}: {}", what, a.status, c, m);
	assert_eq!(c, code, "{}: {}", what, a.json);
	m
}

#[tokio::test(flavor = "multi_thread")]
async fn a_distribution_pays_its_holders_and_what_nobody_takes_up_goes_back_to_its_payer() {
	// Batches with a sweep, whatever `ARCA_TEST_NO_SWEEP` says: the claim
	// batch's expiry, release and sweep are what pays back what nobody took up.
	let mut r = common::rounds::start_with_sweep().await;
	let x = r.x;
	let payer = keypair("D payer");
	let (b1, tx1) = credited_board(&mut r, &payer, x).await;
	let payer2 = keypair("D payer, second coin");
	let (b2, tx2) = credited_board(&mut r, &payer2, x).await;
	let holders: Vec<Keypair> = (0..5).map(|i| keypair(&format!("D holder {}", i))).collect();
	let claims: Vec<Claim> = holders.iter().map(|h| Claim { named: xonly(h), nonce: random32(), value: 2 * VALUE / 5 }).collect();
	let ret = Script::from([vec![0x00, 0x14], vec![7u8; 20]].concat());
	let (body, id) = distribute_body(&r, &[&b1, &b2], x, &claims, &ret, &[], exit_delay());
	let st = r.http.post("distribute", &body).ok();
	assert_eq!(st["state"], "pending", "{}", st);
	assert_eq!(st["outputs"].as_array().unwrap().len(), 5);
	let ds = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
	println!("before the round: {}", ds);
	assert!(ds["claims"].as_array().unwrap().iter().all(|c| c["state"] == "pending"));
	// A holder finds nothing it can take before the distribution is released:
	// the claim, its state pending, and no record nor preimage.
	let early = lookup(&r, &[&holders[0]]).ok();
	assert_eq!(early["claims"][0]["state"], "pending");
	assert!(early["claims"][0].get("preimage").is_none() && early["claims"][0].get("record").is_none());

	// The round, final; the payer validates a claim leaf and forfeits its coins
	// against it, handing over no authorisation for any claim leaf.
	let built = r.server.rounds.run_round().await.unwrap().unwrap();
	r.produce().await;
	r.bury().await;
	round_final(&r, &built.tx.txid()).await;
	let st = status(&r, &id);
	let txid = st["round"]["txid"].as_str().unwrap().to_string();
	let vout = st["outputs"][0]["batch_vout"].as_u64().unwrap();
	let tree = rebuild(&r.http.post("tree", &json!({"txid": txid, "vout": vout})).ok());
	let round = r.rt.client().raw_transaction(&common::client::txid(&txid)).unwrap();
	let idx0 = st["outputs"][0]["leaf_index"].as_u64().unwrap() as usize;
	let new0 = tree.record(idx0).validate(&round, &accept_policy(&r), &claims[0].owner().unwrap(), &claims[0].nonce).unwrap();
	let mut forfeits = vec![];
	for (k, (coin, tx)) in [(&b1, &tx1), (&b2, &tx2)].iter().enumerate() {
		let old = coin.record.resolve(std::slice::from_ref(*tx), &r.policy()).unwrap();
		let mut sk = st.clone();
		sk["inputs"][0] = st["inputs"][k].clone();
		let f = forfeit_for(&old, &new0, &round, &sk);
		forfeits.push(json!({"leaf_id": coin.id.to_string(), "signature": forfeit_sig(&f, &coin.key)}));
	}
	// With authorisations for a claim leaf: refused, the payer holds no claim key.
	let with = r.http.post("forfeit_leaves", &json!({"participation_id": hex(&id), "forfeits": forfeits,
		"leaves": [common::client::auths_json(&new0, &payer, MedianTime::from_consensus(mtp(&r).to_consensus_u32() - HOUR).unwrap())]}));
	refused(with, "leaf_set", "the payer's forfeit step with authorisations for a claim leaf");
	let done = r.http.post("forfeit_leaves", &json!({"participation_id": hex(&id), "forfeits": forfeits, "leaves": []})).ok();
	assert_eq!(done["state"], "released", "{}", done);
	let ds = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
	println!("released: {}", ds);
	assert!(ds["claims"].as_array().unwrap().iter().all(|c| c["state"] == "open"));
	let expiry = ds["expiry"].as_u64().unwrap() as u32;
	assert_eq!(ds["deadline"].as_u64().unwrap() as u32, expiry - 3 * DAY);

	// The lookup: each holder proves its named key and finds its claim with its
	// record and the preimage. A key with no claim finds nothing; a proof by
	// another key is refused.
	let found = lookup(&r, &[&holders[0], &holders[1]]).ok();
	assert_eq!(found["claims"].as_array().unwrap().len(), 2, "{}", found);
	let none = lookup(&r, &[&keypair("D nobody")]).ok();
	assert!(none["claims"].as_array().unwrap().is_empty());
	let v = r.http.post("challenge", &json!({})).ok();
	let challenge: [u8; 32] = unhex(v["challenge"].as_str().unwrap()).try_into().unwrap();
	let d = server::auth::auth_digest(&r.chain, "claims", &challenge, &xonly(&holders[2]), &[]);
	let forged = r.http.post("claims", &json!({"challenge": hex(&challenge), "keys": [
		{"key": hex(&xonly(&holders[2]).serialize()), "signature": hex(sign_digest(&holders[3], &d, &random32()).as_ref())}]}));
	refused(forged, "unauthenticated", "a claims lookup for holder 2's key signed by holder 3");
	let pick = |k: &Keypair| found["claims"].as_array().unwrap().iter().find(|c| c["key"] == json!(hex(&xonly(k).serialize()))).unwrap().clone();
	let f0 = pick(&holders[0]);
	let f1 = pick(&holders[1]);
	assert_eq!(f0["state"], "open");
	let pre: [u8; 32] = unhex(f0["preimage"].as_str().unwrap()).try_into().unwrap();
	assert_eq!(arca_covenant::script::sha256(&pre), tree.record(idx0).unlock_hash, "the preimage opens the claim leaves");

	// Holder 0 takes its claim up: its authorisations (by the named key: refused;
	// by the claim key: kept), then a transfer to a fresh leaf of its own.
	let (v0, rec0, round0) = checked(&r, &f0, &holders[0]);
	let n0: [u8; 32] = unhex(f0["nonce"].as_str().unwrap()).try_into().unwrap();
	let claim0 = claim_keypair(&holders[0], &n0).unwrap();
	let t = MedianTime::from_consensus(mtp(&r).to_consensus_u32() - HOUR).unwrap();
	let by_named = r.http.post("claim_leaf", &auths_body(&v0.leaf_id, &auths(&v0, &holders[0], t)));
	refused(by_named, "invalid_coin", "a claim leaf's authorisations signed by the named key");
	refused(r.http.post("claim_leaf", &auths_body(&LeafId([9; 32]), &auths(&v0, &claim0, t))), "unknown_leaf",
		"authorisations for a leaf that is no claim");
	let a0 = auths(&v0, &claim0, t);
	let ok = r.http.post("claim_leaf", &auths_body(&v0.leaf_id, &a0)).ok();
	assert_eq!(ok["state"], "open");
	let held0 = Held { key: claim0, nonce: n0, id: v0.leaf_id, record: CoinRecord::Leaf { record: rec0, preimage: pre, auths: a0 } };
	let c0 = held0.record.resolve(std::slice::from_ref(&round0), &r.policy()).unwrap();
	let mine = keypair("D holder 0, its own leaf");
	let (to, to_nonce) = new_leaf(&mine);
	let kept = c0.value - 2_000;
	let done = r.http.post("cosign_transfer", &transfer_body(&[(&held0, c0.clone(), kept)], &[(x, kept - 2_000, to)], xonly(&r.s), r.chain)).ok();
	let new_id: LeafId = done["outputs"][0]["leaf_id"].as_str().unwrap().parse().unwrap();
	let ds = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
	assert_eq!(ds["claims"][f0["index"].as_u64().unwrap() as usize]["state"], "claimed");
	// A second spend of the claim leaf: refused, it is taken up.
	let (again, _) = new_leaf(&keypair("D holder 0, again"));
	refused(r.http.post("cosign_transfer", &transfer_body(&[(&held0, c0, kept)], &[(x, kept - 3_000, again)], xonly(&r.s), r.chain)),
		"double_spend", "a second spend of a claim leaf taken up");

	// Holder 1 hands over its authorisations and goes no further.
	let (v1, _, _) = checked(&r, &f1, &holders[1]);
	let n1: [u8; 32] = unhex(f1["nonce"].as_str().unwrap()).try_into().unwrap();
	let claim1 = claim_keypair(&holders[1], &n1).unwrap();
	let a1 = auths(&v1, &claim1, t);
	assert_eq!(r.http.post("claim_leaf", &auths_body(&v1.leaf_id, &a1)).ok()["state"], "open");
	// The payer, who drew holder 1's nonce and knows its claim key, cannot
	// have the operator co-sign a spend of the leaf: it holds no key of it.
	let held1 = Held { key: payer, nonce: n1, id: v1.leaf_id, record: CoinRecord::Leaf { record: tree.record(f1["leaf_index"].as_u64().unwrap()
		as usize), preimage: pre, auths: a1 } };
	let c1 = held1.record.resolve(std::slice::from_ref(&round0), &r.policy()).unwrap();
	let (to_payer, _) = new_leaf(&keypair("D payer, a leaf of holder 1's claim"));
	refused(r.http.post("cosign_transfer", &transfer_body(&[(&held1, c1.clone(), c1.value - 2_000)], &[(x, c1.value - 4_000, to_payer)],
		xonly(&r.s), r.chain)), "bad_signature", "the payer's spend of holder 1's claim leaf, signed by the payer's key");

	// In holder 0's coin's free window, it is refreshed into a later batch.
	let now = mtp(&r).to_consensus_u32();
	advance_mtp(&r, expiry - 4 * DAY - now).await;
	r.synced().await;
	let coin0 = Coin { held: held_by(&r, &mine, to_nonce, new_id), bases: vec![round0.clone()] };
	let refreshed = refresh(&mut r, &[(&coin0, &keypair("D holder 0, refreshed"))]).await;
	let later = refreshed[0].new.held.id;

	// The claim batch's expiry, its release, the notice, its sweep, final; then
	// the watcher pays back the four claims nobody took up.
	let now = mtp(&r).to_consensus_u32();
	advance_mtp(&r, expiry.saturating_sub(now) + HOUR).await;
	let token = new0.branch.nodes[0].sweep.unwrap().token.into_inner().to_byte_array().to_vec();
	drive(&r, "the release at the claim batch's expiry", 4, |l| common::flow::has(l, "release", &token)).await;
	settle(&r).await;
	advance_mtp(&r, 37 * HOUR).await;
	drive(&r, "the sweep after the notice", 4, |l| common::flow::has(l, "sweep", &token)).await;
	settle(&r).await;
	let mut paid = None;
	for _ in 0..8 {
		r.server.watcher.pass().await.unwrap();
		settle(&r).await;
		let ds = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
		if ds["returns"].as_array().is_some_and(|a| a.first().is_some_and(|x| x["state"] == "final")) {
			paid = Some(ds);
			break;
		}
	}
	let ds = paid.expect("the return is paid and final");
	println!("after the sweep: {}", ds);
	assert_eq!(ds["returned"], json!((4 * (2 * VALUE / 5)).to_string()), "the four claims nobody took up, exactly");
	let ret_txid = ds["returns"][0]["txid"].as_str().unwrap();
	let ret_tx = r.rt.client().raw_transaction(&common::client::txid(ret_txid)).unwrap();
	let to_payer: u64 = ret_tx.output.iter().filter(|o| o.script_pubkey == ret && o.asset.explicit() == Some(x))
		.map(|o| o.value.explicit().unwrap()).sum();
	assert_eq!(to_payer, 4 * (2 * VALUE / 5), "the return script is paid the unclaimed sum in the distribution's asset");
	println!("the return {}: {} vB, {} of X to the payer's script", ret_txid, ret_tx.vsize(), to_payer);
	for (k, c) in ds["claims"].as_array().unwrap().iter().enumerate() {
		let want = if c["key"] == json!(hex(&xonly(&holders[0]).serialize())) { "claimed" } else { "returned" };
		assert_eq!(c["state"], want, "claim {}", k);
	}
	// The holder that took its claim up still holds its coin, live, in the
	// later batch.
	let row = r.server.store.leaf(&later.0).await.unwrap().unwrap();
	assert_eq!(row.state, server::store::LeafState::Live, "holder 0's refreshed coin");
	// Nothing more is paid at a later pass.
	r.server.watcher.pass().await.unwrap();
	settle(&r).await;
	let ds2 = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
	assert_eq!(ds2["returns"].as_array().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn claims_nobody_takes_up_lapse_to_the_payer_after_the_deadline() {
	let mut r = common::rounds::start().await;
	let x = r.x;
	let payer = keypair("DL payer");
	let (b1, tx1) = credited_board(&mut r, &payer, x).await;
	let holders: Vec<Keypair> = (0..3).map(|i| keypair(&format!("DL holder {}", i))).collect();
	let value = VALUE / 3;
	let claims: Vec<Claim> = holders.iter().map(|h| Claim { named: xonly(h), nonce: random32(), value }).collect();
	let fee = VALUE - 3 * value;
	let ret = Script::from([vec![0x00, 0x14], vec![9u8; 20]].concat());
	let deadline = MedianTime::from_consensus(mtp(&r).to_consensus_u32() + 8 * DAY).unwrap();
	let allowance = 20_000;
	let lapse = DistributionLapse { deadline, allowance, vest: None };
	// Refused: a deadline sooner than a week, an allowance as large as a
	// claim, a deadline without an allowance.
	let soon = DistributionLapse { deadline: MedianTime::from_consensus(mtp(&r).to_consensus_u32() + 2 * DAY).unwrap(), allowance, vest: None };
	let (body, _) = distribute_lapsing(&r, &[&b1], x, &claims, &ret, &[(x, fee)], exit_delay(), Some(soon));
	refused(r.http.post("distribute", &body), "out_of_bounds", "a deadline two days ahead");
	let (body, _) = distribute_lapsing(&r, &[&b1], x, &claims, &ret, &[(x, fee)], exit_delay(),
		Some(DistributionLapse { deadline, allowance: value, vest: None }));
	refused(r.http.post("distribute", &body), "malformed", "an allowance as large as a claim");
	let (mut body, _) = distribute_lapsing(&r, &[&b1], x, &claims, &ret, &[(x, fee)], exit_delay(), Some(lapse));
	body.as_object_mut().unwrap().remove("lapse_allowance");
	refused(r.http.post("distribute", &body), "malformed", "a deadline without an allowance");
	let (body, id) = distribute_lapsing(&r, &[&b1], x, &claims, &ret, &[(x, fee)], exit_delay(), Some(lapse));
	let st = r.http.post("distribute", &body).ok();
	assert_eq!(st["state"], "pending", "{}", st);

	// The round, final; the payer forfeits its coin.
	let built = r.server.rounds.run_round().await.unwrap().unwrap();
	r.produce().await;
	r.bury().await;
	round_final(&r, &built.tx.txid()).await;
	let st = status(&r, &id);
	let txid = st["round"]["txid"].as_str().unwrap().to_string();
	let vout = st["outputs"][0]["batch_vout"].as_u64().unwrap();
	let tree = rebuild(&r.http.post("tree", &json!({"txid": txid, "vout": vout})).ok());
	let round = r.rt.client().raw_transaction(&common::client::txid(&txid)).unwrap();
	let idx0 = st["outputs"][0]["leaf_index"].as_u64().unwrap() as usize;
	let rec = tree.record(idx0);
	assert_eq!(rec.template, Template::Claim1, "a lapsing distribution's claim leaves are claim-1");
	assert_eq!(rec.claim, Some(arca_covenant::Lapse { deadline, allowance, return_script: ret.clone(), vest: None }));
	let new0 = rec.validate(&round, &accept_policy(&r), &claims[0].owner().unwrap(), &claims[0].nonce).unwrap();
	let old = b1.record.resolve(std::slice::from_ref(&tx1), &r.policy()).unwrap();
	let f = forfeit_for(&old, &new0, &round, &st);
	let done = r.http.post("forfeit_leaves", &json!({"participation_id": hex(&id), "forfeits": [
		{"leaf_id": b1.id.to_string(), "signature": forfeit_sig(&f, &b1.key)}], "leaves": []})).ok();
	assert_eq!(done["state"], "released", "{}", done);
	let ds = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
	println!("released: {}", ds);
	assert_eq!(ds["lapse_deadline"], json!(deadline.to_consensus_u32()));
	assert_eq!(ds["deadline"], json!(deadline.to_consensus_u32()), "the take-up deadline is the lapse's, before the exit deadline");
	assert_eq!(ds["lapse_allowance"], json!(allowance.to_string()));

	// Holder 0 takes its claim up; holder 1 hands over its authorisations.
	let found = lookup(&r, &[&holders[0], &holders[1], &holders[2]]).ok();
	let pick = |k: &Keypair| found["claims"].as_array().unwrap().iter().find(|c| c["key"] == json!(hex(&xonly(k).serialize()))).unwrap().clone();
	let (f0, f1, f2) = (pick(&holders[0]), pick(&holders[1]), pick(&holders[2]));
	assert_eq!(f0["lapse_deadline"], json!(deadline.to_consensus_u32()));
	let pre: [u8; 32] = unhex(f0["preimage"].as_str().unwrap()).try_into().unwrap();
	let t = MedianTime::from_consensus(mtp(&r).to_consensus_u32() - HOUR).unwrap();
	let (v0, rec0, round0) = checked(&r, &f0, &holders[0]);
	let n0: [u8; 32] = unhex(f0["nonce"].as_str().unwrap()).try_into().unwrap();
	let claim0 = claim_keypair(&holders[0], &n0).unwrap();
	let a0 = auths(&v0, &claim0, t);
	assert_eq!(r.http.post("claim_leaf", &auths_body(&v0.leaf_id, &a0)).ok()["state"], "open");
	let held0 = Held { key: claim0, nonce: n0, id: v0.leaf_id, record: CoinRecord::Leaf { record: rec0, preimage: pre, auths: a0 } };
	let c0 = held0.record.resolve(std::slice::from_ref(&round0), &r.policy()).unwrap();
	let (to, _) = new_leaf(&keypair("DL holder 0, its own leaf"));
	let kept = c0.value - 2_000;
	r.http.post("cosign_transfer", &transfer_body(&[(&held0, c0, kept)], &[(x, kept - 2_000, to)], xonly(&r.s), r.chain)).ok();
	let (v1, rec1, _) = checked(&r, &f1, &holders[1]);
	let n1: [u8; 32] = unhex(f1["nonce"].as_str().unwrap()).try_into().unwrap();
	let claim1 = claim_keypair(&holders[1], &n1).unwrap();
	let a1 = auths(&v1, &claim1, t);
	assert_eq!(r.http.post("claim_leaf", &auths_body(&v1.leaf_id, &a1)).ok()["state"], "open");
	let held1 = Held { key: claim1, nonce: n1, id: v1.leaf_id, record: CoinRecord::Leaf { record: rec1, preimage: pre, auths: a1 } };

	// Holder 2 checks its claim and signs its authorisations, then hands them
	// over too late: the deadline passes, and the server takes no
	// authorisations and co-signs no take-up.
	let (v2, _, _) = checked(&r, &f2, &holders[2]);
	let n2: [u8; 32] = unhex(f2["nonce"].as_str().unwrap()).try_into().unwrap();
	let claim2 = claim_keypair(&holders[2], &n2).unwrap();
	let a2 = auths(&v2, &claim2, t);
	advance_mtp(&r, 8 * DAY + HOUR).await;
	r.synced().await;
	refused(r.http.post("claim_leaf", &auths_body(&v2.leaf_id, &a2)), "lapsed", "a claim leaf's authorisations after its deadline");
	let c1 = held1.record.resolve(std::slice::from_ref(&round0), &r.policy()).unwrap();
	let (to1, _) = new_leaf(&keypair("DL holder 1, too late"));
	refused(r.http.post("cosign_transfer", &transfer_body(&[(&held1, c1.clone(), c1.value - 2_000)], &[(x, c1.value - 4_000, to1)],
		xonly(&r.s), r.chain)), "lapsed", "a take-up of a claim leaf after its deadline");
	let ds = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
	let states: Vec<&str> = ds["claims"].as_array().unwrap().iter().map(|c| c["state"].as_str().unwrap()).collect();
	println!("past the deadline: {:?}", states);

	// The watcher brings the two leaves on the chain and, once each has
	// waited its exit delay, lapses it.
	let mut lapsed = None;
	for pass in 0..40 {
		r.server.watcher.pass().await.unwrap();
		settle(&r).await;
		if pass % 4 == 3 {
			advance_mtp(&r, 12 * HOUR).await;
		}
		let ds = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
		let n = ds["claims"].as_array().unwrap().iter().filter(|c| c["state"] == "lapsed").count();
		if n == 2 {
			lapsed = Some(ds);
			break;
		}
	}
	let ds = lapsed.expect("both unclaimed leaves lapse");
	println!("lapsed: {}", ds);
	settle(&r).await;
	let mut back = 0u64;
	for c in ds["claims"].as_array().unwrap() {
		let want = if c["key"] == json!(hex(&xonly(&holders[0]).serialize())) { "claimed" } else { "lapsed" };
		assert_eq!(c["state"], want);
		if let Some(t) = c["lapsed_in"].as_str() {
			let tx = r.rt.client().raw_transaction(&common::client::txid(t)).unwrap();
			assert!(r.rt.client().confirmations(&tx.txid()).unwrap() >= 1, "the lapse confirmed");
			let paid: u64 = tx.output.iter().filter(|o| o.script_pubkey == ret && o.asset.explicit() == Some(x))
				.map(|o| o.value.explicit().unwrap()).sum();
			assert!(paid >= value - allowance && paid <= value, "the lapse pays the return script the claim less at most the allowance");
			println!("lapse {}: {} vB, {} of X to the payer's script, {} inputs", t, tx.vsize(), paid, tx.input.len());
			back += paid;
		}
	}
	assert!(back >= 2 * (value - allowance));
	assert!(ds["returns"].as_array().unwrap().is_empty(), "nothing is paid from the operator's coins");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_distribution_is_refused_for_what_it_breaks() {
	// Batches with a sweep, whatever `ARCA_TEST_NO_SWEEP` says: a vesting
	// distribution is refused there (and taken by [`start_no_sweep`]'s operator).
	let mut r = common::rounds::start_with_sweep().await;
	let (x, y) = (r.x, r.y);
	let payer = keypair("DR payer");
	let (b1, _) = credited_board(&mut r, &payer, x).await;
	let h: Vec<Keypair> = (0..3).map(|i| keypair(&format!("DR holder {}", i))).collect();
	let ret = Script::from([vec![0x00, 0x14], vec![5u8; 20]].concat());
	let claim = |k: &Keypair, v: u64| Claim { named: xonly(k), nonce: random32(), value: v };
	let good = vec![claim(&h[0], VALUE / 2), claim(&h[1], VALUE / 2)];
	let try_ = |r: &Running, claims: &[Claim], ret: &Script, fees: &[(AssetId, u64)], delay: RelativeTime, code: &str, what: &str| {
		let (body, _) = distribute_body(r, &[&b1], x, claims, ret, fees, delay);
		refused(r.http.post("distribute", &body), code, what)
	};
	try_(&r, &[claim(&h[0], VALUE / 2), Claim { nonce: random32(), ..claim(&h[0], VALUE / 2) }], &ret, &[], exit_delay(), "malformed",
		"one key named twice");
	try_(&r, &[claim(&h[0], VALUE / 2), claim(&h[1], VALUE / 2 - 1)], &ret, &[], exit_delay(), "unbalanced",
		"claims one atom short of the coins");
	try_(&r, &[claim(&h[0], VALUE - 10), claim(&h[1], 10)], &ret, &[], exit_delay(), "out_of_bounds", "a claim below the smallest leaf");
	try_(&r, &good, &ret, &[], RelativeTime::from_units(400).unwrap(), "out_of_bounds", "an exit delay above the operator's");
	try_(&r, &[claim(&h[0], VALUE / 2), claim(&h[1], VALUE / 2 - 100)], &ret, &[(y, 100)], exit_delay(), "out_of_bounds",
		"a fee in another asset");
	let board_spk = match &b1.record {
		CoinRecord::Board(b) => b.policy().script_pubkey(),
		_ => unreachable!(),
	};
	try_(&r, &good, &board_spk, &[], exit_delay(), "script_reused", "a return script that is an Arca script");
	try_(&r, &good, &Script::new(), &[], exit_delay(), "malformed", "no return script");
	// A vesting distribution, from an operator whose batches have a sweep.
	let at = |d: u32| MedianTime::from_consensus(mtp(&r).to_consensus_u32() + d).unwrap();
	let (body, _) = distribute_lapsing(&r, &[&b1], x, &good, &ret, &[], exit_delay(),
		Some(DistributionLapse { deadline: at(20 * DAY), allowance: 20_000, vest: Some(at(5 * DAY)) }));
	refused(r.http.post("distribute", &body), "out_of_bounds", "a vesting distribution where batches have a sweep");
	try_(&r, &good, &Script::from(vec![0x6a, 0x01, 0x07]), &[], exit_delay(), "out_of_bounds", "a return script that is no standard address");
	// An attestation by another key.
	let (mut body, _) = distribute_body(&r, &[&b1], x, &good, &ret, &[], exit_delay());
	body["inputs"][0]["attestation"] = json!(hex(sign_digest(&h[2], &[1; 32], &random32()).as_ref()));
	refused(r.http.post("distribute", &body), "bad_attestation", "an attestation by another key");
	// An asset the operator does not serve.
	let other = AssetId::from_slice(&[0x42; 32]).unwrap();
	let (mut body, _) = distribute_body(&r, &[&b1], x, &good, &ret, &[], exit_delay());
	body["asset"] = json!(other.to_string());
	refused(r.http.post("distribute", &body), "out_of_bounds", "an asset the operator does not serve");
	// A claim whose claim key is taken: the same key and nonce in a second
	// distribution, once the first holds it.
	let (body, _) = distribute_body(&r, &[&b1], x, &good, &ret, &[], exit_delay());
	assert_eq!(r.http.post("distribute", &body).ok()["state"], "pending");
	let (b2, _) = credited_board(&mut r, &keypair("DR payer 2"), x).await;
	let (body, _) = distribute_body(&r, &[&b2], x, &good, &ret, &[], exit_delay());
	refused(r.http.post("distribute", &body), "key_reused", "a claim key a pending distribution wants already");
	// Authorisations for a claim leaf whose distribution is not released.
	let built = r.server.rounds.run_round().await.unwrap().unwrap();
	r.produce().await;
	r.bury().await;
	round_final(&r, &built.tx.txid()).await;
	let found = lookup(&r, &[&h[0]]).ok();
	assert_eq!(found["claims"][0]["state"], "pending", "the forfeits are not in: {}", found);
	let ds = r.http.post("distribution_status", &json!({"distribution_id": found["claims"][0]["distribution_id"]})).ok();
	let leaf: LeafId = ds["claims"][0]["leaf_id"].as_str().unwrap().parse().unwrap();
	refused(r.http.post("claim_leaf", &json!({"leaf_id": leaf.to_string(), "auths": []})), "not_live",
		"authorisations for a claim leaf before its distribution is released");
	refused(lookup(&r, &[]), "malformed", "a lookup naming no key");
}

/// A server building batches without a sweep, its wallet funded and final.
async fn start_no_sweep() -> Running {
	let mut r = Running::start_plain(|c, _| {
		c.batches.no_sweep = true;
		c.batches.holder_batches = Some(0);
	}).await;
	let x = r.x;
	r.fund_wallet_in(x, 50_000_000).await;
	r.fund_wallet_in(x, 50_000_000).await;
	r.produce().await;
	r.bury().await;
	r.synced().await;
	r
}

#[tokio::test(flavor = "multi_thread")]
async fn vesting_claims_move_only_after_their_vest_time() {
	let mut r = start_no_sweep().await;
	let x = r.x;
	let payer = keypair("VS payer");
	let (b1, tx1) = credited_board(&mut r, &payer, x).await;
	let holders: Vec<Keypair> = (0..3).map(|i| keypair(&format!("VS holder {}", i))).collect();
	let value = VALUE / 3;
	let claims: Vec<Claim> = holders.iter().map(|h| Claim { named: xonly(h), nonce: random32(), value }).collect();
	let fee = VALUE - 3 * value;
	let ret = Script::from([vec![0x00, 0x14], vec![7u8; 20]].concat());
	let now = mtp(&r).to_consensus_u32();
	let at = |t: u32| MedianTime::from_consensus(t).unwrap();
	let (vest, deadline) = (at(now + 2 * DAY), at(now + 10 * DAY));
	let allowance = 20_000;
	let lapse = DistributionLapse { deadline, allowance, vest: Some(vest) };
	let try_lapse = |l: DistributionLapse| distribute_lapsing(&r, &[&b1], x, &claims, &ret, &[(x, fee)], exit_delay(), Some(l)).0;

	// Refused: a vest time passed, a deadline less than a week after the
	// vest time, a vest time at the deadline, a vest time without a deadline.
	refused(r.http.post("distribute", &try_lapse(DistributionLapse { vest: Some(at(now - HOUR)), ..lapse })), "out_of_bounds",
		"a vest time that has passed");
	refused(r.http.post("distribute", &try_lapse(DistributionLapse { deadline: at(now + 8 * DAY), ..lapse })), "out_of_bounds",
		"a deadline six days after the vest time");
	refused(r.http.post("distribute", &try_lapse(DistributionLapse { vest: Some(deadline), ..lapse })), "malformed",
		"a vest time at the deadline");
	let mut body = try_lapse(lapse);
	body.as_object_mut().unwrap().remove("deadline");
	body.as_object_mut().unwrap().remove("lapse_allowance");
	refused(r.http.post("distribute", &body), "malformed", "a vest time without a deadline");
	let (body, id) = distribute_lapsing(&r, &[&b1], x, &claims, &ret, &[(x, fee)], exit_delay(), Some(lapse));
	assert_eq!(r.http.post("distribute", &body).ok()["state"], "pending");

	// An ordinary refresh in the same round: its leaf rests in another batch.
	let (b2, tx2) = credited_board(&mut r, &keypair("VS refresher"), x).await;
	let (w, _) = common::client::want_leaf(&keypair("VS refresher, new"), x, VALUE);
	let (pbody, pid) = common::client::participation_body(&[&b2], &[w], &[], None, xonly(&r.s), r.chain);
	assert_eq!(r.http.post("submit_participation", &pbody).ok()["state"], "pending");

	// The round: two batch outputs, the vest-1 leaves alone in theirs.
	let built = r.server.rounds.run_round().await.unwrap().unwrap();
	r.produce().await;
	r.bury().await;
	round_final(&r, &built.tx.txid()).await;
	let st = status(&r, &id);
	let txid = st["round"]["txid"].as_str().unwrap().to_string();
	let vout = st["outputs"][0]["batch_vout"].as_u64().unwrap();
	let pst = status(&r, &pid);
	assert_ne!(pst["outputs"][0]["batch_vout"].as_u64().unwrap(), vout, "the refresh's leaf is in another batch");
	let tree = rebuild(&r.http.post("tree", &json!({"txid": txid, "vout": vout})).ok());
	assert_eq!(tree.leaves().len(), 3, "the vest batch holds the three claims only");
	let round = r.rt.client().raw_transaction(&common::client::txid(&txid)).unwrap();
	println!("the round: {} vB, {} outputs", round.vsize(), round.output.len());
	let rec = tree.record(st["outputs"][0]["leaf_index"].as_u64().unwrap() as usize);
	assert_eq!(rec.template, Template::Vest1, "a vesting distribution's claim leaves are vest-1");
	assert_eq!(rec.claim, Some(arca_covenant::Lapse { deadline, allowance, return_script: ret.clone(), vest: Some(vest) }));
	let new0 = rec.validate(&round, &accept_policy(&r), &claims[0].owner().unwrap(), &claims[0].nonce).unwrap();
	let old = b1.record.resolve(std::slice::from_ref(&tx1), &r.policy()).unwrap();
	let f = forfeit_for(&old, &new0, &round, &st);
	let done = r.http.post("forfeit_leaves", &json!({"participation_id": hex(&id), "forfeits": [
		{"leaf_id": b1.id.to_string(), "signature": forfeit_sig(&f, &b1.key)}], "leaves": []})).ok();
	assert_eq!(done["state"], "released", "{}", done);
	let _ = tx2;
	let ds = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
	assert_eq!(ds["vest"], json!(vest.to_consensus_u32()));
	assert!(ds["claims"].as_array().unwrap().iter().all(|c| c["state"] == "vesting"), "{}", ds);

	// Before V: holder 0 hands its authorisations over, and its take-up is
	// refused.
	let found = lookup(&r, &[&holders[0], &holders[1], &holders[2]]).ok();
	let pick = |k: &Keypair| found["claims"].as_array().unwrap().iter().find(|c| c["key"] == json!(hex(&xonly(k).serialize()))).unwrap().clone();
	let f0 = pick(&holders[0]);
	assert_eq!(f0["vest"], json!(vest.to_consensus_u32()));
	assert_eq!(f0["state"], "vesting");
	let pre: [u8; 32] = unhex(f0["preimage"].as_str().unwrap()).try_into().unwrap();
	let t = MedianTime::from_consensus(mtp(&r).to_consensus_u32() - HOUR).unwrap();
	let (v0, rec0, round0) = checked(&r, &f0, &holders[0]);
	let n0: [u8; 32] = unhex(f0["nonce"].as_str().unwrap()).try_into().unwrap();
	let claim0 = claim_keypair(&holders[0], &n0).unwrap();
	let a0 = auths(&v0, &claim0, t);
	r.http.post("claim_leaf", &auths_body(&v0.leaf_id, &a0)).ok();
	let held0 = Held { key: claim0, nonce: n0, id: v0.leaf_id, record: CoinRecord::Leaf { record: rec0, preimage: pre, auths: a0 } };
	let c0 = held0.record.resolve(std::slice::from_ref(&round0), &r.policy()).unwrap();
	let (to, _) = new_leaf(&keypair("VS holder 0, its own leaf"));
	let kept = c0.value - 2_000;
	refused(r.http.post("cosign_transfer", &transfer_body(&[(&held0, c0.clone(), kept)], &[(x, kept - 2_000, to)], xonly(&r.s), r.chain)),
		"vesting", "a take-up of a vest-1 leaf before its vest time");

	// After V: the same take-up is co-signed.
	advance_mtp(&r, 2 * DAY + HOUR).await;
	r.synced().await;
	let c0 = held0.record.resolve(std::slice::from_ref(&round0), &r.policy()).unwrap();
	let (to, _) = new_leaf(&keypair("VS holder 0, after V"));
	let leaf0 = c0.leaf.clone();
	let plan = arca_covenant::transfer::TransferPlan { locks: vec![], checkpoint_exit: false, inputs: vec![(c0.clone(), kept)],
		outputs: vec![arca_covenant::ExplicitOutput::new(x, kept - 2_000, to.policy(xonly(&r.s), r.chain).script_pubkey())] };
	let ok = r.http.post("cosign_transfer", &transfer_body(&[(&held0, c0, kept)], &[(x, kept - 2_000, to)], xonly(&r.s), r.chain)).ok();
	// The operator's checkpoint signature is over the vest-1 message, K ‖ V.
	let cp: [u8; 64] = unhex(ok["signatures"][0]["checkpoint"].as_str().unwrap()).try_into().unwrap();
	let cp = elements::secp256k1_zkp::schnorr::Signature::from_slice(&cp).unwrap();
	assert_eq!(leaf0.vest(), Some(vest));
	assert!(arca_covenant::sign::verify_digest(&cp, &plan.checkpoint_message(0).unwrap().digest, &xonly(&r.s)),
		"the operator signs the checkpoint over K || V");
	println!("take-up after V: co-signed, transfer {}", ok["transfer_id"]);
	let ds = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
	let states: Vec<&str> = ds["claims"].as_array().unwrap().iter().map(|c| c["state"].as_str().unwrap()).collect();
	println!("after V: {:?}", states);
	assert!(!states.contains(&"vesting"), "nothing is vesting after V");

	// After D: the two claims nobody took up lapse to the payer.
	advance_mtp(&r, 8 * DAY + HOUR).await;
	r.synced().await;
	let mut lapsed = None;
	for pass in 0..40 {
		r.server.watcher.pass().await.unwrap();
		settle(&r).await;
		if pass % 4 == 3 {
			advance_mtp(&r, 12 * HOUR).await;
		}
		let ds = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
		if ds["claims"].as_array().unwrap().iter().filter(|c| c["state"] == "lapsed").count() == 2 {
			lapsed = Some(ds);
			break;
		}
	}
	let ds = lapsed.expect("both unclaimed vest-1 leaves lapse");
	for c in ds["claims"].as_array().unwrap() {
		if let Some(t) = c["lapsed_in"].as_str() {
			let tx = r.rt.client().raw_transaction(&common::client::txid(t)).unwrap();
			let paid: u64 = tx.output.iter().filter(|o| o.script_pubkey == ret && o.asset.explicit() == Some(x))
				.map(|o| o.value.explicit().unwrap()).sum();
			assert!(paid >= value - allowance && paid <= value);
			println!("lapse {}: {} vB, {} of X to the payer's script", t, tx.vsize(), paid);
		}
	}
}

/// arca#508. A distribution with a deadline from a batch without a sweep:
/// holder 0 takes its claim up out of round and goes away; holders 1 and 2
/// never take theirs. After the deadline the two untaken leaves lapse to the
/// payer. Past the batch's service horizon the collection follows holder 0's
/// claim leaf to the coin it took, which lands on the chain under its own
/// key, final, through the claim leaf, its checkpoint and its reassignment;
/// nothing of the lapsed leaves is touched again.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_taken_up_from_a_batch_without_a_sweep_lands_at_the_horizon() {
	let mut r = Running::start_with(|c, y| {
		c.assets.push(server::server::AssetSection::new(y, common::running::MIN_LEAF));
		c.batches.no_sweep = true;
		c.batches.holder_batches = Some(0);
		c.batches.collect_after_seconds = Some(20 * DAY);
	}).await;
	for _ in 0..2 {
		let x = r.x;
		r.fund_wallet_in(x, 50_000_000).await;
	}
	r.produce().await;
	r.bury().await;
	r.synced().await;
	let x = r.x;
	let payer = keypair("NS payer");
	let (b1, tx1) = credited_board(&mut r, &payer, x).await;
	let holders: Vec<Keypair> = (0..3).map(|i| keypair(&format!("NS holder {}", i))).collect();
	let value = VALUE / 3;
	let claims: Vec<Claim> = holders.iter().map(|h| Claim { named: xonly(h), nonce: random32(), value }).collect();
	let fee = VALUE - 3 * value;
	let ret = Script::from([vec![0x00, 0x14], vec![9u8; 20]].concat());
	let deadline = MedianTime::from_consensus(mtp(&r).to_consensus_u32() + 8 * DAY).unwrap();
	let allowance = 20_000;
	let lapse = DistributionLapse { deadline, allowance, vest: None };
	let (body, id) = distribute_lapsing(&r, &[&b1], x, &claims, &ret, &[(x, fee)], exit_delay(), Some(lapse));
	assert_eq!(r.http.post("distribute", &body).ok()["state"], "pending");
	let built = r.server.rounds.run_round().await.unwrap().unwrap();
	assert!(built.broadcast.starts_with("held"), "a round giving up a coin without a sweep is held: {}", built.broadcast);
	r.produce().await;
	r.bury().await;
	round_final(&r, &built.tx.txid()).await;
	let st = status(&r, &id);
	let txid = st["round"]["txid"].as_str().unwrap().to_string();
	let vout = st["outputs"][0]["batch_vout"].as_u64().unwrap();
	let tree = rebuild(&r.http.post("tree", &json!({"txid": txid, "vout": vout})).ok());
	let round = r.rt.client().raw_transaction(&common::client::txid(&txid)).unwrap();
	let rec = tree.record(st["outputs"][0]["leaf_index"].as_u64().unwrap() as usize);
	assert!(!rec.schedule.expires(), "a batch without a sweep");
	let new0 = rec.validate(&round, &accept_policy(&r), &claims[0].owner().unwrap(), &claims[0].nonce).unwrap();
	let old = b1.record.resolve(std::slice::from_ref(&tx1), &r.policy()).unwrap();
	let f = forfeit_for(&old, &new0, &round, &st);
	let done = r.http.post("forfeit_leaves", &json!({"participation_id": hex(&id), "forfeits": [
		{"leaf_id": b1.id.to_string(), "signature": forfeit_sig(&f, &b1.key)}], "leaves": []})).ok();
	assert_eq!(done["state"], "released", "{}", done);

	// Holder 0 takes its claim up, out of round, then goes away.
	let found = lookup(&r, &[&holders[0], &holders[1], &holders[2]]).ok();
	let f0 = found["claims"].as_array().unwrap().iter().find(|c| c["key"] == json!(hex(&xonly(&holders[0]).serialize()))).unwrap().clone();
	let pre: [u8; 32] = unhex(f0["preimage"].as_str().unwrap()).try_into().unwrap();
	let t = MedianTime::from_consensus(mtp(&r).to_consensus_u32() - HOUR).unwrap();
	let (v0, rec0, round0) = checked(&r, &f0, &holders[0]);
	let n0: [u8; 32] = unhex(f0["nonce"].as_str().unwrap()).try_into().unwrap();
	let claim0 = claim_keypair(&holders[0], &n0).unwrap();
	let a0 = auths(&v0, &claim0, t);
	assert_eq!(r.http.post("claim_leaf", &auths_body(&v0.leaf_id, &a0)).ok()["state"], "open");
	let held0 = Held { key: claim0, nonce: n0, id: v0.leaf_id, record: CoinRecord::Leaf { record: rec0, preimage: pre, auths: a0 } };
	let c0 = held0.record.resolve(std::slice::from_ref(&round0), &r.policy()).unwrap();
	let own = keypair("NS holder 0, its own leaf");
	let (to, to_nonce) = new_leaf(&own);
	let kept = c0.value - 2_000;
	let up = r.http.post("cosign_transfer", &transfer_body(&[(&held0, c0, kept)], &[(x, kept - 2_000, to)], xonly(&r.s), r.chain)).ok();
	let up_record = CoinRecord::from_bytes(&unhex(up["outputs"][0]["record"].as_str().unwrap())).unwrap();
	let up_valid = up_record.validate(std::slice::from_ref(&round0), &r.policy(), &xonly(&own), &to_nonce).unwrap();
	let up_spk = r.server.store.leaf(&up_valid.id.0).await.unwrap().unwrap().script_pubkey;
	println!("holder 0 took its claim up out of round: coin {} of {}", up_valid.id, up_valid.value);

	// The deadline passes: the two untaken leaves lapse to the payer.
	advance_mtp(&r, 8 * DAY + HOUR).await;
	r.synced().await;
	let mut lapsed = false;
	for pass in 0..40 {
		r.server.watcher.pass().await.unwrap();
		settle(&r).await;
		if pass % 4 == 3 {
			advance_mtp(&r, 12 * HOUR).await;
		}
		let ds = r.http.post("distribution_status", &json!({"distribution_id": hex(&id)})).ok();
		if ds["claims"].as_array().unwrap().iter().filter(|c| c["state"] == "lapsed").count() == 2 {
			lapsed = true;
			break;
		}
	}
	assert!(lapsed, "both untaken leaves lapse");
	let lapses_before = common::flow::log(&r).await.iter().filter(|w| w.kind == "lapse").count();

	// Past the horizon, holder 0's coin lands under its own key.
	let row = r.server.store.round_by_txid(&elements::hashes::Hash::to_byte_array(round.txid())).await.unwrap().unwrap();
	let b = r.server.store.batches(row.round_id).await.unwrap().remove(0);
	let horizon = b.collect_mtp.expect("a batch without a sweep");
	let now = mtp(&r).to_consensus_u32();
	if now < horizon + HOUR {
		advance_mtp(&r, horizon + HOUR - now).await;
	}
	let mut landed = None;
	for pass in 0..40 {
		r.server.watcher.pass().await.unwrap();
		settle(&r).await;
		if pass % 4 == 3 {
			advance_mtp(&r, 12 * HOUR).await;
		}
		if let Some((t, v)) = r.server.store.sightings_of(&up_spk).await.unwrap().first().copied() {
			let txid = elements::Txid::from_raw_hash(elements::hashes::Hash::from_byte_array(t));
			if r.server.finality.status(&txid).await.unwrap().is_final() {
				landed = Some((txid, v));
				break;
			}
		}
	}
	for w in common::flow::log(&r).await {
		println!("  watcher: {} {}", w.kind, w.detail.chars().take(110).collect::<String>());
	}
	let (txid, v) = landed.expect("holder 0's taken-up coin lands on the chain");
	let tx = r.rt.client().raw_transaction(&txid).unwrap();
	let out = &tx.output[v as usize];
	println!("holder 0's coin on the chain at {}:{} ({} vB), {} of X under its own leaf script, final", txid, v, tx.vsize(),
		out.value.explicit().unwrap());
	assert_eq!(out.script_pubkey.as_bytes(), &up_spk[..]);
	let lapses_after = common::flow::log(&r).await.iter().filter(|w| w.kind == "lapse").count();
	assert_eq!(lapses_before, lapses_after, "the lapsed leaves are not touched again");
}
