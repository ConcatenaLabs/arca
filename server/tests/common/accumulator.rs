//! Refreshes into accumulator batches without a sweep as wallets run them:
//! each owner validates its new slot (or leaf) from the published batch,
//! hands over its forfeit and authorisations, and may release its old slot.
//! For the tests of accumulator batches and of the watcher's passes over
//! them.

use elements::Transaction;
use serde_json::json;

use arca_covenant::accumulator::AccumulatorRelease;
use arca_covenant::sign::sign_digest;
use arca_covenant::{Batch, Forfeit, RelativeTime, ValidAccumulatorLeaf, ValidLeaf, ValidOrigin, WalletPolicy};

use super::client::{auths_json, exit_auth_json, forfeit_sig, hex, participation_body, random32, rebuild_batch, two_hours_ago, want_leaf};
use super::flow::{held_by, Coin};
use super::keys::{keypair, xonly};
use super::rounds::{created, mtp, round_final, status};
use super::running::Running;

/// A new leaf as its owner validated it.
#[derive(Clone)]
pub enum New {
	Tree(ValidLeaf),
	Acc(ValidAccumulatorLeaf),
}

/// A coin refreshed: the new coin, its key, the participation, the round,
/// its connector output and the batch kind of the new leaf.
pub struct Out {
	pub coin: Coin,
	pub id: [u8; 32],
	pub round: Transaction,
	pub c: u32,
	pub new: New,
}

/// The wallet's own check of a new leaf under the policy of a wallet that
/// takes batches without a sweep alone.
pub fn no_sweep_policy(r: &Running) -> WalletPolicy {
	WalletPolicy::no_sweep(r.chain, xonly(&r.s), mtp(r))
}

/// Gives up each of `coins` for one leaf of its whole value under a fresh key
/// (`tag` and its index), one participation each, in one round, made final;
/// each owner validates its new leaf from the published batch under
/// `WalletPolicy::no_sweep`, hands over its forfeit and authorisations (before
/// the round goes out, as the held round needs, and again for the
/// preimage), and, where `release` says so, releases its old slot.
pub async fn refresh(r: &mut Running, tag: &str, coins: &[&Coin], release: &[bool]) -> Vec<Out> {
	refresh_naming(r, tag, coins, release, &vec![true; coins.len()]).await
}

/// [`refresh`], each participation naming the record formats the library
/// reads where `names` says so, as a current wallet does, and naming none
/// otherwise, as a wallet built before it named them.
pub async fn refresh_naming(r: &mut Running, tag: &str, coins: &[&Coin], release: &[bool], names: &[bool]) -> Vec<Out> {
	let mut ids = vec![];
	for (i, coin) in coins.iter().enumerate() {
		let v = coin.valid(r);
		let key = keypair(&format!("{} {}", tag, i));
		let (w, nonce) = want_leaf(&key, v.asset, v.value);
		let (mut body, id) = participation_body(&[&coin.held], &[w], &[], None, xonly(&r.s), r.chain);
		if !names[i] {
			body["record_formats"] = json!([]);
		}
		assert_eq!(r.http.post("submit_participation", &body).ok()["state"], "pending");
		ids.push((id, nonce, key));
	}
	let built = r.server.rounds.run_round().await.unwrap().unwrap();
	assert!(built.broadcast.starts_with("held"), "{}", built.broadcast);
	round_final(r, &built.tx.txid()).await;
	let mut out = vec![];
	for ((coin, (id, nonce, key)), rel) in coins.iter().zip(ids).zip(release) {
		let st = status(r, &id);
		assert_eq!(st["round"]["txid"].as_str().unwrap(), built.tx.txid().to_string(), "every refresh in the one round");
		let o = &st["outputs"][0];
		let published = r.http.post("tree", &json!({"txid": st["round"]["txid"], "vout": o["batch_vout"]})).ok();
		let index = o["leaf_index"].as_u64().unwrap() as usize;
		let round: Transaction = r.rt.client().raw_transaction(&built.tx.txid()).unwrap();
		let c = st["round"]["connector_vout"].as_u64().unwrap() as u32;
		let delay = RelativeTime::from_units(st["refund_delay_units"].as_u64().unwrap() as u16).unwrap();
		let margin: u64 = st["inputs"][0]["margin"].as_str().unwrap().parse().unwrap();
		let old = coin.valid(r);
		let (new, f, leaf) = match rebuild_batch(&published) {
			Batch::Tree(tree) => {
				let record = tree.record(index);
				let v = record.validate(&round, &no_sweep_policy(r), &xonly(&key), &nonce).unwrap();
				let f = Forfeit::for_refresh(old.leaf, (old.asset, old.value), old.id, &v, &round, c, delay, margin).unwrap();
				let leaf = auths_json(&v, &key, created(&record));
				(New::Tree(v), f, leaf)
			},
			Batch::Accumulator(acc) => {
				let v = acc.record(index).validate(&round, &no_sweep_policy(r), &xonly(&key), &nonce).unwrap();
				let f = v.forfeit_for(old.leaf, (old.asset, old.value), old.id, &round, c, delay, margin).unwrap();
				let leaf = exit_auth_json(&v, &key, two_hours_ago());
				(New::Acc(v), f, leaf)
			},
		};
		let done = r.http.post("forfeit_leaves", &json!({"participation_id": hex(&id),
			"forfeits": [{"leaf_id": coin.held.id.to_string(), "signature": forfeit_sig(&f, &coin.held.key)}], "leaves": [leaf]})).ok();
		assert_eq!(done["state"], "released", "{}", done);
		let new_id = match &new { New::Tree(v) => v.leaf_id, New::Acc(v) => v.leaf_id };
		let held = held_by(r, &key, nonce, new_id);
		if *rel {
			release_slot(r, &id, coin, &old, &new, &round, c);
		}
		out.push(Out { coin: Coin { held, bases: vec![round.clone()] }, id, round, c, new });
	}
	out
}

/// The owner of `coin`, a slot of an accumulator batch without a sweep it
/// gave up in participation `id` for `new`, releases the slot, naming the
/// connector asset of `round`.
pub fn release_slot(r: &Running, id: &[u8; 32], coin: &Coin, old: &arca_covenant::ValidCoin, new: &New, round: &Transaction, c: u32) {
	let ValidOrigin::Accumulator { valid: old_acc, .. } = &old.origin else { panic!("a slot of an accumulator batch") };
	let rel = match new {
		New::Tree(v) => AccumulatorRelease::for_refresh(old_acc, v, round, c),
		New::Acc(v) => AccumulatorRelease::for_accumulator_refresh(old_acc, v, round, c),
	}.unwrap();
	let sig = sign_digest(&coin.held.key, &rel.digest(), &random32());
	let a = r.http.post("release_leaves", &json!({"participation_id": hex(id), "releases": [{
		"leaf_id": coin.held.id.to_string(), "connector_asset": rel.connector.to_string(), "signature": hex(sig.as_ref())}]})).ok();
	assert_eq!(a["released"].as_array().unwrap().len(), 1, "{}", a);
}
