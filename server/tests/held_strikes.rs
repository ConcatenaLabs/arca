//! Held rounds that a participant drops out of (`[batches] no_sweep`, and
//! fill rounds): nobody is held back by the same participant twice.
//!
//! - After a drop, the participations that handed their forfeits over run
//!   again at once, alone: a newcomer that arrived meanwhile waits for the
//!   next round. The server cannot tell holders apart; one that answered in
//!   two dropped rounds in a row runs only in a round of its own, so one
//!   holder's three coins, dropping out one at a time, cost an honest
//!   refresh two windows, never more.
//! - A held round built before the server stops gives every participant a
//!   whole window from when the server serves again: a stop longer than the
//!   window voids nobody at the restart. A round built while the server runs
//!   keeps its window from when it was built.
//! - The coins of a participation voided for its missing forfeits are
//!   struck: given up again, they wait (the window, doubling with each
//!   strike) and then run only in a round of their own. A coin paid on out of
//!   round from a struck coin is struck with it; one beside it, such as the
//!   payer's change, is not. A round that goes out with them clears the
//!   strike.
//! - A participation run again after a dropped held round is withdrawn by
//!   its owner once that round is dead (its kill spend final), and not
//!   before.
//! - A participation that gives up no coin (a Lightning receive's leaf, a
//!   repayment) has no forfeit to hand over: it runs in a round of its own,
//!   which goes out at the next pass while a holder's refresh beside it is
//!   still held, and stands when that refresh's round is dropped.
//! - A wallet that hands over its forfeits only after broadcast is refused
//!   when it submits, in words, by an operator building batches without a
//!   sweep, and still taken by one with a sweep.
//!
//! Needs `SEQUENTIAD_EXEC` and `ARCA_TEST_POSTGRES`.

mod common;

use elements::hashes::Hash;
use elements::secp256k1_zkp::Keypair;
use elements::Txid;
use serde_json::Value;

use common::client::{new_leaf, participation_body, transfer_body, unhex, want_leaf, Held};
use common::keys::{keypair, xonly};
use common::rounds::{advance_mtp, credited_board, mtp, status, VALUE};
use common::running::Running;
use server::store::RoundState;

async fn start() -> Running {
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

/// `coin` given up for one leaf of `value` under `key`: its id.
fn submit(r: &Running, coin: &Held, key: &Keypair, value: u64) -> [u8; 32] {
	let (w, _) = want_leaf(key, r.x, value);
	let (body, id) = participation_body(&[coin], &[w], &[], None, xonly(&r.s), r.chain);
	let a = r.http.post("submit_participation", &body).ok();
	assert_eq!(a["state"], "pending", "{}", a);
	id
}

/// The participations of the round `txid`.
async fn members(r: &Running, txid: &Txid) -> Vec<[u8; 32]> {
	let row = r.server.store.round_by_txid(&txid.to_byte_array()).await.unwrap().unwrap();
	r.server.store.round_participations(row.round_id).await.unwrap()
}

async fn state_of(r: &Running, txid: &Txid) -> RoundState {
	r.server.store.round_by_txid(&txid.to_byte_array()).await.unwrap().unwrap().state
}

/// Hands over `id`'s forfeits against its held round.
async fn answer(r: &Running, id: &[u8; 32]) {
	let m = common::client::made(id).unwrap();
	let done = common::rounds::hand_over(r, id, &m).await;
	assert_eq!(done["state"], "issued", "{}", done);
}

/// Lets the forfeit window (600 s) pass and runs a pass over the rounds.
async fn window_passes(r: &Running) {
	advance_mtp(r, 700).await;
	r.synced().await;
	r.server.rounds.pass().await.unwrap();
}

fn reason(v: &Value, key: &str) -> String {
	v[key].as_str().unwrap_or("").to_string()
}

/// A hostile B joins with the same coin again and again and never hands its
/// forfeit over. Each cycle a new honest participant refreshes too. Every
/// honest refresh goes out, and B is never again in a round with anyone.
#[tokio::test(flavor = "multi_thread")]
async fn a_participant_that_drops_out_holds_back_nobody_twice() {
	let mut r = start().await;
	let x = r.x;
	let kb = keypair("B board");
	let (b, _) = credited_board(&mut r, &kb, x).await;
	let mut honest_out = 0;
	let mut b_rounds_alone = 0;
	let mut idb = submit(&r, &b, &keypair("B 0"), VALUE);
	let mut prev_until: Option<u32> = None;
	let mut prev_wait: Option<u32> = None;
	for cycle in 0..4 {
		let ka = keypair(&format!("A{} board", cycle));
		let (a, _) = credited_board(&mut r, &ka, x).await;
		let ida = submit(&r, &a, &keypair(&format!("A{} new", cycle)), VALUE);

		let built = r.server.rounds.run_round().await.unwrap().expect("a round");
		let txid = built.tx.txid();
		let ids = members(&r, &txid).await;
		println!("cycle {}: round {} with {} participation(s), B in it: {}", cycle, txid, ids.len(), ids.contains(&idb));
		assert!(built.broadcast.starts_with("held"));
		assert!(ids.contains(&ida));
		if cycle == 0 {
			// B has not dropped out yet: it shares the first round.
			assert!(ids.contains(&idb));
			answer(&r, &ida).await;
			r.server.rounds.pass().await.unwrap();
			window_passes(&r).await;
			assert_eq!(state_of(&r, &txid).await, RoundState::Lost);
			let st = status(&r, &idb);
			println!("cycle 0: B {}: {}", st["state"], reason(&st, "void_reason"));
			assert_eq!(st["state"], "void");
			assert!(reason(&st, "void_reason").contains("run again only in a round of their own"), "{}", st);
			assert_eq!(status(&r, &ida)["state"], "pending");
			// B submits again at once, and a newcomer N arrives.
			idb = submit(&r, &b, &keypair("B 1"), VALUE);
			let kn = keypair("N board");
			let (n, _) = credited_board(&mut r, &kn, x).await;
			let idn = submit(&r, &n, &keypair("N new"), VALUE);
			// The re-run goes first, alone: neither B nor N joins it.
			let again = r.server.rounds.run_round().await.unwrap().expect("A's round again");
			let ids = members(&r, &again.tx.txid()).await;
			println!("cycle 0: rebuilt round {} with {} participation(s): A {}, B {}, N {}", again.tx.txid(), ids.len(),
				ids.contains(&ida), ids.contains(&idb), ids.contains(&idn));
			assert_eq!(ids, vec![ida], "the answering participation alone");
			let stb = status(&r, &idb);
			println!("cycle 0: B waits: {}", reason(&stb, "waiting"));
			assert_eq!(stb["state"], "pending");
			assert!(reason(&stb, "waiting").contains("a round of their own"), "{}", stb);
			answer(&r, &ida).await;
			r.server.rounds.pass().await.unwrap();
			assert_eq!(state_of(&r, &again.tx.txid()).await, RoundState::Broadcast, "A's refresh goes out");
			honest_out += 1;
			// N runs in the next round, without B.
			let next = r.server.rounds.run_round().await.unwrap().expect("N's round");
			let ids = members(&r, &next.tx.txid()).await;
			assert_eq!(ids, vec![idn]);
			answer(&r, &idn).await;
			r.server.rounds.pass().await.unwrap();
			assert_eq!(state_of(&r, &next.tx.txid()).await, RoundState::Broadcast, "N's refresh goes out");
			honest_out += 1;
			r.produce().await;
			r.bury().await;
			r.synced().await;
			continue;
		}
		// From the first drop on, B never shares a round.
		assert!(!ids.contains(&idb), "B is never in a round with others");
		answer(&r, &ida).await;
		r.server.rounds.pass().await.unwrap();
		assert_eq!(state_of(&r, &txid).await, RoundState::Broadcast, "cycle {}: the honest refresh goes out", cycle);
		honest_out += 1;
		// B's wait is over: it runs alone, and drops out again.
		let mut st = status(&r, &idb);
		if st["state"] == "pending" {
			let until: u32 = reason(&st, "waiting").split("median time ").nth(1).and_then(|s| s.split(':').next())
				.and_then(|s| s.parse().ok()).expect("the wait names its end");
			let now = mtp(&r).to_consensus_u32();
			let wait = until.saturating_sub(now.min(until));
			println!("cycle {}: B waits until {} ({} s from now)", cycle, until, wait);
			if let (Some(pu), Some(pw)) = (prev_until, prev_wait) {
				assert!(until > pu, "each strike waits longer");
				let _ = pw;
			}
			prev_until = Some(until);
			prev_wait = Some(wait);
			advance_mtp(&r, wait + 1).await;
			r.synced().await;
		}
		let solo = r.server.rounds.run_round().await.unwrap().expect("B's round of its own");
		let ids = members(&r, &solo.tx.txid()).await;
		println!("cycle {}: B's round {} alone: {:?}", cycle, solo.tx.txid(), ids.len());
		assert_eq!(ids, vec![idb], "B runs alone");
		b_rounds_alone += 1;
		window_passes(&r).await;
		assert_eq!(state_of(&r, &solo.tx.txid()).await, RoundState::Lost);
		st = status(&r, &idb);
		assert_eq!(st["state"], "void");
		println!("cycle {}: B void again: {}", cycle, reason(&st, "void_reason"));
		idb = submit(&r, &b, &keypair(&format!("B {}", cycle + 1)), VALUE);
		r.produce().await;
		r.bury().await;
		r.synced().await;
	}
	// The waits doubled: the strike count is the number of drops.
	let strikes = r.server.store.strike_of(&[b.id.0]).await.unwrap().expect("B's coin is struck");
	println!("{} honest refreshes out in {} cycles; B ran alone {} times; B's coin struck {} times, waiting until {}", honest_out, 4,
		b_rounds_alone, strikes.0, strikes.1);
	assert_eq!(honest_out, 5);
	assert_eq!(strikes.0, 1 + b_rounds_alone);
	assert_eq!(b_rounds_alone, 3);
}

/// A struck coin that answers in its round of its own goes out, and its
/// strike is cleared; one paid on out of round from a struck coin is struck
/// with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_struck_coin_runs_alone_and_its_strike_ends_when_it_answers() {
	let mut r = start().await;
	let (x, s) = (r.x, xonly(&r.s));
	let (kb, kc) = (keypair("B board"), keypair("C board"));
	let (b, btx) = credited_board(&mut r, &kb, x).await;
	let (c, _) = credited_board(&mut r, &kc, x).await;
	// B and C both drop out of one round.
	let idb = submit(&r, &b, &keypair("B 1"), VALUE);
	let idc = submit(&r, &c, &keypair("C 1"), VALUE);
	let built = r.server.rounds.run_round().await.unwrap().expect("a round");
	assert_eq!(members(&r, &built.tx.txid()).await.len(), 2);
	window_passes(&r).await;
	assert_eq!(status(&r, &idb)["state"], "void");
	assert_eq!(status(&r, &idc)["state"], "void");

	// B pays its coin on out of round to D: D's coin rests on B's struck board.
	let kd = keypair("D");
	let valid = b.record.resolve(std::slice::from_ref(&btx), &r.policy()).unwrap();
	let (leaf, d_nonce) = new_leaf(&kd);
	let paid = r.http.post("cosign_transfer", &transfer_body(&[(&b, valid, VALUE - 2_000)], &[(x, VALUE - 4_000, leaf)], s, r.chain)).ok();
	let d_record = arca_covenant::CoinRecord::from_bytes(&unhex(paid["outputs"][0]["record"].as_str().unwrap())).unwrap();
	let d_id = d_record.validate(std::slice::from_ref(&btx), &r.policy(), &xonly(&kd), &d_nonce).unwrap().id;
	let d = Held { key: kd, nonce: d_nonce, id: d_id, record: d_record };
	let idd = submit(&r, &d, &keypair("D new"), VALUE - 4_000);
	assert!(r.server.rounds.run_round().await.unwrap().is_none(), "nothing runs while the strikes wait");
	let std = status(&r, &idd);
	println!("D, paid on from B's struck coin: {} — {}", std["state"], reason(&std, "waiting"));
	assert!(reason(&std, "waiting").contains("a round of their own"), "{}", std);

	// C gives its coin up again, waits, and runs alone, answering this time.
	let idc2 = submit(&r, &c, &keypair("C 2"), VALUE);
	// Two rounds held at once take two coins of the operator's wallet.
	r.fund_wallet_in(x, 50_000_000).await;
	r.fund_wallet_in(x, 50_000_000).await;
	advance_mtp(&r, 700).await;
	r.bury().await;
	r.synced().await;
	let mut alone = vec![];
	for _ in 0..2 {
		let Some(solo) = r.server.rounds.run_round().await.unwrap() else {
			panic!("no round of its own: C {}, D {}", status(&r, &idc2), status(&r, &idd));
		};
		let ids = members(&r, &solo.tx.txid()).await;
		assert_eq!(ids.len(), 1, "alone");
		alone.push((ids[0], solo.tx.txid()));
	}
	let (_, c_round) = alone.iter().find(|(id, _)| *id == idc2).copied().expect("C's round of its own");
	assert!(alone.iter().any(|(id, _)| *id == idd), "D runs alone too");
	answer(&r, &idc2).await;
	r.server.rounds.pass().await.unwrap();
	assert_eq!(state_of(&r, &c_round).await, RoundState::Broadcast, "C's refresh goes out");
	assert_eq!(r.server.store.strike_of(&[c.id.0]).await.unwrap(), None, "C's strike is cleared");
	assert!(r.server.store.strike_of(&[b.id.0]).await.unwrap().is_some(), "B's stays");
	r.produce().await;
	r.bury().await;
	common::rounds::round_state(&r, &c_round, RoundState::Final).await;
	println!("C answered alone: round {} out, strike cleared; D's round of its own stands apart", c_round);
}

/// A wallet that hands over its forfeits only after broadcast says nothing
/// of `forfeits_before_broadcast`: refused in words where batches have no
/// sweep, its coin untouched; taken where they have one.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_that_forfeits_after_broadcast_is_refused_in_words_and_loses_nothing() {
	let mut r = start().await;
	let x = r.x;
	let info = r.http.get("info").ok();
	assert_eq!(info["participations"]["forfeits_before_broadcast"], true);
	let ka = keypair("A board");
	let (a, _) = credited_board(&mut r, &ka, x).await;
	let (w, _) = want_leaf(&keypair("A new"), x, VALUE);
	let (mut body, _) = participation_body(&[&a], &[w], &[], None, xonly(&r.s), r.chain);
	body["forfeits_before_broadcast"] = Value::Bool(false);
	let ans = r.http.post("submit_participation", &body);
	let (code, msg) = ans.refusal();
	println!("an older wallet's refresh: {} {}: {}", ans.status, code, msg);
	assert_eq!((ans.status, code.as_str()), (422, "declined"));
	assert!(msg.contains("update the wallet") && msg.contains("Nothing was taken"), "{}", msg);
	assert_eq!(r.server.store.leaf(&a.id.0).await.unwrap().unwrap().state, server::store::LeafState::Live);
	// The same wallet, flag and all, is taken by an operator with a sweep.
	let mut s = common::rounds::start_with_sweep().await;
	let sx = s.x;
	let (a2, _) = credited_board(&mut s, &keypair("A2 board"), sx).await;
	let (w, _) = want_leaf(&keypair("A2 new"), s.x, VALUE);
	let (mut body, _) = participation_body(&[&a2], &[w], &[], None, xonly(&s.s), s.chain);
	body["forfeits_before_broadcast"] = Value::Bool(false);
	let ans = s.http.post("submit_participation", &body);
	println!("the same, to an operator with a sweep: {} {}", ans.status, ans.json["state"]);
	assert_eq!(ans.ok()["state"], "pending");
}

/// arca#514 (RV8's reproduction). A participation run again after its held
/// round was dropped unbroadcast, for another participant's missing
/// forfeit, is withdrawn by its owner once that round can never return (its
/// kill spend final): its coin is live again and pays out of round. Before
/// the kill spend is final the round could still confirm, and the
/// withdrawal is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_participation_run_again_after_a_dropped_held_round_is_withdrawn_once_that_round_is_dead() {
	use arca_covenant::sign::sign_digest;
	let mut r = start().await;
	let (x, s) = (r.x, xonly(&r.s));
	let (ka, kb) = (keypair("W A board"), keypair("W B board"));
	let (a, atx) = credited_board(&mut r, &ka, x).await;
	let (b, _) = credited_board(&mut r, &kb, x).await;
	let ida = submit(&r, &a, &keypair("W A new"), VALUE);
	let idb = submit(&r, &b, &keypair("W B new"), VALUE);
	let d = server::participations::withdraw_digest(&r.chain, &s, &ida);
	let wa = serde_json::json!({"participation_id": common::client::hex(&ida),
		"signatures": [common::client::hex(sign_digest(&ka, &d, &common::client::random32()).as_ref())]});
	let built = r.server.rounds.run_round().await.unwrap().expect("a held round");
	let txid = built.tx.txid();
	let held = r.http.post("withdraw_participation", &wa);
	assert_eq!(held.refusal().0, "in_round", "{}", held.json);
	answer(&r, &ida).await;
	r.server.rounds.pass().await.unwrap();
	window_passes(&r).await;
	assert_eq!(state_of(&r, &txid).await, RoundState::Lost);
	assert_eq!(status(&r, &idb)["state"], "void");
	let pa = r.server.store.participation(&ida).await.unwrap().unwrap();
	assert_eq!((pa.attempt, pa.state), (1, server::store::ParticipationState::Pending));

	// The kill spend is not final yet: the round could still confirm.
	let early = r.http.post("withdraw_participation", &wa);
	let (code, why) = early.refusal();
	println!("A withdraws before the dropped round is dead: {} {}: {}", early.status, code, why);
	assert_eq!((early.status, code.as_str()), (409, "not_withdrawable"));

	// The kill spend final: the dropped round, forced into a block, is refused.
	for _ in 0..3 {
		r.produce().await;
		r.bury().await;
		r.synced().await;
		r.server.rounds.pass().await.unwrap();
	}
	let row = r.server.store.round_by_txid(&txid.to_byte_array()).await.unwrap().unwrap();
	let tx: elements::Transaction = elements::encode::deserialize(&row.tx).unwrap();
	let h0 = r.rt.client().block_count().unwrap();
	let e = r.rt.client().generate_block("raw(51)", &[&tx]).expect_err("the dropped round must not confirm").to_string();
	println!("the dropped round {} forced into a block: {}", txid, e);
	assert!(e.contains("bad-txns-inputs-missingorspent"), "{}", e);
	assert_eq!(r.rt.client().block_count().unwrap(), h0);

	// The operator cannot fund the re-run now: it waits, and A takes it back.
	let hold = Txid::from_byte_array([0xab; 32]);
	let coins = r.server.wallet.coins_in_chain(x).await.unwrap();
	let free: Vec<_> = coins.iter().filter(|c| c.spent_by.is_none()).collect();
	r.server.wallet.take(&free, &hold).await.unwrap();
	assert!(r.server.rounds.run_round().await.unwrap().is_none(), "the re-run waits for funds");
	println!("A's re-run waits: {}", reason(&status(&r, &ida), "waiting"));
	let done = r.http.post("withdraw_participation", &wa).ok();
	println!("A withdraws once the dropped round is dead: {} returned {}", done["state"], done["inputs"][0]["returned"]);
	assert_eq!((done["state"].as_str(), done["inputs"][0]["returned"].as_bool()), (Some("void"), Some(true)), "{}", done);
	assert_eq!(r.server.store.leaf(&a.id.0).await.unwrap().unwrap().state, server::store::LeafState::Live);
	// Its coin pays out of round.
	let valid = a.record.resolve(std::slice::from_ref(&atx), &r.policy()).unwrap();
	let (leaf, _) = new_leaf(&keypair("W A payee"));
	let paid = r.http.post("cosign_transfer", &transfer_body(&[(&a, valid, VALUE - 2_000)], &[(x, VALUE - 4_000, leaf)], s, r.chain));
	println!("A pays out of round: {}", paid.status);
	assert_eq!(paid.status, 200, "{}", paid.json);
	r.server.wallet.release(&hold).await.unwrap();
	assert!(r.server.rounds.run_round().await.unwrap().is_none(), "nothing of A's runs again");
}

/// `coin`, resting on the board transaction `board_tx`, paid out of round to
/// one new leaf of `value` for each key of `to`: the new coins.
fn pay(r: &Running, coin: &Held, board_tx: &elements::Transaction, checkpoint: u64, to: &[(&Keypair, u64)]) -> Vec<Held> {
	let (x, s) = (r.x, xonly(&r.s));
	let valid = coin.record.resolve(std::slice::from_ref(board_tx), &r.policy()).unwrap();
	let leaves: Vec<_> = to.iter().map(|(k, _)| new_leaf(k)).collect();
	let outs: Vec<_> = to.iter().zip(&leaves).map(|((_, v), (l, _))| (x, *v, l.clone())).collect();
	let paid = r.http.post("cosign_transfer", &transfer_body(&[(coin, valid, checkpoint)], &outs, s, r.chain)).ok();
	to.iter().zip(leaves).enumerate().map(|(i, ((k, _), (_, nonce)))| {
		let record = arca_covenant::CoinRecord::from_bytes(&unhex(paid["outputs"][i]["record"].as_str().unwrap())).unwrap();
		let id = record.validate(std::slice::from_ref(board_tx), &r.policy(), &xonly(k), &nonce).unwrap().id;
		Held { key: (*k).clone(), nonce, id, record }
	}).collect()
}

/// The median time a waiting participation's reason names as its end.
fn waits_until(v: &Value) -> u32 {
	reason(v, "waiting").split("median time ").nth(1).and_then(|s| s.split(':').next()).and_then(|s| s.parse().ok())
		.unwrap_or_else(|| panic!("the wait names its end: {}", v))
}

/// H pays M out of round and keeps change. M asks a refresh and drops out of
/// its held round. H's change, never in a dropped round, goes out in the next
/// round, unstruck. M's struck coin waits and runs alone; so do the coins M
/// then pays on from it (to D, and M's own change), with the wait doubled.
#[tokio::test(flavor = "multi_thread")]
async fn a_strike_falls_on_the_droppers_coins_and_never_on_its_payers_change() {
	let mut r = start().await;
	let x = r.x;
	let kh = keypair("H board");
	let (h, htx) = credited_board(&mut r, &kh, x).await;
	let half = (VALUE - 4_000) / 2;
	let (km, kc) = (keypair("M"), keypair("H change"));
	let coins = pay(&r, &h, &htx, VALUE - 2_000, &[(&km, half), (&kc, half)]);
	let (m, c) = (&coins[0], &coins[1]);

	// M asks a refresh and drops out.
	let idm = submit(&r, m, &keypair("M new"), half);
	let built = r.server.rounds.run_round().await.unwrap().expect("M's round");
	assert_eq!(members(&r, &built.tx.txid()).await, vec![idm]);
	window_passes(&r).await;
	assert_eq!(state_of(&r, &built.tx.txid()).await, RoundState::Lost);
	let st = status(&r, &idm);
	println!("M: {}: {}", st["state"], reason(&st, "void_reason"));
	assert_eq!(st["state"], "void");
	println!("strikes: M's coin {:?}, H's board {:?}, H's change {:?}", r.server.store.strike_of(&[m.id.0]).await.unwrap(),
		r.server.store.strike_of(&[h.id.0]).await.unwrap(), r.server.store.strike_of(&[c.id.0]).await.unwrap());
	assert!(r.server.store.strike_of(&[m.id.0]).await.unwrap().is_some(), "M's coin is struck");
	assert_eq!(r.server.store.strike_of(&[h.id.0]).await.unwrap(), None, "H's board is not");
	assert_eq!(r.server.store.strike_of(&[c.id.0]).await.unwrap(), None, "H's change is not");

	// H's change goes out in the next round, beside a newcomer N.
	r.produce().await;
	r.bury().await;
	r.synced().await;
	let idc = submit(&r, c, &keypair("H change new"), half);
	let (n, _) = credited_board(&mut r, &keypair("N board"), x).await;
	let idn = submit(&r, &n, &keypair("N new"), VALUE);
	let next = r.server.rounds.run_round().await.unwrap().expect("a round for H's change");
	let mut ids = members(&r, &next.tx.txid()).await;
	ids.sort();
	let mut want = vec![idc, idn];
	want.sort();
	println!("H's change: round {} with {} participation(s), H's change and N in it: {}", next.tx.txid(), ids.len(), ids == want);
	assert_eq!(ids, want, "H's change shares a round, unstruck");
	assert_eq!(reason(&status(&r, &idc), "waiting"), "", "H's change never waited");
	answer(&r, &idc).await;
	answer(&r, &idn).await;
	r.server.rounds.pass().await.unwrap();
	assert_eq!(state_of(&r, &next.tx.txid()).await, RoundState::Broadcast, "H's change goes out");
	r.produce().await;
	r.bury().await;
	r.synced().await;

	// M's struck coin, given up again, waits and runs alone; M drops again.
	let idm2 = submit(&r, m, &keypair("M new 2"), half);
	assert!(r.server.rounds.run_round().await.unwrap().is_none(), "M's coin waits");
	let st = status(&r, &idm2);
	println!("M's struck coin: {} — {}", st["state"], reason(&st, "waiting"));
	assert!(reason(&st, "waiting").contains("a round of their own"), "{}", st);
	let until = waits_until(&st);
	let now = mtp(&r).to_consensus_u32();
	advance_mtp(&r, until.saturating_sub(now) + 1).await;
	r.synced().await;
	let solo = r.server.rounds.run_round().await.unwrap().expect("M's round of its own");
	assert_eq!(members(&r, &solo.tx.txid()).await, vec![idm2], "M runs alone");
	window_passes(&r).await;
	assert_eq!(status(&r, &idm2)["state"], "void");
	let (strikes, _) = r.server.store.strike_of(&[m.id.0]).await.unwrap().expect("struck");
	assert_eq!(strikes, 2);
	r.produce().await;
	r.bury().await;
	r.synced().await;

	// M pays on from its struck coin, to D and to M's own change: both wait,
	// longer, and then each runs alone.
	let quarter = (half - 4_000) / 2;
	let (kd, km2) = (keypair("D"), keypair("M change"));
	let on = pay(&r, m, &htx, half - 2_000, &[(&kd, quarter), (&km2, quarter)]);
	let idd = submit(&r, &on[0], &keypair("D new"), quarter);
	let idm3 = submit(&r, &on[1], &keypair("M change new"), quarter);
	let (n2, _) = credited_board(&mut r, &keypair("N2 board"), x).await;
	let idn2 = submit(&r, &n2, &keypair("N2 new"), VALUE);
	let fresh = r.server.rounds.run_round().await.unwrap().expect("N2's round");
	assert_eq!(members(&r, &fresh.tx.txid()).await, vec![idn2], "the coins paid on from M's never share a round");
	answer(&r, &idn2).await;
	r.server.rounds.pass().await.unwrap();
	assert_eq!(state_of(&r, &fresh.tx.txid()).await, RoundState::Broadcast);
	let (std, stm) = (status(&r, &idd), status(&r, &idm3));
	println!("D, paid on from M's struck coin: {} — {}", std["state"], reason(&std, "waiting"));
	println!("M's change from it: {} — {}", stm["state"], reason(&stm, "waiting"));
	assert!(reason(&std, "waiting").contains("a round of their own"), "{}", std);
	assert!(reason(&stm, "waiting").contains("a round of their own"), "{}", stm);
	let until = waits_until(&std).max(waits_until(&stm));
	let now = mtp(&r).to_consensus_u32();
	println!("they wait {} s from now (the strike counts from M's two)", until.saturating_sub(now));
	assert!(until.saturating_sub(now) > 700, "the wait doubled from M's two strikes");
	r.fund_wallet_in(x, 50_000_000).await;
	r.fund_wallet_in(x, 50_000_000).await;
	advance_mtp(&r, until.saturating_sub(now) + 1).await;
	r.bury().await;
	r.synced().await;
	let mut alone = vec![];
	for _ in 0..2 {
		let Some(solo) = r.server.rounds.run_round().await.unwrap() else {
			panic!("no round of its own: D {}, M {}", status(&r, &idd), status(&r, &idm3));
		};
		let ids = members(&r, &solo.tx.txid()).await;
		assert_eq!(ids.len(), 1, "alone");
		alone.push((ids[0], solo.tx.txid()));
	}
	println!("{} rounds of one participation each", alone.len());
	let d_round = alone.iter().find(|(id, _)| *id == idd).map(|(_, t)| *t).expect("D's round of its own");
	assert!(alone.iter().any(|(id, _)| *id == idm3), "M's change runs alone too");
	answer(&r, &idd).await;
	r.server.rounds.pass().await.unwrap();
	assert_eq!(state_of(&r, &d_round).await, RoundState::Broadcast, "D's refresh goes out");
}

/// One holder with three coins, B0..B2, each in its own participation beside
/// an honest A, drops out one at a time: each answers every round until its
/// turn, then does not. After the first drop the answering participations
/// run again alone, the hostile ones among them; after the second, each that
/// answered both runs in a round of its own. The server cannot tell the
/// three apart from three holders, yet A goes out after two windows, not
/// three: the last hostile coin, alone, holds back nobody.
#[tokio::test(flavor = "multi_thread")]
async fn one_holder_with_three_coins_holds_an_honest_refresh_back_two_windows_at_most() {
	let mut r = start().await;
	let x = r.x;
	let (a, _) = credited_board(&mut r, &keypair("A board"), x).await;
	let mut bs = vec![];
	for i in 0..3 {
		let (b, _) = credited_board(&mut r, &keypair(&format!("B{} board", i)), x).await;
		bs.push(b);
	}
	let t0 = mtp(&r).to_consensus_u32();
	let ida = submit(&r, &a, &keypair("A new"), VALUE);
	let idb: Vec<[u8; 32]> = bs.iter().enumerate().map(|(i, b)| submit(&r, b, &keypair(&format!("B{} new", i)), VALUE)).collect();
	let mut idn = None;
	for drop in 0..2 {
		let built = r.server.rounds.run_round().await.unwrap().expect("a round");
		let ids = members(&r, &built.tx.txid()).await;
		let hostile: Vec<usize> = (0..3).filter(|i| ids.contains(&idb[*i])).collect();
		println!("round {} ({}): {} participation(s): A {}, hostile {:?}, N {}", drop, built.tx.txid(), ids.len(), ids.contains(&ida),
			hostile, idn.is_some_and(|n| ids.contains(&n)));
		assert!(ids.contains(&ida));
		assert_eq!(hostile.len(), 3 - drop, "each drop leaves one hostile coin fewer");
		assert!(idn.is_none_or(|n| !ids.contains(&n)), "the newcomer waits for the re-runs");
		answer(&r, &ida).await;
		for i in hostile.iter().skip(1) {
			answer(&r, &idb[*i]).await;
		}
		r.server.rounds.pass().await.unwrap();
		window_passes(&r).await;
		assert_eq!(state_of(&r, &built.tx.txid()).await, RoundState::Lost);
		assert_eq!(status(&r, &idb[hostile[0]])["state"], "void");
		if idn.is_none() {
			let (n, _) = credited_board(&mut r, &keypair("N board"), x).await;
			idn = Some(submit(&r, &n, &keypair("N new"), VALUE));
		}
	}
	// Confirm the second dropped round's kill spend so its outputs are
	// spendable as ties for both isolated rounds built side by side.
	r.produce().await;
	r.bury().await;
	r.synced().await;
	// A and B2 answered in two dropped rounds in a row: each runs alone, in
	// rounds built side by side, and N, fresh, in a round of its own kind.
	let (built, failed) = r.server.rounds.run_rounds().await.unwrap();
	assert!(failed.is_empty(), "{:?}", failed.iter().map(|f| f.1.to_string()).collect::<Vec<_>>());
	let mut rounds = vec![];
	for b in &built {
		let ids = members(&r, &b.tx.txid()).await;
		println!("round {}: {} participation(s): A {}, B2 {}, N {}", b.tx.txid(), ids.len(), ids.contains(&ida), ids.contains(&idb[2]),
			ids.contains(&idn.unwrap()));
		rounds.push((b.tx.txid(), ids));
	}
	let alone = |id: [u8; 32]| rounds.iter().find(|(_, ids)| ids.contains(&id)).map(|(t, ids)| (*t, ids.clone()))
		.unwrap_or_else(|| panic!("a round for {}", common::client::hex(&id)));
	let (a_round, a_ids) = alone(ida);
	assert_eq!(a_ids, vec![ida], "A runs alone");
	assert_eq!(alone(idb[2]).1, vec![idb[2]], "B2 runs alone");
	assert_eq!(alone(idn.unwrap()).1, vec![idn.unwrap()], "N shares no round with either");
	answer(&r, &ida).await;
	answer(&r, &idn.unwrap()).await;
	r.server.rounds.pass().await.unwrap();
	assert_eq!(state_of(&r, &a_round).await, RoundState::Broadcast, "A's refresh goes out");
	let waited = mtp(&r).to_consensus_u32() - t0;
	println!("A went out after two drops, {} s of median time from its submission; B2 still holds its own round", waited);
	// B2 drops out of its own round: nobody else waits on it.
	window_passes(&r).await;
	assert_eq!(state_of(&r, &alone(idb[2]).0).await, RoundState::Lost);
	assert_eq!(status(&r, &idb[2])["state"], "void");
}

/// A held round built before the server stops: the server stays down longer
/// than the window, and at its restart nobody in the round is voided; each
/// participant has a whole window from then. A round built after the restart
/// keeps its window from when it was built, and the one held across the stop
/// is dropped a window after the restart if a forfeit is still missing.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_gives_a_held_round_a_whole_window_again() {
	let mut r = start().await;
	let x = r.x;
	let (a, _) = credited_board(&mut r, &keypair("RS A board"), x).await;
	let (b, _) = credited_board(&mut r, &keypair("RS B board"), x).await;
	let ida = submit(&r, &a, &keypair("RS A new"), VALUE);
	let built = r.server.rounds.run_round().await.unwrap().expect("A's held round");
	let held = built.tx.txid();
	r.server.rounds.pass().await.unwrap();
	assert_eq!(state_of(&r, &held).await, RoundState::Built);

	// The server stops for longer than the window.
	r.server.stop();
	let window = r.server.params.fill_forfeit_window_seconds;
	advance_mtp(&r, 2 * window).await;
	r.restart_server().await;
	r.synced().await;
	r.server.rounds.pass().await.unwrap();
	let st = status(&r, &ida);
	println!("after a stop of {} s: round {:?}, A {}", 2 * window, state_of(&r, &held).await, st["state"]);
	assert_eq!(state_of(&r, &held).await, RoundState::Built, "nobody is voided at the restart");
	assert_eq!(st["state"], "issued", "{}", st);

	// A round built now keeps its window from when it was built.
	let idb = submit(&r, &b, &keypair("RS B new"), VALUE);
	let fresh = r.server.rounds.run_round().await.unwrap().expect("B's held round");
	assert_eq!(members(&r, &fresh.tx.txid()).await, vec![idb]);
	// A window on: both windows have run, and neither answered.
	window_passes(&r).await;
	println!("a window after the restart: A's round {:?}, B's round {:?}", state_of(&r, &held).await, state_of(&r, &fresh.tx.txid()).await);
	assert_eq!(state_of(&r, &fresh.tx.txid()).await, RoundState::Lost, "a round built while the server serves keeps its window");
	assert_eq!(state_of(&r, &held).await, RoundState::Lost, "the round held across the stop had a whole window from the restart");
	assert_eq!(status(&r, &ida)["state"], "void");
	assert_eq!(status(&r, &idb)["state"], "void");
}

/// A participation that gives up no coin and wants one leaf of `value` under
/// `key`, which the operator's pool funds, recorded as the server records a
/// Lightning receive's (`lightning::receive`): its id.
async fn given_nothing(r: &Running, key: &Keypair, value: u64) -> [u8; 32] {
	use server::store::{NewParticipation, ParticipationOutput, WantedKind};
	let id = common::client::random32();
	let preimage = common::client::random32();
	let p = NewParticipation {
		id, unlock_hash: arca_covenant::script::sha256(&preimage), preimage, not_before: None, refund_delay_units: 1,
		inputs: vec![], fees: vec![], fill: None, distribution: None, record_formats: vec![], arriving: vec![],
		outputs: vec![ParticipationOutput {
			asset: r.x.into_inner().to_byte_array(), value,
			kind: WantedKind::Leaf {
				template: arca_covenant::Template::Vtxo1.to_string(), owner_key: xonly(key).serialize(),
				owner_nonce: common::client::random32(), exit_delay_units: common::client::exit_delay().units(),
				operator_nonce: [0; 32], htlc: None, order: None, landing: None, channel: None, claim: None,
			},
			leaf_id: None,
		}],
	};
	r.server.store.insert_participation(&p).await.unwrap();
	id
}

/// A holder's refresh A and a participation F that gives up nothing wait
/// together. F runs in a round of its own, which goes out at the next pass
/// while A's is held for A's forfeits; A never hands them over, its round is
/// dropped, and F's round stands and is made final.
#[tokio::test(flavor = "multi_thread")]
async fn a_participation_that_gives_up_nothing_never_waits_on_a_holders_forfeits() {
	let mut r = start().await;
	let x = r.x;
	let ka = keypair("A board");
	let (a, _) = credited_board(&mut r, &ka, x).await;
	let ida = submit(&r, &a, &keypair("A new"), VALUE);
	let idf = given_nothing(&r, &keypair("F new"), VALUE).await;
	let (built, failed) = r.server.rounds.run_rounds().await.unwrap();
	assert!(failed.is_empty(), "{:?}", failed.iter().map(|f| f.1.to_string()).collect::<Vec<_>>());
	let mut free = None;
	let mut held = None;
	for b in &built {
		let ids = members(&r, &b.tx.txid()).await;
		println!("round {}: {} participation(s), A in it: {}, F in it: {}; {}", b.tx.txid(), ids.len(), ids.contains(&ida),
			ids.contains(&idf), b.broadcast);
		if ids.contains(&idf) {
			assert_eq!(ids, vec![idf], "F runs alone, beside no holder");
			free = Some(b.tx.txid());
		} else if ids.contains(&ida) {
			held = Some(b.tx.txid());
		}
	}
	let (free, held) = (free.expect("F's round"), held.expect("A's round"));
	r.server.rounds.pass().await.unwrap();
	println!("after one pass: F's round {:?}, A's round {:?}", state_of(&r, &free).await, state_of(&r, &held).await);
	assert_eq!(state_of(&r, &free).await, RoundState::Broadcast, "F's round has no forfeit to wait for");
	assert_eq!(state_of(&r, &held).await, RoundState::Built, "A's round waits for A's forfeits");
	window_passes(&r).await;
	assert_eq!(state_of(&r, &held).await, RoundState::Lost, "A never answered: its round is dropped");
	assert_eq!(status(&r, &ida)["state"], "void");
	r.produce().await;
	r.bury().await;
	r.synced().await;
	r.server.rounds.pass().await.unwrap();
	let st = status(&r, &idf);
	println!("F once A's round was dropped: round {:?}, participation {}", state_of(&r, &free).await, st["state"]);
	assert_eq!(state_of(&r, &free).await, RoundState::Final);
	assert_eq!(st["state"], "issued", "{}", st);
}

/// Without a sweep, a round of offboards alone is still held unbroadcast until
/// every participation hands over its forfeits; if the holder never answers,
/// the round is dropped unbroadcast and its coin is struck.
#[tokio::test(flavor = "multi_thread")]
async fn an_offboards_only_round_without_a_sweep_is_held_until_forfeits() {
	let mut r = start().await;
	let x = r.x;
	let k = keypair("OB held board");
	let (coin, _) = credited_board(&mut r, &k, x).await;
	let dest = elements::Script::new_v0_wpkh(&elements::WPubkeyHash::hash(&keypair("OB held dest").public_key().serialize()));
	let out = server::participations::OutputRequest::Offboard { asset: x, value: VALUE - 1_000, script: dest };
	let (body, id) = participation_body(&[&coin], &[out], &[(x, 1_000)], None, xonly(&r.s), r.chain);
	assert_eq!(r.http.post("submit_participation", &body).ok()["state"], "pending");

	let built = r.server.rounds.run_round().await.unwrap().expect("a held offboard round");
	let txid = built.tx.txid();
	assert!(built.broadcast.starts_with("held"), "{}", built.broadcast);
	assert_eq!(built.batches.len(), 0);
	assert_eq!(built.offboards, 1);
	let row = r.server.store.round_by_txid(&txid.to_byte_array()).await.unwrap().unwrap();
	assert!(r.server.store.round_held(row.round_id).await.unwrap(), "stored held flag is true");
	r.server.rounds.pass().await.unwrap();
	assert_eq!(state_of(&r, &txid).await, RoundState::Built, "offboard round waits for forfeits");

	// Letting the forfeit window pass drops the round unbroadcast and strikes the coin.
	window_passes(&r).await;
	assert_eq!(state_of(&r, &txid).await, RoundState::Lost);
	assert_eq!(status(&r, &id)["state"], "void");
	assert!(r.server.store.strike_of(&[coin.id.0]).await.unwrap().is_some(), "dropped offboard coin is struck");
}
