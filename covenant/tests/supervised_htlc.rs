//! Supervised HTLC covenants (`htlc-3` and `htlc-4`): tapscript execution,
//! freeze-landing enforcement, output-sharing/index-shifting immunity, binary
//! record round-trips (`LeafRecord`, `AccumulatorRecord`, `CoinRecord`), and
//! operator equivocation bond slashing.

mod common;

use elements::hashes::{sha256d, Hash};
use elements::{BlockHash, LockTime, OutPoint, Script, Transaction, TxIn, TxOut, Txid};

use arca_consensus::Verifier;
use arca_covenant::accumulator::{Accumulator, AccumulatorParams, AccumulatorRecord, ExitAuth};
use arca_covenant::bond::{self, BondPolicy, Evidence, Form, Signed};
use arca_covenant::landing::{is_p2wpkh, landing_script_pubkey, LandingError};
use arca_covenant::script::sha256;
use arca_covenant::spend::{FeeSource, Pair, SpendError};
use arca_covenant::transfer::{CoinRecord, NewLeaf, Transfer, TransferError, TransferInput, TransferPlan};
use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
use arca_covenant::*;
use common::*;

const V: u64 = 10_000_000;
const ALLOWANCE: u64 = 2_000;
const FEE: u64 = 500;
const TIMEOUT: u32 = 1_800_000_000;

fn p2wpkh(program: &[u8; 20]) -> Script {
	landing_script_pubkey(program)
}

fn p2wsh(hash: &[u8; 32]) -> Script {
	elements::script::Builder::new().push_int(0).push_slice(hash).into_script()
}

fn verify_both(genesis: BlockHash, prevouts: &[TxOut], tx: &Transaction) {
	Verifier::consensus(genesis).verify_tx(prevouts, tx)
		.unwrap_or_else(|(i, e)| panic!("consensus refused input {}: {}", i, e));
	Verifier::standard(genesis).verify_tx(prevouts, tx)
		.unwrap_or_else(|(i, e)| panic!("standardness refused input {}: {}", i, e));
}

fn assert_refused(genesis: BlockHash, prevouts: &[TxOut], tx: &Transaction, label: &str) {
	assert!(Verifier::consensus(genesis).verify_tx(prevouts, tx).is_err(), "{}: consensus accepted invalid spend", label);
}

#[test]
fn htlc3_send_and_receive_enforce_landing_and_resist_output_sharing() {
	let genesis = BlockHash::from_byte_array(label32("htlc3 genesis"));
	let chain = Chain::new(genesis);
	let (owner, op, other) = (keypair("htlc3 owner"), keypair("htlc3 S"), keypair("htlc3 other"));
	let z = asset("htlc3 Z");
	let y = asset("htlc3 Y");
	let exit_delay = RelativeTime::from_units(254).unwrap();
	let op_delay = RelativeTime::from_units(84).unwrap();
	let preimage = label32("htlc3 preimage");
	let p_owner: [u8; 20] = label32("htlc3 P_owner")[..20].try_into().unwrap();
	let p_other: [u8; 20] = label32("htlc3 P_other")[..20].try_into().unwrap();
	let p_op: [u8; 20] = label32("htlc3 P_op")[..20].try_into().unwrap();
	let timeout = MedianTime::from_consensus(TIMEOUT).unwrap();

	let mk = |direction, salt: &str, allowance: u64| LeafPolicy {
		owner: xonly(&owner), operator: xonly(&op), salt: label32(salt), chain, exit_delay,
		htlc: Some(HtlcTerms { direction, payment_hash: sha256(&preimage), timeout, operator_delay: op_delay }),
		order: None,
		landing: Some(Landing { program: p_owner, allowance, own_index: true }.terms(z, V).unwrap()),
		channel: None, v2: false, claim: None, lock: None, lock_landing: None,
	};

	let send = mk(HtlcDirection::Send, "htlc3 send", ALLOWANCE);
	let recv = mk(HtlcDirection::Receive, "htlc3 recv", ALLOWANCE);
	assert_eq!(send.template(), Template::Htlc3);
	assert_eq!(recv.template(), Template::Htlc3);
	assert!(is_p2wpkh(&p2wpkh(&p_op)));
	assert!(!is_p2wpkh(&p2wsh(&label32("p2wsh"))));
	assert!(!is_p2wpkh(&op_true().script_pubkey()));

	let outpoint = OutPoint::new(Txid::from_raw_hash(sha256d::Hash::hash(b"htlc3 coin")), 0);
	let fee_outpoint = OutPoint::new(Txid::from_raw_hash(sha256d::Hash::hash(b"htlc3 fee")), 0);
	let fee_coin = FeeSource::Coin {
		outpoint: fee_outpoint,
		coin: explicit(y, 10_000, op_true().script_pubkey()),
		fee: FEE,
		change: op_true().script_pubkey(),
	};

	// ---- Collab path (K || P_owner) ----
	let dst = vec![ExplicitOutput::new(z, V - FEE, op_true().script_pubkey())];
	let msg = send.collab_message(z, V, &dst).unwrap();
	let pair = Pair { operator: sig(&op, &msg.digest), owner: sig(&owner, &msg.digest) };
	let collab = collab_tx(&send, outpoint, z, V, &dst, &pair, &FeeSource::Reserve).unwrap();
	verify_both(genesis, &collab.prevouts, &collab.tx);
	// Plain K or wrong landing program P_other refused.
	for (lbl, prefix) in [
		("plain K", chain.leaf_constant(&send.salt).to_vec()),
		("wrong P", chain.landing_prefix(&send.salt, &p_other)),
	] {
		let bad_m = arca_covenant::message::rebind_message(&prefix, z, V, &dst).unwrap();
		let bad_pair = Pair { operator: sig(&op, &bad_m.digest), owner: sig(&owner, &bad_m.digest) };
		let bad = collab_tx(&send, outpoint, z, V, &dst, &bad_pair, &FeeSource::Reserve).unwrap();
		assert_refused(genesis, &bad.prevouts, &bad.tx, lbl);
	}

	// ---- Send::claim (operator S -> any P2WPKH) ----
	let ok_op = [ExplicitOutput::new(z, V - FEE, p2wpkh(&p_op))];
	let ks = send.claim_tx(outpoint, z, V, &ok_op, &FeeSource::Reserve).unwrap();
	let sh = ks.sighash(genesis).unwrap();
	let claimed = ks.finish(HtlcTerms::claim_items(&sig(&op, &sh), &preimage));
	verify_both(genesis, &claimed.prevouts, &claimed.tx);
	assert_eq!(arca_covenant::witness::find_preimage(&claimed.tx.input[0].witness.script_witness, &sha256(&preimage)), Some(preimage));

	// Send::claim_tx rejects non-P2WPKH, P2WSH, wrong asset, and below min_value.
	assert!(matches!(send.claim_tx(outpoint, z, V, &[ExplicitOutput::new(z, V - FEE, op_true().script_pubkey())], &FeeSource::Reserve), Err(SpendError::Landing(_))));
	assert!(matches!(send.claim_tx(outpoint, z, V, &[ExplicitOutput::new(z, V - FEE, p2wsh(&label32("wsh")))], &FeeSource::Reserve), Err(SpendError::Landing(_))));
	assert!(matches!(send.claim_tx(outpoint, z, V, &[ExplicitOutput::new(z, V - ALLOWANCE - 1, p2wpkh(&p_op))], &FeeSource::Reserve), Err(SpendError::Landing(_))));
	// Consensus itself also refuses P2WSH, taproot, wrong asset, and min_value - 1.
	for (lbl, out_spk, out_asset, out_val) in [
		("send claim -> p2wsh", p2wsh(&label32("wsh")), z, V - FEE),
		("send claim -> taproot", op_true().script_pubkey(), z, V - FEE),
		("send claim -> wrong asset", p2wpkh(&p_op), y, V - FEE),
		("send claim -> below min", p2wpkh(&p_op), z, V - ALLOWANCE - 1),
	] {
		let mut sp = Spend::new(0)
			.input(outpoint, explicit(z, V, send.script_pubkey()), op_delay.to_sequence())
			.outputs(vec![explicit(out_asset, out_val, out_spk), fee(z, V - out_val)]);
		let sh = arca_covenant::sign::script_spend_sighash(&sp.tx, 0, &sp.prevouts, &send.claim_script().unwrap(), genesis).unwrap();
		sp.witness(0, send.claim_witness(&sig(&op, &sh), &preimage).unwrap());
		assert_refused(genesis, &sp.prevouts, &sp.tx, lbl);
	}

	// ---- Send::refund (owner -> exact P2WPKH(P_owner)) ----
	let ok_owner = [ExplicitOutput::new(z, V - FEE, p2wpkh(&p_owner))];
	let ks = send.refund_tx(outpoint, z, V, &ok_owner, &FeeSource::Reserve).unwrap();
	let sh = ks.sighash(genesis).unwrap();
	let refunded = ks.finish(vec![sig(&owner, &sh).as_ref().to_vec()]);
	verify_both(genesis, &refunded.prevouts, &refunded.tx);
	// Early CSV / early CLTV / wrong preimage must fail consensus on htlc-3.
	let mut early_csv = Spend::new(0)
		.input(outpoint, explicit(z, V, send.script_pubkey()), RelativeTime::from_units(op_delay.units() - 1).unwrap().to_sequence())
		.outputs(vec![ok_op[0].txout(), fee(z, FEE)]);
	let sh_ec = arca_covenant::sign::script_spend_sighash(&early_csv.tx, 0, &early_csv.prevouts, &send.claim_script().unwrap(), genesis).unwrap();
	early_csv.witness(0, send.claim_witness(&sig(&op, &sh_ec), &preimage).unwrap());
	assert_refused(genesis, &early_csv.prevouts, &early_csv.tx, "htlc-3 Send claim before CSV");

	let mut bad_pre = Spend::new(0)
		.input(outpoint, explicit(z, V, send.script_pubkey()), op_delay.to_sequence())
		.outputs(vec![ok_op[0].txout(), fee(z, FEE)]);
	let sh_bp = arca_covenant::sign::script_spend_sighash(&bad_pre.tx, 0, &bad_pre.prevouts, &send.claim_script().unwrap(), genesis).unwrap();
	bad_pre.witness(0, send.claim_witness(&sig(&op, &sh_bp), &label32("wrong preimage")).unwrap());
	assert_refused(genesis, &bad_pre.prevouts, &bad_pre.tx, "htlc-3 Send claim wrong preimage");

	let mut early_cltv = Spend::new(TIMEOUT - 1)
		.input(outpoint, explicit(z, V, send.script_pubkey()), exit_delay.to_sequence())
		.outputs(vec![ok_owner[0].txout(), fee(z, FEE)]);
	let sh_et = arca_covenant::sign::script_spend_sighash(&early_cltv.tx, 0, &early_cltv.prevouts, &send.refund_script().unwrap(), genesis).unwrap();
	early_cltv.witness(0, send.refund_witness(&sig(&owner, &sh_et)).unwrap());
	assert_refused(genesis, &early_cltv.prevouts, &early_cltv.tx, "htlc-3 Send refund before CLTV");

	// Reject wrong P2WPKH program P_other both in refund_tx and in consensus.
	assert!(matches!(send.refund_tx(outpoint, z, V, &[ExplicitOutput::new(z, V - FEE, p2wpkh(&p_other))], &FeeSource::Reserve), Err(SpendError::Landing(_))));
	let mut sp = Spend::new(TIMEOUT)
		.input(outpoint, explicit(z, V, send.script_pubkey()), exit_delay.to_sequence())
		.outputs(vec![explicit(z, V - FEE, p2wpkh(&p_other)), fee(z, FEE)]);
	let sh = arca_covenant::sign::script_spend_sighash(&sp.tx, 0, &sp.prevouts, &send.refund_script().unwrap(), genesis).unwrap();
	sp.witness(0, send.refund_witness(&sig(&owner, &sh)).unwrap());
	assert_refused(genesis, &sp.prevouts, &sp.tx, "send refund -> wrong P2WPKH");

	// ---- Receive::claim (owner -> exact P2WPKH(P_owner)) & Receive::refund (S -> any P2WPKH) ----
	let ks = recv.claim_tx(outpoint, z, V, &ok_owner, &FeeSource::Reserve).unwrap();
	let sh = ks.sighash(genesis).unwrap();
	let r_claimed = ks.finish(HtlcTerms::claim_items(&sig(&owner, &sh), &preimage));
	verify_both(genesis, &r_claimed.prevouts, &r_claimed.tx);
	assert_eq!(arca_covenant::witness::find_preimage(&r_claimed.tx.input[0].witness.script_witness, &sha256(&preimage)), Some(preimage));
	assert!(matches!(recv.claim_tx(outpoint, z, V, &[ExplicitOutput::new(z, V - FEE, p2wpkh(&p_other))], &FeeSource::Reserve), Err(SpendError::Landing(_))));

	let ks = recv.refund_tx(outpoint, z, V, &ok_op, &FeeSource::Reserve).unwrap();
	let sh = ks.sighash(genesis).unwrap();
	let r_refunded = ks.finish(vec![sig(&op, &sh).as_ref().to_vec()]);
	verify_both(genesis, &r_refunded.prevouts, &r_refunded.tx);
	assert!(matches!(recv.refund_tx(outpoint, z, V, &[ExplicitOutput::new(z, V - FEE, p2wsh(&label32("wsh")))], &FeeSource::Reserve), Err(SpendError::Landing(_))));

	// ---- Zero-allowance non-fee asset + FeeSource::Coin ----
	let zero_recv = mk(HtlcDirection::Receive, "htlc3 zero allow", 0);
	assert!(matches!(zero_recv.claim_tx(outpoint, z, V, &[ExplicitOutput::new(z, V - FEE, p2wpkh(&p_owner))], &FeeSource::Reserve), Err(SpendError::Landing(_))));
	let ks = zero_recv.claim_tx(outpoint, z, V, &[ExplicitOutput::new(z, V, p2wpkh(&p_owner))], &fee_coin).unwrap();
	let sh = ks.sighash(genesis).unwrap();
	let mut ext = ks.finish(HtlcTerms::claim_items(&sig(&owner, &sh), &preimage));
	ext.tx.input[1].witness.script_witness = op_true_witness();
	verify_both(genesis, &ext.prevouts, &ext.tx);

	// ---- Two-coin output-sharing attack (#763): refused! ----
	let recv2 = mk(HtlcDirection::Receive, "htlc3 recv 2", ALLOWANCE);
	let mut share = Spend::new(0)
		.fake_input("htlc3 share 0", explicit(z, V, recv.script_pubkey()), exit_delay.to_sequence())
		.fake_input("htlc3 share 1", explicit(z, V, recv2.script_pubkey()), exit_delay.to_sequence())
		.outputs(vec![
			explicit(z, V - FEE, p2wpkh(&p_owner)),
			explicit(z, V - FEE, op_true().script_pubkey()), // siphoned to unfreezable taproot!
			fee(z, 2 * FEE),
		]);
	for (idx, lf) in [(0, &recv), (1, &recv2)] {
		let sh = arca_covenant::sign::script_spend_sighash(&share.tx, idx, &share.prevouts, &lf.claim_script().unwrap(), genesis).unwrap();
		share.witness(idx, lf.claim_witness(&sig(&owner, &sh), &preimage).unwrap());
	}
	assert_refused(genesis, &share.prevouts, &share.tx, "two htlc-3 coins sharing output 0");

	// When both output 0 and output 1 pay P2WPKH(P_owner), both inputs pass!
	let mut honest = Spend::new(0)
		.fake_input("htlc3 honest 0", explicit(z, V, recv.script_pubkey()), exit_delay.to_sequence())
		.fake_input("htlc3 honest 1", explicit(z, V, recv2.script_pubkey()), exit_delay.to_sequence())
		.outputs(vec![
			explicit(z, V - FEE, p2wpkh(&p_owner)),
			explicit(z, V - FEE, p2wpkh(&p_owner)),
			fee(z, 2 * FEE),
		]);
	for (idx, lf) in [(0, &recv), (1, &recv2)] {
		let sh = arca_covenant::sign::script_spend_sighash(&honest.tx, idx, &honest.prevouts, &lf.claim_script().unwrap(), genesis).unwrap();
		honest.witness(idx, lf.claim_witness(&sig(&owner, &sh), &preimage).unwrap());
	}
	verify_both(genesis, &honest.prevouts, &honest.tx);
	let _ = other;
}

#[test]
fn htlc4_all_branches_attacks_and_zero_allowance() {
	let genesis = BlockHash::from_byte_array(label32("htlc4 genesis"));
	let chain = Chain::new(genesis);
	let (q, s, p) = (keypair("htlc4 Q"), keypair("htlc4 S"), keypair("htlc4 P"));
	let z = asset("htlc4 Z");
	let y = asset("htlc4 Y");
	let exit_delay = RelativeTime::from_units(254).unwrap();
	let refund_delay = RelativeTime::from_units(262).unwrap();
	let timeout = MedianTime::from_consensus(TIMEOUT).unwrap();
	let preimage = label32("htlc4 preimage");
	let p_q: [u8; 20] = label32("htlc4 P_Q")[..20].try_into().unwrap();
	let p_p: [u8; 20] = label32("htlc4 P_P")[..20].try_into().unwrap();

	let mk = |salt: &str, allowance: u64| LockPolicy {
		owner: xonly(&q), operator: xonly(&s), salt: label32(salt), chain, exit_delay,
		terms: LockTerms { payment_hash: sha256(&preimage), timeout, refunder: xonly(&p), refund_delay },
		landing: Some(LockLanding { payee_program: p_q, payer_program: p_p, asset: z, min_value: V - allowance }),
	};
	let lock = mk("htlc4 lock", ALLOWANCE);
	lock.check_purchase().unwrap();
	assert_eq!(lock.template(), Template::Htlc4);

	let outpoint = OutPoint::new(Txid::from_raw_hash(sha256d::Hash::hash(b"htlc4 coin")), 0);
	let fee_outpoint = OutPoint::new(Txid::from_raw_hash(sha256d::Hash::hash(b"htlc4 fee")), 0);
	let fee_coin = FeeSource::Coin {
		outpoint: fee_outpoint,
		coin: explicit(y, 10_000, op_true().script_pubkey()),
		fee: FEE,
		change: op_true().script_pubkey(),
	};

	// ---- CLAIM-C (K || P_Q) and REFUND-C (K || P_P) ----
	let out_c = [ExplicitOutput::new(z, V - FEE, op_true().script_pubkey())];
	let mc = lock.collab_claim_message(z, V, &out_c).unwrap();
	let mr = lock.collab_refund_message(z, V, &out_c).unwrap();
	assert_ne!(mc.digest, mr.digest, "CLAIM-C and REFUND-C use distinct landing prefixes P_Q vs P_P");

	let pair_c = Pair { operator: sig(&s, &mc.digest), owner: sig(&q, &mc.digest) };
	let claim_c = collab_tx(&LockSpender { policy: lock, spend: LockSpend::Claim { preimage } },
		outpoint, z, V, &out_c, &pair_c, &FeeSource::Reserve).unwrap();
	verify_both(genesis, &claim_c.prevouts, &claim_c.tx);

	let pair_r = Pair { operator: sig(&s, &mr.digest), owner: sig(&p, &mr.digest) };
	let refund_c = collab_tx(&LockSpender { policy: lock, spend: LockSpend::Refund },
		outpoint, z, V, &out_c, &pair_r, &FeeSource::Reserve).unwrap();
	verify_both(genesis, &refund_c.prevouts, &refund_c.tx);

	// Wrong-prefix signature on CLAIM-C (signed over P_P instead of P_Q) is refused.
	let wrong_pair_c = Pair { operator: sig(&s, &mr.digest), owner: sig(&q, &mr.digest) };
	let bad_cc = collab_tx(&LockSpender { policy: lock, spend: LockSpend::Claim { preimage } },
		outpoint, z, V, &out_c, &wrong_pair_c, &FeeSource::Reserve).unwrap();
	assert_refused(genesis, &bad_cc.prevouts, &bad_cc.tx, "CLAIM-C signed over P_P");

	// ---- CLAIM (Q alone -> P2WPKH(P_Q) under K || P_Q || 0x01) ----
	let out_q = [ExplicitOutput::new(z, V - FEE, p2wpkh(&p_q))];
	let mq = lock.claim_message(z, V, &out_q).unwrap();
	let u_claim = lock.claim_tx(outpoint, z, V, &out_q, &FeeSource::Reserve, &sig(&q, &mq.digest), &preimage).unwrap();
	verify_both(genesis, &u_claim.prevouts, &u_claim.tx);

	// m = 2 committed outputs on htlc-4 CLAIM (output 0 is P2WPKH(P_Q) >= min_value, output 1 is change).
	let out_q_m2 = [
		ExplicitOutput::new(z, V - ALLOWANCE, p2wpkh(&p_q)),
		ExplicitOutput::new(z, ALLOWANCE - FEE, op_true().script_pubkey()),
	];
	let mq2 = lock.claim_message(z, V, &out_q_m2).unwrap();
	let u_claim_m2 = lock.claim_tx(outpoint, z, V, &out_q_m2, &FeeSource::Reserve, &sig(&q, &mq2.digest), &preimage).unwrap();
	verify_both(genesis, &u_claim_m2.prevouts, &u_claim_m2.tx);

	// Early CSV, wrong preimage, and early CLTV must fail consensus on htlc-4.
	let mut early_q_csv = Spend::new(0)
		.input(outpoint, explicit(z, V, lock.script_pubkey()), RelativeTime::from_units(exit_delay.units() - 1).unwrap().to_sequence())
		.outputs(vec![out_q[0].txout(), fee(z, FEE)]);
	early_q_csv.witness(0, lock.claim_witness(&sig(&q, &mq.digest), 1, &preimage));
	assert_refused(genesis, &early_q_csv.prevouts, &early_q_csv.tx, "htlc-4 CLAIM before CSV");

	let mut bad_q_pre = Spend::new(0)
		.input(outpoint, explicit(z, V, lock.script_pubkey()), exit_delay.to_sequence())
		.outputs(vec![out_q[0].txout(), fee(z, FEE)]);
	bad_q_pre.witness(0, lock.claim_witness(&sig(&q, &mq.digest), 1, &label32("wrong preimage")));
	assert_refused(genesis, &bad_q_pre.prevouts, &bad_q_pre.tx, "htlc-4 CLAIM wrong preimage");

	// CLAIM paying P_P instead of P_Q refused by both claim_tx and consensus.
	let out_p = [ExplicitOutput::new(z, V - FEE, p2wpkh(&p_p))];
	assert!(matches!(lock.claim_tx(outpoint, z, V, &out_p, &FeeSource::Reserve, &sig(&q, &mq.digest), &preimage), Err(SpendError::Landing(_))));
	let mq_bad = lock.claim_message(z, V, &out_p).unwrap();
	let mut sp_bad = Spend::new(0)
		.input(outpoint, explicit(z, V, lock.script_pubkey()), exit_delay.to_sequence())
		.outputs(vec![out_p[0].txout(), fee(z, FEE)]);
	sp_bad.witness(0, lock.claim_witness(&sig(&q, &mq_bad.digest), 1, &preimage));
	assert_refused(genesis, &sp_bad.prevouts, &sp_bad.tx, "CLAIM landing to P_P instead of P_Q");

	// ---- REFUND (P alone -> P2WPKH(P_P) under K || P_P || 0x02) ----
	let mp = lock.refund_message(z, V, &out_p).unwrap();
	let u_refund = lock.refund_tx(outpoint, z, V, &out_p, &FeeSource::Reserve, &sig(&p, &mp.digest)).unwrap();
	verify_both(genesis, &u_refund.prevouts, &u_refund.tx);
	assert!(matches!(lock.refund_tx(outpoint, z, V, &out_q, &FeeSource::Reserve, &sig(&p, &mp.digest)), Err(SpendError::Landing(_))));

	// Early CLTV and early CSV on REFUND must fail consensus.
	let mut early_p_cltv = Spend::new(TIMEOUT - 1)
		.input(outpoint, explicit(z, V, lock.script_pubkey()), refund_delay.to_sequence())
		.outputs(vec![out_p[0].txout(), fee(z, FEE)]);
	early_p_cltv.witness(0, lock.refund_witness(&sig(&p, &mp.digest), 1));
	assert_refused(genesis, &early_p_cltv.prevouts, &early_p_cltv.tx, "htlc-4 REFUND before CLTV");

	let mut early_p_csv = Spend::new(TIMEOUT)
		.input(outpoint, explicit(z, V, lock.script_pubkey()), RelativeTime::from_units(refund_delay.units() - 1).unwrap().to_sequence())
		.outputs(vec![out_p[0].txout(), fee(z, FEE)]);
	early_p_csv.witness(0, lock.refund_witness(&sig(&p, &mp.digest), 1));
	assert_refused(genesis, &early_p_csv.prevouts, &early_p_csv.tx, "htlc-4 REFUND before CSV");

	// Cross-branch replay: CLAIM-C signature of Q cannot open CLAIM.
	let mut replay = Spend::new(0)
		.input(outpoint, explicit(z, V, lock.script_pubkey()), exit_delay.to_sequence())
		.outputs(vec![out_q[0].txout(), fee(z, FEE)]);
	let mc_q = lock.collab_claim_message(z, V, &out_q).unwrap();
	replay.witness(0, lock.claim_witness(&sig(&q, &mc_q.digest), 1, &preimage));
	assert_refused(genesis, &replay.prevouts, &replay.tx, "CLAIM-C sig replayed on CLAIM");

	// ---- Zero-allowance non-fee asset + FeeSource::Coin (watchtower ending) ----
	let zero_lock = mk("htlc4 zero allow", 0);
	let full_q = [ExplicitOutput::new(z, V, p2wpkh(&p_q))];
	let mq_full = zero_lock.claim_message(z, V, &full_q).unwrap();
	let mut ext_claim = zero_lock.claim_tx(outpoint, z, V, &full_q, &fee_coin, &sig(&q, &mq_full.digest), &preimage).unwrap();
	ext_claim.tx.input[1].witness.script_witness = op_true_witness();
	verify_both(genesis, &ext_claim.prevouts, &ext_claim.tx);

	let full_p = [ExplicitOutput::new(z, V, p2wpkh(&p_p))];
	let mp_full = zero_lock.refund_message(z, V, &full_p).unwrap();
	let mut ext_refund = zero_lock.refund_tx(outpoint, z, V, &full_p, &fee_coin, &sig(&p, &mp_full.digest)).unwrap();
	ext_refund.tx.input[1].witness.script_witness = op_true_witness();
	verify_both(genesis, &ext_refund.prevouts, &ext_refund.tx);

	// ---- Input-index shifting attack: htlc-4 at input[1] signing m=1 over taproot output[0] ----
	let shift_out0 = ExplicitOutput::new(z, V - FEE, op_true().script_pubkey());
	let mq_shift = lock.claim_message(z, V, std::slice::from_ref(&shift_out0)).unwrap();
	let mut shift_attack = Spend::new(0)
		.fake_input("attacker dummy 0", explicit(y, 5_000, op_true().script_pubkey()), 0xffff_ffff)
		.input(outpoint, explicit(z, V, lock.script_pubkey()), exit_delay.to_sequence())
		.outputs(vec![
			shift_out0.txout(),
			explicit(y, 5_000 - FEE, op_true().script_pubkey()), // output[1] is NOT P2WPKH(P_Q)!
			fee(y, FEE),
			fee(z, FEE),
		]);
	shift_attack.witness(0, op_true_witness());
	shift_attack.witness(1, lock.claim_witness(&sig(&q, &mq_shift.digest), 1, &preimage));
	assert_refused(genesis, &shift_attack.prevouts, &shift_attack.tx, "input-index shift siphoning htlc-4 to taproot output[0]");
}

#[test]
fn htlc3_accumulator_and_leaf_record_round_trips() {
	let genesis = BlockHash::from_byte_array(label32("htlc3 acc genesis"));
	let chain = Chain::new(genesis);
	let (s, a0, a1) = (keypair("acc S"), keypair("acc A0"), keypair("acc A1"));
	let z = asset("acc Z");
	let exit_delay = RelativeTime::from_units(254).unwrap();
	let op_delay = RelativeTime::from_units(84).unwrap();
	let timeout = MedianTime::from_consensus(TIMEOUT).unwrap();
	let preimage = label32("acc payment");
	let p0: [u8; 20] = label32("acc P0")[..20].try_into().unwrap();
	let p1: [u8; 20] = label32("acc P1")[..20].try_into().unwrap();

	let leaves = vec![
		LeafSpec {
			template: Template::Htlc3, owner: xonly(&a0), value: V,
			owner_nonce: label32("acc on 0"), operator_nonce: label32("acc opn 0"),
			exit_delay, unlock_hash: sha256(&label32("acc entry 0")),
			htlc: Some(HtlcTerms { direction: HtlcDirection::Receive, payment_hash: sha256(&preimage), timeout, operator_delay: op_delay }),
			order: None,
			landing: Some(Landing { program: p0, allowance: ALLOWANCE, own_index: true }),
			channel: None, claim: None,
		},
		LeafSpec {
			template: Template::Htlc3, owner: xonly(&a1), value: V + 1_000,
			owner_nonce: label32("acc on 1"), operator_nonce: label32("acc opn 1"),
			exit_delay, unlock_hash: sha256(&label32("acc entry 1")),
			htlc: Some(HtlcTerms { direction: HtlcDirection::Send, payment_hash: sha256(&preimage), timeout, operator_delay: op_delay }),
			order: None,
			landing: Some(Landing { program: p1, allowance: ALLOWANCE, own_index: true }),
			channel: None, claim: None,
		},
	];

	// Tree (no-sweep) + Accumulator (no-sweep): both build and round-trip htlc-3.
	let schedule = ClockSchedule::never(xonly(&s));
	let tparams = TreeParams {
		asset: z, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: true, radix: 4,
		reserve: ReserveRule::Fixed { node: 2_500, entry: 1_000 }, min_leaf: 100,
	};
	let tree = Tree::build(tparams.clone(), &leaves).unwrap();
	for i in 0..2 {
		let rec = tree.record(i);
		assert_eq!(rec.template, Template::Htlc3);
		let bytes = rec.to_bytes().unwrap();
		assert_eq!(LeafRecord::from_bytes(&bytes).unwrap(), rec);
		let j = rec.to_json_string().unwrap();
		assert_eq!(LeafRecord::from_json_str(&j).unwrap(), rec);
		// Flipping own_index to false must be rejected by check().
		let mut bad = rec.clone();
		bad.landing.as_mut().unwrap().own_index = false;
		assert!(bad.check().is_err());
	}
	assert!(Template::Htlc3.in_batch());
	assert!(!Template::Htlc4.in_batch());

	// Accumulator batch with htlc-3 leaves.
	let acc = Accumulator::build(AccumulatorParams::from(&tparams), &leaves).unwrap();
	let round = Transaction {
		version: 2, lock_time: LockTime::ZERO,
		input: vec![TxIn::default()],
		output: vec![acc.batch_output().txout(), fee(z, 1_000)],
	};
	let policy = WalletPolicy::no_sweep(chain, xonly(&s), MedianTime::from_consensus(1_791_000_000).unwrap());
	for (i, kp) in [(0, &a0), (1, &a1)] {
		let rec = acc.record(i);
		assert_eq!(rec.template, Template::Htlc3);
		let bytes = rec.to_bytes().unwrap();
		let decoded = AccumulatorRecord::from_bytes(&bytes).unwrap();
		assert_eq!(decoded, rec);
		let valid = decoded.validate(&round, &policy, &xonly(kp), &leaves[i].owner_nonce).unwrap();
		assert_eq!(valid.leaf.template(), Template::Htlc3);
		let t = MedianTime::from_consensus(1_791_000_000).unwrap();
		let auth = ExitAuth { by_operator: false, time: t, signature: sig(kp, &valid.exit_digest(t)) };
		let exit = valid.exit_tx(&valid.policy, OutPoint::new(round.txid(), 0), valid.total, &auth, &FeeSource::Reserve).unwrap();
		valid.policy.check(&chain, &exit.tx, 0, &exit.prevouts[0], &valid.exit, &auth).unwrap();
		Verifier::consensus(genesis).verify_tx(&exit.prevouts, &exit.tx).unwrap();
		let entry_pre = label32(&format!("acc entry {}", i));
		let unlock = valid.entry_tx(OutPoint::new(exit.tx.txid(), 0), &entry_pre, &FeeSource::Reserve).unwrap();
		verify_both(genesis, &unlock.prevouts, &unlock.tx);
	}
}

#[test]
fn htlc3_and_htlc4_coin_records_and_bond_equivocation_slashing() {
	let genesis = BlockHash::from_byte_array(label32("htlc34 transfer genesis"));
	let chain = Chain::new(genesis);
	let (s, payer, payee, refunder, next_q, next_p, w) = (
		keypair("t S"), keypair("t payer"), keypair("t Q"), keypair("t P"),
		keypair("t next Q"), keypair("t next P"), keypair("t bond W"),
	);
	let z = asset("t Z");
	let fee_asset = asset("t fee");
	let timeout = MedianTime::from_consensus(TIMEOUT).unwrap();
	let preimage = label32("t preimage");
	let exit_delay = RelativeTime::from_units(254).unwrap();
	let refund_delay = RelativeTime::from_units(262).unwrap();
	let op_delay = RelativeTime::from_units(84).unwrap();
	let p_payer: [u8; 20] = label32("t P_payer")[..20].try_into().unwrap();
	let p_q: [u8; 20] = label32("t P_Q")[..20].try_into().unwrap();
	let p_p: [u8; 20] = label32("t P_P")[..20].try_into().unwrap();

	let board = BoardRecord {
		template: Template::Board1,
		owner: xonly(&payer), owner_nonce: label32("t board on"), operator_nonce: label32("t board opn"),
		exit_delay, asset: z, value: V, chain, operator: xonly(&s),
		landing: Some(Landing { program: p_payer, allowance: ALLOWANCE, own_index: true }),
	};
	let board_tx = Transaction {
		version: 2, lock_time: LockTime::ZERO,
		input: vec![TxIn::default()],
		output: vec![board.output().txout()],
	};
	let board_rec = CoinRecord::Board(board);
	let policy_at = |t: u32| WalletPolicy::new(chain, xonly(&s), MedianTime::from_consensus(t).unwrap());
	let board_valid = board_rec.resolve(std::slice::from_ref(&board_tx), &policy_at(1_799_000_000)).unwrap();

	// ---- 1. CoinRecord::Transfer tag 11 (htlc-3) ----
	let htlc3_val = V - 2_000;
	let htlc3_leaf = NewLeaf {
		owner: xonly(&payee), owner_nonce: label32("t h3 on"), creator_nonce: label32("t h3 cn"),
		exit_delay,
		htlc: Some(HtlcTerms { direction: HtlcDirection::Send, payment_hash: sha256(&preimage), timeout, operator_delay: op_delay }),
		landing: Some(Landing { program: p_q, allowance: ALLOWANCE, own_index: true }.terms(z, htlc3_val).unwrap()),
		v2: false, lock: None, lock_landing: None,
	};
	let htlc3_out = ExplicitOutput::new(z, htlc3_val, htlc3_leaf.policy(xonly(&s), chain).script_pubkey());
	let plan_h3 = TransferPlan {
		inputs: vec![(board_valid.clone(), V - 1_000)],
		outputs: vec![htlc3_out.clone()],
		checkpoint_exit: false,
		locks: vec![None],
	};
	let cp_h3 = plan_h3.checkpoint_message(0).unwrap().digest;
	let re_h3 = plan_h3.reassignment_message(0).unwrap().digest;
	let htlc3_rec = CoinRecord::Transfer(Box::new(Transfer {
		inputs: vec![TransferInput {
			coin: board_rec.clone(), checkpoint_value: V - 1_000,
			checkpoint: Pair { operator: sig(&s, &cp_h3), owner: sig(&payer, &cp_h3) },
			reassignment: Pair { operator: sig(&s, &re_h3), owner: sig(&payer, &re_h3) },
			exit: false, lock: None,
		}],
		outputs: vec![htlc3_out],
		index: 0,
		leaf: htlc3_leaf,
	}));
	let h3_bytes = htlc3_rec.to_bytes().unwrap();
	assert_eq!(h3_bytes[1], 11, "htlc-3 transfer uses tag 11");
	assert_eq!(CoinRecord::from_bytes(&h3_bytes).unwrap(), htlc3_rec);
	assert_eq!(htlc3_rec.landing().map(|l| l.program), Some(p_q));
	assert_eq!(htlc3_rec.refund_landing(), None);
	assert!(htlc3_rec.has_htlc_3());
	assert!(!htlc3_rec.has_htlc_4());
	assert!(htlc3_rec.has_htlc_3_or_4());
	let h3_valid = htlc3_rec.validate(std::slice::from_ref(&board_tx), &policy_at(1_799_000_000), &xonly(&payee), &htlc3_leaf.owner_nonce).unwrap();
	assert_eq!(h3_valid.leaf.template(), Template::Htlc3);

	// Unknown tag 13 -> is_unknown_format() == true.
	let unknown_tag = CoinRecord::from_bytes(&[1, 13]).unwrap_err();
	assert!(matches!(unknown_tag, TransferError::Tag(13)));
	assert!(unknown_tag.is_unknown_format());

	// ---- 2. CoinRecord::Transfer tag 12 (htlc-4) ----
	let htlc4_val = V - 2_000;
	let htlc4_leaf = NewLeaf {
		owner: xonly(&payee), owner_nonce: label32("t h4 on"), creator_nonce: label32("t h4 cn"),
		exit_delay, htlc: None, landing: None, v2: false,
		lock: Some(LockTerms { payment_hash: sha256(&preimage), timeout, refunder: xonly(&refunder), refund_delay }),
		lock_landing: Some(LockLanding { payee_program: p_q, payer_program: p_p, asset: z, min_value: htlc4_val - ALLOWANCE }),
	};
	let htlc4_out = ExplicitOutput::new(z, htlc4_val, htlc4_leaf.policy(xonly(&s), chain).script_pubkey());
	let plan_h4 = TransferPlan {
		inputs: vec![(board_valid, V - 1_000)],
		outputs: vec![htlc4_out.clone()],
		checkpoint_exit: false,
		locks: vec![None],
	};
	let cp_h4 = plan_h4.checkpoint_message(0).unwrap().digest;
	let re_h4 = plan_h4.reassignment_message(0).unwrap().digest;
	let htlc4_rec = CoinRecord::Transfer(Box::new(Transfer {
		inputs: vec![TransferInput {
			coin: board_rec, checkpoint_value: V - 1_000,
			checkpoint: Pair { operator: sig(&s, &cp_h4), owner: sig(&payer, &cp_h4) },
			reassignment: Pair { operator: sig(&s, &re_h4), owner: sig(&payer, &re_h4) },
			exit: false, lock: None,
		}],
		outputs: vec![htlc4_out],
		index: 0,
		leaf: htlc4_leaf,
	}));
	let h4_bytes = htlc4_rec.to_bytes().unwrap();
	assert_eq!(h4_bytes[1], 12, "htlc-4 transfer uses tag 12");
	assert_eq!(CoinRecord::from_bytes(&h4_bytes).unwrap(), htlc4_rec);
	assert!(htlc4_rec.is_lock());
	assert_eq!(htlc4_rec.landing().map(|l| l.program), Some(p_q));
	assert_eq!(htlc4_rec.refund_landing().map(|l| l.program), Some(p_p));
	assert!(!htlc4_rec.has_htlc_3());
	assert!(htlc4_rec.has_htlc_4());
	assert!(htlc4_rec.has_htlc_3_or_4());
	let h4_valid = htlc4_rec.validate(std::slice::from_ref(&board_tx), &policy_at(1_799_000_000), &xonly(&payee), &htlc4_leaf.owner_nonce).unwrap();
	assert_eq!(h4_valid.leaf.template(), Template::Htlc4);
	assert!(!h4_valid.exit_allowed());

	// ---- 3. Operator equivocates on htlc-4: co-signs BOTH CLAIM-C (to Q) AND REFUND-C (to P) ----
	let next_val = htlc4_val - 2_000;
	let next_q_leaf = NewLeaf {
		owner: xonly(&next_q), owner_nonce: label32("t next q on"), creator_nonce: label32("t next q cn"),
		exit_delay, htlc: None,
		landing: Some(Landing { program: p_q, allowance: ALLOWANCE, own_index: true }.terms(z, next_val).unwrap()),
		v2: false, lock: None, lock_landing: None,
	};
	let next_q_out = ExplicitOutput::new(z, next_val, next_q_leaf.policy(xonly(&s), chain).script_pubkey());
	let plan_claim = TransferPlan {
		inputs: vec![(h4_valid.clone(), htlc4_val - 1_000)],
		outputs: vec![next_q_out.clone()],
		checkpoint_exit: false,
		locks: vec![Some(LockSpend::Claim { preimage })],
	};
	let cp_q = plan_claim.checkpoint_message(0).unwrap().digest;
	let re_q = plan_claim.reassignment_message(0).unwrap().digest;
	let claimed_rec = CoinRecord::Transfer(Box::new(Transfer {
		inputs: vec![TransferInput {
			coin: htlc4_rec.clone(), checkpoint_value: htlc4_val - 1_000,
			checkpoint: Pair { operator: sig(&s, &cp_q), owner: sig(&payee, &cp_q) },
			reassignment: Pair { operator: sig(&s, &re_q), owner: sig(&payee, &re_q) },
			exit: false, lock: Some(LockSpend::Claim { preimage }),
		}],
		outputs: vec![next_q_out],
		index: 0,
		leaf: next_q_leaf,
	}));
	assert_eq!(CoinRecord::from_bytes(&claimed_rec.to_bytes().unwrap()).unwrap(), claimed_rec);
	assert!(claimed_rec.has_htlc_4());
	let claimed_valid = claimed_rec.validate(std::slice::from_ref(&board_tx), &policy_at(1_799_000_000), &xonly(&next_q), &next_q_leaf.owner_nonce).unwrap();

	let next_p_leaf = NewLeaf {
		owner: xonly(&next_p), owner_nonce: label32("t next p on"), creator_nonce: label32("t next p cn"),
		exit_delay, htlc: None,
		landing: Some(Landing { program: p_p, allowance: ALLOWANCE, own_index: true }.terms(z, next_val).unwrap()),
		v2: false, lock: None, lock_landing: None,
	};
	let next_p_out = ExplicitOutput::new(z, next_val, next_p_leaf.policy(xonly(&s), chain).script_pubkey());
	let plan_refund = TransferPlan {
		inputs: vec![(h4_valid.clone(), htlc4_val - 1_000)],
		outputs: vec![next_p_out.clone()],
		checkpoint_exit: false,
		locks: vec![Some(LockSpend::Refund)],
	};
	let cp_p = plan_refund.checkpoint_message(0).unwrap().digest;
	let re_p = plan_refund.reassignment_message(0).unwrap().digest;
	let refunded_rec = CoinRecord::Transfer(Box::new(Transfer {
		inputs: vec![TransferInput {
			coin: htlc4_rec.clone(), checkpoint_value: htlc4_val - 1_000,
			checkpoint: Pair { operator: sig(&s, &cp_p), owner: sig(&refunder, &cp_p) },
			reassignment: Pair { operator: sig(&s, &re_p), owner: sig(&refunder, &re_p) },
			exit: false, lock: Some(LockSpend::Refund),
		}],
		outputs: vec![next_p_out],
		index: 0,
		leaf: next_p_leaf,
	}));
	assert_eq!(CoinRecord::from_bytes(&refunded_rec.to_bytes().unwrap()).unwrap(), refunded_rec);
	// Before timeout, REFUND-C lineage is refused; at/after timeout it validates!
	assert!(matches!(refunded_rec.resolve(std::slice::from_ref(&board_tx), &policy_at(TIMEOUT - 1)), Err(TransferError::LockSpend(0))));
	assert_eq!(refunded_rec.latest_time(), TIMEOUT);
	let refunded_valid = refunded_rec.validate(std::slice::from_ref(&board_tx), &policy_at(TIMEOUT), &xonly(&next_p), &next_p_leaf.owner_nonce).unwrap();

	// Both checkpoint transactions verify on consensus!
	let lock_op = OutPoint::new(Txid::from_raw_hash(sha256d::Hash::hash(b"t lock outpoint")), 0);
	let ValidOrigin::Transfer { inputs: ref claim_ins, .. } = claimed_valid.origin else { unreachable!() };
	let ValidOrigin::Transfer { inputs: ref refund_ins, .. } = refunded_valid.origin else { unreachable!() };
	let claim_cp_tx = claim_ins[0].checkpoint_tx(lock_op, &FeeSource::Reserve).unwrap();
	let refund_cp_tx = refund_ins[0].checkpoint_tx(lock_op, &FeeSource::Reserve).unwrap();
	verify_both(genesis, &claim_cp_tx.prevouts, &claim_cp_tx.tx);
	verify_both(genesis, &refund_cp_tx.prevouts, &refund_cp_tx.tx);

	// BondPolicy slashes operator equivocation across CLAIM-C and REFUND-C (both from
	// off-chain cosigned_by AND from on-chain rebind_signed_in)!
	let bond_policy = BondPolicy::new(chain, xonly(&s), xonly(&w), RelativeTime::from_units(10).unwrap()).unwrap();
	let salt = h4_valid.leaf.salt;
	let claim_cosigned = bond::cosigned_by(&claimed_valid).into_iter().find(|c| c.salt == salt).expect("CLAIM-C cosigned");
	let refund_cosigned = bond::cosigned_by(&refunded_valid).into_iter().find(|c| c.salt == salt).expect("REFUND-C cosigned");
	assert_eq!(&claim_cosigned.signed.rest[..20], &p_q);
	assert_eq!(&refund_cosigned.signed.rest[..20], &p_p);

	let claim_onchain = bond::rebind_signed_in(&chain, &salt, &claim_cp_tx.tx, 0, &claim_cp_tx.prevouts[0]).expect("CLAIM-C onchain");
	let refund_onchain = bond::rebind_signed_in(&chain, &salt, &refund_cp_tx.tx, 0, &refund_cp_tx.prevouts[0]).expect("REFUND-C onchain");
	assert_eq!(claim_onchain, claim_cosigned.signed);
	assert_eq!(refund_onchain, refund_cosigned.signed);
	assert_eq!(claim_onchain.form, Form::Rebind);
	assert_eq!(refund_onchain.form, Form::Rebind);

	let evidence = Evidence { salt, a: claim_cosigned.signed, b: refund_onchain };
	assert_eq!(bond_policy.check(&evidence), Ok(()));
	let bond_coin = (
		OutPoint::new(Txid::from_raw_hash(sha256d::Hash::hash(b"t bond")), 0),
		explicit(z, 50_000_000, bond_policy.script_pubkey()),
	);
	let bond_fee = FeeSource::Coin {
		outpoint: OutPoint::new(Txid::from_raw_hash(sha256d::Hash::hash(b"t bond fee")), 0),
		coin: explicit(fee_asset, 20_000, op_true().script_pubkey()),
		fee: 2_000,
		change: op_true().script_pubkey(),
	};
	let mut slash = bond_policy.slash_tx(&[bond_coin], &evidence, &bond_fee).unwrap();
	slash.tx.input[1].witness.script_witness = op_true_witness();
	verify_both(genesis, &slash.prevouts, &slash.tx);
	let _ = (Signed { form: Form::Rebind, rest: vec![], signature: sig(&s, &[0; 32]) }, LandingError::Output { min: 0 });

	// ---- 4. Regression checks: malformed tag 11 delays, lock-mismatch checkpoint_message,
	//         non-batch template classification, RECORD_FORMATS gating, and equal landing programs ----

	// Tag 11 (htlc-3) with operator_delay >= exit_delay is refused on decode.
	let mut bad_h3_bytes = h3_bytes.clone();
	// In tag 11, leaf fields sit right at the tail:
	// [owner(32), owner_nonce(32), creator_nonce(32), exit_delay(2), dir(1), hash(32), timeout(4), op_delay(2), prog(20), allowance(8)]
	let op_delay_off = bad_h3_bytes.len() - 8 - 20 - 2;
	bad_h3_bytes[op_delay_off..op_delay_off + 2].copy_from_slice(&exit_delay.units().to_le_bytes());
	assert!(matches!(CoinRecord::from_bytes(&bad_h3_bytes), Err(TransferError::Decode(_))));

	// checkpoint_message refuses lock/spend mismatches and disallowed exits on both CoinTerms and TransferPlan,
	// and matches TransferPlan::checkpoint_message on both lock branches when exit is false.
	let h4_terms = htlc4_rec.terms().unwrap();
	assert_eq!(h4_terms.checkpoint_message(None, false, htlc4_val - 1_000).unwrap_err(), SpendError::LockSpend);
	assert_eq!(h4_terms.checkpoint_message(Some(LockSpend::Claim { preimage }), true, htlc4_val - 1_000).unwrap_err(), SpendError::CheckpointExit);
	assert_eq!(h4_terms.checkpoint_message(Some(LockSpend::Refund), true, htlc4_val - 1_000).unwrap_err(), SpendError::CheckpointExit);
	assert_eq!(h4_terms.checkpoint_message(Some(LockSpend::Claim { preimage }), false, htlc4_val - 1_000).unwrap().digest, cp_q);
	assert_eq!(h4_terms.checkpoint_message(Some(LockSpend::Refund), false, htlc4_val - 1_000).unwrap().digest, cp_p);
	let h3_terms = htlc3_rec.terms().unwrap();
	assert_eq!(h3_terms.checkpoint_message(Some(LockSpend::Refund), false, htlc3_val - 1_000).unwrap_err(), SpendError::LockSpend);
	assert_eq!(h3_terms.checkpoint_message(None, true, htlc3_val - 1_000).unwrap_err(), SpendError::CheckpointExit);
	let plan_h3_exit = TransferPlan {
		inputs: vec![(h3_valid.clone(), htlc3_val - 1_000)],
		outputs: vec![ExplicitOutput::new(z, htlc3_val - 2_000, p2wpkh(&p_q))],
		checkpoint_exit: true,
		locks: vec![None],
	};
	assert!(!plan_h3_exit.exit(0));
	assert_eq!(plan_h3_exit.checkpoint_message(0).unwrap().digest, h3_terms.checkpoint_message(None, false, htlc3_val - 1_000).unwrap().digest);
	let bad_plan_no_lock = TransferPlan {
		inputs: vec![(h4_valid.clone(), htlc4_val - 1_000)],
		outputs: vec![ExplicitOutput::new(z, htlc4_val - 2_000, p2wpkh(&p_q))],
		checkpoint_exit: false,
		locks: vec![None],
	};
	assert_eq!(bad_plan_no_lock.checkpoint_message(0).unwrap_err(), SpendError::LockSpend);
	let bad_plan_extra_lock = TransferPlan {
		inputs: vec![(h3_valid.clone(), htlc3_val - 1_000)],
		outputs: vec![ExplicitOutput::new(z, htlc3_val - 2_000, p2wpkh(&p_q))],
		checkpoint_exit: false,
		locks: vec![Some(LockSpend::Refund)],
	};
	assert_eq!(bad_plan_extra_lock.checkpoint_message(0).unwrap_err(), SpendError::LockSpend);

	// Landing value bounds (0, 1, MAX_VALUE, MAX_VALUE + 1, 1 << 63, u64::MAX) across Landing::terms, LockLanding::check,
	// and CoinRecord::from_bytes tags 11/12.
	let max_val = arca_covenant::record::MAX_VALUE;
	let l_zero = Landing { program: p_q, allowance: 0, own_index: true };
	assert!(l_zero.terms(z, 1).is_ok());
	assert!(l_zero.terms(z, max_val).is_ok());
	for bad in [0u64, max_val + 1, 1u64 << 63, u64::MAX] {
		assert_eq!(l_zero.terms(z, bad), Err(LandingError::Value(bad)));
		let ll = LockLanding { payee_program: p_q, payer_program: p_p, asset: z, min_value: bad.max(1) };
		assert!(ll.check(z, bad).is_err());
	}
	assert!(LockLanding { payee_program: p_q, payer_program: p_p, asset: z, min_value: 0 }.check(z, 100).is_err());
	// Tag 11 and tag 12 records with output value > MAX_VALUE are refused at from_bytes().
	for (tag, raw) in [(11u8, &h3_bytes), (12u8, &h4_bytes)] {
		let mut mutated = raw.clone();
		let needle = (V - 2_000).to_le_bytes();
		let pos = mutated.windows(8).rposition(|w| w == needle).expect("output value");
		mutated[pos..pos + 8].copy_from_slice(&(1u64 << 63).to_le_bytes());
		assert!(matches!(CoinRecord::from_bytes(&mutated), Err(TransferError::Landing(_))), "tag {} signed-64 value refused", tag);
	}

	// LeafRecord and AccumulatorRecord reject out-of-round templates (htlc-4) with
	// kind() == "template" and is_unknown_format() == false.
	let lr_err = LeafRecord::from_bytes(&[arca_covenant::record::RECORD_VERSION, Template::HTLC, 4]).unwrap_err();
	assert_eq!(lr_err.kind(), "template");
	assert!(!TransferError::Record(lr_err).is_unknown_format());
	let ar_err = AccumulatorRecord::from_bytes(&[arca_covenant::accumulator::ACCUMULATOR_RECORD_VERSION, Template::HTLC, 4]).unwrap_err();
	assert!(!TransferError::Accumulator(ar_err).is_unknown_format());

	// RECORD_FORMATS advertises htlc-3 and htlc-4, and checkpoints of HTLC/lock
	// spends carry no unilateral checkpoint exit (exit_allowed() is false).
	assert_eq!(HTLC_3, "htlc-3");
	assert_eq!(HTLC_4, "htlc-4");
	assert!(RECORD_FORMATS.contains(&HTLC_3));
	assert!(RECORD_FORMATS.contains(&HTLC_4));
	assert!(!htlc3_rec.terms().unwrap().exit_allowed());
	assert!(!htlc4_rec.terms().unwrap().exit_allowed());
	assert!(arca_covenant::has_p2wpkh_landing_check(&h3_valid.leaf.claim_script().unwrap()));
	assert!(!arca_covenant::has_p2wpkh_landing_check(&h3_valid.leaf.refund_script().unwrap()));
	let landing_check_bytes = arca_covenant::landing::push_p2wpkh_landing_check(
		elements::script::Builder::new(), z, 1,
	).into_script();
	let pushed_data_script = elements::script::Builder::new()
		.push_slice(landing_check_bytes.as_bytes())
		.push_opcode(elements::opcodes::all::OP_DROP)
		.push_int(1)
		.into_script();
	assert!(!arca_covenant::has_p2wpkh_landing_check(&pushed_data_script),
		"pushed data containing landing-check bytes must not match instruction check");

	// Equal landing programs on htlc-4 are permitted and remain separated by holder keys and branch tags.
	let eq_lock = LockPolicy {
		owner: xonly(&payee),
		operator: xonly(&s),
		salt: label32("htlc4 equal landing"),
		chain,
		exit_delay,
		terms: LockTerms { payment_hash: sha256(&preimage), timeout, refunder: xonly(&refunder), refund_delay },
		landing: Some(LockLanding { payee_program: p_q, payer_program: p_q, asset: z, min_value: V - ALLOWANCE }),
	};
	assert_eq!(eq_lock.check(), Ok(()));
	let eq_out = vec![ExplicitOutput::new(z, V - FEE, p2wpkh(&p_q))];
	let eq_op = OutPoint::new(Txid::from_raw_hash(sha256d::Hash::hash(b"eq lock op")), 0);
	let mq = eq_lock.claim_message(z, V, &eq_out).unwrap();
	let mp = eq_lock.refund_message(z, V, &eq_out).unwrap();
	assert_ne!(mq.digest, mp.digest, "CLAIM and REFUND stay domain-separated even when P_Q == P_P");
	// Collaborative messages over identical outputs and equal landing programs coincide (same outcome),
	// so BondPolicy::check rejects identical-digest evidence; different outputs remain slashable.
	let mc_q = eq_lock.collab_claim_message(z, V, &eq_out).unwrap();
	let mc_p = eq_lock.collab_refund_message(z, V, &eq_out).unwrap();
	assert_eq!(mc_q.digest, mc_p.digest);
	let same_signed = Signed {
		form: Form::Rebind,
		rest: mc_q.preimage[32..].to_vec(),
		signature: sig(&s, &mc_q.digest),
	};
	assert!(bond_policy.check(&Evidence { salt: eq_lock.salt, a: same_signed.clone(), b: same_signed }).is_err());
	let eq_claim = eq_lock.claim_tx(eq_op, z, V, &eq_out, &FeeSource::Reserve, &sig(&payee, &mq.digest), &preimage).unwrap();
	let eq_refund = eq_lock.refund_tx(eq_op, z, V, &eq_out, &FeeSource::Reserve, &sig(&refunder, &mp.digest)).unwrap();
	verify_both(genesis, &eq_claim.prevouts, &eq_claim.tx);
	verify_both(genesis, &eq_refund.prevouts, &eq_refund.tx);

	// Generic LeafPolicy::collab_message refuses lock leaves (htlc-4 must use LockSpender).
	assert_eq!(h4_valid.leaf.collab_message(z, htlc4_val, &eq_out).unwrap_err(), arca_covenant::Error::LockSpend);

	// Tag-11 (htlc-3) encoder refuses operator_delay >= exit_delay.
	let mut bad_h3_rec = htlc3_rec.clone();
	if let CoinRecord::Transfer(ref mut t) = bad_h3_rec {
		t.leaf.htlc.as_mut().unwrap().operator_delay = exit_delay;
	}
	assert!(matches!(bad_h3_rec.to_bytes(), Err(TransferError::Decode(_))));

	// Malformed v2 landing-2 checkpoint_value (0, allowance, allowance + 1, u64::MAX) must NEVER panic
	// in CoinRecord::terms() or CoinRecord::resolve().
	let mut l2_rec = htlc3_rec.clone();
	if let CoinRecord::Transfer(ref mut t) = l2_rec {
		t.leaf.htlc = None;
		t.inputs[0].exit = true;
	}
	for cp_val in [0u64, ALLOWANCE, ALLOWANCE + 1, u64::MAX] {
		let mut probe = l2_rec.clone();
		if let CoinRecord::Transfer(ref mut t) = probe {
			t.inputs[0].checkpoint_value = cp_val;
		}
		let _ = probe.terms();
		let res = probe.resolve(std::slice::from_ref(&board_tx), &policy_at(1_799_000_000));
		assert!(res.is_err(), "malformed checkpoint_value {} must return Err without panicking", cp_val);
	}
}
