//! The encodings round-trip and refuse what does not re-encode; the witness
//! readers recover what the builders put in.

mod common;

use elements::hashes::Hash;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{BlockHash, Script};

use arca_covenant::encode::{DecodeError, Encoding, Policy};
use arca_covenant::script::sha256;
use arca_covenant::witness::{find_preimage, ScriptPath, UnrollWitness};
use arca_covenant::*;

use common::*;

fn chain() -> Chain {
	Chain::new(BlockHash::from_byte_array(label32("genesis")))
}

fn schedule() -> ClockSchedule {
	let e = |d: u32| MedianTime::from_consensus(1_791_000_000 + d * 86_400).unwrap();
	ClockSchedule::new(asset("T"), xonly(&keypair("S")), RelativeTime::from_seconds_ceil(36 * 3600).unwrap(),
		vec![e(28), e(56), e(84)]).unwrap()
}

fn policies() -> Vec<Policy> {
	let s = xonly(&keypair("S"));
	let a = xonly(&keypair("A"));
	let sch = schedule();
	let leaf = LeafPolicy { lock: None, lock_landing: None, claim: None, owner: a, operator: s, salt: label32("salt"), chain: chain(), exit_delay: sch.notice, htlc: None, order: None, landing: None, channel: None , v2: false};
	let owners: Vec<XOnlyPublicKey> = (0..5).map(|i| xonly(&keypair(&format!("o{}", i)))).collect();
	let children = (0..4).map(|i| Child::new(asset("X"), 1_000 + i, label32(&format!("c{}", i)))).collect::<Vec<_>>();
	vec![
		Policy::Leaf(leaf),
		Policy::Node(NodePolicy::new(children.clone(), s, owners.clone(), Some(sch.sweep(false, false)), None).unwrap()),
		Policy::Node(NodePolicy::new(children.clone(), s, owners.clone(), Some(sch.sweep(true, true)), Some(chain())).unwrap()),
		Policy::Node(NodePolicy::new(children[..1].to_vec(), s, (0..300).map(|_| a).collect(), Some(sch.sweep(true, false)), Some(chain())).unwrap()),
		Policy::Entry(EntryPolicy { unlock_hash: label32("h"), asset: asset("X"), value: 77, leaf_program: leaf.program(), sweep: Some(sch.sweep(true, false)) }),
		Policy::Forfeit(ForfeitPolicy {
			unlock_hash: label32("h"), owner: a, operator: s, refund_delay: sch.notice,
			leaf_id: LeafId(label32("leaf id")), connector: asset("connector"),
		}),
		Policy::Checkpoint(CheckpointPolicy { exit: None, owner: a, operator: s, salt: label32("cp"), chain: chain(), sweep: Some(sch.sweep(true, false)), v2: false }),
		Policy::Leaf(LeafPolicy {
			claim: None,
			htlc: Some(HtlcTerms {
				direction: HtlcDirection::Receive, payment_hash: label32("p"),
				timeout: MedianTime::from_consensus(1_800_000_000).unwrap(), operator_delay: RelativeTime::from_units(1).unwrap(),
			}),
			..leaf
		}),
		Policy::Leaf(LeafPolicy {
			claim: None,
			landing: Some(arca_covenant::LandingTerms { program: [9; 20], asset: asset("Z"), min_value: 99_000, own_index: false }),
			..leaf
		}),
		Policy::Leaf(LeafPolicy {
			claim: None,
			channel: Some(arca_covenant::ChannelTerms { value: 1_000_000, capacity: 400_000, window: RelativeTime::from_units(300).unwrap() }),
			..leaf
		}),
		Policy::Leaf(LeafPolicy { v2: true, ..leaf }),
		Policy::Leaf(LeafPolicy {
			claim: Some(arca_covenant::LapseTerms {
				deadline: MedianTime::from_consensus(1_800_000_000).unwrap(), pin: label32("return pin"), asset: asset("X"),
				min_value: 98_500, vest: None,
			}),
			..leaf
		}),
		Policy::Leaf(LeafPolicy {
			claim: Some(arca_covenant::LapseTerms {
				deadline: MedianTime::from_consensus(1_800_000_000).unwrap(), pin: label32("return pin"), asset: asset("X"),
				min_value: 98_500, vest: Some(MedianTime::from_consensus(1_790_000_000).unwrap()),
			}),
			..leaf
		}),
		Policy::Node(NodePolicy::new(children.clone(), s, owners.clone(), None, Some(chain())).unwrap()
			.with_reclaim_lock(MedianTime::from_consensus(1_790_000_000).unwrap()).unwrap()),
		Policy::Checkpoint(CheckpointPolicy { exit: None, owner: a, operator: s, salt: label32("cp2"), chain: chain(), sweep: Some(sch.sweep(true, false)), v2: true }),
		Policy::Checkpoint(CheckpointPolicy { exit: Some(arca_covenant::CheckpointExit::plain(sch.notice)), owner: a, operator: s, salt: label32("cp3"), chain: chain(), sweep: None, v2: false }),
		Policy::Checkpoint(CheckpointPolicy { exit: Some(arca_covenant::CheckpointExit::plain(sch.notice)), owner: a, operator: s, salt: label32("cp4"), chain: chain(), sweep: Some(sch.sweep(true, false)), v2: false }),
		Policy::Checkpoint(CheckpointPolicy { exit: Some(arca_covenant::CheckpointExit::plain(sch.notice)), owner: a, operator: s, salt: label32("cp5"), chain: chain(), sweep: None, v2: true }),
		Policy::Checkpoint(CheckpointPolicy { exit: Some(arca_covenant::CheckpointExit::plain(sch.notice)), owner: a, operator: s, salt: label32("cp6"), chain: chain(), sweep: Some(sch.sweep(true, false)), v2: true }),
		Policy::Checkpoint(CheckpointPolicy { exit: Some(arca_covenant::CheckpointExit { delay: sch.notice,
			landing: Some(arca_covenant::LandingTerms { program: [9; 20], asset: asset("Z"), min_value: 97_000, own_index: true }) }),
			owner: a, operator: s, salt: label32("cp7"), chain: chain(), sweep: Some(sch.sweep(true, false)), v2: false }),
		Policy::Leaf(LeafPolicy {
			lock: Some(arca_covenant::LockTerms {
				payment_hash: label32("lock hash"), timeout: MedianTime::from_consensus(1_800_000_000).unwrap(),
				refunder: xonly(&keypair("P")), refund_delay: RelativeTime::from_units(300).unwrap(),
			}),
			..leaf
		}),
		Policy::Leaf(LeafPolicy {
			htlc: Some(HtlcTerms {
				direction: HtlcDirection::Send, payment_hash: label32("p3"),
				timeout: MedianTime::from_consensus(1_800_000_000).unwrap(), operator_delay: RelativeTime::from_units(1).unwrap(),
			}),
			landing: Some(arca_covenant::LandingTerms { program: [5; 20], asset: asset("Z"), min_value: 98_000, own_index: true }),
			..leaf
		}),
		Policy::Leaf(LeafPolicy {
			lock: Some(arca_covenant::LockTerms {
				payment_hash: label32("lock4 hash"), timeout: MedianTime::from_consensus(1_800_000_000).unwrap(),
				refunder: xonly(&keypair("P")), refund_delay: RelativeTime::from_units(300).unwrap(),
			}),
			lock_landing: Some(arca_covenant::LockLanding {
				payee_program: [6; 20], payer_program: [7; 20], asset: asset("Z"), min_value: 97_000,
			}),
			..leaf
		}),
		Policy::Offboard(OffboardPolicy {
			unlock_hash: label32("h"), destination: ExplicitOutput::new(asset("X"), 1_000, Script::from(vec![0x00, 0x14, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7])),
			operator: s, reclaim_delay: sch.notice,
		}),
	]
}

#[test]
fn policies_round_trip() {
	for p in policies() {
		let bytes = p.encode();
		let back = Policy::decode(&bytes).unwrap();
		assert_eq!(back, p);
		assert_eq!(back.encode(), bytes);
		assert_eq!(back.script_pubkey(), p.script_pubkey());
		// Every proper prefix fails, and so does a trailing byte.
		for n in 0..bytes.len() {
			assert!(Policy::decode(&bytes[..n]).is_err(), "a {}-byte prefix decoded", n);
		}
		let mut long = bytes.clone();
		long.push(0);
		assert_eq!(Policy::decode(&long), Err(DecodeError::TrailingBytes(1)));
	}
	let s = schedule();
	assert_eq!(ClockSchedule::decode(&s.encode()).unwrap(), s);
	// A published schedule that runs backwards still decodes: the check refuses it.
	let back = ClockSchedule::new_unchecked(s.token, s.operator, s.notice,
		vec![s.expiries()[1], s.expiries()[0]]).unwrap();
	assert_eq!(ClockSchedule::decode(&back.encode()).unwrap().backwards_at(), Some(1));
}

#[test]
fn malformed_encodings_are_refused() {
	let p = policies();
	let leaf = p[0].encode();
	// version, type
	let mut b = leaf.clone();
	b[0] = 2;
	assert_eq!(Policy::decode(&b), Err(DecodeError::Version(2)));
	// an htlc-2 leaf whose refunder is its payee
	let shared = Policy::Leaf(LeafPolicy {
		lock: Some(arca_covenant::LockTerms {
			payment_hash: label32("lock hash"), timeout: MedianTime::from_consensus(1_800_000_000).unwrap(),
			refunder: xonly(&keypair("A")), refund_delay: RelativeTime::from_units(300).unwrap(),
		}),
		..match &p[0] { Policy::Leaf(l) => *l, _ => unreachable!() }
	}).encode();
	assert!(matches!(Policy::decode(&shared), Err(DecodeError::Policy(arca_covenant::Error::Lock(LockError::SharedKey)))));
	let mut b = leaf.clone();
	b[1] = 24;
	assert_eq!(Policy::decode(&b), Err(DecodeError::PolicyType(24)));
	// a key that is not on the curve: x = 0xff..ff is above the field size
	let mut b = leaf.clone();
	b[2..34].copy_from_slice(&[0xff; 32]);
	assert_eq!(Policy::decode(&b), Err(DecodeError::Key));
	// a zero exit delay
	let mut b = leaf.clone();
	let n = b.len();
	b[n - 2..].copy_from_slice(&[0, 0]);
	assert!(matches!(Policy::decode(&b), Err(DecodeError::Time(_))));
	// an htlc-1 leaf: its direction, its timeout, and its operator's delay,
	// which must be shorter than its owner's
	let htlc = p[7].encode();
	assert_eq!(htlc[1], 6);
	let dir = 2 + 4 * 32 + 2;
	let mut b = htlc.clone();
	b[dir] = 2;
	assert_eq!(Policy::decode(&b), Err(DecodeError::Flag(2)));
	let mut b = htlc.clone();
	let at = dir + 1 + 32;
	b[at..at + 4].copy_from_slice(&100u32.to_le_bytes());
	assert!(matches!(Policy::decode(&b), Err(DecodeError::Time(_))));
	let mut b = htlc.clone();
	let n = b.len();
	b[n - 2..].copy_from_slice(&leaf[leaf.len() - 2..]);
	assert!(matches!(Policy::decode(&b), Err(DecodeError::Policy(Error::HtlcDelays { .. }))));
	let mut b = htlc.clone();
	b[1] = 1;
	assert_eq!(Policy::decode(&b), Err(DecodeError::TrailingBytes(39)));
	// node: no child, seven children, an owner count larger than the data
	let node = p[1].encode();
	let mut b = node.clone();
	b[2] = 0;
	assert_eq!(Policy::decode(&b), Err(DecodeError::Count(0)));
	let mut b = node.clone();
	b[2] = 7;
	assert_eq!(Policy::decode(&b), Err(DecodeError::Count(7)));
	let owners_at = 3 + 4 * 72 + 32;
	let mut b = node.clone();
	b[owners_at] = 0xfc;
	assert_eq!(Policy::decode(&b), Err(DecodeError::Count(0xfc)));
	let mut b = node.clone();
	b.splice(owners_at..owners_at + 1, [0xfd, 0x05, 0x00]);
	assert_eq!(Policy::decode(&b), Err(DecodeError::NonCanonical));
	// a reclaim flag that is not 0, 1 or 2, and sweep flags out of range;
	// flag 2 needs the genesis hash and the vest time after it
	let mut b = node.clone();
	let n = b.len();
	b[n - 1] = 3;
	assert_eq!(Policy::decode(&b), Err(DecodeError::Flag(3)));
	b[n - 1] = 2;
	assert_eq!(Policy::decode(&b), Err(DecodeError::UnexpectedEnd));
	let sweep_flags = owners_at + 1 + 5 * 32 + 96;
	let mut b = node.clone();
	b[sweep_flags] = 4;
	assert_eq!(Policy::decode(&b), Err(DecodeError::Flag(4)));
	// a reclaim flag with no owners
	let lowest = NodePolicy::decode(&p[2].encode()[2..]).unwrap();
	let mut b = lowest.encode();
	let at = 1 + 4 * 72 + 32;
	b.splice(at..at + 1 + 5 * 32, [0]);
	assert!(matches!(NodePolicy::decode(&b), Err(DecodeError::Policy(Error::NoOwners))));
	// a schedule with no step, or a step count past the data
	let s = schedule().encode();
	let mut b = s.clone();
	b[1 + 64 + 2] = 0;
	assert_eq!(ClockSchedule::decode(&b), Err(DecodeError::Count(0)));
	let mut b = s.clone();
	b[1 + 64 + 2] = 4;
	assert_eq!(ClockSchedule::decode(&b), Err(DecodeError::UnexpectedEnd));
}

#[test]
fn witness_readers() {
	let s = keypair("S");
	let a = keypair("A");
	let sch = schedule();
	let owners: Vec<XOnlyPublicKey> = (0..4).map(|i| xonly(&keypair(&format!("o{}", i)))).collect();
	let children = (0..4).map(|i| Child::new(asset("X"), 1_000, label32(&format!("c{}", i)))).collect::<Vec<_>>();
	let node = NodePolicy::new(children, xonly(&s), owners.clone(), Some(sch.sweep(true, false)), Some(chain())).unwrap();
	let t = MedianTime::from_consensus(1_791_000_000).unwrap();
	let signer = keypair("o2");
	let auth = node.unroll_authorisation(t);
	let sg = sig(&signer, &auth.digest);
	let w = node.unroll_witness(&sg, t, &xonly(&signer)).unwrap();

	let sp = ScriptPath::parse(&w).unwrap();
	assert_eq!(sp.script, node.unroll_script());
	assert!(sp.annex.is_none());
	let uw = UnrollWitness::parse(sp.items).unwrap();
	assert_eq!(uw.signature, sg);
	assert_eq!(uw.time, t);
	assert_eq!(uw.key, xonly(&signer));
	let m = node.members();
	assert_eq!(uw.path, m.path(m.index_of(&xonly(&signer)).unwrap()));
	// With an annex appended, the parts are the same.
	let mut wa = w.clone();
	wa.push(vec![0x50, 1, 2]);
	let sp2 = ScriptPath::parse(&wa).unwrap();
	assert_eq!(sp2.items, sp.items);
	assert_eq!(sp2.annex, Some(&[0x50, 1, 2][..]));
	// Malformed: a direction that is not empty or 0x01, a short key, a time that is a height.
	let mut bad = sp.items.to_vec();
	bad[3] = vec![2];
	assert!(UnrollWitness::parse(&bad).is_err());
	let mut bad = sp.items.to_vec();
	let n = bad.len();
	bad[n - 1].pop();
	assert!(UnrollWitness::parse(&bad).is_err());
	let mut bad = sp.items.to_vec();
	bad[1] = vec![100];
	assert!(UnrollWitness::parse(&bad).is_err());
	let mut bad = sp.items.to_vec();
	bad[1].push(0);
	assert!(UnrollWitness::parse(&bad).is_err(), "a non-minimal time is refused");
	assert!(UnrollWitness::parse(&sp.items[1..]).is_err());

	// The preimage a forfeit claim reveals.
	let pre = label32("pre");
	let forfeit = ForfeitPolicy {
		unlock_hash: sha256(&pre), owner: xonly(&a), operator: xonly(&s), refund_delay: sch.notice,
		leaf_id: LeafId(label32("leaf given up")), connector: asset("M"),
	};
	let w = forfeit.claim_witness(&sig(&s, &label32("any")), &pre, 1);
	assert_eq!(find_preimage(&w, &forfeit.unlock_hash), Some(pre));
	assert_eq!(find_preimage(&w, &label32("other")), None);
	let terms = HtlcTerms {
		direction: HtlcDirection::Send, payment_hash: sha256(&pre),
		timeout: MedianTime::from_consensus(1_800_000_000).unwrap(), operator_delay: RelativeTime::from_units(1).unwrap(),
	};
	let h = LeafPolicy { lock: None, lock_landing: None, claim: None,
		owner: xonly(&a), operator: xonly(&s), salt: label32("htlc"), chain: chain(), exit_delay: sch.notice, htlc: Some(terms),
		order: None,
		landing: None,
		channel: None, v2: false,
	};
	let w = h.claim_witness(&sig(&s, &label32("x")), &pre).unwrap();
	assert_eq!(find_preimage(&w, &terms.payment_hash), Some(pre));
	assert!(LeafPolicy { htlc: None, ..h }.claim_script().is_err());
}

/// Every wire number `enclave-1` used is reserved and reads as one named
/// refusal, never as another form: the policy type 11, the template id 6 in
/// either record format and by name in the JSON form, the coin record's tag 7
/// in either format, and the board record's version 4 in either form.
#[test]
fn the_retired_enclave_numbers_read_as_its_refusal() {
	let retired = |e: &dyn std::fmt::Display| assert_eq!(e.to_string(), ENCLAVE_RETIRED, "the refusal names the retirement");
	// The policy type, after a leaf's version byte.
	let mut b = policies()[0].encode();
	b[1] = 11;
	assert_eq!(Policy::decode(&b), Err(DecodeError::Retired(ENCLAVE_RETIRED)));
	retired(&Policy::decode(&b).unwrap_err());
	// The template id, whatever its version, in both record formats.
	for format in [2u8, 3] {
		for version in [0u8, 1, 2] {
			let e = LeafRecord::from_bytes(&[format, 6, version]).unwrap_err();
			assert_eq!(e, RecordError::Retired(ENCLAVE_RETIRED), "format {} version {}", format, version);
			assert_eq!(e.kind(), "template");
			retired(&e);
		}
	}
	for name in ["enclave-1", "enclave-2"] {
		let e = name.parse::<Template>().unwrap_err();
		assert_eq!(e, RecordError::Retired(ENCLAVE_RETIRED), "{}", name);
	}
	// The coin record's tag, in both formats.
	for format in [1u8, 2] {
		let e = CoinRecord::from_bytes(&[format, 7]).unwrap_err();
		retired(&e);
	}
	// The board record's version, binary and JSON.
	let e = BoardRecord::from_bytes(&[4]).unwrap_err();
	assert_eq!(e, RecordError::Retired(ENCLAVE_RETIRED));
	let e = BoardRecord::from_json(&serde_json::json!({"version": 4, "template": "board-1"})).unwrap_err();
	assert_eq!(e, RecordError::Retired(ENCLAVE_RETIRED));
	assert!(ENCLAVE_RETIRED.starts_with("enclave-1 was retired: restricted assets stay on the chain; "));
	assert!(ENCLAVE_RETIRED.contains("goes home by its exit to its holder's enclave"), "the refusal names the way home");
}

#[test]
fn htlc3_and_htlc4_policy_decode_bounds_min_value() {
	let all = policies();
	let max_val = arca_covenant::record::MAX_VALUE;
	// Types 9 (landing-1), 19 (landing checkpoint), 20 (landing-2), 22 (htlc-3), 23 (htlc-4).
	let mut with_landing2 = all;
	if let Some(Policy::Leaf(l)) = with_landing2.iter().find(|p| p.encode()[1] == 9).cloned() {
		let mut l2 = l;
		l2.landing.as_mut().unwrap().own_index = true;
		with_landing2.push(Policy::Leaf(l2));
	}
	for ty in [9u8, 19u8, 20u8, 22u8, 23u8] {
		let p = with_landing2.iter().find(|p| p.encode()[1] == ty).expect("policy present");
		let base = p.encode();
		let n = base.len();
		for bad in [0u64, max_val + 1, 1u64 << 63, u64::MAX] {
			let mut b = base.clone();
			b[n - 8..].copy_from_slice(&bad.to_le_bytes());
			assert_eq!(Policy::decode(&b), Err(DecodeError::Count(bad)), "type {} min_value {}", ty, bad);
		}
		// MAX_VALUE itself is accepted.
		let mut ok = base.clone();
		ok[n - 8..].copy_from_slice(&max_val.to_le_bytes());
		assert!(Policy::decode(&ok).is_ok(), "type {} MAX_VALUE accepted", ty);
	}
}
