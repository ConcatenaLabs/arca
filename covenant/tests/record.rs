//! The leaf record against its golden vectors, and validation against
//! mutation.
//!
//! `regtest/vectors/records.json` is written by the regtest suite's Python
//! reference (`regtest/records.py`), which shares no code with this crate. Each
//! batch in it is built by the tree rules from fixed inputs, funded by a round
//! transaction that issues the batch's token, and every exported leaf's record
//! is given in both forms with its id. Here every record must decode, encode
//! back to the same bytes and the same JSON text, give the same id, and pass
//! validation against its round. The refusal vectors must be refused with the
//! kind of error they name.
//!
//! Then every single field of valid records is mutated, one at a time, and
//! validation must refuse every mutation; so must every one-byte change of the
//! binary form. `-- --nocapture` prints the table.

use std::collections::BTreeMap;
use std::str::FromStr;

use elements::encode::deserialize;
use elements::hashes::{sha256d, Hash};
use elements::hex::FromHex;
use elements::{AssetId, BlockHash, ContractHash, OutPoint, Transaction, Txid};
use serde_json::Value;

use arca_covenant::no_sweep_token;
use arca_covenant::record::{LeafRecord, Sibling};
use arca_covenant::script::sha256;
use arca_covenant::{Chain, ClockSchedule, MedianTime, MemberProof, RecordError, RelativeTime, ReserveFloor, WalletPolicy};

/// The time the vectors' batches are created: every first expiry lies 28
/// days later.
const CREATED: u32 = 1_791_000_000;

/// The policy of a wallet on the vectors' chain, told the vectors' operator,
/// at the batches' creation. One leaf of the vectors has twice the 36-hour
/// exit delay, which this wallet accepts.
fn vector_policy() -> WalletPolicy {
	let v = vectors();
	let chain = Chain::new(BlockHash::from_str(v["inputs"]["genesis_hash"].as_str().unwrap()).unwrap());
	let operator = elements::secp256k1_zkp::XOnlyPublicKey::from_slice(&hexbytes(&v["inputs"]["operator"])).unwrap();
	WalletPolicy {
		max_exit_delay: RelativeTime::from_units(2 * RelativeTime::from_seconds_ceil(36 * 3600).unwrap().units()).unwrap(),
		..WalletPolicy::new(chain, operator, MedianTime::from_consensus(CREATED).unwrap())
	}
}

/// A wallet that believes whatever chain and operator `r` names and bounds
/// nothing: what is left to refuse a mutation is the round alone.
fn believing(r: &LeafRecord) -> WalletPolicy {
	WalletPolicy {
		min_notice: RelativeTime::from_units(1).unwrap(),
		horizon: 0,
		min_exit_delay: RelativeTime::from_units(1).unwrap(),
		max_exit_delay: RelativeTime::from_units(u16::MAX).unwrap(),
		max_levels: arca_covenant::record::MAX_LEVELS,
		min_reserve: ReserveFloor::Atoms(0),
		..WalletPolicy::new(r.chain, r.operator(), MedianTime::from_consensus(CREATED).unwrap())
	}
}

fn vectors() -> Value {
	let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../regtest/vectors/records.json");
	serde_json::from_str(&std::fs::read_to_string(path).expect("regtest/vectors/records.json")).unwrap()
}

fn hexbytes(v: &Value) -> Vec<u8> {
	Vec::<u8>::from_hex(v.as_str().unwrap()).unwrap()
}

fn round_of(batch: &Value) -> Transaction {
	deserialize(&hexbytes(&batch["round"]["tx"])).unwrap()
}

/// Every valid record in the vectors, with its batch's round.
fn valid_records() -> Vec<(String, LeafRecord, Transaction)> {
	let v = vectors();
	let mut out = vec![];
	for b in v["batches"].as_array().unwrap() {
		let round = round_of(b);
		for r in b["records"].as_array().unwrap() {
			let rec = LeafRecord::from_bytes(&hexbytes(&r["binary"])).unwrap();
			out.push((format!("{} / leaf {}", b["name"].as_str().unwrap(), r["leaf"]), rec, round.clone()));
		}
	}
	out
}

#[test]
fn golden_vectors_regenerate() {
	let v = vectors();
	let genesis = BlockHash::from_str(v["inputs"]["genesis_hash"].as_str().unwrap()).unwrap();
	let mut records = 0;
	for b in v["batches"].as_array().unwrap() {
		let name = b["name"].as_str().unwrap();
		let round = round_of(b);

		// The token is the asset the round's first input issues; a batch
		// without a sweep has none, and its round issues nothing.
		let no_sweep = b["inputs"]["no_sweep"] == Value::Bool(true);
		let token = if no_sweep {
			assert!(round.input.iter().all(|i| i.asset_issuance.is_null()), "{}: the round issues nothing", name);
			no_sweep_token()
		} else {
			let issuer = &b["inputs"]["token_issuer"];
			let outpoint = OutPoint::new(Txid::from_str(issuer["txid"].as_str().unwrap()).unwrap(),
				issuer["vout"].as_u64().unwrap() as u32);
			assert_eq!(round.input[0].previous_output, outpoint, "{}", name);
			let token = AssetId::new_issuance(outpoint, ContractHash::from_byte_array([0; 32]));
			assert_eq!(token.to_string(), b["inputs"]["token"].as_str().unwrap(), "{}: the token", name);
			token
		};

		let batch_spk = hexbytes(&b["batch_output"]["script_pubkey"]);
		let batch_value = b["batch_output"]["value"].as_u64().unwrap();
		let asset = AssetId::from_str(b["batch_output"]["asset"].as_str().unwrap()).unwrap();
		for r in b["records"].as_array().unwrap() {
			let ctx = format!("{} / leaf {}", name, r["leaf"]);
			let binary = hexbytes(&r["binary"]);
			let text = r["json"].as_str().unwrap();

			// Both forms decode to the same record and encode back exactly.
			let rec = LeafRecord::from_bytes(&binary).unwrap_or_else(|e| panic!("{}: {}", ctx, e));
			assert_eq!(rec.to_bytes().unwrap(), binary, "{}: binary form", ctx);
			let from_json = LeafRecord::from_json_str(text).unwrap_or_else(|e| panic!("{}: {}", ctx, e));
			assert_eq!(from_json, rec, "{}: the two forms differ", ctx);
			assert_eq!(rec.to_json_string().unwrap(), text, "{}: JSON text", ctx);
			assert_eq!(rec.chain.genesis_hash(), genesis);
			assert_eq!(rec.salt().to_vec(), hexbytes(&r["salt"]), "{}: the salt from the two nonces", ctx);
			assert_eq!(rec.schedule.token, token);
			assert_eq!(rec.asset, asset);

			// The path rebuilds the batch output, the entry and the leaf.
			let branch = rec.branch().unwrap();
			let out = branch.batch_output();
			assert_eq!(out.script_pubkey.as_bytes(), &batch_spk[..], "{}: batch output script", ctx);
			assert_eq!(out.value, batch_value, "{}: batch output value", ctx);
			assert_eq!(branch.leaf.program().to_vec(), hexbytes(&r["leaf_program"]), "{}: leaf", ctx);
			assert_eq!(branch.entry_output().script_pubkey.as_bytes()[2..].to_vec(), hexbytes(&r["entry_program"]),
				"{}: entry", ctx);
			let position: Vec<u8> = r["position"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u8).collect();
			assert_eq!(rec.position(), position, "{}: position", ctx);
			assert_eq!(rec.leaf_id().unwrap().to_string(), r["leaf_id"].as_str().unwrap(), "{}: leaf id", ctx);
			if no_sweep {
				assert_eq!(rec.schedule, ClockSchedule::never(rec.operator()), "{}: the never schedule", ctx);
				assert_eq!(binary[0], arca_covenant::record::RECORD_VERSION_NO_SWEEP, "{}: format version 3", ctx);
				assert!(branch.sweeps().is_empty(), "{}: no sweep on the path", ctx);
			} else {
				assert_eq!(rec.schedule.clock0_script_pubkey().as_bytes().to_vec(), hexbytes(&b["clock0_script_pubkey"]));
			}

			// And the record validates against the round that funds it, for its
			// owner and the nonce that owner picked, under a wallet whose floor
			// on the reserves is the batch's own. A batch with no reserves is
			// refused under the default floor of one atom.
			let i = r["leaf"].as_u64().unwrap() as usize;
			let nonce: [u8; 32] = hexbytes(&b["inputs"]["leaves"][i]["owner_nonce"]).try_into().unwrap();
			let floor = b["inputs"]["node_reserve"].as_u64().unwrap().min(b["inputs"]["entry_reserve"].as_u64().unwrap());
			let policy = WalletPolicy { min_reserve: ReserveFloor::Atoms(floor), ..vector_policy() };
			if floor == 0 {
				let e = rec.validate(&round, &vector_policy(), &rec.owner, &nonce).unwrap_err();
				assert!(matches!(e, RecordError::NodeReserve { reserve: 0, min: 1, .. }), "{}: {}", ctx, e);
			}
			let ok = rec.validate(&round, &policy, &rec.owner, &nonce)
				.unwrap_or_else(|e| panic!("{}: refused: {}", ctx, e));
			assert_eq!(ok.round_txid, round.txid());
			assert_eq!(ok.batch_vout, b["round"]["batch_vout"].as_u64().unwrap() as u32);
			assert_eq!(ok.leaf_id.to_string(), r["leaf_id"].as_str().unwrap());
			records += 1;
		}
	}
	println!("{} records in {} batches: both forms and every id regenerate, every record validates",
		records, v["batches"].as_array().unwrap().len());
	assert!(records >= 50);
}

#[test]
fn refusal_vectors() {
	let v = vectors();
	for x in v["invalid_binary"].as_array().unwrap() {
		let name = x["name"].as_str().unwrap();
		let e = LeafRecord::from_bytes(&hexbytes(&x["binary"])).err()
			.unwrap_or_else(|| panic!("binary {:?}: decoded", name));
		assert_eq!(e.kind(), x["kind"].as_str().unwrap(), "binary {:?}: refused with {:?}", name, e);
		println!("binary  {:<45} refused: {}", name, e);
	}
	for x in v["invalid_json"].as_array().unwrap() {
		let name = x["name"].as_str().unwrap();
		let e = LeafRecord::from_json_str(x["json"].as_str().unwrap()).err()
			.unwrap_or_else(|| panic!("JSON {:?}: decoded", name));
		assert_eq!(e.kind(), x["kind"].as_str().unwrap(), "JSON {:?}: refused with {:?}", name, e);
		println!("JSON    {:<45} refused: {}", name, e);
	}
	// A repeated key: readers that keep different copies would read
	// different records, so it is refused.
	let (_, rec, _) = valid_records().remove(20);
	let text = rec.to_json_string().unwrap();
	let twice = text.replacen("{\"asset\":", "{\"value\":\"1\",\"asset\":", 1);
	assert_eq!(LeafRecord::from_json_str(&twice).unwrap_err().kind(), "json");
	assert_eq!(LeafRecord::from_json_str(&format!("{} x", text)).unwrap_err().kind(), "json");
	// Whitespace is read, and the canonical text has none.
	let spaced = serde_json::to_string_pretty(&rec.to_json().unwrap()).unwrap();
	assert_eq!(LeafRecord::from_json_str(&spaced).unwrap(), rec);
}

fn flip(b: [u8; 32]) -> [u8; 32] {
	let mut b = b;
	b[31] ^= 1;
	b
}

fn other_key(label: &str) -> elements::secp256k1_zkp::XOnlyPublicKey {
	let secret = sha256(format!("Arca test key/mutation {}", label).as_bytes());
	let s = elements::secp256k1_zkp::Secp256k1::new();
	elements::secp256k1_zkp::Keypair::from_secret_key(&s, &elements::secp256k1_zkp::SecretKey::from_slice(&secret).unwrap())
		.x_only_public_key().0
}

fn schedule_with(s: &ClockSchedule, f: impl FnOnce(&mut Vec<MedianTime>)) -> ClockSchedule {
	let mut e = s.expiries().to_vec();
	f(&mut e);
	ClockSchedule::new_unchecked(s.token, s.operator, s.notice, e).unwrap()
}

/// Every single-field mutation of `r`, named.
fn mutations(r: &LeafRecord) -> Vec<(String, LeafRecord)> {
	let mut m: Vec<(String, LeafRecord)> = vec![];
	let mut add = |name: String, f: &dyn Fn(&mut LeafRecord)| {
		let mut x = r.clone();
		f(&mut x);
		assert_ne!(&x, r, "{} is not a mutation", name);
		m.push((name, x));
	};
	add("owner".into(), &|x| x.owner = other_key("owner"));
	add("owner nonce".into(), &|x| x.owner_nonce = flip(x.owner_nonce));
	add("operator nonce".into(), &|x| x.operator_nonce = flip(x.operator_nonce));
	add("the two nonces swapped".into(), &|x| std::mem::swap(&mut x.owner_nonce, &mut x.operator_nonce));
	add("exit delay".into(), &|x| x.exit_delay = RelativeTime::from_units(x.exit_delay.units() + 1).unwrap());
	add("asset".into(), &|x| x.asset = AssetId::from_byte_array(flip(x.asset.into_inner().to_byte_array())));
	add("value + 1".into(), &|x| x.value += 1);
	add("value - 1".into(), &|x| x.value -= 1);
	add("unlock hash".into(), &|x| x.unlock_hash = flip(x.unlock_hash));
	add("entry reserve".into(), &|x| x.entry_reserve += 1);
	add("genesis hash".into(), &|x| x.chain = arca_covenant::Chain::new(BlockHash::from_byte_array(flip(x.chain.genesis_bytes()))));
	if r.schedule.expires() {
		add("operator".into(), &|x| x.schedule = ClockSchedule::new_unchecked(x.schedule.token, other_key("operator"),
			x.schedule.notice, x.schedule.expiries().to_vec()).unwrap());
		add("token".into(), &|x| x.schedule = ClockSchedule::new_unchecked(
			AssetId::from_byte_array(flip(x.schedule.token.into_inner().to_byte_array())), x.schedule.operator,
			x.schedule.notice, x.schedule.expiries().to_vec()).unwrap());
		add("notice".into(), &|x| x.schedule = ClockSchedule::new_unchecked(x.schedule.token, x.schedule.operator,
			RelativeTime::from_units(x.schedule.notice.units() + 1).unwrap(), x.schedule.expiries().to_vec()).unwrap());
	} else {
		// A batch without a sweep: its schedule is the never schedule of its
		// operator, and a schedule with a clock is a batch with a sweep.
		add("operator".into(), &|x| x.schedule = ClockSchedule::never(other_key("operator")));
		add("a sweep added".into(), &|x| x.schedule = ClockSchedule::new(AssetId::from_byte_array(sha256(b"a token")),
			x.schedule.operator, RelativeTime::from_units(253).unwrap(), vec![MedianTime::from_consensus(CREATED + 28 * 86_400).unwrap()]).unwrap());
	}
	add("burn".into(), &|x| x.burn = !x.burn);
	add("delegated".into(), &|x| x.delegated = !x.delegated);
	if r.channel.is_some() {
		add("channel capacity + 1".into(), &|x| x.channel.as_mut().unwrap().capacity += 1);
		add("channel window + 1".into(), &|x| {
			let c = x.channel.as_mut().unwrap();
			c.window = RelativeTime::from_units(c.window.units() + 1).unwrap();
		});
		add("channel-1 as vtxo-1".into(), &|x| { x.channel = None; x.template = arca_covenant::Template::Vtxo1; });
	}
	if r.landing.is_some() {
		add("landing program".into(), &|x| x.landing.as_mut().unwrap().program[0] ^= 1);
		add("landing allowance + 1".into(), &|x| x.landing.as_mut().unwrap().allowance += 1);
		if r.htlc.is_some() {
			add("htlc-3 as htlc-1".into(), &|x| { x.landing = None; x.template = arca_covenant::Template::Htlc1; });
			add("htlc-3 as landing-2".into(), &|x| { x.htlc = None; x.template = arca_covenant::Template::Landing2; });
		} else {
			add("landing-1 as vtxo-1".into(), &|x| { x.landing = None; x.template = arca_covenant::Template::Vtxo1; });
		}
	} else if r.template == arca_covenant::Template::Vtxo1 {
		add("vtxo-1 as landing-1".into(), &|x| {
			x.landing = Some(arca_covenant::Landing { program: [7; 20], allowance: 1, own_index: false });
			x.template = arca_covenant::Template::Landing1;
		});
	}
	if r.schedule.expires() {
		for k in 0..r.schedule.expiries().len() {
			add(format!("expiry {} later", k), &|x| x.schedule = schedule_with(&x.schedule, |e| {
				e[k] = MedianTime::from_consensus(e[k].to_consensus_u32() + 1).unwrap()
			}));
			add(format!("expiry {} earlier", k), &|x| x.schedule = schedule_with(&x.schedule, |e| {
				e[k] = MedianTime::from_consensus(e[k].to_consensus_u32() - 1).unwrap()
			}));
		}
		add("an expiry added".into(), &|x| x.schedule = schedule_with(&x.schedule, |e| {
			let last = *e.last().unwrap();
			e.push(MedianTime::from_consensus(last.to_consensus_u32() + 86_400).unwrap())
		}));
		if r.schedule.expiries().len() > 1 {
			add("the last expiry removed".into(), &|x| x.schedule = schedule_with(&x.schedule, |e| { e.pop(); }));
		}
	}
	let extra = Sibling { value: 1_000, program: sha256(b"an extra child") };
	for l in 0..r.upper.len() {
		let u = &r.upper[l];
		let count = u.siblings.len() + 1;
		add(format!("level {} index", l), &|x| {
			let u = &mut x.upper[l];
			u.index = if count > 1 { (u.index + 1) % count as u8 } else { 1 };
		});
		add(format!("level {} reserve", l), &|x| x.upper[l].reserve += 1);
		for s in 0..u.siblings.len() {
			add(format!("level {} sibling {} value", l, s), &|x| x.upper[l].siblings[s].value += 1);
			add(format!("level {} sibling {} program", l, s), &|x| {
				x.upper[l].siblings[s].program = flip(x.upper[l].siblings[s].program)
			});
		}
		add(format!("level {} a child added", l), &|x| x.upper[l].siblings.push(extra));
		if !u.siblings.is_empty() {
			add(format!("level {} a child removed", l), &|x| {
				let u = &mut x.upper[l];
				let i = if (u.index as usize) < u.siblings.len() { u.siblings.len() - 1 } else { 0 };
				u.siblings.remove(i);
				if u.index as usize > u.siblings.len() { u.index -= 1; }
			});
		}
		add(format!("level {} member index", l), &|x| x.upper[l].member.index ^= 1);
		add(format!("level {} member index + 2", l), &|x| x.upper[l].member.index += 2);
		for s in 0..u.member.siblings.len() {
			add(format!("level {} member path {}", l, s), &|x| {
				x.upper[l].member.siblings[s] = flip(x.upper[l].member.siblings[s])
			});
		}
		add(format!("level {} member path one level longer", l), &|x| x.upper[l].member.siblings.push([7; 32]));
		add(format!("level {} member path one level shorter", l), &|x| {
			let m = &mut x.upper[l].member;
			m.siblings.pop();
			if m.siblings.is_empty() { m.siblings.push([7; 32]); m.siblings.push([8; 32]); }
		});
	}
	let lw = &r.lowest;
	let count = lw.siblings.len() + 1;
	add("lowest index".into(), &|x| {
		x.lowest.index = if count > 1 { (x.lowest.index + 1) % count as u8 } else { 1 };
	});
	add("lowest reserve".into(), &|x| x.lowest.reserve += 1);
	for s in 0..lw.siblings.len() {
		add(format!("lowest sibling {} value", s), &|x| x.lowest.siblings[s].value += 1);
		add(format!("lowest sibling {} program", s), &|x| x.lowest.siblings[s].program = flip(x.lowest.siblings[s].program));
		add(format!("lowest owner {}", s), &|x| x.lowest.owners[s] = other_key(&format!("lowest owner {}", s)));
	}
	add("lowest: a child and its owner added".into(), &|x| {
		x.lowest.siblings.push(extra);
		x.lowest.owners.push(other_key("added owner"));
	});
	if !lw.siblings.is_empty() {
		add("lowest: a child and its owner removed".into(), &|x| {
			let l = &mut x.lowest;
			let i = l.siblings.len() - 1;
			l.siblings.remove(i);
			l.owners.remove(i);
			if l.index as usize > l.siblings.len() { l.index -= 1; }
		});
		add("lowest: two owners swapped".into(), &|x| {
			if x.lowest.owners.len() > 1 { x.lowest.owners.swap(0, 1) } else { x.lowest.owners[0] = other_key("swap") }
		});
	}
	if !r.upper.is_empty() {
		add("the top level removed".into(), &|x| { x.upper.remove(0); });
	}
	add("a level added on top".into(), &|x| {
		x.upper.insert(0, arca_covenant::record::UpperLevel {
			index: 0, reserve: 2_500, siblings: vec![extra],
			member: MemberProof { index: 1, siblings: vec![[9; 32]; 3] },
		});
	});
	m
}

#[test]
fn every_single_field_mutation_is_refused() {
	let records = valid_records();
	let mut rows: BTreeMap<String, String> = BTreeMap::new();
	let mut tried = 0;
	// The richest records: two from each batch.
	let mut seen = BTreeMap::new();
	for (name, rec, round) in &records {
		let batch = name.split(" / ").next().unwrap().to_string();
		let n = seen.entry(batch).or_insert(0);
		if *n >= 2 {
			continue;
		}
		*n += 1;
		rec.validate_round(round, &WalletPolicy { min_reserve: ReserveFloor::Atoms(0), ..vector_policy() }).unwrap();
		for (field, mutant) in mutations(rec) {
			let e = mutant.validate_round(round, &believing(&mutant)).err()
				.unwrap_or_else(|| panic!("{}: the mutation of {:?} VALIDATES", name, field));
			tried += 1;
			rows.entry(field).or_insert_with(|| format!("{} ({})", e, e.kind()));
		}
	}
	println!("\n{:<44} first refusal", "field mutated");
	for (f, e) in &rows {
		println!("{:<44} {}", f, e);
	}
	println!("\n{} mutations of {} records, {} distinct fields: every one refused", tried,
		seen.values().sum::<i32>(), rows.len());
}

#[test]
fn every_one_byte_change_is_refused() {
	let records = valid_records();
	let mut decode_refused = 0;
	let mut validate_refused = 0;
	let mut by_kind: BTreeMap<&'static str, usize> = BTreeMap::new();
	for (name, rec, round) in records.iter().step_by(7) {
		let bytes = rec.to_bytes().unwrap();
		for i in 0..bytes.len() {
			for mask in [0x01u8, 0x80, 0xff] {
				let mut b = bytes.clone();
				b[i] ^= mask;
				match LeafRecord::from_bytes(&b) {
					Err(e) => {
						decode_refused += 1;
						*by_kind.entry(e.kind()).or_default() += 1;
					},
					Ok(m) => {
						let e = m.validate_round(round, &believing(&m)).err().unwrap_or_else(|| {
							panic!("{}: byte {} ^ {:#04x} decodes and VALIDATES", name, i, mask)
						});
						validate_refused += 1;
						*by_kind.entry(e.kind()).or_default() += 1;
					},
				}
			}
		}
	}
	println!("one-byte changes: {} refused by the decoder, {} by validation; by kind {:?}",
		decode_refused, validate_refused, by_kind);
}

#[test]
fn validation_needs_the_round() {
	let (_, rec, round) = valid_records().remove(10);
	let batch = rec.branch().unwrap().batch_output();
	let policy = vector_policy();
	let validate = |r: &LeafRecord, round: &Transaction| r.validate_round(round, &policy);

	// The path alone matches the batch output, and a later expiry does not
	// change the path: only the round shows the clock.
	let mut later = rec.clone();
	later.schedule = schedule_with(&rec.schedule, |e| e[0] = MedianTime::from_consensus(e[0].to_consensus_u32() + 1).unwrap());
	assert!(later.validate_batch_output(&batch.txout()).is_ok());
	assert_eq!(validate(&later, &round).unwrap_err().to_string(),
		"check 5: the token is not paid to clock 0 rebuilt from the published schedule");

	// The batch output paid twice, or not at all.
	let mut twice = round.clone();
	twice.output.push(batch.txout());
	assert_eq!(validate(&rec, &twice).unwrap_err().kind(), "batch_output");
	let mut none = round.clone();
	none.output[0].value = elements::confidential::Value::Explicit(batch.value - 1);
	assert_eq!(validate(&rec, &none).unwrap_err().kind(), "batch_output");

	// Each attack on the token that consensus accepts.
	let mut two_atoms = round.clone();
	two_atoms.input[0].asset_issuance.amount = elements::confidential::Value::Explicit(2);
	assert_eq!(validate(&rec, &two_atoms).unwrap_err().to_string(), "check 1: the token is issued as 2 atoms, not one");
	let mut token_at_r = round.clone();
	token_at_r.output[1].script_pubkey = rec.schedule.r().script_pubkey();
	assert_eq!(validate(&rec, &token_at_r).unwrap_err().to_string(),
		"check 4: the token is paid straight to R, released before any expiry");
	let mut reissuable = round.clone();
	reissuable.input[0].asset_issuance.inflation_keys = elements::confidential::Value::Explicit(1);
	assert_eq!(validate(&rec, &reissuable).unwrap_err().to_string(), "check 3: the issuance creates a reissuance token");
	let mut other_issuer = round.clone();
	other_issuer.input[0].previous_output.txid = Txid::from_raw_hash(sha256d::Hash::hash(b"another"));
	assert_eq!(validate(&rec, &other_issuer).unwrap_err().to_string(), "check 1: no input of the round issues the token");
	let mut backwards = rec.clone();
	backwards.schedule = schedule_with(&rec.schedule, |e| e.swap(0, 1));
	assert_eq!(validate(&backwards, &round).unwrap_err().to_string(), "check 5: the schedule runs backwards at step 1");
}

#[test]
fn the_wallet_policy_and_the_owner_check_refuse() {
	let v = vectors();
	let b = &v["batches"][2];
	let round = round_of(b);
	let rec = LeafRecord::from_bytes(&hexbytes(&b["records"][5]["binary"])).unwrap();
	let nonce: [u8; 32] = hexbytes(&b["inputs"]["leaves"][5]["owner_nonce"]).try_into().unwrap();
	let policy = vector_policy();
	rec.validate(&round, &policy, &rec.owner, &nonce).unwrap();
	let refuse = |p: &WalletPolicy, r: &LeafRecord, owner: &elements::secp256k1_zkp::XOnlyPublicKey, nonce: &[u8; 32]| {
		let e = r.validate(&round, p, owner, nonce).unwrap_err();
		println!("{:<58} {} ({})", "", e, e.kind());
		e
	};

	// The wallet's own chain and the operator it was told.
	let other_chain = WalletPolicy { chain: Chain::new(BlockHash::from_byte_array(flip(rec.chain.genesis_bytes()))), ..policy };
	assert_eq!(refuse(&other_chain, &rec, &rec.owner, &nonce).kind(), "policy");
	let other_operator = WalletPolicy { operator: other_key("told"), ..policy };
	assert_eq!(refuse(&other_operator, &rec, &rec.owner, &nonce).to_string(),
		"the record names another operator key than the one the wallet was told");
	// A notice shorter than the wallet accepts.
	let longer = WalletPolicy { min_notice: RelativeTime::from_units(rec.schedule.notice.units() + 1).unwrap(), ..policy };
	assert!(matches!(refuse(&longer, &rec, &rec.owner, &nonce), arca_covenant::RecordError::NoticeTooShort { .. }));
	// A first expiry inside the wallet's horizon: a day later, it is too soon.
	let later = WalletPolicy { now: MedianTime::from_consensus(CREATED + 86_400 + 1).unwrap(), ..policy };
	assert!(matches!(refuse(&later, &rec, &rec.owner, &nonce), arca_covenant::RecordError::ExpiryTooSoon { .. }));
	// An exit delay out of bounds.
	let strict = WalletPolicy { max_exit_delay: RelativeTime::from_units(rec.exit_delay.units() - 1).unwrap(), ..policy };
	assert!(matches!(refuse(&strict, &rec, &rec.owner, &nonce), arca_covenant::RecordError::ExitDelay { .. }));
	let lax = WalletPolicy { min_exit_delay: RelativeTime::from_units(rec.exit_delay.units() + 1).unwrap(), ..policy };
	assert!(matches!(refuse(&lax, &rec, &rec.owner, &nonce), arca_covenant::RecordError::ExitDelay { .. }));
	// The default policy holds the specification's values.
	let d = WalletPolicy::new(rec.chain, rec.operator(), MedianTime::from_consensus(CREATED).unwrap());
	assert_eq!((d.min_notice.seconds(), d.horizon, d.min_exit_delay.seconds(), d.max_exit_delay.seconds()),
		(254 * 512, 27 * 86_400, 254 * 512, 338 * 512));
	assert_eq!((d.max_levels, d.min_reserve), (5, ReserveFloor::Atoms(1)));

	// A leaf the wallet holds, looked at again later: the receipt policy
	// asks only for the exit deadline, so the leaf stays good from the day
	// after its round until three days before its first expiry, where the
	// acceptance horizon refuses it from the second day.
	let e0 = rec.schedule.expiries()[0].to_consensus_u32();
	assert_eq!(policy.receipt().horizon, 3 * 86_400);
	for days in [1, 2, 10, 24] {
		let at = WalletPolicy { now: MedianTime::from_consensus(CREATED + days * 86_400).unwrap(), ..policy };
		rec.validate(&round, &at.receipt(), &rec.owner, &nonce)
			.unwrap_or_else(|e| panic!("the receipt policy refuses the leaf {} days after its round: {}", days, e));
		if days >= 2 {
			assert!(matches!(refuse(&at, &rec, &rec.owner, &nonce), RecordError::ExpiryTooSoon { .. }));
		}
	}
	let last = WalletPolicy { now: MedianTime::from_consensus(e0 - 3 * 86_400).unwrap(), ..policy };
	rec.validate(&round, &last.receipt(), &rec.owner, &nonce).unwrap();
	let past = WalletPolicy { now: MedianTime::from_consensus(e0 - 3 * 86_400 + 1).unwrap(), ..policy };
	assert!(matches!(refuse(&past.receipt(), &rec, &rec.owner, &nonce), RecordError::ExpiryTooSoon { .. }));

	// The tree's bounds: the depth, nodes of one child, and the reserves.
	assert_eq!(rec.levels(), 2);
	let shallow = WalletPolicy { max_levels: 1, ..policy };
	assert!(matches!(refuse(&shallow, &rec, &rec.owner, &nonce), RecordError::TooManyLevels { levels: 2, max: 1 }));
	let mut lone = rec.clone();
	lone.lowest.siblings.clear();
	lone.lowest.owners.clear();
	assert!(matches!(refuse(&policy, &lone, &rec.owner, &nonce), RecordError::OneChild { level: 1 }));
	let (node, entry) = (rec.upper[0].reserve, rec.entry_reserve);
	assert_eq!((node, rec.lowest.reserve, entry), (2_500, 2_500, 1_000));
	let floor = |f| WalletPolicy { min_reserve: f, ..policy };
	rec.validate(&round, &floor(ReserveFloor::Atoms(entry)), &rec.owner, &nonce).unwrap();
	assert!(matches!(refuse(&floor(ReserveFloor::Atoms(entry + 1)), &rec, &rec.owner, &nonce),
		RecordError::EntryReserve { reserve: 1_000, min: 1_001 }));
	assert!(matches!(refuse(&floor(ReserveFloor::Atoms(node + 1)), &rec, &rec.owner, &nonce),
		RecordError::NodeReserve { level: 0, reserve: 2_500, min: 2_501 }));
	// At a fee-rate floor, each output's own spend sets its reserve: these
	// fixed reserves cover a floor of 100 atoms per 1,000 vbytes four times
	// over, and not one of 2,000.
	rec.validate(&round, &floor(ReserveFloor::FeeRate { floor_per_kvb: 100, multiple: 4 }), &rec.owner, &nonce).unwrap();
	assert!(matches!(refuse(&floor(ReserveFloor::FeeRate { floor_per_kvb: 2_000, multiple: 4 }), &rec, &rec.owner, &nonce),
		RecordError::NodeReserve { level: 0, reserve: 2_500, .. }));

	// Another key, or a nonce the wallet did not pick.
	assert_eq!(refuse(&policy, &rec, &other_key("me"), &nonce).to_string(), "the record is for another owner's key");
	assert_eq!(refuse(&policy, &rec, &rec.owner, &flip(nonce)).to_string(),
		"the record's owner nonce is not the one the wallet picked for this leaf");
	// The lowest level naming the record's own key in another slot: one key
	// on two leaves of a node, whose one release would fill both slots.
	let mut twice = rec.clone();
	twice.lowest.owners[0] = rec.owner;
	assert_eq!(refuse(&policy, &twice, &rec.owner, &nonce).to_string(),
		"the lowest level names the record's own key in another slot: one key would hold two leaves");
	assert_eq!(LeafRecord::from_bytes(&{
		let mut b = rec.to_bytes().unwrap();
		let n = b.len();
		b[n - 32 * rec.lowest.owners.len()..n - 32 * (rec.lowest.owners.len() - 1)].copy_from_slice(&rec.owner.serialize());
		b
	}).unwrap_err().kind(), "owner");
}
