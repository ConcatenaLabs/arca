//! The Rust builders against the golden vectors.
//!
//! `regtest/vectors/arca.json` is exported by the regtest suite from its own,
//! independent builders. Every output is rebuilt here from the inputs the
//! vector names and must match byte for byte: each script leaf, control block,
//! merkle root, output key and scriptPubKey. Every sample spend is then
//! re-signed here, and the signature hash or message, the signatures and the
//! whole witness must match too; the transaction carrying the witness built
//! here must verify with the node's interpreter.

use std::collections::BTreeMap;
use std::str::FromStr;

use elements::encode::deserialize;
use elements::hashes::Hash;
use elements::hex::{FromHex, ToHex};
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use elements::{AssetId, BlockHash, Script, Transaction, TxOut, Txid};
use serde_json::Value;

use arca_consensus::Verifier;
use arca_covenant::script::{record, sha256};
use arca_covenant::sign::{script_spend_sighash, sign_digest};
use arca_covenant::*;

const VECTORS: &str = include_str!("../../regtest/vectors/arca.json");
const ZERO_AUX: [u8; 32] = [0; 32];

fn hex(v: &Value) -> Vec<u8> {
	Vec::<u8>::from_hex(v.as_str().unwrap_or_else(|| panic!("not a hex string: {}", v))).unwrap()
}

fn h32(v: &Value) -> [u8; 32] {
	hex(v).try_into().unwrap()
}

fn key(v: &Value) -> XOnlyPublicKey {
	XOnlyPublicKey::from_slice(&hex(v)).unwrap()
}

fn asset(v: &Value) -> AssetId {
	AssetId::from_byte_array(h32(v))
}

fn rel(v: &Value) -> RelativeTime {
	RelativeTime::from_sequence(v.as_u64().unwrap() as u32).unwrap()
}

fn time(v: &Value) -> MedianTime {
	MedianTime::from_consensus(v.as_u64().unwrap() as u32).unwrap()
}

struct Ctx {
	v: Value,
	chain: Chain,
	genesis: BlockHash,
	keys: BTreeMap<String, Keypair>,
	schedule: ClockSchedule,
}

impl Ctx {
	fn load() -> Ctx {
		let v: Value = serde_json::from_str(VECTORS).unwrap();
		let genesis = BlockHash::from_str(v["inputs"]["genesis_hash"]["display"].as_str().unwrap()).unwrap();
		assert_eq!(genesis.to_byte_array(), h32(&v["inputs"]["genesis_hash"]["internal"]));
		let chain = Chain::new(genesis);
		assert_eq!(chain.tag(), h32(&v["inputs"]["chain_tag"]));
		let secp = Secp256k1::new();
		let mut keys = BTreeMap::new();
		for (label, k) in v["inputs"]["keys"].as_object().unwrap() {
			// The test keys are derived from their labels.
			let derived = sha256(format!("Arca test vector key/{}", label).as_bytes());
			assert_eq!(derived, h32(&k["secret"]), "key {} is not derived from its label", label);
			let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&derived).unwrap());
			assert_eq!(kp.x_only_public_key().0, key(&k["xonly"]));
			keys.insert(label.clone(), kp);
		}
		let inp = &v["inputs"];
		let expiries = inp["expiries"].as_array().unwrap().iter().map(time).collect();
		let schedule = ClockSchedule::new(
			asset(&inp["assets"]["T"]),
			keys["S"].x_only_public_key().0,
			rel(&inp["notice"]),
			expiries,
		).unwrap();
		Ctx { v, chain, genesis, keys, schedule }
	}

	fn kp(&self, label: &str) -> &Keypair {
		&self.keys[label]
	}

	fn x(&self, label: &str) -> XOnlyPublicKey {
		self.keys[label].x_only_public_key().0
	}

	fn label_of(&self, xonly: &XOnlyPublicKey) -> &str {
		self.keys.iter().find(|(_, k)| &k.x_only_public_key().0 == xonly).map(|(l, _)| l.as_str()).unwrap()
	}

	fn output(&self, name: &str) -> &Value {
		&self.v["outputs"][name]
	}

	fn sweep_of(&self, p: &Value, burn: bool) -> Sweep {
		let s = Sweep {
			token: asset(&p["token"]),
			r_program: h32(&p["r_program"]),
			operator: key(&p["operator"]),
			notice: if p["notice"].is_null() { None } else { Some(rel(&p["notice"])) },
			burn,
		};
		assert_eq!(s.token, self.schedule.token);
		assert_eq!(s.r_program, self.schedule.r().program());
		s
	}

	fn node(&self, name: &str, burn: bool) -> NodePolicy {
		let p = &self.output(name)["params"];
		let children = p["children"].as_array().unwrap().iter()
			.map(|c| Child::new(asset(&c["asset"]), c["value"].as_u64().unwrap(), h32(&c["program"])))
			.collect();
		let members: Vec<XOnlyPublicKey> = p["members"].as_array().unwrap().iter().map(key).collect();
		assert_eq!(members[0], self.x("S"), "the operator leads the member list");
		let reclaim = if p["kind"].as_str().unwrap().starts_with("lowest") { Some(self.chain) } else { None };
		let node = NodePolicy::new(children, members[0], members[1..].to_vec(), Some(self.sweep_of(p, burn)), reclaim)
			.unwrap();
		let m = node.members();
		assert_eq!(m.root(), h32(&p["member_root"]));
		assert_eq!(m.depth() as u64, p["member_depth"].as_u64().unwrap());
		let padded: Vec<XOnlyPublicKey> = p["members_padded"].as_array().unwrap().iter().map(key).collect();
		assert_eq!(m.keys(), &padded[..]);
		assert_eq!(node.children_hash(), h32(&p["children_hash"]));
		if let Some(prefix) = node.release_prefix() {
			assert_eq!(prefix, hex(&p["release_prefix"]));
		}
		node
	}

	fn leaf(&self) -> LeafPolicy {
		let p = &self.output("leaf")["params"];
		let leaf = LeafPolicy { lock: None, lock_landing: None, claim: None,
			owner: key(&p["owner"]),
			operator: key(&p["operator"]),
			salt: h32(&p["salt"]),
			chain: self.chain,
			exit_delay: rel(&p["exit_delay"]),
			htlc: None,
			order: None,
			landing: None,
			channel: None, v2: false,
		};
		assert_eq!(leaf.leaf_constant(), h32(&p["K"]));
		leaf
	}

	fn board(&self) -> BoardPolicy {
		let p = &self.output("board")["params"];
		let leaf = LeafPolicy { lock: None, lock_landing: None, claim: None,
			owner: key(&p["owner"]), operator: key(&p["operator"]), salt: h32(&p["salt"]), chain: self.chain,
			exit_delay: rel(&p["exit_delay"]),
			htlc: None,
			order: None,
			landing: None,
			channel: None, v2: false,
		};
		assert_eq!(leaf.program(), h32(&p["leaf_program"]));
		BoardPolicy { leaf, asset: AssetId::from_byte_array(h32(&p["asset"])), value: p["value"].as_u64().unwrap() }
	}

	fn entry(&self, name: &str, burn: bool) -> EntryPolicy {
		let p = &self.output(name)["params"];
		EntryPolicy {
			unlock_hash: h32(&p["unlock_hash"]),
			asset: asset(&p["asset"]),
			value: p["value"].as_u64().unwrap(),
			leaf_program: h32(&p["leaf_program"]),
			sweep: Some(self.sweep_of(p, burn)),
		}
	}

	fn forfeit(&self) -> ForfeitPolicy {
		let p = &self.output("forfeit")["params"];
		let round = Txid::from_str(p["connector"]["round_txid"].as_str().unwrap()).unwrap();
		let vout = p["connector"]["vout"].as_u64().unwrap() as u32;
		let connector = arca_covenant::connector_asset(round, vout);
		assert_eq!(connector, AssetId::from_byte_array(h32(&p["connector"]["asset"])), "the connector asset from the round's outpoint");
		ForfeitPolicy {
			unlock_hash: h32(&p["unlock_hash"]),
			owner: key(&p["owner"]),
			operator: key(&p["operator"]),
			refund_delay: rel(&p["refund_delay"]),
			leaf_id: arca_covenant::LeafId(h32(&p["leaf_id"])),
			connector,
		}
	}

	fn checkpoint(&self) -> CheckpointPolicy {
		let p = &self.output("checkpoint")["params"];
		let cp = CheckpointPolicy { exit: None,
			owner: key(&p["owner"]),
			operator: key(&p["operator"]),
			salt: h32(&p["salt"]),
			chain: self.chain,
			sweep: Some(self.sweep_of(p, false)),
			v2: false,
		};
		assert_eq!(cp.leaf_constant(), h32(&p["K"]));
		cp
	}

	/// A checkpoint with its owner's exit: `checkpoint_exit` without a
	/// sweep, `checkpoint_exit_sweep` with one.
	fn checkpoint_exit(&self, name: &str) -> CheckpointPolicy {
		let p = &self.output(name)["params"];
		let cp = CheckpointPolicy {
			owner: key(&p["owner"]),
			operator: key(&p["operator"]),
			salt: h32(&p["salt"]),
			chain: self.chain,
			sweep: (name == "checkpoint_exit_sweep").then(|| self.sweep_of(p, false)),
			v2: false,
			exit: Some(CheckpointExit::plain(rel(&p["exit_delay"]))),
		};
		assert_eq!(cp.leaf_constant(), h32(&p["K"]));
		cp
	}

	/// A `landing-1` coin's checkpoint with its owner's exit, the landing.
	fn checkpoint_landing(&self) -> CheckpointPolicy {
		let p = &self.output("checkpoint_landing")["params"];
		let mut program = [0u8; 20];
		program.copy_from_slice(&hex(&p["landing_program"]));
		let landing = LandingTerms { program, asset: asset(&p["asset"]), min_value: p["min_value"].as_u64().unwrap(), own_index: true };
		let cp = CheckpointPolicy {
			owner: key(&p["owner"]), operator: key(&p["operator"]), salt: h32(&p["salt"]), chain: self.chain, sweep: None, v2: false,
			exit: Some(CheckpointExit { delay: rel(&p["exit_delay"]), landing: Some(landing) }),
		};
		assert_eq!(cp.leaf_constant(), h32(&p["K"]));
		cp
	}

	fn htlc2(&self) -> LockPolicy {
		let p = &self.output("htlc2")["params"];
		let l = LockPolicy {
			owner: key(&p["owner"]), operator: key(&p["operator"]), salt: h32(&p["salt"]), chain: self.chain,
			exit_delay: rel(&p["exit_delay"]),
			terms: LockTerms {
				payment_hash: h32(&p["payment_hash"]), timeout: time(&p["timeout"]), refunder: key(&p["refunder"]),
				refund_delay: rel(&p["refund_delay"]),
			},
			landing: None,
		};
		l.check().unwrap();
		assert_eq!(self.chain.tag(), h32(&p["chain_tag"]));
		assert_eq!(l.leaf_constant(), h32(&p["K"]));
		assert_eq!(l.alone_prefix(arca_covenant::lock::ALONE_CLAIM), hex(&p["claim_prefix"]));
		assert_eq!(l.alone_prefix(arca_covenant::lock::ALONE_REFUND), hex(&p["refund_prefix"]));
		l
	}

	fn htlc4(&self) -> LockPolicy {
		let p = &self.output("htlc4")["params"];
		let mut payee_program = [0u8; 20];
		payee_program.copy_from_slice(&hex(&p["payee_program"]));
		let mut payer_program = [0u8; 20];
		payer_program.copy_from_slice(&hex(&p["payer_program"]));
		let landing = LockLanding {
			payee_program, payer_program, asset: asset(&p["asset"]), min_value: p["min_value"].as_u64().unwrap(),
		};
		assert_eq!(landing.check(asset(&p["asset"]), p["value"].as_u64().unwrap()).unwrap(), p["allowance"].as_u64().unwrap());
		let l = LockPolicy {
			owner: key(&p["owner"]), operator: key(&p["operator"]), salt: h32(&p["salt"]), chain: self.chain,
			exit_delay: rel(&p["exit_delay"]),
			terms: LockTerms {
				payment_hash: h32(&p["payment_hash"]), timeout: time(&p["timeout"]), refunder: key(&p["refunder"]),
				refund_delay: rel(&p["refund_delay"]),
			},
			landing: Some(landing),
		};
		l.check_purchase().unwrap();
		assert_eq!(l.template(), Template::Htlc4);
		assert_eq!(self.chain.tag(), h32(&p["chain_tag"]));
		assert_eq!(l.leaf_constant(), h32(&p["K"]));
		assert_eq!(l.collab_claim_prefix(), hex(&p["collab_claim_prefix"]));
		assert_eq!(l.collab_refund_prefix(), hex(&p["collab_refund_prefix"]));
		assert_eq!(l.alone_prefix(arca_covenant::lock::ALONE_CLAIM), hex(&p["claim_prefix"]));
		assert_eq!(l.alone_prefix(arca_covenant::lock::ALONE_REFUND), hex(&p["refund_prefix"]));
		l
	}

	fn htlc(&self, name: &str) -> LeafPolicy {
		let p = &self.output(name)["params"];
		let direction = HtlcDirection::from_name(p["direction"].as_str().unwrap()).unwrap();
		let exit_delay = rel(&p["exit_delay"]);
		let terms = HtlcTerms {
			direction,
			payment_hash: h32(&p["payment_hash"]),
			timeout: time(&p["timeout"]),
			operator_delay: rel(&p["operator_delay"]),
		};
		let landing = if name.starts_with("htlc3") {
			let mut program = [0u8; 20];
			program.copy_from_slice(&hex(&p["landing_program"]));
			let l = arca_covenant::Landing { program, allowance: p["allowance"].as_u64().unwrap(), own_index: true };
			let lt = l.terms(asset(&p["asset"]), p["value"].as_u64().unwrap()).unwrap();
			assert_eq!(lt.min_value, p["min_value"].as_u64().unwrap());
			Some(lt)
		} else {
			None
		};
		let h = LeafPolicy { lock: None, lock_landing: None, claim: None,
			owner: key(&p["owner"]), operator: key(&p["operator"]), salt: h32(&p["salt"]), chain: self.chain, exit_delay,
			htlc: Some(terms),
			order: None,
			landing,
			channel: None, v2: false,
		};
		assert_eq!(self.chain.tag(), h32(&p["chain_tag"]));
		assert_eq!(h.leaf_constant(), h32(&p["K"]));
		if landing.is_some() {
			assert_eq!(h.collab_prefix(), hex(&p["collab_prefix"]));
			assert_eq!(h.template(), Template::Htlc3);
		} else {
			assert_eq!(h.template(), Template::Htlc1);
		}
		assert_eq!(terms.claimer(h.owner, h.operator), key(&p["claimer"]));
		assert_eq!(terms.refunder(h.owner, h.operator), key(&p["refunder"]));
		assert_eq!(terms.claim_delay(exit_delay), rel(&p["claim_delay"]));
		assert_eq!(terms.refund_delay(exit_delay), rel(&p["refund_delay"]));
		h
	}

	/// `landing` for the `landing-1` leaf, `landing2` for the `landing-2`
	/// leaf: the same terms, landing at output 0 or at its own index.
	fn landing_of(&self, name: &str) -> LeafPolicy {
		let p = &self.output(name)["params"];
		let mut program = [0u8; 20];
		program.copy_from_slice(&hex(&p["landing_program"]));
		let own_index = name == "landing2";
		let landing = arca_covenant::Landing { program, allowance: p["allowance"].as_u64().unwrap(), own_index };
		let terms = landing.terms(asset(&p["asset"]), p["value"].as_u64().unwrap()).unwrap();
		assert_eq!(terms.min_value, p["min_value"].as_u64().unwrap());
		let l = LeafPolicy { lock: None, lock_landing: None, claim: None,
			owner: key(&p["owner"]), operator: key(&p["operator"]), salt: h32(&p["salt"]), chain: self.chain,
			exit_delay: rel(&p["exit_delay"]), htlc: None, order: None, landing: Some(terms),
			channel: None, v2: false,
		};
		assert_eq!(self.chain.tag(), h32(&p["chain_tag"]));
		assert_eq!(l.leaf_constant(), h32(&p["K"]), "a landing leaf's K is the salt's own");
		assert_eq!(l.collab_prefix(), hex(&p["collab_prefix"]), "its collaborative script pushes K ‖ P");
		assert_eq!(l.collab_prefix(), [&h32(&p["K"])[..], &program[..]].concat());
		assert_eq!(l.template(), if own_index { arca_covenant::Template::Landing2 } else { arca_covenant::Template::Landing1 });
		l
	}

	fn claim(&self) -> (LeafPolicy, Script) {
		let p = &self.output("claim")["params"];
		let ret = Script::from(hex(&p["return_script"]));
		assert_eq!(arca_covenant::script_pin(&ret), h32(&p["return_pin"]));
		let lapse = arca_covenant::Lapse {
			deadline: time(&p["deadline"]), allowance: p["allowance"].as_u64().unwrap(), return_script: ret.clone(), vest: None,
		};
		let terms = lapse.terms(asset(&p["asset"]), p["value"].as_u64().unwrap()).unwrap();
		assert_eq!(terms.min_value, p["min_value"].as_u64().unwrap());
		let l = LeafPolicy { lock: None, lock_landing: None, claim: Some(terms),
			owner: key(&p["owner"]), operator: key(&p["operator"]), salt: h32(&p["salt"]), chain: self.chain,
			exit_delay: rel(&p["exit_delay"]), htlc: None, order: None, landing: None,
			channel: None, v2: false,
		};
		assert_eq!(l.leaf_constant(), h32(&p["K"]), "claim-1's K is the salt's own");
		assert_eq!(l.collab_prefix(), h32(&p["K"]).to_vec(), "its collaborative script is vtxo-1's");
		assert_eq!(l.template(), arca_covenant::Template::Claim1);
		(l, ret)
	}

	/// The Rust output for a vector output, with its leaves by name.
	fn built(&self, name: &str) -> (TapOutput, BTreeMap<&'static str, Script>) {
		let node_leaves = |n: &NodePolicy| {
			let mut m = BTreeMap::from([("unroll", n.unroll_script()), ("sweep", n.sweep_script().unwrap())]);
			if let Some(r) = n.reclaim_script() {
				m.insert("reclaim", r);
			}
			(n.taproot(), m)
		};
		match name {
			"leaf" => {
				let l = self.leaf();
				(l.taproot(), BTreeMap::from([("collab", l.collab_script()), ("exit", l.exit_script())]))
			},
			"r" => (self.schedule.r(), BTreeMap::from([("spend", self.schedule.r_script())])),
			c if c.starts_with("clock") => {
				let j: usize = c[5..].parse().unwrap();
				let clock = self.schedule.clocks().swap_remove(j);
				let mut m = BTreeMap::from([("release", clock.release.clone())]);
				if let Some(r) = &clock.roll {
					m.insert("roll", r.clone());
				}
				(clock.output, m)
			},
			"entry" | "entry_burn" => {
				let e = self.entry(name, name.ends_with("burn"));
				(e.taproot(), BTreeMap::from([("unlock", e.unlock_script()), ("sweep", e.sweep_script().unwrap())]))
			},
			"lowest_node" | "inner_node" | "batch_output" => node_leaves(&self.node(name, false)),
			"lowest_node_burn" | "batch_output_burn" => node_leaves(&self.node(name, true)),
			"forfeit" => {
				let f = self.forfeit();
				(f.taproot(), BTreeMap::from([("claim", f.claim_script()), ("refund", f.refund_script())]))
			},
			"board" => {
				let b = self.board();
				(b.taproot(), BTreeMap::from([("collab", b.leaf.collab_script()), ("convert", b.convert_script())]))
			},
			"connector" => {
				let c = ConnectorPolicy { operator: key(&self.output("connector")["params"]["operator"]) };
				(c.taproot(), BTreeMap::from([("issue", c.script())]))
			},
			"checkpoint" => {
				let c = self.checkpoint();
				(c.taproot(), BTreeMap::from([("collab", c.collab_script()), ("sweep", c.sweep_script().unwrap())]))
			},
			"checkpoint_exit" | "checkpoint_exit_sweep" => {
				let c = self.checkpoint_exit(name);
				let mut m = BTreeMap::from([("collab", c.collab_script()), ("exit", c.exit_script().unwrap())]);
				if let Some(sw) = c.sweep_script() {
					m.insert("sweep", sw);
				}
				(c.taproot(), m)
			},
			"checkpoint_landing" => {
				let c = self.checkpoint_landing();
				(c.taproot(), BTreeMap::from([("collab", c.collab_script()), ("exit", c.exit_script().unwrap())]))
			},
			"htlc" | "htlc_receive" | "htlc3" | "htlc3_receive" => {
				let h = self.htlc(name);
				(h.taproot(), BTreeMap::from([
					("collab", h.collab_script()),
					("claim", h.claim_script().unwrap()),
					("refund", h.refund_script().unwrap()),
				]))
			},
			"htlc2" | "htlc4" => {
				let l = if name == "htlc4" { self.htlc4() } else { self.htlc2() };
				(l.taproot(), BTreeMap::from([
					("claim_c", l.claim_together_script()),
					("refund_c", l.refund_together_script()),
					("claim", l.claim_script()),
					("refund", l.refund_script()),
				]))
			},
			n @ ("landing" | "landing2") => {
				let l = self.landing_of(n);
				(l.taproot(), BTreeMap::from([("collab", l.collab_script()), ("landing", l.exit_script())]))
			},
			"claim" => {
				let (l, _) = self.claim();
				(l.taproot(), BTreeMap::from([("collab", l.collab_script()), ("exit", l.exit_script()),
					("lapse", l.lapse_script().unwrap())]))
			},
			other => panic!("no builder for vector output {}", other),
		}
	}
}

#[test]
fn every_output_matches_its_vector() {
	let ctx = Ctx::load();
	let outputs = ctx.v["outputs"].as_object().unwrap();
	assert_eq!(outputs.len(), 28);
	for (name, o) in outputs {
		let (tap, leaves) = ctx.built(name);
		let expected = o["leaves"].as_object().unwrap();
		assert_eq!(leaves.len(), expected.len(), "{}: leaf count", name);
		for (leaf_name, l) in expected {
			let script = &leaves[leaf_name.as_str()];
			assert_eq!(script.to_hex(), l["script"].as_str().unwrap(), "{}/{}: script", name, leaf_name);
			assert_eq!(script.len() as u64, l["bytes"].as_u64().unwrap());
			assert_eq!(tap.control_block(script).unwrap(), hex(&l["control_block"]), "{}/{}: control block", name, leaf_name);
			assert_eq!(arca_covenant::taptree::leaf_hash(script).to_byte_array(), h32(&l["leaf_hash"]));
		}
		assert_eq!(tap.merkle_root().unwrap(), h32(&o["merkle_root"]), "{}: merkle root", name);
		assert_eq!(tap.output_key().serialize(), h32(&o["output_key"]), "{}: output key", name);
		assert_eq!(tap.script_pubkey().to_hex(), o["script_pubkey"].as_str().unwrap(), "{}: scriptPubKey", name);
	}
}

#[test]
fn every_record_matches_its_vector() {
	let ctx = Ctx::load();
	for r in ctx.v["records"].as_array().unwrap() {
		let spk = Script::from(hex(&r["script_pubkey"]));
		assert_eq!(record(asset(&r["asset"]), r["value"].as_u64().unwrap(), &spk), hex(&r["record"]),
			"record: {}", r["name"]);
	}
}

fn sigs(s: &Value) -> BTreeMap<String, Signature> {
	match s["signatures"].as_object() {
		Some(m) => m.iter().map(|(k, v)| (k.clone(), Signature::from_slice(&hex(v)).unwrap())).collect(),
		None => BTreeMap::new(), // the entry's unlock is signed by nobody
	}
}

#[test]
fn every_spend_matches_its_vector_and_verifies() {
	let ctx = Ctx::load();
	let verifier = Verifier::consensus(ctx.genesis);
	let spends = ctx.v["spends"].as_array().unwrap();
	assert_eq!(spends.len(), 53);
	for s in spends {
		let name = s["name"].as_str().unwrap();
		let output = s["output"].as_str().unwrap();
		let leaf = s["leaf"].as_str().unwrap();
		let mut tx: Transaction = deserialize(&hex(&s["tx"])).unwrap();
		let prevouts: Vec<TxOut> = s["prevouts"].as_array().unwrap().iter().map(|p| deserialize(&hex(p)).unwrap()).collect();
		let idx = s["input_index"].as_u64().unwrap() as usize;
		let expected_sigs = sigs(s);
		let (_, leaves) = ctx.built(output);
		let script = leaves[leaf].clone();

		// A signature over the transaction, for the paths that end in OP_CHECKSIG.
		let checksig = |label: &str| -> Signature {
			let sh = script_spend_sighash(&tx, idx, &prevouts, &script, ctx.genesis).unwrap();
			assert_eq!(sh, h32(&s["sighash"]), "{}: sighash", name);
			let sig = sign_digest(ctx.kp(label), &sh, &ZERO_AUX);
			assert_eq!(sig, expected_sigs[label], "{}: signature by {}", name, label);
			sig
		};
		// A signature over a CSFS message.
		let csfs = |msg: &CsfsMessage, label: &str| -> Signature {
			assert_eq!(msg.digest, h32(&s["digest"]), "{}: digest", name);
			assert_eq!(msg.preimage, hex(&s["message"]), "{}: message", name);
			let sig = sign_digest(ctx.kp(label), &msg.digest, &ZERO_AUX);
			assert_eq!(sig, expected_sigs[label], "{}: signature by {}", name, label);
			sig
		};
		let spent = &prevouts[idx];
		let (asset_in, value_in) = (spent.asset.explicit().unwrap(), spent.value.explicit().unwrap());
		let committed = |m: usize| -> Vec<ExplicitOutput> {
			tx.output[..m].iter().map(|o| ExplicitOutput::from_txout(o).unwrap()).collect()
		};

		let witness: Vec<Vec<u8>> = match (output, leaf) {
			(n, "unroll") => {
				let node = ctx.node(n, false);
				let t = time(&s["t"]);
				assert_eq!(t.script_bytes(), hex(&s["t_bytes"]));
				let signer = s["signer"].as_str().unwrap();
				let sig = csfs(&node.unroll_authorisation(t), signer);
				node.unroll_witness(&sig, t, &ctx.x(signer)).unwrap()
			},
			(n, "sweep") if n.contains("node") || n.starts_with("batch") => {
				let node = ctx.node(n, n.ends_with("burn"));
				node.sweep_witness(&checksig("S"), s["k"].as_u64().unwrap() as u32).unwrap()
			},
			("entry", "sweep") => ctx.entry("entry", false).sweep_witness(&checksig("S"), s["k"].as_u64().unwrap() as u32).unwrap(),
			("checkpoint", "sweep") => ctx.checkpoint().sweep_witness(&checksig("S"), s["k"].as_u64().unwrap() as u32).unwrap(),
			(n @ ("checkpoint_exit" | "checkpoint_exit_sweep" | "checkpoint_landing"), "exit") => {
				let c = if n == "checkpoint_landing" { ctx.checkpoint_landing() } else { ctx.checkpoint_exit(n) };
				let ks = c.exit_tx(tx.input[0].previous_output, asset_in, value_in, &committed(1), &FeeSource::Reserve).unwrap();
				assert_eq!(ks.tx.txid(), tx.txid(), "{}: the policy's exit transaction", name);
				c.exit_witness(&checksig(ctx.label_of(&c.owner))).unwrap()
			},
			("checkpoint_exit", "collab") => {
				let c = ctx.checkpoint_exit("checkpoint_exit");
				let m = s["m"].as_u64().unwrap() as usize;
				let msg = c.collab_message(asset_in, value_in, &committed(m)).unwrap();
				// The message names the salt and never the spent script: the
				// same as a checkpoint without the exit under this salt.
				assert_eq!(msg, CheckpointPolicy { exit: None, ..c }.collab_message(asset_in, value_in, &committed(m)).unwrap());
				let owner = ctx.label_of(&c.owner).to_string();
				c.collab_witness(&csfs(&msg, "S"), &csfs(&msg, &owner), m as u8)
			},
			("entry", "unlock") => ctx.entry("entry", false).unlock_witness(&h32(&s["preimage"])),
			(n, "reclaim") => {
				let node = ctx.node(n, false);
				assert_eq!(node.release_prefix().unwrap(), hex(&s["release_prefix"]));
				// The transaction is the policy's reclaim: the node at input 0,
				// one atom of each round's connector asset after it, each paid
				// back after the operator's output, the rest the fee.
				let connectors: Vec<(elements::OutPoint, TxOut)> = (1..tx.input.len())
					.map(|i| (tx.input[i].previous_output, prevouts[i].clone())).collect();
				let ks = node.reclaim_tx(tx.input[0].previous_output, value_in, &connectors,
					&[ExplicitOutput::from_txout(&tx.output[0]).unwrap()], tx.output[1].script_pubkey.clone(), &FeeSource::Reserve)
					.unwrap();
				assert_eq!(ks.tx.txid(), tx.txid(), "{}: the policy's reclaim transaction", name);
				let rels = s["releases"].as_array().unwrap();
				assert_eq!(rels.len(), node.owners().len());
				let releases: Vec<(Signature, u32)> = node.owners().iter().zip(rels).map(|(o, r)| {
					let label = ctx.label_of(o);
					assert_eq!(r["owner"].as_str().unwrap(), label);
					let m = asset(&r["connector_asset"]);
					let release = Release { chain: ctx.chain, node_hash: node.children_hash(), owner: *o, connector: m };
					let msg = release.message();
					assert_eq!(msg, node.release_message(m).unwrap());
					assert_eq!(msg.preimage, hex(&r["message"]), "{}: release message of {}", name, label);
					assert_eq!(msg.digest, h32(&r["digest"]), "{}: release digest of {}", name, label);
					let k = arca_covenant::node::connector_index(&prevouts, m).unwrap();
					assert_eq!(k as u64, r["connector_input"].as_u64().unwrap(), "{}: index of {}'s M", name, label);
					let sig = sign_digest(ctx.kp(label), &msg.digest, &ZERO_AUX);
					assert_eq!(sig, expected_sigs[label], "{}: release signature by {}", name, label);
					release.verify(&sig).unwrap();
					(sig, k)
				}).collect();
				node.reclaim_witness(&checksig("S"), &releases).unwrap()
			},
			(c, path) if c.starts_with("clock") => {
				let j: usize = c[5..].parse().unwrap();
				let clock = ctx.schedule.clocks().swap_remove(j);
				let script = if path == "roll" { clock.roll.clone().unwrap() } else { clock.release.clone() };
				clock.output.witness(&script, Clock::witness_items(&checksig("S")))
			},
			("r", "spend") => ctx.schedule.r().witness(&ctx.schedule.r_script(), ClockSchedule::r_witness_items(&checksig("S"))),
			("leaf", "exit") => ctx.leaf().exit_witness(&checksig(ctx.label_of(&ctx.leaf().owner))),
			("leaf", "collab") | ("checkpoint", "collab") => {
				let m = s["m"].as_u64().unwrap() as usize;
				let outs = committed(m);
				let msg = if output == "leaf" {
					ctx.leaf().collab_message(asset_in, value_in, &outs).unwrap()
				} else {
					ctx.checkpoint().collab_message(asset_in, value_in, &outs).unwrap()
				};
				let owner = ctx.label_of(&ctx.leaf().owner).to_string();
				let (ss, sa) = (csfs(&msg, "S"), csfs(&msg, &owner));
				if output == "leaf" {
					ctx.leaf().collab_witness(&ss, &sa, m as u8)
				} else {
					ctx.checkpoint().collab_witness(&ss, &sa, m as u8)
				}
			},
			("forfeit", "claim") => ctx.forfeit().claim_witness(&checksig("S"), &h32(&s["preimage"]),
				s["connector_input"].as_u64().unwrap() as u32),
			("board", "convert") => {
				let b = ctx.board();
				b.convert_witness(&checksig(ctx.label_of(&b.leaf.owner)))
			},
			("board", "collab") => {
				let b = ctx.board();
				let owner = ctx.label_of(&b.leaf.owner).to_string();
				let outs = committed(s["m"].as_u64().unwrap() as usize);
				let msg = b.leaf.collab_message(asset_in, value_in, &outs).unwrap();
				b.witness(&Pair { operator: csfs(&msg, "S"), owner: csfs(&msg, &owner) }, outs.len() as u8)
			},
			("connector", "issue") => {
				let c = ConnectorPolicy { operator: key(&ctx.output("connector")["params"]["operator"]) };
				c.witness(&checksig("S"))
			},
			("forfeit", "refund") => {
				let owner = ctx.label_of(&ctx.forfeit().owner).to_string();
				ctx.forfeit().refund_witness(&checksig(&owner))
			},
			(h @ ("htlc" | "htlc_receive" | "htlc3" | "htlc3_receive"), path) => {
				let h = ctx.htlc(h);
				let terms = h.htlc.unwrap();
				let claimer = ctx.label_of(&terms.claimer(h.owner, h.operator)).to_string();
				let refunder = ctx.label_of(&terms.refunder(h.owner, h.operator)).to_string();
				match path {
					"claim" => h.claim_witness(&checksig(&claimer), &h32(&s["preimage"])).unwrap(),
					"refund" => h.refund_witness(&checksig(&refunder)).unwrap(),
					"collab" => {
						let owner = ctx.label_of(&h.owner).to_string();
						let outs = committed(s["m"].as_u64().unwrap() as usize);
						let msg = h.collab_message(asset_in, value_in, &outs).unwrap();
						h.collab_witness(&csfs(&msg, "S"), &csfs(&msg, &owner), outs.len() as u8)
					},
					p => panic!("unknown htlc path {}", p),
				}
			},
			("htlc4", path) => {
				let l = ctx.htlc4();
				let m = s["m"].as_u64().unwrap() as usize;
				let outs = committed(m);
				let owner = ctx.label_of(&l.owner).to_string();
				let refunder = ctx.label_of(&l.terms.refunder).to_string();
				match path {
					"claim_c" => {
						let msg = l.collab_claim_message(asset_in, value_in, &outs).unwrap();
						l.claim_together_witness(&csfs(&msg, "S"), &csfs(&msg, &owner), m as u8, &h32(&s["preimage"]))
					},
					"refund_c" => {
						let msg = l.collab_refund_message(asset_in, value_in, &outs).unwrap();
						l.refund_together_witness(&csfs(&msg, "S"), &csfs(&msg, &refunder), m as u8)
					},
					"claim" => {
						let msg = l.claim_message(asset_in, value_in, &outs).unwrap();
						l.claim_witness(&csfs(&msg, &owner), m as u8, &h32(&s["preimage"]))
					},
					"refund" => {
						let msg = l.refund_message(asset_in, value_in, &outs).unwrap();
						l.refund_witness(&csfs(&msg, &refunder), m as u8)
					},
					p => panic!("unknown htlc4 path {}", p),
				}
			},
			(n @ ("landing" | "landing2"), "landing") => {
				let l = ctx.landing_of(n);
				let terms = l.landing.unwrap();
				let outs: Vec<ExplicitOutput> = tx.output.iter().filter_map(ExplicitOutput::from_txout).collect();
				terms.check_outputs(0, &outs).unwrap();
				l.exit_witness(&checksig(ctx.label_of(&l.owner)))
			},
			(n @ ("landing" | "landing2"), "collab") => {
				let l = ctx.landing_of(n);
				let owner = ctx.label_of(&l.owner).to_string();
				let outs = committed(s["m"].as_u64().unwrap() as usize);
				let msg = l.collab_message(asset_in, value_in, &outs).unwrap();
				l.collab_witness(&csfs(&msg, "S"), &csfs(&msg, &owner), outs.len() as u8)
			},
			("claim", "lapse") => {
				let (l, ret) = ctx.claim();
				l.claim.unwrap().check_output(&ExplicitOutput::from_txout(&tx.output[0]).unwrap()).unwrap();
				// The lapse as the policy builds it: the same transaction,
				// the coin's split paying the fee, nothing signed.
				let fee = value_in - tx.output[0].value.explicit().unwrap();
				let built = l.lapse_tx(tx.input[0].previous_output, value_in, &ret,
					&FeeSource::Split { fee, change: Script::new() }).unwrap();
				assert_eq!(built.tx.txid(), tx.txid(), "{}: the policy's lapse transaction", name);
				assert_eq!(built.tx.input[0].witness.script_witness, l.lapse_witness().unwrap());
				l.lapse_witness().unwrap()
			},
			("claim", "exit") => {
				let (l, _) = ctx.claim();
				l.exit_witness(&checksig(ctx.label_of(&l.owner)))
			},
			("claim", "collab") => {
				let (l, _) = ctx.claim();
				let owner = ctx.label_of(&l.owner).to_string();
				let outs = committed(s["m"].as_u64().unwrap() as usize);
				let msg = l.collab_message(asset_in, value_in, &outs).unwrap();
				l.collab_witness(&csfs(&msg, "S"), &csfs(&msg, &owner), outs.len() as u8)
			},
			other => panic!("{}: no witness builder for {:?}", name, other),
		};
		let expected: Vec<Vec<u8>> = s["witness"].as_array().unwrap().iter().map(hex).collect();
		assert_eq!(witness, expected, "{}: witness", name);

		// The transaction with the witness built here verifies, every input.
		tx.input[idx].witness.script_witness = witness;
		verifier.verify_tx(&prevouts, &tx).unwrap_or_else(|(i, e)| panic!("{}: input {}: {}", name, i, e));
	}
}
