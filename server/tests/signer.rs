//! `arca-signer` as its own process: it holds `S`, answers its key, signs the
//! rebindable message it builds itself for this chain, the spends of the
//! operator's own paths and its unroll authorisations, and nothing else.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

use elements::hashes::{sha256d, Hash};
use elements::secp256k1_zkp::Keypair;
use elements::{AssetId, BlockHash, Script};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use arca_covenant::message::rebind_message;
use arca_covenant::sign::{sign_digest, verify_digest};
use arca_covenant::{Chain, ExplicitOutput, LeafPolicy};
use common::keys::{keypair, xonly};
use common::signer::{key_file, signer_dir, SignerProcess};
use server::signer::{SignerClient, SignerError};

async fn raw(socket: &std::path::Path, line: &str) -> String {
	let mut s = UnixStream::connect(socket).await.unwrap();
	// A line over the limit is answered, and the socket closed, before the
	// signer has read it all: the rest cannot be written.
	let _ = s.write_all(line.as_bytes()).await;
	let _ = s.write_all(b"\n").await;
	let mut r = BufReader::new(s);
	let mut out = String::new();
	r.read_line(&mut out).await.unwrap();
	out
}

#[tokio::test]
async fn the_signer_process() {
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let p = SignerProcess::start(&s, genesis);
	let mode = std::fs::metadata(&p.socket).unwrap().permissions().mode() & 0o777;
	assert_eq!(mode, 0o600, "the socket is the operator's alone");
	let client = SignerClient::new(&p.socket);
	assert_eq!(client.pubkey().await.unwrap(), xonly(&s));

	// A rebindable message for a leaf on this chain: the signature verifies
	// against the message arca-covenant builds.
	let leaf = LeafPolicy { lock_landing: None, lock: None, claim: None,
		owner: xonly(&keypair("owner")), operator: xonly(&s), salt: [5; 32], chain: Chain::new(genesis),
		exit_delay: arca_covenant::RelativeTime::from_units(254).unwrap(),
		htlc: None,
		order: None,
		landing: None,
		channel: None, v2: false,
	};
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let outs = vec![ExplicitOutput::new(asset, 9_000, Script::from(vec![0x51]))];
	let owner = keypair("owner");
	let msg = leaf.collab_message(asset, 10_000, &outs).unwrap();
	let sig = client.rebind(&xonly(&owner), &sign_digest(&owner, &msg.digest, &[0; 32]), &leaf.salt, server::signer::After::NONE, asset, 10_000, &outs, None).await.unwrap();
	assert!(verify_digest(&sig, &msg.digest, &xonly(&s)));
	// The same parts on another chain give another message: this signature
	// means nothing there.
	let other = LeafPolicy { chain: Chain::new(BlockHash::all_zeros()), ..leaf };
	assert!(!verify_digest(&sig, &other.collab_message(asset, 10_000, &outs).unwrap().digest, &xonly(&s)));
	println!("rebind signed for pid {}; verifies on its chain only", p.pid());

	// Nothing but its key and rebindable messages.
	for (what, line) in [
		("a raw digest", format!(r#"{{"op":"sign","digest":"{}"}}"#, "00".repeat(32))),
		("no outputs", format!(r#"{{"op":"rebind","salt":"{}","asset_in":"{}","value_in":"1","outputs":[]}}"#, "00".repeat(32), asset)),
		("five outputs", format!(r#"{{"op":"rebind","salt":"{}","asset_in":"{}","value_in":"1","outputs":[{}]}}"#,
			"00".repeat(32), asset, vec![format!(r#"{{"asset":"{}","value":"1","script":"51"}}"#, asset); 5].join(","))),
		("an unknown field", format!(r#"{{"op":"pubkey","digest":"{}"}}"#, "00".repeat(32))),
		("a value with a sign", format!(r#"{{"op":"rebind","salt":"{}","asset_in":"{}","value_in":"-1","outputs":[{{"asset":"{}","value":"1","script":"51"}}]}}"#, "00".repeat(32), asset, asset)),
		("a line over the limit", format!(r#"{{"op":"pubkey","x":"{}"}}"#, "a".repeat(1_100_000))),
	] {
		let answer = raw(&p.socket, &line).await;
		let v: serde_json::Value = serde_json::from_str(&answer).unwrap();
		assert!(v["error"].is_string() && v["signature"].is_null(), "{}: {}", what, answer);
		assert_eq!(v["code"], "declined", "{}: a refusal of what the request asks: {}", what, answer);
		println!("refused, {}: {}", what, v["error"].as_str().unwrap());
	}
	let e = client.rebind(&xonly(&owner), &sign_digest(&owner, &[0; 32], &[0; 32]), &[0; 32], server::signer::After::NONE, asset, 1, &[], None).await.unwrap_err();
	assert!(matches!(e, SignerError::Declined(_)), "{}", e);

	// The spend of one of the operator's own paths: a clock's release. The
	// signer computes the signature hash itself, on its own chain.
	let schedule = arca_covenant::ClockSchedule::new(asset, xonly(&s), arca_covenant::RelativeTime::from_units(254).unwrap(),
		vec![arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap()]).unwrap();
	let fee_coin = sequentia_ext::explicit_txout(sequentia_ext::AssetAmount::new(asset, 9_000), Script::from(vec![0x51]));
	let fee = arca_covenant::spend::FeeSource::Coin {
		outpoint: elements::OutPoint::new(elements::Txid::from_raw_hash(sha256d::Hash::hash(b"fee coin")), 0),
		coin: fee_coin, fee: 1_000, change: Script::from(vec![0x51]),
	};
	let token = elements::OutPoint::new(elements::Txid::from_raw_hash(sha256d::Hash::hash(b"token")), 1);
	let release = schedule.release_tx(0, token, &fee).unwrap();
	let sig = client.spend(&release.tx, &release.prevouts, 0, &release.script).await.unwrap();
	assert!(verify_digest(&sig, &release.sighash(genesis).unwrap(), &xonly(&s)), "the release's signature verifies");
	println!("signed the release of clock 0: it verifies over the signature hash arca-covenant builds");

	// A path that is not the operator's: refused, whatever the transaction.
	let collab = leaf.collab_script();
	let exit = leaf.exit_script();
	let cases: Vec<(&str, Vec<elements::TxOut>, usize, Script)> = vec![
		("the leaf's collaborative path (S under OP_CHECKSIGFROMSTACK)", release.prevouts.clone(), 0, collab),
		("the owner's exit path", release.prevouts.clone(), 0, exit),
		("an input past the last", release.prevouts.clone(), 2, release.script.clone()),
		("one spent output for two inputs", release.prevouts[..1].to_vec(), 0, release.script.clone()),
		("an input spending a bare OP_TRUE", vec![release.prevouts[1].clone(), release.prevouts[1].clone()], 0, release.script.clone()),
	];
	for (what, prevouts, input, script) in cases {
		let e = client.spend(&release.tx, &prevouts, input, &script).await.unwrap_err();
		assert!(matches!(e, SignerError::Declined(_)), "{}: {}", what, e);
		println!("refused, {}: {}", what, e);
	}
	let line = format!(r#"{{"op":"spend","tx":"00","prevouts":[],"input":0,"leaf":"51","digest":"{}"}}"#, "00".repeat(32));
	let v: serde_json::Value = serde_json::from_str(&raw(&p.socket, &line).await).unwrap();
	assert!(v["error"].is_string() && v["signature"].is_null(), "a stray digest: {}", v);
	println!("refused, a spend request carrying a digest: {}", v["error"].as_str().unwrap());

	// The operator's unroll authorisation for a node: it verifies under S over
	// the message arca-covenant builds from the children hash and the time,
	// and over no other node's or time's.
	let h = [7u8; 32];
	let t = arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap();
	let sig = client.unroll(&h, t).await.unwrap();
	let auth = arca_covenant::message::unroll_authorisation(&h, t).digest;
	assert!(verify_digest(&sig, &auth, &xonly(&s)), "the unroll authorisation verifies");
	assert!(!verify_digest(&sig, &arca_covenant::message::unroll_authorisation(&[8; 32], t).digest, &xonly(&s)));
	let later = arca_covenant::MedianTime::from_consensus(1_800_000_001).unwrap();
	assert!(!verify_digest(&sig, &arca_covenant::message::unroll_authorisation(&h, later).digest, &xonly(&s)));
	println!("signed the operator's unroll authorisation of a node: it verifies for that node and time only");
	for (what, line) in [
		("a height for its time", format!(r#"{{"op":"unroll","children_hash":"{}","time":1000}}"#, "07".repeat(32))),
		("a short children hash", format!(r#"{{"op":"unroll","children_hash":"{}","time":1800000000}}"#, "07".repeat(31))),
		("a digest beside it", format!(r#"{{"op":"unroll","children_hash":"{}","time":1800000000,"digest":"{}"}}"#, "07".repeat(32), "00".repeat(32))),
	] {
		let answer = raw(&p.socket, &line).await;
		let v: serde_json::Value = serde_json::from_str(&answer).unwrap();
		assert!(v["error"].is_string() && v["signature"].is_null(), "{}: {}", what, answer);
		println!("refused, an unroll request with {}: {}", what, v["error"].as_str().unwrap());
	}

	// A key file others can read is refused at start.
	let dir = signer_dir();
	let file = key_file(&dir, &s, 0o644);
	let out = Command::new(env!("CARGO_BIN_EXE_arca-signer"))
		.args(["--key-file", file.to_str().unwrap(), "--genesis", &genesis.to_string(), "--socket", dir.join("s").to_str().unwrap(),
			"--record", dir.join("r").to_str().unwrap()])
		.output().unwrap();
	assert_eq!(out.status.code(), Some(2));
	let msg = String::from_utf8_lossy(&out.stderr);
	assert!(msg.contains("readable by others"), "{}", msg);
	println!("a key file of mode 644: {}", msg.trim());
	std::fs::remove_dir_all(&dir).unwrap();
}

/// The owner's signature over the rebindable message of its leaf under
/// `salt` on `genesis`'s chain: what the server forwards with every rebind.
fn owner_sig(owner: &Keypair, genesis: BlockHash, salt: &[u8; 32], asset: AssetId, value_in: u64, outputs: &[ExplicitOutput])
	-> elements::secp256k1_zkp::schnorr::Signature
{
	let m = rebind_message(&Chain::new(genesis).leaf_constant(salt), asset, value_in, outputs).unwrap();
	sign_digest(owner, &m.digest, &[0; 32])
}

/// The one-spend record: one message under a salt, ever, a spend or a
/// forfeit, kept on disk across restarts, whatever asks; an entry names its leaf (its
/// owner key and its salt) and is always the owner's doing, but the rule is
/// the salt's, since `S`'s signature commits to the salt and not to the
/// owner: another leaf under the same salt is refused another message.
#[tokio::test]
async fn the_signers_record() {
	use arca_covenant::{ForfeitPolicy, LeafId, RelativeTime};
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let mut p = SignerProcess::start(&s, genesis);
	let client = SignerClient::new(&p.socket);
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let out = |v: u64, b: u8| ExplicitOutput::new(asset, v, Script::from(vec![0x51, b]));
	let refused_twice = |e: SignerError| assert!(matches!(e, SignerError::AlreadySigned(_)), "{}", e);
	let (a, b) = (keypair("owner"), keypair("another holder"));
	let spend = |k: &Keypair, salt: [u8; 32], o: ExplicitOutput| {
		let client = client.clone();
		let k = *k;
		async move { client.rebind(&xonly(&k), &owner_sig(&k, genesis, &salt, asset, 10_000, &[o.clone()]), &salt, server::signer::After::NONE, asset, 10_000, &[o], None).await }
	};

	// A spend of A's leaf under salt 1, the same again, and a second spend
	// refused.
	let first = spend(&a, [1; 32], out(9_000, 1)).await.unwrap();
	let again = spend(&a, [1; 32], out(9_000, 1)).await.unwrap();
	println!("A's leaf under salt 1: spend signed, and signed again when asked again ({} and {})", hex32(&first), hex32(&again));
	let e = spend(&a, [1; 32], out(9_000, 2)).await.unwrap_err();
	println!("A's leaf under salt 1: a second spend: {}", e);
	refused_twice(e);

	// B's leaf under the same salt: S's signature for A's spend is valid on
	// B's coin too, so a spend of B's into another message would be a second
	// signature under the salt, valid on A's coin as well: refused. The same
	// message, B's own signature over it, is no second spend.
	let e = spend(&b, [1; 32], out(9_000, 2)).await.unwrap_err();
	println!("B's leaf under salt 1 (A's salt), another message: {}", e);
	refused_twice(e);
	spend(&b, [1; 32], out(9_000, 1)).await.unwrap();
	println!("B's leaf under salt 1, the message A's spend was signed for: signed, no second spend");
	refused_twice(spend(&b, [1; 32], out(9_000, 3)).await.unwrap_err());
	refused_twice(spend(&a, [1; 32], out(9_000, 3)).await.unwrap_err());
	println!("any other message under salt 1, by either owner: refused");

	// An owner signature that is not the named key's over this message:
	// refused, and nothing recorded under that key.
	let o = out(9_000, 5);
	let wrong_key = owner_sig(&b, genesis, &[5; 32], asset, 10_000, &[o.clone()]);
	let e = client.rebind(&xonly(&a), &wrong_key, &[5; 32], server::signer::After::NONE, asset, 10_000, &[o.clone()], None).await.unwrap_err();
	assert!(matches!(e, SignerError::Declined(_)), "{}", e);
	println!("A named, B's signature: {}", e);
	let wrong_message = owner_sig(&a, genesis, &[5; 32], asset, 10_000, &[out(9_000, 6)]);
	let e = client.rebind(&xonly(&a), &wrong_message, &[5; 32], server::signer::After::NONE, asset, 10_000, &[o.clone()], None).await.unwrap_err();
	assert!(matches!(e, SignerError::Declined(_)), "{}", e);
	println!("A's signature over another message: {}", e);
	let wrong_salt = owner_sig(&a, genesis, &[6; 32], asset, 10_000, &[o.clone()]);
	let e = client.rebind(&xonly(&a), &wrong_salt, &[5; 32], server::signer::After::NONE, asset, 10_000, &[o.clone()], None).await.unwrap_err();
	assert!(matches!(e, SignerError::Declined(_)), "{}", e);
	println!("A's signature for another salt: {}", e);

	// A forfeit of A's leaf under salt 2, for one round: the one message
	// under the salt, as a spend would be.
	let forfeit = |m: u8, h: u8| ForfeitPolicy {
		unlock_hash: [h; 32], owner: xonly(&a), operator: xonly(&s),
		refund_delay: RelativeTime::from_units(338).unwrap(), leaf_id: LeafId([2; 32]), connector: AssetId::from_slice(&[m; 32]).unwrap(),
	};
	let fout = |f: &ForfeitPolicy| ExplicitOutput::new(asset, 9_000, f.script_pubkey());
	let give = |salt: [u8; 32], f: ForfeitPolicy, o: ExplicitOutput| {
		let client = client.clone();
		async move {
			let sig = owner_sig(&a, genesis, &salt, asset, 10_000, &[o.clone()]);
			client.rebind_forfeit(&xonly(&a), &sig, &salt, server::signer::After::NONE, asset, 10_000, &f, &o, None).await
		}
	};
	let (f1, f1b, f2) = (forfeit(7, 1), forfeit(7, 2), forfeit(8, 1));
	give([2; 32], f1, fout(&f1)).await.unwrap();
	give([2; 32], f1, fout(&f1)).await.unwrap();
	let e = give([2; 32], f1b, fout(&f1b)).await.unwrap_err();
	println!("salt 2: a second forfeit for the same round: {}", e);
	refused_twice(e);
	// A forfeit for a later round, after the first could never return: a
	// second message under the salt, which with the first would burn the
	// operator's bond. Refused.
	let e = give([2; 32], f2, fout(&f2)).await.unwrap_err();
	println!("salt 2: a forfeit for another round's connector: {}", e);
	refused_twice(e);
	let e = spend(&a, [2; 32], out(9_000, 1)).await.unwrap_err();
	println!("salt 2: a spend after its forfeit: {}", e);
	refused_twice(e);
	// Another owner's forfeit under salt 2 for a round already forfeited
	// there, and its spend: refused, the rule being the salt's.
	let fb = ForfeitPolicy { owner: xonly(&b), ..forfeit(7, 3) };
	let ob = fout(&fb);
	let sig = owner_sig(&b, genesis, &[2; 32], asset, 10_000, &[ob.clone()]);
	let e = client.rebind_forfeit(&xonly(&b), &sig, &[2; 32], server::signer::After::NONE, asset, 10_000, &fb, &ob, None).await.unwrap_err();
	println!("salt 2: B's forfeit for the round A's forfeit was signed for: {}", e);
	refused_twice(e);
	refused_twice(spend(&b, [2; 32], out(9_000, 1)).await.unwrap_err());
	// A spend's leaf takes no forfeit.
	let f3 = forfeit(9, 1);
	let e = give([1; 32], f3, fout(&f3)).await.unwrap_err();
	println!("salt 1: a forfeit after its spend: {}", e);
	refused_twice(e);
	// Parts that do not make the output committed to: refused, not recorded.
	let e = give([3; 32], f3, out(9_000, 1)).await.unwrap_err();
	assert!(matches!(e, SignerError::Declined(_)), "{}", e);
	println!("salt 3: forfeit parts that do not make the output: {}", e);
	// A forfeit that leaves nearly the whole coin to its fee: refused, not
	// recorded.
	let spent = ExplicitOutput::new(asset, 1, f3.script_pubkey());
	let sig = owner_sig(&a, genesis, &[3; 32], asset, 1_000_000, &[spent.clone()]);
	let e = client.rebind_forfeit(&xonly(&a), &sig, &[3; 32], server::signer::After::NONE, asset, 1_000_000, &f3, &spent, None).await.unwrap_err();
	assert!(matches!(e, SignerError::Declined(_)) && e.to_string().contains("uncommitted"), "{}", e);
	println!("salt 3: a forfeit of 1 atom of 1,000,000: {}", e);

	// Asked only whether it would sign: every check made, nothing recorded.
	// A message it would sign answers without an error and leaves the salt
	// free; one under a salt that holds another is `already_signed`; one it
	// refuses for what it asks is `declined`. Each refused for good.
	let before = client.entries(0).await.unwrap().len();
	let o3 = out(9_000, 3);
	let sig3 = owner_sig(&a, genesis, &[3; 32], asset, 10_000, &[o3.clone()]);
	client.check_rebind(&xonly(&a), &sig3, &[3; 32], server::signer::After::NONE, asset, 10_000, &[o3.clone()], None).await.unwrap();
	assert_eq!(client.entries(0).await.unwrap().len(), before, "a check records nothing");
	let o4 = out(9_000, 4);
	let sig1 = owner_sig(&a, genesis, &[1; 32], asset, 10_000, &[o4.clone()]);
	let e = client.check_rebind(&xonly(&a), &sig1, &[1; 32], server::signer::After::NONE, asset, 10_000, &[o4.clone()], None).await.unwrap_err();
	assert!(matches!(e, SignerError::AlreadySigned(_)) && e.is_final(), "{}", e);
	println!("check, another message under salt 1: {}", e);
	let e = client.check_rebind(&xonly(&a), &wrong_key, &[5; 32], server::signer::After::NONE, asset, 10_000, &[o.clone()], None).await.unwrap_err();
	assert!(matches!(e, SignerError::Declined(_)) && e.is_final(), "{}", e);
	println!("check, A named and B's signature: {}", e);
	spend(&a, [3; 32], o3).await.unwrap();
	assert_eq!(client.entries(0).await.unwrap().len(), before + 1, "signed after its check: one entry");

	// The record outlives the process: after a restart, the same refusals.
	let lines = std::fs::read_to_string(p.record()).unwrap();
	println!("the record, {} line(s):\n{}", lines.lines().count(), lines.trim_end());
	assert_eq!(lines.lines().count(), 1 + 3,
		"the header, the one message under salt 1, the forfeit of salt 2, a spend of salt 3");
	p.restart(&s, genesis);
	refused_twice(spend(&a, [1; 32], out(9_000, 2)).await.unwrap_err());
	refused_twice(spend(&b, [1; 32], out(9_000, 2)).await.unwrap_err());
	spend(&b, [1; 32], out(9_000, 1)).await.unwrap();
	refused_twice(give([2; 32], f1b, fout(&f1b)).await.unwrap_err());
	refused_twice(give([2; 32], f2, fout(&f2)).await.unwrap_err());
	spend(&a, [1; 32], out(9_000, 1)).await.unwrap();
	println!("after a restart: the same second spends and second forfeits refused; the first spend signed again");

	// A last line cut short by a crash was never answered: it is dropped.
	p.kill();
	let mut f = std::fs::OpenOptions::new().append(true).open(p.record()).unwrap();
	std::io::Write::write_all(&mut f, b"5 spend 0404").unwrap();
	drop(f);
	p.restart(&s, genesis);
	spend(&a, [4; 32], out(9_000, 4)).await.unwrap();
	let lines = std::fs::read_to_string(p.record()).unwrap();
	assert_eq!(lines.lines().count(), 1 + 4, "the cut line dropped, the new one whole: {}", lines);
	// Any other line that does not read stops the signer from starting, and
	// so does a record kept by salt alone, which has no header.
	let start = |p: &SignerProcess| Command::new(env!("CARGO_BIN_EXE_arca-signer"))
		.args(["--key-file", p.dir.join("operator.key").to_str().unwrap(), "--genesis", &genesis.to_string(),
			"--socket", p.socket.to_str().unwrap(), "--record", p.record().to_str().unwrap()])
		.output().unwrap();
	p.kill();
	std::fs::write(p.record(), format!("{}nonsense\n{}", lines, lines)).unwrap();
	let out = start(&p);
	assert_eq!(out.status.code(), Some(2));
	println!("a record with a line that does not read: {}", String::from_utf8_lossy(&out.stderr).trim());
	std::fs::write(p.record(), format!("spend {} {}\n", "01".repeat(32), "02".repeat(32))).unwrap();
	let out = start(&p);
	assert_eq!(out.status.code(), Some(2));
	let msg = String::from_utf8_lossy(&out.stderr);
	assert!(msg.contains("by salt alone"), "{}", msg);
	println!("a record kept by salt alone: {}", msg.trim());
}

fn hex32(s: &elements::secp256k1_zkp::schnorr::Signature) -> String {
	s.as_ref()[..8].iter().map(|b| format!("{:02x}", b)).collect::<String>() + "…"
}

/// A rebind request line for `owner`'s leaf under `salt`, spending 10,000 of
/// `asset` into one output of 9,000 to a script ending in `b`, naming
/// `known` as the latest entry the database knows.
fn rebind_line(owner: &Keypair, genesis: BlockHash, salt: [u8; 32], asset: AssetId, b: u8, known: Option<(u64, [u8; 32])>) -> String {
	use server::signer::{hex, WireOutput};
	let o = ExplicitOutput::new(asset, 9_000, Script::from(vec![0x51, b]));
	let sig = owner_sig(owner, genesis, &salt, asset, 10_000, std::slice::from_ref(&o));
	let mut r = serde_json::json!({
		"op": "rebind", "owner": hex(&xonly(owner).serialize()), "owner_sig": hex(sig.as_ref()), "salt": hex(&salt),
		"asset_in": asset.to_string(), "value_in": "10000", "outputs": [WireOutput::from_output(&o)],
	});
	if let Some((entry, hash)) = known {
		r["known"] = serde_json::json!({"entry": entry, "hash": hex(&hash)});
	}
	r.to_string()
}

/// `S`'s signature over entry `n` of the record with running hash `hash`.
fn head_sig(s: &Keypair, genesis: BlockHash, n: u64, hash: &[u8; 32]) -> elements::secp256k1_zkp::schnorr::Signature {
	sign_digest(s, &server::signer::record_head_digest(&genesis, n, hash), &[7; 32])
}

/// The signer's answer to a witness of `heads`.
async fn witness(socket: &std::path::Path, heads: &[(u64, [u8; 32], Option<elements::secp256k1_zkp::schnorr::Signature>)]) -> serde_json::Value {
	use server::signer::hex;
	let heads: Vec<serde_json::Value> = heads.iter().map(|(n, h, s)| {
		let mut v = serde_json::json!({"entry": n, "hash": hex(h)});
		if let Some(s) = s {
			v["signature"] = serde_json::json!(hex(s.as_ref()));
		}
		v
	}).collect();
	serde_json::from_str(&raw(socket, &serde_json::json!({"op": "witness", "heads": heads}).to_string()).await).unwrap()
}

/// The answer to a rebind request: the entry recorded, or the refusal's
/// code and sentence.
async fn ask(socket: &std::path::Path, line: &str) -> Result<(u64, [u8; 32]), (String, String)> {
	let v: serde_json::Value = serde_json::from_str(&raw(socket, line).await).unwrap();
	match v["error"].as_str() {
		Some(e) => Err((v["code"].as_str().unwrap_or("").to_string(), e.to_string())),
		None => {
			assert!(v["signature"].is_string(), "{}", v);
			let h: [u8; 32] = server::signer::unhex32(v["entry"]["hash"].as_str().unwrap_or("")).unwrap_or([0; 32]);
			Ok((v["entry"]["entry"].as_u64().unwrap_or(0), h))
		},
	}
}

/// A signer run by hand: its process, its socket, and its log.
struct Run {
	child: std::process::Child,
	socket: std::path::PathBuf,
	log: std::path::PathBuf,
}

impl Run {
	/// Starts `arca-signer` on `record` through `prefix` (a shell prefix that
	/// ends in an `exec`, so the signer keeps the shell's pid), its log to a
	/// file beside the socket. Waits for
	/// its socket, or for it to exit; `None` when it exited.
	fn start(dir: &std::path::Path, name: &str, genesis: BlockHash, record: &std::path::Path, prefix: &str) -> Result<Run, String> {
		Self::start_of(env!("CARGO_BIN_EXE_arca-signer"), dir, name, genesis, record, prefix)
	}

	/// `start`, of the signer binary at `bin`.
	fn start_of(bin: &str, dir: &std::path::Path, name: &str, genesis: BlockHash, record: &std::path::Path, prefix: &str)
		-> Result<Run, String>
	{
		let socket = dir.join(format!("{}.sock", name));
		let log = dir.join(format!("{}.log", name));
		let _ = std::fs::remove_file(&socket);
		let cmd = format!("{}{} --key-file {} --genesis {} --socket {} --record {} 2> {}", prefix, bin,
			dir.join("operator.key").display(), genesis, socket.display(), record.display(), log.display());
		let mut child = Command::new("bash").args(["-c", &cmd]).spawn().unwrap();
		let start = std::time::Instant::now();
		loop {
			if socket.exists() {
				std::thread::sleep(std::time::Duration::from_millis(50));
				return Ok(Run { child, socket, log });
			}
			if let Some(st) = child.try_wait().unwrap() {
				return Err(format!("exit {:?}: {}", st.code(), std::fs::read_to_string(&log).unwrap_or_default().trim()));
			}
			assert!(start.elapsed() < std::time::Duration::from_secs(20), "the signer neither served nor exited");
			std::thread::sleep(std::time::Duration::from_millis(50));
		}
	}

	fn log(&self) -> String {
		std::fs::read_to_string(&self.log).unwrap_or_default()
	}

	fn stop(self) -> String {
		self.log()
	}
}

impl Drop for Run {
	fn drop(&mut self) {
		let _ = self.child.kill();
		let _ = self.child.wait();
	}
}

/// The signer's record cannot be lost, cut back, torn or shared without the
/// signer noticing: a missing record is never replaced by an empty one (one
/// is made on purpose, once); a record cut back at a line boundary, or
/// another record, is caught by the entry the database knows, and the signer
/// then signs nothing; a write that fails is undone at once, and a line cut
/// short by a crash is removed at start with a log line; an edited line, or
/// a record of another key, stops the start; two signers never write one
/// record.
#[tokio::test(flavor = "multi_thread")]
async fn the_record_cannot_be_lost_cut_torn_or_shared() {
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let dir = signer_dir();
	let key = key_file(&dir, &s, 0o600);
	let record = dir.join("signer.record");
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let (a, b) = (keypair("owner"), keypair("another holder"));

	// Lost: no record, no start; one is made on purpose, once.
	let e = Run::start(&dir, "lost", genesis, &record, "exec ").err().expect("no start without a record");
	println!("(a) no record: {}", e);
	assert!(e.contains("exit Some(2)") && e.contains("there is no record here"), "{}", e);
	assert!(!record.exists(), "nothing was made in passing");
	let made = common::signer::create_record(&key, genesis, &record);
	assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
	println!("(a) --create-record: {}", String::from_utf8_lossy(&made.stderr).trim());
	let again = common::signer::create_record(&key, genesis, &record);
	assert_eq!(again.status.code(), Some(2));
	println!("(a) --create-record again: {}", String::from_utf8_lossy(&again.stderr).trim());
	assert_eq!(std::fs::metadata(&record).unwrap().permissions().mode() & 0o777, 0o600);

	// Entries 1 and 2, the database told each.
	let run = Run::start(&dir, "one", genesis, &record, "exec ").unwrap();
	let e1 = ask(&run.socket, &rebind_line(&a, genesis, [1; 32], asset, 1, None)).await.unwrap();
	assert_eq!(e1.0, 1);
	let at_one = std::fs::read(&record).unwrap();
	let e2 = ask(&run.socket, &rebind_line(&a, genesis, [2; 32], asset, 1, Some(e1))).await.unwrap();
	assert_eq!(e2.0, 2);
	println!("entries 1 and 2 recorded; the database knows entry 2");

	// Shared: a second signer on the same record does not start.
	let e = Run::start(&dir, "two", genesis, &record, "exec ").err().expect("a second signer on one record does not start");
	println!("(d) a second signer on the same record: {}", e);
	assert!(e.contains("exit Some(2)") && e.contains("held by another signer"), "{}", e);
	run.stop();

	// Cut back: the record as it was after entry 1. The signer starts (it
	// cannot know), but the first request naming entry 2 is refused, and
	// from then on it signs nothing: not the second spend of the leaf under
	// salt 2 it would otherwise sign again, nor anything else.
	std::fs::write(dir.join("whole.record"), std::fs::read(&record).unwrap()).unwrap();
	std::fs::write(&record, &at_one).unwrap();
	let run = Run::start(&dir, "cut", genesis, &record, "exec ").unwrap();
	let e = ask(&run.socket, &rebind_line(&a, genesis, [2; 32], asset, 2, Some(e2))).await.unwrap_err();
	println!("(b) the record cut back to entry 1, the database knowing entry 2: {} {}", e.0, e.1);
	assert_eq!(e.0, "record_behind", "{}", e.1);
	let e = ask(&run.socket, &rebind_line(&b, genesis, [9; 32], asset, 1, None)).await.unwrap_err();
	println!("(b) then anything else: {} {}", e.0, e.1);
	assert_eq!(e.0, "record_behind");
	run.stop();
	std::fs::write(&record, std::fs::read(dir.join("whole.record")).unwrap()).unwrap();

	// Another record: a copy taken after entry 1 and written on by another
	// signer has another entry 2.
	let copy = dir.join("copy.record");
	std::fs::write(&copy, &at_one).unwrap();
	let other = Run::start(&dir, "copy", genesis, &copy, "exec ").unwrap();
	let c2 = ask(&other.socket, &rebind_line(&b, genesis, [7; 32], asset, 1, Some(e1))).await.unwrap();
	assert_eq!(c2.0, 2);
	let e = ask(&other.socket, &rebind_line(&b, genesis, [8; 32], asset, 1, Some(e2))).await.unwrap_err();
	println!("(d) a copy written by another signer, asked with the database's entry 2: {} {}", e.0, e.1);
	assert_eq!(e.0, "record_differs", "{}", e.1);
	other.stop();

	// A write that fails (the disk full: a file size limit just past the
	// record) is undone at once; with room again the next entry is whole.
	let size = std::fs::metadata(&record).unwrap().len();
	let limited = Run::start(&dir, "full", genesis, &record, &format!("trap '' XFSZ; exec prlimit --fsize={}:unlimited ", size + 100))
		.unwrap();
	let pid = limited.child.id().to_string();
	let e = ask(&limited.socket, &rebind_line(&a, genesis, [3; 32], asset, 1, Some(e2))).await.unwrap_err();
	println!("(c) a write past the limit: {}", e.1);
	assert!(e.1.contains("could not be written") && e.1.contains("removed"), "{}", e.1);
	let bytes = std::fs::read(&record).unwrap();
	assert_eq!(bytes.len() as u64, size, "the line cut short is gone at once");
	assert!(bytes.ends_with(b"\n"));
	let raised = Command::new("prlimit").args(["--pid", &pid, "--fsize=unlimited:unlimited"]).status().unwrap();
	assert!(raised.success());
	let e3 = ask(&limited.socket, &rebind_line(&a, genesis, [3; 32], asset, 1, Some(e2))).await.unwrap();
	assert_eq!(e3.0, 3, "the next entry follows entry 2");
	limited.stop();
	let run = Run::start(&dir, "after", genesis, &record, "exec ").unwrap();
	println!("(c) room again: entry 3 written whole, and the signer starts on the record: {}", run.log().trim());
	run.stop();

	// A line cut short by a crash is removed at start, which says so, and
	// the next entry follows the last whole one.
	let mut f = std::fs::OpenOptions::new().append(true).open(&record).unwrap();
	std::io::Write::write_all(&mut f, format!("4 spend {}", "05".repeat(20)).as_bytes()).unwrap();
	drop(f);
	let run = Run::start(&dir, "crash", genesis, &record, "exec ").unwrap();
	let log = run.log();
	println!("(c) a line cut short by a crash, at start: {}", log.lines().next().unwrap_or(""));
	assert!(log.contains("cut short") && log.contains("removed"), "{}", log);
	let e4 = ask(&run.socket, &rebind_line(&a, genesis, [4; 32], asset, 1, Some(e3))).await.unwrap();
	assert_eq!(e4.0, 4);
	run.stop();

	// An edited line stops the start: its running hash no longer follows.
	let text = std::fs::read_to_string(&record).unwrap();
	let edited = text.replacen(&"02".repeat(32), &"0a".repeat(32), 1);
	assert_ne!(edited, text);
	std::fs::write(&record, edited).unwrap();
	let e = Run::start(&dir, "edited", genesis, &record, "exec ").err().expect("no start on an edited record");
	println!("(b) an edited line: {}", e);
	assert!(e.contains("running hash does not follow"), "{}", e);
	std::fs::write(&record, text).unwrap();

	// A record of another key does not start under this one.
	let other_key = keypair("another operator");
	std::fs::write(&key, other_key.secret_bytes().iter().map(|b| format!("{:02x}", b)).collect::<String>()).unwrap();
	let e = Run::start(&dir, "key", genesis, &record, "exec ").err().expect("no start on another key's record");
	println!("a record of another key: {}", e);
	assert!(e.contains("another operator key"), "{}", e);
	std::fs::remove_dir_all(&dir).unwrap();
}

/// R7e F5. A signer that crashed between writing an entry's line and syncing
/// it leaves a whole line that may live only in the page cache. The signer
/// started again reads it as its head; before it answers anything (here its
/// signed head, which a wallet keeps), it syncs the record, so the head it
/// signs is on disk. Watched with `strace`: the record is opened, then
/// `fsync`ed, and only then is the first answer written.
#[tokio::test(flavor = "multi_thread")]
async fn the_record_is_synced_when_it_is_opened_before_anything_is_answered() {
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let dir = signer_dir();
	let key = key_file(&dir, &s, 0o600);
	let record = dir.join("signer.record");
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let a = keypair("owner");
	assert!(common::signer::create_record(&key, genesis, &record).status.success());
	let run = Run::start(&dir, "one", genesis, &record, "exec ").unwrap();
	let e1 = ask(&run.socket, &rebind_line(&a, genesis, [1; 32], asset, 1, None)).await.unwrap();
	run.stop();

	// Entry 2's line, whole, as a signer that crashed before its sync left it.
	let text = format!("2 spend {} {} {}", server::signer::hex(&xonly(&a).serialize()), "02".repeat(32), "0b".repeat(32));
	let hash = server::signer::chain_hash(&e1.1, &text);
	let mut f = std::fs::OpenOptions::new().append(true).open(&record).unwrap();
	std::io::Write::write_all(&mut f, format!("{} {}\n", text, server::signer::hex(&hash)).as_bytes()).unwrap();
	drop(f);

	let trace = dir.join("open.trace");
	let run = Run::start(&dir, "traced", genesis, &record, &format!(
		"exec strace -f -qq -s 64 -e trace=openat,fsync,fdatasync,write,writev,sendto,sendmsg -o {} ", trace.display())).unwrap();
	let head: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"head"}"#).await).unwrap();
	println!("the signer started again on the line its crash left: its head {}", head["entry"]);
	assert_eq!(head["entry"]["entry"], 2, "{}", head);
	// strace's child, the signer, outlives strace when strace alone is killed.
	let tracer = run.child.id();
	let children = std::fs::read_to_string(format!("/proc/{}/task/{}/children", tracer, tracer)).unwrap_or_default();
	for pid in children.split_whitespace() {
		let _ = Command::new("kill").args(["-9", pid]).status();
	}
	run.stop();
	let t = std::fs::read_to_string(&trace).unwrap();
	let lines: Vec<&str> = t.lines().collect();
	let opened = lines.iter().position(|l| l.contains(&format!("\"{}\", ", record.display())) && l.contains("O_APPEND"))
		.unwrap_or_else(|| panic!("the record's open is in the trace:\n{}", t));
	let fd = lines[opened].rsplit("= ").next().unwrap().trim().to_string();
	let synced = lines.iter().position(|l| l.contains(&format!(" fsync({})", fd)));
	let answered = lines.iter().position(|l| l.contains("{\\\"entry\\\":{\\\"entry\\\":2"))
		.unwrap_or_else(|| panic!("the answer is in the trace:\n{}", t));
	println!("the trace: the record opened as fd {} (line {}), fsync'd at line {:?}, the head answered at line {}", fd, opened, synced,
		answered);
	println!("  {}\n  {}\n  {}", lines[opened], synced.map(|i| lines[i]).unwrap_or("(no fsync of the record)"), lines[answered]);
	let synced = synced.unwrap_or_else(|| panic!("the record is synced when it is opened:\n{}", t));
	assert!(opened < synced && synced < answered, "synced after it is opened and before the first answer");
	std::fs::remove_dir_all(&dir).unwrap();
}

/// The record compacted into a new one: the entries under the salts the
/// server lists as expired dropped, every other carried over verbatim, the
/// new record going on from the old one's latest entry, so the entry the
/// database knows is still the record's, and every dropped entry's salt kept.
/// The signer starts on it and keeps the rule for every salt carried over and
/// every salt kept: a dropped salt is refused another message, for good, as
/// two messages under it would burn the operator's bond; the carried lines
/// and the kept salts are checked against the header's hash; and a
/// compaction never runs while a signer holds the record, nor over a file
/// that is there.
#[tokio::test(flavor = "multi_thread")]
async fn the_record_is_compacted_and_goes_on_from_its_latest_entry() {
	use server::signer::hex;
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let dir = signer_dir();
	let key = key_file(&dir, &s, 0o600);
	let record = dir.join("signer.record");
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let a = keypair("owner");
	assert!(common::signer::create_record(&key, genesis, &record).status.success());

	// Seven entries, under salts 1 to 7, the database told each.
	let run = Run::start(&dir, "first", genesis, &record, "exec ").unwrap();
	let mut known = None;
	let mut entries = vec![];
	for k in 1..=7u8 {
		let e = ask(&run.socket, &rebind_line(&a, genesis, [k; 32], asset, 1, known)).await.unwrap();
		assert_eq!(e.0, k as u64);
		entries.push(e);
		known = Some(e);
	}
	let compact = |into: &std::path::Path, drop: &std::path::Path| Command::new(env!("CARGO_BIN_EXE_arca-signer"))
		.args(["--key-file", key.to_str().unwrap(), "--genesis", &genesis.to_string(), "--record", record.to_str().unwrap(),
			"--compact-into", into.to_str().unwrap(), "--drop-salts", drop.to_str().unwrap()])
		.output().unwrap();
	let drop = dir.join("expired.salts");
	std::fs::write(&drop, format!("{}\n{}\n{}\n{}\n", hex(&[1; 32]), hex(&[2; 32]), hex(&[3; 32]), hex(&[9; 32]))).unwrap();
	let new = dir.join("signer.record.new");
	let out = compact(&new, &drop);
	assert_eq!(out.status.code(), Some(2), "no compaction while a signer holds the record");
	println!("compacting while the signer runs: {}", String::from_utf8_lossy(&out.stderr).trim());
	assert!(!new.exists());
	run.stop();

	let out = compact(&new, &drop);
	let said = String::from_utf8_lossy(&out.stderr).to_string();
	println!("compacted: {}", said.trim());
	assert!(out.status.success(), "{}", said);
	assert!(said.contains("4 entries carried over, 3 dropped; it goes on from entry 7") && said.contains("3 salt(s) kept"), "{}", said);
	assert_eq!(compact(&new, &drop).status.code(), Some(2), "never over a file that is there");
	let text = std::fs::read_to_string(&new).unwrap();
	println!("the compacted record:\n{}", text.trim_end());
	let header: Vec<&str> = text.lines().next().unwrap().split(' ').collect();
	assert_eq!(header[..2], ["arca-signer-record", "5"]);
	assert_eq!(header[4], "keepers=none", "the keepers go over to the compacted record: none");
	assert_eq!((header[5], header[6], header[7], header[8]), ("7", hex(&entries[6].1).as_str(), "3", "7"),
		"from entry 7, three salts kept (salt 9 had no entry), seven lines carried");
	let old = std::fs::read_to_string(&record).unwrap();
	for (k, line) in text.lines().skip(1).enumerate() {
		if k < 3 {
			assert_eq!(line, format!("dropped {}", hex(&[k as u8 + 1; 32])), "each dropped entry's salt kept, sorted");
		} else if k < 6 {
			assert_eq!(line, format!("{} {}", k - 2, hex(&entries[k - 3].1)), "a dropped entry keeps its running hash");
		} else {
			assert_eq!(line, old.lines().nth(k - 2).unwrap(), "carried over verbatim");
		}
	}
	assert_eq!(std::fs::metadata(&new).unwrap().permissions().mode() & 0o777, 0o600);
	std::fs::rename(&new, &record).unwrap();

	// The signer on the compacted record: the database's entry 7 is its
	// own; the rule holds for every salt carried over, and for every salt
	// kept.
	let run = Run::start(&dir, "compacted", genesis, &record, "exec ").unwrap();
	assert!(run.log().contains("4 message(s) in the record") && run.log().contains("its latest entry 7"), "{}", run.log());
	assert!(run.log().contains("3 salt(s) kept from compactions"), "{}", run.log());
	let info: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"record"}"#).await).unwrap();
	println!("the compacted record: {}", info["record"]);
	assert_eq!(info["record"], serde_json::json!({"format": 5, "dropped_salts": 3, "salts_lost": false}));
	let e = ask(&run.socket, &rebind_line(&a, genesis, [4; 32], asset, 2, known)).await.unwrap_err();
	println!("salt 4, carried over, another message: {:?}", e);
	assert_eq!(e.0, "already_signed");
	assert_eq!(ask(&run.socket, &rebind_line(&a, genesis, [4; 32], asset, 1, known)).await.unwrap(), entries[3],
		"the same message again: its entry, read back from the file");
	for (salt, b) in [(1u8, 2u8), (1, 1), (3, 2)] {
		let e = ask(&run.socket, &rebind_line(&a, genesis, [salt; 32], asset, b, known)).await.unwrap_err();
		println!("salt {}, dropped and kept, message {}: {:?}", salt, b, e);
		assert_eq!(e.0, "already_signed", "a kept salt is refused any message, the one it signed included (its entry is gone)");
		assert!(e.1.contains("before the record was compacted"), "{}", e.1);
	}
	let e8 = ask(&run.socket, &rebind_line(&a, genesis, [8; 32], asset, 1, known)).await.unwrap();
	println!("salt 8, new: signed as entry {}", e8.0);
	assert_eq!(e8.0, 8);
	ask(&run.socket, &rebind_line(&a, genesis, [5; 32], asset, 1, Some(entries[4]))).await
		.expect("the database knowing a carried entry");
	let listed: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"entries","after":0,"limit":100}"#).await).unwrap();
	let ns: Vec<u64> = listed["entries"].as_array().unwrap().iter().map(|e| e["entry"].as_u64().unwrap()).collect();
	assert_eq!(ns, vec![4, 5, 6, 7, 8]);
	let listed: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"entries","after":6,"limit":100}"#).await).unwrap();
	assert_eq!(listed["entries"].as_array().unwrap().len(), 2);
	// The record answers the running hash at a dropped entry, and a head of
	// it signed before the compaction stops nothing.
	let w = witness(&run.socket, &[(2, entries[1].1, Some(head_sig(&s, genesis, 2, &entries[1].1)))]).await;
	println!("a head from before the compaction, entry 2: {}", w);
	assert_eq!(w["hashes"][0]["hash"], serde_json::json!(hex(&entries[1].1)), "the hash at a dropped entry");
	assert!(w["stopped"].is_null());
	ask(&run.socket, &rebind_line(&a, genesis, [6; 32], asset, 1, Some(entries[1]))).await
		.expect("the database knowing entry 2, compacted away, whose hash the record kept");
	let e = ask(&run.socket, &rebind_line(&a, genesis, [6; 32], asset, 1, Some((2, [0x22; 32])))).await.unwrap_err();
	println!("the database knowing another hash at entry 2: {:?}", e);
	assert_eq!(e.0, "record_differs");
	run.stop();

	// Started again, it reads the carried lines and the new one; a carried
	// line changed stops the start.
	let run = Run::start(&dir, "again", genesis, &record, "exec ").unwrap();
	assert!(run.log().contains("5 message(s) in the record") && run.log().contains("its latest entry 8"), "{}", run.log());
	run.stop();
	let whole = std::fs::read_to_string(&record).unwrap();
	std::fs::write(&record, whole.replacen(&hex(&[5; 32]), &hex(&[0x55; 32]), 1)).unwrap();
	let e = Run::start(&dir, "edited", genesis, &record, "exec ").err().expect("an edited carried line stops the start");
	println!("a carried line changed: {}", e);
	assert!(e.contains("do not hash to the header"), "{}", e);
	// A kept salt changed, or taken out with the count lowered, as one would
	// to sign under it again: the start stops too.
	let mut other = [2u8; 32];
	other[31] = 3;
	std::fs::write(&record, whole.replacen(&format!("dropped {}", hex(&[2; 32])), &format!("dropped {}", hex(&other)), 1)).unwrap();
	let e = Run::start(&dir, "salt-edited", genesis, &record, "exec ").err().expect("an edited kept salt stops the start");
	println!("a kept salt changed: {}", e);
	assert!(e.contains("do not hash to the header"), "{}", e);
	std::fs::write(&record, whole.replacen(&format!("dropped {}", hex(&[2; 32])), &format!("dropped {}", hex(&[0x22; 32])), 1)).unwrap();
	let e = Run::start(&dir, "salt-unsorted", genesis, &record, "exec ").err().expect("kept salts out of order stop the start");
	println!("kept salts out of order: {}", e);
	assert!(e.contains("a kept salt out of order"), "{}", e);
	let fewer = whole.replacen(&format!("dropped {}\n", hex(&[2; 32])), "", 1)
		.replacen(&format!("{} 3 7 ", hex(&entries[6].1)), &format!("{} 2 7 ", hex(&entries[6].1)), 1);
	std::fs::write(&record, fewer).unwrap();
	let e = Run::start(&dir, "salt-removed", genesis, &record, "exec ").err().expect("a kept salt removed stops the start");
	println!("a kept salt removed: {}", e);
	assert!(e.contains("do not hash to the header"), "{}", e);
	std::fs::write(&record, &whole).unwrap();

	// A compacted record compacted again goes on from its own latest entry,
	// and keeps the salts it kept with the one it drops now.
	std::fs::write(&drop, format!("{}\n", hex(&[4; 32]))).unwrap();
	let out = compact(&new, &drop);
	assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
	let said = String::from_utf8_lossy(&out.stderr).to_string();
	println!("compacted again: {}", said.trim());
	assert!(said.contains("4 entries carried over, 1 dropped; it goes on from entry 8") && said.contains("4 salt(s) kept"), "{}", said);
	std::fs::rename(&new, &record).unwrap();
	let run = Run::start(&dir, "compacted-twice", genesis, &record, "exec ").unwrap();
	for salt in [1u8, 4] {
		let e = ask(&run.socket, &rebind_line(&a, genesis, [salt; 32], asset, 2, Some(e8))).await.unwrap_err();
		println!("compacted twice, salt {}: {:?}", salt, e.0);
		assert_eq!(e.0, "already_signed");
	}
	run.stop();
	let _ = std::fs::remove_dir_all(&dir);
}

/// D49. Every head the signer hands out is signed with `S`; a head it signed
/// that its record does not hold, handed back, proves the record rolled back
/// or replaced, and stops the signer for good: it writes the proof beside
/// its record and refuses every rebindable message and every signed head,
/// across restarts, while it still signs the operator's own spends; only
/// `--clear-stopped` removes the proof. A head without `S`'s valid
/// signature, altered, of another chain, or that the record holds, stops
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_head_the_signer_signed_that_its_record_does_not_hold_stops_it() {
	use server::signer::hex;
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let dir = signer_dir();
	let key = key_file(&dir, &s, 0o600);
	let record = dir.join("signer.record");
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let a = keypair("owner");
	assert!(common::signer::create_record(&key, genesis, &record).status.success());
	let run = Run::start(&dir, "first", genesis, &record, "exec ").unwrap();

	// Every head handed out is signed: a rebind's entry, and `head`.
	let mut known = None;
	let mut entries = vec![];
	let mut snapshot = vec![];
	for k in 1..=4u8 {
		let v: serde_json::Value = serde_json::from_str(&raw(&run.socket, &rebind_line(&a, genesis, [k; 32], asset, 1, known)).await).unwrap();
		let e = (v["entry"]["entry"].as_u64().unwrap(), server::signer::unhex32(v["entry"]["hash"].as_str().unwrap()).unwrap());
		let sig = elements::secp256k1_zkp::schnorr::Signature::from_slice(&server::signer::unhex(v["entry"]["signature"].as_str().unwrap()).unwrap()).unwrap();
		assert!(verify_digest(&sig, &server::signer::record_head_digest(&genesis, e.0, &e.1), &xonly(&s)), "entry {} is signed by S", e.0);
		entries.push((e.0, e.1, sig));
		known = Some(e);
		if k == 2 {
			snapshot = std::fs::read(&record).unwrap();
		}
	}
	let head: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"head"}"#).await).unwrap();
	println!("the head, signed: {}", head);
	assert_eq!(head["entry"]["entry"], 4);
	assert!(head["entry"]["signature"].is_string());

	// Heads that stop nothing.
	let other = keypair("not the operator");
	let other_chain = BlockHash::from_raw_hash(sha256d::Hash::hash(b"another chain"));
	let (n4, h4, sig4) = entries[3];
	let cases = [
		("unsigned, past the end", (9, [9; 32], None)),
		("signed by another key, past the end", (9, [9; 32], Some(head_sig(&other, genesis, 9, &[9; 32])))),
		("S's signature over another chain's head, past the end", (9, [9; 32], Some(head_sig(&s, other_chain, 9, &[9; 32])))),
		("entry 4's signature over another hash", (n4, [0x44; 32], Some(sig4))),
		("entry 4's signature moved to entry 9", (9, h4, Some(sig4))),
		("garbage for a signature", (9, [9; 32], Some(elements::secp256k1_zkp::schnorr::Signature::from_slice(&[1; 64]).unwrap()))),
		("entry 3, held, signed", (entries[2].0, entries[2].1, Some(entries[2].2))),
	];
	for (what, h) in cases {
		let w = witness(&run.socket, &[h]).await;
		println!("{}: hash at entry {} {} | stopped {}", what, h.0, w["hashes"][0]["hash"], w["stopped"]);
		assert!(w["stopped"].is_null(), "{} stops nothing: {}", what, w);
		assert!(w["entry"]["signature"].is_string(), "{}", w);
	}
	assert_eq!(witness(&run.socket, &[(3, [0; 32], None)]).await["hashes"][0]["hash"], serde_json::json!(hex(&entries[2].1)));
	let e5 = ask(&run.socket, &rebind_line(&a, genesis, [5; 32], asset, 1, known)).await.expect("still signing");
	known = Some(e5);
	let e5_sig = head_sig(&s, genesis, e5.0, &e5.1);
	run.stop();

	// The record rolled back to its copy at entry 2, then two entries of
	// another branch: a head of the lost branch, handed back, stops it.
	std::fs::write(&record, &snapshot).unwrap();
	let run = Run::start(&dir, "rolledback", genesis, &record, "exec ").unwrap();
	let b = keypair("another owner");
	for k in 13..=15u8 {
		ask(&run.socket, &rebind_line(&b, genesis, [k; 32], asset, 1, None)).await.unwrap();
	}
	let w = witness(&run.socket, &[(1, entries[0].1, Some(entries[0].2)), (n4, h4, Some(sig4))]).await;
	println!("the rolled-back record past entry 4 again, handed the head of entry 4 it lost: {}", w);
	assert!(w["stopped"].as_str().unwrap().contains("is not the record's"), "{}", w);
	assert!(w["entry"].is_null(), "no signed head from a stopped signer");
	assert_eq!(w["hashes"][0]["hash"], serde_json::json!(hex(&entries[0].1)));
	assert_ne!(w["hashes"][1]["hash"], serde_json::json!(hex(&h4)));
	let proof = std::fs::read_to_string(server::signer::stopped_path(&record)).expect("the proof beside the record");
	println!("the proof kept: {}", proof.trim());
	let e = ask(&run.socket, &rebind_line(&b, genesis, [16; 32], asset, 1, None)).await.unwrap_err();
	println!("a rebind after the stop: {:?}", e);
	assert_eq!(e.0, "stopped");
	let h: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"head"}"#).await).unwrap();
	assert_eq!(h["code"], "stopped", "{}", h);
	run.stop();

	// Across a restart; the operator's own spends are still signed.
	let run = Run::start(&dir, "restarted", genesis, &record, "exec ").unwrap();
	assert!(run.log().contains("STOPPED"), "{}", run.log());
	assert_eq!(ask(&run.socket, &rebind_line(&b, genesis, [16; 32], asset, 1, None)).await.unwrap_err().0, "stopped");
	let client = SignerClient::new(&run.socket);
	let (tx, prevouts, leaf) = own_spend(&s);
	let sig = client.spend(&tx, &prevouts, 0, &leaf).await.expect("a spend of the operator's own path is still signed");
	println!("the operator's own spend, signed after the stop: {}", hex32(&sig));
	run.stop();

	// Only an explicit command removes the proof.
	let out = Command::new(env!("CARGO_BIN_EXE_arca-signer")).args(["--key-file", key.to_str().unwrap(), "--genesis", &genesis.to_string(),
		"--record", record.to_str().unwrap(), "--clear-stopped"]).output().unwrap();
	println!("--clear-stopped: {}", String::from_utf8_lossy(&out.stderr).trim());
	assert!(out.status.success());
	assert!(!server::signer::stopped_path(&record).exists());
	let run = Run::start(&dir, "cleared", genesis, &record, "exec ").unwrap();
	ask(&run.socket, &rebind_line(&b, genesis, [16; 32], asset, 1, None)).await.expect("signing again once the operator cleared it");

	// A head past the record's end, signed: a record cut back stops too.
	let w = witness(&run.socket, &[(e5.0 + 10, e5.1, Some(head_sig(&s, genesis, e5.0 + 10, &e5.1)))]).await;
	println!("a signed head past the end: stopped {}", w["stopped"]);
	assert!(w["stopped"].as_str().unwrap().contains("past the record's end"), "{}", w);
	let _ = (known, e5_sig);
	run.stop();
	let _ = std::fs::remove_dir_all(&dir);
}

/// The signer's answer to a witness of `heads` carrying `nonce`.
async fn witness_with(socket: &std::path::Path, heads: &[(u64, [u8; 32], Option<elements::secp256k1_zkp::schnorr::Signature>)],
	nonce: &[u8; 32]) -> serde_json::Value
{
	use server::signer::hex;
	let heads: Vec<serde_json::Value> = heads.iter().map(|(n, h, s)| {
		let mut v = serde_json::json!({"entry": n, "hash": hex(h)});
		if let Some(s) = s {
			v["signature"] = serde_json::json!(hex(s.as_ref()));
		}
		v
	}).collect();
	serde_json::from_str(&raw(socket, &serde_json::json!({"op": "witness", "heads": heads, "nonce": hex(nonce)}).to_string()).await).unwrap()
}

/// Whether `v` (`{entry, hash, signature}`) is signed by `s` as a head.
fn signed_as_head(v: &serde_json::Value, s: &Keypair, genesis: BlockHash) -> bool {
	let (Some(n), Some(h), Some(sig)) = (v["entry"].as_u64(), v["hash"].as_str(), v["signature"].as_str()) else { return false };
	let sig = elements::secp256k1_zkp::schnorr::Signature::from_slice(&server::signer::unhex(sig).unwrap()).unwrap();
	verify_digest(&sig, &server::signer::record_head_digest(&genesis, n, &server::signer::unhex32(h).unwrap()), &xonly(s))
}

/// Whether `v` (`{entry, hash, signature}`) is signed by `s` as the record's
/// end together with `nonce`.
fn signed_as_end(v: &serde_json::Value, s: &Keypair, genesis: BlockHash, nonce: &[u8; 32]) -> bool {
	let (Some(n), Some(h), Some(sig)) = (v["entry"].as_u64(), v["hash"].as_str(), v["signature"].as_str()) else { return false };
	let sig = elements::secp256k1_zkp::schnorr::Signature::from_slice(&server::signer::unhex(sig).unwrap()).unwrap();
	verify_digest(&sig, &server::signer::record_end_digest(&genesis, n, &server::signer::unhex32(h).unwrap(), nonce), &xonly(s))
}

/// D54. A witness answer is the signer's own word: every running hash it
/// answers is signed as a head, so another hash at an entry a wallet holds
/// is two heads `S` signed at one entry; and the record's end is signed
/// together with the nonce the witness carried, so an older end replayed
/// does not pass for it (its signature does not hold under another nonce,
/// and a head's signature is not an end's). A stopped signer answers with its
/// proof: the head that stopped it, as it was handed over, and the head its
/// record holds at that entry, signed, or, where it holds none, its end
/// before it; across a restart too, read back from the proof kept beside
/// the record.
#[tokio::test(flavor = "multi_thread")]
async fn a_witness_answer_is_the_signers_own_word_and_a_stop_carries_its_proof() {
	use server::signer::hex;
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let dir = signer_dir();
	let key = key_file(&dir, &s, 0o600);
	let record = dir.join("signer.record");
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let a = keypair("owner");
	assert!(common::signer::create_record(&key, genesis, &record).status.success());
	let run = Run::start(&dir, "first", genesis, &record, "exec ").unwrap();
	let mut known = None;
	let mut entries = vec![];
	let mut snapshot = vec![];
	for k in 1..=4u8 {
		let e = ask(&run.socket, &rebind_line(&a, genesis, [k; 32], asset, 1, known)).await.unwrap();
		entries.push((e.0, e.1, head_sig(&s, genesis, e.0, &e.1)));
		known = Some(e);
		if k == 2 {
			snapshot = std::fs::read(&record).unwrap();
		}
	}
	let nonce = [0x5a; 32];
	let w = witness_with(&run.socket, &[(1, entries[0].1, Some(entries[0].2)), (3, [0; 32], None), (9, [9; 32], None)], &nonce).await;
	println!("a witness with a nonce: {}", w);
	assert!(signed_as_head(&w["hashes"][0], &s, genesis) && signed_as_head(&w["hashes"][1], &s, genesis), "each hash answered is signed");
	assert_eq!(w["hashes"][1]["hash"], serde_json::json!(hex(&entries[2].1)), "the record's hash at entry 3, whatever was asked");
	assert!(w["hashes"][2]["hash"].is_null() && w["hashes"][2]["signature"].is_null(), "nothing past the end, nothing signed");
	assert_eq!(w["end"]["entry"], 4);
	assert!(signed_as_end(&w["end"], &s, genesis, &nonce), "the end is signed with the nonce");
	assert!(!signed_as_end(&w["end"], &s, genesis, &[0x5b; 32]), "and with no other nonce");
	assert!(!signed_as_head(&w["end"], &s, genesis), "an end's signature is not a head's");
	assert!(!signed_as_end(&w["entry"], &s, genesis, &nonce), "nor a head's an end's");
	assert_eq!((w["entry"]["entry"].clone(), w["entry"]["hash"].clone()), (w["end"]["entry"].clone(), w["end"]["hash"].clone()));
	let without: serde_json::Value = witness(&run.socket, &[]).await;
	assert!(without["end"].is_null(), "no end without a nonce: {}", without);
	run.stop();

	// Rolled back to entry 2, then entry 3 of another branch: entry 4's head
	// handed back stops it on "past the end"; the proof shows that head, no
	// head held there, and the end signed with the nonce before it.
	std::fs::write(&record, &snapshot).unwrap();
	let run = Run::start(&dir, "rolledback", genesis, &record, "exec ").unwrap();
	let b = keypair("another owner");
	ask(&run.socket, &rebind_line(&b, genesis, [13; 32], asset, 1, None)).await.unwrap();
	let (n4, h4, sig4) = entries[3];
	let nonce = [0x6b; 32];
	let w = witness_with(&run.socket, &[(n4, h4, Some(sig4))], &nonce).await;
	println!("stopped on a head past the end: {}", w);
	assert!(w["stopped"].as_str().unwrap().contains("past the record's end"), "{}", w);
	assert_eq!(w["proof"]["head"], serde_json::json!({"entry": n4, "hash": hex(&h4), "signature": hex(sig4.as_ref())}));
	assert!(w["proof"]["held"].is_null(), "the record holds no entry 4");
	assert_eq!(w["end"]["entry"], 3);
	assert!(signed_as_end(&w["end"], &s, genesis, &nonce), "the stopped signer's end is signed with the nonce: {}", w);
	assert!(w["entry"].is_null(), "no head from a stopped signer");
	run.stop();

	// Across a restart, read back from the proof beside the record; and a
	// stop on another hash at an entry the record holds shows the head held.
	let run = Run::start(&dir, "restarted", genesis, &record, "exec ").unwrap();
	let w = witness_with(&run.socket, &[(3, entries[2].1, Some(entries[2].2))], &nonce).await;
	println!("after a restart: proof {} | end {} | hash at 3 {}", w["proof"], w["end"], w["hashes"][0]);
	assert_eq!(w["proof"]["head"]["entry"].as_u64(), Some(n4));
	assert!(signed_as_end(&w["end"], &s, genesis, &nonce));
	assert!(signed_as_head(&w["hashes"][0], &s, genesis), "a stopped signer still signs the hashes it answers");
	assert_ne!(w["hashes"][0]["hash"], serde_json::json!(hex(&entries[2].1)), "another branch's entry 3");
	run.stop();
	assert!(Command::new(env!("CARGO_BIN_EXE_arca-signer")).args(["--key-file", key.to_str().unwrap(), "--genesis", &genesis.to_string(),
		"--record", record.to_str().unwrap(), "--clear-stopped"]).output().unwrap().status.success());
	let run = Run::start(&dir, "cleared", genesis, &record, "exec ").unwrap();
	let w = witness_with(&run.socket, &[(3, entries[2].1, Some(entries[2].2))], &nonce).await;
	println!("stopped on another hash at entry 3: {}", w);
	assert!(w["stopped"].as_str().unwrap().contains("is not the record's"), "{}", w);
	assert_eq!(w["proof"]["head"]["hash"], serde_json::json!(hex(&entries[2].1)));
	assert_eq!(w["proof"]["held"]["entry"], 3);
	assert_ne!(w["proof"]["held"]["hash"], w["proof"]["head"]["hash"]);
	assert!(signed_as_head(&w["proof"]["held"], &s, genesis), "the head held there, signed: two heads S signed at one entry");
	run.stop();
	let _ = (known, &key);
	let _ = std::fs::remove_dir_all(&dir);
}

/// R7e F6, the witness's own points. A witness naming more than four heads
/// without `S`'s valid signature is refused, before the record is read: the
/// signer checks every signature before it looks anything up. On a record of
/// 5,000 entries, whose older entries are read back from the file, 32 heads
/// with garbage signatures at those entries are refused with no read of the
/// record (watched with `strace`: no `lseek` of a copy of its file between
/// the answer before and this answer), while four of them are answered, and
/// 32 heads `S` signed are answered, each read back from the file.
#[tokio::test(flavor = "multi_thread")]
async fn a_witness_checks_signatures_before_it_reads_and_bounds_the_unsigned() {
	use server::signer::{chain_hash, hex, record_header};
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let dir = signer_dir();
	key_file(&dir, &s, 0o600);
	let record = dir.join("signer.record");
	// 5,000 entries, written as a signer writes them.
	let header = record_header(&xonly(&s), &genesis);
	let mut text = format!("{}\n", header);
	let mut prev = chain_hash(&[0; 32], &header);
	let mut hashes = vec![prev];
	for n in 1..=5000u64 {
		let mut salt = [0u8; 32];
		salt[..8].copy_from_slice(&n.to_le_bytes());
		let line = format!("{} spend {} {} {}", n, "02".repeat(32), hex(&salt), "0b".repeat(32));
		prev = chain_hash(&prev, &line);
		hashes.push(prev);
		text.push_str(&format!("{} {}\n", line, hex(&prev)));
	}
	std::fs::write(&record, text).unwrap();
	let trace = dir.join("witness.trace");
	let run = Run::start(&dir, "traced", genesis, &record, &format!(
		"exec strace -f -qq -s 48 -e trace=lseek,pread64,sendto,write -o {} ", trace.display())).unwrap();
	let garbage = elements::secp256k1_zkp::schnorr::Signature::from_slice(&[1; 64]).unwrap();
	let mark = || raw(&run.socket, r#"{"op":"pubkey"}"#);
	let _ = mark().await;
	let unsigned: Vec<_> = (1..=32u64).map(|n| (n * 10, hashes[(n * 10) as usize], Some(garbage))).collect();
	let w = witness(&run.socket, &unsigned).await;
	println!("32 heads with garbage signatures at old entries: {}", w["error"]);
	assert!(w["error"].as_str().unwrap_or("").contains("32 heads without the signer's valid signature; a witness names at most 4"), "{}", w);
	let _ = mark().await;
	let w = witness(&run.socket, &unsigned[..4]).await;
	assert_eq!(w["hashes"].as_array().map(|a| a.len()), Some(4), "four are answered: {}", w);
	assert_eq!(w["hashes"][0]["hash"], serde_json::json!(hex(&hashes[10])));
	let _ = mark().await;
	let signed: Vec<_> = (1..=32u64).map(|n| (n * 10, hashes[(n * 10) as usize], Some(head_sig(&s, genesis, n * 10, &hashes[(n * 10) as usize]))))
		.collect();
	let w = witness(&run.socket, &signed).await;
	assert_eq!(w["hashes"].as_array().map(|a| a.len()), Some(32), "{}", w);
	assert!(w["stopped"].is_null());
	let _ = mark().await;
	let tracer = run.child.id();
	let children = std::fs::read_to_string(format!("/proc/{}/task/{}/children", tracer, tracer)).unwrap_or_default();
	for pid in children.split_whitespace() {
		let _ = Command::new("kill").args(["-9", pid]).status();
	}
	run.stop();
	let t = std::fs::read_to_string(&trace).unwrap();
	let lines: Vec<&str> = t.lines().collect();
	// The marks are the answers to the `pubkey` requests between.
	let marks: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| l.contains("{\\\"pubkey\\\":")).map(|(i, _)| i).collect();
	let reads = |from: usize, to: usize| lines[from..to].iter().filter(|l| l.contains(" lseek(") || l.contains(" pread64(")).count();
	println!("the trace: {} marks; reads of the record: refused call {}, four unsigned {}, 32 signed {}", marks.len(),
		reads(marks[0], marks[1]), reads(marks[1], marks[2]), reads(marks[2], marks[3]));
	assert_eq!(marks.len(), 4, "{}", t);
	assert_eq!(reads(marks[0], marks[1]), 0, "nothing of the record is read for a call refused on its signatures");
	assert!(reads(marks[1], marks[2]) >= 4 && reads(marks[2], marks[3]) >= 32, "the heads answered are read back from the file");
	let _ = std::fs::remove_dir_all(&dir);
}

/// A spend of one of the operator's own paths: a coin at a taproot output
/// whose one leaf is `<S> OP_CHECKSIG`, spent to a bare `OP_TRUE`.
fn own_spend(s: &Keypair) -> (elements::Transaction, Vec<elements::TxOut>, Script) {
	use elements::opcodes::all::OP_CHECKSIG;
	let leaf = elements::script::Builder::new().push_slice(&xonly(s).serialize()).push_opcode(OP_CHECKSIG).into_script();
	let tap = arca_covenant::TapOutput::new(vec![(0, leaf.clone())]);
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let prev = sequentia_ext::explicit_txout(sequentia_ext::AssetAmount::new(asset, 10_000), tap.script_pubkey());
	let tx = elements::Transaction {
		version: 2, lock_time: elements::LockTime::ZERO,
		input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::all_zeros(), 0), ..Default::default() }],
		output: vec![sequentia_ext::explicit_txout(sequentia_ext::AssetAmount::new(asset, 9_000), Script::from(vec![0x51])),
			sequentia_ext::fee_txout(sequentia_ext::AssetAmount::new(asset, 1_000))],
	};
	(tx, vec![prev], leaf)
}

/// A record compacted in format 2, which kept no hash for the entries it
/// dropped, is opened by this signer: it signs on from the record's latest
/// entry, refuses another message under a carried salt, answers the hash at
/// a carried entry and none at a dropped one, so a signed head of a dropped
/// entry stops nothing; a database knowing a dropped entry is refused
/// (`record_differs`, compacted away); it kept no salt it dropped, and says
/// so. Compacted again, it becomes format 5 and keeps what it had, with the
/// salt it drops then. With `ARCA_FORMAT2_SIGNER` naming a signer binary
/// that compacts in format 2, that signer makes the record and compacts it;
/// without it, this signer's compaction is written back as format 2 wrote
/// it: the carried entry lines alone, counted and hashed in the header.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_compacted_in_format_2_is_read() {
	use elements::hashes::{sha256, HashEngine};
	use server::signer::hex;
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let dir = signer_dir();
	let key = key_file(&dir, &s, 0o600);
	let record = dir.join("signer.record");
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let a = keypair("owner");
	let old = std::env::var("ARCA_FORMAT2_SIGNER").ok();
	let maker = old.clone().unwrap_or_else(|| env!("CARGO_BIN_EXE_arca-signer").to_string());
	println!("the record made and compacted by {}", maker);
	let made = Command::new(&maker)
		.args(["--key-file", key.to_str().unwrap(), "--genesis", &genesis.to_string(), "--record", record.to_str().unwrap(), "--create-record"])
		.args(old.is_none().then_some("--no-keepers"))
		.output().unwrap();
	assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
	let run = Run::start_of(&maker, &dir, "first", genesis, &record, "exec ").unwrap();
	let mut known = None;
	let mut entries = vec![];
	for k in 1..=5u8 {
		let e = ask(&run.socket, &rebind_line(&a, genesis, [k; 32], asset, 1, known)).await.unwrap();
		entries.push(e);
		known = Some(e);
	}
	run.stop();
	let compact = |bin: &str, drop: &std::path::Path, into: &std::path::Path| Command::new(bin)
		.args(["--key-file", key.to_str().unwrap(), "--genesis", &genesis.to_string(), "--record", record.to_str().unwrap(),
			"--compact-into", into.to_str().unwrap(), "--drop-salts", drop.to_str().unwrap()])
		.output().unwrap();
	let drop = dir.join("expired.salts");
	std::fs::write(&drop, format!("{}\n{}\n", hex(&[1; 32]), hex(&[2; 32]))).unwrap();
	let new = dir.join("signer.record.new");
	let out = compact(&maker, &drop, &new);
	assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
	let text = std::fs::read_to_string(&new).unwrap();
	let v2 = match old {
		Some(_) => text,
		None => {
			let header: Vec<&str> = text.lines().next().unwrap().split(' ').collect();
			let carried: Vec<&str> = text.lines().skip(1).filter(|l| l.split(' ').count() > 2).collect();
			let mut e = sha256::Hash::engine();
			e.input(server::signer::RECORD_CARRIED_TAG);
			for l in &carried {
				e.input(l.as_bytes());
				e.input(b"\n");
			}
			format!("{} 2 {} {} {} {} {} {}\n{}\n", header[0], header[2], header[3], header[5], header[6], carried.len(),
				hex(&sha256::Hash::from_engine(e).to_byte_array()), carried.join("\n"))
		},
	};
	println!("the format-2 record:\n{}", v2.trim());
	assert!(v2.starts_with("arca-signer-record 2 ") && v2.lines().count() == 4, "{}", v2);
	std::fs::remove_file(&new).unwrap();
	std::fs::write(&record, &v2).unwrap();

	let run = Run::start(&dir, "format2", genesis, &record, "exec ").unwrap();
	println!("this signer on it: {}", run.log().trim());
	assert!(run.log().contains("3 message(s) in the record") && run.log().contains("its latest entry 5"), "{}", run.log());
	assert!(run.log().contains("kept no salt it dropped"), "{}", run.log());
	let info: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"record"}"#).await).unwrap();
	assert_eq!(info["record"], serde_json::json!({"format": 2, "dropped_salts": 0, "salts_lost": true}));
	let e = ask(&run.socket, &rebind_line(&a, genesis, [4; 32], asset, 2, known)).await.unwrap_err();
	println!("salt 4, carried, another message: {:?}", e);
	assert_eq!(e.0, "already_signed");
	let w = witness(&run.socket, &[
		(4, entries[3].1, Some(head_sig(&s, genesis, 4, &entries[3].1))),
		(1, entries[0].1, Some(head_sig(&s, genesis, 1, &entries[0].1))),
	]).await;
	println!("signed heads of carried entry 4 and dropped entry 1: {}", w);
	assert_eq!(w["hashes"][0]["hash"], serde_json::json!(hex(&entries[3].1)));
	assert!(w["hashes"][1]["hash"].is_null(), "format 2 kept no hash for a dropped entry");
	assert!(w["stopped"].is_null(), "a head the record cannot tell stops nothing");
	let e6 = ask(&run.socket, &rebind_line(&a, genesis, [1; 32], asset, 2, known)).await
		.expect("signs on, a salt format 2 dropped free again: the gap a compaction in format 5 closes");
	assert_eq!(e6.0, 6);
	let e = ask(&run.socket, &rebind_line(&a, genesis, [7; 32], asset, 1, Some(entries[1]))).await.unwrap_err();
	println!("the database knowing dropped entry 2: {:?}", e);
	assert_eq!(e.0, "record_differs");
	assert!(e.1.contains("compacted away"), "{}", e.1);
	run.stop();

	// Compacted again by this signer: format 5, the hash of the entry it
	// drops kept, the entries format 2 dropped still without one, and every
	// salt listed kept.
	std::fs::write(&drop, format!("{}\n", hex(&[3; 32]))).unwrap();
	let out = compact(env!("CARGO_BIN_EXE_arca-signer"), &drop, &new);
	let said = String::from_utf8_lossy(&out.stderr).to_string();
	println!("compacted again: {}", said.trim());
	assert!(said.contains("3 entries carried over, 1 dropped; it goes on from entry 6"), "{}", said);
	std::fs::rename(&new, &record).unwrap();
	let run = Run::start(&dir, "format5", genesis, &record, "exec ").unwrap();
	assert!(run.log().contains("3 message(s) in the record") && run.log().contains("its latest entry 6"), "{}", run.log());
	let info: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"record"}"#).await).unwrap();
	assert_eq!(info["record"], serde_json::json!({"format": 5, "dropped_salts": 1, "salts_lost": false}));
	assert_eq!(ask(&run.socket, &rebind_line(&a, genesis, [3; 32], asset, 2, Some(e6))).await.unwrap_err().0, "already_signed");
	let w = witness(&run.socket, &[(3, entries[2].1, None), (2, entries[1].1, None), (6, e6.1, Some(head_sig(&s, genesis, 6, &e6.1)))]).await;
	println!("format 5 from format 2, entries 3, 2 and 6: {}", w);
	assert_eq!(w["hashes"][0]["hash"], serde_json::json!(hex(&entries[2].1)));
	assert!(w["hashes"][1]["hash"].is_null() && w["stopped"].is_null());
	assert_eq!(w["hashes"][2]["hash"], serde_json::json!(hex(&e6.1)));
	assert_eq!(ask(&run.socket, &rebind_line(&a, genesis, [5; 32], asset, 1, Some(e6))).await.unwrap(), entries[4]);
	run.stop();
	let _ = std::fs::remove_dir_all(&dir);
}

/// The path a running operator's record takes at its first compaction: a
/// record of format 1 (it names no keepers, and was never compacted), its
/// entries made by the signer, which says it lost no salt, compacted by this
/// signer into format 5 with nothing lost: every entry kept carried over
/// verbatim, every dropped entry's running hash in a hash line and its salt
/// kept, the keepers none, the head and the running hash at every entry what
/// they were; and every salt dropped refused any message.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_of_format_1_compacts_into_format_5_with_nothing_lost() {
	use server::signer::{hex, record_header};
	use std::io::Write;
	use std::os::unix::fs::OpenOptionsExt;
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let dir = signer_dir();
	let key = key_file(&dir, &s, 0o600);
	let record = dir.join("signer.record");
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let a = keypair("owner");
	// A record of format 1, as an operator made one before records named
	// their keepers; the signer writes its entries.
	std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&record).unwrap()
		.write_all(format!("{}\n", record_header(&xonly(&s), &genesis)).as_bytes()).unwrap();
	let run = Run::start(&dir, "format1", genesis, &record, "exec ").unwrap();
	let info: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"record"}"#).await).unwrap();
	println!("a record of format 1: {}", info["record"]);
	assert_eq!(info["record"], serde_json::json!({"format": 1, "dropped_salts": 0, "salts_lost": false}));
	assert!(!run.log().contains("kept no salt"), "{}", run.log());
	let mut known = None;
	let mut entries = vec![];
	for k in 1..=6u8 {
		let e = ask(&run.socket, &rebind_line(&a, genesis, [k; 32], asset, 1, known)).await.unwrap();
		entries.push(e);
		known = Some(e);
	}
	let heads: Vec<_> = entries.iter().map(|(n, h)| (*n, *h, None)).collect();
	let before = witness(&run.socket, &heads).await;
	run.stop();
	let old = std::fs::read_to_string(&record).unwrap();
	assert!(old.starts_with("arca-signer-record 1 ") && old.lines().count() == 7, "{}", old);

	let drop = dir.join("expired.salts");
	std::fs::write(&drop, format!("{}\n{}\n{}\n", hex(&[1; 32]), hex(&[2; 32]), hex(&[9; 32]))).unwrap();
	let new = dir.join("signer.record.new");
	let out = Command::new(env!("CARGO_BIN_EXE_arca-signer"))
		.args(["--key-file", key.to_str().unwrap(), "--genesis", &genesis.to_string(), "--record", record.to_str().unwrap(),
			"--compact-into", new.to_str().unwrap(), "--drop-salts", drop.to_str().unwrap()])
		.output().unwrap();
	let said = String::from_utf8_lossy(&out.stderr).to_string();
	println!("format 1 compacted: {}", said.trim());
	assert!(out.status.success(), "{}", said);
	assert!(said.contains("4 entries carried over, 2 dropped; it goes on from entry 6") && said.contains("2 salt(s) kept"), "{}", said);
	let text = std::fs::read_to_string(&new).unwrap();
	println!("format 5 from format 1:\n{}", text.trim_end());
	let lines: Vec<&str> = text.lines().collect();
	let header: Vec<&str> = lines[0].split(' ').collect();
	assert_eq!(header.len(), 10);
	assert_eq!(header[..5], ["arca-signer-record", "5", hex(&xonly(&s).serialize()).as_str(), genesis.to_string().as_str(), "keepers=none"]);
	assert_eq!((header[5], header[6], header[7], header[8]), ("6", hex(&entries[5].1).as_str(), "2", "6"));
	assert_eq!(lines[1..3], [format!("dropped {}", hex(&[1; 32])), format!("dropped {}", hex(&[2; 32]))]);
	assert_eq!(lines[3..5], [format!("1 {}", hex(&entries[0].1)), format!("2 {}", hex(&entries[1].1))]);
	let old_lines: Vec<&str> = old.lines().collect();
	assert_eq!(lines[5..], old_lines[3..], "entries 3 to 6 carried over verbatim");
	assert_eq!(lines.len(), 9);
	std::fs::rename(&new, &record).unwrap();

	let run = Run::start(&dir, "format5", genesis, &record, "exec ").unwrap();
	println!("the signer on it: {}", run.log().trim());
	assert!(run.log().contains("4 message(s) in the record") && run.log().contains("its latest entry 6"), "{}", run.log());
	let info: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"record"}"#).await).unwrap();
	assert_eq!(info["record"], serde_json::json!({"format": 5, "dropped_salts": 2, "salts_lost": false}));
	let head: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"head"}"#).await).unwrap();
	assert_eq!((head["entry"]["entry"].clone(), head["entry"]["hash"].clone()), (serde_json::json!(6), serde_json::json!(hex(&entries[5].1))),
		"the head as it was: {}", head);
	let after = witness(&run.socket, &heads).await;
	assert_eq!(after["hashes"], before["hashes"], "the running hash at every entry as it was");
	for (salt, b) in [(1u8, 2u8), (2, 1), (3, 2)] {
		let e = ask(&run.socket, &rebind_line(&a, genesis, [salt; 32], asset, b, known)).await.unwrap_err();
		println!("salt {}, message {}: {}", salt, b, e.0);
		assert_eq!(e.0, "already_signed");
	}
	assert_eq!(ask(&run.socket, &rebind_line(&a, genesis, [3; 32], asset, 1, known)).await.unwrap(), entries[2]);
	let e7 = ask(&run.socket, &rebind_line(&a, genesis, [7; 32], asset, 1, known)).await.unwrap();
	assert_eq!(e7.0, 7, "it goes on from entry 6");
	run.stop();
	let _ = std::fs::remove_dir_all(&dir);
}

/// A record an older signer compacted (format 4 here; formats 2 and 3 are
/// alike) kept no salt it dropped: the signer says so, in `record`'s
/// `salts_lost` and at start, and signs under a dropped salt again, the gap.
/// Compacted again by this signer, it keeps every salt the server lists as
/// expired, the ones lost before with them, and refuses them all; every line
/// it carried is carried over again.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_an_older_signer_compacted_keeps_every_listed_salt_when_compacted_again() {
	use elements::hashes::{sha256, HashEngine};
	use server::signer::hex;
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let dir = signer_dir();
	let key = key_file(&dir, &s, 0o600);
	let record = dir.join("signer.record");
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let a = keypair("owner");
	assert!(common::signer::create_record(&key, genesis, &record).status.success());
	let run = Run::start(&dir, "first", genesis, &record, "exec ").unwrap();
	let mut known = None;
	let mut entries = vec![];
	for k in 1..=5u8 {
		let e = ask(&run.socket, &rebind_line(&a, genesis, [k; 32], asset, 1, known)).await.unwrap();
		entries.push(e);
		known = Some(e);
	}
	run.stop();
	let compact = |drop: &std::path::Path, into: &std::path::Path| Command::new(env!("CARGO_BIN_EXE_arca-signer"))
		.args(["--key-file", key.to_str().unwrap(), "--genesis", &genesis.to_string(), "--record", record.to_str().unwrap(),
			"--compact-into", into.to_str().unwrap(), "--drop-salts", drop.to_str().unwrap()])
		.output().unwrap();
	let drop = dir.join("expired.salts");
	std::fs::write(&drop, format!("{}\n{}\n", hex(&[1; 32]), hex(&[2; 32]))).unwrap();
	let new = dir.join("signer.record.new");
	assert!(compact(&drop, &new).status.success());
	// The record as a signer before format 5 compacted it: format 4, its
	// carried lines alone, counted and hashed with the keepers in the header.
	let text = std::fs::read_to_string(&new).unwrap();
	let h: Vec<&str> = text.lines().next().unwrap().split(' ').collect();
	let carried: Vec<&str> = text.lines().skip(1).filter(|l| !l.starts_with("dropped ")).collect();
	let mut e = sha256::Hash::engine();
	e.input(server::signer::RECORD_CARRIED_TAG);
	e.input(h[4].as_bytes());
	e.input(b"\n");
	for l in &carried {
		e.input(l.as_bytes());
		e.input(b"\n");
	}
	let v4 = format!("{} 4 {} {} {} {} {} {} {}\n{}\n", h[0], h[2], h[3], h[4], h[5], h[6], carried.len(),
		hex(&sha256::Hash::from_engine(e).to_byte_array()), carried.join("\n"));
	println!("compacted by an older signer:\n{}", v4.trim_end());
	std::fs::remove_file(&new).unwrap();
	std::fs::write(&record, &v4).unwrap();

	// BEFORE: the gap, in a record that kept no salt.
	let run = Run::start(&dir, "format4", genesis, &record, "exec ").unwrap();
	println!("the signer on it: {}", run.log().trim());
	assert!(run.log().contains("kept no salt it dropped"), "{}", run.log());
	let info: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"record"}"#).await).unwrap();
	assert_eq!(info["record"], serde_json::json!({"format": 4, "dropped_salts": 0, "salts_lost": true}));
	let e6 = ask(&run.socket, &rebind_line(&a, genesis, [1; 32], asset, 2, known)).await.expect("a lost salt signed again");
	println!("BEFORE, salt 1 dropped by the older compaction, another message: signed as entry {}", e6.0);
	assert_eq!(e6.0, 6);
	run.stop();

	// AFTER: compacted again with what the server lists as expired, salts 1
	// and 2: both kept, salt 2 lost before and kept again.
	let before = std::fs::read_to_string(&record).unwrap();
	let out = compact(&drop, &new);
	let said = String::from_utf8_lossy(&out.stderr).to_string();
	println!("compacted again: {}", said.trim());
	assert!(said.contains("3 entries carried over, 1 dropped; it goes on from entry 6") && said.contains("2 salt(s) kept"), "{}", said);
	let text = std::fs::read_to_string(&new).unwrap();
	let lines: Vec<&str> = text.lines().collect();
	assert!(lines[0].starts_with("arca-signer-record 5 "), "{}", lines[0]);
	assert_eq!(lines[1..3], [format!("dropped {}", hex(&[1; 32])), format!("dropped {}", hex(&[2; 32]))]);
	let old_lines: Vec<&str> = before.lines().skip(1).collect();
	assert_eq!(lines[3..8], old_lines[..5], "every line it carried, carried again");
	assert_eq!(lines[8], format!("6 {}", hex(&e6.1)), "entry 6 dropped, its running hash kept");
	std::fs::rename(&new, &record).unwrap();
	let run = Run::start(&dir, "format5", genesis, &record, "exec ").unwrap();
	assert!(!run.log().contains("kept no salt"), "{}", run.log());
	let info: serde_json::Value = serde_json::from_str(&raw(&run.socket, r#"{"op":"record"}"#).await).unwrap();
	assert_eq!(info["record"], serde_json::json!({"format": 5, "dropped_salts": 2, "salts_lost": false}));
	for salt in [1u8, 2] {
		let e = ask(&run.socket, &rebind_line(&a, genesis, [salt; 32], asset, 3, Some(e6))).await.unwrap_err();
		println!("AFTER, salt {}: {}", salt, e.0);
		assert_eq!(e.0, "already_signed");
	}
	run.stop();
	let _ = std::fs::remove_dir_all(&dir);
}

/// R7f F7, measured. What witnesses cost the signer, on a record of 200,000
/// entries written as a signer writes them, each witness naming 32 heads
/// `S` signed with a nonce. Warm: the same heads every time, as a wallet
/// hands back what it holds, whose signatures the signer keeps. Cold: 32
/// heads the signer never saw each call, every signature checked and every
/// hash signed. Then how long a `head` and a co-signature (`rebind`) wait
/// while eight callers witness at once, warm and cold, and the witnesses
/// answered a second meanwhile. Prints what it measures (the signer named by
/// `ARCA_MEASURED_SIGNER`, a release build, or this build's); asserts only
/// that every answer is whole.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_witness_costs_the_signer() {
	use server::signer::{chain_hash, hex, record_header};
	use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
	use std::sync::Arc;
	use std::time::Instant;
	let s = keypair("operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain"));
	let dir = signer_dir();
	key_file(&dir, &s, 0o600);
	let record = dir.join("signer.record");
	let header = record_header(&xonly(&s), &genesis);
	let mut text = format!("{}\n", header);
	let mut prev = chain_hash(&[0; 32], &header);
	let mut hashes = vec![prev];
	let n_entries = 200_000u64;
	let nonces = std::cell::Cell::new(0u64);
	let random32 = || {
		nonces.set(nonces.get() + 1);
		arca_covenant::script::sha256(&nonces.get().to_le_bytes())
	};
	for n in 1..=n_entries {
		let mut salt = [0u8; 32];
		salt[..8].copy_from_slice(&n.to_le_bytes());
		let line = format!("{} spend {} {} {}", n, "02".repeat(32), hex(&salt), "0b".repeat(32));
		prev = chain_hash(&prev, &line);
		hashes.push(prev);
		text.push_str(&format!("{} {}\n", line, hex(&prev)));
	}
	std::fs::write(&record, text).unwrap();
	let exe = std::env::var("ARCA_MEASURED_SIGNER").unwrap_or_else(|_| env!("CARGO_BIN_EXE_arca-signer").to_string());
	println!("MEASURE the signer: {}", exe);
	let run = Run::start_of(&exe, &dir, "measured", genesis, &record, "exec ").unwrap();
	let witness_line = |entries: &[u64]| {
		let heads: Vec<serde_json::Value> = entries.iter().map(|e| serde_json::json!({"entry": e, "hash": hex(&hashes[*e as usize]),
			"signature": hex(head_sig(&s, genesis, *e, &hashes[*e as usize]).as_ref())})).collect();
		serde_json::json!({"op": "witness", "heads": heads, "nonce": hex(&random32())}).to_string()
	};
	let warm: Vec<u64> = (1..=32u64).map(|n| n * (n_entries / 33)).collect();
	let warm_line = witness_line(&warm);
	// Cold lines: 32 heads each, none named before (every 61st entry,
	// round the record, past those the warm line names).
	let mut next = 0u64;
	let mut cold = || {
		let e: Vec<u64> = (0..32).map(|_| { next += 61; next % n_entries + 1 }).collect();
		witness_line(&e)
	};
	let one = |v: &serde_json::Value| assert_eq!(v["hashes"].as_array().map(|a| a.len()), Some(32), "{}", v);
	let median = |t: &mut Vec<f64>| { t.sort_by(|a, b| a.partial_cmp(b).unwrap()); (t[t.len() / 2], t[t.len() - 1]) };
	let mut tw = vec![];
	for _ in 0..100 {
		let at = Instant::now();
		one(&serde_json::from_str(&raw(&run.socket, &warm_line).await).unwrap());
		tw.push(at.elapsed().as_secs_f64() * 1000.0);
	}
	let mut tc = vec![];
	for _ in 0..100 {
		let line = cold();
		let at = Instant::now();
		one(&serde_json::from_str(&raw(&run.socket, &line).await).unwrap());
		tc.push(at.elapsed().as_secs_f64() * 1000.0);
	}
	let ((wm, ws), (cm, cs)) = (median(&mut tw), median(&mut tc));
	println!("MEASURE one witness of 32 signed heads with a nonce, {} entries: warm median {:.2} ms, slowest {:.2} ms; cold median {:.2} ms, \
		slowest {:.2} ms (100 calls each, one at a time)", n_entries, wm, ws, cm, cs);
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let owner = keypair("owner");
	let mut salt = 0u32;
	let mut probe = |n: usize| {
		let mut lines = vec![];
		for _ in 0..n {
			salt += 1;
			let mut x = [0xaau8; 32];
			x[..4].copy_from_slice(&salt.to_le_bytes());
			lines.push(rebind_line(&owner, genesis, x, asset, 1, None));
		}
		lines
	};
	let quiet = probe(30);
	let (mut h0, mut r0) = (vec![], vec![]);
	for l in &quiet {
		let at = Instant::now();
		let _ = raw(&run.socket, r#"{"op":"head"}"#).await;
		h0.push(at.elapsed().as_secs_f64() * 1000.0);
		let at = Instant::now();
		let v: serde_json::Value = serde_json::from_str(&raw(&run.socket, l).await).unwrap();
		r0.push(at.elapsed().as_secs_f64() * 1000.0);
		assert!(v["signature"].is_string(), "{}", v);
	}
	let ((h0m, _), (r0m, _)) = (median(&mut h0), median(&mut r0));
	println!("MEASURE alone: a head median {:.2} ms; a co-signature median {:.2} ms", h0m, r0m);
	let cold_lines: Vec<String> = (0..4000).map(|_| cold()).collect();
	let cold_lines = Arc::new(cold_lines);
	for (what, warm_load) in [("warm", true), ("cold", false)] {
		let stop = Arc::new(AtomicBool::new(false));
		let done = Arc::new(AtomicU64::new(0));
		let mut tasks = vec![];
		for c in 0..8u64 {
			let (sock, wl, cl, stop, done) = (run.socket.clone(), warm_line.clone(), cold_lines.clone(), stop.clone(), done.clone());
			tasks.push(tokio::spawn(async move {
				let mut i = c as usize;
				while !stop.load(Ordering::Relaxed) {
					let l = if warm_load { wl.clone() } else { cl[i % cl.len()].clone() };
					i += 8;
					let _ = raw(&sock, &l).await;
					done.fetch_add(1, Ordering::Relaxed);
				}
			}));
		}
		tokio::time::sleep(std::time::Duration::from_millis(300)).await;
		let started = Instant::now();
		let before = done.load(Ordering::Relaxed);
		let (mut h1, mut r1) = (vec![], vec![]);
		for l in probe(30) {
			let at = Instant::now();
			let _ = raw(&run.socket, r#"{"op":"head"}"#).await;
			h1.push(at.elapsed().as_secs_f64() * 1000.0);
			let at = Instant::now();
			let v: serde_json::Value = serde_json::from_str(&raw(&run.socket, &l).await).unwrap();
			r1.push(at.elapsed().as_secs_f64() * 1000.0);
			assert!(v["signature"].is_string(), "{}", v);
		}
		let rate = (done.load(Ordering::Relaxed) - before) as f64 / started.elapsed().as_secs_f64();
		stop.store(true, Ordering::Relaxed);
		for t in tasks {
			let _ = t.await;
		}
		let ((h1m, h1s), (r1m, r1s)) = (median(&mut h1), median(&mut r1));
		println!("MEASURE with eight callers witnessing, {}: a head median {:.2} ms, slowest {:.2} ms; a co-signature median {:.2} ms, slowest \
			{:.2} ms; {:.0} witnesses/s answered", what, h1m, h1s, r1m, r1s, rate);
	}
	run.stop();
	let _ = std::fs::remove_dir_all(&dir);
}

/// A `vtxo-2` coin: the signer builds `arca/collab-2`'s message from the
/// inputs the request names, the coin's own at its index; refuses a named
/// input that is not the coin it spends and a landing beside named inputs;
/// and signs one message per salt whatever its form.
#[tokio::test]
async fn the_signer_builds_a_vtxo_2_message_from_its_named_inputs() {
	let s = keypair("v2 operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a v2 chain"));
	let p = SignerProcess::start(&s, genesis);
	let client = SignerClient::new(&p.socket);
	let owner = keypair("v2 owner");
	let leaf = LeafPolicy { lock_landing: None, lock: None,
		claim: None,
		owner: xonly(&owner), operator: xonly(&s), salt: [6; 32], chain: Chain::new(genesis),
		exit_delay: arca_covenant::RelativeTime::from_units(254).unwrap(), htlc: None, order: None, landing: None, channel: None, v2: true,
	};
	let asset = AssetId::from_slice(&[3; 32]).unwrap();
	let coin = ExplicitOutput::new(asset, 10_000, leaf.script_pubkey());
	let other = ExplicitOutput::new(asset, 7_000, Script::from(vec![0x51, 0x20].into_iter().chain([8u8; 32]).collect::<Vec<u8>>()));
	let outs = vec![ExplicitOutput::new(asset, 16_000, Script::from(vec![0x51]))];
	let named = vec![other.clone(), coin.clone()];
	use arca_covenant::Rebindable;
	let msg = leaf.message_in(1, &named.iter().map(|o| o.txout()).collect::<Vec<_>>(), &outs).unwrap();
	let wire = || Some(server::signer::WireNamed::new(1, &named));
	// The coin at another index than it is named: refused before anything is
	// recorded.
	let e = client.rebind(&xonly(&owner), &sign_digest(&owner, &msg.digest, &[0; 32]), &leaf.salt, server::signer::After::NONE, asset, 10_000, &outs,
		Some(server::signer::WireNamed::new(0, &named))).await.unwrap_err();
	println!("REFUSED, the coin named at another index: {}", e);
	// A landing with named inputs: refused.
	let e = client.rebind(&xonly(&owner), &sign_digest(&owner, &msg.digest, &[0; 32]), &leaf.salt, server::signer::After::landing([4; 20]), asset, 10_000, &outs,
		wire()).await.unwrap_err();
	println!("REFUSED, a landing beside named inputs: {}", e);
	// The owner's signature over the vtxo-1 form of the same spend: not the
	// message the signer builds, so refused.
	let v1 = LeafPolicy { v2: false, ..leaf }.collab_message(asset, 10_000, &outs).unwrap();
	let e = client.rebind(&xonly(&owner), &sign_digest(&owner, &v1.digest, &[0; 32]), &leaf.salt, server::signer::After::NONE, asset, 10_000, &outs, wire())
		.await.unwrap_err();
	println!("REFUSED, the owner's signature over the vtxo-1 form: {}", e);
	// The honest request: S signs arca/collab-2's message.
	let sig = client.rebind(&xonly(&owner), &sign_digest(&owner, &msg.digest, &[0; 32]), &leaf.salt, server::signer::After::NONE, asset, 10_000, &outs, wire())
		.await.unwrap();
	assert!(verify_digest(&sig, &msg.digest, &xonly(&s)), "S signed the vtxo-2 message the covenant builds");
	assert_eq!(msg.preimage.len(), 32 + arca_covenant::collab::REST_BYTES);
	println!("signed the vtxo-2 message of the coin at index 1 of 2 named inputs");
	// One message per salt: the vtxo-1 form of another spend under the same
	// salt, and the vtxo-2 form of other outputs, are both refused.
	let other_outs = vec![ExplicitOutput::new(asset, 15_000, Script::from(vec![0x52]))];
	let v1b = LeafPolicy { v2: false, ..leaf }.collab_message(asset, 10_000, &other_outs).unwrap();
	let e = client.rebind(&xonly(&owner), &sign_digest(&owner, &v1b.digest, &[0; 32]), &leaf.salt, server::signer::After::NONE, asset, 10_000, &other_outs, None)
		.await.unwrap_err();
	assert!(matches!(e, SignerError::AlreadySigned(_)), "{}", e);
	let m2 = leaf.message_in(1, &named.iter().map(|o| o.txout()).collect::<Vec<_>>(), &other_outs).unwrap();
	let e = client.rebind(&xonly(&owner), &sign_digest(&owner, &m2.digest, &[0; 32]), &leaf.salt, server::signer::After::NONE, asset, 10_000, &other_outs, wire())
		.await.unwrap_err();
	assert!(matches!(e, SignerError::AlreadySigned(_)), "{}", e);
	println!("REFUSED, a second message under the salt, in either form: {}", e);
}

/// The reserved fields of the retired `enclave-1`: a rebind request naming
/// `enclave` or `policy_sig` is declined with the retirement's sentence and
/// records nothing, and `--restricted` is accepted and ignored, said once in
/// the log, so a unit that still passes it starts.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebind_naming_an_enclave_is_refused_and_the_restricted_flag_is_ignored() {
	use server::signer::hex;
	let s = keypair("retired operator");
	let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain without enclaves"));
	let mut p = SignerProcess::start(&s, genesis);
	let asset = AssetId::from_slice(&[5; 32]).unwrap();
	let flags = vec!["--restricted".to_string(), format!("{}={}", asset, hex(&xonly(&keypair("P")).serialize())),
		"--restricted".to_string(), "anything".to_string()];
	tokio::task::block_in_place(|| p.restart_with(genesis, &flags));
	let log = p.log();
	println!("the signer's log, started with --restricted twice: {}", log.trim());
	assert_eq!(log.matches(arca_covenant::ENCLAVE_RETIRED).count(), 1, "one line says the flag is ignored: {}", log);
	let owner = keypair("retired owner");
	let line = || rebind_line(&owner, genesis, [9; 32], asset, 1, None);
	for (field, value) in [("enclave", hex(&xonly(&keypair("H")).serialize())), ("policy_sig", hex(&[7; 64]))] {
		let mut v: serde_json::Value = serde_json::from_str(&line()).unwrap();
		v[field] = serde_json::json!(value);
		let (code, e) = ask(&p.socket, &v.to_string()).await.unwrap_err();
		println!("REFUSED, a rebind naming {}: {}: {}", field, code, e);
		assert_eq!(code, "declined");
		assert!(e.contains(arca_covenant::ENCLAVE_RETIRED), "{}", e);
	}
	// The same request without them is signed, as the record's first entry:
	// the refusals were for the fields alone, and recorded nothing.
	let (entry, _) = ask(&p.socket, &line()).await.unwrap();
	println!("the same rebind without them: signed, entry {}", entry);
	assert_eq!(entry, 1);
}

// ---------------------------------------------------------------------------
// Reclaims and releases: recorded under the salts they release
// ---------------------------------------------------------------------------

mod releases {
	use super::*;
	use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
	use arca_covenant::{ClockSchedule, CoinRecord, MedianTime, NewLeaf, Pair, RelativeTime, Template, Transfer, TransferInput, TransferPlan, WalletPolicy};
	use elements::secp256k1_zkp::schnorr::Signature;
	use elements::{OutPoint, Transaction, TxIn, TxOut, Txid};
	use server::signer::{hex, After, Signed, WireConsent, WireReclaimSlot, WireReleasedSlot};

	pub fn asset(b: u8) -> AssetId {
		AssetId::from_slice(&[b; 32]).unwrap()
	}

	fn delay() -> RelativeTime {
		RelativeTime::from_seconds_ceil(36 * 3600).unwrap()
	}

	pub fn spec(owner: &Keypair, i: u8) -> LeafSpec {
		LeafSpec {
			claim: None, template: Template::Vtxo1, owner: xonly(owner), value: 1_000_000, owner_nonce: [i + 1; 32],
			operator_nonce: [i + 101; 32], exit_delay: delay(), unlock_hash: arca_covenant::script::sha256(&[i + 60; 32]), htlc: None,
			order: None, landing: None, channel: None,
		}
	}

	/// A batch without a sweep of one lowest node, a leaf for each of
	/// `owners`, with RECLAIM-D beside RECLAIM when `delegated`.
	pub fn tree(s: &Keypair, genesis: BlockHash, owners: &[&Keypair], delegated: bool, tag: u8) -> Tree {
		let leaves: Vec<LeafSpec> = owners.iter().enumerate().map(|(i, k)| {
			let mut l = spec(k, i as u8);
			l.operator_nonce[31] = tag;
			l
		}).collect();
		Tree::build(TreeParams {
			asset: asset(7), chain: Chain::new(genesis), schedule: ClockSchedule::never(xonly(s)), burn: false, delegated_reclaim: delegated,
			radix: 4, reserve: ReserveRule::Fixed { node: 1, entry: 1 }, min_leaf: 1_000,
		}, &leaves).unwrap()
	}

	/// A reclaim of the lowest node of `tree`: the node at input 0, an atom
	/// of each connector asset of `connectors` after it, everything to the
	/// operator. Returns it with the outputs its inputs spend.
	pub fn reclaim_of(tree: &Tree, connectors: &[AssetId], to: u8) -> (Transaction, Vec<TxOut>) {
		let node = &tree.levels()[0][0];
		let mut input = vec![TxIn { previous_output: OutPoint::new(Txid::from_slice(&[0xa1; 32]).unwrap(), 0), ..Default::default() }];
		let mut prevouts = vec![node.output().txout()];
		let mut output = vec![ExplicitOutput::new(asset(7), node.value - 500, Script::from(vec![0x51, to])).txout()];
		for (i, m) in connectors.iter().enumerate() {
			input.push(TxIn { previous_output: OutPoint::new(Txid::from_slice(&[0xb0 + i as u8; 32]).unwrap(), 1), ..Default::default() });
			let atom = ExplicitOutput::new(*m, 1, Script::from(vec![0x51, 0x77])).txout();
			output.push(atom.clone());
			prevouts.push(atom);
		}
		output.push(TxOut::new_fee(500, asset(7)));
		(Transaction { version: 2, lock_time: elements::LockTime::ZERO, input, output }, prevouts)
	}

	pub fn sign(k: &Keypair, digest: &[u8; 32]) -> Signature {
		sign_digest(k, digest, &[0; 32])
	}

	/// `owner`'s own release of slot `i` of `tree`'s node for the round of
	/// connector asset `m`.
	pub fn released(tree: &Tree, i: usize, owner: &Keypair, m: AssetId) -> WireReclaimSlot {
		let node = &tree.levels()[0][0];
		let sig = sign(owner, &node.policy.release_message(m).unwrap().digest);
		WireReclaimSlot {
			record: hex(&tree.record(i).to_bytes().unwrap()),
			consent: WireConsent::Release { key: hex(&xonly(owner).serialize()), signature: hex(sig.as_ref()), connector: m.to_string(), coin: None },
		}
	}

	fn declined(e: SignerError, has: &str) {
		assert!(matches!(&e, SignerError::Declined(m) if m.contains(has)), "expected a refusal naming {:?}: {}", has, e);
	}

	fn refused_twice(e: SignerError, has: &str) {
		assert!(matches!(&e, SignerError::AlreadySigned(m) if m.contains(has)), "expected already_signed naming {:?}: {}", has, e);
	}

	/// A reclaim of a lowest node is signed only as a reclaim, with every
	/// slot's record and its owner's release, and a release is recorded
	/// under the salt of every coin it takes back before the signature goes
	/// out: found there by anyone who reads the record, and in the way of any
	/// spend of the coin after. A coin that was paid on out of round (a
	/// spend under its salt) is released by nobody but the holders it moved
	/// to: its own key's release, which the chain would take, is refused,
	/// and nothing of the reclaim is recorded.
	#[tokio::test]
	async fn a_reclaim_is_recorded_under_every_salt_it_releases_and_refused_for_a_coin_paid_on() {
		let s = keypair("operator");
		let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain of reclaims"));
		let p = SignerProcess::start(&s, genesis);
		let client = SignerClient::new(&p.socket);
		let (a, b) = (keypair("slot 0"), keypair("slot 1"));
		let m = asset(0x4d);
		let t = tree(&s, genesis, &[&a, &b], false, 1);
		let node = &t.levels()[0][0];
		let leaf = node.policy.reclaim_script().unwrap();
		let (tx, prevouts) = reclaim_of(&t, &[m], 1);
		let slots = vec![released(&t, 0, &a, m), released(&t, 1, &b, m)];
		let salts = [t.record(0).salt(), t.record(1).salt()];

		// As a plain spend of one of the operator's paths: refused.
		declined(client.spend(&tx, &prevouts, 0, &leaf).await.unwrap_err(), "a reclaim is asked as one");
		assert!(client.under(&salts[0]).await.unwrap().is_empty());

		// What a reclaim must carry, each refused with nothing recorded.
		declined(client.reclaim(&tx, &prevouts, 0, &leaf, &slots[..1], &[]).await.unwrap_err(), "slots");
		let swapped = vec![slots[1].clone(), slots[0].clone()];
		declined(client.reclaim(&tx, &prevouts, 0, &leaf, &swapped, &[]).await.unwrap_err(), "slot");
		// Another leaf's record in slot 0 (another salt): it rebuilds another node.
		let other = tree(&s, genesis, &[&a, &b], false, 2);
		let lied = vec![WireReclaimSlot { record: hex(&other.record(0).to_bytes().unwrap()), ..slots[0].clone() }, slots[1].clone()];
		declined(client.reclaim(&tx, &prevouts, 0, &leaf, &lied, &[]).await.unwrap_err(), "does not rebuild the node");
		// A release by another key, and one naming a round no input holds.
		let forged = vec![released(&t, 0, &b, m), slots[1].clone()];
		declined(client.reclaim(&tx, &prevouts, 0, &leaf, &forged, &[]).await.unwrap_err(), "another key");
		let WireConsent::Release { signature, .. } = &released(&t, 0, &b, m).consent else { unreachable!() };
		let WireConsent::Release { key, connector, .. } = &slots[0].consent else { unreachable!() };
		let wrong_sig = vec![WireReclaimSlot { record: slots[0].record.clone(), consent: WireConsent::Release {
			key: key.clone(), signature: signature.clone(), connector: connector.clone(), coin: None } }, slots[1].clone()];
		declined(client.reclaim(&tx, &prevouts, 0, &leaf, &wrong_sig, &[]).await.unwrap_err(), "is not signed by the key");
		let elsewhere = vec![released(&t, 0, &a, asset(0x4e)), slots[1].clone()];
		declined(client.reclaim(&tx, &prevouts, 0, &leaf, &elsewhere, &[]).await.unwrap_err(), "no input of the reclaim holds");
		for salt in &salts {
			assert!(client.under(salt).await.unwrap().is_empty(), "a refused reclaim records nothing");
		}

		// The reclaim: signed over its own signature hash, a release under
		// each salt, each the release its owner signed.
		let sig = client.reclaim(&tx, &prevouts, 0, &leaf, &slots, &[]).await.unwrap();
		let digest = arca_covenant::sign::script_spend_sighash(&tx, 0, &prevouts, &leaf, genesis).unwrap();
		assert!(verify_digest(&sig, &digest, &xonly(&s)));
		for (i, (salt, owner)) in salts.iter().zip([&a, &b]).enumerate() {
			let held = client.under(salt).await.unwrap();
			assert_eq!(held.len(), 1, "slot {}", i);
			assert_eq!(held[0].kind, Signed::Release(m.into_inner().to_byte_array()));
			assert_eq!(held[0].owner, xonly(owner).serialize());
			assert_eq!(held[0].digest, node.policy.release_message(m).unwrap().digest, "the release its owner signed");
		}
		let head = client.head().await.unwrap();
		assert_eq!(head.0, 2, "two entries, one a coin released");
		println!("a reclaim of two slots: signed {}, a release recorded under each salt (entries 1 and 2)", hex32(&sig));

		// Asked again (a fee changed, an answer lost): signed again, nothing added.
		let (tx2, prevouts2) = reclaim_of(&t, &[m], 2);
		let again = client.reclaim(&tx2, &prevouts2, 0, &leaf, &slots, &[]).await.unwrap();
		assert!(verify_digest(&again, &arca_covenant::sign::script_spend_sighash(&tx2, 0, &prevouts2, &leaf, genesis).unwrap(), &xonly(&s)));
		assert_eq!(client.head().await.unwrap(), head);

		// A coin released is paid on nowhere: no spend under its salt after.
		let out = ExplicitOutput::new(asset(7), 999_000, Script::from(vec![0x51, 9]));
		let spend = client.rebind(&xonly(&a), &owner_sig(&a, genesis, &salts[0], asset(7), 1_000_000, std::slice::from_ref(&out)), &salts[0],
			After::NONE, asset(7), 1_000_000, std::slice::from_ref(&out), None).await.unwrap_err();
		println!("a spend of a coin released: {}", spend);
		refused_twice(spend, "the release");
		// Nor is it released for another round.
		let m2 = asset(0x4f);
		let (tx3, prevouts3) = reclaim_of(&t, &[m2], 3);
		let later = vec![released(&t, 0, &a, m2), released(&t, 1, &b, m2)];
		refused_twice(client.reclaim(&tx3, &prevouts3, 0, &leaf, &later, &[]).await.unwrap_err(), "the release");
		assert_eq!(client.head().await.unwrap(), head);

		// The exploit: slot 0's coin of another batch was paid on out of
		// round, the operator co-signing its move into its checkpoint. Its
		// first owner then signs a release of its own, which the chain cannot
		// tell from its holder's. The signer can: nothing is signed, and slot
		// 1's release is not recorded either.
		let t = tree(&s, genesis, &[&a, &b], false, 3);
		let node = &t.levels()[0][0];
		let leaf = node.policy.reclaim_script().unwrap();
		let salts = [t.record(0).salt(), t.record(1).salt()];
		client.rebind(&xonly(&a), &owner_sig(&a, genesis, &salts[0], asset(7), 1_000_000, std::slice::from_ref(&out)), &salts[0],
			After::NONE, asset(7), 1_000_000, std::slice::from_ref(&out), None).await.unwrap();
		let before = client.head().await.unwrap();
		let (tx, prevouts) = reclaim_of(&t, &[m], 4);
		let slots = vec![released(&t, 0, &a, m), released(&t, 1, &b, m)];
		let e = client.reclaim(&tx, &prevouts, 0, &leaf, &slots, &[]).await.unwrap_err();
		println!("a reclaim over a coin paid on out of round: {}", e);
		refused_twice(e, "the spend");
		assert_eq!(client.head().await.unwrap(), before, "nothing recorded");
		assert!(client.under(&salts[1]).await.unwrap().is_empty(), "the other slot's release is not recorded alone");
		assert_eq!(client.under(&salts[0]).await.unwrap().len(), 1);
	}

	/// `a`'s unroll authorisations for its leaf `i` of `tree`, as its coin
	/// record carries them.
	fn leaf_record(tree: &Tree, i: usize, owner: &Keypair) -> CoinRecord {
		let record = tree.record(i);
		let at = MedianTime::from_consensus(1_800_000_000).unwrap();
		let auths = record.branch().unwrap().nodes.iter().map(|n| (sign(owner, &n.unroll_authorisation(at).digest), at)).collect();
		CoinRecord::Leaf { record, preimage: [i as u8 + 60; 32], auths }
	}

	/// On a node with RECLAIM-D, a coin paid on out of round consents through
	/// its delegation, followed down to the coins it became: each of them,
	/// read from its record with the operator's own signatures along its
	/// lineage, releases under its own salt, and every output of the
	/// reassignment must be among them. The first owner's own release (the
	/// coin moved on), a holder left out, and a holder that paid its coin on
	/// in turn are each refused.
	#[tokio::test]
	async fn a_delegated_reclaim_releases_the_coins_its_slots_became_and_no_coin_still_held() {
		let s = keypair("operator");
		let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain of delegated reclaims"));
		let chain = Chain::new(genesis);
		let p = SignerProcess::start(&s, genesis);
		let client = SignerClient::new(&p.socket);
		let (a, b, c, e) = (keypair("slot 0"), keypair("slot 1"), keypair("paid"), keypair("change"));
		let m = asset(0x4d);
		let t = tree(&s, genesis, &[&a, &b], true, 1);
		let node = &t.levels()[0][0];
		let h = node.policy.children_hash();
		let leaf = node.policy.reclaim_delegated_script().unwrap();
		let round = Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![TxIn::default()],
			output: vec![t.batch_output().txout()] };

		// Slot 0's coin is paid out of round into two coins, the operator
		// co-signing both of its messages: a spend under its salt and one
		// under its checkpoint's.
		let rec_a = leaf_record(&t, 0, &a);
		let policy = WalletPolicy { horizon: 0, ..WalletPolicy::new(chain, xonly(&s), MedianTime::from_consensus(1_800_000_000).unwrap()) };
		let coin_a = rec_a.resolve(std::slice::from_ref(&round), &policy).unwrap();
		let new = |k: &Keypair, n: u8| NewLeaf { lock_landing: None, owner: xonly(k), owner_nonce: [n; 32], creator_nonce: [n + 1; 32], exit_delay: delay(),
			htlc: None, landing: None, v2: false, lock: None };
		let leaves = [new(&c, 0x31), new(&e, 0x41)];
		let outputs: Vec<ExplicitOutput> = leaves.iter().zip([600_000u64, 399_000])
			.map(|(l, v)| ExplicitOutput::new(asset(7), v, l.policy(xonly(&s), chain).script_pubkey())).collect();
		let plan = TransferPlan { inputs: vec![(coin_a.clone(), 999_500)], outputs: outputs.clone(), checkpoint_exit: false, locks: vec![] };
		let (cp_m, re_m) = (plan.checkpoint_message(0).unwrap(), plan.reassignment_message(0).unwrap());
		let checkpoint = plan.checkpoint(0);
		let cp = client.rebind(&xonly(&a), &sign(&a, &cp_m.digest), &coin_a.leaf.salt, After::NONE, asset(7), coin_a.value,
			&[plan.checkpoint_output(0)], None).await.unwrap();
		let re = client.rebind(&checkpoint.owner, &sign(&a, &re_m.digest), &checkpoint.salt, After::NONE, asset(7), 999_500, &outputs, None)
			.await.unwrap();
		let made = |j: usize| CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput { coin: rec_a.clone(), checkpoint_value: 999_500, checkpoint: Pair { operator: cp, owner: sign(&a, &cp_m.digest) },
				reassignment: Pair { operator: re, owner: sign(&a, &re_m.digest) }, exit: false, lock: None }],
			outputs: outputs.clone(), index: j as u8, leaf: leaves[j],
		}));
		let (rec_c, rec_e) = (made(0), made(1));
		let salt_c = rec_c.resolve(std::slice::from_ref(&round), &policy).unwrap().leaf.salt;
		let salt_e = rec_e.resolve(std::slice::from_ref(&round), &policy).unwrap().leaf.salt;

		// Each holder's release of the node, with its coin's record; slot 0's
		// delegation to the keys of both outputs.
		let release = |k: &Keypair, coin: Option<&CoinRecord>| WireConsent::Release {
			key: hex(&xonly(k).serialize()), signature: hex(sign(k, &chain.release_message(&h, m).digest).as_ref()), connector: m.to_string(),
			coin: coin.map(|r| hex(&r.to_bytes().unwrap())),
		};
		let delegation = |to: Vec<WireConsent>, keys: &[&Keypair]| WireConsent::Delegation {
			key: hex(&xonly(&a).serialize()),
			signature: hex(sign(&a, &chain.delegation_message(&keys.iter().map(|k| xonly(k)).collect::<Vec<_>>()).unwrap().digest).as_ref()),
			to,
		};
		let slot = |i: usize, consent: WireConsent| WireReclaimSlot { record: hex(&t.record(i).to_bytes().unwrap()), consent };
		let slot_b = released(&t, 1, &b, m);
		let (tx, prevouts) = reclaim_of(&t, &[m], 1);
		let bases = [round.clone()];
		let start = client.head().await.unwrap();
		assert_eq!(start.0, 2, "the transfer's two messages");

		// The exploit: slot 0's first owner, whose coin moved on, releases
		// the node with its own key.
		let own = vec![released(&t, 0, &a, m), slot_b.clone()];
		let e1 = client.reclaim(&tx, &prevouts, 0, &leaf, &own, &bases).await.unwrap_err();
		println!("the first owner's own release of a coin that moved on: {}", e1);
		refused_twice(e1, "the spend");
		// A holder left out: the delegation must name every output.
		let short = vec![slot(0, delegation(vec![release(&c, Some(&rec_c))], &[&c])), slot_b.clone()];
		declined(client.reclaim(&tx, &prevouts, 0, &leaf, &short, &bases).await.unwrap_err(), "every output of one reassignment");
		// A holder's release with no coin, with another's coin, and out of place.
		let bare = vec![slot(0, delegation(vec![release(&c, None), release(&e, Some(&rec_e))], &[&c, &e])), slot_b.clone()];
		declined(client.reclaim(&tx, &prevouts, 0, &leaf, &bare, &bases).await.unwrap_err(), "names no coin");
		let borrowed = vec![slot(0, delegation(vec![release(&c, Some(&rec_e)), release(&e, Some(&rec_e))], &[&c, &e])), slot_b.clone()];
		declined(client.reclaim(&tx, &prevouts, 0, &leaf, &borrowed, &bases).await.unwrap_err(), "not of a coin of the key");
		let crossed = vec![slot(0, delegation(vec![release(&e, Some(&rec_e)), release(&c, Some(&rec_c))], &[&e, &c])), slot_b.clone()];
		declined(client.reclaim(&tx, &prevouts, 0, &leaf, &crossed, &bases).await.unwrap_err(), "each in its place");
		// Without the round the coins rest on, a holder's record does not check.
		let whole = vec![slot(0, delegation(vec![release(&c, Some(&rec_c)), release(&e, Some(&rec_e))], &[&c, &e])), slot_b.clone()];
		declined(client.reclaim(&tx, &prevouts, 0, &leaf, &whole, &[]).await.unwrap_err(), "does not check");
		// By RECLAIM alone, a delegation is not taken.
		let plain = node.policy.reclaim_script().unwrap();
		declined(client.reclaim(&tx, &prevouts, 0, &plain, &whole, &bases).await.unwrap_err(), "RECLAIM does not take");
		assert_eq!(client.head().await.unwrap(), start, "nothing recorded by any of them");

		// The reclaim, every coin the slots became released: a release under
		// each holder's salt and slot 1's, none under the coin that moved on.
		let sig = client.reclaim(&tx, &prevouts, 0, &leaf, &whole, &bases).await.unwrap();
		assert!(verify_digest(&sig, &arca_covenant::sign::script_spend_sighash(&tx, 0, &prevouts, &leaf, genesis).unwrap(), &xonly(&s)));
		let kind = Signed::Release(m.into_inner().to_byte_array());
		for (salt, owner) in [(salt_c, &c), (salt_e, &e), (t.record(1).salt(), &b)] {
			let held = client.under(&salt).await.unwrap();
			assert_eq!(held.len(), 1);
			assert_eq!((held[0].kind, held[0].owner, held[0].digest), (kind, xonly(owner).serialize(), chain.release_message(&h, m).digest));
		}
		let moved = client.under(&coin_a.leaf.salt).await.unwrap();
		assert_eq!(moved.iter().map(|x| x.kind).collect::<Vec<_>>(), vec![Signed::Spend], "the coin that moved on holds its spend alone");
		assert_eq!(client.head().await.unwrap().0, start.0 + 3);
		println!("a delegated reclaim: signed {}, releases recorded under the salts of the two coins slot 0 became and of slot 1", hex32(&sig));

		// A holder that paid its coin on in turn does not release it: in
		// another batch, the coin slot 0 became is spent before the reclaim.
		let t = tree(&s, genesis, &[&a, &b], true, 2);
		let node = &t.levels()[0][0];
		let h = node.policy.children_hash();
		let leaf = node.policy.reclaim_delegated_script().unwrap();
		let round = Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![TxIn::default()],
			output: vec![t.batch_output().txout()] };
		let rec_a = leaf_record(&t, 0, &a);
		let coin_a = rec_a.resolve(std::slice::from_ref(&round), &policy).unwrap();
		let one = new(&c, 0x51);
		let outputs = vec![ExplicitOutput::new(asset(7), 999_000, one.policy(xonly(&s), chain).script_pubkey())];
		let plan = TransferPlan { inputs: vec![(coin_a.clone(), 999_500)], outputs: outputs.clone(), checkpoint_exit: false, locks: vec![] };
		let (cp_m, re_m) = (plan.checkpoint_message(0).unwrap(), plan.reassignment_message(0).unwrap());
		let checkpoint = plan.checkpoint(0);
		let cp = client.rebind(&xonly(&a), &sign(&a, &cp_m.digest), &coin_a.leaf.salt, After::NONE, asset(7), coin_a.value,
			&[plan.checkpoint_output(0)], None).await.unwrap();
		let re = client.rebind(&checkpoint.owner, &sign(&a, &re_m.digest), &checkpoint.salt, After::NONE, asset(7), 999_500, &outputs, None)
			.await.unwrap();
		let rec_c = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput { coin: rec_a.clone(), checkpoint_value: 999_500, checkpoint: Pair { operator: cp, owner: sign(&a, &cp_m.digest) },
				reassignment: Pair { operator: re, owner: sign(&a, &re_m.digest) }, exit: false, lock: None }],
			outputs: outputs.clone(), index: 0, leaf: one,
		}));
		let salt_c = one.salt();
		let on = ExplicitOutput::new(asset(7), 998_000, Script::from(vec![0x51, 8]));
		client.rebind(&xonly(&c), &owner_sig(&c, genesis, &salt_c, asset(7), 999_000, std::slice::from_ref(&on)), &salt_c, After::NONE,
			asset(7), 999_000, std::slice::from_ref(&on), None).await.unwrap();
		let before = client.head().await.unwrap();
		let stale = vec![
			WireReclaimSlot { record: hex(&t.record(0).to_bytes().unwrap()), consent: WireConsent::Delegation {
				key: hex(&xonly(&a).serialize()), signature: hex(sign(&a, &chain.delegation_message(&[xonly(&c)]).unwrap().digest).as_ref()),
				to: vec![WireConsent::Release { key: hex(&xonly(&c).serialize()),
					signature: hex(sign(&c, &chain.release_message(&h, m).digest).as_ref()), connector: m.to_string(),
					coin: Some(hex(&rec_c.to_bytes().unwrap())) }],
			} },
			released(&t, 1, &b, m),
		];
		let (tx, prevouts) = reclaim_of(&t, &[m], 2);
		let e2 = client.reclaim(&tx, &prevouts, 0, &leaf, &stale, &[round]).await.unwrap_err();
		println!("a holder's release of a coin it paid on: {}", e2);
		refused_twice(e2, "the spend");
		assert_eq!(client.head().await.unwrap(), before);
	}

	/// A release of slots of an accumulator batch without a sweep is signed
	/// only for the slots it names, each with its leaf's record and its
	/// owner's release, and recorded under each one's salt first. A slot
	/// whose coin was paid on out of round is not released by its first
	/// owner, and a transaction that would free other slots than those named
	/// is not signed.
	#[tokio::test]
	async fn a_release_of_slots_is_recorded_under_each_slots_salt_and_refused_for_a_coin_paid_on() {
		use arca_covenant::accumulator::{payout_digest, release_digest, Accumulator, AccumulatorParams};
		let s = keypair("operator");
		let genesis = BlockHash::from_raw_hash(sha256d::Hash::hash(b"a chain of slots"));
		let chain = Chain::new(genesis);
		let p = SignerProcess::start(&s, genesis);
		let client = SignerClient::new(&p.socket);
		let owners = [keypair("slot 0"), keypair("slot 1"), keypair("slot 2")];
		let m = asset(0x4d);
		let acc = Accumulator::build(AccumulatorParams {
			asset: asset(7), chain, schedule: ClockSchedule::never(xonly(&s)), burn: false, reserve: ReserveRule::Fixed { node: 1, entry: 1 },
			min_leaf: 1_000,
		}, &owners.iter().enumerate().map(|(i, k)| spec(k, i as u8)).collect::<Vec<_>>()).unwrap();
		let state = *acc.policy();
		assert!(state.no_sweep());
		let weight = |i: usize| acc.slots()[i].weight().unwrap();
		let slot = |i: usize, k: &Keypair, m: AssetId| WireReleasedSlot {
			record: hex(&acc.record(i).to_bytes().unwrap()), connector: m.to_string(),
			signature: hex(sign(k, &release_digest(&chain, &state.root, &acc.exit(i).record.record(i as u16), m)).as_ref()),
		};
		// A release of `freed`: the batch at input 0, an atom of the connector
		// asset after it, the rest at output 1 under the state after them.
		let release_of = |freed: &[u16], to: u8| {
			let gone: u64 = freed.iter().map(|j| weight(*j as usize)).sum();
			let input = vec![TxIn { previous_output: OutPoint::new(Txid::from_slice(&[0xc1; 32]).unwrap(), 0), ..Default::default() },
				TxIn { previous_output: OutPoint::new(Txid::from_slice(&[0xc2; 32]).unwrap(), 1), ..Default::default() }];
			let atom = ExplicitOutput::new(m, 1, Script::from(vec![0x51, 0x77])).txout();
			let prevouts = vec![ExplicitOutput::new(asset(7), acc.total(), state.script_pubkey()).txout(), atom.clone()];
			let output = vec![
				ExplicitOutput::new(asset(7), gone - 500, Script::from(vec![0x51, to])).txout(),
				ExplicitOutput::new(asset(7), acc.total() - gone, state.after_all(freed).script_pubkey()).txout(),
				atom, TxOut::new_fee(500, asset(7)),
			];
			(Transaction { version: 2, lock_time: elements::LockTime::ZERO, input, output }, prevouts)
		};
		let salts: Vec<[u8; 32]> = (0..3).map(|i| acc.record(i).salt()).collect();

		// Slot 2's coin is paid on out of round: a spend under its salt.
		let out = ExplicitOutput::new(asset(7), 999_000, Script::from(vec![0x51, 9]));
		client.rebind(&xonly(&owners[2]), &owner_sig(&owners[2], genesis, &salts[2], asset(7), 1_000_000, std::slice::from_ref(&out)),
			&salts[2], After::NONE, asset(7), 1_000_000, std::slice::from_ref(&out), None).await.unwrap();
		let start = client.head().await.unwrap();

		// The exploit: slot 2's first owner signs a release, and the server
		// asks for the payout.
		let (tx, prevouts) = release_of(&[1, 2], 1);
		let both = [slot(1, &owners[1], m), slot(2, &owners[2], m)];
		let e = client.accumulator_release(&tx, &prevouts, 0, &state, &both).await.unwrap_err();
		println!("a release of a slot whose coin was paid on: {}", e);
		refused_twice(e, "the spend");
		assert!(client.under(&salts[1]).await.unwrap().is_empty(), "slot 1's release is not recorded alone");
		// Naming fewer slots than the transaction frees: its rest is under
		// another state than theirs.
		declined(client.accumulator_release(&tx, &prevouts, 0, &state, &both[..1]).await.unwrap_err(), "free other slots");
		// A slot's record of another batch, a release by another key, a
		// connector no input holds, and no slot at all.
		let (tx, prevouts) = release_of(&[0, 1], 1);
		let forged = [slot(0, &owners[1], m), slot(1, &owners[1], m)];
		declined(client.accumulator_release(&tx, &prevouts, 0, &state, &forged).await.unwrap_err(), "release");
		let elsewhere = [slot(0, &owners[0], asset(0x4e)), slot(1, &owners[1], m)];
		declined(client.accumulator_release(&tx, &prevouts, 0, &state, &elsewhere).await.unwrap_err(), "no input of the release holds");
		assert!(client.accumulator_release(&tx, &prevouts, 0, &state, &[]).await.is_err());
		assert_eq!(client.head().await.unwrap(), start, "nothing recorded by any of them");

		// The release of slots 0 and 1: the payout signed, a release under each salt.
		let named = [slot(0, &owners[0], m), slot(1, &owners[1], m)];
		let sig = client.accumulator_release(&tx, &prevouts, 0, &state, &named).await.unwrap();
		assert!(verify_digest(&sig, &payout_digest(&chain, &state, 0, &tx), &xonly(&s)));
		for i in 0..2usize {
			let held = client.under(&salts[i]).await.unwrap();
			assert_eq!(held.len(), 1);
			assert_eq!(held[0].kind, Signed::Release(m.into_inner().to_byte_array()));
			assert_eq!(held[0].owner, xonly(&owners[i]).serialize());
			assert_eq!(held[0].digest, release_digest(&chain, &state.root, &acc.exit(i).record.record(i as u16), m));
		}
		assert_eq!(client.head().await.unwrap().0, start.0 + 2);
		println!("a release of two slots: payout signed {}, a release recorded under each salt", hex32(&sig));
		// A slot released is paid on nowhere after.
		let late = client.rebind(&xonly(&owners[0]), &owner_sig(&owners[0], genesis, &salts[0], asset(7), 1_000_000, std::slice::from_ref(&out)),
			&salts[0], After::NONE, asset(7), 1_000_000, std::slice::from_ref(&out), None).await.unwrap_err();
		refused_twice(late, "the release");
	}
}
