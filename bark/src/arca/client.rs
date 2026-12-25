//! The wallet's client of the Arca server: JSON over HTTPS, every call under
//! `/v1/`. Plain HTTP is spoken only to this machine (a loopback address or
//! `localhost`), as to a server behind a local TLS proxy or in a test.
//!
//! The calls that read a key's mailbox or leaves are authenticated with a
//! challenge from the server, signed with the key (BIP340) over the tagged
//! hash `SHA256(T ‖ T ‖ genesis_hash ‖ len(call) ‖ call ‖ challenge ‖ key ‖
//! SHA256(request))`, `T = SHA256("Arca/auth")`, `request` what the read asks
//! besides its proof ([`mailbox_read_request`]), so a proof seen by anyone on
//! the way repeats only that very read. A transfer is authenticated by its owners'
//! signatures over the transfer itself, a participation by each owner's
//! attestation over the participation's id, and by each key it wants a leaf
//! under, signing its key-proof digest. There is no bearer token.
//!
//! Every refusal the server makes comes back as [`Error::Server`], with its
//! HTTP status, its stable code and its sentence; any other failure, a 5xx or
//! a timeout among them, is [`Error::Unreachable`], and leaves the request
//! standing.

use std::collections::{BTreeMap, BTreeSet};

use elements::hashes::{sha256, Hash, HashEngine};
use elements::secp256k1_zkp::{Keypair, XOnlyPublicKey};
use elements::AssetId;
use serde_json::{json, Value};

use arca_covenant::sign::sign_digest;
use arca_covenant::{Chain, LeafId, MedianTime, RelativeTime, Template};

use super::chain::{hex, unhex32};
use super::{random32, Error};

/// The tag of the hash a key signs to authenticate a call.
pub const AUTH_TAG: &[u8] = b"Arca/auth";

/// The tag of a participation's id.
pub const PARTICIPATION_TAG: &[u8] = b"Arca/participation";

/// The tag of a key proof, the signature by a key a participation wants a
/// leaf under.
pub const KEY_PROOF_TAG: &[u8] = b"Arca/participation-key";

/// The digest each key a participation wants a leaf under signs, to prove the
/// participation holds it: `SHA256(T ‖ T ‖ id)`,
/// `T = SHA256("Arca/participation-key")`. The server's
/// (`server::participations::key_proof_digest`).
pub fn key_proof_digest(id: &[u8; 32]) -> [u8; 32] {
	let tag = sha256::Hash::hash(KEY_PROOF_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(id);
	sha256::Hash::from_engine(e).to_byte_array()
}

/// The tag of the digest each coin's owner signs to withdraw a waiting
/// participation.
pub const WITHDRAW_TAG: &[u8] = b"Arca/participation-withdraw";

/// What the owner key of each coin a participation gives up signs to
/// withdraw it before a round takes it: `SHA256(T ‖ T ‖ genesis ‖ S ‖ id)`,
/// `T = SHA256("Arca/participation-withdraw")`. The server's
/// (`server::participations::withdraw_digest`).
pub fn withdraw_digest(chain: &Chain, operator: &XOnlyPublicKey, id: &[u8; 32]) -> [u8; 32] {
	let tag = sha256::Hash::hash(WITHDRAW_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(&chain.genesis_bytes());
	e.input(&operator.serialize());
	e.input(id);
	sha256::Hash::from_engine(e).to_byte_array()
}

/// The tag of the digest the owner of each coin a participation gives up
/// signs to take it out of the round it is in
/// (`server::participations::DECLINE_TAG`).
pub const DECLINE_TAG: &[u8] = b"Arca/participation-decline";

/// What the owner key of each coin given up signs to take participation `id`
/// out of round `round` (`server::participations::decline_digest`):
/// `SHA256(T ‖ T ‖ genesis_hash ‖ S ‖ id ‖ round)`, the round's txid in its
/// internal byte order, so that it declines that round alone.
pub fn decline_digest(chain: &Chain, operator: &XOnlyPublicKey, id: &[u8; 32], round: &elements::Txid) -> [u8; 32] {
	let tag = sha256::Hash::hash(DECLINE_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(&chain.genesis_bytes());
	e.input(&operator.serialize());
	e.input(id);
	e.input(&round.to_byte_array());
	sha256::Hash::from_engine(e).to_byte_array()
}

/// The tag of a signed head of the operator's signer's record.
pub const RECORD_HEAD_TAG: &[u8] = b"Arca/record-head";

/// What the operator key signs to hand out entry `entry` of its signer's
/// record, whose running hash is `hash`: `SHA256(T ‖ T ‖ genesis ‖ entry ‖
/// hash)`, `T = SHA256("Arca/record-head")`, the entry eight bytes
/// little-endian. The server's (`server::signer::record_head_digest`).
pub fn record_head_digest(chain: &Chain, entry: u64, hash: &[u8; 32]) -> [u8; 32] {
	let tag = sha256::Hash::hash(RECORD_HEAD_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(&chain.genesis_bytes());
	e.input(&entry.to_le_bytes());
	e.input(hash);
	sha256::Hash::from_engine(e).to_byte_array()
}

/// The tag of the signer's record's end, signed with a witness's nonce.
pub const RECORD_END_TAG: &[u8] = b"Arca/record-end";

/// What the operator key signs to answer a witness that carried `nonce`: its
/// signer's record ends at entry `entry`, whose running hash is `hash`:
/// `SHA256(T ‖ T ‖ genesis ‖ entry ‖ hash ‖ nonce)`,
/// `T = SHA256("Arca/record-end")`. The server's
/// (`server::signer::record_end_digest`).
pub fn record_end_digest(chain: &Chain, entry: u64, hash: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
	let tag = sha256::Hash::hash(RECORD_END_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(&chain.genesis_bytes());
	e.input(&entry.to_le_bytes());
	e.input(hash);
	e.input(nonce);
	sha256::Hash::from_engine(e).to_byte_array()
}

/// The tag of a keeper's acknowledgement of a head of the operator's signer's
/// record.
pub const KEEPER_ACK_TAG: &[u8] = b"Arca/keeper-ack";

/// What a keeper signs to acknowledge that it holds head `entry`, `hash` of
/// the record of `operator`'s signer, answering a request that carried
/// `nonce`: `SHA256(T ‖ T ‖ genesis ‖ operator ‖ entry ‖ hash ‖ nonce)`,
/// `T = SHA256("Arca/keeper-ack")`. The server's (`server::keeper::ack_digest`).
pub fn keeper_ack_digest(chain: &Chain, operator: &XOnlyPublicKey, entry: u64, hash: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
	let tag = sha256::Hash::hash(KEEPER_ACK_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(&chain.genesis_bytes());
	e.input(&operator.serialize());
	e.input(&entry.to_le_bytes());
	e.input(hash);
	e.input(nonce);
	sha256::Hash::from_engine(e).to_byte_array()
}

/// What a `mailbox_read` asks besides its proof, as the proof binds it: the
/// cursor (eight bytes) and the page size (four), little-endian; a
/// `leaf_data` asks nothing more. The server's
/// (`server::auth::mailbox_read_request`).
pub fn mailbox_read_request(after: u64, limit: u32) -> Vec<u8> {
	let mut b = after.to_le_bytes().to_vec();
	b.extend(limit.to_le_bytes());
	b
}

/// The tag that opens what a `leaf_data` read past a settled cursor asks
/// ([`leaf_since_request`]).
pub const LEAF_SINCE_TAG: &[u8] = b"Arca/leaf-since";

/// What a `leaf_data` read past a settled cursor asks besides its proof:
/// the tag, the cursor (its length in one byte, then its text), the page
/// size (four bytes), and the held coins and the leaves asked for by id,
/// each list its count in four bytes and then its ids, little-endian, as
/// the server reads it.
pub fn leaf_since_request(since: &str, limit: u32, held: &[[u8; 32]], ids: &[[u8; 32]]) -> Vec<u8> {
	let mut b = LEAF_SINCE_TAG.to_vec();
	b.push(since.len().min(255) as u8);
	b.extend(&since.as_bytes()[..since.len().min(255)]);
	b.extend(limit.to_le_bytes());
	for list in [held, ids] {
		b.extend((list.len() as u32).to_le_bytes());
		for i in list {
			b.extend(i);
		}
	}
	b
}

/// The digest `key` signs to authenticate `call` with `challenge`, asking
/// `request` ([`mailbox_read_request`]): `SHA256(T ‖ T ‖ genesis_hash ‖
/// len(call) ‖ call ‖ challenge ‖ key ‖ SHA256(request))`.
pub fn auth_digest(chain: &Chain, call: &str, challenge: &[u8; 32], key: &XOnlyPublicKey, request: &[u8]) -> [u8; 32] {
	let tag = sha256::Hash::hash(AUTH_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(&chain.genesis_bytes());
	e.input(&[call.len() as u8]);
	e.input(call.as_bytes());
	e.input(challenge);
	e.input(&key.serialize());
	e.input(sha256::Hash::hash(request).as_byte_array());
	sha256::Hash::from_engine(e).to_byte_array()
}

/// The tag of a leaf's binding to its owner's mailbox key.
pub const MAILBOX_BINDING_TAG: &[u8] = b"Arca/mailbox-of";

/// What a leaf's owner key signs to have the server re-serve the leaf, and
/// how it was given up, to `mailbox` (`leaf_data`), the key a wallet
/// restored from its mnemonic reads with: `SHA256(T ‖ T ‖ genesis_hash ‖ S ‖
/// owner ‖ mailbox)`, `T = SHA256("Arca/mailbox-of")`. The server's
/// (`server::auth::mailbox_binding_digest`).
pub fn mailbox_binding_digest(chain: &Chain, operator: &XOnlyPublicKey, owner: &XOnlyPublicKey, mailbox: &XOnlyPublicKey) -> [u8; 32] {
	let tag = sha256::Hash::hash(MAILBOX_BINDING_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(&chain.genesis_bytes());
	e.input(&operator.serialize());
	e.input(&owner.serialize());
	e.input(&mailbox.serialize());
	sha256::Hash::from_engine(e).to_byte_array()
}

/// The tag of a request to receive over Lightning.
pub const LIGHTNING_RECEIVE_TAG: &[u8] = b"Arca/lightning-receive";

/// What the key a received leaf is asked under signs to ask for it
/// (`lightning_receive`): `SHA256(T ‖ T ‖ genesis_hash ‖ S ‖ asset ‖ amount ‖
/// payment_hash ‖ owner ‖ owner_nonce ‖ exit_delay_units [‖ landing])`, amount
/// eight bytes, the exit delay two, little-endian, and for an `htlc-3` leaf of
/// a supervised asset its 20-byte landing program, `T =
/// SHA256("Arca/lightning-receive")`. The server's
/// (`server::auth::lightning_receive_digest`).
#[allow(clippy::too_many_arguments)]
pub fn lightning_receive_digest(chain: &Chain, operator: &XOnlyPublicKey, asset: &AssetId, amount: u64, payment_hash: &[u8; 32],
	owner: &XOnlyPublicKey, owner_nonce: &[u8; 32], exit_delay_units: u16, landing: Option<&[u8; 20]>) -> [u8; 32]
{
	let tag = sha256::Hash::hash(LIGHTNING_RECEIVE_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(&chain.genesis_bytes());
	e.input(&operator.serialize());
	e.input(&asset.into_inner().to_byte_array());
	e.input(&amount.to_le_bytes());
	e.input(payment_hash);
	e.input(&owner.serialize());
	e.input(owner_nonce);
	e.input(&exit_delay_units.to_le_bytes());
	if let Some(program) = landing {
		e.input(program);
	}
	sha256::Hash::from_engine(e).to_byte_array()
}

/// An output a participation wants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wanted {
	/// A leaf; for `order-3` (or `order-2`), a resting order, with its terms.
	Leaf {
		asset: AssetId, value: u64, template: Template, owner: XOnlyPublicKey, owner_nonce: [u8; 32], exit_delay: RelativeTime,
		order: Option<arca_covenant::OrderLeafTerms>,
		/// The landing, for a leaf of a supervised asset: `landing-1`'s or
		/// `landing-2`'s, as the template names.
		landing: Option<arca_covenant::Landing>,
		/// `channel-1`'s terms, for a channel leaf.
		channel: Option<arca_covenant::Channel>,
	},
	/// An on-chain output the round pays, hash-locked, and its unlock moves to
	/// `script` with exactly `value` of `asset`.
	Offboard { asset: AssetId, value: u64, script: elements::Script },
}

impl Wanted {
	pub fn json(&self) -> Value {
		match self {
			Wanted::Leaf { asset, value, template, owner, owner_nonce, exit_delay, order, landing, channel } => {
				let mut j = json!({"leaf": {
					"asset": asset.to_string(), "value": value.to_string(), "template": template.to_string(),
					"owner": hex(&owner.serialize()), "owner_nonce": hex(owner_nonce), "exit_delay_units": exit_delay.units(),
				}});
				if let Some(o) = order {
					j["leaf"]["order"] = arca_covenant::record_json::order_terms_json(o);
				}
				if let Some(l) = landing {
					j["leaf"]["landing"] = arca_covenant::record_json::landing_json(l);
				}
				if let Some(c) = channel {
					j["leaf"]["channel"] = arca_covenant::record_json::channel_json(c);
				}
				j
			},
			Wanted::Offboard { asset, value, script } => json!({"offboard": {
				"asset": asset.to_string(), "value": value.to_string(), "script": hex(script.as_bytes()),
			}}),
		}
	}
}

/// The id of a participation of these parts: what each owner giving up a coin
/// signs. The layout is the server's (`server::participations`).
pub fn participation_id(chain: &Chain, operator: &XOnlyPublicKey, inputs: &[LeafId], outputs: &[Wanted],
	fees: &[(AssetId, u64)], not_before: Option<MedianTime>) -> [u8; 32]
{
	let tag = sha256::Hash::hash(PARTICIPATION_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(&chain.genesis_bytes());
	e.input(&operator.serialize());
	e.input(&[inputs.len() as u8]);
	for i in inputs {
		e.input(&i.0);
	}
	e.input(&[outputs.len() as u8]);
	for o in outputs {
		match o {
			Wanted::Leaf { asset, value, template, owner, owner_nonce, exit_delay, order, landing, channel } => {
				e.input(&[0]);
				e.input(&asset.into_inner().to_byte_array());
				e.input(&value.to_le_bytes());
				e.input(&[template.id(), template.version()]);
				e.input(&owner.serialize());
				e.input(owner_nonce);
				e.input(&exit_delay.units().to_le_bytes());
				if let Some(o) = order {
					let mut b = vec![];
					o.encode_to(&mut b);
					e.input(&b);
				}
				if let Some(l) = landing {
					e.input(&l.program);
					e.input(&l.allowance.to_le_bytes());
				}
				if let Some(c) = channel {
					e.input(&c.capacity.to_le_bytes());
					e.input(&c.window.units().to_le_bytes());
				}
			},
			Wanted::Offboard { asset, value, script } => {
				e.input(&[1]);
				e.input(&asset.into_inner().to_byte_array());
				e.input(&value.to_le_bytes());
				e.input(&(script.len() as u16).to_le_bytes());
				e.input(script.as_bytes());
			},
		}
	}
	e.input(&[fees.len() as u8]);
	for (a, v) in fees {
		e.input(&a.into_inner().to_byte_array());
		e.input(&v.to_le_bytes());
	}
	match not_before {
		Some(t) => {
			e.input(&[1]);
			e.input(&t.to_consensus_u32().to_le_bytes());
		},
		None => e.input(&[0]),
	}
	sha256::Hash::from_engine(e).to_byte_array()
}

/// Whether `base` is a server URL the wallet will speak to: `https://`, or
/// `http://` to this machine alone (a loopback address or `localhost`).
/// Plain HTTP across a network lets anyone on the path answer as the
/// operator: change a status, a fee or a tree, or name another operator
/// key when the wallet is created.
pub fn check_server_url(base: &str) -> Result<(), Error> {
	let lower = base.trim().to_ascii_lowercase();
	if lower.starts_with("https://") {
		return Ok(());
	}
	let Some(rest) = lower.strip_prefix("http://") else {
		return Err(Error::Refused(format!("the server URL {:?} is neither https:// nor http://", base)));
	};
	let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
	let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
	let host = if let Some(v6) = authority.strip_prefix('[') {
		v6.split(']').next().unwrap_or("")
	} else {
		authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority)
	};
	let loopback = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
	if loopback {
		return Ok(());
	}
	Err(Error::Refused(format!("the server URL {} is plain http to {}, which is not this machine: anyone on the path could answer \
		as the operator; use https://", base, host)))
}

/// The codes with which the server refuses a request outright, with a 4xx
/// status: the request was not taken. A busy server's `rate_limited`, and
/// `busy`, `not_synced`, `signer_unavailable`, `signer_replaced` and `internal`
/// (5xx), are not among them: the request may be taken later, or may have
/// been.
///
/// They are the server's codes (`server::api::REFUSAL_CODES`) answered with a
/// 4xx, but `rate_limited`: a request to slow down is sent again later. A
/// test compares the two lists.
pub const REFUSALS: &[&str] = &[
	"bad_attestation", "bad_forfeit", "bad_signature", "board_exists", "board_not_final", "board_output", "channel_state", "conflict",
	"declined", "delegated", "depth_limit", "double_spend", "fee", "forfeit_set", "frozen", "hash_reused", "htlc", "in_round", "in_use", "invalid_coin", "invalid_leaf", "invalid_record", "invalid_transaction", "invoice",
	"key_reused", "lapsed", "leaf_set", "lock", "malformed", "margin", "merge", "no_lightning", "no_lowest_node", "nonce_unknown", "nonce_used", "not_accepted",
	"not_an_order", "not_declined", "not_in_round", "not_live", "not_on_node", "not_participating", "not_withdrawable", "on_chain", "open_reassignment", "operator_key", "order", "order_expiring",
	"order_moved", "order_not_final", "order_spent", "order_taken", "out_of_bounds", "owed_claimed", "owed_withdrawn", "planned",
	"receive_cap", "release_early", "request_lapsed", "request_too_large", "round_not_final", "salt", "script_reused", "template",
	"unauthenticated", "unbalanced",
	"unknown_batch", "unknown_board", "unknown_fill", "unknown_leaf", "unknown_lock", "unknown_order", "unknown_participation", "unknown_payment", "unknown_plan", "value", "vesting", "wrong_chain",
	"wrong_operator", "wrong_round",
];

/// How long the wallet waits before it sends again a request the server
/// answered `busy`: the server's `Retry-After` for it. A build without the
/// `arca` feature (the browser's) sends it again at once, as it cannot wait
/// without blocking its page.
pub const BUSY_RETRY: std::time::Duration = std::time::Duration::from_secs(2);

/// Whether `text`, a server's answer, is its `busy` refusal.
fn is_busy(text: &str) -> bool {
	serde_json::from_str::<Value>(text).is_ok_and(|v| v["error"]["code"] == "busy")
}

/// The most bindings one `bind_mailbox` takes: the server's bound.
pub const MAX_BINDINGS: usize = 64;

/// The most leaves one `leaf_data` page holds: the server's bound.
pub const LEAF_PAGE: u32 = 100;

/// The most pages of `leaf_data` one restore reads: a hundred thousand
/// leaves. A server that names pages without end is read no further.
pub const LEAF_DATA_PAGES: usize = 1_000;

/// The most pages of a mailbox one read takes, for each key it reads: ten
/// thousand messages. The rest is read by the next.
pub const MAILBOX_PAGES: usize = 100;

/// The bytes one key of a `mailbox_reads` takes in its request, at most (its
/// key, cursor and proof, about 230): how many fit a server's request size.
pub const MAILBOX_READ_BYTES: u64 = 256;

/// The most items one batched read names (`trees`, `participation_statuses`):
/// the server's bound, which `info.batched_reads` publishes.
pub const MAX_BATCHED_READS: usize = 64;

/// How long an operator's answer that it takes no batched read of a kind
/// stands (a 404, as a server that predates them answers, or another refusal
/// of the request as a whole): its items are asked one at a time until then,
/// and a batch is tried again after, as the node client tries batches again
/// ([`super::chain::BATCH_AGAIN_AFTER`]).
pub const BATCHED_AGAIN_AFTER: std::time::Duration = std::time::Duration::from_secs(600);

/// The status the server answers refusal `code` with
/// (`server::http::status_of`): what an item's refusal in a batched read's
/// answer, which carries its code and sentence alone, would have come with
/// had the item been asked alone. A test compares the two.
pub fn refusal_status(code: &str) -> i32 {
	match code {
		"malformed" | "invalid_record" | "invalid_transaction" => 400,
		"unauthenticated" => 401,
		"policy" => 403,
		"unknown_leaf" | "unknown_board" | "unknown_participation" | "unknown_batch" | "unknown_payment" | "unknown_plan" | "unknown_order"
			| "unknown_fill" | "unknown_lock" => 404,
		"owed_claimed" | "owed_withdrawn" | "double_spend" | "in_use" | "nonce_used" | "key_reused" | "script_reused" | "salt" | "board_exists"
			| "merge" | "receive_cap" | "order_taken" | "order_moved" | "planned" | "conflict" | "hash_reused" | "frozen" | "in_round"
			| "not_withdrawable" | "not_declined" => 409,
		"request_too_large" => 413,
		"rate_limited" => 429,
		"internal" => 500,
		"policy_unavailable" | "busy" | "signer_unavailable" | "not_synced" | "signer_replaced" | "rate_stale" | "lightning_unavailable" => 503,
		_ => 422,
	}
}

/// A batched read, and the call it batches: the request lists its items
/// under `list`, and the answer what the call alone (`single`) answers for
/// each under `answers`, in the order asked.
struct Batched {
	call: &'static str,
	single: &'static str,
	list: &'static str,
	answers: &'static str,
}

const TREES: Batched = Batched { call: "trees", single: "tree", list: "batches", answers: "trees" };

const STATUSES: Batched = Batched { call: "participation_statuses", single: "participation_status", list: "ids", answers: "statuses" };

/// How long an answer of the server's `info` serves the calls after it: a
/// burst of commands (a quote runs several, each reading the server's terms)
/// asks once, so a wallet on a slow or far link pays one round trip, not one a
/// command. The server checks its own terms again on every request that acts.
pub const INFO_FOR: std::time::Duration = std::time::Duration::from_secs(5);

/// The server, at its base URL.
#[derive(Debug, Clone)]
pub struct ServerClient {
	base: String,
	timeout: u64,
	info: std::sync::Arc<std::sync::Mutex<Option<(web_time::Instant, Value)>>>,
	/// Why no request is sent now ([`Self::stop`]), while none is.
	stopped: std::sync::Arc<std::sync::Mutex<Option<String>>>,
	/// When the operator last answered that it takes no batched read of a
	/// kind, by call: until [`BATCHED_AGAIN_AFTER`] has passed, its items are
	/// asked alone.
	unbatched: std::sync::Arc<std::sync::Mutex<BTreeMap<&'static str, web_time::Instant>>>,
}

impl ServerClient {
	/// The server at `base`, which must be `https://`, or `http://` to this
	/// machine ([`check_server_url`]).
	pub fn new(base: &str) -> Result<ServerClient, Error> {
		check_server_url(base)?;
		// rustls picks no crypto provider by itself when the build enables
		// more than one; one already installed is kept.
		#[cfg(feature = "arca")]
		let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
		Ok(ServerClient { base: base.trim_end_matches('/').to_string(), timeout: 60, info: Default::default(), stopped: Default::default(),
			unbatched: Default::default() })
	}

	pub fn base(&self) -> &str {
		&self.base
	}

	/// The server's answer to `call`. Only a 4xx carrying one of the
	/// server's refusal codes ([`REFUSALS`]) is a refusal, [`Error::Server`]:
	/// the request was not taken, and nothing it asked for was done. Anything
	/// else (no answer, a timeout, a 5xx, a gateway's page, a code the wallet
	/// does not know, a request to slow down) says nothing of what the server
	/// did, and is [`Error::Unreachable`]: a request that changes something
	/// stays standing, to be posted again byte for byte.
	fn answer(call: &str, r: Result<(i32, String), String>) -> Result<Value, Error> {
		let (status, text) = r.map_err(|e| Error::Unreachable(format!("{}: {}", call, e)))?;
		let json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
		if status == 200 {
			return Ok(json);
		}
		let code = json["error"]["code"].as_str().unwrap_or("").to_string();
		let message = json["error"]["message"].as_str().map(|s| s.to_string()).unwrap_or_else(|| text.to_string());
		if (400..500).contains(&status) && REFUSALS.contains(&code.as_str()) {
			return Err(Error::Server { call: call.to_string(), status, code, message });
		}
		Err(Error::Unreachable(format!("{}: the server answered {} {}: {}", call, status, code, message)))
	}

	/// The status and text of one request, over `minreq`.
	#[cfg(feature = "arca")]
	fn send(&self, _method: &str, call: &str, body: Option<&Value>) -> Result<(i32, String), String> {
		let url = format!("{}/v1/{}", self.base, call);
		let request = match body {
			None => minreq::get(url),
			Some(b) => minreq::post(url).with_header("Content-Type", "application/json").with_body(b.to_string()),
		};
		// The operator may broadcast on a request: the chain is looked at again.
		let t = web_time::Instant::now();
		let r = request.with_timeout(self.timeout).send().map_err(|e| e.to_string());
		super::chain::operator_call(call, t.elapsed());
		super::chain::gap();
		let r = r?;
		Ok((i32::from(r.status_code), r.as_str().unwrap_or("").to_string()))
	}

	/// The status and text of one request, through the transport the program
	/// registered (`sequentia_ext::platform`).
	#[cfg(not(feature = "arca"))]
	fn send(&self, method: &str, call: &str, body: Option<&Value>) -> Result<(i32, String), String> {
		let url = format!("{}/v1/{}", self.base, call);
		let text = body.map(|b| b.to_string());
		let request = sequentia_ext::platform::Request {
			method,
			url: &url,
			headers: if text.is_some() { vec![("Content-Type", "application/json".into())] } else { vec![] },
			body: text.as_deref(),
			timeout_secs: self.timeout,
		};
		// The operator may broadcast on a request: the chain is looked at again.
		let t = web_time::Instant::now();
		let r = sequentia_ext::platform::http(&request);
		super::chain::operator_call(call, t.elapsed());
		super::chain::gap();
		let r = r?;
		Ok((r.status, r.body))
	}

	pub fn get(&self, call: &str) -> Result<Value, Error> {
		Self::answer(call, self.asked("GET", call, None))
	}

	pub fn post(&self, call: &str, body: &Value) -> Result<Value, Error> {
		Self::answer(call, self.asked("POST", call, Some(body)))
	}

	/// [`Self::send`], unless the client is stopped ([`Self::stop`]): then
	/// nothing is sent, and the call fails as one the server did not answer.
	/// A request the server answers `busy` (503: every database connection
	/// was in use for the whole of its wait) is sent once more, after
	/// [`BUSY_RETRY`]; a second `busy` is the answer, which says in words
	/// that the server is busy. Sending it again is safe as sending any
	/// request again is: one the server may or may not have taken stays
	/// standing, to be posted again byte for byte.
	fn asked(&self, method: &str, call: &str, body: Option<&Value>) -> Result<(i32, String), String> {
		if let Some(why) = self.stopped.lock().expect("the stop").as_ref() {
			return Err(why.clone());
		}
		let first = self.send(method, call, body);
		if !matches!(&first, Ok((503, text)) if is_busy(text)) {
			return first;
		}
		#[cfg(feature = "arca")]
		std::thread::sleep(BUSY_RETRY);
		self.send(method, call, body)
	}

	/// Sends no request from now on, each call failing with `why` as one
	/// the server did not answer ([`Error::Unreachable`]), until
	/// [`Self::resume`]: for a `sync` whose witness of the operator's
	/// signer's record failed while it ran, which asks the operator nothing
	/// more, and hands it nothing, until its next pass.
	pub fn stop(&self, why: &str) {
		*self.stopped.lock().expect("the stop") = Some(why.to_string());
	}

	/// Sends requests again.
	pub fn resume(&self) {
		*self.stopped.lock().expect("the stop") = None;
	}

	/// Forgets the `info` kept, so the next call reads it again: before a
	/// command that takes a coin, signs or broadcasts, which checks the
	/// operator's key and terms as the server shows them now.
	pub fn forget_info(&self) {
		*self.info.lock().expect("the info memo") = None;
	}

	/// The memoized `info` if it is still within [`INFO_FOR`], without
	/// contacting the server.
	pub fn cached_info(&self) -> Option<Value> {
		let guard = self.info.lock().expect("the info memo");
		guard.as_ref().and_then(|(at, v)| (at.elapsed() < INFO_FOR).then(|| v.clone()))
	}

	/// The server's `info`, read again once [`INFO_FOR`] has passed.
	pub fn info(&self) -> Result<Value, Error> {
		if let Some(v) = self.cached_info() {
			return Ok(v);
		}
		let v = self.get("info")?;
		*self.info.lock().expect("the info memo") = Some((web_time::Instant::now(), v.clone()));
		Ok(v)
	}

	pub fn operator_nonce(&self) -> Result<[u8; 32], Error> {
		let v = self.post("operator_nonce", &json!({}))?;
		unhex32(v["operator_nonce"].as_str().unwrap_or(""))
	}

	/// A proof of `key` for `call`, asking `request`.
	pub fn auth(&self, call: &str, key: &Keypair, chain: &Chain, request: &[u8]) -> Result<Value, Error> {
		let v = self.post("challenge", &json!({}))?;
		let challenge = unhex32(v["challenge"].as_str().unwrap_or(""))?;
		let xonly = key.x_only_public_key().0;
		let sig = sign_digest(key, &auth_digest(chain, call, &challenge, &xonly, request), &random32());
		Ok(json!({"key": hex(&xonly.serialize()), "challenge": hex(&challenge), "signature": hex(sig.as_ref())}))
	}

	/// Hands the server the heads of its signer's record the wallet holds
	/// (`{"entry", "hash", "signature"}` each) with a fresh `nonce`, and gets
	/// back the running hash the record holds at each entry and its latest
	/// entry, each signed by the signer, the record's end signed with the
	/// nonce, and whether the signer is stopped, with its proof.
	pub fn witness(&self, heads: &[Value], nonce: &[u8; 32]) -> Result<Value, Error> {
		self.post("witness", &json!({"heads": heads, "nonce": hex(nonce)}))
	}

	/// The messages in `key`'s mailbox after `after`: coin records, and the
	/// notices of coins pending and withdrawn.
	pub fn mailbox_read(&self, key: &Keypair, chain: &Chain, after: i64, limit: u32) -> Result<Value, Error> {
		let auth = self.auth("mailbox_read", key, chain, &mailbox_read_request(after.max(0) as u64, limit))?;
		self.post("mailbox_read", &json!({"auth": auth, "after": after.to_string(), "limit": limit, "notices": true}))
	}

	/// A challenge of the server's, and the seconds it is taken for.
	pub fn challenge(&self) -> Result<([u8; 32], u64), Error> {
		let v = self.post("challenge", &json!({}))?;
		Ok((unhex32(v["challenge"].as_str().unwrap_or(""))?, v["expires_in_seconds"].as_u64().unwrap_or(0)))
	}

	/// The mailboxes of several keys at once (`mailbox_reads`), each after
	/// its own cursor, up to `limit` messages each, all under `challenge`:
	/// each key signs the proof a `mailbox_read` of it would carry. Answers
	/// the messages of each key the server read, by its place in `reads`; a
	/// key it left out was not read.
	pub fn mailbox_reads(&self, reads: &[(&Keypair, i64)], chain: &Chain, challenge: &[u8; 32], limit: u32)
		-> Result<Vec<(usize, Vec<Value>)>, Error>
	{
		let entries: Vec<Value> = reads.iter().map(|(key, after)| {
			let (xonly, after) = (key.x_only_public_key().0, (*after).max(0));
			let request = mailbox_read_request(after as u64, limit);
			let sig = sign_digest(key, &auth_digest(chain, "mailbox_read", challenge, &xonly, &request), &random32());
			json!({"key": hex(&xonly.serialize()), "after": after.to_string(), "signature": hex(sig.as_ref())})
		}).collect();
		let v = self.post("mailbox_reads", &json!({"challenge": hex(challenge), "limit": limit, "notices": true, "reads": entries}))?;
		let mut out = vec![];
		for m in v["mailboxes"].as_array().cloned().unwrap_or_default() {
			// Only a key the wallet asked for, once.
			let Some(i) = entries.iter().position(|e| e["key"] == m["key"]) else { continue };
			if out.iter().any(|(j, _)| *j == i) {
				continue;
			}
			out.push((i, m["messages"].as_array().cloned().unwrap_or_default()));
		}
		Ok(out)
	}

	/// A read past the settled cursor `since` (`"0"`, or the `next` such a
	/// read answered) of the leaves the server serves to `key`, up to
	/// `limit`, in the order of the transactions that made them and only
	/// those no running one can still add behind; with the state of each coin
	/// of `held`, the whole entry of those given up for good and of the
	/// leaves `ids` (`asked`), and the payments into the tree asked under the
	/// key (`receives`). Only to an operator whose `info.leaf_data` says it
	/// reads them.
	pub fn leaf_data_since(&self, key: &Keypair, chain: &Chain, since: &str, limit: u32, held: &[[u8; 32]], ids: &[[u8; 32]])
		-> Result<Value, Error>
	{
		let auth = self.auth("leaf_data", key, chain, &leaf_since_request(since, limit, held, ids))?;
		let held: Vec<String> = held.iter().map(|h| hex(h)).collect();
		let ids: Vec<String> = ids.iter().map(|h| hex(h)).collect();
		self.post("leaf_data", &json!({"auth": auth, "since": since, "limit": limit, "held": held, "leaf_ids": ids}))
	}

	/// The published trees of `batches` (round txid and output), each asked
	/// once and answered as `tree` answers it alone: up to
	/// [`MAX_BATCHED_READS`] in one request (`trees`) where the operator
	/// takes it ([`Self::batched`]). An entry of a batch that is the tree of
	/// another batch than the one asked in its place is not taken: that one
	/// is asked alone. Whether a tree holds is the caller's to check, as for
	/// one asked alone.
	pub fn trees(&self, batches: &[(String, u32)]) -> BTreeMap<(String, u32), Result<Value, Error>> {
		let named = |(t, v): &(String, u32)| json!({"txid": t, "vout": v});
		self.batched(&TREES, batches, named, named, |e, (t, v)| e["round_txid"].as_str() == Some(t.as_str())
			&& e["batch_vout"].as_u64() == Some(u64::from(*v)))
	}

	/// How each participation of `ids` stands, each asked once and answered
	/// as `participation_status` answers it alone: up to
	/// [`MAX_BATCHED_READS`] in one request (`participation_statuses`) where
	/// the operator takes it ([`Self::batched`]). An entry of a batch that is
	/// the status of another participation than the one asked in its place is
	/// not taken: that one is asked alone. Whether a status holds is the
	/// caller's to check, as for one asked alone.
	pub fn participation_statuses(&self, ids: &[String]) -> BTreeMap<String, Result<Value, Error>> {
		self.batched(&STATUSES, ids, |id| json!(id), |id| json!({"participation_id": id}),
			|e, id| e["participation_id"].as_str() == Some(id.as_str()))
	}

	/// Each distinct item of `items` read by the batched read `b`, each
	/// entry of a request `entry` of its item, in parts of at most the
	/// server's bound ([`Self::batched_most`]); answered as the call alone
	/// answers it, with the request `alone`. An item's refusal in a batch's
	/// answer is its answer ([`Self::entry_answer`]); an entry that does not
	/// name its item (`names`) is not taken. An answer that holds fewer
	/// entries than asked (the server's bound on bytes ran out, or its read
	/// budget paid for fewer items) has the rest asked in the next request.
	///
	/// An operator that answers a request with anything but such a list asks
	/// nothing of it in a batch: a 404 (a server that predates the call) or
	/// another refusal of the request as a whole has every item asked alone
	/// from then on, until [`BATCHED_AGAIN_AFTER`] has passed; an answer that
	/// says nothing of batches (no answer, a 5xx, a rate limit, an answer
	/// that is not the list) has that part's items asked alone, and the next
	/// part tried as a batch. So an item is never left unasked for a batch
	/// that failed.
	fn batched<K: Ord + Clone>(&self, b: &Batched, items: &[K], entry: impl Fn(&K) -> Value, alone: impl Fn(&K) -> Value,
		names: impl Fn(&Value, &K) -> bool) -> BTreeMap<K, Result<Value, Error>>
	{
		let mut seen = BTreeSet::new();
		let distinct: Vec<&K> = items.iter().filter(|k| seen.insert(*k)).collect();
		let mut out: BTreeMap<K, Result<Value, Error>> = BTreeMap::new();
		let most = self.batched_most();
		let mut next = 0;
		while next < distinct.len() && self.takes_batched(b.call) {
			let asked = &distinct[next..(next + most).min(distinct.len())];
			let body = json!({ b.list: asked.iter().map(|k| entry(k)).collect::<Vec<_>>() });
			match self.asked("POST", b.call, Some(&body)) {
				Ok((200, text)) => {
					let entries = serde_json::from_str::<Value>(&text).ok().and_then(|mut v| v.get_mut(b.answers).map(Value::take))
						.and_then(|v| match v { Value::Array(a) => Some(a), _ => None })
						.filter(|a| !a.is_empty() && a.len() <= asked.len());
					if let Some(entries) = entries {
						next += entries.len();
						for (k, e) in asked.iter().zip(entries) {
							let got = if e.get("error").is_some() {
								Self::entry_answer(b.single, &e)
							} else if names(&e, k) {
								Ok(e)
							} else {
								self.post(b.single, &alone(k))
							};
							out.insert((*k).clone(), got);
						}
						continue;
					}
				},
				Ok((status, _)) if !super::chain::transient_status(status) => {
					self.unbatched.lock().expect("the batched reads").insert(b.call, web_time::Instant::now());
					break;
				},
				_ => {},
			}
			for k in asked {
				out.insert((*k).clone(), self.post(b.single, &alone(k)));
			}
			next += asked.len();
		}
		for k in &distinct[next..] {
			out.insert((*k).clone(), self.post(b.single, &alone(k)));
		}
		out
	}

	/// An item's refusal in a batched read's answer (`{"error": …}`), as the
	/// call alone (`single`) comes back with it ([`Self::answer`]): a
	/// refusal ([`Error::Server`]) with the status the server answers its
	/// code with alone ([`refusal_status`]), or for a code that is none,
	/// [`Error::Unreachable`].
	fn entry_answer(single: &str, e: &Value) -> Result<Value, Error> {
		let code = e["error"]["code"].as_str().unwrap_or("");
		Self::answer(single, Ok((refusal_status(code), e.to_string())))
	}

	/// The most items one batched read names: the server's bound where the
	/// `info` kept names one, at most [`MAX_BATCHED_READS`].
	fn batched_most(&self) -> usize {
		self.cached_info().and_then(|i| i["batched_reads"].as_u64()).filter(|n| *n > 0)
			.map_or(MAX_BATCHED_READS, |n| usize::try_from(n).unwrap_or(MAX_BATCHED_READS).min(MAX_BATCHED_READS))
	}

	/// Whether `call` is asked as a batch now: unless the operator answered
	/// that it takes none within [`BATCHED_AGAIN_AFTER`].
	fn takes_batched(&self, call: &'static str) -> bool {
		let mut m = self.unbatched.lock().expect("the batched reads");
		match m.get(call) {
			Some(at) if at.elapsed() < BATCHED_AGAIN_AFTER => false,
			Some(_) => {
				m.remove(call);
				true
			},
			None => true,
		}
	}

	/// A page of the leaves the server serves to `key`, after cursor `after`,
	/// up to `limit`: those it owns, those whose owner keys bound them to it,
	/// and the transfer outputs posted to it; `next` names the cursor to read
	/// on from.
	pub fn leaf_data(&self, key: &Keypair, chain: &Chain, after: i64, limit: u32) -> Result<Value, Error> {
		let auth = self.auth("leaf_data", key, chain, &mailbox_read_request(after.max(0) as u64, limit))?;
		self.post("leaf_data", &json!({"auth": auth, "after": after.max(0).to_string(), "limit": limit}))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A server on this machine that answers each of `answers` (status and
	/// body) to one request in turn; the number of requests it read.
	#[cfg(feature = "arca")]
	fn answering(answers: Vec<(u16, &'static str)>) -> (String, std::thread::JoinHandle<usize>) {
		use std::io::{Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
		let base = format!("http://{}", listener.local_addr().expect("its address"));
		let handle = std::thread::spawn(move || {
			let mut n = 0;
			for (status, body) in answers {
				let Ok((mut stream, _)) = listener.accept() else { break };
				let mut buf = [0u8; 4096];
				let _ = stream.read(&mut buf);
				n += 1;
				let reason = if status == 200 { "OK" } else { "Service Unavailable" };
				let _ = write!(stream, "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nRetry-After: 2\r\n\
					Connection: close\r\n\r\n{}", status, reason, body.len(), body);
			}
			n
		});
		(base, handle)
	}

	#[cfg(feature = "arca")]
	const BUSY: &str = r#"{"error":{"code":"busy","message":"the server is busy: no database connection came free within 10s; try again in a moment"}}"#;

	#[cfg(feature = "arca")]
	#[test]
	fn a_busy_answer_is_asked_again_once() {
		let (base, server) = answering(vec![(503, BUSY), (200, r#"{"ok":true}"#)]);
		let client = ServerClient::new(&base).unwrap();
		let t = web_time::Instant::now();
		let v = client.get("info").expect("the second answer");
		assert_eq!(v["ok"], true);
		assert!(t.elapsed() >= BUSY_RETRY, "asked again after the wait");
		assert_eq!(server.join().unwrap(), 2);

		let (base, server) = answering(vec![(503, BUSY), (503, BUSY), (200, r#"{"ok":true}"#)]);
		let client = ServerClient::new(&base).unwrap();
		match client.post("store", &json!({})) {
			Err(Error::Unreachable(m)) => assert!(m.contains("503 busy") && m.contains("the server is busy"), "{}", m),
			other => panic!("a second busy is the answer: {:?}", other),
		}
		// The third answer is never asked for: unblock the server's accept.
		let _ = std::net::TcpStream::connect(base.trim_start_matches("http://"));
		assert_eq!(server.join().unwrap(), 3, "two requests and the unblocking connection");

		let (base, server) = answering(vec![(503, r#"{"error":{"code":"internal","message":"x"}}"#)]);
		let client = ServerClient::new(&base).unwrap();
		assert!(matches!(client.get("info"), Err(Error::Unreachable(_))), "another 503 is not asked again");
		assert_eq!(server.join().unwrap(), 1);
	}

	/// The requests a server on this machine read: the call and the body of
	/// each, in order.
	#[cfg(feature = "arca")]
	type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>;

	/// A server on this machine that answers every request with `f` (its
	/// status and body), with the requests it read.
	#[cfg(feature = "arca")]
	fn serving(f: impl Fn(&str, &Value) -> (u16, String) + Send + 'static) -> (String, Seen) {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
		let base = format!("http://{}", listener.local_addr().expect("its address"));
		let seen: Seen = Default::default();
		let kept = seen.clone();
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().expect("the stream"));
				let (mut length, mut path) = (0usize, String::new());
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
					}
					if path.is_empty() {
						path = line.split_whitespace().nth(1).unwrap_or("").to_string();
					}
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						length = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; length];
				if reader.read_exact(&mut body).is_err() {
					continue;
				}
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let call = path.trim_start_matches("/v1/").to_string();
				kept.lock().unwrap().push((call.clone(), req.clone()));
				let (status, text) = f(&call, &req);
				let _ = write!(stream, "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, text.len(), text);
			}
		});
		(base, seen)
	}

	/// A round's txid for tests: `i`'s bytes.
	#[cfg(feature = "arca")]
	fn round(i: usize) -> String {
		format!("{:064x}", i + 1)
	}

	/// The round whose batch 1 a fake operator fails on ([`one_answer`]).
	#[cfg(feature = "arca")]
	const FAULT: usize = 13_000;

	/// What a fake operator answers for one tree, or one participation, as
	/// the server answers each alone: the round `round(i)` has its batches at
	/// outputs 0 and 1, and is refused `unknown_batch` past `known` rounds;
	/// an id past `known` is refused `unknown_participation`; batch 1 of
	/// round [`FAULT`] is the server's own fault (`internal`).
	#[cfg(feature = "arca")]
	fn one_answer(known: usize, call: &str, item: &Value) -> (u16, Value) {
		let refused = |status: u16, code: &str, message: String| (status, json!({"error": {"code": code, "message": message}}));
		match call {
			"tree" => {
				let (t, v) = (item["txid"].as_str().unwrap_or(""), item["vout"].as_u64().unwrap_or(0));
				let i = (0..known).find(|i| round(*i) == t);
				match i {
					_ if t == round(FAULT) && v == 1 => refused(500, "internal", "the batch's own tree does not build".into()),
					Some(i) if v < 2 => (200, json!({"round_txid": t, "batch_vout": v, "leaves": [i]})),
					_ => refused(404, "unknown_batch", format!("no batch is paid by {}:{}", t, v)),
				}
			},
			"participation_status" => {
				let id = item["participation_id"].as_str().unwrap_or("");
				match (0..known).find(|i| round(*i) == id) {
					Some(i) => (200, json!({"participation_id": id, "state": "released", "attempt": i})),
					None => refused(404, "unknown_participation", format!("no participation {} is known", id)),
				}
			},
			_ => (404, json!(null)),
		}
	}

	/// A fake operator: the calls alone as [`one_answer`] answers them, and,
	/// with `batched`, the batched reads as the server answers them (each
	/// entry the call alone's answer, an item's refusal in its place, more
	/// than 64 refused, a 5xx for one item refusing the whole request);
	/// without, a 404 with no body, as a server that predates them answers.
	#[cfg(feature = "arca")]
	fn operator(known: usize, batched: bool) -> impl Fn(&str, &Value) -> (u16, String) + Send + 'static {
		move |call, req| {
			let (single, list, answers) = match call {
				"trees" => ("tree", "batches", "trees"),
				"participation_statuses" => ("participation_status", "ids", "statuses"),
				_ => {
					let (status, v) = one_answer(known, call, req);
					return (status, v.to_string());
				},
			};
			if !batched {
				return (404, String::new());
			}
			let items = req[list].as_array().cloned().unwrap_or_default();
			if items.len() > MAX_BATCHED_READS {
				return (400, json!({"error": {"code": "malformed", "message": "more than 64"}}).to_string());
			}
			let mut entries = vec![];
			for item in items {
				let alone = if single == "tree" { item } else { json!({"participation_id": item}) };
				let (status, v) = one_answer(known, single, &alone);
				if status >= 500 {
					return (status, v.to_string());
				}
				entries.push(v);
			}
			(200, json!({ answers: entries }).to_string())
		}
	}

	#[cfg(feature = "arca")]
	fn calls(seen: &Seen, call: &str) -> Vec<Value> {
		seen.lock().unwrap().iter().filter(|(c, _)| c == call).map(|(_, b)| b.clone()).collect()
	}

	/// The trees of 150 rounds, each named up to three times, and the
	/// statuses of 130 participations, each named twice: each distinct item
	/// asked once, in ⌈N / 64⌉ requests of at most 64 items, none named twice
	/// in one or across them, none asked alone; each answered as the call
	/// alone answers it, an unknown item refused in its own place alone.
	#[cfg(feature = "arca")]
	#[test]
	fn batched_reads_ask_each_item_once_in_requests_of_at_most_64() {
		let _serial = super::super::chain::gap_serial();
		let (base, seen) = serving(operator(150, true));
		let client = ServerClient::new(&base).unwrap();
		for n in [1usize, 64, 65, 150] {
			seen.lock().unwrap().clear();
			let mut asked: Vec<(String, u32)> = (0..n).map(|i| (round(i), (i % 2) as u32)).collect();
			asked.extend((0..n).step_by(3).map(|i| (round(i), (i % 2) as u32)));
			asked.extend((0..n).step_by(5).map(|i| (round(i), (i % 2) as u32)));
			asked.push((round(10_000), 0));
			let got = client.trees(&asked);
			let requests = calls(&seen, "trees");
			assert_eq!(requests.len(), (n + 1).div_ceil(64), "{} distinct trees and one unknown: {:?}", n + 1, requests.len());
			assert!(calls(&seen, "tree").is_empty(), "none asked alone");
			let mut named = BTreeSet::new();
			for r in &requests {
				let batches = r["batches"].as_array().unwrap();
				assert!(batches.len() <= MAX_BATCHED_READS);
				for b in batches {
					assert!(named.insert((b["txid"].as_str().unwrap().to_string(), b["vout"].as_u64().unwrap())), "{} named twice", b);
				}
			}
			assert_eq!(named.len(), n + 1);
			assert_eq!(got.len(), n + 1, "an answer for each distinct tree");
			for i in 0..n {
				let t = got[&(round(i), (i % 2) as u32)].as_ref().expect("a tree the operator publishes");
				assert_eq!((t["round_txid"].as_str(), t["batch_vout"].as_u64(), t["leaves"][0].as_u64()),
					(Some(round(i).as_str()), Some((i % 2) as u64), Some(i as u64)));
			}
			match &got[&(round(10_000), 0)] {
				Err(Error::Server { call, status, code, .. }) => assert_eq!((call.as_str(), *status, code.as_str()), ("tree", 404, "unknown_batch")),
				other => panic!("the unknown tree is refused alone: {:?}", other),
			}
		}

		seen.lock().unwrap().clear();
		let mut ids: Vec<String> = (0..130).map(round).collect();
		ids.extend((0..130).rev().map(round));
		ids.insert(40, round(999));
		let got = client.participation_statuses(&ids);
		let requests = calls(&seen, "participation_statuses");
		assert_eq!(requests.len(), 3, "131 distinct ids in three requests");
		assert!(calls(&seen, "participation_status").is_empty(), "none asked alone");
		let mut named = BTreeSet::new();
		for r in &requests {
			for id in r["ids"].as_array().unwrap() {
				assert!(named.insert(id.as_str().unwrap().to_string()), "{} named twice", id);
			}
		}
		assert_eq!(got.len(), 131);
		for i in 0..130 {
			assert_eq!(got[&round(i)].as_ref().unwrap()["attempt"], json!(i), "each status in its own place");
		}
		assert!(matches!(&got[&round(999)], Err(Error::Server { code, status: 404, .. }) if code == "unknown_participation"));
	}

	/// An item the operator refuses in a batch fails alone, with the very
	/// error the call alone comes back with: a refusal for a code it refuses
	/// with, and for its own fault (a 5xx, which refuses the whole request)
	/// that request's items asked alone, so that the fault fails its own item
	/// alone and says what the call alone says.
	#[cfg(feature = "arca")]
	#[test]
	fn an_item_refused_in_a_batch_fails_alone_as_it_does_alone() {
		let _serial = super::super::chain::gap_serial();
		let (base, seen) = serving(operator(20, true));
		let client = ServerClient::new(&base).unwrap();
		let asked: Vec<(String, u32)> = vec![(round(3), 0), (round(3), 5), (round(4), 1), (round(40), 0), ("zz".into(), 0)];
		let got = client.trees(&asked);
		assert_eq!(calls(&seen, "trees").len(), 1);
		assert!(calls(&seen, "tree").is_empty());
		for (t, v) in &asked {
			let alone = client.post("tree", &json!({"txid": t, "vout": v}));
			match (&got[&(t.clone(), *v)], &alone) {
				(Ok(a), Ok(b)) => assert_eq!(a, b, "{}:{}", t, v),
				(Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string(), "{}:{}", t, v),
				(a, b) => panic!("{}:{}: {:?} in the batch, {:?} alone", t, v, a, b),
			}
		}
		assert!(got[&(round(3), 0)].is_ok() && got[&(round(4), 1)].is_ok(), "the others are answered");
		assert!(matches!(&got[&(round(3), 5)], Err(Error::Server { status: 404, .. })));

		// The server's own fault for one tree refuses its request: that
		// request's trees are asked alone, and the fault fails its own alone.
		seen.lock().unwrap().clear();
		let asked: Vec<(String, u32)> = vec![(round(12), 0), (round(FAULT), 1), (round(14), 0)];
		let got = client.trees(&asked);
		assert_eq!(calls(&seen, "trees").len(), 1);
		assert_eq!(calls(&seen, "tree").len(), 3, "each asked alone after the fault");
		assert!(matches!(&got[&(round(FAULT), 1)], Err(Error::Unreachable(m)) if m.contains("500 internal")), "{:?}", got[&(round(FAULT), 1)]);
		assert!(got[&(round(12), 0)].is_ok() && got[&(round(14), 0)].is_ok());
		// A fault says nothing of batches: the next is asked as one.
		seen.lock().unwrap().clear();
		let _ = client.trees(&[(round(1), 0), (round(2), 0)]);
		assert_eq!((calls(&seen, "trees").len(), calls(&seen, "tree").len()), (1, 0));

		// An item's refusal in a batch, by its code, comes back as the call
		// alone comes back with it, whatever the code.
		for code in ["unknown_batch", "malformed", "internal", "busy", "rate_limited", "a_code_nobody_knows"] {
			let entry = json!({"error": {"code": code, "message": "m"}});
			let in_batch = ServerClient::entry_answer("tree", &entry).unwrap_err();
			let alone = ServerClient::answer("tree", Ok((refusal_status(code), entry.to_string()))).unwrap_err();
			assert_eq!(in_batch.to_string(), alone.to_string());
			assert_eq!(matches!(in_batch, Error::Server { .. }), REFUSALS.contains(&code), "{}", code);
		}
	}

	/// An operator that predates the batched reads answers them 404 (or
	/// 405): every item is asked alone, as before, and answered as before;
	/// the wallet asks it no batch again until [`BATCHED_AGAIN_AFTER`] has
	/// passed, and then tries one again.
	#[cfg(feature = "arca")]
	#[test]
	fn an_operator_without_the_batched_reads_is_asked_alone_and_tried_again_after_a_while() {
		let _serial = super::super::chain::gap_serial();
		let (old, seen_old) = serving(operator(70, false));
		let (new, _) = serving(operator(70, true));
		let (client, reference) = (ServerClient::new(&old).unwrap(), ServerClient::new(&new).unwrap());
		let trees: Vec<(String, u32)> = (0..70).map(|i| (round(i), 0)).chain([(round(80), 0)]).collect();
		let ids: Vec<String> = (0..70).map(round).chain([round(80)]).collect();
		let (got, want) = (client.trees(&trees), reference.trees(&trees));
		assert_eq!(calls(&seen_old, "trees").len(), 1, "one batch, answered 404");
		assert_eq!(calls(&seen_old, "tree").len(), 71, "then each alone");
		assert_eq!(got.keys().collect::<Vec<_>>(), want.keys().collect::<Vec<_>>());
		for (k, a) in &got {
			match (a, &want[k]) {
				(Ok(a), Ok(b)) => assert_eq!(a, b),
				(Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string()),
				(a, b) => panic!("{:?}: {:?} alone, {:?} in a batch", k, a, b),
			}
		}
		let got = client.participation_statuses(&ids);
		assert_eq!(calls(&seen_old, "participation_statuses").len(), 1);
		assert_eq!(calls(&seen_old, "participation_status").len(), 71);
		assert!(got.values().filter(|s| s.is_ok()).count() == 70);

		// Known now: no batch asked of it again for a while.
		seen_old.lock().unwrap().clear();
		let _ = client.trees(&trees);
		let _ = client.participation_statuses(&ids);
		assert!(calls(&seen_old, "trees").is_empty() && calls(&seen_old, "participation_statuses").is_empty());
		assert_eq!(calls(&seen_old, "tree").len() + calls(&seen_old, "participation_status").len(), 142);

		// Once the while has passed, a batch is tried again.
		let long_ago = web_time::Instant::now().checked_sub(BATCHED_AGAIN_AFTER + std::time::Duration::from_secs(1)).unwrap();
		client.unbatched.lock().unwrap().insert("trees", long_ago);
		seen_old.lock().unwrap().clear();
		let _ = client.trees(&trees[..3]);
		assert_eq!((calls(&seen_old, "trees").len(), calls(&seen_old, "tree").len()), (1, 3));
		assert!(calls(&seen_old, "participation_statuses").is_empty());

		// A 405 (a route that takes another method) is taken as a 404.
		let (other, seen) = serving(|call: &str, req: &Value| if call == "trees" { (405, String::new()) } else {
			let (st, v) = one_answer(5, call, req);
			(st, v.to_string())
		});
		let client = ServerClient::new(&other).unwrap();
		let _ = client.trees(&trees[..2]);
		let _ = client.trees(&trees[..2]);
		assert_eq!((calls(&seen, "trees").len(), calls(&seen, "tree").len()), (1, 4));
	}

	/// What a batch's answer says is not taken on its word: an answer that
	/// is not the list, or an entry in another item's place, has those items
	/// asked alone, and the next request is a batch again; an answer of
	/// fewer entries than asked (the server's bound on bytes, or its read
	/// budget) has the rest asked in the next request; and the server's
	/// bound in its `info` sizes the requests.
	#[cfg(feature = "arca")]
	#[test]
	fn a_batch_answer_is_not_taken_on_its_word() {
		let _serial = super::super::chain::gap_serial();
		let honest = operator(64, true);
		let lies = std::sync::Arc::new(std::sync::Mutex::new("swap"));
		let mode = lies.clone();
		let (base, seen) = serving(move |call, req| {
			let (status, text) = honest(call, req);
			if call != "trees" || status != 200 {
				return (status, text);
			}
			let mut v: Value = serde_json::from_str(&text).unwrap();
			match *mode.lock().unwrap() {
				// Each entry in the other's place.
				"swap" => v["trees"].as_array_mut().unwrap().swap(0, 1),
				"not a list" => v = json!({"trees": {"0": v["trees"][0]}}),
				"none" => v = json!({"trees": []}),
				"too many" => v["trees"].as_array_mut().unwrap().push(json!({"round_txid": round(1), "batch_vout": 0})),
				// The first two of each request.
				"short" => v["trees"].as_array_mut().unwrap().truncate(2),
				_ => {},
			}
			(200, v.to_string())
		});
		let client = ServerClient::new(&base).unwrap();
		let asked: Vec<(String, u32)> = (0..5).map(|i| (round(i), 0)).collect();
		let check = |got: &BTreeMap<(String, u32), Result<Value, Error>>| {
			for (i, k) in asked.iter().enumerate() {
				let t = got[k].as_ref().unwrap();
				assert_eq!((t["round_txid"].as_str(), t["leaves"][0].as_u64()), (Some(k.0.as_str()), Some(i as u64)), "{:?}", k);
			}
		};

		let got = client.trees(&asked);
		check(&got);
		assert_eq!(calls(&seen, "tree").len(), 2, "the two entries in each other's place asked alone");
		for lie in ["not a list", "none", "too many"] {
			*lies.lock().unwrap() = lie;
			seen.lock().unwrap().clear();
			check(&client.trees(&asked));
			assert_eq!((calls(&seen, "trees").len(), calls(&seen, "tree").len()), (1, 5), "{}: each asked alone", lie);
		}
		*lies.lock().unwrap() = "short";
		seen.lock().unwrap().clear();
		check(&client.trees(&asked));
		let requests = calls(&seen, "trees");
		assert_eq!(requests.iter().map(|r| r["batches"].as_array().unwrap().len()).collect::<Vec<_>>(), vec![5, 3, 1],
			"the rest asked in the next request");
		assert!(calls(&seen, "tree").is_empty());

		// The bound the server publishes.
		*lies.lock().unwrap() = "";
		let (base, seen) = serving(move |call, req| match call {
			"info" => (200, json!({"batched_reads": 10}).to_string()),
			_ => operator(64, true)(call, req),
		});
		let client = ServerClient::new(&base).unwrap();
		client.info().unwrap();
		let got = client.trees(&(0..25).map(|i| (round(i), 1)).collect::<Vec<_>>());
		assert_eq!(got.values().filter(|t| t.is_ok()).count(), 25);
		assert_eq!(calls(&seen, "trees").iter().map(|r| r["batches"].as_array().unwrap().len()).collect::<Vec<_>>(), vec![10, 10, 5]);
	}

	#[test]
	fn plain_http_only_to_this_machine() {
		for ok in ["https://example.org/arca", "HTTPS://example.org", "http://127.0.0.1:3535", "http://localhost/arca",
			"http://[::1]:80/", "http://127.0.0.5", "http://user@127.0.0.1:1/x"]
		{
			assert!(check_server_url(ok).is_ok(), "{}", ok);
		}
		for bad in ["http://example.org/arca", "http://192.0.2.1:3535", "http://[2001:db8::1]/", "http://127.0.0.1.example.org/",
			"http://localhost.example.org", "ftp://127.0.0.1", "example.org"]
		{
			assert!(check_server_url(bad).is_err(), "{}", bad);
		}
	}
}
