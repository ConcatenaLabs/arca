//! Watchtowers: a coin nobody refreshes is taken on the chain under its
//! owner's key before its batch can be swept.
//!
//! A leaf of a batch that its holder neither refreshes nor takes home is
//! swept by the operator once its batch is released and the notice `W` has
//! run. Anyone who holds the coin's record and its owner's unroll
//! authorisations can bring it on the chain first, where it is its owner's
//! alone: the unroll pins every child output and the entry's unlock pins the
//! leaf, so whoever broadcasts them chooses nothing but the fee. A wallet
//! therefore deposits, for every coin it holds that rests on a batch, its
//! record with timed authorisations, with each watchtower it names; the coin
//! is then safe while any one of them acts.
//!
//! **The holder's side** ([`Wallet::progress_deposits`], at every `sync`).
//! For each live coin resting on a batch, and each coin paid to it out of
//! round, the wallet builds one deposit: the
//! coin record, with the authorisations of each batch leaf of its own in it
//! signed again for a time an hour before that batch's first expiry
//! ([`DEPOSIT_LEAD`]), so no one can unroll it before the batch could be
//! released, and the transactions the coin rests on. It sends the deposit to
//! each watchtower once, and again to a watchtower added later. A coin that
//! is no longer the wallet's (given up in a round that is final, spent,
//! exited, lost) has its deposit withdrawn: the coin's owner key signs
//! [`withdraw_digest`] over the deposit's id, so the withdrawal removes that
//! deposit and nothing else. The watchtowers are a setting of the wallet's
//! ([`Wallet::set_watchtowers`]); while none is set, the wallet uses those
//! the operator's `info` lists under `watchtowers`.
//!
//! **Sealed.** A deposit is sealed ([`seal`]), so a watchtower learns
//! nothing of the coin until it has to act, as a Lightning watchtower learns
//! nothing until a breach. Its triggers ([`triggers`]) are what on the chain
//! calls for an answer: each batch's release (its token at `R`, the bytes
//! `"R" ‖ R's script ‖ token`) and, for a coin paid out of round, each leaf
//! and checkpoint it descends from (`"O" ‖ script`). The payload
//! (`{"record", "bases"}`, its length as 4 bytes little-endian first, padded
//! with zeros to a multiple of [`BLOB_PAD`]) is sealed with
//! ChaCha20-Poly1305 under a random content key; the content key is sealed
//! under each trigger's key, `SHA256(K ‖ K ‖ genesis ‖ trigger ‖ salt)`,
//! `K = SHA256("Arca/watchtower-key")`, and filed under the trigger's hint,
//! `SHA256(H ‖ H ‖ genesis ‖ trigger)`, `H = SHA256("Arca/watchtower-hint")`.
//! Every key seals one message, so the nonce is zero. The hints are padded
//! with random ones to a multiple of [`HINTS_PAD`] and sorted. A watchtower
//! hashes the two possible triggers of every output in each new block and
//! in the mempool and looks the hints up: a match gives it the trigger, the
//! trigger the key, the key the content key and the payload. A release's
//! trigger can be guessed by whoever follows the operator's batches, so a
//! deposit opened by it is private only against those who do not; a
//! lineage script cannot be guessed before it appears. A sealed deposit is
//! withdrawn with a key derived from the coin's key and its salt
//! ([`withdraw_key`]), so it names no key of the coin; its id is
//! `SHA256(withdrawal key ‖ salt ‖ blob)` ([`sealed_id`]). A watchtower
//! still takes a deposit in the clear (`{"genesis_hash", "record",
//! "bases"}`).
//!
//! **One deposit, one id.** Every deposit is kept under its own id (a plain
//! one's the hash of its record, a lock's and an offboard's that hash with
//! their own suffix, a sealed one's that of its withdrawal key, salt and
//! blob), and taking one removes or replaces no other. A deposit leaves a
//! watchtower only by its withdrawal, signed by its owner key, and a lock's
//! is replaced only by the same lock's, whose endings the key of its side
//! signs; the date it acts from, which nobody signs, stays the one it was
//! first taken with. Whoever else holds a coin's record (the lock's other
//! side, a sender up its lineage, the operator) can add a deposit of its
//! own, and can take none away. A lock's record is taken only as a lock's
//! deposit.
//!
//! **The watchtower's side.** A watchtower is a wallet of its own (its
//! mnemonic holds the coins it pays fees with) that takes deposits
//! ([`Wallet::tower_deposit`]) and withdrawals ([`Wallet::tower_withdraw`]),
//! and passes over them ([`Wallet::tower_pass`]). A pass leaves a coin alone
//! until a batch it rests on is released (the batch's token at `R`, in a
//! block or the mempool) or, for a coin paid out of round, until a sender
//! up its lineage takes an earlier coin home (a leaf or checkpoint the coin
//! descends from in a block or the mempool, which only the coin's checkpoint
//! and reassignment answer, within that leaf's exit delay); then it builds
//! whatever is still missing of the coin's path, from the lowest output the
//! chain holds unspent, exactly as an exit does, and broadcasts it. Each transaction pays its fee from the
//! reserve the output it spends holds for it, when the node accepts the
//! batch's asset for fees and the reserve covers the floor; otherwise from a
//! coin of the watchtower's own. Coins on one branch share its nodes: the
//! second finds them built and adds only its own part. Nothing a pass does
//! needs the operator, so a watchtower acts while the operator is down.
//!
//! **Locks** ([`super::lock`]). A lock must be ended, not only kept: its
//! payee claims before its timeout, its payer refunds after. The holder of
//! each side deposits, in the clear, the lock's record and its ending signed
//! beforehand ([`Wallet::lock_deposit`]), and the watchtower acts by time
//! ([`Wallet::tower_lock_one`]): the payee's from the lock's home date, and
//! only with the preimage (its wallet's, [`Wallet::tower_lock_preimage`], or
//! the operator's); the payer's an hour past the timeout while the lock is
//! open. It brings the leaf as for any coin and broadcasts the ending.
//!
//! **Offboards** ([`super::offboard`]). A coin given up for an offboard whose
//! preimage has not come must start home before the operator's reclaim of the
//! offboard's output is closer than its way back. No event on the chain calls
//! for it, so its holder deposits it in the clear, with the round's outputs
//! that pay the offboard and how long after the round's block to wait
//! (`{"genesis_hash", "record", "bases", "offboard": {"round", "vouts",
//! "unlock_hash", "slack_seconds", "seq", "signature"}}`), with each watchtower whose `info` says
//! `offboards`. From that date, unless one of the outputs was unlocked, the
//! watchtower brings the coin on the chain, where the operator must answer it
//! with its forfeit. It cannot do more: the forfeit's refund is its holder's
//! to sign. A board's coin needs its holder's key to leave the board, and is
//! not deposited. The deposit is withdrawn once the offboard is over: its
//! preimage in hand, its coins exited or their holder's again, or its round
//! unable to return.
//!
//! **Channels** ([`super::channel`]). A channel leaf brought on the chain,
//! by anyone, starts its exit delay, and its settle needs no signature: once
//! the delay has run on whatever state the channel rests in, anyone settles
//! it, and once the credit window has run after that, the operator takes
//! the credit output. A holder away for longer would lose the credit not
//! folded, or be held to an older state, unless someone holds its latest
//! state and note. So the holder of a channel with a state past its opening,
//! or a credit, deposits them, sealed, with each watchtower whose `info` says
//! `channels` ([`Wallet::progress_channel_deposits`]): the coin's record and
//! bases, and `channel`: every state both sides signed, oldest first, as
//! `[number, owner, operator, folded]` (its latest [`CHANNEL_DEPOSIT_STATES`]),
//! both signatures over the latest, and the latest note. Its one trigger is
//! the leaf's own output (`"O" ‖ script` of the opening state), which is on
//! the chain before any other state of the channel can be and which nothing
//! else names. Opened, it is checked ([`tower_channel_of`]: the balances of
//! every state, the rising numbers, both signatures of the latest, the
//! operator's of the note) and kept beside the coin, and each pass follows
//! the channel through the states published on it ([`Wallet::tower_channel_one`]):
//! an older state answered by the latest, the latest settled once its exit
//! delay has run, and the note's credit claimed from the settled state's
//! credit output. Every one of them pays the owner's key or the channel's
//! own outputs, so the deposit moves nothing anywhere else. Only what is in a
//! block is followed, and the deposit ends only on what is final. A newer
//! state or note makes a new deposit, and the holder withdraws the one it
//! replaces from each watchtower once the new one is held there. A deposit
//! made once the leaf is in a block names the transaction that holds it
//! (`trigger_txid`), since a watchtower reads only the blocks after it took
//! a deposit; the oldest states are left out of one that would not fit
//! ([`channel_payload`]).
//!
//! A deposit cannot move a coin anywhere else: its signatures authorise the
//! unroll of the coin's own nodes into their pinned children, its preimage
//! opens the entry into the coin's own leaf, and the pairs a coin paid out of
//! round carries spend only into the outputs they commit to. Once on the
//! chain, the leaf is spent only by its owner's exit, or by owner and
//! operator together. A deposit left behind for a coin its holder gave up
//! brings only that old coin on the chain, where the operator answers it with
//! the forfeit the holder signed (see the server's watcher), and the holder's
//! new coin is untouched.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use elements::hashes::{sha256, Hash, HashEngine};
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, OutPoint, Script, Transaction, Txid};
use serde_json::{json, Value};

use arca_covenant::sign::verify_digest;
use arca_covenant::spend::FeeSource;
use arca_covenant::{Chain, ClockSchedule, CoinRecord, ExplicitOutput, MedianTime, RelativeTime, ValidOrigin, WalletPolicy};

use super::chain::{hex, unhex, unhex32};
use super::channel::CreditEnd;
use super::client::ServerClient;
use super::exit::{Ceiling, Here, Payer};
use super::round::NewValid;
use super::wallet::{sign, Wallet};
use super::Error;

/// Where the wallet keeps the watchtowers it names: a JSON array of base
/// URLs. Absent, the wallet uses those the operator's `info` lists and the
/// program's defaults.
pub const WATCHTOWERS_META: &str = "watchtowers";

/// Where the wallet keeps the watchtowers the program that runs it names by
/// default ([`Wallet::set_default_watchtowers`]): a JSON array of base URLs,
/// used beside the operator's while the user names none. A wallet program
/// lists here watchtowers run by others than the operator, so its users do
/// not rely on the operator alone to name who watches for them.
pub const DEFAULT_WATCHTOWERS_META: &str = "watchtowers_default";

/// The tag of the digest a coin's owner key signs to withdraw its deposit.
pub const WITHDRAW_TAG: &[u8] = b"Arca/watchtower-withdraw";

/// How long before its batch's first expiry the authorisations a deposit
/// carries for the wallet's own batch leaf become usable: an hour, so the
/// coin can be unrolled from the moment its batch can be released (at that
/// expiry, by the release's own lock time) and not before.
pub const DEPOSIT_LEAD: u32 = 3_600;

/// The largest deposit a watchtower takes, in bytes of its JSON body: the
/// largest request it takes, a many-item one included.
pub const MAX_DEPOSIT_BYTES: usize = 512 * 1024;

/// The most items a many-item call (`deposits`, `withdrawals`) carries.
pub const TOWER_BATCH_MOST: usize = 64;

/// The most bytes a wallet packs into one many-item call, under
/// [`MAX_DEPOSIT_BYTES`].
pub const TOWER_BATCH_BYTES: usize = 384 * 1024;

/// The most deposits one watchtower holds.
pub const MAX_DEPOSITS: u64 = 100_000;

/// The coin states whose deposit is withdrawn: the coin is no longer the
/// wallet's off the chain.
const DONE: &[&str] = &["spent", "exited", "lost"];

/// A deposit's id: the SHA256 of its coin record's binary form.
pub fn deposit_id(record: &[u8]) -> [u8; 32] {
	sha256::Hash::hash(record).to_byte_array()
}

/// The store's prefix, before the coin's leaf id, of the deposits of coins
/// given up for an offboard: a coin's other deposit is apart.
const OFFBOARD_KEY: &str = "offboard:";

/// The most outputs of a round an offboard's deposit names.
const MAX_OFFBOARD_VOUTS: usize = 64;

/// The store's prefix, before a channel coin's leaf id, of the deposit of
/// its channel's latest state and note: apart from the coin's own deposit.
const CHANNEL_KEY: &str = "channel:";

/// The store's prefix of a channel's deposit a newer state or note replaced,
/// kept until each watchtower it went to has it withdrawn:
/// `channel-old:<leaf id>:<deposit id>`.
const CHANNEL_OLD_KEY: &str = "channel-old:";

/// The most states of a channel one deposit carries: its latest ones. A
/// state older than all of them, published on the chain, is answered by the
/// wallet alone.
pub const CHANNEL_DEPOSIT_STATES: usize = 2_000;

/// The bytes a sealed deposit's body takes beside its blob in hex, with
/// room to spare: its hints and wraps, its salt and keys, the chain, and the
/// transaction it names as holding its trigger.
const SEAL_ROOM: usize = 8 * 1024;

/// The most bytes the payload of a sealed deposit holds and a watchtower
/// still takes it: its blob (the payload with its length, padded, and its
/// tag, [`seal`]) within half of [`MAX_DEPOSIT_BYTES`], and the deposit's
/// body (the blob in hex, beside [`SEAL_ROOM`]) within the whole.
pub(crate) fn sealed_payload_most() -> usize {
	let blob = (MAX_DEPOSIT_BYTES / 2).min((MAX_DEPOSIT_BYTES - SEAL_ROOM) / 2);
	(blob - 16) / BLOB_PAD * BLOB_PAD - 4
}

/// The payload of a channel's sealed deposit, `{"record", "bases",
/// "channel": part}`, with the oldest states of `part` left out as far as it
/// takes to hold no more than [`sealed_payload_most`] bytes (a large round
/// beside many states); its latest state is always kept, with the
/// signatures over it. Refused when even that does not fit.
pub(crate) fn channel_payload(record: &CoinRecord, bases: &[Transaction], part: &Value) -> Result<String, Error> {
	let bytes = record.to_bytes().map_err(|e| Error::Refused(e.to_string()))?;
	let bases: Vec<String> = bases.iter().map(|t| hex(&elements::encode::serialize(t))).collect();
	let most = sealed_payload_most();
	let mut part = part.clone();
	loop {
		let payload = json!({"record": hex(&bytes), "bases": bases, "channel": part}).to_string();
		if payload.len() <= most {
			return Ok(payload);
		}
		let Some(list) = part["states"].as_array_mut().filter(|l| l.len() > 1) else {
			return Err(Error::Refused(format!("the channel's deposit takes {} bytes with its latest state alone, and a watchtower takes \
				{} at most", payload.len(), most)));
		};
		// The oldest states, as many as the bytes past the most take (each
		// with the comma after it), one at least.
		let excess = payload.len() - most;
		let (mut dropped, mut n) = (0usize, 0usize);
		while n + 1 < list.len() && (n == 0 || dropped < excess) {
			dropped += list[n].to_string().len() + 1;
			n += 1;
		}
		list.drain(..n);
	}
}

/// What a watchtower holds of a channel from a channel's deposit
/// ([`tower_channel_of`]): every state it was given, lowest number first,
/// the latest with both signatures, and the latest note.
#[derive(Debug, Clone)]
pub(crate) struct TowerChannel {
	pub(crate) states: Vec<arca_covenant::State>,
	/// The latest state, and the owner's and the operator's signatures over
	/// its state message; the opening, with none, when the deposit names no
	/// state.
	pub(crate) latest: (arca_covenant::State, Option<(Signature, Signature)>),
	/// The cumulative credit and the operator's signature over its note.
	pub(crate) note: Option<(u64, Signature)>,
}

impl TowerChannel {
	/// The state of number `n` the deposit names: the opening or one of its
	/// states.
	fn state(&self, policy: &arca_covenant::ChannelPolicy, n: u64) -> Option<arca_covenant::State> {
		if n == 0 {
			return Some(policy.opening());
		}
		self.states.iter().find(|s| s.number == n).copied()
	}
}

/// The trigger of a channel's deposit: its leaf's own output, the channel's
/// opening state, which is on the chain before any other state of it can
/// be, and which only the coin's record names.
pub(crate) fn channel_trigger(policy: &arca_covenant::ChannelPolicy) -> Vec<u8> {
	output_trigger(&policy.script_pubkey(&policy.opening()))
}

/// The channel of a deposit (`{"states", "owner_sig", "operator_sig",
/// "note"}`, [`Wallet::channel_deposit_part`]), checked against the coin's
/// channel `policy`: every state's balances add up to the channel's value,
/// their numbers rise, both signatures over the latest verify under the
/// policy's owner and operator keys, and the note under the operator's. A
/// deposit with no state carries a note: it is claimed against the opening.
pub(crate) fn tower_channel_of(policy: &arca_covenant::ChannelPolicy, v: &Value) -> Result<TowerChannel, String> {
	let num = |x: &Value, what: &str| x.as_str().and_then(|s| s.parse::<u64>().ok()).ok_or_else(|| format!("the channel's {}", what));
	let list = v["states"].as_array().ok_or("the channel names no states")?;
	if list.len() > CHANNEL_DEPOSIT_STATES {
		return Err(format!("the channel names {} states; a deposit carries {} at most", list.len(), CHANNEL_DEPOSIT_STATES));
	}
	let mut states: Vec<arca_covenant::State> = Vec::with_capacity(list.len());
	for s in list {
		let s = arca_covenant::State { number: num(&s[0], "state number")?, owner: num(&s[1], "owner balance")?,
			operator: num(&s[2], "operator balance")?, folded: num(&s[3], "folded credit")? };
		policy.terms.check_state(&s).map_err(|e| e.to_string())?;
		if s.number == 0 || states.last().is_some_and(|p| p.number >= s.number) {
			return Err(format!("state {} does not follow the one before it", s.number));
		}
		states.push(s);
	}
	let sig = |x: &Value| x.as_str().and_then(|h| unhex(h).ok()).and_then(|b| Signature::from_slice(&b).ok());
	let latest = match states.last() {
		Some(s) => {
			let d = policy.state_message(s).map_err(|e| e.to_string())?.digest;
			let (Some(o), Some(p)) = (sig(&v["owner_sig"]), sig(&v["operator_sig"])) else {
				return Err(format!("state {} comes without both signatures", s.number));
			};
			if !verify_digest(&o, &d, &policy.owner) || !verify_digest(&p, &d, &policy.operator) {
				return Err(format!("the signatures over state {} do not verify", s.number));
			}
			(*s, Some((o, p)))
		},
		None => (policy.opening(), None),
	};
	let note = match v.get("note").filter(|n| !n.is_null()) {
		Some(n) => {
			let c = num(&n["credit"], "note's credit")?;
			let s = sig(&n["signature"]).ok_or("the note's signature")?;
			let d = policy.note_message(c).map_err(|e| e.to_string())?.digest;
			if !verify_digest(&s, &d, &policy.operator) {
				return Err(format!("the note of {} is not the operator's", c));
			}
			Some((c, s))
		},
		None => None,
	};
	if states.is_empty() && note.is_none() {
		return Err("the channel names no state and no note: nothing to answer".into());
	}
	Ok(TowerChannel { states, latest, note })
}

/// The id of the deposit of coin record `record` (binary form) given up for
/// an offboard.
fn offboard_deposit_id(record: &[u8]) -> [u8; 32] {
	deposit_id(&[record, b"/offboard/"].concat())
}

/// What a coin's owner key signs to deposit an offboard watch for `deposit`
/// with a watchtower:
/// `SHA256(T ‖ T ‖ genesis ‖ owner ‖ deposit ‖ round ‖ count_u32_le ‖ vouts_u32_le... ‖ unlock_hash ‖ slack_u32_le ‖ seq_u64_le ‖ bases_count_u32_le ‖ (len_u32_le ‖ base_tx)... )`,
/// `T = SHA256("Arca/watchtower-offboard-deposit")`.
pub fn offboard_deposit_digest(chain: &Chain, owner: &XOnlyPublicKey, deposit: &[u8; 32], round: &Txid, vouts: &[u32],
	unlock_hash: &[u8; 32], slack: u32, seq: u64, bases: &[elements::Transaction]) -> [u8; 32]
{
	let t = sha256::Hash::hash(b"Arca/watchtower-offboard-deposit");
	let mut e = sha256::Hash::engine();
	e.input(t.as_byte_array());
	e.input(t.as_byte_array());
	e.input(&chain.genesis_bytes());
	e.input(&owner.serialize());
	e.input(deposit);
	e.input(&round.to_byte_array());
	e.input(&(vouts.len() as u32).to_le_bytes());
	for v in vouts {
		e.input(&v.to_le_bytes());
	}
	e.input(unlock_hash);
	e.input(&slack.to_le_bytes());
	e.input(&seq.to_le_bytes());
	e.input(&(bases.len() as u32).to_le_bytes());
	for tx in bases {
		let raw = elements::encode::serialize(tx);
		e.input(&(raw.len() as u32).to_le_bytes());
		e.input(&raw);
	}
	sha256::Hash::from_engine(e).to_byte_array()
}

/// What a coin's owner key signs to withdraw its deposit `deposit` from a
/// watchtower: `SHA256(T ‖ T ‖ genesis ‖ owner ‖ deposit)`,
/// `T = SHA256("Arca/watchtower-withdraw")`.
pub fn withdraw_digest(chain: &Chain, owner: &XOnlyPublicKey, deposit: &[u8; 32]) -> [u8; 32] {
	let t = sha256::Hash::hash(WITHDRAW_TAG);
	let mut e = sha256::Hash::engine();
	e.input(t.as_byte_array());
	e.input(t.as_byte_array());
	e.input(&chain.genesis_bytes());
	e.input(&owner.serialize());
	e.input(deposit);
	sha256::Hash::from_engine(e).to_byte_array()
}

/// The clock schedules of every batch `record` rests on.
fn schedules(record: &CoinRecord, out: &mut Vec<ClockSchedule>) {
	match record {
		CoinRecord::Leaf { record, .. } => out.push(record.schedule.clone()),
		CoinRecord::Accumulator { record, .. } => out.push(record.schedule.clone()),
		CoinRecord::Board(_) => {},
		CoinRecord::Transfer(_) | CoinRecord::Fill(_) => record.parents().into_iter().for_each(|p| schedules(p, out)),
	}
}

/// Whether `record` is a coin paid out of round (a transfer or a fill): one
/// with a lineage, whose senders can take an earlier coin home on the chain.
fn has_lineage(record: &CoinRecord) -> bool {
	matches!(record, CoinRecord::Transfer(_) | CoinRecord::Fill(_))
}

/// The latest time of any authorisation `record` carries.
fn latest_auth(record: &CoinRecord) -> u32 {
	match record {
		CoinRecord::Leaf { auths, .. } => auths.iter().map(|(_, t)| t.to_consensus_u32()).max().unwrap_or(0),
		CoinRecord::Accumulator { auth, .. } => auth.1.to_consensus_u32(),
		CoinRecord::Board(_) => 0,
		CoinRecord::Transfer(_) | CoinRecord::Fill(_) => record.parents().into_iter().map(latest_auth).max().unwrap_or(0),
	}
}

/// The tags of a sealed deposit's hashes: a hint the watchtower looks up, the
/// key a hint's wrap is sealed under, and the wallet's withdrawal key.
pub const HINT_TAG: &[u8] = b"Arca/watchtower-hint";
pub const KEY_TAG: &[u8] = b"Arca/watchtower-key";
pub const WITHDRAW_KEY_TAG: &[u8] = b"Arca/watchtower-withdraw-key";

/// A sealed deposit carries its hints in groups of this many, the rest
/// random, so their number says little of the coin's lineage.
pub const HINTS_PAD: usize = 8;

/// The most hints one sealed deposit carries.
pub const MAX_HINTS: usize = 64;

/// A sealed deposit's plaintext is padded to a multiple of this many bytes.
pub const BLOB_PAD: usize = 1_024;

/// How many blocks back a watchtower scans on its first look, before it has
/// recorded a scanned block.
const SCAN_BACK: u64 = 100;

/// The meta key of the last block the watchtower read for sealed deposits:
/// `height:hash`.
const SCANNED_META: &str = "tower_scanned";

/// The meta key of the watchtower's compact scanned-block locator: a JSON
/// array of `[height, hash]` pairs sorted newest-first, used to find a common
/// ancestor after a deep reorganisation when the node no longer holds the
/// orphaned headers.
const SCANNED_LOCATOR_META: &str = "tower_scanned_locator";

/// How many recent scanned heights the locator keeps densely before spacing
/// older anchors exponentially.
const LOCATOR_DENSE: usize = 10;

/// The most `(height, hash)` anchors kept in [`SCANNED_LOCATOR_META`].
const LOCATOR_MAX: usize = 64;

/// Compacts scanned `(height, hash)` anchors into a bounded, descending list:
/// up to [`LOCATOR_DENSE`] newest heights, then exponentially spaced older
/// anchors back to the earliest scanned height, bounded to [`LOCATOR_MAX`].
fn compact_locator(entries: Vec<(u64, String)>) -> Vec<(u64, String)> {
	let mut by_height: BTreeMap<u64, String> = BTreeMap::new();
	for (h, hash) in entries {
		by_height.insert(h, hash);
	}
	let desc: Vec<(u64, String)> = by_height.into_iter().rev().collect();
	if desc.len() <= LOCATOR_DENSE {
		return desc;
	}
	let mut out: Vec<(u64, String)> = Vec::with_capacity(LOCATOR_MAX);
	let mut step: u64 = 1;
	let mut next_max_h = desc[0].0;
	for (i, (h, hash)) in desc.iter().enumerate() {
		if out.len() + 1 >= LOCATOR_MAX {
			break;
		}
		if i < LOCATOR_DENSE {
			out.push((*h, hash.clone()));
			next_max_h = h.saturating_sub(1);
			continue;
		}
		if *h <= next_max_h {
			out.push((*h, hash.clone()));
			step = step.saturating_mul(2);
			next_max_h = h.saturating_sub(step);
		}
	}
	if let Some(earliest) = desc.last() {
		if out.last().map(|(h, _)| *h) != Some(earliest.0) {
			if out.len() >= LOCATOR_MAX {
				out.pop();
			}
			out.push(earliest.clone());
		}
	}
	out
}

fn tagged(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
	let t = sha256::Hash::hash(tag);
	let mut e = sha256::Hash::engine();
	e.input(t.as_byte_array());
	e.input(t.as_byte_array());
	for p in parts {
		e.input(p);
	}
	sha256::Hash::from_engine(e).to_byte_array()
}

/// What on the chain opens a sealed deposit of `record`: the release of
/// each batch it rests on (its token at that batch's `R`, `"R" ‖ script ‖
/// token`), and, for a coin paid out of round, each leaf and checkpoint it
/// descends from (`"O" ‖ script`). Each appears on the chain only when the
/// watchtower has something to answer, and a script of the lineage cannot
/// be guessed before: it commits to keys and salts nobody else holds.
pub fn triggers(record: &CoinRecord, coin: &arca_covenant::ValidCoin) -> Vec<Vec<u8>> {
	let mut sch = vec![];
	schedules(record, &mut sch);
	let mut out: Vec<Vec<u8>> = sch.iter().map(|s| release_trigger(&s.r().script_pubkey(), &s.token)).collect();
	if has_lineage(record) {
		out.extend(coin.lineage().iter().map(|o| output_trigger(&o.output.script_pubkey)));
	}
	out.sort();
	out.dedup();
	out
}

fn release_trigger(script: &elements::Script, token: &AssetId) -> Vec<u8> {
	[b"R".as_slice(), script.as_bytes(), &token.into_inner().to_byte_array()[..]].concat()
}

fn output_trigger(script: &elements::Script) -> Vec<u8> {
	[b"O".as_slice(), script.as_bytes()].concat()
}

/// The triggers an output on the chain can be: its own (`"O" ‖ script`),
/// and, of an explicit asset, a release's (`"R" ‖ script ‖ token`).
fn output_triggers(o: &elements::TxOut) -> Vec<Vec<u8>> {
	let mut ts = vec![output_trigger(&o.script_pubkey)];
	if let Some(a) = o.asset.explicit() {
		ts.push(release_trigger(&o.script_pubkey, &a));
	}
	ts
}

/// The hint under which a trigger is looked up: the same for every deposit
/// it opens, and no help in guessing the trigger.
pub fn hint_of(chain: &Chain, trigger: &[u8]) -> [u8; 32] {
	tagged(HINT_TAG, &[&chain.genesis_bytes(), trigger])
}

fn wrap_key(chain: &Chain, trigger: &[u8], salt: &[u8; 32]) -> [u8; 32] {
	tagged(KEY_TAG, &[&chain.genesis_bytes(), trigger, salt])
}

/// The key a wallet withdraws a sealed deposit with: derived from the
/// coin's key and the deposit's salt, so it names no key of the coin.
pub fn withdraw_key(coin: &elements::secp256k1_zkp::Keypair, salt: &[u8; 32]) -> Result<elements::secp256k1_zkp::Keypair, Error> {
	let sk = tagged(WITHDRAW_KEY_TAG, &[&coin.secret_bytes(), salt]);
	elements::secp256k1_zkp::Keypair::from_seckey_slice(elements::secp256k1_zkp::SECP256K1, &sk).map_err(|e| Error::Keys(e.to_string()))
}

fn aead(key: &[u8; 32], data: &[u8], open: bool) -> Result<Vec<u8>, Error> {
	use chacha20poly1305::aead::{Aead, KeyInit};
	let c = chacha20poly1305::ChaCha20Poly1305::new(key.into());
	// Every key here seals one message (a fresh content key, or a key bound
	// to a fresh salt), so a zero nonce is never used twice under one key.
	let nonce = chacha20poly1305::Nonce::default();
	if open {
		c.decrypt(&nonce, data).map_err(|_| Error::Refused("bad_seal: the deposit does not open under its trigger".into()))
	} else {
		c.encrypt(&nonce, data).map_err(|_| Error::Refused("bad_seal: the deposit could not be sealed".into()))
	}
}

/// A sealed deposit's id: `SHA256(withdraw ‖ salt ‖ blob)`.
pub fn sealed_id(withdraw: &XOnlyPublicKey, salt: &[u8; 32], blob: &[u8]) -> [u8; 32] {
	let mut e = sha256::Hash::engine();
	e.input(&withdraw.serialize());
	e.input(salt);
	e.input(blob);
	sha256::Hash::from_engine(e).to_byte_array()
}

/// Seals `payload` (a deposit's `{"record", "bases"}`) so that it opens only
/// once one of `triggers` appears on the chain, as a Lightning watchtower's
/// blob opens only with the breach's txid: the payload, padded, under a
/// random content key; that key under each trigger's key; each trigger
/// named only by its hint. The hints are padded with random ones and sorted.
/// Answers the body's `sealed` object and the deposit's id.
pub fn seal(chain: &Chain, payload: &[u8], triggers: &[Vec<u8>], withdraw: &XOnlyPublicKey, salt: &[u8; 32]) -> Result<(Value, [u8; 32]), Error> {
	if triggers.is_empty() || triggers.len() > MAX_HINTS {
		return Err(Error::Refused(format!("the coin has {} triggers; a sealed deposit takes 1 to {}", triggers.len(), MAX_HINTS)));
	}
	let content = super::random32();
	let mut plain = (payload.len() as u32).to_le_bytes().to_vec();
	plain.extend_from_slice(payload);
	plain.resize(plain.len().div_ceil(BLOB_PAD) * BLOB_PAD, 0);
	let blob = aead(&content, &plain, false)?;
	let mut pairs: Vec<([u8; 32], Vec<u8>)> = vec![];
	for t in triggers {
		pairs.push((hint_of(chain, t), aead(&wrap_key(chain, t, salt), &content, false)?));
	}
	while pairs.len() % HINTS_PAD != 0 && pairs.len() < MAX_HINTS {
		let mut junk = super::random32().to_vec();
		junk.extend_from_slice(&super::random32()[..16]);
		pairs.push((super::random32(), junk));
	}
	pairs.sort();
	let id = sealed_id(withdraw, salt, &blob);
	Ok((json!({"v": 1, "salt": hex(salt), "withdraw": withdraw.to_string(), "hints": pairs.iter().map(|p| hex(&p.0)).collect::<Vec<_>>(),
		"wraps": pairs.iter().map(|p| hex(&p.1)).collect::<Vec<_>>(), "blob": hex(&blob)}), id))
}

/// Opens a sealed deposit `sealed` by `trigger`, seen on the chain, whose
/// hint is at index `k`: the payload it carries.
pub fn open(chain: &Chain, sealed: &Value, trigger: &[u8], k: usize) -> Result<Vec<u8>, Error> {
	let salt = unhex32(sealed["salt"].as_str().unwrap_or(""))?;
	let wrap = unhex(sealed["wraps"][k].as_str().unwrap_or(""))?;
	let content: [u8; 32] = aead(&wrap_key(chain, trigger, &salt), &wrap, true)?.try_into()
		.map_err(|_| Error::Refused("bad_seal: the content key is not 32 bytes".into()))?;
	let plain = aead(&content, &unhex(sealed["blob"].as_str().unwrap_or(""))?, true)?;
	let n = u32::from_le_bytes(plain.get(..4).and_then(|b| b.try_into().ok()).ok_or_else(|| Error::Refused("bad_seal: empty".into()))?) as usize;
	plain.get(4..4 + n).map(<[u8]>::to_vec).ok_or_else(|| Error::Refused("bad_seal: the length runs past the payload".into()))
}

/// The store's note of the most a watchtower pays of its own coins in fees
/// for one deposit, in atoms of the node's reference unit
/// ([`Wallet::tower_fee_caps`]).
pub const TOWER_DEPOSIT_FEE_CAP: &str = "tower_deposit_fee_cap";
/// The store's note of the most a watchtower pays of its own coins in fees
/// in one pass, over every deposit, in atoms of the node's reference unit.
pub const TOWER_PASS_FEE_CAP: &str = "tower_pass_fee_cap";
/// What a watchtower pays of its own coins in fees for one deposit at most,
/// unless told otherwise: about a hundred steps with a fee coin at the
/// node's least relay fee of 1,000 a kvB, where a coin's whole path is a
/// dozen.
pub const DEFAULT_TOWER_DEPOSIT_FEE_CAP: u64 = 50_000;
/// What a watchtower pays of its own coins in fees in one pass at most,
/// unless told otherwise: ten deposits' worth.
pub const DEFAULT_TOWER_PASS_FEE_CAP: u64 = 500_000;

/// The store's note of what the watchtower's own coins have paid in fees for
/// one coin, in atoms of the reference unit: this and the coin's leaf id. It
/// is kept by the coin and outlives its deposit, so a deposit withdrawn and
/// made again, or made again with other authorisations, opens no ceiling of
/// its own.
const TOWER_COIN_FEES: &str = "tower_coin_fees:";

/// Who paid the fee of a step a watchtower broadcast, as its deposit's
/// `txs` say it.
const PAID_BY_COIN: &str = "a coin of the watchtower's";
const PAID_BY_RESERVE: &str = "its own reserve";

/// What the watchtower's own coins have paid in fees for the deposit whose
/// broadcasts are `txs`, in atoms of the reference unit: each step a coin of
/// its paid for, at what its fee was worth when it was broadcast
/// (`fee_value`). A step noted before the watchtower kept that counts for
/// nothing.
fn coin_fees_of(txs: &str) -> u64 {
	serde_json::from_str::<Value>(txs).ok().and_then(|v| v.as_array().cloned()).unwrap_or_default().iter()
		.filter(|s| s["paid_by"] == PAID_BY_COIN)
		.filter_map(|s| s["fee_value"].as_str().and_then(|v| v.parse::<u64>().ok()))
		.fold(0, u64::saturating_add)
}

/// What a pass may pay of the watchtower's own coins in fees: for each
/// deposit no more than `deposit`, what earlier passes paid for its coin
/// counted ([`Wallet::tower_coin_fees`]), and for every deposit together
/// what is `left` of the pass's own ceiling. A watchtower pays the fees of
/// coins that are not its own wherever their reserves do not, so without a
/// ceiling a depositor drains its coins with a path that needs a fee coin at
/// every step, a long lineage of transfers in an asset the node takes no fee
/// in. A step its own reserve pays costs the watchtower nothing, and is held
/// to neither.
pub(crate) struct PassFees {
	deposit: u64,
	pass: u64,
	left: u64,
}

impl PassFees {
	pub(crate) fn new(deposit: u64, pass: u64) -> PassFees {
		PassFees { deposit, pass, left: pass }
	}

	/// What the watchtower's coins may still pay in this pass for a deposit
	/// whose coin they paid `paid` for before.
	fn left_for(&self, paid: u64) -> u64 {
		self.deposit.saturating_sub(paid).min(self.left)
	}

	/// A payer of the fees of a deposit's coin, of asset `moved`, held to
	/// what is left for it, `paid` paid for it before.
	fn payer(&self, paid: u64, moved: AssetId) -> Payer {
		let mut payer = Payer::new(None);
		payer.moved = Some(moved);
		payer.ceiling = Some(Ceiling::of(self.left_for(paid)));
		payer
	}

	/// Notes `worth` paid in this pass.
	fn pay(&mut self, worth: u64) {
		self.left = self.left.saturating_sub(worth);
	}

	/// Credits back `worth` when a pre-charged broadcast was definitely
	/// rejected before entering the mempool or chain.
	fn refund(&mut self, worth: u64) {
		self.left = self.left.saturating_add(worth).min(self.pass);
	}

	/// Why a step of a deposit's path got no fee coin, the watchtower's
	/// coins having paid `before` for its coin in earlier passes and `now`
	/// in this one: its deposit's ceiling, or the pass's, whichever left
	/// less. The same words pass after pass while nothing more is paid, so
	/// it is said once.
	fn held(&self, before: u64, now: u64) -> String {
		if self.deposit.saturating_sub(before) <= self.left.saturating_add(now) {
			format!("a step of its path needs a fee coin, and the watchtower's own coins have paid {} for this deposit, of the {} (atoms \
				of the node's reference unit) they pay in fees for one deposit at most: the steps their own reserves pay go on, and the \
				rest is its owner's to bring", before.saturating_add(now), self.deposit)
		} else {
			format!("a step of its path needs a fee coin, and too little is left of the {} (atoms of the node's reference unit) the \
				watchtower's own coins pay in fees in one pass at most: the rest of its path waits for the next pass", self.pass)
		}
	}
}

/// Per-deposit mutex map shared between a watchtower's HTTP wallet and its
/// sibling background-pass wallet ([`Wallet::open_sibling`]). Serializes
/// irreversible broadcast initiation against concurrent withdrawal or deposit
/// replacement for the same deposit ID without holding any SQLite write
/// transaction or global lock across node RPCs.
#[derive(Default)]
pub(crate) struct TowerGuard {
	locks: std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<std::sync::Mutex<()>>>>,
}

impl TowerGuard {
	fn entry(&self, id: &str) -> std::sync::Arc<std::sync::Mutex<()>> {
		let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
		map.entry(id.to_string()).or_default().clone()
	}

	fn cleanup(&self, id: &str) {
		let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
		if let Some(arc) = map.get(id) {
			if std::sync::Arc::strong_count(arc) <= 2 {
				map.remove(id);
			}
		}
	}

	pub(crate) fn with_lock<T>(&self, id: &str, f: impl FnOnce() -> T) -> T {
		let entry = self.entry(id);
		struct Cleanup<'a>(&'a TowerGuard, &'a str);
		impl Drop for Cleanup<'_> {
			fn drop(&mut self) {
				self.0.cleanup(self.1);
			}
		}
		let _cleanup = Cleanup(self, id);
		let _guard = entry.lock().unwrap_or_else(|e| e.into_inner());
		f()
	}

	/// Non-blocking acquire for HTTP handlers: returns `None` immediately if
	/// the background pass is mid-broadcast on `id`, preventing head-of-line
	/// blocking of unrelated HTTP calls while preserving strict
	/// broadcast-vs-withdrawal ordering.
	pub(crate) fn try_with_lock<T>(&self, id: &str, f: impl FnOnce() -> T) -> Option<T> {
		let entry = self.entry(id);
		struct Cleanup<'a>(&'a TowerGuard, &'a str);
		impl Drop for Cleanup<'_> {
			fn drop(&mut self) {
				self.0.cleanup(self.1);
			}
		}
		let _cleanup = Cleanup(self, id);
		let _guard = match entry.try_lock() {
			Ok(g) => g,
			Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
			Err(std::sync::TryLockError::WouldBlock) => return None,
		};
		Some(f())
	}
}

/// Ordered, deduplicated script plan for rolling-window `scan_also` batching.
/// Tracks the full deduplicated script-index list for every deposit row and
/// checks actual [`super::chain::ChainSource::is_scanned`] state before each
/// row, so shared prefix scripts (such as a round's batch root), window-
/// straddling deposits, out-of-order active rows, and mid-pass view drops
/// always fill every bounded `scantxoutset` window with unscanned scripts.
#[derive(Default)]
struct ScanPlan {
	scripts: Vec<Script>,
	index_of: BTreeMap<Script, usize>,
	row_indices: BTreeMap<String, Vec<usize>>,
}

impl ScanPlan {
	fn is_empty(&self) -> bool {
		self.scripts.is_empty()
	}

	fn push_for(&mut self, row_id: &str, s: Script) {
		let idx = match self.index_of.get(&s) {
			Some(&i) => i,
			None => {
				let i = self.scripts.len();
				self.index_of.insert(s.clone(), i);
				self.scripts.push(s);
				i
			},
		};
		let list = self.row_indices.entry(row_id.to_string()).or_default();
		if !list.contains(&idx) {
			list.push(idx);
		}
	}

	fn extend_from(&mut self, other: &ScanPlan) {
		for s in &other.scripts {
			if !self.index_of.contains_key(s) {
				let i = self.scripts.len();
				self.index_of.insert(s.clone(), i);
				self.scripts.push(s.clone());
			}
		}
		for (id, indices) in &other.row_indices {
			let list = self.row_indices.entry(id.clone()).or_default();
			for &old_idx in indices {
				if let Some(script) = other.scripts.get(old_idx) {
					if let Some(&new_idx) = self.index_of.get(script) {
						if !list.contains(&new_idx) {
							list.push(new_idx);
						}
					}
				}
			}
		}
	}

	/// If `row_id` has any scripts not yet cached in `chain`'s current view,
	/// populates `chain.scan_also(...)` with those unscanned scripts plus up
	/// to `scan_most - reserve` additional unscanned scripts from this plan so
	/// the upcoming `coins_at` call batches a full bounded window.
	fn ensure_row(&self, chain: &super::chain::ChainSource, row_id: &str, reserve: usize) {
		let Some(indices) = self.row_indices.get(row_id) else { return };
		let uncovered: Vec<usize> = indices.iter().copied()
			.filter(|&i| i < self.scripts.len() && !chain.is_scanned(&self.scripts[i]))
			.collect();
		if uncovered.is_empty() {
			return;
		}
		let cap = (chain.scan_most() as usize).saturating_sub(reserve).max(1);
		let mut batch = Vec::with_capacity(cap.min(self.scripts.len()));
		let mut in_batch = BTreeSet::new();
		for &i in &uncovered {
			if in_batch.insert(i) {
				batch.push(self.scripts[i].clone());
				if batch.len() >= cap {
					break;
				}
			}
		}
		if batch.len() < cap {
			let start = uncovered.iter().copied().min().unwrap_or(0);
			for i in (start..self.scripts.len()).chain(0..start) {
				if !chain.is_scanned(&self.scripts[i]) && in_batch.insert(i) {
					batch.push(self.scripts[i].clone());
					if batch.len() >= cap {
						break;
					}
				}
			}
		}
		chain.scan_also(batch);
	}
}

/// What [`Wallet::tower_path`] did of a deposit's path.
struct Brought {
	/// A line a step broadcast, in order.
	steps: Vec<Value>,
	/// Where the leaf is, once every step of the path is out.
	leaf: Option<OutPoint>,
	/// Why the rest of the path is not out, when it is not: a step past
	/// what the watchtower's coins may pay, or one the node refused.
	held: Option<String>,
	/// Whether the deposit was withdrawn concurrently before the path finished.
	withdrawn: bool,
}

fn txs_of(v: &Value) -> Result<Vec<Transaction>, Error> {
	v.as_array().cloned().unwrap_or_default().iter().map(|t| {
		let raw = unhex(t.as_str().unwrap_or(""))?;
		elements::encode::deserialize(&raw).map_err(|e| Error::Parse(format!("a base transaction: {}", e)))
	}).collect()
}

/// Where the wallet notes that a restore returned before its coins were
/// deposited with the watchtowers: the deposits are made at once after it
/// (the command `deposits`), and while the note stands, every `sync` makes
/// them first, before it asks the operator anything, so a wallet closed
/// before they were made makes them as soon as it is opened again.
pub(crate) const DEPOSITS_OWED: &str = "deposits_owed";

impl Wallet {
	// -----------------------------------------------------------------------
	// The holder's side
	// -----------------------------------------------------------------------

	/// The watchtowers the wallet deposits with, and where the list comes
	/// from: the wallet's own setting, or the operator's `info` and the
	/// program's defaults.
	pub fn watchtowers(&self) -> Result<Value, Error> {
		let (list, from) = self.tower_list()?;
		Ok(json!({"watchtowers": list, "from": from, "defaults": self.default_towers()?}))
	}

	/// Names the watchtowers the program running the wallet adds to the
	/// operator's by default (each a base URL, as for
	/// [`Self::set_watchtowers`]); an empty list adds none. A user's own
	/// setting still replaces both.
	pub fn set_default_watchtowers(&mut self, urls: &[String]) -> Result<Value, Error> {
		for u in urls {
			ServerClient::new(u)?;
		}
		if urls.is_empty() {
			self.store.delete_meta(DEFAULT_WATCHTOWERS_META)?;
		} else {
			self.store.set_meta(DEFAULT_WATCHTOWERS_META, &json!(urls).to_string())?;
		}
		self.watchtowers()
	}

	fn default_towers(&self) -> Result<Vec<String>, Error> {
		Ok(match self.store.meta(DEFAULT_WATCHTOWERS_META)? {
			Some(v) => serde_json::from_str(&v).map_err(|e| Error::Store(format!("the default watchtowers: {}", e)))?,
			None => vec![],
		})
	}

	/// Names the watchtowers the wallet deposits with (each a base URL,
	/// `https://`, or `http://` to this machine); an empty list deposits with
	/// none. `None` goes back to the operator's list. A deposit already sent
	/// stays with its watchtower until its coin is no longer the wallet's.
	pub fn set_watchtowers(&mut self, urls: Option<&[String]>) -> Result<Value, Error> {
		match urls {
			None => self.store.delete_meta(WATCHTOWERS_META)?,
			Some(list) => {
				for u in list {
					ServerClient::new(u)?;
				}
				self.store.set_meta(WATCHTOWERS_META, &json!(list).to_string())?;
			},
		}
		self.watchtowers()
	}

	pub(crate) fn tower_list(&self) -> Result<(Vec<String>, &'static str), Error> {
		if let Some(v) = self.store.meta(WATCHTOWERS_META)? {
			let list: Vec<String> = serde_json::from_str(&v).map_err(|e| Error::Store(format!("the watchtowers: {}", e)))?;
			return Ok((list, "setting"));
		}
		let info = self.server.info().unwrap_or(Value::Null);
		let mut list: Vec<String> = info["watchtowers"].as_array().cloned().unwrap_or_default().iter()
			.filter_map(|u| u.as_str().map(str::to_string)).filter(|u| ServerClient::new(u).is_ok()).collect();
		let defaults = self.default_towers()?;
		let from = if defaults.is_empty() { "operator" } else { "operator and defaults" };
		for d in defaults {
			if !list.iter().any(|u| u.trim_end_matches('/') == d.trim_end_matches('/')) {
				list.push(d);
			}
		}
		Ok((list, from))
	}

	/// Whether watchtower `url` can hold this wallet's deposits, from its
	/// `info`: it watches this chain, for this wallet's operator (a sealed
	/// deposit cannot be checked when it is taken, so one sent to a
	/// watchtower of another operator would be refused only once it must
	/// act), and takes sealed deposits. Answers that `info`; `Err` says why
	/// not.
	fn tower_usable(&self, url: &str) -> Result<Value, String> {
		let info = ServerClient::new(url).and_then(|c| c.get("info")).map_err(|e| format!("its info does not answer: {}", e))?;
		if info["watchtower"] != json!(true) {
			return Err("it is not a watchtower".into());
		}
		if info["genesis_hash"].as_str() != Some(self.genesis.genesis_hash().to_string().as_str()) {
			return Err("it watches another chain".into());
		}
		if info["operator"].as_str() != Some(self.operator.to_string().as_str()) {
			return Err(format!("it watches for another operator ({})", info["operator"].as_str().unwrap_or("none named")));
		}
		if info["sealed"].as_u64().unwrap_or(0) < 1 {
			return Err("it takes no sealed deposit".into());
		}
		Ok(info)
	}

	/// The deposit of the coin `row`: its record, with the authorisations of
	/// a batch leaf of the wallet's own signed again for an hour before its
	/// batch's first expiry, and the transactions it rests on. `None` for a
	/// coin that rests on no batch and has no lineage: no sweep takes it, and
	/// no sender up a lineage can take it back.
	fn deposit_of(&self, row: &super::store::CoinRow) -> Result<Option<(CoinRecord, Vec<Transaction>, Vec<Vec<u8>>)>, Error> {
		let record = Self::record_of(row)?;
		let mut sch = vec![];
		schedules(&record, &mut sch);
		if sch.is_empty() && !has_lineage(&record) {
			return Ok(None);
		}
		let bases = self.accepted_bases(&record, &row.bases)?;
		let now = self.now()?;
		let coin = self.resolve(&record, &bases, &self.followed_policy(row.expiry, now)).map_err(|e| Error::Refused(e.to_string()))?;
		let opens = triggers(&record, &coin);
		let at = |s: &ClockSchedule| -> Result<MedianTime, Error> {
			MedianTime::from_consensus(s.expiries()[0].to_consensus_u32().saturating_sub(DEPOSIT_LEAD)).map_err(|e| Error::Node(e.to_string()))
		};
		let record = match (record, &coin.origin) {
			(CoinRecord::Leaf { record, preimage, .. }, ValidOrigin::Leaf { valid, .. }) => {
				let key = self.coin_key(&row.owner_nonce)?;
				let auths = NewValid::Tree(valid.clone()).sign_auths(&key, at(&record.schedule)?);
				CoinRecord::Leaf { record, preimage, auths }
			},
			(CoinRecord::Accumulator { record, preimage, .. }, ValidOrigin::Accumulator { valid, .. }) => {
				let key = self.coin_key(&row.owner_nonce)?;
				let auth = NewValid::Accumulator(valid.clone()).sign_auths(&key, at(&record.schedule)?)[0];
				CoinRecord::Accumulator { record, preimage, auth }
			},
			(r, _) => r,
		};
		Ok(Some((record, bases, opens)))
	}

	/// Deposits the wallet's coins with its watchtowers now, and says which
	/// of `ids` (a trade's coins) a watchtower holds: called before a trade
	/// is reported done, since a trade whose checkpoints carry their owners'
	/// exit can be undone by an early checkpoint nobody answers within the
	/// exit delay, and the coin a trade paid, and any coin paid on from it,
	/// is lost then. Where none holds them, the answer says so: the trade
	/// then rests on this wallet answering at its next sync or re-check.
	pub(crate) fn deposit_now(&mut self, ids: &[String]) -> Value {
		// Outside the slice of a sliced `sync`'s step under way: the trade's
		// coins are deposited now, whatever is left of the slice.
		let slice = self.slice.borrow_mut().take();
		let ran = self.progress_deposits().unwrap_or_else(|e| vec![json!({"error": e.to_string()})]);
		*self.slice.borrow_mut() = slice;
		let (mut held, mut not) = (vec![], vec![]);
		for id in ids {
			match self.store.deposit_sent_to(id) {
				Ok(t) if !t.is_empty() => held.push(json!({"leaf_id": id, "watchtowers": t})),
				_ => not.push(id.clone()),
			}
		}
		let mut v = json!({"held": held});
		if !not.is_empty() {
			v["not_held"] = json!(not);
			v["note"] = json!("no watchtower holds these coins of the trade yet: until one does, the trade rests on this wallet: \
				should the other side publish its checkpoint early, the wallet answers it at its next sync or re-check, which must come \
				within the exit delay; name a watchtower (watchtowers) or keep the wallet syncing");
		}
		if ran.iter().any(|r| !r["error"].is_null() || !r["passed_over"].is_null()) {
			v["deposits"] = json!(ran);
		}
		v
	}

	/// [`Self::progress_deposits`], for a program: what it did, a line a coin
	/// and watchtower (the command `deposits`).
	pub fn deposits(&mut self) -> Result<Value, Error> {
		self.deposits_within(None)
	}

	/// Every live coin resting on a batch deposited with each watchtower the
	/// wallet names, once; every deposit of a coin no longer the wallet's
	/// withdrawn. What it did, a line a coin and watchtower; a watchtower
	/// that cannot be reached is tried again at the next `sync`.
	pub(crate) fn progress_deposits(&mut self) -> Result<Vec<Value>, Error> {
		let (named, _) = self.tower_list()?;
		// Each lock held open has its deposit built or refreshed first: its
		// endings are signed over where its leaf comes on the chain now.
		let mut out = if named.is_empty() { vec![] } else { self.refresh_lock_deposits()? };
		out.extend(self.progress_offboard_deposits(&named).unwrap_or_else(|e| vec![json!({"error": e.to_string()})]));
		out.extend(self.progress_channel_deposits(&named).unwrap_or_else(|e| vec![json!({"error": e.to_string()})]));
		// Each watchtower's info is read once a sync, and only when a coin
		// has a deposit still to send it; one that cannot hold the wallet's
		// deposits is passed over, saying why.
		let mut towers = vec![];
		if !named.is_empty() {
			let mut wanted = BTreeSet::new();
			for row in self.store.coins_in_states(&["live", super::lock::LOCK_IN, super::lock::LOCK_OUT])? {
				let sent = self.store.deposit_sent_to(&row.leaf_id)?;
				wanted.extend(named.iter().filter(|t| !sent.contains(t)).cloned());
			}
			for t in named.iter().filter(|t| wanted.contains(*t)) {
				match self.tower_usable(t) {
					Ok(_) => towers.push(t.clone()),
					Err(why) => out.push(json!({"watchtower": t, "passed_over": why})),
				}
			}
		}
		let mut to_send: BTreeMap<String, Vec<(String, Value)>> = BTreeMap::new();
		if !towers.is_empty() {
			for row in self.store.coins_in_states(&["live", super::lock::LOCK_IN, super::lock::LOCK_OUT])? {
				let sent = self.store.deposit_sent_to(&row.leaf_id)?;
				let todo: Vec<&String> = towers.iter().filter(|t| !sent.contains(t)).collect();
				if todo.is_empty() {
					continue;
				}
				// In slices: a coin at a time; what was made is sent below.
				match self.slice_item(&row.leaf_id) {
					super::slice::Item::Go => {},
					super::slice::Item::Skip => continue,
					super::slice::Item::Stop => break,
				}
				let body = match self.store.deposit(&row.leaf_id)? {
					Some((_, b)) => b,
					None => {
						let (record, bases, opens) = match self.deposit_of(&row) {
							Ok(Some(d)) => d,
							Ok(None) => continue,
							Err(e) => {
								out.push(json!({"leaf_id": row.leaf_id, "error": e.to_string()}));
								continue;
							},
						};
						// Sealed: no watchtower reads the coin before one of
						// the events it answers is on the chain.
						let bytes = record.to_bytes().map_err(|e| Error::Refused(e.to_string()))?;
						let payload = json!({"record": hex(&bytes),
							"bases": bases.iter().map(|t| hex(&elements::encode::serialize(t))).collect::<Vec<_>>()}).to_string();
						let salt = super::random32();
						let wkey = withdraw_key(&self.coin_key(&row.owner_nonce)?, &salt)?;
						let (sealed, id) = seal(&self.genesis, payload.as_bytes(), &opens, &wkey.x_only_public_key().0, &salt)?;
						let body = json!({"genesis_hash": self.genesis.genesis_hash().to_string(), "sealed": sealed}).to_string();
						self.store.put_deposit(&row.leaf_id, &hex(&id), &body)?;
						body
					},
				};
				let v: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
				for t in todo {
					to_send.entry(t.clone()).or_default().push((row.leaf_id.clone(), v.clone()));
				}
			}
		}
		// Every deposit for a watchtower in as few requests as it takes
		// ([`Self::tower_calls`]).
		for (t, items) in to_send {
			let bodies: Vec<Value> = items.iter().map(|(_, v)| v.clone()).collect();
			for ((leaf, _), a) in items.iter().zip(self.tower_calls(&t, "deposit", &bodies)) {
				match a {
					Ok(a) => {
						self.store.put_deposit_sent(leaf, &t)?;
						out.push(json!({"leaf_id": leaf, "watchtower": t, "deposited": a["deposit"]}));
					},
					Err(e) => out.push(json!({"leaf_id": leaf, "watchtower": t, "error": e.to_string()})),
				}
			}
		}
		// A slice that stopped before every coin leaves the withdrawals and
		// the restore's note to the slice that reaches the end.
		if self.slice_cut() {
			return Ok(out);
		}
		// Withdrawals: every deposit whose coin is no longer the wallet's,
		// signed first, then sent in as few requests as each watchtower takes.
		let mut withdrawals: BTreeMap<String, Vec<(String, Value)>> = BTreeMap::new();
		let mut leaves: Vec<String> = vec![];
		for (leaf, id) in self.store.deposits()? {
			if leaf.starts_with(OFFBOARD_KEY) || leaf.starts_with(CHANNEL_KEY) || leaf.starts_with(CHANNEL_OLD_KEY) {
				continue;
			}
			let row = self.store.coin(&leaf)?;
			if row.as_ref().is_some_and(|r| !DONE.contains(&r.state.as_str())) {
				continue;
			}
			let mut pending = 0;
			// A sealed deposit is withdrawn with the key derived for it, a
			// plain one with the coin's own.
			let salt = self.store.deposit(&leaf)?.and_then(|(_, b)| serde_json::from_str::<Value>(&b).ok())
				.and_then(|b| b["sealed"]["salt"].as_str().and_then(|s| unhex32(s).ok()));
			let key = match (&row, salt) {
				(Some(r), Some(salt)) => Some(withdraw_key(&self.coin_key(&r.owner_nonce)?, &salt)?),
				(Some(r), None) => Some(self.coin_key(&r.owner_nonce)?),
				(None, _) => None,
			};
			for t in self.store.deposit_sent_to(&leaf)? {
				let Some(key) = &key else {
					self.store.delete_deposit_sent(&leaf, &t)?;
					continue;
				};
				let owner = key.x_only_public_key().0;
				let did = unhex32(&id)?;
				let sig = sign(key, &withdraw_digest(&self.genesis, &owner, &did));
				let body = json!({"deposit": id, "owner": owner.to_string(), "signature": hex(sig.as_ref())});
				withdrawals.entry(t).or_default().push((leaf.clone(), body));
				pending += 1;
			}
			if pending > 0 {
				leaves.push(leaf);
			} else {
				self.store.delete_deposit(&leaf)?;
			}
		}
		let mut left: BTreeMap<String, usize> = BTreeMap::new();
		for (t, items) in withdrawals {
			let bodies: Vec<Value> = items.iter().map(|(_, b)| b.clone()).collect();
			for ((leaf, body), a) in items.iter().zip(self.tower_calls(&t, "withdraw", &bodies)) {
				match a {
					Ok(_) | Err(Error::Server { .. }) => {
						self.store.delete_deposit_sent(leaf, &t)?;
						out.push(json!({"leaf_id": leaf, "watchtower": t, "withdrawn": body["deposit"]}));
					},
					Err(e) => {
						*left.entry(leaf.clone()).or_default() += 1;
						out.push(json!({"leaf_id": leaf, "watchtower": t, "error": e.to_string()}));
					},
				}
			}
		}
		for leaf in leaves {
			if !left.contains_key(&leaf) {
				self.store.delete_deposit(&leaf)?;
			}
		}
		// A restore's deposits are made once a run reaches every watchtower
		// with every coin ([`DEPOSITS_OWED`]).
		if out.iter().all(|v| v["error"].is_null() && v["passed_over"].is_null()) {
			self.store.delete_meta(DEPOSITS_OWED)?;
		}
		Ok(out)
	}

	/// Each coin given up for an offboard whose preimage the wallet waits for
	/// ([`Self::offboard_waits`]) deposited, in the clear, with each of the
	/// watchtowers `named` that takes such deposits, once; the deposit of one
	/// whose offboard is over withdrawn, which the operator's calling its
	/// participation void or expired does not make it. The record goes with the
	/// authorisations the wallet keeps with it, good at once. A watchtower
	/// whose `info` does not answer is passed over, and said.
	fn progress_offboard_deposits(&mut self, named: &[String]) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		let mut open = BTreeSet::new();
		let mut infos: BTreeMap<String, bool> = BTreeMap::new();
		for w in self.offboard_waits()? {
			open.extend(w.given.iter().map(|l| format!("{}{}", OFFBOARD_KEY, l)));
			for leaf in &w.coins {
				let Some(row) = self.store.coin(leaf)? else { continue };
				let record = Self::record_of(&row)?;
				if matches!(record, CoinRecord::Board(_)) {
					continue;
				}
				let key = format!("{}{}", OFFBOARD_KEY, leaf);
				let bases = self.accepted_bases(&record, &row.bases)?;
				let dep_id = offboard_deposit_id(&row.record);
				let dep_id_hex = hex(&dep_id);
				let genesis_str = self.genesis.genesis_hash().to_string();
				let record_hex = hex(&row.record);
				let bases_hex: Vec<String> = bases.iter().map(|t| hex(&elements::encode::serialize(t))).collect();
				let round_str = w.round.to_string();
				let unlock_hex = hex(&w.unlock_hash);
				let stored = self.store.deposit(&key)?;
				let mut prev_seq = 0u64;
				let existing = stored.and_then(|(id, b)| {
					if id != dep_id_hex {
						return None;
					}
					let v: Value = serde_json::from_str(&b).ok()?;
					let o = v.get("offboard")?;
					prev_seq = o["seq"].as_u64().unwrap_or(0);
					let same = v["genesis_hash"].as_str() == Some(genesis_str.as_str())
						&& v["record"].as_str() == Some(record_hex.as_str())
						&& v["bases"] == json!(bases_hex)
						&& o["round"].as_str() == Some(round_str.as_str())
						&& o["vouts"] == json!(w.vouts)
						&& o["unlock_hash"].as_str() == Some(unlock_hex.as_str())
						&& o["slack_seconds"].as_u64() == Some(u64::from(w.slack))
						&& prev_seq >= 1
						&& o["signature"].as_str().is_some_and(|s| !s.is_empty());
					same.then_some(v)
				});
				let body = if let Some(v) = existing {
					v
				} else {
					let seq = prev_seq.saturating_add(1);
					let coin_key = self.coin_key(&row.owner_nonce)?;
					let owner = coin_key.x_only_public_key().0;
					let sig = sign(&coin_key, &offboard_deposit_digest(&self.genesis, &owner, &dep_id, &w.round, &w.vouts, &w.unlock_hash, w.slack, seq, &bases));
					let body = json!({"genesis_hash": genesis_str, "record": record_hex,
						"bases": bases_hex,
						"offboard": {"round": round_str, "vouts": w.vouts, "unlock_hash": unlock_hex, "slack_seconds": w.slack,
							"seq": seq, "signature": hex(sig.as_ref())}});
					// Another round of the participation: the deposit says so.
					self.store.put_deposit(&key, &dep_id_hex, &body.to_string())?;
					self.store.delete_deposit_sent_all(&key)?;
					body
				};
				let sent = self.store.deposit_sent_to(&key)?;
				for t in named.iter().filter(|t| !sent.contains(t)) {
					let takes = match infos.get(t) {
						Some(b) => *b,
						None => {
							// One whose info does not answer is passed over, and
							// said: a restore's deposits stay owed until it is
							// reached.
							let b = match self.tower_usable(t) {
								Ok(i) => i["offboards"].as_u64().unwrap_or(0) >= 1,
								Err(why) => {
									out.push(json!({"watchtower": t, "passed_over": why}));
									false
								},
							};
							infos.insert(t.clone(), b);
							b
						},
					};
					if !takes {
						continue;
					}
					match self.tower_calls(t, "deposit", std::slice::from_ref(&body)).remove(0) {
						Ok(a) => {
							self.store.put_deposit_sent(&key, t)?;
							out.push(json!({"leaf_id": leaf, "watchtower": t, "deposited": a["deposit"], "offboard": w.participation}));
						},
						Err(e) => out.push(json!({"leaf_id": leaf, "watchtower": t, "error": e.to_string()})),
					}
				}
			}
		}
		for (key, id) in self.store.deposits()? {
			let Some(leaf) = key.strip_prefix(OFFBOARD_KEY).filter(|_| !open.contains(&key)) else { continue };
			let mut left = false;
			if let Some(row) = self.store.coin(leaf)? {
				let owner_key = self.coin_key(&row.owner_nonce)?;
				let owner = owner_key.x_only_public_key().0;
				let sig = sign(&owner_key, &withdraw_digest(&self.genesis, &owner, &unhex32(&id)?));
				let body = json!({"deposit": id, "owner": owner.to_string(), "signature": hex(sig.as_ref())});
				for t in self.store.deposit_sent_to(&key)? {
					match self.tower_calls(&t, "withdraw", std::slice::from_ref(&body)).remove(0) {
						Ok(_) | Err(Error::Server { .. }) => {
							self.store.delete_deposit_sent(&key, &t)?;
							out.push(json!({"leaf_id": leaf, "watchtower": t, "withdrawn": id}));
						},
						Err(e) => {
							left = true;
							out.push(json!({"leaf_id": leaf, "watchtower": t, "error": e.to_string()}));
						},
					}
				}
			} else {
				self.store.delete_deposit_sent_all(&key)?;
			}
			if !left {
				self.store.delete_deposit(&key)?;
			}
		}
		Ok(out)
	}

	/// Each channel coin the wallet holds whose channel has a state past its
	/// opening or a credit, deposited, sealed, with each of the watchtowers
	/// `named` that takes channel deposits (`info` `channels`): the coin's
	/// record and bases as its own deposit's, and of its channel every state
	/// both sides signed, both signatures of the latest and the latest note
	/// ([`Wallet::channel_deposit_part`]), opened by the leaf's own output on
	/// the chain ([`channel_trigger`]). Whoever brings the leaf on the chain
	/// starts its exit delay, and its settle needs no signature, so a holder
	/// away for longer than the exit delay and the credit window would
	/// otherwise rest on itself alone to publish its latest state over an
	/// older one and to claim its credit. A newer state or note makes a new
	/// deposit, and the one it replaces is withdrawn from each watchtower
	/// once the new one is held there, never before: a watchtower the new one
	/// has not reached keeps answering with the old. The deposit of a coin no
	/// longer the wallet's (spent, exited, lost) is withdrawn at once. A
	/// deposit made once the channel's leaf is in a block already names the
	/// transaction that holds it (`trigger_txid`): a watchtower reads only the
	/// blocks after it took a deposit, and opens it from that transaction at
	/// once. A watchtower whose `info` does not answer is passed over, and
	/// said, so a restore's deposits stay owed until it is reached.
	fn progress_channel_deposits(&mut self, named: &[String]) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		let mut infos: BTreeMap<String, bool> = BTreeMap::new();
		let mut current = BTreeSet::new();
		for row in self.store.coins_not_in(&super::store::GONE)? {
			let Some((policy, part, made)) = self.channel_deposit_part(&row)? else { continue };
			let key = format!("{}{}", CHANNEL_KEY, row.leaf_id);
			current.insert(key.clone());
			if named.is_empty() {
				continue;
			}
			let made_of = json!([made.0.to_string(), made.1.to_string()]);
			let body = match self.store.deposit(&key)? {
				Some((_, b)) if serde_json::from_str::<Value>(&b).is_ok_and(|v| v["made_of"] == made_of) => b,
				prior => {
					// A newer state or note: the deposit it replaces waits for
					// its withdrawal, from each watchtower it went to.
					if let Some((id, b)) = prior {
						let old = format!("{}{}:{}", CHANNEL_OLD_KEY, row.leaf_id, id);
						self.store.put_deposit(&old, &id, &b)?;
						for t in self.store.deposit_sent_to(&key)? {
							self.store.put_deposit_sent(&old, &t)?;
						}
						self.store.delete_deposit_sent_all(&key)?;
						self.store.delete_deposit(&key)?;
					}
					let (record, bases, _) = match self.deposit_of(&row) {
						Ok(Some(d)) => d,
						Ok(None) => continue,
						Err(e) => {
							out.push(json!({"leaf_id": row.leaf_id, "channel": made.0, "error": e.to_string()}));
							continue;
						},
					};
					// One that cannot be sealed (too large for a watchtower to
					// take) is said, and the others go on; the deposit it
					// replaces stays where it is held.
					let (sealed, id) = match self.seal_channel(&row, &policy, &record, &bases, &part) {
						Ok(s) => s,
						Err(e @ Error::Store(_)) => return Err(e),
						Err(e) => {
							out.push(json!({"leaf_id": row.leaf_id, "channel": made.0, "error": e.to_string()}));
							continue;
						},
					};
					let body = json!({"genesis_hash": self.genesis.genesis_hash().to_string(), "sealed": sealed, "made_of": made_of})
						.to_string();
					self.store.put_deposit(&key, &hex(&id), &body)?;
					body
				},
			};
			let v: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
			// What the wallet keeps beside the deposit (what it is made of)
			// is not sent.
			let mut send = json!({"genesis_hash": v["genesis_hash"], "sealed": v["sealed"]});
			let sent = self.store.deposit_sent_to(&key)?;
			let mut looked = false;
			for t in named.iter().filter(|t| !sent.contains(t)) {
				let takes = match infos.get(t) {
					Some(b) => *b,
					None => {
						let b = match self.tower_usable(t) {
							Ok(i) => i["channels"].as_u64().unwrap_or(0) >= 1,
							Err(why) => {
								out.push(json!({"watchtower": t, "passed_over": why}));
								false
							},
						};
						infos.insert(t.clone(), b);
						b
					},
				};
				if !takes {
					continue;
				}
				// The leaf in a block already: the deposit names where.
				if !looked {
					looked = true;
					if let Some(txid) = self.channel_leaf_in_block(&row) {
						send["trigger_txid"] = json!(txid.to_string());
					}
				}
				match self.tower_calls(t, "deposit", std::slice::from_ref(&send)).remove(0) {
					Ok(a) => {
						self.store.put_deposit_sent(&key, t)?;
						out.push(json!({"leaf_id": row.leaf_id, "watchtower": t, "deposited": a["deposit"], "channel": made.0}));
					},
					Err(e) => out.push(json!({"leaf_id": row.leaf_id, "watchtower": t, "channel": made.0, "error": e.to_string()})),
				}
			}
		}
		// Withdrawals: each deposit a newer one replaced, from each watchtower
		// that holds the newer one, and the deposit of a channel coin no
		// longer the wallet's, from every watchtower.
		for (key, id) in self.store.deposits()? {
			let (leaf, replaced) = match (key.strip_prefix(CHANNEL_OLD_KEY), key.strip_prefix(CHANNEL_KEY)) {
				(Some(rest), _) => (rest.split(':').next().unwrap_or("").to_string(), true),
				(None, Some(l)) if !current.contains(&key) => (l.to_string(), false),
				_ => continue,
			};
			// Where the deposit that replaced it is held, while its coin is
			// still the wallet's: only there does the old one go.
			let newer = format!("{}{}", CHANNEL_KEY, leaf);
			let held_newer: Option<BTreeSet<String>> = match replaced && current.contains(&newer) {
				true => Some(self.store.deposit_sent_to(&newer)?.into_iter().collect()),
				false => None,
			};
			let salt = self.store.deposit(&key)?.and_then(|(_, b)| serde_json::from_str::<Value>(&b).ok())
				.and_then(|b| b["sealed"]["salt"].as_str().and_then(|s| unhex32(s).ok()));
			let mut left = false;
			match (self.store.coin(&leaf)?, salt) {
				(Some(row), Some(salt)) => {
					let wkey = withdraw_key(&self.coin_key(&row.owner_nonce)?, &salt)?;
					let owner = wkey.x_only_public_key().0;
					let sig = sign(&wkey, &withdraw_digest(&self.genesis, &owner, &unhex32(&id)?));
					let body = json!({"deposit": id, "owner": owner.to_string(), "signature": hex(sig.as_ref())});
					for t in self.store.deposit_sent_to(&key)? {
						if held_newer.as_ref().is_some_and(|h| !h.contains(&t)) {
							left = true;
							continue;
						}
						match self.tower_calls(&t, "withdraw", std::slice::from_ref(&body)).remove(0) {
							Ok(_) | Err(Error::Server { .. }) => {
								self.store.delete_deposit_sent(&key, &t)?;
								out.push(json!({"leaf_id": leaf, "watchtower": t, "withdrawn": id, "channel": true}));
							},
							Err(e) => {
								left = true;
								out.push(json!({"leaf_id": leaf, "watchtower": t, "channel": true, "error": e.to_string()}));
							},
						}
					}
				},
				_ => self.store.delete_deposit_sent_all(&key)?,
			}
			if !left {
				self.store.delete_deposit(&key)?;
			}
		}
		Ok(out)
	}

	/// The sealed deposit of channel coin `row` ([`Self::progress_channel_deposits`]):
	/// `{"record", "bases", "channel": part}`, sealed under the channel's
	/// trigger alone, withdrawn with a key derived from the coin's own. The
	/// body's `sealed` and the deposit's id. The oldest states of `part` are
	/// left out, its latest always kept, as far as it takes for the deposit
	/// to be one a watchtower takes ([`channel_payload`]).
	pub(crate) fn seal_channel(&self, row: &super::store::CoinRow, policy: &arca_covenant::ChannelPolicy, record: &CoinRecord,
		bases: &[Transaction], part: &Value) -> Result<(Value, [u8; 32]), Error>
	{
		let payload = channel_payload(record, bases, part)?;
		let salt = super::random32();
		let wkey = withdraw_key(&self.coin_key(&row.owner_nonce)?, &salt)?;
		seal(&self.genesis, payload.as_bytes(), &[channel_trigger(policy)], &wkey.x_only_public_key().0, &salt)
	}

	/// The transaction, in a block of the active chain, that holds the leaf
	/// of channel coin `row`: `None` while the leaf is not on the chain, or
	/// cannot be followed there now.
	fn channel_leaf_in_block(&self, row: &super::store::CoinRow) -> Option<Txid> {
		let record = Self::record_of(row).ok()?;
		let bases = self.accepted_bases(&record, &row.bases).ok()?;
		let now = self.now().ok()?;
		let coin = self.resolve(&record, &bases, &self.followed_policy(row.expiry, now)).ok()?;
		let at = self.published_leaf(&coin).ok()??;
		self.chain.finality(&at.txid).ok()?.in_chain().then_some(at.txid)
	}

	/// The answers of watchtower `t` to `call` (`deposit` or `withdraw`) of
	/// each of `bodies`, in order. Asked in as few requests as it takes: the
	/// many-item call (`deposits`, `withdrawals`: [`TOWER_BATCH_MOST`] items and
	/// [`TOWER_BATCH_BYTES`] at most a request, an answer an item). A
	/// watchtower that does not know it (refused `malformed`, no such call) is
	/// asked one item a request, as before, by this process from then on.
	/// Each answer is what that one call would have answered: its result,
	/// or its refusal as [`Error::Server`], or [`Error::Unreachable`] when the
	/// watchtower could not answer it.
	pub(crate) fn tower_calls(&self, t: &str, call: &str, bodies: &[Value]) -> Vec<Result<Value, Error>> {
		tower_calls(&self.towers_one_at_a_time, t, call, bodies)
	}
}

/// [`Wallet::tower_calls`], the watchtowers asked one item a request kept
/// in `one_at_a_time`.
pub(crate) fn tower_calls(one_at_a_time: &std::cell::RefCell<BTreeSet<String>>, t: &str, call: &str, bodies: &[Value])
	-> Vec<Result<Value, Error>> {
	let many = if call == "deposit" { "deposits" } else { "withdrawals" };
	let mut out: Vec<Result<Value, Error>> = Vec::with_capacity(bodies.len());
	let client = ServerClient::new(t);
	let mut i = 0;
	while i < bodies.len() {
		let single = bodies.len() - i == 1 || one_at_a_time.borrow().contains(t);
		if !single {
			// The next pack: up to the most items, and the bytes a request takes.
			let mut j = i;
			let mut bytes = 0usize;
			while j < bodies.len() && j - i < TOWER_BATCH_MOST {
				let n = bodies[j].to_string().len() + 1;
				if j > i && bytes + n > TOWER_BATCH_BYTES {
					break;
				}
				bytes += n;
				j += 1;
			}
			let asked = client.as_ref().map_err(|e| Error::Unreachable(e.to_string()))
				.and_then(|c| c.post(many, &json!({ many: bodies[i..j].to_vec() })));
			match asked {
				Ok(v) if v["answers"].as_array().is_some_and(|a| a.len() == j - i) => {
					for a in v["answers"].as_array().cloned().unwrap_or_default() {
						out.push(match (&a["error"], a.get("ok")) {
							(Value::Null, Some(ok)) => Ok(ok.clone()),
							(e, _) => {
								let code = e["code"].as_str().unwrap_or("").to_string();
								let message = e["message"].as_str().unwrap_or("").to_string();
								if super::client::REFUSALS.contains(&code.as_str()) {
									Err(Error::Server { call: call.to_string(), status: 422, code, message })
								} else {
									Err(Error::Unreachable(format!("{}: {}", call, message)))
								}
							},
						});
					}
					i = j;
					continue;
				},
				// A watchtower without the many-item call: one at a time.
				Err(Error::Server { code, message, .. }) if code == "malformed" && message.contains("no call") => {
					one_at_a_time.borrow_mut().insert(t.to_string());
					continue;
				},
				Ok(_) => {
					for _ in i..j {
						out.push(Err(Error::Unreachable(format!("{}: the watchtower answered another number of items than it was asked", many))));
					}
					i = j;
					continue;
				},
				Err(e) => {
					for _ in i..j {
						out.push(Err(Error::Unreachable(e.to_string())));
					}
					i = j;
					continue;
				},
			}
		}
		out.push(client.as_ref().map_err(|e| Error::Unreachable(e.to_string())).and_then(|c| c.post(call, &bodies[i])));
		i += 1;
	}
	out
}

impl Wallet {
	// -----------------------------------------------------------------------
	// The watchtower's side
	// -----------------------------------------------------------------------

	/// The policy a watchtower checks a deposit under: the wallet's receipt
	/// policy with no horizon and any exit delay, as of the latest
	/// authorisation time the record carries or now, whichever is later, and
	/// never past the coin's first expiry, so a deposit made long before its
	/// batch expires is checked as it will be used.
	fn tower_policy(&self, record: &CoinRecord) -> Result<WalletPolicy, Error> {
		let mut sch = vec![];
		schedules(record, &mut sch);
		let first = sch.iter().map(|s| s.expiries()[0].to_consensus_u32()).min().unwrap_or(u32::MAX);
		let now = self.now()?.to_consensus_u32();
		let as_of = now.max(latest_auth(record)).min(first);
		let as_of = MedianTime::from_consensus(as_of).map_err(|e| Error::Node(e.to_string()))?;
		Ok(WalletPolicy {
			horizon: 0,
			min_exit_delay: RelativeTime::from_units(1).expect("one unit"),
			max_exit_delay: RelativeTime::from_units(u16::MAX).expect("the most units"),
			..self.receipt_policy(as_of)
		})
	}

	/// The coin a deposit holds, checked: every check a receiver runs, but
	/// whose coin it is, against the transactions the deposit names.
	fn tower_coin(&self, record: &CoinRecord, bases: &[Transaction]) -> Result<arca_covenant::ValidCoin, Error> {
		let policy = self.tower_policy(record)?;
		self.resolve(record, bases, &policy).map_err(|e| Error::Refused(format!("the deposit's coin does not check: {}", e)))
	}

	/// Takes a deposit (`{"genesis_hash", "record", "bases"}`): a coin
	/// record, checked as a receiver checks one, resting on a batch, and the
	/// transactions it rests on. Answers its id.
	///
	/// A plain deposit carries no signature of anyone's, so it is kept under
	/// its own id and removes or replaces no other deposit
	/// ([`super::store::Store::tower_put`]): a deposit goes only by its
	/// withdrawal, which its owner key signs ([`Self::tower_withdraw`]). And
	/// a lock's record is taken only as a lock's deposit, which the key of
	/// the side it is held for signs ([`Self::tower_deposit_lock`]): the
	/// lock's other side holds the same record, and a plain deposit of it
	/// would stand under the payee's key beside the deposit that ends the
	/// lock, where nothing but that deposit is ever meant to be.
	pub fn tower_deposit(&mut self, body: &Value) -> Result<Value, Error> {
		if body["genesis_hash"].as_str() != Some(self.genesis.genesis_hash().to_string().as_str()) {
			return Err(Error::Refused("wrong_chain: the deposit is for another chain".into()));
		}
		if !body["sealed"].is_null() {
			return self.tower_deposit_sealed(&body["sealed"], body["trigger_txid"].as_str());
		}
		if !body["lock"].is_null() {
			return self.tower_deposit_lock(body);
		}
		if !body["offboard"].is_null() {
			return self.tower_deposit_offboard(body);
		}
		let bytes = unhex(body["record"].as_str().unwrap_or(""))?;
		let record = CoinRecord::from_bytes(&bytes).map_err(|e| Error::Refused(format!("invalid_record: {}", e)))?;
		let mut sch = vec![];
		schedules(&record, &mut sch);
		if sch.is_empty() && !has_lineage(&record) {
			return Err(Error::Refused("invalid_record: the coin rests on no batch and has no lineage: no sweep takes it, and no \
				sender can take it back".into()));
		}
		if record.is_lock() {
			return Err(Error::Refused("invalid_record: the coin is a lock between two holders: a watchtower holds it only as a lock's \
				deposit, for one side, with that side's ending signed by its key".into()));
		}
		let (owner, _) = record.owner().ok_or_else(|| Error::Refused("invalid_record: the record names no owner".into()))?;
		let bases = txs_of(&body["bases"])?;
		let coin = self.tower_coin(&record, &bases).map_err(|e| Error::Refused(format!("invalid_record: {}", e)))?;
		if self.store.tower_count()? >= MAX_DEPOSITS {
			return Err(Error::Refused("request_too_large: the watchtower holds as many deposits as it takes".into()));
		}
		let id = hex(&deposit_id(&bytes));
		let bases_text = json!(body["bases"]).to_string();
		self.store.tower_put(&id, &owner.to_string(), &coin.id.to_string(), &bytes, &bases_text)?;
		Ok(json!({"deposit": id, "leaf_id": coin.id.to_string(), "state": "held"}))
	}

	/// Takes the deposit of a coin given up for an offboard
	/// (`{"genesis_hash", "record", "bases", "offboard": {"round", "vouts",
	/// "unlock_hash", "slack_seconds", "seq", "signature"}}`): the coin checked
	/// as a plain deposit's, authenticated by its owner key with a monotonic
	/// sequence number binding its bases, and when to bring it on the chain
	/// ([`Self::tower_offboard_one`]).
	fn tower_deposit_offboard(&mut self, body: &Value) -> Result<Value, Error> {
		let bad = |w: &str| Error::Refused(format!("invalid_record: {}", w));
		let bytes = unhex(body["record"].as_str().unwrap_or(""))?;
		let record = CoinRecord::from_bytes(&bytes).map_err(|e| bad(&e.to_string()))?;
		if matches!(record, CoinRecord::Board(_)) {
			return Err(bad("a board's coin leaves its board only by its owner's signature"));
		}
		let (owner, _) = record.owner().ok_or_else(|| bad("the record names no owner"))?;
		let bases = txs_of(&body["bases"])?;
		let coin = self.tower_coin(&record, &bases).map_err(|e| bad(&e.to_string()))?;
		if coin.leaf.lock.is_some() {
			return Err(bad("a lock coin is not deposited as an offboard"));
		}
		let off = &body["offboard"];
		let round = Txid::from_str(off["round"].as_str().unwrap_or("")).map_err(|_| bad("the offboard's round"))?;
		let vouts = off["vouts"].as_array().map(|a| a.iter().filter_map(|v| v.as_u64().and_then(|v| u32::try_from(v).ok())).collect::<Vec<_>>())
			.filter(|v| !v.is_empty() && v.len() <= MAX_OFFBOARD_VOUTS && Some(v.len()) == off["vouts"].as_array().map(Vec::len))
			.ok_or_else(|| bad(&format!("1 to {} outputs of the offboard's round", MAX_OFFBOARD_VOUTS)))?;
		let unlock_hash = unhex32(off["unlock_hash"].as_str().unwrap_or("")).map_err(|_| bad("the offboard's unlock hash"))?;
		let slack = off["slack_seconds"].as_u64().and_then(|s| u32::try_from(s).ok()).ok_or_else(|| bad("the offboard's slack"))?;
		let seq = off["seq"].as_u64().filter(|&s| s >= 1).ok_or_else(|| bad("the offboard's sequence"))?;
		let dep_id = offboard_deposit_id(&bytes);
		let sig_bytes = unhex(off["signature"].as_str().unwrap_or(""))
			.map_err(|_| Error::Refused("bad_signature: missing offboard deposit signature".into()))?;
		let sig = elements::secp256k1_zkp::schnorr::Signature::from_slice(&sig_bytes)
			.map_err(|e| Error::Refused(format!("bad_signature: {}", e)))?;
		let digest = offboard_deposit_digest(&self.genesis, &owner, &dep_id, &round, &vouts, &unlock_hash, slack, seq, &bases);
		if !arca_covenant::sign::verify_digest(&sig, &digest, &owner) {
			return Err(Error::Refused("bad_signature: the offboard deposit signature does not verify under the coin's owner key".into()));
		}
		let id = hex(&dep_id);
		let bases_text = json!(body["bases"]).to_string();
		let round_str = round.to_string();
		let unlock_hex = hex(&unlock_hash);
		self.tower_guard.try_with_lock(&id, || {
			self.store.tower_upsert_lock_with(&id, &owner.to_string(), &coin.id.to_string(), &bytes, &bases_text, "", Some(MAX_DEPOSITS), |prev_lock, prev_bases| {
				let mut bump_rev = false;
				if let Some(prev_lock) = prev_lock {
					if let Ok(prev_v) = serde_json::from_str::<Value>(prev_lock) {
						if let Some(prev_off) = prev_v.get("offboard") {
							let prev_seq = prev_off["seq"].as_u64().unwrap_or(0);
							if seq < prev_seq {
								return Err(Error::Refused("stale_deposit: offboard deposit sequence is older than stored".into()));
							}
							if seq == prev_seq {
								let same = prev_off["round"].as_str() == Some(round_str.as_str())
									&& prev_off["vouts"] == json!(vouts)
									&& prev_off["unlock_hash"].as_str() == Some(unlock_hex.as_str())
									&& prev_off["slack_seconds"].as_u64() == Some(u64::from(slack))
									&& prev_bases == Some(bases_text.as_str());
								if !same {
									return Err(Error::Refused("stale_deposit: conflicting offboard deposit at the same sequence".into()));
								}
							} else {
								bump_rev = true;
							}
						}
					}
				}
				Ok((json!({"offboard": {"round": round_str, "vouts": vouts, "unlock_hash": unlock_hex, "slack_seconds": slack, "seq": seq}}).to_string(), bump_rev, ()))
			})
		}).ok_or_else(|| Error::Io("busy: deposit is currently being broadcast, retry shortly".into()))??;
		Ok(json!({"deposit": id, "leaf_id": coin.id.to_string(), "state": "held", "offboard": round.to_string()}))
	}

	/// Takes a sealed deposit (`{"genesis_hash", "sealed": {"v", "salt",
	/// "withdraw", "hints", "wraps", "blob"}}`, [`seal`]): kept as it is,
	/// unread, until a pass sees one of its hints' triggers on the chain
	/// ([`Self::tower_open`]). Only its shape can be checked now. Answers its
	/// id.
	///
	/// A pass reads only the blocks after the deposit came, so a deposit
	/// whose trigger is in a block already names the transaction that holds
	/// it (`trigger_txid`, beside `sealed`): read once, now, and only from a
	/// block of the active chain, it opens the deposit at once when an output
	/// of it is one of the deposit's own triggers ([`Self::open_by_txid`]).
	/// The name is the depositor's word alone: one that is no txid, names a
	/// transaction in no block, or holds none of its triggers leaves the
	/// deposit sealed, taken as any other.
	fn tower_deposit_sealed(&mut self, sealed: &Value, trigger_txid: Option<&str>) -> Result<Value, Error> {
		let bad = |w: &str| Error::Refused(format!("invalid_seal: {}", w));
		if sealed["v"].as_u64() != Some(1) {
			return Err(bad("the version is not 1"));
		}
		let salt = unhex32(sealed["salt"].as_str().unwrap_or("")).map_err(|_| bad("the salt is not 32 bytes"))?;
		let withdraw = XOnlyPublicKey::from_str(sealed["withdraw"].as_str().unwrap_or("")).map_err(|_| bad("the withdrawal key"))?;
		let hints = sealed["hints"].as_array().cloned().unwrap_or_default();
		let wraps = sealed["wraps"].as_array().cloned().unwrap_or_default();
		if hints.is_empty() || hints.len() > MAX_HINTS || hints.len() != wraps.len() {
			return Err(bad(&format!("1 to {} hints, as many wraps", MAX_HINTS)));
		}
		let mut hs = vec![];
		for (h, w) in hints.iter().zip(&wraps) {
			let h = h.as_str().unwrap_or("");
			unhex32(h).map_err(|_| bad("a hint is not 32 bytes"))?;
			if unhex(w.as_str().unwrap_or("")).map_err(|_| bad("a wrap"))?.len() != 48 {
				return Err(bad("a wrap is not 48 bytes"));
			}
			hs.push(h.to_string());
		}
		let blob = unhex(sealed["blob"].as_str().unwrap_or("")).map_err(|_| bad("the blob"))?;
		if blob.is_empty() || blob.len() > MAX_DEPOSIT_BYTES / 2 {
			return Err(bad("the blob's size"));
		}
		if self.store.tower_count()? >= MAX_DEPOSITS {
			return Err(Error::Refused("request_too_large: the watchtower holds as many deposits as it takes".into()));
		}
		if self.store.meta(SCANNED_META)?.is_none() {
			let tip = self.chain.tip()?;
			let locator = compact_locator(vec![(tip.height, tip.hash.to_string())]);
			let loc = serde_json::to_string(&locator).map_err(|e| Error::Store(e.to_string()))?;
			self.store.set_metas_if_absent(SCANNED_META, &[(SCANNED_META, format!("{}:{}", tip.height, tip.hash)), (SCANNED_LOCATOR_META, loc)])?;
		}
		let id = hex(&sealed_id(&withdraw, &salt, &blob));
		self.store.tower_put_sealed(&id, &withdraw.to_string(), &sealed.to_string(), &hs)?;
		if let Some(txid) = trigger_txid.and_then(|t| Txid::from_str(t).ok()) {
			if let Ok(Some(opened)) = self.open_by_txid(&id, sealed, &hs, &txid) {
				return Ok(opened);
			}
		}
		Ok(json!({"deposit": id, "state": "sealed"}))
	}

	/// Opens sealed deposit `id` (`sealed`, its hints `hints`) by
	/// transaction `txid`, when that transaction is in a block of the active
	/// chain and an output of it is one of the deposit's triggers: what
	/// opening it says ([`Self::open_sealed`]). `None` when it does not open.
	fn open_by_txid(&mut self, id: &str, sealed: &Value, hints: &[String], txid: &Txid) -> Result<Option<Value>, Error> {
		// Only a deposit still sealed: one taken again after it opened keeps
		// what its passes made of it.
		let Some(row) = self.store.tower_get(id)?.filter(|r| r.state == "sealed") else {
			return Ok(None);
		};
		if self.chain.tx_block(txid)?.is_none() {
			return Ok(None);
		}
		let Some(tx) = self.chain.transaction(txid)? else { return Ok(None) };
		for o in &tx.output {
			for t in output_triggers(o) {
				let h = hex(&hint_of(&self.genesis, &t));
				if let Some(k) = hints.iter().position(|x| *x == h) {
					if let Some(v) = self.open_sealed(id, row.rev, sealed, &t, k)? {
						return Ok(Some(v));
					}
					// A concurrent pass may have already opened the deposit.
					if let Some(r) = self.store.tower_get(id)?.filter(|r| r.state == "held") {
						return Ok(Some(json!({"deposit": id, "leaf_id": r.leaf_id, "state": r.state, "note": r.note})));
					}
					return Ok(None);
				}
			}
		}
		Ok(None)
	}

	/// Opens sealed deposit `id` at durable revision `rev` (`sealed`) by
	/// trigger `t`, seen on the chain, its hint at index `k`: checked as a
	/// plain deposit is and held from then on, a channel's states and note
	/// checked against the coin's channel and kept beside it; a deterministic
	/// validation/seal error marks that revision `invalid`, while transient
	/// node/store errors are returned as `Err` so the scan cursor does not
	/// advance and the next pass retries. Returns `Ok(None)` if the deposit
	/// was withdrawn, replaced, or already opened concurrently.
	fn open_sealed(&mut self, id: &str, rev: i64, sealed: &Value, t: &[u8], k: usize) -> Result<Option<Value>, Error> {
		let opened = open(&self.genesis, sealed, t, k).and_then(|p| {
			let v: Value = serde_json::from_slice(&p).map_err(|e| Error::Refused(format!("bad_seal: {}", e)))?;
			let bytes = unhex(v["record"].as_str().unwrap_or(""))?;
			let record = CoinRecord::from_bytes(&bytes).map_err(|e| Error::Refused(format!("invalid_record: {}", e)))?;
			let coin = self.tower_coin(&record, &txs_of(&v["bases"])?)?;
			// A channel's deposit: its states and note checked against the
			// coin's channel now, and kept beside it.
			let channel = match v.get("channel").filter(|c| !c.is_null()) {
				Some(c) => {
					let policy = coin.leaf.channel_policy()
						.ok_or_else(|| Error::Refused("invalid_record: a channel's deposit of a coin that is no channel".into()))?;
					tower_channel_of(&policy, c).map_err(|e| Error::Refused(format!("invalid_record: {}", e)))?;
					Some(json!({"channel": c}).to_string())
				},
				None => None,
			};
			Ok((coin.id.to_string(), bytes, json!(v["bases"]).to_string(), channel))
		});
		match opened {
			Ok((leaf, bytes, bases, channel)) => {
				let note = format!("opened: its trigger {} is on the chain", match (t[0], &channel) {
					(b'R', _) => "(a release)",
					(_, Some(_)) => "(its channel's leaf)",
					_ => "(an output of its lineage)",
				});
				if self.store.tower_opened_rev(id, Some(rev), &leaf, &bytes, &bases, &note, channel.as_deref())? {
					Ok(Some(json!({"deposit": id, "leaf_id": leaf, "state": "held", "note": note})))
				} else {
					Ok(None)
				}
			},
			Err(e @ (Error::Refused(_) | Error::Parse(_))) => {
				if self.store.tower_set_if_state_rev(id, rev, "sealed", "invalid", &e.to_string(), None)? {
					Ok(Some(json!({"deposit": id, "state": "invalid", "error": e.to_string()})))
				} else {
					Ok(None)
				}
			},
			Err(e) => Err(e),
		}
	}

	fn scanned_locator(&self) -> Result<Vec<(u64, String)>, Error> {
		let Some(raw) = self.store.meta(SCANNED_LOCATOR_META)? else { return Ok(vec![]) };
		serde_json::from_str::<Vec<(u64, String)>>(&raw).map_err(|e| Error::Store(format!("the watchtower scanned locator: {}", e)))
	}

	fn set_scanned_state(&self, height: u64, hash: &elements::BlockHash, locator: &[(u64, String)]) -> Result<(), Error> {
		let loc = serde_json::to_string(locator).map_err(|e| Error::Store(e.to_string()))?;
		self.store.set_metas(&[(SCANNED_META, format!("{}:{}", height, hash)), (SCANNED_LOCATOR_META, loc)])
	}

	/// Opens every sealed deposit whose trigger is on the chain: each
	/// output of the blocks since the last pass read, and of the mempool,
	/// looked up by the hints of its two possible triggers. After a
	/// reorganisation of any depth, rewinds to the fork point (via header
	/// ancestry, falling back to the saved scanned-hash locator or genesis)
	/// so no replacing block is skipped. Verifies end-to-end chain coherence
	/// from the selected anchor to a fresh tip before opening any deposit or
	/// advancing the scanned marker. An opened deposit is checked as a plain
	/// one is and held from then on; one that does not open or check is kept
	/// as `invalid`, with why.
	#[cfg(test)]
	fn tower_open(&mut self) -> Result<Vec<Value>, Error> {
		self.tower_open_until(None)
	}

	fn tower_open_until(&mut self, stop: Option<&std::sync::atomic::AtomicBool>) -> Result<Vec<Value>, Error> {
		let res = self.tower_open_inner(stop);
		if res.is_err() {
			self.chain.drop_view();
		}
		res
	}

	fn tower_open_inner(&mut self, stop: Option<&std::sync::atomic::AtomicBool>) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) || self.store.tower_sealed_count()? == 0 {
			return Ok(out);
		}
		super::chain::gap();
		let tip = self.chain.tip()?;
		let mut locator = self.scanned_locator()?;
		let find_locator_anchor = |chain: &super::chain::ChainSource, loc: &[(u64, String)]| -> Result<Option<(u64, elements::BlockHash)>, Error> {
			for (lh, lhash) in loc {
				if *lh <= tip.height {
					if let Ok(parsed_hash) = elements::BlockHash::from_str(lhash) {
						if chain.block_hash(*lh)? == Some(parsed_hash) {
							return Ok(Some((*lh, parsed_hash)));
						}
					}
				}
			}
			Ok(None)
		};
		let (from, expected_anchor, reorged): (u64, Option<(u64, elements::BlockHash)>, bool) = match self.store.meta(SCANNED_META)? {
			Some(m) => {
				let parsed = m.split_once(':')
					.and_then(|(h, b)| Some((h.parse::<u64>().ok()?, elements::BlockHash::from_str(b).ok()?)));
				match parsed {
					Some((h, last_hash)) if h <= tip.height && self.chain.block_hash(h)? == Some(last_hash) => {
						(h.saturating_add(1), Some((h, last_hash)), false)
					},
					Some((h, last_hash)) => {
						let fork = match self.chain.fork_height(&last_hash, Some(h))? {
							Some((fh, fhash)) if fh <= tip.height && self.chain.block_hash(fh)? == Some(fhash) => Some((fh, fhash)),
							_ => None,
						};
						let anchor = match fork {
							Some(a) => Some(a),
							None => find_locator_anchor(&self.chain, &locator)?,
						};
						match anchor {
							Some((ah, ahash)) => (ah.saturating_add(1), Some((ah, ahash)), true),
							None => (0, None, true),
						}
					},
					None => match find_locator_anchor(&self.chain, &locator)? {
						Some((ah, ahash)) => (ah.saturating_add(1), Some((ah, ahash)), true),
						None => (0, None, true),
					},
				}
			},
			None => {
				let from = tip.height.saturating_sub(SCAN_BACK);
				let anchor = if from > 0 {
					self.chain.block_hash(from - 1)?.map(|bh| (from - 1, bh))
				} else {
					None
				};
				(from, anchor, false)
			},
		};
		let mut seen: Vec<elements::TxOut> = vec![];
		let mut scanned_blocks: Vec<(u64, elements::BlockHash)> = vec![];
		let mut first_prev: Option<elements::BlockHash> = None;
		let mut prev_hash: Option<elements::BlockHash> = None;
		let mut contiguous = true;
		let mut cancelled = false;
		self.chain.each_block_to(from, tip.height, |height, b| {
			if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
				cancelled = true;
				return Ok(true);
			}
			let hash = b.block_hash();
			if first_prev.is_none() {
				first_prev = Some(b.header.prev_blockhash);
			}
			if let Some(prev) = prev_hash {
				if b.header.prev_blockhash != prev {
					contiguous = false;
				}
			}
			prev_hash = Some(hash);
			scanned_blocks.push((height, hash));
			seen.extend(b.txdata.into_iter().flat_map(|t| t.output));
			Ok(false)
		})?;
		if cancelled {
			return Ok(vec![]);
		}
		let scan_complete = if from <= tip.height {
			contiguous
				&& scanned_blocks.len() as u64 == tip.height - from + 1
				&& scanned_blocks.first().map(|(h, _)| *h) == Some(from)
				&& scanned_blocks.last() == Some(&(tip.height, tip.hash))
				&& match expected_anchor {
					Some((ah, ahash)) => ah.checked_add(1) == Some(from) && first_prev == Some(ahash),
					None => from == 0,
				}
		} else {
			expected_anchor == Some((tip.height, tip.hash))
		};
		if !scan_complete {
			self.chain.drop_view();
			return Ok(vec![]);
		}
		seen.extend(self.chain.mempool_txs()?.into_iter().flat_map(|t| t.output));
		super::chain::gap();
		self.chain.drop_view();
		if self.chain.block_hash(tip.height)? != Some(tip.hash) {
			self.chain.drop_view();
			return Ok(vec![]);
		}
		for o in seen {
			if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
				return Ok(out);
			}
			for t in output_triggers(&o) {
				for (id, k) in self.store.tower_hinted(&hex(&hint_of(&self.genesis, &t)))? {
					let Some((body, rev)) = self.store.tower_sealed_with_rev(&id)? else { continue };
					let sealed: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
					if let Some(v) = self.open_sealed(&id, rev, &sealed, &t, k)? {
						out.push(v);
					}
				}
			}
		}
		locator.retain(|(lh, _)| *lh <= tip.height);
		if reorged {
			locator.retain(|(lh, _)| *lh < from);
		}
		if locator.is_empty() {
			if let Some((ah, ahash)) = expected_anchor {
				locator.push((ah, ahash.to_string()));
			}
		}
		for (height, hash) in scanned_blocks {
			locator.push((height, hash.to_string()));
		}
		locator.push((tip.height, tip.hash.to_string()));
		let locator = compact_locator(locator);
		self.set_scanned_state(tip.height, &tip.hash, &locator)?;
		Ok(out)
	}

	/// Takes a withdrawal (`{"deposit", "owner", "signature"}`): the deposit
	/// removed when the signature is its owner key's over
	/// [`withdraw_digest`]. A deposit the watchtower does not hold is
	/// answered as withdrawn.
	pub fn tower_withdraw(&mut self, body: &Value) -> Result<Value, Error> {
		let id = body["deposit"].as_str().unwrap_or("").to_string();
		let did = unhex32(&id)?;
		let sig = Signature::from_slice(&unhex(body["signature"].as_str().unwrap_or(""))?)
			.map_err(|e| Error::Refused(format!("bad_signature: {}", e)))?;
		self.tower_guard.try_with_lock(&id, || {
			let Some(row) = self.store.tower_get(&id)? else {
				return Ok(json!({"deposit": id, "withdrawn": true, "held": false}));
			};
			let owner = XOnlyPublicKey::from_str(&row.owner).map_err(|e| Error::Store(e.to_string()))?;
			if !verify_digest(&sig, &withdraw_digest(&self.genesis, &owner, &did), &owner) {
				return Err(Error::Refused("bad_signature: the withdrawal is not signed by the deposit's owner key".into()));
			}
			self.store.tower_delete(&id)?;
			Ok(json!({"deposit": id, "withdrawn": true, "held": true}))
		}).ok_or_else(|| Error::Io("busy: deposit is currently being broadcast, retry shortly".into()))?
	}

	/// The deposits the watchtower holds, each with its state: `held`
	/// (waiting for a batch it rests on to be released), `brought` (its path
	/// broadcast, the leaf not in a block yet), `on_chain` (its leaf in a
	/// block, its owner's), `gone` (nothing of its path is unspent: its
	/// holder spent it, or a sweep took it; looked at again on every pass),
	/// with what it cost.
	pub fn tower_deposits(&self) -> Result<Value, Error> {
		let rows = self.store.tower_all()?;
		let mut out = vec![];
		for r in rows {
			let mut v = json!({"deposit": r.id, "leaf_id": r.leaf_id, "owner": r.owner, "state": r.state,
				"note": r.note, "broadcast": serde_json::from_str::<Value>(&r.txs).unwrap_or(Value::Null)});
			if let Some(l) = self.store.tower_lock(&r.id)?.and_then(|l| serde_json::from_str::<Value>(&l).ok()) {
				if !l["offboard"].is_null() {
					v["offboard"] = l["offboard"].clone();
					out.push(v);
					continue;
				}
				if !l["channel"].is_null() {
					let states = l["channel"]["states"].as_array();
					v["channel"] = json!({"states": states.map_or(0, |a| a.len()),
						"latest": states.and_then(|a| a.last()).and_then(|s| s[0].as_str()).unwrap_or("0"),
						"credit": l["channel"]["note"]["credit"]});
					out.push(v);
					continue;
				}
				v["lock"] = json!({"role": l["role"], "payment_hash": l["payment_hash"], "act_from": l["act_from"],
					"endings": l["endings"].as_array().map_or(0, |e| e.len()), "preimage_known": l["preimage"].is_string(), "ending": l["ending"]});
			}
			out.push(v);
		}
		Ok(Value::Array(out))
	}

	/// Whether a batch of `schedules` is released: its token at `R`, unspent
	/// in a block or made by a transaction in the mempool.
	fn released(&self, sch: &[ClockSchedule], memo: &mut BTreeMap<Vec<u8>, bool>) -> Result<bool, Error> {
		for s in sch {
			let r = s.r().script_pubkey();
			let key = [r.as_bytes(), &s.token.into_inner().to_byte_array()[..]].concat();
			if let Some(b) = memo.get(&key) {
				if *b {
					return Ok(true);
				}
				continue;
			}
			let mut at_r = self.chain.coins_at(std::slice::from_ref(&r))?.iter().any(|(_, o, _)| o.asset.explicit() == Some(s.token));
			if !at_r {
				at_r = self.chain.mempool_txs()?.iter().any(|t| t.output.iter()
					.any(|o| o.script_pubkey == r && o.asset.explicit() == Some(s.token)));
			}
			memo.insert(key, at_r);
			if at_r {
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// Phase 1 scan registration: collects `R` scripts of `held` plain
	/// deposits separately from path scripts of already-active (`brought`/`gone`
	/// plain or offboard, and open lock) deposits so Phase 2 can carry only
	/// unscanned active paths without crowding windows with already-scanned `R`
	/// scripts. Channel deposits follow spenders via `published_leaf` and do
	/// not call `coins_at`, so they are omitted.
	fn tower_scan_watched(
		&self,
		rows: &[super::store::TowerRow],
		stop: Option<&std::sync::atomic::AtomicBool>,
	) -> (ScanPlan, ScanPlan) {
		let mut phase1 = ScanPlan::default();
		let mut active_paths = ScanPlan::default();
		for row in rows {
			if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
				break;
			}
			let lock = self.store.tower_lock(&row.id).ok().flatten();
			let open = if lock.is_some() {
				matches!(row.state.as_str(), "held" | "brought" | "on_chain" | "ending" | "gone")
			} else {
				matches!(row.state.as_str(), "held" | "brought" | "gone")
			};
			if !open {
				continue;
			}
			let Ok(record) = CoinRecord::from_bytes(&row.record) else { continue };
			match lock {
				None => {
					if row.state == "held" {
						let mut sch = vec![];
						schedules(&record, &mut sch);
						for s in sch {
							phase1.push_for(&row.id, s.r().script_pubkey());
						}
					} else if let Some(coin) = serde_json::from_str::<Value>(&row.bases).ok()
						.and_then(|v| txs_of(&v).ok())
						.and_then(|bases| self.tower_coin(&record, &bases).ok())
					{
						let mut path = vec![];
						Self::path_outputs(&coin, &mut path);
						for o in path {
							active_paths.push_for(&row.id, o.script_pubkey);
						}
					}
				},
				Some(l) => {
					let Ok(v) = serde_json::from_str::<Value>(&l) else { continue };
					if !v["channel"].is_null() {
						continue;
					} else if !v["offboard"].is_null() {
						if matches!(row.state.as_str(), "brought" | "gone") {
							if let Some(coin) = serde_json::from_str::<Value>(&row.bases).ok()
								.and_then(|bv| txs_of(&bv).ok())
								.and_then(|bases| self.tower_coin(&record, &bases).ok())
							{
								let mut path = vec![];
								Self::path_outputs(&coin, &mut path);
								for o in path {
									active_paths.push_for(&row.id, o.script_pubkey);
								}
							}
						}
					} else if let Some(coin) = serde_json::from_str::<Value>(&row.bases).ok()
						.and_then(|bv| txs_of(&bv).ok())
						.and_then(|bases| self.tower_coin(&record, &bases).ok())
					{
						let mut path = vec![];
						Self::path_outputs(&coin, &mut path);
						for o in path {
							active_paths.push_for(&row.id, o.script_pubkey);
						}
					}
				},
			}
		}
		// Append active path scripts after `held` R scripts in `phase1` so small
		// towers scan both in one `scantxoutset`, while `active_paths` stays
		// clean of `held` R scripts for Phase 2.
		phase1.extend_from(&active_paths);
		(phase1, active_paths)
	}

	/// Phase 2 scan registration: once `R` scripts are scanned in bounded
	/// windows, checks which `held` plain deposits are newly released (or have
	/// moved lineage roots) and which `held` offboards are past their slack,
	/// collecting their path scripts plus only unscanned active non-`held` /
	/// lock path scripts (excluding already-scanned `held` `R` scripts) with
	/// full deduplicated per-row script index lists for rolling-window
	/// batching before the loop calls `locate(&path)`.
	fn tower_scan_actionable_paths(
		&self,
		rows: &[super::store::TowerRow],
		phase1: &ScanPlan,
		active_paths: &ScanPlan,
		memo: &mut BTreeMap<Vec<u8>, bool>,
		stop: Option<&std::sync::atomic::AtomicBool>,
	) -> ScanPlan {
		let mut phase2 = ScanPlan::default();
		let now = self.now().ok().map(|t| t.to_consensus_u32() as u64);
		for row in rows {
			if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
				return ScanPlan::default();
			}
			if row.state != "held" {
				continue;
			}
			phase1.ensure_row(&self.chain, &row.id, 8);
			let Ok(Some((row, lock))) = self.store.tower_get_with_lock(&row.id) else { continue };
			if row.state != "held" {
				continue;
			}
			let Ok(record) = CoinRecord::from_bytes(&row.record) else { continue };
			let Ok(bases) = serde_json::from_str::<Value>(&row.bases).ok().and_then(|v| txs_of(&v).ok()).ok_or(()) else { continue };
			let actionable = match lock {
				None => {
					let mut sch = vec![];
					schedules(&record, &mut sch);
					let released = match self.released(&sch, memo) {
						Ok(r) => r,
						Err(_) => break,
					};
					if released {
						true
					} else if has_lineage(&record) {
						match self.roots_moved(&record, &bases, memo) {
							Ok(m) => m,
							Err(_) => break,
						}
					} else {
						false
					}
				},
				Some(l) => {
					let Ok(v) = serde_json::from_str::<Value>(&l) else { continue };
					if let Some(off) = v.get("offboard").filter(|o| !o.is_null()) {
						let round = off["round"].as_str().and_then(|r| Txid::from_str(r).ok());
						let slack = off["slack_seconds"].as_u64().unwrap_or(0);
						match (now, round.and_then(|r| self.chain.coin_time(&r).ok().flatten())) {
							(Some(n), Some(from)) => n >= from as u64 + slack,
							_ => false,
						}
					} else {
						false
					}
				},
			};
			if actionable {
				if let Ok(coin) = self.tower_coin(&record, &bases) {
					let mut path = vec![];
					Self::path_outputs(&coin, &mut path);
					for o in path {
						phase2.push_for(&row.id, o.script_pubkey);
					}
				}
			}
		}
		if phase2.is_empty() {
			return phase2;
		}
		// Carry active non-held / lock path scripts (and their full per-row
		// index mappings) into Phase 2, omitting already-scanned `held` R
		// scripts so they do not crowd bounded descriptor windows.
		phase2.extend_from(active_paths);
		phase2
	}

	/// One pass over the deposits: each coin a batch it rests on has
	/// released, or an offboard's preimage was not given for in time,
	/// brought on the chain, as far as the chain allows now, and as far as
	/// the watchtower's own coins pay for it: a step whose reserve does not
	/// pay its fee takes a fee coin of the watchtower's only within what it
	/// pays for one deposit and in one pass ([`Self::tower_fee_caps`]). What
	/// it did, a line a deposit it acted on or found changed.
	pub fn tower_pass(&mut self) -> Result<Value, Error> {
		self.tower_pass_until(None)
	}

	/// Like [`Self::tower_pass`], stopping cleanly between blocks and deposits
	/// once `stop` becomes `true`.
	pub fn tower_pass_until(&mut self, stop: Option<&std::sync::atomic::AtomicBool>) -> Result<Value, Error> {
		let mut memo = BTreeMap::new();
		if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
			return Ok(json!({"acted": []}));
		}
		let mut out = self.tower_open_until(stop)?;
		if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
			return Ok(json!({"acted": out}));
		}
		let (deposit, pass) = self.tower_fee_caps()?;
		let mut fees = PassFees::new(deposit, pass);
		let rows = self.store.tower_all()?;
		struct ClearScanAlso(super::chain::ChainSource);
		impl Drop for ClearScanAlso {
			fn drop(&mut self) {
				self.0.scan_also(vec![]);
			}
		}
		let _clear_scan_also = ClearScanAlso(self.chain.clone());
		let (phase1, active_paths) = self.tower_scan_watched(&rows, stop);
		if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
			return Ok(json!({"acted": out}));
		}
		let phase2 = self.tower_scan_actionable_paths(&rows, &phase1, &active_paths, &mut memo, stop);
		let active_plan = if !phase2.is_empty() { phase2 } else { phase1 };
		for row in rows {
			if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
				break;
			}
			active_plan.ensure_row(&self.chain, &row.id, 16);
			// Re-read the deposit and its lock metadata in a single consistent
			// SQL snapshot so a deposit withdrawn or replaced while an earlier
			// step or RPC scan ran is never processed from a stale incarnation.
			let Some((row, lock)) = self.store.tower_get_with_lock(&row.id)? else { continue };
			// A coin read as gone is looked at again: the chain is read in two
			// steps (its set of unspent outputs, then the mempool), and a
			// transaction mined between them is seen in neither.
			let open = if lock.is_some() { &["held", "brought", "on_chain", "ending", "gone"][..] } else { &["held", "brought", "gone"][..] };
			if !open.contains(&row.state.as_str()) {
				continue;
			}
			let r = match lock {
				Some(l) => serde_json::from_str::<Value>(&l).map_err(|e| Error::Store(e.to_string()))
					.and_then(|mut l| if !l["channel"].is_null() { self.tower_channel_one(&row, &l["channel"], &mut fees) }
						else if l["offboard"].is_null() { self.tower_lock_one(&row, &mut l, &mut fees) }
						else { self.tower_offboard_one(&row, &l["offboard"], &mut fees) }),
				None => self.tower_one(&row, &mut memo, &mut fees),
			};
			match r {
				Ok(Some(v)) => out.push(v),
				Ok(None) => {},
				Err(e) => {
					let note = e.to_string();
					if note != row.note && self.store.tower_set_rev(&row.id, row.rev, &row.state, &note, None)? {
						out.push(json!({"deposit": row.id, "leaf_id": row.leaf_id, "state": row.state, "error": note}));
					}
				},
			}
		}
		Ok(json!({"acted": out}))
	}

	fn tower_one(&mut self, row: &super::store::TowerRow, memo: &mut BTreeMap<Vec<u8>, bool>, fees: &mut PassFees) -> Result<Option<Value>, Error> {
		let record = CoinRecord::from_bytes(&row.record).map_err(|e| Error::Store(e.to_string()))?;
		let bases = txs_of(&serde_json::from_str::<Value>(&row.bases).map_err(|e| Error::Store(e.to_string()))?)?;
		let mut sch = vec![];
		schedules(&record, &mut sch);
		let released = row.state != "held" || self.released(&sch, memo)?;
		// A coin paid out of round is answered as soon as a sender up its
		// lineage takes an earlier coin on the chain, released or not; until
		// an output it descends from moves, nothing of its lineage can be
		// there, which one look at those outputs tells.
		if !released && (!has_lineage(&record) || !self.roots_moved(&record, &bases, memo)?) {
			return Ok(None);
		}
		let coin = self.tower_coin(&record, &bases)?;
		let mut path = vec![];
		Self::path_outputs(&coin, &mut path);
		let at = self.chain.locate(&path)?;
		let here = Here { outputs: path, at };
		let seen = if released { vec![] } else {
			let seen = self.lineage_seen(&coin, &here)?;
			if seen.is_empty() && here.at(&coin.output()).is_none() {
				return Ok(None);
			}
			seen
		};
		let why = if seen.is_empty() {
			"its batch is released".to_string()
		} else {
			format!("a sender up its lineage took an earlier coin on the chain ({})", seen.join("; "))
		};
		self.tower_bring(row, &coin, &here, &why, fees)
	}

	/// The most the watchtower pays of its own coins in fees, in atoms of the
	/// node's reference unit: for one deposit, over every pass, and in one
	/// pass, over every deposit. The defaults
	/// ([`DEFAULT_TOWER_DEPOSIT_FEE_CAP`], [`DEFAULT_TOWER_PASS_FEE_CAP`])
	/// unless told otherwise ([`Self::set_tower_fee_caps`]).
	pub fn tower_fee_caps(&self) -> Result<(u64, u64), Error> {
		let read = |key: &str, default: u64| -> Result<u64, Error> {
			Ok(self.store.meta(key)?.and_then(|v| v.parse::<u64>().ok()).unwrap_or(default))
		};
		Ok((read(TOWER_DEPOSIT_FEE_CAP, DEFAULT_TOWER_DEPOSIT_FEE_CAP)?, read(TOWER_PASS_FEE_CAP, DEFAULT_TOWER_PASS_FEE_CAP)?))
	}

	/// [`Self::tower_fee_caps`], as the wallet shows them.
	pub fn tower_fee_caps_shown(&self) -> Result<Value, Error> {
		let (deposit, pass) = self.tower_fee_caps()?;
		Ok(json!({"deposit_fee_cap": deposit.to_string(), "pass_fee_cap": pass.to_string(),
			"note": "atoms of the node's reference unit, the most the watchtower pays of its own coins in fees for one deposit, and in \
				one pass over all of them; a step its own reserve pays is counted in neither"}))
	}

	/// Sets what [`Self::tower_fee_caps`] answers: each of `deposit` and
	/// `pass` that is given, the other as it stands. At 0 the watchtower
	/// pays for nothing, and every step is left to its own reserve.
	pub fn set_tower_fee_caps(&mut self, deposit: Option<u64>, pass: Option<u64>) -> Result<Value, Error> {
		for (key, v) in [(TOWER_DEPOSIT_FEE_CAP, deposit), (TOWER_PASS_FEE_CAP, pass)] {
			if let Some(v) = v {
				self.store.set_meta(key, &v.to_string())?;
			}
		}
		self.tower_fee_caps_shown()
	}

	/// Sets what [`Self::tower_fee_caps`] answers back to the defaults.
	pub fn default_tower_fee_caps(&mut self) -> Result<Value, Error> {
		for key in [TOWER_DEPOSIT_FEE_CAP, TOWER_PASS_FEE_CAP] {
			self.store.set_meta(key, "")?;
		}
		self.tower_fee_caps_shown()
	}

	/// What the watchtower's own coins have paid in fees for the coin of the
	/// deposit `row`, in atoms of the reference unit: what the store notes
	/// for the coin, under whatever deposit it was paid, and no less than the
	/// deposit's own broadcasts say.
	fn tower_coin_fees(&self, row: &super::store::TowerRow) -> Result<u64, Error> {
		let kept = self.store.meta(&format!("{}{}", TOWER_COIN_FEES, row.leaf_id))?.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
		Ok(kept.max(coin_fees_of(&row.txs)))
	}

	/// Durably records that a watchtower fee coin is spending `worth` for the
	/// coin of `row` BEFORE broadcasting `tx`, so a crash or lost RPC response
	/// after node acceptance cannot leave the expenditure uncharged.
	fn tower_charge_before_broadcast(&self, row: &super::store::TowerRow, worth: u64, fees: &mut PassFees) -> Result<u64, Error> {
		let prev = self.tower_coin_fees(row)?;
		if worth > 0 {
			let paid = prev.saturating_add(worth);
			self.store.set_meta(&format!("{}{}", TOWER_COIN_FEES, row.leaf_id), &paid.to_string())?;
			fees.pay(worth);
		}
		Ok(prev)
	}

	/// Reverses a pre-broadcast charge only if `txid` is confirmed absent from
	/// both the chain and mempool; if node lookup fails or shows the tx, keep
	/// the conservative charge intact.
	fn tower_uncharge_if_absent(&self, row: &super::store::TowerRow, txid: &Txid, prev: u64, worth: u64, fees: &mut PassFees) {
		if worth > 0 && matches!(self.chain.transaction(txid), Ok(None)) {
			if self.store.set_meta(&format!("{}{}", TOWER_COIN_FEES, row.leaf_id), &prev.to_string()).is_ok() {
				fees.refund(worth);
			}
		}
	}

	/// The line of a step the watchtower broadcast, kept in its deposit's
	/// `txs`: who paid its fee, and for a coin of the watchtower's what the
	/// fee was worth in the reference unit.
	fn tower_step(tx: &Transaction, txid: &Txid, payer: &Payer) -> (Value, u64) {
		let fees: Vec<Value> = tx.output.iter().filter(|o| o.is_fee())
			.filter_map(|o| Some(json!({"asset": o.asset.explicit()?.to_string(), "amount": o.value.explicit()?.to_string()}))).collect();
		let worth = payer.ceiling.as_ref().and_then(|c| c.paid.iter().find(|(t, _)| t == txid)).map(|(_, w)| *w);
		let mut step = json!({"txid": txid.to_string(), "vsize": tx.vsize(), "fee": fees,
			"paid_by": if worth.is_some() { PAID_BY_COIN } else { PAID_BY_RESERVE }});
		if let Some(w) = worth {
			step["fee_value"] = json!(w.to_string());
		}
		(step, worth.unwrap_or(0))
	}

	/// Builds what is left of `coin`'s path from `here` and broadcasts it,
	/// the watchtower's own coins paying for `row` no more than `fees`
	/// leaves. A step that needs a fee coin past that is not built, nor any
	/// step after it, which would spend what it makes; the steps before it
	/// are broadcast all the same, their own reserves or a coin within the
	/// ceiling paying, and why the rest waits is said. So is a step the node
	/// refused, after the ones it took. An error is returned only when
	/// nothing was broadcast.
	fn tower_path(&self, row: &super::store::TowerRow, coin: &arca_covenant::ValidCoin, here: &Here, fees: &mut PassFees) -> Result<Brought, Error> {
		let before = self.tower_coin_fees(row)?;
		let mut payer = fees.payer(before, coin.asset);
		let mut built = vec![];
		let mut leaf = match self.bring(coin, &mut payer, &mut built, here) {
			Ok(at) => Some(at),
			Err(_) if payer.over_ceiling() => None,
			Err(e) => return Err(e),
		};
		let (mut steps, mut paid, mut refused, mut withdrawn) = (vec![], 0u64, None, false);
		for u in &built {
			let expected_txid = u.tx.txid();
			let (step, worth) = Self::tower_step(&u.tx, &expected_txid, &payer);
			enum StepOutcome {
				Withdrawn,
				Sent,
				Refused(Error),
			}
			let outcome = self.tower_guard.with_lock(&row.id, || -> Result<StepOutcome, Error> {
				if !self.store.tower_has_rev(&row.id, row.rev)? {
					return Ok(StepOutcome::Withdrawn);
				}
				let prev = self.tower_charge_before_broadcast(row, worth, fees)?;
				match self.chain.broadcast(&u.tx) {
					Ok(_txid) => Ok(StepOutcome::Sent),
					Err(e) => {
						self.tower_uncharge_if_absent(row, &expected_txid, prev, worth, fees);
						Ok(StepOutcome::Refused(e))
					},
				}
			})?;
			match outcome {
				StepOutcome::Withdrawn => {
					withdrawn = true;
					leaf = None;
					break;
				},
				StepOutcome::Sent => {
					paid = paid.saturating_add(worth);
					steps.push(step);
				},
				StepOutcome::Refused(e) => {
					if steps.is_empty() {
						return Err(e);
					}
					(leaf, refused) = (None, Some(e.to_string()));
					break;
				},
			}
		}
		if withdrawn {
			return Ok(Brought { steps, leaf: None, held: None, withdrawn: true });
		}
		let held = match (leaf, refused) {
			(Some(_), _) => None,
			(None, Some(e)) => Some(e),
			(None, None) => Some(fees.held(before, paid)),
		};
		match (steps.is_empty(), held) {
			(true, Some(why)) => Err(Error::Refused(why)),
			(_, held) => Ok(Brought { steps, leaf, held, withdrawn: false }),
		}
	}

	/// Brings `row`'s coin on the chain because of `why`, from the lowest
	/// output of its path the chain holds unspent (`here`): its missing steps
	/// broadcast ([`Self::tower_path`]), or its state said once its leaf is in
	/// a block or nothing of its path is left.
	fn tower_bring(&mut self, row: &super::store::TowerRow, coin: &arca_covenant::ValidCoin, here: &Here, why: &str, fees: &mut PassFees)
		-> Result<Option<Value>, Error>
	{
		let leaf = coin.output().txout();
		if let Some(at) = here.outputs.iter().zip(&here.at).find(|(o, _)| **o == leaf).and_then(|(_, a)| *a) {
			if self.chain.finality(&at.txid)?.in_chain() {
				let note = format!("its leaf is on the chain at {}, its owner's", at);
				if !self.store.tower_set_rev(&row.id, row.rev, "on_chain", &note, None)? {
					return Ok(None);
				}
				return Ok(Some(json!({"deposit": row.id, "leaf_id": row.leaf_id, "state": "on_chain", "leaf": at.to_string()})));
			}
			return Ok(None);
		}
		if here.at.iter().all(Option::is_none) {
			if row.state == "gone" {
				return Ok(None);
			}
			let note = "nothing of its path is unspent on the chain: its holder spent it, or a sweep took it".to_string();
			if !self.store.tower_set_rev(&row.id, row.rev, "gone", &note, None)? {
				return Ok(None);
			}
			return Ok(Some(json!({"deposit": row.id, "leaf_id": row.leaf_id, "state": "gone", "note": note})));
		}
		let b = self.tower_path(row, coin, here, fees)?;
		if b.withdrawn && b.steps.is_empty() {
			return Ok(None);
		}
		let mut all: Vec<Value> = serde_json::from_str::<Value>(&row.txs).ok().and_then(|v| v.as_array().cloned()).unwrap_or_default();
		all.extend(b.steps.iter().cloned());
		let note = match (&b.leaf, &b.held) {
			(Some(at), _) => format!("{}: its path broadcast, its leaf at {}", why, at),
			(None, held) => format!("{}: {} step(s) of its path broadcast; {}", why, b.steps.len(), held.as_deref().unwrap_or("")),
		};
		if !self.store.tower_set_rev(&row.id, row.rev, "brought", &note, Some(&Value::Array(all).to_string()))? {
			if !b.steps.is_empty() {
				eprintln!("arca watchtower: deposit {} changed concurrently after {} step(s) were broadcast", row.id, b.steps.len());
			}
			return Ok(None);
		}
		let mut v = json!({"deposit": row.id, "leaf_id": row.leaf_id, "state": "brought", "broadcast": b.steps, "note": note});
		if let Some(at) = b.leaf {
			v["leaf"] = json!(at.to_string());
		}
		Ok(Some(v))
	}

	/// One pass over the deposit `row` of a coin given up for the offboard
	/// `off` (its terms, [`Self::tower_deposit_offboard`]): nothing until its
	/// round has been in a block for the slack its holder counted, by the
	/// median time the operator's reclaim counts from. From then on the coin
	/// is brought on the chain, unless an output of the offboard was unlocked:
	/// the preimage is out then, and the coin rightly the operator's.
	fn tower_offboard_one(&mut self, row: &super::store::TowerRow, off: &Value, fees: &mut PassFees) -> Result<Option<Value>, Error> {
		if !matches!(row.state.as_str(), "held" | "brought" | "gone") {
			return Ok(None);
		}
		if row.state == "held" {
			let round = Txid::from_str(off["round"].as_str().unwrap_or("")).map_err(|e| Error::Store(e.to_string()))?;
			let Some(from) = self.chain.coin_time(&round)? else { return Ok(None) };
			if (self.now()?.to_consensus_u32() as u64) < from as u64 + off["slack_seconds"].as_u64().unwrap_or(0) {
				return Ok(None);
			}
			let vouts: Vec<u32> = off["vouts"].as_array().into_iter().flatten().filter_map(|v| v.as_u64()).map(|v| v as u32).collect();
			let unlock_hash = unhex32(off["unlock_hash"].as_str().unwrap_or(""))?;
			if self.unlocked_with(&round, &vouts, &unlock_hash)?.is_some() {
				let note = "its offboard is unlocked on the chain: nothing to do";
				if !self.store.tower_set_rev(&row.id, row.rev, "ended", note, None)? {
					return Ok(None);
				}
				return Ok(Some(json!({"deposit": row.id, "leaf_id": row.leaf_id, "state": "ended", "note": note})));
			}
		}
		let record = CoinRecord::from_bytes(&row.record).map_err(|e| Error::Store(e.to_string()))?;
		let bases = txs_of(&serde_json::from_str::<Value>(&row.bases).map_err(|e| Error::Store(e.to_string()))?)?;
		let coin = self.tower_coin(&record, &bases)?;
		let mut path = vec![];
		Self::path_outputs(&coin, &mut path);
		let at = self.chain.locate(&path)?;
		if !self.store.tower_has_rev(&row.id, row.rev)? {
			return Ok(None);
		}
		self.tower_bring(row, &coin, &Here { outputs: path, at }, "the preimage of the offboard it was given up for has not come", fees)
	}

	/// One pass over the deposit `row` of a channel (`ch`, its states and
	/// note, [`tower_channel_of`]). Nothing while the channel's leaf is in no
	/// block: the coin's own deposit brings it once its batch is released.
	/// Then the channel is followed through the states published on it, as
	/// its owner's exit follows it ([`Wallet::channel_exit`]): one older than
	/// the latest is answered by the latest, both signatures in hand, within
	/// the exit delay that runs from its block; once the delay has run on the
	/// latest, its settle, which needs no signature; once settled, the credit
	/// the note gives claimed from the operator's side (from what an earlier
	/// claim left of it, if one did), before the credit window opens that
	/// side to the operator. The credit is followed only where its covenant
	/// puts it ([`Wallet::credit_trail`]): an output anyone adds to a settle
	/// or a claim, paying the credit's script in any asset, is neither
	/// claimed nor waited for. Each of them pays only the owner's key or the
	/// channel's own outputs, and the watchtower's coins pay their fees
	/// within its ceilings. A state the deposit does not name, or a spend by
	/// the collaborative path (a forfeit), is left to its owner and the
	/// operator, and said.
	///
	/// Only what is in a block is followed: a spend in the mempool may be
	/// replaced, so nothing is built on it and nothing ends by it; the pass
	/// waits for its block. And the deposit ends only on what is final: a
	/// collaborative spend, or the settle and each claim of the credit (or
	/// the operator's spend of it past its window), each anchored past
	/// undoing. Until then the deposit stays `brought`, and each pass looks
	/// again.
	fn tower_channel_one(&mut self, row: &super::store::TowerRow, ch: &Value, fees: &mut PassFees) -> Result<Option<Value>, Error> {
		if !matches!(row.state.as_str(), "held" | "brought") {
			return Ok(None);
		}
		let record = CoinRecord::from_bytes(&row.record).map_err(|e| Error::Store(e.to_string()))?;
		let bases = txs_of(&serde_json::from_str::<Value>(&row.bases).map_err(|e| Error::Store(e.to_string()))?)?;
		let coin = self.tower_coin(&record, &bases)?;
		let policy = coin.leaf.channel_policy().ok_or_else(|| Error::Store("a channel's deposit of a coin that is no channel".into()))?;
		let c = tower_channel_of(&policy, ch).map_err(Error::Store)?;
		let Some(leaf_at) = self.published_leaf(&coin)? else { return Ok(None) };
		let found = self.chain.finality(&leaf_at.txid)?;
		if !found.in_chain() {
			return Ok(None);
		}
		let from_height = found.height().unwrap_or(0);
		let mut at = leaf_at;
		let mut state = policy.opening();
		let settled = loop {
			if self.chain.unspent(&at)? {
				break None;
			}
			let Some((tx, height)) = self.chain.spender(&at, from_height)? else {
				return self.channel_said(row, "brought", format!("channel output {} is spent by a transaction the watchtower cannot find \
					yet", at), vec![]);
			};
			if height.is_none() {
				return self.channel_said(row, "brought", format!("channel output {} is spent by {}, which is in no block yet: the \
					watchtower waits for its block", at, tx.txid()), vec![]);
			}
			let i = tx.input.iter().position(|x| x.previous_output == at).expect("it spends the output");
			match policy.read_spend(&state, &tx.input[i].witness.script_witness).map_err(|e| Error::Refused(e.to_string()))? {
				arca_covenant::ChannelSpend::Update { to } => {
					let Some(next) = c.state(&policy, to).filter(|n| tx.output.get(i).map(|o| &o.script_pubkey) == Some(&policy.script_pubkey(n)))
					else {
						return self.channel_said(row, "brought", format!("the channel was moved to state {} by {}, which the deposit does not \
							name: its owner answers it", to, tx.txid()), vec![]);
					};
					state = next;
					at = OutPoint::new(tx.txid(), i as u32);
				},
				arca_covenant::ChannelSpend::Settle => break Some((tx, state)),
				arca_covenant::ChannelSpend::Collab => {
					let (word, when) = match self.chain.finality(&tx.txid())?.is_final() {
						true => ("ended", "final"),
						false => ("brought", "in a block not final yet: watched until it is"),
					};
					return self.channel_said(row, word, format!("the channel was spent by its collaborative path ({}): a forfeit, or a \
						spend owner and operator signed together; {}", tx.txid(), when), vec![]);
				},
			}
		};
		let before = self.tower_coin_fees(row)?;
		let mut payer = fees.payer(before, coin.asset);
		let Some((settle, settled)) = settled else {
			// The channel rests at `at`, in `state`.
			let (latest, sigs) = c.latest;
			if state.number < latest.number {
				let (o, p) = sigs.ok_or_else(|| Error::Store(format!("state {} of the deposit carries no signatures", latest.number)))?;
				let built = self.with_fee(&mut payer, &|f| policy.update_tx(at, coin.asset, &state, &latest, &p, &o, f)
					.map_err(|e| Error::Refused(e.to_string())));
				return self.channel_step(row, built, &payer, fees, before, format!("state {} published over state {}", latest.number,
					state.number));
			}
			let ripe = self.chain.coin_time(&at.txid)?.map(|t| t as u64 + policy.exit_delay.seconds());
			let now = self.now()?.to_consensus_u32() as u64;
			if ripe.is_none_or(|r| now < r) {
				return self.channel_said(row, "brought", format!("the channel rests at its latest state, {}, at {}: its settle waits the \
					exit delay of {} s from its block", state.number, at, policy.exit_delay.seconds()), vec![]);
			}
			let built = self.with_fee(&mut payer, &|f| policy.settle_tx(at, coin.asset, &state, f).map_err(|e| Error::Refused(e.to_string())));
			return self.channel_step(row, built, &payer, fees, before, format!("the settle of state {}", state.number));
		};
		// The settle is in a block. The credit not folded, claimed from the
		// operator's side: from the settle's credit output, or from what each
		// claim of it in a block left, read only at the indices its covenant
		// fixes, in the channel's asset at their exact amounts
		// ([`Wallet::credit_trail`]): never from another output paying the
		// credit's script, which anyone publishing a settle or a claim can
		// add, in any asset.
		if let Some((credit, note)) = c.note.filter(|(cr, _)| *cr > settled.folded) {
			let trail = self.credit_trail(&policy, &settle, &settled, coin.asset, from_height)?;
			match trail.end {
				// Claimed at once, whether or not the claims before are final
				// yet: the window runs from the settle.
				CreditEnd::Open { at, value } if policy.claim_amounts(&settled, credit, value).is_ok() => {
					let built = self.with_fee(&mut payer, &|f| policy.claim_tx(at, coin.asset, &settled, value, credit, &note, f)
						.map_err(|e| Error::Refused(e.to_string())));
					return self.channel_step(row, built, &payer, fees, before, format!("the claim of the credit of {} from state {}", credit,
						settled.number));
				},
				CreditEnd::Pending { at, by: None, .. } => {
					return self.channel_said(row, "brought", format!("the credit output {} of the settle of state {} is spent by a transaction \
						the watchtower cannot find yet", at, settled.number), vec![]);
				},
				CreditEnd::Pending { at, by: Some(by), .. } => {
					return self.channel_said(row, "brought", format!("the credit output {} of the settle of state {} is spent by {}, which is \
						in no block yet: the watchtower waits for its block", at, settled.number, by), vec![]);
				},
				// Claimed whole, taken by the operator past its window, or
				// left with nothing more the note claims: ended only once each
				// spend of it in a block is final.
				CreditEnd::None | CreditEnd::Claimed | CreditEnd::Open { .. } | CreditEnd::Taken { .. } => {},
			}
			let taken = match trail.end {
				CreditEnd::Taken { by, fin, .. } => Some((by, fin)),
				_ => None,
			};
			for t in &trail.claims {
				if !self.chain.finality(t)?.is_final() {
					return self.channel_said(row, "brought", format!("the credit of the settle of state {} is claimed by {}, not final yet: \
						watched until it is", settled.number, t), vec![]);
				}
			}
			if let Some((by, false)) = taken {
				return self.channel_said(row, "brought", format!("the credit of the settle of state {} is taken by the operator past its window \
					by {}, not final yet: watched until it is", settled.number, by), vec![]);
			}
		}
		if !self.chain.finality(&settle.txid())?.is_final() {
			return self.channel_said(row, "brought", format!("the channel is settled at state {} by {}, in a block not final yet: watched \
				until it is", settled.number, settle.txid()), vec![]);
		}
		self.channel_said(row, "ended", format!("the channel is settled at state {} by {}, final: its owner's side is at its key, and no \
			credit is left to claim", settled.number, settle.txid()), vec![])
	}

	/// Broadcasts `built`, a step of a channel's deposit `row` the watchtower
	/// takes (`what`), its fee coin charged to the deposit before it goes
	/// out ([`Self::tower_charge_before_broadcast`]), and says it.
	fn channel_step(&self, row: &super::store::TowerRow, built: Result<arca_covenant::UnrollTx, Error>, payer: &Payer, fees: &mut PassFees,
		before: u64, what: String) -> Result<Option<Value>, Error>
	{
		let u = match built {
			Ok(u) => u,
			Err(_) if payer.over_ceiling() => return self.channel_said(row, "brought", format!("{}: {}", what, fees.held(before, 0)), vec![]),
			Err(e) => return self.channel_said(row, "brought", format!("{}: not built: {}", what, e), vec![]),
		};
		let txid = u.tx.txid();
		let (step, worth) = Self::tower_step(&u.tx, &txid, payer);
		enum BroadcastRes {
			Withdrawn,
			Sent,
			Refused(Error),
		}
		let res = self.tower_guard.with_lock(&row.id, || -> Result<BroadcastRes, Error> {
			if !self.store.tower_has_rev(&row.id, row.rev)? {
				return Ok(BroadcastRes::Withdrawn);
			}
			let prev = self.tower_charge_before_broadcast(row, worth, fees)?;
			match self.chain.broadcast(&u.tx) {
				Ok(_) => Ok(BroadcastRes::Sent),
				Err(e) => {
					self.tower_uncharge_if_absent(row, &txid, prev, worth, fees);
					Ok(BroadcastRes::Refused(e))
				},
			}
		})?;
		match res {
			BroadcastRes::Withdrawn => Ok(None),
			BroadcastRes::Sent => self.channel_said(row, "brought", format!("{}: {}", what, txid), vec![step]),
			BroadcastRes::Refused(e) => self.channel_said(row, "brought", format!("{}: the node refused it: {}", what, e), vec![]),
		}
	}

	/// Sets the deposit `row` of a channel to `state` with `note`, its
	/// broadcasts `steps` added to what it broadcast before, and says it;
	/// nothing when nothing changed or the deposit was withdrawn concurrently.
	fn channel_said(&self, row: &super::store::TowerRow, state: &str, note: String, steps: Vec<Value>) -> Result<Option<Value>, Error> {
		if steps.is_empty() && state == row.state && note == row.note {
			return Ok(None);
		}
		let txs = (!steps.is_empty()).then(|| {
			let mut all: Vec<Value> = serde_json::from_str::<Value>(&row.txs).ok().and_then(|v| v.as_array().cloned()).unwrap_or_default();
			all.extend(steps.iter().cloned());
			Value::Array(all).to_string()
		});
		if !self.store.tower_set_rev(&row.id, row.rev, state, &note, txs.as_deref())? {
			if !steps.is_empty() {
				eprintln!("arca watchtower: channel deposit {} changed concurrently after {} step(s) were broadcast", row.id, steps.len());
			}
			return Ok(None);
		}
		let mut v = json!({"deposit": row.id, "leaf_id": row.leaf_id, "state": state, "note": note});
		if !steps.is_empty() {
			v["broadcast"] = json!(steps);
		}
		Ok(Some(v))
	}

	/// Whether an output `record` descends from (a batch output or a board,
	/// read from the deposit's transactions) is spent, in a block or the
	/// mempool, or cannot be named: only then can anything of its lineage be
	/// on the chain.
	fn roots_moved(&self, record: &CoinRecord, bases: &[Transaction], memo: &mut BTreeMap<Vec<u8>, bool>) -> Result<bool, Error> {
		let mut outs = vec![];
		if super::wallet::base_outputs(record, &mut outs).is_err() {
			return Ok(true);
		}
		for o in outs {
			let Some(tx) = bases.iter().find(|t| t.output.contains(&o)) else { return Ok(true) };
			let txid = tx.txid();
			for (i, _) in tx.output.iter().enumerate().filter(|(_, x)| **x == o) {
				let op = OutPoint::new(txid, i as u32);
				let key = [b"root".as_slice(), &elements::encode::serialize(&op)].concat();
				let spent = match memo.get(&key) {
					Some(b) => *b,
					None => {
						let b = !self.chain.unspent(&op)?;
						memo.insert(key, b);
						b
					},
				};
				if spent {
					return Ok(true);
				}
			}
		}
		Ok(false)
	}

	/// What of `coin`'s lineage is on the chain (`here`): a leaf or
	/// checkpoint it descends from, unspent in a block or the mempool. Each
	/// means a sender has started to take an earlier coin home, which only
	/// the checkpoint and reassignment answer, within that leaf's exit delay.
	pub(crate) fn lineage_seen(&self, coin: &arca_covenant::ValidCoin, here: &Here) -> Result<Vec<String>, Error> {
		Ok(coin.lineage().into_iter().filter(|o| here.at(&o.output).is_some())
			.map(|o| format!("a {} it descends from", o.kind)).collect())
	}
}

impl Wallet {
	/// What a watchtower publishes of itself: the chain and the operator it
	/// watches for, and how many deposits it holds.
	pub fn tower_info(&self) -> Result<Value, Error> {
		Ok(json!({"watchtower": true, "genesis_hash": self.genesis.genesis_hash().to_string(), "operator": self.operator.to_string(),
			"deposits": self.store.tower_count()?, "sealed": 1, "offboards": 1, "channels": 1}))
	}

	/// A watchtower's answer to `call` (`info`, `deposit`, `withdraw`) with
	/// `body`, for the program that serves it over HTTP.
	/// A many-item call (`{"<key>": [item, …]}`, [`TOWER_BATCH_MOST`] items at
	/// most): `one` of each item, in order, answered `{"answers": [{"ok":
	/// answer} | {"error": {"code", "message"}}, …]}`, an item's refusal coded
	/// as the one-item call's would be. Each item is taken or refused on its
	/// own, exactly as when it comes alone.
	fn tower_many(&mut self, body: &Value, key: &str, one: fn(&mut Wallet, &Value) -> Result<Value, Error>) -> Result<Value, Error> {
		let items = body[key].as_array().ok_or_else(|| Error::Refused(format!("malformed: {} names no list", key)))?;
		if items.len() > TOWER_BATCH_MOST {
			return Err(Error::Refused(format!("request_too_large: at most {} items a request", TOWER_BATCH_MOST)));
		}
		let mut answers = vec![];
		for item in items {
			answers.push(match one(self, item) {
				Ok(v) => json!({"ok": v}),
				Err(e) => {
					let code = match &e {
						Error::Refused(m) | Error::Parse(m) => {
							let c = m.split(':').next().unwrap_or("").trim();
							if super::client::REFUSALS.contains(&c) { c.to_string() } else { "malformed".to_string() }
						},
						_ => "unavailable".to_string(),
					};
					json!({"error": {"code": code, "message": e.to_string()}})
				},
			});
		}
		Ok(json!({"answers": answers}))
	}

	pub fn tower_call(&mut self, call: &str, body: &Value) -> Result<Value, Error> {
		match call {
			"info" => self.tower_info(),
			"deposit" => self.tower_deposit(body),
			"withdraw" => self.tower_withdraw(body),
			"deposits" => self.tower_many(body, "deposits", Self::tower_deposit),
			"withdrawals" => self.tower_many(body, "withdrawals", Self::tower_withdraw),
			"lock_preimage" => self.tower_lock_preimage(body),
			_ => Err(Error::Refused(format!("malformed: no call {}", call))),
		}
	}
}

impl Wallet {
	// -----------------------------------------------------------------------
	// The watchtower's side: locks between two holders
	// -----------------------------------------------------------------------

	/// Takes a lock's deposit (`{"genesis_hash", "record", "bases", "lock":
	/// {"role", "payment_hash", "holder", "act_from", "to", "endings",
	/// "preimage"}}`, [`Wallet::lock_deposit`]), in the clear: the
	/// watchtower reads it now. The record must be an `htlc-2` coin;
	/// `holder` its payee's key (`role` `payee`) or its payer's refund key
	/// (`payer`); each ending (`{"out", "sig"}`) `holder`'s signature of the
	/// message that side's path (CLAIM or REFUND) builds for the coin paying
	/// `out` of its asset to the script `to`: it names no outpoint, so it
	/// spends the leaf wherever the leaf lands. A later deposit of the same
	/// lock and side replaces its endings and keeps what the watchtower
	/// learnt and did, and the date it acts from: `act_from` is under no
	/// signature, and the lock's other side, which holds the same record,
	/// could otherwise put it past the timeout, or bring the lock on the
	/// chain early, with the endings it saw. The holder's wallet sends the
	/// same date again; to change it, its key withdraws the deposit
	/// ([`Self::tower_withdraw`]) and deposits it anew. The answer names the
	/// date the watchtower acts from.
	fn tower_deposit_lock(&mut self, body: &Value) -> Result<Value, Error> {
		let bad = |w: String| Error::Refused(format!("invalid_record: {}", w));
		let bytes = unhex(body["record"].as_str().unwrap_or(""))?;
		let record = CoinRecord::from_bytes(&bytes).map_err(|e| bad(e.to_string()))?;
		let (terms, payee_key, ..) = super::lock::lock_terms(&record).ok_or_else(|| bad("the coin is no lock".into()))?;
		let lock = &body["lock"];
		let role = lock["role"].as_str().unwrap_or("");
		let holder = match role {
			"payee" => payee_key,
			"payer" => terms.refunder,
			_ => return Err(bad("the lock's role is payee or payer".into())),
		};
		if lock["holder"].as_str() != Some(holder.to_string().as_str()) {
			return Err(bad(format!("the {} of this lock is {}", role, holder)));
		}
		let hash = hex(&terms.payment_hash);
		if lock["payment_hash"].as_str() != Some(hash.as_str()) {
			return Err(bad("the payment hash is not the lock's".into()));
		}
		let bases = txs_of(&body["bases"])?;
		let coin = self.tower_coin(&record, &bases).map_err(|e| bad(e.to_string()))?;
		let policy = coin.leaf.lock_policy().ok_or_else(|| bad("the coin is no lock".into()))?;
		let to = Script::from(unhex(lock["to"].as_str().unwrap_or("")).map_err(|_| bad("the endings' script".into()))?);
		if to.is_empty() {
			return Err(bad("the endings' script".into()));
		}
		if let Some(ll) = policy.landing {
			let expected = if role == "payee" { ll.payee_landing().script_pubkey() } else { ll.payer_landing().script_pubkey() };
			if to != expected {
				return Err(bad(format!("an htlc-4 {} deposit's output script must be its landing P2WPKH", role)));
			}
		}
		let endings = lock["endings"].as_array().cloned().unwrap_or_default();
		if endings.is_empty() || endings.len() > 8 {
			return Err(bad("1 to 8 endings".into()));
		}
		let min_out = policy.landing.map_or(1, |ll| ll.min_value);
		for e in &endings {
			let out = e["out"].as_u64().filter(|o| *o >= min_out && *o <= coin.value)
				.ok_or_else(|| bad("an ending's output is outside the lock's landing bounds".into()))?;
			let sig = Signature::from_slice(&unhex(e["sig"].as_str().unwrap_or(""))?).map_err(|e| bad(format!("an ending's signature: {}", e)))?;
			let outs = [ExplicitOutput::new(coin.asset, out, to.clone())];
			let m = if role == "payee" { policy.claim_message(coin.asset, coin.value, &outs) } else { policy.refund_message(coin.asset, coin.value, &outs) }
				.map_err(|e| bad(e.to_string()))?;
			if !verify_digest(&sig, &m.digest, &holder) {
				return Err(Error::Refused(format!("bad_signature: an ending is not signed by the lock's {}", role)));
			}
		}
		if policy.landing.is_some() && !endings.iter().any(|e| e["out"].as_u64() == Some(coin.value)) {
			return Err(bad("an htlc-4 deposit must include a full-value ending for fee-coin fallback".into()));
		}
		let preimage = match lock["preimage"].as_str() {
			Some(p) => {
				let pre = unhex32(p)?;
				if hex(&sha256::Hash::hash(&pre).to_byte_array()) != hash {
					return Err(bad("the preimage does not open the lock's hash".into()));
				}
				Some(p.to_string())
			},
			None => None,
		};
		let id = hex(&super::lock::lock_deposit_id(&bytes, role));
		let incoming_act_from = lock["act_from"].as_u64();
		let to_hex = hex(to.as_bytes());
		let bases_text = json!(body["bases"]).to_string();
		let act_from = self.tower_guard.try_with_lock(&id, || {
			self.store.tower_upsert_lock_with(
				&id,
				&holder.to_string(),
				&coin.id.to_string(),
				&bytes,
				&bases_text,
				&hash,
				Some(MAX_DEPOSITS),
				|before_raw, before_bases| {
					let before: Value = before_raw.and_then(|l| serde_json::from_str(l).ok()).unwrap_or(Value::Null);
					let act_from = before["act_from"].as_u64().or(incoming_act_from).unwrap_or(0);
					let changed = before_raw.is_some() && (
						before["to"].as_str() != Some(to_hex.as_str())
						|| before["endings"] != json!(endings)
						|| before_bases != Some(bases_text.as_str())
					);
					let kept = json!({
						"role": role,
						"payment_hash": hash,
						"holder": holder.to_string(),
						"act_from": act_from,
						"to": to_hex,
						"endings": endings,
						"preimage": preimage.as_deref().map(Value::from).unwrap_or_else(|| before["preimage"].clone()),
						"ending": before["ending"],
					});
					// Replaying an identical lock keeps `rev` unchanged so a
					// replayed deposit cannot stall an active pass; replacing
					// destination, endings, or bases bumps `rev` so a stale
					// pass cannot broadcast superseded endings.
					Ok((kept.to_string(), changed, act_from))
				},
			)
		}).ok_or_else(|| Error::Io("busy: deposit is currently being broadcast, retry shortly".into()))??;
		Ok(json!({"deposit": id, "leaf_id": coin.id.to_string(), "state": "held", "lock": role, "act_from": act_from}))
	}

	/// Takes a preimage (`{"payment_hash", "preimage"}`) for the payees'
	/// lock deposits under its hash. Anyone may hand one in: a preimage that
	/// opens the hash only lets the payee claim what is already its. Answers
	/// how many deposits it serves.
	fn tower_lock_preimage(&mut self, body: &Value) -> Result<Value, Error> {
		let hash = body["payment_hash"].as_str().unwrap_or("").to_string();
		let pre = unhex32(body["preimage"].as_str().unwrap_or("")).map_err(|_| Error::Refused("malformed: the preimage is not 32 bytes".into()))?;
		if hex(&sha256::Hash::hash(&pre).to_byte_array()) != hash {
			return Err(Error::Refused("malformed: the preimage does not open the hash".into()));
		}
		let pre_hex = hex(&pre);
		let mut n = 0;
		for (id, _) in self.store.tower_locks_of(&hash)? {
			if self.store.tower_update_lock(&id, |l| {
				if l["role"] == "payee" {
					l["preimage"] = json!(pre_hex);
					Ok(true)
				} else {
					Ok(false)
				}
			})? {
				n += 1;
			}
		}
		Ok(json!({"payment_hash": hash, "locks": n}))
	}

	/// One pass over a lock's deposit `row` (its lock JSON `lk`). The
	/// watchtower acts from the deposit's `act_from` (the payee's home date;
	/// for the payer its timeout and [`super::lock::TOWER_REFUND_GRACE`]),
	/// or, for the payee, as soon as the lock's leaf is on the chain; and,
	/// for either, at once when a sender up the lock's lineage takes an
	/// earlier coin on the chain (it brings the path; the ending waits for
	/// its own conditions). The payer's side stops on the operator's word
	/// only where it proves itself (a claim with a preimage that opens the
	/// hash; a refund from the timeout on); the payee's side never stops on
	/// it. The payee's side ends the lock only with the
	/// preimage, its wallet's (handed in, [`Self::tower_lock_preimage`]) or
	/// the operator's (`lock_status`); while neither has it, nothing is done,
	/// and said. Acting is bringing the leaf's path on the chain, as for any
	/// coin, and once the leaf is in a block, broadcasting the cheapest
	/// ending the node takes, its time locks permitting.
	fn tower_lock_one(&mut self, row: &super::store::TowerRow, lk: &mut Value, fees: &mut PassFees) -> Result<Option<Value>, Error> {
		let payee = lk["role"] == "payee";
		let hash = lk["payment_hash"].as_str().unwrap_or("").to_string();
		let role = lk["role"].clone();
		let say = |s: &Wallet, state: &str, note: String, txs: Option<&str>| -> Result<Option<Value>, Error> {
			if state == row.state && note == row.note && txs.is_none() {
				return Ok(None);
			}
			if !s.store.tower_set_rev(&row.id, row.rev, state, &note, txs)? {
				return Ok(None);
			}
			Ok(Some(json!({"deposit": row.id, "leaf_id": row.leaf_id, "state": state, "note": note, "lock": role})))
		};
		// The ending, once out, followed to its block.
		if let Some(t) = lk["ending"].as_str().and_then(|t| elements::Txid::from_str(t).ok()) {
			match self.chain.finality(&t)? {
				f if f.in_chain() => return say(self, "ended", format!("its ending {} is in a block: the lock is its {}'s", t, if payee { "payee" } else { "payer" }), None),
				super::chain::Finality::NotInChain { in_mempool: true } => return Ok(None),
				_ => {},
			}
		}
		let record = CoinRecord::from_bytes(&row.record).map_err(|e| Error::Store(e.to_string()))?;
		let bases = txs_of(&serde_json::from_str::<Value>(&row.bases).map_err(|e| Error::Store(e.to_string()))?)?;
		let coin = self.tower_coin(&record, &bases)?;
		let mut path = vec![];
		Self::path_outputs(&coin, &mut path);
		let here = Here { outputs: path.clone(), at: self.chain.locate(&path)? };
		let leaf = coin.output().txout();
		let leaf_at = path.iter().zip(&here.at).find(|(o, _)| **o == leaf).and_then(|(_, a)| *a);
		let now = self.now()?.to_consensus_u32() as u64;
		let act_from = lk["act_from"].as_u64().unwrap_or(u64::MAX);
		// What the operator says, when it answers.
		let st = self.server.post("lock_status", &json!({"payment_hash": hash})).ok();
		let theirs = st.as_ref().and_then(|s| s["locks"].as_array())
			.and_then(|l| l.iter().find(|x| x["leaf_id"] == row.leaf_id.as_str())).and_then(|l| l["state"].as_str().map(String::from));
		// The operator's word ends a deposit only where it proves itself: for
		// the payer's side, a claim with a preimage that opens the hash (the
		// payer revealed it, so it was paid), or a refund from the timeout on,
		// when one can exist. The payee's side holds to its preimage whatever
		// the operator says: a claim it brings pays only the payee.
		let opened = st.as_ref().and_then(|s| s["preimage"].as_str()).and_then(|p| unhex32(p).ok())
			.is_some_and(|p| hex(&sha256::Hash::hash(&p).to_byte_array()) == hash);
		let timeout = coin.leaf.lock.map(|t| t.timeout.to_consensus_u32() as u64).unwrap_or(u64::MAX);
		let proven = !payee && match theirs.as_deref() {
			Some("claimed") => opened,
			Some("refunded") => now >= timeout,
			_ => false,
		};
		if leaf_at.is_none() && lk["ending"].is_null() && proven {
			return say(self, "ended", format!("the operator records the lock {} out of round: nothing to do", theirs.unwrap_or_default()), None);
		}
		let mut pre = if payee { lk["preimage"].as_str().and_then(|p| unhex32(p).ok()) } else { None };
		if payee && pre.is_none() {
			if let Some(p) = st.as_ref().and_then(|s| s["preimage"].as_str()).and_then(|p| unhex32(p).ok()) {
				if hex(&sha256::Hash::hash(&p).to_byte_array()) == hash {
					let p_hex = hex(&p);
					lk["preimage"] = json!(p_hex);
					if !self.store.tower_update_lock_rev(&row.id, row.rev, |l| {
						l["preimage"] = json!(p_hex);
						Ok(true)
					})? {
						return Ok(None);
					}
					pre = Some(p);
				}
			}
		}
		let due = if payee { pre.is_some() && (now >= act_from || leaf_at.is_some()) } else { now >= act_from };
		// A sender up the lock's lineage took an earlier coin on the chain
		// (the payer converting the board it locked from, or exiting a coin
		// it gave up): answered at once, whatever the time and whether or not
		// the preimage is known, by bringing the lock's path, as for any coin
		// paid out of round; the scripts decide the leaf on the chain.
		let seen = if leaf_at.is_none() { self.lineage_seen(&coin, &here)? } else { vec![] };
		if !due && seen.is_empty() {
			if payee && now >= act_from && pre.is_none() {
				return say(self, &row.state, "its home date has come, and neither its wallet nor the operator has the preimage: nothing to do".into(), None);
			}
			return Ok(None);
		}
		let Some(at) = leaf_at else {
			if here.at.iter().all(Option::is_none) {
				return say(self, "gone", "nothing of its path is unspent on the chain: the lock was ended, or a sweep took it".into(), None);
			}
			// The path, from the lowest output the chain holds unspent, as far
			// as the watchtower's own coins pay for it.
			let b = self.tower_path(row, &coin, &here, fees)?;
			if b.withdrawn && b.steps.is_empty() {
				return Ok(None);
			}
			let mut all: Vec<Value> = serde_json::from_str::<Value>(&row.txs).ok().and_then(|v| v.as_array().cloned()).unwrap_or_default();
			all.extend(b.steps.iter().cloned());
			let why = if !seen.is_empty() {
				format!("a sender up its lineage took an earlier coin on the chain ({})", seen.join("; "))
			} else {
				format!("the lock is due ({})", if payee { "its home date, the preimage known" } else { "its timeout passed, the lock open" })
			};
			let note = match (&b.leaf, &b.held) {
				(Some(at), _) => format!("{}: its path broadcast, its leaf at {}", why, at),
				(None, held) => format!("{}: {} step(s) of its path broadcast; {}", why, b.steps.len(), held.as_deref().unwrap_or("")),
			};
			return say(self, "brought", note, Some(&Value::Array(all).to_string()));
		};
		if !self.chain.finality(&at.txid)?.in_chain() {
			return Ok(None);
		}
		if !due {
			return say(self, "on_chain", format!("its leaf is on the chain at {}; its {} waits for {}", at, if payee { "CLAIM" } else { "REFUND" },
				if payee { "the preimage" } else { "the lock's timeout and an hour" }), None);
		}
		// The cheapest ending whose own margin pays the node's floor now; else
		// the dearest, with a fee coin of the watchtower's.
		let policy = coin.leaf.lock_policy().ok_or_else(|| Error::Store("the coin is no lock".into()))?;
		let to = Script::from(unhex(lk["to"].as_str().unwrap_or(""))?);
		let mut endings = vec![];
		for e in lk["endings"].as_array().cloned().unwrap_or_default() {
			let (Some(out), Ok(sig)) = (e["out"].as_u64(), unhex(e["sig"].as_str().unwrap_or("")).and_then(|b| Signature::from_slice(&b).map_err(|e| Error::Store(e.to_string()))))
				else { continue };
			endings.push((out, sig));
		}
		endings.sort_by_key(|(out, _)| std::cmp::Reverse(*out));
		let build = |out: u64, sig: &Signature, f: &FeeSource| -> Result<arca_covenant::spend::UnrollTx, Error> {
			let outs = [ExplicitOutput::new(coin.asset, out, to.clone())];
			match pre {
				Some(p) if payee => policy.claim_tx(at, coin.asset, coin.value, &outs, f, sig, &p),
				_ => policy.refund_tx(at, coin.asset, coin.value, &outs, f, sig),
			}.map_err(|e| Error::Refused(e.to_string()))
		};
		let mut why = "no ending pays the node's floor now".to_string();
		let mut chosen = None;
		for (out, sig) in &endings {
			match build(*out, sig, &FeeSource::Reserve) {
				Ok(u) if self.pays_floor(&u.tx)? => { chosen = Some(u); break; },
				Ok(_) => {},
				Err(e) => why = e.to_string(),
			}
		}
		// The fee coin of an ending is held to what is left for the deposit
		// and the pass, as a step of its path is.
		let before = self.tower_coin_fees(row)?;
		let mut payer = fees.payer(before, coin.asset);
		if chosen.is_none() {
			let fallback = if policy.landing.is_some() {
				endings.iter().find(|(out, _)| *out == coin.value)
			} else {
				endings.last()
			};
			if let Some((out, sig)) = fallback {
				match self.with_fee(&mut payer, &|f| build(*out, sig, f)) {
					Ok(u) => chosen = Some(u),
					Err(_) if payer.over_ceiling() => why = format!("{}; with a fee coin of its own: {}", why, fees.held(before, 0)),
					Err(e) => why = format!("{}; with a fee coin of its own: {}", why, e),
				}
			} else if policy.landing.is_some() {
				why = format!("{}; deposit carries no full-value ending for fee-coin fallback", why);
			}
		}
		if let Some(u) = chosen {
			let tx = u.tx;
			let expected_txid = tx.txid();
			let (mut step, worth) = Self::tower_step(&tx, &expected_txid, &payer);
			enum EndingRes {
				Changed,
				Sent(Txid),
				Refused(Error),
			}
			let res = self.tower_guard.with_lock(&row.id, || -> Result<EndingRes, Error> {
				if !self.store.tower_has_rev(&row.id, row.rev)? {
					return Ok(EndingRes::Changed);
				}
				let prev = self.tower_charge_before_broadcast(row, worth, fees)?;
				match self.chain.broadcast(&tx) {
					Ok(txid) => {
						let txid_str = txid.to_string();
						lk["ending"] = json!(txid_str);
						let _ = self.store.tower_update_lock_rev(&row.id, row.rev, |l| {
							l["ending"] = json!(txid_str);
							Ok(true)
						})?;
						Ok(EndingRes::Sent(txid))
					},
					Err(e) => {
						self.tower_uncharge_if_absent(row, &expected_txid, prev, worth, fees);
						Ok(EndingRes::Refused(e))
					},
				}
			})?;
			match res {
				EndingRes::Changed => return Ok(None),
				EndingRes::Sent(txid) => {
					let mut all: Vec<Value> = serde_json::from_str::<Value>(&row.txs).ok().and_then(|v| v.as_array().cloned()).unwrap_or_default();
					step["ending"] = json!(if payee { "CLAIM" } else { "REFUND" });
					all.push(step);
					return say(self, "ending", format!("its {} {} is broadcast", if payee { "CLAIM" } else { "REFUND" }, txid),
						Some(&Value::Array(all).to_string()));
				},
				EndingRes::Refused(e) => {
					why = e.to_string();
				},
			}
		}
		say(self, "on_chain", format!("its leaf is on the chain at {}; its ending waits: {}", at, why), None)
	}
}

/// The key of an exit's record that says its coin was kept safe: brought on
/// the chain by someone else (a watchtower, or the operator at its batch's
/// release) before the wallet started any exit of it.
pub const KEPT_SAFE: &str = "kept_safe";

/// What a wallet tells its user of such a coin, in plain words.
pub const KEPT_SAFE_NOTE: &str = "moved out of the Ark to keep it safe while you were away";

impl Wallet {
	/// Whether `leaf_id`'s exit is of a coin kept safe, and whether that coin
	/// is boarded back already.
	pub(crate) fn kept_safe(&self, leaf_id: &str) -> Result<(bool, bool), Error> {
		let Some((_, j, _)) = self.store.exit(leaf_id)? else { return Ok((false, false)) };
		let v: Value = serde_json::from_str(&j).map_err(|e| Error::Store(e.to_string()))?;
		Ok((v[KEPT_SAFE] == json!(true), !v["reboard"].is_null()))
	}

	/// Every coin kept safe whose claim is final, boarded back: a board of
	/// what the claim paid less the board's fee, in the coin's asset. Once
	/// a board is out, or refused for a reason a retry does not change, it
	/// is recorded and not tried again; a board that could not reach the
	/// operator is tried at the next `sync`.
	pub(crate) fn progress_reboards(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		for c in self.store.coins_in("exited")? {
			let (kept, done) = self.kept_safe(&c.leaf_id)?;
			if !kept || done {
				continue;
			}
			let Some((st, j, claim)) = self.store.exit(&c.leaf_id)? else { continue };
			let mut v: Value = serde_json::from_str(&j).map_err(|e| Error::Store(e.to_string()))?;
			let Some(claim) = claim.as_deref().and_then(|t| elements::Txid::from_str(t).ok()) else { continue };
			let Some(tx) = self.chain.transaction(&claim)? else { continue };
			let asset = AssetId::from_str(&c.asset).map_err(|e| Error::Store(e.to_string()))?;
			let paid: u64 = tx.output.iter().filter(|o| o.asset.explicit() == Some(asset) && !o.is_fee())
				.filter_map(|o| o.value.explicit()).take(1).sum();
			let r = self.board_quote(asset, paid.saturating_sub(1), None).and_then(|q| {
				let fee: u64 = q["fee"]["amount"].as_str().and_then(|a| a.parse().ok()).unwrap_or(0);
				self.board(asset, paid.saturating_sub(fee), None)
			});
			match r {
				Ok(b) => {
					v["reboard"] = json!({"board": b.clone()});
					self.store.set_exit(&c.leaf_id, &st, &v.to_string(), Some(&claim.to_string()))?;
					out.push(json!({"leaf_id": c.leaf_id, "boarded": b, "note": format!("{}: boarded back", KEPT_SAFE_NOTE)}));
				},
				Err(e @ (Error::Unreachable(_) | Error::Node(_) | Error::Missing(_))) => {
					out.push(json!({"leaf_id": c.leaf_id, "error": e.to_string(), "note": "tried again at the next sync"}));
				},
				Err(e) => {
					v["reboard"] = json!({"refused": e.to_string()});
					self.store.set_exit(&c.leaf_id, &st, &v.to_string(), Some(&claim.to_string()))?;
					out.push(json!({"leaf_id": c.leaf_id, "error": e.to_string(), "note": "the coin stays on the chain, the wallet's to spend"}));
				},
			}
		}
		Ok(out)
	}
}

#[cfg(test)]
pub(crate) mod tests {
	use super::*;
	use super::super::channel::{CreditTrail, Side, Swept};
	use elements::hashes::Hash as _;

	/// [`coin_fees_of`], for the tests of other modules.
	pub(crate) fn coin_fees(txs: &str) -> u64 {
		coin_fees_of(txs)
	}

	/// What a deposit's broadcasts say it cost the watchtower's coins is the
	/// worth of the steps a coin of its paid for, and of no step its own
	/// reserve paid; what a pass may still pay for a deposit is what its own
	/// ceiling leaves, or the pass's, the less of the two, and the refusal
	/// names that one.
	#[test]
	fn a_passes_fees_are_held_to_the_deposits_ceiling_and_the_passes() {
		let txs = json!([
			{"txid": "a", "vsize": 300, "fee": [{"asset": "x", "amount": "1000"}], "paid_by": "its own reserve"},
			{"txid": "b", "vsize": 400, "fee": [{"asset": "y", "amount": "501"}], "paid_by": "a coin of the watchtower's", "fee_value": "700"},
			// A reserve's fee is never counted, whatever is noted beside it.
			{"txid": "c", "vsize": 300, "fee": [], "paid_by": "its own reserve", "fee_value": "9999"},
			{"txid": "d", "vsize": 400, "fee": [], "paid_by": "a coin of the watchtower's", "fee_value": "300"},
			// Noted before the watchtower kept what a fee was worth.
			{"txid": "e", "vsize": 400, "paid_by": "a coin of the watchtower's"},
			{"txid": "f", "vsize": 250, "ending": "CLAIM"},
		]);
		let spent = coin_fees_of(&txs.to_string());
		assert_eq!(spent, 1_000);
		assert_eq!((coin_fees_of("[]"), coin_fees_of(""), coin_fees_of("{}")), (0, 0, 0));

		let mut fees = PassFees::new(1_500, 10_000);
		assert_eq!((fees.left_for(spent), fees.left_for(0)), (500, 1_500));
		let payer = fees.payer(spent, AssetId::from_slice(&[1; 32]).unwrap());
		assert_eq!(payer.ceiling.as_ref().map(|c| (c.left, c.refused)), Some((500, false)));
		assert!(!payer.over_ceiling());
		let said = fees.held(spent, 0);
		assert!(said.contains("have paid 1000 for this deposit, of the 1500 ") && said.contains("for one deposit at most"), "{}", said);
		// What this pass paid for the deposit counts for it, and against the
		// pass: 300 now, of the 500 the deposit had left.
		fees.pay(300);
		assert_eq!((fees.left, fees.left_for(spent + 300), fees.left_for(0)), (9_700, 200, 1_500));
		let said = fees.held(spent, 300);
		assert!(said.contains("have paid 1300 for this deposit, of the 1500 "), "{}", said);
		// The pass nearly spent: it is what leaves less, for either deposit.
		fees.pay(9_500);
		assert_eq!((fees.left_for(spent), fees.left_for(0)), (200, 200));
		let said = fees.held(spent, 0);
		assert!(said.contains("too little is left of the 10000 ") && said.contains("waits for the next pass"), "{}", said);
		fees.pay(u64::MAX);
		assert_eq!(fees.left_for(0), 0);
		// A deposit past its ceiling has nothing left, and a ceiling of
		// nothing leaves nothing.
		assert_eq!(PassFees::new(999, 10_000).left_for(spent), 0);
		assert_eq!((PassFees::new(0, 10_000).left_for(0), PassFees::new(1_500, 0).left_for(0)), (0, 0));
		assert!(Payer::new(None).ceiling.is_none(), "a wallet's own exits are held to none");
	}

	/// A watchtower on a local port that counts its requests by call. With
	/// `many`, it answers the many-item calls, each item `ok` but one whose
	/// `deposit` is "refused" (`bad_signature`) or "broken" (`unavailable`);
	/// without, it refuses them as a watchtower that does not know them.
	fn mock_tower(many: bool) -> (String, std::sync::Arc<std::sync::Mutex<BTreeMap<String, u64>>>) {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		let counts: std::sync::Arc<std::sync::Mutex<BTreeMap<String, u64>>> = Default::default();
		let counted = counts.clone();
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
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
				let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let call = path.rsplit('/').next().unwrap_or("").to_string();
				*counted.lock().unwrap().entry(call.clone()).or_default() += 1;
				let item = |b: &Value| match b["deposit"].as_str() {
					Some("refused") => json!({"error": {"code": "bad_signature", "message": "bad_signature: not the owner's"}}),
					Some("broken") => json!({"error": {"code": "unavailable", "message": "the store"}}),
					d => json!({"ok": {"deposit": d}}),
				};
				let (status, out) = match call.as_str() {
					"deposit" | "withdraw" => match item(&body) {
						v if v.get("ok").is_some() => (200, v["ok"].clone()),
						v => (422, v),
					},
					"deposits" | "withdrawals" if many => (200, json!({"answers": body[&call].as_array().unwrap().iter().map(item).collect::<Vec<_>>()})),
					c => (422, json!({"error": {"code": "malformed", "message": format!("malformed: no call {}", c)}})),
				};
				let out = out.to_string();
				let _ = write!(stream, "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, out.len(), out);
			}
		});
		(url, counts)
	}

	/// Many deposits go to a watchtower in as few requests as it takes, each
	/// answered as its own call would be; a watchtower without the many-item
	/// call is asked one at a time, and is not offered it again.
	#[test]
	fn deposits_go_many_to_a_request_and_one_by_one_to_an_older_watchtower() {
		let bodies: Vec<Value> = (0..70).map(|i| json!({"deposit": match i { 3 => "refused".to_string(), 5 => "broken".to_string(), _ => format!("d{}", i) }}))
			.collect();
		let none = std::cell::RefCell::new(BTreeSet::new());
		let (url, counts) = mock_tower(true);
		let a = tower_calls(&none, &url, "deposit", &bodies);
		assert_eq!(a.len(), 70);
		assert_eq!(a[0].as_ref().unwrap()["deposit"], "d0");
		assert_eq!(a[69].as_ref().unwrap()["deposit"], "d69");
		assert!(matches!(&a[3], Err(Error::Server { code, .. }) if code == "bad_signature"), "a refusal stays a refusal: {:?}", a[3]);
		assert!(matches!(&a[5], Err(Error::Unreachable(_))), "a watchtower that could not answer an item: {:?}", a[5]);
		assert_eq!(counts.lock().unwrap().clone(), BTreeMap::from([("deposits".to_string(), 2)]), "64 and 6, in two requests");
		let w = tower_calls(&none, &url, "withdraw", &bodies[..10]);
		assert_eq!(w.iter().filter(|x| x.is_ok()).count(), 8);
		assert_eq!(counts.lock().unwrap().get("withdrawals").copied(), Some(1));

		let (old, counts) = mock_tower(false);
		let a = tower_calls(&none, &old, "deposit", &bodies[..10]);
		assert_eq!(a.len(), 10);
		assert_eq!(a[9].as_ref().unwrap()["deposit"], "d9");
		assert!(matches!(&a[3], Err(Error::Server { code, .. }) if code == "bad_signature"));
		assert_eq!(counts.lock().unwrap().clone(), BTreeMap::from([("deposit".to_string(), 10), ("deposits".to_string(), 1)]));
		assert!(none.borrow().contains(&old) && !none.borrow().contains(&url));
		let _ = tower_calls(&none, &old, "deposit", &bodies[..10]);
		assert_eq!(counts.lock().unwrap().get("deposits").copied(), Some(1), "not offered the many-item call again");
		assert_eq!(counts.lock().unwrap().get("deposit").copied(), Some(20));
	}

	fn chain(b: u8) -> Chain {
		Chain::new(elements::BlockHash::from_byte_array([b; 32]))
	}

	#[test]
	fn a_sealed_deposit_opens_under_each_trigger_and_nothing_else() {
		let c = chain(7);
		let key = elements::secp256k1_zkp::Keypair::from_seckey_slice(elements::secp256k1_zkp::SECP256K1, &[3; 32]).unwrap();
		let salt = [9; 32];
		let w = withdraw_key(&key, &salt).unwrap();
		assert_ne!(w.x_only_public_key(), key.x_only_public_key(), "the withdrawal key names no key of the coin");
		let payload = br#"{"record":"00","bases":[]}"#;
		let ts = vec![b"O\x51\x20leaf".to_vec(), b"O\x51\x20checkpoint".to_vec(), b"Rr-script-and-token".to_vec()];
		let (sealed, id) = seal(&c, payload, &ts, &w.x_only_public_key().0, &salt).unwrap();
		let hints: Vec<String> = sealed["hints"].as_array().unwrap().iter().map(|h| h.as_str().unwrap().to_string()).collect();
		assert_eq!(hints.len(), HINTS_PAD, "three hints padded to {}", HINTS_PAD);
		assert_eq!(unhex(sealed["blob"].as_str().unwrap()).unwrap().len(), BLOB_PAD + 16, "the payload padded, and its tag");
		assert_eq!(id, sealed_id(&w.x_only_public_key().0, &salt, &unhex(sealed["blob"].as_str().unwrap()).unwrap()));
		let text = sealed.to_string();
		assert!(!text.contains("leaf") && !text.contains("record"), "nothing of the payload or the triggers in the clear");
		for t in &ts {
			let h = hex(&hint_of(&c, t));
			let k = hints.iter().position(|x| *x == h).expect("each trigger's hint is among them");
			assert_eq!(open(&c, &sealed, t, k).unwrap(), payload.to_vec());
			// Another chain's hint differs, and the key with it.
			assert_ne!(hint_of(&chain(8), t), hint_of(&c, t));
			assert!(open(&chain(8), &sealed, t, k).is_err(), "another chain's key opens nothing");
		}
		// A trigger the deposit was not sealed under opens nothing, at any hint.
		for k in 0..hints.len() {
			assert!(open(&c, &sealed, b"Oanother output", k).is_err());
		}
		// A wrap or a blob changed by one bit opens nothing.
		let k = hints.iter().position(|x| *x == hex(&hint_of(&c, &ts[0]))).unwrap();
		let mut bad = sealed.clone();
		let mut wrap = unhex(bad["wraps"][k].as_str().unwrap()).unwrap();
		wrap[0] ^= 1;
		bad["wraps"][k] = json!(hex(&wrap));
		assert!(open(&c, &bad, &ts[0], k).is_err());
		let mut bad = sealed.clone();
		let mut blob = unhex(bad["blob"].as_str().unwrap()).unwrap();
		blob[5] ^= 1;
		bad["blob"] = json!(hex(&blob));
		assert!(open(&c, &bad, &ts[0], k).is_err());
		// Two seals of one payload share their hints and nothing else.
		let (again, id2) = seal(&c, payload, &ts, &w.x_only_public_key().0, &[10; 32]).unwrap();
		assert_ne!(id, id2);
		assert_ne!(again["blob"], sealed["blob"]);
	}

	const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

	fn make_block(height: u64, prev: elements::BlockHash, branch: u8, extra_out: Option<elements::TxOut>) -> sequentia_ext::Block {
		use elements::confidential;
		let asset = AssetId::from_slice(&[3; 32]).unwrap();
		let mut outputs = vec![elements::TxOut {
			asset: confidential::Asset::Explicit(asset),
			value: confidential::Value::Explicit(1000 + height),
			nonce: confidential::Nonce::Null,
			script_pubkey: Script::from([vec![0x6a, 9, branch], height.to_le_bytes().to_vec()].concat()),
			witness: Default::default(),
		}];
		if let Some(o) = extra_out {
			outputs.push(o);
		}
		let tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn::default()],
			output: outputs,
		};
		let merkle_root = elements::TxMerkleNode::from_byte_array(tx.txid().to_byte_array());
		let header = sequentia_ext::BlockHeader {
			version: 0x20000000,
			prev_blockhash: prev,
			merkle_root,
			time: 1_800_000_000 + height as u32,
			height: height as u32,
			ext: Default::default(),
			bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
			pos_witness: None,
		};
		sequentia_ext::Block { header, txdata: vec![tx] }
	}

	fn build_branch(start: u64, end: u64, mut prev: elements::BlockHash, branch: u8, trigger: Option<(u64, elements::TxOut)>)
		-> Vec<(u64, sequentia_ext::Block)>
	{
		let mut out = vec![];
		for h in start..=end {
			let extra = trigger.as_ref().and_then(|(th, o)| (*th == h).then(|| o.clone()));
			let b = make_block(h, prev, branch, extra);
			prev = b.block_hash();
			out.push((h, b));
		}
		out
	}

	type PendingReorg = (u64, u64, Vec<(u64, sequentia_ext::Block)>);

	#[derive(Default)]
	struct MockChainState {
		active: Vec<elements::BlockHash>,
		blocks: BTreeMap<elements::BlockHash, (u64, Option<elements::BlockHash>, sequentia_ext::Block)>,
		drop_orphan_headers: bool,
		header_transient_error: bool,
		cyclic_headers: bool,
		stale_conf1_hashes: BTreeSet<elements::BlockHash>,
		blockhash_once_override: Option<(u64, elements::BlockHash)>,
		getblock_once_error: Option<(u64, i64, &'static str)>,
		reorg_on_getblock: Option<PendingReorg>,
		mempool: BTreeMap<elements::Txid, elements::Transaction>,
		reorg_on_getrawtransaction: Option<(u64, Vec<(u64, sequentia_ext::Block)>)>,
		counts: BTreeMap<String, u64>,
		scanned_heights: Vec<u64>,
		events: Vec<(String, Option<u64>)>,
	}

	impl MockChainState {
		fn add_chain(&mut self, chain: Vec<(u64, sequentia_ext::Block)>, make_active: bool) {
			if make_active {
				self.active.clear();
			}
			for (h, b) in chain {
				let hash = b.block_hash();
				let prev = if h == 0 { None } else { Some(b.header.prev_blockhash) };
				self.blocks.insert(hash, (h, prev, b));
				if make_active {
					self.active.push(hash);
				}
			}
		}

		fn replace_from(&mut self, fork: u64, suffix: Vec<(u64, sequentia_ext::Block)>) {
			self.active.truncate((fork + 1) as usize);
			for (h, b) in suffix {
				let hash = b.block_hash();
				let prev = Some(b.header.prev_blockhash);
				self.blocks.insert(hash, (h, prev, b));
				self.active.push(hash);
			}
		}

		fn tip(&self) -> (u64, elements::BlockHash) {
			let h = (self.active.len() - 1) as u64;
			(h, self.active[h as usize])
		}
	}

	fn mock_reorg_node(state: std::sync::Arc<std::sync::Mutex<MockChainState>>) -> String {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut length = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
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
				let mut answer = |call: &Value| -> Value {
					let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or("").to_string());
					let mut st = state.lock().unwrap();
					*st.counts.entry(method.clone()).or_default() += 1;
					let result = match method.as_str() {
						"getblockchaininfo" => {
							let (h, hash) = st.tip();
							json!({
								"chain": "elementsregtest", "blocks": h, "headers": h,
								"bestblockhash": hash.to_string(), "mediantime": 1_800_000_000u64, "initialblockdownload": false,
							})
						},
						"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
						"getrawmempool" => json!(st.mempool.keys().map(|t| t.to_string()).collect::<Vec<_>>()),
						"getrawtransaction" => {
							let txid = call["params"][0].as_str().and_then(|s| elements::Txid::from_str(s).ok());
							let found = txid.and_then(|t| st.mempool.get(&t).map(|tx| hex(&elements::encode::serialize(tx))));
							match found {
								Some(tx_hex) => {
									if let Some((fork, suffix)) = st.reorg_on_getrawtransaction.take() {
										st.replace_from(fork, suffix);
									}
									json!(tx_hex)
								},
								None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such mempool or blockchain transaction"}}),
							}
						},
						"getblockhash" => {
							let h = call["params"][0].as_u64().unwrap_or(u64::MAX);
							st.events.push(("getblockhash".to_string(), Some(h)));
							if st.blockhash_once_override.is_some_and(|(oh, _)| oh == h) {
								let (_, override_hash) = st.blockhash_once_override.take().unwrap();
								json!(override_hash.to_string())
							} else {
								match st.active.get(h as usize) {
									Some(hash) => json!(hash.to_string()),
									None => return json!({"id": id, "result": null, "error": {"code": -8, "message": "Block height out of range"}}),
								}
							}
						},
						"getblock" => {
							let hash = call["params"][0].as_str().and_then(|s| elements::BlockHash::from_str(s).ok());
							let found = hash.and_then(|h| st.blocks.get(&h).map(|(height, _, block)| (*height, hex(&elements::encode::serialize(block)))));
							match found {
								Some((height, block_hex)) => {
									if st.getblock_once_error.is_some_and(|(eh, _, _)| eh == height) {
										let (_, code, msg) = st.getblock_once_error.take().unwrap();
										return json!({"id": id, "result": null, "error": {"code": code, "message": msg}});
									}
									st.scanned_heights.push(height);
									st.events.push(("getblock".to_string(), Some(height)));
									if st.reorg_on_getblock.as_ref().is_some_and(|(th, _, _)| *th == height) {
										let (_, fork, suffix) = st.reorg_on_getblock.take().unwrap();
										st.replace_from(fork, suffix);
									}
									json!(block_hex)
								},
								None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}}),
							}
						},
						"getblockheader" => {
							if st.header_transient_error {
								return json!({"id": id, "result": null, "error": {"code": -28, "message": "Loading block index..."}});
							}
							let hash = call["params"][0].as_str().and_then(|s| elements::BlockHash::from_str(s).ok());
							let Some(hash) = hash else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}});
							};
							let Some((h, prev, _)) = st.blocks.get(&hash).cloned() else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}});
							};
							let active = st.active.get(h as usize) == Some(&hash);
							if !active && st.drop_orphan_headers {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "Block not found"}});
							}
							if !active && st.cyclic_headers {
								// Cycle pointing back to itself with non-decreasing height.
								return json!({"id": id, "result": {"hash": hash.to_string(), "confirmations": -1, "height": h, "previousblockhash": hash.to_string()}, "error": null});
							}
							let confs: i64 = if active {
								(st.active.len() as i64) - (h as i64)
							} else if st.stale_conf1_hashes.contains(&hash) {
								1
							} else {
								-1
							};
							let mut hdr = json!({"hash": hash.to_string(), "confirmations": confs, "height": h, "mediantime": 1_800_000_000u64});
							if let Some(p) = prev {
								hdr["previousblockhash"] = json!(p.to_string());
							}
							hdr
						},
						_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
					};
					json!({"id": id, "result": result, "error": null})
				};
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(&mut answer).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		url
	}

	pub(crate) fn tower_wallet(node_url: &str, genesis: elements::BlockHash, operator: XOnlyPublicKey) -> Wallet {
		let s = super::super::store::Store::open_connection(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let meta = [
			("server", "http://127.0.0.1:1".to_string()),
			("node_url", node_url.to_string()),
			("node_user", "u".to_string()),
			("node_cookie", String::new()),
			("account", "0".to_string()),
			("exit_delay_units", "254".to_string()),
			("min_exit_delay_units", "254".to_string()),
			("max_exit_delay_units", "338".to_string()),
			("chain_name", "elementsregtest".to_string()),
			("operator", operator.to_string()),
			("keepers", json!({"keys": [], "required": 0}).to_string()),
			("anchor_depth", String::new()),
			("birthday", "0".to_string()),
			("tip_height", "1".to_string()),
			("tip_hash", genesis.to_string()),
			("genesis", genesis.to_string()),
			("mailbox_key", keys.mailbox().unwrap().x_only_public_key().0.to_string()),
		];
		s.set_metas(&meta).unwrap();
		Wallet::open_in(s, TEST_MNEMONIC, Some("p".into())).unwrap()
	}

	/// A batch leaf of a tree of four, as its holder keeps it: the operator's
	/// and the owner's keys, the leaf's coin record with the owner's
	/// authorisations, the round that pays its batch, and the batch's
	/// schedule.
	pub(crate) struct LeafFixture {
		pub(crate) operator: elements::secp256k1_zkp::Keypair,
		pub(crate) owner: elements::secp256k1_zkp::Keypair,
		pub(crate) record: CoinRecord,
		pub(crate) round: Transaction,
		pub(crate) schedule: ClockSchedule,
	}

	/// Builds a valid sealed deposit (a batch leaf) and the on-chain release
	/// output that triggers it.
	fn sealed_deposit_fixture(genesis: elements::BlockHash) -> (XOnlyPublicKey, Value, String, elements::TxOut) {
		use elements::confidential;
		let f = leaf_fixture(genesis);
		let chain = Chain::new(genesis);
		let record_bytes = f.record.to_bytes().unwrap();
		let payload = json!({"record": hex(&record_bytes), "bases": [hex(&elements::encode::serialize(&f.round))]}).to_string();
		let r_script = f.schedule.r().script_pubkey();
		let trigger = release_trigger(&r_script, &f.schedule.token);
		let salt = [0x33u8; 32];
		let wkey = withdraw_key(&f.owner, &salt).unwrap();
		let (sealed, id) = seal(&chain, payload.as_bytes(), &[trigger], &wkey.x_only_public_key().0, &salt).unwrap();
		let trigger_out = elements::TxOut {
			asset: confidential::Asset::Explicit(f.schedule.token),
			value: confidential::Value::Explicit(1),
			nonce: confidential::Nonce::Null,
			script_pubkey: r_script,
			witness: Default::default(),
		};
		(f.operator.x_only_public_key().0, json!({"genesis_hash": genesis.to_string(), "sealed": sealed}), hex(&id), trigger_out)
	}

	pub(crate) fn leaf_fixture(genesis: elements::BlockHash) -> LeafFixture {
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		let secp = Secp256k1::new();
		let operator = Keypair::from_seckey_slice(&secp, &[200; 32]).unwrap();
		let op = operator.x_only_public_key().0;
		let owner_kp = Keypair::from_seckey_slice(&secp, &[11; 32]).unwrap();
		let owner = owner_kp.x_only_public_key().0;
		let chain = Chain::new(genesis);
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let issuance_in = elements::TxIn {
			previous_output: OutPoint::new(elements::Txid::from_byte_array([0x44; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x12; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w = RelativeTime::from_seconds_ceil(36 * 3600).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];
		let schedule = ClockSchedule::new(token, op, w, expiries).unwrap();
		let preimage = [0x55u8; 32];
		let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
		let leaves: Vec<LeafSpec> = (0..4u8).map(|i| LeafSpec {
			claim: None,
			template: arca_covenant::Template::Vtxo1,
			owner: if i == 0 { owner } else { Keypair::from_seckey_slice(&secp, &[i + 20; 32]).unwrap().x_only_public_key().0 },
			value: 1_000_000,
			owner_nonce: [i + 1; 32],
			operator_nonce: [i + 101; 32],
			exit_delay: w,
			unlock_hash: if i == 0 { unlock_hash } else { [i + 60; 32] },
			htlc: None,
			order: None,
			landing: None,
			channel: None,
		}).collect();
		let params = TreeParams { asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false, radix: 4,
			reserve: ReserveRule::Fixed { node: 1, entry: 1 }, min_leaf: 1000 };
		let tree = Tree::build(params, &leaves).unwrap();
		let leaf_record = tree.record(0);
		let round_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![issuance_in],
			output: vec![
				tree.batch_output().txout(),
				elements::TxOut {
					asset: confidential::Asset::Explicit(token),
					value: confidential::Value::Explicit(1),
					nonce: confidential::Nonce::Null,
					script_pubkey: schedule.clock0_script_pubkey(),
					witness: Default::default(),
				},
			],
		};
		let valid_leaf = leaf_record.validate(&round_tx, &WalletPolicy::new(chain, op, now), &owner, &[1; 32]).unwrap();
		let auth_t = MedianTime::from_consensus(1_800_000_000 + 28 * 86_400 - DEPOSIT_LEAD).unwrap();
		let auths = NewValid::Tree(valid_leaf).sign_auths(&owner_kp, auth_t);
		let record = CoinRecord::Leaf { record: leaf_record, preimage, auths };
		LeafFixture { operator, owner: owner_kp, record, round: round_tx, schedule }
	}

	/// A watchtower over a chain of ten blocks, and the batch leaf of
	/// [`leaf_fixture`] on it.
	fn tower_with_leaf() -> (Wallet, LeafFixture, elements::BlockHash) {
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 10, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		state.lock().unwrap().add_chain(common, true);
		let url = mock_reorg_node(state);
		let f = leaf_fixture(genesis);
		(tower_wallet(&url, genesis, f.operator.x_only_public_key().0), f, genesis)
	}

	/// The payee's and the payer's refund keys of [`lock_of`]'s lock.
	fn lock_keys() -> (elements::secp256k1_zkp::Keypair, elements::secp256k1_zkp::Keypair) {
		use elements::secp256k1_zkp::{Keypair, SECP256K1};
		(Keypair::from_seckey_slice(SECP256K1, &[12; 32]).unwrap(), Keypair::from_seckey_slice(SECP256K1, &[13; 32]).unwrap())
	}

	/// A lock the owner of `f`'s leaf pays to another holder out of round:
	/// the lock's coin record, each pair signed by the leaf's owner and the
	/// operator, as its payee and its payer both hold it.
	fn lock_of(f: &LeafFixture, genesis: elements::BlockHash) -> CoinRecord {
		use arca_covenant::{LockTerms, NewLeaf, Pair, Transfer, TransferInput, TransferPlan};
		let chain = Chain::new(genesis);
		let op = f.operator.x_only_public_key().0;
		let (payee, refund) = lock_keys();
		let now = MedianTime::from_consensus(1_800_000_000 + 28 * 86_400 - DEPOSIT_LEAD).unwrap();
		let coin = f.record.resolve(std::slice::from_ref(&f.round), &WalletPolicy { horizon: 0, ..WalletPolicy::new(chain, op, now) }).unwrap();
		let delay = coin.leaf.exit_delay;
		let leaf = NewLeaf { lock_landing: None,
			lock: Some(LockTerms {
				payment_hash: sha256::Hash::hash(&[0x77; 32]).to_byte_array(),
				timeout: MedianTime::from_consensus(1_800_000_000 + 10 * 86_400).unwrap(),
				refunder: refund.x_only_public_key().0,
				refund_delay: RelativeTime::from_units(delay.units() + arca_covenant::REFUND_DELAY_MARGIN_UNITS).unwrap(),
			}),
			owner: payee.x_only_public_key().0, owner_nonce: [0x21; 32], creator_nonce: [0x22; 32], exit_delay: delay, htlc: None,
			landing: None, v2: false,
		};
		let outputs = vec![ExplicitOutput::new(coin.asset, 998_000, leaf.policy(op, chain).script_pubkey())];
		let plan = TransferPlan { inputs: vec![(coin, 999_000)], outputs: outputs.clone(), checkpoint_exit: false, locks: vec![] };
		let pair = |m: arca_covenant::CsfsMessage| Pair { operator: sign(&f.operator, &m.digest), owner: sign(&f.owner, &m.digest) };
		CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput {
				coin: f.record.clone(), checkpoint_value: 999_000, checkpoint: pair(plan.checkpoint_message(0).unwrap()),
				reassignment: pair(plan.reassignment_message(0).unwrap()), exit: false, lock: None,
			}],
			outputs, index: 0, leaf,
		}))
	}

	/// The payee's deposit of `lock` with a watchtower: its CLAIM signed
	/// beforehand by the payee's key, paying `fee`.
	fn payee_lock_deposit(lock: &CoinRecord, f: &LeafFixture, genesis: elements::BlockHash, fee: u64) -> Value {
		let chain = Chain::new(genesis);
		let CoinRecord::Transfer(t) = lock else { panic!("a lock is a reassignment's output") };
		let policy = t.leaf.policy(f.operator.x_only_public_key().0, chain).lock_policy().unwrap();
		let (payee, _) = lock_keys();
		let (asset, value) = (t.outputs[0].asset, t.outputs[0].value);
		let to = Script::from(vec![0x51, 0x20, 9, 9]);
		let m = policy.claim_message(asset, value, &[ExplicitOutput::new(asset, value - fee, to.clone())]).unwrap();
		json!({"genesis_hash": genesis.to_string(), "record": hex(&lock.to_bytes().unwrap()),
			"bases": [hex(&elements::encode::serialize(&f.round))],
			"lock": {"role": "payee", "payment_hash": hex(&policy.terms.payment_hash), "holder": payee.x_only_public_key().0.to_string(),
				"act_from": 1_800_500_000u64, "to": hex(to.as_bytes()),
				"endings": [{"out": value - fee, "sig": hex(sign(&payee, &m.digest).as_ref())}], "preimage": null}})
	}

	/// The lock's payer holds the lock's own record, whose owner is the
	/// payee's key. Sent to the payee's watchtower as a plain deposit, with no
	/// `lock` field and no signature of anyone's, it is refused, and the
	/// payee's deposit stays as it was: its endings, its state, and what the
	/// watchtower learnt. Before, the plain deposit was taken and removed
	/// every other deposit under its owner key, the lock's among them, so no
	/// watchtower claimed the lock while its payee was away.
	#[test]
	fn a_plain_deposit_of_a_locks_record_leaves_the_payees_lock_deposit_held() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, f, genesis) = tower_with_leaf();
		let lock = lock_of(&f, genesis);
		let bytes = lock.to_bytes().unwrap();
		let body = payee_lock_deposit(&lock, &f, genesis, 500);
		let held = w.tower_deposit(&body).unwrap();
		let lock_id = hex(&super::super::lock::lock_deposit_id(&bytes, "payee"));
		assert_eq!((held["deposit"].as_str(), held["lock"].as_str()), (Some(lock_id.as_str()), Some("payee")));
		// The watchtower learns the preimage, as a payee's wallet hands it in.
		w.tower_call("lock_preimage", &json!({"payment_hash": body["lock"]["payment_hash"], "preimage": hex(&[0x77; 32])})).unwrap();
		let before = (w.store.tower_get(&lock_id).unwrap().unwrap(), w.store.tower_lock(&lock_id).unwrap().unwrap());
		assert!(before.1.contains(&hex(&[0x77; 32])));

		// The payer's attempt: the same record and bases, as a plain deposit.
		let plain = json!({"genesis_hash": body["genesis_hash"], "record": body["record"], "bases": body["bases"]});
		let e = w.tower_deposit(&plain).unwrap_err().to_string();
		assert!(e.contains("invalid_record") && e.contains("lock"), "{}", e);
		// And through the many-item call, refused the same, each item alone.
		let many = w.tower_call("deposits", &json!({"deposits": [plain.clone(), plain]})).unwrap();
		assert!(many["answers"].as_array().unwrap().iter().all(|a| a["error"]["code"] == "invalid_record"), "{}", many);

		let row = w.store.tower_get(&lock_id).unwrap().expect("the payee's lock deposit is still held");
		assert_eq!((row.owner.as_str(), row.state.as_str(), &row.record), (before.0.owner.as_str(), "held", &bytes));
		assert_eq!(w.store.tower_lock(&lock_id).unwrap().unwrap(), before.1, "its endings and its preimage are untouched");
		assert_eq!(w.store.tower_count().unwrap(), 1, "and nothing was added beside it");
		assert!(w.store.tower_get(&hex(&deposit_id(&bytes))).unwrap().is_none());

		// The lock's deposit is replaced only by the payee's own: an ending
		// signed by another key is refused, and the deposit stays.
		let mut forged = body.clone();
		forged["lock"]["endings"][0]["sig"] = json!(hex(sign(&lock_keys().1, &[5; 32]).as_ref()));
		forged["lock"]["act_from"] = json!(u64::MAX);
		let e = w.tower_deposit(&forged).unwrap_err().to_string();
		assert!(e.contains("bad_signature"), "{}", e);
		assert_eq!(w.store.tower_lock(&lock_id).unwrap().unwrap(), before.1);

		// Only the payee's key withdraws it.
		let did = unhex32(&lock_id).unwrap();
		let (payee, refund) = lock_keys();
		let withdrawal = |k: &elements::secp256k1_zkp::Keypair| {
			let owner = payee.x_only_public_key().0;
			json!({"deposit": lock_id, "owner": owner.to_string(),
				"signature": hex(sign(k, &withdraw_digest(&Chain::new(genesis), &owner, &did)).as_ref())})
		};
		assert!(w.tower_withdraw(&withdrawal(&refund)).unwrap_err().to_string().contains("bad_signature"));
		assert!(w.store.tower_get(&lock_id).unwrap().is_some());
		assert_eq!(w.tower_withdraw(&withdrawal(&payee)).unwrap()["held"], true);
		assert!(w.store.tower_get(&lock_id).unwrap().is_none() && w.store.tower_lock(&lock_id).unwrap().is_none());
	}

	/// A lock's `act_from` is under no signature, and the lock's other side
	/// holds its record and may have seen its endings. The same lock's
	/// deposit again, with the payee's own endings and another date (past
	/// the timeout, far on, or at once), leaves the date the watchtower acts
	/// from as the first deposit set it. The endings and the preimage a later
	/// deposit brings are still taken; a new date comes in only after the
	/// payee's key withdrew the deposit.
	#[test]
	fn a_lock_deposit_again_keeps_the_date_its_watchtower_acts_from() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, f, genesis) = tower_with_leaf();
		let lock = lock_of(&f, genesis);
		let bytes = lock.to_bytes().unwrap();
		let lock_id = hex(&super::super::lock::lock_deposit_id(&bytes, "payee"));
		let held = |w: &Wallet| -> Value { serde_json::from_str(&w.store.tower_lock(&lock_id).unwrap().unwrap()).unwrap() };
		let body = payee_lock_deposit(&lock, &f, genesis, 500);
		let first = body["lock"]["act_from"].as_u64().unwrap();
		assert_eq!(w.tower_deposit(&body).unwrap()["act_from"], first);
		assert_eq!(held(&w)["act_from"], first);
		let state = w.store.tower_get(&lock_id).unwrap().unwrap().state;

		// The payer, with the payee's endings: past the lock's timeout, far
		// on, at once, a moment early, and with no date.
		let timeout = 1_800_000_000u64 + 10 * 86_400;
		assert!(first < timeout);
		let mut agains = vec![];
		for date in [timeout + 1, u64::MAX, 0, first - 1] {
			let mut again = body.clone();
			again["lock"]["act_from"] = json!(date);
			agains.push(again);
		}
		let mut undated = body.clone();
		undated["lock"].as_object_mut().unwrap().remove("act_from");
		agains.push(undated);
		for again in &agains {
			assert_eq!(w.tower_deposit(again).unwrap()["act_from"], first, "the answer names the date held");
			assert_eq!(held(&w)["act_from"], first, "{}", again["lock"]["act_from"]);
		}
		// Through the many-item call the same.
		let many = w.tower_call("deposits", &json!({"deposits": agains})).unwrap();
		assert!(many["answers"].as_array().unwrap().iter().all(|a| a["ok"]["act_from"] == first), "{}", many);
		assert_eq!(held(&w)["act_from"], first);
		assert_eq!(w.tower_deposits().unwrap()[0]["lock"]["act_from"], first, "listed as held");

		// The payee's wallet again, with the preimage and endings at another
		// fee: both taken, the date kept, the deposit's state as it was.
		let mut update = payee_lock_deposit(&lock, &f, genesis, 900);
		update["lock"]["preimage"] = json!(hex(&[0x77; 32]));
		update["lock"]["act_from"] = json!(u64::MAX);
		assert_eq!(w.tower_deposit(&update).unwrap()["act_from"], first);
		let l = held(&w);
		assert_eq!((l["act_from"].as_u64(), l["preimage"].as_str(), &l["endings"]),
			(Some(first), Some(hex(&[0x77; 32]).as_str()), &update["lock"]["endings"]));
		assert_eq!(w.store.tower_get(&lock_id).unwrap().unwrap().state, state);
		assert_eq!(w.store.tower_count().unwrap(), 1);

		// Withdrawn by the payee's key, and deposited anew: its new date.
		let (payee, _) = lock_keys();
		let owner = payee.x_only_public_key().0;
		let sig = sign(&payee, &withdraw_digest(&Chain::new(genesis), &owner, &unhex32(&lock_id).unwrap()));
		w.tower_withdraw(&json!({"deposit": lock_id, "owner": owner.to_string(), "signature": hex(sig.as_ref())})).unwrap();
		let mut anew = body.clone();
		anew["lock"]["act_from"] = json!(first - 3_600);
		assert_eq!(w.tower_deposit(&anew).unwrap()["act_from"], first - 3_600);
		assert_eq!(held(&w)["act_from"], first - 3_600);
	}

	/// No deposit removes another. A coin given up for an offboard is held
	/// under its owner key, as a plain deposit of the same record is; the
	/// operator holds that record too, and a plain deposit of it used to
	/// remove the offboard's, and with it the answer to a preimage withheld.
	/// Now each stays under its own id, a second plain deposit of the coin
	/// (its authorisations signed again) beside the first, and each goes only
	/// by its own withdrawal.
	#[test]
	fn a_plain_deposit_removes_no_other_deposit_of_its_owner_key() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, f, genesis) = tower_with_leaf();
		let bytes = f.record.to_bytes().unwrap();
		let bases = json!([hex(&elements::encode::serialize(&f.round))]);
		let dep_id = offboard_deposit_id(&bytes);
		let owner_pk = f.owner.x_only_public_key().0;
		let off_sig = sign(&f.owner, &offboard_deposit_digest(&Chain::new(genesis), &owner_pk, &dep_id, &f.round.txid(), &[0], &[4; 32], 600, 1, std::slice::from_ref(&f.round)));
		// Unsigned offboard deposit is refused.
		let unsigned_offboard = json!({"genesis_hash": genesis.to_string(), "record": hex(&bytes), "bases": bases,
			"offboard": {"round": f.round.txid().to_string(), "vouts": [0], "unlock_hash": hex(&[4; 32]), "slack_seconds": 600, "seq": 1}});
		assert!(w.tower_deposit(&unsigned_offboard).unwrap_err().to_string().contains("bad_signature"));
		let offboard = json!({"genesis_hash": genesis.to_string(), "record": hex(&bytes), "bases": bases,
			"offboard": {"round": f.round.txid().to_string(), "vouts": [0], "unlock_hash": hex(&[4; 32]), "slack_seconds": 600,
				"seq": 1, "signature": hex(off_sig.as_ref())}});
		let off_id = w.tower_deposit(&offboard).unwrap()["deposit"].as_str().unwrap().to_string();
		assert_eq!(off_id, hex(&offboard_deposit_id(&bytes)));
		// Replay of an older sequence or conflicting payload at the same sequence is refused, while a higher sequence succeeds.
		let off_sig2 = sign(&f.owner, &offboard_deposit_digest(&Chain::new(genesis), &owner_pk, &dep_id, &f.round.txid(), &[0], &[5; 32], 600, 2, std::slice::from_ref(&f.round)));
		let offboard2 = json!({"genesis_hash": genesis.to_string(), "record": hex(&bytes), "bases": bases,
			"offboard": {"round": f.round.txid().to_string(), "vouts": [0], "unlock_hash": hex(&[5; 32]), "slack_seconds": 600,
				"seq": 2, "signature": hex(off_sig2.as_ref())}});
		assert_eq!(w.tower_deposit(&offboard2).unwrap()["deposit"].as_str(), Some(off_id.as_str()));
		assert!(w.tower_deposit(&offboard).unwrap_err().to_string().contains("stale_deposit"), "replay of seq 1 after seq 2 refused");
		// Conflicting payload at the same sequence is refused.
		let conflict_sig2 = sign(&f.owner, &offboard_deposit_digest(&Chain::new(genesis), &owner_pk, &dep_id, &f.round.txid(), &[0], &[6; 32], 600, 2, std::slice::from_ref(&f.round)));
		let conflict2 = json!({"genesis_hash": genesis.to_string(), "record": hex(&bytes), "bases": bases,
			"offboard": {"round": f.round.txid().to_string(), "vouts": [0], "unlock_hash": hex(&[6; 32]), "slack_seconds": 600,
				"seq": 2, "signature": hex(conflict_sig2.as_ref())}});
		assert!(w.tower_deposit(&conflict2).unwrap_err().to_string().contains("stale_deposit"), "conflicting seq 2 refused");
		// Re-submitting exact seq 2 is idempotent.
		assert_eq!(w.tower_deposit(&offboard2).unwrap()["deposit"].as_str(), Some(off_id.as_str()));
		// Wrong-key signature and mutated bases are both refused.
		let wrong_sig = sign(&f.operator, &offboard_deposit_digest(&Chain::new(genesis), &owner_pk, &dep_id, &f.round.txid(), &[0], &[5; 32], 600, 3, std::slice::from_ref(&f.round)));
		let wrong_key_dep = json!({"genesis_hash": genesis.to_string(), "record": hex(&bytes), "bases": bases,
			"offboard": {"round": f.round.txid().to_string(), "vouts": [0], "unlock_hash": hex(&[5; 32]), "slack_seconds": 600,
				"seq": 3, "signature": hex(wrong_sig.as_ref())}});
		assert!(w.tower_deposit(&wrong_key_dep).unwrap_err().to_string().contains("bad_signature"), "wrong-key offboard deposit refused");
		let mut other_tx = f.round.clone();
		other_tx.lock_time = elements::LockTime::from_consensus(1);
		let swapped_bases = json!([hex(&elements::encode::serialize(&f.round)), hex(&elements::encode::serialize(&other_tx))]);
		let mut swapped_dep = offboard2.clone();
		swapped_dep["bases"] = swapped_bases;
		assert!(w.tower_deposit(&swapped_dep).unwrap_err().to_string().contains("bad_signature"), "mutated bases refused");
		let off_before = (w.store.tower_get(&off_id).unwrap().unwrap().record, w.store.tower_lock(&off_id).unwrap().unwrap());

		// The same record, plain: taken under its own id, beside the other.
		let plain = json!({"genesis_hash": genesis.to_string(), "record": hex(&bytes), "bases": bases});
		let plain_id = w.tower_deposit(&plain).unwrap()["deposit"].as_str().unwrap().to_string();
		assert_eq!(plain_id, hex(&deposit_id(&bytes)));
		assert_ne!(plain_id, off_id);
		// The coin again, its authorisations signed for another time: a third.
		let CoinRecord::Leaf { record, preimage, auths } = f.record.clone() else { panic!("a leaf") };
		let valid = record.validate(&f.round, &WalletPolicy::new(Chain::new(genesis), f.operator.x_only_public_key().0,
			MedianTime::from_consensus(1_800_000_000).unwrap()), &f.owner.x_only_public_key().0, &[1; 32]).unwrap();
		let later = MedianTime::from_consensus(auths[0].1.to_consensus_u32() + 60).unwrap();
		let again = CoinRecord::Leaf { record, preimage, auths: NewValid::Tree(valid).sign_auths(&f.owner, later) }.to_bytes().unwrap();
		let again_id = w.tower_deposit(&json!({"genesis_hash": genesis.to_string(), "record": hex(&again), "bases": bases})).unwrap()
			["deposit"].as_str().unwrap().to_string();
		// The same deposit again changes nothing.
		w.tower_deposit(&plain).unwrap();

		assert_eq!(w.store.tower_count().unwrap(), 3);
		let owner = f.owner.x_only_public_key().0.to_string();
		for id in [&off_id, &plain_id, &again_id] {
			assert_eq!(w.store.tower_get(id).unwrap().expect("every deposit is held").owner, owner);
		}
		assert_eq!((w.store.tower_get(&off_id).unwrap().unwrap().record, w.store.tower_lock(&off_id).unwrap().unwrap()), off_before);
		assert!(w.store.tower_lock(&plain_id).unwrap().is_none() && w.store.tower_lock(&again_id).unwrap().is_none());

		// A withdrawal removes the deposit it names and no other.
		let key = f.owner.x_only_public_key().0;
		let sig = sign(&f.owner, &withdraw_digest(&Chain::new(genesis), &key, &unhex32(&plain_id).unwrap()));
		w.tower_withdraw(&json!({"deposit": plain_id, "owner": owner, "signature": hex(sig.as_ref())})).unwrap();
		assert!(w.store.tower_get(&plain_id).unwrap().is_none());
		assert!(w.store.tower_get(&off_id).unwrap().is_some() && w.store.tower_get(&again_id).unwrap().is_some());
	}

	/// The store keeps the kinds of deposit apart: a plain one never writes
	/// over a lock's or an offboard's row, and a lock's is written only over
	/// the same lock's, of the same key and record.
	#[test]
	fn the_store_writes_no_deposit_over_one_of_another_kind_or_key() {
		let s = super::super::store::Store::open_connection(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
		s.tower_put_lock("aa", "payee", "leaf", b"record", "[]", "hash", "{\"role\":\"payee\"}").unwrap();
		// A plain deposit under the lock's id, or under its owner key.
		s.tower_put("aa", "someone", "other", b"another", "[1]").unwrap();
		s.tower_put("bb", "payee", "leaf", b"record", "[]").unwrap();
		let row = s.tower_get("aa").unwrap().unwrap();
		assert_eq!((row.owner.as_str(), row.leaf_id.as_str(), row.record.as_slice(), row.bases.as_str()), ("payee", "leaf", &b"record"[..], "[]"));
		assert_eq!(s.tower_lock("aa").unwrap().as_deref(), Some("{\"role\":\"payee\"}"));
		assert_eq!(s.tower_count().unwrap(), 2);
		// The same lock again replaces its own terms and bases.
		s.tower_put_lock("aa", "payee", "leaf", b"record", "[2]", "hash", "{\"role\":\"payee\",\"n\":2}").unwrap();
		assert_eq!(s.tower_get("aa").unwrap().unwrap().bases, "[2]");
		assert_eq!(s.tower_lock("aa").unwrap().as_deref(), Some("{\"role\":\"payee\",\"n\":2}"));
		// Another key, another record, or a plain deposit's id: refused, and
		// what is held stays.
		for (id, owner, record) in [("aa", "payer", &b"record"[..]), ("aa", "payee", &b"another"[..]), ("bb", "payee", &b"record"[..])] {
			let e = s.tower_put_lock(id, owner, "leaf", record, "[3]", "hash", "{}").unwrap_err().to_string();
			assert!(e.contains("is not replaced"), "{}", e);
		}
		assert_eq!(s.tower_get("aa").unwrap().unwrap().bases, "[2]");
		assert_eq!(s.tower_lock("aa").unwrap().as_deref(), Some("{\"role\":\"payee\",\"n\":2}"));
		assert!(s.tower_lock("bb").unwrap().is_none());
		assert_eq!(s.tower_get("bb").unwrap().unwrap().bases, "[]");
	}

	/// Deep reorg deeper than SCAN_BACK (marker at 200, fork at 50, trigger at
	/// 80 on the replacing branch, tip at 210): the watchtower rewinds to the
	/// fork point, opens the sealed deposit, and advances SCANNED_META to 210.
	#[test]
	fn tower_open_rewinds_past_scan_back_to_fork_point() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 50, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[50].1.block_hash();
		let branch_a = build_branch(51, 200, fork_hash, 1, None);
		let tip_a = branch_a.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.add_chain(common, true);
			st.replace_from(50, branch_a);
		}
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("200:{}", tip_a).as_str()));

		// Reorg from fork 50 to branch B (tip 210), trigger mined at 80 (< 200 - SCAN_BACK).
		let branch_b = build_branch(51, 210, fork_hash, 2, Some((80, trigger_out)));
		let tip_b = branch_b.last().unwrap().1.block_hash();
		state.lock().unwrap().replace_from(50, branch_b);
		super::super::chain::gap();
		w.chain.new_command();

		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1, "sealed deposit must open on deep reorg: {:?}", opened);
		assert_eq!(opened[0]["deposit"], dep_id);
		assert_eq!(opened[0]["state"], "held");
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("210:{}", tip_b).as_str()));
	}

	/// Deep reorg when the node evicted orphaned headers (`getblockheader`
	/// returns -5): the watchtower falls back to its saved scanned-hash locator
	/// and still opens the sealed deposit at height 80.
	#[test]
	fn tower_open_recovers_via_locator_when_orphaned_headers_evicted() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 50, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[50].1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.add_chain(common, true);
		}
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		// Deposit at height 50, then scan forward to 200 on branch A so the
		// locator records anchors spanning 50..=200.
		w.tower_deposit(&deposit_body).unwrap();
		let branch_a = build_branch(51, 200, fork_hash, 1, None);
		state.lock().unwrap().replace_from(50, branch_a);
		super::super::chain::gap();
		w.chain.new_command();
		assert!(w.tower_open().unwrap().is_empty());

		// Node reorgs from fork 50 to branch B (tip 210, trigger at 80) and
		// drops all orphaned headers.
		let branch_b = build_branch(51, 210, fork_hash, 2, Some((80, trigger_out)));
		let tip_b = branch_b.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.replace_from(50, branch_b);
			st.drop_orphan_headers = true;
		}
		super::super::chain::gap();
		w.chain.new_command();

		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1, "sealed deposit must open via locator fallback: {:?}", opened);
		assert_eq!(opened[0]["state"], "held");
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("210:{}", tip_b).as_str()));
	}

	/// Reorg to a shorter chain (marker at 200, fork at 50, trigger at 70, new
	/// tip at 90): the watchtower rewinds past tip 90 to fork 50 and opens the
	/// sealed deposit.
	#[test]
	fn tower_open_handles_reorg_to_shorter_chain() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 50, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[50].1.block_hash();
		let branch_a = build_branch(51, 200, fork_hash, 1, None);
		{
			let mut st = state.lock().unwrap();
			st.add_chain(common, true);
			st.replace_from(50, branch_a);
		}
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();

		// Shorter replacing branch: tip at 90, trigger at 70.
		let branch_b = build_branch(51, 90, fork_hash, 2, Some((70, trigger_out)));
		let tip_b = branch_b.last().unwrap().1.block_hash();
		state.lock().unwrap().replace_from(50, branch_b);
		super::super::chain::gap();
		w.chain.new_command();

		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1, "sealed deposit must open on shorter replacing chain: {:?}", opened);
		assert_eq!(opened[0]["state"], "held");
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("90:{}", tip_b).as_str()));
	}

	/// Happy path (`same == true`): zero `getblockheader` calls and only blocks
	/// `h + 1..=tip.height` are scanned.
	#[test]
	fn tower_open_happy_path_skips_getblockheader_and_scans_only_new_blocks() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 50, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let tip50 = common[50].1.block_hash();
		state.lock().unwrap().add_chain(common, true);
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, _, _) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();

		let more = build_branch(51, 55, tip50, 0, None);
		let tip55 = more.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.replace_from(50, more);
			st.counts.clear();
			st.scanned_heights.clear();
			st.events.clear();
		}
		super::super::chain::gap();
		w.chain.new_command();

		assert!(w.tower_open().unwrap().is_empty());
		let st = state.lock().unwrap();
		assert_eq!(st.counts.get("getblockheader").copied().unwrap_or(0), 0, "happy path must never call getblockheader");
		assert_eq!(st.scanned_heights, vec![51, 52, 53, 54, 55], "scans only h + 1..=tip.height");
		let last_getblock = st.events.iter().rposition(|(m, h)| m == "getblock" && *h == Some(55))
			.expect("getblock at tip 55 must be recorded");
		assert!(st.events[last_getblock + 1..].iter().any(|(m, h)| m == "getblockhash" && *h == Some(55)),
			"getblockhash at tip.height (55) must be called post-scan; post-scan events: {:?}",
			&st.events[last_getblock + 1..]);
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("55:{}", tip55).as_str()));
	}

	/// Transient RPC error while walking headers in `fork_height`: propagates
	/// `Err(Error::Node(_))` and leaves `SCANNED_META` unchanged so the next
	/// pass retries cleanly.
	#[test]
	fn tower_open_propagates_transient_rpc_error_in_fork_height() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 50, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[50].1.block_hash();
		let branch_a = build_branch(51, 200, fork_hash, 1, None);
		let tip_a = branch_a.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.add_chain(common, true);
			st.replace_from(50, branch_a);
		}
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();
		let before = w.store.meta(SCANNED_META).unwrap();
		assert_eq!(before.as_deref(), Some(format!("200:{}", tip_a).as_str()));

		// Reorg to branch B while getblockheader returns a transient RPC error.
		let branch_b = build_branch(51, 210, fork_hash, 2, Some((80, trigger_out)));
		let tip_b = branch_b.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.replace_from(50, branch_b);
			st.header_transient_error = true;
		}
		super::super::chain::gap();
		w.chain.new_command();

		let err = w.tower_open().unwrap_err();
		assert!(matches!(err, Error::Node(_)), "expected Error::Node, got {:?}", err);
		assert_eq!(w.store.meta(SCANNED_META).unwrap(), before, "SCANNED_META must remain unchanged after error");
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "sealed");

		// Node recovers: next pass retries and opens the deposit.
		state.lock().unwrap().header_transient_error = false;
		super::super::chain::gap();
		w.chain.new_command();
		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("210:{}", tip_b).as_str()));
	}

	/// Malformed / cyclic `previousblockhash` (non-decreasing height):
	/// terminates cleanly without looping, falls back to the saved locator
	/// anchor rather than genesis or skipping blocks, and opens the sealed
	/// deposit.
	#[test]
	fn tower_open_terminates_on_cyclic_previousblockhash() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 50, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[50].1.block_hash();
		state.lock().unwrap().add_chain(common, true);
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		// Deposit at height 50, then scan forward to 200 on branch A so the
		// saved locator holds the anchor at height 50.
		w.tower_deposit(&deposit_body).unwrap();
		let branch_a = build_branch(51, 200, fork_hash, 1, None);
		state.lock().unwrap().replace_from(50, branch_a);
		super::super::chain::gap();
		w.chain.new_command();
		assert!(w.tower_open().unwrap().is_empty());

		let branch_b = build_branch(51, 210, fork_hash, 2, Some((80, trigger_out)));
		let tip_b = branch_b.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.replace_from(50, branch_b);
			st.cyclic_headers = true;
			st.scanned_heights.clear();
		}
		super::super::chain::gap();
		w.chain.new_command();

		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1, "must terminate on cyclic header and fall back cleanly: {:?}", opened);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("210:{}", tip_b).as_str()));
		let scanned = state.lock().unwrap().scanned_heights.clone();
		assert_eq!(scanned.first(), Some(&51), "must fall back to locator anchor 50 and start scanning at 51, not genesis or later: {:?}", scanned.first());
		assert_eq!(scanned.last(), Some(&210));
		assert_eq!(scanned.len(), 160);
	}

	/// Dynamic RPC: `fork_height` sees a stale off-chain header transiently
	/// report `confirmations: 1` while `getblockhash` is already on chain B.
	/// `tower_open` refuses to trust that false fork point, rewinds to the
	/// active locator anchor, and opens the trigger at B20.
	#[test]
	fn tower_open_rejects_stale_confirmations_one_and_opens_earlier_trigger() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 10, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[10].1.block_hash();
		state.lock().unwrap().add_chain(common, true);
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		// Deposit at height 10, then scan forward to 50 on branch A.
		w.tower_deposit(&deposit_body).unwrap();
		let branch_a = build_branch(11, 50, fork_hash, 1, None);
		let stale_a40 = branch_a[(40 - 11) as usize].1.block_hash();
		state.lock().unwrap().replace_from(10, branch_a);
		super::super::chain::gap();
		w.chain.new_command();
		assert!(w.tower_open().unwrap().is_empty());

		// Reorg to branch B (tip 60) with trigger at B20, while A40 lies with confirmations=1.
		let branch_b = build_branch(11, 60, fork_hash, 2, Some((20, trigger_out)));
		let tip_b = branch_b.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.replace_from(10, branch_b);
			st.stale_conf1_hashes.insert(stale_a40);
			st.scanned_heights.clear();
		}
		super::super::chain::gap();
		w.chain.new_command();

		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1, "must not skip B20 on stale confirmations=1: {:?}", opened);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("60:{}", tip_b).as_str()));
		assert_eq!(state.lock().unwrap().scanned_heights.first(), Some(&11));
	}

	/// Dynamic RPC: an empty scan (`from > tip.height`) whose anchor does NOT
	/// match `(tip.height, tip.hash)` (e.g. transient `getblockhash` flip at
	/// the tip height) must NOT commit `SCANNED_META`.
	#[test]
	fn tower_open_empty_scan_mismatch_does_not_commit_scanned_meta() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 20, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[20].1.block_hash();
		// Set SCANNED_META at 40:tip_a (height > tip 30 on branch B) and inject a
		// one-shot stale getblockhash(40) == tip_a while getblockhash(30) == tip_b.
		// Without checking `h <= tip.height` and `expected_anchor == Some((tip.height, tip.hash))`,
		// `from = 41 > tip.height` runs an empty scan and commits `30:tip_b`,
		// skipping B25 forever.
		let branch_a = build_branch(21, 40, fork_hash, 1, None);
		let tip_a = branch_a.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.add_chain(common, true);
			st.replace_from(20, branch_a);
		}
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();
		let before = w.store.meta(SCANNED_META).unwrap();
		assert_eq!(before.as_deref(), Some(format!("40:{}", tip_a).as_str()));

		// Switch to shorter branch B (tip 30, trigger at B25), with one-shot stale
		// getblockhash(40) == tip_a so `from = 41 > tip.height` if accepted.
		let branch_b = build_branch(21, 30, fork_hash, 2, Some((25, trigger_out)));
		let tip_b = branch_b.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.replace_from(20, branch_b);
			st.blockhash_once_override = Some((40, tip_a));
		}
		super::super::chain::gap();
		w.chain.new_command();

		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1, "must not accept stale h > tip empty scan and skip B25: {:?}", opened);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("30:{}", tip_b).as_str()));
	}

	/// Dynamic RPC: an empty scan (`from > tip.height`) at tip height whose
	/// anchor disagrees with `(tip.height, tip.hash)` (transient `getblockhash`
	/// returning an alternate hash at `tip.height`) must NOT commit `SCANNED_META`.
	#[test]
	fn tower_open_empty_scan_anchor_mismatch_at_tip_height_does_not_commit() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 20, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[20].1.block_hash();
		let branch_a = build_branch(21, 30, fork_hash, 1, None);
		let tip_a = branch_a.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.add_chain(common, true);
			st.replace_from(20, branch_a);
		}
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();
		let before = w.store.meta(SCANNED_META).unwrap();
		assert_eq!(before.as_deref(), Some(format!("30:{}", tip_a).as_str()));

		// Switch to branch B of the same height 30 (trigger at B25), with one-shot
		// stale getblockhash(30) == tip_a so `from = 31 > 30` with anchor `(30, tip_a) != (30, tip_b)`.
		let branch_b = build_branch(21, 30, fork_hash, 2, Some((25, trigger_out)));
		let tip_b = branch_b.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.replace_from(20, branch_b);
			st.blockhash_once_override = Some((30, tip_a));
		}
		super::super::chain::gap();
		w.chain.new_command();

		let opened = w.tower_open().unwrap();
		assert!(opened.is_empty(), "mismatched empty scan must open nothing");
		assert_eq!(w.store.meta(SCANNED_META).unwrap(), before, "empty scan with mismatched anchor must NOT advance SCANNED_META");
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "sealed");

		// Clean retry once branch B advances to 31 (dropping the transient view):
		// rewinds to fork 20 and opens B25.
		let b31 = build_branch(31, 31, tip_b, 2, None);
		let tip_b31 = b31[0].1.block_hash();
		state.lock().unwrap().replace_from(30, b31);
		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("31:{}", tip_b31).as_str()));
	}

	/// Dynamic RPC: after a one-shot stale `getblockhash` at height 30 causes
	/// `tower_open` to return empty without committing, retrying `tower_open`
	/// at the same stable height 30 (without mining block 31) misses the
	/// dropped view cache and opens B25 cleanly.
	#[test]
	fn tower_open_same_tip_retry_after_stale_getblockhash_opens_deposit() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 20, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[20].1.block_hash();
		let branch_a = build_branch(21, 30, fork_hash, 1, None);
		let tip_a = branch_a.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.add_chain(common, true);
			st.replace_from(20, branch_a);
		}
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();
		let before = w.store.meta(SCANNED_META).unwrap();
		assert_eq!(before.as_deref(), Some(format!("30:{}", tip_a).as_str()));

		// Switch to branch B of the same height 30 (trigger at B25), with one-shot
		// stale getblockhash(30) == tip_a.
		let branch_b = build_branch(21, 30, fork_hash, 2, Some((25, trigger_out)));
		let tip_b = branch_b.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.replace_from(20, branch_b);
			st.blockhash_once_override = Some((30, tip_a));
		}
		super::super::chain::gap();
		w.chain.new_command();

		let opened = w.tower_open().unwrap();
		assert!(opened.is_empty(), "mismatched empty scan must open nothing");
		assert_eq!(w.store.meta(SCANNED_META).unwrap(), before, "SCANNED_META must remain unchanged");
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "sealed");

		// Retry immediately at the SAME height 30 (no block 31 mined): drop_view
		// cleared the stale getblockhash(30) cache so B25 opens cleanly.
		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1, "same-tip retry must open B25 cleanly: {:?}", opened);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("30:{}", tip_b).as_str()));
	}

	/// Dynamic RPC: a reorg occurring during the first `getrawtransaction`
	/// inside `mempool_txs()` invalidates the pass so the sealed deposit stays
	/// `sealed` and `SCANNED_META` is unchanged; the next pass opens cleanly.
	#[test]
	fn tower_open_mempool_reorg_does_not_open_or_advance_then_retries_cleanly() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 10, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[10].1.block_hash();
		state.lock().unwrap().add_chain(common, true);
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();
		let before = w.store.meta(SCANNED_META).unwrap();
		assert_eq!(before.as_deref(), Some(format!("10:{}", fork_hash).as_str()));

		// Branch A (11..=25, trigger at A12) is scanned completely; during the
		// subsequent mempool_txs() getrawtransaction call, the node reorgs to
		// branch B (11..=25, trigger at B18).
		let branch_a = build_branch(11, 25, fork_hash, 1, Some((12, trigger_out.clone())));
		let branch_b = build_branch(11, 25, fork_hash, 2, Some((18, trigger_out)));
		let tip_b = branch_b.last().unwrap().1.block_hash();
		let mp_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn::default()],
			output: vec![elements::TxOut {
				asset: elements::confidential::Asset::Explicit(AssetId::from_slice(&[3; 32]).unwrap()),
				value: elements::confidential::Value::Explicit(500),
				nonce: elements::confidential::Nonce::Null,
				script_pubkey: Script::from(vec![0x6a, 1, 0xaa]),
				witness: Default::default(),
			}],
		};
		{
			let mut st = state.lock().unwrap();
			st.replace_from(10, branch_a);
			st.mempool.insert(mp_tx.txid(), mp_tx);
			st.reorg_on_getrawtransaction = Some((10, branch_b));
		}
		super::super::chain::gap();
		w.chain.new_command();

		let opened = w.tower_open().unwrap();
		assert!(opened.is_empty(), "mempool-phase reorg must not open sealed deposit: {:?}", opened);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "sealed");
		assert_eq!(w.store.meta(SCANNED_META).unwrap(), before, "SCANNED_META must remain unchanged");

		// Next pass scans branch B cleanly and opens B18.
		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1, "clean retry on branch B must open deposit: {:?}", opened);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("25:{}", tip_b).as_str()));
	}

	/// Dynamic RPC: a mid-scan reorg switching the active chain halfway through
	/// `getblock` calls must neither open a sealed deposit from an orphaned
	/// block nor advance `SCANNED_META` (defeating `Memo::view`'s 1s cache);
	/// the next clean pass on the new chain opens the deposit.
	#[test]
	fn tower_open_mid_scan_reorg_does_not_open_or_advance_then_retries_cleanly() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 10, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[10].1.block_hash();
		state.lock().unwrap().add_chain(common, true);
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();
		let before = w.store.meta(SCANNED_META).unwrap();
		assert_eq!(before.as_deref(), Some(format!("10:{}", fork_hash).as_str()));

		// Advance to branch A (11..=25) with trigger at A12, and arm a mid-scan
		// switch to branch B (11..=25, trigger at B18) when getblock reads A15.
		let branch_a = build_branch(11, 25, fork_hash, 1, Some((12, trigger_out.clone())));
		let branch_b = build_branch(11, 25, fork_hash, 2, Some((18, trigger_out)));
		let tip_b = branch_b.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.replace_from(10, branch_a);
			st.reorg_on_getblock = Some((15, 10, branch_b));
		}
		super::super::chain::gap();
		w.chain.new_command();

		// First pass: mid-scan reorg invalidates the scan; deposit stays sealed
		// and SCANNED_META stays at 10:fork_hash.
		let opened = w.tower_open().unwrap();
		assert!(opened.is_empty(), "mid-scan reorg must not open sealed deposit: {:?}", opened);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "sealed", "deposit must remain sealed after mid-scan reorg");
		assert_eq!(w.store.meta(SCANNED_META).unwrap(), before, "SCANNED_META must remain unchanged after mid-scan reorg");

		// Second pass (no manual gap needed; tower_open refreshes tip itself):
		// scans branch B cleanly, opens deposit at B18, advances SCANNED_META.
		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1, "clean retry on branch B must open deposit: {:?}", opened);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("25:{}", tip_b).as_str()));
	}

	/// Reorg commits prune orphaned branch entries (`>= from` and `> tip.height`)
	/// from `SCANNED_LOCATOR_META`.
	#[test]
	fn tower_open_prunes_orphaned_locator_entries_on_reorg() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 50, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[50].1.block_hash();
		state.lock().unwrap().add_chain(common, true);
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, _, _) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();

		// Scan forward to 100 on branch A so locator records branch A heights 51..=100.
		let branch_a = build_branch(51, 100, fork_hash, 1, None);
		let orphan_hashes: BTreeSet<String> = branch_a.iter().map(|(_, b)| b.block_hash().to_string()).collect();
		state.lock().unwrap().replace_from(50, branch_a);
		assert!(w.tower_open().unwrap().is_empty());

		// Reorg to shorter branch B (51..=70) and verify all orphaned branch A
		// locator entries are pruned and every remaining entry is on active B.
		let branch_b = build_branch(51, 70, fork_hash, 2, None);
		state.lock().unwrap().replace_from(50, branch_b);
		assert!(w.tower_open().unwrap().is_empty());
		let loc = w.scanned_locator().unwrap();
		assert!(!loc.is_empty());
		let active = state.lock().unwrap().active.clone();
		for (lh, lhash) in &loc {
			assert!(*lh <= 70, "locator entry {} exceeds tip 70", lh);
			assert!(!orphan_hashes.contains(lhash), "orphaned branch A entry at {} was not pruned", lh);
			assert_eq!(active[*lh as usize].to_string(), *lhash, "locator entry at {} must match active branch B", lh);
		}
	}

	/// Corrupt JSON in `SCANNED_LOCATOR_META` returns `Err(Error::Store(_))`
	/// rather than silently defaulting to an empty locator.
	#[test]
	fn tower_open_errors_on_corrupt_scanned_locator_json() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 10, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		state.lock().unwrap().add_chain(common, true);
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, _, _) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();
		w.store.set_meta(SCANNED_LOCATOR_META, "{not-valid-json").unwrap();
		let err = w.tower_open().unwrap_err();
		assert!(matches!(err, Error::Store(_)), "expected Error::Store on corrupt locator JSON, got {:?}", err);
	}

	/// Unparseable `SCANNED_META` is treated as a mismatch without panicking
	/// and falls back safely.
	#[test]
	fn tower_open_handles_unparseable_scanned_meta() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 20, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[20].1.block_hash();
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let rest = build_branch(21, 30, fork_hash, 0, Some((25, trigger_out)));
		let tip30 = rest.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.add_chain(common, true);
			st.replace_from(20, rest);
		}
		let url = mock_reorg_node(state.clone());
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();
		w.store.set_meta(SCANNED_META, "not-a-height:not-a-hash").unwrap();
		w.store.delete_meta(SCANNED_LOCATOR_META).unwrap();

		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("30:{}", tip30).as_str()));
	}

	/// `compact_locator` stays bounded to `LOCATOR_MAX`, keeps the newest
	/// `LOCATOR_DENSE` heights densely, and preserves the earliest anchor.
	#[test]
	fn compact_locator_is_bounded_and_preserves_recent_and_earliest() {
		let mut loc = vec![];
		for h in 50..=10_050u64 {
			loc.push((h, format!("{:064x}", h)));
			if h % 500 == 0 || h == 10_050 {
				loc = compact_locator(loc);
				assert!(loc.len() <= LOCATOR_MAX, "locator exceeded bound: {}", loc.len());
			}
		}
		assert!(loc.len() <= LOCATOR_MAX);
		assert_eq!(loc[0].0, 10_050);
		for i in 0..LOCATOR_DENSE {
			assert_eq!(loc[i].0, 10_050 - i as u64);
		}
		assert_eq!(loc.last().unwrap().0, 50, "earliest anchor preserved");
		assert!(loc.windows(2).all(|w| w[0].0 > w[1].0), "strictly descending");
	}

	/// A recoverable non-busy/`-28` RPC error during `tower_open` (such as
	/// `-32603` on `getblock`, which `Memo::view` caches) must drop the view on
	/// `Err` exit so an immediate retry at the same tip fetches fresh data,
	/// opens the sealed deposit, and advances `SCANNED_META`.
	#[test]
	fn tower_open_recoverable_block_error_drops_view_and_succeeds_on_same_tip_retry() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 10, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let fork_hash = common[10].1.block_hash();
		state.lock().unwrap().add_chain(common, true);
		let url = mock_reorg_node(state.clone());
		let (op, deposit_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&deposit_body).unwrap();
		let before = w.store.meta(SCANNED_META).unwrap();
		assert_eq!(before.as_deref(), Some(format!("10:{}", fork_hash).as_str()));

		// Advance chain to height 25 with trigger at height 18, and arm a
		// one-shot non-busy RPC error (-32603) on getblock at height 15.
		let branch = build_branch(11, 25, fork_hash, 1, Some((18, trigger_out)));
		let tip25 = branch.last().unwrap().1.block_hash();
		{
			let mut st = state.lock().unwrap();
			st.replace_from(10, branch);
			st.getblock_once_error = Some((15, -32603, "Internal block read error"));
		}
		super::super::chain::gap();
		w.chain.new_command();

		let err = w.tower_open().unwrap_err();
		assert!(matches!(err, Error::Node(_)), "expected Error::Node on -32603 getblock, got {:?}", err);
		assert_eq!(w.store.meta(SCANNED_META).unwrap(), before, "SCANNED_META must remain unchanged after error");
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "sealed");

		// Immediate retry at the SAME tip (no new block mined): drop_view must
		// have evicted the cached -32603 error so the scan succeeds and opens
		// the deposit.
		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1, "same-tip retry must open deposit cleanly: {:?}", opened);
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");
		assert_eq!(w.store.meta(SCANNED_META).unwrap().as_deref(), Some(format!("25:{}", tip25).as_str()));
	}

	/// A channel leaf of a tree of four, its holder the wallet of
	/// [`TEST_MNEMONIC`]: the coin row it keeps, the coin's record, the round
	/// that pays its batch, its channel, and the operator's key.
	struct ChannelFixture {
		row: super::super::store::CoinRow,
		record: CoinRecord,
		round: Transaction,
		policy: arca_covenant::ChannelPolicy,
		owner: elements::secp256k1_zkp::Keypair,
		operator: elements::secp256k1_zkp::Keypair,
	}

	fn channel_fixture(genesis: elements::BlockHash) -> ChannelFixture {
		channel_fixture_of(genesis, [0x31; 32], 0)
	}

	/// [`channel_fixture`], its leaf under owner nonce `nonce`, and its round
	/// carrying an output of `pad` bytes more when `pad` is not 0.
	fn channel_fixture_of(genesis: elements::BlockHash, nonce: [u8; 32], pad: usize) -> ChannelFixture {
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		let secp = Secp256k1::new();
		let operator = Keypair::from_seckey_slice(&secp, &[201; 32]).unwrap();
		let op = operator.x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let owner_kp = keys.leaf(&nonce).unwrap();
		let owner = owner_kp.x_only_public_key().0;
		let chain = Chain::new(genesis);
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let issuance_in = elements::TxIn {
			previous_output: OutPoint::new(elements::Txid::from_byte_array([0x45; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x13; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w = RelativeTime::from_seconds_ceil(36 * 3600).unwrap();
		let expiry = 1_800_000_000 + 28 * 86_400;
		let schedule = ClockSchedule::new(token, op, w, vec![MedianTime::from_consensus(expiry).unwrap()]).unwrap();
		let preimage = [0x56u8; 32];
		let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
		let leaves: Vec<LeafSpec> = (0..4u8).map(|i| LeafSpec {
			claim: None,
			template: if i == 0 { arca_covenant::Template::Channel1 } else { arca_covenant::Template::Vtxo1 },
			owner: if i == 0 { owner } else { Keypair::from_seckey_slice(&secp, &[i + 30; 32]).unwrap().x_only_public_key().0 },
			value: 1_000_000,
			owner_nonce: if i == 0 { nonce } else { [i + 1; 32] },
			operator_nonce: [i + 111; 32],
			exit_delay: w,
			unlock_hash: if i == 0 { unlock_hash } else { [i + 70; 32] },
			htlc: None,
			order: None,
			landing: None,
			channel: (i == 0).then_some(arca_covenant::Channel { capacity: 400_000, window: w }),
		}).collect();
		let params = TreeParams { asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false, radix: 4,
			reserve: ReserveRule::Fixed { node: 1, entry: 1 }, min_leaf: 1000 };
		let tree = Tree::build(params, &leaves).unwrap();
		let leaf_record = tree.record(0);
		let mut round = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![issuance_in],
			output: vec![
				tree.batch_output().txout(),
				elements::TxOut {
					asset: confidential::Asset::Explicit(token),
					value: confidential::Value::Explicit(1),
					nonce: confidential::Nonce::Null,
					script_pubkey: schedule.clock0_script_pubkey(),
					witness: Default::default(),
				},
			],
		};
		if pad > 0 {
			round.output.push(arca_covenant::ExplicitOutput::new(asset, 1, Script::from(vec![0x6a; pad])).txout());
		}
		let valid_leaf = leaf_record.validate(&round, &WalletPolicy::new(chain, op, now), &owner, &nonce).unwrap();
		let auth_t = MedianTime::from_consensus(expiry - DEPOSIT_LEAD).unwrap();
		let auths = NewValid::Tree(valid_leaf.clone()).sign_auths(&owner_kp, auth_t);
		let policy = leaf_record.leaf().channel_policy().unwrap();
		// The holder keeps it with authorisations good now; its deposit
		// carries them signed again for an hour before the batch's expiry.
		let held = CoinRecord::Leaf { record: leaf_record.clone(), preimage,
			auths: NewValid::Tree(valid_leaf.clone()).sign_auths(&owner_kp, MedianTime::from_consensus(1_800_000_000 - 3_600).unwrap()) };
		let record = CoinRecord::Leaf { record: leaf_record, preimage, auths };
		let row = super::super::store::CoinRow {
			leaf_id: valid_leaf.leaf_id.to_string(), owner_nonce: nonce, kind: "leaf".into(), asset: asset.to_string(), value: 1_000_000,
			record: held.to_bytes().unwrap(), salt: policy.salt, state: "live".into(), note: String::new(), expiry,
			bases: vec![round.txid().to_string()], spent_by: None,
		};
		ChannelFixture { row, record, round, policy, owner: owner_kp, operator }
	}

	/// The channel's states 1 to `n`, the owner paying 10,000 in each (100
	/// past 50 of them), each signed by `owner` and `operator`, as the wallet
	/// keeps them.
	fn signed_states(f: &ChannelFixture, n: u64) -> Vec<(arca_covenant::State, String, String)> {
		let mut s = f.policy.opening();
		let pay = if n > 50 { 100 } else { 10_000 };
		(1..=n).map(|_| {
			s = s.pay(pay, 0).unwrap();
			let d = f.policy.state_message(&s).unwrap().digest;
			(s, hex(sign(&f.owner, &d).as_ref()), hex(sign(&f.operator, &d).as_ref()))
		}).collect()
	}

	/// What a wallet keeps of a channel ([`super::super::channel`]): its
	/// `states` and a note of `credit`, the operator's.
	fn kept_channel(f: &ChannelFixture, states: &[(arca_covenant::State, String, String)], credit: u64) -> String {
		let sj = |s: &arca_covenant::State| json!({"number": s.number.to_string(), "owner": s.owner.to_string(),
			"operator": s.operator.to_string(), "folded": s.folded.to_string()});
		json!({"states": states.iter().map(|(s, o, p)| json!({"state": sj(s), "owner_sig": o, "operator_sig": p})).collect::<Vec<_>>(),
			"credit": credit.to_string(), "credit_sig": hex(sign(&f.operator, &f.policy.note_message(credit).unwrap().digest).as_ref()),
			"pending": null, "refused": []}).to_string()
	}

	/// A wallet holding the channel coin of `f`, its channel as `kept`.
	fn channel_holder(url: &str, genesis: elements::BlockHash, f: &ChannelFixture, kept: &str) -> Wallet {
		let w = tower_wallet(url, genesis, f.operator.x_only_public_key().0);
		w.store.put_nonce(&f.row.owner_nonce, &f.owner.x_only_public_key().0.serialize(), "leaf").unwrap();
		w.store.use_nonce(&f.row.owner_nonce, &f.row.leaf_id).unwrap();
		w.store.put_coin(&f.row).unwrap();
		w.store.put_channel(&f.row.leaf_id, kept).unwrap();
		w
	}

	/// What a channel's deposit carries: every state both sides signed,
	/// oldest first, both signatures of the latest and the latest note, made
	/// of the latest number and the note's credit; a watchtower checks them
	/// against the coin's channel and refuses one whose latest signatures,
	/// note, numbers or balances do not hold. A channel with no state past
	/// its opening and no credit has nothing to deposit.
	#[test]
	fn a_channels_deposit_carries_its_states_and_note_and_is_checked() {
		let _serial = super::super::chain::gap_serial();
		let (url, genesis) = {
			let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
			let common = build_branch(0, 10, elements::BlockHash::all_zeros(), 0, None);
			let genesis = common[0].1.block_hash();
			state.lock().unwrap().add_chain(common, true);
			(mock_reorg_node(state), genesis)
		};
		let f = channel_fixture(genesis);
		let states = signed_states(&f, 3);
		let h = channel_holder(&url, genesis, &f, &kept_channel(&f, &states, 5_000));
		let (policy, part, made) = h.channel_deposit_part(&f.row).unwrap().expect("a channel with states");
		assert_eq!((policy, made), (f.policy, (3, 5_000)));
		assert_eq!(part["states"], json!([["1", "590000", "410000", "0"], ["2", "580000", "420000", "0"], ["3", "570000", "430000", "0"]]));
		let c = tower_channel_of(&f.policy, &part).unwrap();
		assert_eq!(c.states.iter().map(|s| s.number).collect::<Vec<_>>(), vec![1, 2, 3]);
		assert_eq!(c.latest.0, states[2].0);
		assert_eq!(c.note.map(|n| n.0), Some(5_000));
		assert_eq!(c.state(&f.policy, 0), Some(f.policy.opening()));
		assert_eq!(c.state(&f.policy, 2), Some(states[1].0));

		let refused = |why: &str, v: Value| assert!(tower_channel_of(&f.policy, &v).is_err(), "{}: {}", why, v);
		let mut v = part.clone();
		v["operator_sig"] = json!(states[1].2);
		refused("the latest under another state's signature", v);
		let mut v = part.clone();
		v["owner_sig"] = Value::Null;
		refused("the latest without the owner's signature", v);
		let mut v = part.clone();
		v["states"] = json!([part["states"][1], part["states"][0], part["states"][2]]);
		refused("numbers out of order", v);
		let mut v = part.clone();
		v["states"][0][1] = json!("1");
		refused("balances that do not add up", v);
		let mut v = part.clone();
		v["note"]["signature"] = json!(states[0].2);
		refused("a note the operator did not sign", v);
		refused("nothing to answer", json!({"states": [], "note": null}));
		let many: Vec<Value> = (1..=CHANNEL_DEPOSIT_STATES as u64 + 1).map(|n| json!([n.to_string(), "600000", "400000", "0"])).collect();
		let mut v = part.clone();
		v["states"] = json!(many);
		refused("more states than a deposit carries", v);

		// A note alone is claimed against the opening.
		let h2 = channel_holder(&url, genesis, &f, &kept_channel(&f, &[], 7_000));
		let (_, part, made) = h2.channel_deposit_part(&f.row).unwrap().unwrap();
		assert_eq!(made, (0, 7_000));
		let c = tower_channel_of(&f.policy, &part).unwrap();
		assert_eq!((c.latest.0, c.latest.1.is_none(), c.note.map(|n| n.0)), (f.policy.opening(), true, Some(7_000)));
		// No state and no credit: nothing to deposit.
		let h3 = channel_holder(&url, genesis, &f, &json!({"states": [], "credit": "0", "credit_sig": null}).to_string());
		assert!(h3.channel_deposit_part(&f.row).unwrap().is_none());
	}

	/// A channel's deposit, sealed, opens only once the channel's leaf is on
	/// the chain (its own output, the opening state's), and the watchtower
	/// keeps its states and note beside the coin, checked; one whose latest
	/// signatures do not check opens as invalid. A watchtower says it takes
	/// channel deposits.
	#[test]
	fn a_channels_deposit_opens_by_its_leaf_and_is_kept_beside_the_coin() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 10, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		let tip = common[10].1.block_hash();
		state.lock().unwrap().add_chain(common, true);
		let url = mock_reorg_node(state.clone());
		let f = channel_fixture(genesis);
		let states = signed_states(&f, 3);
		let h = channel_holder(&url, genesis, &f, &kept_channel(&f, &states, 5_000));
		let (_, part, _) = h.channel_deposit_part(&f.row).unwrap().unwrap();
		let bases = [f.round.clone()];
		let (sealed, id) = h.seal_channel(&f.row, &f.policy, &f.record, &bases, &part).unwrap();
		let mut bad = part.clone();
		bad["operator_sig"] = json!(states[0].2);
		let (bad_sealed, bad_id) = h.seal_channel(&f.row, &f.policy, &f.record, &bases, &bad).unwrap();
		let text = sealed.to_string();
		assert!(!text.contains("570000") && !text.contains(&f.row.leaf_id), "nothing of the channel in the clear");

		let mut t = tower_wallet(&url, genesis, f.operator.x_only_public_key().0);
		assert_eq!(t.tower_info().unwrap()["channels"], json!(1));
		for s in [&sealed, &bad_sealed] {
			let a = t.tower_deposit(&json!({"genesis_hash": genesis.to_string(), "sealed": s})).unwrap();
			assert_eq!(a["state"], "sealed");
		}
		// Blocks with outputs of other scripts open nothing.
		let other = elements::TxOut {
			asset: elements::confidential::Asset::Explicit(AssetId::from_slice(&[8; 32]).unwrap()),
			value: elements::confidential::Value::Explicit(1), nonce: elements::confidential::Nonce::Null,
			script_pubkey: elements::Script::from(vec![0x51]), witness: Default::default(),
		};
		state.lock().unwrap().replace_from(10, build_branch(11, 14, tip, 1, Some((12, other))));
		super::super::chain::gap();
		t.chain.new_command();
		assert!(t.tower_open().unwrap().is_empty(), "nothing opens it but its leaf");
		let tip14 = state.lock().unwrap().active.last().copied().unwrap();
		// The leaf on the chain: its own output opens it.
		let leaf = elements::TxOut {
			asset: elements::confidential::Asset::Explicit(AssetId::from_slice(&[8; 32]).unwrap()),
			value: elements::confidential::Value::Explicit(1_000_000), nonce: elements::confidential::Nonce::Null,
			script_pubkey: f.policy.script_pubkey(&f.policy.opening()), witness: Default::default(),
		};
		state.lock().unwrap().replace_from(14, build_branch(15, 20, tip14, 1, Some((16, leaf))));
		super::super::chain::gap();
		t.chain.new_command();
		let opened = t.tower_open().unwrap();
		assert_eq!(opened.len(), 2, "{:?}", opened);
		let row = t.store.tower_get(&hex(&id)).unwrap().unwrap();
		assert_eq!((row.state.as_str(), row.leaf_id.as_str()), ("held", f.row.leaf_id.as_str()));
		assert!(row.note.contains("its channel's leaf"), "{}", row.note);
		let kept: Value = serde_json::from_str(&t.store.tower_lock(&hex(&id)).unwrap().unwrap()).unwrap();
		assert_eq!(kept["channel"], part);
		let bad_row = t.store.tower_get(&hex(&bad_id)).unwrap().unwrap();
		assert_eq!(bad_row.state, "invalid", "{}", bad_row.note);
		assert!(bad_row.note.contains("do not verify"), "{}", bad_row.note);
		let listed = t.tower_deposits().unwrap();
		let mine = listed.as_array().unwrap().iter().find(|d| d["deposit"] == json!(hex(&id))).unwrap();
		assert_eq!(mine["channel"], json!({"states": 3, "latest": "3", "credit": "5000"}));
	}

	/// A chain a test moves block by block, for a watchtower or a holder that
	/// follows a channel on it: its blocks from height 0, each with its median
	/// time and whether the committee certified it, and a mempool that takes
	/// what is broadcast to it (`sent` keeps all of it, in order). A block
	/// certified, and every block after one that is, is final (the anchor
	/// depth is none); one not certified with none certified after it is in
	/// the chain, not final.
	#[derive(Default)]
	pub(crate) struct Moved {
		blocks: Vec<(sequentia_ext::Block, u32, bool)>,
		mempool: Vec<Transaction>,
		sent: Vec<Transaction>,
		fee_asset: Option<AssetId>,
	}

	impl Moved {
		fn new(fee_asset: AssetId) -> Moved {
			let mut m = Moved { fee_asset: Some(fee_asset), ..Default::default() };
			m.mine(vec![], 1_800_000_000, true);
			m
		}

		fn genesis(&self) -> elements::BlockHash {
			self.blocks[0].0.block_hash()
		}

		fn tip_time(&self) -> u32 {
			self.blocks.last().expect("a genesis").1
		}

		/// A block of `txs` on the tip, at median time `time`; what it holds
		/// leaves the mempool. Its height.
		fn mine(&mut self, txs: Vec<Transaction>, time: u32, certified: bool) -> u64 {
			let height = self.blocks.len() as u64;
			let prev = self.blocks.last().map_or(elements::BlockHash::all_zeros(), |b| b.0.block_hash());
			// A first transaction of its own, so that no two blocks are alike.
			let mut txdata = vec![Transaction { version: 2, lock_time: elements::LockTime::from_consensus(height as u32),
				input: vec![elements::TxIn::default()], output: vec![] }];
			txdata.extend(txs);
			self.mempool.retain(|t| !txdata.iter().any(|b| b.txid() == t.txid()));
			let mut level: Vec<[u8; 32]> = txdata.iter().map(|t| t.txid().to_byte_array()).collect();
			while level.len() > 1 {
				if level.len() % 2 == 1 {
					level.push(*level.last().unwrap());
				}
				level = level.chunks(2).map(|p| elements::hashes::sha256d::Hash::hash(&[p[0], p[1]].concat()).to_byte_array()).collect();
			}
			let header = sequentia_ext::BlockHeader {
				version: 0x20000000, prev_blockhash: prev, merkle_root: elements::TxMerkleNode::from_byte_array(level[0]), time,
				height: height as u32, ext: Default::default(), bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())), pos_witness: None,
			};
			let mut blk = sequentia_ext::Block { header, txdata };
			super::super::chain::commit_block_witnesses(&mut blk);
			self.blocks.push((blk, time, certified));
			height
		}

		/// The mempool, mined into a block.
		fn mine_mempool(&mut self, time: u32, certified: bool) -> u64 {
			let txs = std::mem::take(&mut self.mempool);
			self.mine(txs, time, certified)
		}

		fn block_tx(&self, txid: &Txid) -> Option<(usize, Transaction)> {
			self.blocks.iter().enumerate().find_map(|(h, b)| b.0.txdata.iter().find(|t| t.txid() == *txid).map(|t| (h, t.clone())))
		}

		fn mempool_tx(&self, txid: &Txid) -> Option<Transaction> {
			self.mempool.iter().find(|t| t.txid() == *txid).cloned()
		}

		fn spent(&self, op: &OutPoint, mempool: bool) -> bool {
			let spends = |t: &Transaction| t.input.iter().any(|i| i.previous_output == *op);
			self.blocks.iter().any(|b| b.0.txdata.iter().any(spends)) || (mempool && self.mempool.iter().any(spends))
		}

		fn answer(&mut self, call: &Value) -> Value {
			let (id, method, params) = (call["id"].clone(), call["method"].as_str().unwrap_or(""), &call["params"]);
			let err = |code: i64, message: &str| json!({"id": id, "result": null, "error": {"code": code, "message": message}});
			let tip = self.blocks.len() - 1;
			let at = |hash: &str| self.blocks.iter().position(|b| b.0.block_hash().to_string() == hash);
			let result = match method {
				"getblockchaininfo" => json!({"chain": "elementsregtest", "blocks": tip, "headers": tip,
					"bestblockhash": self.blocks[tip].0.block_hash().to_string(), "mediantime": self.blocks[tip].1, "initialblockdownload": false}),
				"getblockhash" => match self.blocks.get(params[0].as_u64().unwrap_or(u64::MAX) as usize) {
					Some(b) => json!(b.0.block_hash().to_string()),
					None => return err(-8, "Block height out of range"),
				},
				"getblockheader" => {
					let Some(h) = at(params[0].as_str().unwrap_or("")) else { return err(-5, "Block not found") };
					let (b, time, certified) = &self.blocks[h];
					if params.get(1) == Some(&json!(false)) {
						json!(hex(&elements::encode::serialize(&b.header)))
					} else {
						let mut v = json!({"hash": b.block_hash().to_string(), "confirmations": tip - h + 1, "height": h, "mediantime": time,
							"poscertified": certified});
						if h > 0 {
							v["previousblockhash"] = json!(b.header.prev_blockhash.to_string());
						}
						v
					}
				},
				"getblock" => match at(params[0].as_str().unwrap_or("")) {
					Some(h) => json!(hex(&elements::encode::serialize(&self.blocks[h].0))),
					None => return err(-5, "Block not found"),
				},
				"getrawtransaction" => {
					let txid = Txid::from_str(params[0].as_str().unwrap_or("")).ok();
					let verbose = params.get(1) == Some(&json!(true));
					match (txid.and_then(|t| self.block_tx(&t)), txid.and_then(|t| self.mempool_tx(&t))) {
						(Some((h, t)), _) if verbose => json!({"txid": t.txid().to_string(), "hex": hex(&elements::encode::serialize(&t)),
							"blockhash": self.blocks[h].0.block_hash().to_string(), "confirmations": tip - h + 1}),
						(None, Some(t)) if verbose => json!({"txid": t.txid().to_string(), "hex": hex(&elements::encode::serialize(&t))}),
						(Some((_, t)), _) | (None, Some(t)) => json!(hex(&elements::encode::serialize(&t))),
						(None, None) => return err(-5, "No such mempool or blockchain transaction"),
					}
				},
				"getrawmempool" => json!(self.mempool.iter().map(|t| t.txid().to_string()).collect::<Vec<_>>()),
				"getmempoolentry" => match Txid::from_str(params[0].as_str().unwrap_or("")).ok().and_then(|t| self.mempool_tx(&t)) {
					Some(_) => json!({"fees": {"base": 0}}),
					None => return err(-5, "Transaction not in mempool"),
				},
				"gettxout" => {
					let op = OutPoint::new(Txid::from_str(params[0].as_str().unwrap_or("")).unwrap_or(Txid::all_zeros()),
						params[1].as_u64().unwrap_or(0) as u32);
					let mempool = params.get(2).and_then(Value::as_bool).unwrap_or(true);
					let made = self.block_tx(&op.txid).map(|(_, t)| t).or_else(|| self.mempool_tx(&op.txid).filter(|_| mempool));
					match made.filter(|t| (op.vout as usize) < t.output.len()) {
						Some(_) if !self.spent(&op, mempool) => json!({"value": 1}),
						_ => Value::Null,
					}
				},
				"scantxoutset" => {
					let wanted: Vec<String> = params[1].as_array().into_iter().flatten().filter_map(|d| d.as_str()
						.and_then(|d| d.strip_prefix("raw(")).and_then(|d| d.strip_suffix(')')).map(str::to_string)).collect();
					let mut unspents = vec![];
					for (h, b) in self.blocks.iter().enumerate() {
						for t in &b.0.txdata {
							for (i, o) in t.output.iter().enumerate() {
								let spk = hex(o.script_pubkey.as_bytes());
								let op = OutPoint::new(t.txid(), i as u32);
								if wanted.contains(&spk) && !self.spent(&op, false) {
									unspents.push(json!({"txid": t.txid().to_string(), "vout": i, "scriptPubKey": spk, "height": h}));
								}
							}
						}
					}
					json!({"success": true, "bestblock": self.blocks[tip].0.block_hash().to_string(), "unspents": unspents})
				},
				"sendrawtransaction" => {
					let raw = unhex(params[0].as_str().unwrap_or("")).unwrap_or_default();
					let Ok(t) = elements::encode::deserialize::<Transaction>(&raw) else { return err(-22, "TX decode failed") };
					if self.block_tx(&t.txid()).is_some() {
						return err(-27, "Transaction already in block chain");
					}
					if self.mempool_tx(&t.txid()).is_none() {
						self.mempool.push(t.clone());
						self.sent.push(t.clone());
					}
					json!(t.txid().to_string())
				},
				"testmempoolaccept" => json!([{"allowed": true}]),
				"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
				"getmempoolinfo" => json!({"minrelaytxfee": 0.00001, "mempoolminfee": 0.00001}),
				"getfeeexchangerates" => json!({self.fee_asset.map(|a| a.to_string()).unwrap_or_default(): 100_000_000u64}),
				"decodescript" => json!({"address": "ert1qmovedtestaddress"}),
				"dumpassetlabels" => json!({}),
				"getsupervisedassets" => json!([]),
				_ => return err(-32601, "Method not found"),
			};
			json!({"id": id, "result": result, "error": null})
		}
	}

	/// A node on a local port answering from `moved`.
	fn moved_node(moved: std::sync::Arc<std::sync::Mutex<Moved>>) -> String {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut length = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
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
				let mut m = moved.lock().unwrap();
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(|c| m.answer(c)).collect()),
					call => m.answer(call),
				}.to_string();
				drop(m);
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		url
	}

	/// What a test watchtower was sent, and whether it takes deposits now.
	#[derive(Default)]
	struct TowerLog {
		take: bool,
		deposits: Vec<Value>,
		withdrawals: Vec<Value>,
	}

	/// A watchtower on a local port that takes channel deposits for
	/// `operator` on the chain of `genesis`: a deposit only while its log
	/// says it takes them (it cannot answer one otherwise), every withdrawal;
	/// each kept in its log.
	fn mock_channel_tower(genesis: elements::BlockHash, operator: XOnlyPublicKey) -> (String, std::sync::Arc<std::sync::Mutex<TowerLog>>) {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		let log: std::sync::Arc<std::sync::Mutex<TowerLog>> = Default::default();
		let kept = log.clone();
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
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
				let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let mut l = kept.lock().unwrap();
				let (status, out) = match path.rsplit('/').next().unwrap_or("") {
					"info" => (200, json!({"watchtower": true, "genesis_hash": genesis.to_string(), "operator": operator.to_string(),
						"sealed": 1, "offboards": 1, "channels": 1})),
					"deposit" if l.take => {
						l.deposits.push(body);
						(200, json!({"deposit": "taken", "state": "sealed"}))
					},
					"deposit" => (503, json!({"error": {"code": "unavailable", "message": "the watchtower cannot take it now"}})),
					"withdraw" => {
						l.withdrawals.push(body.clone());
						(200, json!({"deposit": body["deposit"], "withdrawn": true}))
					},
					c => (422, json!({"error": {"code": "malformed", "message": format!("malformed: no call {}", c)}})),
				};
				drop(l);
				let out = out.to_string();
				let _ = write!(stream, "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, out.len(), out);
			}
		});
		(url, log)
	}

	/// The channel of `f` brought on the chain of `moved`: its round and a fee
	/// coin of 100,000 for watchtower `t` in one block, the leaf in the next.
	/// The leaf's output.
	fn channel_on_chain(f: &ChannelFixture, moved: &std::sync::Arc<std::sync::Mutex<Moved>>, t: &Wallet) -> OutPoint {
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let coin = t.tower_coin(&f.record, std::slice::from_ref(&f.round)).unwrap();
		let fee_coin = Transaction { version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: OutPoint::new(Txid::from_byte_array([0x99; 32]), 0), ..Default::default() }],
			output: vec![arca_covenant::ExplicitOutput::new(asset, 100_000,
				super::super::keys::p2wpkh(&t.keys.onchain(super::super::keys::RECEIVE, 0).unwrap())).txout()] };
		let leaf = Transaction { version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: OutPoint::new(f.round.txid(), 0), ..Default::default() }],
			output: vec![coin.output().txout()] };
		let mut m = moved.lock().unwrap();
		let t0 = m.tip_time();
		m.mine(vec![f.round.clone(), fee_coin], t0 + 600, true);
		m.mine(vec![leaf.clone()], t0 + 1_200, true);
		OutPoint::new(leaf.txid(), 0)
	}

	/// The deposit of the channel of `f`, its states `states` and a note of
	/// `credit`, held by watchtower `t` as one opened from its seal is.
	fn hold_channel(t: &Wallet, url: &str, f: &ChannelFixture, states: &[(arca_covenant::State, String, String)], credit: u64) -> String {
		let genesis = t.genesis.genesis_hash();
		let h = channel_holder(url, genesis, f, &kept_channel(f, states, credit));
		let (_, part, _) = h.channel_deposit_part(&f.row).unwrap().unwrap();
		let id = hex(&[0x5a; 32]);
		t.store.tower_put_lock(&id, &f.owner.x_only_public_key().0.to_string(), &f.row.leaf_id, &f.record.to_bytes().unwrap(),
			&json!([hex(&elements::encode::serialize(&f.round))]).to_string(), "", &json!({"channel": part}).to_string()).unwrap();
		id
	}

	/// A fee coin of no one's, for a transaction a test publishes as the
	/// operator would.
	fn foreign_fee(b: u8) -> arca_covenant::spend::FeeSource {
		arca_covenant::spend::FeeSource::Coin { outpoint: OutPoint::new(Txid::from_byte_array([b; 32]), 0),
			coin: arca_covenant::ExplicitOutput::new(AssetId::from_slice(&[8; 32]).unwrap(), 10_000, Script::from(vec![0x51])).txout(),
			fee: 500, change: Script::from(vec![0x51]) }
	}

	/// The update of the channel of `f` from `from` at `at` to `to`, signed
	/// by both, as anyone holding them publishes it.
	fn update_of(f: &ChannelFixture, at: OutPoint, from: &arca_covenant::State, to: &arca_covenant::State, fee: u8) -> Transaction {
		let d = f.policy.state_message(to).unwrap().digest;
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		f.policy.update_tx(at, asset, from, to, &sign(&f.operator, &d), &sign(&f.owner, &d), &foreign_fee(fee)).unwrap().tx
	}

	/// One pass of watchtower `t`, the chain read afresh: what it did of its
	/// one deposit `id`, and the deposit then.
	fn pass_on(t: &mut Wallet, id: &str) -> (Value, super::super::store::TowerRow) {
		t.chain.drop_view();
		let acted = t.tower_pass().unwrap()["acted"].clone();
		let line = acted.as_array().unwrap().iter().find(|a| a["deposit"] == json!(id)).cloned().unwrap_or(Value::Null);
		(line, t.store.tower_get(id).unwrap().unwrap())
	}

	/// A watchtower holding a channel's deposit follows it on the chain: an
	/// older state published in a block is answered by the latest; the latest
	/// settled once its exit delay has run from its block; the note's credit
	/// claimed from the settle's credit output. Each step pays its fee from
	/// the watchtower's coin, charged to the deposit, and nothing is built on
	/// a spend still in the mempool: the pass waits for its block. The deposit
	/// ends only once the settle and the claim are final: a claim in a block
	/// not final leaves it watched.
	#[test]
	fn a_watchtower_answers_an_older_state_settles_and_claims_and_ends_once_final() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let url = moved_node(moved.clone());
		let genesis = moved.lock().unwrap().genesis();
		let f = channel_fixture(genesis);
		let mut t = tower_wallet(&url, genesis, f.operator.x_only_public_key().0);
		let leaf_at = channel_on_chain(&f, &moved, &t);
		let states = signed_states(&f, 3);
		let id = hold_channel(&t, &url, &f, &states, 5_000);
		let (s1, s3) = (states[0].0, states[2].0);
		let delay = f.policy.exit_delay.seconds() as u32;

		// The operator publishes state 1 over the opening, in a block.
		let upd1 = update_of(&f, leaf_at, &f.policy.opening(), &s1, 0x71);
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![upd1.clone()], t0 + 600, true);
		}
		let (line, row) = pass_on(&mut t, &id);
		let ours = moved.lock().unwrap().sent.clone();
		assert_eq!(ours.len(), 1, "{}", line);
		assert!(ours[0].input.iter().any(|i| i.previous_output == OutPoint::new(upd1.txid(), 0)), "state 3 over state 1");
		assert_eq!(ours[0].output[0].script_pubkey, f.policy.script_pubkey(&s3));
		assert_eq!(row.state, "brought");
		assert!(row.note.contains("state 3 published over state 1"), "{}", row.note);
		let charged = t.tower_coin_fees(&row).unwrap();
		assert!(charged > 0, "its fee coin charged to the deposit: {}", row.txs);

		// Its update in the mempool: waited for, nothing built on it.
		let (_, row) = pass_on(&mut t, &id);
		assert_eq!(moved.lock().unwrap().sent.len(), 1);
		assert!(row.note.contains("in no block yet"), "{}", row.note);
		assert_eq!(t.tower_coin_fees(&row).unwrap(), charged);

		// In a block: the settle waits the exit delay from it, then goes out.
		let t_upd = {
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine_mempool(t0 + 600, true);
			m.tip_time()
		};
		let (_, row) = pass_on(&mut t, &id);
		assert!(row.note.contains("waits the exit delay"), "{}", row.note);
		assert_eq!(moved.lock().unwrap().sent.len(), 1);
		moved.lock().unwrap().mine(vec![], t_upd + delay + 600, true);
		let (_, row) = pass_on(&mut t, &id);
		let settle = moved.lock().unwrap().sent.last().cloned().unwrap();
		assert_eq!(moved.lock().unwrap().sent.len(), 2, "{}", row.note);
		assert!(row.note.contains("the settle of state 3"), "{}", row.note);
		assert!(settle.output.iter().any(|o| o.script_pubkey == f.policy.credit_taproot(&s3).script_pubkey()));

		// The settle in a block: the credit claimed from its credit output.
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine_mempool(t0 + 600, true);
		}
		let (_, row) = pass_on(&mut t, &id);
		let claim = moved.lock().unwrap().sent.last().cloned().unwrap();
		assert_eq!(moved.lock().unwrap().sent.len(), 3, "{}", row.note);
		assert!(row.note.contains("the claim of the credit of 5000 from state 3"), "{}", row.note);
		let credit_out = OutPoint::new(settle.txid(), settle.output.iter().position(|o| o.script_pubkey
			== f.policy.credit_taproot(&s3).script_pubkey()).unwrap() as u32);
		assert!(claim.input.iter().any(|i| i.previous_output == credit_out));
		assert_eq!(claim.output[0].script_pubkey, arca_covenant::channel::owner_script_pubkey(&f.policy.owner), "to the owner's key");

		// The claim in the mempool, then in a block not final: watched.
		let (_, row) = pass_on(&mut t, &id);
		assert_eq!((row.state.as_str(), moved.lock().unwrap().sent.len()), ("brought", 3), "{}", row.note);
		let h = {
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine_mempool(t0 + 600, false)
		};
		let (_, row) = pass_on(&mut t, &id);
		assert_eq!(row.state, "brought", "a claim in a block not final ends nothing: {}", row.note);
		assert!(row.note.contains("not final yet"), "{}", row.note);
		// Final: the deposit ends, and passes leave it.
		moved.lock().unwrap().blocks[h as usize].2 = true;
		let (_, row) = pass_on(&mut t, &id);
		assert_eq!(row.state, "ended", "{}", row.note);
		assert_eq!(moved.lock().unwrap().sent.len(), 3);
		let (line, _) = pass_on(&mut t, &id);
		assert_eq!(line, Value::Null, "an ended deposit is not looked at again");
	}

	/// A credit output a claim of an older note spent in part is followed to
	/// the rest that claim returned to its script: the watchtower claims what
	/// its own note gives past the older one from there, at once, the older
	/// claim in a block not final yet; and the deposit ends only once each
	/// claim is final. A claim in the mempool is waited for.
	#[test]
	fn a_watchtower_claims_the_credit_a_partial_claim_left() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let url = moved_node(moved.clone());
		let genesis = moved.lock().unwrap().genesis();
		let f = channel_fixture(genesis);
		let mut t = tower_wallet(&url, genesis, f.operator.x_only_public_key().0);
		let leaf_at = channel_on_chain(&f, &moved, &t);
		let states = signed_states(&f, 3);
		let id = hold_channel(&t, &url, &f, &states, 5_000);
		let s3 = states[2].0;
		let delay = f.policy.exit_delay.seconds() as u32;
		let credit_spk = f.policy.credit_taproot(&s3).script_pubkey();

		// State 3 published and settled; a claim of a note of 2,000 takes
		// part of its credit and returns the rest to the credit's script.
		let upd = update_of(&f, leaf_at, &f.policy.opening(), &s3, 0x74);
		let settle = f.policy.settle_tx(OutPoint::new(upd.txid(), 0), asset, &s3, &foreign_fee(0x75)).unwrap().tx;
		let j = settle.output.iter().position(|o| o.script_pubkey == credit_spk).unwrap();
		let value = settle.output[j].value.explicit().unwrap();
		let older = sign(&f.operator, &f.policy.note_message(2_000).unwrap().digest);
		let claim1 = f.policy.claim_tx(OutPoint::new(settle.txid(), j as u32), asset, &s3, value, 2_000, &older, &foreign_fee(0x76))
			.unwrap().tx;
		assert_eq!((&claim1.output[1].script_pubkey, claim1.output[1].value.explicit()), (&credit_spk, Some(value - 2_000)));
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![upd], t0 + 600, true);
			m.mine(vec![settle], t0 + 1_200 + delay, true);
			m.mempool.push(claim1.clone());
		}
		let (_, row) = pass_on(&mut t, &id);
		assert_eq!(row.state, "brought");
		assert!(row.note.contains("in no block yet"), "{}", row.note);
		assert!(moved.lock().unwrap().sent.is_empty(), "nothing built on a claim in the mempool");

		// In a block not final: the rest it left claimed at once.
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine_mempool(t0 + 600, false);
		}
		let (_, row) = pass_on(&mut t, &id);
		let sent = moved.lock().unwrap().sent.clone();
		assert_eq!((row.state.as_str(), sent.len()), ("brought", 1), "{}", row.note);
		assert!(row.note.contains("the claim of the credit of 5000 from state 3"), "{}", row.note);
		let claim2 = &sent[0];
		assert_eq!(claim2.input[0].previous_output, OutPoint::new(claim1.txid(), 1), "from the rest the older claim left");
		assert_eq!(claim2.output[0].script_pubkey, arca_covenant::channel::owner_script_pubkey(&f.policy.owner));
		assert_eq!(claim2.output[0].value.explicit(), Some(3_000), "the note's 5,000 less the 2,000 claimed before");
		assert_eq!((&claim2.output[1].script_pubkey, claim2.output[1].value.explicit()), (&credit_spk, Some(value - 5_000)));

		// Both in blocks not final: watched, nothing more claimed.
		let h = {
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine_mempool(t0 + 600, false)
		};
		let (_, row) = pass_on(&mut t, &id);
		assert_eq!(row.state, "brought", "{}", row.note);
		assert!(row.note.contains("not final yet"), "{}", row.note);
		assert_eq!(moved.lock().unwrap().sent.len(), 1);
		// Final: the deposit ends.
		moved.lock().unwrap().blocks[h as usize].2 = true;
		let (_, row) = pass_on(&mut t, &id);
		assert_eq!(row.state, "ended", "{}", row.note);
		assert_eq!(moved.lock().unwrap().sent.len(), 1);
	}

	/// A holder of the channel of [`channel_fixture`] on a chain of its own,
	/// its store having read it whole, with a note of `credit`: the channel's
	/// leaf on the chain, moved to state 1 (both sides' signatures, the owner
	/// paying `pay`) when `pay` is given, and settled once the exit delay ran,
	/// with the outputs `beside` makes of the fixture and the settled state
	/// put in the settle from its output 2 on (anyone publishes a settle, and
	/// may add outputs of their own). The chain, the fixture, the holder, the
	/// settle and the state it settled.
	fn channel_settled(credit: u64, pay: Option<u64>, beside: &dyn Fn(&ChannelFixture, &arca_covenant::State) -> Vec<elements::TxOut>)
		-> (std::sync::Arc<std::sync::Mutex<Moved>>, ChannelFixture, Wallet, Transaction, arca_covenant::State)
	{
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let url = moved_node(moved.clone());
		let genesis = moved.lock().unwrap().genesis();
		let f = channel_fixture(genesis);
		let opening = f.policy.opening();
		let states: Vec<_> = pay.into_iter().map(|a| {
			let s = opening.pay(a, 0).unwrap();
			let d = f.policy.state_message(&s).unwrap().digest;
			(s, hex(sign(&f.owner, &d).as_ref()), hex(sign(&f.operator, &d).as_ref()))
		}).collect();
		let mut kept: Value = serde_json::from_str(&kept_channel(&f, &states, credit)).unwrap();
		kept["backfilled"] = json!(true);
		let h = channel_holder(&url, genesis, &f, &kept.to_string());
		let leaf_at = channel_on_chain(&f, &moved, &h);
		assert!(h.hint_base(&f.round).unwrap(), "the round its coin rests on, kept as the wallet that took the coin keeps it");
		let (at, state) = match states.first() {
			Some((s, ..)) => {
				let update = update_of(&f, leaf_at, &opening, s, 0x83);
				let mut m = moved.lock().unwrap();
				let t0 = m.tip_time();
				m.mine(vec![update.clone()], t0 + 600, true);
				(OutPoint::new(update.txid(), 0), *s)
			},
			None => (leaf_at, opening),
		};
		let mut settle = f.policy.settle_tx(at, asset, &state, &foreign_fee(0x81)).unwrap().tx;
		for (j, o) in beside(&f, &state).into_iter().enumerate() {
			settle.output.insert(2 + j, o);
		}
		let mut m = moved.lock().unwrap();
		let t0 = m.tip_time();
		m.mine(vec![settle.clone()], t0 + 600 + f.policy.exit_delay.seconds() as u32, true);
		drop(m);
		(moved, f, h, settle, state)
	}

	/// The first output of `tx` paying `spk`.
	fn paid_at(tx: &Transaction, spk: &Script) -> OutPoint {
		OutPoint::new(tx.txid(), tx.output.iter().position(|o| o.script_pubkey == *spk).expect("an output to the script") as u32)
	}

	/// A sweep of `from` by another store of the holder's keys, to an address
	/// of its own.
	fn sweep_of(from: Vec<OutPoint>) -> Transaction {
		Transaction { version: 2, lock_time: elements::LockTime::ZERO,
			input: from.into_iter().map(|o| elements::TxIn { previous_output: o, ..Default::default() }).collect(),
			output: vec![ExplicitOutput::new(AssetId::from_slice(&[8; 32]).unwrap(), 1_000, Script::from(vec![0x51])).txout()] }
	}

	/// The operator's spend of `at`, the credit output of the channel of `f`
	/// in `state`, holding `value`, past its window: its `provider` leaf, to
	/// a script of its own.
	fn taken_of(f: &ChannelFixture, state: &arca_covenant::State, at: OutPoint, value: u64) -> Transaction {
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let mut tx = Transaction { version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: at, ..Default::default() }],
			output: vec![ExplicitOutput::new(asset, value - 500, Script::from(vec![0x52])).txout(), elements::TxOut::new_fee(500, asset)] };
		tx.input[0].witness.script_witness = f.policy.credit_taproot(state).witness(&f.policy.provider_script(), vec![vec![0x5a; 64]]);
		tx
	}

	/// The mempool of `moved` mined into a block, `certified` (final) or not.
	fn next_block(moved: &std::sync::Arc<std::sync::Mutex<Moved>>, certified: bool) {
		let mut m = moved.lock().unwrap();
		let t0 = m.tip_time();
		m.mine_mempool(t0 + 600, certified);
	}

	/// A run of the exit of the channel of `f` by its holder `h`, the chain
	/// read afresh.
	fn exit_once(h: &mut Wallet, f: &ChannelFixture) -> Value {
		h.chain.drop_view();
		h.channel_exit(&f.row.leaf_id, None).unwrap()
	}

	/// The height of the output the settle `settle` spends: a channel's exit
	/// looks for the spends of its outputs from there.
	fn spent_height(moved: &std::sync::Arc<std::sync::Mutex<Moved>>, settle: &Transaction) -> u64 {
		moved.lock().unwrap().block_tx(&settle.input[0].previous_output.txid).unwrap().0 as u64
	}

	/// The holder of a channel closed on the chain by another store of its
	/// keys, a copy of it that read the note this store holds: that store
	/// settled the opening, claimed the credit and swept what the settle and
	/// the claim paid the owner's key, with spends this store did not make.
	/// This store's own exit finds nothing left to claim with its note and
	/// nothing at the owner's key to sweep: it waits while that sweep is in
	/// the mempool alone, and ends once it is in a block, the coin exited.
	/// Where the other store knew no note and swept the settle's owner output
	/// alone, the credit still to claim is claimed first and swept home, and
	/// the exit ends once that sweep of its own is in a block, the other
	/// store's sweep named beside it: never with a claim left.
	#[test]
	fn a_channels_exit_ends_once_another_store_of_its_keys_took_its_side_home() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		const CREDIT: u64 = 30_000;

		// The other store read the note: it claimed the credit, and swept the
		// owner's outputs of the settle and of its claim.
		let (moved, f, mut h, settle, opening) = channel_settled(CREDIT, None, &|_, _| vec![]);
		let owner_spk = arca_covenant::channel::owner_script_pubkey(&f.policy.owner);
		let credit_spk = f.policy.credit_taproot(&opening).script_pubkey();
		let credit_at = paid_at(&settle, &credit_spk);
		let note = sign(&f.operator, &f.policy.note_message(CREDIT).unwrap().digest);
		let claim = f.policy.claim_tx(credit_at, asset, &opening, opening.operator, CREDIT, &note, &foreign_fee(0x82)).unwrap().tx;
		let sweep = sweep_of(vec![paid_at(&settle, &owner_spk), paid_at(&claim, &owner_spk)]);
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![claim.clone()], t0 + 600, true);
			m.mempool.push(sweep.clone());
		}
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "sweeping", "the other store's sweep in the mempool alone: {}", e);
		assert_eq!(h.store.coin(&f.row.leaf_id).unwrap().unwrap().state, "exiting");
		assert!(moved.lock().unwrap().sent.is_empty(), "nothing to claim with its note, nothing of its own to sweep: {}", e);
		next_block(&moved, true);
		let e = exit_once(&mut h, &f);
		assert_eq!((&e["state"], &e["swept_by"]), (&json!("exited"), &json!([sweep.txid().to_string()])), "{}", e);
		let row = h.store.coin(&f.row.leaf_id).unwrap().unwrap();
		assert_eq!(row.state, "exited", "{}", row.note);
		assert!(row.note.contains(&sweep.txid().to_string()), "{}", row.note);
		assert!(moved.lock().unwrap().sent.is_empty(), "nothing broadcast by this store");

		// The other store knew no note: it swept the settle's owner output
		// alone. Its side is not taken as home while the settle's credit
		// output still pays this store's note; the credit is claimed, then
		// swept home by this store.
		let (moved, f, mut h, settle, _) = channel_settled(CREDIT, None, &|_, _| vec![]);
		let credit_at = paid_at(&settle, &credit_spk);
		let other = sweep_of(vec![paid_at(&settle, &owner_spk)]);
		moved.lock().unwrap().mempool.push(other.clone());
		next_block(&moved, true);
		let from = spent_height(&moved, &settle);
		h.chain.drop_view();
		let trail = h.credit_trail(&f.policy, &settle, &opening, asset, from).unwrap();
		assert!(matches!(h.side_swept(&f.policy, &opening, &trail, Some(CREDIT), from).unwrap(), Side::Waiting(_)),
			"a claim of its note is left");
		assert_eq!(h.side_swept(&f.policy, &opening, &trail, None, from).unwrap(),
			Side::Home(Swept { by: vec![other.txid()], lost: None }), "with no note to claim, the other store's sweep took its side home");
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "claiming", "{}", e);
		let mine = moved.lock().unwrap().sent.clone();
		assert_eq!(mine.len(), 1, "{}", e);
		assert!(mine[0].input.iter().any(|i| i.previous_output == credit_at), "the claim of the settle's credit output");
		assert_eq!((&mine[0].output[0].script_pubkey, mine[0].output[0].value.explicit()), (&owner_spk, Some(CREDIT)));
		assert_eq!(h.store.coin(&f.row.leaf_id).unwrap().unwrap().state, "exiting");
		next_block(&moved, true);
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "swept", "{}", e);
		let swept = moved.lock().unwrap().sent[1].clone();
		assert_eq!(swept.input[0].previous_output, paid_at(&mine[0], &owner_spk), "its claim's output swept home");
		assert_eq!(h.store.coin(&f.row.leaf_id).unwrap().unwrap().state, "exiting", "its sweep in the mempool");
		next_block(&moved, true);
		let e = exit_once(&mut h, &f);
		assert_eq!((&e["state"], &e["swept_by"]), (&json!("exited"), &json!([other.txid().to_string()])),
			"on its own sweep, the other store's beside it: {}", e);
		let row = h.store.coin(&f.row.leaf_id).unwrap().unwrap();
		assert_eq!(row.state, "exited", "{}", row.note);
		assert!(row.note.contains("swept home, part of it by") && !row.note.contains(&swept.txid().to_string()), "{}", row.note);
	}

	/// A holder that swept the owner's output of its channel's settle, that
	/// sweep in a block, while another store of its keys claimed the credit
	/// with a note this store never read and swept the claim's output, that
	/// sweep in the mempool alone: its own sweep in a block does not end the
	/// exit. It waits, the coin exiting, and ends once the other sweep is in
	/// a block, that store's spend named beside its own.
	#[test]
	fn a_channels_exit_with_its_own_sweep_in_a_block_waits_for_another_stores_sweep() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		const CREDIT: u64 = 30_000;
		let (moved, f, mut h, settle, opening) = channel_settled(0, None, &|_, _| vec![]);
		let owner_spk = arca_covenant::channel::owner_script_pubkey(&f.policy.owner);
		let credit_spk = f.policy.credit_taproot(&opening).script_pubkey();
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "swept", "no note: the settle's owner output swept home at once: {}", e);
		let own = moved.lock().unwrap().sent[0].clone();
		assert_eq!(own.input.iter().map(|i| i.previous_output).collect::<Vec<_>>(), vec![paid_at(&settle, &owner_spk)]);
		next_block(&moved, true);

		let note = sign(&f.operator, &f.policy.note_message(CREDIT).unwrap().digest);
		let claim = f.policy.claim_tx(paid_at(&settle, &credit_spk), asset, &opening, opening.operator, CREDIT, &note, &foreign_fee(0x82))
			.unwrap().tx;
		let other = sweep_of(vec![paid_at(&claim, &owner_spk)]);
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![claim.clone()], t0 + 600, true);
			m.mempool.push(other.clone());
		}
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "sweeping", "its own sweep in a block, the other store's in the mempool alone: {}", e);
		assert!(e["next"].as_str().is_some_and(|n| n.contains(&other.txid().to_string())), "{}", e);
		assert_eq!(h.store.coin(&f.row.leaf_id).unwrap().unwrap().state, "exiting");
		assert_eq!(moved.lock().unwrap().sent.len(), 1, "nothing more broadcast: {}", e);

		next_block(&moved, true);
		let e = exit_once(&mut h, &f);
		assert_eq!((&e["state"], &e["swept_by"]), (&json!("exited"), &json!([other.txid().to_string()])), "{}", e);
		let row = h.store.coin(&f.row.leaf_id).unwrap().unwrap();
		assert_eq!(row.state, "exited", "{}", row.note);
		assert!(row.note.contains("swept home, part of it by") && row.note.contains(&other.txid().to_string()), "{}", row.note);
		assert!(!row.note.contains(&own.txid().to_string()), "its own sweep is not said as another's: {}", row.note);
	}

	/// The operator takes a channel's credit output past its window (its
	/// `provider` leaf) while the note the holder keeps still claims from it.
	/// That spend in the mempool, or in a block not final, is waited for:
	/// the coin stays exiting and nothing is built, and a reorganization that
	/// undoes it leaves the credit claimed at once. Final, the credit is
	/// lost, and said so: a channel whose settle paid the owner's key nothing
	/// is `lost`, never exited with its side swept home; one whose owner's
	/// output was swept home is exited, the credit the operator took named
	/// beside, and not as swept home.
	#[test]
	fn a_channels_credit_the_operator_took_past_its_window_is_waited_on_until_final_and_said_lost() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		const CREDIT: u64 = 30_000;

		// State 1: the owner's whole side paid to the operator, so the settle
		// pays the credit output alone, at output 0.
		let (moved, f, mut h, settle, state) = channel_settled(CREDIT, Some(600_000), &|_, _| vec![]);
		let owner_spk = arca_covenant::channel::owner_script_pubkey(&f.policy.owner);
		assert_eq!((state.number, state.owner), (1, 0), "{:?}", state);
		let credit_at = OutPoint::new(settle.txid(), 0);
		assert_eq!(settle.output[0].script_pubkey, f.policy.credit_taproot(&state).script_pubkey());
		let taken = taken_of(&f, &state, credit_at, state.operator);
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![taken.clone()], t0 + 600, false);
		}
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "sweeping", "{}", e);
		assert!(e["next"].as_str().is_some_and(|n| n.contains(&taken.txid().to_string()) && n.contains("not final")), "{}", e);
		assert_eq!(h.store.coin(&f.row.leaf_id).unwrap().unwrap().state, "exiting");
		assert!(moved.lock().unwrap().sent.is_empty(), "{}", e);
		// Its block undone: the credit output unspent again, and claimed.
		moved.lock().unwrap().blocks.pop();
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "claiming", "{}", e);
		let sent = moved.lock().unwrap().sent.clone();
		assert_eq!(sent.len(), 1, "{}", e);
		assert!(sent[0].input.iter().any(|i| i.previous_output == credit_at), "the claim of the settle's credit output");
		assert_eq!((&sent[0].output[0].script_pubkey, sent[0].output[0].value.explicit()), (&owner_spk, Some(CREDIT)));
		assert_eq!(h.store.coin(&f.row.leaf_id).unwrap().unwrap().state, "exiting");

		// Taken by a spend in the mempool, then final: lost.
		let (moved, f, mut h, settle, state) = channel_settled(CREDIT, Some(600_000), &|_, _| vec![]);
		let taken = taken_of(&f, &state, OutPoint::new(settle.txid(), 0), state.operator);
		moved.lock().unwrap().mempool.push(taken.clone());
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "claiming", "its block waited for: {}", e);
		assert!(e["next"].as_str().is_some_and(|n| n.contains(&taken.txid().to_string())), "{}", e);
		assert!(moved.lock().unwrap().sent.is_empty(), "nothing built over a spend in the mempool: {}", e);
		next_block(&moved, true);
		let from = spent_height(&moved, &settle);
		h.chain.drop_view();
		let trail = h.credit_trail(&f.policy, &settle, &state, asset, from).unwrap();
		assert_eq!(trail, CreditTrail { owner: vec![], claims: vec![],
			end: CreditEnd::Taken { at: OutPoint::new(settle.txid(), 0), value: state.operator, by: taken.txid(), fin: true } });
		assert_eq!(h.side_swept(&f.policy, &state, &trail, Some(CREDIT), from).unwrap(),
			Side::Home(Swept { by: vec![], lost: Some((CREDIT, taken.txid())) }));
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "lost", "{}", e);
		assert_eq!(e["credit_lost"], json!({"amount": CREDIT.to_string(), "taken_by": taken.txid().to_string()}), "{}", e);
		let row = h.store.coin(&f.row.leaf_id).unwrap().unwrap();
		assert_eq!(row.state, "lost", "{}", row.note);
		assert!(row.note.contains(&taken.txid().to_string()) && !row.note.contains("swept home"), "{}", row.note);
		assert!(!h.store.can_revive_lost_coin(&row).unwrap(), "its round standing does not make it live again");
		assert!(moved.lock().unwrap().sent.is_empty());

		// The opening settled: its owner's output swept home by another store,
		// the credit taken, final: exited, the credit named lost beside.
		let (moved, f, mut h, settle, opening) = channel_settled(CREDIT, None, &|_, _| vec![]);
		let credit_spk = f.policy.credit_taproot(&opening).script_pubkey();
		let other = sweep_of(vec![paid_at(&settle, &owner_spk)]);
		let taken = taken_of(&f, &opening, paid_at(&settle, &credit_spk), opening.operator);
		moved.lock().unwrap().mempool.extend([other.clone(), taken.clone()]);
		next_block(&moved, true);
		let e = exit_once(&mut h, &f);
		assert_eq!((&e["state"], &e["swept_by"]), (&json!("exited"), &json!([other.txid().to_string()])), "{}", e);
		assert_eq!(e["credit_lost"], json!({"amount": CREDIT.to_string(), "taken_by": taken.txid().to_string()}), "{}", e);
		let row = h.store.coin(&f.row.leaf_id).unwrap().unwrap();
		assert_eq!(row.state, "exited", "{}", row.note);
		assert!(!row.note.contains("its side") && row.note.contains(&taken.txid().to_string()), "{}", row.note);
		assert!(moved.lock().unwrap().sent.is_empty());
	}

	/// A settle published with outputs of another asset beside the channel's,
	/// one to the credit's script at output 2 and one to the owner's key
	/// (anyone publishes a settle, and its script fixes its first outputs
	/// alone): the credit is claimed from the output the covenant fixes, the
	/// owner's outputs in the channel's asset alone are swept, and the exit
	/// ends; the outputs beside are neither claimed, nor swept, nor waited
	/// for.
	#[test]
	fn a_settle_with_outputs_of_another_asset_beside_its_own_holds_no_exit_up() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let stranger = AssetId::from_slice(&[9; 32]).unwrap();
		const CREDIT: u64 = 30_000;
		let (moved, f, mut h, settle, opening) = channel_settled(CREDIT, None, &|f, s| vec![
			ExplicitOutput::new(stranger, 5_000, f.policy.credit_taproot(s).script_pubkey()).txout(),
			ExplicitOutput::new(stranger, 7_000, arca_covenant::channel::owner_script_pubkey(&f.policy.owner)).txout(),
		]);
		let owner_spk = arca_covenant::channel::owner_script_pubkey(&f.policy.owner);
		let credit_spk = f.policy.credit_taproot(&opening).script_pubkey();
		assert_eq!((&settle.output[2].script_pubkey, settle.output[2].asset.explicit()), (&credit_spk, Some(stranger)));
		let (owner_at, credit_at) = (OutPoint::new(settle.txid(), 0), OutPoint::new(settle.txid(), 1));
		let from = spent_height(&moved, &settle);
		h.chain.drop_view();
		assert_eq!(h.credit_trail(&f.policy, &settle, &opening, asset, from).unwrap(), CreditTrail {
			owner: vec![(owner_at, settle.output[0].clone())], claims: vec![], end: CreditEnd::Open { at: credit_at, value: opening.operator } });

		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "claiming", "{}", e);
		let claim = moved.lock().unwrap().sent[0].clone();
		assert!(claim.input.iter().any(|i| i.previous_output == credit_at), "the claim of the credit output at 1: {:?}", claim.input);
		assert!(!claim.input.iter().any(|i| i.previous_output.txid == settle.txid() && i.previous_output.vout >= 2));
		next_block(&moved, true);
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "swept", "{}", e);
		let sweep = moved.lock().unwrap().sent[1].clone();
		let mut from_outputs: Vec<OutPoint> = sweep.input.iter().map(|i| i.previous_output).collect();
		from_outputs.sort_by_key(|o| (o.txid, o.vout));
		let mut want = vec![owner_at, paid_at(&claim, &owner_spk)];
		want.sort_by_key(|o| (o.txid, o.vout));
		assert_eq!(from_outputs, want, "the owner's outputs in the channel's asset, and nothing of the other asset");
		assert!(sweep.output.iter().all(|o| o.asset.explicit() == Some(asset)), "one asset swept");
		next_block(&moved, true);
		let e = exit_once(&mut h, &f);
		assert_eq!((&e["state"], &e["swept_by"]), (&json!("exited"), &Value::Null), "{}", e);
		assert_eq!(h.store.coin(&f.row.leaf_id).unwrap().unwrap().state, "exited");
	}

	/// Anyone may pay the owner's key `OP_1 <A>`, in the channel's asset and
	/// any amount: an output of 1 a stranger paid it is neither swept, nor
	/// waited for, nor takes an address of the wallet's. A channel whose
	/// settle paid that key ends exited once its own output is swept home,
	/// with one address taken for that sweep; one whose settle paid it
	/// nothing and whose credit the operator took, final, ends lost, nothing
	/// broadcast and no address taken. What the settle paid the owner's key,
	/// when it does not pay its sweep's fee, is left for a later run: nothing
	/// built, no address taken, run after run.
	#[test]
	fn a_strangers_output_at_the_owners_key_holds_no_exit_up_and_takes_no_address() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		const CREDIT: u64 = 30_000;
		// The next index of the wallet's receive addresses.
		let receive_next = |h: &Wallet| h.store.meta(&format!("onchain_next_{}", super::super::keys::RECEIVE)).unwrap()
			.map_or(0, |n| n.parse::<u32>().unwrap());
		// A stranger's payment of 1 to the owner's key of `f`, in the
		// channel's asset, in a block.
		let dust = |moved: &std::sync::Arc<std::sync::Mutex<Moved>>, f: &ChannelFixture, b: u8| -> OutPoint {
			let tx = Transaction { version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: OutPoint::new(Txid::from_byte_array([b; 32]), 0), ..Default::default() }],
				output: vec![ExplicitOutput::new(asset, 1, arca_covenant::channel::owner_script_pubkey(&f.policy.owner)).txout()] };
			moved.lock().unwrap().mempool.push(tx.clone());
			next_block(moved, true);
			OutPoint::new(tx.txid(), 0)
		};
		let spent_by_us = |moved: &std::sync::Arc<std::sync::Mutex<Moved>>, at: OutPoint| moved.lock().unwrap().sent.iter()
			.any(|t| t.input.iter().any(|i| i.previous_output == at));

		// The opening settled, no note: its owner's output swept home, the
		// stranger's beside it neither swept nor waited for.
		let (moved, f, mut h, settle, _) = channel_settled(0, None, &|_, _| vec![]);
		let owner_spk = arca_covenant::channel::owner_script_pubkey(&f.policy.owner);
		let stranger = dust(&moved, &f, 0x91);
		let before = receive_next(&h);
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "swept", "{}", e);
		let sweep = moved.lock().unwrap().sent[0].clone();
		assert_eq!(sweep.input.iter().map(|i| i.previous_output).collect::<Vec<_>>(), vec![paid_at(&settle, &owner_spk)],
			"its own output alone");
		assert_eq!(receive_next(&h), before + 1, "one address, for its sweep");
		next_block(&moved, true);
		let e = exit_once(&mut h, &f);
		assert_eq!((&e["state"], &e["swept_by"]), (&json!("exited"), &Value::Null), "{}", e);
		assert_eq!(h.store.coin(&f.row.leaf_id).unwrap().unwrap().state, "exited");
		assert!(!spent_by_us(&moved, stranger), "the stranger's output is not the wallet's to sweep");
		assert_eq!((moved.lock().unwrap().sent.len(), receive_next(&h)), (1, before + 1));

		// State 1, the owner's whole side paid to the operator: the settle
		// pays the owner's key nothing; the operator takes the credit past
		// its window, final. Lost, the stranger's output left where it is.
		let (moved, f, mut h, settle, state) = channel_settled(CREDIT, Some(600_000), &|_, _| vec![]);
		assert_eq!(state.owner, 0);
		let stranger = dust(&moved, &f, 0x92);
		moved.lock().unwrap().mempool.push(taken_of(&f, &state, OutPoint::new(settle.txid(), 0), state.operator));
		next_block(&moved, true);
		let before = receive_next(&h);
		let e = exit_once(&mut h, &f);
		assert_eq!(e["state"], "lost", "{}", e);
		assert_eq!(h.store.coin(&f.row.leaf_id).unwrap().unwrap().state, "lost");
		assert!(!spent_by_us(&moved, stranger));
		assert_eq!((moved.lock().unwrap().sent.len(), receive_next(&h)), (0, before), "nothing broadcast, no address taken");

		// The settle pays the owner's key 1, less than its sweep's fee: left,
		// nothing built and no address taken, run after run.
		let (moved, f, mut h, settle, state) = channel_settled(0, Some(599_999), &|_, _| vec![]);
		assert_eq!(state.owner, 1);
		let before = receive_next(&h);
		for _ in 0..2 {
			let e = exit_once(&mut h, &f);
			assert_eq!(e["state"], "sweeping", "{}", e);
			assert!(e["next"].as_str().is_some_and(|n| n.contains(&OutPoint::new(settle.txid(), 0).to_string())
				&& n.contains("no more than the fee")), "{}", e);
			assert_eq!((moved.lock().unwrap().sent.len(), receive_next(&h)), (0, before), "nothing built, no address taken: {}", e);
			assert_eq!(h.store.coin(&f.row.leaf_id).unwrap().unwrap().state, "exiting");
		}
	}

	/// A watchtower holding a channel's deposit claims the credit only where
	/// its covenant puts it: an output another asset's, paying the credit's
	/// script, that the claim which took the credit whole carries beside its
	/// own, or that a settle of a state with nothing on the operator's side
	/// carries, is neither claimed nor waited for. The deposit ends once the
	/// settle and that claim are final, nothing broadcast.
	#[test]
	fn a_watchtower_claims_no_credit_output_its_covenant_does_not_put() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let stranger = AssetId::from_slice(&[9; 32]).unwrap();
		let delay = |f: &ChannelFixture| f.policy.exit_delay.seconds() as u32;

		// The credit of state 3 claimed whole by a note the operator signed
		// (any holder of a note claims with it), the claim carrying an output
		// of another asset to the credit's script where a rest would go.
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let url = moved_node(moved.clone());
		let genesis = moved.lock().unwrap().genesis();
		let f = channel_fixture(genesis);
		let mut t = tower_wallet(&url, genesis, f.operator.x_only_public_key().0);
		let leaf_at = channel_on_chain(&f, &moved, &t);
		let states = signed_states(&f, 3);
		let id = hold_channel(&t, &url, &f, &states, 5_000);
		let s3 = states[2].0;
		let credit_spk = f.policy.credit_taproot(&s3).script_pubkey();
		let upd = update_of(&f, leaf_at, &f.policy.opening(), &s3, 0x84);
		let settle = f.policy.settle_tx(OutPoint::new(upd.txid(), 0), asset, &s3, &foreign_fee(0x85)).unwrap().tx;
		let credit_at = OutPoint::new(settle.txid(), 1);
		assert_eq!(settle.output[1].script_pubkey, credit_spk);
		let whole = s3.credit_cap();
		let note = sign(&f.operator, &f.policy.note_message(whole).unwrap().digest);
		let mut claim = f.policy.claim_tx(credit_at, asset, &s3, s3.operator, whole, &note, &foreign_fee(0x86)).unwrap().tx;
		assert_eq!(claim.input[0].previous_output, credit_at);
		claim.output.insert(1, ExplicitOutput::new(stranger, s3.operator, credit_spk.clone()).txout());
		let h = {
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![upd], t0 + 600, true);
			m.mine(vec![settle.clone()], t0 + 1_200 + delay(&f), true);
			m.mine(vec![claim.clone()], t0 + 1_800 + delay(&f), false)
		};
		let from = moved.lock().unwrap().block_tx(&leaf_at.txid).unwrap().0 as u64;
		t.chain.drop_view();
		let trail = t.credit_trail(&f.policy, &settle, &s3, asset, from).unwrap();
		assert_eq!((&trail.claims, trail.end), (&vec![claim.txid()], CreditEnd::Claimed));
		let (_, row) = pass_on(&mut t, &id);
		assert_eq!(row.state, "brought", "{}", row.note);
		assert!(row.note.contains(&claim.txid().to_string()) && row.note.contains("not final yet"), "{}", row.note);
		assert!(moved.lock().unwrap().sent.is_empty(), "nothing claimed from the other asset's output: {}", row.note);
		moved.lock().unwrap().blocks[h as usize].2 = true;
		let (_, row) = pass_on(&mut t, &id);
		assert_eq!(row.state, "ended", "{}", row.note);
		assert!(moved.lock().unwrap().sent.is_empty());

		// State 1 folds a note of 400,000 and leaves the operator's side
		// empty: its settle has no credit output, and one of another asset
		// put beside it to the credit's script is not claimed with the
		// deposit's later note.
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let url = moved_node(moved.clone());
		let genesis = moved.lock().unwrap().genesis();
		let f = channel_fixture(genesis);
		let mut t = tower_wallet(&url, genesis, f.operator.x_only_public_key().0);
		let leaf_at = channel_on_chain(&f, &moved, &t);
		let s1 = f.policy.opening().pay(0, 400_000).unwrap();
		assert_eq!((s1.operator, s1.folded), (0, 400_000));
		let d = f.policy.state_message(&s1).unwrap().digest;
		let states = vec![(s1, hex(sign(&f.owner, &d).as_ref()), hex(sign(&f.operator, &d).as_ref()))];
		let id = hold_channel(&t, &url, &f, &states, 450_000);
		let upd = update_of(&f, leaf_at, &f.policy.opening(), &s1, 0x87);
		let mut settle = f.policy.settle_tx(OutPoint::new(upd.txid(), 0), asset, &s1, &foreign_fee(0x88)).unwrap().tx;
		settle.output.insert(1, ExplicitOutput::new(stranger, 100_000, f.policy.credit_taproot(&s1).script_pubkey()).txout());
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![upd], t0 + 600, true);
			m.mine(vec![settle.clone()], t0 + 1_200 + delay(&f), true);
		}
		let (_, row) = pass_on(&mut t, &id);
		assert_eq!(row.state, "ended", "{}", row.note);
		assert!(moved.lock().unwrap().sent.is_empty(), "nothing claimed: {}", row.note);
	}

	/// A spend in the mempool is waited for: an older state there is not
	/// answered (nothing is built on it, nothing charged), and a spend by the
	/// collaborative path there, which may yet be replaced, ends nothing. In
	/// a block not final it ends nothing either; final, the deposit ends.
	#[test]
	fn a_watchtower_ends_nothing_on_a_spend_not_final_and_builds_nothing_on_the_mempool() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		for collab in [false, true] {
			let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
			let url = moved_node(moved.clone());
			let genesis = moved.lock().unwrap().genesis();
			let f = channel_fixture(genesis);
			let mut t = tower_wallet(&url, genesis, f.operator.x_only_public_key().0);
			let leaf_at = channel_on_chain(&f, &moved, &t);
			let states = signed_states(&f, 3);
			let id = hold_channel(&t, &url, &f, &states, 5_000);
			let spend = if collab {
				let d = [7u8; 32];
				let pair = arca_covenant::spend::Pair { operator: sign(&f.operator, &d), owner: sign(&f.owner, &d) };
				let out = arca_covenant::ExplicitOutput::new(asset, 1_000_000, Script::from(vec![0x51]));
				f.policy.collab_tx(leaf_at, asset, &f.policy.opening(), &[out], &pair, &foreign_fee(0x72)).unwrap().tx
			} else {
				update_of(&f, leaf_at, &f.policy.opening(), &states[0].0, 0x73)
			};
			moved.lock().unwrap().mempool.push(spend.clone());
			for _ in 0..2 {
				let (line, row) = pass_on(&mut t, &id);
				assert_eq!(row.state, "brought", "collab {}: {}", collab, line);
				assert!(row.note.contains("in no block yet"), "collab {}: {}", collab, row.note);
				assert!(moved.lock().unwrap().sent.is_empty(), "collab {}: nothing built on a spend in the mempool", collab);
				assert_eq!(t.tower_coin_fees(&row).unwrap(), 0, "collab {}: nothing charged", collab);
			}
			// In a block not final.
			let h = {
				let mut m = moved.lock().unwrap();
				let t0 = m.tip_time();
				m.mine_mempool(t0 + 600, false)
			};
			let (_, row) = pass_on(&mut t, &id);
			if collab {
				assert_eq!(row.state, "brought", "a collaborative spend not final ends nothing: {}", row.note);
				assert!(row.note.contains("not final yet"), "{}", row.note);
				moved.lock().unwrap().blocks[h as usize].2 = true;
				let (_, row) = pass_on(&mut t, &id);
				assert_eq!(row.state, "ended", "final: {}", row.note);
				assert!(moved.lock().unwrap().sent.is_empty());
			} else {
				// An older state in a block is answered, at once.
				assert_eq!(moved.lock().unwrap().sent.len(), 1, "{}", row.note);
				assert!(row.note.contains("state 3 published over state 1"), "{}", row.note);
			}
		}
	}

	/// A sealed channel deposit whose trigger (the channel's leaf) is in a
	/// block the watchtower read before it took the deposit opens at once
	/// when the deposit names the transaction that holds it; without it, it
	/// stays sealed. A name that is no txid, names a transaction in no block,
	/// or one with none of the deposit's triggers, leaves it sealed, and the
	/// deposit is taken all the same; one taken again once opened keeps what
	/// the watchtower made of it.
	#[test]
	fn a_channel_deposit_naming_its_leafs_transaction_opens_at_once() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let url = moved_node(moved.clone());
		let genesis = moved.lock().unwrap().genesis();
		let f = channel_fixture(genesis);
		let mut t = tower_wallet(&url, genesis, f.operator.x_only_public_key().0);
		let leaf_at = channel_on_chain(&f, &moved, &t);
		let states = signed_states(&f, 3);
		let h = channel_holder(&url, genesis, &f, &kept_channel(&f, &states, 5_000));
		h.store.put_tx(&f.round.txid().to_string(), &elements::encode::serialize(&f.round), "round").unwrap();
		let (_, part, _) = h.channel_deposit_part(&f.row).unwrap().unwrap();
		let sealed = || h.seal_channel(&f.row, &f.policy, &f.record, std::slice::from_ref(&f.round), &part).unwrap();
		// The holder finds its leaf in a block.
		assert_eq!(h.channel_leaf_in_block(&f.row), Some(leaf_at.txid));
		let in_mempool = Transaction { version: 2, lock_time: elements::LockTime::from_consensus(7),
			input: vec![elements::TxIn { previous_output: OutPoint::new(Txid::from_byte_array([0x43; 32]), 0), ..Default::default() }],
			output: vec![] };
		moved.lock().unwrap().mempool.push(in_mempool.clone());

		// A deposit taken after the leaf's block was read, naming nothing: sealed for good.
		let (s0, id0) = sealed();
		t.chain.drop_view();
		let a = t.tower_deposit(&json!({"genesis_hash": genesis.to_string(), "sealed": s0})).unwrap();
		assert_eq!(a["state"], "sealed");
		t.chain.drop_view();
		let opened = t.tower_open().unwrap();
		assert!(opened.is_empty(), "the leaf's block was read before: {:?}", opened);
		assert_eq!(t.store.tower_get(&hex(&id0)).unwrap().unwrap().state, "sealed");

		for bad in [json!("zz"), json!(Txid::from_byte_array([0x42; 32]).to_string()), json!(in_mempool.txid().to_string()),
			json!(f.round.txid().to_string()), json!(17)]
		{
			let (s, id) = sealed();
			let a = t.tower_deposit(&json!({"genesis_hash": genesis.to_string(), "sealed": s, "trigger_txid": bad})).unwrap();
			assert_eq!(a["state"], "sealed", "{}: taken, sealed", bad);
			assert_eq!(t.store.tower_get(&hex(&id)).unwrap().unwrap().state, "sealed", "{}", bad);
		}

		// Naming the leaf's transaction: opened at once, its channel kept.
		let (s1, id1) = sealed();
		let body = json!({"genesis_hash": genesis.to_string(), "sealed": s1, "trigger_txid": leaf_at.txid.to_string()});
		let a = t.tower_deposit(&body).unwrap();
		assert_eq!((a["state"].as_str(), a["leaf_id"].as_str()), (Some("held"), Some(f.row.leaf_id.as_str())), "{}", a);
		let row = t.store.tower_get(&hex(&id1)).unwrap().unwrap();
		assert!(row.note.contains("its channel's leaf"), "{}", row.note);
		let kept: Value = serde_json::from_str(&t.store.tower_lock(&hex(&id1)).unwrap().unwrap()).unwrap();
		assert_eq!(kept["channel"], part);
		// Taken again once followed: what the watchtower made of it stands.
		t.store.tower_set(&hex(&id1), "brought", "followed", None).unwrap();
		t.tower_deposit(&body).unwrap();
		assert_eq!(t.store.tower_get(&hex(&id1)).unwrap().unwrap().state, "brought");
	}

	/// A holder's channel deposit a newer state replaced stays with each
	/// watchtower until the newer one is held there: one that could not take
	/// the newer one keeps answering with the old; once it takes it, the old
	/// is withdrawn, with the key derived for it, and forgotten. The deposit
	/// of a coin no longer the wallet's is withdrawn from every watchtower.
	/// A deposit made once the leaf is in a block names its transaction.
	#[test]
	fn a_replaced_channel_deposit_is_withdrawn_only_once_its_replacement_is_held() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let url = moved_node(moved.clone());
		let genesis = moved.lock().unwrap().genesis();
		let f = channel_fixture(genesis);
		let states = signed_states(&f, 3);
		let mut h = channel_holder(&url, genesis, &f, &kept_channel(&f, &states, 5_000));
		h.store.put_tx(&f.round.txid().to_string(), &elements::encode::serialize(&f.round), "round").unwrap();
		let (tower, log) = mock_channel_tower(genesis, f.operator.x_only_public_key().0);
		let named = std::slice::from_ref(&tower);
		let key = format!("{}{}", CHANNEL_KEY, f.row.leaf_id);
		// A deposit of state 2, held by the watchtower.
		let older = channel_holder(&url, genesis, &f, &kept_channel(&f, &states[..2], 5_000)).channel_deposit_part(&f.row).unwrap().unwrap().1;
		let (sealed, old_id) = h.seal_channel(&f.row, &f.policy, &f.record, std::slice::from_ref(&f.round), &older).unwrap();
		h.store.put_deposit(&key, &hex(&old_id), &json!({"genesis_hash": genesis.to_string(), "sealed": sealed, "made_of": ["2", "5000"]})
			.to_string()).unwrap();
		h.store.put_deposit_sent(&key, &tower).unwrap();
		let old_key = format!("{}{}:{}", CHANNEL_OLD_KEY, f.row.leaf_id, hex(&old_id));

		// The watchtower cannot take the newer one: the old stays with it.
		let out = h.progress_channel_deposits(named).unwrap();
		assert!(out.iter().any(|l| l["watchtower"] == json!(tower) && !l["error"].is_null()), "{:?}", out);
		assert!(log.lock().unwrap().withdrawals.is_empty(), "{:?}", out);
		assert!(h.store.deposit(&old_key).unwrap().is_some(), "the replaced deposit waits for its replacement");
		assert_eq!(h.store.deposit_sent_to(&old_key).unwrap(), vec![tower.clone()]);
		assert!(h.store.deposit_sent_to(&key).unwrap().is_empty());

		// It takes it: the old is withdrawn from it, then forgotten. The
		// leaf is in no block: the deposit names no transaction.
		log.lock().unwrap().take = true;
		let out = h.progress_channel_deposits(named).unwrap();
		assert!(out.iter().any(|l| l["withdrawn"] == json!(hex(&old_id))), "{:?}", out);
		{
			let l = log.lock().unwrap();
			assert_eq!((l.deposits.len(), l.withdrawals.len()), (1, 1));
			assert_eq!(l.withdrawals[0]["deposit"], json!(hex(&old_id)));
			assert!(l.deposits[0].get("trigger_txid").is_none(), "{}", l.deposits[0]);
			let wkey = withdraw_key(&h.coin_key(&f.row.owner_nonce).unwrap(), &unhex32(sealed["salt"].as_str().unwrap()).unwrap()).unwrap();
			assert_eq!(l.withdrawals[0]["owner"], json!(wkey.x_only_public_key().0.to_string()), "with the key derived for it");
		}
		assert!(h.store.deposit(&old_key).unwrap().is_none(), "forgotten once withdrawn");
		assert_eq!(h.store.deposit_sent_to(&key).unwrap(), vec![tower.clone()]);

		// A newer note once the leaf is on the chain: the new deposit names
		// the leaf's transaction, and replaces the one before once held.
		let t = tower_wallet(&url, genesis, f.operator.x_only_public_key().0);
		let leaf_at = channel_on_chain(&f, &moved, &t);
		h.store.put_channel(&f.row.leaf_id, &kept_channel(&f, &states, 6_000)).unwrap();
		h.chain.drop_view();
		let out = h.progress_channel_deposits(named).unwrap();
		{
			let l = log.lock().unwrap();
			assert_eq!((l.deposits.len(), l.withdrawals.len()), (2, 2), "{:?}", out);
			assert_eq!(l.deposits[1]["trigger_txid"], json!(leaf_at.txid.to_string()));
		}

		// The coin spent: its deposit is withdrawn too.
		h.store.set_coin_state(&f.row.leaf_id, "spent", "given up").unwrap();
		let out = h.progress_channel_deposits(named).unwrap();
		assert_eq!(log.lock().unwrap().withdrawals.len(), 3, "{:?}", out);
		assert!(h.store.deposit(&key).unwrap().is_none());
	}

	/// A channel whose deposit cannot be sealed (its round too large for a
	/// watchtower to take, even beside its latest state alone) is said, and
	/// holds up no other: the channel beside it is deposited, and the
	/// deposit that one replaced is withdrawn.
	#[test]
	fn a_channel_deposit_that_cannot_be_sealed_holds_up_no_other() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let url = moved_node(moved.clone());
		let genesis = moved.lock().unwrap().genesis();
		let f = channel_fixture(genesis);
		let g = channel_fixture_of(genesis, [0x32; 32], 300_000);
		let states = signed_states(&f, 3);
		let mut h = channel_holder(&url, genesis, &f, &kept_channel(&f, &states, 5_000));
		// The second channel, its round too large.
		h.store.put_nonce(&g.row.owner_nonce, &g.owner.x_only_public_key().0.serialize(), "leaf").unwrap();
		h.store.use_nonce(&g.row.owner_nonce, &g.row.leaf_id).unwrap();
		h.store.put_coin(&g.row).unwrap();
		h.store.put_channel(&g.row.leaf_id, &kept_channel(&g, &signed_states(&g, 3), 5_000)).unwrap();
		for r in [&f.round, &g.round] {
			h.store.put_tx(&r.txid().to_string(), &elements::encode::serialize(r), "round").unwrap();
		}
		let (tower, log) = mock_channel_tower(genesis, f.operator.x_only_public_key().0);
		log.lock().unwrap().take = true;
		let named = std::slice::from_ref(&tower);
		// The first channel's deposit of state 2, held by the watchtower.
		let key = format!("{}{}", CHANNEL_KEY, f.row.leaf_id);
		let older = channel_holder(&url, genesis, &f, &kept_channel(&f, &states[..2], 5_000)).channel_deposit_part(&f.row).unwrap().unwrap().1;
		let (sealed, old_id) = h.seal_channel(&f.row, &f.policy, &f.record, std::slice::from_ref(&f.round), &older).unwrap();
		h.store.put_deposit(&key, &hex(&old_id), &json!({"genesis_hash": genesis.to_string(), "sealed": sealed, "made_of": ["2", "5000"]})
			.to_string()).unwrap();
		h.store.put_deposit_sent(&key, &tower).unwrap();

		let out = h.progress_channel_deposits(named).unwrap();
		let said = out.iter().find(|l| l["leaf_id"] == json!(g.row.leaf_id)).expect("the channel not sealed is said");
		assert_eq!(said["channel"], json!(3), "{}", said);
		assert!(said["error"].as_str().unwrap().contains("with its latest state alone"), "{}", said);
		assert!(out.iter().any(|l| l["leaf_id"] == json!(f.row.leaf_id) && l["deposited"].is_string()), "{:?}", out);
		assert!(out.iter().any(|l| l["withdrawn"] == json!(hex(&old_id))), "{:?}", out);
		{
			let l = log.lock().unwrap();
			assert_eq!((l.deposits.len(), l.withdrawals.len()), (1, 1), "{:?}", out);
		}
		assert!(h.store.deposit(&format!("{}{}", CHANNEL_KEY, g.row.leaf_id)).unwrap().is_none(), "nothing kept of it");
	}

	/// A watchtower whose info does not answer is passed over for a channel's
	/// deposit, and said, so the deposits a restore owes stay owed until it
	/// is reached; one reached takes the deposit, and they are owed no more.
	#[test]
	fn a_channel_deposit_passed_over_keeps_a_restores_deposits_owed() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let url = moved_node(moved.clone());
		let genesis = moved.lock().unwrap().genesis();
		let f = channel_fixture(genesis);
		let states = signed_states(&f, 3);
		let mut h = channel_holder(&url, genesis, &f, &kept_channel(&f, &states, 5_000));
		h.store.put_tx(&f.round.txid().to_string(), &elements::encode::serialize(&f.round), "round").unwrap();
		// On its way home: the channel's deposit alone is owed.
		h.store.set_coin_state(&f.row.leaf_id, "exiting", "on its way home").unwrap();
		h.store.set_meta(DEPOSITS_OWED, "1").unwrap();
		let away = "http://127.0.0.1:1".to_string();
		h.set_watchtowers(Some(std::slice::from_ref(&away))).unwrap();
		let out = h.progress_deposits().unwrap();
		assert!(out.iter().any(|l| l["watchtower"] == json!(away) && l["passed_over"].is_string()), "{:?}", out);
		assert!(h.store.meta(DEPOSITS_OWED).unwrap().is_some(), "still owed: {:?}", out);

		let (tower, log) = mock_channel_tower(genesis, f.operator.x_only_public_key().0);
		log.lock().unwrap().take = true;
		h.set_watchtowers(Some(std::slice::from_ref(&tower))).unwrap();
		let out = h.progress_deposits().unwrap();
		assert_eq!(log.lock().unwrap().deposits.len(), 1, "{:?}", out);
		assert!(h.store.meta(DEPOSITS_OWED).unwrap().is_none(), "{:?}", out);
	}

	/// A channel's deposit beside a large round leaves out its oldest states
	/// as far as it takes for a watchtower to take it, its latest always
	/// kept with both signatures; the deposit then opens and checks. One that
	/// fits leaves out nothing, and one that does not fit even with its latest
	/// state alone is refused before anything is sent.
	#[test]
	fn a_channels_deposit_beside_a_large_round_leaves_out_its_oldest_states() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[8; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let url = moved_node(moved.clone());
		let genesis = moved.lock().unwrap().genesis();
		let f = channel_fixture(genesis);
		let states = signed_states(&f, CHANNEL_DEPOSIT_STATES as u64);
		let h = channel_holder(&url, genesis, &f, &kept_channel(&f, &states, 5_000));
		let (_, part, made) = h.channel_deposit_part(&f.row).unwrap().unwrap();
		assert_eq!((part["states"].as_array().unwrap().len(), made.0), (CHANNEL_DEPOSIT_STATES, CHANNEL_DEPOSIT_STATES as u64));
		let big = |n: usize| Transaction { version: 2, lock_time: elements::LockTime::ZERO, input: vec![],
			output: vec![arca_covenant::ExplicitOutput::new(asset, 1, Script::from(vec![0x6a; n])).txout()] };
		let most = sealed_payload_most();
		assert!(most < MAX_DEPOSIT_BYTES / 2);

		// Beside the round alone it fits whole.
		let whole = channel_payload(&f.record, std::slice::from_ref(&f.round), &part).unwrap();
		let v: Value = serde_json::from_str(&whole).unwrap();
		assert_eq!(v["channel"]["states"].as_array().unwrap().len(), CHANNEL_DEPOSIT_STATES);

		// Beside a round of 100,000 bytes, the oldest states go.
		let bases = [f.round.clone(), big(100_000)];
		let trimmed = channel_payload(&f.record, &bases, &part).unwrap();
		assert!(trimmed.len() <= most, "{} past {}", trimmed.len(), most);
		let v: Value = serde_json::from_str(&trimmed).unwrap();
		let kept = v["channel"]["states"].as_array().unwrap();
		assert!(kept.len() < CHANNEL_DEPOSIT_STATES && kept.len() > 1, "{}", kept.len());
		assert_eq!(kept.last().unwrap(), part["states"].as_array().unwrap().last().unwrap(), "the latest kept");
		assert_eq!(kept[0][0], json!((CHANNEL_DEPOSIT_STATES - kept.len() + 1).to_string()), "the oldest left out");
		let c = tower_channel_of(&f.policy, &v["channel"]).unwrap();
		assert_eq!(c.latest.0, states.last().unwrap().0, "the latest still checks with both signatures");

		// Sealed, it is a deposit a watchtower takes, and opens to the same.
		let (sealed, id) = h.seal_channel(&f.row, &f.policy, &f.record, &bases, &part).unwrap();
		let body = json!({"genesis_hash": genesis.to_string(), "sealed": sealed, "trigger_txid": Txid::all_zeros().to_string()});
		assert!(body.to_string().len() <= MAX_DEPOSIT_BYTES, "{}", body.to_string().len());
		assert!(unhex(sealed["blob"].as_str().unwrap()).unwrap().len() <= MAX_DEPOSIT_BYTES / 2);
		let opened = open(&h.genesis, &sealed, &channel_trigger(&f.policy), sealed["hints"].as_array().unwrap().iter()
			.position(|x| x.as_str() == Some(hex(&hint_of(&h.genesis, &channel_trigger(&f.policy))).as_str())).unwrap()).unwrap();
		let v: Value = serde_json::from_slice(&opened).unwrap();
		assert_eq!(v["channel"]["states"].as_array().unwrap().len(), kept.len());
		let mut t = tower_wallet(&url, genesis, f.operator.x_only_public_key().0);
		assert_eq!(t.tower_deposit(&body).unwrap()["deposit"], json!(hex(&id)));

		// A round too large even for the latest state alone: refused.
		assert!(channel_payload(&f.record, &[f.round.clone(), big(300_000)], &part).is_err());
		assert!(h.seal_channel(&f.row, &f.policy, &f.record, &[f.round.clone(), big(300_000)], &part).is_err());
	}

	/// Builds a distinct batch leaf fixture for batch `tag` (distinct token,
	/// distinct `R` script, distinct tree outputs).
	fn leaf_fixture_tagged(genesis: elements::BlockHash, tag: u8) -> LeafFixture {
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		let secp = Secp256k1::new();
		let operator = Keypair::from_seckey_slice(&secp, &[200; 32]).unwrap();
		let op = operator.x_only_public_key().0;
		let owner_kp = Keypair::from_seckey_slice(&secp, &[11; 32]).unwrap();
		let owner = owner_kp.x_only_public_key().0;
		let chain = Chain::new(genesis);
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let issuance_in = elements::TxIn {
			previous_output: OutPoint::new(elements::Txid::from_byte_array([tag.wrapping_add(0x40); 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [tag.wrapping_add(0x10); 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w = RelativeTime::from_units(254 + tag as u16).unwrap();
		let expiry = 1_800_000_000 + 28 * 86_400;
		let expiries = vec![MedianTime::from_consensus(expiry).unwrap()];
		let schedule = ClockSchedule::new(token, op, w, expiries).unwrap();
		let preimage = [tag.wrapping_add(0x50); 32];
		let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
		let leaves: Vec<LeafSpec> = (0..4u8).map(|i| LeafSpec {
			claim: None,
			template: arca_covenant::Template::Vtxo1,
			owner: if i == 0 { owner } else { Keypair::from_seckey_slice(&secp, &[i + 20; 32]).unwrap().x_only_public_key().0 },
			value: 1_000_000,
			owner_nonce: [i + 1; 32],
			operator_nonce: [i + 101; 32],
			exit_delay: w,
			unlock_hash: if i == 0 { unlock_hash } else { [i + 60; 32] },
			htlc: None,
			order: None,
			landing: None,
			channel: None,
		}).collect();
		let params = TreeParams { asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false, radix: 4,
			reserve: ReserveRule::Fixed { node: 100_000, entry: 100_000 }, min_leaf: 1000 };
		let tree = Tree::build(params, &leaves).unwrap();
		let leaf_record = tree.record(0);
		let round_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![issuance_in],
			output: vec![
				tree.batch_output().txout(),
				elements::TxOut {
					asset: confidential::Asset::Explicit(token),
					value: confidential::Value::Explicit(1),
					nonce: confidential::Nonce::Null,
					script_pubkey: schedule.clock0_script_pubkey(),
					witness: Default::default(),
				},
			],
		};
		let valid_leaf = leaf_record.validate(&round_tx, &WalletPolicy::new(chain, op, now), &owner, &[1; 32]).unwrap();
		let auth_t = MedianTime::from_consensus(expiry - DEPOSIT_LEAD).unwrap();
		let auths = NewValid::Tree(valid_leaf).sign_auths(&owner_kp, auth_t);
		let record = CoinRecord::Leaf { record: leaf_record, preimage, auths };
		LeafFixture { operator, owner: owner_kp, record, round: round_tx, schedule }
	}

	/// Creates a file-backed watchtower wallet in a temporary directory so
	/// `Wallet::open_sibling` can open a second independent SQLite + ChainSource
	/// handle against the same WAL database.
	fn file_tower_wallet(tag: &str, node_url: &str, genesis: elements::BlockHash, operator: XOnlyPublicKey) -> (std::path::PathBuf, Wallet) {
		let dir = std::env::temp_dir().join(format!("arca-tower-{}-{}-{}", tag, std::process::id(), hex(&super::super::random32()[..6])));
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(super::super::wallet::MNEMONIC_FILE), TEST_MNEMONIC).unwrap();
		std::fs::write(dir.join(super::super::wallet::NODE_PASSWORD_FILE), "p").unwrap();
		let s = super::super::store::Store::open(&dir.join(super::super::wallet::DB_FILE)).unwrap();
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let meta = [
			("server", "http://127.0.0.1:1".to_string()),
			("node_url", node_url.to_string()),
			("node_user", "u".to_string()),
			("node_cookie", String::new()),
			("account", "0".to_string()),
			("exit_delay_units", "254".to_string()),
			("min_exit_delay_units", "254".to_string()),
			("max_exit_delay_units", "338".to_string()),
			("chain_name", "elementsregtest".to_string()),
			("operator", operator.to_string()),
			("keepers", json!({"keys": [], "required": 0}).to_string()),
			("anchor_depth", String::new()),
			("birthday", "0".to_string()),
			("tip_height", "1".to_string()),
			("tip_hash", genesis.to_string()),
			("genesis", genesis.to_string()),
			("mailbox_key", keys.mailbox().unwrap().x_only_public_key().0.to_string()),
		];
		s.set_metas(&meta).unwrap();
		drop(s);
		let w = Wallet::open(&dir).unwrap();
		(dir, w)
	}

	/// `tower_pass()` batches all watched `R` scripts (for `held` deposits)
	/// and path scripts (for `gone` deposits) into a single `scantxoutset`
	/// RPC call instead of issuing one `scantxoutset` per deposit.
	#[test]
	fn tower_pass_batches_scantxoutset_across_held_and_gone_deposits() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let genesis = moved.lock().unwrap().genesis();
		let scan_calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));
		let scan_calls_srv = scan_calls.clone();
		let moved_srv = moved.clone();
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			use std::io::{BufRead, BufReader, Read, Write};
			for stream in listener.incoming().flatten() {
				let moved_srv = moved_srv.clone();
				let scan_calls_srv = scan_calls_srv.clone();
				std::thread::spawn(move || {
					let mut stream = stream;
					let mut reader = BufReader::new(stream.try_clone().unwrap());
					let mut length = 0usize;
					loop {
						let mut line = String::new();
						if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
							break;
						}
						if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
							length = v.trim().parse().unwrap_or(0);
						}
					}
					let mut body = vec![0u8; length];
					if reader.read_exact(&mut body).is_err() {
						return;
					}
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let mut handle_call = |call: &Value| -> Value {
						if call["method"] == "scantxoutset" {
							let n = call["params"][1].as_array().map(Vec::len).unwrap_or(0);
							scan_calls_srv.lock().unwrap().push(n);
						}
						moved_srv.lock().unwrap().answer(call)
					};
					let resp = match req.as_array() {
						Some(batch) => Value::Array(batch.iter().map(&mut handle_call).collect()),
						None => handle_call(&req),
					};
					let out = resp.to_string();
					let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						out.len(), out);
				});
			}
		});

		let f0 = leaf_fixture_tagged(genesis, 1);
		let mut tower = tower_wallet(&url, genesis, f0.operator.x_only_public_key().0);

		// 12 distinct held batches + 4 distinct gone batches (16 deposits total).
		for tag in 1..=16u8 {
			let f = leaf_fixture_tagged(genesis, tag);
			let rec = f.record.to_bytes().unwrap();
			let body = json!({
				"genesis_hash": genesis.to_string(),
				"record": hex(&rec),
				"bases": [hex(&elements::encode::serialize(&f.round))],
			});
			let res = tower.tower_deposit(&body).unwrap();
			let dep_id = res["deposit"].as_str().unwrap();
			if tag > 12 {
				tower.store.tower_set(dep_id, "gone", "test gone", None).unwrap();
			}
		}

		scan_calls.lock().unwrap().clear();
		let pass = tower.tower_pass().unwrap();
		assert_eq!(pass["acted"], json!([]));
		let calls = scan_calls.lock().unwrap().clone();
		assert_eq!(calls.len(), 1, "expected 1 batched scantxoutset for 12 held + 4 gone deposits, got {:?}", calls);
		assert!(calls[0] >= 16, "expected batched descriptors to include all held R scripts and gone path scripts, got {}", calls[0]);
	}

	/// Concurrent `tower_call` (info, new deposit, withdrawal of a released
	/// deposit, and lock preimage) arriving while `tower_pass()` is blocked
	/// inside a slow `scantxoutset` must never be clobbered or lost when
	/// `tower_pass()` resumes and commits, and the withdrawn released deposit
	/// must not be resurrected or broadcast.
	#[test]
	fn concurrent_pass_preserves_mid_pass_deposits_withdrawals_and_lock_updates() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let genesis = moved.lock().unwrap().genesis();

		// Synchronisation hooks: pause the first `scantxoutset` until HTTP
		// mutations have all completed against the same SQLite WAL store.
		let (scan_entered_tx, scan_entered_rx) = std::sync::mpsc::channel::<()>();
		let (scan_release_tx, scan_release_rx) = std::sync::mpsc::channel::<()>();
		let scan_entered = std::sync::Arc::new(std::sync::Mutex::new(Some(scan_entered_tx)));
		let scan_release = std::sync::Arc::new(std::sync::Mutex::new(Some(scan_release_rx)));
		let moved_srv = moved.clone();

		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			use std::io::{BufRead, BufReader, Read, Write};
			for stream in listener.incoming().flatten() {
				let moved_srv = moved_srv.clone();
				let scan_entered = scan_entered.clone();
				let scan_release = scan_release.clone();
				std::thread::spawn(move || {
					let mut stream = stream;
					let mut reader = BufReader::new(stream.try_clone().unwrap());
					let mut length = 0usize;
					loop {
						let mut line = String::new();
						if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
							break;
						}
						if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
							length = v.trim().parse().unwrap_or(0);
						}
					}
					let mut body = vec![0u8; length];
					if reader.read_exact(&mut body).is_err() {
						return;
					}
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let mut handle_call = |call: &Value| -> Value {
						if call["method"] == "scantxoutset" {
							if let Some(tx) = scan_entered.lock().unwrap().take() {
								let _ = tx.send(());
								if let Some(rx) = scan_release.lock().unwrap().take() {
									let _ = rx.recv_timeout(std::time::Duration::from_secs(10));
								}
							}
						}
						moved_srv.lock().unwrap().answer(call)
					};
					let resp = match req.as_array() {
						Some(batch) => Value::Array(batch.iter().map(&mut handle_call).collect()),
						None => handle_call(&req),
					};
					let out = resp.to_string();
					let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						out.len(), out);
				});
			}
		});

		let f_a = leaf_fixture_tagged(genesis, 1);
		let f_b = leaf_fixture_tagged(genesis, 2);
		let op_pk = f_a.operator.x_only_public_key().0;
		let (dir, mut http_w) = file_tower_wallet("concurrent-pass", &url, genesis, op_pk);
		let mut pass_w = http_w.open_sibling().unwrap();

		// Mine batch A's round AND release output on chain so `tower_pass`
		// would bring A unless withdrawn concurrently!
		{
			let mut m = moved.lock().unwrap();
			let release_tx = Transaction {
				version: 2,
				lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn::default()],
				output: vec![elements::TxOut {
					asset: elements::confidential::Asset::Explicit(f_a.schedule.token),
					value: elements::confidential::Value::Explicit(1),
					nonce: elements::confidential::Nonce::Null,
					script_pubkey: f_a.schedule.r().script_pubkey(),
					witness: Default::default(),
				}],
			};
			let t0 = m.tip_time();
			m.mine(vec![f_a.round.clone(), release_tx], t0 + 60, true);
		}

		// Deposit A (released), Deposit B (unreleased), and Lock C (payee without preimage).
		let rec_a = f_a.record.to_bytes().unwrap();
		let dep_a = http_w.tower_call("deposit", &json!({
			"genesis_hash": genesis.to_string(),
			"record": hex(&rec_a),
			"bases": [hex(&elements::encode::serialize(&f_a.round))],
		})).unwrap();
		let id_a = dep_a["deposit"].as_str().unwrap().to_string();

		let rec_b = f_b.record.to_bytes().unwrap();
		let dep_b = http_w.tower_call("deposit", &json!({
			"genesis_hash": genesis.to_string(),
			"record": hex(&rec_b),
			"bases": [hex(&elements::encode::serialize(&f_b.round))],
		})).unwrap();
		let id_b = dep_b["deposit"].as_str().unwrap().to_string();

		let preimage_c = [0x77u8; 32];
		let lock_rec = lock_of(&f_b, genesis);
		let lock_body = payee_lock_deposit(&lock_rec, &f_b, genesis, 500);
		let dep_c = http_w.tower_call("deposit", &lock_body).unwrap();
		let id_c = dep_c["deposit"].as_str().unwrap().to_string();

		// Start `tower_pass()` on background thread; wait until blocked in `scantxoutset`.
		let pass_thread = std::thread::spawn(move || pass_w.tower_pass());
		scan_entered_rx.recv_timeout(std::time::Duration::from_secs(5)).expect("pass entered scantxoutset");

		// While `tower_pass()` is blocked mid-scan:
		// 1) GET /v1/info succeeds immediately without blocking.
		let info = http_w.tower_call("info", &Value::Null).unwrap();
		assert_eq!(info["deposits"], 3);

		// 2) Add a brand-new sealed deposit D mid-pass.
		let (_, sealed_d_body, id_d, _) = sealed_deposit_fixture(genesis);
		let dep_d = http_w.tower_call("deposit", &sealed_d_body).unwrap();
		assert_eq!(dep_d["deposit"], id_d);

		// 3) Withdraw released deposit A mid-pass.
		let owner_a = f_a.owner.x_only_public_key().0;
		let sig_a = sign(&f_a.owner, &withdraw_digest(&Chain::new(genesis), &owner_a, &unhex32(&id_a).unwrap()));
		let wd_a = http_w.tower_call("withdraw", &json!({
			"deposit": id_a, "owner": owner_a.to_string(), "signature": hex(sig_a.as_ref()),
		})).unwrap();
		assert_eq!(wd_a["withdrawn"], true);

		// 4) Deliver preimage for lock C mid-pass.
		let lp = http_w.tower_call("lock_preimage", &json!({
			"payment_hash": lock_body["lock"]["payment_hash"],
			"preimage": hex(&preimage_c),
		})).unwrap();
		assert_eq!(lp["locks"], 1);

		// Resume `scantxoutset` and wait for `tower_pass()` to finish.
		scan_release_tx.send(()).unwrap();
		let pass_res = pass_thread.join().unwrap().unwrap();
		let acted = pass_res["acted"].as_array().unwrap();
		assert!(!acted.iter().any(|a| a["deposit"] == id_a), "withdrawn deposit A must not be reported as acted: {:?}", acted);
		assert!(moved.lock().unwrap().sent.is_empty(), "withdrawn deposit A must not be broadcast");

		// Verify store state: A is gone, B is held, D is sealed, C kept its preimage.
		assert!(http_w.store.tower_get(&id_a).unwrap().is_none(), "withdrawn deposit A must stay deleted");
		assert_eq!(http_w.store.tower_get(&id_b).unwrap().unwrap().state, "held");
		assert_eq!(http_w.store.tower_get(&id_d).unwrap().unwrap().state, "sealed");
		let lock_c: Value = serde_json::from_str(&http_w.store.tower_lock(&id_c).unwrap().unwrap()).unwrap();
		assert_eq!(lock_c["preimage"].as_str(), Some(hex(&preimage_c).as_str()), "mid-pass preimage must not be clobbered");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// When many `held` deposits are released simultaneously, `tower_pass()`
	/// batches BOTH their release checks AND their path `locate` scans rather
	/// than issuing one `scantxoutset` per deposit.
	#[test]
	fn tower_pass_batches_scantxoutset_across_many_released_deposits() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let genesis = moved.lock().unwrap().genesis();
		let scan_calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));
		let scan_calls_srv = scan_calls.clone();
		let moved_srv = moved.clone();
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			use std::io::{BufRead, BufReader, Read, Write};
			for stream in listener.incoming().flatten() {
				let moved_srv = moved_srv.clone();
				let scan_calls_srv = scan_calls_srv.clone();
				std::thread::spawn(move || {
					let mut stream = stream;
					let mut reader = BufReader::new(stream.try_clone().unwrap());
					let mut length = 0usize;
					loop {
						let mut line = String::new();
						if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
							break;
						}
						if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
							length = v.trim().parse().unwrap_or(0);
						}
					}
					let mut body = vec![0u8; length];
					if reader.read_exact(&mut body).is_err() {
						return;
					}
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let mut handle_call = |call: &Value| -> Value {
						if call["method"] == "scantxoutset" {
							let n = call["params"][1].as_array().map(Vec::len).unwrap_or(0);
							scan_calls_srv.lock().unwrap().push(n);
						}
						moved_srv.lock().unwrap().answer(call)
					};
					let resp = match req.as_array() {
						Some(batch) => Value::Array(batch.iter().map(&mut handle_call).collect()),
						None => handle_call(&req),
					};
					let out = resp.to_string();
					let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						out.len(), out);
				});
			}
		});

		let f0 = leaf_fixture_tagged(genesis, 1);
		let mut tower = tower_wallet(&url, genesis, f0.operator.x_only_public_key().0);
		let mut block_txs = Vec::new();
		for tag in 1..=8u8 {
			let f = leaf_fixture_tagged(genesis, tag);
			let rec = f.record.to_bytes().unwrap();
			tower.tower_deposit(&json!({
				"genesis_hash": genesis.to_string(),
				"record": hex(&rec),
				"bases": [hex(&elements::encode::serialize(&f.round))],
			})).unwrap();
			let release_tx = Transaction {
				version: 2,
				lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([tag + 0x80; 32]), 0),
					..Default::default()
				}],
				output: vec![elements::TxOut {
					asset: elements::confidential::Asset::Explicit(f.schedule.token),
					value: elements::confidential::Value::Explicit(1),
					nonce: elements::confidential::Nonce::Null,
					script_pubkey: f.schedule.r().script_pubkey(),
					witness: Default::default(),
				}],
			};
			block_txs.push(f.round);
			block_txs.push(release_tx);
		}
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(block_txs, t0 + 60, true);
		}
		tower.chain.drop_view();

		scan_calls.lock().unwrap().clear();
		let pass = tower.tower_pass().unwrap();
		assert_eq!(pass["acted"].as_array().unwrap().len(), 8, "all 8 released deposits must be brought: {}", pass);
		let calls = scan_calls.lock().unwrap().clone();
		assert!(calls.len() <= 2, "expected <= 2 batched scantxoutset calls for 8 released deposits (R scan + path scan), got {:?}", calls);
	}

	/// Withdrawing a lock and redepositing the exact same deterministic lock ID
	/// with a later `act_from` while a pass is blocked in `locate` must NOT let
	/// the stale pass act under the old `act_from` or overwrite the new
	/// incarnation's lock state.
	#[test]
	fn lock_withdraw_and_redeposit_with_later_act_from_is_not_bypassed_by_inflight_pass() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let genesis = moved.lock().unwrap().genesis();

		let (scan_entered_tx, scan_entered_rx) = std::sync::mpsc::channel::<()>();
		let (scan_release_tx, scan_release_rx) = std::sync::mpsc::channel::<()>();
		let scan_entered = std::sync::Arc::new(std::sync::Mutex::new(Some(scan_entered_tx)));
		let scan_release = std::sync::Arc::new(std::sync::Mutex::new(Some(scan_release_rx)));
		let moved_srv = moved.clone();

		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			use std::io::{BufRead, BufReader, Read, Write};
			for stream in listener.incoming().flatten() {
				let moved_srv = moved_srv.clone();
				let scan_entered = scan_entered.clone();
				let scan_release = scan_release.clone();
				std::thread::spawn(move || {
					let mut stream = stream;
					let mut reader = BufReader::new(stream.try_clone().unwrap());
					let mut length = 0usize;
					loop {
						let mut line = String::new();
						if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
							break;
						}
						if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
							length = v.trim().parse().unwrap_or(0);
						}
					}
					let mut body = vec![0u8; length];
					if reader.read_exact(&mut body).is_err() {
						return;
					}
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let mut handle_call = |call: &Value| -> Value {
						if call["method"] == "scantxoutset" {
							if let Some(tx) = scan_entered.lock().unwrap().take() {
								let _ = tx.send(());
								if let Some(rx) = scan_release.lock().unwrap().take() {
									let _ = rx.recv_timeout(std::time::Duration::from_secs(10));
								}
							}
						}
						moved_srv.lock().unwrap().answer(call)
					};
					let resp = match req.as_array() {
						Some(batch) => Value::Array(batch.iter().map(&mut handle_call).collect()),
						None => handle_call(&req),
					};
					let out = resp.to_string();
					let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						out.len(), out);
				});
			}
		});

		let f = leaf_fixture_tagged(genesis, 1);
		let op_pk = f.operator.x_only_public_key().0;
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![f.round.clone()], t0 + 60, true);
		}
		let (dir, mut http_w) = file_tower_wallet("lock-redeposit-rev", &url, genesis, op_pk);
		let mut pass_w = http_w.open_sibling().unwrap();

		let (payee, _) = lock_keys();
		let lock_rec = lock_of(&f, genesis);
		let mut early_body = payee_lock_deposit(&lock_rec, &f, genesis, 500);
		early_body["lock"]["act_from"] = json!(1_700_000_000u64); // due now!
		early_body["lock"]["preimage"] = json!(hex(&[0x77; 32]));
		let dep = http_w.tower_call("deposit", &early_body).unwrap();
		let lock_id = dep["deposit"].as_str().unwrap().to_string();
		let rev1 = http_w.store.tower_get(&lock_id).unwrap().unwrap().rev;

		// Start pass; pause inside `scantxoutset` (`locate`).
		let pass_thread = std::thread::spawn(move || pass_w.tower_pass());
		scan_entered_rx.recv_timeout(std::time::Duration::from_secs(5)).expect("pass entered scantxoutset");

		// Withdraw and redeposit the SAME lock ID with a far-future `act_from`.
		let payee_pk = payee.x_only_public_key().0;
		let sig = sign(&payee, &withdraw_digest(&Chain::new(genesis), &payee_pk, &unhex32(&lock_id).unwrap()));
		http_w.tower_call("withdraw", &json!({
			"deposit": lock_id, "owner": payee_pk.to_string(), "signature": hex(sig.as_ref()),
		})).unwrap();
		let mut later_body = early_body.clone();
		later_body["lock"]["act_from"] = json!(2_000_000_000u64); // far future!
		let redep = http_w.tower_call("deposit", &later_body).unwrap();
		assert_eq!(redep["deposit"], lock_id);
		assert_eq!(redep["act_from"], 2_000_000_000u64);
		let rev2 = http_w.store.tower_get(&lock_id).unwrap().unwrap().rev;
		assert!(rev2 > rev1, "redeposit must allocate a strictly newer revision");

		// Resume pass and confirm it does NOT broadcast or mutate the new incarnation!
		scan_release_tx.send(()).unwrap();
		let pass_res = pass_thread.join().unwrap().unwrap();
		assert_eq!(pass_res["acted"], json!([]), "stale pass must not act on redeposited lock: {}", pass_res);
		assert!(moved.lock().unwrap().sent.is_empty(), "stale pass must not broadcast under old act_from");
		let row = http_w.store.tower_get(&lock_id).unwrap().unwrap();
		assert_eq!(row.state, "held");
		assert_eq!(row.rev, rev2);
		let lk: Value = serde_json::from_str(&http_w.store.tower_lock(&lock_id).unwrap().unwrap()).unwrap();
		assert_eq!(lk["act_from"], 2_000_000_000u64);
		assert!(lk["ending"].is_null());

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Replacing an offboard deposit with a higher `seq` while `tower_pass()` is
	/// mid-flight on the older `seq` must not let the stale pass mark the newer
	/// offboard `ended` or broadcast using obsolete instructions.
	#[test]
	fn superseded_offboard_is_not_marked_ended_by_stale_pass() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let genesis = moved.lock().unwrap().genesis();

		let (scan_entered_tx, scan_entered_rx) = std::sync::mpsc::channel::<()>();
		let (scan_release_tx, scan_release_rx) = std::sync::mpsc::channel::<()>();
		let scan_entered = std::sync::Arc::new(std::sync::Mutex::new(Some(scan_entered_tx)));
		let scan_release = std::sync::Arc::new(std::sync::Mutex::new(Some(scan_release_rx)));
		let moved_srv = moved.clone();

		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			use std::io::{BufRead, BufReader, Read, Write};
			for stream in listener.incoming().flatten() {
				let moved_srv = moved_srv.clone();
				let scan_entered = scan_entered.clone();
				let scan_release = scan_release.clone();
				std::thread::spawn(move || {
					let mut stream = stream;
					let mut reader = BufReader::new(stream.try_clone().unwrap());
					let mut length = 0usize;
					loop {
						let mut line = String::new();
						if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
							break;
						}
						if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
							length = v.trim().parse().unwrap_or(0);
						}
					}
					let mut body = vec![0u8; length];
					if reader.read_exact(&mut body).is_err() {
						return;
					}
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let mut handle_call = |call: &Value| -> Value {
						if call["method"] == "scantxoutset" {
							if let Some(tx) = scan_entered.lock().unwrap().take() {
								let _ = tx.send(());
								if let Some(rx) = scan_release.lock().unwrap().take() {
									let _ = rx.recv_timeout(std::time::Duration::from_secs(10));
								}
							}
						}
						moved_srv.lock().unwrap().answer(call)
					};
					let resp = match req.as_array() {
						Some(batch) => Value::Array(batch.iter().map(&mut handle_call).collect()),
						None => handle_call(&req),
					};
					let out = resp.to_string();
					let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						out.len(), out);
				});
			}
		});

		let f = leaf_fixture_tagged(genesis, 1);
		let op_pk = f.operator.x_only_public_key().0;
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![f.round.clone()], t0 + 60, true);
			// Advance chain time past slack = 10s.
			m.mine(vec![], t0 + 120, true);
		}
		let (dir, mut http_w) = file_tower_wallet("offboard-rev", &url, genesis, op_pk);
		let mut pass_w = http_w.open_sibling().unwrap();

		let rec_bytes = f.record.to_bytes().unwrap();
		let dep_id = offboard_deposit_id(&rec_bytes);
		let owner_pk = f.owner.x_only_public_key().0;
		let unlock_hash = [0xaa; 32];
		let round1 = f.round.txid();
		let sig1 = sign(&f.owner, &offboard_deposit_digest(&Chain::new(genesis), &owner_pk, &dep_id, &round1, &[0], &unlock_hash, 10, 1, std::slice::from_ref(&f.round)));
		let body1 = json!({
			"genesis_hash": genesis.to_string(),
			"record": hex(&rec_bytes),
			"bases": [hex(&elements::encode::serialize(&f.round))],
			"offboard": {"round": round1.to_string(), "vouts": [0], "unlock_hash": hex(&unlock_hash), "slack_seconds": 10, "seq": 1, "signature": hex(sig1.as_ref())},
		});
		let d1 = http_w.tower_call("deposit", &body1).unwrap();
		let id = d1["deposit"].as_str().unwrap().to_string();
		let rev1 = http_w.store.tower_get(&id).unwrap().unwrap().rev;

		// Start pass; pause inside `scantxoutset` (`locate` for seq=1).
		let pass_thread = std::thread::spawn(move || pass_w.tower_pass());
		scan_entered_rx.recv_timeout(std::time::Duration::from_secs(5)).expect("pass entered scantxoutset");

		// Replace with seq=2 targeting a different round while pass is mid-flight.
		let round2 = Txid::from_byte_array([0xbb; 32]);
		let sig2 = sign(&f.owner, &offboard_deposit_digest(&Chain::new(genesis), &owner_pk, &dep_id, &round2, &[0], &unlock_hash, 3600, 2, std::slice::from_ref(&f.round)));
		let body2 = json!({
			"genesis_hash": genesis.to_string(),
			"record": hex(&rec_bytes),
			"bases": [hex(&elements::encode::serialize(&f.round))],
			"offboard": {"round": round2.to_string(), "vouts": [0], "unlock_hash": hex(&unlock_hash), "slack_seconds": 3600, "seq": 2, "signature": hex(sig2.as_ref())},
		});
		http_w.tower_call("deposit", &body2).unwrap();
		let rev2 = http_w.store.tower_get(&id).unwrap().unwrap().rev;
		assert!(rev2 > rev1);

		// Resume pass: must NOT broadcast seq=1 path or mutate seq=2 state!
		scan_release_tx.send(()).unwrap();
		let pass_res = pass_thread.join().unwrap().unwrap();
		assert_eq!(pass_res["acted"], json!([]), "stale seq=1 pass must not act on seq=2 offboard: {}", pass_res);
		assert!(moved.lock().unwrap().sent.is_empty(), "stale seq=1 pass must not broadcast");
		let row = http_w.store.tower_get(&id).unwrap().unwrap();
		assert_eq!(row.state, "held");
		assert_eq!(row.rev, rev2);
		let lk: Value = serde_json::from_str(&http_w.store.tower_lock(&id).unwrap().unwrap()).unwrap();
		assert_eq!(lk["offboard"]["seq"], 2);

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// Replaying an identical lock deposit (or identical offboard seq) while a
	/// pass is mid-flight must NOT bump `rev` or prevent the watchtower from
	/// broadcasting the due coin.
	#[test]
	fn replaying_identical_lock_deposit_mid_pass_does_not_block_broadcast() {
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let genesis = moved.lock().unwrap().genesis();

		let (scan_entered_tx, scan_entered_rx) = std::sync::mpsc::channel::<()>();
		let (scan_release_tx, scan_release_rx) = std::sync::mpsc::channel::<()>();
		let scan_entered = std::sync::Arc::new(std::sync::Mutex::new(Some(scan_entered_tx)));
		let scan_release = std::sync::Arc::new(std::sync::Mutex::new(Some(scan_release_rx)));
		let moved_srv = moved.clone();

		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			use std::io::{BufRead, BufReader, Read, Write};
			for stream in listener.incoming().flatten() {
				let moved_srv = moved_srv.clone();
				let scan_entered = scan_entered.clone();
				let scan_release = scan_release.clone();
				std::thread::spawn(move || {
					let mut stream = stream;
					let mut reader = BufReader::new(stream.try_clone().unwrap());
					let mut length = 0usize;
					loop {
						let mut line = String::new();
						if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
							break;
						}
						if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
							length = v.trim().parse().unwrap_or(0);
						}
					}
					let mut body = vec![0u8; length];
					if reader.read_exact(&mut body).is_err() {
						return;
					}
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let mut handle_call = |call: &Value| -> Value {
						if call["method"] == "scantxoutset" {
							if let Some(tx) = scan_entered.lock().unwrap().take() {
								let _ = tx.send(());
								if let Some(rx) = scan_release.lock().unwrap().take() {
									let _ = rx.recv_timeout(std::time::Duration::from_secs(10));
								}
							}
						}
						moved_srv.lock().unwrap().answer(call)
					};
					let resp = match req.as_array() {
						Some(batch) => Value::Array(batch.iter().map(&mut handle_call).collect()),
						None => handle_call(&req),
					};
					let out = resp.to_string();
					let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						out.len(), out);
				});
			}
		});

		let f = leaf_fixture_tagged(genesis, 1);
		let op_pk = f.operator.x_only_public_key().0;
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![f.round.clone()], t0 + 60, true);
		}
		let (dir, mut http_w) = file_tower_wallet("lock-replay-dos", &url, genesis, op_pk);
		let mut pass_w = http_w.open_sibling().unwrap();

		let lock_rec = lock_of(&f, genesis);
		let mut body = payee_lock_deposit(&lock_rec, &f, genesis, 500);
		body["lock"]["act_from"] = json!(1_700_000_000u64);
		body["lock"]["preimage"] = json!(hex(&[0x77; 32]));
		let dep = http_w.tower_call("deposit", &body).unwrap();
		let lock_id = dep["deposit"].as_str().unwrap().to_string();
		let rev_before = http_w.store.tower_get(&lock_id).unwrap().unwrap().rev;

		let pass_thread = std::thread::spawn(move || pass_w.tower_pass());
		scan_entered_rx.recv_timeout(std::time::Duration::from_secs(5)).expect("pass entered scantxoutset");

		// Replay the exact same lock deposit mid-pass (e.g. adversary or client retry).
		http_w.tower_call("deposit", &body).unwrap();
		assert_eq!(http_w.store.tower_get(&lock_id).unwrap().unwrap().rev, rev_before, "replayed lock must not bump rev");

		scan_release_tx.send(()).unwrap();
		let pass_res = pass_thread.join().unwrap().unwrap();
		assert!(!pass_res["acted"].as_array().unwrap().is_empty(), "due lock must still be acted on despite mid-pass replay: {}", pass_res);
		assert!(!moved.lock().unwrap().sent.is_empty(), "due lock path must still be broadcast");
		assert_eq!(http_w.store.tower_get(&lock_id).unwrap().unwrap().state, "brought");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A previously `invalid` sealed deposit whose sealed body still exists
	/// recovers to `held` on a subsequent trigger, and withdrawing +
	/// redepositing a sealed deposit with a higher revision prevents a stale
	/// revision from invalidating the replacement.
	#[test]
	fn sealed_invalid_recovers_and_stale_rev_cannot_invalidate_replacement() {
		let _serial = super::super::chain::gap_serial();
		let state = std::sync::Arc::new(std::sync::Mutex::new(MockChainState::default()));
		let common = build_branch(0, 5, elements::BlockHash::all_zeros(), 0, None);
		let genesis = common[0].1.block_hash();
		state.lock().unwrap().add_chain(common, true);
		let url = mock_reorg_node(state.clone());

		let (op, sealed_body, dep_id, trigger_out) = sealed_deposit_fixture(genesis);
		let mut w = tower_wallet(&url, genesis, op);
		w.tower_deposit(&sealed_body).unwrap();
		let rev1 = w.store.tower_get(&dep_id).unwrap().unwrap().rev;

		// Simulate a legacy row marked `invalid` whose sealed body & hints remain.
		w.store.tower_set(&dep_id, "invalid", "transient prior error", None).unwrap();
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "invalid");

		// Mine the trigger on block 6 and run `tower_open`: must recover to `held`!
		let tip5 = state.lock().unwrap().tip().1;
		let b6 = build_branch(6, 6, tip5, 0, Some((6, trigger_out)));
		state.lock().unwrap().replace_from(5, b6);
		w.chain.drop_view();
		let opened = w.tower_open().unwrap();
		assert_eq!(opened.len(), 1, "{:?}", opened);
		assert_eq!(opened[0]["state"], "held");
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "held");

		// Withdraw + redeposit a fresh sealed deposit -> strictly higher rev;
		// attempting `tower_set_if_state_rev` with stale `rev1` must be a no-op.
		w.store.tower_delete(&dep_id).unwrap();
		w.tower_deposit(&sealed_body).unwrap();
		let rev2 = w.store.tower_get(&dep_id).unwrap().unwrap().rev;
		assert!(rev2 > rev1);
		assert!(!w.store.tower_set_if_state_rev(&dep_id, rev1, "sealed", "invalid", "stale error", None).unwrap());
		assert_eq!(w.store.tower_get(&dep_id).unwrap().unwrap().state, "sealed");
	}

	/// Many deposits sharing the same round batch root script (exceeding
	/// `SCAN_MOST` = 256 so multiple rolling windows are required, including
	/// deposits straddling a window boundary) must execute only
	/// `O(unique_scripts / window)` batched `scantxoutset` calls — never
	/// degenerating to `O(N)` per-deposit scans.
	#[test]
	fn tower_pass_rolling_windows_batch_shared_root_deposits_above_scan_cap() {
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;
		use elements::secp256k1_zkp::{Keypair, Secp256k1};

		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(asset)));
		let genesis = moved.lock().unwrap().genesis();

		// Mock node enforcing the proxy's `SCAN_MOST` (256) descriptor cap.
		let scan_calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));
		let scan_calls_srv = scan_calls.clone();
		let moved_srv = moved.clone();
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			use std::io::{BufRead, BufReader, Read, Write};
			for stream in listener.incoming().flatten() {
				let moved_srv = moved_srv.clone();
				let scan_calls_srv = scan_calls_srv.clone();
				std::thread::spawn(move || {
					let mut stream = stream;
					let mut reader = BufReader::new(stream.try_clone().unwrap());
					let mut length = 0usize;
					loop {
						let mut line = String::new();
						if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
							break;
						}
						if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
							length = v.trim().parse().unwrap_or(0);
						}
					}
					let mut body = vec![0u8; length];
					if reader.read_exact(&mut body).is_err() {
						return;
					}
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let mut handle_call = |call: &Value| -> Value {
						if call["method"] == "scantxoutset" {
							let n = call["params"][1].as_array().map(Vec::len).unwrap_or(0);
							if n > super::super::chain::SCAN_MOST {
								return json!({
									"id": call["id"],
									"result": null,
									"error": {"code": -32602, "message": "scantxoutset: too many descriptors"},
								});
							}
							scan_calls_srv.lock().unwrap().push(n);
						}
						moved_srv.lock().unwrap().answer(call)
					};
					let resp = match req.as_array() {
						Some(batch) => Value::Array(batch.iter().map(&mut handle_call).collect()),
						None => handle_call(&req),
					};
					let out = resp.to_string();
					let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						out.len(), out);
				});
			}
		});

		// Build a single 256-leaf radix-4 batch tree so every leaf shares the
		// exact same batch root (`nodes[0]`), while 140 leaves span > 350
		// unique path scripts (forcing >= 2 rolling windows at cap = 240).
		let secp = Secp256k1::new();
		let operator = Keypair::from_seckey_slice(&secp, &[200; 32]).unwrap();
		let op = operator.x_only_public_key().0;
		let leaf_key = |i: u16| -> Keypair {
			let sk = sha256::Hash::hash(&[b"leaf-key".as_slice(), &i.to_le_bytes()].concat()).to_byte_array();
			Keypair::from_seckey_slice(&secp, &sk).unwrap()
		};
		let chain = Chain::new(genesis);
		let issuance_in = elements::TxIn {
			previous_output: OutPoint::new(elements::Txid::from_byte_array([0x44; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x33; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w = RelativeTime::from_units(254).unwrap();
		let expiry = 1_800_000_000 + 28 * 86_400;
		let schedule = ClockSchedule::new(token, op, w, vec![MedianTime::from_consensus(expiry).unwrap()]).unwrap();
		let leaves: Vec<LeafSpec> = (0..256u16).map(|i| {
			let mut on = [0u8; 32];
			on[..2].copy_from_slice(&i.to_le_bytes());
			let mut opn = [1u8; 32];
			opn[..2].copy_from_slice(&i.to_le_bytes());
			let preimage = {
				let mut p = [0x55u8; 32];
				p[..2].copy_from_slice(&i.to_le_bytes());
				p
			};
			LeafSpec {
				claim: None,
				template: arca_covenant::Template::Vtxo1,
				owner: leaf_key(i).x_only_public_key().0,
				value: 1_000_000,
				owner_nonce: on,
				operator_nonce: opn,
				exit_delay: w,
				unlock_hash: sha256::Hash::hash(&preimage).to_byte_array(),
				htlc: None,
				order: None,
				landing: None,
				channel: None,
			}
		}).collect();
		let params = TreeParams { asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false, radix: 4,
			reserve: ReserveRule::Fixed { node: 100_000, entry: 100_000 }, min_leaf: 1000 };
		let tree = Tree::build(params, &leaves).unwrap();
		let round_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![issuance_in],
			output: vec![
				tree.batch_output().txout(),
				elements::TxOut {
					asset: confidential::Asset::Explicit(token),
					value: confidential::Value::Explicit(1),
					nonce: confidential::Nonce::Null,
					script_pubkey: schedule.clock0_script_pubkey(),
					witness: Default::default(),
				},
			],
		};

		let mut tower = tower_wallet(&url, genesis, op);
		let bases_hex = [hex(&elements::encode::serialize(&round_tx))];
		let auth_t = MedianTime::from_consensus(expiry - DEPOSIT_LEAD).unwrap();
		let policy = WalletPolicy::new(chain, op, now);
		for i in 0..140u16 {
			let kp = leaf_key(i);
			let owner = kp.x_only_public_key().0;
			let leaf_record = tree.record(i as usize);
			let mut on = [0u8; 32];
			on[..2].copy_from_slice(&i.to_le_bytes());
			let mut preimage = [0x55u8; 32];
			preimage[..2].copy_from_slice(&i.to_le_bytes());
			let valid_leaf = leaf_record.validate(&round_tx, &policy, &owner, &on).unwrap();
			let auths = NewValid::Tree(valid_leaf).sign_auths(&kp, auth_t);
			let record = CoinRecord::Leaf { record: leaf_record, preimage, auths };
			let rec_bytes = record.to_bytes().unwrap();
			let res = tower.tower_deposit(&json!({
				"genesis_hash": genesis.to_string(),
				"record": hex(&rec_bytes),
				"bases": bases_hex,
			})).unwrap();
			let dep_id = res["deposit"].as_str().unwrap();
			tower.store.tower_set(dep_id, "gone", "test gone", None).unwrap();
		}

		// Prime `ChainSource` so it learns the proxy's `SCAN_MOST` (256) limit.
		let dummy: Vec<Script> = (0..260u16).map(|i| {
			let mut b = vec![0x51, 0x20];
			b.extend_from_slice(&sha256::Hash::hash(&i.to_le_bytes()).to_byte_array());
			Script::from(b)
		}).collect();
		let _ = tower.chain.coins_at(&dummy).unwrap();
		assert_eq!(tower.chain.scan_most(), super::super::chain::SCAN_MOST as u64);

		// Fresh view after proxy cap is learned: all 140 shared-root deposits
		// (> 350 unique scripts, straddling the 240-script window boundary)
		// must scan in O(unique_scripts / 240) = 2 rolling batches, NOT 80+!
		tower.chain.drop_view();
		scan_calls.lock().unwrap().clear();
		let pass = tower.tower_pass().unwrap();
		assert_eq!(pass["acted"], json!([]));
		let calls = scan_calls.lock().unwrap().clone();
		assert!(calls.len() <= 3, "expected <= 3 rolling-window scantxoutset calls for 140 shared-root deposits at SCAN_MOST=256, got {} calls: {:?}", calls.len(), calls);
		assert!(calls.len() >= 2, "test must span at least 2 rolling windows, got {:?}", calls);
		assert!(calls.iter().all(|&n| n <= super::super::chain::SCAN_MOST), "every scan must fit within SCAN_MOST: {:?}", calls);

		// Part 2: keep the first 5 rows as active `gone` deposits (so active
		// rows precede newly-released rows in processing order), reset the
		// remaining 135 shared-root deposits to `held`, add 50 unreleased
		// `held` deposits (whose R scripts are scanned in Phase 1 and must NOT
		// pad Phase 2 windows), release the shared round, and verify Phase 2
		// scans all 140 mixed active + newly-released shared-root paths in
		// O(unique/window) calls without skipping uncovered scripts.
		for (idx, row) in tower.store.tower_all().unwrap().into_iter().enumerate() {
			if idx >= 5 {
				tower.store.tower_set(&row.id, "held", "", None).unwrap();
			}
		}
		for tag in 1..=50u8 {
			let f = leaf_fixture_tagged(genesis, tag);
			let rec = f.record.to_bytes().unwrap();
			tower.tower_deposit(&json!({
				"genesis_hash": genesis.to_string(),
				"record": hex(&rec),
				"bases": [hex(&elements::encode::serialize(&f.round))],
			})).unwrap();
		}
		let release_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([0x99; 32]), 0),
				..Default::default()
			}],
			output: vec![elements::TxOut {
				asset: confidential::Asset::Explicit(token),
				value: confidential::Value::Explicit(1),
				nonce: confidential::Nonce::Null,
				script_pubkey: schedule.r().script_pubkey(),
				witness: Default::default(),
			}],
		};
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![round_tx.clone(), release_tx], t0 + 60, true);
		}
		tower.chain.drop_view();
		scan_calls.lock().unwrap().clear();
		let pass2 = tower.tower_pass().unwrap();
		assert_eq!(pass2["acted"].as_array().unwrap().len(), 140, "all 140 released deposits must be brought");
		let calls2 = scan_calls.lock().unwrap().clone();
		assert!(calls2.len() <= 4, "expected <= 4 batched scantxoutset calls for 140 released shared-root deposits + 50 held R scripts at SCAN_MOST=256, got {} calls: {:?}", calls2.len(), calls2);
		assert!(calls2.iter().all(|&n| n <= super::super::chain::SCAN_MOST), "every Phase 2 scan must fit within SCAN_MOST: {:?}", calls2);
	}

	/// `htlc-4` watchtower deposits enforce the role's landing P2WPKH (`P_Q` for
	/// payee, `P_P` for payer) and `min_value..=coin.value` bounds, support
	/// non-fee supervised assets (`allowance == 0`, `out == coin.value`), and
	/// when `tower_lock_one` falls back to `FeeSource::Coin` it picks
	/// `endings.first()` (`out == coin.value`, `margin == 0`) so zero atoms of
	/// the holder's supervised asset leak to watchtower change.
	#[test]
	fn htlc4_watchtower_enforces_landing_and_picks_zero_margin_ending_with_fee_coin() {
		let _serial = super::super::chain::gap_serial();
		let fee_asset = AssetId::from_slice(&[8; 32]).unwrap();
		let moved = std::sync::Arc::new(std::sync::Mutex::new(Moved::new(fee_asset)));
		let url = moved_node(moved.clone());
		let genesis = moved.lock().unwrap().genesis();
		let chain = Chain::new(genesis);

		// `f` is in supervised non-fee asset `[7; 32]` (since `Moved` only accepts `fee_asset` `[8; 32]` for fees).
		let f = leaf_fixture_tagged(genesis, 1);
		let op_pk = f.operator.x_only_public_key().0;
		let mut t = tower_wallet(&url, genesis, op_pk);
		let base_coin = t.tower_coin(&f.record, std::slice::from_ref(&f.round)).unwrap();
		let sup_asset = base_coin.asset;
		assert_ne!(sup_asset, fee_asset);

		let (payee, refund) = lock_keys();
		let p_q = [0x41u8; 20];
		let p_p = [0x42u8; 20];
		let preimage = [0x77u8; 32];
		let delay = RelativeTime::from_units(1).unwrap();
		let refund_delay = RelativeTime::from_units(delay.units() + arca_covenant::REFUND_DELAY_MARGIN_UNITS).unwrap();
		let timeout_mtp = 1_800_005_000u32;

		let build_htlc4 = |allowance: u64, tag: u8| -> (CoinRecord, arca_covenant::LockPolicy) {
			let value = 998_000u64;
			let leaf = arca_covenant::NewLeaf {
				lock: Some(arca_covenant::LockTerms {
					payment_hash: sha256::Hash::hash(&preimage).to_byte_array(),
					timeout: MedianTime::from_consensus(timeout_mtp).unwrap(),
					refunder: refund.x_only_public_key().0,
					refund_delay,
				}),
				lock_landing: Some(arca_covenant::LockLanding {
					payee_program: p_q,
					payer_program: p_p,
					asset: sup_asset,
					min_value: value - allowance,
				}),
				owner: payee.x_only_public_key().0,
				owner_nonce: [tag; 32],
				creator_nonce: [tag.wrapping_add(1); 32],
				exit_delay: delay,
				htlc: None,
				landing: None,
				v2: false,
			};
			let pol = leaf.policy(op_pk, chain);
			let lock_pol = pol.lock_policy().unwrap();
			let outputs = vec![ExplicitOutput::new(sup_asset, value, pol.script_pubkey())];
			let plan = arca_covenant::TransferPlan {
				inputs: vec![(base_coin.clone(), 999_000)],
				outputs: outputs.clone(),
				checkpoint_exit: false,
				locks: vec![None],
			};
			let pair = |m: arca_covenant::CsfsMessage| arca_covenant::spend::Pair {
				operator: sign(&f.operator, &m.digest),
				owner: sign(&f.owner, &m.digest),
			};
			let rec = CoinRecord::Transfer(Box::new(arca_covenant::transfer::Transfer {
				inputs: vec![arca_covenant::transfer::TransferInput {
					coin: f.record.clone(),
					checkpoint_value: 999_000,
					checkpoint: pair(plan.checkpoint_message(0).unwrap()),
					reassignment: pair(plan.reassignment_message(0).unwrap()),
					exit: false,
					lock: None,
				}],
				outputs,
				index: 0,
				leaf,
			}));
			(rec, lock_pol)
		};

		// Case 1: htlc-4 with allowance = 1_000 and endings [value - 400, value].
		// Because `sup_asset` is not accepted for fees on `Moved`, `FeeSource::Reserve`
		// fails `pays_floor`, forcing `tower_lock_one` onto `FeeSource::Coin`.
		// It MUST pick `endings.first()` (`out == value`, `margin == 0`), NOT `value - 400`!
		let (lock1, pol1) = build_htlc4(1_000, 0x31);
		let lock1_coin = t.tower_coin(&lock1, std::slice::from_ref(&f.round)).unwrap();
		let q_spk = arca_covenant::landing::landing_script_pubkey(&p_q);
		let p_spk = arca_covenant::landing::landing_script_pubkey(&p_p);
		let val = lock1_coin.value;

		// Wrong landing script (payer's P_P on a payee deposit) and out < min_value are refused.
		let m_full_q = pol1.claim_message(sup_asset, val, &[ExplicitOutput::new(sup_asset, val, q_spk.clone())]).unwrap();
		let m_part_q = pol1.claim_message(sup_asset, val, &[ExplicitOutput::new(sup_asset, val - 400, q_spk.clone())]).unwrap();
		let mut bad_script = json!({
			"genesis_hash": genesis.to_string(),
			"record": hex(&lock1.to_bytes().unwrap()),
			"bases": [hex(&elements::encode::serialize(&f.round))],
			"lock": {
				"role": "payee",
				"payment_hash": hex(&pol1.terms.payment_hash),
				"holder": payee.x_only_public_key().0.to_string(),
				"act_from": 1_700_000_000u64,
				"to": hex(p_spk.as_bytes()),
				"endings": [{"out": val, "sig": hex(sign(&payee, &m_full_q.digest).as_ref())}],
				"preimage": hex(&preimage),
			},
		});
		assert!(t.tower_deposit(&bad_script).unwrap_err().to_string().contains("landing P2WPKH"));
		bad_script["lock"]["to"] = json!(hex(q_spk.as_bytes()));
		bad_script["lock"]["endings"] = json!([{"out": val - 1_001, "sig": hex(sign(&payee, &m_full_q.digest).as_ref())}]);
		assert!(t.tower_deposit(&bad_script).unwrap_err().to_string().contains("landing bounds"));
		bad_script["lock"]["endings"] = json!([{"out": val - 400, "sig": hex(sign(&payee, &m_part_q.digest).as_ref())}]);
		assert!(t.tower_deposit(&bad_script).unwrap_err().to_string().contains("full-value ending"));

		// Valid payee deposit with both `val - 400` and `val` endings.
		let good_payee = json!({
			"genesis_hash": genesis.to_string(),
			"record": hex(&lock1.to_bytes().unwrap()),
			"bases": [hex(&elements::encode::serialize(&f.round))],
			"lock": {
				"role": "payee",
				"payment_hash": hex(&pol1.terms.payment_hash),
				"holder": payee.x_only_public_key().0.to_string(),
				"act_from": 1_700_000_000u64,
				"to": hex(q_spk.as_bytes()),
				"endings": [
					{"out": val - 400, "sig": hex(sign(&payee, &m_part_q.digest).as_ref())},
					{"out": val, "sig": hex(sign(&payee, &m_full_q.digest).as_ref())},
				],
				"preimage": hex(&preimage),
			},
		});
		let dep1 = t.tower_deposit(&good_payee).unwrap();
		let id1 = dep1["deposit"].as_str().unwrap().to_string();

		// Case 2: non-fee htlc-4 (`allowance == 0`) payer REFUND deposit (`to == P2WPKH(P_P)`, `out == val`).
		let (lock2, pol2) = build_htlc4(0, 0x51);
		let lock2_coin = t.tower_coin(&lock2, std::slice::from_ref(&f.round)).unwrap();
		let m_full_p = pol2.refund_message(sup_asset, val, &[ExplicitOutput::new(sup_asset, val, p_spk.clone())]).unwrap();
		let good_payer = json!({
			"genesis_hash": genesis.to_string(),
			"record": hex(&lock2.to_bytes().unwrap()),
			"bases": [hex(&elements::encode::serialize(&f.round))],
			"lock": {
				"role": "payer",
				"payment_hash": hex(&pol2.terms.payment_hash),
				"holder": refund.x_only_public_key().0.to_string(),
				"act_from": (timeout_mtp + 60) as u64,
				"to": hex(p_spk.as_bytes()),
				"endings": [{"out": val, "sig": hex(sign(&refund, &m_full_p.digest).as_ref())}],
				"preimage": null,
			},
		});
		let dep2 = t.tower_deposit(&good_payer).unwrap();
		let id2 = dep2["deposit"].as_str().unwrap().to_string();

		// Mine `f.round`, a watchtower `fee_asset` UTXO, and both htlc-4 lock outputs on-chain;
		// advance chain MTP past both `refund_delay` and `timeout_mtp`.
		let fee_utxo_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: OutPoint::new(Txid::from_byte_array([0x99; 32]), 0), ..Default::default() }],
			output: vec![ExplicitOutput::new(fee_asset, 200_000,
				super::super::keys::p2wpkh(&t.keys.onchain(super::super::keys::RECEIVE, 0).unwrap())).txout()],
		};
		let locks_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: OutPoint::new(f.round.txid(), 0), ..Default::default() }],
			output: vec![lock1_coin.output().txout(), lock2_coin.output().txout()],
		};
		{
			let mut m = moved.lock().unwrap();
			let t0 = m.tip_time();
			m.mine(vec![f.round.clone(), fee_utxo_tx.clone()], t0 + 60, true);
			m.mine(vec![locks_tx.clone()], t0 + 120, true);
			m.mine(vec![], timeout_mtp + 7_200, true);
		}

		t.chain.drop_view();
		let pass = t.tower_pass().unwrap();
		assert_eq!(pass["acted"].as_array().unwrap().len(), 2, "{}", pass);
		assert_eq!(t.store.tower_get(&id1).unwrap().unwrap().state, "ending");
		assert_eq!(t.store.tower_get(&id2).unwrap().unwrap().state, "ending");

		let sent = moved.lock().unwrap().sent.clone();
		assert_eq!(sent.len(), 2);

		// Once the broadcast ending transactions confirm in a block, the next pass marks both "ended".
		{
			let mut m = moved.lock().unwrap();
			let t_next = m.tip_time() + 60;
			m.mine(sent.clone(), t_next, true);
		}
		t.chain.drop_view();
		let pass2 = t.tower_pass().unwrap();
		assert_eq!(pass2["acted"].as_array().unwrap().len(), 2, "{}", pass2);
		assert_eq!(t.store.tower_get(&id1).unwrap().unwrap().state, "ended");
		assert_eq!(t.store.tower_get(&id2).unwrap().unwrap().state, "ended");

		// Verify payee CLAIM tx: output[0] pays 100% of `val` (zero supervised margin leaked!),
		// no other output carries `sup_asset`, explicit outputs hold, and the witness carries the
		// `out == val` CSFS signature, preimage, and htlc-4 claim script!
		let claim_tx = sent.iter().find(|tx| tx.input[0].previous_output == OutPoint::new(locks_tx.txid(), 0)).expect("claim tx");
		arca_covenant::landing::check_explicit(claim_tx).expect("explicit outputs");
		assert_eq!(claim_tx.output[0].script_pubkey, q_spk);
		assert_eq!(claim_tx.output[0].asset.explicit(), Some(sup_asset));
		assert_eq!(claim_tx.output[0].value.explicit(), Some(val), "100% of supervised value landed, zero margin leaked");
		assert_eq!(claim_tx.output.iter().filter(|o| o.asset.explicit() == Some(sup_asset)).count(), 1);
		assert!(claim_tx.output.iter().any(|o| o.is_fee() && o.asset.explicit() == Some(fee_asset)));
		assert_eq!(claim_tx.input[0].sequence.0, delay.to_sequence());
		let cw = &claim_tx.input[0].witness.script_witness;
		assert_eq!(cw.len(), 5);
		assert_eq!(cw[2], preimage.to_vec());
		assert_eq!(cw[3], pol1.claim_script().into_bytes());
		let csig = elements::secp256k1_zkp::schnorr::Signature::from_slice(&cw[0]).unwrap();
		assert!(arca_covenant::sign::verify_digest(&csig, &m_full_q.digest, &payee.x_only_public_key().0),
			"watchtower selected out == val signature");

		// Verify payer REFUND tx (`allowance == 0`): output[0] pays 100% of `val` to `P_P`!
		let refund_tx = sent.iter().find(|tx| tx.input[0].previous_output == OutPoint::new(locks_tx.txid(), 1)).expect("refund tx");
		arca_covenant::landing::check_explicit(refund_tx).expect("explicit outputs");
		assert_eq!(refund_tx.output[0].script_pubkey, p_spk);
		assert_eq!(refund_tx.output[0].asset.explicit(), Some(sup_asset));
		assert_eq!(refund_tx.output[0].value.explicit(), Some(val));
		assert_eq!(refund_tx.output.iter().filter(|o| o.asset.explicit() == Some(sup_asset)).count(), 1);
		assert!(refund_tx.output.iter().any(|o| o.is_fee() && o.asset.explicit() == Some(fee_asset)));
		assert_eq!(refund_tx.input[0].sequence.0, refund_delay.to_sequence());
		assert_eq!(refund_tx.lock_time.to_consensus_u32(), timeout_mtp);
		let rw = &refund_tx.input[0].witness.script_witness;
		assert_eq!(rw.len(), 4);
		assert_eq!(rw[2], pol2.refund_script().into_bytes());
		let rsig = elements::secp256k1_zkp::schnorr::Signature::from_slice(&rw[0]).unwrap();
		assert!(arca_covenant::sign::verify_digest(&rsig, &m_full_p.digest, &refund.x_only_public_key().0),
			"watchtower selected out == val refund signature");
	}
}
