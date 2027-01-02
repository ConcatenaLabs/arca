//! Restoring a wallet from its mnemonic alone.
//!
//! A wallet keeps one key per leaf, from the mnemonic and the leaf's random
//! owner nonce, so a mnemonic alone names no leaf. It does name the wallet's
//! mailbox key ([`super::keys`]), and the wallet binds every leaf it makes to
//! it ([`Wallet::binding`]): the server then serves those leaves, every way
//! each was given up and every coin posted to the mailbox to whoever proves
//! the mailbox key (`leaf_data`). A restore reads them and takes the
//! operator's word for nothing it can check:
//!
//! - **the keepers**: the keeper set `info` names is pinned only when the
//!   operator's latest head comes with the acknowledgements of as many of
//!   them as must hold it, and no head it serves is acknowledged by a key the
//!   set does not hold; otherwise nothing is restored;
//! - **each coin**: its owner key must be the key the mnemonic derives from
//!   the owner nonce it names; its record is validated against the chain as a
//!   coin held is ([`Wallet::followed_policy`]: as of its expiry once that has
//!   passed, a coin past it kept only while the chain still holds its path);
//!   a round's leaf is rebuilt from the published tree, compared with the
//!   record served, and its unroll authorisations signed again; a coin made
//!   out of round is taken only on a head of the signer's record held outside
//!   the operator's machine ([`Wallet::held_outside`]);
//! - **how it was given up**: a coin is spent, given or forfeited only on its
//!   owner's own signature, which the wallet checks: the checkpoint signature
//!   of a transfer, the attestation over a participation's id (recomputed
//!   from every part of it), the owner's half of a forfeit. The server's
//!   `state` is never taken: a coin a record of the wallet's shows spent (an
//!   input of a coin the operator co-signed) is spent whatever the server says
//!   of it, and one whose forfeit the owner signed is never live. Nor is the
//!   owner's signature enough to call a coin spent in a transfer: it exists
//!   for every transfer the wallet ever asked for, co-signed or not. A coin
//!   is spent in a transfer only on the operator's own signature over the
//!   coin's move into its checkpoint, served with the transfer and checked
//!   against the operator key the wallet pinned; without it the coin is held
//!   as handed over, and taken home;
//! - **what the chain says**: every base is read from the chain, and the
//!   restore ends with a `sync`, which re-checks every coin, follows every
//!   forfeit, completes every participation and takes home what is due.
//!
//! The coins that make the balance now are checked first; the coins the
//! server serves as given up for good, and every coin a record it serves
//! names as an input of a transfer, are the wallet's history, kept in the
//! store as served and checked with the same checks a step at each `sync`
//! after the restore ([`Wallet::restore_history`]), the coins whose records
//! spend a coin before the coin. None of them is counted until its step has
//! checked it.
//!
//! A channel leaf the restore holds is read from the operator before the
//! restore's `sync` ([`Wallet::channel_sync`]): every state of it both sides
//! signed, each checked and kept, so that the wallet answers whichever of
//! them is published on the chain, and the latest credit note. A note is
//! the operator's signature alone, and one it withholds leaves no trace, so
//! the restore says that the channel's balance rests on the operator's
//! answer (`channels`).
//!
//! What cannot be recovered is said with its reason (`not_recovered`): a
//! record the server withholds and the published tree does not hold, a coin
//! failing a check, and receive requests handed out and never paid, which no
//! one but the lost store knew: the schedule holds at a day for as long as
//! such a request could last ([`super::wallet::REQUEST_HOLDS`] from the
//! restore), since a payment to one is read only by `sync`.
//!
//! While the operator is unreachable, the trees it published restore what
//! rests on a round ([`Wallet::restore_from_trees`]): each tree is rebuilt
//! and checked against the chain, and the wallet's leaves are those whose
//! owner nonces carry its tag ([`super::keys::Keys::drew`]), so no copy of
//! the trees needs trust and the mnemonic finds its own leaves among
//! everyone's.
//!
//! Two live stores of one mnemonic draw their own owner nonces. A coin paid
//! to a receive request the other store handed out reaches each one's
//! mailbox under a nonce it never drew: the mailbox read asks the operator
//! for it by id and takes it at once, as the catch-up would
//! ([`Wallet::take_from_other_stores`]). Each follows the other by catching
//! up ([`Wallet::catch_up`], from `sync`),
//! which reads what the server serves as a restore does: it takes what the
//! store does not hold, and gives up what the other store gave up on the
//! owner's own signatures, so both show the same coins. The leaf of a
//! payment over Lightning out of the tree that one store made, which the
//! other took as a coin, stands as the payment does at the operator
//! (`settle_unrecorded_sends`, after a restore's mailbox read and at the end
//! of a catch-up). A restore that stops
//! at an error keeps what it took before it, and a later restore takes the
//! rest. A take whose round is held for its takes' forfeits, unbroadcast, is
//! restored from the round its status serves (its txid the round's), as
//! `sync` reads it.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use elements::hashes::{sha256, Hash};
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, Txid};
use serde_json::{json, Value};

use arca_covenant::spend::Pair;
use arca_covenant::{connector_asset, Batch, CoinRecord, CoinTerms, Forfeit, LeafId, MedianTime, RelativeTime, Template, TransferPlan, ValidCoin, ValidOrigin};

use super::chain::{hex, unhex, unhex32};
use super::client::{participation_id, Wanted, LEAF_DATA_PAGES, LEAF_PAGE};
use super::store::ForfeitRow;
use super::round::{LeafTerms, NewRecord};
use super::wallet::{amount, kind_of, owner_of, Wallet};
use super::Error;

/// Where the wallet keeps the median time until which its schedule holds at
/// a day after a restore: receive requests handed out before it are not
/// known, and one may still be paid until then.
pub(crate) const RESTORED_UNTIL: &str = "restored_until";

/// What the schedule says while it holds at a day after a restore.
pub(crate) const RESTORED_NOTE: &str = "the wallet was restored from its mnemonic: a receive request handed out before then cannot be \
	known (its key comes from a random nonce the lost store held), and a coin paid to one is read only by sync, so sync runs at least \
	once a day until the latest such a request could lapse (lapses_at). Forget it once no request was outstanding";

/// What a restore says of the history it leaves to `sync`.
pub(crate) const HISTORY_NOTE: &str = "the coins the server serves as given up for good (a transfer the operator co-signed, a \
	participation it released), each with its owner's own signatures of how, are checked a few at a time by each sync after the \
	restore, with every check a restore makes, until left is 0: they make the wallet's history, none is counted until it is \
	checked, and sync is due until none is left. A coin the server serves as unspent that one of the records it serves names as \
	spent, under the pair that spends it, waits with them. A coin served as given up without such signatures is checked at once";

/// What a restore says of the watchtowers' deposits it leaves owed.
pub(crate) const DEPOSITS_NOTE: &str = "the coins restored are deposited with the watchtowers right after the restore returns (the \
	command deposits, which the program runs at once); until they are, a coin rests on this wallet alone to answer anything published \
	on the chain against it, and every sync makes them first while they are owed";

/// Why a restore takes no part in a participation the server serves as
/// under way without a forfeit of the coin's owner for its round.
pub(crate) const STALE_PARTICIPATION_NOTE: &str = "a participation is taken up after a restore only on a forfeit its owner signed \
	for its round, or on its new leaves held from a final round: its owner's attestation alone may be of one voided long ago, \
	served again. The coin stays given up to it at the operator until the operator voids it or it expires, or withdraw_participation \
	takes it back while the operator holds it pending, and goes home at its date if neither comes first";

/// What a participation a restore kept withdrawn says once its new leaves
/// are taken ([`Wallet::rebuild_participation`]), as a take that signs
/// nothing says it (`unsigned`: each refusal the wallet would make of the
/// leaves under the bound it signs a forfeit under).
pub(crate) const WITHDRAWN_TAKEN_NOTE: &str = "taken without signing anything: the participation was served with no forfeit of its coins' \
	owner for its round, so the wallet took no part in it, and its round is final at the wallet's node with its new leaves opened by \
	their preimage; a coin given up for them of which the wallet holds no forfeit of its own is held as given (handed): counted \
	nowhere, and exitable";

/// What a restore says of the channel leaves it holds.
pub(crate) const CHANNELS_NOTE: &str = "a channel leaf restored from the mnemonic stands as the operator serves it: each state of it \
	both sides signed is checked and kept, every one of them, but a credit note is signed by the operator alone, and a note it \
	withholds cannot be found on the chain or anywhere else: the credit the channel was paid and has not folded, and so its balance, \
	rests on the operator's answer. The wallet deposits the channel's latest state and note with its watchtowers, which answer \
	an earlier state published on the chain and claim the credit should the wallet be away";

/// What a restore from published trees says of what it took.
pub(crate) const OFFLINE_NOTE: &str = "restored from published trees, with no word from the operator: every coin is checked against \
	the chain, its tree and the mnemonic. The operator alone knows which coins were given up in a refresh it never released, so such \
	a coin also reads live here. Take every coin home with exit while the operator stays away; once it answers again, restore reads \
	what it serves";

/// One coin the restore could not take, and why.
fn missed(leaf: &str, why: impl Into<String>) -> Value {
	json!({"leaf_id": leaf, "why": why.into()})
}

/// A signature from its hex, if it is one.
fn signature(v: &Value) -> Option<Signature> {
	v.as_str().and_then(|s| unhex(s).ok()).and_then(|b| Signature::from_slice(&b).ok())
}

/// When the unroll authorisations a restore signs again for a leaf of first
/// expiry `first` are dated: an hour before the time the leaf is checked as
/// of (now, or its expiry once that has passed, [`Wallet::followed_policy`]),
/// so they are usable at once whenever the wallet checks the leaf.
fn auth_time(first: u32, now: MedianTime) -> Result<MedianTime, String> {
	MedianTime::from_consensus(first.min(now.to_consensus_u32()).saturating_sub(3600)).map_err(|e| e.to_string())
}

/// A coin the restore took, with what it rests on and how it was given up,
/// for the passes after the first.
struct Taken {
	entry: Value,
	coin: ValidCoin,
}

/// A participation as the server serves it, its id recomputed from every
/// part of it ([`Wallet::served_participation`]).
struct ServedParticipation {
	/// The id the server names.
	pid: String,
	/// The id its parts make.
	computed: [u8; 32],
	inputs: Vec<LeafId>,
	/// Each leaf it wants: its owner nonce and key, asset and value.
	nonces: Vec<([u8; 32], XOnlyPublicKey, AssetId, u64)>,
	/// What the wallet keeps of each output it wants, in order.
	wanted_json: Vec<Value>,
}

/// Whether `f`, a forfeit the server serves of the coin of `leaf` (its
/// asset and value, its id), is its owner's: the owner's half over the
/// forfeit the coin and the forfeit's own terms (its round and connector,
/// unlock hash, refund delay and margin) build.
fn forfeit_by_owner(leaf: &arca_covenant::LeafPolicy, asset: AssetId, value: u64, coin_id: LeafId, f: &Value) -> bool {
	let (Ok(rtx), Ok(unlock)) = (Txid::from_str(f["round_txid"].as_str().unwrap_or("")), unhex32(f["unlock_hash"].as_str().unwrap_or("")))
	else { return false };
	let vout = f["connector_vout"].as_u64().unwrap_or(0) as u32;
	let Ok(refund) = RelativeTime::from_units(f["refund_delay_units"].as_u64().unwrap_or(0) as u16) else { return false };
	let margin = amount(&f["margin"], "a forfeit's margin").unwrap_or(0);
	Forfeit::new(*leaf, (asset, value), coin_id, unlock, connector_asset(rtx, vout), refund, margin).ok()
		.zip(signature(&f["owner_sig"]))
		.is_some_and(|(ff, s)| arca_covenant::sign::verify_digest(&s, &ff.message().digest, &leaf.owner))
}

/// A restore's split of the coins served (`entries`) into those it checks at
/// once and its history ([`Wallet::split_history`]), held to
/// [`HISTORY_MOST`]: past it, every coin served is checked at once, and the
/// number the history would have held is said.
fn history_at_most(entries: &[Value], split: (Vec<Value>, Vec<Value>)) -> (Vec<Value>, Vec<Value>, Option<usize>) {
	match split {
		(_, later) if later.len() > HISTORY_MOST => (entries.to_vec(), vec![], Some(later.len())),
		(now, later) => (now, later, None),
	}
}

/// Why a served coin could not be restored: passing (the chain, node,
/// operator or keepers may satisfy it on a later try) or permanent (the
/// record itself is invalid, foreign, mismatched, or reuses an owner key).
#[derive(Debug, Clone)]
struct CoinMiss {
	passing: bool,
	why: String,
}

impl CoinMiss {
	fn passing(why: impl Into<String>) -> Self {
		Self { passing: true, why: why.into() }
	}

	fn permanent(why: impl Into<String>) -> Self {
		Self { passing: false, why: why.into() }
	}

	fn from_error(e: Error) -> Self {
		let passing = is_passing_restore_error(&e);
		Self { passing, why: e.to_string() }
	}
}

/// Whether `msg` describes a deterministic SQLite constraint or schema error
/// that will not recover on retry (e.g. unique salt/nonce violation), as
/// opposed to a transient lock, busy, or disk I/O error.
fn is_deterministic_store_error(msg: &str) -> bool {
	let lower = msg.to_ascii_lowercase();
	lower.contains("constraint failed")
		|| lower.contains("already holds")
		|| lower.contains("unique constraint")
		|| lower.contains("foreign key")
		|| lower.contains("not null")
		|| lower.contains("check constraint")
		|| lower.contains("another length")
}

/// Whether `e` is a transient/passing error for restore or by-id takes
/// (missing chain data, node/operator unreachable, newer unread record format,
/// transient server/store/IO error), as opposed to a permanent refusal or
/// deterministic constraint error.
fn is_passing_restore_error(e: &Error) -> bool {
	match e {
		Error::Missing(_) | Error::Node(_) | Error::Unreachable(_) | Error::Io(_) | Error::Server { .. } | Error::Unread(_) => true,
		Error::Store(m) => !is_deterministic_store_error(m),
		_ => false,
	}
}

/// Typed batch-level failure from [`Wallet::take_served_typed`], distinguishing
/// transient unacknowledged keeper heads from foreign-keeper `info` heads and
/// general errors without substring matching on error messages.
enum TakeServedError {
	KeepersUnacknowledged(Error),
	ForeignInfoAck(Error),
	Other(Error),
}

impl From<Error> for TakeServedError {
	fn from(e: Error) -> Self {
		Self::Other(e)
	}
}

impl TakeServedError {
	fn into_error(self) -> Error {
		match self {
			Self::KeepersUnacknowledged(e) | Self::ForeignInfoAck(e) | Self::Other(e) => e,
		}
	}
}

/// A served coin validated and ready to commit once same-owner-key sibling
/// candidates in the batch have been resolved.
struct PreparedCoin {
	entry: Value,
	actual: String,
	owner: XOnlyPublicKey,
	nonce: [u8; 32],
	record: CoinRecord,
	coin: ValidCoin,
	is_rest: bool,
	rest_spent: BTreeSet<String>,
	row: super::store::CoinRow,
	fill_spent: Vec<String>,
}

/// What [`Wallet::restore_coin_checked`] stored for one served coin.
struct RestoredCoin {
	state: String,
	coin: ValidCoin,
	spent_prior: Vec<(String, String, u64)>,
}

/// What [`Wallet::take_served`] took and found.
struct TakenServed {
	restored: Vec<Value>,
	not_recovered: Vec<Value>,
	misses: BTreeMap<String, Vec<CoinMiss>>,
	batch_stubs: BTreeSet<String>,
	notes: Vec<Value>,
	given_elsewhere: Vec<Value>,
	conflicts_recorded: BTreeMap<String, BTreeSet<String>>,
	conflicts_resolved: BTreeSet<String>,
}

/// What a call that completes the participations a restore found read ahead
/// of the operator ([`Wallet::read_ahead`]), each request once: how each
/// participation stands (`participation_status`, its answer or why there is
/// none, as said), and each published batch by round and output (rebuilt,
/// or why not). A participation's rebuild ([`Wallet::rebuild_participation`])
/// checks what it uses of them as it checks an answer asked that moment; they
/// are asked together, before the chain is read, rather than one at a time
/// between reads of the chain, each of which made the chain looked at again
/// (arca #860).
#[derive(Default)]
pub(crate) struct ReadAhead {
	statuses: BTreeMap<String, Result<Value, String>>,
	trees: BTreeMap<(String, u32), Result<(Value, Batch), CoinMiss>>,
}

/// What taking coins of a restore's history goes on to do beyond their own
/// checks, guessed before anything is written from what the server served
/// ([`Wallet::cascade_of`]): each participation they were given up to that
/// their step completes by rebuilding it (the wallet does not hold its new
/// leaves), with the round its current forfeit names and the outputs it
/// wants; each coin of the list such a completion brings in, which the step
/// settles in turn ([`Wallet::settle_held_history`]), and the same of those;
/// and every transaction all of them name. What it reads is read ahead, and
/// how much there is weighs the coin in its slice. Only a guess: the checks
/// decide, and read as they go what it missed.
#[derive(Default)]
struct Cascade {
	rebuilt: BTreeMap<String, (Option<String>, Vec<Value>)>,
	named: BTreeSet<Txid>,
}

/// The most participations a [`Cascade`] follows: past them, the checks read
/// as they go.
const CASCADE_MOST: usize = 64;

/// Where the wallet keeps the coins of a restore's history still to be
/// checked ([`Wallet::restore_history`]): what the server served, as it
/// served it, for coins it serves as given up for good.
pub(crate) const RESTORE_HISTORY: &str = "restore_history";

/// Where the wallet keeps the ids of the coins of [`RESTORE_HISTORY`], for
/// the mailbox read, which leaves each to its step.
pub(crate) const RESTORE_HISTORY_IDS: &str = "restore_history_ids";

/// The longest a coin of a restore's history waits for a transaction it
/// rests on, as the server names it, to be in a block of the active chain
/// again ([`Wallet::restore_history`]), in seconds of median time: six hours,
/// far past the time a transaction an anchor-driven reorganisation took out
/// of the chain needs to be mined again. Past it, the coin is checked as a
/// restore that takes everything at once checks it.
pub const HISTORY_WAIT_MOST: u32 = 6 * 3600;

/// The field of a listed coin that says since when (median time) it waits
/// for a transaction it rests on ([`HISTORY_WAIT_MOST`]).
pub(crate) const WAITING_SINCE: &str = "waiting_since";

/// Where the wallet keeps the median time the last step of a restore's
/// history stopped at an error (empty when the time could not be read),
/// until a step ends without one or the history is done: the schedule is
/// due again a little after it, not at once over and over
/// ([`Wallet::sync_schedule`]).
pub(crate) const HISTORY_FAILED: &str = "restore_history_failed";

/// The most coins of a restore's history one step checks
/// ([`Wallet::restore_history`]).
pub const HISTORY_STEP: usize = 20;

/// The most coins a restore leaves to its history
/// ([`Wallet::restore_history`]): a restore served more coins given up for
/// good, each with its owner's signatures of how, checks every coin before
/// it returns, as a restore at once does. The history is drained at every
/// sync ([`Wallet::sync_schedule`] holds `sync` due while any is left), so
/// it stays short enough to pass long before any coin's exit date.
pub const HISTORY_MOST: usize = 5_000;

/// How long a slice of a restore's history `sync` runs, at most, past the
/// coin it was checking when the time ran out (milliseconds,
/// [`Wallet::restore_history_within`]): a sync holds the wallet that much
/// longer while the history lasts, not the time of a whole step.
pub const SYNC_HISTORY_MS: u64 = 1_000;

/// Where the wallet keeps what a coin of a restore's history last cost to
/// check, in milliseconds: how many coins a slice takes together. A coin
/// counts once, and once more for each participation its step rebuilds
/// ([`Cascade`]), so a dear coin teaches no pace the cheap ones would
/// follow.
pub(crate) const HISTORY_PACE: &str = "restore_history_pace";

/// Where the wallet keeps the last coin row the last step of a restore's
/// history looked at: the next looks at the coins taken since.
/// (A key of its own: one a store kept as a time names no row.)
pub(crate) const HISTORY_LOOKED: &str = "restore_history_looked_row";

/// Where the wallet keeps the median time it last caught up with what the
/// server serves to its mailbox key ([`Wallet::catch_up`]).
pub(crate) const CAUGHT_UP: &str = "caught_up";

/// How often `sync` catches up, at most (median-time seconds).
pub(crate) const CATCH_UP_EVERY: u32 = 600;

/// Where the wallet keeps how far its catch-up read what the server serves
/// to its mailbox key ([`CatchUpRead`]).
const CATCH_UP_READ: &str = "catch_up_read";

/// Where the wallet keeps what a leaf read by a catch-up cost, in
/// milliseconds: how many leaves a page of a catch-up cut short asks for.
const CATCH_UP_PACE: &str = "catch_up_pace";

/// The most a `sync` spends catching up, in milliseconds: past it, the
/// catch-up stops after the page it was reading and the next `sync` reads
/// on from there.
pub const SYNC_CATCH_UP_MS: u64 = 1_000;

/// How often a catch-up reads everything the server serves to the mailbox
/// key again, from the first leaf, in seconds: what a read past the settled
/// cursor cannot see (a leaf bound to the mailbox key long after it was
/// made, a leaf left untaken longer than [`UNTAKEN_ASKED_FOR`]) is looked at
/// then.
const WHOLE_READ_EVERY: u64 = 86_400;

/// How long a leaf a catch-up read and could not take yet is asked for again
/// by id at every catch-up, in seconds; after that, only the read of
/// everything ([`WHOLE_READ_EVERY`]) looks at it again.
const UNTAKEN_ASKED_FOR: u64 = 86_400;

/// Most untaken leaf ids kept for by-id catch-up retry at one time.
const UNTAKEN_MAX: usize = 256;

/// Most evicted untaken leaf ids remembered to suppress immediate re-asking
/// behind a pinned mailbox cursor.
const EVICTED_UNTAKEN_MAX: usize = 256;

/// Most unresolved same-owner-key resting-order conflict groups remembered
/// across catch-up pages.
const CONFLICT_GROUPS_MAX: usize = 256;

/// Most conflicting leaf ids kept per owner key in `CatchUpRead::conflicts`.
const CONFLICT_IDS_PER_KEY_MAX: usize = 32;

/// Most permanently refused by-id leaf ids remembered to avoid re-asking the
/// operator or repeating refusal logs while an earlier mailbox message pins
/// the cursor.
const REFUSED_IDS_MAX: usize = 256;

/// How many prompt catch-up retries a newly untaken leaf from another store
/// gets before falling back to [`CATCH_UP_EVERY`].
const UNTAKEN_FAST_RETRIES: u8 = 3;

/// How far a wallet's catch-up read, kept between catch-ups.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct CatchUpRead {
	/// The settled cursor the last read past one reached (`leaf_data`'s
	/// `since`): nothing can still appear behind it.
	#[serde(default)]
	since: Option<String>,
	/// When the last read from the first leaf ended (Unix seconds).
	#[serde(default)]
	whole_at: Option<u64>,
	/// The leaves read that the catch-up could not take yet, each with when
	/// it was first read so (Unix seconds).
	#[serde(default)]
	untaken: BTreeMap<String, u64>,
	/// Leaf ids evicted from a full `untaken` queue, remembered for
	/// [`UNTAKEN_ASKED_FOR`] (bounded to [`EVICTED_UNTAKEN_MAX`]) so a pinned
	/// mailbox cursor does not immediately re-ask an evicted id and thrash the
	/// queue with fresh `fast_retry` allowances.
	#[serde(default)]
	evicted_untaken: BTreeMap<String, u64>,
	/// Prompt catch-up retries remaining for newly untaken leaves from by-id
	/// takes, so passing failures retry on subsequent syncs without waiting
	/// [`CATCH_UP_EVERY`] while remaining strictly bounded.
	#[serde(default)]
	fast_retry: BTreeMap<String, u8>,
	/// Leaves of other stores permanently refused on a by-id take, with when
	/// each was refused (Unix seconds), bounded to [`REFUSED_IDS_MAX`], so a
	/// pinned mailbox cursor does not re-ask the operator or repeat refusals.
	#[serde(default)]
	refused: BTreeMap<String, u64>,
	/// Unresolved same-owner-key resting-order conflict groups remembered
	/// across catch-up pages: `owner_key_hex -> (first_seen_unix, leaf_ids)`,
	/// bounded to [`CONFLICT_GROUPS_MAX`] and pruned with [`UNTAKEN_ASKED_FOR`].
	#[serde(default)]
	conflicts: BTreeMap<String, (u64, BTreeSet<String>)>,
	/// A read under way, cut short by its budget.
	#[serde(default)]
	pass: Option<CatchUpPass>,
	/// Earliest Unix timestamp at which catch-up may resume after an RPC or
	/// validation failure without a fresh `fast_retry` id or `open_gate`.
	#[serde(default)]
	pass_retry_after: Option<u64>,
}

impl CatchUpRead {
	/// Whether any non-expired `untaken` id still has prompt retries left.
	fn has_fast_retry(&self, now: u64) -> bool {
		self.fast_retry.iter().any(|(id, left)| *left > 0
			&& self.untaken.get(id).is_some_and(|t| now.saturating_sub(*t) < UNTAKEN_ASKED_FOR))
	}

	/// Drops expired entries from `untaken`, `evicted_untaken`, `refused`, and
	/// `conflicts`, and drops any `fast_retry` entries no longer in `untaken`
	/// or exhausted.
	fn prune(&mut self, now: u64) {
		self.untaken.retain(|_, t| now.saturating_sub(*t) < UNTAKEN_ASKED_FOR);
		self.evicted_untaken.retain(|_, t| now.saturating_sub(*t) < UNTAKEN_ASKED_FOR);
		self.refused.retain(|_, t| now.saturating_sub(*t) < UNTAKEN_ASKED_FOR);
		self.fast_retry.retain(|id, left| *left > 0 && self.untaken.contains_key(id));
		self.conflicts.retain(|_, (t, ids)| now.saturating_sub(*t) < UNTAKEN_ASKED_FOR && !ids.is_empty());
	}

	/// Inserts `id` at `now` into `untaken` if absent, respecting `UNTAKEN_MAX`.
	/// Low-priority catch-up inserts (`fast == false`) never evict active
	/// `fast_retry` entries; when `fast == true` and every slot already holds an
	/// active `fast_retry` entry, evicts the oldest entry with the fewest
	/// retries remaining (lowest `(retries_left, timestamp, id)`). Whenever an
	/// entry is evicted from `untaken`, its `fast_retry` entry is removed and
	/// the evicted id is recorded in `evicted_untaken` so a pinned mailbox
	/// cursor cannot immediately re-ask it. When `fast` is true, schedules
	/// `UNTAKEN_FAST_RETRIES` prompt retries for a newly inserted entry.
	/// Returns `true` only when `id` was newly added.
	fn insert_untaken(&mut self, id: String, now: u64, fast: bool) -> bool {
		self.prune(now);
		if self.untaken.contains_key(&id) {
			return false;
		}
		while self.untaken.len() >= UNTAKEN_MAX {
			let evict = self.untaken.iter()
				.filter(|(k, _)| self.fast_retry.get(*k).copied().unwrap_or(0) == 0)
				.min_by(|(ka, ta), (kb, tb)| ta.cmp(tb).then_with(|| ka.cmp(kb)))
				.map(|(k, _)| k.clone())
				.or_else(|| if fast {
					self.untaken.iter()
						.min_by(|(ka, ta), (kb, tb)| {
							let ra = self.fast_retry.get(*ka).copied().unwrap_or(0);
							let rb = self.fast_retry.get(*kb).copied().unwrap_or(0);
							ra.cmp(&rb).then_with(|| ta.cmp(tb)).then_with(|| ka.cmp(kb))
						})
						.map(|(k, _)| k.clone())
				} else {
					None
				});
			let Some(oldest) = evict else {
				// Low-priority catch-up insert when all slots hold active
				// `fast_retry` entries: drop overflow rather than evicting an
				// active prompt-retry leaf.
				return false;
			};
			self.untaken.remove(&oldest);
			self.fast_retry.remove(&oldest);
			Self::prune_and_insert(&mut self.evicted_untaken, oldest, now, EVICTED_UNTAKEN_MAX);
		}
		self.evicted_untaken.remove(&id);
		self.untaken.insert(id.clone(), now);
		if fast {
			self.fast_retry.insert(id, UNTAKEN_FAST_RETRIES);
			self.pass_retry_after = None;
		}
		true
	}

	/// Records or extends an unresolved same-owner-key resting-order conflict
	/// group bounded to `CONFLICT_GROUPS_MAX` and `CONFLICT_IDS_PER_KEY_MAX`.
	fn record_conflict(&mut self, owner_hex: String, ids: impl IntoIterator<Item = String>, now: u64) {
		self.prune(now);
		if let Some((_, existing)) = self.conflicts.get_mut(&owner_hex) {
			for id in ids {
				if existing.len() >= CONFLICT_IDS_PER_KEY_MAX {
					break;
				}
				existing.insert(id);
			}
			return;
		}
		let mut set = BTreeSet::new();
		for id in ids {
			if set.len() >= CONFLICT_IDS_PER_KEY_MAX {
				break;
			}
			set.insert(id);
		}
		if set.is_empty() {
			return;
		}
		while self.conflicts.len() >= CONFLICT_GROUPS_MAX {
			let Some(oldest) = self.conflicts.iter()
				.min_by(|(ka, (ta, _)), (kb, (tb, _))| ta.cmp(tb).then_with(|| ka.cmp(kb)))
				.map(|(k, _)| k.clone()) else {
				break;
			};
			self.conflicts.remove(&oldest);
		}
		self.conflicts.insert(owner_hex, (now, set));
	}

	/// Clears any remembered conflict group for `owner_hex` once resolved.
	fn clear_conflict(&mut self, owner_hex: &str) -> bool {
		self.conflicts.remove(owner_hex).is_some()
	}

	/// Inserts `id` at `now` into the bounded 24-hour `refused` set if absent
	/// (pruning expired entries and evicting the oldest if at `REFUSED_IDS_MAX`).
	/// Returns `true` only when `id` was newly added.
	fn insert_refused(&mut self, id: String, now: u64) -> bool {
		Self::prune_and_insert(&mut self.refused, id, now, REFUSED_IDS_MAX)
	}

	/// Inserts `id` at `now` into a bounded timestamp map if absent (pruning
	/// expired entries and evicting the oldest if at `max`). Returns `true`
	/// only when `id` was newly added.
	fn prune_and_insert(map: &mut BTreeMap<String, u64>, id: String, now: u64, max: usize) -> bool {
		map.retain(|_, t| now.saturating_sub(*t) < UNTAKEN_ASKED_FOR);
		if map.contains_key(&id) {
			return false;
		}
		while map.len() >= max {
			let Some(oldest) = map.iter().min_by(|(ka, ta), (kb, tb)| ta.cmp(tb).then_with(|| ka.cmp(kb))).map(|(k, _)| k.clone()) else {
				break;
			};
			map.remove(&oldest);
		}
		map.insert(id, now);
		true
	}
}

/// A catch-up's read under way.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct CatchUpPass {
	/// Past a settled cursor: where it reads on from.
	#[serde(default)]
	since: Option<String>,
	/// Whether it started from the first leaf.
	#[serde(default)]
	whole: bool,
	/// A read of every page from the first, of an operator without settled
	/// cursors: the cursor it reads on after.
	#[serde(default)]
	after: Option<i64>,
	/// The held coins and the untaken leaves still to ask about.
	#[serde(default)]
	held: Vec<String>,
	#[serde(default)]
	ids: Vec<String>,
	/// Untaken leaf ids already asked in this pass, so `fast_retry` decrements
	/// only for ids this pass actually retried.
	#[serde(default)]
	tried_ids: Vec<String>,
	/// Pages read so far.
	#[serde(default)]
	pages: u32,
	/// When it started (Unix seconds).
	#[serde(default)]
	started: u64,
}

/// A settled cursor as `leaf_data` names it: `"0"`, `"<epoch>:W<xid>:<seq>"`
/// (a read from the first leaf under way) or `"<epoch>:<xid>.<seq>"`; its
/// epoch, whether it is under way, and its transaction and `seq`.
fn settled_position(c: &str) -> Option<(&str, bool, u64, i64)> {
	let (e, rest) = c.split_once(':')?;
	match rest.strip_prefix('W') {
		Some(w) => {
			let (x, q) = w.split_once(':')?;
			Some((e, true, x.parse().ok()?, q.parse().ok()?))
		},
		None => {
			let (x, q) = rest.split_once('.')?;
			Some((e, false, x.parse().ok()?, q.parse().ok()?))
		},
	}
}

/// Whether `c` names a read from the first leaf under way.
fn is_whole_cursor(c: &str) -> bool {
	settled_position(c).is_some_and(|p| p.1)
}

/// Whether `next`, the cursor a read past `since` answered, is past it: any
/// cursor after `"0"` or after one of another epoch (the operator's
/// database restored meanwhile, a read from the first leaf again); a read
/// from the first leaf under way on to a later `seq` of the same start, or
/// to its end (a settled cursor); a settled cursor on to a later
/// transaction and `seq`.
fn settled_advances(since: &str, next: &str) -> bool {
	let Some((ne, nw, nx, nq)) = settled_position(next) else { return false };
	if since == "0" {
		return true;
	}
	let Some((se, sw, sx, sq)) = settled_position(since) else { return true };
	if se != ne {
		return true;
	}
	match (sw, nw) {
		(true, true) => nx == sx && nq > sq,
		(true, false) => true,
		(false, false) => (nx, nq) > (sx, sq),
		(false, true) => false,
	}
}

/// The wall clock, in Unix seconds.
fn unix_now() -> u64 {
	web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Where the wallet keeps the coins held out as spent elsewhere, each with
/// the median time its hold ends ([`Wallet::spent_elsewhere`]).
const SPENT_ELSEWHERE: &str = "spent_elsewhere";

/// Whether served entry `e`'s record matches the held coin `c` (an
/// empty-record batch/history entry carries no distinct record to conflict
/// with `c`, and `restore_given` checks owner signatures against `c`).
/// For round leaves (`CoinRecord::Leaf` / `CoinRecord::Accumulator`), compares
/// the decoded [`NewRecord`] identity so re-signed exit authorisations still
/// match the same leaf while any different leaf served under `c.leaf_id` is
/// rejected.
fn entry_matches_held(e: &Value, c: &super::store::CoinRow) -> bool {
	let raw = e["record"].as_str().unwrap_or("");
	if raw.is_empty() {
		return true;
	}
	let Ok(bytes) = unhex(raw) else { return false };
	if c.record.is_empty() {
		return false;
	}
	if c.record == bytes {
		return true;
	}
	let Ok(held_rec) = CoinRecord::from_bytes(&c.record) else { return false };
	if held_rec.to_bytes().ok().as_deref() == Some(bytes.as_slice()) {
		return true;
	}
	let Ok(served_rec) = CoinRecord::from_bytes(&bytes) else { return false };
	match (NewRecord::of_coin(&held_rec), NewRecord::of_coin(&served_rec)) {
		(Some((held_new, _, _)), Some((served_new, _, _))) => served_new == held_new,
		_ => false,
	}
}

/// Canonical JSON representation for exact-entry deduplication, independent of
/// object key order.
fn canonical_json(v: &Value) -> String {
	match v {
		Value::Object(map) => {
			let sorted: BTreeMap<&String, &Value> = map.iter().collect();
			let mut out = String::from("{");
			for (i, (k, val)) in sorted.into_iter().enumerate() {
				if i > 0 {
					out.push(',');
				}
				out.push_str(&serde_json::to_string(k).expect("string"));
				out.push(':');
				out.push_str(&canonical_json(val));
			}
			out.push('}');
			out
		},
		Value::Array(arr) => {
			let mut out = String::from("[");
			for (i, val) in arr.iter().enumerate() {
				if i > 0 {
					out.push(',');
				}
				out.push_str(&canonical_json(val));
			}
			out.push(']');
			out
		},
		_ => v.to_string(),
	}
}

/// Whether two served leaf JSON entries are identical apart from their `given`
/// arrays, so merging `given` never lets a malformed envelope (wrong owner,
/// nonce, kind, or signer head) shadow a valid entry for the same
/// `(leaf_id, record)`.
fn same_entry_ignoring_given(a: &Value, b: &Value) -> bool {
	if a == b {
		return true;
	}
	let (Some(ma), Some(mb)) = (a.as_object(), b.as_object()) else {
		return false;
	};
	ma.iter().filter(|(k, _)| k.as_str() != "given").all(|(k, v)| mb.get(k) == Some(v))
		&& mb.iter().filter(|(k, _)| k.as_str() != "given").all(|(k, v)| ma.get(k) == Some(v))
}

/// Appends `other["given"]` items onto `base["given"]`, so `restore_given`
/// processes all distinct entries for one held coin in a single call
/// (participations before transfers).
fn merge_given(base: &mut Value, other: &Value) {
	let Some(more) = other["given"].as_array() else { return };
	if more.is_empty() {
		return;
	}
	if !base["given"].is_array() {
		base["given"] = Value::Array(vec![]);
	}
	if let Some(arr) = base["given"].as_array_mut() {
		arr.extend(more.iter().cloned());
	}
}

/// Every predecessor order coin id explicitly spent in the verified fill
/// lineage of `valid`.
pub(crate) fn rest_spent_order_ids(valid: &ValidCoin) -> BTreeSet<String> {
	let mut ids = BTreeSet::new();
	let mut cur = valid;
	while let ValidOrigin::Fill { order, .. } = &cur.origin {
		ids.insert(order.id.to_string());
		cur = order;
	}
	ids
}

/// Every coin id spent across every ancestor `ValidOrigin::Fill` in `valid`'s
/// verified lineage: every ancestor predecessor `order.id` and every ancestor
/// fill's taker `inputs` ids (including nested fills in taker inputs),
/// deduplicated.
pub(crate) fn fill_spent_ids(valid: &ValidCoin) -> BTreeSet<String> {
	let mut ids = BTreeSet::new();
	let mut stack = vec![valid];
	while let Some(cur) = stack.pop() {
		if let ValidOrigin::Fill { order, inputs, .. } = &cur.origin {
			ids.insert(order.id.to_string());
			stack.push(order);
			for i in inputs {
				ids.insert(i.coin.id.to_string());
				stack.push(&i.coin);
			}
		}
	}
	ids
}

/// Owner nonces of every coin record spent by `record` (direct inputs for a
/// transfer; every ancestor `order` and taker `inputs` recursively for a fill),
/// used as a fast pre-filter before full validation.
fn record_spent_nonces(record: &CoinRecord) -> Vec<[u8; 32]> {
	let mut out = vec![];
	match record {
		CoinRecord::Transfer(t) => {
			for i in &t.inputs {
				out.push(owner_of(&i.coin).1);
			}
		},
		CoinRecord::Fill(_) => {
			let mut stack = vec![record];
			while let Some(cur) = stack.pop() {
				if let CoinRecord::Fill(f) = cur {
					out.push(owner_of(&f.fill.order).1);
					stack.push(&f.fill.order);
					for i in &f.fill.inputs {
						out.push(owner_of(&i.coin).1);
						stack.push(&i.coin);
					}
				}
			}
		},
		_ => {},
	}
	out
}

/// Whether a stored coin state is non-spendable (`lost`, `spent`, `given`,
/// `forfeited`, `exited`), as opposed to a live, pending, lock, or in-flight
/// spendable state.
fn is_non_spendable_state(state: &str) -> bool {
	matches!(state, "lost" | "spent" | "given" | "forfeited" | "exited")
}

type ChainCommitErr = (String, CoinMiss, Vec<PreparedCoin>);

impl Wallet {
	/// After the operator refused a spend of this store's because coin
	/// `leaf` of the wallet's own is spent already (`double_spend`), by
	/// nothing this store did: another store of the mnemonic (a second
	/// device) gave it to a round or paid with it. The wallet reads what the
	/// other stores did at once, so it stops counting the coin and holds
	/// what replaced it (arca #839). While that other store's round is not
	/// final its participation is not released and the catch-up finds
	/// nothing yet: the coin is then held out of every spend
	/// ([`Self::spent_elsewhere`]), so no quote or spend offers it again
	/// meanwhile.
	///
	/// The hold is the operator's word with an age, never a state of the
	/// coin: it lasts at most as long as a round of the operator's takes to
	/// be final from now (the wait the wallet states for it), and ends
	/// sooner when a catch-up settles the coin or the operator serves it
	/// live again (the other device's participation withdrawn or voided, its
	/// round dropped). Only a new refusal sets it again. So an operator that
	/// answers `double_spend` falsely costs the wallet at most that one wait
	/// per coin per refusal; and no hold touches the coin's exit.
	pub(crate) fn caught_up_after_spent(&mut self, leaf: &str) -> Result<(), Error> {
		let info = self.server_info()?;
		let now = self.now()?.to_consensus_u32();
		let wait = self.final_within(&info, None)?.most;
		let mut holds = self.spent_elsewhere_holds()?;
		holds.insert(leaf.to_string(), now.saturating_add(u32::try_from(wait).unwrap_or(u32::MAX)));
		self.store.set_meta(SPENT_ELSEWHERE, &json!(holds).to_string())?;
		match self.settle_spent_elsewhere() {
			Ok(Some(_)) => {},
			Ok(None) => {
				if let Err(c) = self.catch_up_served() {
					self.store.refused("the catch-up after a coin spent elsewhere", &c.to_string())?;
				}
			},
			Err(c) => {
				self.store.refused("the catch-up after a coin spent elsewhere", &c.to_string())?;
			},
		}
		Ok(())
	}

	/// The coins of the wallet's own that the operator refused to spend as
	/// spent already, held out until their hold ends: still live or pending
	/// here, their hold's time not passed, and no catch-up having settled
	/// them or found them live again. No spend takes them, and nothing counts
	/// them as spendable now; a spend short without them waits for them
	/// ([`Error::SettleFirst`]) for at most what is left of the hold, and
	/// `sync` and `settle_first` catch up while any is held.
	pub(crate) fn spent_elsewhere(&self) -> Result<BTreeSet<String>, Error> {
		Ok(self.spent_elsewhere_until()?.into_keys().collect())
	}

	/// [`Self::spent_elsewhere`], each with the median time its hold ends.
	pub(crate) fn spent_elsewhere_until(&self) -> Result<BTreeMap<String, u32>, Error> {
		let holds = self.spent_elsewhere_holds()?;
		if holds.is_empty() {
			return Ok(holds);
		}
		let now = self.now()?.to_consensus_u32();
		let mut out = BTreeMap::new();
		for (l, until) in holds {
			if until > now && self.store.coin(&l)?.is_some_and(|c| matches!(c.state.as_str(), "live" | "pending")) {
				out.insert(l, until);
			}
		}
		Ok(out)
	}

	/// Every hold kept, ended or not. A list of a build that kept no end
	/// time reads as ended.
	fn spent_elsewhere_holds(&self) -> Result<BTreeMap<String, u32>, Error> {
		let Some(v) = self.store.meta(SPENT_ELSEWHERE)? else { return Ok(BTreeMap::new()) };
		if let Ok(m) = serde_json::from_str::<BTreeMap<String, u32>>(&v) {
			return Ok(m);
		}
		Ok(BTreeMap::new())
	}

	/// A catch-up while a coin is held out as spent elsewhere
	/// ([`Self::spent_elsewhere`]), whenever it is asked, not once every ten
	/// minutes; what it found, or `None` when no coin is held out. A held
	/// coin the operator serves live again is no longer held: the round that
	/// spent it elsewhere is not going ahead.
	pub(crate) fn settle_spent_elsewhere(&mut self) -> Result<Option<Value>, Error> {
		let held = self.spent_elsewhere_until()?;
		if held.is_empty() {
			self.store.set_meta(SPENT_ELSEWHERE, "{}")?;
			return Ok(None);
		}
		let (v, served) = self.catch_up_served()?;
		let live: BTreeSet<&str> = served.iter().filter(|e| e["state"] == "live").filter_map(|e| e["leaf_id"].as_str()).collect();
		let mut lifted = vec![];
		let mut keep = BTreeMap::new();
		for (l, until) in held {
			if live.contains(l.as_str()) {
				lifted.push(l);
			} else {
				keep.insert(l, until);
			}
		}
		self.store.set_meta(SPENT_ELSEWHERE, &json!(keep).to_string())?;
		// What is still held is what the catch-up left live or pending.
		let still = self.spent_elsewhere_until()?;
		self.store.set_meta(SPENT_ELSEWHERE, &json!(still).to_string())?;
		let mut v = v;
		if !lifted.is_empty() {
			v["live_again"] = json!(lifted);
		}
		Ok(Some(v))
	}

	/// Restores the wallet from what its mnemonic names: every leaf the server
	/// serves to its mailbox key, each checked as the module documentation
	/// says, then the mailbox, then a `sync`. Run on a wallet created from a
	/// mnemonic; run again, it takes only what it does not hold. Refuses, and
	/// restores nothing, while the operator's keeper set is not acknowledged.
	pub fn restore(&mut self) -> Result<Value, Error> {
		self.restore_with(false)
	}

	/// [`Self::restore`]; with `at_once`, every coin served is checked
	/// before it returns, the wallet's history with the rest, and its `sync`
	/// makes the watchtowers' deposits: for a program that wants the whole
	/// history checked before anything else, at the cost of the time it
	/// takes.
	pub fn restore_with(&mut self, at_once: bool) -> Result<Value, Error> {
		let mut steps = super::exit::Steps::start(self);
		let info = self.server_info()?;
		let (entries, served_receives, read_note) = self.read_served()?;
		steps.lap(self, "read");
		// The coins that make the balance now first; the coins the server
		// serves as given up for good after, a step at each sync.
		// The keepers are checked over everything served, before anything is
		// taken: a head acknowledged by a key outside the set refuses the
		// whole restore, whichever coin it comes with.
		self.keepers_acknowledged(&info, &entries)?;
		self.no_foreign_acks(&info, &entries)?;
		// At most HISTORY_MOST coins are left to the history: past that, every
		// coin served is checked before the restore returns, as at once.
		let (now_entries, history, over) = match at_once {
			true => (entries.clone(), vec![], None),
			false => history_at_most(&entries, self.split_history(&entries)?),
		};
		self.keep_history(&history)?;
		let TakenServed { mut restored, not_recovered, mut notes, given_elsewhere: _, misses: _, batch_stubs: _, .. } =
			self.take_served(&info, &now_entries, &served_receives, false, Some(&mut steps))?;
		// A coin taken at once that a coin before it brought in (a refresh
		// it completed recovered it from the published tree) was held when
		// its turn came: how it was given up is applied now.
		let (_, settled) = self.settle_held_history(&now_entries)?;
		notes.extend(settled);
		let (history, settled) = self.settle_held_history(&history)?;
		notes.extend(settled);
		self.keep_history(&history)?;
		let now = self.now()?;

		// The mailbox, from its start: a coin held is held, one paid to a key
		// of the mnemonic and never read is taken.
		self.adopting.set(true);
		let mailbox_read = self.mailbox();
		self.adopting.set(false);
		let mailbox_read = mailbox_read.unwrap_or_else(|e| json!({"error": e.to_string()}));
		steps.lap(self, "mailbox");
		// A leaf of a payment over Lightning another store of the mnemonic
		// made, which the mailbox brought as a coin (made after the leaves
		// served were read), or a store held from before: as the payment
		// stands, never counted (arca #907).
		notes.extend(self.settle_unrecorded_sends()?);
		steps.lap(self, "unrecorded_sends");

		// The chain is read from the oldest base on, the history's included
		// (as the server names them; each step lowers it again from the
		// coins it checked); the schedule holds at a day while a request
		// handed out before may still be paid.
		let named: BTreeSet<Txid> = history.iter().flat_map(Self::served_bases).filter_map(|t| Txid::from_str(&t).ok()).collect();
		self.lower_birthday(&named.into_iter().collect::<Vec<_>>())?;
		let until = now.to_consensus_u32().saturating_add(super::wallet::REQUEST_HOLDS);
		let held_until: u32 = self.store.meta(RESTORED_UNTIL)?.and_then(|v| v.parse().ok()).unwrap_or(0);
		self.store.set_meta(RESTORED_UNTIL, &until.max(held_until).to_string())?;
		steps.lap(self, "birthday");

		// One line per coin not recovered, its reasons together.
		let mut merged: Vec<Value> = vec![];
		for m in not_recovered {
			match merged.iter_mut().find(|x| x["leaf_id"] == m["leaf_id"]) {
				Some(x) if x["why"] != m["why"] => x["why"] = json!(format!("{}; {}", x["why"].as_str().unwrap_or(""), m["why"].as_str().unwrap_or(""))),
				Some(_) => {},
				None => merged.push(m),
			}
		}
		let not_recovered = merged;
		// Each coin as the restore left it, how it was given up applied.
		for v in restored.iter_mut() {
			if let Some(c) = self.store.coin(v["leaf_id"].as_str().unwrap_or(""))? {
				v["state"] = json!(c.state);
			}
		}
		// Each channel leaf held: every state of it both sides signed read and
		// checked, and its latest note, before the sync deposits it.
		let channels = self.restore_channels()?;
		steps.lap(self, "channels");
		// Offline-refresh plans bound to the mailbox key: kept, their keys
		// checked against the mnemonic; `sync` takes up each step whose round
		// is final.
		let plans = self.restore_plans().map(Value::Array).unwrap_or_else(|e| json!({"error": e.to_string()}));
		steps.lap(self, "plans");
		// A restore has just read everything a catch-up would.
		self.store.set_meta(CAUGHT_UP, &now.to_consensus_u32().to_string())?;
		// The watchtowers' deposits are not waited for: they are noted as
		// owed, made at once after the restore returns (the command
		// `deposits`), and first by any `sync` while they are owed.
		if !at_once {
			self.store.set_meta(super::tower::DEPOSITS_OWED, &now.to_consensus_u32().to_string())?;
		}
		let sync = self.sync_with(true, at_once, false, None)?;
		steps.lap(self, "sync");
		let left = self.history_left()?;
		let mut history = json!({"left": left, "loading": left > 0, "note": self.spelling.say(HISTORY_NOTE)});
		if let Some(n) = over {
			history["checked_at_once"] = json!(n);
			history["most"] = json!(HISTORY_MOST);
		}
		let mut out = json!({
			"served": entries.len(), "restored": restored, "not_recovered": not_recovered, "notes": notes, "mailbox": mailbox_read,
			"plans": plans, "history": history,
			"requests": {"lapses_at": until.max(held_until), "note": self.spelling.say(RESTORED_NOTE)},
			"sync": sync,
		});
		if !at_once {
			out["deposits"] = json!({"owed": true, "note": self.spelling.say(DEPOSITS_NOTE)});
		}
		if let Some(c) = channels {
			out["channels"] = c;
		}
		if let Some(n) = read_note {
			out["note"] = json!(n);
		}
		out["cost_by_step"] = steps.done();
		Ok(out)
	}

	/// What a restore does for the channel leaves it holds: each one read
	/// from the operator ([`Wallet::channel_sync`]: every state both sides
	/// signed, each checked and kept, and the latest note), whatever it is
	/// now (live, on its way home on the chain, given up to a participation,
	/// held under a forfeit, pending its round): any of them may still come
	/// home by its exit, which answers only from what the wallet keeps. And
	/// the note that its balance rests on the operator's answer
	/// ([`CHANNELS_NOTE`]). `None` when the wallet holds no channel leaf.
	pub(crate) fn restore_channels(&self) -> Result<Option<Value>, Error> {
		let mut synced = vec![];
		let mut held = false;
		for c in self.store.coins_not_in(&super::store::GONE)? {
			if self.channel_worth(&c)?.is_none() {
				continue;
			}
			held = true;
			let mut v = self.channel_sync(&c.leaf_id).unwrap_or_else(|e| json!({"leaf_id": c.leaf_id, "error": e.to_string()}));
			v["coin_state"] = json!(c.state);
			synced.push(v);
		}
		Ok(held.then(|| json!({"synced": synced, "note": self.spelling.say(CHANNELS_NOTE)})))
	}

	/// Restores the wallet's leaves from published trees alone (`trees`,
	/// each as `/v1/tree` serves it, from any copy of it), the server not
	/// asked: for a wallet whose operator is unreachable. Every tree is
	/// rebuilt and checked as a restore through the server checks it
	/// ([`super::round::rebuild_batch`]); a tree of another chain, or one
	/// that does not build, is refused and named. A leaf is the wallet's when
	/// its owner nonce carries the wallet's tag ([`super::keys::Keys::drew`]),
	/// one HMAC a leaf; with `untagged`, also when its owner key is the key
	/// its nonce derives, one derivation a leaf, for leaves made before
	/// nonces were tagged. Each leaf of the wallet's is then taken as
	/// [`Self::leaf_from_tree`] takes one: against the round on the chain,
	/// with the preimage the tree published and the unroll authorisations the
	/// mnemonic signs again. A leaf held already is left as it is.
	pub fn restore_from_trees(&mut self, trees: &[Value], untagged: bool) -> Result<Value, Error> {
		let now = self.now()?;
		let genesis = self.genesis.genesis_hash().to_string();
		let mut built: BTreeMap<(String, u32), (Value, Batch)> = BTreeMap::new();
		let (mut restored, mut not_recovered, mut refused, mut looked) = (vec![], vec![], vec![], 0usize);
		for t in trees {
			let (Some(txid), Some(vout)) = (t["round_txid"].as_str(), t["batch_vout"].as_u64().and_then(|v| u32::try_from(v).ok())) else {
				refused.push(json!({"why": "not a published tree: it names no round_txid and batch_vout"}));
				continue;
			};
			let at = format!("{}:{}", txid, vout);
			if t["genesis_hash"].as_str() != Some(genesis.as_str()) {
				refused.push(json!({"tree": at, "why": format!("a tree of the chain of genesis {}; this wallet is on {}", t["genesis_hash"], genesis)}));
				continue;
			}
			let batch = match super::round::rebuild_batch(t) {
				Ok(b) => b,
				Err(e) => {
					refused.push(json!({"tree": at, "why": e.to_string()}));
					continue;
				},
			};
			built.insert((txid.to_string(), vout), (t.clone(), batch));
			for (i, l) in t["leaves"].as_array().map(Vec::as_slice).unwrap_or_default().iter().enumerate() {
				looked += 1;
				let Ok(nonce) = unhex32(l["owner_nonce"].as_str().unwrap_or("")) else { continue };
				let mine = self.keys.drew(&nonce)?
					|| (untagged && l["owner"].as_str() == Some(hex(&self.keys.leaf_xonly(&nonce)?.serialize()).as_str()));
				if !mine {
					continue;
				}
				match self.restore_tree_leaf(&mut built, txid, vout, i, &nonce, now) {
					Ok(v) => restored.push(v),
					Err(why) => not_recovered.push(json!({"tree": at, "leaf_index": i, "why": why})),
				}
			}
		}
		Ok(json!({
			"trees": trees.len(), "leaves_looked_at": looked, "restored": restored, "not_recovered": not_recovered, "refused": refused,
			"note": self.spelling.say(OFFLINE_NOTE),
		}))
	}

	/// Takes leaf `index` of the published tree of `txid:vout` (in `trees`),
	/// the wallet's under its key of `nonce`: checked against the chain as a
	/// held coin is, and kept `live` or `pending` as the chain stands (or
	/// `spent` if a held fill already spent it).
	fn restore_tree_leaf(&mut self, trees: &mut BTreeMap<(String, u32), (Value, Batch)>, txid: &str, vout: u32, index: usize, nonce: &[u8; 32],
		now: MedianTime) -> Result<Value, String>
	{
		let (record, _) = self.leaf_from_tree(trees, txid, vout, index, nonce, None, now).map_err(|m| m.why)?;
		let owner = self.keys.leaf_xonly(nonce).map_err(|e| e.to_string())?;
		let a = self.checked_as_held(&record, &owner, nonce, now).map_err(|m| m.why)?;
		let id = a.valid.id.to_string();
		let out = |state: &str| json!({"leaf_id": id, "asset": a.valid.asset.to_string(), "value": a.valid.value, "state": state,
			"batch": format!("{}:{}", txid, vout), "leaf_index": index});
		if let Some(c) = self.store.coin(&id).map_err(|e| e.to_string())? {
			return Ok(out(&c.state));
		}
		let state = self.commit_tree_record(&owner, nonce, &record, &a, now)?;
		Ok(out(&state))
	}

	/// Atomically commits a validated coin record for `restore_tree_leaf`
	/// (enforcing single-use owner key, salt uniqueness, `move_nonce` on an
	/// already-`used` nonce for `FillLeaf::Rest`, `fill_spent_ids` recording
	/// and marking, checking whether an already-held fill spent this coin, and
	/// superseding reopened-nonce predecessors).
	fn commit_tree_record(&mut self, owner: &XOnlyPublicKey, nonce: &[u8; 32], record: &CoinRecord, a: &super::wallet::Assessed,
		now: MedianTime) -> Result<String, String>
	{
		let id = a.valid.id.to_string();
		self.check_single_use_owner_key(owner, nonce, &id, record, &a.valid)?;
		if let Some(prev_id) = self.store.salt_used(&a.valid.leaf.salt).map_err(|e| e.to_string())? {
			return Err(format!("the coin's salt is that of coin {} the wallet has held: its old pairs would spend it", prev_id));
		}
		let (state, note) = if a.all_final() { ("live", String::new()) } else { ("pending", format!("waiting: {}", a.waiting())) };
		let mut row = self.row(record, a, state, &note).map_err(|e| e.to_string())?;
		let fill_spent: Vec<String> = fill_spent_ids(&a.valid).into_iter().collect();
		let prior_fill_spender = self.held_fill_spender(&id, nonce, now).map_err(|e| e.to_string())?;
		self.store.atomically(|s| {
			let existing = s.nonce(nonce)?;
			if existing.is_none() {
				s.put_nonce(nonce, &owner.serialize(), "restored")?;
			}
			if let Some(by_fill) = prior_fill_spender.clone().or(s.fill_spent_by(&id)?) {
				row.state = "spent".to_string();
				row.spent_by = Some(format!("fill creating {}", by_fill));
				row.note.clear();
			}
			s.put_coin(&row)?;
			if existing.as_ref().is_some_and(|n| n.state != "pending") {
				s.move_nonce(nonce, &id)?;
			} else {
				s.use_nonce(nonce, &id)?;
			}
			s.record_fill_spends(&fill_spent, &id)?;
			for l in &fill_spent {
				if s.coin(l)?.is_some_and(|c| c.state != "spent") {
					s.set_coin_spent(l, &format!("fill creating {}", id))?;
				}
			}
			s.supersede_reopened_nonce_coins(&owner.serialize(), &id)?;
			Ok(())
		}).map_err(|e| e.to_string())?;
		Ok(row.state)
	}

	/// Returns the leaf id of an already-held fill coin whose verified fill
	/// lineage spends `leaf_id`, consulting the persisted `fill_spent` index
	/// first and falling back to scanning held `CoinRecord::Fill` coins for
	/// stores upgraded before the index existed. When a held fill coin
	/// references `owner_nonce` and cannot currently be revalidated against
	/// the chain, propagates a passing error instead of returning `Ok(None)`
	/// so an incoming ancestor input never silently lands `live`.
	pub(crate) fn held_fill_spender(&mut self, leaf_id: &str, owner_nonce: &[u8; 32], now: MedianTime) -> Result<Option<String>, Error> {
		if let Some(by) = self.store.fill_spent_by(leaf_id)? {
			if self.store.coin(leaf_id)?.is_some_and(|c| !matches!(c.state.as_str(), "spent" | "lost" | "exited")) {
				self.store.set_coin_spent(leaf_id, &format!("fill creating {}", by))?;
			}
			return Ok(Some(by));
		}
		for c in self.store.coins()? {
			let Ok(record) = Self::record_of(&c) else { continue };
			if !matches!(record, CoinRecord::Fill(_)) || !record_spent_nonces(&record).contains(owner_nonce) {
				continue;
			}
			if self.store.has_fill_spends_by(&c.leaf_id)? {
				continue;
			}
			let bases = self.accepted_bases(&record, &c.bases)
				.map_err(|e| Error::Missing(format!("cannot load bases for held fill coin {} for fill-spend check: {}", c.leaf_id, e)))?;
			let valid = self.resolve(&record, &bases, &self.followed_policy(c.expiry, now))
				.map_err(|e| Error::Missing(format!("cannot verify held fill coin {} for fill-spend check: {}", c.leaf_id, e)))?;
			let spent = fill_spent_ids(&valid);
			let spent_vec: Vec<String> = spent.iter().cloned().collect();
			let spender_id = c.leaf_id.clone();
			self.store.atomically(|s| {
				s.record_fill_spends(&spent_vec, &spender_id)?;
				for sid in &spent_vec {
					if s.coin(sid)?.is_some_and(|x| !matches!(x.state.as_str(), "spent" | "lost" | "exited")) {
						s.set_coin_spent(sid, &format!("fill creating {}", spender_id))?;
					}
				}
				Ok(())
			})?;
			if spent.contains(leaf_id) {
				return Ok(Some(c.leaf_id));
			}
		}
		Ok(None)
	}

	/// Refuses a second distinct coin under an owner key the store already
	/// holds (whether under the same or another nonce, and regardless of
	/// whether the operator enforces `key_reused`), except for the two
	/// protocol cases that legitimately reuse a key without creating two
	/// simultaneously spendable coins:
	///
	/// 1. A verified `FillLeaf::Rest` remainder under its order's key (across
	///    devices regardless of local nonce `purpose`), ONLY when every
	///    existing spendable coin under that owner key (and the nonce's
	///    current `leaf_id` when the nonce is `used`) is explicitly spent by
	///    the fill's verified origin lineage.
	/// 2. A replacement leaf under a reopened `pending` nonce (`leaf_id IS
	///    NULL`, as after `wait_on_nonce`), ONLY when every existing coin
	///    under that owner key is non-spendable (`lost`, `spent`, `given`,
	///    `forfeited`, `exited`).
	pub(crate) fn check_single_use_owner_key(&self, owner: &XOnlyPublicKey, nonce: &[u8; 32], actual: &str, record: &CoinRecord,
		valid: &ValidCoin) -> Result<(), String>
	{
		let by_key = self.store.nonce_by_owner_key(&owner.serialize()).map_err(|e| e.to_string())?;
		let is_rest = matches!(record, CoinRecord::Fill(f) if matches!(f.leaf, arca_covenant::transfer::FillLeaf::Rest { .. }));
		let rest_spent = if is_rest { rest_spent_order_ids(valid) } else { BTreeSet::new() };
		let other_coins = self.store.other_coins_for_owner_key(&owner.serialize(), actual).map_err(|e| e.to_string())?;
		let active_others: Vec<&str> = other_coins.iter()
			.filter(|(_, state)| !is_non_spendable_state(state))
			.map(|(id, _)| id.as_str())
			.collect();
		if let Some(n) = &by_key {
			if n.nonce != *nonce {
				let held = n.leaf_id.as_deref().map(|l| format!(" (the wallet holds {})", l)).unwrap_or_default();
				return Err(format!("a second coin for the single-use key {}{}", owner, held));
			}
			let nonce_in_use = n.state != "pending" || n.leaf_id.is_some();
			if nonce_in_use {
				if !is_rest {
					let held = n.leaf_id.as_deref().map(|l| format!(" (the wallet holds {})", l)).unwrap_or_default();
					return Err(format!("a second coin for the single-use key {}{}", owner, held));
				}
				if let Some(prev) = n.leaf_id.as_deref().filter(|prev| *prev != actual && !rest_spent.contains(*prev)) {
					return Err(format!("a second coin for the single-use key {} (the wallet holds {})", owner, prev));
				}
			}
		}
		for other in active_others {
			if !(is_rest && rest_spent.contains(other)) {
				return Err(format!("a second coin for the single-use key {} (the wallet holds {})", owner, other));
			}
		}
		Ok(())
	}

	/// The keeper set the wallet pinned from `info` (when it was created) is
	/// acknowledged: a head of the operator's signer's record it shows (its
	/// latest, in `info`, or one a coin it serves rests on) comes with the
	/// acknowledgements of as many of them as must hold it, and carries no
	/// acknowledgement by a key outside that set. Refuses otherwise, and the
	/// wallet restores nothing: it pins no keeper set on the operator's word.
	fn keepers_acknowledged(&self, info: &Value, entries: &[Value]) -> Result<(), Error> {
		let (keys, required) = self.keepers()?;
		if keys.is_empty() {
			return Ok(());
		}
		let latest = match self.held_outside(&info["signer_record"]) {
			Ok(()) if self.check_head_no_foreign_acks(&keys, &info["signer_record"]).is_ok() => return Ok(()),
			Ok(()) => "head carries a foreign keeper acknowledgement".to_string(),
			Err(why) => why,
		};
		for e in entries {
			for h in [&e["made_by"]["signer_record"], &e["batch"]["signer_record"]] {
				if !h.is_null() && self.held_outside(h).is_ok() && self.check_head_no_foreign_acks(&keys, h).is_ok() {
					return Ok(());
				}
			}
		}
		Err(Error::Refused(format!("the operator names {} keeper(s), {} of them required, and no head of its signer's record it shows comes \
			with their acknowledgements ({}): the wallet pins no keeper set on the operator's word, and restores nothing", keys.len(), required,
			latest)))
	}

	/// Verifies that a single signer-record head `h` carries no valid
	/// acknowledgement signed by a key outside `keys`.
	fn check_head_no_foreign_acks(&self, keys: &[XOnlyPublicKey], h: &Value) -> Result<(), String> {
		if h.is_null() {
			return Ok(());
		}
		let (Some(entry), Some(hash)) = (h["entry"].as_u64(), h["hash"].as_str().and_then(|x| unhex32(x).ok())) else {
			return Ok(());
		};
		for a in h["acks"].as_array().cloned().unwrap_or_default() {
			let Some(k) = a["key"].as_str().and_then(|k| XOnlyPublicKey::from_str(k).ok()) else { continue };
			if keys.contains(&k) {
				continue;
			}
			let (Some(n), Some(s)) = (a["nonce"].as_str().and_then(|n| unhex32(n).ok()), signature(&a["signature"])) else { continue };
			if arca_covenant::sign::verify_digest(&s, &super::client::keeper_ack_digest(&self.genesis, &self.operator, entry, &hash, &n), &k) {
				return Err(format!("entry {} of the operator's signer's record is acknowledged by keeper {}, which the operator \
					does not name among its keepers ({} named): the keeper set it shows is not its own, so the wallet pins none and restores \
					nothing", entry, k, keys.len()));
			}
		}
		Ok(())
	}

	/// No head the operator shows is acknowledged by a key outside the keeper
	/// set the wallet pinned: a keeper's acknowledgement over a head of this
	/// operator's record, by a key the operator does not name, shows the set
	/// it names is not its own. Refuses, and restores nothing.
	fn no_foreign_acks(&self, info: &Value, entries: &[Value]) -> Result<(), Error> {
		let (keys, _) = self.keepers()?;
		self.check_head_no_foreign_acks(&keys, &info["signer_record"]).map_err(Error::Refused)?;
		for e in entries {
			self.check_head_no_foreign_acks(&keys, &e["batch"]["signer_record"]).map_err(Error::Refused)?;
			self.check_head_no_foreign_acks(&keys, &e["made_by"]["signer_record"]).map_err(Error::Refused)?;
		}
		Ok(())
	}

	/// The published batch at output `vout` of round `txid`, of either kind,
	/// fetched once, rebuilt from its parts and refused unless it lists what
	/// they build ([`super::round::rebuild_batch`]).
	fn published_tree<'a>(&self, trees: &'a mut BTreeMap<(String, u32), (Value, Batch)>, txid: &str, vout: u32)
		-> Result<&'a (Value, Batch), CoinMiss>
	{
		let key = (txid.to_string(), vout);
		if !trees.contains_key(&key) {
			// Asked once in a call that reads ahead ([`ReadAhead`]), answered
			// or refused.
			let read = self.read_ahead.borrow().as_ref().and_then(|r| r.trees.get(&key).cloned());
			let got = match read {
				Some(got) => got,
				None => {
					let got = self.ask_published_tree(txid, vout);
					if let Some(r) = self.read_ahead.borrow_mut().as_mut() {
						r.trees.insert(key.clone(), got.clone());
					}
					got
				},
			};
			trees.insert(key.clone(), got?);
		}
		Ok(&trees[&key])
	}

	/// The published batch at output `vout` of round `txid`, asked of the
	/// operator ([`Self::published_tree`]).
	fn ask_published_tree(&self, txid: &str, vout: u32) -> Result<(Value, Batch), CoinMiss> {
		Self::checked_tree(txid, vout, self.server.post("tree", &json!({"txid": txid, "vout": vout})))
	}

	/// The operator's answer for the published batch at output `vout` of
	/// round `txid`, asked alone or with others ([`Self::ask_trees`]),
	/// checked alike: refused unless it is that batch's and lists what its
	/// parts build ([`super::round::rebuild_batch`]). Each leaf taken of it is
	/// checked against the round on the chain where it is used
	/// ([`Self::leaf_from_tree`], [`Self::rebuild_participation`]).
	fn checked_tree(txid: &str, vout: u32, answer: Result<Value, Error>) -> Result<(Value, Batch), CoinMiss> {
		let t = answer.map_err(CoinMiss::from_error)?;
		if t["round_txid"].as_str() != Some(txid) || t["batch_vout"].as_u64() != Some(vout as u64) {
			return Err(CoinMiss::passing(format!("the server published the tree of another batch than {}:{}", txid, vout)));
		}
		let tree = super::round::rebuild_batch(&t).map_err(|e| CoinMiss::passing(e.to_string()))?;
		Ok((t, tree))
	}

	/// Asks the operator at once for the published batches of `keys` (round
	/// and output) that this call has not read ahead yet
	/// ([`super::client::ServerClient::trees`]: up to 64 a request where the
	/// operator takes it, each alone where it does not), and answers each as
	/// [`Self::ask_published_tree`] answers it alone: checked alike
	/// ([`Self::checked_tree`]), nothing taken on the batch's word. In a call
	/// that reads ahead ([`ReadAhead`]) each is held there, answered or
	/// refused, as [`Self::published_tree`] holds one.
	fn ask_trees(&self, keys: impl IntoIterator<Item = (String, u32)>) -> BTreeMap<(String, u32), Result<(Value, Batch), CoinMiss>> {
		let ask: Vec<(String, u32)> = {
			let read = self.read_ahead.borrow();
			keys.into_iter().filter(|k| !read.as_ref().is_some_and(|r| r.trees.contains_key(k))).collect()
		};
		if ask.is_empty() {
			return BTreeMap::new();
		}
		let got: BTreeMap<(String, u32), Result<(Value, Batch), CoinMiss>> = self.server.trees(&ask).into_iter()
			.map(|(k, answer)| {
				let checked = Self::checked_tree(&k.0, k.1, answer);
				(k, checked)
			})
			.collect();
		if let Some(r) = self.read_ahead.borrow_mut().as_mut() {
			r.trees.extend(got.iter().map(|(k, c)| (k.clone(), c.clone())));
		}
		got
	}

	/// Asks the operator at once how each participation of `pids` that this
	/// call has not read ahead yet stands
	/// ([`super::client::ServerClient::participation_statuses`]: up to 64 a
	/// request where the operator takes it, each alone where it does not),
	/// held for the call ([`ReadAhead`]) as [`Self::participation_status`]
	/// holds one asked alone: its answer, or why there is none. Each is
	/// checked against the participation the wallet holds where it is used
	/// ([`Self::rebuild_participation`]), as one asked alone is. Not asked
	/// outside a call that reads ahead, where nothing would hold them.
	fn read_statuses_ahead(&self, pids: impl IntoIterator<Item = String>) {
		let ask: Vec<String> = {
			let read = self.read_ahead.borrow();
			let Some(r) = read.as_ref() else { return };
			pids.into_iter().filter(|p| !r.statuses.contains_key(p)).collect()
		};
		if ask.is_empty() {
			return;
		}
		let got = self.server.participation_statuses(&ask);
		if let Some(r) = self.read_ahead.borrow_mut().as_mut() {
			r.statuses.extend(got.into_iter().map(|(pid, st)| (pid, st.map_err(|e| e.to_string()))));
		}
	}

	/// How participation `pid` stands at the operator (`participation_status`),
	/// or why it said nothing: asked once in a call that reads ahead
	/// ([`ReadAhead`]).
	fn participation_status(&self, pid: &str) -> Result<Value, String> {
		if let Some(read) = self.read_ahead.borrow().as_ref().and_then(|r| r.statuses.get(pid).cloned()) {
			return read;
		}
		let st = self.server.post("participation_status", &json!({"participation_id": pid})).map_err(|e| e.to_string());
		if let Some(r) = self.read_ahead.borrow_mut().as_mut() {
			r.statuses.insert(pid.to_string(), st.clone());
		}
		st
	}

	/// The published batches the new leaves of a participation are in, by
	/// output of its round, as its rebuild reads them
	/// ([`Self::rebuild_participation`]): for each output it wants that is a
	/// leaf under a nonce, the batch output the status `st` places it in.
	fn new_leaf_batches(wanted: &[Value], st: &Value) -> BTreeSet<u32> {
		let status_outputs = st["outputs"].as_array().cloned().unwrap_or_default();
		wanted.iter().enumerate().filter(|(_, w)| w.get("offboard").is_none_or(|o| !o.is_object())
			&& unhex32(w["nonce"].as_str().unwrap_or("")).is_ok())
			.filter_map(|(j, _)| status_outputs.get(j))
			.filter_map(|o| o["leaf_index"].as_u64().and(o["batch_vout"].as_u64()).map(|v| v as u32))
			.collect()
	}

	/// A round's leaf at `index` of the batch at `vout` of round `txid`,
	/// rebuilt from the published tree and checked against the round on the
	/// chain under the wallet's key of `nonce`, with `preimage` (checked to
	/// open it) and unroll authorisations the mnemonic signs again: what the
	/// wallet holds of the leaf, the server's copy of its record not needed.
	fn leaf_from_tree(&self, trees: &mut BTreeMap<(String, u32), (Value, Batch)>, txid: &str, vout: u32, index: usize, nonce: &[u8; 32],
		preimage: Option<[u8; 32]>, now: MedianTime) -> Result<(CoinRecord, NewRecord), CoinMiss>
	{
		let (t, tree) = self.published_tree(trees, txid, vout)?;
		if index >= tree.len() {
			return Err(CoinMiss::passing(format!("the published tree of {}:{} has no leaf {}", txid, vout, index)));
		}
		let record = NewRecord::of(tree, index);
		let published = t["leaves"][index]["preimage"].as_str().and_then(|p| unhex32(p).ok());
		let preimage = preimage.or(published).ok_or_else(|| CoinMiss::passing(format!("its preimage has not gone out: the published tree of {}:{} shows none \
			for leaf {}, and the server serves no record of it", txid, vout, index)))?;
		if sha256::Hash::hash(&preimage).to_byte_array() != record.unlock_hash() {
			return Err(CoinMiss::permanent(format!("the preimage of leaf {} of {}:{} does not open its unlock hash", index, txid, vout)));
		}
		let owner = self.keys.leaf_xonly(nonce).map_err(CoinMiss::from_error)?;
		if record.owner() != owner || record.owner_nonce() != *nonce {
			return Err(CoinMiss::permanent(format!("leaf {} of the published tree of {}:{} is not under the key this wallet derives from owner nonce {}", index, txid,
				vout, hex(nonce))));
		}
		let round_txid = Txid::from_str(txid).map_err(|e| CoinMiss::permanent(e.to_string()))?;
		let round = self.chain.transaction(&round_txid).map_err(CoinMiss::from_error)?
			.ok_or_else(|| CoinMiss::passing(format!("round {} is not on the chain the node holds", txid)))?;
		let first = record.first_expiry();
		let valid = record.validate(&round, &self.followed_policy(first, now), &owner, nonce)
			.map_err(|e| CoinMiss::passing(format!("the leaf in round {} fails the wallet's checks: {}", txid, e)))?;
		let key = self.keys.leaf(nonce).map_err(CoinMiss::from_error)?;
		let at = auth_time(first, now).map_err(CoinMiss::passing)?;
		let auths = valid.sign_auths(&key, at);
		Ok((record.coin(preimage, auths).map_err(CoinMiss::from_error)?, record))
	}

	/// Restores one coin the server serves (`e`), checked: its record, its
	/// owner key, the tree for a round's leaf, the chain, and for a coin made
	/// out of round the keepers' acknowledgements of its head. Kept `live` or
	/// `pending` as the chain stands; how it was given up is looked at next.
	/// `None` for a round's leaf served without its record (its participation
	/// is followed instead); `Err` with the reason it is not taken.
	#[cfg(test)]
	fn restore_coin(&mut self, e: &Value, trees: &mut BTreeMap<(String, u32), (Value, Batch)>, now: MedianTime)
		-> Result<Option<(String, ValidCoin)>, String>
	{
		self.restore_coin_checked(e, trees, now).map(|o| o.map(|r| (r.state, r.coin))).map_err(|m| m.why)
	}

	#[cfg(test)]
	fn restore_coin_checked(&mut self, e: &Value, trees: &mut BTreeMap<(String, u32), (Value, Batch)>, now: MedianTime)
		-> Result<Option<RestoredCoin>, CoinMiss>
	{
		match self.prepare_restore_coin(e, trees, now)? {
			Some(prepared) => self.commit_prepared_coin(prepared, now, false).map(Some),
			None => Ok(None),
		}
	}

	/// Validates served coin `e` up to the single-use owner-key check and DB
	/// commit, returning `None` for record-less batch stubs (`kind: "batch"`).
	fn prepare_restore_coin(&mut self, e: &Value, trees: &mut BTreeMap<(String, u32), (Value, Batch)>, now: MedianTime)
		-> Result<Option<PreparedCoin>, CoinMiss>
	{
		let id = e["leaf_id"].as_str().unwrap_or("").to_string();
		let kind = e["kind"].as_str().unwrap_or("");
		let bytes = unhex(e["record"].as_str().unwrap_or("")).map_err(|e| CoinMiss::permanent(e.to_string()))?;
		if bytes.is_empty() {
			return match kind {
				"batch" => Ok(None),
				"transfer" if e["state"] == "pending" => Err(CoinMiss::passing("the transfer that makes it is recorded at the server and not co-signed: there is no \
					coin yet, and the wallet restored from its mnemonic holds no request to post again")),
				_ => Err(CoinMiss::passing(format!("the server serves this {} without its record: withheld; nothing is credited for it", kind))),
			};
		}
		let served = CoinRecord::from_bytes(&bytes).map_err(|e| if e.is_unknown_format() {
			CoinMiss::passing(Error::Unread(e.to_string()).to_string())
		} else {
			CoinMiss::permanent(format!("the record does not decode: {}", e))
		})?;
		let (owner, nonce) = owner_of(&served);
		if e["owner"].as_str().is_some_and(|o| o != hex(&owner.serialize())) || e["owner_nonce"].as_str().is_some_and(|n| n != hex(&nonce)) {
			return Err(CoinMiss::permanent("the server names another owner key or nonce than the record does"));
		}
		let mine = self.keys.leaf_xonly(&nonce).map_err(CoinMiss::from_error)?;
		if mine != owner {
			return Err(CoinMiss::permanent(format!("a leaf of another key: the record's owner key {} is not the key this wallet derives from its owner nonce {} ({})",
				owner, hex(&nonce), mine)));
		}
		if kind_of(&served) != kind {
			return Err(CoinMiss::permanent(format!("the server names it a {}, its record a {}", kind, kind_of(&served))));
		}
		// A round's leaf: as the published tree builds it, with its
		// authorisations signed again.
		let record = match NewRecord::of_coin(&served) {
			Some((record, preimage, _)) => {
				let b = &e["batch"];
				let txid = b["round_txid"].as_str().ok_or_else(|| CoinMiss::passing("a round's leaf served without its round"))?.to_string();
				let (vout, index) = (b["batch_vout"].as_u64().unwrap_or(u64::MAX) as u32, b["leaf_index"].as_u64().unwrap_or(u64::MAX) as usize);
				let (coin, built) = self.leaf_from_tree(trees, &txid, vout, index, &nonce, Some(preimage), now)?;
				if built != record {
					return Err(CoinMiss::passing(format!("the record served is not leaf {} of the published tree of {}:{}", index, txid, vout)));
				}
				coin
			},
			None => served.clone(),
		};
		// A coin made out of round rests on the operator's machine until the
		// head of its signer's record is held outside it.
		if matches!(record, CoinRecord::Transfer(_)) {
			if let Err(why) = self.held_outside(&e["made_by"]["signer_record"]) {
				return Err(CoinMiss::passing(format!("{}: the coin is not taken (the mailbox read takes it once its head comes with them)", why)));
			}
		}
		self.take_served_bases(e);
		let a = self.checked_as_held(&record, &owner, &nonce, now)?;
		let my_landing = match (&a.valid.leaf.landing, &a.valid.leaf.lock_landing) {
			(Some(t), _) => Some(*t),
			(None, Some(ll)) => Some(ll.payee_landing()),
			(None, None) => None,
		};
		let chain_supervised = self.chain.supervised_assets().map_err(CoinMiss::from_error)?.contains(&a.valid.asset);
		if let Some(t) = my_landing {
			if !chain_supervised {
				return Err(CoinMiss::permanent(format!("the coin is of asset {}, which is not supervised on the chain, and carries a landing",
					a.valid.asset)));
			}
			let own_prog = self.keys.landing_program().map_err(CoinMiss::from_error)?;
			if t.program != own_prog {
				return Err(CoinMiss::permanent(format!("the coin lands at P2WPKH {}, which is not this wallet's landing key: its exit would \
					pay another", hex(&t.program))));
			}
		} else if chain_supervised {
			return Err(CoinMiss::permanent(format!("the coin is of asset {}, which is supervised on the chain, and it is no landing leaf: its \
				exit would pay where a freeze of the asset does not follow", a.valid.asset)));
		}
		let actual = a.valid.id.to_string();
		if id != actual {
			let served_id = if id.is_empty() { "<empty>" } else { &id };
			return Err(CoinMiss::permanent(format!("the server names the coin {}, its record makes it {}", served_id, actual)));
		}
		if self.store.coin(&actual).map_err(CoinMiss::from_error)?.is_some() {
			return Err(CoinMiss::permanent(format!("coin {} is already held", actual)));
		}
		if let Some(prev_id) = self.store.salt_used(&a.valid.leaf.salt).map_err(CoinMiss::from_error)? {
			return Err(CoinMiss::permanent(format!("the coin's salt is that of coin {} the wallet has held: its old pairs would spend it", prev_id)));
		}
		let (mut state, mut note) = if a.all_final() { ("live", String::new()) } else { ("pending", format!("waiting: {}", a.waiting())) };
		// A lock served to its payee is held apart from the spendable coins,
		// as the mailbox holds it ([`super::lock`]).
		if record.is_lock() {
			state = super::lock::LOCK_IN;
		}
		let mut row = self.row(&record, &a, state, &note).map_err(CoinMiss::from_error)?;
		// A board is live once the operator credits it, whatever the chain
		// reads ([`Wallet::board_waits`]): a restore or another device's
		// catch-up right after a board holds it pending until then.
		if let (true, CoinRecord::Board(b)) = (state == "live", &record) {
			if let Some(waits) = self.board_waits(b, row.bases.first().map(String::as_str), false, "").map_err(CoinMiss::from_error)? {
				(state, note) = ("pending", waits);
				row = self.row(&record, &a, state, &note).map_err(CoinMiss::from_error)?;
			}
		}
		let is_rest = matches!(&record, CoinRecord::Fill(f) if matches!(f.leaf, arca_covenant::transfer::FillLeaf::Rest { .. }));
		let rest_spent = if is_rest { rest_spent_order_ids(&a.valid) } else { BTreeSet::new() };
		let fill_spent: Vec<String> = fill_spent_ids(&a.valid).into_iter().collect();
		Ok(Some(PreparedCoin {
			entry: e.clone(),
			actual,
			owner,
			nonce,
			record,
			coin: a.valid,
			is_rest,
			rest_spent,
			row,
			fill_spent,
		}))
	}

	/// Enforces single-use owner-key and salt checks against the live store and
	/// atomically commits a validated [`PreparedCoin`], storing it `spent` if a
	/// held fill already spent it, recording and marking all ancestor fill
	/// spends `spent`, and marking any superseded `given`/`forfeited`
	/// predecessor under the same owner key `lost`.
	fn commit_prepared_coin(&mut self, p: PreparedCoin, now: MedianTime, catching_up: bool) -> Result<RestoredCoin, CoinMiss> {
		self.check_single_use_owner_key(&p.owner, &p.nonce, &p.actual, &p.record, &p.coin).map_err(CoinMiss::permanent)?;
		if self.store.coin(&p.actual).map_err(CoinMiss::from_error)?.is_some() {
			return Err(CoinMiss::permanent(format!("coin {} is already held", p.actual)));
		}
		if let Some(prev_id) = self.store.salt_used(&p.coin.leaf.salt).map_err(CoinMiss::from_error)? {
			return Err(CoinMiss::permanent(format!("the coin's salt is that of coin {} the wallet has held: its old pairs would spend it", prev_id)));
		}
		if catching_up && p.record.is_lock() {
			if let Some(existing) = self.store.nonce(&p.nonce).map_err(CoinMiss::from_error)? {
				self.check_incoming_lock(&p.nonce, &existing.purpose, &p.record).map_err(CoinMiss::from_error)?;
			}
		}
		let entry_head = p.entry["made_by"]["signer_record"].clone();
		let batch_head = p.entry["batch"]["signer_record"].clone();
		let actual = p.actual;
		let owner = p.owner;
		let nonce = p.nonce;
		let is_lock = p.record.is_lock();
		let mut row = p.row;
		let fill_spent = p.fill_spent;
		let prior_fill_spender = self.held_fill_spender(&actual, &nonce, now).map_err(CoinMiss::from_error)?;
		let spent_prior = self.store.atomically(|s| {
			let existing = s.nonce(&nonce)?;
			if existing.is_none() {
				let purpose = if catching_up && is_lock { "catchup" } else { "restored" };
				s.put_nonce(&nonce, &owner.serialize(), purpose)?;
			}
			if let Some(by_fill) = prior_fill_spender.clone().or(s.fill_spent_by(&actual)?) {
				row.state = "spent".to_string();
				row.spent_by = Some(format!("fill creating {}", by_fill));
				row.note.clear();
			}
			s.put_coin(&row)?;
			if existing.as_ref().is_some_and(|n| n.state != "pending") {
				s.move_nonce(&nonce, &actual)?;
			} else {
				s.use_nonce(&nonce, &actual)?;
			}
			s.record_fill_spends(&fill_spent, &actual)?;
			let mut spent_now = vec![];
			for l in &fill_spent {
				if let Some(c) = s.coin(l)?.filter(|c| c.state != "spent") {
					s.set_coin_spent(l, &format!("fill creating {}", actual))?;
					spent_now.push((c.leaf_id, c.asset, c.value));
				}
			}
			s.supersede_reopened_nonce_coins(&owner.serialize(), &actual)?;
			Ok(spent_now)
		}).map_err(CoinMiss::from_error)?;
		if matches!(p.record, CoinRecord::Transfer(_)) {
			if let Err(err) = self.keep_coin_head(&actual, &entry_head) {
				let _ = self.store.refused(&format!("the head of restored coin {}", actual), &err.to_string());
			}
		} else if !batch_head.is_null() {
			let _ = self.witness_record(&batch_head, false);
		}
		Ok(RestoredCoin { state: row.state, coin: p.coin, spent_prior })
	}

	/// Atomically commits a validated linear same-owner-key resting-order chain
	/// (sorted ancestor-first, ending at its unique maximum) in a single
	/// database transaction so no superseded intermediate coin is ever visible
	/// as `live`. On failure, returns the specific `leaf_id` that caused the
	/// error along with the remaining `chain` so callers can drop permanently
	/// failing predecessors without blocking the valid maximum.
	fn commit_prepared_chain(&mut self, chain: Vec<PreparedCoin>, now: MedianTime, catching_up: bool)
		-> Result<Vec<(Value, RestoredCoin)>, ChainCommitErr>
	{
		if chain.is_empty() {
			return Ok(vec![]);
		}
		let mut seen_salts: BTreeSet<[u8; 32]> = BTreeSet::new();
		let mut prior_spenders: Vec<Option<String>> = Vec::with_capacity(chain.len());
		let mut pre_err: Option<(String, CoinMiss)> = None;
		for p in &chain {
			match self.store.coin(&p.actual) {
				Ok(Some(_)) => {
					pre_err = Some((p.actual.clone(), CoinMiss::permanent(format!("coin {} is already held", p.actual))));
					break;
				},
				Ok(None) => {},
				Err(e) => {
					pre_err = Some((p.actual.clone(), CoinMiss::from_error(e)));
					break;
				},
			}
			if !seen_salts.insert(p.coin.leaf.salt) {
				pre_err = Some((p.actual.clone(), CoinMiss::permanent(format!("duplicate salt within same-key chain for {}", p.actual))));
				break;
			}
			match self.store.salt_used(&p.coin.leaf.salt) {
				Ok(Some(prev_id)) => {
					pre_err = Some((
						p.actual.clone(),
						CoinMiss::permanent(format!("the coin's salt is that of coin {} the wallet has held: its old pairs would spend it", prev_id)),
					));
					break;
				},
				Ok(None) => {},
				Err(e) => {
					pre_err = Some((p.actual.clone(), CoinMiss::from_error(e)));
					break;
				},
			}
			match self.held_fill_spender(&p.actual, &p.nonce, now) {
				Ok(spender) => prior_spenders.push(spender),
				Err(e) => {
					pre_err = Some((p.actual.clone(), CoinMiss::from_error(e)));
					break;
				},
			}
		}
		if let Some((failing_id, miss)) = pre_err {
			return Err((failing_id, miss, chain));
		}
		let chain_ids: BTreeSet<String> = chain.iter().map(|p| p.actual.clone()).collect();
		let max_id = chain.last().expect("non-empty").actual.clone();
		let mut rows: Vec<super::store::CoinRow> = chain.iter().map(|p| p.row.clone()).collect();
		let mut failing_id = max_id.clone();
		let spent_per_step = match self.store.atomically(|s| {
			let mut all_spent: Vec<Vec<(String, String, u64)>> = Vec::with_capacity(chain.len());
			for (idx, p) in chain.iter().enumerate() {
				failing_id = p.actual.clone();
				let existing = s.nonce(&p.nonce)?;
				if existing.is_none() {
					let purpose = if catching_up && p.record.is_lock() { "catchup" } else { "restored" };
					s.put_nonce(&p.nonce, &p.owner.serialize(), purpose)?;
				}
				let row = &mut rows[idx];
				if let Some(by_fill) = prior_spenders[idx].clone().or(s.fill_spent_by(&p.actual)?) {
					row.state = "spent".to_string();
					row.spent_by = Some(format!("fill creating {}", by_fill));
					row.note.clear();
				} else if idx + 1 < chain.len() {
					row.state = "spent".to_string();
					row.spent_by = Some(format!("fill creating {}", max_id));
					row.note.clear();
				}
				s.put_coin(row)?;
				if existing.as_ref().is_some_and(|n| n.state != "pending") {
					s.move_nonce(&p.nonce, &p.actual)?;
				} else {
					s.use_nonce(&p.nonce, &p.actual)?;
				}
				s.record_fill_spends(&p.fill_spent, &p.actual)?;
				let mut spent_now = vec![];
				for l in &p.fill_spent {
					if let Some(c) = s.coin(l)?.filter(|c| c.state != "spent") {
						s.set_coin_spent(l, &format!("fill creating {}", p.actual))?;
						if !chain_ids.contains(&c.leaf_id) {
							spent_now.push((c.leaf_id, c.asset, c.value));
						}
					}
				}
				s.supersede_reopened_nonce_coins(&p.owner.serialize(), &p.actual)?;
				all_spent.push(spent_now);
			}
			Ok(all_spent)
		}) {
			Ok(v) => v,
			Err(e) => return Err((failing_id, CoinMiss::from_error(e), chain)),
		};
		let mut out = Vec::with_capacity(chain.len());
		for ((p, row), spent_prior) in chain.into_iter().zip(rows).zip(spent_per_step) {
			let entry_head = p.entry["made_by"]["signer_record"].clone();
			let batch_head = p.entry["batch"]["signer_record"].clone();
			if matches!(p.record, CoinRecord::Transfer(_)) {
				if let Err(err) = self.keep_coin_head(&p.actual, &entry_head) {
					let _ = self.store.refused(&format!("the head of restored coin {}", p.actual), &err.to_string());
				}
			} else if !batch_head.is_null() {
				let _ = self.witness_record(&batch_head, false);
			}
			out.push((p.entry, RestoredCoin { state: row.state, coin: p.coin, spent_prior }));
		}
		Ok(out)
	}

	/// Commits a linear same-owner-key resting-order chain (sorted ancestor-first,
	/// ending at its unique maximum). When a predecessor fails permanently inside
	/// [`Self::commit_prepared_chain`], records the refusal and miss for that
	/// predecessor, drops it from the chain, and retries so the valid maximum
	/// still commits (with its `fill_spent` marking the predecessor spent).
	/// Returns `true` when the chain committed.
	#[allow(clippy::too_many_arguments)]
	fn commit_prepared_chain_group(
		&mut self,
		mut group: Vec<PreparedCoin>,
		now: MedianTime,
		catching_up: bool,
		restored: &mut Vec<Value>,
		not_recovered: &mut Vec<Value>,
		misses: &mut BTreeMap<String, Vec<CoinMiss>>,
		fill_spent_prior: &mut Vec<(String, String, u64)>,
		taken: &mut BTreeMap<String, Taken>,
	) -> Result<bool, Error> {
		group.sort_by_key(|p| p.rest_spent.len());
		let Some(max_id) = group.last().map(|p| p.actual.clone()) else {
			return Ok(false);
		};
		loop {
			let group_ids: Vec<String> = group.iter().map(|p| p.actual.clone()).collect();
			match self.commit_prepared_chain(group, now, catching_up) {
				Ok(committed) => {
					for (entry, RestoredCoin { state: row_state, coin, spent_prior }) in committed {
						let actual = coin.id.to_string();
						restored.push(json!({"leaf_id": actual, "kind": entry["kind"], "asset": coin.asset.to_string(), "value": coin.value.to_string(),
							"state": row_state}));
						for (lid, asset, value) in spent_prior {
							if !taken.contains_key(&lid) {
								fill_spent_prior.push((lid, asset, value));
							}
						}
						taken.insert(actual, Taken { entry, coin });
					}
					return Ok(true);
				},
				Err((failing_id, miss, mut remaining_group)) => {
					if failing_id != max_id && !miss.passing {
						let why = miss.why.clone();
						if !catching_up {
							self.store.refused(&format!("restore of coin {}", failing_id), &why)?;
						}
						not_recovered.push(missed(&failing_id, why.clone()));
						misses.entry(failing_id.clone()).or_default().push(miss);
						let before = remaining_group.len();
						remaining_group.retain(|p| p.actual != failing_id);
						if remaining_group.len() < before && !remaining_group.is_empty() {
							group = remaining_group;
							continue;
						}
						debug_assert!(false, "max_id {} is never dropped, so remaining_group must remain non-empty", max_id);
						let other_why = format!("holding sibling coin while chain commit failed for {}: {}", failing_id, why);
						for id in group_ids {
							if id != failing_id {
								not_recovered.push(missed(&id, other_why.clone()));
								misses.entry(id).or_default().push(CoinMiss::passing(other_why.clone()));
							}
						}
						return Ok(false);
					}
					let other_why = format!("holding sibling coin while chain commit failed for {}: {}", failing_id, miss.why);
					for id in group_ids {
						if id == failing_id {
							if !catching_up {
								self.store.refused(&format!("restore of coin {}", id), &miss.why)?;
							}
							not_recovered.push(missed(&id, miss.why.clone()));
							misses.entry(id).or_default().push(miss.clone());
						} else {
							not_recovered.push(missed(&id, other_why.clone()));
							misses.entry(id).or_default().push(CoinMiss::passing(other_why.clone()));
						}
					}
					return Ok(false);
				},
			}
		}
	}

	/// Every leaf the server serves to the mailbox key, a page at a time, and
	/// the payments into the tree asked under it (D70); with a note when the
	/// read stopped short.
	fn read_served(&self) -> Result<(Vec<Value>, Vec<Value>, Option<String>), Error> {
		let mailbox = self.keys.mailbox()?;
		let mut entries: Vec<Value> = vec![];
		let mut served_receives: Vec<Value> = vec![];
		let mut after = 0i64;
		let mut read_note: Option<String> = None;
		let mut pages = 0;
		loop {
			if pages >= LEAF_DATA_PAGES {
				read_note = Some(format!("the server names more than {} pages of leaves: the restore reads no further, and takes what it read",
					LEAF_DATA_PAGES));
				break;
			}
			pages += 1;
			let page = self.server.leaf_data(&mailbox, &self.genesis, after, LEAF_PAGE)?;
			if after == 0 {
				served_receives = page["receives"].as_array().cloned().unwrap_or_default();
			}
			let leaves = page["leaves"].as_array().cloned().unwrap_or_default();
			if leaves.is_empty() {
				break;
			}
			// Every leaf of a page lies past the cursor asked, and the next
			// cursor past every one: a page that serves again what was read,
			// or names a next that does not advance past it, ends the read.
			let cursors: Vec<i64> = leaves.iter().filter_map(|l| l["cursor"].as_str().and_then(|c| c.parse::<i64>().ok())).collect();
			if cursors.iter().any(|c| *c <= after) {
				read_note = Some(format!("the server serves leaves at or before the cursor asked ({}) again: the restore reads no further, \
					and takes what it read", after));
				break;
			}
			entries.extend(leaves);
			let last = cursors.iter().copied().max().unwrap_or(after);
			match page["next"].as_str().and_then(|n| n.parse::<i64>().ok()) {
				Some(n) if n > after && n >= last => after = n,
				Some(n) => {
					read_note = Some(format!("the server names a next page at cursor {}, not past the page it served (to {}): the restore reads \
						no further, and takes what it read", n, last));
					break;
				},
				None => break,
			}
		}
		Ok((entries, served_receives, read_note))
	}

	/// The coin passes of a restore over what the server serves: each coin
	/// the store does not hold, checked and taken; how each was given up, on
	/// its owner's own signatures; what the wallet's own records say of the
	/// coins they spend; and the participations in their forfeit step.
	///
	/// `catching_up` ([`Self::catch_up`]): a store that holds coins already,
	/// another store of the mnemonic live beside it. A coin it holds as live
	/// or pending that the server serves as given up in a transfer the
	/// operator co-signed, or in a participation the operator released and
	/// this store never made, is given up as the restore gives
	/// it up (`given_elsewhere`); and a coin it could not take is said, not
	/// recorded as refused again, since it is looked at again next time; and
	/// a coin under a nonce this store drew is left to its mailbox read.
	fn take_served(&mut self, info: &Value, entries: &[Value], served_receives: &[Value], catching_up: bool,
		steps: Option<&mut super::exit::Steps>) -> Result<TakenServed, Error>
	{
		self.take_served_typed(info, entries, served_receives, catching_up, steps).map_err(TakeServedError::into_error)
	}

	fn take_served_typed(&mut self, info: &Value, entries: &[Value], served_receives: &[Value], catching_up: bool,
		mut steps: Option<&mut super::exit::Steps>) -> Result<TakenServed, TakeServedError>
	{
		// A restore checks the keepers over everything served before it splits
		// it, and its history's steps take what that restore checked.
		// During catch-up / by-id takes, `info.signer_record` is checked at
		// batch level while entry-level heads are checked per entry so one
		// poisoned entry never condemns honest peers in the same batch.
		let keeper_keys = if catching_up {
			let (keys, _) = self.keepers()?;
			self.check_head_no_foreign_acks(&keys, &info["signer_record"])
				.map_err(|why| TakeServedError::ForeignInfoAck(Error::Refused(why)))?;
			self.keepers_acknowledged(info, entries)
				.map_err(TakeServedError::KeepersUnacknowledged)?;
			keys
		} else {
			vec![]
		};
		let now = self.now()?;
		let mut not_recovered: Vec<Value> = vec![];
		let mut misses: BTreeMap<String, Vec<CoinMiss>> = BTreeMap::new();
		let mut batch_stubs: BTreeSet<String> = BTreeSet::new();
		let mut restored: Vec<Value> = vec![];
		let mut taken: BTreeMap<String, Taken> = BTreeMap::new();
		let mut fill_spent_prior: Vec<(String, String, u64)> = vec![];
		let mut trees: BTreeMap<(String, u32), (Value, Batch)> = BTreeMap::new();

		// The transactions the server names for every coin to be checked,
		// with where each is and its block's header, read together in a few
		// batches ahead of the checks, which then find them read: the checks
		// are the same, only the requests that make them fewer.
		// The published trees of their rounds are asked of the operator
		// first, each once, so that the chain is read after the last request
		// to the operator rather than looked at again after each one.
		let mut named: BTreeSet<Txid> = BTreeSet::new();
		let mut batches: BTreeSet<(String, u32)> = BTreeSet::new();
		for e in entries {
			if self.store.coin(e["leaf_id"].as_str().unwrap_or(""))?.is_none_or(|c| !entry_matches_held(e, &c))
				&& !(catching_up && self.drew_nonce_of(e)?)
			{
				named.extend(Self::served_bases(e).iter().filter_map(|t| Txid::from_str(t).ok()));
				for g in e["given"].as_array().into_iter().flatten() {
					for f in g["participation"]["forfeits"].as_array().into_iter().flatten() {
						named.extend(f["round_txid"].as_str().and_then(|t| Txid::from_str(t).ok()));
					}
				}
				let b = &e["batch"];
				if let (Some(t), Some(v), false) = (b["round_txid"].as_str(), b["batch_vout"].as_u64(), e["record"].as_str().unwrap_or("").is_empty()) {
					batches.insert((t.to_string(), v as u32));
				}
			}
		}
		// Asked together (arca #784), each answer checked as one asked alone.
		for (key, got) in self.ask_trees(batches.iter().filter(|k| !trees.contains_key(*k)).cloned()) {
			if let Ok(t) = got {
				trees.insert(key, t);
			}
		}
		if self.read_ahead.borrow().is_some() {
			// Those this call read ahead before, kept as a use keeps them.
			for (t, v) in &batches {
				if !trees.contains_key(&(t.clone(), *v)) {
					let _ = self.published_tree(&mut trees, t, *v);
				}
			}
		}
		self.chain.read_ahead_of(&named.into_iter().collect::<Vec<_>>(), &[]);

		// Every coin served with a record, checked; exact duplicate entries
		// are looked at once, their first copy. Deduplicate only identical
		// complete entries so a failed forged entry with wrong owner or batch
		// reference cannot suppress a later valid entry with the same
		// `(leaf_id, record)`.
		let mut seen: BTreeSet<String> = BTreeSet::new();
		// Distinct matching entries for already-held coins on catch-up,
		// grouped by leaf_id with their `given` arrays merged so an empty-record
		// stub cannot shadow a record-bearing entry carrying a co-signed transfer.
		let mut held_matching: BTreeMap<String, (Value, super::store::CoinRow)> = BTreeMap::new();
		// Coins this store holds that another store of the mnemonic gave up.
		let mut elsewhere: BTreeMap<String, Taken> = BTreeMap::new();
		// Validated candidate coins grouped by owner key before committing, so
		// incomparable sibling `FillLeaf::Rest` candidates cannot race to
		// displace a live order coin or install an equivocated branch.
		let mut prepared: Vec<PreparedCoin> = vec![];
		let mut prepared_by_id: BTreeMap<String, usize> = BTreeMap::new();
		for e in entries {
			let id = e["leaf_id"].as_str().unwrap_or("").to_string();
			if !seen.insert(canonical_json(e)) {
				not_recovered.push(missed(&id, "the server serves this leaf twice: the wallet looked at its first copy alone"));
				continue;
			}
			if catching_up {
				let mut foreign_err = None;
				for h in [&e["batch"]["signer_record"], &e["made_by"]["signer_record"]] {
					if let Err(why) = self.check_head_no_foreign_acks(&keeper_keys, h) {
						foreign_err = Some(why);
						break;
					}
				}
				if let Some(why) = foreign_err {
					not_recovered.push(missed(&id, why.clone()));
					misses.entry(id).or_default().push(CoinMiss::permanent(why));
					continue;
				}
			}
			if let Some(c) = self.store.coin(&id)? {
				if entry_matches_held(e, &c) {
					if catching_up && matches!(c.state.as_str(), "live" | "pending" | "offered") {
						match held_matching.get_mut(&id) {
							Some((combined, _)) => merge_given(combined, e),
							None => { held_matching.insert(id, (e.clone(), c)); },
						}
					}
					continue;
				}
			}
			// A coin under a nonce this store drew is its own mailbox's to
			// take, with its arrival; a catch-up takes the other stores'.
			if catching_up && self.drew_nonce_of(e)? {
				continue;
			}
			match self.prepare_restore_coin(e, &mut trees, now) {
				Ok(Some(p)) => {
					if let Some(&idx) = prepared_by_id.get(&p.actual) {
						merge_given(&mut prepared[idx].entry, e);
						not_recovered.push(missed(&id, "the server serves this leaf twice: the wallet looked at its first copy alone"));
					} else {
						let idx = prepared.len();
						prepared_by_id.insert(p.actual.clone(), idx);
						prepared.push(p);
					}
				},
				Ok(None) => {
					if !id.is_empty() {
						batch_stubs.insert(id);
					}
				},
				Err(miss) => {
					if !catching_up {
						self.store.refused(&format!("restore of coin {}", id), &miss.why)?;
					}
					not_recovered.push(missed(&id, miss.why.clone()));
					misses.entry(id).or_default().push(miss);
				},
			}
		}

		// Group validated candidates by owner key, preserving batch order of
		// first appearance. Order groups topologically so any group containing
		// a fill coin that spends a coin in another group commits first (so
		// cross-group fill-spent coins land `spent` atomically rather than
		// transiently `live`).
		let mut by_owner_idx: BTreeMap<[u8; 32], usize> = BTreeMap::new();
		let mut owner_groups: Vec<(XOnlyPublicKey, Vec<PreparedCoin>)> = vec![];
		for p in prepared {
			let key = p.owner.serialize();
			if let Some(&idx) = by_owner_idx.get(&key) {
				owner_groups[idx].1.push(p);
			} else {
				let idx = owner_groups.len();
				by_owner_idx.insert(key, idx);
				owner_groups.push((p.owner, vec![p]));
			}
		}
		let group_order: Vec<usize> = {
			let n = owner_groups.len();
			let mut coin_to_group: BTreeMap<String, usize> = BTreeMap::new();
			for (gi, (_, grp)) in owner_groups.iter().enumerate() {
				for p in grp {
					coin_to_group.insert(p.actual.clone(), gi);
				}
			}
			let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
			let mut indeg: Vec<usize> = vec![0; n];
			for (gi, (_, grp)) in owner_groups.iter().enumerate() {
				for p in grp {
					for sid in &p.fill_spent {
						if let Some(&target) = coin_to_group.get(sid)
							&& target != gi && adj[gi].insert(target)
						{
							indeg[target] += 1;
						}
					}
				}
			}
			let mut ready: BTreeSet<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
			let mut order = Vec::with_capacity(n);
			while let Some(u) = ready.pop_first() {
				order.push(u);
				for &v in &adj[u] {
					indeg[v] -= 1;
					if indeg[v] == 0 {
						ready.insert(v);
					}
				}
			}
			for i in 0..n {
				if !order.contains(&i) {
					order.push(i);
				}
			}
			order
		};
		let mut owner_slots: Vec<Option<(XOnlyPublicKey, Vec<PreparedCoin>)>> = owner_groups.into_iter().map(Some).collect();
		let unix_ts = unix_now();
		let mut persisted_read = self.catch_up_read()?;
		persisted_read.prune(unix_ts);
		let known_conflicts: BTreeMap<String, BTreeSet<String>> = persisted_read.conflicts.iter()
			.map(|(k, (_, ids))| (k.clone(), ids.clone()))
			.collect();
		let mut conflicts_recorded: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
		let mut conflicts_resolved: BTreeSet<String> = BTreeSet::new();

		for gi in group_order {
			let (owner, group) = owner_slots[gi].take().expect("each group visited once");
			let owner_hex = hex(&owner.serialize());
			let prior_conflict = known_conflicts.get(&owner_hex).cloned().unwrap_or_default();
			if (group.len() >= 2 && group.iter().any(|p| p.is_rest)) || !prior_conflict.is_empty() {
				let maxima: Vec<usize> = (0..group.len()).filter(|&i| {
					let cand = &group[i];
					cand.is_rest
						&& group.iter().enumerate().all(|(j, other)| {
							i == j || (other.nonce == cand.nonce && cand.rest_spent.contains(&other.actual))
						})
						&& prior_conflict.iter().all(|cid| cid == &cand.actual || cand.rest_spent.contains(cid))
				}).collect();
				if maxima.len() != 1 {
					let rest_ids: BTreeSet<String> = group.iter().filter(|p| p.is_rest).map(|p| p.actual.clone()).collect();
					if rest_ids.len() >= 2 || !prior_conflict.is_empty() {
						let mut merged = prior_conflict;
						merged.extend(rest_ids);
						conflicts_recorded.insert(owner_hex, merged);
					}
					let rest_why = format!("conflicting resting-order candidates under single-use key {}: refusing all until uniquely resolved", owner);
					let non_rest_why = format!("non-rest coin under single-use key {} conflicts with resting-order candidates without being an ancestor of a unique maximum", owner);
					for p in group {
						if !p.is_rest {
							if !catching_up {
								self.store.refused(&format!("restore of coin {}", p.actual), &non_rest_why)?;
							}
							not_recovered.push(missed(&p.actual, non_rest_why.clone()));
							misses.entry(p.actual).or_default().push(CoinMiss::permanent(non_rest_why.clone()));
						} else {
							if !catching_up {
								self.store.refused(&format!("restore of coin {}", p.actual), &rest_why)?;
							}
							not_recovered.push(missed(&p.actual, rest_why.clone()));
							misses.entry(p.actual).or_default().push(CoinMiss::passing(rest_why.clone()));
						}
					}
					continue;
				}
				let max_idx = maxima[0];
				let max_p = &group[max_idx];
				if let Err(why) = self.check_single_use_owner_key(&max_p.owner, &max_p.nonce, &max_p.actual, &max_p.record, &max_p.coin) {
					let max_id = max_p.actual.clone();
					if !catching_up {
						self.store.refused(&format!("restore of coin {}", max_id), &why)?;
					}
					not_recovered.push(missed(&max_id, why.clone()));
					misses.entry(max_id).or_default().push(CoinMiss::permanent(why.clone()));
					let anc_why = format!("holding ancestor coin while unique maximum under key {} failed single-use check", owner);
					for (idx, p) in group.into_iter().enumerate() {
						if idx != max_idx {
							not_recovered.push(missed(&p.actual, anc_why.clone()));
							misses.entry(p.actual).or_default().push(CoinMiss::passing(anc_why.clone()));
						}
					}
					continue;
				}
				// Linear chain with a unique maximum: commit ancestors and
				// successors in a single atomic transaction so out-of-order
				// batches `[rest_2, rest_1]` and forward chains
				// `[order_0, rest_1, rest_2]` land cleanly without exposing
				// superseded predecessors as live, dropping permanently failing
				// predecessors so the valid maximum still commits.
				if self.commit_prepared_chain_group(
					group,
					now,
					catching_up,
					&mut restored,
					&mut not_recovered,
					&mut misses,
					&mut fill_spent_prior,
					&mut taken,
				)? && !prior_conflict.is_empty()
				{
					conflicts_resolved.insert(owner_hex);
				}
				continue;
			}
			for p in group {
				let id = p.actual.clone();
				let entry = p.entry.clone();
				match self.commit_prepared_coin(p, now, catching_up) {
					Ok(RestoredCoin { state: row_state, coin, spent_prior }) => {
						let actual = coin.id.to_string();
						restored.push(json!({"leaf_id": actual, "kind": entry["kind"], "asset": coin.asset.to_string(), "value": coin.value.to_string(),
							"state": row_state}));
						for (lid, asset, value) in spent_prior {
							if !taken.contains_key(&lid) {
								fill_spent_prior.push((lid, asset, value));
							}
						}
						taken.insert(actual, Taken { entry, coin });
					},
					Err(miss) => {
						if !catching_up {
							self.store.refused(&format!("restore of coin {}", id), &miss.why)?;
						}
						not_recovered.push(missed(&id, miss.why.clone()));
						misses.entry(id).or_default().push(miss);
					},
				}
			}
		}
		if !conflicts_recorded.is_empty() || !conflicts_resolved.is_empty() {
			let mut r = self.catch_up_read()?;
			r.prune(unix_ts);
			for key in &conflicts_resolved {
				r.clear_conflict(key);
			}
			for (key, ids) in &conflicts_recorded {
				r.record_conflict(key.clone(), ids.iter().cloned(), unix_ts);
			}
			self.keep_catch_up_read(&r)?;
		}
		for (id, (merged, c)) in held_matching {
			if self.given_elsewhere(&merged)? {
				if let Some(coin) = self.held_valid(&c, now) {
					elsewhere.insert(id, Taken { entry: merged, coin });
				}
			}
		}

		if let Some(st) = steps.as_deref_mut() { st.lap(self, "coins"); }
		// The coins a coin taken spends, by the transfer that made it: a
		// received leaf is spent by its claim only once the wallet holds a coin
		// the claim made, checked.
		let mut spent_by_held: BTreeMap<String, Option<String>> = BTreeMap::new();
		for t in taken.values() {
			match &t.coin.origin {
				ValidOrigin::Transfer { inputs, .. } => {
					let tid = t.entry["made_by"]["transfer_id"].as_str().unwrap_or("").to_string();
					for i in inputs {
						spent_by_held.insert(i.coin.id.to_string(), Some(tid.clone()));
					}
				},
				ValidOrigin::Fill { .. } => {
					for sid in fill_spent_ids(&t.coin) {
						spent_by_held.entry(sid).or_insert(None);
					}
				},
				_ => {},
			}
		}
		// And by a coin held before, which a restore's history step finds
		// held (the coin a claim made, taken at the restore or a step
		// before).
		if !catching_up && !taken.is_empty() {
			let mut wanted: BTreeSet<[u8; 32]> = BTreeSet::new();
			for id in taken.keys() {
				wanted.extend(self.store.coin(id)?.map(|c| c.owner_nonce));
			}
			let skip: BTreeSet<String> = taken.keys().cloned().collect();
			for (k, v) in self.held_spenders(&wanted, &skip, now)? {
				spent_by_held.entry(k).or_insert(v);
			}
		}

		// How each was given up, on its owner's own signatures.
		let mut notes: Vec<Value> = vec![];
		for (id, t) in &taken {
			notes.extend(self.restore_given(id, &t.entry, &t.coin, now, &spent_by_held)?);
		}
		let mut given_elsewhere: Vec<Value> = vec![];
		if catching_up {
			for (lid, asset, value) in fill_spent_prior {
				given_elsewhere.push(json!({"leaf_id": lid, "asset": asset, "value": value.to_string(), "state": "spent"}));
			}
		}
		for (id, t) in &elsewhere {
			notes.extend(self.restore_given(id, &t.entry, &t.coin, now, &spent_by_held)?);
			if let Some(c) = self.store.coin(id)? {
				if !matches!(c.state.as_str(), "live" | "offered") {
					given_elsewhere.push(json!({"leaf_id": id, "asset": t.coin.asset.to_string(), "value": t.coin.value.to_string(),
						"state": c.state}));
				}
			}
		}

		if let Some(st) = steps.as_deref_mut() { st.lap(self, "given"); }
		// Each channel leaf taken, read from the operator before anything
		// follows it on the chain ([`Wallet::channel_sync`]): every state both
		// sides signed, and the latest note. An exit of it (its leaf found on
		// the chain below, or a coin taken home later) answers whichever state
		// is published only from what the wallet keeps. An operator that does
		// not answer leaves the channel to the restore's channels' read, and
		// to every sync after.
		for (id, t) in &taken {
			if t.coin.leaf.channel_policy().is_some() {
				let _ = self.channel_sync(id);
			}
		}
		if let Some(st) = steps.as_deref_mut() { st.lap(self, "channels"); }
		// A leaf the lost wallet took home: its own output on the chain, found
		// and followed as an exit would (its claim, a forfeit or a checkpoint
		// that took it, or the exit to go on), never held live.
		// The batch outputs and boards every coin rests on are read together,
		// in one request, and judged at once: a coin whose every one stands
		// has nothing of its lineage on the chain ([`Chain::descendants_from`]
		// answers the same), and only the others are looked at one by one.
		let mut roots: BTreeSet<elements::OutPoint> = BTreeSet::new();
		for (id, t) in &taken {
			if self.store.coin(id)?.is_some_and(|c| matches!(c.state.as_str(), "live" | "pending")) {
				roots.extend(t.coin.roots());
			}
		}
		let standing = self.chain.unspent_of(&roots.into_iter().collect::<Vec<_>>())?;
		// The others' own outputs are looked for together, in one pass over
		// the blocks from the lowest height any of them can be at: a wallet
		// with a long history has hundreds of coins resting on a batch
		// output reclaimed or a board converted since, and a pass each read
		// and decoded the same blocks once for every coin.
		let from = self.store.meta("birthday")?.and_then(|b| b.parse::<u64>().ok()).unwrap_or(0).saturating_sub(1000);
		let mut wanted: Vec<(&String, &ValidCoin, u64)> = vec![];
		for (id, t) in &taken {
			if t.coin.roots().iter().all(|r| standing.contains(r)) {
				continue;
			}
			if self.store.coin(id)?.is_some_and(|c| matches!(c.state.as_str(), "live" | "pending")) {
				if let Some(lowest) = self.chain.descendants_from(&t.coin.roots(), from)? {
					wanted.push((id, &t.coin, from.max(lowest)));
				}
			}
		}
		let outputs: Vec<(elements::TxOut, u64)> = wanted.iter().map(|(_, c, h)| (c.output().txout(), *h)).collect();
		let found = self.chain.find_payments(&outputs)?;
		for ((id, coin, _), paid) in wanted.into_iter().zip(found) {
			let Some((tx, h)) = paid else { continue };
			if self.store.coin(id)?.is_some_and(|c| matches!(c.state.as_str(), "live" | "pending")) {
				notes.push(self.restore_on_chain(id, coin, tx, h)?);
			}
		}

		if let Some(st) = steps.as_deref_mut() { st.lap(self, "on_chain"); }
		// A leaf that went over Lightning and is not given up on its owner's
		// signature: as the payment stands. A received leaf whose claim the
		// server recorded and has not co-signed (`sending`) is held as
		// handed over too, with its home date (D68): the transfer the lost
		// wallet posted is not the restored wallet's to post again, and the
		// leaf comes home by its claim unless the operator co-signs one.
		for (id, t) in &taken {
			let Some(h) = t.coin.leaf.htlc else { continue };
			let receive = h.direction == arca_covenant::HtlcDirection::Receive;
			if self.store.coin(id)?.is_some_and(|c| matches!(c.state.as_str(), "live" | "pending") || (receive && c.state == "sending")) {
				notes.push(self.restore_htlc(id, &t.coin, h, &info, now)?);
			}
		}

		if let Some(st) = steps.as_deref_mut() { st.lap(self, "htlc"); }
		// D70: the payments into the tree asked under the mailbox key and not
		// yet claimed, whose leaf is not held yet (held, wanted in a round, or
		// made and not yet released): each rebuilt from what the server serves,
		// checked against the mnemonic, and taken up by `sync`.
		for r in served_receives {
			match self.restore_receive(r, &info) {
				Ok(Some(n)) => notes.push(n),
				Ok(None) => {},
				Err(why) => {
					let hash = r["payment_hash"].as_str().unwrap_or("").to_string();
					if !catching_up {
						self.store.refused(&format!("restore of the payment received under hash {}", hash), &why)?;
					}
					not_recovered.push(json!({"payment_hash": hash, "why": why}));
				},
			}
		}

		if let Some(st) = steps.as_deref_mut() { st.lap(self, "receives"); }
		// What the wallet's own records say, whatever the server says of the
		// coins they rest on: every coin a held coin's record spends was
		// spent by the transfer that made it, which the operator co-signed.
		for t in taken.values() {
			match &t.coin.origin {
				ValidOrigin::Transfer { inputs, .. } => {
					let tid = t.entry["made_by"]["transfer_id"].as_str().unwrap_or("").to_string();
					for i in inputs {
						let Some(c) = self.store.coin(&i.coin.id.to_string())? else { continue };
						if c.state == "spent" {
							continue;
						}
						let why = format!("the server serves coin {} as {}, an old copy: the record of coin {}, which the operator co-signed, shows it \
							spent by transfer {}", c.leaf_id, if c.state == "live" { "unspent" } else { &c.state }, t.coin.id, tid);
						self.store.set_coin_spent(&c.leaf_id, &format!("transfer {}", tid))?;
						if catching_up {
							// Held here, given up by another store of the mnemonic.
							given_elsewhere.push(json!({"leaf_id": c.leaf_id, "asset": c.asset, "value": c.value.to_string(), "state": "spent"}));
						} else {
							self.store.refused(&format!("restore of coin {}", c.leaf_id), &why)?;
						}
						notes.push(json!({"leaf_id": c.leaf_id, "note": why}));
					}
				},
				ValidOrigin::Fill { .. } => {
					for sid in fill_spent_ids(&t.coin) {
						let Some(c) = self.store.coin(&sid)? else { continue };
						if c.state == "spent" {
							continue;
						}
						let why = format!("the record of fill coin {} shows coin {} spent in its fill lineage", t.coin.id, c.leaf_id);
						self.store.set_coin_spent(&c.leaf_id, &format!("fill creating {}", t.coin.id))?;
						if catching_up && !taken.contains_key(&c.leaf_id) {
							given_elsewhere.push(json!({"leaf_id": c.leaf_id, "asset": c.asset, "value": c.value.to_string(), "state": "spent"}));
						}
						notes.push(json!({"leaf_id": c.leaf_id, "note": why}));
					}
				},
				_ => {},
			}
		}

		if let Some(st) = steps.as_deref_mut() { st.lap(self, "records"); }
		// Participations in their forfeit step: the new leaves validated as
		// before their forfeits were signed; and the new leaves of released
		// ones that the server does not serve, from the published tree.
		notes.extend(self.restore_participations(&mut trees, now, &mut restored, &mut not_recovered)?);
		if let Some(st) = steps.as_deref_mut() { st.lap(self, "participations"); }
		Ok(TakenServed { restored, not_recovered, misses, batch_stubs, notes, given_elsewhere, conflicts_recorded, conflicts_resolved })
	}

	/// Whether the server serves coin `e` as given up in a way that is final
	/// and not this store's own: a transfer the operator co-signed, or a
	/// participation the operator released that this store never made.
	/// Checked on the owner's signatures by [`Self::restore_given`].
	fn given_elsewhere(&self, e: &Value) -> Result<bool, Error> {
		for g in e["given"].as_array().cloned().unwrap_or_default() {
			if g["transfer"]["state"] == "signed" {
				return Ok(true);
			}
			let p = &g["participation"];
			if p["state"] == "released" && self.store.participation_state(p["participation_id"].as_str().unwrap_or(""))?.is_none() {
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// Whether this store drew the owner nonce of served coin `e` and is still
	/// waiting on it (`pending`, no coin held under it yet): derived from the
	/// decoded `CoinRecord` when `e["record"]` is non-empty, falling back to
	/// JSON `owner_nonce` only when `e["record"]` is empty. A nonce already
	/// used by a held coin is not skipped so a second distinct leaf under the
	/// same owner key reaches [`Self::restore_coin_checked`] and is refused.
	fn drew_nonce_of(&self, e: &Value) -> Result<bool, Error> {
		let raw = e["record"].as_str().unwrap_or("");
		let nonce = if raw.is_empty() {
			let Ok(n) = unhex32(e["owner_nonce"].as_str().unwrap_or("")) else { return Ok(false) };
			n
		} else {
			let Ok(bytes) = unhex(raw) else { return Ok(false) };
			let Ok(record) = CoinRecord::from_bytes(&bytes) else { return Ok(false) };
			owner_of(&record).1
		};
		Ok(self.store.nonce(&nonce)?.is_some_and(|n| n.state == "pending"))
	}

	/// Whether a record-less `batch` entry carries a valid `owner_nonce` and
	/// `owner` key derived from this wallet's mnemonic (an un-released round
	/// leaf made by another store of the same mnemonic, rather than an unowned
	/// or forged batch stub).
	fn is_owned_batch_stub(&self, e: &Value) -> bool {
		if e["kind"].as_str() != Some("batch") || !e["record"].as_str().unwrap_or("").is_empty() {
			return false;
		}
		let Ok(nonce) = unhex32(e["owner_nonce"].as_str().unwrap_or("")) else { return false };
		let Ok(owner_bytes) = unhex32(e["owner"].as_str().unwrap_or("")) else { return false };
		let Ok(owner) = XOnlyPublicKey::from_slice(&owner_bytes) else { return false };
		self.keys.leaf_xonly(&nonce).is_ok_and(|mine| mine == owner)
	}

	/// A coin the store holds, checked as held, if it still checks.
	fn held_valid(&self, c: &super::store::CoinRow, now: MedianTime) -> Option<ValidCoin> {
		let record = Self::record_of(c).ok()?;
		let bases = self.accepted_bases(&record, &c.bases).ok()?;
		self.resolve(&record, &bases, &self.followed_policy(c.expiry, now)).ok()
	}

	/// What other stores of the mnemonic did since this one last looked, from
	/// what the server serves to the mailbox key, checked as a restore checks
	/// it: every coin this store does not hold under a nonce it never drew
	/// (another store's; its own are its mailbox's), taken; and every coin it holds
	/// that another store gave up, on the owner's own signatures, given up
	/// here too (`given_elsewhere`), so every store of the mnemonic shows the
	/// same coins. `sync` normally runs it every ten minutes, retrying at
	/// the next sync while the operator has leaves yet to settle. The coins
	/// held stay as they are while it runs.
	///
	/// It reads what changed since the last catch-up, not the wallet's whole
	/// history, from an operator that reads past a settled cursor
	/// (`info.leaf_data`): the leaves made since the cursor the last one
	/// reached; each coin this store holds live or pending, by id, with the
	/// whole entry of those given up for good; and each leaf it read and
	/// could not take yet, by id, for a day ([`UNTAKEN_ASKED_FOR`]). Once a
	/// day ([`WHOLE_READ_EVERY`]), at its first catch-up, once a restore's
	/// history is done, and when the operator's cursors start a new epoch
	/// (`info.leaf_data.epoch`: its database restored), it reads from the
	/// first leaf. From an
	/// operator without such reads, every leaf every time, as a restore does.
	pub fn catch_up(&mut self) -> Result<Value, Error> {
		Ok(self.catch_up_within(None)?.0)
	}

	/// [`Self::catch_up`], with every coin the operator served, as it served
	/// them (from an operator that reads past a settled cursor, each held
	/// coin's id and state).
	pub(crate) fn catch_up_served(&mut self) -> Result<(Value, Vec<Value>), Error> {
		self.catch_up_within(None)
	}

	/// How far the catch-up read ([`CatchUpRead`]); a record that does not
	/// read starts again from nothing.
	fn catch_up_read(&self) -> Result<CatchUpRead, Error> {
		Ok(self.store.meta(CATCH_UP_READ)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default())
	}

	fn keep_catch_up_read(&self, r: &CatchUpRead) -> Result<(), Error> {
		self.store.set_meta(CATCH_UP_READ, &serde_json::to_string(r).unwrap_or_default())
	}

	/// The next catch-up reads from the first leaf (a restore's history done:
	/// what it left untaken is looked at again).
	pub(crate) fn catch_up_from_the_start(&self) -> Result<(), Error> {
		let mut r = self.catch_up_read()?;
		r.prune(unix_now());
		r.whole_at = None;
		r.pass = None;
		r.pass_retry_after = None;
		self.keep_catch_up_read(&r)
	}

	/// [`Self::catch_up_served`]; with `budget_ms`, it stops after the page it
	/// is reading once it has run that long, says `more`, and the next call
	/// reads on from there: the leaves of each page are taken, and the coins
	/// they show given up given up, before the next page is asked, so nothing
	/// read waits across a call. `sync` gives it [`SYNC_CATCH_UP_MS`].
	pub(crate) fn catch_up_within(&mut self, budget_ms: Option<u64>) -> Result<(Value, Vec<Value>), Error> {
		let started = web_time::Instant::now();
		let info = self.server_info()?;
		let page = info["leaf_data"]["page"].as_u64().unwrap_or(0).min(LEAF_PAGE as u64) as u32;
		let settled = page > 0;
		let mut read = self.catch_up_read()?;
		let now = unix_now();
		read.prune(now);
		// The epoch of the operator's settled cursors: a cursor of another
		// (its database restored from a dump meanwhile) reads from the first
		// leaf.
		let epoch = info["leaf_data"]["epoch"].as_str().unwrap_or("").to_string();
		let of_epoch = |c: &Option<String>| c.as_deref().is_some_and(|c| c == "0" || c.split(':').next() == Some(epoch.as_str()));
		let had_pass = read.pass.is_some();
		let mut pass = match read.pass.take() {
			// A read started in the other way (the operator moved meanwhile),
			// or past a cursor of another epoch, starts again.
			Some(p) if p.since.is_some() == settled && (!settled || of_epoch(&p.since)) => p,
			_ if settled => {
				let whole = !of_epoch(&read.since) || read.whole_at.map_or(true, |w| now.saturating_sub(w) >= WHOLE_READ_EVERY);
				let mut held: Vec<String> = self.store.coins_in_states(&["live", "pending", "offered"])?.into_iter().map(|c| c.leaf_id).collect();
				held.sort();
				let ids: Vec<String> = read.untaken.keys().cloned().collect();
				CatchUpPass { since: Some(if whole { "0".into() } else { read.since.clone().unwrap_or_else(|| "0".into()) }), whole, after: None,
					held, ids, tried_ids: vec![], pages: 0, started: now }
			},
			_ => CatchUpPass { since: None, whole: true, after: Some(0), held: vec![], ids: vec![], tried_ids: vec![], pages: 0, started: now },
		};
		let held_most = (info["leaf_data"]["held"].as_u64().unwrap_or(0) as usize)
			.min(info["max_request_bytes"].as_u64().map_or(usize::MAX, |b| (b as usize).saturating_sub(4096) / 160)).max(1);
		let ids_most = (info["leaf_data"]["leaf_ids"].as_u64().unwrap_or(0) as usize).max(1);
		let listed = self.history_ids()?;
		let mailbox = self.keys.mailbox()?;
		let pace: f64 = self.store.meta(CATCH_UP_PACE)?.and_then(|v| v.parse().ok()).unwrap_or(10.0);
		let mut new_pace = pace;
		let (mut restored, mut not_taken, mut notes, mut given_elsewhere) = (vec![], vec![], vec![], vec![]);
		let mut served: Vec<Value> = vec![];
		let (mut served_count, mut pages_now) = (0usize, 0u32);
		let (mut asked_held, mut asked_ids) = (0usize, 0usize);
		let mut read_note: Option<String> = None;
		let mut more = false;
		loop {
			// A page cut short by the budget asks for what the pace says
			// fits it; at least ten leaves.
			let limit = match budget_ms {
				Some(b) => ((b as f64 / new_pace.max(0.1)) as u32).clamp(10, LEAF_PAGE),
				None => LEAF_PAGE,
			};
			let t_page = web_time::Instant::now();
			let mut pending = 0;
			let page_prev_since = pass.since.clone();
			let page_prev_after = pass.after;
			let page_prev_tried_len = pass.tried_ids.len();
			let (entries, receives, done, page_held_hex, page_ids_hex) = if settled {
				let since = pass.since.clone().unwrap_or_else(|| "0".into());
				let limit = limit.min(page);
				let n_held = held_most.min(pass.held.len());
				let held_hex: Vec<String> = pass.held.drain(..n_held).collect();
				let held: Vec<[u8; 32]> = held_hex.iter().filter_map(|h| unhex32(h).ok()).collect();
				let n_ids = ids_most.min(pass.ids.len());
				let ids_hex: Vec<String> = pass.ids.drain(..n_ids).collect();
				let ids: Vec<[u8; 32]> = ids_hex.iter().filter_map(|h| unhex32(h).ok()).collect();
				asked_held += held.len();
				asked_ids += ids.len();
				let v = match self.server.leaf_data_since(&mailbox, &self.genesis, &since, limit, &held, &ids) {
					Ok(v) => {
						pass.tried_ids.extend(ids_hex.iter().cloned());
						v
					},
					Err(e) => {
						// Decrement `fast_retry` ONLY for the failed chunk's
						// ids (not unexamined ids still queued in `pass.ids`).
						for id in &ids_hex {
							if let Some(left) = read.fast_retry.get_mut(id) {
								*left = left.saturating_sub(1);
								if *left == 0 {
									read.fast_retry.remove(id);
								}
							}
						}
						let err_now = unix_now();
						let chunk_has_fast_retry = ids_hex.iter().any(|id| {
							read.fast_retry.get(id).copied().unwrap_or(0) > 0
								&& read.untaken.get(id).is_some_and(|t| err_now.saturating_sub(*t) < UNTAKEN_ASKED_FOR)
						});
						// Restore the failed chunk's held & ids back to the
						// front of `pass` without advancing `pass.since`,
						// preserve persisted conflict groups, and back off
						// once the attempted chunk has no active `fast_retry`.
						pass.held.splice(0..0, held_hex);
						pass.ids.splice(0..0, ids_hex);
						if let Ok(latest) = self.catch_up_read() {
							read.conflicts = latest.conflicts;
						}
						read.prune(err_now);
						if had_pass || pass.pages > 0 {
							read.pass = Some(pass);
						}
						read.pass_retry_after = if chunk_has_fast_retry {
							None
						} else {
							Some(err_now.saturating_add(CATCH_UP_EVERY as u64))
						};
						self.keep_catch_up_read(&read)?;
						return Err(e);
					},
				};
				let leaves = v["leaves"].as_array().cloned().unwrap_or_default();
				pending = v["pending"].as_u64().unwrap_or(0);
				let asked = v["asked"].as_array().cloned().unwrap_or_default();
				for h in v["held"].as_array().into_iter().flatten() {
					served.push(json!({"leaf_id": h["leaf_id"], "state": h["state"]}));
				}
				// Merge `asked` into `leaves` without letting a record-less
				// batch stub or a malformed envelope (wrong owner, nonce, kind,
				// or signer head) in `leaves` shadow a valid entry in `asked`:
				// deduplicate only identical envelopes (merging `given` only
				// when every non-`given` field matches).
				let mut entries = leaves.clone();
				for a in asked {
					if let Some(existing) = entries.iter_mut().find(|e| same_entry_ignoring_given(e, &a)) {
						if existing["given"] != a["given"] {
							merge_given(existing, &a);
						}
					} else {
						entries.push(a);
					}
				}
				// Taken even from a page with no leaves (the read from the
				// first leaf ends on the settled cursor it started at), once it
				// is past the one asked: a server that names a cursor that does
				// not advance, or pages without end, is read no further.
				let mut stop = false;
				if let Some(n) = v["next"].as_str() {
					if settled_advances(&since, n) {
						pass.since = Some(n.to_string());
					} else {
						read_note = Some(format!("the server names a settled cursor ({}) not past the one asked ({}): the catch-up reads no \
							further, and takes what it read", n, since));
						stop = true;
					}
				}
				if pass.pages as usize + 1 >= LEAF_DATA_PAGES {
					read_note = Some(format!("the server names more than {} pages of leaves: the catch-up reads no further, and takes what it \
						read", LEAF_DATA_PAGES));
					stop = true;
				}
				// A read from the first leaf reads on while its cursor says so
				// (`"<epoch>:W…"`). Past a settled cursor, a page short of what
				// it asked for is the last; one the server cut for its size
				// leaves the rest to the next read past the cursor, which
				// nothing can step behind.
				let whole_on = !stop && pass.since.as_deref().and_then(|n| n.split(':').nth(1)).is_some_and(|c| c.starts_with('W'));
				let done = stop || (!whole_on && (leaves.len() < limit as usize || v["next"].as_str().is_none()) && pass.held.is_empty()
					&& pass.ids.is_empty());
				let receives = if pass.pages == 0 { v["receives"].as_array().cloned().unwrap_or_default() } else { vec![] };
				(entries, receives, done, held_hex, ids_hex)
			} else {
				let after = pass.after.unwrap_or(0);
				let v = match self.server.leaf_data(&mailbox, &self.genesis, after, limit) {
					Ok(v) => v,
					Err(e) => {
						let err_now = unix_now();
						if let Ok(latest) = self.catch_up_read() {
							read.conflicts = latest.conflicts;
						}
						read.prune(err_now);
						if had_pass || pass.pages > 0 {
							read.pass = Some(pass);
						}
						read.pass_retry_after = Some(err_now.saturating_add(CATCH_UP_EVERY as u64));
						self.keep_catch_up_read(&read)?;
						return Err(e);
					},
				};
				let receives = if after == 0 { v["receives"].as_array().cloned().unwrap_or_default() } else { vec![] };
				let leaves = v["leaves"].as_array().cloned().unwrap_or_default();
				let cursors: Vec<i64> = leaves.iter().filter_map(|l| l["cursor"].as_str().and_then(|c| c.parse::<i64>().ok())).collect();
				let last = cursors.iter().copied().max().unwrap_or(after);
				let mut done = leaves.is_empty();
				if cursors.iter().any(|c| *c <= after) {
					read_note = Some(format!("the server serves leaves at or before the cursor asked ({}) again: the catch-up reads no further, \
						and takes what it read", after));
					done = true;
				} else {
					match v["next"].as_str().and_then(|n| n.parse::<i64>().ok()) {
						Some(n) if n > after && n >= last => pass.after = Some(n),
						Some(n) => {
							read_note = Some(format!("the server names a next page at cursor {}, not past the page it served (to {}): the \
								catch-up reads no further, and takes what it read", n, last));
							done = true;
						},
						None => done = true,
					}
				}
				if pass.pages as usize >= LEAF_DATA_PAGES {
					read_note = Some(format!("the server names more than {} pages of leaves: the catch-up reads no further, and takes what it \
						read", LEAF_DATA_PAGES));
					done = true;
				}
				served.extend(leaves.iter().cloned());
				(if read_note.is_some() && cursors.iter().any(|c| *c <= after) { vec![] } else { leaves }, receives, done, vec![], vec![])
			};
			pass.pages += 1;
			pages_now += 1;
			// The coins a restore left to its history steps are theirs: a
			// catch-up would otherwise check them all at once.
			let entries: Vec<Value> = entries.into_iter().filter(|e| !listed.contains(e["leaf_id"].as_str().unwrap_or(""))).collect();
			served_count += entries.len();
			let t = match self.take_served(&info, &entries, &receives, true, None) {
				Ok(t) => t,
				Err(e) => {
					// Match the RPC error branches on validation-stage errors
					// (e.g., `ForeignInfoAck` or `KeepersUnacknowledged`):
					// for settled reads, decrement `fast_retry` ONLY for the
					// attempted chunk's ids and back off once that chunk has no
					// active `fast_retry`; for non-settled reads, preserve
					// unrelated `fast_retry` entries and back off cleanly.
					let err_now = unix_now();
					let chunk_has_fast_retry = if settled {
						for id in &page_ids_hex {
							if let Some(left) = read.fast_retry.get_mut(id) {
								*left = left.saturating_sub(1);
								if *left == 0 {
									read.fast_retry.remove(id);
								}
							}
						}
						let active = page_ids_hex.iter().any(|id| {
							read.fast_retry.get(id).copied().unwrap_or(0) > 0
								&& read.untaken.get(id).is_some_and(|t| err_now.saturating_sub(*t) < UNTAKEN_ASKED_FOR)
						});
						pass.since = page_prev_since;
						pass.held.splice(0..0, page_held_hex);
						pass.ids.splice(0..0, page_ids_hex);
						pass.tried_ids.truncate(page_prev_tried_len);
						active
					} else {
						pass.after = page_prev_after;
						false
					};
					pass.pages = pass.pages.saturating_sub(1);
					if let Ok(latest) = self.catch_up_read() {
						read.conflicts = latest.conflicts;
					}
					read.prune(err_now);
					if had_pass || pass.pages > 0 {
						read.pass = Some(pass);
					}
					read.pass_retry_after = if chunk_has_fast_retry {
						None
					} else {
						Some(err_now.saturating_add(CATCH_UP_EVERY as u64))
					};
					self.keep_catch_up_read(&read)?;
					return Err(e);
				},
			};
			for key in &t.conflicts_resolved {
				read.clear_conflict(key);
			}
			for (key, ids) in &t.conflicts_recorded {
				read.record_conflict(key.clone(), ids.iter().cloned(), now);
			}
			restored.extend(t.restored);
			not_taken.extend(t.not_recovered);
			notes.extend(t.notes);
			given_elsewhere.extend(t.given_elsewhere);
			for e in &entries {
				let id = e["leaf_id"].as_str().unwrap_or("").to_string();
				if self.store.coin(&id)?.is_some() {
					read.untaken.remove(&id);
					read.evicted_untaken.remove(&id);
					read.fast_retry.remove(&id);
					read.refused.remove(&id);
				} else if t.misses.get(&id).is_some_and(|ms| !ms.is_empty() && ms.iter().all(|m| !m.passing)) {
					// Permanently refused (invalid, foreign, key reuse): stop
					// retrying by id and remember in bounded `refused` so
					// operators without by-id reads do not repeatedly reopen
					// catch-up while a mailbox cursor is pinned.
					read.untaken.remove(&id);
					read.evicted_untaken.remove(&id);
					read.fast_retry.remove(&id);
					if !id.is_empty() {
						read.insert_refused(id, now);
					}
				} else if settled
					&& !id.is_empty()
					&& (t.misses.get(&id).is_some_and(|ms| ms.iter().any(|m| m.passing))
						|| (t.batch_stubs.contains(&id) && self.is_owned_batch_stub(e)))
					&& !self.drew_nonce_of(e)?
				{
					read.insert_untaken(id, now, false);
				}
			}
			if !settled {
				let untaken_ids: Vec<String> = read.untaken.keys().cloned().collect();
				for id in untaken_ids {
					if self.store.coin(&id)?.is_some() {
						read.untaken.remove(&id);
						read.evicted_untaken.remove(&id);
						read.fast_retry.remove(&id);
						read.refused.remove(&id);
					}
				}
			}
			if entries.len() >= 10 {
				let ms = t_page.elapsed().as_millis() as f64 / entries.len() as f64;
				new_pace = (new_pace + ms) / 2.0;
			}
			if done {
				if settled {
					// A read the server kept from ending keeps no cursor of it
					// under way, and counts as no read from the first leaf.
					let ended = read_note.is_none();
					if pass.since.as_deref().is_some_and(|s| s != "0" && (ended || !is_whole_cursor(s))) {
						read.since = pass.since.clone();
					}
					if pass.whole && ended {
						read.whole_at = Some(unix_now());
					}
					for id in &pass.tried_ids {
						if self.store.coin(id)?.is_some() {
							read.untaken.remove(id);
							read.evicted_untaken.remove(id);
							read.fast_retry.remove(id);
							read.refused.remove(id);
						} else if let Some(left) = read.fast_retry.get_mut(id) {
							*left = left.saturating_sub(1);
							if *left == 0 {
								read.fast_retry.remove(id);
							}
						}
					}
				} else {
					read.fast_retry.clear();
				}
				read.prune(unix_now());
				read.pass = None;
				read.pass_retry_after = None;
				self.keep_catch_up_read(&read)?;
				if pending > 0 {
					// The pass is complete, but even a recent catch-up must
					// not delay the next read past the last settled leaf.
					self.store.delete_meta(CAUGHT_UP)?;
					if read_note.is_none() {
						read_note = Some(format!("the operator's settled point lags ({} pending), retrying at the next sync", pending));
					}
				} else {
					self.store.set_meta(CAUGHT_UP, &self.now()?.to_consensus_u32().to_string())?;
				}
				break;
			}
			if budget_ms.is_some_and(|b| started.elapsed().as_millis() as u64 >= b) {
				read.prune(unix_now());
				read.pass = Some(pass.clone());
				read.pass_retry_after = None;
				self.keep_catch_up_read(&read)?;
				more = true;
				break;
			}
			read.prune(unix_now());
			read.pass = Some(pass.clone());
			read.pass_retry_after = None;
			self.keep_catch_up_read(&read)?;
		}
		if new_pace != pace {
			self.store.set_meta(CATCH_UP_PACE, &format!("{:.3}", new_pace))?;
		}
		// A leaf of a payment over Lightning another store of the mnemonic
		// made, held as a coin here: given up as the payment stands
		// (arca #907).
		if !more {
			for n in self.settle_unrecorded_sends()? {
				if n["state"] != "live" {
					given_elsewhere.push(json!({"leaf_id": n["leaf_id"], "asset": n["asset"], "value": n["value"], "state": n["state"]}));
				}
				notes.push(n);
			}
		}
		for v in restored.iter_mut() {
			if let Some(c) = self.store.coin(v["leaf_id"].as_str().unwrap_or(""))? {
				v["state"] = json!(c.state);
			}
		}
		let mut out = json!({"served": served_count, "restored": restored, "given_elsewhere": given_elsewhere,
			"not_taken": not_taken, "notes": notes, "read": if !settled { "every page" } else if pass.whole { "from the first leaf" }
				else { "past the settled cursor" }, "pages": pages_now});
		if settled {
			out["asked"] = json!({"held": asked_held, "untaken": asked_ids});
		}
		if more {
			out["more"] = json!(true);
		}
		if let Some(n) = read_note {
			out["note"] = json!(n);
		}
		Ok((out, served))
	}

	/// Leaf ids from `ids` that the wallet already tracks from an earlier
	/// by-id attempt (still in the catch-up's `untaken` list, recently evicted
	/// from a full `untaken` queue in `evicted_untaken`, permanently `refused`,
	/// or already held or queued in restore history), so a mailbox read whose
	/// cursor is held back behind an unacknowledged message does not re-ask
	/// the operator by id, repeat refusal logs, churn the queue, or reopen the
	/// catch-up gate on every read.
	pub(crate) fn by_id_tracked(&self, ids: &[String]) -> Result<BTreeSet<String>, Error> {
		let mut read = self.catch_up_read()?;
		read.prune(unix_now());
		let listed = self.history_ids()?;
		let mut tracked = BTreeSet::new();
		for id in ids {
			if read.untaken.contains_key(id)
				|| read.evicted_untaken.contains_key(id)
				|| read.refused.contains_key(id)
				|| listed.contains(id)
				|| self.store.coin(id)?.is_some()
			{
				tracked.insert(id.clone());
			}
		}
		Ok(tracked)
	}

	/// Records unheld, non-refused `ids` as untaken for retry, bounded to
	/// [`UNTAKEN_MAX`]. When `open_gate` is true (an operator without reads by
	/// id), opens the catch-up gate once if any id was newly added; when
	/// `fast` is true, schedules bounded prompt retries (`fast_retry`) for
	/// each newly added id; when both are false (e.g., `ForeignInfoAck`),
	/// queues ids for the regular [`CATCH_UP_EVERY`] cadence without arming a
	/// prompt retry spin-loop.
	fn record_untaken_for_retry(&self, ids: &[String], open_gate: bool, fast: bool) -> Result<bool, Error> {
		let now = unix_now();
		let mut read = self.catch_up_read()?;
		read.prune(now);
		let mut newly = false;
		for id in ids {
			if read.refused.contains_key(id) || self.store.coin(id)?.is_some() {
				continue;
			}
			if read.insert_untaken(id.clone(), now, fast) {
				newly = true;
			}
		}
		if newly {
			if open_gate {
				read.pass_retry_after = None;
			}
			read.prune(now);
			self.keep_catch_up_read(&read)?;
			if open_gate {
				self.store.set_meta(CAUGHT_UP, "0")?;
			}
		}
		Ok(newly)
	}

	/// The coins `ids`, each one that the mailbox read refused as made under
	/// an owner nonce this store never drew whose key the mnemonic derives
	/// from it: a payment to a receive request another store of the
	/// mnemonic handed out (the payment name hands out the codes of every
	/// store). Each is asked of the operator by its id, with the read past
	/// the catch-up's settled cursor, and taken as the catch-up takes it
	/// ([`Self::take_served`]): every check a restore makes, and how it was
	/// given up, on its owner's own signatures, so a coin the other store
	/// spent already is taken and given up at once, never counted. Nothing
	/// waits for [`CATCH_UP_EVERY`]: the read names only these leaves, so it
	/// costs the operator one `leaf_data` request per id chunk
	/// (`info.leaf_data.leaf_ids`), and the wallet the checks of those coins
	/// alone.
	///
	/// One key, one coin, enforced locally regardless of whether the operator
	/// enforces `key_reused`: the wallet refuses any second distinct coin
	/// under an owner key it already holds (within the same batch or across
	/// syncs), except a verified `FillLeaf::Rest` that explicitly spends its
	/// live predecessor or a replacement under a reopened `pending` nonce whose
	/// prior coins are all non-spendable (`lost`, `given`, `forfeited`,
	/// `spent`, `exited`), while the operator's `key_reused` rule prevents a
	/// second leaf from being issued under one key in the first place.
	///
	/// A leaf that cannot be taken for a passing reason (or whose by-id
	/// `leaf_data` read fails outright) is recorded in the bounded 24-hour
	/// `untaken` set and retried promptly on subsequent syncs (bounded to
	/// [`UNTAKEN_FAST_RETRIES`] prompt catch-ups before falling back to
	/// [`CATCH_UP_EVERY`]); a permanently refused leaf (decode failure, wrong
	/// owner, mismatched id, bad preimage, final sweep past expiry, key reuse,
	/// or a per-entry foreign keeper acknowledgement) is remembered in the
	/// bounded 24-hour `refused` set without condemning honest batch peers and
	/// never re-asked or retried. `None` from an operator that reads no leaves
	/// by id (`info.leaf_data` zero): newly seen non-refused ids are recorded
	/// as untaken and the catch-up gate opens once so the next `sync` catches
	/// up at once.
	pub(crate) fn take_from_other_stores(&mut self, ids: &[String]) -> Result<Option<Value>, Error> {
		let info = match self.server_info() {
			Ok(info) => info,
			Err(e) => {
				if is_passing_restore_error(&e) {
					self.record_untaken_for_retry(ids, false, true)?;
				}
				return Err(e);
			},
		};
		let most = info["leaf_data"]["leaf_ids"].as_u64().unwrap_or(0) as usize;
		if info["leaf_data"]["page"].as_u64().unwrap_or(0) == 0 || most == 0 {
			self.record_untaken_for_retry(ids, true, false)?;
			return Ok(None);
		}
		let epoch = info["leaf_data"]["epoch"].as_str().unwrap_or("").to_string();
		// The catch-up's own settled cursor, so that the one leaf the read
		// serves past it besides is one the next catch-up reads anyway; a
		// cursor of another epoch, or none, reads from the first.
		let since = self.catch_up_read()?.since
			.filter(|c| c == "0" || c.split(':').next() == Some(epoch.as_str()))
			.unwrap_or_else(|| "0".into());
		let listed = self.history_ids()?;
		let mailbox = self.keys.mailbox()?;
		let mut wanted: Vec<(String, [u8; 32])> = vec![];
		let mut bad_ids: BTreeSet<String> = BTreeSet::new();
		for i in ids {
			if listed.contains(i) {
				continue;
			}
			match unhex32(i) {
				Ok(b) => wanted.push((i.clone(), b)),
				Err(_) => { bad_ids.insert(i.clone()); },
			}
		}
		let mut entries: Vec<Value> = vec![];
		let mut seen_entries: BTreeSet<String> = BTreeSet::new();
		let mut rpc_failed_ids: BTreeSet<String> = BTreeSet::new();
		let mut rpc_err: Option<Error> = None;
		let chunks: Vec<&[(String, [u8; 32])]> = wanted.chunks(most).collect();
		for (ci, chunk) in chunks.iter().enumerate() {
			let chunk_bytes: Vec<[u8; 32]> = chunk.iter().map(|(_, b)| *b).collect();
			match self.server.leaf_data_since(&mailbox, &self.genesis, &since, 1, &[], &chunk_bytes) {
				Ok(v) => {
					for e in v["asked"].as_array().into_iter().flatten() {
						let id = e["leaf_id"].as_str().unwrap_or("");
						if ids.iter().any(|i| i == id) && seen_entries.insert(canonical_json(e)) {
							entries.push(e.clone());
						}
					}
				},
				Err(e) => {
					for rem in &chunks[ci..] {
						for (id, _) in *rem {
							rpc_failed_ids.insert(id.clone());
						}
					}
					rpc_err = Some(e);
					break;
				},
			}
		}
		if let (true, Some(e)) = (entries.is_empty(), &rpc_err) {
			if is_passing_restore_error(e) {
				let failed: Vec<String> = rpc_failed_ids.into_iter().collect();
				self.record_untaken_for_retry(&failed, false, true)?;
			}
			return Err(rpc_err.expect("checked"));
		}
		let t = match self.take_served_typed(&info, &entries, &[], true, None) {
			Ok(t) => t,
			Err(TakeServedError::KeepersUnacknowledged(e)) => {
				self.record_untaken_for_retry(ids, false, true)?;
				return Err(e);
			},
			Err(TakeServedError::ForeignInfoAck(e)) => {
				// Queue innocent batch ids in `untaken` on the regular
				// `CATCH_UP_EVERY` cadence (`fast = false`, never into
				// `refused`) so they are not stranded behind the advanced
				// mailbox cursor and do not spin prompt retries on a
				// batch-level `info.signer_record` foreign-keeper refusal.
				self.record_untaken_for_retry(ids, false, false)?;
				return Err(e);
			},
			Err(TakeServedError::Other(e)) => {
				if is_passing_restore_error(&e) {
					self.record_untaken_for_retry(ids, false, true)?;
				}
				return Err(e);
			},
		};
		let mut restored = t.restored;
		for v in restored.iter_mut() {
			if let Some(c) = self.store.coin(v["leaf_id"].as_str().unwrap_or(""))? {
				v["state"] = json!(c.state);
			}
		}
		// Classify each still-unheld id: passing failures (or unserved / RPC-
		// failed chunks) go into `untaken` with prompt retry; permanent
		// refusals (invalid, foreign, mismatched id, key reuse) go into
		// `refused` and do not open catch-up; record-less batch stubs are not
		// inserted into `untaken`.
		let now = unix_now();
		let mut read = self.catch_up_read()?;
		read.prune(now);
		let mut untaken = vec![];
		let mut dirty = false;
		for id in ids {
			if self.store.coin(id)?.is_some() {
				dirty |= read.untaken.remove(id).is_some()
					| read.evicted_untaken.remove(id).is_some()
					| read.fast_retry.remove(id).is_some()
					| read.refused.remove(id).is_some();
				continue;
			}
			if listed.contains(id) {
				continue;
			}
			if t.batch_stubs.contains(id) && !t.misses.contains_key(id) && !rpc_failed_ids.contains(id) {
				continue;
			}
			let permanent_only = bad_ids.contains(id)
				|| (!rpc_failed_ids.contains(id)
					&& t.misses.get(id).is_some_and(|ms| !ms.is_empty() && ms.iter().all(|m| !m.passing)));
			if permanent_only {
				dirty |= read.untaken.remove(id).is_some()
					| read.evicted_untaken.remove(id).is_some()
					| read.fast_retry.remove(id).is_some();
				dirty |= read.insert_refused(id.clone(), now);
			} else {
				if read.insert_untaken(id.clone(), now, true) {
					dirty = true;
				}
				if read.untaken.contains_key(id) {
					untaken.push(id.clone());
				}
			}
		}
		untaken.retain(|id| read.untaken.contains_key(id));
		if dirty {
			read.prune(now);
			self.keep_catch_up_read(&read)?;
		}
		let mut out = json!({"asked": ids.len(), "served": entries.len(), "restored": restored, "given_elsewhere": t.given_elsewhere,
			"not_taken": t.not_recovered, "notes": t.notes});
		if !untaken.is_empty() {
			out["untaken"] = json!(untaken);
		}
		if let Some(e) = rpc_err {
			out["error"] = json!(e.to_string());
		}
		Ok(Some(out))
	}

	/// Whether the server serves coin `e` as given up for good: in a
	/// transfer the operator co-signed, or in a participation it released.
	/// Its word alone defers no coin to the history: its owner's signatures
	/// of how must check first ([`Self::given_up_by_owner`]), and the coin is
	/// checked with every other check later ([`Self::restore_history`]).
	fn given_for_good(e: &Value) -> bool {
		e["given"].as_array().into_iter().flatten()
			.any(|g| g["transfer"]["state"] == "signed" || g["participation"]["state"] == "released")
	}

	/// Whether the server's word that coin `e` was given up for good is
	/// backed by its owner's own signatures, checked over the coin's terms
	/// read from its record alone (`terms`, [`CoinRecord::terms`]) before
	/// anything of it is read from the chain: a transfer served as co-signed
	/// whose checkpoint pair, the owner's half and the operator's, spends the
	/// coin into its checkpoint; or a participation served as released whose
	/// id its served parts make and which names the coin, with the owner's
	/// attestation over that id and the owner's forfeit of the coin for its
	/// current round. The server's word alone, or a signature that does not
	/// check, is no evidence.
	fn given_up_by_owner(&self, e: &Value, terms: &CoinTerms) -> bool {
		e["given"].as_array().into_iter().flatten().any(|g| {
			if let Some(t) = g.get("transfer") {
				if t["state"] != "signed" {
					return false;
				}
				let cpv = amount(&t["checkpoint_value"], "a checkpoint value").unwrap_or(0);
				let (Some(owner), Some(operator)) = (signature(&t["checkpoint_sig"]), signature(&t["checkpoint_operator_sig"])) else {
					return false;
				};
				let pair = Pair { operator, owner };
				return [false, true].into_iter().any(|exit| terms.checks_checkpoint(None, exit && terms.exit_allowed(), cpv, &pair));
			}
			let p = &g["participation"];
			self.attested_release(p, &terms.leaf.owner, &terms.id).is_some_and(|unlock| p["forfeits"].as_array().into_iter().flatten()
				.any(|f| unhex32(f["unlock_hash"].as_str().unwrap_or("")).ok() == Some(unlock)
					&& forfeit_by_owner(&terms.leaf, terms.asset, terms.value, terms.id, f)))
		})
	}

	/// The current unlock hash of `p`, a participation served as released,
	/// when its id is the one its served parts make, it names coin `leaf`
	/// among its inputs, and `owner`'s attestation over that id verifies.
	fn attested_release(&self, p: &Value, owner: &XOnlyPublicKey, leaf: &LeafId) -> Option<[u8; 32]> {
		if p["state"] != "released" {
			return None;
		}
		let sp = self.served_participation(p).ok()?;
		let unlock = unhex32(p["unlock_hash"].as_str().unwrap_or("")).ok()?;
		(hex(&sp.computed).eq_ignore_ascii_case(&sp.pid) && sp.inputs.contains(leaf)
			&& signature(&p["attestation"]).is_some_and(|a| arca_covenant::sign::verify_digest(&a, &sp.computed, owner)))
			.then_some(unlock)
	}

	/// The coins served (`entries`) split in two: those a restore checks at
	/// once, and its history, checked a step at each `sync` after. A coin
	/// goes to the history only on evidence its owner signed, checked first,
	/// over the coin's terms its record names and with no read of the chain:
	/// a coin the server serves as given up for good with its owner's own
	/// signatures of how ([`Self::given_up_by_owner`]); and a coin a
	/// transfer record served names as an input with the pair that spends
	/// that very coin into its checkpoint (by the owner key and nonce of the
	/// input, which the wallet's keys use once, and the coin's terms; the
	/// coin's own record aside): a coin that may be spent is counted only
	/// once the records that may spend it are checked. Either is evidence
	/// only for a record whose owner key is the one the mnemonic derives from
	/// its nonce. Any other coin is checked at once, whatever the server says
	/// of it, so no word of the server's and no record it makes up holds a
	/// live coin back from the balance, its exit and its deposits; and with
	/// it the leaves the participation the server says it was given up to
	/// made, so the coin is not counted beside them. So is a coin served
	/// without its record: nothing of it can be checked before its step.
	/// A leaf received over Lightning, and a lock between two holders
	/// (`htlc-2`, whose refund its payer signs, not its owner), are checked
	/// at once whatever is served of them: their claim decides where they
	/// stand. And at most one coin of an owner nonce goes to the history, as
	/// the wallet's keys use each once: a pair its owner signed over one
	/// coin's terms holds no other coin of the same terms back.
	fn split_history(&self, entries: &[Value]) -> Result<(Vec<Value>, Vec<Value>), Error> {
		let record = |e: &Value| unhex(e["record"].as_str().unwrap_or("")).ok().filter(|b| !b.is_empty())
			.and_then(|b| CoinRecord::from_bytes(&b).ok());
		// Whether a record is the wallet's own: its owner key the one the
		// mnemonic derives from its nonce.
		let own = |r: &CoinRecord| {
			let (key, nonce) = owner_of(r);
			self.keys.leaf_xonly(&nonce).is_ok_and(|k| k == key)
		};
		// Each input a transfer record served spends into its checkpoint
		// with a pair that checks, by the input's owner nonce: the coins whose
		// records name it, each with the id of the coin it spends.
		let mut named: BTreeMap<[u8; 32], BTreeSet<(String, LeafId)>> = BTreeMap::new();
		for e in entries {
			if let Some(CoinRecord::Transfer(t)) = record(e) {
				for i in &t.inputs {
					let Ok(it) = i.coin.terms() else { continue };
					if own(&i.coin) && it.checks_checkpoint(i.lock, i.exit, i.checkpoint_value, &i.checkpoint) {
						named.entry(owner_of(&i.coin).1).or_default().insert((e["leaf_id"].as_str().unwrap_or("").to_string(), it.id));
					}
				}
			}
		}
		let (mut now, mut later) = (vec![], vec![]);
		// The coins of the history whose records name each coin.
		let mut namers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
		// The owner nonces of the coins left to the history: one coin each.
		let mut later_nonces: BTreeSet<[u8; 32]> = BTreeSet::new();
		// A coin held already (a restore run again, after one cut short) is
		// split as any other: one of the history is settled by how it was
		// given up ([`Self::settle_held_history`]), never left counted.
		for e in entries {
			let id = e["leaf_id"].as_str().unwrap_or("");
			let r = record(e).filter(|r| own(r));
			let terms = r.as_ref().and_then(|r| r.terms().ok());
			let by: BTreeSet<String> = match (&r, &terms) {
				(Some(r), Some(t)) => named.get(&owner_of(r).1).into_iter().flatten()
					.filter(|(b, spent)| b != id && *spent == t.id).map(|(b, _)| b.clone()).collect(),
				_ => BTreeSet::new(),
			};
			// Only on evidence checked over the coin's own record: one served
			// without it is checked at once.
			let given = Self::given_for_good(e) && terms.as_ref().is_some_and(|t| self.given_up_by_owner(e, t));
			let at_once = r.as_ref().is_none_or(|r| Self::received_htlc(r) || r.is_lock());
			let nonce = r.as_ref().map(|r| owner_of(r).1);
			if !at_once && (given || !by.is_empty()) && nonce.is_some_and(|n| later_nonces.insert(n)) {
				namers.insert(id.to_string(), by);
				later.push(e.clone());
			} else {
				now.push(e.clone());
			}
		}
		// A coin taken at once that the server serves as given up to a
		// participation is judged beside the leaves that participation made
		// (by their owner nonces), and those beside theirs, as a restore that
		// takes everything at once judges it: held with them, the
		// participation completes from them, signing nothing, and the coin is
		// counted no more; left to the history, they would leave the coin
		// counted beside the leaf it was given up for until their step.
		let nonce_of = |e: &Value| match record(e) {
			Some(r) => Some(owner_of(&r).1),
			None => unhex32(e["owner_nonce"].as_str().unwrap_or("")).ok(),
		};
		let mut frontier: Vec<Value> = now.clone();
		while !frontier.is_empty() && !later.is_empty() {
			let made: BTreeSet<[u8; 32]> = frontier.iter().flat_map(|e| e["given"].as_array().cloned().unwrap_or_default())
				.flat_map(|g| g["participation"]["outputs"].as_array().cloned().unwrap_or_default())
				.filter_map(|o| unhex32(o["leaf"]["owner_nonce"].as_str().unwrap_or("")).ok()).collect();
			let (more, kept): (Vec<Value>, Vec<Value>) = later.into_iter().partition(|e| nonce_of(e).is_some_and(|n| made.contains(&n)));
			later = kept;
			for e in &more {
				namers.remove(e["leaf_id"].as_str().unwrap_or(""));
			}
			now.extend(more.iter().cloned());
			frontier = more;
		}
		// A coin of the history that a record taken at once names as an input
		// (a transfer's, a fill's) is taken at once with it: a coin is judged
		// beside the coins it was made from (a trade that can never complete
		// starts the return of the coin given into it, a claim spends the
		// leaf it claims), as a restore that takes everything at once judges
		// it.
		let mut parents: BTreeSet<[u8; 32]> = BTreeSet::new();
		for e in &now {
			if let Some(r) = record(e) {
				parents.extend(r.parents().into_iter().map(|p| owner_of(p).1));
			}
		}
		// And a coin of the history whose record spends a leaf received over
		// Lightning that is taken at once: the leaf is spent by its claim only
		// once the wallet holds a coin the claim made (D68), so that coin is
		// judged with it, or the leaf would be counted until its step.
		let received: BTreeSet<[u8; 32]> = now.iter().filter_map(|e| record(e)).filter(Self::received_htlc)
			.map(|r| owner_of(&r).1).collect();
		let (mut moved, kept): (Vec<Value>, Vec<Value>) = later.into_iter()
			.partition(|e| record(e).is_some_and(|r| parents.contains(&owner_of(&r).1)
				|| r.parents().iter().any(|p| received.contains(&owner_of(p).1))));
		later = kept;
		// A coin taken at once is never named by a record left to the
		// history: the records that spend a moved coin move with it, and
		// theirs with them, as a restore that takes everything at once judges
		// a coin beside the records that spend it.
		let mut up: BTreeSet<[u8; 32]> = moved.iter().filter_map(|e| record(e)).map(|r| owner_of(&r).1).collect();
		loop {
			let (more, kept): (Vec<Value>, Vec<Value>) = later.into_iter()
				.partition(|e| record(e).is_some_and(|r| r.parents().iter().any(|p| up.contains(&owner_of(p).1))));
			later = kept;
			if more.is_empty() {
				break;
			}
			up.extend(more.iter().filter_map(|e| record(e)).map(|r| owner_of(&r).1));
			moved.extend(more);
		}
		for e in &moved {
			namers.remove(e["leaf_id"].as_str().unwrap_or(""));
		}
		now.append(&mut moved);
		// A coin of the history comes after every coin of the history whose
		// record names it, and after every batch/accumulator leaf created by a
		// released participation it was given up to, so the coin a claim,
		// transfer, or refresh made is held before the coin it spends is judged
		// ([`Self::restore_given`], [`Self::restore_participations`]).
		let mut by_nonce: BTreeMap<[u8; 32], BTreeSet<String>> = BTreeMap::new();
		for e in entries {
			if let Some(r @ (CoinRecord::Leaf { .. } | CoinRecord::Accumulator { .. })) = record(e) {
				by_nonce.entry(owner_of(&r).1).or_default().insert(e["leaf_id"].as_str().unwrap_or("").to_string());
			}
		}
		for e in &later {
			let id = e["leaf_id"].as_str().unwrap_or("");
			for g in e["given"].as_array().into_iter().flatten() {
				let p = &g["participation"];
				if p["state"] != "released" {
					continue;
				}
				for o in p["outputs"].as_array().into_iter().flatten() {
					if let Ok(nonce) = unhex32(o["leaf"]["owner_nonce"].as_str().unwrap_or(""))
						&& let Some(children) = by_nonce.get(&nonce)
					{
						let entry = namers.entry(id.to_string()).or_default();
						for child in children {
							if child != id {
								entry.insert(child.clone());
							}
						}
					}
				}
			}
		}
		let mut ordered = vec![];
		let mut placed: BTreeSet<String> = BTreeSet::new();
		let in_history: BTreeSet<String> = namers.keys().cloned().collect();
		while !later.is_empty() {
			let (mut ready, mut rest): (Vec<Value>, Vec<Value>) = later.into_iter().partition(|e| {
				namers.get(e["leaf_id"].as_str().unwrap_or("")).is_none_or(|by| by.iter().all(|b| placed.contains(b) || !in_history.contains(b)))
			});
			// Records naming each other in a ring cannot be: whatever is left
			// then goes last, in the order served.
			if ready.is_empty() {
				ready = std::mem::take(&mut rest);
			}
			for e in &ready {
				placed.insert(e["leaf_id"].as_str().unwrap_or("").to_string());
			}
			ordered.extend(ready);
			later = rest;
		}
		Ok((now, ordered))
	}

	/// Whether `record` is a leaf received over Lightning (`htlc-1`, received):
	/// its claim decides where it stands, which only the restore's checks of
	/// it at once can judge (D68), whatever the server serves of it.
	fn received_htlc(record: &CoinRecord) -> bool {
		let htlc = match record {
			CoinRecord::Leaf { record, .. } => record.leaf().htlc,
			CoinRecord::Accumulator { record, .. } => record.leaf().htlc,
			CoinRecord::Board(b) => b.leaf().htlc,
			CoinRecord::Transfer(t) => t.leaf.htlc,
			CoinRecord::Fill(_) => None,
		};
		htlc.is_some_and(|h| h.direction == arca_covenant::HtlcDirection::Receive)
	}

	/// Keeps `history` as the coins left to [`Self::restore_history`],
	/// those the store does not hold, in place of any list kept before.
	fn keep_history(&self, history: &[Value]) -> Result<(), Error> {
		let ids = self.store.coin_ids()?;
		let mut left = vec![];
		let mut history_ids = vec![];
		for e in history {
			let id = e["leaf_id"].as_str().unwrap_or("");
			if ids.contains(id) {
				match self.store.coin(id)? {
					Some(c) if entry_matches_held(e, &c) => continue,
					Some(_) => {
						// Keep mismatched entry in RESTORE_HISTORY so restore_history
						// still refuses it, while keeping the held coin's id out of
						// RESTORE_HISTORY_IDS so catch-up continues syncing the held coin.
						left.push(e.clone());
					},
					None => {
						left.push(e.clone());
						history_ids.push(e["leaf_id"].clone());
					},
				}
			} else {
				left.push(e.clone());
				history_ids.push(e["leaf_id"].clone());
			}
		}
		if left.is_empty() {
			// The ids and the list together, so a program stopped between the
			// two never leaves ids with no list.
			self.store.delete_metas(&[RESTORE_HISTORY_IDS, RESTORE_HISTORY, HISTORY_FAILED])
		} else {
			self.store.set_metas(&[(RESTORE_HISTORY, Value::Array(left).to_string()), (RESTORE_HISTORY_IDS, Value::Array(history_ids).to_string())])
		}
	}

	/// Clears stray [`RESTORE_HISTORY_IDS`] (and [`HISTORY_FAILED`]) when
	/// [`RESTORE_HISTORY`] is empty, and sets the next catch-up to read from
	/// the first leaf so no listed coin was passed over for good.
	pub(crate) fn clear_stray_history_ids(&self) -> Result<(), Error> {
		let has_ids = self.store.meta(RESTORE_HISTORY_IDS)?.is_some();
		if (!has_ids && self.store.meta(RESTORE_HISTORY)?.is_none()) || !self.history()?.is_empty() {
			return Ok(());
		}
		self.store.all_or_nothing(|_| {
			self.store.delete_metas(&[RESTORE_HISTORY_IDS, RESTORE_HISTORY, HISTORY_FAILED])?;
			if has_ids && self.store.meta(CATCH_UP_READ)?.is_some() {
				self.catch_up_from_the_start()?;
			}
			Ok(())
		})
	}

	fn history(&self) -> Result<Vec<Value>, Error> {
		Ok(self.store.meta(RESTORE_HISTORY)?.and_then(|v| serde_json::from_str::<Value>(&v).ok())
			.and_then(|v| v.as_array().cloned()).unwrap_or_default())
	}

	/// How many coins of a restore's history are left to check.
	/// Read from the ids alone, which are written with the list in one
	/// transaction: `balance` asks it at every read.
	pub(crate) fn history_left(&self) -> Result<usize, Error> {
		Ok(self.history_ids()?.len())
	}

	/// Whether every coin a restore left to its history waits for its base
	/// to come back to the chain ([`WAITING_SINCE`]): no step can check one
	/// of them now.
	pub(crate) fn history_all_waiting(&self) -> Result<bool, Error> {
		let all = self.history()?;
		Ok(!all.is_empty() && all.iter().all(|e| !e[WAITING_SINCE].is_null()))
	}

	/// The ids of the coins a restore left to its history's steps.
	pub(crate) fn history_ids(&self) -> Result<BTreeSet<String>, Error> {
		Ok(self.store.meta(RESTORE_HISTORY_IDS)?.and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok()).unwrap_or_default()
			.into_iter().collect())
	}

	/// One step of a restore's history: at most [`HISTORY_STEP`] of the
	/// coins it left, checked as the restore checks a coin (its record, its
	/// owner key, its tree, the chain, then how it was given up, on its
	/// owner's own signatures); then what the records of every coin held
	/// say of the coins they spend, and the birthday lowered to the oldest
	/// base. `None` when nothing is left. A step that stops at an error keeps
	/// what it took, and the next takes the rest.
	pub fn restore_history(&mut self) -> Result<Option<Value>, Error> {
		self.restore_history_within(None)
	}

	/// [`Self::restore_history`]; with `budget_ms`, a slice of it: coins are
	/// taken a few at a time until the slice has run that long, at least one
	/// and at most [`HISTORY_STEP`]. How many go together follows what a coin
	/// has cost to check ([`HISTORY_PACE`]), so a slice ends close to its
	/// budget on a far link and on a near one alike, with the coin it was
	/// checking when the budget ran out. A program that answers a person
	/// from the wallet runs slices while nobody asks, and the person's ask
	/// waits at most for the end of one. `sync` runs one slice of
	/// [`SYNC_HISTORY_MS`].
	///
	/// A coin is the least a slice takes. Its step goes on, before the slice
	/// ends, through what taking it brings in: a participation it was given
	/// up to completed, whose new leaves may be coins of the list given up in
	/// turn, settled then, and theirs ([`Self::settle_held_history`]). Ended
	/// anywhere between, the wallet would count a coin it gave up beside the
	/// coin it was given up for until the next slice. So a coin is weighed,
	/// before it is taken, by the participations its step will rebuild
	/// ([`Cascade`]), and what its step reads of the operator and the node is
	/// read ahead, the operator first, the node in a few batches (arca #860):
	/// a dear coin waits for a slice of its own rather than end one late, and
	/// costs a few round trips rather than a few for each new leaf, one after
	/// another.
	///
	/// A step that stops at an error is marked ([`HISTORY_FAILED`]), and the
	/// schedule waits a little before the next; one that ends without one
	/// clears the mark.
	pub fn restore_history_within(&mut self, budget_ms: Option<u64>) -> Result<Option<Value>, Error> {
		// What the step asks the operator is read ahead for the step alone.
		*self.read_ahead.borrow_mut() = Some(ReadAhead::default());
		let out = self.history_step(budget_ms);
		self.read_ahead.borrow_mut().take();
		if out.is_err() {
			let at = self.now().map(|t| t.to_consensus_u32().to_string()).unwrap_or_default();
			let _ = self.store.set_meta(HISTORY_FAILED, &at);
		} else if self.store.meta(HISTORY_FAILED)?.is_some() {
			self.store.delete_meta(HISTORY_FAILED)?;
		}
		out
	}

	/// One step of a restore's history ([`Self::restore_history_within`]).
	fn history_step(&mut self, budget_ms: Option<u64>) -> Result<Option<Value>, Error> {
		let started = web_time::Instant::now();
		self.backfill_unindexed_fills()?;
		let all = self.history()?;
		if all.is_empty() {
			self.clear_stray_history_ids()?;
			return Ok(None);
		}
		let info = self.server_info()?;
		// The coins taken since the last step looked (a participation completed,
		// a catch-up, the mailbox, or a step cut short): what this step looks
		// at beside its own. Told by the store's own order of its rows, which
		// never steps back as a clock can.
		let since = self.store.meta(HISTORY_LOOKED)?.and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
		let looked = self.store.coin_row_last()?;
		// A step cut short (the program closed, the link lost) may have taken
		// a coin and not yet applied how it was given up, and a participation
		// completed or a catch-up may have taken one of the list since: each
		// such coin is settled first, by its own served record, as a restore
		// that took everything at once settles it, so none is left counted.
		let (unheld, mut notes) = self.settle_held_history(&all)?;
		let ops0 = super::chain::operator_calls();
		let mut parts = json!({"settle": started.elapsed().as_millis() as u64, "take": 0, "chain": 0});
		// The next coins of the list, those whose bases are in a block of the
		// active chain: a coin resting on a transaction an anchor-driven
		// reorganisation took out of the chain waits in the list until it is
		// mined again (or can never return), as it would have been taken
		// while it was in a block. Bitcoin anchoring decides, not the order.
		// The wait is bounded ([`HISTORY_WAIT_MOST`]): a transaction the
		// server names that never confirms (a lie, or one a reorganisation
		// left out for good) holds no coin in the list for ever; past the
		// bound the coin is taken as a restore that takes everything at once
		// takes it.
		let now = self.now()?.to_consensus_u32() as u64;
		let mut pace: u64 = self.store.meta(HISTORY_PACE)?.and_then(|v| v.parse().ok()).unwrap_or(0);
		let mut queue: std::collections::VecDeque<Value> = unheld.into();
		// The coins of the list by the owner nonce the server names for each:
		// those a completion brings in ([`Self::cascade_of`]; one held is
		// never looked for).
		let listed = Self::listed_by_nonce(&all);
		let (mut later, mut waiting, mut checked) = (vec![], 0usize, 0usize);
		let (mut restored, mut not_recovered) = (vec![], vec![]);
		// A batch grows to at most twice the last: coins that cost little
		// teach a pace that the next, dearer ones would overrun. Both count
		// in units: a coin, and each participation its step rebuilds.
		let mut last = 1u64;
		while checked < HISTORY_STEP {
			let room = HISTORY_STEP - checked;
			let spent = started.elapsed().as_millis() as u64;
			let units = match budget_ms {
				None => u64::MAX,
				Some(budget) => {
					// Past the budget, or so close that one more coin at the
					// pace would overrun it by more than half a coin: the slice
					// ends. Only a coin dearer than the pace overruns it.
					if checked > 0 && (spent >= budget || spent + pace / 2 >= budget) {
						break;
					}
					if pace == 0 { 1 } else { (budget.saturating_sub(spent) / pace).clamp(1, 2 * last) }
				},
			};
			let tc = web_time::Instant::now();
			let ahead: Vec<Txid> = queue.iter().take(2 * room.min(usize::try_from(units).unwrap_or(usize::MAX)))
				.flat_map(Self::served_bases).filter_map(|t| Txid::from_str(&t).ok()).collect();
			self.chain.read_ahead_of(&ahead, &[]);
			let mut batch = vec![];
			let (mut weight, mut cascade) = (0u64, Cascade::default());
			while batch.len() < room {
				let Some(mut e) = queue.pop_front() else { break };
				if self.base_out_of_chain(&e)? {
					let since = e[WAITING_SINCE].as_u64().unwrap_or(now);
					if now.saturating_sub(since) < HISTORY_WAIT_MOST as u64 {
						e[WAITING_SINCE] = json!(since);
						waiting += 1;
						later.push(e);
						continue;
					}
				}
				// What its step goes on to do, guessed before anything is
				// written. A batch weighs no more than the pace leaves room
				// for, one coin at least; and once the slice has checked a
				// coin, one whose step at the pace would overrun the budget
				// by more than half of it waits, first in the list, for the
				// next slice, which takes it whatever it weighs.
				let c = self.cascade_of(std::slice::from_ref(&e), &listed)?;
				let w = 1 + c.rebuilt.len() as u64;
				let overruns = budget_ms.is_some_and(|budget| checked > 0 && spent + pace.saturating_mul(w) / 2 >= budget);
				let waits = if batch.is_empty() { overruns } else { weight + w > units };
				if waits {
					queue.push_front(e);
					break;
				}
				weight += w;
				cascade.rebuilt.extend(c.rebuilt);
				cascade.named.extend(c.named);
				batch.push(e);
			}
			if batch.is_empty() {
				break;
			}
			parts["chain"] = json!(parts["chain"].as_u64().unwrap_or(0) + tc.elapsed().as_millis() as u64);
			let t = web_time::Instant::now();
			// What the batch's step goes on to read, read ahead before anything
			// is written: a slice that stops at an error here has written
			// nothing.
			self.read_ahead_cascade(&cascade)?;
			let TakenServed { restored: r, not_recovered: n, notes: taken_notes, given_elsewhere: _, misses: _, batch_stubs: _, .. } =
				self.take_served(&info, &batch, &[], false, None)?;
			// A coin of the batch that a coin before it brought in (a refresh it
			// completed recovered it from the published tree) was held when its
			// turn came, and the pass took it as held: how it was given up is
			// applied now, by its own served record.
			let (_, settled) = self.settle_held_history(&batch)?;
			notes.extend(settled);
			parts["take"] = json!(parts["take"].as_u64().unwrap_or(0) + t.elapsed().as_millis() as u64);
			let per = t.elapsed().as_millis() as u64 / weight;
			// The pace rises at once to a dearer unit's cost and falls by halves.
			pace = if per >= pace { per.max(1) } else { ((pace + per) / 2).max(1) };
			last = weight;
			checked += batch.len();
			restored.extend(r);
			not_recovered.extend(n);
			notes.extend(taken_notes);
		}
		later.extend(queue);
		let ta = web_time::Instant::now();
		let (rest, settled) = self.settle_held_history(&later)?;
		notes.extend(settled);
		// What the records of the coins taken since the last step say of the
		// coins they spend, and what every record held says of those coins;
		// and the birthday lowered to their bases. Once the list is done, both
		// over every coin held, as a restore that takes everything at once
		// leaves them.
		let whole = rest.is_empty();
		let new = if whole { None } else { Some(self.store.coin_ids_since(since)?) };
		notes.extend(self.held_records_spend(new.as_ref())?);
		self.lower_birthday_of(new.as_ref(), &[])?;
		self.store.all_or_nothing(|_| {
			self.keep_history(&rest)?;
			self.store.set_metas(&[(HISTORY_LOOKED, looked.to_string()), (HISTORY_PACE, pace.to_string())])?;
			// The history done, the next catch-up reads from the first leaf: what
			// the steps left untaken is looked at again with the rest.
			if whole {
				self.catch_up_from_the_start()?;
			}
			Ok(())
		})?;
		for v in restored.iter_mut() {
			if let Some(c) = self.store.coin(v["leaf_id"].as_str().unwrap_or(""))? {
				v["state"] = json!(c.state);
			}
		}
		let left = self.history_left()?;
		parts["after"] = json!(ta.elapsed().as_millis() as u64);
		parts["operator"] = super::chain::operator_between(&ops0, &super::chain::operator_calls()).1;
		let mut out = json!({"checked": checked, "restored": restored, "not_recovered": not_recovered, "notes": notes,
			"left": left, "loading": left > 0, "ms": started.elapsed().as_millis() as u64, "parts": parts});
		if waiting > 0 {
			out["waiting_for_the_chain"] = json!(waiting);
		}
		Ok(Some(out))
	}

	/// Whether a transaction coin `e` rests on, as the server names them, is
	/// in no block of the active chain and can still return to it (taken out
	/// by a reorganisation, back in the mempool or not): the coin waits. One
	/// the node does not know, or that can never return, does not wait: the
	/// coin's own check says what becomes of it.
	fn base_out_of_chain(&self, e: &Value) -> Result<bool, Error> {
		for t in Self::served_bases(e) {
			let Ok(txid) = Txid::from_str(&t) else { continue };
			if self.chain.tx_block(&txid)?.is_some() {
				continue;
			}
			if let Some(tx) = self.chain.transaction(&txid)? {
				if !self.chain.gone(&tx)? {
					return Ok(true);
				}
			}
		}
		Ok(false)
	}

	/// The coins of `list` (a restore's history) by the owner nonce the server
	/// names for each, a leaf served without its record too: the coins a
	/// completion's new leaves may be ([`Self::cascade_of`]).
	fn listed_by_nonce(list: &[Value]) -> BTreeMap<[u8; 32], Vec<&Value>> {
		let mut listed: BTreeMap<[u8; 32], Vec<&Value>> = BTreeMap::new();
		for e in list {
			if let Ok(n) = unhex32(e["owner_nonce"].as_str().unwrap_or("")) {
				listed.entry(n).or_default().push(e);
			}
		}
		listed
	}

	/// The [`Cascade`] of coins `from` of a restore's history, `listed` the
	/// coins of its list by owner nonce ([`Self::listed_by_nonce`]): read from
	/// what the server served and from the store, nothing written. A
	/// participation a coin was given up to is followed in its forfeit step,
	/// and rebuilt, when the server serves it issued or released with a
	/// forfeit of the coin for its current attempt
	/// ([`Self::restore_participation`]), the wallet holds it in no other step
	/// ([`Self::restore_participations`]), and some new leaf it wants is not
	/// held (else it is completed from the leaves held). A released one's new
	/// leaves that are coins of the list are settled in turn once it
	/// completes, and the same of them.
	fn cascade_of<'a>(&self, from: &'a [Value], listed: &BTreeMap<[u8; 32], Vec<&'a Value>>) -> Result<Cascade, Error> {
		let mut c = Cascade::default();
		let mut seen: BTreeSet<&str> = BTreeSet::new();
		let mut todo: Vec<&Value> = from.iter().rev().collect();
		while let Some(e) = todo.pop() {
			if !seen.insert(e["leaf_id"].as_str().unwrap_or("")) {
				continue;
			}
			c.named.extend(Self::served_bases(e).iter().filter_map(|t| Txid::from_str(t).ok()));
			for g in e["given"].as_array().into_iter().flatten() {
				let p = &g["participation"];
				let forfeits = p["forfeits"].as_array().cloned().unwrap_or_default();
				c.named.extend(forfeits.iter().filter_map(|f| f["round_txid"].as_str().and_then(|t| Txid::from_str(t).ok())));
				let pid = p["participation_id"].as_str().unwrap_or("");
				let current = forfeits.iter().find(|f| f["unlock_hash"].is_string() && f["unlock_hash"] == p["unlock_hash"]);
				let Some(current) = current else { continue };
				if !matches!(p["state"].as_str(), Some("issued" | "released")) || pid.is_empty() || c.rebuilt.contains_key(pid)
					|| c.rebuilt.len() >= CASCADE_MOST || !matches!(self.store.participation_state(pid)?.as_deref(), None | Some("forfeiting"))
				{
					continue;
				}
				let outputs = p["outputs"].as_array().cloned().unwrap_or_default();
				let nonces: Vec<Option<[u8; 32]>> = outputs.iter().map(|o| o["leaf"]["owner_nonce"].as_str().and_then(|n| unhex32(n).ok())).collect();
				let mut unheld = vec![];
				for n in nonces.iter().flatten() {
					if !self.store.nonce(n)?.is_some_and(|r| r.leaf_id.is_some()) {
						unheld.push(*n);
					}
				}
				if !outputs.is_empty() && nonces.iter().all(Option::is_some) && unheld.is_empty() {
					continue;
				}
				// What it wants, as the wallet keeps it once it holds it.
				let wanted: Vec<Value> = outputs.iter().map(|o| match o.get("offboard") {
					Some(off) => json!({"offboard": off}),
					None => json!({"nonce": o["leaf"]["owner_nonce"]}),
				}).collect();
				c.rebuilt.insert(pid.to_string(), (current["round_txid"].as_str().map(str::to_string), wanted));
				if p["state"] == "released" {
					for n in unheld {
						todo.extend(listed.get(&n).into_iter().flatten().copied());
					}
				}
			}
		}
		Ok(c)
	}

	/// Reads ahead what the checks of `c` will read ([`Cascade`]): how each
	/// participation it rebuilds stands, with every one the wallet follows in
	/// its forfeit step already (which each completion follows too), and the
	/// published batches of their new leaves, asked of the operator one after
	/// the other and held for the call ([`ReadAhead`]; not asked outside one,
	/// where nothing would hold them); then, of the node, in a few batches,
	/// every transaction `c` names, each round, and the batch outputs the new
	/// leaves rest on. Hints only: a read that fails here is made again where
	/// it is used, and says why there.
	fn read_ahead_cascade(&self, c: &Cascade) -> Result<(), Error> {
		let mut rounds: BTreeSet<Txid> = BTreeSet::new();
		let mut outputs: BTreeSet<elements::OutPoint> = BTreeSet::new();
		if self.read_ahead.borrow().is_some() {
			let mut rebuilt: BTreeMap<String, (Option<String>, Vec<Value>)> = c.rebuilt.clone();
			for p in self.store.participations_in(&["forfeiting"])? {
				let wanted = || serde_json::from_str::<Value>(&p.3).ok().and_then(|w| w.as_array().cloned()).unwrap_or_default();
				if let Some(r) = rebuilt.get_mut(&p.0) {
					// The round its forfeit step follows, which the rebuild reads.
					*r = (p.6.clone().or(r.0.take()), wanted());
				} else if serde_json::from_str::<Value>(&p.1).is_ok_and(|b| b["restored"] == json!(true)) {
					let wanted = wanted();
					let held = wanted.iter().all(|w| unhex32(w["nonce"].as_str().unwrap_or("")).ok()
						.is_some_and(|n| self.store.nonce(&n).ok().flatten().is_some_and(|r| r.leaf_id.is_some())));
					if wanted.is_empty() || !held {
						rebuilt.insert(p.0.clone(), (p.6.clone(), wanted));
					}
				}
			}
			// The statuses, and then the batches, each asked together (arca
			// #784).
			self.read_statuses_ahead(rebuilt.keys().cloned());
			let mut placed: Vec<(Txid, String, BTreeSet<u32>)> = vec![];
			for (pid, (round, wanted)) in &rebuilt {
				let st = self.participation_status(pid).ok();
				let Some(rtx) = round.clone().or_else(|| st.as_ref().and_then(|s| s["round"]["txid"].as_str().map(str::to_string))) else { continue };
				let Ok(txid) = Txid::from_str(&rtx) else { continue };
				rounds.insert(txid);
				let Some(st) = st else { continue };
				placed.push((txid, rtx, Self::new_leaf_batches(wanted, &st)));
			}
			self.ask_trees(placed.iter().flat_map(|(_, rtx, vouts)| vouts.iter().map(move |v| (rtx.clone(), *v))));
			for (txid, rtx, vouts) in &placed {
				for &vout in vouts {
					if self.read_tree_ahead(rtx, vout) {
						outputs.insert(elements::OutPoint::new(*txid, vout));
					}
				}
			}
		}
		rounds.extend(c.named.iter().copied());
		if !rounds.is_empty() || !outputs.is_empty() {
			self.chain.read_ahead_of(&rounds.into_iter().collect::<Vec<_>>(), &outputs.into_iter().collect::<Vec<_>>());
		}
		Ok(())
	}

	/// Asks the operator for the published batch at output `vout` of round
	/// `txid` once in a call that reads ahead ([`ReadAhead`]), where
	/// [`Self::published_tree`] finds it: whether it was published and
	/// rebuilds.
	fn read_tree_ahead(&self, txid: &str, vout: u32) -> bool {
		let key = (txid.to_string(), vout);
		if let Some(got) = self.read_ahead.borrow().as_ref().and_then(|r| r.trees.get(&key)) {
			return got.is_ok();
		}
		let got = self.ask_published_tree(txid, vout);
		let ok = got.is_ok();
		if let Some(r) = self.read_ahead.borrow_mut().as_mut() {
			r.trees.insert(key, got);
		}
		ok
	}

	/// The coins that held coins' records spend in a transfer or fill, among
	/// those of the owner nonces `wanted` (the held coins in `skip` aside):
	/// each record checked when its coin was taken, read as it stands now. Its
	/// record, which the operator co-signed, spends the coin whatever the
	/// server names the transfer (`None`).
	fn held_spenders(&self, wanted: &BTreeSet<[u8; 32]>, skip: &BTreeSet<String>, now: MedianTime)
		-> Result<BTreeMap<String, Option<String>>, Error>
	{
		let mut out = BTreeMap::new();
		for c in self.store.coins()? {
			if skip.contains(&c.leaf_id) {
				continue;
			}
			let Ok(record) = Self::record_of(&c) else { continue };
			if !matches!(record, CoinRecord::Transfer(_) | CoinRecord::Fill(_))
				|| !record_spent_nonces(&record).iter().any(|n| wanted.contains(n))
			{
				continue;
			}
			let Some(valid) = self.held_valid(&c, now) else { continue };
			match &valid.origin {
				ValidOrigin::Transfer { inputs, .. } => {
					for i in inputs {
						out.entry(i.coin.id.to_string()).or_insert(None);
					}
				},
				ValidOrigin::Fill { .. } => {
					for sid in fill_spent_ids(&valid) {
						out.entry(sid).or_insert(None);
					}
				},
				_ => {},
			}
		}
		Ok(out)
	}

	/// The coins of `list` (a restore's history) that the wallet holds now
	/// by another way than their own step (a participation completed takes
	/// its new leaves, a catch-up or the mailbox a coin): how each was given
	/// up, as the server serves it, applied at once on its owner's own
	/// signatures ([`Self::restore_given`]), so that a leaf a later transfer
	/// spent is never counted between two steps. Answers the coins still to
	/// check, and the notes.
	fn settle_held_history(&mut self, list: &[Value]) -> Result<(Vec<Value>, Vec<Value>), Error> {
		let now = self.now()?;
		let mut notes = vec![];
		let mut rest: Vec<Value> = list.to_vec();
		// Settled in rounds: a coin settled here may have been given up in a
		// participation the operator released, now followed in its forfeit
		// step on the wallet's own forfeits. It is completed here, as a
		// coin's pass completes it (not left with no new leaves recorded until
		// a later step, when a sync would run its forfeit step again and a
		// quote would count its new leaves as arriving), and the completion
		// can bring in new leaves that are themselves entries of the list,
		// given up later: those are settled in the next round, until a round
		// brings in nothing, so none leaves the list unsettled.
		loop {
			let mut held: BTreeMap<String, (Value, super::store::CoinRow)> = BTreeMap::new();
			let mut unheld = vec![];
			// One read of the ids held for the whole list, which a long history
			// makes hundreds of coins; each coin held is read then.
			let ids = self.store.coin_ids()?;
			for e in rest {
				let id = e["leaf_id"].as_str().unwrap_or("");
				match if ids.contains(id) { self.store.coin(id)?.filter(|c| entry_matches_held(&e, c)) } else { None } {
					Some(c) => match held.get_mut(&c.leaf_id) {
						Some((combined, _)) => merge_given(combined, &e),
						None => { held.insert(c.leaf_id.clone(), (e, c)); },
					},
					None => unheld.push(e),
				}
			}
			rest = unheld;
			if held.is_empty() {
				return Ok((rest, notes));
			}
			// What settling them goes on to read (the round of each forfeit,
			// the participations that complete then and the coins of the list
			// they bring in), read ahead ([`Cascade`]).
			let settling: Vec<Value> = held.values().filter(|(_, c)| matches!(c.state.as_str(), "live" | "pending" | "sending"))
				.map(|(e, _)| e.clone()).collect();
			if !settling.is_empty() {
				let c = self.cascade_of(&settling, &Self::listed_by_nonce(&rest))?;
				self.read_ahead_cascade(&c)?;
			}
			let wanted: BTreeSet<[u8; 32]> = held.values().map(|(_, c)| c.owner_nonce).collect();
			let spenders = self.held_spenders(&wanted, &BTreeSet::new(), now)?;
			let mut settled = 0;
			for (_, (e, c)) in held {
				if !matches!(c.state.as_str(), "live" | "pending" | "sending") {
					continue;
				}
				let Some(coin) = self.held_valid(&c, now) else { continue };
				notes.extend(self.restore_given(&c.leaf_id, &e, &coin, now, &spenders)?);
				settled += 1;
			}
			if settled == 0 {
				return Ok((rest, notes));
			}
			let (mut restored, mut not_recovered) = (vec![], vec![]);
			notes.extend(self.restore_participations(&mut BTreeMap::new(), now, &mut restored, &mut not_recovered)?);
			notes.extend(restored.into_iter().map(|r| json!({"leaf_id": r["leaf_id"], "note": "recovered from the published tree", "restored": r})));
			notes.extend(not_recovered);
		}
	}

	/// Repairs held coins already recorded in `fill_spent` that are still in a
	/// spendable state (leaving `spent`, `lost`, and `exited` coins untouched),
	/// then backfills `fill_spent` for any held `CoinRecord::Fill` not yet
	/// indexed. Performs zero RPCs when every held `CoinRecord::Fill` is already
	/// indexed, and continues cleanly on non-store errors during backfill.
	fn backfill_unindexed_fills(&mut self) -> Result<(), Error> {
		let coins = self.store.coins()?;
		let mut to_mark: Vec<(String, String)> = vec![];
		for c in &coins {
			if !matches!(c.state.as_str(), "spent" | "lost" | "exited")
				&& let Some(by) = self.store.fill_spent_by(&c.leaf_id)?
			{
				to_mark.push((c.leaf_id.clone(), by));
			}
		}
		if !to_mark.is_empty() {
			self.store.atomically(|s| {
				for (leaf_id, by) in &to_mark {
					if s.coin(leaf_id)?.is_some_and(|c| !matches!(c.state.as_str(), "spent" | "lost" | "exited")) {
						s.set_coin_spent(leaf_id, &format!("fill creating {}", by))?;
					}
				}
				Ok(())
			})?;
		}
		for c in &coins {
			if Self::record_of(c).is_ok_and(|r| matches!(r, CoinRecord::Fill(_)))
				&& !self.store.has_fill_spends_by(&c.leaf_id)?
			{
				match self.held_records_spend(None) {
					Ok(_) => {},
					Err(Error::Store(e)) => return Err(Error::Store(e)),
					Err(_) => {},
				}
				break;
			}
		}
		Ok(())
	}

	/// What the records of every coin the store holds say of the coins they
	/// spend, whatever the server says of those: each coin a held coin's
	/// record spends in a transfer, which the operator co-signed, is spent.
	/// A restore's own pass looks at the coins it took; the history steps
	/// take a record and the coin it spends in any order, so each looks at
	/// the pairs of a record and a coin it spends of which either was taken
	/// since the last step (`new`), and the last step, with `new` `None`,
	/// at every coin held: a pair of two coins held before was looked at
	/// when the later of them was taken.
	fn held_records_spend(&mut self, new: Option<&BTreeSet<String>>) -> Result<Vec<Value>, Error> {
		let coins = self.store.coins()?;
		let open: BTreeSet<[u8; 32]> = coins.iter().filter(|c| c.state != "spent").map(|c| c.owner_nonce).collect();
		let new_open: BTreeSet<[u8; 32]> = coins.iter().filter(|c| c.state != "spent" && new.is_none_or(|n| n.contains(&c.leaf_id)))
			.map(|c| c.owner_nonce).collect();
		let now = self.now()?;
		let mut notes = vec![];
		for c in &coins {
			let Ok(record) = Self::record_of(c) else { continue };
			let spends = if new.is_none_or(|n| n.contains(&c.leaf_id)) { &open } else { &new_open };
			let needs_fill_backfill = matches!(record, CoinRecord::Fill(_))
				&& !self.store.has_fill_spends_by(&c.leaf_id)?;
			if !matches!(record, CoinRecord::Transfer(_) | CoinRecord::Fill(_))
				|| (!needs_fill_backfill && !record_spent_nonces(&record).iter().any(|n| spends.contains(n)))
			{
				continue;
			}
			let Some(valid) = self.held_valid(c, now) else { continue };
			match &valid.origin {
				ValidOrigin::Transfer { inputs, .. } => {
					for i in inputs {
						let Some(x) = self.store.coin(&i.coin.id.to_string())? else { continue };
						if x.state == "spent" {
							continue;
						}
						let why = format!("the server serves coin {} as {}, an old copy: the record of coin {}, which the operator co-signed, shows it \
							spent by the transfer that made it", x.leaf_id, if x.state == "live" { "unspent" } else { &x.state }, c.leaf_id);
						self.store.set_coin_spent(&x.leaf_id, &format!("the transfer that made coin {}", c.leaf_id))?;
						self.store.refused(&format!("restore of coin {}", x.leaf_id), &why)?;
						notes.push(json!({"leaf_id": x.leaf_id, "note": why}));
					}
				},
				ValidOrigin::Fill { .. } => {
					let spent_ids: Vec<String> = fill_spent_ids(&valid).into_iter().collect();
					let spender_id = c.leaf_id.clone();
					let newly_spent = self.store.atomically(|s| {
						s.record_fill_spends(&spent_ids, &spender_id)?;
						let mut marked = vec![];
						for sid in &spent_ids {
							let Some(x) = s.coin(sid)? else { continue };
							if matches!(x.state.as_str(), "spent" | "lost" | "exited") {
								continue;
							}
							let why = format!("the server serves coin {} as {}, an old copy: the record of fill coin {} shows it \
								spent in its fill lineage", x.leaf_id, if x.state == "live" { "unspent" } else { &x.state }, spender_id);
							s.set_coin_spent(&x.leaf_id, &format!("fill creating {}", spender_id))?;
							s.refused(&format!("restore of coin {}", x.leaf_id), &why)?;
							marked.push((x.leaf_id, why));
						}
						Ok(marked)
					})?;
					for (leaf_id, why) in newly_spent {
						notes.push(json!({"leaf_id": leaf_id, "note": why}));
					}
				},
				_ => {},
			}
		}
		Ok(notes)
	}

	/// Lowers the birthday to the block of the oldest base of a coin held,
	/// or of `more`: the chain is read from there on.
	fn lower_birthday(&self, more: &[Txid]) -> Result<(), Error> {
		self.lower_birthday_of(None, more)
	}

	/// [`Self::lower_birthday`], from the bases of the coins of `only` (every
	/// coin held when `None`) and of `more`: a step of a restore's history
	/// looks at the coins taken since the last, whose bases are the only
	/// ones that can be lower than the birthday the last step left.
	fn lower_birthday_of(&self, only: Option<&BTreeSet<String>>, more: &[Txid]) -> Result<(), Error> {
		let mut bases: BTreeSet<Txid> = self.store.coins()?.iter().filter(|c| only.is_none_or(|o| o.contains(&c.leaf_id)))
			.flat_map(|c| c.bases.iter().filter_map(|b| Txid::from_str(b).ok()))
			.collect();
		bases.extend(more.iter().copied());
		let bases: Vec<Txid> = bases.into_iter().collect();
		self.chain.read_ahead_of(&bases, &[]);
		let mut lowest: Option<u64> = None;
		for t in &bases {
			if let Some((_, h)) = self.chain.tx_block(t)? {
				lowest = Some(lowest.map_or(h, |l| l.min(h)));
			}
		}
		if let Some(h) = lowest {
			let birthday: u64 = self.store.meta("birthday")?.and_then(|b| b.parse().ok()).unwrap_or(u64::MAX);
			if h < birthday {
				self.store.set_meta("birthday", &h.to_string())?;
			}
		}
		Ok(())
	}

	/// Whether `sync` catches up now ([`CATCH_UP_EVERY`]), reads on with a
	/// catch-up cut short (unless backing off after a failure), or has a
	/// prompt retry pending for a newly untaken leaf from another store.
	pub(crate) fn catch_up_due(&self) -> Result<bool, Error> {
		let read = self.catch_up_read()?;
		let now_u = unix_now();
		if read.pass_retry_after.is_some_and(|t| now_u < t && t.saturating_sub(now_u) <= CATCH_UP_EVERY as u64) {
			return Ok(false);
		}
		if read.has_fast_retry(now_u) {
			return Ok(true);
		}
		if read.pass.is_some() {
			return Ok(true);
		}
		let now = self.now()?.to_consensus_u32();
		let last: Option<u32> = self.store.meta(CAUGHT_UP)?.and_then(|v| v.parse().ok());
		Ok(last.map_or(true, |l| now.saturating_sub(l) >= CATCH_UP_EVERY || now < l))
	}

	/// The transactions the server names for coin `e` (`bases`: the batch
	/// outputs and boards a coin made out of round descends from; a round
	/// leaf's round; a board's own transaction), read by txid and taken as
	/// known bases. Without them a fresh store finds a base by the node's set
	/// of unspent outputs, and one spent since (a batch reclaimed after its
	/// leaves moved on) only by reading blocks. Hints only: each is taken
	/// only from the active chain, and used only where it pays an output the
	/// record names; one that does not read leaves the search as it was.
	fn take_served_bases(&mut self, e: &Value) {
		for t in Self::served_bases(e) {
			let Ok(txid) = Txid::from_str(&t) else { continue };
			match self.chain.transaction(&txid) {
				Ok(Some(tx)) => { let _ = self.hint_base(&tx); },
				_ => {},
			}
		}
	}

	/// The txids the server names for coin `e`: its bases, its round, its
	/// board's transaction.
	fn served_bases(e: &Value) -> Vec<String> {
		let mut named: Vec<String> = e["bases"].as_array().into_iter().flatten()
			.filter_map(|b| b["txid"].as_str().map(str::to_string)).collect();
		named.extend(e["batch"]["round_txid"].as_str().map(str::to_string));
		named.extend(e["board"]["txid"].as_str().map(str::to_string));
		named.sort();
		named.dedup();
		named
	}

	/// The coin `id` (`coin`), restored live, whose own output the chain
	/// holds: the lost wallet unrolled it. Its exit is taken up where the chain
	/// has it, the wallet's own claim recognised by the address it pays (one
	/// of the mnemonic's receive addresses): `exited` once that claim is
	/// final, `exiting` while it is not or the leaf waits for its claim, and
	/// as a forfeit or a co-signed checkpoint that took it says otherwise.
	/// `tx`, at height `h`, is the first transaction that pays the coin's
	/// output, found by the restore's pass over the blocks: the coin's output
	/// is made only by spends that start at the batch outputs and boards it
	/// rests on, so only coins with one of those spent are looked for, and
	/// from the lowest block holding one.
	fn restore_on_chain(&mut self, id: &str, coin: &ValidCoin, tx: elements::Transaction, h: u64) -> Result<Value, Error> {
		let out = coin.output().txout();
		let vout = tx.output.iter().position(|o| *o == out).expect("pays it") as u32;
		let leaf = elements::OutPoint::new(tx.txid(), vout);
		let mut prior = json!({"txs": [], "leaf": leaf.to_string()});
		let mut claim = None;
		if let Some((sp, _)) = self.chain.spender(&leaf, h)? {
			if coin.leaf.landing.is_some() || coin.leaf.lock_landing.is_some() {
				if let Some(row) = self.store.coin(id)? {
					let holder = self.coin_key(&row.owner_nonce)?.x_only_public_key().0;
					let to = self.claim_script(coin, &holder, 0)?;
					let witness_matches_role = if let Some(p) = coin.leaf.lock_policy() {
						match super::lock::lock_ending(&p, &sp, leaf) {
							Some(super::lock::LockEnding::Refund) => holder == p.terms.refunder,
							Some(super::lock::LockEnding::Claim(_)) => holder != p.terms.refunder,
							None => false,
						}
					} else if let Some(t) = coin.leaf.htlc {
						let has_pre = sp.input.iter()
							.find(|inp| inp.previous_output == leaf)
							.is_some_and(|inp| arca_covenant::witness::find_preimage(&inp.witness.script_witness, &t.payment_hash).is_some());
						match t.direction {
							arca_covenant::HtlcDirection::Receive => has_pre,
							arca_covenant::HtlcDirection::Send => !has_pre,
						}
					} else {
						true
					};
					if witness_matches_role && sp.output.iter().any(|o| o.script_pubkey == to) {
						prior["claim_index"] = json!(0);
						claim = Some(sp.txid().to_string());
					}
				}
			} else {
				// The mnemonic's receive addresses, as far as the wallet has used
				// them and a gap beyond.
				let _ = self.onchain_coins()?;
				let end = self.store.indices(super::keys::RECEIVE)? + 20;
				for i in 0..end {
					let to = self.keys.onchain_script(super::keys::RECEIVE, i)?;
					if sp.output.iter().any(|o| o.script_pubkey == to) {
						prior["claim_index"] = json!(i);
						claim = Some(sp.txid().to_string());
						break;
					}
				}
			}
		}
		self.store.set_exit(id, if claim.is_some() { "claimed" } else { "unrolling" }, &prior.to_string(), claim.as_deref())?;
		self.store.set_coin_state(id, "exiting", "its leaf is on the chain, taken home before the restore: the exit is followed where the \
			chain has it")?;
		// Reconstruct externally supplied `hash_given` receive metadata before
		// attempting to claim an on-chain `htlc-1` or `htlc-3` receive leaf, and
		// fetch any preimage the operator already serves on `lightning_receive_status`.
		if let Some(ht) = coin.leaf.htlc.filter(|ht| ht.direction == arca_covenant::HtlcDirection::Receive) {
			if let Some(row) = self.store.coin(id)? {
				let hash_hex = hex(&ht.payment_hash);
				if let Ok(derived) = self.receive_preimage(&row.owner_nonce) {
					if arca_covenant::script::sha256(&derived) != ht.payment_hash && !self.receives()?.contains_key(&hash_hex) {
						let mut rec = json!({
							"state": "issuing",
							"nonce": hex(&row.owner_nonce),
							"asset": coin.asset.to_string(),
							"value": coin.value.to_string(),
							"participation": hex(&super::lightning::receive_participation_id(&ht.payment_hash)),
							"timeout": ht.timeout.to_consensus_u32(),
							"hash_given": true,
							"restored": true,
							"window": 6 * 3600u64,
						});
						if let Ok(st) = self.server.post("lightning_receive_status", &json!({"payment_hash": hash_hex})) {
							if let Some(p) = st["preimage"].as_str() {
								if let Ok(bytes) = unhex32(p) {
									if arca_covenant::script::sha256(&bytes) == ht.payment_hash {
										rec["preimage"] = json!(p);
									}
								}
							}
						}
						let _ = self.set_receive(&hash_hex, rec);
					}
				}
			}
		}
		let followed = self.exit(id, None).unwrap_or_else(|e| json!({"leaf_id": id, "error": e.to_string()}));
		let state = self.store.coin(id)?.map(|c| c.state).unwrap_or_default();
		Ok(json!({"leaf_id": id, "state": state, "note": format!("its leaf {} is on the chain: the lost wallet took it home; {}", leaf,
			followed)}))
	}

	/// D63: the `htlc-1` coin `id` (`coin`, of terms `h`), restored live, as its
	/// payment stands. A payment out of the tree the operator reports paid,
	/// with a preimage that opens the leaf's hash, is the operator's: the
	/// coin is spent by it. One it reports paying is followed (`paying`);
	/// one failed is taken back by the next `sync`, as the lost wallet would.
	/// A leaf received over Lightning is held `receiving` with its payment
	/// rebuilt from its terms and its nonce (the preimage derives from them):
	/// as the lost wallet may have handed its preimage over already, it is
	/// taken as handed over, so the payment is never called failed, `sync`
	/// claims it, and should the operator not co-sign it goes home by its
	/// claim at its home date. A restore never credits a leaf the operator
	/// may claim with a preimage it has. A restore past the received leaf's
	/// home date, or its timeout, cannot be sure to win the race with the
	/// operator's refund: it says so on the coin, and `sync` takes the leaf
	/// home at once.
	fn restore_htlc(&mut self, id: &str, coin: &ValidCoin, h: arca_covenant::HtlcTerms, info: &Value, now: MedianTime) -> Result<Value, Error> {
		let hash = hex(&h.payment_hash);
		match h.direction {
			arca_covenant::HtlcDirection::Send => self.restore_htlc_send(id, &coin.asset.to_string(), h),
			arca_covenant::HtlcDirection::Receive => {
				let row = self.store.coin(id)?.ok_or_else(|| Error::Store(format!("no coin {}", id)))?;
				let nonce = row.owner_nonce;
				if hex(&arca_covenant::script::sha256(&self.receive_preimage(&nonce)?)) != hash {
					// A hash the wallet did not make (a swap's): held for its
					// preimage, which the operator serves once it knows it,
					// and counted nowhere until then.
					let note = format!("the leaf received over Lightning under hash {}, a hash this wallet did not make: held for its \
						preimage, which sync takes from the operator once it knows it, then claims the leaf", hash);
					self.store.set_coin_state(id, "receiving", &note)?;
					let rec = json!({"state": "issuing", "nonce": hex(&nonce), "asset": coin.asset.to_string(), "value": coin.value.to_string(),
						"participation": hex(&super::lightning::receive_participation_id(&h.payment_hash)), "timeout": h.timeout.to_consensus_u32(),
						"hash_given": true, "restored": true,
						"window": info["lightning"]["receive"]["window_seconds"].as_u64().unwrap_or(6 * 3600)});
					self.set_receive(&hash, rec)?;
					return Ok(json!({"leaf_id": id, "payment_hash": hash, "note": note}));
				}
				let block = info["lightning"]["receive"]["block_seconds"].as_u64().unwrap_or(60).max(1);
				let timeout = h.timeout.to_consensus_u32() as u64;
				let (_, a) = self.held_followed(&row)?;
				let (home_at, margin) = self.receive_home(coin, &a.bases, timeout, block)?;
				let at = now.to_consensus_u32() as u64;
				let late = if at >= timeout {
					Some(format!("restored too late to win: past the leaf's timeout (median time {}), when the operator's refund opens; sync \
						takes it home by its claim at once, which the operator's refund may take first", timeout))
				} else if at >= home_at {
					Some(format!("restored too late to be sure to win: past the leaf's home date (median time {}), {} s before its timeout \
						(median time {}), when the operator's refund opens; sync takes it home by its claim at once, which may come after \
						the refund opens", home_at, timeout - at, timeout))
				} else {
					None
				};
				let note = match &late {
					Some(l) => format!("the leaf of the payment received over Lightning under hash {}, {}", hash, l),
					None => format!("the leaf of the payment received over Lightning under hash {}, restored: sync claims it, and takes it home \
						by its claim at its home date (median time {}) should the operator not co-sign", hash, home_at),
				};
				self.store.set_coin_state(id, "receiving", &note)?;
				let mut rec = json!({"state": "claiming", "nonce": hex(&nonce), "asset": coin.asset.to_string(),
					"value": coin.value.to_string(), "participation": hex(&super::lightning::receive_participation_id(&h.payment_hash)),
					"timeout": timeout, "home_at": home_at, "margin": margin, "restored": true,
					"window": info["lightning"]["receive"]["window_seconds"].as_u64().unwrap_or(6 * 3600)});
				if let Some(l) = &late {
					rec["late"] = json!(l);
				}
				self.set_receive(&hash, rec)?;
				Ok(json!({"leaf_id": id, "payment_hash": hash, "note": note}))
			},
		}
	}

	/// The `htlc-1` leaf `id` of a payment out of the tree, in `asset`, of
	/// terms `h`, as the payment stands at the operator
	/// ([`Self::restore_htlc`]): spent by a payment it reports paid with a
	/// preimage that opens the leaf's hash, followed as `paying` otherwise.
	fn restore_htlc_send(&mut self, id: &str, asset: &str, h: arca_covenant::HtlcTerms) -> Result<Value, Error> {
		let hash = hex(&h.payment_hash);
		let p = self.server.post("lightning_send_status", &json!({"payment_hash": hash}));
		let state = p.as_ref().ok().and_then(|p| p["state"].as_str().map(str::to_string)).unwrap_or_default();
		let pre = p.as_ref().ok().and_then(|p| p["preimage"].as_str().and_then(|x| unhex32(x).ok()));
		let opens = pre.is_some_and(|x| arca_covenant::script::sha256(&x) == h.payment_hash);
		let mut rec = json!({"htlc_leaf_id": id, "asset": asset, "restored": true});
		if let Ok(p) = &p {
			for k in ["amount", "fee"] {
				rec[k] = p[k].clone();
			}
		}
		let note = match (state.as_str(), opens) {
			("paid", true) => {
				let pre = hex(&pre.expect("checked"));
				self.store.set_coin_spent(id, &format!("the payment over Lightning of hash {}, paid (preimage {})", hash, pre))?;
				rec["state"] = json!("paid");
				rec["preimage"] = json!(pre);
				"paid: the operator's, its preimage checked against the leaf's hash".to_string()
			},
			("failed", _) => {
				self.store.set_coin_state(id, "paying", &format!("the htlc-1 leaf of the payment of hash {}: failed, taken back by sync", hash))?;
				rec["state"] = json!("failed");
				rec["reason"] = p.as_ref().map(|p| p["reason"].clone()).unwrap_or(Value::Null);
				"failed: sync takes the leaf back".to_string()
			},
			(s, _) => {
				self.store.set_coin_state(id, "paying", &format!("the htlc-1 leaf of the payment of hash {}: the operator is paying the \
					invoice", hash))?;
				rec["state"] = json!("paying");
				match p {
					Err(e) => format!("the operator does not say how it stands ({}): followed as paying", e),
					Ok(_) if s == "paid" => "the operator says paid with a preimage that does not open the leaf's hash: followed as paying"
						.to_string(),
					Ok(_) => "paying: followed by sync".to_string(),
				}
			},
		};
		self.set_send(&hash, rec)?;
		Ok(json!({"leaf_id": id, "payment_hash": hash, "note": format!("a payment over Lightning out of the tree: {}", note)}))
	}

	/// arca #907: each `htlc-1` leaf of a payment out of the tree the store
	/// holds `live` or `pending` with no record of that payment, as the
	/// payment stands at the operator ([`Self::restore_htlc_send`]). The
	/// store that pays records the payment before its leaf is made, and
	/// holds the leaf `paying`; such a leaf is another store's payment, made
	/// from the same mnemonic, that this store took as a coin (from the
	/// mailbox a restore reads, or a catch-up). It is spent once the operator
	/// shows the payment paid with a preimage that opens the leaf's hash,
	/// followed as `paying` otherwise, so the sync settles it; it is never
	/// counted. A restore runs it after its mailbox read, and a catch-up
	/// once it has read to the end.
	fn settle_unrecorded_sends(&mut self) -> Result<Vec<Value>, Error> {
		let sends = self.sends()?;
		let mut notes = vec![];
		for c in self.store.coins_in_states(&["live", "pending"])? {
			let Ok(record) = Self::record_of(&c) else { continue };
			let Some(h) = super::wallet::htlc_terms_of(&record) else { continue };
			if h.direction != arca_covenant::HtlcDirection::Send || sends.contains_key(&hex(&h.payment_hash)) {
				continue;
			}
			let mut n = self.restore_htlc_send(&c.leaf_id, &c.asset, h)?;
			n["state"] = json!(self.store.coin(&c.leaf_id)?.map(|c| c.state).unwrap_or_default());
			n["asset"] = json!(c.asset);
			n["value"] = json!(c.value.to_string());
			notes.push(n);
		}
		Ok(notes)
	}

	/// D70: a payment into the tree the server serves (`r`, from `leaf_data`)
	/// as asked under the mailbox key and not yet claimed, rebuilt so that
	/// `sync` takes its leaf up as the lost wallet would have: its key must be
	/// the one the mnemonic derives from the nonce it names, the preimage the
	/// wallet derives from them must open its hash, and its invoice must be
	/// for that hash, asset and amount, the operator's fee within the
	/// wallet's default bound. Kept `waiting`: the next `sync` asks the
	/// operator how it stands and follows the participation that wants its
	/// leaf as its own. `None` for one the wallet holds already.
	fn restore_receive(&mut self, r: &Value, info: &Value) -> Result<Option<Value>, String> {
		let hash = r["payment_hash"].as_str().unwrap_or("").to_string();
		if self.receives().map_err(|e| e.to_string())?.contains_key(&hash) {
			return Ok(None);
		}
		let nonce = unhex32(r["owner_nonce"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
		let owner = self.keys.leaf_xonly(&nonce).map_err(|e| e.to_string())?;
		if r["owner"].as_str() != Some(&hex(&owner.serialize())) {
			return Err(format!("the server serves a payment received under hash {} for a key this wallet does not derive from the nonce it \
				names", hash));
		}
		// A hash the wallet did not make (a swap's) is held for its preimage.
		let preimage = self.receive_preimage(&nonce).map_err(|e| e.to_string())?;
		let given = hex(&arca_covenant::script::sha256(&preimage)) != hash;
		let asset = AssetId::from_str(r["asset"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
		let asked = amount(&r["amount"], "an amount").map_err(|e| e.to_string())?;
		let fee = amount(&r["fee"], "a fee").map_err(|e| e.to_string())?;
		let invoice = r["invoice"].as_str().unwrap_or("").to_string();
		let inv = super::lightning::parse_invoice(&invoice).map_err(|e| e.to_string())?;
		if hex(&inv.payment_hash) != hash || inv.asset != Some(asset) || inv.amount_msat != Some(asked.saturating_mul(1000)) {
			return Err(format!("the invoice served for the payment received under hash {} is not for that hash, asset and amount", hash));
		}
		if fee >= asked || !super::round::fee_within(fee, asked, super::DEFAULT_MAX_FEE_PPM) {
			return Err(format!("the operator's fee of {} for the payment received under hash {} of {} is above the wallet's bound of {} ppm",
				fee, hash, asked, super::DEFAULT_MAX_FEE_PPM));
		}
		if self.store.nonce(&nonce).map_err(|e| e.to_string())?.is_none() {
			self.store.put_nonce(&nonce, &owner.serialize(), "lightning-receive").map_err(|e| e.to_string())?;
		}
		let window = info["lightning"]["receive"]["window_seconds"].as_u64().unwrap_or(6 * 3600);
		let mut rec = json!({"state": "waiting", "nonce": hex(&nonce), "asset": asset.to_string(), "amount": asked.to_string(),
			"fee": fee.to_string(), "value": (asked - fee).to_string(), "invoice": invoice, "max_fee_ppm": super::DEFAULT_MAX_FEE_PPM,
			"window": window, "restored": true});
		let fallback_rule = self.landing_rule(info, asset).map_err(|e| e.to_string())?;
		if let Some(lj) = self.checked_receive_landing(r, asset, asked - fee, fallback_rule).map_err(|e| e.to_string())? {
			rec["landing"] = lj;
		}
		if given {
			rec["hash_given"] = json!(true);
			if let Some(p) = r["preimage"].as_str().filter(|p| unhex32(p).is_ok_and(|b| hex(&arca_covenant::script::sha256(&b)) == hash)) {
				rec["preimage"] = json!(p);
			}
		}
		self.set_receive(&hash, rec).map_err(|e| e.to_string())?;
		Ok(Some(json!({"payment_hash": hash, "state": r["state"], "note": "a payment received over Lightning and not yet claimed, restored \
			waiting: sync asks how it stands, takes up the participation that wants its leaf, and claims the leaf once held"})))
	}

	/// Coin `record` of the wallet's key `owner` of `nonce`, checked against
	/// the chain as a coin the wallet holds is: as of its expiry once that
	/// has passed, and refused once a sweep that cut its path is final; while
	/// the chain still holds its path it is the wallet's.
	fn checked_as_held(&self, record: &CoinRecord, owner: &XOnlyPublicKey, nonce: &[u8; 32], now: MedianTime)
		-> Result<super::wallet::Assessed, CoinMiss>
	{
		let first = super::pay::first_expiry(record).unwrap_or(u32::MAX);
		let a = match self.assess(record, &self.followed_policy(first, now), Some((owner, nonce))) {
			Ok(a) => a,
			Err(Error::Missing(m)) => return Err(CoinMiss::passing(format!("not on the chain now: {}", m))),
			Err(e) => return Err(CoinMiss::from_error(e)),
		};
		if a.valid.expiry < now {
			if let Some((why, by)) = self.swept(&a.valid).map_err(CoinMiss::from_error)? {
				if self.chain.finality(&by).map_err(CoinMiss::from_error)?.is_final() {
					return Err(CoinMiss::permanent(format!("it is past its batch's expiry, and its path is gone: {}; that spend is final", why)));
				}
			}
		}
		Ok(a)
	}

	/// How coin `id` (`coin`, as the wallet checked it) was given up, as the
	/// server serves it (`e["given"]`), on its owner's own signatures alone:
	/// each transfer's checkpoint signature, each participation's attestation
	/// over its id recomputed from every part, and each forfeit's owner half.
	/// Whatever carries no such signature is not taken, and said. The latest
	/// way decides the coin's state; every participation is kept, with its
	/// forfeits, as the wallet kept them.
	///
	/// A transfer the owner signed makes the coin spent only with the
	/// operator's signature over the same checkpoint message
	/// (`checkpoint_operator_sig`), checked under the operator key the coin's
	/// leaf names: an operator that kept the owner's half of a transfer it
	/// never co-signed, and serves it as signed, would otherwise have the
	/// restored wallet drop a coin that is still its own, neither refreshed,
	/// exited nor deposited from then on. Without that signature the coin is
	/// held as handed over (`sending`), whatever `state` says.
	///
	/// A leaf received over Lightning is given up only to its claim, which
	/// carries its preimage: one whose claim the server recorded and has not
	/// co-signed is left to [`Self::restore_htlc`], held as handed over with
	/// its home date; and one whose claim the server says it co-signed is
	/// spent only when the wallet holds a coin that claim made, checked
	/// (`spent_by_held`, by the coins it spends), since the server may say
	/// so of a claim it never co-signed.
	fn restore_given(&mut self, id: &str, e: &Value, coin: &ValidCoin, now: MedianTime, spent_by_held: &BTreeMap<String, Option<String>>)
		-> Result<Vec<Value>, Error>
	{
		let mut notes = vec![];
		let owner = coin.leaf.owner;
		// Participations first, oldest first, then transfers: a coin given up
		// to a participation the operator voided or let expire may be paid on
		// after, and a co-signed transfer is final.
		let mut given = e["given"].as_array().cloned().unwrap_or_default();
		given.sort_by_key(|g| g.get("transfer").is_some());
		for g in given {
			if let Some(t) = g.get("transfer") {
				let tid = t["transfer_id"].as_str().unwrap_or("");
				let cpv = amount(&t["checkpoint_value"], "a checkpoint value").unwrap_or(0);
				// Into a checkpoint with or without its owner's exit: the pair
				// names the checkpoint's output, so one of the two verifies.
				let moved = [false, true].into_iter().find_map(|checkpoint_exit| {
					let plan = TransferPlan { locks: vec![], checkpoint_exit, inputs: vec![(coin.clone(), cpv)], outputs: vec![] };
					plan.checkpoint_message(0).ok().zip(signature(&t["checkpoint_sig"]))
						.filter(|(m, s)| arca_covenant::sign::verify_digest(s, &m.digest, &owner)).map(|(m, _)| m.digest)
				});
				// The operator's half of the same pair: its signature over the
				// very message the owner signed. The owner's half exists for
				// every transfer the wallet ever asked for, co-signed or not;
				// only the operator's says the coin was spent, and binds it to
				// that one spend under the coin's salt.
				let cosigned = moved.zip(signature(&t["checkpoint_operator_sig"]))
					.is_some_and(|(m, s)| arca_covenant::sign::verify_digest(&s, &m, &coin.leaf.operator));
				let signed = moved.is_some();
				if !signed {
					let why = format!("the server says coin {} was given up in transfer {}, with a checkpoint signature that is not its owner's: \
						the wallet holds the coin as its own", id, tid);
					self.store.refused(&format!("restore of coin {}", id), &why)?;
					notes.push(json!({"leaf_id": id, "note": why}));
					continue;
				}
				let fill_by = self.store.fill_spent_by(id)?;
				if let Some(by) = &fill_by
					&& self.store.coin(id)?.is_some_and(|c| !matches!(c.state.as_str(), "spent" | "lost" | "exited"))
				{
					self.store.set_coin_spent(id, &format!("fill creating {}", by))?;
				}
				let coin_row = self.store.coin(id)?;
				// A coin lost by its own exit is as done as one exited: its
				// leaf is spent by its settle, and no transfer makes it spent.
				let exit_lost = match &coin_row {
					Some(c) => self.store.is_exit_lost(c)?,
					None => false,
				};
				let dead_terminal = self.store.is_coin_superseded(id)?
					|| fill_by.is_some()
					|| exit_lost
					|| coin_row.as_ref().is_some_and(|c| matches!(c.state.as_str(), "spent" | "exited"));
				if dead_terminal {
					continue;
				}
				let is_lost = coin_row.as_ref().is_some_and(|c| c.state == "lost");
				let received = coin.leaf.htlc.is_some_and(|h| h.direction == arca_covenant::HtlcDirection::Receive);
				if received {
					// D68: a received leaf's claim, held as handed over unless a
					// coin it made is held.
					if t["state"] == "signed" && spent_by_held.get(id).is_some_and(|h| h.as_deref().is_none_or(|h| h == tid)) {
						self.store.set_coin_spent(id, &format!("transfer {}", tid))?;
					} else if !is_lost {
						let why = if t["state"] == "signed" {
							format!("the server says the claim of received leaf {} (transfer {}) is co-signed, and serves no coin it made that \
								the wallet can check: the leaf is held as not spent, and taken home by its claim unless a claim of it is \
								co-signed", id, tid)
						} else {
							format!("the claim of received leaf {} (transfer {}) is recorded at the server and not co-signed: the leaf is held as \
								handed over, and taken home by its claim at its home date unless a claim of it is co-signed", id, tid)
						};
						self.store.set_coin_state(id, "sending", &why)?;
						notes.push(json!({"leaf_id": id, "note": why}));
					}
					continue;
				}
				if cosigned {
					self.store.set_coin_spent(id, &format!("transfer {}", tid))?;
				} else if !is_lost {
					// What the server calls the transfer decides nothing: one
					// it says it signed, with no signature of the operator's
					// that checks, is held as one it has not co-signed.
					let why = if t["state"] == "signed" {
						format!("the server says transfer {} of coin {} is co-signed, and serves no signature of the operator's over the coin's \
							move into its checkpoint that checks: the coin is held as handed over, not as spent, and sync takes it home from \
							home_from unless a spend of it the operator co-signed is shown", tid, id)
					} else {
						format!("given up in transfer {}, which the operator recorded and has not co-signed: \
							the wallet restored from its mnemonic holds no request to post again; sync takes the coin home from home_from unless the \
							operator completes the transfer", tid)
					};
					if t["state"] == "signed" {
						self.store.refused(&format!("restore of coin {}", id), &why)?;
						notes.push(json!({"leaf_id": id, "note": why}));
					}
					self.store.set_coin_state(id, "sending", &why)?;
				}
				continue;
			}
			let Some(p) = g.get("participation") else { continue };
			match self.restore_participation(id, coin, p, now) {
				Ok(Some(n)) => notes.push(n),
				Ok(None) => {},
				Err(why) => {
					self.store.refused(&format!("restore of coin {}", id), &why)?;
					notes.push(json!({"leaf_id": id, "note": why}));
				},
			}
		}
		Ok(notes)
	}

	/// Participation `p` as the server serves it, its id recomputed from
	/// every part of it: its inputs, the outputs it wants (a leaf by its
	/// owner, nonce, asset, value, template, exit delay, order, landing and
	/// channel; an offboard by its destination), its fees, its date and, for
	/// a take, its order. `Err` for a part the wallet cannot read, or a leaf
	/// landing at another key than the wallet's.
	fn served_participation(&self, p: &Value) -> Result<ServedParticipation, String> {
		let pid = p["participation_id"].as_str().unwrap_or("").to_string();
		let mut inputs = vec![];
		for i in p["inputs"].as_array().cloned().unwrap_or_default() {
			inputs.push(LeafId::from_str(i.as_str().unwrap_or("")).map_err(|e| format!("participation {}: an input: {}", pid, e))?);
		}
		let mut wanted = vec![];
		let mut nonces = vec![];
		// What the wallet keeps of each output wanted, in order: a leaf by its
		// nonce, an offboard by its destination (an order the wallet placed).
		let mut wanted_json = vec![];
		for o in p["outputs"].as_array().cloned().unwrap_or_default() {
			if let Some(off) = o.get("offboard") {
				let asset = AssetId::from_str(off["asset"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
				let value = amount(&off["value"], "an offboard's value").map_err(|e| e.to_string())?;
				let script = unhex(off["script"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
				wanted.push(Wanted::Offboard { asset, value, script: elements::Script::from(script.clone()) });
				wanted_json.push(json!({"offboard": {"asset": asset.to_string(), "value": value.to_string(), "script": hex(&script)}}));
				continue;
			}
			let Some(l) = o.get("leaf") else {
				return Err(format!("participation {} wants an output that is neither a leaf nor an offboard: the wallet makes none, and takes \
					the coin as not given up to it", pid));
			};
			let asset = AssetId::from_str(l["asset"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
			let value = amount(&l["value"], "a leaf's value").map_err(|e| e.to_string())?;
			let template: Template = l["template"].as_str().unwrap_or("").parse().map_err(|e: arca_covenant::RecordError| e.to_string())?;
			let owner = XOnlyPublicKey::from_str(l["owner"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
			let owner_nonce = unhex32(l["owner_nonce"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
			let exit_delay = RelativeTime::from_units(l["exit_delay_units"].as_u64().unwrap_or(0) as u16).map_err(|e| e.to_string())?;
			// A resting order's terms, as the participation wanted them: its id
			// covers them, and its leaf is checked against them.
			let order = match l.get("order").filter(|o| !o.is_null()) {
				Some(o) => Some(arca_covenant::record_json::order_terms_from_json(o, asset).map_err(|e| e.to_string())?),
				None => None,
			};
			// A landing leaf's landing, likewise covered by the id, as the
			// template names it: the wallet's own landing key, or the
			// participation is not its own.
			let landing = match l.get("landing").filter(|g| !g.is_null()) {
				Some(g) => Some(arca_covenant::Landing { own_index: matches!(template, Template::Landing2 | Template::Htlc3),
					..arca_covenant::record_json::landing_from_json(g).map_err(|e| e.to_string())? }),
				None => None,
			};
			if landing.is_some_and(|g| self.keys.landing_program().is_ok_and(|p| p != g.program)) {
				return Err(format!("participation {} wants a landing leaf landing at another key than this wallet's: the wallet takes the \
					coin as not given up to it", pid));
			}
			// A channel leaf's terms, likewise covered by the id.
			let channel = match l.get("channel").filter(|c| !c.is_null()) {
				Some(c) => Some(arca_covenant::record_json::channel_from_json(c).map_err(|e| e.to_string())?),
				None => None,
			};
			wanted.push(Wanted::Leaf { asset, value, template, owner, owner_nonce, exit_delay, order, landing, channel });
			nonces.push((owner_nonce, owner, asset, value));
			let mut w = json!({"nonce": hex(&owner_nonce), "asset": asset.to_string(), "value": value.to_string()});
			if let Some(c) = &channel {
				w["channel"] = arca_covenant::record_json::channel_json(c);
			}
			if let Some(o) = &order {
				w["order"] = arca_covenant::record_json::order_terms_json(o);
			}
			if let Some(g) = &landing {
				w["landing"] = arca_covenant::record_json::landing_json(g);
				if template == Template::Htlc3 {
					w["template"] = json!(arca_covenant::HTLC_3);
				} else if g.own_index {
					w["template"] = json!(arca_covenant::LANDING_2);
				}
			}
			wanted_json.push(w);
		}
		let mut fees = vec![];
		for f in p["fees"].as_array().cloned().unwrap_or_default() {
			fees.push((AssetId::from_str(f["asset"].as_str().unwrap_or("")).map_err(|e| e.to_string())?,
				amount(&f["amount"], "a fee").map_err(|e| e.to_string())?));
		}
		let not_before = p["not_before"].as_u64().map(|t| MedianTime::from_consensus(t as u32)).transpose().map_err(|e| e.to_string())?;
		// A take's id covers its order besides these parts.
		let fill = p.get("fill").filter(|f| f.is_object());
		let computed = match fill {
			None => participation_id(&self.genesis, &self.operator, &inputs, &wanted, &fees, not_before),
			Some(f) => {
				let (order, terms) = arca_covenant::FillOrder::from_relay(&f["order"]).map_err(|e| format!("take {}: {}", pid, e))?;
				let (Some(Wanted::Leaf { asset, value, template, owner, owner_nonce, exit_delay, .. }), Some(fee), 1, 1) =
					(wanted.first().cloned(), fees.first().copied(), wanted.len(), fees.len()) else {
					return Err(format!("take {} is served with {} leaves and {} fees: a take wants one leaf and pays one fee", pid,
						wanted.len(), fees.len()));
				};
				let take = arca_covenant::Take {
					order, terms,
					locked: amount(&f["locked"], "what the order holds").map_err(|e| e.to_string())?,
					filled: amount(&f["filled"], "the fill").map_err(|e| e.to_string())?,
					inputs: inputs.clone(),
					leaf: arca_covenant::TakeLeaf { asset, value, template, owner, owner_nonce, exit_delay },
					fee, not_before,
				};
				let id = take.id(&self.genesis, &self.operator);
				if hex(&id) == pid {
					id
				} else {
					let leg = take.legacy_id(&self.genesis, &self.operator);
					if hex(&leg) == pid { leg } else { id }
				}
			},
		};
		Ok(ServedParticipation { pid, computed, inputs, nonces, wanted_json })
	}

	/// One participation coin `id` was given up to, as served (`p`): its id
	/// recomputed from its parts, the coin's attestation over it, and each
	/// forfeit of the coin checked as its owner's; then the participation
	/// kept as the wallet kept it, and the coin's state set from it.
	fn restore_participation(&mut self, id: &str, coin: &ValidCoin, p: &Value, _now: MedianTime) -> Result<Option<Value>, String> {
		let ServedParticipation { pid, computed, inputs, nonces, wanted_json } = self.served_participation(p)?;
		let fill = p.get("fill").filter(|f| f.is_object());
		if hex(&computed) != pid {
			return Err(format!("the server names participation {}, and the parts it serves make {}: the wallet takes coin {} as not given \
				up to it", pid, hex(&computed), id));
		}
		if !signature(&p["attestation"]).is_some_and(|s| arca_covenant::sign::verify_digest(&s, &computed, &coin.leaf.owner)) {
			return Err(format!("the attestation served for coin {} in participation {} is not its owner's: the wallet takes the coin as not \
				given up to it", id, pid));
		}
		// Each forfeit of the coin the owner signed, for one attempt's round.
		let mut forfeits: Vec<(ForfeitRow, bool)> = vec![];
		for f in p["forfeits"].as_array().cloned().unwrap_or_default() {
			let round = f["round_txid"].as_str().unwrap_or("").to_string();
			let (Ok(rtx), Ok(unlock)) = (Txid::from_str(&round), unhex32(f["unlock_hash"].as_str().unwrap_or(""))) else { continue };
			let vout = f["connector_vout"].as_u64().unwrap_or(0) as u32;
			let units = f["refund_delay_units"].as_u64().unwrap_or(0) as u16;
			let margin = amount(&f["margin"], "a forfeit's margin").unwrap_or(0);
			if !forfeit_by_owner(&coin.leaf, coin.asset, coin.value, coin.id, &f) {
				continue;
			}
			let from_height = self.chain.tx_block(&rtx).ok().flatten().map_or(0, |(_, h)| h).saturating_sub(100);
			forfeits.push((ForfeitRow {
				leaf_id: id.to_string(), participation: pid.clone(), round, connector_vout: vout, unlock_hash: hex(&unlock), refund_units: units,
				margin, from_height, state: "signed".into(), note: String::new(),
			}, f["cosigned"] == json!(true)));
		}
		let state = p["state"].as_str().unwrap_or("");
		let unlock = p["unlock_hash"].as_str().unwrap_or("").to_string();
		let current: Vec<&(ForfeitRow, bool)> = forfeits.iter().filter(|(f, _)| f.unlock_hash == unlock).collect();
		let given: Vec<String> = inputs.iter().map(|l| l.to_string()).collect();
		let mut body = json!({"restored": true, "inputs": given, "outputs": p["outputs"], "fees": p["fees"], "not_before": p["not_before"]});
		if let Some(f) = fill {
			body["order"] = f["order"].clone();
			body["locked"] = f["locked"].clone();
			body["filled"] = f["filled"].clone();
			// A take that shares its order checks its round against the sum
			// of the takes of it, as the wallet that made it would.
			if f["shared"] == json!(true) {
				body["share"] = json!(true);
			}
		}
		let keys = &self.keys;
		let swap_held = self.accepted_swap_coins().map_err(|e| e.to_string())?;
		self.store.atomically(|s| {
			let fill_by = s.fill_spent_by(id)?;
			if let Some(by) = &fill_by
				&& s.coin(id)?.is_some_and(|c| !matches!(c.state.as_str(), "spent" | "lost" | "exited"))
			{
				s.set_coin_spent(id, &format!("fill creating {}", by))?;
			}
			let coin_row = s.coin(id)?;
			// A coin already in a terminal state (`spent`, `exited`, or `lost`
			// by its own exit, [`super::store::Store::is_exit_lost`]), durably
			// superseded under a reopened nonce, or recorded in `fill_spent`
			// must not create a participation, output nonce, or forfeit row.
			let exit_lost = match &coin_row {
				Some(c) => s.is_exit_lost(c)?,
				None => false,
			};
			let dead_terminal = s.is_coin_superseded(id)?
				|| fill_by.is_some()
				|| exit_lost
				|| coin_row.as_ref().is_some_and(|c| matches!(c.state.as_str(), "spent" | "exited"));
			if dead_terminal {
				return Ok(Ok(None));
			}
			// A non-superseded, non-fill-spent `lost` coin may later revive if
			// its round returns on chain: keep its verified signed forfeits
			// without creating a `forfeiting` participation or changing state.
			let is_lost = coin_row.as_ref().is_some_and(|c| c.state == "lost");
			if is_lost {
				for (f, _) in &forfeits {
					s.put_forfeit(f)?;
				}
				return Ok(Ok(None));
			}
			if !matches!(state, "pending" | "issued" | "released" | "void" | "expired") {
				return Ok(Err(format!("participation {} is {} at the server: not a state the wallet follows", pid, state)));
			}
			let held = s.participations()?.into_iter().any(|q| q.0 == pid);
			// A participation this store made itself (not one a restore or a
			// catch-up took from the server): its own state stands.
			let made_here = s.participation(&pid)?
				.is_some_and(|q| serde_json::from_str::<Value>(&q.1).map_or(true, |b| b["restored"] != json!(true)));
			if !held {
				s.put_participation(&pid, &body.to_string(), &serde_json::to_string(&given).expect("strings"), &Value::Array(wanted_json).to_string())?;
				// The nonces of the leaves it wants, under the wallet's keys,
				// waited on until the leaves are held.
				for (n, o, _, _) in &nonces {
					if s.nonce(n)?.is_none() && keys.leaf_xonly(n)? == *o {
						s.put_nonce(n, &o.serialize(), "refresh")?;
					}
				}
			}
			for (f, _) in &forfeits {
				s.put_forfeit(f)?;
			}
			// Whether the coin's owner signed a forfeit of it the wallet
			// follows: one served now (for any round) or kept from before.
			let has_forfeit = !forfeits.is_empty() || s.forfeits_of(id)?.iter().any(|f| super::round::FOLLOWED.contains(&f.state.as_str()));
			let round = current.first().map(|(f, _)| f.round.clone());
			let note = |what: &str| json!({"leaf_id": id, "participation": pid, "state": what});
			// A participation the wallet completed already (a coin of it taken
			// before this one, its new leaves opened by their preimage or its
			// offboards final) stays completed regardless of what untrusted
			// state the server reports on a sibling coin (`pending`, `issued`,
			// `released`, `void`, or `expired`): only chain rollback via
			// `round_lost` can reopen a released participation. This coin is
			// marked `spent` only if the wallet holds its own verified forfeit
			// for `(pid, held_round, held_unlock)`, and is otherwise held as
			// `handed` (counted nowhere, still exitable). Likewise, a
			// participation already in `forfeiting` on a sibling coin's
			// verified forfeit is never demoted back to `issued` when this
			// coin's forfeit was withheld.
			if let Some((_, _, _, held_wanted, held_state, held_preimage, held_round)) = s.participation(&pid)? {
				if held_state == "released" {
					let Some(held_round) = held_round.filter(|r| Txid::from_str(r).is_ok()) else {
						return Ok(Err(format!("participation {} is released locally without a valid recorded round; refusing to overwrite it from server state {}", pid, state)));
					};
					let held_unlock = match held_preimage.as_deref() {
						Some(p) => match unhex32(p) {
							Ok(pre) => hex(&sha256::Hash::hash(&pre).to_byte_array()),
							Err(_) => return Ok(Err(format!("participation {} is released locally with a malformed preimage; refusing to overwrite it from server state {}", pid, state))),
						},
						None => {
							let offboard_only = serde_json::from_str::<Value>(&held_wanted).ok()
								.and_then(|v| v.as_array().cloned())
								.is_some_and(|ws| !ws.is_empty() && ws.iter().all(|w| w.get("offboard").is_some_and(|o| o.is_object())));
							let stored_unlock = offboard_only.then(|| {
								s.participation_news(&pid).ok().flatten()
									.and_then(|n| serde_json::from_str::<Value>(&n).ok())
									.and_then(|n| n["unlock_hash"].as_str().map(str::to_string))
									.filter(|u| unhex32(u).is_ok())
							}).flatten();
							match stored_unlock {
								Some(u) => u,
								None => return Ok(Err(format!("participation {} is released locally without completion evidence; refusing to overwrite it from server state {}", pid, state))),
							}
						},
					};
					let has_own = s.forfeits_of(id)?.iter().any(|f| {
						f.participation == pid && f.round == held_round && f.unlock_hash == held_unlock
					});
					if !s.is_coin_superseded(id)? && s.coin(id)?.is_some_and(|c| !matches!(c.state.as_str(), "spent" | "exited" | "lost")) {
						if has_own {
							s.set_coin_spent(id, &format!("participation {}", pid))?;
						} else {
							s.set_coin_state(id, super::round::HANDED, &format!("participation {}: its new leaves in round {} are held without a \
								forfeit of the wallet's own of this coin; held as given, and exitable", pid, held_round))?;
						}
					}
					if has_own {
						s.set_forfeit_state(id, &held_round, "settled", "")?;
					}
					return Ok(Ok(Some(note("released"))));
				}
				// Whatever the server says of it on this coin (`pending`,
				// `issued`, `released`, `void`, `expired`) without a forfeit of
				// this coin's owner for its round, a participation held in its
				// forfeit step on a sibling coin's verified forfeit stays there:
				// its round may still confirm and that forfeit be claimed, and
				// `sync` follows it with the operator ([`Self::give_back`] once
				// it is void or expired). This coin is held under its own
				// forfeit when it has one, for any round; else given up to it.
				if held_state == "forfeiting" && current.is_empty() {
					if has_forfeit {
						s.set_coin_state(id, "forfeited", &format!("participation {}: the coin's owner signed a forfeit of it, which may still \
							be claimed; followed on the chain", pid))?;
					} else {
						s.set_coin_state(id, "given", &format!("participation {}", pid))?;
					}
					return Ok(Ok(Some(note(state))));
				}
			}
			Ok(Ok(Some(match state {
				// Served as under way, with no forfeit of the coin's owner for
				// its current round: the attestation alone names a
				// participation its owner once asked for, and its id carries
				// no end, so an old one, long voided while its coins stayed
				// unspent (a resting order at an old price, an old offboard),
				// served again would otherwise be completed by `sync`, which
				// signs its forfeits. It is kept withdrawn: the wallet signs
				// nothing for it, and the coin stays given up to it at the
				// operator until the operator voids it or it expires (or
				// `withdraw_participation` takes it back), or goes home at its
				// date. A forfeit of the owner's for its round, or its new
				// leaves held from a final round, take it up again.
				// A coin whose owner signed a forfeit of it (for an earlier round
				// of it, served now or kept from before) is never live and is
				// held under that forfeit, followed on the chain, whatever the
				// server says of the participation now.
				"pending" | "issued" | "released" if current.is_empty() && !made_here => {
					s.set_participation(&pid, "withdrawn", None, None)?;
					let why = format!("participation {} is served as {} with no forfeit of this coin's owner for its round: the wallet takes \
						no part in it, and signs nothing for it ({})", pid, state, STALE_PARTICIPATION_NOTE);
					if has_forfeit {
						s.set_coin_state(id, "forfeited", &format!("{}; the coin's owner signed a forfeit of it for another round, which may \
							still be claimed: the coin is held under it, followed on the chain", why))?;
					} else {
						s.set_coin_state(id, "given", &why)?;
					}
					json!({"leaf_id": id, "participation": pid, "state": "withdrawn", "served": state, "note": why})
				},
				"pending" => {
					s.set_participation(&pid, "pending", None, None)?;
					s.set_coin_state(id, "given", &format!("participation {}", pid))?;
					note("pending")
				},
				// Its forfeit signed: given up under it, followed on the chain,
				// until the preimage of the new leaves is in hand (a released
				// participation's is looked for next, [`Self::restore_participations`]).
				"issued" | "released" if !current.is_empty() => {
					s.set_participation(&pid, "forfeiting", None, round.as_deref())?;
					s.set_coin_state(id, "forfeited", &format!("participation {}: its forfeit for round {} is signed", pid, round.unwrap_or_default()))?;
					note(state)
				},
				"issued" | "released" => {
					s.set_participation(&pid, "issued", None, None)?;
					s.set_coin_state(id, "given", &format!("participation {}", pid))?;
					note(state)
				},
				"void" | "expired" => {
					s.set_participation(&pid, state, None, None)?;
					let returned = p["returned"] == json!(true);
					if has_forfeit {
						// A coin whose forfeit its owner signed is never live: the
						// forfeit may be claimed, and is followed on the chain.
						let why = if returned {
							if !forfeits.is_empty() {
								format!("the server says participation {} gave coin {} back, and serves the owner's own forfeit of it: an old copy; the \
									coin stays held under its forfeit, followed on the chain until its refund or the coin's exit", pid, id)
							} else {
								format!("the server says participation {} gave coin {} back, while the wallet already holds the owner's own forfeit of it: \
									an old copy; the coin stays held under its forfeit, followed on the chain until its refund or the coin's exit", pid, id)
							}
						} else {
							format!("the server will not run participation {}; the coin is held under its forfeit, and is the wallet's on the chain, \
								by that forfeit's refund or its exit", pid)
						};
						s.set_coin_state(id, "forfeited", &why)?;
						json!({"leaf_id": id, "participation": pid, "state": state, "note": why})
					} else if let Some(sid) = swap_held.get(id) {
						s.set_coin_state(id, "offered", &format!("swap {}", sid))?;
						note(state)
					} else {
						s.set_coin_state(id, "live", "")?;
						note(state)
					}
				},
				_ => unreachable!("state validated above"),
			})))
		}).map_err(|e| e.to_string())?
	}

	/// Whether `row` is held as a new leaf a participation can be settled on:
	/// not `pending`, not superseded under a reopened nonce, and not `lost`
	/// unless lost by its own exit ([`super::store::Store::is_exit_lost`]).
	/// A leaf the wallet took home on the chain (exited, or lost by its own
	/// exit, its credit taken past its window) was held, and is done; one
	/// lost with its round is not held.
	fn held_as_new_leaf(&self, row: &super::store::CoinRow) -> Result<bool, Error> {
		if row.state == "pending" || (row.state == "lost" && !self.store.is_exit_lost(row)?) {
			return Ok(false);
		}
		Ok(!self.store.is_coin_superseded(&row.leaf_id)?)
	}

	/// Settles a restored participation `pid` directly from validated new
	/// leaves the wallet already holds in its store, without waiting on
	/// `/v1/participation_status`. Succeeds only when `pid` wants leaves alone
	/// (no offboard or non-leaf outputs), every wanted leaf matches a distinct
	/// batch or accumulator leaf held as a new leaf ([`Self::held_as_new_leaf`])
	/// carrying every signed output term of `pid` (owner nonce, owner key,
	/// asset, value, template, exit delay, order, landing, channel), all from
	/// the same currently final round transaction (matching `existing_round`
	/// when one is already recorded) and opened by the same preimage. Each
	/// given coin is marked `spent` only when the wallet holds its own verified
	/// forfeit for `(pid, round, unlock_hash)` and `handed` otherwise.
	fn try_complete_from_held_leaves(&mut self, pid: &str, body_json: &str, given_json: &str, existing_round: Option<&str>)
		-> Result<Option<Value>, Error>
	{
		let Ok(body) = serde_json::from_str::<Value>(body_json) else { return Ok(None) };
		if body["restored"] != json!(true) {
			return Ok(None);
		}
		let Some(outputs) = body["outputs"].as_array().filter(|a| !a.is_empty()) else { return Ok(None) };
		let expected_round = existing_round.filter(|r| !r.is_empty());
		let mut round_txid: Option<String> = None;
		let mut preimage: Option<[u8; 32]> = None;
		let mut consumed: BTreeSet<String> = BTreeSet::new();
		let mut news_entries = vec![];
		for o in outputs {
			if o.get("offboard").is_some() {
				return Ok(None);
			}
			let Some(l) = o.get("leaf") else { return Ok(None) };
			let Ok(exp_asset) = AssetId::from_str(l["asset"].as_str().unwrap_or("")) else { return Ok(None) };
			let Ok(exp_value) = amount(&l["value"], "a leaf's value") else { return Ok(None) };
			let Ok(exp_template) = l["template"].as_str().unwrap_or("").parse::<Template>() else { return Ok(None) };
			let Ok(exp_owner) = XOnlyPublicKey::from_str(l["owner"].as_str().unwrap_or("")) else { return Ok(None) };
			let Ok(exp_nonce) = unhex32(l["owner_nonce"].as_str().unwrap_or("")) else { return Ok(None) };
			let Ok(exp_exit_delay) = RelativeTime::from_units(l["exit_delay_units"].as_u64().unwrap_or(0) as u16) else { return Ok(None) };
			let exp_order = match l.get("order").filter(|v| !v.is_null()) {
				Some(v) => match arca_covenant::record_json::order_terms_from_json(v, exp_asset) {
					Ok(o) => Some(o),
					Err(_) => return Ok(None),
				},
				None => None,
			};
			let exp_landing = match l.get("landing").filter(|v| !v.is_null()) {
				Some(v) => match arca_covenant::record_json::landing_from_json(v) {
					Ok(g) => Some(arca_covenant::Landing { own_index: matches!(exp_template, Template::Landing2 | Template::Htlc3), ..g }),
					Err(_) => return Ok(None),
				},
				None => None,
			};
			let exp_channel = match l.get("channel").filter(|v| !v.is_null()) {
				Some(v) => match arca_covenant::record_json::channel_from_json(v) {
					Ok(c) => Some(c),
					Err(_) => return Ok(None),
				},
				None => None,
			};
			if self.keys.leaf_xonly(&exp_nonce)? != exp_owner {
				return Ok(None);
			}
			// Look up a distinct held batch/accumulator leaf under `exp_nonce`
			// (checking the nonce's current leaf first, then other coins under
			// the same owner key in case a resting order was partially filled).
			let mut candidates = vec![];
			if let Some(lid) = self.store.nonce(&exp_nonce)?.and_then(|n| n.leaf_id) {
				candidates.push(lid);
			}
			for (lid, _) in self.store.other_coins_for_owner_key(&exp_owner.serialize(), "")? {
				if !candidates.contains(&lid) {
					candidates.push(lid);
				}
			}
			let mut matched = None;
			for lid in candidates {
				if consumed.contains(&lid) {
					continue;
				}
				let Some(row) = self.store.coin(&lid)? else { continue };
				if !self.held_as_new_leaf(&row)? || row.bases.len() != 1 {
					continue;
				}
				if expected_round.is_some_and(|er| er != row.bases[0]) {
					continue;
				}
				let Ok(coin_rec) = Self::record_of(&row) else { continue };
				let Some((new_rec, coin_pre, coin_auths)) = NewRecord::of_coin(&coin_rec) else { continue };
				if new_rec.owner_nonce() != exp_nonce
					|| new_rec.owner() != exp_owner
					|| new_rec.asset() != exp_asset
					|| new_rec.value() != exp_value
					|| new_rec.template() != exp_template
					|| new_rec.exit_delay() != exp_exit_delay
					|| new_rec.order() != exp_order.as_ref()
					|| new_rec.landing() != exp_landing.as_ref()
					|| new_rec.channel() != exp_channel.as_ref()
					|| new_rec.htlc().is_some()
					|| sha256::Hash::hash(&coin_pre).to_byte_array() != new_rec.unlock_hash()
				{
					continue;
				}
				matched = Some((row.leaf_id.clone(), row.bases[0].clone(), new_rec, coin_pre, coin_auths));
				break;
			}
			let Some((matched_lid, rtx, new_rec, coin_pre, coin_auths)) = matched else { return Ok(None) };
			match &round_txid {
				Some(prev) if prev != &rtx => return Ok(None),
				None => round_txid = Some(rtx),
				_ => {},
			}
			match preimage {
				Some(prev) if prev != coin_pre => return Ok(None),
				None => preimage = Some(coin_pre),
				_ => {},
			}
			consumed.insert(matched_lid);
			news_entries.push(json!({
				"record": hex(&new_rec.to_bytes()?),
				"nonce": hex(&exp_nonce),
				"auths": coin_auths.iter().map(|(s, t)| json!({"signature": hex(s.as_ref()), "time": t.to_consensus_u32()})).collect::<Vec<_>>(),
			}));
		}
		let (Some(rtx), Some(pre)) = (round_txid, preimage) else { return Ok(None) };
		if expected_round.is_some_and(|er| er != rtx) {
			return Ok(None);
		}
		let Ok(rtx_id) = Txid::from_str(&rtx) else { return Ok(None) };
		if !matches!(self.chain.finality(&rtx_id), Ok(f) if f.is_final()) {
			return Ok(None);
		}
		let given: Vec<String> = serde_json::from_str(given_json).map_err(|e| Error::Store(e.to_string()))?;
		let unlock_hex = hex(&sha256::Hash::hash(&pre).to_byte_array());
		let mut own = BTreeSet::new();
		for l in &given {
			if self.store.forfeits_of(l)?.iter().any(|f| f.participation == pid && f.round == rtx && f.unlock_hash == unlock_hex) {
				own.insert(l.clone());
			}
		}
		let news_json = json!({"round": rtx, "leaves": news_entries}).to_string();
		self.store.atomically(|s| {
			s.set_participation_news(pid, &news_json)?;
			for l in &given {
				if !s.is_coin_superseded(l)? && s.coin(l)?.is_some_and(|c| !matches!(c.state.as_str(), "spent" | "exited" | "lost")) {
					if own.contains(l) {
						s.set_coin_spent(l, &format!("participation {}", pid))?;
					} else {
						s.set_coin_state(l, super::round::HANDED, &format!("participation {}: its new leaves in round {} are held without a \
							forfeit of the wallet's own of this coin; held as given, and exitable", pid, rtx))?;
					}
				}
				if own.contains(l) {
					s.set_forfeit_state(l, &rtx, "settled", "")?;
				}
			}
			s.set_participation(pid, "released", Some(&hex(&pre)), Some(&rtx))
		})?;
		Ok(Some(json!({"participation": pid, "state": "released", "round": rtx})))
	}

	/// Checks that a reconstructed or held `record` matches every signed term
	/// recorded for a wanted leaf in `w` (and `body_leaf` when present).
	fn leaf_matches_wanted(&self, record: &NewRecord, nonce: &[u8; 32], w: &Value, body_leaf: Option<&Value>) -> Result<bool, Error> {
		let exp_owner = self.keys.leaf_xonly(nonce)?;
		if record.owner_nonce() != *nonce || record.owner() != exp_owner {
			return Ok(false);
		}
		if let Some(a) = w["asset"].as_str() {
			let Ok(exp_asset) = AssetId::from_str(a) else { return Ok(false) };
			if record.asset() != exp_asset {
				return Ok(false);
			}
		}
		if !w["value"].is_null() {
			let Ok(exp_value) = amount(&w["value"], "a leaf's value") else { return Ok(false) };
			if record.value() != exp_value {
				return Ok(false);
			}
		}
		if let Some(v) = w.get("order").filter(|v| !v.is_null()) {
			let Ok(exp_order) = arca_covenant::record_json::order_terms_from_json(v, record.asset()) else { return Ok(false) };
			if record.order() != Some(&exp_order) {
				return Ok(false);
			}
		}
		if let Some(v) = w.get("landing").filter(|v| !v.is_null()) {
			let Ok(g) = arca_covenant::record_json::landing_from_json(v) else { return Ok(false) };
			let exp_landing = arca_covenant::Landing {
				own_index: matches!(w["template"].as_str(), Some(arca_covenant::LANDING_2 | arca_covenant::HTLC_3)), ..g
			};
			if record.landing() != Some(&exp_landing) {
				return Ok(false);
			}
		}
		if let Some(v) = w.get("channel").filter(|v| !v.is_null()) {
			let Ok(exp_channel) = arca_covenant::record_json::channel_from_json(v) else { return Ok(false) };
			if record.channel() != Some(&exp_channel) {
				return Ok(false);
			}
		}
		if let Some(l) = body_leaf {
			let Ok(exp_asset) = AssetId::from_str(l["asset"].as_str().unwrap_or("")) else { return Ok(false) };
			let Ok(exp_value) = amount(&l["value"], "a leaf's value") else { return Ok(false) };
			let Ok(exp_template) = l["template"].as_str().unwrap_or("").parse::<Template>() else { return Ok(false) };
			let Ok(body_owner) = XOnlyPublicKey::from_str(l["owner"].as_str().unwrap_or("")) else { return Ok(false) };
			let Ok(body_nonce) = unhex32(l["owner_nonce"].as_str().unwrap_or("")) else { return Ok(false) };
			let Ok(exp_exit_delay) = RelativeTime::from_units(l["exit_delay_units"].as_u64().unwrap_or(0) as u16) else { return Ok(false) };
			let exp_order = match l.get("order").filter(|v| !v.is_null()) {
				Some(v) => match arca_covenant::record_json::order_terms_from_json(v, exp_asset) {
					Ok(o) => Some(o),
					Err(_) => return Ok(false),
				},
				None => None,
			};
			let exp_landing = match l.get("landing").filter(|v| !v.is_null()) {
				Some(v) => match arca_covenant::record_json::landing_from_json(v) {
					Ok(g) => Some(arca_covenant::Landing { own_index: matches!(exp_template, Template::Landing2 | Template::Htlc3), ..g }),
					Err(_) => return Ok(false),
				},
				None => None,
			};
			let exp_channel = match l.get("channel").filter(|v| !v.is_null()) {
				Some(v) => match arca_covenant::record_json::channel_from_json(v) {
					Ok(c) => Some(c),
					Err(_) => return Ok(false),
				},
				None => None,
			};
			if body_nonce != *nonce
				|| body_owner != exp_owner
				|| record.asset() != exp_asset
				|| record.value() != exp_value
				|| record.template() != exp_template
				|| record.exit_delay() != exp_exit_delay
				|| record.order() != exp_order.as_ref()
				|| record.landing() != exp_landing.as_ref()
				|| record.channel() != exp_channel.as_ref()
				|| record.htlc().is_some()
			{
				return Ok(false);
			}
		}
		Ok(true)
	}

	/// Finds a distinct already-held validated leaf in `rtx`, held as a new
	/// leaf ([`Self::held_as_new_leaf`]), matching the wanted leaf terms in
	/// `w` (and `body_leaf` when present) and any already-established
	/// `expected_preimage`.
	#[allow(clippy::type_complexity)]
	fn find_held_leaf_for_wanted(&self, nonce: &[u8; 32], w: &Value, body_leaf: Option<&Value>, rtx: &str,
		consumed: &BTreeSet<String>, expected_preimage: Option<[u8; 32]>)
		-> Result<Option<(String, NewRecord, [u8; 32], Vec<(elements::secp256k1_zkp::schnorr::Signature, MedianTime)>)>, Error>
	{
		let exp_owner = self.keys.leaf_xonly(nonce)?;
		let mut candidates = vec![];
		if let Some(lid) = self.store.nonce(nonce)?.and_then(|n| n.leaf_id) {
			candidates.push(lid);
		}
		for (lid, _) in self.store.other_coins_for_owner_key(&exp_owner.serialize(), "")? {
			if !candidates.contains(&lid) {
				candidates.push(lid);
			}
		}
		for lid in candidates {
			if consumed.contains(&lid) {
				continue;
			}
			let Some(row) = self.store.coin(&lid)? else { continue };
			if !self.held_as_new_leaf(&row)? || row.bases.len() != 1 || row.bases[0] != rtx {
				continue;
			}
			let Ok(coin_rec) = Self::record_of(&row) else { continue };
			let Some((new_rec, coin_pre, coin_auths)) = NewRecord::of_coin(&coin_rec) else { continue };
			if sha256::Hash::hash(&coin_pre).to_byte_array() != new_rec.unlock_hash() {
				continue;
			}
			if expected_preimage.is_some_and(|prev| prev != coin_pre) {
				continue;
			}
			if !self.leaf_matches_wanted(&new_rec, nonce, w, body_leaf)? {
				continue;
			}
			return Ok(Some((row.leaf_id, new_rec, coin_pre, coin_auths)));
		}
		Ok(None)
	}

	/// Every participation restored in its forfeit step gets the new leaves
	/// the wallet validated before signing its forfeits, rebuilt from the
	/// published tree. One whose wanted leaves the wallet already holds is
	/// completed directly from those validated leaves without waiting on
	/// `/v1/participation_status`. One the operator released is completed as
	/// the wallet completes one ([`Self::finish`]) once the preimage of its
	/// new leaves is in hand, from the record of a new leaf the server serves
	/// or from the published tree: its new leaves are kept (one the server
	/// does not serve, from the published tree, and said so), and each coin it
	/// gave up is marked `spent` on the wallet's own forfeit or `handed`
	/// without one. Without the preimage the coins stay given up under their
	/// forfeits, followed on the chain, and `sync` completes it once the
	/// preimage is out.
	pub(crate) fn restore_participations(&mut self, trees: &mut BTreeMap<(String, u32), (Value, Batch)>, now: MedianTime, restored: &mut Vec<Value>,
		not_recovered: &mut Vec<Value>) -> Result<Vec<Value>, Error>
	{
		// What it asks the operator is read ahead for this call alone, unless
		// a step of a restore's history holds it for the step.
		let own = self.read_ahead.borrow().is_none();
		if own {
			*self.read_ahead.borrow_mut() = Some(ReadAhead::default());
		}
		let out = self.restore_participations_read(trees, now, restored, not_recovered);
		if own {
			self.read_ahead.borrow_mut().take();
		}
		out
	}

	fn restore_participations_read(&mut self, trees: &mut BTreeMap<(String, u32), (Value, Batch)>, now: MedianTime, restored: &mut Vec<Value>,
		not_recovered: &mut Vec<Value>) -> Result<Vec<Value>, Error>
	{
		let mut notes = vec![];
		// A participation a restore keeps withdrawn ([`Self::restore_participation`])
		// is completed here too, signing nothing: from new leaves held from a
		// final round, or rebuilt from its published tree, or from its
		// offboards unlocked by a final transaction, on the chain's evidence
		// alone ([`Self::rebuild_participation`], settling only).
		let candidates: Vec<_> = self.store.participations()?.into_iter()
			.filter(|p| matches!(p.4.as_str(), "forfeiting" | "issued" | "withdrawn")
				&& serde_json::from_str::<Value>(&p.1).is_ok_and(|b| b["restored"] == json!(true)))
			.collect();
		let mut followed = vec![];
		for p in candidates {
			if let Some(note) = self.try_complete_from_held_leaves(&p.0, &p.1, &p.2, p.6.as_deref())? {
				notes.push(note);
				continue;
			}
			if matches!(p.4.as_str(), "forfeiting" | "withdrawn") {
				followed.push(p);
			}
		}
		if followed.is_empty() {
			return Ok(notes);
		}
		// How each stands, asked of the operator first (or as read ahead), and
		// the published batches their new leaves are in; then their rounds,
		// and the batch outputs those leaves rest on, read together: the chain
		// is read after the last request to the operator, rather than looked
		// at again after each one, and each new leaf's checks below find what
		// they read of it read.
		// The statuses, and then the batches, each asked together (arca #784).
		self.read_statuses_ahead(followed.iter().map(|p| p.0.clone()));
		let mut statuses = BTreeMap::new();
		for p in &followed {
			statuses.insert(p.0.clone(), self.participation_status(&p.0));
		}
		let mut rounds: BTreeSet<Txid> = BTreeSet::new();
		let mut placed: Vec<(Txid, String, BTreeSet<u32>)> = vec![];
		for p in &followed {
			let st = statuses.get(&p.0).and_then(|s| s.as_ref().ok());
			let Some(rtx) = p.6.clone().or_else(|| st.and_then(|s| s["round"]["txid"].as_str().map(str::to_string))) else { continue };
			let Ok(txid) = Txid::from_str(&rtx) else { continue };
			rounds.insert(txid);
			let Some(st) = st else { continue };
			let wanted: Vec<Value> = serde_json::from_str::<Value>(&p.3).ok().and_then(|w| w.as_array().cloned()).unwrap_or_default();
			placed.push((txid, rtx, Self::new_leaf_batches(&wanted, st)));
		}
		self.ask_trees(placed.iter().flat_map(|(_, rtx, vouts)| vouts.iter().map(move |v| (rtx.clone(), *v)))
			.filter(|k| !trees.contains_key(k)));
		let mut outputs: BTreeSet<elements::OutPoint> = BTreeSet::new();
		for (txid, rtx, vouts) in &placed {
			for &vout in vouts {
				if trees.contains_key(&(rtx.clone(), vout)) || self.read_tree_ahead(rtx, vout) {
					outputs.insert(elements::OutPoint::new(*txid, vout));
				}
			}
		}
		self.chain.read_ahead_of(&rounds.into_iter().collect::<Vec<_>>(), &outputs.into_iter().collect::<Vec<_>>());
		for (pid, _body, given_json, wanted, state, _, round) in followed {
			let st = match statuses.remove(&pid).expect("asked for each") {
				Ok(st) => st,
				Err(e) => {
					notes.push(json!({"participation": pid, "error": e}));
					continue;
				},
			};
			// One participation that cannot be rebuilt or completed now (its
			// round not on the chain the node holds, a tree that fails the
			// checks) stays in its forfeit step (or withdrawn), with the
			// reason, and stops no other: a later pass takes it up again. A
			// store that fails stops the pass.
			let settle_only = state == "withdrawn";
			match self.rebuild_participation(trees, now, restored, not_recovered, &mut notes, &pid, &given_json, &wanted, round, &st, settle_only) {
				Ok(Some(done)) => notes.push(done),
				Ok(None) => {},
				Err(e @ Error::Store(_)) => return Err(e),
				Err(e) => notes.push(json!({"participation": pid, "state": state, "error": e.to_string()})),
			}
		}
		Ok(notes)
	}

	/// A participation a restore keeps withdrawn ([`Self::restore_participation`]),
	/// as `sync` finds it (`st`, its status as the operator serves it, which
	/// decides nothing here): completed, signing nothing, once the chain
	/// alone shows it ran, as [`Self::restore_participations`] completes one
	/// (its new leaves held from a final round, or rebuilt from its
	/// published tree and opened by their preimage; its offboards unlocked by
	/// a final transaction); each coin it gave up is then `handed`, held as
	/// given and exitable, as no forfeit of the wallet's own gave it up. What
	/// it did once completed (for new leaves rebuilt, as
	/// [`Self::rebuild_participation`] says it); `None` while it stays
	/// withdrawn.
	pub(crate) fn settle_withdrawn(&mut self, pid: &str, body: &str, given: &str, wanted: &str, st: &Value) -> Result<Option<Value>, Error> {
		if let Some(v) = self.try_complete_from_held_leaves(pid, body, given, None)? {
			return Ok(Some(v));
		}
		let (mut restored, mut not_recovered, mut notes) = (vec![], vec![], vec![]);
		let now = self.now()?;
		let done = self.rebuild_participation(&mut BTreeMap::new(), now, &mut restored, &mut not_recovered, &mut notes, pid, given, wanted, None,
			st, true)?;
		let Some(mut done) = done else { return Ok(None) };
		if self.store.participation_state(pid)?.as_deref() != Some("released") {
			return Ok(None);
		}
		done["restored"] = json!(restored);
		done["notes"] = json!(notes);
		done["not_recovered"] = json!(not_recovered);
		Ok(Some(done))
	}

	/// Participation `pid` of [`Self::restore_participations`], `st` its status
	/// as the operator serves it. Every signed output in `wanted` (both leaves
	/// and offboards) must be accounted for and verified on the same final
	/// round with distinct leaf IDs before the participation is settled.
	///
	/// With `settle_only`, for a participation kept withdrawn: nothing is
	/// recorded of it, and its state does not change, unless it is settled
	/// on the chain's evidence alone, whatever the operator says of it: its
	/// round final, and its new leaves opened by their preimage or its
	/// offboards unlocked by a final transaction. It never goes back to its
	/// forfeit step, and nothing is signed for it: once its new leaves are
	/// taken, it says so as a take that signs nothing does
	/// ([`WITHDRAWN_TAKEN_NOTE`]): the leaves taken (`new_leaves`), and each
	/// refusal the wallet would make of them under the bound it signs a
	/// forfeit under (`unsigned`).
	///
	/// What it did once settled; `None` while it is not (each reason in
	/// `notes`).
	#[allow(clippy::too_many_arguments)]
	fn rebuild_participation(&mut self, trees: &mut BTreeMap<(String, u32), (Value, Batch)>, now: MedianTime, restored: &mut Vec<Value>,
		not_recovered: &mut Vec<Value>, notes: &mut Vec<Value>, pid: &str, given_json: &str, wanted: &str, round: Option<String>, st: &Value,
		settle_only: bool) -> Result<Option<Value>, Error>
	{
		// What it waits in while it is not settled.
		let waits = if settle_only { "withdrawn" } else { "forfeiting" };
		let rtx = round.clone().or(st["round"]["txid"].as_str().map(str::to_string)).unwrap_or_default();
		// The round as the node holds it, or, for a take whose round is
		// held unbroadcast for its takes' forfeits, as the take's status
		// serves it (without its witnesses, its txid the round's), as
		// `sync` reads it.
		let round_tx: Option<elements::Transaction> = match Txid::from_str(&rtx) {
			Ok(t) => match self.chain.transaction(&t)? {
				Some(tx) => Some(tx),
				None => st["round"]["tx"].as_str().and_then(|h| unhex(h).ok())
					.and_then(|b| elements::encode::deserialize::<elements::Transaction>(&b).ok()).filter(|tx| tx.txid() == t),
			},
			Err(_) => None,
		};
		// The round in hand, where the active chain holds it, is the base each
		// new leaf rests on: taken as a known base ([`Wallet::hint_base`]), so
		// each leaf's checks here and in `finish` find it at once, rather than
		// asking the operator where its batch is and the node for it again (or
		// scanning the node's set of unspent outputs for it), one leaf after
		// another (arca #860). A hint only, as a served base is.
		if let Some(tx) = &round_tx {
			let _ = self.hint_base(tx);
		}
		let round_final = Txid::from_str(&rtx).ok().is_some_and(|t| matches!(self.chain.finality(&t), Ok(f) if f.is_final()));
		// Settled only on a final round: until then nothing of it is read.
		if settle_only && !round_final {
			return Ok(None);
		}
		let released = st["state"] == "released" && st["round"]["txid"].as_str() == Some(rtx.as_str());
		let wanted_val: Value = serde_json::from_str(wanted).map_err(|e| Error::Store(e.to_string()))?;
		let wanted_list = wanted_val.as_array().cloned().unwrap_or_default();
		let status_outputs = st["outputs"].as_array().cloned().unwrap_or_default();
		let body_outputs: Vec<Value> = self.store.participation(pid)?
			.and_then(|p| serde_json::from_str::<Value>(&p.1).ok())
			.and_then(|b| b["outputs"].as_array().cloned())
			.unwrap_or_default();
		let mut news = vec![];
		// The batch output each new leaf rebuilt from the published tree is in.
		let mut batch_vouts: BTreeMap<String, u32> = BTreeMap::new();
		let mut preimage = None;
		let mut withheld = vec![];
		let mut seen_leaf_ids: BTreeSet<String> = BTreeSet::new();
		let mut wanted_offboards: Vec<(usize, Value, Value)> = vec![];
		let mut wanted_leaf_count = 0usize;
		let mut wanted_offboard_count = 0usize;
		let mut unaccounted = 0usize;
		if status_outputs.len() > wanted_list.len() {
			unaccounted += 1;
			notes.push(json!({"participation": pid, "note": format!("the status lists {} outputs for a participation wanting {}", status_outputs.len(), wanted_list.len())}));
		}
		for (j, w) in wanted_list.iter().enumerate() {
			if let Some(ow) = w.get("offboard").filter(|v| v.is_object()) {
				wanted_offboard_count += 1;
				match status_outputs.get(j) {
					Some(o) => wanted_offboards.push((j, o.clone(), ow.clone())),
					None => {
						unaccounted += 1;
						notes.push(json!({"participation": pid, "note": format!("the status omits wanted offboard {}", j)}));
					},
				}
				continue;
			}
			wanted_leaf_count += 1;
			let Ok(nonce) = unhex32(w["nonce"].as_str().unwrap_or("")) else {
				unaccounted += 1;
				notes.push(json!({"participation": pid, "note": format!("wanted leaf {} has no valid nonce", j)}));
				continue;
			};
			let body_leaf = body_outputs.get(j).and_then(|v| v.get("leaf"));
			let mut accounted_from_status = false;
			if let Some(o) = status_outputs.get(j)
				&& let (Some(vout), Some(index)) = (o["batch_vout"].as_u64(), o["leaf_index"].as_u64())
			{
				let leaf_id = o["leaf_id"].as_str().unwrap_or("").to_string();
				// Derive the coin's actual id from the published tree first so a
				// forged `o["leaf_id"]` cannot load another held coin's preimage
				// or drop a verified on-chain leaf.
				let actual = {
					let tree_res = self.published_tree(trees, &rtx, vout as u32);
					match tree_res {
						Err(miss) => {
							not_recovered.push(missed(&leaf_id, format!("a new leaf of participation {}: {}", pid, miss.why)));
							notes.push(json!({"participation": pid, "leaf_id": leaf_id, "note": miss.why}));
							None
						},
						Ok((_, tree)) => {
							if index as usize >= tree.len() {
								let why = format!("the published tree of {}:{} has no leaf {}", rtx, vout, index);
								not_recovered.push(missed(&leaf_id, format!("a new leaf of participation {}: {}", pid, why)));
								notes.push(json!({"participation": pid, "leaf_id": leaf_id, "note": why}));
								None
							} else {
								let rec = NewRecord::of(tree, index as usize);
								let leaf_id_res = match &rec {
									NewRecord::Tree(r) => r.leaf_id().map_err(|e| e.to_string()),
									NewRecord::Accumulator(r) => r.leaf_id().map_err(|e| e.to_string()),
								};
								match leaf_id_res {
									Ok(id) => Some(id.to_string()),
									Err(why) => {
										not_recovered.push(missed(&leaf_id, format!("a new leaf of participation {}: {}", pid, why)));
										notes.push(json!({"participation": pid, "leaf_id": leaf_id, "note": why}));
										None
									},
								}
							}
						},
					}
				};
				if let Some(actual) = actual {
					if leaf_id != actual {
						let served_id = if leaf_id.is_empty() { "<empty>" } else { &leaf_id };
						let why = format!("the server names the coin {}, its record makes it {}", served_id, actual);
						self.store.refused(&format!("participation {} leaf {}", pid, served_id), &why)?;
						notes.push(json!({"participation": pid, "leaf_id": actual, "served_leaf_id": leaf_id, "note": why}));
					}
					let held = self.store.coin(&actual)?;
					let held_valid = match &held {
						Some(c) => self.held_as_new_leaf(c)? && c.bases.len() == 1 && c.bases[0] == rtx,
						None => false,
					};
					let served_preimage = match &held {
						Some(c) => NewRecord::of_coin(&Self::record_of(c)?).map(|(_, p, _)| p),
						None => None,
					};
					// The leaf as the wallet validated it before signing: its
					// preimage, when one is in hand, is checked to open it.
					let built_res = match self.leaf_from_tree(trees, &rtx, vout as u32, index as usize, &nonce, served_preimage, now) {
						Ok(b) => Ok(Some(b)),
						Err(miss) if miss.why.contains("its preimage has not gone out") => Ok(None),
						Err(miss) => {
							if !held_valid {
								not_recovered.push(missed(&actual, format!("a new leaf of participation {}: {}", pid, miss.why)));
							}
							notes.push(json!({"participation": pid, "leaf_id": actual, "note": miss.why}));
							Err(())
						},
					};
					if let Ok(built) = built_res {
						let (record, auths, p) = match built.as_ref().and_then(|(c, _)| NewRecord::of_coin(c)) {
							Some((record, preimage, auths)) => (record, auths, Some(preimage)),
							None => {
								// No preimage anywhere: the leaf as the tree builds it,
								// validated, its authorisations signed, to be opened
								// by a preimage the chain or the operator gives later.
								let (_, tree) = self.published_tree(trees, &rtx, vout as u32).map_err(|m| Error::Refused(m.why))?;
								if index as usize >= tree.len() {
									return Err(Error::Refused(format!("the published batch of {}:{} has no leaf {}", rtx, vout, index)));
								}
								let record = NewRecord::of(tree, index as usize);
								let round_tx = round_tx.clone()
									.ok_or_else(|| Error::Missing(format!("round {} is not on the chain the node holds", rtx)))?;
								let owner = self.keys.leaf_xonly(&nonce)?;
								let first = record.first_expiry();
								let valid = record.validate(&round_tx, &self.followed_policy(first, now), &owner, &nonce)
									.map_err(|e| Error::Refused(format!("the new leaf in round {} fails the wallet's checks: {}", rtx, e)))?;
								let key = self.keys.leaf(&nonce)?;
								let at = auth_time(first, now).map_err(Error::Node)?;
								(record, valid.sign_auths(&key, at), None)
							},
						};
						let pre_ok = p.is_none_or(|cp| preimage.is_none_or(|prev| prev == cp));
						if !self.leaf_matches_wanted(&record, &nonce, w, body_leaf)? {
							let why = format!("rebuilt leaf {} does not match signed output terms for wanted leaf {}", actual, j);
							notes.push(json!({"participation": pid, "leaf_id": actual, "note": why}));
						} else if !pre_ok {
							let why = format!("rebuilt leaf {} carries a different preimage than another leaf of participation {}", actual, pid);
							notes.push(json!({"participation": pid, "leaf_id": actual, "note": why}));
						} else if !seen_leaf_ids.insert(actual.clone()) {
							let why = format!("duplicate leaf {} reported for wanted leaf {}", actual, j);
							notes.push(json!({"participation": pid, "leaf_id": actual, "note": why}));
						} else {
							if p.is_some() {
								preimage = p;
							}
							if !held_valid {
								withheld.push(actual.clone());
							}
							batch_vouts.insert(actual.clone(), vout as u32);
							news.push((actual, held_valid, nonce, record.clone(), auths.clone(),
								json!({"record": hex(&record.to_bytes()?), "nonce": hex(&nonce),
								"auths": auths.iter().map(|(s, t)| json!({"signature": hex(s.as_ref()), "time": t.to_consensus_u32()})).collect::<Vec<_>>()})));
							accounted_from_status = true;
						}
					}
				}
			}
			if !accounted_from_status {
				if let Some((actual, record, coin_pre, auths)) = self.find_held_leaf_for_wanted(&nonce, w, body_leaf, &rtx, &seen_leaf_ids, preimage)? {
					seen_leaf_ids.insert(actual.clone());
					preimage = Some(coin_pre);
					news.push((actual, true, nonce, record.clone(), auths.clone(),
						json!({"record": hex(&record.to_bytes()?), "nonce": hex(&nonce),
						"auths": auths.iter().map(|(s, t)| json!({"signature": hex(s.as_ref()), "time": t.to_consensus_u32()})).collect::<Vec<_>>()})));
				} else {
					unaccounted += 1;
					notes.push(json!({"participation": pid, "note": format!("wanted leaf {} is omitted or unverified in round {}", j, rtx)}));
				}
			}
		}
		// Every leaf in `news` must share one unlock hash, consistent with
		// `st["unlock_hash"]` and any resolved preimage.
		let st_unlock = unhex32(st["unlock_hash"].as_str().unwrap_or("")).ok();
		let mut leaf_unlock: Option<[u8; 32]> = preimage.map(|p| sha256::Hash::hash(&p).to_byte_array());
		for (_, _, _, rec, _, _) in &news {
			let u = rec.unlock_hash();
			match leaf_unlock {
				Some(prev) if prev != u => {
					unaccounted += 1;
					notes.push(json!({"participation": pid, "note": "rebuilt leaves disagree on unlock_hash"}));
				},
				None => leaf_unlock = Some(u),
				_ => {},
			}
		}
		if let (Some(su), Some(lu)) = (st_unlock, leaf_unlock)
			&& su != lu
		{
			unaccounted += 1;
			notes.push(json!({"participation": pid, "note": "status unlock_hash disagrees with rebuilt leaves"}));
		}
		let effective_unlock = leaf_unlock.or(st_unlock);
		let mut validated_offboards: Vec<(arca_covenant::OffboardPolicy, u32)> = vec![];
		let mut seen_offboard_vouts: BTreeSet<u32> = BTreeSet::new();
		for (j, o, ow) in &wanted_offboards {
			let (Some(rtx_tx), Some(uh)) = (&round_tx, effective_unlock) else {
				unaccounted += 1;
				notes.push(json!({"participation": pid, "note": format!("wanted offboard {} cannot be verified without its round transaction and unlock hash", j)}));
				continue;
			};
			match self.offboard_shown(*j, o, ow, &uh, rtx_tx) {
				Ok((policy, vout)) if seen_offboard_vouts.insert(vout) => validated_offboards.push((policy, vout)),
				Ok((_, vout)) => {
					unaccounted += 1;
					notes.push(json!({"participation": pid, "note": format!("duplicate offboard vout {} for wanted offboard {}", vout, j)}));
				},
				Err(e) => {
					unaccounted += 1;
					notes.push(json!({"participation": pid, "note": e.to_string()}));
				},
			}
		}
		if let Some(round_tx) = &round_tx {
			self.store.put_tx(&rtx, &elements::encode::serialize(round_tx), "round")?;
		}
		let all_accounted = !wanted_list.is_empty()
			&& unaccounted == 0
			&& news.len() == wanted_leaf_count
			&& validated_offboards.len() == wanted_offboard_count;
		if !all_accounted {
			notes.push(json!({"participation": pid, "state": waits, "round": rtx,
				"note": "not every signed output of this participation is accounted for and verified; leaving it unsettled"}));
			return Ok(None);
		}
		let all: Vec<Value> = news.iter().map(|n| n.5.clone()).collect();
		let mut news_obj = json!({"round": rtx, "leaves": all});
		if !validated_offboards.is_empty() {
			news_obj["offboards"] = json!(validated_offboards.iter().map(|(p, vout)| json!({
				"vout": vout,
				"asset": p.destination.asset.to_string(),
				"value": p.destination.value.to_string(),
				"script": hex(p.destination.script_pubkey.as_bytes()),
				"reclaim_units": p.reclaim_delay.units(),
			})).collect::<Vec<_>>());
			if let Some(uh) = effective_unlock {
				news_obj["unlock_hash"] = json!(hex(&uh));
			}
			// Rebuild the wallet's `OFFBOARDS` entries so `progress_offboards`
			// unlocks every still-unspent offboard output once its preimage is
			// in hand (for one kept withdrawn, only once it is settled).
			for (policy, vout) in validated_offboards.iter().filter(|_| !settle_only) {
				self.ensure_offboard_entry(
					pid,
					policy.destination.asset,
					policy.destination.value,
					&policy.destination.script_pubkey,
					Some(&rtx),
					Some(*vout),
					Some(policy.reclaim_delay.units()),
					now.to_consensus_u32(),
					false,
				)?;
			}
		}
		if !round_final {
			notes.push(json!({"participation": pid, "state": waits, "round": rtx,
				"note": "round is not final in the chain; leaving participation unsettled"}));
			return Ok(None);
		}
		// One kept withdrawn is settled on the chain's evidence, below,
		// whatever the operator says of it.
		if !released && !settle_only {
			self.store.set_participation_news(pid, &news_obj.to_string())?;
			notes.push(json!({"participation": pid, "state": "forfeiting", "round": rtx}));
			return Ok(None);
		}
		if wanted_leaf_count > 0 {
			match preimage {
				Some(p) => {
					// Every new leaf the wallet does not already hold as a
					// validated leaf of this final round ([`Self::held_as_new_leaf`])
					// is checked as any restored coin is before settling.
					// A leaf whose record validates against the round but whose
					// path was cut by a final sweep on the chain is accounted
					// for as a swept historical output (excluded from
					// `kept_news` so it is not re-inserted as live, while still
					// settling the participation); any other failure leaves the
					// participation unsettled so no given coin is marked
					// `spent` or `handed`.
					let mut all_kept = true;
					let mut kept_news = vec![];
					for (leaf_id, held, nonce, record, auths, entry) in &news {
						if !held {
							let coin = record.coin(p, auths.clone())?;
							let first = super::pay::first_expiry(&coin).unwrap_or(u32::MAX);
							match self.assess(&coin, &self.followed_policy(first, now), Some((&record.owner(), nonce))) {
								Ok(a) => {
									let swept_final = if a.valid.expiry < now {
										match self.swept(&a.valid)? {
											Some((why, by)) if self.chain.finality(&by)?.is_final() => Some(why),
											_ => None,
										}
									} else {
										None
									};
									if let Some(why) = swept_final {
										let why = format!("it is past its batch's expiry, and its path is gone: {}; that spend is final", why);
										not_recovered.push(missed(leaf_id, format!("a new leaf of participation {}: {}", pid, why)));
										withheld.retain(|w| w != leaf_id);
										continue;
									}
								},
								Err(e) => {
									let miss = match e {
										Error::Missing(m) => CoinMiss::passing(format!("not on the chain now: {}", m)),
										other => CoinMiss::from_error(other),
									};
									not_recovered.push(missed(leaf_id, format!("a new leaf of participation {}: {}", pid, miss.why)));
									withheld.retain(|w| w != leaf_id);
									all_kept = false;
									continue;
								},
							}
						}
						kept_news.push(entry.clone());
					}
					if !all_kept {
						notes.push(json!({"participation": pid, "state": waits, "round": rtx,
							"note": "one or more wanted leaves failed verification; leaving participation unsettled"}));
						return Ok(None);
					}
					news_obj["leaves"] = json!(kept_news);
					self.store.set_participation_news(pid, &news_obj.to_string())?;
					let kept = match self.finish(pid, p, "settled")? {
						super::round::Finish::Settled(kept) => kept,
						super::round::Finish::Deferred { round, .. } => {
							notes.push(json!({"participation": pid, "state": waits, "round": round,
								"note": "round is not final in the chain; leaving participation unsettled"}));
							return Ok(None);
						},
					};
					for k in &kept {
						let id = k["leaf_id"].as_str().unwrap_or("").to_string();
						if withheld.contains(&id) {
							notes.push(json!({"leaf_id": id, "note": format!("the server does not serve this leaf, which participation {} \
								released for the wallet: withheld; recovered from the published tree and the preimage, checked against the round", pid)}));
							restored.push(json!({"leaf_id": id, "kind": "batch", "asset": k["asset"], "value": k["value"], "state": "live",
								"from": "the published tree"}));
						}
					}
					for (policy, vout) in &validated_offboards {
						self.ensure_offboard_entry(
							pid,
							policy.destination.asset,
							policy.destination.value,
							&policy.destination.script_pubkey,
							Some(&rtx),
							Some(*vout),
							Some(policy.reclaim_delay.units()),
							now.to_consensus_u32(),
							true,
						)?;
					}
					let mut done = json!({"participation": pid, "state": "released", "round": rtx});
					if settle_only {
						done["unsigned"] = json!(self.refusals_under_forfeit_bound(trees, &rtx, round_tx.as_ref(), &news, &batch_vouts, &kept, now));
						done["new_leaves"] = json!(kept);
						done["note"] = json!(WITHDRAWN_TAKEN_NOTE);
					}
					return Ok(Some(done));
				},
				None if settle_only => {
					notes.push(json!({"participation": pid, "state": "withdrawn", "round": rtx, "note": "no preimage of its new leaves is out \
						on the chain or in its published tree: it stays withdrawn, and nothing is signed for it"}));
				},
				None => {
					self.store.set_participation_news(pid, &news_obj.to_string())?;
					for id in &withheld {
						not_recovered.push(missed(id, format!("the server does not serve this leaf, which participation {} released for the \
							wallet, and its preimage has not gone out: the published tree of round {} shows none, and the server serves no record of \
							it; the coin given up for it stays under its forfeit, followed on the chain, and sync completes the leaf once the \
							preimage is out", pid, rtx)));
					}
					notes.push(json!({"participation": pid, "state": "forfeiting", "round": rtx, "note": "released at the server, and the wallet \
						holds no preimage of its new leaves: the coins given up stay under their forfeits, followed on the chain"}));
				},
			}
		} else {
			// A participation that wanted offboards alone: settle only when the
			// chain itself shows every offboard output unlocked by a FINAL
			// transaction with a preimage that opens the participation's unlock
			// hash. Otherwise leave it `forfeiting` so `offboard_waits` follows
			// the coins on the chain (one kept withdrawn stays so, and nothing
			// of it is recorded).
			if !settle_only {
				self.store.set_participation_news(pid, &news_obj.to_string())?;
			}
			let round_id = Txid::from_str(&rtx).ok();
			let vouts: Vec<u32> = validated_offboards.iter().map(|(_, v)| *v).collect();
			let unlocked_preimage = match (round_id, effective_unlock) {
				(Some(rt), Some(uh)) => self.all_unlocked_with(&rt, &vouts, &uh, true)?,
				_ => None,
			};
			let Some(p) = unlocked_preimage else {
				notes.push(json!({"participation": pid, "state": waits, "round": rtx,
					"note": "offboards-only participation has no verified final on-chain unlock preimage yet: leaving given coins under their forfeits"}));
				return Ok(None);
			};
			if settle_only {
				self.store.set_participation_news(pid, &news_obj.to_string())?;
			}
			let pre_hex = hex(&p);
			let given: Vec<String> = serde_json::from_str(given_json).map_err(|e| Error::Store(e.to_string()))?;
			let unlock_hex = effective_unlock.map(|u| hex(&u)).unwrap_or_default();
			let mut own = BTreeSet::new();
			for l in &given {
				if self.store.forfeits_of(l)?.iter().any(|f| f.participation == pid && f.round == rtx && !unlock_hex.is_empty() && f.unlock_hash == unlock_hex) {
					own.insert(l.clone());
				}
			}
			self.store.atomically(|s| {
				for l in &given {
					if !s.is_coin_superseded(l)?
						&& !s.coin(l)?.is_some_and(|c| matches!(c.state.as_str(), "spent" | "lost" | "exited"))
					{
						if own.contains(l) {
							s.set_coin_spent(l, &format!("participation {}", pid))?;
						} else {
							s.set_coin_state(l, super::round::HANDED, &format!("participation {}: its offboards in round {} are final without a \
								forfeit of the wallet's own of this coin; held as given, and exitable", pid, rtx))?;
						}
					}
					if own.contains(l) {
						s.set_forfeit_state(l, &rtx, "settled", "")?;
					}
				}
				s.set_participation(pid, "released", Some(&pre_hex), Some(&rtx))
			})?;
			for (policy, vout) in &validated_offboards {
				self.ensure_offboard_entry(
					pid,
					policy.destination.asset,
					policy.destination.value,
					&policy.destination.script_pubkey,
					Some(&rtx),
					Some(*vout),
					Some(policy.reclaim_delay.units()),
					now.to_consensus_u32(),
					true,
				)?;
			}
			return Ok(Some(json!({"participation": pid, "state": "released", "round": rtx, "note": "it wanted offboards alone, and its \
				offboard outputs are unlocked on the chain with the preimage: the coins given up for it are settled"})));
		}
		Ok(None)
	}

	/// Each refusal the wallet would make, under the bound it signs a forfeit
	/// under ([`Wallet::under_forfeit_bound`], as of the block of round `rtx`,
	/// `round`), of the new leaves of `news` it took (`kept`, as
	/// [`Wallet::finish`] says them) from the published tree (`batch_vouts`,
	/// the batch output each is in): what a take that signs nothing says of
	/// them (`unsigned`). It decides nothing: a leaf whose tree or reserves
	/// cannot be read now is said of no refusal.
	#[allow(clippy::too_many_arguments, clippy::type_complexity)]
	fn refusals_under_forfeit_bound(&self, trees: &mut BTreeMap<(String, u32), (Value, Batch)>, rtx: &str, round: Option<&elements::Transaction>,
		news: &[(String, bool, [u8; 32], NewRecord, Vec<(Signature, MedianTime)>, Value)], batch_vouts: &BTreeMap<String, u32>, kept: &[Value],
		now: MedianTime) -> Vec<String>
	{
		let Some(round) = round else { return vec![] };
		let as_of = Txid::from_str(rtx).ok().and_then(|t| self.chain.finality(&t).ok())
			.and_then(|f| self.final_as_of(&f, now).ok()).unwrap_or(now);
		let mut short = vec![];
		for (id, _, nonce, record, _, _) in news {
			let Some(&vout) = batch_vouts.get(id) else { continue };
			if !kept.iter().any(|k| k["leaf_id"].as_str() == Some(id.as_str())) {
				continue;
			}
			let Ok(owner) = self.keys.leaf_xonly(nonce) else { continue };
			let Ok((_, batch)) = self.published_tree(trees, rtx, vout) else { continue };
			if let Ok((_, Err(why))) = self.under_forfeit_bound(batch, record, round, &owner, nonce, as_of) {
				short.push(why);
			}
		}
		short
	}
}

#[cfg(test)]
pub(crate) mod tests {
	use super::*;
	use elements::secp256k1_zkp::{Keypair, Secp256k1};

	const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

	/// A wallet in memory connected to `server` and mock node `node`, with
	/// operator `operator` and genesis `genesis`.
	fn test_wallet(server: &str, node: &str, genesis: elements::BlockHash, operator: XOnlyPublicKey) -> Wallet {
		let s = super::super::store::Store::open_connection(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
		set_up_test_store(&s, server, node, genesis, operator);
		Wallet::open_in(s, TEST_MNEMONIC, Some("p".into())).unwrap()
	}

	/// The operator's half of a co-signed transfer's checkpoint, as the server
	/// serves it (`checkpoint_operator_sig`): the signature of the operator
	/// whose secret key is `[secret; 32]` over `digest`, the message the
	/// coin's owner signed.
	fn operator_cosig(secret: u8, digest: &[u8; 32]) -> String {
		let operator = Keypair::from_seckey_slice(&Secp256k1::new(), &[secret; 32]).unwrap();
		hex(super::super::wallet::sign(&operator, digest).as_ref())
	}

	/// What [`test_wallet`] sets up in its store.
	fn set_up_test_store(s: &super::super::store::Store, server: &str, node: &str, genesis: elements::BlockHash, operator: XOnlyPublicKey) {
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let meta = [
			("server", server.to_string()),
			("node_url", node.to_string()),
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
			("birthday", "1".to_string()),
			("tip_height", "10".to_string()),
			("tip_hash", genesis.to_string()),
			("genesis", genesis.to_string()),
			("mailbox_key", keys.mailbox().unwrap().x_only_public_key().0.to_string()),
		];
		s.set_metas(&meta).unwrap();
	}

	/// A local JSON-RPC node holding one confirmed, certified board transaction.
	fn mock_board_node(board_tx: elements::Transaction) -> String {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let txid = board_tx.txid().to_string();
		let tx_hex = hex(&elements::encode::serialize(&board_tx));
		let mut block = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000,
				prev_blockhash: elements::BlockHash::all_zeros(),
				merkle_root: elements::TxMerkleNode::all_zeros(),
				time: 1_800_000_000,
				height: 5,
				ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: vec![board_tx],
		};
		super::super::chain::commit_block_witnesses(&mut block);
		let block_hash = block.header.block_hash().to_string();
		let header_hex = hex(&elements::encode::serialize(&block.header));
		let block_hex = hex(&elements::encode::serialize(&block));
		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let result = match method {
					"getblockchaininfo" => json!({
						"chain": "elementsregtest", "blocks": 5, "headers": 5,
						"bestblockhash": block_hash, "mediantime": 1_800_000_000u64, "initialblockdownload": false,
					}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" | "getsupervisedassets" => json!([]),
					"getrawtransaction" => {
						if call["params"][0].as_str() != Some(txid.as_str()) {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such transaction"}});
						}
						if call["params"].get(1) == Some(&json!(true)) {
							json!({"txid": txid, "hex": tx_hex, "blockhash": block_hash, "confirmations": 1})
						} else {
							json!(tx_hex)
						}
					},
					"getblockheader" => {
						if call["params"].get(1) == Some(&json!(false)) {
							json!(header_hex)
						} else {
							json!({"hash": block_hash, "confirmations": 1, "height": 5, "mediantime": 1_800_000_000u64, "poscertified": true})
						}
					},
					"getblockhash" => json!(block_hash),
					"getblock" => json!(block_hex),
					"gettxout" => json!({"value": 1}),
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
				};
				json!({"id": id, "result": result, "error": null})
			};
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
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(&answer).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		url
	}

	/// A wallet, a valid on-chain board record derived from its mnemonic, its
	/// computed leaf id, its owner nonce, and the served JSON entry builder.
	fn board_fixture() -> (Wallet, [u8; 32], String, Value) {
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let nonce = [0x42u8; 32];
		let owner = keys.leaf_xonly(&nonce).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let board = arca_covenant::BoardRecord {
			template: Template::Board1,
			owner,
			owner_nonce: nonce,
			operator_nonce: [0x24u8; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			asset,
			value: 100_000,
			chain: arca_covenant::Chain::new(genesis),
			operator: op,
			landing: None,
		};
		let board_tx = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xac; 32]), 0), ..Default::default() }],
			output: vec![board.output().txout()],
		};
		let actual = board.leaf_id().to_string();
		let record = CoinRecord::Board(board);
		let record_hex = hex(&record.to_bytes().unwrap());
		let node = mock_board_node(board_tx.clone());
		let server = super::super::wallet::operator_answering(json!({"state": "credited"}));
		let wallet = test_wallet(&server, &node, genesis, op);
		let entry = json!({
			"leaf_id": actual,
			"kind": "board",
			"owner": hex(&owner.serialize()),
			"owner_nonce": hex(&nonce),
			"record": record_hex,
			"board": {"txid": board_tx.txid().to_string()},
		});
		(wallet, nonce, actual, entry)
	}

	#[test]
	fn restore_coin_refuses_mismatched_leaf_id() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, nonce, actual, mut entry) = board_fixture();
		let fake = "aa".repeat(32);
		assert_ne!(fake, actual);
		entry["leaf_id"] = json!(fake);
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let mut trees = BTreeMap::new();
		let err = w.restore_coin(&entry, &mut trees, now).unwrap_err();
		assert!(err.contains(&fake) && err.contains(&actual), "error should name both served and computed ids: {}", err);
		assert_eq!(err, format!("the server names the coin {}, its record makes it {}", fake, actual));
		assert!(w.store.coin(&actual).unwrap().is_none(), "no coin row written under actual id");
		assert!(w.store.coin(&fake).unwrap().is_none(), "no coin row written under fake id");
		assert!(w.store.nonce(&nonce).unwrap().is_none_or(|n| n.leaf_id.is_none()), "no nonce.leaf_id written");
	}

	#[test]
	fn restore_coin_refuses_empty_leaf_id() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, nonce, actual, mut entry) = board_fixture();
		entry["leaf_id"] = json!("");
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let mut trees = BTreeMap::new();
		let err = w.restore_coin(&entry, &mut trees, now).unwrap_err();
		assert_eq!(err, format!("the server names the coin <empty>, its record makes it {}", actual));
		assert!(w.store.coin(&actual).unwrap().is_none(), "no coin row written");
		assert!(w.store.nonce(&nonce).unwrap().is_none_or(|n| n.leaf_id.is_none()), "no nonce.leaf_id written");
	}

	#[test]
	fn restore_coin_accepts_matching_leaf_id() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, nonce, actual, entry) = board_fixture();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let mut trees = BTreeMap::new();
		let (state, coin) = w.restore_coin(&entry, &mut trees, now).unwrap().expect("restored");
		assert_eq!(state, "live");
		assert_eq!(coin.id.to_string(), actual);
		assert!(w.store.coin(&actual).unwrap().is_some(), "coin row written under actual id");
		assert_eq!(w.store.nonce(&nonce).unwrap().and_then(|n| n.leaf_id), Some(actual));
	}

	#[test]
	fn restore_coin_refuses_second_coin_for_single_use_nonce() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, nonce, actual, entry) = board_fixture();
		let owner = w.keys.leaf_xonly(&nonce).unwrap();
		let other = "bb".repeat(32);
		assert_ne!(other, actual);
		w.store.put_nonce(&nonce, &owner.serialize(), "receive").unwrap();
		w.store.use_nonce(&nonce, &other).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let mut trees = BTreeMap::new();
		let err = w.restore_coin(&entry, &mut trees, now).unwrap_err();
		assert!(err.contains("a second coin for the single-use key") && err.contains(&other), "unexpected error: {}", err);
		assert!(w.store.coin(&actual).unwrap().is_none(), "no second coin written");
		assert_eq!(w.store.nonce(&nonce).unwrap().and_then(|n| n.leaf_id), Some(other));
	}

	/// A local JSON-RPC node holding multiple confirmed, certified transactions.
	fn mock_multi_tx_node(txs: Vec<elements::Transaction>, fee_asset: AssetId) -> String {
		mock_multi_tx_node_with_mempool(txs, fee_asset, BTreeSet::new())
	}

	fn mock_multi_tx_node_with_mempool(txs: Vec<elements::Transaction>, fee_asset: AssetId, mempool_txids: BTreeSet<String>) -> String {
		mock_multi_tx_node_at_rate(txs, fee_asset, mempool_txids, 100_000_000)
	}

	/// [`mock_multi_tx_node_with_mempool`], whose node values an atom of
	/// `fee_asset` at `rate` / 10^8 of its reference unit: below 10^8, its
	/// floor in the asset is that much higher.
	fn mock_multi_tx_node_at_rate(txs: Vec<elements::Transaction>, fee_asset: AssetId, mempool_txids: BTreeSet<String>, rate: u64) -> String {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let tx_map: BTreeMap<String, String> = txs.iter()
			.map(|t| (t.txid().to_string(), hex(&elements::encode::serialize(t)))).collect();
		let spent: BTreeSet<(String, u32)> = txs.iter()
			.flat_map(|t| t.input.iter().map(|i| (i.previous_output.txid.to_string(), i.previous_output.vout)))
			.collect();
		let script_utxos: BTreeMap<String, Vec<(String, u32)>> = {
			let mut m: BTreeMap<String, Vec<(String, u32)>> = BTreeMap::new();
			for t in &txs {
				let txid = t.txid().to_string();
				for (i, o) in t.output.iter().enumerate() {
					m.entry(hex(o.script_pubkey.as_bytes())).or_default().push((txid.clone(), i as u32));
				}
			}
			m
		};
		let block_txdata: Vec<elements::Transaction> = txs.iter()
			.filter(|t| !mempool_txids.contains(&t.txid().to_string()))
			.cloned()
			.collect();
		let merkle_root = {
			let mut level: Vec<[u8; 32]> = block_txdata.iter().map(|t| t.txid().to_byte_array()).collect();
			if level.is_empty() {
				elements::TxMerkleNode::all_zeros()
			} else {
				while level.len() > 1 {
					if level.len() % 2 == 1 {
						level.push(*level.last().unwrap());
					}
					level = level.chunks(2).map(|p| {
						let mut buf = [0u8; 64];
						buf[..32].copy_from_slice(&p[0]);
						buf[32..].copy_from_slice(&p[1]);
						elements::hashes::sha256d::Hash::hash(&buf).to_byte_array()
					}).collect();
				}
				elements::TxMerkleNode::from_byte_array(level[0])
			}
		};
		let header = elements::BlockHeader {
			version: 0x20000000,
			prev_blockhash: elements::BlockHash::all_zeros(),
			merkle_root,
			time: 1_800_000_000,
			height: 5,
			ext: Default::default(),
			bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
			pos_witness: None,
		};
		let mut block = elements::Block { header, txdata: block_txdata };
		super::super::chain::commit_block_witnesses(&mut block);
		let block_hash = block.header.block_hash().to_string();
		let header_hex = hex(&elements::encode::serialize(&block.header));
		let block_hex = hex(&elements::encode::serialize(&block));
		let fee_asset_str = fee_asset.to_string();
		let mempool_list: Vec<String> = mempool_txids.iter().cloned().collect();
		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let result = match method {
					"getblockchaininfo" => json!({
						"chain": "elementsregtest", "blocks": 5, "headers": 5,
						"bestblockhash": block_hash, "mediantime": 1_800_000_000u64, "initialblockdownload": false,
					}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => json!(mempool_list),
					"getsupervisedassets" => json!([]),
					"getfeeexchangerates" => json!({fee_asset_str.clone(): rate}),
					"dumpassetlabels" => json!({}),
					"getmempoolinfo" => json!({"minrelaytxfee": 0.00001}),
					"scantxoutset" => {
						let mut unspents = vec![];
						for d in call["params"][1].as_array().cloned().unwrap_or_default() {
							let Some(s) = d.as_str().and_then(|s| s.strip_prefix("raw(")).and_then(|s| s.strip_suffix(')')) else { continue };
							if let Some(hits) = script_utxos.get(s) {
								for (txid, vout) in hits {
									if !mempool_txids.contains(txid) {
										unspents.push(json!({"txid": txid, "vout": vout, "scriptPubKey": s, "height": 5}));
									}
								}
							}
						}
						json!({"success": true, "bestblock": block_hash, "unspents": unspents})
					},
					"getrawtransaction" => {
						let q = call["params"][0].as_str().unwrap_or("");
						let Some(tx_hex) = tx_map.get(q) else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such transaction"}});
						};
						if call["params"].get(1) == Some(&json!(true)) {
							if mempool_txids.contains(q) {
								json!({"txid": q, "hex": tx_hex})
							} else {
								json!({"txid": q, "hex": tx_hex, "blockhash": block_hash, "confirmations": 1})
							}
						} else {
							json!(tx_hex)
						}
					},
					"getblockheader" => {
						if call["params"].get(1) == Some(&json!(false)) {
							json!(header_hex)
						} else {
							json!({"hash": block_hash, "confirmations": 1, "height": 5, "mediantime": 1_800_000_000u64, "poscertified": true})
						}
					},
					"getblockhash" => json!(block_hash),
					"getblock" => json!(block_hex),
					"gettxout" => {
						let qtx = call["params"][0].as_str().unwrap_or("").to_string();
						let qv = call["params"][1].as_u64().unwrap_or(0) as u32;
						if spent.contains(&(qtx, qv)) { Value::Null } else { json!({"value": 1}) }
					},
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
				};
				json!({"id": id, "result": result, "error": null})
			};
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
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(&answer).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		url
	}

	/// A local HTTP mock operator routing answers by endpoint path segment.
	fn mock_operator_routes(routes: BTreeMap<String, Value>) -> String {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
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
				let call = path.rsplit('/').next().unwrap_or("");
				let out = routes.get(call).cloned().unwrap_or_else(|| json!({})).to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		url
	}

	/// A wallet and two distinct valid on-chain board coins (`A`, `B`) served by
	/// a shared mock node and operator.
	fn two_board_fixture() -> (Wallet, String, Value, String, Value) {
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let make = |nonce_b: u8, op_b: u8, val: u64| {
			let nonce = [nonce_b; 32];
			let owner = keys.leaf_xonly(&nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: Template::Board1,
				owner,
				owner_nonce: nonce,
				operator_nonce: [op_b; 32],
				exit_delay: RelativeTime::from_units(254).unwrap(),
				asset,
				value: val,
				chain: arca_covenant::Chain::new(genesis),
				operator: op,
				landing: None,
			};
			let tx = elements::Transaction {
				version: 2,
				lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xac; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			let id = board.leaf_id().to_string();
			let record_hex = hex(&CoinRecord::Board(board).to_bytes().unwrap());
			let entry = json!({
				"leaf_id": id,
				"kind": "board",
				"owner": hex(&owner.serialize()),
				"owner_nonce": hex(&nonce),
				"record": record_hex,
				"board": {"txid": tx.txid().to_string()},
			});
			(id, entry, tx)
		};
		let (id_a, entry_a, tx_a) = make(0x41, 0x21, 100_000);
		let (id_b, entry_b, tx_b) = make(0x42, 0x22, 200_000);
		assert_ne!(id_a, id_b);
		let node = mock_multi_tx_node(vec![tx_a, tx_b], asset);
		let mut routes = BTreeMap::new();
		routes.insert("board_status".to_string(), json!({"state": "credited"}));
		routes.insert("info".to_string(), json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"keepers": {"keys": [], "required": 0},
		}));
		let server = mock_operator_routes(routes);
		let wallet = test_wallet(&server, &node, genesis, op);
		(wallet, id_a, entry_a, id_b, entry_b)
	}

	/// When the wallet already holds coin `A` and the operator serves coin `B`'s
	/// record claiming `leaf_id = A`:
	/// - `take_served` must NOT silently skip it via the held-coin shortcut;
	/// - `take_served` on catch-up must NOT pair `B`'s entry with held coin `A`
	///   in `elsewhere`;
	/// - the mismatch must be refused and recorded in `not_recovered` and `refused`.
	#[test]
	fn take_served_refuses_forged_leaf_id_matching_held_coin() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, id_a, entry_a, id_b, entry_b) = two_board_fixture();
		let info = json!({"keepers": {"keys": [], "required": 0}});
		// First restore coin A legitimately.
		let first = w.take_served(&info, &[entry_a], &[], false, None).unwrap();
		assert_eq!(first.restored.len(), 1);
		assert_eq!(w.store.coin(&id_a).unwrap().unwrap().state, "live");

		// Forged entry: coin B's valid record disguised under A's leaf_id,
		// carrying a signed `given` transfer to exercise catch-up `elsewhere`.
		let mut forged = entry_b.clone();
		forged["leaf_id"] = json!(id_a);
		forged["given"] = json!([{"transfer": {"state": "signed", "transfer_id": "t1"}}]);

		// Restore pass (`catching_up = false`): must refuse and record in refused + not_recovered.
		let res = w.take_served(&info, &[forged.clone()], &[], false, None).unwrap();
		assert!(res.restored.is_empty());
		assert_eq!(res.not_recovered.len(), 1, "forged entry must not be silently skipped: {:?}", res.not_recovered);
		let why = res.not_recovered[0]["why"].as_str().unwrap_or("");
		assert!(why.contains(&id_a) && why.contains(&id_b), "mismatch error should name both ids: {}", why);
		assert!(w.store.refusals().unwrap().iter().any(|(_, _, r)| r.contains(&id_a) && r.contains(&id_b)),
			"refusal must be recorded in store");
		assert!(w.store.coin(&id_b).unwrap().is_none(), "coin B must not be stored");
		assert_eq!(w.store.coin(&id_a).unwrap().unwrap().state, "live", "held coin A must remain untouched");

		// Catch-up pass (`catching_up = true`): must NOT pair forged entry with held coin A in elsewhere.
		let catch = w.take_served(&info, &[forged], &[], true, None).unwrap();
		assert!(catch.given_elsewhere.is_empty(), "must not pair B's entry with A in elsewhere");
		assert_eq!(catch.not_recovered.len(), 1, "forged entry must be reported in not_recovered on catch-up");
		let why = catch.not_recovered[0]["why"].as_str().unwrap_or("");
		assert!(why.contains(&id_a) && why.contains(&id_b), "mismatch error should name both ids: {}", why);
		assert_eq!(w.store.coin(&id_a).unwrap().unwrap().state, "live");
	}

	/// A forged entry (`leaf_id = A`, record = `B`) placed BEFORE the real entry
	/// for `A` in `take_served` must NOT consume `seen` and shadow the real
	/// entry for `A`.
	#[test]
	fn take_served_forged_entry_does_not_shadow_real_entry_for_same_id() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, id_a, entry_a, id_b, entry_b) = two_board_fixture();
		let info = json!({"keepers": {"keys": [], "required": 0}});
		let mut forged = entry_b;
		forged["leaf_id"] = json!(id_a);

		let res = w.take_served(&info, &[forged, entry_a], &[], false, None).unwrap();
		assert_eq!(res.restored.len(), 1, "real entry for A must still be restored: {:?}", res.restored);
		assert_eq!(res.restored[0]["leaf_id"], id_a);
		assert_eq!(res.not_recovered.len(), 1, "forged entry must be refused: {:?}", res.not_recovered);
		let why = res.not_recovered[0]["why"].as_str().unwrap_or("");
		assert!(why.contains(&id_a) && why.contains(&id_b), "forged entry refusal must name both ids: {}", why);
		assert_eq!(w.store.coin(&id_a).unwrap().unwrap().state, "live");
		assert!(w.store.coin(&id_b).unwrap().is_none());
	}

	/// Through `keep_history` and `settle_held_history`, an entry claiming a
	/// held coin's `leaf_id` (`A`) while carrying another coin's record (`B`)
	/// is NOT dropped by `keep_history` and NOT settled onto `A` by
	/// `settle_held_history`; the subsequent `take_served` pass then catches
	/// and refuses it.
	#[test]
	fn keep_history_and_settle_held_history_do_not_drop_or_settle_forged_leaf_id() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, id_a, entry_a, id_b, entry_b) = two_board_fixture();
		let info = json!({"keepers": {"keys": [], "required": 0}});
		w.take_served(&info, std::slice::from_ref(&entry_a), &[], false, None).unwrap();
		assert_eq!(w.store.coin(&id_a).unwrap().unwrap().state, "live");

		let mut forged = entry_b;
		forged["leaf_id"] = json!(id_a);

		// keep_history drops the matching real entry for held A, but keeps the forged one.
		w.keep_history(&[entry_a, forged.clone()]).unwrap();
		let kept = w.history().unwrap();
		assert_eq!(kept.len(), 1, "forged entry must NOT be dropped by keep_history: {:?}", kept);
		assert_eq!(kept[0]["record"], forged["record"]);

		// settle_held_history leaves the forged entry in `unheld` rather than pairing it with held A.
		let (unheld, _notes) = w.settle_held_history(&kept).unwrap();
		assert_eq!(unheld.len(), 1, "forged entry must remain unheld in settle_held_history");
		assert_eq!(unheld[0]["record"], forged["record"]);
		assert_eq!(w.store.coin(&id_a).unwrap().unwrap().state, "live");

		// Passing `unheld` through `take_served` (as `restore_history` does) runs `restore_coin`
		// and catches/refuses the mismatch.
		let step = w.take_served(&info, &unheld, &[], false, None).unwrap();
		assert!(step.restored.is_empty());
		assert_eq!(step.not_recovered.len(), 1, "history pass must refuse forged entry: {:?}", step.not_recovered);
		let why = step.not_recovered[0]["why"].as_str().unwrap_or("");
		assert!(why.contains(&id_a) && why.contains(&id_b), "refusal must name both ids: {}", why);
		assert!(w.store.refusals().unwrap().iter().any(|(_, _, r)| r.contains(&id_a) && r.contains(&id_b)));
		assert_eq!(w.store.coin(&id_a).unwrap().unwrap().state, "live");
		assert!(w.store.coin(&id_b).unwrap().is_none());
	}

	/// `rebuild_participation` with two wallet outputs where one output carries
	/// another held coin's `leaf_id` must NOT inject that held coin's preimage
	/// or drop the leaf: it notes/refuses the mismatch and recovers BOTH
	/// verified leaves from the published tree under their computed `actual` ids.
	#[test]
	fn rebuild_participation_recovers_both_leaves_when_one_names_another_held_coin() {
		let _serial = super::super::chain::gap_serial();
		use arca_covenant::encode::Encoding;
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;

		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[200; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w_delay = RelativeTime::from_units(254).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

		// Build a round tree with two wallet outputs (index 0 and index 1) sharing `preimage_p`.
		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x44; 32]), 0),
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
		let schedule = arca_covenant::ClockSchedule::new(token, op, w_delay, expiries.clone()).unwrap();
		let preimage_p = [0x55u8; 32];
		let unlock_hash_p = sha256::Hash::hash(&preimage_p).to_byte_array();
		let nonce_1 = [0x11u8; 32];
		let nonce_2 = [0x12u8; 32];
		let owner_1 = keys.leaf_xonly(&nonce_1).unwrap();
		let owner_2 = keys.leaf_xonly(&nonce_2).unwrap();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves = vec![
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: owner_1, value: 500_000,
				owner_nonce: nonce_1, operator_nonce: [0x71; 32], exit_delay: w_delay,
				unlock_hash: unlock_hash_p, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: owner_2, value: 600_000,
				owner_nonce: nonce_2, operator_nonce: [0x72; 32], exit_delay: w_delay,
				unlock_hash: unlock_hash_p, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(30), value: 500_000,
				owner_nonce: [0x73; 32], operator_nonce: [0x83; 32], exit_delay: w_delay,
				unlock_hash: [0x93; 32], htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(31), value: 500_000,
				owner_nonce: [0x74; 32], operator_nonce: [0x84; 32], exit_delay: w_delay,
				unlock_hash: [0x94; 32], htlc: None, order: None, landing: None, channel: None,
			},
		];
		let params = TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		};
		let tree = Tree::build(params, &leaves).unwrap();
		let round_tx = elements::Transaction {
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
		let round_txid = round_tx.txid().to_string();
		let actual_1 = tree.record(0).leaf_id().unwrap().to_string();
		let actual_2 = tree.record(1).leaf_id().unwrap().to_string();

		// Build a separate held batch leaf with a DIFFERENT preimage (`other_preimage`)
		// so that if `rebuild_participation` looks up `o["leaf_id"]` before deriving
		// `actual`, it injects `other_preimage` and breaks leaf 0!
		let other_issuance = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x45; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x13; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let other_token = other_issuance.issuance_ids().0;
		let other_schedule = arca_covenant::ClockSchedule::new(other_token, op, w_delay, expiries).unwrap();
		let other_preimage = [0x66u8; 32];
		let other_unlock = sha256::Hash::hash(&other_preimage).to_byte_array();
		let other_nonce = [0x13u8; 32];
		let other_owner_pk = keys.leaf_xonly(&other_nonce).unwrap();
		let other_leaves: Vec<LeafSpec> = (0..4u8).map(|i| LeafSpec {
			claim: None, template: Template::Vtxo1,
			owner: if i == 0 { other_owner_pk } else { other_owner(40 + i) },
			value: 400_000,
			owner_nonce: if i == 0 { other_nonce } else { [0xa0 + i; 32] },
			operator_nonce: [0xb0 + i; 32],
			exit_delay: w_delay,
			unlock_hash: if i == 0 { other_unlock } else { [0xc0 + i; 32] },
			htlc: None, order: None, landing: None, channel: None,
		}).collect();
		let other_tree = Tree::build(TreeParams {
			asset, chain, schedule: other_schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &other_leaves).unwrap();
		let other_round_tx = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![other_issuance],
			output: vec![
				other_tree.batch_output().txout(),
				elements::TxOut {
					asset: confidential::Asset::Explicit(other_token),
					value: confidential::Value::Explicit(1),
					nonce: confidential::Nonce::Null,
					script_pubkey: other_schedule.clock0_script_pubkey(),
					witness: Default::default(),
				},
			],
		};
		let other_leaf_rec = other_tree.record(0);
		let other_valid = other_leaf_rec.validate(&other_round_tx, &arca_covenant::WalletPolicy::new(chain, op, now), &other_owner_pk, &other_nonce).unwrap();
		let other_kp = keys.leaf(&other_nonce).unwrap();
		let other_auths = super::super::round::NewValid::Tree(other_valid).sign_auths(&other_kp, auth_time(other_leaf_rec.schedule.expiries()[0].to_consensus_u32(), now).unwrap());
		let other_coin_rec = CoinRecord::Leaf { record: other_leaf_rec, preimage: other_preimage, auths: other_auths };
		let other_leaf_id = other_tree.record(0).leaf_id().unwrap().to_string();
		assert_ne!(other_leaf_id, actual_1);
		assert_ne!(other_leaf_id, actual_2);

		let tree_json = json!({
			"round_txid": round_txid,
			"batch_vout": 0,
			"kind": "tree",
			"asset": asset.to_string(),
			"genesis_hash": genesis.to_string(),
			"schedule": hex(&schedule.encode()),
			"burn": false,
			"delegated_reclaim": false,
			"radix": 4,
			"reserve": {"fixed": {"node": "1000", "entry": "1000"}},
			"min_leaf": "1000",
			"leaves": leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": "vtxo-1",
					"owner": hex(&l.owner.serialize()),
					"value": l.value.to_string(),
					"owner_nonce": hex(&l.owner_nonce),
					"operator_nonce": hex(&l.operator_nonce),
					"exit_delay_units": l.exit_delay.units(),
					"unlock_hash": hex(&l.unlock_hash),
				});
				if i < 2 {
					v["preimage"] = json!(hex(&preimage_p));
				}
				v
			}).collect::<Vec<_>>(),
		});
		let status_json = json!({
			"state": "released",
			"round": {"txid": round_txid},
			"outputs": [
				{"batch_vout": 0, "leaf_index": 0, "leaf_id": other_leaf_id},
				{"batch_vout": 0, "leaf_index": 1, "leaf_id": actual_2},
			],
		});

		let mut routes = BTreeMap::new();
		routes.insert("tree".to_string(), tree_json);
		routes.insert("participation_status".to_string(), status_json);
		let server = mock_operator_routes(routes);
		let node = mock_multi_tx_node(vec![round_tx, other_round_tx.clone()], asset);
		let mut w = test_wallet(&server, &node, genesis, op);

		// Store the unrelated held batch coin `other_leaf_id` (with `other_preimage`).
		w.store.put_tx(&other_round_tx.txid().to_string(), &elements::encode::serialize(&other_round_tx), "round").unwrap();
		let other_a = w.checked_as_held(&other_coin_rec, &other_owner_pk, &other_nonce, now).unwrap();
		let other_row = w.row(&other_coin_rec, &other_a, "live", "").unwrap();
		w.store.put_nonce(&other_nonce, &other_owner_pk.serialize(), "restored").unwrap();
		w.store.put_coin(&other_row).unwrap();
		w.store.use_nonce(&other_nonce, &other_leaf_id).unwrap();

		// Store the restored participation in forfeiting state with both wanted nonces.
		let pid = "part-1";
		let wanted_json = json!([{"nonce": hex(&nonce_1)}, {"nonce": hex(&nonce_2)}]).to_string();
		w.store.put_participation(pid, &json!({"restored": true}).to_string(), "[]", &wanted_json).unwrap();
		w.store.set_participation(pid, "forfeiting", None, Some(&round_txid)).unwrap();
		w.store.put_nonce(&nonce_1, &owner_1.serialize(), "refresh").unwrap();
		w.store.put_nonce(&nonce_2, &owner_2.serialize(), "refresh").unwrap();

		let mut trees = BTreeMap::new();
		let mut restored = vec![];
		let mut not_recovered = vec![];
		let notes = w.restore_participations(&mut trees, now, &mut restored, &mut not_recovered).unwrap();

		assert!(not_recovered.is_empty(), "neither verified on-chain leaf should be dropped: {:?}", not_recovered);
		assert!(w.store.coin(&actual_1).unwrap().is_some(), "leaf 0 must be recovered under actual_1 despite forged o[\"leaf_id\"]");
		assert!(w.store.coin(&actual_2).unwrap().is_some(), "leaf 1 must be recovered under actual_2");
		assert_eq!(w.store.coin(&actual_1).unwrap().unwrap().state, "live");
		assert_eq!(w.store.coin(&actual_2).unwrap().unwrap().state, "live");
		let restored_ids: BTreeSet<String> = restored.iter().filter_map(|r| r["leaf_id"].as_str().map(String::from)).collect();
		assert!(restored_ids.contains(&actual_1) && restored_ids.contains(&actual_2), "both leaves must be reported restored: {:?}", restored);
		assert!(notes.iter().any(|n| n["note"].as_str().is_some_and(|s| s.contains(&other_leaf_id) && s.contains(&actual_1))),
			"mismatch must be recorded in notes: {:?}", notes);
		assert!(w.store.refusals().unwrap().iter().any(|(_, _, r)| r.contains(&other_leaf_id) && r.contains(&actual_1)),
			"mismatch must be recorded in store refusals");
	}

	/// A channel leaf a restored participation made, held `lost` by its own
	/// exit (its settle paid its key nothing, and the operator took its credit
	/// past its window, final), is held as that participation's new leaf, as
	/// an exited one is: the participation settles on it from the leaves held
	/// and from its published tree, with no note of a leaf the server withholds,
	/// no leaf said restored live, and the coin left `lost`. The same leaf
	/// `lost` with its round is not held so.
	#[test]
	fn a_channel_leaf_lost_by_its_own_exit_settles_its_participation_as_held() {
		let _serial = super::super::chain::gap_serial();
		use arca_covenant::encode::Encoding;
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;

		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[200; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w_delay = RelativeTime::from_units(254).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

		// A round whose batch holds the wallet's channel leaf, at index 0.
		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x46; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x14; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(token, op, w_delay, expiries).unwrap();
		let preimage = [0x57u8; 32];
		let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
		let nonce = [0x21u8; 32];
		let owner = keys.leaf_xonly(&nonce).unwrap();
		let terms = arca_covenant::Channel { capacity: 200_000, window: w_delay };
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves: Vec<LeafSpec> = (0..4u8).map(|i| LeafSpec {
			claim: None,
			template: if i == 0 { Template::Channel1 } else { Template::Vtxo1 },
			owner: if i == 0 { owner } else { other_owner(50 + i) },
			value: 500_000,
			owner_nonce: if i == 0 { nonce } else { [0x30 + i; 32] },
			operator_nonce: [0x40 + i; 32],
			exit_delay: w_delay,
			unlock_hash: if i == 0 { unlock_hash } else { [0x50 + i; 32] },
			htlc: None, order: None, landing: None,
			channel: (i == 0).then_some(terms),
		}).collect();
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &leaves).unwrap();
		let round_tx = elements::Transaction {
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
		let rtx = round_tx.txid().to_string();
		let leaf_id = tree.record(0).leaf_id().unwrap().to_string();
		let tree_json = json!({
			"round_txid": rtx, "batch_vout": 0, "kind": "tree", "asset": asset.to_string(), "genesis_hash": genesis.to_string(),
			"schedule": hex(&schedule.encode()), "burn": false, "delegated_reclaim": false, "radix": 4,
			"reserve": {"fixed": {"node": "1000", "entry": "1000"}}, "min_leaf": "1000",
			"leaves": leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": if i == 0 { "channel-1" } else { "vtxo-1" },
					"owner": hex(&l.owner.serialize()), "value": l.value.to_string(), "owner_nonce": hex(&l.owner_nonce),
					"operator_nonce": hex(&l.operator_nonce), "exit_delay_units": l.exit_delay.units(), "unlock_hash": hex(&l.unlock_hash),
				});
				if i == 0 {
					v["channel"] = arca_covenant::record_json::channel_json(&terms);
					v["preimage"] = json!(hex(&preimage));
				}
				v
			}).collect::<Vec<_>>(),
		});
		let mut routes = BTreeMap::new();
		routes.insert("tree".to_string(), tree_json);
		routes.insert("participation_status".to_string(), json!({
			"state": "released", "round": {"txid": rtx}, "outputs": [{"batch_vout": 0, "leaf_index": 0, "leaf_id": leaf_id}],
		}));
		let server = mock_operator_routes(routes);
		let node = mock_multi_tx_node(vec![round_tx.clone()], asset);
		let mut w = test_wallet(&server, &node, genesis, op);

		// The channel leaf, held, its exit ended lost.
		w.store.put_tx(&rtx, &elements::encode::serialize(&round_tx), "round").unwrap();
		let record = tree.record(0);
		let valid = record.validate(&round_tx, &arca_covenant::WalletPolicy::new(chain, op, now), &owner, &nonce).unwrap();
		let auths = super::super::round::NewValid::Tree(valid).sign_auths(&keys.leaf(&nonce).unwrap(),
			auth_time(record.schedule.expiries()[0].to_consensus_u32(), now).unwrap());
		let coin = CoinRecord::Leaf { record, preimage, auths };
		let a = w.checked_as_held(&coin, &owner, &nonce, now).unwrap();
		let row = w.row(&coin, &a, "exiting", "its channel is being closed on the chain").unwrap();
		assert_eq!(row.leaf_id, leaf_id);
		w.store.put_nonce(&nonce, &owner.serialize(), "refresh").unwrap();
		w.store.put_coin(&row).unwrap();
		w.store.use_nonce(&nonce, &leaf_id).unwrap();
		w.store.set_coin_state(&leaf_id, "lost", "dropped round").unwrap();
		let wanted = json!({"nonce": hex(&nonce), "asset": asset.to_string(), "value": "500000",
			"channel": arca_covenant::record_json::channel_json(&terms)});
		let found = |w: &Wallet| w.find_held_leaf_for_wanted(&nonce, &wanted, None, &rtx, &BTreeSet::new(), None).unwrap().map(|f| f.0);
		assert_eq!(found(&w), None, "a leaf lost with its round is not held");
		w.store.set_exit(&leaf_id, "lost", &json!({"lost": {"amount": "30000"}}).to_string(), None).unwrap();
		w.store.set_coin_state(&leaf_id, "lost", "its channel was closed on the chain with nothing of its side at its key").unwrap();
		assert_eq!(found(&w), Some(leaf_id.clone()), "a leaf lost by its own exit is held");

		// Settled from the leaves held: a participation naming the leaf's terms.
		let body_leaf = json!({"leaf": {"asset": asset.to_string(), "value": "500000", "template": "channel-1",
			"owner": owner.to_string(), "owner_nonce": hex(&nonce), "exit_delay_units": w_delay.units(),
			"channel": arca_covenant::record_json::channel_json(&terms)}});
		let held_body = json!({"restored": true, "outputs": [body_leaf]}).to_string();
		w.store.put_participation("part-held", &held_body, "[]", &json!([wanted]).to_string()).unwrap();
		w.store.set_participation("part-held", "forfeiting", None, Some(&rtx)).unwrap();
		let done = w.try_complete_from_held_leaves("part-held", &held_body, "[]", Some(&rtx)).unwrap();
		assert_eq!(done, Some(json!({"participation": "part-held", "state": "released", "round": rtx})));
		assert_eq!(w.store.participation_state("part-held").unwrap().as_deref(), Some("released"));
		assert_eq!(w.store.coin(&leaf_id).unwrap().unwrap().state, "lost");

		// Settled from its published tree: one whose body names no outputs.
		w.store.put_participation("part-tree", &json!({"restored": true}).to_string(), "[]", &json!([wanted]).to_string()).unwrap();
		w.store.set_participation("part-tree", "forfeiting", None, Some(&rtx)).unwrap();
		let (mut restored, mut not_recovered) = (vec![], vec![]);
		let notes = w.restore_participations(&mut BTreeMap::new(), now, &mut restored, &mut not_recovered).unwrap();
		assert!(notes.iter().any(|n| n["participation"] == json!("part-tree") && n["state"] == json!("released")), "{:?}", notes);
		assert_eq!(w.store.participation_state("part-tree").unwrap().as_deref(), Some("released"));
		assert!(not_recovered.is_empty(), "{:?}", not_recovered);
		assert!(restored.iter().all(|r| r["leaf_id"] != json!(leaf_id)), "not said restored live: {:?}", restored);
		assert!(!notes.iter().any(|n| n["note"].as_str().is_some_and(|t| t.contains("does not serve this leaf"))),
			"no leaf said withheld: {:?}", notes);
		let after = w.store.coin(&leaf_id).unwrap().unwrap();
		assert_eq!(after.state, "lost", "{}", after.note);
		assert!(w.store.is_exit_lost(&after).unwrap());
	}

	/// `settle_held_history` must group duplicate matching entries for one held
	/// coin and apply their merged `given` items once (participations before
	/// transfers), so transfer-then-void duplicates cannot resurrect a spent
	/// coin back to `live`.
	#[test]
	fn settle_held_history_duplicate_transfer_then_void_leaves_coin_spent() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, id_a, entry_a, _, _) = two_board_fixture();
		let info = json!({"keepers": {"keys": [], "required": 0}});
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		w.take_served(&info, std::slice::from_ref(&entry_a), &[], false, None).unwrap();
		let c = w.store.coin(&id_a).unwrap().unwrap();
		assert_eq!(c.state, "live");
		let coin = w.held_valid(&c, now).unwrap();
		let kp = w.keys.leaf(&c.owner_nonce).unwrap();

		let cpv = coin.value - 1_000;
		let plan = TransferPlan { locks: vec![], checkpoint_exit: false, inputs: vec![(coin.clone(), cpv)], outputs: vec![] };
		let digest = plan.checkpoint_message(0).unwrap().digest;
		let cp_sig = super::super::wallet::sign(&kp, &digest);
		let mut e_transfer = entry_a.clone();
		e_transfer["given"] = json!([{
			"transfer": {
				"transfer_id": "tx-1",
				"state": "signed",
				"checkpoint_value": cpv.to_string(),
				"checkpoint_sig": hex(cp_sig.as_ref()),
				"checkpoint_operator_sig": operator_cosig(7, &digest),
			}
		}]);

		let pid_bytes = participation_id(&w.genesis, &w.operator, &[coin.id], &[], &[], None);
		let att = super::super::wallet::sign(&kp, &pid_bytes);
		let mut e_void = entry_a;
		e_void["given"] = json!([{
			"participation": {
				"participation_id": hex(&pid_bytes),
				"state": "void",
				"inputs": [id_a.clone()],
				"outputs": [],
				"fees": [],
				"attestation": hex(att.as_ref()),
				"forfeits": [],
			}
		}]);

		let (unheld, _notes) = w.settle_held_history(&[e_transfer, e_void]).unwrap();
		assert!(unheld.is_empty());
		assert_eq!(w.store.coin(&id_a).unwrap().unwrap().state, "spent",
			"transfer-then-void duplicate entries must leave held coin spent, not resurrect it to live");
	}

	/// A transfer the server serves as `"signed"` makes a held coin `spent`
	/// only with the operator's own signature over the coin's move into its
	/// checkpoint, checked under the operator key the coin names. Served with
	/// none, with the owner's in its place, with another key's, with the
	/// operator's over another checkpoint, or with what is no signature, the
	/// coin is held as handed over (`sending`) and the refusal is recorded;
	/// with the operator's it is `spent`, whatever `state` says.
	#[test]
	fn restore_given_takes_a_transfer_as_spent_only_on_the_operators_checkpoint_signature() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, id_a, entry_a, id_b, entry_b) = two_board_fixture();
		let info = json!({"keepers": {"keys": [], "required": 0}});
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		w.take_served(&info, &[entry_a, entry_b], &[], false, None).unwrap();

		let checkpoint = |coin: &ValidCoin, cpv: u64| {
			TransferPlan { locks: vec![], checkpoint_exit: false, inputs: vec![(coin.clone(), cpv)], outputs: vec![] }
				.checkpoint_message(0).unwrap().digest
		};
		// A transfer of coin `id` as the server serves it: its owner's
		// checkpoint signature, the state the server gives the transfer, and
		// what it serves as the operator's signature.
		let served = |id: &str, cpv: u64, owner_sig: &str, state: &str, operator_sig: Option<String>| {
			let mut t = json!({"transfer_id": "tx-served", "state": state, "checkpoint_value": cpv.to_string(), "checkpoint_sig": owner_sig});
			if let Some(s) = operator_sig {
				t["checkpoint_operator_sig"] = json!(s);
			}
			json!({"leaf_id": id, "given": [{"transfer": t}]})
		};
		// A held coin, live, with a checkpoint value, the checkpoint message
		// and its owner's signature over it.
		let held = |w: &Wallet, id: &str| {
			let row = w.store.coin(id).unwrap().unwrap();
			assert_eq!(row.state, "live");
			let coin = w.held_valid(&row, now).unwrap();
			let cpv = coin.value - 1_000;
			let digest = checkpoint(&coin, cpv);
			let owner_sig = hex(super::super::wallet::sign(&w.keys.leaf(&row.owner_nonce).unwrap(), &digest).as_ref());
			(coin, cpv, digest, owner_sig)
		};

		// Served as signed with nothing of the operator's that checks: held as
		// handed over, never as spent, and the refusal is recorded.
		let (coin, cpv, digest, owner_sig) = held(&w, &id_a);
		for (what, operator_sig) in [
			("no signature", None),
			("the owner's own signature", Some(owner_sig.clone())),
			("another key's signature", Some(operator_cosig(8, &digest))),
			("the operator's signature over another checkpoint", Some(operator_cosig(7, &checkpoint(&coin, cpv - 1)))),
			("what is no signature", Some("zz".to_string())),
		] {
			let refused_before = w.store.refusals().unwrap().len();
			let notes = w.restore_given(&id_a, &served(&id_a, cpv, &owner_sig, "signed", operator_sig), &coin, now, &BTreeMap::new()).unwrap();
			let row = w.store.coin(&id_a).unwrap().unwrap();
			assert_eq!((row.state.as_str(), row.spent_by.as_deref()), ("sending", None), "{}", what);
			assert!(notes.iter().any(|n| n["leaf_id"] == id_a.as_str()
				&& n["note"].as_str().is_some_and(|s| s.contains("no signature of the operator's"))), "{}: {:?}", what, notes);
			let refusals = w.store.refusals().unwrap();
			assert_eq!(refusals.len(), refused_before + 1, "{}", what);
			assert!(refusals.last().is_some_and(|(_, of, why)| of.contains(&id_a) && why.contains("held as handed over, not as spent")),
				"{}: {:?}", what, refusals.last());
		}
		// With the operator's signature over the message its owner signed: spent.
		let notes = w.restore_given(&id_a, &served(&id_a, cpv, &owner_sig, "signed", Some(operator_cosig(7, &digest))), &coin, now,
			&BTreeMap::new()).unwrap();
		assert!(notes.is_empty(), "{:?}", notes);
		let row = w.store.coin(&id_a).unwrap().unwrap();
		assert_eq!((row.state.as_str(), row.spent_by.as_deref()), ("spent", Some("transfer tx-served")));

		// What the server calls the transfer decides nothing either way: one it
		// says it only recorded is held as handed over, with nothing refused,
		// and is spent once the operator's signature comes with it.
		let (coin, cpv, digest, owner_sig) = held(&w, &id_b);
		let refused_before = w.store.refusals().unwrap().len();
		let notes = w.restore_given(&id_b, &served(&id_b, cpv, &owner_sig, "recorded", None), &coin, now, &BTreeMap::new()).unwrap();
		assert!(notes.is_empty(), "{:?}", notes);
		assert_eq!(w.store.coin(&id_b).unwrap().unwrap().state, "sending");
		assert_eq!(w.store.refusals().unwrap().len(), refused_before, "a transfer the server does not call signed claims no co-signature");
		w.restore_given(&id_b, &served(&id_b, cpv, &owner_sig, "recorded", Some(operator_cosig(7, &digest))), &coin, now, &BTreeMap::new()).unwrap();
		let row = w.store.coin(&id_b).unwrap().unwrap();
		assert_eq!((row.state.as_str(), row.spent_by.as_deref()), ("spent", Some("transfer tx-served")));
	}

	/// `take_served` deduplicates only identical complete entries, so a failed
	/// forged entry with the same `(leaf_id, record)` (e.g. bad `owner`) cannot
	/// suppress a subsequent valid entry.
	#[test]
	fn take_served_failed_forged_entry_same_id_record_does_not_suppress_valid_entry() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, _, actual, entry) = board_fixture();
		let info = json!({"keepers": {"keys": [], "required": 0}});
		let mut bad = entry.clone();
		bad["owner"] = json!("00".repeat(32));

		let res = w.take_served(&info, &[bad, entry], &[], false, None).unwrap();
		assert_eq!(res.restored.len(), 1, "valid entry after bad entry with same (id, record) must restore: {:?}", res.restored);
		assert_eq!(res.restored[0]["leaf_id"], actual);
		assert_eq!(res.not_recovered.len(), 1, "bad entry must still be reported in not_recovered");
		assert_eq!(w.store.coin(&actual).unwrap().unwrap().state, "live");
	}

	/// On catch-up, an empty-record stub matching a held coin must NOT insert
	/// into `seen_verified` and shadow a later record-bearing entry carrying a
	/// co-signed transfer; their `given` arrays merge and the coin becomes `spent`.
	#[test]
	fn take_served_catch_up_empty_stub_does_not_shadow_record_bearing_transfer() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, id_a, entry_a, _, _) = two_board_fixture();
		let info = json!({"keepers": {"keys": [], "required": 0}});
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		w.take_served(&info, std::slice::from_ref(&entry_a), &[], false, None).unwrap();
		let c = w.store.coin(&id_a).unwrap().unwrap();
		assert_eq!(c.state, "live");
		let coin = w.held_valid(&c, now).unwrap();
		let kp = w.keys.leaf(&c.owner_nonce).unwrap();

		let cpv = coin.value - 1_000;
		let plan = TransferPlan { locks: vec![], checkpoint_exit: false, inputs: vec![(coin, cpv)], outputs: vec![] };
		let digest = plan.checkpoint_message(0).unwrap().digest;
		let cp_sig = super::super::wallet::sign(&kp, &digest);

		let stub = json!({
			"leaf_id": id_a,
			"kind": "batch",
			"record": "",
			"given": [],
		});
		let mut with_transfer = entry_a;
		with_transfer["given"] = json!([{
			"transfer": {
				"transfer_id": "tx-catchup",
				"state": "signed",
				"checkpoint_value": cpv.to_string(),
				"checkpoint_sig": hex(cp_sig.as_ref()),
				"checkpoint_operator_sig": operator_cosig(7, &digest),
			}
		}]);

		let res = w.take_served(&info, &[stub, with_transfer], &[], true, None).unwrap();
		assert_eq!(res.given_elsewhere.len(), 1, "merged transfer must mark coin given_elsewhere: {:?}", res.given_elsewhere);
		assert_eq!(res.given_elsewhere[0]["leaf_id"], id_a);
		assert_eq!(res.given_elsewhere[0]["state"], "spent");
		assert_eq!(w.store.coin(&id_a).unwrap().unwrap().state, "spent");
	}

	/// On catch-up, a lying JSON `owner_nonce` naming a nonce this store drew
	/// on a record belonging to another nonce must NOT be silently skipped by
	/// `drew_nonce_of`.
	#[test]
	fn take_served_catch_up_lying_owner_nonce_is_not_skipped_by_drew_nonce_of() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, _, _, _, entry_b) = two_board_fixture();
		let info = json!({"keepers": {"keys": [], "required": 0}});
		let local_nonce = [0x41u8; 32];
		let local_owner = w.keys.leaf_xonly(&local_nonce).unwrap();
		w.store.put_nonce(&local_nonce, &local_owner.serialize(), "receive").unwrap();

		let mut lying = entry_b;
		lying["owner_nonce"] = json!(hex(&local_nonce));

		assert!(!w.drew_nonce_of(&lying).unwrap(), "drew_nonce_of must derive nonce from decoded record, not lying JSON");
		let res = w.take_served(&info, &[lying], &[], true, None).unwrap();
		assert!(res.restored.is_empty());
		assert_eq!(res.not_recovered.len(), 1, "entry with lying owner_nonce must not be silently skipped: {:?}", res.not_recovered);
		assert!(res.not_recovered[0]["why"].as_str().unwrap_or("").contains("another owner key or nonce"));
	}

	/// `keep_history` keeps forged `{leaf_id: A, record: B}` in `RESTORE_HISTORY`
	/// so `restore_history` still refuses it, while excluding held coin `A`'s id
	/// from `RESTORE_HISTORY_IDS` so catch-up keeps syncing `A`.
	#[test]
	fn keep_history_excludes_forged_held_coin_id_from_history_ids() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, id_a, entry_a, _, entry_b) = two_board_fixture();
		let info = json!({"keepers": {"keys": [], "required": 0}});
		w.take_served(&info, std::slice::from_ref(&entry_a), &[], false, None).unwrap();

		let mut forged = entry_b;
		forged["leaf_id"] = json!(id_a);
		let other_id = "cc".repeat(32);
		let unheld = json!({"leaf_id": other_id, "kind": "batch", "record": ""});

		w.keep_history(&[entry_a.clone(), forged.clone(), unheld]).unwrap();
		assert_eq!(w.history().unwrap().len(), 2, "forged and unheld entries both stay in RESTORE_HISTORY");
		let hids = w.history_ids().unwrap();
		assert!(!hids.contains(&id_a), "RESTORE_HISTORY_IDS must NOT contain held coin A's id: {:?}", hids);
		assert!(hids.contains(&other_id), "genuine unheld id must stay in RESTORE_HISTORY_IDS");

		w.keep_history(&[entry_a, forged]).unwrap();
		assert_eq!(w.history().unwrap().len(), 1);
		assert!(!w.history_ids().unwrap().contains(&id_a));
	}

	/// `rebuild_participation` with an empty served `leaf_id` records the
	/// mismatch in `refused` and `notes` while still recovering the verified
	/// on-chain leaf under its computed `actual` id.
	#[test]
	fn rebuild_participation_reports_empty_served_leaf_id_and_recovers_leaf() {
		let _serial = super::super::chain::gap_serial();
		use arca_covenant::encode::Encoding;
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;

		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[200; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w_delay = RelativeTime::from_units(254).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x46; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x14; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(token, op, w_delay, expiries).unwrap();
		let preimage_p = [0x58u8; 32];
		let unlock_hash_p = sha256::Hash::hash(&preimage_p).to_byte_array();
		let nonce_1 = [0x15u8; 32];
		let owner_1 = keys.leaf_xonly(&nonce_1).unwrap();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves: Vec<LeafSpec> = (0..4u8).map(|i| LeafSpec {
			claim: None,
			template: Template::Vtxo1,
			owner: if i == 0 { owner_1 } else { other_owner(50 + i) },
			value: 500_000,
			owner_nonce: if i == 0 { nonce_1 } else { [0xd0 + i; 32] },
			operator_nonce: [0xe0 + i; 32],
			exit_delay: w_delay,
			unlock_hash: if i == 0 { unlock_hash_p } else { [0xf0 + i; 32] },
			htlc: None, order: None, landing: None, channel: None,
		}).collect();
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &leaves).unwrap();
		let round_tx = elements::Transaction {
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
		let round_txid = round_tx.txid().to_string();
		let actual_1 = tree.record(0).leaf_id().unwrap().to_string();

		let tree_json = json!({
			"round_txid": round_txid,
			"batch_vout": 0,
			"kind": "tree",
			"asset": asset.to_string(),
			"genesis_hash": genesis.to_string(),
			"schedule": hex(&schedule.encode()),
			"burn": false,
			"delegated_reclaim": false,
			"radix": 4,
			"reserve": {"fixed": {"node": "1000", "entry": "1000"}},
			"min_leaf": "1000",
			"leaves": leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": "vtxo-1",
					"owner": hex(&l.owner.serialize()),
					"value": l.value.to_string(),
					"owner_nonce": hex(&l.owner_nonce),
					"operator_nonce": hex(&l.operator_nonce),
					"exit_delay_units": l.exit_delay.units(),
					"unlock_hash": hex(&l.unlock_hash),
				});
				if i == 0 {
					v["preimage"] = json!(hex(&preimage_p));
				}
				v
			}).collect::<Vec<_>>(),
		});
		let status_json = json!({
			"state": "released",
			"round": {"txid": round_txid},
			"outputs": [
				{"batch_vout": 0, "leaf_index": 0, "leaf_id": ""},
			],
		});

		let mut routes = BTreeMap::new();
		routes.insert("tree".to_string(), tree_json);
		routes.insert("participation_status".to_string(), status_json);
		let server = mock_operator_routes(routes);
		let node = mock_multi_tx_node(vec![round_tx], asset);
		let mut w = test_wallet(&server, &node, genesis, op);

		let pid = "part-empty-id";
		let wanted_json = json!([{"nonce": hex(&nonce_1)}]).to_string();
		w.store.put_participation(pid, &json!({"restored": true}).to_string(), "[]", &wanted_json).unwrap();
		w.store.set_participation(pid, "forfeiting", None, Some(&round_txid)).unwrap();
		w.store.put_nonce(&nonce_1, &owner_1.serialize(), "refresh").unwrap();

		let mut trees = BTreeMap::new();
		let mut restored = vec![];
		let mut not_recovered = vec![];
		let notes = w.restore_participations(&mut trees, now, &mut restored, &mut not_recovered).unwrap();

		assert!(not_recovered.is_empty(), "verified leaf must be recovered: {:?}", not_recovered);
		assert_eq!(w.store.coin(&actual_1).unwrap().unwrap().state, "live");
		assert!(restored.iter().any(|r| r["leaf_id"] == actual_1), "restored must name actual_1: {:?}", restored);
		assert!(notes.iter().any(|n| n["served_leaf_id"] == "" && n["note"].as_str().is_some_and(|s| s.contains("<empty>") && s.contains(&actual_1))),
			"empty leaf_id mismatch must be recorded in notes: {:?}", notes);
		assert!(w.store.refusals().unwrap().iter().any(|(_, _, r)| r.contains("<empty>") && r.contains(&actual_1)),
			"empty leaf_id mismatch must be recorded in store refusals");
	}

	/// When a restored round leaf (`CoinRecord::Leaf`) is stored with freshly
	/// re-signed `auths` and a later catch-up or `settle_held_history` serves
	/// the same leaf record with DIFFERENT valid `auths` plus an owner-signed
	/// transfer in `given`, both paths must match it via `NewRecord` identity
	/// and mark the coin `spent`, while a DIFFERENT round leaf served under the
	/// same `leaf_id` still returns `entry_matches_held == false` and is refused.
	#[test]
	fn catch_up_and_settle_held_history_match_round_leaf_with_different_auths_and_apply_given() {
		let _serial = super::super::chain::gap_serial();
		use arca_covenant::encode::Encoding;
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;

		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[200; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w_delay = RelativeTime::from_units(254).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x47; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x15; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(token, op, w_delay, expiries).unwrap();
		let preimage_0 = [0x61u8; 32];
		let preimage_1 = [0x62u8; 32];
		let unlock_0 = sha256::Hash::hash(&preimage_0).to_byte_array();
		let unlock_1 = sha256::Hash::hash(&preimage_1).to_byte_array();
		let nonce_0 = [0x21u8; 32];
		let nonce_1 = [0x22u8; 32];
		let owner_0 = keys.leaf_xonly(&nonce_0).unwrap();
		let owner_1 = keys.leaf_xonly(&nonce_1).unwrap();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves = vec![
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: owner_0, value: 500_000,
				owner_nonce: nonce_0, operator_nonce: [0x71; 32], exit_delay: w_delay,
				unlock_hash: unlock_0, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: owner_1, value: 600_000,
				owner_nonce: nonce_1, operator_nonce: [0x72; 32], exit_delay: w_delay,
				unlock_hash: unlock_1, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(60), value: 500_000,
				owner_nonce: [0x73; 32], operator_nonce: [0x83; 32], exit_delay: w_delay,
				unlock_hash: [0x93; 32], htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(61), value: 500_000,
				owner_nonce: [0x74; 32], operator_nonce: [0x84; 32], exit_delay: w_delay,
				unlock_hash: [0x94; 32], htlc: None, order: None, landing: None, channel: None,
			},
		];
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &leaves).unwrap();
		let round_tx = elements::Transaction {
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
		let round_txid = round_tx.txid().to_string();
		let leaf_rec_0 = tree.record(0);
		let leaf_rec_1 = tree.record(1);
		let id_0 = leaf_rec_0.leaf_id().unwrap().to_string();
		let id_1 = leaf_rec_1.leaf_id().unwrap().to_string();
		assert_ne!(id_0, id_1);

		let policy = arca_covenant::WalletPolicy::new(chain, op, now);
		let valid_0 = leaf_rec_0.validate(&round_tx, &policy, &owner_0, &nonce_0).unwrap();
		let valid_1 = leaf_rec_1.validate(&round_tx, &policy, &owner_1, &nonce_1).unwrap();
		let kp_0 = keys.leaf(&nonce_0).unwrap();
		let kp_1 = keys.leaf(&nonce_1).unwrap();

		// Operator copy of leaf 0 carries valid auths signed at a DIFFERENT timestamp
		// than what `restore_coin` (`auth_time`) signs when storing the leaf.
		let restore_t = auth_time(leaf_rec_0.schedule.expiries()[0].to_consensus_u32(), now).unwrap();
		let op_t = MedianTime::from_consensus(restore_t.to_consensus_u32() - 600).unwrap();
		let op_auths_0 = super::super::round::NewValid::Tree(valid_0).sign_auths(&kp_0, op_t);
		let op_auths_1 = super::super::round::NewValid::Tree(valid_1).sign_auths(&kp_1, op_t);
		let coin_rec_0_served = CoinRecord::Leaf { record: leaf_rec_0, preimage: preimage_0, auths: op_auths_0 };
		let coin_rec_1_served = CoinRecord::Leaf { record: leaf_rec_1, preimage: preimage_1, auths: op_auths_1 };
		let served_bytes_0 = coin_rec_0_served.to_bytes().unwrap();
		let served_bytes_1 = coin_rec_1_served.to_bytes().unwrap();

		let tree_json = json!({
			"round_txid": round_txid,
			"batch_vout": 0,
			"kind": "tree",
			"asset": asset.to_string(),
			"genesis_hash": genesis.to_string(),
			"schedule": hex(&schedule.encode()),
			"burn": false,
			"delegated_reclaim": false,
			"radix": 4,
			"reserve": {"fixed": {"node": "1000", "entry": "1000"}},
			"min_leaf": "1000",
			"leaves": leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": "vtxo-1",
					"owner": hex(&l.owner.serialize()),
					"value": l.value.to_string(),
					"owner_nonce": hex(&l.owner_nonce),
					"operator_nonce": hex(&l.operator_nonce),
					"exit_delay_units": l.exit_delay.units(),
					"unlock_hash": hex(&l.unlock_hash),
				});
				if i == 0 {
					v["preimage"] = json!(hex(&preimage_0));
				} else if i == 1 {
					v["preimage"] = json!(hex(&preimage_1));
				}
				v
			}).collect::<Vec<_>>(),
		});
		let mut routes = BTreeMap::new();
		routes.insert("tree".to_string(), tree_json);
		let server = mock_operator_routes(routes);
		let node = mock_multi_tx_node(vec![round_tx], asset);
		let info = json!({"keepers": {"keys": [], "required": 0}});

		let initial_entry_0 = json!({
			"leaf_id": id_0,
			"kind": "batch",
			"owner": hex(&owner_0.serialize()),
			"owner_nonce": hex(&nonce_0),
			"record": hex(&served_bytes_0),
			"batch": {"round_txid": round_txid, "batch_vout": 0, "leaf_index": 0},
		});

		// Wallet 1: restore leaf 0 via restore_coin (re-signing auths at restore_t != op_t).
		let mut w1 = test_wallet(&server, &node, genesis, op);
		let r1 = w1.take_served(&info, std::slice::from_ref(&initial_entry_0), &[], false, None).unwrap();
		assert_eq!(r1.restored.len(), 1);
		let held_row_1 = w1.store.coin(&id_0).unwrap().unwrap();
		assert_eq!(held_row_1.state, "live");
		assert_ne!(held_row_1.record, served_bytes_0, "restored leaf must carry re-signed auths differing from operator copy");

		// Build a valid owner-signed, operator-co-signed transfer in `given` spending leaf 0.
		let coin_0 = w1.held_valid(&held_row_1, now).unwrap();
		let cpv = coin_0.value - 1_000;
		let plan = TransferPlan { locks: vec![], checkpoint_exit: false, inputs: vec![(coin_0, cpv)], outputs: vec![] };
		let digest = plan.checkpoint_message(0).unwrap().digest;
		let cp_sig = super::super::wallet::sign(&kp_0, &digest);
		let mut served_with_given = initial_entry_0.clone();
		served_with_given["given"] = json!([{
			"transfer": {
				"transfer_id": "tx-leaf0-spent",
				"state": "signed",
				"checkpoint_value": cpv.to_string(),
				"checkpoint_sig": hex(cp_sig.as_ref()),
				"checkpoint_operator_sig": operator_cosig(200, &digest),
			}
		}]);

		// Negative check: a DIFFERENT round leaf (leaf 1) served under id_0 must
		// NOT match held leaf 0 and must be refused.
		let forged_other_leaf = json!({
			"leaf_id": id_0,
			"kind": "batch",
			"owner": hex(&owner_1.serialize()),
			"owner_nonce": hex(&nonce_1),
			"record": hex(&served_bytes_1),
			"batch": {"round_txid": round_txid, "batch_vout": 0, "leaf_index": 1},
			"given": served_with_given["given"].clone(),
		});
		assert!(!entry_matches_held(&forged_other_leaf, &held_row_1), "different round leaf under id_0 must not match held leaf 0");
		let (unheld_forged, _) = w1.settle_held_history(std::slice::from_ref(&forged_other_leaf)).unwrap();
		assert_eq!(unheld_forged.len(), 1, "different round leaf must remain unheld in settle_held_history");
		let forged_catch = w1.take_served(&info, std::slice::from_ref(&forged_other_leaf), &[], true, None).unwrap();
		assert!(forged_catch.given_elsewhere.is_empty(), "different round leaf must not settle held leaf 0");
		assert_eq!(forged_catch.not_recovered.len(), 1, "different round leaf must be refused: {:?}", forged_catch.not_recovered);
		let why = forged_catch.not_recovered[0]["why"].as_str().unwrap_or("");
		assert!(why.contains(&id_0) && why.contains(&id_1), "refusal should name both ids: {}", why);
		assert_eq!(w1.store.coin(&id_0).unwrap().unwrap().state, "live", "held leaf 0 must stay live after forged entry");
		assert!(w1.store.coin(&id_1).unwrap().is_none(), "forged leaf 1 must not be stored");

		// Positive check 1: `take_served` (catch-up) matches leaf 0 despite different auths and marks it spent.
		assert!(entry_matches_held(&served_with_given, &held_row_1), "same round leaf with different auths must match held coin");
		let catch = w1.take_served(&info, std::slice::from_ref(&served_with_given), &[], true, None).unwrap();
		assert!(catch.not_recovered.is_empty(), "matching round leaf must not be refused: {:?}", catch.not_recovered);
		assert_eq!(catch.given_elsewhere.len(), 1, "catch-up must apply given transfer: {:?}", catch.given_elsewhere);
		assert_eq!(catch.given_elsewhere[0]["leaf_id"], id_0);
		assert_eq!(catch.given_elsewhere[0]["state"], "spent");
		assert_eq!(w1.store.coin(&id_0).unwrap().unwrap().state, "spent");

		// Positive check 2: `settle_held_history` matches leaf 0 despite different auths and marks it spent.
		let mut w2 = test_wallet(&server, &node, genesis, op);
		w2.take_served(&info, std::slice::from_ref(&initial_entry_0), &[], false, None).unwrap();
		let held_row_2 = w2.store.coin(&id_0).unwrap().unwrap();
		assert_eq!(held_row_2.state, "live");
		assert_ne!(held_row_2.record, served_bytes_0);
		let (unheld, _notes) = w2.settle_held_history(&[served_with_given]).unwrap();
		assert!(unheld.is_empty(), "settle_held_history must match held round leaf with different auths");
		assert_eq!(w2.store.coin(&id_0).unwrap().unwrap().state, "spent");
	}

	/// Mode for `gettxout` in [`mock_dynamic_node_with_gettxout`].
	#[derive(Clone, Copy)]
	enum GetTxOutMode {
		Unspent,
		Null,
		Error,
	}

	/// Dynamic local JSON-RPC node whose known transactions can be updated
	/// between calls (for testing a base tx arriving after a transient miss).
	fn mock_dynamic_node(
		txs: std::sync::Arc<std::sync::Mutex<Vec<elements::Transaction>>>,
		fee_asset: AssetId,
	) -> String {
		mock_dynamic_node_with_gettxout(
			txs,
			fee_asset,
			std::sync::Arc::new(std::sync::Mutex::new(GetTxOutMode::Unspent)),
		)
	}

	fn mock_dynamic_node_with_gettxout(
		txs: std::sync::Arc<std::sync::Mutex<Vec<elements::Transaction>>>,
		fee_asset: AssetId,
		gettxout_mode: std::sync::Arc<std::sync::Mutex<GetTxOutMode>>,
	) -> String {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let fee_asset_str = fee_asset.to_string();
		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let guard = txs.lock().unwrap();
				let height = 5u64 + guard.len() as u64;
				let compute_merkle = |txlist: &[elements::Transaction]| -> elements::TxMerkleNode {
					use elements::hashes::sha256d;
					let mut level: Vec<[u8; 32]> = txlist.iter().map(|t| t.txid().to_byte_array()).collect();
					if level.is_empty() {
						return elements::TxMerkleNode::all_zeros();
					}
					while level.len() > 1 {
						if level.len() % 2 == 1 {
							level.push(*level.last().expect("non-empty"));
						}
						level = level.chunks(2).map(|p| {
							let mut b = [0u8; 64];
							b[..32].copy_from_slice(&p[0]);
							b[32..].copy_from_slice(&p[1]);
							sha256d::Hash::hash(&b).to_byte_array()
						}).collect();
					}
					elements::TxMerkleNode::from_byte_array(level[0])
				};
				let mut blocks: Vec<elements::Block> = Vec::with_capacity(height as usize + 1);
				let mut prev = elements::BlockHash::all_zeros();
				for h in 0..=height {
					let txdata = if h == height && !guard.is_empty() {
						guard.clone()
					} else {
						vec![elements::Transaction {
							version: 2,
							lock_time: elements::LockTime::from_consensus(h as u32),
							input: vec![],
							output: vec![],
						}]
					};
					let hdr = elements::BlockHeader {
						version: 0x20000000,
						prev_blockhash: prev,
						merkle_root: compute_merkle(&txdata),
						time: 1_800_000_000 + h as u32,
						height: h as u32,
						ext: Default::default(),
						bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
						pos_witness: None,
					};
					let mut blk = elements::Block { header: hdr, txdata };
					super::super::chain::commit_block_witnesses(&mut blk);
					prev = blk.header.block_hash();
					blocks.push(blk);
				}
				let tip = blocks.last().expect("non-empty");
				let block_hash = tip.header.block_hash().to_string();
				let result = match method {
					"getblockchaininfo" => json!({
						"chain": "elementsregtest", "blocks": height, "headers": height,
						"bestblockhash": block_hash, "mediantime": 1_800_000_000u64, "initialblockdownload": false,
					}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" | "getsupervisedassets" => json!([]),
					"getfeeexchangerates" => json!({fee_asset_str.clone(): 100_000_000u64}),
					"dumpassetlabels" => json!({}),
					"getmempoolinfo" => json!({"minrelaytxfee": 0.00001}),
					"getrawtransaction" => {
						let wanted = call["params"][0].as_str().unwrap_or("");
						let found = guard.iter().find(|t| t.txid().to_string() == wanted);
						let Some(tx) = found else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such transaction"}});
						};
						let tx_hex = hex(&elements::encode::serialize(tx));
						if call["params"].get(1) == Some(&json!(true)) {
							json!({"txid": wanted, "hex": tx_hex, "blockhash": block_hash, "confirmations": 1})
						} else {
							json!(tx_hex)
						}
					},
					"getblockheader" => {
						let req_hash = call["params"][0].as_str().unwrap_or("");
						let blk = blocks.iter().find(|b| b.header.block_hash().to_string() == req_hash).unwrap_or(tip);
						let h_hex = hex(&elements::encode::serialize(&blk.header));
						if call["params"].get(1) == Some(&json!(false)) {
							json!(h_hex)
						} else {
							json!({"hash": blk.header.block_hash().to_string(), "confirmations": 1, "height": blk.header.height, "mediantime": 1_800_000_000u64, "poscertified": true})
						}
					},
					"getblockhash" => {
						let h = call["params"][0].as_u64().unwrap_or(height) as usize;
						let blk = blocks.get(h).unwrap_or(tip);
						json!(blk.header.block_hash().to_string())
					},
					"getblock" => {
						let req_hash = call["params"][0].as_str().unwrap_or("");
						let blk = blocks.iter().find(|b| b.header.block_hash().to_string() == req_hash).unwrap_or(tip);
						json!(hex(&elements::encode::serialize(blk)))
					},
					"gettxout" => match *gettxout_mode.lock().unwrap() {
						GetTxOutMode::Unspent => json!({"value": 1}),
						GetTxOutMode::Null => Value::Null,
						GetTxOutMode::Error => return json!({"id": id, "result": null, "error": {"code": -1, "message": "injected gettxout failure"}}),
					},
					"scantxoutset" => {
						let mut unspents = vec![];
						for desc in call["params"][1].as_array().into_iter().flatten() {
							let s = desc.as_str().unwrap_or("");
							if let Some(hex_s) = s.strip_prefix("raw(").and_then(|x| x.strip_suffix(')')) {
								for tx in guard.iter() {
									for (vout, o) in tx.output.iter().enumerate() {
										if hex(o.script_pubkey.as_bytes()) == hex_s {
											unspents.push(json!({"txid": tx.txid().to_string(), "vout": vout, "scriptPubKey": hex_s, "height": height}));
										}
									}
								}
							}
						}
						json!({"success": true, "bestblock": block_hash, "unspents": unspents})
					},
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
				};
				json!({"id": id, "result": result, "error": null})
			};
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
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(&answer).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});
		url
	}

	/// Stateful local mock operator that records `leaf_data` calls and allows
	/// tests to swap responses dynamically.
	struct MockOpState {
		info: Value,
		mailbox_messages: Vec<Value>,
		leaf_data_status: u16,
		leaf_data_body: Value,
		leaf_data_queue: std::collections::VecDeque<(u16, Value)>,
		tree_response: Option<(u16, Value)>,
		leaf_data_calls: usize,
		leaf_data_asked_ids: Vec<Vec<String>>,
	}

	impl MockOpState {
		fn new(info: Value, mailbox_messages: Vec<Value>, leaf_data_status: u16, leaf_data_body: Value) -> Self {
			Self {
				info,
				mailbox_messages,
				leaf_data_status,
				leaf_data_body,
				leaf_data_queue: std::collections::VecDeque::new(),
				tree_response: None,
				leaf_data_calls: 0,
				leaf_data_asked_ids: vec![],
			}
		}
	}

	fn mock_dynamic_operator(state: std::sync::Arc<std::sync::Mutex<MockOpState>>) -> String {
		use std::io::{BufRead, BufReader, Read, Write};
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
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
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let call = path.rsplit('/').next().unwrap_or("");
				let (status, out) = {
					let mut st = state.lock().unwrap();
					match call {
						"info" => (200u16, st.info.to_string()),
						"challenge" => (200, json!({"challenge": hex(&[0x11u8; 32]), "expires_in_seconds": 60}).to_string()),
						"board_status" => (200, json!({"state": "credited"}).to_string()),
						"mailbox_read" => {
							let after: i64 = req["after"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
							let msgs: Vec<Value> = st.mailbox_messages.iter()
								.filter(|m| m["cursor"].as_str().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0) > after)
								.cloned().collect();
							(200, json!({"messages": msgs}).to_string())
						},
						"leaf_data" => {
							st.leaf_data_calls += 1;
							let ids: Vec<String> = req["leaf_ids"].as_array().into_iter().flatten()
								.filter_map(|v| v.as_str().map(str::to_string)).collect();
							st.leaf_data_asked_ids.push(ids);
							if let Some((status, body)) = st.leaf_data_queue.pop_front() {
								(status, body.to_string())
							} else {
								(st.leaf_data_status, st.leaf_data_body.to_string())
							}
						},
						"tree" => {
							if let Some((status, body)) = &st.tree_response {
								(*status, body.to_string())
							} else {
								(200, json!({}).to_string())
							}
						},
						_ => (200, json!({}).to_string()),
					}
				};
				let reason = if status == 200 { "OK" } else { "Internal Server Error" };
				let _ = write!(stream, "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, reason, out.len(), out);
			}
		});
		url
	}

	/// Build a valid on-chain board coin, its transaction, and its served JSON
	/// entry under the test mnemonic.
	fn make_board_coin(
		genesis: elements::BlockHash,
		op: XOnlyPublicKey,
		asset: AssetId,
		nonce: [u8; 32],
		op_nonce: [u8; 32],
		value: u64,
	) -> (String, String, Value, elements::Transaction) {
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let owner = keys.leaf_xonly(&nonce).unwrap();
		let board = arca_covenant::BoardRecord {
			template: Template::Board1,
			owner,
			owner_nonce: nonce,
			operator_nonce: op_nonce,
			exit_delay: RelativeTime::from_units(254).unwrap(),
			asset,
			value,
			chain: arca_covenant::Chain::new(genesis),
			operator: op,
			landing: None,
		};
		let tx = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xac; 32]), 0), ..Default::default() }],
			output: vec![board.output().txout()],
		};
		let id = board.leaf_id().to_string();
		let record_hex = hex(&CoinRecord::Board(board).to_bytes().unwrap());
		let entry = json!({
			"leaf_id": id,
			"kind": "board",
			"owner": hex(&owner.serialize()),
			"owner_nonce": hex(&nonce),
			"record": record_hex,
			"board": {"txid": tx.txid().to_string()},
		});
		(id, record_hex, entry, tx)
	}

	/// Build a signed keeper acknowledgement over a signer record head.
	fn signed_head(
		genesis: elements::BlockHash,
		op: XOnlyPublicKey,
		keeper: &Keypair,
		entry: u64,
		hash: [u8; 32],
	) -> Value {
		let ack_nonce = [0x33u8; 32];
		let digest = super::super::client::keeper_ack_digest(&arca_covenant::Chain::new(genesis), &op, entry, &hash, &ack_nonce);
		let sig = super::super::wallet::sign(keeper, &digest);
		json!({
			"entry": entry,
			"hash": hex(&hash),
			"acks": [{
				"key": hex(&keeper.x_only_public_key().0.serialize()),
				"nonce": hex(&ack_nonce),
				"signature": hex(sig.as_ref()),
			}],
		})
	}

	/// Issue #975: an outright failed by-id `leaf_data` RPC must record the
	/// affected leaf id as untaken and open prompt retry without waiting 10
	/// minutes for the next catch-up.
	#[test]
	fn by_id_take_failed_rpc_records_untaken_and_retries_promptly() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let (id_a, rec_a, entry_a, tx_a) = make_board_coin(genesis, op, asset, [0x51; 32], [0x61; 32], 100_000);
		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_a]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![json!({
				"cursor": "1",
				"kind": "coin",
				"leaf_id": id_a,
				"record": rec_a,
			})],
			500,
			json!({"code": "internal", "message": "temporary outage"}),
		)));
		let server = mock_dynamic_operator(op_state.clone());
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		assert!(!w.catch_up_due().unwrap(), "catch-up is not due before the mailbox read");

		let mb = w.mailbox().unwrap();
		assert_eq!(mb["refused"].as_array().unwrap().len(), 1, "failed by-id read refused once: {}", mb);
		assert!(w.store.coin(&id_a).unwrap().is_none());
		assert!(w.catch_up_read().unwrap().untaken.contains_key(&id_a),
			"failed by-id leaf_data RPC must record leaf id as untaken");
		assert!(w.catch_up_due().unwrap(),
			"failed by-id leaf_data RPC must schedule prompt retry without waiting 10 minutes");

		// Operator recovers and serves coin A on the catch-up by-id retry.
		{
			let mut st = op_state.lock().unwrap();
			st.leaf_data_status = 200;
			st.leaf_data_body = json!({"leaves": [], "asked": [entry_a], "held": [], "next": "ep1:1.1"});
		}
		let cu = w.catch_up().unwrap();
		assert_eq!(cu["restored"].as_array().unwrap().len(), 1, "prompt catch-up must take the coin: {}", cu);
		assert_eq!(w.store.coin(&id_a).unwrap().unwrap().state, "live");
		assert!(!w.catch_up_read().unwrap().untaken.contains_key(&id_a), "taken coin removed from untaken");
		assert!(!w.catch_up_due().unwrap(), "no further prompt retry once taken");
	}

	/// Issue #975: a transient by-id take failure (e.g., base tx not yet seen on
	/// chain) records the leaf as untaken and retries promptly on subsequent
	/// syncs without waiting 10 minutes, even if one immediate catch-up also
	/// runs while the base is still absent.
	#[test]
	fn by_id_take_transient_missing_base_retries_promptly() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let (id_a, rec_a, entry_a, tx_a) = make_board_coin(genesis, op, asset, [0x52; 32], [0x62; 32], 120_000);
		// Base tx is not on the node yet.
		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
		let node = mock_dynamic_node(txs.clone(), asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![json!({
				"cursor": "1",
				"kind": "coin",
				"leaf_id": id_a,
				"record": rec_a,
			})],
			200,
			json!({"leaves": [], "asked": [entry_a], "held": [], "next": "ep1:1.1"}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		assert!(!w.catch_up_due().unwrap());

		let mb = w.mailbox().unwrap();
		assert!(w.store.coin(&id_a).unwrap().is_none(), "coin not taken while base is missing: {}", mb);
		assert!(w.catch_up_read().unwrap().untaken.contains_key(&id_a), "missing-base leaf kept in untaken");
		assert!(w.catch_up_due().unwrap(), "transient missing-base failure must open prompt catch-up retry");

		// Simulate sync #1's catch-up running immediately while base is still missing.
		let cu1 = w.catch_up().unwrap();
		assert!(cu1["restored"].as_array().unwrap().is_empty());
		assert!(w.catch_up_due().unwrap(), "prompt retry must remain available for the next sync");

		// Base arrives before the 10-minute window; next catch-up takes it at once.
		txs.lock().unwrap().push(tx_a);
		let cu2 = w.catch_up().unwrap();
		assert_eq!(cu2["restored"].as_array().unwrap().len(), 1, "coin must be taken once base arrives: {}", cu2);
		assert_eq!(w.store.coin(&id_a).unwrap().unwrap().state, "live");
		assert!(!w.catch_up_read().unwrap().untaken.contains_key(&id_a));
		assert!(!w.catch_up_due().unwrap());
	}

	/// Issue #975: a permanent refusal on a by-id take (e.g., forged/mismatched
	/// record served for the leaf id) must NOT add the id to `untaken` or
	/// reopen catch-up.
	#[test]
	fn by_id_take_permanent_refusal_does_not_reopen_catch_up() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let (id_a, rec_a, _entry_a, tx_a) = make_board_coin(genesis, op, asset, [0x53; 32], [0x63; 32], 130_000);
		let (_id_b, _rec_b, mut forged_as_a, tx_b) = make_board_coin(genesis, op, asset, [0x54; 32], [0x64; 32], 140_000);
		forged_as_a["leaf_id"] = json!(id_a);
		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_a, tx_b]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![json!({
				"cursor": "1",
				"kind": "coin",
				"leaf_id": id_a,
				"record": rec_a,
			})],
			200,
			json!({"leaves": [], "asked": [forged_as_a], "held": [], "next": "ep1:1.1"}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		let mb = w.mailbox().unwrap();
		assert!(w.store.coin(&id_a).unwrap().is_none(), "forged leaf must not be stored: {}", mb);
		assert!(!w.catch_up_read().unwrap().untaken.contains_key(&id_a),
			"permanent refusal must not enter untaken");
		assert!(!w.catch_up_due().unwrap(),
			"permanent refusal must not reopen catch-up");
	}

	/// Issue #976: while an earlier mailbox message waits for keepers'
	/// acknowledgements (pinning the cursor), subsequent mailbox reads must not
	/// re-request already-untaken or permanently-refused coins by id or repeat
	/// refusal logs.
	#[test]
	fn mailbox_pinned_cursor_skips_already_untaken_and_refused_by_id() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap().x_only_public_key().0;
		let keeper_kp = Keypair::from_seckey_slice(&secp, &[8; 32]).unwrap();
		let keeper_pk = keeper_kp.x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (id_m0, rec_m0, _e0, tx_m0) = make_board_coin(genesis, op, asset, [0x55; 32], [0x65; 32], 50_000);
		let (id_a, rec_a, _entry_a, tx_a) = make_board_coin(genesis, op, asset, [0x56; 32], [0x66; 32], 100_000);
		let (id_b, rec_b, _entry_b, tx_b) = make_board_coin(genesis, op, asset, [0x57; 32], [0x67; 32], 200_000);
		let (_id_c, _rec_c, mut forged_as_b, tx_c) = make_board_coin(genesis, op, asset, [0x58; 32], [0x68; 32], 300_000);
		forged_as_b["leaf_id"] = json!(id_b);

		let unacked_head = json!({"entry": 1, "hash": hex(&[0xaa; 32]), "acks": []});
		let acked_head = signed_head(genesis, op, &keeper_kp, 2, [0xbb; 32]);

		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_m0, tx_a, tx_b, tx_c]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [hex(&keeper_pk.serialize())], "required": 1},
				"signer_record": acked_head,
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![
				// Cursor 1: waiting for keeper acks -> pins mailbox cursor at 0.
				json!({"cursor": "1", "kind": "coin", "leaf_id": id_m0, "record": rec_m0, "signer_record": unacked_head}),
				// Cursor 2: another store's coin, not served by leaf_data yet (transient).
				json!({"cursor": "2", "kind": "coin", "leaf_id": id_a, "record": rec_a, "signer_record": acked_head}),
				// Cursor 3: another store's coin, served with forged record (permanent).
				json!({"cursor": "3", "kind": "coin", "leaf_id": id_b, "record": rec_b, "signer_record": acked_head}),
			],
			200,
			json!({"leaves": [], "asked": [forged_as_b], "held": [], "next": "ep1:1.1"}),
		)));
		let server = mock_dynamic_operator(op_state.clone());
		let mut w = test_wallet(&server, &node, genesis, op);
		w.store.set_meta("keepers", &json!({"keys": [hex(&keeper_pk.serialize())], "required": 1}).to_string()).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		// First mailbox read asks by id once and logs refusals once.
		let mb1 = w.mailbox().unwrap();
		assert_eq!(mb1["waiting"].as_array().unwrap().len(), 1, "cursor pinned by M0: {}", mb1);
		assert_eq!(mb1["refused"].as_array().unwrap().len(), 2, "A and B refused once: {}", mb1);
		assert_eq!(op_state.lock().unwrap().leaf_data_calls, 1);
		let refusals_after_1 = w.store.refusals().unwrap().len();
		assert_eq!(refusals_after_1, 2);

		// Second mailbox read while M0 still waits: must NOT re-ask leaf_data or
		// repeat refusal logs for A (already untaken) or B (already refused).
		let mb2 = w.mailbox().unwrap();
		assert_eq!(mb2["waiting"].as_array().unwrap().len(), 1, "M0 still waits: {}", mb2);
		assert_eq!(op_state.lock().unwrap().leaf_data_calls, 1,
			"mailbox must not re-ask operator by id for already-untaken/refused leaves");
		assert!(mb2["refused"].as_array().unwrap().is_empty(),
			"mailbox must not repeat refusal entries on subsequent reads: {}", mb2);
		assert_eq!(w.store.refusals().unwrap().len(), refusals_after_1,
			"mailbox must not spam refusal log rows on subsequent reads");
	}

	/// Issue #976: on an operator without reads-by-id (`info.leaf_data` zero),
	/// while an earlier mailbox message pins the cursor, subsequent mailbox
	/// reads must NOT repeatedly reopen the catch-up gate or repeat refusals.
	#[test]
	fn mailbox_pinned_cursor_no_by_id_operator_reopens_catch_up_once() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap().x_only_public_key().0;
		let keeper_kp = Keypair::from_seckey_slice(&secp, &[8; 32]).unwrap();
		let keeper_pk = keeper_kp.x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (id_m0, rec_m0, _e0, tx_m0) = make_board_coin(genesis, op, asset, [0x59; 32], [0x69; 32], 50_000);
		let (id_a, rec_a, _entry_a, tx_a) = make_board_coin(genesis, op, asset, [0x5a; 32], [0x6a; 32], 100_000);
		let unacked_head = json!({"entry": 1, "hash": hex(&[0xaa; 32]), "acks": []});
		let acked_head = signed_head(genesis, op, &keeper_kp, 2, [0xbb; 32]);

		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_m0, tx_a]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [hex(&keeper_pk.serialize())], "required": 1},
				"signer_record": acked_head,
				"leaf_data": {"page": 0, "held": 0, "leaf_ids": 0, "epoch": ""},
			}),
			vec![
				json!({"cursor": "1", "kind": "coin", "leaf_id": id_m0, "record": rec_m0, "signer_record": unacked_head}),
				json!({"cursor": "2", "kind": "coin", "leaf_id": id_a, "record": rec_a, "signer_record": acked_head}),
			],
			200,
			json!({"leaves": []}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		w.store.set_meta("keepers", &json!({"keys": [hex(&keeper_pk.serialize())], "required": 1}).to_string()).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		assert!(!w.catch_up_due().unwrap());

		// Read 1 opens the catch-up gate once and logs the refusal once.
		let mb1 = w.mailbox().unwrap();
		assert_eq!(mb1["refused"].as_array().unwrap().len(), 1, "{}", mb1);
		assert!(w.catch_up_due().unwrap(), "first read on no-by-id operator opens catch-up gate");
		let refusals_after_1 = w.store.refusals().unwrap().len();

		// Catch-up runs (operator still hasn't served A yet) and closes the gate.
		w.catch_up().unwrap();
		assert!(!w.catch_up_due().unwrap(), "catch-up gate closed after catch-up ran");

		// Read 2 while M0 still pins cursor: must NOT reopen catch-up gate or
		// repeat the refusal log.
		let mb2 = w.mailbox().unwrap();
		assert!(!w.catch_up_due().unwrap(),
			"subsequent mailbox read on no-by-id operator must not reopen catch-up gate for already-tracked leaf");
		assert!(mb2["refused"].as_array().unwrap().is_empty(), "no duplicate refusal: {}", mb2);
		assert_eq!(w.store.refusals().unwrap().len(), refusals_after_1);
	}

	/// Issue #979: the wallet must locally refuse a second distinct leaf under
	/// an already-used owner key even when the operator serves it without
	/// enforcing `key_reused` — both within a single batch and across syncs —
	/// without breaking legitimate round-reorg replacement of a `lost` coin.
	#[test]
	fn single_use_owner_key_refused_within_batch_and_across_syncs() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let shared_nonce = [0x71; 32];
		// Two distinct valid on-chain leaves sharing the exact same owner key & nonce.
		let (id_1, _rec_1, entry_1, tx_1) = make_board_coin(genesis, op, asset, shared_nonce, [0x81; 32], 100_000);
		let (id_2, _rec_2, entry_2, tx_2) = make_board_coin(genesis, op, asset, shared_nonce, [0x82; 32], 200_000);
		assert_ne!(id_1, id_2);

		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_1, tx_2]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [], "asked": [entry_1.clone(), entry_2.clone()], "held": [], "next": "ep1:1.1"}),
		)));
		let server = mock_dynamic_operator(op_state.clone());

		// Case A: both leaves served in the same by-id batch.
		let mut w1 = test_wallet(&server, &node, genesis, op);
		*w1.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w1.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		let res = w1.take_from_other_stores(&[id_1.clone(), id_2.clone()]).unwrap().expect("by-id supported");
		assert_eq!(w1.store.coin(&id_1).unwrap().unwrap().state, "live", "first coin taken: {}", res);
		assert!(w1.store.coin(&id_2).unwrap().is_none(), "second coin under same owner key must not be stored");
		let not_taken = res["not_taken"].as_array().unwrap();
		assert_eq!(not_taken.len(), 1, "second coin must be explicitly refused in not_taken, not silently skipped: {}", res);
		assert_eq!(not_taken[0]["leaf_id"], id_2);
		assert!(not_taken[0]["why"].as_str().unwrap_or("").contains("a second coin for the single-use key"),
			"unexpected refusal reason: {}", not_taken[0]);
		assert!(!w1.catch_up_read().unwrap().untaken.contains_key(&id_2),
			"key-reuse refusal is permanent and must not enter untaken");
		assert!(!w1.catch_up_due().unwrap(), "key-reuse refusal must not reopen catch-up");

		// Case B: across syncs (coin 1 already held, coin 2 served later by id and in catch-up).
		{
			let mut st = op_state.lock().unwrap();
			st.leaf_data_body = json!({"leaves": [], "asked": [entry_2.clone()], "held": [], "next": "ep1:1.2"});
		}
		let res2 = w1.take_from_other_stores(std::slice::from_ref(&id_2)).unwrap().expect("by-id supported");
		assert!(w1.store.coin(&id_2).unwrap().is_none());
		assert_eq!(res2["not_taken"].as_array().unwrap().len(), 1,
			"second coin across syncs must be explicitly refused, not silently skipped: {}", res2);
		assert!(res2["not_taken"][0]["why"].as_str().unwrap_or("").contains("a second coin for the single-use key"),
			"unexpected refusal reason: {}", res2["not_taken"][0]);
		assert!(!w1.catch_up_read().unwrap().untaken.contains_key(&id_2),
			"second coin across syncs must not enter untaken");

		let info = json!({"keepers": {"keys": [], "required": 0}});
		let catch_res = w1.take_served(&info, std::slice::from_ref(&entry_2), &[], true, None).unwrap();
		assert!(w1.store.coin(&id_2).unwrap().is_none());
		assert_eq!(catch_res.not_recovered.len(), 1,
			"catch-up take_served must explicitly refuse second coin under used owner key: {:?}", catch_res.not_recovered);
		assert!(catch_res.not_recovered[0]["why"].as_str().unwrap_or("").contains("a second coin for the single-use key"));

		// Case C: legitimate replacement after coin 1 is marked `lost` and its
		// nonce reopened (`wait_on_nonce`), as after a round reorg.
		w1.store.set_coin_state(&id_1, "lost", "round lost").unwrap();
		w1.store.wait_on_nonce(&shared_nonce).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let mut trees = BTreeMap::new();
		let (state, coin) = w1.restore_coin(&entry_2, &mut trees, now).unwrap().expect("replacement restored");
		assert_eq!(state, "live");
		assert_eq!(coin.id.to_string(), id_2);
		assert_eq!(w1.store.coin(&id_2).unwrap().unwrap().state, "live");
	}

	/// Issues #975 & #976: prompt catch-up retries are strictly bounded
	/// (`UNTAKEN_FAST_RETRIES`) so an indefinitely unavailable leaf stops
	/// reopening catch-up and falls back to the 10-minute cadence.
	#[test]
	fn by_id_take_fast_retries_are_bounded() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let (id_a, rec_a, _entry_a, tx_a) = make_board_coin(genesis, op, asset, [0x73; 32], [0x83; 32], 150_000);
		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_a]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![json!({
				"cursor": "1",
				"kind": "coin",
				"leaf_id": id_a,
				"record": rec_a,
			})],
			200,
			json!({"leaves": [], "asked": [], "held": [], "next": "ep1:1.1"}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		w.mailbox().unwrap();
		assert!(w.catch_up_due().unwrap(), "newly untaken coin opens prompt retries");
		for i in 0..UNTAKEN_FAST_RETRIES {
			assert!(w.catch_up_due().unwrap(), "prompt retry {} should be due", i);
			w.catch_up().unwrap();
		}
		assert!(!w.catch_up_due().unwrap(),
			"after {} prompt retries, catch-up must fall back to the 10-minute cadence", UNTAKEN_FAST_RETRIES);
		assert!(w.catch_up_read().unwrap().untaken.contains_key(&id_a),
			"coin remains in untaken for normal 10-minute catch-ups");
	}

	/// Test fixture for a resting order (`order-3` leaf `order_0`), two
	/// sequential partial fills (`rest_1` spending `order_0`, `rest_2` spending
	/// `rest_1`), and a conflicting partial fill (`rest_evil` also spending
	/// `order_0`, NOT `rest_1`).
	struct OrderFillFixture {
		order_nonce: [u8; 32],
		round_txid: String,
		unlock_hash: [u8; 32],
		txs: Vec<elements::Transaction>,
		tree_json: Value,
		evil_tree_json: Value,
		order_0_id: String,
		order_0_entry: Value,
		evil_order_id: String,
		evil_order_entry: Value,
		taker_1_id: String,
		taker_1_nonce: [u8; 32],
		taker_1_bytes: Vec<u8>,
		taker_1_entry: Value,
		rest_1_id: String,
		rest_1_bytes: Vec<u8>,
		rest_1_entry: Value,
		rest_1_alt_id: String,
		rest_1_alt_entry: Value,
		rest_2_id: String,
		rest_2_bytes: Vec<u8>,
		rest_2_entry: Value,
		rest_evil_id: String,
		rest_evil_bytes: Vec<u8>,
		rest_evil_entry: Value,
	}

	fn make_order_and_fills(
		genesis: elements::BlockHash,
		op_kp: &Keypair,
		asset_x: AssetId,
		asset_y: AssetId,
		order_nonce: [u8; 32],
	) -> OrderFillFixture {
		use arca_covenant::encode::Encoding;
		use arca_covenant::order::{OrderLeafTerms, OrderTerms, SeqdexOrder, SeqdexVersion};
		use arca_covenant::spend::Pair;
		use arca_covenant::transfer::{FillCoin, FillLeaf, NewLeaf, OrderFill, TransferInput};
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use arca_covenant::ExplicitOutput;
		use elements::confidential;

		let secp = Secp256k1::new();
		let op = op_kp.x_only_public_key().0;
		let chain = arca_covenant::Chain::new(genesis);
		let now_u32 = 1_800_000_000u32;
		let now = MedianTime::from_consensus(now_u32).unwrap();
		let delay = RelativeTime::from_units(254).unwrap();
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let maker_kp = keys.leaf(&order_nonce).unwrap();
		let maker_pk = maker_kp.x_only_public_key().0;
		let credit_nonces = [[0x91u8; 32], [0x92u8; 32], [0x93u8; 32], [0x94u8; 32]];
		let credits = credit_nonces.map(|n| keys.leaf_xonly(&n).unwrap().serialize());
		let refund_pk = keys.leaf_xonly(&[0x95u8; 32]).unwrap();
		let refund_spk = elements::script::Builder::new().push_int(1).push_slice(&refund_pk.serialize()).into_script();
		let terms = OrderLeafTerms {
			landed: SeqdexOrder {
				terms: OrderTerms { asset_a: asset_x, asset_b: asset_y, rate_num: 2, rate_den: 1, min_lot: 1_000_000 },
				maker: arca_covenant::script::sha256(refund_spk.as_bytes()),
				expiry: now_u32 + 30 * 86_400,
				refund_key: refund_pk,
				version: SeqdexVersion::V2,
			},
			credits,
		};

		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x41; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x21; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(
			token,
			op,
			delay,
			vec![MedianTime::from_consensus(now_u32 + 29 * 86_400).unwrap()],
		).unwrap();
		let preimage = [0x44u8; 32];
		let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves = vec![
			LeafSpec {
				claim: None,
				template: Template::Order3,
				owner: maker_pk,
				value: 10_000_000,
				owner_nonce: order_nonce,
				operator_nonce: [0x31; 32],
				exit_delay: delay,
				unlock_hash,
				htlc: None,
				order: Some(terms),
				landing: None,
				channel: None,
			},
			LeafSpec {
				claim: None,
				template: Template::Vtxo1,
				owner: other_owner(32),
				value: 500_000,
				owner_nonce: [0x32; 32],
				operator_nonce: [0x33; 32],
				exit_delay: delay,
				unlock_hash: [0x34; 32],
				htlc: None,
				order: None,
				landing: None,
				channel: None,
			},
		];
		let tree = Tree::build(
			TreeParams {
				asset: asset_x,
				chain,
				schedule: schedule.clone(),
				burn: false,
				delegated_reclaim: false,
				radix: 4,
				reserve: ReserveRule::Fixed { node: 1000, entry: 1000 },
				min_leaf: 1000,
			},
			&leaves,
		).unwrap();
		let round_tx = elements::Transaction {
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
		let round_txid = round_tx.txid().to_string();
		let policy = arca_covenant::WalletPolicy::new(chain, op, now);
		let order_leaf_rec = tree.record(0);
		let order_valid_leaf = order_leaf_rec.validate(&round_tx, &policy, &maker_pk, &order_nonce).unwrap();
		let order_auths = super::super::round::NewValid::Tree(order_valid_leaf)
			.sign_auths(&maker_kp, auth_time(order_leaf_rec.schedule.expiries()[0].to_consensus_u32(), now).unwrap());
		let order_0_rec = CoinRecord::Leaf { record: order_leaf_rec, preimage, auths: order_auths };
		let order_0_valid = order_0_rec.validate(std::slice::from_ref(&round_tx), &policy, &maker_pk, &order_nonce).unwrap();
		let order_0_id = order_0_valid.id.to_string();
		let order_0_hex = hex(&order_0_rec.to_bytes().unwrap());
		let tree_json = json!({
			"round_txid": round_txid,
			"batch_vout": 0,
			"kind": "tree",
			"asset": asset_x.to_string(),
			"genesis_hash": genesis.to_string(),
			"schedule": hex(&schedule.encode()),
			"burn": false,
			"delegated_reclaim": false,
			"radix": 4,
			"reserve": {"fixed": {"node": "1000", "entry": "1000"}},
			"min_leaf": "1000",
			"leaves": leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": if i == 0 { "order-3" } else { "vtxo-1" },
					"owner": hex(&l.owner.serialize()),
					"value": l.value.to_string(),
					"owner_nonce": hex(&l.owner_nonce),
					"operator_nonce": hex(&l.operator_nonce),
					"exit_delay_units": l.exit_delay.units(),
					"unlock_hash": hex(&l.unlock_hash),
				});
				if let Some(o) = &l.order {
					v["order"] = arca_covenant::record_json::order_terms_json(o);
				}
				if i == 0 {
					v["preimage"] = json!(hex(&preimage));
				}
				v
			}).collect::<Vec<_>>(),
		});
		let order_0_entry = json!({
			"leaf_id": order_0_id,
			"kind": "batch",
			"owner": hex(&maker_pk.serialize()),
			"owner_nonce": hex(&order_nonce),
			"record": order_0_hex,
			"batch": {"round_txid": round_txid, "batch_vout": 0, "leaf_index": 0},
			"bases": [{"txid": round_txid}],
		});

		let make_taker_board = |tag: u8| -> (Keypair, CoinRecord, ValidCoin, elements::Transaction, Value) {
			let bnonce = [tag.wrapping_add(10); 32];
			let kp = keys.leaf(&bnonce).unwrap();
			let pk = kp.x_only_public_key().0;
			let board = arca_covenant::BoardRecord {
				template: Template::Board1,
				owner: pk,
				owner_nonce: bnonce,
				operator_nonce: [tag.wrapping_add(20); 32],
				exit_delay: delay,
				asset: asset_y,
				value: 30_000_000,
				chain,
				operator: op,
				landing: None,
			};
			let tx = elements::Transaction {
				version: 2,
				lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xac; 32]), 0), ..Default::default() }],
				output: vec![board.output().txout()],
			};
			let rec = CoinRecord::Board(board);
			let valid = rec.validate(std::slice::from_ref(&tx), &policy, &pk, &bnonce).unwrap();
			let entry = json!({
				"leaf_id": valid.id.to_string(),
				"kind": "board",
				"owner": hex(&pk.serialize()),
				"owner_nonce": hex(&bnonce),
				"record": hex(&rec.to_bytes().unwrap()),
				"board": {"txid": tx.txid().to_string()},
				"bases": [{"txid": tx.txid().to_string()}],
			});
			(kp, rec, valid, tx, entry)
		};

		let build_rest = |pred_rec: &CoinRecord, pred_valid: &ValidCoin, tag: u8, filled: u64, rounds: &[elements::Transaction]| {
			let (tkp, trec, tvalid, ttx, tentry) = make_taker_board(tag);
			let op_pol = pred_valid.leaf.order_policy().unwrap();
			let plan = op_pol.plan(pred_valid.value, filled).unwrap();
			let price = plan.credit.value;
			let t_out_leaf = NewLeaf { lock_landing: None,
				lock: None,
				owner: tkp.x_only_public_key().0,
				owner_nonce: [tag.wrapping_add(30); 32],
				creator_nonce: [tag.wrapping_add(40); 32],
				exit_delay: delay,
				htlc: None,
				landing: None,
				v2: false,
			};
			let t_chg_leaf = NewLeaf { lock_landing: None,
				lock: None,
				owner: tkp.x_only_public_key().0,
				owner_nonce: [tag.wrapping_add(50); 32],
				creator_nonce: [tag.wrapping_add(60); 32],
				exit_delay: delay,
				htlc: None,
				landing: None,
				v2: false,
			};
			let outputs = vec![
				plan.credit.clone(),
				plan.rest.clone().expect("partial fill"),
				ExplicitOutput::new(asset_x, filled, t_out_leaf.policy(op, chain).script_pubkey()),
				ExplicitOutput::new(asset_y, tvalid.value - price - 2_000, t_chg_leaf.policy(op, chain).script_pubkey()),
			];
			let txouts: Vec<_> = outputs.iter().map(|o| o.txout()).collect();
			let digest = op_pol.fill_digest(pred_valid.value, &txouts).unwrap();
			let cp = tvalid.checkpoint();
			let cp_out = ExplicitOutput::new(tvalid.asset, tvalid.value, cp.script_pubkey());
			let m_cp = tvalid.leaf.collab_message(tvalid.asset, tvalid.value, std::slice::from_ref(&cp_out)).unwrap();
			let m_f = cp.collab_message(tvalid.asset, tvalid.value, &outputs).unwrap();
			let fill = OrderFill {
				order: pred_rec.clone(),
				signature: super::super::wallet::sign(op_kp, &digest),
				partial: true,
				inputs: vec![TransferInput {
					lock: None,
					exit: false,
					coin: trec,
					checkpoint_value: tvalid.value,
					checkpoint: Pair {
						operator: super::super::wallet::sign(op_kp, &m_cp.digest),
						owner: super::super::wallet::sign(&tkp, &m_cp.digest),
					},
					reassignment: Pair {
						operator: super::super::wallet::sign(op_kp, &m_f.digest),
						owner: super::super::wallet::sign(&tkp, &m_f.digest),
					},
				}],
				outputs,
			};
			let rest_rec = CoinRecord::Fill(Box::new(FillCoin {
				fill,
				index: 1,
				leaf: FillLeaf::Rest { owner_nonce: order_nonce },
			}));
			let mut all_rounds = rounds.to_vec();
			all_rounds.push(ttx.clone());
			let rest_valid = rest_rec.validate(&all_rounds, &policy, &maker_pk, &order_nonce).unwrap();
			let rest_id = rest_valid.id.to_string();
			let rest_bytes = rest_rec.to_bytes().unwrap();
			let bases: Vec<Value> = all_rounds.iter().map(|tx| json!({"txid": tx.txid().to_string()})).collect();
			let entry = json!({
				"leaf_id": rest_id,
				"kind": "fill",
				"owner": hex(&maker_pk.serialize()),
				"owner_nonce": hex(&order_nonce),
				"record": hex(&rest_bytes),
				"bases": bases,
			});
			(rest_rec, rest_valid, rest_id, rest_bytes, entry, ttx, tvalid.id.to_string(), tentry)
		};

		// Build a second `order-3` leaf (`order_0_evil`) under the SAME owner key
		// and `order_nonce` (as a rogue operator without `key_reused` could issue),
		// with a distinct `operator_nonce` (and thus distinct salt), and partially
		// fill it into `rest_evil`: valid `FillLeaf::Rest` with a fresh salt that
		// does NOT spend `order_0` or `rest_1`.
		let evil_issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x49; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x29; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let evil_token = evil_issuance_in.issuance_ids().0;
		let evil_schedule = arca_covenant::ClockSchedule::new(
			evil_token,
			op,
			delay,
			vec![MedianTime::from_consensus(now_u32 + 29 * 86_400).unwrap()],
		).unwrap();
		let evil_preimage = [0x45u8; 32];
		let evil_unlock_hash = sha256::Hash::hash(&evil_preimage).to_byte_array();
		let evil_leaves = vec![
			LeafSpec {
				claim: None,
				template: Template::Order3,
				owner: maker_pk,
				value: 10_000_000,
				owner_nonce: order_nonce,
				operator_nonce: [0x39; 32],
				exit_delay: delay,
				unlock_hash: evil_unlock_hash,
				htlc: None,
				order: Some(terms),
				landing: None,
				channel: None,
			},
			LeafSpec {
				claim: None,
				template: Template::Vtxo1,
				owner: other_owner(33),
				value: 500_000,
				owner_nonce: [0x3a; 32],
				operator_nonce: [0x3b; 32],
				exit_delay: delay,
				unlock_hash: [0x3c; 32],
				htlc: None,
				order: None,
				landing: None,
				channel: None,
			},
		];
		let evil_tree = Tree::build(
			TreeParams {
				asset: asset_x,
				chain,
				schedule: evil_schedule.clone(),
				burn: false,
				delegated_reclaim: false,
				radix: 4,
				reserve: ReserveRule::Fixed { node: 1000, entry: 1000 },
				min_leaf: 1000,
			},
			&evil_leaves,
		).unwrap();
		let evil_round_tx = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![evil_issuance_in],
			output: vec![
				evil_tree.batch_output().txout(),
				elements::TxOut {
					asset: confidential::Asset::Explicit(evil_token),
					value: confidential::Value::Explicit(1),
					nonce: confidential::Nonce::Null,
					script_pubkey: evil_schedule.clock0_script_pubkey(),
					witness: Default::default(),
				},
			],
		};
		let evil_order_leaf_rec = evil_tree.record(0);
		let evil_order_valid_leaf = evil_order_leaf_rec.validate(&evil_round_tx, &policy, &maker_pk, &order_nonce).unwrap();
		let evil_order_auths = super::super::round::NewValid::Tree(evil_order_valid_leaf)
			.sign_auths(&maker_kp, auth_time(evil_order_leaf_rec.schedule.expiries()[0].to_consensus_u32(), now).unwrap());
		let evil_order_rec = CoinRecord::Leaf { record: evil_order_leaf_rec, preimage: evil_preimage, auths: evil_order_auths };
		let evil_order_valid = evil_order_rec.validate(std::slice::from_ref(&evil_round_tx), &policy, &maker_pk, &order_nonce).unwrap();
		let evil_order_id = evil_order_valid.id.to_string();
		let evil_round_txid = evil_round_tx.txid().to_string();
		let evil_tree_json = json!({
			"round_txid": evil_round_txid,
			"batch_vout": 0,
			"kind": "tree",
			"asset": asset_x.to_string(),
			"genesis_hash": genesis.to_string(),
			"schedule": hex(&evil_schedule.encode()),
			"burn": false,
			"delegated_reclaim": false,
			"radix": 4,
			"reserve": {"fixed": {"node": "1000", "entry": "1000"}},
			"min_leaf": "1000",
			"leaves": evil_leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": if i == 0 { "order-3" } else { "vtxo-1" },
					"owner": hex(&l.owner.serialize()),
					"value": l.value.to_string(),
					"owner_nonce": hex(&l.owner_nonce),
					"operator_nonce": hex(&l.operator_nonce),
					"exit_delay_units": l.exit_delay.units(),
					"unlock_hash": hex(&l.unlock_hash),
				});
				if let Some(o) = &l.order {
					v["order"] = arca_covenant::record_json::order_terms_json(o);
				}
				if i == 0 {
					v["preimage"] = json!(hex(&evil_preimage));
				}
				v
			}).collect::<Vec<_>>(),
		});
		let evil_order_entry = json!({
			"leaf_id": evil_order_id,
			"kind": "batch",
			"owner": hex(&maker_pk.serialize()),
			"owner_nonce": hex(&order_nonce),
			"record": hex(&evil_order_rec.to_bytes().unwrap()),
			"batch": {"round_txid": evil_round_txid, "batch_vout": 0, "leaf_index": 0},
			"bases": [{"txid": evil_round_txid}],
		});

		let (rest_1_rec, rest_1_valid, rest_1_id, rest_1_bytes, rest_1_entry, tx_t1, taker_1_id, taker_1_entry) =
			build_rest(&order_0_rec, &order_0_valid, 0x51, 4_000_000, std::slice::from_ref(&round_tx));
		let taker_1_nonce = unhex32(taker_1_entry["owner_nonce"].as_str().unwrap()).unwrap();
		let taker_1_bytes = unhex(taker_1_entry["record"].as_str().unwrap()).unwrap();
		let (_rest_1_alt_rec, _rest_1_alt_valid, rest_1_alt_id, _rest_1_alt_bytes, rest_1_alt_entry, tx_t1_alt, _, _) =
			build_rest(&order_0_rec, &order_0_valid, 0x55, 3_500_000, std::slice::from_ref(&round_tx));
		let (_rest_2_rec, _rest_2_valid, rest_2_id, rest_2_bytes, rest_2_entry, tx_t2, _, _) =
			build_rest(&rest_1_rec, &rest_1_valid, 0x61, 3_000_000, &[round_tx.clone(), tx_t1.clone()]);
		let (_rest_evil_rec, _rest_evil_valid, rest_evil_id, rest_evil_bytes, rest_evil_entry, tx_evil, _, _) =
			build_rest(&evil_order_rec, &evil_order_valid, 0x71, 2_000_000, std::slice::from_ref(&evil_round_tx));

		OrderFillFixture {
			order_nonce,
			round_txid,
			unlock_hash,
			txs: vec![round_tx, evil_round_tx, tx_t1, tx_t1_alt, tx_t2, tx_evil],
			tree_json,
			evil_tree_json,
			order_0_id,
			order_0_entry,
			evil_order_id,
			evil_order_entry,
			taker_1_id,
			taker_1_nonce,
			taker_1_bytes,
			taker_1_entry,
			rest_1_id,
			rest_1_bytes,
			rest_1_entry,
			rest_1_alt_id,
			rest_1_alt_entry,
			rest_2_id,
			rest_2_bytes,
			rest_2_entry,
			rest_evil_id,
			rest_evil_bytes,
			rest_evil_entry,
		}
	}

	/// Multi-device resting order: Store B restores initial order / `FillLeaf::Rest`
	/// with `purpose = "restored"` and then receives subsequent post-fill
	/// `FillLeaf::Rest` remainders both across syncs and within a single
	/// `take_served` batch (and via mailbox `accept_coin_as`). Store B must
	/// accept each remainder, retarget the nonce, and mark each predecessor spent.
	#[test]
	fn resting_order_rest_accepted_across_devices_and_within_batch() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x42; 32]);

		let txs = std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone()));
		let node = mock_dynamic_node(txs, asset_x);
		let mut st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [], "asked": [], "held": [], "next": "ep1:1.1"}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(st));
		let server = mock_dynamic_operator(op_state.clone());
		let info = json!({"keepers": {"keys": [], "required": 0}});

		// Subcase A: Store B restores order_0 (`purpose = "restored"`), then
		// receives rest_1 and rest_2 across separate syncs.
		let mut wb = test_wallet(&server, &node, genesis, op);
		*wb.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let t0 = wb.take_served(&info, std::slice::from_ref(&fx.order_0_entry), &[], true, None).unwrap();
		assert_eq!(t0.restored.len(), 1, "order_0 restored: {:?}", t0.not_recovered);
		assert_eq!(wb.store.nonce(&fx.order_nonce).unwrap().unwrap().purpose, "restored");
		assert_eq!(wb.store.coin(&fx.order_0_id).unwrap().unwrap().state, "live");

		let t1 = wb.take_served(&info, std::slice::from_ref(&fx.rest_1_entry), &[], true, None).unwrap();
		assert_eq!(t1.restored.len(), 1, "Store B must accept post-fill rest_1 across syncs: {:?}", t1.not_recovered);
		assert_eq!(wb.store.coin(&fx.rest_1_id).unwrap().unwrap().state, "live");
		assert_eq!(wb.store.coin(&fx.order_0_id).unwrap().unwrap().state, "spent", "predecessor order_0 marked spent");
		assert_eq!(wb.store.nonce(&fx.order_nonce).unwrap().unwrap().leaf_id.as_deref(), Some(fx.rest_1_id.as_str()));

		let t2 = wb.take_served(&info, std::slice::from_ref(&fx.rest_2_entry), &[], true, None).unwrap();
		assert_eq!(t2.restored.len(), 1, "Store B must accept second post-fill rest_2 across syncs: {:?}", t2.not_recovered);
		assert_eq!(wb.store.coin(&fx.rest_2_id).unwrap().unwrap().state, "live");
		assert_eq!(wb.store.coin(&fx.rest_1_id).unwrap().unwrap().state, "spent", "predecessor rest_1 marked spent");
		assert_eq!(wb.store.nonce(&fx.order_nonce).unwrap().unwrap().leaf_id.as_deref(), Some(fx.rest_2_id.as_str()));

		// Subcase B: Store B2 receives order_0, rest_1, and rest_2 in the SAME
		// `take_served` batch.
		let mut wb2 = test_wallet(&server, &node, genesis, op);
		*wb2.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let tb = wb2.take_served(
			&info,
			&[fx.order_0_entry.clone(), fx.rest_1_entry.clone(), fx.rest_2_entry.clone()],
			&[],
			true,
			None,
		).unwrap();
		assert_eq!(tb.restored.len(), 3, "same-batch resting order progression must accept all remainders: {:?}", tb.not_recovered);
		assert!(tb.not_recovered.is_empty(), "no spurious refusals: {:?}", tb.not_recovered);
		assert_eq!(wb2.store.coin(&fx.order_0_id).unwrap().unwrap().state, "spent");
		assert_eq!(wb2.store.coin(&fx.rest_1_id).unwrap().unwrap().state, "spent");
		assert_eq!(wb2.store.coin(&fx.rest_2_id).unwrap().unwrap().state, "live");
		assert_eq!(wb2.store.nonce(&fx.order_nonce).unwrap().unwrap().leaf_id.as_deref(), Some(fx.rest_2_id.as_str()));

		// Subcase C: Store B3 restores rest_1 (`purpose = "restored"`), then
		// accepts rest_2 directly through `accept_coin_as` (mailbox path).
		let mut wb3 = test_wallet(&server, &node, genesis, op);
		*wb3.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let tr = wb3.take_served(&info, std::slice::from_ref(&fx.rest_1_entry), &[], true, None).unwrap();
		assert_eq!(tr.restored.len(), 1, "rest_1 restored: {:?}", tr.not_recovered);
		let acc = wb3.accept_coin(&fx.rest_2_bytes, &fx.rest_2_id, "mailbox").unwrap();
		assert_eq!(acc["leaf_id"], fx.rest_2_id);
		assert_eq!(wb3.store.coin(&fx.rest_2_id).unwrap().unwrap().state, "live");
		assert_eq!(wb3.store.coin(&fx.rest_1_id).unwrap().unwrap().state, "spent");
		assert_eq!(wb3.store.nonce(&fx.order_nonce).unwrap().unwrap().leaf_id.as_deref(), Some(fx.rest_2_id.as_str()));
	}

	/// Rogue operator double-rest: an operator serves a second `FillLeaf::Rest`
	/// under the order nonce whose fill origin does NOT spend the existing live
	/// order leaf. Must be refused locally on both Store A (`purpose = "resting order"`)
	/// and Store B (`purpose = "restored"`) so two live coins never coexist under one key.
	#[test]
	fn rogue_operator_double_rest_without_predecessor_spend_refused() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x43; 32]);

		let txs = std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone()));
		let node = mock_dynamic_node(txs, asset_x);
		let mut st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [], "asked": [], "held": [], "next": "ep1:1.1"}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(st));
		let server = mock_dynamic_operator(op_state);
		let info = json!({"keepers": {"keys": [], "required": 0}});

		// Store A: local nonce has `purpose = "resting order"`, holds `rest_1` live.
		let mut wa = test_wallet(&server, &node, genesis, op);
		*wa.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let owner_pk = wa.keys.leaf_xonly(&fx.order_nonce).unwrap();
		wa.store.put_nonce(&fx.order_nonce, &owner_pk.serialize(), "resting order").unwrap();
		wa.accept_coin(&fx.rest_1_bytes, &fx.rest_1_id, "mailbox").unwrap();
		assert_eq!(wa.store.coin(&fx.rest_1_id).unwrap().unwrap().state, "live");

		// Rogue operator serves conflicting `rest_evil` (spends order_0, NOT live rest_1):
		// refused via `accept_coin` AND via `take_served`.
		let err = wa.accept_coin(&fx.rest_evil_bytes, &fx.rest_evil_id, "mailbox").unwrap_err();
		assert!(err.to_string().contains("a second coin for the single-use key"), "unexpected error: {}", err);
		assert!(wa.store.coin(&fx.rest_evil_id).unwrap().is_none(), "conflicting rest_evil must never be stored");
		assert_eq!(wa.store.coin(&fx.rest_1_id).unwrap().unwrap().state, "live");

		let ts = wa.take_served(&info, std::slice::from_ref(&fx.rest_evil_entry), &[], true, None).unwrap();
		assert!(ts.restored.is_empty());
		assert_eq!(ts.not_recovered.len(), 1);
		assert!(ts.not_recovered[0]["why"].as_str().unwrap_or("").contains("a second coin for the single-use key"),
			"unexpected refusal: {:?}", ts.not_recovered);
		assert!(wa.store.coin(&fx.rest_evil_id).unwrap().is_none());

		// Store B: restored `rest_1` (`purpose = "restored"`), also refuses `rest_evil`.
		let mut wb = test_wallet(&server, &node, genesis, op);
		*wb.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let t1 = wb.take_served(&info, std::slice::from_ref(&fx.rest_1_entry), &[], true, None).unwrap();
		assert_eq!(t1.restored.len(), 1);
		let t_evil = wb.take_served(&info, std::slice::from_ref(&fx.rest_evil_entry), &[], true, None).unwrap();
		assert!(t_evil.restored.is_empty());
		assert!(wb.store.coin(&fx.rest_evil_id).unwrap().is_none());
		assert_eq!(wb.store.coin(&fx.rest_1_id).unwrap().unwrap().state, "live");
	}

	/// A by-id batch containing 1 honest payment and 1 entry carrying a foreign
	/// keeper acknowledgement must take the honest payment and ONLY refuse the
	/// poisoned entry — never condemning innocent batch ids into `refused`.
	#[test]
	fn foreign_keeper_ack_poisoned_entry_does_not_condemn_honest_batch_peer() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap().x_only_public_key().0;
		let keeper_kp = Keypair::from_seckey_slice(&secp, &[8; 32]).unwrap();
		let keeper_pk = keeper_kp.x_only_public_key().0;
		let foreign_kp = Keypair::from_seckey_slice(&secp, &[19; 32]).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (id_honest, _rec_h, mut entry_honest, tx_h) = make_board_coin(genesis, op, asset, [0x45; 32], [0x55; 32], 110_000);
		let (id_poison, _rec_p, mut entry_poison, tx_p) = make_board_coin(genesis, op, asset, [0x46; 32], [0x56; 32], 120_000);
		let acked_head = signed_head(genesis, op, &keeper_kp, 2, [0xbb; 32]);
		let foreign_head = signed_head(genesis, op, &foreign_kp, 3, [0xcc; 32]);
		entry_honest["made_by"] = json!({"signer_record": acked_head});
		entry_poison["made_by"] = json!({"signer_record": foreign_head});

		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_h, tx_p]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [hex(&keeper_pk.serialize())], "required": 1},
				"signer_record": acked_head,
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [], "asked": [entry_honest, entry_poison], "held": [], "next": "ep1:1.1"}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		w.store.set_meta("keepers", &json!({"keys": [hex(&keeper_pk.serialize())], "required": 1}).to_string()).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		let res = w.take_from_other_stores(&[id_honest.clone(), id_poison.clone()]).unwrap().expect("by-id supported");
		assert_eq!(w.store.coin(&id_honest).unwrap().expect("honest peer must be taken").state, "live", "{}", res);
		assert!(w.store.coin(&id_poison).unwrap().is_none(), "poisoned entry must be refused");
		let read = w.catch_up_read().unwrap();
		assert!(!read.refused.contains_key(&id_honest), "honest peer must NOT be in refused");
		assert!(read.refused.contains_key(&id_poison), "only poisoned entry recorded in refused");
		assert!(!read.untaken.contains_key(&id_poison), "poisoned entry must not enter untaken");
	}

	/// Record-less batch stubs (`Ok(None)`) and 256+ low-priority catch-up
	/// untaken ids must NOT fill `untaken` or evict an active mailbox by-id
	/// `fast_retry` coin, and `fast_retry` must never persist orphaned ids.
	#[test]
	fn untaken_capacity_and_batch_stubs_do_not_evict_fast_retry() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (id_honest, rec_honest, _entry_h, tx_h) = make_board_coin(genesis, op, asset, [0x47; 32], [0x57; 32], 150_000);
		// Build 260 record-less batch stubs (`kind: "batch", record: ""`).
		let stubs: Vec<Value> = (0..(UNTAKEN_MAX + 4)).map(|i| {
			let mut b = [0u8; 32];
			b[0..2].copy_from_slice(&(i as u16).to_be_bytes());
			json!({"leaf_id": hex(&b), "kind": "batch", "record": ""})
		}).collect();
		// Build 260 distinct low-priority passing-miss entries (missing base on node).
		let mut passing_entries = Vec::with_capacity(UNTAKEN_MAX + 4);
		for i in 0..(UNTAKEN_MAX + 4) {
			let mut n = [0x80u8; 32];
			n[0..2].copy_from_slice(&(i as u16).to_be_bytes());
			let mut on = [0x90u8; 32];
			on[0..2].copy_from_slice(&(i as u16).to_be_bytes());
			let (_id, _rec, entry, _tx) = make_board_coin(genesis, op, asset, n, on, 10_000 + i as u64);
			passing_entries.push(entry);
		}

		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_h]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 500, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![json!({"cursor": "1", "kind": "coin", "leaf_id": id_honest, "record": rec_honest})],
			200,
			json!({"leaves": [], "asked": [], "held": [], "next": "ep1:1.1"}),
		)));
		let server = mock_dynamic_operator(op_state.clone());
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		// Record active mailbox by-id `fast_retry` coin `id_honest`.
		w.mailbox().unwrap();
		assert!(w.catch_up_read().unwrap().untaken.contains_key(&id_honest));
		assert_eq!(w.catch_up_read().unwrap().fast_retry.get(&id_honest).copied(), Some(UNTAKEN_FAST_RETRIES));

		// Subcase A: catch-up receives 260 unowned record-less batch stubs PLUS
		// 1 mnemonic-owned record-less batch stub (an un-released round leaf
		// made by another store of the same phrase). Unowned stubs must NOT
		// enter `untaken` or evict `id_honest`; the owned stub IS queued with
		// low priority (`fast = false`, no `fast_retry`) so a later catch-up
		// asks for it by id once its round is final.
		let owned_stub_nonce = [0x49u8; 32];
		let owned_stub_owner = w.keys.leaf_xonly(&owned_stub_nonce).unwrap();
		let owned_stub_id = hex(&[0x4au8; 32]);
		let mut mixed_stubs = stubs;
		mixed_stubs.push(json!({
			"leaf_id": owned_stub_id,
			"kind": "batch",
			"record": "",
			"owner": hex(&owned_stub_owner.serialize()),
			"owner_nonce": hex(&owned_stub_nonce),
		}));
		{
			let mut st = op_state.lock().unwrap();
			st.leaf_data_body = json!({"leaves": mixed_stubs, "asked": [], "held": [], "next": "ep1:1.2"});
		}
		w.catch_up().unwrap();
		let r1 = w.catch_up_read().unwrap();
		assert_eq!(r1.untaken.len(), 2, "only id_honest and the owned batch stub should be in untaken: len={}", r1.untaken.len());
		assert!(r1.untaken.contains_key(&id_honest));
		assert!(r1.fast_retry.get(&id_honest).copied().unwrap_or(0) > 0);
		assert!(r1.untaken.contains_key(&owned_stub_id), "owned un-released batch stub must be queued in untaken for by-id retry");
		assert!(!r1.fast_retry.contains_key(&owned_stub_id), "owned batch stub must use low-priority untaken without fast_retry");

		// Subcase B: catch-up receives 260 low-priority passing-miss entries ->
		// MUST NOT evict active `fast_retry` coin `id_honest`, and no orphaned
		// keys may remain in `fast_retry`.
		{
			let mut st = op_state.lock().unwrap();
			st.leaf_data_body = json!({"leaves": passing_entries, "asked": [], "held": [], "next": "ep1:1.3"});
		}
		w.catch_up().unwrap();
		let r2 = w.catch_up_read().unwrap();
		assert!(r2.untaken.len() <= UNTAKEN_MAX);
		assert!(r2.untaken.contains_key(&id_honest), "low-priority catch-up misses must not evict active fast_retry id");
		assert!(r2.fast_retry.get(&id_honest).copied().unwrap_or(0) > 0, "honest id must keep remaining fast_retry");
		assert!(r2.fast_retry.keys().all(|k| r2.untaken.contains_key(k)), "fast_retry must never hold orphaned ids");
	}

	/// `wait_on_nonce` replacements (e.g., `follow_lost_participations`) must be
	/// allowed when every existing coin under the key is non-spendable (`given`,
	/// `forfeited`, `spent`, `exited`, `lost`), while a second `live` coin under
	/// the same key must still be refused.
	#[test]
	fn wait_on_nonce_allows_non_spendable_replacement_and_blocks_live() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let shared_nonce = [0x48; 32];
		let (id_1, _r1, entry_1, tx_1) = make_board_coin(genesis, op, asset, shared_nonce, [0x11; 32], 100_000);
		let (id_2, _r2, entry_2, tx_2) = make_board_coin(genesis, op, asset, shared_nonce, [0x12; 32], 101_000);
		let (id_3, _r3, entry_3, tx_3) = make_board_coin(genesis, op, asset, shared_nonce, [0x13; 32], 102_000);
		let (id_4, _r4, entry_4, tx_4) = make_board_coin(genesis, op, asset, shared_nonce, [0x14; 32], 103_000);
		let (id_5, _r5, entry_5, tx_5) = make_board_coin(genesis, op, asset, shared_nonce, [0x15; 32], 104_000);
		let (id_6, _r6, entry_6, tx_6) = make_board_coin(genesis, op, asset, shared_nonce, [0x16; 32], 105_000);

		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_1, tx_2, tx_3, tx_4, tx_5.clone(), tx_6]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![],
			200,
			json!({}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let mut trees = BTreeMap::new();

		// Initial coin 1 taken.
		w.restore_coin(&entry_1, &mut trees, now).unwrap().expect("coin 1");
		assert_eq!(w.store.coin(&id_1).unwrap().unwrap().state, "live");

		// Each non-spendable state (`given`, `forfeited`, `spent`, `exited`) +
		// `wait_on_nonce` allows replacement cleanly; superseded `given` and
		// `forfeited` predecessors must be atomically marked `lost` so void/exit
		// can never revive a second live coin under the same key.
		for (prev_id, prev_state, next_entry, next_id, expect_after) in [
			(&id_1, "given", &entry_2, &id_2, "lost"),
			(&id_2, "forfeited", &entry_3, &id_3, "lost"),
			(&id_3, "spent", &entry_4, &id_4, "spent"),
			(&id_4, "exited", &entry_5, &id_5, "exited"),
		] {
			w.store.set_coin_state(prev_id, prev_state, "non-spendable").unwrap();
			w.store.wait_on_nonce(&shared_nonce).unwrap();
			let (st, coin) = w.restore_coin(next_entry, &mut trees, now)
				.unwrap_or_else(|e| panic!("replacement after {} + wait_on_nonce must succeed: {}", prev_state, e))
				.expect("replacement restored");
			assert_eq!(st, "live");
			assert_eq!(coin.id.to_string(), *next_id);
			assert_eq!(w.store.coin(prev_id).unwrap().unwrap().state, expect_after,
				"superseded {} coin must become {} atomically when replacement lands", prev_state, expect_after);
		}

		// Also verify `accept_coin` (mailbox path) atomically marks a superseded
		// `given`/`forfeited` predecessor `lost` under a reopened nonce.
		let (id_7, rec_7, _entry_7, tx_7) = make_board_coin(genesis, op, asset, shared_nonce, [0x17; 32], 106_000);
		{
			let mut w2 = test_wallet(&server, &mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![tx_5.clone(), tx_7])), asset), genesis, op);
			*w2.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
			let mut trees2 = BTreeMap::new();
			w2.restore_coin(&entry_5, &mut trees2, now).unwrap().expect("coin 5");
			w2.store.set_coin_state(&id_5, "given", "participation").unwrap();
			w2.store.wait_on_nonce(&shared_nonce).unwrap();
			let acc = w2.accept_coin(&unhex(&rec_7).unwrap(), &id_7, "mailbox").unwrap();
			assert_eq!(acc["leaf_id"], id_7);
			assert_eq!(w2.store.coin(&id_7).unwrap().unwrap().state, "live");
			assert_eq!(w2.store.coin(&id_5).unwrap().unwrap().state, "lost",
				"accept_coin must atomically mark superseded given coin lost");
		}

		// With `id_5` still in any spendable state (`live`, `pending`, `lock_in`),
		// even if `wait_on_nonce` is called, a second coin `id_6` under the same
		// key MUST still be refused.
		for spendable in ["live", "pending", super::super::lock::LOCK_IN] {
			w.store.set_coin_state(&id_5, spendable, "spendable").unwrap();
			w.store.wait_on_nonce(&shared_nonce).unwrap();
			let err = w.restore_coin(&entry_6, &mut trees, now).unwrap_err();
			assert!(err.contains("a second coin for the single-use key"),
				"spendable state {} must still block replacement: {}", spendable, err);
			assert!(w.store.coin(&id_6).unwrap().is_none());
		}
	}

	#[test]
	fn catch_up_retries_pending_leaves_at_the_next_sync() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let (id, _, entry, tx) = make_board_coin(genesis, op, asset, [0xda; 32], [0xdb; 32], 144_000);
		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![tx])), asset);
		let mut st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [entry], "next": "ep1:2.1", "pending": 0}),
		);
		st.leaf_data_queue.push_back((200, json!({"leaves": []})));
		st.leaf_data_queue.push_back((200, json!({"leaves": [], "pending": 0})));
		st.leaf_data_queue.push_back((200, json!({"leaves": [], "next": "ep1:1.0", "pending": 3})));
		st.leaf_data_queue.push_back((200, json!({"leaves": [], "pending": 2})));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let initial = CatchUpRead { whole_at: Some(unix_now() - 60), since: Some("ep1:1.0".into()), ..Default::default() };
		w.keep_catch_up_read(&initial).unwrap();

		for page in ["missing pending", "explicit zero"] {
			w.store.delete_meta(CAUGHT_UP).unwrap();
			let out = w.catch_up().unwrap();
			assert!(out["note"].is_null(), "{page}");
			assert!(!w.catch_up_due().unwrap(), "{page}");
		}

		// Even when an earlier condition already populated read_note (e.g. a
		// non-advancing cursor), pending > 0 must still withhold CAUGHT_UP.
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		let (out, served) = w.catch_up_within(None).unwrap();
		assert!(served.is_empty());
		assert!(out["note"].as_str().unwrap().contains("not past the one asked"));
		assert!(w.store.meta(CAUGHT_UP).unwrap().is_none());
		assert!(w.catch_up_due().unwrap());

		let (out, served) = w.catch_up_within(None).unwrap();
		assert!(served.is_empty());
		assert_eq!(out["pages"], 1);
		assert!(out["more"].is_null());
		assert!(out["note"].as_str().unwrap().contains("2 pending"));
		let read = w.catch_up_read().unwrap();
		assert_eq!(read.since, initial.since);
		assert_eq!(read.whole_at, initial.whole_at);
		assert!(read.pass.is_none());
		assert!(w.store.meta(CAUGHT_UP).unwrap().is_none());
		assert!(w.catch_up_due().unwrap());

		let out = w.catch_up().unwrap();
		assert!(out["note"].is_null());
		assert_eq!(w.store.coin(&id).unwrap().unwrap().state, "live");
		assert_eq!(w.catch_up_read().unwrap().since.as_deref(), Some("ep1:2.1"));
		assert!(!w.catch_up_due().unwrap());
	}

	/// An interrupted multi-page catch-up (where `leaf_data_since` errors on a
	/// later page) must preserve `read.pass` and `pass.since`, restore the
	/// failed chunk's ids, and decrement `fast_retry` ONLY for the failed
	/// chunk's ids (not unexamined ids).
	#[test]
	fn failed_leaf_data_since_page_preserves_pass_since_and_unexamined_fast_retry() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let (id_1, _, _, tx_1) = make_board_coin(genesis, op, asset, [0x49; 32], [0x59; 32], 100_000);
		let (id_2, _, _, tx_2) = make_board_coin(genesis, op, asset, [0x4a; 32], [0x5a; 32], 100_001);
		let (id_3, _, _, tx_3) = make_board_coin(genesis, op, asset, [0x4b; 32], [0x5b; 32], 100_002);
		let mut sorted_ids = vec![id_1, id_2, id_3];
		sorted_ids.sort();
		let (first_id, second_id, third_id) = (sorted_ids[0].clone(), sorted_ids[1].clone(), sorted_ids[2].clone());

		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_1, tx_2, tx_3]));
		let node = mock_dynamic_node(txs, asset);
		let mut st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 10, "held": 50, "leaf_ids": 1, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [], "asked": [], "held": [], "next": "ep1:1.9"}),
		);
		// Page 1 succeeds and advances `pass.since` to `"ep1:1.10"`; Page 2 fails.
		st.leaf_data_queue.push_back((200, json!({"leaves": [], "asked": [], "held": [], "next": "ep1:1.10"})));
		st.leaf_data_queue.push_back((500, json!({"code": "internal", "message": "page 2 outage"})));
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(st));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		let now = unix_now();
		let mut initial = CatchUpRead { whole_at: Some(now), since: Some("ep1:1.0".into()), ..Default::default() };
		for id in [&first_id, &second_id, &third_id] {
			initial.untaken.insert(id.clone(), now);
			initial.fast_retry.insert(id.clone(), UNTAKEN_FAST_RETRIES);
		}
		w.keep_catch_up_read(&initial).unwrap();

		// Call 1 with budget_ms = Some(0) completes page 1 (`pass.since = "ep1:1.10"`)
		// and pauses with `read.pass = Some(pass)` for the next sync.
		let (p1, _) = w.catch_up_within(Some(0)).unwrap();
		assert_eq!(p1["more"], true, "page 1 must pause with more=true: {}", p1);
		assert_eq!(w.catch_up_read().unwrap().pass.as_ref().and_then(|p| p.since.as_deref()), Some("ep1:1.10"));

		// Call 2 resumes from `read.pass`, hits HTTP 500 on page 2 -> must NOT
		// wipe `read.pass` or `pass.since`, and must restore `second_id` while
		// decrementing `fast_retry` ONLY for `second_id` (not unexamined `third_id`).
		assert!(w.catch_up_within(None).is_err(), "page 2 failure must return Err");
		let after = w.catch_up_read().unwrap();
		let pass = after.pass.expect("failed page 2 must NOT wipe in-progress read.pass");
		assert_eq!(pass.since.as_deref(), Some("ep1:1.10"), "pass.since must stay at page 1's cursor");
		assert!(pass.ids.contains(&second_id), "failed chunk id must be restored to pass.ids");
		assert!(pass.ids.contains(&third_id), "unexamined id must remain in pass.ids");
		assert_eq!(after.fast_retry.get(&second_id).copied(), Some(UNTAKEN_FAST_RETRIES - 1),
			"failed chunk id's fast_retry must decrement by 1");
		assert_eq!(after.fast_retry.get(&third_id).copied(), Some(UNTAKEN_FAST_RETRIES),
			"unexamined id's fast_retry must NOT be burned");
	}

	/// On an operator without by-id reads (`info.leaf_data` zero), once catch-up
	/// permanently refuses a leaf, subsequent mailbox reads while an earlier
	/// message pins the cursor must NOT repeatedly reopen `CAUGHT_UP = "0"`.
	#[test]
	fn no_by_id_operator_permanent_refusal_does_not_reopen_catch_up() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap().x_only_public_key().0;
		let keeper_kp = Keypair::from_seckey_slice(&secp, &[8; 32]).unwrap();
		let keeper_pk = keeper_kp.x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (id_m0, rec_m0, _e0, tx_m0) = make_board_coin(genesis, op, asset, [0x4c; 32], [0x5c; 32], 50_000);
		let (id_b, rec_b, _eb, tx_b) = make_board_coin(genesis, op, asset, [0x4d; 32], [0x5d; 32], 100_000);
		let (_id_c, _rc, mut forged_as_b, tx_c) = make_board_coin(genesis, op, asset, [0x4e; 32], [0x5e; 32], 200_000);
		forged_as_b["leaf_id"] = json!(id_b);
		forged_as_b["cursor"] = json!("1");

		let unacked_head = json!({"entry": 1, "hash": hex(&[0xaa; 32]), "acks": []});
		let acked_head = signed_head(genesis, op, &keeper_kp, 2, [0xbb; 32]);

		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_m0, tx_b, tx_c]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [hex(&keeper_pk.serialize())], "required": 1},
				"signer_record": acked_head,
				"leaf_data": {"page": 0, "held": 0, "leaf_ids": 0, "epoch": ""},
			}),
			vec![
				json!({"cursor": "1", "kind": "coin", "leaf_id": id_m0, "record": rec_m0, "signer_record": unacked_head}),
				json!({"cursor": "2", "kind": "coin", "leaf_id": id_b, "record": rec_b, "signer_record": acked_head}),
			],
			200,
			json!({"leaves": [forged_as_b]}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		w.store.set_meta("keepers", &json!({"keys": [hex(&keeper_pk.serialize())], "required": 1}).to_string()).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		// Sync 1: mailbox sees B, opens catch-up gate once; catch-up permanently refuses B.
		w.mailbox().unwrap();
		assert!(w.catch_up_due().unwrap());
		w.catch_up().unwrap();
		assert!(!w.catch_up_due().unwrap());
		let r1 = w.catch_up_read().unwrap();
		assert!(r1.refused.contains_key(&id_b), "catch-up must record permanent refusal in refused");
		assert!(!r1.untaken.contains_key(&id_b));

		// Sync 2: mailbox cursor is still pinned by M0 -> MUST NOT reopen catch-up gate!
		w.mailbox().unwrap();
		assert!(!w.catch_up_due().unwrap(),
			"no-by-id operator must NOT repeatedly reopen catch-up for permanently refused leaf");
		assert!(!w.record_untaken_for_retry(std::slice::from_ref(&id_b), true, false).unwrap(),
			"record_untaken_for_retry must skip ids already in refused");
		assert!(!w.catch_up_due().unwrap());
	}

	/// Passing vs permanent miss classification:
	/// - Non-batch empty record ("served without its record"), `Error::Unread`
	///   (newer record format), and tree mismatch / `rebuild_batch` failure must
	///   be classified as PASSING (entering `untaken`, never bricked in `refused`).
	/// - Deterministic SQLite constraint errors must NOT be classified as passing,
	///   while transient DB lock/busy errors remain passing.
	#[test]
	fn passing_vs_permanent_miss_classification() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();

		// Error-level classification: Unread is passing; deterministic Store
		// constraint is NOT passing; transient Store lock/busy IS passing.
		assert!(is_passing_restore_error(&Error::Unread("version 99".into())),
			"Error::Unread (newer record format) must be passing");
		assert!(!is_passing_restore_error(&Error::Store("cannot keep coin x: UNIQUE constraint failed: coin.salt".into())),
			"deterministic SQLite constraint error must NOT be passing");
		assert!(is_passing_restore_error(&Error::Store("database is locked".into())),
			"transient SQLite lock error must remain passing");

		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x4f; 32]);
		let (id_empty, _re, _, tx_e) = make_board_coin(genesis, op, asset_x, [0x50; 32], [0x60; 32], 50_000);
		let (id_unread, _ru, _, tx_u) = make_board_coin(genesis, op, asset_x, [0x51; 32], [0x61; 32], 51_000);
		let entry_empty = json!({"leaf_id": id_empty, "kind": "board", "record": ""});
		// Version byte 0xff triggers `TransferError::UnknownFormat` (`is_unknown_format() == true`).
		let entry_unread = json!({"leaf_id": id_unread, "kind": "transfer", "record": "ff000102"});

		let mut all_txs = fx.txs.clone();
		all_txs.push(tx_e);
		all_txs.push(tx_u);
		let txs = std::sync::Arc::new(std::sync::Mutex::new(all_txs));
		let node = mock_dynamic_node(txs, asset_x);
		let mut st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({
				"leaves": [],
				"asked": [entry_empty, entry_unread, fx.order_0_entry.clone()],
				"held": [],
				"next": "ep1:1.1",
			}),
		);
		// Serve a broken/mismatched tree for `order_0` so `rebuild_batch` / tree check fails.
		st.tree_response = Some((200, json!({"round_txid": "0000", "batch_vout": 99})));
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(st));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		let ids = vec![id_empty.clone(), id_unread.clone(), fx.order_0_id.clone()];
		w.take_from_other_stores(&ids).unwrap().expect("by-id supported");
		let read = w.catch_up_read().unwrap();
		for (label, id) in [
			("non-batch empty record", &id_empty),
			("newer unread record format", &id_unread),
			("tree mismatch / rebuild_batch failure", &fx.order_0_id),
		] {
			assert!(read.untaken.contains_key(id), "{} must be classified passing (in untaken)", label);
			assert!(!read.refused.contains_key(id), "{} must NOT be bricked in refused", label);
		}
	}

	/// Incomparable sibling `FillLeaf::Rest` candidates in one batch must accept
	/// NEITHER, leave any held order coin live, and record the conflict as
	/// passing (in `untaken`, NOT in `refused`), while an out-of-order linear
	/// chain `[rest_2, rest_1]` with a unique maximum commits cleanly.
	#[test]
	fn incomparable_sibling_rest_candidates_passing_and_out_of_order_chain_commits() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x74; 32]);

		let txs = std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone()));
		let node = mock_dynamic_node(txs, asset_x);
		let mut st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [], "asked": [fx.rest_1_alt_entry.clone(), fx.rest_1_entry.clone()], "held": [], "next": "ep1:1.1"}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(st));
		let server = mock_dynamic_operator(op_state.clone());
		let info = json!({"keepers": {"keys": [], "required": 0}});

		// Subcase A: wallet holds `order_0`; operator serves incomparable siblings
		// `[rest_1_alt, rest_1]` in one batch -> NEITHER committed, `order_0`
		// stays live, both recorded as passing (in `untaken`, NOT in `refused`).
		let mut w1 = test_wallet(&server, &node, genesis, op);
		*w1.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w1.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		let t0 = w1.take_served(&info, std::slice::from_ref(&fx.order_0_entry), &[], true, None).unwrap();
		assert_eq!(t0.restored.len(), 1);
		assert_eq!(w1.store.coin(&fx.order_0_id).unwrap().unwrap().state, "live");

		w1.take_from_other_stores(&[fx.rest_1_alt_id.clone(), fx.rest_1_id.clone()]).unwrap().expect("by-id");
		assert!(w1.store.coin(&fx.rest_1_alt_id).unwrap().is_none(), "incomparable sibling rest_bad must not commit");
		assert!(w1.store.coin(&fx.rest_1_id).unwrap().is_none(), "incomparable sibling rest_honest must not commit");
		assert_eq!(w1.store.coin(&fx.order_0_id).unwrap().unwrap().state, "live", "held order_0 must remain live");
		assert_eq!(w1.store.nonce(&fx.order_nonce).unwrap().unwrap().leaf_id.as_deref(), Some(fx.order_0_id.as_str()));
		let r1 = w1.catch_up_read().unwrap();
		assert!(r1.untaken.contains_key(&fx.rest_1_alt_id), "conflict must be recorded as passing (untaken)");
		assert!(r1.untaken.contains_key(&fx.rest_1_id), "conflict must be recorded as passing (untaken)");
		assert!(!r1.refused.contains_key(&fx.rest_1_alt_id), "conflict must NOT enter permanent refused");
		assert!(!r1.refused.contains_key(&fx.rest_1_id), "conflict must NOT enter permanent refused");

		// Subcase B: empty restoring store; operator serves incomparable
		// `[rest_evil, rest_1]` -> NEITHER committed, passing conflict.
		{
			let mut s = op_state.lock().unwrap();
			s.leaf_data_body = json!({"leaves": [], "asked": [fx.rest_evil_entry.clone(), fx.rest_1_entry.clone()], "held": [], "next": "ep1:1.2"});
		}
		let mut w2 = test_wallet(&server, &node, genesis, op);
		*w2.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w2.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		w2.take_from_other_stores(&[fx.rest_evil_id.clone(), fx.rest_1_id.clone()]).unwrap().expect("by-id");
		assert!(w2.store.coin(&fx.rest_evil_id).unwrap().is_none(), "incomparable rest_evil must not commit on empty store");
		assert!(w2.store.coin(&fx.rest_1_id).unwrap().is_none(), "incomparable rest_honest must not commit on empty store");
		assert!(w2.store.nonce(&fx.order_nonce).unwrap().is_none(), "nonce must not be installed on conflict");
		let r2 = w2.catch_up_read().unwrap();
		assert!(r2.untaken.contains_key(&fx.rest_evil_id));
		assert!(r2.untaken.contains_key(&fx.rest_1_id));
		assert!(!r2.refused.contains_key(&fx.rest_evil_id));
		assert!(!r2.refused.contains_key(&fx.rest_1_id));

		// Subcase C: linear chain `[rest_2, rest_1]` served out of order ->
		// unique maximum `rest_2` commits cleanly!
		let mut w3 = test_wallet(&server, &node, genesis, op);
		*w3.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let tc = w3.take_served(&info, &[fx.rest_2_entry.clone(), fx.rest_1_entry.clone()], &[], true, None).unwrap();
		assert!(tc.not_recovered.is_empty(), "out-of-order linear chain must commit without refusals: {:?}", tc.not_recovered);
		assert_eq!(w3.store.coin(&fx.rest_2_id).unwrap().expect("unique maximum rest_2 must commit").state, "live");
		assert_eq!(w3.store.nonce(&fx.order_nonce).unwrap().unwrap().leaf_id.as_deref(), Some(fx.rest_2_id.as_str()));
	}

	/// When the wallet holds `rest_1`'s taker coin and receives `rest_2`
	/// directly without applying `rest_1` first (via both `take_served` and
	/// `accept_coin`), `rest_1`'s taker coin must be marked `spent` atomically.
	#[test]
	fn ancestor_fill_taker_input_marked_spent_when_later_rest_accepted_first() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x75; 32]);

		let txs = std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone()));
		let node = mock_dynamic_node(txs, asset_x);
		let mut st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let info = json!({"keepers": {"keys": [], "required": 0}});

		// Path A: `take_served` / `restore_coin_checked`.
		let mut w1 = test_wallet(&server, &node, genesis, op);
		*w1.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let t_taker = w1.take_served(&info, std::slice::from_ref(&fx.taker_1_entry), &[], true, None).unwrap();
		assert_eq!(t_taker.restored.len(), 1);
		assert_eq!(w1.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "live");

		let t_r2 = w1.take_served(&info, std::slice::from_ref(&fx.rest_2_entry), &[], true, None).unwrap();
		assert_eq!(t_r2.restored.len(), 1, "rest_2 restored: {:?}", t_r2.not_recovered);
		assert_eq!(w1.store.coin(&fx.rest_2_id).unwrap().unwrap().state, "live");
		assert_eq!(w1.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "spent",
			"ancestor fill taker coin must be marked spent atomically on restore_coin_checked");

		// Path B: `accept_coin` / `accept_coin_as`.
		let mut w2 = test_wallet(&server, &node, genesis, op);
		*w2.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let t_taker2 = w2.take_served(&info, std::slice::from_ref(&fx.taker_1_entry), &[], true, None).unwrap();
		assert_eq!(t_taker2.restored.len(), 1);
		assert_eq!(w2.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "live");
		let order_pk = w2.keys.leaf_xonly(&fx.order_nonce).unwrap();
		w2.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		let acc = w2.accept_coin(&fx.rest_2_bytes, &fx.rest_2_id, "mailbox").unwrap();
		assert_eq!(acc["leaf_id"], fx.rest_2_id);
		assert_eq!(w2.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "spent",
			"ancestor fill taker coin must be marked spent atomically on accept_coin_as");
	}

	/// With 256 active `fast_retry > 0` entries in `untaken` (some with 1 retry
	/// left), inserting a new mailbox by-id passing failure must evict the oldest
	/// entry with the fewest retries remaining, store the new id in `untaken`,
	/// and return it in `untaken` (while low-priority `fast == false` inserts
	/// still never evict active `fast_retry` entries).
	#[test]
	fn full_fast_retry_untaken_evicts_lowest_retries_oldest_for_new_mailbox_id() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let (id_new, _rec_new, _entry_new, tx_new) = make_board_coin(genesis, op, asset, [0x76; 32], [0x86; 32], 125_000);

		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_new]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			// Operator does not serve `id_new` yet -> passing miss in by-id take.
			json!({"leaves": [], "asked": [], "held": [], "next": "ep1:1.1"}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		let now = unix_now();
		let mut initial = CatchUpRead { whole_at: Some(now), since: Some("ep1:1.0".into()), ..Default::default() };
		let mut victim_id = String::new();
		let mut low_newer_id = String::new();
		let mut high_oldest_id = String::new();
		for i in 0..UNTAKEN_MAX {
			let mut b = [0u8; 32];
			b[0..2].copy_from_slice(&(i as u16).to_be_bytes());
			let id = hex(&b);
			let (ts, retries) = match i {
				// Very old, but 3 retries left -> must NOT be evicted before a 1-retry entry.
				0 => { high_oldest_id = id.clone(); (now.saturating_sub(5000), UNTAKEN_FAST_RETRIES) },
				// 1 retry left, older -> EXPECTED VICTIM.
				10 => { victim_id = id.clone(); (now.saturating_sub(3000), 1) },
				// 1 retry left, newer -> must survive.
				20 => { low_newer_id = id.clone(); (now.saturating_sub(1000), 1) },
				_ => (now.saturating_sub(2000), UNTAKEN_FAST_RETRIES),
			};
			initial.untaken.insert(id.clone(), ts);
			initial.fast_retry.insert(id, retries);
		}
		// Low-priority catch-up insert (`fast == false`) must still drop overflow
		// and protect every active `fast_retry` slot.
		assert!(!initial.insert_untaken(hex(&[0xee; 32]), now, false));
		assert!(initial.untaken.contains_key(&victim_id));
		w.keep_catch_up_read(&initial).unwrap();

		let res = w.take_from_other_stores(std::slice::from_ref(&id_new)).unwrap().expect("by-id supported");
		let after = w.catch_up_read().unwrap();
		assert_eq!(after.untaken.len(), UNTAKEN_MAX);
		assert!(after.untaken.contains_key(&id_new), "new mailbox id must be stored in untaken");
		assert_eq!(after.fast_retry.get(&id_new).copied(), Some(UNTAKEN_FAST_RETRIES));
		assert!(!after.untaken.contains_key(&victim_id), "oldest lowest-retries-left entry must be evicted");
		assert!(!after.fast_retry.contains_key(&victim_id), "evicted entry's fast_retry must be removed");
		assert!(after.untaken.contains_key(&high_oldest_id), "higher-retries-left entry must survive");
		assert!(after.untaken.contains_key(&low_newer_id), "newer 1-retry entry must survive");
		let returned_untaken: Vec<&str> = res["untaken"].as_array().into_iter().flatten().filter_map(|v| v.as_str()).collect();
		assert!(returned_untaken.contains(&id_new.as_str()), "new id must be returned in untaken: {}", res);
	}

	/// A catch-up page containing BOTH an empty `kind: "batch"` stub and a
	/// passing-miss record for the same `leaf_id` must still record that id in
	/// `untaken` (matching `take_from_other_stores`).
	#[test]
	fn catch_up_batch_stub_does_not_suppress_passing_miss_for_same_id() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x77; 32]);

		let stub = json!({"leaf_id": fx.order_0_id, "kind": "batch", "record": ""});
		let txs = std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone()));
		let node = mock_dynamic_node(txs, asset_x);
		let mut st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [stub, fx.order_0_entry.clone()], "asked": [], "held": [], "next": "ep1:1.1"}),
		);
		// Broken tree triggers a passing miss on `fx.order_0_entry`.
		st.tree_response = Some((200, json!({"round_txid": "0000", "batch_vout": 99})));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));

		w.catch_up().unwrap();
		let read = w.catch_up_read().unwrap();
		assert!(read.untaken.contains_key(&fx.order_0_id),
			"empty batch stub must not suppress passing miss on same leaf_id in catch-up");
		assert!(!read.refused.contains_key(&fx.order_0_id));
	}

	/// When `take_from_other_stores` encounters `TakeServedError::ForeignInfoAck`,
	/// it must queue innocent requested ids in `untaken` for prompt retry without
	/// writing them to `refused`.
	#[test]
	fn foreign_info_ack_queues_innocent_ids_in_untaken_without_refusing() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap().x_only_public_key().0;
		let keeper_kp = Keypair::from_seckey_slice(&secp, &[8; 32]).unwrap();
		let keeper_pk = keeper_kp.x_only_public_key().0;
		let foreign_kp = Keypair::from_seckey_slice(&secp, &[19; 32]).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (id_honest, _rec_h, entry_honest, tx_h) = make_board_coin(genesis, op, asset, [0x78; 32], [0x88; 32], 140_000);
		let foreign_info_head = signed_head(genesis, op, &foreign_kp, 5, [0xdd; 32]);

		let txs = std::sync::Arc::new(std::sync::Mutex::new(vec![tx_h]));
		let node = mock_dynamic_node(txs, asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [hex(&keeper_pk.serialize())], "required": 1},
				"signer_record": foreign_info_head,
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [], "asked": [entry_honest], "held": [], "next": "ep1:1.1"}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		w.store.set_meta("keepers", &json!({"keys": [hex(&keeper_pk.serialize())], "required": 1}).to_string()).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		let err = w.take_from_other_stores(std::slice::from_ref(&id_honest)).unwrap_err();
		assert!(err.to_string().contains("acknowledged by keeper"), "expected ForeignInfoAck error: {}", err);
		let read = w.catch_up_read().unwrap();
		assert!(read.untaken.contains_key(&id_honest), "ForeignInfoAck must queue innocent id in untaken");
		assert_eq!(read.fast_retry.get(&id_honest).copied(), None, "ForeignInfoAck must not arm prompt fast_retry spin");
		assert!(!read.refused.contains_key(&id_honest), "ForeignInfoAck must NOT add innocent id to refused");
	}

	/// `catch_up_from_the_start` must clear `r.pass` in addition to `r.whole_at`
	/// so resetting catch-up takes effect immediately instead of resuming a stale
	/// saved pass.
	#[test]
	fn catch_up_from_the_start_clears_saved_pass() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![])), asset);
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![],
			200,
			json!({}),
		))));
		let w = test_wallet(&server, &node, genesis, op);
		let now = unix_now();
		let initial = CatchUpRead {
			since: Some("ep1:1.10".into()),
			whole_at: Some(now),
			pass: Some(CatchUpPass {
				since: Some("ep1:1.10".into()),
				whole: false,
				after: None,
				held: vec![],
				ids: vec![],
				tried_ids: vec![],
				pages: 2,
				started: now,
			}),
			..Default::default()
		};
		w.keep_catch_up_read(&initial).unwrap();
		assert!(w.catch_up_read().unwrap().pass.is_some());

		w.catch_up_from_the_start().unwrap();
		let after = w.catch_up_read().unwrap();
		assert!(after.whole_at.is_none());
		assert!(after.pass.is_none(), "catch_up_from_the_start must clear r.pass");
	}

	/// `follow_standing_rounds` must NEVER revive a superseded coin (neither
	/// `transfer` nor `batch`) beside its replacement under a reopened nonce.
	#[test]
	fn follow_standing_rounds_never_revives_superseded_transfer_or_batch_coin() {
		use arca_covenant::spend::Pair;
		use arca_covenant::transfer::{NewLeaf, Transfer, TransferInput};
		use arca_covenant::ExplicitOutput;

		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let delay = RelativeTime::from_units(254).unwrap();
		let policy = arca_covenant::WalletPolicy::new(chain, op, now);
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();

		// Subcase A: transfer coin -> `given` -> `wait_on_nonce` -> replacement
		// accepted -> `follow_standing_rounds` must NOT revive the transfer coin.
		let src_nonce = [0x81; 32];
		let src_kp = keys.leaf(&src_nonce).unwrap();
		let src_pk = src_kp.x_only_public_key().0;
		let board = arca_covenant::BoardRecord {
			template: Template::Board1,
			owner: src_pk,
			owner_nonce: src_nonce,
			operator_nonce: [0x82; 32],
			exit_delay: delay,
			asset: asset_x,
			value: 150_000,
			chain,
			operator: op,
			landing: None,
		};
		let board_tx = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xac; 32]), 0), ..Default::default() }],
			output: vec![board.output().txout()],
		};
		let board_rec = CoinRecord::Board(board);
		let board_valid = board_rec.validate(std::slice::from_ref(&board_tx), &policy, &src_pk, &src_nonce).unwrap();

		let xfer_nonce = [0x83; 32];
		let xfer_pk = keys.leaf_xonly(&xfer_nonce).unwrap();
		let xfer_leaf = NewLeaf { lock_landing: None,
			lock: None,
			owner: xfer_pk,
			owner_nonce: xfer_nonce,
			creator_nonce: [0x84; 32],
			exit_delay: delay,
			htlc: None,
			landing: None,
			v2: false,
		};
		let outputs = vec![ExplicitOutput::new(asset_x, 149_000, xfer_leaf.policy(op, chain).script_pubkey())];
		let cp = board_valid.checkpoint();
		let cp_out = ExplicitOutput::new(board_valid.asset, board_valid.value, cp.script_pubkey());
		let m_cp = board_valid.leaf.collab_message(board_valid.asset, board_valid.value, std::slice::from_ref(&cp_out)).unwrap();
		let m_tr = cp.collab_message(board_valid.asset, board_valid.value, &outputs).unwrap();
		let xfer_rec = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput {
				coin: board_rec,
				checkpoint_value: board_valid.value,
				checkpoint: Pair {
					operator: super::super::wallet::sign(&op_kp, &m_cp.digest),
					owner: super::super::wallet::sign(&src_kp, &m_cp.digest),
				},
				reassignment: Pair {
					operator: super::super::wallet::sign(&op_kp, &m_tr.digest),
					owner: super::super::wallet::sign(&src_kp, &m_tr.digest),
				},
				exit: false,
				lock: None,
			}],
			outputs,
			index: 0,
			leaf: xfer_leaf,
		}));
		let xfer_valid = xfer_rec.validate(std::slice::from_ref(&board_tx), &policy, &xfer_pk, &xfer_nonce).unwrap();
		let xfer_id = xfer_valid.id.to_string();
		let xfer_bytes = xfer_rec.to_bytes().unwrap();

		let (repl_t_id, repl_t_hex, _repl_t_entry, repl_t_tx) = make_board_coin(genesis, op, asset_x, xfer_nonce, [0x85; 32], 148_000);

		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x86; 32]);
		let (repl_b_id, repl_b_hex, _repl_b_entry, repl_b_tx) = make_board_coin(genesis, op, asset_x, fx.order_nonce, [0x87; 32], 147_000);

		let mut all_txs = fx.txs.clone();
		all_txs.push(board_tx);
		all_txs.push(repl_t_tx);
		all_txs.push(repl_b_tx);
		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(all_txs)), asset_x);
		let mut st = MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![],
			200,
			json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));

		// Accept transfer coin under `xfer_nonce`, mark `given`, reopen nonce,
		// accept replacement `repl_t_id`.
		w.store.put_nonce(&xfer_nonce, &xfer_pk.serialize(), "receive").unwrap();
		w.accept_coin(&xfer_bytes, &xfer_id, "mailbox").unwrap();
		assert_eq!(w.store.coin(&xfer_id).unwrap().unwrap().state, "live");
		w.store.set_coin_state(&xfer_id, "given", "participation").unwrap();
		w.store.wait_on_nonce(&xfer_nonce).unwrap();
		w.accept_coin(&unhex(&repl_t_hex).unwrap(), &repl_t_id, "mailbox").unwrap();
		assert_eq!(w.store.coin(&repl_t_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.coin(&xfer_id).unwrap().unwrap().state, "lost");

		// Subcase B: batch leaf `fx.order_0` of final round `fx.round_txid` ->
		// participation released in `fx.round_txid` -> mark `given` ->
		// `wait_on_nonce` -> replacement `repl_b_id` accepted.
		let info = json!({"keepers": {"keys": [], "required": 0}});
		w.take_served(&info, std::slice::from_ref(&fx.order_0_entry), &[], true, None).unwrap();
		assert_eq!(w.store.coin(&fx.order_0_id).unwrap().unwrap().state, "live");
		let given_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
		w.store.put_participation("part-batch", "{}", &json!([given_id]).to_string(), "[]").unwrap();
		w.store.set_participation("part-batch", "released", Some(&hex(&[0x44; 32])), Some(&fx.round_txid)).unwrap();
		w.store.put_forfeit(&super::super::store::ForfeitRow {
			leaf_id: given_id.into(),
			participation: "part-batch".into(),
			round: fx.round_txid.clone(),
			connector_vout: 0,
			unlock_hash: hex(&fx.unlock_hash),
			refund_units: 254,
			margin: 100,
			from_height: 1,
			state: "settled".into(),
			note: String::new(),
		}).unwrap();
		w.store.set_coin_state(&fx.order_0_id, "given", "participation").unwrap();
		w.store.wait_on_nonce(&fx.order_nonce).unwrap();
		w.accept_coin(&unhex(&repl_b_hex).unwrap(), &repl_b_id, "mailbox").unwrap();
		assert_eq!(w.store.coin(&repl_b_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.coin(&fx.order_0_id).unwrap().unwrap().state, "lost");

		// Running `follow_standing_rounds` must NOT revive either superseded coin!
		w.follow_standing_rounds().unwrap();
		assert_eq!(w.store.coin(&xfer_id).unwrap().unwrap().state, "lost",
			"superseded transfer coin must NEVER be revived by follow_standing_rounds");
		assert_eq!(w.store.coin(&repl_t_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.coin(&fx.order_0_id).unwrap().unwrap().state, "lost",
			"superseded batch coin must NEVER be revived by follow_standing_rounds");
		assert_eq!(w.store.coin(&repl_b_id).unwrap().unwrap().state, "live");
	}

	/// Accepting a later `FillLeaf::Rest` BEFORE its ancestor taker input
	/// arrives must cause the later-arriving taker input to land `spent`
	/// (never `live`) across both `take_served` and `accept_coin`, and
	/// `held_spenders` + `held_records_spend` must walk `ValidOrigin::Fill`.
	#[test]
	fn later_arriving_fill_taker_input_lands_spent_and_held_records_spend_covers_fills() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x88; 32]);

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone())), asset_x);
		let mut st = MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![],
			200,
			json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let info = json!({"keepers": {"keys": [], "required": 0}});

		// Path A: `take_served` receives `rest_2` FIRST, then `taker_1` on a later call.
		let mut w1 = test_wallet(&server, &node, genesis, op);
		*w1.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let t1 = w1.take_served(&info, std::slice::from_ref(&fx.rest_2_entry), &[], true, None).unwrap();
		assert_eq!(t1.restored.len(), 1);
		let t2 = w1.take_served(&info, std::slice::from_ref(&fx.taker_1_entry), &[], true, None).unwrap();
		assert_eq!(t2.restored.len(), 1);
		assert_eq!(t2.restored[0]["state"], "spent", "later-arriving taker input must report spent");
		assert_eq!(w1.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "spent",
			"later-arriving taker input must land spent, never live");

		// Path B: `accept_coin` receives `rest_2` FIRST, then `taker_1` via mailbox.
		let mut w2 = test_wallet(&server, &node, genesis, op);
		*w2.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let order_pk = w2.keys.leaf_xonly(&fx.order_nonce).unwrap();
		w2.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		w2.accept_coin(&fx.rest_2_bytes, &fx.rest_2_id, "mailbox").unwrap();
		let taker_pk = w2.keys.leaf_xonly(&fx.taker_1_nonce).unwrap();
		w2.store.put_nonce(&fx.taker_1_nonce, &taker_pk.serialize(), "board").unwrap();
		let acc = w2.accept_coin(&fx.taker_1_bytes, &fx.taker_1_id, "mailbox").unwrap();
		assert_eq!(acc["state"], "spent", "accept_coin on fill-spent taker input must return spent");
		assert_eq!(w2.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "spent",
			"accept_coin on fill-spent taker input must land spent");

		// Path C: `held_spenders` and `held_records_spend` must walk `ValidOrigin::Fill`
		// even when `taker_1` is already sitting `live` beside `rest_2` in the store.
		let mut w3 = test_wallet(&server, &node, genesis, op);
		*w3.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w3.take_served(&info, std::slice::from_ref(&fx.rest_2_entry), &[], true, None).unwrap();
		// Put `taker_1` directly as `live` to exercise `held_spenders` & `held_records_spend`.
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let taker_rec = CoinRecord::from_bytes(&fx.taker_1_bytes).unwrap();
		let taker_a = w3.checked_as_held(&taker_rec, &taker_pk, &fx.taker_1_nonce, now).unwrap();
		let taker_row = w3.row(&taker_rec, &taker_a, "live", "").unwrap();
		w3.store.put_nonce(&fx.taker_1_nonce, &taker_pk.serialize(), "restored").unwrap();
		w3.store.put_coin(&taker_row).unwrap();
		w3.store.use_nonce(&fx.taker_1_nonce, &fx.taker_1_id).unwrap();

		let wanted: BTreeSet<[u8; 32]> = [fx.taker_1_nonce].into_iter().collect();
		let spenders = w3.held_spenders(&wanted, &BTreeSet::new(), now).unwrap();
		assert!(spenders.contains_key(&fx.taker_1_id), "held_spenders must detect ancestor fill taker input");
		w3.held_records_spend(None).unwrap();
		assert_eq!(w3.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "spent",
			"held_records_spend must mark ancestor fill taker input spent");

		// Path D: Same-batch cross-group `[taker_1, rest_2]` (taker listed
		// BEFORE the fill spending it under a different owner key): topological
		// group ordering commits `rest_2` first so `taker_1` lands `spent`
		// directly inside its own transaction (never transiently `live`).
		let mut w4 = test_wallet(&server, &node, genesis, op);
		*w4.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let t4 = w4.take_served(&info, &[fx.taker_1_entry.clone(), fx.rest_2_entry.clone()], &[], true, None).unwrap();
		assert_eq!(t4.restored.len(), 2);
		let taker_restored = t4.restored.iter().find(|v| v["leaf_id"] == fx.taker_1_id).expect("taker_1 in restored");
		assert_eq!(taker_restored["state"], "spent", "same-batch cross-group taker input must land spent directly");
		assert_eq!(w4.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "spent");
		assert_eq!(w4.store.coin(&fx.rest_2_id).unwrap().unwrap().state, "live");
	}

	/// `restore_from_trees` restoring a batch leaf already spent as a taker
	/// input of a held fill must store it as `spent`, never `live`.
	#[test]
	fn restore_from_trees_marks_fill_spent_batch_leaf_spent() {
		use arca_covenant::encode::Encoding;
		use arca_covenant::order::{OrderLeafTerms, OrderTerms, SeqdexOrder, SeqdexVersion};
		use arca_covenant::spend::Pair;
		use arca_covenant::transfer::{FillCoin, FillLeaf, NewLeaf, OrderFill, TransferInput};
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use arca_covenant::ExplicitOutput;
		use elements::confidential;

		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let now_u32 = 1_800_000_000u32;
		let now = MedianTime::from_consensus(now_u32).unwrap();
		let delay = RelativeTime::from_units(254).unwrap();
		let policy = arca_covenant::WalletPolicy::new(chain, op, now);
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();

		// Build a published batch tree with a batch leaf owned by this wallet (asset_y)
		// that serves as the taker input of a fill of `order_0`.
		let taker_nonce = [0x9a; 32];
		let taker_kp = keys.leaf(&taker_nonce).unwrap();
		let taker_pk = taker_kp.x_only_public_key().0;
		let taker_preimage = [0x9b; 32];
		let taker_unlock = sha256::Hash::hash(&taker_preimage).to_byte_array();
		let t_issuance = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x9c; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x9d; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let t_token = t_issuance.issuance_ids().0;
		let t_schedule = arca_covenant::ClockSchedule::new(
			t_token, op, delay, vec![MedianTime::from_consensus(now_u32 + 29 * 86_400).unwrap()],
		).unwrap();
		let other_pk = Keypair::from_seckey_slice(&secp, &[44; 32]).unwrap().x_only_public_key().0;
		let t_leaves = vec![
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: taker_pk, value: 30_000_000,
				owner_nonce: taker_nonce, operator_nonce: [0x9e; 32], exit_delay: delay,
				unlock_hash: taker_unlock, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_pk, value: 500_000,
				owner_nonce: [0x9f; 32], operator_nonce: [0xa0; 32], exit_delay: delay,
				unlock_hash: [0xa1; 32], htlc: None, order: None, landing: None, channel: None,
			},
		];
		let t_tree = Tree::build(
			TreeParams {
				asset: asset_y, chain, schedule: t_schedule.clone(), burn: false, delegated_reclaim: false,
				radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
			},
			&t_leaves,
		).unwrap();
		let t_round_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![t_issuance],
			output: vec![
				t_tree.batch_output().txout(),
				elements::TxOut {
					asset: confidential::Asset::Explicit(t_token), value: confidential::Value::Explicit(1),
					nonce: confidential::Nonce::Null, script_pubkey: t_schedule.clock0_script_pubkey(),
					witness: Default::default(),
				},
			],
		};
		let t_leaf_rec = t_tree.record(0);
		let t_valid_leaf = t_leaf_rec.validate(&t_round_tx, &policy, &taker_pk, &taker_nonce).unwrap();
		let t_auths = super::super::round::NewValid::Tree(t_valid_leaf)
			.sign_auths(&taker_kp, auth_time(t_leaf_rec.schedule.expiries()[0].to_consensus_u32(), now).unwrap());
		let taker_rec = CoinRecord::Leaf { record: t_leaf_rec, preimage: taker_preimage, auths: t_auths };
		let taker_valid = taker_rec.validate(std::slice::from_ref(&t_round_tx), &policy, &taker_pk, &taker_nonce).unwrap();
		let taker_leaf_id = taker_valid.id.to_string();
		let taker_tree_json = json!({
			"round_txid": t_round_tx.txid().to_string(),
			"batch_vout": 0,
			"kind": "tree",
			"asset": asset_y.to_string(),
			"genesis_hash": genesis.to_string(),
			"schedule": hex(&t_schedule.encode()),
			"burn": false, "delegated_reclaim": false, "radix": 4,
			"reserve": {"fixed": {"node": "1000", "entry": "1000"}},
			"min_leaf": "1000",
			"leaves": t_leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": "vtxo-1", "owner": hex(&l.owner.serialize()), "value": l.value.to_string(),
					"owner_nonce": hex(&l.owner_nonce), "operator_nonce": hex(&l.operator_nonce),
					"exit_delay_units": l.exit_delay.units(), "unlock_hash": hex(&l.unlock_hash),
				});
				if i == 0 { v["preimage"] = json!(hex(&taker_preimage)); }
				v
			}).collect::<Vec<_>>(),
		});

		// Build an order leaf and a partial fill spending `taker_rec`.
		let order_nonce = [0xa2; 32];
		let maker_kp = keys.leaf(&order_nonce).unwrap();
		let maker_pk = maker_kp.x_only_public_key().0;
		let credit_nonces = [[0xa3u8; 32], [0xa4u8; 32], [0xa5u8; 32], [0xa6u8; 32]];
		let credits = credit_nonces.map(|n| keys.leaf_xonly(&n).unwrap().serialize());
		let refund_pk = keys.leaf_xonly(&[0xa7; 32]).unwrap();
		let refund_spk = elements::script::Builder::new().push_int(1).push_slice(&refund_pk.serialize()).into_script();
		let terms = OrderLeafTerms {
			landed: SeqdexOrder {
				terms: OrderTerms { asset_a: asset_x, asset_b: asset_y, rate_num: 2, rate_den: 1, min_lot: 1_000_000 },
				maker: arca_covenant::script::sha256(refund_spk.as_bytes()),
				expiry: now_u32 + 30 * 86_400, refund_key: refund_pk, version: SeqdexVersion::V2,
			},
			credits,
		};
		let o_issuance = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xa8; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK, asset_entropy: [0xa9; 32],
				amount: confidential::Value::Explicit(1), inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let o_token = o_issuance.issuance_ids().0;
		let o_schedule = arca_covenant::ClockSchedule::new(
			o_token, op, delay, vec![MedianTime::from_consensus(now_u32 + 29 * 86_400).unwrap()],
		).unwrap();
		let o_preimage = [0xaa; 32];
		let o_leaves = vec![
			LeafSpec {
				claim: None, template: Template::Order3, owner: maker_pk, value: 10_000_000,
				owner_nonce: order_nonce, operator_nonce: [0xab; 32], exit_delay: delay,
				unlock_hash: sha256::Hash::hash(&o_preimage).to_byte_array(),
				htlc: None, order: Some(terms), landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_pk, value: 500_000,
				owner_nonce: [0xac; 32], operator_nonce: [0xad; 32], exit_delay: delay,
				unlock_hash: [0xae; 32], htlc: None, order: None, landing: None, channel: None,
			},
		];
		let o_tree = Tree::build(
			TreeParams {
				asset: asset_x, chain, schedule: o_schedule.clone(), burn: false, delegated_reclaim: false,
				radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
			},
			&o_leaves,
		).unwrap();
		let o_round_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![o_issuance],
			output: vec![
				o_tree.batch_output().txout(),
				elements::TxOut {
					asset: confidential::Asset::Explicit(o_token), value: confidential::Value::Explicit(1),
					nonce: confidential::Nonce::Null, script_pubkey: o_schedule.clock0_script_pubkey(),
					witness: Default::default(),
				},
			],
		};
		let o_leaf_rec = o_tree.record(0);
		let o_valid_leaf = o_leaf_rec.validate(&o_round_tx, &policy, &maker_pk, &order_nonce).unwrap();
		let o_auths = super::super::round::NewValid::Tree(o_valid_leaf)
			.sign_auths(&maker_kp, auth_time(o_leaf_rec.schedule.expiries()[0].to_consensus_u32(), now).unwrap());
		let o_rec = CoinRecord::Leaf { record: o_leaf_rec, preimage: o_preimage, auths: o_auths };
		let o_valid = o_rec.validate(std::slice::from_ref(&o_round_tx), &policy, &maker_pk, &order_nonce).unwrap();
		let op_pol = o_valid.leaf.order_policy().unwrap();
		let plan = op_pol.plan(o_valid.value, 4_000_000).unwrap();
		let t_out_leaf = NewLeaf { lock_landing: None,
			lock: None, owner: taker_pk, owner_nonce: [0xb1; 32], creator_nonce: [0xb2; 32],
			exit_delay: delay, htlc: None, landing: None, v2: false,
		};
		let t_chg_leaf = NewLeaf { lock_landing: None,
			lock: None, owner: taker_pk, owner_nonce: [0xb3; 32], creator_nonce: [0xb4; 32],
			exit_delay: delay, htlc: None, landing: None, v2: false,
		};
		let outputs = vec![
			plan.credit.clone(),
			plan.rest.clone().expect("partial fill"),
			ExplicitOutput::new(asset_x, 4_000_000, t_out_leaf.policy(op, chain).script_pubkey()),
			ExplicitOutput::new(asset_y, taker_valid.value - plan.credit.value - 2_000, t_chg_leaf.policy(op, chain).script_pubkey()),
		];
		let txouts: Vec<_> = outputs.iter().map(|o| o.txout()).collect();
		let digest = op_pol.fill_digest(o_valid.value, &txouts).unwrap();
		let cp = taker_valid.checkpoint();
		let cp_out = ExplicitOutput::new(taker_valid.asset, taker_valid.value, cp.script_pubkey());
		let m_cp = taker_valid.leaf.collab_message(taker_valid.asset, taker_valid.value, std::slice::from_ref(&cp_out)).unwrap();
		let m_f = cp.collab_message(taker_valid.asset, taker_valid.value, &outputs).unwrap();
		let rest_rec = CoinRecord::Fill(Box::new(FillCoin {
			fill: OrderFill {
				order: o_rec,
				signature: super::super::wallet::sign(&op_kp, &digest),
				partial: true,
				inputs: vec![TransferInput {
					lock: None, exit: false, coin: taker_rec, checkpoint_value: taker_valid.value,
					checkpoint: Pair { operator: super::super::wallet::sign(&op_kp, &m_cp.digest), owner: super::super::wallet::sign(&taker_kp, &m_cp.digest) },
					reassignment: Pair { operator: super::super::wallet::sign(&op_kp, &m_f.digest), owner: super::super::wallet::sign(&taker_kp, &m_f.digest) },
				}],
				outputs,
			},
			index: 1,
			leaf: FillLeaf::Rest { owner_nonce: order_nonce },
		}));
		let rest_valid = rest_rec.validate(&[o_round_tx.clone(), t_round_tx.clone()], &policy, &maker_pk, &order_nonce).unwrap();
		let rest_id = rest_valid.id.to_string();
		let rest_bytes = rest_rec.to_bytes().unwrap();

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![o_round_tx, t_round_tx])), asset_x);
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		))));
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.put_nonce(&order_nonce, &maker_pk.serialize(), "resting order").unwrap();
		w.accept_coin(&rest_bytes, &rest_id, "mailbox").unwrap();

		let out = w.restore_from_trees(&[taker_tree_json], true).unwrap();
		assert_eq!(out["restored"].as_array().unwrap().len(), 1, "tree restore output: {}", out);
		assert_eq!(out["restored"][0]["state"], "spent", "fill-spent batch leaf must restore as spent");
		assert_eq!(w.store.coin(&taker_leaf_id).unwrap().unwrap().state, "spent",
			"restore_from_trees must land fill-spent batch leaf spent, never live");
	}

	/// `commit_tree_record` (used by `restore_tree_leaf`) must handle
	/// `FillLeaf::Rest` on an already-`used` nonce via `move_nonce` (not
	/// `use_nonce`), mark both the predecessor order leaf and taker inputs
	/// `spent`, and supersede reopened-nonce predecessors atomically.
	#[test]
	fn restore_tree_leaf_commit_handles_fill_rest_move_nonce_and_spends() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x79; 32]);

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone())), asset_x);
		let mut st = MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();

		// 1. Restore ancestor `order_0` from published tree via `restore_from_trees`
		//    and also restore `taker_1` via `commit_tree_record`.
		let out = w.restore_from_trees(&[fx.tree_json], true).unwrap();
		assert_eq!(out["restored"].as_array().unwrap().len(), 1);
		assert_eq!(w.store.coin(&fx.order_0_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.nonce(&fx.order_nonce).unwrap().unwrap().state, "used");

		let taker_rec = CoinRecord::from_bytes(&fx.taker_1_bytes).unwrap();
		let taker_pk = w.keys.leaf_xonly(&fx.taker_1_nonce).unwrap();
		let taker_a = w.checked_as_held(&taker_rec, &taker_pk, &fx.taker_1_nonce, now).unwrap();
		let taker_state = w.commit_tree_record(&taker_pk, &fx.taker_1_nonce, &taker_rec, &taker_a, now).unwrap();
		assert_eq!(taker_state, "live");

		// 2. Commit `FillLeaf::Rest` (`rest_1`) through `commit_tree_record`:
		//    must retarget the `used` nonce via `move_nonce` and mark both
		//    `order_0` and `taker_1` `spent` atomically.
		let rest_rec = CoinRecord::from_bytes(&fx.rest_1_bytes).unwrap();
		let order_pk = w.keys.leaf_xonly(&fx.order_nonce).unwrap();
		let rest_a = w.checked_as_held(&rest_rec, &order_pk, &fx.order_nonce, now).unwrap();
		let rest_state = w.commit_tree_record(&order_pk, &fx.order_nonce, &rest_rec, &rest_a, now).unwrap();
		assert_eq!(rest_state, "live");
		assert_eq!(w.store.coin(&fx.rest_1_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.nonce(&fx.order_nonce).unwrap().unwrap().leaf_id.as_deref(), Some(fx.rest_1_id.as_str()));
		assert_eq!(w.store.coin(&fx.order_0_id).unwrap().unwrap().state, "spent");
		assert_eq!(w.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "spent");
	}

	/// (a) Two incomparable rests rejected in batch 1, then served one per page
	/// in batch 2 -> STILL held in conflict (neither arbitrarily committed);
	/// (b) mixed `[forged_board, rest]` -> `forged_board` permanently refused
	/// while `rest` stays passing;
	/// (c) unique max failing `check_single_use_owner_key` -> ONLY the failing
	/// maximum is permanently refused (ancestors are not bricked for 24h).
	#[test]
	fn persisted_sibling_conflicts_mixed_group_and_unique_max_refusal() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x89; 32]);
		let (forged_id, _forged_rec, forged_entry, forged_tx) = make_board_coin(genesis, op, asset_x, fx.order_nonce, [0x8a; 32], 123_000);

		let mut txs = fx.txs.clone();
		txs.push(forged_tx);
		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(txs)), asset_x);
		let mut st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [], "asked": [fx.rest_1_alt_entry.clone(), fx.rest_1_entry.clone()], "held": [], "next": "ep1:1.1"}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(st));
		let server = mock_dynamic_operator(op_state.clone());
		let info = json!({"keepers": {"keys": [], "required": 0}});

		// (a) Cross-page conflict persistence: Batch 1 rejects `[rest_1_alt, rest_1]`,
		// Batch 2 serves `rest_1` alone on page 1 and `rest_1_alt` alone on page 2 ->
		// NEITHER may commit!
		let mut w1 = test_wallet(&server, &node, genesis, op);
		*w1.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w1.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		w1.take_from_other_stores(&[fx.rest_1_alt_id.clone(), fx.rest_1_id.clone()]).unwrap().expect("by-id");
		assert!(w1.store.coin(&fx.rest_1_id).unwrap().is_none());
		assert!(w1.store.coin(&fx.rest_1_alt_id).unwrap().is_none());

		{
			let mut s = op_state.lock().unwrap();
			s.leaf_data_queue.push_back((200, json!({"leaves": [fx.rest_1_entry.clone()], "asked": [], "held": [], "next": "ep1:1.2"})));
			s.leaf_data_queue.push_back((200, json!({"leaves": [fx.rest_1_alt_entry.clone()], "asked": [], "held": [], "next": "ep1:1.3"})));
		}
		w1.catch_up_within(None).unwrap();
		assert!(w1.store.coin(&fx.rest_1_id).unwrap().is_none(),
			"rest_1 served alone on a later page must remain held in conflict");
		assert!(w1.store.coin(&fx.rest_1_alt_id).unwrap().is_none(),
			"rest_1_alt served alone on a later page must remain held in conflict");

		// (b) Mixed `[forged_board, rest_1]`: `forged_board` must be permanently
		// refused (in `refused`, NOT `untaken`), while `rest_1` stays passing.
		{
			let mut s = op_state.lock().unwrap();
			s.leaf_data_queue.clear();
			s.leaf_data_body = json!({"leaves": [], "asked": [forged_entry.clone(), fx.rest_1_entry.clone()], "held": [], "next": "ep1:1.4"});
		}
		let mut w2 = test_wallet(&server, &node, genesis, op);
		*w2.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w2.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		w2.take_from_other_stores(&[forged_id.clone(), fx.rest_1_id.clone()]).unwrap().expect("by-id");
		let r2 = w2.catch_up_read().unwrap();
		assert!(r2.refused.contains_key(&forged_id), "non-rest candidate in mixed conflict must be permanently refused");
		assert!(!r2.untaken.contains_key(&forged_id), "permanently refused non-rest must not enter untaken");
		assert!(r2.untaken.contains_key(&fx.rest_1_id), "rest candidate stays passing");
		assert!(!r2.refused.contains_key(&fx.rest_1_id), "rest candidate must not be permanently refused");

		// (c) Unique max failing `check_single_use_owner_key`: wallet holds
		// `order_0` live; batch serves `[evil_order, rest_evil]` where `rest_evil`
		// is unique maximum -> ONLY `rest_evil` permanently refused (do not brick
		// `evil_order` in `refused`).
		let mut w3 = test_wallet(&server, &node, genesis, op);
		*w3.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w3.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		w3.take_served(&info, std::slice::from_ref(&fx.order_0_entry), &[], true, None).unwrap();
		{
			let mut s = op_state.lock().unwrap();
			s.tree_response = Some((200, fx.evil_tree_json.clone()));
			s.leaf_data_body = json!({"leaves": [], "asked": [fx.evil_order_entry.clone(), fx.rest_evil_entry.clone()], "held": [], "next": "ep1:1.5"});
		}
		w3.take_from_other_stores(&[fx.evil_order_id.clone(), fx.rest_evil_id.clone()]).unwrap().expect("by-id");
		let r3 = w3.catch_up_read().unwrap();
		assert!(r3.refused.contains_key(&fx.rest_evil_id), "failing unique max must be permanently refused");
		assert!(!r3.refused.contains_key(&fx.evil_order_id), "ancestor must NOT be bricked in refused when unique max fails single-use check");
	}

	/// `restore_participation` `"void" | "expired"` must preserve BOTH `spent`
	/// and `lost` coins (never reviving either back to `live`).
	#[test]
	fn restore_participation_void_or_expired_preserves_spent_and_lost() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x8b; 32]);

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone())), asset_x);
		let mut st = MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let info = json!({"keepers": {"keys": [], "required": 0}});
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));

		// Accept `order_0` and `rest_1` so `order_0` is marked `spent` by the fill.
		w.take_served(&info, &[fx.order_0_entry.clone(), fx.rest_1_entry.clone()], &[], true, None).unwrap();
		assert_eq!(w.store.coin(&fx.order_0_id).unwrap().unwrap().state, "spent");

		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let order_rec = Wallet::record_of(&w.store.coin(&fx.order_0_id).unwrap().unwrap()).unwrap();
		let order_kp = w.keys.leaf(&fx.order_nonce).unwrap();
		let order_pk = order_kp.x_only_public_key().0;
		let order_valid = w.checked_as_held(&order_rec, &order_pk, &fx.order_nonce, now).unwrap().valid;

		for (idx, pstate) in ["void", "expired"].iter().enumerate() {
			let nb = MedianTime::from_consensus(1_800_000_000 + idx as u32).unwrap();
			let pid_bytes = participation_id(&w.genesis, &op, &[order_valid.id], &[], &[], Some(nb));
			let att = super::super::wallet::sign(&order_kp, &pid_bytes);
			let p = json!({
				"participation_id": hex(&pid_bytes),
				"inputs": [fx.order_0_id],
				"outputs": [],
				"fees": [],
				"not_before": nb.to_consensus_u32(),
				"attestation": hex(att.as_ref()),
				"state": pstate,
				"returned": true,
				"forfeits": [],
			});
			w.restore_participation(&fx.order_0_id, &order_valid, &p, now).unwrap();
			assert_eq!(w.store.coin(&fx.order_0_id).unwrap().unwrap().state, "spent",
				"restore_participation({}) must preserve spent coin", pstate);
		}
	}

	/// When `leaves` has a record-less batch stub for `id` and `asked` has the
	/// full record for `id`, catch-up must NOT drop the record-bearing `asked`
	/// entry.
	#[test]
	fn catch_up_merge_keeps_record_bearing_asked_over_leaves_batch_stub() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0x8c; 32]);

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone())), asset_x);
		let stub = json!({
			"leaf_id": fx.order_0_id,
			"kind": "batch",
			"owner": fx.order_0_entry["owner"],
			"owner_nonce": fx.order_0_entry["owner_nonce"],
			"record": "",
		});
		let mut st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [stub], "asked": [fx.order_0_entry.clone()], "held": [], "next": "ep1:1.1"}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let now = unix_now();
		let mut read = CatchUpRead { whole_at: Some(now), since: Some("ep1:1.0".into()), ..Default::default() };
		read.insert_untaken(fx.order_0_id.clone(), now, true);
		w.keep_catch_up_read(&read).unwrap();

		w.catch_up_within(None).unwrap();
		assert_eq!(w.store.coin(&fx.order_0_id).unwrap().expect("full record in asked must not be dropped by batch stub in leaves").state, "live");
	}

	/// `TakeServedError::ForeignInfoAck` must queue ids in `untaken` with
	/// `fast = false` (no `fast_retry` spin-loop, zero writes to `refused`),
	/// and a validation-stage `take_served` error inside `catch_up_within` must
	/// decrement `fast_retry` for the attempted chunk's ids and persist
	/// `read.pass = Some(pass)` without advancing `pass.since`.
	#[test]
	fn foreign_info_ack_no_fast_retry_and_catch_up_validation_error_decrements_fast_retry() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap().x_only_public_key().0;
		let keeper_kp = Keypair::from_seckey_slice(&secp, &[8; 32]).unwrap();
		let keeper_pk = keeper_kp.x_only_public_key().0;
		let foreign_kp = Keypair::from_seckey_slice(&secp, &[19; 32]).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (id_1, _r1, entry_1, tx_1) = make_board_coin(genesis, op, asset, [0x8d; 32], [0x8e; 32], 140_000);
		let (id_2, _r2, _entry_2, tx_2) = make_board_coin(genesis, op, asset, [0x8f; 32], [0x90; 32], 141_000);
		let foreign_info_head = signed_head(genesis, op, &foreign_kp, 5, [0xde; 32]);

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![tx_1, tx_2])), asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [hex(&keeper_pk.serialize())], "required": 1},
				"signer_record": foreign_info_head,
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 1, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [], "asked": [entry_1], "held": [], "next": "ep1:1.20"}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		w.store.set_meta("keepers", &json!({"keys": [hex(&keeper_pk.serialize())], "required": 1}).to_string()).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		// Part A: `take_from_other_stores` on `ForeignInfoAck` queues in `untaken`
		// with `fast = false` (no `fast_retry`) and zero writes to `refused`.
		let err = w.take_from_other_stores(std::slice::from_ref(&id_1)).unwrap_err();
		assert!(err.to_string().contains("acknowledged by keeper"));
		let r1 = w.catch_up_read().unwrap();
		assert!(r1.untaken.contains_key(&id_1));
		assert_eq!(r1.fast_retry.get(&id_1).copied(), None, "ForeignInfoAck must NOT arm fast_retry spin");
		assert!(!r1.refused.contains_key(&id_1));

		// Part B: `catch_up_within` validation-stage `take_served` error decrements
		// `fast_retry` for the attempted chunk's ids only and persists `read.pass`
		// without advancing `pass.since`.
		let now = unix_now();
		let mut seeded = CatchUpRead {
			since: Some("ep1:1.0".into()),
			whole_at: Some(now),
			pass: Some(CatchUpPass {
				since: Some("ep1:1.10".into()),
				whole: false,
				after: None,
				held: vec![],
				ids: vec![id_1.clone(), id_2.clone()],
				tried_ids: vec![],
				pages: 1,
				started: now,
			}),
			..Default::default()
		};
		seeded.insert_untaken(id_1.clone(), now, true);
		seeded.insert_untaken(id_2.clone(), now, true);
		w.keep_catch_up_read(&seeded).unwrap();

		let err2 = w.catch_up_within(None).unwrap_err();
		assert!(err2.to_string().contains("acknowledged by keeper"));
		let r2 = w.catch_up_read().unwrap();
		assert_eq!(r2.fast_retry.get(&id_1).copied(), Some(UNTAKEN_FAST_RETRIES - 1),
			"attempted chunk id must decrement fast_retry on take_served error");
		assert_eq!(r2.fast_retry.get(&id_2).copied(), Some(UNTAKEN_FAST_RETRIES),
			"unexamined queued id must NOT decrement fast_retry");
		let saved_pass = r2.pass.as_ref().expect("in-progress pass must be persisted on take_served error");
		assert_eq!(saved_pass.since.as_deref(), Some("ep1:1.10"),
			"pass.since must NOT advance past failed validation page");
		assert_eq!(saved_pass.ids, vec![id_1, id_2]);
	}

	/// Evicting an id from full `untaken` behind a pinned cursor must keep it
	/// suppressed in `by_id_tracked` so the next mailbox read does not re-ask
	/// it and churn the queue with fresh `fast_retry` allowances.
	#[test]
	fn evicted_untaken_id_stays_suppressed_in_by_id_tracked() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let (id_new, _r, _e, tx_new) = make_board_coin(genesis, op, asset, [0x91; 32], [0x92; 32], 125_000);

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![tx_new])), asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [], "asked": [], "held": [], "next": "ep1:1.1"}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		let now = unix_now();
		let mut initial = CatchUpRead { whole_at: Some(now), since: Some("ep1:1.0".into()), ..Default::default() };
		let mut victim_id = String::new();
		for i in 0..UNTAKEN_MAX {
			let mut b = [0u8; 32];
			b[0..2].copy_from_slice(&(i as u16).to_be_bytes());
			let id = hex(&b);
			let (ts, retries) = if i == 10 {
				victim_id = id.clone();
				(now.saturating_sub(3000), 1)
			} else {
				(now.saturating_sub(1000), UNTAKEN_FAST_RETRIES)
			};
			initial.untaken.insert(id.clone(), ts);
			initial.fast_retry.insert(id, retries);
		}
		w.keep_catch_up_read(&initial).unwrap();

		w.take_from_other_stores(std::slice::from_ref(&id_new)).unwrap().expect("by-id");
		let after = w.catch_up_read().unwrap();
		assert!(!after.untaken.contains_key(&victim_id), "victim must be evicted from untaken");
		assert!(after.untaken.contains_key(&id_new));

		let tracked = w.by_id_tracked(&[victim_id.clone(), id_new.clone()]).unwrap();
		assert!(tracked.contains(&victim_id),
			"evicted untaken id must stay suppressed in by_id_tracked so pinned cursor does not re-ask and thrash queue");
		assert!(tracked.contains(&id_new));
	}

	/// Every branch of `restore_participation` (`pending`, `issued`/`released`
	/// with or without forfeit, and `void`/`expired` with non-empty forfeit list)
	/// must preserve terminal (`spent`, `lost`, `exited`), superseded, and
	/// `fill_spent` coins unchanged and NEVER insert a `FOLLOWED` forfeit.
	#[test]
	fn restore_participation_preserves_terminal_and_fill_spent_without_followed_forfeit() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0xd1; 32]);

		// Second coin (board coin) that will be superseded under a reopened nonce.
		let sup_nonce = [0xd2; 32];
		let (sup_id, sup_rec, _sup_entry, sup_tx) = make_board_coin(genesis, op, asset_x, sup_nonce, [0xd3; 32], 150_000);
		let (repl_id, repl_rec, _repl_entry, repl_tx) = make_board_coin(genesis, op, asset_x, sup_nonce, [0xd4; 32], 151_000);
		let mut txs = fx.txs.clone();
		txs.push(sup_tx);
		txs.push(repl_tx);

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(txs)), asset_x);
		let mut st = MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let info = json!({"keepers": {"keys": [], "required": 0}});
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));

		// 1. Coin A (`order_0`): fill-spent (`spent` + `fill_spent_by` populated).
		w.take_served(&info, &[fx.order_0_entry.clone(), fx.rest_1_entry.clone()], &[], true, None).unwrap();
		assert_eq!(w.store.coin(&fx.order_0_id).unwrap().unwrap().state, "spent");
		assert!(w.store.fill_spent_by(&fx.order_0_id).unwrap().is_some());

		// 2. Coin B (`sup_id`): given -> wait_on_nonce -> replacement accepted (`lost` + superseded).
		let sup_kp = w.keys.leaf(&sup_nonce).unwrap();
		let sup_pk = sup_kp.x_only_public_key().0;
		w.store.put_nonce(&sup_nonce, &sup_pk.serialize(), "board").unwrap();
		let sup_bytes = unhex(&sup_rec).unwrap();
		let repl_bytes = unhex(&repl_rec).unwrap();
		w.accept_coin(&sup_bytes, &sup_id, "mailbox").unwrap();
		w.store.set_coin_state(&sup_id, "given", "participation").unwrap();
		w.store.wait_on_nonce(&sup_nonce).unwrap();
		w.accept_coin(&repl_bytes, &repl_id, "mailbox").unwrap();
		assert_eq!(w.store.coin(&sup_id).unwrap().unwrap().state, "lost");
		assert!(w.store.is_coin_superseded(&sup_id).unwrap());

		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let order_rec = Wallet::record_of(&w.store.coin(&fx.order_0_id).unwrap().unwrap()).unwrap();
		let order_kp = w.keys.leaf(&fx.order_nonce).unwrap();
		let order_pk = order_kp.x_only_public_key().0;
		let order_valid = w.checked_as_held(&order_rec, &order_pk, &fx.order_nonce, now).unwrap().valid;
		let sup_coin_rec = CoinRecord::from_bytes(&sup_bytes).unwrap();
		let sup_valid = w.checked_as_held(&sup_coin_rec, &sup_pk, &sup_nonce, now).unwrap().valid;

		let w_genesis = w.genesis;
		let make_signed_participation = |coin_id: &str, valid: &ValidCoin, kp: &Keypair, pstate: &str, with_forfeit: bool, salt_idx: u8| -> Value {
			let nb = MedianTime::from_consensus(1_800_000_000 + salt_idx as u32).unwrap();
			let pid_bytes = participation_id(&w_genesis, &op, &[valid.id], &[], &[], Some(nb));
			let att = super::super::wallet::sign(kp, &pid_bytes);
			let unlock = [0x50u8.wrapping_add(salt_idx); 32];
			let rtx = elements::Txid::from_byte_array([0x60u8.wrapping_add(salt_idx); 32]);
			let mut forfeits = vec![];
			if with_forfeit {
				let refund = RelativeTime::from_units(254).unwrap();
				let ff = Forfeit::new(valid.leaf, (valid.asset, valid.value), valid.id, unlock, connector_asset(rtx, 0), refund, 100).unwrap();
				let sig = super::super::wallet::sign(kp, &ff.message().digest);
				forfeits.push(json!({
					"round_txid": rtx.to_string(),
					"connector_vout": 0,
					"unlock_hash": hex(&unlock),
					"refund_delay_units": 254,
					"margin": "100",
					"owner_sig": hex(sig.as_ref()),
					"cosigned": false,
				}));
			}
			json!({
				"participation_id": hex(&pid_bytes),
				"inputs": [coin_id],
				"outputs": [],
				"fees": [],
				"not_before": nb.to_consensus_u32(),
				"attestation": hex(att.as_ref()),
				"state": pstate,
				"unlock_hash": hex(&unlock),
				"returned": true,
				"forfeits": forfeits,
			})
		};

		let cases = [
			("pending", false),
			("issued", true),
			("released", true),
			("issued", false),
			("void", true),
			("expired", true),
		];
		for (idx, (pstate, with_forfeit)) in cases.iter().enumerate() {
			let p_a = make_signed_participation(&fx.order_0_id, &order_valid, &order_kp, pstate, *with_forfeit, idx as u8 + 1);
			w.restore_participation(&fx.order_0_id, &order_valid, &p_a, now).unwrap();
			assert_eq!(w.store.coin(&fx.order_0_id).unwrap().unwrap().state, "spent",
				"fill-spent coin must remain spent on participation state {} (forfeit={})", pstate, with_forfeit);
			let followed_a: Vec<_> = w.store.forfeits_of(&fx.order_0_id).unwrap().into_iter()
				.filter(|f| super::super::round::FOLLOWED.contains(&f.state.as_str())).collect();
			assert!(followed_a.is_empty(),
				"fill-spent coin must have zero FOLLOWED forfeits after participation state {} (forfeit={})", pstate, with_forfeit);

			let p_b = make_signed_participation(&sup_id, &sup_valid, &sup_kp, pstate, *with_forfeit, idx as u8 + 20);
			w.restore_participation(&sup_id, &sup_valid, &p_b, now).unwrap();
			assert_eq!(w.store.coin(&sup_id).unwrap().unwrap().state, "lost",
				"superseded coin must remain lost on participation state {} (forfeit={})", pstate, with_forfeit);
			let followed_b: Vec<_> = w.store.forfeits_of(&sup_id).unwrap().into_iter()
				.filter(|f| super::super::round::FOLLOWED.contains(&f.state.as_str())).collect();
			assert!(followed_b.is_empty(),
				"superseded coin must have zero FOLLOWED forfeits after participation state {} (forfeit={})", pstate, with_forfeit);
		}
	}

	/// An upgraded DB holding a fill coin with an empty `fill_spent` table must
	/// NOT silently store an incoming ancestor input `live` when chain
	/// revalidation of the held fill coin is transiently unavailable, and
	/// `held_records_spend` must backfill `fill_spent`.
	#[test]
	fn upgraded_db_fill_spent_backfill_and_non_silent_held_fill_spender() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0xd5; 32]);
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();

		// Build a valid CoinRow for `rest_2` using an online helper wallet.
		let full_node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone())), asset_x);
		let mut st = MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let w_build = test_wallet(&server, &full_node, genesis, op);
		let order_pk = w_build.keys.leaf_xonly(&fx.order_nonce).unwrap();
		let rest_2_rec = CoinRecord::from_bytes(&fx.rest_2_bytes).unwrap();
		let rest_2_a = w_build.checked_as_held(&rest_2_rec, &order_pk, &fx.order_nonce, now).unwrap();
		let rest_2_row = w_build.row(&rest_2_rec, &rest_2_a, "live", "").unwrap();

		// Find `taker_1`'s board tx alone so `taker_1` validates on the node
		// while `rest_2`'s order round tx is transiently missing from the node.
		let taker_1_txid = fx.taker_1_entry["board"]["txid"].as_str().unwrap().to_string();
		let taker_1_tx = fx.txs.iter().find(|t| t.txid().to_string() == taker_1_txid).unwrap().clone();
		let partial_txs = std::sync::Arc::new(std::sync::Mutex::new(vec![taker_1_tx]));
		let partial_node = mock_dynamic_node(partial_txs.clone(), asset_x);

		// Simulate an upgraded DB: `rest_2` is held, `fill_spent` is empty, and
		// no base txs for `rest_2` are cached in `tx`.
		let mut w = test_wallet(&server, &partial_node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		w.store.put_coin(&rest_2_row).unwrap();
		w.store.use_nonce(&fx.order_nonce, &fx.rest_2_id).unwrap();
		assert!(w.store.fill_spent_by(&fx.taker_1_id).unwrap().is_none());

		// 1. Direct `held_fill_spender` must return a passing error, NOT `Ok(None)`.
		let err = w.held_fill_spender(&fx.taker_1_id, &fx.taker_1_nonce, now)
			.expect_err("held_fill_spender must NOT swallow transient chain error as Ok(None)");
		assert!(is_passing_restore_error(&err), "error must be classified passing, got: {}", err);

		// 2. `take_served` for `taker_1` must NOT silently store `taker_1` live
		//    and must record a passing miss (never permanent refusal).
		let info = json!({"keepers": {"keys": [], "required": 0}});
		let t = w.take_served(&info, std::slice::from_ref(&fx.taker_1_entry), &[], true, None).unwrap();
		assert!(w.store.coin(&fx.taker_1_id).unwrap().is_none(),
			"incoming ancestor input must NEVER land live when held fill spender cannot be revalidated");
		assert!(t.misses.get(&fx.taker_1_id).is_some_and(|ms| ms.iter().all(|m| m.passing)),
			"miss must be passing so taker_1 retries once chain revalidation recovers");

		// 3. `accept_coin` for `taker_1` must also refuse to land it `live`.
		let taker_pk = w.keys.leaf_xonly(&fx.taker_1_nonce).unwrap();
		w.store.put_nonce(&fx.taker_1_nonce, &taker_pk.serialize(), "board").unwrap();
		assert!(w.accept_coin(&fx.taker_1_bytes, &fx.taker_1_id, "mailbox").is_err(),
			"accept_coin must not store ancestor input live when held fill revalidation fails");
		assert!(w.store.coin(&fx.taker_1_id).unwrap().is_none());

		// 4. Once the chain txs become available, `held_records_spend(None)` must
		//    backfill `fill_spent` for the upgraded DB even before `taker_1` is held.
		*partial_txs.lock().unwrap() = fx.txs.clone();
		w.held_records_spend(None).unwrap();
		assert_eq!(w.store.fill_spent_by(&fx.taker_1_id).unwrap().as_deref(), Some(fx.rest_2_id.as_str()),
			"held_records_spend must backfill fill_spent for upgraded databases");
	}

	/// A saved catch-up pass whose subsequent page repeatedly fails `take_served`
	/// must back off once `fast_retry` reaches 0 (preserving `read.pass` intact)
	/// instead of looping on every sync, and must resume immediately when a new
	/// `fast_retry` id is added.
	#[test]
	fn saved_catch_up_pass_backs_off_after_fast_retry_exhausted() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap().x_only_public_key().0;
		let keeper_kp = Keypair::from_seckey_slice(&secp, &[8; 32]).unwrap();
		let keeper_pk = keeper_kp.x_only_public_key().0;
		let foreign_kp = Keypair::from_seckey_slice(&secp, &[19; 32]).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (id_1, _r1, entry_1, tx_1) = make_board_coin(genesis, op, asset, [0xd6; 32], [0xd7; 32], 142_000);
		let (id_2, _r2, _entry_2, tx_2) = make_board_coin(genesis, op, asset, [0xd8; 32], [0xd9; 32], 143_000);
		let foreign_info_head = signed_head(genesis, op, &foreign_kp, 6, [0xdf; 32]);

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![tx_1, tx_2])), asset);
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [hex(&keeper_pk.serialize())], "required": 1},
				"signer_record": foreign_info_head,
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [], "asked": [entry_1], "held": [], "next": "ep1:1.20"}),
		)));
		let server = mock_dynamic_operator(op_state);
		let mut w = test_wallet(&server, &node, genesis, op);
		w.store.set_meta("keepers", &json!({"keys": [hex(&keeper_pk.serialize())], "required": 1}).to_string()).unwrap();
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		// Even with an old/unset CAUGHT_UP (as during an ongoing pass), backoff must hold.
		w.store.set_meta(CAUGHT_UP, "0").unwrap();

		let now = unix_now();
		let mut seeded = CatchUpRead {
			since: Some("ep1:1.0".into()),
			whole_at: Some(now),
			pass: Some(CatchUpPass {
				since: Some("ep1:1.10".into()),
				whole: false,
				after: None,
				held: vec![],
				ids: vec![id_1.clone()],
				tried_ids: vec![],
				pages: 1,
				started: now,
			}),
			..Default::default()
		};
		seeded.insert_untaken(id_1.clone(), now, true);
		w.keep_catch_up_read(&seeded).unwrap();

		for attempt in 0..UNTAKEN_FAST_RETRIES {
			assert!(w.catch_up_due().unwrap(), "prompt attempt {} should still be due", attempt);
			assert!(w.catch_up_within(None).is_err());
		}
		let r_after = w.catch_up_read().unwrap();
		assert!(r_after.pass.is_some(), "saved pass must remain intact during backoff");
		assert!(r_after.fast_retry.is_empty(), "fast_retry must be exhausted");
		assert!(r_after.pass_retry_after.is_some_and(|t| t > unix_now()),
			"pass_retry_after must be scheduled into the future");
		assert!(!w.catch_up_due().unwrap(),
			"failed saved catch-up pass must back off once fast_retry reaches 0 instead of looping on every sync");

		// Adding a fresh fast_retry id clears the backoff and makes catch-up due again.
		assert!(w.record_untaken_for_retry(std::slice::from_ref(&id_2), false, true).unwrap());
		assert!(w.catch_up_read().unwrap().pass_retry_after.is_none(), "adding a fast_retry id must clear pass_retry_after");
		assert!(w.catch_up_due().unwrap(), "adding a new fast_retry id must clear pass backoff");

		// Because `pass.ids` still holds only the exhausted `[id_1]` (and not `id_2`),
		// the next failing `catch_up_within` must immediately re-arm `pass_retry_after`,
		// make `catch_up_due() == false`, and leave `id_2`'s `fast_retry` untouched.
		assert!(w.catch_up_within(None).is_err());
		let r_rearmed = w.catch_up_read().unwrap();
		assert!(r_rearmed.pass_retry_after.is_some_and(|t| t > unix_now()),
			"failing chunk with exhausted fast_retry must re-arm pass_retry_after even when another fast_retry id exists");
		assert!(!w.catch_up_due().unwrap(),
			"pass_retry_after must suppress catch_up_due even when another fast_retry id exists");
		assert_eq!(r_rearmed.fast_retry.get(&id_2).copied(), Some(UNTAKEN_FAST_RETRIES),
			"unrelated fast_retry id must not be decremented when an exhausted chunk fails");
	}

	/// When `leaves` contains a malformed envelope (wrong owner) for `(id, record)`
	/// and `asked` contains the valid envelope for the same `(id, record)`,
	/// catch-up must NOT let the malformed `leaves` entry shadow the valid `asked` entry.
	#[test]
	fn catch_up_merge_preserves_valid_asked_over_malformed_leaves_envelope() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap().x_only_public_key().0;
		let wrong_owner = Keypair::from_seckey_slice(&secp, &[23; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (id, _rec, valid_entry, tx) = make_board_coin(genesis, op, asset, [0xda; 32], [0xdb; 32], 144_000);
		let mut malformed_entry = valid_entry.clone();
		malformed_entry["owner"] = json!(hex(&wrong_owner.serialize()));

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![tx])), asset);
		let st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [malformed_entry], "asked": [valid_entry], "held": [], "next": "ep1:1.1"}),
		);
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let now = unix_now();
		let mut read = CatchUpRead { whole_at: Some(now), since: Some("ep1:1.0".into()), ..Default::default() };
		read.insert_untaken(id.clone(), now, true);
		w.keep_catch_up_read(&read).unwrap();

		w.catch_up_within(None).unwrap();
		assert_eq!(
			w.store.coin(&id).unwrap().expect("valid asked entry must survive malformed leaves envelope").state,
			"live"
		);
	}

	/// (a) A `take_served` error occurring after `take_served_typed` persists
	/// `conflicts` must NOT be clobbered by `catch_up_within`'s error path;
	/// (b) an ancestor salt collision inside `commit_prepared_chain` must
	/// permanently refuse ONLY the colliding coin, leaving the valid unique
	/// maximum as a passing miss (not in `refused`).
	#[test]
	fn catch_up_error_preserves_persisted_conflicts_and_chain_commit_blames_only_failing_coin() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0xdc; 32]);
		let (ok_id, _ok_rec, ok_entry, ok_tx) = make_board_coin(genesis, op, asset_x, [0xdd; 32], [0xde; 32], 145_000);

		let mut txs = fx.txs.clone();
		txs.push(ok_tx);
		let gettxout_mode = std::sync::Arc::new(std::sync::Mutex::new(GetTxOutMode::Error));
		let node_err = mock_dynamic_node_with_gettxout(std::sync::Arc::new(std::sync::Mutex::new(txs.clone())), asset_x, gettxout_mode);
		let mut st = MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			200,
			json!({"leaves": [fx.rest_1_alt_entry.clone(), fx.rest_1_entry.clone(), ok_entry], "asked": [], "held": [], "next": "ep1:1.1"}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let op_state = std::sync::Arc::new(std::sync::Mutex::new(st));
		let server = mock_dynamic_operator(op_state.clone());

		// Part (a): `take_served_typed` persists the conflict for `order_nonce`,
		// commits `ok_id`, then fails in `self.chain.unspent_of` (`gettxout` error).
		// `catch_up_within`'s error handler must reload `conflicts` before saving `read`.
		let mut w1 = test_wallet(&server, &node_err, genesis, op);
		*w1.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let now = unix_now();
		let read0 = CatchUpRead { whole_at: Some(now), since: Some("ep1:1.0".into()), ..Default::default() };
		w1.keep_catch_up_read(&read0).unwrap();
		assert!(w1.catch_up_within(None).is_err(), "injected gettxout error must fail catch_up_within");
		assert!(w1.store.coin(&ok_id).unwrap().is_some(), "ok_id was committed before gettxout error");
		let order_owner_hex = hex(&w1.keys.leaf_xonly(&fx.order_nonce).unwrap().serialize());
		let r1 = w1.catch_up_read().unwrap();
		let persisted = r1.conflicts.get(&order_owner_hex)
			.expect("conflicts persisted by take_served_typed must NOT be clobbered by catch_up_within error path");
		assert!(persisted.1.contains(&fx.rest_1_id));
		assert!(persisted.1.contains(&fx.rest_1_alt_id));

		// Part (b): ancestor `order_0` collides on salt with an unrelated already-held
		// coin while `rest_1` is the valid unique maximum of `[order_0, rest_1]`.
		// Prepare both coins before inserting the colliding salt so the collision
		// triggers directly inside `commit_prepared_chain`, proving it returns ONLY
		// `order_0` as the failing coin (never blaming `rest_1`), and also verify
		// end-to-end `take_from_other_stores` refuses only `order_0` without
		// bricking `rest_1`.
		let node_ok = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(txs)), asset_x);
		{
			let mut s = op_state.lock().unwrap();
			s.leaf_data_body = json!({"leaves": [], "asked": [fx.order_0_entry.clone(), fx.rest_1_entry.clone()], "held": [], "next": "ep1:1.2"});
		}
		let mut w2 = test_wallet(&server, &node_ok, genesis, op);
		*w2.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w2.store.set_meta(CAUGHT_UP, "1800000000").unwrap();

		let now_mt = MedianTime::from_consensus(1_800_000_000).unwrap();
		let mut trees = BTreeMap::new();
		let p_order_0 = w2.prepare_restore_coin(&fx.order_0_entry, &mut trees, now_mt).unwrap().expect("order_0 prepared");
		let p_rest_1 = w2.prepare_restore_coin(&fx.rest_1_entry, &mut trees, now_mt).unwrap().expect("rest_1 prepared");

		// Insert an unrelated coin whose `salt` equals `order_0`'s salt under a different key.
		let other_nonce = [0xdf; 32];
		let other_pk = w2.keys.leaf_xonly(&other_nonce).unwrap();
		let mut decoy_row = p_order_0.row.clone();
		decoy_row.leaf_id = hex(&[0xab; 32]);
		decoy_row.owner_nonce = other_nonce;
		w2.store.put_nonce(&other_nonce, &other_pk.serialize(), "board").unwrap();
		w2.store.put_coin(&decoy_row).unwrap();
		w2.store.use_nonce(&other_nonce, &decoy_row.leaf_id).unwrap();

		let (failing_id, miss, _) = match w2.commit_prepared_chain(vec![p_order_0, p_rest_1], now_mt, false) {
			Err(e) => e,
			Ok(_) => panic!("ancestor salt collision inside commit_prepared_chain must fail"),
		};
		assert_eq!(failing_id, fx.order_0_id,
			"commit_prepared_chain must identify ONLY the colliding ancestor as failing_id");
		assert!(!miss.passing, "salt collision miss must be permanent");
		assert!(w2.store.coin(&fx.order_0_id).unwrap().is_none());
		assert!(w2.store.coin(&fx.rest_1_id).unwrap().is_none());

		w2.take_from_other_stores(&[fx.order_0_id.clone(), fx.rest_1_id.clone()]).unwrap().expect("by-id");
		let r2 = w2.catch_up_read().unwrap();
		assert!(r2.refused.contains_key(&fx.order_0_id),
			"colliding ancestor coin must be permanently refused");
		assert!(!r2.refused.contains_key(&fx.rest_1_id),
			"valid unique maximum must NOT be permanently refused due to ancestor salt collision");
		assert_eq!(w2.store.coin(&fx.rest_1_id).unwrap().expect("valid unique maximum survives").state, "live");
	}

	/// Low-polish checks:
	/// (a) `accept_coin_as` guards ALL automatic-exit branches (`answer`, `due`, `late`,
	///     `home`) with `coin.state != "spent"`;
	/// (b) `accept_coin_as` records `"fill creating {}"` as `spent_by` for fill lineage
	///     spends and never marks a taker swap `"done"` from a fill ancestor;
	/// (c) `supersede_reopened_nonce_coins` writes `superseded_coin_<leaf_id>` for EVERY
	///     other coin under `owner_key` (including already-`lost` coins).
	#[test]
	fn low_polish_spent_exit_guards_fill_spent_by_and_supersede_all_owner_coins() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0xe1; 32]);

		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		))));

		// (a) `gettxout` returns `null` so `boards_spent` triggers `answer = true`
		//     (`pay.rs:2143`). Because `taker_1` is already fill-spent, `accept_coin`
		//     must land it `spent` and NEVER enter `self.exit`.
		let node_null = mock_dynamic_node_with_gettxout(
			std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone())),
			asset_x,
			std::sync::Arc::new(std::sync::Mutex::new(GetTxOutMode::Null)),
		);
		let mut w1 = test_wallet(&server, &node_null, genesis, op);
		*w1.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w1.store.record_fill_spends(std::slice::from_ref(&fx.taker_1_id), &fx.rest_2_id).unwrap();
		let taker_pk = w1.keys.leaf_xonly(&fx.taker_1_nonce).unwrap();
		w1.store.put_nonce(&fx.taker_1_nonce, &taker_pk.serialize(), "board").unwrap();
		let out_a = w1.accept_coin(&fx.taker_1_bytes, &fx.taker_1_id, "mailbox").unwrap();
		assert_eq!(out_a["state"], "spent");
		assert!(out_a.get("exit").is_none(), "spent coin must NOT trigger automatic exit on answer branch: {}", out_a);
		assert_eq!(w1.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "spent");

		// (b) Accepting `rest_1` when `taker_1` is held in `offered` state for an
		//     `accepted` taker swap must record `spent_by = "fill creating <rest_1>"`
		//     (NOT `"transfer creating ..."`) and must NOT mark the swap `"done"`.
		let node_ok = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone())), asset_x);
		let mut w2 = test_wallet(&server, &node_ok, genesis, op);
		*w2.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w2.store.put_nonce(&fx.taker_1_nonce, &taker_pk.serialize(), "board").unwrap();
		w2.accept_coin(&fx.taker_1_bytes, &fx.taker_1_id, "mailbox").unwrap();
		w2.store.put_swap("swap-fill-check", "taker", "{}").unwrap();
		w2.store.set_swap("swap-fill-check", "accepted", Some("{}")).unwrap();
		w2.store.set_coin_state(&fx.taker_1_id, "offered", "swap swap-fill-check").unwrap();

		let order_pk = w2.keys.leaf_xonly(&fx.order_nonce).unwrap();
		w2.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		w2.accept_coin(&fx.rest_1_bytes, &fx.rest_1_id, "mailbox").unwrap();

		let taker_after = w2.store.coin(&fx.taker_1_id).unwrap().unwrap();
		assert_eq!(taker_after.state, "spent");
		assert_eq!(taker_after.spent_by.as_deref(), Some(format!("fill creating {}", fx.rest_1_id).as_str()),
			"fill spend must record 'fill creating <id>' as spent_by");
		let swap_after = w2.store.swap("swap-fill-check").unwrap().unwrap();
		assert_eq!(swap_after.3, "accepted",
			"fill lineage spend must NOT mark an accepted taker swap done");

		// (c) `supersede_reopened_nonce_coins` must record `superseded_coin_<id>`
		//     even when the earlier coin under `owner_key` is already `lost`.
		let s_nonce = [0xe2; 32];
		let (lost_id, lost_rec, _le, lost_tx) = make_board_coin(genesis, op, asset_x, s_nonce, [0xe3; 32], 146_000);
		let (new_id, new_rec, _ne, new_tx) = make_board_coin(genesis, op, asset_x, s_nonce, [0xe4; 32], 147_000);
		let node_s = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![lost_tx, new_tx])), asset_x);
		let mut w3 = test_wallet(&server, &node_s, genesis, op);
		*w3.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let s_pk = w3.keys.leaf_xonly(&s_nonce).unwrap();
		w3.store.put_nonce(&s_nonce, &s_pk.serialize(), "board").unwrap();
		w3.accept_coin(&unhex(&lost_rec).unwrap(), &lost_id, "mailbox").unwrap();
		w3.store.set_coin_state(&lost_id, "lost", "dropped round").unwrap();
		w3.store.wait_on_nonce(&s_nonce).unwrap();
		w3.accept_coin(&unhex(&new_rec).unwrap(), &new_id, "mailbox").unwrap();
		assert!(w3.store.is_coin_superseded(&lost_id).unwrap(),
			"supersede_reopened_nonce_coins must mark already-lost predecessor superseded");
	}

	/// `restore_given` (`participation` + unsigned `transfer`), `restore_participations`,
	/// and offboard-only `rebuild_participation` must fully protect `fill_spent` (even
	/// if still `live` before `restore_given`), `superseded`, `spent`, `exited`,
	/// `lost` by its own exit (held as terminal as `exited`, no forfeit kept), and
	/// non-superseded `lost` coins.
	#[test]
	fn restore_given_and_participations_protect_terminal_superseded_fill_spent_and_lost() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0xe5; 32]);

		let (sup_id, sup_rec, _se, sup_tx) = make_board_coin(genesis, op, asset_x, [0xe6; 32], [0xe7; 32], 120_000);
		let (repl_id, repl_rec, _re, repl_tx) = make_board_coin(genesis, op, asset_x, [0xe6; 32], [0xe8; 32], 121_000);
		let (spent_id, spent_rec, _spe, spent_tx) = make_board_coin(genesis, op, asset_x, [0xe9; 32], [0xea; 32], 122_000);
		let (exited_id, exited_rec, _exe, exited_tx) = make_board_coin(genesis, op, asset_x, [0xeb; 32], [0xec; 32], 123_000);
		let (lost_id, lost_rec, _le, lost_tx) = make_board_coin(genesis, op, asset_x, [0xed; 32], [0xee; 32], 124_000);
		let (exit_lost_id, exit_lost_rec, _xe, exit_lost_tx) = make_board_coin(genesis, op, asset_x, [0xd1; 32], [0xd2; 32], 125_000);

		let mut txs = fx.txs.clone();
		txs.extend([sup_tx, repl_tx, spent_tx, exited_tx, lost_tx.clone(), exit_lost_tx]);
		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(txs)), asset_x);
		let mut st = MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));

		let accept_board = |w: &mut Wallet, nonce: [u8; 32], rec_hex: &str, id: &str| {
			let pk = w.keys.leaf_xonly(&nonce).unwrap();
			w.store.put_nonce(&nonce, &pk.serialize(), "board").unwrap();
			w.accept_coin(&unhex(rec_hex).unwrap(), id, "mailbox").unwrap();
		};

		// 1. `fill_spent` coin initially still `live` before `restore_given`.
		let taker_pk = w.keys.leaf_xonly(&fx.taker_1_nonce).unwrap();
		w.store.put_nonce(&fx.taker_1_nonce, &taker_pk.serialize(), "board").unwrap();
		w.accept_coin(&fx.taker_1_bytes, &fx.taker_1_id, "mailbox").unwrap();
		w.store.record_fill_spends(std::slice::from_ref(&fx.taker_1_id), &fx.rest_1_id).unwrap();
		assert_eq!(w.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "live");

		// 2. `superseded` coin (`lost` + `is_coin_superseded`).
		accept_board(&mut w, [0xe6; 32], &sup_rec, &sup_id);
		w.store.set_coin_state(&sup_id, "given", "participation").unwrap();
		w.store.wait_on_nonce(&[0xe6; 32]).unwrap();
		w.accept_coin(&unhex(&repl_rec).unwrap(), &repl_id, "mailbox").unwrap();
		assert_eq!(w.store.coin(&sup_id).unwrap().unwrap().state, "lost");
		assert!(w.store.is_coin_superseded(&sup_id).unwrap());

		// 3. `spent` coin.
		accept_board(&mut w, [0xe9; 32], &spent_rec, &spent_id);
		w.store.set_coin_spent(&spent_id, "prior transfer").unwrap();

		// 4. `exited` coin.
		accept_board(&mut w, [0xeb; 32], &exited_rec, &exited_id);
		w.store.set_coin_state(&exited_id, "exited", "unrolled").unwrap();

		// 5. Non-superseded, non-fill-spent `lost` coin.
		accept_board(&mut w, [0xed; 32], &lost_rec, &lost_id);
		w.store.set_coin_state(&lost_id, "lost", "dropped round").unwrap();

		// 6. A coin `lost` by its own exit, its exit kept as ended so.
		accept_board(&mut w, [0xd1; 32], &exit_lost_rec, &exit_lost_id);
		w.store.set_exit(&exit_lost_id, "lost", "{}", None).unwrap();
		w.store.set_coin_state(&exit_lost_id, "lost", "its channel was closed on the chain with nothing of its side at its key").unwrap();
		assert!(w.store.is_exit_lost(&w.store.coin(&exit_lost_id).unwrap().unwrap()).unwrap());
		assert!(!w.store.is_exit_lost(&w.store.coin(&lost_id).unwrap().unwrap()).unwrap());

		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w_genesis = w.genesis;
		let build_given_entry = |w: &Wallet, coin_id: &str, nonce: [u8; 32], tag: u8| -> (ValidCoin, Value, String, String, [u8; 32], [u8; 32]) {
			let kp = w.keys.leaf(&nonce).unwrap();
			let pk = kp.x_only_public_key().0;
			let row = w.store.coin(coin_id).unwrap().unwrap();
			let rec = Wallet::record_of(&row).unwrap();
			let valid = w.checked_as_held(&rec, &pk, &nonce, now).unwrap().valid;

			let make_part = |pstate: &str, out_nonce: [u8; 32], subtag: u8| -> (String, Value) {
				let out_pk = w.keys.leaf_xonly(&out_nonce).unwrap();
				let nb = MedianTime::from_consensus(1_800_000_000 + (tag as u32) * 10 + subtag as u32).unwrap();
				let delay = RelativeTime::from_units(254).unwrap();
				let wanted = vec![Wanted::Leaf {
					asset: valid.asset,
					value: valid.value - 1_000,
					template: Template::Vtxo1,
					owner: out_pk,
					owner_nonce: out_nonce,
					exit_delay: delay,
					order: None,
					landing: None,
					channel: None,
				}];
				let pid_bytes = participation_id(&w_genesis, &op, &[valid.id], &wanted, &[], Some(nb));
				let att = super::super::wallet::sign(&kp, &pid_bytes);
				let unlock = [0x40u8.wrapping_add(tag).wrapping_add(subtag); 32];
				let rtx = elements::Txid::from_byte_array([0x70u8.wrapping_add(tag).wrapping_add(subtag); 32]);
				let ff = Forfeit::new(valid.leaf, (valid.asset, valid.value), valid.id, unlock, connector_asset(rtx, 0), delay, 100).unwrap();
				let sig = super::super::wallet::sign(&kp, &ff.message().digest);
				let pid_hex = hex(&pid_bytes);
				let pjson = json!({
					"participation_id": pid_hex,
					"inputs": [coin_id],
					"outputs": [{
						"leaf": {
							"asset": valid.asset.to_string(),
							"value": (valid.value - 1_000).to_string(),
							"template": "vtxo-1",
							"owner": hex(&out_pk.serialize()),
							"owner_nonce": hex(&out_nonce),
							"exit_delay_units": 254,
						}
					}],
					"fees": [],
					"not_before": nb.to_consensus_u32(),
					"attestation": hex(att.as_ref()),
					"state": pstate,
					"unlock_hash": hex(&unlock),
					"returned": false,
					"forfeits": [{
						"round_txid": rtx.to_string(),
						"connector_vout": 0,
						"unlock_hash": hex(&unlock),
						"refund_delay_units": 254,
						"margin": "100",
						"owner_sig": hex(sig.as_ref()),
						"cosigned": false,
					}],
				});
				(pid_hex, pjson)
			};

			let out_nonce_iss = [0xf0u8.wrapping_add(tag); 32];
			let out_nonce_rel = [0xf8u8.wrapping_add(tag); 32];
			let (pid_iss, p_iss) = make_part("issued", out_nonce_iss, 1);
			let (pid_rel, p_rel) = make_part("released", out_nonce_rel, 2);

			// Owner-signed, operator-unsigned transfer (`state: "pending"`).
			let cpv = valid.value;
			let plan = TransferPlan { locks: vec![], checkpoint_exit: false, inputs: vec![(valid.clone(), cpv)], outputs: vec![] };
			let msg = plan.checkpoint_message(0).unwrap();
			let cp_sig = super::super::wallet::sign(&kp, &msg.digest);
			let transfer = json!({
				"transfer_id": format!("unsigned-tr-{}", tag),
				"checkpoint_value": cpv.to_string(),
				"checkpoint_sig": hex(cp_sig.as_ref()),
				"state": "pending",
			});

			let entry = json!({
				"leaf_id": coin_id,
				"given": [
					{"participation": p_iss},
					{"participation": p_rel},
					{"transfer": transfer},
				],
			});
			(valid, entry, pid_iss, pid_rel, out_nonce_iss, out_nonce_rel)
		};

		let empty_spenders = BTreeMap::new();
		let dead_cases = [
			(fx.taker_1_id.clone(), fx.taker_1_nonce, "spent", 1u8),
			(sup_id.clone(), [0xe6; 32], "lost", 2u8),
			(spent_id.clone(), [0xe9; 32], "spent", 3u8),
			(exited_id.clone(), [0xeb; 32], "exited", 4u8),
			(exit_lost_id.clone(), [0xd1; 32], "lost", 6u8),
		];
		for (cid, nonce, expected_state, tag) in &dead_cases {
			let (valid, entry, pid_iss, pid_rel, on_iss, on_rel) = build_given_entry(&w, cid, *nonce, *tag);
			w.restore_given(cid, &entry, &valid, now, &empty_spenders).unwrap();

			assert!(w.store.participation(&pid_iss).unwrap().is_none(),
				"dead terminal coin {} must not create issued participation row", cid);
			assert!(w.store.participation(&pid_rel).unwrap().is_none(),
				"dead terminal coin {} must not create released participation row", cid);
			assert!(w.store.nonce(&on_iss).unwrap().is_none(),
				"dead terminal coin {} must not record issued output nonce", cid);
			assert!(w.store.nonce(&on_rel).unwrap().is_none(),
				"dead terminal coin {} must not record released output nonce", cid);
			assert!(w.store.forfeits_of(cid).unwrap().is_empty(),
				"dead terminal coin {} must not record FOLLOWED forfeits", cid);
			let c_after = w.store.coin(cid).unwrap().unwrap();
			assert_eq!(c_after.state, *expected_state,
				"dead terminal coin {} must be in state {} (never sending)", cid, expected_state);
		}
		assert_eq!(
			w.store.coin(&fx.taker_1_id).unwrap().unwrap().spent_by.as_deref(),
			Some(format!("fill creating {}", fx.rest_1_id).as_str()),
			"fill_spent coin initially live must transition to spent with fill spender"
		);

		// Non-superseded, non-fill-spent `lost` coin: records verified signed forfeits
		// without creating a `forfeiting` participation, output nonce, or changing state.
		let (lost_valid, lost_entry, lost_pid_iss, lost_pid_rel, lost_on_iss, lost_on_rel) =
			build_given_entry(&w, &lost_id, [0xed; 32], 5u8);
		w.restore_given(&lost_id, &lost_entry, &lost_valid, now, &empty_spenders).unwrap();
		assert!(!w.store.forfeits_of(&lost_id).unwrap().is_empty(),
			"revivable lost coin must record its verified signed forfeits");
		assert!(w.store.participation(&lost_pid_iss).unwrap().is_none(),
			"revivable lost coin must not create forfeiting participation");
		assert!(w.store.participation(&lost_pid_rel).unwrap().is_none(),
			"revivable lost coin must not create forfeiting participation");
		assert!(w.store.nonce(&lost_on_iss).unwrap().is_none(),
			"revivable lost coin must not record output nonce");
		assert!(w.store.nonce(&lost_on_rel).unwrap().is_none(),
			"revivable lost coin must not record output nonce");
		assert_eq!(w.store.coin(&lost_id).unwrap().unwrap().state, "lost",
			"revivable lost coin must keep lost state (never sending or forfeited)");

		// `restore_participations` must credit zero outputs.
		let mut trees = BTreeMap::new();
		let (mut restored, mut not_recovered) = (vec![], vec![]);
		w.restore_participations(&mut trees, now, &mut restored, &mut not_recovered).unwrap();
		assert!(restored.is_empty(), "restore_participations must credit zero outputs");

		// Offboard-only `rebuild_participation` must NOT overwrite `lost`, `exited`, or superseded coins.
		let rtx = lost_tx.txid().to_string();
		let off_pid = "offboard-only-pid";
		let given_json = serde_json::to_string(&vec![sup_id.clone(), exited_id.clone(), lost_id.clone()]).unwrap();
		let wanted_json = json!([{"offboard": {"asset": asset_x.to_string(), "value": "100000", "script": "00"}}]).to_string();
		w.store.put_participation(off_pid, &json!({"restored": true}).to_string(), &given_json, &wanted_json).unwrap();
		w.store.set_participation(off_pid, "forfeiting", None, Some(&rtx)).unwrap();
		let st_rel = json!({"state": "released", "round": {"txid": rtx}, "outputs": []});
		let mut notes = vec![];
		w.rebuild_participation(&mut trees, now, &mut restored, &mut not_recovered, &mut notes, off_pid, &given_json, &wanted_json, Some(rtx), &st_rel,
			false).unwrap();
		assert_eq!(w.store.coin(&sup_id).unwrap().unwrap().state, "lost", "offboard rebuild must not overwrite superseded coin");
		assert_eq!(w.store.coin(&exited_id).unwrap().unwrap().state, "exited", "offboard rebuild must not overwrite exited coin");
		assert_eq!(w.store.coin(&lost_id).unwrap().unwrap().state, "lost", "offboard rebuild must not overwrite lost coin");
	}

	/// (a) When a held fill under `order_nonce` is already indexed in `fill_spent`
	/// and its chain base tx is subsequently unavailable, `held_fill_spender` must
	/// skip it (via `has_fill_spends_by`) so a later valid remainder `rest_2` is
	/// accepted cleanly;
	/// (b) an upgraded store with empty `history`, empty `fill_spent`, a held
	/// `CoinRecord::Fill`, and its input still `live` must mark the input `spent`
	/// and populate `fill_spent` on `restore_history_within`, and `held_fill_spender`
	/// must also mark held lineage inputs `spent` atomically on resolve.
	#[test]
	fn held_fill_spender_skips_indexed_fills_and_upgraded_store_backfills_on_empty_history() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0xef; 32]);
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();

		let full_node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone())), asset_x);
		let mut st = MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));

		// Build valid rows for `rest_1`, `rest_2`, and `rest_evil` using an online helper wallet.
		let w_build = test_wallet(&server, &full_node, genesis, op);
		let order_pk = w_build.keys.leaf_xonly(&fx.order_nonce).unwrap();
		let taker_pk = w_build.keys.leaf_xonly(&fx.taker_1_nonce).unwrap();
		let rest_1_rec = CoinRecord::from_bytes(&fx.rest_1_bytes).unwrap();
		let rest_1_row = w_build.row(&rest_1_rec, &w_build.checked_as_held(&rest_1_rec, &order_pk, &fx.order_nonce, now).unwrap(), "live", "").unwrap();
		let rest_2_rec = CoinRecord::from_bytes(&fx.rest_2_bytes).unwrap();
		let rest_2_row = w_build.row(&rest_2_rec, &w_build.checked_as_held(&rest_2_rec, &order_pk, &fx.order_nonce, now).unwrap(), "live", "").unwrap();
		let rest_evil_rec = CoinRecord::from_bytes(&fx.rest_evil_bytes).unwrap();
		let mut rest_evil_row = w_build.row(&rest_evil_rec, &w_build.checked_as_held(&rest_evil_rec, &order_pk, &fx.order_nonce, now).unwrap(), "spent", "").unwrap();
		rest_evil_row.spent_by = Some("swept".into());
		let taker_1_rec = CoinRecord::from_bytes(&fx.taker_1_bytes).unwrap();
		let taker_1_row = w_build.row(&taker_1_rec, &w_build.checked_as_held(&taker_1_rec, &taker_pk, &fx.taker_1_nonce, now).unwrap(), "live", "").unwrap();

		// Part (a1): `rest_1` is already indexed in `fill_spent` and its chain base txs
		// are subsequently unavailable on the node -> `held_fill_spender` must skip `rest_1`.
		let empty_node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![])), asset_x);
		let mut w_skip = test_wallet(&server, &empty_node, genesis, op);
		w_skip.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		w_skip.store.put_coin(&rest_1_row).unwrap();
		w_skip.store.use_nonce(&fx.order_nonce, &fx.rest_1_id).unwrap();
		w_skip.store.record_fill_spends(&[fx.order_0_id.clone(), fx.taker_1_id.clone()], &fx.rest_1_id).unwrap();
		assert_eq!(
			w_skip.held_fill_spender(&fx.rest_2_id, &fx.order_nonce, now).unwrap(),
			None,
			"already-indexed fill must be skipped by held_fill_spender even when its base txs are unavailable"
		);

		// Part (a2): End-to-end acceptance of `rest_2` succeeds even when an earlier
		// already-indexed fill (`rest_evil`) under the same `order_nonce` has its base
		// tx unavailable on the node.
		let evil_bases: BTreeSet<String> = fx.rest_evil_entry["bases"].as_array().unwrap().iter()
			.filter_map(|b| b["txid"].as_str().map(str::to_string)).collect();
		let rest_2_bases: BTreeSet<String> = fx.rest_2_entry["bases"].as_array().unwrap().iter()
			.filter_map(|b| b["txid"].as_str().map(str::to_string)).collect();
		let txs_without_evil: Vec<_> = fx.txs.iter()
			.filter(|tx| rest_2_bases.contains(&tx.txid().to_string()) || !evil_bases.contains(&tx.txid().to_string()))
			.cloned().collect();
		let node_no_evil = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(txs_without_evil)), asset_x);
		let mut w_accept = test_wallet(&server, &node_no_evil, genesis, op);
		*w_accept.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w_accept.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		w_accept.store.put_coin(&rest_evil_row).unwrap();
		w_accept.store.record_fill_spends(std::slice::from_ref(&fx.evil_order_id), &fx.rest_evil_id).unwrap();
		w_accept.store.put_coin(&rest_1_row).unwrap();
		w_accept.store.use_nonce(&fx.order_nonce, &fx.rest_1_id).unwrap();
		w_accept.store.record_fill_spends(&[fx.order_0_id.clone(), fx.taker_1_id.clone()], &fx.rest_1_id).unwrap();

		w_accept.accept_coin(&fx.rest_2_bytes, &fx.rest_2_id, "mailbox").unwrap();
		assert_eq!(w_accept.store.coin(&fx.rest_2_id).unwrap().unwrap().state, "live");
		assert_eq!(w_accept.store.coin(&fx.rest_1_id).unwrap().unwrap().state, "spent");

		// Part (b1): Upgraded store with empty `history`, empty `fill_spent`, held
		// `rest_2` (`CoinRecord::Fill`), and its input `taker_1` still `live` ->
		// `restore_history_within` must populate `fill_spent` and mark `taker_1` `spent`.
		let mut w_up = test_wallet(&server, &full_node, genesis, op);
		*w_up.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w_up.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		w_up.store.put_coin(&rest_2_row).unwrap();
		w_up.store.use_nonce(&fx.order_nonce, &fx.rest_2_id).unwrap();
		w_up.store.put_nonce(&fx.taker_1_nonce, &taker_pk.serialize(), "board").unwrap();
		w_up.store.put_coin(&taker_1_row).unwrap();
		w_up.store.use_nonce(&fx.taker_1_nonce, &fx.taker_1_id).unwrap();
		assert!(w_up.history().unwrap().is_empty());
		assert!(w_up.store.fill_spent_by(&fx.taker_1_id).unwrap().is_none());
		assert_eq!(w_up.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "live");

		assert!(w_up.restore_history_within(None).unwrap().is_none());
		assert_eq!(w_up.store.fill_spent_by(&fx.taker_1_id).unwrap().as_deref(), Some(fx.rest_2_id.as_str()),
			"restore_history_within must backfill fill_spent even when history is empty");
		assert_eq!(w_up.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "spent",
			"restore_history_within must mark still-live fill inputs spent on upgraded stores");

		// Part (b2): `held_fill_spender` resolving an unindexed fill must also atomically
		// mark all held lineage inputs `spent`.
		let mut w_hfs = test_wallet(&server, &full_node, genesis, op);
		w_hfs.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		w_hfs.store.put_coin(&rest_2_row).unwrap();
		w_hfs.store.use_nonce(&fx.order_nonce, &fx.rest_2_id).unwrap();
		w_hfs.store.put_nonce(&fx.taker_1_nonce, &taker_pk.serialize(), "board").unwrap();
		w_hfs.store.put_coin(&taker_1_row).unwrap();
		w_hfs.store.use_nonce(&fx.taker_1_nonce, &fx.taker_1_id).unwrap();
		assert_eq!(w_hfs.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "live");

		let spender = w_hfs.held_fill_spender(&fx.order_0_id, &fx.order_nonce, now).unwrap();
		assert_eq!(spender.as_deref(), Some(fx.rest_2_id.as_str()));
		assert_eq!(w_hfs.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "spent",
			"held_fill_spender must atomically mark held lineage inputs spent when indexing a fill");
		assert_eq!(w_hfs.store.fill_spent_by(&fx.taker_1_id).unwrap().as_deref(), Some(fx.rest_2_id.as_str()));
	}

	/// (a) When `open_gate` sets `CAUGHT_UP = "0"` and page 0 fails (`had_pass == false`,
	/// `pass.pages == 0`), `catch_up_within` must schedule `pass_retry_after` so
	/// `catch_up_due() == false` instead of looping on `CAUGHT_UP == "0"`;
	/// (b) when a non-settled `leaf_data` call fails while a `fast_retry` id exists,
	/// `fast_retry` must NOT be decremented and `catch_up_due()` must be `false`.
	#[test]
	fn catch_up_first_page_open_gate_and_non_settled_failures_backoff_cleanly() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();

		let (id_1, _r1, _e1, tx_1) = make_board_coin(genesis, op, asset, [0xf1; 32], [0xf2; 32], 130_000);
		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![tx_1])), asset);

		// Part (a): settled operator returning HTTP 500 on page 0 after `open_gate`.
		let op_settled_err = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"leaf_data": {"page": 50, "held": 50, "leaf_ids": 50, "epoch": "ep1"},
			}),
			vec![],
			500,
			json!({"error": "temporary failure"}),
		))));
		let mut w1 = test_wallet(&op_settled_err, &node, genesis, op);
		*w1.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w1.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		assert!(w1.record_untaken_for_retry(std::slice::from_ref(&id_1), true, false).unwrap());
		assert_eq!(w1.store.meta(CAUGHT_UP).unwrap().as_deref(), Some("0"));
		assert!(w1.catch_up_due().unwrap());

		assert!(w1.catch_up_within(None).is_err());
		let r1 = w1.catch_up_read().unwrap();
		assert!(r1.pass.is_none(), "page 0 failure with had_pass==false leaves pass None");
		assert!(r1.pass_retry_after.is_some_and(|t| t > unix_now()),
			"first-page failure after open_gate must schedule pass_retry_after");
		assert!(!w1.catch_up_due().unwrap(),
			"catch_up_due must return false during backoff even when CAUGHT_UP == 0");

		// Part (b): non-settled operator (`leaf_data` absent in `info`) returning HTTP 500
		// while a `fast_retry` id exists.
		let op_legacy_err = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({
				"genesis_hash": genesis.to_string(),
				"operator": op.to_string(),
				"keepers": {"keys": [], "required": 0},
			}),
			vec![],
			500,
			json!({"error": "temporary failure"}),
		))));
		let mut w2 = test_wallet(&op_legacy_err, &node, genesis, op);
		*w2.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w2.store.set_meta(CAUGHT_UP, "1800000000").unwrap();
		assert!(w2.record_untaken_for_retry(std::slice::from_ref(&id_1), false, true).unwrap());
		assert_eq!(w2.catch_up_read().unwrap().fast_retry.get(&id_1).copied(), Some(UNTAKEN_FAST_RETRIES));
		assert!(w2.catch_up_due().unwrap());

		assert!(w2.catch_up_within(None).is_err());
		let r2 = w2.catch_up_read().unwrap();
		assert_eq!(r2.fast_retry.get(&id_1).copied(), Some(UNTAKEN_FAST_RETRIES),
			"non-settled leaf_data error must NOT decrement unrelated fast_retry allowances");
		assert!(r2.pass_retry_after.is_some_and(|t| t > unix_now()),
			"non-settled failure must schedule pass_retry_after");
		assert!(!w2.catch_up_due().unwrap(),
			"non-settled failure must back off even while a fast_retry id exists");
	}

	/// In a linear chain `[order_0, rest_1]`, a permanent failure on ancestor
	/// `order_0` inside `commit_prepared_chain` (salt collision or already held)
	/// must refuse `order_0` while still committing the valid maximum `rest_1`
	/// (and recording `fill_spent` for `order_0`). By contrast, a permanent
	/// failure on `rest_1` itself must keep existing behavior (refusing `rest_1`
	/// and leaving `order_0` as a passing sibling miss).
	#[test]
	fn permanently_failing_chain_ancestor_does_not_block_valid_maximum() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0xf3; 32]);
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone())), asset_x);
		let mut st = MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));

		// Case (a): ancestor `order_0` collides on salt inside `commit_prepared_chain`.
		let mut w1 = test_wallet(&server, &node, genesis, op);
		*w1.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let mut trees = BTreeMap::new();
		let p_order_0 = w1.prepare_restore_coin(&fx.order_0_entry, &mut trees, now).unwrap().expect("order_0");
		let p_rest_1 = w1.prepare_restore_coin(&fx.rest_1_entry, &mut trees, now).unwrap().expect("rest_1");

		let decoy_nonce = [0xf4; 32];
		let decoy_pk = w1.keys.leaf_xonly(&decoy_nonce).unwrap();
		let mut decoy_row = p_order_0.row.clone();
		decoy_row.leaf_id = hex(&[0xac; 32]);
		decoy_row.owner_nonce = decoy_nonce;
		w1.store.put_nonce(&decoy_nonce, &decoy_pk.serialize(), "board").unwrap();
		w1.store.put_coin(&decoy_row).unwrap();
		w1.store.use_nonce(&decoy_nonce, &decoy_row.leaf_id).unwrap();

		let (mut restored, mut not_recovered) = (vec![], vec![]);
		let mut misses = BTreeMap::new();
		let mut fill_spent_prior = vec![];
		let mut taken = BTreeMap::new();
		let committed = w1.commit_prepared_chain_group(
			vec![p_order_0, p_rest_1],
			now,
			false,
			&mut restored,
			&mut not_recovered,
			&mut misses,
			&mut fill_spent_prior,
			&mut taken,
		).unwrap();
		assert!(committed, "valid maximum must commit after dropping permanently failing ancestor");
		assert!(misses.get(&fx.order_0_id).is_some_and(|ms| !ms.is_empty() && ms.iter().all(|m| !m.passing)),
			"colliding ancestor must be permanently refused");
		assert!(!misses.contains_key(&fx.rest_1_id), "valid maximum must have no miss");
		assert!(w1.store.coin(&fx.order_0_id).unwrap().is_none());
		assert_eq!(w1.store.coin(&fx.rest_1_id).unwrap().expect("valid maximum committed").state, "live");
		assert_eq!(w1.store.fill_spent_by(&fx.order_0_id).unwrap().as_deref(), Some(fx.rest_1_id.as_str()),
			"valid maximum must record fill_spent for dropped ancestor");
		assert!(taken.contains_key(&fx.rest_1_id));

		// Case (b): ancestor `order_0` is already held inside `commit_prepared_chain`.
		let mut w2 = test_wallet(&server, &node, genesis, op);
		*w2.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let mut trees2 = BTreeMap::new();
		let p_order_0_b = w2.prepare_restore_coin(&fx.order_0_entry, &mut trees2, now).unwrap().expect("order_0");
		let p_rest_1_b = w2.prepare_restore_coin(&fx.rest_1_entry, &mut trees2, now).unwrap().expect("rest_1");
		let order_pk = w2.keys.leaf_xonly(&fx.order_nonce).unwrap();
		w2.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		w2.store.put_coin(&p_order_0_b.row).unwrap();
		w2.store.use_nonce(&fx.order_nonce, &fx.order_0_id).unwrap();

		let (mut restored2, mut not_recovered2) = (vec![], vec![]);
		let mut misses2 = BTreeMap::new();
		let mut fill_spent_prior2 = vec![];
		let mut taken2 = BTreeMap::new();
		let committed2 = w2.commit_prepared_chain_group(
			vec![p_order_0_b, p_rest_1_b],
			now,
			false,
			&mut restored2,
			&mut not_recovered2,
			&mut misses2,
			&mut fill_spent_prior2,
			&mut taken2,
		).unwrap();
		assert!(committed2, "valid maximum must commit when ancestor is already held");
		assert!(misses2.get(&fx.order_0_id).is_some_and(|ms| !ms.is_empty() && ms.iter().all(|m| !m.passing)));
		assert_eq!(w2.store.coin(&fx.rest_1_id).unwrap().expect("valid maximum committed").state, "live");
		assert_eq!(w2.store.coin(&fx.order_0_id).unwrap().unwrap().state, "spent",
			"valid maximum fill_spent must mark already-held ancestor spent");

		// Case (c): maximum `rest_1` itself collides on salt -> neither commits,
		// `rest_1` gets a permanent miss and `order_0` gets a passing sibling miss.
		let mut w3 = test_wallet(&server, &node, genesis, op);
		*w3.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let mut trees3 = BTreeMap::new();
		let p_order_0_c = w3.prepare_restore_coin(&fx.order_0_entry, &mut trees3, now).unwrap().expect("order_0");
		let p_rest_1_c = w3.prepare_restore_coin(&fx.rest_1_entry, &mut trees3, now).unwrap().expect("rest_1");
		let decoy_nonce3 = [0xf5; 32];
		let decoy_pk3 = w3.keys.leaf_xonly(&decoy_nonce3).unwrap();
		let mut decoy_row3 = p_rest_1_c.row.clone();
		decoy_row3.leaf_id = hex(&[0xad; 32]);
		decoy_row3.owner_nonce = decoy_nonce3;
		w3.store.put_nonce(&decoy_nonce3, &decoy_pk3.serialize(), "board").unwrap();
		w3.store.put_coin(&decoy_row3).unwrap();
		w3.store.use_nonce(&decoy_nonce3, &decoy_row3.leaf_id).unwrap();

		let (mut restored3, mut not_recovered3) = (vec![], vec![]);
		let mut misses3 = BTreeMap::new();
		let mut fill_spent_prior3 = vec![];
		let mut taken3 = BTreeMap::new();
		let committed3 = w3.commit_prepared_chain_group(
			vec![p_order_0_c, p_rest_1_c],
			now,
			false,
			&mut restored3,
			&mut not_recovered3,
			&mut misses3,
			&mut fill_spent_prior3,
			&mut taken3,
		).unwrap();
		assert!(!committed3);
		assert!(misses3.get(&fx.rest_1_id).is_some_and(|ms| !ms.is_empty() && ms.iter().all(|m| !m.passing)));
		assert!(misses3.get(&fx.order_0_id).is_some_and(|ms| !ms.is_empty() && ms.iter().all(|m| m.passing)));
		assert!(w3.store.coin(&fx.order_0_id).unwrap().is_none());
		assert!(w3.store.coin(&fx.rest_1_id).unwrap().is_none());
	}

	/// Two outputs of the same partial fill (e.g. `FillLeaf::Rest` and
	/// `FillLeaf::Credit`) share identical `fill_spent_ids`. Both must remain
	/// indexed (`has_fill_spends_by == true`), `restore_history_within` with
	/// empty history must make zero chain RPCs, and `held_fill_spender` must
	/// skip the second output even when its base transactions are unavailable so
	/// a later remainder `rest_2` is accepted cleanly.
	#[test]
	fn two_outputs_of_same_fill_stay_indexed_and_avoid_backfill_rpcs() {
		use arca_covenant::transfer::{FillCoin, FillLeaf};

		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0xf6; 32]);
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let credit_nonce = [0x91u8; 32];

		let full_node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(fx.txs.clone())), asset_x);
		let mut st = MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));

		let w_build = test_wallet(&server, &full_node, genesis, op);
		let order_pk = w_build.keys.leaf_xonly(&fx.order_nonce).unwrap();
		let credit_pk = w_build.keys.leaf_xonly(&credit_nonce).unwrap();

		let rest_1_rec = CoinRecord::from_bytes(&fx.rest_1_bytes).unwrap();
		let CoinRecord::Fill(rest_1_fc) = &rest_1_rec else { panic!("expected fill") };
		let credit_1_rec = CoinRecord::Fill(Box::new(FillCoin {
			fill: rest_1_fc.fill.clone(),
			index: 0,
			leaf: FillLeaf::Credit { owner_nonce: credit_nonce },
		}));
		let rest_1_chk = w_build.checked_as_held(&rest_1_rec, &order_pk, &fx.order_nonce, now).unwrap();
		let credit_1_chk = w_build.checked_as_held(&credit_1_rec, &credit_pk, &credit_nonce, now).unwrap();
		let rest_1_row = w_build.row(&rest_1_rec, &rest_1_chk, "live", "").unwrap();
		let credit_1_row = w_build.row(&credit_1_rec, &credit_1_chk, "live", "").unwrap();
		let credit_1_id = credit_1_row.leaf_id.clone();
		let spent_1: Vec<String> = fill_spent_ids(&rest_1_chk.valid).into_iter().collect();
		assert_eq!(
			fill_spent_ids(&credit_1_chk.valid),
			fill_spent_ids(&rest_1_chk.valid),
			"both outputs of the same fill must share identical fill_spent_ids"
		);

		let rest_evil_rec = CoinRecord::from_bytes(&fx.rest_evil_bytes).unwrap();
		let CoinRecord::Fill(rest_evil_fc) = &rest_evil_rec else { panic!("expected evil fill") };
		let credit_evil_rec = CoinRecord::Fill(Box::new(FillCoin {
			fill: rest_evil_fc.fill.clone(),
			index: 0,
			leaf: FillLeaf::Credit { owner_nonce: credit_nonce },
		}));
		let rest_evil_chk = w_build.checked_as_held(&rest_evil_rec, &order_pk, &fx.order_nonce, now).unwrap();
		let credit_evil_chk = w_build.checked_as_held(&credit_evil_rec, &credit_pk, &credit_nonce, now).unwrap();
		let mut rest_evil_row = w_build.row(&rest_evil_rec, &rest_evil_chk, "spent", "").unwrap();
		rest_evil_row.spent_by = Some("swept".into());
		let credit_evil_row = w_build.row(&credit_evil_rec, &credit_evil_chk, "live", "").unwrap();
		let credit_evil_id = credit_evil_row.leaf_id.clone();
		let spent_evil: Vec<String> = fill_spent_ids(&rest_evil_chk.valid).into_iter().collect();

		// Part (a): Store holds both outputs of the same fill (`rest_1` + `credit_1`)
		// recorded with identical `spent_ids`. Both must report `has_fill_spends_by == true`,
		// `restore_history_within` with empty history must make ZERO chain RPCs, and
		// `held_fill_spender` must skip both even when the node has no base txs.
		let empty_node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![])), asset_x);
		let mut w = test_wallet(&server, &empty_node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		w.store.put_coin(&rest_1_row).unwrap();
		w.store.use_nonce(&fx.order_nonce, &fx.rest_1_id).unwrap();
		w.store.put_nonce(&credit_nonce, &credit_pk.serialize(), "credit").unwrap();
		w.store.put_coin(&credit_1_row).unwrap();
		w.store.use_nonce(&credit_nonce, &credit_1_id).unwrap();

		w.store.record_fill_spends(&spent_1, &fx.rest_1_id).unwrap();
		w.store.record_fill_spends(&spent_1, &credit_1_id).unwrap();
		assert!(w.store.has_fill_spends_by(&fx.rest_1_id).unwrap(),
			"first fill output must report has_fill_spends_by == true");
		assert!(w.store.has_fill_spends_by(&credit_1_id).unwrap(),
			"second fill output sharing spent_ids must also report has_fill_spends_by == true");

		let calls_before = w.chain.calls().0;
		assert!(w.restore_history_within(None).unwrap().is_none());
		assert_eq!(w.chain.calls().0, calls_before,
			"backfill_unindexed_fills must make zero chain RPCs when both fill outputs are indexed");

		assert_eq!(
			w.held_fill_spender(&fx.rest_2_id, &fx.order_nonce, now).unwrap(),
			None,
			"held_fill_spender must skip second output of an indexed fill even when base txs are unavailable"
		);

		// Part (b): End-to-end acceptance of `rest_2` succeeds when holding both outputs
		// (`rest_evil` + `credit_evil`) of an earlier indexed fill whose base txs are
		// unavailable on the node.
		let evil_bases: BTreeSet<String> = fx.rest_evil_entry["bases"].as_array().unwrap().iter()
			.filter_map(|b| b["txid"].as_str().map(str::to_string)).collect();
		let rest_2_bases: BTreeSet<String> = fx.rest_2_entry["bases"].as_array().unwrap().iter()
			.filter_map(|b| b["txid"].as_str().map(str::to_string)).collect();
		let txs_without_evil: Vec<_> = fx.txs.iter()
			.filter(|tx| rest_2_bases.contains(&tx.txid().to_string()) || !evil_bases.contains(&tx.txid().to_string()))
			.cloned().collect();
		let node_no_evil = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(txs_without_evil)), asset_x);
		let mut w2 = test_wallet(&server, &node_no_evil, genesis, op);
		*w2.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w2.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		w2.store.put_coin(&rest_evil_row).unwrap();
		w2.store.record_fill_spends(&spent_evil, &fx.rest_evil_id).unwrap();
		w2.store.put_nonce(&credit_nonce, &credit_pk.serialize(), "credit").unwrap();
		w2.store.put_coin(&credit_evil_row).unwrap();
		w2.store.use_nonce(&credit_nonce, &credit_evil_id).unwrap();
		w2.store.record_fill_spends(&spent_evil, &credit_evil_id).unwrap();
		w2.store.put_coin(&rest_1_row).unwrap();
		w2.store.use_nonce(&fx.order_nonce, &fx.rest_1_id).unwrap();
		w2.store.record_fill_spends(&spent_1, &fx.rest_1_id).unwrap();

		w2.accept_coin(&fx.rest_2_bytes, &fx.rest_2_id, "mailbox").unwrap();
		assert_eq!(w2.store.coin(&fx.rest_2_id).unwrap().unwrap().state, "live");
		assert_eq!(w2.store.coin(&fx.rest_1_id).unwrap().unwrap().state, "spent");
	}

	/// Already-indexed `fill_spent` coins that are still `live` are repaired to
	/// `spent` with zero RPCs on `restore_history_within`, while `exited` and
	/// `lost` coins are preserved across `restore_history_within`,
	/// `held_fill_spender`, `restore_given`, and `restore_participation`. An
	/// unreachable node during unindexed fill backfill must not fail
	/// `restore_history_within`.
	#[test]
	fn already_indexed_fill_spent_repairs_live_preserves_exited_and_backfill_ignores_node_error() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let asset_x = AssetId::from_slice(&[9; 32]).unwrap();
		let asset_y = AssetId::from_slice(&[10; 32]).unwrap();
		let fx = make_order_and_fills(genesis, &op_kp, asset_x, asset_y, [0xf7; 32]);
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();

		let (ex_id, ex_rec, _ee, ex_tx) = make_board_coin(genesis, op, asset_x, [0xf8; 32], [0xf9; 32], 140_000);
		let (lost_id, lost_rec, _le, lost_tx) = make_board_coin(genesis, op, asset_x, [0xfa; 32], [0xfb; 32], 141_000);
		let mut all_txs = fx.txs.clone();
		all_txs.extend([ex_tx, lost_tx]);
		let full_node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(all_txs)), asset_x);
		let mut st = MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		);
		st.tree_response = Some((200, fx.tree_json.clone()));
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(st)));

		// Part (a): Seed `fill_spent` pointing at a `live` input (`taker_1`), an
		// `exited` input (`ex_id`), and a `lost` input (`lost_id`) with empty history.
		let mut w = test_wallet(&server, &full_node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		let taker_pk = w.keys.leaf_xonly(&fx.taker_1_nonce).unwrap();
		w.store.put_nonce(&fx.taker_1_nonce, &taker_pk.serialize(), "board").unwrap();
		w.accept_coin(&fx.taker_1_bytes, &fx.taker_1_id, "mailbox").unwrap();
		let ex_pk = w.keys.leaf_xonly(&[0xf8; 32]).unwrap();
		w.store.put_nonce(&[0xf8; 32], &ex_pk.serialize(), "board").unwrap();
		w.accept_coin(&unhex(&ex_rec).unwrap(), &ex_id, "mailbox").unwrap();
		w.store.set_coin_state(&ex_id, "exited", "unrolled").unwrap();
		let lost_pk = w.keys.leaf_xonly(&[0xfa; 32]).unwrap();
		w.store.put_nonce(&[0xfa; 32], &lost_pk.serialize(), "board").unwrap();
		w.accept_coin(&unhex(&lost_rec).unwrap(), &lost_id, "mailbox").unwrap();
		w.store.set_coin_state(&lost_id, "lost", "dropped round").unwrap();

		w.store.record_fill_spends(&[fx.taker_1_id.clone(), ex_id.clone(), lost_id.clone()], &fx.rest_1_id).unwrap();

		let calls_before = w.chain.calls().0;
		assert!(w.restore_history_within(None).unwrap().is_none());
		assert_eq!(w.chain.calls().0, calls_before,
			"repairing already-indexed fill_spent coins must make zero chain RPCs");
		let taker_after = w.store.coin(&fx.taker_1_id).unwrap().unwrap();
		assert_eq!(taker_after.state, "spent", "already-indexed fill_spent live coin must be repaired to spent");
		assert_eq!(taker_after.spent_by.as_deref(), Some(format!("fill creating {}", fx.rest_1_id).as_str()));
		assert_eq!(w.store.coin(&ex_id).unwrap().unwrap().state, "exited",
			"already-indexed fill_spent exited coin must remain exited");
		assert_eq!(w.store.coin(&lost_id).unwrap().unwrap().state, "lost",
			"already-indexed fill_spent lost coin must remain lost");

		// Part (b): `restore_given` and `restore_participation` must also keep an
		// `exited` fill-spent coin `exited` (never rewriting it to `spent`).
		let ex_kp = w.keys.leaf(&[0xf8; 32]).unwrap();
		let ex_row = w.store.coin(&ex_id).unwrap().unwrap();
		let ex_valid = w.checked_as_held(&Wallet::record_of(&ex_row).unwrap(), &ex_pk, &[0xf8; 32], now).unwrap().valid;
		let cpv = ex_valid.value;
		let plan = TransferPlan { locks: vec![], checkpoint_exit: false, inputs: vec![(ex_valid.clone(), cpv)], outputs: vec![] };
		let cp_sig = super::super::wallet::sign(&ex_kp, &plan.checkpoint_message(0).unwrap().digest);
		let delay = RelativeTime::from_units(254).unwrap();
		let out_nonce = [0xfc; 32];
		let out_pk = w.keys.leaf_xonly(&out_nonce).unwrap();
		let nb = MedianTime::from_consensus(1_800_000_050).unwrap();
		let wanted = vec![Wanted::Leaf {
			asset: ex_valid.asset,
			value: ex_valid.value - 1_000,
			template: Template::Vtxo1,
			owner: out_pk,
			owner_nonce: out_nonce,
			exit_delay: delay,
			order: None,
			landing: None,
			channel: None,
		}];
		let pid_bytes = participation_id(&w.genesis, &op, &[ex_valid.id], &wanted, &[], Some(nb));
		let att = super::super::wallet::sign(&ex_kp, &pid_bytes);
		let pjson = json!({
			"participation_id": hex(&pid_bytes),
			"inputs": [ex_id],
			"outputs": [{
				"leaf": {
					"asset": ex_valid.asset.to_string(),
					"value": (ex_valid.value - 1_000).to_string(),
					"template": "vtxo-1",
					"owner": hex(&out_pk.serialize()),
					"owner_nonce": hex(&out_nonce),
					"exit_delay_units": 254,
				}
			}],
			"fees": [],
			"not_before": nb.to_consensus_u32(),
			"attestation": hex(att.as_ref()),
			"state": "released",
			"unlock_hash": hex(&[0x55; 32]),
			"returned": false,
			"forfeits": [],
		});
		let entry = json!({
			"leaf_id": ex_id,
			"given": [
				{"participation": pjson},
				{"transfer": {
					"transfer_id": "tr-exited-fill",
					"checkpoint_value": cpv.to_string(),
					"checkpoint_sig": hex(cp_sig.as_ref()),
					"state": "signed",
				}},
			],
		});
		w.restore_given(&ex_id, &entry, &ex_valid, now, &BTreeMap::new()).unwrap();
		assert_eq!(w.store.coin(&ex_id).unwrap().unwrap().state, "exited",
			"restore_given and restore_participation must preserve exited state on fill_spent coins");

		// Part (c): `held_fill_spender` early hit repairs a `live` coin while
		// preserving `exited`.
		w.store.set_coin_state(&fx.taker_1_id, "live", "").unwrap();
		assert_eq!(w.held_fill_spender(&fx.taker_1_id, &fx.taker_1_nonce, now).unwrap().as_deref(), Some(fx.rest_1_id.as_str()));
		assert_eq!(w.store.coin(&fx.taker_1_id).unwrap().unwrap().state, "spent");
		assert_eq!(w.held_fill_spender(&ex_id, &[0xf8; 32], now).unwrap().as_deref(), Some(fx.rest_1_id.as_str()));
		assert_eq!(w.store.coin(&ex_id).unwrap().unwrap().state, "exited");

		// Part (d): Unreachable node during unindexed fill backfill must NOT fail
		// `restore_history_within`.
		let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let dead_node_url = format!("http://{}/", closed_listener.local_addr().unwrap());
		drop(closed_listener);
		let order_pk = w.keys.leaf_xonly(&fx.order_nonce).unwrap();
		let rest_2_rec = CoinRecord::from_bytes(&fx.rest_2_bytes).unwrap();
		let rest_2_row = w.row(&rest_2_rec, &w.checked_as_held(&rest_2_rec, &order_pk, &fx.order_nonce, now).unwrap(), "live", "").unwrap();

		let mut w_dead = test_wallet(&server, &dead_node_url, genesis, op);
		*w_dead.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));
		w_dead.store.put_nonce(&fx.order_nonce, &order_pk.serialize(), "resting order").unwrap();
		w_dead.store.put_coin(&rest_2_row).unwrap();
		w_dead.store.use_nonce(&fx.order_nonce, &fx.rest_2_id).unwrap();
		assert!(!w_dead.store.has_fill_spends_by(&fx.rest_2_id).unwrap());
		assert!(w_dead.restore_history_within(None).unwrap().is_none(),
			"node error during unindexed fill backfill must not fail restore_history_within");
	}

	/// A non-superseded `lost` coin in `restore_given` served with an unsigned
	/// transfer must stay `lost` (never `sending`), and so must one served with
	/// a `"signed"` transfer that carries no signature of the operator's,
	/// whereas a transfer the operator co-signed must mark it `spent` so
	/// `can_revive_lost_coin` can no longer revive it. Also verifies
	/// `catch_up_due` ignores a `pass_retry_after` further in the future than
	/// `CATCH_UP_EVERY` (backwards clock jump).
	#[test]
	fn restore_given_marks_revivable_lost_spent_on_signed_transfer_and_clamps_pass_retry_after() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap().x_only_public_key().0;
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();

		let lost_nonce = [0x61; 32];
		let (lost_id, lost_rec, _le, lost_tx) = make_board_coin(genesis, op, asset, lost_nonce, [0x62; 32], 150_000);
		let sup_nonce = [0x63; 32];
		let (sup_id, sup_rec, _se, sup_tx) = make_board_coin(genesis, op, asset, sup_nonce, [0x64; 32], 151_000);
		let (repl_id, repl_rec, _re, repl_tx) = make_board_coin(genesis, op, asset, sup_nonce, [0x65; 32], 152_000);
		let exit_lost_nonce = [0x67; 32];
		let (exit_lost_id, exit_lost_rec, _xe, exit_lost_tx) = make_board_coin(genesis, op, asset, exit_lost_nonce, [0x68; 32], 153_000);

		let node = mock_dynamic_node(std::sync::Arc::new(std::sync::Mutex::new(vec![lost_tx, sup_tx, repl_tx, exit_lost_tx])), asset);
		let server = mock_dynamic_operator(std::sync::Arc::new(std::sync::Mutex::new(MockOpState::new(
			json!({"genesis_hash": genesis.to_string(), "operator": op.to_string(), "keepers": {"keys": [], "required": 0}}),
			vec![], 200, json!({}),
		))));
		let mut w = test_wallet(&server, &node, genesis, op);
		*w.witnessed.borrow_mut() = Some((web_time::Instant::now(), json!({"ok": true})));

		// Set up a revivable (non-superseded) `lost` coin.
		let lost_pk = w.keys.leaf_xonly(&lost_nonce).unwrap();
		w.store.put_nonce(&lost_nonce, &lost_pk.serialize(), "board").unwrap();
		w.accept_coin(&unhex(&lost_rec).unwrap(), &lost_id, "mailbox").unwrap();
		w.store.set_coin_state(&lost_id, "lost", "dropped round").unwrap();
		assert!(w.store.can_revive_lost_coin(&w.store.coin(&lost_id).unwrap().unwrap()).unwrap());

		// Set up a superseded `lost` coin.
		let sup_pk = w.keys.leaf_xonly(&sup_nonce).unwrap();
		w.store.put_nonce(&sup_nonce, &sup_pk.serialize(), "board").unwrap();
		w.accept_coin(&unhex(&sup_rec).unwrap(), &sup_id, "mailbox").unwrap();
		w.store.set_coin_state(&sup_id, "given", "participation").unwrap();
		w.store.wait_on_nonce(&sup_nonce).unwrap();
		w.accept_coin(&unhex(&repl_rec).unwrap(), &repl_id, "mailbox").unwrap();
		assert_eq!(w.store.coin(&sup_id).unwrap().unwrap().state, "lost");
		assert!(w.store.is_coin_superseded(&sup_id).unwrap());

		// Set up a coin `lost` by its own exit.
		let exit_lost_pk = w.keys.leaf_xonly(&exit_lost_nonce).unwrap();
		w.store.put_nonce(&exit_lost_nonce, &exit_lost_pk.serialize(), "board").unwrap();
		w.accept_coin(&unhex(&exit_lost_rec).unwrap(), &exit_lost_id, "mailbox").unwrap();
		w.store.set_exit(&exit_lost_id, "lost", "{}", None).unwrap();
		w.store.set_coin_state(&exit_lost_id, "lost", "its channel was closed on the chain with nothing of its side at its key").unwrap();
		assert!(!w.store.can_revive_lost_coin(&w.store.coin(&exit_lost_id).unwrap().unwrap()).unwrap());

		// A transfer of coin `cid` as the server serves it: its owner's checkpoint
		// signature, and with `cosigned` the operator's over the same message.
		let build_transfer_entry = |w: &Wallet, cid: &str, nonce: [u8; 32], tid: &str, tstate: &str, cosigned: bool| -> (ValidCoin, Value) {
			let kp = w.keys.leaf(&nonce).unwrap();
			let pk = kp.x_only_public_key().0;
			let row = w.store.coin(cid).unwrap().unwrap();
			let valid = w.checked_as_held(&Wallet::record_of(&row).unwrap(), &pk, &nonce, now).unwrap().valid;
			let cpv = valid.value;
			let plan = TransferPlan { locks: vec![], checkpoint_exit: false, inputs: vec![(valid.clone(), cpv)], outputs: vec![] };
			let digest = plan.checkpoint_message(0).unwrap().digest;
			let cp_sig = super::super::wallet::sign(&kp, &digest);
			let mut entry = json!({
				"leaf_id": cid,
				"given": [{
					"transfer": {
						"transfer_id": tid,
						"checkpoint_value": cpv.to_string(),
						"checkpoint_sig": hex(cp_sig.as_ref()),
						"state": tstate,
					}
				}],
			});
			if cosigned {
				entry["given"][0]["transfer"]["checkpoint_operator_sig"] = json!(operator_cosig(7, &digest));
			}
			(valid, entry)
		};

		// 1. Unsigned (`pending`) transfer on revivable `lost` coin leaves it `lost`,
		//    and so does one the server calls `signed` without the operator's signature.
		let (lost_valid, unsigned_entry) = build_transfer_entry(&w, &lost_id, lost_nonce, "tr-lost-unsigned", "pending", false);
		w.restore_given(&lost_id, &unsigned_entry, &lost_valid, now, &BTreeMap::new()).unwrap();
		assert_eq!(w.store.coin(&lost_id).unwrap().unwrap().state, "lost",
			"unsigned transfer must not turn a lost coin into sending");
		assert!(w.store.can_revive_lost_coin(&w.store.coin(&lost_id).unwrap().unwrap()).unwrap());
		let (_, said_signed_entry) = build_transfer_entry(&w, &lost_id, lost_nonce, "tr-lost-said-signed", "signed", false);
		w.restore_given(&lost_id, &said_signed_entry, &lost_valid, now, &BTreeMap::new()).unwrap();
		assert_eq!(w.store.coin(&lost_id).unwrap().unwrap().state, "lost",
			"a transfer served as signed without the operator's signature must leave a lost coin lost");
		assert!(w.store.can_revive_lost_coin(&w.store.coin(&lost_id).unwrap().unwrap()).unwrap());

		// 2. Co-signed (`signed`) transfer on revivable `lost` coin marks it `spent`,
		//    so `can_revive_lost_coin` can no longer revive it.
		let (_, signed_entry) = build_transfer_entry(&w, &lost_id, lost_nonce, "tr-lost-signed", "signed", true);
		w.restore_given(&lost_id, &signed_entry, &lost_valid, now, &BTreeMap::new()).unwrap();
		let lost_after = w.store.coin(&lost_id).unwrap().unwrap();
		assert_eq!(lost_after.state, "spent",
			"co-signed transfer on a revivable lost coin must mark it spent");
		assert_eq!(lost_after.spent_by.as_deref(), Some("transfer tr-lost-signed"));
		assert!(!w.store.can_revive_lost_coin(&lost_after).unwrap(),
			"spent coin must not be revivable by can_revive_lost_coin");

		// 3. Co-signed transfer on a superseded `lost` coin leaves it untouched (`lost`).
		let (sup_valid, sup_signed_entry) = build_transfer_entry(&w, &sup_id, sup_nonce, "tr-sup-signed", "signed", true);
		w.restore_given(&sup_id, &sup_signed_entry, &sup_valid, now, &BTreeMap::new()).unwrap();
		assert_eq!(w.store.coin(&sup_id).unwrap().unwrap().state, "lost",
			"superseded dead terminal coin must skip co-signed transfer arm");

		// Co-signed transfer on a coin `lost` by its own exit leaves it `lost`:
		// its leaf went home on the chain, and no transfer spent it.
		let (xl_valid, xl_signed_entry) = build_transfer_entry(&w, &exit_lost_id, exit_lost_nonce, "tr-exit-lost-signed", "signed", true);
		w.restore_given(&exit_lost_id, &xl_signed_entry, &xl_valid, now, &BTreeMap::new()).unwrap();
		let xl_after = w.store.coin(&exit_lost_id).unwrap().unwrap();
		assert_eq!((xl_after.state.as_str(), xl_after.spent_by.as_deref()), ("lost", None),
			"a coin lost by its own exit must not be made spent by a co-signed transfer");

		// 4. `catch_up_due` ignores a `pass_retry_after` further in the future than
		//    `CATCH_UP_EVERY` (simulating a backwards wall-clock jump), while still
		//    honoring a `pass_retry_after` within `CATCH_UP_EVERY`.
		w.store.set_meta(CAUGHT_UP, "0").unwrap();
		let now_u = unix_now();
		let mut read = w.catch_up_read().unwrap();
		read.pass_retry_after = Some(now_u.saturating_add(CATCH_UP_EVERY as u64 + 3_600));
		w.keep_catch_up_read(&read).unwrap();
		assert!(w.catch_up_due().unwrap(),
			"catch_up_due must ignore pass_retry_after further ahead than CATCH_UP_EVERY");

		read.pass_retry_after = Some(now_u.saturating_add(60));
		w.keep_catch_up_read(&read).unwrap();
		assert!(!w.catch_up_due().unwrap(),
			"catch_up_due must honor pass_retry_after within CATCH_UP_EVERY");
	}

	/// Encode a minimal valid SeqLN BOLT11 invoice readable by `parse_invoice`.
	pub(crate) fn test_bolt11(asset: AssetId, amount_atoms: u64, payment_hash: &[u8; 32]) -> String {
		test_bolt11_at(asset, amount_atoms, payment_hash, 1_800_000_000)
	}

	pub(crate) fn test_bolt11_at(asset: AssetId, amount_atoms: u64, payment_hash: &[u8; 32], ts: u64) -> String {
		const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
		fn polymod(values: &[u8]) -> u32 {
			const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
			let mut chk: u32 = 1;
			for v in values {
				let b = chk >> 25;
				chk = ((chk & 0x1ffffff) << 5) ^ (*v as u32);
				for (i, g) in GEN.iter().enumerate() {
					if (b >> i) & 1 == 1 {
						chk ^= g;
					}
				}
			}
			chk
		}
		fn to_groups(bytes: &[u8]) -> Vec<u8> {
			let mut out = vec![];
			let (mut acc, mut bits) = (0u32, 0u32);
			for &b in bytes {
				acc = (acc << 8) | b as u32;
				bits += 8;
				while bits >= 5 {
					bits -= 5;
					out.push(((acc >> bits) & 31) as u8);
				}
			}
			if bits > 0 {
				out.push(((acc << (5 - bits)) & 31) as u8);
			}
			out
		}
		assert_eq!(amount_atoms % 100, 0, "amount must be a multiple of 100 atoms for u-multiplier");
		let hrp = format!("lnsqrt{}u", amount_atoms / 100);
		let mut data: Vec<u8> = vec![];
		for shift in (0..7).rev() {
			data.push(((ts >> (shift * 5)) & 31) as u8);
		}
		// Tag 1: payment_hash (52 groups).
		data.extend_from_slice(&[1, 1, 20]); // 1*32 + 20 = 52
		data.extend(to_groups(payment_hash));
		// Tag 29: Sequentia asset id (52 groups, display-order bytes).
		let asset_bytes = unhex(&asset.to_string()).unwrap();
		data.extend_from_slice(&[29, 1, 20]);
		data.extend(to_groups(&asset_bytes));
		// 104-group signature placeholder.
		data.extend(std::iter::repeat_n(0u8, 104));
		let mut chk: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
		chk.push(0);
		chk.extend(hrp.bytes().map(|b| b & 31));
		chk.extend(&data);
		chk.extend_from_slice(&[0; 6]);
		let pm = polymod(&chk) ^ 1;
		for shift in (0..6).rev() {
			data.push(((pm >> (shift * 5)) & 31) as u8);
		}
		let encoded: String = data.into_iter().map(|g| CHARSET[g as usize] as char).collect();
		format!("{}1{}", hrp, encoded)
	}

	/// End-to-end wallet flow for an early-posted Lightning receive preimage:
	/// Wallet 1 posts `lightning_preimage` while the receive's participation is
	/// `issued` (operator responds `200 OK` with `state: "accepted"` and no
	/// `preimage`) and then closes permanently; Wallet 2 (same mnemonic, fresh
	/// store with no local preimage) restores the receive, completes
	/// `forfeit_leaves` to release the `htlc-1` leaf, immediately observes
	/// `state: "claimed"` with `preimage` from `lightning_receive_status`, and
	/// claims the leaf cleanly into a live coin of its own.
	#[test]
	fn early_posted_preimage_is_recovered_and_claimed_by_second_wallet_after_release() {
		let _serial = super::super::chain::gap_serial();
		use std::io::{BufRead, BufReader, Read, Write};
		use std::sync::{Arc, Mutex};
		use arca_covenant::encode::Encoding;
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use arca_covenant::{ExplicitOutput, HtlcDirection, HtlcTerms, NewLeaf, Pair, Transfer, TransferInput};
		use elements::confidential;

		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[201; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = AssetId::from_slice(&[11; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let exit_delay = RelativeTime::from_units(254).unwrap();
		let op_delay = RelativeTime::from_units(1).unwrap();
		let htlc_timeout = MedianTime::from_consensus(1_800_000_000 + 7 * 86_400).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

		// External preimage not derived from Wallet 1's mnemonic (`hash_given = true`).
		let swap_preimage = [0x99u8; 32];
		let payment_hash = sha256::Hash::hash(&swap_preimage).to_byte_array();
		let hash_hex = hex(&payment_hash);
		let pid = super::super::lightning::receive_participation_id(&payment_hash);
		let pid_hex = hex(&pid);
		let unlock_preimage = [0x61u8; 32];
		let unlock_hash = sha256::Hash::hash(&unlock_preimage).to_byte_array();

		let amount_asked: u64 = 500_000;
		let fee: u64 = 0;
		let leaf_value: u64 = amount_asked - fee;
		let invoice = test_bolt11(asset, amount_asked, &payment_hash);
		assert_eq!(super::super::lightning::parse_invoice(&invoice).unwrap().payment_hash, payment_hash);

		let recv_nonce = [0x31u8; 32];
		let recv_owner = keys.leaf_xonly(&recv_nonce).unwrap();
		let htlc_terms = HtlcTerms { direction: HtlcDirection::Receive, payment_hash, timeout: htlc_timeout, operator_delay: op_delay };

		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x55; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x17; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(token, op, exit_delay, expiries).unwrap();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves: Vec<LeafSpec> = (0..4u8).map(|i| LeafSpec {
			claim: None,
			template: if i == 0 { Template::Htlc1 } else { Template::Vtxo1 },
			owner: if i == 0 { recv_owner } else { other_owner(60 + i) },
			value: leaf_value,
			owner_nonce: if i == 0 { recv_nonce } else { [0xd0 + i; 32] },
			operator_nonce: [0xe0 + i; 32],
			exit_delay,
			unlock_hash: if i == 0 { unlock_hash } else { [0xf0 + i; 32] },
			htlc: if i == 0 { Some(htlc_terms) } else { None },
			order: None, landing: None, channel: None,
		}).collect();
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &leaves).unwrap();
		let round_tx = elements::Transaction {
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
		let round_txid = round_tx.txid().to_string();
		let htlc_record = tree.record(0);
		let htlc_leaf_id = htlc_record.leaf_id().unwrap().to_string();

		let tree_json = json!({
			"round_txid": round_txid,
			"batch_vout": 0,
			"kind": "tree",
			"asset": asset.to_string(),
			"genesis_hash": genesis.to_string(),
			"schedule": hex(&schedule.encode()),
			"burn": false,
			"delegated_reclaim": false,
			"radix": 4,
			"reserve": {"fixed": {"node": "1000", "entry": "1000"}},
			"min_leaf": "1000",
			"leaves": leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": if i == 0 { "htlc-1" } else { "vtxo-1" },
					"owner": hex(&l.owner.serialize()),
					"value": l.value.to_string(),
					"owner_nonce": hex(&l.owner_nonce),
					"operator_nonce": hex(&l.operator_nonce),
					"exit_delay_units": l.exit_delay.units(),
					"unlock_hash": hex(&l.unlock_hash),
				});
				if let Some(h) = l.htlc {
					v["htlc"] = json!({
						"direction": "receive",
						"payment_hash": hex(&h.payment_hash),
						"timeout": h.timeout.to_consensus_u32(),
						"operator_delay_units": h.operator_delay.units(),
					});
				}
				v
			}).collect::<Vec<_>>(),
		});
		let info_json = json!({
			"genesis_hash": genesis.to_string(),
			"operator": op.to_string(),
			"keepers": {"keys": [], "required": 0},
			"min_exit_delay_units": 1,
			"max_exit_delay_units": 500,
			"assets": [{
				"asset": asset.to_string(),
				"min_leaf": "1000",
				"fees": {"lightning_ppm": 0, "lightning_base": "0"},
			}],
			"fees": {
				"margin_multiple": 1,
				"max_margin_multiple": 100,
				"floors": [{"asset": asset.to_string(), "floor_per_kvb": "1000"}],
			},
			"lightning": {
				"receive": {
					"operator_delay_units": op_delay.units(),
					"block_seconds": 60,
					"window_seconds": 6 * 3600,
				},
			},
		});

		#[derive(Default)]
		struct OpState {
			participation_released: bool,
			stored_preimage: Option<[u8; 32]>,
			receive_claimed: bool,
			htlc_coin_record: Option<CoinRecord>,
			claim_called: bool,
		}
		let state = Arc::new(Mutex::new(OpState::default()));
		let state_srv = state.clone();

		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let server_url = format!("http://{}", listener.local_addr().unwrap());
		let round_tx_srv = round_tx.clone();
		let htlc_record_srv = htlc_record.clone();
		let hash_hex_srv = hash_hex.clone();
		let pid_hex_srv = pid_hex.clone();
		let invoice_srv = invoice.clone();
		let htlc_leaf_id_srv = htlc_leaf_id.clone();
		let round_txid_srv = round_txid.clone();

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
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let call = path.rsplit('/').next().unwrap_or("");
				let receive_status_json = |st: &OpState| {
					let mut v = json!({
						"payment_hash": hash_hex_srv,
						"asset": asset.to_string(),
						"amount": amount_asked.to_string(),
						"fee": fee.to_string(),
						"value": leaf_value.to_string(),
						"invoice": invoice_srv,
						"expires_at": 1_800_003_600u64,
						"state": if st.receive_claimed { "claimed" } else { "accepted" },
						"settled": st.receive_claimed,
						"participation_id": pid_hex_srv,
						"timeout": htlc_timeout.to_consensus_u32(),
						"exit_delay_units": exit_delay.units(),
						"held_by": "send",
					});
					if let (true, Some(p)) = (st.receive_claimed, st.stored_preimage) {
						v["preimage"] = json!(hex(&p));
					}
					v
				};
				let out = match call {
					"info" => info_json.clone(),
					"challenge" => json!({"challenge": "00".repeat(32)}),
					"mailbox" => json!({"messages": []}),
					"plans" => json!({"plans": []}),
					"bind_mailbox" => json!({}),
					"witness" => {
						let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap();
						let end_h = [0x11u8; 32];
						let sig = super::super::wallet::sign(&op_kp, &super::super::client::record_end_digest(&chain, 1, &end_h, &nonce));
						json!({
							"end": {"entry": 1, "hash": hex(&end_h), "signature": hex(sig.as_ref())},
							"head": null,
							"hashes": [],
						})
					},
					"leaf_data" => {
						let st = state_srv.lock().unwrap();
						let receives = if !st.receive_claimed {
							vec![json!({
								"payment_hash": hash_hex_srv,
								"asset": asset.to_string(),
								"amount": amount_asked.to_string(),
								"fee": fee.to_string(),
								"invoice": invoice_srv,
								"owner": hex(&recv_owner.serialize()),
								"owner_nonce": hex(&recv_nonce),
								"exit_delay_units": exit_delay.units(),
								"state": "accepted",
								"participation_id": pid_hex_srv,
								"timeout": htlc_timeout.to_consensus_u32(),
							})]
						} else {
							vec![]
						};
						json!({"leaves": [], "next": null, "receives": receives, "held": [], "asked": []})
					},
					"lightning_preimage" => {
						let pre = unhex32(req["preimage"].as_str().unwrap()).unwrap();
						assert_eq!(sha256::Hash::hash(&pre).to_byte_array(), payment_hash);
						let mut st = state_srv.lock().unwrap();
						if st.stored_preimage.is_none() {
							st.stored_preimage = Some(pre);
						}
						if st.participation_released {
							st.receive_claimed = true;
						}
						receive_status_json(&st)
					},
					"lightning_receive_status" => {
						let mut st = state_srv.lock().unwrap();
						if !st.receive_claimed && st.participation_released && st.stored_preimage.is_some() {
							st.receive_claimed = true;
						}
						receive_status_json(&st)
					},
					"participation_status" => {
						let st = state_srv.lock().unwrap();
						json!({
							"participation_id": pid_hex_srv,
							"state": if st.participation_released { "released" } else { "issued" },
							"unlock_hash": hex(&unlock_hash),
							"refund_delay_units": 1,
							"round": {"txid": round_txid_srv, "connector_vout": 1},
							"outputs": [{
								"kind": "leaf",
								"asset": asset.to_string(),
								"value": leaf_value.to_string(),
								"batch_vout": 0,
								"leaf_index": 0,
								"leaf_id": htlc_leaf_id_srv,
							}],
						})
					},
					"tree" => tree_json.clone(),
					"forfeit_leaves" => {
						let mut st = state_srv.lock().unwrap();
						let auths: Vec<(Signature, MedianTime)> = req["leaves"][0]["auths"].as_array().unwrap().iter().map(|a| {
							let s = Signature::from_slice(&unhex(a["signature"].as_str().unwrap()).unwrap()).unwrap();
							let t = MedianTime::from_consensus(a["time"].as_u64().unwrap() as u32).unwrap();
							(s, t)
						}).collect();
						st.htlc_coin_record = Some(CoinRecord::Leaf {
							record: htlc_record_srv.clone(),
							preimage: unlock_preimage,
							auths,
						});
						st.participation_released = true;
						json!({"state": "released", "preimage": hex(&unlock_preimage)})
					},
					"lightning_receive_claim" => {
						let pre = unhex32(req["preimage"].as_str().unwrap()).unwrap();
						assert_eq!(pre, swap_preimage);
						let mut st = state_srv.lock().unwrap();
						st.receive_claimed = true;
						st.claim_called = true;
						let in_rec = st.htlc_coin_record.clone().expect("htlc coin record from forfeit_leaves");
						let policy = arca_covenant::WalletPolicy {
							min_exit_delay: RelativeTime::from_units(1).unwrap(),
							max_exit_delay: RelativeTime::from_units(500).unwrap(),
							horizon: 0,
							..arca_covenant::WalletPolicy::new(chain, op, now)
						};
						let valid_in = in_rec.resolve(std::slice::from_ref(&round_tx_srv), &policy).unwrap();
						let cpv: u64 = req["inputs"][0]["checkpoint_value"].as_str().unwrap().parse().unwrap();
						let owner_cp = Signature::from_slice(&unhex(req["inputs"][0]["checkpoint_sig"].as_str().unwrap()).unwrap()).unwrap();
						let owner_re = Signature::from_slice(&unhex(req["inputs"][0]["reassignment_sig"].as_str().unwrap()).unwrap()).unwrap();

						let o = &req["outputs"][0];
						let out_asset = AssetId::from_str(o["asset"].as_str().unwrap()).unwrap();
						let out_val: u64 = o["value"].as_str().unwrap().parse().unwrap();
						let out_owner = XOnlyPublicKey::from_slice(&unhex(o["owner"].as_str().unwrap()).unwrap()).unwrap();
						let out_nonce = unhex32(o["owner_nonce"].as_str().unwrap()).unwrap();
						let creator_nonce = unhex32(o["creator_nonce"].as_str().unwrap()).unwrap();
						let out_delay = RelativeTime::from_units(o["exit_delay_units"].as_u64().unwrap() as u16).unwrap();
						let out_leaf = NewLeaf { lock_landing: None,
							lock: None, v2: false, owner: out_owner, owner_nonce: out_nonce, creator_nonce,
							exit_delay: out_delay, htlc: None, landing: None,
						};
						let out_explicit = ExplicitOutput::new(out_asset, out_val, out_leaf.policy(op, chain).script_pubkey());
						let plan = TransferPlan {
							locks: vec![None],
							checkpoint_exit: false,
							inputs: vec![(valid_in, cpv)],
							outputs: vec![out_explicit.clone()],
						};
						let op_cp = super::super::wallet::sign(&op_kp, &plan.checkpoint_message(0).unwrap().digest);
						let op_re = super::super::wallet::sign(&op_kp, &plan.reassignment_message(0).unwrap().digest);
						let out_rec = CoinRecord::Transfer(Box::new(Transfer {
							inputs: vec![TransferInput {
								lock: None,
								exit: plan.exit(0),
								coin: in_rec,
								checkpoint_value: cpv,
								checkpoint: Pair { operator: op_cp, owner: owner_cp },
								reassignment: Pair { operator: op_re, owner: owner_re },
							}],
							outputs: vec![out_explicit.clone()],
							index: 0,
							leaf: out_leaf,
						}));
						let out_valid = out_rec.validate(std::slice::from_ref(&round_tx_srv), &policy, &out_owner, &out_nonce).unwrap();
						json!({
							"cosigned": {
								"transfer_id": "aa".repeat(32),
								"outputs": [{
									"leaf_id": out_valid.id.to_string(),
									"record": hex(&out_rec.to_bytes().unwrap()),
								}],
							},
							"receive": receive_status_json(&st),
						})
					},
					_ => json!({}),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});

		let node_url = mock_multi_tx_node(vec![round_tx], asset);

		// Wallet 1: posts the preimage while the receive's participation is
		// still `issued`, verifies it stays `accepted` without exposing
		// `preimage`, and closes permanently.
		{
			let w1 = test_wallet(&server_url, &node_url, genesis, op);
			let posted = w1.lightning_post_preimage(&hash_hex, &swap_preimage).unwrap();
			assert_eq!(posted["state"], "accepted", "early post must keep receive accepted: {}", posted);
			assert!(posted["preimage"].is_null(), "early post must not expose preimage: {}", posted);
			let looked = w1.lightning_lookup(&hash_hex).unwrap();
			assert_eq!(looked["state"], "accepted", "status before release must stay accepted: {}", looked);
			assert!(looked["preimage"].is_null(), "status before release must omit preimage: {}", looked);
		}

		// Wallet 2: fresh store from the same mnemonic with NO local preimage.
		// Restores the accepted receive, completes `forfeit_leaves` (releasing
		// the leaf), fetches the served preimage from `lightning_receive_status`,
		// and claims the leaf into a live coin of its own.
		let mut w2 = test_wallet(&server_url, &node_url, genesis, op);
		assert!(w2.receives().unwrap().is_empty());
		let restored = w2.restore().unwrap();
		assert!(restored["not_recovered"].as_array().unwrap().is_empty(), "restore had unrecovered items: {}", restored);

		let st = state.lock().unwrap();
		assert!(st.participation_released, "Wallet 2 must have completed forfeit_leaves; restore={}", restored);
		assert!(st.receive_claimed, "operator must have promoted receive to claimed on release; restore={}", restored);
		assert!(st.claim_called, "Wallet 2 must have claimed the htlc-1 leaf using the served preimage; restore={}", restored);
		drop(st);

		let rec = w2.receives().unwrap().get(&hash_hex).cloned().expect("receive recorded in Wallet 2");
		assert_eq!(rec["state"], "received", "receive must finish in received state: {}", rec);
		assert_eq!(rec["hash_given"], true);
		assert_eq!(w2.store.coin(&htlc_leaf_id).unwrap().unwrap().state, "spent", "htlc-1 receive leaf must be spent by claim");
		let claimed_id = rec["leaf"].as_str().expect("claimed output leaf id");
		let claimed_coin = w2.store.coin(claimed_id).unwrap().expect("claimed leaf stored in Wallet 2");
		assert_eq!(claimed_coin.state, "live", "claimed output coin must be live");
	}

	/// How a [`RefreshChainFixture`]'s mock operator answers the batched
	/// reads (`trees`, `participation_statuses`).
	#[derive(Clone, Copy, PartialEq, Eq, Debug)]
	enum MockBatches {
		/// As every call it does not know: `200 {}`, no list.
		Unknown,
		/// As a server that predates them: 404, without a body.
		Missing,
		/// As the server: each entry what the call alone answers (an item's
		/// refusal in its place, `{"error": …}`), a 5xx for one item refusing
		/// the whole request.
		Served,
	}

	/// Fixture for multi-round refresh restore tests: builds boards, rounds,
	/// signed participations, and verified forfeits against an in-memory mock
	/// node and configurable mock operator.
	#[derive(Clone)]
	struct RefreshChainFixture {
		genesis: elements::BlockHash,
		op_kp: Keypair,
		op: XOnlyPublicKey,
		chain: arca_covenant::Chain,
		asset: AssetId,
		txs: Vec<elements::Transaction>,
		trees: BTreeMap<(String, u32), Value>,
		statuses: BTreeMap<String, Value>,
		leaf_entries: Vec<Value>,
		board_ids: Vec<String>,
		round_leaf_ids: Vec<Vec<String>>,
	}

	impl RefreshChainFixture {
		fn build_two_boards_one_round() -> Self {
			use arca_covenant::encode::Encoding;
			use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
			use elements::confidential;

			let genesis = elements::BlockHash::all_zeros();
			let secp = Secp256k1::new();
			let op_kp = Keypair::from_seckey_slice(&secp, &[202; 32]).unwrap();
			let op = op_kp.x_only_public_key().0;
			let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
			let chain = arca_covenant::Chain::new(genesis);
			let asset = AssetId::from_slice(&[12; 32]).unwrap();
			let now = MedianTime::from_consensus(1_800_000_000).unwrap();
			let exit_delay = RelativeTime::from_units(254).unwrap();
			let refund_delay = RelativeTime::from_units(10).unwrap();
			let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

			let mut txs = vec![];
			let mut boards = vec![];
			for idx in 0..2u8 {
				let nonce = [0x10 + idx; 32];
				let owner = keys.leaf_xonly(&nonce).unwrap();
				let board = arca_covenant::BoardRecord {
					template: Template::Board1,
					owner,
					owner_nonce: nonce,
					operator_nonce: [0x20 + idx; 32],
					exit_delay,
					asset,
					value: 2_000_000,
					chain,
					operator: op,
					landing: None,
				};
				let board_tx = elements::Transaction {
					version: 2,
					lock_time: elements::LockTime::ZERO,
					input: vec![elements::TxIn {
						previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x30 + idx; 32]), idx as u32),
						..Default::default()
					}],
					output: vec![board.output().txout()],
				};
				txs.push(board_tx.clone());
				boards.push((nonce, owner, board, board_tx));
			}

			// One round consolidating both boards into one 4,000,000 leaf.
			let out_nonce = [0x40u8; 32];
			let out_owner = keys.leaf_xonly(&out_nonce).unwrap();
			let preimage = [0x51u8; 32];
			let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();

			let issuance_in = elements::TxIn {
				previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x60; 32]), 0),
				asset_issuance: elements::AssetIssuance {
					asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
					asset_entropy: [0x61; 32],
					amount: confidential::Value::Explicit(1),
					inflation_keys: confidential::Value::Null,
					..Default::default()
				},
				..Default::default()
			};
			let token = issuance_in.issuance_ids().0;
			let schedule = arca_covenant::ClockSchedule::new(token, op, exit_delay, expiries).unwrap();
			let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
			let leaves: Vec<LeafSpec> = (0..4u8).map(|i| LeafSpec {
				claim: None,
				template: Template::Vtxo1,
				owner: if i == 0 { out_owner } else { other_owner(80 + i) },
				value: 4_000_000,
				owner_nonce: if i == 0 { out_nonce } else { [0x90 + i; 32] },
				operator_nonce: [0xa0 + i; 32],
				exit_delay,
				unlock_hash: if i == 0 { unlock_hash } else { [0xb0 + i; 32] },
				htlc: None, order: None, landing: None, channel: None,
			}).collect();
			let tree = Tree::build(TreeParams {
				asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
				radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
			}, &leaves).unwrap();
			let round_tx = elements::Transaction {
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
			txs.push(round_tx.clone());
			let round_txid = round_tx.txid();
			let round_txid_str = round_txid.to_string();

			let leaf_rec = tree.record(0);
			let leaf_id = leaf_rec.leaf_id().unwrap().to_string();
			let policy = arca_covenant::WalletPolicy {
				min_exit_delay: RelativeTime::from_units(1).unwrap(),
				max_exit_delay: RelativeTime::from_units(500).unwrap(),
				horizon: 0,
				min_reserve: arca_covenant::ReserveFloor::Atoms(1),
				..arca_covenant::WalletPolicy::new(chain, op, now)
			};
			let valid_new = NewRecord::Tree(leaf_rec.clone()).validate(&round_tx, &policy, &out_owner, &out_nonce).unwrap();
			let auth_t = MedianTime::from_consensus(now.to_consensus_u32() - 3600).unwrap();
			let out_auths = valid_new.sign_auths(&keys.leaf(&out_nonce).unwrap(), auth_t);
			let out_coin_rec = CoinRecord::Leaf { record: leaf_rec.clone(), preimage, auths: out_auths };

			let input_ids: Vec<LeafId> = boards.iter().map(|(_, _, b, _)| b.leaf_id()).collect();
			let wanted = vec![Wanted::Leaf {
				asset, value: 4_000_000, template: Template::Vtxo1, owner: out_owner, owner_nonce: out_nonce,
				exit_delay, order: None, landing: None, channel: None,
			}];
			let pid = participation_id(&chain, &op, &input_ids, &wanted, &[], None);
			let pid_hex = hex(&pid);
			let outputs_json = json!([{
				"leaf": {
					"asset": asset.to_string(),
					"value": "4000000",
					"template": "vtxo-1",
					"owner": hex(&out_owner.serialize()),
					"owner_nonce": hex(&out_nonce),
					"exit_delay_units": exit_delay.units(),
					"leaf_id": leaf_id,
				}
			}]);

			let mut leaf_entries = vec![];
			let mut cursor = 1u64;
			let mut board_ids = vec![];
			for (nonce, owner, board, board_tx) in &boards {
				let bid = board.leaf_id();
				let bid_str = bid.to_string();
				board_ids.push(bid_str.clone());
				let key = keys.leaf(nonce).unwrap();
				let att = super::super::wallet::sign(&key, &pid);
				let ff = Forfeit::new(
					board.leaf(), (asset, board.value), bid, unlock_hash, connector_asset(round_txid, 1), refund_delay, 1000,
				).unwrap();
				let ff_sig = super::super::wallet::sign(&key, &ff.message().digest);
				let board_rec = CoinRecord::Board(board.clone());
				leaf_entries.push(json!({
					"cursor": cursor.to_string(),
					"leaf_id": bid_str,
					"kind": "board",
					"owner": hex(&owner.serialize()),
					"owner_nonce": hex(nonce),
					"record": hex(&board_rec.to_bytes().unwrap()),
					"board": {"txid": board_tx.txid().to_string(), "vout": 0, "state": "credited"},
					"given": [{
						"participation": {
							"participation_id": pid_hex,
							"state": "released",
							"attestation": hex(att.as_ref()),
							"returned": false,
							"inputs": input_ids.iter().map(|l| l.to_string()).collect::<Vec<_>>(),
							"outputs": outputs_json,
							"fees": [],
							"not_before": null,
							"unlock_hash": hex(&unlock_hash),
							"refund_delay_units": refund_delay.units(),
							"forfeits": [{
								"participation_id": pid_hex,
								"round_txid": round_txid_str,
								"connector_vout": 1,
								"unlock_hash": hex(&unlock_hash),
								"refund_delay_units": refund_delay.units(),
								"margin": "1000",
								"owner_sig": hex(ff_sig.as_ref()),
								"cosigned": true,
							}],
						}
					}],
				}));
				cursor += 1;
			}
			leaf_entries.push(json!({
				"cursor": cursor.to_string(),
				"leaf_id": leaf_id,
				"kind": "batch",
				"owner": hex(&out_owner.serialize()),
				"owner_nonce": hex(&out_nonce),
				"record": hex(&out_coin_rec.to_bytes().unwrap()),
				"batch": {"round_txid": round_txid_str, "round_state": "final", "batch_vout": 0, "leaf_index": 0, "participation_id": pid_hex},
				"given": [],
			}));

			let tree_json = json!({
				"round_txid": round_txid_str,
				"batch_vout": 0,
				"kind": "tree",
				"asset": asset.to_string(),
				"genesis_hash": genesis.to_string(),
				"schedule": hex(&schedule.encode()),
				"burn": false,
				"delegated_reclaim": false,
				"radix": 4,
				"reserve": {"fixed": {"node": "1000", "entry": "1000"}},
				"min_leaf": "1000",
				"leaves": leaves.iter().enumerate().map(|(i, l)| {
					let mut v = json!({
						"template": "vtxo-1",
						"owner": hex(&l.owner.serialize()),
						"value": l.value.to_string(),
						"owner_nonce": hex(&l.owner_nonce),
						"operator_nonce": hex(&l.operator_nonce),
						"exit_delay_units": l.exit_delay.units(),
						"unlock_hash": hex(&l.unlock_hash),
					});
					if i == 0 {
						v["preimage"] = json!(hex(&preimage));
					}
					v
				}).collect::<Vec<_>>(),
			});
			let status_json = json!({
				"participation_id": pid_hex,
				"state": "released",
				"unlock_hash": hex(&unlock_hash),
				"refund_delay_units": refund_delay.units(),
				"round": {"txid": round_txid_str, "connector_vout": 1},
				"inputs": input_ids.iter().map(|l| json!({"leaf_id": l.to_string(), "margin": "1000", "returned": false})).collect::<Vec<_>>(),
				"outputs": [{
					"kind": "leaf",
					"asset": asset.to_string(),
					"value": "4000000",
					"batch_vout": 0,
					"leaf_index": 0,
					"leaf_id": leaf_id,
				}],
			});

			let mut trees = BTreeMap::new();
			trees.insert((round_txid_str, 0), tree_json);
			let mut statuses = BTreeMap::new();
			statuses.insert(pid_hex, status_json);

			Self {
				genesis, op_kp, op, chain, asset, txs, trees, statuses, leaf_entries,
				board_ids, round_leaf_ids: vec![vec![leaf_id]],
			}
		}

		/// Builds a 3-round chained refresh history:
		/// - Boards `b0` (2,000,000), `b1` (2,000,000)
		/// - Round 1: `b0 -> l1a` (2,000,000), `b1 -> l1b` (2,000,000)
		/// - Round 2: `(l1a, l1b) -> l2` (4,000,000)
		/// - Round 3: `l2 -> l3` (4,000,000, live)
		fn build_three_round_chain() -> Self {
			use arca_covenant::encode::Encoding;
			use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
			use elements::confidential;

			let genesis = elements::BlockHash::all_zeros();
			let secp = Secp256k1::new();
			let op_kp = Keypair::from_seckey_slice(&secp, &[203; 32]).unwrap();
			let op = op_kp.x_only_public_key().0;
			let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
			let chain = arca_covenant::Chain::new(genesis);
			let asset = AssetId::from_slice(&[13; 32]).unwrap();
			let now = MedianTime::from_consensus(1_800_000_000).unwrap();
			let exit_delay = RelativeTime::from_units(254).unwrap();
			let refund_delay = RelativeTime::from_units(10).unwrap();
			let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];
			let policy = arca_covenant::WalletPolicy {
				min_exit_delay: RelativeTime::from_units(1).unwrap(),
				max_exit_delay: RelativeTime::from_units(500).unwrap(),
				horizon: 0,
				min_reserve: arca_covenant::ReserveFloor::Atoms(1),
				..arca_covenant::WalletPolicy::new(chain, op, now)
			};
			let auth_t = MedianTime::from_consensus(now.to_consensus_u32() - 3600).unwrap();
			let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;

			let mut txs = vec![];
			let mut trees = BTreeMap::new();
			let mut statuses = BTreeMap::new();

			struct BuiltCoin {
				leaf_id: LeafId,
				nonce: [u8; 32],
				leaf: arca_covenant::LeafPolicy,
				value: u64,
				entry: Value,
			}

			let mut cursor = 1u64;
			let mut make_board = |idx: u8| -> BuiltCoin {
				let nonce = [0x10 + idx; 32];
				let owner = keys.leaf_xonly(&nonce).unwrap();
				let board = arca_covenant::BoardRecord {
					template: Template::Board1,
					owner, owner_nonce: nonce, operator_nonce: [0x20 + idx; 32],
					exit_delay, asset, value: 2_000_000, chain, operator: op, landing: None,
				};
				let board_tx = elements::Transaction {
					version: 2,
					lock_time: elements::LockTime::ZERO,
					input: vec![elements::TxIn {
						previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x30 + idx; 32]), idx as u32),
						..Default::default()
					}],
					output: vec![board.output().txout()],
				};
				txs.push(board_tx.clone());
				let lid = board.leaf_id();
				let rec = CoinRecord::Board(board.clone());
				let c = cursor;
				cursor += 1;
				BuiltCoin {
					leaf_id: lid,
					nonce,
					leaf: board.leaf(),
					value: board.value,
					entry: json!({
						"cursor": c.to_string(),
						"leaf_id": lid.to_string(),
						"kind": "board",
						"owner": hex(&owner.serialize()),
						"owner_nonce": hex(&nonce),
						"record": hex(&rec.to_bytes().unwrap()),
						"board": {"txid": board_tx.txid().to_string(), "vout": 0, "state": "credited"},
						"given": [],
					}),
				}
			};

			let mut b0 = make_board(0);
			let mut b1 = make_board(1);
			let board_ids = vec![b0.leaf_id.to_string(), b1.leaf_id.to_string()];

			// Helper: build one round containing `parts` participations, each
			// giving up a slice of `BuiltCoin`s and creating 1 new leaf.
			let mut make_round = |round_tag: u8, mut parts: Vec<(Vec<&mut BuiltCoin>, [u8; 32], u64, [u8; 32])>| -> Vec<BuiltCoin> {
				let issuance_in = elements::TxIn {
					previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x50 + round_tag; 32]), 0),
					asset_issuance: elements::AssetIssuance {
						asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
						asset_entropy: [0x60 + round_tag; 32],
						amount: confidential::Value::Explicit(1),
						inflation_keys: confidential::Value::Null,
						..Default::default()
					},
					..Default::default()
				};
				let token = issuance_in.issuance_ids().0;
				let schedule = arca_covenant::ClockSchedule::new(token, op, exit_delay, expiries.clone()).unwrap();
				let mut leaves = vec![];
				for (i, (_, out_nonce, val, preimage)) in parts.iter().enumerate() {
					let out_owner = keys.leaf_xonly(out_nonce).unwrap();
					let uh = sha256::Hash::hash(preimage).to_byte_array();
					leaves.push(LeafSpec {
						claim: None,
						template: Template::Vtxo1,
						owner: out_owner,
						value: *val,
						owner_nonce: *out_nonce,
						operator_nonce: [0x70 + round_tag * 8 + i as u8; 32],
						exit_delay,
						unlock_hash: uh,
						htlc: None, order: None, landing: None, channel: None,
					});
				}
				while leaves.len() < 4 {
					let i = leaves.len() as u8;
					leaves.push(LeafSpec {
						claim: None,
						template: Template::Vtxo1,
						owner: other_owner(90 + round_tag * 8 + i),
						value: 1_000_000,
						owner_nonce: [0xa0 + round_tag * 8 + i; 32],
						operator_nonce: [0xb0 + round_tag * 8 + i; 32],
						exit_delay,
						unlock_hash: [0xc0 + round_tag * 8 + i; 32],
						htlc: None, order: None, landing: None, channel: None,
					});
				}
				let tree = Tree::build(TreeParams {
					asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
					radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
				}, &leaves).unwrap();
				let round_tx = elements::Transaction {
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
				txs.push(round_tx.clone());
				let rtx = round_tx.txid();
				let rtx_str = rtx.to_string();

				let tree_json = json!({
					"round_txid": rtx_str,
					"batch_vout": 0,
					"kind": "tree",
					"asset": asset.to_string(),
					"genesis_hash": genesis.to_string(),
					"schedule": hex(&schedule.encode()),
					"burn": false,
					"delegated_reclaim": false,
					"radix": 4,
					"reserve": {"fixed": {"node": "1000", "entry": "1000"}},
					"min_leaf": "1000",
					"leaves": leaves.iter().enumerate().map(|(i, l)| {
						let mut v = json!({
							"template": "vtxo-1",
							"owner": hex(&l.owner.serialize()),
							"value": l.value.to_string(),
							"owner_nonce": hex(&l.owner_nonce),
							"operator_nonce": hex(&l.operator_nonce),
							"exit_delay_units": l.exit_delay.units(),
							"unlock_hash": hex(&l.unlock_hash),
						});
						if i < parts.len() {
							v["preimage"] = json!(hex(&parts[i].3));
						}
						v
					}).collect::<Vec<_>>(),
				});
				trees.insert((rtx_str.clone(), 0), tree_json);

				let mut out_coins = vec![];
				for (idx, (ins, out_nonce, val, preimage)) in parts.iter_mut().enumerate() {
					let out_owner = keys.leaf_xonly(out_nonce).unwrap();
					let uh = sha256::Hash::hash(preimage).to_byte_array();
					let leaf_rec = tree.record(idx);
					let out_lid = leaf_rec.leaf_id().unwrap();
					let valid_new = NewRecord::Tree(leaf_rec.clone()).validate(&round_tx, &policy, &out_owner, out_nonce).unwrap();
					let auths = valid_new.sign_auths(&keys.leaf(out_nonce).unwrap(), auth_t);
					let out_coin_rec = CoinRecord::Leaf { record: leaf_rec.clone(), preimage: *preimage, auths };

					let input_ids: Vec<LeafId> = ins.iter().map(|c| c.leaf_id).collect();
					let wanted = vec![Wanted::Leaf {
						asset, value: *val, template: Template::Vtxo1, owner: out_owner, owner_nonce: *out_nonce,
						exit_delay, order: None, landing: None, channel: None,
					}];
					let pid = participation_id(&chain, &op, &input_ids, &wanted, &[], None);
					let pid_hex = hex(&pid);
					let outputs_json = json!([{
						"leaf": {
							"asset": asset.to_string(),
							"value": val.to_string(),
							"template": "vtxo-1",
							"owner": hex(&out_owner.serialize()),
							"owner_nonce": hex(out_nonce),
							"exit_delay_units": exit_delay.units(),
							"leaf_id": out_lid.to_string(),
						}
					}]);

					for c in ins.iter_mut() {
						let key = keys.leaf(&c.nonce).unwrap();
						let att = super::super::wallet::sign(&key, &pid);
						let ff = Forfeit::new(
							c.leaf, (asset, c.value), c.leaf_id, uh, connector_asset(rtx, 1), refund_delay, 1000,
						).unwrap();
						let ff_sig = super::super::wallet::sign(&key, &ff.message().digest);
						c.entry["given"].as_array_mut().unwrap().push(json!({
							"participation": {
								"participation_id": pid_hex,
								"state": "released",
								"attestation": hex(att.as_ref()),
								"returned": false,
								"inputs": input_ids.iter().map(|l| l.to_string()).collect::<Vec<_>>(),
								"outputs": outputs_json,
								"fees": [],
								"not_before": null,
								"unlock_hash": hex(&uh),
								"refund_delay_units": refund_delay.units(),
								"forfeits": [{
									"participation_id": pid_hex,
									"round_txid": rtx_str,
									"connector_vout": 1,
									"unlock_hash": hex(&uh),
									"refund_delay_units": refund_delay.units(),
									"margin": "1000",
									"owner_sig": hex(ff_sig.as_ref()),
									"cosigned": true,
								}],
							}
						}));
					}

					statuses.insert(pid_hex.clone(), json!({
						"participation_id": pid_hex,
						"state": "released",
						"unlock_hash": hex(&uh),
						"refund_delay_units": refund_delay.units(),
						"round": {"txid": rtx_str, "connector_vout": 1},
						"inputs": input_ids.iter().map(|l| json!({"leaf_id": l.to_string(), "margin": "1000", "returned": false})).collect::<Vec<_>>(),
						"outputs": [{
							"kind": "leaf",
							"asset": asset.to_string(),
							"value": val.to_string(),
							"batch_vout": 0,
							"leaf_index": idx,
							"leaf_id": out_lid.to_string(),
						}],
					}));

					let cur = cursor;
					cursor += 1;
					out_coins.push(BuiltCoin {
						leaf_id: out_lid,
						nonce: *out_nonce,
						leaf: leaf_rec.leaf(),
						value: *val,
						entry: json!({
							"cursor": cur.to_string(),
							"leaf_id": out_lid.to_string(),
							"kind": "batch",
							"owner": hex(&out_owner.serialize()),
							"owner_nonce": hex(out_nonce),
							"record": hex(&out_coin_rec.to_bytes().unwrap()),
							"batch": {"round_txid": rtx_str, "round_state": "final", "batch_vout": 0, "leaf_index": idx, "participation_id": pid_hex},
							"given": [],
						}),
					});
				}
				out_coins
			};

			// Round 1: b0 -> l1a, b1 -> l1b
			let mut r1 = make_round(1, vec![
				(vec![&mut b0], [0x41u8; 32], 2_000_000, [0xd1u8; 32]),
				(vec![&mut b1], [0x42u8; 32], 2_000_000, [0xd2u8; 32]),
			]);
			let (mut l1a, mut l1b) = {
				let b = r1.pop().unwrap();
				let a = r1.pop().unwrap();
				(a, b)
			};
			// Round 2: (l1a, l1b) -> l2
			let mut r2 = make_round(2, vec![
				(vec![&mut l1a, &mut l1b], [0x43u8; 32], 4_000_000, [0xd3u8; 32]),
			]);
			let mut l2 = r2.pop().unwrap();
			// Round 3: l2 -> l3 (live)
			let mut r3 = make_round(3, vec![
				(vec![&mut l2], [0x44u8; 32], 4_000_000, [0xd4u8; 32]),
			]);
			let l3 = r3.pop().unwrap();

			let round_leaf_ids = vec![
				vec![l1a.leaf_id.to_string(), l1b.leaf_id.to_string()],
				vec![l2.leaf_id.to_string()],
				vec![l3.leaf_id.to_string()],
			];
			let leaf_entries = vec![b0.entry, b1.entry, l1a.entry, l1b.entry, l2.entry, l3.entry];

			Self {
				genesis, op_kp, op, chain, asset, txs, trees, statuses, leaf_entries,
				board_ids, round_leaf_ids,
			}
		}

		/// A history whose one coin brings in a wide cascade when checked
		/// (arca #860), served in this order:
		/// - board `light` (1,000,000), refreshed in round 1 into `k0`, which
		///   is live: its step completes the refresh from the leaf held;
		/// - board `heavy` (`width` x 1,000,000), refreshed in round 1 into
		///   `width` new leaves `n_i` of 1,000,000 at once;
		/// - each `n_i`, served without its record, refreshed in a round of
		///   its own (`2 + i`) into `m_i`;
		/// - with `deep`, each `m_i`, served without its record too,
		///   refreshed in round `2 + width` into `o_i`;
		/// - `k0`, and the last leaves (`m_i`, or `o_i` with `deep`), live.
		///
		/// The step of `heavy` rebuilds its refresh, settles every `n_i` it
		/// brings in, and (with `deep`) rebuilds each of theirs and settles
		/// every `m_i` too. `board_ids` is `[light, heavy]`; `round_leaf_ids`
		/// is `[[k0], n, m, o]`; the leaves served without their record are
		/// those of `n` (and `m` with `deep`).
		///
		/// A restore checks a coin served without its record at once, so the
		/// history whose steps these coins cascade through is the one an
		/// earlier version of the wallet left, and a store keeps until it is
		/// checked to its end: [`Self::left_to_history`] is that list, and
		/// [`Self::checked_at_once`] what the operator serves beside it.
		fn build_wide_cascade(width: usize, deep: bool) -> Self {
			assert!((1..=5).contains(&width), "a round's tag stays a byte's worth");
			use arca_covenant::encode::Encoding;
			use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
			use elements::confidential;

			let genesis = elements::BlockHash::all_zeros();
			let secp = Secp256k1::new();
			let op_kp = Keypair::from_seckey_slice(&secp, &[204; 32]).unwrap();
			let op = op_kp.x_only_public_key().0;
			let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
			let chain = arca_covenant::Chain::new(genesis);
			let asset = AssetId::from_slice(&[14; 32]).unwrap();
			let now = MedianTime::from_consensus(1_800_000_000).unwrap();
			let exit_delay = RelativeTime::from_units(254).unwrap();
			let refund_delay = RelativeTime::from_units(10).unwrap();
			let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];
			let policy = arca_covenant::WalletPolicy {
				min_exit_delay: RelativeTime::from_units(1).unwrap(),
				max_exit_delay: RelativeTime::from_units(500).unwrap(),
				horizon: 0,
				min_reserve: arca_covenant::ReserveFloor::Atoms(1),
				..arca_covenant::WalletPolicy::new(chain, op, now)
			};
			let auth_t = MedianTime::from_consensus(now.to_consensus_u32() - 3600).unwrap();
			let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;

			struct Coin {
				leaf_id: LeafId,
				nonce: [u8; 32],
				leaf: arca_covenant::LeafPolicy,
				value: u64,
				entry: Value,
			}
			let (mut txs, mut trees, mut statuses) = (vec![], BTreeMap::new(), BTreeMap::new());

			let board = |idx: u8, value: u64, txs: &mut Vec<elements::Transaction>| -> Coin {
				let nonce = [0x10 + idx; 32];
				let owner = keys.leaf_xonly(&nonce).unwrap();
				let board = arca_covenant::BoardRecord {
					template: Template::Board1,
					owner, owner_nonce: nonce, operator_nonce: [0x20 + idx; 32],
					exit_delay, asset, value, chain, operator: op, landing: None,
				};
				let board_tx = elements::Transaction {
					version: 2,
					lock_time: elements::LockTime::ZERO,
					input: vec![elements::TxIn {
						previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x30 + idx; 32]), idx as u32),
						..Default::default()
					}],
					output: vec![board.output().txout()],
				};
				txs.push(board_tx.clone());
				Coin {
					leaf_id: board.leaf_id(), nonce, leaf: board.leaf(), value,
					entry: json!({
						"leaf_id": board.leaf_id().to_string(),
						"kind": "board",
						"owner": hex(&owner.serialize()),
						"owner_nonce": hex(&nonce),
						"record": hex(&CoinRecord::Board(board.clone()).to_bytes().unwrap()),
						"board": {"txid": board_tx.txid().to_string(), "vout": 0, "state": "credited"},
						"given": [],
					}),
				}
			};

			// One round: each part a refresh of its inputs into new leaves of
			// 1,000,000 under `nonces`, opened by one preimage; the new coins
			// of each part, in order.
			let round = |tag: u8, parts: Vec<(Vec<&mut Coin>, Vec<[u8; 32]>)>, txs: &mut Vec<elements::Transaction>,
				trees: &mut BTreeMap<(String, u32), Value>, statuses: &mut BTreeMap<String, Value>| -> Vec<Vec<Coin>>
			{
				let issuance_in = elements::TxIn {
					previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x50 + tag; 32]), 0),
					asset_issuance: elements::AssetIssuance {
						asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
						asset_entropy: [0x60 + tag; 32],
						amount: confidential::Value::Explicit(1),
						inflation_keys: confidential::Value::Null,
						..Default::default()
					},
					..Default::default()
				};
				let token = issuance_in.issuance_ids().0;
				let schedule = arca_covenant::ClockSchedule::new(token, op, exit_delay, expiries.clone()).unwrap();
				let preimage = |pi: usize| [tag * 0x20 + pi as u8 + 1; 32];
				let mut leaves = vec![];
				let mut placed = vec![];
				for (pi, (_, nonces)) in parts.iter().enumerate() {
					for n in nonces {
						placed.push((pi, *n));
						leaves.push(LeafSpec {
							claim: None, template: Template::Vtxo1, owner: keys.leaf_xonly(n).unwrap(), value: 1_000_000, owner_nonce: *n,
							operator_nonce: [0x70 + tag * 0x10 + leaves.len() as u8; 32], exit_delay,
							unlock_hash: sha256::Hash::hash(&preimage(pi)).to_byte_array(),
							htlc: None, order: None, landing: None, channel: None,
						});
					}
				}
				while leaves.len() < 4 {
					let i = leaves.len() as u8;
					leaves.push(LeafSpec {
						claim: None, template: Template::Vtxo1, owner: other_owner(90 + tag * 8 + i), value: 1_000_000,
						owner_nonce: [0xa0 + tag * 8 + i; 32], operator_nonce: [0xb0 + tag * 8 + i; 32], exit_delay,
						unlock_hash: [0xc0 + tag * 8 + i; 32], htlc: None, order: None, landing: None, channel: None,
					});
				}
				let tree = Tree::build(TreeParams {
					asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
					radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
				}, &leaves).unwrap();
				let round_tx = elements::Transaction {
					version: 2,
					lock_time: elements::LockTime::ZERO,
					input: vec![issuance_in],
					output: vec![
						tree.batch_output().txout(),
						elements::TxOut {
							asset: confidential::Asset::Explicit(token), value: confidential::Value::Explicit(1),
							nonce: confidential::Nonce::Null, script_pubkey: schedule.clock0_script_pubkey(), witness: Default::default(),
						},
					],
				};
				txs.push(round_tx.clone());
				let rtx = round_tx.txid();
				trees.insert((rtx.to_string(), 0), json!({
					"round_txid": rtx.to_string(), "batch_vout": 0, "kind": "tree", "asset": asset.to_string(),
					"genesis_hash": genesis.to_string(), "schedule": hex(&schedule.encode()), "burn": false, "delegated_reclaim": false,
					"radix": 4, "reserve": {"fixed": {"node": "1000", "entry": "1000"}}, "min_leaf": "1000",
					"leaves": leaves.iter().enumerate().map(|(i, l)| {
						let mut v = json!({
							"template": "vtxo-1", "owner": hex(&l.owner.serialize()), "value": l.value.to_string(),
							"owner_nonce": hex(&l.owner_nonce), "operator_nonce": hex(&l.operator_nonce),
							"exit_delay_units": l.exit_delay.units(), "unlock_hash": hex(&l.unlock_hash),
						});
						if let Some((pi, _)) = placed.get(i) {
							v["preimage"] = json!(hex(&preimage(*pi)));
						}
						v
					}).collect::<Vec<_>>(),
				}));
				let mut made = vec![];
				for (pi, (ins, nonces)) in parts.into_iter().enumerate() {
					let uh = sha256::Hash::hash(&preimage(pi)).to_byte_array();
					let first = placed.iter().position(|(p, _)| *p == pi).unwrap();
					let input_ids: Vec<LeafId> = ins.iter().map(|c| c.leaf_id).collect();
					let wanted: Vec<Wanted> = nonces.iter().map(|n| Wanted::Leaf {
						asset, value: 1_000_000, template: Template::Vtxo1, owner: keys.leaf_xonly(n).unwrap(), owner_nonce: *n,
						exit_delay, order: None, landing: None, channel: None,
					}).collect();
					let pid = hex(&participation_id(&chain, &op, &input_ids, &wanted, &[], None));
					let mut outputs_json = vec![];
					let mut status_outputs = vec![];
					let mut coins = vec![];
					for (j, n) in nonces.iter().enumerate() {
						let idx = first + j;
						let rec = tree.record(idx);
						let lid = rec.leaf_id().unwrap();
						let owner = keys.leaf_xonly(n).unwrap();
						let valid = NewRecord::Tree(rec.clone()).validate(&round_tx, &policy, &owner, n).unwrap();
						let auths = valid.sign_auths(&keys.leaf(n).unwrap(), auth_t);
						let coin_rec = CoinRecord::Leaf { record: rec.clone(), preimage: preimage(pi), auths };
						outputs_json.push(json!({"leaf": {
							"asset": asset.to_string(), "value": "1000000", "template": "vtxo-1", "owner": hex(&owner.serialize()),
							"owner_nonce": hex(n), "exit_delay_units": exit_delay.units(), "leaf_id": lid.to_string(),
						}}));
						status_outputs.push(json!({"kind": "leaf", "asset": asset.to_string(), "value": "1000000", "batch_vout": 0,
							"leaf_index": idx, "leaf_id": lid.to_string()}));
						coins.push(Coin {
							leaf_id: lid, nonce: *n, leaf: rec.leaf(), value: 1_000_000,
							entry: json!({
								"leaf_id": lid.to_string(), "kind": "batch", "owner": hex(&owner.serialize()), "owner_nonce": hex(n),
								"record": hex(&coin_rec.to_bytes().unwrap()),
								"batch": {"round_txid": rtx.to_string(), "round_state": "final", "batch_vout": 0, "leaf_index": idx,
									"participation_id": pid},
								"given": [],
							}),
						});
					}
					for c in ins {
						let key = keys.leaf(&c.nonce).unwrap();
						let ff = Forfeit::new(c.leaf, (asset, c.value), c.leaf_id, uh, connector_asset(rtx, 1), refund_delay, 1000).unwrap();
						c.entry["given"].as_array_mut().unwrap().push(json!({"participation": {
							"participation_id": pid, "state": "released",
							"attestation": hex(super::super::wallet::sign(&key, &unhex32(&pid).unwrap()).as_ref()),
							"returned": false, "inputs": input_ids.iter().map(|l| l.to_string()).collect::<Vec<_>>(),
							"outputs": outputs_json, "fees": [], "not_before": null, "unlock_hash": hex(&uh),
							"refund_delay_units": refund_delay.units(),
							"forfeits": [{
								"participation_id": pid, "round_txid": rtx.to_string(), "connector_vout": 1, "unlock_hash": hex(&uh),
								"refund_delay_units": refund_delay.units(), "margin": "1000",
								"owner_sig": hex(super::super::wallet::sign(&key, &ff.message().digest).as_ref()), "cosigned": true,
							}],
						}}));
					}
					statuses.insert(pid.clone(), json!({
						"participation_id": pid, "state": "released", "unlock_hash": hex(&uh), "refund_delay_units": refund_delay.units(),
						"round": {"txid": rtx.to_string(), "connector_vout": 1},
						"inputs": input_ids.iter().map(|l| json!({"leaf_id": l.to_string(), "margin": "1000", "returned": false})).collect::<Vec<_>>(),
						"outputs": status_outputs,
					}));
					made.push(coins);
				}
				made
			};

			let mut light = board(0, 1_000_000, &mut txs);
			let mut heavy = board(1, width as u64 * 1_000_000, &mut txs);
			let board_ids = vec![light.leaf_id.to_string(), heavy.leaf_id.to_string()];
			let n_nonces: Vec<[u8; 32]> = (0..width).map(|i| [0x40 + i as u8; 32]).collect();
			let mut r1 = round(1, vec![(vec![&mut light], vec![[0x3f; 32]]), (vec![&mut heavy], n_nonces)], &mut txs, &mut trees, &mut statuses);
			let mut n = r1.pop().unwrap();
			let k0 = r1.pop().unwrap().pop().unwrap();
			// Each `n_i` refreshed in a round of its own, as a long history's
			// refreshes are.
			let mut m: Vec<Coin> = vec![];
			for (i, c) in n.iter_mut().enumerate() {
				m.extend(round(2 + i as u8, vec![(vec![c], vec![[0x60 + i as u8; 32]])], &mut txs, &mut trees, &mut statuses).into_iter().flatten());
			}
			let mut o: Vec<Coin> = vec![];
			if deep {
				let last_parts: Vec<(Vec<&mut Coin>, Vec<[u8; 32]>)> = m.iter_mut().enumerate().map(|(i, c)| (vec![c], vec![[0x80 + i as u8; 32]])).collect();
				o = round(2 + width as u8, last_parts, &mut txs, &mut trees, &mut statuses).into_iter().flatten().collect();
			}
			let ids = |cs: &[Coin]| cs.iter().map(|c| c.leaf_id.to_string()).collect::<Vec<_>>();
			let round_leaf_ids = vec![vec![k0.leaf_id.to_string()], ids(&n), ids(&m), ids(&o)];
			// Served in this order, each leaf `n_i` (and `m_i` with `deep`)
			// without its record.
			let stub = |c: Coin| { let mut e = c.entry; e["record"] = json!(""); e };
			let mut leaf_entries = vec![light.entry, heavy.entry];
			leaf_entries.extend(n.into_iter().map(stub));
			if deep {
				leaf_entries.extend(m.into_iter().map(stub));
				leaf_entries.push(k0.entry);
				leaf_entries.extend(o.into_iter().map(|c| c.entry));
			} else {
				leaf_entries.push(k0.entry);
				leaf_entries.extend(m.into_iter().map(|c| c.entry));
			}
			for (i, e) in leaf_entries.iter_mut().enumerate() {
				e["cursor"] = json!((i + 1).to_string());
			}
			Self { genesis, op_kp, op, chain, asset, txs, trees, statuses, leaf_entries, board_ids, round_leaf_ids }
		}

		/// The coins of [`Self::build_wide_cascade`] an earlier version of the
		/// wallet left to a restore's history: the boards, given up for good
		/// on their owners' signatures, and each leaf served without its
		/// record.
		fn left_to_history(&self) -> Vec<Value> {
			self.leaf_entries.iter().filter(|e| self.board_ids.iter().any(|b| e["leaf_id"] == json!(b)) || e["record"] == json!(""))
				.cloned().collect()
		}

		/// The coins of [`Self::build_wide_cascade`] a restore checks at once
		/// beside the history [`Self::left_to_history`] keeps.
		fn checked_at_once(&self) -> Vec<Value> {
			let later = self.left_to_history();
			self.leaf_entries.iter().filter(|e| !later.contains(e)).cloned().collect()
		}

		fn start_mock_operator(&self, leaves: Vec<Value>, status_503: bool) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
			let (url, forfeit_calls, decline_calls, _) = self.start_counted_operator(leaves, status_503);
			(url, forfeit_calls, decline_calls)
		}

		/// [`Self::start_mock_operator`], with how many requests it answered,
		/// by call.
		#[allow(clippy::type_complexity)]
		fn start_counted_operator(&self, leaves: Vec<Value>, status_503: bool) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>,
			std::sync::Arc<std::sync::atomic::AtomicUsize>, std::sync::Arc<std::sync::Mutex<BTreeMap<String, usize>>>)
		{
			self.start_operator_with(leaves, status_503, MockBatches::Unknown)
		}

		/// [`Self::start_counted_operator`], answering the batched reads as
		/// `batches` says. Besides each call, it counts the items the batched
		/// reads named (`trees items`, `participation_statuses items`) and
		/// those named twice in one request (`… named twice`).
		#[allow(clippy::type_complexity)]
		fn start_operator_with(&self, leaves: Vec<Value>, status_503: bool, batches: MockBatches) -> (String,
			std::sync::Arc<std::sync::atomic::AtomicUsize>, std::sync::Arc<std::sync::atomic::AtomicUsize>,
			std::sync::Arc<std::sync::Mutex<BTreeMap<String, usize>>>)
		{
			use std::io::{BufRead, BufReader, Read, Write};
			use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
			let calls: Arc<std::sync::Mutex<BTreeMap<String, usize>>> = Default::default();
			let calls_srv = calls.clone();

			let forfeit_calls = Arc::new(AtomicUsize::new(0));
			let forfeit_calls_srv = forfeit_calls.clone();
			let decline_calls = Arc::new(AtomicUsize::new(0));
			let decline_calls_srv = decline_calls.clone();
			let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
			let url = format!("http://{}", listener.local_addr().unwrap());
			let info_json = json!({
				"genesis_hash": self.genesis.to_string(),
				"operator": self.op.to_string(),
				"keepers": {"keys": [], "required": 0},
				"min_exit_delay_units": 1,
				"max_exit_delay_units": 500,
				"assets": [{
					"asset": self.asset.to_string(),
					"min_leaf": "1000",
				}],
				"fees": {
					"margin_multiple": 1,
					"max_margin_multiple": 100,
					"floors": [{"asset": self.asset.to_string(), "floor_per_kvb": "1000"}],
				},
			});
			let trees = self.trees.clone();
			let statuses = self.statuses.clone();
			let op_kp = self.op_kp;
			let chain = self.chain;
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
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let call = path.rsplit('/').next().unwrap_or("");
					*calls_srv.lock().unwrap().entry(call.to_string()).or_default() += 1;
					// The calls a batched read batches, as each is answered alone.
					let one = |call: &str, req: &Value| -> (u16, Value) {
						match call {
							"participation_status" => {
								if status_503 {
									(503, json!({"code": "unavailable", "message": "status temporarily unavailable"}))
								} else {
									let pid = req["participation_id"].as_str().unwrap_or("");
									match statuses.get(pid) {
										Some(v) => (200, v.clone()),
										None => (404, json!({"code": "unknown", "message": "unknown participation"})),
									}
								}
							},
							_ => {
								let txid = req["txid"].as_str().unwrap_or("").to_string();
								let vout = req["vout"].as_u64().unwrap_or(0) as u32;
								match trees.get(&(txid, vout)) {
									Some(v) => (200, v.clone()),
									None => (404, json!({"code": "unknown", "message": "unknown tree"})),
								}
							},
						}
					};
					let batched = match call {
						"trees" => Some(("tree", "batches", "trees")),
						"participation_statuses" => Some(("participation_status", "ids", "statuses")),
						_ => None,
					};
					if let (Some((single, list, answers)), MockBatches::Missing | MockBatches::Served) = (batched, batches) {
						let (code, text) = if batches == MockBatches::Missing {
							(404, String::new())
						} else {
							let items = req[list].as_array().cloned().unwrap_or_default();
							let distinct = items.iter().map(Value::to_string).collect::<BTreeSet<_>>().len();
							let mut c = calls_srv.lock().unwrap();
							*c.entry(format!("{} items", call)).or_default() += items.len();
							*c.entry(format!("{} named twice", call)).or_default() += items.len() - distinct;
							drop(c);
							let mut entries = vec![];
							let mut failed = None;
							for item in items {
								let alone = if single == "tree" { item } else { json!({"participation_id": item}) };
								match one(single, &alone) {
									(200, v) => entries.push(v),
									(code, v) if code >= 500 => {
										failed = Some((code, v.to_string()));
										break;
									},
									(_, v) => entries.push(json!({"error": v})),
								}
							}
							failed.unwrap_or_else(|| (200, json!({ answers: entries }).to_string()))
						};
						let status_line = match code { 200 => "200 OK", 404 => "404 Not Found", _ => "503 Service Unavailable" };
						let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
							status_line, text.len(), text);
						continue;
					}
					let (code, out) = match call {
						"info" => (200u16, info_json.clone()),
						"challenge" => (200, json!({"challenge": "00".repeat(32)})),
						"mailbox" => (200, json!({"messages": []})),
						"plans" => (200, json!({"plans": []})),
						"bind_mailbox" => (200, json!({})),
						"witness" => {
							let nonce = unhex32(req["nonce"].as_str().unwrap_or("")).unwrap();
							let end_h = [0x11u8; 32];
							let sig = super::super::wallet::sign(&op_kp, &super::super::client::record_end_digest(&chain, 1, &end_h, &nonce));
							(200, json!({
								"end": {"entry": 1, "hash": hex(&end_h), "signature": hex(sig.as_ref())},
								"head": null,
								"hashes": [],
							}))
						},
						"leaf_data" => {
							let after: u64 = req["after"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0);
							let page: Vec<Value> = leaves.iter()
								.filter(|l| l["cursor"].as_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0) > after)
								.cloned().collect();
							let next = page.last().and_then(|l| l["cursor"].as_str().map(str::to_string));
							(200, json!({"leaves": page, "next": next, "receives": [], "held": [], "asked": []}))
						},
						"participation_status" | "tree" => one(call, &req),
						"forfeit_leaves" => {
							forfeit_calls_srv.fetch_add(1, Ordering::SeqCst);
							(200, json!({"state": "released"}))
						},
						"decline_participation" => {
							decline_calls_srv.fetch_add(1, Ordering::SeqCst);
							(200, json!({"state": "void"}))
						},
						_ => (200, json!({})),
					};
					let status_line = if code == 200 { "200 OK" } else if code == 503 { "503 Service Unavailable" } else { "404 Not Found" };
					let s = out.to_string();
					let _ = write!(stream, "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						status_line, s.len(), s);
				}
			});
			(url, forfeit_calls, decline_calls, calls)
		}
	}

	fn strip_forfeit_of(leaves: &[Value], strip_ids: &[&str]) -> Vec<Value> {
		let mut out = leaves.to_vec();
		for l in &mut out {
			let id = l["leaf_id"].as_str().unwrap_or("");
			if !strip_ids.contains(&id) {
				continue;
			}
			for g in l["given"].as_array_mut().into_iter().flatten() {
				if g["participation"].is_object() {
					g["participation"]["forfeits"] = json!([]);
				}
			}
		}
		out
	}

	/// A refresh of two coins `[b0, b1] -> n0`, restored when the operator
	/// withholds `forfeits` for one coin and keeps them for the other, in both
	/// orderings (both in one step and across separate history steps), and when
	/// the new leaf itself is withheld from `leaf_data` and recovered from the
	/// published tree: 0 `forfeit_leaves` calls across subsequent syncs,
	/// stripped coin is `handed`, kept coin is `spent`, new leaf is `live`, and
	/// the balance equals the lost wallet's.
	#[test]
	fn one_coins_forfeit_withheld_at_restore_handles_both_orderings() {
		let _serial = super::super::chain::gap_serial();
		use std::sync::atomic::Ordering;

		let fx = RefreshChainFixture::build_two_boards_one_round();
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let asset_str = fx.asset.to_string();
		let b0 = fx.board_ids[0].clone();
		let b1 = fx.board_ids[1].clone();
		let n0 = fx.round_leaf_ids[0][0].clone();

		for (strip, kept) in [(&b0, &b1), (&b1, &b0)] {
			// Variant 1: normal restore (new leaf in `leaf_data`), full history step + 3 syncs.
			let leaves = strip_forfeit_of(&fx.leaf_entries, &[strip.as_str()]);
			let (server_url, forfeit_calls, decline_calls) = fx.start_mock_operator(leaves.clone(), false);
			let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			w.restore().unwrap();
			assert_eq!(w.balance().unwrap()["held"][&asset_str], json!("4000000"), "after restore (strip {})", &strip[..8]);
			while w.restore_history().unwrap().is_some() {}
			for _ in 0..3 {
				w.sync().unwrap();
			}
			assert_eq!(forfeit_calls.load(Ordering::SeqCst), 0, "strip {}: forfeit_leaves must not run again", &strip[..8]);
			assert_eq!(decline_calls.load(Ordering::SeqCst), 0, "strip {}: decline_participation must not run", &strip[..8]);
			assert_eq!(w.store.coin(strip).unwrap().unwrap().state, super::super::round::HANDED, "strip {}: stripped coin must be handed", &strip[..8]);
			assert_eq!(w.store.coin(kept).unwrap().unwrap().state, "spent", "strip {}: kept coin must be spent", &strip[..8]);
			assert_eq!(w.store.coin(&n0).unwrap().unwrap().state, "live", "strip {}: new leaf must be live", &strip[..8]);
			assert_eq!(w.balance().unwrap()["held"][&asset_str], json!("4000000"), "strip {}: balance must match", &strip[..8]);

			// Variant 2: separate history steps (one coin per step) + 3 syncs.
			let (server_url2, forfeit_calls2, decline_calls2) = fx.start_mock_operator(leaves.clone(), false);
			let mut w2 = test_wallet(&server_url2, &node_url, fx.genesis, fx.op);
			w2.restore().unwrap();
			// The coin whose forfeit is withheld is not given up on its owner's
			// signatures: it is checked at once, and the kept coin alone waits.
			let hist = w2.history().unwrap();
			assert_eq!(ids_of(&hist), vec![kept.clone()], "strip {}: only the coin with its forfeit waits", &strip[..8]);
			assert!(w2.store.coin(strip).unwrap().is_some(), "strip {}: the stripped coin is checked at once", &strip[..8]);
			assert_eq!(w2.balance().unwrap()["held"][&asset_str], json!("4000000"), "split step 0 (strip {})", &strip[..8]);
			// Its step taken as one coin's.
			let info = w2.server_info().unwrap();
			w2.take_served(&info, &hist[0..1], &[], false, None).unwrap();
			w2.keep_history(&[]).unwrap();
			assert_eq!(w2.balance().unwrap()["held"][&asset_str], json!("4000000"), "split step 1 (strip {})", &strip[..8]);
			for _ in 0..3 {
				w2.sync().unwrap();
			}
			assert_eq!(forfeit_calls2.load(Ordering::SeqCst), 0, "split strip {}: forfeit_leaves must not run again", &strip[..8]);
			assert_eq!(decline_calls2.load(Ordering::SeqCst), 0, "split strip {}: decline_participation must not run", &strip[..8]);
			assert_eq!(w2.store.coin(strip).unwrap().unwrap().state, super::super::round::HANDED, "split strip {}: stripped coin must be handed", &strip[..8]);
			assert_eq!(w2.store.coin(kept).unwrap().unwrap().state, "spent", "split strip {}: kept coin must be spent", &strip[..8]);
			assert_eq!(w2.store.coin(&n0).unwrap().unwrap().state, "live", "split strip {}: new leaf must be live", &strip[..8]);
			assert_eq!(w2.balance().unwrap()["held"][&asset_str], json!("4000000"), "split strip {}: balance must match", &strip[..8]);

			// Variant 3: new leaf withheld from `leaf_data` (recovered from published tree).
			let without_new: Vec<Value> = leaves.into_iter().filter(|l| l["leaf_id"].as_str() != Some(n0.as_str())).collect();
			let (server_url3, forfeit_calls3, decline_calls3) = fx.start_mock_operator(without_new, false);
			let mut w3 = test_wallet(&server_url3, &node_url, fx.genesis, fx.op);
			w3.restore().unwrap();
			while w3.restore_history().unwrap().is_some() {}
			for _ in 0..3 {
				w3.sync().unwrap();
			}
			assert_eq!(forfeit_calls3.load(Ordering::SeqCst), 0, "withheld-new strip {}: forfeit_leaves must not run again", &strip[..8]);
			assert_eq!(decline_calls3.load(Ordering::SeqCst), 0, "withheld-new strip {}: decline_participation must not run", &strip[..8]);
			assert_eq!(w3.store.coin(strip).unwrap().unwrap().state, super::super::round::HANDED, "withheld-new strip {}: stripped coin must be handed", &strip[..8]);
			assert_eq!(w3.store.coin(kept).unwrap().unwrap().state, "spent", "withheld-new strip {}: kept coin must be spent", &strip[..8]);
			assert_eq!(w3.store.coin(&n0).unwrap().unwrap().state, "live", "withheld-new strip {}: recovered leaf must be live", &strip[..8]);
			assert_eq!(w3.balance().unwrap()["held"][&asset_str], json!("4000000"), "withheld-new strip {}: balance must match", &strip[..8]);
		}

		// Variant 4: served new leaf with ALL forfeits withheld (both inputs lack forfeits).
		let all_stripped = strip_forfeit_of(&fx.leaf_entries, &[b0.as_str(), b1.as_str()]);
		let (server_url4, forfeit_calls4, decline_calls4) = fx.start_mock_operator(all_stripped, false);
		let mut w4 = test_wallet(&server_url4, &node_url, fx.genesis, fx.op);
		w4.restore().unwrap();
		while w4.restore_history().unwrap().is_some() {}
		for _ in 0..3 {
			w4.sync().unwrap();
		}
		assert_eq!(forfeit_calls4.load(Ordering::SeqCst), 0, "all-stripped: forfeit_leaves must not run");
		assert_eq!(decline_calls4.load(Ordering::SeqCst), 0, "all-stripped: decline_participation must not run");
		assert_eq!(w4.store.coin(&b0).unwrap().unwrap().state, super::super::round::HANDED, "all-stripped: b0 must be handed");
		assert_eq!(w4.store.coin(&b1).unwrap().unwrap().state, super::super::round::HANDED, "all-stripped: b1 must be handed");
		assert_eq!(w4.store.coin(&n0).unwrap().unwrap().state, "live", "all-stripped: new leaf must be live");
		assert_eq!(w4.balance().unwrap()["held"][&asset_str], json!("4000000"), "all-stripped: balance must remain intact");
	}

	/// A chained 3-round refresh history restored one coin per step while
	/// `/v1/participation_status` returns 503 throughout: the balance never
	/// overcounts at any intermediate step, both when forfeits are present
	/// (coins settle `spent`) and when forfeits are withheld (coins without
	/// their own forfeit settle `handed`, never `spent`).
	#[test]
	fn chained_history_restore_with_participation_status_503_never_overcounts() {
		let _serial = super::super::chain::gap_serial();
		use std::sync::atomic::Ordering;

		let fx = RefreshChainFixture::build_three_round_chain();
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let asset_str = fx.asset.to_string();
		let b0 = fx.board_ids[0].clone();
		let b1 = fx.board_ids[1].clone();
		let l1a = fx.round_leaf_ids[0][0].clone();
		let l1b = fx.round_leaf_ids[0][1].clone();
		let l2 = fx.round_leaf_ids[1][0].clone();
		let l3 = fx.round_leaf_ids[2][0].clone();

		// Case 1: all forfeits present, `/v1/participation_status` returns 503.
		{
			let (server_url, forfeit_calls, decline_calls) = fx.start_mock_operator(fx.leaf_entries.clone(), true);
			let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			w.restore().unwrap();
			assert_eq!(w.balance().unwrap()["held"][&asset_str], json!("4000000"), "initial restore balance");
			assert_eq!(w.history_left().unwrap(), 5, "five historical coins queued");

			// Step one coin at a time using `restore_history_within` by pacing 1 coin per step.
			let mut steps = 0usize;
			while w.history_left().unwrap() > 0 {
				// Seed high pace so `restore_history_within(Some(1))` takes 1 coin per call.
				w.store.set_meta(HISTORY_PACE, "100").unwrap();
				let step = w.restore_history_within(Some(1)).unwrap().expect("history step");
				steps += 1;
				assert_eq!(step["checked"], json!(1), "step {} should check 1 coin", steps);
				let bal = w.balance().unwrap()["held"][&asset_str].clone();
				assert_eq!(bal, json!("4000000"), "forfeits-present step {}: balance overcounted ({})", steps, bal);
				assert!(steps <= 10, "too many steps");
			}
			assert_eq!(steps, 5);
			for id in [&b0, &b1, &l1a, &l1b, &l2] {
				assert_eq!(w.store.coin(id).unwrap().unwrap().state, "spent", "coin {} must be spent", &id[..8]);
			}
			assert_eq!(w.store.coin(&l3).unwrap().unwrap().state, "live");
			assert_eq!(forfeit_calls.load(Ordering::SeqCst), 0);
			assert_eq!(decline_calls.load(Ordering::SeqCst), 0);
		}

		// Case 2: forfeits withheld on `l1a` (1 of 2 in Round 2) and `b0` (0 of 1 in Round 1),
		// while `/v1/participation_status` returns 503 throughout.
		{
			let stripped = strip_forfeit_of(&fx.leaf_entries, &[l1a.as_str(), b0.as_str()]);
			let (server_url, forfeit_calls, decline_calls) = fx.start_mock_operator(stripped, true);
			let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			w.restore().unwrap();
			assert_eq!(w.balance().unwrap()["held"][&asset_str], json!("4000000"), "initial restore balance (withheld)");
			// A coin whose forfeit is withheld is not given up on its owner's
			// signatures: it is checked at once, with the leaf its refresh made
			// (`l1a` for `b0`, `l2` for `l1a`), and only `b1` and `l1b` wait.
			assert_eq!(w.history_ids().unwrap(), BTreeSet::from([b1.clone(), l1b.clone()]), "withheld: only the coins with forfeits wait");

			let mut steps = 0usize;
			while w.history_left().unwrap() > 0 {
				w.store.set_meta(HISTORY_PACE, "100").unwrap();
				let step = w.restore_history_within(Some(1)).unwrap().expect("history step");
				steps += 1;
				assert_eq!(step["checked"], json!(1), "withheld step {} should check 1 coin", steps);
				let bal = w.balance().unwrap()["held"][&asset_str].clone();
				assert_eq!(bal, json!("4000000"), "forfeits-withheld step {}: balance overcounted ({})", steps, bal);
				assert!(steps <= 10, "too many steps");
			}
			assert_eq!(steps, 2);
			assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, super::super::round::HANDED, "b0 without forfeit must be handed");
			assert_eq!(w.store.coin(&b1).unwrap().unwrap().state, "spent", "b1 with forfeit must be spent");
			assert_eq!(w.store.coin(&l1a).unwrap().unwrap().state, super::super::round::HANDED, "l1a without forfeit must be handed");
			assert_eq!(w.store.coin(&l1b).unwrap().unwrap().state, "spent", "l1b with forfeit must be spent");
			assert_eq!(w.store.coin(&l2).unwrap().unwrap().state, "spent", "l2 with forfeit must be spent");
			assert_eq!(w.store.coin(&l3).unwrap().unwrap().state, "live");
			assert_eq!(forfeit_calls.load(Ordering::SeqCst), 0);
			assert_eq!(decline_calls.load(Ordering::SeqCst), 0);
		}
	}

	/// A pending/unreleased participation whose new leaf is not held (or whose
	/// held leaf is `lost`) must not settle the given coin as `spent` or
	/// `handed` while `/v1/participation_status` returns 503.
	#[test]
	fn local_settlement_does_not_hide_coin_when_new_leaf_missing_or_lost() {
		let _serial = super::super::chain::gap_serial();

		let fx = RefreshChainFixture::build_two_boards_one_round();
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let b0 = fx.board_ids[0].clone();
		let b1 = fx.board_ids[1].clone();
		let n0 = fx.round_leaf_ids[0][0].clone();

		// Subcase A: new leaf not in `leaf_data` at all (unreleased / withheld),
		// status returns 503 -> coins stay `forfeited`, participation stays `forfeiting`.
		let without_new: Vec<Value> = fx.leaf_entries.iter()
			.filter(|l| l["leaf_id"].as_str() != Some(n0.as_str())).cloned().collect();
		let (server_url, _, _) = fx.start_mock_operator(without_new, true);
		let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		w.restore().unwrap();
		while w.restore_history().unwrap().is_some() {}
		assert!(w.store.coin(&n0).unwrap().is_none());
		assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "forfeited");
		assert_eq!(w.store.coin(&b1).unwrap().unwrap().state, "forfeited");

		// Subcase B: new leaf is held in `store` as `lost` (its round left the
		// chain), status returns 503 -> coins must NOT settle `spent`/`handed`.
		let (server_url2, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), true);
		let mut w2 = test_wallet(&server_url2, &node_url, fx.genesis, fx.op);
		w2.restore().unwrap();
		w2.store.set_coin_state(&n0, "lost", "round left the chain").unwrap();
		while w2.restore_history().unwrap().is_some() {}
		assert_eq!(w2.store.coin(&b0).unwrap().unwrap().state, "forfeited");
		assert_eq!(w2.store.coin(&b1).unwrap().unwrap().state, "forfeited");
	}

	/// A held `pending` leaf, or a held `live` leaf whose round is nonfinal on
	/// the current chain, must NOT locally complete the participation when
	/// `/v1/participation_status` returns 503.
	#[test]
	fn local_settlement_rejects_pending_or_nonfinal_held_leaf() {
		let _serial = super::super::chain::gap_serial();

		let fx = RefreshChainFixture::build_two_boards_one_round();
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let b0 = fx.board_ids[0].clone();
		let b1 = fx.board_ids[1].clone();
		let n0 = fx.round_leaf_ids[0][0].clone();
		let pid = fx.statuses.keys().next().unwrap().clone();
		let round_txid = fx.txs[2].txid().to_string();

		// Subcase A: held leaf state is `pending` -> must NOT settle locally.
		{
			let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), true);
			let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			w.restore().unwrap();
			w.store.set_coin_state(&n0, "pending", "round unconfirmed").unwrap();
			while w.restore_history().unwrap().is_some() {}
			assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "forfeited", "pending leaf must not settle b0");
			assert_eq!(w.store.coin(&b1).unwrap().unwrap().state, "forfeited", "pending leaf must not settle b1");
			assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "forfeiting", "pending leaf must not mark participation released");
		}

		// Subcase B: held leaf state is `live` in store, but its round is
		// unconfirmed/mempool (nonfinal) on the current chain -> must NOT settle locally.
		{
			let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), true);
			let mut w_seed = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			w_seed.restore().unwrap();
			let n0_row = w_seed.store.coin(&n0).unwrap().expect("n0 restored as live");
			assert_eq!(n0_row.state, "live");

			let mut mempool = BTreeSet::new();
			mempool.insert(round_txid.clone());
			let nonfinal_node = mock_multi_tx_node_with_mempool(fx.txs.clone(), fx.asset, mempool);
			let mut w = test_wallet(&server_url, &nonfinal_node, fx.genesis, fx.op);
			let n0_owner = w.keys.leaf_xonly(&n0_row.owner_nonce).unwrap().serialize();
			w.store.put_nonce(&n0_row.owner_nonce, &n0_owner, "restored").unwrap();
			w.store.put_coin(&n0_row).unwrap();
			w.store.use_nonce(&n0_row.owner_nonce, &n0).unwrap();

			let info = w.server_info().unwrap();
			w.take_served(&info, &fx.leaf_entries[0..2], &[], false, None).unwrap();
			assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "forfeited", "nonfinal round must not settle b0");
			assert_eq!(w.store.coin(&b1).unwrap().unwrap().state, "forfeited", "nonfinal round must not settle b1");
			assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "forfeiting", "nonfinal round must not mark participation released");
		}
	}

	/// A held leaf from an earlier round attempt (`round_a`) must NOT locally
	/// complete a participation whose stored round is a newer attempt (`round_b`).
	#[test]
	fn local_settlement_rejects_stale_attempt_leaf_for_newer_round() {
		let _serial = super::super::chain::gap_serial();

		let fx = RefreshChainFixture::build_two_boards_one_round();
		let round_a = fx.txs[2].txid().to_string();
		// Build a distinct confirmed transaction `round_b` to act as a newer attempt's round.
		let round_b_tx = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x99; 32]), 0),
				..Default::default()
			}],
			output: vec![],
		};
		let round_b = round_b_tx.txid().to_string();
		assert_ne!(round_a, round_b);
		let mut all_txs = fx.txs.clone();
		all_txs.push(round_b_tx);
		let node_url = mock_multi_tx_node(all_txs, fx.asset);
		let b0 = fx.board_ids[0].clone();
		let b1 = fx.board_ids[1].clone();
		let n0 = fx.round_leaf_ids[0][0].clone();
		let pid = fx.statuses.keys().next().unwrap().clone();

		let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), true);
		let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		// Restore the live leaf `n0` from `round_a` first.
		w.restore().unwrap();
		assert_eq!(w.store.coin(&n0).unwrap().unwrap().state, "live");
		assert_eq!(w.store.coin(&n0).unwrap().unwrap().bases, vec![round_a.clone()]);

		// Record the participation in `forfeiting` state pinned to newer attempt `round_b`,
		// with boards `b0` and `b1` held as `forfeited`.
		let p_json = &fx.leaf_entries[0]["given"][0]["participation"];
		let body = json!({
			"restored": true,
			"inputs": p_json["inputs"],
			"outputs": p_json["outputs"],
			"fees": p_json["fees"],
			"not_before": p_json["not_before"],
		});
		let given_json = serde_json::to_string(&vec![b0.clone(), b1.clone()]).unwrap();
		let wanted_json = json!([{"nonce": p_json["outputs"][0]["leaf"]["owner_nonce"]}]).to_string();
		// Put b0/b1 into store as forfeited (via stripping their `given` during direct store setup).
		let mut bare_boards = fx.leaf_entries[0..2].to_vec();
		for e in &mut bare_boards {
			e["given"] = json!([]);
		}
		let info = w.server_info().unwrap();
		w.take_served(&info, &bare_boards, &[], false, None).unwrap();
		w.store.set_coin_state(&b0, "forfeited", "attempt B").unwrap();
		w.store.set_coin_state(&b1, "forfeited", "attempt B").unwrap();
		w.store.put_participation(&pid, &body.to_string(), &given_json, &wanted_json).unwrap();
		w.store.set_participation(&pid, "forfeiting", None, Some(&round_b)).unwrap();

		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let mut trees = BTreeMap::new();
		let (mut restored, mut not_recovered) = (vec![], vec![]);
		w.restore_participations(&mut trees, now, &mut restored, &mut not_recovered).unwrap();

		let part = w.store.participation(&pid).unwrap().unwrap();
		assert_eq!(part.4, "forfeiting", "stale attempt leaf must not mark participation released");
		assert_eq!(part.6.as_deref(), Some(round_b.as_str()), "stored round_b must not be overwritten by round_a");
		assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "forfeited", "b0 must stay forfeited");
		assert_eq!(w.store.coin(&b1).unwrap().unwrap().state, "forfeited", "b1 must stay forfeited");
	}

	/// A mixed leaf+offboard participation must NOT be settled locally by
	/// `try_complete_from_held_leaves` when `/v1/participation_status` returns 503.
	#[test]
	fn local_settlement_rejects_mixed_leaf_and_offboard_participation() {
		let _serial = super::super::chain::gap_serial();
		use arca_covenant::encode::Encoding;
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;

		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op_kp = Keypair::from_seckey_slice(&secp, &[204; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = AssetId::from_slice(&[14; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let exit_delay = RelativeTime::from_units(254).unwrap();
		let refund_delay = RelativeTime::from_units(10).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

		let b_nonce = [0x1au8; 32];
		let b_owner = keys.leaf_xonly(&b_nonce).unwrap();
		let board = arca_covenant::BoardRecord {
			template: Template::Board1, owner: b_owner, owner_nonce: b_nonce, operator_nonce: [0x2a; 32],
			exit_delay, asset, value: 4_000_000, chain, operator: op, landing: None,
		};
		let board_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x3a; 32]), 0),
				..Default::default()
			}],
			output: vec![board.output().txout()],
		};
		let bid = board.leaf_id();
		let bid_str = bid.to_string();

		let out_nonce = [0x4au8; 32];
		let out_owner = keys.leaf_xonly(&out_nonce).unwrap();
		let preimage = [0x5au8; 32];
		let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x6a; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x6b; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(token, op, exit_delay, expiries).unwrap();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves: Vec<LeafSpec> = (0..4u8).map(|i| LeafSpec {
			claim: None, template: Template::Vtxo1,
			owner: if i == 0 { out_owner } else { other_owner(70 + i) },
			value: 3_000_000,
			owner_nonce: if i == 0 { out_nonce } else { [0x80 + i; 32] },
			operator_nonce: [0x90 + i; 32], exit_delay,
			unlock_hash: if i == 0 { unlock_hash } else { [0xa0 + i; 32] },
			htlc: None, order: None, landing: None, channel: None,
		}).collect();
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &leaves).unwrap();
		let round_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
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
		let rtx = round_tx.txid();
		let rtx_str = rtx.to_string();
		let leaf_rec = tree.record(0);
		let leaf_id = leaf_rec.leaf_id().unwrap().to_string();
		let policy = arca_covenant::WalletPolicy {
			min_exit_delay: RelativeTime::from_units(1).unwrap(),
			max_exit_delay: RelativeTime::from_units(500).unwrap(),
			horizon: 0,
			min_reserve: arca_covenant::ReserveFloor::Atoms(1),
			..arca_covenant::WalletPolicy::new(chain, op, now)
		};
		let valid_new = NewRecord::Tree(leaf_rec.clone()).validate(&round_tx, &policy, &out_owner, &out_nonce).unwrap();
		let auth_t = MedianTime::from_consensus(now.to_consensus_u32() - 3600).unwrap();
		let out_auths = valid_new.sign_auths(&keys.leaf(&out_nonce).unwrap(), auth_t);
		let out_coin_rec = CoinRecord::Leaf { record: leaf_rec, preimage, auths: out_auths };

		let off_script = elements::Script::from(vec![0x51, 0x20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
			17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]);
		let wanted = vec![
			Wanted::Leaf {
				asset, value: 3_000_000, template: Template::Vtxo1, owner: out_owner, owner_nonce: out_nonce,
				exit_delay, order: None, landing: None, channel: None,
			},
			Wanted::Offboard { asset, value: 1_000_000, script: off_script.clone() },
		];
		let pid = participation_id(&chain, &op, &[bid], &wanted, &[], None);
		let pid_hex = hex(&pid);
		let outputs_json = json!([
			{
				"leaf": {
					"asset": asset.to_string(), "value": "3000000", "template": "vtxo-1",
					"owner": hex(&out_owner.serialize()), "owner_nonce": hex(&out_nonce),
					"exit_delay_units": exit_delay.units(), "leaf_id": leaf_id,
				}
			},
			{
				"offboard": {
					"asset": asset.to_string(), "value": "1000000", "script": hex(off_script.as_bytes()),
				}
			}
		]);
		let b_key = keys.leaf(&b_nonce).unwrap();
		let att = super::super::wallet::sign(&b_key, &pid);
		let ff = Forfeit::new(board.leaf(), (asset, board.value), bid, unlock_hash, connector_asset(rtx, 1), refund_delay, 1000).unwrap();
		let ff_sig = super::super::wallet::sign(&b_key, &ff.message().digest);
		let leaf_entries = vec![
			json!({
				"cursor": "1", "leaf_id": bid_str, "kind": "board",
				"owner": hex(&b_owner.serialize()), "owner_nonce": hex(&b_nonce),
				"record": hex(&CoinRecord::Board(board).to_bytes().unwrap()),
				"board": {"txid": board_tx.txid().to_string(), "vout": 0, "state": "credited"},
				"given": [{
					"participation": {
						"participation_id": pid_hex, "state": "released", "attestation": hex(att.as_ref()),
						"returned": false, "inputs": [bid_str], "outputs": outputs_json,
						"fees": [], "not_before": null, "unlock_hash": hex(&unlock_hash),
						"refund_delay_units": refund_delay.units(),
						"forfeits": [{
							"participation_id": pid_hex, "round_txid": rtx_str, "connector_vout": 1,
							"unlock_hash": hex(&unlock_hash), "refund_delay_units": refund_delay.units(),
							"margin": "1000", "owner_sig": hex(ff_sig.as_ref()), "cosigned": true,
						}],
					}
				}],
			}),
			json!({
				"cursor": "2", "leaf_id": leaf_id, "kind": "batch",
				"owner": hex(&out_owner.serialize()), "owner_nonce": hex(&out_nonce),
				"record": hex(&out_coin_rec.to_bytes().unwrap()),
				"batch": {"round_txid": rtx_str, "round_state": "final", "batch_vout": 0, "leaf_index": 0, "participation_id": pid_hex},
				"given": [],
			}),
		];

		let tree_json = json!({
			"round_txid": rtx_str, "batch_vout": 0, "kind": "tree",
			"asset": asset.to_string(), "genesis_hash": genesis.to_string(),
			"schedule": hex(&schedule.encode()), "burn": false, "delegated_reclaim": false,
			"radix": 4, "reserve": {"fixed": {"node": "1000", "entry": "1000"}}, "min_leaf": "1000",
			"leaves": leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": "vtxo-1", "owner": hex(&l.owner.serialize()),
					"value": l.value.to_string(), "owner_nonce": hex(&l.owner_nonce),
					"operator_nonce": hex(&l.operator_nonce), "exit_delay_units": l.exit_delay.units(),
					"unlock_hash": hex(&l.unlock_hash),
				});
				if i == 0 {
					v["preimage"] = json!(hex(&preimage));
				}
				v
			}).collect::<Vec<_>>(),
		});
		let mut trees = BTreeMap::new();
		trees.insert((rtx_str.clone(), 0), tree_json);
		let fx = RefreshChainFixture {
			genesis, op_kp, op, chain, asset, txs: vec![board_tx, round_tx],
			trees, statuses: BTreeMap::new(), leaf_entries,
			board_ids: vec![bid_str.clone()], round_leaf_ids: vec![vec![leaf_id.clone()]],
		};
		let node_url = mock_multi_tx_node(fx.txs.clone(), asset);
		let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), true);
		let mut w = test_wallet(&server_url, &node_url, genesis, op);
		w.restore().unwrap();
		while w.restore_history().unwrap().is_some() {}
		assert_eq!(w.store.coin(&leaf_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.participation(&pid_hex).unwrap().unwrap().4, "forfeiting",
			"mixed leaf+offboard participation must NOT settle locally without validating offboard");
		assert_eq!(w.store.coin(&bid_str).unwrap().unwrap().state, "forfeited",
			"given coin of mixed leaf+offboard participation must stay forfeited when status is 503");
	}

	/// `rebuild_participation` with a 2-output wanted participation must NOT
	/// mark the participation `released` or settle given coins as `spent` or
	/// `handed` when the server omits or corrupts the 2nd output (leaf or offboard).
	#[test]
	fn rebuild_participation_rejects_omitted_or_corrupted_second_output() {
		let _serial = super::super::chain::gap_serial();
		use arca_covenant::encode::Encoding;
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;

		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[205; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = AssetId::from_slice(&[15; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w_delay = RelativeTime::from_units(254).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

		// Two boards as given coins: b0 (forfeited with forfeit) and b1 (given without forfeit).
		let mut board_txs = vec![];
		let mut board_rows = vec![];
		for idx in 0..2u8 {
			let b_nonce = [0x21 + idx; 32];
			let b_owner = keys.leaf_xonly(&b_nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: Template::Board1, owner: b_owner, owner_nonce: b_nonce, operator_nonce: [0x31 + idx; 32],
				exit_delay: w_delay, asset, value: 550_000, chain, operator: op, landing: None,
			};
			let btx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x41 + idx; 32]), idx as u32),
					..Default::default()
				}],
				output: vec![board.output().txout()],
			};
			board_txs.push(btx);
			board_rows.push((b_nonce, b_owner, board));
		}

		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x51; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x52; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(token, op, w_delay, expiries).unwrap();
		let preimage_p = [0x59u8; 32];
		let unlock_hash_p = sha256::Hash::hash(&preimage_p).to_byte_array();
		let nonce_1 = [0x61u8; 32];
		let nonce_2 = [0x62u8; 32];
		let owner_1 = keys.leaf_xonly(&nonce_1).unwrap();
		let owner_2 = keys.leaf_xonly(&nonce_2).unwrap();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves = vec![
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: owner_1, value: 500_000,
				owner_nonce: nonce_1, operator_nonce: [0x71; 32], exit_delay: w_delay,
				unlock_hash: unlock_hash_p, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: owner_2, value: 600_000,
				owner_nonce: nonce_2, operator_nonce: [0x72; 32], exit_delay: w_delay,
				unlock_hash: unlock_hash_p, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(30), value: 500_000,
				owner_nonce: [0x73; 32], operator_nonce: [0x83; 32], exit_delay: w_delay,
				unlock_hash: [0x93; 32], htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(31), value: 500_000,
				owner_nonce: [0x74; 32], operator_nonce: [0x84; 32], exit_delay: w_delay,
				unlock_hash: [0x94; 32], htlc: None, order: None, landing: None, channel: None,
			},
		];
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &leaves).unwrap();
		let offboard_script = elements::Script::from(unhex("51200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20").unwrap());
		let offboard_reclaim = RelativeTime::from_units(10).unwrap();
		let offboard_policy = arca_covenant::OffboardPolicy {
			unlock_hash: unlock_hash_p,
			destination: arca_covenant::ExplicitOutput::new(asset, 600_000, offboard_script.clone()),
			operator: op,
			reclaim_delay: offboard_reclaim,
		};
		let round_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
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
				offboard_policy.output(1000).txout(),
			],
		};
		let round_txid = round_tx.txid().to_string();
		let actual_1 = tree.record(0).leaf_id().unwrap().to_string();
		let actual_2 = tree.record(1).leaf_id().unwrap().to_string();
		let tree_json = json!({
			"round_txid": round_txid, "batch_vout": 0, "kind": "tree",
			"asset": asset.to_string(), "genesis_hash": genesis.to_string(),
			"schedule": hex(&schedule.encode()), "burn": false, "delegated_reclaim": false,
			"radix": 4, "reserve": {"fixed": {"node": "1000", "entry": "1000"}}, "min_leaf": "1000",
			"leaves": leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": "vtxo-1", "owner": hex(&l.owner.serialize()),
					"value": l.value.to_string(), "owner_nonce": hex(&l.owner_nonce),
					"operator_nonce": hex(&l.operator_nonce), "exit_delay_units": l.exit_delay.units(),
					"unlock_hash": hex(&l.unlock_hash),
				});
				if i < 2 {
					v["preimage"] = json!(hex(&preimage_p));
				}
				v
			}).collect::<Vec<_>>(),
		});

		let mut all_txs = board_txs.clone();
		all_txs.push(round_tx);
		let node = mock_multi_tx_node(all_txs.clone(), asset);
		let offboard_wanted_entry = json!({"offboard": {
			"asset": asset.to_string(),
			"value": "600000",
			"script": hex(offboard_script.as_bytes()),
		}});
		let offboard_status_entry = json!({
			"kind": "offboard",
			"asset": asset.to_string(),
			"value": "600000",
			"reclaim_delay_units": offboard_reclaim.units(),
			"offboard_vout": 2,
		});

		// Rejection subcases: (label, wanted_json, status_outputs)
		let cases = vec![
			(
				"omitted second leaf",
				json!([
					{"nonce": hex(&nonce_1), "asset": asset.to_string(), "value": "500000"},
					{"nonce": hex(&nonce_2), "asset": asset.to_string(), "value": "600000"},
				]),
				json!([
					{"kind": "leaf", "batch_vout": 0, "leaf_index": 0, "leaf_id": actual_1},
				]),
			),
			(
				"corrupted second leaf index",
				json!([
					{"nonce": hex(&nonce_1), "asset": asset.to_string(), "value": "500000"},
					{"nonce": hex(&nonce_2), "asset": asset.to_string(), "value": "600000"},
				]),
				json!([
					{"kind": "leaf", "batch_vout": 0, "leaf_index": 0, "leaf_id": actual_1},
					{"kind": "leaf", "batch_vout": 0, "leaf_index": 99, "leaf_id": actual_2},
				]),
			),
			(
				"omitted second offboard in mixed participation",
				json!([
					{"nonce": hex(&nonce_1), "asset": asset.to_string(), "value": "500000"},
					offboard_wanted_entry.clone(),
				]),
				json!([
					{"kind": "leaf", "batch_vout": 0, "leaf_index": 0, "leaf_id": actual_1},
				]),
			),
			(
				"duplicate offboard vouts",
				json!([
					offboard_wanted_entry.clone(),
					offboard_wanted_entry.clone(),
				]),
				json!([
					offboard_status_entry.clone(),
					offboard_status_entry.clone(),
				]),
			),
			(
				"reordered outputs",
				json!([
					{"nonce": hex(&nonce_1), "asset": asset.to_string(), "value": "500000"},
					{"nonce": hex(&nonce_2), "asset": asset.to_string(), "value": "600000"},
				]),
				json!([
					{"kind": "leaf", "batch_vout": 0, "leaf_index": 1, "leaf_id": actual_2},
					{"kind": "leaf", "batch_vout": 0, "leaf_index": 0, "leaf_id": actual_1},
				]),
			),
		];

		let sentinel_news = json!({"round": round_txid, "sentinel": true}).to_string();
		for (label, wanted_val, status_outputs) in cases {
			let status_json = json!({
				"state": "released",
				"unlock_hash": hex(&unlock_hash_p),
				"round": {"txid": round_txid},
				"outputs": status_outputs,
			});
			let mut routes = BTreeMap::new();
			routes.insert("tree".to_string(), tree_json.clone());
			routes.insert("participation_status".to_string(), status_json);
			let server = mock_operator_routes(routes);
			let mut w = test_wallet(&server, &node, genesis, op);

			let mut given_ids = vec![];
			for (idx, (b_nonce, b_owner, board)) in board_rows.iter().enumerate() {
				let rec = CoinRecord::Board(board.clone());
				let a = w.checked_as_held(&rec, b_owner, b_nonce, now).unwrap();
				let st = if idx == 0 { "forfeited" } else { "given" };
				let row = w.row(&rec, &a, st, "").unwrap();
				let id = row.leaf_id.clone();
				w.store.put_nonce(b_nonce, &b_owner.serialize(), "board").unwrap();
				w.store.put_coin(&row).unwrap();
				w.store.use_nonce(b_nonce, &id).unwrap();
				given_ids.push(id);
			}
			let pid = "part-incomplete";
			let given_json = serde_json::to_string(&given_ids).unwrap();
			w.store.put_participation(pid, &json!({"restored": true}).to_string(), &given_json, &wanted_val.to_string()).unwrap();
			w.store.set_participation(pid, "forfeiting", None, Some(&round_txid)).unwrap();
			w.store.set_participation_news(pid, &sentinel_news).unwrap();
			w.store.put_forfeit(&super::super::store::ForfeitRow {
				leaf_id: given_ids[0].clone(),
				participation: pid.into(),
				round: round_txid.clone(),
				connector_vout: 1,
				unlock_hash: hex(&unlock_hash_p),
				refund_units: 10,
				margin: 1000,
				from_height: 0,
				state: "signed".into(),
				note: String::new(),
			}).unwrap();
			w.store.put_nonce(&nonce_1, &owner_1.serialize(), "refresh").unwrap();
			w.store.put_nonce(&nonce_2, &owner_2.serialize(), "refresh").unwrap();

			let mut trees = BTreeMap::new();
			let (mut restored, mut not_recovered) = (vec![], vec![]);
			w.restore_participations(&mut trees, now, &mut restored, &mut not_recovered).unwrap();

			assert_eq!(w.store.participation(pid).unwrap().unwrap().4, "forfeiting",
				"{}: participation must NOT be marked released", label);
			assert_eq!(w.store.coin(&given_ids[0]).unwrap().unwrap().state, "forfeited",
				"{}: forfeited coin must NOT be marked spent or handed", label);
			assert_eq!(w.store.coin(&given_ids[1]).unwrap().unwrap().state, "given",
				"{}: given coin must NOT be marked spent or handed", label);
			assert_eq!(w.store.participation_news(pid).unwrap().as_deref(), Some(sentinel_news.as_str()),
				"{}: rejection must preserve existing participation_news", label);
		}

		// Offboard-only subcases on a final round:
		// 1) Without an on-chain unlock publishing the preimage, restore must
		//    NOT settle on the server's bare `released` status; it keeps the
		//    participation `forfeiting` and rebuilds the `offboards` list.
		// 2) Once the chain shows the offboard output unlocked with the
		//    preimage opening `unlock_hash`, restore settles each given coin
		//    per its own forfeit (`spent` with forfeit, `handed` without) and
		//    stores the preimage.
		let unlock_tx = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: elements::OutPoint::new(Txid::from_str(&round_txid).unwrap(), 2),
				witness: elements::TxInWitness {
					script_witness: vec![preimage_p.to_vec()],
					..Default::default()
				},
				..Default::default()
			}],
			output: vec![arca_covenant::ExplicitOutput::new(asset, 600_000, offboard_script.clone()).txout()],
		};
		let unlock_txid_str = unlock_tx.txid().to_string();
		let mut unlocked_txs = all_txs.clone();
		unlocked_txs.push(unlock_tx);
		let node_mempool_unlock = mock_multi_tx_node_with_mempool(unlocked_txs.clone(), asset, BTreeSet::from([unlock_txid_str]));
		let node_final_unlock = mock_multi_tx_node(unlocked_txs, asset);
		for (label, should_settle, node_url) in [
			("unspent", false, &node),
			("mempool unlock (not final)", false, &node_mempool_unlock),
			("final on-chain unlock", true, &node_final_unlock),
		] {
			let status_json = json!({
				"state": "released",
				"unlock_hash": hex(&unlock_hash_p),
				"round": {"txid": round_txid},
				"outputs": [offboard_status_entry.clone()],
			});
			let mut routes = BTreeMap::new();
			routes.insert("tree".to_string(), tree_json.clone());
			routes.insert("participation_status".to_string(), status_json);
			let server = mock_operator_routes(routes);
			let mut w = test_wallet(&server, node_url, genesis, op);

			let mut given_ids = vec![];
			for (idx, (b_nonce, b_owner, board)) in board_rows.iter().enumerate() {
				let rec = CoinRecord::Board(board.clone());
				let a = w.checked_as_held(&rec, b_owner, b_nonce, now).unwrap();
				let st = if idx == 0 { "forfeited" } else { "given" };
				let row = w.row(&rec, &a, st, "").unwrap();
				let id = row.leaf_id.clone();
				w.store.put_nonce(b_nonce, &b_owner.serialize(), "board").unwrap();
				w.store.put_coin(&row).unwrap();
				w.store.use_nonce(b_nonce, &id).unwrap();
				given_ids.push(id);
			}
			let pid = "part-offboard-only";
			let given_json = serde_json::to_string(&given_ids).unwrap();
			let wanted_val = json!([offboard_wanted_entry.clone()]);
			w.store.put_participation(pid, &json!({"restored": true}).to_string(), &given_json, &wanted_val.to_string()).unwrap();
			w.store.set_participation(pid, "forfeiting", None, Some(&round_txid)).unwrap();
			w.store.put_forfeit(&super::super::store::ForfeitRow {
				leaf_id: given_ids[0].clone(),
				participation: pid.into(),
				round: round_txid.clone(),
				connector_vout: 1,
				unlock_hash: hex(&unlock_hash_p),
				refund_units: 10,
				margin: 1000,
				from_height: 0,
				state: "signed".into(),
				note: String::new(),
			}).unwrap();

			let mut trees = BTreeMap::new();
			let (mut restored, mut not_recovered) = (vec![], vec![]);
			w.restore_participations(&mut trees, now, &mut restored, &mut not_recovered).unwrap();

			let part = w.store.participation(pid).unwrap().unwrap();
			let offboards_meta: Vec<Value> = w.store.meta("offboards").unwrap()
				.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
			assert!(offboards_meta.iter().any(|e| e["offboard"].as_str() == Some(pid)),
				"offboards list must be rebuilt on restore ({})", label);
			if should_settle {
				assert_eq!(part.4, "released", "offboard-only participation settles once unlocked on chain ({})", label);
				assert_eq!(part.5.as_deref(), Some(hex(&preimage_p).as_str()), "unlock preimage stored");
				assert_eq!(part.6.as_deref(), Some(round_txid.as_str()));
				assert_eq!(w.store.coin(&given_ids[0]).unwrap().unwrap().state, "spent",
					"forfeited coin of offboard-only participation must be spent");
				assert_eq!(w.store.coin(&given_ids[1]).unwrap().unwrap().state, super::super::round::HANDED,
					"no-forfeit sibling of offboard-only participation must be handed");
				assert!(offboards_meta.iter().any(|e| e["offboard"].as_str() == Some(pid) && e["at"].is_string()),
					"settled offboard entry must carry `at` for progress_offboards");
			} else {
				assert_eq!(part.4, "forfeiting", "offboard-only participation must NOT settle without final unlock ({})", label);
				assert_eq!(part.5, None);
				assert_eq!(w.store.coin(&given_ids[0]).unwrap().unwrap().state, "forfeited",
					"forfeited coin stays under its forfeit ({})", label);
				assert_eq!(w.store.coin(&given_ids[1]).unwrap().unwrap().state, "given",
					"sibling coin stays given ({})", label);
			}
			let saved_news: Value = serde_json::from_str(&w.store.participation_news(pid).unwrap().expect("news saved")).unwrap();
			assert_eq!(saved_news["unlock_hash"], json!(hex(&unlock_hash_p)));
			assert_eq!(saved_news["offboards"].as_array().map(|a| a.len()), Some(1));
		}
	}

	/// `follow_standing_rounds` / `recheck` must NOT partially settle a restored
	/// participation (2-leaf or mixed leaf+offboard) when only one matching leaf
	/// is held in a final round, and must NOT mark any given coin `spent` or `handed`.
	#[test]
	fn follow_standing_rounds_does_not_partially_settle_restored_participation() {
		let _serial = super::super::chain::gap_serial();
		use arca_covenant::encode::Encoding;
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;

		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[206; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = AssetId::from_slice(&[16; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w_delay = RelativeTime::from_units(254).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

		let mut board_txs = vec![];
		let mut board_rows = vec![];
		for idx in 0..2u8 {
			let b_nonce = [0x25 + idx; 32];
			let b_owner = keys.leaf_xonly(&b_nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: Template::Board1, owner: b_owner, owner_nonce: b_nonce, operator_nonce: [0x35 + idx; 32],
				exit_delay: w_delay, asset, value: 550_000, chain, operator: op, landing: None,
			};
			let btx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x45 + idx; 32]), idx as u32),
					..Default::default()
				}],
				output: vec![board.output().txout()],
			};
			board_txs.push(btx);
			board_rows.push((b_nonce, b_owner, board));
		}

		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x55; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x56; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(token, op, w_delay, expiries).unwrap();
		let preimage_p = [0x5au8; 32];
		let unlock_hash_p = sha256::Hash::hash(&preimage_p).to_byte_array();
		let nonce_1 = [0x65u8; 32];
		let nonce_2 = [0x66u8; 32];
		let owner_1 = keys.leaf_xonly(&nonce_1).unwrap();
		let owner_2 = keys.leaf_xonly(&nonce_2).unwrap();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves = vec![
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: owner_1, value: 500_000,
				owner_nonce: nonce_1, operator_nonce: [0x75; 32], exit_delay: w_delay,
				unlock_hash: unlock_hash_p, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: owner_2, value: 600_000,
				owner_nonce: nonce_2, operator_nonce: [0x76; 32], exit_delay: w_delay,
				unlock_hash: unlock_hash_p, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(32), value: 500_000,
				owner_nonce: [0x77; 32], operator_nonce: [0x87; 32], exit_delay: w_delay,
				unlock_hash: [0x97; 32], htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(33), value: 500_000,
				owner_nonce: [0x78; 32], operator_nonce: [0x88; 32], exit_delay: w_delay,
				unlock_hash: [0x98; 32], htlc: None, order: None, landing: None, channel: None,
			},
		];
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &leaves).unwrap();
		let round_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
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
		let round_txid = round_tx.txid().to_string();
		let actual_1 = tree.record(0).leaf_id().unwrap().to_string();
		let tree_json = json!({
			"round_txid": round_txid, "batch_vout": 0, "kind": "tree",
			"asset": asset.to_string(), "genesis_hash": genesis.to_string(),
			"schedule": hex(&schedule.encode()), "burn": false, "delegated_reclaim": false,
			"radix": 4, "reserve": {"fixed": {"node": "1000", "entry": "1000"}}, "min_leaf": "1000",
			"leaves": leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": "vtxo-1", "owner": hex(&l.owner.serialize()),
					"value": l.value.to_string(), "owner_nonce": hex(&l.owner_nonce),
					"operator_nonce": hex(&l.operator_nonce), "exit_delay_units": l.exit_delay.units(),
					"unlock_hash": hex(&l.unlock_hash),
				});
				if i < 2 {
					v["preimage"] = json!(hex(&preimage_p));
				}
				v
			}).collect::<Vec<_>>(),
		});

		let mut all_txs = board_txs.clone();
		all_txs.push(round_tx.clone());
		let node = mock_multi_tx_node(all_txs, asset);

		let leaf1_body = json!({"leaf": {
			"asset": asset.to_string(), "value": "500000", "template": "vtxo-1",
			"owner": hex(&owner_1.serialize()), "owner_nonce": hex(&nonce_1),
			"exit_delay_units": w_delay.units(),
		}});
		let leaf2_body = json!({"leaf": {
			"asset": asset.to_string(), "value": "600000", "template": "vtxo-1",
			"owner": hex(&owner_2.serialize()), "owner_nonce": hex(&nonce_2),
			"exit_delay_units": w_delay.units(),
		}});
		let offboard_body = json!({"offboard": {
			"asset": asset.to_string(), "value": "600000",
			"script": "51200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
		}});

		let cases = vec![
			(
				"partial 2-leaf restore",
				json!([leaf1_body.clone(), leaf2_body.clone()]),
				json!([
					{"nonce": hex(&nonce_1), "asset": asset.to_string(), "value": "500000"},
					{"nonce": hex(&nonce_2), "asset": asset.to_string(), "value": "600000"},
				]),
			),
			(
				"partial mixed leaf+offboard restore",
				json!([leaf1_body.clone(), offboard_body.clone()]),
				json!([
					{"nonce": hex(&nonce_1), "asset": asset.to_string(), "value": "500000"},
					offboard_body.clone(),
				]),
			),
		];

		for (label, body_outputs, wanted_val) in cases {
			let status_json = json!({
				"state": "released",
				"unlock_hash": hex(&unlock_hash_p),
				"round": {"txid": round_txid},
				"outputs": [{"kind": "leaf", "batch_vout": 0, "leaf_index": 0, "leaf_id": actual_1}],
			});
			let mut routes = BTreeMap::new();
			routes.insert("tree".to_string(), tree_json.clone());
			routes.insert("participation_status".to_string(), status_json);
			let server = mock_operator_routes(routes);
			let mut w = test_wallet(&server, &node, genesis, op);

			let mut given_ids = vec![];
			for (idx, (b_nonce, b_owner, board)) in board_rows.iter().enumerate() {
				let rec = CoinRecord::Board(board.clone());
				let a = w.checked_as_held(&rec, b_owner, b_nonce, now).unwrap();
				let st = if idx == 0 { "forfeited" } else { "given" };
				let row = w.row(&rec, &a, st, "").unwrap();
				let id = row.leaf_id.clone();
				w.store.put_nonce(b_nonce, &b_owner.serialize(), "board").unwrap();
				w.store.put_coin(&row).unwrap();
				w.store.use_nonce(b_nonce, &id).unwrap();
				given_ids.push(id);
			}
			// Hold only the first matching leaf (`leaf_1`) as `live` in the store.
			let new_rec1 = NewRecord::Tree(tree.record(0));
			let valid1 = new_rec1.validate(&round_tx, &w.followed_policy(new_rec1.first_expiry(), now), &owner_1, &nonce_1).unwrap();
			let auths1 = valid1.sign_auths(&w.keys.leaf(&nonce_1).unwrap(), now);
			let coin1 = new_rec1.coin(preimage_p, auths1).unwrap();
			let a1 = w.checked_as_held(&coin1, &owner_1, &nonce_1, now).unwrap();
			let row1 = w.row(&coin1, &a1, "live", "").unwrap();
			w.store.put_nonce(&nonce_1, &owner_1.serialize(), "restored").unwrap();
			w.store.put_coin(&row1).unwrap();
			w.store.use_nonce(&nonce_1, &row1.leaf_id).unwrap();
			w.store.put_nonce(&nonce_2, &owner_2.serialize(), "refresh").unwrap();

			let pid = "part-partial-follow";
			let given_json = serde_json::to_string(&given_ids).unwrap();
			let body = json!({"restored": true, "inputs": given_ids, "outputs": body_outputs});
			w.store.put_participation(pid, &body.to_string(), &given_json, &wanted_val.to_string()).unwrap();
			w.store.set_participation(pid, "forfeiting", None, Some(&round_txid)).unwrap();
			w.store.put_forfeit(&super::super::store::ForfeitRow {
				leaf_id: given_ids[0].clone(),
				participation: pid.into(),
				round: round_txid.clone(),
				connector_vout: 1,
				unlock_hash: hex(&unlock_hash_p),
				refund_units: 10,
				margin: 1000,
				from_height: 0,
				state: "signed".into(),
				note: String::new(),
			}).unwrap();

			// First, restore_participations declines partial settlement.
			let mut trees = BTreeMap::new();
			let (mut restored, mut not_recovered) = (vec![], vec![]);
			w.restore_participations(&mut trees, now, &mut restored, &mut not_recovered).unwrap();
			assert_eq!(w.store.participation(pid).unwrap().unwrap().4, "forfeiting", "{}: restore_participations must decline", label);

			// Now run `follow_standing_rounds` and `recheck`: neither may partially
			// settle the restored participation or mark any given coin `spent`/`handed`.
			w.follow_standing_rounds().unwrap();
			w.recheck().unwrap();

			assert_eq!(w.store.participation(pid).unwrap().unwrap().4, "forfeiting",
				"{}: follow_standing_rounds/recheck must NOT release partial restored participation", label);
			assert!(w.store.participation_news(pid).unwrap().is_none(),
				"{}: follow_standing_rounds/recheck must NOT write partial participation_news", label);
			assert_eq!(w.store.coin(&given_ids[0]).unwrap().unwrap().state, "forfeited",
				"{}: forfeited coin must NOT be marked spent or handed", label);
			assert_eq!(w.store.coin(&given_ids[1]).unwrap().unwrap().state, "given",
				"{}: no-forfeit sibling must NOT be marked spent or handed", label);
		}
	}

	/// `rebuild_participation` on a nonfinal round must NOT persist
	/// `participation_news`, and a subsequent sync / `take_released` with a
	/// released status and valid preimage must NOT settle the restored
	/// participation while the round remains nonfinal.
	#[test]
	fn rebuild_participation_and_take_released_refuse_nonfinal_settlement() {
		let _serial = super::super::chain::gap_serial();
		use arca_covenant::encode::Encoding;
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;

		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[207; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = AssetId::from_slice(&[17; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w_delay = RelativeTime::from_units(254).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

		let b_nonce = [0x29u8; 32];
		let b_owner = keys.leaf_xonly(&b_nonce).unwrap();
		let board = arca_covenant::BoardRecord {
			template: Template::Board1, owner: b_owner, owner_nonce: b_nonce, operator_nonce: [0x39; 32],
			exit_delay: w_delay, asset, value: 550_000, chain, operator: op, landing: None,
		};
		let btx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x49; 32]), 0),
				..Default::default()
			}],
			output: vec![board.output().txout()],
		};

		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x59; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x5a; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(token, op, w_delay, expiries).unwrap();
		let preimage_p = [0x5bu8; 32];
		let unlock_hash_p = sha256::Hash::hash(&preimage_p).to_byte_array();
		let nonce_1 = [0x69u8; 32];
		let owner_1 = keys.leaf_xonly(&nonce_1).unwrap();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves = vec![
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: owner_1, value: 500_000,
				owner_nonce: nonce_1, operator_nonce: [0x79; 32], exit_delay: w_delay,
				unlock_hash: unlock_hash_p, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(34), value: 500_000,
				owner_nonce: [0x7a; 32], operator_nonce: [0x8a; 32], exit_delay: w_delay,
				unlock_hash: [0x9a; 32], htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(35), value: 500_000,
				owner_nonce: [0x7b; 32], operator_nonce: [0x8b; 32], exit_delay: w_delay,
				unlock_hash: [0x9b; 32], htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(36), value: 500_000,
				owner_nonce: [0x7c; 32], operator_nonce: [0x8c; 32], exit_delay: w_delay,
				unlock_hash: [0x9c; 32], htlc: None, order: None, landing: None, channel: None,
			},
		];
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &leaves).unwrap();
		let round_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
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
		let round_txid = round_tx.txid().to_string();
		let actual_1 = tree.record(0).leaf_id().unwrap().to_string();
		let tree_json = json!({
			"round_txid": round_txid, "batch_vout": 0, "kind": "tree",
			"asset": asset.to_string(), "genesis_hash": genesis.to_string(),
			"schedule": hex(&schedule.encode()), "burn": false, "delegated_reclaim": false,
			"radix": 4, "reserve": {"fixed": {"node": "1000", "entry": "1000"}}, "min_leaf": "1000",
			"leaves": leaves.iter().enumerate().map(|(i, l)| {
				let mut v = json!({
					"template": "vtxo-1", "owner": hex(&l.owner.serialize()),
					"value": l.value.to_string(), "owner_nonce": hex(&l.owner_nonce),
					"operator_nonce": hex(&l.operator_nonce), "exit_delay_units": l.exit_delay.units(),
					"unlock_hash": hex(&l.unlock_hash),
				});
				if i == 0 {
					v["preimage"] = json!(hex(&preimage_p));
				}
				v
			}).collect::<Vec<_>>(),
		});

		let mut mempool = BTreeSet::new();
		mempool.insert(round_txid.clone());
		let nonfinal_node = mock_multi_tx_node_with_mempool(vec![btx, round_tx.clone()], asset, mempool);

		let pid = "part-nonfinal";
		let status_json = json!({
			"participation_id": pid,
			"state": "released",
			"unlock_hash": hex(&unlock_hash_p),
			"round": {"txid": round_txid},
			"outputs": [{"kind": "leaf", "batch_vout": 0, "leaf_index": 0, "leaf_id": actual_1}],
		});
		let mut routes = BTreeMap::new();
		routes.insert("tree".to_string(), tree_json);
		routes.insert("participation_status".to_string(), status_json);
		let server = mock_operator_routes(routes);
		let mut w = test_wallet(&server, &nonfinal_node, genesis, op);

		let rec = CoinRecord::Board(board);
		let a = w.checked_as_held(&rec, &b_owner, &b_nonce, now).unwrap();
		let row = w.row(&rec, &a, "forfeited", "").unwrap();
		let bid = row.leaf_id.clone();
		w.store.put_nonce(&b_nonce, &b_owner.serialize(), "board").unwrap();
		w.store.put_coin(&row).unwrap();
		w.store.use_nonce(&b_nonce, &bid).unwrap();
		w.store.put_nonce(&nonce_1, &owner_1.serialize(), "refresh").unwrap();

		let given_json = serde_json::to_string(&vec![bid.clone()]).unwrap();
		let wanted_val = json!([{"nonce": hex(&nonce_1), "asset": asset.to_string(), "value": "500000"}]);
		w.store.put_participation(pid, &json!({"restored": true}).to_string(), &given_json, &wanted_val.to_string()).unwrap();
		w.store.set_participation(pid, "forfeiting", None, Some(&round_txid)).unwrap();
		w.store.put_forfeit(&super::super::store::ForfeitRow {
			leaf_id: bid.clone(),
			participation: pid.into(),
			round: round_txid.clone(),
			connector_vout: 1,
			unlock_hash: hex(&unlock_hash_p),
			refund_units: 10,
			margin: 1000,
			from_height: 0,
			state: "signed".into(),
			note: String::new(),
		}).unwrap();

		// Pass 1: `restore_participations` (`rebuild_participation`) sees verified
		// outputs on a nonfinal round -> must NOT persist `participation_news` or settle.
		let mut trees = BTreeMap::new();
		let (mut restored, mut not_recovered) = (vec![], vec![]);
		w.restore_participations(&mut trees, now, &mut restored, &mut not_recovered).unwrap();
		assert!(w.store.participation_news(pid).unwrap().is_none(),
			"rebuild_participation must NOT persist participation_news while round is nonfinal");
		assert_eq!(w.store.participation(pid).unwrap().unwrap().4, "forfeiting",
			"nonfinal round must NOT settle restored participation");
		assert_eq!(w.store.coin(&bid).unwrap().unwrap().state, "forfeited");
		assert!(w.store.coin(&actual_1).unwrap().is_none());

		// Pass 2: subsequent sync (`progress_participations`) with released status
		// and valid preimage must STILL leave the participation unsettled.
		w.progress_participations().unwrap();
		assert!(w.store.participation_news(pid).unwrap().is_none(),
			"sync must NOT persist participation_news while round is nonfinal");
		assert_eq!(w.store.participation(pid).unwrap().unwrap().4, "forfeiting",
			"sync must NOT settle restored participation while round is nonfinal");
		assert_eq!(w.store.coin(&bid).unwrap().unwrap().state, "forfeited");
		assert!(w.store.coin(&actual_1).unwrap().is_none());

		// Pass 3 (defense-in-depth): even if `participation_news` already existed
		// in the store (e.g. from before a reorg), `take_released` must enforce
		// round finality for restored participations and refuse to call `finish`.
		let new_rec1 = NewRecord::Tree(tree.record(0));
		let valid1 = new_rec1.validate(&round_tx, &w.followed_policy(new_rec1.first_expiry(), now), &owner_1, &nonce_1).unwrap();
		let auths1 = valid1.sign_auths(&w.keys.leaf(&nonce_1).unwrap(), now);
		let news_json = json!({
			"round": round_txid,
			"leaves": [{
				"record": hex(&new_rec1.to_bytes().unwrap()),
				"nonce": hex(&nonce_1),
				"auths": auths1.iter().map(|(s, t)| json!({"signature": hex(s.as_ref()), "time": t.to_consensus_u32()})).collect::<Vec<_>>(),
			}],
		});
		w.store.set_participation_news(pid, &news_json.to_string()).unwrap();

		w.progress_participations().unwrap();
		assert_eq!(w.store.participation(pid).unwrap().unwrap().4, "forfeiting",
			"take_released must NOT settle restored participation while round is nonfinal");
		assert_eq!(w.store.coin(&bid).unwrap().unwrap().state, "forfeited",
			"take_released must NOT settle given coin while round is nonfinal");
		assert!(w.store.coin(&actual_1).unwrap().is_none(),
			"take_released must NOT store pending leaf while round is nonfinal");
	}

	/// When an unreleased participation already has a verified forfeit stored
	/// locally for coin `c`, a subsequent `void` or `expired` history entry
	/// omitting `forfeits` must NOT revive `c` to `live`.
	#[test]
	fn restore_participation_void_or_expired_without_forfeits_keeps_locally_forfeited_coin() {
		let _serial = super::super::chain::gap_serial();

		let fx = RefreshChainFixture::build_two_boards_one_round();
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let b0 = fx.board_ids[0].clone();
		let pid = fx.statuses.keys().next().unwrap().clone();
		let round_txid = fx.txs[2].txid().to_string();

		let now = MedianTime::from_consensus(1_800_000_000).unwrap();

		for cancel_state in ["void", "expired"] {
			for returned in [false, true] {
				// Case A: conflicting history entries in `entry["given"]` (first `issued`
				// with a verified forfeit, then `void`/`expired` omitting `forfeits`).
				{
					let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), true);
					let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
					let info = w.server_info().unwrap();

					let mut issued_g = fx.leaf_entries[0]["given"][0].clone();
					issued_g["participation"]["state"] = json!("issued");
					let mut cancel_g = fx.leaf_entries[0]["given"][0].clone();
					cancel_g["participation"]["state"] = json!(cancel_state);
					cancel_g["participation"]["returned"] = json!(returned);
					cancel_g["participation"]["forfeits"] = json!([]);

					let mut entry = fx.leaf_entries[0].clone();
					entry["given"] = json!([issued_g, cancel_g]);
					w.take_served(&info, &[entry], &[], false, None).unwrap();

					assert_eq!(w.store.forfeits_of(&b0).unwrap().len(), 1);
					assert_eq!(w.store.forfeits_of(&b0).unwrap()[0].state, "signed");
					assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "forfeited",
						"conflicting given[] state={} returned={}: coin with locally stored signed forfeit must NOT revive to live",
						cancel_state, returned);
				}

				// Case B: earlier response stored the verified forfeit, then a subsequent
				// `restore_participation` call delivers `void`/`expired` omitting `forfeits`.
				{
					let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), true);
					let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
					let info = w.server_info().unwrap();

					let mut issued_entry = fx.leaf_entries[0].clone();
					issued_entry["given"][0]["participation"]["state"] = json!("issued");
					w.take_served(&info, &[issued_entry], &[], false, None).unwrap();
					assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "forfeiting");
					assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "forfeited");

					let b0_row = w.store.coin(&b0).unwrap().unwrap();
					let b0_rec = Wallet::record_of(&b0_row).unwrap();
					let b0_owner = w.keys.leaf_xonly(&b0_row.owner_nonce).unwrap();
					let b0_valid = w.checked_as_held(&b0_rec, &b0_owner, &b0_row.owner_nonce, now).unwrap();

					let mut cancel_p = fx.leaf_entries[0]["given"][0]["participation"].clone();
					cancel_p["state"] = json!(cancel_state);
					cancel_p["returned"] = json!(returned);
					cancel_p["forfeits"] = json!([]);
					w.restore_participation(&b0, &b0_valid.valid, &cancel_p, now).unwrap();

					assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "forfeited",
						"subsequent cancel state={} returned={}: coin with locally stored signed forfeit must NOT revive to live",
						cancel_state, returned);
				}
			}
		}

		// Negative control: once the stored forfeit is proven dead (`void`),
		// a `void` history entry omitting `forfeits` leaves the participation
		// in its forfeit step (one coin's entry never demotes it), and the
		// coin given up to it; `sync` then reads it void and gives `b0` back,
		// live again, its only forfeit void.
		{
			let mut fx = fx.clone();
			let st = fx.statuses.get_mut(&pid).unwrap();
			st["state"] = json!("void");
			for i in st["inputs"].as_array_mut().unwrap() {
				i["returned"] = json!(true);
			}
			let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), false);
			let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			let info = w.server_info().unwrap();
			let mut issued_entry = fx.leaf_entries[0].clone();
			issued_entry["given"][0]["participation"]["state"] = json!("issued");
			w.take_served(&info, &[issued_entry], &[], false, None).unwrap();
			w.store.set_forfeit_state(&b0, &round_txid, "void", "round gone").unwrap();

			let b0_row = w.store.coin(&b0).unwrap().unwrap();
			let b0_rec = Wallet::record_of(&b0_row).unwrap();
			let b0_owner = w.keys.leaf_xonly(&b0_row.owner_nonce).unwrap();
			let b0_valid = w.checked_as_held(&b0_rec, &b0_owner, &b0_row.owner_nonce, now).unwrap();

			let mut cancel_p = fx.leaf_entries[0]["given"][0]["participation"].clone();
			cancel_p["state"] = json!("void");
			cancel_p["returned"] = json!(true);
			cancel_p["forfeits"] = json!([]);
			w.restore_participation(&b0, &b0_valid.valid, &cancel_p, now).unwrap();
			assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "forfeiting", "not demoted by one coin's entry");
			assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "given", "its only forfeit void: given up, not held under it");

			let out = w.progress_participations().unwrap();
			assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "void", "{:?}", out);
			assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "live",
				"coin whose only stored forfeit is already void may revive to live: {:?}", out);
		}
	}

	/// When a 2-coin participation is already `released` locally, restoring the
	/// 2nd coin with untrusted server state `void`, `expired`, or `pending`
	/// (with or without forfeit) must keep the participation `released`, settle
	/// the 2nd coin as `handed` (without forfeit) or `spent` (with forfeit), and
	/// NEVER demote the participation or mark the 2nd coin `live`.
	#[test]
	fn restore_participation_protects_released_across_all_server_states() {
		let _serial = super::super::chain::gap_serial();

		let fx = RefreshChainFixture::build_two_boards_one_round();
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let asset_str = fx.asset.to_string();
		let b0 = fx.board_ids[0].clone();
		let b1 = fx.board_ids[1].clone();
		let n0 = fx.round_leaf_ids[0][0].clone();
		let pid = fx.statuses.keys().next().unwrap().clone();

		for bad_state in ["void", "expired", "pending"] {
			for with_forfeit in [false, true] {
				let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), false);
				let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
				let info = w.server_info().unwrap();
				// Restore `n0` and `b0` first so `pid` is already `released` locally.
				w.take_served(&info, &[fx.leaf_entries[2].clone(), fx.leaf_entries[0].clone()], &[], false, None).unwrap();
				let part_before = w.store.participation(&pid).unwrap().unwrap();
				assert_eq!(part_before.4, "released");
				assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "spent");
				assert_eq!(w.store.coin(&n0).unwrap().unwrap().state, "live");

				// Now serve `b1` with untrusted server state `bad_state` (keeping valid attestation).
				let mut b1_entry = fx.leaf_entries[1].clone();
				b1_entry["given"][0]["participation"]["state"] = json!(bad_state);
				if !with_forfeit {
					b1_entry["given"][0]["participation"]["forfeits"] = json!([]);
				}
				w.take_served(&info, &[b1_entry], &[], false, None).unwrap();

				let part_after = w.store.participation(&pid).unwrap().unwrap();
				assert_eq!(part_after.4, "released", "state={} with_forfeit={}: participation must stay released", bad_state, with_forfeit);
				assert_eq!(part_after.5, part_before.5, "state={} with_forfeit={}: preimage must be preserved", bad_state, with_forfeit);
				assert_eq!(part_after.6, part_before.6, "state={} with_forfeit={}: round must be preserved", bad_state, with_forfeit);

				let expected_b1 = if with_forfeit { "spent" } else { super::super::round::HANDED };
				assert_eq!(w.store.coin(&b1).unwrap().unwrap().state, expected_b1,
					"state={} with_forfeit={}: b1 must be {} and never live", bad_state, with_forfeit, expected_b1);
				assert_eq!(w.balance().unwrap()["held"][&asset_str], json!("4000000"),
					"state={} with_forfeit={}: balance must never double-count", bad_state, with_forfeit);
			}
		}

		// Malformed completion evidence (malformed preimage) and malformed
		// `held_round` (`"not-a-txid"`) must refuse explicitly instead of
		// silently demoting.
		for (label, preimage_override, round_override) in [
			("malformed preimage", Some("not-valid-hex"), None),
			("malformed held_round", None, Some("not-a-txid")),
		] {
			let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), false);
			let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			let info = w.server_info().unwrap();
			w.take_served(&info, &[fx.leaf_entries[2].clone(), fx.leaf_entries[0].clone()], &[], false, None).unwrap();
			let orig = w.store.participation(&pid).unwrap().unwrap();
			let pre = preimage_override.or(orig.5.as_deref());
			let round_str = round_override.unwrap_or_else(|| orig.6.as_deref().unwrap());
			w.store.set_participation(&pid, "released", pre, Some(round_str)).unwrap();

			let mut b1_entry = fx.leaf_entries[1].clone();
			b1_entry["given"][0]["participation"]["state"] = json!("void");
			b1_entry["given"][0]["participation"]["forfeits"] = json!([]);
			w.take_served(&info, &[b1_entry], &[], false, None).unwrap();

			assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "released",
				"{}: must NOT demote released participation", label);
			assert!(!w.store.refusals().unwrap().is_empty(),
				"{}: must record an explicit refusal", label);
		}

		// Missing completion evidence (`preimage = None` on a leaf participation,
		// or `preimage = None` on an offboard-only participation without stored
		// `unlock_hash` in `participation_news`) must refuse explicitly instead
		// of demoting or reviving `b1`.
		for (label, wanted_json) in [
			("missing completion evidence (leaf)", json!([{"nonce": hex(&[0xaa; 32]), "asset": asset_str, "value": "4000000"}])),
			("missing completion evidence (offboard-only without news)", json!([{"offboard": {"asset": asset_str, "value": "4000000", "script": "51200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"}}])),
		] {
			let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), false);
			let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			let info = w.server_info().unwrap();
			let round_str = fx.txs[2].txid().to_string();
			let given_json = serde_json::to_string(&vec![b0.clone(), b1.clone()]).unwrap();
			w.store.put_participation(&pid, &json!({"restored": true}).to_string(), &given_json, &wanted_json.to_string()).unwrap();
			w.store.set_participation(&pid, "released", None, Some(&round_str)).unwrap();
			assert_eq!(w.store.participation(&pid).unwrap().unwrap().5, None);

			let mut b1_entry = fx.leaf_entries[1].clone();
			b1_entry["given"][0]["participation"]["state"] = json!("void");
			b1_entry["given"][0]["participation"]["forfeits"] = json!([]);
			w.take_served(&info, &[b1_entry], &[], false, None).unwrap();

			assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "released",
				"{}: must NOT demote released participation", label);
			assert!(!w.store.refusals().unwrap().is_empty(),
				"{}: must record an explicit refusal", label);
		}

		// Offboard-only stored-unlock fallback: an already-`released` offboard-only
		// participation with `preimage = None` and `unlock_hash` stored in
		// `participation_news` settles `b1` as `spent` (with forfeit) or `handed`
		// (without forfeit) without refusing or demoting.
		for with_forfeit in [false, true] {
			let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), false);
			let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			let info = w.server_info().unwrap();
			// Restore `b0` first, then convert the local participation record into a
			// released offboard-only participation with stored `unlock_hash` in news.
			let mut b0_bare = fx.leaf_entries[0].clone();
			b0_bare["given"] = json!([]);
			w.take_served(&info, &[b0_bare], &[], false, None).unwrap();
			let round_str = fx.txs[2].txid().to_string();
			let unlock_str = fx.leaf_entries[0]["given"][0]["participation"]["unlock_hash"].as_str().unwrap().to_string();
			let offboard_wanted = json!([{"offboard": {"asset": asset_str, "value": "4000000", "script": "51200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"}}]);
			let given_json = serde_json::to_string(&vec![b0.clone(), b1.clone()]).unwrap();
			w.store.put_participation(&pid, &json!({"restored": true}).to_string(), &given_json, &offboard_wanted.to_string()).unwrap();
			w.store.set_participation(&pid, "released", None, Some(&round_str)).unwrap();
			w.store.set_participation_news(&pid, &json!({"round": round_str, "unlock_hash": unlock_str}).to_string()).unwrap();

			let mut b1_entry = fx.leaf_entries[1].clone();
			b1_entry["given"][0]["participation"]["state"] = json!("void");
			if !with_forfeit {
				b1_entry["given"][0]["participation"]["forfeits"] = json!([]);
			}
			w.take_served(&info, &[b1_entry], &[], false, None).unwrap();

			assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "released",
				"offboard-only fallback (with_forfeit={}): must stay released", with_forfeit);
			assert!(w.store.refusals().unwrap().is_empty(),
				"offboard-only fallback (with_forfeit={}): must not record a refusal", with_forfeit);
			let expected_b1 = if with_forfeit { "spent" } else { super::super::round::HANDED };
			assert_eq!(w.store.coin(&b1).unwrap().unwrap().state, expected_b1,
				"offboard-only fallback (with_forfeit={}): b1 must be {}", with_forfeit, expected_b1);
		}
	}

	/// Two identical wanted leaves in one participation must NOT both match the
	/// same single held leaf in `try_complete_from_held_leaves`.
	#[test]
	fn local_settlement_deduplicates_consumed_leaf_ids_for_duplicate_wants() {
		let _serial = super::super::chain::gap_serial();

		let fx = RefreshChainFixture::build_two_boards_one_round();
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let b0 = fx.board_ids[0].clone();
		let b1 = fx.board_ids[1].clone();
		let n0 = fx.round_leaf_ids[0][0].clone();
		let round_txid = fx.txs[2].txid().to_string();

		let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), true);
		let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		// Restore the single live leaf `n0`.
		w.restore().unwrap();
		assert_eq!(w.store.coin(&n0).unwrap().unwrap().state, "live");

		// Store `b0` and `b1` as `forfeited` and create a restored participation
		// that wants TWO identical copies of `n0`'s output spec while only ONE
		// matching leaf `n0` is held in the store.
		let mut bare_boards = fx.leaf_entries[0..2].to_vec();
		for e in &mut bare_boards {
			e["given"] = json!([]);
		}
		let info = w.server_info().unwrap();
		w.take_served(&info, &bare_boards, &[], false, None).unwrap();
		w.store.set_coin_state(&b0, "forfeited", "dup-want").unwrap();
		w.store.set_coin_state(&b1, "forfeited", "dup-want").unwrap();

		let leaf_spec = fx.leaf_entries[0]["given"][0]["participation"]["outputs"][0].clone();
		let dup_pid = "part-dup-wants";
		let body = json!({
			"restored": true,
			"inputs": [b0, b1],
			"outputs": [leaf_spec.clone(), leaf_spec.clone()],
			"fees": [],
			"not_before": null,
		});
		let nonce_hex = leaf_spec["leaf"]["owner_nonce"].as_str().unwrap();
		let given_json = serde_json::to_string(&vec![b0.clone(), b1.clone()]).unwrap();
		let wanted_json = json!([{"nonce": nonce_hex}, {"nonce": nonce_hex}]).to_string();
		w.store.put_participation(dup_pid, &body.to_string(), &given_json, &wanted_json).unwrap();
		w.store.set_participation(dup_pid, "forfeiting", None, Some(&round_txid)).unwrap();

		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let mut trees = BTreeMap::new();
		let (mut restored, mut not_recovered) = (vec![], vec![]);
		w.restore_participations(&mut trees, now, &mut restored, &mut not_recovered).unwrap();

		assert_eq!(w.store.participation(dup_pid).unwrap().unwrap().4, "forfeiting",
			"single held leaf must NOT satisfy two identical wanted leaves");
		assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "forfeited");
		assert_eq!(w.store.coin(&b1).unwrap().unwrap().state, "forfeited");
	}

	/// A restored participation with pre-existing `participation_news` and a
	/// nonfinal preimage-revealing claim on a nonfinal round must NOT settle in
	/// `watch_forfeit` / `watch_forfeits`: while the round is nonfinal, the
	/// participation stays `forfeiting`, given coins remain unsettled (neither
	/// `spent` nor `handed`), no `pending` replacement leaf is stored, and the
	/// forfeit stays followed (`claiming`). Once the round becomes final, a
	/// subsequent `watch_forfeits` completes settlement cleanly.
	#[test]
	fn watch_forfeit_defers_restored_nonfinal_round_and_settles_once_final() {
		let _serial = super::super::chain::gap_serial();
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;
		use elements::hashes::sha256d;
		use std::io::{BufRead, BufReader, Read, Write};
		use std::sync::atomic::{AtomicBool, Ordering};
		use std::sync::Arc;

		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[208; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = AssetId::from_slice(&[18; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w_delay = RelativeTime::from_units(254).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

		let mut board_txs = vec![];
		let mut board_rows = vec![];
		for idx in 0..2u8 {
			let b_nonce = [0x31 + idx; 32];
			let b_owner = keys.leaf_xonly(&b_nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: Template::Board1, owner: b_owner, owner_nonce: b_nonce, operator_nonce: [0x41 + idx; 32],
				exit_delay: w_delay, asset, value: 550_000, chain, operator: op, landing: None,
			};
			let btx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x51 + idx; 32]), idx as u32),
					..Default::default()
				}],
				output: vec![board.output().txout()],
			};
			board_txs.push(btx);
			board_rows.push((b_nonce, b_owner, board));
		}

		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x61; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x62; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(token, op, w_delay, expiries).unwrap();
		let preimage_p = [0x63u8; 32];
		let unlock_hash_p = sha256::Hash::hash(&preimage_p).to_byte_array();
		let nonce_1 = [0x64u8; 32];
		let owner_1 = keys.leaf_xonly(&nonce_1).unwrap();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves = vec![
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: owner_1, value: 1_000_000,
				owner_nonce: nonce_1, operator_nonce: [0x81; 32], exit_delay: w_delay,
				unlock_hash: unlock_hash_p, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(41), value: 500_000,
				owner_nonce: [0x82; 32], operator_nonce: [0x92; 32], exit_delay: w_delay,
				unlock_hash: [0xa2; 32], htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(42), value: 500_000,
				owner_nonce: [0x83; 32], operator_nonce: [0x93; 32], exit_delay: w_delay,
				unlock_hash: [0xa3; 32], htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(43), value: 500_000,
				owner_nonce: [0x84; 32], operator_nonce: [0x94; 32], exit_delay: w_delay,
				unlock_hash: [0xa4; 32], htlc: None, order: None, landing: None, channel: None,
			},
		];
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &leaves).unwrap();
		let round_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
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
		let round_txid = round_tx.txid().to_string();
		let actual_1 = tree.record(0).leaf_id().unwrap().to_string();

		// Build the forfeit transaction (paying b0's forfeit output) and the
		// preimage-revealing claim transaction spending it.
		let b0_rec = CoinRecord::Board(board_rows[0].2.clone());
		let b0_valid = {
			let policy = arca_covenant::WalletPolicy::new(chain, op, now).receipt();
			b0_rec.validate(&[board_txs[0].clone()], &policy, &board_rows[0].1, &board_rows[0].0).unwrap()
		};
		let refund = RelativeTime::from_units(10).unwrap();
		let forfeit = Forfeit::new(
			b0_valid.leaf, (b0_valid.asset, b0_valid.value), b0_valid.id,
			unlock_hash_p, connector_asset(round_tx.txid(), 1), refund, 1000,
		).unwrap();
		let forfeit_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: elements::OutPoint::new(board_txs[0].txid(), 0),
				..Default::default()
			}],
			output: vec![forfeit.output().txout()],
		};
		let forfeit_outpoint = elements::OutPoint::new(forfeit_tx.txid(), 0);
		let mut claim_in = elements::TxIn {
			previous_output: forfeit_outpoint,
			..Default::default()
		};
		claim_in.witness.script_witness = vec![preimage_p.to_vec()];
		let claim_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![claim_in],
			output: vec![elements::TxOut {
				asset: confidential::Asset::Explicit(asset),
				value: confidential::Value::Explicit(549_000),
				nonce: confidential::Nonce::Null,
				script_pubkey: elements::Script::new(),
				witness: Default::default(),
			}],
		};

		let block_merkle = |txs: &[elements::Transaction]| -> elements::TxMerkleNode {
			let mut level: Vec<[u8; 32]> = txs.iter().map(|t| t.txid().to_byte_array()).collect();
			while level.len() > 1 {
				if level.len() % 2 == 1 {
					level.push(*level.last().unwrap());
				}
				level = level.chunks(2).map(|p| {
					let mut b = [0u8; 64];
					b[..32].copy_from_slice(&p[0]);
					b[32..].copy_from_slice(&p[1]);
					sha256d::Hash::hash(&b).to_byte_array()
				}).collect();
			}
			elements::TxMerkleNode::from_byte_array(level[0])
		};

		let block5_txs = vec![board_txs[0].clone(), board_txs[1].clone(), forfeit_tx.clone()];
		let mut block5 = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000,
				prev_blockhash: elements::BlockHash::all_zeros(),
				merkle_root: block_merkle(&block5_txs),
				time: 1_800_000_000,
				height: 5,
				ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: block5_txs,
		};
		super::super::chain::commit_block_witnesses(&mut block5);
		let block6_txs = vec![round_tx.clone(), claim_tx.clone()];
		let mut block6 = elements::Block {
			header: elements::BlockHeader {
				version: 0x20000000,
				prev_blockhash: block5.block_hash(),
				merkle_root: block_merkle(&block6_txs),
				time: 1_800_000_060,
				height: 6,
				ext: Default::default(),
				bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: block6_txs,
		};
		super::super::chain::commit_block_witnesses(&mut block6);

		let round_final = Arc::new(AtomicBool::new(false));
		let round_final_srv = round_final.clone();
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let node_url = format!("http://{}/", listener.local_addr().unwrap());
		let b4_hash = elements::BlockHash::all_zeros().to_string();
		let b5_hash = block5.block_hash().to_string();
		let b6_hash = block6.block_hash().to_string();
		let b5_hex = hex(&elements::encode::serialize(&block5));
		let b6_hex = hex(&elements::encode::serialize(&block6));
		let b5_hdr_hex = hex(&elements::encode::serialize(&block5.header));
		let b6_hdr_hex = hex(&elements::encode::serialize(&block6.header));
		let forfeit_txid_s = forfeit_tx.txid().to_string();
		let round_txid_s = round_txid.clone();
		let claim_txid_s = claim_tx.txid().to_string();
		let tx_map: BTreeMap<String, String> = [
			&board_txs[0], &board_txs[1], &forfeit_tx, &round_tx, &claim_tx,
		].into_iter().map(|t| (t.txid().to_string(), hex(&elements::encode::serialize(t)))).collect();
		let script_utxos: BTreeMap<String, Vec<(String, u32, u64)>> = {
			let mut m: BTreeMap<String, Vec<(String, u32, u64)>> = BTreeMap::new();
			for (t, h) in [(&board_txs[0], 5u64), (&board_txs[1], 5u64), (&round_tx, 6u64)] {
				let txid = t.txid().to_string();
				for (i, o) in t.output.iter().enumerate() {
					m.entry(hex(o.script_pubkey.as_bytes())).or_default().push((txid.clone(), i as u32, h));
				}
			}
			m
		};
		let fee_asset_str = asset.to_string();

		std::thread::spawn(move || {
			let answer = |call: &Value| -> Value {
				let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
				let is_final = round_final_srv.load(Ordering::SeqCst);
				let result = match method {
					"getblockchaininfo" => json!({
						"chain": "elementsregtest", "blocks": 6u64, "headers": 6u64,
						"bestblockhash": b6_hash, "mediantime": 1_800_000_060u64, "initialblockdownload": false,
					}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => json!([]),
					"getmempoolentry" => return json!({"id": id, "result": null, "error": {"code": -5, "message": "Transaction not in mempool"}}),
					"getsupervisedassets" => json!([]),
					"getfeeexchangerates" => json!({fee_asset_str.clone(): 100_000_000u64}),
					"dumpassetlabels" => json!({}),
					"getmempoolinfo" => json!({"minrelaytxfee": 0.00001}),
					"scantxoutset" => {
						let mut unspents = vec![];
						for d in call["params"][1].as_array().cloned().unwrap_or_default() {
							let Some(s) = d.as_str().and_then(|s| s.strip_prefix("raw(")).and_then(|s| s.strip_suffix(')')) else { continue };
							if let Some(hits) = script_utxos.get(s) {
								for (txid, vout, h) in hits {
									unspents.push(json!({"txid": txid, "vout": vout, "scriptPubKey": s, "height": h}));
								}
							}
						}
						json!({"success": true, "bestblock": b6_hash, "unspents": unspents})
					},
					"gettxout" => {
						let q = call["params"][0].as_str().unwrap_or("");
						let v = call["params"][1].as_u64().unwrap_or(u64::MAX);
						if q == forfeit_txid_s && v == 0 { Value::Null } else { json!({"value": 1}) }
					},
					"getrawtransaction" => {
						let q = call["params"][0].as_str().unwrap_or("");
						let Some(tx_hex) = tx_map.get(q) else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such transaction"}});
						};
						if call["params"].get(1) == Some(&json!(true)) {
							if q == round_txid_s || q == claim_txid_s {
								json!({"txid": q, "hex": tx_hex, "blockhash": b6_hash, "confirmations": 1})
							} else {
								json!({"txid": q, "hex": tx_hex, "blockhash": b5_hash, "confirmations": 2})
							}
						} else {
							json!(tx_hex)
						}
					},
					"getblockhash" => match call["params"][0].as_u64() {
						Some(4) => json!(b4_hash),
						Some(5) => json!(b5_hash),
						Some(6) => json!(b6_hash),
						_ => return json!({"id": id, "result": null, "error": {"code": -8, "message": "Block height out of range"}}),
					},
					"getblock" => {
						let q = call["params"][0].as_str().unwrap_or("");
						if q == b5_hash {
							json!(b5_hex)
						} else if q == b6_hash {
							json!(b6_hex)
						} else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": format!("Block not found ({}: {})", method, q)}});
						}
					},
					"getblockheader" => {
						let q = call["params"][0].as_str().unwrap_or("");
						let verbose = call["params"].get(1) != Some(&json!(false));
						if q == b4_hash {
							if verbose {
								json!({"hash": b4_hash, "confirmations": 3, "height": 4, "mediantime": 1_799_999_940u64, "poscertified": true})
							} else {
								json!(b5_hdr_hex)
							}
						} else if q == b5_hash {
							if verbose {
								json!({"hash": b5_hash, "confirmations": 2, "height": 5, "mediantime": 1_800_000_000u64, "poscertified": true})
							} else {
								json!(b5_hdr_hex)
							}
						} else if q == b6_hash {
							if verbose {
								json!({"hash": b6_hash, "confirmations": 1, "height": 6, "mediantime": 1_800_000_060u64, "poscertified": is_final})
							} else {
								json!(b6_hdr_hex)
							}
						} else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": format!("Block not found ({}: {})", method, q)}});
						}
					},
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
				};
				json!({"id": id, "result": result, "error": null})
			};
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
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(&answer).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});

		let server = mock_operator_routes(BTreeMap::new());
		let mut w = test_wallet(&server, &node_url, genesis, op);

		let mut given_ids = vec![];
		for (idx, (b_nonce, b_owner, board)) in board_rows.iter().enumerate() {
			let rec = CoinRecord::Board(board.clone());
			let a = w.checked_as_held(&rec, b_owner, b_nonce, now).unwrap();
			let st = if idx == 0 { "forfeited" } else { "given" };
			let row = w.row(&rec, &a, st, "").unwrap();
			let id = row.leaf_id.clone();
			w.store.put_nonce(b_nonce, &b_owner.serialize(), "board").unwrap();
			w.store.put_coin(&row).unwrap();
			w.store.use_nonce(b_nonce, &id).unwrap();
			given_ids.push(id);
		}
		w.store.put_nonce(&nonce_1, &owner_1.serialize(), "refresh").unwrap();

		let pid = "part-watch-forfeit-nonfinal";
		let given_json = serde_json::to_string(&given_ids).unwrap();
		let wanted_val = json!([{"nonce": hex(&nonce_1), "asset": asset.to_string(), "value": "1000000"}]);
		w.store.put_participation(pid, &json!({"restored": true}).to_string(), &given_json, &wanted_val.to_string()).unwrap();
		w.store.set_participation(pid, "forfeiting", None, Some(&round_txid)).unwrap();
		w.store.put_forfeit(&super::super::store::ForfeitRow {
			leaf_id: given_ids[0].clone(),
			participation: pid.into(),
			round: round_txid.clone(),
			connector_vout: 1,
			unlock_hash: hex(&unlock_hash_p),
			refund_units: refund.units(),
			margin: 1000,
			from_height: 5,
			state: "signed".into(),
			note: String::new(),
		}).unwrap();

		// Pre-existing `participation_news` and cached round tx (e.g., from before a reorg).
		w.store.put_tx(&round_txid, &elements::encode::serialize(&round_tx), "round").unwrap();
		let new_rec1 = NewRecord::Tree(tree.record(0));
		let valid1 = new_rec1.validate(&round_tx, &w.followed_policy(new_rec1.first_expiry(), now), &owner_1, &nonce_1).unwrap();
		let auths1 = valid1.sign_auths(&w.keys.leaf(&nonce_1).unwrap(), now);
		let news_json = json!({
			"round": round_txid,
			"leaves": [{
				"record": hex(&new_rec1.to_bytes().unwrap()),
				"nonce": hex(&nonce_1),
				"auths": auths1.iter().map(|(s, t)| json!({"signature": hex(s.as_ref()), "time": t.to_consensus_u32()})).collect::<Vec<_>>(),
			}],
		});
		w.store.set_participation_news(pid, &news_json.to_string()).unwrap();

		// Pass 1: round and preimage-revealing claim are nonfinal (in mempool).
		let events1 = w.watch_forfeits().unwrap();
		assert!(!events1.is_empty(), "watch_forfeits must report the claiming forfeit");
		assert!(events1.iter().all(|e| e.get("error").is_none()),
			"watch_forfeits must not error on Pass 1: {:?}", events1);
		assert_eq!(w.store.participation(pid).unwrap().unwrap().4, "forfeiting",
			"nonfinal round must keep restored participation in forfeiting");
		assert_eq!(w.store.participation(pid).unwrap().unwrap().5, None,
			"nonfinal round must not record preimage on restored participation");
		assert_eq!(w.store.coin(&given_ids[0]).unwrap().unwrap().state, "forfeited",
			"forfeited given coin must stay unsettled while round is nonfinal");
		assert_eq!(w.store.coin(&given_ids[1]).unwrap().unwrap().state, "given",
			"sibling given coin must stay unsettled while round is nonfinal");
		assert!(w.store.coin(&actual_1).unwrap().is_none(),
			"no pending replacement leaf may be stored while round is nonfinal");
		assert!(w.store.nonce(&nonce_1).unwrap().unwrap().leaf_id.is_none(),
			"replacement nonce must remain unused while round is nonfinal");
		assert_eq!(w.store.forfeits_of(&given_ids[0]).unwrap()[0].state, "claiming",
			"forfeit must remain followed in claiming state while round is nonfinal");

		// Defense-in-depth: calling `finish` directly while the restored round
		// is nonfinal must also defer without writing coins, nonces, or state.
		assert!(matches!(
			w.finish(pid, preimage_p, "claiming").unwrap(),
			super::super::round::Finish::Deferred { ref round, .. } if round == &round_txid
		), "finish must defer directly on a nonfinal restored round");
		assert_eq!(w.store.participation(pid).unwrap().unwrap().4, "forfeiting");
		assert!(w.store.coin(&actual_1).unwrap().is_none());
		assert_eq!(w.store.coin(&given_ids[0]).unwrap().unwrap().state, "forfeited");
		assert_eq!(w.store.coin(&given_ids[1]).unwrap().unwrap().state, "given");

		// Pass 2: round and claim become final in certified block 6.
		round_final.store(true, Ordering::SeqCst);
		w.chain.new_command();
		w.chain.drop_view();
		let events2 = w.watch_forfeits().unwrap();
		assert!(!events2.is_empty(), "watch_forfeits must settle once round is final");
		assert!(events2.iter().all(|e| e.get("error").is_none()),
			"watch_forfeits must not error on Pass 2: {:?}", events2);
		let part_after = w.store.participation(pid).unwrap().unwrap();
		assert_eq!(part_after.4, "released", "restored participation must release once round is final");
		assert_eq!(part_after.5.as_deref(), Some(hex(&preimage_p).as_str()));
		assert_eq!(part_after.6.as_deref(), Some(round_txid.as_str()));
		assert_eq!(w.store.coin(&actual_1).unwrap().expect("replacement leaf stored").state, "live",
			"replacement leaf must land live once round is final");
		assert_eq!(w.store.coin(&given_ids[0]).unwrap().unwrap().state, "spent",
			"given coin with verified forfeit must settle as spent");
		assert_eq!(w.store.coin(&given_ids[1]).unwrap().unwrap().state, super::super::round::HANDED,
			"sibling given coin without forfeit must settle as handed");
		assert_eq!(w.store.forfeits_of(&given_ids[0]).unwrap()[0].state, "claimed",
			"forfeit must transition to claimed once claim and round are final");
	}

	/// The non-restored `!already` branch of `follow_standing_rounds` must mark
	/// a given coin `spent` only when it has an exact matching verified forfeit
	/// (`participation == pid && round == k && unlock_hash == unlock`), mark a
	/// given coin with absent or mismatched forfeit ownership `handed` (never
	/// `spent`), and leave a superseded input coin's state untouched.
	#[test]
	fn follow_standing_rounds_non_restored_forfeit_ownership_and_superseded() {
		let _serial = super::super::chain::gap_serial();
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::confidential;

		let genesis = elements::BlockHash::all_zeros();
		let secp = Secp256k1::new();
		let op = Keypair::from_seckey_slice(&secp, &[209; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let chain = arca_covenant::Chain::new(genesis);
		let asset = AssetId::from_slice(&[19; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w_delay = RelativeTime::from_units(254).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];

		// 0: exact matching forfeit -> spent
		// 1: absent forfeit -> handed
		// 2: mismatched participation forfeit -> handed
		// 3: mismatched round/unlock forfeit -> handed
		// 4: superseded coin (natural lost) -> preserved
		// 5: superseded coin (forced forfeited + exact forfeit) -> preserved
		// 6, 7: replacement coins under reopened nonces of 4 and 5
		let mut board_txs = vec![];
		let mut board_rows = vec![];
		for idx in 0..8u8 {
			let b_nonce = match idx {
				6 => [0x71 + 4; 32],
				7 => [0x71 + 5; 32],
				_ => [0x71 + idx; 32],
			};
			let b_owner = keys.leaf_xonly(&b_nonce).unwrap();
			let board = arca_covenant::BoardRecord {
				template: Template::Board1, owner: b_owner, owner_nonce: b_nonce, operator_nonce: [0x81 + idx; 32],
				exit_delay: w_delay, asset, value: 300_000 + (idx as u64) * 1_000, chain, operator: op, landing: None,
			};
			let btx = elements::Transaction {
				version: 2, lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0x91 + idx; 32]), idx as u32),
					..Default::default()
				}],
				output: vec![board.output().txout()],
			};
			board_txs.push(btx);
			board_rows.push((b_nonce, b_owner, board));
		}

		let issuance_in = elements::TxIn {
			previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xa1; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0xa2; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let schedule = arca_covenant::ClockSchedule::new(token, op, w_delay, expiries).unwrap();
		let preimage_p = [0xa3u8; 32];
		let unlock_hash_p = sha256::Hash::hash(&preimage_p).to_byte_array();
		let nonce_out = [0xa4u8; 32];
		let owner_out = keys.leaf_xonly(&nonce_out).unwrap();
		let other_owner = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let leaves = vec![
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: owner_out, value: 1_500_000,
				owner_nonce: nonce_out, operator_nonce: [0xb1; 32], exit_delay: w_delay,
				unlock_hash: unlock_hash_p, htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(44), value: 500_000,
				owner_nonce: [0xb2; 32], operator_nonce: [0xc2; 32], exit_delay: w_delay,
				unlock_hash: [0xd2; 32], htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(45), value: 500_000,
				owner_nonce: [0xb3; 32], operator_nonce: [0xc3; 32], exit_delay: w_delay,
				unlock_hash: [0xd3; 32], htlc: None, order: None, landing: None, channel: None,
			},
			LeafSpec {
				claim: None, template: Template::Vtxo1, owner: other_owner(46), value: 500_000,
				owner_nonce: [0xb4; 32], operator_nonce: [0xc4; 32], exit_delay: w_delay,
				unlock_hash: [0xd4; 32], htlc: None, order: None, landing: None, channel: None,
			},
		];
		let tree = Tree::build(TreeParams {
			asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: ReserveRule::Fixed { node: 1000, entry: 1000 }, min_leaf: 1000,
		}, &leaves).unwrap();
		let round_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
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
		let round_txid = round_tx.txid().to_string();
		let other_round_txid = elements::Txid::from_byte_array([0xee; 32]).to_string();

		let mut all_txs = board_txs.clone();
		all_txs.push(round_tx.clone());
		let node_url = mock_multi_tx_node(all_txs, asset);
		let server = mock_operator_routes(BTreeMap::new());
		let mut w = test_wallet(&server, &node_url, genesis, op);

		let mut ids = vec![];
		for (idx, (b_nonce, b_owner, board)) in board_rows.iter().enumerate() {
			let rec = CoinRecord::Board(board.clone());
			let a = w.checked_as_held(&rec, b_owner, b_nonce, now).unwrap();
			let st = match idx {
				0 | 2 | 3 | 4 | 5 => "forfeited",
				1 => "given",
				_ => "live",
			};
			let row = w.row(&rec, &a, st, "").unwrap();
			let id = row.leaf_id.clone();
			if idx < 6 {
				w.store.put_nonce(b_nonce, &b_owner.serialize(), "board").unwrap();
				w.store.put_coin(&row).unwrap();
				w.store.use_nonce(b_nonce, &id).unwrap();
			} else {
				w.store.wait_on_nonce(b_nonce).unwrap();
				w.store.put_coin(&row).unwrap();
				w.store.use_nonce(b_nonce, &id).unwrap();
				w.store.supersede_reopened_nonce_coins(&b_owner.serialize(), &id).unwrap();
			}
			ids.push(id);
		}
		assert_eq!(w.store.coin(&ids[4]).unwrap().unwrap().state, "lost");
		assert!(w.store.is_coin_superseded(&ids[4]).unwrap());
		assert!(w.store.is_coin_superseded(&ids[5]).unwrap());
		// Also verify `!is_coin_superseded` itself blocks overwriting a superseded
		// coin even if its row state is `forfeited`.
		w.store.set_coin_state(&ids[5], "forfeited", "superseded-guard-check").unwrap();

		// Hold the opened replacement leaf in the standing final round.
		let new_rec = NewRecord::Tree(tree.record(0));
		let valid_out = new_rec.validate(&round_tx, &w.followed_policy(new_rec.first_expiry(), now), &owner_out, &nonce_out).unwrap();
		let auths_out = valid_out.sign_auths(&w.keys.leaf(&nonce_out).unwrap(), now);
		let coin_out = new_rec.coin(preimage_p, auths_out).unwrap();
		let a_out = w.checked_as_held(&coin_out, &owner_out, &nonce_out, now).unwrap();
		let row_out = w.row(&coin_out, &a_out, "live", "").unwrap();
		w.store.put_nonce(&nonce_out, &owner_out.serialize(), "refresh").unwrap();
		w.store.put_coin(&row_out).unwrap();
		w.store.use_nonce(&nonce_out, &row_out.leaf_id).unwrap();

		let pid = "part-non-restored-standing";
		let given_ids = ids[..6].to_vec();
		let given_json = serde_json::to_string(&given_ids).unwrap();
		let wanted_val = json!([{"nonce": hex(&nonce_out), "asset": asset.to_string(), "value": "1500000"}]);
		// Non-restored participation (`restored` absent) in `forfeiting` (`!already`).
		w.store.put_participation(pid, "{}", &given_json, &wanted_val.to_string()).unwrap();
		w.store.set_participation(pid, "forfeiting", None, Some(&round_txid)).unwrap();

		// Exact matching forfeit for ids[0] (`participation == pid && round == k && unlock_hash == unlock`).
		w.store.put_forfeit(&super::super::store::ForfeitRow {
			leaf_id: ids[0].clone(),
			participation: pid.into(),
			round: round_txid.clone(),
			connector_vout: 1,
			unlock_hash: hex(&unlock_hash_p),
			refund_units: 10,
			margin: 1000,
			from_height: 0,
			state: "signed".into(),
			note: String::new(),
		}).unwrap();
		// Mismatched participation forfeit for ids[2].
		w.store.put_forfeit(&super::super::store::ForfeitRow {
			leaf_id: ids[2].clone(),
			participation: "other-participation".into(),
			round: round_txid.clone(),
			connector_vout: 1,
			unlock_hash: hex(&unlock_hash_p),
			refund_units: 10,
			margin: 1000,
			from_height: 0,
			state: "signed".into(),
			note: String::new(),
		}).unwrap();
		// Mismatched round and unlock_hash forfeit for ids[3].
		w.store.put_forfeit(&super::super::store::ForfeitRow {
			leaf_id: ids[3].clone(),
			participation: pid.into(),
			round: other_round_txid,
			connector_vout: 1,
			unlock_hash: hex(&[0x55u8; 32]),
			refund_units: 10,
			margin: 1000,
			from_height: 0,
			state: "signed".into(),
			note: String::new(),
		}).unwrap();
		// Exact matching forfeit on superseded coin ids[5] to verify `!is_coin_superseded` guard.
		w.store.put_forfeit(&super::super::store::ForfeitRow {
			leaf_id: ids[5].clone(),
			participation: pid.into(),
			round: round_txid.clone(),
			connector_vout: 1,
			unlock_hash: hex(&unlock_hash_p),
			refund_units: 10,
			margin: 1000,
			from_height: 0,
			state: "signed".into(),
			note: String::new(),
		}).unwrap();

		w.follow_standing_rounds().unwrap();

		let part = w.store.participation(pid).unwrap().unwrap();
		assert_eq!(part.4, "released", "non-restored standing participation must transition to released");
		assert_eq!(part.5.as_deref(), Some(hex(&preimage_p).as_str()));
		assert_eq!(part.6.as_deref(), Some(round_txid.as_str()));

		assert_eq!(w.store.coin(&ids[0]).unwrap().unwrap().state, "spent",
			"given coin with exact matching verified forfeit must become spent");
		assert_eq!(w.store.coin(&ids[1]).unwrap().unwrap().state, super::super::round::HANDED,
			"given coin without forfeit must become handed (not spent)");
		assert_eq!(w.store.coin(&ids[2]).unwrap().unwrap().state, super::super::round::HANDED,
			"given coin with mismatched participation forfeit must become handed (not spent)");
		assert_eq!(w.store.coin(&ids[3]).unwrap().unwrap().state, super::super::round::HANDED,
			"given coin with mismatched round/unlock forfeit must become handed (not spent)");
		assert_eq!(w.store.coin(&ids[4]).unwrap().unwrap().state, "lost",
			"superseded lost input coin must keep its state");
		assert_eq!(w.store.coin(&ids[5]).unwrap().unwrap().state, "forfeited",
			"superseded input coin must not be overwritten even with matching forfeit");
	}

	/// What a restore's history ends with, to compare two runs of one: each
	/// coin's state and value, each forfeit's participation, round and state,
	/// each participation's state, round and whether it holds its preimage,
	/// and the balance.
	fn history_end_state(w: &Wallet) -> Value {
		let coins: BTreeMap<String, Value> = w.store.coins().unwrap().into_iter().map(|c| {
			let forfeits: Vec<Value> = w.store.forfeits_of(&c.leaf_id).unwrap().into_iter()
				.map(|f| json!([f.participation, f.round, f.state])).collect();
			(c.leaf_id.clone(), json!({"state": c.state, "value": c.value, "forfeits": forfeits}))
		}).collect();
		let participations: BTreeMap<String, Value> = w.store.participations().unwrap().into_iter()
			.map(|p| (p.0, json!({"state": p.4, "preimage": p.5.is_some(), "round": p.6}))).collect();
		json!({"coins": coins, "participations": participations, "held": w.balance().unwrap()["held"],
			"left": w.history_left().unwrap()})
	}

	/// The wallet a program opens on the store at `path`: a new process, which
	/// keeps nothing of the last but the store. `fresh` sets the store up as
	/// [`test_wallet`] does, the first time.
	fn wallet_at(path: &std::path::Path, server: &str, node: &str, genesis: elements::BlockHash, operator: XOnlyPublicKey, fresh: bool) -> Wallet {
		if fresh {
			set_up_test_store(&super::super::store::Store::open(path).unwrap(), server, node, genesis, operator);
		}
		Wallet::open_in(super::super::store::Store::open(path).unwrap(), TEST_MNEMONIC, Some("p".into())).unwrap()
	}

	/// The checks of a coin of a restore's history whose released refresh
	/// brings in many new leaves, each given up again and again, each time in
	/// a round of its own (arca #860), read ahead what they read, the operator
	/// first and the node in a few batches, from a process that has read
	/// nothing of the chain yet (a page loaded again): no new leaf asks the
	/// operator where its batch is, nor the node for it alone or for a scan of
	/// its set of unspent outputs; each participation rebuilt and each
	/// published batch is asked once in the step; and the node is asked as
	/// often for four new leaves, and five rounds, as for one leaf and two
	/// rounds. The step settles everything the coin brings in, and the
	/// balance is the lost wallet's before and after it.
	#[test]
	fn history_heavy_coin_reads_its_cascade_ahead_not_leaf_by_leaf() {
		let _serial = super::super::chain::gap_serial();
		let mut requests = vec![];
		for width in [1usize, 4] {
			let fx = RefreshChainFixture::build_wide_cascade(width, true);
			let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
			let (server_url, _, _, calls) = fx.start_counted_operator(fx.checked_at_once(), false);
			let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			restore_kept(&mut w, &fx);
			let asset = fx.asset.to_string();
			let whole = json!(((1 + width) * 1_000_000).to_string());
			assert_eq!(w.balance().unwrap()["held"][&asset], whole, "width {}: after the restore", width);
			assert_eq!(w.history_left().unwrap(), 2 + 2 * width, "width {}: light, heavy, and each n_i and m_i", width);
			// Its weight: the heavy coin's step rebuilds its refresh and each
			// n_i's; the light coin's completes from the leaf held.
			let list = w.history().unwrap();
			let listed = Wallet::listed_by_nonce(&list);
			assert_eq!(w.cascade_of(&list[0..1], &listed).unwrap().rebuilt.len(), 0, "width {}", width);
			assert_eq!(w.cascade_of(&list[1..2], &listed).unwrap().rebuilt.len(), 1 + width, "width {}", width);

			// The light coin, in a slice of its own.
			w.store.set_meta(HISTORY_PACE, "100").unwrap();
			let light = w.restore_history_within(Some(1)).unwrap().unwrap();
			assert_eq!(light["checked"], json!(1), "width {}: {}", width, light);
			assert_eq!(w.balance().unwrap()["held"][&asset], whole, "width {}: after the light coin", width);

			// The heavy coin, in a process that has read nothing of the chain.
			w.chain = super::super::chain::ChainSource::new(&node_url, Some("u"), None, None);
			*w.base_index.borrow_mut() = Default::default();
			w.resolved.borrow_mut().clear();
			calls.lock().unwrap().clear();
			let heavy = w.restore_history_within(Some(1)).unwrap().unwrap();
			let asked = calls.lock().unwrap().clone();
			assert_eq!(heavy["checked"], json!(1), "width {}: {}", width, heavy);
			assert_eq!(heavy["left"], json!(0), "width {}: the step settles everything the coin brings in: {}", width, heavy);
			assert_eq!(asked.get("batch_status"), None, "width {}: a new leaf asked where its batch is: {:?}", width, asked);
			assert_eq!(asked.get("participation_status"), Some(&(1 + width)), "width {}: each rebuilt once: {:?}", width, asked);
			assert_eq!(asked.get("tree"), Some(&(1 + width)), "width {}: the batch of each round rebuilt, once: {:?}", width, asked);
			let alone = w.chain.asked_by_method();
			assert!(!alone.contains_key("scantxoutset"), "width {}: a new leaf's base looked for in the set of unspent outputs: {:?}", width, alone);
			assert!(!alone.contains_key("getrawtransaction"), "width {}: a transaction read alone: {:?}", width, alone);
			requests.push(w.chain.calls().0);

			// Everything settled, as the lost wallet left it.
			assert_eq!(w.balance().unwrap()["held"][&asset], whole, "width {}: after the heavy coin", width);
			for id in fx.board_ids.iter().chain(&fx.round_leaf_ids[1]).chain(&fx.round_leaf_ids[2]) {
				assert_eq!(w.store.coin(id).unwrap().map(|c| c.state), Some("spent".to_string()), "width {}: {}", width, id);
			}
			for id in fx.round_leaf_ids[0].iter().chain(&fx.round_leaf_ids[3]) {
				assert_eq!(w.store.coin(id).unwrap().map(|c| c.state), Some("live".to_string()), "width {}: {}", width, id);
			}
			assert!(w.store.participations().unwrap().iter().all(|p| p.4 == "released"), "width {}: every refresh completed", width);
		}
		assert_eq!(requests[1], requests[0], "the node is asked as often for four new leaves in four rounds as for one: {:?}", requests);
		assert!(requests[0] <= 9, "a few batches: the heavy coin's step asked the node {} times", requests[0]);
	}

	/// A slice takes a coin whose step rebuilds participations only as the
	/// first of a slice (arca #860): its weight (the coin, and each
	/// participation its step rebuilds) at the pace would overrun a slice
	/// that has checked a coin already, so it waits first in the list, with
	/// nothing of it written, and the next slice takes it whatever it weighs
	/// and settles everything it brings in before it ends. The balance is the
	/// lost wallet's at the end of every slice, each participation is asked
	/// of the operator once in the whole history, and the end is the end of
	/// the history checked in whole steps.
	#[test]
	fn history_heavy_coin_waits_for_a_slice_of_its_own() {
		let _serial = super::super::chain::gap_serial();
		let width = 3;
		let fx = RefreshChainFixture::build_wide_cascade(width, true);
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let (server_url, _, _, calls) = fx.start_counted_operator(fx.checked_at_once(), false);
		let asset = fx.asset.to_string();
		let whole = json!(((1 + width) * 1_000_000).to_string());
		let (light, heavy) = (fx.board_ids[0].clone(), fx.board_ids[1].clone());

		let mut reference = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		restore_kept(&mut reference, &fx);
		while reference.restore_history().unwrap().is_some() {}
		let reference = history_end_state(&reference);
		assert_eq!(reference["left"], json!(0));
		assert_eq!(reference["held"][&asset], whole);

		let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		restore_kept(&mut w, &fx);
		calls.lock().unwrap().clear();
		// A pace a dear coin taught: a slice of half a second has room for a
		// unit, and a coin of five units would overrun it by far.
		w.store.set_meta(HISTORY_PACE, "1000").unwrap();
		let first = w.restore_history_within(Some(500)).unwrap().unwrap();
		assert_eq!(first["checked"], json!(1), "the light coin alone: {}", first);
		assert_eq!(w.store.coin(&light).unwrap().map(|c| c.state), Some("spent".to_string()));
		assert!(w.store.coin(&heavy).unwrap().is_none(), "nothing of the heavy coin is written");
		assert_eq!(w.history().unwrap()[0]["leaf_id"], json!(heavy), "the heavy coin waits first in the list");
		assert_eq!(first["left"], json!(1 + 2 * width));
		assert_eq!(w.balance().unwrap()["held"][&asset], whole, "after the first slice");

		// The coins of the list it brings in may be checked after it in the
		// slice, as held already; whatever the slice's budget leaves, none is
		// left unsettled.
		let second = w.restore_history_within(Some(500)).unwrap().unwrap();
		assert_eq!(second["restored"][0]["leaf_id"], json!(heavy), "the heavy coin first: {}", second);
		assert_eq!(second["left"], json!(0), "settled with all it brings in: {}", second);
		assert_eq!(w.balance().unwrap()["held"][&asset], whole, "after the second slice");
		assert!(w.restore_history_within(Some(500)).unwrap().is_none());

		let asked = calls.lock().unwrap().clone();
		assert_eq!(asked.get("participation_status"), Some(&(1 + width)), "each rebuilt participation asked once: {:?}", asked);
		assert_eq!(asked.get("tree"), Some(&(1 + width)), "each published batch asked once: {:?}", asked);
		assert_eq!(history_end_state(&w), reference, "a history checked in slices ends as one checked in whole steps");
	}

	/// A program that closes between two slices of a restore's history, and
	/// opens the store again (a page loaded again), leaves the store where a
	/// slice can resume it (arca #860): at the end of every slice nothing is
	/// half done (no participation left in its forfeit step, no coin of the
	/// list held, the list and its ids alike) and the balance is the lost
	/// wallet's; and the history ends as one checked in whole steps in one
	/// process ends, for a history whose dear coin rebuilds a refresh with
	/// three new leaves, each given up twice more.
	#[test]
	fn history_interrupted_between_slices_resumes_to_the_unsliced_end() {
		let _serial = super::super::chain::gap_serial();
		let width = 3;
		let fx = RefreshChainFixture::build_wide_cascade(width, true);
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let (server_url, _, _) = fx.start_mock_operator(fx.checked_at_once(), false);
		let asset = fx.asset.to_string();
		let whole = json!(((1 + width) * 1_000_000).to_string());

		let mut reference = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		restore_kept(&mut reference, &fx);
		while reference.restore_history().unwrap().is_some() {}
		let reference = history_end_state(&reference);

		let dir = tempfile::tempdir().unwrap();
		let path = dir.path().join("wallet.sqlite");
		let left = {
			let mut w = wallet_at(&path, &server_url, &node_url, fx.genesis, fx.op, true);
			restore_kept(&mut w, &fx);
			w.history_left().unwrap()
		};
		assert_eq!(left, 2 + 2 * width);
		let mut slices = 0;
		loop {
			// A new process for every slice: the store alone carries on.
			let mut w = wallet_at(&path, &server_url, &node_url, fx.genesis, fx.op, false);
			let Some(slice) = w.restore_history_within(Some(1)).unwrap() else {
				assert_eq!(history_end_state(&w), reference, "the history ends as one checked in whole steps");
				break;
			};
			slices += 1;
			assert_eq!(slice["checked"], json!(1), "slice {}: {}", slices, slice);
			assert_eq!(w.balance().unwrap()["held"][&asset], whole, "slice {}: the balance", slices);
			let ids = w.history_ids().unwrap();
			let listed: BTreeSet<String> = w.history().unwrap().iter().map(|e| e["leaf_id"].as_str().unwrap().to_string()).collect();
			assert_eq!(ids, listed, "slice {}: the list and its ids alike", slices);
			for id in &listed {
				assert!(w.store.coin(id).unwrap().is_none(), "slice {}: coin {} of the list is held", slices, id);
			}
			assert!(w.store.participations().unwrap().iter().all(|p| p.4 == "released"),
				"slice {}: a participation left half done: {:?}", slices, w.store.participations().unwrap());
			assert!(slices <= 2, "the light coin, then the heavy one with all it brings in");
		}
		assert_eq!(slices, 2);
	}

	/// What a slice reads ahead for a coin's step, before the coin is taken
	/// (arca #860), writes nothing: a slice that ends there, or a program
	/// that closes there, leaves the store as it was. And it holds what it
	/// read for the step alone: none of it is there for the next.
	#[test]
	fn history_read_ahead_writes_nothing_and_ends_with_its_step() {
		let _serial = super::super::chain::gap_serial();
		let width = 2;
		let fx = RefreshChainFixture::build_wide_cascade(width, true);
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let (server_url, _, _, calls) = fx.start_counted_operator(fx.checked_at_once(), false);
		let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		restore_kept(&mut w, &fx);
		let before = (history_end_state(&w), w.history().unwrap(), w.history_ids().unwrap(), w.store.meta(HISTORY_PACE).unwrap(),
			w.store.meta(HISTORY_LOOKED).unwrap());
		calls.lock().unwrap().clear();

		let list = w.history().unwrap();
		let listed = Wallet::listed_by_nonce(&list);
		let cascade = w.cascade_of(&list[1..2], &listed).unwrap();
		assert_eq!(cascade.rebuilt.len(), 1 + width, "the heavy refresh and each n_i's");
		*w.read_ahead.borrow_mut() = Some(ReadAhead::default());
		w.read_ahead_cascade(&cascade).unwrap();
		{
			let read = w.read_ahead.borrow();
			let read = read.as_ref().unwrap();
			assert_eq!(read.statuses.len(), 1 + width);
			assert!(read.statuses.values().all(|s| s.as_ref().is_ok_and(|s| s["state"] == "released")));
			assert_eq!(read.trees.len(), 1 + width);
			assert!(read.trees.values().all(Result::is_ok));
		}
		w.read_ahead.borrow_mut().take();
		let asked = calls.lock().unwrap().clone();
		assert_eq!(asked.get("participation_status"), Some(&(1 + width)), "{:?}", asked);
		assert_eq!(asked.get("tree"), Some(&(1 + width)), "{:?}", asked);
		let after = (history_end_state(&w), w.history().unwrap(), w.history_ids().unwrap(), w.store.meta(HISTORY_PACE).unwrap(),
			w.store.meta(HISTORY_LOOKED).unwrap());
		assert_eq!(after, before, "reading ahead wrote to the store");

		// A step holds what it reads for itself alone.
		w.store.set_meta(HISTORY_PACE, "100").unwrap();
		w.restore_history_within(Some(1)).unwrap().unwrap();
		assert!(w.read_ahead.borrow().is_none(), "the step's reads outlive it");
		calls.lock().unwrap().clear();
		w.restore_history_within(Some(1)).unwrap().unwrap();
		assert!(w.read_ahead.borrow().is_none(), "the step's reads outlive it");
		assert_eq!(calls.lock().unwrap().get("participation_status"), Some(&(1 + width)), "the heavy coin's step asks again what it needs");
	}

	/// The guard that ends a catch-up's read past a settled cursor (arca
	/// #946 asked whether `CUL`'s catch-up could read on for good): a cursor
	/// the operator names is read on from only when it is past the one asked,
	/// so an operator that names the same cursor again, or one behind it, is
	/// read no further at once, and one that names a cursor further on
	/// without end is read for at most `LEAF_DATA_PAGES` pages, the cap the
	/// read applies beside it.
	#[test]
	fn a_settled_cursor_is_read_on_from_only_past_the_one_asked() {
		// From the first read: any cursor the operator can name; nothing that
		// is not one.
		for n in ["e:5.1", "e:W5:1", "e:0.0"] {
			assert!(settled_advances("0", n), "{}", n);
		}
		for n in ["", "0", "e", "e:5", "e:W5", "e:x.1", "e:5.y", "e:W5:z", "e:Wx:1"] {
			assert!(!settled_advances("0", n), "{:?} is no cursor", n);
		}
		// The same cursor again, and one behind it: no further.
		for (since, next) in [("e:5.3", "e:5.3"), ("e:5.3", "e:5.2"), ("e:5.3", "e:4.9"), ("e:W5:3", "e:W5:3"), ("e:W5:3", "e:W5:2"),
			// A read from the first leaf under way goes on from its own start
			// alone, and never from a settled cursor back into one.
			("e:W5:3", "e:W6:4"), ("e:W5:3", "e:W4:4"), ("e:5.3", "e:W5:9"), ("e:5.3", "e:W9:9")]
		{
			assert!(!settled_advances(since, next), "{} then {}", since, next);
		}
		// Past it: a later `seq` or transaction, the end of a read from the
		// first leaf, or another epoch (the operator's database restored).
		for (since, next) in [("e:5.3", "e:5.4"), ("e:5.3", "e:6.0"), ("e:W5:3", "e:W5:4"), ("e:W5:3", "e:1.0"), ("e:5.3", "f:1.1"),
			("e:5.3", "f:W1:1")]
		{
			assert!(settled_advances(since, next), "{} then {}", since, next);
		}
		// Operators that would hold a read for good, read as the catch-up
		// reads them: on while the cursor named is past the one asked, to at
		// most `LEAF_DATA_PAGES` pages.
		let pages = |next: &dyn Fn(&str) -> String| {
			let (mut since, mut pages) = ("0".to_string(), 0usize);
			loop {
				let n = next(&since);
				pages += 1;
				if !settled_advances(&since, &n) || pages >= LEAF_DATA_PAGES {
					return pages;
				}
				since = n;
			}
		};
		let seq = |c: &str| c.rsplit(['.', ':']).next().and_then(|q| q.parse::<i64>().ok()).unwrap_or(0);
		assert_eq!(pages(&|_| "e:5.3".to_string()), 2, "the cursor named again: the second page ends the read");
		assert_eq!(pages(&|s| if s == "0" { "e:5.3".into() } else { format!("e:5.{}", seq(s) - 1) }), 2, "a cursor behind");
		assert_eq!(pages(&|s| format!("e:W7:{}", seq(s) + 1)), LEAF_DATA_PAGES, "pages without end");
		assert_eq!(pages(&|s| if s.starts_with("e:") { "f:1.1".into() } else { "e:1.1".into() }), LEAF_DATA_PAGES,
			"two epochs in turn without end");
	}

	/// A restore and up to forty steps of its history against `fx`'s
	/// operator, answering the batched reads as `batches`: how the wallet
	/// ends, and the requests the operator answered, by call.
	/// A restore of the coins of `fx` (a wide cascade) its operator serves,
	/// with the history an earlier version of the wallet left beside them
	/// kept ([`RefreshChainFixture::left_to_history`]): its steps go on with
	/// it as they would with one this version left.
	fn restore_kept(w: &mut Wallet, fx: &RefreshChainFixture) {
		w.restore().unwrap();
		w.keep_history(&fx.left_to_history()).unwrap();
	}

	fn restored_against(fx: &RefreshChainFixture, batches: MockBatches) -> (Value, BTreeMap<String, usize>) {
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let (server_url, _, _, calls) = fx.start_operator_with(fx.checked_at_once(), false, batches);
		let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		restore_kept(&mut w, fx);
		for _ in 0..40 {
			if w.restore_history().unwrap().is_none() {
				break;
			}
		}
		let asked = calls.lock().unwrap().clone();
		(history_end_state(&w), asked)
	}

	fn count(asked: &BTreeMap<String, usize>, call: &str) -> usize {
		asked.get(call).copied().unwrap_or(0)
	}

	/// A restore reads the published trees and the participations' statuses
	/// its steps need in batches (arca #784), and ends exactly as the restore
	/// that asks each alone, against an operator that answers what it does
	/// not know with no list, or one that predates the batched reads (404:
	/// one request of each, then each alone for the rest of the restore). The
	/// batches name the very trees and statuses asked alone, each once a
	/// request, in fewer requests, and nothing is asked alone beside them.
	#[test]
	fn a_restore_reads_trees_and_statuses_in_batches_and_ends_as_one_that_asks_each_alone() {
		let _serial = super::super::chain::gap_serial();
		let fx = RefreshChainFixture::build_wide_cascade(4, true);
		let (alone, asked_alone) = restored_against(&fx, MockBatches::Unknown);
		let (old, asked_old) = restored_against(&fx, MockBatches::Missing);
		let (batched, asked) = restored_against(&fx, MockBatches::Served);
		println!("asked alone {:?}\nof an operator without batches {:?}\nin batches {:?}", asked_alone, asked_old, asked);
		assert_eq!(alone["left"], json!(0), "the history is checked to its end: {}", alone);
		assert_eq!(batched, alone, "a restore that reads in batches ends as one that asks each alone");
		assert_eq!(old, alone, "against an operator without the batched reads");

		assert_eq!((count(&asked, "tree"), count(&asked, "participation_status")), (0, 0), "nothing asked alone: {:?}", asked);
		assert_eq!(count(&asked, "trees items"), count(&asked_alone, "tree"), "the trees asked alone, each in a batch");
		assert_eq!(count(&asked, "participation_statuses items"), count(&asked_alone, "participation_status"));
		assert!(count(&asked, "trees") < count(&asked_alone, "tree"), "fewer requests: {:?}", asked);
		assert!(count(&asked, "participation_statuses") < count(&asked_alone, "participation_status"), "fewer requests: {:?}", asked);
		assert_eq!(count(&asked, "trees named twice") + count(&asked, "participation_statuses named twice"), 0, "{:?}", asked);

		assert_eq!((count(&asked_old, "trees"), count(&asked_old, "participation_statuses")), (1, 1),
			"one batch of each, answered 404, and none asked again: {:?}", asked_old);
		assert_eq!(count(&asked_old, "tree"), count(&asked_alone, "tree"));
		assert_eq!(count(&asked_old, "participation_status"), count(&asked_alone, "participation_status"));
	}

	/// The trees and statuses a step reads ahead, however many, are asked in
	/// ⌈N / 64⌉ requests, each item once, none named twice in a request;
	/// each tree is checked as one asked alone is, and held for the step with
	/// each status, so that nothing is asked again in it; and an item the
	/// operator does not know fails alone, as one asked alone fails (passing:
	/// a later pass asks again).
	#[test]
	fn a_step_asks_n_trees_and_statuses_in_ceil_n_over_64_requests() {
		let _serial = super::super::chain::gap_serial();
		let fx = RefreshChainFixture::build_wide_cascade(2, true);
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let (server_url, _, _, calls) = fx.start_operator_with(fx.leaf_entries.clone(), false, MockBatches::Served);
		let w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		let known: Vec<(String, u32)> = fx.trees.keys().cloned().collect();
		let unknown: Vec<(String, u32)> = (0..150u32).map(|i| (format!("{:064x}", i + 1), i % 3)).collect();
		let mut keys: Vec<(String, u32)> = known.iter().chain(&unknown).cloned().collect();
		keys.extend(known.iter().cloned());
		keys.extend(unknown[..40].iter().cloned());
		let distinct = known.len() + unknown.len();

		*w.read_ahead.borrow_mut() = Some(ReadAhead::default());
		let got = w.ask_trees(keys.clone());
		let asked = calls.lock().unwrap().clone();
		assert_eq!(count(&asked, "trees"), distinct.div_ceil(64), "{} trees: {:?}", distinct, asked);
		assert_eq!(count(&asked, "trees items"), distinct, "each once");
		assert_eq!((count(&asked, "trees named twice"), count(&asked, "tree")), (0, 0));
		assert_eq!(got.len(), distinct);
		for k in &known {
			let (t, tree) = got[k].as_ref().expect("a tree the operator publishes, checked");
			assert_eq!(t, &fx.trees[k]);
			let (_, alone) = w.ask_published_tree(&k.0, k.1).unwrap();
			assert_eq!(tree.len(), alone.len(), "rebuilt as one asked alone");
		}
		for k in &unknown {
			let miss = got[k].as_ref().err().expect("unknown to the operator");
			assert!(miss.passing, "{}", miss.why);
			assert_eq!(miss.passing, w.ask_published_tree(&k.0, k.1).unwrap_err().passing, "as one asked alone");
		}
		calls.lock().unwrap().clear();
		for k in &keys {
			assert_eq!(w.read_tree_ahead(&k.0, k.1), known.contains(k));
		}
		assert!(w.ask_trees(keys.clone()).is_empty(), "held for the step");
		assert!(calls.lock().unwrap().is_empty(), "nothing asked again in the step: {:?}", calls.lock().unwrap());

		let pids: Vec<String> = fx.statuses.keys().cloned().collect();
		let strangers: Vec<String> = (0..100u32).map(|i| format!("{:064x}", 1000 + i)).collect();
		let mut ids: Vec<String> = strangers.iter().chain(&pids).cloned().collect();
		ids.extend(pids.iter().cloned());
		w.read_statuses_ahead(ids.clone());
		let asked = calls.lock().unwrap().clone();
		let distinct = pids.len() + strangers.len();
		assert_eq!(count(&asked, "participation_statuses"), distinct.div_ceil(64), "{:?}", asked);
		assert_eq!(count(&asked, "participation_statuses items"), distinct);
		assert_eq!(count(&asked, "participation_status"), 0);
		for pid in &pids {
			assert_eq!(w.participation_status(pid).unwrap(), fx.statuses[pid]);
		}
		for pid in &strangers {
			assert!(w.participation_status(pid).is_err());
		}
		assert_eq!(*calls.lock().unwrap(), asked, "held for the step");
		w.read_ahead.borrow_mut().take();
	}

	/// The round of `fx`'s first participation, and the batch output its
	/// new leaf is in.
	fn first_batch(fx: &RefreshChainFixture) -> (String, (String, u32)) {
		let (pid, st) = fx.statuses.iter().next().unwrap();
		let key = (st["round"]["txid"].as_str().unwrap().to_string(), st["outputs"][0]["batch_vout"].as_u64().unwrap() as u32);
		assert!(fx.trees.contains_key(&key));
		(pid.clone(), key)
	}

	/// A tree or a status the operator does not know fails its own item
	/// alone in a batch: the restore ends short of one against an operator
	/// that knows them all, and exactly as the restore that asks each alone.
	#[test]
	fn an_item_the_operator_does_not_know_fails_alone_in_a_batch() {
		let _serial = super::super::chain::gap_serial();
		let fx = RefreshChainFixture::build_wide_cascade(3, true);
		let (whole, _) = restored_against(&fx, MockBatches::Served);
		let (pid, key) = first_batch(&fx);
		for (what, lost) in [("tree", { let mut f = fx.clone(); f.trees.remove(&key); f }),
			("status", { let mut f = fx.clone(); f.statuses.remove(&pid); f })]
		{
			let (alone, _) = restored_against(&lost, MockBatches::Unknown);
			let (batched, asked) = restored_against(&lost, MockBatches::Served);
			assert_ne!(batched, whole, "without the {}, its item is not recovered", what);
			assert_eq!(batched, alone, "without the {}: as the restore that asks each alone", what);
			assert!(count(&asked, "trees") > 0 && count(&asked, "participation_statuses") > 0, "{:?}", asked);
			// Every other coin the operator served is restored as before.
			let held = |v: &Value| v["coins"].as_object().unwrap().iter().filter(|(_, c)| c["state"] == "live").count();
			assert!(held(&batched) > 0, "the other items are answered: {}", batched);
		}
	}

	/// What a batch says is checked as what a call alone says: a published
	/// tree whose leaves are not those of the round on the chain, or a status
	/// that places the participation's new leaf where the tree holds no leaf
	/// of the wallet's, is refused when it comes in a batch exactly as when it
	/// comes alone, and the restore ends as the one that asks each alone;
	/// nothing of it is taken on the batch's word.
	#[test]
	fn every_tree_and_status_in_a_batch_is_checked_as_one_asked_alone() {
		let _serial = super::super::chain::gap_serial();
		let fx = RefreshChainFixture::build_wide_cascade(3, true);
		let (whole, _) = restored_against(&fx, MockBatches::Served);
		let (pid, key) = first_batch(&fx);
		let mut forged_tree = fx.clone();
		for l in forged_tree.trees.get_mut(&key).unwrap()["leaves"].as_array_mut().unwrap() {
			let v: u64 = l["value"].as_str().unwrap().parse().unwrap();
			l["value"] = json!((v + 1).to_string());
		}
		let mut forged_status = fx.clone();
		let placed = &mut forged_status.statuses.get_mut(&pid).unwrap()["outputs"][0]["leaf_index"];
		*placed = json!(placed.as_u64().unwrap() + 1);
		for (what, forged) in [("tree", forged_tree), ("status", forged_status)] {
			let (alone, _) = restored_against(&forged, MockBatches::Unknown);
			let (batched, asked) = restored_against(&forged, MockBatches::Served);
			println!("a forged {}: asked {:?}", what, asked);
			assert_ne!(batched, whole, "the forged {} is refused", what);
			assert_eq!(batched, alone, "the forged {}: refused in a batch as alone", what);
			assert!(count(&asked, "trees items") > 0 && count(&asked, "participation_statuses items") > 0, "{:?}", asked);
		}

		// The checks themselves: a tree of another batch than the one asked,
		// or one that does not rebuild, is refused whichever way it came.
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let mut moved = fx.clone();
		let t = moved.trees.get_mut(&key).unwrap();
		t["batch_vout"] = json!(key.1 + 1);
		let (server_url, _, _, calls) = moved.start_operator_with(moved.leaf_entries.clone(), false, MockBatches::Served);
		let w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		*w.read_ahead.borrow_mut() = Some(ReadAhead::default());
		let got = w.ask_trees([key.clone()]);
		let alone = w.ask_published_tree(&key.0, key.1).unwrap_err();
		assert_eq!(got[&key].as_ref().unwrap_err().why, alone.why, "a tree of another batch, refused as alone");
		assert!(alone.why.contains("another batch"), "{}", alone.why);
		assert_eq!(count(&calls.lock().unwrap(), "tree"), 2, "in its batch's place, asked alone; then alone");
		w.read_ahead.borrow_mut().take();
	}

	/// The ids of `entries`, in order.
	fn ids_of(entries: &[Value]) -> Vec<String> {
		entries.iter().map(|e| e["leaf_id"].as_str().unwrap_or("").to_string()).collect()
	}

	/// A participation served as under way (`pending` or `issued`), or as
	/// released, with no forfeit of the coin's owner for its round (an old
	/// one, voided long ago while its coin stayed unspent, served again) is
	/// kept withdrawn: the wallet signs nothing for it, and `sync` hands over
	/// no forfeit, whatever the operator says of it, while nothing on the
	/// chain shows it ran (its new leaf's preimage is out nowhere here). One
	/// served with the owner's forfeit for its round is taken up, as before;
	/// and one this store made itself keeps its own state.
	#[test]
	fn a_participation_served_without_its_owners_forfeit_is_not_completed() {
		let _serial = super::super::chain::gap_serial();
		use std::sync::atomic::Ordering;
		let mut fx = RefreshChainFixture::build_two_boards_one_round();
		for t in fx.trees.values_mut() {
			for l in t["leaves"].as_array_mut().unwrap() {
				l.as_object_mut().unwrap().remove("preimage");
			}
		}
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let b0 = fx.board_ids[0].clone();
		let pid = fx.statuses.keys().next().unwrap().clone();
		for (served, status) in [("issued", "issued"), ("pending", "pending"), ("issued", "released"), ("released", "issued")] {
			let mut fx = fx.clone();
			fx.statuses.get_mut(&pid).unwrap()["state"] = json!(status);
			let mut entry = fx.leaf_entries[0].clone();
			entry["given"][0]["participation"]["state"] = json!(served);
			entry["given"][0]["participation"]["forfeits"] = json!([]);
			let (server_url, forfeit_calls, _) = fx.start_mock_operator(vec![entry.clone()], false);
			let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			let info = w.server_info().unwrap();
			w.take_served(&info, &[entry], &[], false, None).unwrap();
			let part = w.store.participation(&pid).unwrap().unwrap();
			assert_eq!(part.4, "withdrawn", "served {}: kept withdrawn", served);
			let coin = w.store.coin(&b0).unwrap().unwrap();
			assert_eq!(coin.state, "given", "served {}: the coin stays given up to it at the operator", served);
			assert!(coin.note.contains("signs nothing"), "{}", coin.note);
			for _ in 0..2 {
				let out = w.progress_participations().unwrap();
				assert!(out.iter().all(|o| o["state"] == "withdrawn" || o["participation"] != json!(pid)), "served {}: {:?}", served, out);
			}
			assert_eq!(forfeit_calls.load(Ordering::SeqCst), 0, "served {}, status {}: no forfeit handed over", served, status);
			assert!(w.store.forfeits_of(&b0).unwrap().is_empty(), "served {}, status {}: no forfeit signed", served, status);
			assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "withdrawn");
		}

		// Its owner's forfeit for its round served with it: taken up.
		let mut entry = fx.leaf_entries[0].clone();
		entry["given"][0]["participation"]["state"] = json!("issued");
		let (server_url, _, _) = fx.start_mock_operator(vec![entry.clone()], false);
		let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		let info = w.server_info().unwrap();
		w.take_served(&info, &[entry], &[], false, None).unwrap();
		let taken = w.store.participation(&pid).unwrap().unwrap().4;
		assert!(matches!(taken.as_str(), "forfeiting" | "released"), "on its owner's forfeit, taken up: {}", taken);
		let coin = w.store.coin(&b0).unwrap().unwrap().state;
		assert!(matches!(coin.as_str(), "forfeited" | "spent"), "given up under its owner's forfeit: {}", coin);

		// A participation this store made, served as pending with no forfeit
		// (none is signed while it is pending): its own state stands.
		let mut entry = fx.leaf_entries[0].clone();
		entry["given"][0]["participation"]["state"] = json!("pending");
		entry["given"][0]["participation"]["forfeits"] = json!([]);
		let (server_url, _, _) = fx.start_mock_operator(vec![entry.clone()], false);
		let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		let info = w.server_info().unwrap();
		let given = serde_json::to_string(&fx.board_ids).unwrap();
		w.store.put_participation(&pid, &json!({"inputs": []}).to_string(), &given, "[]").unwrap();
		w.store.set_participation(&pid, "pending", None, None).unwrap();
		w.take_served(&info, &[entry], &[], false, None).unwrap();
		assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "pending", "the store's own participation is not withdrawn");
	}

	/// A coin the server serves as given up for good goes to the history,
	/// counted nowhere until its step, only on its owner's own signatures of
	/// how, checked over its record alone: a participation released whose
	/// id its parts make, with the owner's attestation and the owner's
	/// forfeit for its round; or a transfer whose checkpoint pair, the
	/// owner's half and the operator's, spends it. A live coin the server
	/// calls given up without them (an attestation or a forfeit of another
	/// key, none, an id its parts do not make, a pair the operator alone
	/// signed) is checked at once, among however many made-up entries the
	/// server serves beside it, and so is every coin of another key.
	#[test]
	fn a_coin_goes_to_the_history_only_on_its_owners_signatures() {
		let _serial = super::super::chain::gap_serial();
		let fx = RefreshChainFixture::build_two_boards_one_round();
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), false);
		let w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let other = Keypair::from_seckey_slice(&Secp256k1::new(), &[0x77; 32]).unwrap();
		let sign = super::super::wallet::sign;
		let (b0, b1) = (fx.leaf_entries[0].clone(), fx.leaf_entries[1].clone());
		let (id0, id1) = (fx.board_ids[0].clone(), fx.board_ids[1].clone());
		let (now, later) = w.split_history(&[b0.clone(), b1.clone()]).unwrap();
		assert_eq!((ids_of(&now), ids_of(&later)), (vec![], vec![id0.clone(), id1.clone()]), "both given up on their owners' signatures");

		let pid = unhex32(b0["given"][0]["participation"]["participation_id"].as_str().unwrap()).unwrap();
		// `b0` with its served participation changed by `f`.
		let changed = |f: &dyn Fn(&mut Value)| {
			let mut e = b0.clone();
			f(&mut e["given"][0]["participation"]);
			e
		};
		let mut cases: Vec<(&str, Value)> = vec![
			("an attestation of another key", changed(&|p| p["attestation"] = json!(hex(sign(&other, &pid).as_ref())))),
			("no attestation", changed(&|p| p["attestation"] = Value::Null)),
			("no forfeit", changed(&|p| p["forfeits"] = json!([]))),
			("a forfeit of another key", changed(&|p| p["forfeits"][0]["owner_sig"] = json!(hex(sign(&other, &[1; 32]).as_ref())))),
			("a forfeit for another round", changed(&|p| p["forfeits"][0]["unlock_hash"] = json!(hex(&[0x99; 32])))),
			("an id its parts do not make", changed(&|p| p["fees"] = json!([{"asset": fx.asset.to_string(), "amount": "1"}]))),
			("not released", changed(&|p| p["state"] = json!("issued"))),
		];

		// A transfer: the owner's half and the operator's over the move into
		// its checkpoint.
		let terms = CoinRecord::from_bytes(&unhex(b0["record"].as_str().unwrap()).unwrap()).unwrap().terms().unwrap();
		let cpv = terms.value - 1_000;
		let d = terms.checkpoint_message(None, false, cpv).unwrap().digest;
		let owner_key = keys.leaf(&[0x10; 32]).unwrap();
		let transfer = |owner: &Keypair, operator: &Keypair| json!({"transfer": {"transfer_id": hex(&[5; 32]), "state": "signed",
			"checkpoint_value": cpv.to_string(), "checkpoint_sig": hex(sign(owner, &d).as_ref()),
			"checkpoint_operator_sig": hex(sign(operator, &d).as_ref())}});
		let mut signed = b0.clone();
		signed["given"] = json!([transfer(&owner_key, &fx.op_kp)]);
		let (now, later) = w.split_history(std::slice::from_ref(&signed)).unwrap();
		assert_eq!((now.len(), ids_of(&later)), (0, vec![id0.clone()]), "a transfer both signed");
		let mut e = b0.clone();
		e["given"] = json!([transfer(&owner_key, &other)]);
		cases.push(("a transfer the operator did not sign", e));
		let mut e = b0.clone();
		e["given"] = json!([transfer(&other, &fx.op_kp)]);
		cases.push(("a transfer its owner did not sign", e));
		let mut e = b0.clone();
		e["given"] = json!([{"transfer": {"transfer_id": hex(&[5; 32]), "state": "signed", "checkpoint_value": cpv.to_string()}}]);
		cases.push(("a transfer with no signature", e));

		// Made-up entries served beside it: coins of another key, each
		// served as given up with its signatures all in order for that key.
		let mut padding = vec![];
		for i in 0..64u8 {
			let foreign = Keypair::from_seckey_slice(&Secp256k1::new(), &[i.wrapping_add(100); 32]).unwrap();
			let board = arca_covenant::BoardRecord {
				template: Template::Board1, owner: foreign.x_only_public_key().0, owner_nonce: [i; 32], operator_nonce: [i; 32],
				exit_delay: RelativeTime::from_units(254).unwrap(), asset: fx.asset, value: 1_000_000, chain: fx.chain, operator: fx.op,
				landing: None,
			};
			let mut e = b0.clone();
			e["leaf_id"] = json!(board.leaf_id().to_string());
			e["record"] = json!(hex(&CoinRecord::Board(board).to_bytes().unwrap()));
			padding.push(e);
		}
		for (why, live) in cases {
			let mut served = padding.clone();
			served.push(live);
			served.push(b1.clone());
			let (now, later) = w.split_history(&served).unwrap();
			assert_eq!(ids_of(&later), vec![id1.clone()], "{}: only the coin given up on its owner's signatures waits", why);
			assert!(ids_of(&now).contains(&id0), "{}: the live coin is checked at once", why);
			assert_eq!(now.len(), padding.len() + 1, "{}: every made-up entry is checked at once", why);
		}
	}

	/// A restore leaves at most HISTORY_MOST coins to its history: one more,
	/// and every coin served is checked before it returns.
	#[test]
	fn a_history_past_its_most_is_checked_at_once() {
		let entries: Vec<Value> = (0..=HISTORY_MOST).map(|i| json!({"leaf_id": format!("{:064x}", i)})).collect();
		let (now, later, over) = history_at_most(&entries, (vec![], entries.clone()));
		assert_eq!((now.len(), later.len(), over), (HISTORY_MOST + 1, 0, Some(HISTORY_MOST + 1)), "past the most: all at once");
		let (now, later, over) = history_at_most(&entries, (entries[..1].to_vec(), entries[1..].to_vec()));
		assert_eq!((now.len(), later.len(), over), (1, HISTORY_MOST, None), "at the most: left to the history");
	}

	/// While coins of a restore's history are left to check, `sync` is due at
	/// once, and says why: none of them is counted, deposited or taken home
	/// until a sync checks it. Once none is left, it is not.
	#[test]
	fn sync_is_due_while_a_restores_history_is_left() {
		let _serial = super::super::chain::gap_serial();
		let (w, _, actual, entry) = board_fixture();
		let now = w.now().unwrap().to_consensus_u32();
		w.store.set_meta(super::super::wallet::LAST_SYNC, &now.to_string()).unwrap();
		let quiet = w.sync_schedule().unwrap();
		assert_eq!(quiet["due"], json!(false), "{}", quiet);
		w.keep_history(std::slice::from_ref(&entry)).unwrap();
		assert_eq!(w.history_ids().unwrap(), BTreeSet::from([actual]));
		let s = w.sync_schedule().unwrap();
		assert_eq!((&s["due"], &s["history_left"], &s["next_sync_at"]), (&json!(true), &json!(1), &json!(now)), "{}", s);
		assert_eq!(s["why"], json!(super::super::wallet::HISTORY_DUE_NOTE));
		w.keep_history(&[]).unwrap();
		let s = w.sync_schedule().unwrap();
		assert_eq!((&s["due"], s.get("history_left")), (&json!(false), None), "{}", s);
	}

	/// A participation a restore keeps withdrawn, its owner's forfeits and
	/// its new leaf withheld, is settled once the chain alone shows it ran:
	/// its round final and its new leaf, rebuilt from the published tree,
	/// opened by the preimage the tree carries. The leaf is the wallet's,
	/// each coin it gave up is held as given (`handed`), counted nowhere, and
	/// nothing is signed or handed over for it. It is said as a take that
	/// signs nothing says it: its round, the leaf taken, and each refusal the
	/// wallet would make of the leaf under the bound it signs a forfeit under
	/// (`unsigned`: none at the node's floor, and the leaf's reserves once the
	/// node's floor has risen past them, the leaf taken all the same). With
	/// its round not final it stays withdrawn; once final, `sync` settles it,
	/// and says it so, so the coin given up is never counted beside the leaf
	/// it made.
	#[test]
	fn a_withdrawn_participation_is_settled_on_the_chain_signing_nothing() {
		let _serial = super::super::chain::gap_serial();
		use std::sync::atomic::Ordering;
		let fx = RefreshChainFixture::build_two_boards_one_round();
		let (b0, b1) = (fx.board_ids[0].clone(), fx.board_ids[1].clone());
		let leaf = fx.round_leaf_ids[0][0].clone();
		let pid = fx.statuses.keys().next().unwrap().clone();
		let asset = fx.asset.to_string();
		let withheld = |e: &Value| {
			let mut e = e.clone();
			e["given"][0]["participation"]["forfeits"] = json!([]);
			e
		};
		let (e0, e1) = (withheld(&fx.leaf_entries[0]), withheld(&fx.leaf_entries[1]));

		// Its round final: settled at once, the new leaf (not served) rebuilt.
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let (server_url, forfeit_calls, _) = fx.start_mock_operator(vec![e0.clone(), e1.clone()], false);
		let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		let info = w.server_info().unwrap();
		let taken = w.take_served(&info, &[e0.clone(), e1.clone()], &[], false, None).unwrap();
		assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "released");
		for b in [&b0, &b1] {
			assert_eq!(w.store.coin(b).unwrap().unwrap().state, super::super::round::HANDED, "{}: held as given", b);
			assert!(w.store.forfeits_of(b).unwrap().is_empty(), "{}: nothing signed", b);
		}
		assert_eq!(w.store.coin(&leaf).unwrap().unwrap().state, "live", "the new leaf, from the published tree");
		assert_eq!(forfeit_calls.load(Ordering::SeqCst), 0, "nothing handed over");
		assert_eq!(w.balance().unwrap()["held"][&asset], json!("4000000"), "the leaf alone counts");
		let round = fx.statuses[&pid]["round"]["txid"].clone();
		let said = |notes: &[Value]| notes.iter().find(|n| n["participation"] == json!(pid) && n["state"] == "released").cloned()
			.unwrap_or_else(|| panic!("the take not said: {:?}", notes));
		let done = said(&taken.notes);
		assert_eq!(done["round"], round, "{}", done);
		assert_eq!(done["new_leaves"][0]["leaf_id"], json!(leaf), "{}", done);
		assert_eq!(done["unsigned"], json!([]), "reserves that hold the bound: no refusal: {}", done);
		assert_eq!(done["note"], json!(WITHDRAWN_TAKEN_NOTE));

		// The node's floor in the asset a hundred times higher, past the
		// leaf's reserves: taken all the same, nothing signed, and the
		// refusal said.
		let dear_node = mock_multi_tx_node_at_rate(fx.txs.clone(), fx.asset, BTreeSet::new(), 1_000_000);
		let (server_url, forfeit_calls, _) = fx.start_mock_operator(vec![e0.clone(), e1.clone()], false);
		let mut w = test_wallet(&server_url, &dear_node, fx.genesis, fx.op);
		let info = w.server_info().unwrap();
		let taken = w.take_served(&info, &[e0.clone(), e1.clone()], &[], false, None).unwrap();
		assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "released");
		for b in [&b0, &b1] {
			assert_eq!(w.store.coin(b).unwrap().unwrap().state, super::super::round::HANDED, "{}: held as given", b);
			assert!(w.store.forfeits_of(b).unwrap().is_empty(), "{}: nothing signed", b);
		}
		assert_eq!(w.store.coin(&leaf).unwrap().unwrap().state, "live");
		assert_eq!(forfeit_calls.load(Ordering::SeqCst), 0, "nothing handed over");
		let done = said(&taken.notes);
		assert_eq!(done["new_leaves"][0]["leaf_id"], json!(leaf), "{}", done);
		let why = done["unsigned"][0].as_str().unwrap_or_else(|| panic!("no refusal said: {}", done));
		assert!(super::super::wallet::is_reserve_refusal(why), "{}", why);

		// Its round in the mempool: the leaf taken pending, the participation
		// withdrawn, its coins given up to it.
		let mempool: BTreeSet<String> = [fx.txs[2].txid().to_string()].into_iter().collect();
		let pending_node = mock_multi_tx_node_with_mempool(fx.txs.clone(), fx.asset, mempool);
		let (server_url, forfeit_calls, _) = fx.start_mock_operator(vec![e0.clone(), e1.clone(), fx.leaf_entries[2].clone()], false);
		let mut w = test_wallet(&server_url, &pending_node, fx.genesis, fx.op);
		let info = w.server_info().unwrap();
		w.take_served(&info, &[e0, e1, fx.leaf_entries[2].clone()], &[], false, None).unwrap();
		assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "withdrawn", "its round not final");
		assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "given");
		assert!(w.store.participation_news(&pid).unwrap().is_none(), "nothing recorded of it");

		// The round final: sync settles it, signing nothing.
		w.chain = super::super::chain::ChainSource::new(&node_url, Some("u"), None, None);
		*w.base_index.borrow_mut() = Default::default();
		let out = w.progress_participations().unwrap();
		assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "released", "{:?}", out);
		for b in [&b0, &b1] {
			assert_eq!(w.store.coin(b).unwrap().unwrap().state, super::super::round::HANDED, "{}: {:?}", b, out);
		}
		assert!(w.store.coin(&leaf).unwrap().is_some());
		assert_eq!(forfeit_calls.load(Ordering::SeqCst), 0);
		assert!(w.store.forfeits_of(&b0).unwrap().is_empty());
		let done = said(&out);
		assert_eq!(done["round"], round, "{}", done);
		assert_eq!(done["new_leaves"][0]["leaf_id"], json!(leaf), "{}", done);
		assert!(done["unsigned"].is_array(), "{}", done);
		assert_eq!(done["note"], json!(WITHDRAWN_TAKEN_NOTE));
	}

	/// A participation held in its forfeit step on one coin's verified
	/// forfeit stays there whatever the server serves of it on a sibling coin
	/// without that coin's forfeit (pending, issued, released, void,
	/// expired): its round may still confirm and the forfeit be claimed, and
	/// `sync` follows it with the operator. The sibling coin is given up to
	/// it, or held under a forfeit its owner signed when it has one.
	#[test]
	fn a_participation_in_its_forfeit_step_is_not_demoted_by_a_sibling_coins_entry() {
		let _serial = super::super::chain::gap_serial();
		use std::sync::atomic::Ordering;
		let mut fx = RefreshChainFixture::build_two_boards_one_round();
		// No preimage out: the participation stays in its forfeit step.
		for t in fx.trees.values_mut() {
			for l in t["leaves"].as_array_mut().unwrap() {
				l.as_object_mut().unwrap().remove("preimage");
			}
		}
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let (b0, b1) = (fx.board_ids[0].clone(), fx.board_ids[1].clone());
		let pid = fx.statuses.keys().next().unwrap().clone();
		let round = fx.txs[2].txid().to_string();
		for served in ["pending", "issued", "released", "void", "expired"] {
			let (server_url, forfeit_calls, _) = fx.start_mock_operator(fx.leaf_entries.clone(), false);
			let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
			let info = w.server_info().unwrap();
			let mut e0 = fx.leaf_entries[0].clone();
			e0["given"][0]["participation"]["state"] = json!("issued");
			w.take_served(&info, &[e0], &[], false, None).unwrap();
			assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "forfeiting", "{}", served);
			let mut e1 = fx.leaf_entries[1].clone();
			e1["given"][0]["participation"]["state"] = json!(served);
			e1["given"][0]["participation"]["forfeits"] = json!([]);
			w.take_served(&info, &[e1], &[], false, None).unwrap();
			let p = w.store.participation(&pid).unwrap().unwrap();
			assert_eq!((p.4.as_str(), p.6.as_deref()), ("forfeiting", Some(round.as_str())), "{}: not demoted", served);
			assert_eq!(w.store.coin(&b0).unwrap().unwrap().state, "forfeited", "{}", served);
			assert_eq!(w.store.coin(&b1).unwrap().unwrap().state, "given", "{}: no forfeit of its own", served);
			assert_eq!(forfeit_calls.load(Ordering::SeqCst), 0, "{}", served);
		}
	}

	/// A coin whose owner signed a forfeit of it for an earlier round of a
	/// participation the server now serves without one for its round is
	/// never live: the participation is kept withdrawn, the coin held under
	/// its forfeit, followed on the chain. Taken back from the operator, it
	/// is held until that forfeit's round is gone, not live.
	#[test]
	fn a_coin_under_its_owners_forfeit_is_held_under_it_when_its_participation_is_kept_withdrawn() {
		let _serial = super::super::chain::gap_serial();
		let mut fx = RefreshChainFixture::build_two_boards_one_round();
		// Nothing on the chain shows it ran: no preimage out.
		for t in fx.trees.values_mut() {
			for l in t["leaves"].as_array_mut().unwrap() {
				l.as_object_mut().unwrap().remove("preimage");
			}
		}
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let b0 = fx.board_ids[0].clone();
		let pid = fx.statuses.keys().next().unwrap().clone();
		let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), false);
		let mut w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		let info = w.server_info().unwrap();
		// Served as issued for another attempt (another unlock hash), with the
		// forfeit its owner signed for the one before.
		let mut e0 = fx.leaf_entries[0].clone();
		e0["given"][0]["participation"]["state"] = json!("issued");
		e0["given"][0]["participation"]["unlock_hash"] = json!(hex(&[0x5e; 32]));
		w.take_served(&info, &[e0], &[], false, None).unwrap();
		assert_eq!(w.store.participation(&pid).unwrap().unwrap().4, "withdrawn");
		let coin = w.store.coin(&b0).unwrap().unwrap();
		assert_eq!(coin.state, "forfeited", "{}", coin.note);
		assert!(coin.note.contains("signed a forfeit"), "{}", coin.note);
		assert_eq!(w.store.forfeits_of(&b0).unwrap().iter().map(|f| f.state.as_str()).collect::<Vec<_>>(), vec!["signed"]);
	}

	/// A coin goes to the history at most once for its owner nonce (the
	/// wallet's keys use each once): a second record of the same owner key,
	/// signed away under the same pair, is checked at once. A coin served
	/// without its record is checked at once, whatever served beside it, and
	/// so is a lock between two holders, whose refund its payer signs.
	#[test]
	fn a_coin_goes_to_the_history_once_per_owner_key_and_never_unrecorded_or_a_lock() {
		let _serial = super::super::chain::gap_serial();
		let fx = RefreshChainFixture::build_two_boards_one_round();
		let node_url = mock_multi_tx_node(fx.txs.clone(), fx.asset);
		let (server_url, _, _) = fx.start_mock_operator(fx.leaf_entries.clone(), false);
		let w = test_wallet(&server_url, &node_url, fx.genesis, fx.op);
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let sign = super::super::wallet::sign;
		let (b0, b1) = (fx.leaf_entries[0].clone(), fx.leaf_entries[1].clone());
		let id0 = fx.board_ids[0].clone();

		// Served without its record, with every signature of its release: at once.
		let mut bare = b0.clone();
		bare["record"] = json!("");
		let (now, later) = w.split_history(&[bare, b1.clone()]).unwrap();
		assert!(ids_of(&now).contains(&id0), "unrecorded: at once");
		assert_eq!(ids_of(&later), vec![fx.board_ids[1].clone()]);

		// Two records of one owner nonce, each given away by a transfer whose
		// pair checks over its own terms: one waits, the other is checked at once.
		let nonce = [0x10u8; 32];
		let owner = keys.leaf(&nonce).unwrap();
		let given_by_transfer = |e: &Value| {
			let r = CoinRecord::from_bytes(&unhex(e["record"].as_str().unwrap()).unwrap()).unwrap();
			let t = r.terms().unwrap();
			let cpv = t.value - 1_000;
			let d = t.checkpoint_message(None, false, cpv).unwrap().digest;
			let mut e = e.clone();
			e["given"] = json!([{"transfer": {"transfer_id": hex(&[5; 32]), "state": "signed", "checkpoint_value": cpv.to_string(),
				"checkpoint_sig": hex(sign(&owner, &d).as_ref()), "checkpoint_operator_sig": hex(sign(&fx.op_kp, &d).as_ref())}}]);
			e
		};
		let CoinRecord::Board(board) = CoinRecord::from_bytes(&unhex(b0["record"].as_str().unwrap()).unwrap()).unwrap() else { panic!() };
		let twin = arca_covenant::BoardRecord { operator_nonce: [0x2e; 32], ..board };
		let twin_id = twin.leaf_id().to_string();
		let mut twin_entry = b0.clone();
		twin_entry["leaf_id"] = json!(twin_id);
		twin_entry["record"] = json!(hex(&CoinRecord::Board(twin).to_bytes().unwrap()));
		let (first, second) = (given_by_transfer(&b0), given_by_transfer(&twin_entry));
		let (now, later) = w.split_history(&[first.clone(), second.clone()]).unwrap();
		assert_eq!(ids_of(&later), vec![id0.clone()], "one coin of the nonce waits");
		assert_eq!(ids_of(&now), vec![twin_id.clone()], "the other is checked at once");
		let (now, later) = w.split_history(&[second, first]).unwrap();
		assert_eq!((ids_of(&later), ids_of(&now)), (vec![twin_id], vec![id0.clone()]));

		// A lock to the wallet's key, and its refund to its payer, which names
		// it as an input with a pair the payer and the operator signed: the
		// lock is checked at once.
		let (lock, refund) = lock_to_wallet_and_refund(&keys, [0x33; 32]);
		let entry = |r: &CoinRecord| json!({"leaf_id": r.terms().unwrap().id.to_string(), "record": hex(&r.to_bytes().unwrap()), "given": []});
		let (now, later) = w.split_history(&[entry(&lock), entry(&refund)]).unwrap();
		assert!(later.is_empty(), "{:?}", ids_of(&later));
		assert_eq!(now.len(), 2);
	}

	/// A lock out of round from a leaf of another holder to the wallet's key
	/// of `nonce` (its payee), and a reassignment refunding it to its payer,
	/// signed by the payer and the operator: the lock's record and the
	/// refund's.
	fn lock_to_wallet_and_refund(keys: &super::super::keys::Keys, nonce: [u8; 32]) -> (CoinRecord, CoinRecord) {
		use arca_covenant::{ExplicitOutput, LockSpend, LockTerms, NewLeaf, Pair, Transfer, TransferInput, TransferPlan, WalletPolicy};
		let genesis = elements::BlockHash::all_zeros();
		let f = super::super::tower::tests::leaf_fixture(genesis);
		let chain = arca_covenant::Chain::new(genesis);
		let op = f.operator.x_only_public_key().0;
		let now = MedianTime::from_consensus(1_800_000_000 + 28 * 86_400 - super::super::tower::DEPOSIT_LEAD).unwrap();
		let policy = WalletPolicy { horizon: 0, ..WalletPolicy::new(chain, op, now) };
		let coin = f.record.resolve(std::slice::from_ref(&f.round), &policy).unwrap();
		let refunder = Keypair::from_seckey_slice(&Secp256k1::new(), &[0x13; 32]).unwrap();
		let delay = coin.leaf.exit_delay;
		let leaf = NewLeaf { lock_landing: None,
			lock: Some(LockTerms {
				payment_hash: sha256::Hash::hash(&[0x77; 32]).to_byte_array(), timeout: MedianTime::from_consensus(1_800_000_000 - 86_400).unwrap(),
				refunder: refunder.x_only_public_key().0,
				refund_delay: RelativeTime::from_units(delay.units() + arca_covenant::REFUND_DELAY_MARGIN_UNITS).unwrap(),
			}),
			owner: keys.leaf_xonly(&nonce).unwrap(), owner_nonce: nonce, creator_nonce: [0x22; 32], exit_delay: delay, htlc: None,
			landing: None, v2: false,
		};
		let pair = |by: &Keypair, m: arca_covenant::CsfsMessage| Pair { operator: super::super::wallet::sign(&f.operator, &m.digest),
			owner: super::super::wallet::sign(by, &m.digest) };
		let outputs = vec![ExplicitOutput::new(coin.asset, 998_000, leaf.policy(op, chain).script_pubkey())];
		let plan = TransferPlan { inputs: vec![(coin, 999_000)], outputs: outputs.clone(), checkpoint_exit: false, locks: vec![] };
		let lock = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput { coin: f.record.clone(), checkpoint_value: 999_000, checkpoint: pair(&f.owner, plan.checkpoint_message(0).unwrap()),
				reassignment: pair(&f.owner, plan.reassignment_message(0).unwrap()), exit: false, lock: None }],
			outputs, index: 0, leaf,
		}));
		let lock_coin = lock.resolve(std::slice::from_ref(&f.round), &policy).unwrap();
		let back = NewLeaf { lock_landing: None, lock: None, owner: refunder.x_only_public_key().0, owner_nonce: [0x23; 32], creator_nonce: [0x24; 32],
			exit_delay: delay, htlc: None, landing: None, v2: false };
		let outputs = vec![ExplicitOutput::new(lock_coin.asset, 996_000, back.policy(op, chain).script_pubkey())];
		let plan = TransferPlan { inputs: vec![(lock_coin, 997_000)], outputs: outputs.clone(), checkpoint_exit: false,
			locks: vec![Some(LockSpend::Refund)] };
		let refund = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput { coin: lock.clone(), checkpoint_value: 997_000, checkpoint: pair(&refunder, plan.checkpoint_message(0).unwrap()),
				reassignment: pair(&refunder, plan.reassignment_message(0).unwrap()), exit: false, lock: Some(LockSpend::Refund) }],
			outputs, index: 0, leaf: back,
		}));
		(lock, refund)
	}

	/// While a restore's history is left that no sync can check now (every
	/// coin of it waiting for its base to come back to the chain, or the
	/// operator unreachable), the schedule is due a minute after the last
	/// sync, not at once over and over, and says so; a wallet stopped by a
	/// rollback says what is left and is not woken for it.
	#[test]
	fn sync_backs_off_while_a_restores_history_can_be_checked_by_no_sync() {
		let _serial = super::super::chain::gap_serial();
		let (w, _, _, entry) = board_fixture();
		let now = w.now().unwrap().to_consensus_u32();
		let last = now - 30;
		w.store.set_meta(super::super::wallet::LAST_SYNC, &last.to_string()).unwrap();
		let mut waiting = entry.clone();
		waiting[WAITING_SINCE] = json!(now);
		w.keep_history(std::slice::from_ref(&waiting)).unwrap();
		assert!(w.history_all_waiting().unwrap());
		let s = w.sync_schedule().unwrap();
		let retry = last + super::super::wallet::HISTORY_RETRY;
		assert_eq!((&s["due"], &s["history_left"], &s["next_sync_at"]), (&json!(false), &json!(1), &json!(retry)), "{}", s);
		assert_eq!(s["why"], json!(super::super::wallet::HISTORY_WAIT_NOTE));

		// The operator unreachable: the same, whatever the coins.
		w.keep_history(std::slice::from_ref(&entry)).unwrap();
		assert!(!w.history_all_waiting().unwrap());
		assert_eq!(w.sync_schedule().unwrap()["due"], json!(true), "a coin to check: due at once");
		w.set_unreachable(Some("the operator does not answer")).unwrap();
		let s = w.sync_schedule().unwrap();
		assert_eq!((&s["due"], &s["next_sync_at"]), (&json!(false), &json!(retry)), "{}", s);
		w.set_unreachable(None).unwrap();

		// Stopped by a rollback: what is left is said, and nothing wakes it.
		w.store.set_meta(super::super::wallet::ROLLED_BACK, &json!({"proven": true, "at": 1, "why": "a rollback"}).to_string()).unwrap();
		let s = w.sync_schedule().unwrap();
		assert_eq!(s["history_left"], json!(1), "{}", s);
		assert_ne!(s["why"], json!(super::super::wallet::HISTORY_DUE_NOTE), "{}", s);
		assert_ne!(s["next_sync_at"], json!(now), "{}", s);
	}

	/// A step of a restore's history that stops at an error, the operator
	/// not held unreachable and no coin of it waiting for its base, is
	/// marked: the schedule is due again a minute after that step (after
	/// the last sync, when its time could not be read), not at once over and
	/// over. A step that ends without one clears the mark, and so does the
	/// history done.
	#[test]
	fn sync_backs_off_after_a_step_of_a_restores_history_fails() {
		let _serial = super::super::chain::gap_serial();
		let (mut w, _, _, entry) = board_fixture();
		let now = w.now().unwrap().to_consensus_u32();
		let last = now - 30;
		w.store.set_meta(super::super::wallet::LAST_SYNC, &last.to_string()).unwrap();
		w.keep_history(std::slice::from_ref(&entry)).unwrap();
		assert!(!w.history_all_waiting().unwrap() && w.unreachable().unwrap().is_none());
		assert_eq!(w.sync_schedule().unwrap()["due"], json!(true), "a coin to check: due at once");

		// The step fails: the operator's answers do not read.
		assert!(w.restore_history_within(Some(1_000)).is_err());
		assert!(w.unreachable().unwrap().is_none());
		assert_eq!(w.store.meta(HISTORY_FAILED).unwrap(), Some(now.to_string()));
		let s = w.sync_schedule().unwrap();
		let retry = now + super::super::wallet::HISTORY_RETRY;
		assert_eq!((&s["due"], &s["history_left"], &s["next_sync_at"]), (&json!(false), &json!(1), &json!(retry)), "{}", s);
		assert_eq!(s["why"], json!(super::super::wallet::HISTORY_WAIT_NOTE));
		w.store.set_meta(HISTORY_FAILED, "").unwrap();
		assert_eq!(w.sync_schedule().unwrap()["next_sync_at"], json!(last + super::super::wallet::HISTORY_RETRY));

		// A step that ends without one clears the mark.
		w.store.delete_metas(&[RESTORE_HISTORY, RESTORE_HISTORY_IDS]).unwrap();
		assert!(w.restore_history_within(Some(1_000)).unwrap().is_none());
		assert_eq!(w.store.meta(HISTORY_FAILED).unwrap(), None);
		w.keep_history(std::slice::from_ref(&entry)).unwrap();
		assert_eq!(w.sync_schedule().unwrap()["due"], json!(true));
		// And so does the history done.
		w.store.set_meta(HISTORY_FAILED, &now.to_string()).unwrap();
		w.keep_history(&[]).unwrap();
		assert_eq!(w.store.meta(HISTORY_FAILED).unwrap(), None);
	}

	/// `keep_history(&[])` deletes `restore_history_ids` and `restore_history`
	/// atomically (aborting mid-way leaves both intact), and reopening a store
	/// or running `restore_history` when `restore_history` is empty clears any
	/// stray `restore_history_ids`, clears `history.loading` in `balance` and
	/// `history_left` in `sync_schedule`, resets catch-up to read from the
	/// first leaf, and lets the mailbox and catch-up accept the previously
	/// listed coins.
	#[test]
	fn keep_history_and_reopen_recover_stray_ids_when_list_is_empty() {
		let _serial = super::super::chain::gap_serial();
		let genesis = elements::BlockHash::all_zeros();
		let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap().x_only_public_key().0;
		let keys = super::super::keys::Keys::new(TEST_MNEMONIC, 0, 1).unwrap();
		let nonce = [0x58u8; 32];
		let owner = keys.leaf_xonly(&nonce).unwrap();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let board = arca_covenant::BoardRecord {
			template: Template::Board1,
			owner,
			owner_nonce: nonce,
			operator_nonce: [0x85u8; 32],
			exit_delay: RelativeTime::from_units(254).unwrap(),
			asset,
			value: 100_000,
			chain: arca_covenant::Chain::new(genesis),
			operator: op,
			landing: None,
		};
		let board_tx = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xad; 32]), 0), ..Default::default() }],
			output: vec![board.output().txout()],
		};
		let actual = board.leaf_id().to_string();
		let record_bytes = CoinRecord::Board(board).to_bytes().unwrap();
		let node = mock_multi_tx_node(vec![board_tx.clone()], asset);
		let server = super::super::wallet::operator_answering(json!({"state": "credited", "keepers": {"keys": [], "required": 0}}));
		let entry = json!({
			"leaf_id": actual,
			"kind": "board",
			"owner": hex(&owner.serialize()),
			"owner_nonce": hex(&nonce),
			"record": hex(&record_bytes),
			"board": {"txid": board_tx.txid().to_string()},
		});

		let dir = std::env::temp_dir().join(format!("arca-806-{}-{}", std::process::id(), unix_now()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let db_path = dir.join("arca.sqlite");
		std::fs::write(dir.join("mnemonic"), TEST_MNEMONIC).unwrap();
		std::fs::write(dir.join("node_password"), "p").unwrap();

		let mut w = wallet_at(&db_path, &server, &node, genesis, op, true);
		let now = w.now().unwrap().to_consensus_u32();
		w.store.set_meta(super::super::wallet::LAST_SYNC, &now.to_string()).unwrap();

		// 1. Mid-way failure between deleting `restore_history_ids` and deleting
		// `restore_history` rolls back whole and never leaves stray ids.
		w.keep_history(std::slice::from_ref(&entry)).unwrap();
		w.store.set_meta(HISTORY_FAILED, &now.to_string()).unwrap();
		assert_eq!(w.balance().unwrap()["history"], json!({"loading": true, "left": 1}));
		w.store.conn_for_tests().execute_batch(
			"CREATE TEMP TRIGGER abort_second_delete BEFORE DELETE ON meta
			 WHEN OLD.key = 'restore_history' BEGIN
			   SELECT RAISE(ABORT, 'stopped between the two deletes');
			 END;"
		).unwrap();
		assert!(w.keep_history(&[]).is_err(), "simulated stop between the two deletes must fail");
		assert_eq!(w.history().unwrap().len(), 1, "list must remain intact on rollback");
		assert_eq!(w.history_ids().unwrap(), BTreeSet::from([actual.clone()]), "ids must remain consistent with list on rollback");
		w.store.conn_for_tests().execute_batch("DROP TRIGGER abort_second_delete;").unwrap();

		// 2. Normal `keep_history(&[])` completion deletes both cleanly.
		w.keep_history(&[]).unwrap();
		assert_eq!(w.store.meta(RESTORE_HISTORY).unwrap(), None);
		assert_eq!(w.store.meta(RESTORE_HISTORY_IDS).unwrap(), None);
		assert_eq!(w.store.meta(HISTORY_FAILED).unwrap(), None);
		assert_eq!(w.balance().unwrap().get("history"), None);
		assert_eq!(w.sync_schedule().unwrap().get("history_left"), None);

		// 3. Simulated crash between the two separate deletes on an older build:
		// `restore_history` is gone while `restore_history_ids` still holds `actual`.
		w.keep_history(std::slice::from_ref(&entry)).unwrap();
		w.store.set_meta(HISTORY_FAILED, &now.to_string()).unwrap();
		let mut settled_read = CatchUpRead::default();
		settled_read.since = Some("e1:42".into());
		settled_read.whole_at = Some(1_800_000_000);
		w.keep_catch_up_read(&settled_read).unwrap();
		w.store.delete_meta(RESTORE_HISTORY).unwrap();

		// Before reopen or `restore_history`, observe the exact wedged state:
		assert_eq!(w.history().unwrap().len(), 0);
		assert_eq!(w.balance().unwrap()["history"], json!({"loading": true, "left": 1}));
		assert!(w.by_id_tracked(std::slice::from_ref(&actual)).unwrap().contains(&actual));
		w.store.put_nonce(&nonce, &owner.serialize(), "board").unwrap();
		let skipped = w.accept_coin_as(&record_bytes, &actual, "mailbox", false).unwrap();
		assert_eq!(skipped["already_held"], json!("history"), "{}", skipped);
		drop(w);

		// Reopening via `Wallet::open` clears the stray ids, clears `history.loading`,
		// resets catch-up to read from the first leaf, and unblocks mailbox + catch-up.
		let mut w = Wallet::open(&dir).unwrap();
		assert_eq!(w.store.meta(RESTORE_HISTORY).unwrap(), None);
		assert_eq!(w.store.meta(RESTORE_HISTORY_IDS).unwrap(), None);
		assert_eq!(w.store.meta(HISTORY_FAILED).unwrap(), None);
		assert_eq!(w.history_left().unwrap(), 0);
		assert_eq!(w.balance().unwrap().get("history"), None, "history.loading must clear on reopen");
		let sched = w.sync_schedule().unwrap();
		assert_eq!((&sched["due"], sched.get("history_left")), (&json!(false), None), "{}", sched);
		assert_eq!(w.catch_up_read().unwrap().whole_at, None, "catch-up must re-read from the start after stray ids clear");
		assert!(!w.by_id_tracked(std::slice::from_ref(&actual)).unwrap().contains(&actual));

		// Also verify `restore_history` on an already-open wallet clears stray ids
		// when `restore_history` is empty (`"[]"`).
		w.store.set_meta(RESTORE_HISTORY, "[]").unwrap();
		w.store.set_meta(RESTORE_HISTORY_IDS, &json!([actual]).to_string()).unwrap();
		w.store.set_meta(HISTORY_FAILED, &now.to_string()).unwrap();
		w.keep_catch_up_read(&settled_read).unwrap();
		assert_eq!(w.balance().unwrap()["history"], json!({"loading": true, "left": 1}));
		assert!(w.restore_history().unwrap().is_none());
		assert_eq!(w.store.meta(RESTORE_HISTORY).unwrap(), None);
		assert_eq!(w.store.meta(RESTORE_HISTORY_IDS).unwrap(), None);
		assert_eq!(w.store.meta(HISTORY_FAILED).unwrap(), None);
		assert_eq!(w.balance().unwrap().get("history"), None);
		assert_eq!(w.catch_up_read().unwrap().whole_at, None);

		// Mailbox now accepts and stores the coin rather than skipping it as `history`.
		let accepted = w.accept_coin_as(&record_bytes, &actual, "mailbox", false).unwrap();
		assert_eq!(accepted["leaf_id"], json!(actual), "{}", accepted);
		assert!(accepted.get("already_held").is_none(), "{}", accepted);
		assert_eq!(w.store.coin(&actual).unwrap().unwrap().state, "live");

		let _ = std::fs::remove_dir_all(&dir);
	}
}
