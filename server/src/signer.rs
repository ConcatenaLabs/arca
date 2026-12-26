//! The operator key `S`, behind a narrow interface in a process of its own.
//!
//! The server never holds `S`. The signer (`arca-signer`) loads it, listens on
//! a Unix socket, and answers these requests, one JSON object per line:
//!
//! - `{"op":"pubkey"}`: the x-only key `S`;
//! - `{"op":"rebind","owner":…,"owner_sig":…,"salt":…,"asset_in":…,"value_in":…,"outputs":[…],"known":…}`:
//!   `S`'s signature over the rebindable message of a collaborative path,
//!   which the signer builds itself from the parts, on its own chain:
//!   `SHA256(K ‖ asset_in ‖ 0x01 ‖ 0x01 ‖ value_in ‖ m ‖ SHA256(record 0) ‖ …)`
//!   with `K = SHA256(SHA256("ArcaRbd1" ‖ genesis) ‖ salt)`, for 1 to 4
//!   committed outputs; with the entry of the record it was recorded as.
//!   `known` names the latest entry of the record the server's database
//!   knows (`{"entry":…,"hash":…}`). The fields `enclave` and `policy_sig`
//!   are reserved: a request carrying either is refused (`declined`) with
//!   [`arca_covenant::ENCLAVE_RETIRED`], as restricted assets stay on the
//!   chain;
//! - `{"op":"head"}` and `{"op":"entries","after":…,"limit":…}`: the record's
//!   latest entry, signed ([`record_head_digest`]), and its entries after
//!   one, for the server to check its database against at start;
//! - `{"op":"under","salt":…}`: the record's entries under a salt, for the
//!   server to refuse a coin to a refresh whose forfeit the signer could not
//!   co-sign, or would co-sign beside one it holds already;
//! - `{"op":"witness","heads":[{"entry":…,"hash":…,"signature":…},…],"nonce":…}`:
//!   the running hash at each entry named, each signed as a head
//!   ([`record_head_digest`]); the record's latest entry, signed as a head
//!   (none once stopped); and, when the request carries a nonce (32 bytes,
//!   fresh for each call), the record's latest entry signed together with it
//!   ([`record_end_digest`]), so an older head replayed cannot pass for the
//!   record's end. A head among them that carries `S`'s signature and that
//!   the record does not hold (an entry past its end, or another hash at
//!   that entry) is proof the record was rolled back or replaced: the signer
//!   writes it beside the record and signs nothing the record governs from
//!   then on ([`SpendRecord::witness`]); a stopped signer answers with that
//!   proof and the head its record holds at the proof's entry, signed;
//! - `{"op":"spend","tx":…,"prevouts":[…],"input":…,"leaf":…}`: `S`'s signature
//!   over the spend of input `input` of the transaction by the tapscript leaf
//!   `leaf`, whose signature hash (Elements taproot, `SIGHASH_DEFAULT`, its
//!   own chain's genesis hash) the signer computes itself from the
//!   transaction and the outputs every input spends. It signs only for a leaf
//!   that names `S` with `OP_CHECKSIG` or `OP_CHECKSIGVERIFY` (one of the
//!   operator's own paths: a clock's release or roll, `R`, a sweep, a
//!   forfeit's claim, the connector's issuance, an offboard's reclaim), and
//!   only for an input that spends a taproot output. A lowest node's RECLAIM
//!   or RECLAIM-D is refused here ([`is_reclaim`]): it takes holders' coins
//!   back, and is asked as a `reclaim`;
//! - `{"op":"reclaim","tx":…,"prevouts":[…],"input":…,"leaf":…,"slots":[{"record":…,"consent":{…}},…],"bases":[…],"known":…}`:
//!   `S`'s signature over the reclaim of a lowest node by its RECLAIM or
//!   RECLAIM-D leaf `leaf`, as a `spend`'s, once the signer has rebuilt the
//!   node from the record of every one of its slots, followed each slot's
//!   consent (its owner's release, or its owner's delegation down to the
//!   releases of the coins it became) to the coins the reclaim takes back
//!   ([`check_reclaim`]), and recorded a release under each one's salt. It
//!   is refused (`already_signed`) when the record holds a spend under any
//!   of those salts, or a forfeit or a release for another round;
//! - `{"op":"order_fill","owner":…,"salt":…,"asset_in":…,"exit_delay_units":…,"order":{…},"value_in":…,"partial":…,"outputs":[…],"known":…}`:
//!   `S`'s signature over a fill of a resting order's coin
//!   ([`arca_covenant::order`]), which the signer builds from the order's
//!   terms, the coin and the outputs after judging the fill by the order's
//!   program: the credit at its price to the next credit leaf, the remainder
//!   under the next salt, the lot. No owner signs a fill: the order's terms
//!   are its maker's consent, and the program enforces them. It is recorded
//!   under the coin's salt as its one spend, so a fill and a cancel of one
//!   coin exclude each other, and two fills of it too;
//! - `{"op":"unroll","children_hash":…,"time":…}`: the operator's unroll
//!   authorisation for a node, `S`'s signature over
//!   `SHA256("Arca/unroll" ‖ H ‖ t)`, which the signer builds itself from the
//!   node's children hash `H` and a median time `t`. `S` is a member of every
//!   node, and the operator answers a holder who brings home a coin it gave
//!   up for a leaf of an offline refresh only after unrolling that leaf, whose
//!   tree did not exist when the holder signed. An unroll moves no coin: it
//!   creates the children its node pins, and the reserves are the
//!   operator's.
//!
//! - `{"op":"accumulator_exit","root":…,"record":…,"time":…}`: the
//!   operator's exit authorisation for a slot of an accumulator batch, `S`'s
//!   signature over `arca_covenant::accumulator::exit_digest`, which the
//!   signer builds itself from the root, the slot's record and the time. Like
//!   an unroll, an exit moves no coin but into the slot's own entry.
//! - `{"op":"accumulator_release","tx":…,"prevouts":[…],"input":…,"root":…,"bitmap":…,"slots":[{"record":…,"connector":…,"signature":…},…],"known":…}`:
//!   `S`'s signature over the outputs of a release of slots of an
//!   accumulator batch without a sweep (`arca/accumulator-2`),
//!   `arca_covenant::accumulator::payout_digest` of the state `root` and
//!   `bitmap` under `S` at input `input`, which the signer builds itself from
//!   the transaction, once it has checked that the input spends that state's
//!   output and that the transaction frees exactly `slots`, each by its
//!   owner's release ([`check_accumulator_release`]), and recorded a release
//!   under each slot's salt, as a `reclaim` does. The program takes a slot
//!   only with its owner's release, and pins the rest under the next state;
//!   what this signature fixes is where the released value goes, the
//!   operator's own. A spend that pays a unit of an asset the signer mints
//!   anywhere but a burn is refused.
//!
//! - `{"op":"channel_state","channel":{…},"state":{…},"owner_sig":…}`: `S`'s
//!   signature over a state of a `channel-1` coin ([`arca_covenant::channel`]),
//!   `SHA256(Q ‖ le8(n) ‖ P_n)`, which the signer builds itself from the
//!   channel's terms (the owner key, the salt, the exit delay, the leaf's
//!   value, the operator's opening balance and the credit window) and the
//!   state: so the program a state moves the coin to is always this
//!   channel's own output for that state, which carries the coin's
//!   collaborative leaf under `K`, and a state message can never take the
//!   coin anywhere a `K` message, which the record governs, would not. The
//!   owner's signature over the same message comes with it;
//! - `{"op":"channel_note","channel":{…},"state":{…},"owner_sig":…,"credit":…}`:
//!   `S`'s signature over a credit note of the cumulative amount `credit`,
//!   `SHA256(N ‖ le8(credit))`, for the channel, when `credit` is within the
//!   cap `s + F` of a state the owner signed (`owner_sig`), or of the
//!   channel's opening, which needs no signature: the operator's balance
//!   covers every credit not folded.
//!
//!   Neither is an entry of the record: a newer state replaces an older one
//!   by consensus, a note is cumulative, and neither is under the forms the
//!   equivocation bond reads. The signer keeps the highest state it signed
//!   of each channel beside the record ([`channel_states_path`]), on disk
//!   before the signature is returned, and signs a state only above it, or
//!   that same state again: a database restored from an older copy cannot
//!   have `S` sign a second state at a number it signed, nor one below. A
//!   note stands on the latest state `S` signed, or on any state of a
//!   channel it signed none of. Both are refused once the record holds any
//!   entry under the coin's salt (its forfeit, a spend or a release: the
//!   coin was given up, paid on or taken back), or keeps the salt from a
//!   compaction, and while the signer signs nothing; the look at the record
//!   and the signature are under one lock, so no entry under the salt comes
//!   between them. A coin that took states is still given up, by its forfeit
//!   in a round, as any coin is;
//! - `{"op":"reissue","reissue":{…}}`: for an issuer-operated asset whose
//!   mint limiter the signer was started with, the witness of the limiter's
//!   coin at input 0 of a round, once the signer has checked the round's
//!   mint ([`crate::issuer::check_reissue`]) and the limiter's own tool has
//!   signed it with the limiter's operator key, never `S`.
//!
//! It signs nothing else: no digest handed to it, no release, and no spend by
//! a path that checks `S` with `OP_CHECKSIGFROMSTACK`, which only the
//! rebindable message reaches. The
//! socket sits in a directory only the operator's user can enter, and the
//! server checks every rule before it asks.
//!
//! # The one-spend record
//!
//! The signer, not the database, is the authority on what `S` has co-signed.
//! Before it returns a rebindable signature it appends `(owner, salt, kind,
//! digest)` to its record, a file it alone writes, and syncs it to disk
//! ([`SpendRecord`]); it reads the record line by line when it starts. Each entry
//! names its leaf: its owner's key together with its salt (a leaf's, a
//! board's or a checkpoint's, whose owner is its coin's). The rule, though, is
//! kept per salt: `S`'s signature commits to the salt (`K` above) and not to
//! the owner key, so a signature given for one leaf is valid on every coin of
//! the same salt, asset and value. Under each salt it signs one message,
//! ever: a **spend** (a leaf into its checkpoint, a checkpoint into its
//! reassignment, a fill of a resting order), or a **forfeit** (a leaf given
//! up in a round). A forfeit is a rebind request that names the forfeit's
//! parts (`forfeit`), from which the signer rebuilds the forfeit output and
//! checks it is the one output committed to, holding all of the coin but a
//! fee ([`check_forfeit_output`]), and its entry names the round's
//! connector asset `M`. A message is refused (`already_signed`) when any
//! entry under the salt, whatever its owner and kind, carries another
//! message, whatever the database says: a second forfeit for a later round as
//! much as a spend after a forfeit, and so is any message under a salt whose
//! entries a compaction dropped and whose salt it kept. The same message
//! again is signed again, so a request repeated after a signer outage
//! completes. Two messages `S`
//! signed under one salt are what burns the operator's equivocation bond
//! ([`arca_covenant::bond`]), so an honest signer never makes a second; a
//! coin whose forfeit `S` signed for a round that could never return is not
//! given up again in a later one, and its owner's way home is its exit
//! ([`crate::rounds`]).
//!
//! The record also holds what is no message of `S`'s: a **release**, written
//! under a coin's salt before the signer signs the reclaim of the lowest node
//! the coin rests on, or the release of its slot of an accumulator batch,
//! with the release its holder signed and the connector asset `M` of the
//! round that release names ([`SpendRecord::admit_releases`]). The chain
//! takes a reclaim with the release of whoever owned a slot first, paid on
//! since or not, so the record is what tells the two apart: a release is
//! refused under a salt that holds a spend, or a forfeit or a release for
//! another round, and from then on no spend, and no forfeit for another
//! round, is signed under a salt that holds a release. A release stands
//! beside the forfeit for its own round, which gives the same coin up, and
//! beside another release for that round, of another node the coin rests
//! on. Every coin of a reclaim is checked before any is recorded, so a
//! reclaim refused for one coin records nothing of the others.
//!
//! Every rebind request names the leaf's owner key and carries the owner's
//! own signature over the very message `S` is to sign (the checkpoint, the
//! reassignment or the forfeit each needs both), and the signer checks it
//! before it records anything: an entry under a key is always the holder of
//! that key's doing. The server refuses a second leaf under a salt it knows,
//! so two leaves share a salt only where its database has forgotten one
//! (restored from an older copy, or new). There the first leaf to spend
//! under the salt takes it, and the other's holder is refused, and can still
//! exit; a second signature under one salt, which would be valid on the first
//! coin as well, is never given.
//!
//! So a database restored from an older copy, which no longer knows a
//! transfer it co-signed, cannot have `S` co-sign a second spend of the same
//! coin: the record outlives it.
//!
//! # The signed head, witnessed
//!
//! Every head of the record the signer hands out, `(entry, running hash)`, is
//! signed with `S` over `SHA256(T ‖ T ‖ genesis ‖ entry ‖ hash)`,
//! `T = SHA256("Arca/record-head")`, the entry eight bytes little-endian
//! ([`record_head_digest`]), and only for an entry on disk: the latest, after
//! a message is recorded and synced, or an earlier one the record holds.
//! Wallets keep these heads and hand them back on every contact (`witness`).
//! A signed head the record does not hold can only come from a record that
//! was rolled back or replaced, since the signer signed it: the signer then
//! writes the head and why beside its record (`<record>.stopped`) and refuses
//! every rebindable message and every signed head from then on, across
//! restarts, until the operator removes that file by an explicit command
//! (`arca-signer --clear-stopped`). It still signs the spends of the
//! operator's own paths (a claim, a sweep), which the record does not
//! govern and which hold no holder's coin. A head without `S`'s valid
//! signature, of another chain, or that the record holds, stops nothing; so
//! does a head the record knows only by its number, from before a
//! compaction that kept no hash for it.
//!
//! The record cannot be lost, cut back, torn or shared without the signer
//! noticing ([`SpendRecord`]): it is made once, on purpose, never in passing;
//! every entry carries its number and a running hash, and the server's
//! database remembers the latest it was given, which every request names, so
//! a record cut back or replaced stops the signer signing; a write that fails
//! is undone, and a line cut short by a crash removed at start; and the
//! signer locks the record while it runs.
//!
//! # The record's keepers
//!
//! The keepers ([`crate::keeper`]) are part of the operator's identity: the
//! record names them in its first line when it is made, their keys and how
//! many must hold a head ([`RecordKeepers`]), or says it has none, and that
//! set is the record's for its whole life. The signer serves only with it:
//! its command line says only where each keeper is reached. A changed set,
//! or keepers for an operator that had none, is a new operator: a new key
//! and a new record. A record of format 1 to 3, made before records named
//! their keepers, is a record without keepers.
//!
//! Amounts are decimal strings, asset ids in display order, everything else
//! hex.

use std::path::{Path, PathBuf};

use elements::hashes::{sha256, Hash, HashEngine};
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, Script};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

use arca_covenant::{ExplicitOutput, ForfeitPolicy, LeafId, MedianTime, RelativeTime};

/// The longest request line the signer reads: a claim of 200 forfeits, its
/// spent outputs with it, fits several times over.
pub const MAX_REQUEST: usize = 1024 * 1024;

/// An output a rebindable signature commits to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireOutput {
	pub asset: String,
	pub value: String,
	pub script: String,
}

impl WireOutput {
	pub fn from_output(o: &ExplicitOutput) -> WireOutput {
		WireOutput { asset: o.asset.to_string(), value: o.value.to_string(), script: hex(o.script_pubkey.as_bytes()) }
	}

	pub fn to_output(&self) -> Result<ExplicitOutput, String> {
		let asset: AssetId = self.asset.parse().map_err(|e| format!("asset: {}", e))?;
		let value = parse_amount(&self.value)?;
		let script = Script::from(unhex(&self.script)?);
		Ok(ExplicitOutput::new(asset, value, script))
	}
}

/// Where a `vtxo-2` coin's spend sits in its transaction: the coin's input
/// index and the outputs the first inputs spend, the coin's among them,
/// which `arca/collab-2`'s message names ([`arca_covenant::collab`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireNamed {
	pub index: u32,
	pub inputs: Vec<WireOutput>,
}

impl WireNamed {
	pub fn new(index: u32, inputs: &[ExplicitOutput]) -> WireNamed {
		WireNamed { index, inputs: inputs.iter().map(WireOutput::from_output).collect() }
	}
}

/// A `channel-1` coin's terms, from which the signer rebuilds its channel:
/// the owner's key, the salt, the exit delay and the credit window in
/// 512-second units, the leaf's value and the operator's opening balance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireChannel {
	pub owner: String,
	pub salt: String,
	pub exit_delay_units: u16,
	pub value: String,
	pub capacity: String,
	pub window_units: u16,
}

impl WireChannel {
	pub fn from_policy(p: &arca_covenant::ChannelPolicy) -> WireChannel {
		WireChannel {
			owner: hex(&p.owner.serialize()), salt: hex(&p.salt), exit_delay_units: p.exit_delay.units(),
			value: p.terms.value.to_string(), capacity: p.terms.capacity.to_string(), window_units: p.terms.window.units(),
		}
	}

	/// The channel, under `operator` on `chain`, its terms checked.
	pub fn to_policy(&self, operator: XOnlyPublicKey, chain: arca_covenant::Chain) -> Result<arca_covenant::ChannelPolicy, String> {
		let exit_delay = RelativeTime::from_units(self.exit_delay_units).map_err(|e| format!("exit_delay_units: {}", e))?;
		let terms = arca_covenant::ChannelTerms {
			value: parse_amount(&self.value)?, capacity: parse_amount(&self.capacity)?,
			window: RelativeTime::from_units(self.window_units).map_err(|e| format!("window_units: {}", e))?,
		};
		terms.check(exit_delay).map_err(|e| e.to_string())?;
		Ok(arca_covenant::ChannelPolicy {
			owner: XOnlyPublicKey::from_slice(&unhex(&self.owner)?).map_err(|e| format!("owner: {}", e))?,
			operator, salt: unhex32(&self.salt)?, chain, exit_delay, terms,
		})
	}
}

/// A channel's state on the wire: its number and the three amounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireState {
	pub number: String,
	pub owner: String,
	pub operator: String,
	pub folded: String,
}

impl WireState {
	pub fn from_state(s: &arca_covenant::State) -> WireState {
		WireState { number: s.number.to_string(), owner: s.owner.to_string(), operator: s.operator.to_string(),
			folded: s.folded.to_string() }
	}

	pub fn to_state(&self) -> Result<arca_covenant::State, String> {
		Ok(arca_covenant::State { number: parse_amount(&self.number)?, owner: parse_amount(&self.owner)?,
			operator: parse_amount(&self.operator)?, folded: parse_amount(&self.folded)? })
	}
}

/// The atoms a forfeit may leave uncommitted whatever its coin holds
/// ([`check_forfeit_output`]).
pub const FORFEIT_MARGIN_ATOMS: u64 = 10_000;

/// Refuses a forfeit whose output holds much less than the coin it gives up.
/// What it leaves uncommitted goes to whoever broadcasts it, so past the fee
/// it needs it is the coin's value given away. A wallet bounds it by the fee
/// at its own node's floor; the signer, which reads no fee rate, takes no
/// more than a hundredth of the coin or [`FORFEIT_MARGIN_ATOMS`], the larger,
/// whatever the server asks.
pub fn check_forfeit_output(value_in: u64, value_out: u64) -> Result<(), String> {
	let most = FORFEIT_MARGIN_ATOMS.max(value_in / 100);
	match value_in.checked_sub(value_out) {
		Some(margin) if margin > 0 && margin <= most => Ok(()),
		Some(0) | None => Err(format!("a forfeit's output holds {} of a coin of {}: it must hold less than the coin", value_out, value_in)),
		Some(margin) => Err(format!("the forfeit leaves {} of a coin of {} uncommitted; the signer signs one that leaves at most {}",
			margin, value_in, most)),
	}
}

/// The parts of a forfeit output, from which the signer rebuilds it: the
/// owner's key, the unlock hash, the connector asset (display order), the
/// refund delay in 512-second units and the id of the leaf given up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireForfeit {
	pub owner: String,
	pub unlock_hash: String,
	pub connector: String,
	pub refund_delay_units: u16,
	pub leaf_id: String,
}

impl WireForfeit {
	pub fn from_policy(p: &ForfeitPolicy) -> WireForfeit {
		WireForfeit {
			owner: hex(&p.owner.serialize()), unlock_hash: hex(&p.unlock_hash), connector: p.connector.to_string(),
			refund_delay_units: p.refund_delay.units(), leaf_id: hex(&p.leaf_id.0),
		}
	}

	/// The forfeit policy these parts name under `operator`.
	pub fn to_policy(&self, operator: XOnlyPublicKey) -> Result<ForfeitPolicy, String> {
		Ok(ForfeitPolicy {
			unlock_hash: unhex32(&self.unlock_hash)?,
			owner: XOnlyPublicKey::from_slice(&unhex(&self.owner)?).map_err(|e| format!("owner: {}", e))?,
			operator,
			refund_delay: RelativeTime::from_units(self.refund_delay_units).map_err(|e| format!("refund_delay_units: {}", e))?,
			leaf_id: LeafId(unhex32(&self.leaf_id)?),
			connector: self.connector.parse().map_err(|e| format!("connector: {}", e))?,
		})
	}
}

/// What a coin's collaborative message carries after `K`, as its script
/// does: a landing coin's landing program, a `vest-1` coin's vest time;
/// plus, when ending an `htlc-2` lock by refund, the lock's timeout so the
/// signer refuses pre-timeout refunds on its own clock.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct After {
	pub landing: Option<[u8; 20]>,
	pub vest: Option<u32>,
	pub lock_refund_timeout: Option<u32>,
}

impl After {
	/// Nothing after `K`.
	pub const NONE: After = After { landing: None, vest: None, lock_refund_timeout: None };

	/// What the leaf `leaf`'s message carries after `K`.
	pub fn of(leaf: &arca_covenant::LeafPolicy) -> After {
		After { landing: leaf.landing.map(|l| l.program), vest: leaf.vest().map(|v| v.to_consensus_u32()), lock_refund_timeout: None }
	}

	/// [`Self::of`], carrying a lock's active path landing (`P_Q` for claim,
	/// `P_P` for refund) and its timeout when `spend` is a refund so the
	/// signer enforces `now >= timeout` on its own clock.
	pub fn of_spend(leaf: &arca_covenant::LeafPolicy, spend: Option<arca_covenant::LockSpend>) -> After {
		let landing = match (&leaf.lock_landing, spend) {
			(Some(ll), Some(arca_covenant::LockSpend::Claim { .. })) => Some(ll.payee_program),
			(Some(ll), Some(arca_covenant::LockSpend::Refund)) => Some(ll.payer_program),
			_ => leaf.landing.map(|l| l.program),
		};
		let lock_refund_timeout = match (leaf.lock_policy(), spend) {
			(Some(lp), Some(arca_covenant::LockSpend::Refund)) => Some(lp.terms.timeout.to_consensus_u32()),
			_ => None,
		};
		After { landing, lock_refund_timeout, ..Self::of(leaf) }
	}

	/// A landing coin's landing program.
	pub fn landing(program: [u8; 20]) -> After {
		After { landing: Some(program), vest: None, lock_refund_timeout: None }
	}
}

/// A request to the signer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
	/// A struct variant, so a stray field is refused as for `rebind` (serde
	/// lets a unit variant of a tagged enum through with any fields).
	Pubkey {},
	/// A rebindable message for the leaf of `owner` (an x-only key) under
	/// `salt`, with `owner_sig`, the owner's BIP340 signature over that same
	/// message; a forfeit's names its parts.
	Rebind {
		owner: String, owner_sig: String, salt: String, asset_in: String, value_in: String, outputs: Vec<WireOutput>,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		forfeit: Option<WireForfeit>,
		/// The landing program of a landing coin (20 bytes, hex), the
		/// leaf of a supervised asset: the signer builds the message with it
		/// after `K`, as the coin's script does, and signs only while its own node shows
		/// the landing free ([`crate::supervision`]). Absent for any other
		/// coin, a checkpoint included.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		landing: Option<String>,
		/// The vest time of a `vest-1` coin, a median time: the signer builds
		/// the message with it after `K` (`K ‖ V`, V as u32), as the coin's
		/// script does ([`arca_covenant::claim`]). Absent for any other coin.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		vest: Option<u32>,
		/// The timeout (median time) of an `htlc-2` lock ended by `REFUND-C`:
		/// the signer refuses to sign before its own clock reaches it.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		lock_refund_timeout: Option<u32>,
		/// A `vtxo-2` coin or its checkpoint: the coin's input index and the
		/// inputs the spend names. The signer builds `arca/collab-2`'s
		/// message, which names them, in place of the tapscript path's;
		/// absent for any other coin.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		named: Option<WireNamed>,
		/// The latest entry of the signer's record the server's database
		/// knows; absent when it knows none.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		known: Option<WireEntryRef>,
		/// Reserved: a request carrying it is refused with
		/// [`arca_covenant::ENCLAVE_RETIRED`]. The server never sends it.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		enclave: Option<String>,
		/// Reserved: a request carrying it is refused with
		/// [`arca_covenant::ENCLAVE_RETIRED`]. The server never sends it.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		policy_sig: Option<String>,
		/// Asks only whether the signer would sign it: it makes every check
		/// of the request and of its record, and records and signs nothing.
		/// An answer without an error says it would.
		#[serde(default, skip_serializing_if = "std::ops::Not::not")]
		check: bool,
	},
	/// The latest entry of the record: its number and running hash, signed.
	Head {},
	/// Heads a wallet holds, each with the signature it was handed out with:
	/// the running hash at each entry, signed, and the latest entry, signed
	/// as a head and, with the wallet's fresh `nonce` (32 bytes, hex), as the
	/// record's end.
	Witness {
		heads: Vec<WireEntryRef>,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		nonce: Option<String>,
	},
	/// The entries after entry `after`, at most `limit` of them.
	Entries { after: u64, limit: u32 },
	/// What the record is: its format, how many salts it keeps whose
	/// entries a compaction dropped, and whether a compaction dropped salts
	/// it did not keep ([`WireRecord`]).
	Record {},
	/// The entries under `salt` (32 bytes, hex), whatever their owner: what
	/// the record holds of a leaf of that salt, a spend, forfeits or releases.
	Under { salt: String },
	/// The transaction and each output its inputs spend, in Sequentia's
	/// encoding as hex; the input signed; the leaf it spends by, as hex. A
	/// lowest node's RECLAIM or RECLAIM-D is no spend of this kind: it is
	/// asked as a `reclaim`, with the coins it takes back.
	Spend { tx: String, prevouts: Vec<String>, input: u32, leaf: String },
	/// A reclaim of a lowest node by its RECLAIM or RECLAIM-D leaf `leaf`, at
	/// input `input` of `tx`: as `spend`, with every slot of the node in
	/// owner order (`slots`: its leaf's record and its consent), and the
	/// transactions the coins of holders other than the slots' owners rest
	/// on (`bases`: rounds and boards, hex). The signer rebuilds the node
	/// from the records, follows each consent down to the coins it releases
	/// ([`check_reclaim`]), and records a release under each one's salt
	/// before it signs.
	Reclaim {
		tx: String, prevouts: Vec<String>, input: u32, leaf: String, slots: Vec<WireReclaimSlot>,
		#[serde(default, skip_serializing_if = "Vec::is_empty")]
		bases: Vec<String>,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		known: Option<WireEntryRef>,
		/// As `rebind`'s: only whether the signer would sign it.
		#[serde(default, skip_serializing_if = "std::ops::Not::not")]
		check: bool,
	},
	/// The operator's unroll authorisation for the node whose children hash
	/// is `children_hash` (32 bytes, hex), from the median time `time` on.
	Unroll { children_hash: String, time: u32 },
	/// The operator's exit authorisation for the slot whose record is
	/// `record` in the accumulator batch of root `root` (32 bytes each, hex),
	/// from the median time `time` on: the operator's path out of an
	/// accumulator batch, as an unroll authorisation is out of a tree.
	AccumulatorExit { root: String, record: String, time: u32 },
	/// The operator's signature over the outputs of a release of slots of an
	/// accumulator batch without a sweep, whose state is `root` and `bitmap`
	/// (32 and 128 bytes, hex) under `S`, spent at input `input` of `tx`
	/// (`prevouts` the outputs every input spends): its signature over
	/// [`arca_covenant::accumulator::payout_digest`], which the signer builds
	/// itself, once it has checked that input spends that state's output and
	/// that the transaction releases exactly `slots`, each with its leaf's
	/// record, the connector asset its owner's release names and that release
	/// ([`check_accumulator_release`]); a release is recorded under each
	/// slot's salt before anything is signed.
	AccumulatorRelease {
		tx: String, prevouts: Vec<String>, input: u32, root: String, bitmap: String, slots: Vec<WireReleasedSlot>,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		known: Option<WireEntryRef>,
		/// As `rebind`'s: only whether the signer would sign it.
		#[serde(default, skip_serializing_if = "std::ops::Not::not")]
		check: bool,
	},
	/// An issuer-operated asset's mint at input 0 of a round: the witness of
	/// the limiter's coin, once the signer has checked the round
	/// ([`crate::issuer::check_reissue`]) and the limiter's tool signed it.
	Reissue { reissue: crate::issuer::WireReissue },
	/// A fill of the resting order whose coin is `owner`'s (the maker's leaf
	/// key) under `salt`: the order's terms in the leaf record's JSON form,
	/// the asset it sells and its exit delay, what the coin holds, whether
	/// the fill is partial, and the outputs it commits to (2 to 4). The
	/// signer rebuilds the order, judges the fill by its program's rules,
	/// and signs the fill digest it builds itself
	/// (`arca_covenant::OrderPolicy::fill_digest`), recorded as the one
	/// spend under the salt.
	OrderFill {
		owner: String, salt: String, asset_in: String, exit_delay_units: u16, order: serde_json::Value, value_in: String, partial: bool,
		outputs: Vec<WireOutput>,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		known: Option<WireEntryRef>,
		/// As `rebind`'s: only whether the signer would sign it.
		#[serde(default, skip_serializing_if = "std::ops::Not::not")]
		check: bool,
	},
	/// A state of the `channel-1` coin `channel` names, with the owner's
	/// signature over the state message the signer rebuilds; with `check`,
	/// only whether the signer would sign it.
	ChannelState {
		channel: WireChannel, state: WireState, owner_sig: String,
		#[serde(default, skip_serializing_if = "std::ops::Not::not")]
		check: bool,
	},
	/// A credit note of the cumulative `credit` for the channel, within the
	/// cap of `state`, which the owner signed (`owner_sig`), or which is the
	/// channel's opening, which needs no signature.
	ChannelNote {
		channel: WireChannel, state: WireState,
		#[serde(default, skip_serializing_if = "Option::is_none")]
		owner_sig: Option<String>,
		credit: String,
		#[serde(default, skip_serializing_if = "std::ops::Not::not")]
		check: bool,
	},
}

/// One slot of a lowest node a reclaim takes back: its batch leaf's record
/// ([`arca_covenant::LeafRecord`]'s binary form, hex), from which the signer
/// rebuilds the node and reads the leaf's salt, and the slot's consent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireReclaimSlot {
	pub record: String,
	pub consent: WireConsent,
}

/// A coin's consent to a reclaim, as RECLAIM and RECLAIM-D take it
/// ([`arca_covenant::node::ReleaseTree`]): its key's release, naming the
/// connector asset of the round the coin was given up in, or its key's
/// delegation into the reassignment that spent it and, for every output of
/// that reassignment in order, that coin's consent in turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireConsent {
	Release {
		key: String,
		signature: String,
		/// The connector asset `M` the release names, in display order.
		connector: String,
		/// The releasing coin's record ([`arca_covenant::CoinRecord`]'s
		/// binary form, hex), for a coin that is no slot's own batch leaf:
		/// its lineage binds its key and its salt to the slot.
		#[serde(default, skip_serializing_if = "Option::is_none")]
		coin: Option<String>,
	},
	Delegation { key: String, signature: String, to: Vec<WireConsent> },
}

impl WireConsent {
	/// The steps of RECLAIM-D the consent takes.
	pub fn steps(&self) -> usize {
		match self {
			WireConsent::Release { .. } => 1,
			WireConsent::Delegation { to, .. } => to.iter().fold(1usize, |n, c| n.saturating_add(c.steps())),
		}
	}
}

/// One slot a release of slots of an accumulator batch takes: its leaf's
/// record ([`arca_covenant::AccumulatorRecord`]'s binary form, hex), the
/// connector asset `M` its owner's release names (display order), and that
/// release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireReleasedSlot {
	pub record: String,
	pub connector: String,
	pub signature: String,
}

/// Whether `leaf` is a lowest node's RECLAIM or RECLAIM-D: both push the
/// release prefix `"Arca/release" ‖ genesis ‖ H`, and no other path of the
/// operator's does. A reclaim takes its owners' coins back, so the signer
/// signs one only as a reclaim ([`check_reclaim`]), never as a plain spend.
pub fn is_reclaim(leaf: &Script) -> bool {
	leaf.instructions().any(|i| matches!(i, Ok(elements::script::Instruction::PushBytes(p))
		if p.len() == arca_covenant::message::RELEASE_TAG.len() + 64 && p.starts_with(arca_covenant::message::RELEASE_TAG)))
}

/// The policy a coin's record is read under to find what it rests on, as of
/// the latest authorisation it carries: any exit delay, notice, depth and
/// reserve. Whether the coin was fit to take was its receiver's to judge;
/// here only its lineage and `operator`'s own signatures along it count.
fn lineage_policy(operator: XOnlyPublicKey, chain: arca_covenant::Chain, record: &arca_covenant::CoinRecord)
	-> Result<arca_covenant::WalletPolicy, String>
{
	let now = MedianTime::from_consensus(record.latest_time().max(arca_covenant::time::LOCKTIME_THRESHOLD)).map_err(|e| e.to_string())?;
	let one = RelativeTime::from_units(1).map_err(|e| e.to_string())?;
	Ok(arca_covenant::WalletPolicy {
		chain, operator, now, min_notice: one, horizon: 0, min_exit_delay: one,
		max_exit_delay: RelativeTime::from_units(u16::MAX).map_err(|e| e.to_string())?,
		max_levels: arca_covenant::record::MAX_LEVELS, min_reserve: arca_covenant::ReserveFloor::Atoms(0), refuse_sweep: false,
	})
}

/// What a reclaim's check reads everything against.
struct Reclaiming<'a> {
	operator: XOnlyPublicKey,
	chain: arca_covenant::Chain,
	/// `H`, the reclaimed node's children hash, and its release prefix.
	node: [u8; 32],
	prefix: &'a [u8],
	/// The explicit asset of each input of the reclaim.
	held: Vec<AssetId>,
	bases: &'a [elements::Transaction],
}

impl Reclaiming<'_> {
	/// `key`'s release of the node for the round of `connector`, checked: the
	/// signature is `key`'s over the node's release, and an input of the
	/// reclaim holds the connector asset, as RECLAIM reads it. Returns the
	/// release's digest.
	fn release(&self, key: &XOnlyPublicKey, signature: &str, connector: &str) -> Result<(AssetId, [u8; 32]), String> {
		let m: AssetId = connector.parse().map_err(|e| format!("connector: {}", e))?;
		let sig = Signature::from_slice(&unhex(signature)?).map_err(|e| format!("a release's signature: {}", e))?;
		let digest = arca_covenant::message::release_message(self.prefix, m).digest;
		if !arca_covenant::sign::verify_digest(&sig, &digest, key) {
			return Err(format!("the release of the node {} for the round of connector asset {} is not signed by the key {}",
				hex(&self.node), m, hex(&key.serialize())));
		}
		if !self.held.contains(&m) {
			return Err(format!("a release names the connector asset {}, which no input of the reclaim holds", m));
		}
		Ok((m, digest))
	}

	/// The coin `consent` speaks for, a coin paid out of round that rests on
	/// the node, with every coin its consent releases added to `out`. A
	/// release's coin is read from its record, whose lineage carries
	/// `operator`'s own signature over every reassignment on the way from the
	/// batch ([`arca_covenant::CoinRecord::resolve`]). A delegation's coin is
	/// the one coin of its key that every output of one reassignment was made
	/// from: each output in order must consent in turn, so a consent that
	/// leaves out a coin the reassignment made, or names one it did not, is
	/// refused, and with it any coin still held under the node.
	fn coin(&self, consent: &WireConsent, depth: usize, out: &mut Vec<ReleasedCoin>) -> Result<arca_covenant::ValidCoin, String> {
		use arca_covenant::{CoinRecord, ValidOrigin};
		if depth > arca_covenant::node::RECLAIM_STEPS {
			return Err("a consent deeper than RECLAIM-D's steps".into());
		}
		match consent {
			WireConsent::Release { key, signature, connector, coin } => {
				let key = XOnlyPublicKey::from_slice(&unhex(key)?).map_err(|e| format!("key: {}", e))?;
				let coin = coin.as_deref().ok_or_else(|| format!("the release by {} names no coin: a holder that is no slot's own owner \
					releases with its coin's record", hex(&key.serialize())))?;
				let record = CoinRecord::from_bytes(&unhex(coin)?).map_err(|e| format!("a releasing coin's record: {}", e))?;
				let valid = record.resolve(self.bases, &lineage_policy(self.operator, self.chain, &record)?)
					.map_err(|e| format!("the record of the coin of {} does not check: {}", hex(&key.serialize()), e))?;
				if valid.leaf.owner != key || valid.leaf.operator != self.operator || valid.leaf.chain != self.chain {
					return Err(format!("the coin's record is not of a coin of the key {} under this signer's key and chain",
						hex(&key.serialize())));
				}
				if valid.leaf.lock.is_some() {
					return Err(format!("the coin of {} is an unresolved lock: only a coin made by its claim or refund releases a node",
						hex(&key.serialize())));
				}
				if !valid.release_nodes().contains(&(self.chain, self.node)) {
					return Err(format!("the coin of {} does not rest on the node reclaimed", hex(&key.serialize())));
				}
				let (m, digest) = self.release(&key, signature, connector)?;
				out.push(ReleasedCoin { owner: key.serialize(), salt: valid.leaf.salt, connector: m.into_inner().to_byte_array(), digest });
				Ok(valid)
			},
			WireConsent::Delegation { key, signature, to } => {
				let key = XOnlyPublicKey::from_slice(&unhex(key)?).map_err(|e| format!("key: {}", e))?;
				if to.is_empty() || to.len() > arca_covenant::node::MAX_DELEGATES {
					return Err(format!("a delegation to {} keys; a reassignment has 1 to {} outputs", to.len(), arca_covenant::node::MAX_DELEGATES));
				}
				let made = to.iter().map(|c| self.coin(c, depth + 1, out)).collect::<Result<Vec<_>, _>>()?;
				// Every coin named is an output of one spend, at its index, and
				// the spend has no other output.
				let mut from: Option<arca_covenant::ValidCoin> = None;
				let mut outputs: Option<&Vec<ExplicitOutput>> = None;
				for (j, c) in made.iter().enumerate() {
					let (parents, outs, index): (Vec<&arca_covenant::ValidCoin>, _, _) = match &c.origin {
						ValidOrigin::Transfer { inputs, outputs, index } => (inputs.iter().map(|i| &i.coin).collect(), outputs, *index),
						ValidOrigin::Fill { order, inputs, outputs, index, .. } =>
							(std::iter::once(&**order).chain(inputs.iter().map(|i| &i.coin)).collect(), outputs, *index),
						_ => return Err(format!("the delegation of {} names a coin no reassignment made", hex(&key.serialize()))),
					};
					if index != j || outs.len() != to.len() || outputs.is_some_and(|o| o != outs) {
						return Err(format!("the delegation of {} does not name every output of one reassignment, each in its place",
							hex(&key.serialize())));
					}
					outputs = Some(outs);
					let parent = parents.into_iter().find(|p| p.leaf.owner == key && from.as_ref().is_none_or(|f| f.id == p.id))
						.ok_or_else(|| format!("the coins the delegation of {} names were not all made from one coin of that key",
							hex(&key.serialize())))?;
					if from.is_none() {
						from = Some(parent.clone());
					}
				}
				let from = from.expect("at least one output");
				let keys: Vec<XOnlyPublicKey> = made.iter().map(|c| c.leaf.owner).collect();
				let sig = Signature::from_slice(&unhex(signature)?).map_err(|e| format!("a delegation's signature: {}", e))?;
				let message = self.chain.delegation_message(&keys).map_err(|e| e.to_string())?;
				if !arca_covenant::sign::verify_digest(&sig, &message.digest, &key) {
					return Err(format!("the delegation to the keys of the reassignment's outputs is not signed by the key {}",
						hex(&key.serialize())));
				}
				Ok(from)
			},
		}
	}
}

/// The coins a reclaim of a lowest node takes back, checked: `leaf` is the
/// RECLAIM or RECLAIM-D leaf the signer is asked to sign for, `prevouts` the
/// outputs the reclaim's inputs spend, `slots` every slot of the node in
/// owner order, `bases` the transactions the coins of holders rest on.
///
/// Each slot's record rebuilds the node from its own leaf
/// ([`arca_covenant::LeafRecord::branch`]): the leaf's script, salt included,
/// pins its entry, the entries the node's children hash `H`, and `H` the
/// reclaim leaf, which must be `leaf`. So the salt a slot is recorded under
/// is the one the node itself commits to, whatever the server says. A slot
/// consents by its own owner's release, or, on a node with RECLAIM-D, by its
/// owner's delegation followed down to the releases of the coins it became
/// ([`Reclaiming::coin`]); RECLAIM takes only the first. Every release is
/// checked as the script checks it. The chain takes any witness that fits, so
/// what makes a reclaim safe is that every coin resting on the node is among
/// those returned, and none of them was paid on: the caller refuses the
/// reclaim when the record holds a spend under any of their salts, and
/// records a release under each ([`SpendRecord::admit_releases`]).
pub fn check_reclaim(operator: &XOnlyPublicKey, chain: arca_covenant::Chain, prevouts: &[elements::TxOut], leaf: &Script,
	slots: &[WireReclaimSlot], bases: &[elements::Transaction]) -> Result<Vec<ReleasedCoin>, String>
{
	use arca_covenant::{LeafRecord, ValidOrigin};
	if !is_reclaim(leaf) {
		return Err("the leaf is no RECLAIM or RECLAIM-D of a lowest node".into());
	}
	if slots.is_empty() {
		return Err("a reclaim names every slot of its node".into());
	}
	if slots.iter().fold(0usize, |n, s| n.saturating_add(s.consent.steps())) > arca_covenant::node::RECLAIM_STEPS {
		return Err(format!("the consents take more than RECLAIM-D's {} steps", arca_covenant::node::RECLAIM_STEPS));
	}
	let held: Vec<AssetId> = prevouts.iter().filter_map(|p| p.asset.explicit()).collect();
	let mut out = vec![];
	for (i, slot) in slots.iter().enumerate() {
		let record = LeafRecord::from_bytes(&unhex(&slot.record)?).map_err(|e| format!("slot {}'s record: {}", i, e))?;
		if record.chain != chain || record.schedule.operator != *operator {
			return Err(format!("slot {}'s record is of another chain or another operator", i));
		}
		let branch = record.branch().map_err(|e| format!("slot {}'s record: {}", i, e))?;
		let lowest = branch.nodes.last().ok_or_else(|| format!("slot {}'s record has no node", i))?;
		let reclaim = lowest.reclaim.as_ref().ok_or_else(|| format!("slot {}'s record has no RECLAIM", i))?;
		let delegated = reclaim.delegated.as_ref() == Some(leaf);
		if reclaim.script != *leaf && !delegated {
			return Err(format!("slot {}'s record does not rebuild the node reclaimed: its leaf, its salt or its place is another's", i));
		}
		if record.lowest.index as usize != i || reclaim.owners.len() != slots.len() {
			return Err(format!("the node has {} slots, and the record given for slot {} is slot {}'s", reclaim.owners.len(), i,
				record.lowest.index));
		}
		let by = Reclaiming { operator: *operator, chain, node: lowest.children_hash(), prefix: &reclaim.prefix, held: held.clone(), bases };
		match &slot.consent {
			WireConsent::Release { key, signature, connector, .. } => {
				if unhex(key)? != record.owner.serialize() {
					return Err(format!("slot {} is released by another key than its owner's", i));
				}
				let (m, digest) = by.release(&record.owner, signature, connector)?;
				out.push(ReleasedCoin { owner: record.owner.serialize(), salt: record.salt(), connector: m.into_inner().to_byte_array(), digest });
			},
			consent @ WireConsent::Delegation { .. } => {
				if !delegated {
					return Err(format!("slot {} consents by a delegation, which RECLAIM does not take", i));
				}
				let coin = by.coin(consent, 0, &mut out)?;
				let is_slot = matches!(&coin.origin, ValidOrigin::Leaf { valid, .. }
					if valid.branch.nodes.last().is_some_and(|n| n.children_hash() == by.node))
					&& coin.leaf.owner == record.owner && coin.leaf.salt == record.salt();
				if !is_slot {
					return Err(format!("slot {}'s consent does not start at the slot's own leaf", i));
				}
			},
		}
	}
	out.sort_by_key(|c| (c.salt, c.digest));
	out.dedup();
	Ok(out)
}

/// The coins a release of slots of an accumulator batch without a sweep
/// takes back, checked: `state` is the batch's state under the signer's key,
/// spent at input `input` of `tx`, and `slots` the slots released, in
/// increasing order. Each slot's record rebuilds its place in the batch from
/// its own leaf ([`arca_covenant::AccumulatorRecord::exit`]), so its salt is
/// the one the batch's root commits to; its owner's release is checked as
/// the program checks it; and the transaction must leave the rest under the
/// state that follows the release of exactly these slots, so the signature
/// frees no slot that is not named. The caller records a release under each
/// salt before it signs ([`SpendRecord::admit_releases`]).
pub fn check_accumulator_release(chain: arca_covenant::Chain, state: &arca_covenant::AccumulatorPolicy, tx: &elements::Transaction,
	prevouts: &[elements::TxOut], input: usize, slots: &[WireReleasedSlot]) -> Result<Vec<ReleasedCoin>, String>
{
	use arca_covenant::accumulator::{release_digest, Released};
	let spent = prevouts.get(input).and_then(ExplicitOutput::from_txout).filter(|o| o.script_pubkey == state.script_pubkey())
		.ok_or_else(|| format!("input {} spends no explicit output of the accumulator batch of root {} in that state under this signer's key",
			input, hex(&state.root)))?;
	let mut released = Vec::with_capacity(slots.len());
	let mut out = Vec::with_capacity(slots.len());
	for s in slots {
		let record = arca_covenant::AccumulatorRecord::from_bytes(&unhex(&s.record)?).map_err(|e| format!("a slot's record: {}", e))?;
		if record.chain != chain || record.operator() != state.operator {
			return Err(format!("slot {}'s record is of another chain or another operator", record.slot));
		}
		let exit = record.exit().map_err(|e| format!("slot {}'s record: {}", record.slot, e))?;
		let connector: AssetId = s.connector.parse().map_err(|e| format!("connector: {}", e))?;
		let signature = Signature::from_slice(&unhex(&s.signature)?).map_err(|e| format!("a release's signature: {}", e))?;
		if !prevouts.iter().any(|p| p.asset.explicit() == Some(connector)) {
			return Err(format!("slot {}'s release names the connector asset {}, which no input of the release holds", record.slot, connector));
		}
		out.push(ReleasedCoin {
			owner: record.owner.serialize(), salt: record.salt(), connector: connector.into_inner().to_byte_array(),
			digest: release_digest(&chain, &state.root, &exit.record.record(exit.slot), connector),
		});
		released.push(Released { exit, connector, signature });
	}
	// In the batch, each bit clear, each release its owner's.
	let weight = state.check_release_slots(&chain, &released).map_err(|e| e.to_string())?;
	let rest = spent.value.checked_sub(weight)
		.ok_or_else(|| format!("the slots weigh {}, more than the {} the batch holds", weight, spent.value))?;
	// What is left stays under the state after exactly these slots: the
	// program takes no other set with this signature.
	if rest > 0 {
		let next: Vec<u16> = released.iter().map(|r| r.exit.slot).collect();
		let after = state.after_all(&next).script_pubkey();
		let kept = tx.output.get(2 * input + 1).filter(|o| o.nonce.is_null()).and_then(ExplicitOutput::from_txout)
			.is_some_and(|o| o.asset == spent.asset && o.value == rest && o.script_pubkey == after);
		if !kept {
			return Err(format!("output {} is not the batch's rest of {} under the state after the slots named: the release would \
				free other slots than those it records", 2 * input + 1, rest));
		}
	}
	Ok(out)
}

/// Why the signer will not sign a spend: `Ok` when `leaf` names `operator`
/// with `OP_CHECKSIG` or `OP_CHECKSIGVERIFY`, the input exists, every input's
/// spent output is given, the input spends a taproot output, and any
/// `htlc-3` operator P2WPKH-landing path lands into an explicit P2WPKH output
/// at its own index.
pub fn check_spend(operator: &XOnlyPublicKey, tx: &elements::Transaction, prevouts: &[elements::TxOut], input: usize, leaf: &Script)
	-> Result<(), String>
{
	use elements::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGVERIFY};
	use elements::script::Instruction;
	if prevouts.len() != tx.input.len() {
		return Err(format!("{} spent outputs for {} inputs", prevouts.len(), tx.input.len()));
	}
	let spent = prevouts.get(input).ok_or_else(|| format!("input {} of {}", input, tx.input.len()))?;
	if !spent.script_pubkey.is_v1_p2tr() {
		return Err(format!("input {} spends no taproot output", input));
	}
	let key = operator.serialize();
	let ins: Vec<Instruction> = leaf.instructions().collect::<Result<_, _>>().map_err(|e| format!("the leaf does not parse: {}", e))?;
	let names_key = ins.windows(2).any(|w| matches!((&w[0], &w[1]),
		(Instruction::PushBytes(k), Instruction::Op(op)) if *k == key && (*op == OP_CHECKSIG || *op == OP_CHECKSIGVERIFY)));
	if !names_key {
		return Err("the leaf is not one of the operator's paths: it names no S with OP_CHECKSIG or OP_CHECKSIGVERIFY".into());
	}
	if arca_covenant::has_p2wpkh_landing_check(leaf) {
		let lands_p2wpkh = tx.output.get(input).is_some_and(|o| {
			o.nonce.is_null() && o.asset.is_explicit() && o.value.is_explicit() && arca_covenant::is_p2wpkh(&o.script_pubkey)
		});
		if !lands_p2wpkh {
			return Err(format!("input {} spends an htlc-3 P2WPKH-landing path, and output {} is not an explicit P2WPKH output",
				input, input));
		}
	}
	Ok(())
}

/// An entry of the record, by its number and running hash; with `S`'s
/// signature over it ([`record_head_digest`]) when the signer hands it out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireEntryRef {
	pub entry: u64,
	pub hash: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signature: Option<String>,
}

/// The running hash the record holds at an entry: `None` past its end, or for
/// an entry a compaction kept no hash of; with `S`'s signature over it as a
/// head ([`record_head_digest`]) when there is one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireEntryHash {
	pub entry: u64,
	pub hash: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signature: Option<String>,
}

/// What a stopped signer shows of why it stopped: the head it was handed
/// that its record does not hold, with `S`'s signature as it was handed
/// over, and the head its record holds at that entry, signed, when it holds
/// one there (another hash). When it holds none there (the head lies past
/// the record's end), the record's end signed with the asker's nonce shows
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireStopProof {
	pub head: WireEntryRef,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub held: Option<WireEntryRef>,
}

/// The most heads one `witness` request names.
pub const MAX_WITNESS: usize = 32;

/// The most heads without `S`'s valid signature one `witness` request
/// names: each is looked up all the same (a wallet may hold one from before
/// heads were signed), and none can prove anything.
pub const MAX_UNSIGNED_WITNESS: usize = 4;

/// An entry of the record, whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireEntry {
	pub entry: u64,
	pub kind: String,
	pub owner: String,
	pub salt: String,
	pub digest: String,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub connector: Option<String>,
	pub hash: String,
}

/// The most entries one `entries` request returns.
pub const MAX_ENTRIES: u32 = 1000;

/// The signer's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Response {
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub pubkey: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub signature: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub error: Option<String>,
	/// `already_signed` when the record holds another message for the leaf;
	/// `record_behind` or `record_differs` when the database knows a later
	/// entry, or another; `declined` when it refuses what the request asks
	/// ([`DECLINED`]).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub code: Option<String>,
	/// The entry a rebindable signature was recorded as, or the record's
	/// latest.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub entry: Option<WireEntryRef>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub entries: Option<Vec<WireEntry>>,
	/// The running hash at each entry a `witness` request named, in order.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub hashes: Option<Vec<WireEntryHash>>,
	/// Why the signer signs nothing the record governs: a proven rollback.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub stopped: Option<String>,
	/// The record's latest entry, signed with the nonce a witness carried
	/// ([`record_end_digest`]).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub end: Option<WireEntryRef>,
	/// The proof a stopped signer stopped on.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub proof: Option<WireStopProof>,
	/// The keepers' acknowledgements of `entry`, the head handed out: each
	/// keeper's signature over it ([`crate::keeper::ack_digest`]).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub acks: Option<Vec<crate::keeper::WireAck>>,
	/// The keepers the signer hands every head to, and how many must hold
	/// one before it is answered (`pubkey`'s answer).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub keepers: Option<WireKeepers>,
	/// A mint's witness for the limiter's coin (`reissue`'s answer), each
	/// item hex.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub witness: Option<Vec<String>>,
	/// What the record is (`record`'s answer).
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub record: Option<WireRecord>,
}

/// What a signer's record is: its format, how many salts it keeps whose
/// entries a compaction dropped (each refused any message), and whether it
/// is a compaction by an older signer, which dropped entries without
/// keeping their salts: a salt it dropped would be signed again, so a bond
/// is not posted over it until it is compacted again
/// ([`SpendRecord::salts_lost`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WireRecord {
	pub format: u32,
	pub dropped_salts: u64,
	pub salts_lost: bool,
}

/// The keepers a signer hands every head to before it answers an entry
/// ([`crate::keeper`]): their keys, and how many must acknowledge a head.
/// None and 0 for a signer with no keeper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WireKeepers {
	pub keys: Vec<String>,
	pub required: u32,
}

/// The refusal code of a message the one-spend record does not admit.
pub const ALREADY_SIGNED: &str = "already_signed";

/// The refusal code of a request the signer refuses for what it asks: a
/// message it does not sign as the request builds it, whatever its record or
/// its keepers hold, so it refuses the same request again however often it is
/// asked. A refusal without a code is the signer's own failure (its record
/// not read or written), which the same request may get past later.
pub const DECLINED: &str = "declined";

/// What an entry of the record is: a rebindable message the signer signed,
/// or a coin it let go back to the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Signed {
	/// Into anything but a forfeit output: one per salt.
	Spend,
	/// Into a forfeit output for the round whose connector asset is this.
	Forfeit([u8; 32]),
	/// No rebindable message: the coin's holder released its place in its
	/// batch for the round whose connector asset is this, and the signer
	/// signed the reclaim, or the release of slots, that takes the place
	/// back. The entry's digest is the release its holder signed.
	Release([u8; 32]),
}

impl Signed {
	/// The kind's word in a line of the record and on the wire.
	pub fn name(&self) -> &'static str {
		match self {
			Signed::Spend => "spend",
			Signed::Forfeit(_) => "forfeit",
			Signed::Release(_) => "release",
		}
	}

	/// The kind in a sentence: `the spend`, `the forfeit`, `the release`.
	pub fn the(&self) -> &'static str {
		match self {
			Signed::Spend => "the spend",
			Signed::Forfeit(_) => "the forfeit",
			Signed::Release(_) => "the release",
		}
	}

	/// The connector asset of the round a forfeit or a release names.
	pub fn connector(&self) -> Option<[u8; 32]> {
		match self {
			Signed::Spend => None,
			Signed::Forfeit(m) | Signed::Release(m) => Some(*m),
		}
	}
}

/// A coin a reclaim or a release of slots takes back, as the signer records
/// it before it signs: the key that released it, the coin's salt, the
/// connector asset `M` of the round its release names, and the release the
/// key signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReleasedCoin {
	pub owner: [u8; 32],
	pub salt: [u8; 32],
	pub connector: [u8; 32],
	pub digest: [u8; 32],
}

/// A leaf, as each entry of the record names it: its owner's key and its salt.
pub type LeafKey = ([u8; 32], [u8; 32]);

/// The first word of a record's first line.
pub const RECORD_MAGIC: &str = "arca-signer-record";
/// The record's first format, which names no keepers: a record of it is a
/// record without keepers. Read, never written.
pub const RECORD_VERSION: u32 = 1;
/// The record's format: its first line names its keepers
/// ([`RecordKeepers`]), and a compacted record's first line goes on as
/// [`RECORD_VERSION_HASHES`]'s.
pub const RECORD_VERSION_KEEPERS: u32 = 4;

/// The keepers a record names in its first line, fixed when it is made: each
/// keeper's own key and how many of them must hold a head before the signer
/// answers an entry. No keys and 0 for a record without keepers, which never
/// gains any.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecordKeepers {
	pub keys: Vec<XOnlyPublicKey>,
	pub required: usize,
}

impl RecordKeepers {
	/// The keepers `keys`, `required` of them to hold every head: at least
	/// one keeper, no key twice, from 1 to all of them required.
	pub fn new(keys: Vec<XOnlyPublicKey>, required: usize) -> Result<RecordKeepers, String> {
		if keys.is_empty() {
			return Err("a record with keepers names at least one".into());
		}
		if keys.iter().enumerate().any(|(i, k)| keys[..i].contains(k)) {
			return Err("a keeper's key named twice".into());
		}
		if required == 0 || required > keys.len() {
			return Err(format!("{} keepers required: from 1 to the {} keepers named", required, keys.len()));
		}
		Ok(RecordKeepers { keys, required })
	}

	/// Whether the record has no keepers.
	pub fn is_none(&self) -> bool {
		self.keys.is_empty()
	}

	/// The field of the record's first line that names them:
	/// `keepers=none`, or `keepers=<required>:<key>,<key>,…`.
	pub fn field(&self) -> String {
		if self.keys.is_empty() {
			return "keepers=none".into();
		}
		format!("keepers={}:{}", self.required, self.keys.iter().map(|k| hex(&k.serialize())).collect::<Vec<_>>().join(","))
	}

	/// Reads [`Self::field`] back.
	pub fn from_field(field: &str) -> Result<RecordKeepers, String> {
		let v = field.strip_prefix("keepers=").ok_or_else(|| format!("{:?} does not name the record's keepers", field))?;
		if v == "none" {
			return Ok(RecordKeepers::default());
		}
		let (required, keys) = v.split_once(':').ok_or_else(|| format!("keepers {:?}: <required>:<key>,…", v))?;
		let required: usize = required.parse().map_err(|_| format!("keepers {:?}: the number required", v))?;
		let keys = keys.split(',').map(|k| unhex32(k).and_then(|b| XOnlyPublicKey::from_slice(&b).map_err(|e| format!("{}: {}", k, e))))
			.collect::<Result<Vec<_>, _>>().map_err(|e| format!("keepers: a key {}", e))?;
		RecordKeepers::new(keys, required)
	}

	/// For people: `none`, or `<required> of <key>, <key>, …`.
	pub fn describe(&self) -> String {
		if self.keys.is_empty() {
			return "none".into();
		}
		format!("{} of {}", self.required, self.keys.iter().map(|k| hex(&k.serialize())).collect::<Vec<_>>().join(", "))
	}
}
/// The tag of the record's running hash.
pub const RECORD_TAG: &[u8] = b"Arca/signer-record";
/// The refusal code when the database knows a later entry than the record
/// holds: the record has been cut back or replaced by an older copy.
pub const RECORD_BEHIND: &str = "record_behind";
/// The refusal code when the database knows an entry the record holds
/// otherwise: another record, or one two signers wrote.
pub const RECORD_DIFFERS: &str = "record_differs";
/// The refusal code of a signer stopped by a proven rollback of its record.
pub const STOPPED: &str = "stopped";
/// The tag of a signed head of the record.
pub const RECORD_HEAD_TAG: &[u8] = b"Arca/record-head";

/// What `S` signs to hand out entry `entry` of its record, whose running
/// hash is `hash`, on the chain of `genesis`:
/// `SHA256(T ‖ T ‖ genesis ‖ entry ‖ hash)`, `T = SHA256("Arca/record-head")`,
/// the genesis hash in internal byte order, the entry eight bytes
/// little-endian. The tag keeps it apart from every other message `S` signs.
pub fn record_head_digest(genesis: &elements::BlockHash, entry: u64, hash: &[u8; 32]) -> [u8; 32] {
	let tag = sha256::Hash::hash(RECORD_HEAD_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(&arca_covenant::Chain::new(*genesis).genesis_bytes());
	e.input(&entry.to_le_bytes());
	e.input(hash);
	sha256::Hash::from_engine(e).to_byte_array()
}

/// The tag of the record's end signed together with a witness's nonce.
pub const RECORD_END_TAG: &[u8] = b"Arca/record-end";

/// What `S` signs to answer a witness that carried `nonce`: its record ends
/// at entry `entry`, whose running hash is `hash`, on the chain of
/// `genesis`: `SHA256(T ‖ T ‖ genesis ‖ entry ‖ hash ‖ nonce)`,
/// `T = SHA256("Arca/record-end")`, the genesis hash in internal byte order,
/// the entry eight bytes little-endian. The nonce is the asker's, fresh for
/// each call, so the answer cannot be an older end replayed: a record that
/// ends, after a wallet was handed a head, before that head's entry has been
/// rolled back.
pub fn record_end_digest(genesis: &elements::BlockHash, entry: u64, hash: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
	let tag = sha256::Hash::hash(RECORD_END_TAG);
	let mut e = sha256::Hash::engine();
	e.input(tag.as_byte_array());
	e.input(tag.as_byte_array());
	e.input(&arca_covenant::Chain::new(*genesis).genesis_bytes());
	e.input(&entry.to_le_bytes());
	e.input(hash);
	e.input(nonce);
	sha256::Hash::from_engine(e).to_byte_array()
}

/// Where the proof of a rollback is kept beside the record at `record`.
pub fn stopped_path(record: &Path) -> PathBuf {
	let mut p = record.as_os_str().to_owned();
	p.push(".stopped");
	PathBuf::from(p)
}

/// Where the signer notes, beside the record at `record`, that a head of the
/// record has been acknowledged by as many keepers as it requires: from
/// then on a keeper that holds no head has lost its heads file, and is no
/// answer ([`mark_acknowledged`]).
pub fn acknowledged_path(record: &Path) -> PathBuf {
	let mut p = record.as_os_str().to_owned();
	p.push(".acknowledged");
	PathBuf::from(p)
}

fn sync_parent_dir(path: &Path) -> Result<(), String> {
	let dir = match path.parent() {
		Some(d) if !d.as_os_str().is_empty() => d,
		_ => Path::new("."),
	};
	std::fs::File::open(dir)
		.and_then(|d| d.sync_all())
		.map_err(|e| format!("{}: {}", dir.display(), e))
}

/// Notes beside the record at `record` that its head `entry`, `hash` has
/// been acknowledged by as many keepers as it requires, once: the file is
/// made and synced, with its directory, the first time, and left as it is
/// after. The record's keepers held nothing before the first such head; from
/// then on a keeper that holds none has lost its heads file.
pub fn mark_acknowledged(record: &Path, entry: u64, hash: &[u8; 32]) -> Result<(), String> {
	use std::io::Write;
	use std::os::unix::fs::OpenOptionsExt;
	let path = acknowledged_path(record);
	let fail = |e: std::io::Error| format!("{}: {}", path.display(), e);
	let mut f = match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
		Ok(f) => f,
		Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
		Err(e) => return Err(fail(e)),
	};
	f.write_all(format!("entry {} {}: the first head of the record its keepers acknowledged; a keeper that holds no head from \
		now on has lost its heads file\n", entry, hex(hash)).as_bytes()).and_then(|_| f.sync_all()).map_err(fail)?;
	sync_parent_dir(&path)?;
	Ok(())
}

/// Where the signer keeps, beside the record at `record`, what it has seen
/// each of the record's keepers hold: the highest entry each named or
/// acknowledged, and whether it is a lost keeper, and why
/// ([`write_keepers_seen`]). It is read at every start, so a keeper that
/// answers below what it held, after a restart of the signer, is a lost
/// keeper, as it is within one run, and a lost keeper stays one.
pub fn keepers_seen_path(record: &Path) -> PathBuf {
	let mut p = record.as_os_str().to_owned();
	p.push(".keepers-seen");
	PathBuf::from(p)
}

/// The first line of [`keepers_seen_path`]'s file.
const KEEPERS_SEEN_MAGIC: &str = "arca-keepers-seen 1";

/// What the signer has seen one keeper hold: the highest entry it named or
/// acknowledged, and why it is a lost keeper, once it is one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeeperSeen {
	pub held: Option<u64>,
	pub lost: Option<String>,
}

/// What the signer has seen each keeper hold, by the keeper's key, as kept
/// beside the record at `record`: empty when nothing is kept there yet. A
/// file that does not read is an error, never taken for empty.
pub fn read_keepers_seen(record: &Path) -> Result<std::collections::BTreeMap<[u8; 32], KeeperSeen>, String> {
	let path = keepers_seen_path(record);
	let text = match std::fs::read_to_string(&path) {
		Ok(t) => t,
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
		Err(e) => return Err(format!("{}: {}", path.display(), e)),
	};
	let bad = |l: &str| format!("{}: not a line of what the signer saw its keepers hold: {:?}", path.display(), l);
	let mut lines = text.lines();
	if lines.next() != Some(KEEPERS_SEEN_MAGIC) {
		return Err(format!("{}: it does not start with {:?}", path.display(), KEEPERS_SEEN_MAGIC));
	}
	let mut out = std::collections::BTreeMap::new();
	for l in lines.filter(|l| !l.is_empty()) {
		let mut f = l.splitn(3, ' ');
		let (Some(key), Some(held)) = (f.next(), f.next()) else { return Err(bad(l)) };
		let key = unhex32(key).map_err(|_| bad(l))?;
		let held = match held {
			"none" => None,
			n => Some(n.parse::<u64>().map_err(|_| bad(l))?),
		};
		let lost = match f.next() {
			None => None,
			Some(rest) => Some(rest.strip_prefix("lost ").ok_or_else(|| bad(l))?.to_string()),
		};
		out.insert(key, KeeperSeen { held, lost });
	}
	Ok(out)
}

/// Writes what the signer has seen each keeper hold beside the record at
/// `record`, whole or not at all: to a new file, synced, then renamed over
/// the old one, with the directory synced. The signer writes it before it
/// releases anything that taught it more, and releases nothing it cannot
/// write it for.
pub fn write_keepers_seen(record: &Path, seen: &[([u8; 32], KeeperSeen)]) -> Result<(), String> {
	use std::io::Write;
	use std::os::unix::fs::OpenOptionsExt;
	let path = keepers_seen_path(record);
	let mut tmp = path.as_os_str().to_owned();
	tmp.push(".new");
	let tmp = PathBuf::from(tmp);
	let fail = |p: &Path, e: std::io::Error| format!("{}: {}", p.display(), e);
	let mut text = format!("{}\n", KEEPERS_SEEN_MAGIC);
	for (key, s) in seen {
		text.push_str(&format!("{} {}", hex(key), s.held.map(|n| n.to_string()).unwrap_or_else(|| "none".into())));
		if let Some(why) = &s.lost {
			text.push_str(&format!(" lost {}", why.replace('\n', " ")));
		}
		text.push('\n');
	}
	let _ = std::fs::remove_file(&tmp);
	let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|e| fail(&tmp, e))?;
	f.write_all(text.as_bytes()).and_then(|_| f.sync_all()).map_err(|e| fail(&tmp, e))?;
	drop(f);
	std::fs::rename(&tmp, &path).map_err(|e| fail(&path, e))?;
	sync_parent_dir(&path)?;
	Ok(())
}

/// Where the signer keeps, beside the record at `record`, the highest state
/// it signed of each `channel-1` coin: after a first line naming the format,
/// one line a state signed, `<salt> <number> <digest>`
/// ([`SpendRecord::admit_channel_state`]).
pub fn channel_states_path(record: &Path) -> PathBuf {
	let mut p = record.as_os_str().to_owned();
	p.push(".channel-states");
	PathBuf::from(p)
}

/// The first line of [`channel_states_path`]'s file.
const CHANNEL_STATES_MAGIC: &str = "arca-channel-states 1";

/// The states of `channel-1` coins the signer signed, as it keeps them
/// beside its record ([`channel_states_path`]): after a first line naming
/// the format, one line a state signed, `<salt> <number> <digest>` (the
/// coin's salt, the state's number and its message's digest), appended and
/// synced before the signature is returned. Under a salt each line's number
/// is above the one before it, so the last is the channel's highest. The
/// file is made with the first state signed, whole or not at all, and a
/// record that has none has signed none since the signer kept it. It is read
/// when the record is opened, under the record's lock: a last line cut short
/// by a crash was never answered, and is removed; any other line that does
/// not read, or a number that does not rise, stops the signer from starting.
/// A compaction carries over the highest state of each channel alone
/// ([`SpendRecord::compact`]).
///
/// It is no part of the record's running hash and no keeper holds it: it
/// stands against a database restored from an older copy, as the record
/// does, and, unlike the record, not against a restore of the signer's own
/// disk.
struct ChannelStates {
	path: PathBuf,
	/// `None` until the first state is signed.
	file: Option<std::fs::File>,
	/// The file's length, every line in it whole.
	size: u64,
	/// The highest state signed under each salt: its number and its digest.
	latest: std::collections::HashMap<[u8; 32], (u64, [u8; 32])>,
}

impl ChannelStates {
	/// Reads the states kept beside the record at `record`: none where there
	/// is no file. Returns them, and a note when a last line cut short was
	/// removed.
	fn open(record: &Path) -> Result<(ChannelStates, Option<String>), String> {
		use std::io::BufRead;
		let path = channel_states_path(record);
		let fail = |e: std::io::Error| format!("{}: {}", path.display(), e);
		let file = match std::fs::OpenOptions::new().read(true).append(true).open(&path) {
			Ok(f) => f,
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
				return Ok((ChannelStates { path, file: None, size: 0, latest: Default::default() }, None));
			},
			Err(e) => return Err(fail(e)),
		};
		let mut reader = std::io::BufReader::new(file.try_clone().map_err(fail)?);
		let mut line: Vec<u8> = Vec::with_capacity(160);
		let mut latest: std::collections::HashMap<[u8; 32], (u64, [u8; 32])> = Default::default();
		let (mut at, mut k, mut repaired) = (0u64, 0u64, None);
		loop {
			line.clear();
			let got = reader.read_until(b'\n', &mut line).map_err(fail)?;
			if got == 0 {
				break;
			}
			k += 1;
			let text = String::from_utf8_lossy(&line[..got]).trim_end_matches('\n').to_string();
			let bad = |what: &str| format!("{} line {}: {}: {:?}", path.display(), k, what, text.chars().take(200).collect::<String>());
			if !line.ends_with(b"\n") {
				if k == 1 {
					return Err(bad("the first line is cut short"));
				}
				repaired = Some(format!("the last line of {} was cut short, by a write that failed or a crash, and its state was never \
					signed: removed ({} bytes)", path.display(), got));
				file.set_len(at).and_then(|_| file.sync_all()).map_err(fail)?;
				break;
			}
			at += got as u64;
			if k == 1 {
				if text != CHANNEL_STATES_MAGIC {
					return Err(bad(&format!("it does not start with {:?}", CHANNEL_STATES_MAGIC)));
				}
				continue;
			}
			let f: Vec<&str> = text.split(' ').collect();
			let (salt, number, digest) = match f.as_slice() {
				[s, n, d] if is_hex32(s.as_bytes()) && is_hex32(d.as_bytes()) && !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()) => {
					(unhex32(s)?, n.parse::<u64>().map_err(|_| bad("a state's number"))?, unhex32(d)?)
				},
				_ => return Err(bad("not a line of the states the signer signed")),
			};
			if latest.get(&salt).is_some_and(|(last, _)| number <= *last) {
				return Err(bad("a state not above the one signed before it under its salt: the file has been changed"));
			}
			latest.insert(salt, (number, digest));
		}
		if k == 0 {
			return Err(format!("{}: it does not start with {:?}", path.display(), CHANNEL_STATES_MAGIC));
		}
		// Ensure every intact line read from page cache is durable on disk
		// before an idempotent replay can acknowledge it without another write.
		file.sync_all().map_err(fail)?;
		Ok((ChannelStates { path, file: Some(file), size: at, latest }, repaired))
	}

	/// Makes the file at `path` ([`channel_states_path`]), holding `states`,
	/// the highest state signed under each salt, whole or not at all: written
	/// to a new file, synced, then renamed into place, with the directory
	/// synced. It never replaces one already there. Returns it open, and its
	/// length.
	fn create(path: &Path, states: &std::collections::BTreeMap<[u8; 32], (u64, [u8; 32])>) -> Result<(std::fs::File, u64), String> {
		use std::io::Write;
		use std::os::unix::fs::OpenOptionsExt;
		if path.exists() {
			return Err(format!("{}: the states the signer signed are kept there already; the file is never replaced", path.display()));
		}
		let mut tmp = path.as_os_str().to_owned();
		tmp.push(".new");
		let tmp = PathBuf::from(tmp);
		let fail = |p: &Path, e: std::io::Error| format!("{}: {}", p.display(), e);
		let mut text = format!("{}\n", CHANNEL_STATES_MAGIC);
		for (salt, (number, digest)) in states {
			text.push_str(&Self::line(salt, *number, digest));
		}
		let _ = std::fs::remove_file(&tmp);
		let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|e| fail(&tmp, e))?;
		f.write_all(text.as_bytes()).and_then(|_| f.sync_all()).map_err(|e| fail(&tmp, e))?;
		drop(f);
		std::fs::rename(&tmp, path).map_err(|e| fail(path, e))?;
		sync_parent_dir(path)?;
		let file = std::fs::OpenOptions::new().read(true).append(true).open(path).map_err(|e| fail(path, e))?;
		Ok((file, text.len() as u64))
	}

	fn line(salt: &[u8; 32], number: u64, digest: &[u8; 32]) -> String {
		format!("{} {} {}\n", hex(salt), number, hex(digest))
	}
}

/// The head a proof of a rollback kept beside the record names, from its
/// `head <entry> <hash> <signature>` line.
fn stop_head_of(text: &str) -> Option<WireEntryRef> {
	let l = text.lines().find(|l| l.starts_with("head "))?;
	let f: Vec<&str> = l.split(' ').collect();
	match f.as_slice() {
		["head", n, h, sig] => Some(WireEntryRef {
			entry: n.parse().ok()?, hash: h.to_string(), signature: (!sig.is_empty()).then(|| sig.to_string()),
		}),
		_ => None,
	}
}

/// `SHA256("Arca/signer-record" ‖ prev ‖ text)`: the running hash after a
/// line of the record whose text, before its own hash, is `text`; `prev` is
/// the hash before it, all zeros before the first line.
pub fn chain_hash(prev: &[u8; 32], text: &str) -> [u8; 32] {
	let mut b = RECORD_TAG.to_vec();
	b.extend(prev);
	b.extend(text.as_bytes());
	arca_covenant::script::sha256(&b)
}

/// The header of a record of the first format ([`RECORD_VERSION`]), without
/// keepers, kept for `operator` on the chain of `genesis`.
pub fn record_header(operator: &XOnlyPublicKey, genesis: &elements::BlockHash) -> String {
	format!("{} {} {} {}", RECORD_MAGIC, RECORD_VERSION, hex(&operator.serialize()), genesis)
}

/// The header of a record kept for `operator` on the chain of `genesis`,
/// naming its keepers: `arca-signer-record 4 <S> <genesis> keepers=…`. It is
/// the first line the running hash goes over, so every head the signer
/// signs commits to the keepers.
pub fn kept_record_header(operator: &XOnlyPublicKey, genesis: &elements::BlockHash, keepers: &RecordKeepers) -> String {
	format!("{} {} {} {} {}", RECORD_MAGIC, RECORD_VERSION_KEEPERS, hex(&operator.serialize()), genesis, keepers.field())
}

/// One message in the record: its number (from 1), what it is, the leaf it
/// is for, its digest, and the running hash after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
	pub n: u64,
	pub kind: Signed,
	pub owner: [u8; 32],
	pub salt: [u8; 32],
	pub digest: [u8; 32],
	pub hash: [u8; 32],
}

impl Entry {
	/// The line's text before its hash.
	fn text(&self) -> String {
		match self.kind {
			Signed::Spend => format!("{} spend {} {} {}", self.n, hex(&self.owner), hex(&self.salt), hex(&self.digest)),
			Signed::Forfeit(m) | Signed::Release(m) => format!("{} {} {} {} {} {}", self.n, self.kind.name(), hex(&self.owner),
				hex(&self.salt), hex(&self.digest), hex(&m)),
		}
	}

	pub fn to_wire(&self) -> WireEntry {
		WireEntry {
			entry: self.n,
			kind: self.kind.name().into(),
			owner: hex(&self.owner), salt: hex(&self.salt), digest: hex(&self.digest),
			connector: self.kind.connector().map(|m| hex(&m)),
			hash: hex(&self.hash),
		}
	}

	pub fn from_wire(w: &WireEntry) -> Result<Entry, String> {
		Ok(Entry {
			n: w.entry,
			kind: match (w.kind.as_str(), &w.connector) {
				("spend", None) => Signed::Spend,
				("forfeit", Some(m)) => Signed::Forfeit(unhex32(m)?),
				("release", Some(m)) => Signed::Release(unhex32(m)?),
				_ => return Err(format!("an entry of kind {:?}", w.kind)),
			},
			owner: unhex32(&w.owner)?, salt: unhex32(&w.salt)?, digest: unhex32(&w.digest)?, hash: unhex32(&w.hash)?,
		})
	}
}

/// The format of a record compacted from another without the running hash
/// of each entry it dropped: its first line also names the record it was
/// compacted from, by that record's latest entry and running hash, and how
/// many of its entries it carries over, with a hash over their lines. Read,
/// never written.
pub const RECORD_VERSION_COMPACTED: u32 = 2;
/// The format of a record compacted from another
/// ([`SpendRecord::compact`]): as [`RECORD_VERSION_COMPACTED`], with a hash
/// line `<n> <hash>` in place of every entry it dropped, so the record
/// answers the running hash at every entry for its whole life.
pub const RECORD_VERSION_HASHES: u32 = 3;
/// The format of a record compacted from another
/// ([`SpendRecord::compact`]), the one a compaction writes: as a compacted
/// record of [`RECORD_VERSION_KEEPERS`], with every salt whose entries a
/// compaction dropped kept, sorted, in a line `dropped <salt>` each before
/// the carried lines, so the signer refuses any message under one for the
/// record's whole life. A compacted record of format 2, 3 or 4 kept none.
pub const RECORD_VERSION_SALTS: u32 = 5;
/// The first word of a kept salt's line in a record of
/// [`RECORD_VERSION_SALTS`].
const DROPPED: &str = "dropped";
/// The tag of the hash over a compacted record's carried lines.
pub const RECORD_CARRIED_TAG: &[u8] = b"Arca/signer-record-carried";

/// How many lines apart the record remembers where a line starts, to read
/// entries and running hashes back from the file: a lookup reads at most
/// this many lines.
const MARK_EVERY: u64 = 64;
/// How many of the latest entries' running hashes the record keeps at hand:
/// the entry the database knows, which every request names, is nearly always
/// one of them.
const RECENT: usize = 4096;

/// One entry as the record keeps it at hand: the first eight bytes of its
/// salt, and where its line starts in the file. Everything else is read back
/// from the line when a request needs it: the entries under a salt are few,
/// so a lookup reads one or two lines, and keeping only this lets a record of
/// millions of entries open in a few tens of megabytes. Two salts sharing
/// their first eight bytes (salts are hashes) only make a lookup read one
/// more line, which its full salt then sets apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Kept {
	salt: u64,
	at: u64,
}

fn salt_key(salt: &[u8; 32]) -> u64 {
	u64::from_le_bytes(salt[..8].try_into().expect("8 bytes"))
}

/// Whether `b` is 64 lower-case hex digits.
fn is_hex32(b: &[u8]) -> bool {
	b.len() == 64 && b.iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// One entry line, checked as the record is opened without decoding more
/// than it needs: its fields, its number and salt, and its running hash,
/// which must follow `prev` over the line's text as written. Returns the
/// entry's number, salt and running hash.
fn check_line(line: &[u8], prev: Option<&[u8; 32]>) -> Result<(u64, [u8; 32], [u8; 32]), String> {
	let f: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
	let ok = match f.as_slice() {
		[n, kind, rest @ ..] => {
			n.iter().all(u8::is_ascii_digit) && !n.is_empty()
				&& ((*kind == b"spend" && rest.len() == 4) || ((*kind == b"forfeit" || *kind == b"release") && rest.len() == 5))
				&& rest.iter().all(|x| is_hex32(x))
		},
		_ => false,
	};
	if !ok {
		return Err("not a record line".into());
	}
	let n: u64 = std::str::from_utf8(f[0]).ok().and_then(|n| n.parse().ok()).ok_or("not a record line")?;
	let salt = unhex32(std::str::from_utf8(f[3]).expect("hex"))?;
	let hash = unhex32(std::str::from_utf8(f[f.len() - 1]).expect("hex"))?;
	if let Some(prev) = prev {
		let text = &line[..line.len() - 65];
		let mut e = sha256::Hash::engine();
		e.input(RECORD_TAG);
		e.input(prev);
		e.input(text);
		if sha256::Hash::from_engine(e).to_byte_array() != hash {
			return Err("its running hash does not follow from the lines before it: the record has been changed".into());
		}
	}
	Ok((n, salt, hash))
}

/// One entry line, its running hash included.
fn parse_entry(line: &str) -> Result<Entry, String> {
	let f: Vec<&str> = line.split(' ').collect();
	let n: u64 = f.first().and_then(|n| n.parse().ok()).ok_or("not a record line")?;
	let (kind, owner, salt, digest, hash) = match f.as_slice() {
		[_, "spend", o, s, d, h] => (Signed::Spend, *o, *s, *d, *h),
		[_, "forfeit", o, s, d, m, h] => (Signed::Forfeit(unhex32(m)?), *o, *s, *d, *h),
		[_, "release", o, s, d, m, h] => (Signed::Release(unhex32(m)?), *o, *s, *d, *h),
		_ => return Err("not a record line".into()),
	};
	Ok(Entry { n, kind, owner: unhex32(owner)?, salt: unhex32(salt)?, digest: unhex32(digest)?, hash: unhex32(hash)? })
}

/// A hash line of a compacted record, `<n> <hash>`: the running hash of an
/// entry the compaction dropped.
fn check_hash_line(line: &[u8]) -> Option<(u64, [u8; 32])> {
	let f: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
	match f.as_slice() {
		[n, h] if !n.is_empty() && n.iter().all(u8::is_ascii_digit) && is_hex32(h) => {
			let n: u64 = std::str::from_utf8(n).ok()?.parse().ok()?;
			Some((n, unhex32(std::str::from_utf8(h).ok()?).ok()?))
		},
		_ => None,
	}
}

/// One line of the record after its header: an entry, or the running hash of
/// an entry a compaction dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Line {
	Entry(Entry),
	Hash(u64, [u8; 32]),
}

impl Line {
	fn n(&self) -> u64 {
		match self {
			Line::Entry(e) => e.n,
			Line::Hash(n, _) => *n,
		}
	}

	fn hash(&self) -> [u8; 32] {
		match self {
			Line::Entry(e) => e.hash,
			Line::Hash(_, h) => *h,
		}
	}
}

fn parse_line(text: &str) -> Result<Line, String> {
	match check_hash_line(text.as_bytes()) {
		Some((n, h)) => Ok(Line::Hash(n, h)),
		None => parse_entry(text).map(Line::Entry),
	}
}

/// Reads the line that starts at `at` in `file`, without its newline.
fn line_at(file: &std::fs::File, at: u64) -> Result<String, String> {
	use std::os::unix::fs::FileExt;
	let mut buf = vec![0u8; 512];
	let mut got = 0;
	loop {
		let n = file.read_at(&mut buf[got..], at + got as u64).map_err(|e| e.to_string())?;
		if n == 0 {
			return Err(format!("no whole line at offset {}", at));
		}
		got += n;
		if let Some(end) = buf[..got].iter().position(|b| *b == b'\n') {
			return String::from_utf8(buf[..end].to_vec()).map_err(|e| e.to_string());
		}
		if got == buf.len() {
			buf.resize(buf.len() * 2, 0);
		}
	}
}

/// The signer's append-only record of every rebindable message it signed:
/// see the [module documentation](self).
///
/// The first line names the format, the operator key, the chain and the
/// record's keepers ([`RecordKeepers`]):
/// `arca-signer-record 4 <S> <genesis> keepers=<required>:<key>,…`, or
/// `keepers=none`; a record of format 1, `arca-signer-record 1 <S> <genesis>`,
/// has no keepers. Then one line per message,
/// `<n> spend <owner> <salt> <digest> <hash>` or
/// `<n> forfeit <owner> <salt> <digest> <connector> <hash>`, numbered from 1,
/// each ending with the running hash ([`chain_hash`]) over the header and
/// every line before it, appended and synced to disk before the signature is
/// returned.
///
/// The record is read line by line when it is opened, every line checked,
/// and kept at hand only as far as a lookup needs: for each entry, the first
/// eight bytes of its salt and where its line starts, sorted; with where
/// every 64th line starts, and the running hashes of the latest 4,096
/// entries. The entries under a salt, the running hash at an entry, and
/// anything a request repeated or the database's start check asks, are read
/// back from the file.
///
/// Beside the record, and under its lock, the signer keeps the highest state
/// it signed of each `channel-1` coin ([`channel_states_path`]): no entry of
/// the record, and no part of its running hash.
///
/// A record can be compacted into a new one ([`SpendRecord::compact`]),
/// dropping the entries under salts the server no longer serves (leaves
/// whose batches have expired): a compacted record's first line, in format
/// 4, `arca-signer-record 4 <S> <genesis> keepers=… <n> <hash> <carried> <carried hash>`,
/// names the old record's keepers, its latest entry and running hash, from
/// which its own entries go on, and how many lines it carries over from it,
/// with a hash over the keepers field and them
/// (`SHA256("Arca/signer-record-carried" ‖ keepers=… ‖ 0x0a ‖ lines)`;
/// format 3, `arca-signer-record 3 <S> <genesis> <n> <hash> <carried> <carried hash>`,
/// names no keepers and hashes the lines alone): every entry
/// it keeps, verbatim, and for every entry it drops a hash line
/// `<n> <hash>`, its running hash, so the record answers the running hash
/// at any of its entries for its whole life. A compaction writes format 5,
/// `arca-signer-record 5 <S> <genesis> keepers=… <n> <hash> <salts> <carried> <carried hash>`:
/// before the carried lines, the salt of every entry a compaction dropped,
/// sorted, a line `dropped <salt>` each, which the carried hash covers after
/// the keepers field; the signer refuses any message under one of them
/// ([`RECORD_VERSION_SALTS`]). A compacted record of format 4, 3 or 2 (2
/// without the hash lines) is read too; it kept no salt, and says so
/// ([`SpendRecord::info`]).
///
/// The record is never made in passing: [`SpendRecord::create`] makes a new
/// one, once, and [`SpendRecord::open`] refuses a path where there is none,
/// so a lost record is not silently replaced by an empty one. The signer
/// holds an exclusive lock on the file while it runs, so two signers never
/// write one record. A write that fails is undone at once, so a torn line is
/// never followed by another; a last line left cut short by a crash was never
/// answered, and is removed when the record is opened, which says so; and the
/// record is synced when it is opened, before it answers anything, so a whole
/// line a crash left in the page cache alone is on disk before its head is
/// signed. Any
/// other line that does not read, or whose number or running hash does not
/// follow, stops the signer from starting.
///
/// The server's database remembers the latest entry it was given; each
/// request names it ([`SpendRecord::check_known`]). A record that ends
/// before that entry has been cut back, and one whose entry there is another
/// is another record: from then on the signer signs nothing until it is
/// started again on its whole record. A head the signer signed that the
/// record does not hold, handed back by a wallet, stops it for good
/// ([`SpendRecord::witness`]).
pub struct SpendRecord {
	file: std::fs::File,
	/// The file's length, every line in it whole.
	size: u64,
	/// Where the first entry line starts.
	first: u64,
	/// The entry the record's own entries follow, and its running hash: 0
	/// and the header's hash, or for a compacted record the latest of the
	/// record it was compacted from.
	base: (u64, [u8; 32]),
	head: (u64, [u8; 32]),
	/// How many entries the record holds.
	count: u64,
	/// Every entry read when the record was opened, by salt.
	kept: Vec<Kept>,
	/// Every entry added since, by salt.
	added: std::collections::HashMap<u64, Vec<u64>>,
	/// How many lines, entries and hash lines, the record holds.
	lines: u64,
	/// `(entry, offset)` of every [`MARK_EVERY`]th line, from the first.
	marks: Vec<(u64, u64)>,
	/// `(entry, running hash)` of the latest entries.
	recent: std::collections::VecDeque<(u64, [u8; 32])>,
	/// Why the signer signs nothing more until it is started again.
	refusing: Option<String>,
	/// Why the signer signs nothing the record governs, for good: a proven
	/// rollback, kept beside the record ([`stopped_path`]).
	stopped: Option<String>,
	/// Where that proof is kept.
	stop_path: PathBuf,
	/// The head that proved it, as it was handed over.
	stop_head: Option<WireEntryRef>,
	/// The operator key and the chain the record is kept for, which every
	/// head it hands out is signed under.
	operator: XOnlyPublicKey,
	genesis: elements::BlockHash,
	/// The keepers its first line names: none for a record of format 1 to 3.
	keepers: RecordKeepers,
	/// The record's format, as its first line names it.
	format: u32,
	/// Every salt whose entries a compaction dropped, sorted: refused any
	/// message ([`RECORD_VERSION_SALTS`]).
	dropped: Vec<[u8; 32]>,
	/// Whether it is a compaction of format 2, 3 or 4, which dropped entries
	/// without keeping their salts.
	salts_lost: bool,
	/// The highest state signed of each `channel-1` coin, kept beside the
	/// record and governed by its lock.
	channels: ChannelStates,
}

impl SpendRecord {
	/// Makes a new, empty record at `path` (mode 0600) for `operator` on the
	/// chain of `genesis`, naming `keepers` (none, for a record without
	/// keepers) for its whole life, and syncs it and its directory: an act of
	/// its own, for a new operator key. It never replaces a record already
	/// there.
	pub fn create(path: &Path, operator: &XOnlyPublicKey, genesis: &elements::BlockHash, keepers: &RecordKeepers) -> Result<(), String> {
		Self::write_new(path, &format!("{}\n", kept_record_header(operator, genesis, keepers)), |_| Ok(()))
	}

	/// Writes a new file at `path` (mode 0600, refused where one is) with
	/// `header` and whatever `rest` writes, and syncs it and its directory.
	fn write_new(path: &Path, header: &str, rest: impl FnOnce(&mut std::io::BufWriter<&std::fs::File>) -> Result<(), String>)
		-> Result<(), String>
	{
		use std::io::Write;
		use std::os::unix::fs::OpenOptionsExt;
		let fail = |e: std::io::Error| format!("{}: {}", path.display(), e);
		let file = match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path) {
			Ok(f) => f,
			Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
				return Err(format!("{}: a record is there already; a record is made once, and never replaced", path.display()));
			},
			Err(e) => return Err(fail(e)),
		};
		{
			let mut w = std::io::BufWriter::new(&file);
			w.write_all(header.as_bytes()).map_err(fail)?;
			rest(&mut w)?;
			w.flush().map_err(fail)?;
		}
		file.sync_all().map_err(fail)?;
		sync_parent_dir(path)?;
		Ok(())
	}

	/// Opens the record at `path`, kept for `operator` on the chain of
	/// `genesis`, and locks it for this process, reading it line by line.
	/// Returns it, and a note when a last line cut short was removed.
	pub fn open(path: &Path, operator: &XOnlyPublicKey, genesis: &elements::BlockHash) -> Result<(SpendRecord, Option<String>), String> {
		use std::io::{BufRead, Seek};
		let fail = |e: std::io::Error| format!("{}: {}", path.display(), e);
		let mut file = match std::fs::OpenOptions::new().read(true).append(true).open(path) {
			Ok(f) => f,
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(format!(
				"{}: there is no record here. The signer starts only on its record, whole: a record that is lost is not \
				 replaced by an empty one, since S would then sign again what it signed before. A new operator key starts \
				 with a record made once, on purpose: arca-signer --create-record", path.display())),
			Err(e) => return Err(fail(e)),
		};
		match file.try_lock() {
			Ok(()) => {},
			Err(std::fs::TryLockError::WouldBlock) => return Err(format!(
				"{}: the record is held by another signer that is running; two signers never write one record", path.display())),
			Err(std::fs::TryLockError::Error(e)) => return Err(fail(e)),
		}
		file.seek(std::io::SeekFrom::Start(0)).map_err(fail)?;
		let mut reader = std::io::BufReader::with_capacity(1 << 20, file.try_clone().map_err(fail)?);
		let mut line: Vec<u8> = Vec::with_capacity(512);
		let read = |reader: &mut std::io::BufReader<std::fs::File>, line: &mut Vec<u8>| -> Result<usize, String> {
			line.clear();
			reader.read_until(b'\n', line).map_err(fail)
		};
		let got = read(&mut reader, &mut line)?;
		if got == 0 || !line.ends_with(b"\n") {
			return Err(format!("{}: the record has no header line", path.display()));
		}
		let header = std::str::from_utf8(&line[..got - 1]).map_err(|e| format!("{}: the header: {}", path.display(), e))?.to_string();
		let f: Vec<&str> = header.split(' ').collect();
		if f.first() != Some(&RECORD_MAGIC) {
			return Err(format!("{}: the first line is not a record's header ({:?}): a record kept without one, by salt \
				alone, cannot be read by this signer", path.display(), header.chars().take(80).collect::<String>()));
		}
		let ours = record_header(operator, genesis);
		let ours: Vec<&str> = ours.split(' ').collect();
		let mut hash_lines = false;
		// The fields after the operator key and the chain: the keepers in
		// format 4, then, in a compacted record, where it was compacted from.
		let version = f.get(1).and_then(|v| v.parse::<u32>().ok());
		let (keepers, rest) = match version {
			Some(RECORD_VERSION_KEEPERS) if f.len() == 5 || f.len() == 9 => (
				RecordKeepers::from_field(f[4]).map_err(|e| format!("{}: the header: {}", path.display(), e))?, &f[5..]),
			Some(RECORD_VERSION_KEEPERS) => return Err(format!("{}: a header of format 4 with {} fields", path.display(), f.len())),
			Some(RECORD_VERSION_SALTS) if f.len() == 10 => (
				RecordKeepers::from_field(f[4]).map_err(|e| format!("{}: the header: {}", path.display(), e))?, &f[5..]),
			Some(RECORD_VERSION_SALTS) => return Err(format!("{}: a header of format 5 with {} fields", path.display(), f.len())),
			_ => (RecordKeepers::default(), f.get(4..).unwrap_or(&[])),
		};
		// A record of format 5 names how many salts it keeps, between where
		// it was compacted from and its carried lines.
		let (salts, rest): (u64, Vec<&str>) = match version {
			Some(RECORD_VERSION_SALTS) => (rest[2].parse().map_err(|_| format!("{}: the header's kept salts {:?}", path.display(), rest[2]))?,
				vec![rest[0], rest[1], rest[3], rest[4]]),
			_ => (0, rest.to_vec()),
		};
		let rest = &rest[..];
		let compacted = |rest: &[&str]| -> Result<_, String> {
			let n: u64 = rest[0].parse().map_err(|_| format!("{}: the header's latest entry {:?}", path.display(), rest[0]))?;
			let carried: u64 = rest[2].parse().map_err(|_| format!("{}: the header's carried count {:?}", path.display(), rest[2]))?;
			Ok((Some((n, unhex32(rest[1]).map_err(|e| format!("{}: the header: {}", path.display(), e))?)),
				Some((carried, unhex32(rest[3]).map_err(|e| format!("{}: the header: {}", path.display(), e))?))))
		};
		let (base, carried) = match version {
			Some(RECORD_VERSION) if f.len() == 4 => (None, None),
			Some(RECORD_VERSION_KEEPERS) if rest.is_empty() => (None, None),
			Some(RECORD_VERSION_KEEPERS | RECORD_VERSION_SALTS) => {
				hash_lines = true;
				compacted(rest)?
			},
			Some(v @ (RECORD_VERSION_COMPACTED | RECORD_VERSION_HASHES)) if f.len() == 8 => {
				hash_lines = v == RECORD_VERSION_HASHES;
				compacted(rest)?
			},
			_ => return Err(format!("{}: the record is of format {:?}; this signer reads formats {}, {}, {}, {} and {}", path.display(),
				f.get(1), RECORD_VERSION, RECORD_VERSION_COMPACTED, RECORD_VERSION_HASHES, RECORD_VERSION_KEEPERS, RECORD_VERSION_SALTS)),
		};
		let format = version.expect("a format this signer reads");
		let salts_lost = base.is_some() && format != RECORD_VERSION_SALTS;
		// The salts it keeps: whole lines, strictly ascending, read before
		// the carried lines and hashed with them.
		let mut dropped: Vec<[u8; 32]> = Vec::with_capacity(salts.min(1 << 24) as usize);
		let mut salts_len = 0u64;
		for i in 0..salts {
			let got = read(&mut reader, &mut line)?;
			let text = std::str::from_utf8(&line[..got.saturating_sub(1)]).unwrap_or("");
			let bad = |what: &str| format!("{} line {}: {}: {:?}", path.display(), i + 2, what, text.chars().take(200).collect::<String>());
			if got == 0 || !line.ends_with(b"\n") {
				return Err(bad("a kept salt's line is missing or cut short: the record has been changed"));
			}
			let salt = text.strip_prefix(DROPPED).and_then(|t| t.strip_prefix(' ')).filter(|h| is_hex32(h.as_bytes()))
				.ok_or_else(|| bad("not a kept salt's line"))?;
			let salt = unhex32(salt).map_err(|e| bad(&e))?;
			if dropped.last().is_some_and(|l| *l >= salt) {
				return Err(bad("a kept salt out of order"));
			}
			dropped.push(salt);
			salts_len += got as u64;
		}
		if f.get(2..4) != ours.get(2..4) {
			return Err(format!("{}: the record is kept for another operator key or another chain ({:?}); this signer holds \
				{} on {}", path.display(), header, hex(&operator.serialize()), genesis));
		}
		let base = base.unwrap_or((0, chain_hash(&[0; 32], &header)));
		let first = got as u64 + salts_len;
		// About 300 bytes a line: room for every entry at once.
		let lines = file.metadata().map(|m| m.len()).unwrap_or(0) / 280 + 16;
		let stop_path = stopped_path(path);
		let (stopped, stop_head) = match std::fs::read_to_string(&stop_path) {
			Ok(text) => (Some(format!("{}: {} (the proof is kept in {}; the operator clears it with arca-signer --clear-stopped)", STOPPED,
				text.lines().next().unwrap_or("the record was rolled back or replaced"), stop_path.display())), stop_head_of(&text)),
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None),
			Err(e) => return Err(format!("{}: {}", stop_path.display(), e)),
		};
		// The states of channels the signer signed, read under the record's
		// lock, which is the only way to them.
		let (channels, channels_repaired) = ChannelStates::open(path)?;
		let mut record = SpendRecord {
			file, size: first, first, base, head: base, count: 0, kept: Vec::with_capacity(lines as usize), added: Default::default(),
			lines: 0, marks: vec![], recent: Default::default(), refusing: None, stopped, stop_path, stop_head, operator: *operator,
			genesis: *genesis, keepers, format, dropped, salts_lost, channels,
		};
		let mut at = first;
		let mut k = 1u64;
		// The carried lines of a compacted record: whole, numbered upwards to
		// the entry it was compacted at, their hash the header's.
		if let Some((carried, want)) = carried {
			let mut e = sha256::Hash::engine();
			e.input(RECORD_CARRIED_TAG);
			if matches!(version, Some(RECORD_VERSION_KEEPERS | RECORD_VERSION_SALTS)) {
				e.input(record.keepers.field().as_bytes());
				e.input(b"\n");
			}
			for salt in &record.dropped {
				e.input(format!("{} {}\n", DROPPED, hex(salt)).as_bytes());
			}
			let mut last = 0u64;
			for _ in 0..carried {
				k += 1;
				let got = read(&mut reader, &mut line)?;
				let text = std::str::from_utf8(&line[..got.saturating_sub(1)]).unwrap_or("");
				let bad = |what: &str| format!("{} line {}: {}: {:?}", path.display(), k, what, text.chars().take(200).collect::<String>());
				if got == 0 || !line.ends_with(b"\n") {
					return Err(bad("a carried line is missing or cut short: the record has been changed"));
				}
				e.input(&line[..got]);
				if let Some((n, _)) = check_hash_line(&line[..got - 1]).filter(|_| hash_lines) {
					if n <= last || n > base.0 {
						return Err(bad("a carried hash line out of order"));
					}
					last = n;
					record.mark(n, at);
					at += got as u64;
					continue;
				}
				let (n, salt, hash) = check_line(&line[..got - 1], None).map_err(|w| bad(&w))?;
				if n <= last || n > base.0 {
					return Err(bad("a carried entry out of order"));
				}
				last = n;
				record.keep(n, &salt, hash, at, false);
				at += got as u64;
			}
			if sha256::Hash::from_engine(e).to_byte_array() != want {
				return Err(format!("{}: the carried lines do not hash to the header's: the record has been changed", path.display()));
			}
		}
		let mut repaired = None;
		loop {
			k += 1;
			let got = read(&mut reader, &mut line)?;
			if got == 0 {
				break;
			}
			if !line.ends_with(b"\n") {
				// A line cut short, by a write that failed or a crash: never
				// answered, and never to be followed by another.
				let cut = String::from_utf8_lossy(&line[..got]).to_string();
				repaired = Some(format!("the record's last line was cut short, by a write that failed or a crash, and was never \
					answered: removed ({} bytes: {:?})", got, cut.chars().take(80).collect::<String>()));
				record.file.set_len(at).map_err(fail)?;
				record.file.sync_all().map_err(fail)?;
				break;
			}
			let body = &line[..got - 1];
			let bad = |what: &str| format!("{} line {}: {}: {:?}", path.display(), k, what,
				String::from_utf8_lossy(body).chars().take(200).collect::<String>());
			let (n, salt, hash) = check_line(body, Some(&record.head.1)).map_err(|w| bad(&w))?;
			if n != record.head.0 + 1 {
				return Err(bad(&format!("entry {} where entry {} follows", n, record.head.0 + 1)));
			}
			record.head = (n, hash);
			record.keep(n, &salt, hash, at, false);
			at += got as u64;
		}
		record.size = at;
		record.kept.sort_unstable();
		record.kept.shrink_to_fit();
		// A signer that crashed between writing a line and syncing it leaves
		// a whole line that may be in the page cache alone: synced now,
		// before the record answers anything, so its latest entry is on disk
		// before its head is signed.
		record.file.sync_all().map_err(fail)?;
		let repaired = match (repaired, channels_repaired) {
			(Some(a), Some(b)) => Some(format!("{}; {}", a, b)),
			(a, b) => a.or(b),
		};
		Ok((record, repaired))
	}

	/// Keeps entry `n` under `salt`, its running hash `hash` and its line at
	/// `at`, at hand: in the sorted entries read at opening, or among those
	/// `added` since.
	fn keep(&mut self, n: u64, salt: &[u8; 32], hash: [u8; 32], at: u64, added: bool) {
		if added {
			self.added.entry(salt_key(salt)).or_default().push(at);
		} else {
			self.kept.push(Kept { salt: salt_key(salt), at });
		}
		self.mark(n, at);
		self.count += 1;
		self.recent.push_back((n, hash));
		if self.recent.len() > RECENT {
			self.recent.pop_front();
		}
	}

	/// Counts the line of entry `n` at `at`, remembering where every
	/// [`MARK_EVERY`]th line starts.
	fn mark(&mut self, n: u64, at: u64) {
		if self.lines % MARK_EVERY == 0 {
			self.marks.push((n, at));
		}
		self.lines += 1;
	}

	/// Every entry under `salt`, read back from the file.
	fn under(&self, salt: &[u8; 32]) -> Result<Vec<Entry>, String> {
		let key = salt_key(salt);
		let from = self.kept.partition_point(|k| k.salt < key);
		let mut at: Vec<u64> = self.kept[from..].iter().take_while(|k| k.salt == key).map(|k| k.at).collect();
		at.extend(self.added.get(&key).into_iter().flatten());
		let mut out = vec![];
		for a in at {
			let e = self.entry_at(a)?;
			if e.salt == *salt {
				out.push(e);
			}
		}
		Ok(out)
	}

	/// The entry whose line starts at `at`.
	fn entry_at(&self, at: u64) -> Result<Entry, String> {
		parse_entry(&line_at(&self.file, at)?)
	}

	/// Calls `f` with each line from `from` on (its text, what it holds and
	/// where it starts) until `f` says stop.
	fn each_from(&self, from: u64, f: impl FnMut(&str, Line, u64) -> Result<bool, String>) -> Result<(), String> {
		self.each_from_by(from, 1 << 20, f)
	}

	/// [`Self::each_from`], reading the file `chunk` bytes at a time: a
	/// look-up that reads a few lines reads a few kilobytes, not a megabyte.
	fn each_from_by(&self, from: u64, chunk: usize, mut f: impl FnMut(&str, Line, u64) -> Result<bool, String>) -> Result<(), String> {
		use std::io::{BufRead, Seek};
		let mut file = self.file.try_clone().map_err(|e| e.to_string())?;
		file.seek(std::io::SeekFrom::Start(from)).map_err(|e| e.to_string())?;
		let mut reader = std::io::BufReader::with_capacity(chunk, file);
		let mut line = String::with_capacity(512);
		let mut at = from;
		while at < self.size {
			line.clear();
			let got = reader.read_line(&mut line).map_err(|e| e.to_string())?;
			if got == 0 {
				break;
			}
			let text = line.trim_end_matches('\n');
			if !f(text, parse_line(text)?, at)? {
				break;
			}
			at += got as u64;
		}
		Ok(())
	}

	/// How many messages the record holds.
	pub fn len(&self) -> usize {
		self.count as usize
	}

	pub fn is_empty(&self) -> bool {
		self.count == 0
	}

	/// The keepers the record's first line names: none for a record of
	/// format 1 to 3, made before records named them.
	pub fn keepers(&self) -> &RecordKeepers {
		&self.keepers
	}

	/// The latest entry's number and running hash: 0 and the header's hash
	/// for a record that holds none, and for a compacted record that has
	/// added none, the latest of the record it was compacted from.
	pub fn head(&self) -> (u64, [u8; 32]) {
		self.head
	}

	/// The entries under `salt`, whatever their owner, read back from the
	/// file.
	pub fn entries_under(&self, salt: &[u8; 32]) -> Result<Vec<Entry>, String> {
		self.under(salt)
	}

	/// Whether `salt`'s entries were dropped by a compaction that kept the
	/// salt: `S` signed under it, and signs nothing more under it.
	pub fn dropped(&self, salt: &[u8; 32]) -> bool {
		self.dropped.binary_search(salt).is_ok()
	}

	/// What the record is: its format, how many salts it keeps whose entries
	/// a compaction dropped, and whether it is a compaction of format 2, 3 or
	/// 4, which dropped entries without keeping their salts. Under such a
	/// salt the signer would sign again, so such a record is compacted again
	/// before a bond is posted (`arcad bond-post` refuses until then): the
	/// salts `arcad expired-salts` lists are then kept, the lost ones with
	/// them.
	pub fn info(&self) -> WireRecord {
		WireRecord { format: self.format, dropped_salts: self.dropped.len() as u64, salts_lost: self.salts_lost }
	}

	/// Whether a compaction dropped salts this record does not keep.
	pub fn salts_lost(&self) -> bool {
		self.salts_lost
	}

	/// The entries after entry `after`, at most `limit` of them, read back
	/// from the file.
	pub fn entries_after(&self, after: u64, limit: usize) -> Result<Vec<Entry>, String> {
		let mut out = vec![];
		if limit == 0 || after >= self.head.0 {
			return Ok(out);
		}
		let i = self.marks.partition_point(|(n, _)| *n <= after);
		let from = if i == 0 { self.first } else { self.marks[i - 1].1 };
		self.each_from(from, |_, l, _| {
			if let Line::Entry(e) = l {
				if e.n > after {
					out.push(e);
				}
			}
			Ok(out.len() < limit)
		})?;
		Ok(out)
	}

	/// The running hash of entry `n`, when the record holds it: an entry of
	/// its own, one it carries, or one a compaction dropped and kept the hash
	/// of. `None` past its end, and for an entry a compaction of format 2
	/// dropped.
	pub fn hash_of(&self, n: u64) -> Result<Option<[u8; 32]>, String> {
		if n == self.base.0 {
			return Ok(Some(self.base.1));
		}
		if n > self.head.0 {
			return Ok(None);
		}
		if let Ok(i) = self.recent.binary_search_by_key(&n, |(m, _)| *m) {
			return Ok(Some(self.recent[i].1));
		}
		let i = self.marks.partition_point(|(m, _)| *m <= n);
		if i == 0 {
			return Ok(None);
		}
		let from = self.marks[i - 1].1;
		if let Some(found) = self.scan_hash(from, n)? {
			return Ok(found);
		}
		let mut found = None;
		self.each_from_by(from, 16 << 10, |_, l, _| {
			if l.n() == n {
				found = Some(l.hash());
			}
			Ok(l.n() < n)
		})?;
		Ok(found)
	}

	/// The running hash of entry `n` read from the whole lines of one read
	/// of 32 KiB at `from`, a mark at or before it, taking of each line only
	/// its number and its last field (every line was checked when the record
	/// was opened, or written by this signer): `Some(None)` when the lines
	/// pass `n` without it, `None` when the read ends before them.
	fn scan_hash(&self, from: u64, n: u64) -> Result<Option<Option<[u8; 32]>>, String> {
		use std::os::unix::fs::FileExt;
		let len = (self.size.saturating_sub(from) as usize).min(32 << 10);
		let mut buf = vec![0u8; len];
		let mut got = 0;
		while got < len {
			let k = self.file.read_at(&mut buf[got..], from + got as u64).map_err(|e| e.to_string())?;
			if k == 0 {
				break;
			}
			got += k;
		}
		let mut rest = &buf[..got];
		while let Some(end) = rest.iter().position(|b| *b == b'\n') {
			let line = &rest[..end];
			rest = &rest[end + 1..];
			let at = line.iter().position(|b| *b == b' ').ok_or("a line without fields")?;
			let m: u64 = std::str::from_utf8(&line[..at]).ok().and_then(|x| x.parse().ok()).ok_or("a line without its number")?;
			if m > n {
				return Ok(Some(None));
			}
			if m == n {
				let last = line.iter().rposition(|b| *b == b' ').expect("a field");
				return Ok(Some(Some(unhex32(std::str::from_utf8(&line[last + 1..]).map_err(|e| e.to_string())?)?)));
			}
		}
		Ok(None)
	}

	/// Why the signer signs nothing more, if it does not.
	pub fn refusing(&self) -> Option<&str> {
		self.stopped.as_deref().or(self.refusing.as_deref())
	}

	/// Why the signer signs nothing the record governs, for good: a proven
	/// rollback, if one was handed to it.
	pub fn stopped(&self) -> Option<&str> {
		self.stopped.as_deref()
	}

	/// The head that stopped the signer, as it was handed over, with `S`'s
	/// signature: a head the record does not hold.
	pub fn stop_head(&self) -> Option<&WireEntryRef> {
		self.stop_head.as_ref()
	}

	/// Checks the heads a wallet holds, each `(entry, running hash)` with the
	/// signature it was handed out with, against the record, and returns the
	/// running hash the record holds at each entry (`None` past its end, or
	/// for an entry a compaction of format 2 dropped). A head that carries
	/// `S`'s valid signature on this chain and that the record does not hold
	/// (an entry past its end, or another hash at its entry) is proof that
	/// the record was rolled back or replaced, since the signer signed it:
	/// the proof is written beside the record ([`stopped_path`]) and synced,
	/// and the signer signs nothing the record governs from then on, across
	/// restarts. A head without that signature stops nothing, nor does one
	/// the record holds, or one at an entry whose hash a compaction did not
	/// keep. Every signature is checked before anything is looked up, and a
	/// call naming more than [`MAX_UNSIGNED_WITNESS`] heads without a valid
	/// one is refused.
	pub fn witness(&mut self, heads: &[WireEntryRef]) -> Result<Vec<WireEntryHash>, String> {
		// Every signature is checked before anything is looked up, and the
		// heads without one that holds are few: only `S`'s heads cost a read
		// of the record beyond that bound.
		let signed: Vec<Option<[u8; 32]>> = heads.iter().map(|h| self.signed_head(h)).collect();
		self.witness_checked(heads, &signed)
	}

	/// [`Self::witness`], each head's signature checked already by the
	/// caller, outside the lock the record is held under: `signed[i]` is
	/// the running hash `heads[i]` names when it carries `S`'s valid
	/// signature over it on this chain, `None` otherwise.
	pub fn witness_checked(&mut self, heads: &[WireEntryRef], signed: &[Option<[u8; 32]>]) -> Result<Vec<WireEntryHash>, String> {
		if signed.len() != heads.len() {
			return Err("a signature check for every head".into());
		}
		let unsigned = signed.iter().filter(|s| s.is_none()).count();
		if unsigned > MAX_UNSIGNED_WITNESS {
			return Err(format!("{} heads without the signer's valid signature; a witness names at most {}", unsigned, MAX_UNSIGNED_WITNESS));
		}
		let mut out = Vec::with_capacity(heads.len());
		let mut proof = None;
		for (h, signed) in heads.iter().zip(signed.iter().copied()) {
			let held = self.hash_of(h.entry).map_err(|e| format!("the record could not be read: {}", e))?;
			out.push(WireEntryHash { entry: h.entry, hash: held.map(|x| hex(&x)), signature: None });
			if proof.is_some() || self.stopped.is_some() {
				continue;
			}
			let Some(hash) = signed else { continue };
			let why = if h.entry > self.head.0 {
				Some(format!("a head the signer signed, entry {} with the running hash {}, lies past the record's end at entry {}",
					h.entry, h.hash, self.head.0))
			} else {
				held.filter(|x| *x != hash).map(|x| format!("a head the signer signed, entry {} with the running hash {}, is not the \
					record's: it holds {} at that entry", h.entry, h.hash, hex(&x)))
			};
			if let Some(why) = why {
				proof = Some((h.clone(), why));
			}
		}
		if let Some((h, why)) = proof {
			self.stop(&h, &why);
		}
		Ok(out)
	}

	/// The running hash `head` names, when it carries `S`'s valid signature
	/// over it on this chain ([`record_head_digest`]).
	fn signed_head(&self, head: &WireEntryRef) -> Option<[u8; 32]> {
		let hash = unhex32(&head.hash).ok()?;
		let sig = Signature::from_slice(&unhex(head.signature.as_deref()?).ok()?).ok()?;
		arca_covenant::sign::verify_digest(&sig, &record_head_digest(&self.genesis, head.entry, &hash), &self.operator).then_some(hash)
	}

	/// Stops the signer for good on the proof `head`, a head it signed that
	/// the record does not hold: written beside the record and synced, so a
	/// restart keeps it. Should the write fail, the signer is stopped still,
	/// until it is started again.
	fn stop(&mut self, head: &WireEntryRef, why: &str) {
		use std::io::Write;
		use std::os::unix::fs::OpenOptionsExt;
		let text = format!("the signer's record was rolled back or replaced: {}\nhead {} {} {}\nrecord head {} {}\n", why, head.entry, head.hash,
			head.signature.as_deref().unwrap_or(""), self.head.0, hex(&self.head.1));
		let written = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&self.stop_path)
			.and_then(|mut f| f.write_all(text.as_bytes()).and_then(|_| f.sync_all()))
			.and_then(|_| {
				let dir = match self.stop_path.parent() {
					Some(d) if !d.as_os_str().is_empty() => d,
					_ => Path::new("."),
				};
				std::fs::File::open(dir).and_then(|d| d.sync_all())
			});
		let kept = match written {
			Ok(()) => format!("the proof is kept in {}; the operator clears it with arca-signer --clear-stopped", self.stop_path.display()),
			Err(e) => format!("the proof could not be written to {} ({}): the signer is stopped until it is started again", self.stop_path.display(), e),
		};
		self.stopped = Some(format!("{}: the signer's record was rolled back or replaced: {}; it signs nothing the record governs ({})",
			STOPPED, why, kept));
		self.stop_head = Some(head.clone());
	}

	/// Removes the proof of a rollback kept beside the record at `record`,
	/// returning what it said: the operator's explicit act, with the signer
	/// stopped. `None` when there is none.
	pub fn clear_stopped(record: &Path) -> Result<Option<String>, String> {
		let path = stopped_path(record);
		let text = match std::fs::read_to_string(&path) {
			Ok(t) => t,
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
			Err(e) => return Err(format!("{}: {}", path.display(), e)),
		};
		std::fs::remove_file(&path).map_err(|e| format!("{}: {}", path.display(), e))?;
		sync_parent_dir(&path)?;
		Ok(Some(text))
	}

	/// Checks the latest entry the server's database knows, entry `n` with
	/// running hash `hash` (`n` 0 when it knows none): the record must hold
	/// it, the same. When it does not, the signer signs nothing more until it
	/// is started again.
	pub fn check_known(&mut self, n: u64, hash: &[u8; 32]) -> Result<(), String> {
		if let Some(why) = self.refusing() {
			return Err(why.to_string());
		}
		if n == 0 {
			return Ok(());
		}
		let held = self.head.0;
		if n > held {
			self.refusing = Some(format!(
				"{}: the database knows entry {} of the signer's record, and the record ends at entry {}: it has been cut \
				 back or replaced by an older copy; nothing is signed until the signer runs on its whole record", RECORD_BEHIND, n, held));
		} else {
			match self.hash_of(n) {
				Ok(Some(h)) if h == *hash => {},
				Ok(Some(h)) => self.refusing = Some(format!(
					"{}: entry {} of the signer's record is not the one the database knows (its running hash is {}, the database's \
					 {}): this is another record, or one two signers wrote; nothing is signed", RECORD_DIFFERS, n, hex(&h), hex(hash))),
				Ok(None) => self.refusing = Some(format!(
					"{}: the database knows entry {} of the signer's record, which this record does not hold: compacted away, \
					 so the database is older than the compaction, or this is another record; nothing is signed", RECORD_DIFFERS, n)),
				Err(e) => return Err(format!("the record could not be read: {}", e)),
			}
		}
		match &self.refusing {
			Some(why) => Err(why.clone()),
			None => Ok(()),
		}
	}

	/// Whether `S` may sign `digest`, a message of `kind` for the leaf of
	/// `owner` under `salt`: when it may, the message is in the record, on
	/// disk, before this returns, and its entry is returned. The rule is the
	/// salt's: `S`'s signature commits to the salt and not to the owner, so
	/// what was signed for another leaf under the same salt counts here. The
	/// same message again under the salt is the entry already recorded; any
	/// other message is refused when the salt has an entry, whatever its kind:
	/// one message under a salt, ever.
	pub fn admit(&mut self, owner: &[u8; 32], salt: &[u8; 32], kind: Signed, digest: &[u8; 32]) -> Result<Entry, String> {
		use std::io::Write;
		if let Some(e) = self.admissible(salt, kind, digest)? {
			return Ok(e);
		}
		let (n, prev) = self.head;
		let mut e = Entry { n: n + 1, kind, owner: *owner, salt: *salt, digest: *digest, hash: [0; 32] };
		e.hash = chain_hash(&prev, &e.text());
		let line = format!("{} {}\n", e.text(), hex(&e.hash));
		if let Err(error) = self.file.write_all(line.as_bytes()).and_then(|_| self.file.sync_data()) {
			// Undone at once: a line cut short is never followed by another.
			return match self.file.set_len(self.size).and_then(|_| self.file.sync_data()) {
				Ok(()) => Err(format!("the record could not be written, so nothing is signed: {}; the line cut short was removed", error)),
				Err(again) => {
					let why = format!("the record could not be written ({}), nor the line cut short removed ({}): nothing is \
						signed until the signer is started again, which removes it", error, again);
					self.refusing = Some(why.clone());
					Err(why)
				},
			};
		}
		let at = self.size;
		self.size += line.len() as u64;
		self.head = (e.n, e.hash);
		self.keep(e.n, &e.salt, e.hash, at, true);
		Ok(e)
	}

	/// Whether [`Self::admit`] would admit `digest`, a message of `kind`
	/// under `salt`, reading the record and writing nothing: the entry
	/// already recorded for the same message, none for a message it would
	/// record, or why it refuses: the signer refuses everything
	/// ([`Self::refusing`]), or another message is held under the salt
	/// (`already_signed`).
	pub fn admissible(&self, salt: &[u8; 32], kind: Signed, digest: &[u8; 32]) -> Result<Option<Entry>, String> {
		if let Some(why) = self.refusing() {
			return Err(why.to_string());
		}
		if self.dropped(salt) {
			return Err(format!(
				"{}: S co-signed a message under salt {} before the record was compacted, which dropped its entries (its \
				 batch expired) and kept the salt; the signer co-signs one message under a salt, ever, and two messages \
				 under one salt burn the operator's bond", ALREADY_SIGNED, hex(salt)));
		}
		let had = self.under(salt).map_err(|e| format!("the record could not be read: {}", e))?;
		if let Some(e) = had.iter().find(|e| e.kind == kind && e.digest == *digest) {
			return Ok(Some(*e));
		}
		for e in &had {
			// A release is no message of `S`'s under the salt: it stands
			// beside the forfeit for its own round, which gives the same coin
			// up, and beside another release for that round (of another node
			// the coin rests on), and beside nothing else.
			let stands = match (e.kind, kind) {
				(Signed::Release(a), Signed::Release(b)) | (Signed::Release(a), Signed::Forfeit(b)) | (Signed::Forfeit(a), Signed::Release(b)) => a == b,
				(Signed::Release(_), _) | (_, Signed::Release(_)) => false,
				_ => e.digest == *digest,
			};
			if stands {
				continue;
			}
			if matches!(e.kind, Signed::Release(_)) || matches!(kind, Signed::Release(_)) {
				return Err(format!(
					"{}: the record holds {} {} under salt {} (entry {}, for the leaf of {}), and the signer is asked for {} under it: a \
					 coin its holder released goes back to the operator and is spent or given up in no other round, and a coin that was \
					 paid on, or given up in another round, is released by nobody but the holders it moved to",
					ALREADY_SIGNED, e.kind.the(), hex(&e.digest), hex(salt), e.n, hex(&e.owner), kind.the(),
				));
			}
			return Err(format!(
				"{}: S has already co-signed {} {} under salt {} (entry {}, for the leaf of {}); the signer co-signs one \
				 message under a salt, ever, since its signature commits to the salt and not to the owner, and two \
				 messages under one salt burn the operator's bond",
				ALREADY_SIGNED, e.kind.the(), hex(&e.digest), hex(salt), e.n, hex(&e.owner),
			));
		}
		Ok(None)
	}

	/// Whether the signer may sign a reclaim, or a release of slots, that
	/// takes back every coin of `coins`: when it may, a release is in the
	/// record under each coin's salt, on disk, before this returns, and the
	/// latest of their entries is returned. Every coin is checked before any
	/// is recorded: a coin paid on out of round (a spend under its salt),
	/// given up or released for another round, or of a salt a compaction
	/// dropped, refuses them all ([`Self::admissible`]), and so does one coin
	/// released for two rounds among `coins` themselves. A release once
	/// recorded stays, signed or not: its coin's holder gave it up, and no
	/// spend under its salt is signed after it.
	pub fn admit_releases(&mut self, coins: &[ReleasedCoin]) -> Result<Entry, String> {
		self.releases_admissible(coins)?;
		let mut last: Option<Entry> = None;
		for c in coins {
			let e = self.admit(&c.owner, &c.salt, Signed::Release(c.connector), &c.digest)?;
			if last.is_none_or(|l| e.n > l.n) {
				last = Some(e);
			}
		}
		Ok(last.expect("at least one coin"))
	}

	/// [`Self::admit_releases`], reading the record and writing nothing.
	/// The coins are checked against each other first: each is recorded in
	/// turn, so two releases of one coin for two rounds would pass the record
	/// as it was and refuse the second only once the first is written.
	pub fn releases_admissible(&self, coins: &[ReleasedCoin]) -> Result<(), String> {
		if coins.is_empty() {
			return Err("a reclaim releases at least one coin".into());
		}
		let mut rounds = std::collections::HashMap::with_capacity(coins.len());
		for c in coins {
			if let Some(m) = rounds.insert(c.salt, c.connector).filter(|m| *m != c.connector) {
				return Err(format!(
					"{}: the request releases the coin under salt {} for two rounds, of connectors {} and {}: a coin goes back \
					 to the operator for one round, and nothing is recorded for any coin", DECLINED, hex(&c.salt), hex(&m), hex(&c.connector)));
			}
		}
		coins.iter().try_for_each(|c| self.admissible(&c.salt, Signed::Release(c.connector), &c.digest).map(|_| ()))
	}

	/// The highest state the signer signed of the channel under `salt`: its
	/// number and its message's digest. `None` for a channel it signed no
	/// state of since it kept them.
	pub fn channel_state(&self, salt: &[u8; 32]) -> Option<(u64, [u8; 32])> {
		self.channels.latest.get(salt).copied()
	}

	/// Why the coin under `salt` takes no state and no note, if it takes
	/// none: the signer signs nothing ([`Self::refusing`]: a record that is
	/// not whole cannot say the coin was not given up), or the record holds
	/// an entry under the salt, or keeps the salt from a compaction (the
	/// coin was given up, paid on or taken back).
	fn channel_closed(&self, salt: &[u8; 32]) -> Result<(), String> {
		if let Some(why) = self.refusing() {
			return Err(why.to_string());
		}
		if self.dropped(salt) {
			return Err(format!("{}: the record keeps salt {} from a compaction that dropped its entries: the coin was given up or paid \
				on, and takes no new state or note", DECLINED, hex(salt)));
		}
		let under = self.under(salt).map_err(|e| format!("the record could not be read: {}", e))?;
		if let Some(e) = under.first() {
			return Err(format!("{}: the record holds entry {} under salt {}: the coin was given up or paid on, and takes no new \
				state or note", DECLINED, e.n, hex(salt)));
		}
		Ok(())
	}

	/// Whether [`Self::admit_channel_state`] would admit state `number`, of
	/// message `digest`, of the channel under `salt`, reading and writing
	/// nothing: `true` for the state already signed, which is signed again,
	/// `false` for one it would note, or why it refuses: the coin takes no
	/// state (the signer signs nothing, or the record holds an entry under
	/// the salt or keeps the salt from a compaction), or `S` signed a state
	/// at that number or above it that is not this one (`already_signed`).
	pub fn channel_state_admissible(&self, salt: &[u8; 32], number: u64, digest: &[u8; 32]) -> Result<bool, String> {
		self.channel_closed(salt)?;
		match self.channel_state(salt) {
			None => Ok(false),
			Some((last, _)) if number > last => Ok(false),
			Some((last, d)) if number == last && d == *digest => Ok(true),
			Some((last, d)) => Err(format!(
				"{}: S has already co-signed state {} of the channel under salt {} ({}), and is asked for state {} ({}): it signs a \
				 state once, and only above every state it signed before, so that a database restored from an older copy cannot \
				 have it sign another state at a number it signed, or below one",
				ALREADY_SIGNED, last, hex(salt), hex(&d), number, hex(digest))),
		}
	}

	/// Whether `S` may sign state `number`, of message `digest`, of the
	/// channel under `salt`: when it may, the state is noted beside the
	/// record, on disk, before this returns, as the highest signed under the
	/// salt. The state already noted there is admitted again, so a request
	/// repeated after a lost answer completes; any other at its number or
	/// below is refused ([`Self::channel_state_admissible`]). The caller
	/// signs before it releases the record's lock, so no entry under the
	/// salt is recorded between this look and the signature.
	pub fn admit_channel_state(&mut self, salt: &[u8; 32], number: u64, digest: &[u8; 32]) -> Result<(), String> {
		use std::io::Write;
		if self.channel_state_admissible(salt, number, digest)? {
			return Ok(());
		}
		if self.channels.file.is_none() {
			let (file, size) = ChannelStates::create(&self.channels.path, &Default::default())
				.map_err(|e| format!("the channel's state could not be noted beside the record, so nothing is signed: {}", e))?;
			self.channels.file = Some(file);
			self.channels.size = size;
		}
		let line = ChannelStates::line(salt, number, digest);
		let file = self.channels.file.as_mut().expect("made");
		if let Err(error) = file.write_all(line.as_bytes()).and_then(|_| file.sync_data()) {
			// Undone at once, as a line of the record is.
			return match file.set_len(self.channels.size).and_then(|_| file.sync_data()) {
				Ok(()) => Err(format!("the channel's state could not be noted beside the record, so nothing is signed: {}; the line cut \
					short was removed", error)),
				Err(again) => {
					let why = format!("the channel's state could not be noted beside the record ({}), nor the line cut short removed \
						({}): nothing is signed until the signer is started again, which removes it", error, again);
					self.refusing = Some(why.clone());
					Err(why)
				},
			};
		}
		self.channels.size += line.len() as u64;
		self.channels.latest.insert(*salt, (number, *digest));
		Ok(())
	}

	/// Whether `S` may sign a credit note that stands on state `number`, of
	/// message `digest`, of the channel under `salt`, reading and writing
	/// nothing: refused when the coin takes no note, as it takes no state
	/// ([`Self::channel_state_admissible`]), and when the state is not the
	/// latest `S` signed of the channel. A state below it was replaced, and
	/// one that is not it `S` never signed: either is what a database
	/// restored from an older copy, or another, would name. A channel `S`
	/// signed no state of since it kept them takes a note on any state its
	/// owner signed, its opening included.
	pub fn channel_note_admissible(&self, salt: &[u8; 32], number: u64, digest: &[u8; 32]) -> Result<(), String> {
		self.channel_closed(salt)?;
		match self.channel_state(salt) {
			None => Ok(()),
			Some((last, d)) if number == last && d == *digest => Ok(()),
			Some((last, d)) => Err(format!(
				"{}: the note stands on state {} of the channel under salt {} ({}), and the latest state S co-signed of it is state \
				 {} ({}): a note stands on the channel's latest state, never on one replaced or one S did not sign",
				DECLINED, number, hex(salt), hex(digest), last, hex(&d))),
		}
	}

	/// Compacts the record at `from` (kept for `operator` on the chain of
	/// `genesis`, and locked while this runs, so its signer is stopped) into a
	/// new record at `into`, dropping every entry under a salt of `drop`: the
	/// salts of leaves whose batches have expired, which the server no longer
	/// serves (`arcad <config> expired-salts`). The new record's first line
	/// names the old record's keepers (none for a record of format 1 to 3),
	/// and its latest entry and running hash, from which its
	/// own entries go on, so the server's database, which knows that entry,
	/// knows the new record; it carries every other entry's line over
	/// verbatim, and for each entry it drops a hash line with its running
	/// hash. It keeps every salt whose entries it or an earlier compaction
	/// dropped ([`RECORD_VERSION_SALTS`]), so the signer never signs under
	/// one again; compacting a record an older signer compacted, which kept
	/// none, it keeps every salt of `drop`. Where the old record has the
	/// states of channels beside it ([`channel_states_path`]), the highest
	/// state signed of each goes over beside the new record, one line a
	/// channel, but for the channels under a salt the new record keeps, which
	/// take no state again. Returns
	/// how many entries it carried and dropped, how many salts the new record
	/// keeps, and the entry the new record goes on from.
	pub fn compact(from: &Path, into: &Path, operator: &XOnlyPublicKey, genesis: &elements::BlockHash,
		drop: &std::collections::HashSet<[u8; 32]>) -> Result<(u64, u64, u64, (u64, [u8; 32])), String>
	{
		use std::io::Write;
		let (old, repaired) = Self::open(from, operator, genesis)?;
		if let Some(note) = repaired {
			return Err(format!("{}: {}; open it with the signer first", from.display(), note));
		}
		// Every line the new record carries: an entry kept, verbatim, or the
		// hash line of an entry dropped (or of one dropped before).
		let carry = |text: &str, l: Line| -> String {
			match l {
				Line::Entry(e) if drop.contains(&e.salt) => format!("{} {}", e.n, hex(&e.hash)),
				_ => text.to_string(),
			}
		};
		let (mut carried, mut dropped, mut lines) = (0u64, 0u64, 0u64);
		// The salts the new record keeps, so that the signer refuses any
		// message under them for good: those the old record kept, the salt of
		// every entry dropped now, and, where an older compaction dropped
		// entries without keeping their salts, every salt listed, since any
		// of them may be one it lost (`arcad expired-salts` lists every
		// expired leaf's).
		let mut kept: std::collections::BTreeSet<[u8; 32]> = old.dropped.iter().copied().collect();
		if old.salts_lost {
			kept.extend(drop.iter().copied());
		}
		old.each_from(old.first, |_, l, _| {
			match l {
				Line::Entry(x) if drop.contains(&x.salt) => {
					dropped += 1;
					kept.insert(x.salt);
				},
				Line::Entry(_) => carried += 1,
				Line::Hash(..) => {},
			}
			lines += 1;
			Ok(true)
		})?;
		let salt_lines: Vec<String> = kept.iter().map(|salt| format!("{} {}\n", DROPPED, hex(salt))).collect();
		let mut e = sha256::Hash::engine();
		e.input(RECORD_CARRIED_TAG);
		// The keepers go over to the new record with the rest: a record never
		// gains keepers, nor loses them.
		let keepers = old.keepers.field();
		e.input(keepers.as_bytes());
		e.input(b"\n");
		for l in &salt_lines {
			e.input(l.as_bytes());
		}
		old.each_from(old.first, |text, l, _| {
			e.input(carry(text, l).as_bytes());
			e.input(b"\n");
			Ok(true)
		})?;
		let carried_hash = sha256::Hash::from_engine(e).to_byte_array();
		let base = old.head();
		let header = format!("{} {} {} {} {} {} {} {} {} {}\n", RECORD_MAGIC, RECORD_VERSION_SALTS, hex(&operator.serialize()), genesis,
			keepers, base.0, hex(&base.1), salt_lines.len(), lines, hex(&carried_hash));
		if into.exists() {
			return Err(format!("{}: a record is there already; a record is made once, and never replaced", into.display()));
		}
		// Write and sync the compacted channel states BEFORE publishing the new
		// spend record, so an interrupted compaction can never leave an openable
		// destination record missing its channel-state history.
		let created_channels = if old.channels.file.is_some() {
			let states: std::collections::BTreeMap<[u8; 32], (u64, [u8; 32])> = old.channels.latest.iter()
				.filter(|(salt, _)| !kept.contains(*salt)).map(|(salt, st)| (*salt, *st)).collect();
			ChannelStates::create(&channel_states_path(into), &states)?;
			true
		} else {
			false
		};
		if let Err(err) = Self::write_new(into, &header, |w| {
			for l in &salt_lines {
				w.write_all(l.as_bytes()).map_err(|e| format!("{}: {}", into.display(), e))?;
			}
			old.each_from(old.first, |text, l, _| {
				w.write_all(carry(text, l).as_bytes()).and_then(|_| w.write_all(b"\n")).map_err(|e| format!("{}: {}", into.display(), e))?;
				Ok(true)
			})
		}) {
			if created_channels {
				let _ = std::fs::remove_file(channel_states_path(into));
			}
			return Err(err);
		}
		// What the keepers have acknowledged goes over too: the new record's
		// keepers are the old one's, and hold its heads.
		if let Ok(text) = std::fs::read_to_string(acknowledged_path(from)) {
			let (entry, hash) = text.split(' ').nth(1).zip(text.split(' ').nth(2))
				.and_then(|(n, h)| Some((n.parse::<u64>().ok()?, unhex32(h.trim_end_matches(':')).ok()?)))
				.unwrap_or((base.0, base.1));
			mark_acknowledged(into, entry, &hash)?;
		}
		// And what the signer saw each keeper hold, its lost keepers with it:
		// whenever the old record has the file, so that the new one has it
		// beside its `.acknowledged` as the old one did.
		if keepers_seen_path(from).exists() {
			let seen = read_keepers_seen(from)?;
			write_keepers_seen(into, &seen.into_iter().collect::<Vec<_>>())?;
		}
		Ok((carried, dropped, salt_lines.len() as u64, base))
	}
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum SignerError {
	#[error("cannot reach the signer at {path}: {error}")]
	Unreachable { path: String, error: String },
	/// The signer refuses what the request asks ([`DECLINED`]): it refuses
	/// the same request again however often it is asked.
	#[error("the signer declined: {0}")]
	Declined(String),
	/// The signer answered with a failure of its own (its record not read or
	/// written, too few of its keepers reached): the same request may be
	/// signed later.
	#[error("the signer could not answer: {0}")]
	Failed(String),
	/// The one-spend record holds another message for the leaf.
	#[error("the signer refused: {0}")]
	AlreadySigned(String),
	/// The database knows a later entry of the signer's record than the
	/// record holds, or another: the signer signs nothing until it runs on
	/// its whole record.
	#[error("the signer refused: {0}")]
	Record(String),
	/// A head the signer signed that its record does not hold was handed
	/// back: its record was rolled back or replaced, and it signs nothing the
	/// record governs.
	#[error("the signer refused: {0}")]
	Stopped(String),
	/// The coin's landing is frozen, or its asset paused, as the signer's
	/// own node shows it ([`crate::supervision`]).
	#[error("the signer refused: {0}")]
	Frozen(String),
	/// The server's database, asked for the latest entry it knows or told a
	/// new one.
	#[error("the database, about the signer's record: {0}")]
	Database(String),
	#[error("the signer's answer is not understood: {0}")]
	Answer(String),
}

impl SignerError {
	/// Whether the signer refuses the same request again however often it is
	/// asked: it declines what the request asks, its record holds another
	/// message under the salt, or the coin's landing is frozen. Every other
	/// error says nothing of what a later request gets.
	pub fn is_final(&self) -> bool {
		matches!(self, SignerError::Declined(_) | SignerError::AlreadySigned(_) | SignerError::Frozen(_))
	}
}

/// A signing request's answer, which carries a signature: an answer that
/// came back without one is not understood.
fn signed(r: Option<(Signature, Option<SignedHead>)>) -> Result<(Signature, Option<SignedHead>), SignerError> {
	r.ok_or_else(|| SignerError::Answer("no signature".into()))
}

pub fn hex(b: &[u8]) -> String {
	b.iter().map(|x| format!("{:02x}", x)).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
	if !s.len().is_multiple_of(2) || !s.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
		return Err(format!("not lower-case hex: {:?}", s.chars().take(80).collect::<String>()));
	}
	(0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

pub fn unhex32(s: &str) -> Result<[u8; 32], String> {
	unhex(s)?.try_into().map_err(|v: Vec<u8>| format!("{} bytes where 32 are needed", v.len()))
}

/// A decimal amount: digits only, no sign, no leading zero, fitting in u64.
pub fn parse_amount(s: &str) -> Result<u64, String> {
	if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
		return Err(format!("not a decimal amount: {:?}", s.chars().take(40).collect::<String>()));
	}
	s.parse().map_err(|e| format!("amount {}: {}", s, e))
}

/// A head of the signer's record as the signer hands it out: an entry, its
/// running hash and `S`'s signature over them ([`record_head_digest`]), with
/// the keepers' acknowledgements of it when it has keepers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHead {
	pub entry: u64,
	pub hash: [u8; 32],
	pub signature: Option<Signature>,
	pub acks: Vec<crate::keeper::WireAck>,
}

impl SignedHead {
	pub fn from_wire(w: &WireEntryRef) -> Result<SignedHead, String> {
		let signature = w.signature.as_deref().map(|s| Signature::from_slice(&unhex(s)?).map_err(|e| e.to_string())).transpose()?;
		Ok(SignedHead { entry: w.entry, hash: unhex32(&w.hash)?, signature, acks: vec![] })
	}

	fn from_answer(r: &Response) -> Result<Option<SignedHead>, SignerError> {
		let Some(e) = &r.entry else { return Ok(None) };
		let mut h = SignedHead::from_wire(e).map_err(SignerError::Answer)?;
		h.acks = r.acks.clone().unwrap_or_default();
		Ok(Some(h))
	}

	pub fn to_wire(&self) -> WireEntryRef {
		WireEntryRef { entry: self.entry, hash: hex(&self.hash), signature: self.signature.map(|s| hex(s.as_ref())) }
	}
}

/// The signer's answer to a witness of its record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witnessed {
	pub head: Option<SignedHead>,
	pub hashes: Vec<WireEntryHash>,
	pub stopped: Option<String>,
	/// The record's latest entry signed with the witness's nonce.
	pub end: Option<WireEntryRef>,
	pub proof: Option<WireStopProof>,
}

/// The server's end of the signer's socket. With the server's database
/// beside it ([`SignerClient::with_store`]), every rebind request names the
/// latest entry of the signer's record the database knows, and the entry
/// each signature was recorded as is remembered there.
#[derive(Clone)]
pub struct SignerClient {
	path: PathBuf,
	store: Option<crate::store::Store>,
}

impl std::fmt::Debug for SignerClient {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("SignerClient").field("path", &self.path).finish()
	}
}

impl SignerClient {
	pub fn new(path: impl AsRef<Path>) -> SignerClient {
		SignerClient { path: path.as_ref().to_path_buf(), store: None }
	}

	/// The same signer, with the server's database remembering its record's
	/// latest entry.
	pub fn with_store(mut self, store: crate::store::Store) -> SignerClient {
		self.store = Some(store);
		self
	}

	async fn ask(&self, req: &Request) -> Result<Response, SignerError> {
		let unreachable = |e: std::io::Error| SignerError::Unreachable { path: self.path.display().to_string(), error: e.to_string() };
		let mut stream = UnixStream::connect(&self.path).await.map_err(unreachable)?;
		let mut line = serde_json::to_string(req).map_err(|e| SignerError::Answer(e.to_string()))?;
		line.push('\n');
		stream.write_all(line.as_bytes()).await.map_err(unreachable)?;
		let mut reader = BufReader::new(stream);
		let mut answer = String::new();
		reader.read_line(&mut answer).await.map_err(unreachable)?;
		let r: Response = serde_json::from_str(&answer).map_err(|e| SignerError::Answer(format!("{}: {:?}", e, answer)))?;
		if let Some(e) = r.error {
			return Err(match r.code.as_deref() {
				Some(ALREADY_SIGNED) => SignerError::AlreadySigned(e),
				Some(RECORD_BEHIND) | Some(RECORD_DIFFERS) => SignerError::Record(e),
				Some(STOPPED) => SignerError::Stopped(e),
				Some(crate::supervision::FROZEN) => SignerError::Frozen(e),
				Some(DECLINED) => SignerError::Declined(e),
				_ => SignerError::Failed(e),
			});
		}
		Ok(r)
	}

	/// The latest entry of the signer's record: its number and running hash.
	pub async fn head(&self) -> Result<(u64, [u8; 32]), SignerError> {
		self.signed_head().await.map(|h| (h.entry, h.hash))
	}

	/// The latest entry of the signer's record, with the signer's signature
	/// over it, and its keepers' acknowledgements when they hold it (kept in
	/// the server's database, which hands them on with the head).
	pub async fn signed_head(&self) -> Result<SignedHead, SignerError> {
		let r = self.ask(&Request::Head {}).await?;
		let h = SignedHead::from_answer(&r)?.ok_or_else(|| SignerError::Answer("no entry".into()))?;
		self.keep_acks(&h).await?;
		Ok(h)
	}

	/// The keepers the signer hands every head to, and how many must hold
	/// one before it answers an entry.
	pub async fn keepers(&self) -> Result<(Vec<XOnlyPublicKey>, u32), SignerError> {
		let r = self.ask(&Request::Pubkey {}).await?;
		let k = r.keepers.unwrap_or_default();
		let keys = k.keys.iter().map(|x| XOnlyPublicKey::from_slice(&unhex(x).map_err(SignerError::Answer)?)
			.map_err(|e| SignerError::Answer(e.to_string()))).collect::<Result<Vec<_>, _>>()?;
		Ok((keys, k.required))
	}

	/// Keeps the keepers' acknowledgements of `h` in the server's database.
	async fn keep_acks(&self, h: &SignedHead) -> Result<(), SignerError> {
		if let (Some(store), false) = (&self.store, h.acks.is_empty()) {
			store.put_head_acks(h.entry, &h.hash, &h.acks).await.map_err(|e| SignerError::Database(e.to_string()))?;
		}
		Ok(())
	}

	/// What the signer's record holds at each of `heads`, heads of it a
	/// wallet was handed: the running hash at each entry, signed, the
	/// record's latest entry, signed (none while the signer is stopped) and,
	/// with the wallet's `nonce`, signed together with it, and why it is
	/// stopped, if it is, with the proof. A head the signer signed that the
	/// record does not hold stops it ([`SpendRecord::witness`]).
	pub async fn witness(&self, heads: &[WireEntryRef], nonce: Option<&[u8; 32]>) -> Result<Witnessed, SignerError> {
		let r = self.ask(&Request::Witness { heads: heads.to_vec(), nonce: nonce.map(|n| hex(n)) }).await?;
		let head = SignedHead::from_answer(&r)?;
		if let Some(h) = &head {
			self.keep_acks(h).await?;
		}
		Ok(Witnessed { head, hashes: r.hashes.unwrap_or_default(), stopped: r.stopped, end: r.end, proof: r.proof })
	}

	/// The entries of the signer's record after entry `after`, at most
	/// [`MAX_ENTRIES`].
	pub async fn entries(&self, after: u64) -> Result<Vec<Entry>, SignerError> {
		let r = self.ask(&Request::Entries { after, limit: MAX_ENTRIES }).await?;
		r.entries.unwrap_or_default().iter().map(Entry::from_wire).collect::<Result<_, _>>().map_err(SignerError::Answer)
	}

	/// What the signer's record is ([`WireRecord`]).
	pub async fn record(&self) -> Result<WireRecord, SignerError> {
		let r = self.ask(&Request::Record {}).await?;
		r.record.ok_or_else(|| SignerError::Answer("no record in the answer".into()))
	}

	/// The entries of the signer's record under `salt`: what `S` has
	/// co-signed for a leaf of that salt, a spend or forfeits, and the
	/// releases recorded under it.
	pub async fn under(&self, salt: &[u8; 32]) -> Result<Vec<Entry>, SignerError> {
		let r = self.ask(&Request::Under { salt: hex(salt) }).await?;
		r.entries.unwrap_or_default().iter().map(Entry::from_wire).collect::<Result<_, _>>().map_err(SignerError::Answer)
	}

	/// The operator key `S`.
	pub async fn pubkey(&self) -> Result<XOnlyPublicKey, SignerError> {
		let r = self.ask(&Request::Pubkey {}).await?;
		let k = r.pubkey.ok_or_else(|| SignerError::Answer("no key".into()))?;
		XOnlyPublicKey::from_slice(&unhex(&k).map_err(SignerError::Answer)?).map_err(|e| SignerError::Answer(e.to_string()))
	}

	/// `S`'s signature over the rebindable message of the leaf of `owner`
	/// under `salt`, spending a coin of `value_in` of `asset_in` into
	/// `outputs`; `owner_sig` is the owner's signature over that message.
	/// `after` is what the coin's message carries after `K`: a `landing-1`
	/// coin's landing program, a `vest-1` coin's vest time ([`After`]).
	#[allow(clippy::too_many_arguments)]
	pub async fn rebind(&self, owner: &XOnlyPublicKey, owner_sig: &Signature, salt: &[u8; 32], after: After, asset_in: AssetId,
		value_in: u64, outputs: &[ExplicitOutput], named: Option<WireNamed>) -> Result<Signature, SignerError>
	{
		signed(self.rebind_as(owner, owner_sig, salt, after, asset_in, value_in, outputs, None, named, false).await?).map(|(s, _)| s)
	}

	/// [`Self::rebind`], with the entry of the record the signature was
	/// recorded as, signed.
	#[allow(clippy::too_many_arguments)]
	pub async fn rebind_recorded(&self, owner: &XOnlyPublicKey, owner_sig: &Signature, salt: &[u8; 32], after: After,
		asset_in: AssetId, value_in: u64, outputs: &[ExplicitOutput], named: Option<WireNamed>)
		-> Result<(Signature, Option<SignedHead>), SignerError>
	{
		signed(self.rebind_as(owner, owner_sig, salt, after, asset_in, value_in, outputs, None, named, false).await?)
	}

	/// Whether the signer would sign what [`Self::rebind_recorded`] asks,
	/// with nothing recorded or signed: every check it makes of the request
	/// and of its record. A refusal it would repeat however often it is asked
	/// is [`SignerError::is_final`].
	#[allow(clippy::too_many_arguments)]
	pub async fn check_rebind(&self, owner: &XOnlyPublicKey, owner_sig: &Signature, salt: &[u8; 32], after: After,
		asset_in: AssetId, value_in: u64, outputs: &[ExplicitOutput], named: Option<WireNamed>) -> Result<(), SignerError>
	{
		self.rebind_as(owner, owner_sig, salt, after, asset_in, value_in, outputs, None, named, true).await.map(|_| ())
	}

	/// `S`'s signature over the rebindable message of the leaf of `owner`
	/// under `salt`, spending a coin of `value_in` of `asset_in` into
	/// `output`, the forfeit output of `forfeit`: the signer records it as a
	/// forfeit for its round. `owner_sig` is the owner's forfeit signature.
	#[allow(clippy::too_many_arguments)]
	pub async fn rebind_forfeit(&self, owner: &XOnlyPublicKey, owner_sig: &Signature, salt: &[u8; 32], after: After,
		asset_in: AssetId, value_in: u64, forfeit: &ForfeitPolicy, output: &ExplicitOutput, named: Option<WireNamed>)
		-> Result<Signature, SignerError>
	{
		signed(self.rebind_as(owner, owner_sig, salt, after, asset_in, value_in, std::slice::from_ref(output),
			Some(WireForfeit::from_policy(forfeit)), named, false).await?).map(|(s, _)| s)
	}

	/// The signature and the head it was recorded as; with `check`, only
	/// whether the signer would sign it (`None`), nothing recorded.
	#[allow(clippy::too_many_arguments)]
	async fn rebind_as(&self, owner: &XOnlyPublicKey, owner_sig: &Signature, salt: &[u8; 32], after: After, asset_in: AssetId,
		value_in: u64, outputs: &[ExplicitOutput], forfeit: Option<WireForfeit>, named: Option<WireNamed>, check: bool)
		-> Result<Option<(Signature, Option<SignedHead>)>, SignerError>
	{
		let known = match (&self.store, check) {
			(Some(store), false) => store.signer_head().await.map_err(|e| SignerError::Database(e.to_string()))?
				.map(|(entry, hash)| WireEntryRef { entry, hash: hex(&hash), signature: None }),
			_ => None,
		};
		let r = self.ask(&Request::Rebind {
			owner: hex(&owner.serialize()), owner_sig: hex(owner_sig.as_ref()), salt: hex(salt), asset_in: asset_in.to_string(),
			value_in: value_in.to_string(), outputs: outputs.iter().map(WireOutput::from_output).collect(), forfeit, known,
			landing: after.landing.map(|p| hex(&p)),
			vest: after.vest,
			lock_refund_timeout: after.lock_refund_timeout,
			enclave: None, policy_sig: None, named, check,
		}).await?;
		if check {
			return Ok(None);
		}
		let head = SignedHead::from_answer(&r)?;
		if let (Some(store), Some(h)) = (&self.store, &head) {
			self.keep_acks(h).await?;
			store.set_signer_head_signed(h.entry, &h.hash, h.signature.as_ref()).await.map_err(|e| SignerError::Database(e.to_string()))?;
		}
		let s = r.signature.ok_or_else(|| SignerError::Answer("no signature".into()))?;
		let sig = Signature::from_slice(&unhex(&s).map_err(SignerError::Answer)?).map_err(|e| SignerError::Answer(e.to_string()))?;
		Ok(Some((sig, head)))
	}

	/// The witness of the limiter's coin at input 0 of the round `req`
	/// names, signed through the limiter's tool once the signer has checked
	/// the mint ([`crate::issuer::check_reissue`]).
	pub async fn reissue(&self, req: &crate::issuer::WireReissue) -> Result<Vec<Vec<u8>>, SignerError> {
		let r = self.ask(&Request::Reissue { reissue: req.clone() }).await?;
		r.witness.ok_or_else(|| SignerError::Answer("no witness".into()))?.iter().map(|w| unhex(w).map_err(SignerError::Answer)).collect()
	}

	/// `S`'s signature over a fill of the resting order `order` (its coin
	/// holding `value_in`) into `outputs`, partial or whole, with the entry of
	/// the record it was recorded as, signed.
	pub async fn order_fill(&self, order: &arca_covenant::OrderPolicy, value_in: u64, partial: bool, outputs: &[ExplicitOutput])
		-> Result<(Signature, Option<SignedHead>), SignerError>
	{
		signed(self.order_fill_as(order, value_in, partial, outputs, false).await?)
	}

	/// Whether the signer would sign what [`Self::order_fill`] asks, with
	/// nothing recorded or signed ([`Self::check_rebind`]).
	pub async fn check_order_fill(&self, order: &arca_covenant::OrderPolicy, value_in: u64, partial: bool, outputs: &[ExplicitOutput])
		-> Result<(), SignerError>
	{
		self.order_fill_as(order, value_in, partial, outputs, true).await.map(|_| ())
	}

	async fn order_fill_as(&self, order: &arca_covenant::OrderPolicy, value_in: u64, partial: bool, outputs: &[ExplicitOutput], check: bool)
		-> Result<Option<(Signature, Option<SignedHead>)>, SignerError>
	{
		let known = match (&self.store, check) {
			(Some(store), false) => store.signer_head().await.map_err(|e| SignerError::Database(e.to_string()))?
				.map(|(entry, hash)| WireEntryRef { entry, hash: hex(&hash), signature: None }),
			_ => None,
		};
		let r = self.ask(&Request::OrderFill {
			owner: hex(&order.owner.serialize()), salt: hex(&order.salt), asset_in: order.terms().asset_a.to_string(),
			exit_delay_units: order.exit_delay.units(), order: arca_covenant::record_json::order_terms_json(&order.leaf_terms()),
			value_in: value_in.to_string(), partial, outputs: outputs.iter().map(WireOutput::from_output).collect(), known, check,
		}).await?;
		if check {
			return Ok(None);
		}
		let head = SignedHead::from_answer(&r)?;
		if let (Some(store), Some(h)) = (&self.store, &head) {
			self.keep_acks(h).await?;
			store.set_signer_head_signed(h.entry, &h.hash, h.signature.as_ref()).await.map_err(|e| SignerError::Database(e.to_string()))?;
		}
		let s = r.signature.ok_or_else(|| SignerError::Answer("no signature".into()))?;
		let sig = Signature::from_slice(&unhex(&s).map_err(SignerError::Answer)?).map_err(|e| SignerError::Answer(e.to_string()))?;
		Ok(Some((sig, head)))
	}

	/// `S`'s signature over `state` of the channel `policy`, which the owner
	/// signed (`owner_sig`): the signer rebuilds the state message itself.
	pub async fn channel_state(&self, policy: &arca_covenant::ChannelPolicy, state: &arca_covenant::State, owner_sig: &Signature)
		-> Result<Signature, SignerError>
	{
		let r = self.ask(&Request::ChannelState { channel: WireChannel::from_policy(policy), state: WireState::from_state(state),
			owner_sig: hex(owner_sig.as_ref()), check: false }).await?;
		let s = r.signature.ok_or_else(|| SignerError::Answer("no signature".into()))?;
		Signature::from_slice(&unhex(&s).map_err(SignerError::Answer)?).map_err(|e| SignerError::Answer(e.to_string()))
	}

	/// Whether the signer would sign what [`Self::channel_state`] asks,
	/// with nothing signed: a refusal for good is [`SignerError::is_final`].
	pub async fn check_channel_state(&self, policy: &arca_covenant::ChannelPolicy, state: &arca_covenant::State, owner_sig: &Signature)
		-> Result<(), SignerError>
	{
		self.ask(&Request::ChannelState { channel: WireChannel::from_policy(policy), state: WireState::from_state(state),
			owner_sig: hex(owner_sig.as_ref()), check: true }).await.map(|_| ())
	}

	/// Whether the signer would sign what [`Self::channel_note`] asks, with
	/// nothing signed: a refusal for good is [`SignerError::is_final`].
	pub async fn check_channel_note(&self, policy: &arca_covenant::ChannelPolicy, state: &arca_covenant::State, owner_sig: Option<&Signature>,
		credit: u64) -> Result<(), SignerError>
	{
		self.ask(&Request::ChannelNote { channel: WireChannel::from_policy(policy), state: WireState::from_state(state),
			owner_sig: owner_sig.map(|s| hex(s.as_ref())), credit: credit.to_string(), check: true }).await.map(|_| ())
	}

	/// `S`'s credit note of the cumulative `credit` for the channel `policy`,
	/// within the cap of `state`, which the owner signed (`owner_sig`), or
	/// which is the channel's opening.
	pub async fn channel_note(&self, policy: &arca_covenant::ChannelPolicy, state: &arca_covenant::State, owner_sig: Option<&Signature>,
		credit: u64) -> Result<Signature, SignerError>
	{
		let r = self.ask(&Request::ChannelNote { channel: WireChannel::from_policy(policy), state: WireState::from_state(state),
			owner_sig: owner_sig.map(|s| hex(s.as_ref())), credit: credit.to_string(), check: false }).await?;
		let s = r.signature.ok_or_else(|| SignerError::Answer("no signature".into()))?;
		Signature::from_slice(&unhex(&s).map_err(SignerError::Answer)?).map_err(|e| SignerError::Answer(e.to_string()))
	}

	/// `S`'s signature over the spend of input `input` of `tx` by `leaf`,
	/// `prevouts` the outputs every input spends. The transaction goes without
	/// its witnesses, which the signature hash does not cover.
	pub async fn spend(&self, tx: &elements::Transaction, prevouts: &[elements::TxOut], input: usize, leaf: &Script)
		-> Result<Signature, SignerError>
	{
		let mut bare = tx.clone();
		for i in &mut bare.input {
			i.witness = Default::default();
		}
		let r = self.ask(&Request::Spend {
			tx: hex(&elements::encode::serialize(&bare)),
			prevouts: prevouts.iter().map(|p| hex(&elements::encode::serialize(p))).collect(),
			input: input as u32,
			leaf: hex(leaf.as_bytes()),
		}).await?;
		let s = r.signature.ok_or_else(|| SignerError::Answer("no signature".into()))?;
		Signature::from_slice(&unhex(&s).map_err(SignerError::Answer)?).map_err(|e| SignerError::Answer(e.to_string()))
	}

	/// `S`'s unroll authorisation for the node whose children hash is
	/// `children_hash`, usable from the median time `t`: its signature over
	/// [`arca_covenant::message::unroll_authorisation`], which the signer
	/// builds itself.
	pub async fn unroll(&self, children_hash: &[u8; 32], t: MedianTime) -> Result<Signature, SignerError> {
		let r = self.ask(&Request::Unroll { children_hash: hex(children_hash), time: t.to_consensus_u32() }).await?;
		let s = r.signature.ok_or_else(|| SignerError::Answer("no signature".into()))?;
		Signature::from_slice(&unhex(&s).map_err(SignerError::Answer)?).map_err(|e| SignerError::Answer(e.to_string()))
	}

	/// `S`'s signature over the outputs of `tx`, a release of `slots` from
	/// the accumulator batch output of state `state` it spends at input
	/// `input` (`prevouts` the outputs every input spends): over
	/// [`arca_covenant::accumulator::payout_digest`], which the signer builds
	/// itself, once it has recorded a release under each slot's salt
	/// ([`check_accumulator_release`]). The transaction goes without its
	/// witnesses.
	pub async fn accumulator_release(&self, tx: &elements::Transaction, prevouts: &[elements::TxOut], input: usize,
		state: &arca_covenant::AccumulatorPolicy, slots: &[WireReleasedSlot]) -> Result<Signature, SignerError>
	{
		let mut bare = tx.clone();
		for i in &mut bare.input {
			i.witness = Default::default();
		}
		let r = self.ask(&Request::AccumulatorRelease {
			tx: hex(&elements::encode::serialize(&bare)),
			prevouts: prevouts.iter().map(|p| hex(&elements::encode::serialize(p))).collect(),
			input: input as u32,
			root: hex(&state.root),
			bitmap: hex(&state.bitmap.to_bytes()),
			slots: slots.to_vec(),
			known: self.known().await?,
			check: false,
		}).await?;
		self.recorded(&r).await
	}

	/// `S`'s signature over the reclaim of a lowest node by its RECLAIM or
	/// RECLAIM-D leaf `leaf`, at input `input` of `tx` (`prevouts` the
	/// outputs every input spends), once the signer has followed `slots`,
	/// every slot of the node in owner order, down to the coins the reclaim
	/// takes back, and recorded a release under each one's salt
	/// ([`check_reclaim`]). `bases` are the transactions the coins of holders
	/// other than the slots' owners rest on. The transaction goes without its
	/// witnesses.
	pub async fn reclaim(&self, tx: &elements::Transaction, prevouts: &[elements::TxOut], input: usize, leaf: &Script,
		slots: &[WireReclaimSlot], bases: &[elements::Transaction]) -> Result<Signature, SignerError>
	{
		let mut bare = tx.clone();
		for i in &mut bare.input {
			i.witness = Default::default();
		}
		let r = self.ask(&Request::Reclaim {
			tx: hex(&elements::encode::serialize(&bare)),
			prevouts: prevouts.iter().map(|p| hex(&elements::encode::serialize(p))).collect(),
			input: input as u32,
			leaf: hex(leaf.as_bytes()),
			slots: slots.to_vec(),
			bases: bases.iter().map(|t| hex(&elements::encode::serialize(t))).collect(),
			known: self.known().await?,
			check: false,
		}).await?;
		self.recorded(&r).await
	}

	/// The latest entry of the signer's record the server's database knows,
	/// as a request names it.
	async fn known(&self) -> Result<Option<WireEntryRef>, SignerError> {
		Ok(match &self.store {
			Some(store) => store.signer_head().await.map_err(|e| SignerError::Database(e.to_string()))?
				.map(|(entry, hash)| WireEntryRef { entry, hash: hex(&hash), signature: None }),
			None => None,
		})
	}

	/// The signature of an answer that recorded entries, the database told
	/// the record's head it came with.
	async fn recorded(&self, r: &Response) -> Result<Signature, SignerError> {
		let head = SignedHead::from_answer(r)?;
		if let (Some(store), Some(h)) = (&self.store, &head) {
			self.keep_acks(h).await?;
			store.set_signer_head_signed(h.entry, &h.hash, h.signature.as_ref()).await.map_err(|e| SignerError::Database(e.to_string()))?;
		}
		let s = r.signature.as_deref().ok_or_else(|| SignerError::Answer("no signature".into()))?;
		Signature::from_slice(&unhex(s).map_err(SignerError::Answer)?).map_err(|e| SignerError::Answer(e.to_string()))
	}

	/// `S`'s exit authorisation for the slot of record `record` in the
	/// accumulator batch of root `root`, usable from the median time `t`: its
	/// signature over [`arca_covenant::accumulator::exit_digest`], which the
	/// signer builds itself.
	pub async fn accumulator_exit(&self, root: &[u8; 32], record: &[u8; 32], t: MedianTime) -> Result<Signature, SignerError> {
		let r = self.ask(&Request::AccumulatorExit { root: hex(root), record: hex(record), time: t.to_consensus_u32() }).await?;
		let s = r.signature.ok_or_else(|| SignerError::Answer("no signature".into()))?;
		Signature::from_slice(&unhex(&s).map_err(SignerError::Answer)?).map_err(|e| SignerError::Answer(e.to_string()))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A new record of no keepers in a directory of its own, for `test`.
	fn new_record(test: &str) -> (PathBuf, XOnlyPublicKey, elements::BlockHash) {
		use elements::secp256k1_zkp::{Keypair, SECP256K1};
		let dir = std::env::temp_dir().join(format!("arca-signer-record-{}-{}", test, std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let operator = Keypair::from_seckey_slice(SECP256K1, &[7; 32]).unwrap().x_only_public_key().0;
		let genesis = elements::BlockHash::from_byte_array([9; 32]);
		let path = dir.join("record");
		SpendRecord::create(&path, &operator, &genesis, &RecordKeepers::default()).unwrap();
		(path, operator, genesis)
	}

	fn coin(salt: u8, connector: u8, digest: u8) -> ReleasedCoin {
		ReleasedCoin { owner: [salt ^ 0xff; 32], salt: [salt; 32], connector: [connector; 32], digest: [digest; 32] }
	}

	/// A release is recorded under its coin's salt, and stands there beside
	/// the forfeit for its own round and another release for that round, and
	/// beside nothing else: no spend, and no forfeit or release for another
	/// round, before it or after it.
	#[test]
	fn a_release_stands_beside_its_rounds_forfeit_and_beside_no_spend() {
		let (path, operator, genesis) = new_record("releases");
		let (mut r, _) = SpendRecord::open(&path, &operator, &genesis).unwrap();
		let refused = |e: String, has: &str| assert!(e.starts_with("already_signed:") && e.contains(has), "{}", e);
		let (m, other) = ([0x4d; 32], [0x4e; 32]);

		// Given up in a round, then released for it: the usual order.
		r.admit(&[1; 32], &[1; 32], Signed::Forfeit(m), &[0x10; 32]).unwrap();
		let e = r.admit_releases(&[coin(1, 0x4d, 0x11)]).unwrap();
		assert_eq!((e.n, e.kind, e.salt, e.digest), (2, Signed::Release(m), [1; 32], [0x11; 32]));
		assert_eq!(r.entries_under(&[1; 32]).unwrap().iter().map(|e| e.kind).collect::<Vec<_>>(), vec![Signed::Forfeit(m), Signed::Release(m)]);
		// The same forfeit again is the entry it was; a spend is refused, and
		// the refusal names the first entry under the salt it does not stand
		// beside: the forfeit, a message `S` signed, before the release.
		assert_eq!(r.admit(&[1; 32], &[1; 32], Signed::Forfeit(m), &[0x10; 32]).unwrap().n, 1);
		refused(r.admit(&[1; 32], &[1; 32], Signed::Spend, &[0x12; 32]).unwrap_err(), "the forfeit");
		refused(r.admit(&[1; 32], &[1; 32], Signed::Spend, &[0x11; 32]).unwrap_err(), "the forfeit");
		assert_eq!(r.head().0, 2, "a refusal writes nothing");

		// Released first: no spend signs after it, were its digest the
		// release's own; its round's forfeit still signs, no other's, and a
		// release for another round is refused.
		assert_eq!(r.admit_releases(&[coin(2, 0x4d, 0x20)]).unwrap().n, 3);
		refused(r.admit(&[2; 32], &[2; 32], Signed::Spend, &[0x24; 32]).unwrap_err(), "the release");
		refused(r.admit(&[2; 32], &[2; 32], Signed::Spend, &[0x20; 32]).unwrap_err(), "the release");
		refused(r.admit(&[2; 32], &[2; 32], Signed::Forfeit(other), &[0x21; 32]).unwrap_err(), "the release");
		refused(r.admit_releases(&[coin(2, 0x4e, 0x20)]).unwrap_err(), "the release");
		assert_eq!(r.admit(&[2; 32], &[2; 32], Signed::Forfeit(m), &[0x21; 32]).unwrap().n, 4);
		// A second forfeit for the round, another message, is still a second.
		refused(r.admit(&[2; 32], &[2; 32], Signed::Forfeit(m), &[0x22; 32]).unwrap_err(), "the forfeit");
		// The coin's release of another node it rests on, for the same round.
		assert_eq!(r.admit_releases(&[coin(2, 0x4d, 0x23)]).unwrap().n, 5);
		// Asked again: the entries they were, nothing added.
		assert_eq!(r.admit_releases(&[coin(2, 0x4d, 0x20), coin(2, 0x4d, 0x23), coin(1, 0x4d, 0x11)]).unwrap().n, 5);
		assert_eq!(r.head().0, 5);

		// Paid on out of round, then a release by the key it left: refused,
		// whatever round it names.
		r.admit(&[3; 32], &[3; 32], Signed::Spend, &[0x30; 32]).unwrap();
		refused(r.admit_releases(&[coin(3, 0x4d, 0x31)]).unwrap_err(), "the spend");
		refused(r.admit_releases(&[coin(3, 0x4d, 0x30)]).unwrap_err(), "the spend");
		// Given up in another round than the release names.
		r.admit(&[4; 32], &[4; 32], Signed::Forfeit(other), &[0x40; 32]).unwrap();
		refused(r.admit_releases(&[coin(4, 0x4d, 0x41)]).unwrap_err(), "the forfeit");

		// All of a reclaim's coins or none: one coin paid on refuses the
		// reclaim, and the others' releases are not recorded.
		let head = r.head();
		refused(r.admit_releases(&[coin(5, 0x4d, 0x50), coin(3, 0x4d, 0x31), coin(6, 0x4d, 0x60)]).unwrap_err(), "the spend");
		assert_eq!(r.head(), head);
		assert!(r.entries_under(&[5; 32]).unwrap().is_empty() && r.entries_under(&[6; 32]).unwrap().is_empty());
		assert!(r.releases_admissible(&[coin(5, 0x4d, 0x50), coin(6, 0x4d, 0x60)]).is_ok());
		assert!(r.releases_admissible(&[coin(5, 0x4d, 0x50), coin(3, 0x4d, 0x31)]).is_err());
		assert_eq!(r.head(), head, "asking writes nothing");
		assert!(r.admit_releases(&[]).is_err());
		assert_eq!(r.admit_releases(&[coin(5, 0x4d, 0x50), coin(6, 0x4d, 0x60)]).unwrap().n, head.0 + 2);

		// Read back from disk as written, and carried on the wire.
		let before: Vec<Entry> = r.entries_after(0, 100).unwrap();
		drop(r);
		let (r, repaired) = SpendRecord::open(&path, &operator, &genesis).unwrap();
		assert!(repaired.is_none());
		assert_eq!(r.entries_after(0, 100).unwrap(), before);
		let release = r.entries_under(&[5; 32]).unwrap()[0];
		let wire = release.to_wire();
		assert_eq!((wire.kind.as_str(), wire.connector.as_deref()), ("release", Some(hex(&m).as_str())));
		assert_eq!(Entry::from_wire(&wire).unwrap(), release);
		assert!(Entry::from_wire(&WireEntry { connector: None, ..wire.clone() }).is_err(), "a release names its round");
		refused(r.admissible(&[5; 32], Signed::Spend, &[0x51; 32]).unwrap_err(), "the release");
		drop(r);

		// A compaction that drops a released coin's salt keeps the salt: no
		// message and no release under it after.
		let into = path.with_file_name("compacted");
		let drop_salts: std::collections::HashSet<[u8; 32]> = [[5u8; 32]].into_iter().collect();
		SpendRecord::compact(&path, &into, &operator, &genesis, &drop_salts).unwrap();
		let (mut r, _) = SpendRecord::open(&into, &operator, &genesis).unwrap();
		assert!(r.dropped(&[5; 32]) && r.entries_under(&[5; 32]).unwrap().is_empty());
		refused(r.admit_releases(&[coin(5, 0x4d, 0x50)]).unwrap_err(), "compacted");
		assert_eq!(r.entries_under(&[6; 32]).unwrap().len(), 1, "a release carried over");
		refused(r.admit(&[6; 32], &[6; 32], Signed::Spend, &[0x61; 32]).unwrap_err(), "the release");
		let _ = std::fs::remove_dir_all(path.parent().unwrap());
	}

	/// One request that releases a coin for two rounds is refused whole
	/// before anything is written, though the record as it was takes either
	/// release alone: no release of it, nor of the request's other coins.
	#[test]
	fn a_release_of_one_coin_for_two_rounds_in_one_request_records_nothing() {
		let (path, operator, genesis) = new_record("releases-batch");
		let (mut r, _) = SpendRecord::open(&path, &operator, &genesis).unwrap();
		r.admit(&[1; 32], &[1; 32], Signed::Forfeit([0x4d; 32]), &[0x10; 32]).unwrap();
		let head = r.head();
		let declined = |e: String| assert!(e.starts_with("declined:") && e.contains("two rounds"), "{}", e);

		for batch in [
			vec![coin(7, 0x4d, 0x70), coin(8, 0x4d, 0x80), coin(7, 0x4e, 0x71)],
			// The same digest under both rounds, and the conflict first.
			vec![coin(7, 0x4d, 0x70), coin(7, 0x4e, 0x70), coin(8, 0x4d, 0x80)],
			// The coin the record gave up for its round released for it
			// first, which alone the record takes, then the conflict.
			vec![coin(9, 0x4d, 0x90), coin(1, 0x4d, 0x11), coin(9, 0x4f, 0x91)],
		] {
			assert!(batch.iter().all(|c| r.releases_admissible(&[*c]).is_ok()), "each release alone is admissible");
			declined(r.releases_admissible(&batch).unwrap_err());
			declined(r.admit_releases(&batch).unwrap_err());
			assert_eq!(r.head(), head, "a refused request records nothing");
			for salt in [[1; 32], [7; 32], [8; 32], [9; 32]] {
				let held = r.entries_under(&salt).unwrap();
				assert!(held.iter().all(|e| !matches!(e.kind, Signed::Release(_))), "no release under {}", hex(&salt));
			}
		}

		// One coin's releases of two nodes for the same round, in one
		// request, still stand together.
		assert_eq!(r.admit_releases(&[coin(7, 0x4d, 0x70), coin(7, 0x4d, 0x72)]).unwrap().n, head.0 + 2);
		drop(r);
		let (r, repaired) = SpendRecord::open(&path, &operator, &genesis).unwrap();
		assert!(repaired.is_none());
		assert_eq!(r.head().0, head.0 + 2, "on disk as recorded");
		let _ = std::fs::remove_dir_all(path.parent().unwrap());
	}

	/// A lowest node's RECLAIM and RECLAIM-D are told from every other leaf
	/// the operator signs for by the release prefix they push: the signer
	/// signs neither as a plain spend.
	#[test]
	fn a_reclaim_leaf_is_told_from_the_operators_other_paths() {
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use elements::secp256k1_zkp::{Keypair, SECP256K1};
		let key = |b: u8| Keypair::from_seckey_slice(SECP256K1, &[b; 32]).unwrap().x_only_public_key().0;
		let chain = arca_covenant::Chain::new(elements::BlockHash::from_byte_array([9; 32]));
		let delay = RelativeTime::from_seconds_ceil(36 * 3600).unwrap();
		for (schedule, delegated) in [
			(arca_covenant::ClockSchedule::never(key(7)), false),
			(arca_covenant::ClockSchedule::never(key(7)), true),
			(arca_covenant::ClockSchedule::new(AssetId::from_slice(&[5; 32]).unwrap(), key(7), delay,
				vec![MedianTime::from_consensus(1_900_000_000).unwrap()]).unwrap(), true),
		] {
			let leaves: Vec<LeafSpec> = (0..5u8).map(|i| LeafSpec {
				claim: None, template: arca_covenant::Template::Vtxo1, owner: key(20 + i), value: 1_000_000, owner_nonce: [i + 1; 32],
				operator_nonce: [i + 101; 32], exit_delay: delay, unlock_hash: [i + 60; 32], htlc: None, order: None, landing: None, channel: None,
			}).collect();
			let tree = Tree::build(TreeParams { asset: AssetId::from_slice(&[7; 32]).unwrap(), chain, schedule, burn: false,
				delegated_reclaim: delegated, radix: 4, reserve: ReserveRule::Fixed { node: 1, entry: 1 }, min_leaf: 1_000 }, &leaves).unwrap();
			for (level, nodes) in tree.levels().iter().enumerate() {
				for node in nodes {
					assert!(!is_reclaim(&node.policy.unroll_script()), "an unroll is no reclaim");
					if let Some(sweep) = node.policy.sweep_script() {
						assert!(!is_reclaim(&sweep), "a sweep is no reclaim");
					}
					assert_eq!(node.policy.reclaim_script().is_some(), level == 0, "only a lowest node carries RECLAIM");
					for leaf in node.policy.reclaim_script().into_iter().chain(node.policy.reclaim_delegated_script()) {
						assert!(is_reclaim(&leaf));
						// And each still names S with OP_CHECKSIG, as a spend must.
						assert!(leaf.as_bytes().ends_with(&[&[0x20u8][..], &key(7).serialize(), &[0xac]].concat()));
					}
					assert_eq!(node.policy.reclaim_delegated_script().is_some(), level == 0 && delegated);
				}
			}
		}
		assert!(!is_reclaim(&Script::from([&[0x20u8][..], &key(7).serialize(), &[0xac]].concat())));
		assert!(!is_reclaim(&Script::from(vec![0x0c, b'A', b'r', b'c', b'a', b'/', b'r', b'e', b'l', b'e', b'a', b's', b'e'])),
			"the tag alone, without a chain and a node, is no release prefix");
	}

	#[test]
	fn a_forfeit_that_gives_the_coin_away_to_its_fee_is_not_signed() {
		// The margins a server prices: an atom, a few hundred, a thousand of a small coin.
		for (value, out) in [(1_000_000, 999_999), (1_000_000, 999_300), (10_000, 9_000), (5_000, 1), (50_000_000, 49_500_000)] {
			check_forfeit_output(value, out).unwrap();
		}
		for (value, out) in [(1_000_000, 1), (1_000_000, 989_999), (50_000_000, 49_499_999), (1_000_000, 1_000_000), (10, 11), (u64::MAX, 0)] {
			let e = check_forfeit_output(value, out).unwrap_err();
			assert!(e.contains("a coin of"), "{}", e);
		}
	}

	/// The highest state signed of a channel is on disk beside the record
	/// before it is admitted, and read back when the record is opened: a
	/// state is admitted once, above every state before it, the same state
	/// again, and no other at its number or below. A last line cut short was
	/// never signed, and is removed; a file that does not read stops the
	/// record from opening.
	#[test]
	fn the_highest_state_signed_of_a_channel_outlives_the_signer() {
		use std::io::Write;
		let (path, operator, genesis) = new_record("channel-states");
		let states = channel_states_path(&path);
		let (salt, other) = ([0x31u8; 32], [0x32u8; 32]);
		{
			let (mut r, _) = SpendRecord::open(&path, &operator, &genesis).unwrap();
			assert_eq!(r.channel_state(&salt), None);
			assert_eq!(r.channel_state_admissible(&salt, 1, &[1; 32]), Ok(false));
			assert!(!states.exists(), "a look makes nothing");
			r.admit_channel_state(&salt, 1, &[1; 32]).unwrap();
			assert_eq!(std::fs::read_to_string(&states).unwrap(), format!("{}\n{} 1 {}\n", CHANNEL_STATES_MAGIC, hex(&salt), hex(&[1; 32])));
			assert_eq!(r.channel_state_admissible(&salt, 1, &[1; 32]), Ok(true));
			r.admit_channel_state(&salt, 1, &[1; 32]).unwrap();
			let e = r.admit_channel_state(&salt, 1, &[9; 32]).unwrap_err();
			assert!(e.starts_with("already_signed: S has already co-signed state 1"), "{}", e);
			// Numbers rise; they need not follow one another here.
			r.admit_channel_state(&salt, 5, &[5; 32]).unwrap();
			r.admit_channel_state(&other, 2, &[2; 32]).unwrap();
			for (n, d) in [(1, [1u8; 32]), (4, [4; 32]), (5, [9; 32])] {
				assert!(r.admit_channel_state(&salt, n, &d).unwrap_err().starts_with("already_signed: S has already co-signed state 5"));
			}
			assert_eq!(r.len(), 0, "no state is an entry of the record");
			// The same line once: a state admitted again writes nothing.
			assert_eq!(std::fs::read_to_string(&states).unwrap().lines().count(), 4);
		}
		// Opened again: what it signed, and nothing below it.
		{
			let (mut r, repaired) = SpendRecord::open(&path, &operator, &genesis).unwrap();
			assert_eq!(repaired, None);
			assert_eq!((r.channel_state(&salt), r.channel_state(&other)), (Some((5, [5; 32])), Some((2, [2; 32]))));
			assert!(r.admit_channel_state(&salt, 5, &[9; 32]).unwrap_err().starts_with(ALREADY_SIGNED));
			assert!(r.admit_channel_state(&salt, 3, &[3; 32]).unwrap_err().starts_with(ALREADY_SIGNED));
			r.admit_channel_state(&salt, 5, &[5; 32]).unwrap();
			// A note stands on the latest state signed, and on any state of a
			// channel no state was signed of.
			assert_eq!(r.channel_note_admissible(&salt, 5, &[5; 32]), Ok(()));
			for (n, d) in [(0, [0u8; 32]), (4, [4; 32]), (5, [9; 32]), (6, [6; 32])] {
				let e = r.channel_note_admissible(&salt, n, &d).unwrap_err();
				assert!(e.starts_with("declined: the note stands on state") && e.contains("the latest state S co-signed of it is state 5"), "{}", e);
			}
			assert_eq!(r.channel_note_admissible(&[0x33; 32], 7, &[7; 32]), Ok(()));
		}
		// A line cut short by a crash was never signed: removed, and said.
		let whole = std::fs::read(&states).unwrap();
		std::fs::OpenOptions::new().append(true).open(&states).unwrap().write_all(format!("{} 6 {}", hex(&salt), &hex(&[6; 32])[..40]).as_bytes()).unwrap();
		{
			let (mut r, repaired) = SpendRecord::open(&path, &operator, &genesis).unwrap();
			assert!(repaired.is_some_and(|n| n.contains("cut short") && n.contains("never signed")));
			assert_eq!(std::fs::read(&states).unwrap(), whole);
			assert_eq!(r.channel_state(&salt), Some((5, [5; 32])));
			r.admit_channel_state(&salt, 6, &[7; 32]).unwrap();
		}
		// A file that does not read, or whose numbers do not rise, is not
		// taken for an empty one.
		let good = std::fs::read_to_string(&states).unwrap();
		for (bad, why) in [
			(good.replacen(CHANNEL_STATES_MAGIC, "arca-channel-states 0", 1), "it does not start with"),
			(format!("{}{} x {}\n", good, hex(&salt), hex(&[8; 32])), "not a line of the states the signer signed"),
			(format!("{}{} 6 {}\n", good, hex(&salt), hex(&[8; 32])), "a state not above the one signed before it"),
			(String::new(), "it does not start with"),
		] {
			std::fs::write(&states, bad).unwrap();
			let e = SpendRecord::open(&path, &operator, &genesis).err().expect("refused");
			assert!(e.contains(why), "{}", e);
		}
		let _ = std::fs::remove_dir_all(path.parent().unwrap());
	}

	/// A coin with an entry under its salt, or whose salt a compaction kept,
	/// takes no state and no note; a coin that took states is still given up
	/// or paid on, once, as the record's rule has it. A compaction carries
	/// the highest state of every other channel over, one line a channel.
	#[test]
	fn a_channels_states_stand_beside_the_records_entries_and_go_over_at_a_compaction() {
		let (path, operator, genesis) = new_record("channel-compact");
		let (closed, open, spent) = ([0x41u8; 32], [0x42u8; 32], [0x43u8; 32]);
		{
			let (mut r, _) = SpendRecord::open(&path, &operator, &genesis).unwrap();
			for salt in [&closed, &open] {
				r.admit_channel_state(salt, 1, &[1; 32]).unwrap();
				r.admit_channel_state(salt, 2, &[2; 32]).unwrap();
			}
			// Given up after its states: the forfeit is recorded, and its
			// round's release beside it; then nothing of the channel.
			r.admit(&[7; 32], &closed, Signed::Forfeit([8; 32]), &[9; 32]).unwrap();
			r.admit_releases(&[ReleasedCoin { owner: [7; 32], salt: closed, connector: [8; 32], digest: [10; 32] }]).unwrap();
			for (n, d) in [(2, [2u8; 32]), (3, [3; 32])] {
				let e = r.admit_channel_state(&closed, n, &d).unwrap_err();
				assert!(e.starts_with("declined: the record holds entry 1 under salt") && e.contains("given up or paid on"), "{}", e);
				assert_eq!(r.channel_state_admissible(&closed, n, &d), Err(e.clone()));
				assert_eq!(r.channel_note_admissible(&closed, n, &d), Err(e));
			}
			assert_eq!(r.channel_state(&closed), Some((2, [2; 32])));
			// Paid on before any state.
			r.admit(&[7; 32], &spent, Signed::Spend, &[11; 32]).unwrap();
			assert!(r.admit_channel_state(&spent, 1, &[1; 32]).unwrap_err().contains("given up or paid on"));
			assert_eq!(r.channel_state(&spent), None);
			r.admit_channel_state(&open, 3, &[3; 32]).unwrap();
		}
		let into = path.with_file_name("compacted");
		SpendRecord::compact(&path, &into, &operator, &genesis, &[closed].into_iter().collect()).unwrap();
		assert_eq!(std::fs::read_to_string(channel_states_path(&into)).unwrap(),
			format!("{}\n{} 3 {}\n", CHANNEL_STATES_MAGIC, hex(&open), hex(&[3; 32])));
		let (mut r, _) = SpendRecord::open(&into, &operator, &genesis).unwrap();
		assert_eq!((r.channel_state(&open), r.channel_state(&closed)), (Some((3, [3; 32])), None));
		assert!(r.admit_channel_state(&open, 3, &[9; 32]).unwrap_err().starts_with(ALREADY_SIGNED));
		r.admit_channel_state(&open, 4, &[4; 32]).unwrap();
		// The salt it kept: no state, though no entry is left under it.
		assert!(r.entries_under(&closed).unwrap().is_empty());
		let e = r.admit_channel_state(&closed, 9, &[9; 32]).unwrap_err();
		assert!(e.starts_with("declined: the record keeps salt") && e.contains("given up or paid"), "{}", e);
		assert_eq!(r.channel_note_admissible(&closed, 9, &[9; 32]), Err(e));
		// Compacted again with its last channel's salt dropped too, though no
		// entry is under it: the file goes over all the same, as the record's
		// other side files do, and keeps the channel's state.
		drop(r);
		let again = path.with_file_name("compacted-again");
		SpendRecord::compact(&into, &again, &operator, &genesis, &[open].into_iter().collect()).unwrap();
		assert_eq!(std::fs::read_to_string(channel_states_path(&again)).unwrap(),
			format!("{}\n{} 4 {}\n", CHANNEL_STATES_MAGIC, hex(&open), hex(&[4; 32])));
		// A record that signed no state has no such file, compacted or not.
		let (bare, _, _) = new_record("channel-compact-bare");
		let bare_into = bare.with_file_name("compacted");
		SpendRecord::compact(&bare, &bare_into, &operator, &genesis, &Default::default()).unwrap();
		assert!(!channel_states_path(&bare).exists() && !channel_states_path(&bare_into).exists());
		let _ = std::fs::remove_dir_all(bare.parent().unwrap());
		let (mut r, _) = SpendRecord::open(&again, &operator, &genesis).unwrap();
		assert!(r.admit_channel_state(&open, 4, &[9; 32]).unwrap_err().starts_with(ALREADY_SIGNED));
		// A record that refuses everything admits no state.
		r.check_known(99, &[0; 32]).unwrap_err();
		assert!(r.admit_channel_state(&open, 5, &[5; 32]).unwrap_err().starts_with(RECORD_BEHIND));
		assert!(r.channel_state_admissible(&open, 4, &[4; 32]).unwrap_err().starts_with(RECORD_BEHIND));
		assert!(r.channel_note_admissible(&open, 4, &[4; 32]).unwrap_err().starts_with(RECORD_BEHIND));
		let _ = std::fs::remove_dir_all(path.parent().unwrap());
	}

	#[test]
	fn signer_accepts_htlc3_and_htlc4_release_records_and_after_of_spend() {
		use elements::hashes::Hash as _;
		use arca_covenant::accumulator::{Accumulator, AccumulatorParams};
		use arca_covenant::sign::sign_digest;
		use arca_covenant::spend::{FeeSource, Pair};
		use arca_covenant::transfer::{Transfer, TransferInput};
		use arca_covenant::tree::{LeafSpec, ReserveRule, TreeParams};
		use arca_covenant::{
			Chain, ClockSchedule, CoinRecord, ExplicitOutput, HtlcDirection, HtlcTerms, Landing,
			LockLanding, LockSpend, LockTerms, MedianTime, NewLeaf, RelativeTime, Template, Tree,
		};
		let secp = elements::secp256k1_zkp::Secp256k1::new();
		let kp = |b: u8| elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap();
		let op_kp = kp(1);
		let owner_kp = kp(2);
		let payee_kp = kp(3);
		let payer_kp = kp(4);
		let op = op_kp.x_only_public_key().0;
		let owner = owner_kp.x_only_public_key().0;
		let payee = payee_kp.x_only_public_key().0;
		let payer = payer_kp.x_only_public_key().0;
		let chain = Chain::new(elements::BlockHash::all_zeros());
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let token = AssetId::from_slice(&[8; 32]).unwrap();
		let connector = AssetId::from_slice(&[9; 32]).unwrap();
		let delay = RelativeTime::from_units(10).unwrap();
		let op_delay = RelativeTime::from_units(2).unwrap();
		let timeout = MedianTime::from_consensus(2_000_000_000).unwrap();
		let schedule = ClockSchedule::new(token, op, delay, vec![timeout]).unwrap();
		let htlc = HtlcTerms { direction: HtlcDirection::Send, payment_hash: [3; 32], timeout, operator_delay: op_delay };
		let landing = Landing { program: [4; 20], allowance: 1_000, own_index: true };

		// 1. After::of_spend extracts P_owner for htlc-3, P_Q for htlc-4 Claim, and (P_P, timeout) for htlc-4 Refund.
		let h3_leaf = NewLeaf {
			owner, owner_nonce: [5; 32], creator_nonce: [6; 32], exit_delay: delay,
			htlc: Some(htlc), landing: Some(landing.terms(asset, 100_000).unwrap()), v2: false,
			lock: None, lock_landing: None,
		}.policy(op, chain);
		assert_eq!(After::of_spend(&h3_leaf, None), After { landing: Some([4; 20]), vest: None, lock_refund_timeout: None });

		let h4_leaf = NewLeaf {
			owner: payee, owner_nonce: [10; 32], creator_nonce: [11; 32], exit_delay: delay,
			htlc: None, landing: None, v2: false,
			lock: Some(LockTerms { payment_hash: [12; 32], timeout, refunder: payer, refund_delay: RelativeTime::from_units(20).unwrap() }),
			lock_landing: Some(LockLanding { payee_program: [13; 20], payer_program: [14; 20], asset, min_value: 97_000 }),
		}.policy(op, chain);
		assert_eq!(
			After::of_spend(&h4_leaf, Some(LockSpend::Claim { preimage: [0xaa; 32] })),
			After { landing: Some([13; 20]), vest: None, lock_refund_timeout: None },
		);
		assert_eq!(
			After::of_spend(&h4_leaf, Some(LockSpend::Refund)),
			After { landing: Some([14; 20]), vest: None, lock_refund_timeout: Some(timeout.to_consensus_u32()) },
		);

		// 2. check_spend enforces explicit P2WPKH output at `input` on htlc-3 operator scripts,
		// while permitting ClockSchedule::release_tx (P2TR output).
		let op_out = elements::OutPoint::new(elements::Txid::all_zeros(), 0);
		let p2wpkh_out = ExplicitOutput::new(asset, 99_500, arca_covenant::landing::landing_script_pubkey(&[0x55; 20]));
		let ks = h3_leaf.claim_tx(op_out, asset, 100_000, std::slice::from_ref(&p2wpkh_out), &FeeSource::Reserve).unwrap();
		check_spend(&op, &ks.tx, &ks.prevouts, 0, &ks.script).expect("valid htlc-3 operator P2WPKH claim");
		let mut bad_tx = ks.tx.clone();
		bad_tx.output[0].script_pubkey = h3_leaf.script_pubkey();
		let err = check_spend(&op, &bad_tx, &ks.prevouts, 0, &ks.script).unwrap_err();
		assert!(err.contains("explicit P2WPKH"), "{}", err);
		let fee_coin = FeeSource::Coin {
			outpoint: elements::OutPoint::new(elements::Txid::all_zeros(), 1),
			coin: ExplicitOutput::new(asset, 5_000, p2wpkh_out.script_pubkey.clone()).txout(),
			fee: 500,
			change: p2wpkh_out.script_pubkey.clone(),
		};
		let rel_ks = schedule.release_tx(0, op_out, &fee_coin).unwrap();
		check_spend(&op, &rel_ks.tx, &rel_ks.prevouts, 0, &rel_ks.script).expect("clock release_tx P2TR remains accepted");

		// 3. check_reclaim accepts a direct htlc-3 LeafRecord with a valid release signature.
		let specs = vec![LeafSpec {
			template: Template::Htlc3, owner, value: 100_000, owner_nonce: [5; 32], operator_nonce: [6; 32],
			exit_delay: delay, unlock_hash: arca_covenant::script::sha256(&[7; 32]),
			htlc: Some(htlc), order: None, landing: Some(landing), channel: None, claim: None,
		}];
		let tparams = TreeParams {
			asset, chain, schedule: ClockSchedule::never(op), burn: false, delegated_reclaim: true, radix: 4,
			reserve: ReserveRule::Fixed { node: 2_500, entry: 1_000 }, min_leaf: 100,
		};
		let tree = Tree::build(tparams, &specs).unwrap();
		let leaf_rec = tree.record(0);
		let branch = leaf_rec.branch().unwrap();
		let reclaim = branch.nodes.last().unwrap().reclaim.as_ref().unwrap();
		let rel_msg = arca_covenant::message::release_message(&reclaim.prefix, connector);
		let rel_sig = sign_digest(&owner_kp, &rel_msg.digest, &[0x11; 32]);
		let conn_prevout = ExplicitOutput::new(connector, 1, p2wpkh_out.script_pubkey.clone()).txout();
		let slot = WireReclaimSlot {
			record: hex(&leaf_rec.to_bytes().unwrap()),
			consent: WireConsent::Release {
				key: hex(&owner.serialize()),
				signature: hex(rel_sig.as_ref()),
				connector: connector.to_string(),
				coin: None,
			},
		};
		let coins = check_reclaim(&op, chain, std::slice::from_ref(&conn_prevout), &reclaim.script, &[slot], &[]).unwrap();
		assert_eq!(coins.len(), 1);
		assert_eq!(coins[0].salt, leaf_rec.salt());

		// 4. check_accumulator_release accepts a direct htlc-3 AccumulatorRecord.
		let no_sweep_params = TreeParams {
			asset, chain, schedule: ClockSchedule::never(op), burn: false, delegated_reclaim: false, radix: 4,
			reserve: ReserveRule::Fixed { node: 2_500, entry: 1_000 }, min_leaf: 100,
		};
		let acc = Accumulator::build(AccumulatorParams::from(&no_sweep_params), &specs).unwrap();
		let acc_rec = acc.record(0);
		let state = acc.policy().clone();
		let exit = acc_rec.exit().unwrap();
		let acc_digest = arca_covenant::accumulator::release_digest(&chain, &state.root, &exit.record.record(exit.slot), connector);
		let acc_sig = sign_digest(&owner_kp, &acc_digest, &[0x22; 32]);
		let exit_weight = acc.batch_output().value;
		let released = arca_covenant::accumulator::Released { exit, connector, signature: acc_sig };
		let acc_spend = state.release_tx(
			&chain, op_out, (asset, acc.batch_output().value), &[released],
			&[(elements::OutPoint::new(elements::Txid::all_zeros(), 2), conn_prevout.clone())],
			&[ExplicitOutput::new(asset, exit_weight, p2wpkh_out.script_pubkey.clone())],
			p2wpkh_out.script_pubkey.clone(), &fee_coin,
		).unwrap();
		let acc_slot = WireReleasedSlot {
			record: hex(&acc_rec.to_bytes().unwrap()),
			connector: connector.to_string(),
			signature: hex(acc_sig.as_ref()),
		};
		let acc_coins = check_accumulator_release(chain, &state, &acc_spend.tx, &acc_spend.prevouts, 0, &[acc_slot]).unwrap();
		assert_eq!(acc_coins.len(), 1);
		assert_eq!(acc_coins[0].salt, acc_rec.salt());

		// 5. Delegated RECLAIM-D release accepts a CoinRecord::Transfer producing an htlc-4 lock.
		let round_tx = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![],
			output: vec![tree.batch_output().txout()],
		};
		let auths: Vec<_> = branch.nodes.iter().map(|n| {
			let m = n.unroll_authorisation(timeout);
			(sign_digest(&owner_kp, &m.digest, &[0x33; 32]), timeout)
		}).collect();
		let base_coin = CoinRecord::Leaf { record: leaf_rec.clone(), preimage: [7; 32], auths };
		let base_valid = base_coin.resolve(std::slice::from_ref(&round_tx), &lineage_policy(op, chain, &base_coin).unwrap()).unwrap();
		let preimage = [12u8; 32];
		let payment_hash = arca_covenant::script::sha256(&preimage);
		let h4_new = NewLeaf {
			owner: payee, owner_nonce: [10; 32], creator_nonce: [11; 32], exit_delay: delay,
			htlc: None, landing: None, v2: false,
			lock: Some(LockTerms { payment_hash, timeout, refunder: payer, refund_delay: RelativeTime::from_units(20).unwrap() }),
			lock_landing: Some(LockLanding { payee_program: [13; 20], payer_program: [14; 20], asset, min_value: 97_000 }),
		};
		let h4_out = ExplicitOutput::new(asset, 98_000, h4_new.policy(op, chain).script_pubkey());
		let cp_out = ExplicitOutput::new(asset, 99_000, base_valid.checkpoint_of(false, 99_000).script_pubkey());
		let cp_msg = base_valid.leaf.collab_message(asset, 100_000, &[cp_out]).unwrap();
		let re_msg = base_valid.checkpoint_of(false, 99_000).collab_message(asset, 99_000, std::slice::from_ref(&h4_out)).unwrap();
		let htlc4 = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput {
				coin: base_coin,
				checkpoint_value: 99_000,
				checkpoint: Pair {
					owner: sign_digest(&owner_kp, &cp_msg.digest, &[0x44; 32]),
					operator: sign_digest(&op_kp, &cp_msg.digest, &[0x45; 32]),
				},
				reassignment: Pair {
					owner: sign_digest(&owner_kp, &re_msg.digest, &[0x46; 32]),
					operator: sign_digest(&op_kp, &re_msg.digest, &[0x47; 32]),
				},
				exit: false,
				lock: None,
			}],
			outputs: vec![h4_out],
			index: 0,
			leaf: h4_new,
		}));
		assert!(htlc4.has_htlc_3() && htlc4.has_htlc_4());

		// An unresolved terminal htlc-4 lock MUST be refused in RECLAIM-D on payee release alone
		// because the payer still retains an independent refund right.
		let del_msg = chain.delegation_message(&[payee]).unwrap();
		let del_sig = sign_digest(&owner_kp, &del_msg.digest, &[0x48; 32]);
		let payee_rel_sig = sign_digest(&payee_kp, &rel_msg.digest, &[0x49; 32]);
		let unresolved_slot = WireReclaimSlot {
			record: hex(&leaf_rec.to_bytes().unwrap()),
			consent: WireConsent::Delegation {
				key: hex(&owner.serialize()),
				signature: hex(del_sig.as_ref()),
				to: vec![WireConsent::Release {
					key: hex(&payee.serialize()),
					signature: hex(payee_rel_sig.as_ref()),
					connector: connector.to_string(),
					coin: Some(hex(&htlc4.to_bytes().unwrap())),
				}],
			},
		};
		let unresolved_err = check_reclaim(
			&op, chain, std::slice::from_ref(&conn_prevout), reclaim.delegated.as_ref().unwrap(),
			&[unresolved_slot], std::slice::from_ref(&round_tx),
		).unwrap_err();
		assert!(unresolved_err.contains("unresolved lock"), "{}", unresolved_err);

		// Once Q claims the htlc-4 lock via CLAIM-C into a landing-2 leaf, Q's delegation
		// and the claimed leaf's release are accepted!
		let claimed_kp = elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[4; 32]).unwrap();
		let claimed_owner = claimed_kp.x_only_public_key().0;
		let h4_valid = htlc4.resolve(std::slice::from_ref(&round_tx), &lineage_policy(op, chain, &htlc4).unwrap()).unwrap();
		let claimed_new = NewLeaf {
			owner: claimed_owner, owner_nonce: [15; 32], creator_nonce: [16; 32], exit_delay: delay,
			htlc: None,
			landing: Some(Landing { program: [13; 20], allowance: 1_000, own_index: true }.terms(asset, 96_000).unwrap()),
			v2: false, lock: None, lock_landing: None,
		};
		let claimed_out = ExplicitOutput::new(asset, 96_000, claimed_new.policy(op, chain).script_pubkey());
		let claim_plan = arca_covenant::TransferPlan {
			inputs: vec![(h4_valid, 97_000)],
			outputs: vec![claimed_out.clone()],
			checkpoint_exit: false,
			locks: vec![Some(arca_covenant::LockSpend::Claim { preimage })],
		};
		let cp2_msg = claim_plan.checkpoint_message(0).unwrap();
		let re2_msg = claim_plan.reassignment_message(0).unwrap();
		let claimed_coin = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput {
				coin: htlc4,
				checkpoint_value: 97_000,
				checkpoint: Pair {
					owner: sign_digest(&payee_kp, &cp2_msg.digest, &[0x50; 32]),
					operator: sign_digest(&op_kp, &cp2_msg.digest, &[0x51; 32]),
				},
				reassignment: Pair {
					owner: sign_digest(&payee_kp, &re2_msg.digest, &[0x52; 32]),
					operator: sign_digest(&op_kp, &re2_msg.digest, &[0x53; 32]),
				},
				exit: false,
				lock: Some(arca_covenant::LockSpend::Claim { preimage }),
			}],
			outputs: vec![claimed_out],
			index: 0,
			leaf: claimed_new,
		}));
		assert!(claimed_coin.has_htlc_3() && claimed_coin.has_htlc_4());
		let del2_msg = chain.delegation_message(&[claimed_owner]).unwrap();
		let del2_sig = sign_digest(&payee_kp, &del2_msg.digest, &[0x54; 32]);
		let claimed_rel_sig = sign_digest(&claimed_kp, &rel_msg.digest, &[0x55; 32]);
		let del_slot = WireReclaimSlot {
			record: hex(&leaf_rec.to_bytes().unwrap()),
			consent: WireConsent::Delegation {
				key: hex(&owner.serialize()),
				signature: hex(del_sig.as_ref()),
				to: vec![WireConsent::Delegation {
					key: hex(&payee.serialize()),
					signature: hex(del2_sig.as_ref()),
					to: vec![WireConsent::Release {
						key: hex(&claimed_owner.serialize()),
						signature: hex(claimed_rel_sig.as_ref()),
						connector: connector.to_string(),
						coin: Some(hex(&claimed_coin.to_bytes().unwrap())),
					}],
				}],
			},
		};
		let del_coins = check_reclaim(
			&op, chain, std::slice::from_ref(&conn_prevout), reclaim.delegated.as_ref().unwrap(),
			&[del_slot], std::slice::from_ref(&round_tx),
		).unwrap();
		assert_eq!(del_coins.len(), 1);
		assert_eq!(del_coins[0].owner, claimed_owner.serialize());
	}
}
