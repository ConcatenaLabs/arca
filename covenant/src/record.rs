//! The leaf record: what the holder of a leaf keeps, and how it is checked.
//!
//! A record carries everything a holder needs to verify a leaf against the
//! chain and to take it on-chain alone, and nothing secret: the leaf's
//! template and parameters, its asset and value, the hash-locked entry in
//! front of it, the batch's token and clock schedule `(T, R, S, W, E_0 … E_K)`,
//! and the path from the batch output down to the leaf. Every script on that
//! path is rebuilt from the record, so a record is checked by rebuilding the
//! batch output and comparing it with the one the round transaction pays
//! ([`LeafRecord::validate`]).
//!
//! # The path
//!
//! A batch is a tree of nodes over the leaves' entries. The record holds one
//! level per node from the batch output down to the leaf's lowest node. At each
//! level: the index of the child on the leaf's path, the node's reserve, and the
//! node's other children (their values and witness programs, in order). The
//! child on the path is rebuilt from below, so its value and script are not
//! stored. Above the lowest level the record holds the owner's proof in the
//! node's member tree ([`MemberProof`]), which is what the gate commits to and
//! what the owner's unroll witness carries. At the lowest level it holds the
//! other owners under the node, since that node's RECLAIM names each of them;
//! its member tree is rebuilt from them.
//!
//! `R` is not stored: it is rebuilt from `W` and `S`, so it cannot disagree
//! with them. Nor is the salt: the record holds the owner's nonce and the
//! operator's, the creator of a round's leaves, and the salt is rebuilt from
//! them (`SHA256("Arca/salt" ‖ owner_nonce ‖ operator_nonce)`,
//! [`crate::leaf::leaf_salt`]).
//!
//! # One key, one leaf
//!
//! A leaf's owner key signs for that leaf only. Every leaf instance, every
//! receive included, has its own key, and the owner nonce is random, picked
//! by the wallet for that leaf alone (never derived from a counter, which a
//! restore would repeat). Where one key held two leaves, the operator could
//! take one: a salt the owner had signed under, built into a new leaf, let
//! an old forfeit pair spend it; one release filled two slots of a RECLAIM;
//! two forfeits over one output merged. So the tree builder refuses a key on
//! two leaves of a batch, a record whose lowest level names its own key in
//! another slot is refused, and [`LeafRecord::validate`] takes the key and
//! the nonce the wallet expects for the leaf and refuses a record not built
//! from them.
//!
//! # What a wallet accepts
//!
//! [`LeafRecord::validate`] is the check a wallet runs before it accepts a
//! leaf. Beyond the path and the five client checks it applies the wallet's
//! own policy ([`WalletPolicy`]): its chain, the operator key it was told,
//! the shortest notice `W` it accepts, how far after now the first expiry
//! must lie, the bounds on the exit delay, the deepest path it accepts, no
//! node of one child outside a batch of one leaf, and a floor on every
//! reserve of the path. The first expiry must lie a batch lifetime ahead
//! when a leaf is accepted from a round, and only past the exit deadline for
//! a leaf the wallet holds or receives ([`WalletPolicy::receipt`]). What it
//! accepted names the round it was checked against
//! ([`ValidLeaf::round_txid`]): after a rollback the wallet checks the leaf
//! again against whatever transaction now pays its batch output
//! ([`LeafRecord::recheck`]), which is the same round returned or a new one.
//!
//! # The binary form, version 2
//!
//! Integers are little-endian. Asset ids, the token and the genesis hash are in
//! internal byte order.
//!
//! ```text
//! u8    format version, 2
//! u8    template, 1 (vtxo), 3 (htlc), 4 (order), 5 (landing), 7 (channel), 8 (claim) or 9 (vest);
//!       6 is reserved and reads as ENCLAVE_RETIRED
//! u8    template version, 1 (vtxo, htlc, landing, channel, claim, vest), 2 (landing), or 2 or 3 (order);
//!       htlc version 2 (`htlc-2`) is made only out of round, and a leaf record naming it is refused
//! [32]  owner key A                   the vtxo-1 parameters
//! [32]  owner nonce                   the salt is SHA256("Arca/salt" ‖ owner nonce ‖ operator nonce)
//! [32]  operator nonce
//! u16   exit delay, 512-second units
//!       for htlc-1 only:
//! u8    direction, 0 send or 1 receive
//! [32]  payment hash
//! u32   timeout, a median time
//! u16   operator delay, 512-second units
//!       for order-2 and order-3 only (the order sells the leaf's asset; it
//!       lands as seqdex/order version 1 for order-2, version 2 for order-3):
//! [32]  asset B, what it is paid in
//! u64   rate numerator, u64 rate denominator, u64 minimum lot
//! [32]  SHA256 of the scriptPubKey the landed order's fills pay
//! u32   the landed order's REFUND time, a median time
//! [32]  the landed order's refund key
//! 4 × [32]  the next credit keys, the next first, zero once used
//!       for landing-1 and landing-2 only (a leaf of a supervised asset,
//!       [`crate::landing`]; landing-1 lands at output 0, landing-2 at the
//!       spending input's own index):
//! [20]  P, the landing program: hash160 of the owner's landing key L
//! u64   the fee allowance: the landing's output holds at least the value
//!       less this; below the value
//!       for channel-1 only (a leaf with a balance for each side, [`crate::channel`]):
//! u64   the operator's opening balance, below the value
//! u16   the credit window, 512-second units, no shorter than the exit delay
//!       for claim-1 only (a distribution's claim leaf, [`crate::claim`]):
//! u32   the deadline D, a median time: the lapse waits for it
//! u64   the fee allowance: the lapse's output holds at least the value less
//!       this; below the value
//! u16   the return script's length, 1 to 10,000, then the return script
//!       for vest-1 only (a vesting distribution's claim leaf, [`crate::claim`]):
//!       claim-1's fields, then
//! u32   the vest time V, a median time before D; a vest-1 record is
//!       format version 3, of a batch without a sweep
//! [32]  asset                         the leaf and its entry
//! u64   value
//! [32]  unlock hash h
//! u64   entry reserve
//! [32]  genesis hash                  the batch
//! [32]  operator key S
//! [32]  token T
//! u16   notice W, 512-second units
//! u8    flags: bit 0, the sweeps are burn-only; bit 1, the lowest node
//!       carries RECLAIM-D ([`crate::node`]); other bits zero
//! u8    expiry count, 1 to 64, then each expiry E_k as u32
//! u8    level count, 1 to 16, then each level from the batch output down:
//!         u8    child count k, 1 to 6
//!         u8    index of the child on the leaf's path, below k
//!         u64   reserve
//!         (k-1) × (u64 value, [32] witness program)    the other children, in order
//!       above the lowest level:
//!         u32   the owner's index in the node's padded member list
//!         u8    member depth D, 1 to 17, then D × [32] siblings, bottom level first
//!       at the lowest level (the last):
//!         (k-1) × [32]                                 the other owners, in order
//! ```
//!
//! A value is at most [`MAX_VALUE`], and so is every sum the tree implies; the
//! leaf's value is at least 1. Decoding refuses an unknown format version, an
//! unknown template or template version, and anything that does not encode back
//! to the same bytes.
//!
//! # The leaf id
//!
//! The leaf id is never an outpoint: a node's fee is left open, so the
//! transactions above a leaf have no fixed id until they are broadcast. It is
//! the BIP340 tagged hash, tag [`LEAF_ID_TAG`], of
//!
//! ```text
//! batch output's witness program (32) ‖ level count (u8)
//! ‖ the index on the path at each level (u8), from the batch output down
//! ‖ the leaf's witness program (32)
//! ```
//!
//! # The JSON form
//!
//! The JSON form (feature `json`, [`crate::record_json`]) has the same fields.

use std::fmt;
use std::str::FromStr;

use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, Script, Transaction, TxOut, Txid};

use crate::checks::{check_reissue, check_round, RoundCheckFailure};
use crate::clock::{ClockSchedule, MAX_STEPS};
use crate::encode::{DecodeError, Encoding, Reader};
use crate::channel::{Channel, ChannelError};
use crate::claim::Lapse;
use crate::htlc::HtlcTerms;
use crate::landing::{Landing, PROGRAM_BYTES};
use crate::order::OrderLeafTerms;
use crate::gate::{GateCommitment, MemberProof, Members, MAX_DEPTH};
use crate::leaf::leaf_salt;
use crate::message::{release_message, unroll_authorisation, Chain, CsfsMessage};
use crate::node::{
	node_taproot_delegated, reclaim_delegated_items, reclaim_delegated_script, reclaim_script, unroll_script,
	ReleaseTree, MAX_CHILDREN,
};
use crate::script::{asset_bytes, children_hash, sha256, Child, ExplicitOutput};
use crate::sweep::Sweep;
use crate::taptree::TapOutput;
use crate::time::{MedianTime, RelativeTime};
use crate::{EntryPolicy, LeafPolicy};

/// The record format this crate writes and reads.
pub const RECORD_VERSION: u8 = 2;
/// The format of a record of a batch without a sweep: version 2 without the
/// token, the notice, the burn flag and the expiries.
pub const RECORD_VERSION_NO_SWEEP: u8 = 3;

/// The length of an order leaf's terms (`order-2`, `order-3`) in the binary
/// form.
pub const ORDER_TERMS_BYTES: usize = 32 + 8 + 8 + 8 + 32 + 4 + 32 + 4 * 32;

/// The most levels a record's path has.
pub const MAX_LEVELS: usize = 16;

/// The refusal of every wire form `enclave-1` had: its template id 6, its
/// policy type 11, its transfer output tag 7 and its board record version
/// 4. Those numbers are reserved and never reused, so a record or message
/// written for the retired template meets this sentence, not another
/// template's reading of the same bytes.
pub const ENCLAVE_RETIRED: &str = "enclave-1 was retired: restricted assets stay on the chain; a coin made under it goes home by \
	its exit to its holder's enclave, which a build from before the retirement makes (arca's server README, \"Restricted assets\")";

/// The largest amount any Sequentia chain allows in one output or one
/// transaction: 400,000,000 coins of 10^8 atoms (the node's `MAX_MONEY` on the
/// Sequentia chains; other chains allow less).
pub const MAX_VALUE: u64 = 400_000_000 * 100_000_000;

/// The tag of the leaf id's BIP340 tagged hash.
pub const LEAF_ID_TAG: &[u8] = b"Arca/leaf-id";

/// The leaf templates this crate knows.
///
/// A record names its template and the template's version; a reader refuses
/// any it does not know, so a new template can be added without a new record
/// format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Template {
	/// `vtxo-1`, the ordinary holding ([`LeafPolicy`]).
	Vtxo1,
	/// `board-1`, a board: the owner's coins on-chain, which a cooperative
	/// spend takes as they are and the owner alone takes only by converting
	/// them into a `vtxo-1` leaf ([`crate::board::BoardPolicy`]). A board
	/// record names it; a leaf record never does.
	Board1,
	/// `htlc-1`, a leaf whose exit is a hash-locked pair: a claim with a
	/// preimage and a refund after a timeout ([`crate::htlc`]).
	Htlc1,
	/// `htlc-2`, a hash-lock between two holders: the payee claims with the
	/// preimage, the payer is refunded from a timeout, each with the operator
	/// out of round or alone on the chain ([`crate::lock`]). A reassignment
	/// makes it out of round; a leaf record of a round never names it.
	Htlc2,
	/// `htlc-3`, a supervised holder-operator HTLC: `htlc-1` whose
	/// collaborative path pushes `K ‖ P_owner` and whose unilateral paths
	/// enforce own-index landing (`P_owner` for the owner, any P2WPKH for the
	/// operator) ([`crate::htlc`], [`crate::landing`]).
	Htlc3,
	/// `htlc-4`, a supervised holder-holder hash-lock: `htlc-2` whose
	/// collaborative paths push `K ‖ P_Q` (`CLAIM-C`) and `K ‖ P_P`
	/// (`REFUND-C`) and whose unilateral paths enforce own-index landing
	/// (`P_Q` under `K ‖ P_Q ‖ 0x01` on `CLAIM`, `P_P` under
	/// `K ‖ P_P ‖ 0x02` on `REFUND`) ([`crate::lock`], [`crate::landing`]).
	/// Made out of round; a leaf record of a round never names it.
	Htlc4,
	/// `order-2`, a resting order: the operator fills it with the maker
	/// offline, and one exit delay after it reaches the chain it lands as
	/// SeqDEX's own order, `seqdex/order` version 1 ([`crate::order`]). Its
	/// fills take an annex, which nothing signs; new orders rest as
	/// `order-3`, and this is read and filled for the orders resting under it.
	Order2,
	/// `order-3`, a resting order: `order-2` whose fill refuses an annex,
	/// landing as `seqdex/order` version 2 ([`crate::order`]).
	Order3,
	/// `landing-1`, the leaf of a supervised asset: its exit pays only P2WPKH
	/// of the owner's landing key, where a freeze of the asset binds
	/// ([`crate::landing`]), at output 0. Read and spent for the coins built
	/// under it; new coins are `landing-2`.
	Landing1,
	/// `landing-2`: `landing-1` whose landing pays the output at the spending
	/// input's own index, so two landings spent together never share one
	/// output ([`crate::landing`]).
	Landing2,
	/// `channel-1`, a leaf with a balance for each of owner and operator,
	/// replaced by a newer state both sign and settled after the exit delay
	/// ([`crate::channel`]).
	Channel1,
	/// `vtxo-2`, the ordinary holding whose collaborative path is the
	/// Simplicity program `arca/collab-2`, which also binds the coin's index
	/// and the inputs its signers name ([`crate::collab`]). Its exit is
	/// `vtxo-1`'s.
	Vtxo2,
	/// `claim-1`, a distribution's claim leaf: `vtxo-1`'s paths under the
	/// claim key, and the lapse, which after the distribution's deadline pays
	/// its return script what the holder did not take up ([`crate::claim`]).
	Claim1,
	/// `vest-1`, a vesting distribution's claim leaf: `claim-1` whose
	/// collaborative path and exit wait for the vest time `V`, in a batch
	/// without a sweep whose lowest nodes' RECLAIM waits for it too
	/// ([`crate::claim`]).
	Vest1,
}

impl Template {
	/// Every template this crate knows, in the order of their ids and
	/// versions. The operator publishes those its rounds make
	/// (`info.templates`), which leaves out `order-2`.
	pub const ALL: [Template; 14] = [Template::Vtxo1, Template::Vtxo2, Template::Board1, Template::Htlc1, Template::Htlc2, Template::Htlc3,
		Template::Htlc4, Template::Order2, Template::Order3, Template::Landing1, Template::Landing2, Template::Channel1, Template::Claim1,
		Template::Vest1];

	/// Whether a round batch's leaf record can carry this template.
	pub fn in_batch(self) -> bool {
		!matches!(self, Template::Board1 | Template::Htlc2 | Template::Htlc4)
	}

	/// The template id of `vtxo`.
	pub const VTXO: u8 = 1;
	/// The template id of `board`.
	pub const BOARD: u8 = 2;
	/// The template id of `htlc`.
	pub const HTLC: u8 = 3;
	/// The template id of `order`.
	pub const ORDER: u8 = 4;
	/// The template id of `landing`.
	pub const LANDING: u8 = 5;
	/// The template id `enclave-1` had, reserved: it decodes to
	/// [`ENCLAVE_RETIRED`] and no template takes it again.
	pub const ENCLAVE: u8 = 6;
	/// The template id of `channel`.
	pub const CHANNEL: u8 = 7;
	/// The template id of `claim`.
	pub const CLAIM: u8 = 8;
	/// The template id of `vest`.
	pub const VEST: u8 = 9;

	/// Its id in the binary form.
	pub fn id(self) -> u8 {
		match self {
			Template::Vtxo1 => Template::VTXO,
			Template::Board1 => Template::BOARD,
			Template::Htlc1 | Template::Htlc2 | Template::Htlc3 | Template::Htlc4 => Template::HTLC,
			Template::Order2 | Template::Order3 => Template::ORDER,
			Template::Landing1 | Template::Landing2 => Template::LANDING,
			Template::Channel1 => Template::CHANNEL,
			Template::Vtxo2 => Template::VTXO,
			Template::Claim1 => Template::CLAIM,
			Template::Vest1 => Template::VEST,
		}
	}

	/// Its version.
	pub fn version(self) -> u8 {
		match self {
			Template::Vtxo1 | Template::Board1 | Template::Htlc1 | Template::Landing1 | Template::Channel1
			| Template::Claim1 | Template::Vest1 => 1,
			Template::Order2 | Template::Vtxo2 | Template::Landing2 | Template::Htlc2 => 2,
			Template::Order3 | Template::Htlc3 => 3,
			Template::Htlc4 => 4,
		}
	}

	/// Its name, without the version.
	pub fn name(self) -> &'static str {
		match self {
			Template::Vtxo1 | Template::Vtxo2 => "vtxo",
			Template::Board1 => "board",
			Template::Htlc1 | Template::Htlc2 | Template::Htlc3 | Template::Htlc4 => "htlc",
			Template::Order2 | Template::Order3 => "order",
			Template::Landing1 | Template::Landing2 => "landing",
			Template::Channel1 => "channel",
			Template::Claim1 => "claim",
			Template::Vest1 => "vest",
		}
	}

	/// The template with this id and version.
	pub fn from_id(id: u8, version: u8) -> Result<Template, RecordError> {
		match (id, version) {
			(Template::VTXO, 1) => Ok(Template::Vtxo1),
			(Template::VTXO, 2) => Ok(Template::Vtxo2),
			(Template::BOARD, 1) => Ok(Template::Board1),
			(Template::HTLC, 1) => Ok(Template::Htlc1),
			(Template::HTLC, 2) => Ok(Template::Htlc2),
			(Template::HTLC, 3) => Ok(Template::Htlc3),
			(Template::HTLC, 4) => Ok(Template::Htlc4),
			(Template::ORDER, 2) => Ok(Template::Order2),
			(Template::ORDER, 3) => Ok(Template::Order3),
			(Template::LANDING, 1) => Ok(Template::Landing1),
			(Template::LANDING, 2) => Ok(Template::Landing2),
			(Template::CHANNEL, 1) => Ok(Template::Channel1),
			(Template::CLAIM, 1) => Ok(Template::Claim1),
			(Template::VEST, 1) => Ok(Template::Vest1),
			(Template::VTXO, v) => Err(RecordError::TemplateVersion { template: "vtxo".into(), version: v as u64 }),
			(Template::BOARD, v) => Err(RecordError::TemplateVersion { template: "board".into(), version: v as u64 }),
			(Template::HTLC, v) => Err(RecordError::TemplateVersion { template: "htlc".into(), version: v as u64 }),
			(Template::ORDER, v) => Err(RecordError::TemplateVersion { template: "order".into(), version: v as u64 }),
			(Template::LANDING, v) => Err(RecordError::TemplateVersion { template: "landing".into(), version: v as u64 }),
			(Template::CHANNEL, v) => Err(RecordError::TemplateVersion { template: "channel".into(), version: v as u64 }),
			(Template::ENCLAVE, _) => Err(RecordError::Retired(ENCLAVE_RETIRED)),
			(Template::CLAIM, v) => Err(RecordError::TemplateVersion { template: "claim".into(), version: v as u64 }),
			(Template::VEST, v) => Err(RecordError::TemplateVersion { template: "vest".into(), version: v as u64 }),
			(t, _) => Err(RecordError::Template(t.to_string())),
		}
	}
}

impl fmt::Display for Template {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		write!(f, "{}-{}", self.name(), self.version())
	}
}

impl FromStr for Template {
	type Err = RecordError;

	/// Reads `name-version`, as `vtxo-1`.
	fn from_str(s: &str) -> Result<Template, RecordError> {
		let (name, version) = s.rsplit_once('-').ok_or_else(|| RecordError::Template(s.into()))?;
		let canonical = !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
			&& !(version.len() > 1 && version.starts_with('0'));
		if !canonical {
			return Err(RecordError::Template(s.into()));
		}
		let known: &[Template] = match name {
			"vtxo" => &[Template::Vtxo1, Template::Vtxo2],
			"board" => &[Template::Board1],
			"htlc" => &[Template::Htlc1, Template::Htlc2, Template::Htlc3, Template::Htlc4],
			"order" => &[Template::Order2, Template::Order3],
			"landing" => &[Template::Landing1, Template::Landing2],
			"channel" => &[Template::Channel1],
			"enclave" => return Err(RecordError::Retired(ENCLAVE_RETIRED)),
			"claim" => &[Template::Claim1],
			"vest" => &[Template::Vest1],
			_ => return Err(RecordError::Template(s.into())),
		};
		match version.parse::<u64>() {
			Ok(v) if known.iter().any(|t| v == t.version() as u64) =>
				Ok(*known.iter().find(|t| v == t.version() as u64).expect("found")),
			Ok(v) => Err(RecordError::TemplateVersion { template: name.into(), version: v }),
			Err(_) => Err(RecordError::TemplateVersion { template: name.into(), version: u64::MAX }),
		}
	}
}

/// A child of a node on the path other than the one on the leaf's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sibling {
	pub value: u64,
	/// Its witness v1 program.
	pub program: [u8; 32],
}

/// A level of the path above the lowest node.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpperLevel {
	/// The index of the child on the leaf's path.
	pub index: u8,
	/// The node's reserve: its value less its children's.
	pub reserve: u64,
	/// The node's other children, in order.
	pub siblings: Vec<Sibling>,
	/// The owner's proof in the node's member tree.
	pub member: MemberProof,
}

/// The lowest node on the path: the one whose children are entries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LowestLevel {
	/// The index of the leaf's entry.
	pub index: u8,
	pub reserve: u64,
	/// The other entries, in order.
	pub siblings: Vec<Sibling>,
	/// The owners of the other entries, in order.
	pub owners: Vec<XOnlyPublicKey>,
}

/// A leaf's record. See the [module documentation](self) for its forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafRecord {
	pub template: Template,
	/// The owner's key `A`.
	pub owner: XOnlyPublicKey,
	/// The owner's contribution to the leaf's salt.
	pub owner_nonce: [u8; 32],
	/// The operator's contribution to the leaf's salt.
	pub operator_nonce: [u8; 32],
	pub exit_delay: RelativeTime,
	/// `htlc-1`'s terms: present exactly when the template is `htlc-1`.
	pub htlc: Option<HtlcTerms>,
	/// An order's terms: present exactly when the template is `order-3` or
	/// `order-2`, and landing as the version the template names.
	pub order: Option<OrderLeafTerms>,
	/// The landing: present exactly when the template is `landing-1` or
	/// `landing-2`, and landing as the template names
	/// ([`Landing::own_index`]).
	pub landing: Option<Landing>,
	/// `channel-1`'s terms: present exactly when the template is `channel-1`.
	pub channel: Option<Channel>,
	/// `claim-1`'s lapse: present exactly when the template is `claim-1`.
	pub claim: Option<Lapse>,
	/// The batch's asset.
	pub asset: AssetId,
	/// The leaf's value.
	pub value: u64,
	/// The entry's unlock hash `h`.
	pub unlock_hash: [u8; 32],
	/// The entry's reserve: the entry holds `value + entry_reserve`.
	pub entry_reserve: u64,
	/// The chain, by its genesis hash.
	pub chain: Chain,
	/// `(T, S, W, E_0 … E_K)`; `S` is the operator's key in every script.
	pub schedule: ClockSchedule,
	/// The sweeps are burn-only (an issuer-operated batch).
	pub burn: bool,
	/// The lowest node carries RECLAIM-D beside RECLAIM, so that the holders
	/// of coins paid out of round from its leaves can release it.
	pub delegated: bool,
	/// The levels above the lowest node, from the batch output down.
	pub upper: Vec<UpperLevel>,
	pub lowest: LowestLevel,
}

/// A leaf's id: see the [module documentation](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeafId(pub [u8; 32]);

impl LeafId {
	/// The id of the leaf whose witness program is `leaf_program`, at
	/// `position` (the index at each level, from the batch output down) under
	/// the batch output whose witness program is `batch_program`.
	pub fn compute(batch_program: &[u8; 32], position: &[u8], leaf_program: &[u8; 32]) -> LeafId {
		let tag = sha256(LEAF_ID_TAG);
		let mut b = Vec::with_capacity(64 + 32 + 1 + position.len() + 32);
		b.extend(tag);
		b.extend(tag);
		b.extend(batch_program);
		b.push(position.len() as u8);
		b.extend(position);
		b.extend(leaf_program);
		LeafId(sha256(&b))
	}
}

impl fmt::Display for LeafId {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		for b in self.0 {
			write!(f, "{:02x}", b)?;
		}
		Ok(())
	}
}

impl FromStr for LeafId {
	type Err = RecordError;

	/// 64 lower-case hex digits.
	fn from_str(s: &str) -> Result<LeafId, RecordError> {
		Ok(LeafId(hex32(s).ok_or_else(|| RecordError::Hex("leaf id".into()))?))
	}
}

/// 64 lower-case hex digits.
pub(crate) fn hex32(s: &str) -> Option<[u8; 32]> {
	let v = hex_lower(s)?;
	v.try_into().ok()
}

/// Lower-case hex, an even number of digits.
pub(crate) fn hex_lower(s: &str) -> Option<Vec<u8>> {
	let b = s.as_bytes();
	if b.len() % 2 != 0 {
		return None;
	}
	let digit = |c: u8| match c {
		b'0'..=b'9' => Some(c - b'0'),
		b'a'..=b'f' => Some(c - b'a' + 10),
		_ => None,
	};
	b.chunks(2).map(|p| Some(digit(p[0])? << 4 | digit(p[1])?)).collect()
}

/// Why a record does not decode, is malformed, or does not match the chain.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
	#[error(transparent)]
	Decode(#[from] DecodeError),
	#[error("unknown record format version {0}")]
	Version(u64),
	#[error("unknown leaf template {0}")]
	Template(String),
	/// A reserved number of a retired form, with the sentence that names it
	/// ([`ENCLAVE_RETIRED`]).
	#[error("{0}")]
	Retired(&'static str),
	#[error("{0} is made out of round; a batch leaf record never names it")]
	TemplateNotInBatch(Template),
	#[error("leaf template {template} has no version {version} known here")]
	TemplateVersion { template: String, version: u64 },
	#[error("a value of {0} is out of range")]
	Value(u64),
	#[error("the values on the path add up to more than {max}", max = MAX_VALUE)]
	ValueSum,
	#[error("{0} levels; a record has 1 to {max}", max = MAX_LEVELS)]
	Levels(usize),
	#[error("level {level} has {count} children; a node has 1 to {max}", max = MAX_CHILDREN)]
	Children { level: usize, count: usize },
	#[error("level {level}: index {index} is past its {count} children")]
	Index { level: usize, index: usize, count: usize },
	#[error("the lowest level names {owners} other owners for {siblings} other entries")]
	Owners { owners: usize, siblings: usize },
	#[error("level {level}: a member path of {depth} levels; it has 1 to {max}", max = MAX_DEPTH)]
	MemberDepth { level: usize, depth: usize },
	#[error("level {level}: member index {index} is not an owner's place in a tree of depth {depth}")]
	MemberIndex { level: usize, index: u32, depth: usize },
	#[error("level {level}: another child of the node carries the same script as the one on the leaf's path")]
	DuplicateChild { level: usize },
	#[error("the record is for another owner's key")]
	NotOwner,
	#[error("the record's owner nonce is not the one the wallet picked for this leaf")]
	OwnerNonce,
	#[error("the lowest level names the record's own key in another slot: one key would hold two leaves")]
	OwnKeyTwice,
	#[error("the record is for another chain than the wallet's")]
	WrongChain,
	#[error("the record names another operator key than the one the wallet was told")]
	WrongOperator,
	#[error("a notice of {notice} units; the wallet accepts {min} at least")]
	NoticeTooShort { notice: u16, min: u16 },
	#[error("the first expiry {expiry} is earlier than {earliest}, the wallet's horizon after now")]
	ExpiryTooSoon { expiry: u32, earliest: u64 },
	#[error("an exit delay of {delay} units; the wallet accepts {min} to {max}")]
	ExitDelay { delay: u16, min: u16, max: u16 },
	#[error("a path of {levels} levels; the wallet accepts {max} at most")]
	TooManyLevels { levels: usize, max: usize },
	#[error("level {level} is a node of one child; only a batch of one leaf has one")]
	OneChild { level: usize },
	#[error("level {level} holds a reserve of {reserve}; the wallet requires {min} at least")]
	NodeReserve { level: usize, reserve: u64, min: u64 },
	#[error("the entry holds a reserve of {reserve}; the wallet requires {min} at least")]
	EntryReserve { reserve: u64, min: u64 },
	#[error("the clock schedule: {0}")]
	Schedule(crate::Error),
	#[error("the order terms: {0}")]
	Order(String),
	#[error("the htlc-1 terms: {0}")]
	Htlc(crate::Error),
	#[error("the landing terms: {0}")]
	Landing(crate::landing::LandingError),
	#[error("the channel-1 terms: {0}")]
	Channel(ChannelError),
	#[error("the claim-1 terms: {0}")]
	Claim(crate::claim::LapseError),
	#[error("not JSON: {0}")]
	Json(String),
	#[error("JSON field {0}: missing, unknown or misplaced")]
	Field(String),
	#[error("JSON field {0} has the wrong type or is out of range")]
	Type(String),
	#[error("JSON field {0} is not lower-case hex of the right length")]
	Hex(String),
	#[error("JSON field {0} is not a key")]
	Key(String),
	#[error("JSON field {0} is not a canonical decimal amount")]
	Amount(String),
	#[error("the round pays no output equal to the batch output the record rebuilds")]
	BatchOutputMissing,
	#[error("the round pays the batch output the record rebuilds {0} times")]
	BatchOutputRepeated(usize),
	#[error("the output is not the batch output the record rebuilds")]
	BatchOutputMismatch,
	#[error("the batch has a sweep, and this wallet accepts only batches that never expire")]
	SweepRefused,
	#[error("the board transaction pays no output equal to the leaf the record rebuilds")]
	BoardOutputMissing,
	#[error("the board transaction pays the leaf the record rebuilds {0} times")]
	BoardOutputRepeated(usize),
	#[error(transparent)]
	Round(#[from] RoundCheckFailure),
}

impl RecordError {
	/// A short name for the kind of error, as the golden vectors name it.
	pub fn kind(&self) -> &'static str {
		use RecordError::*;
		match self {
			Decode(e) => match e {
				DecodeError::UnexpectedEnd => "end",
				DecodeError::TrailingBytes(_) => "trailing",
				DecodeError::Version(_) => "version",
				DecodeError::PolicyType(_) | DecodeError::Retired(_) => "template",
				DecodeError::Key => "key",
				DecodeError::Flag(_) => "flag",
				DecodeError::Count(_) | DecodeError::NonCanonical => "count",
				DecodeError::Time(_) => "time",
				DecodeError::Policy(_) => "count",
				DecodeError::NoSweepToken => "sweep",
			},
			Version(_) => "version",
			Template(_) | TemplateNotInBatch(_) | Retired(_) => "template",
			TemplateVersion { .. } => "template_version",
			Value(_) | ValueSum | Amount(_) => "value",
			Levels(_) | Children { .. } | Owners { .. } | MemberDepth { .. } | Schedule(_) => "count",
			Htlc(_) => "htlc",
			Landing(_) => "landing",
			Channel(_) => "channel",
			Claim(_) => "claim",
			Order(_) => "order",
			Index { .. } | MemberIndex { .. } => "index",
			DuplicateChild { .. } => "duplicate",
			NotOwner | OwnerNonce | OwnKeyTwice => "owner",
			WrongChain | WrongOperator | NoticeTooShort { .. } | ExpiryTooSoon { .. } | ExitDelay { .. }
			| TooManyLevels { .. } | OneChild { .. } | NodeReserve { .. } | EntryReserve { .. } => "policy",
			Json(_) => "json",
			Field(_) => "field",
			Type(_) => "type",
			Hex(_) => "hex",
			Key(_) => "key",
			BatchOutputMissing | BatchOutputRepeated(_) | BatchOutputMismatch => "batch_output",
			SweepRefused => "policy",
			BoardOutputMissing | BoardOutputRepeated(_) => "board_output",
			Round(_) => "round",
		}
	}
}

fn sum(a: u64, b: u64) -> Result<u64, RecordError> {
	a.checked_add(b).filter(|v| *v <= MAX_VALUE).ok_or(RecordError::ValueSum)
}

fn bounded(v: u64) -> Result<u64, RecordError> {
	if v > MAX_VALUE { Err(RecordError::Value(v)) } else { Ok(v) }
}

/// Refuses a leaf whose template and terms do not fit: a template's terms
/// present exactly for that template, and each set of terms valid for the
/// leaf's asset, value, keys and exit delay. Every kind of leaf record runs it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_template(template: Template, htlc: &Option<HtlcTerms>, order: &Option<OrderLeafTerms>,
	landing: &Option<Landing>, claim: &Option<Lapse>, asset: AssetId, value: u64, owner: &XOnlyPublicKey, operator: &XOnlyPublicKey,
	exit_delay: RelativeTime) -> Result<(), RecordError>
{
	match (template, claim) {
		(Template::Claim1, Some(l)) if htlc.is_none() && order.is_none() && landing.is_none() && l.vest.is_none() => {
			l.terms(asset, value).map_err(RecordError::Claim)?;
			return Ok(());
		},
		(Template::Vest1, Some(l)) if htlc.is_none() && order.is_none() && landing.is_none() && l.vest.is_some() => {
			l.terms(asset, value).map_err(RecordError::Claim)?;
			return Ok(());
		},
		(Template::Claim1, None) => return Err(RecordError::Template("claim-1 without its terms".into())),
		(Template::Vest1, None) => return Err(RecordError::Template("vest-1 without its terms".into())),
		(Template::Claim1, Some(_)) => return Err(RecordError::Template("claim-1 with a vest time".into())),
		(Template::Vest1, Some(_)) => return Err(RecordError::Template("vest-1 without a vest time".into())),
		(t, Some(_)) => return Err(RecordError::Template(format!("{} with another template's terms", t))),
		_ => {},
	}
	match (template, htlc, order, landing) {
		(Template::Board1 | Template::Htlc2 | Template::Htlc4, ..) =>
			return Err(RecordError::TemplateNotInBatch(template)),
		(Template::Vtxo1 | Template::Vtxo2, None, None, None) => {},
		(Template::Htlc1, Some(t), None, None) => t.check(exit_delay).map_err(RecordError::Htlc)?,
		(Template::Htlc3, Some(t), None, Some(l)) if l.own_index => {
			t.check(exit_delay).map_err(RecordError::Htlc)?;
			l.terms(asset, value).map_err(RecordError::Landing)?;
		},
		(Template::Htlc3, Some(_), None, Some(_)) =>
			return Err(RecordError::Template("htlc-3 lands at its own index, never at output 0".into())),
		(Template::Htlc3, ..) => return Err(RecordError::Template("htlc-3 needs both htlc and landing terms".into())),
		(Template::Order2 | Template::Order3, None, Some(o), None) if o.template() == template => o.check(asset, owner, operator)
			.map_err(|e| RecordError::Order(e.to_string()))?,
		(Template::Order2 | Template::Order3, None, Some(o), None) =>
			return Err(RecordError::Template(format!("{} with the terms of {}", template, o.template()))),
		(Template::Landing1 | Template::Landing2, None, None, Some(l)) if l.template() == template => {
			l.terms(asset, value).map_err(RecordError::Landing)?;
		},
		(Template::Landing1 | Template::Landing2, None, None, Some(l)) =>
			return Err(RecordError::Template(format!("{} with the landing of {}", template, l.template()))),
		(Template::Htlc1, None, ..) => return Err(RecordError::Template("htlc-1 without its terms".into())),
		(Template::Order2 | Template::Order3, _, None, _) => return Err(RecordError::Template(format!("{} without its terms", template))),
		(Template::Landing1 | Template::Landing2, _, _, None) => return Err(RecordError::Template(format!("{} without its terms", template))),
		(Template::Vtxo1, ..) => return Err(RecordError::Template("vtxo-1 with another template's terms".into())),
		(t, ..) => return Err(RecordError::Template(format!("{} with another template's terms", t))),
	}
	Ok(())
}

/// The leaf a record names. Each kind of leaf record builds it here.
#[allow(clippy::too_many_arguments)]
pub(crate) fn leaf_policy(template: Template,
	template_terms: (&Option<HtlcTerms>, &Option<OrderLeafTerms>, &Option<Landing>, &Option<Lapse>),
	owner: XOnlyPublicKey, operator: XOnlyPublicKey, salt: [u8; 32], chain: Chain, exit_delay: RelativeTime, asset: AssetId, value: u64)
	-> LeafPolicy
{
	let (htlc, order, landing, claim) = template_terms;
	LeafPolicy { lock: None, lock_landing: None,
		owner, operator, salt, chain, exit_delay,
		htlc: *htlc,
		order: *order,
		// check_template() refuses an allowance not below the value; built
		// anyway, the script is the one such a record names.
		landing: landing.map(|l| crate::landing::LandingTerms {
			program: l.program, asset, min_value: value.saturating_sub(l.allowance), own_index: l.own_index,
		}),
		channel: None,
		v2: template == Template::Vtxo2,
		// check_template() refuses a lapse that does not fit; built anyway,
		// the script is the one such a record names.
		claim: claim.as_ref().map(|l| crate::claim::LapseTerms {
			deadline: l.deadline, pin: crate::claim::script_pin(&l.return_script), asset,
			min_value: value.saturating_sub(l.allowance), vest: l.vest,
		}),
	}
}

impl LeafRecord {
	/// The number of levels on the path.
	pub fn levels(&self) -> usize {
		self.upper.len() + 1
	}

	/// The index on the path at each level, from the batch output down.
	pub fn position(&self) -> Vec<u8> {
		self.upper.iter().map(|l| l.index).chain([self.lowest.index]).collect()
	}

	/// The operator's key `S`.
	pub fn operator(&self) -> XOnlyPublicKey {
		self.schedule.operator
	}

	/// The leaf's salt, rebuilt from the two nonces.
	pub fn salt(&self) -> [u8; 32] {
		leaf_salt(&self.owner_nonce, &self.operator_nonce)
	}

	/// The check that the record is for the wallet's key and for the nonce it
	/// picked for this leaf, so the salt holds its contribution. A wallet that
	/// never repeats a nonce is then never given a leaf script it already
	/// holds. [`LeafRecord::validate`] runs it.
	pub fn check_owner(&self, owner: &XOnlyPublicKey, owner_nonce: &[u8; 32]) -> Result<(), RecordError> {
		if self.owner != *owner {
			return Err(RecordError::NotOwner);
		}
		if self.owner_nonce != *owner_nonce {
			return Err(RecordError::OwnerNonce);
		}
		Ok(())
	}

	/// Checks the record's shape: counts, indices and value bounds. Every
	/// other method that reads the path runs this first.
	pub fn check(&self) -> Result<(), RecordError> {
		if self.burn && !self.schedule.expires() {
			return Err(RecordError::Template("burn-only sweeps in a batch without a sweep".into()));
		}
		if self.template == Template::Vest1 && self.schedule.expires() {
			return Err(RecordError::Template("vest-1 in a batch with a sweep".into()));
		}
		match (self.template, &self.channel) {
			(Template::Channel1, None) => return Err(RecordError::Template("channel-1 without its terms".into())),
			(Template::Channel1, Some(c)) if self.htlc.is_none() && self.order.is_none() && self.landing.is_none()
				&& self.claim.is_none() => {
				c.terms(self.value).check(self.exit_delay).map_err(RecordError::Channel)?;
			},
			(t, Some(_)) => {
				return Err(RecordError::Template(format!("{} with another template's terms", t)))
			},
			_ => check_template(self.template, &self.htlc, &self.order, &self.landing, &self.claim, self.asset, self.value, &self.owner,
				&self.schedule.operator, self.exit_delay)?,
		}
		if self.value == 0 || self.value > MAX_VALUE {
			return Err(RecordError::Value(self.value));
		}
		bounded(self.entry_reserve)?;
		sum(self.value, self.entry_reserve)?;
		if self.levels() > MAX_LEVELS {
			return Err(RecordError::Levels(self.levels()));
		}
		let shape = |level: usize, index: u8, siblings: &[Sibling], reserve: u64| -> Result<(), RecordError> {
			let count = siblings.len() + 1;
			if count > MAX_CHILDREN {
				return Err(RecordError::Children { level, count });
			}
			if index as usize >= count {
				return Err(RecordError::Index { level, index: index as usize, count });
			}
			bounded(reserve)?;
			for s in siblings {
				bounded(s.value)?;
			}
			Ok(())
		};
		for (level, l) in self.upper.iter().enumerate() {
			shape(level, l.index, &l.siblings, l.reserve)?;
			let depth = l.member.siblings.len();
			if depth == 0 || depth > MAX_DEPTH {
				return Err(RecordError::MemberDepth { level, depth });
			}
			// Index 0 is the operator's; an owner sits past it and inside the tree.
			if l.member.index == 0 || (l.member.index as u64) >> depth != 0 {
				return Err(RecordError::MemberIndex { level, index: l.member.index, depth });
			}
		}
		let l = &self.lowest;
		shape(self.upper.len(), l.index, &l.siblings, l.reserve)?;
		if l.owners.len() != l.siblings.len() {
			return Err(RecordError::Owners { owners: l.owners.len(), siblings: l.siblings.len() });
		}
		if l.owners.contains(&self.owner) {
			return Err(RecordError::OwnKeyTwice);
		}
		Ok(())
	}

	/// The leaf's policy.
	pub fn leaf(&self) -> LeafPolicy {
		LeafPolicy {
			channel: self.channel.map(|c| c.terms(self.value)),
			..leaf_policy(self.template, (&self.htlc, &self.order, &self.landing, &self.claim), self.owner, self.schedule.operator, self.salt(), self.chain,
				self.exit_delay, self.asset, self.value)
		}
	}

	/// Rebuilds every output on the path, from the leaf up to the batch output.
	/// This checks the record's shape and its sums, not the chain.
	pub fn branch(&self) -> Result<Branch, RecordError> {
		self.check()?;
		let operator = self.schedule.operator;
		let leaf = self.leaf();
		let entry = EntryPolicy {
			unlock_hash: self.unlock_hash,
			asset: self.asset,
			value: self.value,
			leaf_program: leaf.program(),
			sweep: self.schedule.sweep_path(true, self.burn),
		};
		let entry_value = sum(self.value, self.entry_reserve)?;
		let entry_tap = entry.taproot();
		let mut child = Child::new(self.asset, entry_value, entry_tap.program());
		let levels = self.levels();
		let mut nodes = Vec::with_capacity(levels);

		// The lowest node: its owners are known, so its member tree is rebuilt.
		let l = &self.lowest;
		let level = levels - 1;
		let children = self.children(level, &l.siblings, l.index, child)?;
		let mut owners = l.owners.clone();
		owners.insert(l.index as usize, self.owner);
		let members = Members::new(operator, &owners);
		let prefix = self.chain.release_prefix(&children_hash(&children));
		let reclaim = reclaim_script(&prefix, &owners, &operator);
		let delegated = self.delegated
			.then(|| reclaim_delegated_script(&prefix, &self.chain.delegation_prefix(), &owners, &operator));
		// A batch of vest-1 leaves: every leaf vests at V, and RECLAIM waits
		// for it as their paths do.
		let lock = self.claim.as_ref().and_then(|c| c.vest).filter(|_| self.template == Template::Vest1);
		let (reclaim, delegated) = (crate::claim::vested(lock, reclaim), delegated.map(|d| crate::claim::vested(lock, d)));
		let node = BranchNode::new(
			children, l.index as usize, l.reserve, operator, members.commitment(),
			members.proof(1 + l.index as usize), self.schedule.sweep_path(level != 0, self.burn),
			Some(Reclaim { owners, prefix, script: reclaim, delegated, lock }),
		)?;
		child = Child::new(self.asset, node.value, node.program());
		nodes.push(node);

		// The levels above, bottom up.
		for (level, u) in self.upper.iter().enumerate().rev() {
			let children = self.children(level, &u.siblings, u.index, child)?;
			let node = BranchNode::new(
				children, u.index as usize, u.reserve, operator, u.member.commitment(&self.owner),
				u.member.clone(), self.schedule.sweep_path(level != 0, self.burn), None,
			)?;
			child = Child::new(self.asset, node.value, node.program());
			nodes.push(node);
		}
		nodes.reverse();
		Ok(Branch { leaf, entry, entry_value, entry_tap, nodes })
	}

	/// A node's children: the siblings with `child` at `index`. Refuses a
	/// sibling that carries the same script as `child`, which only a node
	/// script funded twice can produce.
	fn children(&self, level: usize, siblings: &[Sibling], index: u8, child: Child) -> Result<Vec<Child>, RecordError> {
		if siblings.iter().any(|s| s.program == child.program) {
			return Err(RecordError::DuplicateChild { level });
		}
		let mut children: Vec<Child> = siblings.iter().map(|s| Child::new(self.asset, s.value, s.program)).collect();
		children.insert(index as usize, child);
		Ok(children)
	}

	/// The leaf's id.
	pub fn leaf_id(&self) -> Result<LeafId, RecordError> {
		Ok(self.branch()?.leaf_id())
	}

	/// The check a wallet runs before it accepts a leaf of its own: the record
	/// is for `owner` and the `owner_nonce` the wallet picked for this leaf
	/// ([`LeafRecord::check_owner`]), within the wallet's `policy`, and it
	/// matches the round transaction that created its batch. The round pays
	/// exactly one output equal to the batch output the record rebuilds
	/// (asset, value and script), so the leaf is where the record says, and
	/// the round passes the five client checks on the token and its clock
	/// ([`check_round`]) for the record's schedule and every sweep path above
	/// the leaf, and, when an input of the round reissues the leaf's asset,
	/// every one of those sweep paths is burn-only ([`check_reissue`]).
	///
	/// Whether the round is final (its block certified and its anchor buried)
	/// is for the caller to establish.
	pub fn validate(&self, round: &Transaction, policy: &WalletPolicy, owner: &XOnlyPublicKey, owner_nonce: &[u8; 32])
		-> Result<ValidLeaf, RecordError>
	{
		self.check_owner(owner, owner_nonce)?;
		self.validate_round(round, policy)
	}

	/// [`LeafRecord::validate`] without the owner's key and nonce: for a leaf
	/// the wallet does not own, such as the start of a coin it receives,
	/// whose owner's nonce it cannot know. A wallet never accepts a leaf of its
	/// own with this alone.
	pub fn validate_round(&self, round: &Transaction, policy: &WalletPolicy) -> Result<ValidLeaf, RecordError> {
		policy.check(self)?;
		let branch = self.branch()?;
		let out = branch.batch_output();
		let found: Vec<usize> = round.output.iter().enumerate()
			.filter(|(_, o)| ExplicitOutput::from_txout(o).as_ref() == Some(&out))
			.map(|(i, _)| i)
			.collect();
		let batch_vout = match found[..] {
			[] => return Err(RecordError::BatchOutputMissing),
			[i] => i as u32,
			_ => return Err(RecordError::BatchOutputRepeated(found.len())),
		};
		// A batch without a sweep has no token or clock to check, and no
		// path that takes a coin at expiry, so a reissuance of its asset
		// gives the operator nothing to take back by script.
		if self.schedule.expires() {
			let sweeps = branch.sweeps();
			check_round(round, &self.schedule, &sweeps[0], &sweeps[1..])?;
			check_reissue(round, self.asset, &sweeps[0], &sweeps[1..])?;
		}
		Ok(ValidLeaf { leaf_id: branch.leaf_id(), round_txid: round.txid(), batch_vout, branch })
	}

	/// The wallet's look at a leaf it holds, after a rollback or at any time:
	/// `round` is the transaction the chain now has paying the leaf's batch
	/// output, and `held` what the wallet accepted. The record is checked
	/// against `round` under `policy.receipt()`, so the first expiry need only
	/// lie past the exit deadline.
	///
	/// An operator re-broadcasts a disconnected round unchanged, so the same
	/// transaction returns ([`Recheck::Same`]) and every forfeit signed for it
	/// can still be claimed. Another transaction paying the same batch output
	/// is a new round ([`Recheck::NewRound`]): the forfeits signed for the old
	/// one name a connector asset that can never be issued, so every leaf
	/// given up for it is still its owner's, and nothing the wallet signed for
	/// the old round carries over. An error means the leaf is not where the
	/// record says, or no longer meets the policy; whether to unroll depends on
	/// whether the batch output is on-chain at all.
	pub fn recheck(&self, held: &ValidLeaf, round: &Transaction, policy: &WalletPolicy) -> Result<Recheck, RecordError> {
		let valid = self.validate_round(round, &policy.receipt())?;
		Ok(if valid.round_txid == held.round_txid { Recheck::Same(valid) } else { Recheck::NewRound(valid) })
	}

	/// Checks the path alone against one output: it must be the batch output
	/// the record rebuilds. This does not check the token or the clock, which
	/// only the round transaction shows, nor the wallet's policy; a wallet
	/// accepts a leaf only after [`LeafRecord::validate`].
	pub fn validate_batch_output(&self, output: &TxOut) -> Result<Branch, RecordError> {
		let branch = self.branch()?;
		if ExplicitOutput::from_txout(output).as_ref() != Some(&branch.batch_output()) {
			return Err(RecordError::BatchOutputMismatch);
		}
		Ok(branch)
	}

	/// The binary form. Refuses a record that [`LeafRecord::check`] refuses.
	pub fn to_bytes(&self) -> Result<Vec<u8>, RecordError> {
		self.check()?;
		let mut w = Vec::with_capacity(256 + 160 * self.levels());
		let expires = self.schedule.expires();
		let version = if expires { RECORD_VERSION } else { RECORD_VERSION_NO_SWEEP };
		w.extend([version, self.template.id(), self.template.version()]);
		w.extend(self.owner.serialize());
		w.extend(self.owner_nonce);
		w.extend(self.operator_nonce);
		w.extend(self.exit_delay.units().to_le_bytes());
		if let Some(t) = &self.htlc {
			t.encode_to(&mut w);
		}
		if let Some(o) = &self.order {
			o.encode_to(&mut w);
		}
		if let Some(l) = &self.landing {
			w.extend(l.program);
			w.extend(l.allowance.to_le_bytes());
		}
		if let Some(c) = &self.channel {
			w.extend(c.capacity.to_le_bytes());
			w.extend(c.window.units().to_le_bytes());
		}
		if let Some(l) = &self.claim {
			w.extend(l.deadline.to_consensus_u32().to_le_bytes());
			w.extend(l.allowance.to_le_bytes());
			w.extend((l.return_script.len() as u16).to_le_bytes());
			w.extend(l.return_script.as_bytes());
			if self.template == Template::Vest1 {
				w.extend(l.vest.map_or(0, |v| v.to_consensus_u32()).to_le_bytes());
			}
		}
		w.extend(asset_bytes(self.asset));
		w.extend(self.value.to_le_bytes());
		w.extend(self.unlock_hash);
		w.extend(self.entry_reserve.to_le_bytes());
		w.extend(self.chain.genesis_bytes());
		w.extend(self.schedule.operator.serialize());
		if expires {
			w.extend(asset_bytes(self.schedule.token));
			w.extend(self.schedule.notice.units().to_le_bytes());
			w.push(self.burn as u8 | (self.delegated as u8) << 1);
			w.push(self.schedule.expiries().len() as u8);
			for e in self.schedule.expiries() {
				w.extend(e.to_consensus_u32().to_le_bytes());
			}
		} else {
			w.push((self.delegated as u8) << 1);
		}
		w.push(self.levels() as u8);
		let siblings = |w: &mut Vec<u8>, index: u8, reserve: u64, siblings: &[Sibling]| {
			w.extend([siblings.len() as u8 + 1, index]);
			w.extend(reserve.to_le_bytes());
			for s in siblings {
				w.extend(s.value.to_le_bytes());
				w.extend(s.program);
			}
		};
		for u in &self.upper {
			siblings(&mut w, u.index, u.reserve, &u.siblings);
			w.extend(u.member.index.to_le_bytes());
			w.push(u.member.siblings.len() as u8);
			for s in &u.member.siblings {
				w.extend(s);
			}
		}
		siblings(&mut w, self.lowest.index, self.lowest.reserve, &self.lowest.siblings);
		for o in &self.lowest.owners {
			w.extend(o.serialize());
		}
		Ok(w)
	}

	/// Reads the binary form, which must hold exactly one record.
	pub fn from_bytes(data: &[u8]) -> Result<LeafRecord, RecordError> {
		let mut r = Reader::new(data);
		let version = r.u8()?;
		if version != RECORD_VERSION && version != RECORD_VERSION_NO_SWEEP {
			return Err(RecordError::Version(version as u64));
		}
		let template_id = r.u8()?;
		let template_version = r.u8()?;
		let template = Template::from_id(template_id, template_version)?;
		if !template.in_batch() {
			return Err(RecordError::TemplateNotInBatch(template));
		}
		let owner = r.key()?;
		let owner_nonce = r.array32()?;
		let operator_nonce = r.array32()?;
		let exit_delay = r.relative_time()?;
		let htlc = match template {
			Template::Htlc1 | Template::Htlc3 => Some(HtlcTerms::decode_from(&mut r)?),
			_ => None,
		};
		// An order's terms come before the asset they sell, which the leaf's
		// own asset field names: read them, then put the asset in.
		let order_bytes = match crate::order::SeqdexVersion::of(template) {
			Some(v) => Some((r.bytes(ORDER_TERMS_BYTES)?, v)),
			None => None,
		};
		let landing = match template {
			Template::Landing1 | Template::Landing2 | Template::Htlc3 => {
				let mut program = [0u8; PROGRAM_BYTES];
				program.copy_from_slice(r.bytes(PROGRAM_BYTES)?);
				Some(Landing { program, allowance: r.u64()?, own_index: matches!(template, Template::Landing2 | Template::Htlc3) })
			},
			_ => None,
		};
		let channel = match template {
			Template::Channel1 => Some(Channel { capacity: r.u64()?, window: r.relative_time()? }),
			_ => None,
		};
		let claim = match template {
			Template::Claim1 | Template::Vest1 => {
				let deadline = r.median_time()?;
				let allowance = r.u64()?;
				let n = r.u16()? as usize;
				let return_script = Script::from(r.bytes(n)?.to_vec());
				let vest = match template {
					Template::Vest1 => Some(r.median_time()?),
					_ => None,
				};
				Some(Lapse { deadline, allowance, return_script, vest })
			},
			_ => None,
		};
		let asset = r.asset()?;
		let order = match order_bytes {
			Some((b, v)) => {
				let mut or = Reader::new(b);
				Some(OrderLeafTerms::decode_from(&mut or, asset, v)?)
			},
			None => None,
		};
		let value = r.u64()?;
		let unlock_hash = r.array32()?;
		let entry_reserve = r.u64()?;
		let chain = r.chain()?;
		let operator = r.key()?;
		let (schedule, flags) = if version == RECORD_VERSION_NO_SWEEP {
			// No token, notice or expiries; no sweep to be burn-only.
			let flags = r.u8()?;
			if flags & !2 != 0 {
				return Err(DecodeError::Flag(flags).into());
			}
			(ClockSchedule::never(operator), flags)
		} else {
			let token = r.asset()?;
			// The no-sweep token is written as format version 3 alone.
			if token == crate::clock::no_sweep_token() {
				return Err(DecodeError::NoSweepToken.into());
			}
			let notice = r.relative_time()?;
			let flags = r.u8()?;
			if flags & !3 != 0 {
				return Err(DecodeError::Flag(flags).into());
			}
			let steps = r.u8()? as usize;
			if steps == 0 || steps > MAX_STEPS {
				return Err(DecodeError::Count(steps as u64).into());
			}
			let mut expiries = Vec::with_capacity(steps);
			for _ in 0..steps {
				expiries.push(r.median_time()?);
			}
			(ClockSchedule::new_unchecked(token, operator, notice, expiries).map_err(RecordError::Schedule)?, flags)
		};
		let levels = r.u8()? as usize;
		if levels == 0 || levels > MAX_LEVELS {
			return Err(RecordError::Levels(levels));
		}
		let mut upper = Vec::with_capacity(levels - 1);
		let read_level = |r: &mut Reader, level: usize| -> Result<(u8, u64, Vec<Sibling>), RecordError> {
			let count = r.u8()? as usize;
			if count == 0 || count > MAX_CHILDREN {
				return Err(RecordError::Children { level, count });
			}
			let index = r.u8()?;
			if index as usize >= count {
				return Err(RecordError::Index { level, index: index as usize, count });
			}
			let reserve = r.u64()?;
			let mut siblings = Vec::with_capacity(count - 1);
			for _ in 1..count {
				siblings.push(Sibling { value: r.u64()?, program: r.array32()? });
			}
			Ok((index, reserve, siblings))
		};
		for level in 0..levels - 1 {
			let (index, reserve, siblings) = read_level(&mut r, level)?;
			let member_index = r.u32()?;
			let depth = r.u8()? as usize;
			if depth == 0 || depth > MAX_DEPTH {
				return Err(RecordError::MemberDepth { level, depth });
			}
			let mut path = Vec::with_capacity(depth);
			for _ in 0..depth {
				path.push(r.array32()?);
			}
			upper.push(UpperLevel { index, reserve, siblings, member: MemberProof { index: member_index, siblings: path } });
		}
		let (index, reserve, siblings) = read_level(&mut r, levels - 1)?;
		let mut owners = Vec::with_capacity(siblings.len());
		for _ in 0..siblings.len() {
			owners.push(r.key()?);
		}
		if r.remaining() != 0 {
			return Err(DecodeError::TrailingBytes(r.remaining()).into());
		}
		let record = LeafRecord {
			template, owner, owner_nonce, operator_nonce, exit_delay, htlc, order, landing, channel, claim, asset, value, unlock_hash,
			entry_reserve, chain,
			schedule, burn: flags & 1 != 0, delegated: flags & 2 != 0, upper, lowest: LowestLevel { index, reserve, siblings, owners },
		};
		record.check()?;
		Ok(record)
	}
}

/// What [`LeafRecord::validate`] returns for a leaf it accepts.
#[derive(Debug, Clone)]
pub struct ValidLeaf {
	pub leaf_id: LeafId,
	/// The round the leaf was checked against. Another transaction can pay
	/// the same batch output after a rollback (it may spend the same issuing
	/// coin); the wallet keeps this id and checks again when it changes.
	pub round_txid: Txid,
	/// The index of the batch output in the round.
	pub batch_vout: u32,
	pub branch: Branch,
}

/// What [`LeafRecord::recheck`] finds.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum Recheck {
	/// The round the leaf was accepted from pays its batch output.
	Same(ValidLeaf),
	/// Another transaction pays it: a new round.
	NewRound(ValidLeaf),
}

/// What a wallet accepts in a leaf's record, beyond its being well formed and
/// matching the chain: [`LeafRecord::validate`] refuses anything outside it.
///
/// Two moments use it. Accepting a leaf from a round ([`WalletPolicy::new`])
/// asks that the first expiry lie a whole batch lifetime ahead, less the time
/// for the round to become final. Every later look at a leaf the wallet
/// holds, and the receipt of a coin out of round, asks only that the first
/// expiry lie past the exit deadline ([`WalletPolicy::receipt`]): a leaf
/// accepted from a round passes it for most of its batch's life.
///
/// A leaf of a batch without a sweep never expires: it passes the notice
/// and expiry bounds whatever they are. A wallet that accepts only such
/// batches, as every wallet on a chain whose operators build no other kind,
/// takes [`WalletPolicy::no_sweep`], which has no horizon and refuses a
/// record of a batch with a sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalletPolicy {
	/// The wallet's own chain.
	pub chain: Chain,
	/// The operator key the wallet was told (from the server's `info`, or its
	/// configuration).
	pub operator: XOnlyPublicKey,
	/// The median time the wallet takes as now.
	pub now: MedianTime,
	/// The shortest notice `W` the wallet accepts.
	pub min_notice: RelativeTime,
	/// How long after `now` the first expiry `E_0` must lie, in seconds.
	pub horizon: u32,
	/// The bounds on the exit delay.
	pub min_exit_delay: RelativeTime,
	pub max_exit_delay: RelativeTime,
	/// The most levels a leaf's path may have: the depth of the largest batch
	/// the operator advertises. Every level adds a node transaction to the
	/// leaf's exit.
	pub max_levels: usize,
	/// The least each node on the path and the entry hold back for the fee of
	/// the transaction that spends them.
	pub min_reserve: ReserveFloor,
	/// Refuse a batch with a sweep: only batches that never expire are
	/// accepted, so `min_notice` and `horizon` are not read.
	pub refuse_sweep: bool,
}

/// The least a reserve on a leaf's path holds, in the batch asset's atoms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReserveFloor {
	/// Every node and the entry hold at least this many atoms. `Atoms(0)`
	/// accepts any reserve.
	Atoms(u64),
	/// The specification's rule at the wallet's own floor, in the batch
	/// asset's atoms per 1,000 vbytes: every node and the entry hold at least
	/// what [`crate::ReserveRule::FeeRate`] gives them at that floor and
	/// multiple, sized by the same functions the builder sizes them by
	/// ([`crate::tree::node_reserve`], [`crate::tree::entry_reserve`]). The
	/// floor is a reading of a moving input, taken later than the operator's
	/// and often at another node: a wallet that asks the operator's full
	/// multiple of its own floor refuses an honest batch whenever the floor
	/// rose by an atom since the build. A wallet asks a multiple of 1 here,
	/// that each spend on the path pays its way at its floor now, and binds
	/// the rest through the batch's published rule: its multiple, and its
	/// floor against the wallet's own now within a stated drift.
	FeeRate { floor_per_kvb: u64, multiple: u64 },
}

impl WalletPolicy {
	/// The specification's notice and exit delay, 36 hours.
	pub const SPEC_DELAY_SECONDS: u64 = 36 * 3600;
	/// The default horizon: a round's batch expires 28 days after it is
	/// created; one day of that is left for the round to become final and for
	/// the participation to complete.
	pub const DEFAULT_HORIZON: u32 = 27 * 86_400;
	/// The exit deadline, three days before the first expiry: a wallet still
	/// holding a leaf then starts its exit, so the unroll, the exit delay and a
	/// margin for an anchor rollback fit before the batch can be swept.
	pub const EXIT_DEADLINE: u32 = 3 * 86_400;
	/// The longest exit delay accepted by default, 48 hours: the exit
	/// deadline lies three days before the expiry, and the unroll and the exit
	/// delay must fit in it.
	pub const DEFAULT_MAX_EXIT_SECONDS: u64 = 48 * 3600;
	/// The default depth: the specification's largest batch, 1,024 leaves at
	/// radix 4.
	pub const DEFAULT_MAX_LEVELS: usize = 5;

	/// The policy for a wallet on `chain` served by `operator`, at `now`,
	/// accepting a leaf from a round, with the specification's parameters: a
	/// notice of at least 36 hours, a first expiry at least 27 days after now,
	/// an exit delay of 36 to 48 hours, at most five levels, and a reserve of
	/// at least one atom on every node and on the entry.
	pub fn new(chain: Chain, operator: XOnlyPublicKey, now: MedianTime) -> WalletPolicy {
		let delay = RelativeTime::from_seconds_ceil(Self::SPEC_DELAY_SECONDS).expect("36 hours is a relative time");
		WalletPolicy {
			chain, operator, now,
			min_notice: delay,
			horizon: Self::DEFAULT_HORIZON,
			min_exit_delay: delay,
			max_exit_delay: RelativeTime::from_seconds_ceil(Self::DEFAULT_MAX_EXIT_SECONDS).expect("48 hours is a relative time"),
			max_levels: Self::DEFAULT_MAX_LEVELS,
			min_reserve: ReserveFloor::Atoms(1),
			refuse_sweep: false,
		}
	}

	/// The policy for a wallet on `chain` served by `operator`, at `now`,
	/// that accepts only batches without a sweep: no first-expiry horizon,
	/// since nothing expires, and a record of a batch with a sweep refused
	/// ([`RecordError::SweepRefused`]). Every other bound is
	/// [`WalletPolicy::new`]'s; `now` still bounds the times of the unroll
	/// authorisations a coin received out of round carries. Its receipt
	/// policy is itself.
	pub fn no_sweep(chain: Chain, operator: XOnlyPublicKey, now: MedianTime) -> WalletPolicy {
		WalletPolicy { horizon: 0, refuse_sweep: true, ..WalletPolicy::new(chain, operator, now) }
	}

	/// The same policy for a leaf or a coin the wallet already holds or
	/// receives out of round, and for every re-check after a rollback: the
	/// first expiry need only lie past the exit deadline, three days after
	/// now ([`WalletPolicy::EXIT_DEADLINE`]). The acceptance horizon would
	/// refuse an honest leaf from the second day of its batch.
	pub fn receipt(self) -> WalletPolicy {
		WalletPolicy { horizon: Self::EXIT_DEADLINE, ..self }
	}

	/// Whether `delay` is within the policy's bounds on the exit delay.
	pub fn exit_delay_ok(&self, delay: RelativeTime) -> bool {
		(self.min_exit_delay.units()..=self.max_exit_delay.units()).contains(&delay.units())
	}

	fn exit_delay_error(&self, delay: RelativeTime) -> RecordError {
		RecordError::ExitDelay { delay: delay.units(), min: self.min_exit_delay.units(), max: self.max_exit_delay.units() }
	}

	/// Refuses a batch's chain, operator, notice and first expiry, and a
	/// leaf's exit delay, outside the policy: the part of [`WalletPolicy::check`]
	/// every kind of batch shares.
	pub fn check_terms(&self, chain: Chain, schedule: &ClockSchedule, exit_delay: RelativeTime) -> Result<(), RecordError> {
		if chain != self.chain {
			return Err(RecordError::WrongChain);
		}
		if schedule.operator != self.operator {
			return Err(RecordError::WrongOperator);
		}
		if !schedule.expires() {
			// Nothing expires: no notice to wait and no horizon to meet.
			return if self.exit_delay_ok(exit_delay) { Ok(()) } else { Err(self.exit_delay_error(exit_delay)) };
		}
		if self.refuse_sweep {
			return Err(RecordError::SweepRefused);
		}
		let notice = schedule.notice.units();
		if notice < self.min_notice.units() {
			return Err(RecordError::NoticeTooShort { notice, min: self.min_notice.units() });
		}
		let expiry = schedule.expiries()[0].to_consensus_u32();
		let earliest = self.now.to_consensus_u32() as u64 + self.horizon as u64;
		if (expiry as u64) < earliest {
			return Err(RecordError::ExpiryTooSoon { expiry, earliest });
		}
		if !self.exit_delay_ok(exit_delay) {
			return Err(self.exit_delay_error(exit_delay));
		}
		Ok(())
	}

	/// Refuses a record outside the policy: its chain, operator, notice, first
	/// expiry and exit delay; a path deeper than `max_levels`; a node of one
	/// child anywhere but in a batch of one leaf; and a reserve below
	/// `min_reserve` on any node of the path or on the entry.
	pub fn check(&self, record: &LeafRecord) -> Result<(), RecordError> {
		self.check_terms(record.chain, &record.schedule, record.exit_delay)?;
		let levels = record.levels();
		if levels > self.max_levels {
			return Err(RecordError::TooManyLevels { levels, max: self.max_levels });
		}
		// The builder gives every node 2 to r children; only a batch of one
		// leaf is a single node of one child.
		let children = record.upper.iter().map(|u| u.siblings.len() + 1)
			.chain([record.lowest.siblings.len() + 1]);
		if levels > 1 {
			if let Some(level) = children.clone().position(|n| n == 1) {
				return Err(RecordError::OneChild { level });
			}
		}
		let reserves: Vec<u64> = record.upper.iter().map(|u| u.reserve).chain([record.lowest.reserve]).collect();
		match self.min_reserve {
			ReserveFloor::Atoms(min) => {
				if let Some(level) = reserves.iter().position(|r| *r < min) {
					return Err(RecordError::NodeReserve { level, reserve: reserves[level], min });
				}
				if record.entry_reserve < min {
					return Err(RecordError::EntryReserve { reserve: record.entry_reserve, min });
				}
			},
			ReserveFloor::FeeRate { floor_per_kvb, multiple } => {
				let branch = record.branch()?;
				for (level, node) in branch.nodes.iter().enumerate() {
					let min = node.fee_rate_reserve(floor_per_kvb, multiple);
					if node.reserve < min {
						return Err(RecordError::NodeReserve { level, reserve: node.reserve, min });
					}
				}
				let min = branch.entry_fee_rate_reserve(floor_per_kvb, multiple);
				if record.entry_reserve < min {
					return Err(RecordError::EntryReserve { reserve: record.entry_reserve, min });
				}
			},
		}
		Ok(())
	}
}

/// A lowest node's RECLAIM: its owners, in owner order, the fixed part of
/// every release of it (`"Arca/release" ‖ genesis_hash ‖ H`), and the script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reclaim {
	pub owners: Vec<XOnlyPublicKey>,
	pub prefix: Vec<u8>,
	pub script: Script,
	/// RECLAIM-D, when the batch was built with it.
	pub delegated: Option<Script>,
	/// The vest time both wait for, in a batch of `vest-1` leaves.
	pub lock: Option<crate::time::MedianTime>,
}

impl Reclaim {
	/// The release an owner of this node signs, naming `connector`, the
	/// connector asset of the round that made the owner's new leaf
	/// ([`crate::release::Release`] builds it from the rounds themselves).
	pub fn release_message(&self, connector: AssetId) -> CsfsMessage {
		release_message(&self.prefix, connector)
	}
}

/// A node on a leaf's path, rebuilt from the record.
#[derive(Debug, Clone)]
pub struct BranchNode {
	/// Its children, at outputs `0..r-1` of its unroll.
	pub children: Vec<Child>,
	/// The child on the leaf's path.
	pub index: usize,
	pub reserve: u64,
	/// Its value: its children's and its reserve.
	pub value: u64,
	pub operator: XOnlyPublicKey,
	pub gate: GateCommitment,
	/// The owner's proof in its member tree.
	pub proof: MemberProof,
	/// Its sweep path; `None` in a batch without a sweep.
	pub sweep: Option<Sweep>,
	/// RECLAIM, on the lowest node.
	pub reclaim: Option<Reclaim>,
	unroll: Script,
	taproot: TapOutput,
}

impl BranchNode {
	#[allow(clippy::too_many_arguments)]
	fn new(
		children: Vec<Child>,
		index: usize,
		reserve: u64,
		operator: XOnlyPublicKey,
		gate: GateCommitment,
		proof: MemberProof,
		sweep: Option<Sweep>,
		reclaim: Option<Reclaim>,
	) -> Result<BranchNode, RecordError> {
		let value = children.iter().try_fold(reserve, |acc, c| sum(acc, c.value))?;
		let unroll = unroll_script(&gate, &children);
		let taproot = node_taproot_delegated(unroll.clone(), sweep.map(|s| s.script()), reclaim.as_ref().map(|r| r.script.clone()),
			reclaim.as_ref().and_then(|r| r.delegated.clone()));
		Ok(BranchNode { children, index, reserve, value, operator, gate, proof, sweep, reclaim, unroll, taproot })
	}

	/// `H`, the hash of the children's records.
	pub fn children_hash(&self) -> [u8; 32] {
		children_hash(&self.children)
	}

	pub fn unroll_script(&self) -> &Script {
		&self.unroll
	}

	/// The SWEEP leaf, when the node has one.
	pub fn sweep_script(&self) -> Option<Script> {
		self.sweep.map(|s| s.script())
	}

	pub fn taproot(&self) -> &TapOutput {
		&self.taproot
	}

	pub fn program(&self) -> [u8; 32] {
		self.taproot.program()
	}

	/// The node's output.
	pub fn output(&self) -> ExplicitOutput {
		ExplicitOutput::new(self.children[0].asset, self.value, self.taproot.script_pubkey())
	}

	/// The authorisation a member signs to let its holder unroll this node
	/// from median time `t`.
	pub fn unroll_authorisation(&self, t: MedianTime) -> CsfsMessage {
		unroll_authorisation(&self.children_hash(), t)
	}

	/// What [`crate::ReserveRule::FeeRate`] reserves on this node: `multiple`
	/// times `floor_per_kvb` for its unroll with the reserve as the fee, the
	/// witness at its full length, as the tree builder sizes it.
	pub fn fee_rate_reserve(&self, floor_per_kvb: u64, multiple: u64) -> u64 {
		let outputs = self.children.iter().map(|c| c.output().txout()).collect();
		crate::tree::node_reserve(crate::ReserveRule::FeeRate { floor_per_kvb, multiple }, &self.taproot, &self.unroll, &self.operator,
			self.gate.depth, outputs, self.children[0].asset)
	}

	/// The operator's reclaim of this node, a lowest node, at `node`:
	/// [`crate::node::reclaim_tx`] with its own value.
	pub fn reclaim_tx(
		&self,
		node: elements::OutPoint,
		connectors: &[(elements::OutPoint, TxOut)],
		outputs: &[ExplicitOutput],
		connector_to: Script,
		fee: &crate::spend::FeeSource,
	) -> Result<crate::spend::KeySpend, crate::spend::SpendError> {
		let r = self.reclaim.as_ref().ok_or(crate::Error::NoOwners)?;
		let spent = self.output().txout();
		crate::node::reclaim_tx_at(r.lock, self.taproot.clone(), r.script.clone(), (node, spent), connectors, outputs, connector_to, fee)
	}

	/// The operator's reclaim of this node by RECLAIM-D, for a node that
	/// carries it: as [`BranchNode::reclaim_tx`], finished with
	/// [`BranchNode::reclaim_delegated_items`].
	pub fn reclaim_delegated_tx(
		&self,
		node: elements::OutPoint,
		connectors: &[(elements::OutPoint, TxOut)],
		outputs: &[ExplicitOutput],
		connector_to: Script,
		fee: &crate::spend::FeeSource,
	) -> Result<crate::spend::KeySpend, crate::spend::SpendError> {
		let r = self.reclaim.as_ref().ok_or(crate::Error::NoOwners)?;
		let script = r.delegated.clone().ok_or(crate::Error::NoOwners)?;
		let spent = self.output().txout();
		crate::node::reclaim_tx_at(r.lock, self.taproot.clone(), script, (node, spent), connectors, outputs, connector_to, fee)
	}

	/// The items below RECLAIM-D: the operator's signature and one tree per
	/// owner of the node, in owner order ([`crate::node::reclaim_delegated_items`]).
	pub fn reclaim_delegated_items(&self, chain: Chain, operator_sig: &Signature, trees: &[ReleaseTree]) -> Result<Vec<Vec<u8>>, crate::Error> {
		let r = self.reclaim.as_ref().ok_or(crate::Error::NoOwners)?;
		if r.delegated.is_none() {
			return Err(crate::Error::NoOwners);
		}
		if trees.len() != r.owners.len() {
			return Err(crate::Error::ReclaimSignatures { given: trees.len(), needed: r.owners.len() });
		}
		reclaim_delegated_items(operator_sig, &r.prefix, &chain.delegation_prefix(), trees)
	}

	/// The full UNROLL witness for the owner's authorisation `sig` at `t`.
	pub fn unroll_witness(&self, sig: &Signature, t: MedianTime, owner: &XOnlyPublicKey) -> Vec<Vec<u8>> {
		self.member_unroll_witness(sig, t, owner, &self.proof)
	}

	/// The full UNROLL witness for the authorisation `sig` at `t` of another
	/// member, `key`, whose proof is `proof`.
	pub fn member_unroll_witness(&self, sig: &Signature, t: MedianTime, key: &XOnlyPublicKey, proof: &MemberProof) -> Vec<Vec<u8>> {
		let mut below = vec![sig.as_ref().to_vec(), t.script_bytes()];
		below.extend(proof.witness_items(key));
		self.taproot.witness(&self.unroll, below)
	}
}

/// Every output on a leaf's path, rebuilt from its record.
#[derive(Debug, Clone)]
pub struct Branch {
	pub leaf: LeafPolicy,
	pub entry: EntryPolicy,
	/// The entry's value: the leaf's value and the entry's reserve.
	pub entry_value: u64,
	entry_tap: TapOutput,
	/// The nodes from the batch output down to the lowest node.
	pub nodes: Vec<BranchNode>,
}

impl Branch {
	/// The batch output.
	pub fn batch_output(&self) -> ExplicitOutput {
		self.nodes[0].output()
	}

	/// The index on the path at each level, from the batch output down.
	pub fn position(&self) -> Vec<u8> {
		self.nodes.iter().map(|n| n.index as u8).collect()
	}

	pub fn leaf_id(&self) -> LeafId {
		LeafId::compute(&self.nodes[0].program(), &self.position(), &self.leaf.program())
	}

	/// The entry's output.
	pub fn entry_output(&self) -> ExplicitOutput {
		ExplicitOutput::new(self.entry.asset, self.entry_value, self.entry_tap.script_pubkey())
	}

	/// The leaf's output.
	pub fn leaf_output(&self) -> ExplicitOutput {
		ExplicitOutput::new(self.entry.asset, self.entry.value, self.leaf.script_pubkey())
	}

	/// What [`crate::ReserveRule::FeeRate`] reserves on the entry: `multiple`
	/// times `floor_per_kvb` for its unlock into the leaf with the reserve as
	/// the fee.
	pub fn entry_fee_rate_reserve(&self, floor_per_kvb: u64, multiple: u64) -> u64 {
		crate::tree::entry_reserve(crate::ReserveRule::FeeRate { floor_per_kvb, multiple }, &self.entry, self.leaf_output().txout())
	}

	/// The sweep path of every output above the leaf: each node's, then the
	/// entry's; empty for a batch without a sweep.
	pub fn sweeps(&self) -> Vec<Sweep> {
		self.nodes.iter().map(|n| n.sweep).chain([self.entry.sweep]).flatten().collect()
	}
}
