//! Binary encodings of the policies and the clock schedule.
//!
//! A server stores and serves these, and a client decodes them from the
//! server or a mirror, so every decoder takes untrusted bytes. Decoding
//! refuses anything that does not re-encode to the same bytes: a key that is
//! not a valid x-only point, a height where a median time belongs, a zero
//! delay, a count out of range, a flag byte other than 0 or 1, a
//! non-canonical length, and trailing bytes.
//!
//! Integers are little-endian. Counts of owners use Bitcoin's compact size,
//! in its shortest form.
//!
//! | Type | Encoding |
//! |---|---|
//! | [`Policy`] | version `0x01`, a type byte (1 a `vtxo-1` leaf, 6 an `htlc-1` leaf, 8 an `order-2` leaf, 9 a `landing-1` leaf, 10 a `channel-1` leaf, 11 reserved (it reads as `ENCLAVE_RETIRED`), 12 a `vtxo-2` leaf, 13 an `order-3` leaf, 15 a `claim-1` leaf, 16 a `vest-1` leaf, 20 a `landing-2` leaf, 21 an `htlc-2` leaf, 22 an `htlc-3` leaf, 23 an `htlc-4` leaf; 5 a checkpoint, 14 a `vtxo-2` coin's checkpoint, 17 a checkpoint with its owner's exit, 18 a `vtxo-2` coin's checkpoint with its owner's exit, 19 a landing coin's checkpoint with its landing, at the spending input's own index), then the policy |
//! | [`ClockSchedule`] | version `0x01`, `T` (32), `S` (32), `W` units (u16), step count (u8, 1 to 64), each `E` (u32) |
//! | [`LeafPolicy`] | `A`, `S`, salt, genesis hash (32 each), exit delay units (u16); for `htlc-1` then direction (u8: 0 send, 1 receive), payment hash (32), timeout (u32), operator delay units (u16); for `landing-1` and `landing-2` then the landing program (20), the asset (32) and the least the landing pays (u64); for `channel-1` then the value (u64), the operator's opening balance (u64) and the credit window units (u16); for `claim-1` then the deadline (u32), the return script's pin (32), the asset (32) and the least the lapse pays (u64); for `vest-1` the same, then the vest time (u32); for `htlc-2` then the payment hash (32), the timeout (u32), the refunder `P` (32) and its delay units (u16); for `htlc-3` then `htlc-1`'s fields, the landing program (20), the asset (32) and the least the landing pays (u64, 1 to `MAX_VALUE`); for `htlc-4` then `htlc-2`'s fields, the payee landing program (20), the payer landing program (20), the asset (32) and the least the landing pays (u64, 1 to `MAX_VALUE`) |
//! | [`NodePolicy`] | child count (u8, 1 to 6), each child (asset 32, value u64, program 32), `S`, owner count (compact size), owners, sweep, reclaim flag (u8: 0 none, 1 RECLAIM, 2 RECLAIM behind a vest time) and, when set, the genesis hash, then for 2 the vest time (u32) |
//! | [`EntryPolicy`] | unlock hash, asset (32 each), value (u64), leaf program (32), sweep |
//! | [`ForfeitPolicy`] | unlock hash, `A`, `S` (32 each), refund delay units (u16), the leaf id given up (32), the connector asset (32) |
//! | [`CheckpointPolicy`] | `A`, `S`, salt, genesis hash (32 each), sweep; with its owner's exit (types 17, 18 and 19) then the exit delay units (u16); for type 19 then the landing program (20), the asset (32) and the least the landing pays (u64) |
//! | [`OffboardPolicy`] | unlock hash (32), destination asset (32), value (u64), script length (compact size, at most 10,000), script, `S` (32), reclaim delay units (u16) |
//! | [`Sweep`] | `T`, `R` program, `S` (32 each), flags (u8: bit 0 notice, bit 1 burn), and the notice units (u16) when bit 0 is set |
//! | No sweep, where a policy above holds its sweep | the no-sweep token ([`crate::clock::no_sweep_token`], 32), alone: no sweep names it |
//!
//! Asset ids and the genesis hash are in internal byte order.

use elements::hashes::Hash;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, BlockHash};

use crate::clock::{ClockSchedule, MAX_STEPS};
use crate::gate::MAX_OWNERS;
use crate::htlc::{HtlcDirection, HtlcTerms};
use crate::message::Chain;
use crate::order::OrderLeafTerms;
use crate::node::MAX_CHILDREN;
use crate::script::{asset_bytes, Child};
use crate::sweep::Sweep;
use crate::time::{MedianTime, RelativeTime};
use crate::offboard::MAX_DESTINATION;
use crate::script::ExplicitOutput;
use crate::{CheckpointPolicy, EntryPolicy, ForfeitPolicy, LeafPolicy, NodePolicy, OffboardPolicy};

/// The encoding version this crate writes and reads.
pub const VERSION: u8 = 0x01;

/// Why bytes do not decode.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
	#[error("the data ends early")]
	UnexpectedEnd,
	#[error("{0} bytes follow the encoded value")]
	TrailingBytes(usize),
	#[error("unknown encoding version {0}")]
	Version(u8),
	#[error("unknown policy type {0}")]
	PolicyType(u8),
	/// A reserved number of a retired form, with the sentence that names it
	/// ([`crate::ENCLAVE_RETIRED`]).
	#[error("{0}")]
	Retired(&'static str),
	#[error("not a valid x-only public key")]
	Key,
	#[error("a sweep names the no-sweep token, which only marks an output without a sweep")]
	NoSweepToken,
	#[error("invalid flag byte {0:#x}")]
	Flag(u8),
	#[error("a count of {0} is out of range")]
	Count(u64),
	#[error("a compact size is not in its shortest form")]
	NonCanonical,
	#[error(transparent)]
	Time(#[from] crate::time::TimeError),
	#[error(transparent)]
	Policy(#[from] crate::Error),
}

/// A cursor over bytes being decoded.
pub struct Reader<'a> {
	data: &'a [u8],
}

impl<'a> Reader<'a> {
	pub fn new(data: &'a [u8]) -> Reader<'a> {
		Reader { data }
	}

	pub fn remaining(&self) -> usize {
		self.data.len()
	}

	pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
		if self.data.len() < n {
			return Err(DecodeError::UnexpectedEnd);
		}
		let (head, tail) = self.data.split_at(n);
		self.data = tail;
		Ok(head)
	}

	pub fn u8(&mut self) -> Result<u8, DecodeError> {
		Ok(self.bytes(1)?[0])
	}

	pub fn u16(&mut self) -> Result<u16, DecodeError> {
		Ok(u16::from_le_bytes(self.bytes(2)?.try_into().unwrap()))
	}

	pub fn u32(&mut self) -> Result<u32, DecodeError> {
		Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
	}

	pub fn u64(&mut self) -> Result<u64, DecodeError> {
		Ok(u64::from_le_bytes(self.bytes(8)?.try_into().unwrap()))
	}

	pub fn array32(&mut self) -> Result<[u8; 32], DecodeError> {
		Ok(self.bytes(32)?.try_into().unwrap())
	}

	pub fn key(&mut self) -> Result<XOnlyPublicKey, DecodeError> {
		XOnlyPublicKey::from_slice(self.bytes(32)?).map_err(|_| DecodeError::Key)
	}

	pub fn asset(&mut self) -> Result<AssetId, DecodeError> {
		Ok(AssetId::from_byte_array(self.array32()?))
	}

	pub fn flag(&mut self) -> Result<bool, DecodeError> {
		match self.u8()? {
			0 => Ok(false),
			1 => Ok(true),
			f => Err(DecodeError::Flag(f)),
		}
	}

	/// Bitcoin's compact size, in its shortest form only.
	pub fn compact_size(&mut self) -> Result<u64, DecodeError> {
		let n = match self.u8()? {
			0xfd => {
				let n = self.u16()? as u64;
				if n < 0xfd { return Err(DecodeError::NonCanonical); }
				n
			},
			0xfe => {
				let n = self.u32()? as u64;
				if n <= 0xffff { return Err(DecodeError::NonCanonical); }
				n
			},
			0xff => {
				let n = self.u64()?;
				if n <= 0xffff_ffff { return Err(DecodeError::NonCanonical); }
				n
			},
			b => b as u64,
		};
		Ok(n)
	}

	pub fn median_time(&mut self) -> Result<MedianTime, DecodeError> {
		Ok(MedianTime::from_consensus(self.u32()?)?)
	}

	pub fn relative_time(&mut self) -> Result<RelativeTime, DecodeError> {
		Ok(RelativeTime::from_units(self.u16()?)?)
	}

	pub fn chain(&mut self) -> Result<Chain, DecodeError> {
		Ok(Chain::new(BlockHash::from_byte_array(self.array32()?)))
	}

}

pub(crate) fn write_compact_size(w: &mut Vec<u8>, n: u64) {
	match n {
		0..=0xfc => w.push(n as u8),
		0xfd..=0xffff => { w.push(0xfd); w.extend((n as u16).to_le_bytes()); },
		0x1_0000..=0xffff_ffff => { w.push(0xfe); w.extend((n as u32).to_le_bytes()); },
		_ => { w.push(0xff); w.extend(n.to_le_bytes()); },
	}
}

/// A value with a canonical binary encoding.
pub trait Encoding: Sized {
	fn encode_to(&self, w: &mut Vec<u8>);
	fn decode_from(r: &mut Reader) -> Result<Self, DecodeError>;

	fn encode(&self) -> Vec<u8> {
		let mut w = vec![];
		self.encode_to(&mut w);
		w
	}

	/// Decodes `data`, which must hold exactly one value.
	fn decode(data: &[u8]) -> Result<Self, DecodeError> {
		let mut r = Reader::new(data);
		let v = Self::decode_from(&mut r)?;
		if r.remaining() != 0 {
			return Err(DecodeError::TrailingBytes(r.remaining()));
		}
		Ok(v)
	}
}

/// The sweep path of a node, an entry or a checkpoint: a [`Sweep`], or for an
/// output of a batch without a sweep the no-sweep token alone.
fn encode_sweep_path(w: &mut Vec<u8>, sweep: Option<&Sweep>) {
	match sweep {
		Some(s) => s.encode_to(w),
		None => w.extend(asset_bytes(crate::clock::no_sweep_token())),
	}
}

fn decode_sweep_path(r: &mut Reader) -> Result<Option<Sweep>, DecodeError> {
	let token = r.asset()?;
	if token == crate::clock::no_sweep_token() {
		return Ok(None);
	}
	Sweep::decode_rest(token, r).map(Some)
}

impl Sweep {
	fn decode_rest(token: AssetId, r: &mut Reader) -> Result<Sweep, DecodeError> {
		let r_program = r.array32()?;
		let operator = r.key()?;
		let flags = r.u8()?;
		if flags & !0b11 != 0 {
			return Err(DecodeError::Flag(flags));
		}
		let notice = if flags & 1 != 0 { Some(r.relative_time()?) } else { None };
		Ok(Sweep { token, r_program, operator, notice, burn: flags & 2 != 0 })
	}
}

impl Encoding for Sweep {
	fn encode_to(&self, w: &mut Vec<u8>) {
		w.extend(asset_bytes(self.token));
		w.extend(self.r_program);
		w.extend(self.operator.serialize());
		w.push(self.notice.is_some() as u8 | (self.burn as u8) << 1);
		if let Some(n) = self.notice {
			w.extend(n.units().to_le_bytes());
		}
	}

	fn decode_from(r: &mut Reader) -> Result<Sweep, DecodeError> {
		let token = r.asset()?;
		if token == crate::clock::no_sweep_token() {
			return Err(DecodeError::NoSweepToken);
		}
		Sweep::decode_rest(token, r)
	}
}

impl Encoding for ClockSchedule {
	fn encode_to(&self, w: &mut Vec<u8>) {
		w.push(VERSION);
		w.extend(asset_bytes(self.token));
		w.extend(self.operator.serialize());
		w.extend(self.notice.units().to_le_bytes());
		w.push(self.expiries().len() as u8);
		for e in self.expiries() {
			w.extend(e.to_consensus_u32().to_le_bytes());
		}
	}

	/// Decodes a published schedule as it is, backwards or not: refusing a
	/// dishonest schedule is the client check's job ([`crate::check_round`]).
	fn decode_from(r: &mut Reader) -> Result<ClockSchedule, DecodeError> {
		let v = r.u8()?;
		if v != VERSION {
			return Err(DecodeError::Version(v));
		}
		let token = r.asset()?;
		let operator = r.key()?;
		let notice = r.relative_time()?;
		let n = r.u8()? as usize;
		if n == 0 || n > MAX_STEPS {
			return Err(DecodeError::Count(n as u64));
		}
		let mut expiries = Vec::with_capacity(n);
		for _ in 0..n {
			expiries.push(r.median_time()?);
		}
		Ok(ClockSchedule::new_unchecked(token, operator, notice, expiries)?)
	}
}

/// A leaf: `vtxo-1`'s fields, then `htlc-1`'s terms when it carries them,
/// or an order's (`order-3`, `order-2`): the asset it sells and its terms. Decoding reads a
/// `vtxo-1` leaf; [`Policy`] reads any, by its type byte.
impl Encoding for LeafPolicy {
	fn encode_to(&self, w: &mut Vec<u8>) {
		w.extend(self.owner.serialize());
		w.extend(self.operator.serialize());
		w.extend(self.salt);
		w.extend(self.chain.genesis_bytes());
		w.extend(self.exit_delay.units().to_le_bytes());
		if let Some(t) = &self.htlc {
			t.encode_to(w);
		}
		if let Some(o) = &self.order {
			w.extend(asset_bytes(o.landed.terms.asset_a));
			o.encode_to(w);
		}
		if let Some(l) = &self.landing {
			w.extend(l.program);
			w.extend(asset_bytes(l.asset));
			w.extend(l.min_value.to_le_bytes());
		}
		if let Some(c) = &self.channel {
			w.extend(c.value.to_le_bytes());
			w.extend(c.capacity.to_le_bytes());
			w.extend(c.window.units().to_le_bytes());
		}
		if let Some(t) = &self.lock {
			t.encode_to(w);
		}
		if let Some(l) = &self.lock_landing {
			w.extend(l.payee_program);
			w.extend(l.payer_program);
			w.extend(asset_bytes(l.asset));
			w.extend(l.min_value.to_le_bytes());
		}
		if let Some(c) = &self.claim {
			w.extend(c.deadline.to_consensus_u32().to_le_bytes());
			w.extend(c.pin);
			w.extend(asset_bytes(c.asset));
			w.extend(c.min_value.to_le_bytes());
			if let Some(v) = c.vest {
				w.extend(v.to_consensus_u32().to_le_bytes());
			}
		}
	}

	fn decode_from(r: &mut Reader) -> Result<LeafPolicy, DecodeError> {
		Ok(LeafPolicy { claim: None,
			owner: r.key()?,
			operator: r.key()?,
			salt: r.array32()?,
			chain: r.chain()?,
			exit_delay: r.relative_time()?,
			htlc: None,
			order: None,
			landing: None,
			channel: None, v2: false, lock: None, lock_landing: None,
		})
	}
}

/// `htlc-1`'s terms: direction (u8), payment hash (32), timeout (u32),
/// operator delay units (u16).
impl Encoding for HtlcTerms {
	fn encode_to(&self, w: &mut Vec<u8>) {
		w.push(self.direction.byte());
		w.extend(self.payment_hash);
		w.extend(self.timeout.to_consensus_u32().to_le_bytes());
		w.extend(self.operator_delay.units().to_le_bytes());
	}

	fn decode_from(r: &mut Reader) -> Result<HtlcTerms, DecodeError> {
		let b = r.u8()?;
		let direction = HtlcDirection::from_byte(b).ok_or(DecodeError::Flag(b))?;
		Ok(HtlcTerms {
			direction,
			payment_hash: r.array32()?,
			timeout: r.median_time()?,
			operator_delay: r.relative_time()?,
		})
	}
}

impl Encoding for NodePolicy {
	fn encode_to(&self, w: &mut Vec<u8>) {
		w.push(self.children().len() as u8);
		for c in self.children() {
			w.extend(asset_bytes(c.asset));
			w.extend(c.value.to_le_bytes());
			w.extend(c.program);
		}
		w.extend(self.operator().serialize());
		write_compact_size(w, self.owners().len() as u64);
		for o in self.owners() {
			w.extend(o.serialize());
		}
		encode_sweep_path(w, self.sweep());
		match (self.reclaim_chain(), self.reclaim_lock()) {
			(None, _) => w.push(0),
			(Some(c), None) => { w.push(1); w.extend(c.genesis_bytes()); },
			(Some(c), Some(v)) => { w.push(2); w.extend(c.genesis_bytes()); w.extend(v.to_consensus_u32().to_le_bytes()); },
		}
	}

	fn decode_from(r: &mut Reader) -> Result<NodePolicy, DecodeError> {
		let n = r.u8()? as usize;
		if n == 0 || n > MAX_CHILDREN {
			return Err(DecodeError::Count(n as u64));
		}
		let mut children = Vec::with_capacity(n);
		for _ in 0..n {
			children.push(Child { asset: r.asset()?, value: r.u64()?, program: r.array32()? });
		}
		let operator = r.key()?;
		let owners_n = r.compact_size()?;
		// Each owner takes 32 bytes: refuse a count the data cannot hold
		// before allocating for it.
		if owners_n > MAX_OWNERS as u64 || owners_n.saturating_mul(32) > r.remaining() as u64 {
			return Err(DecodeError::Count(owners_n));
		}
		let mut owners = Vec::with_capacity(owners_n as usize);
		for _ in 0..owners_n {
			owners.push(r.key()?);
		}
		let sweep = decode_sweep_path(r)?;
		let (reclaim, lock) = match r.u8()? {
			0 => (None, None),
			1 => (Some(r.chain()?), None),
			2 => (Some(r.chain()?), Some(r.median_time()?)),
			f => return Err(DecodeError::Flag(f)),
		};
		let p = NodePolicy::new(children, operator, owners, sweep, reclaim)?;
		Ok(match lock {
			Some(v) => p.with_reclaim_lock(v)?,
			None => p,
		})
	}
}

impl Encoding for EntryPolicy {
	fn encode_to(&self, w: &mut Vec<u8>) {
		w.extend(self.unlock_hash);
		w.extend(asset_bytes(self.asset));
		w.extend(self.value.to_le_bytes());
		w.extend(self.leaf_program);
		encode_sweep_path(w, self.sweep.as_ref());
	}

	fn decode_from(r: &mut Reader) -> Result<EntryPolicy, DecodeError> {
		Ok(EntryPolicy {
			unlock_hash: r.array32()?,
			asset: r.asset()?,
			value: r.u64()?,
			leaf_program: r.array32()?,
			sweep: decode_sweep_path(r)?,
		})
	}
}

impl Encoding for ForfeitPolicy {
	fn encode_to(&self, w: &mut Vec<u8>) {
		w.extend(self.unlock_hash);
		w.extend(self.owner.serialize());
		w.extend(self.operator.serialize());
		w.extend(self.refund_delay.units().to_le_bytes());
		w.extend(self.leaf_id.0);
		w.extend(asset_bytes(self.connector));
	}

	fn decode_from(r: &mut Reader) -> Result<ForfeitPolicy, DecodeError> {
		Ok(ForfeitPolicy {
			unlock_hash: r.array32()?,
			owner: r.key()?,
			operator: r.key()?,
			refund_delay: r.relative_time()?,
			leaf_id: crate::record::LeafId(r.array32()?),
			connector: r.asset()?,
		})
	}
}

impl Encoding for CheckpointPolicy {
	fn encode_to(&self, w: &mut Vec<u8>) {
		w.extend(self.owner.serialize());
		w.extend(self.operator.serialize());
		w.extend(self.salt);
		w.extend(self.chain.genesis_bytes());
		encode_sweep_path(w, self.sweep.as_ref());
	}

	fn decode_from(r: &mut Reader) -> Result<CheckpointPolicy, DecodeError> {
		Ok(CheckpointPolicy {
			owner: r.key()?,
			operator: r.key()?,
			salt: r.array32()?,
			chain: r.chain()?,
			sweep: decode_sweep_path(r)?, v2: false, exit: None,
		})
	}
}

impl Encoding for OffboardPolicy {
	fn encode_to(&self, w: &mut Vec<u8>) {
		w.extend(self.unlock_hash);
		w.extend(asset_bytes(self.destination.asset));
		w.extend(self.destination.value.to_le_bytes());
		let spk = self.destination.script_pubkey.as_bytes();
		write_compact_size(w, spk.len() as u64);
		w.extend(spk);
		w.extend(self.operator.serialize());
		w.extend(self.reclaim_delay.units().to_le_bytes());
	}

	fn decode_from(r: &mut Reader) -> Result<OffboardPolicy, DecodeError> {
		let unlock_hash = r.array32()?;
		let asset = r.asset()?;
		let value = r.u64()?;
		let len = r.compact_size()?;
		if len > MAX_DESTINATION as u64 {
			return Err(DecodeError::Count(len));
		}
		let script = elements::Script::from(r.bytes(len as usize)?.to_vec());
		Ok(OffboardPolicy {
			unlock_hash,
			destination: ExplicitOutput::new(asset, value, script),
			operator: r.key()?,
			reclaim_delay: r.relative_time()?,
		})
	}
}

/// Any of the output policies, tagged with its type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Policy {
	/// A leaf, `vtxo-1`, `vtxo-2`, `htlc-1`, `htlc-2`, `htlc-3`, `htlc-4`,
	/// `order-3`, `order-2`, `landing-1`, `landing-2`, `channel-1`, `claim-1`
	/// or `vest-1`.
	Leaf(LeafPolicy),
	Node(NodePolicy),
	Entry(EntryPolicy),
	Forfeit(ForfeitPolicy),
	Checkpoint(CheckpointPolicy),
	Offboard(OffboardPolicy),
}

impl Policy {
	/// The scriptPubKey of the output the policy describes.
	pub fn script_pubkey(&self) -> elements::Script {
		match self {
			Policy::Leaf(p) => p.script_pubkey(),
			Policy::Node(p) => p.script_pubkey(),
			Policy::Entry(p) => p.script_pubkey(),
			Policy::Forfeit(p) => p.script_pubkey(),
			Policy::Checkpoint(p) => p.script_pubkey(),
			Policy::Offboard(p) => p.script_pubkey(),
		}
	}
}

impl Encoding for Policy {
	fn encode_to(&self, w: &mut Vec<u8>) {
		w.push(VERSION);
		match self {
			Policy::Leaf(p) => {
				// The type follows the leaf's template, so the two never disagree.
				w.push(match p.template() {
					crate::Template::Channel1 => 10,
					crate::Template::Order2 => 8,
					crate::Template::Order3 => 13,
					crate::Template::Landing1 => 9,
					crate::Template::Landing2 => 20,
					crate::Template::Htlc1 => 6,
					crate::Template::Htlc2 => 21,
					crate::Template::Htlc3 => 22,
					crate::Template::Htlc4 => 23,
					crate::Template::Vtxo2 => 12,
					crate::Template::Claim1 => 15,
					crate::Template::Vest1 => 16,
					crate::Template::Vtxo1 | crate::Template::Board1 => 1,
				});
				p.encode_to(w)
			},
			Policy::Node(p) => { w.push(2); p.encode_to(w) },
			Policy::Entry(p) => { w.push(3); p.encode_to(w) },
			Policy::Forfeit(p) => { w.push(4); p.encode_to(w) },
			Policy::Checkpoint(p) => {
				let landing = p.exit.and_then(|e| e.landing);
				w.push(match (p.v2, p.exit.is_some(), landing.is_some()) {
					(false, false, _) => 5, (true, false, _) => 14, (false, true, false) => 17, (true, true, false) => 18, (_, true, true) => 19,
				});
				p.encode_to(w);
				if let Some(e) = p.exit {
					w.extend(e.delay.units().to_le_bytes());
				}
				if let Some(l) = landing {
					w.extend(l.program);
					w.extend(asset_bytes(l.asset));
					w.extend(l.min_value.to_le_bytes());
				}
			},
			Policy::Offboard(p) => { w.push(7); p.encode_to(w) },
		}
	}

	fn decode_from(r: &mut Reader) -> Result<Policy, DecodeError> {
		let v = r.u8()?;
		if v != VERSION {
			return Err(DecodeError::Version(v));
		}
		let ty = r.u8()?;
		Ok(match ty {
			1 => Policy::Leaf(LeafPolicy::decode_from(r)?),
			2 => Policy::Node(NodePolicy::decode_from(r)?),
			3 => Policy::Entry(EntryPolicy::decode_from(r)?),
			4 => Policy::Forfeit(ForfeitPolicy::decode_from(r)?),
			5 => Policy::Checkpoint(CheckpointPolicy::decode_from(r)?),
			6 => {
				let mut p = LeafPolicy::decode_from(r)?;
				let t = HtlcTerms::decode_from(r)?;
				t.check(p.exit_delay)?;
				p.htlc = Some(t);
				Policy::Leaf(p)
			},
			7 => Policy::Offboard(OffboardPolicy::decode_from(r)?),
			21 => {
				let mut p = LeafPolicy::decode_from(r)?;
				p.lock = Some(crate::lock::LockTerms::decode_from(r)?);
				// The keys only: a policy's encoding names any lock the
				// scripts hold; a receiver checks a purchase's delays
				// ([`crate::LockPolicy::check_purchase`]).
				p.lock_policy().expect("set").check().map_err(|e| DecodeError::Policy(crate::Error::Lock(e)))?;
				Policy::Leaf(p)
			},
			22 => {
				let mut p = LeafPolicy::decode_from(r)?;
				let t = HtlcTerms::decode_from(r)?;
				t.check(p.exit_delay)?;
				let mut program = [0u8; crate::landing::PROGRAM_BYTES];
				program.copy_from_slice(r.bytes(crate::landing::PROGRAM_BYTES)?);
				let asset = r.asset()?;
				let min_value = r.u64()?;
				if min_value == 0 || min_value > crate::record::MAX_VALUE {
					return Err(DecodeError::Count(min_value));
				}
				p.htlc = Some(t);
				p.landing = Some(crate::landing::LandingTerms { program, asset, min_value, own_index: true });
				Policy::Leaf(p)
			},
			23 => {
				let mut p = LeafPolicy::decode_from(r)?;
				p.lock = Some(crate::lock::LockTerms::decode_from(r)?);
				let mut payee_program = [0u8; crate::landing::PROGRAM_BYTES];
				payee_program.copy_from_slice(r.bytes(crate::landing::PROGRAM_BYTES)?);
				let mut payer_program = [0u8; crate::landing::PROGRAM_BYTES];
				payer_program.copy_from_slice(r.bytes(crate::landing::PROGRAM_BYTES)?);
				let asset = r.asset()?;
				let min_value = r.u64()?;
				if min_value == 0 || min_value > crate::record::MAX_VALUE {
					return Err(DecodeError::Count(min_value));
				}
				p.lock_landing = Some(crate::lock::LockLanding { payee_program, payer_program, asset, min_value });
				p.lock_policy().expect("set").check().map_err(|e| DecodeError::Policy(crate::Error::Lock(e)))?;
				Policy::Leaf(p)
			},
			t @ (8 | 13) => {
				let mut p = LeafPolicy::decode_from(r)?;
				let asset = r.asset()?;
				let version = if t == 13 { crate::order::SeqdexVersion::V2 } else { crate::order::SeqdexVersion::V1 };
				let o = OrderLeafTerms::decode_from(r, asset, version)?;
				o.check(asset, &p.owner, &p.operator).map_err(|e| DecodeError::Policy(crate::Error::OrderTerms(e.to_string())))?;
				p.order = Some(o);
				Policy::Leaf(p)
			},
			t @ (9 | 20) => {
				let mut p = LeafPolicy::decode_from(r)?;
				let mut program = [0u8; crate::landing::PROGRAM_BYTES];
				program.copy_from_slice(r.bytes(crate::landing::PROGRAM_BYTES)?);
				let asset = r.asset()?;
				let min_value = r.u64()?;
				if min_value == 0 || min_value > crate::record::MAX_VALUE {
					return Err(DecodeError::Count(min_value));
				}
				p.landing = Some(crate::landing::LandingTerms { program, asset, min_value, own_index: t == 20 });
				Policy::Leaf(p)
			},
			10 => {
				let mut p = LeafPolicy::decode_from(r)?;
				let t = crate::channel::ChannelTerms { value: r.u64()?, capacity: r.u64()?, window: r.relative_time()? };
				if t.check(p.exit_delay).is_err() {
					return Err(DecodeError::Count(t.capacity));
				}
				p.channel = Some(t);
				Policy::Leaf(p)
			},
			// `enclave-1`'s type, reserved.
			11 => return Err(DecodeError::Retired(crate::ENCLAVE_RETIRED)),
			12 => Policy::Leaf(LeafPolicy { v2: true, ..LeafPolicy::decode_from(r)? }),
			14 => Policy::Checkpoint(CheckpointPolicy { v2: true, ..CheckpointPolicy::decode_from(r)? }),
			t @ (17 | 18) => {
				let p = CheckpointPolicy::decode_from(r)?;
				Policy::Checkpoint(CheckpointPolicy { v2: t == 18, exit: Some(crate::CheckpointExit::plain(r.relative_time()?)), ..p })
			},
			19 => {
				let p = CheckpointPolicy::decode_from(r)?;
				let delay = r.relative_time()?;
				let mut program = [0u8; crate::landing::PROGRAM_BYTES];
				program.copy_from_slice(r.bytes(crate::landing::PROGRAM_BYTES)?);
				let asset = r.asset()?;
				let min_value = r.u64()?;
				if min_value == 0 || min_value > crate::record::MAX_VALUE {
					return Err(DecodeError::Count(min_value));
				}
				// A checkpoint's landing is at its own index, for either leaf.
				let landing = Some(crate::landing::LandingTerms { program, asset, min_value, own_index: true });
				Policy::Checkpoint(CheckpointPolicy { exit: Some(crate::CheckpointExit { delay, landing }), ..p })
			},
			15 | 16 => {
				let mut p = LeafPolicy::decode_from(r)?;
				let deadline = r.median_time()?;
				let pin = r.array32()?;
				let asset = r.asset()?;
				let min_value = r.u64()?;
				if min_value == 0 {
					return Err(DecodeError::Count(0));
				}
				let vest = if ty == 16 { Some(r.median_time()?) } else { None };
				if crate::claim::check_vest(vest, deadline).is_err() {
					return Err(DecodeError::Count(vest.map_or(0, |v| v.to_consensus_u32() as u64)));
				}
				p.claim = Some(crate::claim::LapseTerms { deadline, pin, asset, min_value, vest });
				Policy::Leaf(p)
			},
			t => return Err(DecodeError::PolicyType(t)),
		})
	}
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn compact_sizes_are_canonical() {
		for n in [0u64, 1, 0xfc, 0xfd, 0xffff, 0x1_0000, 0xffff_ffff, 0x1_0000_0000] {
			let mut w = vec![];
			write_compact_size(&mut w, n);
			assert_eq!(Reader::new(&w).compact_size(), Ok(n));
		}
		assert_eq!(Reader::new(&[0xfd, 0xfc, 0x00]).compact_size(), Err(DecodeError::NonCanonical));
		assert_eq!(Reader::new(&[0xfe, 0xff, 0xff, 0, 0]).compact_size(), Err(DecodeError::NonCanonical));
		assert_eq!(Reader::new(&[0xff, 1, 0, 0, 0, 0, 0, 0, 0]).compact_size(), Err(DecodeError::NonCanonical));
	}
}
