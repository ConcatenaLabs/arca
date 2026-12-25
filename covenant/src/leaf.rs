//! The leaf: a per-user output at the bottom of the tree.
//!
//! Two script leaves and no operator path. The leaf (`vtxo-1`) is spent by
//! owner and operator together, or by the owner alone after the exit delay:
//!
//! ```text
//! collab:  <A> and <S>, each a rebindable signature over the coin spent and the outputs they authorise
//! exit:    <delay> OP_CHECKSEQUENCEVERIFY OP_DROP <A> OP_CHECKSIG
//! ```
//!
//! The collaborative path verifies both signatures with
//! `OP_CHECKSIGFROMSTACK` over a message the script builds from the coin being
//! spent and outputs `0..m-1` ([`crate::message::rebind_message`]), so a pair
//! made before the tree is unrolled stays valid whatever outpoint the leaf ends
//! up at. One script serves every `m` from 1 to 4:
//!
//! ```text
//! # witness, bottom to top: <sig_S> <sig_A> <m>
//! OP_SIZE OP_1 OP_EQUALVERIFY OP_DUP OP_1 OP_5 OP_WITHIN OP_VERIFY
//! OP_DUP <K> <this input's asset and value> OP_CAT OP_SWAP OP_CAT OP_SWAP
//! <record 0> OP_SHA256 OP_ROT OP_SWAP OP_CAT OP_SWAP
//! { OP_DUP <j> OP_GREATERTHAN OP_IF <record j> OP_SHA256 OP_ROT OP_SWAP OP_CAT OP_SWAP OP_ENDIF }  # j = 1, 2, 3
//! OP_DROP OP_SHA256 OP_TUCK <A> OP_CHECKSIGFROMSTACKVERIFY <S> OP_CHECKSIGFROMSTACK
//! ```
//!
//! A pair is valid for every output that carries the leaf's script with the
//! same asset and amount, so the salt is unique to each leaf instance and a
//! leaf script is never funded twice. The salt has two contributions
//! ([`leaf_salt`]): `SHA256("Arca/salt" ‖ owner_nonce ‖ creator_nonce)`. The
//! owner's wallet picks its nonce fresh for every leaf it asks for, or
//! publishes it in a receive request; the leaf's creator adds the second. In
//! a round, and for a board, the creator is the operator. In a reassignment
//! it is the sender, whose wallet draws a fresh random nonce for every leaf it
//! creates, so that two reassignments paying one receive request still create
//! two different leaves and never commit to the same output
//! ([`crate::transfer`]). A wallet that never repeats a nonce is never given
//! the same leaf script twice, and neither is a creator that never repeats its
//! own. The script itself takes the salt as an opaque 32 bytes.
//!
//! An `htlc-1` leaf ([`crate::htlc`]) has the same collaborative path and, in
//! place of the exit, a claim with a preimage and a refund after a timeout,
//! each behind a relative delay: `[collab, [claim, refund]]`. Its owner's
//! delay is the exit delay; the operator's is in its [`HtlcTerms`].
//!
//! A landing leaf ([`crate::landing`]), the leaf of a supervised asset, has
//! the exit replaced by the landing, which pays only P2WPKH of the owner's
//! landing key, where a freeze of the asset binds: at the spending input's
//! own index for `landing-2`, at output 0 for `landing-1`. Its collaborative
//! constant also commits to that key's program: `[collab, landing]`.
//!
//! A `channel-1` leaf ([`crate::channel`]) holds a balance for each of owner
//! and operator: it is the output of the channel's state 0,
//! `[collab, [update(0), settle(0)]]`, its collaborative path this very one.
//!
//! A `claim-1` leaf ([`crate::claim`]), a distribution's claim leaf, keeps
//! the collaborative path and the exit and adds the lapse, which after the
//! distribution's deadline pays its return script: `[collab, [exit, lapse]]`.
//!
//! A `vest-1` leaf ([`crate::claim`]), a vesting distribution's claim leaf,
//! is a `claim-1` leaf whose collaborative path and exit both start with
//! `<V> OP_CHECKLOCKTIMEVERIFY OP_DROP`, and whose collaborative constant is
//! `K ‖ V`: before the median time passes `V`, nothing but the lapse (which
//! waits for the later `D`) spends it.
//!
//! A `vtxo-2` leaf ([`crate::collab`]) keeps the exit and replaces the
//! collaborative script with the Simplicity program `arca/collab-2` and its
//! data leaf, `[[program, data], exit]`: owner and operator sign the coin's
//! index and the inputs they name as well as the outputs, still never the
//! outpoint. Its salt, keys and exit are a `vtxo-1` leaf's.

use elements::opcodes::all::*;
use elements::script::Builder;
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, LockTime, Script};

use crate::channel::{ChannelPolicy, ChannelTerms};
use crate::claim::LapseTerms;
use crate::collab::Collab2;
use crate::htlc::{HtlcPath, HtlcTerms};
use crate::lock::{LockLanding, LockPolicy, LockTerms};
use crate::landing::LandingTerms;
use crate::message::{rebind_message, Chain, CsfsMessage};
use crate::script::{BuilderExt, ExplicitOutput};
use crate::order::{OrderLeafTerms, OrderPolicy};
use crate::taptree::{TapNode, TapOutput};
use crate::time::RelativeTime;
use crate::Error;

/// The most outputs a rebindable two-party spend commits to.
pub const MAX_OUTPUTS: u8 = 4;

/// The prefix of a leaf's salt.
pub const SALT_TAG: &[u8; 9] = b"Arca/salt";

/// A leaf's salt: `SHA256("Arca/salt" ‖ owner_nonce ‖ creator_nonce)`. The
/// creator's nonce is the operator's for a leaf of a round or a board, and the
/// sender's for a leaf a reassignment creates.
pub fn leaf_salt(owner_nonce: &[u8; 32], creator_nonce: &[u8; 32]) -> [u8; 32] {
	let mut b = Vec::with_capacity(SALT_TAG.len() + 64);
	b.extend(SALT_TAG);
	b.extend(owner_nonce);
	b.extend(creator_nonce);
	crate::script::sha256(&b)
}

/// The rebindable two-party script for the constant `k` (`K`, or a
/// landing leaf's `K ‖ P`), shared by the leaf and the checkpoint.
pub(crate) fn rebindable_two_party(owner: &XOnlyPublicKey, operator: &XOnlyPublicKey, k: &[u8]) -> Script {
	rebindable_digest(Builder::new(), k).two_party_csfs(owner, operator).into_script()
}

/// The rebindable one-key script for the prefix `k`: the message the
/// two-party script builds, verified under `key` alone with
/// `OP_CHECKSIGFROMSTACK`. Witness, bottom to top: `<sig> <m>`. A signature
/// made over it spends the coin wherever it lands, as a pair does
/// ([`crate::lock`]'s unilateral endings).
pub(crate) fn rebindable_one_party(key: &XOnlyPublicKey, k: &[u8]) -> Script {
	rebindable_digest(Builder::new(), k).push_slice(&key.serialize()).push_opcode(OP_CHECKSIGFROMSTACK).into_script()
}

/// The part every rebindable script shares: from `<m>` on top of the stack,
/// the digest `SHA256(k ‖ this input's asset and value ‖ m ‖ SHA256(record
/// 0) ‖ …)` over outputs `0..m-1`, left on top.
fn rebindable_digest(b: Builder, k: &[u8]) -> Builder {
	let slot = |b: Builder, j: i64| b.output_record(j).ops(&[OP_SHA256, OP_ROT, OP_SWAP, OP_CAT, OP_SWAP]);
	let mut b = b
		.push_opcode(OP_SIZE).push_int(1).push_opcode(OP_EQUALVERIFY)
		.push_opcode(OP_DUP).push_int(1).push_int(MAX_OUTPUTS as i64 + 1).ops(&[OP_WITHIN, OP_VERIFY])
		.push_opcode(OP_DUP).push_slice(k).current_input_record().ops(&[OP_CAT, OP_SWAP, OP_CAT, OP_SWAP]);
	b = slot(b, 0);
	for j in 1..MAX_OUTPUTS as i64 {
		b = b.push_opcode(OP_DUP).push_int(j).ops(&[OP_GREATERTHAN, OP_IF]);
		b = slot(b, j).push_opcode(OP_ENDIF);
	}
	b.ops(&[OP_DROP, OP_SHA256])
}

/// `OP_TUCK <A> OP_CHECKSIGFROMSTACKVERIFY <S> OP_CHECKSIGFROMSTACK`: both
/// signatures over the digest on top, `sig_S` below `sig_A`.
pub(crate) trait TwoPartyCsfs {
	fn two_party_csfs(self, owner: &XOnlyPublicKey, operator: &XOnlyPublicKey) -> Self;
}

impl TwoPartyCsfs for Builder {
	fn two_party_csfs(self, owner: &XOnlyPublicKey, operator: &XOnlyPublicKey) -> Builder {
		self.push_opcode(OP_TUCK).push_slice(&owner.serialize()).push_opcode(OP_CHECKSIGFROMSTACKVERIFY)
			.push_slice(&operator.serialize()).push_opcode(OP_CHECKSIGFROMSTACK)
	}
}

/// The message both parties sign for a rebindable two-party spend.
pub(crate) fn two_party_message(
	k: &[u8],
	asset_in: AssetId,
	value_in: u64,
	outputs: &[ExplicitOutput],
) -> Result<CsfsMessage, Error> {
	if outputs.is_empty() || outputs.len() > MAX_OUTPUTS as usize {
		return Err(Error::OutputCount(outputs.len()));
	}
	rebind_message(k, asset_in, value_in, outputs)
}

/// The witness items below a rebindable two-party script.
pub(crate) fn two_party_items(operator_sig: &Signature, owner_sig: &Signature, m: u8) -> Vec<Vec<u8>> {
	vec![operator_sig.as_ref().to_vec(), owner_sig.as_ref().to_vec(), vec![m]]
}

/// A leaf's policy: `vtxo-1`, or `htlc-1` when it carries [`HtlcTerms`],
/// `order-2` when it carries [`OrderLeafTerms`], `landing-1` or `landing-2`
/// when it carries [`LandingTerms`], `channel-1` when it carries
/// [`ChannelTerms`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeafPolicy {
	/// The owner's key `A`.
	pub owner: XOnlyPublicKey,
	/// The operator's key `S`.
	pub operator: XOnlyPublicKey,
	/// Unique to this leaf instance.
	pub salt: [u8; 32],
	pub chain: Chain,
	/// The owner's delay: its exit, or for `htlc-1` its own unilateral path
	/// (the refund out of the tree, the claim into it).
	pub exit_delay: RelativeTime,
	/// `htlc-1`'s hash-locked pair, in place of the exit; `None` for `vtxo-1`.
	pub htlc: Option<HtlcTerms>,
	/// `order-2`'s terms: the leaf is a resting order ([`crate::order`]),
	/// with the landing and the fill in place of the exit; `None` otherwise.
	pub order: Option<OrderLeafTerms>,
	/// `landing-1`'s or `landing-2`'s terms: the exit pays only P2WPKH of the
	/// owner's landing key ([`crate::landing`]); `None` otherwise.
	pub landing: Option<LandingTerms>,
	/// `channel-1`'s terms: the leaf is the output of the channel's state 0
	/// ([`crate::channel`]); `None` otherwise.
	pub channel: Option<ChannelTerms>,
	/// `vtxo-2`: the collaborative path is the Simplicity program
	/// `arca/collab-2` ([`crate::collab`]) in place of the tapscript path. Only
	/// a leaf with no `htlc`, `order` or `landing` terms is `vtxo-2`.
	pub v2: bool,
	/// `claim-1`'s lapse: after the distribution's deadline, the leaf pays its
	/// return script ([`crate::claim`]); `None` otherwise.
	pub claim: Option<LapseTerms>,
	/// `htlc-2` or `htlc-4`'s terms: the leaf is a hash-lock between two
	/// holders, the owner the payee ([`crate::lock`]); `None` otherwise.
	pub lock: Option<LockTerms>,
	/// `htlc-4`'s landing parameters (payee `P_Q` and payer `P_P` programs,
	/// asset and minimum value), present only alongside `lock`; `None` for
	/// every other template.
	pub lock_landing: Option<LockLanding>,
}

impl LeafPolicy {
	/// `K` for this leaf, over its salt.
	pub fn leaf_constant(&self) -> [u8; 32] {
		self.chain.leaf_constant(&self.salt)
	}

	/// What the collaborative script pushes and its message starts with:
	/// `K`, for a landing leaf `K ‖ P` ([`Chain::landing_prefix`]).
	/// For `vest-1` it is `K ‖ V` (V as u32), so a pair made for a vesting
	/// leaf spends no leaf that does not vest at the same time.
	pub fn collab_prefix(&self) -> Vec<u8> {
		match (&self.landing, self.vest()) {
			(Some(l), _) => self.chain.landing_prefix(&self.salt, &l.program),
			(None, Some(v)) => {
				let mut b = self.leaf_constant().to_vec();
				b.extend(v.to_consensus_u32().to_le_bytes());
				b
			},
			(None, None) => self.leaf_constant().to_vec(),
		}
	}

	/// `V` of a `vest-1` leaf; `None` for every other template.
	pub fn vest(&self) -> Option<crate::time::MedianTime> {
		self.claim.and_then(|c| c.vest)
	}

	/// The lock time a spend of this leaf by its collaborative path or its
	/// exit carries: `V` for a `vest-1` leaf, else 0.
	pub fn lock_time(&self) -> LockTime {
		self.vest().map_or(LockTime::ZERO, |v| LockTime::from_consensus(v.to_consensus_u32()))
	}

	/// The tapscript collaborative path. A `vtxo-2` leaf's tree does not
	/// carry it: its path is [`Self::collab2`]. A `vest-1` leaf's starts
	/// with `<V> OP_CHECKLOCKTIMEVERIFY OP_DROP`.
	pub fn collab_script(&self) -> Script {
		crate::claim::vested(self.vest(), rebindable_two_party(&self.owner, &self.operator, &self.collab_prefix()))
	}

	/// The parameters of `arca/collab-2` for this leaf: what a `vtxo-2`
	/// leaf's data leaf holds.
	pub fn collab2(&self) -> Collab2 {
		Collab2 { owner: self.owner, operator: self.operator, salt: self.salt, chain: self.chain }
	}

	/// The exit of a `vtxo-1` leaf, or the landing of a landing leaf. An
	/// `htlc-1` leaf has none: its tree does not carry this script.
	pub fn exit_script(&self) -> Script {
		match &self.landing {
			Some(l) => l.script(&self.owner, self.exit_delay),
			None => crate::claim::vested(self.vest(), exit_script(&self.owner, self.exit_delay)),
		}
	}

	/// The lapse of a `claim-1` leaf.
	pub fn lapse_script(&self) -> Option<Script> {
		self.claim.map(|t| t.script(self.exit_delay))
	}

	/// The full lapse witness of a `claim-1` leaf: the script and its control
	/// block, nothing below them.
	pub fn lapse_witness(&self) -> Option<Vec<Vec<u8>>> {
		self.lapse_script().map(|l| self.taproot().witness(&l, vec![]))
	}

	/// The claim of an `htlc-1` or `htlc-3` leaf.
	pub fn claim_script(&self) -> Result<Script, Error> {
		let t = self.htlc.ok_or(Error::NotAnHtlc("claim"))?;
		Ok(match &self.landing {
			Some(l) => t.claim_landing_script(&self.owner, &self.operator, self.exit_delay, l),
			None => t.claim_script(&self.owner, &self.operator, self.exit_delay),
		})
	}

	/// The refund of an `htlc-1` or `htlc-3` leaf.
	pub fn refund_script(&self) -> Result<Script, Error> {
		let t = self.htlc.ok_or(Error::NotAnHtlc("refund"))?;
		Ok(match &self.landing {
			Some(l) => t.refund_landing_script(&self.owner, &self.operator, self.exit_delay, l),
			None => t.refund_script(&self.owner, &self.operator, self.exit_delay),
		})
	}

	/// The owner's landing terms for any landing-enforcing leaf (`landing-1`,
	/// `landing-2`, `htlc-3`, or `htlc-4`'s payee `P_Q`).
	pub fn owner_landing(&self) -> Option<LandingTerms> {
		self.landing.or_else(|| self.lock_landing.map(|l| l.payee_landing()))
	}

	/// The payer's (refunder's) landing terms for an `htlc-4` leaf (`P_P`);
	/// `None` for any other template.
	pub fn refund_landing(&self) -> Option<LandingTerms> {
		self.lock_landing.map(|l| l.payer_landing())
	}

	/// The script of an `htlc-1` path.
	pub fn htlc_script(&self, path: HtlcPath) -> Result<Script, Error> {
		match path {
			HtlcPath::Collab => Ok(self.collab_script()),
			HtlcPath::Claim => self.claim_script(),
			HtlcPath::Refund => self.refund_script(),
		}
	}

	/// `vtxo-1`: `[collab, exit]`, both at depth 1; a landing leaf: `[collab,
	/// landing]`, the same. `htlc-1`: `[collab, [claim, refund]]`.
	/// `order-3` and `order-2`: `[[collab, land], [fill, data]]`
	/// ([`crate::order`]), the fill the template's program.
	/// `channel-1`: `[collab, [update(0), settle(0)]]` ([`crate::channel`]).
	/// `vtxo-2`: `[[arca/collab-2, data], exit]` ([`crate::collab`]).
	/// `claim-1` and `vest-1`: `[collab, [exit, lapse]]` ([`crate::claim`]).
	pub fn taproot(&self) -> TapOutput {
		if let Some(l) = self.lock_policy() {
			return l.taproot();
		}
		if let Some(c) = self.channel_policy() {
			return c.taproot(&c.opening());
		}
		if self.v2 {
			return self.collab2().taproot(self.exit_script());
		}
		if let Some(o) = self.order_policy() {
			return TapOutput::with_nodes(vec![
				(2, TapNode::Tapscript(o.collab_script())),
				(2, TapNode::Tapscript(o.landing_script())),
				(2, TapNode::Simplicity(o.cmr())),
				(2, TapNode::Hidden(o.data_leaf())),
			]);
		}
		if let Some(lapse) = self.lapse_script() {
			return TapOutput::new(vec![(1, self.collab_script()), (2, self.exit_script()), (2, lapse)]);
		}
		match self.htlc {
			None => TapOutput::new(vec![(1, self.collab_script()), (1, self.exit_script())]),
			Some(_) => TapOutput::new(vec![
				(1, self.collab_script()),
				(2, self.claim_script().expect("htlc is set")),
				(2, self.refund_script().expect("htlc is set")),
			]),
		}
	}

	/// The template it follows: `vtxo-1`, `vtxo-2`, `htlc-1`, `htlc-2`,
	/// `htlc-3`, `htlc-4`, `order-3` (or `order-2`), `landing-1`, `landing-2`,
	/// `channel-1`, `claim-1` or `vest-1`.
	pub fn template(&self) -> crate::Template {
		if self.lock.is_some() {
			if self.lock_landing.is_some() { crate::Template::Htlc4 } else { crate::Template::Htlc2 }
		} else if self.vest().is_some() {
			crate::Template::Vest1
		} else if self.claim.is_some() {
			crate::Template::Claim1
		} else if self.channel.is_some() {
			crate::Template::Channel1
		} else if self.v2 {
			crate::Template::Vtxo2
		} else if let Some(o) = &self.order {
			o.template()
		} else if self.htlc.is_some() {
			if self.landing.is_some() { crate::Template::Htlc3 } else { crate::Template::Htlc1 }
		} else if let Some(l) = &self.landing {
			if l.own_index { crate::Template::Landing2 } else { crate::Template::Landing1 }
		} else {
			crate::Template::Vtxo1
		}
	}

	/// The channel a `channel-1` leaf opens; `None` for any other template.
	pub fn channel_policy(&self) -> Option<ChannelPolicy> {
		self.channel.map(|terms| ChannelPolicy {
			owner: self.owner, operator: self.operator, salt: self.salt, chain: self.chain, exit_delay: self.exit_delay, terms,
		})
	}

	/// The hash-lock an `htlc-2` or `htlc-4` leaf is; `None` for any other
	/// template.
	pub fn lock_policy(&self) -> Option<LockPolicy> {
		self.lock.map(|terms| LockPolicy {
			owner: self.owner, operator: self.operator, salt: self.salt, chain: self.chain, exit_delay: self.exit_delay, terms,
			landing: self.lock_landing,
		})
	}

	/// The order an `order-3` or `order-2` leaf rests as; `None` for any
	/// other template.
	pub fn order_policy(&self) -> Option<OrderPolicy> {
		self.order.map(|t| t.policy(self.owner, self.operator, self.salt, self.chain, self.exit_delay))
	}

	pub fn script_pubkey(&self) -> Script {
		self.taproot().script_pubkey()
	}

	pub fn program(&self) -> [u8; 32] {
		self.taproot().program()
	}

	/// The message owner and operator sign to spend a coin of this leaf,
	/// holding `value_in` of `asset_in`, into `outputs` at indices `0..m`.
	/// For a `vtxo-2` leaf it is the spend of the coin alone, at input 0 and
	/// the only input named ([`crate::Rebindable::message_in`] names more).
	pub fn collab_message(&self, asset_in: AssetId, value_in: u64, outputs: &[ExplicitOutput]) -> Result<CsfsMessage, Error> {
		if self.lock.is_some() {
			return Err(Error::LockSpend);
		}
		if self.v2 {
			let coin = ExplicitOutput::new(asset_in, value_in, self.script_pubkey()).txout();
			let outs: Vec<elements::TxOut> = outputs.iter().map(|o| o.txout()).collect();
			return self.collab2().message(0, &[coin], &outs);
		}
		two_party_message(&self.collab_prefix(), asset_in, value_in, outputs)
	}

	/// The full collaborative witness for `m` committed outputs; for a
	/// `vtxo-2` leaf, of the coin alone at input 0.
	pub fn collab_witness(&self, operator_sig: &Signature, owner_sig: &Signature, m: u8) -> Vec<Vec<u8>> {
		if self.v2 {
			return self.collab2().witness(self.exit_script(), &crate::Pair { operator: *operator_sig, owner: *owner_sig }, 1, m);
		}
		self.taproot().witness(&self.collab_script(), two_party_items(operator_sig, owner_sig, m))
	}

	/// The full exit witness: the owner's signature over the exit claim, a
	/// version 2 transaction whose input sequence is the exit delay. For a
	/// landing leaf it is the landing's witness.
	pub fn exit_witness(&self, owner_sig: &Signature) -> Vec<Vec<u8>> {
		self.taproot().witness(&self.exit_script(), vec![owner_sig.as_ref().to_vec()])
	}

	/// The full claim witness of an `htlc-1` leaf: the claimer's signature
	/// and the preimage, over a version 2 transaction whose input sequence is
	/// the claim's delay.
	pub fn claim_witness(&self, sig: &Signature, preimage: &[u8; 32]) -> Result<Vec<Vec<u8>>, Error> {
		Ok(self.taproot().witness(&self.claim_script()?, HtlcTerms::claim_items(sig, preimage)))
	}

	/// The full refund witness of an `htlc-1` leaf: the refunder's signature
	/// over a version 2 transaction whose lock time is at least the timeout
	/// and whose input sequence is the refund's delay.
	pub fn refund_witness(&self, sig: &Signature) -> Result<Vec<Vec<u8>>, Error> {
		Ok(self.taproot().witness(&self.refund_script()?, vec![sig.as_ref().to_vec()]))
	}
}

/// `<delay> OP_CHECKSEQUENCEVERIFY OP_DROP <key> OP_CHECKSIG`: the leaf's exit
/// and the forfeit's refund.
pub(crate) fn exit_script(key: &XOnlyPublicKey, delay: RelativeTime) -> Script {
	Builder::new().push_int(delay.to_sequence() as i64).ops(&[OP_CSV, OP_DROP])
		.push_slice(&key.serialize()).push_opcode(OP_CHECKSIG).into_script()
}
