//! Co-signing out-of-round transfers.
//!
//! A sender gives up one or more coins the server knows, by leaf id, each
//! with the value its checkpoint keeps and the owner's two signatures (over
//! the checkpoint and over the reassignment), for one to four new leaves,
//! each named by its owner's key and nonce, a creator nonce the sender drew
//! fresh for it, an exit delay, an asset and a value. The server co-signs
//! only when every rule holds:
//!
//! - each input is a coin the server knows, live (a board is live only once
//!   credited, that is final), spent by nothing else: a second spend of a leaf
//!   is refused, and that refusal is the whole of the double-spend protection
//!   before a round;
//! - no output of the coin's lineage is on-chain, in a block or in the
//!   mempool, and no board it rests on is spent or uncredited: an Arca leaf on
//!   the chain past its exit delay can be exited by its owner at once, so the
//!   server co-signs no off-chain spend of it, a converted board included;
//! - the new coins are at most [`Params::depth_limit`] reassignments from a
//!   round or a board;
//! - each new leaf is within the published bounds: an asset served, a value
//!   within that asset's bounds, an exit delay within the bounds, a key that
//!   owns no other leaf and is not the operator's `S`, a script never seen;
//! - no transaction could satisfy both this reassignment and one the server
//!   co-signed before: their committed outputs do not agree at every index
//!   both commit to (`arca_covenant::TransferPlan::admit`, run against every
//!   reassignment recorded with the same output 0, under a lock on it), since
//!   such a transaction would hand one side's value to whoever broadcast it;
//! - every checkpoint keeps between one atom and the whole coin, the outputs
//!   take no more of any asset than the checkpoints keep, and every owner
//!   signature verifies;
//! - the margins are bounded: each checkpoint leaves, and the reassignment
//!   leaves in at least one asset, the least margin that pays its fee (four
//!   times the node's floor for the transaction, in an asset the node
//!   accepts for fees now; one atom in one it does not), and no margin is
//!   more than [`Params::max_margin_multiple`] times its least. A transfer
//!   whose answer would need a coin of the operator's for every fee, or
//!   whose margin would be a fee the node refuses, is not co-signed.
//!
//! Then the transfer is recorded, inputs spent, with the messages `S` is to
//! sign, before `S` signs anything (the signer runs in its own process:
//! [`crate::signer`]). The signer keeps
//! its own record and co-signs one spend of each output whatever the
//! database says, so a database restored from an older copy cannot co-sign a
//! second spend: the signer refuses it, and so does the server
//! (`double_spend`). Each new coin's
//! record is checked by the server as a receiver would check it, stored, and
//! posted to the receiver's mailbox. Before the signer signs anything of a
//! transfer, the server asks it what it holds under each input's salt: when
//! it holds anything there but this transfer's own spend (a forfeit of a
//! coin given up in a refresh, or another spend), the transfer is refused
//! naming that coin (`double_spend`), with nothing of it signed, and its
//! record goes, its inputs given back. A request repeated byte for byte gets the
//! same answer. One recorded and not yet signed (the signer was not reached)
//! completes when repeated, whatever has changed since: its margins are the
//! ones the server took when it recorded it, against the floor of that
//! moment, and the dates of the boards and batches its coins rest on, which
//! it was within then, refuse it only once a batch has expired
//! ([`coins::BoardDates::WithinUnlessRecorded`]).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use elements::hashes::{sha256, Hash, HashEngine};
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, Transaction};

use arca_covenant::script::sha256;
use arca_covenant::sign::verify_digest;
use arca_covenant::transfer::SeenReassignments;
use arca_covenant::transfer::{transfer_id, Transfer, TransferInput, MAX_INPUTS};
use arca_covenant::spend::{margin_for, FeeSource};
use arca_covenant::{CoinRecord, ExplicitOutput, LeafId, MedianTime, NewLeaf, Pair, TransferError, TransferPlan, ValidInput, WalletPolicy};
use elements::OutPoint;

use crate::chain::FinalityService;
use crate::coins::{self, Checked, CoinError};
use crate::fees;
use crate::params::Params;
use crate::signer::{SignerClient, SignerError, WireNamed};
use crate::store::{
	LeafKind, LeafState, NewCoin, NewReassignment, NewScript, NewTransferInput, NewTransferOutput, ScriptKind, SignerMessage, Store,
	StoreError,
};

/// One coin given up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputRequest {
	pub leaf_id: LeafId,
	/// What the checkpoint keeps; the rest of the coin is the checkpoint's fee
	/// margin.
	pub checkpoint_value: u64,
	/// The owner's signature over the checkpoint.
	pub checkpoint_sig: Signature,
	/// The owner's signature over the reassignment.
	pub reassignment_sig: Signature,
	/// The owner's delegation of the coin's release to the outputs' owner
	/// keys ([`crate::delegations`]), for a coin resting on a lowest node
	/// with RECLAIM-D. Not part of the request's hash: a request posted with
	/// it, or without it, is the same transfer. Without it the node the coin
	/// rests on comes back only at its batch's expiry.
	pub delegation_sig: Option<Signature>,
	/// For a coin that is an `htlc-2` lock, the ending it is given up by:
	/// its claim, with the preimage, or its refund ([`crate::locks`]). The
	/// owner's signatures are then the path's holder's: the payee's for the
	/// claim, the payer's for the refund.
	pub lock: Option<arca_covenant::LockSpend>,
}

/// One new leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputRequest {
	pub asset: AssetId,
	pub value: u64,
	pub leaf: NewLeaf,
	/// The mailbox the new coin's record goes to; the leaf's owner key when
	/// `None`.
	pub mailbox: Option<XOnlyPublicKey>,
	/// When the receive request the output pays lapses (a median time), as
	/// the sender names it: no transfer is recorded from then. Not part of
	/// the request's hash, so a request posted again with it, or without it,
	/// is the same transfer.
	pub until: Option<u32>,
	/// For an `htlc-2` leaf, the mailbox its record goes to for the payer
	/// beside the payee's; the payer's key for the lock when `None`.
	pub payer_mailbox: Option<XOnlyPublicKey>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRequest {
	pub inputs: Vec<InputRequest>,
	pub outputs: Vec<OutputRequest>,
	/// Each coin of a plain leaf moves into a checkpoint with its owner's
	/// exit ([`TransferPlan::checkpoint_exit`]), as the owners signed.
	pub checkpoint_exit: bool,
}

/// What the server returns for a co-signed transfer.
#[derive(Debug, Clone)]
pub struct Cosigned {
	pub transfer_id: [u8; 32],
	/// The operator's signatures for each input, `operator` filled in each
	/// pair: over the checkpoint, and over the reassignment.
	pub signatures: Vec<(Signature, Signature)>,
	/// Each new coin: its id and its record, as its receiver gets it.
	pub outputs: Vec<(LeafId, CoinRecord)>,
	/// The entry of the signer's record the transfer's last signature was
	/// recorded as, its running hash, and the signer's signature over them:
	/// what the coins it makes rest on, which their holders keep.
	pub signer_head: Option<crate::store::RecordHeadRow>,
}

/// Why a transfer was refused, or could not be co-signed.
#[derive(Debug, thiserror::Error)]
pub enum CosignError {
	#[error("the request is malformed: {0}")]
	Malformed(String),
	#[error("leaf {0} is not known to this server")]
	UnknownLeaf(LeafId),
	#[error("leaf {0} is {1}, not live: a board is live once its transaction is final")]
	NotLive(LeafId, &'static str),
	#[error("leaf {0} is a claim leaf whose distribution's deadline {1} has passed: it lapses to its payer, and the operator co-signs no \
		take-up of it")]
	Lapsed(LeafId, u32),
	#[error("leaf {0} vests at median time {1}: the operator co-signs no spend of it before then")]
	Vesting(LeafId, u32),
	#[error("leaf {0} is already spent: the server co-signs one spend of a leaf")]
	DoubleSpend(LeafId),
	#[error("leaf {0} rests on a board that is not credited: its transaction is not final")]
	BoardNotFinal(LeafId),
	#[error("leaf {0} rests on a leaf of a round that is not final")]
	RoundNotFinal(LeafId),
	#[error("leaf {leaf}: {what} is on-chain, so its owner could take it under the receiver; the server co-signs no off-chain spend of it")]
	OnChain { leaf: LeafId, what: String },
	#[error("the new coins would be {hops} reassignments from a round or a board; the limit is {limit}: refresh in a round first")]
	DepthLimit { hops: usize, limit: usize },
	#[error("lowest node {} would need {steps} RECLAIM-D consent steps; the limit is {limit}: refresh in a round first", crate::signer::hex(node))]
	ReclaimSteps { node: [u8; 32], steps: usize, limit: usize },
	#[error("an output is outside the operator's published bounds: {0}")]
	OutOfBounds(String),
	/// A coin given up is of an asset the operator does not serve now.
	#[error("{0}")]
	NotServed(String),
	#[error("the values do not add up: {0}")]
	Value(String),
	#[error("a margin is outside the bounds: {0}")]
	Margin(String),
	#[error("input {input}: the owner's {which} signature does not verify")]
	BadSignature { input: usize, which: &'static str },
	#[error("leaf {leaf}'s coin does not check out: {error}")]
	InvalidCoin { leaf: LeafId, error: TransferError },
	#[error("an output's key already owns a leaf: every leaf has a key of its own")]
	KeyReused,
	#[error("an output's key is the operator's own key S: a leaf has its owner's key, never the operator's")]
	OperatorKey,
	#[error("an output's script is already known: a leaf script is never funded twice")]
	ScriptReused,
	#[error("an output's salt {0} is already known to the server: every leaf has a salt of its own, never one another leaf has had")]
	SaltReused(String),
	#[error("leaf {0} has an open out-of-round reassignment: no release is accepted for it")]
	OpenReassignment(LeafId),
	/// A coin an offline-refresh plan names.
	#[error("{0}")]
	Planned(String),
	#[error("one transaction could satisfy this reassignment and one already co-signed, and give one side's value to whoever broadcast it: {0}")]
	Mergeable(String),
	/// A coin resting on a board past its exit deadline: its owner takes it
	/// on the chain.
	#[error("leaf {leaf} rests on a board, or a batch without a sweep, whose exit deadline has passed (its service ends at median time {expiry}): the operator \
		co-signs no spend of it and takes it into no refresh; its owner takes it on the chain")]
	PastBoardDate { leaf: LeafId, expiry: u32 },
	/// A payment to a receive request past its lapse: its receiver no longer
	/// waits for it, and would read it only by chance.
	#[error("the receive request output {output} pays lapsed at median time {until} (the chain's is {now}): its receiver no longer \
		waits for a payment to it, so the server records none; ask the receiver for a new request")]
	RequestLapsed { output: usize, until: u32, now: u32 },
	/// A rule of `htlc-1` coins: one made here only by a payment over
	/// Lightning, and given up only once that payment failed.
	#[error("{0}")]
	Htlc(String),
	/// A coin of a template no transfer spends.
	#[error("{0}")]
	Template(String),
	/// A rule of `htlc-2` locks ([`crate::locks`]).
	#[error("{0}")]
	Lock(String),
	#[error("the signer: {0}")]
	Signer(#[from] SignerError),
	#[error(transparent)]
	Supervision(#[from] crate::supervision::SupervisionError),
	#[error("the server has not followed the chain yet")]
	NotSynced,
	#[error(transparent)]
	Store(StoreError),
	#[error("{0}")]
	Internal(String),
}

impl CosignError {
	/// A stable name for the refusal.
	pub fn code(&self) -> &'static str {
		use CosignError::*;
		match self {
			Store(e) if e.is_busy() => "busy",
			Malformed(_) => "malformed",
			UnknownLeaf(_) => "unknown_leaf",
			NotLive(..) => "not_live",
			Lapsed(..) => "lapsed",
			Vesting(..) => "vesting",
			DoubleSpend(_) => "double_spend",
			BoardNotFinal(_) => "board_not_final",
			RoundNotFinal(_) => "round_not_final",
			OnChain { .. } => "on_chain",
			DepthLimit { .. } | ReclaimSteps { .. } => "depth_limit",
			OutOfBounds(_) | NotServed(_) => "out_of_bounds",
			Value(_) => "value",
			Margin(_) => "margin",
			BadSignature { .. } => "bad_signature",
			InvalidCoin { .. } | PastBoardDate { .. } => "invalid_coin",
			KeyReused => "key_reused",
			OperatorKey => "operator_key",
			ScriptReused => "script_reused",
			SaltReused(_) => "salt",
			OpenReassignment(_) => "open_reassignment",
			Planned(_) => "planned",
			Mergeable(_) => "merge",
			RequestLapsed { .. } => "request_lapsed",
			Htlc(_) => "htlc",
			Template(_) => "template",
			Lock(_) => "lock",
			Signer(SignerError::AlreadySigned(_)) => "double_spend",
			Signer(SignerError::Frozen(_)) => crate::supervision::FROZEN,
			Signer(SignerError::Declined(_)) => "declined",
			Signer(_) => "signer_unavailable",
			NotSynced => "not_synced",
			Supervision(e) => e.code(),
			Store(_) | Internal(_) => "internal",
		}
	}
}

impl From<StoreError> for CosignError {
	fn from(e: StoreError) -> CosignError {
		match e {
			StoreError::KeyReused => CosignError::KeyReused,
			StoreError::ScriptReused => CosignError::ScriptReused,
			StoreError::SaltReused(h) => CosignError::SaltReused(h),
			StoreError::Mergeable(m) => CosignError::Mergeable(m),
			StoreError::ReclaimSteps { node, steps, limit } => CosignError::ReclaimSteps { node, steps, limit },
			other => CosignError::Store(other),
		}
	}
}

impl From<CoinError> for CosignError {
	fn from(e: CoinError) -> CosignError {
		match e {
			CoinError::UnknownLeaf(id) => CosignError::UnknownLeaf(id),
			CoinError::NotLive(id, state) => CosignError::NotLive(id, state),
			CoinError::Spent(id) => CosignError::DoubleSpend(id),
			CoinError::BoardNotFinal(id) => CosignError::BoardNotFinal(id),
			CoinError::RoundNotFinal(id) => CosignError::RoundNotFinal(id),
			CoinError::OnChain { leaf, what } => CosignError::OnChain { leaf, what },
			CoinError::InvalidCoin { leaf, error } => CosignError::InvalidCoin { leaf, error },
			CoinError::PastBoardDate { leaf, expiry, .. } => CosignError::PastBoardDate { leaf, expiry },
			CoinError::Channel(id) => CosignError::Template(format!("coin {} is a channel-1 coin: it pays by its channel's states, and \
				is given up only in a round", id)),
			e @ CoinError::Lock(_) => CosignError::Lock(e.to_string()),
			CoinError::Lapsed { leaf, deadline } => CosignError::Lapsed(leaf, deadline),
			CoinError::Vesting { leaf, vest } => CosignError::Vesting(leaf, vest),
			CoinError::Store(e) => e.into(),
			CoinError::Internal(m) => CosignError::Internal(m),
		}
	}
}

/// The tag of a transfer request's hash, which is the transfer's id.
pub const REQUEST_TAG: &[u8] = b"Arca/transfer-request";

impl TransferRequest {
	/// The request's hash: every field, in order. A repeated request has the
	/// same hash and gets the same answer.
	pub fn hash(&self) -> [u8; 32] {
		let mut e = sha256::Hash::engine();
		e.input(REQUEST_TAG);
		e.input(&[self.inputs.len() as u8]);
		for i in &self.inputs {
			e.input(&i.leaf_id.0);
			e.input(&i.checkpoint_value.to_le_bytes());
			e.input(i.checkpoint_sig.as_ref());
			e.input(i.reassignment_sig.as_ref());
		}
		e.input(&[self.outputs.len() as u8]);
		for o in &self.outputs {
			e.input(&o.asset.into_inner().to_byte_array());
			e.input(&o.value.to_le_bytes());
			e.input(&o.leaf.owner.serialize());
			e.input(&o.leaf.owner_nonce);
			e.input(&o.leaf.creator_nonce);
			e.input(&o.leaf.exit_delay.units().to_le_bytes());
			e.input(&o.mailbox.unwrap_or(o.leaf.owner).serialize());
		}
		// The terms of each htlc-1 leaf, after every output's fixed fields:
		// a flag for each output, and the terms after a set one. A request of
		// vtxo-1 leaves alone hashes as it always did.
		if self.outputs.iter().any(|o| o.leaf.htlc.is_some()) {
			e.input(&[0xfe]);
			for o in &self.outputs {
				match &o.leaf.htlc {
					None => e.input(&[0]),
					Some(t) => {
						e.input(&[1, t.direction.byte()]);
						e.input(&t.payment_hash);
						e.input(&t.timeout.to_consensus_u32().to_le_bytes());
						e.input(&t.operator_delay.units().to_le_bytes());
					},
				}
			}
		}
		// The landing of each landing leaf, the same way.
		if self.outputs.iter().any(|o| o.leaf.landing.is_some()) {
			e.input(&[0xfd]);
			for o in &self.outputs {
				match &o.leaf.landing {
					None => e.input(&[0]),
					Some(l) => {
						e.input(&[1]);
						e.input(&l.program);
						e.input(&l.min_value.to_le_bytes());
					},
				}
			}
		}
		// Which leaves are vtxo-2, the same way.
		if self.outputs.iter().any(|o| o.leaf.v2) {
			e.input(&[0xfc]);
			for o in &self.outputs {
				e.input(&[o.leaf.v2 as u8]);
			}
		}
		// Checkpoints with their owners' exit: a request without hashes as
		// it always did.
		if self.checkpoint_exit {
			e.input(&[0xfb, 1]);
		}
		// The terms of each htlc-2 leaf, the same way as htlc-1's.
		if self.outputs.iter().any(|o| o.leaf.lock.is_some()) {
			e.input(&[0xfa]);
			for o in &self.outputs {
				match &o.leaf.lock {
					None => e.input(&[0]),
					Some(t) => {
						e.input(&[1]);
						e.input(&t.payment_hash);
						e.input(&t.timeout.to_consensus_u32().to_le_bytes());
						e.input(&t.refunder.serialize());
						e.input(&t.refund_delay.units().to_le_bytes());
					},
				}
			}
		}
		// The landing terms of each htlc-4 leaf, when present.
		if self.outputs.iter().any(|o| o.leaf.lock_landing.is_some()) {
			e.input(&[0xf8]);
			for o in &self.outputs {
				match &o.leaf.lock_landing {
					None => e.input(&[0]),
					Some(l) => {
						e.input(&[1]);
						e.input(&l.payee_program);
						e.input(&l.payer_program);
						e.input(&l.min_value.to_le_bytes());
					},
				}
			}
		}
		// The ending each input that is a lock is given up by.
		if self.inputs.iter().any(|i| i.lock.is_some()) {
			e.input(&[0xf9]);
			for i in &self.inputs {
				match &i.lock {
					None => e.input(&[0]),
					Some(arca_covenant::LockSpend::Claim { preimage }) => {
						e.input(&[1]);
						e.input(preimage);
					},
					Some(arca_covenant::LockSpend::Refund) => e.input(&[2]),
				}
			}
		}
		sha256::Hash::from_engine(e).to_byte_array()
	}
}

/// See the [module documentation](self).
pub struct Cosigner {
	store: Store,
	finality: Arc<FinalityService>,
	params: Arc<Params>,
	signer: SignerClient,
}

impl Cosigner {
	pub fn new(store: Store, finality: Arc<FinalityService>, params: Arc<Params>, signer: SignerClient) -> Arc<Cosigner> {
		Arc::new(Cosigner { store, finality, params, signer })
	}

	async fn now(&self) -> Result<MedianTime, CosignError> {
		let tip = self.store.tip_block().await?.ok_or(CosignError::NotSynced)?;
		MedianTime::from_consensus(tip.median_time as u32).map_err(|e| CosignError::Internal(e.to_string()))
	}

	/// Checks a coin given up: known, live, its record valid under the
	/// server's policy, its boards credited and unspent and their exit
	/// deadline not past, nothing of its lineage on-chain
	/// ([`crate::coins::check`]).
	async fn check_input(&self, id: &LeafId, transfer: &[u8; 32], now: MedianTime) -> Result<Checked, CosignError> {
		// A coin an offline-refresh plan names carries its holder's refund
		// halves while its script is unspent: with one, the operator alone
		// could void a reassignment of it, so none is co-signed.
		if let Some(why) = crate::plans::blocks_transfer(&self.store, &id.0).await? {
			return Err(CosignError::Planned(why));
		}
		Ok(coins::check_transfer_input(&self.store, &self.params.policy(now), id, transfer,
			coins::BoardDates::WithinUnlessRecorded(WalletPolicy::EXIT_DEADLINE)).await?)
	}

	/// The freeze check of the supervised profile on the coins `leaves`
	/// names ([`crate::supervision::gate`]), for a caller that checks it
	/// before its own rules.
	pub async fn gate(&self, leaves: &[LeafId]) -> Result<(), CosignError> {
		Ok(crate::supervision::gate(&self.store, &self.finality, &self.params, leaves).await?)
	}

	/// [`Self::gate`], aware of which path an `htlc-4` lock input is spent by.
	pub async fn gate_inputs(&self, inputs: &[(LeafId, Option<arca_covenant::LockSpend>)]) -> Result<(), CosignError> {
		Ok(crate::supervision::gate_inputs(&self.store, &self.finality, &self.params, inputs).await?)
	}

	/// Co-signs `req`: see the [module documentation](self). An output of the
	/// `htlc-1` template is refused: one is made only by a payment over
	/// Lightning ([`Cosigner::cosign_htlc`]).
	pub async fn cosign(&self, req: &TransferRequest) -> Result<Cosigned, CosignError> {
		self.cosign_with(req, false).await
	}

	/// Whether [`Cosigner::cosign`] would co-sign `req`, the claim of the
	/// leaf received over Lightning under `payment_hash`, once that payment's
	/// preimage is taken: every check a co-signature makes before anything is
	/// recorded (the coins given, live and nowhere on the chain, the outputs,
	/// the values and margins, the owners' signatures, and the signer asked
	/// whether it would sign each message), with nothing recorded and nothing
	/// signed. The received leaf itself passes while its payment is held and
	/// its preimage not yet taken, which is what the claim is about to
	/// change. A claim already co-signed passes.
	pub async fn check_claim(&self, req: &TransferRequest, payment_hash: &[u8; 32]) -> Result<(), CosignError> {
		self.cosign_as(req, false, Some(payment_hash)).await.map(|_| ())
	}

	/// [`Cosigner::cosign`] for a payment out of the tree over Lightning:
	/// its outputs may include `htlc-1` leaves of a payment out of the tree,
	/// which the caller ([`crate::lightning::send`]) has checked against the
	/// invoice.
	pub async fn cosign_htlc(&self, req: &TransferRequest) -> Result<Cosigned, CosignError> {
		self.cosign_with(req, true).await
	}

	async fn cosign_with(&self, req: &TransferRequest, htlc_outputs: bool) -> Result<Cosigned, CosignError> {
		self.cosign_as(req, htlc_outputs, None).await?.ok_or_else(|| CosignError::Internal("a co-signature without its answer".into()))
	}

	/// [`Cosigner::cosign_with`]; with `claiming`, only its checks, up to
	/// where the transfer would be recorded ([`Cosigner::check_claim`]):
	/// `None` is answered then, and nothing was written or signed.
	async fn cosign_as(&self, req: &TransferRequest, htlc_outputs: bool, claiming: Option<&[u8; 32]>)
		-> Result<Option<Cosigned>, CosignError>
	{
		let n = req.inputs.len();
		if n == 0 || n > MAX_INPUTS {
			return Err(CosignError::Malformed(format!("{} inputs; a transfer takes 1 to {}", n, MAX_INPUTS)));
		}
		let m = req.outputs.len();
		if m == 0 || m > arca_covenant::leaf::MAX_OUTPUTS as usize {
			return Err(CosignError::Malformed(format!("{} outputs; a transfer makes 1 to 4", m)));
		}
		let ids: HashSet<LeafId> = req.inputs.iter().map(|i| i.leaf_id).collect();
		if ids.len() != n {
			return Err(CosignError::Malformed("a leaf is given twice".into()));
		}
		if req.checkpoint_exit && !self.params.checkpoint_exit {
			return Err(CosignError::NotServed("this operator co-signs no checkpoint with its owner's exit (info.checkpoint_exit is false): \
				the owners sign the transfer again without it".into()));
		}
		let transfer = req.hash();
		let existing = self.store.transfer(&transfer).await?;
		// A request repeated byte for byte gets the answer it got.
		if existing.as_ref().is_some_and(|t| t.signed) {
			return match claiming {
				Some(_) => Ok(None),
				None => self.answer(&transfer).await.map(Some),
			};
		}
		let recorded = existing.is_some();
		// A coin whose holder is frozen is refused before anything else;
		// for an htlc-4 lock, check the landing of the path being spent.
		let given: Vec<(LeafId, Option<arca_covenant::LockSpend>)> = req.inputs.iter().map(|i| (i.leaf_id, i.lock)).collect();
		crate::supervision::gate_inputs(&self.store, &self.finality, &self.params, &given).await?;
		let now = self.now().await?;
		let s = self.params.operator;
		let chain = self.params.chain;

		// The outputs, within the published bounds.
		let mut outputs = Vec::with_capacity(m);
		let mut keys = HashSet::new();
		for o in &req.outputs {
			match &o.leaf.htlc {
				Some(_) if !htlc_outputs => return Err(CosignError::Htlc("an htlc-1 leaf is made only by a payment over Lightning \
					(lightning_send), or by a round for one received".into())),
				Some(t) if t.direction != arca_covenant::HtlcDirection::Send => return Err(CosignError::Htlc(
					"an htlc-1 leaf a transfer makes is one the operator claims (direction send)".into())),
				Some(t) => t.check(o.leaf.exit_delay).map_err(|e| CosignError::OutOfBounds(e.to_string()))?,
				None => {},
			}
			// The supervised profile: a leaf of a supervised asset is a landing
			// leaf (`landing-2`, `landing-1` while allowed, `htlc-3` for a
			// Lightning send, or `htlc-4` for a lock) with the published
			// allowance; no other asset's leaf carries landing terms.
			if o.leaf.htlc.is_some() && self.params.supervised(&o.asset).is_some() && !o.leaf.landing.is_some_and(|l| l.own_index) {
				return Err(CosignError::OutOfBounds(format!("asset {} is supervised: a Lightning payment leaf of it is htlc-3, landing \
					at its own index", o.asset)));
			}
			crate::locks::check_output_for_transfer(&self.params, &o.leaf, o.value, &o.asset, recorded)?;
			if o.leaf.lock.is_none() {
				let landing = o.leaf.landing.map(|t| t.landing(o.asset, o.value)).transpose()
					.map_err(|e| CosignError::OutOfBounds(e.to_string()))?;
				if !recorded {
					self.params.check_landing(o.asset, o.value, landing.as_ref()).map_err(CosignError::OutOfBounds)?;
				} else {
					match (self.params.supervised(&o.asset), landing.as_ref()) {
						(Some(_), None) | (None, Some(_)) => {
							self.params.check_landing(o.asset, o.value, landing.as_ref()).map_err(CosignError::OutOfBounds)?;
						},
						(Some(_), Some(_)) | (None, None) => {},
					}
				}
			}
			if !self.params.exit_delay_ok(o.leaf.exit_delay) {
				return Err(CosignError::OutOfBounds(format!(
					"an exit delay of {} units; the operator takes {} to {}", o.leaf.exit_delay.units(),
					self.params.min_exit_delay.units(), self.params.max_exit_delay.units(),
				)));
			}
			self.params.check_value(o.asset, o.value).map_err(CosignError::OutOfBounds)?;
			if o.leaf.owner == s {
				return Err(CosignError::OperatorKey);
			}
			if !keys.insert(o.leaf.owner) {
				return Err(CosignError::KeyReused);
			}
			outputs.push(ExplicitOutput::new(o.asset, o.value, o.leaf.policy(s, chain).script_pubkey()));
		}
		// Each new leaf's salt is its own: never another output's, never one
		// the server has seen on a leaf or promised to one (D44). The sender
		// chooses both nonces of a new leaf's salt. A transfer recorded and
		// not yet signed holds its outputs' salts itself, so the check
		// against the server's is made only for a transfer not yet recorded.
		let mut salts = Vec::with_capacity(m);
		for o in &req.outputs {
			let salt = o.leaf.salt();
			if salts.contains(&salt) {
				return Err(CosignError::SaltReused(crate::signer::hex(&salt)));
			}
			salts.push(salt);
		}
		if !recorded {
			// New HTLC and lock outputs of a supervised asset never lock funds
			// under a frozen landing program or during an asset pause.
			for o in &req.outputs {
				if o.leaf.htlc.is_some() {
					if let Some(l) = &o.leaf.landing {
						crate::supervision::check_program(&self.store, &self.finality, &self.params, o.asset, &l.program).await?;
					}
				}
				if let Some(ll) = &o.leaf.lock_landing {
					crate::supervision::check_program(&self.store, &self.finality, &self.params, o.asset, &ll.payer_program).await?;
					crate::supervision::check_program(&self.store, &self.finality, &self.params, o.asset, &ll.payee_program).await?;
				}
			}
			// A payment to a request past its lapse lands in a mailbox nobody
			// waits on: none is recorded from then. One recorded before
			// completes, as it was within the lapse when it was recorded.
			for (j, o) in req.outputs.iter().enumerate() {
				if let Some(until) = o.until {
					if now.to_consensus_u32() >= until {
						return Err(CosignError::RequestLapsed { output: j, until, now: now.to_consensus_u32() });
					}
				}
			}
			if let Some(known) = self.store.known_salts(&salts).await?.first() {
				return Err(CosignError::SaltReused(crate::signer::hex(known)));
			}
		}

		// The inputs, each checked.
		let mut checked = Vec::with_capacity(n);
		for i in &req.inputs {
			let c = self.check_input(&i.leaf_id, &transfer, now).await?;
			// A coin of an asset the operator stopped serving is its owner's
			// to take on the chain: the server takes no new work in it.
			if !self.params.assets.contains(&c.coin.asset) {
				return Err(CosignError::NotServed(format!("coin {} is of asset {}, which is not served by this operator now: its \
					owner takes it on the chain", i.leaf_id, c.coin.asset)));
			}
			self.check_htlc_input(&i.leaf_id, &c.coin, claiming).await?;
			crate::locks::check_input(&self.store, &c.coin, i.lock, now, recorded, &transfer).await?;
			checked.push(c);
		}
		let hops = 1 + checked.iter().map(|c| c.coin.hops).max().expect("an input");
		if hops > self.params.depth_limit {
			return Err(CosignError::DepthLimit { hops, limit: self.params.depth_limit });
		}
		// A lock leaves room for its ending, and its timeout fits.
		if !recorded {
			let coins: Vec<&arca_covenant::ValidCoin> = checked.iter().map(|c| &c.coin).collect();
			for o in &req.outputs {
				crate::locks::check_output_in(&self.store, &self.params, &o.leaf, now, hops, &coins).await?;
			}
		}

		// The values.
		let mut kept: BTreeMap<AssetId, u64> = BTreeMap::new();
		for (i, c) in req.inputs.iter().zip(&checked) {
			if i.checkpoint_value == 0 || i.checkpoint_value > c.coin.value {
				return Err(CosignError::Value(format!(
					"a checkpoint keeps {} of a coin of {}", i.checkpoint_value, c.coin.value)));
			}
			*kept.entry(c.coin.asset).or_insert(0) += i.checkpoint_value;
		}
		let mut paid: BTreeMap<AssetId, u64> = BTreeMap::new();
		for o in &outputs {
			*paid.entry(o.asset).or_insert(0) += o.value;
		}
		for (a, v) in &paid {
			let have = kept.get(a).copied().unwrap_or(0);
			if *v > have {
				return Err(CosignError::Value(format!("the outputs take {} of asset {}; the checkpoints keep {}", v, a, have)));
			}
		}

		// The margins are bounded. A transfer recorded passed this check when
		// it was recorded, against the floor of that moment; the same bytes
		// are judged as they were.
		if !recorded {
			self.check_margins(req, &checked, &outputs).await?;
		}

		// The owners' signatures.
		let plan = TransferPlan { locks: req.inputs.iter().map(|i| i.lock).collect(), checkpoint_exit: req.checkpoint_exit,
			inputs: checked.iter().zip(&req.inputs).map(|(c, i)| (c.coin.clone(), i.checkpoint_value)).collect(),
			outputs: outputs.clone(),
		};
		let mut messages = Vec::with_capacity(n);
		for (k, i) in req.inputs.iter().enumerate() {
			let cp = plan.checkpoint_message(k).map_err(|e| CosignError::Internal(e.to_string()))?.digest;
			let re = plan.reassignment_message(k).map_err(|e| CosignError::Internal(e.to_string()))?.digest;
			// The checkpoint's owner signs both: the coin's owner, or for a
			// lock the holder of the path it is ended by.
			let signer = plan.checkpoint(k).owner;
			if !verify_digest(&i.checkpoint_sig, &cp, &signer) {
				return Err(CosignError::BadSignature { input: k, which: "checkpoint" });
			}
			if !verify_digest(&i.reassignment_sig, &re, &signer) {
				return Err(CosignError::BadSignature { input: k, which: "reassignment" });
			}
			messages.push((cp, re));
		}
		// Each delegation, against the outputs as the server builds them;
		// one for a coin that rests on no lowest node with RECLAIM-D is of no
		// use and is not kept, nor one by an order resting again (a cancel),
		// whose key delegated at its fill (`ValidCoin::is_rest`).
		let policies: Vec<arca_covenant::LeafPolicy> = req.outputs.iter().map(|o| o.leaf.policy(s, chain)).collect();
		let mut delegations = vec![];
		for (k, (c, i)) in checked.iter().zip(&req.inputs).enumerate() {
			let Some(d) = &i.delegation_sig else { continue };
			if crate::delegations::check(&c.coin, chain, &outputs, &policies, d).is_err() {
				return Err(CosignError::BadSignature { input: k, which: "delegation" });
			}
			if !c.coin.release_nodes().is_empty() && !c.coin.is_rest() {
				delegations.push((c.coin.id, *d));
			}
		}

		// Bound each completable RECLAIM-D lowest node's consent tree to
		// RECLAIM_STEPS (32). Pure 1-output lock endings with no new lock
		// output are exempt from the step check (while still acquiring the
		// node locks so they cannot race with ordinary transfers); each new
		// lock output reserves +1 extra step so its later ending fits.
		let step_cost = reclaim_step_cost(req, outputs.len());
		let delegating_coins: Vec<&arca_covenant::ValidCoin> = checked.iter().zip(&req.inputs)
			.filter(|(c, i)| i.delegation_sig.is_some() && !c.coin.is_rest() && !c.coin.release_nodes().is_empty())
			.map(|(c, _)| &c.coin)
			.collect();
		let lock_coins: Vec<&arca_covenant::ValidCoin> = checked.iter()
			.filter(|c| !c.coin.is_rest() && !c.coin.release_nodes().is_empty())
			.map(|c| &c.coin)
			.collect();
		let del_rows: Vec<([u8; 32], [u8; 64])> = delegations.iter().map(|(id, d)| (id.0, sig_bytes(d))).collect();

		// The new coins' ids, from the reassignment.
		let parts: Vec<(LeafId, [u8; 32])> = checked.iter().enumerate()
			.map(|(k, c)| (c.coin.id, plan.checkpoint(k).taproot().program())).collect();
		let new_ids: Vec<LeafId> = req.outputs.iter().enumerate()
			.map(|(j, o)| transfer_id(&parts, &outputs, j as u8, &o.leaf.policy(s, chain).program())).collect();
		let made: Vec<crate::store::NewLock> = req.outputs.iter().zip(&new_ids).filter_map(|(o, id)| o.leaf.lock.map(|t| crate::store::NewLock {
			leaf_id: id.0, payment_hash: t.payment_hash, payee: o.leaf.owner.serialize(), payer: t.refunder.serialize(),
			payer_mailbox: o.payer_mailbox.unwrap_or(t.refunder).serialize(),
			timeout: t.timeout.to_consensus_u32(),
		})).collect();

		// A new transfer is first asked of the signer, with nothing recorded
		// or signed: whether it would sign each message. One it refuses for
		// what it asks is refused here and recorded nowhere, and the same
		// request again gets the same answer.
		let known = self.store.transfer(&transfer).await?;
		let was_recorded = known.is_some();
		if let (None, Some(cost)) = (&known, step_cost) {
			if !delegating_coins.is_empty() {
				if let Some(v) = self.store.check_reclaim_steps(&delegating_coins, cost).await? {
					return Err(CosignError::ReclaimSteps { node: v.node, steps: v.steps, limit: v.limit });
				}
			}
		}
		let mut asked_first = false;
		if known.is_none() || claiming.is_some() {
			match self.check_messages(&checked, req, &plan, &outputs).await? {
				Ok(()) => asked_first = true,
				Err((k, e)) if matches!(e, SignerError::Declined(_) | SignerError::Frozen(_)) => {
					log::warn!("transfer {} refused before it was recorded: the signer refuses coin {}'s message for good: {}",
						crate::signer::hex(&transfer), checked[k].coin.id, e);
					return Err(CosignError::Signer(e));
				},
				// Asked only whether it would be co-signed: not while the
				// signer cannot say so.
				Err((_, e)) if claiming.is_some() => return Err(CosignError::Signer(e)),
				// Anything else is met again below, the transfer recorded.
				Err(_) => {},
			}
		}
		// Every check made, nothing recorded, nothing signed.
		if claiming.is_some() {
			return Ok(None);
		}

		let ended_locks: Vec<([u8; 32], crate::store::LockState, Option<[u8; 32]>)> = checked.iter().zip(&req.inputs)
			.filter_map(|(c, i)| {
				let spend = i.lock?;
				let (state, preimage) = crate::locks::ending(spend);
				Some((c.coin.id.0, state, preimage))
			}).collect();

		// Recorded before anything is signed; a repeated request finds it.
		match known {
			Some(t) if t.signed => return self.answer(&transfer).await.map(Some),
			// Recorded, not yet signed: the signer was not reached last time.
			// New delegations supplied on replay are step-checked under the
			// node locks before insertion; already-stored ones are no-ops.
			// Ensure any ended locks are recorded atomically while the transfer
			// is still `'recorded'` (upgrade path from earlier binaries).
			Some(_) => {
				if !ended_locks.is_empty() {
					self.store.ensure_locks_ended(&transfer, &ended_locks).await.map_err(|e| match e {
						StoreError::LockEnded(id) => CosignError::Lock(format!("the lock {} was ended by another transfer: the operator co-signs one ending of a lock", id)),
						other => other.into(),
					})?;
				}
				if !made.is_empty() || !del_rows.is_empty() {
					let nodes = crate::delegations::delegated_node_hashes(&lock_coins);
					let _step_guards = if !nodes.is_empty() {
						self.store.node_step_locks().lock_all(&nodes).await
					} else {
						vec![]
					};
					self.store.record_replay_delegations(
						&transfer, &nodes, &delegating_coins, &del_rows, &made, step_cost.is_some(),
					).await?;
				}
			},
			None => {
				let lock_nodes = crate::delegations::delegated_node_hashes(&lock_coins);
				let _step_guards = if !lock_nodes.is_empty() {
					self.store.node_step_locks().lock_all(&lock_nodes).await
				} else {
					vec![]
				};
				let ins: Vec<NewTransferInput> = req.inputs.iter().enumerate().map(|(k, i)| NewTransferInput {
					leaf_id: i.leaf_id.0,
					checkpoint_value: i.checkpoint_value,
					checkpoint_owner_sig: sig_bytes(&i.checkpoint_sig),
					reassignment_owner_sig: sig_bytes(&i.reassignment_sig),
					checkpoint_script: plan.checkpoint(k).script_pubkey().to_bytes(),
				}).collect();
				// Each output is posted to its mailbox as pending with the
				// record (D61): the latest it can complete by is the earliest
				// expiry of a batch its coins rest on.
				let until = checked.iter().filter_map(|c| first_expiry(&c.record)).min();
				let outs: Vec<NewTransferOutput> = req.outputs.iter().zip(&outputs).zip(&new_ids).map(|((o, out), id)| NewTransferOutput {
					coin: NewCoin {
						leaf_id: id.0,
						kind: LeafKind::Transfer,
						asset: o.asset.into_inner().to_byte_array(),
						value: o.value,
						owner_key: o.leaf.owner.serialize(),
						script_pubkey: out.script_pubkey.to_bytes(),
						hops: hops as u16,
						record: vec![],
						state: LeafState::Pending,
						salt: o.leaf.salt(),
						promised_to: None,
						// The sender's creator nonce, not one the operator issued.
						operator_nonce: None,
						scripts: vec![NewScript { script_pubkey: out.script_pubkey.to_bytes(), kind: ScriptKind::Leaf }],
						maker_coin: false,
					},
					mailbox_key: o.mailbox.unwrap_or(o.leaf.owner).serialize(),
					notice: serde_json::to_vec(&crate::api::MailboxNotice {
						transfer_id: crate::signer::hex(&transfer), leaf_id: id.to_string(), asset: Some(o.asset.to_string()),
						value: Some(o.value.to_string()), owner: Some(crate::signer::hex(&o.leaf.owner.serialize())),
						owner_nonce: Some(crate::signer::hex(&o.leaf.owner_nonce)), until, reason: None,
					}).expect("a notice"),
				}).collect();
				let spent: Vec<(LeafId, u64)> = plan.inputs.iter().map(|(c, v)| (c.id, *v)).collect();
				let reassignment = NewReassignment {
					first_output: sha256(&outputs[0].record()),
					inputs: encode_inputs(&spent),
					outputs: encode_outputs(&outputs),
				};
				let admit = |seen: &[(Vec<u8>, Vec<u8>)]| -> Result<(), String> {
					let mut known = SeenReassignments::new();
					for (i, o) in seen {
						known.admit(&decode_inputs(i)?, &decode_outputs(o)?).map_err(|e| e.to_string())?;
					}
					plan.admit(&mut known).map_err(|e| e.to_string())
				};
				// What the signer is to sign for it, recorded with it: the
				// database never holds a transfer the signer signed for and
				// forgets it ([`crate::server`] checks at start).
				let signer_messages: Vec<SignerMessage> = checked.iter().enumerate().flat_map(|(k, c)| {
					let cp = plan.checkpoint(k);
					[
						SignerMessage { owner: cp.owner.serialize(), salt: c.coin.leaf.salt, digest: messages[k].0, forfeit: false },
						SignerMessage { owner: cp.owner.serialize(), salt: cp.salt, digest: messages[k].1, forfeit: false },
					]
				}).collect();
				let step_check = crate::store::ReclaimStepCheck {
					lock_nodes: &lock_nodes,
					check: step_cost.map(|c| (delegating_coins.as_slice(), c)),
				};
				self.store.record_transfer(&transfer, &reassignment, admit, &ins, &outs, &signer_messages, &del_rows, &made, &ended_locks, &step_check)
					.await.map_err(|e| match e {
						StoreError::LeafSpent(id) => CosignError::DoubleSpend(id.parse().unwrap_or(req.inputs[0].leaf_id)),
						StoreError::LeafNotLive(id, state) => CosignError::NotLive(id.parse().unwrap_or(req.inputs[0].leaf_id), state),
						StoreError::LockEnded(id) => CosignError::Lock(format!("the lock {} was ended by another transfer: the operator co-signs one ending of a lock", id)),
						other => other.into(),
					})?;
			},
		}

		// Nothing of it is signed while the signer holds anything else under
		// an input's salt: it would refuse that input, after signing every
		// input before it, and leave them spent.
		let signed_part = self.held_under(&checked, &messages, &transfer).await?;

		// Nor while the signer would refuse any of its messages (asked
		// again for a transfer recorded earlier, unless this request asked
		// it already). A refusal it would repeat however often it is asked
		// is final: with nothing of the transfer signed, its record is
		// dropped and its inputs given back, so their owner can pay them
		// again. Any other error leaves the transfer recorded, for the same
		// request to complete.
		if !asked_first {
			if let Err((k, e)) = self.check_messages(&checked, req, &plan, &outputs).await? {
				return Err(self.declined(e, &checked[k].coin.id, signed_part, &transfer).await);
			}
		}

		// Now S signs, in its own process; each signature is checked against
		// the message the server built. The latest entry of the record they
		// were recorded as, signed, goes with the coins.
		let mut sigs = Vec::with_capacity(n);
		let mut head: Option<crate::store::RecordHeadRow> = None;
		let mut latest = |h: Option<crate::signer::SignedHead>| {
			if let Some(h) = h {
				if let Some(s) = h.signature {
					if head.is_none_or(|x| x.0 < h.entry) {
						head = Some((h.entry, h.hash, sig_bytes(&s)));
					}
				}
			}
		};
		for (k, (c, i)) in checked.iter().zip(&req.inputs).enumerate() {
			let cp_out = plan.checkpoint_output(k);
			let owner = plan.checkpoint(k).owner;
			let cp = self.signer.rebind_recorded(&owner, &i.checkpoint_sig, &c.coin.leaf.salt,
				crate::signer::After::of_spend(&c.coin.leaf, plan.lock(k)),
				c.coin.asset, c.coin.value, std::slice::from_ref(&cp_out), alone(&c.coin)).await;
			let (cp, h) = match cp {
				Ok(x) => x,
				// The first message of the transfer refused: nothing of it is
				// signed, so a final refusal drops its record.
				Err(e) if k == 0 && !signed_part => return Err(self.refused_first(e, &c.coin.id, &transfer).await),
				Err(e) => return Err(lost_spend(e, &c.coin.id)),
			};
			latest(h);
			let checkpoint = plan.checkpoint(k);
			let named = named_for(&plan, k, n);
			let (re, h) = self.signer.rebind_recorded(&checkpoint.owner, &i.reassignment_sig, &checkpoint.salt, crate::signer::After::NONE,
				c.coin.asset, plan.inputs[k].1, &outputs, named).await.map_err(|e| lost_spend(e, &c.coin.id))?;
			latest(h);
			if !verify_digest(&cp, &messages[k].0, &s) || !verify_digest(&re, &messages[k].1, &s) {
				return Err(CosignError::Internal("the signer signed another message than the server built".into()));
			}
			sigs.push((cp, re));
		}

		// Each new coin's record, checked as its receiver will check it; for
		// a transfer recorded earlier, with no horizon: its coins may have
		// passed a batch's exit deadline since, and only the expiry refuses.
		let mut bases: Vec<Transaction> = checked.iter().flat_map(|c| c.bases.clone()).collect();
		bases.dedup_by_key(|t| t.txid());
		let policy = if was_recorded { WalletPolicy { horizon: 0, ..self.params.policy(now) } } else { self.params.policy(now) };
		let mut records = Vec::with_capacity(m);
		for (j, o) in req.outputs.iter().enumerate() {
			let record = CoinRecord::Transfer(Box::new(Transfer {
				inputs: checked.iter().zip(&req.inputs).zip(&sigs).enumerate().map(|(k, ((c, i), (cp, re)))| TransferInput { lock: i.lock, exit: plan.exit(k),
					coin: c.record.clone(),
					checkpoint_value: i.checkpoint_value,
					checkpoint: Pair { operator: *cp, owner: i.checkpoint_sig },
					reassignment: Pair { operator: *re, owner: i.reassignment_sig },
				}).collect(),
				outputs: outputs.clone(),
				index: j as u8,
				leaf: o.leaf,
			}));
			let valid = record.validate(&bases, &policy, &o.leaf.owner, &o.leaf.owner_nonce)
				.map_err(|error| CosignError::InvalidCoin { leaf: new_ids[j], error })?;
			if valid.id != new_ids[j] {
				return Err(CosignError::Internal("a new coin's record gives another id".into()));
			}
			records.push((new_ids[j].0, record.to_bytes().map_err(|e| CosignError::Internal(e.to_string()))?));
		}
		let sig_bytes_list: Vec<([u8; 64], [u8; 64])> = sigs.iter().map(|(a, b)| (sig_bytes(a), sig_bytes(b))).collect();
		self.store.complete_transfer(&transfer, &sig_bytes_list, &records, head).await?;
		log::info!("co-signed transfer {} of {} input(s) into {} new leaf/leaves",
			crate::signer::hex(&transfer), n, m);
		self.answer(&transfer).await.map(Some)
	}

	/// An `htlc-1` coin is given up only once its payment is decided against
	/// its owner's claim on the operator: one paid out of the tree, only
	/// once the payment failed (the operator never paid, and never will);
	/// one received, only through its claim, the preimage handed over
	/// (`lightning_receive_claim`). A coin the operator could claim with a
	/// preimage it holds is never co-signed back to its owner. With
	/// `claiming`, the hash of a payment received whose claim is being
	/// checked before its preimage is taken ([`Cosigner::check_claim`]), that
	/// payment's leaf passes while the payment is still held.
	async fn check_htlc_input(&self, id: &LeafId, coin: &arca_covenant::ValidCoin, claiming: Option<&[u8; 32]>) -> Result<(), CosignError> {
		let Some(t) = &coin.leaf.htlc else { return Ok(()) };
		match t.direction {
			arca_covenant::HtlcDirection::Send => match self.store.send(&t.payment_hash).await? {
				Some(row) if row.state == crate::store::SendState::Failed && row.htlc_leaf_id == id.0 => Ok(()),
				Some(row) => Err(CosignError::Htlc(format!("coin {} is the htlc-1 leaf of a Lightning payment that is {}: the operator \
					co-signs its spend only once the payment has failed", id, row.state.name()))),
				None => Err(CosignError::Htlc(format!("coin {} is an htlc-1 leaf of no Lightning payment this operator knows", id))),
			},
			// A leaf received over Lightning: only once its owner has handed
			// over the preimage, which settles the payment it was issued
			// against.
			arca_covenant::HtlcDirection::Receive => {
				let about_to = claiming == Some(&t.payment_hash);
				let claimed = match self.store.receive(&t.payment_hash).await? {
					Some(r) if r.state == crate::store::ReceiveState::Claimed
						|| (about_to && r.state == crate::store::ReceiveState::Accepted) => match r.participation_id {
						Some(p) => self.store.participation(&p).await?
							.is_some_and(|p| p.outputs.first().and_then(|o| o.leaf_id) == Some(id.0)),
						None => false,
					},
					_ => false,
				};
				if claimed {
					Ok(())
				} else {
					Err(CosignError::Htlc(format!("coin {} is an htlc-1 leaf of a payment received over Lightning: the operator co-signs \
						its spend only with the payment's preimage (lightning_receive_claim)", id)))
				}
			},
		}
	}

	/// The least margin of a transaction of `vsize` vbytes in `asset`: four
	/// times the node's floor when it accepts the asset for fees now, one
	/// atom when it does not.
	async fn least_margin(&self, asset: AssetId, vsize: usize) -> Result<u64, CosignError> {
		match fees::floor_per_kvb(&self.finality, asset).await.map_err(|e| CosignError::Internal(e.to_string()))? {
			Some(f) => Ok(margin_for(vsize, f, fees::MULTIPLE).max(1)),
			None => Ok(1),
		}
	}

	/// Each checkpoint's margin, and the reassignment's, within the bounds:
	/// see the [module documentation](self). Each transaction is sized as a
	/// wallet sizes it: the checkpoint keeping the whole coin, and the
	/// reassignment with every input and output in the first input's asset
	/// (an explicit output's size does not depend on its asset or value).
	async fn check_margins(&self, req: &TransferRequest, checked: &[Checked], outputs: &[ExplicitOutput]) -> Result<(), CosignError> {
		let cap = self.params.max_margin_multiple;
		fn internal<E: std::fmt::Display>(e: E) -> CosignError {
			CosignError::Internal(e.to_string())
		}
		let dummy = Signature::from_slice(&[1; 64]).expect("64 bytes");
		let pair = Pair { operator: dummy, owner: dummy };
		let first = checked[0].coin.asset;
		let mut sized = Vec::with_capacity(checked.len());
		for (k, (i, c)) in req.inputs.iter().zip(checked).enumerate() {
			// A lock's checkpoint is sized by the ending it is given up by.
			let vi = ValidInput { lock: i.lock,
				coin: c.coin.clone(), checkpoint: c.coin.checkpoint_spent(i.lock, req.checkpoint_exit && c.coin.exit_allowed(), c.coin.value),
				checkpoint_value: c.coin.value,
				checkpoint_pair: pair, reassignment_pair: pair,
			};
			let vsize = vi.checkpoint_tx(OutPoint::default(), &FeeSource::Reserve).map_err(internal)?.tx.vsize();
			let least = self.least_margin(c.coin.asset, vsize).await?;
			let margin = c.coin.value - i.checkpoint_value;
			if margin < least || margin > least.saturating_mul(cap) {
				return Err(CosignError::Margin(format!(
					"input {}'s checkpoint leaves {} of asset {} for its fee; the operator takes {} to {}",
					k, margin, c.coin.asset, least, least.saturating_mul(cap))));
			}
			let mut same = vi;
			same.coin.asset = first;
			sized.push(same);
		}
		let small: Vec<ExplicitOutput> = outputs.iter().map(|o| ExplicitOutput::new(first, 1, o.script_pubkey.clone())).collect();
		let cps: Vec<OutPoint> = (0..sized.len()).map(|i| OutPoint::new(elements::Txid::all_zeros(), i as u32)).collect();
		let vsize = arca_covenant::transfer::reassignment_tx(&sized, &small, &cps, &FeeSource::Reserve).map_err(internal)?.tx.vsize();
		let mut margins: BTreeMap<AssetId, u64> = BTreeMap::new();
		for (i, c) in req.inputs.iter().zip(checked) {
			*margins.entry(c.coin.asset).or_default() += i.checkpoint_value;
		}
		for o in outputs {
			let m = margins.entry(o.asset).or_default();
			*m = m.saturating_sub(o.value);
		}
		let mut pays = None;
		let mut least_any = vec![];
		for (a, m) in &margins {
			let least = self.least_margin(*a, vsize).await?;
			least_any.push(format!("{} of asset {}", least, a));
			if *m > least.saturating_mul(cap) {
				return Err(CosignError::Margin(format!(
					"the reassignment leaves {} of asset {} for its fee; the operator takes at most {}", m, a, least.saturating_mul(cap))));
			}
			if *m >= least {
				pays.get_or_insert(*a);
			}
		}
		if pays.is_none() {
			return Err(CosignError::Margin(format!(
				"the reassignment leaves no margin that pays its fee: at least {}", least_any.join(", or "))));
		}
		Ok(())
	}

	/// The stored answer to the transfer `transfer`.
	async fn answer(&self, transfer: &[u8; 32]) -> Result<Cosigned, CosignError> {
		let t = self.store.transfer(transfer).await?.ok_or_else(|| CosignError::Internal("a transfer vanished".into()))?;
		let mut signatures = vec![];
		for (_, _, s) in &t.inputs {
			let (cp, re) = s.ok_or_else(|| CosignError::Internal("a signed transfer without signatures".into()))?;
			signatures.push((sig_from(&cp)?, sig_from(&re)?));
		}
		let mut outputs = vec![];
		for (id, _) in &t.outputs {
			let row = self.store.leaf(id).await?.ok_or_else(|| CosignError::Internal("an output vanished".into()))?;
			let record = CoinRecord::from_bytes(&row.record).map_err(|e| CosignError::Internal(e.to_string()))?;
			outputs.push((LeafId(*id), record));
		}
		Ok(Cosigned { transfer_id: *transfer, signatures, outputs, signer_head: t.signer_head })
	}

	/// The check a round makes before it accepts an owner's release of a
	/// leaf's lowest node: the leaf must have no open out-of-round
	/// reassignment, or the sender could void the receiver's chain together
	/// with the operator.
	pub async fn check_release(&self, leaf_id: &LeafId) -> Result<(), CosignError> {
		self.store.leaf(&leaf_id.0).await?.ok_or(CosignError::UnknownLeaf(*leaf_id))?;
		if self.store.spent_by_transfer(&leaf_id.0).await?.is_some() {
			return Err(CosignError::OpenReassignment(*leaf_id));
		}
		Ok(())
	}

	/// The signer the cosigner asks.
	pub fn signer(&self) -> &SignerClient {
		&self.signer
	}

	pub fn finality(&self) -> &Arc<FinalityService> {
		&self.finality
	}

	/// What the signer holds under the salt of each input of transfer
	/// `transfer` (`checked`, whose checkpoint messages are the first of each
	/// pair in `messages`), asked before it signs anything of it. Anything
	/// there but this transfer's own checkpoint (a forfeit, signed in a
	/// refresh and still standing, or another spend) refuses the transfer,
	/// naming the coin and what the signer holds, as the signer would refuse
	/// that input (`double_spend`). When nothing of the transfer is signed,
	/// its record is dropped and its inputs given back, so every other input
	/// stays payable and refreshable; one the signer has already signed part
	/// of (asked before this check existed) keeps its record. Returns whether
	/// the signer holds part of the transfer already: its own checkpoint of
	/// an input, signed when it was asked before.
	async fn held_under(&self, checked: &[Checked], messages: &[([u8; 32], [u8; 32])], transfer: &[u8; 32]) -> Result<bool, CosignError> {
		let mut other = None;
		let mut signed_part = false;
		for (k, c) in checked.iter().enumerate() {
			for e in self.signer.under(&c.coin.leaf.salt).await? {
				if e.kind == crate::signer::Signed::Spend && e.digest == messages[k].0 {
					signed_part = true;
				} else if other.is_none() {
					other = Some((k, e));
				}
			}
		}
		let Some((k, e)) = other else { return Ok(signed_part) };
		let leaf = checked[k].coin.id;
		let what = e.kind.the();
		let refused = SignerError::AlreadySigned(format!(
			"{}: coin {}: S has already co-signed {} {} under salt {} (entry {}, for the leaf of {}); the signer co-signs one message \
			 under a salt, ever, so it signs nothing of this transfer",
			crate::signer::ALREADY_SIGNED, leaf, what, crate::signer::hex(&e.digest), crate::signer::hex(&e.salt), e.n,
			crate::signer::hex(&e.owner)));
		if signed_part {
			return Err(lost_spend(refused, &leaf));
		}
		match self.store.drop_transfer(transfer, &format!("double_spend: {}", refused)).await {
			Ok(back) => log::warn!("transfer {} refused before anything of it was signed: the signer holds {} of coin {} (entry {}); \
				the transfer's record is dropped and {} input(s) given back", crate::signer::hex(transfer), what, leaf, e.n, back.len()),
			Err(d) => log::error!("transfer {} refused before anything of it was signed, for {} of coin {} the signer holds, and its record \
				could not be dropped: {}", crate::signer::hex(transfer), what, leaf, d),
		}
		if e.kind == crate::signer::Signed::Spend {
			log::error!("the signer holds a spend of coin {} (entry {}) that the database does not: the database has lost a spend the \
				signer co-signed", leaf, e.n);
		}
		Err(CosignError::Signer(refused))
	}

	/// The signer's refusal of the first message of transfer `transfer`,
	/// of coin `leaf`: nothing of the transfer is signed. When the signer
	/// holds a forfeit of the coin (given up in a refresh, and given back
	/// while that forfeit stood in its record), the transfer's record is
	/// dropped and its inputs given back, and the log names the forfeit: the
	/// database has lost no spend. Any other refusal the signer would repeat
	/// however often it is asked drops it the same way ([`Self::declined`]).
	async fn refused_first(&self, e: SignerError, leaf: &LeafId, transfer: &[u8; 32]) -> CosignError {
		if let SignerError::AlreadySigned(m) = &e {
			if names_forfeit(m) {
				match self.store.drop_transfer(transfer, &format!("double_spend: {}", m)).await {
					Ok(back) => log::warn!("transfer {} refused: the signer holds a forfeit of coin {}, which was given up in a refresh, \
						so the coin is its owner's on the chain only; the transfer's record is dropped and {} input(s) given back ({})",
						crate::signer::hex(transfer), leaf, back.len(), m),
					Err(d) => log::error!("transfer {} refused for a forfeit of coin {} the signer holds, and its record could not be \
						dropped: {} ({})", crate::signer::hex(transfer), leaf, d, m),
				}
				return CosignError::Signer(e);
			}
		}
		if matches!(e, SignerError::Declined(_) | SignerError::Frozen(_)) {
			return self.declined(e, leaf, false, transfer).await;
		}
		lost_spend(e, leaf)
	}

	/// Asks the signer whether it would sign each message of a transfer
	/// (each input's checkpoint, then its reassignment), with nothing
	/// recorded or signed: `Ok(Err((k, e)))` names the first input refused
	/// and the signer's answer.
	async fn check_messages(&self, checked: &[Checked], req: &TransferRequest, plan: &TransferPlan, outputs: &[ExplicitOutput])
		-> Result<Result<(), (usize, SignerError)>, CosignError>
	{
		let n = checked.len();
		for (k, (c, i)) in checked.iter().zip(&req.inputs).enumerate() {
			let cp_out = plan.checkpoint_output(k);
			let checkpoint = plan.checkpoint(k);
			let cp = self.signer.check_rebind(&checkpoint.owner, &i.checkpoint_sig, &c.coin.leaf.salt,
				crate::signer::After::of_spend(&c.coin.leaf, plan.lock(k)), c.coin.asset, c.coin.value, std::slice::from_ref(&cp_out), alone(&c.coin)).await;
			let asked = match cp {
				Ok(()) => self.signer.check_rebind(&checkpoint.owner, &i.reassignment_sig, &checkpoint.salt, crate::signer::After::NONE, c.coin.asset,
					plan.inputs[k].1, outputs, named_for(plan, k, n)).await,
				e => e,
			};
			if let Err(e) = asked {
				return Ok(Err((k, e)));
			}
		}
		Ok(Ok(()))
	}

	/// The signer's answer `e` to the check of transfer `transfer`'s
	/// message for coin `leaf`, before anything of it is signed now
	/// (`signed_part` when the signer holds part of it from an earlier
	/// request). A refusal the signer would repeat however often it is asked
	/// ([`SignerError::is_final`]), with nothing of the transfer signed,
	/// drops its record and gives its inputs back: the transfer is refused
	/// for good, and its owner may pay the coins again. With part of it signed, the
	/// record stays (the database never forgets what the signer signed) and
	/// the refusal is logged: the transfer can no longer complete, and the
	/// coin the signer holds a spend of goes home on the chain. Any other
	/// error leaves the record for the same request to complete.
	async fn declined(&self, e: SignerError, leaf: &LeafId, signed_part: bool, transfer: &[u8; 32]) -> CosignError
	{
		if !e.is_final() {
			return CosignError::Signer(e);
		}
		if signed_part {
			log::error!("transfer {}: the signer refuses coin {}'s message for good ({}), and holds part of the transfer already, signed \
				when it was asked before: the transfer cannot complete, and its record stays", crate::signer::hex(transfer), leaf, e);
			return lost_spend(SignerError::Failed(format!("{} (part of the transfer is signed already: it stays recorded)", e)), leaf);
		}
		match self.store.drop_transfer(transfer, &format!("{}: {}", CosignError::Signer(e.clone()).code(), e)).await {
			Ok(back) => log::warn!("transfer {} refused for good before anything of it was signed: coin {}: {}; its record is dropped and \
				{} input(s) given back", crate::signer::hex(transfer), leaf, e, back.len()),
			Err(d) => log::error!("transfer {} refused for good before anything of it was signed (coin {}: {}), and its record could not \
				be dropped: {}", crate::signer::hex(transfer), leaf, e, d),
		}
		CosignError::Signer(e)
	}
}

impl Cosigner {
	/// D61 for a transfer recorded before its server posted notices (an
	/// operator moved from an older version with a transfer in flight): every
	/// output of a transfer recorded and not yet signed with no notice in its
	/// mailbox is posted one as pending, naming its leaf, transfer, asset,
	/// value and owner key, and the earliest first expiry of the batches the
	/// transfer's inputs rest on. The owner's nonce of a recorded output is
	/// not kept, so it names none: the receiving wallet finds it by the owner
	/// key. Run at every start; posts nothing twice. Returns how many it
	/// posted.
	pub async fn post_missing_notices(&self) -> Result<usize, StoreError> {
		let mut posted = 0;
		for id in self.store.recorded_transfers().await? {
			let Some(t) = self.store.transfer(&id).await? else { continue };
			if t.signed {
				continue;
			}
			let mut until: Option<u32> = None;
			for (leaf, _, _) in &t.inputs {
				let Some(row) = self.store.leaf(leaf).await? else { continue };
				if let Some(e) = CoinRecord::from_bytes(&row.record).ok().as_ref().and_then(first_expiry) {
					until = Some(until.map_or(e, |u| u.min(e)));
				}
			}
			for (leaf, mailbox) in &t.outputs {
				let Some(row) = self.store.leaf(leaf).await? else { continue };
				let notice = serde_json::to_vec(&crate::api::MailboxNotice {
					transfer_id: crate::signer::hex(&id), leaf_id: crate::signer::hex(leaf),
					asset: Some(AssetId::from_byte_array(row.asset).to_string()), value: Some(row.value.to_string()),
					owner: Some(crate::signer::hex(&row.owner_key)), owner_nonce: None, until, reason: None,
				}).expect("a notice");
				if self.store.post_notice_once(mailbox, leaf, &notice).await? {
					posted += 1;
				}
			}
		}
		Ok(posted)
	}
}

/// The earliest first expiry among the batches `record` rests on, as its
/// record names them; `None` for a coin resting on boards alone.
pub(crate) fn first_expiry(record: &CoinRecord) -> Option<u32> {
	match record {
		CoinRecord::Leaf { record, .. } => record.schedule.expiries().first().map(|e| e.to_consensus_u32()),
		CoinRecord::Accumulator { record, .. } => record.schedule.expiries().first().map(|e| e.to_consensus_u32()),
		CoinRecord::Board(_) => None,
		CoinRecord::Transfer(_) | CoinRecord::Fill(_) => record.parents().into_iter().filter_map(first_expiry).min(),
	}
}

/// The signer's refusal, logged loudly when its record holds another spend
/// of the coin: the database let through a second spend, so it has lost one
/// the signer co-signed; or, when what it holds is a forfeit of the coin,
/// that the coin was given up in a refresh and given back while its forfeit
/// stood in the signer's record.
pub(crate) fn lost_spend(e: SignerError, leaf: &LeafId) -> CosignError {
	if let SignerError::AlreadySigned(m) = &e {
		if names_forfeit(m) {
			log::error!("the signer refused a spend of leaf {}: its record holds a forfeit of the coin, signed in a refresh the \
				database let go, so the coin is its owner's on the chain only ({})", leaf, m);
		} else {
			log::error!("the signer refused a second spend of leaf {} that the database allowed: the database has lost a spend \
				the signer co-signed ({})", leaf, m);
		}
	}
	CosignError::Signer(e)
}

/// Whether the signer's `already_signed` refusal names a forfeit it holds
/// under the salt, rather than a spend.
fn names_forfeit(m: &str) -> bool {
	m.contains("already co-signed the forfeit")
}

pub(crate) fn sig_bytes(s: &Signature) -> [u8; 64] {
	let mut b = [0u8; 64];
	b.copy_from_slice(s.as_ref());
	b
}

fn sig_from(b: &[u8; 64]) -> Result<Signature, CosignError> {
	Signature::from_slice(b).map_err(|e| CosignError::Internal(e.to_string()))
}

/// A reassignment's inputs, as the store keeps them: each coin's id and its
/// checkpoint's value.
pub(crate) fn encode_inputs(inputs: &[(LeafId, u64)]) -> Vec<u8> {
	let mut w = vec![inputs.len() as u8];
	for (id, v) in inputs {
		w.extend(id.0);
		w.extend(v.to_le_bytes());
	}
	w
}

pub(crate) fn decode_inputs(b: &[u8]) -> Result<Vec<(LeafId, u64)>, String> {
	let bad = || "a stored reassignment's inputs do not decode".to_string();
	let n = *b.first().ok_or_else(bad)? as usize;
	if b.len() != 1 + n * 40 {
		return Err(bad());
	}
	Ok((0..n).map(|i| {
		let at = 1 + i * 40;
		(LeafId(b[at..at + 32].try_into().expect("32")), u64::from_le_bytes(b[at + 32..at + 40].try_into().expect("8")))
	}).collect())
}

/// A reassignment's committed outputs, as the store keeps them.
pub(crate) fn encode_outputs(outputs: &[ExplicitOutput]) -> Vec<u8> {
	let mut w = vec![outputs.len() as u8];
	for o in outputs {
		w.extend(o.asset.into_inner().to_byte_array());
		w.extend(o.value.to_le_bytes());
		let spk = o.script_pubkey.as_bytes();
		w.extend((spk.len() as u16).to_le_bytes());
		w.extend(spk);
	}
	w
}

pub(crate) fn decode_outputs(b: &[u8]) -> Result<Vec<ExplicitOutput>, String> {
	let bad = || "a stored reassignment's outputs do not decode".to_string();
	let mut at = 1;
	let n = *b.first().ok_or_else(bad)? as usize;
	let mut out = Vec::with_capacity(n);
	for _ in 0..n {
		let take = |at: &mut usize, len: usize| -> Result<&[u8], String> {
			let s = b.get(*at..*at + len).ok_or_else(bad)?;
			*at += len;
			Ok(s)
		};
		let asset = AssetId::from_byte_array(take(&mut at, 32)?.try_into().expect("32"));
		let value = u64::from_le_bytes(take(&mut at, 8)?.try_into().expect("8"));
		let len = u16::from_le_bytes(take(&mut at, 2)?.try_into().expect("2")) as usize;
		let spk = elements::Script::from(take(&mut at, len)?.to_vec());
		out.push(ExplicitOutput::new(asset, value, spk));
	}
	if at != b.len() {
		return Err(bad());
	}
	Ok(out)
}

/// What the signer is told a `vtxo-2` checkpoint's reassignment names: input
/// `k` of the `n` checkpoints of `plan`. `None` for a `vtxo-1` checkpoint.
fn named_for(plan: &TransferPlan, k: usize, n: usize) -> Option<WireNamed> {
	plan.checkpoint(k).v2.then(|| WireNamed::new(k as u32, &(0..n).map(|j| plan.checkpoint_output(j)).collect::<Vec<_>>()))
}

/// The RECLAIM-D step cost for a proposed transfer (`1 + outputs_len +
/// lock_outputs_count`), or `None` when the transfer is exempt from the
/// step bound: a pure 1-output ending of `htlc-2` lock(s) with no new lock
/// output (an HTLC claim or refund is never blocked).
fn reclaim_step_cost(req: &TransferRequest, outputs_len: usize) -> Option<usize> {
	let pure_lock_ending = !req.inputs.is_empty()
		&& req.inputs.iter().all(|i| i.lock.is_some())
		&& outputs_len == 1
		&& req.outputs.iter().all(|o| o.leaf.lock.is_none());
	if pure_lock_ending {
		return None;
	}
	let lock_reserve = req.outputs.iter().filter(|o| o.leaf.lock.is_some()).count();
	Some(1 + outputs_len + lock_reserve)
}

/// What the signer is told of a coin spent alone at input 0 (into its
/// checkpoint, or its forfeit): for a `vtxo-2` coin the one input its
/// message names, itself; nothing for any other.
pub(crate) fn alone(coin: &arca_covenant::ValidCoin) -> Option<WireNamed> {
	coin.leaf.v2.then(|| WireNamed::new(0, &[coin.output()]))
}

#[cfg(test)]
mod test {
	use super::*;
	use arca_covenant::{HtlcDirection, HtlcTerms, MedianTime, NewLeaf, RelativeTime};
	use elements::secp256k1_zkp::{Keypair, Secp256k1};

	/// A signer's refusal for what a transfer asks is `declined`, a 4xx the
	/// wallet takes as final; `double_spend` and `frozen` keep their codes;
	/// every failure of the signer's own is `signer_unavailable`, a 503.
	#[test]
	fn a_signer_refusal_for_good_is_a_4xx_and_any_other_a_503() {
		let m = || "m".to_string();
		let cases = [
			(SignerError::Declined(m()), "declined"),
			(SignerError::AlreadySigned(m()), "double_spend"),
			(SignerError::Frozen(m()), "frozen"),
			(SignerError::Failed(m()), "signer_unavailable"),
			(SignerError::Stopped(m()), "signer_unavailable"),
			(SignerError::Record(m()), "signer_unavailable"),
			(SignerError::Unreachable { path: m(), error: m() }, "signer_unavailable"),
			(SignerError::Answer(m()), "signer_unavailable"),
			(SignerError::Database(m()), "signer_unavailable"),
		];
		for (e, code) in cases {
			assert_eq!(CosignError::Signer(e.clone()).code(), code, "{:?}", e);
			let status = crate::http::status_of(code).as_u16();
			assert_eq!((400..500).contains(&status), e.is_final(), "{} is answered {}", code, status);
		}
	}

	fn output(seed: u8, htlc: Option<HtlcTerms>) -> OutputRequest {
		let key = Keypair::from_seckey_slice(&Secp256k1::new(), &[seed; 32]).unwrap();
		OutputRequest { payer_mailbox: None,
			asset: AssetId::from_byte_array([0xff; 32]),
			value: 1_000,
			leaf: NewLeaf { lock_landing: None, lock: None,
				owner: key.x_only_public_key().0, owner_nonce: [seed; 32], creator_nonce: [seed; 32],
				exit_delay: RelativeTime::from_units(254).unwrap(), htlc,
				landing: None, v2: false,
			},
			mailbox: None,
			until: None,
		}
	}

	#[test]
	fn an_htlc_leaf_s_terms_and_place_are_in_the_request_hash() {
		let input = InputRequest { lock: None,
			leaf_id: LeafId([1; 32]), checkpoint_value: 900, checkpoint_sig: Signature::from_slice(&[2; 64]).unwrap(),
			reassignment_sig: Signature::from_slice(&[3; 64]).unwrap(), delegation_sig: None,
		};
		let t = HtlcTerms {
			direction: HtlcDirection::Send, payment_hash: [9; 32], timeout: MedianTime::from_consensus(1_800_000_000).unwrap(),
			operator_delay: RelativeTime::from_units(36).unwrap(),
		};
		let req = |o: Vec<OutputRequest>| TransferRequest { inputs: vec![input.clone()], outputs: o, checkpoint_exit: false }.hash();
		let plain = req(vec![output(4, None), output(5, None)]);
		let first = req(vec![output(4, Some(t)), output(5, None)]);
		let second = req(vec![output(4, None), output(5, Some(t))]);
		let other = req(vec![output(4, Some(HtlcTerms { payment_hash: [8; 32], ..t })), output(5, None)]);
		let landed = |program: [u8; 20]| {
			let mut o = output(4, None);
			o.leaf.landing = Some(arca_covenant::LandingTerms { program, asset: o.asset, min_value: 900, own_index: false });
			req(vec![o, output(5, None)])
		};
		let all = [plain, first, second, other, landed([7; 20]), landed([8; 20])];
		for i in 0..all.len() {
			for j in i + 1..all.len() {
				assert_ne!(all[i], all[j], "requests {} and {} hash alike", i, j);
			}
		}
		// A request of vtxo-1 leaves alone hashes as it did before htlc-1
		// leaves existed: its transfers, recorded then, are answered again.
		let mut e = sha256::Hash::engine();
		e.input(REQUEST_TAG);
		e.input(&[1]);
		e.input(&[1; 32]);
		e.input(&900u64.to_le_bytes());
		e.input(&[2; 64]);
		e.input(&[3; 64]);
		e.input(&[2]);
		for o in [output(4, None), output(5, None)] {
			e.input(&o.asset.into_inner().to_byte_array());
			e.input(&o.value.to_le_bytes());
			e.input(&o.leaf.owner.serialize());
			e.input(&o.leaf.owner_nonce);
			e.input(&o.leaf.creator_nonce);
			e.input(&o.leaf.exit_delay.units().to_le_bytes());
			e.input(&o.leaf.owner.serialize());
		}
		assert_eq!(plain, sha256::Hash::from_engine(e).to_byte_array());
	}

	#[test]
	fn reclaim_steps_refusal_reuses_depth_limit_code_and_422_status() {
		let node = [0xab; 32];
		let err = CosignError::ReclaimSteps { node, steps: 33, limit: arca_covenant::node::RECLAIM_STEPS };
		assert_eq!(err.code(), "depth_limit");
		assert_eq!(crate::http::status_of(err.code()).as_u16(), 422);
		let msg = err.to_string();
		assert!(msg.contains(&crate::signer::hex(&node)), "{}", msg);
		assert!(msg.contains("33"), "{}", msg);
		assert!(msg.contains("32"), "{}", msg);
		assert!(msg.contains("refresh"), "{}", msg);
	}

	#[test]
	fn reclaim_step_cost_reserves_for_lock_outputs_and_narrowly_exempts_pure_lock_endings() {
		let input = InputRequest {
			lock: None,
			leaf_id: LeafId([1; 32]),
			checkpoint_value: 900,
			checkpoint_sig: Signature::from_slice(&[2; 64]).unwrap(),
			reassignment_sig: Signature::from_slice(&[3; 64]).unwrap(),
			delegation_sig: None,
		};
		let plain_out = output(4, None);
		let plain_out2 = output(8, None);
		let mut lock_out = output(5, None);
		let refunder = Keypair::from_seckey_slice(&Secp256k1::new(), &[6; 32]).unwrap().x_only_public_key().0;
		lock_out.leaf.lock = Some(arca_covenant::LockTerms {
			payment_hash: [7; 32],
			timeout: MedianTime::from_consensus(1_800_000_000).unwrap(),
			refunder,
			refund_delay: RelativeTime::from_units(270).unwrap(),
		});

		// Ordinary 2-output transfer: 1 delegation + 2 outputs = 3.
		let normal = TransferRequest { inputs: vec![input.clone()], outputs: vec![plain_out.clone(), plain_out2.clone()], checkpoint_exit: false };
		assert_eq!(reclaim_step_cost(&normal, 2), Some(3));

		// Creating 1 lock + 1 change: 1 delegation + 2 outputs + 1 lock reserve = 4.
		let one_lock = TransferRequest { inputs: vec![input.clone()], outputs: vec![lock_out.clone(), plain_out.clone()], checkpoint_exit: false };
		assert_eq!(reclaim_step_cost(&one_lock, 2), Some(4));

		// Creating 2 locks: 1 delegation + 2 outputs + 2 lock reserves = 5.
		let two_locks = TransferRequest { inputs: vec![input.clone()], outputs: vec![lock_out.clone(), lock_out.clone()], checkpoint_exit: false };
		assert_eq!(reclaim_step_cost(&two_locks, 2), Some(5));

		// (a) Pure 1-output lock endings (all lock inputs, 1 output, no new lock): exempt.
		let mut claim_in = input.clone();
		claim_in.lock = Some(arca_covenant::LockSpend::Claim { preimage: [9; 32] });
		let claim_req = TransferRequest { inputs: vec![claim_in.clone()], outputs: vec![plain_out.clone()], checkpoint_exit: false };
		assert_eq!(reclaim_step_cost(&claim_req, 1), None);

		let mut refund_in = input.clone();
		refund_in.lock = Some(arca_covenant::LockSpend::Refund);
		let refund_req = TransferRequest { inputs: vec![refund_in.clone()], outputs: vec![plain_out.clone()], checkpoint_exit: false };
		assert_eq!(reclaim_step_cost(&refund_req, 1), None);

		let two_lock_ins = TransferRequest { inputs: vec![claim_in.clone(), refund_in], outputs: vec![plain_out.clone()], checkpoint_exit: false };
		assert_eq!(reclaim_step_cost(&two_lock_ins, 1), None);

		// (b) Multi-input mixing 1 lock + 1 non-lock input: NOT exempt.
		let mixed = TransferRequest { inputs: vec![claim_in.clone(), input], outputs: vec![plain_out.clone()], checkpoint_exit: false };
		assert_eq!(reclaim_step_cost(&mixed, 1), Some(2));

		// (c) Lock ending with 2+ outputs: NOT exempt.
		let multi_out = TransferRequest { inputs: vec![claim_in.clone()], outputs: vec![plain_out, plain_out2], checkpoint_exit: false };
		assert_eq!(reclaim_step_cost(&multi_out, 2), Some(3));

		// (d) Lock ending creating a new lock output: NOT exempt (1 + 1 + 1 = 3).
		let new_lock = TransferRequest { inputs: vec![claim_in], outputs: vec![lock_out], checkpoint_exit: false };
		assert_eq!(reclaim_step_cost(&new_lock, 1), Some(3));
	}
}
