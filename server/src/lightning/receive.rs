//! Receiving over Lightning into the tree (`lightning_receive`).
//!
//! A wallet asks to receive `amount` of asset A under a payment hash of its
//! own choosing, whose preimage only it knows, into an `htlc-1` leaf of a key
//! of its own (signing the request with that key). The operator's node in A
//! makes the invoice: the server has it make one for the payment under a
//! preimage of the node's, swaps in the wallet's hash ([`super::bolt11`]),
//! has the node sign the result (`signinvoice`), and registers the hash with
//! the node's hold-invoice plugin, which holds the payment when it arrives
//! instead of settling it. The invoice's final lock time is long enough for
//! the leaf's timeout to leave the wallet its exit delay and a window
//! (`receive_window_seconds`) past it.
//!
//! Once the payment is held in full, in A, its parts locked long enough, the
//! operator wants the leaf in the next round of A: a participation that gives
//! up no coin and wants one output, the `htlc-1` leaf (direction `receive`:
//! its owner claims it with the preimage once its exit delay has run, the
//! operator refunds it once its timeout has passed and then the operator's
//! delay), of the amount less the operator's fee, funded by the operator's
//! pool against the payment its node holds. Its timeout is half the time the
//! held parts are locked for, so the payment outlives every claim the owner
//! can make. The wallet completes the participation as any other, handing
//! over its unroll authorisations for the leaf (`forfeit_leaves`, with no
//! forfeit), and receives the leaf's record and its entry's preimage.
//!
//! Only then does the wallet hand over the payment's preimage
//! (`lightning_receive_claim`), with a transfer of the leaf to a leaf of its
//! own, which the operator co-signs once the preimage opens the hash; its
//! node settles the payment with it. So the payment is never settled before
//! the wallet holds its leaf. A wallet that claims on the chain instead
//! reveals the preimage there; the server reads it from the claim and
//! settles the payment the same way.
//!
//! The preimage is taken only when both halves of the claim will stand
//! ([`Receives::claim`]). Before it is recorded, and so before the node is
//! asked to settle anything, the claim's transfer is checked as a
//! co-signature checks it, the signer asked whether it would sign, with
//! nothing recorded ([`Cosigner::check_claim`]): a transfer the operator
//! would then refuse (its leaf on the chain, spent, or out of bounds) is
//! refused with the preimage untaken, so the operator never holds a preimage
//! it settled a payment with beside a leaf it would not co-sign. And the
//! node must still hold the payment, a margin of blocks before its parts
//! expire ([`held_for_claim`]): a payment the node let go is not co-signed
//! away unpaid. One deadline closes every way a preimage is taken (a claim,
//! a preimage posted alone, an early preimage promoted) and opens the
//! watcher's refund ([`claim_open`]): the leaf's timeout once the leaf is on
//! the chain, where the refund opens then, and the timeout and the
//! operator's delay while it is not, where nothing can refund it.
//!
//! A payment out of the tree that pays the very invoice the operator made for
//! a payment into its tree is settled inside the operator
//! ([`Receives::take_internal`]): the operator's node would be paying its
//! own invoice, which it cannot, since its self-payment looks the hash up in
//! its own invoice table and a receive's hash is held by the hold-invoice
//! plugin. The payer's `htlc-1` send leaf is the held payment instead: the
//! hold invoice is cancelled on the node first, so no outside payer can pay
//! the same invoice, and the receiver's leaf times out a gap
//! ([`ReceiveConfig::internal_gap`]) before the send leaf does, so the
//! operator holds the preimage before the payer's refund can open. The
//! receive decides the send: paid with the preimage the receiver hands over,
//! a claim on the chain reveals, or anyone posts ([`Receives::post_preimage`]);
//! failed when the receive is failed back. The node is never settled for
//! such a payment.
//!
//! A payment is failed back when the invoice expires unpaid, when what is
//! held is locked for too short a time, when its leaf never comes (the
//! participation void, expired, or not built in time), and once the time to
//! claim has passed with no preimage: the leaf's timeout and the operator's
//! delay, while the leaf is not on the chain unspent, where its owner could
//! still claim it. A leaf of such a payment that reaches the chain is the
//! operator's to refund (the watcher's `htlc_refund`).

use std::sync::Arc;
use std::time::Duration;

use elements::hashes::{sha256, Hash, HashEngine};
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, OutPoint, Txid};
use rand::RngCore;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use arca_covenant::sign::verify_digest;
use arca_covenant::{HtlcDirection, HtlcTerms, MedianTime, RelativeTime, Template};

use crate::chain::finality::FinalityService;
use crate::cosign::{CosignError, Cosigned, Cosigner, TransferRequest};
use crate::lightning::cln::ClnError;
use crate::lightning::{Gateway, Leg, LegRefusal};
use crate::params::Params;
use crate::store::{
	NewParticipation, NewReceive, ParticipationOutput, ParticipationState, ReceiveRow, ReceiveState, Store, StoreError, WantedKind,
};

/// The blocks an invoice's final lock time adds to what the leaf needs, for
/// the blocks found between the payment and its check.
const CLTV_SLACK: u32 = 12;

/// The blocks a held payment's parts must still be locked for when its
/// preimage is taken: time for the node to settle it before they expire.
pub const CLAIM_HELD_BLOCKS: u64 = CLTV_SLACK as u64;

/// Whether the preimage of a payment into the tree is still taken at median
/// time `now`: its leaf times out at `timeout`, the operator's refund delay
/// is `operator_delay` seconds, and `on_chain` says the leaf's output was
/// seen on the chain. `Err` says why not.
///
/// Off the chain nothing can refund the leaf, and its claim is taken until
/// the timeout and the operator's delay, when the payment is failed back. On
/// the chain the operator's refund opens at the timeout (its two locks, the
/// timeout and the delay from the leaf's confirmation, run at once), and the
/// watcher broadcasts it from then: a preimage taken after would leave the
/// operator the payment and the leaf both. So from the timeout on, the
/// preimage of a leaf on the chain is not taken; its owner claims the leaf
/// there while it is unspent, which reveals the preimage where the server
/// reads it, or the refund takes the leaf and the payment is failed back.
pub fn claim_open(now: u64, timeout: u64, operator_delay: u64, on_chain: bool) -> Result<(), String> {
	if now >= timeout.saturating_add(operator_delay) {
		return Err("the time to claim the leaf is over".into());
	}
	if on_chain && now > timeout {
		return Err("the leaf is on the chain and past its timeout, where the operator's refund of it is open: its preimage is not \
			taken; the leaf is claimed on the chain while it is unspent".into());
	}
	Ok(())
}

/// Whether the node still holds the payment, by its answer `held` to
/// `holdinvoicelookup`, with its parts locked for [`CLAIM_HELD_BLOCKS`] more:
/// only then is the payment's preimage taken and its leaf co-signed to its
/// owner. `Err` says why not: a payment cancelled, expired or unknown to the
/// node would be co-signed away unpaid.
pub fn held_for_claim(held: &Value) -> Result<(), String> {
	match held["state"].as_str() {
		// Settled already: the preimage is the operator's, and the leaf its
		// owner's to have.
		Some("settled") => return Ok(()),
		Some("accepted") => {},
		other => return Err(format!("the operator's node no longer holds the payment (its hold is {}): its preimage is not taken, and \
			its leaf is not co-signed", other.unwrap_or("unknown"))),
	}
	let (Some(expiry), Some(height)) = (held["cltv_expiry"].as_u64(), held["blockheight"].as_u64()) else {
		return Err("the operator's node does not say how long the payment is still held for: its preimage is not taken now".into());
	};
	let left = expiry.saturating_sub(height);
	if left < CLAIM_HELD_BLOCKS {
		return Err(format!("the payment the operator's node holds expires in {} blocks, fewer than the {} it settles one within: its \
			preimage is not taken, and its leaf is not co-signed", left, CLAIM_HELD_BLOCKS));
	}
	Ok(())
}

/// The operator's terms for a payment into the tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveConfig {
	/// The relative delay on the operator's refund of the leaf.
	pub operator_delay: RelativeTime,
	/// The time the wallet has, past the leaf's exit delay, to claim it
	/// once its round is final.
	pub window_seconds: u32,
	/// How long an invoice is good for.
	pub invoice_expiry_seconds: u32,
	/// The chain's block interval, to turn lock times into time.
	pub block_seconds: u32,
	/// The most the leaves of payments held and not yet claimed may hold in
	/// an asset, as a share of the operator's pool in it, in parts per
	/// million.
	pub cap_ppm: u32,
	/// The longest stall of the chain a payment held inside the operator is
	/// safe through: the stall margin of a payment out of the tree.
	pub stall_seconds: u32,
}

impl ReceiveConfig {
	/// The least time a received leaf of exit delay `exit` is locked for,
	/// from when it is wanted to its timeout: eight sevenths of the exit
	/// delay and the window, so that an eighth of the lock kept in hand
	/// before the timeout (the claim's margin, D67) still leaves the owner
	/// its exit delay and the window to claim it.
	pub fn needed_lock_seconds(&self, exit: RelativeTime) -> u64 {
		((exit.seconds() + self.window_seconds as u64) * 8).div_ceil(7)
	}

	/// How long before the timeout of a payer's send leaf a leaf received
	/// inside the operator times out: the operator's refund delay (the
	/// latest a claim of the leaf on the chain can reveal the preimage is
	/// its timeout and that delay), the stall margin (median time leaps a
	/// stall in a few blocks) and an hour, so the operator holds the
	/// preimage before the payer's refund can open at its send leaf's
	/// timeout.
	pub fn internal_gap(&self) -> u64 {
		self.operator_delay.seconds() + self.stall_seconds as u64 + 3600
	}

	/// The blocks the held payment must stay locked for a leaf of exit delay
	/// `exit`: twice the leaf's lock, in blocks, so that the leaf's timeout,
	/// half that time, leaves the lock. The lock is eight sevenths of the
	/// exit delay and the window: the wallet keeps an eighth of the leaf's
	/// lock in hand before its timeout (the claim's margin, D67), so the
	/// window is still the wallet's to claim the leaf in.
	pub fn needed_blocks(&self, exit: RelativeTime) -> u32 {
		let lock = self.needed_lock_seconds(exit);
		(2 * lock).div_ceil(self.block_seconds.max(1) as u64).min(u32::MAX as u64) as u32
	}
}

/// A request to receive: see the [module documentation](self).
#[derive(Debug, Clone)]
pub struct ReceiveRequest {
	pub asset: AssetId,
	pub amount: u64,
	pub payment_hash: [u8; 32],
	pub owner: XOnlyPublicKey,
	pub owner_nonce: [u8; 32],
	pub exit_delay: RelativeTime,
	pub description: String,
	/// The owner key's signature over the request
	/// ([`crate::auth::lightning_receive_digest`]).
	pub owner_sig: Signature,
	/// For a supervised asset (`htlc-3`): the receiver's 20-byte P2WPKH
	/// landing program, covered by `owner_sig`.
	pub landing: Option<[u8; 20]>,
	/// The leaf record formats the receiver's wallet reads.
	pub record_formats: Vec<String>,
}

/// Why a request to receive, or a claim, was refused.
#[derive(Debug, thiserror::Error)]
pub enum ReceiveError {
	#[error("{0}")]
	Malformed(String),
	#[error("the request is not signed by the key the leaf is asked under")]
	BadSignature,
	#[error(transparent)]
	Leg(#[from] LegRefusal),
	#[error("{0}")]
	OutOfBounds(String),
	#[error("the key is the operator's own")]
	OperatorKey,
	#[error("the key owns a leaf, or another payment into the tree asks for one under it")]
	KeyReused,
	#[error("{0}")]
	InUse(String),
	/// The node did not make the invoice as asked.
	#[error("{0}")]
	Invoice(String),
	/// A claim the leaf's terms do not take.
	#[error("{0}")]
	Htlc(String),
	#[error("no payment into the tree is known for hash {0}")]
	Unknown(String),
	#[error(transparent)]
	Cosign(#[from] CosignError),
	#[error(transparent)]
	Supervision(#[from] crate::supervision::SupervisionError),
	#[error(transparent)]
	Store(#[from] StoreError),
	#[error("the server has not followed the chain yet")]
	NotSynced,
	/// The asset's rate is stale: the operator takes no new work in it.
	#[error(transparent)]
	Rate(#[from] crate::rates::RateError),
	/// Beyond the operator's cap on what the leaves of payments held and
	/// not yet claimed may hold in the asset.
	#[error("{0}")]
	Cap(String),
}

impl ReceiveError {
	pub fn code(&self) -> &'static str {
		match self {
			ReceiveError::Store(e) if e.is_busy() => "busy",
			ReceiveError::Malformed(_) => "malformed",
			ReceiveError::BadSignature => "bad_signature",
			ReceiveError::Leg(l) => l.code(),
			ReceiveError::OutOfBounds(_) => "out_of_bounds",
			ReceiveError::OperatorKey => "operator_key",
			ReceiveError::KeyReused => "key_reused",
			ReceiveError::InUse(_) => "in_use",
			ReceiveError::Invoice(_) => "invoice",
			ReceiveError::Htlc(_) => "htlc",
			ReceiveError::Unknown(_) => "unknown_payment",
			ReceiveError::Cosign(c) => c.code(),
			ReceiveError::Supervision(s) => s.code(),
			ReceiveError::Store(_) => "internal",
			ReceiveError::NotSynced => "not_synced",
			ReceiveError::Rate(_) => "rate_stale",
			ReceiveError::Cap(_) => "receive_cap",
		}
	}
}

/// What a claim answers: the co-signed transfer of the leaf, and the payment.
#[derive(Debug, Clone)]
pub struct Claimed {
	pub cosigned: Cosigned,
	pub receive: ReceiveRow,
}

/// The id of the participation that wants the leaf of the payment of `hash`.
pub fn participation_id(hash: &[u8; 32]) -> [u8; 32] {
	let mut e = sha256::Hash::engine();
	e.input(crate::auth::LIGHTNING_RECEIVE_TAG);
	e.input(hash);
	sha256::Hash::from_engine(e).to_byte_array()
}

fn unix_now() -> u64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn hex(b: &[u8]) -> String {
	crate::signer::hex(b)
}

/// What [`Receives::take_internal`] made of a payment out of the tree that
/// pays the invoice of a payment into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Internal {
	/// Held by the send: its leaf wanted in the next round.
	Taken,
	/// Not now (the node did not answer): asked again at the next pass.
	Wait(String),
	/// Never: the send is failed back, with the code and the reason.
	Refused { code: &'static str, why: String },
}

/// See the [module documentation](self).
pub struct Receives {
	store: Store,
	params: Arc<Params>,
	gateway: Arc<Gateway>,
	cosigner: Arc<Cosigner>,
	finality: Arc<FinalityService>,
	/// The operator's on-chain wallet: the pool a leaf is funded from.
	wallet: Arc<crate::wallet::Wallet>,
	config: ReceiveConfig,
	/// Held by every step that decides a payment: a request, a pass, a
	/// claim. A preimage is never recorded while the payment is being failed
	/// back, nor the other way round.
	gate: Mutex<()>,
}

impl Receives {
	pub fn new(store: Store, params: Arc<Params>, gateway: Arc<Gateway>, cosigner: Arc<Cosigner>, finality: Arc<FinalityService>,
		wallet: Arc<crate::wallet::Wallet>, config: ReceiveConfig) -> Arc<Receives>
	{
		Arc::new(Receives { store, params, gateway, cosigner, finality, wallet, config, gate: Mutex::new(()) })
	}

	/// The operator's cap on the leaves of payments into the tree held and
	/// not yet claimed in `asset` (D64): `cap_ppm` of its pool in the asset,
	/// the pool counted with those leaves' values back in it. Refuses a leaf
	/// of `value` that would take them beyond it, naming the cap; `except` is
	/// a payment already counted (the one being held).
	async fn within_cap(&self, asset: &[u8; 32], value: u64, except: Option<&[u8; 32]>) -> Result<(), ReceiveError> {
		let mut held = 0u128;
		let mut issued = 0u128;
		for r in self.store.receives_in(ReceiveState::Accepted).await? {
			if r.new.asset != *asset || Some(&r.new.payment_hash) == except {
				continue;
			}
			let v = (r.new.amount - r.new.fee) as u128;
			held += v;
			if self.leaf_of(&r).await?.is_some() {
				issued += v;
			}
		}
		let a = AssetId::from_byte_array(*asset);
		// The operator's coins in the asset, final or not (D64): what it can
		// spend this moment leaves out every round's change until it is
		// final, and would read the pool as a fraction of it.
		let balance = self.wallet.holdings().await.map_err(|e| ReceiveError::Malformed(format!("the operator's wallet: {}", e)))?
			.get(&a).copied().unwrap_or(0) as u128;
		let pool = balance + issued;
		let cap = pool * self.config.cap_ppm as u128 / 1_000_000;
		if held + value as u128 > cap {
			return Err(ReceiveError::Cap(format!("the operator's cap on payments into the tree held and not yet claimed in asset {} is {} \
				({} ppm of its pool of {}): {} is held, and a leaf of {} would take it past the cap; ask again once those are claimed",
				a, cap, self.config.cap_ppm, pool, held, value)));
		}
		Ok(())
	}

	pub fn config(&self) -> &ReceiveConfig {
		&self.config
	}

	async fn now(&self) -> Result<MedianTime, ReceiveError> {
		let tip = self.store.tip_block().await?.ok_or(ReceiveError::NotSynced)?;
		MedianTime::from_consensus(tip.median_time as u32).map_err(|e| ReceiveError::Malformed(e.to_string()))
	}

	/// The payment for `hash`. If it is `accepted` with an early-posted
	/// preimage and its participation is now `released` within the claim
	/// deadline, promotes it to `claimed` and schedules resolution in the
	/// background so callers observe the preimage with no tick delay and
	/// without blocking on node calls.
	pub async fn status(self: &Arc<Self>, hash: &[u8; 32]) -> Result<Option<ReceiveRow>, ReceiveError> {
		let Some(r) = self.store.receive(hash).await? else { return Ok(None) };
		if r.state != ReceiveState::Accepted || r.early_preimage.is_none() {
			return Ok(Some(r));
		}
		let Some(pid) = r.participation_id else { return Ok(Some(r)) };
		let Some(p) = self.store.participation(&pid).await? else { return Ok(Some(r)) };
		if !matches!(p.state, ParticipationState::Released) {
			return Ok(Some(r));
		}
		let now = match self.now().await {
			Ok(t) => t.to_consensus_u32() as u64,
			Err(e) => {
				log::debug!("lightning: checking claim deadline for {}: {}", hex(hash), e);
				return Ok(Some(r));
			},
		};
		if self.preimage_taken(&r, now).await?.is_err() {
			return Ok(Some(r));
		}
		let Ok(_gate) = self.gate.try_lock() else { return Ok(Some(r)) };
		let Some(r) = self.store.receive(hash).await? else { return Ok(None) };
		if r.state != ReceiveState::Accepted {
			return Ok(Some(r));
		}
		let (Some(pre), Some(pid)) = (r.early_preimage, r.participation_id) else {
			return Ok(Some(r));
		};
		let Some(p) = self.store.participation(&pid).await? else { return Ok(Some(r)) };
		if !matches!(p.state, ParticipationState::Released) {
			return Ok(Some(r));
		}
		let now = match self.now().await {
			Ok(t) => t.to_consensus_u32() as u64,
			Err(e) => {
				log::debug!("lightning: checking claim deadline for {}: {}", hex(hash), e);
				return Ok(Some(r));
			},
		};
		if self.preimage_taken(&r, now).await?.is_err() {
			return Ok(Some(r));
		}
		let promoted = self.store.claim_receive(hash, &pre).await?;
		drop(_gate);
		if promoted {
			log::info!("lightning: the payment of hash {}: its participation is released, claiming with the stored preimage",
				hex(hash));
			let updated = self.store.receive(hash).await?;
			if let Some(row) = updated.clone() {
				let this = Arc::clone(self);
				let h = *hash;
				tokio::spawn(async move {
					if let Err(e) = this.resolve(&row).await {
						log::warn!("lightning: deciding the payment of hash {}: {}", hex(&h), e);
					}
				});
			}
			return Ok(updated);
		}
		self.store.receive(hash).await.map_err(Into::into)
	}

	/// Takes `req`: see the [module documentation](self). A request repeated
	/// is answered with the payment it made.
	pub async fn receive(&self, req: &ReceiveRequest) -> Result<ReceiveRow, ReceiveError> {
		let p = &self.params;
		let digest = crate::auth::lightning_receive_digest(&p.chain, &p.operator, &req.asset, req.amount, &req.payment_hash, &req.owner,
			&req.owner_nonce, req.exit_delay.units(), req.landing.as_ref());
		if !verify_digest(&req.owner_sig, &digest, &req.owner) {
			return Err(ReceiveError::BadSignature);
		}
		let _gate = self.gate.lock().await;
		if let Some(r) = self.store.receive(&req.payment_hash).await? {
			let n = &r.new;
			if n.asset == req.asset.into_inner().to_byte_array() && n.amount == req.amount && n.owner_key == req.owner.serialize()
				&& n.owner_nonce == req.owner_nonce && n.exit_delay_units == req.exit_delay.units()
				&& n.landing == req.landing && n.record_formats == req.record_formats
			{
				return Ok(r);
			}
			return Err(ReceiveError::InUse(format!("a payment into the tree under hash {} is asked for already", hex(&req.payment_hash))));
		}
		let leg = self.gateway.receiving_leg(&req.asset, p.assets.contains(&req.asset))?;
		// Over the operator's channels, which every holder and every swap
		// shares: one payment takes its share only.
		let max = leg.max_payment().receive;
		if req.amount > max {
			let l = leg.limit();
			return Err(ReceiveError::OutOfBounds(format!("{} of asset {} is above the most one payment over Lightning may move into the \
				tree here now, {}: {} ppm of what the operator's node can receive{}. Receive it on the chain instead", req.amount, req.asset,
				max, l.share_ppm, if l.reserve > 0 { format!(", less {} kept for swaps", l.reserve) } else { String::new() })));
		}
		// A payment into the tree is new work in its asset (the operator funds
		// its leaf from the asset's pool and prices its fee at the asset's
		// rate): refused while the rate is stale, as a board is.
		p.fresh_rate(&req.asset)?;
		if req.owner == p.operator {
			return Err(ReceiveError::OperatorKey);
		}
		let key = req.owner.serialize();
		if self.store.key_owns_leaf(&key).await? || self.store.receive_key(&key).await? {
			return Err(ReceiveError::KeyReused);
		}
		if !p.exit_delay_ok(req.exit_delay) {
			return Err(ReceiveError::OutOfBounds(format!("an exit delay of {} units; the operator takes {} to {}", req.exit_delay.units(),
				p.min_exit_delay.units(), p.max_exit_delay.units())));
		}
		if req.exit_delay <= self.config.operator_delay {
			return Err(ReceiveError::OutOfBounds(format!("an exit delay of {} units; the leaf's must be longer than the operator's delay \
				of {}", req.exit_delay.units(), self.config.operator_delay.units())));
		}
		if self.store.is_unlock_hash(&req.payment_hash).await? || self.store.send(&req.payment_hash).await?.is_some() {
			return Err(ReceiveError::InUse(format!("hash {} is in use here already", hex(&req.payment_hash))));
		}
		let fee = p.fees(&req.asset).map_err(ReceiveError::OutOfBounds)?.lightning(req.amount);
		let value = req.amount.checked_sub(fee).filter(|v| *v > 0).ok_or_else(|| ReceiveError::OutOfBounds(format!(
			"the operator's fee of {} takes the whole {} asked", fee, req.amount)))?;
		p.check_value(req.asset, value).map_err(|e| ReceiveError::OutOfBounds(format!("the leaf of {} (the {} asked, less the \
			operator's fee of {}): {}", value, req.amount, fee, e)))?;
		let landing_allowance = match (p.supervised(&req.asset), &req.landing) {
			(None, Some(_)) => return Err(ReceiveError::OutOfBounds(format!(
				"asset {} is not supervised: its leaves carry no landing", req.asset))),
			(Some(_), None) => return Err(ReceiveError::OutOfBounds(format!(
				"asset {} is supervised: a payment into the tree names the 20-byte landing program of its htlc-3 leaf", req.asset))),
			(Some(sup), Some(prog)) => {
				if !arca_covenant::reads_format(&req.record_formats, arca_covenant::HTLC_3)
					|| !arca_covenant::reads_format(&req.record_formats, arca_covenant::LANDING_2)
				{
					return Err(ReceiveError::OutOfBounds("receiving a supervised asset over Lightning requires a wallet that reads \
						htlc-3 and landing-2 (record_formats)".into()));
				}
				let l = arca_covenant::Landing { program: *prog, allowance: sup.landing_allowance, own_index: true };
				p.check_landing(req.asset, value, Some(&l)).map_err(ReceiveError::OutOfBounds)?;
				crate::supervision::check_program(&self.store, &self.finality, p, req.asset, prog).await?;
				Some(sup.landing_allowance)
			},
			(None, None) => None,
		};
		if req.description.len() > 256 {
			return Err(ReceiveError::Malformed("a description of more than 256 bytes".into()));
		}
		// The leaves of payments held and not yet claimed are funded from the
		// operator's pool for a batch's life: bounded per asset (D64).
		self.within_cap(&req.asset.into_inner().to_byte_array(), value, None).await?;
		let invoice = self.make_invoice(&leg, req).await?;
		let row = self.store.insert_receive(&NewReceive {
			payment_hash: req.payment_hash, asset: req.asset.into_inner().to_byte_array(), amount: req.amount, fee, invoice,
			expires_at: unix_now() + self.config.invoice_expiry_seconds as u64, owner_key: key, owner_nonce: req.owner_nonce,
			exit_delay_units: req.exit_delay.units(), landing: req.landing, landing_allowance,
			record_formats: req.record_formats.clone(),
		}).await.map_err(|e| match e {
			StoreError::KeyReused => ReceiveError::KeyReused,
			other => ReceiveError::Store(other),
		})?;
		log::info!("lightning: receiving {} of asset {} under hash {} into a leaf of {} (fee {})", req.amount, req.asset,
			hex(&req.payment_hash), value, fee);
		Ok(row)
	}

	/// The invoice of `req`: the node's, under the wallet's hash, signed by
	/// the node, and the hash registered to be held.
	async fn make_invoice(&self, leg: &Leg, req: &ReceiveRequest) -> Result<String, ReceiveError> {
		let node = |e: ClnError| ReceiveError::Leg(crate::lightning::node_error(leg, &e));
		let t = Duration::from_secs(30);
		let cltv = self.config.needed_blocks(req.exit_delay) + CLTV_SLACK;
		let label = format!("arca-receive-{}", hex(&req.payment_hash));
		let mut other = [0u8; 32];
		rand::rngs::OsRng.fill_bytes(&mut other);
		// The node's own invoice for the payment, under a preimage of its
		// own: never to be paid, and deleted at once.
		let made = leg.cln.call("invoice", json!({
			"amount_msat": req.amount.saturating_mul(1000), "label": label, "description": req.description,
			"expiry": self.config.invoice_expiry_seconds, "preimage": hex(&other), "cltv": cltv, "asset": req.asset.to_string(),
		}), t).await.map_err(node)?;
		let template = made["bolt11"].as_str().ok_or_else(|| ReceiveError::Invoice("the node made no invoice".into()))?.to_string();
		leg.cln.call("delinvoice", json!({ "label": label, "status": "unpaid" }), t).await.map_err(node)?;
		let swapped = super::bolt11::with_payment_hash(&template, &req.payment_hash)
			.map_err(|e| ReceiveError::Invoice(format!("the node's invoice: {}", e)))?;
		let signed = leg.cln.call("signinvoice", json!({ "invstring": swapped }), t).await.map_err(node)?;
		let invoice = signed["bolt11"].as_str().ok_or_else(|| ReceiveError::Invoice("the node signed no invoice".into()))?.to_string();
		// Read back as a payer's node reads it.
		let d = super::send::decode(leg, &invoice).await.map_err(|e| ReceiveError::Invoice(format!("the invoice made: {}", e)))?;
		if d.payment_hash != req.payment_hash || d.asset.as_deref() != Some(&req.asset.to_string()) || d.amount_msat != req.amount * 1000
			|| d.min_final_cltv < cltv as u64
		{
			return Err(ReceiveError::Invoice("the invoice the node signed is not the one asked for".into()));
		}
		leg.cln.call("holdinvoice", json!({
			"payment_hash": hex(&req.payment_hash), "amount_msat": req.amount.saturating_mul(1000), "label": label,
			"description": req.description, "cltv": cltv, "asset": req.asset.to_string(),
		}), t).await.map_err(node)?;
		Ok(invoice)
	}

	/// Moves every payment on, every two seconds: see the [module
	/// documentation](self).
	pub fn spawn(self: &Arc<Self>) -> JoinHandle<()> {
		let me = self.clone();
		tokio::spawn(async move {
			loop {
				if let Err(e) = me.pass().await {
					log::warn!("lightning: receiving: {}", e);
				}
				tokio::time::sleep(Duration::from_secs(2)).await;
			}
		})
	}

	/// One pass over every payment not done with.
	pub async fn pass(&self) -> Result<(), ReceiveError> {
		let _gate = self.gate.lock().await;
		for r in self.store.receives_in(ReceiveState::Open).await? {
			if let Err(e) = self.on_open(&r).await {
				log::warn!("lightning: the payment of hash {}: {}", hex(&r.new.payment_hash), e);
			}
		}
		for r in self.store.receives_in(ReceiveState::Accepted).await? {
			if let Err(e) = self.on_accepted(&r).await {
				log::warn!("lightning: the payment of hash {}: {}", hex(&r.new.payment_hash), e);
			}
		}
		for r in self.store.receives_unresolved().await? {
			if let Err(e) = self.resolve(&r).await {
				log::warn!("lightning: the payment of hash {}: {}", hex(&r.new.payment_hash), e);
			}
		}
		Ok(())
	}

	fn leg_of(&self, r: &ReceiveRow) -> Option<Arc<Leg>> {
		self.gateway.any_leg(&AssetId::from_byte_array(r.new.asset))
	}

	async fn cancel(&self, r: &ReceiveRow, why: &str) -> Result<(), ReceiveError> {
		if self.store.cancel_receive(&r.new.payment_hash, why).await? {
			log::info!("lightning: the payment of hash {} is failed back: {}", hex(&r.new.payment_hash), why);
		}
		Ok(())
	}

	async fn on_open(&self, r: &ReceiveRow) -> Result<(), ReceiveError> {
		let hash = r.new.payment_hash;
		let Some(leg) = self.leg_of(r) else {
			if unix_now() > r.new.expires_at {
				return self.cancel(r, "the invoice expired unpaid").await;
			}
			return Ok(());
		};
		let t = Duration::from_secs(10);
		let node = |e: ClnError| ReceiveError::Leg(crate::lightning::node_error(&leg, &e));
		let h = leg.cln.call("holdinvoicelookup", json!({ "payment_hash": hex(&hash) }), t).await.map_err(node)?;
		let received = h["received_msat"].as_u64().unwrap_or(0) / 1000;
		match h["state"].as_str() {
			Some("accepted") if received >= r.new.amount => {},
			Some("accepted") | Some("waiting") => {
				if unix_now() > r.new.expires_at {
					return self.cancel(r, if received > 0 { "the invoice expired, part of it paid" } else { "the invoice expired unpaid" })
						.await;
				}
				return Ok(());
			},
			Some("unknown") => {
				if self.store.send(&hash).await?.is_some_and(|s| s.state == crate::store::SendState::Paying && s.invoice == r.new.invoice) {
					return Ok(());
				}
				return self.cancel(r, "the node holds nothing under the hash").await;
			},
			other => {
				if matches!(other, Some("cancelled"))
					&& self.store.send(&hash).await?.is_some_and(|s| s.state == crate::store::SendState::Paying && s.invoice == r.new.invoice)
				{
					return Ok(());
				}
				return self.cancel(r, &format!("the node's hold is {}", other.unwrap_or("?"))).await;
			},
		}
		// Held in full: is it locked for long enough?
		let exit = RelativeTime::from_units(r.new.exit_delay_units).map_err(|e| ReceiveError::Malformed(e.to_string()))?;
		let (expiry, height) = (h["cltv_expiry"].as_u64().unwrap_or(0), h["blockheight"].as_u64().unwrap_or(u64::MAX));
		let left = expiry.saturating_sub(height);
		let needed = self.config.needed_blocks(exit) as u64;
		if left < needed {
			return self.cancel(r, &format!("the payment is locked for {} blocks; its leaf needs {}", left, needed)).await;
		}
		// The leaf times out at half the time the payment is locked for.
		let now = self.now().await?.to_consensus_u32() as u64;
		let timeout = now + left * self.config.block_seconds as u64 / 2;
		let timeout = u32::try_from(timeout).map_err(|_| ReceiveError::Malformed("a timeout past 2106".into()))?;
		let Ok(id) = self.want_leaf(r, timeout).await? else { return Ok(()) };
		if self.store.accept_receive(&hash, &id, timeout, expiry as u32).await? {
			log::info!("lightning: the payment of hash {} is held ({} atoms, locked {} blocks): its leaf, timing out at {}, is wanted \
				in the next round (participation {})", hex(&hash), received, left, timeout, hex(&id));
		}
		Ok(())
	}

	/// Validates supervision, landing bounds, and receive capacity for `r` at
	/// `timeout` and constructs the 0-input participation before mutating the
	/// node or inserting into the store.
	async fn prepare_leaf(&self, r: &ReceiveRow, timeout: u32) -> Result<Result<NewParticipation, (&'static str, String)>, ReceiveError> {
		let hash = r.new.payment_hash;
		let asset = AssetId::from_byte_array(r.new.asset);
		let exit = RelativeTime::from_units(r.new.exit_delay_units).map_err(|e| ReceiveError::Malformed(e.to_string()))?;
		let terms = HtlcTerms {
			direction: HtlcDirection::Receive,
			payment_hash: hash,
			timeout: MedianTime::from_consensus(timeout).map_err(|e| ReceiveError::Malformed(e.to_string()))?,
			operator_delay: self.config.operator_delay,
		};
		terms.check(exit).map_err(|e| ReceiveError::Htlc(e.to_string()))?;
		let (template, landing) = match self.params.supervised(&asset) {
			Some(sup) => {
				let Some(program) = r.new.landing else {
					let why = "supervised receive without landing".to_string();
					self.cancel(r, &why).await?;
					return Ok(Err(("out_of_bounds", why)));
				};
				match crate::supervision::check_program(&self.store, &self.finality, &self.params, asset, &program).await {
					Ok(()) => {},
					Err(e @ (crate::supervision::SupervisionError::Frozen { .. }
						| crate::supervision::SupervisionError::FrozenProgram { .. }
						| crate::supervision::SupervisionError::NotLanding { .. })) =>
					{
						let code = e.code();
						let why = e.to_string();
						self.cancel(r, &why).await?;
						return Ok(Err((code, why)));
					},
					Err(e) => return Err(ReceiveError::Supervision(e)),
				}
				let allowance = r.new.landing_allowance.unwrap_or(sup.landing_allowance);
				let l = arca_covenant::Landing { program, allowance, own_index: true };
				let net = r.new.amount.saturating_sub(r.new.fee);
				if let Err(e) = l.terms(asset, net) {
					let why = e.to_string();
					self.cancel(r, &why).await?;
					return Ok(Err(("out_of_bounds", why)));
				}
				(Template::Htlc3.to_string(), Some(l))
			},
			None => (Template::Htlc1.to_string(), None),
		};
		// Held invoices asked for together are funded within the cap too.
		match self.within_cap(&r.new.asset, r.new.amount - r.new.fee, Some(&hash)).await {
			Ok(()) => {},
			Err(ReceiveError::Cap(why)) => {
				self.cancel(r, &why).await?;
				return Ok(Err(("receive_cap", why)));
			},
			Err(e) => return Err(e),
		}
		let id = participation_id(&hash);
		let mut preimage = [0u8; 32];
		rand::rngs::OsRng.fill_bytes(&mut preimage);
		let unlock_hash = arca_covenant::script::sha256(&preimage);
		Ok(Ok(NewParticipation {
			record_formats: r.new.record_formats.clone(),
			arriving: vec![],
			id, unlock_hash, preimage, not_before: None, refund_delay_units: 1, inputs: vec![], fees: vec![],
			outputs: vec![ParticipationOutput {
				asset: r.new.asset,
				value: r.new.amount - r.new.fee,
				kind: WantedKind::Leaf {
					template, owner_key: r.new.owner_key, owner_nonce: r.new.owner_nonce,
					exit_delay_units: r.new.exit_delay_units, operator_nonce: [0; 32], htlc: Some(terms), order: None,
					landing,
					channel: None,
					claim: None,
				},
				leaf_id: None,
			}],
			fill: None,
			distribution: None,
		}))
	}

	async fn insert_leaf_participation(&self, r: &ReceiveRow, p: &NewParticipation)
		-> Result<Result<[u8; 32], (&'static str, String)>, ReceiveError>
	{
		match self.store.insert_participation(p).await {
			Ok(()) | Err(StoreError::ParticipationExists) => Ok(Ok(p.id)),
			Err(StoreError::KeyReused) => {
				let why = "the key the leaf is asked under owns a leaf now".to_string();
				self.cancel(r, &why).await?;
				Ok(Err(("key_reused", why)))
			},
			Err(e) => Err(e.into()),
		}
	}

	/// Wants the leaf of the held payment `r`, timing out at `timeout`, in
	/// its asset's next round: a participation that gives up no coin. The
	/// participation's id, or `Err((code, why))` when the payment was failed
	/// back instead (frozen, beyond the cap, or the key owning a leaf now).
	async fn want_leaf(&self, r: &ReceiveRow, timeout: u32) -> Result<Result<[u8; 32], (&'static str, String)>, ReceiveError> {
		let p = match self.prepare_leaf(r, timeout).await? {
			Ok(p) => p,
			Err(e) => return Ok(Err(e)),
		};
		self.insert_leaf_participation(r, &p).await
	}

	/// The payment into the tree whose invoice is `invoice`, under `hash`:
	/// one the operator made, which a payment out of the tree pays.
	pub async fn own_invoice(&self, invoice: &str, hash: &[u8; 32]) -> Result<Option<ReceiveRow>, StoreError> {
		Ok(self.store.receive(hash).await?.filter(|r| r.new.invoice == invoice))
	}

	/// The timeout of the leaf of a payment held inside the operator by a
	/// send leaf timing out at `send_timeout`: the gap before it.
	pub fn internal_timeout(&self, send_timeout: u32) -> u32 {
		(send_timeout as u64).saturating_sub(self.config.internal_gap()) as u32
	}

	/// Whether a payment out of the tree whose send leaf times out at
	/// `send_timeout` can be held inside the operator by the payment into
	/// it `r`, asked before the operator signs anything of it: `r` open, and
	/// its leaf, timing out the gap before the send leaf, locked for at
	/// least the receive's least lock. The code and the reason otherwise.
	pub async fn check_internal(&self, r: &ReceiveRow, send_timeout: u32) -> Result<(), (&'static str, String)> {
		let hash = hex(&r.new.payment_hash);
		match r.state {
			ReceiveState::Open => {},
			ReceiveState::Accepted if r.held_by_send => return Err(("in_use", format!("the payment into the tree under hash {} is \
				held by another payment already", hash))),
			ReceiveState::Accepted | ReceiveState::Claimed => return Err(("in_use", format!("the invoice of hash {} is being paid \
				already, over Lightning", hash))),
			ReceiveState::Cancelled => return Err(("invoice", format!("the payment into the tree under hash {} was failed back: {}", hash,
				r.reason.as_deref().unwrap_or("")))),
		}
		let now = self.now().await.map_err(|e| ("not_synced", e.to_string()))?.to_consensus_u32() as u64;
		let exit = RelativeTime::from_units(r.new.exit_delay_units).map_err(|e| ("malformed", e.to_string()))?;
		let timeout = self.internal_timeout(send_timeout) as u64;
		let least = self.config.needed_lock_seconds(exit);
		if timeout < now + least {
			return Err(("htlc", format!("the invoice is the operator's own, for a payment into its tree, and is paid inside the operator: \
				the receiver's leaf would time out at {} (the send leaf's timeout {} less {} s), and it needs {} s past the chain's median \
				time {} at least; a later send timeout pays it", timeout, send_timeout, self.config.internal_gap(), least, now)));
		}
		Ok(())
	}

	/// Holds the payment into the tree whose invoice `send` pays, by the send
	/// leaf, timing out at `send_timeout`: see the [module
	/// documentation](self). The hold invoice on the node is cancelled first,
	/// and one an outside payer's payment holds already is not taken.
	pub async fn take_internal(&self, send: &crate::store::SendRow, send_timeout: u32) -> Result<Internal, ReceiveError> {
		let hash = send.payment_hash;
		let _gate = self.gate.lock().await;
		let Some(r) = self.own_invoice(&send.invoice, &hash).await? else {
			return Ok(Internal::Refused { code: "invoice", why: "the invoice is no payment into the tree of this operator's".into() });
		};
		if r.held_by_send {
			return Ok(Internal::Taken);
		}
		if let Err((code, why)) = self.check_internal(&r, send_timeout).await {
			return Ok(Internal::Refused { code, why });
		}
		if unix_now() > r.new.expires_at {
			return Ok(Internal::Refused { code: "invoice", why: "the invoice expired".into() });
		}
		let Some(leg) = self.leg_of(&r) else {
			return Ok(Internal::Wait("the asset's node is not known".into()));
		};
		// The node's hold invoice is cancelled before the payment is held by
		// the send, so no outside payer can pay the same invoice; one whose
		// payment the node holds already is the receive's payer.
		let t = Duration::from_secs(10);
		let looked = match leg.cln.call("holdinvoicelookup", json!({ "payment_hash": hex(&hash) }), t).await {
			Ok(h) => h,
			Err(e) => return Ok(Internal::Wait(crate::lightning::node_error(&leg, &e).to_string())),
		};
		if looked["state"] == "accepted" && looked["received_msat"].as_u64().unwrap_or(0) > 0 {
			return Ok(Internal::Refused { code: "in_use", why: format!("the invoice of hash {} is being paid already, over Lightning",
				hex(&hash)) });
		}
		// Complete all retryable supervision and cap checks (`prepare_leaf`)
		// once BEFORE cancelling the node's hold invoice so no fallible preflight
		// check is repeated after `holdinvoicecancel`.
		let timeout = self.internal_timeout(send_timeout);
		let p = match self.prepare_leaf(&r, timeout).await {
			Ok(Ok(p)) => p,
			Ok(Err((code, why))) => return Ok(Internal::Refused { code, why }),
			Err(ReceiveError::Supervision(e)) => return Ok(Internal::Wait(e.to_string())),
			Err(e) => return Err(e),
		};
		if !matches!(looked["state"].as_str(), Some("cancelled") | Some("unknown")) {
			if let Err(e) = leg.cln.call("holdinvoicecancel", json!({ "payment_hash": hex(&hash) }), t).await {
				return Ok(Internal::Wait(crate::lightning::node_error(&leg, &e).to_string()));
			}
		}
		let id = match self.insert_leaf_participation(&r, &p).await? {
			Ok(id) => id,
			Err((code, why)) => return Ok(Internal::Refused { code, why }),
		};
		if self.store.accept_receive_held_by_send(&hash, &id, timeout, send_timeout).await? {
			log::info!("lightning: the payment of hash {} is held inside the operator by the payment out of its tree (send leaf {}, timing \
				out at {}): its leaf, timing out at {}, is wanted in the next round (participation {})", hex(&hash), hex(&send.htlc_leaf_id),
				send_timeout, timeout, hex(&id));
		}
		Ok(Internal::Taken)
	}

	/// Takes the preimage of the payment `hash` from anyone who has it once
	/// the payment is held. While the receive's participation is `pending`
	/// or `issued`, the preimage is held privately without claiming or
	/// settling the payment, and is not served in status yet. Once the
	/// participation is `released` (within the claim deadline), the payment
	/// is `claimed` with it, settled (or the internal send decided), and
	/// its status serves the preimage from then on. Asked again, answered
	/// as before.
	pub async fn post_preimage(&self, hash: &[u8; 32], preimage: &[u8; 32]) -> Result<ReceiveRow, ReceiveError> {
		let _gate = self.gate.lock().await;
		let r = self.store.receive(hash).await?.ok_or_else(|| ReceiveError::Unknown(hex(hash)))?;
		if arca_covenant::script::sha256(preimage) != *hash {
			return Err(ReceiveError::Htlc("the preimage does not open the payment hash".into()));
		}
		match r.state {
			ReceiveState::Claimed => return Ok(r),
			ReceiveState::Accepted => {},
			ReceiveState::Open => return Err(ReceiveError::Htlc("nothing is held under the hash yet".into())),
			ReceiveState::Cancelled => return Err(ReceiveError::Htlc(format!("the payment was failed back: {}",
				r.reason.as_deref().unwrap_or("")))),
		}
		let id = r.participation_id.ok_or_else(|| ReceiveError::Malformed("an accepted payment without its participation".into()))?;
		let p = self.store.participation(&id).await?.ok_or_else(|| ReceiveError::Malformed("its participation is gone".into()))?;
		if matches!(p.state, ParticipationState::Void | ParticipationState::Expired) {
			return Err(ReceiveError::Htlc(format!("its leaf never came (its participation is {})", p.state.as_str())));
		}
		let now = self.now().await?.to_consensus_u32() as u64;
		self.preimage_taken(&r, now).await?.map_err(ReceiveError::Htlc)?;
		match p.state {
			ParticipationState::Pending | ParticipationState::Issued => {
				if self.store.store_receive_preimage(hash, preimage).await? {
					log::info!("lightning: the payment of hash {}: its preimage was handed to the operator before release (participation {})",
						hex(hash), p.state.as_str());
				}
				return self.store.receive(hash).await?.ok_or_else(|| ReceiveError::Unknown(hex(hash)));
			},
			ParticipationState::Released => {
				if self.store.claim_receive(hash, preimage).await? {
					log::info!("lightning: the payment of hash {}: its preimage was handed to the operator", hex(hash));
				}
			},
			ParticipationState::Void | ParticipationState::Expired => {
				return Err(ReceiveError::Htlc(format!("its participation is {}", p.state.as_str())));
			},
		}
		drop(_gate);
		if let Some(r) = self.store.receive(hash).await? {
			if let Err(e) = self.resolve(&r).await {
				log::warn!("lightning: deciding the payment of hash {}: {}", hex(hash), e);
			}
		}
		self.store.receive(hash).await?.ok_or_else(|| ReceiveError::Unknown(hex(hash)))
	}

	/// The leaf of the payment `r`, once its round made it.
	async fn leaf_of(&self, r: &ReceiveRow) -> Result<Option<[u8; 32]>, ReceiveError> {
		let Some(id) = r.participation_id else { return Ok(None) };
		Ok(self.store.participation(&id).await?.and_then(|p| p.outputs.first().and_then(|o| o.leaf_id)))
	}

	/// Whether the preimage of the payment `r` is still taken at median time
	/// `now` ([`claim_open`]): the one deadline of a claim, a preimage posted
	/// alone and an early preimage promoted, which is also where the
	/// watcher's refund of the leaf opens. The inner `Err` says why not.
	async fn preimage_taken(&self, r: &ReceiveRow, now: u64) -> Result<Result<(), String>, ReceiveError> {
		let timeout = r.timeout.unwrap_or(0) as u64;
		// Only past its timeout does it matter where the leaf is.
		let on_chain = now > timeout && match self.leaf_of(r).await? {
			Some(leaf) => self.seen_on_chain(&leaf).await?,
			None => false,
		};
		Ok(claim_open(now, timeout, self.config.operator_delay.seconds(), on_chain))
	}

	/// Whether an output of the leaf `leaf` was seen on the chain, spent or
	/// not: from then its ending is the chain's.
	async fn seen_on_chain(&self, leaf: &[u8; 32]) -> Result<bool, ReceiveError> {
		let Some(row) = self.store.leaf(leaf).await? else { return Ok(false) };
		Ok(!self.store.sightings_of(&row.script_pubkey).await?.is_empty())
	}

	/// Refuses to take the preimage of the payment `r` unless what holds the
	/// payment still does: the operator's node, by its own answer
	/// ([`held_for_claim`]). A payment held inside the operator rests on its
	/// payer's send leaf, which the receive itself decides, and is asked of
	/// no node. While the node cannot be asked, no preimage is taken.
	async fn still_held(&self, r: &ReceiveRow) -> Result<(), ReceiveError> {
		if r.held_by_send {
			return Ok(());
		}
		let hash = r.new.payment_hash;
		let leg = self.leg_of(r).ok_or_else(|| ReceiveError::Htlc("the operator has no node for the payment's asset now: its preimage \
			is not taken until the node that holds it can be asked".into()))?;
		let held = leg.cln.call("holdinvoicelookup", json!({ "payment_hash": hex(&hash) }), Duration::from_secs(10)).await
			.map_err(|e| ReceiveError::Leg(crate::lightning::node_error(&leg, &e)))?;
		held_for_claim(&held).map_err(ReceiveError::Htlc)
	}

	async fn on_accepted(&self, r: &ReceiveRow) -> Result<(), ReceiveError> {
		let hash = r.new.payment_hash;
		let id = r.participation_id.ok_or_else(|| ReceiveError::Malformed("an accepted payment without its participation".into()))?;
		let p = self.store.participation(&id).await?.ok_or_else(|| ReceiveError::Malformed("its participation is gone".into()))?;
		let now = self.now().await?.to_consensus_u32() as u64;
		let timeout = r.timeout.unwrap_or(0) as u64;
		let exit = RelativeTime::from_units(r.new.exit_delay_units).map_err(|e| ReceiveError::Malformed(e.to_string()))?;
		match p.state {
			ParticipationState::Void | ParticipationState::Expired => {
				let why = p.void_reason.clone().unwrap_or_else(|| "its leaf was never handed over".into());
				return self.cancel(r, &format!("its leaf never came: {}", why)).await;
			},
			// Built too late, the leaf would leave its owner less than its
			// exit delay and half its window to claim.
			// A round that took it meanwhile issues its leaf: then it is not
			// void, and the payment stands.
			ParticipationState::Pending if now + exit.seconds() + self.config.window_seconds as u64 / 2 > timeout => {
				let why = "no round took its leaf in time";
				if self.store.void_participation(&id, why).await? {
					return self.cancel(r, why).await;
				}
				return Ok(());
			},
			ParticipationState::Released => {
				if let Some(pre) = r.early_preimage {
					if now < timeout + self.config.operator_delay.seconds() {
						if self.store.claim_receive(&hash, &pre).await? {
							log::info!("lightning: the payment of hash {}: its participation is released, claiming with the stored preimage",
								hex(&hash));
						}
						return Ok(());
					}
				}
			},
			_ => {},
		}
		// A claim on the chain reveals the preimage there.
		if let Some(leaf) = self.leaf_of(r).await? {
			if let Some(pre) = self.preimage_on_chain(&leaf, &hash).await? {
				if self.store.claim_receive(&hash, &pre).await? {
					log::info!("lightning: the payment of hash {}: its leaf was claimed on the chain, the preimage read there", hex(&hash));
				}
				return Ok(());
			}
		}
		// The time to claim is over: the leaf is the operator's to refund.
		// One on the chain and still unspent could yet be claimed there, so
		// the payment stands until the watcher's refund takes it, or until
		// the held parts are a dozen blocks from their expiry.
		if now > timeout + self.config.operator_delay.seconds() + 3600 {
			// Near the end of what holds the payment: the held parts' expiry
			// at the node, or the send leaf's timeout, less the stall margin,
			// for a payment held inside the operator.
			let near = match (r.held_by_send, r.send_timeout) {
				(true, Some(t)) => now + self.config.stall_seconds as u64 >= t as u64,
				_ => {
					let height = self.store.tip_block().await?.map(|b| b.height).unwrap_or(0);
					height + 12 >= r.htlc_expiry.unwrap_or(0) as u64
				},
			};
			if !near {
				if let Some(leaf) = self.leaf_of(r).await? {
					if self.unspent_on_chain(&leaf).await? {
						return Ok(());
					}
				}
			}
			return self.cancel(r, "its leaf was not claimed in time").await;
		}
		Ok(())
	}

	/// Whether an output of the leaf `leaf` is on the chain, unspent.
	async fn unspent_on_chain(&self, leaf: &[u8; 32]) -> Result<bool, ReceiveError> {
		let Some(row) = self.store.leaf(leaf).await? else { return Ok(false) };
		for (txid, vout) in self.store.sightings_of(&row.script_pubkey).await? {
			let at = OutPoint::new(Txid::from_byte_array(txid), vout);
			let unspent = self.finality.call(move |c| c.unspent(&at, true)).await
				.map_err(|e| ReceiveError::Malformed(format!("the chain: {}", e)))?;
			if unspent.is_some() {
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// The preimage the claim of the leaf `leaf` on the chain revealed, if
	/// it has been claimed there: each output of the leaf seen on the chain
	/// is watched for its spend, and one spent before it was watched (its
	/// claim right behind it) is looked for on the chain itself.
	async fn preimage_on_chain(&self, leaf: &[u8; 32], hash: &[u8; 32]) -> Result<Option<[u8; 32]>, ReceiveError> {
		let Some(row) = self.store.leaf(leaf).await? else { return Ok(None) };
		let chain = |e: crate::chain::ChainError| ReceiveError::Malformed(format!("the chain: {}", e));
		for (txid, vout) in self.store.sightings_of(&row.script_pubkey).await? {
			self.store.watch_outpoint(&txid, vout, "receive", leaf).await?;
			let at = OutPoint::new(Txid::from_byte_array(txid), vout);
			let tx = match self.store.outpoint_spender(&txid, vout).await? {
				Some(by) => {
					let by = Txid::from_byte_array(by);
					self.finality.call(move |c| c.transaction(&by)).await.map_err(chain)?
				},
				None => {
					if self.finality.call(move |c| c.unspent(&at, true)).await.map_err(chain)?.is_some() {
						continue;
					}
					let found = self.finality.call(move |c| find_spender(c, &at)).await.map_err(chain)?;
					if let Some(tx) = &found {
						self.store.set_outpoint_spender(&txid, vout, &tx.txid().to_byte_array()).await?;
					}
					found
				},
			};
			let Some(tx) = tx else { continue };
			if let Some(p) = tx.input.iter().filter(|i| i.previous_output == at)
				.find_map(|i| arca_covenant::witness::find_preimage(&i.witness.script_witness, hash))
			{
				return Ok(Some(p));
			}
		}
		Ok(None)
	}

	/// Settles a claimed payment with its preimage, or fails a cancelled one
	/// back.
	async fn resolve(&self, r: &ReceiveRow) -> Result<(), ReceiveError> {
		let hash = r.new.payment_hash;
		// Held inside the operator: the send it holds is decided, and the
		// node is never settled.
		if r.held_by_send {
			match (r.state, r.preimage) {
				(ReceiveState::Claimed, Some(pre)) => {
					if self.store.decide_send(&hash, Some(&pre), None).await? {
						log::info!("lightning: the payment of hash {}, held inside the operator, is paid", hex(&hash));
					}
					self.store.set_receive_settled(&hash).await?;
				},
				(ReceiveState::Cancelled, _) => {
					let why = format!("the payment into the tree it pays was failed back: {}", r.reason.as_deref().unwrap_or(""));
					if self.store.decide_send(&hash, None, Some(&why)).await? {
						log::info!("lightning: the payment of hash {}, held inside the operator, failed: {}", hex(&hash), why);
					}
					self.store.set_receive_failed_back(&hash).await?;
				},
				_ => {},
			}
			return Ok(());
		}
		let Some(leg) = self.leg_of(r) else { return Ok(()) };
		let t = Duration::from_secs(30);
		let node = |e: ClnError| ReceiveError::Leg(crate::lightning::node_error(&leg, &e));
		match (r.state, r.preimage) {
			(ReceiveState::Claimed, Some(pre)) => {
				let h = leg.cln.call("holdinvoicelookup", json!({ "payment_hash": hex(&hash) }), t).await.map_err(node)?;
				if h["state"] != "settled" {
					leg.cln.call("holdinvoicesettle", json!({ "payment_hash": hex(&hash), "preimage": hex(&pre) }), t).await.map_err(node)?;
				}
				self.store.set_receive_settled(&hash).await?;
				log::info!("lightning: the payment of hash {} is settled", hex(&hash));
			},
			(ReceiveState::Cancelled, _) => {
				let h = leg.cln.call("holdinvoicelookup", json!({ "payment_hash": hex(&hash) }), t).await.map_err(node)?;
				if !matches!(h["state"].as_str(), Some("cancelled") | Some("unknown")) {
					leg.cln.call("holdinvoicecancel", json!({ "payment_hash": hex(&hash) }), t).await.map_err(node)?;
				}
				self.store.set_receive_failed_back(&hash).await?;
			},
			_ => {},
		}
		Ok(())
	}

	/// The payment `hash` as a claim finds it, its leaf its owner's: refused
	/// while it is not held, once it is failed back, and while its
	/// participation is not released.
	async fn claimable(&self, hash: &[u8; 32]) -> Result<ReceiveRow, ReceiveError> {
		let r = self.store.receive(hash).await?.ok_or_else(|| ReceiveError::Unknown(hex(hash)))?;
		match r.state {
			ReceiveState::Accepted | ReceiveState::Claimed => {},
			ReceiveState::Open => return Err(ReceiveError::Htlc("the payment is not held yet: there is no leaf to claim".into())),
			ReceiveState::Cancelled => return Err(ReceiveError::Htlc(format!("the payment was failed back: {}",
				r.reason.as_deref().unwrap_or("")))),
		}
		let id = r.participation_id.ok_or_else(|| ReceiveError::Malformed("an accepted payment without its participation".into()))?;
		let p = self.store.participation(&id).await?.ok_or_else(|| ReceiveError::Malformed("its participation is gone".into()))?;
		if p.state != ParticipationState::Released {
			return Err(ReceiveError::Htlc(format!("the leaf is not the owner's yet (its participation is {}): it is claimed once its \
				round is final and the owner has completed the participation (forfeit_leaves)", p.state.as_str())));
		}
		Ok(r)
	}

	/// Takes the preimage of the payment `hash` with the transfer of its
	/// leaf: see the [module documentation](self).
	///
	/// The preimage is recorded, and the payment settled with it, only once
	/// the leaf's co-signature is in reach: the claim is within its deadline
	/// ([`claim_open`]), the transfer spends this payment's leaf and would be
	/// co-signed as it stands, the signer asked ([`Cosigner::check_claim`]),
	/// and the node still holds the payment ([`held_for_claim`]). A claim
	/// refused by any of them leaves nothing recorded: no preimage, no
	/// settlement, no spend. They are made before the payments' gate is
	/// taken, so a slow signer or node holds no other payment up, and the
	/// deadline is read again under it.
	pub async fn claim(&self, hash: &[u8; 32], preimage: &[u8; 32], transfer: &TransferRequest) -> Result<Claimed, ReceiveError> {
		if arca_covenant::script::sha256(preimage) != *hash {
			return Err(ReceiveError::Htlc("the preimage does not open the payment hash".into()));
		}
		let r = self.claimable(hash).await?;
		if r.state == ReceiveState::Accepted {
			let now = self.now().await?.to_consensus_u32() as u64;
			self.preimage_taken(&r, now).await?.map_err(ReceiveError::Htlc)?;
			let leaf = self.leaf_of(&r).await?.ok_or_else(|| ReceiveError::Htlc("the payment's leaf is not made yet".into()))?;
			if !transfer.inputs.iter().any(|i| i.leaf_id.0 == leaf) {
				return Err(ReceiveError::Htlc("the transfer does not spend the leaf of the payment: its preimage is taken only with \
					the claim of that leaf".into()));
			}
			self.cosigner.check_claim(transfer, hash).await?;
			self.still_held(&r).await?;
		}
		let _gate = self.gate.lock().await;
		let r = self.claimable(hash).await?;
		if r.state == ReceiveState::Accepted {
			let now = self.now().await?.to_consensus_u32() as u64;
			self.preimage_taken(&r, now).await?.map_err(ReceiveError::Htlc)?;
			self.store.claim_receive(hash, preimage).await?;
			log::info!("lightning: the payment of hash {}: its owner handed over the preimage", hex(hash));
		}
		drop(_gate);
		// Settled at once if the node answers; a pass settles it otherwise.
		if let Some(r) = self.store.receive(hash).await? {
			if !r.settled {
				if let Err(e) = self.resolve(&r).await {
					log::warn!("lightning: settling the payment of hash {}: {}", hex(hash), e);
				}
			}
		}
		let cosigned = self.cosigner.cosign(transfer).await?;
		let receive = self.store.receive(hash).await?.ok_or_else(|| ReceiveError::Unknown(hex(hash)))?;
		Ok(Claimed { cosigned, receive })
	}
}

/// How many blocks back from the tip a spend of a received leaf's output is
/// looked for, when it came before the output was watched.
const SPEND_LOOKBACK: usize = 10_000;

/// The transaction spending `at`, in the mempool or in a block from the tip
/// down to the one holding `at`, at most [`SPEND_LOOKBACK`] of them.
fn find_spender(c: &dyn crate::chain::ChainSource, at: &OutPoint) -> Result<Option<elements::Transaction>, crate::chain::ChainError> {
	let spends = |tx: &elements::Transaction| tx.input.iter().any(|i| i.previous_output == *at);
	for t in c.mempool()? {
		if let Some(tx) = c.transaction(&t)? {
			if spends(&tx) {
				return Ok(Some(tx));
			}
		}
	}
	let Some(from) = c.tx_block(&at.txid)? else { return Ok(None) };
	let mut h = c.tip()?;
	for _ in 0..SPEND_LOOKBACK {
		if let Some(tx) = c.block_txs(&h)?.into_iter().find(|tx| spends(tx)) {
			return Ok(Some(tx));
		}
		if h == from {
			break;
		}
		match c.header(&h)?.prev {
			Some(p) => h = p,
			None => break,
		}
	}
	Ok(None)
}

/// The JSON of a payment into the tree, as `lightning_receive` and its
/// status answer it.
pub fn receive_json(r: &ReceiveRow) -> Value {
	let n = &r.new;
	let mut v = json!({
		"payment_hash": hex(&n.payment_hash),
		"asset": AssetId::from_byte_array(n.asset).to_string(),
		"amount": n.amount.to_string(),
		"fee": n.fee.to_string(),
		"value": (n.amount - n.fee).to_string(),
		"invoice": n.invoice,
		"expires_at": n.expires_at,
		"state": r.state.name(),
		"settled": r.settled,
	});
	if let Some(p) = &r.participation_id {
		v["participation_id"] = json!(hex(p));
	}
	if let Some(t) = r.timeout {
		v["timeout"] = json!(t);
	}
	if let Some(why) = &r.reason {
		v["reason"] = json!(why);
	}
	v["exit_delay_units"] = json!(n.exit_delay_units);
	if matches!(r.state, ReceiveState::Accepted | ReceiveState::Claimed) || r.held_by_send {
		v["held_by"] = json!(if r.held_by_send { "send" } else { "node" });
	}
	if let Some(t) = r.send_timeout {
		v["send_timeout"] = json!(t);
	}
	if let Some(allowance) = n.landing_allowance {
		v["landing_allowance"] = json!(allowance.to_string());
	}
	// Served only once claimed, after the leaf is its owner's: a preimage
	// posted while the participation is pending or issued is kept private
	// until then, and never served on a cancelled payment.
	if r.state == ReceiveState::Claimed {
		if let Some(p) = &r.preimage {
			v["preimage"] = json!(hex(p));
		}
	}
	v
}

#[cfg(test)]
mod tests {
	use super::*;

	fn sample_receive(state: ReceiveState, preimage: Option<[u8; 32]>, early_preimage: Option<[u8; 32]>) -> ReceiveRow {
		let pre = [0x42u8; 32];
		let hash = arca_covenant::script::sha256(&pre);
		ReceiveRow {
			new: NewReceive {
				payment_hash: hash,
				asset: [0x11u8; 32],
				amount: 100_000,
				fee: 110,
				invoice: "lnsqrt1000u1test".into(),
				expires_at: 1_800_000_900,
				owner_key: [0x22u8; 32],
				owner_nonce: [0x33u8; 32],
				exit_delay_units: 4,
				landing: None,
				landing_allowance: None,
				record_formats: vec![],
			},
			state,
			participation_id: Some(participation_id(&hash)),
			timeout: Some(1_800_010_000),
			htlc_expiry: None,
			preimage,
			early_preimage,
			settled: state == ReceiveState::Claimed,
			failed_back: state == ReceiveState::Cancelled,
			reason: (state == ReceiveState::Cancelled).then(|| "its leaf never came".into()),
			held_by_send: true,
			send_timeout: Some(1_800_020_000),
		}
	}

	/// One deadline for every way a preimage is taken, which is where the
	/// watcher's refund of a leaf on the chain opens: its timeout. Off the
	/// chain nothing refunds the leaf, and the claim stays open for the
	/// operator's delay more.
	#[test]
	fn a_preimage_is_not_taken_once_the_refund_of_its_leaf_on_the_chain_is_open() {
		let (timeout, delay) = (1_800_010_000u64, 2_048u64);
		// Off the chain: until the timeout and the operator's delay.
		for now in [timeout - 1, timeout, timeout + 1, timeout + delay - 1] {
			assert_eq!(claim_open(now, timeout, delay, false), Ok(()), "off the chain at {}", now);
		}
		for now in [timeout + delay, timeout + delay + 1, u64::MAX] {
			assert!(claim_open(now, timeout, delay, false).unwrap_err().contains("is over"), "off the chain at {}", now);
		}
		// On the chain: up to the timeout, as the watcher refunds only past it.
		for now in [0, timeout - 1, timeout] {
			assert_eq!(claim_open(now, timeout, delay, true), Ok(()), "on the chain at {}", now);
		}
		// Past it the refund is open: the window the claim used to take a
		// preimage in while the watcher took the leaf.
		for now in [timeout + 1, timeout + delay / 2, timeout + delay - 1] {
			let e = claim_open(now, timeout, delay, true).unwrap_err();
			assert!(e.contains("refund") && e.contains("not taken"), "on the chain at {}: {}", now, e);
		}
		assert!(claim_open(timeout + delay, timeout, delay, true).unwrap_err().contains("is over"));
		// A timeout near the end of time overflows nothing.
		assert_eq!(claim_open(u64::MAX - 1, u64::MAX - 5, 10, false), Ok(()));
	}

	/// The preimage is taken only while the node still holds the payment it
	/// settles, with blocks enough before its parts expire: a payment the
	/// node cancelled, lost or is about to time out is not co-signed away.
	#[test]
	fn a_preimage_is_not_taken_for_a_payment_the_node_no_longer_holds() {
		let held = |state: &str, expiry: u64, height: u64| json!({"state": state, "cltv_expiry": expiry, "blockheight": height});
		assert_eq!(held_for_claim(&held("accepted", 1_000, 900)), Ok(()));
		assert_eq!(held_for_claim(&held("accepted", 900 + CLAIM_HELD_BLOCKS, 900)), Ok(()), "exactly the margin");
		assert!(held_for_claim(&held("accepted", 900 + CLAIM_HELD_BLOCKS - 1, 900)).unwrap_err().contains("expires in"));
		assert!(held_for_claim(&held("accepted", 900, 950)).unwrap_err().contains("expires in 0"), "past its expiry");
		for gone in ["cancelled", "unknown", "waiting", "open", "expired"] {
			let e = held_for_claim(&held(gone, 1_000, 900)).unwrap_err();
			assert!(e.contains("no longer holds") && e.contains(gone), "{}: {}", gone, e);
		}
		assert!(held_for_claim(&json!({})).unwrap_err().contains("no longer holds"), "no answer of a hold");
		assert!(held_for_claim(&json!({"state": "accepted"})).unwrap_err().contains("does not say"), "held, its expiry unknown");
		assert!(held_for_claim(&json!({"state": "accepted", "cltv_expiry": 1_000})).unwrap_err().contains("does not say"));
		// Settled by an earlier claim of the same payment: nothing left to lose.
		assert_eq!(held_for_claim(&json!({"state": "settled"})), Ok(()));
	}

	#[test]
	fn receive_json_exposes_preimage_only_when_claimed() {
		let pre = [0x42u8; 32];
		let pre_hex = hex(&pre);

		// Accepted with an early-posted preimage must NOT expose it yet.
		let accepted = receive_json(&sample_receive(ReceiveState::Accepted, None, Some(pre)));
		assert_eq!(accepted["state"], "accepted");
		assert!(accepted.get("preimage").is_none(), "accepted must omit preimage: {}", accepted);
		assert!(accepted.get("early_preimage").is_none(), "accepted must never serialize early_preimage: {}", accepted);

		// Accepted with preimage populated defensively still omits it.
		let accepted_defensive = receive_json(&sample_receive(ReceiveState::Accepted, Some(pre), Some(pre)));
		assert!(accepted_defensive.get("preimage").is_none(), "accepted must omit preimage: {}", accepted_defensive);
		assert!(accepted_defensive.get("early_preimage").is_none());

		// Accepted without a preimage omits it.
		let accepted_none = receive_json(&sample_receive(ReceiveState::Accepted, None, None));
		assert!(accepted_none.get("preimage").is_none());
		assert!(accepted_none.get("early_preimage").is_none());

		// Open omits preimage and early_preimage even defensively if present on the struct.
		let open = receive_json(&sample_receive(ReceiveState::Open, Some(pre), Some(pre)));
		assert_eq!(open["state"], "open");
		assert!(open.get("preimage").is_none(), "open must omit preimage: {}", open);
		assert!(open.get("early_preimage").is_none());

		// Cancelled omits preimage and early_preimage even defensively if present on the struct.
		let cancelled = receive_json(&sample_receive(ReceiveState::Cancelled, Some(pre), Some(pre)));
		assert_eq!(cancelled["state"], "cancelled");
		assert!(cancelled.get("preimage").is_none(), "cancelled must omit preimage: {}", cancelled);
		assert!(cancelled.get("early_preimage").is_none());

		// Claimed serves preimage (and never serializes early_preimage).
		let claimed = receive_json(&sample_receive(ReceiveState::Claimed, Some(pre), None));
		assert_eq!(claimed["state"], "claimed");
		assert_eq!(claimed["preimage"].as_str(), Some(pre_hex.as_str()));
		assert!(claimed.get("early_preimage").is_none());

		// Claimed with only early_preimage defensively omits preimage.
		let claimed_early_only = receive_json(&sample_receive(ReceiveState::Claimed, None, Some(pre)));
		assert!(claimed_early_only.get("preimage").is_none(), "early_preimage must never be serialized as preimage: {}", claimed_early_only);
		assert!(claimed_early_only.get("early_preimage").is_none());

		// Supervised receive: public status JSON exposes persisted `landing_allowance`
		// without leaking the receiver's 20-byte `landing` program.
		let mut sup = sample_receive(ReceiveState::Accepted, None, None);
		sup.new.landing = Some([0x77u8; 20]);
		sup.new.landing_allowance = Some(1_400);
		let sup_json = receive_json(&sup);
		assert_eq!(sup_json["landing_allowance"].as_str(), Some("1400"));
		assert!(sup_json.get("landing").is_none(), "public receive_json must not leak receiver landing program: {}", sup_json);
	}
}
