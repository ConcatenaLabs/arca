//! Resting orders in the tree: an `order-3` leaf ([`arca_covenant::order`])
//! that its maker rests and leaves, and that takers fill out of round with
//! the maker offline. An `order-2` leaf resting from before `order-3` is
//! published, filled and landed the same way; no round makes a new one.
//!
//! **Resting.** A maker asks a round for an `order-3` leaf as for any leaf
//! (a participation whose wanted leaf names the template and carries the
//! order's terms; [`crate::participations`] checks them), completes the
//! participation, then publishes the order ([`Orders::publish`]): the coin's
//! record as it holds it (with its entry's preimage and its own unroll
//! authorisations, which every coin a fill makes carries in its lineage, so
//! a taker can bring its coin on the chain alone), the nonces its four
//! credit keys come from, and its mailbox, signed by the order's leaf key.
//! The maker can then stop its process.
//!
//! **A fill.** A taker gives up coins of the asset the order is paid in, each
//! through a checkpoint as in a transfer, for a leaf of what it fills and its
//! change ([`Orders::fill`]). The fill spends the order's coin by its fill
//! path under the operator's signature over its outputs, which the program
//! enforces: the maker's credit at output 0, for a partial fill the order
//! resting again at output 1, then the taker's leaves. The operator co-signs
//! one only when:
//!
//! - the order coin is the coin the order rests at now, live, its lineage off
//!   the chain and its first expiry past its exit deadline
//!   ([`crate::coins::check`]), and the signer holds nothing under its salt
//!   (no other fill, no cancel, no forfeit);
//! - it is before the order's REFUND time less the order margin;
//! - each taker coin passes the same checks as a transfer's input, is of the
//!   asset the order is paid in, and expires no earlier than the order coin,
//!   so every coin of the fill ages with the order's lineage and no batch a
//!   taker's coin rests on is swept while the order's lineage needs it;
//! - the coins it makes are within the depth limit (an order fills at most
//!   four times along one lineage, which its credit keys hold in consensus
//!   too), and a fill that leaves part of the order resting leaves it at
//!   least one reassignment short of the limit: the order's maker can always
//!   cancel what rests, which is one reassignment more. A part fill that
//!   would land the rest at the limit is refused under `order`, a code
//!   every wallet library knows, so one that predates the rule gives the
//!   taker's coins back; the message names the whole remainder, which can
//!   still be taken, and the state view says so beforehand (`whole_only`);
//! - the fill holds by the program's rules (`OrderPolicy::plan`, then
//!   `judge` by the signer itself), the taker's leaves are within the
//!   published bounds, and every owner signature verifies; the fill's margin
//!   (what the checkpoints keep beyond the outputs, in the asset paid) pays
//!   its fee as a transfer's does.
//!
//! The fill is recorded (a transfer of the taker's coins, the order coin spent
//! by it, its row and the request) before anything is signed; the signer co-signs each
//! taker coin's checkpoint and the fill's reassignment pair, and the fill
//! itself, recorded as the one spend under the order coin's salt. Each coin it
//! makes has a `CoinRecord::Fill`, checked as its receiver checks it: the
//! taker's leaves go to the taker's mailbox, the credit and the remainder to
//! the maker's, and the order then rests at the remainder. A fill whose call
//! ends before the signer has signed all of it (the server stopped, the
//! signer gone after the taker's pairs) is completed by the server from the
//! request it kept, at start and every minute ([`Orders::finish_unsigned`]),
//! as it is when its taker sends it again.
//!
//! **Cancel.** The maker gives up the order coin as any coin, by its
//! collaborative path: a transfer into a leaf of its own (or a forfeit in a
//! refresh). The signer's one spend per salt keeps a cancel and a fill of one
//! coin apart.
//!
//! **Refresh.** A round can also give the order a fresh coin, as it gives
//! any coin one: the maker's participation gives up the coin the order rests
//! at and wants an `order-3` leaf of the same order (the same landed terms,
//! so the same pair, rate, lot, expiry and landing, and the same value) under
//! new keys. Once the round is final, the maker publishes the new leaf as it
//! publishes any order ([`Orders::publish`]); the server finds the
//! participation that made it, sees that the participation gave up exactly
//! one coin an order rests at, of that order, and the order goes on at the
//! new coin: the same id, the new coin's record, credit keys and mailbox, its
//! depth back to that of a round's leaf and four fills ahead of it again. The
//! participation's attestation by the old coin's key, over everything it
//! wants, is the maker's consent; no fill of the old coin can be co-signed
//! while a participation holds it, and a participation that never runs gives
//! it back, the order resting where it was. While a refresh is under way the
//! order reads `refreshing`. Which leaf continues which order is fixed when
//! the participation is taken in, never at publication: its order coins are
//! paired with the order leaves it wants by position among those of the same
//! landed terms and value, published orders or not, and each pair whose coin
//! a published order rests at is recorded. Publishing a leaf continues the
//! order bound to it, or none; a pair whose leaf is never published leaves
//! its order as it is (`refreshing`, or `lost` should the round be lost).
//!
//! **Lost.** A round can leave the chain for good after the maker handed over
//! its forfeit (an anchor rollback, and another transaction took the round's
//! input). The participation is then void, never run again, and the operator
//! co-signs nothing more of the coin it gave up, whose forfeit names a round
//! that is gone; a new coin already published is lost with its round. The
//! order reads `lost`, and names the coin whose exit brings its value home
//! whole (`exit_coin`): the coin the refresh gave up.
//!
//! **The state view** ([`Orders::state`]) says, per order, where it rests,
//! what it has filled and what is left, and the terms a taker builds a fill
//! from; anyone may read it. A fill recorded and not yet signed is not a
//! fill: the order reads `filling` until it is signed or dropped, and the
//! fill is listed with `signed` false.

use std::collections::HashSet;
use std::sync::Arc;

use elements::hashes::{sha256, Hash, HashEngine};
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, Transaction};

use arca_covenant::order::OrderPolicy;
use arca_covenant::sign::verify_digest;
use arca_covenant::spend::{margin_for, Rebindable};
use arca_covenant::transfer::{fill_hash, FillCoin, FillLeaf, OrderFill, SeenReassignments, TransferInput, MAX_INPUTS};
use arca_covenant::{CoinRecord, Delegation, ExplicitOutput, LeafId, MedianTime, NewLeaf, Pair, TransferPlan, ValidCoin, ValidInput, WalletPolicy};

use crate::chain::FinalityService;
use crate::coins::{self, BoardDates, Checked, CoinError};
use crate::cosign::{self, CosignError, InputRequest, OutputRequest};
use crate::fees;
use crate::params::Params;
use crate::signer::{hex, SignerClient, SignerError};
use crate::store::{
	LeafKind, LeafState, NewCoin, NewOrderFill, NewReassignment, NewScript, NewTransferInput, NewTransferOutput, OrderFillRow,
	RestingOrderRow, ScriptKind, SignerMessage, Store, StoreError,
};

pub use arca_covenant::order::{publish_digest, PUBLISH_TAG};

/// The tag of a fill request's hash, which is its transfer's id.
pub const FILL_REQUEST_TAG: &[u8] = b"Arca/order-fill-request";

/// A maker's publication of its order.
#[derive(Debug, Clone)]
pub struct PublishRequest {
	/// The record of the coin a round made of the order.
	pub record: CoinRecord,
	pub credit_nonces: [[u8; 32]; 4],
	pub mailbox: XOnlyPublicKey,
	/// The order's leaf key's signature over [`publish_digest`].
	pub signature: Signature,
	/// The coin record formats the maker's wallet reads.
	pub record_formats: Vec<String>,
}

/// A taker's fill of a resting order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FillRequest {
	pub order: LeafId,
	/// The coin it rests at, as the taker read it.
	pub coin: LeafId,
	pub filled: u64,
	/// The taker's coins, each with its checkpoint's value and its owner's
	/// signatures over the checkpoint and over the fill's outputs.
	pub inputs: Vec<InputRequest>,
	/// The taker's leaves: first the one of what it fills, then its change.
	pub outputs: Vec<OutputRequest>,
	/// Each taker coin of a plain leaf moves into a checkpoint with its
	/// owner's exit, as the taker signed ([`arca_covenant::checkpoint`]).
	pub checkpoint_exit: bool,
}

impl FillRequest {
	/// The request's hash, the fill's transfer id.
	pub fn hash(&self) -> [u8; 32] {
		let mut e = sha256::Hash::engine();
		e.input(FILL_REQUEST_TAG);
		e.input(&self.order.0);
		e.input(&self.coin.0);
		e.input(&self.filled.to_le_bytes());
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
			e.input(&o.until.unwrap_or(0).to_le_bytes());
		}
		// Checkpoints with their owners' exit: a request without hashes as
		// it always did.
		if self.checkpoint_exit {
			e.input(&[0xfb, 1]);
		}
		sha256::Hash::from_engine(e).to_byte_array()
	}

	/// The request in the form the server keeps it with its fill, so that a
	/// fill the signer left half done is completed from it
	/// ([`Orders::finish_unsigned`]): a version byte (1), the order, the
	/// coin and the amount filled, then each taker coin (its id, its
	/// checkpoint's value and its owner's two signatures) and each taker leaf
	/// (asset, value, owner, owner nonce, creator nonce, exit delay units,
	/// its mailbox and lapse when named), integers little-endian. A taker
	/// leaf of a fill is `vtxo-1`, so no `htlc-1` terms are kept. A request
	/// whose checkpoints carry their owners' exit is version 2, the same
	/// bytes after its version.
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut b = vec![if self.checkpoint_exit { 2u8 } else { 1u8 }];
		b.extend_from_slice(&self.order.0);
		b.extend_from_slice(&self.coin.0);
		b.extend_from_slice(&self.filled.to_le_bytes());
		b.push(self.inputs.len() as u8);
		for i in &self.inputs {
			b.extend_from_slice(&i.leaf_id.0);
			b.extend_from_slice(&i.checkpoint_value.to_le_bytes());
			b.extend_from_slice(i.checkpoint_sig.as_ref());
			b.extend_from_slice(i.reassignment_sig.as_ref());
		}
		b.push(self.outputs.len() as u8);
		for o in &self.outputs {
			b.extend_from_slice(&o.asset.into_inner().to_byte_array());
			b.extend_from_slice(&o.value.to_le_bytes());
			b.extend_from_slice(&o.leaf.owner.serialize());
			b.extend_from_slice(&o.leaf.owner_nonce);
			b.extend_from_slice(&o.leaf.creator_nonce);
			b.extend_from_slice(&o.leaf.exit_delay.units().to_le_bytes());
			match o.mailbox {
				Some(m) => {
					b.push(1);
					b.extend_from_slice(&m.serialize());
				},
				None => b.push(0),
			}
			match o.until {
				Some(u) => {
					b.push(1);
					b.extend_from_slice(&u.to_le_bytes());
				},
				None => b.push(0),
			}
		}
		b
	}

	/// The request [`FillRequest::to_bytes`] kept.
	pub fn from_bytes(b: &[u8]) -> Result<FillRequest, String> {
		let mut at = 0usize;
		let mut take = |n: usize| -> Result<&[u8], String> {
			let s = b.get(at..at + n).ok_or_else(|| "a fill request cut short".to_string())?;
			at += n;
			Ok(s)
		};
		let a32 = |s: &[u8]| -> [u8; 32] { s.try_into().expect("32 bytes") };
		let u64_of = |s: &[u8]| u64::from_le_bytes(s.try_into().expect("8 bytes"));
		let checkpoint_exit = match take(1)?[0] {
			1 => false,
			2 => true,
			_ => return Err("a fill request of an unknown version".into()),
		};
		let order = LeafId(a32(take(32)?));
		let coin = LeafId(a32(take(32)?));
		let filled = u64_of(take(8)?);
		let n = take(1)?[0] as usize;
		let mut inputs = Vec::with_capacity(n);
		for _ in 0..n {
			let leaf_id = LeafId(a32(take(32)?));
			let checkpoint_value = u64_of(take(8)?);
			let checkpoint_sig = Signature::from_slice(take(64)?).map_err(|e| e.to_string())?;
			let reassignment_sig = Signature::from_slice(take(64)?).map_err(|e| e.to_string())?;
			inputs.push(InputRequest { leaf_id, checkpoint_value, checkpoint_sig, reassignment_sig, delegation_sig: None, lock: None });
		}
		let m = take(1)?[0] as usize;
		let mut outputs = Vec::with_capacity(m);
		for _ in 0..m {
			let asset = AssetId::from_slice(take(32)?).map_err(|e| e.to_string())?;
			let value = u64_of(take(8)?);
			let owner = XOnlyPublicKey::from_slice(take(32)?).map_err(|e| e.to_string())?;
			let owner_nonce = a32(take(32)?);
			let creator_nonce = a32(take(32)?);
			let units = u16::from_le_bytes(take(2)?.try_into().expect("2 bytes"));
			let exit_delay = arca_covenant::RelativeTime::from_units(units).map_err(|e| e.to_string())?;
			let mailbox = match take(1)?[0] {
				0 => None,
				_ => Some(XOnlyPublicKey::from_slice(take(32)?).map_err(|e| e.to_string())?),
			};
			let until = match take(1)?[0] {
				0 => None,
				_ => Some(u32::from_le_bytes(take(4)?.try_into().expect("4 bytes"))),
			};
			outputs.push(OutputRequest { payer_mailbox: None,
				asset, value, leaf: arca_covenant::NewLeaf { lock_landing: None, lock: None, v2: false, owner, owner_nonce, creator_nonce, exit_delay, htlc: None, landing: None },
				mailbox, until,
			});
		}
		if at != b.len() {
			return Err("a fill request with bytes after its end".into());
		}
		Ok(FillRequest { order, coin, filled, inputs, outputs, checkpoint_exit })
	}
}

/// What the operator answers for a fill it co-signed.
#[derive(Debug, Clone)]
pub struct Filled {
	pub transfer_id: [u8; 32],
	/// The operator's fill signature.
	pub fill_signature: Signature,
	/// The operator's signatures for each taker coin: over its checkpoint,
	/// and over the fill's outputs.
	pub signatures: Vec<(Signature, Signature)>,
	/// Each coin the fill makes, in output order: its id and its record.
	pub outputs: Vec<(LeafId, CoinRecord)>,
	/// The entry of the signer's record the fill's last signature was
	/// recorded as, signed.
	pub signer_head: Option<crate::store::RecordHeadRow>,
}

/// An order as the state view shows it.
#[derive(Debug, Clone)]
pub struct OrderView {
	pub order: RestingOrderRow,
	/// The policy of the coin it rests at now.
	pub policy: OrderPolicy,
	/// That coin's value, and its state.
	pub value: u64,
	pub coin_state: LeafState,
	pub fills: Vec<OrderFillRow>,
	/// The earliest first expiry of the batches the coin rests on.
	pub expiry: Option<u32>,
	/// Whether a spend of the coin other than a fill (a cancel, a forfeit)
	/// is recorded.
	pub given_up: bool,
	/// Whether a fill of the coin is recorded and not yet signed: it is
	/// either signed (the order then rests at its remainder, or is filled
	/// whole) or dropped (the order rests where it was).
	pub filling: bool,
	/// Whether the coin it rests at, live, is on the chain: brought there to
	/// land, by its maker or by the operator at its exit deadline.
	pub landed: bool,
	/// Whether a participation gives up the coin it rests at, or gave it up,
	/// for a coin of the same order (a refresh that keeps it), and the
	/// order has not gone on at that coin yet.
	pub refreshing: bool,
	/// How many reassignments the coin it rests at is from a round or a
	/// board.
	pub hops: u16,
	/// Whether a fill of it is co-signed only for the whole of what rests:
	/// a part fill would leave the rest at the operator's depth limit, where
	/// it could no longer be cancelled.
	pub whole_only: bool,
	/// When the round that took the coin it rests at left the chain for
	/// good, and the operator co-signs nothing of it any more: the coin
	/// whose exit brings its value home whole ([`Orders::lost_exit`]).
	pub exit_coin: Option<[u8; 32]>,
}

impl OrderView {
	/// `resting`, `filling`, `filled`, `cancelled`, `refreshing`, `lost`,
	/// `exhausted`, `landed`, `pending` or `unknown`. `filled` is said only
	/// of a fill the operator signed.
	pub fn state(&self) -> &'static str {
		if self.exit_coin.is_some() {
			return "lost";
		}
		match self.coin_state {
			LeafState::Live if self.landed => "landed",
			LeafState::Live if self.refreshing => "refreshing",
			LeafState::Live if self.policy.fills_left() == 0 => "exhausted",
			LeafState::Live => "resting",
			LeafState::Spent if self.given_up && self.refreshing => "refreshing",
			LeafState::Spent if self.given_up => "cancelled",
			LeafState::Spent if self.filling => "filling",
			LeafState::Spent => "filled",
			LeafState::Pending => "pending",
			_ => "unknown",
		}
	}
}

/// Why an order could not be published or filled.
#[derive(Debug, thiserror::Error)]
pub enum OrderError {
	#[error("the request is malformed: {0}")]
	Malformed(String),
	#[error("no resting order {0} is published here")]
	UnknownOrder(String),
	#[error("no fill {0} of a resting order is recorded here")]
	UnknownFill(String),
	#[error("{0}")]
	NotAnOrder(String),
	#[error("{0}")]
	Moved(String),
	#[error("{0}")]
	Terms(String),
	#[error(transparent)]
	Cosign(#[from] CosignError),
	#[error("the server has not followed the chain yet")]
	NotSynced,
	#[error("{0}")]
	Internal(String),
}

impl OrderError {
	pub fn code(&self) -> &'static str {
		match self {
			OrderError::Malformed(_) => "malformed",
			OrderError::UnknownOrder(_) => "unknown_order",
			OrderError::UnknownFill(_) => "unknown_fill",
			OrderError::NotAnOrder(_) => "not_an_order",
			OrderError::Moved(_) => "order_moved",
			OrderError::Terms(_) => "order",
			OrderError::Cosign(e) => e.code(),
			OrderError::NotSynced => "not_synced",
			OrderError::Internal(_) => "internal",
		}
	}
}

impl From<StoreError> for OrderError {
	fn from(e: StoreError) -> OrderError {
		OrderError::Cosign(e.into())
	}
}

impl From<CoinError> for OrderError {
	fn from(e: CoinError) -> OrderError {
		OrderError::Cosign(e.into())
	}
}

impl From<SignerError> for OrderError {
	fn from(e: SignerError) -> OrderError {
		OrderError::Cosign(e.into())
	}
}

impl Orders {
	/// Asks the signer whether it would sign each message of a fill (each
	/// taker coin's checkpoint and reassignment, then the fill), with nothing
	/// recorded or signed: the first refusal.
	#[allow(clippy::too_many_arguments)]
	async fn check_fill(&self, checked: &[Checked], req: &FillRequest, tplan: &TransferPlan, oc: &Checked, op: &OrderPolicy, partial: bool,
		outputs: &[ExplicitOutput]) -> Result<(), SignerError>
	{
		let n = checked.len();
		for (k, (c, i)) in checked.iter().zip(&req.inputs).enumerate() {
			let cp_out = tplan.checkpoint_output(k);
			self.signer.check_rebind(&c.coin.leaf.owner, &i.checkpoint_sig, &c.coin.leaf.salt, crate::signer::After::of(&c.coin.leaf),
				c.coin.asset, c.coin.value, std::slice::from_ref(&cp_out), cosign::alone(&c.coin)).await?;
			self.signer.check_rebind(&tplan.checkpoint(k).owner, &i.reassignment_sig, &tplan.checkpoint(k).salt, crate::signer::After::NONE, c.coin.asset,
				i.checkpoint_value, outputs, fill_named(oc, tplan, k, n)).await?;
		}
		self.signer.check_order_fill(op, oc.coin.value, partial, outputs).await
	}
}

/// What the signer is told a `vtxo-2` taker checkpoint's reassignment names:
/// the fill's inputs, the order's coin `oc` at 0, then every one of the `n`
/// taker checkpoints of `tplan`. `None` for a `vtxo-1` checkpoint.
fn fill_named(oc: &coins::Checked, tplan: &TransferPlan, k: usize, n: usize) -> Option<crate::signer::WireNamed> {
	tplan.checkpoint(k).v2.then(|| {
		let mut ins = vec![oc.coin.output()];
		ins.extend((0..n).map(|j| tplan.checkpoint_output(j)));
		crate::signer::WireNamed::new(k as u32 + 1, &ins)
	})
}

fn internal<E: std::fmt::Display>(e: E) -> OrderError {
	OrderError::Internal(e.to_string())
}

/// See the [module documentation](self).
pub struct Orders {
	store: Store,
	finality: Arc<FinalityService>,
	params: Arc<Params>,
	signer: SignerClient,
}

impl Orders {
	pub fn new(store: Store, finality: Arc<FinalityService>, params: Arc<Params>, signer: SignerClient) -> Arc<Orders> {
		Arc::new(Orders { store, finality, params, signer })
	}

	async fn now(&self) -> Result<MedianTime, OrderError> {
		let tip = self.store.tip_block().await?.ok_or(OrderError::NotSynced)?;
		MedianTime::from_consensus(tip.median_time as u32).map_err(internal)
	}

	/// Publishes a resting order, or the coin a refresh of one made: see the
	/// [module documentation](self). The same publication again gets the
	/// order's state.
	pub async fn publish(&self, req: &PublishRequest) -> Result<OrderView, OrderError> {
		let CoinRecord::Leaf { record, .. } = &req.record else {
			return Err(OrderError::NotAnOrder("a resting order is published by the record of the coin a round made of it".into()));
		};
		if record.order.is_none() {
			return Err(OrderError::NotAnOrder(format!("the coin's template is {}, not an order", record.template)));
		}
		let id = record.leaf_id().map_err(|e| OrderError::Malformed(e.to_string()))?;
		if let Some(o) = self.store.resting_order_of_leaf(&id.0).await? {
			let made_by_round = o.order_id == id.0 || o.record_leaf() == Some(id.0);
			if made_by_round {
				return self.view(&LeafId(o.order_id)).await?.ok_or_else(|| internal("a published order is gone"));
			}
		}
		let p = &self.params;
		let digest = publish_digest(&p.chain, &p.operator, &id, &req.credit_nonces, &req.mailbox);
		if !verify_digest(&req.signature, &digest, &record.owner) {
			return Err(OrderError::Malformed("the publication is not signed by the order's leaf key".into()));
		}
		let now = self.now().await?;
		// The coin the round made, live, as the server holds it; and the
		// maker's record of it, with its preimage and authorisations, valid
		// under the server's policy and naming the same coin.
		let checked = coins::check(&self.store, &p.policy(now), &id, &[0; 32], BoardDates::Within(WalletPolicy::EXIT_DEADLINE)).await?;
		let coin = req.record.resolve(&checked.bases, &p.policy(now))
			.map_err(|e| OrderError::Cosign(CosignError::InvalidCoin { leaf: id, error: e }))?;
		if coin.id != id || coin.output() != checked.coin.output() {
			return Err(OrderError::NotAnOrder("the record published is not the record of the coin the server holds".into()));
		}
		let bytes = req.record.to_bytes().map_err(internal)?;
		if let Some((order, from, (pid, idx))) = self.refreshed_order(&id, &coin).await? {
			let o = self.store.continue_resting_order((&pid, idx), &order.order_id, &from, &id.0, &record.owner.serialize(),
				&req.mailbox.serialize(), &bytes, &req.credit_nonces, &req.record_formats).await.map_err(|e| match e {
					StoreError::LeafSpent(_) => OrderError::Moved(format!("order {} no longer rests at coin {}, which the refresh that made \
						coin {} gave up", LeafId(order.order_id), LeafId(from), id)),
					other => other.into(),
				})?;
			log::info!("resting order {} refreshed: it rests at coin {} (was {}), {} of {}, after {} fills", LeafId(o.order_id), id,
				LeafId(from), coin.value, coin.asset, o.fills_before);
			return self.view(&LeafId(o.order_id)).await?.ok_or_else(|| internal("a published order is gone"));
		}
		self.store.insert_resting_order(&id.0, &record.owner.serialize(), &req.mailbox.serialize(), &bytes, &req.credit_nonces,
			&req.record_formats).await?;
		log::info!("resting order {} published, {} of {} resting", id, coin.value, coin.asset);
		self.view(&id).await?.ok_or_else(|| internal("a published order is gone"))
	}

	/// The published order the coin `id` (holding `coin`) continues, and
	/// the coin that order rested at: the order bound to the output of which
	/// a round made `id`, when the participation that wants that output was
	/// taken in ([`crate::store::orders::bind_refreshes`]). The order goes on
	/// at `id` only if it still rests at that coin, given up, and `id` is of
	/// its landed terms and value. `None` when no order is bound to it: the
	/// coin is then an order of its own. Nothing is worked out from what
	/// other leaves are published by now.
	async fn refreshed_order(&self, id: &LeafId, coin: &ValidCoin) -> Result<Option<(RestingOrderRow, [u8; 32], ([u8; 32], i16))>, OrderError> {
		let Some(new) = coin.leaf.order_policy() else { return Ok(None) };
		let Some((pid, idx, order_id, from)) = self.store.refresh_bound_to(&id.0).await? else { return Ok(None) };
		let Some(o) = self.store.resting_order(&order_id).await? else { return Ok(None) };
		let Some(row) = self.store.leaf(&from).await? else { return Ok(None) };
		let Some(old) = CoinRecord::from_bytes(&row.record).ok().and_then(|r| r.order_policy()) else { return Ok(None) };
		if o.current_leaf != from || matches!(row.state, LeafState::Live | LeafState::Pending) || old.landed != new.landed
			|| row.value != coin.value
		{
			return Ok(None);
		}
		Ok(Some((o, from, (pid, idx))))
	}

	/// Whether a refresh of the order resting at `leaf` is under way: bound
	/// by a participation that may still run, or ran, and not gone on yet.
	async fn refresh_under_way(&self, leaf: &[u8; 32]) -> Result<bool, OrderError> {
		Ok(self.store.refresh_under_way(leaf).await?)
	}

	/// The coin whose exit brings an order's value home whole when the
	/// operator can no longer co-sign anything of it: the round that took
	/// the coin it rests at (`row`, `leaf`) left the chain for good. Before
	/// the new coin was published, the coin itself, given up to a
	/// participation that will never run (void or expired) and not given
	/// back, its forfeit for a round that is gone; after it, whether the
	/// order still rests at the refreshed coin, rests at a partial-fill
	/// remainder of it, or was filled, filling, or cancelled there, the
	/// coin the lost refresh gave up (walking through any chained refresh
	/// whose own round was also lost). `None` otherwise.
	async fn lost_exit(&self, leaf: &[u8; 32], row: &crate::store::LeafRow) -> Result<Option<[u8; 32]>, OrderError> {
		resolve_lost_exit(&self.store, leaf, LeafInfo::from_row(row)).await
	}

	/// The order whose first coin is `id`, as the state view shows it.
	pub async fn view(&self, id: &LeafId) -> Result<Option<OrderView>, OrderError> {
		let Some(order) = self.store.resting_order(&id.0).await? else { return Ok(None) };
		let row = self.store.leaf(&order.current_leaf).await?.ok_or_else(|| internal("an order's coin is not known"))?;
		let record = CoinRecord::from_bytes(&row.record).map_err(internal)?;
		let policy = record.order_policy().ok_or_else(|| internal("an order's coin is not an order"))?;
		let fills = self.store.order_fills(&id.0).await?;
		let whole = fills.iter().any(|f| f.order_leaf == order.current_leaf);
		let filling = fills.iter().any(|f| f.order_leaf == order.current_leaf && f.signature.is_none());
		let landed = row.state == LeafState::Live && !self.store.sightings_of(&row.script_pubkey).await?.is_empty();
		let refreshing = !whole && matches!(row.state, LeafState::Live | LeafState::Spent)
			&& self.refresh_under_way(&order.current_leaf).await?;
		let exit_coin = if refreshing { None } else { self.lost_exit(&order.current_leaf, &row).await? };
		Ok(Some(OrderView {
			value: row.value, coin_state: row.state, expiry: cosign::first_expiry(&record),
			given_up: row.state == LeafState::Spent && !whole, filling, landed, refreshing, exit_coin,
			hops: row.hops, whole_only: row.hops as usize + 1 >= self.params.depth_limit,
			order, policy, fills,
		}))
	}

	/// The views of `ids`; an order not published is left out.
	pub async fn state(&self, ids: &[LeafId]) -> Result<Vec<OrderView>, OrderError> {
		let mut out = vec![];
		for id in ids {
			if let Some(v) = self.view(id).await? {
				out.push(v);
			}
		}
		Ok(out)
	}

	/// The answer to a fill already signed.
	async fn answer(&self, transfer: &[u8; 32], fill: &OrderFillRow) -> Result<Filled, OrderError> {
		let t = self.store.transfer(transfer).await?.ok_or_else(|| internal("a signed fill's transfer is gone"))?;
		let sig = fill.signature.ok_or_else(|| internal("a fill answered before it was signed"))?;
		let mut signatures = vec![];
		for (_, _, s) in &t.inputs {
			let (cp, re) = s.ok_or_else(|| internal("a signed fill's taker input is not signed"))?;
			signatures.push((Signature::from_slice(&cp).map_err(internal)?, Signature::from_slice(&re).map_err(internal)?));
		}
		let mut outputs = vec![];
		for (leaf, _) in &t.outputs {
			let row = self.store.leaf(leaf).await?.ok_or_else(|| internal("a fill's coin is gone"))?;
			outputs.push((LeafId(*leaf), CoinRecord::from_bytes(&row.record).map_err(internal)?));
		}
		Ok(Filled {
			transfer_id: *transfer, fill_signature: Signature::from_slice(&sig).map_err(internal)?, signatures, outputs,
			signer_head: t.signer_head,
		})
	}

	/// Completes every fill recorded and not signed whose request the server
	/// kept: one whose call ended before the signer's answer to the fill
	/// itself (the server stopped, or the signer went away after it signed
	/// the taker's pairs). Each is co-signed as [`Orders::fill`] co-signs a
	/// fill sent again, judged as it was when recorded; its coins are posted
	/// to their mailboxes, and the order rests at its remainder. The taker
	/// signed its pairs over exactly these outputs, so completing the fill
	/// takes nothing from anyone, and the order's coin is no longer held
	/// until its taker comes back. A fill the signer refuses (its record
	/// holds another spend of a coin) is dropped there, its coins live
	/// again; one that fails otherwise stays recorded, and is tried again
	/// at the next pass. Returns how many were completed.
	pub async fn finish_unsigned(&self) -> Result<usize, OrderError> {
		let mut done = 0;
		for (transfer, request) in self.store.unsigned_order_fills().await? {
			let Some(bytes) = request else {
				log::info!("fill {} is recorded and not signed, and was recorded with no request kept: it waits for its taker", hex(&transfer));
				continue;
			};
			let req = match FillRequest::from_bytes(&bytes) {
				Ok(r) if r.hash() == transfer => r,
				Ok(_) => {
					log::error!("fill {}: the request kept with it is not the fill's", hex(&transfer));
					continue;
				},
				Err(e) => {
					log::error!("fill {}: the request kept with it does not read: {}", hex(&transfer), e);
					continue;
				},
			};
			match self.fill(&req).await {
				Ok(_) => {
					done += 1;
					log::info!("fill {} of order {}, left unsigned, completed by the server", hex(&transfer), req.order);
				},
				Err(e) => log::warn!("fill {} of order {} stays unsigned for now: {}", hex(&transfer), req.order, e),
			}
		}
		Ok(done)
	}

	/// The least margin of a transaction of `vsize` vbytes in `asset`: four
	/// times the node's floor where it takes the asset for fees now, one atom
	/// where it does not.
	async fn least_margin(&self, asset: AssetId, vsize: usize) -> Result<u64, OrderError> {
		match fees::floor_per_kvb(&self.finality, asset).await.map_err(internal)? {
			Some(f) => Ok(margin_for(vsize, f, fees::MULTIPLE).max(1)),
			None => Ok(1),
		}
	}

	/// Co-signs a fill: see the [module documentation](self).
	pub async fn fill(&self, req: &FillRequest) -> Result<Filled, OrderError> {
		let n = req.inputs.len();
		if n == 0 || n > MAX_INPUTS {
			return Err(OrderError::Malformed(format!("{} taker coins; a fill takes 1 to {}", n, MAX_INPUTS)));
		}
		if req.outputs.is_empty() || req.outputs.len() > 2 {
			return Err(OrderError::Malformed(format!("{} taker leaves; a fill makes the taker's leaf and at most its change",
				req.outputs.len())));
		}
		let ids: HashSet<LeafId> = req.inputs.iter().map(|i| i.leaf_id).collect();
		if ids.len() != n || ids.contains(&req.coin) {
			return Err(OrderError::Malformed("a coin is given twice".into()));
		}
		if req.checkpoint_exit && !self.params.checkpoint_exit {
			return Err(OrderError::Cosign(CosignError::NotServed("this operator co-signs no checkpoint with its owner's exit \
				(info.checkpoint_exit is false): the taker signs the fill again without it".into())));
		}
		let transfer = req.hash();
		if let Some(f) = self.store.order_fill_by_transfer(&transfer).await? {
			if f.signature.is_some() {
				return self.answer(&transfer, &f).await;
			}
		}
		// A coin whose holder is frozen is refused before anything else.
		let given: Vec<LeafId> = req.inputs.iter().map(|i| i.leaf_id).collect();
		crate::supervision::gate(&self.store, &self.finality, &self.params, &given).await.map_err(CosignError::from)?;
		let order = self.store.resting_order(&req.order.0).await?.ok_or_else(|| OrderError::UnknownOrder(req.order.to_string()))?;
		let recorded = self.store.order_fill_by_transfer(&transfer).await?.is_some();
		// The maker reads the coin record of a fill only in a format its
		// wallet named: none of the newer one (`coin-2`) for an older build.
		let maker_reads_exit = order.record_formats.iter().any(|f| f == "coin-2");
		if !recorded && req.checkpoint_exit && !maker_reads_exit {
			return Err(OrderError::Cosign(CosignError::NotServed(format!("order {}'s maker reads no coin record of the format a \
				checkpoint with its owner's exit makes (coin-2): the taker signs the fill again without it", req.order))));
		}
		if !recorded && order.current_leaf != req.coin.0 {
			return Err(OrderError::Moved(format!("order {} rests at coin {} now, not {}: fill the coin it rests at",
				req.order, LeafId(order.current_leaf), req.coin)));
		}
		let now = self.now().await?;
		let p = &self.params;
		let s = p.operator;
		let policy = p.policy(now);
		let dates = BoardDates::WithinUnlessRecorded(WalletPolicy::EXIT_DEADLINE);

		// The order coin.
		if let Some(why) = crate::plans::blocks_transfer(&self.store, &req.coin.0).await? {
			return Err(OrderError::Cosign(CosignError::Planned(why)));
		}
		let oc = coins::check_plain(&self.store, &policy, &req.coin, &transfer, dates).await?;
		let op = oc.coin.leaf.order_policy().ok_or_else(|| OrderError::NotAnOrder(format!("coin {} is not a resting order's", req.coin)))?;
		let t = op.terms();
		let refund_time = op.landed.expiry;
		if !recorded && now.to_consensus_u32().saturating_add(p.order_margin_seconds) >= refund_time {
			return Err(OrderError::Terms(format!("order {} can be refunded from median time {} once it lands, within the operator's \
				order margin of {} s: the operator co-signs no fill of it from now", req.order, refund_time, p.order_margin_seconds)));
		}
		let plan = op.plan(oc.coin.value, req.filled).map_err(|e| OrderError::Terms(format!("order {}: {}", req.order, e)))?;
		let price = plan.credit.value;

		// The taker's leaves: what it fills, in the asset the order sells,
		// then its change, in the asset it pays.
		let mut outputs = vec![plan.credit.clone()];
		if let Some(r) = &plan.rest {
			outputs.push(r.clone());
		}
		let mut keys = HashSet::new();
		for (j, o) in req.outputs.iter().enumerate() {
			let want = if j == 0 { t.asset_a } else { t.asset_b };
			if o.asset != want || (j == 0 && o.value != req.filled) {
				return Err(OrderError::Terms(format!("the taker's leaf {} holds {} of {}; a fill's first taker leaf holds what it fills \
					({} of {}), and the second the change in {}", j, o.value, o.asset, req.filled, t.asset_a, t.asset_b)));
			}
			if o.leaf.htlc.is_some() {
				return Err(OrderError::Malformed("a taker's leaf from a fill is vtxo-1".into()));
			}
			if let Some(until) = o.until {
				if !recorded && now.to_consensus_u32() >= until {
					return Err(OrderError::Cosign(CosignError::RequestLapsed { output: j, until, now: now.to_consensus_u32() }));
				}
			}
			if !p.exit_delay_ok(o.leaf.exit_delay) {
				return Err(OrderError::Cosign(CosignError::OutOfBounds(format!("an exit delay of {} units; the operator takes {} to {}",
					o.leaf.exit_delay.units(), p.min_exit_delay.units(), p.max_exit_delay.units()))));
			}
			p.check_value(o.asset, o.value).map_err(|e| OrderError::Cosign(CosignError::OutOfBounds(e)))?;
			if o.leaf.owner == s {
				return Err(OrderError::Cosign(CosignError::OperatorKey));
			}
			if !keys.insert(o.leaf.owner) {
				return Err(OrderError::Cosign(CosignError::KeyReused));
			}
			outputs.push(ExplicitOutput::new(o.asset, o.value, o.leaf.policy(s, p.chain).script_pubkey()));
		}
		let m = outputs.len();
		if !(2..=arca_covenant::order::MAX_FILL_OUTPUTS as usize).contains(&m) {
			return Err(OrderError::Malformed(format!("a fill of {} outputs; it commits to 2 to 4", m)));
		}
		let salts: Vec<[u8; 32]> = req.outputs.iter().map(|o| o.leaf.salt()).collect();
		if !recorded {
			if let Some(known) = self.store.known_salts(&salts).await?.first() {
				return Err(OrderError::Cosign(CosignError::SaltReused(hex(known))));
			}
		}

		// The taker's coins, each checked as a transfer's input, of the asset
		// the order is paid in, expiring no earlier than the order coin.
		let mut checked: Vec<Checked> = Vec::with_capacity(n);
		for i in &req.inputs {
			if let Some(why) = crate::plans::blocks_transfer(&self.store, &i.leaf_id.0).await? {
				return Err(OrderError::Cosign(CosignError::Planned(why)));
			}
			let c = coins::check_plain(&self.store, &policy, &i.leaf_id, &transfer, dates).await?;
			if c.coin.asset != t.asset_b {
				return Err(OrderError::Terms(format!("coin {} is of asset {}; a fill of this order is paid in {}", i.leaf_id, c.coin.asset,
					t.asset_b)));
			}
			if c.expiry().to_consensus_u32() < oc.expiry().to_consensus_u32() {
				return Err(OrderError::Terms(format!("coin {} expires at median time {}, before the order's coin ({}): a fill is paid with \
					coins that expire no earlier than the order, so every coin it makes ages with the order; refresh it first", i.leaf_id,
					c.expiry().to_consensus_u32(), oc.expiry().to_consensus_u32())));
			}
			if !recorded && !maker_reads_exit && c.coin.has_checkpoint_exit() {
				return Err(OrderError::Cosign(CosignError::NotServed(format!("coin {}'s past holds a checkpoint with its owner's exit, and \
					order {}'s maker reads no coin record of that format (coin-2): the fill pays from other coins", i.leaf_id, req.order))));
			}
			checked.push(c);
		}
		let hops = 1 + checked.iter().map(|c| c.coin.hops).chain(std::iter::once(oc.coin.hops)).max().expect("the order");
		if hops > p.depth_limit {
			return Err(OrderError::Cosign(CosignError::DepthLimit { hops, limit: p.depth_limit }));
		}
		// What rests after a part fill is cancelled by one reassignment more:
		// a part fill that left it at the limit would leave an order nobody
		// could fill, cancel or refresh but its maker in a round. So it is
		// refused, and only the whole of what rests is taken.
		if plan.rest.is_some() && hops >= p.depth_limit {
			let why = if oc.coin.hops + 1 >= p.depth_limit {
				format!("order {} rests at coin {}, {} reassignments from a round", req.order, req.coin, oc.coin.hops)
			} else {
				format!("the coins it pays with bring it to {} reassignments from a round (pay with coins fewer than {} deep)", hops,
					p.depth_limit - 1)
			};
			return Err(OrderError::Terms(format!("{}: a fill of part of it would leave the rest {} reassignments deep, the operator's \
				depth limit, where its maker could no longer cancel it; the operator co-signs only a fill of the whole remainder, {} atoms",
				why, hops, oc.coin.value)));
		}

		// The values: the checkpoints keep at least what the outputs take in
		// the asset paid, and what is left is the fill's margin.
		let kept: u64 = req.inputs.iter().map(|i| i.checkpoint_value).sum();
		for (i, c) in req.inputs.iter().zip(&checked) {
			if i.checkpoint_value == 0 || i.checkpoint_value > c.coin.value {
				return Err(OrderError::Cosign(CosignError::Value(format!("a checkpoint keeps {} of a coin of {}", i.checkpoint_value,
					c.coin.value))));
			}
		}
		let paid: u64 = outputs.iter().filter(|o| o.asset == t.asset_b).map(|o| o.value).sum();
		if paid > kept {
			return Err(OrderError::Cosign(CosignError::Value(format!("the fill pays {} of asset {}; the checkpoints keep {}", paid,
				t.asset_b, kept))));
		}
		let dummy = Signature::from_slice(&[1; 64]).expect("64 bytes");
		let pair = Pair { operator: dummy, owner: dummy };
		let sized: Vec<ValidInput> = checked.iter().zip(&req.inputs).map(|(c, i)| ValidInput { lock: None,
			coin: c.coin.clone(), checkpoint: c.coin.checkpoint_of(req.checkpoint_exit && c.coin.exit_allowed(), i.checkpoint_value),
			checkpoint_value: i.checkpoint_value, checkpoint_pair: pair,
			reassignment_pair: pair,
		}).collect();
		if !recorded {
			let at = elements::OutPoint::default();
			let u = arca_covenant::transfer::fill_tx(&oc.coin, &dummy, plan.rest.is_some(), &sized, &outputs, at, &vec![at; n],
				&arca_covenant::spend::FeeSource::Reserve).map_err(|e| OrderError::Cosign(CosignError::Margin(e.to_string())))?;
			let least = self.least_margin(t.asset_b, u.tx.vsize()).await?;
			let margin = kept - paid;
			if margin < least || margin > least.saturating_mul(p.max_margin_multiple) {
				return Err(OrderError::Cosign(CosignError::Margin(format!("the fill leaves a margin of {} of asset {}; it pays its fee \
					from {} to {}", margin, t.asset_b, least, least.saturating_mul(p.max_margin_multiple)))));
			}
			for (k, v) in sized.iter().enumerate() {
				let u = v.checkpoint_tx(at, &arca_covenant::spend::FeeSource::Reserve)
					.map_err(|e| OrderError::Cosign(CosignError::Margin(e.to_string())))?;
				let least = self.least_margin(v.coin.asset, u.tx.vsize()).await?;
				let margin = v.coin.value - v.checkpoint_value;
				if margin < least || margin > least.saturating_mul(p.max_margin_multiple) {
					return Err(OrderError::Cosign(CosignError::Margin(format!("taker coin {}'s checkpoint leaves a margin of {}; it pays \
						its fee from {} to {}", k, margin, least, least.saturating_mul(p.max_margin_multiple)))));
				}
			}
		}

		// The taker's signatures.
		let tplan = TransferPlan { locks: vec![], checkpoint_exit: req.checkpoint_exit,
			inputs: checked.iter().zip(&req.inputs).map(|(c, i)| (c.coin.clone(), i.checkpoint_value)).collect(),
			outputs: outputs.clone(),
		};
		// The fill spends the order's coin at input 0 and the checkpoints
		// after it: a vtxo-2 checkpoint's pair names them all, its own index
		// one past its place among the checkpoints (`fill_tx`).
		let mut named = vec![oc.coin.output().txout()];
		named.extend((0..n).map(|j| tplan.checkpoint_output(j).txout()));
		let mut messages = Vec::with_capacity(n);
		for (k, (c, i)) in checked.iter().zip(&req.inputs).enumerate() {
			let cp = tplan.checkpoint_message(k).map_err(internal)?.digest;
			let re = tplan.checkpoint(k).message_in(k as u32 + 1, &named, &outputs).map_err(internal)?.digest;
			if !verify_digest(&i.checkpoint_sig, &cp, &c.coin.leaf.owner) {
				return Err(OrderError::Cosign(CosignError::BadSignature { input: k, which: "checkpoint" }));
			}
			if !verify_digest(&i.reassignment_sig, &re, &c.coin.leaf.owner) {
				return Err(OrderError::Cosign(CosignError::BadSignature { input: k, which: "reassignment" }));
			}
			messages.push((cp, re));
		}
		// Each taker coin's delegation, against the fill's outputs as the
		// server builds them; one for a coin that rests on no lowest node with
		// RECLAIM-D is of no use and is not kept, nor one by an order resting
		// again, whose key delegated at its fill ([`ValidCoin::is_rest`]).
		let takers: Vec<NewLeaf> = req.outputs.iter().map(|o| o.leaf).collect();
		let mut delegations = vec![];
		for (k, (c, i)) in checked.iter().zip(&req.inputs).enumerate() {
			let Some(d) = &i.delegation_sig else { continue };
			if Delegation::for_fill(&c.coin.leaf, &op, &outputs, &takers).and_then(|x| x.verify(d)).is_err() {
				return Err(OrderError::Cosign(CosignError::BadSignature { input: k, which: "delegation" }));
			}
			if !c.coin.release_nodes().is_empty() && !c.coin.is_rest() {
				delegations.push((c.coin.id, *d));
			}
		}
		let txouts: Vec<_> = outputs.iter().map(|o| o.txout()).collect();
		let fill_digest = op.fill_digest(oc.coin.value, &txouts).map_err(internal)?;

		// The new coins' ids.
		let parts: Vec<(LeafId, [u8; 32])> = checked.iter().enumerate().map(|(k, c)| (c.coin.id, tplan.checkpoint(k).taproot().program())).collect();
		let hash = fill_hash((oc.coin.id, oc.coin.leaf.program()), &parts, &outputs);
		let credit_leaf = op.credit_leaf().expect("the plan holds a credit key");
		let rest_leaf = op.next().leaf();
		let mut leaves = vec![credit_leaf];
		if plan.rest.is_some() {
			leaves.push(rest_leaf);
		}
		leaves.extend(req.outputs.iter().map(|o| o.leaf.policy(s, p.chain)));
		let new_ids: Vec<LeafId> = leaves.iter().enumerate().map(|(j, l)| LeafId::compute(&hash, &[j as u8], &l.program())).collect();
		// The fill's place along the order's lineage: its own row's when it is
		// recorded already, the next otherwise.
		// `seq` counts every fill of the order; its current lineage (since
		// the latest refresh) began after `fills_before` of them, and its
		// coin's credit keys are counted from there.
		let known = self.store.order_fill_by_transfer(&transfer).await?;
		if let Some(f) = &known {
			if f.signature.is_some() {
				return self.answer(&transfer, f).await;
			}
		}
		let seq = match &known {
			Some(f) => f.seq,
			None => self.store.order_fills(&order.order_id).await?.len() as u32,
		};
		let k = seq.checked_sub(order.fills_before).ok_or_else(|| internal("a fill counted before the order's current lineage"))?;
		if k >= 4 {
			return Err(OrderError::Terms(format!("order {} has filled {} times since a round last made its coin; an order fills at most \
				four times between refreshes: it rests until its maker refreshes or cancels it", req.order, k)));
		}
		let maker_nonce = match CoinRecord::from_bytes(&order.record).map_err(internal)? {
			CoinRecord::Leaf { record, .. } => record.owner_nonce,
			_ => return Err(internal("a resting order's lineage record is not a round's leaf")),
		};

		// Bound each completable RECLAIM-D lowest node's consent tree to
		// RECLAIM_STEPS (32), counting both the order coin (whose maker
		// delegates asynchronously via `Orders::delegate`) and any delegating
		// taker inputs.
		let taker_delegating_coins: Vec<&ValidCoin> = checked.iter().zip(&req.inputs)
			.filter(|(c, i)| i.delegation_sig.is_some() && !c.coin.is_rest() && !c.coin.release_nodes().is_empty())
			.map(|(c, _)| &c.coin)
			.collect();
		let mut step_coins: Vec<&ValidCoin> = vec![];
		if !oc.coin.is_rest() && !oc.coin.release_nodes().is_empty() {
			step_coins.push(&oc.coin);
		}
		step_coins.extend(taker_delegating_coins.iter().copied());
		let lock_coins: Vec<&ValidCoin> = std::iter::once(&oc.coin)
			.chain(checked.iter().map(|c| &c.coin))
			.filter(|c| !c.is_rest() && !c.release_nodes().is_empty())
			.collect();
		let del_rows: Vec<([u8; 32], [u8; 64])> = delegations.iter().map(|(id, d)| (id.0, cosign::sig_bytes(d))).collect();
		let step_cost = 1 + outputs.len();

		// A new fill is first asked of the signer, with nothing recorded or
		// signed: whether it would sign each of its messages. One it refuses
		// for what it asks is refused here and recorded nowhere.
		if known.is_none() && !step_coins.is_empty() {
			if let Some(v) = self.store.check_reclaim_steps(&step_coins, step_cost).await? {
				return Err(OrderError::Cosign(CosignError::ReclaimSteps { node: v.node, steps: v.steps, limit: v.limit }));
			}
		}
		let mut asked_first = false;
		if known.is_none() {
			match self.check_fill(&checked, req, &tplan, &oc, &op, plan.rest.is_some(), &outputs).await {
				Ok(()) => asked_first = true,
				Err(e) if matches!(e, SignerError::Declined(_) | SignerError::Frozen(_)) => {
					log::warn!("a fill of order coin {} refused before it was recorded: the signer refuses it for good: {}", req.coin, e);
					return Err(OrderError::Cosign(CosignError::Signer(e)));
				},
				// Anything else is met again below, the fill recorded.
				Err(_) => {},
			}
		}
		match known {
			Some(f) if f.signature.is_some() => return self.answer(&transfer, &f).await,
			Some(_) => {
				// New taker delegations supplied on replay are step-checked
				// under the node locks before insertion; already-stored ones
				// are no-ops.
				if !del_rows.is_empty() {
					let nodes = crate::delegations::delegated_node_hashes(&taker_delegating_coins);
					let _step_guards = self.store.node_step_locks().lock_all(&nodes).await;
					self.store.record_replay_delegations(&transfer, &nodes, &taker_delegating_coins, &del_rows, &[], true).await?;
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
					leaf_id: i.leaf_id.0, checkpoint_value: i.checkpoint_value, checkpoint_owner_sig: cosign::sig_bytes(&i.checkpoint_sig),
					reassignment_owner_sig: cosign::sig_bytes(&i.reassignment_sig), checkpoint_script: tplan.checkpoint(k).script_pubkey().to_bytes(),
				}).collect();
				let until = std::iter::once(&oc).chain(&checked).filter_map(|c| cosign::first_expiry(&c.record)).min();
				let mut outs = Vec::with_capacity(m);
				for (j, (out, id)) in outputs.iter().zip(&new_ids).enumerate() {
					let (owner, nonce, mailbox, salt, rest) = match j {
						0 => (credit_leaf.owner, order.credit_nonces[k as usize], order.mailbox_key, credit_leaf.salt, true),
						1 if plan.rest.is_some() => (op.owner, maker_nonce, order.mailbox_key, rest_leaf.salt, true),
						_ => {
							let o = &req.outputs[j + req.outputs.len() - m];
							(o.leaf.owner, o.leaf.owner_nonce, o.mailbox.unwrap_or(o.leaf.owner).serialize(), o.leaf.salt(), false)
						},
					};
					outs.push(NewTransferOutput {
						coin: NewCoin {
							leaf_id: id.0, kind: LeafKind::Transfer, asset: out.asset.into_inner().to_byte_array(), value: out.value,
							owner_key: owner.serialize(), script_pubkey: out.script_pubkey.to_bytes(), hops: hops as u16, record: vec![],
							state: LeafState::Pending, salt, promised_to: None, operator_nonce: None,
							scripts: vec![NewScript { script_pubkey: out.script_pubkey.to_bytes(), kind: ScriptKind::Leaf }],
							maker_coin: rest,
						},
						mailbox_key: mailbox,
						notice: serde_json::to_vec(&crate::api::MailboxNotice {
							transfer_id: hex(&transfer), leaf_id: id.to_string(), asset: Some(out.asset.to_string()),
							value: Some(out.value.to_string()), owner: Some(hex(&owner.serialize())), owner_nonce: Some(hex(&nonce)), until,
							reason: None,
						}).expect("a notice"),
					});
				}
				let spent: Vec<(LeafId, u64)> = tplan.inputs.iter().map(|(c, v)| (c.id, *v)).collect();
				let reassignment = NewReassignment {
					first_output: arca_covenant::script::sha256(&outputs[0].record()),
					inputs: cosign::encode_inputs(&spent),
					outputs: cosign::encode_outputs(&outputs),
				};
				let admit = |seen: &[(Vec<u8>, Vec<u8>)]| -> Result<(), String> {
					let mut known = SeenReassignments::new();
					for (i, o) in seen {
						known.admit(&cosign::decode_inputs(i)?, &cosign::decode_outputs(o)?).map_err(|e| e.to_string())?;
					}
					tplan.admit(&mut known).map_err(|e| e.to_string())
				};
				let mut signer_messages = vec![SignerMessage { owner: op.owner.serialize(), salt: op.salt, digest: fill_digest, forfeit: false }];
				for (k, c) in checked.iter().enumerate() {
					let cp = tplan.checkpoint(k);
					signer_messages.push(SignerMessage { owner: c.coin.leaf.owner.serialize(), salt: c.coin.leaf.salt, digest: messages[k].0,
						forfeit: false });
					signer_messages.push(SignerMessage { owner: cp.owner.serialize(), salt: cp.salt, digest: messages[k].1, forfeit: false });
				}
				let new_fill = NewOrderFill {
					order_id: order.order_id, order_leaf: req.coin.0, seq, filled: req.filled, credited: price, partial: plan.rest.is_some(),
					m: m as u8, request: req.to_bytes(),
				};
				let step_check = crate::store::ReclaimStepCheck {
					lock_nodes: &lock_nodes,
					check: Some((step_coins.as_slice(), step_cost)),
				};
				self.store.record_order_fill(&transfer, &reassignment, admit, &ins, &outs, &signer_messages, &new_fill, &del_rows, &step_check).await
					.map_err(|e| match e {
						StoreError::LeafSpent(id) => OrderError::Cosign(CosignError::DoubleSpend(id.parse().unwrap_or(req.coin))),
						other => other.into(),
					})?;
			},
		}

		// Nothing is signed while the signer holds anything else under the
		// order coin's salt or a taker coin's. What it holds of this fill,
		// signed when it was asked before, is part of it signed already.
		let mut signed_part = false;
		for e in self.signer.under(&op.salt).await? {
			signed_part = true;
			if e.digest != fill_digest {
				if let Err(d) = self.store.drop_order_fill(&transfer, "the signer holds another spend of the order's coin").await {
					log::error!("the fill {} of order coin {} could not be dropped: {}", hex(&transfer), req.coin, d);
				}
				return Err(OrderError::Cosign(CosignError::Signer(SignerError::AlreadySigned(format!("{}: the order's coin {} has \
					another spend co-signed (entry {}): a fill, a cancel or a forfeit; the signer co-signs one", crate::signer::ALREADY_SIGNED,
					req.coin, e.n)))));
			}
		}
		for (k, c) in checked.iter().enumerate() {
			for e in self.signer.under(&c.coin.leaf.salt).await? {
				if !(e.kind == crate::signer::Signed::Spend && e.digest == messages[k].0) {
					if let Err(d) = self.store.drop_order_fill(&transfer, "the signer holds another spend of a taker's coin").await {
						log::error!("the fill {} of order coin {} could not be dropped: {}", hex(&transfer), req.coin, d);
					}
					return Err(OrderError::Cosign(cosign::lost_spend(SignerError::AlreadySigned(format!("{}: coin {} has another spend \
						co-signed (entry {})", crate::signer::ALREADY_SIGNED, c.coin.id, e.n)), &c.coin.id)));
				}
				signed_part = true;
			}
		}

		// Nor while the signer would refuse any message of the fill (asked
		// again for a fill recorded earlier, unless this request asked it
		// already). A refusal it would repeat however often it is asked is
		// final: with nothing of the fill signed, its record is dropped and
		// the taker's coins given back. Any other error leaves it recorded,
		// for the same request to complete.
		let asked = if asked_first { Ok(()) } else { self.check_fill(&checked, req, &tplan, &oc, &op, plan.rest.is_some(), &outputs).await };
		if let Err(e) = asked {
			if e.is_final() && !signed_part {
				match self.store.drop_order_fill(&transfer, &format!("the signer refuses it: {}", e)).await {
					Ok(()) => log::warn!("the fill {} of order coin {} refused for good before anything of it was signed: {}; its record is \
						dropped and the taker's coins given back", hex(&transfer), req.coin, e),
					Err(d) => log::error!("the fill {} of order coin {} refused for good ({}), and its record could not be dropped: {}",
						hex(&transfer), req.coin, e, d),
				}
			} else if e.is_final() {
				log::error!("the fill {} of order coin {}: the signer refuses it for good ({}), and holds part of it already: it stays \
					recorded", hex(&transfer), req.coin, e);
				return Err(OrderError::Cosign(CosignError::Signer(SignerError::Failed(format!("{} (part of the fill is signed already: \
					it stays recorded)", e)))));
			}
			return Err(OrderError::Cosign(CosignError::Signer(e)));
		}

		// S signs: the taker's two pairs, then the fill.
		let mut head: Option<crate::store::RecordHeadRow> = None;
		let mut latest = |h: Option<crate::signer::SignedHead>| {
			if let Some(h) = h {
				if let Some(sg) = h.signature {
					if head.is_none_or(|x| x.0 < h.entry) {
						head = Some((h.entry, h.hash, cosign::sig_bytes(&sg)));
					}
				}
			}
		};
		let mut sigs = Vec::with_capacity(n);
		for (k, (c, i)) in checked.iter().zip(&req.inputs).enumerate() {
			let cp_out = tplan.checkpoint_output(k);
			let (cp, h) = self.signer.rebind_recorded(&c.coin.leaf.owner, &i.checkpoint_sig, &c.coin.leaf.salt, crate::signer::After::of(&c.coin.leaf),
				c.coin.asset, c.coin.value,
				std::slice::from_ref(&cp_out), cosign::alone(&c.coin)).await.map_err(|e| OrderError::Cosign(cosign::lost_spend(e, &c.coin.id)))?;
			latest(h);
			let checkpoint = tplan.checkpoint(k);
			let named = fill_named(&oc, &tplan, k, n);
			let (re, h) = self.signer.rebind_recorded(&checkpoint.owner, &i.reassignment_sig, &checkpoint.salt, crate::signer::After::NONE, c.coin.asset,
				i.checkpoint_value, &outputs, named).await.map_err(|e| OrderError::Cosign(cosign::lost_spend(e, &c.coin.id)))?;
			latest(h);
			if !verify_digest(&cp, &messages[k].0, &s) || !verify_digest(&re, &messages[k].1, &s) {
				return Err(internal("the signer signed another message than the server built"));
			}
			sigs.push((cp, re));
		}
		let (fill_sig, h) = self.signer.order_fill(&op, oc.coin.value, plan.rest.is_some(), &outputs).await
			.map_err(|e| OrderError::Cosign(cosign::lost_spend(e, &oc.coin.id)))?;
		latest(h);
		if !verify_digest(&fill_sig, &fill_digest, &s) {
			return Err(internal("the signer signed another fill than the server built"));
		}

		// Each new coin's record, checked as its holder will check it.
		let fill = OrderFill {
			order: oc.record.clone(),
			signature: fill_sig,
			partial: plan.rest.is_some(),
			inputs: checked.iter().zip(&req.inputs).zip(&sigs).enumerate().map(|(k, ((c, i), (cp, re)))| TransferInput { lock: None, exit: tplan.exit(k),
				coin: c.record.clone(), checkpoint_value: i.checkpoint_value,
				checkpoint: Pair { operator: *cp, owner: i.checkpoint_sig },
				reassignment: Pair { operator: *re, owner: i.reassignment_sig },
			}).collect(),
			outputs: outputs.clone(),
		};
		// The order coin's record as the maker published it carries its
		// preimage and authorisations (the first coin of its lineage, a
		// round's); a remainder's record is the server's own.
		let fill = match self.store.resting_order(&order.order_id).await? {
			Some(o) if o.record_leaf() == Some(req.coin.0) => OrderFill { order: CoinRecord::from_bytes(&o.record).map_err(internal)?, ..fill },
			_ => fill,
		};
		let mut bases: Vec<Transaction> = std::iter::once(&oc).chain(&checked).flat_map(|c| c.bases.clone()).collect();
		bases.sort_by_key(|t| t.txid());
		bases.dedup_by_key(|t| t.txid());
		let vpolicy = WalletPolicy { horizon: 0, ..policy };
		let mut records = Vec::with_capacity(m);
		for (j, id) in new_ids.iter().enumerate() {
			let (leaf, owner, nonce) = match j {
				0 => (FillLeaf::Credit { owner_nonce: order.credit_nonces[k as usize] }, credit_leaf.owner,
					order.credit_nonces[k as usize]),
				1 if plan.rest.is_some() => (FillLeaf::Rest { owner_nonce: maker_nonce }, op.owner, maker_nonce),
				_ => {
					let o = &req.outputs[j + req.outputs.len() - m];
					(FillLeaf::New(o.leaf), o.leaf.owner, o.leaf.owner_nonce)
				},
			};
			let record = CoinRecord::Fill(Box::new(FillCoin { fill: fill.clone(), index: j as u8, leaf }));
			let valid = record.validate(&bases, &vpolicy, &owner, &nonce)
				.map_err(|error| OrderError::Cosign(CosignError::InvalidCoin { leaf: *id, error }))?;
			if valid.id != *id {
				return Err(internal("a fill's coin's record gives another id"));
			}
			records.push((id.0, record.to_bytes().map_err(internal)?));
		}
		let sig_list: Vec<([u8; 64], [u8; 64])> = sigs.iter().map(|(a, b)| (cosign::sig_bytes(a), cosign::sig_bytes(b))).collect();
		self.store.complete_transfer(&transfer, &sig_list, &records, head).await?;
		let staker_fee = crate::staker_fee::accrual_for_order_fill(
			&self.params.assets,
			t.asset_b,
			price,
			self.params.staker_fee_bps,
		);
		self.store.sign_order_fill_with_staker_fee(&transfer, &cosign::sig_bytes(&fill_sig), plan.rest.as_ref().map(|_| new_ids[1].0), staker_fee).await?;
		log::info!("co-signed fill {} of order {}: {} of {} for {} of {}{}", hex(&transfer), req.order, req.filled, t.asset_a, price,
			t.asset_b, if plan.rest.is_some() { format!(", {} resting at {}", plan.remainder, new_ids[1]) } else { String::new() });
		let row = self.store.order_fill_by_transfer(&transfer).await?.ok_or_else(|| internal("a fill just signed is gone"))?;
		self.answer(&transfer, &row).await
	}
}

/// What a maker's wallet signs its order coin's delegation into a fill
/// over: the order coin the fill spent, and the taker's leaves, in output
/// order after the maker's.
#[derive(Debug, Clone)]
pub struct DelegationTerms {
	pub transfer_id: [u8; 32],
	pub order_coin: LeafId,
	pub takers: Vec<NewLeaf>,
	/// Whether the order coin's delegation into the fill is recorded.
	pub delegated: bool,
}

impl Orders {
	/// The fill `transfer`, signed, with its order coin, the outputs it
	/// commits to and the taker's leaves from the request kept with it.
	async fn signed_fill(&self, transfer: &[u8; 32]) -> Result<(OrderFillRow, Vec<ExplicitOutput>, Vec<NewLeaf>), OrderError> {
		let f = self.store.order_fill_by_transfer(transfer).await?
			.ok_or_else(|| OrderError::UnknownFill(hex(transfer)))?;
		if f.signature.is_none() {
			return Err(OrderError::Terms(format!("fill {} is not signed: its order coin delegates once it is", hex(transfer))));
		}
		let (request, outputs) = self.store.order_fill_terms(transfer).await?
			.ok_or_else(|| internal("a signed fill without its reassignment"))?;
		let request = request.ok_or_else(|| OrderError::Terms(format!("fill {} was recorded with no request kept: its taker's \
			leaves are not known, and its order coin cannot delegate into it", hex(transfer))))?;
		let req = FillRequest::from_bytes(&request).map_err(internal)?;
		let outputs = cosign::decode_outputs(&outputs).map_err(internal)?;
		Ok((f, outputs, req.outputs.iter().map(|o| o.leaf).collect()))
	}

	/// What the maker of the order a fill spent signs its delegation over
	/// ([`Delegation::for_filled_order`]). Anyone may read it: the taker's
	/// leaves name keys and nonces, no secret.
	pub async fn delegation_terms(&self, transfer: &[u8; 32]) -> Result<DelegationTerms, OrderError> {
		let (f, _, takers) = self.signed_fill(transfer).await?;
		let delegated = self.store.delegation(&f.order_leaf).await?.is_some_and(|d| d.transfer_id == *transfer);
		Ok(DelegationTerms { transfer_id: *transfer, order_coin: LeafId(f.order_leaf), takers, delegated })
	}

	/// Takes the order coin's delegation into the fill `transfer`, signed by
	/// the order's leaf key over the owner keys of the fill's outputs in
	/// order: the maker's credit, the order resting again for a partial
	/// fill, then the taker's leaves ([`Delegation::for_fill`]). Kept only
	/// when the order coin rests on a lowest node with RECLAIM-D and is the
	/// order's first coin: an order resting again carries the same key, which
	/// delegated at the earlier fill ([`ValidCoin::is_rest`]). Returns
	/// whether it is kept.
	pub async fn delegate(&self, transfer: &[u8; 32], sig: &Signature) -> Result<bool, OrderError> {
		let (f, outputs, takers) = self.signed_fill(transfer).await?;
		let id = LeafId(f.order_leaf);
		let row = self.store.leaf(&id.0).await?.ok_or_else(|| internal("a fill's order coin is gone"))?;
		let record = CoinRecord::from_bytes(&row.record).map_err(internal)?;
		let op = record.order_policy().ok_or_else(|| internal("a fill's order coin is not an order"))?;
		if Delegation::for_fill(&op.leaf(), &op, &outputs, &takers).and_then(|d| d.verify(sig)).is_err() {
			return Err(OrderError::Cosign(CosignError::BadSignature { input: 0, which: "delegation" }));
		}
		let now = self.now().await?;
		let policy = WalletPolicy { horizon: 0, ..self.params.taken_policy(now) };
		let coin = coins::resolve(&self.store, &policy, &id).await?;
		if coin.coin.release_nodes().is_empty() || coin.coin.is_rest() {
			return Ok(false);
		}
		self.store.insert_delegation(&id.0, transfer, &cosign::sig_bytes(sig)).await?;
		log::info!("order coin {} delegated its release into fill {}", id, hex(transfer));
		Ok(true)
	}
}

/// The coin of a fill's taker, as its owner rebuilds its record from the
/// answer: the fill, the coin's index and its leaf.
pub fn coin_of(fill: &OrderFill, index: u8, leaf: FillLeaf) -> CoinRecord {
	CoinRecord::Fill(Box::new(FillCoin { fill: fill.clone(), index, leaf }))
}

/// Whether `coin` is a coin of a resting order (an `order-2` leaf).
pub fn is_order(coin: &ValidCoin) -> bool {
	coin.leaf.order.is_some()
}

/// Bound on fill-remainder lineage hops walked when finding an order's
/// lineage root.
const MAX_FILL_LINEAGE: usize = 64;

/// The root order coin (the round's leaf that started this order's current
/// lineage) that `record` descends from along fill remainders, if `record` is
/// a fill coin (`CoinRecord::Fill`).
fn fill_order_root(record: &CoinRecord) -> Option<LeafId> {
	let mut cur = record;
	let mut depth = 0usize;
	while let CoinRecord::Fill(f) = cur {
		depth += 1;
		if depth > MAX_FILL_LINEAGE {
			return None;
		}
		cur = &f.fill.order;
	}
	if depth == 0 {
		return None;
	}
	match cur {
		CoinRecord::Leaf { record, .. } => record.leaf_id().ok(),
		CoinRecord::Accumulator { record, .. } => record.leaf_id().ok(),
		CoinRecord::Board(b) => Some(b.leaf_id()),
		CoinRecord::Transfer(_) | CoinRecord::Fill(_) => None,
	}
}

/// What [`resolve_lost_exit`] reads about a coin: its leaf state, what spent
/// it, and the lineage root coin it descends from when it is a fill remainder.
#[derive(Debug, Clone, Copy)]
struct LeafInfo {
	state: LeafState,
	spent_by: Option<[u8; 32]>,
	fill_root: Option<[u8; 32]>,
}

impl LeafInfo {
	fn from_row(row: &crate::store::LeafRow) -> Self {
		let spent_by = row.spent_by.as_ref().and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok());
		let fill_root = CoinRecord::from_bytes(&row.record).ok().and_then(|r| fill_order_root(&r)).map(|l| l.0);
		Self { state: row.state, spent_by, fill_root }
	}
}

trait LostLookup {
	async fn leaf_info(&self, leaf: &[u8; 32]) -> Result<Option<LeafInfo>, OrderError>;
	async fn round_lost(&self, leaf: &[u8; 32]) -> Result<bool, OrderError>;
	async fn refresh_into(&self, leaf: &[u8; 32]) -> Result<Option<[u8; 32]>, OrderError>;
	async fn participation_gone(&self, pid: &[u8; 32]) -> Result<bool, OrderError>;
}

impl LostLookup for Store {
	async fn leaf_info(&self, leaf: &[u8; 32]) -> Result<Option<LeafInfo>, OrderError> {
		Ok(self.leaf(leaf).await?.as_ref().map(LeafInfo::from_row))
	}

	async fn round_lost(&self, leaf: &[u8; 32]) -> Result<bool, OrderError> {
		let Some(bl) = self.batch_leaf(leaf).await? else { return Ok(false) };
		Ok(self.round(bl.round_id).await?.is_some_and(|r| r.state == crate::store::RoundState::Lost))
	}

	async fn refresh_into(&self, leaf: &[u8; 32]) -> Result<Option<[u8; 32]>, OrderError> {
		Ok(Store::refresh_into(self, leaf).await?)
	}

	async fn participation_gone(&self, pid: &[u8; 32]) -> Result<bool, OrderError> {
		Ok(self.participation(pid).await?
			.is_some_and(|p| matches!(p.state, crate::store::ParticipationState::Void | crate::store::ParticipationState::Expired)))
	}
}

/// Whether `leaf`'s lineage root is lost: either its leaf row is lost (or
/// expired when `include_expired` is set) or its batch round is lost (the
/// latter holds even when the refreshed root coin was already `Spent` by a
/// fill or cancel before the round left the chain).
async fn root_is_lost<L: LostLookup>(lookup: &L, leaf: &[u8; 32], info: &LeafInfo, include_expired: bool)
	-> Result<(bool, [u8; 32]), OrderError>
{
	let root = info.fill_root.unwrap_or(*leaf);
	let state_lost = |s: LeafState| s == LeafState::Lost || (include_expired && s == LeafState::Expired);
	let lost = if root == *leaf {
		state_lost(info.state) || lookup.round_lost(&root).await?
	} else {
		let root_state_lost = lookup.leaf_info(&root).await?.is_some_and(|r| state_lost(r.state));
		root_state_lost || lookup.round_lost(&root).await?
	};
	Ok((lost, root))
}

/// Walks from `leaf` back to the surviving coin whose exit brings the order's
/// value home whole when a refresh round left the chain for good.
async fn resolve_lost_exit<L: LostLookup>(lookup: &L, leaf: &[u8; 32], info: LeafInfo) -> Result<Option<[u8; 32]>, OrderError> {
	if info.state == LeafState::Pending {
		return Ok(None);
	}
	let mut seen = HashSet::new();
	let gone_spend = info.state == LeafState::Spent && match info.spent_by {
		Some(by) => lookup.participation_gone(&by).await?,
		None => false,
	};
	let mut exit = if gone_spend {
		*leaf
	} else {
		let (lost, root) = root_is_lost(lookup, leaf, &info, true).await?;
		if !lost {
			return Ok(None);
		}
		seen.insert(*leaf);
		seen.insert(root);
		let Some(from) = lookup.refresh_into(&root).await? else { return Ok(None) };
		from
	};
	loop {
		if !seen.insert(exit) {
			return Ok(None);
		}
		let Some(exit_info) = lookup.leaf_info(&exit).await? else { break };
		// An expired batch coin whose own round was final must not walk back
		// to an even earlier coin whose forfeit was spent in a final round.
		let (lost, exit_root) = root_is_lost(lookup, &exit, &exit_info, false).await?;
		if !lost {
			break;
		}
		seen.insert(exit_root);
		let Some(prev) = lookup.refresh_into(&exit_root).await? else { return Ok(None) };
		exit = prev;
	}
	Ok(Some(exit))
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::collections::HashMap;

	#[derive(Default)]
	struct MockStore {
		leaves: HashMap<[u8; 32], LeafInfo>,
		lost_rounds: HashSet<[u8; 32]>,
		refreshes: HashMap<[u8; 32], [u8; 32]>,
		gone_participations: HashSet<[u8; 32]>,
	}

	impl LostLookup for MockStore {
		async fn leaf_info(&self, leaf: &[u8; 32]) -> Result<Option<LeafInfo>, OrderError> {
			Ok(self.leaves.get(leaf).copied())
		}

		async fn round_lost(&self, leaf: &[u8; 32]) -> Result<bool, OrderError> {
			Ok(self.lost_rounds.contains(leaf))
		}

		async fn refresh_into(&self, leaf: &[u8; 32]) -> Result<Option<[u8; 32]>, OrderError> {
			Ok(self.refreshes.get(leaf).copied())
		}

		async fn participation_gone(&self, pid: &[u8; 32]) -> Result<bool, OrderError> {
			Ok(self.gone_participations.contains(pid))
		}
	}

	#[test]
	fn fill_order_root_walks_chained_fills_back_to_origin_coin() {
		let dummy_sig = Signature::from_slice(&[1; 64]).unwrap();
		let key = XOnlyPublicKey::from_slice(&[2; 32]).unwrap();
		let asset = AssetId::from_slice(&[3; 32]).unwrap();
		let board = arca_covenant::BoardRecord {
			template: arca_covenant::Template::Board1,
			owner: key, owner_nonce: [4; 32], operator_nonce: [5; 32],
			exit_delay: arca_covenant::RelativeTime::from_units(254).unwrap(),
			asset, value: 1_000_000,
			chain: arca_covenant::Chain::new(elements::BlockHash::all_zeros()),
			operator: key, landing: None,
		};
		let root_id = board.leaf_id();
		let root_record = CoinRecord::Board(board);
		assert_eq!(fill_order_root(&root_record), None, "a non-fill record has no fill root");

		let fill1 = CoinRecord::Fill(Box::new(FillCoin {
			fill: OrderFill { order: root_record, signature: dummy_sig, partial: true, inputs: vec![], outputs: vec![] },
			index: 1,
			leaf: FillLeaf::Rest { owner_nonce: [4; 32] },
		}));
		assert_eq!(fill_order_root(&fill1), Some(root_id), "one fill walks back to root");

		let fill2 = CoinRecord::Fill(Box::new(FillCoin {
			fill: OrderFill { order: fill1, signature: dummy_sig, partial: true, inputs: vec![], outputs: vec![] },
			index: 1,
			leaf: FillLeaf::Rest { owner_nonce: [4; 32] },
		}));
		assert_eq!(fill_order_root(&fill2), Some(root_id), "two chained fills walk back to root");
	}

	#[tokio::test]
	async fn lost_exit_follows_fill_lineage_and_round_loss_to_refresh_origin() {
		let c0 = [0x01; 32];
		let c_new = [0x02; 32];
		let r1 = [0x03; 32];
		let r2 = [0x04; 32];
		let fill1 = [0x11; 32];
		let fill2 = [0x12; 32];
		let part1 = [0x21; 32];

		let mut store = MockStore::default();
		store.leaves.insert(c0, LeafInfo { state: LeafState::Spent, spent_by: Some(part1), fill_root: None });
		// C_new was already Spent by fill1 before its refresh round was lost,
		// so its leaf row stayed Spent while its round became Lost.
		store.leaves.insert(c_new, LeafInfo { state: LeafState::Spent, spent_by: Some(fill1), fill_root: None });
		store.leaves.insert(r1, LeafInfo { state: LeafState::Spent, spent_by: Some(fill2), fill_root: Some(c_new) });
		store.leaves.insert(r2, LeafInfo { state: LeafState::Lost, spent_by: None, fill_root: Some(c_new) });
		store.refreshes.insert(c_new, c0);
		store.lost_rounds.insert(c_new);

		// 1-fill remainder (still Live in a pre-fix DB) and 2-fill remainder (Lost):
		let r1_live = LeafInfo { state: LeafState::Live, spent_by: None, fill_root: Some(c_new) };
		assert_eq!(resolve_lost_exit(&store, &r1, r1_live).await.unwrap(), Some(c0), "1-fill remainder while still Live");
		assert_eq!(resolve_lost_exit(&store, &r2, store.leaves[&r2]).await.unwrap(), Some(c0), "2-fill chained remainder marked Lost");

		// If the refresh round is NOT lost (e.g. only a taker's round was lost
		// making R2 Lost), C0 was forfeited for the live refresh round and must
		// NOT be returned as exit_coin.
		store.lost_rounds.remove(&c_new);
		assert_eq!(resolve_lost_exit(&store, &r2, store.leaves[&r2]).await.unwrap(), None, "taker round lost does not return refresh from_leaf");
		assert_eq!(resolve_lost_exit(&store, &r1, r1_live).await.unwrap(), None, "healthy live remainder is not lost");
	}

	#[tokio::test]
	async fn lost_exit_walks_chained_lost_refreshes_and_stops_on_cycles() {
		let c0 = [0x01; 32];
		let c1 = [0x02; 32];
		let r1 = [0x03; 32];
		let c2 = [0x04; 32];
		let r2 = [0x05; 32];
		let part2 = [0x22; 32];
		let cancel = [0x33; 32];

		let mut store = MockStore::default();
		store.leaves.insert(c0, LeafInfo { state: LeafState::Spent, spent_by: Some([0x21; 32]), fill_root: None });
		store.leaves.insert(c1, LeafInfo { state: LeafState::Spent, spent_by: Some([0x11; 32]), fill_root: None });
		store.leaves.insert(r1, LeafInfo { state: LeafState::Spent, spent_by: Some(part2), fill_root: Some(c1) });
		store.leaves.insert(c2, LeafInfo { state: LeafState::Spent, spent_by: Some([0x12; 32]), fill_root: None });
		store.leaves.insert(r2, LeafInfo { state: LeafState::Lost, spent_by: None, fill_root: Some(c2) });
		store.refreshes.insert(c1, c0);
		store.refreshes.insert(c2, r1);
		store.lost_rounds.insert(c2);

		// Only R2's refresh round lost -> R1 is still live on chain via R1's round.
		assert_eq!(resolve_lost_exit(&store, &r2, store.leaves[&r2]).await.unwrap(), Some(r1));
		// Both R2's and R1's refresh rounds lost -> walks through R1 -> C1 -> C0.
		store.lost_rounds.insert(c1);
		assert_eq!(resolve_lost_exit(&store, &r2, store.leaves[&r2]).await.unwrap(), Some(c0));

		// Pre-publication lost refresh (Spent by a void participation) when R1 is also lost.
		store.gone_participations.insert(part2);
		assert_eq!(resolve_lost_exit(&store, &r1, store.leaves[&r1]).await.unwrap(), Some(c0));
		store.lost_rounds.remove(&c1);
		assert_eq!(resolve_lost_exit(&store, &r1, store.leaves[&r1]).await.unwrap(), Some(r1));

		// Cancelled order at a coin whose refresh round is lost must still
		// report the surviving pre-refresh coin; when its root round is final,
		// it is not lost.
		let cancelled = LeafInfo { state: LeafState::Spent, spent_by: Some(cancel), fill_root: Some(c2) };
		assert_eq!(resolve_lost_exit(&store, &r2, cancelled).await.unwrap(), Some(r1));
		store.lost_rounds.insert(c1);
		assert_eq!(resolve_lost_exit(&store, &r2, cancelled).await.unwrap(), Some(c0));
		store.lost_rounds.remove(&c2);
		store.lost_rounds.remove(&c1);
		assert_eq!(resolve_lost_exit(&store, &r2, cancelled).await.unwrap(), None);

		// Whole fill, unsigned fill, and cancel directly at a refreshed coin
		// C_new whose refresh round is lost all resolve back to C0; when
		// C_new's refresh round is final, none reports lost.
		let mut spent_cases = MockStore::default();
		let c_orig = [0x41; 32];
		let c_ref = [0x42; 32];
		let r_part = [0x43; 32];
		let whole_fill = [0x51; 32];
		let unsigned_fill = [0x52; 32];
		let cancel_tx = [0x53; 32];
		spent_cases.leaves.insert(c_orig, LeafInfo { state: LeafState::Spent, spent_by: Some([0x61; 32]), fill_root: None });
		spent_cases.leaves.insert(c_ref, LeafInfo { state: LeafState::Spent, spent_by: Some(whole_fill), fill_root: None });
		spent_cases.refreshes.insert(c_ref, c_orig);
		spent_cases.lost_rounds.insert(c_ref);

		let at_ref_whole = LeafInfo { state: LeafState::Spent, spent_by: Some(whole_fill), fill_root: None };
		let at_ref_unsigned = LeafInfo { state: LeafState::Spent, spent_by: Some(unsigned_fill), fill_root: None };
		let at_ref_cancel = LeafInfo { state: LeafState::Spent, spent_by: Some(cancel_tx), fill_root: None };
		let at_rem_whole = LeafInfo { state: LeafState::Spent, spent_by: Some(whole_fill), fill_root: Some(c_ref) };
		assert_eq!(resolve_lost_exit(&spent_cases, &c_ref, at_ref_whole).await.unwrap(), Some(c_orig), "whole fill at lost refreshed coin");
		assert_eq!(resolve_lost_exit(&spent_cases, &c_ref, at_ref_unsigned).await.unwrap(), Some(c_orig), "unsigned fill at lost refreshed coin");
		assert_eq!(resolve_lost_exit(&spent_cases, &c_ref, at_ref_cancel).await.unwrap(), Some(c_orig), "cancel at lost refreshed coin");
		assert_eq!(resolve_lost_exit(&spent_cases, &r_part, at_rem_whole).await.unwrap(), Some(c_orig), "whole fill at remainder of lost refreshed coin");

		spent_cases.lost_rounds.remove(&c_ref);
		assert_eq!(resolve_lost_exit(&spent_cases, &c_ref, at_ref_whole).await.unwrap(), None, "whole fill at final refreshed coin");
		assert_eq!(resolve_lost_exit(&spent_cases, &c_ref, at_ref_unsigned).await.unwrap(), None, "unsigned fill at final refreshed coin");
		assert_eq!(resolve_lost_exit(&spent_cases, &c_ref, at_ref_cancel).await.unwrap(), None, "cancel at final refreshed coin");
		assert_eq!(resolve_lost_exit(&spent_cases, &r_part, at_rem_whole).await.unwrap(), None, "whole fill at remainder of final refreshed coin");

		// Chained walk stops on an Expired coin whose own round was final:
		// its forfeit was spent in a final round, so walking past it to an
		// even earlier coin would name a spent coin.
		let mut expired_chain = MockStore::default();
		let e0 = [0x70; 32];
		let e1 = [0x71; 32];
		let e2 = [0x72; 32];
		expired_chain.leaves.insert(e0, LeafInfo { state: LeafState::Spent, spent_by: Some([0x80; 32]), fill_root: None });
		expired_chain.leaves.insert(e1, LeafInfo { state: LeafState::Expired, spent_by: None, fill_root: None });
		expired_chain.leaves.insert(e2, LeafInfo { state: LeafState::Lost, spent_by: None, fill_root: None });
		expired_chain.refreshes.insert(e1, e0);
		expired_chain.refreshes.insert(e2, e1);
		expired_chain.lost_rounds.insert(e2);
		assert_eq!(resolve_lost_exit(&expired_chain, &e2, expired_chain.leaves[&e2]).await.unwrap(), Some(e1),
			"chained walk stops at an Expired coin whose own round was final");
		expired_chain.lost_rounds.insert(e1);
		assert_eq!(resolve_lost_exit(&expired_chain, &e2, expired_chain.leaves[&e2]).await.unwrap(), Some(e0),
			"chained walk continues past an Expired coin only if its own round was also lost");

		// Defensive cycle guard in refresh chain.
		let mut cyclic = MockStore::default();
		let a = [0xa1; 32];
		let b = [0xb1; 32];
		cyclic.leaves.insert(a, LeafInfo { state: LeafState::Lost, spent_by: None, fill_root: None });
		cyclic.leaves.insert(b, LeafInfo { state: LeafState::Lost, spent_by: None, fill_root: None });
		cyclic.refreshes.insert(a, b);
		cyclic.refreshes.insert(b, a);
		assert_eq!(resolve_lost_exit(&cyclic, &a, cyclic.leaves[&a]).await.unwrap(), None);
	}
}
