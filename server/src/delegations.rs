//! Release delegation: the operator's half of RECLAIM-D.
//!
//! A batch built with `delegated_reclaim` carries RECLAIM-D beside RECLAIM on
//! every lowest node ([`arca_covenant::node::ReleaseTree`]). When a coin
//! resting on such a node moves into a reassignment (a payment, a swap, a
//! Lightning send, a fill), its key signs a delegation of its release to the
//! owner keys of every output of that reassignment, in output order. The
//! server takes it with the transfer ([`crate::cosign`]), checks it against
//! the outputs it builds, and keeps it. A fill takes each taker coin's with
//! the fill ([`crate::orders`]), and its order coin's afterwards: the maker is
//! away when its order is filled, and delegates once its wallet holds a coin
//! the fill made ([`crate::orders::Orders::delegate`]). Each holder that
//! refreshes a coin resting on such a node signs a release of every one of
//! them it rests on, naming its new round ([`crate::forfeits`]); the sender
//! of a paid Lightning payment out of the tree releases its `htlc-1` leaf's
//! nodes, naming the latest final round ([`crate::lightning::send`]).
//!
//! The watcher reclaims a lowest node once every one of its slots has its
//! consent ([`consent`]): the slot's batch leaf released by its owner, or its
//! delegation and, for each output it names, that coin's consent in turn,
//! down to the coins' current holders. A coin that moved into a reassignment
//! consents only through its delegation, never by a release of its own key:
//! the chain cannot tell a release by a key that has already delegated from
//! its holder's, so the operator, whose signature every reclaim needs, uses
//! only the releases of coins nothing has spent but their holder's refresh.
//! That is the whole of the rule against stale delegations and releases.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;

use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, TxOut};
use tokio_postgres::GenericClient;

use arca_covenant::message::Chain;
use arca_covenant::node::{connector_index, ReleaseTree, RECLAIM_STEPS};
use arca_covenant::{Delegation, ExplicitOutput, LeafPolicy, ValidCoin};

use crate::store::{
	BatchLeafRow, BatchRow, CoinReads, DelegationRow, HolderReleaseRow, LeafRow, RoundRow, RoundState, SendRow, SendState, SpentBy, Store,
	StoreError,
};

/// The children hash of the lowest node above a batch leaf, from its leaf
/// record; `None` for an accumulator batch's leaf.
///
/// Working it out rebuilds the leaf's branch, its scripts and their keys,
/// about a sixth of a millisecond, and `holding_back`, the in-flight cap, and
/// co-signing step checks ask it of every slot they read, again on every call.
/// The answer depends on the record's bytes alone, so it is kept by their hash
/// ([`LOWEST_KEPT`] records at most, forgotten all at once when full).
pub(crate) fn lowest_of(record: &[u8]) -> Option<[u8; 32]> {
	use std::sync::{LazyLock, Mutex};
	static KEPT: LazyLock<Mutex<HashMap<[u8; 32], Option<[u8; 32]>>>> = LazyLock::new(Default::default);
	let key = arca_covenant::script::sha256(record);
	if let Some(h) = KEPT.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
		return *h;
	}
	let h = arca_covenant::LeafRecord::from_bytes(record).ok().and_then(|r| r.branch().ok()).and_then(|b| b.nodes.last().map(|n| n.children_hash()));
	let mut kept = KEPT.lock().unwrap_or_else(|e| e.into_inner());
	if kept.len() >= LOWEST_KEPT {
		kept.clear();
	}
	kept.insert(key, h);
	h
}

/// The most records whose lowest node [`lowest_of`] keeps: some 10 MB,
/// more than twice the batch leaves of the testnet's operator.
const LOWEST_KEPT: usize = 1 << 17;

/// Namespace key (`"RCLM"`) for two-argument PostgreSQL transaction advisory
/// locks serialising RECLAIM-D step checks across processes without colliding
/// with single-argument `pg_advisory_xact_lock(bigint)` locks.
pub(crate) const RECLAIM_LOCK_NS: i32 = 0x5243_4C4D;

/// Derives strictly ascending unique `i32` advisory lock keys from `nodes`
/// (`node_hash[..4]` little-endian) so concurrent transactions locking
/// overlapping node sets never deadlock.
pub(crate) fn reclaim_advisory_keys(nodes: &[[u8; 32]]) -> Vec<i32> {
	let mut keys: Vec<i32> = nodes.iter()
		.map(|h| i32::from_le_bytes([h[0], h[1], h[2], h[3]]))
		.collect();
	keys.sort_unstable();
	keys.dedup();
	keys
}

/// Striped async locks serialising RECLAIM-D step-bound checks with transfer
/// and fill recording for the same lowest node, so concurrent requests
/// spending different coins under one node cannot race past [`RECLAIM_STEPS`].
pub(crate) struct NodeStepLocks {
	stripes: [tokio::sync::Mutex<()>; Self::STRIPES],
}

impl NodeStepLocks {
	const STRIPES: usize = 64;

	pub(crate) fn new() -> Self {
		Self { stripes: std::array::from_fn(|_| tokio::sync::Mutex::new(())) }
	}

	fn stripe(node_hash: &[u8; 32]) -> usize {
		let idx = u16::from_le_bytes([node_hash[0], node_hash[1]]) as usize;
		idx % Self::STRIPES
	}

	/// Acquires the stripe locks covering `nodes` in strictly ascending stripe
	/// order (deduplicated), preventing deadlock across overlapping node sets.
	pub(crate) async fn lock_all(&self, nodes: &[[u8; 32]]) -> Vec<tokio::sync::MutexGuard<'_, ()>> {
		let mut indices: Vec<usize> = nodes.iter().map(Self::stripe).collect();
		indices.sort_unstable();
		indices.dedup();
		let mut guards = Vec::with_capacity(indices.len());
		for i in indices {
			guards.push(self.stripes[i].lock().await);
		}
		guards
	}
}

/// A RECLAIM-D lowest node whose consent tree would exceed [`RECLAIM_STEPS`]
/// if a proposed reassignment were co-signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepViolation {
	pub node: [u8; 32],
	pub steps: usize,
	pub limit: usize,
}

/// Checks `sig`, `coin`'s key's delegation into a reassignment of `outputs`,
/// each the leaf `leaves` names at its index.
pub fn check(coin: &ValidCoin, chain: Chain, outputs: &[ExplicitOutput], leaves: &[LeafPolicy], sig: &Signature) -> Result<(), String> {
	let d = Delegation::for_outputs(coin.leaf.owner, chain, outputs, leaves).map_err(|e| e.to_string())?;
	d.verify(sig).map_err(|e| e.to_string())
}

/// Where a reclaim's walk reads the store: a statement for each coin
/// ([`Reads::of`]), or the rows read ahead for many coins together
/// ([`Reads::ahead`], [`CoinReads`]), the store answering whatever those do
/// not hold. Either way the walk finds the same rows.
#[derive(Clone, Copy)]
pub struct Reads<'a> {
	store: &'a Store,
	ahead: Option<&'a CoinReads>,
	snapshot: Option<&'a crate::store::Snapshot<'a>>,
}

impl<'a> Reads<'a> {
	/// Reads of `store`, a coin at a time.
	pub fn of(store: &'a Store) -> Reads<'a> {
		Reads { store, ahead: None, snapshot: None }
	}

	/// Reads from `ahead`, and of `store` for what it does not hold.
	pub fn ahead(store: &'a Store, ahead: &'a CoinReads) -> Reads<'a> {
		Reads { store, ahead: Some(ahead), snapshot: None }
	}

	/// Read-ahead with every cache miss served by the same database snapshot.
	pub(crate) fn snapshot(store: &'a Store, ahead: &'a CoinReads, snapshot: &'a crate::store::Snapshot<'a>) -> Self {
		Reads { store, ahead: Some(ahead), snapshot: Some(snapshot) }
	}

	async fn spent_by(&self, leaf: &[u8; 32]) -> Result<SpentBy, StoreError> {
		match self.ahead.and_then(|a| a.spent_by(leaf)) {
			Some(r) => r,
			None => match self.snapshot {
				Some(snapshot) => snapshot.spent_by(leaf).await,
				None => self.store.spent_by(leaf).await,
			},
		}
	}

	async fn delegation(&self, leaf: &[u8; 32]) -> Result<Option<DelegationRow>, StoreError> {
		match self.ahead.and_then(|a| a.delegation(leaf)) {
			Some(r) => r,
			None => match self.snapshot {
				Some(snapshot) => snapshot.delegation(leaf).await,
				None => self.store.delegation(leaf).await,
			},
		}
	}

	async fn leaf(&self, leaf: &[u8; 32]) -> Result<Option<LeafRow>, StoreError> {
		match self.ahead.and_then(|a| a.leaf(leaf)) {
			Some(r) => r,
			None => match self.snapshot {
				Some(snapshot) => snapshot.leaf(leaf).await,
				None => self.store.leaf(leaf).await,
			},
		}
	}

	async fn holder_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32]) -> Result<Vec<HolderReleaseRow>, StoreError> {
		match self.ahead.and_then(|a| a.holder_releases(leaf, node_hash)) {
			Some(r) => r,
			None => match self.snapshot {
				Some(snapshot) => snapshot.holder_releases(leaf, node_hash).await,
				None => self.store.holder_releases(leaf, node_hash).await,
			},
		}
	}

	async fn paid_send_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32]) -> Result<Vec<HolderReleaseRow>, StoreError> {
		match self.ahead.and_then(|a| a.paid_send_releases(leaf, node_hash)) {
			Some(r) => r,
			None => match self.snapshot {
				Some(snapshot) => snapshot.paid_send_releases(leaf, node_hash).await,
				None => self.store.paid_send_releases(leaf, node_hash).await,
			},
		}
	}

	async fn refresh_open(&self, leaf: &[u8; 32]) -> Result<bool, StoreError> {
		match self.ahead.and_then(|a| a.refresh_open(leaf)) {
			Some(r) => Ok(r),
			None => match self.snapshot {
				Some(snapshot) => snapshot.refresh_open(leaf).await,
				None => self.store.refresh_open(leaf).await,
			},
		}
	}

	async fn send_of_leaf(&self, leaf: &[u8; 32]) -> Result<Option<SendRow>, StoreError> {
		match self.ahead.and_then(|a| a.send_of_leaf(leaf)) {
			Some(r) => r,
			None => match self.snapshot {
				Some(snapshot) => snapshot.send_of_leaf(leaf).await,
				None => self.store.send_of_leaf(leaf).await,
			},
		}
	}
}

/// One slot's consent to a reclaim by RECLAIM-D, before the reclaim's inputs
/// are chosen: [`ReleaseTree`] with each release's round in place of the
/// input that holds its connector asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consent {
	/// `key`, the key of the coin `leaf_id`, released the node for round
	/// `round_id`, whose connector asset is `connector`.
	Release { leaf_id: [u8; 32], key: XOnlyPublicKey, sig: Signature, round_id: i64, connector: AssetId },
	/// `key` delegated to the owner keys of the outputs, each consenting in
	/// turn.
	Delegation { key: XOnlyPublicKey, sig: Signature, to: Vec<Consent> },
}

impl Consent {
	/// Whether this is the slot owner's own release (RECLAIM takes it).
	pub fn direct(&self) -> bool {
		matches!(self, Consent::Release { .. })
	}

	/// RECLAIM-D's steps it takes.
	pub fn steps(&self) -> usize {
		match self {
			Consent::Release { .. } => 1,
			Consent::Delegation { to, .. } => 1 + to.iter().map(Consent::steps).sum::<usize>(),
		}
	}

	/// The rounds whose connector assets its releases name.
	pub fn rounds(&self, out: &mut Vec<i64>) {
		match self {
			Consent::Release { round_id, .. } => {
				if !out.contains(round_id) {
					out.push(*round_id);
				}
			},
			Consent::Delegation { to, .. } => to.iter().for_each(|c| c.rounds(out)),
		}
	}

	/// The coins whose releases the consent carries.
	pub fn released(&self, out: &mut Vec<[u8; 32]>) {
		match self {
			Consent::Release { leaf_id, .. } => {
				if !out.contains(leaf_id) {
					out.push(*leaf_id);
				}
			},
			Consent::Delegation { to, .. } => to.iter().for_each(|c| c.released(out)),
		}
	}

	/// The consent as the signer takes it with a reclaim
	/// ([`crate::signer::WireConsent`]): each release with its coin's record,
	/// from `records` by the coin's id; a slot's own owner's goes without,
	/// its slot carrying its leaf's record.
	pub fn wire(&self, records: &HashMap<[u8; 32], Vec<u8>>) -> crate::signer::WireConsent {
		use crate::signer::{hex, WireConsent};
		match self {
			Consent::Release { leaf_id, key, sig, connector, .. } => WireConsent::Release {
				key: hex(&key.serialize()), signature: hex(sig.as_ref()), connector: connector.to_string(),
				coin: records.get(leaf_id).map(|r| hex(r)),
			},
			Consent::Delegation { key, sig, to } => WireConsent::Delegation {
				key: hex(&key.serialize()), signature: hex(sig.as_ref()), to: to.iter().map(|c| c.wire(records)).collect(),
			},
		}
	}

	/// The tree RECLAIM-D takes, each release naming the input of `prevouts`
	/// that holds its connector asset.
	pub fn tree(&self, prevouts: &[TxOut]) -> Result<ReleaseTree, String> {
		Ok(match self {
			Consent::Release { key, sig, connector, .. } => ReleaseTree::Release {
				key: *key, sig: *sig,
				connector_input: connector_index(prevouts, *connector).ok_or("a release names a connector asset no input holds")?,
			},
			Consent::Delegation { key, sig, to } => ReleaseTree::Delegation {
				key: *key, sig: *sig, to: to.iter().map(|c| c.tree(prevouts)).collect::<Result<_, _>>()?,
			},
		})
	}
}

/// The consent of `leaf_id`, a coin of key `key` resting on the lowest node
/// whose children hash is `node_hash`, or `None` while some coin it became
/// has not released the node. A coin a signed reassignment spent consents
/// through its delegation into that reassignment, and only so; any other
/// spent coin (one given up in a refresh) by its own release, of the latest
/// round it named. `budget` is the most RECLAIM-D steps the consent may take.
pub fn consent<'a>(store: &'a Store, leaf_id: [u8; 32], key: XOnlyPublicKey, node_hash: [u8; 32], budget: usize)
	-> Pin<Box<dyn Future<Output = Result<Option<Consent>, StoreError>> + Send + 'a>>
{
	consent_with(Reads::of(store), leaf_id, key, node_hash, budget)
}

/// [`consent`], reading by `reads` (for example [`Reads::ahead`] backed by a
/// chunk-scoped [`CoinReads`] prefetch).
pub fn consent_with<'a>(reads: Reads<'a>, leaf_id: [u8; 32], key: XOnlyPublicKey, node_hash: [u8; 32], budget: usize)
	-> Pin<Box<dyn Future<Output = Result<Option<Consent>, StoreError>> + Send + 'a>>
{
	consent_walk(reads, leaf_id, key, node_hash, budget)
}

fn consent_walk<'a, R: WalkReads + 'a>(reads: R, leaf_id: [u8; 32], key: XOnlyPublicKey, node_hash: [u8; 32], budget: usize)
	-> Pin<Box<dyn Future<Output = Result<Option<Consent>, StoreError>> + Send + 'a>>
{
	Box::pin(async move {
		if budget == 0 {
			return Ok(None);
		}
		match reads.spent_by_step(&leaf_id).await?.0 {
			SpentBy::Reassignment { transfer_id, outputs } => {
				if is_rest_walk(reads, &leaf_id).await? != Some(false) {
					return Ok(None);
				}
				let Some(d) = reads.delegation(&leaf_id).await? else { return Ok(None) };
				if d.transfer_id != transfer_id || outputs.is_empty() {
					return Ok(None);
				}
				let Ok(sig) = Signature::from_slice(&d.signature) else { return Ok(None) };
				let mut left = budget - 1;
				let mut to = Vec::with_capacity(outputs.len());
				for (out, k) in outputs {
					let Ok(k) = XOnlyPublicKey::from_slice(&k) else { return Ok(None) };
					match consent_walk(reads, out, k, node_hash, left).await? {
						Some(c) => {
							left = left.saturating_sub(c.steps());
							to.push(c);
						},
						None => return Ok(None),
					}
				}
				Ok(Some(Consent::Delegation { key, sig, to }))
			},
			SpentBy::Other => match is_rest_walk(reads, &leaf_id).await? {
				Some(false) => release_of(leaf_id, key, reads.holder_releases(&leaf_id, &node_hash).await?),
				_ => Ok(None),
			},
			// The htlc-1 leaf of a payment out of the tree that was paid is
			// the operator's, and its sender's key releases it.
			SpentBy::Nothing => match reads.send_of_leaf(&leaf_id).await? {
				Some(s) if s.state == SendState::Paid => release_of(leaf_id, key, reads.paid_send_releases(&leaf_id, &node_hash).await?),
				_ => Ok(None),
			},
		}
	})
}

/// Whether the coin of leaf record `record` is an order resting again
/// ([`is_rest_walk`]).
fn rests(record: &[u8]) -> bool {
	matches!(arca_covenant::CoinRecord::from_bytes(record),
		Ok(arca_covenant::CoinRecord::Fill(f)) if matches!(f.leaf, arca_covenant::transfer::FillLeaf::Rest { .. }))
}

/// The coins a reclaim's walk ([`can_complete`]) steps on to from `leaf`,
/// found in `ahead` alone: the outputs of the one signed reassignment that
/// spent it, when it is no order resting again and its delegation names
/// that reassignment. `None` wherever the walk stops there, and wherever
/// `ahead` lacks a row it would need or holds one the walk would find
/// corrupt (the walk then reads the store itself, and stops or fails as it
/// does). A read ahead of the walk follows only these, so it never reads
/// more than the walk could.
pub fn steps_from(ahead: &CoinReads, leaf: &[u8; 32]) -> Option<Vec<[u8; 32]>> {
	let Ok(SpentBy::Reassignment { transfer_id, outputs }) = ahead.spent_by(leaf)? else { return None };
	let row = ahead.leaf(leaf)?.ok()??;
	if rests(&row.record) {
		return None;
	}
	let d = ahead.delegation(leaf)?.ok()??;
	(d.transfer_id == transfer_id && !outputs.is_empty()).then(|| outputs.into_iter().map(|(o, _)| o).collect())
}

/// The most coins a reclaim's walk of one node reads ([`can_complete`]):
/// every coin it reads costs at least a step of [`RECLAIM_STEPS`], shared by
/// the node's slots, but the one at which it stops.
pub const WALK_READS: usize = RECLAIM_STEPS + 1;

/// The consent of the coin `leaf_id`, of key `key`, by the latest of its
/// releases `rows`, if any.
fn release_of(leaf_id: [u8; 32], key: XOnlyPublicKey, rows: Vec<HolderReleaseRow>) -> Result<Option<Consent>, StoreError> {
	let Some(r) = rows.last() else { return Ok(None) };
	let Ok(sig) = Signature::from_slice(&r.signature) else { return Ok(None) };
	Ok(Some(Consent::Release { leaf_id, key, sig, round_id: r.round_id, connector: AssetId::from_slice(&r.connector_asset)
		.map_err(|e| StoreError::Corrupt(e.to_string()))? }))
}

/// The consents of every slot of a lowest node, in owner order, when all
/// of them have one within RECLAIM-D's steps.
pub async fn node_consents(store: &Store, slots: &[([u8; 32], XOnlyPublicKey)], node_hash: [u8; 32]) -> Result<Option<Vec<Consent>>, StoreError> {
	node_consents_with(Reads::of(store), slots, node_hash).await
}

/// [`node_consents`], reading by `reads`.
pub async fn node_consents_with(reads: Reads<'_>, slots: &[([u8; 32], XOnlyPublicKey)], node_hash: [u8; 32]) -> Result<Option<Vec<Consent>>, StoreError> {
	node_consents_walk(reads, slots, node_hash).await
}

async fn node_consents_walk<R: WalkReads>(reads: R, slots: &[([u8; 32], XOnlyPublicKey)], node_hash: [u8; 32]) -> Result<Option<Vec<Consent>>, StoreError> {
	let mut left = RECLAIM_STEPS;
	let mut out = Vec::with_capacity(slots.len());
	for (leaf, key) in slots {
		match consent_walk(reads, *leaf, *key, node_hash, left).await? {
			Some(c) => {
				left = left.saturating_sub(c.steps());
				out.push(c);
			},
			None => return Ok(None),
		}
	}
	Ok(Some(out))
}

/// Whether the lowest node whose children hash is `node_hash`, its slots
/// `slots` in owner order, can still come back by its holders' releases
/// within RECLAIM-D's steps, by the same tree [`consent`] builds: every coin
/// it became either still held, or given up in a refresh whose release is
/// recorded or can still come (its participation not completed yet), or
/// moved into a signed reassignment with a delegation into it, the same down
/// each of its outputs. The `htlc-1` leaf of a payment out of the tree counts
/// as held while the payment is undecided or failed (it goes back to its
/// sender), and once paid when its sender's release is recorded. A coin
/// given up in a refresh or an offboard that completed with no release, a
/// coin that moved without a delegation, the order resting again after a fill
/// once it moves on at all (its key delegated at the fill), an `htlc-1` leaf
/// of a payment into the tree, or a tree past [`RECLAIM_STEPS`] steps, keeps
/// the node until its batch expires.
pub async fn can_complete(store: &Store, slots: &[[u8; 32]], node_hash: [u8; 32]) -> Result<bool, StoreError> {
	can_complete_with(Reads::of(store), slots, node_hash).await
}

/// [`can_complete`], reading by `reads`.
pub async fn can_complete_with(reads: Reads<'_>, slots: &[[u8; 32]], node_hash: [u8; 32]) -> Result<bool, StoreError> {
	can_complete_walk(reads, slots, node_hash).await
}

/// Abstract read source for [`reach_steps`] so pure unit tests exercise the
/// exact same step-counting walk as [`Reads`] and [`StepReads`] against
/// PostgreSQL.
trait WalkReads: Copy + Send + Sync {
	fn spent_by_step(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<(SpentBy, bool), StoreError>> + Send + '_>>;
	fn delegation(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<DelegationRow>, StoreError>> + Send + '_>>;
	fn leaf(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<LeafRow>, StoreError>> + Send + '_>>;
	fn holder_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32])
		-> Pin<Box<dyn Future<Output = Result<Vec<HolderReleaseRow>, StoreError>> + Send + '_>>;
	fn paid_send_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32])
		-> Pin<Box<dyn Future<Output = Result<Vec<HolderReleaseRow>, StoreError>> + Send + '_>>;
	fn refresh_open(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>>;
	fn send_of_leaf(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<SendRow>, StoreError>> + Send + '_>>;
	fn is_open_lock(&self, leaf: &[u8; 32], record: &[u8]) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>>;
}

/// Whether `record` parses as an `htlc-2` lock coin created by a transfer.
fn is_lock_record(record: &[u8]) -> bool {
	matches!(arca_covenant::CoinRecord::from_bytes(record),
		Ok(arca_covenant::CoinRecord::Transfer(t)) if t.leaf.lock.is_some() && t.leaf.htlc.is_none())
}

impl WalkReads for Reads<'_> {
	fn spent_by_step(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<(SpentBy, bool), StoreError>> + Send + '_>> {
		let leaf = *leaf;
		Box::pin(async move { Ok((self.spent_by(&leaf).await?, false)) })
	}

	fn delegation(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<DelegationRow>, StoreError>> + Send + '_>> {
		let leaf = *leaf;
		Box::pin(async move { self.delegation(&leaf).await })
	}

	fn leaf(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<LeafRow>, StoreError>> + Send + '_>> {
		let leaf = *leaf;
		Box::pin(async move { self.leaf(&leaf).await })
	}

	fn holder_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32])
		-> Pin<Box<dyn Future<Output = Result<Vec<HolderReleaseRow>, StoreError>> + Send + '_>>
	{
		let (leaf, node_hash) = (*leaf, *node_hash);
		Box::pin(async move { self.holder_releases(&leaf, &node_hash).await })
	}

	fn paid_send_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32])
		-> Pin<Box<dyn Future<Output = Result<Vec<HolderReleaseRow>, StoreError>> + Send + '_>>
	{
		let (leaf, node_hash) = (*leaf, *node_hash);
		Box::pin(async move { self.paid_send_releases(&leaf, &node_hash).await })
	}

	fn refresh_open(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
		let leaf = *leaf;
		Box::pin(async move { self.refresh_open(&leaf).await })
	}

	fn send_of_leaf(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<SendRow>, StoreError>> + Send + '_>> {
		let leaf = *leaf;
		Box::pin(async move { self.send_of_leaf(&leaf).await })
	}

	fn is_open_lock(&self, _leaf: &[u8; 32], _record: &[u8]) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
		Box::pin(async { Ok(false) })
	}
}

/// Reads for step-bound checking while co-signing (on a pooled connection or
/// inside an open PostgreSQL transaction): follows recorded (not yet signed)
/// transfers and fills as well as signed ones, treats a non-rest order coin
/// spent by an `order_fill` as delegating into that fill so concurrent or
/// back-to-back moves cannot race past [`RECLAIM_STEPS`] before the offline
/// maker delegates, and reserves +1 step for every unspent open `htlc-2` lock
/// leaf so its later claim or refund fits.
struct StepReads<'a, C: GenericClient + Sync> {
	client: &'a C,
}

impl<C: GenericClient + Sync> Clone for StepReads<'_, C> {
	fn clone(&self) -> Self { *self }
}

impl<C: GenericClient + Sync> Copy for StepReads<'_, C> {}

impl<C: GenericClient + Sync> WalkReads for StepReads<'_, C> {
	fn spent_by_step(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<(SpentBy, bool), StoreError>> + Send + '_>> {
		let leaf = *leaf;
		Box::pin(async move { crate::store::spent_by_for_steps_on(self.client, &leaf).await })
	}

	fn delegation(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<DelegationRow>, StoreError>> + Send + '_>> {
		let leaf = *leaf;
		Box::pin(async move { crate::store::delegation_on(self.client, &leaf).await })
	}

	fn leaf(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<LeafRow>, StoreError>> + Send + '_>> {
		let leaf = *leaf;
		Box::pin(async move { crate::store::leaf_on(self.client, &leaf).await })
	}

	fn holder_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32])
		-> Pin<Box<dyn Future<Output = Result<Vec<HolderReleaseRow>, StoreError>> + Send + '_>>
	{
		let (leaf, node_hash) = (*leaf, *node_hash);
		Box::pin(async move { crate::store::holder_releases_on(self.client, &leaf, &node_hash).await })
	}

	fn paid_send_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32])
		-> Pin<Box<dyn Future<Output = Result<Vec<HolderReleaseRow>, StoreError>> + Send + '_>>
	{
		let (leaf, node_hash) = (*leaf, *node_hash);
		Box::pin(async move { crate::store::paid_send_releases_on(self.client, &leaf, &node_hash).await })
	}

	fn refresh_open(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
		let leaf = *leaf;
		Box::pin(async move { crate::store::refresh_open_on(self.client, &leaf).await })
	}

	fn send_of_leaf(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<SendRow>, StoreError>> + Send + '_>> {
		let leaf = *leaf;
		Box::pin(async move { crate::store::send_of_leaf_on(self.client, &leaf).await })
	}

	fn is_open_lock(&self, leaf: &[u8; 32], record: &[u8]) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
		if !record.is_empty() {
			let open = is_lock_record(record);
			return Box::pin(async move { Ok(open) });
		}
		let leaf = *leaf;
		Box::pin(async move { crate::store::is_open_lock_on(self.client, &leaf).await })
	}
}

/// Whether the coin `leaf` is an order resting again after a fill, by its
/// record; `None` for a coin the store does not hold. Its key is its
/// order's, which delegated at the fill, so it consents to no reclaim: not
/// by a release of its own, and not by a delegation into its next move,
/// which would fit the order's first coin's slot as well as its own
/// ([`arca_covenant::ValidCoin::is_rest`]). A delegation a wallet signed for
/// one before wallets stopped signing them may be in the store; it is never
/// followed.
async fn is_rest_walk<R: WalkReads>(reads: R, leaf: &[u8; 32]) -> Result<Option<bool>, StoreError> {
	Ok(reads.leaf(leaf).await?.map(|row| rests(&row.record)))
}

async fn can_complete_walk<R: WalkReads>(reads: R, slots: &[[u8; 32]], node_hash: [u8; 32]) -> Result<bool, StoreError> {
	let empty = HashSet::new();
	Ok(reclaim_steps_after_walk(reads, slots, node_hash, &empty, 1, None).await?.is_some())
}

/// The simulated RECLAIM-D step count across `slots` of lowest node
/// `node_hash` after co-signing a reassignment that spends `proposed_inputs`
/// (each non-rest input leaf) at `proposed_cost` (`1 + outputs_len +
/// lock_reserve`), or `None` when the node is already uncompletable
/// ([`can_complete`] is false).
pub async fn reclaim_steps_after(store: &Store, slots: &[[u8; 32]], node_hash: [u8; 32],
	proposed_inputs: &HashSet<[u8; 32]>, proposed_cost: usize) -> Result<Option<usize>, StoreError>
{
	store.reclaim_steps_after(slots, node_hash, proposed_inputs, proposed_cost).await
}

/// [`reclaim_steps_after`] on an open PostgreSQL client or transaction.
pub(crate) async fn reclaim_steps_after_on(client: &(impl GenericClient + Sync), slots: &[[u8; 32]], node_hash: [u8; 32],
	proposed_inputs: &HashSet<[u8; 32]>, proposed_cost: usize) -> Result<Option<usize>, StoreError>
{
	reclaim_steps_after_walk(StepReads { client }, slots, node_hash, proposed_inputs, proposed_cost, None).await
}

/// [`reclaim_steps_after`], reading by `reads`. When `replay` is
/// `Some((transfer_id, newly_delegated))`, simulates adding delegations for
/// `newly_delegated` into the already-recorded unsigned reassignment
/// `transfer_id`.
async fn reclaim_steps_after_walk<R: WalkReads>(reads: R, slots: &[[u8; 32]], node_hash: [u8; 32],
	proposed_inputs: &HashSet<[u8; 32]>, proposed_cost: usize,
	replay: Option<([u8; 32], &HashSet<[u8; 32]>)>) -> Result<Option<usize>, StoreError>
{
	let mut left = RECLAIM_STEPS;
	let mut after = 0usize;
	for leaf in slots {
		match reach_steps(reads, *leaf, node_hash, left, proposed_inputs, proposed_cost, replay).await? {
			Some((cur, sim)) if cur <= left => {
				left -= cur;
				after += sim;
			},
			_ => return Ok(None),
		}
	}
	Ok(Some(after))
}

/// The current and simulated post-reassignment steps `leaf`'s consent would
/// take once every holder under it releases ([`can_complete`]), or `None` when
/// `leaf` cannot currently complete within `budget`. When an unspent leaf is in
/// `proposed_inputs`, its simulated subtree cost becomes `proposed_cost`
/// instead of `1`, naturally double-counting merged DAG leaves reached through
/// multiple slots. An unspent open `htlc-2` lock leaf not in `proposed_inputs`
/// returns `(cur = 1, after = 2)` so its reserved ending step cannot be
/// consumed by a subsequent transfer on the same node without changing
/// `can_complete` equivalence.
fn reach_steps<'a, R: WalkReads + 'a>(reads: R, leaf: [u8; 32], node_hash: [u8; 32], budget: usize,
	proposed_inputs: &'a HashSet<[u8; 32]>, proposed_cost: usize,
	replay: Option<([u8; 32], &'a HashSet<[u8; 32]>)>)
	-> Pin<Box<dyn Future<Output = Result<Option<(usize, usize)>, StoreError>> + Send + 'a>>
{
	Box::pin(async move {
		if budget == 0 {
			return Ok(None);
		}
		match reads.spent_by_step(&leaf).await? {
			(SpentBy::Reassignment { transfer_id, outputs }, pending_order_delegation) => {
				if is_rest_walk(reads, &leaf).await? != Some(false) {
					return Ok(None);
				}
				let is_replay_tx = replay.is_some_and(|(tid, _)| tid == transfer_id);
				let replay_adds = replay.is_some_and(|(tid, leaves)| tid == transfer_id && leaves.contains(&leaf));
				if pending_order_delegation {
					if outputs.is_empty() {
						return Ok(None);
					}
				} else {
					match reads.delegation(&leaf).await? {
						Some(d) if d.transfer_id == transfer_id && !outputs.is_empty() => {},
						None if replay_adds && !outputs.is_empty() => {},
						_ => return Ok(None),
					}
				}
				let mut cur_used = 1usize;
				let mut after_used = 1usize;
				for (out, _) in outputs {
					if is_replay_tx {
						// Inputs of the unsigned transfer being replayed with
						// new delegation(s) counted as 1 step before it was
						// recorded; walk their pending outputs with full
						// `RECLAIM_STEPS` budget so `after_used` is never
						// truncated as uncompletable.
						match reach_steps(reads, out, node_hash, RECLAIM_STEPS, proposed_inputs, proposed_cost, replay).await? {
							Some((_, a)) => after_used += a,
							None => return Ok(None),
						}
					} else {
						match reach_steps(reads, out, node_hash, budget.saturating_sub(cur_used), proposed_inputs, proposed_cost, replay).await? {
							Some((c, a)) => {
								cur_used += c;
								after_used += a;
							},
							None => return Ok(None),
						}
					}
				}
				Ok((cur_used <= budget).then_some((cur_used, after_used)))
			},
			(SpentBy::Other, _) => {
				// An order resting again releases nothing: its key delegated
				// at the fill. Given up in a refresh, it never consents.
				let Some(rest) = is_rest_walk(reads, &leaf).await? else { return Ok(None) };
				let comes = !rest && (!reads.holder_releases(&leaf, &node_hash).await?.is_empty() || reads.refresh_open(&leaf).await?);
				Ok(comes.then_some((1, 1)))
			},
			(SpentBy::Nothing, _) => {
				let Some(row) = reads.leaf(&leaf).await? else { return Ok(None) };
				let held = match arca_covenant::CoinRecord::from_bytes(&row.record) {
					Ok(arca_covenant::CoinRecord::Transfer(t)) => match t.leaf.htlc {
						None => true,
						Some(h) if h.direction == arca_covenant::HtlcDirection::Send => match reads.send_of_leaf(&leaf).await? {
							Some(s) if s.state == SendState::Paid => !reads.paid_send_releases(&leaf, &node_hash).await?.is_empty(),
							_ => true,
						},
						Some(_) => false,
					},
					_ => true,
				};
				if !held {
					return Ok(None);
				}
				let after = if proposed_inputs.contains(&leaf) {
					proposed_cost
				} else if reads.is_open_lock(&leaf, &row.record).await? {
					2
				} else {
					1
				};
				Ok(Some((1, after)))
			},
		}
	})
}

/// Distinct `(batch_leaf_id, node_hash)` pairs for every RECLAIM-D lowest
/// node that `coin` rests on, following the same lineage walk as
/// [`ValidCoin::release_nodes`].
fn delegated_batch_leaves_into(coin: &ValidCoin, out: &mut Vec<([u8; 32], [u8; 32])>) {
	match &coin.origin {
		arca_covenant::ValidOrigin::Leaf { valid, .. } => {
			if let Some(lowest) = valid.branch.nodes.last() {
				if lowest.reclaim.as_ref().is_some_and(|r| r.delegated.is_some()) {
					let entry = (valid.leaf_id.0, lowest.children_hash());
					if !out.contains(&entry) {
						out.push(entry);
					}
				}
			}
		},
		arca_covenant::ValidOrigin::Transfer { inputs, .. } => {
			inputs.iter().for_each(|i| delegated_batch_leaves_into(&i.coin, out));
		},
		arca_covenant::ValidOrigin::Fill { order, inputs, .. } => {
			delegated_batch_leaves_into(order, out);
			inputs.iter().for_each(|i| delegated_batch_leaves_into(&i.coin, out));
		},
		arca_covenant::ValidOrigin::Board { .. } | arca_covenant::ValidOrigin::Accumulator { .. } => {},
	}
}

/// Distinct RECLAIM-D lowest-node hashes that `coins` rest on.
pub(crate) fn delegated_node_hashes(coins: &[&ValidCoin]) -> Vec<[u8; 32]> {
	let mut out = vec![];
	for c in coins {
		if c.is_rest() {
			continue;
		}
		for (_, h) in c.release_nodes() {
			if !out.contains(&h) {
				out.push(h);
			}
		}
	}
	out
}

/// Whether any non-rest coin in `coins` rests on a RECLAIM-D lowest node.
pub(crate) fn has_delegated_nodes(coins: &[&ValidCoin]) -> bool {
	coins.iter().any(|c| !c.is_rest() && !c.release_nodes().is_empty())
}

/// Checks whether co-signing a reassignment spending `coins` (the non-rest
/// inputs that will delegate into it) at `proposed_cost` (`1 + outputs_len +
/// lock_reserve`) would push any currently completable RECLAIM-D lowest node
/// past [`RECLAIM_STEPS`]. Runs on `client` (either a pooled connection for an
/// unlocked pre-check or an open advisory-locked transaction). Returns the
/// first violation found, or `None` when every affected completable node stays
/// within the limit (or when no coin rests on a RECLAIM-D lowest node, doing
/// zero database queries).
pub(crate) async fn check_reclaim_steps_on(client: &(impl GenericClient + Sync), coins: &[&ValidCoin], proposed_cost: usize)
	-> Result<Option<StepViolation>, StoreError>
{
	let proposed_inputs: HashSet<[u8; 32]> = coins.iter().filter(|c| !c.is_rest()).map(|c| c.id.0).collect();
	check_steps_on(client, coins, &proposed_inputs, proposed_cost, None).await
}

/// Checks whether adding `newly_delegated` delegations on an unsigned replay
/// of `transfer_id` would push any currently completable RECLAIM-D lowest node
/// under `coins` past [`RECLAIM_STEPS`].
pub(crate) async fn check_replay_delegations_on(client: &(impl GenericClient + Sync), coins: &[&ValidCoin], transfer_id: [u8; 32],
	newly_delegated: &HashSet<[u8; 32]>) -> Result<Option<StepViolation>, StoreError>
{
	let empty = HashSet::new();
	check_steps_on(client, coins, &empty, 1, Some((transfer_id, newly_delegated))).await
}

async fn check_steps_on(client: &(impl GenericClient + Sync), coins: &[&ValidCoin], proposed_inputs: &HashSet<[u8; 32]>,
	proposed_cost: usize, replay: Option<([u8; 32], &HashSet<[u8; 32]>)>) -> Result<Option<StepViolation>, StoreError>
{
	let mut bl_nodes: Vec<([u8; 32], [u8; 32])> = vec![];
	for c in coins {
		if !c.is_rest() {
			delegated_batch_leaves_into(c, &mut bl_nodes);
		}
	}
	if bl_nodes.is_empty() {
		return Ok(None);
	}
	let bl_ids: Vec<[u8; 32]> = bl_nodes.iter().map(|(id, _)| *id).collect::<BTreeSet<_>>().into_iter().collect();
	let under = crate::store::batch_leaves_under_on(client, &bl_ids).await?;
	let bl_by_id: HashMap<[u8; 32], &BatchLeafRow> = under.iter().map(|(_, bl)| (bl.leaf_id, bl)).collect();
	let round_ids: Vec<i64> = under.iter().map(|(_, bl)| bl.round_id).collect::<BTreeSet<_>>().into_iter().collect();
	if round_ids.is_empty() {
		return Ok(None);
	}
	let rounds: HashMap<i64, RoundRow> = crate::store::rounds_on(client, &round_ids).await?.into_iter().map(|r| (r.round_id, r)).collect();
	let outputs: Vec<(i64, u32)> = under.iter()
		.filter(|(_, bl)| rounds.get(&bl.round_id).is_some_and(|r| matches!(r.state, RoundState::Broadcast | RoundState::Final)))
		.map(|(_, bl)| (bl.round_id, bl.vout))
		.collect::<BTreeSet<_>>().into_iter().collect();
	if outputs.is_empty() {
		return Ok(None);
	}
	let batches: HashMap<(i64, u32), (BatchRow, Vec<BatchLeafRow>)> =
		crate::store::batches_on(client, &outputs).await?.into_iter().map(|(b, l)| ((b.round_id, b.vout), (b, l))).collect();

	let mut checked_nodes: HashSet<((i64, u32), [u8; 32])> = HashSet::new();
	let reads = StepReads { client };
	for (bl_id, node_hash) in &bl_nodes {
		let Some(bl) = bl_by_id.get(bl_id) else { continue };
		let key = ((bl.round_id, bl.vout), *node_hash);
		if !checked_nodes.insert(key) {
			continue;
		}
		let Some((batch, leaves)) = batches.get(&(bl.round_id, bl.vout)) else { continue };
		if !batch.delegated_reclaim {
			continue;
		}
		let slots: Vec<[u8; 32]> = leaves.iter()
			.filter(|l| lowest_of(&l.record) == Some(*node_hash))
			.map(|l| l.leaf_id)
			.collect();
		if slots.is_empty() {
			continue;
		}
		if let Some(after) = reclaim_steps_after_walk(reads, &slots, *node_hash, proposed_inputs, proposed_cost, replay).await? {
			if after > RECLAIM_STEPS {
				return Ok(Some(StepViolation { node: *node_hash, steps: after, limit: RECLAIM_STEPS }));
			}
		}
	}
	Ok(None)
}

/// The coins the consent of `leaf`, a slot of the lowest node whose children
/// hash is `node_hash`, still waits on, once [`can_complete`] holds for that
/// node: down its delegations, each coin nothing has spent, which its holder
/// brings in by refreshing it and releasing the node. A coin given up in a
/// refresh waits on nothing more (its release is recorded, or comes with
/// its participation), and neither does the `htlc-1` leaf of a paid payment
/// out of the tree once its sender released it. `None` when the slot moved
/// into a reassignment on a batch without RECLAIM-D (`delegated` false),
/// where only its owner's own release brings the node back, which can no
/// longer come.
pub fn waiting_on<'a>(store: &'a Store, leaf: [u8; 32], node_hash: [u8; 32], delegated: bool, budget: usize)
	-> Pin<Box<dyn Future<Output = Result<Option<Vec<[u8; 32]>>, StoreError>> + Send + 'a>>
{
	waiting_on_with(Reads::of(store), leaf, node_hash, delegated, budget)
}

/// [`waiting_on`], reading by `reads`.
pub fn waiting_on_with<'a>(reads: Reads<'a>, leaf: [u8; 32], node_hash: [u8; 32], delegated: bool, budget: usize)
	-> Pin<Box<dyn Future<Output = Result<Option<Vec<[u8; 32]>>, StoreError>> + Send + 'a>>
{
	Box::pin(async move {
		if budget == 0 {
			return Ok(None);
		}
		match reads.spent_by(&leaf).await? {
			SpentBy::Reassignment { outputs, .. } => {
				if !delegated {
					return Ok(None);
				}
				let mut out = vec![];
				for (o, _) in outputs {
					match waiting_on_with(reads, o, node_hash, delegated, budget - 1).await? {
						Some(w) => for l in w {
							if !out.contains(&l) {
								out.push(l);
							}
						},
						None => return Ok(None),
					}
				}
				Ok(Some(out))
			},
			SpentBy::Other => Ok(Some(vec![])),
			SpentBy::Nothing => match reads.send_of_leaf(&leaf).await? {
				Some(s) if s.state == SendState::Paid && !reads.paid_send_releases(&leaf, &node_hash).await?.is_empty() => Ok(Some(vec![])),
				_ => Ok(Some(vec![leaf])),
			},
		}
	})
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::collections::{HashMap, HashSet};
	use elements::hashes::Hash;
	use crate::store::{LeafKind, LeafState};

	#[derive(Default)]
	struct MockReads {
		spent: HashMap<[u8; 32], (SpentBy, bool)>,
		delegations: HashMap<[u8; 32], DelegationRow>,
		leaves: HashMap<[u8; 32], LeafRow>,
		releases: HashMap<([u8; 32], [u8; 32]), Vec<HolderReleaseRow>>,
		paid_releases: HashMap<([u8; 32], [u8; 32]), Vec<HolderReleaseRow>>,
		refresh_open: HashSet<[u8; 32]>,
		sends: HashMap<[u8; 32], SendRow>,
		open_locks: HashSet<[u8; 32]>,
		next_id: u32,
	}

	impl MockReads {
		fn id(n: u32) -> [u8; 32] {
			let mut b = [0u8; 32];
			b[..4].copy_from_slice(&n.to_le_bytes());
			b
		}

		fn add_leaf(&mut self, id: [u8; 32], record: Vec<u8>) {
			self.leaves.insert(id, LeafRow {
				leaf_id: id,
				kind: LeafKind::Transfer,
				asset: [1; 32],
				value: 1_000,
				owner_key: [2; 32],
				script_pubkey: vec![],
				hops: 0,
				record,
				state: LeafState::Live,
				spent_by: None,
			});
		}

		fn new_leaf(&mut self) -> [u8; 32] {
			self.next_id += 1;
			let id = Self::id(self.next_id);
			self.add_leaf(id, vec![]);
			id
		}

		fn reassign_with_tid(&mut self, inputs: &[[u8; 32]], outputs_len: usize, delegate: bool, pending_order_delegation: bool)
			-> ([u8; 32], Vec<[u8; 32]>)
		{
			self.next_id += 1;
			let tid = Self::id(self.next_id);
			let mut outs = Vec::with_capacity(outputs_len);
			let mut out_pairs = Vec::with_capacity(outputs_len);
			for _ in 0..outputs_len {
				let oid = self.new_leaf();
				outs.push(oid);
				out_pairs.push((oid, [2; 32]));
			}
			for &inp in inputs {
				self.spent.insert(inp, (SpentBy::Reassignment { transfer_id: tid, outputs: out_pairs.clone() }, pending_order_delegation));
				if delegate {
					self.delegations.insert(inp, DelegationRow { transfer_id: tid, signature: [3; 64] });
				}
			}
			(tid, outs)
		}

		fn reassign_as(&mut self, inputs: &[[u8; 32]], outputs_len: usize, delegate: bool, pending_order_delegation: bool) -> Vec<[u8; 32]> {
			self.reassign_with_tid(inputs, outputs_len, delegate, pending_order_delegation).1
		}

		fn reassign(&mut self, inputs: &[[u8; 32]], outputs_len: usize, delegate: bool) -> Vec<[u8; 32]> {
			self.reassign_as(inputs, outputs_len, delegate, false)
		}

		fn htlc2_lock_record() -> Vec<u8> {
			let secp = elements::secp256k1_zkp::Secp256k1::new();
			let key = elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[2; 32]).unwrap().x_only_public_key().0;
			let refunder = elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[6; 32]).unwrap().x_only_public_key().0;
			let asset = AssetId::from_slice(&[3; 32]).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner: key,
				owner_nonce: [4; 32],
				operator_nonce: [5; 32],
				exit_delay: arca_covenant::RelativeTime::from_units(254).unwrap(),
				asset,
				value: 1_000_000,
				chain: arca_covenant::Chain::new(elements::BlockHash::all_zeros()),
				operator: key,
				landing: None,
			};
			let sig = Signature::from_slice(&[1; 64]).unwrap();
			let pair = arca_covenant::Pair { operator: sig, owner: sig };
			let out = ExplicitOutput::new(asset, 500_000, elements::Script::new());
			let bytes = arca_covenant::CoinRecord::Transfer(Box::new(arca_covenant::transfer::Transfer {
				inputs: vec![arca_covenant::transfer::TransferInput {
					coin: arca_covenant::CoinRecord::Board(board),
					checkpoint_value: 999_000,
					checkpoint: pair,
					reassignment: pair,
					exit: false,
					lock: None,
				}],
				outputs: vec![out],
				index: 0,
				leaf: arca_covenant::NewLeaf { lock_landing: None,
					owner: key,
					owner_nonce: [7; 32],
					creator_nonce: [8; 32],
					exit_delay: arca_covenant::RelativeTime::from_units(254).unwrap(),
					htlc: None,
					landing: None,
					v2: false,
					lock: Some(arca_covenant::LockTerms {
						payment_hash: [9; 32],
						timeout: arca_covenant::MedianTime::from_consensus(1_800_000_000).unwrap(),
						refunder,
						refund_delay: arca_covenant::RelativeTime::from_units(270).unwrap(),
					}),
				},
			})).to_bytes().unwrap();
			assert!(is_lock_record(&bytes), "htlc2_lock_record must decode as an htlc-2 Transfer leaf");
			bytes
		}

		fn fill_rest_record() -> Vec<u8> {
			let key = XOnlyPublicKey::from_slice(&[2; 32]).unwrap();
			let asset = AssetId::from_slice(&[3; 32]).unwrap();
			let board = arca_covenant::BoardRecord {
				template: arca_covenant::Template::Board1,
				owner: key,
				owner_nonce: [4; 32],
				operator_nonce: [5; 32],
				exit_delay: arca_covenant::RelativeTime::from_units(254).unwrap(),
				asset,
				value: 1_000_000,
				chain: arca_covenant::Chain::new(elements::BlockHash::all_zeros()),
				operator: key,
				landing: None,
			};
			let sig = Signature::from_slice(&[1; 64]).unwrap();
			let pair = arca_covenant::Pair { operator: sig, owner: sig };
			let out = ExplicitOutput::new(asset, 500_000, elements::Script::new());
			let bytes = arca_covenant::CoinRecord::Fill(Box::new(arca_covenant::transfer::FillCoin {
				fill: arca_covenant::transfer::OrderFill {
					order: arca_covenant::CoinRecord::Board(board.clone()),
					signature: sig,
					partial: true,
					inputs: vec![arca_covenant::transfer::TransferInput {
						coin: arca_covenant::CoinRecord::Board(board),
						checkpoint_value: 999_000,
						checkpoint: pair,
						reassignment: pair,
						exit: false,
						lock: None,
					}],
					outputs: vec![out.clone(), out],
				},
				index: 1,
				leaf: arca_covenant::transfer::FillLeaf::Rest { owner_nonce: [4; 32] },
			})).to_bytes().unwrap();
			assert!(rests(&bytes), "fill_rest_record must decode as FillLeaf::Rest");
			bytes
		}
	}

	impl WalkReads for &MockReads {
		fn spent_by_step(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<(SpentBy, bool), StoreError>> + Send + '_>> {
			let res = self.spent.get(leaf).cloned().unwrap_or((SpentBy::Nothing, false));
			Box::pin(async move { Ok(res) })
		}

		fn delegation(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<DelegationRow>, StoreError>> + Send + '_>> {
			let res = self.delegations.get(leaf).cloned();
			Box::pin(async move { Ok(res) })
		}

		fn leaf(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<LeafRow>, StoreError>> + Send + '_>> {
			let res = self.leaves.get(leaf).cloned();
			Box::pin(async move { Ok(res) })
		}

		fn holder_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32])
			-> Pin<Box<dyn Future<Output = Result<Vec<HolderReleaseRow>, StoreError>> + Send + '_>>
		{
			let res = self.releases.get(&(*leaf, *node_hash)).cloned().unwrap_or_default();
			Box::pin(async move { Ok(res) })
		}

		fn paid_send_releases(&self, leaf: &[u8; 32], node_hash: &[u8; 32])
			-> Pin<Box<dyn Future<Output = Result<Vec<HolderReleaseRow>, StoreError>> + Send + '_>>
		{
			let res = self.paid_releases.get(&(*leaf, *node_hash)).cloned().unwrap_or_default();
			Box::pin(async move { Ok(res) })
		}

		fn refresh_open(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
			let res = self.refresh_open.contains(leaf);
			Box::pin(async move { Ok(res) })
		}

		fn send_of_leaf(&self, leaf: &[u8; 32]) -> Pin<Box<dyn Future<Output = Result<Option<SendRow>, StoreError>> + Send + '_>> {
			let res = self.sends.get(leaf).cloned();
			Box::pin(async move { Ok(res) })
		}

		fn is_open_lock(&self, leaf: &[u8; 32], record: &[u8]) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + '_>> {
			let res = if !record.is_empty() {
				is_lock_record(record)
			} else {
				self.open_locks.contains(leaf)
			};
			Box::pin(async move { Ok(res) })
		}
	}

	/// Exact boundary: 32 steps is allowed and keeps `can_complete == true`;
	/// 33 steps is refused (yielding `depth_limit` in co-signing) so the node
	/// stays completable.
	#[tokio::test]
	async fn step_bound_allows_32_refuses_33_and_keeps_node_completable() {
		let node = [0xaa; 32];
		let mut m = MockReads::default();
		let slots = [m.new_leaf(), m.new_leaf(), m.new_leaf(), m.new_leaf()];
		// Start: 4 slots = 4 steps.
		// Six 4-output swaps (+4 net each): 4 + 24 = 28 steps.
		let mut live: Vec<[u8; 32]> = slots.to_vec();
		for _ in 0..6 {
			let coin = live.remove(0);
			let outs = m.reassign(&[coin], 4, true);
			live.extend(outs);
		}
		// One more 4-output swap (proposed_cost = 1 + 4 = 5) brings total to 28 - 1 + 5 = 32: allowed!
		let next = live.remove(0);
		let proposed = HashSet::from([next]);
		let after_32 = reclaim_steps_after_walk(&m, &slots, node, &proposed, 5, None).await.unwrap();
		assert_eq!(after_32, Some(RECLAIM_STEPS), "exact 32-step boundary is allowed");
		let outs = m.reassign(&[next], 4, true);
		live.extend(outs);
		assert!(can_complete_walk(&m, &slots, node).await.unwrap(), "node is completable at 32 steps");

		// Any further 1-output reassignment (proposed_cost = 1 + 1 = 2) would bring total to 33 > 32: refused!
		let over = live.remove(0);
		let proposed_over = HashSet::from([over]);
		let after_33 = reclaim_steps_after_walk(&m, &slots, node, &proposed_over, 2, None).await.unwrap();
		assert_eq!(after_33, Some(RECLAIM_STEPS + 1), "33 steps exceeds RECLAIM_STEPS");
		assert!(after_33.unwrap() > RECLAIM_STEPS);
		// Refusing leaves the node completable at 32 steps.
		assert!(can_complete_walk(&m, &slots, node).await.unwrap());
	}

	/// Already-uncompletable nodes (pre-existing > 32 steps, missing
	/// delegation, un-released completed refresh, or spent rest coin) return
	/// `None` and are skipped so users are never stranded on them.
	#[tokio::test]
	async fn already_uncompletable_nodes_are_skipped() {
		let node = [0xbb; 32];

		// 1. Pre-existing tree already past 32 steps (33 steps).
		{
			let mut m = MockReads::default();
			let slots = [m.new_leaf(), m.new_leaf(), m.new_leaf(), m.new_leaf()];
			let mut live = slots.to_vec();
			for _ in 0..7 {
				let c = live.remove(0);
				live.extend(m.reassign(&[c], 4, true));
			}
			let c = live.remove(0);
			live.extend(m.reassign(&[c], 1, true));
			assert!(!can_complete_walk(&m, &slots, node).await.unwrap());
			let proposed = HashSet::from([live[0]]);
			assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &proposed, 5, None).await.unwrap(), None);
		}

		// 2. Sibling slot moved without a delegation.
		{
			let mut m = MockReads::default();
			let slots = [m.new_leaf(), m.new_leaf()];
			let _ = m.reassign(&[slots[0]], 2, false);
			assert!(!can_complete_walk(&m, &slots, node).await.unwrap());
			let proposed = HashSet::from([slots[1]]);
			assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &proposed, 50, None).await.unwrap(), None);
		}

		// 3. Sibling slot completed a refresh with no release.
		{
			let mut m = MockReads::default();
			let slots = [m.new_leaf(), m.new_leaf()];
			m.spent.insert(slots[0], (SpentBy::Other, false));
			assert!(!can_complete_walk(&m, &slots, node).await.unwrap());
			let proposed = HashSet::from([slots[1]]);
			assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &proposed, 50, None).await.unwrap(), None);
		}

		// 4. Sibling slot is a spent FillLeaf::Rest coin.
		{
			let mut m = MockReads::default();
			let slots = [m.new_leaf(), m.new_leaf()];
			let outs = m.reassign(&[slots[0]], 2, true);
			m.leaves.get_mut(&outs[1]).unwrap().record = MockReads::fill_rest_record();
			let _ = m.reassign(&[outs[1]], 1, true);
			assert!(!can_complete_walk(&m, &slots, node).await.unwrap());
			let proposed = HashSet::from([slots[1]]);
			assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &proposed, 50, None).await.unwrap(), None);
		}
	}

	/// Multi-input reassignment spending two coins on the same node counts
	/// `proposed_cost` for each input, and a DAG merge where two slots share
	/// a descendant coin double-counts that coin under each slot (matching
	/// `node_consents`).
	#[tokio::test]
	async fn multi_input_and_dag_merged_slots_count_exact_tree_steps() {
		let node = [0xcc; 32];

		// Multi-input on the same node: 4 slots (4 steps), spending 2 slots
		// together into 4 outputs (proposed_cost = 5): 2 untouched + 5 + 5 = 12.
		let mut m = MockReads::default();
		let slots = [m.new_leaf(), m.new_leaf(), m.new_leaf(), m.new_leaf()];
		let proposed = HashSet::from([slots[0], slots[1]]);
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &proposed, 5, None).await.unwrap(), Some(12));

		// DAG merge: slots 0 and 1 merge into one coin C (1 output).
		// Current steps: slot0 -> C (2) + slot1 -> C (2) + slot2 (1) + slot3 (1) = 6.
		let merged = m.reassign(&[slots[0], slots[1]], 1, true)[0];
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, None).await.unwrap(), Some(6));
		// Spending C into 4 outputs (proposed_cost = 5) costs 1 + 5 = 6 under
		// slot 0 AND 1 + 5 = 6 under slot 1, plus 1 + 1 = 14 total!
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::from([merged]), 5, None).await.unwrap(), Some(14));

		// Push the merged DAG to 26 steps so spending C (+4 per slot = +8 -> 34 > 32)
		// is refused even though +4 alone would look like 30 <= 32.
		let mut live = vec![slots[2], slots[3]];
		for _ in 0..5 {
			let c = live.remove(0);
			live.extend(m.reassign(&[c], 4, true));
		}
		// Now: 6 + 5*4 = 26 steps.
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, None).await.unwrap(), Some(26));
		// Spending `merged` with 3 outputs (cost = 4, net +3 per slot = +6 -> 32): allowed.
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::from([merged]), 4, None).await.unwrap(), Some(32));
		// Spending `merged` with 4 outputs (cost = 5, net +4 per slot = +8 -> 34): refused!
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::from([merged]), 5, None).await.unwrap(), Some(34));
	}

	/// Lock-output `+1` reserve ensures a lock's subsequent 1-in -> 1-out
	/// claim or refund fits within 32 steps.
	#[tokio::test]
	async fn lock_output_reserve_leaves_room_for_ending() {
		let node = [0xdd; 32];
		let mut m = MockReads::default();
		let slots = [m.new_leaf(), m.new_leaf(), m.new_leaf(), m.new_leaf()];
		// Reach 29 steps: 4 + 6*4 = 28, then one 1-output move (+1) = 29.
		let mut live = slots.to_vec();
		for _ in 0..6 {
			let c = live.remove(0);
			live.extend(m.reassign(&[c], 4, true));
		}
		let c = live.remove(0);
		live.extend(m.reassign(&[c], 1, true));
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, None).await.unwrap(), Some(29));

		// Creating 1 lock + 1 change (outputs = 2, lock_reserve = 1 -> cost = 4):
		// 29 - 1 + 4 = 32 <= 32: allowed!
		let target = live[0];
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::from([target]), 4, None).await.unwrap(), Some(32));

		// Add 1 more step (total 30): now creating 1 lock + 1 change (cost = 4)
		// projects 30 - 1 + 4 = 33 > 32: refused, whereas a plain 2-output
		// transfer (cost = 3) projects 30 - 1 + 3 = 32: allowed!
		let c2 = live.remove(1);
		live.extend(m.reassign(&[c2], 1, true));
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::from([target]), 3, None).await.unwrap(), Some(32));
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::from([target]), 4, None).await.unwrap(), Some(33));
	}

	/// Persistent open `htlc-2` lock `+1` reserve in `reach_steps`: once a lock
	/// is created on a 29-step node (actual 31, effective 32 via open lock's
	/// `after = 2`), a subsequent 1-output transfer on a sibling coin projects
	/// 33 > 32 and is refused (both while the lock is pending with empty
	/// record in `swap_lock` and once signed with an `htlc-2` `CoinRecord`).
	/// Once the lock is claimed (1-in -> 1-out), actual steps = 32 and
	/// `can_complete` remains true.
	#[tokio::test]
	async fn open_htlc2_lock_persists_reserve_across_subsequent_sibling_transfers() {
		let node = [0xd1; 32];
		let mut m = MockReads::default();
		let slots = [m.new_leaf(), m.new_leaf(), m.new_leaf(), m.new_leaf()];
		// Reach 29 steps: 4 + 6*4 + 1 = 29.
		let mut live = slots.to_vec();
		for _ in 0..6 {
			let c = live.remove(0);
			live.extend(m.reassign(&[c], 4, true));
		}
		let c = live.remove(0);
		live.extend(m.reassign(&[c], 1, true));
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, None).await.unwrap(), Some(29));

		// Create 1 lock + 1 change (actual steps become 31).
		let target = live.remove(0);
		let sibling = live[0];
		let outs = m.reassign(&[target], 2, true);
		let lock_leaf = outs[0];
		// Case 1: pending ('recorded') lock — record is empty, tracked via swap_lock.
		m.open_locks.insert(lock_leaf);
		assert!(can_complete_walk(&m, &slots, node).await.unwrap(), "node is completable at 31 actual steps");
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, None).await.unwrap(), Some(32),
			"pending open lock reserves +1 in after (31 actual -> 32 effective)");
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::from([sibling]), 2, None).await.unwrap(), Some(33),
			"sibling 1-output transfer cannot steal pending open lock's reserved step (33 > 32)");

		// Case 2: signed lock — leaf.record carries CoinRecord::Transfer with lock.is_some().
		m.open_locks.clear();
		m.leaves.get_mut(&lock_leaf).unwrap().record = MockReads::htlc2_lock_record();
		assert!(can_complete_walk(&m, &slots, node).await.unwrap());
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, None).await.unwrap(), Some(32),
			"signed open lock reserves +1 in after (31 actual -> 32 effective)");
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::from([sibling]), 2, None).await.unwrap(), Some(33),
			"sibling 1-output transfer cannot steal signed open lock's reserved step (33 > 32)");
		// Non-pure lock ending (2 plain outputs, cost = 3) is also refused (31 - 1 + 3 = 33 > 32).
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::from([lock_leaf]), 3, None).await.unwrap(), Some(33));

		// Claim the lock (1-in -> 1-out plain): actual steps = 32, can_complete == true!
		let _claimed = m.reassign(&[lock_leaf], 1, true);
		assert!(can_complete_walk(&m, &slots, node).await.unwrap(), "claimed lock lands cleanly at 32 steps");
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, None).await.unwrap(), Some(32));
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::from([sibling]), 2, None).await.unwrap(), Some(33));
	}

	/// Adding a new delegation on replay of an unsigned transfer is checked
	/// against `RECLAIM_STEPS`: refusing when it would push a completable node
	/// past 32 steps (including open-lock reserve and multi-input staggered
	/// replays), allowing when it stays <= 32, and treating an already-stored
	/// delegation as an idempotent no-op.
	#[tokio::test]
	async fn replay_adding_delegation_is_bounded_and_stored_replay_is_idempotent() {
		let node = [0xd2; 32];

		// 1. Single-input unsigned transfer recorded WITHOUT delegation on a
		// 30-step node into 4 outputs: replay adding delegation projects 34 > 32.
		{
			let mut m = MockReads::default();
			let slots = [m.new_leaf(), m.new_leaf(), m.new_leaf(), m.new_leaf()];
			let mut live = slots.to_vec();
			for _ in 0..6 {
				let c = live.remove(0);
				live.extend(m.reassign(&[c], 4, true));
			}
			for _ in 0..2 {
				let c = live.remove(0);
				live.extend(m.reassign(&[c], 1, true));
			}
			// Now 30 steps. Record unsigned 4-output transfer WITHOUT delegation.
			let x = live.remove(0);
			let (tid, _outs) = m.reassign_with_tid(&[x], 4, false, false);
			assert!(!can_complete_walk(&m, &slots, node).await.unwrap(), "un-delegated spend looks uncompletable");
			let newly = HashSet::from([x]);
			let after = reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, Some((tid, &newly))).await.unwrap();
			assert_eq!(after, Some(34), "replay adding delegation must be caught as 34 > 32");
		}

		// 2. Unsigned transfer recorded WITHOUT delegation creating 1 lock + 1
		// change on a 30-step node: replay adding delegation projects 33 > 32.
		{
			let mut m = MockReads::default();
			let slots = [m.new_leaf(), m.new_leaf(), m.new_leaf(), m.new_leaf()];
			let mut live = slots.to_vec();
			for _ in 0..6 {
				let c = live.remove(0);
				live.extend(m.reassign(&[c], 4, true));
			}
			for _ in 0..2 {
				let c = live.remove(0);
				live.extend(m.reassign(&[c], 1, true));
			}
			let x = live.remove(0);
			let (tid, outs) = m.reassign_with_tid(&[x], 2, false, false);
			m.open_locks.insert(outs[0]);
			let newly = HashSet::from([x]);
			let after = reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, Some((tid, &newly))).await.unwrap();
			assert_eq!(after, Some(33), "replay adding delegation includes open lock reserve (33 > 32)");
		}

		// 3. Staggered 2-input unsigned transfer on a 30-step node: input A
		// already has a delegation stored while input B is added on a later
		// replay -> total projects 30 - 2 + 4 + 4 = 36 > 32, NOT skipped as
		// uncompletable!
		{
			let mut m = MockReads::default();
			let slots = [m.new_leaf(), m.new_leaf(), m.new_leaf(), m.new_leaf()];
			let mut live = slots.to_vec();
			for _ in 0..6 {
				let c = live.remove(0);
				live.extend(m.reassign(&[c], 4, true));
			}
			for _ in 0..2 {
				let c = live.remove(0);
				live.extend(m.reassign(&[c], 1, true));
			}
			let a = live.remove(0);
			let b = live.remove(0);
			let (tid, _outs) = m.reassign_with_tid(&[a, b], 3, false, false);
			// Input A's delegation already stored; now replay supplies B's.
			m.delegations.insert(a, DelegationRow { transfer_id: tid, signature: [3; 64] });
			let newly = HashSet::from([b]);
			let after = reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, Some((tid, &newly))).await.unwrap();
			assert_eq!(after, Some(36), "staggered 2-input replay must not bypass step check (36 > 32)");
		}

		// 4. Unsigned transfer on a 28-step node into 4 outputs: replay adding
		// delegation reaches 32 <= 32 (allowed), and once stored, replaying is
		// an idempotent no-op with `can_complete == true`.
		{
			let mut m = MockReads::default();
			let slots = [m.new_leaf(), m.new_leaf(), m.new_leaf(), m.new_leaf()];
			let mut live = slots.to_vec();
			for _ in 0..6 {
				let c = live.remove(0);
				live.extend(m.reassign(&[c], 4, true));
			}
			let x = live.remove(0);
			let (tid, _outs) = m.reassign_with_tid(&[x], 4, false, false);
			let newly = HashSet::from([x]);
			let after = reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, Some((tid, &newly))).await.unwrap();
			assert_eq!(after, Some(32), "replay staying within 32 steps is allowed");
			// Store the delegation: now already recorded -> idempotent no-op.
			m.delegations.insert(x, DelegationRow { transfer_id: tid, signature: [3; 64] });
			assert!(can_complete_walk(&m, &slots, node).await.unwrap());
			let empty = HashSet::new();
			assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, Some((tid, &empty))).await.unwrap(), Some(32));
		}
	}

	/// Two-argument PostgreSQL advisory lock key derivation sorts and
	/// deduplicates `i32` keys in strictly ascending order (including negative
	/// keys from high-bit hashes) under the dedicated `RECLAIM_LOCK_NS`.
	#[test]
	fn reclaim_advisory_keys_are_strictly_ascending_and_unique() {
		assert_eq!(RECLAIM_LOCK_NS, 0x5243_4C4D);
		let mut hi = [0u8; 32];
		hi[..4].copy_from_slice(&(-5_i32).to_le_bytes());
		let mut zero = [0u8; 32];
		zero[..4].copy_from_slice(&0_i32.to_le_bytes());
		let mut pos = [0u8; 32];
		pos[..4].copy_from_slice(&42_i32.to_le_bytes());
		let mut same_prefix = [0xffu8; 32];
		same_prefix[..4].copy_from_slice(&42_i32.to_le_bytes());

		let keys = reclaim_advisory_keys(&[pos, zero, hi, same_prefix, zero, hi]);
		assert_eq!(keys, vec![-5, 0, 42]);
		assert!(keys.windows(2).all(|w| w[0] < w[1]), "keys must be strictly ascending");
		assert_eq!(reclaim_advisory_keys(&[]), Vec::<i32>::new());
	}

	/// An order coin filled via `Orders::fill` whose maker has not yet called
	/// `Orders::delegate` is still counted in `reclaim_steps_after_walk`, so a
	/// second fill or transfer on the same node cannot race past 32 steps.
	#[tokio::test]
	async fn pending_order_fill_delegation_is_counted_before_maker_delegates() {
		let node = [0xee; 32];
		let mut m = MockReads::default();
		let slots = [m.new_leaf(), m.new_leaf(), m.new_leaf(), m.new_leaf()];
		// Slot 0 is a resting order filled into 3 outputs (+3 net -> 7 steps),
		// with no delegation row yet (maker offline).
		let _fill_outs = m.reassign_as(&[slots[0]], 3, false, true);
		// Push the other slots by 6 four-output swaps (+24 -> 31 steps total).
		let mut live = vec![slots[1], slots[2], slots[3]];
		for _ in 0..6 {
			let c = live.remove(0);
			live.extend(m.reassign(&[c], 4, true));
		}
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::new(), 1, None).await.unwrap(), Some(31));
		// Another 2-output move (+2 net -> 33 > 32) is caught even before the maker delegates!
		assert_eq!(reclaim_steps_after_walk(&m, &slots, node, &HashSet::from([live[0]]), 3, None).await.unwrap(), Some(33));
	}

	/// `NodeStepLocks` acquires stripes in sorted ascending deduplicated order
	/// so overlapping reversed node lists never deadlock and serialize cleanly.
	#[tokio::test]
	async fn node_step_locks_acquire_in_sorted_order_without_deadlock() {
		let locks = std::sync::Arc::new(NodeStepLocks::new());
		let a = [0x01; 32];
		let b = [0x02; 32];
		let c = [0x03; 32];
		let l1 = locks.clone();
		let l2 = locks.clone();
		let t1 = tokio::spawn(async move {
			for _ in 0..50 {
				let _g = l1.lock_all(&[c, a, b, a]).await;
				tokio::task::yield_now().await;
			}
		});
		let t2 = tokio::spawn(async move {
			for _ in 0..50 {
				let _g = l2.lock_all(&[b, c, a, b]).await;
				tokio::task::yield_now().await;
			}
		});
		tokio::time::timeout(std::time::Duration::from_secs(5), async {
			t1.await.unwrap();
			t2.await.unwrap();
		}).await.expect("striped locks must not deadlock");
	}

	/// `node_consents_walk` resolves direct releases, nested multi-hop
	/// delegations, paid lightning sends, resting-order refusals (on both
	/// `SpentBy::Other` and `SpentBy::Reassignment`), mismatched delegations,
	/// and exact subtree/node step-budget boundaries identically to `consent`.
	#[tokio::test]
	async fn node_consents_walk_covers_delegation_paid_send_rest_and_budget() {
		let node = [0xdd; 32];
		let key = XOnlyPublicKey::from_slice(&[2; 32]).unwrap();
		let sig_del = Signature::from_slice(&[3; 64]).unwrap();
		let sig_rel1 = Signature::from_slice(&[4; 64]).unwrap();
		let sig_rel2 = Signature::from_slice(&[5; 64]).unwrap();
		let sig_paid = Signature::from_slice(&[6; 64]).unwrap();
		let conn_a = [0x11; 32];
		let conn_b = [0x22; 32];
		let conn_c = [0x33; 32];

		let mut m = MockReads::default();
		let s0 = m.new_leaf();
		let s1 = m.new_leaf();
		let s2 = m.new_leaf();
		// Slot 0: 2-hop nested delegation (s0 -> mid -> [leaf_a, leaf_b]),
		// totaling 4 RECLAIM-D steps (1 + 1 + 1 + 1).
		let hop1 = m.reassign(&[s0], 1, true);
		let mid = hop1[0];
		let outs = m.reassign(&[mid], 2, true);
		m.spent.insert(outs[0], (SpentBy::Other, false));
		m.spent.insert(outs[1], (SpentBy::Other, false));
		m.releases.insert((outs[0], node), vec![
			HolderReleaseRow { round_id: 1, connector_asset: conn_a, signature: [9; 64] },
			HolderReleaseRow { round_id: 2, connector_asset: conn_a, signature: [4; 64] },
		]);
		m.releases.insert((outs[1], node), vec![
			HolderReleaseRow { round_id: 3, connector_asset: conn_b, signature: [5; 64] },
		]);
		// Slot 1: direct refresh release (1 step).
		m.spent.insert(s1, (SpentBy::Other, false));
		m.releases.insert((s1, node), vec![
			HolderReleaseRow { round_id: 4, connector_asset: conn_b, signature: [5; 64] },
		]);
		// Slot 2: unspent htlc-1 leaf paid out of the tree with a final paid_send_release (1 step).
		m.sends.insert(s2, SendRow {
			payment_hash: [0x77; 32],
			asset: [1; 32],
			invoice: "lnseq1...".into(),
			amount: 1_000,
			fee: 10,
			transfer_id: [0x88; 32],
			htlc_leaf_id: s2,
			state: SendState::Paid,
			preimage: Some([0x99; 32]),
			reason: None,
			retry_seconds: None,
		});
		m.paid_releases.insert((s2, node), vec![
			HolderReleaseRow { round_id: 5, connector_asset: conn_c, signature: [6; 64] },
		]);

		let slots = [(s0, key), (s1, key), (s2, key)];
		let got = node_consents_walk(&m, &slots, node).await.unwrap().expect("all three slots consent");
		assert_eq!(got, vec![
			Consent::Delegation {
				key,
				sig: sig_del,
				to: vec![Consent::Delegation {
					key,
					sig: sig_del,
					to: vec![
						Consent::Release { leaf_id: outs[0], key, sig: sig_rel1, round_id: 2, connector: AssetId::from_slice(&conn_a).unwrap() },
						Consent::Release { leaf_id: outs[1], key, sig: sig_rel2, round_id: 3, connector: AssetId::from_slice(&conn_b).unwrap() },
					],
				}],
			},
			Consent::Release { leaf_id: s1, key, sig: sig_rel2, round_id: 4, connector: AssetId::from_slice(&conn_b).unwrap() },
			Consent::Release { leaf_id: s2, key, sig: sig_paid, round_id: 5, connector: AssetId::from_slice(&conn_c).unwrap() },
		]);

		// Exact subtree step-budget boundary on 2-hop slot s0 (requires 4 steps).
		assert!(consent_walk(&m, s0, key, node, 4).await.unwrap().is_some());
		assert_eq!(consent_walk(&m, s0, key, node, 3).await.unwrap(), None);
		assert_eq!(consent_walk(&m, s1, key, node, 0).await.unwrap(), None);

		// Unpaid lightning send refuses consent.
		m.sends.get_mut(&s2).unwrap().state = SendState::Paying;
		assert_eq!(node_consents_walk(&m, &slots, node).await.unwrap(), None);
		m.sends.get_mut(&s2).unwrap().state = SendState::Paid;

		// Order resting again after fill refuses consent on BOTH SpentBy::Other and SpentBy::Reassignment.
		m.add_leaf(s1, MockReads::fill_rest_record());
		assert_eq!(node_consents_walk(&m, &slots, node).await.unwrap(), None);
		m.add_leaf(s1, vec![]);
		m.add_leaf(s0, MockReads::fill_rest_record());
		assert_eq!(node_consents_walk(&m, &slots, node).await.unwrap(), None);
		m.add_leaf(s0, vec![]);

		// Mismatched delegation transfer_id refuses consent.
		m.delegations.get_mut(&s0).unwrap().transfer_id = [0xff; 32];
		assert_eq!(node_consents_walk(&m, &slots, node).await.unwrap(), None);

		// Cumulative multi-slot budget boundary: 32 steps succeeds, 33 steps fails.
		let mut mb = MockReads::default();
		let bslots = [mb.new_leaf(), mb.new_leaf(), mb.new_leaf(), mb.new_leaf()];
		let mut live = bslots.to_vec();
		for _ in 0..7 {
			let c = live.remove(0);
			live.extend(mb.reassign(&[c], 4, true));
		}
		// 4 + 7*4 = 32 steps total; give every terminal leaf a release.
		for &l in &live {
			mb.spent.insert(l, (SpentBy::Other, false));
			mb.releases.insert((l, node), vec![
				HolderReleaseRow { round_id: 1, connector_asset: conn_a, signature: [4; 64] },
			]);
		}
		let bslot_pairs: Vec<_> = bslots.iter().map(|&l| (l, key)).collect();
		assert!(node_consents_walk(&mb, &bslot_pairs, node).await.unwrap().is_some(), "32 steps fits RECLAIM_STEPS");
		// One more 1-output delegation pushes total to 33 > RECLAIM_STEPS => None.
		let extra = mb.reassign(&[live[0]], 1, true);
		mb.spent.insert(extra[0], (SpentBy::Other, false));
		mb.releases.insert((extra[0], node), vec![
			HolderReleaseRow { round_id: 1, connector_asset: conn_a, signature: [4; 64] },
		]);
		assert_eq!(node_consents_walk(&mb, &bslot_pairs, node).await.unwrap(), None, "33 steps exceeds RECLAIM_STEPS");
	}
}
