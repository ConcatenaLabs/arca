//! The supervised profile: an asset whose issuer can freeze holdings by
//! consensus rule, served so that a frozen holder can neither move nor
//! escape.
//!
//! A supervised asset is one the node lists in `getsupervisedassets`: its
//! supervision descriptor is committed in the asset id at issuance, so it can
//! never be added or removed, and the operator serves such an asset under
//! this profile whatever its configuration says ([`crate::server`] reads it
//! from the node at start and at every reload). A freeze binds only
//! single-owner spends (P2WPKH, a taproot key path), and every Arca output is
//! spent by a script path, so a freeze never reaches the tree. The profile
//! brings it back to the holder:
//!
//! - every leaf of the asset, in a batch, a board or a reassignment, is a
//!   landing leaf (`arca_covenant::landing`), whose exit pays only P2WPKH of
//!   the owner's own landing key, explicitly in the asset, all but the
//!   published allowance: `landing-2`, landing at the output of its own
//!   index, or `landing-1`, landing at output 0, while the operator makes
//!   it (`landing_2_only` off); no other template holds it. Every output of every
//!   transaction that moves it is explicit, as consensus requires;
//! - the operator mirrors freezes: before it co-signs anything that spends a
//!   coin of the asset it asks its node whether the coin's landing is frozen,
//!   or the asset paused ([`check`]), and refuses (`frozen`) while it is. A
//!   freeze binds here as soon as its record is in a block of the operator's
//!   node; a lifting binds only once the block at which the node first showed
//!   the target free is final (a hold, kept in the database), so an
//!   anchor-driven reorganisation that restores the freeze on the chain
//!   finds it still held here. The operator reads every freeze and pause of
//!   the assets it serves after each pass over the chain ([`observe`]), not
//!   only when a coin is asked about, so a freeze no request met while it
//!   lasted is held to its final lifting all the same;
//! - what stays the holder's: its coin leaves the tree by its landing, an
//!   unroll and an exit by script paths that confirm under any freeze, into
//!   its own key, where the freeze binds on the chain.
//!
//! The node is asked about a landing's P2WPKH only, never about an Arca
//! script: `isassetfrozen` says frozen for an Arca script once it is named in
//! a record or the asset is paused, although its script-path spends confirm,
//! so reading that flag would stop the operator answering exits or sweeping
//! where nothing is stuck.

use std::sync::Arc;

use elements::AssetId;

use arca_covenant::{CoinRecord, LandingTerms, LeafId};

use crate::chain::{ChainError, FinalityService};
use crate::params::Params;
use crate::store::{BlockRow, HoldRow, Store, StoreError};

/// The refusal code of a co-signature refused for a freeze.
pub const FROZEN: &str = "frozen";

/// The hold target of an asset's pause, which freezes every holder.
pub const PAUSE: [u8; 32] = [0; 32];

/// Why a coin's holder is frozen in the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Freeze {
	/// A freeze record names the coin's landing.
	Named,
	/// The asset is paused: every single-owner holding of it is frozen.
	Paused,
	/// The node shows the landing free since the block at this height, which
	/// is not final yet: the freeze binds until it is.
	Lifting { height: u64 },
}

impl std::fmt::Display for Freeze {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		match self {
			Freeze::Named => write!(f, "a freeze record of the asset's issuer names its landing"),
			Freeze::Paused => write!(f, "the asset's issuer has paused it, freezing every holding of it"),
			Freeze::Lifting { height } => write!(f, "its freeze is lifted on the chain, as the operator's node has shown since block {}, \
				and the operator takes the lifting only once that block is final (certified, its anchor buried), as an anchor \
				reorganisation could restore it", height),
		}
	}
}

/// Why the supervised profile refuses a coin.
#[derive(Debug, thiserror::Error)]
pub enum SupervisionError {
	#[error("coin {leaf} of supervised asset {asset} is frozen: {why}. Its landing, P2WPKH {program}, is where its exit pays: \
		the operator co-signs nothing that spends the coin (no transfer, swap, refresh, offboard, take, fill, distribution, plan or \
		Lightning payment), and its holder takes it home by its landing, where it stays frozen until the issuer lifts the freeze")]
	Frozen { leaf: LeafId, asset: AssetId, program: String, why: Freeze },
	#[error("landing P2WPKH {program} of supervised asset {asset} is frozen: {why}. The operator co-signs no leaf or payment into \
		a frozen landing")]
	FrozenProgram { asset: AssetId, program: String, why: Freeze },
	#[error("coin {leaf} of supervised asset {asset} is not a landing leaf: a supervised asset is held in the tree in landing \
		leaves only")]
	NotLanding { leaf: LeafId, asset: AssetId },
	#[error("the node: {0}")]
	Chain(String),
	#[error(transparent)]
	Store(#[from] StoreError),
}

impl From<ChainError> for SupervisionError {
	fn from(e: ChainError) -> SupervisionError {
		SupervisionError::Chain(e.to_string())
	}
}

impl SupervisionError {
	pub fn code(&self) -> &'static str {
		match self {
			SupervisionError::Store(e) if e.is_busy() => "busy",
			SupervisionError::Frozen { .. } | SupervisionError::FrozenProgram { .. } => "frozen",
			SupervisionError::NotLanding { .. } => "out_of_bounds",
			SupervisionError::Chain(_) => "not_synced",
			SupervisionError::Store(_) => "internal",
		}
	}
}

fn hex(b: &[u8]) -> String {
	b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// Checks every coin `leaves` names against the freeze, before anything else
/// about a request that gives them up: a coin of a supervised asset whose
/// holder is frozen is refused ([`check`]). A coin the server does not know,
/// or of an asset it does not serve supervised, passes here and meets the
/// rest of the request's checks.
pub async fn gate(store: &Store, finality: &FinalityService, params: &Params, leaves: &[LeafId]) -> Result<(), SupervisionError> {
	let inputs: Vec<(LeafId, Option<arca_covenant::LockSpend>)> = leaves.iter().map(|id| (*id, None)).collect();
	gate_inputs(store, finality, params, &inputs).await
}

/// [`gate`], aware of which path an `htlc-4` lock input is spent by: a claim
/// (`LockSpend::Claim`) checks the payee's landing `P_Q`, while a refund
/// (`LockSpend::Refund`) checks the payer's landing `P_P`, so freezing one
/// counterparty mid-flight never traps the unfrozen counterparty off-chain.
pub async fn gate_inputs(store: &Store, finality: &FinalityService, params: &Params,
	inputs: &[(LeafId, Option<arca_covenant::LockSpend>)]) -> Result<(), SupervisionError>
{
	for (id, lock_spend) in inputs {
		let row = match store.leaf(&id.0).await? {
			Some(r) => r,
			None => continue,
		};
		let asset = AssetId::from_byte_array(row.asset);
		if params.supervised(&asset).is_none() {
			continue;
		}
		let rec = CoinRecord::from_bytes(&row.record).ok();
		let (landing, extra_landing) = match (&rec, lock_spend) {
			(Some(r), Some(arca_covenant::LockSpend::Refund)) => (r.refund_landing().or_else(|| r.landing()), None),
			(Some(r), Some(arca_covenant::LockSpend::Claim { .. })) => (r.landing(), None),
			// Without an explicit lock spend path, fail closed on both payee
			// and payer landings for an `htlc-4` lock coin.
			(Some(r), None) => (r.landing(), r.refund_landing()),
			(None, spend) if row.record.is_empty() && !matches!(spend, Some(arca_covenant::LockSpend::Refund)) => {
				let l = match store.batch_leaf(&id.0).await? {
					Some(bl) => match bl.kind {
						arca_covenant::BatchKind::Tree => match arca_covenant::LeafRecord::from_bytes(&bl.record) {
							Ok(r) => r.leaf().landing,
							Err(e) => {
								log::warn!("supervision: batch leaf {} record could not be decoded: {}", id, e);
								None
							},
						},
						arca_covenant::BatchKind::Accumulator => match arca_covenant::AccumulatorRecord::from_bytes(&bl.record) {
							Ok(r) => r.leaf().landing,
							Err(e) => {
								log::warn!("supervision: batch accumulator {} record could not be decoded: {}", id, e);
								None
							},
						},
					},
					None => None,
				};
				(l, None)
			},
			(None, _) => (None, None),
		};
		check(store, finality, id, asset, landing.as_ref()).await?;
		if let Some(extra) = extra_landing.as_ref() {
			check(store, finality, id, asset, Some(extra)).await?;
		}
	}
	Ok(())
}

/// Whether the landing `program` of `asset` is frozen in the tree now: no-op
/// when the operator does not serve `asset` supervised; otherwise enforces
/// the same node query and finality-gated `supervision_hold` rules as [`check`].
pub async fn check_program(store: &Store, finality: &FinalityService, params: &Params, asset: AssetId, program: &[u8; 20])
	-> Result<(), SupervisionError>
{
	if params.supervised(&asset).is_none() {
		return Ok(());
	}
	match check_landing_program(store, finality, asset, program).await? {
		None => Ok(()),
		Some(why) => Err(SupervisionError::FrozenProgram { asset, program: hex(program), why }),
	}
}

/// Whether the holder of coin `leaf`, of the supervised asset `asset`,
/// landing at `landing`, is frozen in the tree now: see the [module
/// documentation](self). Frozen while the node shows the landing frozen or
/// the asset paused, and while a hold on the landing or on the asset's pause
/// waits for its lifting to be final.
pub async fn check(store: &Store, finality: &FinalityService, leaf: &LeafId, asset: AssetId, landing: Option<&LandingTerms>)
	-> Result<(), SupervisionError>
{
	let terms = landing.ok_or(SupervisionError::NotLanding { leaf: *leaf, asset })?;
	match check_landing_program(store, finality, asset, &terms.program).await? {
		None => Ok(()),
		Some(why) => Err(SupervisionError::Frozen { leaf: *leaf, asset, program: hex(&terms.program), why }),
	}
}

async fn check_landing_program(store: &Store, finality: &FinalityService, asset: AssetId, program: &[u8; 20])
	-> Result<Option<Freeze>, SupervisionError>
{
	use elements::hashes::Hash as _;
	let asset_bytes = asset.into_inner().to_byte_array();
	let script = arca_covenant::landing::landing_script_pubkey(program);
	let (tip_before, status, tip_after) = finality.call(move |c| {
		let before = c.tip()?;
		let st = c.freeze_status(&asset, &script)?;
		let after = c.tip()?;
		Ok((before, st, after))
	}).await?;
	let target = status.target.ok_or_else(|| SupervisionError::Chain("the node named no targethash for the landing".into()))?;
	let tip = store.tip_block().await?.ok_or_else(|| SupervisionError::Chain("the server follows no block yet".into()))?;
	if status.paused {
		store.hold_frozen(&asset_bytes, &PAUSE, tip.height).await?;
		return Ok(Some(Freeze::Paused));
	}
	if status.frozen {
		store.hold_frozen(&asset_bytes, &target, tip.height).await?;
		return Ok(Some(Freeze::Named));
	}
	let tip_aligned = tip_before == tip_after && tip.hash == tip_before.to_byte_array();
	for t in [PAUSE, target] {
		if let Some(hold) = store.supervision_hold(&asset_bytes, &t).await? {
			if !tip_aligned {
				return Ok(Some(Freeze::Lifting { height: hold.lifted.map_or(tip.height, |(_, h)| h) }));
			}
			if let Some(height) = lifting(store, finality, &hold, &tip).await? {
				return Ok(Some(Freeze::Lifting { height }));
			}
		}
	}
	Ok(None)
}

/// Moves the hold `h` on, its target shown free at `tip`: its lifting
/// counted from the tip the first time, the hold dropped once that block is
/// final. The height its lifting counts from while the hold binds; `None`
/// once it is dropped.
async fn lifting(store: &Store, finality: &FinalityService, h: &HoldRow, tip: &BlockRow) -> Result<Option<u64>, SupervisionError> {
	match h.lifted {
		None => {
			store.hold_lifted_at(&h.asset, &h.target, &tip.hash, tip.height).await?;
			Ok(Some(tip.height))
		},
		Some((hash, height)) => match finality.block_final(&hash).await.map_err(|e| SupervisionError::Chain(e.to_string()))? {
			Some(true) => {
				store.drop_hold(&h.asset, &h.target).await?;
				log::info!("supervision: the {} of asset {} is lifted, final since block {}",
					if h.target == PAUSE { "pause".to_string() } else { format!("freeze of target {}", hex(&h.target)) },
					AssetId::from_byte_array(h.asset), height);
				Ok(None)
			},
			Some(false) => Ok(Some(height)),
			// The block that showed it free left the chain: the lifting starts
			// again at the tip.
			None => {
				store.hold_lifted_at(&h.asset, &h.target, &tip.hash, tip.height).await?;
				Ok(Some(tip.height))
			},
		},
	}
}

/// The operator's watch on its node, after each pass over the chain: every
/// script a freeze record of each of `assets` names now, and each one's
/// pause, held; every hold the node no longer shows frozen moved on
/// ([`lifting`]). A freeze that lasts from one pass to the next is held
/// to its final lifting whether or not any coin was asked about while it
/// lasted.
pub async fn observe(store: &Store, finality: &FinalityService, assets: &[AssetId]) -> Result<(), SupervisionError> {
	use elements::hashes::Hash as _;
	if assets.is_empty() {
		return Ok(());
	}
	let Some(tip) = store.tip_block().await? else { return Ok(()) };
	let (list_before, listed, list_after) = finality.call(|c| {
		let before = c.tip()?;
		let ls = c.supervised_assets()?;
		let after = c.tip()?;
		Ok((before, ls, after))
	}).await?;
	let list_aligned = list_before == list_after && tip.hash == list_before.to_byte_array();
	for asset in assets {
		let a = asset.into_inner().to_byte_array();
		let id = *asset;
		let (f_before, mut frozen, f_after) = finality.call(move |c| {
			let before = c.tip()?;
			let fr = c.asset_freezes(&id)?;
			let after = c.tip()?;
			Ok((before, fr, after))
		}).await?;
		if listed.iter().any(|s| s.asset == *asset && s.paused) {
			frozen.push(PAUSE);
		}
		for t in &frozen {
			store.hold_frozen(&a, t, tip.height).await?;
		}
		if list_aligned && f_before == f_after && tip.hash == f_before.to_byte_array() {
			for h in store.supervision_holds_of(&a).await? {
				if !frozen.contains(&h.target) {
					lifting(store, finality, &h, &tip).await?;
				}
			}
		}
	}
	Ok(())
}

/// The supervised assets among `served`, as the node lists them now.
pub async fn supervised_among(finality: &Arc<FinalityService>, served: &[AssetId]) -> Result<Vec<AssetId>, ChainError> {
	let listed = finality.call(|c| c.supervised_assets()).await?;
	Ok(served.iter().copied().filter(|a| listed.iter().any(|s| s.asset == *a)).collect())
}
