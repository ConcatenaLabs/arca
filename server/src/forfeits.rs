//! The forfeit swap: an owner hands over the forfeits of the coins it gave up
//! and gets the preimage that completes its new leaves; then it releases the
//! lowest nodes (or the accumulator slots) of the coins it gave up.
//!
//! `forfeit_leaves` is accepted only for a participation in a round the
//! finality service calls final, or for one that gives up coins in a round
//! held for its forfeits and not broadcast yet ([`Store::round_held`]): a
//! round that fills on-chain orders pays its makers on the chain from the
//! operator's coins, and a batch without a sweep has nothing to take back a
//! new leaf whose owner never hands its forfeit over, so such a round goes
//! out only once every participation in it has handed over its forfeits (the
//! owner's halves, which are all the operator needs to complete them; the
//! signer is asked for its half once the node holds an operator-only round
//! in its mempool or a block, and only once a round with an external input
//! such as an order fill or mint limiter is final), and the preimage
//! goes out once it is final, as for
//! any participation. The forfeits must
//! be exactly the coins the
//! participation gave up, one each, and the server verifies every one against
//! the forfeit it builds itself ([`Forfeit::new`]) from what it chose: the
//! participation's unlock hash, the connector asset of its round's connector
//! output (`M`, which exists only while that round is in the chain), the
//! coin's own leaf id (so no two forfeits can share an output), and the
//! refund delay and margin it published with the participation. A forfeit
//! signed for another hash, another round's connector, another coin, or with
//! another delay or margin, does not verify. Every coin given up must still
//! pass the coin check (nothing of its lineage on the chain, its boards
//! credited and unspent): a coin already on its way out on the chain is not
//! taken in exchange for a new leaf.
//!
//! With the forfeits, the owner hands over its unroll authorisation for every
//! node above each new leaf, so the server holds each new leaf's full coin
//! record (record, preimage, authorisations) and can serve it, and pass it on
//! inside any later transfer. The record must validate against the round as a
//! receiver checks a coin. A distribution's payer hands over none: its new
//! leaves are its claims, under keys it does not hold, and each holder hands
//! over its own when it takes its claim up
//! ([`crate::participations::Participations::claim_leaf`]).
//!
//! The forfeits are recorded first, each with its owner's half, together
//! with the new leaves' records and the messages the signer is to sign, so
//! a forfeit the signer may have signed is never one the database has not
//! heard of. The operator's half of each forfeit is then signed by the
//! signer, over the message the server built, checked and stored. It is
//! never returned: it leaves the server only inside a forfeit the operator
//! publishes, so an owner never holds a forfeit it could publish itself.
//! Then, in one database transaction, the participation is released and its
//! new leaves credited, and only then is the preimage returned. A forfeit
//! left without the operator's half (the server stopped before the answer
//! was stored) is completed later ([`Forfeits::fill_unsigned`]), and a
//! participation whose forfeits are then all whole is released by the
//! server's next pass over the rounds ([`crate::rounds::Rounds::release_held`]),
//! whether or not its owner asks again. The coins given up have been spent by the participation
//! since it was accepted. A participation run again after a round it was in
//! could not return completes the same way: its forfeits for the new round
//! are taken and checked, and its new preimage goes out against them. The
//! forfeits it gave for the lost round can never be claimed, and the server
//! never publishes them ([`crate::rounds`]).
//!
//! The step is idempotent: the same request again, for a released
//! participation, verifies every forfeit again and returns the same
//! preimage, whatever the chain has seen of the coins given up since (the
//! watcher publishes a forfeit when its coin comes on-chain).
//!
//! The forfeits are due by the later of a day after the round was found
//! final ([`crate::params::Params::FORFEIT_DEADLINE`]) and the exit deadline
//! of the coins the participation gave up: after that the participation
//! expires ([`crate::rounds`]), and a forfeit step for it is refused
//! (`not_in_round`), even one that was in flight when it expired.
//!
//! `release_leaves` takes an owner's release of the lowest node of a coin it
//! gave up: the owner's signature with the coin's key over
//! `SHA256("Arca/release" ‖ genesis_hash ‖ H ‖ M)`, `M` the connector asset of
//! the participation's round ([`arca_covenant::Release`]), which the request
//! may name. RECLAIM needs an atom of `M` among its inputs, and `M` exists only
//! while that round is in the chain, so a release is void with its round. A
//! release naming another `M` is refused (`wrong_round`), as is one whose
//! signature is over another message (`bad_signature`): the server checks it
//! over the round's own `M` whether the request names it or not. It is also refused for a coin with an open
//! out-of-round reassignment, whatever else holds
//! ([`crate::cosign::Cosigner::check_release`]: the release key is the key the
//! coin was built with, so its sender and the operator could otherwise void
//! the receiver's chain); for a coin not given up in the participation named;
//! before the participation's preimage went out; while the participation's
//! round is not final; and for a coin that has no lowest node (a board, or a
//! coin a reassignment made). Each release is stored with its round and `M`.
//!
//! A coin that is a slot of an accumulator batch without a sweep
//! (`arca/accumulator-2`) is released the same way, by the same rules: the
//! owner's signature with the slot's key over
//! `SHA256(SHA256("Arca/accumulator-release") ‖ genesis_hash ‖ ROOT ‖ rec_j ‖ M)`
//! ([`AccumulatorRelease`]), `ROOT` the batch's root and `rec_j` the slot's
//! record, which the server rebuilds from the record it holds. A slot of an
//! accumulator batch with a sweep has no release (`no_lowest_node`).
//! When a round is lost, the releases given for it are retired: their `M`
//! is not issued while the round is out of the chain. A lost round that is
//! final again is restored, and its releases with it.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

use elements::hashes::Hash;
use elements::secp256k1_zkp::schnorr::Signature;
use elements::{AssetId, Transaction, Txid};

use arca_covenant::accumulator::AccumulatorRelease;
use arca_covenant::sign::verify_digest;
use arca_covenant::{
	connector_asset, CoinRecord, Forfeit, LeafId, MedianTime, Pair, RelativeTime, Release, WalletPolicy,
};

use crate::chain::finality::FinalityError;
use crate::chain::{Finality, FinalityService};
use crate::coins::{self, CoinError};
use crate::cosign::{CosignError, Cosigner};
use crate::params::Params;
use crate::signer::{hex, SignerClient, SignerError};
use crate::store::{NewForfeit, ParticipationState, RoundState, SignerMessage, Store, StoreError};

/// One coin's forfeit: its owner's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForfeitRequest {
	pub leaf_id: LeafId,
	pub signature: Signature,
}

/// One new leaf's unroll authorisations, from the batch output down: each a
/// signature by the leaf's owner key and its time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthsRequest {
	pub leaf_id: LeafId,
	pub auths: Vec<(Signature, MedianTime)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForfeitLeaves {
	pub participation_id: [u8; 32],
	pub forfeits: Vec<ForfeitRequest>,
	pub leaves: Vec<AuthsRequest>,
}

/// What `forfeit_leaves` returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forfeited {
	pub participation_id: [u8; 32],
	pub state: ParticipationState,
	/// The preimage of the participation's unlock hash; none for a take whose
	/// forfeits were taken before its round was broadcast, whose preimage
	/// goes out once the round is final.
	pub preimage: Option<[u8; 32]>,
}

/// One coin's release: the owner's signature, and the connector asset of the
/// round it names when the wallet names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRequest {
	pub leaf_id: LeafId,
	pub connector: Option<AssetId>,
	pub signature: Signature,
	/// The lowest node released, for a coin a reassignment made
	/// ([`crate::delegations`]); a batch leaf's own when `None`.
	pub node: Option<[u8; 32]>,
}

/// Why a forfeit or a release was refused, or could not be handled.
#[derive(Debug, thiserror::Error)]
pub enum ForfeitError {
	#[error("no participation {0} is known")]
	Unknown(String),
	#[error("the participation is {0}: it is in no round whose forfeits it owes")]
	NotInRound(&'static str),
	#[error("the participation's round {0} is not final yet")]
	RoundNotFinal(Txid),
	/// A repayment of a swept coin ([`crate::owed`]) whose sweep a rollback
	/// took out of finality: the sweep's txid.
	#[error("the participation repays a swept coin, and its sweep {0} is not final now: it completes once the sweep is final again")]
	SweepNotFinal(String),
	#[error("the forfeits are not exactly the coins the participation gave up: {0}")]
	ForfeitSet(String),
	#[error("the forfeit of coin {0} does not verify: it is not the owner's signature over the move into the forfeit output for this participation's unlock hash, this round's connector asset and this coin")]
	BadForfeit(LeafId),
	#[error("the unroll authorisations are not one set for each new leaf: {0}")]
	LeafSet(String),
	#[error("new leaf {leaf}: {error}")]
	InvalidLeaf { leaf: LeafId, error: arca_covenant::TransferError },
	#[error(transparent)]
	Coin(CoinError),
	#[error("coin {0} was not given up in this participation")]
	NotParticipating(LeafId),
	#[error("no release is taken before the participation's preimage has gone out")]
	ReleaseEarly,
	#[error("coin {0} has no lowest node to release: it is a board, or a coin a reassignment made")]
	NoLowestNode(LeafId),
	#[error("coin {0}'s release is not its owner's signature over its lowest node's release message")]
	BadRelease(LeafId),
	#[error("coin {leaf}'s release names the connector asset {named}; the participation's round's is {round}")]
	WrongRound { leaf: LeafId, named: AssetId, round: AssetId },
	#[error("coin {0} moved into a reassignment, or its key delegated at a fill: its release is its delegation's, and the operator takes no release by its key")]
	Delegated(LeafId),
	#[error("coin {0} rests on no lowest node with RECLAIM-D whose children hash is the one named")]
	NotOnNode(LeafId),
	#[error(transparent)]
	Cosign(CosignError),
	#[error("the signer: {0}")]
	Signer(#[from] SignerError),
	#[error("the server has not followed the chain yet")]
	NotSynced,
	#[error(transparent)]
	Supervision(#[from] crate::supervision::SupervisionError),
	#[error(transparent)]
	Store(#[from] StoreError),
	#[error("{0}")]
	Internal(String),
}

impl ForfeitError {
	/// A stable name for the refusal.
	pub fn code(&self) -> &'static str {
		use ForfeitError::*;
		match self {
			Store(e) | Coin(CoinError::Store(e)) if e.is_busy() => "busy",
			Unknown(_) => "unknown_participation",
			NotInRound(_) => "not_in_round",
			RoundNotFinal(_) => "round_not_final",
			SweepNotFinal(_) => "owed_withdrawn",
			ForfeitSet(_) => "forfeit_set",
			BadForfeit(_) => "bad_forfeit",
			LeafSet(_) => "leaf_set",
			InvalidLeaf { .. } => "invalid_leaf",
			Coin(CoinError::OnChain { .. }) => "on_chain",
			Coin(CoinError::BoardNotFinal(_)) => "board_not_final",
			Coin(CoinError::RoundNotFinal(_)) => "round_not_final",
			Coin(CoinError::InvalidCoin { .. }) | Coin(CoinError::PastBoardDate { .. }) => "invalid_coin",
			Coin(_) => "internal",
			NotParticipating(_) => "not_participating",
			ReleaseEarly => "release_early",
			NoLowestNode(_) => "no_lowest_node",
			BadRelease(_) => "bad_signature",
			WrongRound { .. } => "wrong_round",
			Delegated(_) => "delegated",
			NotOnNode(_) => "not_on_node",
			Cosign(e) => e.code(),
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

impl From<CoinError> for ForfeitError {
	fn from(e: CoinError) -> ForfeitError {
		match e {
			CoinError::Store(s) => ForfeitError::Store(s),
			other => ForfeitError::Coin(other),
		}
	}
}

/// See the [module documentation](self).
pub struct Forfeits {
	store: Store,
	finality: Arc<FinalityService>,
	params: Arc<Params>,
	signer: SignerClient,
	cosigner: Arc<Cosigner>,
	/// Each participation released, for the watcher's unlock lane.
	releases: Arc<crate::watcher::Releases>,
	/// The forfeits last seen waiting for a coin's parent round to be final.
	waits: FinalityWaits,
}

impl Forfeits {
	pub fn new(store: Store, finality: Arc<FinalityService>, params: Arc<Params>, signer: SignerClient, cosigner: Arc<Cosigner>,
		releases: Arc<crate::watcher::Releases>) -> Arc<Forfeits>
	{
		Arc::new(Forfeits { store, finality, params, signer, cosigner, releases, waits: FinalityWaits::default() })
	}

	async fn now(&self) -> Result<MedianTime, ForfeitError> {
		let tip = self.store.tip_block().await?.ok_or(ForfeitError::NotSynced)?;
		MedianTime::from_consensus(tip.median_time as u32).map_err(|e| ForfeitError::Internal(e.to_string()))
	}

	/// Takes the forfeits of a participation and returns its preimage: see
	/// the [module documentation](self).
	pub async fn forfeit_leaves(&self, req: &ForfeitLeaves) -> Result<Forfeited, ForfeitError> {
		let id = req.participation_id;
		let p = self.store.participation(&id).await?.ok_or_else(|| ForfeitError::Unknown(hex(&id)))?;
		match p.state {
			ParticipationState::Issued | ParticipationState::Released => {},
			other => return Err(ForfeitError::NotInRound(other.as_str())),
		}
		let round_id = p.round_id.ok_or_else(|| ForfeitError::Internal("an issued participation without a round".into()))?;
		// A repayment of a swept coin completes only while the sweep that
		// took the coin is final: while a rollback holds it out, the coin is
		// back in its batch, its holder's there.
		let owed = self.store.owed_repaid_by(&id).await?;
		if let Some(o) = &owed {
			if o.state == crate::store::OwedState::Withdrawn {
				return Err(ForfeitError::SweepNotFinal(Txid::from_byte_array(o.sweep_txid).to_string()));
			}
		}
		let round = self.store.round(round_id).await?.ok_or_else(|| ForfeitError::Internal(format!("round {} is not recorded", round_id)))?;
		let round_txid = Txid::from_byte_array(round.txid);
		// A participation in a held round hands its forfeits over before the
		// round is broadcast: a round that fills an on-chain order pays its
		// maker on the chain, and a batch without a sweep has nothing to take
		// back a new leaf whose owner never hands its forfeit over, so such a
		// round goes out only once the operator holds the owner's half of
		// every coin each of its participations gives up.
		let before_broadcast = round.state == RoundState::Built && !p.inputs.is_empty() && self.store.round_held(round_id).await?;
		require_live_final_for_signing(round.state, before_broadcast, round_txid, || async {
			self.finality.status(&round_txid).await.map_err(finality_err)
		}).await?;
		let round_tx: Transaction = elements::encode::deserialize(&round.tx).map_err(|e| ForfeitError::Internal(e.to_string()))?;
		let now = self.now().await?;

		// The forfeits: exactly the coins given up.
		let given: Vec<LeafId> = p.inputs.iter().map(|i| LeafId(i.leaf_id)).collect();
		let mut sigs: BTreeMap<LeafId, Signature> = BTreeMap::new();
		for f in &req.forfeits {
			if sigs.insert(f.leaf_id, f.signature).is_some() {
				return Err(ForfeitError::ForfeitSet(format!("coin {} is named twice", f.leaf_id)));
			}
		}
		if sigs.len() != given.len() || given.iter().any(|l| !sigs.contains_key(l)) {
			return Err(ForfeitError::ForfeitSet(format!(
				"{} forfeit(s) for the {} coin(s) given up ({})", sigs.len(), given.len(),
				given.iter().map(|l| l.to_string()).collect::<Vec<_>>().join(", "))));
		}

		// A coin whose holder was frozen since the participation was taken
		// is given up for nothing: no forfeit of it is taken, as nothing has
		// moved until one is. For a zero-input repayment or receive, re-check
		// both the swept coin (if any) and the output landings before releasing
		// the preimage.
		if p.state != ParticipationState::Released {
			crate::supervision::gate(&self.store, &self.finality, &self.params, &given).await?;
			if let Some(o) = &owed {
				crate::supervision::gate(&self.store, &self.finality, &self.params, &[LeafId(o.leaf_id)]).await?;
			}
			if p.inputs.is_empty() {
				for o in &p.outputs {
					if let crate::store::WantedKind::Leaf { landing: Some(l), .. } = &o.kind {
						crate::supervision::check_program(&self.store, &self.finality, &self.params,
							AssetId::from_byte_array(o.asset), &l.program).await?;
					}
				}
			}
		}

		// Each forfeit, verified against the one the server builds.
		let m = connector_asset(round_txid, round.connector_vout);
		let refund = RelativeTime::from_units(p.refund_delay_units).map_err(|e| ForfeitError::Internal(e.to_string()))?;
		// A coin is taken until its expiry: what matters now is that it is
		// not past it, and that nothing of it is on the chain. It was taken
		// under the bounds of the time, which may have changed since.
		let policy = WalletPolicy { horizon: 0, ..self.params.taken_policy(now) };
		let mut built = Vec::with_capacity(given.len());
		for i in &p.inputs {
			let leaf = LeafId(i.leaf_id);
			// A participation already released took its forfeits once, each
			// coin checked then; asked again, it verifies them again but
			// does not ask of the chain what the forfeits since published
			// there (by the watcher, answering an owner) have changed.
			let checked = if p.state == ParticipationState::Released {
				coins::resolve(&self.store, &policy, &leaf).await?
			} else {
				coins::check(&self.store, &policy, &leaf, &id, coins::BoardDates::Within(0)).await?
			};
			let c = &checked.coin;
			let f = Forfeit::new(c.leaf, (c.asset, c.value), c.id, p.unlock_hash, m, refund, i.margin)
				.map_err(|e| ForfeitError::Internal(e.to_string()))?;
			let owner_sig = sigs[&leaf];
			if !verify_digest(&owner_sig, &f.message().digest, &c.leaf.owner) {
				return Err(ForfeitError::BadForfeit(leaf));
			}
			built.push((leaf, c.clone(), f, owner_sig));
		}

		// The new leaves' authorisations: one set per new leaf, each record
		// valid against the round as a receiver checks a coin.
		let at = self.store.placement(&id, p.attempt).await?;
		let mut auths: BTreeMap<LeafId, &Vec<(Signature, MedianTime)>> = BTreeMap::new();
		for a in &req.leaves {
			if auths.insert(a.leaf_id, &a.auths).is_some() {
				return Err(ForfeitError::LeafSet(format!("leaf {} is named twice", a.leaf_id)));
			}
		}
		// A distribution's new leaves are its claims, under keys the payer
		// does not hold: their holders hand their authorisations over when
		// they take them up (`claim_leaf`), and the payer hands none.
		let distribution = self.store.is_distribution(&id).await?;
		let new_ids: HashSet<LeafId> = if distribution {
			HashSet::new()
		} else {
			at.leaves.iter().map(|(_, l, _, _)| LeafId(*l)).collect()
		};
		if auths.len() != new_ids.len() || auths.keys().any(|l| !new_ids.contains(l)) {
			return Err(ForfeitError::LeafSet(match distribution {
				true => format!("{} set(s) of unroll authorisations for a distribution: its claim leaves are authorised by their holders, \
					never by the payer", auths.len()),
				false => format!("{} set(s) for the {} new leaf/leaves", auths.len(), new_ids.len()),
			}));
		}
		// The round was built under the bounds of the time.
		let receipt = self.params.taken_policy(now);
		let mut records = Vec::with_capacity(new_ids.len());
		for (_, leaf, _, _) in at.leaves.iter().filter(|(_, l, _, _)| new_ids.contains(&LeafId(*l))) {
			let leaf = LeafId(*leaf);
			let row = self.store.batch_leaf(&leaf.0).await?.ok_or_else(|| ForfeitError::Internal(format!("leaf {} is not in a batch", leaf)))?;
			let coin = coins::batch_coin(&row, p.preimage, auths[&leaf].clone()).map_err(|e| ForfeitError::LeafSet(format!("leaf {}: {}", leaf, e)))?;
			let valid = coin.resolve(std::slice::from_ref(&round_tx), &receipt).map_err(|error| ForfeitError::InvalidLeaf { leaf, error })?;
			if valid.id != leaf {
				return Err(ForfeitError::Internal(format!("the record of leaf {} gives the id {}", leaf, valid.id)));
			}
			records.push((leaf.0, coin.to_bytes().map_err(|e| ForfeitError::Internal(e.to_string()))?));
		}

		// Recorded before the signer is asked: each forfeit with its owner's
		// half, the new leaves' records, and the messages S is to sign. A
		// forfeit the signer may have signed is never one the database has
		// not heard of, whatever becomes of this request or of the server.
		let mut forfeits: Vec<NewForfeit> = built.iter().map(|(leaf, _, f, owner_sig)| NewForfeit {
			leaf_id: leaf.0,
			owner_sig: *owner_sig.as_ref(),
			operator_sig: [0; 64],
			refund_delay_units: p.refund_delay_units,
			margin: f.margin,
			unlock_hash: p.unlock_hash,
			connector_asset: m.into_inner().to_byte_array(),
		}).collect();
		let messages: Vec<SignerMessage> = built.iter().map(|(_, c, f, _)| SignerMessage {
			owner: c.leaf.owner.serialize(), salt: c.leaf.salt, digest: f.message().digest, forfeit: true,
		}).collect();
		// Before the round is broadcast, the owner's halves alone: nothing is
		// asked of the signer for a round that may never go out, so a coin
		// of a round dropped unbroadcast carries nothing in its record.
		let messages = if before_broadcast { vec![] } else { messages };
		match self.store.begin_forfeits(&id, p.attempt, round_id, &forfeits, &records, &messages).await {
			Ok(()) => {},
			Err(StoreError::NotInRound(state)) => return Err(ForfeitError::NotInRound(state)),
			Err(e) => return Err(e.into()),
		}
		if before_broadcast {
			log::info!("participation {}: {} forfeit(s) in before its round {} is broadcast; its preimage goes out once the round is final",
				hex(&id), forfeits.len(), round_txid);
			return Ok(Forfeited { participation_id: id, state: p.state, preimage: None });
		}

		// The operator's half of each forfeit, stored as it comes. Re-check
		// live finality immediately before each co-signature so a reorg that
		// evicts or unfinalises the round before `Rounds::unfinal` updates the
		// database cannot co-sign a forfeit for a non-final round.
		for ((leaf, c, f, owner_sig), stored) in built.iter().zip(forfeits.iter_mut()) {
			require_live_final_for_signing(round.state, false, round_txid, || async {
				self.finality.status(&round_txid).await.map_err(finality_err)
			}).await?;
			let operator_sig = self.signer.rebind_forfeit(&c.leaf.owner, owner_sig, &c.leaf.salt, crate::signer::After::of(&c.leaf), c.asset, c.value, &f.policy,
				&f.output(), crate::cosign::alone(c)).await?;
			f.verify(&Pair { operator: operator_sig, owner: *owner_sig })
				.map_err(|_| ForfeitError::Internal("the signer signed another message than the server built".into()))?;
			self.store.set_forfeit_operator_sig(&leaf.0, round_id, operator_sig.as_ref()).await?;
			stored.operator_sig = *operator_sig.as_ref();
		}

		// Recorded, then the preimage. A participation that expired meanwhile
		// takes nothing.
		match self.store.complete_participation(&id, p.attempt, round_id, &forfeits, &records).await {
			Ok(()) => {},
			Err(StoreError::NotInRound(state)) => return Err(ForfeitError::NotInRound(state)),
			Err(e) => return Err(e.into()),
		}
		self.releases.push(id);
		log::info!("participation {} released: {} forfeit(s) in, preimage handed over", hex(&id), forfeits.len());
		Ok(Forfeited { participation_id: id, state: ParticipationState::Released, preimage: Some(p.preimage) })
	}

	/// Fills in the operator's half of every forfeit recorded without it
	/// ([`Store::unsigned_forfeits`]): one whose request ended before the
	/// signer's answer was stored (the server stopped, the signer went away),
	/// or a database restored to a point between a forfeit being recorded and
	/// signed. The signer signs again a message it signed before, adding
	/// nothing to its record. A forfeit is its owner's signed consent to give
	/// its coin up for its new leaf, and the claim that takes it reveals the
	/// preimage that opens that leaf, so completing it takes nothing from
	/// anyone. One the signer refuses (its record holds a spend of the coin)
	/// stays without, and is logged. A forfeit for a held round whose inputs
	/// are all the operator wallet's own ([`Store::round_wakes_fill`]) waits
	/// until the node holds that round (in its mempool or a block); a forfeit
	/// for a held round with an external input (an order fill, a mint limiter,
	/// or any input someone else can spend) waits until the round is final,
	/// never while it is only in the mempool or an unfinalised block, so a
	/// lost mempool race or shallow reorg never bars the round's unaffected
	/// participations from running again. Returns how many were filled in.
	pub async fn fill_unsigned(&self) -> Result<usize, ForfeitError> {
		fill_unsigned_with(self).await
	}

	/// Takes owners' releases of the lowest nodes of coins given up in the
	/// participation `id`: see the [module documentation](self). Returns the
	/// coins whose release is recorded.
	pub async fn release_leaves(&self, id: &[u8; 32], releases: &[ReleaseRequest]) -> Result<Vec<LeafId>, ForfeitError> {
		let p = self.store.participation(id).await?.ok_or_else(|| ForfeitError::Unknown(hex(id)))?;
		let mut done = vec![];
		for r in releases {
			// Never for a coin with an open reassignment, whatever else holds.
			self.cosigner.check_release(&r.leaf_id).await.map_err(ForfeitError::Cosign)?;
			if !p.inputs.iter().any(|i| i.leaf_id == r.leaf_id.0) {
				return Err(ForfeitError::NotParticipating(r.leaf_id));
			}
			if p.state != ParticipationState::Released {
				return Err(ForfeitError::ReleaseEarly);
			}
			// Its round must be final: a release given on the strength of a
			// round that may not stay is not taken.
			let round = self.store.round(p.round_id.unwrap_or_default()).await?
				.ok_or_else(|| ForfeitError::Internal("a released participation without its round".into()))?;
			if round.state != RoundState::Final {
				return Err(ForfeitError::RoundNotFinal(Txid::from_byte_array(round.txid)));
			}
			// A coin a reassignment spent releases only through its
			// delegation: a release by its key would stand for coins it no
			// longer holds ([`crate::delegations`]).
			if !matches!(self.store.spent_by(&r.leaf_id.0).await?, crate::store::SpentBy::Other) {
				return Err(ForfeitError::Delegated(r.leaf_id));
			}
			// The release names the connector asset of the participation's
			// round, so it is void if that round leaves the chain.
			let m = connector_asset(Txid::from_byte_array(round.txid), round.connector_vout);
			let row = self.store.leaf(&r.leaf_id.0).await?.ok_or_else(|| ForfeitError::Internal("a coin given up vanished".into()))?;
			let record = match CoinRecord::from_bytes(&row.record) {
				Ok(CoinRecord::Leaf { record, .. }) => record,
				// A coin a reassignment made: its holder releases each lowest
				// node with RECLAIM-D it rests on, one at a time.
				// The order resting again after a fill carries the order
				// coin's own key, which delegated at that fill: a release by
				// it would fill the order's slot directly, standing for the
				// fill's other coins. It consents only through its own next
				// delegation (a fill, or its maker's cancel).
				Ok(CoinRecord::Fill(f)) if matches!(f.leaf, arca_covenant::transfer::FillLeaf::Rest { .. }) => {
					return Err(ForfeitError::Delegated(r.leaf_id));
				},
				Ok(CoinRecord::Transfer(_)) | Ok(CoinRecord::Fill(_)) => {
					let node = r.node.ok_or(ForfeitError::NoLowestNode(r.leaf_id))?;
					if let Some(named) = r.connector.filter(|n| *n != m) {
						return Err(ForfeitError::WrongRound { leaf: r.leaf_id, named, round: m });
					}
					let now = self.now().await?;
					let policy = WalletPolicy { horizon: 0, ..self.params.taken_policy(now) };
					let checked = coins::resolve(&self.store, &policy, &r.leaf_id).await?;
					let Some((chain, _)) = checked.coin.release_nodes().into_iter().find(|(_, h)| *h == node) else {
						return Err(ForfeitError::NotOnNode(r.leaf_id));
					};
					let release = Release { chain, node_hash: node, owner: checked.coin.leaf.owner, connector: m };
					if release.verify(&r.signature).is_err() {
						return Err(ForfeitError::BadRelease(r.leaf_id));
					}
					self.store.insert_release(&r.leaf_id.0, id, round.round_id, &node, &m.into_inner().to_byte_array(),
						r.signature.as_ref()).await?;
					done.push(r.leaf_id);
					continue;
				},
				// A slot of an accumulator batch without a sweep: its owner
				// releases the slot itself. An accumulator batch with a sweep
				// has no release.
				Ok(CoinRecord::Accumulator { record, .. }) => {
					if record.schedule.expires() {
						return Err(ForfeitError::NoLowestNode(r.leaf_id));
					}
					if r.node.is_some() {
						return Err(ForfeitError::NotOnNode(r.leaf_id));
					}
					if let Some(named) = r.connector.filter(|n| *n != m) {
						return Err(ForfeitError::WrongRound { leaf: r.leaf_id, named, round: m });
					}
					let exit = record.exit().map_err(|e| ForfeitError::Internal(e.to_string()))?;
					let (root, _) = exit.root().ok_or_else(|| ForfeitError::Internal("a slot's path weighs nothing".into()))?;
					let release = AccumulatorRelease {
						chain: self.params.chain, root, slot: exit.slot, record: exit.record.record(exit.slot), owner: exit.record.owner, connector: m,
					};
					if release.verify(&r.signature).is_err() {
						return Err(ForfeitError::BadRelease(r.leaf_id));
					}
					self.store.insert_slot_release(&r.leaf_id.0, id, round.round_id, &m.into_inner().to_byte_array(), r.signature.as_ref()).await?;
					done.push(r.leaf_id);
					continue;
				},
				Ok(_) => return Err(ForfeitError::NoLowestNode(r.leaf_id)),
				Err(e) => return Err(ForfeitError::Internal(e.to_string())),
			};
			let branch = record.branch().map_err(|e| ForfeitError::Internal(e.to_string()))?;
			let lowest = branch.nodes.last().ok_or(ForfeitError::NoLowestNode(r.leaf_id))?;
			if lowest.reclaim.is_none() {
				return Err(ForfeitError::NoLowestNode(r.leaf_id));
			}
			if let Some(named) = r.connector.filter(|n| *n != m) {
				return Err(ForfeitError::WrongRound { leaf: r.leaf_id, named, round: m });
			}
			if r.node.is_some_and(|n| n != lowest.children_hash()) {
				return Err(ForfeitError::NotOnNode(r.leaf_id));
			}
			let release = Release { chain: self.params.chain, node_hash: lowest.children_hash(), owner: record.owner, connector: m };
			if release.verify(&r.signature).is_err() {
				return Err(ForfeitError::BadRelease(r.leaf_id));
			}
			self.store.insert_release(&r.leaf_id.0, id, round.round_id, &lowest.children_hash(), &m.into_inner().to_byte_array(),
				r.signature.as_ref()).await?;
			done.push(r.leaf_id);
		}
		Ok(done)
	}

}

fn finality_err(e: FinalityError) -> ForfeitError {
	match e {
		FinalityError::Store(s) => ForfeitError::Store(s),
		other => ForfeitError::Internal(other.to_string()),
	}
}

/// Checks that direct forfeit signing (outside the `before_broadcast` path)
/// sees both `RoundState::Final` in the store and live `Finality::is_final()`.
async fn require_live_final_for_signing<F, Fut>(
	round_state: RoundState,
	before_broadcast: bool,
	round_txid: Txid,
	check_finality: F,
) -> Result<(), ForfeitError>
where
	F: FnOnce() -> Fut,
	Fut: std::future::Future<Output = Result<Finality, ForfeitError>>,
{
	if before_broadcast {
		return Ok(());
	}
	if round_state != RoundState::Final {
		return Err(ForfeitError::RoundNotFinal(round_txid));
	}
	if !check_finality().await?.is_final() {
		return Err(ForfeitError::RoundNotFinal(round_txid));
	}
	Ok(())
}

/// The forfeits that cannot be rebuilt yet because a round their coin rests
/// on is not final, by coin and round, so that such a wait is logged when it
/// begins and when it ends and not at every retry. It decides only what is
/// logged: whether a forfeit is signed rests on the coin check alone. Each
/// pass drops the entries of forfeits that are no longer unsigned
/// ([`FinalityWaits::retain`]), so it never outgrows those.
#[derive(Default)]
struct FinalityWaits(Mutex<HashSet<([u8; 32], i64)>>);

impl FinalityWaits {
	/// The rebuilt forfeit, or `None`, logged as [`Self::line`] says, when it
	/// could not be rebuilt and so must not be signed.
	fn rebuilt<T>(&self, leaf: LeafId, round_id: i64, built: Result<T, ForfeitError>) -> Option<T> {
		if let Some((level, line)) = self.line(leaf, round_id, built.as_ref().err()) {
			log::log!(level, "{}", line);
		}
		built.ok()
	}

	/// What to log, if anything, for a forfeit rebuilt (`None`) or not
	/// (`Some`, with why).
	fn line(&self, leaf: LeafId, round_id: i64, error: Option<&ForfeitError>) -> Option<(log::Level, String)> {
		let key = (leaf.0, round_id);
		let mut waits = self.0.lock().unwrap();
		match error {
			Some(e @ ForfeitError::Coin(CoinError::RoundNotFinal(_))) => waits.insert(key).then(|| (log::Level::Info,
				format!("the forfeit of coin {} for round {} waits for the operator's half: {}", leaf, round_id, e))),
			Some(e) => {
				waits.remove(&key);
				Some((log::Level::Error,
					format!("the forfeit of coin {} for round {} lacks the operator's half and cannot be rebuilt: {}", leaf, round_id, e)))
			},
			None => waits.remove(&key).then(|| (log::Level::Info,
				format!("the forfeit of coin {} for round {} no longer waits: the rounds its coin rests on are final", leaf, round_id))),
		}
	}

	/// Forgets every wait whose forfeit is not among `unsigned`.
	fn retain(&self, unsigned: &[crate::store::ForfeitRow]) {
		let mut waits = self.0.lock().unwrap();
		if waits.is_empty() {
			return;
		}
		let live: HashSet<_> = unsigned.iter().map(|r| (r.forfeit.leaf_id, r.round_id)).collect();
		waits.retain(|k| live.contains(k));
	}
}

/// Operations driven by [`fill_unsigned_with`], split out so the readiness
/// gate, per-round caching, error isolation, and signing loop can be exercised
/// in unit tests without external daemons.
trait UnsignedForfeitBackend {
	fn waits(&self) -> &FinalityWaits;
	async fn unsigned_forfeits(&self) -> Result<Vec<crate::store::ForfeitRow>, ForfeitError>;
	async fn round_held(&self, round_id: i64) -> Result<bool, ForfeitError>;
	async fn round_wakes_fill(&self, round_id: i64) -> Result<bool, ForfeitError>;
	async fn round_txid(&self, round_id: i64) -> Result<Txid, ForfeitError>;
	async fn finality(&self, txid: &Txid) -> Result<Finality, ForfeitError>;
	async fn mempool(&self) -> Result<HashSet<Txid>, ForfeitError>;
	async fn sign_forfeit(&self, row: &crate::store::ForfeitRow) -> Result<bool, ForfeitError>;
}

impl UnsignedForfeitBackend for Forfeits {
	fn waits(&self) -> &FinalityWaits {
		&self.waits
	}

	async fn unsigned_forfeits(&self) -> Result<Vec<crate::store::ForfeitRow>, ForfeitError> {
		Ok(self.store.unsigned_forfeits().await?)
	}

	async fn round_held(&self, round_id: i64) -> Result<bool, ForfeitError> {
		Ok(self.store.round_held(round_id).await?)
	}

	async fn round_wakes_fill(&self, round_id: i64) -> Result<bool, ForfeitError> {
		Ok(self.store.round_wakes_fill(round_id).await?)
	}

	async fn round_txid(&self, round_id: i64) -> Result<Txid, ForfeitError> {
		let round = self.store.round(round_id).await?
			.ok_or_else(|| ForfeitError::Internal(format!("round {} is not recorded", round_id)))?;
		Ok(Txid::from_byte_array(round.txid))
	}

	async fn finality(&self, txid: &Txid) -> Result<Finality, ForfeitError> {
		self.finality.status(txid).await.map_err(finality_err)
	}

	async fn mempool(&self) -> Result<HashSet<Txid>, ForfeitError> {
		Ok(self.finality.call(|c| c.mempool()).await.map_err(|e| ForfeitError::Internal(e.to_string()))?.into_iter().collect())
	}

	async fn sign_forfeit(&self, row: &crate::store::ForfeitRow) -> Result<bool, ForfeitError> {
		let f = &row.forfeit;
		let leaf = LeafId(f.leaf_id);
		// Enforce server-side supervision freezes and finality-gated
		// `supervision_hold` entries before asking the signer: the signer only
		// checks live `isassetfrozen` and does not observe unfinalized lift
		// holds. Fail closed if the participation is missing or no longer
		// active (`issued` / `released`), and check every input of an
		// unreleased participation together. Per-forfeit freeze or chain-check
		// errors return `Ok(false)` so healthy rounds are never stalled.
		let Some(p) = self.store.participation(&row.participation_id).await? else {
			log::warn!("the forfeit of coin {} for round {} waits: participation {} not found",
				leaf, row.round_id, hex(&row.participation_id));
			return Ok(false);
		};
		if !matches!(p.state, ParticipationState::Issued | ParticipationState::Released)
			|| p.round_id != Some(row.round_id) || p.attempt != row.attempt
		{
			return Ok(false);
		}
		if p.state != ParticipationState::Released {
			let mut given: Vec<LeafId> = p.inputs.iter().map(|i| LeafId(i.leaf_id)).collect();
			if !given.contains(&leaf) {
				given.push(leaf);
			}
			match crate::supervision::gate(&self.store, &self.finality, &self.params, &given).await {
				Ok(()) => {},
				Err(crate::supervision::SupervisionError::Store(e)) => return Err(e.into()),
				Err(e) => {
					log::warn!("the forfeit of coin {} for round {} waits without the operator's half: {}",
						leaf, row.round_id, e);
					return Ok(false);
				},
			}
		}
		let built = async {
			let now = self.now().await?;
			let policy = WalletPolicy { horizon: 0, ..self.params.taken_policy(now) };
			let checked = coins::resolve(&self.store, &policy, &leaf).await?;
			let c = checked.coin;
			let refund = RelativeTime::from_units(f.refund_delay_units).map_err(|e| ForfeitError::Internal(e.to_string()))?;
			let forfeit = Forfeit::new(c.leaf, (c.asset, c.value), c.id, f.unlock_hash, AssetId::from_byte_array(f.connector_asset),
				refund, f.margin).map_err(|e| ForfeitError::Internal(e.to_string()))?;
			let owner_sig = Signature::from_slice(&f.owner_sig).map_err(|e| ForfeitError::Internal(e.to_string()))?;
			Ok::<_, ForfeitError>((c, forfeit, owner_sig))
		}.await;
		let Some((c, forfeit, owner_sig)) = self.waits.rebuilt(leaf, row.round_id, built) else {
			return Ok(false);
		};
		match self.signer.rebind_forfeit(&c.leaf.owner, &owner_sig, &c.leaf.salt, crate::signer::After::of(&c.leaf), c.asset, c.value,
			&forfeit.policy, &forfeit.output(), crate::cosign::alone(&c)).await {
			Ok(operator_sig) => {
				forfeit.verify(&Pair { operator: operator_sig, owner: owner_sig })
					.map_err(|_| ForfeitError::Internal("the signer signed another message than the server built".into()))?;
				let updated = self.store.set_forfeit_operator_sig(&f.leaf_id, row.round_id, operator_sig.as_ref()).await?;
				if updated {
					log::info!("the forfeit of coin {} for round {}: the operator's half filled in", leaf, row.round_id);
				}
				Ok(updated)
			},
			// One the signer refuses for good stays without, and the
			// others are still filled in.
			Err(e) if e.is_final() => {
				log::error!("the forfeit of coin {} for round {} stays without the operator's half: {}", leaf, row.round_id, e);
				Ok(false)
			},
			Err(e) => Err(e.into()),
		}
	}
}

/// Whether a forfeit row's round may be given the operator's half now,
/// and why not when it still waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FillReadiness {
	/// Ready to ask the signer: either the round is final (for non-held rounds
	/// and external-input held rounds), or it is an operator-only held round
	/// held by the node (in a block or the node's mempool).
	Ready,
	/// A held round whose inputs are all the operator wallet's own
	/// ([`Store::round_wakes_fill`] is `true`), not yet in a block or the
	/// node's mempool.
	WaitsForBroadcast,
	/// A non-held round or an external-input held round
	/// ([`Store::round_wakes_fill`] is `false`: an order fill, a mint limiter,
	/// or any non-wallet input) that is not yet final.
	WaitsForFinal,
	/// Readiness lookup failed for this round during this pass; skipped for
	/// the rest of the pass so healthy rounds are not stalled.
	Failed,
}

/// Per-round state cached within a single [`fill_unsigned_with`] pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RoundCache {
	/// Decision valid for the rest of this pass (operator-only held, negative
	/// wait, or isolated per-round failure).
	Decided(FillReadiness),
	/// A round that requires live finality (any non-held round or any
	/// external-input held round): static DB attributes are cached, while live
	/// finality is re-checked immediately before every `sign_forfeit` call.
	NeedsFinal(Txid),
}

async fn round_readiness<B: UnsignedForfeitBackend>(
	backend: &B,
	round_id: i64,
	cache: &mut BTreeMap<i64, RoundCache>,
	pool: &mut Option<HashSet<Txid>>,
) -> FillReadiness {
	match cache.get(&round_id).copied() {
		Some(RoundCache::Decided(state)) => return state,
		Some(RoundCache::NeedsFinal(txid)) => {
			return match backend.finality(&txid).await {
				Ok(fin) if fin.is_final() => FillReadiness::Ready,
				Ok(_) => {
					cache.insert(round_id, RoundCache::Decided(FillReadiness::WaitsForFinal));
					FillReadiness::WaitsForFinal
				},
				Err(e) => {
					log::warn!("forfeits: checking live finality of round {} ({}): {}", round_id, txid, e);
					cache.insert(round_id, RoundCache::Decided(FillReadiness::Failed));
					FillReadiness::Failed
				},
			};
		},
		None => {},
	}
	let looked_up: Result<(RoundCache, FillReadiness), ForfeitError> = async {
		let held = backend.round_held(round_id).await?;
		let txid = backend.round_txid(round_id).await?;
		if !held || !backend.round_wakes_fill(round_id).await? {
			return if backend.finality(&txid).await?.is_final() {
				Ok((RoundCache::NeedsFinal(txid), FillReadiness::Ready))
			} else {
				Ok((RoundCache::Decided(FillReadiness::WaitsForFinal), FillReadiness::WaitsForFinal))
			};
		}
		if backend.finality(&txid).await?.in_chain() {
			return Ok((RoundCache::Decided(FillReadiness::Ready), FillReadiness::Ready));
		}
		if pool.is_none() {
			*pool = Some(backend.mempool().await?);
		}
		let state = if pool.as_ref().is_some_and(|p| p.contains(&txid)) {
			FillReadiness::Ready
		} else {
			FillReadiness::WaitsForBroadcast
		};
		Ok((RoundCache::Decided(state), state))
	}.await;
	match looked_up {
		Ok((entry, state)) => {
			cache.insert(round_id, entry);
			state
		},
		Err(e) => {
			log::warn!("forfeits: checking readiness of round {}: {}", round_id, e);
			cache.insert(round_id, RoundCache::Decided(FillReadiness::Failed));
			FillReadiness::Failed
		},
	}
}

async fn fill_unsigned_with<B: UnsignedForfeitBackend>(backend: &B) -> Result<usize, ForfeitError> {
	let mut filled = 0;
	let mut readiness: BTreeMap<i64, RoundCache> = BTreeMap::new();
	let mut pool: Option<HashSet<Txid>> = None;
	let rows = backend.unsigned_forfeits().await?;
	backend.waits().retain(&rows);
	for row in rows {
		let leaf = LeafId(row.forfeit.leaf_id);
		// A held round's forfeits are handed over before the round goes out:
		// an operator-only held round (`round_wakes_fill`) co-signs once the
		// node holds it (in its mempool or a block), while a held round with
		// an external input (order fill, mint limiter) waits until it is final
		// (and re-checks live finality before every forfeit co-signature) so a
		// mempool race or shallow reorg never bars unaffected participations
		// from running again.
		match round_readiness(backend, row.round_id, &mut readiness, &mut pool).await {
			FillReadiness::Ready => {},
			FillReadiness::WaitsForBroadcast => {
				log::info!("the forfeit of coin {} for round {} waits for the operator's half: the node does not hold that round, \
					which was held for its forfeits", leaf, row.round_id);
				continue;
			},
			FillReadiness::WaitsForFinal => {
				log::info!("the forfeit of coin {} for round {} waits for the operator's half: that round is not final yet",
					leaf, row.round_id);
				continue;
			},
			FillReadiness::Failed => continue,
		}
		if backend.sign_forfeit(&row).await? {
			filled += 1;
		}
	}
	Ok(filled)
}

#[cfg(test)]
mod tests {
	use elements::BlockHash;

	use super::*;
	use crate::store::ForfeitRow;

	fn unsettled() -> Finality {
		Finality::Unsettled { height: 10, block: BlockHash::all_zeros() }
	}

	fn settled(depth: u64) -> Finality {
		Finality::Settled { height: 10, block: BlockHash::all_zeros(), depth }
	}

	fn final_at(depth: u64) -> Finality {
		Finality::Final { height: 10, block: BlockHash::all_zeros(), depth }
	}

	fn parent_not_final(leaf: LeafId) -> ForfeitError {
		CoinError::RoundNotFinal(leaf).into()
	}

	#[derive(Default)]
	struct Counts {
		round_held: usize,
		round_wakes_fill: usize,
		round_txid: usize,
		finality: usize,
		mempool: usize,
	}

	struct RoundInfo {
		txid: Txid,
		held: bool,
		wakes_fill: bool,
		finality: Finality,
		in_mempool: bool,
	}

	struct MockBackend {
		rows: Mutex<Vec<ForfeitRow>>,
		rounds: Mutex<BTreeMap<i64, RoundInfo>>,
		signed: Mutex<Vec<(i64, [u8; 32])>>,
		counts: Mutex<Counts>,
		fail_round_held_for: Mutex<HashSet<i64>>,
		fail_finality_for: Mutex<HashSet<Txid>>,
		reorg_on_first_sign: Mutex<Option<(i64, Finality, bool)>>,
		parent_not_final: Mutex<HashSet<[u8; 32]>>,
		waits: FinalityWaits,
	}

	impl MockBackend {
		fn new() -> Self {
			MockBackend {
				rows: Mutex::new(vec![]),
				rounds: Mutex::new(BTreeMap::new()),
				signed: Mutex::new(vec![]),
				counts: Mutex::new(Counts::default()),
				fail_round_held_for: Mutex::new(HashSet::new()),
				fail_finality_for: Mutex::new(HashSet::new()),
				reorg_on_first_sign: Mutex::new(None),
				parent_not_final: Mutex::new(HashSet::new()),
				waits: FinalityWaits::default(),
			}
		}

		fn add_round(&self, round_id: i64, tag: u8, held: bool, wakes_fill: bool, finality: Finality, in_mempool: bool) {
			self.rounds.lock().unwrap().insert(round_id, RoundInfo {
				txid: Txid::from_byte_array([tag; 32]),
				held,
				wakes_fill,
				finality,
				in_mempool,
			});
		}

		fn set_chain_state(&self, round_id: i64, finality: Finality, in_mempool: bool) {
			let mut rounds = self.rounds.lock().unwrap();
			let r = rounds.get_mut(&round_id).unwrap();
			r.finality = finality;
			r.in_mempool = in_mempool;
		}

		fn add_forfeit(&self, round_id: i64, leaf_tag: u8) {
			self.rows.lock().unwrap().push(ForfeitRow {
				forfeit: NewForfeit {
					leaf_id: [leaf_tag; 32],
					owner_sig: [1; 64],
					operator_sig: [0; 64],
					refund_delay_units: 10,
					margin: 1_000,
					unlock_hash: [2; 32],
					connector_asset: [3; 32],
				},
				round_id,
				participation_id: [leaf_tag; 32],
				attempt: 0,
			});
		}

		fn reset_counts(&self) {
			*self.counts.lock().unwrap() = Counts::default();
		}

		fn signed(&self) -> Vec<(i64, [u8; 32])> {
			self.signed.lock().unwrap().clone()
		}

		fn remaining(&self) -> usize {
			self.rows.lock().unwrap().len()
		}
	}

	impl UnsignedForfeitBackend for MockBackend {
		fn waits(&self) -> &FinalityWaits {
			&self.waits
		}

		async fn unsigned_forfeits(&self) -> Result<Vec<ForfeitRow>, ForfeitError> {
			Ok(self.rows.lock().unwrap().clone())
		}

		async fn round_held(&self, round_id: i64) -> Result<bool, ForfeitError> {
			self.counts.lock().unwrap().round_held += 1;
			if self.fail_round_held_for.lock().unwrap().contains(&round_id) {
				return Err(ForfeitError::Internal(format!("simulated round_held failure for round {}", round_id)));
			}
			Ok(self.rounds.lock().unwrap()[&round_id].held)
		}

		async fn round_wakes_fill(&self, round_id: i64) -> Result<bool, ForfeitError> {
			self.counts.lock().unwrap().round_wakes_fill += 1;
			Ok(self.rounds.lock().unwrap()[&round_id].wakes_fill)
		}

		async fn round_txid(&self, round_id: i64) -> Result<Txid, ForfeitError> {
			self.counts.lock().unwrap().round_txid += 1;
			Ok(self.rounds.lock().unwrap()[&round_id].txid)
		}

		async fn finality(&self, txid: &Txid) -> Result<Finality, ForfeitError> {
			self.counts.lock().unwrap().finality += 1;
			if self.fail_finality_for.lock().unwrap().contains(txid) {
				return Err(ForfeitError::Internal(format!("simulated finality failure for {}", txid)));
			}
			Ok(self.rounds.lock().unwrap().values().find(|r| r.txid == *txid).map_or(Finality::NotInChain, |r| r.finality))
		}

		async fn mempool(&self) -> Result<HashSet<Txid>, ForfeitError> {
			self.counts.lock().unwrap().mempool += 1;
			Ok(self.rounds.lock().unwrap().values().filter(|r| r.in_mempool).map(|r| r.txid).collect())
		}

		async fn sign_forfeit(&self, row: &ForfeitRow) -> Result<bool, ForfeitError> {
			let leaf = LeafId(row.forfeit.leaf_id);
			let built = if self.parent_not_final.lock().unwrap().contains(&leaf.0) { Err(parent_not_final(leaf)) } else { Ok(()) };
			if self.waits.rebuilt(leaf, row.round_id, built).is_none() {
				return Ok(false);
			}
			self.signed.lock().unwrap().push((row.round_id, row.forfeit.leaf_id));
			self.rows.lock().unwrap().retain(|r| !(r.round_id == row.round_id && r.forfeit.leaf_id == row.forfeit.leaf_id));
			let trigger = self.reorg_on_first_sign.lock().unwrap().as_ref().is_some_and(|(id, _, _)| *id == row.round_id);
			if trigger {
				if let Some((id, new_fin, in_mempool)) = self.reorg_on_first_sign.lock().unwrap().take() {
					let mut rounds = self.rounds.lock().unwrap();
					if let Some(r) = rounds.get_mut(&id) {
						r.finality = new_fin;
						r.in_mempool = in_mempool;
					}
				}
			}
			Ok(true)
		}
	}

	#[tokio::test]
	async fn held_fill_round_waits_in_mempool_and_non_final_block_then_signs_when_final() {
		let b = MockBackend::new();
		b.add_round(10, 0x10, true, false, Finality::NotInChain, true);
		b.add_forfeit(10, 1);
		b.add_forfeit(10, 2);

		// While only in the mempool, an external-input held round must not sign.
		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 0);
		assert!(b.signed().is_empty(), "signer must not be invoked while fill round is only in mempool");
		assert_eq!(b.remaining(), 2);
		{
			let c = b.counts.lock().unwrap();
			assert_eq!(c.round_held, 1, "round_held cached per round");
			assert_eq!(c.round_wakes_fill, 1, "round_wakes_fill cached per round");
			assert_eq!(c.round_txid, 1, "round_txid cached per round");
			assert_eq!(c.finality, 1, "negative WaitsForFinal cached for rest of pass");
			assert_eq!(c.mempool, 0, "fill round never needs a mempool lookup");
		}

		// In a block (unsettled or settled at depth 1) but not final: still waits.
		for non_final in [unsettled(), settled(1)] {
			b.reset_counts();
			b.set_chain_state(10, non_final, false);
			assert_eq!(fill_unsigned_with(&b).await.unwrap(), 0,
				"external-input held round in non-final block ({:?}) must not sign", non_final);
			assert!(b.signed().is_empty());
			assert_eq!(b.remaining(), 2);
			let c = b.counts.lock().unwrap();
			assert_eq!(c.finality, 1, "negative WaitsForFinal cached across rows");
			assert_eq!(c.mempool, 0);
		}

		// Once final, all its forfeits are co-signed, with live finality re-checked
		// before each row while static DB attributes stay cached per pass.
		b.reset_counts();
		b.set_chain_state(10, final_at(2), false);
		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 2);
		assert_eq!(b.signed(), vec![(10, [1; 32]), (10, [2; 32])]);
		assert_eq!(b.remaining(), 0);
		{
			let c = b.counts.lock().unwrap();
			assert_eq!(c.round_held, 1, "round_held cached per round");
			assert_eq!(c.round_wakes_fill, 1, "round_wakes_fill cached per round");
			assert_eq!(c.round_txid, 1, "round_txid cached per round");
			assert_eq!(c.finality, 2, "live finality re-checked before each forfeit of an external-input held round");
			assert_eq!(c.mempool, 0, "external-input round never needs a mempool lookup");
		}
	}

	#[tokio::test]
	async fn held_fill_round_lost_after_mempool_order_race_never_signs() {
		let b = MockBackend::new();
		b.add_round(11, 0x11, true, false, Finality::NotInChain, true);
		b.add_forfeit(11, 1);
		b.add_forfeit(11, 2);

		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 0);
		assert!(b.signed().is_empty());

		// An outsider takes one of the round's orders in a block: the fill
		// round drops out of the mempool and never becomes final.
		b.set_chain_state(11, Finality::NotInChain, false);
		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 0);
		assert!(b.signed().is_empty(), "lost fill round never invokes the signer");
		assert_eq!(b.remaining(), 2);
	}

	#[tokio::test]
	async fn held_operator_only_round_still_signs_in_mempool() {
		let b = MockBackend::new();
		b.add_round(20, 0x20, true, true, Finality::NotInChain, false);
		b.add_forfeit(20, 1);
		b.add_forfeit(20, 2);

		// Not in mempool or chain yet: waits for broadcast.
		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 0);
		assert!(b.signed().is_empty());

		// Once accepted into the mempool, an operator-only held round still
		// co-signs promptly without waiting for a block, fetching mempool at
		// most once per pass even across multiple operator-only rounds.
		b.add_round(21, 0x21, true, true, Finality::NotInChain, true);
		b.add_forfeit(21, 3);
		b.reset_counts();
		b.set_chain_state(20, Finality::NotInChain, true);
		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 3);
		assert_eq!(b.signed(), vec![(20, [1; 32]), (20, [2; 32]), (21, [3; 32])]);
		assert_eq!(b.remaining(), 0);
		{
			let c = b.counts.lock().unwrap();
			assert_eq!(c.round_held, 2, "round_held cached per round");
			assert_eq!(c.round_wakes_fill, 2, "round_wakes_fill cached per round");
			assert_eq!(c.finality, 2, "finality cached per operator-only round");
			assert_eq!(c.mempool, 1, "mempool fetched at most once per pass");
		}
	}

	#[tokio::test]
	async fn mixed_rounds_only_sign_final_external_operator_mempool_and_non_held_rounds() {
		let b = MockBackend::new();
		b.add_round(30, 0x30, true, false, settled(1), false);           // external held in non-final block -> waits
		b.add_round(31, 0x31, true, true, Finality::NotInChain, true);   // operator-only held in mempool -> signs
		b.add_round(32, 0x32, false, false, final_at(2), false);         // non-held final round -> signs
		b.add_round(33, 0x33, true, false, final_at(2), false);          // external held final -> signs
		b.add_round(34, 0x34, false, false, settled(1), false);          // non-held round unfinalised -> waits
		b.add_forfeit(30, 1);
		b.add_forfeit(30, 2);
		b.add_forfeit(31, 3);
		b.add_forfeit(31, 4);
		b.add_forfeit(32, 5);
		b.add_forfeit(33, 6);
		b.add_forfeit(34, 7);

		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 4);
		assert_eq!(b.signed(), vec![(31, [3; 32]), (31, [4; 32]), (32, [5; 32]), (33, [6; 32])]);
		assert_eq!(b.remaining(), 3, "non-final external held and non-final non-held rounds stay unsigned");
	}

	#[tokio::test]
	async fn held_fill_round_reorged_out_of_finality_waits_for_finality_again() {
		let b = MockBackend::new();
		// Round was final, then reorged back to a non-final block or mempool before fill_unsigned ran.
		b.add_round(40, 0x40, true, false, final_at(2), false);
		b.add_forfeit(40, 1);
		b.set_chain_state(40, settled(1), false);

		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 0);
		assert!(b.signed().is_empty(), "unfinalised fill round must wait for finality again");

		// Re-buried to final: now it co-signs.
		b.set_chain_state(40, final_at(2), false);
		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 1);
		assert_eq!(b.signed(), vec![(40, [1; 32])]);
	}

	#[tokio::test]
	async fn held_external_input_round_in_block_not_final_waits_for_finality() {
		let b = MockBackend::new();
		// External-input held round in a block (in_chain == true) at depth 1 (is_final == false).
		b.add_round(50, 0x50, true, false, settled(1), false);
		b.add_forfeit(50, 1);

		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 0,
			"external-input held round in a non-final block must not co-sign");
		assert!(b.signed().is_empty());
		assert_eq!(b.remaining(), 1);
	}

	#[tokio::test]
	async fn held_external_input_round_mid_pass_reorg_stops_signing_remaining_forfeits() {
		let b = MockBackend::new();
		b.add_round(51, 0x51, true, false, final_at(2), false);
		b.add_forfeit(51, 1);
		b.add_forfeit(51, 2);
		b.add_forfeit(51, 3);
		// During the 1st sign_forfeit call, a reorg drops finality (even if still in a non-final block).
		*b.reorg_on_first_sign.lock().unwrap() = Some((51, settled(1), false));

		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 1,
			"mid-pass reorg must stop signing subsequent forfeits of the same external-input held round");
		assert_eq!(b.signed(), vec![(51, [1; 32])]);
		assert_eq!(b.remaining(), 2);
		{
			let c = b.counts.lock().unwrap();
			assert_eq!(c.round_held, 1, "static round_held cached");
			assert_eq!(c.round_wakes_fill, 1, "static round_wakes_fill cached");
			assert_eq!(c.round_txid, 1, "static round_txid cached");
			// Row 1 checked live finality (Final), row 2 re-checked live finality (Settled -> cached WaitsForFinal),
			// row 3 hit cached WaitsForFinal without calling finality a 3rd time.
			assert_eq!(c.finality, 2);
		}
	}

	#[tokio::test]
	async fn per_round_readiness_error_isolates_failing_round_from_healthy_rounds() {
		let b = MockBackend::new();
		b.add_round(52, 0x52, true, false, final_at(2), false);
		b.add_round(53, 0x53, true, false, final_at(2), false);
		b.add_round(54, 0x54, false, false, final_at(2), false);
		b.add_forfeit(52, 1);
		b.add_forfeit(52, 2);
		b.add_forfeit(53, 3);
		b.add_forfeit(53, 4);
		b.add_forfeit(54, 5);
		// Round 52 fails at round_held; round 53 fails at finality; round 54 is healthy and final.
		b.fail_round_held_for.lock().unwrap().insert(52);
		b.fail_finality_for.lock().unwrap().insert(Txid::from_byte_array([0x53; 32]));

		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 1,
			"readiness errors on rounds 52 and 53 must not stall healthy round 54");
		assert_eq!(b.signed(), vec![(54, [5; 32])]);
		assert_eq!(b.remaining(), 4);
		{
			let c = b.counts.lock().unwrap();
			// Both failing rounds were cached as Failed on their first row and skipped on their second row.
			assert_eq!(c.round_held, 3);
			assert_eq!(c.finality, 2);
		}
	}

	#[tokio::test]
	async fn non_held_round_requires_live_finality_and_stops_on_mid_pass_reorg() {
		let b = MockBackend::new();
		// Non-held round (e.g. a swept minting round) that lost finality after begin_forfeits: waits.
		b.add_round(55, 0x55, false, false, settled(1), false);
		b.add_forfeit(55, 1);
		b.add_forfeit(55, 2);

		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 0,
			"non-held round that is no longer final must not co-sign");
		assert!(b.signed().is_empty());

		// Once final again, signs row 1; if finality drops mid-pass, row 2 is skipped.
		b.set_chain_state(55, final_at(2), false);
		*b.reorg_on_first_sign.lock().unwrap() = Some((55, settled(1), false));
		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 1);
		assert_eq!(b.signed(), vec![(55, [1; 32])]);
		assert_eq!(b.remaining(), 1);
	}

	#[tokio::test]
	async fn forfeit_leaves_live_finality_guard_rejects_stale_final_round() {
		let txid = Txid::from_byte_array([0x60; 32]);

		// Stale DB state Final while live finality is NotInChain (evicted back to mempool): rejected.
		let err = require_live_final_for_signing(RoundState::Final, false, txid, || async {
			Ok(Finality::NotInChain)
		}).await.unwrap_err();
		assert!(matches!(err, ForfeitError::RoundNotFinal(t) if t == txid), "got {:?}", err);

		// Stale DB state Final while live finality is only Settled (in block, not final): rejected.
		let err = require_live_final_for_signing(RoundState::Final, false, txid, || async {
			Ok(settled(1))
		}).await.unwrap_err();
		assert!(matches!(err, ForfeitError::RoundNotFinal(t) if t == txid), "got {:?}", err);

		// DB state Final AND live finality Final: accepted.
		require_live_final_for_signing(RoundState::Final, false, txid, || async {
			Ok(final_at(2))
		}).await.unwrap();

		// before_broadcast path (taking owner halves before broadcast) skips live finality check.
		let mut called = false;
		require_live_final_for_signing(RoundState::Built, true, txid, || {
			called = true;
			async { Ok(Finality::NotInChain) }
		}).await.unwrap();
		assert!(!called);

		// DB state Broadcast (not Final, not before_broadcast): rejected without live finality call.
		let mut called = false;
		let err = require_live_final_for_signing(RoundState::Broadcast, false, txid, || {
			called = true;
			async { Ok(final_at(2)) }
		}).await.unwrap_err();
		assert!(matches!(err, ForfeitError::RoundNotFinal(t) if t == txid));
		assert!(!called);
	}

	#[test]
	fn a_wait_for_the_parent_round_is_logged_once_and_again_when_it_ends() {
		let waits = FinalityWaits::default();
		let (a, b) = (LeafId([1; 32]), LeafId([2; 32]));
		let level = |leaf, round_id, e: Option<ForfeitError>| waits.line(leaf, round_id, e.as_ref()).map(|(level, _)| level);

		// A forfeit that never waited is rebuilt without a line.
		assert_eq!(level(a, 1, None), None);

		// The first refusal is logged at info, the retries not at all.
		let (first, line) = waits.line(a, 1, Some(&parent_not_final(a))).unwrap();
		assert_eq!(first, log::Level::Info);
		assert!(line.contains("not final"), "{}", line);
		for _ in 0..100 {
			assert_eq!(level(a, 1, Some(parent_not_final(a))), None);
		}

		// Another coin, or the same coin's forfeit for another round, is its own wait.
		assert_eq!(level(b, 1, Some(parent_not_final(b))), Some(log::Level::Info));
		assert_eq!(level(a, 2, Some(parent_not_final(a))), Some(log::Level::Info));

		// The end of the wait is logged once, and a later wait is logged afresh.
		assert_eq!(level(a, 1, None), Some(log::Level::Info));
		assert_eq!(level(a, 1, None), None);
		assert_eq!(level(a, 1, Some(parent_not_final(a))), Some(log::Level::Info));

		// Any other failure is still an error, every time, and ends the wait.
		for _ in 0..2 {
			assert_eq!(level(a, 1, Some(CoinError::Spent(a).into())), Some(log::Level::Error));
		}
		assert_eq!(level(a, 1, Some(parent_not_final(a))), Some(log::Level::Info));
	}

	#[test]
	fn a_forfeit_whose_parent_round_is_not_final_is_never_rebuilt() {
		let waits = FinalityWaits::default();
		let leaf = LeafId([1; 32]);
		for _ in 0..3 {
			assert_eq!(waits.rebuilt::<()>(leaf, 1, Err(parent_not_final(leaf))), None);
		}
		assert_eq!(waits.rebuilt(leaf, 1, Ok(7)), Some(7));
	}

	#[tokio::test]
	async fn forfeit_waits_unsigned_while_its_parent_round_is_not_final_and_signs_once_it_is() {
		let b = MockBackend::new();
		b.add_round(60, 0x60, false, false, final_at(2), false);
		b.add_forfeit(60, 1);
		b.add_forfeit(60, 2);
		b.add_forfeit(60, 3);
		b.parent_not_final.lock().unwrap().extend([[1; 32], [3; 32]]);

		// The healthy forfeit is signed; the waiting ones stay and are retried.
		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 1);
		for _ in 0..5 {
			assert_eq!(fill_unsigned_with(&b).await.unwrap(), 0);
			assert_eq!(b.signed(), vec![(60, [2; 32])], "nothing is signed while the parent round is not final");
			assert_eq!(b.remaining(), 2);
			assert_eq!(b.waits.0.lock().unwrap().len(), 2);
		}

		// A forfeit that leaves the unsigned set takes its wait with it.
		b.rows.lock().unwrap().retain(|r| r.forfeit.leaf_id != [3; 32]);
		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 0);
		assert_eq!(*b.waits.0.lock().unwrap(), HashSet::from([([1; 32], 60)]));

		b.parent_not_final.lock().unwrap().clear();
		assert_eq!(fill_unsigned_with(&b).await.unwrap(), 1);
		assert_eq!(b.signed(), vec![(60, [2; 32]), (60, [1; 32])]);
		assert!(b.waits.0.lock().unwrap().is_empty());
	}
}
