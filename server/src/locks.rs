//! The operator's rules for `htlc-2` and `htlc-4` locks between two holders
//! ([`arca_covenant::lock`]), which [`crate::cosign`] applies.
//!
//! A payer `P` locks a coin to a payee `Q` by an ordinary transfer whose
//! output is an `htlc-2` leaf (or `htlc-4` on a supervised asset); the payee
//! holds it at once, as any coin received out of round. The operator co-signs
//! the lock when:
//!
//! - payee, payer and operator are three keys, and the payer's key owns no
//!   leaf and refunds no other lock (a key the payer draws for this lock);
//! - the leaf is no other template's too, and carries `htlc-4` landing terms
//!   with the published allowance iff its asset is supervised;
//! - both delays lie within the exit-delay bounds, the payer's at least the
//!   payee's and [`arca_covenant::REFUND_DELAY_MARGIN_UNITS`] more, so that
//!   on the chain the payee's claim opens before the payer's refund however
//!   late the leaf is unrolled ([`arca_covenant::LockPolicy::check_delays`]);
//! - the timeout `T` lies at least the payee's delay and an unroll
//!   ([`UNROLL_SECONDS`]) out, so that the payee can still take the coin on
//!   the chain and claim it before `T`, and at most [`LOCK_MAX_SECONDS`]
//!   out; and `T`, the payer's delay and an unroll fit before the earliest
//!   expiry of the batches the lock rests on, so that a sweep never cuts the
//!   refund;
//! - its depth leaves room for an ending: the lock is at most `depth_limit −
//!   1` reassignments from a round, so that its claim and its refund can each
//!   still follow it.
//!
//! It keeps each lock ([`crate::store::LockRow`]) and posts its record to the
//! payee's mailbox and to the payer's, under the payer's key for it, so that
//! a restore of either holder finds it. It co-signs one ending of a lock:
//!
//! - the claim (CLAIM-C), into a checkpoint of the payee's, only with a
//!   preimage that opens the hash and while the chain's median time is below
//!   `T` less [`CLAIM_MARGIN_SECONDS`];
//! - the refund (REFUND-C), into a checkpoint of the payer's, only once the
//!   chain's median time has reached `T`.
//!
//! The two windows never meet, and the lock is ended once: as the transfer
//! ending it is recorded, the lock is marked ended by it (a transfer dropped
//! before it is signed opens it again), and the signer co-signs one spend of
//! the lock's salt whatever the database says. A claim's preimage is kept
//! and served to both holders (`lock_status`), and anyone may hand the
//! preimage over first (`lock_preimage`): the payer once it claimed what the
//! payee paid, the payee's wallet once its payment settled.

use arca_covenant::{LockSpend, MedianTime, NewLeaf, ValidCoin};

use crate::cosign::CosignError;
use crate::params::Params;
use crate::store::{LockRow, LockState, Store};

/// The furthest a lock's timeout may lie: fourteen days.
pub const LOCK_MAX_SECONDS: u32 = 14 * 86_400;
/// How long before a lock's timeout the operator stops co-signing its claim:
/// ten minutes, ten of Sequentia's blocks, so that the claim's window and
/// the refund's never meet.
pub const CLAIM_MARGIN_SECONDS: u32 = 600;
/// What the operator allows for a holder to unroll a lock's lineage on the
/// chain: an hour.
pub const UNROLL_SECONDS: u32 = 3_600;

fn refuse(m: String) -> CosignError {
	CosignError::Lock(m)
}

/// The rules on an `htlc-2` or `htlc-4` lock output that need nothing but
/// the output.
pub fn check_output(params: &Params, leaf: &NewLeaf, value: u64, asset: &elements::AssetId) -> Result<(), CosignError> {
	check_output_for_transfer(params, leaf, value, asset, false)
}

/// [`check_output`], skipping only the exact comparison against the currently
/// published `landing_allowance` when `recorded` is true (a previously
/// recorded unsigned transfer replayed after an operator allowance reload).
pub fn check_output_for_transfer(
	params: &Params,
	leaf: &NewLeaf,
	value: u64,
	asset: &elements::AssetId,
	recorded: bool,
) -> Result<(), CosignError> {
	if leaf.lock_landing.is_some() && leaf.lock.is_none() {
		return Err(refuse("lock landing terms without a lock".into()));
	}
	let Some(terms) = leaf.lock else { return Ok(()) };
	if leaf.htlc.is_some() || leaf.landing.is_some() || leaf.v2 {
		return Err(refuse("a lock leaf carries no other template's terms".into()));
	}
	match (params.supervised(asset), &leaf.lock_landing) {
		(None, Some(_)) => return Err(CosignError::OutOfBounds(format!(
			"asset {} is not supervised: its locks are htlc-2, without landing terms", asset))),
		(Some(_), None) => return Err(CosignError::OutOfBounds(format!(
			"asset {} is supervised: its locks are htlc-4, naming both the payee's and the payer's landing programs", asset))),
		(Some(sup), Some(ll)) => {
			let allowance = ll.check(*asset, value).map_err(|e| CosignError::OutOfBounds(e.to_string()))?;
			if !recorded && allowance != sup.landing_allowance {
				return Err(CosignError::OutOfBounds(format!(
					"an htlc-4 leaf of asset {} carries the published allowance, {}, not {}",
					asset, sup.landing_allowance, allowance)));
			}
		},
		(None, None) => {},
	}
	let lock = leaf.policy(params.operator, params.chain).lock_policy().expect("a lock");
	lock.check_purchase().map_err(|e| refuse(e.to_string()))?;
	if !params.exit_delay_ok(terms.refund_delay) {
		return Err(CosignError::OutOfBounds(format!("a payer's delay of {} units; the operator takes {} to {}",
			terms.refund_delay.units(), params.min_exit_delay.units(), params.max_exit_delay.units())));
	}
	Ok(())
}

/// The rules on an `htlc-2` output that need the inputs: its timeout against
/// now and the earliest expiry of the coins it rests on, its depth (`hops`,
/// the reassignments from a round the lock will be), and its payer's key.
pub async fn check_output_in(store: &Store, params: &Params, leaf: &NewLeaf, now: MedianTime, hops: usize, inputs: &[&ValidCoin])
	-> Result<(), CosignError>
{
	let Some(terms) = leaf.lock else { return Ok(()) };
	if hops + 1 > params.depth_limit {
		return Err(CosignError::DepthLimit { hops: hops + 1, limit: params.depth_limit });
	}
	let now = now.to_consensus_u32() as u64;
	let t = terms.timeout.to_consensus_u32() as u64;
	let least = now + leaf.exit_delay.seconds() + UNROLL_SECONDS as u64;
	if t < least {
		return Err(refuse(format!("a lock's timeout {} is too soon: its payee needs its delay and an hour to take it on the chain and \
			claim it first, so it lies at {} or later", t, least)));
	}
	if t > now + LOCK_MAX_SECONDS as u64 {
		return Err(refuse(format!("a lock's timeout {} is more than {} s out", t, LOCK_MAX_SECONDS)));
	}
	let expiry = inputs.iter().map(|c| c.expiry.to_consensus_u32() as u64).min().unwrap_or(u64::MAX);
	if expiry != arca_covenant::transfer::NEVER.to_consensus_u32() as u64
		&& t + terms.refund_delay.seconds() + UNROLL_SECONDS as u64 > expiry
	{
		return Err(refuse(format!("a lock's timeout {} with its payer's delay and an hour runs past {}, the earliest expiry of the \
			batches it rests on: a sweep would cut its refund", t, expiry)));
	}
	if store.key_owns_or_refunds(&terms.refunder.serialize()).await? {
		return Err(CosignError::KeyReused);
	}
	Ok(())
}

/// The rules on an input that is an `htlc-2` lock, before the transfer
/// ending it is recorded (`recorded` false) or when it is asked again:
/// the path the input names, against the lock as the operator keeps it and
/// the chain's median time `now`.
pub async fn check_input(store: &Store, coin: &ValidCoin, spend: Option<LockSpend>, now: MedianTime, recorded: bool, transfer: &[u8; 32])
	-> Result<Option<LockRow>, CosignError>
{
	let (policy, spend) = match (coin.leaf.lock_policy(), spend) {
		(None, None) => return Ok(None),
		(None, Some(_)) => return Err(refuse(format!("coin {} is no htlc-2 lock: its input names no claim or refund", coin.id))),
		(Some(_), None) => return Err(refuse(format!("coin {} is an htlc-2 lock: its input names its claim, with the preimage, or its \
			refund", coin.id))),
		(Some(p), Some(s)) => (p, s),
	};
	let row = store.lock(&coin.id.0).await?
		.ok_or_else(|| refuse(format!("coin {} is an htlc-2 lock this operator does not keep", coin.id)))?;
	spend.check(&policy).map_err(|e| refuse(e.to_string()))?;
	let state = match spend {
		LockSpend::Claim { .. } => LockState::Claimed,
		LockSpend::Refund => LockState::Refunded,
	};
	match (row.state, row.ended_by) {
		(LockState::Open, _) => {},
		(s, Some(by)) if s == state && by == *transfer => {},
		(s, _) => return Err(refuse(format!("the lock {} is {} already: the operator co-signs one ending of a lock", coin.id, s.as_str()))),
	}
	// A transfer recorded was judged when it was; asked again it completes.
	if !recorded && row.state == LockState::Open {
		let now = now.to_consensus_u32();
		let t = row.timeout;
		match spend {
			LockSpend::Claim { .. } if now >= t.saturating_sub(CLAIM_MARGIN_SECONDS) => return Err(refuse(format!(
				"the lock {}'s claim is co-signed only before {} ({} s before its timeout {}); the chain's median time is {}: its payee \
				claims on the chain, or its payer is refunded from the timeout", coin.id, t.saturating_sub(CLAIM_MARGIN_SECONDS),
				CLAIM_MARGIN_SECONDS, t, now))),
			LockSpend::Refund if now < t => return Err(refuse(format!(
				"the lock {}'s refund is co-signed only from its timeout {}; the chain's median time is {}", coin.id, t, now))),
			_ => {},
		}
	}
	Ok(Some(row))
}

/// The state an ending leaves a lock in, and the preimage it carries.
pub fn ending(spend: LockSpend) -> (LockState, Option<[u8; 32]>) {
	match spend {
		LockSpend::Claim { preimage } => (LockState::Claimed, Some(preimage)),
		LockSpend::Refund => (LockState::Refunded, None),
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::params::{AssetParams, Assets, Supervised};
	use crate::rates::Rates;
	use arca_covenant::{Chain, LockLanding, LockTerms, RelativeTime};
	use elements::hashes::Hash;
	use elements::secp256k1_zkp::{Keypair, Secp256k1};

	#[test]
	fn check_output_enforces_htlc4_on_supervised_and_htlc2_on_unsupervised() {
		let secp = Secp256k1::new();
		let key = |s: u8| Keypair::from_seckey_slice(&secp, &[s; 32]).unwrap().x_only_public_key().0;
		let x = elements::AssetId::from_byte_array([1; 32]);
		let z = elements::AssetId::from_byte_array([2; 32]);
		let assets = Assets::new(
			vec![
				(x, AssetParams { min_leaf: 1_000, ..Default::default() }),
				(z, AssetParams { min_leaf: 1_000, supervised: Some(Supervised { landing_allowance: 500 }), ..Default::default() }),
			],
			None,
		);
		let params = Params {
			chain: Chain::new(elements::BlockHash::from_byte_array([7; 32])),
			operator: key(1),
			min_exit_delay: RelativeTime::from_units(1).unwrap(),
			max_exit_delay: RelativeTime::from_units(500).unwrap(),
			assets,
			rates: Rates::default(),
			depth_limit: 24,
			refund_delay: RelativeTime::from_units(144).unwrap(),
			offboard_reclaim_delay: RelativeTime::from_units(288).unwrap(),
			max_margin_multiple: 4,
			order_margin_seconds: 21_600,
			order_block_seconds: 60,
			fill_forfeit_window_seconds: 600,
			round_interval_seconds: 0,
			channel_window: RelativeTime::from_units(288).unwrap(),
			watchtowers: vec![],
			no_sweep: false,
			collect_after_seconds: 28 * 86_400,
			checkpoint_exit: true,
			landing_2_only: false,
			staker_fee_bps: 0,
			staker_fee_drip_script: crate::staker_fee::canonical_staker_fee_drip_script(),
		};
		let exit_delay = RelativeTime::from_units(10).unwrap();
		let refund_delay = RelativeTime::from_units(10 + arca_covenant::REFUND_DELAY_MARGIN_UNITS).unwrap();
		let terms = LockTerms {
			payment_hash: [9; 32],
			timeout: MedianTime::from_consensus(1_800_000_000).unwrap(),
			refunder: key(3),
			refund_delay,
		};
		let htlc2 = NewLeaf {
			owner: key(2),
			owner_nonce: [11; 32],
			creator_nonce: [12; 32],
			exit_delay,
			htlc: None,
			landing: None,
			v2: false,
			lock: Some(terms),
			lock_landing: None,
		};
		let htlc4_ok = NewLeaf {
			lock_landing: Some(LockLanding { payer_program: [0xaa; 20], payee_program: [0xbb; 20], asset: z, min_value: 10_000 - 500 }),
			..htlc2
		};
		let htlc4_wrong_allowance = NewLeaf {
			lock_landing: Some(LockLanding { payer_program: [0xaa; 20], payee_program: [0xbb; 20], asset: z, min_value: 10_000 - 499 }),
			..htlc2
		};

		// Unsupervised X accepts htlc-2 and refuses htlc-4.
		check_output(&params, &htlc2, 10_000, &x).expect("htlc-2 on unsupervised X");
		assert!(matches!(check_output(&params, &htlc4_ok, 10_000, &x), Err(CosignError::OutOfBounds(_))));

		// Supervised Z accepts htlc-4 with published allowance, refuses htlc-2, wrong allowance, and landing + lock_landing mix.
		check_output(&params, &htlc4_ok, 10_000, &z).expect("htlc-4 on supervised Z");
		assert!(matches!(check_output(&params, &htlc2, 10_000, &z), Err(CosignError::OutOfBounds(_))));
		assert!(matches!(check_output(&params, &htlc4_wrong_allowance, 10_000, &z), Err(CosignError::OutOfBounds(_))));
		let mut mixed = htlc4_ok;
		mixed.landing = Some(arca_covenant::Landing { program: [0xbb; 20], allowance: 500, own_index: true }.terms(z, 10_000).unwrap());
		assert!(matches!(check_output(&params, &mixed, 10_000, &z), Err(CosignError::Lock(_))));
	}
}
