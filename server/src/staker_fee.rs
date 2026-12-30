//! Opt-in `StakerFeeDrip` accrual math, configuration validation, and
//! round-batch output construction.
//!
//! When an operator sets `staker_fee_bps > 0`, completed resting-order
//! (`order-3` and legacy `order-2`) fills accrue
//! `floor(payment_atoms * staker_fee_bps / 10_000)` in the order's payment
//! asset (`asset_b`), keyed idempotently by the fill's `transfer_id`.
//! Zero-atom accruals are skipped. Rounds claim pending accruals per asset and
//! append one explicit `StakerFeeDrip` output per asset right after offboard
//! outputs, keeping batch indices (`base`, `stride`) unchanged.

use std::collections::BTreeMap;

use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, Script};

use arca_covenant::ExplicitOutput;

/// Canonical `StakerFeeDrip` (`seqdex/fee-drip` v1) Taproot `scriptPubKey`
/// (`34` bytes: `OP_1 OP_PUSHBYTES_32 <tweaked-xonly-key>`).
pub const DEFAULT_STAKER_FEE_DRIP_SCRIPT_HEX: &str =
	"5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c";

/// Upper bound on `staker_fee_bps` (`1,000` bps = 10%, strictly `< 10,000`),
/// preventing accidental ppm-vs-bps misconfiguration while allowing typical
/// operator settings (such as `5` bps).
pub const MAX_STAKER_FEE_BPS: u16 = 1_000;

/// Maximum distinct payment assets flushed as `StakerFeeDrip` outputs in a
/// single round transaction so output count stays bounded.
pub const MAX_STAKER_FEE_ASSETS_PER_ROUND: usize = 8;

/// Maximum pending accrual rows claimed per asset in a single round.
pub const MAX_STAKER_FEE_ROWS_PER_ASSET: usize = 1_024;

/// Returns the canonical 34-byte `StakerFeeDrip` `scriptPubKey`.
pub fn canonical_staker_fee_drip_script() -> Script {
	parse_staker_fee_drip_script(DEFAULT_STAKER_FEE_DRIP_SCRIPT_HEX)
		.expect("canonical StakerFeeDrip script is valid")
}

/// Validates `staker_fee_bps`: `0` disables new accruals and claims; enabled values
/// must not exceed [`MAX_STAKER_FEE_BPS`] (`< 10_000`).
pub fn validate_staker_fee_bps(bps: u16) -> Result<u16, String> {
	if bps > MAX_STAKER_FEE_BPS {
		return Err(format!(
			"staker_fee_bps is {}; it must be at most {} (< 10,000)",
			bps, MAX_STAKER_FEE_BPS
		));
	}
	Ok(bps)
}

/// Parses and validates a hex-encoded `StakerFeeDrip` `scriptPubKey`.
///
/// The script must be non-empty, valid even-length hex, and a 34-byte Taproot
/// v1 (`OP_1 OP_PUSHBYTES_32`) script carrying a valid x-only public key.
pub fn parse_staker_fee_drip_script(hex_str: &str) -> Result<Script, String> {
	if hex_str.is_empty() {
		return Err("staker_fee_drip_script must not be empty".into());
	}
	if !hex_str.len().is_multiple_of(2) || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
		return Err(format!(
			"staker_fee_drip_script is not valid even-length hex: {:?}",
			hex_str.chars().take(80).collect::<String>()
		));
	}
	let bytes: Vec<u8> = (0..hex_str.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).map_err(|e| e.to_string()))
		.collect::<Result<_, _>>()?;
	let script = Script::from(bytes);
	if !script.is_v1_p2tr() {
		return Err(format!(
			"staker_fee_drip_script must be a 34-byte Taproot v1 P2TR script (got {} bytes)",
			script.len()
		));
	}
	XOnlyPublicKey::from_slice(&script.as_bytes()[2..34])
		.map_err(|e| format!("staker_fee_drip_script carries an invalid Taproot x-only key: {}", e))?;
	Ok(script)
}

/// Validates `(staker_fee_bps, staker_fee_drip_script)` together.
pub fn validate_staker_fee_config(bps: u16, script_hex: &str) -> Result<(u16, Script), String> {
	let bps = validate_staker_fee_bps(bps)?;
	let script = parse_staker_fee_drip_script(script_hex)?;
	Ok((bps, script))
}

/// Computes `floor(payment_atoms * staker_fee_bps / 10_000)` using `u128`
/// intermediate arithmetic, capped at `i64::MAX as u64` so PostgreSQL `BIGINT`
/// storage never overflows.
pub fn staker_fee_atoms(payment_atoms: u64, staker_fee_bps: u16) -> u64 {
	if staker_fee_bps == 0 || payment_atoms == 0 {
		return 0;
	}
	let raw = (payment_atoms as u128 * staker_fee_bps as u128) / 10_000;
	raw.min(i64::MAX as u128) as u64
}

/// Returns the `(payment_asset, accrued_atoms)` accrual for a completed
/// resting-order fill, or `None` when `staker_fee_bps == 0` or the rounded-down
/// accrual is `0` atoms.
pub fn accrual_for_fill(
	payment_asset: AssetId,
	payment_atoms: u64,
	staker_fee_bps: u16,
) -> Option<(AssetId, u64)> {
	let atoms = staker_fee_atoms(payment_atoms, staker_fee_bps);
	(atoms > 0).then_some((payment_asset, atoms))
}

/// Returns the `(raw_asset_id, accrued_atoms)` staker-fee accrual for a
/// resting-order fill, skipping issuer-managed assets (which carry no staker
/// fee accrual in `StakerFeeDrip`).
pub fn accrual_for_order_fill(
	assets: &crate::params::Assets,
	payment_asset: AssetId,
	payment_atoms: u64,
	staker_fee_bps: u16,
) -> Option<([u8; 32], u64)> {
	if assets.get(&payment_asset).is_some_and(|ap| ap.issuer.is_some()) {
		return None;
	}
	accrual_for_fill(payment_asset, payment_atoms, staker_fee_bps)
		.map(|(asset, amount)| (asset.into_inner().to_byte_array(), amount))
}

/// Count an asset toward the output limit only if at least one pending
/// row fits the wallet balance left after funding this round.
pub fn add_fundable_assets(
	budgets: &mut Vec<([u8; 32], u64)>,
	pending: &[([u8; 32], u64)],
	balances: &BTreeMap<AssetId, u64>,
	round_need: &BTreeMap<AssetId, u64>,
) {
	for &(raw, minimum) in pending {
		if budgets.len() >= MAX_STAKER_FEE_ASSETS_PER_ROUND {
			break;
		}
		let asset = AssetId::from_byte_array(raw);
		let available = balances.get(&asset).copied().unwrap_or(0)
			.saturating_sub(round_need.get(&asset).copied().unwrap_or(0))
			.min(arca_covenant::record::MAX_VALUE);
		if available >= minimum {
			budgets.push((raw, available));
		}
	}
}

/// Builds one explicit `StakerFeeDrip` output per claimed `(asset, atoms)`
/// entry, skipping any zero-atom entry defensively.
pub fn drip_outputs(claimed: &[(AssetId, u64)], drip_script: &Script) -> Vec<ExplicitOutput> {
	claimed
		.iter()
		.filter(|(_, atoms)| *atoms > 0)
		.map(|(asset, atoms)| ExplicitOutput::new(*asset, *atoms, drip_script.clone()))
		.collect()
}

/// Read only the reserved drip positions. A user output to the same script
/// elsewhere in the transaction cannot stand in for a missing payment.
pub(crate) fn verified_drips(
	outputs: &[elements::TxOut],
	first: usize,
	claimed: &[(AssetId, u64)],
	script: &Script,
) -> Result<Vec<([u8; 32], u64)>, String> {
	let mut paid = Vec::with_capacity(claimed.len());
	for (i, &(asset, amount)) in claimed.iter().enumerate() {
		let vout = first + i;
		let want = ExplicitOutput::new(asset, amount, script.clone());
		match outputs.get(vout).and_then(ExplicitOutput::from_txout) {
			Some(out) if out == want => paid.push((out.asset.into_inner().to_byte_array(), out.value)),
			_ => return Err(format!("staker fee drip {} is not at output {}", i, vout)),
		}
	}
	Ok(paid)
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::store::{StakerFeeAccrualRow, StakerFeeAccrualState};

	/// In-memory mirror of the PostgreSQL `staker_fee_accrual` state machine
	/// (`V64__staker_fee_accrual.sql` + `store::staker_fees`), exercising the
	/// exact lifecycle invariants in `--lib` unit tests without requiring an
	/// external PostgreSQL daemon.
	#[derive(Default)]
	struct MemoryAccrualLedger {
		seq: u64,
		rows: BTreeMap<[u8; 32], (u64, StakerFeeAccrualRow)>,
	}

	impl MemoryAccrualLedger {
		fn accrue_on_fill_complete(
			&mut self,
			transfer_id: [u8; 32],
			payment_asset: AssetId,
			payment_atoms: u64,
			staker_fee_bps: u16,
		) -> bool {
			let Some((asset, amount)) = accrual_for_fill(payment_asset, payment_atoms, staker_fee_bps) else {
				return false;
			};
			if self.rows.contains_key(&transfer_id) {
				return false;
			}
			self.seq += 1;
			self.rows.insert(
				transfer_id,
				(
					self.seq,
					StakerFeeAccrualRow {
						transfer_id,
						asset: asset.into_inner().to_byte_array(),
						amount,
						state: StakerFeeAccrualState::Pending,
						claim_id: None,
						round_txid: None,
					},
				),
			);
			true
		}

		fn claim_for_round(
			&mut self,
			claim_id: [u8; 32],
			budgets: &[(AssetId, u64)],
			max_rows_per_asset: usize,
		) -> Vec<(AssetId, u64)> {
			let mut sorted_budgets: Vec<([u8; 32], u64)> = budgets
				.iter()
				.map(|(a, b)| (a.into_inner().to_byte_array(), *b))
				.collect();
			sorted_budgets.sort_by_key(|(a, _)| *a);
			sorted_budgets.dedup_by_key(|(a, _)| *a);

			let mut out = Vec::new();
			for (asset_bytes, budget) in sorted_budgets {
				if budget == 0 {
					continue;
				}
				let cap = budget
					.min(arca_covenant::record::MAX_VALUE)
					.min(i64::MAX as u64);
				let mut candidates: Vec<(u64, [u8; 32], u64)> = self
					.rows
					.values()
					.filter(|(_, r)| r.state == StakerFeeAccrualState::Pending && r.asset == asset_bytes && r.amount <= cap)
					.map(|(ord, r)| (*ord, r.transfer_id, r.amount))
					.collect();
				candidates.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
				candidates.truncate(max_rows_per_asset);

				let mut sum = 0u64;
				let mut picked = Vec::new();
				for (_, tid, amt) in candidates {
					if let Some(next) = sum.checked_add(amt) {
						if next <= cap {
							sum = next;
							picked.push(tid);
						}
					}
				}
				if sum > 0 {
					for tid in picked {
						let (_, row) = self.rows.get_mut(&tid).expect("candidate exists");
						row.state = StakerFeeAccrualState::Claimed;
						row.claim_id = Some(claim_id);
						row.round_txid = None;
					}
					out.push((AssetId::from_byte_array(asset_bytes), sum));
				}
			}
			out
		}

		fn bind_claim_to_round(&mut self, claim_id: [u8; 32], round_txid: [u8; 32]) -> usize {
			let mut n = 0;
			for (_, row) in self.rows.values_mut() {
				if row.state == StakerFeeAccrualState::Claimed && row.round_txid.is_none() && row.claim_id == Some(claim_id) {
					row.round_txid = Some(round_txid);
					n += 1;
				}
			}
			n
		}

		fn release_claim(&mut self, claim_id: [u8; 32]) -> usize {
			let mut n = 0;
			for (_, row) in self.rows.values_mut() {
				if row.state == StakerFeeAccrualState::Claimed && row.round_txid.is_none() && row.claim_id == Some(claim_id) {
					row.state = StakerFeeAccrualState::Pending;
					row.claim_id = None;
					row.round_txid = None;
					n += 1;
				}
			}
			n
		}

		fn release_claim_asset(&mut self, claim_id: [u8; 32], asset: AssetId) -> usize {
			let raw = asset.into_inner().to_byte_array();
			let mut n = 0;
			for (_, row) in self.rows.values_mut() {
				if row.state == StakerFeeAccrualState::Claimed
					&& row.round_txid.is_none() && row.claim_id == Some(claim_id)
					&& row.asset == raw
				{
					row.state = StakerFeeAccrualState::Pending;
					row.claim_id = None;
					row.round_txid = None;
					n += 1;
				}
			}
			n
		}

		fn release_round(&mut self, round_txid: [u8; 32]) -> usize {
			let mut n = 0;
			for (_, row) in self.rows.values_mut() {
				if matches!(row.state, StakerFeeAccrualState::Claimed | StakerFeeAccrualState::Flushed)
					&& row.round_txid == Some(round_txid)
				{
					row.state = StakerFeeAccrualState::Pending;
					row.claim_id = None;
					row.round_txid = None;
					n += 1;
				}
			}
			n
		}

		fn flush_round(&mut self, round_txid: [u8; 32]) -> usize {
			let mut n = 0;
			for (_, row) in self.rows.values_mut() {
				if row.state == StakerFeeAccrualState::Claimed && row.round_txid == Some(round_txid) {
					row.state = StakerFeeAccrualState::Flushed;
					n += 1;
				}
			}
			n
		}
	}

	fn asset(tag: u8) -> AssetId {
		AssetId::from_byte_array([tag; 32])
	}

	#[test]
	fn only_explicit_drips_at_the_expected_positions_count_as_paid() {
		let script = canonical_staker_fee_drip_script();
		let claim = [(asset(1), 10), (asset(2), 20)];
		let outputs: Vec<_> = drip_outputs(&claim, &script).iter().map(|o| o.txout()).collect();
		assert_eq!(verified_drips(&outputs, 0, &claim, &script).unwrap(), vec![([1; 32], 10), ([2; 32], 20)]);
		assert!(verified_drips(&outputs, 1, &claim, &script).is_err());
		assert!(verified_drips(&outputs[..1], 0, &claim, &script).is_err());
		assert!(verified_drips(&outputs, 0, &claim, &Script::new()).is_err());
		assert!(verified_drips(&outputs, 0, &[(asset(1), 11)], &script).is_err());
	}

	#[test]
	fn only_fundable_assets_count_toward_the_round_limit() {
		let pending: Vec<_> = (1..=19).map(|i| ([i; 32], 5)).collect();
		let balances = (9..=19).map(|i| (asset(i), 10)).collect();
		let needs = BTreeMap::from([(asset(9), 11), (asset(10), 6), (asset(11), 5)]);
		let mut budgets = vec![];
		add_fundable_assets(&mut budgets, &pending[..12], &balances, &needs);
		add_fundable_assets(&mut budgets, &pending[12..], &balances, &needs);
		assert_eq!(budgets.len(), 8);
		assert_eq!(budgets[0], ([11; 32], 5));
		assert_eq!(budgets[7], ([18; 32], 10));
	}

	#[test]
	fn affordable_row_survives_limit_and_bound_claim_survives_cleanup() {
		let mut ledger = MemoryAccrualLedger::default();
		let a = asset(1);
		let id = [3; 32];
		assert!(ledger.accrue_on_fill_complete([1; 32], a, 4000, 5));
		assert!(ledger.accrue_on_fill_complete([2; 32], a, 2000, 5));
		assert_eq!(ledger.claim_for_round(id, &[(a, 1)], 1), vec![(a, 1)]);
		assert_eq!(ledger.bind_claim_to_round(id, [4; 32]), 1);
		assert_eq!(ledger.bind_claim_to_round(id, [5; 32]), 0);
		assert_eq!(ledger.release_claim(id), 0);
		assert_eq!(ledger.release_claim_asset(id, a), 0);
		assert_eq!(ledger.flush_round([4; 32]), 1);
	}

	#[test]
	fn default_zero_bps_accrues_nothing_and_adds_zero_round_outputs() {
		let mut ledger = MemoryAccrualLedger::default();
		let usd = asset(0x11);
		assert_eq!(staker_fee_atoms(1_000_000, 0), 0);
		assert_eq!(accrual_for_fill(usd, 1_000_000, 0), None);
		assert!(!ledger.accrue_on_fill_complete([1; 32], usd, 1_000_000, 0));
		assert!(ledger.rows.is_empty(), "zero writes when staker_fee_bps == 0");

		let claimed = ledger.claim_for_round([9; 32], &[(usd, u64::MAX)], MAX_STAKER_FEE_ROWS_PER_ASSET);
		assert!(claimed.is_empty());
		let outputs = drip_outputs(&claimed, &canonical_staker_fee_drip_script());
		assert!(outputs.is_empty(), "zero outputs added when staker_fee_bps == 0");
	}

	#[test]
	fn exact_floor_math_and_u128_overflow_safety() {
		// 5 bps vectors: floor(payment_atoms * 5 / 10_000)
		assert_eq!(staker_fee_atoms(0, 5), 0);
		assert_eq!(staker_fee_atoms(1, 5), 0);
		assert_eq!(staker_fee_atoms(1_999, 5), 0);
		assert_eq!(staker_fee_atoms(2_000, 5), 1);
		assert_eq!(staker_fee_atoms(3_999, 5), 1);
		assert_eq!(staker_fee_atoms(4_000, 5), 2);
		assert_eq!(staker_fee_atoms(1_000_000, 5), 500);

		// Sub-atom accrual returns None so zero-atom rows are never stored.
		assert_eq!(accrual_for_fill(asset(0x22), 1_999, 5), None);
		assert_eq!(accrual_for_fill(asset(0x22), 2_000, 5), Some((asset(0x22), 1)));

		// Large u64 amounts do not overflow u128 intermediate multiplication and
		// safely cap at i64::MAX for PostgreSQL BIGINT storage.
		let consensus_max = arca_covenant::record::MAX_VALUE; // 2.1e15 < i64::MAX
		assert_eq!(staker_fee_atoms(consensus_max, 5), consensus_max / 2_000);
		assert_eq!(
			staker_fee_atoms(u64::MAX, 5),
			((u64::MAX as u128 * 5) / 10_000) as u64
		);
		assert_eq!(
			staker_fee_atoms(u64::MAX, 9_999),
			i64::MAX as u64,
			"results exceeding i64::MAX are safely capped to i64::MAX"
		);
	}

	#[test]
	fn idempotent_accrual_on_repeated_fill_completion() {
		let mut ledger = MemoryAccrualLedger::default();
		let usd = asset(0x33);
		let fill_id = [0xaa; 32];

		assert!(ledger.accrue_on_fill_complete(fill_id, usd, 1_000_000, 5));
		// Retries / finish_unsigned replays with the same transfer_id must never double-accrue.
		assert!(!ledger.accrue_on_fill_complete(fill_id, usd, 1_000_000, 5));
		assert!(!ledger.accrue_on_fill_complete(fill_id, usd, 2_000_000, 5));

		assert_eq!(ledger.rows.len(), 1);
		let (_, row) = &ledger.rows[&fill_id];
		assert_eq!(row.amount, 500);
		assert_eq!(row.state, StakerFeeAccrualState::Pending);
	}

	#[test]
	fn claim_round_failure_release_and_second_round_flush_lifecycle() {
		let mut ledger = MemoryAccrualLedger::default();
		let usd = asset(0x44);
		let eur = asset(0x55);
		let spk = canonical_staker_fee_drip_script();

		// Two USD fills (500 + 250 = 750) and one EUR fill (100), plus a sub-threshold fill (0 -> skipped).
		assert!(ledger.accrue_on_fill_complete([1; 32], usd, 1_000_000, 5));
		assert!(ledger.accrue_on_fill_complete([2; 32], usd, 500_000, 5));
		assert!(ledger.accrue_on_fill_complete([3; 32], eur, 200_000, 5));
		assert!(!ledger.accrue_on_fill_complete([4; 32], usd, 1_999, 5));
		assert_eq!(ledger.rows.len(), 3);

		// Round 1 claims both assets, then fails before insert_round -> released back to pending.
		let claim_1 = [0xc1; 32];
		let claimed_1 = ledger.claim_for_round(
			claim_1,
			&[(usd, 10_000), (eur, 10_000)],
			MAX_STAKER_FEE_ROWS_PER_ASSET,
		);
		assert_eq!(claimed_1, vec![(usd, 750), (eur, 100)]);
		// While claimed, a concurrent claim sees 0 pending rows.
		assert!(ledger
			.claim_for_round([0xc9; 32], &[(usd, 10_000), (eur, 10_000)], MAX_STAKER_FEE_ROWS_PER_ASSET)
			.is_empty());

		assert_eq!(ledger.release_claim(claim_1), 3);
		for (_, row) in ledger.rows.values() {
			assert_eq!(row.state, StakerFeeAccrualState::Pending);
			assert_eq!(row.claim_id, None);
			assert_eq!(row.round_txid, None);
		}

		// Round 2 claims, binds to round_2_txid, then is dropped unbroadcast / lost -> released back to pending.
		let claim_2 = [0xc2; 32];
		let round_2_txid = [0xd2; 32];
		let claimed_2 = ledger.claim_for_round(
			claim_2,
			&[(usd, 10_000), (eur, 10_000)],
			MAX_STAKER_FEE_ROWS_PER_ASSET,
		);
		assert_eq!(claimed_2, vec![(usd, 750), (eur, 100)]);
		assert_eq!(ledger.bind_claim_to_round(claim_2, round_2_txid), 3);
		assert_eq!(ledger.release_round(round_2_txid), 3);
		for (_, row) in ledger.rows.values() {
			assert_eq!(row.state, StakerFeeAccrualState::Pending);
			assert_eq!(row.round_txid, None);
		}

		// Round 3 claims, binds to round_3_txid, builds one explicit output per asset, and finalizes -> flushed!
		let claim_3 = [0xc3; 32];
		let round_3_txid = [0xd3; 32];
		let claimed_3 = ledger.claim_for_round(
			claim_3,
			&[(usd, 10_000), (eur, 10_000)],
			MAX_STAKER_FEE_ROWS_PER_ASSET,
		);
		assert_eq!(claimed_3, vec![(usd, 750), (eur, 100)]);
		let outs = drip_outputs(&claimed_3, &spk);
		assert_eq!(
			outs,
			vec![
				ExplicitOutput::new(usd, 750, spk.clone()),
				ExplicitOutput::new(eur, 100, spk.clone()),
			]
		);
		assert_eq!(ledger.bind_claim_to_round(claim_3, round_3_txid), 3);
		assert_eq!(ledger.flush_round(round_3_txid), 3);
		for (_, row) in ledger.rows.values() {
			assert_eq!(row.state, StakerFeeAccrualState::Flushed);
			assert_eq!(row.round_txid, Some(round_3_txid));
		}
		// Subsequent round finds nothing pending.
		assert!(ledger
			.claim_for_round([0xc4; 32], &[(usd, 10_000), (eur, 10_000)], MAX_STAKER_FEE_ROWS_PER_ASSET)
			.is_empty());
	}

	#[test]
	fn partial_asset_shortage_releases_only_short_asset_and_preserves_batch_offboard_indices() {
		let mut ledger = MemoryAccrualLedger::default();
		let usd = asset(0x61);
		let eur = asset(0x62);
		let spk = canonical_staker_fee_drip_script();

		assert!(ledger.accrue_on_fill_complete([0x10; 32], usd, 1_000_000, 5)); // 500
		assert!(ledger.accrue_on_fill_complete([0x20; 32], eur, 400_000, 5)); // 200

		let claim_id = [0xe1; 32];
		let mut claimed = ledger.claim_for_round(
			claim_id,
			&[(usd, 10_000), (eur, 10_000)],
			MAX_STAKER_FEE_ROWS_PER_ASSET,
		);
		assert_eq!(claimed, vec![(usd, 500), (eur, 200)]);

		// Simulate WalletError::Insufficient on EUR during build_round: EUR is released back to
		// pending while USD stays claimed and flushes in this round right after offboards.
		assert_eq!(ledger.release_claim_asset(claim_id, eur), 1);
		claimed.retain(|(a, _)| *a != eur);
		assert_eq!(claimed, vec![(usd, 500)]);

		let base: u32 = 2; // e.g. 1 on-chain fill -> outputs 0, 1
		let stride: u32 = 2; // sweep enabled -> batch + token
		let num_trees: u32 = 1;
		let num_offboards: u32 = 1;
		let mut round_outputs = vec![
			ExplicitOutput::new(asset(0x01), 10_000, spk.clone()), // fill credit (0)
			ExplicitOutput::new(asset(0x02), 5_000, spk.clone()),  // fill rest (1)
			ExplicitOutput::new(asset(0x02), 50_000, spk.clone()), // batch 0 at base=2
			ExplicitOutput::new(asset(0x03), 1, spk.clone()),      // batch 0 token at 3
			ExplicitOutput::new(asset(0x02), 9_000, spk.clone()),  // offboard 0 at 4
		];
		round_outputs.extend(drip_outputs(&claimed, &spk));

		assert_eq!(base, 2);
		assert_eq!(base + stride * num_trees, 4, "offboard vout unchanged");
		let drip_vout = (base + stride * num_trees + num_offboards) as usize;
		assert_eq!(drip_vout, 5);
		assert_eq!(round_outputs[drip_vout], ExplicitOutput::new(usd, 500, spk));

		let round_1 = [0xf1; 32];
		assert_eq!(ledger.bind_claim_to_round(claim_id, round_1), 1);
		assert_eq!(ledger.flush_round(round_1), 1);
		assert_eq!(ledger.rows[&[0x10; 32]].1.state, StakerFeeAccrualState::Flushed);
		assert_eq!(ledger.rows[&[0x20; 32]].1.state, StakerFeeAccrualState::Pending);
	}

	#[test]
	fn config_validation_checks_bps_bounds_and_canonical_or_custom_taproot_spk() {
		let (bps, spk) = validate_staker_fee_config(0, DEFAULT_STAKER_FEE_DRIP_SCRIPT_HEX).unwrap();
		assert_eq!(bps, 0);
		assert_eq!(spk.len(), 34);
		assert!(spk.is_v1_p2tr());
		assert_eq!(
			crate::signer::hex(spk.as_bytes()),
			DEFAULT_STAKER_FEE_DRIP_SCRIPT_HEX
		);

		// Typical 5 bps and upper bound MAX_STAKER_FEE_BPS (1,000) succeed; uppercase hex is accepted.
		assert!(validate_staker_fee_config(5, DEFAULT_STAKER_FEE_DRIP_SCRIPT_HEX).is_ok());
		assert!(validate_staker_fee_config(
			MAX_STAKER_FEE_BPS,
			&DEFAULT_STAKER_FEE_DRIP_SCRIPT_HEX.to_ascii_uppercase()
		)
		.is_ok());

		// Bad bps (> MAX_STAKER_FEE_BPS, 10_000, u16::MAX) rejected.
		assert!(validate_staker_fee_config(MAX_STAKER_FEE_BPS + 1, DEFAULT_STAKER_FEE_DRIP_SCRIPT_HEX).is_err());
		assert!(validate_staker_fee_config(10_000, DEFAULT_STAKER_FEE_DRIP_SCRIPT_HEX).is_err());
		assert!(validate_staker_fee_config(u16::MAX, DEFAULT_STAKER_FEE_DRIP_SCRIPT_HEX).is_err());

		// Bad scripts (empty, odd length, non-hex, non-Taproot P2WPKH, wrong witness version, off-curve key) rejected.
		assert!(validate_staker_fee_config(5, "").is_err());
		assert!(validate_staker_fee_config(5, "512").is_err());
		assert!(validate_staker_fee_config(5, "5120zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_err());
		assert!(validate_staker_fee_config(5, "0014751e76e8199196d454941c45d1b3a323f1433bd6").is_err());
		assert!(validate_staker_fee_config(5, "5220583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c").is_err());
		assert!(validate_staker_fee_config(5, "5120ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff").is_err());
	}

	#[test]
	fn issuer_asset_fills_do_not_accrue_staker_fee() {
		use elements::{BlockHash, OutPoint};
		use elements::hashes::Hash as _;
		use arca_covenant::limiter::{LimiterParams, LimiterState};
		use crate::issuer::IssuerAsset;
		use crate::params::{AssetParams, Assets};

		let issuer_asset = asset(0x11);
		let regular_asset = asset(0x22);
		let unlisted_asset = asset(0x33);
		let key = XOnlyPublicKey::from_slice(&[2u8; 32]).expect("valid x-only key");
		let issuer = IssuerAsset {
			limiter: LimiterParams {
				asset: issuer_asset,
				token: asset(0x12),
				operator: key,
				cold: key,
				window: 10,
				allowance: 1_000_000,
				recovery_delay: 1,
			},
			genesis: BlockHash::all_zeros(),
			entropy: [0xaa; 32],
			start: OutPoint::null(),
			start_state: LimiterState::default(),
		};
		let assets = Assets::new(
			vec![
				(issuer_asset, AssetParams { issuer: Some(issuer), ..Default::default() }),
				(regular_asset, AssetParams::default()),
			],
			None,
		);

		assert_eq!(accrual_for_order_fill(&assets, issuer_asset, 1_000_000, 5), None);
		assert_eq!(
			accrual_for_order_fill(&assets, regular_asset, 1_000_000, 5),
			Some((regular_asset.into_inner().to_byte_array(), 500)),
		);
		assert_eq!(
			accrual_for_order_fill(&assets, unlisted_asset, 1_000_000, 5),
			Some((unlisted_asset.into_inner().to_byte_array(), 500)),
		);
		assert_eq!(accrual_for_order_fill(&assets, regular_asset, 1_000_000, 0), None);
	}
}
