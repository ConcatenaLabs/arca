//! An Arca funding epoch for a SeqDEX perpetuals vault (§4.1).
//!
//! A funding transaction locks settlement plus an exit fee at output 0 and
//! both vault token atoms at output 1, under the same three leaves. The two
//! coins always move together. Either party can pre-sign the delayed landing
//! using just that transaction's id. Keep it and the latest co-signed state
//! until a competing splice confirms. A proposed splice changes neither.
//!
//! The landing precedes INITIATE_EXIT. It leaves an active pledge receipt
//! untouched, so even a change to the receipt's expiry flags cannot invalidate
//! the exit. A splice instead moves the receipt in the same transaction.
//! The caller supplies authenticated funding and receipt outpoints, program
//! roots, and fees from the verified closing state. Chain inclusion, age and
//! the portfolio and Bitcoin proofs belong to their respective verifiers.

use std::collections::HashSet;

use elements::confidential::Value;
use elements::hex::FromHex;
use elements::opcodes::all::*;
use elements::script::Builder;
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, BlockHash, LockTime, OutPoint, Script, Sequence, Txid};

use crate::order::tapdata;
use crate::record::MAX_VALUE;
use crate::script::{asset_bytes, sha256, BuilderExt, ExplicitOutput};
use crate::sign::{script_spend_sighash, verify_digest};
use crate::spend::{assemble, FeeSource, SpendError, UnrollTx, FINAL};
use crate::taptree::{TapNode, TapOutput};

/// First amount flushed on a refresh (§6.2).
pub const FLUSH_THRESHOLD: u64 = 1_441;

// sequentia-contracts v1 descriptor roots.
const ANCHOR_CMR: &str = "f416e96297125dc81095fe01ec013358b5af1650da94d68de8799a00346f272c";
const AUX_ESCROW_CMR: &str = "a5b951e8b1f8ca6cbac8104cd80a1028558a78f5b70c74cb57f6ccf2cc865156";
const DRIP_CMR: &str = "1a176032f6cc58f8f1f99e6ff39f817d5b02599588c02fd9fb9520d2c20f5010";
const ORACLE_BOND_2_CMR: &str = "a784e8cde1b0f480c5109eb7d7800127a3f0515110a7d6390146851b91c719a8";
const RECEIPT_CMR: &str = "bff929f0fa17d2b14baa4fb4230e202f2380073d88d15c80c1f72a661a0d8c40";

fn contract(cmr: [u8; 32], data: &[u8]) -> TapOutput {
	TapOutput::with_nodes(vec![(1, TapNode::Simplicity(cmr)), (1, TapNode::Hidden(tapdata(data)))])
}

/// The standard seqdex/fee-drip output with a denominator of 1,440.
pub fn staker_fee_drip() -> Script {
	contract(FromHex::from_hex(DRIP_CMR).expect("fee-drip root"), &(FLUSH_THRESHOLD - 1).to_be_bytes()).script_pubkey()
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PerpVaultError {
	#[error("invalid vault epoch or funding amounts")]
	Epoch,
	#[error("the splice must advance exactly one epoch of the same vault")]
	Continuity,
	#[error("staker fees violate the closing balance or the committed floor")]
	Fees,
	#[error("the pledge receipt does not match the epoch transition")]
	Pledge,
	#[error("invalid or duplicate funding input")]
	Input,
	#[error("the outputs and explicit fee do not balance the inputs")]
	Balance,
	#[error("the transaction differs from the agreed vault spend")]
	Transaction,
	#[error("invalid vault witness on input {0}")]
	Witness(usize),
	#[error("additional input {0} needs a valid external witness")]
	External(usize),
	#[error(transparent)]
	Spend(#[from] SpendError),
}

/// Amounts are atoms, asset ids are in internal byte order and both locks
/// are block heights (absolute and relative respectively).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerpVaultEpoch {
	pub vault_id: [u8; 32],
	pub funding_epoch: u64,
	pub trader_key: XOnlyPublicKey,
	pub clearing_key: XOnlyPublicKey,
	pub operator_key: XOnlyPublicKey,
	pub perp_vault_cmr: [u8; 32],
	/// Other principal roots required by seqdex/principal-anchor.
	pub contest_cmr: [u8; 32],
	pub liq_contest_cmr: [u8; 32],
	/// Commitment to the remaining static vault terms.
	pub epoch_data_hash: [u8; 32],
	pub expiry_height: u32,
	pub exit_delta: u16,
	pub settle_asset: [u8; 32],
	pub settle_total: u64,
	/// Pre-funded in the settlement asset, outside the four buckets.
	pub exit_fee: u64,
	pub vault_token_asset: [u8; 32],
	pub pledge_token_asset: Option<[u8; 32]>,
	pub committed_fee_floor: u64,
}

impl PerpVaultEpoch {
	pub fn check(&self) -> Result<(), PerpVaultError> {
		if self.trader_key == self.clearing_key
			|| self.trader_key == self.operator_key
			|| self.clearing_key == self.operator_key
			|| !(1..500_000_000).contains(&self.expiry_height)
			|| self.exit_delta == 0
			|| self.settle_total == 0
			|| self.exit_fee == 0
			|| self.committed_fee_floor > self.settle_total
			|| self.settle_total.checked_add(self.exit_fee).is_none_or(|v| v > MAX_VALUE - 2)
			|| self.vault_token_asset == self.settle_asset
			|| self.pledge_token_asset.is_some_and(|p| p == self.vault_token_asset || p == self.settle_asset)
		{
			return Err(PerpVaultError::Epoch);
		}
		Ok(())
	}

	fn settle(&self) -> AssetId {
		AssetId::from_byte_array(self.settle_asset)
	}

	fn cmr_set_hash(&self) -> [u8; 32] {
		sha256(&[self.perp_vault_cmr, self.contest_cmr, self.liq_contest_cmr].concat())
	}

	/// Bind a pledge receipt to this vault's token and contract roots.
	pub fn vault_binding_hash(&self) -> [u8; 32] {
		let anchor = FromHex::from_hex(ANCHOR_CMR).expect("principal-anchor root");
		let bond = FromHex::from_hex(ORACLE_BOND_2_CMR).expect("oracle-bond-2 root");
		sha256(&[self.vault_token_asset, anchor, self.cmr_set_hash(), bond].concat())
	}

	/// Principal TapData preimage. The state domain starts with the vault
	/// and little-endian epoch. A presence byte distinguishes a missing
	/// pledge from every possible asset id.
	pub fn data_bytes(&self) -> Vec<u8> {
		let mut b = self.vault_id.to_vec();
		b.extend(self.funding_epoch.to_le_bytes());
		b.extend(self.epoch_data_hash);
		b.extend(self.trader_key.serialize());
		b.extend(self.clearing_key.serialize());
		b.extend(self.operator_key.serialize());
		b.extend(self.cmr_set_hash());
		b.extend(self.expiry_height.to_le_bytes());
		b.extend(self.exit_delta.to_le_bytes());
		b.extend(self.settle_asset);
		b.extend(self.settle_total.to_le_bytes());
		b.extend(self.exit_fee.to_le_bytes());
		b.extend(self.vault_token_asset);
		b.push(u8::from(self.pledge_token_asset.is_some()));
		b.extend(self.pledge_token_asset.unwrap_or_default());
		b.extend(self.committed_fee_floor.to_le_bytes());
		b
	}

	pub fn principal(&self) -> TapOutput {
		contract(self.perp_vault_cmr, &self.data_bytes())
	}

	pub fn anchor(&self) -> TapOutput {
		anchor(self.vault_token_asset, self.vault_id, self.funding_epoch, self.cmr_set_hash())
	}

	/// seqdex/perp-aux-escrow uses the companion's big-endian funding epoch.
	pub fn aux_escrow(&self, asset: [u8; 32]) -> TapOutput {
		let anchor = FromHex::from_hex(ANCHOR_CMR).expect("principal-anchor root");
		self.aux_escrow_with_roots(asset, anchor, self.cmr_set_hash())
	}

	fn aux_escrow_with_roots(&self, asset: [u8; 32], anchor: [u8; 32], set: [u8; 32]) -> TapOutput {
		let mut b = self.vault_token_asset.to_vec();
		b.extend(self.vault_id);
		b.extend(self.funding_epoch.to_be_bytes());
		b.extend(anchor);
		b.extend(set);
		b.extend(asset);
		b.extend(self.trader_key.serialize());
		b.extend(self.clearing_key.serialize());
		contract(FromHex::from_hex(AUX_ESCROW_CMR).expect("perp-aux-escrow root"), &b)
	}

	pub fn landing_outputs(&self) -> [ExplicitOutput; 2] {
		[
			ExplicitOutput::new(self.settle(), self.settle_total, self.principal().script_pubkey()),
			ExplicitOutput::new(AssetId::from_byte_array(self.vault_token_asset), 2, self.anchor().script_pubkey()),
		]
	}

	/// F_collab3. Witness order is operator, clearing, trader. Each
	/// SIGHASH_DEFAULT covers every prevout, issuance and output.
	pub fn collab_script(&self) -> Script {
		Builder::new()
			.push_slice(&self.trader_key.serialize())
			.push_opcode(OP_CHECKSIGVERIFY)
			.push_slice(&self.clearing_key.serialize())
			.push_opcode(OP_CHECKSIGVERIFY)
			.push_slice(&self.operator_key.serialize())
			.push_opcode(OP_CHECKSIG)
			.into_script()
	}

	// Both delayed paths require sibling inputs and pin the same two
	// explicit outputs. Neither signer can redirect the other's balance.
	fn landing(&self, b: Builder) -> Builder {
		let mut b = b
			.push_opcode(OP_INSPECTNUMINPUTS)
			.push_int(2)
			.push_opcode(OP_EQUALVERIFY)
			.push_opcode(OP_INSPECTNUMOUTPUTS)
			.push_int(3)
			.push_opcode(OP_EQUALVERIFY);
		for (i, output) in self.landing_outputs().iter().enumerate() {
			b = b
				.push_int(i as i64)
				.ops(&[OP_INSPECTINPUTOUTPOINT, OP_DROP])
				.push_slice(&(i as u32).to_le_bytes())
				.push_opcode(OP_EQUALVERIFY)
				.push_int(i as i64)
				.push_opcode(OP_INSPECTINPUTISSUANCE)
				.push_int(0)
				.push_opcode(OP_EQUALVERIFY)
				.output_record(i as i64)
				.push_slice(&output.record())
				.push_opcode(OP_EQUALVERIFY)
				.push_int(i as i64)
				.push_opcode(OP_INSPECTOUTPUTNONCE)
				.push_int(0)
				.push_opcode(OP_EQUALVERIFY);
		}
		// The two previous txids are left on the stack.
		let fee = ExplicitOutput::new(self.settle(), self.exit_fee, Script::new());
		b.push_opcode(OP_EQUALVERIFY)
			.output_record(2)
			.push_slice(&fee.record())
			.push_opcode(OP_EQUALVERIFY)
			.push_int(2)
			.push_opcode(OP_INSPECTOUTPUTNONCE)
			.push_int(0)
			.push_opcode(OP_EQUALVERIFY)
	}

	/// D. Expiry lets the operator land the vault, never take its funds.
	pub fn decay_script(&self) -> Script {
		self.landing(Builder::new().push_int(self.expiry_height.into()).ops(&[OP_CLTV, OP_DROP]))
			.push_slice(&self.operator_key.serialize())
			.push_opcode(OP_CHECKSIG)
			.into_script()
	}

	/// E_perp_vault(e). One signature from either principal, the other
	/// slot empty. Output 0's program commits to the CMR and epoch TapData.
	pub fn exit_script(&self) -> Script {
		self.landing(Builder::new().push_int(self.exit_delta.into()).ops(&[OP_CSV, OP_DROP]))
			.push_slice(&self.trader_key.serialize())
			.push_opcode(OP_CHECKSIG)
			.push_slice(&self.clearing_key.serialize())
			.push_opcode(OP_CHECKSIGADD)
			.push_int(1)
			.push_opcode(OP_NUMEQUAL)
			.into_script()
	}

	pub fn taproot(&self) -> TapOutput {
		TapOutput::new(vec![(2, self.collab_script()), (2, self.decay_script()), (1, self.exit_script())])
	}

	pub fn script_pubkey(&self) -> Script {
		self.taproot().script_pubkey()
	}

	/// Outputs 0 and 1 of the funding transaction, including a splice.
	pub fn funding_outputs(&self) -> Result<[ExplicitOutput; 2], PerpVaultError> {
		self.check()?;
		let spk = self.script_pubkey();
		Ok([
			ExplicitOutput::new(self.settle(), self.settle_total + self.exit_fee, spk.clone()),
			ExplicitOutput::new(AssetId::from_byte_array(self.vault_token_asset), 2, spk),
		])
	}

	/// Prepare an exit without consulting a successor or a fee wallet.
	pub fn exit(&self, genesis: BlockHash, funding: Txid) -> Result<PerpVaultSpend, PerpVaultError> {
		let inputs = self.inputs(funding, Sequence(self.exit_delta.into()))?;
		let tx = assemble(LockTime::ZERO, inputs, &self.landing_outputs(), &FeeSource::Reserve, FINAL)?;
		PerpVaultSpend::new(self, genesis, tx, None)
	}

	fn inputs(
		&self,
		funding: Txid,
		sequence: Sequence,
	) -> Result<Vec<(OutPoint, elements::TxOut, Sequence)>, PerpVaultError> {
		Ok(self
			.funding_outputs()?
			.into_iter()
			.enumerate()
			.map(|(i, o)| (OutPoint::new(funding, i as u32), o.txout(), sequence))
			.collect())
	}
}

// The principal-anchor template uses a big-endian u64 slot.
fn anchor(token: [u8; 32], vault: [u8; 32], epoch: u64, set: [u8; 32]) -> TapOutput {
	let mut b = token.to_vec();
	b.extend(vault);
	b.extend(epoch.to_be_bytes());
	b.extend(set);
	contract(FromHex::from_hex(ANCHOR_CMR).expect("principal-anchor root"), &b)
}

/// The immutable part of a receipt and its two irreversible expiry flags.
/// The token id comes from the epoch. Status 0 is ACTIVE and 1 is RELEASED.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PledgeReceipt {
	pub static_hash: [u8; 32],
	pub credit_expired: bool,
	pub seize_expired: bool,
}

impl PledgeReceipt {
	/// The 107-byte TapData of seqdex/btc-pledge-receipt. Only a certified
	/// receipt would carry a nonzero expected_sha_outputs.
	pub fn taproot(&self, vault_binding_hash: [u8; 32], epoch: u64, released: bool) -> TapOutput {
		let mut b = self.static_hash.to_vec();
		b.extend(vault_binding_hash);
		b.extend(epoch.to_le_bytes());
		b.extend([u8::from(self.credit_expired), u8::from(self.seize_expired), u8::from(released)]);
		b.extend([0; 32]);
		contract(FromHex::from_hex(RECEIPT_CMR).expect("btc-pledge-receipt root"), &b)
	}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PledgeChange {
	None,
	/// Issue at input 0 and co-spend the Bitcoin proof input at index 2.
	/// Supply the authenticated SPV output for this PledgeStatic hash.
	/// The Arca layer cannot establish Bitcoin inclusion from a scriptPubKey.
	Register {
		receipt: PledgeReceipt,
		proof: (OutPoint, ExplicitOutput),
	},
	Rebind {
		receipt: PledgeReceipt,
		outpoint: OutPoint,
	},
	Release {
		receipt: PledgeReceipt,
		outpoint: OutPoint,
	},
}

/// Agreed terms of the splice. Additional coins fund deposits or the fee.
/// Withdrawals include change and the next epoch's auxiliary escrows.
/// The fee is the last output and must equal the entire remaining margin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Splice {
	pub next: PerpVaultEpoch,
	/// From the co-signed closing state for the current funding epoch.
	pub pending_staker_fees: u64,
	pub pledge: PledgeChange,
	pub deposits: Vec<(OutPoint, ExplicitOutput)>,
	pub withdrawals: Vec<ExplicitOutput>,
	pub fee_asset: AssetId,
	pub fee: u64,
}

impl PerpVaultEpoch {
	/// Prepare an atomic replacement. Both sides should run this check
	/// against the agreed terms before signing either input.
	pub fn splice(&self, genesis: BlockHash, funding: Txid, plan: &Splice) -> Result<PerpVaultSpend, PerpVaultError> {
		use PerpVaultError as Error;
		let next = &plan.next;
		if self.funding_epoch.checked_add(1) != Some(next.funding_epoch)
			|| self.vault_id != next.vault_id
			|| self.vault_token_asset != next.vault_token_asset
			|| self.perp_vault_cmr != next.perp_vault_cmr
			|| self.contest_cmr != next.contest_cmr
			|| self.liq_contest_cmr != next.liq_contest_cmr
			|| self.settle_asset != next.settle_asset
			|| self.trader_key != next.trader_key
			|| self.clearing_key != next.clearing_key
		{
			return Err(Error::Continuity);
		}
		let pending = plan.pending_staker_fees;
		let flush = pending >= FLUSH_THRESHOLD;
		let floor = if flush { 0 } else { pending };
		if pending < self.committed_fee_floor || pending > self.settle_total || next.committed_fee_floor != floor {
			return Err(Error::Fees);
		}
		let mut inputs = self.inputs(funding, FINAL)?;
		let mut outputs = next.funding_outputs()?.to_vec();
		let drip = staker_fee_drip();
		let reserved = |asset| {
			let id = asset_bytes(asset);
			id == self.vault_token_asset || Some(id) == self.pledge_token_asset || Some(id) == next.pledge_token_asset
		};
		let ordinary = |o: &ExplicitOutput| {
			!reserved(o.asset) && o.value > 0 && !o.script_pubkey.is_empty() && !o.script_pubkey.is_op_return()
		};
		let mut issued = None;
		match (self.pledge_token_asset, next.pledge_token_asset, &plan.pledge) {
			(None, None, PledgeChange::None) => {}
			(None, Some(id), PledgeChange::Register { receipt, proof: (point, proof) }) => {
				let token = crate::connector_asset(funding, 0);
				if id != asset_bytes(token)
					|| receipt.credit_expired
					|| receipt.seize_expired
					|| !ordinary(proof)
					|| !proof.script_pubkey.is_v1_p2tr()
				{
					return Err(Error::Pledge);
				}
				inputs.push((*point, proof.txout(), FINAL));
				let mut statement = b"SQP1".to_vec();
				statement.extend(receipt.static_hash);
				outputs.push(ExplicitOutput::new(self.settle(), 0, Script::new_op_return(&statement)));
				// Issuance supplies this one output separately from the input margins.
				let active = receipt.taproot(self.vault_binding_hash(), next.funding_epoch, false);
				issued = Some(ExplicitOutput::new(token, 1, active.script_pubkey()));
			}
			(Some(id), _, PledgeChange::Rebind { receipt, outpoint } | PledgeChange::Release { receipt, outpoint }) => {
				let release = matches!(plan.pledge, PledgeChange::Release { .. });
				if next.pledge_token_asset != (!release).then_some(id)
					|| (receipt.seize_expired && !receipt.credit_expired)
				{
					return Err(Error::Pledge);
				}
				let asset = AssetId::from_byte_array(id);
				let binding = self.vault_binding_hash();
				let active = receipt.taproot(binding, self.funding_epoch, false);
				inputs.push((*outpoint, ExplicitOutput::new(asset, 1, active.script_pubkey()).txout(), FINAL));
				let epoch = if release { self.funding_epoch } else { next.funding_epoch };
				outputs.push(ExplicitOutput::new(asset, 1, receipt.taproot(binding, epoch, release).script_pubkey()));
			}
			_ => return Err(Error::Pledge),
		}
		if flush {
			outputs.push(ExplicitOutput::new(self.settle(), pending, drip.clone()));
		}
		for (point, coin) in &plan.deposits {
			if !ordinary(coin) {
				return Err(Error::Input);
			}
			inputs.push((*point, coin.txout(), FINAL));
		}
		if plan.fee == 0
			|| reserved(plan.fee_asset)
			|| plan.withdrawals.iter().any(|o| !ordinary(o) || o.script_pubkey == drip)
		{
			return Err(Error::Balance);
		}
		outputs.extend_from_slice(&plan.withdrawals);
		let mut seen = HashSet::new();
		if inputs.iter().any(|(p, _, _)| p.vout >= 1 << 30 || !seen.insert(*p)) {
			return Err(Error::Input);
		}
		let mut spend = assemble(LockTime::ZERO, inputs, &outputs, &FeeSource::Reserve, FINAL)?;
		if spend.tx.output.last() != Some(&elements::TxOut::new_fee(plan.fee, plan.fee_asset)) {
			return Err(Error::Balance);
		}
		if let Some(receipt) = issued {
			spend.tx.input[0].asset_issuance =
				elements::AssetIssuance { amount: Value::Explicit(1), denomination: 0, ..Default::default() };
			spend.tx.output.insert(2, receipt.txout());
		}
		let total = spend.tx.output.iter().try_fold(0u64, |sum, o| sum.checked_add(o.value.explicit()?));
		if total.is_none_or(|v| v > MAX_VALUE) {
			return Err(Error::Balance);
		}
		PerpVaultSpend::new(self, genesis, spend, Some(plan))
	}
}

/// One signature per sibling input, in input order.
#[derive(Debug, Clone, Copy)]
pub enum VaultSignatures<'a> {
	Trader(&'a [Signature; 2]),
	Clearing(&'a [Signature; 2]),
	Collab { trader: &'a [Signature; 2], clearing: &'a [Signature; 2], operator: &'a [Signature; 2] },
}

/// A checked unsigned transaction and its signing context. Rebuild this
/// from the agreed epoch and terms when verifying a peer's transaction.
#[derive(Debug, Clone)]
pub struct PerpVaultSpend {
	unsigned: UnrollTx,
	spv_input: Option<usize>,
	sighashes: [[u8; 32]; 2],
	script: Script,
	control: Vec<u8>,
	trader: XOnlyPublicKey,
	clearing: XOnlyPublicKey,
	operator: Option<XOnlyPublicKey>,
}

impl PerpVaultSpend {
	fn new(
		epoch: &PerpVaultEpoch,
		genesis: BlockHash,
		unsigned: UnrollTx,
		splice: Option<&Splice>,
	) -> Result<Self, PerpVaultError> {
		let script = if splice.is_some() { epoch.collab_script() } else { epoch.exit_script() };
		let control = epoch.taproot().control_block(&script).expect("vault leaf");
		let digest =
			|i| script_spend_sighash(&unsigned.tx, i, &unsigned.prevouts, &script, genesis).map_err(SpendError::from);
		Ok(Self {
			sighashes: [digest(0)?, digest(1)?],
			unsigned,
			spv_input: splice.filter(|p| matches!(p.pledge, PledgeChange::Register { .. })).map(|_| 2),
			script,
			control,
			trader: epoch.trader_key,
			clearing: epoch.clearing_key,
			operator: splice.map(|_| epoch.operator_key),
		})
	}

	pub fn unsigned(&self) -> &UnrollTx {
		&self.unsigned
	}

	pub fn sighashes(&self) -> [[u8; 32]; 2] {
		self.sighashes
	}

	/// Attach and check both vault witnesses. A splice's additional
	/// inputs still need their own witnesses from the respective wallets.
	pub fn signed(&self, signatures: VaultSignatures<'_>) -> Result<UnrollTx, PerpVaultError> {
		let mut spend = self.unsigned.clone();
		for (i, input) in spend.tx.input.iter_mut().take(2).enumerate() {
			let bytes = |s: Signature| s.as_ref().to_vec();
			let mut stack = match signatures {
				VaultSignatures::Trader(s) => vec![vec![], bytes(s[i])],
				VaultSignatures::Clearing(s) => vec![bytes(s[i]), vec![]],
				VaultSignatures::Collab { trader, clearing, operator } => {
					vec![bytes(operator[i]), bytes(clearing[i]), bytes(trader[i])]
				}
			};
			stack.push(self.script.to_bytes());
			stack.push(self.control.clone());
			self.check_witness(i, &stack)?;
			input.witness.script_witness = stack;
		}
		Ok(spend)
	}

	fn check_witness(&self, i: usize, stack: &[Vec<u8>]) -> Result<(), PerpVaultError> {
		let err = PerpVaultError::Witness(i);
		let [items @ .., script, control] = stack else { return Err(err) };
		if script != self.script.as_bytes() || control != &self.control {
			return Err(err);
		}
		let valid = |bytes: &[u8], key| {
			Signature::from_slice(bytes).is_ok_and(|sig| verify_digest(&sig, &self.sighashes[i], key))
		};
		let ok = match (self.operator, items) {
			(Some(key), [op, c, t]) => valid(op, &key) && valid(c, &self.clearing) && valid(t, &self.trader),
			(None, [c, t]) => (c.is_empty() && valid(t, &self.trader)) || (t.is_empty() && valid(c, &self.clearing)),
			_ => false,
		};
		if ok {
			Ok(())
		} else {
			Err(err)
		}
	}

	/// Verify a complete exit or a splice with only the sibling inputs.
	pub fn verify(&self, spend: &UnrollTx) -> Result<(), PerpVaultError> {
		self.verify_with(spend, |_, _| false)
	}

	/// Verify the entire agreed transaction, including all prevouts,
	/// sequences, issuance, output ordering, fee and witness shape. For a
	/// receipt, SPV proof or deposit the caller must additionally validate
	/// that input's script with the chain interpreter. Only the registration
	/// proof input may carry a pegin witness.
	pub fn verify_with(
		&self,
		spend: &UnrollTx,
		verify_input: impl Fn(&UnrollTx, usize) -> bool,
	) -> Result<(), PerpVaultError> {
		let mut expected = self.unsigned.clone();
		for (i, (input, actual)) in expected.tx.input.iter_mut().zip(&spend.tx.input).enumerate() {
			input.witness.script_witness.clone_from(&actual.witness.script_witness);
			if self.spv_input == Some(i) {
				input.witness.pegin_witness.clone_from(&actual.witness.pegin_witness);
			}
		}
		if &expected != spend {
			return Err(PerpVaultError::Transaction);
		}
		for (i, input) in spend.tx.input.iter().enumerate() {
			let stack = &input.witness.script_witness;
			if i < 2 {
				self.check_witness(i, stack)?;
			} else if stack.is_empty() || crate::witness::annex(stack).is_some() || !verify_input(spend, i) {
				return Err(PerpVaultError::External(i));
			}
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::order::{tapbranch, tapleaf};
	use crate::sign::sign_digest;
	use crate::taptree::{nums, secp};
	use arca_consensus::Verifier;
	use elements::hashes::Hash;
	use elements::schnorr::TapTweak;
	use elements::secp256k1_zkp::Keypair;
	use elements::taproot::ControlBlock;
	use elements::TxOut;

	fn key(n: u8) -> Keypair {
		Keypair::from_seckey_slice(secp(), &[n; 32]).unwrap()
	}

	fn genesis() -> BlockHash {
		BlockHash::from_byte_array([7; 32])
	}

	fn funding() -> Txid {
		Txid::from_byte_array([8; 32])
	}

	fn epoch() -> PerpVaultEpoch {
		PerpVaultEpoch {
			vault_id: [5; 32],
			funding_epoch: 7,
			trader_key: key(1).x_only_public_key().0,
			clearing_key: key(2).x_only_public_key().0,
			operator_key: key(3).x_only_public_key().0,
			perp_vault_cmr: [6; 32],
			contest_cmr: [7; 32],
			liq_contest_cmr: [8; 32],
			epoch_data_hash: [9; 32],
			expiry_height: 750_000,
			exit_delta: 144,
			settle_asset: [10; 32],
			settle_total: 1_000_000,
			exit_fee: 500,
			vault_token_asset: [11; 32],
			pledge_token_asset: None,
			committed_fee_floor: 20,
		}
	}

	fn plan(e: PerpVaultEpoch, pending: u64) -> Splice {
		let mut next = e;
		next.funding_epoch += 1;
		next.settle_total -= 100;
		if pending >= FLUSH_THRESHOLD {
			next.committed_fee_floor = 0;
			next.settle_total -= pending;
		} else {
			next.committed_fee_floor = pending;
		}
		Splice {
			next,
			pending_staker_fees: pending,
			pledge: PledgeChange::None,
			deposits: vec![],
			withdrawals: vec![],
			fee_asset: e.settle(),
			fee: 100,
		}
	}

	fn sign(spend: &PerpVaultSpend, n: u8) -> [Signature; 2] {
		spend.sighashes().map(|h| sign_digest(&key(n), &h, &[0; 32]))
	}

	fn collab(s: &PerpVaultSpend) -> UnrollTx {
		s.signed(VaultSignatures::Collab { trader: &sign(s, 1), clearing: &sign(s, 2), operator: &sign(s, 3) }).unwrap()
	}

	fn consensus(spend: &UnrollTx) {
		Verifier::standard(genesis()).verify_tx(&spend.prevouts, &spend.tx).unwrap();
	}

	#[test]
	fn three_leaf_tree_and_control_blocks() {
		let e = epoch();
		let tap = e.taproot();
		let again = e.taproot();
		let leaves = [(2, e.collab_script()), (2, e.decay_script()), (1, e.exit_script())];
		assert_eq!(tap.leaves(), leaves);
		let [f, d, x] = leaves.each_ref().map(|(_, script)| tapleaf(0xc4, script.as_bytes()));
		assert_eq!(tap.merkle_root(), Some(tapbranch(tapbranch(f, d), x)));
		assert_eq!(tap.merkle_root(), again.merkle_root());
		assert_eq!(tap.script_pubkey(), again.script_pubkey());
		for (depth, script) in leaves {
			let bytes = tap.control_block(&script).unwrap();
			assert_eq!(bytes.len(), 33 + 32 * usize::from(depth));
			assert_eq!(bytes, again.control_block(&script).unwrap());
			let proof = ControlBlock::from_slice(&bytes).unwrap();
			assert_eq!(proof.internal_key, nums());
			assert!(proof.verify_taproot_commitment(secp(), &tap.output_key().dangerous_assume_tweaked(), &script));
		}
	}

	#[test]
	fn anchor_and_drip_match_contract_vectors() {
		let a = anchor(
			FromHex::from_hex("b29fdf410159ecb6feaa5a2df99ae685c060973e10e14840bb8cd12f85187a3d").unwrap(),
			FromHex::from_hex("5d7c1751dec44567f11c93915eaa87c43d58a4d7403cee4e585465148e2add90").unwrap(),
			0x0102_0304_0506_0708,
			FromHex::from_hex("37d0a8f6f470f69cc20b223ea4be656c902df55c4837c84834b8225dd79a2039").unwrap(),
		);
		assert_eq!(
			a.script_pubkey().as_bytes(),
			Vec::from_hex("51206729efd8e60f12295d521d1d73ce2018ae0bd059ee45f77ff9bc74813782f8e8").unwrap()
		);
		assert_eq!(
			staker_fee_drip().as_bytes(),
			Vec::from_hex("5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c").unwrap()
		);
	}

	#[test]
	fn aux_escrow_matches_contract_vector() {
		// seqdex_perp_aux_escrow/vectors.json, data leaf first, parity 0, later epoch.
		// The descriptor uses fixture roots in place of the deployed anchor and set.
		let bytes = |s: &str| <[u8; 32]>::from_hex(s).unwrap();
		let e = PerpVaultEpoch {
			vault_token_asset: bytes("b29fdf410159ecb6feaa5a2df99ae685c060973e10e14840bb8cd12f85187a3d"),
			vault_id: bytes("5d7c1751dec44567f11c93915eaa87c43d58a4d7403cee4e585465148e2add90"),
			funding_epoch: 0x0102_0304_0506_0708,
			trader_key: "f72d0ba618772394a44d5f5b6aaaf5351520325526fabd4574417135f14ea1e2".parse().unwrap(),
			clearing_key: "4fb0dc79eae330e94f1646cdd8a3aedd0d8f048db176bcd108ef6d048526ea1d".parse().unwrap(),
			..epoch()
		};
		let asset = bytes("3698be27fceced59102f56840dc318c992e327a3039a50a99c72135018bbb498");
		let anchor = bytes("ff563a2b437da2b4889250259e8fadfa8f531140da5675b2a0b3598567c2e12a");
		let set = bytes("c5f5c54557da512985a0ebcd2e062544068d8f88ee7d1732d25ad3565ee7668d");
		assert_eq!(
			e.aux_escrow_with_roots(asset, anchor, set).script_pubkey().as_bytes(),
			Vec::from_hex("5120f6bac804fc5c6a4cc39e101227c9d78d2407cc0e3ca92a6a20c329e5b933c547").unwrap()
		);
		let anchor = bytes("f416e96297125dc81095fe01ec013358b5af1650da94d68de8799a00346f272c");
		let set = sha256(&[e.perp_vault_cmr, e.contest_cmr, e.liq_contest_cmr].concat());
		assert_eq!(e.aux_escrow(asset).script_pubkey(), e.aux_escrow_with_roots(asset, anchor, set).script_pubkey());
	}

	#[test]
	fn every_term_changes_the_exit_and_vtxo() {
		let e = epoch();
		let spk = e.script_pubkey();
		let exit = e.exit_script();
		let other = key(4).x_only_public_key().0;
		for changed in [
			PerpVaultEpoch { funding_epoch: 8, ..e },
			PerpVaultEpoch { vault_id: [0; 32], ..e },
			PerpVaultEpoch { trader_key: other, ..e },
			PerpVaultEpoch { clearing_key: other, ..e },
			PerpVaultEpoch { operator_key: other, ..e },
			PerpVaultEpoch { perp_vault_cmr: [0; 32], ..e },
			PerpVaultEpoch { contest_cmr: [0; 32], ..e },
			PerpVaultEpoch { liq_contest_cmr: [0; 32], ..e },
			PerpVaultEpoch { expiry_height: 123, ..e },
			PerpVaultEpoch { exit_delta: 10, ..e },
			PerpVaultEpoch { epoch_data_hash: [0; 32], ..e },
			PerpVaultEpoch { settle_asset: [1; 32], ..e },
			PerpVaultEpoch { settle_total: 200, ..e },
			PerpVaultEpoch { vault_token_asset: [2; 32], ..e },
			PerpVaultEpoch { pledge_token_asset: Some([0; 32]), ..e },
			PerpVaultEpoch { committed_fee_floor: 19, ..e },
			PerpVaultEpoch { exit_fee: 501, ..e },
		] {
			assert_ne!(changed.script_pubkey(), spk);
			assert_ne!(changed.exit_script(), exit);
		}
	}

	#[test]
	fn either_party_can_keep_a_complete_exit_while_the_splice_is_pending() {
		let e = epoch();
		let exit = e.exit(genesis(), funding()).unwrap();
		let trader = exit.signed(VaultSignatures::Trader(&sign(&exit, 1))).unwrap();
		let clearing = exit.signed(VaultSignatures::Clearing(&sign(&exit, 2))).unwrap();
		assert_eq!(trader.tx.output[0], e.landing_outputs()[0].txout());
		assert_eq!(trader.tx.output[1], e.landing_outputs()[1].txout());
		assert_eq!(trader.tx.output[2], TxOut::new_fee(e.exit_fee, e.settle()));
		assert_eq!(trader.tx.input.len(), 2);
		let p = plan(e, 1_441);
		let splice = e.splice(genesis(), funding(), &p).unwrap();
		let proposed = collab(&splice);
		splice.verify(&proposed).unwrap();
		let next = p.next.exit(genesis(), proposed.tx.txid()).unwrap();
		assert_eq!(next.unsigned().prevouts, proposed.tx.output[..2]);
		for signed in [trader, clearing] {
			consensus(&signed);
			e.exit(genesis(), funding()).unwrap().verify(&signed).unwrap();
			assert!(next.verify(&signed).is_err());
			assert!(p.next.exit(genesis(), funding()).unwrap().verify(&signed).is_err());
			assert!(e.exit(BlockHash::all_zeros(), funding()).unwrap().verify(&signed).is_err());
		}
		assert!(exit.signed(VaultSignatures::Trader(&sign(&exit, 3))).is_err());
	}

	// Re-sign mutations so the interpreter tests the covenant itself.
	fn land(e: &PerpVaultEpoch, decay: bool, height: u32, delta: u32, redirect: Option<usize>) -> UnrollTx {
		let mut s = e.exit(genesis(), funding()).unwrap().unsigned().clone();
		let script = if decay { e.decay_script() } else { e.exit_script() };
		s.tx.lock_time = LockTime::from_consensus(height);
		for i in &mut s.tx.input {
			i.sequence = Sequence(delta);
		}
		if let Some(i) = redirect {
			s.tx.output[i].script_pubkey = e.script_pubkey();
		}
		for i in 0..2 {
			let digest = script_spend_sighash(&s.tx, i, &s.prevouts, &script, genesis()).unwrap();
			let sig = sign_digest(&key(if decay { 3 } else { 1 }), &digest, &[0; 32]).as_ref().to_vec();
			let items = if decay { vec![sig] } else { vec![vec![], sig] };
			s.tx.input[i].witness.script_witness = e.taproot().witness(&script, items);
		}
		s
	}

	#[test]
	fn delayed_paths_enforce_height_and_destinations_in_script() {
		let e = epoch();
		let verifier = Verifier::consensus(genesis());
		for decay in [false, true] {
			let (height, delta) = if decay { (e.expiry_height, 0) } else { (0, u32::from(e.exit_delta)) };
			consensus(&land(&e, decay, height, delta, None));
			let early = land(&e, decay, height.saturating_sub(1), delta.saturating_sub(1), None);
			assert!(verifier.verify_tx(&early.prevouts, &early.tx).is_err());
			for i in 0..3 {
				let bad = land(&e, decay, height, delta, Some(i));
				assert!(verifier.verify_tx(&bad.prevouts, &bad.tx).is_err());
			}
		}
	}

	fn receipt() -> PledgeReceipt {
		PledgeReceipt { static_hash: [23; 32], credit_expired: true, seize_expired: false }
	}

	#[test]
	fn receipt_matches_contract_vector() {
		let r = PledgeReceipt {
			static_hash: FromHex::from_hex("1850116f2b960a6e6f05cf2c8a5dfa81e61c3a5626595d023af1e2a5ed3b22b2").unwrap(),
			credit_expired: false,
			seize_expired: false,
		};
		let binding = FromHex::from_hex("76826c5098f20ebcd52ed702dcae0918ef4ee31213befa2f7b242ffa38eb90e9").unwrap();
		assert_eq!(
			r.taproot(binding, 8, false).script_pubkey().as_bytes(),
			Vec::from_hex("51203dca4f5665cfc6f93b019cb694c9c93a7a14977cae2439b398e03e4b535d0be0").unwrap()
		);
	}

	// Check CO_SPEND_VTXO_SPLICE independently of the receipt builder.
	// The receipt's two signatures and Simplicity program are supplied externally.
	fn check_receipt_splice(s: &PerpVaultSpend, signed: &UnrollTx, e: PerpVaultEpoch, release: bool) {
		let token = AssetId::from_byte_array(e.vault_token_asset);
		assert_eq!(signed.tx.input[1].previous_output, OutPoint::new(funding(), 1));
		assert_eq!(signed.prevouts[1], ExplicitOutput::new(token, 2, e.script_pubkey()).txout());
		assert_eq!(signed.tx.input[2].previous_output, point());
		for input in &signed.tx.input[1..=2] {
			assert!(!input.has_issuance() && !input.is_pegin);
			assert!(crate::witness::annex(&input.witness.script_witness).is_none());
		}
		let binding = e.vault_binding_hash();
		assert_eq!(
			binding,
			<[u8; 32]>::from_hex("ebf17a4dd71a41da6a868da3fd865bedf23e87fd96a72f3f52d5b23ddf669410").unwrap()
		);
		let asset = AssetId::from_byte_array(e.pledge_token_asset.unwrap());
		let coin = |cmr, epoch: u64, released: bool| {
			let mut data = [0; 107];
			data[..32].copy_from_slice(&receipt().static_hash);
			data[32..64].copy_from_slice(&binding);
			data[64..72].copy_from_slice(&epoch.to_le_bytes());
			data[72] = 1; // credit expired
			data[74] = u8::from(released);
			ExplicitOutput::new(asset, 1, contract(cmr, &data).script_pubkey()).txout()
		};
		let cmr = FromHex::from_hex(RECEIPT_CMR).unwrap();
		let epoch = if release { e.funding_epoch } else { e.funding_epoch + 1 };
		assert_eq!(signed.prevouts[2], coin(cmr, e.funding_epoch, false));
		assert_eq!(signed.tx.output[2], coin(cmr, epoch, release));
		assert!(check_external(signed, 0) && check_external(signed, 1));
		assert_eq!(s.verify(signed), Err(PerpVaultError::External(2)));
		let mut wrong_cmr = signed.clone();
		wrong_cmr.prevouts[2] = coin([0; 32], e.funding_epoch, false);
		assert_eq!(s.verify_with(&wrong_cmr, |_, _| true), Err(PerpVaultError::Transaction));
		reject_pegin(s, signed, 2);
	}

	fn reject_pegin(s: &PerpVaultSpend, signed: &UnrollTx, i: usize) {
		let mut bad = signed.clone();
		bad.tx.input[i].witness.pegin_witness = vec![vec![1]];
		assert_eq!(s.verify_with(&bad, |_, _| true), Err(PerpVaultError::Transaction));
	}

	fn check_external(spend: &UnrollTx, i: usize) -> bool {
		Verifier::standard(genesis()).verify_input(&spend.prevouts, i, &spend.tx).is_ok()
	}

	fn point() -> OutPoint {
		OutPoint::new(Txid::from_byte_array([33; 32]), 3)
	}

	#[test]
	fn splice_at_the_flush_boundary_with_and_without_rebinding() {
		for pledge in [None, Some([17; 32])] {
			let e = PerpVaultEpoch { pledge_token_asset: pledge, ..epoch() };
			for pending in [1_440, 1_441, 2_500] {
				let mut p = plan(e, pending);
				if pledge.is_some() {
					p.pledge = PledgeChange::Rebind { receipt: receipt(), outpoint: point() };
				}
				let s = e.splice(genesis(), funding(), &p).unwrap();
				let signed = collab(&s);
				let out = &signed.tx.output;
				assert_eq!(out[0], p.next.funding_outputs().unwrap()[0].txout());
				assert_eq!(out[1].asset.explicit(), Some(AssetId::from_byte_array(e.vault_token_asset)));
				assert_eq!(out[1].value.explicit(), Some(2));
				if pledge.is_some() {
					check_receipt_splice(&s, &signed, e, false);
				} else {
					s.verify(&signed).unwrap();
					consensus(&signed);
				}
				let fees: Vec<_> = out.iter().filter(|o| o.script_pubkey == staker_fee_drip()).collect();
				if pending == 1_440 {
					assert!(fees.is_empty());
					assert_eq!(p.next.committed_fee_floor, pending);
				} else {
					assert_eq!(fees, [&ExplicitOutput::new(e.settle(), pending, staker_fee_drip()).txout()]);
					assert_eq!(p.next.committed_fee_floor, 0);
				}
				assert_eq!(out.last(), Some(&TxOut::new_fee(100, e.settle())));
			}
		}
	}

	#[test]
	fn pledge_registration_issues_once_and_release_keeps_the_receipt() {
		let e = epoch();
		let mut p = plan(e, 1_440);
		let r = PledgeReceipt { credit_expired: false, ..receipt() };
		let proof = TapOutput::new(vec![(0, Script::from(vec![0x51]))]);
		let coin = ExplicitOutput::new(e.settle(), 1, proof.script_pubkey());
		p.pledge = PledgeChange::Register { receipt: r, proof: (point(), coin.clone()) };
		p.next.pledge_token_asset = Some([17; 32]);
		p.withdrawals.push(coin);
		assert!(e.splice(genesis(), funding(), &p).is_err());
		let id = crate::connector_asset(funding(), 0);
		p.next.pledge_token_asset = Some(asset_bytes(id));
		let reg = e.splice(genesis(), funding(), &p).unwrap();
		let mut signed = collab(&reg);
		signed.tx.input[2].witness.script_witness = proof.witness(&Script::from(vec![0x51]), vec![]);
		reg.verify_with(&signed, check_external).unwrap();
		consensus(&signed);
		signed.tx.input[2].witness.pegin_witness = vec![vec![1, 2, 3]];
		assert_eq!(reg.verify(&signed), Err(PerpVaultError::External(2)));
		reg.verify_with(&signed, |spend, i| i == 2 && spend.tx.input[i].witness.pegin_witness == [vec![1, 2, 3]])
			.unwrap();
		reject_pegin(&reg, &signed, 0);
		reject_pegin(&reg, &signed, 1);
		let issuance = signed.tx.input[0].asset_issuance;
		assert_eq!(issuance.amount, Value::Explicit(1));
		assert_eq!(issuance.inflation_keys, Value::Null);
		assert_eq!(signed.tx.input[0].issuance_ids().0, id);
		let active_receipt = r.taproot(e.vault_binding_hash(), 8, false);
		assert_eq!(signed.tx.output[2], ExplicitOutput::new(id, 1, active_receipt.script_pubkey()).txout());
		assert_eq!(&signed.tx.output[3].script_pubkey.as_bytes()[..6], b"\x6a\x24SQP1");
		signed.tx.input[0].asset_issuance.amount = Value::Explicit(2);
		assert_eq!(reg.verify_with(&signed, check_external), Err(PerpVaultError::Transaction));

		let active = p.next;
		let mut release = plan(active, 1_441);
		release.next.pledge_token_asset = None;
		assert!(active.splice(genesis(), funding(), &release).is_err());
		release.pledge = PledgeChange::Release { receipt: receipt(), outpoint: point() };
		let s = active.splice(genesis(), funding(), &release).unwrap();
		let mut signed = collab(&s);
		check_receipt_splice(&s, &signed, active, true);
		signed.tx.output.remove(2);
		assert_eq!(s.verify_with(&signed, check_external), Err(PerpVaultError::Transaction));
	}

	#[test]
	fn invalid_successors_and_fee_floors_are_refused_before_signing() {
		let e = epoch();
		let mut p = plan(e, 1_440);
		let next = p.next;
		for changed in [
			PerpVaultEpoch { perp_vault_cmr: [0; 32], ..next },
			PerpVaultEpoch { contest_cmr: [0; 32], ..next },
			PerpVaultEpoch { liq_contest_cmr: [0; 32], ..next },
		] {
			p.next = changed;
			assert!(matches!(e.splice(genesis(), funding(), &p), Err(PerpVaultError::Continuity)));
		}
		for invalid in [
			PerpVaultEpoch { funding_epoch: 7, ..next },
			PerpVaultEpoch { funding_epoch: 9, ..next },
			PerpVaultEpoch { vault_id: [0; 32], ..next },
			PerpVaultEpoch { vault_token_asset: [0; 32], ..next },
			PerpVaultEpoch { settle_asset: [0; 32], ..next },
			PerpVaultEpoch { pledge_token_asset: Some([21; 32]), ..next },
			PerpVaultEpoch { committed_fee_floor: 1_439, ..next },
			PerpVaultEpoch { committed_fee_floor: 1_441, ..next },
			PerpVaultEpoch { operator_key: next.trader_key, ..next },
			PerpVaultEpoch { exit_delta: 0, ..next },
			PerpVaultEpoch { expiry_height: 500_000_000, ..next },
			PerpVaultEpoch { settle_total: u64::MAX, ..next },
		] {
			p.next = invalid;
			assert!(e.splice(genesis(), funding(), &p).is_err());
		}
		let last = PerpVaultEpoch { funding_epoch: u64::MAX, ..e };
		p.next.funding_epoch = 0;
		assert!(matches!(last.splice(genesis(), funding(), &p), Err(PerpVaultError::Continuity)));
		for pending in [19, e.settle_total + 1] {
			let p = Splice { pending_staker_fees: pending, ..plan(e, 20) };
			assert!(matches!(e.splice(genesis(), funding(), &p), Err(PerpVaultError::Fees)));
		}
		let mut flush = plan(e, 1_441);
		flush.next.committed_fee_floor = 1;
		assert!(e.splice(genesis(), funding(), &flush).is_err());
		let active = PerpVaultEpoch { pledge_token_asset: Some([17; 32]), ..e };
		let mut swap = plan(active, 1_440);
		swap.pledge = PledgeChange::Rebind { receipt: receipt(), outpoint: point() };
		for id in [None, Some([18; 32])] {
			swap.next.pledge_token_asset = id;
			assert!(active.splice(genesis(), funding(), &swap).is_err());
		}
	}

	#[test]
	fn a_pledged_exit_survives_a_proposed_release_and_wire_round_trip() {
		let e = PerpVaultEpoch { pledge_token_asset: Some([17; 32]), ..epoch() };
		let exit = e.exit(genesis(), funding()).unwrap();
		let mut saved = exit.signed(VaultSignatures::Trader(&sign(&exit, 1))).unwrap();
		let wire = elements::encode::serialize(&saved.tx);
		let mut release = plan(e, 1_441);
		release.next.pledge_token_asset = None;
		release.pledge = PledgeChange::Release { receipt: receipt(), outpoint: point() };
		let splice = e.splice(genesis(), funding(), &release).unwrap();
		let proposed = collab(&splice);
		check_receipt_splice(&splice, &proposed, e, true);
		saved.tx = elements::encode::deserialize(&wire).unwrap();
		assert_eq!(saved.tx.input.len(), 2);
		e.exit(genesis(), funding()).unwrap().verify(&saved).unwrap();
		consensus(&saved);
		assert!(e.exit(genesis(), proposed.tx.txid()).unwrap().verify(&saved).is_err());
	}

	#[test]
	fn splice_signatures_cannot_be_reused_for_another_fee_floor_or_destination() {
		let e = epoch();
		let p = plan(e, 1_440);
		let s = e.splice(genesis(), funding(), &p).unwrap();
		let other = e.splice(genesis(), funding(), &plan(e, 1_439)).unwrap();
		assert!(s.verify(&collab(&other)).is_err());
		let mut bad = collab(&s);
		bad.tx.output = other.unsigned().tx.output.clone();
		assert!(other.verify(&bad).is_err());
		let flush = e.splice(genesis(), funding(), &plan(e, 1_441)).unwrap();
		let mut diverted = collab(&flush);
		diverted.tx.output[2].script_pubkey = e.script_pubkey();
		assert!(flush.verify(&diverted).is_err());
		assert!(Verifier::consensus(genesis()).verify_tx(&diverted.prevouts, &diverted.tx).is_err());
	}

	#[test]
	fn all_three_signatures_are_required_on_each_input() {
		let e = epoch();
		let s = e.splice(genesis(), funding(), &plan(e, 1_441)).unwrap();
		let signed = collab(&s);
		assert!(s.signed(VaultSignatures::Trader(&sign(&s, 1))).is_err());
		for input in 0..2 {
			for slot in 0..3 {
				let mut bad = signed.clone();
				bad.tx.input[input].witness.script_witness[slot] = sign(&s, 4)[input].as_ref().to_vec();
				assert_eq!(s.verify(&bad), Err(PerpVaultError::Witness(input)));
				assert!(Verifier::consensus(genesis()).verify_input(&bad.prevouts, input, &bad.tx).is_err());
			}
		}
	}

	#[test]
	fn malformed_transactions_fail_closed() {
		let e = epoch();
		for s in [e.exit(genesis(), funding()).unwrap(), e.splice(genesis(), funding(), &plan(e, 1_441)).unwrap()] {
			let signed = if s.operator.is_some() {
				collab(&s)
			} else {
				s.signed(VaultSignatures::Trader(&sign(&s, 1))).unwrap()
			};
			let reject = |change: fn(&mut UnrollTx)| {
				let mut bad = signed.clone();
				change(&mut bad);
				assert!(s.verify(&bad).is_err());
			};
			reject(|s| {
				s.tx.output.remove(2);
			});
			reject(|s| s.tx.output[2].script_pubkey = Script::from(vec![0x51]));
			reject(|s| s.tx.output[1].value = Value::Explicit(1));
			reject(|s| s.tx.output[0].value = Value::Null);
			reject(|s| s.tx.output[0].nonce = elements::confidential::Nonce::Explicit([3; 32]));
			reject(|s| s.tx.output.swap(0, 1));
			reject(|s| s.tx.output.last_mut().unwrap().value = Value::Explicit(1));
			reject(|s| s.tx.input[0].asset_issuance.amount = Value::Explicit(1));
			reject(|s| s.tx.input[1].previous_output.vout = 2);
			reject(|s| s.tx.input[0].sequence = Sequence(0));
			reject(|s| s.tx.input[0].witness.script_witness.push(vec![0x50]));
			reject(|s| s.tx.input[1].witness.script_witness.last_mut().unwrap()[0] ^= 1);
			reject(|s| s.tx.input.clear());
			reject(|s| s.prevouts[0].value = Value::Explicit(1));
		}
	}

	#[test]
	fn deposits_withdrawals_and_the_l1_fee_balance_per_asset() {
		let e = epoch();
		let mut p = plan(e, 1_440);
		let other = AssetId::from_byte_array([33; 32]);
		let script = Script::from(vec![0x51]);
		let tap = TapOutput::new(vec![(0, script.clone())]);
		let coin = |asset, value| ExplicitOutput::new(asset, value, tap.script_pubkey());
		p.next.settle_total = e.settle_total + 500;
		p.deposits = vec![(point(), coin(other, 300)), (OutPoint::new(point().txid, 4), coin(e.settle(), 500))];
		p.withdrawals = vec![coin(other, 200)];
		p.fee_asset = other;
		let s = e.splice(genesis(), funding(), &p).unwrap();
		let mut signed = collab(&s);
		for i in &mut signed.tx.input[2..] {
			i.witness.script_witness = tap.witness(&script, vec![]);
		}
		s.verify_with(&signed, check_external).unwrap();
		consensus(&signed);
		reject_pegin(&s, &signed, 2);
		assert_eq!(signed.tx.output.last(), Some(&TxOut::new_fee(100, other)));
		for fee in [0, 99, 101] {
			assert!(e.splice(genesis(), funding(), &Splice { fee, ..p.clone() }).is_err());
		}
		let reject = |change: fn(&mut Splice)| {
			let mut bad = p.clone();
			change(&mut bad);
			assert!(e.splice(genesis(), funding(), &bad).is_err());
		};
		reject(|p| p.next.settle_total += 1);
		reject(|p| p.next.settle_total -= 1);
		reject(|p| p.deposits[1].0 = point());
		reject(|p| p.withdrawals[0].asset = p.next.settle());
		reject(|p| p.withdrawals[0].script_pubkey = staker_fee_drip());
		reject(|p| p.withdrawals[0].script_pubkey = Script::new_op_return(&[1]));
		reject(|p| p.deposits[0].1.script_pubkey = Script::new_op_return(&[1]));
		reject(|p| p.deposits[0].1.asset = AssetId::from_byte_array(p.next.vault_token_asset));
	}
}
