//! Recovery data for a perpetuals vault. Each wallet row keeps the current
//! landing and closing state together with at most one prepared successor.
//! Store the successor before broadcasting the cooperative spend. Only the
//! wallet's chain source can authorize replacing the current epoch.
//!
//! The caller authenticates the initial funding, portfolio terms, receipt
//! outpoint and Bitcoin proofs. The wallet verifies the state signatures,
//! settlement partition and binding to the funding epoch. The covenant
//! builds and checks the two vault spends.

use arca_covenant::perp_vault::{PledgeChange, PledgeReceipt};
use arca_covenant::script::{ExplicitOutput, sha256};
use arca_covenant::sign::verify_digest;
use arca_covenant::{PerpVaultEpoch, PerpVaultError, PerpVaultSpend, Splice, UnrollTx};
use elements::hashes::Hash;
use elements::secp256k1_zkp::{XOnlyPublicKey, schnorr::Signature};
use elements::{AssetId, BlockHash, OutPoint, Transaction, Txid};
use serde::{Deserialize, Serialize};

use super::chain::{Finality, hex};
use super::{Error, Wallet};

fn refused(reason: &str) -> Error {
	Error::Refused(format!("perpetuals vault: {reason}"))
}

fn covenant(e: PerpVaultError) -> Error {
	refused(&e.to_string())
}

/// The exact section 4.2 portfolio bytes and both signatures. Portfolio
/// valuation and position checks belong to the portfolio verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosingState {
	pub state: Vec<u8>,
	pub trader: Signature,
	pub clearing: Signature,
}

struct Balances<'a> {
	seq: u64,
	fees: u64,
	pledge: &'a [u8],
}

impl ClosingState {
	fn digest(state: &[u8], genesis: BlockHash, epoch: &PerpVaultEpoch) -> [u8; 32] {
		let tag = sha256(b"SeqDEX/perp-state");
		sha256(
			&[&tag[..], &tag, genesis.as_byte_array(), &epoch.vault_id, &epoch.funding_epoch.to_le_bytes(), state]
				.concat(),
		)
	}

	// Read only the fields needed for recovery and continuity. Check the
	// variable-length framing before accepting a signed tuple.
	fn balances(&self, epoch: &PerpVaultEpoch) -> Result<Balances<'_>, Error> {
		let invalid = || refused("invalid closing state");
		let bytes = &self.state;
		let aux = *bytes.get(64).ok_or_else(invalid)? as usize;
		let time = u32::from_le_bytes(bytes[8..12].try_into().expect("fixed state header"));
		let height = u32::from_le_bytes(bytes[12..16].try_into().expect("fixed state header"));
		if aux > 2 || time < 500_000_000 || height >= 500_000_000 {
			return Err(invalid());
		}
		let word = |start| u64::from_le_bytes(bytes[start..start + 8].try_into().expect("fixed state header"));
		let fees = word(32);
		let bond = word(40);
		let total = [word(16), word(24), fees, bond].into_iter().try_fold(0u64, u64::checked_add);
		if total != Some(epoch.settle_total) || fees < epoch.committed_fee_floor {
			return Err(invalid());
		}
		// PledgeStatic has 258 fixed bytes including its script length.
		let tail = bytes.get(65 + 16 * aux..).ok_or_else(invalid)?;
		let script_len = *tail.get(177).ok_or_else(invalid)? as usize;
		let (pledge, positions) = tail.split_at_checked(258 + script_len).ok_or_else(invalid)?;
		let (&count, entries) = positions.split_first().ok_or_else(invalid)?;
		if script_len > 34 || count > 16 || entries.len() != 34 * usize::from(count) {
			return Err(invalid());
		}
		match epoch.pledge_token_asset {
			None if bond == 0 && pledge.iter().all(|b| *b == 0) => {}
			Some(asset) if pledge[0] == 1 && pledge[1..33] == asset => {
				// The minimum release bond immediately precedes the 32-byte vault key.
				let end = pledge.len() - 32;
				let minimum = u64::from_le_bytes(pledge[end - 8..end].try_into().expect("fixed bond width"));
				if minimum == 0 || bond < minimum {
					return Err(invalid());
				}
			}
			_ => return Err(invalid()),
		}
		Ok(Balances { seq: word(0), fees, pledge })
	}

	fn verify(&self, genesis: BlockHash, epoch: &PerpVaultEpoch) -> Result<Balances<'_>, Error> {
		let balances = self.balances(epoch)?;
		let hash = Self::digest(&self.state, genesis, epoch);
		if !verify_digest(&self.trader, &hash, &epoch.trader_key)
			|| !verify_digest(&self.clearing, &hash, &epoch.clearing_key)
		{
			return Err(refused("invalid closing state signatures"));
		}
		Ok(balances)
	}
}

// Storage adapters for the covenant types. The epoch commitment alone
// cannot recover the three individual program roots after a restart.
#[derive(Serialize, Deserialize)]
#[serde(remote = "PerpVaultEpoch", deny_unknown_fields)]
struct Epoch {
	vault_id: [u8; 32],
	funding_epoch: u64,
	trader_key: XOnlyPublicKey,
	clearing_key: XOnlyPublicKey,
	operator_key: XOnlyPublicKey,
	perp_vault_cmr: [u8; 32],
	contest_cmr: [u8; 32],
	liq_contest_cmr: [u8; 32],
	epoch_data_hash: [u8; 32],
	expiry_height: u32,
	exit_delta: u16,
	settle_asset: [u8; 32],
	settle_total: u64,
	exit_fee: u64,
	vault_token_asset: [u8; 32],
	pledge_token_asset: Option<[u8; 32]>,
	committed_fee_floor: u64,
}

/// Both funding outpoints share a txid. The landing includes the scripts,
/// control blocks and signatures for both inputs, ready for broadcast at CSV.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochRecord {
	#[serde(with = "Epoch")]
	pub epoch: PerpVaultEpoch,
	pub funding_txid: Txid,
	pub landing: Transaction,
	pub closing: ClosingState,
}

impl EpochRecord {
	pub fn funding(&self) -> OutPoint {
		OutPoint::new(self.funding_txid, 0)
	}

	pub fn vault_token(&self) -> OutPoint {
		OutPoint::new(self.funding_txid, 1)
	}

	fn verify(&self, genesis: BlockHash) -> Result<Balances<'_>, Error> {
		let exit = self.epoch.exit(genesis, self.funding_txid).map_err(covenant)?;
		exit.verify(&UnrollTx { tx: self.landing.clone(), prevouts: exit.unsigned().prevouts.clone() })
			.map_err(covenant)?;
		self.closing.verify(genesis, &self.epoch)
	}

	fn splice(&self, genesis: BlockHash, plan: &Splice) -> Result<PerpVaultSpend, Error> {
		if plan.pending_staker_fees != self.closing.balances(&self.epoch)?.fees {
			return Err(refused("splice fees differ from the closing state"));
		}
		self.epoch.splice(genesis, self.funding_txid, plan).map_err(covenant)
	}
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "ExplicitOutput", deny_unknown_fields)]
struct Output {
	asset: AssetId,
	value: u64,
	script_pubkey: elements::Script,
}

#[derive(Serialize, Deserialize)]
struct Coin(#[serde(with = "Output")] ExplicitOutput);

#[derive(Serialize, Deserialize)]
#[serde(remote = "PledgeReceipt", deny_unknown_fields)]
struct Receipt {
	static_hash: [u8; 32],
	credit_expired: bool,
	seize_expired: bool,
}

#[derive(Serialize, Deserialize)]
enum Change {
	None,
	Register(#[serde(with = "Receipt")] PledgeReceipt, OutPoint, Coin),
	Rebind(#[serde(with = "Receipt")] PledgeReceipt, OutPoint),
	Release(#[serde(with = "Receipt")] PledgeReceipt, OutPoint),
}

// Keep the agreed terms so recovery can reproduce the exact splice txid
// without asking either peer, even with external inputs and withdrawals.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
	next: EpochRecord,
	pledge: Change,
	deposits: Vec<(OutPoint, Coin)>,
	withdrawals: Vec<Coin>,
	fee_asset: AssetId,
	fee: u64,
}

impl Pending {
	fn new(plan: Splice, next: EpochRecord) -> Self {
		let pledge = match plan.pledge {
			PledgeChange::None => Change::None,
			PledgeChange::Register { receipt, proof: (point, coin) } => Change::Register(receipt, point, Coin(coin)),
			PledgeChange::Rebind { receipt, outpoint } => Change::Rebind(receipt, outpoint),
			PledgeChange::Release { receipt, outpoint } => Change::Release(receipt, outpoint),
		};
		Self {
			next,
			pledge,
			deposits: plan.deposits.into_iter().map(|(p, o)| (p, Coin(o))).collect(),
			withdrawals: plan.withdrawals.into_iter().map(Coin).collect(),
			fee_asset: plan.fee_asset,
			fee: plan.fee,
		}
	}

	fn verify(&self, genesis: BlockHash, current: &EpochRecord, closing: Balances<'_>) -> Result<(), Error> {
		let next = self.next.verify(genesis)?;
		let pledge = match &self.pledge {
			Change::None => PledgeChange::None,
			Change::Register(r, p, coin) => PledgeChange::Register { receipt: *r, proof: (*p, coin.0.clone()) },
			Change::Rebind(r, p) => {
				if next.pledge != closing.pledge {
					return Err(refused("rebind changed the pledge"));
				}
				PledgeChange::Rebind { receipt: *r, outpoint: *p }
			}
			Change::Release(r, p) => PledgeChange::Release { receipt: *r, outpoint: *p },
		};
		let plan = Splice {
			next: self.next.epoch,
			pending_staker_fees: closing.fees,
			pledge,
			deposits: self.deposits.iter().map(|(p, o)| (*p, o.0.clone())).collect(),
			withdrawals: self.withdrawals.iter().map(|c| c.0.clone()).collect(),
			fee_asset: self.fee_asset,
			fee: self.fee,
		};
		let spend = current.splice(genesis, &plan)?;
		if spend.unsigned().tx.txid() != self.next.funding_txid || next.fees != plan.next.committed_fee_floor {
			return Err(refused("successor does not match the splice"));
		}
		Ok(())
	}
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vault {
	current: EpochRecord,
	pending: Option<Pending>,
}

fn key(id: &[u8; 32]) -> String {
	format!("perp_vault:{}", hex(id))
}

impl Vault {
	fn verify(&self, genesis: BlockHash, id: &[u8; 32]) -> Result<(), Error> {
		if &self.current.epoch.vault_id != id {
			return Err(refused("wrong vault"));
		}
		let closing = self.current.verify(genesis)?;
		if let Some(pending) = &self.pending {
			pending.verify(genesis, &self.current, closing)?;
		}
		Ok(())
	}

	fn encode(&self) -> Result<String, Error> {
		let json = serde_json::to_string(self).map_err(|e| Error::Store(e.to_string()))?;
		Ok(format!("v1:{}:{json}", hex(&sha256(json.as_bytes()))))
	}

	fn decode(raw: &str, genesis: BlockHash, id: &[u8; 32]) -> Result<Self, Error> {
		let corrupt = || Error::Store("invalid perpetuals vault record".into());
		let (checksum, json) = raw.strip_prefix("v1:").and_then(|s| s.split_once(':')).ok_or_else(corrupt)?;
		if checksum != hex(&sha256(json.as_bytes())) {
			return Err(corrupt());
		}
		let vault: Self = serde_json::from_str(json).map_err(|_| corrupt())?;
		vault.verify(genesis, id)?;
		Ok(vault)
	}
}

/// A signing request tied to the exact state from which it was prepared.
/// Even a newer state with identical fees invalidates the request.
#[derive(Clone, Debug)]
pub struct PreparedSplice {
	plan: Splice,
	closing: ClosingState,
	spend: PerpVaultSpend,
}

impl PreparedSplice {
	pub fn spend(&self) -> &PerpVaultSpend {
		&self.spend
	}
}

impl Wallet {
	fn load_vault(&self, id: &[u8; 32]) -> Result<Vault, Error> {
		let raw = self.store.meta(&key(id))?.ok_or_else(|| refused("unknown vault"))?;
		Vault::decode(&raw, self.genesis.genesis_hash(), id)
	}

	// Validate outside the write transaction, then compare the entire row
	// under the write lock so a stale writer cannot undo another transition.
	fn update_vault<T>(&self, id: &[u8; 32], update: impl FnOnce(&mut Vault) -> Result<T, Error>) -> Result<T, Error> {
		let key = key(id);
		let before = self.store.meta(&key)?.ok_or_else(|| refused("unknown vault"))?;
		let mut vault = Vault::decode(&before, self.genesis.genesis_hash(), id)?;
		let result = update(&mut vault)?;
		vault.verify(self.genesis.genesis_hash(), id)?;
		let after = vault.encode()?;
		if before == after {
			return Ok(result);
		}
		self.store.all_or_nothing(|store| {
			if store.meta(&key)?.as_ref() != Some(&before) {
				return Err(refused("vault changed during update"));
			}
			store.set_meta(&key, &after)
		})?;
		Ok(result)
	}

	/// Save an authenticated funding transaction's two outputs and a
	/// complete recovery path. Opening an existing vault never replaces it.
	pub fn open_perp_vault(&self, funding: &Transaction, record: EpochRecord) -> Result<(), Error> {
		let outputs = record.epoch.funding_outputs().map_err(covenant)?.map(|o| o.txout());
		if funding.txid() != record.funding_txid || !funding.output.starts_with(&outputs) {
			return Err(refused("wrong vault funding"));
		}
		let id = record.epoch.vault_id;
		let vault = Vault { current: record, pending: None };
		vault.verify(self.genesis.genesis_hash(), &id)?;
		let key = key(&id);
		if !self.store.set_metas_if_absent(&key, &[(&key, vault.encode()?)])? {
			return Err(refused("vault already open"));
		}
		Ok(())
	}

	/// The enforceable recovery path, including during an unconfirmed splice.
	pub fn perp_vault(&self, id: &[u8; 32]) -> Result<EpochRecord, Error> {
		Ok(self.load_vault(id)?.current)
	}

	/// The prepared successor, if any. Its landing spends the splice.
	pub fn pending_perp_vault(&self, id: &[u8; 32]) -> Result<Option<EpochRecord>, Error> {
		Ok(self.load_vault(id)?.pending.map(|p| p.next))
	}

	/// Advance the co-signed state. A signed splice seals its closing state.
	pub fn update_perp_state(&self, id: &[u8; 32], state: ClosingState) -> Result<(), Error> {
		self.update_vault(id, |vault| {
			if vault.pending.is_some() {
				return Err(refused("splice already pending"));
			}
			let current = &mut vault.current;
			let old = current.closing.balances(&current.epoch)?;
			let new = state.balances(&current.epoch)?;
			if new.seq <= old.seq || new.fees < old.fees || new.pledge != old.pledge {
				return Err(refused("stale or inconsistent closing state"));
			}
			current.closing = state;
			Ok(())
		})
	}

	/// Obtain the checked F_collab3 transaction and both signing digests.
	pub fn perp_splice(&self, plan: &Splice) -> Result<PreparedSplice, Error> {
		let vault = self.load_vault(&plan.next.vault_id)?;
		if vault.pending.is_some() {
			return Err(refused("splice already pending"));
		}
		let spend = vault.current.splice(self.genesis.genesis_hash(), plan)?;
		Ok(PreparedSplice { plan: plan.clone(), closing: vault.current.closing, spend })
	}

	/// Validate both collaborative witnesses and persist the successor
	/// before broadcast. The caller must verify every additional input
	/// against its authenticated prevout and the chain interpreter.
	pub fn propose_perp_splice(
		&self,
		prepared: PreparedSplice,
		signed: &UnrollTx,
		next: EpochRecord,
		verify_input: impl Fn(&UnrollTx, usize) -> bool,
	) -> Result<(), Error> {
		let PreparedSplice { plan, closing, spend } = prepared;
		let id = plan.next.vault_id;
		self.update_vault(&id, |vault| {
			if vault.pending.is_some() || next.epoch != plan.next || next.funding_txid != signed.tx.txid() {
				return Err(refused("unexpected splice proposal"));
			}
			if vault.current.closing != closing {
				return Err(refused("closing state changed during signing"));
			}
			spend.verify_with(signed, verify_input).map_err(covenant)?;
			vault.pending = Some(Pending::new(plan, next));
			Ok(())
		})
	}

	/// Promote only the exact persisted splice once it passes wallet finality.
	/// Returns false while the transaction is absent or not yet final.
	pub fn confirm_perp_splice(&self, id: &[u8; 32], txid: Txid) -> Result<bool, Error> {
		self.confirm_perp_splice_with(id, txid, |txid| self.chain.finality(txid))
	}

	fn confirm_perp_splice_with(
		&self,
		id: &[u8; 32],
		txid: Txid,
		finality: impl FnOnce(&Txid) -> Result<Finality, Error>,
	) -> Result<bool, Error> {
		self.update_vault(id, |vault| {
			let pending = vault.pending.as_ref().ok_or_else(|| refused("no pending splice"))?;
			if pending.next.funding_txid != txid {
				return Err(refused("wrong splice transaction"));
			}
			if !finality(&txid)?.is_final() {
				return Ok(false);
			}
			vault.current = vault.pending.take().expect("checked above").next;
			Ok(true)
		})
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::arca::wallet::wallet_for_tests;
	use arca_covenant::VaultSignatures;
	use arca_covenant::sign::sign_digest;
	use elements::secp256k1_zkp::{Keypair, Secp256k1};
	use elements::{LockTime, TxIn};

	const ID: [u8; 32] = [5; 32];

	fn keypair(n: u8) -> Keypair {
		Keypair::from_seckey_slice(&Secp256k1::new(), &[n; 32]).unwrap()
	}

	fn epoch() -> PerpVaultEpoch {
		PerpVaultEpoch {
			vault_id: ID,
			funding_epoch: 0,
			trader_key: keypair(1).x_only_public_key().0,
			clearing_key: keypair(2).x_only_public_key().0,
			operator_key: keypair(3).x_only_public_key().0,
			perp_vault_cmr: [6; 32],
			contest_cmr: [7; 32],
			liq_contest_cmr: [8; 32],
			epoch_data_hash: [9; 32],
			expiry_height: 750_000,
			exit_delta: 144,
			settle_asset: [10; 32],
			settle_total: 100_000,
			exit_fee: 500,
			vault_token_asset: [11; 32],
			pledge_token_asset: None,
			committed_fee_floor: 20,
		}
	}

	fn sign(spend: &PerpVaultSpend, n: u8) -> [Signature; 2] {
		spend.sighashes().map(|hash| sign_digest(&keypair(n), &hash, &[0; 32]))
	}

	fn state(e: &PerpVaultEpoch, seq: u64, fees: u64) -> ClosingState {
		let mut state = seq.to_le_bytes().to_vec();
		state.extend(1_800_000_000u32.to_le_bytes());
		state.extend(100u32.to_le_bytes());
		let bond = if e.pledge_token_asset.is_some() { 100 } else { 0 };
		for n in [e.settle_total - fees - 500 - bond, 500, fees, bond] {
			state.extend(n.to_le_bytes());
		}
		state.extend([0; 16 + 1]);
		let mut pledge = [0; 258];
		if let Some(asset) = e.pledge_token_asset {
			pledge[0] = 1;
			pledge[1..33].copy_from_slice(&asset);
			pledge[69..77].copy_from_slice(&50_000u64.to_le_bytes());
			pledge[214..218].copy_from_slice(&4_320u32.to_le_bytes());
			pledge[218..226].copy_from_slice(&bond.to_le_bytes());
		}
		state.extend(pledge);
		state.push(0);
		let hash = ClosingState::digest(&state, BlockHash::all_zeros(), e);
		ClosingState {
			state,
			trader: sign_digest(&keypair(1), &hash, &[0; 32]),
			clearing: sign_digest(&keypair(2), &hash, &[0; 32]),
		}
	}

	fn record(epoch: PerpVaultEpoch, funding_txid: Txid) -> EpochRecord {
		let exit = epoch.exit(BlockHash::all_zeros(), funding_txid).unwrap();
		let landing = exit.signed(VaultSignatures::Trader(&sign(&exit, 1))).unwrap().tx;
		EpochRecord { epoch, funding_txid, landing, closing: state(&epoch, 0, epoch.committed_fee_floor) }
	}

	fn funding(e: &PerpVaultEpoch) -> Transaction {
		Transaction {
			version: 2,
			lock_time: LockTime::ZERO,
			input: vec![TxIn::default()],
			output: e.funding_outputs().unwrap().map(|o| o.txout()).to_vec(),
		}
	}

	fn open() -> Wallet {
		let wallet = wallet_for_tests("http://127.0.0.1:1/");
		let tx = funding(&epoch());
		wallet.open_perp_vault(&tx, record(epoch(), tx.txid())).unwrap();
		wallet
	}

	fn plan() -> Splice {
		let e = epoch();
		Splice {
			next: PerpVaultEpoch { funding_epoch: 1, settle_total: e.settle_total - 100, ..e },
			pending_staker_fees: e.committed_fee_floor,
			pledge: PledgeChange::None,
			deposits: vec![],
			withdrawals: vec![],
			fee_asset: AssetId::from_byte_array(e.settle_asset),
			fee: 100,
		}
	}

	fn proposal(wallet: &Wallet, p: &Splice) -> (PreparedSplice, UnrollTx, EpochRecord) {
		let prepared = wallet.perp_splice(p).unwrap();
		let spend = prepared.spend();
		let signed = spend
			.signed(VaultSignatures::Collab {
				trader: &sign(spend, 1),
				clearing: &sign(spend, 2),
				operator: &sign(spend, 3),
			})
			.unwrap();
		let next = record(p.next, signed.tx.txid());
		(prepared, signed, next)
	}

	#[test]
	fn open_checks_both_coins_and_the_complete_landing() {
		let wallet = wallet_for_tests("http://127.0.0.1:1/");
		let tx = funding(&epoch());
		let saved = record(epoch(), tx.txid());
		let mut wrong = tx.clone();
		wrong.output.swap(0, 1);
		assert!(wallet.open_perp_vault(&wrong, record(epoch(), wrong.txid())).is_err());
		let mut unsigned = saved.clone();
		unsigned.landing.input[1].witness.script_witness.clear();
		assert!(wallet.open_perp_vault(&tx, unsigned).is_err());
		wallet.open_perp_vault(&tx, saved.clone()).unwrap();
		assert!(wallet.open_perp_vault(&tx, saved.clone()).is_err());
		let current = wallet.perp_vault(&ID).unwrap();
		assert_eq!(current, saved);
		assert_eq!(current.funding(), saved.landing.input[0].previous_output);
		assert_eq!(current.vault_token(), saved.landing.input[1].previous_output);
		assert_eq!(current.landing.input[0].sequence.0, u32::from(epoch().exit_delta));
		assert!(wallet.pending_perp_vault(&ID).unwrap().is_none());
	}

	#[test]
	fn preserve_latest_exit_until_exact_splice_is_final() {
		let wallet = open();
		wallet.update_perp_state(&ID, state(&epoch(), 7, 20)).unwrap();
		let old = wallet.perp_vault(&ID).unwrap();
		let (prepared, signed, next) = proposal(&wallet, &plan());
		let txid = signed.tx.txid();
		wallet.propose_perp_splice(prepared.clone(), &signed, next.clone(), |_, _| false).unwrap();
		assert!(wallet.propose_perp_splice(prepared, &signed, next.clone(), |_, _| false).is_err());
		assert!(wallet.update_perp_state(&ID, state(&epoch(), 8, 21)).is_err());
		let confirmed = |_: &Txid| Ok(Finality::Final { height: 100, depth: 6 });
		assert!(wallet.confirm_perp_splice_with(&ID, old.funding_txid, confirmed).is_err());
		for status in [
			Finality::NotInChain { in_mempool: true },
			Finality::Unsettled { height: 100 },
			Finality::Settled { height: 100, depth: 0 },
		] {
			assert!(!wallet.confirm_perp_splice_with(&ID, txid, |_| Ok(status)).unwrap());
			assert_eq!(wallet.perp_vault(&ID).unwrap(), old);
			assert_eq!(wallet.pending_perp_vault(&ID).unwrap(), Some(next.clone()));
		}
		assert!(wallet.confirm_perp_splice_with(&ID, txid, confirmed).unwrap());
		assert_eq!(wallet.perp_vault(&ID).unwrap(), next);
		assert!(wallet.pending_perp_vault(&ID).unwrap().is_none());
		assert!(wallet.confirm_perp_splice_with(&ID, txid, confirmed).is_err());
		assert!(wallet.perp_splice(&plan()).is_err());
		assert!(wallet.update_perp_state(&ID, old.closing).is_err());
	}

	#[test]
	fn failed_promotion_keeps_both_epochs_for_retry() {
		let wallet = open();
		let (prepared, signed, next) = proposal(&wallet, &plan());
		let txid = next.funding_txid;
		wallet.propose_perp_splice(prepared, &signed, next.clone(), |_, _| false).unwrap();
		let before = wallet.store.meta(&key(&ID)).unwrap();
		let promote = || wallet.confirm_perp_splice_with(&ID, txid, |_| Ok(Finality::Final { height: 100, depth: 6 }));
		let db = wallet.store.conn_for_tests();
		db.execute_batch(
			"CREATE TEMP TRIGGER stop_write AFTER UPDATE ON meta
			BEGIN SELECT RAISE(ABORT, 'write interrupted'); END;",
		)
		.unwrap();
		assert!(matches!(promote(), Err(Error::Store(_))));
		assert_eq!(wallet.store.meta(&key(&ID)).unwrap(), before);
		db.execute_batch("DROP TRIGGER stop_write").unwrap();
		assert!(promote().unwrap());
		assert_eq!(wallet.perp_vault(&ID).unwrap(), next);
	}

	#[test]
	fn reject_stale_states_wrong_signatures_and_out_of_order_epochs() {
		let wallet = open();
		let (prepared, signed, next) = proposal(&wallet, &plan());
		wallet.update_perp_state(&ID, state(&epoch(), 1, 20)).unwrap();
		assert!(wallet.propose_perp_splice(prepared, &signed, next, |_, _| false).is_err());
		let latest = state(&epoch(), 5, 25);
		wallet.update_perp_state(&ID, latest.clone()).unwrap();
		let mut forged = state(&epoch(), 6, 25);
		forged.clearing = forged.trader;
		for invalid in [state(&epoch(), 4, 25), latest.clone(), state(&epoch(), 6, 24), forged] {
			assert!(wallet.update_perp_state(&ID, invalid).is_err());
		}
		assert_eq!(wallet.perp_vault(&ID).unwrap().closing, latest);
		assert!(wallet.perp_splice(&plan()).is_err());
		let mut p = plan();
		p.pending_staker_fees = 25;
		p.next.committed_fee_floor = 25;
		assert!(wallet.perp_splice(&p).is_ok());
		for n in [0, 2, u64::MAX] {
			p.next.funding_epoch = n;
			assert!(wallet.perp_splice(&p).is_err());
		}
	}

	#[test]
	fn reject_unbalanced_splice_missing_receipt_and_bad_witnesses() {
		let wallet = open();
		let mut p = plan();
		p.fee += 1;
		assert!(wallet.perp_splice(&p).is_err());
		p = plan();
		p.next.settle_total += 1;
		assert!(wallet.perp_splice(&p).is_err());
		p = plan();
		p.next.pledge_token_asset = Some([19; 32]);
		assert!(wallet.perp_splice(&p).is_err());
		let (prepared, mut signed, next) = proposal(&wallet, &plan());
		let mut bad = next.clone();
		bad.landing = wallet.perp_vault(&ID).unwrap().landing;
		assert!(wallet.propose_perp_splice(prepared.clone(), &signed, bad, |_, _| false).is_err());
		signed.tx.input[1].witness.script_witness[0][0] ^= 1;
		assert!(wallet.propose_perp_splice(prepared, &signed, next, |_, _| false).is_err());
		assert!(wallet.pending_perp_vault(&ID).unwrap().is_none());
	}

	#[test]
	fn rebind_requires_the_verified_receipt_and_keeps_the_pledged_exit() {
		let wallet = wallet_for_tests("http://127.0.0.1:1/");
		let e = PerpVaultEpoch { pledge_token_asset: Some([19; 32]), ..epoch() };
		let tx = funding(&e);
		let old = record(e, tx.txid());
		wallet.open_perp_vault(&tx, old.clone()).unwrap();
		let mut p = plan();
		p.next.pledge_token_asset = e.pledge_token_asset;
		assert!(wallet.perp_splice(&p).is_err());
		let outpoint = OutPoint::new(Txid::from_byte_array([17; 32]), 2);
		let receipt = PledgeReceipt { static_hash: [18; 32], credit_expired: true, seize_expired: false };
		p.pledge = PledgeChange::Rebind { receipt, outpoint };
		let (prepared, mut signed, next) = proposal(&wallet, &p);
		signed.tx.input[2].witness.script_witness = vec![vec![1]];
		assert!(wallet.propose_perp_splice(prepared.clone(), &signed, next.clone(), |_, _| false).is_err());
		let authenticated = signed.prevouts[2].clone();
		wallet
			.propose_perp_splice(prepared, &signed, next.clone(), |spend, i| {
				i == 2 && spend.tx.input[i].previous_output == outpoint && spend.prevouts[i] == authenticated
			})
			.unwrap();
		assert_eq!(wallet.perp_vault(&ID).unwrap(), old);
		assert_eq!(wallet.pending_perp_vault(&ID).unwrap(), Some(next));
	}

	#[test]
	fn round_trip_and_revalidate_even_with_recomputed_checksum() {
		let wallet = open();
		let (prepared, signed, next) = proposal(&wallet, &plan());
		wallet.propose_perp_splice(prepared, &signed, next, |_, _| false).unwrap();
		let raw = wallet.store.meta(&key(&ID)).unwrap().unwrap();
		let decode = |raw: &str| Vault::decode(raw, BlockHash::all_zeros(), &ID);
		let mut vault = decode(&raw).unwrap();
		assert_eq!(vault.encode().unwrap(), raw);
		assert!(decode(&raw[..raw.len() - 1]).is_err());
		assert!(decode(&raw.replacen("v1:", "v2:", 1)).is_err());
		assert!(Vault::decode(&raw, BlockHash::from_byte_array([8; 32]), &ID).is_err());
		assert!(Vault::decode(&raw, BlockHash::all_zeros(), &[1; 32]).is_err());
		vault.current.landing.input[0].witness.script_witness[1][0] ^= 1;
		assert!(decode(&vault.encode().unwrap()).is_err());
		let mut vault = decode(&raw).unwrap();
		vault.current.closing.state[0] ^= 1;
		assert!(decode(&vault.encode().unwrap()).is_err());
		let mut vault = decode(&raw).unwrap();
		vault.pending.as_mut().unwrap().fee += 1;
		assert!(decode(&vault.encode().unwrap()).is_err());
	}
}
