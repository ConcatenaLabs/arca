//! Recovery data for a perpetuals vault. Each wallet row keeps the current
//! landing and closing state together with at most one prepared successor.
//! Seal the current state before releasing the cooperative signing request.
//! Only the wallet's chain source can authorize replacing the current epoch.
//!
//! The caller authenticates the initial funding, portfolio terms, receipt
//! outpoint and Bitcoin proofs. The wallet verifies the state signatures,
//! settlement partition, committed terms and auxiliary escrows. The covenant
//! builds and checks the two vault spends.

use arca_covenant::perp_vault::{PledgeChange, PledgeReceipt};
use arca_covenant::record::MAX_VALUE;
use arca_covenant::script::{ExplicitOutput, asset_bytes, sha256};
use arca_covenant::sign::verify_digest;
use arca_covenant::{PerpVaultEpoch, PerpVaultError, PerpVaultSpend, Splice, UnrollTx, connector_asset};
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
/// valuation and market-specific checks belong to the portfolio verifier.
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
	aux_balances: &'a [u8],
	pledge: &'a [u8],
	registration: Option<OutPoint>,
	release_min: u64,
}

impl ClosingState {
	fn digest(state: &[u8], genesis: BlockHash, epoch: &PerpVaultEpoch) -> [u8; 32] {
		let tag = sha256(b"SeqDEX/perp-state");
		sha256(
			&[&tag[..], &tag, genesis.as_byte_array(), &epoch.vault_id, &epoch.funding_epoch.to_le_bytes(), state]
				.concat(),
		)
	}

	// Check the tuple bounds from perp_state.simf before accepting a signed state.
	fn balances(&self, epoch: &PerpVaultEpoch) -> Result<Balances<'_>, Error> {
		const PRICE: std::ops::RangeInclusive<u64> = 1..=10_000_000_000_000_000;
		let invalid = || refused("invalid closing state");
		let bytes = &self.state;
		let aux = *bytes.get(64).ok_or_else(invalid)? as usize;
		let time = u32::from_le_bytes(bytes[8..12].try_into().expect("fixed state header"));
		let height = u32::from_le_bytes(bytes[12..16].try_into().expect("fixed state header"));
		let realized = i128::from_le_bytes(bytes[48..64].try_into().expect("fixed state header"));
		if aux > 2 || time < 500_000_000 || height >= 500_000_000 || realized.unsigned_abs() > 10u128.pow(18) {
			return Err(invalid());
		}
		let amount = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("fixed amount width"));
		let word = |start| amount(&bytes[start..start + 8]);
		let fees = word(32);
		let bond = word(40);
		let total = [word(16), word(24), fees, bond].into_iter().try_fold(0u64, u64::checked_add);
		if word(0) == u64::MAX || total != Some(epoch.settle_total) || fees < epoch.committed_fee_floor {
			return Err(invalid());
		}
		let (prices, tail) = bytes[65..].split_at_checked(8 * aux).ok_or_else(invalid)?;
		let (aux_balances, tail) = tail.split_at_checked(8 * aux).ok_or_else(invalid)?;
		if prices.chunks_exact(8).map(amount).any(|p| !PRICE.contains(&p)) {
			return Err(invalid());
		}
		// PledgeStatic has 258 fixed bytes including its script length.
		let script_len = *tail.get(177).ok_or_else(invalid)? as usize;
		let (pledge, positions) = tail.split_at_checked(258 + script_len).ok_or_else(invalid)?;
		let (&count, entries) = positions.split_first().ok_or_else(invalid)?;
		if script_len > 34 || count > 16 || entries.len() != 34 * usize::from(count) {
			return Err(invalid());
		}
		let (registration, release_min) = match epoch.pledge_token_asset {
			None if bond == 0 && pledge.iter().all(|b| *b == 0) => (None, 0),
			Some(asset) if pledge[0] == 1 && pledge[1..33] == asset => {
				let reg: OutPoint = elements::encode::deserialize(&pledge[33..69]).map_err(|_| invalid())?;
				let sats = amount(&pledge[69..77]);
				// Heights and minimum release bond follow the script and release hash.
				let heights = &pledge[210 + script_len..];
				let fund = u32::from_le_bytes(heights[..4].try_into().expect("fixed height width"));
				let longstop = u32::from_le_bytes(heights[4..8].try_into().expect("fixed height width"));
				let minimum = amount(&heights[8..16]);
				if asset_bytes(connector_asset(reg.txid, reg.vout)) != asset
					|| !(50_000..=2_100_000_000_000_000).contains(&sats)
					|| longstop >= 500_000_000
					|| !matches!(longstop.checked_sub(fund), Some(4_320..=4_608))
					|| minimum < 100_000_000
					|| bond < minimum
				{
					return Err(invalid());
				}
				(Some(reg), minimum)
			}
			_ => return Err(invalid()),
		};
		let mut least_market = 0;
		for position in entries.chunks_exact(34) {
			let market = u16::from_le_bytes(position[..2].try_into().expect("fixed market width"));
			let q = i64::from_le_bytes(position[2..10].try_into().expect("fixed quantity width"));
			let price = amount(&position[10..18]);
			let funding = i128::from_le_bytes(position[18..].try_into().expect("fixed funding width"));
			if !(least_market..=255).contains(&market)
				|| !(1..=10_000_000_000_000_000).contains(&q.unsigned_abs())
				|| !PRICE.contains(&price)
				|| funding.unsigned_abs() > (10u128.pow(20) << 32)
			{
				return Err(invalid());
			}
			least_market = market + 1;
		}
		Ok(Balances { seq: word(0), fees, aux_balances, pledge, registration, release_min })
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
	/// Canonical 887-byte perp_terms_hash preimage, including the timelocks.
	pub terms: Vec<u8>,
	pub closing: ClosingState,
}

// perp_terms.simf places the pledge hash after the seven key/beacon pairs.
const STATIC_HASH: usize = 843;
const TIMELOCKS: usize = STATIC_HASH + 32;

struct CheckedEpoch<'a> {
	closing: Balances<'a>,
	aux: Vec<([u8; 32], u64)>,
	static_hash: [u8; 32],
}

impl EpochRecord {
	pub fn funding(&self) -> OutPoint {
		OutPoint::new(self.funding_txid, 0)
	}

	pub fn vault_token(&self) -> OutPoint {
		OutPoint::new(self.funding_txid, 1)
	}

	fn verify(&self, genesis: BlockHash) -> Result<CheckedEpoch<'_>, Error> {
		let exit = self.epoch.exit(genesis, self.funding_txid).map_err(covenant)?;
		exit.verify(&UnrollTx { tx: self.landing.clone(), prevouts: exit.unsigned().prevouts.clone() })
			.map_err(covenant)?;
		let closing = self.closing.verify(genesis, &self.epoch)?;
		self.check_terms(closing)
	}

	// perp_check_terms. The state carries prices and balances in slot order.
	// Only the committed terms identify the assets in those slots.
	fn check_terms<'a>(&self, closing: Balances<'a>) -> Result<CheckedEpoch<'a>, Error> {
		const FIXED_LOCKS: [u8; 12] = [120, 0, 60, 0, 30, 0, 16, 0, 60, 0, 0x20, 0x1c];
		let invalid = || refused("invalid vault terms");
		let t = &self.terms;
		let e = &self.epoch;
		if t.len() != 887 || t[0] != 1 || t[TIMELOCKS..] != FIXED_LOCKS || sha256(t) != e.epoch_data_hash {
			return Err(invalid());
		}
		// Version, six watchtowers and two payout hashes precede the scale.
		let scale = u64::from(t[257]);
		let bond = u64::from_le_bytes(t[258..266].try_into().unwrap());
		if !matches!(scale, 1 | 100) {
			return Err(invalid());
		}
		let hundred_dollars = 10_000_000_000 / scale;
		if !(hundred_dollars..=1_000_000_000_000_000).contains(&bond) {
			return Err(invalid());
		}
		let mut keys = Vec::with_capacity(7);
		for signer in t[395..STATIC_HASH].chunks_exact(64) {
			let key = &signer[..32];
			if keys.contains(&key) {
				return Err(invalid());
			}
			keys.push(key);
		}
		let static_hash = if closing.registration.is_some() {
			if closing.release_min < hundred_dollars {
				return Err(invalid());
			}
			sha256(&[closing.pledge, &e.vault_id, &keys.concat()].concat())
		} else {
			[0; 32]
		};
		if t[STATIC_HASH..TIMELOCKS] != static_hash {
			return Err(invalid());
		}

		let count = usize::from(t[268]);
		if count * 8 != closing.aux_balances.len() {
			return Err(invalid());
		}
		let mut aux = Vec::with_capacity(count);
		let contest_bonds = 32_768_000_000_000 / scale;
		let mut total = u128::from(e.settle_total) + u128::from(bond + contest_bonds + 1_000_000_000_000);
		for (i, slot) in t[269..363].chunks_exact(47).enumerate() {
			if i >= count {
				if slot != [0; 47] {
					return Err(invalid());
				}
				continue;
			}
			let asset: [u8; 32] = slot[..32].try_into().unwrap();
			let initial = u16::from_le_bytes(slot[35..37].try_into().unwrap());
			let maintenance = u16::from_le_bytes(slot[37..39].try_into().unwrap());
			let balance = u64::from_le_bytes(slot[39..47].try_into().unwrap());
			if asset == [0; 32]
				|| asset == e.settle_asset
				|| asset == e.vault_token_asset
				|| Some(asset) == e.pledge_token_asset
				|| aux.iter().any(|(a, _)| *a == asset)
				|| initial > maintenance
				|| maintenance > 10_000
				|| closing.aux_balances[i * 8..i * 8 + 8] != slot[39..47]
			{
				return Err(invalid());
			}
			total += u128::from(balance);
			aux.push((asset, balance));
		}
		if total > u128::from(MAX_VALUE) {
			return Err(refused("insufficient contest headroom"));
		}
		Ok(CheckedEpoch { closing, aux, static_hash })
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

#[derive(Serialize, Deserialize)]
#[serde(remote = "UnrollTx", deny_unknown_fields)]
struct Spend {
	tx: Transaction,
	prevouts: Vec<elements::TxOut>,
}

#[derive(Serialize, Deserialize)]
struct Signed(#[serde(with = "Spend")] UnrollTx);

// Keep the agreed terms so recovery can reproduce the exact splice txid
// without asking either peer, even with external inputs and withdrawals.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
	signed: Option<Signed>,
	next: EpochRecord,
	pledge: Change,
	deposits: Vec<(OutPoint, Coin)>,
	withdrawals: Vec<Coin>,
	fee_asset: AssetId,
	fee: u64,
}

impl Pending {
	fn new(plan: &Splice, next: EpochRecord) -> Self {
		let plan = plan.clone();
		let pledge = match plan.pledge {
			PledgeChange::None => Change::None,
			PledgeChange::Register { receipt, proof: (point, coin) } => Change::Register(receipt, point, Coin(coin)),
			PledgeChange::Rebind { receipt, outpoint } => Change::Rebind(receipt, outpoint),
			PledgeChange::Release { receipt, outpoint } => Change::Release(receipt, outpoint),
		};
		Self {
			signed: None,
			next,
			pledge,
			deposits: plan.deposits.into_iter().map(|(p, o)| (p, Coin(o))).collect(),
			withdrawals: plan.withdrawals.into_iter().map(Coin).collect(),
			fee_asset: plan.fee_asset,
			fee: plan.fee,
		}
	}

	fn plan(&self, fees: u64) -> Splice {
		let pledge = match &self.pledge {
			Change::None => PledgeChange::None,
			Change::Register(r, p, coin) => PledgeChange::Register { receipt: *r, proof: (*p, coin.0.clone()) },
			Change::Rebind(r, p) => PledgeChange::Rebind { receipt: *r, outpoint: *p },
			Change::Release(r, p) => PledgeChange::Release { receipt: *r, outpoint: *p },
		};
		Splice {
			next: self.next.epoch,
			pending_staker_fees: fees,
			pledge,
			deposits: self.deposits.iter().map(|(p, o)| (*p, o.0.clone())).collect(),
			withdrawals: self.withdrawals.iter().map(|c| c.0.clone()).collect(),
			fee_asset: self.fee_asset,
			fee: self.fee,
		}
	}

	fn verify(&self, genesis: BlockHash, current: &EpochRecord, checked: CheckedEpoch<'_>) -> Result<(), Error> {
		let next = self.next.verify(genesis)?;
		let closing = checked.closing;
		if self.next.epoch.epoch_data_hash == current.epoch.epoch_data_hash
			&& next.closing.aux_balances != closing.aux_balances
		{
			return Err(refused("unchanged terms require the same auxiliary balances"));
		}
		match &self.pledge {
			Change::None => (),
			Change::Register(r, ..) => {
				// register() changes only the static hash in the terms.
				if next.closing.registration != Some(current.funding())
					|| self.next.terms[..STATIC_HASH] != current.terms[..STATIC_HASH]
					|| r.static_hash != next.static_hash
				{
					return Err(refused("wrong pledge registration"));
				}
			}
			Change::Rebind(r, _) => {
				if next.closing.pledge != closing.pledge
					|| r.static_hash != checked.static_hash
					|| r.static_hash != next.static_hash
				{
					return Err(refused("rebind changed the pledge"));
				}
			}
			Change::Release(r, _) => {
				if r.static_hash != checked.static_hash || next.static_hash != [0; 32] {
					return Err(refused("wrong pledge release"));
				}
			}
		}
		let plan = self.plan(closing.fees);
		let spend = current.splice(genesis, &plan)?;
		let tx = &spend.unsigned().tx;
		if tx.txid() != self.next.funding_txid || next.closing.fees != plan.next.committed_fee_floor {
			return Err(refused("successor does not match the splice"));
		}
		for (asset, balance) in next.aux {
			if balance > 0 {
				let script = plan.next.aux_escrow(asset).script_pubkey();
				let escrow = ExplicitOutput::new(AssetId::from_byte_array(asset), balance, script);
				if !tx.output.contains(&escrow.txout()) {
					return Err(refused("missing successor auxiliary escrow"));
				}
			}
		}
		if let Some(Signed(signed)) = &self.signed {
			// External scripts were authenticated at attachment. Recheck the
			// complete transaction, prevouts and vault signatures on reload.
			spend.verify_with(signed, |_, _| true).map_err(covenant)?;
		}
		Ok(())
	}
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vault {
	current: EpochRecord,
	pending: Option<Pending>,
	// Closing signatures bind the epoch but omit the funding txid.
	#[serde(default)]
	retired_next_seq: Option<u64>,
}

fn key(id: &[u8; 32]) -> String {
	format!("perp_vault:{}", hex(id))
}

impl Vault {
	fn check_next_seq(&self, next: &EpochRecord) -> Result<(), Error> {
		if let Some(retired) = self.retired_next_seq
			&& next.closing.balances(&next.epoch)?.seq <= retired
		{
			return Err(refused("successor must advance past abandoned closing states"));
		}
		Ok(())
	}

	fn verify(&self, genesis: BlockHash, id: &[u8; 32]) -> Result<(), Error> {
		if &self.current.epoch.vault_id != id {
			return Err(refused("wrong vault"));
		}
		if self.retired_next_seq == Some(u64::MAX) {
			return Err(refused("invalid retired successor sequence"));
		}
		let checked = self.current.verify(genesis)?;
		if let Some(pending) = &self.pending {
			self.check_next_seq(&pending.next)?;
			pending.verify(genesis, &self.current, checked)?;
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

/// Signing digests for a splice whose closing state is already sealed.
#[derive(Clone, Debug)]
pub struct PreparedSplice {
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
		let vault = Vault { current: record, pending: None, retired_next_seq: None };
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

	/// Advance the co-signed state. A proposed splice seals its closing state.
	pub fn update_perp_state(&self, id: &[u8; 32], state: ClosingState) -> Result<(), Error> {
		self.update_vault(id, |vault| {
			if vault.pending.is_some() {
				return Err(refused("splice already pending"));
			}
			let current = &mut vault.current;
			let old = current.closing.balances(&current.epoch)?;
			let new = state.balances(&current.epoch)?;
			if new.seq <= old.seq
				|| new.fees < old.fees
				|| new.pledge != old.pledge
				|| new.aux_balances != old.aux_balances
			{
				return Err(refused("stale or inconsistent closing state"));
			}
			current.closing = state;
			Ok(())
		})
	}

	/// Seal the closing state and persist the successor before returning
	/// either F_collab3 digest. The successor landing spends the unsigned txid.
	pub fn propose_perp_splice(&self, plan: &Splice, next: EpochRecord) -> Result<PreparedSplice, Error> {
		self.update_vault(&plan.next.vault_id, |vault| {
			if vault.pending.is_some() {
				return Err(refused("splice already pending"));
			}
			let spend = vault.current.splice(self.genesis.genesis_hash(), plan)?;
			if next.epoch != plan.next || next.funding_txid != spend.unsigned().tx.txid() {
				return Err(refused("unexpected splice proposal"));
			}
			vault.check_next_seq(&next)?;
			vault.pending = Some(Pending::new(plan, next));
			Ok(PreparedSplice { spend })
		})
	}

	/// Attach the witnesses to the sealed splice. The caller must verify
	/// each additional input against its authenticated prevout and script.
	pub fn record_perp_splice_tx(
		&self,
		id: &[u8; 32],
		signed: &UnrollTx,
		verify_input: impl Fn(&UnrollTx, usize) -> bool,
	) -> Result<(), Error> {
		self.update_vault(id, |vault| {
			let pending = vault.pending.as_mut().ok_or_else(|| refused("no pending splice"))?;
			if pending.next.funding_txid != signed.tx.txid() {
				return Err(refused("wrong splice transaction"));
			}
			let current = &vault.current;
			let plan = pending.plan(current.closing.balances(&current.epoch)?.fees);
			let spend = current.splice(self.genesis.genesis_hash(), &plan)?;
			spend.verify_with(signed, verify_input).map_err(covenant)?;
			pending.signed = Some(Signed(signed.clone()));
			Ok(())
		})
	}

	/// Recover the signed transaction and its prevouts for rebroadcast.
	pub fn pending_perp_splice_tx(&self, id: &[u8; 32]) -> Result<Option<UnrollTx>, Error> {
		Ok(self.load_vault(id)?.pending.and_then(|p| p.signed.map(|s| s.0)))
	}

	/// Resume state updates only when a final spend of an external splice input
	/// makes the pending splice impossible and leaves both vault coins intact.
	pub fn abandon_perp_splice(&self, id: &[u8; 32], conflicting_tx: &Transaction) -> Result<bool, Error> {
		self.chain.new_command();
		self.abandon_perp_splice_with(id, conflicting_tx, |txid| self.chain.finality(txid))
	}

	fn abandon_perp_splice_with(
		&self,
		id: &[u8; 32],
		conflicting_tx: &Transaction,
		finality: impl FnOnce(&Txid) -> Result<Finality, Error>,
	) -> Result<bool, Error> {
		self.update_vault(id, |vault| {
			let pending = vault.pending.as_ref().ok_or_else(|| refused("no pending splice"))?;
			let current = &vault.current;
			let plan = pending.plan(current.closing.balances(&current.epoch)?.fees);
			let spend = current.splice(self.genesis.genesis_hash(), &plan)?;
			let txid = conflicting_tx.txid();
			// A peg-in references a separate parent-chain coin.
			let spends = |point| conflicting_tx.input.iter().any(|i| !i.is_pegin && i.previous_output == point);
			if txid == pending.next.funding_txid
				|| spends(current.funding())
				|| spends(current.vault_token())
				|| !spend.unsigned().tx.input.iter().any(|i| {
					let point = i.previous_output;
					point != current.funding() && point != current.vault_token() && spends(point)
				})
			{
				return Err(refused("expected a conflicting spend of an external splice input"));
			}
			if !finality(&txid)?.is_final() {
				return Ok(false);
			}
			let seq = pending.next.closing.balances(&pending.next.epoch)?.seq;
			vault.retired_next_seq = Some(vault.retired_next_seq.map_or(seq, |prev| prev.max(seq)));
			vault.pending = None;
			Ok(true)
		})
	}

	/// Promote only the exact persisted splice once it passes wallet finality.
	/// Returns false while the transaction is absent or not yet final.
	pub fn confirm_perp_splice(&self, id: &[u8; 32], txid: Txid) -> Result<bool, Error> {
		self.chain.new_command();
		self.confirm_perp_splice_with(id, txid, |txid| self.chain.finality(txid))
	}

	fn confirm_perp_splice_with(
		&self,
		id: &[u8; 32],
		txid: Txid,
		finality: impl FnOnce(&Txid) -> Result<Finality, Error>,
	) -> Result<bool, Error> {
		self.update_vault(id, |vault| {
			if vault.pending.is_none() && vault.current.funding_txid == txid {
				return Ok(true);
			}
			let pending = vault.pending.as_ref().ok_or_else(|| refused("no pending splice"))?;
			if pending.next.funding_txid != txid {
				return Err(refused("wrong splice transaction"));
			}
			if !finality(&txid)?.is_final() {
				return Ok(false);
			}
			vault.current = vault.pending.take().expect("checked above").next;
			vault.retired_next_seq = None;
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

	const BOND: u64 = 100_000_000;

	// Encode independently in the field order of sequentia-contracts/tests/perp/fixtures.rs.
	fn terms(aux: &[([u8; 32], u64)], pledge: Option<&[u8]>) -> Vec<u8> {
		let mut bytes = vec![1];
		bytes.extend([0; 6 * 32 + 2 * 32]);
		bytes.push(100);
		bytes.extend(BOND.to_le_bytes());
		bytes.extend(2u16.to_le_bytes());
		bytes.push(aux.len() as u8);
		for (asset, balance) in aux {
			bytes.extend(asset);
			bytes.extend(1u16.to_le_bytes());
			bytes.push(2);
			bytes.extend(8_000u16.to_le_bytes());
			bytes.extend(9_000u16.to_le_bytes());
			bytes.extend(balance.to_le_bytes());
		}
		bytes.resize(bytes.len() + (2 - aux.len()) * 47 + 32, 0);
		let mut keys = Vec::new();
		for i in 1..=7 {
			keys.extend([i; 32]);
			bytes.extend([i; 32]);
			bytes.extend([i + 10; 32]);
		}
		bytes.extend(pledge.map_or([0; 32], |p| sha256(&[p, &ID, &keys].concat())));
		for n in [120u16, 60, 30, 16, 60, 7_200] {
			bytes.extend(n.to_le_bytes());
		}
		assert_eq!(bytes.len(), 887);
		bytes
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
			epoch_data_hash: sha256(&terms(&[], None)),
			expiry_height: 750_000,
			exit_delta: 144,
			settle_asset: [10; 32],
			settle_total: 2 * BOND,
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
		let bond = if e.pledge_token_asset.is_some() { BOND } else { 0 };
		for n in [e.settle_total - fees - 500 - bond, 500, fees, bond] {
			state.extend(n.to_le_bytes());
		}
		state.extend([0; 16 + 1]);
		let mut pledge = [0; 258];
		if let Some(asset) = e.pledge_token_asset {
			pledge[0] = 1;
			pledge[1..33].copy_from_slice(&asset);
			pledge[33..65].copy_from_slice(funding(&epoch()).txid().as_byte_array());
			pledge[69..77].copy_from_slice(&50_000u64.to_le_bytes());
			pledge[214..218].copy_from_slice(&4_320u32.to_le_bytes());
			pledge[218..226].copy_from_slice(&bond.to_le_bytes());
		}
		state.extend(pledge);
		state.push(0);
		sign_state(e, state)
	}

	fn sign_state(e: &PerpVaultEpoch, state: Vec<u8>) -> ClosingState {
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
		let closing = state(&epoch, 0, epoch.committed_fee_floor);
		let terms = terms(&[], epoch.pledge_token_asset.map(|_| &closing.state[65..65 + 258]));
		EpochRecord { epoch, funding_txid, landing, terms, closing }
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

	fn successor(wallet: &Wallet, p: &Splice) -> EpochRecord {
		let old = wallet.perp_vault(&ID).unwrap();
		let spend = old.splice(BlockHash::all_zeros(), p).unwrap();
		record(p.next, spend.unsigned().tx.txid())
	}

	fn sign_splice(prepared: &PreparedSplice) -> UnrollTx {
		let spend = prepared.spend();
		spend
			.signed(VaultSignatures::Collab {
				trader: &sign(spend, 1),
				clearing: &sign(spend, 2),
				operator: &sign(spend, 3),
			})
			.unwrap()
	}

	fn propose(wallet: &Wallet, p: &Splice) -> (UnrollTx, EpochRecord) {
		let next = successor(wallet, p);
		let prepared = wallet.propose_perp_splice(p, next.clone()).unwrap();
		(sign_splice(&prepared), next)
	}

	#[test]
	fn open_checks_both_coins_and_the_complete_landing() {
		let wallet = wallet_for_tests("http://127.0.0.1:1/");
		let tx = funding(&epoch());
		let saved = record(epoch(), tx.txid());
		let exhausted = EpochRecord { closing: state(&epoch(), u64::MAX, 20), ..saved.clone() };
		assert!(wallet.open_perp_vault(&tx, exhausted).is_err());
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
		let p = plan();
		let next = successor(&wallet, &p);
		let txid = next.funding_txid;
		let prepared = wallet.propose_perp_splice(&p, next.clone()).unwrap();
		assert_eq!(wallet.pending_perp_vault(&ID).unwrap(), Some(next.clone()));
		assert!(wallet.pending_perp_splice_tx(&ID).unwrap().is_none());
		assert!(wallet.propose_perp_splice(&p, next.clone()).is_err());
		assert!(wallet.update_perp_state(&ID, state(&epoch(), 8, 21)).is_err());

		let signed = sign_splice(&prepared);
		wallet.record_perp_splice_tx(&ID, &signed, |_, _| false).unwrap();
		assert_eq!(wallet.pending_perp_splice_tx(&ID).unwrap(), Some(signed));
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
		assert!(wallet.confirm_perp_splice_with(&ID, txid, |_| unreachable!()).unwrap());
		assert!(wallet.confirm_perp_splice_with(&ID, old.funding_txid, confirmed).is_err());
		assert!(wallet.pending_perp_splice_tx(&ID).unwrap().is_none());
		assert!(wallet.update_perp_state(&ID, old.closing).is_err());
	}

	#[test]
	fn failed_seal_returns_no_signing_request() {
		let wallet = open();
		let p = plan();
		let next = successor(&wallet, &p);
		let db = wallet.store.conn_for_tests();
		db.execute_batch(
			"CREATE TEMP TRIGGER stop_seal AFTER UPDATE ON meta
			BEGIN SELECT RAISE(ABORT, 'write interrupted'); END;",
		)
		.unwrap();
		assert!(matches!(wallet.propose_perp_splice(&p, next), Err(Error::Store(_))));
		db.execute_batch("DROP TRIGGER stop_seal").unwrap();
		assert!(wallet.pending_perp_vault(&ID).unwrap().is_none());
		wallet.update_perp_state(&ID, state(&epoch(), 1, 20)).unwrap();
	}

	#[test]
	fn stale_writer_cannot_undo_a_concurrent_seal() {
		let wallet = open();
		let p = plan();
		let next = successor(&wallet, &p);
		let stale = wallet.update_vault(&ID, |vault| {
			vault.current.closing = state(&epoch(), 1, 20);
			wallet.propose_perp_splice(&p, next.clone())?;
			Ok(())
		});
		assert!(matches!(stale, Err(Error::Refused(reason)) if reason.contains("changed during update")));
		assert_eq!(wallet.pending_perp_vault(&ID).unwrap(), Some(next));
		assert_eq!(wallet.perp_vault(&ID).unwrap().closing, state(&epoch(), 0, 20));
	}

	#[test]
	fn abandon_only_after_final_conflicting_deposit_spend() {
		let wallet = open();
		let old = wallet.perp_vault(&ID).unwrap();
		let mut p = plan();
		let point = OutPoint::new(Txid::from_byte_array([17; 32]), 3);
		p.deposits.push((point, ExplicitOutput::new(p.fee_asset, 100, old.epoch.script_pubkey())));
		p.next.settle_total += 100;
		let (mut signed, _) = propose(&wallet, &p);
		signed.tx.input[2].witness.script_witness = vec![vec![1]];
		wallet.record_perp_splice_tx(&ID, &signed, |_, i| i == 2).unwrap();

		let reject = |tx: &Transaction| {
			assert!(wallet.abandon_perp_splice_with(&ID, tx, |_| unreachable!()).is_err());
		};
		reject(&signed.tx);
		let mut conflict = funding(&epoch());
		reject(&conflict);
		conflict.input[0].previous_output = point;
		conflict.input[0].is_pegin = true;
		reject(&conflict);
		conflict.input[0].is_pegin = false;
		for vault_coin in [old.funding(), old.vault_token()] {
			conflict.input.push(TxIn { previous_output: vault_coin, ..TxIn::default() });
			reject(&conflict);
			conflict.input.pop();
		}
		let unsettled = Finality::Unsettled { height: 100 };
		assert!(!wallet.abandon_perp_splice_with(&ID, &conflict, |_| Ok(unsettled)).unwrap());
		assert!(wallet.update_perp_state(&ID, state(&epoch(), 1, 20)).is_err());
		assert_eq!(wallet.pending_perp_splice_tx(&ID).unwrap(), Some(signed));
		let final_spend = |id: &Txid| {
			assert_eq!(*id, conflict.txid());
			Ok(Finality::Final { height: 100, depth: 6 })
		};
		assert!(wallet.abandon_perp_splice_with(&ID, &conflict, final_spend).unwrap());
		assert!(wallet.pending_perp_vault(&ID).unwrap().is_none());
		assert!(wallet.pending_perp_splice_tx(&ID).unwrap().is_none());
		assert_eq!(wallet.perp_vault(&ID).unwrap(), old);
		reject(&conflict);
		wallet.update_perp_state(&ID, state(&epoch(), 1, 20)).unwrap();
	}

	#[test]
	fn abandoned_sequence_only_applies_to_the_next_epoch() {
		let wallet = open();
		abandon_at_seq(&wallet, 5);
		let mut vault = wallet.load_vault(&ID).unwrap();
		assert_eq!(vault.retired_next_seq, Some(5));
		vault.retired_next_seq = Some(u64::MAX);
		assert!(Vault::decode(&vault.encode().unwrap(), BlockHash::all_zeros(), &ID).is_err());

		let mut p = plan();
		let mut next = successor(&wallet, &p);
		for seq in [5, 4] {
			next.closing = state(&p.next, seq, p.next.committed_fee_floor);
			assert!(wallet.propose_perp_splice(&p, next.clone()).is_err());
		}
		next.closing = state(&p.next, 6, p.next.committed_fee_floor);
		let txid = next.funding_txid;
		wallet.propose_perp_splice(&p, next).unwrap();
		let mut vault = wallet.load_vault(&ID).unwrap();
		vault.retired_next_seq = Some(6);
		assert!(Vault::decode(&vault.encode().unwrap(), BlockHash::all_zeros(), &ID).is_err());

		let confirmed = |_: &Txid| Ok(Finality::Final { height: 100, depth: 6 });
		assert!(wallet.confirm_perp_splice_with(&ID, txid, confirmed).unwrap());
		assert_eq!(wallet.load_vault(&ID).unwrap().retired_next_seq, None);
		p.next.funding_epoch = 2;
		p.next.settle_total -= p.fee;
		wallet.propose_perp_splice(&p, successor(&wallet, &p)).unwrap();
	}

	fn abandon_at_seq(wallet: &Wallet, seq: u64) {
		let mut p = plan();
		let point = OutPoint::new(Txid::from_byte_array([17; 32]), 3);
		p.deposits.push((point, ExplicitOutput::new(p.fee_asset, 100, epoch().script_pubkey())));
		p.next.settle_total += 100;
		let mut next = successor(wallet, &p);
		next.closing = state(&p.next, seq, p.next.committed_fee_floor);
		wallet.propose_perp_splice(&p, next).unwrap();
		let mut conflict = funding(&epoch());
		conflict.input[0].previous_output = point;
		let confirmed = |_: &Txid| Ok(Finality::Final { height: 100, depth: 6 });
		assert!(wallet.abandon_perp_splice_with(&ID, &conflict, confirmed).unwrap());
	}

	#[test]
	fn abandoning_last_valid_sequence_prevents_retry() {
		let wallet = open();
		abandon_at_seq(&wallet, u64::MAX - 1);
		let p = plan();
		let mut next = successor(&wallet, &p);
		for seq in [0, u64::MAX - 1, u64::MAX] {
			next.closing = state(&p.next, seq, p.next.committed_fee_floor);
			assert!(wallet.propose_perp_splice(&p, next.clone()).is_err());
		}
	}

	#[test]
	fn failed_promotion_keeps_both_epochs_for_retry() {
		let wallet = open();
		let (signed, next) = propose(&wallet, &plan());
		let txid = next.funding_txid;
		wallet.record_perp_splice_tx(&ID, &signed, |_, _| false).unwrap();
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
		let latest = state(&epoch(), 5, 25);
		wallet.update_perp_state(&ID, latest.clone()).unwrap();
		let mut forged = state(&epoch(), 6, 25);
		forged.clearing = forged.trader;
		let mut bad_trader = state(&epoch(), 6, 25);
		bad_trader.trader = bad_trader.clearing;
		let mut bad_sum = state(&epoch(), 6, 25).state;
		bad_sum[24] ^= 1;
		for invalid in [
			state(&epoch(), 4, 25),
			latest.clone(),
			state(&epoch(), 6, 24),
			state(&epoch(), u64::MAX, 25),
			forged,
			bad_trader,
			sign_state(&epoch(), bad_sum),
		] {
			assert!(wallet.update_perp_state(&ID, invalid).is_err());
		}
		assert_eq!(wallet.perp_vault(&ID).unwrap().closing, latest);
		let mut p = plan();
		let old = wallet.perp_vault(&ID).unwrap();
		assert!(old.splice(BlockHash::all_zeros(), &p).is_err());
		p.pending_staker_fees = 25;
		p.next.committed_fee_floor = 25;
		for n in [0, 2, u64::MAX] {
			p.next.funding_epoch = n;
			assert!(old.splice(BlockHash::all_zeros(), &p).is_err());
		}
		p.next.funding_epoch = 1;
		propose(&wallet, &p);
	}

	#[test]
	fn reject_unbalanced_splice_missing_receipt_and_bad_witnesses() {
		let wallet = open();
		let mut p = plan();
		let old = wallet.perp_vault(&ID).unwrap();
		p.fee += 1;
		assert!(old.splice(BlockHash::all_zeros(), &p).is_err());
		p = plan();
		p.next.settle_total += 1;
		assert!(old.splice(BlockHash::all_zeros(), &p).is_err());
		p = plan();
		p.next.pledge_token_asset = Some([19; 32]);
		assert!(old.splice(BlockHash::all_zeros(), &p).is_err());
		p = plan();
		let mut bad = successor(&wallet, &p);
		bad.landing = wallet.perp_vault(&ID).unwrap().landing;
		assert!(wallet.propose_perp_splice(&p, bad).is_err());
		assert!(wallet.propose_perp_splice(&p, record(p.next, Txid::all_zeros())).is_err());
		assert!(wallet.pending_perp_vault(&ID).unwrap().is_none());
		let (mut signed, next) = propose(&wallet, &p);
		let mut wrong = signed.clone();
		wrong.tx.output.swap(0, 1);
		assert!(wallet.record_perp_splice_tx(&ID, &wrong, |_, _| false).is_err());
		signed.tx.input[1].witness.script_witness[0][0] ^= 1;
		assert!(wallet.record_perp_splice_tx(&ID, &signed, |_, _| false).is_err());
		assert!(wallet.pending_perp_splice_tx(&ID).unwrap().is_none());
		assert_eq!(wallet.pending_perp_vault(&ID).unwrap(), Some(next));
	}

	#[test]
	fn auxiliary_prices_can_change_but_balances_and_count_cannot() {
		let wallet = wallet_for_tests("http://127.0.0.1:1/");
		let terms = terms(&[([12; 32], 3), ([13; 32], 4)], None);
		let e = PerpVaultEpoch { epoch_data_hash: sha256(&terms), ..epoch() };
		let tx = funding(&e);
		let with_aux = |seq, price: u64, balance: u64| {
			let mut bytes = state(&e, seq, 20).state;
			bytes[64] = 2;
			bytes.splice(65..65, [1, price, 3, balance].into_iter().flat_map(u64::to_le_bytes));
			sign_state(&e, bytes)
		};
		let mut initial = record(e, tx.txid());
		initial.terms = terms;
		initial.closing = with_aux(0, 2, 4);
		wallet.open_perp_vault(&tx, initial).unwrap();
		let latest = with_aux(1, 10_000_000_000_000_000, 4);
		wallet.update_perp_state(&ID, latest.clone()).unwrap();
		for bad in [with_aux(2, 2, 5), state(&e, 2, 20), with_aux(2, 0, 4), with_aux(2, 10_000_000_000_000_001, 4)] {
			assert!(wallet.update_perp_state(&ID, bad).is_err());
		}
		assert_eq!(wallet.perp_vault(&ID).unwrap().closing, latest);
	}

	fn with_aux(mut record: EpochRecord, aux: &[([u8; 32], u64)]) -> EpochRecord {
		record.terms = terms(aux, None);
		let mut bytes = record.closing.state;
		bytes[64] = aux.len() as u8;
		let prices = aux.iter().flat_map(|_| 1u64.to_le_bytes());
		let balances = aux.iter().flat_map(|(_, balance)| balance.to_le_bytes());
		bytes.splice(65..65, prices.chain(balances));
		record.closing = sign_state(&record.epoch, bytes);
		record
	}

	#[test]
	fn splice_requires_exact_successor_escrows_and_preserves_unchanged_aux() {
		let wallet = wallet_for_tests("http://127.0.0.1:1/");
		let aux = [([12; 32], 5), ([13; 32], 7)];
		let e = PerpVaultEpoch { epoch_data_hash: sha256(&terms(&aux, None)), ..epoch() };
		let escrow = |v: &PerpVaultEpoch, (asset, balance)| {
			ExplicitOutput::new(AssetId::from_byte_array(asset), balance, v.aux_escrow(asset).script_pubkey())
		};
		let mut tx = funding(&e);
		tx.output.extend(aux.map(|a| escrow(&e, a).txout()));
		wallet.open_perp_vault(&tx, with_aux(record(e, tx.txid()), &aux)).unwrap();
		let mut p = plan();
		p.next.epoch_data_hash = e.epoch_data_hash;
		let reject = |p: &Splice| {
			let next = with_aux(successor(&wallet, p), &aux);
			assert!(matches!(wallet.propose_perp_splice(p, next), Err(Error::Refused(s)) if s.contains("escrow")));
		};
		reject(&p);
		for (i, a) in aux.into_iter().enumerate() {
			p.deposits.push((OutPoint::new(tx.txid(), 2 + i as u32), escrow(&e, a)));
			p.withdrawals.push(escrow(&p.next, a));
			if i == 0 {
				reject(&p);
			}
		}
		let mut wrong = p.clone();
		wrong.withdrawals[1] = escrow(&e, aux[1]);
		reject(&wrong);
		let mut short = p.clone();
		short.withdrawals[0].value -= 1;
		short.withdrawals.push(escrow(&e, (aux[0].0, 1)));
		reject(&short);

		let next = with_aux(successor(&wallet, &p), &aux);
		let mut changed = next.clone();
		changed.closing.state[65 + 16] ^= 1;
		changed.closing = sign_state(&p.next, changed.closing.state);
		assert!(wallet.propose_perp_splice(&p, changed).is_err());
		let prepared = wallet.propose_perp_splice(&p, next).unwrap();
		assert_eq!(prepared.spend().unsigned().tx.output[3], escrow(&p.next, aux[1]).txout());
	}

	#[test]
	fn changed_terms_can_add_aux_and_skip_an_empty_slot() {
		let wallet = open();
		let asset = [13; 32];
		let aux = [([12; 32], 0), (asset, 7)];
		let mut p = plan();
		p.next.epoch_data_hash = sha256(&terms(&aux, None));
		let point = OutPoint::new(Txid::from_byte_array([17; 32]), 3);
		let coin = ExplicitOutput::new(AssetId::from_byte_array(asset), 7, epoch().script_pubkey());
		p.deposits.push((point, coin.clone()));
		p.withdrawals.push(ExplicitOutput { script_pubkey: p.next.aux_escrow(asset).script_pubkey(), ..coin });
		let next = with_aux(successor(&wallet, &p), &aux);
		wallet.propose_perp_splice(&p, next.clone()).unwrap();
		assert_eq!(wallet.pending_perp_vault(&ID).unwrap(), Some(next));
	}

	#[test]
	fn terms_enforce_exact_headroom_for_both_scales() {
		for (scale, bond, contests) in [(100, BOND, 327_680_000_000), (1, 10_000_000_000, 32_768_000_000_000)] {
			let limit = MAX_VALUE - epoch().settle_total - bond - contests - 1_000_000_000_000 - 500;
			for balance in [limit, limit + 1, u64::MAX] {
				let aux = [([12; 32], 500), ([13; 32], balance)];
				let mut t = terms(&aux, None);
				t[257] = scale;
				t[258..266].copy_from_slice(&bond.to_le_bytes());
				let e = PerpVaultEpoch { epoch_data_hash: sha256(&t), ..epoch() };
				let mut r = with_aux(record(e, funding(&e).txid()), &aux);
				r.terms = t;
				assert_eq!(r.verify(BlockHash::all_zeros()).is_ok(), balance == limit);
			}
		}
	}

	#[test]
	fn reject_uncommitted_and_noncanonical_terms() {
		let aux = [([12; 32], 0)];
		let t = terms(&aux, None);
		let valid = |terms: Vec<u8>, hash| {
			let e = PerpVaultEpoch { epoch_data_hash: hash, ..epoch() };
			let tx = funding(&e);
			let mut r = with_aux(record(e, tx.txid()), &aux);
			r.terms = terms;
			wallet_for_tests("http://127.0.0.1:1/").open_perp_vault(&tx, r).is_ok()
		};
		assert!(valid(t.clone(), sha256(&t)));
		assert!(!valid(t.clone(), [9; 32]));
		let reject = |offset, bytes: &[u8]| {
			let mut bad = t.clone();
			bad[offset..offset + bytes.len()].copy_from_slice(bytes);
			let hash = sha256(&bad);
			assert!(!valid(bad, hash), "accepted mutation at {offset}");
		};
		reject(0, &[2]);
		reject(257, &[10]);
		reject(258, &(BOND - 1).to_le_bytes());
		reject(258, &1_000_000_000_000_001u64.to_le_bytes());
		reject(268, &[2]);
		reject(269, &epoch().settle_asset);
		reject(269, &epoch().vault_token_asset);
		reject(269, &[0; 32]);
		reject(304, &9_001u16.to_le_bytes());
		reject(306, &10_001u16.to_le_bytes());
		reject(308, &[1]);
		reject(316, &[1]); // Absent slot must be zero.
		reject(459, &t[395..427]); // Duplicate key with a different beacon.
		reject(843, &[1]);
		reject(875, &[119]);
		let truncated = &t[..886];
		assert!(!valid(truncated.to_vec(), sha256(truncated)));
	}

	#[test]
	fn closing_state_bounds_realized_pnl_and_ordered_positions() {
		let e = epoch();
		let mut closing = state(&e, 0, 20);
		let pnl = 10i128.pow(18);
		let funding = 10i128.pow(20) << 32;
		let size = 10i64.pow(16);
		closing.state[48..64].copy_from_slice(&(-pnl).to_le_bytes());
		*closing.state.last_mut().unwrap() = 2;
		for (market, q, price, index) in [(0u16, -size, 1u64, -funding), (255, size, size as u64, funding)] {
			closing.state.extend(market.to_le_bytes());
			closing.state.extend(q.to_le_bytes());
			closing.state.extend(price.to_le_bytes());
			closing.state.extend(index.to_le_bytes());
		}
		assert!(closing.balances(&e).is_ok());
		let second = closing.state.len() - 34;
		let reject = |offset: usize, value: &[u8]| {
			let mut bad = closing.clone();
			bad.state[offset..offset + value.len()].copy_from_slice(value);
			assert!(bad.balances(&e).is_err());
		};
		reject(48, &(pnl + 1).to_le_bytes());
		reject(second, &0u16.to_le_bytes());
		reject(second, &256u16.to_le_bytes());
		reject(second + 2, &0i64.to_le_bytes());
		reject(second + 2, &(-size - 1).to_le_bytes());
		reject(second + 10, &0u64.to_le_bytes());
		reject(second + 10, &(size as u64 + 1).to_le_bytes());
		reject(second + 18, &(-funding - 1).to_le_bytes());
	}

	#[test]
	fn pledge_bounds_follow_the_variable_length_script() {
		let token = connector_asset(funding(&epoch()).txid(), 0);
		let e = PerpVaultEpoch { pledge_token_asset: Some(asset_bytes(token)), ..epoch() };
		let mut closing = state(&e, 0, 20);
		closing.state[65 + 177] = 34;
		closing.state.splice(65 + 178..65 + 178, [1; 34]);
		let mut valid = |sats: u64, fund: u32, longstop: u32| {
			let pledge = &mut closing.state[65..];
			pledge[69..77].copy_from_slice(&sats.to_le_bytes());
			pledge[244..248].copy_from_slice(&fund.to_le_bytes());
			pledge[248..252].copy_from_slice(&longstop.to_le_bytes());
			closing.balances(&e).is_ok()
		};
		assert!(valid(2_100_000_000_000_000, 1, 4_609));
		assert!(!valid(2_100_000_000_000_001, 1, 4_609));
		assert!(!valid(49_999, 1, 4_609));
		assert!(!valid(50_000, 1, 4_320));
		assert!(!valid(50_000, 1, 4_610));
		assert!(!valid(50_000, 499_995_680, 500_000_000));
		assert!(!valid(50_000, 2, 1));
	}

	#[test]
	fn splice_flushes_fees_and_requires_an_updatable_successor() {
		let wallet = open();
		wallet.update_perp_state(&ID, state(&epoch(), 1, 1_441)).unwrap();
		let mut p = plan();
		let old = wallet.perp_vault(&ID).unwrap();
		p.pending_staker_fees = 1_441;
		p.next.settle_total -= 1_441;
		assert!(old.splice(BlockHash::all_zeros(), &p).is_err());
		p.next.committed_fee_floor = 0;
		let next = successor(&wallet, &p);
		for closing in [state(&p.next, 0, 1), state(&p.next, u64::MAX, 0)] {
			let bad = EpochRecord { closing, ..next.clone() };
			assert!(wallet.propose_perp_splice(&p, bad).is_err());
		}
		wallet.propose_perp_splice(&p, next.clone()).unwrap();
		assert_eq!(wallet.pending_perp_vault(&ID).unwrap(), Some(next));
	}

	fn pledged_epoch() -> (PerpVaultEpoch, PledgeReceipt) {
		let token = connector_asset(funding(&epoch()).txid(), 0);
		let mut e = PerpVaultEpoch { pledge_token_asset: Some(asset_bytes(token)), ..epoch() };
		let closing = state(&e, 0, 20);
		let terms = terms(&[], Some(&closing.state[65..65 + 258]));
		e.epoch_data_hash = sha256(&terms);
		let static_hash = terms[STATIC_HASH..TIMELOCKS].try_into().unwrap();
		(e, PledgeReceipt { static_hash, credit_expired: false, seize_expired: false })
	}

	#[test]
	fn pledge_is_immutable_and_requires_the_minimum_release_bond() {
		let wallet = wallet_for_tests("http://127.0.0.1:1/");
		let (e, _) = pledged_epoch();
		let tx = funding(&e);
		wallet.open_perp_vault(&tx, record(e, tx.txid())).unwrap();
		let mut changed = state(&e, 1, 20).state;
		changed[65 + 77] ^= 1; // Bitcoin outpoint
		assert!(wallet.update_perp_state(&ID, sign_state(&e, changed)).is_err());
		let mut low = state(&e, 1, 20).state;
		low[65 + 218..65 + 226].copy_from_slice(&(BOND - 1).to_le_bytes());
		assert!(sign_state(&e, low).balances(&e).is_err());
		let mut scaled = record(e, tx.txid());
		scaled.terms[257] = 1;
		scaled.terms[258..266].copy_from_slice(&10_000_000_000u64.to_le_bytes());
		scaled.epoch.epoch_data_hash = sha256(&scaled.terms);
		assert!(scaled.check_terms(scaled.closing.balances(&scaled.epoch).unwrap()).is_err());
		let mut short = state(&e, 1, 20).state;
		short[40..48].copy_from_slice(&(BOND - 1).to_le_bytes());
		short[24..32].copy_from_slice(&501u64.to_le_bytes());
		assert!(sign_state(&e, short).balances(&e).is_err());
		wallet.update_perp_state(&ID, state(&e, 1, 20)).unwrap();
	}

	#[test]
	fn register_binds_the_funding_outpoint_and_release_clears_the_pledge() {
		let wallet = open();
		let current = wallet.perp_vault(&ID).unwrap();
		let (pledged, receipt) = pledged_epoch();
		let point = OutPoint::new(Txid::from_byte_array([17; 32]), 2);
		let mut p = plan();
		let coin = ExplicitOutput::new(p.fee_asset, 1, current.epoch.taproot().script_pubkey());
		p.pledge = PledgeChange::Register { receipt, proof: (point, coin.clone()) };
		p.withdrawals.push(coin);
		p.next.pledge_token_asset = pledged.pledge_token_asset;
		let unchanged = successor(&wallet, &p);
		assert!(wallet.propose_perp_splice(&p, unchanged).is_err());
		p.next.epoch_data_hash = pledged.epoch_data_hash;
		let mut changed_terms = terms(&[], Some(&state(&pledged, 0, 20).state[65..65 + 258]));
		changed_terms[266] ^= 1; // Registration cannot also change fee_bps.
		let mut changed = p.clone();
		changed.next.epoch_data_hash = sha256(&changed_terms);
		let mut other = successor(&wallet, &changed);
		other.terms = changed_terms;
		let result = wallet.propose_perp_splice(&changed, other);
		assert!(matches!(result, Err(Error::Refused(s)) if s.contains("registration")));
		let mut bad = successor(&wallet, &p);
		bad.closing.state[65 + 65] = 1; // Registration vout must be zero.
		bad.closing = sign_state(&p.next, bad.closing.state);
		assert!(wallet.propose_perp_splice(&p, bad).is_err());
		let (mut signed, next) = propose(&wallet, &p);
		signed.tx.input[2].witness.script_witness = vec![vec![1]];
		wallet.record_perp_splice_tx(&ID, &signed, |_, i| i == 2).unwrap();
		let confirmed = |_: &Txid| Ok(Finality::Final { height: 100, depth: 6 });
		assert!(wallet.confirm_perp_splice_with(&ID, next.funding_txid, confirmed).unwrap());
		assert_eq!(wallet.perp_vault(&ID).unwrap(), next);

		let mut release = plan();
		release.next.funding_epoch = 2;
		release.next.settle_total = next.epoch.settle_total - release.fee;
		release.pledge = PledgeChange::Release { receipt, outpoint: OutPoint::new(next.funding_txid, 2) };
		let mut unchanged = release.clone();
		unchanged.next.epoch_data_hash = pledged.epoch_data_hash;
		assert!(wallet.propose_perp_splice(&unchanged, successor(&wallet, &unchanged)).is_err());
		let (mut signed, released) = propose(&wallet, &release);
		signed.tx.input[2].witness.script_witness = vec![vec![1]];
		wallet.record_perp_splice_tx(&ID, &signed, |_, i| i == 2).unwrap();
		assert!(wallet.confirm_perp_splice_with(&ID, released.funding_txid, confirmed).unwrap());
		assert_eq!(wallet.perp_vault(&ID).unwrap(), released);
	}

	#[test]
	fn rebind_requires_the_verified_receipt_and_keeps_the_pledged_exit() {
		let wallet = wallet_for_tests("http://127.0.0.1:1/");
		let (e, mut receipt) = pledged_epoch();
		let tx = funding(&e);
		let old = record(e, tx.txid());
		wallet.open_perp_vault(&tx, old.clone()).unwrap();
		let mut p = plan();
		p.next.pledge_token_asset = e.pledge_token_asset;
		p.next.epoch_data_hash = e.epoch_data_hash;
		assert!(old.splice(BlockHash::all_zeros(), &p).is_err());
		let outpoint = OutPoint::new(Txid::from_byte_array([17; 32]), 2);
		receipt.credit_expired = true;
		p.pledge = PledgeChange::Rebind { receipt, outpoint };
		let (mut signed, next) = propose(&wallet, &p);
		signed.tx.input[2].witness.script_witness = vec![vec![1]];
		assert!(wallet.record_perp_splice_tx(&ID, &signed, |_, _| false).is_err());
		let authenticated = signed.prevouts[2].clone();
		wallet
			.record_perp_splice_tx(&ID, &signed, |spend, i| {
				i == 2 && spend.tx.input[i].previous_output == outpoint && spend.prevouts[i] == authenticated
			})
			.unwrap();
		assert_eq!(wallet.perp_vault(&ID).unwrap(), old);
		assert_eq!(wallet.pending_perp_vault(&ID).unwrap(), Some(next));

		let mut conflict = funding(&e);
		conflict.input[0].previous_output = outpoint;
		let confirmed = |_: &Txid| Ok(Finality::Final { height: 100, depth: 6 });
		assert!(wallet.abandon_perp_splice_with(&ID, &conflict, confirmed).unwrap());
		assert!(wallet.pending_perp_vault(&ID).unwrap().is_none());
		assert_eq!(wallet.perp_vault(&ID).unwrap(), old);
	}

	#[test]
	fn round_trip_and_revalidate_even_with_recomputed_checksum() {
		let wallet = open();
		let (signed, _) = propose(&wallet, &plan());
		wallet.record_perp_splice_tx(&ID, &signed, |_, _| false).unwrap();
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
		vault.current.terms[50] ^= 1;
		assert!(decode(&vault.encode().unwrap()).is_err());
		let mut vault = decode(&raw).unwrap();
		let Signed(signed) = vault.pending.as_mut().unwrap().signed.as_mut().unwrap();
		signed.tx.input[1].witness.script_witness[0][0] ^= 1;
		assert!(decode(&vault.encode().unwrap()).is_err());
		let mut vault = decode(&raw).unwrap();
		vault.pending.as_mut().unwrap().fee += 1;
		assert!(decode(&vault.encode().unwrap()).is_err());
	}
}
