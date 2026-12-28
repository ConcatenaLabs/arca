//! The operator's on-chain wallet, on the Sequentia Wallet Kit.
//!
//! The wallet's keys come from a BIP39 mnemonic through the kit's software
//! signer (`lwk_signer::SwSigner`), at `m/84'/1'/0'/<chain>/<index>`: chain 0
//! for the scripts it hands out to be paid, chain 1 for change. Each is a
//! P2WPKH script, unblinded. The kit signs every input of the transactions
//! the wallet builds, through its PSET signer.
//!
//! The wallet finds its coins as the finality service connects blocks: every
//! explicit output paying one of its scripts, per asset, and none that hides
//! its asset or value (those are recorded as refused: the server is
//! transparent at its boundary). A coin whose block is disconnected is not in
//! the chain again until its transaction is; the wallet spends a coin only once
//! the finality service says its transaction is final, unless told otherwise,
//! with one exception: a fee coin for the watcher may be the change of one of
//! the watcher's own transactions the nursery still holds as pending
//! ([`Wallet::with_fee_coin`]), which the wallet records when the watcher
//! publishes it and forgets if it can never confirm.
//!
//! Every transaction the wallet builds is built by hand and names its fee
//! asset. There is no default and no fallback: an asset the node does not
//! accept for fees now is refused, and so is one the wallet holds too little
//! of. The fee is in the fee asset's own atoms, priced from the node's relay
//! floor and its exchange rate for that asset, at the moment of building. No
//! asset is assumed, the policy asset included: a wallet that holds none of
//! it builds every transaction in whatever accepted asset it holds.
//!
//! A round-shaped transaction carries the round's connector output
//! ([`arca_covenant::ConnectorPolicy`]) right after the outputs it pays. A
//! round transaction ([`Wallet::build_round`]) also issues each batch's sweep
//! token, one explicit atom with no reissuance token, from one of the
//! wallet's own coins per batch.
//!
//! The watcher builds transactions the wallet did not build (a forfeit, a
//! claim, a release, a sweep), and a coin of the wallet may pay their fee
//! ([`Wallet::with_fee_coin`]) or hold a round's connector asset. The wallet
//! signs its own input of such a transaction itself
//! ([`Wallet::sign_input`]), with the key the kit derives, over the
//! transaction's segwit v0 signature hash as rust-elements computes it from the
//! transaction itself: the kit's PSET signer re-encodes an input's issuance
//! (its index and denomination) before it signs, which would sign another
//! transaction than one that issues a connector asset.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use elements::bitcoin::bip32::{DerivationPath, Fingerprint};
use elements::hashes::Hash;
use elements::pset::PartiallySignedTransaction;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::secp256k1_zkp::ZERO_TWEAK;
use elements::{confidential, AssetId, AssetIssuance, ContractHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash};
use lwk_common::Signer as _;
use lwk_signer::SwSigner;
use tokio::sync::Mutex;

use arca_covenant::spend::FeeSource;
use arca_covenant::{ConnectorPolicy, ExplicitOutput};
use sequentia_ext::{explicit_txout, fee_txout, AssetAmount};

use crate::chain::{ChainError, Finality, FinalityService};
use crate::store::{BalanceCoin, Store, StoreError, WalletCoin};

trait CoinMeta {
	fn txid(&self) -> [u8; 32];
	fn asset(&self) -> [u8; 32];
	fn script_pubkey(&self) -> &[u8];
	fn in_chain(&self) -> bool;
	fn unspent(&self) -> bool;
}

impl CoinMeta for WalletCoin {
	fn txid(&self) -> [u8; 32] { self.txid }
	fn asset(&self) -> [u8; 32] { self.asset }
	fn script_pubkey(&self) -> &[u8] { &self.script_pubkey }
	fn in_chain(&self) -> bool { self.in_chain }
	fn unspent(&self) -> bool { self.spent_by.is_none() }
}

impl CoinMeta for BalanceCoin {
	fn txid(&self) -> [u8; 32] { self.txid }
	fn asset(&self) -> [u8; 32] { self.asset }
	fn script_pubkey(&self) -> &[u8] { &self.script_pubkey }
	fn in_chain(&self) -> bool { true }
	fn unspent(&self) -> bool { true }
}

/// The wallet's derivation chains.
pub const RECEIVE: u8 = 0;
pub const CHANGE: u8 = 1;

#[derive(Debug, thiserror::Error)]
pub enum WalletError {
	#[error(transparent)]
	Store(#[from] StoreError),
	#[error(transparent)]
	Chain(#[from] ChainError),
	#[error("the wallet's keys: {0}")]
	Keys(String),
	#[error("asset {0} is not accepted for fees by the node now; the wallet pays fees in no other asset than the one named")]
	FeeAssetNotAccepted(AssetId),
	#[error("the wallet holds {have} of asset {asset} that it can spend, and needs {need}")]
	Insufficient { asset: AssetId, need: u64, have: u64 },
	#[error("a transaction pays nothing")]
	Empty,
	#[error("an output of {0} atoms: every output carries value")]
	ZeroOutput(AssetId),
	#[error("the kit's signer signed {signed} of {inputs} inputs")]
	Signing { signed: u32, inputs: usize },
	#[error("another transaction took a coin this one chose; build it again")]
	Raced,
	#[error("the finality service: {0}")]
	Finality(String),
	#[error("a round of {need} batches needs {need} spendable coins to issue their tokens; the wallet has {have}")]
	TooFewCoins { need: usize, have: usize },
	#[error("the round's outputs: {0}")]
	Round(String),
	#[error("the transaction a fee coin pays for: {0}")]
	Build(String),
	#[error("no asset of {0} is both accepted for fees by the node now and held by the wallet in a coin that covers the fee")]
	NoFeeCoin(String),
	#[error("input {0} does not spend the coin it is signed for")]
	WrongInput(usize),
}

/// An input of a round that is not the wallet's: an on-chain order the round
/// fills, spent by its own script, which needs no signature, or the mint
/// limiter's coin that reissues an issuer-operated asset. Such inputs come
/// first, at `0..n-1`, so the order at input `k` reads its credit at `2k` and
/// its remainder at `2k+1`, and the limiter's coin is input 0.
#[derive(Debug, Clone)]
pub struct Foreign {
	pub outpoint: OutPoint,
	/// What it spends: an explicit output.
	pub txout: TxOut,
	/// Its witness, whole; or, for a witness made once the transaction is
	/// (the limiter's signature covers it all), a stand-in of its size,
	/// which the fee is sized for and the caller replaces.
	pub witness: Vec<Vec<u8>>,
	/// Its sequence: final, or the age a mint declares.
	pub sequence: Sequence,
	/// The issuance it carries: the reissuance of a mint. Its amount pays
	/// the round's outputs of its asset.
	pub issuance: Option<AssetIssuance>,
}

impl Foreign {
	/// An input spent by its own script, final, with no issuance.
	pub fn spent_by_script(outpoint: OutPoint, txout: TxOut, witness: Vec<Vec<u8>>) -> Foreign {
		Foreign { outpoint, txout, witness, sequence: Sequence::MAX, issuance: None }
	}

	/// The explicit amount it issues of an asset, and the asset.
	fn issued(&self) -> Option<(AssetId, u64)> {
		let i = self.issuance?;
		let amount = i.amount.explicit()?;
		let txin = TxIn { previous_output: self.outpoint, asset_issuance: i, ..Default::default() };
		Some((txin.issuance_ids().0, amount))
	}
}

/// How spendable a coin must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendFrom {
	/// Its transaction is final: certified, and the anchor buried.
	Final,
	/// Its transaction is in a block of the active chain.
	Confirmed,
}

/// The most of the watcher's transactions waiting for a block that a fee
/// coin of its own change may rest on: below the node's limit of 25
/// unconfirmed ancestors.
pub const MAX_PENDING_CHAIN: u32 = 20;

/// How many coins the wallet keeps each asset's pool in, unless configured
/// otherwise ([`WalletConfig::pool_coins`]).
pub const POOL_COINS: u32 = 64;

#[derive(Debug, Clone)]
pub struct WalletConfig {
	/// The BIP39 mnemonic the wallet's keys come from.
	pub mnemonic: String,
	/// The multiple of the node's relay floor the wallet pays.
	pub fee_multiple: u64,
	pub spend_from: SpendFrom,
	/// How many coins the wallet keeps each asset's pool in. A transaction
	/// spends whole coins and its change is spendable again only once that
	/// transaction is final, so a pool held in one coin is taken whole by a
	/// round and holds back every other round of its asset meanwhile. Change
	/// worth two shares of the pool (its value over this) or more is
	/// therefore paid as shares, each its own coin, at most this many; and
	/// every transaction takes the fewest and smallest coins that pay it
	/// ([`select`]). 0 or 1 keeps change whole.
	pub pool_coins: u32,
}

/// What to build.
#[derive(Debug, Clone)]
pub struct BuildRequest {
	/// The outputs to pay, at indices `0..n`.
	pub outputs: Vec<ExplicitOutput>,
	/// For a round-shaped transaction: the connector output, holding this
	/// amount, at index `n`.
	pub connector: Option<AssetAmount>,
	/// The asset the fee is paid in. Named every time.
	pub fee_asset: AssetId,
}

/// A transaction the wallet built and signed, not yet broadcast.
#[derive(Debug, Clone)]
pub struct Built {
	pub tx: Transaction,
	pub fee: AssetAmount,
	/// The connector output's index, in a round-shaped transaction.
	pub connector_vout: Option<u32>,
	/// The coins it spends.
	pub spent: Vec<OutPoint>,
	/// The output each of its inputs spends, in input order.
	pub prevouts: Vec<TxOut>,
}

/// See the [module documentation](self).
pub struct Wallet {
	store: Store,
	finality: Arc<FinalityService>,
	signer: SwSigner,
	fingerprint: Fingerprint,
	/// The operator key `S`, which the connector output names.
	operator: XOnlyPublicKey,
	config: WalletConfig,
	/// One build at a time, so two never choose the same coin.
	building: Mutex<()>,
}

/// The sweep token a wallet coin issues in a round: the asset its outpoint
/// issues with a zero contract hash.
pub fn token_of(c: &WalletCoin) -> AssetId {
	AssetId::new_issuance(OutPoint::new(Txid::from_byte_array(c.txid), c.vout), ContractHash::from_byte_array([0; 32]))
}

/// The denomination a sweep token is issued with. It is not part of what a
/// wallet checks of the token, and the kit's PSET signs every issuance as 8.
pub const TOKEN_DENOMINATION: u8 = 8;

/// The size, in bytes, of a P2WPKH witness with a low-R signature: what the
/// fee is sized for before the transaction is signed.
const DUMMY_SIG: usize = 72;

impl Wallet {
	pub fn new(store: Store, finality: Arc<FinalityService>, operator: XOnlyPublicKey, config: WalletConfig)
		-> Result<Wallet, WalletError>
	{
		let signer = SwSigner::new(&config.mnemonic, false).map_err(|e| WalletError::Keys(e.to_string()))?;
		let fingerprint = signer.fingerprint();
		Ok(Wallet { store, finality, signer, fingerprint, operator, config, building: Mutex::new(()) })
	}

	fn path(chain: u8, index: u32) -> DerivationPath {
		DerivationPath::from_str(&format!("m/84h/1h/0h/{}/{}", chain, index)).expect("a valid path")
	}

	/// The public key of `signer` at `chain`/`index`.
	fn key_of(signer: &SwSigner, chain: u8, index: u32) -> Result<elements::bitcoin::PublicKey, WalletError> {
		let xprv = signer.derive_xprv(&Self::path(chain, index)).map_err(|e| WalletError::Keys(e.to_string()))?;
		let secp = elements::bitcoin::secp256k1::Secp256k1::new();
		Ok(elements::bitcoin::PublicKey::new(xprv.private_key.public_key(&secp)))
	}

	/// The public key at `chain`/`index`.
	fn public_key(&self, chain: u8, index: u32) -> Result<elements::bitcoin::PublicKey, WalletError> {
		Self::key_of(&self.signer, chain, index)
	}

	/// A new receive script of the wallet whose mnemonic is `mnemonic`,
	/// recorded in `store` as [`Wallet::receive_script`] records one, with
	/// its index: what an operator pays to fund the wallet. It needs only the
	/// database, so it may be taken while the server runs or before it
	/// starts; a script handed out by both at once is the same script, and
	/// either way every output paying it in a block the finality service
	/// connects after it was recorded is a coin of the wallet's.
	pub async fn hand_out_receive_script(store: &Store, mnemonic: &str) -> Result<(u32, Script), WalletError> {
		let signer = SwSigner::new(mnemonic, false).map_err(|e| WalletError::Keys(e.to_string()))?;
		let index = store.next_wallet_index(RECEIVE).await?;
		let script = Self::script(&Self::key_of(&signer, RECEIVE, index)?);
		store.add_wallet_key(RECEIVE, index, script.as_bytes()).await?;
		Ok((index, script))
	}

	fn script(pk: &elements::bitcoin::PublicKey) -> Script {
		Script::new_v0_wpkh(&WPubkeyHash::hash(&pk.to_bytes()))
	}

	/// A new script of the wallet's on `chain`, recorded so the scan finds
	/// what pays it.
	async fn new_script(&self, chain: u8) -> Result<Script, WalletError> {
		let index = self.store.next_wallet_index(chain).await?;
		let script = Self::script(&self.public_key(chain, index)?);
		self.store.add_wallet_key(chain, index, script.as_bytes()).await?;
		Ok(script)
	}

	/// A script to pay the wallet: an explicit output to it becomes a coin.
	pub async fn receive_script(&self) -> Result<Script, WalletError> {
		self.new_script(RECEIVE).await
	}

	/// A fresh change script of the wallet's, for an output a transaction
	/// pays back to the operator.
	pub async fn change_script(&self) -> Result<Script, WalletError> {
		self.new_script(CHANGE).await
	}

	/// Whether a coin is spendable under the configuration (including that any
	/// supervised asset is neither paused nor frozen at this coin's script,
	/// nor held by a lifting supervision hold).
	async fn spendable(&self, c: &WalletCoin) -> Result<bool, WalletError> {
		Ok(!self.spendable_of(vec![c.clone()]).await?.is_empty())
	}

	/// Whether `asset` is currently paused on the node or held by an unfinalized
	/// pause hold in the store.
	pub async fn asset_paused(&self, asset: AssetId) -> Result<bool, WalletError> {
		let supervised = self.finality.call(|c| c.supervised_assets()).await?;
		if supervised.iter().any(|s| s.asset == asset && s.paused) {
			return Ok(true);
		}
		if supervised.iter().any(|s| s.asset == asset) {
			let a = asset.into_inner().to_byte_array();
			if self.store.supervision_hold(&a, &crate::supervision::PAUSE).await?.is_some() {
				return Ok(true);
			}
		}
		Ok(false)
	}

	/// Filters `candidates` against both live node freeze/pause state and
	/// persisted finality-gated `supervision_hold` entries (`PAUSE` and target).
	async fn filter_supervised_coins(&self, candidates: Vec<WalletCoin>) -> Result<Vec<WalletCoin>, WalletError> {
		self.filter_supervised_any(candidates).await
	}

	async fn filter_supervised_any<C: CoinMeta>(&self, candidates: Vec<C>) -> Result<Vec<C>, WalletError> {
		if candidates.is_empty() {
			return Ok(candidates);
		}
		let supervised = self.finality.call(|c| c.supervised_assets()).await?;
		if supervised.is_empty() {
			return Ok(candidates);
		}
		let sup_map: BTreeMap<AssetId, bool> = supervised.into_iter().map(|s| (s.asset, s.paused)).collect();
		let mut pause_held: BTreeMap<AssetId, bool> = BTreeMap::new();
		let mut script_ok: BTreeMap<(AssetId, Vec<u8>), bool> = BTreeMap::new();
		let mut out = Vec::with_capacity(candidates.len());
		for c in candidates {
			let raw_asset = c.asset();
			let asset = AssetId::from_byte_array(raw_asset);
			let Some(&paused_now) = sup_map.get(&asset) else {
				out.push(c);
				continue;
			};
			if paused_now {
				continue;
			}
			let held_pause = match pause_held.get(&asset).copied() {
				Some(h) => h,
				None => {
					let h = self.store.supervision_hold(&raw_asset, &crate::supervision::PAUSE).await?.is_some();
					pause_held.insert(asset, h);
					h
				},
			};
			if held_pause {
				continue;
			}
			let key = (asset, c.script_pubkey().to_vec());
			let ok = match script_ok.get(&key).copied() {
				Some(v) => v,
				None => {
					let spk = Script::from(c.script_pubkey().to_vec());
					let st = self.finality.call(move |cl| cl.freeze_status(&asset, &spk)).await?;
					let target_held = match st.target {
						Some(t) => self.store.supervision_hold(&raw_asset, &t).await?.is_some(),
						None => false,
					};
					let v = !st.frozen && !st.paused && !target_held;
					script_ok.insert(key, v);
					v
				},
			};
			if ok {
				out.push(c);
			}
		}
		Ok(out)
	}

	/// The coins of `coins` spendable under the configuration, in their
	/// order, by one reading of finality for all of them
	/// ([`FinalityService::statuses_with_steady_floor`]), excluding any coin of a paused
	/// supervised asset or frozen single-owner wallet script: [`Self::spendable`]
	/// costs three queries a coin, and the wallet holds thousands.
	async fn spendable_of(&self, coins: Vec<WalletCoin>) -> Result<Vec<WalletCoin>, WalletError> {
		self.spendable_of_any(coins).await
	}

	async fn spendable_of_any<C: CoinMeta>(&self, coins: Vec<C>) -> Result<Vec<C>, WalletError> {
		let mut txids: Vec<Txid> = coins.iter()
			.filter(|c| c.in_chain() && c.unspent())
			.map(|c| Txid::from_byte_array(c.txid()))
			.collect();
		txids.sort();
		txids.dedup();
		if txids.is_empty() {
			return Ok(vec![]);
		}
		let statuses = self.finality.statuses_with_steady_floor(&txids).await.map_err(|e| WalletError::Finality(e.to_string()))?;
		let candidates: Vec<C> = coins.into_iter().filter(|c| {
			c.in_chain() && c.unspent() && statuses.get(&Txid::from_byte_array(c.txid())).is_some_and(|s| {
				match self.config.spend_from {
					SpendFrom::Final => s.is_final(),
					SpendFrom::Confirmed => s.in_chain(),
				}
			})
		}).collect();
		self.filter_supervised_any(candidates).await
	}

	/// Whether the coin `c` is spendable now under the configuration.
	pub async fn spendable_now(&self, c: &WalletCoin) -> Result<bool, WalletError> {
		self.spendable(c).await
	}

	/// Fast steady-horizon balance/count computation for unsupervised assets
	/// under [`SpendFrom::Final`]. Avoids loading tens of thousands of buried
	/// coins and probing `tx_block` for every historical transaction.
	///
	/// Returns `Ok(Some(totals_by_asset))` when every requested asset (or the
	/// entire wallet when `assets` is `None`) is unsupervised and the live
	/// steady horizon stays valid through the entire read. Returns `Ok(None)`
	/// whenever any requested asset is supervised, the steady horizon is
	/// unavailable, or the horizon is invalidated concurrently; callers then
	/// fall back to the single-snapshot slow path.
	async fn spendable_totals_via_steady_horizon(
		&self,
		assets: Option<&[[u8; 32]]>,
	) -> Result<Option<BTreeMap<AssetId, (u64, usize)>>, WalletError> {
		if self.config.spend_from != SpendFrom::Final {
			return Ok(None);
		}
		let Some(horizon) = self.finality.verified_steady_final_horizon().await
			.map_err(|e| WalletError::Finality(e.to_string()))?
		else {
			return Ok(None);
		};
		let Some(snap) = self.store.wallet_steady_snapshot(
			horizon.ref_height,
			&horizon.ref_hash,
			horizon.max_anchor_height,
			assets,
			false,
		).await? else {
			return Ok(None);
		};
		if !self.finality.steady_horizon_still_valid(&horizon) {
			return Ok(None);
		}
		let supervised = self.finality.call(|c| c.supervised_assets()).await?;
		let has_supervised = match assets {
			Some(list) => {
				let sup_set: std::collections::HashSet<[u8; 32]> = supervised.iter()
					.map(|s| s.asset.into_inner().to_byte_array())
					.collect();
				list.iter().any(|a| sup_set.contains(a))
			},
			None => !supervised.is_empty(),
		};
		if has_supervised {
			return Ok(None);
		}

		let mut totals = snap.totals;
		let mut fast_unfinal = Vec::with_capacity(snap.unfinal_coins.len());
		for c in snap.unfinal_coins {
			let Some((sum, cnt)) = totals.get_mut(&c.asset) else {
				return Ok(None);
			};
			let (Some(ns), Some(nc)) = (sum.checked_sub(c.value as u128), cnt.checked_sub(1)) else {
				return Ok(None);
			};
			*sum = ns;
			*cnt = nc;
			fast_unfinal.push(c);
		}
		if !fast_unfinal.is_empty() {
			for c in self.spendable_of_any(fast_unfinal).await? {
				let entry = totals.entry(c.asset).or_insert((0, 0));
				entry.0 = entry.0.saturating_add(c.value as u128);
				entry.1 = entry.1.saturating_add(1);
			}
		}
		if !self.finality.steady_horizon_still_valid(&horizon) {
			return Ok(None);
		}
		let mut out = BTreeMap::new();
		for (raw_asset, (sum, cnt)) in totals {
			if cnt > 0 {
				out.insert(AssetId::from_byte_array(raw_asset), (sum.min(u64::MAX as u128) as u64, cnt));
			}
		}
		Ok(Some(out))
	}

	/// How many of the wallet's coins of `asset` it can spend now.
	pub async fn spendable_count(&self, asset: AssetId) -> Result<usize, WalletError> {
		let raw = asset.into_inner().to_byte_array();
		if let Some(totals) = self.spendable_totals_via_steady_horizon(Some(&[raw])).await? {
			return Ok(totals.get(&asset).map_or(0, |&(_, cnt)| cnt));
		}
		Ok(self.spendable_of_any(self.store.wallet_balance_coins(Some(&[raw])).await?).await?.len())
	}

	/// What the wallet can spend now, per asset.
	pub async fn balance(&self) -> Result<BTreeMap<AssetId, u64>, WalletError> {
		if let Some(totals) = self.spendable_totals_via_steady_horizon(None).await? {
			return Ok(totals.into_iter().map(|(a, (v, _))| (a, v)).collect());
		}
		let mut b = BTreeMap::new();
		for c in self.spendable_of_any(self.store.wallet_balance_coins(None).await?).await? {
			let e = b.entry(AssetId::from_byte_array(c.asset)).or_insert(0u64);
			*e = e.saturating_add(c.value);
		}
		Ok(b)
	}

	/// What the wallet can spend now for `assets` alone, skipping unrelated
	/// assets (such as single-atom sweep tokens) and avoiding `wallet_key` joins.
	pub async fn balance_of(&self, assets: &[AssetId]) -> Result<BTreeMap<AssetId, u64>, WalletError> {
		if assets.is_empty() {
			return Ok(BTreeMap::new());
		}
		let mut raw: Vec<[u8; 32]> = assets.iter().map(|a| a.into_inner().to_byte_array()).collect();
		raw.sort_unstable();
		raw.dedup();
		if let Some(totals) = self.spendable_totals_via_steady_horizon(Some(&raw)).await? {
			return Ok(totals.into_iter().map(|(a, (v, _))| (a, v)).collect());
		}
		let mut b = BTreeMap::new();
		for c in self.spendable_of_any(self.store.wallet_balance_coins(Some(&raw)).await?).await? {
			let e = b.entry(AssetId::from_byte_array(c.asset)).or_insert(0u64);
			*e = e.saturating_add(c.value);
		}
		Ok(b)
	}

	/// Fast single-snapshot coverage check: returns `Ok(true)` if, within one
	/// SQL snapshot and one finality batch, the largest 16 unspent in-chain
	/// coins of every asset in `needs` are spendable and cover its required
	/// amount. Returns `Ok(false)` when a full [`Self::balance_of`] read is
	/// required to know exact balances.
	pub async fn spendable_covers_all(&self, needs: &BTreeMap<AssetId, u64>) -> Result<bool, WalletError> {
		let raw: Vec<[u8; 32]> = needs.iter()
			.filter(|(_, &v)| v > 0)
			.map(|(a, _)| a.into_inner().to_byte_array())
			.collect();
		if raw.is_empty() {
			return Ok(true);
		}
		let top = self.store.wallet_balance_coins_largest_many(&raw, 16).await?;
		let mut sums: BTreeMap<AssetId, u64> = BTreeMap::new();
		for c in self.spendable_of_any(top).await? {
			let e = sums.entry(AssetId::from_byte_array(c.asset)).or_insert(0u64);
			*e = e.saturating_add(c.value);
		}
		Ok(needs.iter().all(|(a, &want)| want == 0 || sums.get(a).copied().unwrap_or(0) >= want))
	}

	/// The operator's coins, per asset: every unspent coin whose transaction
	/// is in a block of the active chain, final or not. A round's change is
	/// the operator's from the block it is in, though the wallet spends it
	/// only once it is final ([`Wallet::balance`]); the pool a cap is a share
	/// of (D64) counts it from then.
	pub async fn holdings(&self) -> Result<BTreeMap<AssetId, u64>, WalletError> {
		let mut b = BTreeMap::new();
		for (asset, total) in self.store.wallet_holdings().await? {
			b.insert(AssetId::from_byte_array(asset), total);
		}
		Ok(b)
	}

	/// The operator's unspent in-chain coins of one `asset`, final or not.
	pub async fn holdings_of(&self, asset: AssetId) -> Result<u64, WalletError> {
		Ok(self.store.wallet_holdings_of(&asset.into_inner().to_byte_array()).await?)
	}

	/// The fee for `vsize` vbytes in `asset`'s own atoms, from the node's relay
	/// floor and its rate for `asset` now; the asset must be accepted.
	async fn fee_for(&self, asset: AssetId, vsize: u64) -> Result<u64, WalletError> {
		let rates = self.finality.call(|c| c.fee_rates()).await?;
		let rate = match rates.get(&asset) {
			Some(r) if *r > 0 => *r as u128,
			_ => return Err(WalletError::FeeAssetNotAccepted(asset)),
		};
		let floor = self.finality.call(|c| c.relay_floor_per_kvb()).await? as u128;
		// The node values a fee of `a` atoms at a × rate / 10^8 reference
		// units and wants floor × vsize / 1000 of them.
		let value = (floor * vsize as u128).div_ceil(1000);
		let atoms = (value * 100_000_000).div_ceil(rate) * self.config.fee_multiple.max(1) as u128;
		Ok(atoms.max(1) as u64)
	}

	/// Builds and signs the transaction `req` asks for: see the [module
	/// documentation](self). The coins it spends are marked spent by it before
	/// it is returned; a transaction that is never broadcast must have them
	/// released ([`Wallet::release`]).
	pub async fn build(&self, req: &BuildRequest) -> Result<Built, WalletError> {
		if req.outputs.is_empty() && req.connector.is_none() {
			return Err(WalletError::Empty);
		}
		// Refuse an asset the node does not accept before anything else.
		self.fee_for(req.fee_asset, 1).await?;
		let _one = self.building.lock().await;
		self.build_locked(&req.outputs, req.connector, req.fee_asset, &[], &[], &[], 1).await
	}

	/// Builds and signs a transaction that spends `coin` back to the wallet,
	/// its fee in `fee_asset` (from `coin` itself when it is of that asset
	/// and holds enough, else from the wallet's coins of it), the rest to
	/// fresh change scripts. Once it is final, a transaction of the wallet's
	/// that spends `coin` too and was never broadcast (a round dropped
	/// unbroadcast) can never confirm. Refused (`Raced`) when `coin` is spent
	/// or not spendable now.
	pub async fn spend_back(&self, coin: &WalletCoin, fee_asset: AssetId) -> Result<Built, WalletError> {
		self.spend_back_split(coin, fee_asset, 1).await
	}

	/// Like [`Self::spend_back`], splitting the change into at least
	/// `min_pieces` coins (as long as each piece is at least [`MIN_SHARE`]) so
	/// parallel re-runs of a dropped held round each have a tie coin of their own.
	pub async fn spend_back_split(&self, coin: &WalletCoin, fee_asset: AssetId, min_pieces: u32) -> Result<Built, WalletError> {
		self.fee_for(fee_asset, 1).await?;
		let _one = self.building.lock().await;
		if !self.store.wallet_coin_at(&coin.txid, coin.vout).await?.is_some_and(|w| w.spent_by.is_none()) || !self.spendable(coin).await? {
			return Err(WalletError::Raced);
		}
		self.build_locked(&[], None, fee_asset, &[], &[], std::slice::from_ref(coin), min_pieces.max(1)).await
	}

	/// How many of the wallet's coins can issue a round's sweep token now:
	/// spendable, no connector asset's atom, none of `exclude` (an asset the
	/// round mints), and none whose token names a batch already. A round of
	/// `n` batches needs `n` of them.
	pub async fn issuing_coins(&self, exclude: Option<AssetId>) -> Result<usize, WalletError> {
		let connectors = self.store.connector_assets().await?;
		let candidates: Vec<WalletCoin> = self.store.wallet_coins(None).await?.into_iter()
			.filter(|c| !connectors.contains(&c.asset) && !exclude.is_some_and(|x| x.into_inner().to_byte_array() == c.asset)).collect();
		let coins = self.spendable_of(candidates).await?;
		let named = self.store.tokens_naming_batches(&coins.iter().map(|c| token_of(c).into_inner().to_byte_array()).collect::<Vec<_>>())
			.await?;
		Ok(coins.iter().filter(|c| !named.contains(&token_of(c).into_inner().to_byte_array())).count())
	}

	/// Like [`Self::issuing_coins`], stopping once at least `cap` eligible
	/// issuing coins are confirmed so callers that only need a small ceiling do
	/// not scan the entire wallet.
	pub async fn issuing_coins_up_to(&self, exclude: Option<AssetId>, cap: usize) -> Result<usize, WalletError> {
		if cap == 0 {
			return Ok(0);
		}
		let connectors = self.store.connector_assets().await?;
		let mut excluded: Vec<[u8; 32]> = connectors.into_iter().collect();
		if let Some(x) = exclude {
			excluded.push(x.into_inner().to_byte_array());
		}
		let limit = cap.saturating_mul(4).max(64).min(i64::MAX as usize) as i64;
		let raw = self.store.wallet_unspent_candidates_limit(&excluded, limit).await?;
		let raw_len = raw.len();
		let coins = self.spendable_of(raw).await?;
		let tokens: Vec<[u8; 32]> = coins.iter().map(|c| token_of(c).into_inner().to_byte_array()).collect();
		let named = if tokens.is_empty() {
			std::collections::HashSet::new()
		} else {
			self.store.tokens_naming_batches(&tokens).await?
		};
		let count = coins.iter().filter(|c| !named.contains(&token_of(c).into_inner().to_byte_array())).count();
		if count >= cap || raw_len < limit as usize {
			return Ok(count.min(cap));
		}
		Ok(self.issuing_coins(exclude).await?.min(cap))
	}

	/// Builds and signs a round transaction that creates `batches` batches.
	/// The wallet chooses one of its spendable coins per batch, each of which
	/// issues one explicit atom of a new asset, with a zero contract hash and
	/// no reissuance token: that batch's sweep token, whose id follows from the
	/// coin's outpoint. `make` is given the tokens, in that order, and returns
	/// the outputs to pay (each token exactly once, as one atom) and whatever
	/// else it made of them; the connector output follows those outputs, then
	/// change per asset, then the one fee output, in `fee_asset`. The issuing
	/// coins are the first inputs, in the order of the tokens, and every coin
	/// of `ties` follows them, whatever the round needs: a coin that keeps the
	/// round apart from a lost round whose participations it runs again. The
	/// lock time is 0 and every input final, so the transaction can always
	/// return to the mempool unchanged after a rollback.
	pub async fn build_round<R, F>(&self, batches: usize, fee_asset: AssetId, connector: AssetAmount, ties: &[WalletCoin],
		foreign: &[Foreign], exclude: Option<AssetId>, make: F) -> Result<(Built, R), WalletError>
	where
		F: FnOnce(&[AssetId]) -> Result<(Vec<ExplicitOutput>, R), String>,
	{
		self.fee_for(fee_asset, 1).await?;
		let _one = self.building.lock().await;
		for c in ties {
			if !self.store.wallet_coin_at(&c.txid, c.vout).await?.is_some_and(|w| w.spent_by.is_none()) || !self.spendable(c).await? {
				return Err(WalletError::Raced);
			}
		}
		let issuers: Vec<WalletCoin> = if batches == 0 {
			vec![]
		} else {
			let tied = |c: &WalletCoin| ties.iter().any(|t| (t.txid, t.vout) == (c.txid, c.vout));
			// A connector asset's atom is the watcher's, for its claims and
			// reclaims: it never issues a token.
			let connectors = self.store.connector_assets().await?;
			// An asset the round mints is never paid from the wallet's coins: an
			// issuer-operated asset's operator keeps none of it.
			let excluded = |c: &WalletCoin| exclude.is_some_and(|x| x.into_inner().to_byte_array() == c.asset);
			let fee = fee_asset.into_inner().to_byte_array();

			// Fast path: pick the smallest `batches` spendable, unnamed coins of
			// `fee_asset` directly via the `(asset, value, txid, vout)` index.
			// Because Postgres `BYTEA` order matches `[u8; 32]::cmp`, any prefix
			// yielding at least `batches` eligible `fee_asset` coins selects the
			// exact same coins as sorting the entire wallet.
			let mut fast_issuers = None;
			if !connectors.contains(&fee) && !exclude.is_some_and(|x| x == fee_asset) {
				let limit = batches.saturating_mul(8).saturating_add(ties.len()).max(64).min(i64::MAX as usize) as i64;
				let candidates: Vec<WalletCoin> = self.store.wallet_coins_at_least(&fee, 0, limit).await?
					.into_iter().filter(|c| !tied(c)).collect();
				let mut coins = self.spendable_of(candidates).await?;
				if coins.len() >= batches {
					let tokens: Vec<[u8; 32]> = coins.iter().map(|c| token_of(c).into_inner().to_byte_array()).collect();
					let named = self.store.tokens_naming_batches(&tokens).await?;
					coins.retain(|c| !named.contains(&token_of(c).into_inner().to_byte_array()));
					if coins.len() >= batches {
						coins.sort_by(|a, b| a.value.cmp(&b.value).then(a.txid.cmp(&b.txid)).then(a.vout.cmp(&b.vout)));
						fast_issuers = Some(coins.into_iter().take(batches).collect());
					}
				}
			}

			match fast_issuers {
				Some(picked) => picked,
				None => {
					let candidates: Vec<WalletCoin> = self.store.wallet_coins(None).await?.into_iter()
						.filter(|c| !connectors.contains(&c.asset) && !tied(c) && !excluded(c)).collect();
					let mut coins = self.spendable_of(candidates).await?;
					if coins.len() < batches {
						return Err(WalletError::TooFewCoins { need: batches, have: coins.len() });
					}
					// A coin whose token already names a batch (the issuing coin of a
					// round retired or lost, freed again) never issues again: its token
					// would be that batch's. It can still pay the round as an ordinary
					// input.
					let named = self.store.tokens_naming_batches(&coins.iter().map(|c| token_of(c).into_inner().to_byte_array()).collect::<Vec<_>>())
						.await?;
					coins.retain(|c| !named.contains(&token_of(c).into_inner().to_byte_array()));
					if coins.len() < batches {
						return Err(WalletError::TooFewCoins { need: batches, have: coins.len() });
					}
					// The fee asset's coins first, the smallest first: an issuing coin's
					// value goes on to pay the round like any other, and a large coin
					// taken only to issue a token would leave the pool's bulk in the
					// round's change, which no other round spends until it is final.
					coins.sort_by(|a, b| (b.asset == fee).cmp(&(a.asset == fee)).then(a.value.cmp(&b.value)).then(a.txid.cmp(&b.txid)).then(a.vout.cmp(&b.vout)));
					coins.into_iter().take(batches).collect()
				},
			}
		};
		let tokens: Vec<AssetId> = issuers.iter().map(token_of).collect();
		let (outputs, made) = make(&tokens).map_err(WalletError::Round)?;
		for t in &tokens {
			let held: Vec<&ExplicitOutput> = outputs.iter().filter(|o| o.asset == *t).collect();
			if held.len() != 1 || held[0].value != 1 {
				return Err(WalletError::Round(format!("the token {} must be paid once, as one atom", t)));
			}
		}
		let built = self.build_locked(&outputs, Some(connector), fee_asset, foreign, &issuers, ties, 1).await?;
		Ok((built, made))
	}

	/// Builds and signs, the build lock held: `foreign` are the first inputs,
	/// each with its own witness, then `issuers`, each issuing one atom of its
	/// token ([`token_of`]), and `forced` follow them.
	#[allow(clippy::too_many_arguments)]
	async fn build_locked(&self, outputs_req: &[ExplicitOutput], connector: Option<AssetAmount>, fee_asset: AssetId,
		foreign: &[Foreign], issuers: &[WalletCoin], forced: &[WalletCoin], mut min_pieces: u32) -> Result<Built, WalletError>
	{
		for o in outputs_req {
			if o.value == 0 {
				return Err(WalletError::ZeroOutput(o.asset));
			}
		}
		let issued: Vec<AssetId> = issuers.iter().map(token_of).collect();
		let mut outputs: Vec<TxOut> = outputs_req.iter().map(|o| o.txout()).collect();
		let connector_vout = connector.map(|c| {
			outputs.push(ConnectorPolicy { operator: self.operator }.output(c.asset, c.amount).txout());
			(outputs.len() - 1) as u32
		});

		// What each asset must cover, the fee aside; the tokens the issuing
		// inputs create cover themselves, and the foreign inputs bring their
		// own value.
		let mut need: BTreeMap<AssetId, u64> = BTreeMap::new();
		for o in &outputs {
			let a = o.asset.explicit().expect("explicit");
			if !issued.contains(&a) {
				*need.entry(a).or_insert(0) += o.value.explicit().expect("explicit");
			}
		}
		for f in foreign {
			let (a, v) = (f.txout.asset.explicit().ok_or(WalletError::Round("a foreign input hides its asset".into()))?,
				f.txout.value.explicit().ok_or(WalletError::Round("a foreign input hides its value".into()))?);
			let n = need.entry(a).or_insert(0);
			*n = n.saturating_sub(v);
			if let Some((a, v)) = f.issued() {
				let n = need.entry(a).or_insert(0);
				*n = n.saturating_sub(v);
			}
		}
		need.entry(fee_asset).or_insert(0);

		// The spendable coins of every asset involved, the issuers and the
		// forced coins apart, loaded lazily if the single-coin fast path does
		// not satisfy `target`. `fast_picked` caches single-coin selections
		// across fee-sizing iterations so selection stays consistent and avoids
		// redundant queries when the target does not exceed the chosen coin.
		let taken: Vec<([u8; 32], u32)> = issuers.iter().chain(forced).map(|c| (c.txid, c.vout)).collect();
		let mut available: BTreeMap<AssetId, Vec<WalletCoin>> = BTreeMap::new();
		let mut fast_picked: BTreeMap<AssetId, WalletCoin> = BTreeMap::new();

		// The share of each asset's pool its change is paid in: the pool as
		// it stands before this transaction (every coin of the asset the
		// wallet has not spent, final or not, and those it spends now) over
		// the coins it is kept in.
		let mut shares: BTreeMap<AssetId, u64> = BTreeMap::new();
		if self.config.pool_coins > 1 {
			let mut assets: Vec<AssetId> = need.keys().copied().collect();
			assets.extend(issuers.iter().chain(forced).map(|c| AssetId::from_byte_array(c.asset)));
			for a in assets {
				if shares.contains_key(&a) {
					continue;
				}
				let unspent = self.store.wallet_unspent_sum(&a.into_inner().to_byte_array()).await?;
				shares.insert(a, unspent / self.config.pool_coins as u64);
			}
		}

		// Choose coins and size the fee until they agree. A fee is never
		// zero, so the fee asset always gives at least one coin.
		let mut fee = self.fee_for(fee_asset, 1).await?;
		let mut change_scripts: BTreeMap<(AssetId, u32), Script> = BTreeMap::new();
		let mut short: Option<WalletError> = None;
		loop {
			let mut chosen: Vec<WalletCoin> = issuers.iter().chain(forced).cloned().collect();
			for (a, amount) in &need {
				let sum: u64 = issuers.iter().chain(forced).filter(|c| AssetId::from_byte_array(c.asset) == *a)
					.fold(0u64, |acc, c| acc.saturating_add(c.value));
				let Some(want) = amount.checked_add(if *a == fee_asset { fee } else { 0 }) else {
					short = Some(WalletError::Insufficient { asset: *a, need: u64::MAX, have: sum });
					break;
				};
				let target = want.saturating_sub(sum);
				if target == 0 {
					continue;
				}
				if !available.contains_key(a) {
					if let Some(prev) = fast_picked.get(a) {
						if prev.value >= target {
							chosen.push(prev.clone());
							continue;
						}
					}
					let a_bytes = a.into_inner().to_byte_array();
					let limit = 32usize.saturating_add(taken.len()).min(i64::MAX as usize) as i64;
					let fast_candidates: Vec<WalletCoin> = self.store.wallet_coins_at_least(&a_bytes, target, limit).await?
						.into_iter().filter(|c| !taken.contains(&(c.txid, c.vout))).collect();
					let fast_valid = self.spendable_of(fast_candidates).await?;
					if let Some(single) = fast_valid.into_iter().next() {
						fast_picked.insert(*a, single.clone());
						chosen.push(single);
						continue;
					}
					let candidates: Vec<WalletCoin> = self.store.wallet_coins(Some(&a_bytes)).await?.into_iter()
						.filter(|c| !taken.contains(&(c.txid, c.vout))).collect();
					available.insert(*a, self.spendable_of(candidates).await?);
				}
				let coins = &available[a];
				match select(coins, target) {
					Some(picked) => chosen.extend(picked.into_iter().map(|i| coins[i].clone())),
					None => {
						let have = sum.saturating_add(coins.iter().fold(0u64, |acc, c| acc.saturating_add(c.value)));
						short = Some(WalletError::Insufficient { asset: *a, need: want, have });
						break;
					},
				}
			}
			if let Some(e) = short.take() {
				// Change paid in shares makes a larger transaction: when its
				// fee is more than the fee asset's coins hold, the change
				// stays whole instead.
				if matches!(&e, WalletError::Insufficient { asset, .. } if *asset == fee_asset) && (!shares.is_empty() || min_pieces > 1) {
					shares.clear();
					min_pieces = 1;
					change_scripts.clear();
					fast_picked.clear();
					fee = self.fee_for(fee_asset, 1).await?;
					continue;
				}
				return Err(e);
			}
			let (tx, paid) = self.assemble(foreign, &chosen, issuers.len(), &outputs, fee_asset, fee, &shares, min_pieces, &mut change_scripts).await?;
			let vsize = Self::signed_vsize(&tx, foreign.len());
			let needed = self.fee_for(fee_asset, vsize).await?;
			if needed <= paid {
				let mut tx = tx;
				if foreign.is_empty() {
					self.sign(&mut tx, &chosen).await?;
				} else {
					// The kit's PSET signer is handed only the wallet's own
					// inputs; with an input of another's before them, each is
					// signed over the transaction itself, the foreign ones
					// carrying their witnesses already.
					for (i, c) in chosen.iter().enumerate() {
						self.sign_input(&mut tx, foreign.len() + i, c)?;
					}
				}
				let txid = tx.txid();
				let spent: Vec<([u8; 32], u32)> = chosen.iter().map(|c| (c.txid, c.vout)).collect();
				if !self.store.spend_wallet_coins(&spent, &txid.to_byte_array()).await? {
					return Err(WalletError::Raced);
				}
				let prevouts = foreign.iter().map(|f| f.txout.clone()).chain(chosen.iter().map(|c| explicit_txout(
					AssetAmount::new(AssetId::from_byte_array(c.asset), c.value), Script::from(c.script_pubkey.clone())))).collect();
				return Ok(Built {
					tx,
					fee: AssetAmount::new(fee_asset, paid),
					connector_vout,
					spent: chosen.iter().map(|c| OutPoint::new(Txid::from_byte_array(c.txid), c.vout)).collect(),
					prevouts,
				});
			}
			// Never lower, so the choice and the fee settle.
			fee = needed.max(fee + 1);
		}
	}

	/// The unsigned transaction: `foreign` in first, with their witnesses,
	/// then `coins`, the first `issuing` of them each issuing one atom of its
	/// token, `outputs`, then change per asset to the wallet's change scripts
	/// (in the shares of `shares`, [`change_pieces`]), then the fee output.
	/// Change in the fee asset smaller than the fee goes to the fee rather
	/// than make an output too small to relay. Returns the fee it pays.
	#[allow(clippy::too_many_arguments)]
	async fn assemble(&self, foreign: &[Foreign], coins: &[WalletCoin], issuing: usize, outputs: &[TxOut], fee_asset: AssetId, fee: u64,
		shares: &BTreeMap<AssetId, u64>, min_pieces: u32, change_scripts: &mut BTreeMap<(AssetId, u32), Script>) -> Result<(Transaction, u64), WalletError>
	{
		let mut held: BTreeMap<AssetId, u64> = BTreeMap::new();
		for f in foreign {
			if let (Some(a), Some(v)) = (f.txout.asset.explicit(), f.txout.value.explicit()) {
				*held.entry(a).or_insert(0) += v;
			}
			if let Some((a, v)) = f.issued() {
				*held.entry(a).or_insert(0) += v;
			}
		}
		for c in coins {
			*held.entry(AssetId::from_byte_array(c.asset)).or_insert(0) += c.value;
		}
		for c in &coins[..issuing] {
			*held.entry(token_of(c)).or_insert(0) += 1;
		}
		for o in outputs {
			let a = o.asset.explicit().expect("explicit");
			let h = held.get_mut(&a).ok_or(WalletError::Round(format!("no input holds asset {}", a)))?;
			*h = h.checked_sub(o.value.explicit().expect("explicit"))
				.ok_or(WalletError::Round(format!("the inputs hold too little of asset {}", a)))?;
		}
		*held.get_mut(&fee_asset).expect("chosen for the fee asset") -= fee;
		let mut paid = fee;
		let mut all = outputs.to_vec();
		for (a, left) in held {
			if a == fee_asset && left < fee {
				paid += left;
				continue;
			}
			if left > 0 {
				let pieces = change_pieces_min(left, shares.get(&a).copied().unwrap_or(0), self.config.pool_coins, min_pieces);
				for (k, piece) in pieces.into_iter().enumerate() {
					let script = match change_scripts.get(&(a, k as u32)) {
						Some(s) => s.clone(),
						None => {
							let s = self.new_script(CHANGE).await?;
							change_scripts.insert((a, k as u32), s.clone());
							s
						},
					};
					all.push(explicit_txout(AssetAmount::new(a, piece), script));
				}
			}
		}
		all.push(fee_txout(AssetAmount::new(fee_asset, paid)));
		let mut input: Vec<TxIn> = foreign.iter().map(|f| {
			let mut i = TxIn { previous_output: f.outpoint, sequence: f.sequence, ..Default::default() };
			if let Some(iss) = f.issuance {
				i.asset_issuance = iss;
			}
			i.witness.script_witness = f.witness.clone();
			i
		}).collect();
		let tx = Transaction {
			version: 2,
			lock_time: LockTime::ZERO,
			input: coins.iter().enumerate().map(|(i, c)| {
				let mut input = TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array(c.txid), c.vout),
					sequence: Sequence::MAX,
					..Default::default()
				};
				if i < issuing {
					input.asset_issuance = AssetIssuance {
						asset_blinding_nonce: ZERO_TWEAK,
						asset_entropy: [0; 32],
						amount: confidential::Value::Explicit(1),
						inflation_keys: confidential::Value::Null,
						// The kit's PSET carries no denomination and signs an
						// issuance as denomination 8; the transaction must say
						// the same, or the signature covers another hash.
						denomination: TOKEN_DENOMINATION,
					};
				}
				input
			}).collect(),
			output: all,
		};
		input.extend(tx.input);
		let tx = Transaction { input, ..tx };
		Ok((tx, paid))
	}

	/// The virtual size `tx` will have once every input past the first
	/// `foreign`, which carry their witnesses already, carries its signature
	/// and key.
	fn signed_vsize(tx: &Transaction, foreign: usize) -> u64 {
		let mut t = tx.clone();
		for i in t.input.iter_mut().skip(foreign) {
			i.witness.script_witness = vec![vec![0; DUMMY_SIG], vec![0; 33]];
		}
		(t.weight() as u64).div_ceil(4)
	}

	/// Signs every input through the kit's PSET signer.
	async fn sign(&self, tx: &mut Transaction, coins: &[WalletCoin]) -> Result<(), WalletError> {
		let mut pset = PartiallySignedTransaction::from_tx(tx.clone());
		// The kit's PSET keeps an input's issuance flag in its output index
		// (bit 31), and the transaction it extracts to sign then names
		// another outpoint than the one spent. The index is the outpoint's.
		for (i, input) in tx.input.iter().enumerate() {
			if input.has_issuance() {
				pset.inputs_mut()[i].previous_output_index = input.previous_output.vout;
			}
		}
		let mut keys = vec![];
		for (i, c) in coins.iter().enumerate() {
			let pk = self.public_key(c.chain, c.index)?;
			let input = &mut pset.inputs_mut()[i];
			input.witness_utxo = Some(explicit_txout(
				AssetAmount::new(AssetId::from_byte_array(c.asset), c.value), Script::from(c.script_pubkey.clone()),
			));
			input.bip32_derivation.insert(pk, (self.fingerprint, Self::path(c.chain, c.index)));
			keys.push(pk);
		}
		let signed = self.signer.sign(&mut pset).map_err(|e| WalletError::Keys(e.to_string()))?;
		if signed as usize != coins.len() {
			return Err(WalletError::Signing { signed, inputs: coins.len() });
		}
		for (i, pk) in keys.iter().enumerate() {
			let sig = pset.inputs()[i].partial_sigs.get(pk).cloned()
				.ok_or(WalletError::Signing { signed, inputs: coins.len() })?;
			tx.input[i].witness.script_witness = vec![sig, pk.to_bytes()];
		}
		Ok(())
	}

	/// The fee for `vsize` vbytes in `asset`'s own atoms, now: the node's
	/// relay floor at its rate for `asset`, times the wallet's multiple.
	/// Refuses an asset the node does not accept for fees now.
	pub async fn fee_in(&self, asset: AssetId, vsize: u64) -> Result<u64, WalletError> {
		self.fee_for(asset, vsize).await
	}

	/// Builds, with `build`, a transaction of the watcher's whose fee a coin
	/// of the wallet's pays: the first asset of `assets` the node accepts for
	/// fees now in which the wallet holds a coin of at least twice the fee
	/// (the smallest of its pending change that covers the fee four times,
	/// else the smallest such final coin, else its largest), with the change
	/// to a new change script. The coin is a
	/// spendable one, or the change of a transaction of the watcher's the
	/// nursery holds as pending, resting on fewer than
	/// [`MAX_PENDING_CHAIN`] of the watcher's transactions waiting for a
	/// block: the watcher's own work need not wait for its change to be
	/// final, which a round's always does. `build` is
	/// given the fee source and returns what it built, its txid and the
	/// virtual size it will have once signed; the fee is sized again from
	/// that size until it covers it. The coin is marked spent by that txid
	/// before this returns; a transaction never broadcast must have it
	/// released ([`Wallet::release`]). Returns what `build` made, the coin
	/// and the fee.
	pub async fn with_fee_coin<T, F>(&self, assets: &[AssetId], mut build: F) -> Result<(T, WalletCoin, AssetAmount), WalletError>
	where
		F: FnMut(&FeeSource) -> Result<(T, Txid, u64), String>,
	{
		let _one = self.building.lock().await;
		for asset in assets {
			if self.asset_paused(*asset).await? {
				continue;
			}
			let mut fee = match self.fee_for(*asset, 400).await {
				Ok(f) => f,
				Err(WalletError::FeeAssetNotAccepted(_)) => continue,
				Err(e) => return Err(e),
			};
			let a = asset.into_inner().to_byte_array();
			// The change of its own pending transactions first, which no
			// round can spend before it is final anyway; then the smallest
			// final coin that covers the fee twice over, so a fee takes no
			// more of the pool out of the rounds' reach than it must; the
			// largest when none does.
			let mut pending = vec![];
			for (c, depth) in self.store.pending_change(&a).await? {
				if depth < MAX_PENDING_CHAIN {
					pending.push(c);
				}
			}
			let pending_ops: Vec<([u8; 32], u32)> = pending.iter().map(|k| (k.txid, k.vout)).collect();
			pending = self.filter_supervised_coins(pending).await?;
			let order = |v: &mut Vec<WalletCoin>| v.sort_by(|a, b| a.value.cmp(&b.value).then(a.txid.cmp(&b.txid)).then(a.vout.cmp(&b.vout)));
			order(&mut pending);
			let enough = fee.saturating_mul(4);
			let coin = if let Some(c) = pending.iter().find(|c| c.value >= enough) {
				c.clone()
			} else {
				let in_pending = |c: &WalletCoin| pending_ops.contains(&(c.txid, c.vout));
				let limit = 32usize.saturating_add(pending_ops.len()).min(i64::MAX as usize) as i64;
				let fast_enough_raw = self.store.wallet_coins_at_least(&a, enough, limit).await?;
				let fast_enough_len = fast_enough_raw.len();
				let fast_enough: Vec<WalletCoin> = fast_enough_raw.into_iter().filter(|c| !in_pending(c)).collect();
				let mut fast_enough = self.spendable_of(fast_enough).await?;
				order(&mut fast_enough);
				if let Some(c) = fast_enough.into_iter().next() {
					c
				} else if fast_enough_len < limit as usize {
					let fast_largest_raw = self.store.wallet_coins_largest(&a, limit).await?;
					let fast_largest_len = fast_largest_raw.len();
					let fast_largest: Vec<WalletCoin> = fast_largest_raw.into_iter().filter(|c| !in_pending(c)).collect();
					let mut fast_largest = self.spendable_of(fast_largest).await?;
					order(&mut fast_largest);
					// If finality advanced between the two queries and a coin >= enough
					// appeared in `fast_largest`, fall back to full selection so the
					// smallest sufficient coin rule is preserved.
					let raced_sufficient = fast_largest.iter().any(|c| c.value >= enough);
					let picked = if !raced_sufficient && (!fast_largest.is_empty() || fast_largest_len < limit as usize) {
						pending.iter().chain(&fast_largest).max_by_key(|c| c.value).cloned()
					} else {
						let candidates: Vec<WalletCoin> = self.store.wallet_coins(Some(&a)).await?.into_iter()
							.filter(|c| !in_pending(c)).collect();
						let mut finals = self.spendable_of(candidates).await?;
						order(&mut finals);
						finals.iter().find(|c| c.value >= enough)
							.or_else(|| pending.iter().chain(&finals).max_by_key(|c| c.value))
							.cloned()
					};
					match picked {
						Some(c) => c,
						None => continue,
					}
				} else {
					let candidates: Vec<WalletCoin> = self.store.wallet_coins(Some(&a)).await?.into_iter()
						.filter(|c| !in_pending(c)).collect();
					let mut finals = self.spendable_of(candidates).await?;
					order(&mut finals);
					match finals.iter().find(|c| c.value >= enough)
						.or_else(|| pending.iter().chain(&finals).max_by_key(|c| c.value))
					{
						Some(c) => c.clone(),
						None => continue,
					}
				}
			};
			let change = self.new_script(CHANGE).await?;
			for _ in 0..5 {
				if coin.value < fee.saturating_mul(2) {
					break;
				}
				let source = FeeSource::Coin {
					outpoint: OutPoint::new(Txid::from_byte_array(coin.txid), coin.vout),
					coin: explicit_txout(AssetAmount::new(*asset, coin.value), Script::from(coin.script_pubkey.clone())),
					fee,
					change: change.clone(),
				};
				let (made, txid, vsize) = build(&source).map_err(WalletError::Build)?;
				let need = self.fee_for(*asset, vsize).await?;
				if need <= fee {
					if !self.store.spend_wallet_coins(&[(coin.txid, coin.vout)], &txid.to_byte_array()).await? {
						return Err(WalletError::Raced);
					}
					return Ok((made, coin, AssetAmount::new(*asset, fee)));
				}
				fee = need;
			}
		}
		Err(WalletError::NoFeeCoin(assets.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ")))
	}

	/// What the watcher can pay fees with in `asset` now: its spendable coins
	/// and the change of its own pending transactions, as
	/// [`Wallet::with_fee_coin`] takes them.
	pub async fn fee_pool(&self, asset: AssetId) -> Result<u64, WalletError> {
		Ok(self.fee_pools(&[asset]).await?.remove(&asset).unwrap_or(0))
	}

	/// Batched form of [`Self::fee_pool`] across multiple fee assets at once,
	/// performing a single batched wallet-coin finality/supervision scan and a
	/// single batched pending-change supervision filter. Under
	/// [`SpendFrom::Final`] with a live-verified steady finality horizon,
	/// unsupervised fee assets are summed in PostgreSQL and only the coins in
	/// unfinalized blocks and pending watcher change are checked individually.
	pub async fn fee_pools(&self, assets: &[AssetId]) -> Result<BTreeMap<AssetId, u64>, WalletError> {
		let mut totals: BTreeMap<AssetId, u64> = BTreeMap::new();
		let mut unique_raw: Vec<[u8; 32]> = Vec::new();
		for &asset in assets {
			if totals.contains_key(&asset) {
				continue;
			}
			totals.insert(asset, 0);
			unique_raw.push(asset.into_inner().to_byte_array());
		}
		if unique_raw.is_empty() {
			return Ok(totals);
		}
		if self.config.spend_from == SpendFrom::Final {
			if let Some(horizon) = self.finality.verified_steady_final_horizon().await
				.map_err(|e| WalletError::Finality(e.to_string()))?
			{
				if let Some(snap) = self.store.wallet_steady_snapshot(
					horizon.ref_height,
					&horizon.ref_hash,
					horizon.max_anchor_height,
					Some(&unique_raw),
					true,
				).await? {
					if self.finality.steady_horizon_still_valid(&horizon) {
						let supervised = self.finality.call(|c| c.supervised_assets()).await?;
						let sup_map: BTreeMap<[u8; 32], bool> = supervised.iter()
							.map(|s| (s.asset.into_inner().to_byte_array(), s.paused))
							.collect();
						let mut fast_set: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
						let mut has_active_supervised = false;
						for &raw in &unique_raw {
							match sup_map.get(&raw).copied() {
								Some(true) => {},
								Some(false) => {
									if self.store.supervision_hold(&raw, &crate::supervision::PAUSE).await?.is_none() {
										has_active_supervised = true;
										break;
									}
								},
								None => {
									fast_set.insert(raw);
								},
							}
						}
						if !has_active_supervised {
							let mut fast_totals: BTreeMap<[u8; 32], (u128, usize)> = snap.totals.into_iter()
								.filter(|(a, _)| fast_set.contains(a))
								.collect();
							let mut fast_unfinal = Vec::new();
							let mut fast_unfinal_ops: std::collections::HashSet<([u8; 32], u32)> = std::collections::HashSet::new();
							let mut underflow = false;
							for c in snap.unfinal_coins {
								if !fast_set.contains(&c.asset) {
									continue;
								}
								let Some((sum, cnt)) = fast_totals.get_mut(&c.asset) else {
									underflow = true;
									break;
								};
								let (Some(ns), Some(nc)) = (sum.checked_sub(c.value as u128), cnt.checked_sub(1)) else {
									underflow = true;
									break;
								};
								*sum = ns;
								*cnt = nc;
								fast_unfinal_ops.insert((c.txid, c.vout));
								fast_unfinal.push(c);
							}
							if !underflow {
								let mut seen = std::collections::HashSet::new();
								if !fast_unfinal.is_empty() {
									for c in self.spendable_of_any(fast_unfinal).await? {
										if seen.insert((c.txid, c.vout)) {
											let entry = fast_totals.entry(c.asset).or_insert((0, 0));
											entry.0 = entry.0.saturating_add(c.value as u128);
											entry.1 = entry.1.saturating_add(1);
										}
									}
								}
								for (c, depth) in snap.pending_change {
									if depth >= MAX_PENDING_CHAIN || !fast_set.contains(&c.asset) {
										continue;
									}
									// An in-chain pending-change coin absent from `fast_unfinal_ops`
									// sits inside the steady horizon and is already counted in `fast_totals`.
									if c.in_chain && !fast_unfinal_ops.contains(&(c.txid, c.vout)) {
										continue;
									}
									if seen.insert((c.txid, c.vout)) {
										let entry = fast_totals.entry(c.asset).or_insert((0, 0));
										entry.0 = entry.0.saturating_add(c.value as u128);
										entry.1 = entry.1.saturating_add(1);
									}
								}
								if self.finality.steady_horizon_still_valid(&horizon) {
									for (raw_asset, (sum, _)) in fast_totals {
										let asset = AssetId::from_byte_array(raw_asset);
										if let Some(total) = totals.get_mut(&asset) {
											*total = sum.min(u64::MAX as u128) as u64;
										}
									}
									return Ok(totals);
								}
							}
						}
					}
				}
			}
		}
		let supervised = self.finality.call(|c| c.supervised_assets()).await?;
		let sup_map: BTreeMap<[u8; 32], bool> = supervised.iter()
			.map(|s| (s.asset.into_inner().to_byte_array(), s.paused))
			.collect();
		let mut active: Vec<[u8; 32]> = Vec::new();
		for raw in unique_raw {
			match sup_map.get(&raw).copied() {
				Some(true) => {},
				Some(false) => {
					if self.store.supervision_hold(&raw, &crate::supervision::PAUSE).await?.is_none() {
						active.push(raw);
					}
				},
				None => active.push(raw),
			}
		}
		if !active.is_empty() {
			self.accumulate_fee_pools_slow(&active, &mut totals).await?;
		}
		Ok(totals)
	}

	async fn accumulate_fee_pools_slow(
		&self,
		active: &[[u8; 32]],
		totals: &mut BTreeMap<AssetId, u64>,
	) -> Result<(), WalletError> {
		let mut seen = std::collections::HashSet::new();
		for c in self.spendable_of_any(self.store.wallet_balance_coins(Some(active)).await?).await? {
			if seen.insert((c.txid, c.vout)) {
				let asset = AssetId::from_byte_array(c.asset);
				if let Some(total) = totals.get_mut(&asset) {
					*total = total.saturating_add(c.value);
				}
			}
		}
		let mut pending = vec![];
		for (c, depth) in self.store.pending_change_batch(active).await? {
			if depth < MAX_PENDING_CHAIN {
				pending.push(c);
			}
		}
		for c in self.filter_supervised_coins(pending).await? {
			if seen.insert((c.txid, c.vout)) {
				let asset = AssetId::from_byte_array(c.asset);
				if let Some(total) = totals.get_mut(&asset) {
					*total = total.saturating_add(c.value);
				}
			}
		}
		Ok(())
	}

	/// The wallet's coins of `asset` in a block of the active chain and not
	/// spent, final or not: where the watcher finds a round's connector atom.
	pub async fn coins_in_chain(&self, asset: AssetId) -> Result<Vec<WalletCoin>, WalletError> {
		Ok(self.store.wallet_coins(Some(&asset.into_inner().to_byte_array())).await?
			.into_iter().filter(|c| c.in_chain && c.spent_by.is_none()).collect())
	}

	/// Marks `coins` spent by `txid`, the watcher's transaction that spends
	/// them; refuses a coin another transaction took.
	pub async fn take(&self, coins: &[&WalletCoin], txid: &Txid) -> Result<(), WalletError> {
		let _one = self.building.lock().await;
		let ids: Vec<([u8; 32], u32)> = coins.iter().map(|c| (c.txid, c.vout)).collect();
		if !self.store.spend_wallet_coins(&ids, &txid.to_byte_array()).await? {
			return Err(WalletError::Raced);
		}
		Ok(())
	}

	/// Signs input `index` of `tx`, which spends the wallet's `coin`, a
	/// P2WPKH output: see the [module documentation](self). The signature
	/// commits to every input and output, so it is made once nothing else
	/// will change but the other inputs' witnesses.
	pub fn sign_input(&self, tx: &mut Transaction, index: usize, coin: &WalletCoin) -> Result<(), WalletError> {
		use elements::bitcoin::secp256k1::{Message, Secp256k1};
		use elements::sighash::SighashCache;
		let input = tx.input.get(index).ok_or(WalletError::WrongInput(index))?;
		if input.previous_output != OutPoint::new(Txid::from_byte_array(coin.txid), coin.vout) {
			return Err(WalletError::WrongInput(index));
		}
		let pk = self.public_key(coin.chain, coin.index)?;
		if Self::script(&pk).as_bytes() != coin.script_pubkey.as_slice() {
			return Err(WalletError::Keys(format!("coin {}:{} is not at the key the wallet derives for it", Txid::from_byte_array(coin.txid), coin.vout)));
		}
		let xprv = self.signer.derive_xprv(&Self::path(coin.chain, coin.index)).map_err(|e| WalletError::Keys(e.to_string()))?;
		let code = Script::new_p2pkh(&elements::PubkeyHash::hash(&pk.to_bytes()));
		let sighash = SighashCache::new(&*tx).segwitv0_sighash(index, &code, confidential::Value::Explicit(coin.value),
			elements::EcdsaSighashType::All);
		let sig = Secp256k1::new().sign_ecdsa_low_r(&Message::from_digest(sighash.to_byte_array()), &xprv.private_key);
		let mut der = sig.serialize_der().to_vec();
		der.push(elements::EcdsaSighashType::All as u8);
		tx.input[index].witness.script_witness = vec![der, pk.to_bytes()];
		Ok(())
	}

	/// Frees the coins a built transaction took, once it will never be
	/// broadcast or can never confirm.
	pub async fn release(&self, txid: &Txid) -> Result<u64, WalletError> {
		self.store.forget_pending_outputs(&txid.to_byte_array()).await?;
		Ok(self.store.release_wallet_coins(&txid.to_byte_array()).await?)
	}

	/// Where a coin's transaction stands, for reports.
	pub async fn coin_finality(&self, c: &WalletCoin) -> Result<Finality, WalletError> {
		self.finality.status(&Txid::from_byte_array(c.txid)).await.map_err(|e| WalletError::Finality(e.to_string()))
	}
}

/// The coins of `coins` a transaction takes to pay `need`, as indices: the
/// smallest coin that pays it alone; else the largest, and so on for what
/// is left. A transaction then spends no more of the pool than it must, and
/// the fewest coins when no one coin suffices; every coin it leaves stays
/// spendable while its change waits to be final. `None` when they hold too
/// little; nothing for a need of 0.
pub fn select(coins: &[WalletCoin], need: u64) -> Option<Vec<usize>> {
	let mut order: Vec<usize> = (0..coins.len()).collect();
	order.sort_by(|&a, &b| coins[a].value.cmp(&coins[b].value).then(coins[a].txid.cmp(&coins[b].txid)).then(coins[a].vout.cmp(&coins[b].vout)));
	let mut left = need;
	let mut picked = vec![];
	while left > 0 {
		if let Some(pos) = order.iter().position(|&i| coins[i].value >= left) {
			picked.push(order.remove(pos));
			return Some(picked);
		}
		let i = order.pop()?;
		left -= coins[i].value;
		picked.push(i);
	}
	Some(picked)
}

/// The smallest share change is split into, in atoms: below it a pool is
/// small enough to keep in one coin, and no share comes near an output too
/// small to relay.
pub const MIN_SHARE: u64 = 100_000;

/// The outputs change of `left` atoms is paid in: shares of about `share`
/// each when it is worth two shares or more, at most `pool_coins` of them,
/// the first taking what does not divide evenly; else one. A share below
/// [`MIN_SHARE`] keeps the change whole.
pub fn change_pieces(left: u64, share: u64, pool_coins: u32) -> Vec<u64> {
	change_pieces_min(left, share, pool_coins, 1)
}

/// Like [`change_pieces`], splitting into at least `min_pieces` outputs when
/// each output is still at least [`MIN_SHARE`].
pub fn change_pieces_min(left: u64, share: u64, pool_coins: u32, min_pieces: u32) -> Vec<u64> {
	let by_share = if share < MIN_SHARE || pool_coins <= 1 || left < share.saturating_mul(2) {
		1
	} else {
		(left / share).min(pool_coins as u64).max(1)
	};
	let by_min = if min_pieces <= 1 {
		1
	} else {
		(min_pieces as u64).min(left / MIN_SHARE).min(pool_coins.max(1) as u64).max(1)
	};
	let k = by_share.max(by_min);
	if k <= 1 {
		return vec![left];
	}
	let each = left / k;
	let mut out = vec![each; k as usize];
	out[0] += left - each * k;
	out
}

#[cfg(test)]
mod tests {
	use super::*;

	fn coin(n: u8, value: u64) -> WalletCoin {
		WalletCoin { txid: [n; 32], vout: 0, asset: [1; 32], value, script_pubkey: vec![], chain: 1, index: 0, in_chain: true, spent_by: None }
	}

	#[test]
	fn the_smallest_coin_that_pays_alone_else_the_largest_first() {
		let coins = vec![coin(1, 100), coin(2, 5_000), coin(3, 1_000_000), coin(4, 300)];
		assert_eq!(select(&coins, 250), Some(vec![3]), "300 pays 250 alone");
		assert_eq!(select(&coins, 4_000), Some(vec![1]), "5,000, not the pool's 1,000,000");
		assert_eq!(select(&coins, 1_000_000), Some(vec![2]));
		assert_eq!(select(&coins, 1_004_000), Some(vec![2, 1]), "the largest, then the smallest that pays the rest");
		assert_eq!(select(&coins, 1_005_401), None);
		assert_eq!(select(&coins, 0), Some(vec![]));
	}

	#[test]
	fn change_is_paid_in_shares_of_the_pool() {
		assert_eq!(change_pieces(199_000_000, 3_125_000, 64).len(), 63);
		let p = change_pieces(10_000_001, 2_000_000, 64);
		assert_eq!((p.len(), p.iter().sum::<u64>()), (5, 10_000_001), "the remainder to the first share: {:?}", p);
		assert_eq!(change_pieces(3_000_000, 2_000_000, 64), vec![3_000_000], "less than two shares stays whole");
		assert_eq!(change_pieces(1_000_000_000, 2_000_000, 64).len(), 64, "at most pool_coins shares");
		assert_eq!(change_pieces(5_000, 1_000, 64), vec![5_000], "a share below MIN_SHARE keeps it whole");
		assert_eq!(change_pieces(500_000_000, 3_000_000, 1), vec![500_000_000], "pool_coins 1 keeps it whole");
	}

	#[test]
	fn change_pieces_min_splits_for_parallel_reruns() {
		let p = change_pieces_min(1_611_000, 1_562_500, 64, 3);
		assert_eq!((p.len(), p.iter().sum::<u64>()), (3, 1_611_000));
		assert!(p.iter().all(|&v| v >= MIN_SHARE));
		// Too small for 3 MIN_SHARE pieces: caps at left / MIN_SHARE = 2.
		assert_eq!(change_pieces_min(250_000, 1_562_500, 64, 3), vec![125_000, 125_000]);
		// Below 2 * MIN_SHARE: stays whole.
		assert_eq!(change_pieces_min(150_000, 1_562_500, 64, 3), vec![150_000]);
	}
}
