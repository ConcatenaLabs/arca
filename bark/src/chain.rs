

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bark_runtime::Instant;
use bdk_core::{BlockId, CheckPoint};
use bdk_esplora::esplora_client;
use bitcoin::constants::genesis_block;
use bitcoin::{
	Amount, Block, BlockHash, FeeRate, Network, OutPoint, Transaction, Txid, Weight,
};
use log::{debug, info, warn};
use tokio::sync::RwLock;

use bitcoin_ext::{BlockHeight, BlockRef, FeeRateExt, TxStatus};
use bitcoin_ext::rpc;
#[cfg(feature = "bitcoind-rpc")]
use bitcoin_ext::rpc::{
	BitcoinAsyncRpcExt, BitcoinRpcClient, RPC_INVALID_ADDRESS_OR_KEY,
	RPC_VERIFY_ALREADY_IN_UTXO_SET,
};
#[cfg(feature = "bitcoind-rpc")]
use bitcoind_async_client::Client as BitcoindClient;
#[cfg(feature = "bitcoind-rpc")]
use bitcoind_async_client::error::ClientError as BitcoindClientError;
#[cfg(feature = "bitcoind-rpc")]
use bitcoind_async_client::traits::{Broadcaster, Reader};

use crate::daemon::tip_watcher::{TipSource, TipWatcher};

pub use crate::config::{BitcoinParent, TESTNET5};

/// The chain source returned a valid genesis hash for a different network.
#[derive(Debug, thiserror::Error)]
#[error("Bitcoin genesis mismatch for {network}: {hash}")]
pub struct GenesisMismatch {
	network: &'static str,
	hash: BlockHash,
}

impl BitcoinParent {
	/// Check the parent independently of the wallet library's network enum.
	pub fn check_genesis(&self, hash: &str) -> anyhow::Result<()> {
		let hash = BlockHash::from_str(hash.trim()).context("invalid Bitcoin genesis hash")?;
		if hash != BlockHash::from_str(self.genesis)? {
			bail!(GenesisMismatch { network: self.name, hash });
		}
		Ok(())
	}

	#[cfg(feature = "arca")]
	pub fn check_esplora(&self, url: &str) -> anyhow::Result<()> {
		let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
		let url = crate::utils::url_with_default_https_scheme(url);
		let res = minreq::get(format!("{}/block-height/0", url.trim_end_matches('/'))).with_timeout(30).send()?;
		if res.status_code != 200 {
			bail!("Esplora genesis lookup returned HTTP {}", res.status_code);
		}
		self.check_genesis(res.as_str()?)
	}
}

const FEE_RATE_TARGET_CONF_FAST: u16 = 1;
const FEE_RATE_TARGET_CONF_REGULAR: u16 = 3;
const FEE_RATE_TARGET_CONF_SLOW: u16 = 6;

/// Coalesce bursts of `tip()` calls within the same `Wallet::sync()` cycle
/// (parallel sub-syncs each fetch tip, and the exit progress state machine
/// fetches it twice per iteration). Short enough to be invisible to tests
/// and UI; long enough to dedupe within a single sync burst.
const TIP_CACHE_TTL: Duration = Duration::from_secs(1);

/// Fee estimates change on the scale of minutes, so refreshing more often
/// than this buys nothing while costing one HTTP round trip per sync tick.
const FEE_RATES_CACHE_TTL: Duration = Duration::from_secs(30);

#[cfg(feature = "bitcoind-rpc")]
const MIN_BITCOIND_VERSION: usize = 290000;

/// Configuration for the onchain data source.
///
/// [ChainSource] selects which backend to use for blockchain data and transaction broadcasting:
/// - Bitcoind: uses a Bitcoin Core node via JSON-RPC
/// - Esplora: uses the HTTP API endpoint of [esplora-electrs](https://github.com/Blockstream/electrs)
///
/// Typical usage is to construct a ChainSource from configuration and pass it to
/// [ChainSource::new] along with the expected [Network].
///
/// Notes:
/// - For [ChainSourceSpec::Bitcoind], authentication must be provided (cookie file or user/pass)
///   and the node must run with `txindex=1`.
#[derive(Clone, Debug)]
pub enum ChainSourceSpec {
	Bitcoind {
		/// RPC URL of the Bitcoin Core node (e.g. <http://127.0.0.1:8332>).
		url: String,
		/// Authentication method for JSON-RPC (cookie file or user/pass).
		auth: rpc::Auth,
		/// ZMQ endpoint of the node (e.g. `tcp://127.0.0.1:28332`), used to get
		/// notified of new blocks. When unset, the chain tip is polled instead.
		zmq: Option<String>,
	},
	Esplora {
		/// Base URL of the esplora-electrs instance (e.g. <https://esplora.signet.2nd.dev>).
		url: String,
	},
}

impl ChainSourceSpec {
	pub(crate) fn url(&self) -> &String {
		match self {
			ChainSourceSpec::Bitcoind { url, .. } => url,
			ChainSourceSpec::Esplora { url } => url,
		}
	}
}

pub enum ChainSourceClient {
	/// Native bitcoind backend.
	///
	/// Carries an async client for everything the wallet does asynchronously
	/// and a sync companion for `bdk_bitcoind_rpc::Emitter`, which is sync-only
	/// upstream and runs inside `tokio::task::spawn_blocking`.
	#[cfg(feature = "bitcoind-rpc")]
	Bitcoind {
		rpc: BitcoindClient,
		sync: BitcoinRpcClient,
	},
	Esplora(esplora_client::AsyncClient),
}

impl ChainSourceClient {
	async fn check_network(&self, expected: Network) -> anyhow::Result<()> {
		match self {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, .. } => {
				let network = rpc.network().await?;
				if expected != network {
					bail!("Network mismatch: expected {:?}, got {:?}", expected, network);
				}
			},
			ChainSourceClient::Esplora(client) => {
				let res = client.client().get(format!("{}/block-height/0", client.url()))
					.send().await?.text().await?;
				let genesis_hash = BlockHash::from_str(&res)
					.context("bad response from server (not a blockhash). Esplora client possibly misconfigured")?;
				if genesis_hash != genesis_block(expected).block_hash() {
					bail!("Network mismatch: expected {:?}, got {:?}", expected, genesis_hash);
				}
			},
		};

		Ok(())
	}
}

/// Client for interacting with the configured on-chain backend.
///
/// [ChainSource] abstracts over multiple backends using [ChainSourceSpec] to provide:
/// - Chain queries (tip, block headers/blocks, transaction status and fetching)
/// - Mempool-related utilities (ancestor fee/weight, spending lookups)
/// - Broadcasting single transactions or packages (RBF/CPFP workflows)
/// - Fee estimation and caching with optional fallback values
///
/// Behavior notes:
/// - [ChainSource::update_fee_rates] refreshes internal fee estimates; if backend estimates
///   fail and a fallback fee is provided, it will be used for all tiers.
/// - [ChainSource::fee_rates] returns the last cached [FeeRates].
///
/// Examples:
///
/// ```rust
/// # async fn func() {
/// use bark::chain::{ChainSource, ChainSourceSpec};
/// use bdk_bitcoind_rpc::bitcoincore_rpc::Auth;
/// use bitcoin::{FeeRate, Network};
///
/// let spec = ChainSourceSpec::Bitcoind {
///     url: "http://localhost:8332".into(),
///     auth: Auth::UserPass("user".into(), "password".into()),
///     zmq: None,
/// };
/// let network = Network::Bitcoin;
/// let fallback_fee = FeeRate::from_sat_per_vb(5);
/// #[cfg(feature = "socks5-proxy")]
/// let socks5 = Some("socks5h://127.0.0.1:9050");
///
/// let instance = ChainSource::new(spec, network, fallback_fee, socks5).await.unwrap();
/// # }
/// ```
pub struct ChainSource {
	inner: ChainSourceClient,
	network: Network,
	/// The ZMQ endpoint of the bitcoind backend, if one was configured.
	zmq_endpoint: Option<String>,
	fee_rates: RwLock<FeeRates>,
	/// `None` until the first successful (or fallback) `update_fee_rates`.
	/// `Some(t)` makes subsequent calls within `FEE_RATES_CACHE_TTL` a no-op.
	fee_rates_fetched_at: RwLock<Option<Instant>>,
	/// Last observed tip with the time it was fetched, used to short-circuit
	/// repeat `tip_ref()` / `tip()` calls within `TIP_CACHE_TTL`.
	tip_cache: RwLock<Option<(BlockRef, Instant)>>,
	/// A tip that `tip_ref()` returns without asking the backend, for unit
	/// tests of wallet logic that reads the tip (see [ChainSource::new_with_fixed_tip]).
	#[cfg(test)]
	fixed_tip: Option<BlockRef>,
}

impl ChainSource {
	/// Checks that the version of the chain source is compatible with Bark.
	///
	/// For bitcoind, it checks if the version is at least 29.0
	/// This is the first version for which 0 fee-anchors are considered standard
	pub async fn require_version(&self) -> anyhow::Result<()> {
		#[cfg(feature = "bitcoind-rpc")]
		if let ChainSourceClient::Bitcoind { rpc, .. } = self.inner() {
			#[derive(Debug, serde::Deserialize)]
			struct NetworkInfo { version: usize }
			let info: NetworkInfo = rpc.call_raw("getnetworkinfo", &[]).await?;
			if info.version < MIN_BITCOIND_VERSION {
				bail!("Bitcoin Core version is too old, you can participate in rounds but won't be able to unilaterally exit. Please upgrade to 29.0 or higher.");
			}
		}

		Ok(())
	}

	pub(crate) fn inner(&self) -> &ChainSourceClient {
		&self.inner
	}

	/// Gets a cached copy of the calculated network [FeeRates]
	pub async fn fee_rates(&self) -> FeeRates {
		self.fee_rates.read().await.clone()
	}

	/// Gets the network that the [ChainSource] was validated against.
	pub fn network(&self) -> Network {
		self.network
	}

	/// Creates a new instance of the object with the specified chain source, network, and optional
	/// fallback fee rate.
	///
	/// This function initializes the internal chain source client based on the provided `chain_source`:
	/// - If `chain_source` is of type [ChainSourceSpec::Bitcoind], it creates a Bitcoin Core RPC client
	///   using the provided URL and authentication parameters.
	/// - If `chain_source` is of type [ChainSourceSpec::Esplora], it creates an Esplora client with the
	///   given URL.
	///
	/// Both clients are initialized asynchronously, and any errors encountered during their
	/// creation will be returned as part of the [anyhow::Result].
	///
	/// Additionally, the function performs a network consistency check to ensure the specified
	/// network (e.g., `mainnet` or `signet`) matches the network configuration of the initialized
	/// chain source client.
	///
	/// The `fallback_fee` parameter is optional. If provided, it is used as the default fee rate
	/// for transactions. If not specified, the `FeeRate::BROADCAST_MIN` is used as the default fee
	/// rate.
	///
	/// # Arguments
	///
	/// * `chain_source` - Specifies the backend to use for blockchain data.
	/// * `network` - The Bitcoin network to operate on (e.g., `mainnet`, `testnet`, `regtest`).
	/// * `fallback_fee` - An optional fallback fee rate to use for transaction fee estimation. If
	///   not provided, a default fee rate of [FeeRate::BROADCAST_MIN] will be used.
	///
	/// # Returns
	///
	/// * `Ok(Self)` - If the object is successfully created with all necessary configurations.
	/// * `Err(anyhow::Error)` - If there is an error in initializing the chain source client or
	///   verifying the network.
	pub async fn new(
		spec: ChainSourceSpec,
		network: Network,
		fallback_fee: Option<FeeRate>,
		#[cfg(feature = "socks5-proxy")] proxy: Option<&str>,
	) -> anyhow::Result<Self> {
		let (inner, zmq_endpoint) = match spec {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceSpec::Bitcoind { url, auth, zmq } => {
				// `bdk_bitcoind_rpc::Emitter` is sync-only upstream, so we keep
				// a sync companion to drive it inside `spawn_blocking`. The async
				// client is used everywhere else. `BitcoinRpcClient` (rather
				// than the bare `bitcoincore_rpc::Client`) is required so the
				// `spawn_blocking` closure can take an owned, `Clone` value.
				//
				// The sync companion currently does not honour `socks5-proxy`;
				// SOCKS5 is supported on the Esplora backend, where it is the
				// realistic Tor-via-bitcoind use case.
				let sync = BitcoinRpcClient::new(&url, auth.clone())
					.context("failed to create sync bitcoind rpc client")?;
				let async_auth = match auth {
					rpc::Auth::None => bail!(
						"bitcoind RPC auth is required (cookie file or user/pass)",
					),
					rpc::Auth::UserPass(u, p) => bitcoind_async_client::Auth::UserPass(u, p),
					rpc::Auth::CookieFile(p) => bitcoind_async_client::Auth::CookieFile(p),
				};
				let rpc = BitcoindClient::new(url, async_auth, None, None, None)
					.context("failed to create async bitcoind rpc client")?;
				rpc.require_txindex().await?;
				(ChainSourceClient::Bitcoind { rpc, sync }, zmq)
			},
			#[cfg(not(feature = "bitcoind-rpc"))]
			ChainSourceSpec::Bitcoind { .. } => bail!(
				"bitcoind RPC backend is not available: this build was compiled without \
				 the `bitcoind-rpc` feature (notably the wasm-web build)",
			),
			ChainSourceSpec::Esplora { url } => (ChainSourceClient::Esplora({
				let url = crate::utils::url_with_default_https_scheme(&url);
				// the esplora client doesn't deal well with trailing slash in url
				let url = url.strip_suffix("/").unwrap_or(&url);
				#[cfg(feature = "socks5-proxy")]
				let mut builder = esplora_client::Builder::new(url);
				#[cfg(not(feature = "socks5-proxy"))]
				let builder = esplora_client::Builder::new(url);
				#[cfg(feature = "socks5-proxy")]
				if let Some(proxy) = proxy {
					builder = builder.proxy(proxy);
				}
				builder.build_async()
					.with_context(|| format!("failed to create esplora client for url {}", url))?
			}), None),
		};

		inner.check_network(network).await?;

		let fee = fallback_fee.unwrap_or(FeeRate::BROADCAST_MIN);
		let fee_rates = RwLock::new(FeeRates { fast: fee, regular: fee, slow: fee });

		Ok(Self {
			inner,
			network,
			zmq_endpoint,
			fee_rates,
			fee_rates_fetched_at: RwLock::new(None),
			tip_cache: RwLock::new(None),
			#[cfg(test)]
			fixed_tip: None,
		})
	}

	/// A chain source whose tip stays at `height` and that never reaches a
	/// backend for it, for unit tests of wallet logic that reads the tip.
	///
	/// Anything else that needs the backend fails: the esplora client points
	/// at an address nothing serves.
	#[cfg(test)]
	pub(crate) fn new_with_fixed_tip(network: Network, height: BlockHeight) -> ChainSource {
		let client = esplora_client::Builder::new("http://127.0.0.1:9")
			.build_async()
			.expect("building an esplora client does no I/O");
		let fee = FeeRate::BROADCAST_MIN;
		ChainSource {
			inner: ChainSourceClient::Esplora(client),
			network,
			zmq_endpoint: None,
			fee_rates: RwLock::new(FeeRates { fast: fee, regular: fee, slow: fee }),
			fee_rates_fetched_at: RwLock::new(None),
			tip_cache: RwLock::new(None),
			fixed_tip: Some(BlockRef {
				height,
				hash: genesis_block(network).block_hash(),
			}),
		}
	}

	async fn fetch_fee_rates(&self) -> anyhow::Result<FeeRates> {
		match self.inner() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, .. } => {
				let get_fee_rate = async |target: u16| -> anyhow::Result<FeeRate> {
					let fee: rpc::json::EstimateSmartFeeResult = rpc.call_raw(
						"estimatesmartfee",
						&[
							target.into(),
							serde_json::to_value(rpc::json::EstimateMode::Economical)
								.expect("serializable"),
						],
					).await?;
					if let Some(fee_rate) = fee.fee_rate {
						Ok(FeeRate::from_amount_per_kvb_ceil(fee_rate))
					} else {
						Err(anyhow!("No rate returned from estimate_smart_fee for a {} confirmation target", target))
					}
				};
				Ok(FeeRates {
					fast: get_fee_rate(FEE_RATE_TARGET_CONF_FAST).await?,
					regular: get_fee_rate(FEE_RATE_TARGET_CONF_REGULAR).await.expect("should exist"),
					slow: get_fee_rate(FEE_RATE_TARGET_CONF_SLOW).await.expect("should exist"),
				})
			},
			ChainSourceClient::Esplora(client) => {
				// The API should return rates for targets 1-25, 144 and 1008, but a server
				// whose node lacks the data for a target leaves it out (testnet4's often
				// answers 144 and above only). A missing target takes the rate of the
				// nearest one above it that is there, else the nearest below.
				let estimates = client.get_fee_estimates().await?;
				let get_fee_rate = |target: u16| {
					let fee = estimates.get(&target)
						.or_else(|| estimates.iter().filter(|(t, _)| **t > target).min_by_key(|(t, _)| **t).map(|(_, f)| f))
						.or_else(|| estimates.iter().filter(|(t, _)| **t < target).max_by_key(|(t, _)| **t).map(|(_, f)| f))
						.with_context(||
							format!("No rate returned from get_fee_estimates for a {} confirmation target", target)
						)?;
					FeeRate::from_sat_per_vb_decimal_checked_ceil(*fee).with_context(||
						format!("Invalid rate returned from get_fee_estimates {} for a {} confirmation target", fee, target)
					)
				};
				Ok(FeeRates {
					fast: get_fee_rate(FEE_RATE_TARGET_CONF_FAST)?,
					regular: get_fee_rate(FEE_RATE_TARGET_CONF_REGULAR)?,
					slow: get_fee_rate(FEE_RATE_TARGET_CONF_SLOW)?,
				})
			}
		}
	}

	/// The ZMQ endpoint of the bitcoind backend, if one was configured.
	///
	/// Always `None` for the Esplora backend.
	pub fn zmq_endpoint(&self) -> Option<&str> {
		self.zmq_endpoint.as_deref()
	}

	async fn fetch_tip(&self) -> anyhow::Result<BlockHeight> {
		match self.inner() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, .. } => {
				Ok(rpc.get_block_count().await? as BlockHeight)
			},
			ChainSourceClient::Esplora(client) => {
				Ok(client.get_height().await?)
			},
		}
	}

	pub async fn tip_ref(&self) -> anyhow::Result<BlockRef> {
		#[cfg(test)]
		if let Some(block_ref) = self.fixed_tip {
			return Ok(block_ref);
		}
		if let Some((block_ref, fetched_at)) = *self.tip_cache.read().await {
			if fetched_at.elapsed() < TIP_CACHE_TTL {
				return Ok(block_ref);
			}
		}
		let block_ref = self.tip_ref_uncached().await?;
		self.record_observed_tip(block_ref).await;
		Ok(block_ref)
	}

	pub async fn tip(&self) -> anyhow::Result<BlockHeight> {
		Ok(self.tip_ref().await?.height)
	}

	/// Store an observed tip as the current `tip_cache` entry.
	async fn record_observed_tip(&self, block_ref: BlockRef) {
		*self.tip_cache.write().await = Some((block_ref, Instant::now()));
	}

	/// Drop the cached tip and fee-rate values, forcing the next call to
	/// `tip()` or `update_fee_rates()` to round-trip the backend. Useful
	/// in tests that fabricate chain changes faster than the TTL so the
	/// next observation is deterministic without sleeping.
	pub async fn invalidate_caches(&self) {
		*self.tip_cache.write().await = None;
		*self.fee_rates_fetched_at.write().await = None;
	}

	/// The current tip, always round-tripping the backend instead of serving
	/// the `TIP_CACHE_TTL` cache. Used by the tip watcher, which only fetches
	/// when there is reason to believe the tip changed.
	pub(crate) async fn tip_ref_uncached(&self) -> anyhow::Result<BlockRef> {
		self.block_ref(self.fetch_tip().await?).await
	}

	/// Starts a [TipWatcher] tracking the chain tip of this source.
	///
	/// When this source has a ZMQ endpoint configured, block notifications
	/// wake the watcher and `poll_interval` becomes the reconcile interval;
	/// otherwise the tip is polled at `poll_interval`.
	pub async fn tip_watcher(
		self: &Arc<Self>,
		poll_interval: Duration,
	) -> anyhow::Result<TipWatcher> {
		#[cfg(all(feature = "bitcoind-rpc", not(target_arch = "wasm32")))]
		if let Some(zmq) = self.zmq_endpoint() {
			return TipWatcher::start_zmq(self.clone(), zmq, poll_interval).await;
		}
		TipWatcher::start_poll(self.clone(), poll_interval).await
	}

	pub async fn block_ref(&self, height: BlockHeight) -> anyhow::Result<BlockRef> {
		match self.inner() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, .. } => {
				let hash = rpc.get_block_hash(height as u64).await?;
				Ok(BlockRef { height, hash })
			},
			ChainSourceClient::Esplora(client) => {
				let hash = client.get_block_hash(height).await?;
				Ok(BlockRef { height, hash })
			},
		}
	}

	pub async fn block(&self, hash: BlockHash) -> anyhow::Result<Option<Block>> {
		let block = match self.inner() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, .. } => {
				match rpc.get_block(&hash).await {
					Ok(block) => Some(block),
					Err(e) if is_not_found(&e) => None,
					Err(e) => return Err(e.into()),
				}
			},
			ChainSourceClient::Esplora(client) => {
				client.get_block_by_hash(&hash).await?
			},
		};
		if let Some(block) = block {
			verify_bitcoin_block(&block, hash, self.network, None)?;
			Ok(Some(block))
		} else {
			Ok(None)
		}
	}

	/// Retrieves basic CPFP ancestry information of the given transaction. Confirmed transactions
	/// are ignored as they are not relevant to CPFP.
	pub async fn mempool_ancestor_info(&self, txid: Txid) -> anyhow::Result<MempoolAncestorInfo> {
		let mut result = MempoolAncestorInfo::new(txid);

		// TODO: Determine if any line of descendant transactions increase the effective fee rate
		//		 of the target txid.
		match self.inner() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, .. } => {
				let entry: rpc::json::GetMempoolEntryResult = rpc.call_raw(
					"getmempoolentry", &[serde_json::to_value(txid).expect("serializable")],
				).await?;
				let err = || anyhow!("missing weight parameter from getmempoolentry");

				result.total_fee = entry.fees.ancestor;
				result.total_weight = Weight::from_wu(entry.weight.ok_or_else(err)?) +
					Weight::from_vb(entry.ancestor_size).ok_or_else(err)?;
			},
			ChainSourceClient::Esplora(client) => {
				// We should first verify the transaction is in the mempool to maintain the same
				// behavior as Bitcoin Core
				let status = self.tx_status(txid).await?;
				if !matches!(status, TxStatus::Mempool) {
					return Err(anyhow!("{} is not in the mempool, status is {:?}", txid, status));
				}

				let mut info_map: HashMap<Txid, esplora_client::Tx> = HashMap::new();
				let mut set = HashSet::from([txid]);
				while !set.is_empty() {
					// Start requests asynchronously
					let requests = set.iter().filter_map(|txid| if info_map.contains_key(txid) {
						None
					} else {
						Some((txid, client.get_tx_info(&txid)))
					}).collect::<Vec<_>>();

					// Collect txids to be added to the set
					let mut next_set = HashSet::new();

					// Process each request, ignoring parents of confirmed transactions
					for (txid, request) in requests {
						let info = request.await?
							.ok_or_else(|| anyhow!("unable to retrieve tx info for {}", txid))?;
						if !info.status.confirmed {
							for vin in info.vin.iter() {
								next_set.insert(vin.txid);
							}
						}
						info_map.insert(*txid, info);
					}
					set = next_set;
				}
				// Calculate the total weight and fee of the unconfirmed ancestry
				for info in info_map.into_values().filter(|info| !info.status.confirmed) {
					result.total_fee += info.fee();
					result.total_weight += info.weight();
				}
			},
		}
		// Now calculate the effective fee rate of the package
		Ok(result)
	}

	/// For each provided outpoint, fetches the ID of any confirmed or unconfirmed in which the
	/// outpoint is spent.
	pub async fn txs_spending_inputs<T: IntoIterator<Item = OutPoint>>(
		&self,
		outpoints: T,
		#[cfg_attr(not(feature = "bitcoind-rpc"), allow(unused_variables))]
		block_scan_start: BlockHeight,
	) -> anyhow::Result<TxsSpendingInputsResult> {
		let mut res = TxsSpendingInputsResult::new();
		match self.inner() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { sync, .. } => {
				// We must offset the height to account for the fact we iterate using next_block()
				let start = block_scan_start.saturating_sub(1);
				let block_ref = self.block_ref(start).await?;
				let cp = CheckPoint::new(BlockId {
					height: block_ref.height,
					hash: block_ref.hash,
				});

				debug!("Scanning blocks for spent outpoints with bitcoind, starting at block height {}...", block_scan_start);
				let outpoint_set = outpoints.into_iter().collect::<HashSet<_>>();

				// `bdk_bitcoind_rpc::Emitter` is sync-only upstream, so the
				// scan loop runs inside `spawn_blocking` with the sync companion.
				let sync_client = sync.clone();
				let cp_for_blocking = cp.clone();
				let network = self.network;
				res = tokio::task::spawn_blocking(move || -> anyhow::Result<TxsSpendingInputsResult> {
					let mut res = res;
					let verifying = VerifyingBitcoindRpc::new(
						&sync_client,
						network,
						&cp_for_blocking,
						cp_for_blocking.height(),
					);
					let mut emitter = bdk_bitcoind_rpc::Emitter::new(
						&verifying,
						cp_for_blocking.clone(),
						cp_for_blocking.height(),
						bdk_bitcoind_rpc::NO_EXPECTED_MEMPOOL_TXS,
					);
					let allow_jump_to_start = (cp_for_blocking.height() > 0)
						.then_some(cp_for_blocking.height());
					let mut jumped = false;
					while let Some(em) = emitter.next_block()? {
						let jump = if !jumped { allow_jump_to_start } else { None };
						verify_emitted_bitcoin_block(
							&em.block,
							em.block_height(),
							em.checkpoint.hash(),
							em.connected_to(),
							network,
							jump,
						)?;
						jumped = true;
						if em.block_height() % 1000 == 0 {
							info!("Scanned for spent outpoints until block height {}", em.block_height());
						}
						for tx in &em.block.txdata {
							for txin in tx.input.iter() {
								if outpoint_set.contains(&txin.previous_output) {
									res.add(
										txin.previous_output.clone(),
										tx.compute_txid(),
										TxStatus::Confirmed(BlockRef {
											height: em.block_height(),
											hash: em.block.block_hash().clone(),
										}),
									);
									if res.map.len() == outpoint_set.len() {
										return Ok(res);
									}
								}
							}
						}
					}

					debug!("Finished scanning blocks for spent outpoints, now checking the mempool...");
					let mempool = emitter.mempool()?;
					for (tx, _last_seen) in &mempool.update {
						for txin in tx.input.iter() {
							if outpoint_set.contains(&txin.previous_output) {
								res.add(
									txin.previous_output.clone(),
									tx.compute_txid(),
									TxStatus::Mempool,
								);
								if res.map.len() == outpoint_set.len() {
									return Ok(res);
								}
							}
						}
					}
					debug!("Finished checking the mempool for spent outpoints");
					Ok(res)
				}).await.context("Emitter scan task panicked")??;
			},
			ChainSourceClient::Esplora(client) => {
				for outpoint in outpoints {
					let output_status = client.get_output_status(&outpoint.txid, outpoint.vout.into()).await?;

					if let Some(output_status) = output_status {
						if output_status.spent {
							let tx_status = {
								let status = output_status.status.expect("Status should be valid if an outpoint is spent");
								if status.confirmed {
									TxStatus::Confirmed(BlockRef {
										height: status.block_height.expect("Confirmed transaction missing block_height"),
										hash: status.block_hash.expect("Confirmed transaction missing block_hash"),
									})
								} else {
									TxStatus::Mempool
								}
							};
							let txid = output_status.txid.expect("Txid should be valid if an outpoint is spent");
							res.add(outpoint, txid, tx_status);
						}
					}
				}
			},
		}

		Ok(res)
	}

	pub async fn broadcast_tx(&self, tx: &Transaction) -> anyhow::Result<()> {
		match self.inner() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, .. } => {
				match rpc.send_raw_transaction(tx, None).await {
					Ok(_) => Ok(()),
					Err(e) if is_in_utxo_set(&e) => Ok(()),
					Err(e) => Err(e.into()),
				}
			},
			ChainSourceClient::Esplora(client) => {
				client.broadcast(tx).await?;
				Ok(())
			},
		}
	}

	pub async fn broadcast_package(&self, txs: &[impl Borrow<Transaction>]) -> Result<(), BroadcastError> {
		let package_order = txs.iter()
			.map(|t| t.borrow().compute_txid())
			.collect::<Vec<_>>();
		match self.inner() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, .. } => {
				let hexes: Vec<String> = txs.iter()
					.map(|t| bitcoin::consensus::encode::serialize_hex(t.borrow()))
					.collect();
				let res: rpc::SubmitPackageResult = rpc.call_raw("submitpackage", &[hexes.into()])
					.await
					.map_err(|e| BroadcastError::Other(e.to_string()))?;
				if res.package_msg != "success" {
					return Err(classify_submit_package_errors(
						&res.package_msg,
						res.tx_results.values().map(|t| (t.txid, t.error.as_deref())),
						&package_order,
					));
				}
				Ok(())
			},
			ChainSourceClient::Esplora(client) => {
				let txs = txs.iter().map(|t| t.borrow().clone()).collect::<Vec<_>>();
				let res = client.submit_package(&txs, None, None)
					.await
					.map_err(|e| BroadcastError::Other(e.to_string()))?;
				if res.package_msg != "success" {
					return Err(classify_submit_package_errors(
						&res.package_msg,
						res.tx_results.values().map(|t| (t.txid, t.error.as_deref())),
						&package_order,
					));
				}

				Ok(())
			},
		}
	}

	pub async fn get_tx(&self, txid: &Txid) -> anyhow::Result<Option<Transaction>> {
		let tx = match self.inner() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, .. } => {
				match rpc.get_raw_transaction_verbosity_zero(txid).await {
					Ok(tx) => Some(tx.0),
					Err(e) if is_not_found(&e) => None,
					Err(e) => return Err(e.into()),
				}
			},
			ChainSourceClient::Esplora(client) => {
				client.get_tx(txid).await?
			},
		};
		if let Some(tx) = tx {
			let got = tx.compute_txid();
			if got != *txid {
				bail!("chain source served transaction {} for transaction {}", got, txid);
			}
			Ok(Some(tx))
		} else {
			Ok(None)
		}
	}

	/// Returns the block height the tx is confirmed in, if any.
	pub async fn tx_confirmed(&self, txid: Txid) -> anyhow::Result<Option<BlockHeight>> {
		Ok(self.tx_status(txid).await?.confirmed_height())
	}

	/// Returns the status of the given transaction, including the block height if it is confirmed
	pub async fn tx_status(&self, txid: Txid) -> anyhow::Result<TxStatus> {
		match self.inner() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, .. } => bitcoind_tx_status(rpc, txid, self.network).await,
			ChainSourceClient::Esplora(esplora) => {
				match esplora.get_tx_info(&txid).await? {
					Some(info) => match (info.status.block_height, info.status.block_hash) {
						(Some(block_height), Some(block_hash)) => Ok(TxStatus::Confirmed(BlockRef {
							height: block_height,
							hash: block_hash,
						} )),
						_ => Ok(TxStatus::Mempool),
					},
					None => Ok(TxStatus::NotFound),
				}
			},
		}
	}

	#[allow(unused)]
	pub async fn txout_value(&self, outpoint: &OutPoint) -> anyhow::Result<Amount> {
		let tx = self.get_tx(&outpoint.txid).await?
			.with_context(|| format!("tx {} unknown", outpoint.txid))?;
		Ok(tx.output.get(outpoint.vout as usize).context("outpoint vout out of range")?.value)
	}

	/// Whether `outpoint` has been spent by a transaction that is confirmed, i.e.
	/// whether any transaction spending it can still be mined.
	///
	/// A spend sitting only in the mempool reports `false`: it can still be
	/// replaced, so it decides nothing.
	///
	/// The caller must know `outpoint`'s own transaction is confirmed. `gettxout`
	/// reads the confirmed utxo set, so it cannot tell an output spent on-chain
	/// apart from one whose transaction has yet to be mined.
	pub async fn outpoint_spent_confirmed(&self, outpoint: OutPoint) -> anyhow::Result<bool> {
		match self.inner() {
			#[cfg(feature = "bitcoind-rpc")]
			ChainSourceClient::Bitcoind { rpc, .. } => {
				// `include_mempool: false` keeps a mempool-only spend out of the
				// answer: the output stays in the confirmed set until its spender is
				// mined.
				let utxo = rpc.try_get_tx_out(outpoint, false).await
					.with_context(|| format!("gettxout {} failed", outpoint))?;
				Ok(utxo.is_none())
			},
			ChainSourceClient::Esplora(client) => {
				let status = client.get_output_status(&outpoint.txid, outpoint.vout as u64).await
					.with_context(|| format!("outspend lookup for {} failed", outpoint))?;
				Ok(status.is_some_and(|s| {
					s.spent && s.status.is_some_and(|s| s.confirmed)
				}))
			},
		}
	}

	/// Gets the current fee rates from the chain source, falling back to user-specified values if
	/// necessary.
	///
	/// No-ops if a previous successful call ran within `FEE_RATES_CACHE_TTL`.
	/// The fallback path overwrites the cached rates but deliberately does
	/// not advance the cache timestamp, so the next call retries the backend
	/// instead of serving the fallback for another full TTL.
	pub async fn update_fee_rates(&self, fallback_fee: Option<FeeRate>) -> anyhow::Result<()> {
		if let Some(fetched_at) = *self.fee_rates_fetched_at.read().await {
			if fetched_at.elapsed() < FEE_RATES_CACHE_TTL {
				return Ok(());
			}
		}
		let (fee_rates, used_fallback) = match (self.fetch_fee_rates().await, fallback_fee) {
			(Ok(fee_rates), _) => (fee_rates, false),
			(Err(e), None) => return Err(e),
			(Err(e), Some(fallback)) => {
				warn!("Error getting fee rates, falling back to {} sat/vB: {}",
					fallback.to_sat_per_vb_ceil(), e,
				);
				(FeeRates { fast: fallback, regular: fallback, slow: fallback }, true)
			}
		};

		*self.fee_rates.write().await = fee_rates;
		if !used_fallback {
			*self.fee_rates_fetched_at.write().await = Some(Instant::now());
		}
		Ok(())
	}
}

impl TipSource for ChainSource {
	async fn tip_ref(&self) -> anyhow::Result<BlockRef> {
		let block_ref = ChainSource::tip_ref_uncached(self).await?;
		// The tip watcher observes new blocks before any subscriber
		// reacts. Refresh `tip_cache` here so callers of `tip()` cannot
		// serve a height older than what the watcher already knows.
		self.record_observed_tip(block_ref).await;
		Ok(block_ref)
	}
}

/// Computes a Bitcoin block's merkle root, returning `None` for an empty block
/// or a mutated merkle tree with duplicate adjacent hashes at any level
/// (CVE-2012-2459).
fn bitcoin_merkle_root(block: &Block) -> Option<bitcoin::TxMerkleNode> {
	bitcoin_ext::checked_merkle_root(block)
}

fn has_bitcoin_witness_commitment(block: &Block) -> bool {
	const MAGIC: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
	block.txdata.first().is_some_and(|cb| {
		cb.is_coinbase() && cb.output.iter().any(|o| {
			let b = o.script_pubkey.as_bytes();
			b.len() >= 38 && b[..6] == MAGIC
		})
	})
}

/// BIP34 (coinbase block-height) activation height for `network`.
fn bip34_activation_height(network: Network) -> u64 {
	match network {
		Network::Bitcoin => 227_931,
		Network::Testnet => 21_111,
		_ => 1,
	}
}

/// Decodes the BIP34 coinbase height from `block`, handling both `OP_1`..`OP_16`
/// (heights 1..=16) and minimally-encoded script numbers (heights 0 and >= 17).
fn coinbase_height(block: &Block) -> Option<u64> {
	if block.header.version < bitcoin::block::Version::TWO {
		return None;
	}
	let cb = block.coinbase()?;
	let input = cb.input.first()?;
	match input.script_sig.instructions_minimal().next()?.ok()? {
		bitcoin::script::Instruction::PushBytes(b) => {
			let h = bitcoin::script::read_scriptint(b.as_bytes()).ok()?;
			u64::try_from(h).ok()
		},
		bitcoin::script::Instruction::Op(op) => {
			let byte = op.to_u8();
			if (0x51..=0x60).contains(&byte) {
				Some(u64::from(byte - 0x50))
			} else {
				None
			}
		},
	}
}

/// SegWit (BIP141) activation height for `network`.
///
/// Bitcoin Core 0.13.1+ miners wrote coinbase witness commitments before
/// activation without adding a coinbase witness nonce, so the stripped-witness
/// check applies only once SegWit is active.
fn segwit_activation_height(network: Network) -> u64 {
	match network {
		Network::Bitcoin => 481_824,
		Network::Testnet => 834_624,
		_ => 1,
	}
}

/// Whether SegWit (BIP141) is active for `block` on `network`.
///
/// Regtest, Signet, and Testnet4 activate SegWit from block 1 (every
/// non-genesis block), so height 1..=16 blocks with `OP_1`..`OP_16` coinbase
/// encodings are handled without relying on `bip34_block_height()`. On
/// Mainnet and Testnet3, BIP34 activated well before SegWit (227,931 / 21,111
/// vs 481,824 / 834,624), so every post-SegWit block carries a multi-byte
/// BIP34 height push; if either an explicit `height` or the coinbase's BIP34
/// height is at or above activation, post-activation rules apply.
fn segwit_active_for(block: &Block, network: Network, height: Option<BlockHeight>) -> bool {
	let activation = segwit_activation_height(network);
	if activation <= 1 {
		return match height {
			Some(h) => u64::from(h) >= activation,
			None => block.block_hash() != genesis_block(network).block_hash(),
		};
	}
	let bip34 = coinbase_height(block);
	match (height.map(u64::from), bip34) {
		(Some(h), Some(b)) => h.max(b) >= activation,
		(Some(h), None) => h >= activation,
		(None, Some(b)) => b >= activation,
		(None, None) => false,
	}
}

/// Checks that `block` hashes to `expected`, its transactions match its
/// header's merkle root (rejecting CVE-2012-2459 mutations), its BIP34
/// coinbase height matches `height` once BIP34 is active on `network` (and
/// height 0 matches the network genesis block), and its SegWit witness
/// commitment matches (rejecting any witness data before SegWit activation
/// and rejecting stripped witnesses once SegWit is active).
pub(crate) fn verify_bitcoin_block(
	block: &Block,
	expected: BlockHash,
	network: Network,
	height: Option<BlockHeight>,
) -> anyhow::Result<()> {
	let got = block.block_hash();
	if got != expected {
		bail!("chain source served block {} for block {}", got, expected);
	}
	if bitcoin_merkle_root(block) != Some(block.header.merkle_root) {
		bail!("chain source served block {} with transactions its header does not commit to", expected);
	}
	if let Some(h) = height {
		let h_u64 = u64::from(h);
		if h == 0 {
			let genesis = genesis_block(network).block_hash();
			if expected != genesis {
				bail!(
					"chain source served block {} at height 0 (expected genesis {})",
					expected, genesis,
				);
			}
		} else if h_u64 >= bip34_activation_height(network) {
			let cb_height = coinbase_height(block);
			if cb_height != Some(h_u64) {
				bail!(
					"chain source served block {} with coinbase height {:?} for height {}",
					expected, cb_height, h,
				);
			}
		}
	}
	let has_input_witness = block.txdata.iter().any(|tx| tx.input.iter().any(|i| !i.witness.is_empty()));
	if !segwit_active_for(block, network, height) {
		if has_input_witness {
			bail!("chain source served pre-SegWit block {} with unexpected witness data", expected);
		}
		return Ok(());
	}
	if has_bitcoin_witness_commitment(block) && block.txdata[0].input[0].witness.is_empty() {
		bail!("chain source served block {} with stripped coinbase witness", expected);
	}
	if !block.check_witness_commitment() {
		bail!("chain source served block {} with invalid witness commitment", expected);
	}
	Ok(())
}

/// Checks an emitted Bitcoin block's full cryptographic integrity and strict
/// single-block header linkage to `connected_to`, refusing any skipped height
/// or broken `prev_blockhash`.
///
/// When `allow_jump_to_start` is `Some(start)`, a single jump from the network
/// genesis checkpoint directly to `start` is permitted (used when a range scan
/// restarts at its start height after that starting checkpoint was reorged out).
#[cfg_attr(not(feature = "bitcoind-rpc"), allow(dead_code))]
pub(crate) fn verify_emitted_bitcoin_block(
	block: &Block,
	height: BlockHeight,
	expected: BlockHash,
	connected_to: BlockId,
	network: Network,
	allow_jump_to_start: Option<BlockHeight>,
) -> anyhow::Result<()> {
	verify_bitcoin_block(block, expected, network, Some(height))?;
	if height == 0 {
		if connected_to.height != 0 || connected_to.hash != expected {
			bail!(
				"chain source broke genesis linkage: height 0 block {} connected to {}:{}",
				expected, connected_to.height, connected_to.hash,
			);
		}
		return Ok(());
	}
	if connected_to.height.checked_add(1) == Some(height) {
		if block.header.prev_blockhash != connected_to.hash {
			bail!(
				"chain source broke header linkage: block {} at height {} has prev_blockhash {}, expected {}",
				expected, height, block.header.prev_blockhash, connected_to.hash,
			);
		}
		return Ok(());
	}
	if allow_jump_to_start == Some(height)
		&& connected_to.height == 0
		&& connected_to.hash == genesis_block(network).block_hash()
	{
		return Ok(());
	}
	bail!(
		"chain source skipped blocks: block {} at height {} connected to height {} ({})",
		expected, height, connected_to.height, connected_to.hash,
	);
}

#[cfg(feature = "bitcoind-rpc")]
#[derive(Default)]
struct VerifyingRpcState {
	known_heights: HashMap<BlockHash, BlockHeight>,
	hash_at_height: HashMap<BlockHash, BlockHeight>,
	next_expected: Option<(BlockHeight, BlockHash, BlockHash)>,
}

/// Sync `RpcApi` wrapper for `bdk_bitcoind_rpc::Emitter` that verifies block
/// metadata (`get_block_info`), block hashes (`get_block_hash`), raw blocks
/// (`get_block`), and raw mempool transactions (`get_raw_transaction`) before
/// `Emitter` updates checkpoints or its mempool snapshot.
#[cfg(feature = "bitcoind-rpc")]
pub(crate) struct VerifyingBitcoindRpc<'a, C> {
	inner: &'a C,
	network: Network,
	start_height: BlockHeight,
	state: std::sync::Mutex<VerifyingRpcState>,
}

#[cfg(feature = "bitcoind-rpc")]
impl<'a, C> VerifyingBitcoindRpc<'a, C> {
	pub(crate) fn new(
		inner: &'a C,
		network: Network,
		initial_cp: &CheckPoint,
		start_height: BlockHeight,
	) -> Self {
		let mut known_heights = HashMap::new();
		for cp in initial_cp.iter() {
			known_heights.insert(cp.hash(), cp.height());
		}
		Self {
			inner,
			network,
			start_height,
			state: std::sync::Mutex::new(VerifyingRpcState {
				known_heights,
				..Default::default()
			}),
		}
	}
}

#[cfg(feature = "bitcoind-rpc")]
impl<C: rpc::RpcApi> rpc::RpcApi for VerifyingBitcoindRpc<'_, C> {
	fn call<T: for<'b> serde::de::Deserialize<'b>>(
		&self, cmd: &str, args: &[serde_json::Value],
	) -> Result<T, rpc::Error> {
		self.inner.call(cmd, args)
	}

	fn get_block_hash(&self, height: u64) -> Result<BlockHash, rpc::Error> {
		let hash = self.inner.get_block_hash(height)?;
		let genesis = genesis_block(self.network).block_hash();
		if height == 0 && hash != genesis {
			return Err(rpc::Error::ReturnedError(format!(
				"chain source served genesis hash {} (expected {})", hash, genesis,
			)));
		}
		if height > 0 && hash == genesis {
			return Err(rpc::Error::ReturnedError(format!(
				"chain source served genesis hash {} at height {}", hash, height,
			)));
		}
		if let Ok(h) = BlockHeight::try_from(height) {
			let mut st = self.state.lock().expect("verifying rpc state");
			if st.next_expected.is_some_and(|(prev_h, prev_hash, _)| prev_h == h && prev_hash != hash) {
				st.next_expected = None;
			}
			st.hash_at_height.insert(hash, h);
		}
		Ok(hash)
	}

	fn get_block_info(&self, hash: &BlockHash) -> Result<rpc::json::GetBlockResult, rpc::Error> {
		let res = self.inner.get_block_info(hash)?;
		if res.hash != *hash {
			return Err(rpc::Error::ReturnedError(format!(
				"chain source served block info {} for block {}", res.hash, hash,
			)));
		}
		let height = BlockHeight::try_from(res.height).map_err(|_| {
			rpc::Error::ReturnedError(format!(
				"chain source served out-of-range height {} for block {}", res.height, hash,
			))
		})?;
		let genesis = genesis_block(self.network).block_hash();
		if height == 0 && *hash != genesis {
			return Err(rpc::Error::ReturnedError(format!(
				"chain source served non-genesis block {} at height 0", hash,
			)));
		}
		if height > 0 && res.previousblockhash.is_none() {
			return Err(rpc::Error::ReturnedError(format!(
				"chain source served block {} at height {} without previousblockhash", hash, height,
			)));
		}
		let mut st = self.state.lock().expect("verifying rpc state");
		if res.confirmations < 0 {
			st.next_expected = None;
			return Ok(res);
		}
		if let Some(&expected_h) = st.known_heights.get(hash) && height != expected_h {
			return Err(rpc::Error::ReturnedError(format!(
				"chain source served height {} for known block {} (expected {})",
				height, hash, expected_h,
			)));
		}
		if let Some(&expected_h) = st.hash_at_height.get(hash) && height != expected_h {
			return Err(rpc::Error::ReturnedError(format!(
				"chain source served height {} for block {} fetched at height {}",
				height, hash, expected_h,
			)));
		}
		if let Some((prev_h, prev_hash, expected_next)) = st.next_expected
			&& *hash == expected_next
			&& (prev_h.checked_add(1) != Some(height) || res.previousblockhash != Some(prev_hash))
		{
			return Err(rpc::Error::ReturnedError(format!(
				"chain source broke block progression: {} at height {} (prev {:?}) does not follow {} at height {}",
				hash, height, res.previousblockhash, prev_hash, prev_h,
			)));
		}
		st.known_heights.insert(*hash, height);
		st.next_expected = if height >= self.start_height {
			res.nextblockhash.map(|next| (height, *hash, next))
		} else {
			None
		};
		Ok(res)
	}

	fn get_block(&self, hash: &BlockHash) -> Result<Block, rpc::Error> {
		let block = self.inner.get_block(hash)?;
		let got = block.block_hash();
		if got != *hash {
			return Err(rpc::Error::ReturnedError(format!(
				"chain source served block {} for block {}", got, hash,
			)));
		}
		Ok(block)
	}

	fn get_raw_transaction(
		&self,
		txid: &Txid,
		block_hash: Option<&BlockHash>,
	) -> Result<Transaction, rpc::Error> {
		let tx = self.inner.get_raw_transaction(txid, block_hash)?;
		let got = tx.compute_txid();
		if got != *txid {
			return Err(rpc::Error::ReturnedError(format!(
				"chain source served transaction {} for txid {}", got, txid,
			)));
		}
		Ok(tx)
	}
}

// ----- bitcoind-rpc feature-gated helpers ---------------------------------

/// Inspect upstream `bitcoind-async-client` JSON-RPC errors for the
/// "transaction not found" code. Mirrors the sync-side `BitcoinRpcErrorExt`
/// in `bitcoin_ext::rpc`.
#[cfg(feature = "bitcoind-rpc")]
fn is_not_found(e: &BitcoindClientError) -> bool {
	matches!(e, BitcoindClientError::Server(c, _) if *c == RPC_INVALID_ADDRESS_OR_KEY)
}

/// Inspect upstream errors for the "already in utxo set" code.
#[cfg(feature = "bitcoind-rpc")]
fn is_in_utxo_set(e: &BitcoindClientError) -> bool {
	matches!(e, BitcoindClientError::Server(c, _) if *c == RPC_VERIFY_ALREADY_IN_UTXO_SET)
}

/// `getrawtransaction` + `getblockheader` (+ verified block inclusion) to
/// determine whether a txid is confirmed, in the mempool, or unknown.
#[cfg(feature = "bitcoind-rpc")]
async fn bitcoind_tx_status(
	rpc: &BitcoindClient, txid: Txid, network: Network,
) -> anyhow::Result<TxStatus> {
	let res: Result<rpc::GetRawTransactionResult, _> = rpc.call_raw(
		"getrawtransaction",
		&[serde_json::to_value(txid).expect("serializable"), true.into()],
	).await;
	let info = match res {
		Ok(info) => info,
		Err(e) if is_not_found(&e) => return Ok(TxStatus::NotFound),
		Err(e) => return Err(e.into()),
	};
	if info.txid != txid {
		bail!("chain source served transaction {} for txid {}", info.txid, txid);
	}
	let decoded: Transaction = bitcoin::consensus::deserialize(&info.hex)
		.with_context(|| format!("chain source served undecodable transaction hex for txid {}", txid))?;
	let got_txid = decoded.compute_txid();
	if got_txid != txid {
		bail!("chain source served transaction hex {} for txid {}", got_txid, txid);
	}
	let Some(hash) = info.blockhash else {
		return Ok(TxStatus::Mempool);
	};
	let header: rpc::json::GetBlockHeaderResult = rpc.call_raw(
		"getblockheader",
		&[serde_json::to_value(hash).expect("serializable"), true.into()],
	).await?;
	if header.hash != hash {
		bail!("chain source served block header {} for block {}", header.hash, hash);
	}
	if header.confirmations > 0 {
		let height = BlockHeight::try_from(header.height)
			.with_context(|| format!("chain source served out-of-range height {} for block {}", header.height, hash))?;
		let active_hash = rpc.get_block_hash(u64::from(height)).await?;
		if active_hash != hash {
			bail!(
				"chain source reported confirmed block {} at height {} (active chain has {})",
				hash, height, active_hash,
			);
		}
		let block = rpc.get_block(&hash).await?;
		verify_bitcoin_block(&block, hash, network, Some(height))?;
		if !block.txdata.iter().any(|t| t.compute_txid() == txid) {
			bail!("chain source claimed tx {} is in block {}, which does not contain it", txid, hash);
		}
		return Ok(TxStatus::Confirmed(BlockRef { height, hash }));
	}
	// Its block was reorged out: the transaction index still finds it there,
	// but it waits in the mempool only if the mempool took it back.
	let entry: Result<serde_json::Value, _> = rpc.call_raw(
		"getmempoolentry", &[serde_json::to_value(txid).expect("serializable")],
	).await;
	match entry {
		Ok(_) => Ok(TxStatus::Mempool),
		Err(e) if is_not_found(&e) => Ok(TxStatus::NotFound),
		Err(e) => Err(e.into()),
	}
}

/// The [FeeRates] struct represents the fee rates for transactions categorized by speed or urgency.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FeeRates {
	/// The fee for fast transactions (higher cost, lower time delay).
	pub fast: FeeRate,
	/// The fee for standard-priority transactions.
	pub regular: FeeRate,
	/// The fee for slower transactions (lower cost, higher time delay).
	pub slow: FeeRate,
}

/// Contains the fee information for an unconfirmed transaction found in the mempool.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MempoolAncestorInfo {
	/// The ID of the transaction that was queried.
	pub txid: Txid,
	/// The total fee of this transaction and all of its unconfirmed ancestors. If the transaction
	/// is to be replaced, the total fees of the published package MUST exceed this.
	pub total_fee: Amount,
	/// The total weight of this transaction and all of its unconfirmed ancestors.
	pub total_weight: Weight,
}

impl MempoolAncestorInfo {
	pub fn new(txid: Txid) -> Self {
		Self {
			txid,
			total_fee: Amount::ZERO,
			total_weight: Weight::ZERO,
		}
	}

	pub fn effective_fee_rate(&self) -> Option<FeeRate> {
		FeeRate::from_amount_and_weight_ceil(self.total_fee, self.total_weight)
	}
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TxsSpendingInputsResult {
	pub map: HashMap<OutPoint, (Txid, TxStatus)>,
}

impl TxsSpendingInputsResult {
	pub fn new() -> Self {
		Self { map: HashMap::new() }
	}

	pub fn add(&mut self, outpoint: OutPoint, txid: Txid, status: TxStatus) {
		self.map.insert(outpoint, (txid, status));
	}

	pub fn get(&self, outpoint: &OutPoint) -> Option<&(Txid, TxStatus)> {
		self.map.get(outpoint)
	}

	pub fn confirmed_txids(&self) -> impl Iterator<Item = (Txid, BlockRef)> + '_ {
		self.map
			.iter()
			.filter_map(|(_, (txid, status))| {
				match status {
					TxStatus::Confirmed(block) => Some((*txid, *block)),
					_ => None,
				}
			})
	}

	pub fn mempool_txids(&self) -> impl Iterator<Item = Txid> + '_ {
		self.map
			.iter()
			.filter(|(_, (_, status))| matches!(status, TxStatus::Mempool))
			.map(|(_, (txid, _))| *txid)
	}
}

/// Classified failure modes when broadcasting a transaction package.
///
/// The reject reasons covered by the typed variants are stable Bitcoin Core mempool policy
/// constants (`txn-already-known`, `bad-txns-inputs-missingorspent`, `insufficient fee, rejecting
/// replacement`). Esplora forwards bitcoind's reject reasons verbatim, so the same matching works
/// for both backends.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum BroadcastError {
	/// The transaction is already in the mempool. Treated as success for retry-safety.
	#[error("transaction already known to the mempool")]
	AlreadyKnown,
	/// Inputs are missing or already spent — typically a conflicting replacement is in the mempool.
	#[error("transaction inputs are missing or already spent")]
	MissingOrSpentInputs,
	/// The replacement fee is insufficient under RBF policy.
	#[error("insufficient fee, rejecting replacement")]
	InsufficientReplacementFee,
	/// Any other failure (unrecognized reject reason, RPC/transport error, etc.).
	#[error("{0}")]
	Other(String),
}

impl BroadcastError {
	/// True if the error means the transaction (or an equivalent one) is already known to the
	/// network — i.e., not a sign that our transaction is invalid.
	pub fn is_mempool_conflict(&self) -> bool {
		matches!(
			self,
			BroadcastError::AlreadyKnown
				| BroadcastError::MissingOrSpentInputs
				| BroadcastError::InsufficientReplacementFee,
		)
	}
}

fn classify_submit_package_errors<'a>(
	package_msg: &str,
	tx_results: impl Iterator<Item = (Txid, Option<&'a str>)>,
	package_order: &[Txid],
) -> BroadcastError {
	// `submitpackage` returns tx_results keyed (and thus iterated) by wtxid, not in
	// package order. Within a package, rejections only cascade downstream: when an
	// ancestor is rejected, every descendant necessarily fails with
	// bad-txns-inputs-missingorspent because the output it spends never came into
	// existence.
	let mut results: Vec<(Txid, Option<&'a str>)> = tx_results.collect();
	results.sort_by_key(|(txid, _)| {
		package_order.iter().position(|t| t == txid).unwrap_or(usize::MAX)
	});

	let mut saw_already_known = false;
	let mut root_cause = None;
	for (_, err) in &results {
		if let Some(err) = err {
			if err.contains("txn-already-known") {
				// Effectively success for this tx; keep looking for a real failure.
				saw_already_known = true;
				continue;
			}
			root_cause = Some(*err);
			break;
		} else {
			continue;
		}
	}

	match root_cause {
		Some(e) if e.contains("bad-txns-inputs-missingorspent") => {
			BroadcastError::MissingOrSpentInputs
		},
		Some(e) if e.contains("insufficient fee, rejecting replacement") => {
			BroadcastError::InsufficientReplacementFee
		},
		Some(_) => {
			let combined = results.iter()
				.map(|(txid, e)| format!("tx {}: {}", txid, e.unwrap_or("(no error)")))
				.collect::<Vec<_>>()
				.join(", ");
			BroadcastError::Other(format!("msg: '{}', errors: [{}]", package_msg, combined))
		},
		None if saw_already_known => BroadcastError::AlreadyKnown,
		None => BroadcastError::Other(format!("msg: '{}', no tx errors", package_msg)),
	}
}

#[cfg(test)]
mod test {
	use super::*;
	use std::str::FromStr;

	#[cfg(feature = "arca")]
	#[test]
	fn testnet5_esplora_https_returns_connection_error() {
		assert!(TESTNET5.check_esplora("https://127.0.0.1:1").is_err());
	}

	#[test]
	fn testnet5_parent_is_distinct_from_testnet4() {
		assert_eq!(TESTNET5.name, "testnet5");
		assert_eq!(TESTNET5.magic.to_be_bytes(), *b"FIVE");
		assert_eq!(TESTNET5.p2p_port, 18353);
		// The serialized genesis header from BIP 95.
		let header: bitcoin::block::Header = bitcoin::consensus::encode::deserialize_hex(concat!(
			"00c030220000000000000000000000000000000000000000000000000000000000000000",
			"8de2a6b556ecb56779c34481ede767f09b2ae214f37ab1ad34085b5cb699588c91ebf76affff0f1a31913d65",
		)).unwrap();
		assert_eq!(TESTNET5.pow_limit_bits, header.bits.to_consensus());
		TESTNET5.check_genesis(&header.block_hash().to_string()).unwrap();
		let wrong = genesis_block(Network::Testnet4).block_hash().to_string();
		assert!(TESTNET5.check_genesis(&wrong).unwrap_err().is::<GenesisMismatch>());
		assert!(TESTNET5.check_genesis("").is_err());
	}

	#[test]
	fn classify_package_errors_attributes_root_cause_in_package_order() {
		let parent = Txid::from_str(
			"1111111111111111111111111111111111111111111111111111111111111111").unwrap();
		let child = Txid::from_str(
			"2222222222222222222222222222222222222222222222222222222222222222").unwrap();
		let order = [parent, child];

		// Only the child fails: its own (non-package) input is spent. This is the
		// genuine dead-CPFP case and must classify as MissingOrSpentInputs.
		let res = classify_submit_package_errors("transaction failed", [
			(parent, None),
			(child, Some("bad-txns-inputs-missingorspent")),
		].into_iter(), &order);
		assert_eq!(res, BroadcastError::MissingOrSpentInputs);

		// The parent fails for an unrelated reason; the child's missingorspent is only
		// the cascade of the parent never existing. The parent's error is the root
		// cause, so this must NOT classify as MissingOrSpentInputs. Results are fed in
		// wtxid order (child first) to mimic submitpackage's map ordering.
		let res = classify_submit_package_errors("transaction failed", [
			(child, Some("bad-txns-inputs-missingorspent")),
			(parent, Some("version")),
		].into_iter(), &order);
		assert!(matches!(res, BroadcastError::Other(_)), "got {:?}", res);

		// The parent being already known is success for the parent, not the root
		// cause: the child's failure must win over it.
		let res = classify_submit_package_errors("transaction failed", [
			(parent, Some("txn-already-known")),
			(child, Some("bad-txns-inputs-missingorspent")),
		].into_iter(), &order);
		assert_eq!(res, BroadcastError::MissingOrSpentInputs);

		// Everything already known: the package is effectively in the mempool.
		let res = classify_submit_package_errors("transaction failed", [
			(parent, Some("txn-already-known")),
			(child, Some("txn-already-known")),
		].into_iter(), &order);
		assert_eq!(res, BroadcastError::AlreadyKnown);

		// RBF rejection on the child with a clean parent.
		let res = classify_submit_package_errors("transaction failed", [
			(parent, None),
			(child, Some("insufficient fee, rejecting replacement")),
		].into_iter(), &order);
		assert_eq!(res, BroadcastError::InsufficientReplacementFee);

		// No per-tx errors at all: fall back to the package message.
		let res = classify_submit_package_errors("package-mempool-limits", [
			(parent, None),
			(child, None),
		].into_iter(), &order);
		assert!(matches!(res, BroadcastError::Other(ref s) if s.contains("package-mempool-limits")));
	}

	#[tokio::test]
	async fn esplora_block_and_tx_verify_hashes_and_merkle_root() {
		use std::io::{BufRead, BufReader, Write};
		use std::sync::{Arc, Mutex};
		use bitcoin::block::{Header, Version};
		use bitcoin::hashes::Hash;
		use bitcoin::{CompactTarget, ScriptBuf, Sequence, TxIn, TxOut, Witness};

		let mk_tx = |tag: u8| Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::null(),
				script_sig: ScriptBuf::from_bytes(vec![0x01, tag]),
				sequence: Sequence::MAX,
				witness: Witness::new(),
			}],
			output: vec![TxOut {
				value: Amount::from_sat(1_000),
				script_pubkey: ScriptBuf::new(),
			}],
		};
		let tx0 = mk_tx(1);
		let tx1 = mk_tx(2);
		let tx2 = mk_tx(3);
		let mut block_a = Block {
			header: Header {
				version: Version::TWO,
				prev_blockhash: BlockHash::all_zeros(),
				merkle_root: bitcoin::TxMerkleNode::all_zeros(),
				time: 100,
				bits: CompactTarget::from_consensus(0x207fffff),
				nonce: 0,
			},
			txdata: vec![tx0.clone(), tx1.clone(), tx2.clone()],
		};
		block_a.header.merkle_root = bitcoin_merkle_root(&block_a).unwrap();
		let hash_a = block_a.block_hash();

		let mut block_b = block_a.clone();
		block_b.header.nonce = 1;
		let hash_b = block_b.block_hash();
		assert_ne!(hash_a, hash_b);

		let mut tampered_block = block_a.clone();
		tampered_block.txdata.pop();
		assert_eq!(tampered_block.block_hash(), hash_a);

		let mut mutated_block = block_a.clone();
		mutated_block.txdata.push(tx2.clone());
		assert_eq!(mutated_block.block_hash(), hash_a);

		let genesis_hash = genesis_block(Network::Regtest).block_hash().to_string();
		let raw_block_body: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(bitcoin::consensus::serialize(&block_a)));
		let raw_tx_body: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(bitcoin::consensus::serialize(&tx0)));
		let rb_srv = raw_block_body.clone();
		let rt_srv = raw_tx_body.clone();

		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { break };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut request_line = String::new();
				if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
					continue;
				}
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
					}
				}
				let path = request_line.split_whitespace().nth(1).unwrap_or("");
				let body: Vec<u8> = if path == "/block-height/0" {
					genesis_hash.as_bytes().to_vec()
				} else if path.ends_with("/raw") && path.starts_with("/block/") {
					rb_srv.lock().unwrap().clone()
				} else if path.ends_with("/raw") && path.starts_with("/tx/") {
					rt_srv.lock().unwrap().clone()
				} else {
					let _ = write!(stream, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
					continue;
				};
				let header = format!(
					"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
					body.len(),
				);
				let _ = stream.write_all(header.as_bytes());
				let _ = stream.write_all(&body);
			}
		});

		let source = ChainSource::new(
			ChainSourceSpec::Esplora { url },
			Network::Regtest,
			None,
			#[cfg(feature = "socks5-proxy")]
			None,
		).await.unwrap();

		// Valid block and transaction are accepted.
		assert_eq!(source.block(hash_a).await.unwrap().unwrap().block_hash(), hash_a);
		assert_eq!(source.get_tx(&tx0.compute_txid()).await.unwrap().unwrap().compute_txid(), tx0.compute_txid());

		// Wrong block hash is refused.
		*raw_block_body.lock().unwrap() = bitcoin::consensus::serialize(&block_b);
		assert!(source.block(hash_a).await.is_err());

		// Tampered tx body under matching header is refused.
		*raw_block_body.lock().unwrap() = bitcoin::consensus::serialize(&tampered_block);
		assert!(source.block(hash_a).await.is_err());

		// CVE-2012-2459 duplicated-tail block under matching header is refused.
		*raw_block_body.lock().unwrap() = bitcoin::consensus::serialize(&mutated_block);
		assert!(source.block(hash_a).await.is_err());

		// Retry with genuine block succeeds.
		*raw_block_body.lock().unwrap() = bitcoin::consensus::serialize(&block_a);
		assert_eq!(source.block(hash_a).await.unwrap().unwrap().block_hash(), hash_a);

		// Wrong txid is refused, then genuine tx succeeds.
		*raw_tx_body.lock().unwrap() = bitcoin::consensus::serialize(&tx1);
		assert!(source.get_tx(&tx0.compute_txid()).await.is_err());
		*raw_tx_body.lock().unwrap() = bitcoin::consensus::serialize(&tx0);
		assert_eq!(source.get_tx(&tx0.compute_txid()).await.unwrap().unwrap().compute_txid(), tx0.compute_txid());
	}

	#[test]
	fn verify_bitcoin_block_accepts_genesis_and_segwit_and_rejects_stripped_witnesses() {
		use bitcoin::block::{Header, Version};
		use bitcoin::hashes::Hash;
		use bitcoin::{CompactTarget, ScriptBuf, Sequence, TxIn, TxOut, Witness};

		// Known-good genesis blocks across mainnet, testnet, and regtest.
		for (net, expected_hash) in [
			(Network::Bitcoin, "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"),
			(Network::Testnet, "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"),
			(Network::Regtest, "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"),
		] {
			let g = genesis_block(net);
			assert_eq!(g.block_hash().to_string(), expected_hash);
			verify_bitcoin_block(&g, g.block_hash(), net, Some(0)).unwrap();
			verify_bitcoin_block(&g, g.block_hash(), net, None).unwrap();
		}

		let make_segwit_block = |height: i64, extra_txs: Vec<Transaction>| -> Block {
			let nonce = [0u8; 32];
			let mut cb_wit = Witness::new();
			cb_wit.push(nonce);
			let script_sig = bitcoin::script::Builder::new().push_int(height).into_script();
			let mut coinbase = Transaction {
				version: bitcoin::transaction::Version::TWO,
				lock_time: bitcoin::absolute::LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::null(),
					script_sig,
					sequence: Sequence::MAX,
					witness: cb_wit,
				}],
				output: vec![TxOut {
					value: Amount::from_sat(50_0000_0000),
					script_pubkey: ScriptBuf::new(),
				}],
			};
			let mut txdata = vec![coinbase.clone()];
			txdata.extend(extra_txs);
			let mut block = Block {
				header: Header {
					version: Version::TWO,
					prev_blockhash: BlockHash::all_zeros(),
					merkle_root: bitcoin::TxMerkleNode::all_zeros(),
					time: 1_700_000_000,
					bits: CompactTarget::from_consensus(0x207fffff),
					nonce: 0,
				},
				txdata,
			};
			let wroot = block.witness_root().unwrap();
			let commit = Block::compute_witness_commitment(&wroot, &nonce);
			let mut spk = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
			spk.extend_from_slice(commit.as_byte_array());
			coinbase.output.push(TxOut {
				value: Amount::ZERO,
				script_pubkey: ScriptBuf::from_bytes(spk),
			});
			block.txdata[0] = coinbase;
			block.header.merkle_root = block.compute_merkle_root().unwrap();
			block
		};

		// Coinbase-only SegWit block with witness commitment passes.
		let cb_only = make_segwit_block(1, vec![]);
		verify_bitcoin_block(&cb_only, cb_only.block_hash(), Network::Regtest, Some(1)).unwrap();

		// SegWit block containing a witness transaction passes.
		let mut spend_wit = Witness::new();
		spend_wit.push([0xaa, 0xbb, 0xcc]);
		let spend = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([7; 32]), 0),
				script_sig: ScriptBuf::new(),
				sequence: Sequence::MAX,
				witness: spend_wit,
			}],
			output: vec![TxOut {
				value: Amount::from_sat(900),
				script_pubkey: ScriptBuf::new(),
			}],
		};
		let segwit_block = make_segwit_block(481_824, vec![spend]);
		let hash = segwit_block.block_hash();
		verify_bitcoin_block(&segwit_block, hash, Network::Bitcoin, Some(481_824)).unwrap();
		verify_bitcoin_block(&segwit_block, hash, Network::Bitcoin, None).unwrap();

		// Stripping ALL witnesses on a post-activation block must be refused both
		// with explicit height and via BIP34 height detection.
		let mut stripped_all = segwit_block.clone();
		for tx in &mut stripped_all.txdata {
			for input in &mut tx.input {
				input.witness.clear();
			}
		}
		assert_eq!(stripped_all.block_hash(), hash);
		assert!(verify_bitcoin_block(&stripped_all, hash, Network::Bitcoin, Some(481_824)).is_err());
		assert!(verify_bitcoin_block(&stripped_all, hash, Network::Bitcoin, None).is_err());

		// Pre-activation mainnet/testnet3 block with a coinbase commitment output
		// and empty coinbase witness (mined by Bitcoin Core 0.13.1+ pre-SegWit)
		// must be accepted, while a pre-activation block carrying witness data
		// must be refused even if its witness commitment is mathematically valid.
		for (net, pre_h) in [(Network::Bitcoin, 480_000u32), (Network::Testnet, 834_623u32)] {
			let pre_with_wit = make_segwit_block(pre_h as i64, vec![]);
			let pre_wit_hash = pre_with_wit.block_hash();
			assert!(verify_bitcoin_block(&pre_with_wit, pre_wit_hash, net, Some(pre_h)).is_err());
			assert!(verify_bitcoin_block(&pre_with_wit, pre_wit_hash, net, None).is_err());

			let mut pre_block = pre_with_wit;
			pre_block.txdata[0].input[0].witness.clear();
			let pre_hash = pre_block.block_hash();
			verify_bitcoin_block(&pre_block, pre_hash, net, Some(pre_h)).unwrap();
			verify_bitcoin_block(&pre_block, pre_hash, net, None).unwrap();
		}

		// Stripped regtest block at height 1 (OP_1 coinbase height) fetched by
		// hash alone (`height: None`) must still be refused.
		let mut stripped_regtest_1 = cb_only.clone();
		stripped_regtest_1.txdata[0].input[0].witness.clear();
		assert!(verify_bitcoin_block(&stripped_regtest_1, stripped_regtest_1.block_hash(), Network::Regtest, None).is_err());

		// Altering a witness item must be refused.
		let mut altered = segwit_block.clone();
		altered.txdata[1].input[0].witness = Witness::from_slice(&[[0xaa, 0xbb, 0xcd]]);
		assert_eq!(altered.block_hash(), hash);
		assert!(verify_bitcoin_block(&altered, hash, Network::Bitcoin, Some(481_824)).is_err());

		// Post-BIP34 height mismatch is refused (both OP_1..OP_16 on regtest and multi-byte on mainnet).
		assert!(verify_bitcoin_block(&cb_only, cb_only.block_hash(), Network::Regtest, Some(2)).is_err());
		assert!(verify_bitcoin_block(&segwit_block, hash, Network::Bitcoin, Some(481_825)).is_err());
		// Non-genesis block served at height 0 is refused.
		assert!(verify_bitcoin_block(&cb_only, cb_only.block_hash(), Network::Regtest, Some(0)).is_err());

		// Pre-BIP34 mainnet block (version 1, arbitrary scriptSig) is still accepted.
		let mut pre_bip34 = Block {
			header: Header {
				version: Version::ONE,
				prev_blockhash: BlockHash::all_zeros(),
				merkle_root: bitcoin::TxMerkleNode::all_zeros(),
				time: 1_300_000_000,
				bits: CompactTarget::from_consensus(0x1d00ffff),
				nonce: 0,
			},
			txdata: vec![Transaction {
				version: bitcoin::transaction::Version::ONE,
				lock_time: bitcoin::absolute::LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::null(),
					script_sig: ScriptBuf::from_bytes(vec![0x04, 0xff, 0xff, 0x00, 0x1d]),
					sequence: Sequence::MAX,
					witness: Witness::new(),
				}],
				output: vec![TxOut {
					value: Amount::from_sat(50_0000_0000),
					script_pubkey: ScriptBuf::new(),
				}],
			}],
		};
		pre_bip34.header.merkle_root = pre_bip34.compute_merkle_root().unwrap();
		verify_bitcoin_block(&pre_bip34, pre_bip34.block_hash(), Network::Bitcoin, Some(100_000)).unwrap();

		// verify_emitted_bitcoin_block enforces contiguous 1-block progression and header linkage.
		let genesis = genesis_block(Network::Regtest);
		let g_id = BlockId { height: 0, hash: genesis.block_hash() };
		let mut b1 = make_segwit_block(1, vec![]);
		b1.header.prev_blockhash = genesis.block_hash();
		let h1 = b1.block_hash();
		let mut b2 = make_segwit_block(2, vec![]);
		b2.header.prev_blockhash = h1;
		let h2 = b2.block_hash();
		let mut b3 = make_segwit_block(3, vec![]);
		b3.header.prev_blockhash = h2;
		let h3 = b3.block_hash();

		verify_emitted_bitcoin_block(&b1, 1, h1, g_id, Network::Regtest, None).unwrap();
		verify_emitted_bitcoin_block(&b2, 2, h2, BlockId { height: 1, hash: h1 }, Network::Regtest, None).unwrap();
		// Skipping height 2 (connecting height 3 to height 1) is refused.
		assert!(verify_emitted_bitcoin_block(&b3, 3, h3, BlockId { height: 1, hash: h1 }, Network::Regtest, None).is_err());
		// Broken prev_blockhash at height + 1 is refused.
		assert!(verify_emitted_bitcoin_block(&b3, 3, h3, BlockId { height: 2, hash: h1 }, Network::Regtest, None).is_err());
		// Jump from genesis is allowed ONLY to the explicit start height, never elsewhere.
		verify_emitted_bitcoin_block(&b3, 3, h3, g_id, Network::Regtest, Some(3)).unwrap();
		assert!(verify_emitted_bitcoin_block(&b3, 3, h3, g_id, Network::Regtest, Some(2)).is_err());
		assert!(verify_emitted_bitcoin_block(&b3, 3, h3, g_id, Network::Regtest, None).is_err());
	}

	#[cfg(feature = "bitcoind-rpc")]
	#[test]
	fn verifying_bitcoind_rpc_blocks_emitter_spoofing_and_panics() {
		use bitcoin::block::{Header, Version};
		use bitcoin::hashes::Hash;
		use bitcoin::{CompactTarget, ScriptBuf, Sequence, TxIn, TxOut, Witness};

		let genesis = genesis_block(Network::Regtest);
		let g_hash = genesis.block_hash();

		let mk_block = |height: i64, prev: BlockHash, extra: Vec<Transaction>| -> Block {
			let nonce = [0u8; 32];
			let mut cb_wit = Witness::new();
			cb_wit.push(nonce);
			let mut coinbase = Transaction {
				version: bitcoin::transaction::Version::TWO,
				lock_time: bitcoin::absolute::LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::null(),
					script_sig: bitcoin::script::Builder::new().push_int(height).into_script(),
					sequence: Sequence::MAX,
					witness: cb_wit,
				}],
				output: vec![TxOut {
					value: Amount::from_sat(50_0000_0000),
					script_pubkey: ScriptBuf::new(),
				}],
			};
			let mut txdata = vec![coinbase.clone()];
			txdata.extend(extra);
			let mut block = Block {
				header: Header {
					version: Version::TWO,
					prev_blockhash: prev,
					merkle_root: bitcoin::TxMerkleNode::all_zeros(),
					time: 1_700_000_000 + height as u32,
					bits: CompactTarget::from_consensus(0x207fffff),
					nonce: 0,
				},
				txdata,
			};
			let wroot = block.witness_root().unwrap();
			let commit = Block::compute_witness_commitment(&wroot, &nonce);
			let mut spk = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
			spk.extend_from_slice(commit.as_byte_array());
			coinbase.output.push(TxOut {
				value: Amount::ZERO,
				script_pubkey: ScriptBuf::from_bytes(spk),
			});
			block.txdata[0] = coinbase;
			block.header.merkle_root = block.compute_merkle_root().unwrap();
			block
		};

		let b1 = mk_block(1, g_hash, vec![]);
		let h1 = b1.block_hash();
		let b2 = mk_block(2, h1, vec![]);
		let h2 = b2.block_hash();
		let b3 = mk_block(3, h2, vec![]);
		let h3 = b3.block_hash();

		let mp_tx_a = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
				script_sig: ScriptBuf::new(),
				sequence: Sequence::MAX,
				witness: Witness::new(),
			}],
			output: vec![TxOut { value: Amount::from_sat(1_000), script_pubkey: ScriptBuf::new() }],
		};
		let mp_tx_b = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([2; 32]), 0),
				script_sig: ScriptBuf::new(),
				sequence: Sequence::MAX,
				witness: Witness::new(),
			}],
			output: vec![TxOut { value: Amount::from_sat(2_000), script_pubkey: ScriptBuf::new() }],
		};
		let mp_id_a = mp_tx_a.compute_txid();

		type MockRpcHandler = Box<
			dyn Fn(&str, &[serde_json::Value]) -> Result<serde_json::Value, rpc::Error> + Send + Sync
		>;
		struct MockSyncRpc {
			handler: MockRpcHandler,
		}
		impl rpc::RpcApi for MockSyncRpc {
			fn call<T: for<'a> serde::de::Deserialize<'a>>(
				&self, cmd: &str, args: &[serde_json::Value],
			) -> Result<T, rpc::Error> {
				let v = (self.handler)(cmd, args)?;
				serde_json::from_value(v).map_err(rpc::Error::Json)
			}
		}

		let block_info_json = |hash: BlockHash, height: usize, prev: Option<BlockHash>, next: Option<BlockHash>| {
			serde_json::json!({
				"hash": hash,
				"confirmations": 2,
				"size": 200,
				"weight": 800,
				"height": height,
				"version": 2,
				"merkleroot": bitcoin::TxMerkleNode::all_zeros(),
				"tx": [],
				"time": 1_700_000_000usize + height,
				"nonce": 0,
				"bits": "207fffff",
				"difficulty": 1.0,
				"chainwork": "00".repeat(32),
				"nTx": 1,
				"previousblockhash": prev,
				"nextblockhash": next,
			})
		};

		#[derive(Clone, Copy)]
		enum Fault {
			None,
			WrongBlockInfoHash,
			NonIncreasingHeight,
			SkippedHeight,
			WrongMempoolTx,
		}

		let run_case = |fault: Fault| -> Result<(Vec<BlockHash>, Vec<Txid>), anyhow::Error> {
			let b1_hex = bitcoin::consensus::encode::serialize_hex(&b1);
			let b2_hex = bitcoin::consensus::encode::serialize_hex(&b2);
			let b3_hex = bitcoin::consensus::encode::serialize_hex(&b3);
			let mp_a_hex = bitcoin::consensus::encode::serialize_hex(&mp_tx_a);
			let mp_b_hex = bitcoin::consensus::encode::serialize_hex(&mp_tx_b);
			let rpc = MockSyncRpc {
				handler: Box::new(move |cmd, args| match cmd {
					"getblockcount" => Ok(serde_json::json!(2u64)),
					"getblockhash" => match args[0].as_u64() {
						Some(0) => Ok(serde_json::json!(g_hash)),
						Some(1) => Ok(serde_json::json!(h1)),
						Some(2) => Ok(serde_json::json!(h2)),
						_ => Err(rpc::Error::ReturnedError("out of range".into())),
					},
					"getblock" if args.get(1) == Some(&serde_json::json!(1)) => {
						let q: BlockHash = serde_json::from_value(args[0].clone()).unwrap();
						if q == g_hash {
							Ok(block_info_json(g_hash, 0, None, Some(h1)))
						} else if q == h1 {
							let next = match fault {
								Fault::SkippedHeight => Some(h3),
								_ => Some(h2),
							};
							Ok(block_info_json(h1, 1, Some(g_hash), next))
						} else if q == h2 {
							match fault {
								Fault::WrongBlockInfoHash => Ok(block_info_json(h3, 2, Some(h1), None)),
								Fault::NonIncreasingHeight => Ok(block_info_json(h2, 1, Some(g_hash), None)),
								_ => Ok(block_info_json(h2, 2, Some(h1), None)),
							}
						} else if q == h3 {
							Ok(block_info_json(h3, 3, Some(h2), None))
						} else {
							Err(rpc::Error::ReturnedError("not found".into()))
						}
					},
					"getblock" => {
						let q: BlockHash = serde_json::from_value(args[0].clone()).unwrap();
						if q == h1 { Ok(serde_json::json!(b1_hex)) }
						else if q == h2 { Ok(serde_json::json!(b2_hex)) }
						else if q == h3 { Ok(serde_json::json!(b3_hex)) }
						else { Err(rpc::Error::ReturnedError("not found".into())) }
					},
					"getrawmempool" => Ok(serde_json::json!([mp_id_a])),
					"getrawtransaction" => Ok(serde_json::json!(match fault {
						Fault::WrongMempoolTx => &mp_b_hex,
						_ => &mp_a_hex,
					})),
					other => Err(rpc::Error::ReturnedError(format!("unexpected {}", other))),
				}),
			};
			let cp = CheckPoint::new(BlockId { height: 0, hash: g_hash });
			let verifying = VerifyingBitcoindRpc::new(&rpc, Network::Regtest, &cp, 0);
			let mut emitter = bdk_bitcoind_rpc::Emitter::new(
				&verifying, cp, 0, bdk_bitcoind_rpc::NO_EXPECTED_MEMPOOL_TXS,
			);
			let mut emitted = vec![];
			while let Some(em) = emitter.next_block()? {
				verify_emitted_bitcoin_block(
					&em.block, em.block_height(), em.checkpoint.hash(), em.connected_to(),
					Network::Regtest, None,
				)?;
				emitted.push(em.block.block_hash());
			}
			let mp = emitter.mempool()?;
			let mp_ids = mp.update.into_iter().map(|(t, _)| t.compute_txid()).collect();
			Ok((emitted, mp_ids))
		};

		let (blocks, mp) = run_case(Fault::None).unwrap();
		assert_eq!(blocks, vec![h1, h2]);
		assert_eq!(mp, vec![mp_id_a]);

		for fault in [
			Fault::WrongBlockInfoHash,
			Fault::NonIncreasingHeight,
			Fault::SkippedHeight,
			Fault::WrongMempoolTx,
		] {
			assert!(run_case(fault).is_err(), "fault must return Err without panicking");
		}
	}

	#[cfg(feature = "bitcoind-rpc")]
	#[tokio::test]
	async fn bitcoind_tx_status_verifies_tx_header_and_block_inclusion() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::sync::{Arc, Mutex};
		use bitcoin::block::{Header, Version};
		use bitcoin::hashes::Hash;
		use bitcoin::{CompactTarget, ScriptBuf, Sequence, TxIn, TxOut, Witness};

		let genesis = genesis_block(Network::Regtest);
		let spend = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([5; 32]), 0),
				script_sig: ScriptBuf::new(),
				sequence: Sequence::MAX,
				witness: Witness::new(),
			}],
			output: vec![TxOut { value: Amount::from_sat(1_500), script_pubkey: ScriptBuf::new() }],
		};
		let other_tx = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([6; 32]), 0),
				script_sig: ScriptBuf::new(),
				sequence: Sequence::MAX,
				witness: Witness::new(),
			}],
			output: vec![TxOut { value: Amount::from_sat(2_500), script_pubkey: ScriptBuf::new() }],
		};

		let mk_block = |height: i64, extra: Vec<Transaction>| -> Block {
			let nonce = [0u8; 32];
			let mut cb_wit = Witness::new();
			cb_wit.push(nonce);
			let mut coinbase = Transaction {
				version: bitcoin::transaction::Version::TWO,
				lock_time: bitcoin::absolute::LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::null(),
					script_sig: bitcoin::script::Builder::new().push_int(height).into_script(),
					sequence: Sequence::MAX,
					witness: cb_wit,
				}],
				output: vec![TxOut { value: Amount::from_sat(50_0000_0000), script_pubkey: ScriptBuf::new() }],
			};
			let mut txdata = vec![coinbase.clone()];
			txdata.extend(extra);
			let mut block = Block {
				header: Header {
					version: Version::TWO,
					prev_blockhash: genesis.block_hash(),
					merkle_root: bitcoin::TxMerkleNode::all_zeros(),
					time: 1_700_000_000 + height as u32,
					bits: CompactTarget::from_consensus(0x207fffff),
					nonce: 0,
				},
				txdata,
			};
			let wroot = block.witness_root().unwrap();
			let commit = Block::compute_witness_commitment(&wroot, &nonce);
			let mut spk = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
			spk.extend_from_slice(commit.as_byte_array());
			coinbase.output.push(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(spk) });
			block.txdata[0] = coinbase;
			block.header.merkle_root = block.compute_merkle_root().unwrap();
			block
		};

		let good_block = mk_block(1, vec![spend.clone()]);
		let good_hash = good_block.block_hash();
		let block_without_spend = mk_block(1, vec![other_tx.clone()]);
		let other_hash = block_without_spend.block_hash();
		let wrong_height_block = mk_block(2, vec![spend.clone()]);
		let wrong_height_hash = wrong_height_block.block_hash();

		let spend_id = spend.compute_txid();
		let other_id = other_tx.compute_txid();
		let spend_hex = bitcoin::consensus::encode::serialize_hex(&spend);
		let other_hex = bitcoin::consensus::encode::serialize_hex(&other_tx);

		#[derive(Clone)]
		struct Replies {
			raw_tx: serde_json::Value,
			header: serde_json::Value,
			block_hash_at_1: BlockHash,
			block_hex: String,
		}

		let make_raw = |txid: Txid, hex: &str, bh: BlockHash| serde_json::json!({
			"hex": hex,
			"txid": txid,
			"hash": txid,
			"size": 100,
			"vsize": 100,
			"version": 2,
			"locktime": 0,
			"vin": [],
			"vout": [],
			"blockhash": bh,
			"confirmations": 2,
		});
		let make_hdr = |hash: BlockHash, height: usize| serde_json::json!({
			"hash": hash,
			"confirmations": 2,
			"height": height,
			"version": 2,
			"merkleroot": bitcoin::TxMerkleNode::all_zeros(),
			"time": 1_700_000_000,
			"nonce": 0,
			"bits": "207fffff",
			"difficulty": 1.0,
			"chainwork": "00".repeat(32),
			"nTx": 2,
		});

		let good_replies = Replies {
			raw_tx: make_raw(spend_id, &spend_hex, good_hash),
			header: make_hdr(good_hash, 1),
			block_hash_at_1: good_hash,
			block_hex: bitcoin::consensus::encode::serialize_hex(&good_block),
		};
		let state = Arc::new(Mutex::new(good_replies.clone()));
		let srv_state = state.clone();

		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { break };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut length = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
						break;
					}
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						length = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; length];
				if reader.read_exact(&mut body).is_err() {
					continue;
				}
				let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
				let r = srv_state.lock().unwrap().clone();
				let result = match req["method"].as_str().unwrap_or("") {
					"getrawtransaction" => r.raw_tx,
					"getblockheader" => r.header,
					"getblockhash" => serde_json::json!(r.block_hash_at_1),
					"getblock" => serde_json::json!(r.block_hex),
					_ => serde_json::Value::Null,
				};
				let out = serde_json::json!({"id": req["id"], "result": result, "error": null}).to_string();
				let _ = write!(
					stream,
					"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out,
				);
			}
		});

		let client = BitcoindClient::new(
			url,
			bitcoind_async_client::Auth::UserPass("u".into(), "p".into()),
			None,
			None,
			None,
		).unwrap();

		// Valid confirmed tx in verified block at height 1 succeeds.
		assert_eq!(
			bitcoind_tx_status(&client, spend_id, Network::Regtest).await.unwrap(),
			TxStatus::Confirmed(BlockRef { height: 1, hash: good_hash }),
		);

		// Mismatched txid field is refused.
		{
			let mut r = good_replies.clone();
			r.raw_tx = make_raw(other_id, &spend_hex, good_hash);
			*state.lock().unwrap() = r;
		}
		assert!(bitcoind_tx_status(&client, spend_id, Network::Regtest).await.is_err());

		// Mismatched raw tx hex is refused.
		{
			let mut r = good_replies.clone();
			r.raw_tx = make_raw(spend_id, &other_hex, good_hash);
			*state.lock().unwrap() = r;
		}
		assert!(bitcoind_tx_status(&client, spend_id, Network::Regtest).await.is_err());

		// Mismatched verbose header hash is refused.
		{
			let mut r = good_replies.clone();
			r.header = make_hdr(other_hash, 1);
			*state.lock().unwrap() = r;
		}
		assert!(bitcoind_tx_status(&client, spend_id, Network::Regtest).await.is_err());

		// Block hash disagreeing with active chain at reported height is refused.
		{
			let mut r = good_replies.clone();
			r.block_hash_at_1 = other_hash;
			*state.lock().unwrap() = r;
		}
		assert!(bitcoind_tx_status(&client, spend_id, Network::Regtest).await.is_err());

		// Valid block that does not contain txid is refused.
		{
			let mut r = good_replies.clone();
			r.raw_tx = make_raw(spend_id, &spend_hex, other_hash);
			r.header = make_hdr(other_hash, 1);
			r.block_hash_at_1 = other_hash;
			r.block_hex = bitcoin::consensus::encode::serialize_hex(&block_without_spend);
			*state.lock().unwrap() = r;
		}
		assert!(bitcoind_tx_status(&client, spend_id, Network::Regtest).await.is_err());

		// Block whose BIP34 coinbase height (2) disagrees with reported height (1) is refused.
		{
			let mut r = good_replies.clone();
			r.raw_tx = make_raw(spend_id, &spend_hex, wrong_height_hash);
			r.header = make_hdr(wrong_height_hash, 1);
			r.block_hash_at_1 = wrong_height_hash;
			r.block_hex = bitcoin::consensus::encode::serialize_hex(&wrong_height_block);
			*state.lock().unwrap() = r;
		}
		assert!(bitcoind_tx_status(&client, spend_id, Network::Regtest).await.is_err());
	}
}
