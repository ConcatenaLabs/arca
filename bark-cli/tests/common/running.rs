//! A whole Arca server as an operator runs it: `arca-signer` in its own
//! process, `Server::start` with its tasks and its HTTP listener, on an
//! anchored proof-of-stake regtest chain. It serves asset X (listed for fees
//! on the node) and asset Y (not listed), and its wallet holds no policy asset.

use std::time::{Duration, Instant};

use elements::hashes::{sha256, Hash};
use elements::secp256k1_zkp::{Keypair, Secp256k1, SecretKey};
use elements::{AssetId, Transaction, Txid};

use sequentia_ext::regtest::Regtest;
use sequentia_ext::{explicit_txout, AssetAmount};
use server::server::{AssetSection, Config, FinalitySection, LimitsSection, NodeConfig, Server, WatcherSection};
use server::store::RoundState;

use super::db::TestDb;
use super::node::{self, Purse};
use super::keeper::KeeperProcess;
use super::signer::SignerProcess;

pub const MIN_LEAF: u64 = 1_000;

/// The BIP39 test mnemonic every wallet library knows: the operator's
/// on-chain wallet, on regtest only.
pub const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// A test key derived from a label, for regtest only.
pub fn keypair(label: &str) -> Keypair {
	let secret = sha256::Hash::hash(format!("Arca CLI test key/{}", label).as_bytes());
	Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(secret.as_byte_array()).unwrap())
}

pub struct Running {
	pub server: Server,
	pub config: Config,
	pub rt: Regtest,
	pub purse: Purse,
	pub x: AssetId,
	pub y: AssetId,
	/// Assets beyond X and Y, for a test that holds many (none unless it
	/// asks, [`Running::start_with_assets`]).
	pub more: Vec<AssetId>,
	pub signer: SignerProcess,
	pub db: TestDb,
	/// The keepers of the signer's record, each on a port of its own, as on
	/// other machines; none unless the test starts some.
	pub keepers: Vec<KeeperProcess>,
}

impl Running {
	/// The server, its wallet funded in X and Y and final. Leaves take exit
	/// delays from one 512-second unit, so a test can wait one out.
	pub async fn start() -> Running {
		Self::start_kept(0, None).await
	}

	/// [`Running::start`] with the operator's unroll at release off: for a
	/// test that follows the sweep of a live coin, which the operator would
	/// otherwise take on the chain under its holder's key first.
	pub async fn start_sweeping() -> Running {
		Self::start_with(|c, _, _| c.watcher.unroll_at_release = false).await
	}

	/// [`Running::start`], with the server's configuration changed by `tune`
	/// first; `tune` is given the configuration and assets X and Y.
	pub async fn start_with<F: FnOnce(&mut Config, AssetId, AssetId)>(tune: F) -> Running {
		Self::start_tuned(0, None, tune).await
	}

	/// The server, its signer handing every head to `keepers` keepers of its
	/// own, `required` of them (all, unless named) to hold each.
	pub async fn start_kept(keepers: usize, required: Option<usize>) -> Running {
		Self::start_tuned(keepers, required, |_, _, _| {}).await
	}

	/// [`Running::start_with`] on a node given `node_args` as well.
	pub async fn start_on<F: FnOnce(&mut Config, AssetId, AssetId)>(node_args: &[&str], tune: F) -> Running {
		let rt = tokio::task::block_in_place(|| node::start_with(node_args));
		Self::start_at(rt, 0, None, tune).await
	}

	/// [`Running::start_with`] on the chain SeqLN's `sequentia-regtest`
	/// network assumes, for scenarios with Lightning nodes.
	pub async fn start_seqln<F: FnOnce(&mut Config, AssetId, AssetId)>(tune: F) -> Running {
		let rt = tokio::task::block_in_place(node::start_seqln);
		Self::start_at(rt, 0, None, tune).await
	}

	/// [`Running::start`] with `more` assets beyond X and Y, each listed by
	/// the operator and funded as Y is.
	pub async fn start_with_assets(more: usize) -> Running {
		let rt = tokio::task::block_in_place(node::start);
		Self::start_more(rt, 0, None, more, |_, _, _| {}).await
	}

	async fn start_tuned<F: FnOnce(&mut Config, AssetId, AssetId)>(keepers: usize, required: Option<usize>, tune: F) -> Running {
		let rt = tokio::task::block_in_place(node::start);
		Self::start_at(rt, keepers, required, tune).await
	}

	async fn start_at<F: FnOnce(&mut Config, AssetId, AssetId)>(rt: Regtest, keepers: usize, required: Option<usize>, tune: F)
		-> Running
	{
		Self::start_more(rt, keepers, required, 0, tune).await
	}

	async fn start_more<F: FnOnce(&mut Config, AssetId, AssetId)>(rt: Regtest, keepers: usize, required: Option<usize>, more: usize,
		tune: F) -> Running
	{
		// The server's log, at the level RUST_LOG names.
		let _ = env_logger::builder().is_test(true).try_init();
		let db = TestDb::new().await;
		let mut purse = tokio::task::block_in_place(|| Purse::new(&rt));
		let x = tokio::task::block_in_place(|| purse.issue(&rt, "asset X", 100_000_000_000));
		let y = tokio::task::block_in_place(|| purse.issue(&rt, "asset Y", 100_000_000_000));
		let more: Vec<AssetId> = (0..more).map(|k| tokio::task::block_in_place(|| purse.issue(&rt, &format!("asset {}", k), 100_000_000_000)))
			.collect();
		node::list_fee_asset(&rt, x, 100_000_000);
		let s = keypair("operator");
		let genesis = rt.client().genesis_hash().unwrap();
		let keepers: Vec<KeeperProcess> = (0..keepers).map(|i| tokio::task::block_in_place(||
			KeeperProcess::start(&keypair(&format!("keeper {}", i)), s.x_only_public_key().0, genesis))).collect();
		// The record names its keepers when it is made; a start says where
		// each is reached.
		let mut create = vec![];
		let mut extra = vec![];
		for k in &keepers {
			create.push("--keeper-key".to_string());
			create.push(k.xonly().to_string());
			extra.push("--keeper".to_string());
			extra.push(k.arg());
		}
		match keepers.len() {
			0 => create.push("--no-keepers".into()),
			n => {
				create.push("--keepers-required".into());
				create.push(required.unwrap_or(n).to_string());
			},
		}
		extra.push("--keeper-timeout-ms".into());
		extra.push("2000".into());
		let node_url = format!("http://127.0.0.1:{}/", rt.node.rpc_port());
		let signer = tokio::task::block_in_place(|| SignerProcess::start_with_node(&s, genesis, create, extra, Some(node_url)));
		let mnemonic = signer.dir.join("wallet.mnemonic");
		std::fs::write(&mnemonic, MNEMONIC).unwrap();
		let mut config = Config {
			listen: "127.0.0.1:0".into(),
			database: db.url.clone(),
			signer_socket: signer.socket.clone(),
			wallet_mnemonic_file: mnemonic,
			fee_multiple: 2,
			pool_coins: server::wallet::POOL_COINS,
			max_request_bytes: 64 * 1024,
			challenge_ttl_seconds: 120,
			holding_back_unauthenticated: false,
			database_pool: Default::default(),
			// The test builds each round when it wants one.
			round_interval_seconds: 0,
			node: NodeConfig {
				rpc_url: format!("http://127.0.0.1:{}/", rt.node.rpc_port()),
				cookie_file: None, rpc_user: Some("arca".into()), rpc_password: Some("arca".into()),
			},
			// The server's default anchor depth (0: final once certified), or ARCA_TEST_ANCHOR_DEPTH,
			// so a whole suite can run at a deeper depth an operator may publish. A case that
			// exercises a deeper depth itself sets it in its own tuning ([`DEEPER_ANCHOR_DEPTH`]).
			finality: FinalitySection { poll_interval_ms: 200, anchor_depth: test_anchor_depth(), ..Default::default() },
			exit_delay_units: Some((1, 338)),
			depth_limit: None,
			assets: vec![
				AssetSection::new(x, MIN_LEAF),
				AssetSection::new(y, MIN_LEAF),
			].into_iter().chain(more.iter().map(|a| AssetSection::new(*a, MIN_LEAF))).collect(),
			fee_assets: None,
			fees: Default::default(),
			// The watcher acts on the chain for the operator, as it does on a
			// server in use: the wallet must hold its coins with it on.
			watcher: WatcherSection::default(),
			// The scenarios ask for nonces, challenges and witnesses faster
			// than one wallet does.
			limits: LimitsSection {
				issue_per_second: 10_000, issue_burst: 10_000, source_per_second: 10_000, source_burst: 10_000,
				witness_per_second: 10_000, witness_burst: 10_000, witness_source_per_second: 10_000, witness_source_burst: 10_000,
				read_per_second: 10_000, read_burst: 10_000, read_source_per_second: 10_000, read_source_burst: 10_000,
				// The tests read `chain` right after what they check.
				chain_pool_seconds: 0,
				..Default::default()
			},
			metrics_listen: None,
			fills: Default::default(),
			bond: None,
			lightning: Default::default(),
			batches: Default::default(),
			// The operator offers checkpoints with their owners' exit; a test
			// of an operator that does not turns it off, and
			// ARCA_TEST_CHECKPOINT_EXIT=0 runs every test operator without it
			// (the testnet's operator publishes `checkpoint_exit: false`), so a
			// proof runs at the settings it meets there too.
			checkpoint_exit: test_checkpoint_exit(),
			landing_2_only: false,
			staker_fee_bps: 0,
			staker_fee_drip_script: server::staker_fee::DEFAULT_STAKER_FEE_DRIP_SCRIPT_HEX.into(),
		};
		tune(&mut config, x, y);
		let server = Server::start(&config).await.unwrap();
		let mut r = Running { server, config, rt, purse, x, y, more: more.clone(), signer, db, keepers };
		r.fund_server(x, 50_000_000).await;
		r.fund_server(x, 50_000_000).await;
		r.fund_server(y, 50_000_000).await;
		for a in more {
			r.fund_server(a, 50_000_000).await;
		}
		r.produce().await;
		r.bury().await;
		r.synced().await;
		r
	}

	pub fn url(&self) -> String {
		format!("http://{}", self.server.addr)
	}

	/// The anchor depth the operator publishes in its `info`
	/// (`finality.anchor_depth`): at 0 a certified block is final at once, so
	/// a test asserting a state "in a block, not yet final" asserts the final
	/// state there instead. Read while the operator runs.
	pub fn anchor_depth(&self) -> u64 {
		let info: serde_json::Value = serde_json::from_str(minreq::get(format!("{}/v1/info", self.url())).send().unwrap().as_str().unwrap())
			.unwrap();
		info["finality"]["anchor_depth"].as_u64().expect("the operator publishes its anchor depth")
	}

	/// Stops the server and starts a new one on the same database, at the
	/// same address, so every wallet reaches it as before.
	pub async fn restart_server(&mut self) {
		let addr = self.server.addr;
		self.server.stop();
		self.config.listen = addr.to_string();
		let start = Instant::now();
		loop {
			match Server::start(&self.config).await {
				Ok(s) => {
					self.server = s;
					return;
				},
				Err(e) => {
					assert!(start.elapsed() < Duration::from_secs(20), "the server did not start again at {}: {}", addr, e);
					tokio::time::sleep(Duration::from_millis(200)).await;
				},
			}
		}
	}

	pub fn node_url(&self) -> String {
		format!("http://127.0.0.1:{}/", self.rt.node.rpc_port())
	}

	/// Pays `amount` of `asset` to the operator's on-chain wallet from the
	/// purse, broadcast: what the operator funds its rounds from.
	pub async fn fund_server(&mut self, asset: AssetId, amount: u64) -> Transaction {
		let to = self.server.wallet.receive_script().await.unwrap();
		tokio::task::block_in_place(|| self.purse.pay(&self.rt, vec![explicit_txout(AssetAmount::new(asset, amount), to)]))
	}

	/// Pays `amount` of `asset` to `script` from the purse, broadcast.
	pub fn pay_to(&mut self, script: elements::Script, asset: AssetId, amount: u64) -> Transaction {
		tokio::task::block_in_place(|| self.purse.pay(&self.rt, vec![explicit_txout(AssetAmount::new(asset, amount), script)]))
	}

	pub async fn produce(&self) {
		tokio::task::block_in_place(|| self.rt.produce_block()).unwrap();
	}

	pub async fn bury(&self) {
		tokio::task::block_in_place(|| node::bury(&self.rt));
	}

	/// Waits for the server to reach the node's tip at the start of the wait.
	/// Gives up after three minutes without a change in the server's tip hash
	/// or ten minutes in total.
	pub async fn synced(&self) {
		let tip = self.rt.client().best_block_hash().unwrap();
		let start = Instant::now();
		let mut moved = Instant::now();
		let mut seen = None;
		loop {
			let at = self.server.store.tip_block().await.unwrap().map(|b| b.hash);
			if at == Some(tip.to_byte_array()) {
				return;
			}
			if at != seen {
				seen = at;
				moved = Instant::now();
			}
			let stalled = moved.elapsed();
			let elapsed = start.elapsed();
			assert!(stalled < Duration::from_secs(180) && elapsed < Duration::from_secs(600),
				"the server did not reach tip {tip} (server_hash={:?}, elapsed={elapsed:?}, stalled={stalled:?})",
				at.map(elements::BlockHash::from_byte_array));
			tokio::time::sleep(Duration::from_millis(100)).await;
		}
	}

	/// Waits until the server has the round `txid` in `state`.
	pub async fn round_state(&self, txid: &Txid, state: RoundState) {
		let start = Instant::now();
		loop {
			self.server.rounds.pass().await.unwrap();
			if self.server.store.round_by_txid(&txid.to_byte_array()).await.unwrap().map(|x| x.state) == Some(state) {
				return;
			}
			assert!(start.elapsed() < Duration::from_secs(60), "the round did not become {:?}", state);
			tokio::time::sleep(Duration::from_millis(200)).await;
		}
	}

	/// Waits until `f` holds.
	pub async fn wait<F: FnMut() -> bool>(&self, what: &str, mut f: F) {
		let start = Instant::now();
		loop {
			if tokio::task::block_in_place(&mut f) {
				return;
			}
			assert!(start.elapsed() < Duration::from_secs(60), "timed out waiting for {}", what);
			tokio::time::sleep(Duration::from_millis(200)).await;
		}
	}
}

/// Whether the test operator offers checkpoints with their owners' exit:
/// ARCA_TEST_CHECKPOINT_EXIT (`0` or `false` for not, `1` or `true` for so),
/// else it does.
fn test_checkpoint_exit() -> bool {
	match std::env::var("ARCA_TEST_CHECKPOINT_EXIT").ok().map(|v| v.trim().to_ascii_lowercase()) {
		None => true,
		Some(v) if v == "0" || v == "false" => false,
		Some(v) if v == "1" || v == "true" => true,
		Some(v) => panic!("ARCA_TEST_CHECKPOINT_EXIT is 0 or 1, not {}", v),
	}
}

/// The anchor depth a case sets for itself when it exercises a block certified
/// but its anchor not yet buried, or a rollback past finality: a deeper depth
/// than the server's default 0, which an operator may publish.
pub const DEEPER_ANCHOR_DEPTH: u32 = 2;

/// The anchor depth the test operator runs at: ARCA_TEST_ANCHOR_DEPTH, else the server's default (0).
fn test_anchor_depth() -> u32 {
	std::env::var("ARCA_TEST_ANCHOR_DEPTH").ok().and_then(|v| v.trim().parse().ok())
		.unwrap_or_else(|| FinalitySection::default().anchor_depth)
}
