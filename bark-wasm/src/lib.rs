//! The Bitcoin ark wallet for a browser.
//!
//! [command] holds the wallet's commands by name, in plain Rust: a program
//! that links the wallet natively opens it with [open] and calls
//! [command::run]. On `wasm32`, [BtcArk] exports the same to a dedicated
//! worker, with the wallet's store in IndexedDB, its server reached over
//! gRPC-web and its chain read from an Esplora server.

pub mod command;
pub mod exit;
pub mod fee_limit;
pub mod tower;

use std::sync::Arc;

pub use command::run;

/// Opens the wallet of a phrase, creating it on its first open. A wallet made
/// anew from a phrase that held coins in the ark before takes back what the
/// server's recovery mailbox kept for it.
///
/// The wallet's daemon runs from here on: it claims Lightning payments the
/// server holds for it, takes in payments sent to it in the ark, follows its
/// boards, carries the rounds the wallet joined forward and moves exits on.
/// It refreshes no coin by itself ([command::config]): the `refresh` and
/// `schedule_refreshes` commands do, when the program asks.
pub async fn open(
	network: &str,
	mnemonic: &str,
	server: &str,
	esplora: &str,
	persister: Option<Arc<dyn bark::persist::BarkPersister>>,
) -> anyhow::Result<bark::Wallet> {
	let net = command::network(network)?;
	let seed = command::seed(net, mnemonic)?;
	let config = command::config(net, server, esplora);
	let mut args = open_args(persister);
	exit::attach_funding(&mut args, net, mnemonic).await?;
	bark::Wallet::open(net, seed, config, args).await
}

/// What [open] opens the wallet with, before its funding is attached: Bark's
/// defaults, so the daemon runs, over `persister` when one is given.
fn open_args(persister: Option<Arc<dyn bark::persist::BarkPersister>>) -> bark::OpenWalletArgs {
	let mut args = bark::OpenWalletArgs::default();
	args.persister = persister;
	args
}

#[cfg(target_arch = "wasm32")]
mod web {
	use wasm_bindgen::prelude::*;

	/// What a failed call rejects with: the error's words, as text. A refusal
	/// that has figures ([crate::fee_limit::FeeRefusal]) rejects with an `Error`
	/// instead, its `message` those words and its `refusal` the figures, so a
	/// program acts on the figures and does not read them out of the words.
	fn err(e: anyhow::Error) -> JsValue {
		let words = format!("{:#}", e);
		let Some(refusal) = crate::fee_limit::refusal_of(&e) else {
			return JsValue::from_str(&words);
		};
		let error = js_sys::Error::new(&words);
		if let Ok(figures) = js_sys::JSON::parse(&refusal.to_string()) {
			let _ = js_sys::Reflect::set(&error, &JsValue::from_str("refusal"), &figures);
		}
		error.into()
	}

	/// Logs to the console at `level` (error, warn, info, debug, trace).
	#[wasm_bindgen(js_name = setLogLevel)]
	pub fn set_log_level(level: &str) {
		console_error_panic_hook::set_once();
		let l = level.parse().unwrap_or(log::Level::Warn);
		let _ = console_log::init_with_level(l);
		log::set_max_level(l.to_level_filter());
	}

	/// The commands [BtcArk::run] answers to.
	#[wasm_bindgen]
	pub fn commands() -> Vec<String> {
		crate::command::COMMANDS.iter().map(|s| s.to_string()).collect()
	}

	/// One phrase's Bitcoin ark wallet.
	#[wasm_bindgen]
	pub struct BtcArk {
		wallet: bark::Wallet,
	}

	#[wasm_bindgen]
	impl BtcArk {
		/// Opens (or creates) the wallet of `mnemonic` on `network`, against the ark
		/// server at `server` (gRPC-web) and the Esplora server at `esplora`.
		pub async fn open(network: String, mnemonic: String, server: String, esplora: String) -> Result<BtcArk, JsValue> {
			console_error_panic_hook::set_once();
			let wallet = crate::open(&network, &mnemonic, &server, &esplora, None).await.map_err(err)?;
			Ok(BtcArk { wallet })
		}

		/// Runs one command: `args` and the answer are JSON text.
		pub fn run(&self, cmd: String, args: String) -> js_sys::Promise {
			let wallet = self.wallet.clone();
			wasm_bindgen_futures::future_to_promise(async move {
				let args: serde_json::Value = if args.trim().is_empty() {
					serde_json::Value::Object(Default::default())
				} else {
					serde_json::from_str(&args).map_err(|e| JsValue::from_str(&format!("the arguments are not JSON: {}", e)))?
				};
				let out = crate::command::run(&wallet, &cmd, &args).await.map_err(err)?;
				Ok(JsValue::from_str(&out.to_string()))
			})
		}

		/// Stops the wallet's daemon.
		pub fn close(&self) {
			self.wallet.stop_daemon();
		}
	}
}

#[cfg(test)]
mod test {
	use super::*;

	/// The wallet is opened with its daemon running, and that daemon refreshes
	/// nothing by itself while everything else it does stays on.
	#[test]
	fn the_daemon_runs_and_leaves_every_refresh_to_the_commands() {
		for name in ["bitcoin", "testnet4", "signet", "regtest"] {
			let net = command::network(name).unwrap();
			let config = command::config(net, "https://ark.example", "https://esplora.example");
			assert!(!config.daemon_maintenance_refresh, "{name}: the daemon joins no round to refresh");
			assert!(!config.daemon_manual_sync, "{name}: the daemon still syncs and claims");
			// Bark's own default leaves the refreshes to the daemon: the wallet here turns that off.
			assert!(bark::Config::network_default(net).daemon_maintenance_refresh, "{name}");
			assert_eq!(config.server_address, "https://ark.example");
			assert_eq!(config.esplora_address.as_deref(), Some("https://esplora.example"));
		}
		assert!(open_args(None).run_daemon, "the daemon claims Lightning payments and syncs");
	}
}
