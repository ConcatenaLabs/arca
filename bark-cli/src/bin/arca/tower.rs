//! `arca watchtower serve`: a watchtower over HTTP.
//!
//! The wallet in the data directory is the watchtower's: its on-chain coins
//! pay the fees no reserve covers. It answers `GET /v1/info`, `POST
//! /v1/deposit` and `POST /v1/withdraw`, and the same many to a request as
//! `POST /v1/deposits` and `POST /v1/withdrawals` (the last segment after `/v1/`
//! names the call, so it serves under any path prefix a proxy adds), one
//! request a connection, and passes over its deposits every `interval`
//! seconds ([`bark::arca::Wallet::tower_pass`]) on a dedicated single-flight
//! background thread with its own store connection and chain source, so HTTP
//! requests never block behind a slow pass or UTXO scan.
//!
//! Every answer allows any origin (`Access-Control-Allow-Origin: *`), and a
//! preflight (`OPTIONS`) is answered at once: wallets in browsers deposit
//! with watchtowers on other origins than the page's, their operator's and
//! other operators'. Nothing it takes or answers is private: a deposit is
//! sealed, and a withdrawal is signed.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

use bark::arca::chain::{TIP_STALL_WARN_AFTER, TIP_STALL_WARN_EVERY};
use bark::arca::client::REFUSALS;
use bark::arca::tower::MAX_DEPOSIT_BYTES;
use bark::arca::{Error, Wallet};
use serde_json::{json, Value};

struct Request {
	call: String,
	body: Value,
	reply: mpsc::Sender<(u16, Value)>,
}

enum HttpEvent {
	Call(Request),
	Stop,
}

/// Cooperative shutdown signal shared between the HTTP loop, TCP acceptor,
/// and periodic pass thread.
#[derive(Clone, Default)]
pub struct Shutdown {
	inner: Arc<(Mutex<bool>, Condvar)>,
	flag: Arc<AtomicBool>,
}

impl Shutdown {
	pub fn new() -> Self {
		Self::default()
	}

	pub fn trigger(&self) {
		self.flag.store(true, Ordering::Release);
		let (lock, cvar) = &*self.inner;
		let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
		*stopped = true;
		cvar.notify_all();
	}

	pub fn is_stopped(&self) -> bool {
		self.flag.load(Ordering::Acquire)
	}

	pub fn stop_flag(&self) -> Arc<AtomicBool> {
		self.flag.clone()
	}

	pub fn wait(&self) {
		let (lock, cvar) = &*self.inner;
		let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
		while !*stopped {
			stopped = cvar.wait(stopped).unwrap_or_else(|e| e.into_inner());
		}
	}

	/// Waits up to `dur` for shutdown, returning `true` once stopped.
	pub fn wait_timeout(&self, dur: Duration) -> bool {
		let (lock, cvar) = &*self.inner;
		let stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
		if *stopped {
			return true;
		}
		let (stopped, _) = cvar.wait_timeout(stopped, dur).unwrap_or_else(|e| e.into_inner());
		*stopped
	}
}

/// The status and JSON body of an error: a refusal whose message starts
/// with one of the server's refusal codes carries that code, so a wallet
/// reads it as a refusal; anything else says nothing of what was done.
fn refusal(e: &Error) -> (u16, Value) {
	let msg = e.to_string();
	match e {
		Error::Refused(m) | Error::Parse(m) => {
			let code = m.split(':').next().unwrap_or("").trim();
			let code = if REFUSALS.contains(&code) { code } else { "malformed" };
			(422, json!({"error": {"code": code, "message": msg}}))
		},
		_ => (503, json!({"error": {"code": "unavailable", "message": msg}})),
	}
}

/// The headers that let a page on any origin call the watchtower.
const CORS: &str = "Access-Control-Allow-Origin: *\r\n";

/// The answer to a preflight: the calls a page may make, for ten minutes.
fn preflight(s: &mut TcpStream) {
	let head = format!("HTTP/1.1 204 No Content\r\n{}Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
		Access-Control-Allow-Headers: Content-Type\r\nAccess-Control-Max-Age: 600\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", CORS);
	let _ = s.write_all(head.as_bytes()).and_then(|_| s.flush());
}

fn respond(s: &mut TcpStream, status: u16, body: &Value) {
	let text = body.to_string();
	let reason = match status { 200 => "OK", 404 => "Not Found", 413 => "Payload Too Large", 422 => "Unprocessable Entity", _ => "Error" };
	let head = format!("HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n", status, reason,
		text.len(), CORS);
	let _ = s.write_all(head.as_bytes()).and_then(|_| s.write_all(text.as_bytes())).and_then(|_| s.flush());
}

/// Reads one request from `s` (its head, then exactly its body), hands it to
/// the wallet's loop and writes the answer.
fn handle(s: TcpStream, tx: mpsc::Sender<HttpEvent>) {
	handle_with(s, |call, body| {
		let (reply, answer) = mpsc::channel();
		tx.send(HttpEvent::Call(Request { call, body, reply })).ok()?;
		answer.recv_timeout(Duration::from_secs(600)).ok()
	})
}

/// Reads one request from `s` and writes what `answer` makes of its call and
/// body (nothing, when it gives none).
fn handle_with(mut s: TcpStream, answer: impl FnOnce(String, Value) -> Option<(u16, Value)>) {
	let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
	let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
	let mut buf = Vec::new();
	let mut chunk = [0u8; 4096];
	let head_end = loop {
		if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
			break i + 4;
		}
		if buf.len() > 16 * 1024 {
			return respond(&mut s, 413, &json!({"error": {"code": "request_too_large", "message": "the request's head is too long"}}));
		}
		match s.read(&mut chunk) {
			Ok(0) | Err(_) => return,
			Ok(n) => buf.extend_from_slice(&chunk[..n]),
		}
	};
	let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
	let mut lines = head.split("\r\n");
	let first: Vec<&str> = lines.next().unwrap_or("").split_whitespace().collect();
	let path = first.get(1).copied().unwrap_or("").split('?').next().unwrap_or("").to_string();
	if first.first().is_some_and(|m| m.eq_ignore_ascii_case("OPTIONS")) {
		return preflight(&mut s);
	}
	let length: usize = lines.filter_map(|l| l.split_once(':')).find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
		.and_then(|(_, v)| v.trim().parse().ok()).unwrap_or(0);
	if length > MAX_DEPOSIT_BYTES {
		return respond(&mut s, 413, &json!({"error": {"code": "request_too_large", "message": "the request's body is too large"}}));
	}
	let mut body = buf[head_end..].to_vec();
	while body.len() < length {
		match s.read(&mut chunk) {
			Ok(0) | Err(_) => return,
			Ok(n) => body.extend_from_slice(&chunk[..n]),
		}
	}
	body.truncate(length);
	let Some(call) = path.rsplit_once("/v1/").map(|(_, c)| c.trim_end_matches('/').to_string()) else {
		return respond(&mut s, 404, &json!({"error": {"code": "malformed", "message": format!("no call at {}", path)}}));
	};
	let body: Value = if body.is_empty() { Value::Null } else {
		match serde_json::from_slice(&body) {
			Ok(v) => v,
			Err(e) => return respond(&mut s, 422, &json!({"error": {"code": "malformed", "message": format!("the body: {}", e)}})),
		}
	};
	if let Some((status, v)) = answer(call, body) {
		respond(&mut s, status, &v);
	}
}

/// Answers calls on `listen`, each on its connection's own thread with
/// `answer`, in the background; returns once it listens.
pub fn serve_each(
	listen: &str,
	name: &str,
	answer: std::sync::Arc<dyn Fn(&str, &Value) -> (u16, Value) + Send + Sync>,
) -> Result<std::net::SocketAddr, Error> {
	let listener = TcpListener::bind(listen).map_err(|e| Error::Io(format!("{}: {}", listen, e)))?;
	let at = listener.local_addr().map_err(|e| Error::Io(e.to_string()))?;
	eprintln!("{}: listening on {}", name, at);
	std::thread::spawn(move || {
		for s in listener.incoming().flatten() {
			let answer = answer.clone();
			std::thread::spawn(move || handle_with(s, |call, body| Some(answer(&call, &body))));
		}
	});
	Ok(at)
}

/// Serves the watchtower on `listen` until stopped by SIGINT or SIGTERM.
///
/// Opens a sibling wallet handle on the same datadir for the periodic
/// [`Wallet::tower_pass_until`] background thread so HTTP requests (`info`,
/// `deposit`, `withdraw`, `deposits`, `withdrawals`, `lock_preimage`) are
/// never blocked behind slow node RPC scans. A first SIGINT/SIGTERM initiates
/// graceful shutdown (stopping between deposits and joining all server
/// threads); a second signal exits immediately.
pub fn serve(w: &mut Wallet, listen: &str, interval: u64) -> Result<Value, Error> {
	let pass_w = w.open_sibling()?;
	let shutdown = Shutdown::new();
	let stop_flag = shutdown.stop_flag();
	let sig_shutdown = shutdown.clone();
	std::thread::spawn(move || {
		if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
			rt.block_on(async move {
				#[cfg(unix)]
				{
					let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
					let mut first = true;
					loop {
						let code = match sigterm.as_mut() {
							Some(term) => tokio::select! {
								_ = term.recv() => 143,
								_ = tokio::signal::ctrl_c() => 130,
							},
							None => {
								let _ = tokio::signal::ctrl_c().await;
								130
							},
						};
						if first {
							first = false;
							sig_shutdown.trigger();
						} else {
							std::process::exit(code);
						}
					}
				}
				#[cfg(not(unix))]
				{
					let _ = tokio::signal::ctrl_c().await;
					sig_shutdown.trigger();
					let _ = tokio::signal::ctrl_c().await;
					std::process::exit(130);
				}
			});
		}
	});
	struct KeepSeenOnDrop(Wallet);
	impl Drop for KeepSeenOnDrop {
		fn drop(&mut self) {
			let _ = self.0.keep_chain_seen();
		}
	}
	let mut pass_guard = KeepSeenOnDrop(pass_w);
	serve_split(
		listen,
		interval,
		"arca watchtower",
		shutdown,
		|_| {},
		|call, body| match w.tower_call(call, body) {
			Ok(v) => (200, v),
			Err(e) => refusal(&e),
		},
		move || {
			let res = match pass_guard.0.tower_pass_until(Some(&stop_flag)) {
				Ok(v) => (200, v),
				Err(e) => (503, json!({"error": e.to_string()})),
			};
			if let Some(notice) = pass_guard.0.check_tip_stall(TIP_STALL_WARN_AFTER, TIP_STALL_WARN_EVERY) {
				eprintln!("arca watchtower: {}", notice);
			}
			if let Err(e) = pass_guard.0.keep_chain_seen() {
				eprintln!("arca watchtower: failed to persist seen blocks: {}", e);
			}
			res
		},
	)
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
	if let Some(s) = payload.downcast_ref::<&str>() {
		(*s).to_string()
	} else if let Some(s) = payload.downcast_ref::<String>() {
		s.clone()
	} else {
		"unknown panic".to_string()
	}
}

/// Serves HTTP calls on `listen` while running `pass_service` on a dedicated
/// single-flight background thread every `interval` seconds. HTTP calls run
/// on the caller's thread and never wait on `pass_service`. Stops cleanly and
/// joins the acceptor, wake, and pass threads when `shutdown` is triggered.
/// If `pass_service` panics, immediately stops serving HTTP requests and
/// returns an error so the supervisor can restart the watchtower.
pub fn serve_split(
	listen: &str,
	interval: u64,
	name: &str,
	shutdown: Shutdown,
	on_ready: impl FnOnce(SocketAddr),
	mut call_service: impl FnMut(&str, &Value) -> (u16, Value),
	mut pass_service: impl FnMut() -> (u16, Value) + Send + 'static,
) -> Result<Value, Error> {
	let listener = TcpListener::bind(listen).map_err(|e| Error::Io(format!("{}: {}", listen, e)))?;
	listener.set_nonblocking(true).map_err(|e| Error::Io(e.to_string()))?;
	let at = listener.local_addr().map_err(|e| Error::Io(e.to_string()))?;
	on_ready(at);
	eprintln!("{}: listening on {}, a pass every {} s", name, at, interval);
	let (tx, rx) = mpsc::channel::<HttpEvent>();

	let pass_shutdown = shutdown.clone();
	let pass_name = name.to_string();
	let pass_interval = Duration::from_secs(interval.max(1));
	let pass_panic: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
	let pass_panic_tx = pass_panic.clone();
	let pass_handle = std::thread::spawn(move || {
		let res = catch_unwind(AssertUnwindSafe(|| {
			while !pass_shutdown.is_stopped() {
				match pass_service() {
					(200, v) if v["acted"].as_array().is_some_and(|a| !a.is_empty()) => eprintln!("{}: {}", pass_name, v),
					(200, _) => {},
					(_, e) => eprintln!("{}: the pass stopped: {}", pass_name, e),
				}
				if pass_shutdown.wait_timeout(pass_interval) {
					break;
				}
			}
		}));
		if let Err(payload) = res {
			let msg = panic_message(payload);
			eprintln!("{}: pass worker panicked: {}", pass_name, msg);
			*pass_panic_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
			pass_shutdown.trigger();
		}
	});

	let wake_shutdown = shutdown.clone();
	let wake_tx = tx.clone();
	let wake_handle = std::thread::spawn(move || {
		wake_shutdown.wait();
		let _ = wake_tx.send(HttpEvent::Stop);
	});

	let accept_shutdown = shutdown.clone();
	let accept_name = name.to_string();
	let accept_panic: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
	let accept_panic_tx = accept_panic.clone();
	let accept_handle = std::thread::spawn(move || {
		let res = catch_unwind(AssertUnwindSafe(|| {
			loop {
				if accept_shutdown.is_stopped() {
					break;
				}
				match listener.accept() {
					Ok((s, _)) => {
						if accept_shutdown.is_stopped() {
							break;
						}
						let _ = s.set_nonblocking(false);
						let tx = tx.clone();
						if let Err(e) = std::thread::Builder::new().spawn(move || handle(s, tx)) {
							eprintln!("{}: failed to spawn HTTP handler thread: {}", accept_name, e);
						}
					},
					Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
						std::thread::sleep(Duration::from_millis(5));
					},
					Err(_) => {
						if accept_shutdown.is_stopped() {
							break;
						}
						std::thread::sleep(Duration::from_millis(10));
					},
				}
			}
		}));
		if let Err(payload) = res {
			let msg = panic_message(payload);
			eprintln!("{}: acceptor panicked: {}", accept_name, msg);
			*accept_panic_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg);
			accept_shutdown.trigger();
		}
	});

	struct TriggerOnDrop(Shutdown);
	impl Drop for TriggerOnDrop {
		fn drop(&mut self) {
			self.0.trigger();
		}
	}
	let _shutdown_guard = TriggerOnDrop(shutdown.clone());

	loop {
		match rx.recv() {
			Ok(HttpEvent::Call(r)) => {
				if shutdown.is_stopped() {
					let _ = r.reply.send((503, json!({"error": {"code": "unavailable", "message": "watchtower is stopping"}})));
					break;
				}
				let a = call_service(&r.call, &r.body);
				let _ = r.reply.send(a);
			},
			Ok(HttpEvent::Stop) | Err(_) => break,
		}
	}

	shutdown.trigger();
	while let Ok(ev) = rx.try_recv() {
		if let HttpEvent::Call(r) = ev {
			let _ = r.reply.send((503, json!({"error": {"code": "unavailable", "message": "watchtower is stopping"}})));
		}
	}
	drop(rx);
	let _ = wake_handle.join();
	let accept_join = accept_handle.join();
	let join_res = pass_handle.join();
	if let Some(msg) = pass_panic.lock().unwrap_or_else(|e| e.into_inner()).take() {
		return Err(Error::Io(format!("{}: pass worker panicked: {}", name, msg)));
	}
	if let Err(payload) = join_res {
		return Err(Error::Io(format!("{}: pass worker panicked: {}", name, panic_message(payload))));
	}
	if let Some(msg) = accept_panic.lock().unwrap_or_else(|e| e.into_inner()).take() {
		return Err(Error::Io(format!("{}: acceptor panicked: {}", name, msg)));
	}
	if let Err(payload) = accept_join {
		return Err(Error::Io(format!("{}: acceptor panicked: {}", name, panic_message(payload))));
	}
	Ok(json!({"stopped": true}))
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::io::{BufRead, BufReader};
	use std::sync::atomic::{AtomicUsize, Ordering};
	use std::time::Instant;

	use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
	use arca_covenant::{Chain, ClockSchedule, CoinRecord, MedianTime, RelativeTime, WalletPolicy};
	use bark::arca::elements::{self, AssetId, OutPoint, Transaction};
	use bark::arca::elements::hashes::{sha256, Hash};
	use bark::arca::elements::secp256k1_zkp::{Keypair, Secp256k1};
	use bark::arca::store::Store;
	use bark::arca::tower::{hint_of, seal, withdraw_digest, withdraw_key, DEPOSIT_LEAD};

	const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

	fn hex(b: &[u8]) -> String {
		b.iter().map(|x| format!("{:02x}", x)).collect()
	}

	fn http_call(addr: SocketAddr, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
		let mut s = TcpStream::connect(addr).unwrap();
		s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
		let payload = body.map(|b| b.to_string()).unwrap_or_default();
		let req = format!(
			"{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
			method, path, addr, payload.len(), payload
		);
		s.write_all(req.as_bytes()).unwrap();
		s.flush().unwrap();
		let mut reader = BufReader::new(s);
		let mut status_line = String::new();
		reader.read_line(&mut status_line).unwrap();
		let status: u16 = status_line.split_whitespace().nth(1).unwrap().parse().unwrap();
		let mut length = 0usize;
		loop {
			let mut line = String::new();
			reader.read_line(&mut line).unwrap();
			if line == "\r\n" || line.is_empty() {
				break;
			}
			if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
				length = v.trim().parse().unwrap_or(0);
			}
		}
		let mut resp = vec![0u8; length];
		reader.read_exact(&mut resp).unwrap();
		(status, serde_json::from_slice(&resp).unwrap())
	}

	fn slow_scan_mock_node(
		genesis: elements::BlockHash,
		scan_delay: Duration,
		scan_entered: mpsc::Sender<()>,
	) -> String {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		let entered = Arc::new(Mutex::new(Some(scan_entered)));
		std::thread::spawn(move || {
			for stream in listener.incoming().flatten() {
				let entered = entered.clone();
				std::thread::spawn(move || {
					let mut stream = stream;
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
						return;
					}
					let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
					let mut answer = |call: &Value| -> Value {
						let id = call["id"].clone();
						let result = match call["method"].as_str().unwrap_or("") {
							"getblockchaininfo" => json!({
								"chain": "elementsregtest", "blocks": 1, "headers": 1,
								"bestblockhash": genesis.to_string(), "mediantime": 1_800_000_000u64, "initialblockdownload": false,
							}),
							"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
							"getrawmempool" => json!([]),
							"getblockhash" => json!(genesis.to_string()),
							"scantxoutset" => {
								if let Some(tx) = entered.lock().unwrap().take() {
									let _ = tx.send(());
								}
								std::thread::sleep(scan_delay);
								json!({"success": true, "bestblock": genesis.to_string(), "unspents": []})
							},
							_ => json!(null),
						};
						json!({"id": id, "result": result, "error": null})
					};
					let resp = match req.as_array() {
						Some(batch) => Value::Array(batch.iter().map(&mut answer).collect()),
						None => answer(&req),
					};
					let out = resp.to_string();
					let _ = write!(
						stream,
						"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
						out.len(), out
					);
				});
			}
		});
		url
	}

	fn make_plain_and_sealed_deposits(
		genesis: elements::BlockHash,
		operator: &Keypair,
	) -> (Value, String, Keypair, Value, String) {
		use elements::confidential;
		let secp = Secp256k1::new();
		let op = operator.x_only_public_key().0;
		let owner_kp = Keypair::from_seckey_slice(&secp, &[11; 32]).unwrap();
		let owner = owner_kp.x_only_public_key().0;
		let chain = Chain::new(genesis);
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let issuance_in = elements::TxIn {
			previous_output: OutPoint::new(elements::Txid::from_byte_array([0x44; 32]), 0),
			asset_issuance: elements::AssetIssuance {
				asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
				asset_entropy: [0x12; 32],
				amount: confidential::Value::Explicit(1),
				inflation_keys: confidential::Value::Null,
				..Default::default()
			},
			..Default::default()
		};
		let token = issuance_in.issuance_ids().0;
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w = RelativeTime::from_seconds_ceil(36 * 3600).unwrap();
		let expiries = vec![MedianTime::from_consensus(1_800_000_000 + 28 * 86_400).unwrap()];
		let schedule = ClockSchedule::new(token, op, w, expiries).unwrap();
		let preimage = [0x55u8; 32];
		let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
		let leaves: Vec<LeafSpec> = (0..4u8).map(|i| LeafSpec {
			claim: None,
			template: arca_covenant::Template::Vtxo1,
			owner: if i == 0 { owner } else { Keypair::from_seckey_slice(&secp, &[i + 20; 32]).unwrap().x_only_public_key().0 },
			value: 1_000_000,
			owner_nonce: [i + 1; 32],
			operator_nonce: [i + 101; 32],
			exit_delay: w,
			unlock_hash: if i == 0 { unlock_hash } else { [i + 60; 32] },
			htlc: None,
			order: None,
			landing: None,
			channel: None,
		}).collect();
		let params = TreeParams { asset, chain, schedule: schedule.clone(), burn: false, delegated_reclaim: false, radix: 4,
			reserve: ReserveRule::Fixed { node: 1, entry: 1 }, min_leaf: 1000 };
		let tree = Tree::build(params, &leaves).unwrap();
		let leaf_record = tree.record(0);
		let round_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![issuance_in],
			output: vec![
				tree.batch_output().txout(),
				elements::TxOut {
					asset: confidential::Asset::Explicit(token),
					value: confidential::Value::Explicit(1),
					nonce: confidential::Nonce::Null,
					script_pubkey: schedule.clock0_script_pubkey(),
					witness: Default::default(),
				},
			],
		};
		let valid_leaf = leaf_record.validate(&round_tx, &WalletPolicy::new(chain, op, now), &owner, &[1; 32]).unwrap();
		let auth_t = MedianTime::from_consensus(1_800_000_000 + 28 * 86_400 - DEPOSIT_LEAD).unwrap();
		let auths = valid_leaf.branch.nodes.iter().map(|n| {
			let sig = secp.sign_schnorr_no_aux_rand(&elements::secp256k1_zkp::Message::from_digest(n.unroll_authorisation(auth_t).digest), &owner_kp);
			(sig, auth_t)
		}).collect();
		let record = CoinRecord::Leaf { record: leaf_record, preimage, auths };
		let rec_bytes = record.to_bytes().unwrap();
		let plain_id = hex(&bark::arca::tower::deposit_id(&rec_bytes));
		let plain_body = json!({
			"genesis_hash": genesis.to_string(),
			"record": hex(&rec_bytes),
			"bases": [hex(&elements::encode::serialize(&round_tx))],
		});

		let salt = [0x99u8; 32];
		let wkey = withdraw_key(&owner_kp, &salt).unwrap();
		let trigger = [b"R".as_slice(), schedule.r().script_pubkey().as_bytes(), &token.into_inner().to_byte_array()[..]].concat();
		let _ = hint_of(&chain, &trigger);
		let payload = json!({"record": hex(&rec_bytes), "bases": [hex(&elements::encode::serialize(&round_tx))]}).to_string();
		let (sealed, sealed_id) = seal(&chain, payload.as_bytes(), &[trigger], &wkey.x_only_public_key().0, &salt).unwrap();
		let sealed_body = json!({"genesis_hash": genesis.to_string(), "sealed": sealed});
		(plain_body, plain_id, owner_kp, sealed_body, hex(&sealed_id))
	}

	/// While `tower_pass()` is blocked inside a 1.5s `scantxoutset` RPC,
	/// concurrent HTTP `GET /v1/info`, `POST /v1/deposits`, and
	/// `POST /v1/withdrawals` must complete in < 200ms and their state
	/// mutations must survive when `tower_pass()` finishes.
	#[test]
	fn http_requests_do_not_block_during_slow_tower_pass_and_preserve_concurrent_updates() {
		let secp = Secp256k1::new();
		let operator = Keypair::from_seckey_slice(&secp, &[200; 32]).unwrap();
		let op_pk = operator.x_only_public_key().0;
		let genesis = elements::BlockHash::from_byte_array([0x42; 32]);

		let (scan_entered_tx, scan_entered_rx) = mpsc::channel();
		let node_url = slow_scan_mock_node(genesis, Duration::from_millis(1500), scan_entered_tx);

		let dir = std::env::temp_dir().join(format!("arca-cli-tower-nonblock-{}-{}", std::process::id(),
			std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join("mnemonic"), TEST_MNEMONIC).unwrap();
		std::fs::write(dir.join("node_password"), "p").unwrap();
		{
			let s = Store::open(&dir.join("arca.sqlite")).unwrap();
			let meta = [
				("server", "http://127.0.0.1:1".to_string()),
				("node_url", node_url.clone()),
				("node_user", "u".to_string()),
				("node_cookie", String::new()),
				("account", "0".to_string()),
				("exit_delay_units", "254".to_string()),
				("min_exit_delay_units", "254".to_string()),
				("max_exit_delay_units", "338".to_string()),
				("chain_name", "elementsregtest".to_string()),
				("operator", op_pk.to_string()),
				("keepers", json!({"keys": [], "required": 0}).to_string()),
				("anchor_depth", String::new()),
				("birthday", "0".to_string()),
				("tip_height", "1".to_string()),
				("tip_hash", genesis.to_string()),
				("genesis", genesis.to_string()),
				("tower_scanned", format!("1:{}", genesis)),
				("tower_scanned_locator", json!([[1, genesis.to_string()]]).to_string()),
			];
			s.set_metas(&meta).unwrap();
		}

		let (plain_body, plain_id, owner_kp, sealed_body, sealed_id) = make_plain_and_sealed_deposits(genesis, &operator);

		let mut http_w = Wallet::open(&dir).unwrap();
		// Pre-seed one `held` plain deposit so the first `tower_pass()` enters `scantxoutset`.
		let seeded = http_w.tower_call("deposit", &plain_body).unwrap();
		assert_eq!(seeded["deposit"], plain_id);

		let mut pass_w = http_w.open_sibling().unwrap();
		let shutdown = Shutdown::new();
		let srv_shutdown = shutdown.clone();
		let (ready_tx, ready_rx) = mpsc::channel();
		let server_thread = std::thread::spawn(move || {
			serve_split(
				"127.0.0.1:0",
				30,
				"arca watchtower test",
				srv_shutdown,
				|at| { let _ = ready_tx.send(at); },
				|call, body| match http_w.tower_call(call, body) {
					Ok(v) => (200, v),
					Err(e) => refusal(&e),
				},
				move || match pass_w.tower_pass() {
					Ok(v) => (200, v),
					Err(e) => (503, json!({"error": e.to_string()})),
				},
			)
		});

		let addr = ready_rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
		// Wait until `tower_pass()` is confirmed blocked inside the 1.5s `scantxoutset`.
		scan_entered_rx.recv_timeout(Duration::from_secs(5)).expect("pass entered slow scantxoutset");

		let t_info = Instant::now();
		let (st_info, info) = http_call(addr, "GET", "/v1/info", None);
		let d_info = t_info.elapsed();
		assert_eq!(st_info, 200, "{}", info);
		assert!(d_info < Duration::from_millis(200), "GET /v1/info blocked for {:?} during slow scantxoutset", d_info);

		let t_dep = Instant::now();
		let (st_dep, dep) = http_call(addr, "POST", "/v1/deposits", Some(&json!({"deposits": [sealed_body]})));
		let d_dep = t_dep.elapsed();
		assert_eq!(st_dep, 200, "{}", dep);
		assert_eq!(dep["answers"][0]["ok"]["deposit"], sealed_id);
		assert!(d_dep < Duration::from_millis(200), "POST /v1/deposits blocked for {:?} during slow scantxoutset", d_dep);

		let owner_pk = owner_kp.x_only_public_key().0;
		let mut did = [0u8; 32];
		for i in 0..32 {
			did[i] = u8::from_str_radix(&plain_id[2 * i..2 * i + 2], 16).unwrap();
		}
		let digest = withdraw_digest(&Chain::new(genesis), &owner_pk, &did);
		let sig = secp.sign_schnorr_no_aux_rand(&elements::secp256k1_zkp::Message::from_digest(digest), &owner_kp);
		let wd_body = json!({"withdrawals": [{"deposit": plain_id, "owner": owner_pk.to_string(), "signature": hex(sig.as_ref())}]});
		let t_wd = Instant::now();
		let (st_wd, wd) = http_call(addr, "POST", "/v1/withdrawals", Some(&wd_body));
		let d_wd = t_wd.elapsed();
		assert_eq!(st_wd, 200, "{}", wd);
		assert_eq!(wd["answers"][0]["ok"]["withdrawn"], true);
		assert!(d_wd < Duration::from_millis(200), "POST /v1/withdrawals blocked for {:?} during slow scantxoutset", d_wd);

		// Shutdown cleanly (waits for the in-flight 1.5s pass to finish and joins all threads).
		shutdown.trigger();
		let res = server_thread.join().unwrap().unwrap();
		assert_eq!(res["stopped"], true);

		// Verify persisted state after the in-flight pass finished: plain_id
		// stayed withdrawn and sealed_id stayed stored.
		let check_w = Wallet::open(&dir).unwrap();
		let deps = check_w.tower_deposits().unwrap();
		let list = deps.as_array().unwrap();
		assert_eq!(list.len(), 1, "expected only sealed deposit remaining: {:?}", list);
		assert_eq!(list[0]["deposit"], sealed_id);
		assert_eq!(list[0]["state"], "sealed");

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `serve_split` guarantees single-flight passes (never overlapping two
	/// passes) and shuts down promptly while the pass thread is sleeping on a
	/// long interval, joining all threads without hanging.
	#[test]
	fn single_flight_passes_and_clean_shutdown_while_idle() {
		let in_flight = Arc::new(AtomicUsize::new(0));
		let max_in_flight = Arc::new(AtomicUsize::new(0));
		let runs = Arc::new(AtomicUsize::new(0));
		let (first_done_tx, first_done_rx) = mpsc::channel();
		let first_done = Arc::new(Mutex::new(Some(first_done_tx)));

		let shutdown = Shutdown::new();
		let srv_shutdown = shutdown.clone();
		let (ready_tx, ready_rx) = mpsc::channel();
		let inf = in_flight.clone();
		let max_inf = max_in_flight.clone();
		let r_cnt = runs.clone();

		let server_thread = std::thread::spawn(move || {
			serve_split(
				"127.0.0.1:0",
				60,
				"arca watchtower single-flight test",
				srv_shutdown,
				|at| { let _ = ready_tx.send(at); },
				|call, _| match call {
					"info" => (200, json!({"ok": true})),
					_ => (404, json!({"error": "not found"})),
				},
				move || {
					let now = inf.fetch_add(1, Ordering::SeqCst) + 1;
					max_inf.fetch_max(now, Ordering::SeqCst);
					std::thread::sleep(Duration::from_millis(50));
					r_cnt.fetch_add(1, Ordering::SeqCst);
					inf.fetch_sub(1, Ordering::SeqCst);
					if let Some(tx) = first_done.lock().unwrap().take() {
						let _ = tx.send(());
					}
					(200, json!({"acted": []}))
				},
			)
		});

		let addr = ready_rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
		first_done_rx.recv_timeout(Duration::from_secs(5)).expect("first pass completed");
		let (st, body) = http_call(addr, "GET", "/v1/info", None);
		assert_eq!((st, body["ok"].as_bool()), (200, Some(true)));

		// Trigger shutdown while the pass thread is sleeping on its 60s interval.
		let t_stop = Instant::now();
		shutdown.trigger();
		let res = server_thread.join().unwrap().unwrap();
		let d_stop = t_stop.elapsed();
		assert_eq!(res["stopped"], true);
		assert!(d_stop < Duration::from_millis(500), "shutdown took {:?} instead of waking promptly", d_stop);
		assert_eq!(max_in_flight.load(Ordering::SeqCst), 1, "passes must never overlap");
		assert_eq!(in_flight.load(Ordering::SeqCst), 0);
		assert_eq!(runs.load(Ordering::SeqCst), 1);
	}

	/// If the background pass worker panics, `serve_split` must immediately
	/// stop serving HTTP requests and return an error instead of continuing to
	/// answer `/v1/info` and accept deposits while unmonitored.
	#[test]
	fn pass_worker_panic_stops_http_server_and_returns_error() {
		let shutdown = Shutdown::new();
		let (ready_tx, ready_rx) = mpsc::channel();
		let server_thread = std::thread::spawn(move || {
			serve_split(
				"127.0.0.1:0",
				60,
				"arca watchtower panic test",
				shutdown,
				|at| { let _ = ready_tx.send(at); },
				|_, _| (200, json!({"ok": true})),
				move || -> (u16, Value) {
					panic!("simulated pass failure");
				},
			)
		});

		let addr = ready_rx.recv_timeout(Duration::from_secs(5)).expect("server ready");
		let start = Instant::now();
		let res = server_thread.join().unwrap();
		assert!(start.elapsed() < Duration::from_secs(2), "server did not stop promptly after pass panic");
		let err = res.expect_err("panicking pass worker must return an error");
		assert!(err.to_string().contains("simulated pass failure"), "unexpected error: {}", err);
		assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_err(), "listener must be closed after pass panic");
	}
}
