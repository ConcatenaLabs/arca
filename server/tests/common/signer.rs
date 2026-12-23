//! `arca-signer` run as its own process for a test, with a key file it alone
//! reads and a socket in a directory of the test's.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use elements::secp256k1_zkp::Keypair;
use elements::BlockHash;

pub struct SignerProcess {
	child: Child,
	pub dir: PathBuf,
	pub socket: PathBuf,
	chain_extra: Vec<String>,
}

fn hex(b: &[u8]) -> String {
	b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// A fresh directory for one signer.
pub fn signer_dir() -> PathBuf {
	static N: AtomicUsize = AtomicUsize::new(0);
	// Short: a Unix socket path is limited to about 100 bytes.
	let dir = PathBuf::from(format!("/tmp/arca-signer-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
	let _ = std::fs::remove_dir_all(&dir);
	std::fs::create_dir_all(&dir).unwrap();
	std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
	dir
}

/// Writes `key`'s secret to a file of mode `mode` in `dir`.
pub fn key_file(dir: &std::path::Path, key: &Keypair, mode: u32) -> PathBuf {
	let path = dir.join("operator.key");
	std::fs::write(&path, hex(&key.secret_bytes())).unwrap();
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
	path
}

/// Makes a new record at `record` for the key in `key_file`, without
/// keepers, as an operator does once for a new key: the signer's output.
pub fn create_record(key_file: &std::path::Path, genesis: BlockHash, record: &std::path::Path) -> std::process::Output {
	create_record_with(key_file, genesis, record, &["--no-keepers".to_string()])
}

/// Makes a new record at `record` naming the keepers `keys`, `required` of
/// them to hold every head: the signer's output.
pub fn create_record_kept(key_file: &std::path::Path, genesis: BlockHash, record: &std::path::Path,
	keys: &[elements::secp256k1_zkp::XOnlyPublicKey], required: usize) -> std::process::Output
{
	let mut a = vec![];
	for k in keys {
		a.push("--keeper-key".to_string());
		a.push(hex(&k.serialize()));
	}
	a.push("--keepers-required".into());
	a.push(required.to_string());
	create_record_with(key_file, genesis, record, &a)
}

/// `arca-signer --create-record` with `args` (the record's keepers).
pub fn create_record_with(key_file: &std::path::Path, genesis: BlockHash, record: &std::path::Path, args: &[String])
	-> std::process::Output
{
	Command::new(env!("CARGO_BIN_EXE_arca-signer"))
		.args(["--key-file", key_file.to_str().unwrap(), "--genesis", &genesis.to_string(), "--record", record.to_str().unwrap(),
			"--create-record"])
		.args(args)
		.output().unwrap()
}

impl SignerProcess {
	pub fn start(key: &Keypair, genesis: BlockHash) -> SignerProcess {
		Self::start_with_node(key, genesis, None)
	}

	pub fn start_with_node(key: &Keypair, genesis: BlockHash, node_url: Option<String>) -> SignerProcess {
		let dir = signer_dir();
		let file = key_file(&dir, key, 0o600);
		let socket = dir.join("signer.sock");
		let made = create_record(&file, genesis, &dir.join("signer.record"));
		assert!(made.status.success(), "the signer's record: {}", String::from_utf8_lossy(&made.stderr));
		let chain_extra = match node_url {
			Some(url) => {
				let cookie = dir.join("chain.cookie");
				std::fs::write(&cookie, "arca:arca").unwrap();
				vec!["--chain-node".into(), url, "--chain-cookie".into(), cookie.to_str().unwrap().into()]
			},
			None => vec![],
		};
		let child = Command::new(env!("CARGO_BIN_EXE_arca-signer"))
			.args(["--key-file", file.to_str().unwrap(), "--genesis", &genesis.to_string(), "--socket", socket.to_str().unwrap(),
				"--record", dir.join("signer.record").to_str().unwrap()])
			.args(&chain_extra)
			.stdout(Stdio::null()).stderr(Stdio::null())
			.spawn().unwrap();
		let start = Instant::now();
		while !socket.exists() {
			assert!(start.elapsed() < Duration::from_secs(20), "the signer did not open its socket");
			std::thread::sleep(Duration::from_millis(50));
		}
		SignerProcess { child, dir, socket, chain_extra }
	}

	/// The signer's one-spend record.
	pub fn record(&self) -> PathBuf {
		self.dir.join("signer.record")
	}

	pub fn pid(&self) -> u32 {
		self.child.id()
	}

	/// Stops the signer: the server can no longer reach `S`.
	pub fn kill(&mut self) {
		let _ = self.child.kill();
		let _ = self.child.wait();
		let _ = std::fs::remove_file(self.listens_at());
	}

	/// Where the signer listens: its socket, or, while a [`SignerTap`] is on
	/// it, the socket behind the tap, so a restart keeps the tap in front.
	fn listens_at(&self) -> PathBuf {
		if self.dir.join("tap.on").exists() { self.dir.join("signer.real.sock") } else { self.socket.clone() }
	}

	/// Starts it again on the same key, record and socket, with `extra`
	/// arguments (an issuer-operated asset's `--issuer`, say); its log to
	/// `signer.log` in its directory.
	pub fn restart_with(&mut self, genesis: BlockHash, extra: &[String]) {
		self.kill();
		let file = self.dir.join("operator.key");
		let log = std::fs::File::create(self.dir.join("signer.log")).unwrap();
		self.child = Command::new(env!("CARGO_BIN_EXE_arca-signer"))
			.args(["--key-file", file.to_str().unwrap(), "--genesis", &genesis.to_string(), "--socket", self.listens_at().to_str().unwrap(),
				"--record", self.record().to_str().unwrap()])
			.args(&self.chain_extra)
			.args(extra)
			.stdout(Stdio::null()).stderr(log)
			.spawn().unwrap();
		let start = Instant::now();
		while !self.listens_at().exists() {
			assert!(start.elapsed() < Duration::from_secs(20), "the signer did not open its socket: {}",
				std::fs::read_to_string(self.dir.join("signer.log")).unwrap_or_default());
			std::thread::sleep(Duration::from_millis(50));
		}
	}

	/// The signer's log since [`SignerProcess::restart_with`].
	pub fn log(&self) -> String {
		std::fs::read_to_string(self.dir.join("signer.log")).unwrap_or_default()
	}

	/// Starts it again on the same key and socket.
	pub fn restart(&mut self, key: &Keypair, genesis: BlockHash) {
		self.kill();
		let file = self.dir.join("operator.key");
		let _ = key;
		self.child = Command::new(env!("CARGO_BIN_EXE_arca-signer"))
			.args(["--key-file", file.to_str().unwrap(), "--genesis", &genesis.to_string(), "--socket", self.listens_at().to_str().unwrap(),
				"--record", self.record().to_str().unwrap()])
			.args(&self.chain_extra)
			.stdout(Stdio::null()).stderr(Stdio::null())
			.spawn().unwrap();
		let start = Instant::now();
		while !self.listens_at().exists() {
			assert!(start.elapsed() < Duration::from_secs(20), "the signer did not open its socket");
			std::thread::sleep(Duration::from_millis(50));
		}
	}
}

impl Drop for SignerProcess {
	fn drop(&mut self) {
		let _ = self.child.kill();
		let _ = self.child.wait();
		let _ = std::fs::remove_dir_all(&self.dir);
	}
}

/// A tap on a signer's socket: the server's requests pass through it to the
/// signer, one request and one answer a connection, as the server asks. While
/// [`SignerTap::cut`] names an operation, a request of it is dropped
/// unanswered, as when the signer goes away in the middle of a call; the
/// requests before it in the same piece of work have been signed and
/// recorded. While [`SignerTap::garble`] is on, every owner's signature a
/// request carries reaches the signer with one character changed, so the
/// signer declines the request (`declined`), on its own key, chain and
/// record, as it declines any request whose owner did not sign it.
/// Dropping the tap puts the signer's own socket back.
pub struct SignerTap {
	at: PathBuf,
	real: PathBuf,
	cut: std::sync::Arc<std::sync::Mutex<Option<String>>>,
	garble: std::sync::Arc<std::sync::atomic::AtomicBool>,
	stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
	thread: Option<std::thread::JoinHandle<()>>,
}

impl SignerTap {
	pub fn on(signer: &SignerProcess) -> SignerTap {
		use std::io::{BufRead, BufReader, Write};
		use std::os::unix::net::{UnixListener, UnixStream};
		let at = signer.socket.clone();
		let real = signer.dir.join("signer.real.sock");
		std::fs::rename(&at, &real).unwrap();
		std::fs::write(signer.dir.join("tap.on"), b"").unwrap();
		let listener = UnixListener::bind(&at).unwrap();
		listener.set_nonblocking(true).unwrap();
		let cut = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
		let garble = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
		let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
		let (c, g, s, r) = (cut.clone(), garble.clone(), stop.clone(), real.clone());
		let thread = std::thread::spawn(move || {
			while !s.load(Ordering::SeqCst) {
				let (client, _) = match listener.accept() {
					Ok(x) => x,
					Err(_) => {
						std::thread::sleep(Duration::from_millis(10));
						continue;
					},
				};
				let (c, g, r) = (c.clone(), g.clone(), r.clone());
				std::thread::spawn(move || {
					client.set_nonblocking(false).unwrap();
					let mut reader = BufReader::new(client.try_clone().unwrap());
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 {
						return;
					}
					let v = serde_json::from_str::<serde_json::Value>(&line).unwrap_or_default();
					let op = v["op"].as_str().map(String::from).unwrap_or_default();
					// A check signs nothing: it passes, so what is cut is the
					// request that would sign.
					let check = v["check"].as_bool().unwrap_or(false);
					if !check && c.lock().unwrap().as_deref() == Some(op.as_str()) {
						println!("signer tap: request {} dropped unanswered", op);
						return;
					}
					if g.load(Ordering::SeqCst) {
						let mut v = v.clone();
						if garble_owner_sigs(&mut v) {
							println!("signer tap: request {} carries an owner's signature changed", op);
							line = format!("{}\n", v);
						}
					}
					let Ok(mut up) = UnixStream::connect(&r) else { return };
					if up.write_all(line.as_bytes()).is_err() {
						return;
					}
					let mut answer = String::new();
					let _ = BufReader::new(up).read_line(&mut answer);
					let mut client = client;
					let _ = client.write_all(answer.as_bytes());
				});
			}
		});
		SignerTap { at, real, cut, garble, stop, thread: Some(thread) }
	}

	/// Changes one character of every owner's signature in the requests
	/// from now, checks included; `false` passes them as they are again.
	pub fn garble(&self, on: bool) {
		self.garble.store(on, Ordering::SeqCst);
	}

	/// Drops every request of operation `op` unanswered from now, but a
	/// check (which signs nothing); `None` passes everything again.
	pub fn cut(&self, op: Option<&str>) {
		*self.cut.lock().unwrap() = op.map(String::from);
	}
}

impl Drop for SignerTap {
	fn drop(&mut self) {
		self.stop.store(true, Ordering::SeqCst);
		if let Some(t) = self.thread.take() {
			let _ = t.join();
		}
		let _ = std::fs::remove_file(&self.at);
		let _ = std::fs::rename(&self.real, &self.at);
		let _ = std::fs::remove_file(self.real.with_file_name("tap.on"));
	}
}

/// Changes the first hex digit of every `owner_sig` in a request, wherever it
/// sits; true when there was one.
fn garble_owner_sigs(v: &mut serde_json::Value) -> bool {
	match v {
		serde_json::Value::Object(m) => {
			let mut any = false;
			for (k, x) in m.iter_mut() {
				if k == "owner_sig" {
					if let Some(sig) = x.as_str().filter(|s| !s.is_empty()) {
						let first = if sig.starts_with('0') { '1' } else { '0' };
						*x = serde_json::Value::String(format!("{}{}", first, &sig[1..]));
						any = true;
					}
				} else {
					any |= garble_owner_sigs(x);
				}
			}
			any
		},
		serde_json::Value::Array(a) => a.iter_mut().fold(false, |any, x| garble_owner_sigs(x) | any),
		_ => false,
	}
}
