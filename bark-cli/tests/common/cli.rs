//! The `arca` binary, run as a user runs it: one process per command, its
//! JSON read back.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;

/// How long one `arca` command may run before its test fails, unless
/// `ARCA_TEST_COMMAND_TIMEOUT_SECS` sets another bound: several times the
/// slowest command of any scenario on CI (a `sync` of a wallet of thousands
/// of coins), so a command that hangs fails its test in minutes, showing
/// what it wrote, and does not hold the job (arca #946).
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(600);

/// The bound on one command: `ARCA_TEST_COMMAND_TIMEOUT_SECS`, else
/// [`COMMAND_TIMEOUT`].
pub fn command_timeout() -> Duration {
	parse_timeout(std::env::var("ARCA_TEST_COMMAND_TIMEOUT_SECS").ok().as_deref())
}

fn parse_timeout(value: Option<&str>) -> Duration {
	value.and_then(|s| s.trim().parse::<u64>().ok()).map(|n| Duration::from_secs(n.clamp(1, 86_400)))
		.unwrap_or(COMMAND_TIMEOUT)
}

/// The most of a command's answer [`Arca::ok`] prints, and of its standard
/// error [`Arca::run`] prints, unless `ARCA_TEST_FULL_OUTPUT` is set. A
/// wallet of thousands of coins answers `coins` with megabytes on one line,
/// and the job's log as GitHub serves it (`gh run view --log`) ends at the
/// first line longer than 64 KiB: a run that went on, and passed, looked as
/// if it had hung there (arca #946).
pub const SHOWN_BYTES: usize = 60_000;

/// `text`, cut to [`SHOWN_BYTES`] with a note of what was left out, unless
/// `ARCA_TEST_FULL_OUTPUT` is set.
pub fn shown(text: &str) -> String {
	if text.len() <= SHOWN_BYTES || std::env::var("ARCA_TEST_FULL_OUTPUT").is_ok_and(|s| truthy(&s)) {
		return text.to_string();
	}
	let mut cut = SHOWN_BYTES;
	while !text.is_char_boundary(cut) {
		cut -= 1;
	}
	format!("{}… ({} bytes in all; ARCA_TEST_FULL_OUTPUT=1 prints every one)", &text[..cut], text.len())
}

/// The last `n` bytes of `b` as text, for a command's output shown when it
/// is killed.
fn tail(b: &[u8], n: usize) -> String {
	let from = b.len().saturating_sub(n);
	format!("{}{}", if from > 0 { format!("[{} bytes before] …", from) } else { String::new() }, String::from_utf8_lossy(&b[from..]))
}

/// What one run of `arca` gave: its exit status, and what it wrote.
pub struct Ran {
	pub status: ExitStatus,
	pub stdout: Vec<u8>,
	pub stderr: Vec<u8>,
}

pub struct Arca {
	pub name: String,
	pub dir: PathBuf,
	/// The `--witness-patience` each command is run with, in seconds: a few,
	/// so that a test whose operator is gone does not wait a minute at each
	/// `sync`; a test of the patience itself sets the wallet's default.
	pub patience: std::cell::Cell<u64>,
	/// The `arca` binary: this build's, or another build's
	/// ([`Arca::built_from`]).
	pub bin: PathBuf,
}

/// The patience the tests run the wallet with, unless one sets another.
pub const TEST_PATIENCE: u64 = 3;

/// Every wallet name taken in this process: the tests of one binary run at
/// once in one process, and two wallets of one name would share, and delete,
/// one directory.
static NAMES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

impl Arca {
	pub fn new(name: &str) -> Arca {
		{
			let mut taken = NAMES.lock().unwrap_or_else(|e| e.into_inner());
			assert!(!taken.iter().any(|n| n == name), "two wallets named {} in one test binary: the tests run at once in one process, \
				and would share, and delete, one wallet directory", name);
			taken.push(name.to_string());
		}
		let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("arca-cli-wallet-{}-{}", std::process::id(), name));
		let _ = std::fs::remove_dir_all(&dir);
		Arca { name: name.into(), dir, patience: std::cell::Cell::new(TEST_PATIENCE), bin: PathBuf::from(env!("CARGO_BIN_EXE_arca")) }
	}

	/// A wallet run by the `arca` binary at `bin`: an older build, as a
	/// holder who has not updated runs it.
	pub fn built_from(name: &str, bin: &std::path::Path) -> Arca {
		Arca { bin: bin.to_path_buf(), ..Arca::new(name) }
	}

	/// Runs `arca` with `args` to its end, as a user runs it, within
	/// [`command_timeout`] ([`Self::exec_within`]).
	pub fn exec(&self, args: &[&str]) -> Ran {
		self.exec_within(args, command_timeout())
	}

	/// Runs `arca` with `args` to its end, as a user runs it, within `limit`:
	/// a command still running then is killed, and the test fails with what
	/// it wrote. Each pipe is read on a thread of its own as the command
	/// writes, so a full one never stalls it.
	pub fn exec_within(&self, args: &[&str], limit: Duration) -> Ran {
		tokio::task::block_in_place(|| {
			let started = Instant::now();
			let mut child = Command::new(&self.bin)
				.arg("--datadir").arg(&self.dir).arg("--witness-patience").arg(self.patience.get().to_string()).args(args)
				.env("ARCA_NODE_PASSWORD", "arca")
				.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
				.spawn().expect("run arca");
			let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
			let pipes: [(bool, Box<dyn Read + Send>); 2] =
				[(true, Box::new(child.stdout.take().expect("its stdout"))), (false, Box::new(child.stderr.take().expect("its stderr")))];
			let mut readers = Vec::new();
			for (is_stdout, mut pipe) in pipes {
				let tx = tx.clone();
				readers.push(std::thread::spawn(move || {
					let mut got = vec![];
					let _ = pipe.read_to_end(&mut got);
					let _ = tx.send((is_stdout, got));
				}));
			}
			drop(tx);
			// Both pipes read to their end (the command has closed them, as it
			// does when it ends), or the bound reached.
			let deadline = started.checked_add(limit.min(Duration::from_secs(86_400))).unwrap_or(started);
			let (mut stdout, mut stderr) = (None, None);
			let take = |until: Instant, stdout: &mut Option<Vec<u8>>, stderr: &mut Option<Vec<u8>>| {
				while stdout.is_none() || stderr.is_none() {
					match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
						Ok((true, b)) => *stdout = Some(b),
						Ok((false, b)) => *stderr = Some(b),
						Err(_) => return,
					}
				}
			};
			take(deadline, &mut stdout, &mut stderr);
			if stdout.is_some() && stderr.is_some() {
				loop {
					if let Some(status) = child.try_wait().expect("wait for arca") {
						for reader in readers { reader.join().expect("output reader"); }
						return Ran { status, stdout: stdout.unwrap_or_default(), stderr: stderr.unwrap_or_default() };
					}
					if Instant::now() >= deadline {
						break;
					}
					std::thread::sleep(Duration::from_millis(5));
				}
			}
			let _ = child.kill();
			let grace = Instant::now() + Duration::from_secs(5);
			while child.try_wait().ok().flatten().is_none() && Instant::now() < grace {
				std::thread::sleep(Duration::from_millis(5));
			}
			// What it wrote, as far as its pipes give it up once it is gone.
			take(grace, &mut stdout, &mut stderr);
			for reader in readers {
				if reader.is_finished() { let _ = reader.join(); }
			}
			let shown_args: Vec<String> = args.iter().map(|a| a.chars().take(40).collect()).collect();
			panic!("{} arca {:?} was still running after {} s, past its bound of {} s, and was killed (ARCA_TEST_COMMAND_TIMEOUT_SECS sets \
				the bound)\n--- its standard output:\n{}\n--- its standard error:\n{}", self.name, shown_args, started.elapsed().as_secs(),
				limit.as_secs(), stdout.map_or_else(|| "(not read)".into(), |b| tail(&b, 16 * 1024)),
				stderr.map_or_else(|| "(not read)".into(), |b| tail(&b, 16 * 1024)));
		})
	}

	/// Runs `arca` with `args`: whether it succeeded, its JSON, and what it
	/// wrote to its standard error.
	pub fn run_full(&self, args: &[&str]) -> (bool, Value, String) {
		let out = self.exec(args);
		let json: Value = serde_json::from_slice(&out.stdout)
			.unwrap_or_else(|e| panic!("{} {:?}: not JSON ({}):\n{}\n{}", self.name, args.iter().map(|a| a.chars().take(40).collect::<String>()).collect::<Vec<_>>(), e, shown(&String::from_utf8_lossy(&out.stdout)),
				shown(&String::from_utf8_lossy(&out.stderr))));
		(out.status.success(), json, String::from_utf8_lossy(&out.stderr).to_string())
	}

	/// Runs `arca` with `args`: whether it succeeded, and its JSON.
	pub fn run(&self, args: &[&str]) -> (bool, Value) {
		let out = self.exec(args);
		let json: Value = serde_json::from_slice(&out.stdout)
			.unwrap_or_else(|e| panic!("{} {:?}: not JSON ({}):\n{}\n{}", self.name, args.iter().map(|a| a.chars().take(40).collect::<String>()).collect::<Vec<_>>(), e, shown(&String::from_utf8_lossy(&out.stdout)),
				shown(&String::from_utf8_lossy(&out.stderr))));
		let stderr = String::from_utf8_lossy(&out.stderr);
		if !stderr.trim().is_empty() {
			println!("  [{} stderr] {}", self.name, shown(stderr.trim()));
		}
		(out.status.success(), json)
	}

	/// Runs `arca`, which must succeed; prints (at most [`SHOWN_BYTES`] of
	/// it) and returns its JSON.
	pub fn ok(&self, args: &[&str]) -> Value {
		let (ok, v) = self.run(args);
		let shown_args: Vec<String> = args.iter().map(|a| a.chars().take(40).collect()).collect();
		assert!(ok, "{} arca {:?} failed:\n{}", self.name, shown_args, shown(&v.to_string()));
		println!("{} $ arca {}\n{}", self.name, shown_args.join(" "), shown(&serde_json::to_string(&v).unwrap()));
		v
	}

	/// Runs `arca`, which must refuse with a message holding `why`; prints the
	/// refusal and returns its message.
	pub fn refused(&self, args: &[&str], why: &str) -> String {
		let (ok, v) = self.run(args);
		let shown_args: Vec<String> = args.iter().map(|a| a.chars().take(40).collect()).collect();
		assert!(!ok, "{} arca {:?} succeeded, and should have been refused ({}): {}", self.name, shown_args, why, shown(&v.to_string()));
		let msg = v["error"]["message"].as_str().unwrap_or("").to_string();
		assert!(msg.contains(why), "{} arca {:?}: refused for another reason than {:?}: {}", self.name, shown_args, why, shown(&msg));
		println!("{} $ arca {}\n  REFUSED: {}", self.name, shown_args.join(" "), shown(&msg));
		msg
	}
}

/// Whether `sync`'s answer `s` handed over the forfeits of every
/// participation it moved: each reads `forfeiting` among its
/// `participations`, or is among those `held` handed over first, whose round
/// a server's runner may have broadcast by the time the later step looked.
#[allow(dead_code)]
pub fn handed_over(s: &serde_json::Value) -> bool {
	let held: Vec<&serde_json::Value> = s["held"].as_array().map(|h| h.iter().filter(|p| p["state"] == "forfeiting").collect())
		.unwrap_or_default();
	let ps = s["participations"].as_array().cloned().unwrap_or_default();
	!ps.is_empty() && ps.iter().all(|p| p["state"] == "forfeiting" || held.iter().any(|h| h["participation"] == p["participation"]))
}

fn truthy(value: &str) -> bool {
	value == "1" || value.eq_ignore_ascii_case("true")
}

#[test]
fn runner_environment_bounds() {
	for (value, expected) in [("0", 1), ("86401", 86400), ("18446744073709551615", 86400), ("invalid", 600), ("18446744073709551616", 600)] {
		assert_eq!(parse_timeout(Some(value)).as_secs(), expected);
	}
	assert!(truthy("1") && truthy("TrUe"));
	assert!(!truthy("0") && !truthy("") && !truthy("false"));
}
