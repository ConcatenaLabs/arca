//! JSON over HTTP: the interface a wallet speaks.
//!
//! Every call is under `/v1/`, so the server can sit behind one same-origin
//! path of a reverse proxy, which terminates TLS. Every request body is
//! bounded before it is read, let alone parsed: a body over the limit is
//! refused with 413 whatever it holds. Every refusal is a JSON object with a
//! stable code and a sentence (`api::ErrorBody`).
//!
//! | Call | Method | Authenticated |
//! |---|---|---|
//! | `info` | GET | no |
//! | `operator_nonce` | POST | no: issued at a bounded rate, overall and for each source ([`Limiter`]) |
//! | `challenge` | POST | no: stored nowhere, and not limited ([`crate::auth`]) |
//! | `register_board`, `board_status` | POST | no |
//! | `cosign_transfer` | POST | by the owners' signatures over the transfer itself |
//! | `lightning_send` | POST | by the owners' signatures over the transfer that pays the invoice |
//! | `lightning_send_status` | POST | no: the payment hash names it, and a preimage proves only a payment |
//! | `lightning_receive` | POST | by the signature of the key the leaf is asked under; at the nonces' rate |
//! | `lightning_receive_status` | POST | no: the payment hash names it |
//! | `lightning_receive_claim` | POST | by the preimage, and the owners' signatures over the transfer of the leaf |
//! | `lightning_preimage` | POST | by the preimage, which opens the hash |
//! | `lock_status` | POST | no: the payment hash names the locks ([`crate::locks`]) |
//! | `lock_preimage` | POST | by the preimage, which opens the hash |
//! | `submit_participation` | POST | by each owner's attestation over the participation |
//! | `participation_status` | POST | no: the id is the hash of the request |
//! | `participation_statuses` | POST | no, as `participation_status`; at the reads' rate, a token for each [`STATUSES_PER_TOKEN`] ids |
//! | `transfer_status` | POST | no: the transfer's id names it; at the reads' rate |
//! | `take_order` | POST | by each owner's attestation over the take ([`arca_covenant::Take::id`]) |
//! | `tree`, `rounds` | POST | no: the operator publishes every tree, and the list of its rounds; at the reads' rate |
//! | `trees` | POST | no, as `tree`; at the reads' rate, a token for each batch read |
//! | `forfeit_leaves` | POST | by each owner's signatures over the forfeits themselves |
//! | `release_leaves` | POST | by each owner's signature over the release itself |
//! | `mailbox_read`, `mailbox_reads`, `leaf_data` | POST | by a challenge signed with the key, or with each key read ([`crate::auth`]); answered at a bounded rate of their own ([`Limiter`]) |
//! | `bind_mailbox` | POST | by each leaf's owner key's signature over its binding; at the reads' rate |
//! | `holding_back` | POST | by a challenge signed with each key named, answering only for the coins served to them ([`crate::auth`]); at the reads' rate |
//! | `witness` | POST | no: the heads it hands over are the signer's, signed, and at most four without a valid signature; answered at a bounded rate of its own, for each source and overall ([`Limiter`]) |

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use elements::encode::deserialize;
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;
use elements::{AssetId, Transaction};
use serde::de::DeserializeOwned;

use arca_covenant::{BoardRecord, LeafId, MedianTime, NewLeaf, RelativeTime};

use crate::api;
use crate::auth;
use crate::boards::{BoardError, BoardStatus, Boards};
use crate::chain::{Certification, Finality};
use crate::fresh::{Fresh, Turn};
use crate::cosign::{CosignError, Cosigner, InputRequest, OutputRequest, TransferRequest};
use crate::params::{FeeSchedule, Params};
use crate::forfeits::{AuthsRequest, ForfeitError, ForfeitLeaves, ForfeitRequest, Forfeits, ReleaseRequest};
use crate::rounds::{RoundError, Rounds};
use crate::participations::{self as part, ParticipationError, ParticipationRequest, Participations, Status};
use crate::signer::{hex, parse_amount, unhex, unhex32};
use crate::auth::ChallengeError;
use crate::store::{LeafKind, LeafState, Store, WantedKind};

#[path = "http_claims.rs"]
mod claims;
#[path = "http_plans.rs"]
mod plans;
#[path = "http_orders.rs"]
mod orders;
#[path = "http_owed.rs"]
mod owed;

/// What the HTTP handlers reach.
pub struct App {
	pub store: Store,
	pub params: Arc<Params>,
	pub boards: Arc<Boards>,
	pub cosigner: Arc<Cosigner>,
	pub participations: Arc<Participations>,
	pub plans: Arc<crate::plans::Plans>,
	pub orders: Arc<crate::orders::Orders>,
	pub rounds: Arc<Rounds>,
	pub forfeits: Arc<Forfeits>,
	pub channels: Arc<crate::channels::Channels>,
	pub certification: Certification,
	pub anchor_depth: u32,
	pub max_request: usize,
	pub challenge_ttl: Duration,
	/// Whether `holding_back` answers a request that proves no key
	/// (`Config::holding_back_unauthenticated`).
	pub holding_back_unauthenticated: bool,
	/// How long `chain` serves the pool's flow before it reads it again
	/// (`[limits] chain_pool_seconds`, [`POOL_FOR`] by default).
	pub chain_pool_for: Duration,
	/// Bounds the operator nonces handed out.
	pub nonces: Limiter,
	/// Bounds the witnesses answered: each reads the signer's record under
	/// its lock.
	pub witnesses: Limiter,
	/// Bounds the reads that serve what the server holds for a wallet and
	/// what it publishes (`leaf_data`, `mailbox_read`, `tree`, `rounds`,
	/// `bind_mailbox`).
	pub reads: Limiter,
	/// The key of every challenge's check ([`crate::auth`]), kept in the
	/// database, the same for every server on it.
	pub challenge_key: [u8; 32],
	/// The addresses of the reverse proxies whose forwarded address names a
	/// request's source.
	pub trusted_proxies: Vec<IpAddr>,
	/// What `info` publishes that is read from the node, the signer or the
	/// database, each kept so that `info` answers from memory and never
	/// waits on the read ([`crate::fresh`]).
	pub info_parts: InfoParts,
	/// The watcher, when it acts on its own (`[watcher] enabled`): `info`
	/// publishes the bound its unlock lane keeps.
	pub watcher: Option<Arc<crate::watcher::Watcher>>,
	/// The operator's equivocation bond, when the configuration names one.
	pub bond: Option<crate::bond::Bond>,
	/// The keepers the signer's record names, as `info` publishes them: the
	/// set the server pinned in its database, which the signer named at
	/// start. Read from the signer again whenever `info` asks it for its
	/// head: a signer that names another set since is logged, and `info`
	/// goes on showing the pinned set, so that no wallet pins another.
	pub keepers: std::sync::Mutex<api::KeepersInfo>,
	/// Why the server stopped serving, once it found the signer under it
	/// naming other keepers than it pinned ([`keepers_replaced`]): from then
	/// on every call is answered `signer_replaced`, with the reason.
	pub replaced: Arc<std::sync::Mutex<Option<String>>>,
	/// The Lightning gateway's nodes ([`crate::lightning`]).
	pub gateway: Arc<crate::lightning::Gateway>,
	/// Payments out of the tree over Lightning.
	pub sends: Arc<crate::lightning::send::Sends>,
	pub receives: Arc<crate::lightning::receive::Receives>,
}

/// What `info` publishes that is read from the node, the signer or the
/// database. Each part is read again, in the background, once older than its
/// own age ([`FLOORS_FOR`], [`RECORD_HEAD_FOR`], [`BOND_FOR`],
/// [`crate::rounds::FUNDABLE_FOR`], [`OWED_FOR`], [`CURSOR_EPOCH_FOR`]); `info`
/// only waits on a part never read yet. The server samples cursor lag
/// even when no one asks.
#[derive(Default)]
pub struct InfoParts {
	/// The node's floor in every asset served; `None` when the node did not
	/// answer.
	pub floors: Arc<Fresh<Option<Vec<api::FloorInfo>>>>,
	/// The signer's record head, signed; `None` when the signer did not
	/// answer.
	pub record_head: Arc<Fresh<Option<crate::signer::SignedHead>>>,
	/// Where the bond stands on the chain.
	pub bond_view: Arc<Fresh<crate::bond::View>>,
	/// What a round can pay now of each asset.
	pub fundable: Arc<Fresh<Option<BTreeMap<AssetId, u64>>>>,
	/// What is owed for swept coins, per asset: total and coins.
	pub owed: Arc<Fresh<Option<BTreeMap<[u8; 32], (u64, u64)>>>>,
	/// The settled cursors' epoch, first read at startup.
	pub cursor_epoch: Arc<Fresh<String>>,
	/// The last sample for both public calls. Only the log names the database.
	pub cursor_lag_seconds: Arc<Fresh<u64>>,
	/// What is in flight of each asset.
	pub in_flight: Arc<Fresh<Option<BTreeMap<[u8; 32], u64>>>>,
	/// `chain`'s reads of the database: the rounds waiting for finality and
	/// the wallet's holdings ([`CHAIN_FOR`]), and each asset's pool flow
	/// ([`POOL_FOR`]).
	pub chain_waiting: Arc<Fresh<Kept<Vec<(elements::Txid, crate::chain::Finality)>>>>,
	pub chain_holdings: Arc<Fresh<Kept<BTreeMap<AssetId, u64>>>>,
	pub chain_pool: Arc<Fresh<Kept<BTreeMap<[u8; 32], crate::store::PoolFlow>>>>,
}

/// Why one of `chain`'s reads failed: every database connection was in use
/// for the pool's whole wait ([`crate::store::StoreError::Busy`]), or
/// anything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadFailed {
	Busy,
	Other,
}

impl From<&RoundError> for ReadFailed {
	fn from(e: &RoundError) -> ReadFailed {
		match e {
			RoundError::Store(s) => s.into(),
			_ => ReadFailed::Other,
		}
	}
}

impl From<&crate::store::StoreError> for ReadFailed {
	fn from(e: &crate::store::StoreError) -> ReadFailed {
		if e.is_busy() { ReadFailed::Busy } else { ReadFailed::Other }
	}
}

/// What `chain` keeps of one of its reads: the last value read and when,
/// and why the latest read failed, when it did. A read that fails never
/// takes the last good value's place: figures an operator or a script acts
/// on (what the wallet holds, where the pool's value is) are shown as last
/// read, with their age, never as empty.
#[derive(Debug, Clone)]
pub struct Kept<T> {
	good: Option<(T, std::time::Instant)>,
	failed: Option<ReadFailed>,
}

impl<T> Kept<T> {
	/// The last value read and its age in seconds; when nothing was ever
	/// read, the refusal `chain` answers with: `busy` (503, to be asked
	/// again) only when the pool was busy, `internal` for any other failure.
	fn figures(&self, what: &str) -> Result<(&T, u64), Refusal> {
		match (&self.good, self.failed) {
			(Some((v, at)), _) => Ok((v, at.elapsed().as_secs())),
			(None, Some(ReadFailed::Busy)) => Err(Refusal::new(status_of("busy"), "busy",
				format!("{} could not be read yet, the server is busy; try again in a moment", what))),
			(None, _) => Err(Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal",
				format!("{} could not be read; try again in a moment", what))),
		}
	}
}

/// How soon a read of `chain`'s that failed is tried again.
pub const FAILED_FOR: Duration = Duration::from_secs(2);

/// [`served`] for a read that can fail: a failed read keeps the last value
/// read ([`Kept`]) and is tried again after [`FAILED_FOR`] at the latest.
async fn kept<T, F, Fut>(cell: &Arc<Fresh<Kept<T>>>, max_age: Duration, read: F) -> Kept<T>
where
	T: Clone + Send + Sync + 'static,
	F: FnOnce() -> Fut,
	Fut: std::future::Future<Output = Result<T, ReadFailed>> + Send + 'static,
{
	let age = match cell.peek() {
		Some(k) if k.failed.is_some() => max_age.min(FAILED_FOR),
		_ => max_age,
	};
	let last = cell.clone();
	served(cell, age, move || {
		let read = read();
		async move {
			match read.await {
				Ok(v) => Kept { good: Some((v, std::time::Instant::now())), failed: None },
				Err(why) => Kept { good: last.peek().and_then(|k| k.good), failed: Some(why) },
			}
		}
	}).await
}

/// How long `chain` publishes the rounds waiting for finality and the
/// wallet's holdings before it reads them again.
pub const CHAIN_FOR: Duration = Duration::from_secs(5);

/// How long `chain` publishes the pool's flow before it reads it again: a
/// statement over every live batch leaf, which takes a second or more on a
/// large store, and whose figures move by the round.
pub const POOL_FOR: Duration = Duration::from_secs(30);

/// What `cell` holds, read again with `read` once older than `max_age`; a
/// zero `max_age` reads it on every call, in a task of its own (tests only).
/// Every read runs in a task of its own, never in the caller's: a caller that
/// gives up (an HTTP client closing its connection drops the handler) never
/// cuts a read off halfway, which would leave its statement running on a
/// connection handed back to the pool. When the cell holds a value it is
/// handed out at once and the read runs in the background; when nothing was
/// read yet, the first caller's read is the one every caller waits for.
async fn served<T, F, Fut>(cell: &Arc<Fresh<T>>, max_age: Duration, read: F) -> T
where
	T: Clone + Send + Sync + 'static,
	F: FnOnce() -> Fut,
	Fut: std::future::Future<Output = T> + Send + 'static,
{
	if max_age.is_zero() {
		let (cell, read) = (cell.clone(), read());
		return match tokio::spawn(async move {
			let v = read.await;
			cell.put(v.clone());
			v
		}).await {
			Ok(v) => v,
			Err(e) => std::panic::resume_unwind(e.into_panic()),
		};
	}
	let mut read = Some(read);
	loop {
		let next = cell.next_put();
		match cell.turn(max_age) {
			Turn::Fresh(v) | Turn::Reading(v) => return v,
			Turn::Stale(v) => {
				if let Some(read) = read.take() {
					let (cell, read) = (cell.clone(), read());
					tokio::spawn(async move { cell.put(read.await) });
				}
				return v;
			},
			Turn::Empty => {
				// Handed the turn once per call at most: `read` is spent.
				let Some(read) = read.take() else { continue };
				let (cell, read) = (cell.clone(), read());
				match tokio::spawn(async move {
					let v = read.await;
					cell.put(v.clone());
					v
				}).await {
					Ok(v) => return v,
					Err(e) => std::panic::resume_unwind(e.into_panic()),
				}
			},
			Turn::Pending => next.await,
		}
	}
}

/// How long `info` publishes what is owed for swept coins before it reads it
/// again.
pub const OWED_FOR: Duration = Duration::from_secs(5);

/// How soon `info` checks for a redraw of the settled cursors' epoch.
const CURSOR_EPOCH_FOR: Duration = Duration::from_secs(5);

/// Asks the signer which keepers its record names and compares them with
/// `pinned`, the set the server pinned at its first start: a signer naming
/// another set runs on another record than this operator's (swapped under
/// the running server), so the server stops serving, noting why in
/// `replaced` and saying so in its log. Returns whether it is stopped.
pub async fn keepers_replaced(signer: &crate::signer::SignerClient, pinned: &std::sync::Mutex<api::KeepersInfo>,
	replaced: &std::sync::Mutex<Option<String>>) -> bool
{
	if replaced.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
		return true;
	}
	match signer.keepers().await {
		Ok((keys, required)) => {
			let now = api::KeepersInfo { keys: keys.iter().map(|k| hex(&k.serialize())).collect(), required };
			let k = pinned.lock().unwrap_or_else(|e| e.into_inner()).clone();
			if k == now {
				return false;
			}
			let why = format!("the signer's record names the keepers [{}], {} required, where this operator's names [{}], {} required, \
				as the server pinned them: the signer runs on another record than the one the server started on, so the server serves \
				nothing more; start the signer on the operator's own record, then the server", now.keys.join(", "), now.required,
				k.keys.join(", "), k.required);
			log::error!("{}", why);
			*replaced.lock().unwrap_or_else(|e| e.into_inner()) = Some(why);
			true
		},
		Err(e) => {
			log::warn!("the signer's keepers: {}", e);
			false
		},
	}
}

/// Answers every call `signer_replaced`, with the reason, once the server
/// found the signer under it naming other keepers than it pinned.
async fn serving(State(app): State<Arc<App>>, req: axum::extract::Request, next: axum::middleware::Next) -> Response {
	let why = app.replaced.lock().unwrap_or_else(|e| e.into_inner()).clone();
	match why {
		Some(w) => Refusal::new(StatusCode::SERVICE_UNAVAILABLE, "signer_replaced", w).into_response(),
		None => next.run(req).await,
	}
}

/// How long `info` publishes the floors it read from the node before it reads
/// them again.
pub const FLOORS_FOR: Duration = Duration::from_secs(5);

/// How long `info` keeps a floors snapshot that still has an asset with no
/// fee floor yet (`floor_per_kvb: None`) before checking the node again.
pub const FLOORS_INCOMPLETE_FOR: Duration = Duration::from_secs(1);

/// How long `info` waits before retrying a floors read after the node did
/// not answer (`None`).
pub const FLOORS_FAILED_FOR: Duration = Duration::from_secs(2);

/// How long `floors` waits for a live re-read when the cached answer is
/// incomplete or pending: long enough for a healthy node to answer on the
/// same call, short enough that `info` still answers at once if the node
/// is stalling.
const FLOORS_RECHECK_WAIT: Duration = Duration::from_millis(40);

/// Serves the node's fee floors from `cell`, using `max_age` once every asset
/// has a rate, `incomplete_for` while any asset has `floor_per_kvb: None`,
/// and `failed_for` when the node did not answer (`None`). Waits at most
/// `wait` for a live re-read on incomplete or pending turns so a stalling
/// node never blocks `info`, and preserves a cached snapshot if a later
/// background read returns `None`.
async fn served_floors<F, Fut>(
	cell: &Arc<Fresh<Option<Vec<api::FloorInfo>>>>,
	max_age: Duration,
	incomplete_for: Duration,
	failed_for: Duration,
	wait: Duration,
	read: F,
) -> Option<Vec<api::FloorInfo>>
where
	F: FnOnce() -> Fut,
	Fut: std::future::Future<Output = Option<Vec<api::FloorInfo>>> + Send + 'static,
{
	let (age, incomplete) = match cell.peek() {
		Some(None) => (max_age.min(failed_for), true),
		Some(Some(v)) if v.iter().any(|f| f.floor_per_kvb.is_none()) => (max_age.min(incomplete_for), true),
		_ => (max_age, false),
	};
	let next = cell.next_put();
	match cell.turn(age) {
		Turn::Fresh(v) | Turn::Reading(v) => v,
		Turn::Stale(v) => {
			let (cell2, read) = (cell.clone(), read());
			tokio::spawn(async move {
				let fresh = read.await;
				let kept = fresh.or_else(|| cell2.peek().flatten());
				cell2.put(kept);
			});
			if incomplete && tokio::time::timeout(wait, next).await.is_ok() {
				if let Some(fresh) = cell.peek() {
					return fresh;
				}
			}
			v
		},
		Turn::Empty => {
			let (cell2, read) = (cell.clone(), read());
			match tokio::spawn(async move {
				let v = read.await;
				cell2.put(v.clone());
				v
			}).await {
				Ok(v) => v,
				Err(e) => std::panic::resume_unwind(e.into_panic()),
			}
		},
		Turn::Pending => {
			let _ = tokio::time::timeout(wait, next).await;
			cell.peek().flatten()
		},
	}
}

/// The operator's node's floor in every asset served, as `info` publishes
/// it, read from the node at most once every [`FLOORS_FOR`] once every
/// served asset has a rate, every [`FLOORS_INCOMPLETE_FOR`] while any asset
/// still has `floor_per_kvb: null`, and every [`FLOORS_FAILED_FOR`] when the
/// node did not answer.
async fn floors(app: &Arc<App>) -> Option<Vec<api::FloorInfo>> {
	let app2 = app.clone();
	served_floors(&app.info_parts.floors, FLOORS_FOR, FLOORS_INCOMPLETE_FOR, FLOORS_FAILED_FOR, FLOORS_RECHECK_WAIT,
		move || async move { read_floors(&app2).await }).await
}

async fn read_floors(app: &App) -> Option<Vec<api::FloorInfo>> {
	let mut out = vec![];
	for asset in app.params.assets.ids() {
		match crate::fees::floor_per_kvb(app.cosigner.finality(), asset).await {
			Ok(f) => out.push(api::FloorInfo { asset: asset.to_string(), floor_per_kvb: f.map(|f| f.to_string()) }),
			Err(e) => {
				log::warn!("info: the node's floor in asset {}: {}", asset, e);
				return None;
			},
		}
	}
	Some(out)
}

impl App {
	/// Where a request comes from, as the limits count it ([`source_of`]).
	pub fn source(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
		source_of(peer, headers, &self.trusted_proxies)
	}
}

/// One entry of an `X-Forwarded-For`: an address, with or without a port
/// (`203.0.113.5:4711`, `[2001:db8::1]:4711`); `None` for anything else
/// (`unknown`, an obfuscated name).
fn forwarded_entry(s: &str) -> Option<IpAddr> {
	let s = s.trim();
	s.parse::<IpAddr>().ok()
		.or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
		.or_else(|| s.strip_prefix('[').and_then(|r| r.strip_suffix(']')).and_then(|a| a.parse::<IpAddr>().ok()))
}

/// Where a request from `peer` comes from, as the limits count it: `peer`,
/// unless it is one of the `trusted` proxies, in which case the nearest
/// address in its `X-Forwarded-For` that is not a trusted proxy (a proxy
/// appends the address that connected to it; anything before that, a
/// client may have written itself). Each entry is read on its own, a port
/// after an address allowed, so one that does not read costs nothing to the
/// rest. But the walk stops at the first entry that is not a trusted proxy:
/// when that one does not read, the source is unknown, and the request is
/// counted against `peer` rather than against what a client wrote before it.
/// A request that does not come from a trusted proxy names its own source,
/// whatever header it carries.
pub fn source_of(peer: IpAddr, headers: &HeaderMap, trusted: &[IpAddr]) -> IpAddr {
	if !trusted.contains(&peer) {
		return peer;
	}
	let entries: Vec<Option<IpAddr>> = headers.get_all("x-forwarded-for").iter()
		.flat_map(|v| v.to_str().ok().map(|v| v.split(',').map(forwarded_entry).collect::<Vec<_>>()).unwrap_or_else(|| vec![None]))
		.collect();
	for e in entries.into_iter().rev() {
		match e {
			Some(a) if trusted.contains(&a) => continue,
			Some(a) => return a,
			None => return peer,
		}
	}
	peer
}

/// A token bucket: at most `burst` tokens, refilled at `per_second`.
#[derive(Debug, Clone, Copy)]
struct Bucket {
	tokens: f64,
	at: Instant,
}

impl Bucket {
	fn refill(&mut self, per_second: f64, burst: f64, now: Instant) {
		self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * per_second).min(burst);
		self.at = now;
	}

	/// How long until the bucket holds `n` tokens.
	fn wait_for(&self, per_second: f64, n: f64) -> Duration {
		if per_second <= 0.0 {
			return Duration::from_secs(60);
		}
		Duration::from_secs_f64((n - self.tokens).max(0.0) / per_second)
	}
}

/// The most sources a [`Limiter`] keeps a bucket for at once. One whose
/// bucket is full again is forgotten first; while every one is in use, a new
/// source waits.
pub const MAX_SOURCES: usize = 65_536;

/// Where a request comes from, as a [`Limiter`] counts it: an IPv4 address,
/// or the /48 an IPv6 address is in (a site is commonly handed a /48, so a
/// caller holding one is one source, however many /64s it carves out).
pub fn source_key(ip: IpAddr) -> IpAddr {
	match ip {
		IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
			Some(v4) => IpAddr::V4(v4),
			None => {
				let s = v6.segments();
				IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
			},
		},
		v4 => v4,
	}
}

/// Bounds the one unauthenticated call that writes a row, the operator
/// nonce: a token bucket for each source (`source_burst`, refilled at
/// `source_per_second`), so that one caller cannot use up what every caller
/// needs, and one over every caller together (at most `burst` at once,
/// refilled at `per_second`), set far above what honest callers ask: a high
/// bound on the rows, each deleted once expired (`Store::delete_expired`), so
/// what the call can hold in the database is at most the overall rate times
/// the row's lifetime, without a budget a few sources could use up.
#[derive(Debug)]
pub struct Limiter {
	per_second: f64,
	burst: f64,
	source_per_second: f64,
	source_burst: f64,
	state: std::sync::Mutex<(Bucket, HashMap<IpAddr, Bucket>)>,
}

impl Limiter {
	pub fn new(per_second: u32, burst: u32, source_per_second: u32, source_burst: u32) -> Limiter {
		let burst = f64::from(burst.max(1));
		let all = Bucket { tokens: burst, at: Instant::now() };
		Limiter {
			per_second: f64::from(per_second), burst, source_per_second: f64::from(source_per_second),
			source_burst: f64::from(source_burst.max(1)), state: std::sync::Mutex::new((all, HashMap::new())),
		}
	}

	/// Takes one token for a request from `source`, from its own bucket and
	/// from everyone's, or says how long until both have one.
	pub fn take(&self, source: IpAddr) -> Result<(), Duration> {
		self.take_n(source, 1.0)
	}

	/// Takes `n` tokens at once, for a request that does the work of `n`,
	/// or says how long until both buckets hold them; never more than a
	/// whole burst, so a bucket set smaller than `n` still serves it when
	/// full.
	pub fn take_n(&self, source: IpAddr, n: f64) -> Result<(), Duration> {
		let n = n.min(self.burst).min(self.source_burst);
		self.with_buckets(source, |mine, all| {
			if mine.tokens < n {
				return Err(mine.wait_for(self.source_per_second, n));
			}
			if all.tokens < n {
				return Err(all.wait_for(self.per_second, n));
			}
			mine.tokens -= n;
			all.tokens -= n;
			Ok(())
		})
	}

	/// Takes, for a request that does as much work as both buckets pay for,
	/// as many whole tokens as both hold, at least `least` (the work of the
	/// least it does) and at most `most` (the work of all it is asked), and
	/// says how many it took; or how long until both hold `least`. A batched
	/// read does only the work of what it took ([`read_each`]): a bucket that
	/// holds less than the whole request, its burst set smaller or spent in
	/// part, serves the part it pays for, never more, and serves it whenever
	/// it holds what the least part takes.
	pub fn take_up_to(&self, source: IpAddr, least: f64, most: f64) -> Result<f64, Duration> {
		let least = least.min(most);
		self.with_buckets(source, |mine, all| {
			if mine.tokens < least {
				return Err(mine.wait_for(self.source_per_second, least));
			}
			if all.tokens < least {
				return Err(all.wait_for(self.per_second, least));
			}
			let n = mine.tokens.min(all.tokens).floor().clamp(least, most);
			mine.tokens -= n;
			all.tokens -= n;
			Ok(n)
		})
	}

	/// `take` with `source`'s bucket and everyone's, each refilled to now.
	fn with_buckets<T>(&self, source: IpAddr, take: impl FnOnce(&mut Bucket, &mut Bucket) -> Result<T, Duration>)
		-> Result<T, Duration>
	{
		let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
		let now = Instant::now();
		let (all, sources) = &mut *s;
		all.refill(self.per_second, self.burst, now);
		let key = source_key(source);
		if !sources.contains_key(&key) && sources.len() >= MAX_SOURCES {
			let (rate, cap) = (self.source_per_second, self.source_burst);
			sources.retain(|_, b| {
				b.refill(rate, cap, now);
				b.tokens < cap
			});
			if sources.len() >= MAX_SOURCES {
				return Err(Duration::from_secs(1));
			}
		}
		let mine = sources.entry(key).or_insert(Bucket { tokens: self.source_burst, at: now });
		mine.refill(self.source_per_second, self.source_burst, now);
		take(mine, all)
	}

	/// Gives back what a request that took `taken` tokens
	/// ([`Self::take_up_to`], what it says it took) did not use of them,
	/// `used` the work it did: an answer that stopped short of what it paid
	/// for. Exactly `taken - used`, never past a bucket's burst; a source
	/// whose bucket was forgotten meanwhile is given nothing back.
	pub fn give_back(&self, source: IpAddr, taken: f64, used: f64) {
		let back = taken - used;
		if back <= 0.0 {
			return;
		}
		let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
		let (all, sources) = &mut *s;
		all.tokens = (all.tokens + back).min(self.burst);
		if let Some(mine) = sources.get_mut(&source_key(source)) {
			mine.tokens = (mine.tokens + back).min(self.source_burst);
		}
	}

	fn refusal(&self, call: &str, source: IpAddr) -> Result<(), Refusal> {
		self.refusal_n(call, source, 1.0)
	}

	fn refusal_n(&self, call: &str, source: IpAddr, n: f64) -> Result<(), Refusal> {
		self.take_n(source, n).map_err(|wait| Self::rate_limited(call, wait))
	}

	fn refusal_up_to(&self, call: &str, source: IpAddr, least: f64, most: f64) -> Result<f64, Refusal> {
		self.take_up_to(source, least, most).map_err(|wait| Self::rate_limited(call, wait))
	}

	fn rate_limited(call: &str, wait: Duration) -> Refusal {
		Refusal::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited",
			format!("{} is handed out at a bounded rate to each source, within a high bound overall; try again in {} ms", call,
				wait.as_millis().max(1)))
	}
}

/// A refusal, as the client sees it.
#[derive(Debug)]
pub struct Refusal {
	pub status: StatusCode,
	pub code: String,
	pub message: String,
}

impl Refusal {
	fn new(status: StatusCode, code: &str, message: impl Into<String>) -> Refusal {
		Refusal { status, code: code.into(), message: message.into() }
	}

	fn malformed(message: impl Into<String>) -> Refusal {
		Refusal::new(StatusCode::BAD_REQUEST, "malformed", message)
	}
}

/// How long a client asked to try again ([`StoreError::Busy`]) waits first,
/// in seconds: the `Retry-After` of a `busy` refusal.
///
/// [`StoreError::Busy`]: crate::store::StoreError::Busy
pub const BUSY_RETRY_AFTER: u64 = 2;

impl IntoResponse for Refusal {
	fn into_response(self) -> Response {
		let busy = self.code == "busy";
		let body = api::ErrorBody { error: api::ErrorDetail { code: self.code, message: self.message } };
		let mut response = (self.status, Json(body)).into_response();
		if busy {
			response.headers_mut().insert(axum::http::header::RETRY_AFTER, axum::http::HeaderValue::from(BUSY_RETRY_AFTER));
		}
		response
	}
}

/// The status a refusal code is answered with.
pub fn status_of(code: &str) -> StatusCode {
	match code {
		"malformed" | "invalid_record" | "invalid_transaction" => StatusCode::BAD_REQUEST,
		"unauthenticated" => StatusCode::UNAUTHORIZED,
		"unknown_leaf" | "unknown_board" => StatusCode::NOT_FOUND,
		"owed_claimed" | "owed_withdrawn" => StatusCode::CONFLICT,
		"unknown_participation" | "unknown_batch" | "unknown_payment" | "unknown_plan" | "unknown_order" | "unknown_fill" | "unknown_lock" =>
			StatusCode::NOT_FOUND,
		"double_spend" | "in_use" | "nonce_used" | "key_reused" | "script_reused" | "salt" | "board_exists" | "merge" | "receive_cap"
			| "order_taken" | "order_moved" | "planned" | "conflict" | "hash_reused" | "frozen" | "in_round" | "not_withdrawable" | "not_declined" =>
			StatusCode::CONFLICT,
		"policy" => StatusCode::FORBIDDEN,
		"policy_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
		"request_too_large" => StatusCode::PAYLOAD_TOO_LARGE,
		"rate_limited" => StatusCode::TOO_MANY_REQUESTS,
		"busy" => StatusCode::SERVICE_UNAVAILABLE,
		"signer_unavailable" | "not_synced" | "signer_replaced" | "rate_stale" | "lightning_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
		"internal" => StatusCode::INTERNAL_SERVER_ERROR,
		_ => StatusCode::UNPROCESSABLE_ENTITY,
	}
}

impl From<BoardError> for Refusal {
	fn from(e: BoardError) -> Refusal {
		let code = e.code();
		if code == "internal" {
			log::error!("register_board: {}", e);
		}
		Refusal::new(status_of(code), code, e.to_string())
	}
}

impl From<CosignError> for Refusal {
	fn from(e: CosignError) -> Refusal {
		let code = e.code();
		if code == "internal" {
			log::error!("cosign_transfer: {}", e);
		}
		Refusal::new(status_of(code), code, e.to_string())
	}
}

impl From<crate::lightning::send::SendError> for Refusal {
	fn from(e: crate::lightning::send::SendError) -> Refusal {
		let code = e.code();
		if code == "internal" {
			log::error!("lightning_send: {}", e);
		}
		Refusal::new(status_of(code), code, e.to_string())
	}
}

impl From<crate::lightning::receive::ReceiveError> for Refusal {
	fn from(e: crate::lightning::receive::ReceiveError) -> Refusal {
		let code = e.code();
		if code == "internal" {
			log::error!("lightning_receive: {}", e);
		}
		Refusal::new(status_of(code), code, e.to_string())
	}
}

impl From<crate::lightning::LegRefusal> for Refusal {
	fn from(e: crate::lightning::LegRefusal) -> Refusal {
		Refusal::new(status_of(e.code()), e.code(), e.to_string())
	}
}

impl From<ParticipationError> for Refusal {
	fn from(e: ParticipationError) -> Refusal {
		let code = e.code();
		if code == "internal" {
			log::error!("participation: {}", e);
		}
		Refusal::new(status_of(code), code, e.to_string())
	}
}

impl From<ForfeitError> for Refusal {
	fn from(e: ForfeitError) -> Refusal {
		let code = e.code();
		if code == "internal" {
			log::error!("forfeits: {}", e);
		}
		Refusal::new(status_of(code), code, e.to_string())
	}
}

impl From<RoundError> for Refusal {
	fn from(e: RoundError) -> Refusal {
		// `busy` for a busy pool alone: any other failure of the database is
		// `internal`, which no wallet takes for a request to ask again.
		if matches!(&e, RoundError::Store(s) if s.is_busy()) {
			log::warn!("rounds: {}", e);
			return Refusal::new(status_of("busy"), "busy", e.to_string());
		}
		log::error!("rounds: {}", e);
		Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string())
	}
}

impl From<crate::store::StoreError> for Refusal {
	fn from(e: crate::store::StoreError) -> Refusal {
		if e.is_busy() {
			log::warn!("store: {}", e);
			return Refusal::new(status_of("busy"), "busy", e.to_string());
		}
		log::error!("store: {}", e);
		Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "the server's database failed")
	}
}

/// Parses a body that came through the size bound: a body over it never
/// reaches this point.
fn parse<T: DeserializeOwned>(body: Result<Bytes, BytesRejection>, limit: usize) -> Result<T, Refusal> {
	let body = match body {
		Ok(b) => b,
		Err(e) if e.status() == StatusCode::PAYLOAD_TOO_LARGE => {
			return Err(Refusal::new(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large",
				format!("the request body is over {} bytes and was not read", limit)));
		},
		Err(e) => return Err(Refusal::malformed(e.body_text())),
	};
	serde_json::from_slice(&body).map_err(|e| Refusal::malformed(format!("the request is not the expected JSON: {}", e)))
}

fn key(s: &str) -> Result<XOnlyPublicKey, Refusal> {
	XOnlyPublicKey::from_slice(&unhex(s).map_err(Refusal::malformed)?).map_err(|e| Refusal::malformed(format!("key: {}", e)))
}

fn sig(s: &str) -> Result<Signature, Refusal> {
	Signature::from_slice(&unhex(s).map_err(Refusal::malformed)?).map_err(|e| Refusal::malformed(format!("signature: {}", e)))
}

fn leaf_id(s: &str) -> Result<LeafId, Refusal> {
	Ok(LeafId(unhex32(s).map_err(Refusal::malformed)?))
}

fn asset(s: &str) -> Result<AssetId, Refusal> {
	AssetId::from_str(s).map_err(|e| Refusal::malformed(format!("asset: {}", e)))
}

fn amount(s: &str) -> Result<u64, Refusal> {
	parse_amount(s).map_err(Refusal::malformed)
}

/// The server's clock, in seconds: what a challenge's time is.
fn unix_now() -> u64 {
	std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Checks a proof of `auth.key` for `call` asking `request`: its challenge
/// issued under this server's key within its lifetime, and the key's
/// signature over the call, the challenge and the request.
async fn authenticate(app: &App, call: &str, a: &api::Auth, request: &[u8]) -> Result<XOnlyPublicKey, Refusal> {
	let k = key(&a.key)?;
	let challenge = unhex32(&a.challenge).map_err(Refusal::malformed)?;
	let signature = sig(&a.signature)?;
	let unauthenticated = |m: String| Refusal::new(StatusCode::UNAUTHORIZED, "unauthenticated", m);
	match auth::check_challenge(&app.challenge_key, &challenge, unix_now(), app.challenge_ttl.as_secs()) {
		Ok(()) => {},
		Err(e @ ChallengeError::Unknown) | Err(e @ ChallengeError::Expired) => return Err(unauthenticated(e.to_string())),
	}
	if !auth::verify(&app.params.chain, call, &challenge, &k, request, &signature) {
		return Err(unauthenticated(format!("the signature does not prove the key for this {}", call)));
	}
	Ok(k)
}

fn finality_name(f: &Finality) -> String {
	f.name().to_string()
}

fn board_status(s: &BoardStatus) -> api::BoardStatus {
	api::BoardStatus {
		leaf_id: s.leaf_id.to_string(),
		txid: s.txid.to_string(),
		vout: s.vout,
		state: match s.state {
			crate::store::BoardState::Pending => "pending",
			crate::store::BoardState::Credited => "credited",
			crate::store::BoardState::Lost => "lost",
		}.into(),
		finality: finality_name(&s.finality),
		exit_deadline: s.expiry.map(|e| e.saturating_sub(arca_covenant::WalletPolicy::EXIT_DEADLINE)),
		expiry: s.expiry,
	}
}

/// How long `info` publishes the signer's record head it read before it asks
/// again.
pub const RECORD_HEAD_FOR: Duration = Duration::from_secs(2);

fn record_head_json(h: &crate::signer::SignedHead) -> api::RecordHead {
	api::RecordHead { entry: h.entry, hash: hex(&h.hash), signature: h.signature.map(|s| hex(s.as_ref())), acks: h.acks.clone() }
}

/// Head `entry`, `hash` of the signer's record, with the signer's signature
/// `sig` and every keeper's acknowledgement of it the database holds: how a
/// head travels with a transfer's answer, a mailbox record and a tree.
async fn head_with_acks(app: &App, entry: u64, hash: &[u8; 32], sig: Option<&[u8; 64]>) -> Result<api::RecordHead, Refusal> {
	Ok(api::RecordHead { entry, hash: hex(hash), signature: sig.map(|s| hex(s)), acks: app.store.head_acks(entry, hash).await? })
}

/// The signer's record's latest entry and running hash, with the signer's
/// signature over them, as `info` publishes it: asked of the signer at most
/// once every [`RECORD_HEAD_FOR`], in the background. When the server has
/// handed out a later head since ([`crate::Store::signer_head_latest`]), that
/// head, signed as it went out: a wallet holding an entry takes a latest one
/// below it for an older head replayed. `None` while the signer does not
/// answer (the database's latest may lag the record by an entry after a
/// crash, and would read as a rollback), or is stopped.
async fn record_head(app: &Arc<App>) -> Option<api::RecordHead> {
	let cell = &app.info_parts.record_head;
	let app2 = app.clone();
	let read = move || async move { read_record_head(&app2).await };
	let handed_out = app.store.signer_head_latest();
	let cached = cell.peek().flatten();
	match handed_out {
		Some(h) if cached.as_ref().is_some_and(|c| c.entry < h.entry) => {
			// Behind a head the server handed out: that head, signed as it
			// went out, with the keeper acknowledgements stored for it, the
			// signer asked again meanwhile.
			if let Turn::Stale(_) = cell.turn(Duration::ZERO) {
				let (cell, read) = (cell.clone(), read());
				tokio::spawn(async move { cell.put(read.await) });
			}
			let required = app.keepers.lock().unwrap_or_else(|e| e.into_inner()).required as usize;
			if let Some(sig) = h.signature.and_then(|s| Signature::from_slice(&s).ok()) {
				let acks = app.store.head_acks(h.entry, &h.hash).await.unwrap_or_default();
				if acks.len() >= required {
					return Some(record_head_json(&crate::signer::SignedHead { entry: h.entry, hash: h.hash, signature: Some(sig), acks }));
				}
			}
			// Handed out unsigned or without enough stored keeper acks yet:
			// ask the signer directly in this call.
			let h = read_record_head(app).await;
			cell.put(h.clone());
			h.as_ref().map(record_head_json)
		},
		_ => served(cell, RECORD_HEAD_FOR, read).await.as_ref().map(record_head_json),
	}
}

async fn read_record_head(app: &App) -> Option<crate::signer::SignedHead> {
	// The keepers the record names, as the signer reads them from it,
	// against the set the server pinned: another set stops the server. Asked
	// first, so a swapped signer is found one signer round trip after the
	// `info` that asked.
	keepers_replaced(app.cosigner.signer(), &app.keepers, &app.replaced).await;
	// The latest entry handed out, by this server or another on the same
	// database, is known from here on without a read.
	if let Err(e) = app.store.signer_head().await {
		log::warn!("info: the latest entry of the signer's record handed out: {}", e);
	}
	let head = match app.cosigner.signer().signed_head().await {
		Ok(h) => Some(h),
		Err(e) => {
			log::warn!("info: the signer's record head: {}", e);
			None
		},
	};
	head
}

/// How long `info` keeps the bond's state it read from the node.
pub const BOND_FOR: Duration = Duration::from_secs(10);

/// The bond as `info` names it: read from the node at most once every
/// [`BOND_FOR`]; `None` when the configuration names no bond.
async fn bond_info(app: &Arc<App>) -> Option<api::BondInfo> {
	let bond = app.bond.as_ref()?;
	let app2 = app.clone();
	let view = served(&app.info_parts.bond_view, BOND_FOR, move || async move {
		let bond = app2.bond.as_ref().expect("a bond named");
		match crate::bond::view(app2.cosigner.finality(), bond).await {
			Ok(v) => v,
			Err(e) => {
				log::warn!("info: the bond: {}", e);
				crate::bond::View { state: "missing", asset: None, value: None, final_: false, withdrawable_at: None,
					why: format!("the node did not answer: {}", e) }
			},
		}
	}).await;
	let p = &bond.policy;
	let rate = view.asset.and_then(|a| app.params.rates.view(&a, crate::rates::unix_now())).and_then(|r| r.rate);
	let reference = view.value.zip(rate).map(|(v, r)| crate::rates::value_of(v, r));
	Some(api::BondInfo {
		state: view.state.into(),
		outpoint: bond.outpoint.as_ref().map(crate::bond::outpoint_text),
		asset: view.asset.map(|a| a.to_string()),
		value: view.value.map(|v| v.to_string()),
		reference_value: reference.map(|v| v.to_string()),
		instant_budget_ppm: bond.instant_budget_ppm,
		instant_budget: reference.zip(bond.instant_budget_ppm).map(|(v, ppm)| (v as u128 * ppm as u128 / 1_000_000).to_string()),
		instant_limit_value: bond.instant_limit_value.map(|v| v.to_string()),
		operator: hex(&p.operator.serialize()),
		withdraw_key: hex(&p.withdraw.serialize()),
		notice_units: p.notice.units(),
		script_pubkey: hex(p.script_pubkey().as_bytes()),
		notice_script_pubkey: hex(p.notice_script_pubkey().as_bytes()),
		notice: (view.state == "noticed").then(|| bond.notice.as_ref().map(crate::bond::outpoint_text)).flatten(),
		withdrawable_at: view.withdrawable_at,
		final_: view.final_,
		why: view.why,
	})
}

async fn chain_progress(State(app): State<Arc<App>>) -> Result<Json<api::ChainProgress>, Refusal> {
	use crate::chain::Finality;
	let p = app.rounds.finality().progress();
	// Every read of the database below is served from memory, read again in
	// the background once older than its age, and by one task however many
	// ask: anyone may call `chain`, as often as it likes. A read that fails
	// leaves the last one standing; before the first good read of a part
	// the call is refused, never answered with empty figures.
	let (chain_for, pool_for) = (CHAIN_FOR.min(app.chain_pool_for), app.chain_pool_for);
	let a = app.clone();
	let waiting = kept(&app.info_parts.chain_waiting, chain_for, move || async move {
		a.rounds.waiting().await.map_err(|e| {
			log::warn!("the rounds waiting for finality: {}", e);
			ReadFailed::from(&e)
		})
	}).await;
	let a = app.clone();
	let holdings = kept(&app.info_parts.chain_holdings, chain_for, move || async move {
		a.rounds.holdings().await.map_err(|e| {
			log::warn!("the wallet's holdings: {}", e);
			ReadFailed::from(&e)
		})
	}).await;
	let a = app.clone();
	let pool = kept(&app.info_parts.chain_pool, pool_for, move || async move {
		a.store.pool_flow().await.map_err(|e| {
			log::warn!("the pool's flow: {}", e);
			ReadFailed::from(&e)
		})
	}).await;
	let reads = api::ChainReads {
		rounds_waiting_age_seconds: waiting.figures("the rounds waiting for finality")?.1,
		holdings_age_seconds: holdings.figures("what the wallet holds")?.1,
		pool_age_seconds: pool.figures("the pool's flow")?.1,
		failed: [("rounds_waiting", waiting.failed), ("holdings", holdings.failed), ("pool", pool.failed)].into_iter()
			.filter(|(_, f)| f.is_some()).map(|(n, _)| n.to_string()).collect(),
	};
	let (waiting, holdings, pool) = (waiting.good.map(|g| g.0).unwrap_or_default(), holdings.good.map(|g| g.0).unwrap_or_default(),
		pool.good.map(|g| g.0).unwrap_or_default());
	let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
	let waiting_on = if p.failing_passes > 0 || p.node_height.saturating_sub(p.height) >= crate::chain::finality::LAG_BLOCKS {
		"follower"
	} else if !p.anchor_ok {
		"anchor_status"
	} else if waiting.iter().any(|(_, f)| matches!(f, Finality::Unsettled { .. })) {
		"certificates"
	} else if waiting.iter().any(|(_, f)| matches!(f, Finality::Settled { .. })) {
		"anchor"
	} else {
		"nothing"
	};
	Ok(Json(api::ChainProgress {
		height: p.height, node_height: p.node_height, last_pass_ms: p.last_pass_ms,
		last_pass_age_seconds: (p.last_pass_at > 0).then(|| now.saturating_sub(p.last_pass_at)),
		anchor_ok: p.anchor_ok, mempool_behind: p.mempool_behind, failing_passes: p.failing_passes,
		anchor_height: p.anchor_height, anchor_unchanged_seconds: if p.anchor_since > 0 { now.saturating_sub(p.anchor_since) } else { 0 },
		waiting_on: waiting_on.into(),
		holdings: holdings.iter().map(|(a, v)| (a.to_string(), v.to_string())).collect(),
		pool: pool.into_iter()
			.map(|(a, f)| (AssetId::from_byte_array(a).to_string(), api::PoolFlowInfo {
				locked: f.locked.to_string(), released: f.released.to_string(), reclaimable: f.reclaimable.to_string(),
				transferred: f.transferred.to_string(),
				in_flight: f.in_flight.to_string(),
				in_flight_cap: app.params.in_flight_cap(&AssetId::from_byte_array(a)).map(|c| c.to_string()),
				drawn_last_hour: f.drawn_last_hour.to_string(), reclaimed_last_hour: f.reclaimed_last_hour.to_string(),
				swept_last_hour: f.swept_last_hour.to_string(),
				net_drawn_last_hour: (f.drawn_last_hour as i128 - f.reclaimed_last_hour as i128 - f.swept_last_hour as i128).to_string(),
			})).collect(),
		rounds_waiting_count: waiting.len() as u64,
		reads: Some(reads),
		cursor_lag_seconds: app.info_parts.cursor_lag_seconds.peek(),
		database_pool: Some({
			let p = app.store.pool_status();
			api::DatabasePoolInfo {
				size: p.size, wait_ms: p.wait_ms, statement_timeout_ms: p.statement_timeout_ms, connections: p.connections, idle: p.idle,
				gets: p.gets, waited: p.waited, timed_out: p.timed_out, wait_ms_total: p.wait_ms_total, closed_stuck: p.closed_stuck,
				set_aside: p.set_aside, statements_cancelled: p.statements_cancelled, closed_broken: p.closed_broken, created: p.created,
				mailbox_reads: p.mailbox_reads.map(|l| api::DatabaseLaneInfo {
					size: l.size, connections: l.connections, idle: l.idle, gets: l.gets, waited: l.waited, timed_out: l.timed_out,
					wait_ms_total: l.wait_ms_total, closed_stuck: l.closed_stuck, set_aside: l.set_aside, closed_broken: l.closed_broken,
					created: l.created,
				}),
			}
		}),
		rounds_waiting: waiting.iter().take(20).map(|(t, f)| {
			let (height, depth) = match f {
				Finality::NotInChain => (None, None),
				Finality::Unsettled { height, .. } => (Some(*height), None),
				Finality::Settled { height, depth, .. } | Finality::Final { height, depth, .. } => (Some(*height), Some(*depth)),
			};
			api::RoundWaiting { txid: t.to_string(), finality: f.name().into(), height, anchor_depth: depth }
		}).collect(),
	}))
}

/// What the operator serves and how, every wallet's and maker's first read:
/// answered from memory ([`InfoParts`]), whatever the node, the signer or the
/// database are doing.
async fn info(State(app): State<Arc<App>>) -> Json<api::Info> {
	let parts = &app.info_parts;
	// Unread (the database not answering): no epoch, which no cursor names,
	// so a wallet reads from the first leaf.
	let a = app.clone();
	let cursor_epoch = served(&parts.cursor_epoch, CURSOR_EPOCH_FOR, move || async move {
		a.store.cursor_epoch().await.map(|e| hex(&e)).unwrap_or_default()
	}).await;
	let floors = floors(&app).await;
	let signer_record = record_head(&app).await;
	let bond = bond_info(&app).await;
	let a = app.clone();
	let fundable = served(&parts.fundable, crate::rounds::FUNDABLE_FOR, move || async move {
		a.rounds.fundable_now().await.map_err(|e| log::warn!("what a round can pay now: {}", e)).ok()
	}).await;
	let a = app.clone();
	let owed = served(&parts.owed, OWED_FOR, move || async move {
		a.store.owed_totals().await.map_err(|e| log::warn!("what is owed for swept coins: {}", e)).ok()
	}).await;
	let owed_of = |a: &AssetId| owed.as_ref().and_then(|o| o.get(&a.into_inner().to_byte_array()).copied());
	let p = &app.params;
	let in_flight = if p.assets.ids().iter().any(|a| p.in_flight_cap(a).is_some()) {
		let a = app.clone();
		served(&parts.in_flight, crate::rounds::FUNDABLE_FOR, move || async move {
			a.rounds.in_flight_now().await.map_err(|e| log::warn!("what is in flight: {}", e)).ok()
		}).await
	} else {
		None
	};
	Json(api::Info {
		operator: hex(&p.operator.serialize()),
		genesis_hash: p.chain.genesis_hash().to_string(),
		assets: p.assets.all().iter().map(|(a, ap)| api::AssetInfo {
			asset: a.to_string(),
			min_leaf: p.min_leaf(a).ok().map(|m| m.to_string()),
			min_leaf_value: ap.min_leaf_value.map(|v| v.to_string()),
			rate: p.rates.view(a, crate::rates::unix_now()).map(|v| api::RateInfo {
				source: v.source.into(), rate: v.rate.map(|r| r.to_string()), time: v.time, age_seconds: v.age, max_age_seconds: v.max_age,
				stale: v.stale, failed: v.failed,
			}),
			fees: p.fees(a).ok().map(|f| api::AssetFeesInfo {
				refresh_ppm: f.refresh_ppm, refresh_base: f.refresh_base.to_string(),
				refresh_base_value: ap.fees.refresh_base.value().map(|v| v.to_string()),
				offboard_ppm: f.offboard_ppm, offboard_base: f.offboard_base.to_string(),
				offboard_base_value: ap.fees.offboard_base.value().map(|v| v.to_string()),
				lightning_ppm: f.lightning_ppm, lightning_base: f.lightning_base.to_string(),
				lightning_base_value: ap.fees.lightning_base.value().map(|v| v.to_string()),
			}),
			lightning: app.gateway.asset_info(a),
			issuer: ap.issuer.map(|i| api::IssuerInfo {
				limiter: arca_covenant::limiter::LIMITER_TEMPLATE.into(),
				token: i.limiter.token.to_string(),
				operator_key: hex(&i.limiter.operator.serialize()),
				cold_key: hex(&i.limiter.cold.serialize()),
				allowance: i.limiter.allowance.to_string(),
				window_blocks: i.limiter.window,
				recovery_delay_units: i.limiter.recovery_delay,
			}),
			supervised: ap.supervised.map(|s| api::SupervisedInfo { landing_allowance: s.landing_allowance.to_string() }),
			channels: p.channel_capacity(a).ok().filter(|c| *c > 0).map(|c| api::ChannelsInfo {
				capacity: c.to_string(), window_units: p.channel_window.units(), total: p.channel_capacity_total(a).map(|t| t.to_string()),
			}),
			// What the pool can promise leaves out what is owed for swept
			// coins, which their holders' claims will draw on.
			fundable: fundable.as_ref().map(|f| f.get(a).copied().unwrap_or(0).saturating_sub(owed_of(a).map_or(0, |o| o.0)).to_string()),
			owed: owed_of(a).filter(|o| o.1 > 0).map(|(total, coins)| api::OwedInfo { total: total.to_string(), coins }),
			in_flight_cap: p.in_flight_cap(a).map(|c| c.to_string()),
			in_flight: p.in_flight_cap(a).and(in_flight.as_ref())
				.map(|f| f.get(&a.into_inner().to_byte_array()).copied().unwrap_or(0).to_string()),
			arriving_lane: Some(p.arriving_lane(a)).filter(|l| *l > 0).map(|l| l.to_string()),
		}).collect(),
		exit_delay_units: api::Bounds { min: p.min_exit_delay.units() as u32, max: p.max_exit_delay.units() as u32 },
		depth_limit: p.depth_limit as u32,
		finality: api::FinalityInfo {
			certification: match app.certification {
				Certification::Required => "required",
				Certification::NotOnThisChain => "none",
			}.into(),
			anchor_depth: app.anchor_depth,
		},
		// channel-1 is listed when the operator makes channel leaves of an asset;
		// order-2 never: no round makes a new one, though one resting from
		// before order-3 is still filled.
		// landing-1 is left out once the operator makes landing-2 only.
		templates: api::TemplatesInfo { version: 1, list: arca_covenant::Template::ALL.iter()
			.filter(|t| **t != arca_covenant::Template::Order2)
			.filter(|t| **t != arca_covenant::Template::Landing1 || !p.landing_2_only)
			.filter(|t| **t != arca_covenant::Template::Channel1
				|| p.assets.all().iter().any(|(a, _)| p.channel_capacity(a).is_ok_and(|c| c > 0)))
			.map(|t| t.to_string()).collect() },
		fees: api::FeesInfo {
			transfer: "0".into(),
			refresh_ppm: p.assets.default_fees().refresh_ppm,
			free_window_seconds: FeeSchedule::FREE_FROM,
			full_after_seconds: FeeSchedule::FULL_AFTER,
			offboard_ppm: p.assets.default_fees().offboard_ppm,
			lightning_ppm: p.assets.default_fees().lightning_ppm,
			margin_multiple: crate::fees::MULTIPLE,
			max_margin_multiple: p.max_margin_multiple,
			floors,
		},
		participations: api::ParticipationsInfo {
			exit_deadline_seconds: Params::PARTICIPATION_HORIZON,
			forfeit_deadline_seconds: Params::FORFEIT_DEADLINE,
			withdraw: true,
			decline: true,
			forfeits_before_broadcast: true,
			record_formats: true,
			arriving: true,
		},
		boards: api::BoardsInfo {
			lifetime_seconds: Params::BOARD_LIFETIME,
			exit_deadline_seconds: arca_covenant::WalletPolicy::EXIT_DEADLINE,
			refresh_until_seconds: Params::PARTICIPATION_HORIZON,
		},
		signer_record,
		keepers: app.keepers.lock().unwrap_or_else(|e| e.into_inner()).clone(),
		max_request_bytes: app.max_request as u64,
		lightning: api::LightningInfo {
			bitcoin: app.gateway.bitcoin_info(),
			send: api::LightningSendInfo {
				operator_delay_units: app.sends.config().operator_delay.units(),
				owner_delay_units: app.sends.config().owner_delay.units(),
				timeout_seconds: app.sends.config().timeout_seconds,
			},
			receive: api::LightningReceiveInfo {
				operator_delay_units: app.receives.config().operator_delay.units(),
				window_seconds: app.receives.config().window_seconds,
				invoice_expiry_seconds: app.receives.config().invoice_expiry_seconds,
				block_seconds: app.receives.config().block_seconds,
				internal_gap_seconds: app.receives.config().internal_gap(),
			},
		},
		fills: api::FillsInfo {
			order_margin_seconds: app.params.order_margin_seconds,
			block_seconds: app.params.order_block_seconds,
			forfeit_window_seconds: app.params.fill_forfeit_window_seconds,
			round_interval_seconds: app.params.round_interval_seconds,
			round_pass_seconds: app.rounds.pass_seconds(),
			shared: true,
			refresh_keeps_order: true,
		},
		bond,
		swept: api::SweptInfo { policy: "repaid".into(), late_fee: "refresh".into() },
		watchtowers: app.params.watchtowers.clone(),
		batches: api::BatchesInfo { no_sweep: app.params.no_sweep, collect_after_seconds: app.params.collect_after_seconds },
		mailbox_reads: MAX_MAILBOX_READS as u32,
		batched_reads: MAX_BATCHED_READS as u32,
		leaf_data: api::LeafDataInfo { page: LEAF_PAGE, held: LEAF_HELD, leaf_ids: LEAF_PAGE,
			epoch: cursor_epoch, cursor_lag_seconds: parts.cursor_lag_seconds.peek() },
		checkpoint_exit: app.params.checkpoint_exit,
		landing_2_only: app.params.landing_2_only,
		offboards: api::OffboardsInfo { unlock_within_seconds: app.watcher.as_ref().map_or(0, |w| w.unlock_within_seconds()) },
		locks: api::LocksInfo {
			max_seconds: crate::locks::LOCK_MAX_SECONDS, claim_margin_seconds: crate::locks::CLAIM_MARGIN_SECONDS,
			unroll_seconds: crate::locks::UNROLL_SECONDS,
		},
	})
}

async fn operator_nonce(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::NonceResponse>, Refusal>
{
	let _: api::Empty = parse(body, app.max_request)?;
	app.nonces.refusal("an operator nonce", app.source(peer.ip(), &headers))?;
	let n = app.store.issue_nonce().await?;
	Ok(Json(api::NonceResponse { operator_nonce: hex(&n) }))
}

async fn challenge(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>) -> Result<Json<api::ChallengeResponse>, Refusal> {
	let _: api::Empty = parse(body, app.max_request)?;
	let mut random = [0u8; 12];
	rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut random);
	let c = auth::issue_challenge(&app.challenge_key, unix_now(), random);
	Ok(Json(api::ChallengeResponse { challenge: hex(&c), expires_in_seconds: app.challenge_ttl.as_secs() }))
}

async fn register_board(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>) -> Result<Json<api::BoardStatus>, Refusal> {
	let req: api::RegisterBoard = parse(body, app.max_request)?;
	let record = BoardRecord::from_bytes(&unhex(&req.record).map_err(Refusal::malformed)?)
		.map_err(|e| Refusal::new(StatusCode::BAD_REQUEST, "invalid_record", format!("the board record: {}", e)))?;
	let tx: Transaction = deserialize(&unhex(&req.tx).map_err(Refusal::malformed)?)
		.map_err(|e| Refusal::new(StatusCode::BAD_REQUEST, "invalid_transaction", format!("the board transaction: {}", e)))?;
	let binding = binding(&app, &record.owner, req.mailbox.as_deref(), req.mailbox_proof.as_deref())?;
	let status = app.boards.register(&record, &tx).await?;
	if let Some((mailbox, proof)) = binding {
		app.store.bind_mailbox(&record.owner.serialize(), &mailbox.serialize(), proof.as_ref()).await?;
	}
	Ok(Json(board_status(&status)))
}

/// A leaf's binding to its owner's mailbox key, as a request names it
/// (`mailbox` and `mailbox_proof`, both or neither), checked: the proof is
/// `owner`'s signature over the binding ([`auth::mailbox_binding_digest`]).
fn binding(app: &App, owner: &XOnlyPublicKey, mailbox: Option<&str>, proof: Option<&str>) -> Result<Option<(XOnlyPublicKey, Signature)>, Refusal> {
	let (mailbox, proof) = match (mailbox, proof) {
		(None, None) => return Ok(None),
		(Some(m), Some(p)) => (key(m)?, sig(p)?),
		_ => return Err(Refusal::malformed("a mailbox binding names both the mailbox key and its proof")),
	};
	if !auth::verify_binding(&app.params.chain, &app.params.operator, owner, &mailbox, &proof) {
		return Err(Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "bad_signature", format!("the binding of the leaf of key {} to mailbox \
			{} is not signed by that key", owner, mailbox)));
	}
	Ok(Some((mailbox, proof)))
}

async fn board_status_call(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>) -> Result<Json<api::BoardStatus>, Refusal> {
	let req: api::BoardStatusRequest = parse(body, app.max_request)?;
	let id = leaf_id(&req.leaf_id)?;
	match app.boards.status(&id).await? {
		Some(s) => Ok(Json(board_status(&s))),
		None => Err(Refusal::new(StatusCode::NOT_FOUND, "unknown_board", format!("no board {} is registered", id))),
	}
}

/// Where a round leaf lies: its rounds and batch output ([`api::BatchStatus`]).
async fn batch_status(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::BatchStatus>, Refusal>
{
	let req: api::BatchStatusRequest = parse(body, app.max_request)?;
	app.reads.refusal("a batch's rounds", app.source(peer.ip(), &headers))?;
	let id = leaf_id(&req.leaf_id)?;
	let rounds = app.store.batch_rounds_of(&id.0).await?;
	if rounds.is_empty() {
		return Err(Refusal::new(StatusCode::NOT_FOUND, "unknown_batch", format!("no round leaf {} is known", id)));
	}
	Ok(Json(api::BatchStatus {
		leaf_id: id.to_string(),
		rounds: rounds.into_iter().map(|(txid, vout, state)| api::BatchRound { round_txid: txid_hex(&txid), vout, state }).collect(),
	}))
}

/// A transfer request as the interface carries it, parsed.
fn transfer_request(inputs: &[api::TransferInput], outs: &[api::TransferOutput]) -> Result<TransferRequest, Refusal> {
	let mut ins = Vec::with_capacity(inputs.len());
	for i in inputs {
		ins.push(InputRequest {
			leaf_id: leaf_id(&i.leaf_id)?,
			checkpoint_value: amount(&i.checkpoint_value)?,
			checkpoint_sig: sig(&i.checkpoint_sig)?,
			reassignment_sig: sig(&i.reassignment_sig)?,
			delegation_sig: i.delegation_sig.as_deref().map(sig).transpose()?,
			lock: match &i.lock {
				None => None,
				Some(l) => Some(match (l.path.as_str(), &l.preimage) {
					("claim", Some(p)) => arca_covenant::LockSpend::Claim { preimage: unhex32(p).map_err(Refusal::malformed)? },
					("refund", None) => arca_covenant::LockSpend::Refund,
					(p, _) => return Err(Refusal::malformed(format!("lock path {:?}: claim with its preimage, or refund", p))),
				}),
			},
		});
	}
	let mut outputs = Vec::with_capacity(outs.len());
	for o in outs {
		if o.enclave.is_some() {
			return Err(Refusal::malformed(format!("enclave: {}", arca_covenant::ENCLAVE_RETIRED)));
		}
		let htlc = match &o.htlc {
			None => None,
			Some(h) => Some(arca_covenant::HtlcTerms {
				direction: arca_covenant::HtlcDirection::from_name(&h.direction)
					.ok_or_else(|| Refusal::malformed(format!("htlc direction {:?}: send or receive", h.direction)))?,
				payment_hash: unhex32(&h.payment_hash).map_err(Refusal::malformed)?,
				timeout: MedianTime::from_consensus(h.timeout).map_err(|e| Refusal::malformed(format!("htlc timeout: {}", e)))?,
				operator_delay: RelativeTime::from_units(h.operator_delay_units)
					.map_err(|e| Refusal::malformed(format!("htlc operator delay: {}", e)))?,
			}),
		};
		let lock = match &o.lock {
			None => None,
			Some(l) => Some(arca_covenant::LockTerms {
				payment_hash: unhex32(&l.payment_hash).map_err(Refusal::malformed)?,
				timeout: MedianTime::from_consensus(l.timeout).map_err(|e| Refusal::malformed(format!("lock timeout: {}", e)))?,
				refunder: key(&l.refunder)?,
				refund_delay: RelativeTime::from_units(l.refund_delay_units)
					.map_err(|e| Refusal::malformed(format!("lock refund delay: {}", e)))?,
			}),
		};
		let out_asset = asset(&o.asset)?;
		let out_value = amount(&o.value)?;
		let payer_hex = o.lock.as_ref().and_then(|l| l.payer_landing.as_deref());
		// A landing leaf is named by its terms, landing-2, htlc-3 and htlc-4
		// by their template too.
		let (v2, landing, lock_landing) = match (o.template.as_deref(), htlc.is_some(), lock.is_some(), o.landing.is_some(), payer_hex) {
			(Some("htlc-4"), false, true, true, Some(ph)) => {
				let payee_l = landing_of(&o.landing, true)?.expect("some");
				let terms = payee_l.terms(out_asset, out_value)
					.map_err(|e| Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "out_of_bounds", format!("landing: {}", e)))?;
				let payer_program: [u8; 20] = unhex(ph).ok().and_then(|b| b.try_into().ok())
					.ok_or_else(|| Refusal::malformed("payer_landing: 20 bytes in hex"))?;
				(false, None, Some(arca_covenant::LockLanding {
					payee_program: payee_l.program,
					payer_program,
					asset: out_asset,
					min_value: terms.min_value,
				}))
			},
			// Legacy clients omit `template` on unsupervised `htlc-2` lock outputs,
			// whereas supervised `htlc-3` and `htlc-4` outputs name their template explicitly.
			(None | Some("htlc-2"), false, true, false, None) => (false, None, None),
			(Some("htlc-3"), true, false, true, None) => {
				let terms = landing_of(&o.landing, true)?.map(|l| l.terms(out_asset, out_value)
					.map_err(|e| Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "out_of_bounds", format!("landing: {}", e))))
					.transpose()?;
				(false, terms, None)
			},
			(None | Some("htlc-1"), true, false, false, None) => (false, None, None),
			(Some("landing-2"), false, false, true, None) => {
				let terms = landing_of(&o.landing, true)?.map(|l| l.terms(out_asset, out_value)
					.map_err(|e| Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "out_of_bounds", format!("landing: {}", e))))
					.transpose()?;
				(false, terms, None)
			},
			(None | Some("landing-1"), false, false, true, None) => {
				let terms = landing_of(&o.landing, false)?.map(|l| l.terms(out_asset, out_value)
					.map_err(|e| Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "out_of_bounds", format!("landing: {}", e))))
					.transpose()?;
				(false, terms, None)
			},
			(Some("vtxo-2"), false, false, false, None) => (true, None, None),
			(None | Some("vtxo-1"), false, false, false, None) => (false, None, None),
			_ => return Err(Refusal::malformed(format!("template {:?}: a transfer creates vtxo-1, vtxo-2, landing-1, landing-2, htlc-1, \
				htlc-2, htlc-3 or htlc-4 leaves with matching terms", o.template))),
		};
		outputs.push(OutputRequest {
			asset: out_asset,
			value: out_value,
			leaf: NewLeaf { lock_landing, lock,
				owner: key(&o.owner)?,
				owner_nonce: unhex32(&o.owner_nonce).map_err(Refusal::malformed)?,
				creator_nonce: unhex32(&o.creator_nonce).map_err(Refusal::malformed)?,
				exit_delay: RelativeTime::from_units(o.exit_delay_units)
					.map_err(|e| Refusal::malformed(format!("exit delay: {}", e)))?,
				htlc,
				landing, v2,
			},
			mailbox: o.mailbox.as_deref().map(key).transpose()?,
			until: o.until,
			payer_mailbox: o.lock.as_ref().and_then(|l| l.payer_mailbox.as_deref()).map(key).transpose()?,
		});
	}
	Ok(TransferRequest { inputs: ins, outputs, checkpoint_exit: false })
}

async fn cosigned_json(app: &App, done: &crate::cosign::Cosigned) -> Result<api::Cosigned, Refusal> {
	Ok(api::Cosigned {
		transfer_id: hex(&done.transfer_id),
		signatures: done.signatures.iter().map(|(cp, re)| api::OperatorSignatures {
			checkpoint: hex(cp.as_ref()), reassignment: hex(re.as_ref()),
		}).collect(),
		outputs: done.outputs.iter().map(|(id, r)| Ok(api::Coin {
			leaf_id: id.to_string(),
			record: hex(&r.to_bytes().map_err(|e| Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()))?),
		})).collect::<Result<_, Refusal>>()?,
		signer_record: match done.signer_head {
			Some((entry, h, s)) => Some(head_with_acks(app, entry, &h, Some(&s)).await?),
			None => None,
		},
	})
}

async fn cosign_transfer(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>) -> Result<Json<api::Cosigned>, Refusal> {
	let req: api::CosignTransfer = parse(body, app.max_request)?;
	let mut transfer = transfer_request(&req.inputs, &req.outputs)?;
	transfer.checkpoint_exit = req.checkpoint_exit;
	let done = app.cosigner.cosign(&transfer).await?;
	Ok(Json(cosigned_json(&app, &done).await?))
}

fn payment(r: &crate::store::SendRow) -> api::LightningPayment {
	serde_json::from_value(crate::lightning::send::payment_json(r)).expect("the payment's JSON")
}

async fn lightning_send(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>) -> Result<Json<api::LightningSent>, Refusal> {
	let req: api::LightningSend = parse(body, app.max_request)?;
	let transfer = transfer_request(&req.inputs, &req.outputs)?;
	let sent = app.sends.send(&crate::lightning::send::SendRequest { invoice: req.invoice, transfer }).await?;
	Ok(Json(api::LightningSent { cosigned: cosigned_json(&app, &sent.cosigned).await?, payment: payment(&sent.payment) }))
}

fn received(r: &crate::store::ReceiveRow) -> api::LightningReceived {
	serde_json::from_value(crate::lightning::receive::receive_json(r)).expect("the receive's JSON")
}

fn received_for_owner(r: &crate::store::ReceiveRow) -> api::LightningReceived {
	let mut out = received(r);
	if let (Some(program), Some(allowance)) = (r.new.landing, r.new.landing_allowance) {
		out.landing = Some(arca_covenant::record_json::landing_json(&arca_covenant::Landing {
			program,
			allowance,
			own_index: true,
		}));
	}
	out
}

async fn lightning_receive(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::LightningReceived>, Refusal>
{
	let req: api::LightningReceive = parse(body, app.max_request)?;
	// It has the node make an invoice and the store keep a row: rationed as
	// an operator nonce is.
	app.nonces.refusal("a payment into the tree", app.source(peer.ip(), &headers))?;
	let asset = AssetId::from_str(&req.asset).map_err(|e| Refusal::malformed(format!("asset: {}", e)))?;
	let amount: u64 = req.amount.parse().map_err(|_| Refusal::malformed("amount: a decimal number of atoms"))?;
	let owner = XOnlyPublicKey::from_slice(&unhex(&req.owner).map_err(Refusal::malformed)?)
		.map_err(|e| Refusal::malformed(format!("owner: {}", e)))?;
	let exit_delay = RelativeTime::from_units(req.exit_delay_units).map_err(|e| Refusal::malformed(format!("exit delay: {}", e)))?;
	let owner_sig = Signature::from_slice(&unhex(&req.owner_sig).map_err(Refusal::malformed)?)
		.map_err(|e| Refusal::malformed(format!("owner_sig: {}", e)))?;
	let landing: Option<[u8; 20]> = req.landing.as_deref()
		.map(|h| unhex(h).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| Refusal::malformed("landing: 20 bytes in hex")))
		.transpose()?;
	if req.record_formats.len() > MAX_RECORD_FORMATS || req.record_formats.iter().any(|f| f.is_empty() || f.len() > 32) {
		return Err(Refusal::malformed(format!("record_formats: at most {} names, each of 1 to 32 bytes", MAX_RECORD_FORMATS)));
	}
	let bound = binding(&app, &owner, req.mailbox.as_deref(), req.mailbox_proof.as_deref())?;
	let r = app.receives.receive(&crate::lightning::receive::ReceiveRequest {
		asset, amount, owner, exit_delay, owner_sig, landing,
		record_formats: req.record_formats,
		payment_hash: unhex32(&req.payment_hash).map_err(Refusal::malformed)?,
		owner_nonce: unhex32(&req.owner_nonce).map_err(Refusal::malformed)?,
		description: req.description.unwrap_or_default(),
	}).await?;
	// The leaf is served to the mailbox key from when it is made.
	if let Some((mailbox, proof)) = bound {
		app.store.bind_mailbox(&owner.serialize(), &mailbox.serialize(), proof.as_ref()).await?;
	}
	Ok(Json(received_for_owner(&r)))
}

async fn lightning_receive_status(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>)
	-> Result<Json<api::LightningReceived>, Refusal>
{
	let req: api::LightningReceiveStatus = parse(body, app.max_request)?;
	let hash = unhex32(&req.payment_hash).map_err(Refusal::malformed)?;
	match app.receives.status(&hash).await? {
		Some(r) => Ok(Json(received(&r))),
		None => Err(Refusal::new(StatusCode::NOT_FOUND, "unknown_payment", format!("no payment into the tree is known for hash {}",
			req.payment_hash))),
	}
}

async fn lightning_receive_claim(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>)
	-> Result<Json<api::LightningClaimed>, Refusal>
{
	let req: api::LightningReceiveClaim = parse(body, app.max_request)?;
	let hash = unhex32(&req.payment_hash).map_err(Refusal::malformed)?;
	let preimage = unhex32(&req.preimage).map_err(Refusal::malformed)?;
	let transfer = transfer_request(&req.inputs, &req.outputs)?;
	let c = app.receives.claim(&hash, &preimage, &transfer).await?;
	Ok(Json(api::LightningClaimed { cosigned: cosigned_json(&app, &c.cosigned).await?, receive: received_for_owner(&c.receive) }))
}

async fn lightning_preimage(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>)
	-> Result<Json<api::LightningReceived>, Refusal>
{
	let req: api::LightningPreimage = parse(body, app.max_request)?;
	let hash = unhex32(&req.payment_hash).map_err(Refusal::malformed)?;
	let preimage = unhex32(&req.preimage).map_err(Refusal::malformed)?;
	let r = app.receives.post_preimage(&hash, &preimage).await?;
	Ok(Json(received(&r)))
}

/// The locks under a payment hash, and the preimage once it is known.
async fn lock_status_of(app: &App, hash: &[u8; 32]) -> Result<api::LockStatus, Refusal> {
	let rows = app.store.locks_by_hash(hash).await?;
	if rows.is_empty() {
		return Err(Refusal::new(StatusCode::NOT_FOUND, "unknown_lock", format!("no lock is known under hash {}", crate::signer::hex(hash))));
	}
	Ok(api::LockStatus {
		payment_hash: crate::signer::hex(hash),
		preimage: rows.iter().find_map(|r| r.preimage).map(|p| crate::signer::hex(&p)),
		locks: rows.iter().map(|r| api::LockInfo {
			leaf_id: crate::signer::hex(&r.leaf_id), payee: crate::signer::hex(&r.payee), payer: crate::signer::hex(&r.payer),
			timeout: r.timeout, state: r.state.as_str().into(),
		}).collect(),
	})
}

async fn lock_status(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>) -> Result<Json<api::LockStatus>, Refusal> {
	let req: api::LockStatusRequest = parse(body, app.max_request)?;
	let hash = unhex32(&req.payment_hash).map_err(Refusal::malformed)?;
	Ok(Json(lock_status_of(&app, &hash).await?))
}

async fn lock_preimage(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>) -> Result<Json<api::LockStatus>, Refusal> {
	let req: api::LockPreimage = parse(body, app.max_request)?;
	let hash = unhex32(&req.payment_hash).map_err(Refusal::malformed)?;
	let preimage = unhex32(&req.preimage).map_err(Refusal::malformed)?;
	if arca_covenant::script::sha256(&preimage) != hash {
		return Err(Refusal::malformed("the preimage does not open the payment hash"));
	}
	let status = lock_status_of(&app, &hash).await?;
	if app.store.lock_preimage(&hash, &preimage).await? > 0 {
		log::info!("locks: the preimage of hash {} was handed over", crate::signer::hex(&hash));
	}
	Ok(Json(api::LockStatus { preimage: Some(crate::signer::hex(&preimage)), ..status }))
}

async fn lightning_send_status(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>)
	-> Result<Json<api::LightningPayment>, Refusal>
{
	let req: api::LightningSendStatus = parse(body, app.max_request)?;
	let hash = unhex32(&req.payment_hash).map_err(Refusal::malformed)?;
	match app.sends.status(&hash).await? {
		Some(r) => Ok(Json(payment(&r))),
		None => Err(Refusal::new(StatusCode::NOT_FOUND, "unknown_payment", format!("no payment for hash {} is known", req.payment_hash))),
	}
}

/// What the sender of a paid payment out of the tree signs to release its
/// `htlc-1` leaf's nodes ([`crate::lightning::send::Sends::release_terms`]).
async fn lightning_send_release_terms(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>)
	-> Result<Json<api::LightningSendReleaseTerms>, Refusal>
{
	let req: api::LightningSendStatus = parse(body, app.max_request)?;
	let hash = unhex32(&req.payment_hash).map_err(Refusal::malformed)?;
	let t = app.sends.release_terms(&hash).await?;
	Ok(Json(api::LightningSendReleaseTerms {
		payment_hash: hex(&hash),
		htlc_leaf_id: LeafId(t.payment.htlc_leaf_id).to_string(),
		nodes: t.nodes.iter().map(|n| hex(n)).collect(),
		round: t.round.map(|r| api::RoundRef {
			txid: { use elements::hashes::Hash; elements::Txid::from_byte_array(r.txid).to_string() }, connector_vout: r.connector_vout, tx: Some(hex(&r.tx)),
		}),
		released: t.released.iter().map(|n| hex(n)).collect(),
	}))
}

/// Takes the releases of a paid payment's sender
/// ([`crate::lightning::send::Sends::take_releases`]).
async fn lightning_send_release(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>)
	-> Result<Json<api::LightningSendReleased>, Refusal>
{
	let req: api::LightningSendRelease = parse(body, app.max_request)?;
	let hash = unhex32(&req.payment_hash).map_err(Refusal::malformed)?;
	let round = elements::Txid::from_str(&req.round_txid).map_err(|e| Refusal::malformed(format!("round_txid: {}", e)))?;
	let mut releases = Vec::with_capacity(req.releases.len());
	for r in &req.releases {
		releases.push((unhex32(&r.node).map_err(Refusal::malformed)?, sig(&r.signature)?));
	}
	let done = { use elements::hashes::Hash; app.sends.take_releases(&hash, &round.to_byte_array(), &releases).await? };
	Ok(Json(api::LightningSendReleased { payment_hash: hex(&hash), released: done.iter().map(|n| hex(n)).collect() }))
}

fn participation_status(s: &Status) -> api::ParticipationStatus {
	let r = &s.row;
	api::ParticipationStatus {
		participation_id: hex(&r.id),
		state: r.state.as_str().into(),
		attempt: r.attempt,
		unlock_hash: hex(&r.unlock_hash),
		refund_delay_units: r.refund_delay_units,
		round: s.round.as_ref().map(|rr| api::RoundRef {
			txid: rr.txid.to_string(), connector_vout: rr.connector_vout,
			tx: rr.unbroadcast.as_ref().map(|t| hex(&elements::encode::serialize(t))),
		}),
		inputs: r.inputs.iter().map(|i| api::ParticipationInputStatus {
			leaf_id: hex(&i.leaf_id),
			asset: AssetId::from_byte_array(i.asset).to_string(),
			value: i.value.to_string(),
			margin: i.margin.to_string(),
			returned: i.returned,
		}).collect(),
		outputs: r.outputs.iter().zip(&s.placed).map(|(o, at)| {
			let mut out = api::ParticipationOutputStatus {
				kind: String::new(),
				asset: AssetId::from_byte_array(o.asset).to_string(),
				value: o.value.to_string(),
				operator_nonce: None,
				leaf_id: at.leaf_id.map(|l| l.to_string()),
				batch_vout: at.batch_vout,
				leaf_index: at.leaf_index,
				margin: None,
				reclaim_delay_units: None,
				offboard_vout: at.offboard_vout,
			};
			match &o.kind {
				WantedKind::Leaf { operator_nonce, .. } => {
					out.kind = "leaf".into();
					out.operator_nonce = Some(hex(operator_nonce));
				},
				WantedKind::Offboard { margin, reclaim_delay_units, .. } => {
					out.kind = "offboard".into();
					out.margin = Some(margin.to_string());
					out.reclaim_delay_units = Some(*reclaim_delay_units);
				},
			}
			out
		}).collect(),
		fees: r.fees.iter().map(|(a, v)| api::FeeAmount { asset: AssetId::from_byte_array(*a).to_string(), amount: v.to_string() }).collect(),
		waiting: r.waiting.clone().filter(|_| r.state == crate::store::ParticipationState::Pending),
		void_reason: r.void_reason.clone().filter(|_| r.state == crate::store::ParticipationState::Void),
		fill: r.fill.as_ref().and_then(|f| {
			let order = f.order().ok()?;
			Some(api::FillStatus {
				order: part::outpoint_text(&f.outpoint()),
				asset_a: order.asset_a.to_string(),
				asset_b: order.asset_b.to_string(),
				locked: f.locked.to_string(),
				filled: f.filled.to_string(),
				remainder: (f.locked - f.filled).to_string(),
				price: f.price.to_string(),
				maker_script: hex(order.maker_script_pubkey().as_bytes()),
				script: hex(&f.script_pubkey),
				input: s.fill_at,
				credit_vout: s.fill_at.map(|k| 2 * k),
				remainder_vout: s.fill_at.map(|k| 2 * k + 1),
				round_filled: s.round_fill.map(|r| r.filled.to_string()),
				round_remainder: s.round_fill.map(|r| r.remainder.to_string()),
				round_credit: s.round_fill.map(|r| r.credit.to_string()),
				round_takes: s.round_fill.map(|r| r.takes),
			})
		}),
	}
}

async fn submit_participation(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>)
	-> Result<Json<api::ParticipationStatus>, Refusal>
{
	let req: api::SubmitParticipation = parse(body, app.max_request)?;
	let mut inputs = Vec::with_capacity(req.inputs.len());
	for i in &req.inputs {
		inputs.push(part::InputRequest { leaf_id: leaf_id(&i.leaf_id)?, attestation: sig(&i.attestation)? });
	}
	let mut outputs = Vec::with_capacity(req.outputs.len());
	let mut key_proofs = Vec::with_capacity(req.outputs.len());
	let mut bindings = vec![];
	for o in &req.outputs {
		key_proofs.push(match o {
			api::WantedOutput::Leaf(l) => l.key_proof.as_deref().map(sig).transpose()?,
			api::WantedOutput::Offboard(_) => None,
		});
		if let api::WantedOutput::Leaf(l) = o {
			let owner = key(&l.owner)?;
			if let Some(b) = binding(&app, &owner, l.mailbox.as_deref(), l.mailbox_proof.as_deref())? {
				bindings.push((owner, b));
			}
		}
		outputs.push(match o {
			api::WantedOutput::Leaf(l) => part::OutputRequest::Leaf {
				asset: asset(&l.asset)?,
				value: amount(&l.value)?,
				template: l.template.parse().map_err(|e| Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "template",
					format!("template {:?}: {}", l.template, e)))?,
				owner: key(&l.owner)?,
				owner_nonce: unhex32(&l.owner_nonce).map_err(Refusal::malformed)?,
				exit_delay: RelativeTime::from_units(l.exit_delay_units).map_err(|e| Refusal::malformed(format!("exit delay: {}", e)))?,
				order: match &l.order {
					Some(o) => Some(arca_covenant::record_json::order_terms_from_json(o, asset(&l.asset)?)
						.map_err(|e| Refusal::malformed(format!("order: {}", e)))?),
					None => None,
				},
				landing: landing_of(&l.landing, matches!(l.template.as_str(), arca_covenant::LANDING_2 | arca_covenant::HTLC_3))?,
				channel: l.channel.as_ref().map(|v| arca_covenant::record_json::channel_from_json(v)
					.map_err(|e| Refusal::malformed(format!("channel: {}", e)))).transpose()?,
			},
			api::WantedOutput::Offboard(b) => part::OutputRequest::Offboard {
				asset: asset(&b.asset)?,
				value: amount(&b.value)?,
				script: elements::Script::from(unhex(&b.script).map_err(Refusal::malformed)?),
			},
		});
	}
	let mut fees = Vec::with_capacity(req.fees.len());
	for f in &req.fees {
		fees.push((asset(&f.asset)?, amount(&f.amount)?));
	}
	let not_before = req.not_before.map(|t| MedianTime::from_consensus(t).map_err(|e| Refusal::malformed(format!("not_before: {}", e))))
		.transpose()?;
	if req.record_formats.len() > MAX_RECORD_FORMATS || req.record_formats.iter().any(|f| f.is_empty() || f.len() > 32) {
		return Err(Refusal::malformed(format!("record_formats: at most {} names, each of 1 to 32 bytes", MAX_RECORD_FORMATS)));
	}
	// The coins named as arriving are among the inputs, each named once.
	let mut arriving: Vec<String> = vec![];
	for a in &req.arriving {
		let a = a.to_ascii_lowercase();
		if !req.inputs.iter().any(|i| i.leaf_id.eq_ignore_ascii_case(&a)) {
			return Err(Refusal::malformed(format!("arriving: {} is not one of the participation's inputs", a)));
		}
		if !arriving.contains(&a) {
			arriving.push(a);
		}
	}
	let status = app.participations.submit(&ParticipationRequest { inputs, outputs, key_proofs, fees, not_before,
		forfeits_before_broadcast: req.forfeits_before_broadcast, record_formats: req.record_formats.clone(), arriving }).await?;
	for (owner, (mailbox, proof)) in bindings {
		app.store.bind_mailbox(&owner.serialize(), &mailbox.serialize(), proof.as_ref()).await?;
	}
	Ok(Json(participation_status(&status)))
}

fn state_of(s: &api::ChannelStateJson) -> Result<arca_covenant::State, Refusal> {
	Ok(arca_covenant::State { number: amount(&s.number)?, owner: amount(&s.owner)?, operator: amount(&s.operator)?,
		folded: amount(&s.folded)? })
}

fn state_json(s: &arca_covenant::State) -> api::ChannelStateJson {
	api::ChannelStateJson { number: s.number.to_string(), owner: s.owner.to_string(), operator: s.operator.to_string(),
		folded: s.folded.to_string() }
}

impl From<crate::channels::ChannelError> for Refusal {
	fn from(e: crate::channels::ChannelError) -> Refusal {
		let code = e.code();
		if code == "internal" {
			log::error!("channel: {}", e);
		}
		Refusal::new(status_of(code), code, e.to_string())
	}
}

/// `POST /v1/channel_update`: a channel state its owner signed, co-signed,
/// and for a payment the receiver's note ([`crate::channels`]). The owner's
/// signature over the state is the request's authority.
async fn channel_update(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>) -> Result<Json<api::ChannelUpdated>, Refusal> {
	let req: api::ChannelUpdate = parse(body, app.max_request)?;
	let pay = match &req.pay {
		Some(p) => Some((leaf_id(&p.to)?, amount(&p.amount)?)),
		None => None,
	};
	let a = app.channels.update(&crate::channels::Update {
		leaf: leaf_id(&req.leaf_id)?, state: state_of(&req.state)?, owner_sig: sig(&req.owner_sig)?, pay,
	}).await?;
	Ok(Json(api::ChannelUpdated {
		operator_sig: hex(a.operator_sig.as_ref()),
		note: a.note.map(|(l, c, s)| api::ChannelNote { leaf_id: l.to_string(), credit: c.to_string(), signature: hex(s.as_ref()) }),
	}))
}

/// `POST /v1/channel_state`: what the server holds of a channel, for its
/// owner's key, with a page of every state both sides signed, from the
/// first above `states_after` ([`api::ChannelView::states`]).
async fn channel_state(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::ChannelView>, Refusal>
{
	let req: api::ChannelStateRequest = parse(body, app.max_request)?;
	app.reads.refusal("a read of a channel", app.source(peer.ip(), &headers))?;
	let id = leaf_id(&req.leaf_id)?;
	let after = req.states_after.as_deref().map(states_after).transpose()?;
	let k = authenticate(&app, "channel_state", &req.auth, &id.0).await?;
	let v = app.channels.view(&id).await?;
	if k != v.policy.owner {
		return Err(Refusal::new(StatusCode::UNAUTHORIZED, "unauthenticated", "the key is not the channel's owner's".to_string()));
	}
	let (states, more) = app.channels.signed_states(&id, after.unwrap_or(0), api::CHANNEL_STATES_PAGE).await?;
	Ok(Json(channel_view(&id, &v, &states, more)))
}

/// The state number a `channel_state` request asks the states after
/// (`states_after`): a decimal amount, no higher than the highest number a
/// channel state can carry ([`arca_covenant::channel::MAX_NUMBER`]), which
/// is what the store keeps it as. Anything else is the request's fault.
fn states_after(a: &str) -> Result<u64, Refusal> {
	let n = amount(a).map_err(|r| Refusal::malformed(format!("states_after: not a state number: {}", r.message)))?;
	if n > arca_covenant::channel::MAX_NUMBER {
		return Err(Refusal::malformed(format!("states_after out of range: {} is past the highest state number, {}", n,
			arca_covenant::channel::MAX_NUMBER)));
	}
	Ok(n)
}

/// The answer of `channel_state`: what the server holds of channel `id`
/// (`v`), and `states`, a page of its signed states, `more` following it.
fn channel_view(id: &LeafId, v: &crate::channels::View, states: &[(arca_covenant::State, Signature, Signature)], more: bool)
	-> api::ChannelView
{
	api::ChannelView {
		leaf_id: id.to_string(),
		asset: v.asset.to_string(),
		value: v.policy.terms.value.to_string(),
		capacity: v.policy.terms.capacity.to_string(),
		window_units: v.policy.terms.window.units(),
		state: state_json(&v.state),
		owner_sig: v.sigs.map(|(o, _)| hex(o.as_ref())),
		operator_sig: v.sigs.map(|(_, s)| hex(s.as_ref())),
		note: v.note.map(|(c, s)| api::ChannelNote { leaf_id: id.to_string(), credit: c.to_string(), signature: hex(s.as_ref()) }),
		pending: v.pending,
		states: states.iter().map(|(s, o, p)| api::ChannelSignedState { state: state_json(s), owner_sig: hex(o.as_ref()),
			operator_sig: hex(p.as_ref()) }).collect(),
		states_next: if more { states.last().map(|(s, ..)| s.number.to_string()) } else { None },
	}
}

/// A landing leaf's landing, in the record's JSON form of it, for the
/// template beside it: `landing-2` (`own_index`) or `landing-1`.
pub(crate) fn landing_of(v: &Option<serde_json::Value>, own_index: bool) -> Result<Option<arca_covenant::Landing>, Refusal> {
	v.as_ref().map(|v| arca_covenant::record_json::landing_from_json(v).map_err(|e| Refusal::malformed(format!("landing: {}", e))))
		.transpose().map(|l| l.map(|l| arca_covenant::Landing { own_index, ..l }))
}

async fn take_order(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>) -> Result<Json<api::ParticipationStatus>, Refusal> {
	let req: api::TakeOrder = parse(body, app.max_request)?;
	let (order, terms) = arca_covenant::FillOrder::from_relay(&req.order)
		.map_err(|e| Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "order", e.to_string()))?;
	let mut inputs = Vec::with_capacity(req.inputs.len());
	for i in &req.inputs {
		inputs.push(part::InputRequest { leaf_id: leaf_id(&i.leaf_id)?, attestation: sig(&i.attestation)? });
	}
	let l = &req.leaf;
	let owner = key(&l.owner)?;
	let bound = binding(&app, &owner, l.mailbox.as_deref(), l.mailbox_proof.as_deref())?;
	let leaf = part::OutputRequest::Leaf {
		asset: asset(&l.asset)?,
		value: amount(&l.value)?,
		template: l.template.parse().map_err(|e| Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "template",
			format!("template {:?}: {}", l.template, e)))?,
		owner,
		owner_nonce: unhex32(&l.owner_nonce).map_err(Refusal::malformed)?,
		exit_delay: RelativeTime::from_units(l.exit_delay_units).map_err(|e| Refusal::malformed(format!("exit delay: {}", e)))?,
		order: None,
		landing: landing_of(&l.landing, matches!(l.template.as_str(), arca_covenant::LANDING_2 | arca_covenant::HTLC_3))?,
		channel: None,
	};
	let not_before = req.not_before.map(|t| MedianTime::from_consensus(t).map_err(|e| Refusal::malformed(format!("not_before: {}", e))))
		.transpose()?;
	let status = app.participations.take(&part::TakeRequest {
		order,
		terms,
		locked: amount(&req.locked)?,
		filled: amount(&req.filled)?,
		inputs,
		leaf,
		key_proof: l.key_proof.as_deref().map(sig).transpose()?,
		fee: (asset(&req.fee.asset)?, amount(&req.fee.amount)?),
		not_before,
		share: req.share,
	}).await?;
	if let Some((mailbox, proof)) = bound {
		app.store.bind_mailbox(&owner.serialize(), &mailbox.serialize(), proof.as_ref()).await?;
	}
	Ok(Json(participation_status(&status)))
}

/// How a transfer stands, by its id: `recorded`, `signed` or `unknown`, and
/// the output asked for when it is one of the transfer's (D69).
async fn transfer_status(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::TransferStatus>, Refusal>
{
	let req: api::TransferStatusRequest = parse(body, app.max_request)?;
	app.reads.refusal("a transfer's status", app.source(peer.ip(), &headers))?;
	let id = unhex32(&req.transfer_id).map_err(Refusal::malformed)?;
	let leaf = req.leaf_id.as_deref().map(unhex32).transpose().map_err(Refusal::malformed)?;
	let (state, output) = match app.store.transfer(&id).await? {
		None => ("unknown", None),
		Some(t) => {
			let output = match leaf {
				Some(l) if t.outputs.iter().any(|(o, _)| *o == l) => app.store.leaf(&l).await?.map(|row| api::TransferOutputStatus {
					leaf_id: hex(&row.leaf_id),
					owner: hex(&row.owner_key),
					asset: AssetId::from_byte_array(row.asset).to_string(),
					value: row.value.to_string(),
				}),
				_ => None,
			};
			(if t.signed { "signed" } else { "recorded" }, output)
		},
	};
	Ok(Json(api::TransferStatus { transfer_id: hex(&id), state: state.into(), output }))
}

async fn participation_status_call(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>)
	-> Result<Json<api::ParticipationStatus>, Refusal>
{
	let req: api::ParticipationStatusRequest = parse(body, app.max_request)?;
	Ok(Json(participation_status_of(&app, &req.participation_id).await?))
}

/// How the participation of id `id` (hex) stands: what `participation_status`
/// answers for it, and each entry of `participation_statuses`.
async fn participation_status_of(app: &App, id: &str) -> Result<api::ParticipationStatus, Refusal> {
	let id = unhex32(id).map_err(Refusal::malformed)?;
	Ok(participation_status(&app.participations.status(&id).await?))
}

/// `POST /v1/participation_statuses`: how up to [`MAX_BATCHED_READS`]
/// participations stand, each answered as `participation_status` answers it
/// alone ([`read_each`]). A status read alone is not bounded (a participant
/// polls its own, named by a hash of its request); a batch is a restore's
/// read of many, at the reads' rate, a token for each
/// [`STATUSES_PER_TOKEN`] ids, and never more ids read than the tokens taken
/// pay for.
async fn participation_statuses(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::ParticipationStatuses>, Refusal>
{
	let budget = ReadBudget { reads: &app.reads, source: app.source(peer.ip(), &headers), call: "a batch of participation statuses" };
	statuses_with(body, app.max_request, &budget, |id| {
		let (app, id) = (app.clone(), id.clone());
		async move { participation_status_of(&app, &id).await }
	}).await
}

/// `participation_statuses` for `body`, each id read by `one`
/// ([`participation_status_of`] for the server).
async fn statuses_with<Fut>(body: Result<Bytes, BytesRejection>, limit: usize, budget: &(dyn Budget + Sync),
	one: impl FnMut(&String) -> Fut) -> Result<Json<api::ParticipationStatuses>, Refusal>
where
	Fut: Future<Output = Result<api::ParticipationStatus, Refusal>>,
{
	let req: api::ParticipationStatusesRequest = parse(body, limit)?;
	let statuses = read_each("ids", &req.ids, String::clone, |n| n.div_ceil(STATUSES_PER_TOKEN) as f64, budget, one).await?;
	Ok(Json(api::ParticipationStatuses { statuses }))
}

/// `POST /v1/holding_back`: of the coins asked after, the ones that alone
/// keep their lowest node's fronted value from coming back
/// ([`Rounds::holding_back`]). Each key named is proven over a fresh
/// challenge, as for `owed`, and only the coins served to one of them (owned
/// by it, bound to it as a mailbox, or posted to it) are asked after: the
/// answer tells whether the other holders of a node have refreshed, which is
/// for its holders alone to learn. A read, bounded like the others.
async fn holding_back(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::HoldingBack>, Refusal>
{
	let req: api::HoldingBackRequest = parse(body, app.max_request)?;
	app.reads.refusal("a read of coins holding back a node", app.source(peer.ip(), &headers))?;
	if req.leaf_ids.len() > api::HOLDING_BACK_ASKED {
		return Err(Refusal::malformed(format!("at most {} coins are asked after at once", api::HOLDING_BACK_ASKED)));
	}
	if req.keys.len() > owed::MAX_OWED_KEYS {
		return Err(Refusal::malformed(format!("{} keys; a holding_back read names at most {}", req.keys.len(), owed::MAX_OWED_KEYS)));
	}
	let mut ids = req.leaf_ids.iter().map(|l| unhex32(l)).collect::<Result<Vec<_>, _>>().map_err(Refusal::malformed)?;
	if req.keys.is_empty() {
		if !app.holding_back_unauthenticated {
			return Err(Refusal::new(StatusCode::UNAUTHORIZED, "unauthenticated",
				"a holding_back read names the keys whose coins it asks after, each signing a fresh challenge".to_string()));
		}
		// The form older libraries ask, and all it is kept for: coins that are
		// batch leaves themselves. A payment's coins (the payee's, the payer's
		// change) tell whose coins share a node, which is for proven keys only.
		ids = app.store.batch_leaves_among(&ids).await?;
	} else {
		let challenge = req.challenge.clone().ok_or_else(|| Refusal::malformed("a holding_back read that names keys names their challenge"))?;
		let mut keys = Vec::with_capacity(req.keys.len());
		for k in &req.keys {
			let a = api::Auth { key: k.key.clone(), challenge: challenge.clone(), signature: k.signature.clone() };
			keys.push(authenticate(&app, "holding_back", &a, &[]).await?.serialize());
		}
		let served: HashSet<[u8; 32]> = app.store.served_among(&keys, &ids).await?.into_iter().collect();
		ids.retain(|l| served.contains(l));
		// Their holder is at hand: a node waiting on these and on another
		// holder's coins is named to that holder too.
		app.rounds.active.mark(ids.iter().copied(), &keys);
	}
	let leaves = app.rounds.holding_back(&ids).await?.into_iter()
		.map(|(l, back)| api::HoldingBackLeaf { leaf_id: hex(&l), back: back.to_string() }).collect();
	Ok(Json(api::HoldingBack { leaves }))
}

/// `POST /v1/withdraw_participation`: the owners of the coins a pending
/// participation gives up take it back before a round takes it
/// ([`part::Participations::withdraw`]).
async fn withdraw_participation(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>)
	-> Result<Json<api::ParticipationStatus>, Refusal>
{
	let req: api::WithdrawParticipation = parse(body, app.max_request)?;
	let id = unhex32(&req.participation_id).map_err(Refusal::malformed)?;
	let sigs = req.signatures.iter().map(|s| sig(s)).collect::<Result<Vec<_>, _>>()?;
	Ok(Json(participation_status(&app.participations.withdraw(&id, &sigs, &app.rounds).await?)))
}

/// `POST /v1/decline_participation`: the owners of the coins a participation
/// gives up take it out of the round it is in ([`api::DeclineParticipation`]);
/// answered as `participation_status` answers, the participation void or
/// expired; refused `not_declined` when it cannot be.
async fn decline_participation(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>)
	-> Result<Json<api::ParticipationStatus>, Refusal>
{
	let req: api::DeclineParticipation = parse(body, app.max_request)?;
	let id = unhex32(&req.participation_id).map_err(Refusal::malformed)?;
	let round = elements::Txid::from_str(&req.round_txid).map_err(|e| Refusal::malformed(format!("round_txid: {}", e)))?;
	let sigs = req.signatures.iter().map(|s| sig(s)).collect::<Result<Vec<_>, _>>()?;
	Ok(Json(participation_status(&app.participations.decline(&id, &round, &sigs, &req.reason, &app.rounds).await?)))
}

async fn tree(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::PublishedTree>, Refusal>
{
	let req: api::TreeRequest = parse(body, app.max_request)?;
	app.reads.refusal("a published tree", app.source(peer.ip(), &headers))?;
	Ok(Json(published_tree(&app, &req).await?))
}

/// `POST /v1/trees`: the published trees of up to [`MAX_BATCHED_READS`]
/// batches, each answered as `tree` answers it alone ([`read_each`]).
/// Public, at the reads' rate: a token for each batch read, as each read
/// alone takes, and never more batches read than the tokens taken pay for
/// (a budget holding fewer answers that many, the rest left out); what the
/// batches an answer leaves out unread would have taken is given back.
async fn trees(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::Trees>, Refusal>
{
	let budget = ReadBudget { reads: &app.reads, source: app.source(peer.ip(), &headers), call: "a batch of published trees" };
	trees_with(body, app.max_request, &budget, |b| {
		let (app, b) = (app.clone(), b.clone());
		async move { published_tree(&app, &b).await }
	}).await
}

/// `trees` for `body`, each batch read by `one` ([`published_tree`] for the
/// server).
async fn trees_with<Fut>(body: Result<Bytes, BytesRejection>, limit: usize, budget: &(dyn Budget + Sync),
	one: impl FnMut(&api::TreeRequest) -> Fut) -> Result<Json<api::Trees>, Refusal>
where
	Fut: Future<Output = Result<api::PublishedTree, Refusal>>,
{
	let req: api::TreesRequest = parse(body, limit)?;
	let trees = read_each("batches", &req.batches, |b| (b.txid.clone(), b.vout), |n| n as f64, budget, one).await?;
	Ok(Json(api::Trees { trees }))
}

/// The published tree of the batch `req` names: what `tree` answers for it,
/// and each entry of `trees`.
async fn published_tree(app: &App, req: &api::TreeRequest) -> Result<api::PublishedTree, Refusal> {
	let txid = elements::Txid::from_str(&req.txid).map_err(|e| Refusal::malformed(format!("txid: {}", e)))?;
	let t = app.rounds.tree(&txid, req.vout).await?
		.ok_or_else(|| Refusal::new(StatusCode::NOT_FOUND, "unknown_batch", format!("no batch is paid by {}:{}", txid, req.vout)))?;
	use arca_covenant::encode::Encoding;
	// The batch as the server built it: a tree's every node, and each leaf's
	// id and script, for a reader to compare with what it rebuilds.
	let built = arca_covenant::Batch::build(t.kind, t.params.clone(), &t.leaves)
		.map_err(|e| Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", format!("the batch's own tree does not build: {}", e)))?;
	let internal = |e: String| Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e);
	let records: Vec<(LeafId, elements::Script)> = match &built {
		arca_covenant::Batch::Tree(tree) => tree.records().iter().zip(tree.leaves()).map(|(r, l)| {
			r.leaf_id().map(|id| (id, l.leaf.script_pubkey())).map_err(|e| e.to_string())
		}).collect::<Result<_, _>>().map_err(internal)?,
		arca_covenant::Batch::Accumulator(acc) => acc.records().iter().zip(acc.leaves()).map(|(r, l)| {
			r.leaf_id().map(|id| (id, l.leaf.script_pubkey())).map_err(|e| e.to_string())
		}).collect::<Result<_, _>>().map_err(internal)?,
	};
	let nodes: Vec<Vec<api::PublishedNode>> = match &built {
		arca_covenant::Batch::Tree(tree) => tree.levels().iter().map(|level| level.iter().map(|n| api::PublishedNode {
			value: n.value.to_string(),
			reserve: n.reserve.to_string(),
			script_pubkey: hex(n.output().script_pubkey.as_bytes()),
			children: [n.children.start as u32, n.children.end as u32],
		}).collect()).collect(),
		arca_covenant::Batch::Accumulator(_) => vec![],
	};
	Ok(api::PublishedTree {
		kind: t.kind.as_str().into(),
		round_txid: t.round_txid.to_string(),
		batch_vout: t.batch_vout,
		token_vout: t.token_vout,
		connector_vout: t.connector_vout,
		asset: t.params.asset.to_string(),
		genesis_hash: t.params.chain.genesis_hash().to_string(),
		schedule: hex(&t.params.schedule.encode()),
		burn: t.params.burn,
		delegated_reclaim: t.params.delegated_reclaim,
		radix: t.params.radix as u32,
		reserve: match t.params.reserve {
			arca_covenant::ReserveRule::FeeRate { floor_per_kvb, multiple } => api::TreeReserve::FeeRate(api::FeeRateReserve {
				floor_per_kvb: floor_per_kvb.to_string(), multiple: multiple.to_string(),
			}),
			arca_covenant::ReserveRule::Fixed { node, entry } => api::TreeReserve::Fixed(api::FixedReserve {
				node: node.to_string(), entry: entry.to_string(),
			}),
		},
		min_leaf: t.params.min_leaf.to_string(),
		signer_record: match t.signer_head {
			Some((entry, h, sig)) => Some(head_with_acks(app, entry, &h, sig.as_ref()).await?),
			None => None,
		},
		leaves: t.leaves.iter().zip(&records).zip(&t.preimages).map(|((l, r), p)| api::TreeLeaf {
			template: l.template.to_string(),
			owner: hex(&l.owner.serialize()),
			owner_nonce: hex(&l.owner_nonce),
			operator_nonce: hex(&l.operator_nonce),
			exit_delay_units: l.exit_delay.units(),
			value: l.value.to_string(),
			unlock_hash: hex(&l.unlock_hash),
			leaf_id: Some(r.0.to_string()),
			script_pubkey: Some(hex(r.1.as_bytes())),
			preimage: p.map(|p| hex(&p)),
			htlc: l.htlc.as_ref().map(api::HtlcTermsJson::of),
			order: l.order.as_ref().map(arca_covenant::record_json::order_terms_json),
			landing: l.landing.as_ref().map(arca_covenant::record_json::landing_json),
			channel: l.channel.as_ref().map(arca_covenant::record_json::channel_json),
			claim: l.claim.as_ref().map(arca_covenant::record_json::claim_json),
		}).collect(),
		round_state: Some(t.round_state.as_str().into()),
		nodes,
	})
}

/// The rounds after a cursor, oldest first, each with its transaction, its
/// state and the outputs of its batches: what a mirror copies every
/// published tree by. Public, at the reads' rate.
async fn rounds(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::Rounds>, Refusal>
{
	let req: api::RoundsRequest = parse(body, app.max_request)?;
	app.reads.refusal("a list of rounds", app.source(peer.ip(), &headers))?;
	let after: i64 = match req.after.as_deref() {
		None | Some("0") => 0,
		Some(a) => i64::try_from(amount(a)?).map_err(|_| Refusal::malformed("cursor out of range"))?,
	};
	let limit = req.limit.unwrap_or(ROUNDS_PAGE).clamp(1, ROUNDS_PAGE);
	let rows = app.store.rounds_page(after, limit as i64).await?;
	let rounds: Vec<api::RoundEntry> = rows.into_iter().map(|(id, txid, state, batches)| api::RoundEntry {
		cursor: id.to_string(), txid: txid_hex(&txid), state: state.as_str().into(), batches,
	}).collect();
	let next = rounds.last().map(|r| r.cursor.clone());
	Ok(Json(api::Rounds { rounds, next }))
}

/// The most rounds one `rounds` page lists.
pub const ROUNDS_PAGE: u32 = 100;

async fn issuer_supply(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::IssuerSupply>, Refusal>
{
	let req: api::IssuerSupplyRequest = parse(body, app.max_request)?;
	app.reads.refusal("a supply report", app.source(peer.ip(), &headers))?;
	let asset = elements::AssetId::from_str(&req.asset).map_err(|e| Refusal::malformed(format!("asset: {}", e)))?;
	match app.rounds.issuer_supply(asset).await {
		Ok(Some(s)) => Ok(Json(s)),
		Ok(None) => Err(Refusal::new(status_of("out_of_bounds"), "out_of_bounds", format!("asset {} is not served issuer-operated here", asset))),
		Err(e) => {
			log::error!("issuer_supply: {}", e);
			Err(Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()))
		},
	}
}

async fn forfeit_leaves(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>) -> Result<Json<api::Forfeited>, Refusal> {
	let req: api::ForfeitLeaves = parse(body, app.max_request)?;
	let participation_id = unhex32(&req.participation_id).map_err(Refusal::malformed)?;
	let mut forfeits = Vec::with_capacity(req.forfeits.len());
	for f in &req.forfeits {
		forfeits.push(ForfeitRequest { leaf_id: leaf_id(&f.leaf_id)?, signature: sig(&f.signature)? });
	}
	let mut leaves = Vec::with_capacity(req.leaves.len());
	for l in &req.leaves {
		let mut auths = Vec::with_capacity(l.auths.len());
		for a in &l.auths {
			auths.push((sig(&a.signature)?, MedianTime::from_consensus(a.time).map_err(|e| Refusal::malformed(format!("time: {}", e)))?));
		}
		leaves.push(AuthsRequest { leaf_id: leaf_id(&l.leaf_id)?, auths });
	}
	let done = app.forfeits.forfeit_leaves(&ForfeitLeaves { participation_id, forfeits, leaves }).await?;
	// Forfeits in before their round is broadcast: a round held for them
	// goes out at the next pass, which runs now.
	if done.preimage.is_none() {
		app.rounds.wake();
	}
	Ok(Json(api::Forfeited {
		participation_id: hex(&done.participation_id),
		state: done.state.as_str().into(),
		preimage: done.preimage.map(|p| hex(&p)),
	}))
}

async fn release_leaves(State(app): State<Arc<App>>, body: Result<Bytes, BytesRejection>) -> Result<Json<api::Released>, Refusal> {
	let req: api::ReleaseLeaves = parse(body, app.max_request)?;
	let id = unhex32(&req.participation_id).map_err(Refusal::malformed)?;
	let mut releases = Vec::with_capacity(req.releases.len());
	for r in &req.releases {
		let connector = r.connector_asset.as_deref().map(asset).transpose()?;
		let node = r.node.as_deref().map(|h| unhex(h).ok().and_then(|b| <[u8; 32]>::try_from(b).ok())
			.ok_or_else(|| Refusal::malformed(format!("node {:?}: 32 bytes in hex", h)))).transpose()?;
		releases.push(ReleaseRequest { leaf_id: leaf_id(&r.leaf_id)?, connector, signature: sig(&r.signature)?, node });
	}
	let done = app.forfeits.release_leaves(&id, &releases).await?;
	Ok(Json(api::Released { participation_id: hex(&id), released: done.iter().map(|l| l.to_string()).collect() }))
}

/// Hands the heads of the signer's record a wallet holds to the signer, and
/// answers what the record holds at each entry, its latest entry, each
/// signed by the signer, the record's end signed with the wallet's nonce,
/// and whether the signer is stopped, with its proof. A head the signer
/// signed that its record does not hold stops it
/// (`crate::signer::SpendRecord::witness`). The server passes the signer's
/// signatures on and adds nothing a wallet would act on: a wallet acts on a
/// rollback only on proof the signer made.
async fn witness(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::Witness>, Refusal>
{
	let req: api::WitnessRequest = parse(body, app.max_request)?;
	app.witnesses.refusal("a witness of the signer's record", app.source(peer.ip(), &headers))?;
	if req.heads.len() > crate::signer::MAX_WITNESS {
		return Err(Refusal::malformed(format!("{} heads; a witness names at most {}", req.heads.len(), crate::signer::MAX_WITNESS)));
	}
	let mut heads = Vec::with_capacity(req.heads.len());
	let mut unsigned = 0;
	for h in &req.heads {
		let hash = unhex32(&h.hash).map_err(Refusal::malformed)?;
		let signed = match &h.signature {
			Some(s) => arca_covenant::sign::verify_digest(&sig(s)?, &crate::signer::record_head_digest(&app.params.chain.genesis_hash(),
				h.entry, &hash), &app.params.operator),
			None => false,
		};
		if !signed {
			unsigned += 1;
		}
		heads.push(crate::signer::WireEntryRef { entry: h.entry, hash: h.hash.clone(), signature: h.signature.clone() });
	}
	// The signer checks each signature before it looks anything up, and so
	// does the server, before it asks.
	if unsigned > crate::signer::MAX_UNSIGNED_WITNESS {
		return Err(Refusal::malformed(format!("{} heads without the signer's valid signature; a witness names at most {}", unsigned,
			crate::signer::MAX_UNSIGNED_WITNESS)));
	}
	let nonce = req.nonce.as_deref().map(unhex32).transpose().map_err(Refusal::malformed)?;
	let w = app.cosigner.signer().witness(&heads, nonce.as_ref()).await.map_err(|e| match e {
		crate::signer::SignerError::Unreachable { .. } => Refusal::new(StatusCode::SERVICE_UNAVAILABLE, "signer_unavailable", e.to_string()),
		other => Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", other.to_string()),
	})?;
	if let Some(why) = &w.stopped {
		log::error!("the signer is stopped: {}", why);
		// `info` shows no head of a stopped signer's record from now on.
		app.info_parts.record_head.clear();
	}
	let wire = |h: crate::signer::WireEntryRef| api::RecordHead { entry: h.entry, hash: h.hash, signature: h.signature, acks: vec![] };
	Ok(Json(api::Witness {
		head: w.head.as_ref().map(record_head_json),
		hashes: w.hashes.into_iter().map(|h| api::EntryHash { entry: h.entry, hash: h.hash, signature: h.signature }).collect(),
		stopped: w.stopped,
		end: w.end.map(wire),
		proof: w.proof.map(|p| api::StopProof { head: wire(p.head), held: p.held.map(wire) }),
	}))
}

/// The most messages one read returns.
pub const MAILBOX_PAGE: u32 = 100;

async fn mailbox_read(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::Mailbox>, Refusal>
{
	let req: api::MailboxRead = parse(body, app.max_request)?;
	app.reads.refusal("a mailbox read", app.source(peer.ip(), &headers))?;
	let after: i64 = if req.after == "0" { 0 } else {
		i64::try_from(amount(&req.after)?).map_err(|_| Refusal::malformed("cursor out of range"))?
	};
	let k = authenticate(&app, "mailbox_read", &req.auth, &auth::mailbox_read_request(after as u64, req.limit)).await?;
	let limit = req.limit.clamp(1, MAILBOX_PAGE) as i64;
	let msgs = app.store.mailbox_read(&k.serialize(), after, limit, req.notices).await?;
	Ok(Json(api::Mailbox { messages: wire_messages(msgs)? }))
}

/// A mailbox's messages as `mailbox_read` and `mailbox_reads` serve them,
/// each coin's head of the signer's record with the keepers'
/// acknowledgements the store read with it ([`head_with_acks`] as it
/// would build it): nothing more is asked of the database, where a read
/// once took a connection of the pool again for each coin (arca#690).
fn wire_messages(msgs: Vec<crate::store::MailboxMessage>) -> Result<Vec<api::MailboxMessage>, Refusal> {
	let mut messages = Vec::with_capacity(msgs.len());
	for m in msgs {
		if m.kind != "coin" {
			let notice: api::MailboxNotice = serde_json::from_slice(&m.payload)
				.map_err(|e| Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", format!("a stored notice: {}", e)))?;
			messages.push(api::MailboxMessage {
				cursor: m.cursor.to_string(),
				kind: m.kind,
				leaf_id: notice.leaf_id.clone(),
				record: String::new(),
				signer_record: None,
				notice: Some(notice),
			});
			continue;
		}
		let signer_record = m.signer_head.map(|(entry, h, s)| api::RecordHead {
			entry, hash: hex(&h), signature: Some(hex(&s)), acks: m.acks,
		});
		messages.push(api::MailboxMessage {
			cursor: m.cursor.to_string(),
			kind: m.kind,
			leaf_id: m.leaf_id.map(|l| hex(&l)).unwrap_or_default(),
			record: hex(&m.payload),
			signer_record,
			notice: None,
		});
	}
	Ok(messages)
}

/// The most keys one `mailbox_reads` reads: their proofs fit in the
/// default request size (about 250 bytes each).
pub const MAX_MAILBOX_READS: usize = 200;

/// The keys one token of the reads' budget pays for in a `mailbox_reads`:
/// a batch of the most keys takes eight, against one for each key read
/// alone, so a token buys at most 25 signature checks and, with the bound on
/// rows, at most one page of messages.
pub const MAILBOX_READS_PER_TOKEN: usize = 25;

/// The most rows one `mailbox_reads` of `keys` keys reads from the
/// database, a key with an empty mailbox counting one: each key once, and one
/// page of messages, as much as a `mailbox_read` serves. A wallet asks again
/// for what is left out.
pub fn mailbox_reads_rows(keys: usize) -> i64 {
	keys as i64 + MAILBOX_PAGE as i64
}

/// `mailbox_reads`: the mailboxes of up to [`MAX_MAILBOX_READS`] keys, each
/// after a cursor of its own, under one challenge, each key proven as a
/// `mailbox_read` of it is. Every proof is checked before anything is read; a
/// key named twice, or one proof that fails, refuses the whole batch. The
/// answer holds the keys from the first to where [`mailbox_reads_rows`] ran
/// out (see [`crate::Store::mailbox_read_many`]); the wallet asks again for
/// the keys left out.
async fn mailbox_reads(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::Mailboxes>, Refusal>
{
	let req: api::MailboxReads = parse(body, app.max_request)?;
	if req.reads.is_empty() || req.reads.len() > MAX_MAILBOX_READS {
		return Err(Refusal::malformed(format!("{} keys; a mailbox read names 1 to {}", req.reads.len(), MAX_MAILBOX_READS)));
	}
	app.reads.refusal_n("a mailbox read", app.source(peer.ip(), &headers), req.reads.len().div_ceil(MAILBOX_READS_PER_TOKEN) as f64)?;
	let challenge = unhex32(&req.challenge).map_err(Refusal::malformed)?;
	let unauthenticated = |m: String| Refusal::new(StatusCode::UNAUTHORIZED, "unauthenticated", m);
	auth::check_challenge(&app.challenge_key, &challenge, unix_now(), app.challenge_ttl.as_secs()).map_err(|e| unauthenticated(e.to_string()))?;
	let mut reads = Vec::with_capacity(req.reads.len());
	let mut seen = HashSet::new();
	for r in &req.reads {
		let k = key(&r.key)?;
		if !seen.insert(k.serialize()) {
			return Err(Refusal::malformed(format!("key {} is named twice; a mailbox read names each key once", r.key)));
		}
		let after: i64 = if r.after == "0" { 0 } else {
			i64::try_from(amount(&r.after)?).map_err(|_| Refusal::malformed("cursor out of range"))?
		};
		reads.push((k, after, sig(&r.signature)?));
	}
	// Each proof is a signature check: off the threads that serve requests.
	let (chain, limit) = (app.params.chain, req.limit);
	let (reads, failed) = tokio::task::spawn_blocking(move || {
		let failed = reads.iter().position(|(k, after, s)| {
			!auth::verify(&chain, "mailbox_read", &challenge, k, &auth::mailbox_read_request(*after as u64, limit), s)
		});
		(reads, failed)
	}).await.map_err(|e| Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()))?;
	if let Some(i) = failed {
		return Err(unauthenticated(format!("the signature does not prove key {} for this mailbox_read", req.reads[i].key)));
	}
	let keys: Vec<([u8; 32], i64)> = reads.iter().map(|(k, after, _)| (k.serialize(), *after)).collect();
	let limit = req.limit.clamp(1, MAILBOX_PAGE) as i64;
	let found = app.store.mailbox_read_many(&keys, limit, req.notices, mailbox_reads_rows(keys.len())).await?;
	let mut mailboxes = Vec::with_capacity(found.len());
	for (k, msgs) in found {
		mailboxes.push(api::MailboxOf { key: hex(&k), messages: wire_messages(msgs)? });
	}
	Ok(Json(api::Mailboxes { mailboxes }))
}

/// The most leaves one `leaf_data` page holds.
pub const LEAF_PAGE: u32 = 100;

/// The most bytes of records one `leaf_data` page carries, beyond its first
/// leaf: a page stops before the leaf that would take it past this.
pub const LEAF_PAGE_BYTES: usize = 1 << 20;

/// The most bindings one `bind_mailbox` takes.
pub const MAX_BINDINGS: usize = 64;

/// The most record format names a participation names
/// (`SubmitParticipation::record_formats`).
pub const MAX_RECORD_FORMATS: usize = 16;

/// The most items one batched read names (`trees`, `participation_statuses`;
/// `info.batched_reads` publishes it): a request naming more is refused as a
/// whole, and the wallet asks in parts.
pub const MAX_BATCHED_READS: usize = 64;

/// The most bytes of entries a batched read's answer carries beyond its
/// first: it stops before the entry that would take it past this, as a
/// `leaf_data` page does ([`LEAF_PAGE_BYTES`]), and the wallet asks again for
/// the items left out. One tree can be large (every leaf and node of a
/// round's batch), and a wallet in a browser reads the whole answer before it
/// takes any of it.
pub const BATCHED_READ_BYTES: usize = 1 << 20;

/// The ids one token of the reads' budget pays for in a
/// `participation_statuses`: a full batch takes four. A status reads a few
/// rows, a published tree every leaf of its batch.
pub const STATUSES_PER_TOKEN: usize = 16;

/// What a batched read takes of a budget before it reads, and gives back of
/// what it did not use ([`read_each`]): the reads' ([`ReadBudget`]), or a
/// test's.
trait Budget {
	/// Takes as many tokens as the budget holds, at least `least` and at most
	/// `most`, and says how many it took; or refuses the request as a whole
	/// when it holds fewer than `least`.
	fn take(&self, least: f64, most: f64) -> Result<f64, Refusal>;
	/// Gives back what was `taken` and not `used`.
	fn give_back(&self, taken: f64, used: f64);
}

/// The reads' budget ([`App::reads`]) of one source, for one call.
struct ReadBudget<'a> {
	reads: &'a Limiter,
	source: IpAddr,
	call: &'static str,
}

impl Budget for ReadBudget<'_> {
	fn take(&self, least: f64, most: f64) -> Result<f64, Refusal> {
		self.reads.refusal_up_to(self.call, self.source, least, most)
	}

	fn give_back(&self, taken: f64, used: f64) {
		self.reads.give_back(self.source, taken, used)
	}
}

/// The entries of a batched read's answer ([`trees`],
/// [`participation_statuses`]): each of `items` (the request's `what`)
/// answered as the call alone answers it (`one`), in the order asked, an
/// item's refusal in its place ([`api::Each`]), so an item the server does
/// not know fails its own entry alone.
///
/// - More than [`MAX_BATCHED_READS`] items are refused as a whole
///   (`malformed`), and the wallet asks in parts; none is answered with none.
/// - Each distinct item (by `key`) is read once, and its answer stands again
///   wherever the request names it again.
/// - The budget is taken first: `cost` of the distinct items, or as much of
///   it as the budget holds, down to what one item costs (refused as a
///   whole, nothing read, when it holds less, as a batch of that one item
///   would be). Only the distinct items what was taken pays for are read,
///   `cost` of them never more than it: a budget whose burst is smaller
///   than the request, or that is spent in part, has the answer stop before
///   the first entry of an item it does not pay for, and the wallet asks
///   again for the items left out. What the items not read would have cost
///   of what was taken is given back, exactly.
/// - Entries are serialized in the order asked until they reach
///   [`BATCHED_READ_BYTES`], the first always answered however large: the
///   answer stops before the entry that would take it past the bound. That
///   entry's item was read (what it cost is kept), and it and every entry
///   after it are left out; the wallet asks again for them.
/// - A refusal that says nothing of the item (a 5xx: the database busy or
///   failing, the server's own fault) refuses the whole request, as it
///   refuses the call alone: the wallet asks again as it would for that call.
async fn read_each<I, K, T, Fut>(what: &str, items: &[I], key: impl Fn(&I) -> K, cost: impl Fn(usize) -> f64,
	budget: &(dyn Budget + Sync), mut one: impl FnMut(&I) -> Fut) -> Result<Vec<api::Each<T>>, Refusal>
where
	K: Ord,
	T: Clone + serde::Serialize,
	Fut: Future<Output = Result<T, Refusal>>,
{
	if items.len() > MAX_BATCHED_READS {
		return Err(Refusal::malformed(format!("{} {}; one call names at most {}", items.len(), what, MAX_BATCHED_READS)));
	}
	let distinct = items.iter().map(&key).collect::<BTreeSet<K>>().len();
	// What the budget gave, from one item's cost to every item's, and the
	// distinct items that pays for (at least one).
	let (taken, paid) = match distinct {
		0 => (0.0, 0),
		_ => {
			let taken = budget.take(cost(1), cost(distinct))?;
			(taken, (1..=distinct).take_while(|&m| cost(m) <= taken).count())
		},
	};
	debug_assert!(distinct == 0 || paid > 0, "a budget takes at least one item's cost");
	// Each item read, by the place of its first entry in the answer.
	let mut first: BTreeMap<K, usize> = BTreeMap::new();
	let mut out: Vec<api::Each<T>> = Vec::with_capacity(items.len());
	let mut sizes: Vec<usize> = Vec::with_capacity(items.len());
	let (mut bytes, mut read, mut failed) = (0usize, 0usize, None);
	for item in items {
		let k = key(item);
		let (entry, size) = match first.get(&k) {
			Some(&i) => (out[i].clone(), sizes[i]),
			// What was taken is spent: the answer stops before this item,
			// which is not read.
			None if read == paid => break,
			None => {
				read += 1;
				let entry = match one(item).await {
					Ok(t) => api::Each::Answered(Box::new(t)),
					Err(r) if r.status.is_server_error() => {
						failed = Some(r);
						break;
					},
					Err(r) => api::Each::Refused(api::ErrorBody { error: api::ErrorDetail { code: r.code, message: r.message } }),
				};
				let size = serde_json::to_vec(&entry).map_or(0, |v| v.len());
				(entry, size)
			},
		};
		if !out.is_empty() && bytes + size > BATCHED_READ_BYTES {
			break;
		}
		first.entry(k).or_insert(out.len());
		bytes += size;
		sizes.push(size);
		out.push(entry);
	}
	if taken > 0.0 {
		budget.give_back(taken, cost(read));
	}
	match failed {
		Some(r) => Err(r),
		None => Ok(out),
	}
}

/// A txid in internal byte order, as RPCs print it.
fn txid_hex(t: &[u8; 32]) -> String {
	use elements::hashes::Hash as _;
	elements::Txid::from_byte_array(*t).to_string()
}

fn leaf_kind(k: LeafKind) -> &'static str {
	match k {
		LeafKind::Board => "board",
		LeafKind::Batch => "batch",
		LeafKind::Transfer => "transfer",
	}
}

fn leaf_state(s: LeafState) -> &'static str {
	match s {
		LeafState::Pending => "pending",
		LeafState::Live => "live",
		LeafState::Spent => "spent",
		LeafState::Lost => "lost",
		LeafState::Expired => "expired",
	}
}

/// Re-serves the leaves of the key the request proves, a page at a time:
/// every leaf it owns, every leaf whose owner key bound it to it as a
/// mailbox, every transfer output posted to it, in any state, each with
/// its record (a round's leaf's only once its participation's preimage went
/// out), what it rests on with the head of the signer's record and the
/// keepers' acknowledgements, and every way it was given up with the
/// owner's own signature (the checkpoint signature of a transfer, the
/// attestation of a participation with every part of its id, the owner's
/// half of each forfeit). The first page also serves every payment into the
/// tree asked under a key bound to it and not yet claimed or failed back,
/// with its participation (D70). Nothing of a key the request does not
/// prove.
async fn leaf_data(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::LeafData>, Refusal>
{
	let req: api::LeafDataRequest = parse(body, app.max_request)?;
	app.reads.refusal("a read of a key's leaves", app.source(peer.ip(), &headers))?;
	if let Some(since) = &req.since {
		return leaf_data_since(&app, &req, since).await;
	}
	if !req.held.is_empty() || !req.leaf_ids.is_empty() {
		return Err(Refusal::malformed("held coins and leaves by id are read past a settled cursor (since) only"));
	}
	let (after, limit, request) = match (&req.after, req.limit) {
		(None, None) => (0i64, LEAF_PAGE, vec![]),
		(after, limit) => {
			let after: i64 = match after.as_deref() {
				None | Some("0") => 0,
				Some(a) => i64::try_from(amount(a)?).map_err(|_| Refusal::malformed("cursor out of range"))?,
			};
			let limit = limit.unwrap_or(LEAF_PAGE);
			(after, limit, auth::mailbox_read_request(after as u64, limit))
		},
	};
	let k = authenticate(&app, "leaf_data", &req.auth, &request).await?;
	let rows = app.store.served_leaves(&k.serialize(), after, limit.clamp(1, LEAF_PAGE) as i64).await?;
	let mut leaves = Vec::with_capacity(rows.len());
	let mut bytes = 0usize;
	for r in rows {
		bytes += r.leaf.record.len();
		if !leaves.is_empty() && bytes > LEAF_PAGE_BYTES {
			break;
		}
		leaves.push(served_entry(&app, r).await?);
	}
	let next = leaves.last().and_then(|l: &api::LeafEntry| l.cursor.clone());
	// D70: on the first page, the payments into the tree asked under a key
	// bound to this one and not yet claimed: a leaf held, wanted or not yet
	// released is taken up by a restore from them.
	let receives = if after == 0 { served_receives(&app, &k).await? } else { vec![] };
	Ok(Json(api::LeafData { leaves, next, pending: None, receives, held: vec![], asked: vec![] }))
}

/// The most held coins one `leaf_data` read past a settled cursor asks
/// about.
pub const LEAF_HELD: u32 = 400;

/// The longest settled cursor read: a real one is at most 58 bytes. A proof
/// binds at most 255 bytes of it ([`auth::leaf_since_request`]).
pub const SINCE_MOST: usize = 64;

/// Where a `leaf_data` read past a settled cursor reads on from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Since {
	/// Every leaf served to the key, from the base tables, paged by `seq`:
	/// the read from the first leaf. `start` is the settled cursor's
	/// transaction it ends at ([`Store::settled_start`]), taken at its first
	/// page; `after` the `seq` its last page ended at.
	Whole { start: Option<u64>, after: i64 },
	/// Past a settled cursor: a transaction and a `seq`, read from
	/// `leaf_served` ([`Store::served_since`]).
	Past(u64, i64),
}

/// A settled cursor as `leaf_data` serves it, at most [`SINCE_MOST`] bytes:
/// - `"0"`: every leaf, from the first;
/// - `"<epoch>:W<start>:<seq>"`: such a read under way, past `seq`;
/// - `"<epoch>:<xid>.<seq>"`: past the leaf served at transaction `xid`
///   with that `seq`.
///
/// The epoch is the cursors' (hex). A cursor of another epoch than `epoch`
/// reads from the first leaf: the database was restored meanwhile
/// ([`Store::cursor_epoch_at_start`]).
fn settled_cursor(s: &str, epoch: &[u8; 8]) -> Result<Since, Refusal> {
	if s == "0" {
		return Ok(Since::Whole { start: None, after: 0 });
	}
	let bad = || Refusal::malformed(format!("settled cursor {:?}: \"0\", \"<epoch>:<xid>.<seq>\" or \"<epoch>:W<xid>:<seq>\", at most {} bytes",
		s, SINCE_MOST));
	if s.len() > SINCE_MOST {
		return Err(bad());
	}
	let (e, rest) = s.split_once(':').ok_or_else(bad)?;
	let e = unhex(e).map_err(|_| bad())?;
	let since = match rest.strip_prefix('W') {
		Some(w) => {
			let (x, q) = w.split_once(':').ok_or_else(bad)?;
			Since::Whole { start: Some(x.parse().map_err(|_| bad())?), after: q.parse().map_err(|_| bad())? }
		},
		None => {
			let (x, q) = rest.split_once('.').ok_or_else(bad)?;
			Since::Past(x.parse().map_err(|_| bad())?, q.parse().map_err(|_| bad())?)
		},
	};
	if e.len() != 8 || matches!(since, Since::Whole { start: Some(0), .. } | Since::Whole { after: i64::MIN..=-1, .. } | Since::Past(_, i64::MIN..=-1)) {
		return Err(bad());
	}
	if e[..] != epoch[..] {
		return Ok(Since::Whole { start: None, after: 0 });
	}
	Ok(since)
}

/// [`leaf_data`] past a settled cursor: see [`api::LeafDataRequest`].
async fn leaf_data_since(app: &App, req: &api::LeafDataRequest, since: &str) -> Result<Json<api::LeafData>, Refusal> {
	if req.after.is_some() {
		return Err(Refusal::malformed("a read names a cursor (after) or a settled cursor (since), not both"));
	}
	let epoch = app.store.cursor_epoch().await?;
	let from = settled_cursor(since, &epoch)?;
	let limit = req.limit.unwrap_or(LEAF_PAGE);
	if req.held.len() > LEAF_HELD as usize || req.leaf_ids.len() > LEAF_PAGE as usize {
		return Err(Refusal::malformed(format!("at most {} held coins and {} leaves by id a read", LEAF_HELD, LEAF_PAGE)));
	}
	let held: Vec<[u8; 32]> = req.held.iter().map(|h| leaf_id(h).map(|l| l.0)).collect::<Result<_, _>>()?;
	let ids: Vec<[u8; 32]> = req.leaf_ids.iter().map(|h| leaf_id(h).map(|l| l.0)).collect::<Result<_, _>>()?;
	let k = authenticate(app, "leaf_data", &req.auth, &auth::leaf_since_request(since, limit, &held, &ids)).await?;
	let key = k.serialize();
	let limit = limit.clamp(1, LEAF_PAGE) as i64;
	let mut leaves = vec![];
	let mut next = None;
	let mut pending = None;
	match from {
		Since::Past(x, q) => {
			let (rows, count) = app.store.served_since(&key, (x, q), limit).await?;
			pending = Some(count);
			let mut bytes = 0usize;
			for (r, (x, q)) in rows {
				bytes += r.leaf.record.len();
				if !leaves.is_empty() && bytes > LEAF_PAGE_BYTES {
					break;
				}
				leaves.push(served_entry(app, r).await?);
				next = Some(format!("{}:{}.{}", hex(&epoch), x, q));
			}
		},
		// The read from the first leaf comes from the base tables, as the
		// paged `after` read does, never from `leaf_served` alone: what that
		// index lacks is served all the same, and kept in it again. It ends
		// at the settled cursor taken before its first page: every leaf
		// served at an older transaction is in one of its pages, and every
		// leaf served from then on lies past that cursor.
		Since::Whole { start, after } => {
			let start = match start {
				Some(s) => s,
				None => app.store.settled_start().await?,
			};
			let rows = app.store.served_leaves(&key, after, limit).await?;
			let full = rows.len() as i64 >= limit;
			let mut bytes = 0usize;
			let mut cut = false;
			let (mut last, mut read) = (after, vec![]);
			for r in rows {
				bytes += r.leaf.record.len();
				if !leaves.is_empty() && bytes > LEAF_PAGE_BYTES {
					cut = true;
					break;
				}
				last = r.seq;
				read.push(r.leaf.leaf_id);
				leaves.push(served_entry(app, r).await?);
			}
			let missing = app.store.repair_served(&key, &read).await?;
			if missing > 0 {
				log::warn!("{} leaves served to mailbox key {} were missing from leaf_served: kept again", missing, hex(&key));
			}
			next = Some(if full || cut {
				format!("{}:W{}:{}", hex(&epoch), start, last)
			} else {
				format!("{}:{}.{}", hex(&epoch), start - 1, i64::MAX)
			});
		},
	}
	// The held coins served to the key, and the whole entry of those given
	// up for good and of the leaves asked for by id. Each list is bounded on
	// its own (a page of entries, and a page's bytes of records), so neither
	// crowds out the other: the held coins given up for good first, which a
	// wallet must stop counting; what is left out is asked again by the next
	// read, its coins still held and its leaves still untaken.
	let states = app.store.held_states(&key, &held).await?;
	let mut given: Vec<[u8; 32]> = states.iter().filter(|(_, _, g)| *g).map(|(id, _, _)| *id).collect();
	given.truncate(LEAF_PAGE as usize);
	let by_id: Vec<[u8; 32]> = ids.iter().filter(|i| !given.contains(i)).copied().collect();
	let mut asked = vec![];
	for list in [given, by_id] {
		let mut bytes = 0usize;
		let mut first = true;
		for r in app.store.served_by_ids(&key, &list).await? {
			bytes += r.leaf.record.len();
			if !first && bytes > LEAF_PAGE_BYTES {
				break;
			}
			first = false;
			asked.push(served_entry(app, r).await?);
		}
	}
	let held = states.into_iter().map(|(id, state, given)| api::HeldLeaf { leaf_id: hex(&id), state: leaf_state(state).into(), given })
		.collect();
	Ok(Json(api::LeafData { leaves, next, pending, receives: served_receives(app, &k).await?, held, asked }))
}

/// The payments into the tree asked under a key bound to `k` and not yet
/// claimed or failed back (D70): a leaf held, wanted or not yet released is
/// taken up by a restore from them.
async fn served_receives(app: &App, k: &XOnlyPublicKey) -> Result<Vec<api::ServedReceive>, Refusal> {
	Ok(app.store.receives_bound_to(&k.serialize()).await?.into_iter().map(|r| api::ServedReceive {
			payment_hash: hex(&r.new.payment_hash),
			asset: AssetId::from_byte_array(r.new.asset).to_string(),
			amount: r.new.amount.to_string(),
			fee: r.new.fee.to_string(),
			invoice: r.new.invoice.clone(),
			owner: hex(&r.new.owner_key),
			owner_nonce: hex(&r.new.owner_nonce),
			exit_delay_units: r.new.exit_delay_units,
			state: r.state.name().into(),
			participation_id: r.participation_id.map(|p| hex(&p)),
			timeout: r.timeout,
			landing: r.new.landing.map(|program| {
				let allowance = r.new.landing_allowance
					.or_else(|| app.params.supervised(&AssetId::from_byte_array(r.new.asset)).map(|s| s.landing_allowance))
					.unwrap_or(0);
				arca_covenant::record_json::landing_json(&arca_covenant::Landing { program, allowance, own_index: true })
			}),
		}).collect())
}

/// One leaf as `leaf_data` serves it.
/// The leaf ids of the round leaves and boards a coin record descends from:
/// the coins at the bottom of its lineage, which rest on the chain.
pub(crate) fn root_leaf_ids(rec: &arca_covenant::CoinRecord, out: &mut Vec<[u8; 32]>) {
	match rec {
		arca_covenant::CoinRecord::Leaf { record, .. } => {
			if let Ok(id) = record.leaf_id() {
				out.push(id.0);
			}
		},
		arca_covenant::CoinRecord::Accumulator { record, .. } => {
			if let Ok(id) = record.leaf_id() {
				out.push(id.0);
			}
		},
		arca_covenant::CoinRecord::Board(b) => out.push(b.leaf_id().0),
		_ => rec.parents().into_iter().for_each(|p| root_leaf_ids(p, out)),
	}
}

async fn served_entry(app: &App, r: crate::store::ServedLeaf) -> Result<api::LeafEntry, Refusal> {
	let internal = |e: String| Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", e);
	let l = &r.leaf;
	let owner_nonce = match arca_covenant::CoinRecord::from_bytes(&l.record) {
		Ok(arca_covenant::CoinRecord::Leaf { record, .. }) => Some(record.owner_nonce),
		Ok(arca_covenant::CoinRecord::Accumulator { record, .. }) => Some(record.owner_nonce),
		Ok(arca_covenant::CoinRecord::Board(b)) => Some(b.owner_nonce),
		Ok(arca_covenant::CoinRecord::Transfer(t)) => Some(t.leaf.owner_nonce),
		// A fill's coin names the nonce its owner key comes from.
		Ok(arca_covenant::CoinRecord::Fill(f)) => Some(f.leaf.owner_nonce()),
		Err(_) => r.batch.as_ref().map(|b| b.owner_nonce),
	};
	let batch = match &r.batch {
		Some(b) => Some(api::LeafBatch {
			round_txid: txid_hex(&b.round_txid),
			round_state: b.round_state.clone(),
			batch_vout: b.batch_vout,
			leaf_index: b.leaf_index,
			participation_id: hex(&b.participation_id),
			signer_record: match &b.signer_head {
				Some((entry, h, sig)) => Some(head_with_acks(app, *entry, h, sig.as_ref()).await?),
				None => None,
			},
		}),
		None => None,
	};
	let made_by = match &r.made_by {
		Some(m) => Some(api::LeafMadeBy {
			transfer_id: hex(&m.transfer_id),
			signer_record: match &m.signer_head {
				Some((entry, h, sig)) => Some(head_with_acks(app, *entry, h, Some(sig)).await?),
				None => None,
			},
		}),
		None => None,
	};
	let mut given = vec![];
	for t in &r.transfers {
		given.push(api::LeafGiven::Transfer(api::GivenTransfer {
			transfer_id: hex(&t.transfer_id),
			state: if t.signed { "signed" } else { "recorded" }.into(),
			checkpoint_value: t.checkpoint_value.to_string(),
			checkpoint_sig: hex(&t.checkpoint_owner_sig),
			checkpoint_operator_sig: t.checkpoint_operator_sig.filter(|_| t.signed).map(|s| hex(&s)),
		}));
	}
	for p in &r.participations {
		let mine = p.inputs.iter().find(|i| i.leaf_id == l.leaf_id).ok_or_else(|| internal(format!("participation {} without coin {}",
			hex(&p.id), hex(&l.leaf_id))))?;
		given.push(api::LeafGiven::Participation(api::GivenParticipation {
			participation_id: hex(&p.id),
			state: p.state.as_str().into(),
			attestation: hex(&mine.attestation),
			returned: mine.returned,
			inputs: p.inputs.iter().map(|i| hex(&i.leaf_id)).collect(),
			outputs: p.outputs.iter().map(|o| match &o.kind {
				WantedKind::Leaf { template, owner_key, owner_nonce, exit_delay_units, htlc, order, landing, channel, .. } => api::ServedOutput::Leaf(api::ServedWantedLeaf {
					asset: AssetId::from_byte_array(o.asset).to_string(),
					value: o.value.to_string(),
					template: template.clone(),
					owner: hex(owner_key),
					owner_nonce: hex(owner_nonce),
					exit_delay_units: *exit_delay_units,
					leaf_id: o.leaf_id.map(|i| hex(&i)),
					htlc: htlc.as_ref().map(api::HtlcTermsJson::of),
					order: order.as_ref().map(arca_covenant::record_json::order_terms_json),
					landing: landing.as_ref().map(arca_covenant::record_json::landing_json),
					channel: channel.as_ref().map(arca_covenant::record_json::channel_json),
				}),
				WantedKind::Offboard { script, .. } => api::ServedOutput::Offboard(api::WantedOffboard {
					asset: AssetId::from_byte_array(o.asset).to_string(),
					value: o.value.to_string(),
					script: hex(script),
				}),
			}).collect(),
			fees: p.fees.iter().map(|(a, v)| api::FeeAmount { asset: AssetId::from_byte_array(*a).to_string(), amount: v.to_string() }).collect(),
			not_before: p.not_before,
			unlock_hash: hex(&p.unlock_hash),
			refund_delay_units: p.refund_delay_units,
			forfeits: r.forfeits.iter().filter(|f| f.participation_id == p.id).map(|f| api::GivenForfeit {
				participation_id: hex(&f.participation_id),
				round_txid: txid_hex(&f.round_txid),
				connector_vout: f.connector_vout,
				unlock_hash: hex(&f.unlock_hash),
				refund_delay_units: f.refund_delay_units,
				margin: f.margin.to_string(),
				owner_sig: hex(&f.owner_sig),
				cosigned: f.cosigned,
			}).collect(),
			fill: p.fill.as_ref().map(|f| api::GivenFill {
				order: serde_json::from_str(&f.terms).unwrap_or(serde_json::Value::Null),
				locked: f.locked.to_string(),
				filled: f.filled.to_string(),
				shared: f.shared,
			}),
		}));
	}
	// The htlc-1 leaf of a payment out of the tree that is paid is the
	// operator's: served spent, with the preimage that proves it.
	let mut state = leaf_state(l.state);
	if let Ok(arca_covenant::CoinRecord::Transfer(t)) = arca_covenant::CoinRecord::from_bytes(&l.record) {
		if let Some(h) = t.leaf.htlc.filter(|h| h.direction == arca_covenant::HtlcDirection::Send) {
			if let Some(s) = app.store.send(&h.payment_hash).await? {
				if let (crate::store::SendState::Paid, Some(pre), true) = (s.state, s.preimage, s.htlc_leaf_id == l.leaf_id) {
					state = "spent";
					given.push(api::LeafGiven::Payment(api::GivenPayment {
						payment_hash: hex(&h.payment_hash), state: "paid".into(), preimage: hex(&pre),
					}));
				}
			}
		}
	}
	// A coin made out of round: the outputs on the chain its record descends
	// from, so a wallet restored from its mnemonic reads them by txid.
	let bases = match arca_covenant::CoinRecord::from_bytes(&l.record) {
		Ok(rec) if !rec.parents().is_empty() => {
			let mut ids = vec![];
			root_leaf_ids(&rec, &mut ids);
			ids.sort();
			ids.dedup();
			app.store.base_outputs_of(&ids).await?.into_iter()
				.map(|(txid, vout)| api::LeafBase { txid: txid_hex(&txid), vout }).collect()
		},
		_ => vec![],
	};
	Ok(api::LeafEntry {
		leaf_id: hex(&l.leaf_id),
		kind: leaf_kind(l.kind).into(),
		state: state.into(),
		asset: AssetId::from_byte_array(l.asset).to_string(),
		value: l.value.to_string(),
		record: hex(&l.record),
		cursor: Some(r.seq.to_string()),
		owner: Some(hex(&l.owner_key)),
		owner_nonce: owner_nonce.map(|n| hex(&n)),
		batch,
		board: r.board.as_ref().map(|b| api::LeafBoard { txid: txid_hex(&b.txid), vout: b.vout,
			state: b.state.clone() }),
		bases,
		made_by,
		given,
	})
}

/// Binds leaves to their owner's mailbox key, each binding signed by the
/// leaf's owner key, for leaves made before their wallet named the key when
/// it asked for them. A key the server knows no leaf of is bound to
/// nothing; a key bound before keeps its binding.
async fn bind_mailbox(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap,
	body: Result<Bytes, BytesRejection>) -> Result<Json<api::MailboxBound>, Refusal>
{
	let req: api::BindMailbox = parse(body, app.max_request)?;
	app.reads.refusal("a binding of leaves to a mailbox", app.source(peer.ip(), &headers))?;
	if req.bindings.len() > MAX_BINDINGS {
		return Err(Refusal::malformed(format!("{} bindings; one call takes at most {}", req.bindings.len(), MAX_BINDINGS)));
	}
	let mut checked = Vec::with_capacity(req.bindings.len());
	for b in &req.bindings {
		let owner = key(&b.owner)?;
		let (mailbox, proof) = binding(&app, &owner, Some(&b.mailbox), Some(&b.proof))?.expect("both named");
		checked.push((owner, mailbox, proof));
	}
	let mut bound = Vec::with_capacity(checked.len());
	for (owner, mailbox, proof) in checked {
		let m = app.store.bind_mailbox(&owner.serialize(), &mailbox.serialize(), proof.as_ref()).await?;
		bound.push(api::BoundKey { owner: hex(&owner.serialize()), mailbox: m.map(|m| hex(&m)) });
	}
	Ok(Json(api::MailboxBound { bound }))
}

/// The server's routes, every body bounded to `app.max_request` bytes.
pub fn router(app: Arc<App>) -> Router {
	let limit = app.max_request;
	Router::new()
		.route("/v1/info", get(info))
		.route("/v1/chain", get(chain_progress))
		.route("/v1/operator_nonce", post(operator_nonce))
		.route("/v1/challenge", post(challenge))
		.route("/v1/register_board", post(register_board))
		.route("/v1/board_status", post(board_status_call))
		.route("/v1/batch_status", post(batch_status))
		.route("/v1/cosign_transfer", post(cosign_transfer))
		.route("/v1/lightning_send", post(lightning_send))
		.route("/v1/lightning_send_status", post(lightning_send_status))
		.route("/v1/lightning_send_release_terms", post(lightning_send_release_terms))
		.route("/v1/lightning_send_release", post(lightning_send_release))
		.route("/v1/lightning_receive", post(lightning_receive))
		.route("/v1/lightning_receive_status", post(lightning_receive_status))
		.route("/v1/lightning_receive_claim", post(lightning_receive_claim))
		.route("/v1/lightning_preimage", post(lightning_preimage))
		.route("/v1/lock_status", post(lock_status))
		.route("/v1/lock_preimage", post(lock_preimage))
		.route("/v1/submit_participation", post(submit_participation))
		.route("/v1/participation_status", post(participation_status_call))
		.route("/v1/participation_statuses", post(participation_statuses))
		.route("/v1/holding_back", post(holding_back))
		.route("/v1/withdraw_participation", post(withdraw_participation))
		.route("/v1/decline_participation", post(decline_participation))
		.route("/v1/transfer_status", post(transfer_status))
		.route("/v1/take_order", post(take_order))
		.route("/v1/issuer_supply", post(issuer_supply))
		.route("/v1/distribute", post(claims::distribute))
		.route("/v1/distribution_status", post(claims::distribution_status))
		.route("/v1/claims", post(claims::claims))
		.route("/v1/claim_leaf", post(claims::claim_leaf))
		.route("/v1/owed", post(owed::owed))
		.route("/v1/owed_claim", post(owed::owed_claim))
		.route("/v1/plan_quote", post(plans::plan_quote))
		.route("/v1/submit_plan", post(plans::submit_plan))
		.route("/v1/plan_status", post(plans::plan_status))
		.route("/v1/plans", post(plans::plans))
		.route("/v1/cancel_plan", post(plans::cancel_plan))
		.route("/v1/plan_leaf", post(plans::plan_leaf))
		.route("/v1/order_publish", post(orders::order_publish))
		.route("/v1/order_fill", post(orders::order_fill))
		.route("/v1/order_fill_delegation_terms", post(orders::order_fill_delegation_terms))
		.route("/v1/order_fill_delegation", post(orders::order_fill_delegation))
		.route("/v1/order_state", post(orders::order_state))
		.route("/v1/tree", post(tree))
		.route("/v1/trees", post(trees))
		.route("/v1/rounds", post(rounds))
		.route("/v1/forfeit_leaves", post(forfeit_leaves))
		.route("/v1/release_leaves", post(release_leaves))
		.route("/v1/mailbox_read", post(mailbox_read))
		.route("/v1/mailbox_reads", post(mailbox_reads))
		.route("/v1/leaf_data", post(leaf_data))
		.route("/v1/bind_mailbox", post(bind_mailbox))
		.route("/v1/witness", post(witness))
		.route("/v1/channel_update", post(channel_update))
		.route("/v1/channel_state", post(channel_state))
		.layer(axum::middleware::from_fn_with_state(app.clone(), serving))
		.layer(DefaultBodyLimit::max(limit))
		.with_state(app)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_new_epoch_restarts_both_settled_and_unfinished_reads() {
		let old = [1; 8];
		let new = [2; 8];
		let settled = format!("{}:9000000000000.{}", hex(&old), i64::MAX);
		let unfinished = format!("{}:W9000000000001:42", hex(&old));
		assert_eq!(settled_cursor(&settled, &old).unwrap(), Since::Past(9000000000000, i64::MAX));
		assert_eq!(settled_cursor(&unfinished, &old).unwrap(), Since::Whole { start: Some(9000000000001), after: 42 });
		for cursor in [settled, unfinished] {
			assert_eq!(settled_cursor(&cursor, &new).unwrap(), Since::Whole { start: None, after: 0 });
		}
	}

	#[test]
	fn cursor_lag_is_optional_and_reports_zero_seconds() {
		let old = serde_json::json!({"page": 100, "held": 400, "leaf_ids": 100, "epoch": "0123456789abcdef"});
		let mut info: api::LeafDataInfo = serde_json::from_value(old.clone()).unwrap();
		assert_eq!(serde_json::to_value(&info).unwrap(), old);
		for seconds in [0, 180] {
			info.cursor_lag_seconds = Some(seconds);
			let value = serde_json::to_value(&info).unwrap();
			assert_eq!(value["cursor_lag_seconds"], seconds);
			assert_eq!(serde_json::from_value::<api::LeafDataInfo>(value).unwrap(), info);
		}
	}

	#[test]
	fn leaf_data_serializes_pending_even_when_zero() {
		let empty = serde_json::json!({"leaves": []});
		let mut page: api::LeafData = serde_json::from_value(empty.clone()).unwrap();
		assert_eq!(serde_json::to_value(&page).unwrap(), empty);
		for count in [0, 3] {
			page.pending = Some(count);
			assert_eq!(serde_json::to_value(&page).unwrap(), serde_json::json!({"leaves": [], "pending": count}));
		}
	}

	/// A mailbox's messages go out as the store read them, the database
	/// asked nothing more (`wire_messages` takes no store): a coin with the
	/// head of the signer's record its transfer was recorded as, signed, and
	/// the keepers' acknowledgements read with it, as `head_with_acks`
	/// builds a head; a coin no transfer made without one; a notice as its
	/// JSON, with an empty record. A stored notice that does not read is the
	/// server's fault, never the wallet's.
	#[test]
	fn mailbox_messages_go_out_as_read() {
		use crate::store::MailboxMessage;
		let ack = |k: &str| crate::keeper::WireAck { key: k.repeat(32), nonce: "bb".repeat(32), signature: "cc".repeat(64) };
		let coin = MailboxMessage {
			cursor: 7, kind: "coin".into(), leaf_id: Some([1; 32]), payload: vec![0xde, 0xad],
			signer_head: Some((12, [2; 32], [3; 64])), acks: vec![ack("a1"), ack("a2")],
		};
		let boarded = MailboxMessage { cursor: 8, signer_head: None, acks: vec![], ..coin.clone() };
		let notice = serde_json::json!({"leaf_id": "44".repeat(32), "transfer_id": "55".repeat(32)});
		let pending = MailboxMessage {
			cursor: 9, kind: "pending".into(), leaf_id: None, payload: notice.to_string().into_bytes(), signer_head: None, acks: vec![],
		};
		let out = wire_messages(vec![coin, boarded, pending.clone()]).unwrap();
		assert_eq!(out.len(), 3);
		assert_eq!(out[0], api::MailboxMessage {
			cursor: "7".into(), kind: "coin".into(), leaf_id: "01".repeat(32), record: "dead".into(),
			signer_record: Some(api::RecordHead {
				entry: 12, hash: "02".repeat(32), signature: Some("03".repeat(64)), acks: vec![ack("a1"), ack("a2")],
			}),
			notice: None,
		});
		assert_eq!(out[1], api::MailboxMessage { cursor: "8".into(), signer_record: None, ..out[0].clone() });
		assert_eq!(out[2], api::MailboxMessage {
			cursor: "9".into(), kind: "pending".into(), leaf_id: "44".repeat(32), record: String::new(), signer_record: None,
			notice: Some(serde_json::from_value(notice).unwrap()),
		});
		assert!(wire_messages(vec![]).unwrap().is_empty());

		let bad = MailboxMessage { payload: b"not json".to_vec(), ..pending };
		let e = wire_messages(vec![bad]).expect_err("refused");
		assert_eq!((e.status, e.code.as_str()), (StatusCode::INTERNAL_SERVER_ERROR, "internal"));
	}

	/// A transfer output naming `enclave`, the reserved key of the retired
	/// `enclave-1`, is refused as malformed with the retirement's sentence;
	/// the same output without it reads.
	#[test]
	fn an_output_naming_an_enclave_is_refused() {
		let out: api::TransferOutput = serde_json::from_value(serde_json::json!({
			"asset": "25b251070e29ca19043cf33ccd7324e2ddab03ecc4ae0b5e77c4fc0e5cf6c95a", "value": "1000",
			"owner": "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			"owner_nonce": "11".repeat(32), "creator_nonce": "22".repeat(32), "exit_delay_units": 254,
		})).unwrap();
		assert!(transfer_request(&[], std::slice::from_ref(&out)).is_ok(), "the output reads without the key");
		for enclave in [serde_json::json!({"holder": "00"}), serde_json::Value::Bool(false)] {
			let named = api::TransferOutput { enclave: Some(enclave), ..out.clone() };
			let e = transfer_request(&[], &[named]).err().expect("refused");
			assert_eq!((e.status, e.code.as_str()), (StatusCode::BAD_REQUEST, "malformed"));
			assert!(e.message.contains(arca_covenant::ENCLAVE_RETIRED), "{}", e.message);
		}
	}

	/// `states_after` is a state number up to the highest a channel state
	/// can carry: one past it, or past what a u64 holds, or not a decimal
	/// number, is the request's fault (400, `malformed`), never the server's.
	#[test]
	fn states_after_past_the_highest_state_number_is_malformed() {
		let max = arca_covenant::channel::MAX_NUMBER;
		assert_eq!(states_after("0").unwrap(), 0);
		assert_eq!(states_after("2").unwrap(), 2);
		assert_eq!(states_after(&max.to_string()).unwrap(), max);
		for bad in [(max + 1).to_string(), u64::MAX.to_string(), "18446744073709551616".into(), "-1".into(), "01".into(), "1.5".into(),
			"".into(), "x".into()]
		{
			let r = states_after(&bad).unwrap_err();
			assert_eq!((r.status, r.code.as_str()), (StatusCode::BAD_REQUEST, "malformed"), "{:?}: {}", bad, r.message);
			assert!(r.message.starts_with("states_after"), "{:?}: {}", bad, r.message);
		}
		assert!(states_after(&(max + 1).to_string()).unwrap_err().message.contains("out of range"));
	}

	/// `channel_state` answers a page of the channel's signed states,
	/// lowest number first, each with both signatures, and names the number
	/// to ask after while more follow. An answer without them, as a server
	/// that keeps no such list gives, still reads, and so does a request
	/// without `states_after`.
	#[test]
	fn a_channel_view_carries_its_signed_states_page_by_page() {
		use arca_covenant::channel::{ChannelPolicy, ChannelTerms, State};
		use arca_covenant::sign::{sign_digest, verify_digest};
		let secp = elements::secp256k1_zkp::Secp256k1::new();
		let kp = |b: u8| elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap();
		let (owner, operator) = (kp(1), kp(2));
		let policy = ChannelPolicy {
			owner: owner.x_only_public_key().0, operator: operator.x_only_public_key().0, salt: [3; 32],
			chain: arca_covenant::Chain::new(elements::hashes::Hash::all_zeros()), exit_delay: RelativeTime::from_units(1).unwrap(),
			terms: ChannelTerms { value: 100_000, capacity: 40_000, window: RelativeTime::from_units(2).unwrap() },
		};
		let signed = |s: &State| {
			let d = policy.state_message(s).unwrap().digest;
			(*s, sign_digest(&owner, &d, &[4; 32]), sign_digest(&operator, &d, &[5; 32]))
		};
		let s1 = policy.opening().pay(10_000, 0).unwrap();
		let s2 = s1.pay(5_000, 0).unwrap();
		let page = vec![signed(&s1), signed(&s2)];
		let id = LeafId([6; 32]);
		let v = crate::channels::View { policy, asset: AssetId::from_slice(&[7; 32]).unwrap(), state: s2, sigs: Some((page[1].1, page[1].2)),
			note: None, pending: false };
		let more = channel_view(&id, &v, &page, true);
		assert_eq!(more.states.len(), 2);
		assert_eq!(more.states_next.as_deref(), Some("2"), "the number to ask after");
		for (w, (s, ..)) in more.states.iter().zip(&page) {
			let st = state_of(&w.state).unwrap();
			assert_eq!(st, *s, "lowest number first");
			let d = policy.state_message(&st).unwrap().digest;
			let sig = |h: &str| Signature::from_slice(&unhex(h).unwrap()).unwrap();
			assert!(verify_digest(&sig(&w.owner_sig), &d, &policy.owner) && verify_digest(&sig(&w.operator_sig), &d, &policy.operator));
		}
		assert_eq!((more.state.number.as_str(), more.owner_sig.is_some()), ("2", true), "the latest stays where it was");
		let last = channel_view(&id, &v, &page[1..], false);
		assert_eq!((last.states.len(), last.states_next), (1, None), "the last page names no next");
		let text = serde_json::to_value(&more).unwrap();
		assert_eq!(serde_json::from_value::<api::ChannelView>(text.clone()).unwrap(), more);
		let mut old = text;
		let o = old.as_object_mut().unwrap();
		o.remove("states");
		o.remove("states_next");
		let read: api::ChannelView = serde_json::from_value(old).unwrap();
		assert!(read.states.is_empty() && read.states_next.is_none(), "an answer without the list reads");
		let none = channel_view(&id, &v, &[], false);
		let text = serde_json::to_value(&none).unwrap();
		assert!(text.get("states").is_none() && text.get("states_next").is_none(), "no list, no field: {}", text);
		let auth = serde_json::json!({"key": "00", "challenge": "00", "signature": "00"});
		let req: api::ChannelStateRequest = serde_json::from_value(serde_json::json!({"auth": auth, "leaf_id": id.to_string()})).unwrap();
		assert_eq!(req.states_after, None);
		let req: api::ChannelStateRequest = serde_json::from_value(serde_json::json!({"auth": auth, "leaf_id": id.to_string(),
			"states_after": "2"})).unwrap();
		assert_eq!(req.states_after.as_deref(), Some("2"));
	}

	fn ip(s: &str) -> IpAddr {
		s.parse().unwrap()
	}

	fn forwarded(v: &str) -> HeaderMap {
		let mut h = HeaderMap::new();
		h.insert("x-forwarded-for", v.parse().unwrap());
		h
	}

	/// The source is the proxy's forwarded address only when the request
	/// comes from the proxy, and then the nearest one not a proxy.
	#[test]
	fn the_source_is_forwarded_only_by_a_trusted_proxy() {
		let trusted = [ip("127.0.0.1"), ip("::1")];
		assert_eq!(source_of(ip("203.0.113.7"), &forwarded("198.51.100.9"), &trusted), ip("203.0.113.7"),
			"a request from elsewhere names its own source, whatever it carries");
		assert_eq!(source_of(ip("127.0.0.1"), &HeaderMap::new(), &trusted), ip("127.0.0.1"));
		assert_eq!(source_of(ip("127.0.0.1"), &forwarded("198.51.100.9"), &trusted), ip("198.51.100.9"));
		assert_eq!(source_of(ip("127.0.0.1"), &forwarded("10.9.9.9, 198.51.100.9"), &trusted), ip("198.51.100.9"),
			"what a client wrote before the proxy's own entry is not taken");
		assert_eq!(source_of(ip("127.0.0.1"), &forwarded("198.51.100.9, ::1"), &trusted), ip("198.51.100.9"),
			"a chain of trusted proxies is walked back");
		assert_eq!(source_of(ip("127.0.0.1"), &forwarded("not an address"), &trusted), ip("127.0.0.1"));
		// An entry that does not read costs the others nothing; a port is read
		// past; the nearest entry not a proxy unreadable names no source.
		assert_eq!(source_of(ip("127.0.0.1"), &forwarded("unknown, 203.0.113.5"), &trusted), ip("203.0.113.5"));
		assert_eq!(source_of(ip("127.0.0.1"), &forwarded("203.0.113.5:4711"), &trusted), ip("203.0.113.5"));
		assert_eq!(source_of(ip("127.0.0.1"), &forwarded("[2001:db8::7]:4711"), &trusted), ip("2001:db8::7"));
		assert_eq!(source_of(ip("127.0.0.1"), &forwarded("198.51.100.9, unknown"), &trusted), ip("127.0.0.1"),
			"what a client wrote before an entry that does not read is not taken");
	}

	/// One source's bucket is its own: a caller that used up its own leaves
	/// another its share, while the overall bound still holds.
	#[test]
	fn one_source_cannot_use_up_another_s() {
		let l = Limiter::new(0, 5, 0, 2);
		let (a, b) = (ip("203.0.113.7"), ip("198.51.100.9"));
		assert!(l.take(a).is_ok() && l.take(a).is_ok());
		assert!(l.take(a).is_err(), "a's own burst is used up");
		assert!(l.take(b).is_ok() && l.take(b).is_ok(), "b's is whole");
		assert!(l.take(ip("192.0.2.1")).is_ok());
		assert!(l.take(ip("192.0.2.2")).is_err(), "the overall burst of 5 is used up");
		// The addresses of one IPv6 /48 are one source, its /64s included.
		let l = Limiter::new(0, 10, 0, 1);
		assert!(l.take(ip("2001:db8:1:2::1")).is_ok());
		assert!(l.take(ip("2001:db8:1:2::ffff")).is_err());
		assert!(l.take(ip("2001:db8:1:3::1")).is_err(), "another /64 of the same /48");
		assert!(l.take(ip("2001:db8:2::1")).is_ok(), "another /48");
	}

	/// A `mailbox_reads` costs a token of the reads' budget for each 25 keys,
	/// eight for the most it reads. A source whose burst is smaller than
	/// that is charged its whole burst: served when its bucket is full, and
	/// told a wait it can meet, never refused for good.
	#[test]
	fn a_batch_of_mailbox_reads_costs_its_keys_within_a_burst() {
		let tokens = |keys: usize| keys.div_ceil(MAILBOX_READS_PER_TOKEN) as f64;
		assert_eq!((tokens(1), tokens(25), tokens(26), tokens(MAX_MAILBOX_READS)), (1.0, 1.0, 2.0, 8.0));
		let a = ip("203.0.113.7");
		let l = Limiter::new(0, 1_000, 0, 10);
		assert!(l.take_n(a, tokens(MAX_MAILBOX_READS)).is_ok());
		assert!(l.take_n(a, tokens(MAX_MAILBOX_READS)).is_err(), "two tokens left of ten");
		assert!(l.take_n(a, tokens(50)).is_ok(), "the two left serve fifty keys");

		let l = Limiter::new(0, 1_000, 1, 5);
		assert!(l.take_n(a, tokens(MAX_MAILBOX_READS)).is_ok(), "a full bucket of five serves the batch of eight");
		let wait = l.take_n(a, tokens(MAX_MAILBOX_READS)).expect_err("and is empty after");
		assert!(wait > Duration::from_secs(4) && wait <= Duration::from_secs(5), "a wait for five tokens at one a second: {:?}", wait);
		assert!(l.take_n(ip("198.51.100.9"), tokens(MAX_MAILBOX_READS)).is_ok(), "another source's bucket is its own");

		let l = Limiter::new(0, 3, 0, 200);
		assert!(l.take_n(a, tokens(MAX_MAILBOX_READS)).is_ok(), "the overall burst of three too: charged whole");
		assert!(l.take(a).is_err());
	}

	/// `chain`'s reads: one read however many callers find nothing read yet,
	/// none while the value is fresh, and a read whose caller gives up runs
	/// to its end.
	#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
	async fn served_reads_once_for_every_caller_and_finishes_a_read_given_up() {
		use std::sync::atomic::{AtomicUsize, Ordering};
		let cell: Arc<Fresh<u32>> = Arc::new(Fresh::new());
		let reads = Arc::new(AtomicUsize::new(0));
		let finished = Arc::new(AtomicUsize::new(0));
		let read = |reads: Arc<AtomicUsize>, finished: Arc<AtomicUsize>| move || async move {
			reads.fetch_add(1, Ordering::SeqCst);
			tokio::time::sleep(Duration::from_millis(300)).await;
			finished.fetch_add(1, Ordering::SeqCst);
			7u32
		};
		// The first caller gives up halfway; sixteen more come meanwhile.
		let first = {
			let (c, r) = (cell.clone(), read(reads.clone(), finished.clone()));
			tokio::spawn(async move { served(&c, Duration::from_secs(30), r).await })
		};
		tokio::time::sleep(Duration::from_millis(50)).await;
		first.abort();
		let mut set = tokio::task::JoinSet::new();
		for _ in 0..16 {
			let (c, r) = (cell.clone(), read(reads.clone(), finished.clone()));
			set.spawn(async move { served(&c, Duration::from_secs(30), r).await });
		}
		while let Some(v) = set.join_next().await {
			assert_eq!(v.unwrap(), 7);
		}
		assert_eq!(reads.load(Ordering::SeqCst), 1, "one read for seventeen callers");
		assert_eq!(finished.load(Ordering::SeqCst), 1, "the read its caller gave up ran to its end");
		// Warm: answered from memory, nothing read.
		for _ in 0..100 {
			assert_eq!(served(&cell, Duration::from_secs(30), read(reads.clone(), finished.clone())).await, 7);
		}
		assert_eq!(reads.load(Ordering::SeqCst), 1, "no read while the value is fresh");
	}

	/// `chain`'s figures: a read that fails leaves the last good one
	/// standing, with its age and the failure named; with nothing ever read
	/// the call is refused, `busy` for a busy pool alone.
	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn a_failed_read_keeps_the_last_good_figures() {
		let ok = |v: u32| move || async move { Ok::<u32, ReadFailed>(v) };
		let fails = |why: ReadFailed| move || async move { Err::<u32, ReadFailed>(why) };
		// Read on every call (as the tests' servers do).
		let cell: Arc<Fresh<Kept<u32>>> = Arc::new(Fresh::new());
		let k = kept(&cell, Duration::ZERO, ok(7)).await;
		assert_eq!((k.figures("it").unwrap().0, k.failed), (&7, None));
		let k = kept(&cell, Duration::ZERO, fails(ReadFailed::Other)).await;
		assert_eq!((k.figures("it").unwrap().0, k.failed), (&7, Some(ReadFailed::Other)), "the last good value, and the failure");
		let k = kept(&cell, Duration::ZERO, ok(8)).await;
		assert_eq!((k.figures("it").unwrap().0, k.failed), (&8, None), "a good read takes its place again");

		// Read in the background once older than its age.
		let cell: Arc<Fresh<Kept<u32>>> = Arc::new(Fresh::new());
		let age = Duration::from_millis(100);
		assert_eq!(kept(&cell, age, ok(7)).await.figures("it").unwrap().0, &7);
		tokio::time::sleep(Duration::from_millis(1100)).await;
		// Stale: handed out as it is, the read that fails runs behind it.
		let k = kept(&cell, age, fails(ReadFailed::Busy)).await;
		assert_eq!(k.figures("it").unwrap().0, &7);
		tokio::time::sleep(Duration::from_millis(50)).await;
		let k = cell.peek().expect("kept");
		let (v, old) = k.figures("it").unwrap();
		assert_eq!((v, k.failed), (&7, Some(ReadFailed::Busy)), "still the last good value after the failed read");
		assert!(old >= 1, "and its age says how old it is: {} s", old);

		// Nothing ever read: an explicit refusal, never a default.
		for (why, status, code) in [(ReadFailed::Busy, 503, "busy"), (ReadFailed::Other, 500, "internal")] {
			let cell: Arc<Fresh<Kept<u32>>> = Arc::new(Fresh::new());
			let k = kept(&cell, Duration::from_secs(30), fails(why)).await;
			let refusal = k.figures("what the wallet holds").expect_err("no figures to show");
			assert_eq!((refusal.status.as_u16(), refusal.code.as_str()), (status, code));
			assert!(refusal.message.contains("what the wallet holds"), "{}", refusal.message);
		}
	}

	/// `busy` is for a busy pool alone: any other failure of the database
	/// is `internal`, which the wallet library does not send again.
	#[test]
	fn only_a_busy_pool_is_answered_busy() {
		use crate::store::StoreError;
		let busy = StoreError::Busy(Duration::from_secs(10));
		let other = StoreError::Corrupt("x".into());
		assert_eq!(Refusal::from(StoreError::Busy(Duration::from_secs(10))).status.as_u16(), 503);
		assert_eq!(Refusal::from(StoreError::Corrupt("x".into())).code, "internal");
		assert_eq!((ReadFailed::from(&busy), ReadFailed::from(&other)), (ReadFailed::Busy, ReadFailed::Other));
		let r = Refusal::from(RoundError::Store(busy));
		assert_eq!((r.status.as_u16(), r.code.as_str()), (503, "busy"));
		let r = Refusal::from(RoundError::Store(other));
		assert_eq!((r.status.as_u16(), r.code.as_str()), (500, "internal"));
		let r = Refusal::from(RoundError::Chain("the node".into()));
		assert_eq!((r.status.as_u16(), r.code.as_str()), (500, "internal"));
	}

	/// A cached `/v1/info` floors snapshot with `floor_per_kvb: None` is
	/// rate-limited by the short incomplete TTL (repeated calls within it do
	/// not re-read the node), picks up a newly appearing rate once that short
	/// TTL elapses without waiting the full `FLOORS_FOR`, preserves a cached
	/// partial snapshot if a background read returns `None`, stays cached for
	/// `FLOORS_FOR` once complete, and keeps stalling reads (including
	/// `Turn::Pending`) within the bounded wait.
	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn floors_rechecks_when_cached_snapshot_has_null_floor() {
		use std::sync::atomic::{AtomicUsize, Ordering};
		let cell: Arc<Fresh<Option<Vec<api::FloorInfo>>>> = Arc::new(Fresh::new());
		let reads = Arc::new(AtomicUsize::new(0));
		let asset = "07".repeat(32);
		let asset_b = "08".repeat(32);
		let incomplete_ttl = Duration::from_millis(80);
		let failed_ttl = Duration::from_millis(120);

		// First call: partial snapshot (asset has rate, asset_b has None).
		let r1 = {
			let (reads, asset, asset_b) = (reads.clone(), asset.clone(), asset_b.clone());
			served_floors(&cell, FLOORS_FOR, incomplete_ttl, failed_ttl, FLOORS_RECHECK_WAIT, move || async move {
				reads.fetch_add(1, Ordering::SeqCst);
				Some(vec![
					api::FloorInfo { asset, floor_per_kvb: Some("50".into()) },
					api::FloorInfo { asset: asset_b, floor_per_kvb: None },
				])
			}).await
		};
		assert_eq!(r1.as_ref().unwrap()[1].floor_per_kvb, None);
		assert_eq!(reads.load(Ordering::SeqCst), 1);

		// Repeated calls within incomplete_ttl do NOT hammer the node.
		for _ in 0..5 {
			let (reads, asset, asset_b) = (reads.clone(), asset.clone(), asset_b.clone());
			let r = served_floors(&cell, FLOORS_FOR, incomplete_ttl, failed_ttl, FLOORS_RECHECK_WAIT, move || async move {
				reads.fetch_add(1, Ordering::SeqCst);
				Some(vec![
					api::FloorInfo { asset, floor_per_kvb: Some("50".into()) },
					api::FloorInfo { asset: asset_b, floor_per_kvb: Some("96".into()) },
				])
			}).await;
			assert_eq!(r.as_ref().unwrap()[1].floor_per_kvb, None);
		}
		assert_eq!(reads.load(Ordering::SeqCst), 1, "repeated calls within incomplete TTL must not re-read node");

		// After incomplete_ttl elapses, if the node fails (returns None), the
		// existing partial snapshot is preserved rather than overwritten with None.
		tokio::time::sleep(incomplete_ttl + Duration::from_millis(20)).await;
		let r_fail = {
			let reads = reads.clone();
			served_floors(&cell, FLOORS_FOR, incomplete_ttl, failed_ttl, FLOORS_RECHECK_WAIT, move || async move {
				reads.fetch_add(1, Ordering::SeqCst);
				None
			}).await
		};
		assert_eq!(r_fail.as_ref().unwrap()[0].floor_per_kvb.as_deref(), Some("50"), "partial snapshot preserved on None");
		assert_eq!(r_fail.as_ref().unwrap()[1].floor_per_kvb, None);
		assert_eq!(reads.load(Ordering::SeqCst), 2);

		// After incomplete_ttl elapses again (still well before FLOORS_FOR 5s),
		// the newly appearing rate is picked up on this very call.
		tokio::time::sleep(incomplete_ttl + Duration::from_millis(20)).await;
		let r2 = {
			let (reads, asset, asset_b) = (reads.clone(), asset.clone(), asset_b.clone());
			served_floors(&cell, FLOORS_FOR, incomplete_ttl, failed_ttl, FLOORS_RECHECK_WAIT, move || async move {
				reads.fetch_add(1, Ordering::SeqCst);
				Some(vec![
					api::FloorInfo { asset, floor_per_kvb: Some("50".into()) },
					api::FloorInfo { asset: asset_b, floor_per_kvb: Some("96".into()) },
				])
			}).await
		};
		assert_eq!(r2.as_ref().unwrap()[1].floor_per_kvb.as_deref(), Some("96"));
		assert_eq!(reads.load(Ordering::SeqCst), 3);

		// Now that every asset has a rate, calls stay cached for FLOORS_FOR
		// even after incomplete_ttl elapses.
		tokio::time::sleep(incomplete_ttl + Duration::from_millis(20)).await;
		let r3 = {
			let (reads, asset, asset_b) = (reads.clone(), asset.clone(), asset_b.clone());
			served_floors(&cell, FLOORS_FOR, incomplete_ttl, failed_ttl, FLOORS_RECHECK_WAIT, move || async move {
				reads.fetch_add(1, Ordering::SeqCst);
				Some(vec![
					api::FloorInfo { asset, floor_per_kvb: Some("999".into()) },
					api::FloorInfo { asset: asset_b, floor_per_kvb: Some("999".into()) },
				])
			}).await
		};
		assert_eq!(r3.as_ref().unwrap()[1].floor_per_kvb.as_deref(), Some("96"));
		assert_eq!(reads.load(Ordering::SeqCst), 3, "complete floors stay cached within FLOORS_FOR");

		// Failed snapshot (`None`) is rate-limited by failed_ttl.
		let failed_cell: Arc<Fresh<Option<Vec<api::FloorInfo>>>> = Arc::new(Fresh::new());
		let failed_reads = Arc::new(AtomicUsize::new(0));
		let rf1 = {
			let failed_reads = failed_reads.clone();
			served_floors(&failed_cell, FLOORS_FOR, incomplete_ttl, failed_ttl, FLOORS_RECHECK_WAIT, move || async move {
				failed_reads.fetch_add(1, Ordering::SeqCst);
				None
			}).await
		};
		assert_eq!(rf1, None);
		for _ in 0..3 {
			let failed_reads = failed_reads.clone();
			let rf = served_floors(&failed_cell, FLOORS_FOR, incomplete_ttl, failed_ttl, FLOORS_RECHECK_WAIT, move || async move {
				failed_reads.fetch_add(1, Ordering::SeqCst);
				None
			}).await;
			assert_eq!(rf, None);
		}
		assert_eq!(failed_reads.load(Ordering::SeqCst), 1, "failed snapshot rate-limited within failed_ttl");

		// A stalling re-read on a cached null floor still returns within the
		// bounded wait so `info` stays responsive while the node stalls.
		let stalled_cell: Arc<Fresh<Option<Vec<api::FloorInfo>>>> = Arc::new(Fresh::new());
		stalled_cell.put(Some(vec![api::FloorInfo { asset: asset.clone(), floor_per_kvb: None }]));
		tokio::time::sleep(incomplete_ttl + Duration::from_millis(20)).await;
		let started = Instant::now();
		let r4 = {
			let asset = asset.clone();
			served_floors(&stalled_cell, FLOORS_FOR, incomplete_ttl, failed_ttl, Duration::from_millis(30), move || async move {
				tokio::time::sleep(Duration::from_millis(300)).await;
				Some(vec![api::FloorInfo { asset, floor_per_kvb: Some("96".into()) }])
			}).await
		};
		assert_eq!(r4.as_ref().unwrap()[0].floor_per_kvb, None);
		assert!(started.elapsed() < Duration::from_millis(120), "bounded wait: {:?}", started.elapsed());
		// While that background read runs, another caller returns at once (`Turn::Reading`).
		let started2 = Instant::now();
		{
			let asset = asset.clone();
			let _ = served_floors(&stalled_cell, FLOORS_FOR, incomplete_ttl, failed_ttl, Duration::from_millis(30), move || async move {
				Some(vec![api::FloorInfo { asset, floor_per_kvb: Some("96".into()) }])
			}).await;
		}
		assert!(started2.elapsed() < Duration::from_millis(20), "concurrent reader returns at once: {:?}", started2.elapsed());

		// A concurrent caller arriving on `Turn::Pending` (empty cell whose
		// first read is stalling) is also bounded by `wait`.
		let pending_cell: Arc<Fresh<Option<Vec<api::FloorInfo>>>> = Arc::new(Fresh::new());
		assert_eq!(pending_cell.turn(FLOORS_FOR), Turn::Empty);
		let started3 = Instant::now();
		let r5 = served_floors(&pending_cell, FLOORS_FOR, incomplete_ttl, failed_ttl, Duration::from_millis(30), move || async move {
			Some(vec![api::FloorInfo { asset, floor_per_kvb: Some("96".into()) }])
		}).await;
		assert_eq!(r5, None);
		assert!(started3.elapsed() < Duration::from_millis(120), "Turn::Pending bounded wait: {:?}", started3.elapsed());
	}

	/// A budget that keeps what a batched read takes of it and gives back,
	/// and refuses every take once `spent`.
	#[derive(Default)]
	struct TestBudget {
		spent: bool,
		taken: std::sync::Mutex<Vec<f64>>,
		given: std::sync::Mutex<Vec<(f64, f64)>>,
	}

	impl Budget for TestBudget {
		fn take(&self, _: f64, most: f64) -> Result<f64, Refusal> {
			if self.spent {
				return Err(Refusal::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "the test's budget is spent"));
			}
			self.taken.lock().unwrap().push(most);
			Ok(most)
		}

		fn give_back(&self, taken: f64, used: f64) {
			self.given.lock().unwrap().push((taken, used));
		}
	}

	/// A budget without a bound, for the routes the wire test serves.
	struct Unbounded;

	impl Budget for Unbounded {
		fn take(&self, _: f64, most: f64) -> Result<f64, Refusal> {
			Ok(most)
		}

		fn give_back(&self, _: f64, _: f64) {}
	}

	const LIMIT: usize = 64 * 1024;

	fn txid_of(i: u8) -> String {
		use elements::hashes::Hash as _;
		elements::Txid::from_byte_array([i; 32]).to_string()
	}

	/// A published tree as `tree` answers it, of `leaves` leaves each
	/// carrying `pad` bytes of terms, for the batch `txid:vout`.
	fn a_tree(txid: &str, vout: u32, leaves: usize, pad: usize) -> api::PublishedTree {
		api::PublishedTree {
			kind: "tree".into(), round_txid: txid.into(), batch_vout: vout, token_vout: 0, connector_vout: 1,
			asset: "aa".repeat(32), genesis_hash: "00".repeat(32), schedule: "01".into(), burn: false, delegated_reclaim: false,
			radix: 4, reserve: api::TreeReserve::FeeRate(api::FeeRateReserve { floor_per_kvb: "1000".into(), multiple: "2".into() }),
			min_leaf: "1000".into(), signer_record: None, round_state: Some("final".into()), nodes: vec![],
			leaves: (0..leaves).map(|i| api::TreeLeaf {
				template: "plain-1".into(), owner: "11".repeat(32), owner_nonce: format!("{:064x}", i), operator_nonce: "22".repeat(32),
				exit_delay_units: 254, value: "5000".into(), unlock_hash: "33".repeat(32), leaf_id: None, script_pubkey: None,
				preimage: None, htlc: None, order: Some(serde_json::json!({"pad": "x".repeat(pad)})), landing: None, channel: None,
				claim: None,
			}).collect(),
		}
	}

	/// The trees a fake operator publishes, read as [`published_tree`] reads
	/// one: a txid that does not read is `malformed`, a batch it does not
	/// know `unknown_batch`, `broken` its own fault (a 5xx); every read kept
	/// in `reads`.
	struct FakeTrees {
		known: BTreeMap<(String, u32), api::PublishedTree>,
		broken: Option<(String, u32)>,
		reads: std::sync::Mutex<Vec<(String, u32)>>,
	}

	impl FakeTrees {
		fn new(known: Vec<api::PublishedTree>) -> FakeTrees {
			FakeTrees { known: known.into_iter().map(|t| ((t.round_txid.clone(), t.batch_vout), t)).collect(), broken: None,
				reads: Default::default() }
		}

		fn read(&self, b: &api::TreeRequest) -> std::future::Ready<Result<api::PublishedTree, Refusal>> {
			self.reads.lock().unwrap().push((b.txid.clone(), b.vout));
			std::future::ready((|| {
				let txid = elements::Txid::from_str(&b.txid).map_err(|e| Refusal::malformed(format!("txid: {}", e)))?;
				if self.broken.as_ref() == Some(&(b.txid.clone(), b.vout)) {
					return Err(Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "the batch's own tree does not build"));
				}
				self.known.get(&(b.txid.clone(), b.vout)).cloned()
					.ok_or_else(|| Refusal::new(StatusCode::NOT_FOUND, "unknown_batch", format!("no batch is paid by {}:{}", txid, b.vout)))
			})())
		}
	}

	/// The participations a fake operator holds, read as
	/// [`participation_status_of`] reads one.
	struct FakeStatuses {
		known: BTreeMap<String, api::ParticipationStatus>,
		reads: std::sync::Mutex<Vec<String>>,
	}

	impl FakeStatuses {
		fn new(ids: &[String]) -> FakeStatuses {
			FakeStatuses {
				known: ids.iter().enumerate().map(|(i, id)| (id.clone(), api::ParticipationStatus {
					participation_id: id.clone(), state: if i % 2 == 0 { "released" } else { "pending" }.into(), attempt: i as u32,
					unlock_hash: "44".repeat(32), refund_delay_units: 10, round: None, inputs: vec![], outputs: vec![], fees: vec![],
					waiting: None, void_reason: None, fill: None,
				})).collect(),
				reads: Default::default(),
			}
		}

		fn read(&self, id: &String) -> std::future::Ready<Result<api::ParticipationStatus, Refusal>> {
			self.reads.lock().unwrap().push(id.clone());
			std::future::ready((|| {
				let raw = unhex32(id).map_err(Refusal::malformed)?;
				self.known.get(id).cloned().ok_or_else(|| Refusal::new(StatusCode::NOT_FOUND, "unknown_participation",
					format!("no participation {} is known", hex(&raw))))
			})())
		}
	}

	/// What a route answers for `r`, as the wallet reads it: its status and
	/// its JSON body.
	async fn rendered<T: IntoResponse>(r: T) -> (StatusCode, serde_json::Value) {
		let resp = r.into_response();
		let status = resp.status();
		let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
		(status, serde_json::from_slice(&body).unwrap())
	}

	fn body_of(v: serde_json::Value) -> Result<Bytes, BytesRejection> {
		Ok(Bytes::from(v.to_string()))
	}

	/// `trees` answers each batch, in the order asked, with exactly what
	/// `tree` answers for it alone (the body of that call, its refusal
	/// included), so a batch it does not know, or a txid that does not
	/// read, fails its own entry alone; each batch named twice is read once,
	/// its answer in each place; and it takes a token for each batch read.
	#[tokio::test]
	async fn trees_answers_each_batch_as_tree_alone_in_the_order_asked() {
		let (a, b) = (txid_of(1), txid_of(2));
		let fake = FakeTrees::new(vec![a_tree(&a, 0, 3, 0), a_tree(&a, 2, 1, 0), a_tree(&b, 0, 2, 0)]);
		let asked = vec![
			(b.clone(), 0), (a.clone(), 9), (a.clone(), 0), ("not a txid".to_string(), 0), (b.clone(), 0), (a.clone(), 2), (a.clone(), 9),
		];
		let budget = TestBudget::default();
		let body = serde_json::json!({"batches": asked.iter().map(|(t, v)| serde_json::json!({"txid": t, "vout": v})).collect::<Vec<_>>()});
		let answer = trees_with(body_of(body), LIMIT, &budget, |r| fake.read(r)).await;
		let (status, v) = rendered(answer).await;
		assert_eq!(status, StatusCode::OK, "{}", v);
		let entries = v["trees"].as_array().unwrap();
		assert_eq!(entries.len(), asked.len(), "one entry for each batch asked: {}", v);
		for ((t, vout), entry) in asked.iter().zip(entries) {
			let alone = rendered(fake.read(&api::TreeRequest { txid: t.clone(), vout: *vout }).await.map(Json)).await;
			assert_eq!(*entry, alone.1, "{}:{} as `tree` answers it alone ({})", t, vout, alone.0);
		}
		assert_eq!(entries[1]["error"]["code"], "unknown_batch");
		assert_eq!(entries[3]["error"]["code"], "malformed");
		assert_eq!(entries[2]["round_txid"], a.as_str());
		assert_eq!(entries[2]["leaves"].as_array().unwrap().len(), 3);
		assert_eq!(entries[0], entries[4], "a batch named twice: its answer in each place");
		// The reads the batch made (before the single reads above): each
		// distinct batch once, in the order first named.
		let reads = fake.reads.lock().unwrap()[..5].to_vec();
		assert_eq!(reads, vec![(b.clone(), 0), (a.clone(), 9), (a.clone(), 0), ("not a txid".to_string(), 0), (a.clone(), 2)]);
		assert_eq!(*budget.taken.lock().unwrap(), vec![5.0], "a token for each batch read");
		assert_eq!(*budget.given.lock().unwrap(), vec![(5.0, 5.0)], "nothing to give back");
		// The answer reads as the interface describes it.
		let typed: api::Trees = serde_json::from_value(v.clone()).unwrap();
		assert!(matches!(&typed.trees[1], api::Each::Refused(e) if e.error.code == "unknown_batch"));
		assert!(matches!(&typed.trees[5], api::Each::Answered(t) if t.batch_vout == 2));
	}

	/// `participation_statuses` answers each id, in the order asked, with
	/// exactly what `participation_status` answers for it alone; an id it
	/// does not know, or one that does not read, fails its own entry alone;
	/// an id named twice is read once; and it takes a token for each sixteen
	/// ids.
	#[tokio::test]
	async fn participation_statuses_answers_each_as_participation_status_alone_in_the_order_asked() {
		let ids: Vec<String> = (0..20u8).map(|i| hex(&[i + 1; 32])).collect();
		let fake = FakeStatuses::new(&ids);
		let unknown = hex(&[0xee; 32]);
		let mut asked: Vec<String> = ids.iter().rev().cloned().collect();
		asked.insert(3, unknown.clone());
		asked.insert(7, "zz".into());
		asked.push(ids[0].clone());
		asked.push(unknown.clone());
		let budget = TestBudget::default();
		let answer = statuses_with(body_of(serde_json::json!({"ids": asked})), LIMIT, &budget, |id| fake.read(id)).await;
		let (status, v) = rendered(answer).await;
		assert_eq!(status, StatusCode::OK, "{}", v);
		let entries = v["statuses"].as_array().unwrap();
		assert_eq!(entries.len(), asked.len());
		let read = fake.reads.lock().unwrap().len();
		assert_eq!(read, 22, "each distinct id read once: 20 known, one unknown, one that does not read");
		for (id, entry) in asked.iter().zip(entries) {
			let alone = rendered(fake.read(id).await.map(Json)).await;
			assert_eq!(*entry, alone.1, "{} as `participation_status` answers it alone ({})", id, alone.0);
			if let Some(known) = fake.known.get(id) {
				assert_eq!(entry["participation_id"], known.participation_id.as_str(), "in the order asked");
			}
		}
		assert_eq!(entries[3]["error"]["code"], "unknown_participation");
		assert_eq!(entries[7]["error"]["code"], "malformed");
		assert_eq!(entries[asked.len() - 1], entries[3]);
		assert_eq!(*budget.taken.lock().unwrap(), vec![2.0], "22 ids, a token for each sixteen");
		let typed: api::ParticipationStatuses = serde_json::from_value(v).unwrap();
		assert!(matches!(&typed.statuses[0], api::Each::Answered(s) if s.participation_id == ids[19]));
	}

	/// None asked is answered with none, nothing read and no budget taken;
	/// 64 are answered; 65 are refused as a whole (400, `malformed`), before
	/// any is read or any budget taken; a request that does not read is
	/// refused as every call's is.
	#[tokio::test]
	async fn a_batched_read_of_none_answers_none_and_of_more_than_64_is_refused_whole() {
		let txids: Vec<String> = (0..65u8).map(txid_of).collect();
		let fake = FakeTrees::new(txids.iter().map(|t| a_tree(t, 0, 1, 0)).collect());
		let statuses = FakeStatuses::new(&txids);
		let batches = |n: usize| serde_json::json!({"batches": txids[..n].iter().map(|t| serde_json::json!({"txid": t, "vout": 0}))
			.collect::<Vec<_>>()});
		let budget = TestBudget::default();

		let (status, v) = rendered(trees_with(body_of(batches(0)), LIMIT, &budget, |r| fake.read(r)).await).await;
		assert_eq!((status, v), (StatusCode::OK, serde_json::json!({"trees": []})));
		let (status, v) = rendered(statuses_with(body_of(serde_json::json!({"ids": []})), LIMIT, &budget, |id| statuses.read(id)).await).await;
		assert_eq!((status, v), (StatusCode::OK, serde_json::json!({"statuses": []})));
		assert!(budget.taken.lock().unwrap().is_empty() && fake.reads.lock().unwrap().is_empty());

		let (status, v) = rendered(trees_with(body_of(batches(64)), LIMIT, &budget, |r| fake.read(r)).await).await;
		assert_eq!(status, StatusCode::OK);
		assert_eq!(v["trees"].as_array().unwrap().len(), 64);
		let (status, v) = rendered(statuses_with(body_of(serde_json::json!({"ids": txids[..64]})), LIMIT, &budget, |id| statuses.read(id))
			.await).await;
		assert_eq!(status, StatusCode::OK);
		assert_eq!(v["statuses"].as_array().unwrap().len(), 64);
		assert_eq!(*budget.taken.lock().unwrap(), vec![64.0, 4.0]);

		let (reads, taken) = (fake.reads.lock().unwrap().len(), budget.taken.lock().unwrap().len());
		let (status, v) = rendered(trees_with(body_of(batches(65)), LIMIT, &budget, |r| fake.read(r)).await).await;
		assert_eq!(status, StatusCode::BAD_REQUEST, "{}", v);
		assert_eq!(v["error"]["code"], "malformed");
		assert!(v["error"]["message"].as_str().unwrap().contains("at most 64"), "{}", v);
		let (status, v) = rendered(statuses_with(body_of(serde_json::json!({"ids": txids})), LIMIT, &budget, |id| statuses.read(id))
			.await).await;
		assert_eq!(status, StatusCode::BAD_REQUEST, "{}", v);
		assert_eq!(v["error"]["code"], "malformed");
		assert_eq!(fake.reads.lock().unwrap().len(), reads, "nothing read");
		assert_eq!(budget.taken.lock().unwrap().len(), taken, "no budget taken");

		// The shape of every request, as every call's: unknown fields, or a
		// batch without its output, refuse it whole.
		for bad in [serde_json::json!({"batches": [], "more": 1}), serde_json::json!({"batches": [{"txid": txids[0]}]}),
			serde_json::json!({"ids": []})]
		{
			let (status, v) = rendered(trees_with(body_of(bad.clone()), LIMIT, &budget, |r| fake.read(r)).await).await;
			assert_eq!((status, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, serde_json::json!("malformed")), "{}", bad);
		}
		let (status, _) = rendered(statuses_with(body_of(serde_json::json!({"participation_ids": []})), LIMIT, &budget,
			|id| statuses.read(id)).await).await;
		assert_eq!(status, StatusCode::BAD_REQUEST);
	}

	/// A spent budget refuses the batch as a whole (429), nothing read; a
	/// refusal of the server's own for one item (a 5xx) refuses the whole
	/// request as it refuses that call alone, and gives back what the items
	/// after it would have taken.
	#[tokio::test]
	async fn a_batch_is_refused_whole_on_a_spent_budget_or_a_fault_of_the_server() {
		let txids: Vec<String> = (1..=4u8).map(txid_of).collect();
		let mut fake = FakeTrees::new(txids.iter().map(|t| a_tree(t, 0, 1, 0)).collect());
		let body = || body_of(serde_json::json!({"batches": txids.iter().map(|t| serde_json::json!({"txid": t, "vout": 0}))
			.collect::<Vec<_>>()}));
		let spent = TestBudget { spent: true, ..Default::default() };
		let (status, v) = rendered(trees_with(body(), LIMIT, &spent, |r| fake.read(r)).await).await;
		assert_eq!((status, v["error"]["code"].clone()), (StatusCode::TOO_MANY_REQUESTS, serde_json::json!("rate_limited")));
		assert!(fake.reads.lock().unwrap().is_empty(), "nothing read");

		fake.broken = Some((txids[1].clone(), 0));
		let budget = TestBudget::default();
		let (status, v) = rendered(trees_with(body(), LIMIT, &budget, |r| fake.read(r)).await).await;
		assert_eq!((status, v["error"]["code"].clone()), (StatusCode::INTERNAL_SERVER_ERROR, serde_json::json!("internal")), "{}", v);
		assert_eq!(fake.reads.lock().unwrap().len(), 2, "no item read past the fault");
		assert_eq!(*budget.given.lock().unwrap(), vec![(4.0, 2.0)], "the two items not read given back");
	}

	/// An answer stops before the entry that would take it past
	/// [`BATCHED_READ_BYTES`], the first always answered however large, and
	/// gives back what the items it did not read would have taken; the
	/// items it holds are a prefix of those asked, each whole.
	#[tokio::test]
	async fn a_batched_answer_stops_at_its_bound_on_bytes_and_gives_back_the_rest() {
		let txids: Vec<String> = (1..=10u8).map(txid_of).collect();
		// About 300 kB a tree: three fit the bound, the fourth does not.
		let fake = FakeTrees::new(txids.iter().map(|t| a_tree(t, 0, 3, 100_000)).collect());
		let one = serde_json::to_vec(&api::Each::Answered(Box::new(a_tree(&txids[0], 0, 3, 100_000)))).unwrap().len();
		assert!(3 * one <= BATCHED_READ_BYTES && 4 * one > BATCHED_READ_BYTES, "{}", one);
		let body = serde_json::json!({"batches": txids.iter().map(|t| serde_json::json!({"txid": t, "vout": 0})).collect::<Vec<_>>()});
		let budget = TestBudget::default();
		let (status, v) = rendered(trees_with(body_of(body), LIMIT, &budget, |r| fake.read(r)).await).await;
		assert_eq!(status, StatusCode::OK);
		let entries = v["trees"].as_array().unwrap();
		assert_eq!(entries.len(), 3, "the batches that fit");
		for (t, e) in txids.iter().zip(entries) {
			assert_eq!(e["round_txid"], t.as_str(), "a prefix of those asked");
			assert_eq!(e["leaves"].as_array().unwrap().len(), 3, "each whole");
		}
		assert_eq!(fake.reads.lock().unwrap().len(), 4, "the fourth read, and left out");
		assert_eq!(*budget.given.lock().unwrap(), vec![(10.0, 4.0)], "the six not read given back");

		// One tree past the bound alone is answered, as `tree` answers it.
		let huge = FakeTrees::new(vec![a_tree(&txids[0], 0, 12, 100_000), a_tree(&txids[1], 0, 1, 0)]);
		let body = serde_json::json!({"batches": [{"txid": txids[0], "vout": 0}, {"txid": txids[1], "vout": 0}]});
		let (_, v) = rendered(trees_with(body_of(body), LIMIT, &TestBudget::default(), |r| huge.read(r)).await).await;
		assert_eq!(v["trees"].as_array().unwrap().len(), 1);
		assert_eq!(v["trees"][0]["leaves"].as_array().unwrap().len(), 12);
	}

	/// A take up to a request's cost takes as many whole tokens as both
	/// buckets hold, at least the least asked and at most the most, and
	/// says how many; what a request did not use of what it took is given
	/// back exactly, never past a bucket's burst.
	#[test]
	fn the_limiter_takes_what_it_holds_up_to_a_cost_and_gives_back_what_a_short_answer_did_not_use() {
		let a = ip("203.0.113.7");
		let l = Limiter::new(0, 100, 0, 20);
		assert_eq!(l.take_up_to(a, 1.0, 10.0), Ok(10.0));
		l.give_back(a, 10.0, 4.0);
		assert_eq!(l.take_up_to(a, 1.0, 64.0), Ok(16.0), "six given back: 16 left");
		assert!(l.take(a).is_err());
		// More than the source's burst: the burst alone taken, and given back
		// of it exactly what was not used.
		let l = Limiter::new(0, 100, 0, 20);
		assert_eq!(l.take_up_to(a, 1.0, 64.0), Ok(20.0));
		l.give_back(a, 20.0, 5.0);
		assert_eq!(l.take_up_to(a, 1.0, 64.0), Ok(15.0), "fifteen of the twenty taken given back");
		assert!(l.take(a).is_err());
		// More than the overall burst: that burst alone, for every source.
		let l = Limiter::new(0, 3, 0, 20);
		assert_eq!(l.take_up_to(a, 1.0, 64.0), Ok(3.0));
		assert!(l.take_up_to(ip("198.51.100.1"), 1.0, 64.0).is_err(), "the overall burst spent");
		// A bucket spent in part: what is left, down to the least; below it,
		// a wait for the least, as `take` waits for one.
		let l = Limiter::new(0, 100, 0, 20);
		assert!(l.take_n(a, 17.0).is_ok());
		assert_eq!(l.take_up_to(a, 1.0, 64.0), Ok(3.0));
		assert_eq!(l.take_up_to(a, 1.0, 64.0), l.take(a).map(|_| 0.0), "refused as one token is");
		let l = Limiter::new(0, 100, 1, 1);
		assert_eq!(l.take_up_to(a, 1.0, 64.0), Ok(1.0));
		let wait = l.take_up_to(a, 1.0, 64.0).unwrap_err();
		assert!(wait > Duration::ZERO && wait <= Duration::from_secs(1), "the least refilled at one a second: {:?}", wait);
		// Whole tokens only, and never fewer than the least nor more than the
		// most.
		let l = Limiter::new(0, 100, 0, 20);
		assert!(l.take_n(a, 15.5).is_ok());
		assert_eq!(l.take_up_to(a, 1.0, 64.0), Ok(4.0), "four of 4.5");
		assert_eq!(l.take_up_to(a, 2.0, 64.0).unwrap_err(), Duration::from_secs(60), "0.5 held, two asked, none refilled");
		assert_eq!(l.take_up_to(a, 0.5, 64.0), Ok(0.5), "the least, though not whole");
		let l = Limiter::new(0, 100, 0, 20);
		assert_eq!(l.take_up_to(a, 1.0, 4.0), Ok(4.0));
		// Nothing given back past a bucket's burst.
		let l = Limiter::new(0, 100, 0, 20);
		assert_eq!(l.take_up_to(a, 1.0, 2.0), Ok(2.0));
		l.give_back(a, 50.0, 0.0);
		assert_eq!(l.take_up_to(a, 1.0, 64.0), Ok(20.0));
		assert!(l.take(a).is_err());
	}

	/// A reads' budget smaller than what a batch costs (its burst set
	/// smaller, or spent in part) serves the part its tokens pay for and
	/// never more: `trees` reads as many distinct batches as the tokens it
	/// took, answers each in its place (a batch named again among them) and
	/// stops before the first it did not pay for, the wallet asking again for
	/// the rest; a budget holding one token serves one batch, as it serves a
	/// `tree` asked alone; what the bound on bytes leaves unread is given back
	/// exactly; and a spent budget refuses the batch whole, nothing read. The
	/// same holds for `participation_statuses`, sixteen ids a token.
	#[tokio::test]
	async fn a_batched_read_reads_no_more_than_a_small_burst_pays_for() {
		let a = ip("203.0.113.9");
		let txids: Vec<String> = (1..=12u8).map(txid_of).collect();
		let batches = |names: &[String]| body_of(serde_json::json!({"batches": names.iter()
			.map(|t| serde_json::json!({"txid": t, "vout": 0})).collect::<Vec<_>>()}));
		let answered = |v: &serde_json::Value| -> Vec<String> {
			v["trees"].as_array().unwrap().iter().map(|e| e["round_txid"].as_str().unwrap().to_string()).collect()
		};
		// Twelve distinct batches, the first named again third.
		let mut asked = txids.clone();
		asked.insert(2, txids[0].clone());

		// A source's burst of five, nothing refilled while the test runs, under
		// a large overall one.
		let fake = FakeTrees::new(txids.iter().map(|t| a_tree(t, 0, 1, 0)).collect());
		let reads = Limiter::new(0, 1_000, 0, 5);
		let budget = ReadBudget { reads: &reads, source: a, call: "a batch of published trees" };
		let (status, v) = rendered(trees_with(batches(&asked), LIMIT, &budget, |r| fake.read(r)).await).await;
		assert_eq!(status, StatusCode::OK, "{}", v);
		assert_eq!(answered(&v), asked[..6].to_vec(), "the five batches paid for, in their places, the one named again among them");
		assert_eq!(*fake.reads.lock().unwrap(), txids[..5].iter().map(|t| (t.clone(), 0)).collect::<Vec<_>>(),
			"five read, each once: no more than the five tokens paid for");
		assert!(reads.take(a).is_err(), "the five taken, every one used, none given back");
		// The rest, asked again of the spent budget: refused whole, nothing read.
		let (status, v) = rendered(trees_with(batches(&asked[6..]), LIMIT, &budget, |r| fake.read(r)).await).await;
		assert_eq!((status, v["error"]["code"].clone()), (StatusCode::TOO_MANY_REQUESTS, serde_json::json!("rate_limited")), "{}", v);
		assert_eq!(fake.reads.lock().unwrap().len(), 5, "nothing read of a spent budget");

		// A budget spent in part to one token serves one batch, as it serves a
		// `tree` asked alone.
		let fake = FakeTrees::new(txids.iter().map(|t| a_tree(t, 0, 1, 0)).collect());
		let reads = Limiter::new(0, 1_000, 0, 5);
		assert!(reads.take_n(a, 4.0).is_ok());
		let budget = ReadBudget { reads: &reads, source: a, call: "a batch of published trees" };
		let (status, v) = rendered(trees_with(batches(&txids), LIMIT, &budget, |r| fake.read(r)).await).await;
		assert_eq!(status, StatusCode::OK, "{}", v);
		assert_eq!(answered(&v), txids[..1].to_vec());
		assert_eq!(fake.reads.lock().unwrap().len(), 1);
		assert!(reads.take(a).is_err());

		// The overall burst smaller than the batch: the same, for every source.
		let fake = FakeTrees::new(txids.iter().map(|t| a_tree(t, 0, 1, 0)).collect());
		let reads = Limiter::new(0, 3, 0, 1_000);
		let budget = ReadBudget { reads: &reads, source: a, call: "a batch of published trees" };
		let (_, v) = rendered(trees_with(batches(&txids), LIMIT, &budget, |r| fake.read(r)).await).await;
		assert_eq!(answered(&v), txids[..3].to_vec());
		assert_eq!(fake.reads.lock().unwrap().len(), 3);
		assert!(reads.take(ip("198.51.100.2")).is_err(), "the overall burst spent");

		// The bound on bytes within what was paid for: the fourth batch read
		// and left out, the fifth not read, and its token alone given back.
		let fake = FakeTrees::new(txids.iter().map(|t| a_tree(t, 0, 3, 100_000)).collect());
		let reads = Limiter::new(0, 1_000, 0, 5);
		let budget = ReadBudget { reads: &reads, source: a, call: "a batch of published trees" };
		let (_, v) = rendered(trees_with(batches(&txids[..10]), LIMIT, &budget, |r| fake.read(r)).await).await;
		assert_eq!(answered(&v), txids[..3].to_vec(), "the batches that fit");
		assert_eq!(fake.reads.lock().unwrap().len(), 4, "the fourth read, and left out");
		assert!(reads.take(a).is_ok(), "the fifth batch's token given back");
		assert!(reads.take(a).is_err(), "and no more");

		// `participation_statuses`: a burst of two tokens reads 32 ids of 40.
		let ids: Vec<String> = (1..=40u8).map(|i| hex(&[i; 32])).collect();
		let statuses = FakeStatuses::new(&ids);
		let reads = Limiter::new(0, 1_000, 0, 2);
		let budget = ReadBudget { reads: &reads, source: a, call: "a batch of participation statuses" };
		let (status, v) = rendered(statuses_with(body_of(serde_json::json!({"ids": ids})), LIMIT, &budget, |id| statuses.read(id))
			.await).await;
		assert_eq!(status, StatusCode::OK, "{}", v);
		let got: Vec<&str> = v["statuses"].as_array().unwrap().iter().map(|e| e["participation_id"].as_str().unwrap()).collect();
		assert_eq!(got, ids[..32].iter().map(String::as_str).collect::<Vec<_>>(), "sixteen ids a token");
		assert_eq!(statuses.reads.lock().unwrap().len(), 32);
		assert!(reads.take(a).is_err());
	}

	/// The two calls on the wire, as a wallet meets them: `POST` only, a
	/// list in the order asked with an item's refusal in its place, none
	/// for none, more than 64 refused with 400; and a route the server does
	/// not have answered 404, as a server that predates them answers.
	#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
	async fn the_batched_reads_on_the_wire() {
		let (a, b) = (txid_of(7), txid_of(8));
		let trees = Arc::new(FakeTrees::new(vec![a_tree(&a, 1, 2, 0), a_tree(&b, 0, 1, 0)]));
		let ids: Vec<String> = (1..=3u8).map(|i| hex(&[i; 32])).collect();
		let statuses = Arc::new(FakeStatuses::new(&ids));
		let routes = Router::new()
			.route("/v1/trees", post({
				let trees = trees.clone();
				move |body: Result<Bytes, BytesRejection>| {
					let trees = trees.clone();
					async move { trees_with(body, LIMIT, &Unbounded, |r| trees.read(r)).await }
				}
			}))
			.route("/v1/participation_statuses", post({
				let statuses = statuses.clone();
				move |body: Result<Bytes, BytesRejection>| {
					let statuses = statuses.clone();
					async move { statuses_with(body, LIMIT, &Unbounded, |id| statuses.read(id)).await }
				}
			}))
			.layer(DefaultBodyLimit::max(LIMIT));
		let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		tokio::spawn(async move { axum::serve(listener, routes).await.unwrap() });
		let (a2, ids2) = (a.clone(), ids.clone());
		tokio::task::spawn_blocking(move || {
			let post = |call: &str, body: serde_json::Value| {
				let r = minreq::post(format!("{}/v1/{}", url, call)).with_header("Content-Type", "application/json")
					.with_body(body.to_string()).send().unwrap();
				(r.status_code, serde_json::from_str::<serde_json::Value>(r.as_str().unwrap()).unwrap_or(serde_json::Value::Null))
			};
			let (st, v) = post("trees", serde_json::json!({"batches": [{"txid": b, "vout": 0}, {"txid": a2, "vout": 0}, {"txid": a2, "vout": 1}]}));
			assert_eq!(st, 200, "{}", v);
			assert_eq!(v["trees"][0]["round_txid"], b.as_str());
			assert_eq!(v["trees"][1]["error"]["code"], "unknown_batch");
			assert_eq!(v["trees"][2]["batch_vout"], 1);
			let (st, v) = post("trees", serde_json::json!({"batches": []}));
			assert_eq!((st, v), (200, serde_json::json!({"trees": []})));
			let many: Vec<serde_json::Value> = (0..65).map(|i| serde_json::json!({"txid": a2, "vout": i})).collect();
			let (st, v) = post("trees", serde_json::json!({"batches": many}));
			assert_eq!((st, v["error"]["code"].clone()), (400, serde_json::json!("malformed")), "{}", v);

			let (st, v) = post("participation_statuses", serde_json::json!({"ids": [ids2[2], hex(&[9; 32]), ids2[0]]}));
			assert_eq!(st, 200, "{}", v);
			assert_eq!(v["statuses"][0]["participation_id"], ids2[2].as_str());
			assert_eq!(v["statuses"][1]["error"]["code"], "unknown_participation");
			assert_eq!(v["statuses"][2]["participation_id"], ids2[0].as_str());
			let (st, v) = post("participation_statuses", serde_json::json!({"ids": []}));
			assert_eq!((st, v), (200, serde_json::json!({"statuses": []})));
			let (st, _) = post("participation_statuses", serde_json::json!({"ids": vec![ids2[0].clone(); 65]}));
			assert_eq!(st, 400);

			let got = minreq::get(format!("{}/v1/trees", url)).send().unwrap();
			assert_eq!(got.status_code, 405, "POST only");
			let (st, _) = post("no_such_call", serde_json::json!({}));
			assert_eq!(st, 404, "a route the server does not have");
		}).await.unwrap();
		assert_eq!(trees.reads.lock().unwrap().len(), 3, "each batch asked read once, the 65 refused before any read");
	}

	#[test]
	fn transfer_request_and_receive_digest_handle_htlc3_and_htlc4() {
		use elements::hashes::Hash as _;
		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		let secp = Secp256k1::new();
		let kp = |b: u8| Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
		let z = AssetId::from_slice(&[7; 32]).unwrap();
		let payee = kp(2);
		let payer = kp(3);
		let op = kp(4);
		let p_q = [0x11u8; 20];
		let p_p = [0x22u8; 20];

		let input = api::TransferInput {
			leaf_id: arca_covenant::LeafId([1; 32]).to_string(),
			checkpoint_value: "99000".into(),
			checkpoint_sig: hex(&[2; 64]),
			reassignment_sig: hex(&[3; 64]),
			delegation_sig: None,
			lock: None,
		};

		// 1. htlc-3 transfer output parses with own_index == true and lock_landing == None.
		let h3_out = api::TransferOutput {
			asset: z.to_string(),
			value: "98000".into(),
			owner: hex(&payee.serialize()),
			owner_nonce: hex(&[5; 32]),
			creator_nonce: hex(&[6; 32]),
			exit_delay_units: 20,
			mailbox: None,
			until: None,
			htlc: Some(api::HtlcTermsJson {
				direction: "send".into(),
				payment_hash: hex(&[7; 32]),
				timeout: 1_900_000_000,
				operator_delay_units: 4,
			}),
			landing: Some(serde_json::json!({"program": hex(&p_q), "allowance": "1000"})),
			template: Some("htlc-3".into()),
			lock: None,
			enclave: None,
		};
		let parsed_h3 = transfer_request(std::slice::from_ref(&input), std::slice::from_ref(&h3_out)).unwrap();
		let l3 = &parsed_h3.outputs[0].leaf;
		assert!(l3.htlc.is_some() && l3.lock.is_none() && l3.lock_landing.is_none());
		assert_eq!(l3.landing, Some(arca_covenant::LandingTerms { program: p_q, asset: z, min_value: 97_000, own_index: true }));
		assert_eq!(l3.policy(op, arca_covenant::Chain::new(elements::BlockHash::all_zeros())).template(), arca_covenant::Template::Htlc3);

		// htlc-3 without landing or with template omitted when landing+htlc present is refused as malformed.
		let mut bad_h3 = h3_out.clone();
		bad_h3.template = None;
		assert!(transfer_request(std::slice::from_ref(&input), &[bad_h3]).is_err());

		// 2. htlc-4 transfer output parses with lock_landing = Some(...) and landing = None.
		let h4_out = api::TransferOutput {
			asset: z.to_string(),
			value: "98000".into(),
			owner: hex(&payee.serialize()),
			owner_nonce: hex(&[5; 32]),
			creator_nonce: hex(&[6; 32]),
			exit_delay_units: 20,
			mailbox: None,
			until: None,
			htlc: None,
			landing: Some(serde_json::json!({"program": hex(&p_q), "allowance": "1000"})),
			template: Some("htlc-4".into()),
			lock: Some(api::LockTermsJson {
				payment_hash: hex(&[8; 32]),
				timeout: 1_900_000_000,
				refunder: hex(&payer.serialize()),
				refund_delay_units: 40,
				payer_mailbox: None,
				payer_landing: Some(hex(&p_p)),
			}),
			enclave: None,
		};
		let parsed_h4 = transfer_request(std::slice::from_ref(&input), std::slice::from_ref(&h4_out)).unwrap();
		let l4 = &parsed_h4.outputs[0].leaf;
		assert!(l4.landing.is_none() && l4.lock.is_some());
		assert_eq!(l4.lock_landing, Some(arca_covenant::LockLanding {
			payee_program: p_q, payer_program: p_p, asset: z, min_value: 97_000,
		}));
		assert_eq!(l4.policy(op, arca_covenant::Chain::new(elements::BlockHash::all_zeros())).template(), arca_covenant::Template::Htlc4);

		// Missing payer_landing on htlc-4 or stray payer_landing on htlc-2 is refused as malformed.
		let mut missing_payer = h4_out.clone();
		missing_payer.lock.as_mut().unwrap().payer_landing = None;
		assert!(transfer_request(std::slice::from_ref(&input), &[missing_payer]).is_err());
		let mut stray_payer = h4_out;
		stray_payer.template = Some("htlc-2".into());
		stray_payer.landing = None;
		assert!(transfer_request(std::slice::from_ref(&input), &[stray_payer]).is_err());

		// 3. lightning_receive_digest matches the legacy unsupervised hash byte-for-byte
		// when landing == None, and commits to the 20-byte landing program when Some.
		let chain = arca_covenant::Chain::new(elements::BlockHash::all_zeros());
		let d_none = auth::lightning_receive_digest(&chain, &op, &z, 100_000, &[9; 32], &payee, &[5; 32], 20, None);
		use elements::hashes::{sha256, HashEngine as _};
		let tag = sha256::Hash::hash(auth::LIGHTNING_RECEIVE_TAG);
		let mut eng = sha256::Hash::engine();
		eng.input(tag.as_byte_array());
		eng.input(tag.as_byte_array());
		eng.input(&chain.genesis_bytes());
		eng.input(&op.serialize());
		eng.input(&z.into_inner().to_byte_array());
		eng.input(&100_000u64.to_le_bytes());
		eng.input(&[9u8; 32]);
		eng.input(&payee.serialize());
		eng.input(&[5u8; 32]);
		eng.input(&20u16.to_le_bytes());
		let legacy_expected = sha256::Hash::from_engine(eng).to_byte_array();
		assert_eq!(d_none, legacy_expected, "unsupervised digest must stay byte-for-byte unchanged");
		let d_q = auth::lightning_receive_digest(&chain, &op, &z, 100_000, &[9; 32], &payee, &[5; 32], 20, Some(&p_q));
		let d_p = auth::lightning_receive_digest(&chain, &op, &z, 100_000, &[9; 32], &payee, &[5; 32], 20, Some(&p_p));
		assert_ne!(d_none, d_q);
		assert_ne!(d_q, d_p);
	}
}
