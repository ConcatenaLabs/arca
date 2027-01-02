//! The wallet: its configuration, its policies, the check of every coin it
//! holds against the chain, the re-check after a rollback, its on-chain coins
//! and the board.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use elements::secp256k1_zkp::{Keypair, Message, Secp256k1, XOnlyPublicKey};
use elements::{AssetId, OutPoint, Script, Transaction, TxOut, Txid};
use serde_json::{json, Value};

use arca_covenant::{BoardRecord, Chain, CoinRecord, MedianTime, RelativeTime, Template, ValidCoin, WalletPolicy};

use super::chain::{hex, unhex, unhex32, ChainSource, Finality};
use super::client::ServerClient;
use super::keys::{p2wpkh, Keys, CHANGE, ORDERS, RECEIVE};
use super::store::{CoinRow, Store, GONE};
use super::{random32, Error};

/// The file beside the database that holds the mnemonic.
pub const MNEMONIC_FILE: &str = "mnemonic";
/// The database.
pub const DB_FILE: &str = "arca.sqlite";
/// The file beside the database that holds the node's RPC password, when the
/// node is reached with one: readable by its owner alone, and never in the
/// database.
pub const NODE_PASSWORD_FILE: &str = "node_password";

/// Writes `contents` to `path`, readable and writable by its owner alone.
fn write_private(path: &Path, contents: &str) -> Result<(), Error> {
	std::fs::write(path, contents).map_err(|e| Error::Io(format!("{}: {}", path.display(), e)))?;
	set_private(path)
}

/// Makes `path` readable and writable by its owner alone.
fn set_private(path: &Path) -> Result<(), Error> {
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| Error::Io(format!("{}: {}", path.display(), e)))?;
	}
	#[cfg(not(unix))]
	let _ = path;
	Ok(())
}
/// What a new wallet pins from its node and its server.
struct Pins {
	genesis: String,
	chain_name: String,
	operator: String,
	keepers: String,
	tip_height: u64,
	tip_hash: String,
	/// The anchor depth the operator publishes, empty when it publishes none.
	anchor_depth: String,
}

/// How the note of a coin that is being redone starts: it was live, and a
/// round or board it rests on left the chain, as a Bitcoin reorganisation of
/// the block its block anchors to does ([`Wallet::recheck`]).
pub const REDOING: &str = "being redone after a Bitcoin reorganisation; ";
/// How a board coin's note starts while the wallet reads its board final and
/// the operator has not credited it yet ([`Wallet::recheck`]).
pub const BOARD_NOT_CREDITED: &str = "waiting: the operator has not credited board ";
/// How a board coin's note starts while the operator holds its board lost
/// although the chain mined it: it never credits it, so the coin pays nothing
/// in the tree and no round settles it; `exit` takes it home.
pub const BOARD_LOST: &str = "the operator will not credit board ";
/// The store's key prefix, with a board coin's leaf id, of the block the
/// board was mined in when the operator last said it credited it.
const BOARD_CREDITED_AT: &str = "board_credited_at.";

/// The store's key for the anchor depth the operator last published, empty
/// when it published none.
const ANCHOR_DEPTH_META: &str = "anchor_depth";

/// Where the wallet keeps the floor its user set under the anchor depth, in
/// Bitcoin blocks ([`Wallet::anchor_depth_floor`]); absent, the chain's own
/// ([`super::chain::anchor_floor_of`]).
const ANCHOR_FLOOR_META: &str = "anchor_depth_floor";
/// The finality mode at the last complete re-check (`"legacy"` or `"explicit"`,
/// or empty when the last pass saw unsteady explicit finality).
const TIP_FINALITY_MODE: &str = "tip_finality_mode";
/// The reference explicit-final block and its reported `anchordepth` at the
/// last complete re-check (`"<blockhash>:<anchordepth>"`, or empty when none
/// was recorded).
const TIP_FINAL_REF: &str = "tip_final_ref";
/// Verified active-chain tip `"<height>:<blockhash>"` against which all rows in
/// `round_block` were confirmed active.
const ROUND_BLOCK_TIP: &str = "round_block_tip";
/// Verified active-chain tip `"<height>:<blockhash>"` anchoring pre-upgrade
/// `final_round` rows copied into `anchored_round`.
const ANCHORED_ROUND_TIP: &str = "anchored_round_tip";

fn parse_final_ref(s: &str) -> Option<(elements::BlockHash, u64)> {
	let (hash, depth) = s.split_once(':')?;
	let hash = elements::BlockHash::from_str(hash).ok()?;
	let depth = depth.parse::<u64>().ok().filter(|&d| d >= 1)?;
	Some((hash, depth))
}

fn format_final_ref(r: Option<(elements::BlockHash, u64)>) -> String {
	match r {
		Some((hash, depth)) => format!("{}:{}", hash, depth),
		None => String::new(),
	}
}

fn parse_height_hash(s: &str) -> Option<(u64, elements::BlockHash)> {
	let (h, hash) = s.split_once(':')?;
	Some((h.parse::<u64>().ok()?, elements::BlockHash::from_str(hash).ok()?))
}

fn format_height_hash(h: u64, hash: &elements::BlockHash) -> String {
	format!("{}:{}", h, hash)
}

/// Tip and finality baseline of the last complete [`Wallet::recheck`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecheckedAt {
	pub(crate) tip_hash: String,
	pub(crate) anchors: String,
	pub(crate) unoperational: Option<super::chain::TipUnoperational>,
}

/// How many unused on-chain scripts past the last one in use the wallet looks at.
const GAP: u32 = 20;

/// How the wallet reaches its node and its server, and what it asks for and
/// accepts.
#[derive(Debug, Clone)]
pub struct Config {
	/// The server's base URL (`https://host/arca`): calls go under `/v1/`.
	pub server: String,
	/// The node's JSON-RPC URL and credentials.
	pub node_url: String,
	pub node_user: Option<String>,
	pub node_password: Option<String>,
	pub node_cookie: Option<String>,
	/// The account of the leaf keys, `m/6'/account'/…`.
	pub account: u32,
	/// The exit delay the wallet asks for its own leaves, in 512-second units.
	pub exit_delay_units: u16,
	/// The bounds on the exit delay of any leaf it accepts, its lineage
	/// included.
	pub min_exit_delay_units: u16,
	pub max_exit_delay_units: u16,
	/// When the wallet joins an operator from its registry record: what the
	/// server must show before it is pinned (its key, chain and keepers).
	/// Only [`Wallet::create`] and [`Wallet::create_in`] read it.
	pub expect: Option<super::registry::Expected>,
	/// With [`Config::expect`], whether the wallet is created from the
	/// record alone, the server not asked: for a restore while the operator
	/// is unreachable, from the trees it published
	/// ([`Wallet::restore_from_trees`]). The record's signature, checked
	/// before, is what pins the operator key, its chain and its keepers.
	pub offline: bool,
}

/// Whether the operator makes `landing-2` leaves, as its `info` lists its
/// templates: a wallet then asks for its own leaves of a supervised asset in
/// `landing-2`, which lands at its own index.
pub(crate) fn makes_landing_2(info: &Value) -> bool {
	info["templates"]["list"].as_array().is_some_and(|l| l.iter().any(|t| t.as_str() == Some(arca_covenant::LANDING_2)))
}

/// Whether the operator makes `landing-2` leaves only (`info.landing_2_only`):
/// every client of it reads them, so a leaf of the wallet's whose record
/// another party parses (a trade's) is `landing-2` too.
pub(crate) fn landing_2_only(info: &Value) -> bool {
	info["landing_2_only"] == serde_json::json!(true)
}

/// Whether the party that wrote `v` (a receive request, an offer, an
/// acceptance) names `landing-2` among the formats it reads.
pub(crate) fn reads_landing_2(v: &Value) -> bool {
	v["reads"].as_array().is_some_and(|r| r.iter().any(|f| f.as_str() == Some(arca_covenant::LANDING_2)))
}

/// Whether the operator makes `htlc-3` leaves (`info.templates.list`).
pub(crate) fn makes_htlc_3(info: &Value) -> bool {
	info["templates"]["list"].as_array().is_some_and(|l| l.iter().any(|t| t.as_str() == Some(arca_covenant::HTLC_3)))
}

/// Whether the operator makes `htlc-4` leaves (`info.templates.list`).
pub(crate) fn makes_htlc_4(info: &Value) -> bool {
	info["templates"]["list"].as_array().is_some_and(|l| l.iter().any(|t| t.as_str() == Some(arca_covenant::HTLC_4)))
}

/// Whether the party that wrote `v` names `htlc-3` among the formats it reads.
pub(crate) fn reads_htlc_3(v: &Value) -> bool {
	v["reads"].as_array().is_some_and(|r| r.iter().any(|f| f.as_str() == Some(arca_covenant::HTLC_3)))
}

/// Whether the party that wrote `v` names `htlc-4` among the formats it reads.
pub(crate) fn reads_htlc_4(v: &Value) -> bool {
	v["reads"].as_array().is_some_and(|r| r.iter().any(|f| f.as_str() == Some(arca_covenant::HTLC_4)))
}

/// The template of the leaf a coin record names: what `coins` shows of it.
pub(crate) fn template_of(r: &CoinRecord) -> Option<Template> {
	// A leaf made by a transfer or a fill, by its terms.
	let new_leaf = |l: &arca_covenant::NewLeaf| match (&l.lock, &l.lock_landing, &l.htlc, &l.landing, l.v2) {
		(Some(_), Some(_), ..) => Template::Htlc4,
		(Some(_), None, ..) => Template::Htlc2,
		(None, _, Some(_), Some(_), _) => Template::Htlc3,
		(None, _, Some(_), None, _) => Template::Htlc1,
		(None, _, None, Some(l), _) => if l.own_index { Template::Landing2 } else { Template::Landing1 },
		(None, _, None, None, true) => Template::Vtxo2,
		(None, _, None, None, false) => Template::Vtxo1,
	};
	Some(match r {
		CoinRecord::Leaf { record, .. } => record.template,
		CoinRecord::Accumulator { record, .. } => record.template,
		CoinRecord::Board(_) => Template::Board1,
		CoinRecord::Transfer(t) => new_leaf(&t.leaf),
		CoinRecord::Fill(f) => match &f.leaf {
			// The order resting again, under its own terms and template.
			arca_covenant::transfer::FillLeaf::Rest { .. } => return template_of(&f.fill.order),
			arca_covenant::transfer::FillLeaf::New(l) => new_leaf(l),
			arca_covenant::transfer::FillLeaf::Credit { .. } => Template::Vtxo1,
		},
	})
}

/// The store key of the template the wallet asks for its own leaves.
pub(crate) const LEAF_TEMPLATE: &str = "leaf_template";

/// The store's record of [`Wallet::require_checkpoint_exit`].
pub(crate) const REQUIRE_CHECKPOINT_EXIT: &str = "require_checkpoint_exit";

impl Config {
	/// The specification's delays: leaves asked for at 36 hours, accepted from
	/// 36 to 48 hours.
	pub fn spec_delays(server: &str, node_url: &str) -> Config {
		let d = RelativeTime::from_seconds_ceil(WalletPolicy::SPEC_DELAY_SECONDS).expect("36 hours").units();
		let max = RelativeTime::from_seconds_ceil(WalletPolicy::DEFAULT_MAX_EXIT_SECONDS).expect("48 hours").units();
		Config {
			server: server.into(), node_url: node_url.into(), node_user: None, node_password: None, node_cookie: None,
			account: 0, exit_delay_units: d, min_exit_delay_units: d, max_exit_delay_units: max, expect: None,
			offline: false,
		}
	}
}

/// The wallet. See the [module documentation](super).
pub struct Wallet {
	pub(crate) datadir: PathBuf,
	pub(crate) store: Store,
	pub(crate) keys: Keys,
	pub(crate) chain: ChainSource,
	pub(crate) server: ServerClient,
	pub(crate) genesis: Chain,
	pub(crate) operator: XOnlyPublicKey,
	pub(crate) cfg: Config,
	pub(crate) secp: Secp256k1<elements::secp256k1_zkp::All>,
	/// What witnessing the operator's signer's record found, and when
	/// ([`Wallet::witness`]): once a command, again after [`WITNESS_FOR`] in
	/// a process that runs longer, and anew at each hand-over
	/// ([`Wallet::witnessed_anew`]). Only the last one asked is kept: a
	/// success, or a rollback with its exits, never a success from before a
	/// witness that failed or found a rollback.
	pub(crate) witnessed: std::cell::RefCell<Option<(web_time::Instant, Value)>>,
	/// How long `sync` keeps trying to reach the operator, with back-off,
	/// before it takes it for unreachable ([`WITNESS_PATIENCE`] unless set).
	pub witness_patience: std::time::Duration,
	/// While a pass of `sync` works with the operator on a witness that
	/// succeeded: whether it does (`.0`), and why it stopped, once a witness
	/// failed while it ran (`.1`; [`Wallet::witnessed_now`]).
	pub(crate) pass: std::cell::RefCell<(bool, Option<String>)>,
	/// The change of every fee coin this process's exits spent, not in a
	/// block yet: a later exit of the same `sync` pays its fees from it, as
	/// the steps of one exit do.
	pub(crate) change_in_flight: std::cell::RefCell<Vec<(OutPoint, TxOut, Keypair)>>,
	/// How what the wallet says names the client's commands, and the
	/// prefixes of the texts it hands out ([`Spelling`]).
	pub(crate) spelling: Spelling,
	/// While a restore reads the mailbox ([`Wallet::restore`]): a coin for an
	/// owner nonce the store does not hold is taken when its key is the one
	/// the mnemonic derives from that nonce, as the lost store would have.
	pub(crate) adopting: std::cell::Cell<bool>,
	/// While a lock chooses its coins ([`Wallet::lock_to`]): only coins with
	/// room under the depth limit for the lock and its claim or refund.
	pub(crate) locking: std::cell::Cell<bool>,
	/// While a quote runs ([`Wallet::quoting`]): it signs, asks and stores
	/// nothing, so it takes back no refresh that waits
	/// ([`Wallet::withdraw_refreshes`]) when the live coins fall short.
	pub(crate) quoting: std::sync::Arc<std::sync::atomic::AtomicBool>,
	/// The refreshes that wait whose coins the quote under way counts as the
	/// trade's to pay with, each its participation and coins
	/// ([`Wallet::free_refreshes`]).
	pub(crate) quote_frees: std::cell::RefCell<Vec<(String, Vec<String>)>>,
	/// While a payment or a swap offer named the coins it pays from
	/// ([`Wallet::paying_from`]): their leaf ids. No other coin is spendable
	/// meanwhile ([`Wallet::spendable`]).
	pub(crate) pay_from: std::cell::RefCell<Option<std::collections::BTreeSet<String>>>,
	/// While a payment under a hash chooses its coins
	/// ([`Wallet::choose_coins_alone_first`]): the median time every coin it
	/// takes must outlive ([`super::pay::lock_outlives`]). No coin that does
	/// not is spendable meanwhile ([`Wallet::spendable`]).
	pub(crate) lock_until: std::cell::Cell<Option<u32>>,
	/// While `sync` asks the operator: the median time the exit steps were
	/// last taken at, so one whose date comes meanwhile is taken at once
	/// ([`Wallet::exits_meanwhile`]), and what those steps did.
	pub(crate) exit_watch: std::cell::RefCell<Option<u32>>,
	pub(crate) exits_done: std::cell::RefCell<(Vec<Value>, Vec<Value>)>,
	/// While a step of a sliced `sync` or `deposits` runs: when the slice
	/// ends and the step's items done ([`super::slice`]).
	pub(crate) slice: std::cell::RefCell<Option<super::slice::Slice>>,
	/// The operator's answers to `participation_status` the step `held`
	/// read and did not act on, for the step `participations` of the same
	/// call of `sync` to use rather than ask again (arca #894); emptied at
	/// the start and the end of every call, so no slice uses one read in
	/// another.
	pub(crate) statuses_read: std::cell::RefCell<std::collections::HashMap<String, Value>>,
	/// The batches the operator published, as one call of `sync` read them
	/// ([`super::round::TreeRead`]), by round and batch output: a refresh of
	/// hundreds of coins has them all in one round, whose tree is read,
	/// witnessed and rebuilt once for the call, not once for each of its
	/// participations (arca #946: that took minutes a `sync`). `None` outside
	/// a call of `sync`, which keeps none; set at the start and dropped at the
	/// end of every call, so no call, and no slice, uses one read in another.
	pub(crate) trees_read: std::cell::RefCell<Option<std::collections::HashMap<(String, String), super::round::TreeRead>>>,
	/// What a call that completes the participations a restore found read
	/// ahead of the operator ([`super::restore::ReadAhead`]): held for one
	/// step of a restore's history, or for one call of
	/// [`Wallet::restore_participations`] outside one, and emptied when it
	/// ends, so no call, and no slice, uses one read in another.
	pub(crate) read_ahead: std::cell::RefCell<Option<super::restore::ReadAhead>>,
	/// What [`CoinRecord::resolve`] answered, by the record, the transactions
	/// it was resolved against and the policy ([`Wallet::resolve`]).
	pub(crate) resolved: std::cell::RefCell<Resolved>,
	/// The base transactions the wallet stored for its coins, each read
	/// from the store once, and the output each pays ([`Wallet::known_base`]).
	pub(crate) base_index: std::cell::RefCell<BaseIndex>,
	/// Each coin's roots, by leaf id, with the bases they were read from
	/// ([`Wallet::roots_of_row`]).
	pub(crate) roots_cache: std::cell::RefCell<std::collections::HashMap<String, (Vec<String>, Vec<OutPoint>)>>,
	/// Each batch coin's unlock hash, by leaf id, read from its record once
	/// (a record never changes) ([`Wallet::follow_standing_rounds`]).
	pub(crate) unlock_cache: std::cell::RefCell<std::collections::HashMap<String, Option<String>>>,
	/// The last expiry of a participation's new leaves in a round, by
	/// participation and round, read from its news once: its leaves in a
	/// round never change ([`Wallet::new_leaves_expired`]).
	pub(crate) expiry_cache: std::cell::RefCell<std::collections::HashMap<(String, String), u32>>,
	/// The watchtowers that do not know the many-item calls: asked one item
	/// a request by this process ([`Wallet::tower_calls`]).
	pub(crate) towers_one_at_a_time: std::cell::RefCell<BTreeSet<String>>,
	/// The tip and finality baseline the last complete re-check ran at
	/// ([`Wallet::recheck`]): a command that starts on the same tip and
	/// finality baseline needs only [`Wallet::recheck_lineages`]
	/// ([`Wallet::tip_rechecked`]).
	pub(crate) rechecked_at: std::cell::RefCell<Option<RecheckedAt>>,
	/// Every coin given up in a participation the operator refused, voided
	/// or let expire, with the last such participation (`pid state`), as read
	/// at the store's count of such writes ([`Wallet::refused_refreshes`]).
	pub(crate) refused_cache: std::cell::RefCell<Option<(i64, std::collections::HashMap<String, String>)>>,
	/// When [`Wallet::margins`] last checked for a live fee floor after
	/// reading `floor_per_kvb: null` for an asset, bounding refresh rate.
	pub(crate) floor_rechecked: std::cell::RefCell<BTreeMap<AssetId, web_time::Instant>>,
	/// Per-deposit synchronization shared with sibling watchtower handles
	/// opened via [`Wallet::open_sibling`], ordering irreversible broadcast
	/// initiation against concurrent withdrawal or deposit replacement.
	pub(crate) tower_guard: std::sync::Arc<super::tower::TowerGuard>,
}

/// How many reassignments a coin's record has made since a round, board or
/// accumulator batch: one more than the deepest record it spends, as the
/// library's validation counts a coin's `hops`.
pub(crate) fn record_hops(r: &CoinRecord) -> usize {
	match r {
		CoinRecord::Transfer(_) | CoinRecord::Fill(_) => 1 + r.parents().into_iter().map(record_hops).max().unwrap_or(0),
		CoinRecord::Leaf { .. } | CoinRecord::Board(_) | CoinRecord::Accumulator { .. } => 0,
	}
}

/// The most decoded base transactions [`Wallet::base_index`] keeps in memory:
/// past it, the decoded tx cache is cleared while the lightweight output-to-txid
/// map remains complete and reloads individual transactions from SQLite on demand.
const BASE_INDEX_MAX: usize = 4096;

/// The base transactions a wallet stored, by txid, and the transaction that
/// pays each output (its serialisation), newest persisted base first.
#[derive(Default)]
pub(crate) struct BaseIndex {
	txs: std::collections::HashMap<String, Transaction>,
	by_output: std::collections::HashMap<Vec<u8>, String>,
	base_role_txids: std::collections::HashSet<String>,
	scanned: Option<(u64, i64)>,
}

/// The answers of [`CoinRecord::resolve`], a pure function of a record, the
/// transactions it rests on and a policy: by a digest of the record and the
/// transactions, then by the policy, which holds the median time the wallet
/// takes as now.
pub(crate) type Resolved = std::collections::HashMap<[u8; 32], Vec<(WalletPolicy, Result<ValidCoin, arca_covenant::TransferError>)>>;

/// The most answers [`Wallet::resolve`] keeps: past it, it starts again.
const RESOLVED_MAX: usize = 4096;

/// How a client spells, in what the wallet says, its own commands and the
/// prefixes of the texts the wallet hands out (a receive request, a swap
/// offer, a swap acceptance). The default names no command: the wallet
/// says the act ("sync", "an exit", "the wallet's address"), and prefixes
/// its texts `request:`, `swap-offer:` and `swap-accept:`. A command line
/// passes its own name ([`Spelling::command_line`]), so that its notes name
/// its commands (`arca sync`) and its texts carry its prefixes (`arca:`).
/// Whatever their prefix, every wallet reads every text: it tells a request
/// from an offer by what the text holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spelling {
	/// The command line's name, as its commands are run (`arca`); `None`
	/// for a client without one.
	pub commands: Option<String>,
	pub request: String,
	pub offer: String,
	pub accept: String,
}

impl Default for Spelling {
	fn default() -> Spelling {
		Spelling { commands: None, request: "request:".into(), offer: "swap-offer:".into(), accept: "swap-accept:".into() }
	}
}

impl Spelling {
	/// A command line named `name`: its commands in every note (`name sync`),
	/// and texts prefixed `name:`, `name-offer:` and `name-accept:`.
	pub fn command_line(name: &str) -> Spelling {
		Spelling { commands: Some(name.to_string()), request: format!("{}:", name), offer: format!("{}-offer:", name),
			accept: format!("{}-accept:", name) }
	}

	/// `note` with its slots filled: `{sync}` and `{exit}`, the command or the
	/// act; `{address}`, where to send the wallet an on-chain coin.
	pub fn say(&self, note: &str) -> String {
		let command = |c: &str| self.commands.as_ref().map(|n| format!("`{} {}`", n, c));
		note.replace("{sync}", &command("sync").unwrap_or_else(|| "sync".into()))
			.replace("{exit}", &command("exit").unwrap_or_else(|| "an exit".into()))
			.replace("{address}", &command("address").map(|c| format!("an address of {}", c))
				.unwrap_or_else(|| "the wallet's address".into()))
			.replace("{orders}", &command("orders").unwrap_or_else(|| "the reading of the wallet's orders".into()))
			.replace("{offboards}", &command("offboards").unwrap_or_else(|| "the reading of the wallet's offboards".into()))
			.replace("{refresh}", &command("refresh").unwrap_or_else(|| "a refresh".into()))
			.replace("{plan_release}", &command("plan-release").unwrap_or_else(|| "a release of the plan's coin through the next round".into()))
	}

	/// The refresh of coin `leaf` alone in the operator's next round, as it
	/// is asked: on a command line, its command (`arca refresh --leaf
	/// <leaf>`, with `--max-fee-ppm` when an explicit bound was passed); for
	/// a client without one, a refresh naming that coin.
	pub fn refresh_of(&self, leaf: &str, max_fee_ppm: Option<u64>) -> String {
		match (&self.commands, max_fee_ppm) {
			(Some(n), Some(m)) => format!("`{} refresh --leaf {} --max-fee-ppm {}`", n, leaf, m),
			(Some(n), None) => format!("`{} refresh --leaf {}`", n, leaf),
			(None, Some(m)) => format!("a refresh naming coin {} (max_fee_ppm {})", leaf, m),
			(None, None) => format!("a refresh naming coin {}", leaf),
		}
	}
}

/// How long a witness of the operator's signer's record stands before the
/// wallet witnesses it again.
pub const WITNESS_FOR: std::time::Duration = std::time::Duration::from_secs(10);

/// The most heads one witness hands the server: the server's bound.
pub const MAX_WITNESS: usize = 32;

/// The most heads without the signer's signature one witness hands the
/// server: the server's bound.
pub const MAX_UNSIGNED_WITNESS: usize = 4;

/// What the wallet says of an operator with no keeper, and of every coin it
/// receives from one out of round.
pub(crate) const NO_KEEPER: &str = "the operator runs no keeper of its signer's record: a coin received out of round rests on the \
	operator's machine alone until it is refreshed, and a restore of that machine can let its sender spend it twice";

/// How long before a coin's exit date `sync` takes it on the chain once the
/// operator's signer is stopped: three days.
pub const HOME_WINDOW: u32 = 3 * 86_400;

/// From how long before a coin's exit date (its exit deadline, `exit_by`)
/// `sync` asks for the coin's refresh by itself: two days, the free window,
/// where the refresh costs nothing ([`super::round::FREE_WINDOW`]).
pub const REFRESH_FROM: u32 = 2 * 86_400;

/// From how long before a coin's exit date `sync` takes it on the chain
/// unless its refresh has completed, whatever stands in the way: a day.
pub const HOME_FROM: u32 = 86_400;

/// How long before a coin's exit date `sync_schedule` wakes the wallet at
/// least once a day: three days. A sync in each of those days finds the
/// coin once in its refresh window and once in its last day.
pub const SYNC_DAILY: u32 = 3 * 86_400;

/// How long after `sync` last asked for a coin's refresh it asks again,
/// once the operator refused, voided or let expire that refresh: six hours,
/// a quarter of the refresh window (from [`REFRESH_FROM`] to [`HOME_FROM`]
/// before the exit date), so that a refusal early in the window is asked
/// again in it, while the refresh is still free, before the coin goes home
/// at a cost of its exit's fees.
pub const REFUSED_AGAIN: u32 = (REFRESH_FROM - HOME_FROM) / 4;

/// Where the wallet keeps when `sync` last asked for each live coin's
/// refresh: `{leaf id: median time}`.
pub(crate) const REFRESH_ASKED: &str = "refresh_asked";

/// Where the wallet keeps when it handed out each receive request still
/// unpaid: `{owner nonce: median time}`.
pub(crate) const RECEIVE_ASKED: &str = "receive_asked";

/// Where the wallet keeps when each receive request still unpaid lapses, as
/// the request itself says (`until`): `{owner nonce: median time}`. A request
/// with no entry was handed out before requests carried their lapse, and
/// holds the schedule until it is paid or forgotten.
pub(crate) const RECEIVE_UNTIL: &str = "receive_until";

/// Where the wallet keeps the median time its last `sync` ran at: every
/// time the schedule names relative to now is relative to it, so the time
/// stands between syncs and comes due once it passes.
pub(crate) const LAST_SYNC: &str = "last_sync";

/// How long after a step of an exit (its unroll broadcast, a claim
/// refused for its delay with no date known, a claim not yet mined)
/// `sync_schedule` wakes the wallet for the next: two blocks at Sequentia's
/// minute.
pub const EXIT_STEP: u32 = 120;

/// Where the wallet keeps the operator's terms for a take's forfeits, as its
/// `info.fills` last showed them: `{forfeit_window_seconds,
/// round_interval_seconds}`. The schedule times a take's wakes from them.
pub(crate) const FILLS_TERMS: &str = "fills_terms";

/// A take's forfeits are due within the operator's window of its round being
/// built; a wallet that has never read it counts on ten minutes.
pub const DEFAULT_FORFEIT_WINDOW: u32 = 600;

/// Where the wallet keeps the median time it last took the exit steps whose
/// date had come, in `sync` or alone ([`Wallet::sync_exits`]): the steps of
/// an exit under way are timed from it.
pub(crate) const LAST_EXITS: &str = "last_exits";

/// Where the wallet keeps the coins the mailbox says are pending for it
/// (D61): `{leaf id: {transfer_id, asset, value, seen_at, until}}`, each
/// until it comes, is withdrawn, or its transfer can no longer complete.
pub(crate) const PENDING_COINS: &str = "pending_coins";

/// Why the wallet's schedule is a day at most while a coin is pending for
/// it.
pub(crate) const PENDING_NOTE: &str = "a coin is announced by the operator as pending for the wallet: the server shows a transfer \
	that pays it recorded and not yet completed (its sender's post waits for the operator's signer or its keepers), and the coin is \
	read only by sync once it completes, so sync runs at least once a day until it comes, is withdrawn, or the server no longer shows \
	its transfer recorded, whatever the request it pays says. An announcement is the operator's statement, not a payment: the coin \
	is counted nowhere until it comes";

/// Set once the leaves received under requests that named no mailbox key
/// were marked for binding ([`Wallet::unbind_old_receives`]).
pub(crate) const RECEIVES_REBOUND: &str = "receives_rebound";

/// Why the schedule of a wallet that has never synced is due at once.
pub(crate) const NEVER_SYNCED_NOTE: &str = "the wallet has never synced: what is waiting for it (a payment to a request it handed \
	out, a coin pending for it, a coin it holds) is read only by sync, so sync runs now";

/// Why the schedule is due at once while a restore's history is left.
pub(crate) const HISTORY_DUE_NOTE: &str = "coins of a restore's history are left to check (history_left): none of them is \
	counted, deposited with a watchtower or taken home until a sync checks it, a slice at each, so sync runs now until none is left";

/// Why the schedule waits a little while a restore's history is left that
/// no sync can check now.
pub(crate) const HISTORY_WAIT_NOTE: &str = "coins of a restore's history are left to check (history_left), and none can be \
	checked now (the operator does not answer, the last check of them stopped at an error, or every one rests on a transaction out \
	of the chain for now): sync is due again in a minute, until they can";

/// How long after a sync (or the check of a restore's history that stopped
/// at an error, when later) the schedule is due again while a restore's
/// history is left that no sync can check now (seconds).
pub(crate) const HISTORY_RETRY: u32 = 60;

/// How long a receive request lasts, from the median time it was handed
/// out: the acceptance horizon, 27 days. The request carries the median time
/// it lapses at (`until`); a sender refuses to pay it from then, and until
/// then, while it is unpaid, it holds `sync`'s schedule at a day.
pub const REQUEST_HOLDS: u32 = WalletPolicy::DEFAULT_HORIZON;

/// How long `sync` keeps trying to reach the operator, with back-off, before
/// it takes it for unreachable: about a minute. One failed witness decides
/// nothing.
pub const WITNESS_PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);

/// What the wallet says of every coin it holds off the chain: how `sync`
/// keeps it alive.
pub(crate) const SYNC_NOTE: &str = "sync keeps the coin alive by itself: from refresh_from (two days before its exit date, the free \
	window) it asks for the coin's refresh, and from home_from (a day before) it takes the coin on the chain unless the wallet holds \
	its new leaf, whatever stands in the way. Run {sync} at least once a day while the wallet holds a coin off the chain or waits \
	for a payment, whatever next_sync_at says; {exit} takes the coin now";

/// What the wallet says of a coin it gave up for an offboard whose preimage
/// has not come in time.
pub(crate) const OFFBOARD_OVERDUE_NOTE: &str = "the coin was given up for an offboard, and the operator has not given the preimage that \
	opens the offboard's output: sync takes the coin on the chain before the operator could reclaim that output";

/// Why the wallet's schedule is an hour at most while an offboard's preimage
/// has not come.
pub(crate) const OFFBOARD_WAIT_NOTE: &str = "an offboard's forfeits are with the operator and its preimage has not come: sync asks for it \
	every hour, and takes the coins given up for it on the chain at their home date";

/// Why the wallet's schedule is a day at most while it waits for a payment.
pub(crate) const WAITING_NOTE: &str = "the wallet waits for a payment to a receive request it handed out: a coin paid to it is read \
	only by sync, and its sender may have paid with a coin days from its exit date, so sync runs at least once a day until it \
	comes";

/// What the wallet says of a coin it still holds off the chain once the
/// operator's signer is stopped.
pub(crate) const HOME_NOTE: &str = "the operator's signer is stopped: the coin can no longer be paid on or refreshed, and must be \
	exited by its exit date (exit_by, a median time); sync takes it on the chain when that date is within three days, and {exit} takes \
	it now";

/// What the wallet says of a coin it holds off the chain while the operator
/// cannot be reached: its witness fails, or the server does not answer or
/// refuses the wallet.
pub(crate) const UNREACHABLE_NOTE: &str = "the operator cannot be reached now: nothing is taken on the chain for that before the \
	coin's home_from (a day before its exit date, exit_by, median times); from then sync takes the coin on the chain unless its \
	refresh has completed. Run {sync} at least once a day while the wallet holds a coin off the chain; {exit} takes it now";

/// What the wallet says of a coin whose refresh the operator refused.
pub(crate) const REFUSED_NOTE: &str = "the operator refused the coin's last refresh: sync asks again six hours after it last \
	asked, while the coin is in its refresh window (from refresh_from, two days before its exit date, to home_from, a day before), \
	and from home_from takes the coin on the chain unless a refresh has completed; {exit} takes it now";

/// What the wallet says of a coin whose refresh expired at the server.
pub(crate) const EXPIRED_NOTE: &str = "the coin's last refresh expired at the server: its forfeits were not handed over and \
	co-signed by the later of a day after its round was final and the coin's exit date (the wallet did not sync in that time, or \
	the operator's signer or its keepers were away), so the new leaf was never released; sync asks again six hours after it last \
	asked, while the coin is in its refresh window (from refresh_from, two days before its exit date, to home_from, a day before), \
	and from home_from takes the coin on the chain unless a refresh has completed; {exit} takes it now";

/// What the wallet says of a coin whose last refresh ended as `p` says
/// ([`Wallet::refused_refreshes`]): expired, or refused.
pub(crate) fn refusal_note(spelling: &Spelling, p: &str) -> String {
	format!("{} (participation {})", spelling.say(if p.ends_with(" expired") { EXPIRED_NOTE } else { REFUSED_NOTE }), p)
}

/// What the wallet says of a coin whose exit needs a fee coin it does not
/// hold.
pub(crate) const FEE_COIN_MISSING: &str = "this coin cannot come home until the wallet holds an on-chain coin in an asset the node \
	accepts for fees (send one to {address}): its exit takes a fee coin, which the wallet chooses (the moved asset \
	first, where the node takes it)";

/// What the wallet says of the coins `sync` would take home now and cannot,
/// for want of a fee coin ([`Wallet::home_blocked`]).
pub(crate) const HOME_BLOCKED_NOTE: &str = "a coin past its home date (home_from; for a leaf received over Lightning whose claim \
	has had no co-signed answer, its claim's home date, claim_home; after a stop of the operator's signer, three days before its exit \
	date, or at once while it has none) cannot come home until the wallet holds an on-chain coin in an asset the node accepts for \
	fees (one of fee_assets; send one to {address}): its exit takes such a fee coin, sync's attempt to take it home is refused until \
	then, and from the coin's exit date (exit_by) the operator takes it into no round, so its exit is the only way left to it";

/// An asset the node takes for fees that the wallet holds on the chain: its
/// largest coin there, and the fee of 1,000 vbytes in it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FeeHolding {
	pub asset: AssetId,
	pub largest: u64,
	pub per_kvb: u64,
}

/// Why `sync` takes coins home (D57): it cannot have them refreshed.
pub(crate) enum Home {
	/// The operator's signer is stopped, on its own proof: every held coin
	/// within three days of its exit date.
	Stopped,
	/// The operator cannot be reached now, and why: every held coin whose
	/// refresh has not completed a day before its exit date, as below.
	Unreachable(String),
	/// The operator answers: every held coin whose refresh has not
	/// completed a day before its exit date, for whatever reason.
	Answering,
}

/// The dates of a coin held off the chain, median times: its exit date (its
/// exit deadline, three days before its first expiry, or before the service
/// expiry of a board it rests on), and from when `sync` must run daily, asks
/// for its refresh, and takes it home unless refreshed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinDates {
	pub sync_daily_from: u32,
	pub refresh_from: u32,
	pub home_from: u32,
	pub exit_by: u32,
}

impl CoinDates {
	/// The dates of a coin of service expiry `expiry`; none for one whose
	/// expiry is not known yet (a board not in a block).
	pub fn of(expiry: u32) -> Option<CoinDates> {
		if expiry == u32::MAX {
			return None;
		}
		let exit_by = expiry.saturating_sub(WalletPolicy::EXIT_DEADLINE);
		Some(CoinDates {
			sync_daily_from: exit_by.saturating_sub(SYNC_DAILY),
			refresh_from: exit_by.saturating_sub(REFRESH_FROM),
			home_from: exit_by.saturating_sub(HOME_FROM),
			exit_by,
		})
	}

	pub fn json(&self) -> Value {
		json!({"sync_daily_from": self.sync_daily_from, "refresh_from": self.refresh_from, "home_from": self.home_from,
			"exit_by": self.exit_by})
	}
}

/// Where the wallet keeps why the operator could not refresh its coins,
/// as `sync` last found it: `{"since": <median time>, "why"}`. The next
/// `sync` that finds the operator answering removes it: the wallet refuses
/// nothing for good on that ground.
const UNREACHABLE: &str = "operator_unreachable";

/// Where the wallet keeps a rollback of the operator's signer's record it
/// found: `{"at": <the highest entry the record still agrees with>, "why"}`.
pub(crate) const ROLLED_BACK: &str = "operator_rolled_back";

/// The states of a coin the wallet holds, or may still hold, off the chain.
const HELD: [&str; 6] = ["live", "pending", "sending", "offered", "given", "forfeited"];

fn parse<T: FromStr>(what: &str, s: &str) -> Result<T, Error> where T::Err: std::fmt::Display {
	s.parse::<T>().map_err(|e| Error::Parse(format!("{} {:?}: {}", what, s, e)))
}

pub(crate) fn amount(v: &Value, what: &str) -> Result<u64, Error> {
	parse(what, v.as_str().ok_or_else(|| Error::Parse(format!("{} is missing", what)))?)
}

/// How many times its relay floor the operator builds every reserve on a
/// new leaf's path to hold, when its node accepts the leaf's asset for fees:
/// the specification's cover for a fourfold rise in the floor. A round's
/// published fee-rate rule carries at least this multiple
/// ([`check_reserve_rule`]).
pub const RESERVE_MULTIPLE: u64 = 4;

/// How many times its own node's relay floor now every reserve on a new
/// leaf's path must still hold for the wallet to take the leaf: three. The
/// operator built the reserves at [`RESERVE_MULTIPLE`] times its floor,
/// earlier and often at another node, and publishes that floor with the
/// batch; the floor is a reading of a moving input, so the wallet takes the
/// batch while its own floor now is at most a third above the published one
/// (on the testnet it rose 0.7 % in the minutes a round was held), and so
/// keeps at least three times its floor now of the fourfold cover. Beyond
/// that the round cannot satisfy it, and it declines it.
pub const RESERVE_KEPT: u64 = 3;

/// How many times its own node's relay floor now the wallet asks each
/// reserve on a new leaf's path to pay, node by node: once, so that every
/// spend on the path pays its own way out at the floor it reads now, under a
/// fixed rule as under a fee-rate one. A fee-rate rule is bound beyond that
/// by [`check_reserve_rule`].
pub const RESERVE_COVER: u64 = 1;

/// The least reserve the wallet accepts on each node and entry of a new
/// leaf's path, given the node's relay floor in the leaf's asset now (`None`
/// when the node does not accept the asset for fees): [`RESERVE_COVER`]
/// times that floor for each spend, or one atom.
pub fn reserve_floor(floor_per_kvb: Option<u64>) -> arca_covenant::ReserveFloor {
	match floor_per_kvb {
		Some(f) => arca_covenant::ReserveFloor::FeeRate { floor_per_kvb: f, multiple: RESERVE_COVER },
		None => arca_covenant::ReserveFloor::Atoms(1),
	}
}

/// Refuses a batch whose published fee-rate rule keeps less than the wallet
/// accepts: a multiple below [`RESERVE_MULTIPLE`], which every operator
/// builds at, or, where the wallet's node accepts the asset (`floor_per_kvb`
/// is its floor now), a published floor so far below it that the reserves
/// hold less than [`RESERVE_KEPT`] times the wallet's floor
/// (`published floor × multiple < RESERVE_KEPT × floor now`). The batch is
/// rebuilt from the published rule, so its reserves are what the rule gives
/// and hold at least that. A fixed rule (the operator's node did not accept
/// the asset) is judged node by node ([`reserve_floor`]).
pub fn check_reserve_rule(rule: arca_covenant::ReserveRule, floor_per_kvb: Option<u64>) -> Result<(), String> {
	let arca_covenant::ReserveRule::FeeRate { floor_per_kvb: built, multiple } = rule else { return Ok(()) };
	if multiple < RESERVE_MULTIPLE {
		return Err(format!("the batch's reserves are built at {} times a floor of {} per 1,000 vB; every operator builds them at {} times its \
			floor", multiple, built, RESERVE_MULTIPLE));
	}
	if let Some(now) = floor_per_kvb {
		if (built as u128) * (multiple as u128) < (now as u128) * (RESERVE_KEPT as u128) {
			return Err(format!("the batch's reserves are built at {} times a floor of {} per 1,000 vB, which keeps less than {} times the \
				wallet's node's floor of {} per 1,000 vB now: the wallet takes a batch whose floor its own is at most a third above",
				multiple, built, RESERVE_KEPT, now));
		}
	}
	Ok(())
}

/// The least reserve the wallet accepts on the path of a new leaf of a batch
/// built by `rule`, given its node's floor in the leaf's asset now (`None`
/// when the node does not accept the asset for fees): [`reserve_floor`],
/// once the rule passes [`check_reserve_rule`]. It bounds what the wallet
/// signs for a leaf; a leaf it signs nothing for (in a round that is final
/// and released) is taken whatever its reserves
/// (`Wallet::take_unsigned`).
pub fn round_leaf_floor(rule: arca_covenant::ReserveRule, floor_per_kvb: Option<u64>) -> Result<arca_covenant::ReserveFloor, String> {
	check_reserve_rule(rule, floor_per_kvb)?;
	Ok(reserve_floor(floor_per_kvb))
}

/// Whether `refusal`, the wallet's refusal of a new leaf a round gives it,
/// is of the leaf's reserves: one on a node, the entry or an accumulator
/// slot's exit below [`reserve_floor`], or a published rule below
/// [`check_reserve_rule`]. The reserves are the round's and stay as built,
/// and once each pays its spend at the wallet's floor now a refusal means the
/// floor rose more than the published multiple since the build: the round
/// cannot cure it, and the wallet declines it at once
/// ([`super::Wallet::refused_round`]). A refusal of anything else the
/// operator serves (a published tree, a status) is asked again at the next
/// sync: an honest answer completes the round.
pub fn is_reserve_refusal(refusal: &str) -> bool {
	["holds a reserve of", "the reserve of the slot's exit is", "the batch's reserves are built at"].iter().any(|m| refusal.contains(m))
}

/// What a refusal of a reserve on a new leaf's path says beside the level and
/// the amounts: the floor and multiple the batch was built at, and the
/// wallet's floor now.
pub(crate) fn reserve_context(rule: arca_covenant::ReserveRule, floor_per_kvb: Option<u64>) -> String {
	let built = match rule {
		arca_covenant::ReserveRule::FeeRate { floor_per_kvb, multiple } =>
			format!("the batch was built at {} times a floor of {} per 1,000 vB", multiple, floor_per_kvb),
		arca_covenant::ReserveRule::Fixed { node, entry } => format!("the batch was built with fixed reserves ({} a node, {} an entry)", node, entry),
	};
	match floor_per_kvb {
		Some(f) => format!("{}; the wallet's node asks {} per 1,000 vB of this asset now, and the reserves no longer pay the leaf's way out \
			at it", built, f),
		None => built,
	}
}

/// A coin record's kind, as the store names it, and as the server does: a
/// round's leaf is `batch` whichever kind of batch holds it.
pub(crate) fn kind_of(record: &CoinRecord) -> &'static str {
	match record {
		CoinRecord::Leaf { .. } | CoinRecord::Accumulator { .. } => "batch",
		CoinRecord::Transfer(_) => "transfer",
		CoinRecord::Board(_) => "board",
		CoinRecord::Fill(_) => "fill",
	}
}

/// The owner key and nonce a coin record names for its coin.
pub(crate) fn owner_of(record: &CoinRecord) -> (XOnlyPublicKey, [u8; 32]) {
	match record {
		CoinRecord::Leaf { record, .. } => (record.owner, record.owner_nonce),
		CoinRecord::Accumulator { record, .. } => (record.owner, record.owner_nonce),
		CoinRecord::Transfer(t) => (t.leaf.owner, t.leaf.owner_nonce),
		CoinRecord::Board(b) => (b.owner, b.owner_nonce),
		// A fill's coin: a record whose order names no order names the NUMS
		// point, which no coin validates under.
		CoinRecord::Fill(_) => record.owner().unwrap_or((arca_covenant::taptree::nums(), [0; 32])),
	}
}

/// The leaf salt named directly in `record`, when it is not derived from a fill.
pub(crate) fn salt_of(record: &CoinRecord) -> Option<[u8; 32]> {
	match record {
		CoinRecord::Leaf { record, .. } => Some(record.salt()),
		CoinRecord::Accumulator { record, .. } => Some(record.salt()),
		CoinRecord::Transfer(t) => Some(t.leaf.salt()),
		CoinRecord::Board(b) => Some(b.salt()),
		CoinRecord::Fill(f) => match f.leaf {
			arca_covenant::transfer::FillLeaf::New(l) => Some(l.salt()),
			arca_covenant::transfer::FillLeaf::Credit { .. } | arca_covenant::transfer::FillLeaf::Rest { .. } => None,
		},
	}
}

/// The direction of a coin's `htlc-1` leaf, when it is one.
pub(crate) fn htlc_of(record: &CoinRecord) -> Option<arca_covenant::HtlcDirection> {
	htlc_terms_of(record).map(|t| t.direction)
}

/// The terms of a coin's `htlc-1` leaf, when it is one.
pub(crate) fn htlc_terms_of(record: &CoinRecord) -> Option<arca_covenant::HtlcTerms> {
	match record {
		CoinRecord::Leaf { record, .. } => record.htlc,
		CoinRecord::Accumulator { record, .. } => record.htlc,
		CoinRecord::Transfer(t) => t.leaf.htlc,
		CoinRecord::Board(_) | CoinRecord::Fill(_) => None,
	}
}

/// Every output a coin rests on: the batch output of each batch leaf and each
/// board output in its record, from the coin up.
pub(crate) fn base_outputs(record: &CoinRecord, out: &mut Vec<TxOut>) -> Result<(), Error> {
	match record {
		CoinRecord::Leaf { record, .. } => {
			out.push(record.branch().map_err(|e| Error::Refused(e.to_string()))?.batch_output().txout());
		},
		CoinRecord::Accumulator { record, .. } => {
			out.push(record.batch_output().map_err(|e| Error::Refused(e.to_string()))?.txout());
		},
		CoinRecord::Board(b) => out.push(b.output().txout()),
		CoinRecord::Transfer(_) | CoinRecord::Fill(_) => {
			for p in record.parents() {
				base_outputs(p, out)?;
			}
		},
	}
	Ok(())
}

/// How long the operator serves a board, and every coin resting on it, from
/// the median time of the block that confirms the board: a batch's lifetime,
/// 28 days, so a board carries the dates a batch made then would have
/// (`info.boards`). Its exit deadline is three days before
/// ([`WalletPolicy::EXIT_DEADLINE`]): up to it the operator co-signs spends
/// of a coin resting on the board and takes it into a refresh; after it, the
/// wallet takes the coin on the chain; from the expiry the operator may bring
/// the coin's lineage on the chain.
pub const BOARD_LIFETIME: u32 = 28 * 86_400;

/// The profile of the batches a coin rests on, for people (developer mode):
/// `issuer-operated` when a sweep above it can only burn (its asset's issuer
/// runs that batch, minting its refresh liquidity and destroying it at
/// expiry), `open` when it rests on batches whose sweeps pay the operator,
/// none when it rests on boards alone.
pub(crate) fn batch_profile(record: &CoinRecord) -> Option<&'static str> {
	match record {
		CoinRecord::Leaf { record, .. } => Some(if record.burn { "issuer-operated" } else { "open" }),
		CoinRecord::Accumulator { record, .. } => Some(if record.burn { "issuer-operated" } else { "open" }),
		CoinRecord::Board(_) => None,
		CoinRecord::Transfer(_) | CoinRecord::Fill(_) => {
			let all: Vec<&'static str> = record.parents().into_iter().filter_map(batch_profile).collect();
			if all.contains(&"issuer-operated") {
				Some("issuer-operated")
			} else {
				all.first().copied()
			}
		},
	}
}

/// Whether `record`'s lineage holds a board.
pub(crate) fn rests_on_board(record: &CoinRecord) -> bool {
	match record {
		CoinRecord::Board(_) => true,
		CoinRecord::Leaf { .. } | CoinRecord::Accumulator { .. } => false,
		CoinRecord::Transfer(_) | CoinRecord::Fill(_) => record.parents().into_iter().any(rests_on_board),
	}
}

/// What the re-check finds of one coin.
enum Checked {
	/// It holds, in this state, with this note.
	Holds(&'static str, String),
	/// It waits (`pending`), with this note: a board it is, or rests on, is
	/// spent on the chain ([`arca_covenant::transfer::TransferError::BoardSpent`]).
	BoardSpent(String),
	/// A base the chain holds fails the wallet's checks, for this reason.
	Fails(String),
	/// A base is out of the chain while an input of it is spent by another
	/// transaction that is final; it returns only if the parent chain takes
	/// that one out.
	Lost(Txid),
}

/// A coin the wallet has checked against the chain.
pub(crate) struct Assessed {
	pub valid: ValidCoin,
	/// The rounds and boards it rests on, with where each stands.
	pub bases: Vec<(Transaction, Finality)>,
}

impl Assessed {
	pub fn all_final(&self) -> bool {
		self.bases.iter().all(|(_, f)| f.is_final())
	}

	/// Why the coin is not spendable yet, for people; empty when it is.
	pub fn waiting(&self) -> String {
		self.bases.iter().filter(|(_, f)| !f.is_final())
			.map(|(t, f)| format!("{} is {}", t.txid(), f.word())).collect::<Vec<_>>().join("; ")
	}

	pub fn lowest_height(&self) -> u64 {
		self.bases.iter().filter_map(|(_, f)| f.height()).min().unwrap_or(0)
	}
}

impl Wallet {
	// -----------------------------------------------------------------------
	// Creating and opening
	// -----------------------------------------------------------------------

	/// Creates a wallet in `datadir`: a new mnemonic unless one is given, the
	/// node's chain, and the server's operator key, pinned. Refuses a node that
	/// does not validate its anchors, and a server on another chain.
	pub fn create(datadir: &Path, mnemonic: Option<&str>, cfg: Config) -> Result<Wallet, Error> {
		if datadir.join(DB_FILE).exists() {
			return Err(Error::Refused(format!("{} already holds a wallet", datadir.display())));
		}
		std::fs::create_dir_all(datadir).map_err(|e| Error::Io(format!("{}: {}", datadir.display(), e)))?;
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			let _ = std::fs::set_permissions(datadir, std::fs::Permissions::from_mode(0o700));
		}
		let mnemonic = match mnemonic {
			Some(m) => bip39::Mnemonic::from_str(m).map_err(|e| Error::Parse(format!("the mnemonic: {}", e)))?,
			None => bip39::Mnemonic::generate(12).map_err(|e| Error::Keys(e.to_string()))?,
		};
		let pins = Self::pins(&cfg)?;
		write_private(&datadir.join(MNEMONIC_FILE), &mnemonic.to_string())?;
		if let Some(p) = &cfg.node_password {
			write_private(&datadir.join(NODE_PASSWORD_FILE), p)?;
		}
		let store = Store::open(&datadir.join(DB_FILE))?;
		set_private(&datadir.join(DB_FILE))?;
		Self::write_pins(&store, &cfg, pins)?;
		drop(store);
		Wallet::open(datadir)
	}

	/// Creates a wallet in a store the program opened itself, with no
	/// directory and no file: a browser worker's, whose page holds the
	/// mnemonic and hands it over on every open ([`Wallet::open_in`]). The
	/// checks are those of [`Wallet::create`]. The store keeps no mnemonic,
	/// only the wallet's mailbox key, so that an open with another mnemonic
	/// is refused.
	pub fn create_in(store: Store, mnemonic: &str, cfg: Config) -> Result<Wallet, Error> {
		if store.meta("genesis")?.is_some() {
			return Err(Error::Refused("this store already holds a wallet".into()));
		}
		let mnemonic = bip39::Mnemonic::from_str(mnemonic).map_err(|e| Error::Parse(format!("the mnemonic: {}", e)))?.to_string();
		let pins = Self::pins(&cfg)?;
		let coin_type = if pins.chain_name == "sequentia" { 0 } else { 1 };
		let keys = Keys::new(&mnemonic, cfg.account, coin_type)?;
		let node_password = cfg.node_password.clone();
		Self::write_pins(&store, &cfg, pins)?;
		store.set_meta("mailbox_key", &keys.mailbox()?.x_only_public_key().0.to_string())?;
		Wallet::open_in(store, &mnemonic, node_password)
	}

	/// What [`Wallet::create`] pins, read from the node and the server.
	fn pins(cfg: &Config) -> Result<Pins, Error> {
		let chain = ChainSource::new(&cfg.node_url, cfg.node_user.as_deref(), cfg.node_password.as_deref(), cfg.node_cookie.as_deref());
		if !chain.validates_anchors()? {
			return Err(Error::Refused("the node does not validate its anchors against the parent chain (-validateanchor): \
				without that it has no notion of finality".into()));
		}
		let genesis = chain.genesis()?;
		let chain_name = chain.chain_name()?;
		if cfg.offline {
			return Self::pins_of_record(cfg, &chain, genesis.to_string(), chain_name);
		}
		let server = ServerClient::new(&cfg.server)?;
		let info = server.info()?;
		// A server joined from its registry record is the record's operator,
		// on the record's chain, with the record's keepers, or nothing is
		// pinned: the very `info` the pins come from is the one checked.
		if let Some(e) = &cfg.expect {
			e.check(&info)?;
		}
		let server_genesis = info["genesis_hash"].as_str().unwrap_or("");
		if server_genesis != genesis.to_string() {
			return Err(Error::Refused(format!("the server serves the chain of genesis {}; the node is on {}", server_genesis, genesis)));
		}
		let operator: XOnlyPublicKey = parse("the operator key", info["operator"].as_str().unwrap_or(""))?;
		Self::check_delays(cfg)?;
		let keepers = Self::keepers_of(&info)?.to_string();
		let tip = chain.tip()?;
		let anchor_depth = info["finality"]["anchor_depth"].as_u64().map(|d| d.to_string()).unwrap_or_default();
		Ok(Pins { genesis: genesis.to_string(), chain_name, operator: operator.to_string(), keepers, tip_height: tip.height, tip_hash: tip.hash.to_string(),
			anchor_depth })
	}

	/// What [`Wallet::create`] pins with [`Config::offline`]: the operator
	/// key, its chain and its keepers from the record ([`Config::expect`]),
	/// the chain and its tip from the node; no anchor depth, which only the
	/// operator's `info` publishes, so the wallet keeps its own default.
	fn pins_of_record(cfg: &Config, chain: &ChainSource, genesis: String, chain_name: String) -> Result<Pins, Error> {
		let e = cfg.expect.as_ref().ok_or_else(|| Error::Refused("a wallet is created offline only from an operator's signed record".into()))?;
		if e.genesis != genesis {
			return Err(Error::Refused(format!("the record names the chain of genesis {}; the node is on {}", e.genesis, genesis)));
		}
		Self::check_delays(cfg)?;
		let keepers = Self::keepers_of(&json!({"keepers": {"keys": e.keepers.0, "required": e.keepers.1}}))?.to_string();
		let tip = chain.tip()?;
		Ok(Pins { genesis, chain_name, operator: e.operator.to_string(), keepers, tip_height: tip.height, tip_hash: tip.hash.to_string(),
			anchor_depth: String::new() })
	}

	/// Refuses exit delays a wallet cannot ask for or accept.
	fn check_delays(cfg: &Config) -> Result<(), Error> {
		for (what, d) in [("asked", cfg.exit_delay_units), ("least", cfg.min_exit_delay_units), ("most", cfg.max_exit_delay_units)] {
			RelativeTime::from_units(d).map_err(|e| Error::Refused(format!("the {} exit delay: {}", what, e)))?;
		}
		if !(cfg.min_exit_delay_units..=cfg.max_exit_delay_units).contains(&cfg.exit_delay_units) {
			return Err(Error::Refused("the exit delay asked for is outside the bounds the wallet accepts".into()));
		}
		Ok(())
	}

	/// Writes the pins in one transaction, the genesis last. A store that holds
	/// the genesis reads as a wallet (`open_in`, the wasm `arcaWalletExists`):
	/// written one key at a time, a join stopped between the genesis and the
	/// operator left a store that read as a wallet and would never open
	/// ("operator is not set"), and that no create would replace.
	fn write_pins(store: &Store, cfg: &Config, pins: Pins) -> Result<(), Error> {
		let meta = [
			("server", cfg.server.clone()), ("node_url", cfg.node_url.clone()),
			("node_user", cfg.node_user.clone().unwrap_or_default()),
			("node_cookie", cfg.node_cookie.clone().unwrap_or_default()),
			("account", cfg.account.to_string()), ("exit_delay_units", cfg.exit_delay_units.to_string()),
			("min_exit_delay_units", cfg.min_exit_delay_units.to_string()), ("max_exit_delay_units", cfg.max_exit_delay_units.to_string()),
			("chain_name", pins.chain_name), ("operator", pins.operator),
			("keepers", pins.keepers), (ANCHOR_DEPTH_META, pins.anchor_depth),
			("birthday", pins.tip_height.to_string()), ("tip_height", pins.tip_height.to_string()), ("tip_hash", pins.tip_hash),
			("genesis", pins.genesis),
		];
		store.set_metas(&meta)
	}

	/// Opens the wallet in `datadir`. Contacts neither node nor server.
	pub fn open(datadir: &Path) -> Result<Wallet, Error> {
		let db = datadir.join(DB_FILE);
		if !db.exists() {
			return Err(Error::Refused(format!("{} holds no wallet; create one first", datadir.display())));
		}
		let store = Store::open(&db)?;
		set_private(&db)?;
		// The node's password, from its own file; a store that still holds it
		// gives it up to that file.
		let password_file = datadir.join(NODE_PASSWORD_FILE);
		if let Some(p) = store.meta("node_password")?.filter(|v| !v.is_empty()) {
			write_private(&password_file, &p)?;
			store.set_meta("node_password", "")?;
		}
		let node_password = match std::fs::read_to_string(&password_file) {
			Ok(p) => Some(p.trim_end_matches(['\r', '\n']).to_string()),
			Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
			Err(e) => return Err(Error::Io(format!("{}: {}", password_file.display(), e))),
		};
		let mnemonic = std::fs::read_to_string(datadir.join(MNEMONIC_FILE))
			.map_err(|e| Error::Io(format!("{}: {}", datadir.join(MNEMONIC_FILE).display(), e)))?;
		let w = Self::assemble(datadir.to_path_buf(), store, mnemonic.trim(), node_password)?;
		w.clear_stray_history_ids()?;
		Ok(w)
	}

	/// Opens another handle to this wallet's store on disk, with its own SQLite
	/// connection and chain source, keeping this wallet's spelling and witness
	/// patience. Used by `arca watchtower serve` so periodic passes run alongside
	/// HTTP requests without sharing a store connection or blocking them on node
	/// RPC scans.
	pub fn open_sibling(&self) -> Result<Wallet, Error> {
		if self.datadir.as_os_str().is_empty() {
			return Err(Error::Store("cannot open a sibling handle for an in-memory wallet".into()));
		}
		let mut w = Wallet::open(&self.datadir)?;
		w.spell(self.spelling.clone());
		w.witness_patience = self.witness_patience;
		w.tower_guard = self.tower_guard.clone();
		Ok(w)
	}

	/// Opens the wallet a store holds ([`Wallet::create_in`]), with the
	/// mnemonic the program holds and the node's password, if the node needs
	/// one. Refuses a store that holds no wallet, and a mnemonic whose
	/// mailbox key is not the one the store was made with. Contacts neither
	/// node nor server.
	pub fn open_in(store: Store, mnemonic: &str, node_password: Option<String>) -> Result<Wallet, Error> {
		if store.meta("genesis")?.is_none() {
			return Err(Error::Refused("this store holds no wallet; create one first".into()));
		}
		let w = Self::assemble(PathBuf::new(), store, mnemonic.trim(), node_password)?;
		match w.store.meta("mailbox_key")? {
			Some(k) if k == w.keys.mailbox()?.x_only_public_key().0.to_string() => {
				w.clear_stray_history_ids()?;
				Ok(w)
			},
			Some(_) => Err(Error::Refused("this store holds the wallet of another mnemonic".into())),
			None => Err(Error::Refused("this store names no mailbox key, so it cannot tell whether the mnemonic is its own".into())),
		}
	}

	/// The wallet over an open store, its keys from `mnemonic`.
	fn assemble(datadir: PathBuf, store: Store, mnemonic: &str, node_password: Option<String>) -> Result<Wallet, Error> {
		let get = |k: &str| -> Result<String, Error> { store.meta(k)?.ok_or_else(|| Error::Store(format!("{} is not set", k))) };
		let opt = |k: &str| -> Result<Option<String>, Error> { Ok(store.meta(k)?.filter(|v| !v.is_empty())) };
		let cfg = Config {
			server: get("server")?, node_url: get("node_url")?,
			node_user: opt("node_user")?, node_password, node_cookie: opt("node_cookie")?,
			account: parse("account", &get("account")?)?,
			exit_delay_units: parse("exit delay", &get("exit_delay_units")?)?,
			min_exit_delay_units: parse("exit delay", &get("min_exit_delay_units")?)?,
			max_exit_delay_units: parse("exit delay", &get("max_exit_delay_units")?)?,
			expect: None, offline: false,
		};
		let genesis = Chain::new(parse("the genesis hash", &get("genesis")?)?);
		let operator = parse("the operator key", &get("operator")?)?;
		let chain_name = get("chain_name")?;
		let coin_type = if chain_name == "sequentia" { 0 } else { 1 };
		let keys = Keys::new(mnemonic, cfg.account, coin_type)?;
		let chain = ChainSource::new(&cfg.node_url, cfg.node_user.as_deref(), cfg.node_password.as_deref(), cfg.node_cookie.as_deref());
		// The blocks earlier sessions' searches read, so this one reads only
		// those it has not seen ([`Wallet::keep_chain_seen`]).
		chain.see_kept(&store.chain_seen()?);
		// The wallet's own floor under the anchor depth, set before anything
		// of the operator's is followed: no `info`, kept or read, takes the
		// depth under it.
		chain.set_anchor_floor(super::chain::anchor_floor_of(&chain_name, opt(ANCHOR_FLOOR_META)?.and_then(|d| d.parse().ok())));
		// The operator's anchor depth as last read, until its `info` is read
		// again ([`Self::server_info`]).
		chain.follow_anchor_depth(opt(ANCHOR_DEPTH_META)?.and_then(|d| d.parse().ok()));
		let server = ServerClient::new(&cfg.server)?;
		Ok(Wallet { datadir, store, keys, chain, server, genesis, operator, cfg, secp: Secp256k1::new(),
			witnessed: std::cell::RefCell::new(None), witness_patience: WITNESS_PATIENCE, pass: Default::default(), change_in_flight: Default::default(),
			spelling: Spelling::default(), adopting: std::cell::Cell::new(false), locking: std::cell::Cell::new(false), quoting: Default::default(), quote_frees: Default::default(), pay_from: Default::default(), lock_until: Default::default(), exit_watch: Default::default(),
			exits_done: Default::default(), slice: Default::default(), statuses_read: Default::default(), trees_read: Default::default(), read_ahead: Default::default(), resolved: Default::default(), rechecked_at: Default::default(), refused_cache: Default::default(), floor_rechecked: Default::default(), base_index: Default::default(), roots_cache: Default::default(),
			unlock_cache: Default::default(), expiry_cache: Default::default(), towers_one_at_a_time: Default::default(),
			tower_guard: Default::default() })
	}

	/// Keeps in the store the blocks the chain's searches read since it last
	/// did, and drops those the bound leaves out
	/// ([`super::chain::ChainSource::seen_to_keep`]): a new session of the
	/// wallet (a page reloaded, a command run again) reads only the blocks
	/// it has not seen. Run after each command.
	pub fn keep_chain_seen(&self) -> Result<(), Error> {
		let (rows, below) = self.chain.seen_to_keep();
		self.store.keep_chain_seen(&rows, below)
	}

	/// Refreshes the node's tip if needed and returns a stalled-tip warning
	/// (or recovery notice) when the tip has stayed unchanged for at least
	/// `warn_after`. Returns `None` when the node cannot be reached so RPC
	/// outages are not misreported as a stalled chain tip.
	pub fn check_tip_stall(
		&self,
		warn_after: std::time::Duration,
		repeat_every: std::time::Duration,
	) -> Option<super::chain::TipStallNotice> {
		if self.chain.tip().is_err() {
			return None;
		}
		self.chain.take_tip_stall_notice(warn_after, repeat_every)
	}

	/// Whether the wallet asks for `vtxo-2` leaves for itself: in a refresh,
	/// for its change and in its receive requests ([`Wallet::leaf_template`]).
	pub(crate) fn asks_vtxo2(&self) -> bool {
		matches!(self.store.meta(LEAF_TEMPLATE), Ok(Some(t)) if t == "vtxo-2")
	}

	/// The template of the wallet's own new leaves, after setting it to `set`
	/// when given: `vtxo-1`, whose collaborative path is tapscript, or
	/// `vtxo-2`, whose collaborative path is the Simplicity program
	/// `arca/collab-2`, which also binds the coin's index and the inputs its
	/// signers name. Both exit alike. A leaf of a supervised asset is a
	/// landing leaf whatever is set ([`Wallet::landing_rule`]). Coins already held keep their template
	/// until they are refreshed.
	pub fn leaf_template(&mut self, set: Option<&str>) -> Result<Value, Error> {
		if let Some(t) = set {
			match t {
				"vtxo-1" | "vtxo-2" => self.store.set_meta(LEAF_TEMPLATE, t)?,
				_ => return Err(Error::Refused(format!("template {:?}: the wallet's own leaves are vtxo-1 or vtxo-2", t))),
			}
		}
		let t = if self.asks_vtxo2() { "vtxo-2" } else { "vtxo-1" };
		Ok(json!({"leaf_template": t}))
	}

	/// Whether the wallet trades only when every checkpoint of the trade has
	/// its owner's exit, after setting it to `set` when given
	/// ([`arca_covenant::checkpoint`]). With it on, a swap or a fill whose
	/// operator does not offer the exit (`info.checkpoint_exit`), whose other
	/// side does not ask for it or read the record format it makes, or one of
	/// whose coins cannot have it, is refused before anything is signed:
	/// such a trade would leave the wallet's given coin, should the trade
	/// die, in a checkpoint only it and the operator can spend. Off by
	/// default; a default-mode wallet sets it.
	pub fn require_checkpoint_exit(&mut self, set: Option<bool>) -> Result<Value, Error> {
		if let Some(on) = set {
			self.store.set_meta(REQUIRE_CHECKPOINT_EXIT, if on { "1" } else { "" })?;
		}
		Ok(json!({"require_checkpoint_exit": self.requires_checkpoint_exit()}))
	}

	pub(crate) fn requires_checkpoint_exit(&self) -> bool {
		matches!(self.store.meta(REQUIRE_CHECKPOINT_EXIT), Ok(Some(v)) if v == "1")
	}

	/// The binding of the leaf whose key is `key` to the wallet's mailbox
	/// key: the mailbox key, and `key`'s signature over the binding
	/// ([`super::client::mailbox_binding_digest`]), each hex. The server
	/// re-serves a bound leaf, with every way it was given up, to whoever
	/// proves the mailbox key: what a wallet restored from its mnemonic reads
	/// ([`Wallet::restore`]). It authorises nothing else.
	pub(crate) fn binding(&self, key: &Keypair) -> Result<(String, String), Error> {
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let owner = key.x_only_public_key().0;
		let proof = sign(key, &super::client::mailbox_binding_digest(&self.genesis, &self.operator, &owner, &mailbox));
		Ok((hex(&mailbox.serialize()), hex(proof.as_ref())))
	}

	/// Binds every coin the wallet holds or held that is not known to be
	/// bound to its mailbox key (one kept before the wallet named the key), so
	/// that a restore from the mnemonic finds it: a few calls of at most
	/// [`super::client::MAX_BINDINGS`]. What the server answers for each key
	/// is kept: bound to the wallet's key, or not to be bound (the server
	/// knows no leaf of the key, or it is bound to another mailbox, which is
	/// recorded as a refusal). Returns how many were bound.
	pub(crate) fn bind_unbound(&mut self) -> Result<Value, Error> {
		self.unbind_old_receives()?;
		let coins = self.store.unbound_coins()?;
		let mine = hex(&self.keys.mailbox()?.x_only_public_key().0.serialize());
		let (mut bound, mut unknown) = (0, vec![]);
		for chunk in coins.chunks(super::client::MAX_BINDINGS) {
			let mut bindings = vec![];
			for c in chunk {
				let key = self.coin_key(&c.owner_nonce)?;
				let (mailbox, proof) = self.binding(&key)?;
				bindings.push(json!({"owner": hex(&key.x_only_public_key().0.serialize()), "mailbox": mailbox, "proof": proof}));
			}
			// Each binding is signed by its coin's key: a hand-over
			// ([`Self::hand_over`]).
			let answer = self.hand_over("bind_mailbox", &json!({"bindings": bindings}))?;
			let shown = answer["bound"].as_array().cloned().unwrap_or_default();
			for (c, b) in chunk.iter().zip(bindings.iter()) {
				let at = shown.iter().find(|x| x["owner"] == b["owner"]).map(|x| x["mailbox"].clone()).unwrap_or(Value::Null);
				match at.as_str() {
					Some(m) if m == mine => {
						self.store.set_bound(&c.leaf_id, true)?;
						bound += 1;
					},
					Some(other) => {
						self.store.set_bound(&c.leaf_id, false)?;
						self.store.refused(&format!("the binding of coin {}", c.leaf_id), &format!("the server holds the key of coin {} bound to \
							mailbox {}, not this wallet's: a restore from the mnemonic does not find it there", c.leaf_id, other))?;
						unknown.push(c.leaf_id.clone());
					},
					None => {
						self.store.set_bound(&c.leaf_id, false)?;
						unknown.push(c.leaf_id.clone());
					},
				}
			}
		}
		Ok(json!({"bound": bound, "not_bound": unknown}))
	}

	/// Once per store: every leaf received over Lightning under a request
	/// that named no mailbox key is marked not known to be bound, so the next
	/// `bind_unbound` binds it. A store kept by an older wallet marked every
	/// coin it kept bound, that leaf included, though its request named no
	/// mailbox and the server never bound it; unbound, a restore from the
	/// mnemonic would not find it before its claim.
	fn unbind_old_receives(&self) -> Result<(), Error> {
		if self.store.meta(RECEIVES_REBOUND)?.is_some() {
			return Ok(());
		}
		for rec in self.receives()?.values() {
			if rec["request"].is_null() || !rec["request"]["mailbox"].is_null() {
				continue;
			}
			let Ok(nonce) = unhex32(rec["nonce"].as_str().unwrap_or("")) else { continue };
			if let Some(leaf) = self.store.nonce(&nonce)?.and_then(|n| n.leaf_id) {
				self.store.clear_bound(&leaf)?;
			}
		}
		self.store.set_meta(RECEIVES_REBOUND, "1")
	}

	/// Spells what the wallet says from now on as `s` says ([`Spelling`]).
	pub fn spell(&mut self, s: Spelling) {
		self.spelling = s;
	}

	/// The requests the wallet made of its node since it was opened (a batch
	/// of calls is one), and the reads its chain source answered from what it
	/// kept for the view they were read in ([`super::chain`]).
	pub fn node_calls(&self) -> (u64, u64) {
		self.chain.calls()
	}

	/// The scans of the node's set of unspent outputs the wallet's chain
	/// source made, and the scripts' answers it carried into a later view
	/// instead ([`ChainSource::scans`]).
	pub fn node_scans(&self) -> (u64, u64) {
		self.chain.scans()
	}

	pub fn mnemonic_path(&self) -> PathBuf {
		self.datadir.join(MNEMONIC_FILE)
	}

	// -----------------------------------------------------------------------
	// Policies
	// -----------------------------------------------------------------------

	/// The chain's median time at the tip: what the wallet takes as now.
	pub(crate) fn now(&self) -> Result<MedianTime, Error> {
		MedianTime::from_consensus(self.chain.tip()?.median_time).map_err(|e| Error::Node(e.to_string()))
	}

	pub(crate) fn delay(units: u16) -> RelativeTime {
		RelativeTime::from_units(units).expect("checked when the wallet was created")
	}

	pub(crate) fn exit_delay(&self) -> RelativeTime {
		Self::delay(self.cfg.exit_delay_units)
	}

	/// The policy for accepting a leaf from a round, at `now`. On the main
	/// chain (`sequentia`) it accepts only batches without a sweep, whose
	/// coins nobody can take from a holder who stays away
	/// ([`WalletPolicy::no_sweep`]); elsewhere it accepts both kinds.
	pub(crate) fn accept_policy(&self, now: MedianTime) -> WalletPolicy {
		let base = if self.refuses_sweep() {
			WalletPolicy::no_sweep(self.genesis, self.operator, now)
		} else {
			WalletPolicy::new(self.genesis, self.operator, now)
		};
		WalletPolicy {
			min_exit_delay: Self::delay(self.cfg.min_exit_delay_units),
			max_exit_delay: Self::delay(self.cfg.max_exit_delay_units),
			..base
		}
	}

	/// Whether the wallet refuses a batch with a sweep: on the main chain,
	/// and wherever the chain's name cannot be read, so a store it cannot
	/// read never lets a sweep in.
	pub(crate) fn refuses_sweep(&self) -> bool {
		!matches!(self.store.meta("chain_name"), Ok(Some(n)) if n != "sequentia")
	}

	/// The policy for accepting a leaf of `asset` from a round, at `now`,
	/// and whether every exit of it will need a fee coin: its reserves must
	/// pay each spend on its path at the node's relay floor in `asset` now
	/// ([`RESERVE_COVER`]) when the node accepts `asset` for fees, so the
	/// leaf's own value pays its way out; where the node does not accept it,
	/// one atom, the operator's own rule, and each transaction of an exit then
	/// takes a fee coin in an accepted asset. The floor read is returned too.
	pub(crate) fn leaf_policy(&self, asset: AssetId, now: MedianTime) -> Result<(WalletPolicy, bool, Option<u64>), Error> {
		let floor = self.chain.floor_per_kvb(asset)?;
		Ok((WalletPolicy { min_reserve: reserve_floor(floor), ..self.accept_policy(now) }, floor.is_none(), floor))
	}

	/// [`Self::leaf_policy`] for a leaf of `batch`, whose published reserve
	/// rule is checked first against the wallet's floor now
	/// ([`check_reserve_rule`]). It bounds a leaf the wallet signs a forfeit
	/// for.
	pub(crate) fn batch_leaf_policy(&self, batch: &arca_covenant::Batch, asset: AssetId, now: MedianTime)
		-> Result<(WalletPolicy, bool, Option<u64>), Error>
	{
		let (policy, fee_coin, floor) = self.leaf_policy(asset, now)?;
		let min_reserve = round_leaf_floor(batch.reserve(), floor).map_err(Error::Refused)?;
		Ok((WalletPolicy { min_reserve, ..policy }, fee_coin, floor))
	}

	/// [`Self::leaf_policy`] with every reserve held to one atom: the checks
	/// of a leaf the wallet takes without signing anything for it, the
	/// published rule and every other term checked as before.
	pub(crate) fn unsigned_leaf_policy(&self, asset: AssetId, now: MedianTime) -> Result<WalletPolicy, Error> {
		let (policy, _, _) = self.leaf_policy(asset, now)?;
		Ok(WalletPolicy { min_reserve: arca_covenant::ReserveFloor::Atoms(1), ..policy })
	}

	/// The policy for a coin held or received out of round, at `now`.
	pub(crate) fn receipt_policy(&self, now: MedianTime) -> WalletPolicy {
		self.accept_policy(now).receipt()
	}

	/// The policy for a coin the wallet holds, looked at again on the way
	/// to what the chain decides of it, at `now`; `expiry` is the coin's
	/// first expiry, or a board's service expiry where that comes first.
	/// The coin is the one the wallet accepted, checked with no horizon, as
	/// of now or, once its expiry has passed, as of that expiry. A coin is
	/// followed past its expiry by design (its exit, its forfeit until a
	/// spend of the forfeit's output is final, its re-check after a
	/// rollback, however deep), and what decides it then is the chain, not
	/// the date: checked as of now, it would be refused the moment the
	/// median time passed its expiry, and whatever the chain still holds of
	/// it would go to the operator.
	pub(crate) fn followed_policy(&self, expiry: u32, now: MedianTime) -> WalletPolicy {
		let as_of = match MedianTime::from_consensus(expiry) {
			Ok(e) if expiry != u32::MAX && e < now => e,
			_ => now,
		};
		WalletPolicy { horizon: 0, ..self.receipt_policy(as_of) }
	}

	/// The server's `info`, checked against what the wallet pinned when it was
	/// created: the same chain and the same operator key; and the head of
	/// its signer's record it shows, signed, against every head the wallet
	/// holds. An operator whose record the wallet found rolled back is
	/// refused, and so is one whose record the wallet could not witness
	/// within [`WITNESS_FOR`] ([`Self::witnessed_now`]): every entry point
	/// that reads `info` before it takes a coin or signs a spend witnesses
	/// the record first.
	pub(crate) fn server_info(&self) -> Result<Value, Error> {
		if let Some((at, why)) = self.rolled_back()? {
			return Err(Error::Refused(format!("the operator's signer's record was rolled back or replaced past entry {} ({}): the wallet \
				goes no further with this operator, and takes on the chain every coin resting on what it signed after", at, why)));
		}
		self.witnessed_now()?;
		let mut info = self.server.info()?;
		// The client keeps an `info` for a few seconds; a transfer or a mailbox message since may
		// have handed the wallet a newer head of the signer's record than the one it shows. Such
		// an `info` is read again before its head is judged, so a head the operator moved past is
		// never taken for an older one replayed.
		if let (Some(shown), Some((top, _))) = (info["signer_record"]["entry"].as_u64(), self.store.seen_latest()?) {
			if shown < top {
				self.server.forget_info();
				info = self.server.info()?;
			}
		}
		if let Some(l) = info["boards"]["lifetime_seconds"].as_u64() {
			if l < BOARD_LIFETIME as u64 {
				return Err(Error::Refused(format!("the server serves a board for {} s from its confirmation; this wallet counts on {} s, \
					and would show dates the operator does not keep", l, BOARD_LIFETIME)));
			}
		}
		if info["genesis_hash"].as_str() != Some(&self.genesis.genesis_hash().to_string()) {
			return Err(Error::Refused(format!("the server now serves the chain of genesis {}; this wallet is on {}",
				info["genesis_hash"], self.genesis.genesis_hash())));
		}
		if info["operator"].as_str() != Some(&self.operator.to_string()) {
			return Err(Error::Refused(format!("the server now names operator key {}; this wallet was created with {}",
				info["operator"], self.operator)));
		}
		// The keepers are part of the operator's identity, fixed in its
		// signer's record when it is made: the wallet pins them as it pins the
		// operator key, and an operator showing others is not the one it
		// pinned. A wallet made before keepers existed pins them here, from
		// the first `info` it reads; such an operator never gains any.
		match self.store.meta("keepers")? {
			None if !info["keepers"].is_null() => self.store.set_meta("keepers", &Self::keepers_of(&info)?.to_string())?,
			None => {},
			Some(pinned) => {
				let shown = match info["keepers"].is_null() {
					true => json!({"keys": [], "required": 0}),
					false => Self::keepers_of(&info)?,
				};
				let pinned: Value = serde_json::from_str(&pinned).map_err(|e| Error::Store(format!("keepers: {}", e)))?;
				if shown != pinned {
					return Err(Error::Refused(format!("the server now names the keepers {}; this wallet was created with {}: the keepers \
						are part of the operator's identity, fixed when its signer's record was made", shown, pinned)));
				}
			},
		}
		self.witness_record(&info["signer_record"], true)?;
		self.follow_anchor_depth(&info)?;
		Ok(info)
	}

	/// The wallet's own floor under the anchor depth, in Bitcoin blocks, after
	/// setting it to `set` when given: the least depth it counts before it
	/// calls a block final, whatever its operator publishes
	/// ([`super::chain::anchor_floor_of`]). Unset, it is the chain's own: one
	/// block on the main chain, none on a test chain. A user's floor only
	/// deepens that, up to [`super::chain::ANCHOR_FLOOR_MOST`]; `Some(0)`
	/// goes back to the chain's own. A wallet at a deeper floor than its
	/// operator's depth calls a round final later than the operator does,
	/// and hands over what it signs once a round is final that much later.
	pub fn anchor_depth_floor(&mut self, set: Option<u64>) -> Result<Value, Error> {
		let chain_name = self.store.meta("chain_name")?.unwrap_or_else(|| super::chain::MAIN_CHAIN.into());
		if let Some(blocks) = set {
			if blocks > super::chain::ANCHOR_FLOOR_MOST {
				return Err(Error::Refused(format!("a floor of {} Bitcoin blocks under the anchor depth: at most {}", blocks,
					super::chain::ANCHOR_FLOOR_MOST)));
			}
			match blocks {
				0 => self.store.delete_meta(ANCHOR_FLOOR_META)?,
				b => self.store.set_meta(ANCHOR_FLOOR_META, &b.to_string())?,
			}
			self.chain.set_anchor_floor(super::chain::anchor_floor_of(&chain_name, Some(blocks)));
		}
		let user = self.store.meta(ANCHOR_FLOOR_META)?.and_then(|d| d.parse::<u64>().ok());
		Ok(json!({"anchor_depth_floor": self.chain.anchor_floor(), "set": user,
			"chain_floor": super::chain::anchor_floor_of(&chain_name, None), "anchor_depth": self.chain.anchor_depth()}))
	}

	/// Judges finality from now on as the operator does, by the anchor depth
	/// its `info` publishes ([`ChainSource::follow_anchor_depth`]), and keeps
	/// it for the next time the wallet opens. The depth counted is never
	/// under the wallet's own floor ([`Self::anchor_depth_floor`]), whatever
	/// is published or kept.
	fn follow_anchor_depth(&self, info: &Value) -> Result<(), Error> {
		let published = info["finality"]["anchor_depth"].as_u64();
		self.chain.follow_anchor_depth(published);
		let kept = published.map(|d| d.to_string()).unwrap_or_default();
		if self.store.meta(ANCHOR_DEPTH_META)?.unwrap_or_default() != kept {
			self.store.set_meta(ANCHOR_DEPTH_META, &kept)?;
		}
		Ok(())
	}

	/// The keepers `info` names, checked, as the wallet pins them:
	/// `{"keys": […], "required": n}`, no keys and 0 for an operator with no
	/// keeper.
	fn keepers_of(info: &Value) -> Result<Value, Error> {
		let k = &info["keepers"];
		let mut keys = vec![];
		for x in k["keys"].as_array().cloned().unwrap_or_default() {
			let key: XOnlyPublicKey = parse("a keeper's key", x.as_str().unwrap_or(""))?;
			if keys.contains(&key.to_string()) {
				return Err(Error::Refused(format!("the server names the keeper {} twice", key)));
			}
			keys.push(key.to_string());
		}
		let required = k["required"].as_u64().unwrap_or(0) as usize;
		if (keys.is_empty() && required != 0) || (!keys.is_empty() && !(1..=keys.len()).contains(&required)) {
			return Err(Error::Refused(format!("the server names {} keeper(s), {} of them required", keys.len(), required)));
		}
		Ok(json!({"keys": keys, "required": required}))
	}

	/// The keepers of the operator's signer's record the wallet pinned when
	/// it was created, and how many must hold a head; none for an operator
	/// with no keeper. A wallet made before keepers existed pins them from
	/// the first `info` it reads, as it pinned the operator key then.
	pub(crate) fn keepers(&self) -> Result<(Vec<XOnlyPublicKey>, usize), Error> {
		let v: Value = match self.store.meta("keepers")? {
			Some(v) => serde_json::from_str(&v).map_err(|e| Error::Store(format!("keepers: {}", e)))?,
			None => return Ok((vec![], 0)),
		};
		let keys = v["keys"].as_array().cloned().unwrap_or_default().iter()
			.map(|k| parse("a keeper's key", k.as_str().unwrap_or(""))).collect::<Result<Vec<XOnlyPublicKey>, _>>()?;
		Ok((keys, v["required"].as_u64().unwrap_or(0) as usize))
	}

	/// Whether `head` (`{entry, hash, signature, acks}`) is held outside the
	/// operator's machine as the wallet requires: acknowledged by as many of
	/// the keepers it pinned as must hold a head, each acknowledgement the
	/// keeper's signature over the head ([`super::client::keeper_ack_digest`]).
	/// Always, for an operator with no keeper.
	pub(crate) fn held_outside(&self, head: &Value) -> Result<(), String> {
		let (keys, required) = self.keepers().map_err(|e| e.to_string())?;
		if keys.is_empty() {
			return Ok(());
		}
		let (Some(entry), Some(hash)) = (head["entry"].as_u64(), head["hash"].as_str().and_then(|h| unhex32(h).ok())) else {
			return Err("no head of the operator's signer's record comes with it".into());
		};
		let acks = head["acks"].as_array().cloned().unwrap_or_default();
		let held = keys.iter().filter(|k| acks.iter().any(|a| {
			a["key"].as_str() == Some(&hex(&k.serialize()))
				&& unhex32(a["nonce"].as_str().unwrap_or("")).ok()
					.zip(unhex(a["signature"].as_str().unwrap_or("")).ok().and_then(|b| elements::secp256k1_zkp::schnorr::Signature::from_slice(&b).ok()))
					.is_some_and(|(n, s)| arca_covenant::sign::verify_digest(&s, &super::client::keeper_ack_digest(&self.genesis, &self.operator,
						entry, &hash, &n), k))
		})).count();
		if held < required {
			return Err(format!("entry {} of the operator's signer's record comes with {} of the {} acknowledgements of its keepers the \
				wallet requires: it is not held outside the operator's machine", entry, held, required));
		}
		Ok(())
	}

	/// The rollback of the operator's signer's record the wallet found on
	/// the signer's own proof, if it found one: the highest entry the record
	/// still agreed with, and why. A note an older version of the wallet kept
	/// without that proof is not acted on: the next witness that succeeds
	/// checks it against the signer and drops it unless the signer proves it.
	pub(crate) fn rolled_back(&self) -> Result<Option<(u64, String)>, Error> {
		Ok(self.store.meta(ROLLED_BACK)?.and_then(|v| serde_json::from_str::<Value>(&v).ok())
			.filter(|v| v["proven"] == json!(true))
			.map(|v| (v["at"].as_u64().unwrap_or(0), v["why"].as_str().unwrap_or("").to_string())))
	}

	/// Drops a rollback note kept without the signer's proof, once a witness
	/// found the record agreeing with the wallet: the signer proved nothing.
	fn drop_unproven_rollback(&self) -> Result<(), Error> {
		let Some(note) = self.store.meta(ROLLED_BACK)? else { return Ok(()) };
		if serde_json::from_str::<Value>(&note).ok().is_some_and(|v| v["proven"] == json!(true)) {
			return Ok(());
		}
		self.store.delete_meta(ROLLED_BACK)?;
		self.store.refused("the operator's signer's record", &format!("a rollback note an older version of the wallet kept without the \
			signer's proof ({}) was checked against the signer, whose witness proves no rollback: dropped, nothing refused for it", note))
	}

	/// Keeps the rollback found, `why`, the record agreeing with the wallet
	/// up to entry `at`: the lowest such entry found stands. A witness kept
	/// as succeeded stands no more ([`Self::witness_fell`]), so the wallet's
	/// next [`Self::witness`] asks, and takes on the chain what rests on the
	/// rollback.
	fn found_rollback(&self, at: u64, why: &str) -> Result<(), Error> {
		self.witness_fell();
		let prior = self.rolled_back()?;
		let at = prior.as_ref().map_or(at, |(was, _)| (*was).min(at));
		if prior.is_some_and(|(was, w)| was == at && w == why) {
			return Ok(());
		}
		self.store.set_meta(ROLLED_BACK, &json!({"at": at, "why": why, "proven": true}).to_string())?;
		self.store.refused("the operator's signer's record", why)
	}

	/// Whether `sig` (hex) is `S`'s signature over the head `entry`, `hash` of
	/// its signer's record ([`super::client::record_head_digest`]).
	pub(crate) fn head_signed(&self, entry: u64, hash: &str, sig: Option<&str>) -> bool {
		let Some(sig) = sig else { return false };
		unhex32(hash).ok().zip(unhex(sig).ok().and_then(|b| elements::secp256k1_zkp::schnorr::Signature::from_slice(&b).ok()))
			.is_some_and(|(h, s)| arca_covenant::sign::verify_digest(&s, &super::client::record_head_digest(&self.genesis, entry, &h), &self.operator))
	}

	/// Whether `sig` (hex) is `S`'s signature over its record's end, entry
	/// `entry` with the running hash `hash`, together with `nonce`
	/// ([`super::client::record_end_digest`]).
	fn end_signed(&self, entry: u64, hash: &str, sig: Option<&str>, nonce: &[u8; 32]) -> bool {
		let Some(sig) = sig else { return false };
		unhex32(hash).ok().zip(unhex(sig).ok().and_then(|b| elements::secp256k1_zkp::schnorr::Signature::from_slice(&b).ok()))
			.is_some_and(|(h, s)| arca_covenant::sign::verify_digest(&s, &super::client::record_end_digest(&self.genesis, entry, &h, nonce),
				&self.operator))
	}

	/// Checks a head of the operator's signer's record it shows,
	/// `{entry, hash, signature}` (the latest, in `info`, when `latest`; a
	/// round's, in its published tree, or a transfer's, with the coins it
	/// made, otherwise). The wallet acts on a rollback only on proof the
	/// signer made: another running hash at an entry the wallet holds is one
	/// when `S` signed both, since `S` signs only what its record holds; the
	/// rollback is kept, the coins resting on what was signed after it are
	/// taken on the chain at the wallet's next witness ([`Self::witness`]),
	/// and the wallet goes no further with the operator. Anything else that
	/// does not fit is no proof, and the server is taken for unreachable
	/// ([`Error::Unreachable`]): a signature that is not `S`'s, another hash
	/// where one of the two is unsigned, or a latest entry below the highest
	/// the wallet holds, which a head handed out without the wallet's nonce
	/// does not prove (an older head replayed shows that much). A signed
	/// head is kept; one without a signature (a round's tree from before
	/// heads were signed) only compared.
	pub(crate) fn witness_record(&self, shown: &Value, latest: bool) -> Result<(), Error> {
		let (Some(entry), Some(hash)) = (shown["entry"].as_u64(), shown["hash"].as_str()) else { return Ok(()) };
		let signature = shown["signature"].as_str();
		let signed = self.head_signed(entry, hash, signature);
		if signature.is_some() && !signed {
			let why = format!("the operator shows entry {} of its signer's record with a signature that is not its signer's: the \
				wallet takes nothing from it, and holds the server unreachable until a witness succeeds", entry);
			self.store.refused("the operator's signer's record", &why)?;
			return Err(Error::Unreachable(why));
		}
		if let Some((seen, seen_sig)) = self.store.seen_at(entry)? {
			if seen != hash {
				if signed && self.head_signed(entry, &seen, seen_sig.as_deref()) {
					let why = format!("the operator's signer signed entry {} of its record with the running hash {}, and signed {} for that \
						entry before: its record has been replaced or rolled back, with its database, so it may sign again what it signed; \
						the wallet goes no further with this operator", entry, hash, seen);
					self.found_rollback(entry.saturating_sub(1), &why)?;
					return Err(Error::Refused(why));
				}
				return Err(Error::Unreachable(format!("the operator shows entry {} of its signer's record with the running hash {}, and \
					showed {} for that entry before, one of them without the signer's signature: no proof of a rollback; the wallet takes \
					nothing from it until a witness succeeds", entry, hash, seen)));
			}
		}
		if latest {
			if let Some((top, _)) = self.store.seen_latest()? {
				if entry < top {
					return Err(Error::Unreachable(format!("the operator shows its signer's record ending at entry {}, below entry {} the \
						wallet holds: a head handed out without the wallet's nonce may be an older one replayed, so this proves no rollback; \
						the wallet takes nothing from the operator until a witness succeeds", entry, top)));
				}
			}
		}
		// A head is kept only once it is held outside the operator's machine
		// as the wallet requires; one that is not is compared, not kept.
		if signed && self.held_outside(shown).is_ok() {
			self.store.put_seen(entry, hash, signature)?;
		}
		Ok(())
	}

	/// Keeps the head of the signer's record the transfer that made coin
	/// `leaf_id` was recorded at (`{entry, hash, signature}`, from the
	/// transfer's answer or the coin's mailbox message), and the coin's entry
	/// with it. A head missing or not the signer's leaves the coin's entry
	/// unknown, which a rollback counts as after every entry.
	pub(crate) fn keep_coin_head(&self, leaf_id: &str, head: &Value) -> Result<(), Error> {
		if head["signature"].as_str().is_none() {
			return Ok(());
		}
		self.witness_record(head, false)?;
		if let Some(entry) = head["entry"].as_u64() {
			self.store.put_coin_entry(leaf_id, entry)?;
		}
		Ok(())
	}

	/// Witnesses the operator's signer's record, once a command: hands the
	/// server the highest head the wallet holds, the heads its coins were
	/// recorded at, and as many more as fit in [`MAX_WITNESS`], with a nonce
	/// drawn fresh for the call, and checks what comes back, each part signed
	/// by the signer ([`Self::judge_witness`]): the running hash the record
	/// holds at each entry, its latest entry, and its end signed together
	/// with the nonce. Each signed head the wallet hands over that the record
	/// does not hold stops the signer. A rollback is acted on only on proof
	/// the signer made: another hash the signer signed at an entry the wallet
	/// holds signed, a record that ends, signed with this call's nonce, before
	/// such an entry, or a stopped signer's own proof (a head it signed and
	/// the head its record holds there, signed, or its end before it). The
	/// wallet then finds the highest entry it holds that the record still
	/// agrees with, and takes on the chain at once every coin it holds that a
	/// transfer recorded after it made (a coin whose entry it was never given
	/// counts as after); its own leaves and boards, which no transfer made,
	/// stay. It goes no further with the operator after that, and says why.
	/// An answer without that proof, or with a part the signer did not sign,
	/// is an unreachable server ([`Error::Unreachable`]): the wallet exits
	/// nothing and refuses nothing for good, and tries again.
	pub fn witness(&mut self) -> Result<Value, Error> {
		if let Some((at, v)) = self.witnessed.borrow().as_ref() {
			if at.elapsed() < WITNESS_FOR {
				return Ok(v.clone());
			}
		}
		let mut v = self.witness_check()?;
		if let Some(at) = v["rolled_back"]["at"].as_u64() {
			let why = v["rolled_back"]["why"].as_str().unwrap_or("").to_string();
			v["exits"] = json!(self.exit_after(at, &why)?);
			*self.witnessed.borrow_mut() = Some((web_time::Instant::now(), v.clone()));
		}
		Ok(v)
	}

	/// Refuses unless a witness of the operator's signer's record succeeded
	/// within [`WITNESS_FOR`], running one when none did: what every entry
	/// point that takes a coin or signs a spend through the operator runs
	/// first (`send`, `participate`, `board`, the swap calls, `sync`'s work
	/// with the server, `mailbox`), so a client built on the library cannot
	/// forget it; a hand-over of a signature asks one anew instead
	/// ([`Self::witnessed_anew`]). A witness that fails is an unreachable
	/// server; one that finds a rollback refuses, and the wallet's next
	/// [`Self::witness`] takes the coins resting on what was lost on the
	/// chain.
	pub(crate) fn witnessed_now(&self) -> Result<(), Error> {
		self.witnessed_by(true)
	}

	/// A witness of the operator's signer's record asked of the operator now,
	/// whatever the age of the last one, and judged as [`Self::witnessed_now`]
	/// judges one: what every hand-over of a signature runs last
	/// ([`Self::hand_over`]), with nothing but local work between its answer
	/// and the post. When it fails or finds a rollback, no earlier witness
	/// stands either: the next step that would start on one asks again, and
	/// the wallet's next [`Self::witness`] takes on the chain what rests on
	/// the rollback.
	pub(crate) fn witnessed_anew(&self) -> Result<(), Error> {
		self.witnessed_by(false)
	}

	/// [`Self::witnessed_now`] (`reuse`: a witness that succeeded within
	/// [`WITNESS_FOR`] is taken as it is) or [`Self::witnessed_anew`].
	fn witnessed_by(&self, reuse: bool) -> Result<(), Error> {
		let v = self.witness_ask(reuse).and_then(|v| match v["rolled_back"]["at"].as_u64() {
			Some(at) => Err(Error::Refused(format!("the operator's signer's record was rolled back or replaced past entry {} ({}): the \
				wallet goes no further with this operator, and takes on the chain every coin resting on what it signed after", at,
				v["rolled_back"]["why"].as_str().unwrap_or("")))),
			None => Ok(()),
		});
		if let Err(e) = &v {
			self.pass_lost(e);
		}
		v
	}

	/// Posts `body` to the operator's `call` on a witness asked of the
	/// operator for this post ([`Self::witnessed_anew`]), else posts nothing
	/// and fails as a server not reached ([`Error::Unreachable`]), whatever
	/// the witness said, so the caller keeps what it would hand over as it
	/// keeps a post the operator never answered.
	///
	/// **The rule.** Every signature that authorizes a spend, a forfeit, a
	/// release or a delegation is handed to the operator only on a witness
	/// asked anew for that hand-over, whatever the age of the last one, with
	/// nothing but local work between its answer and the post: so after the
	/// last operator wait before the hand-over, and before each repeat of a
	/// kept signature, each repeat being a hand-over of its own. A witness
	/// that stands is never taken for one. Every such post goes through here,
	/// and so do the other signatures that commit the wallet to something (a
	/// plan, its cancellation, a withdrawal or a decline of a participation,
	/// a board, a payment asked over Lightning, a claim, a mailbox binding).
	/// The one site that must check before its own local work, the forfeits
	/// (before the store marks them signed), runs [`Self::witnessed_anew`]
	/// itself, with nothing but local work between its answer and the post.
	/// Authentication proofs are outside the rule:
	/// the challenge signatures ([`super::client::ServerClient::auth`],
	/// `holding_back`'s one proof over its calls, the mailbox and leaf
	/// reads, the owed lookup) prove which key asks for a read and authorize
	/// none of those; the operator can do nothing with one but answer that
	/// read.
	pub(crate) fn hand_over(&self, call: &str, body: &Value) -> Result<Value, Error> {
		self.witnessed_anew().map_err(|e| match e {
			e @ Error::Unreachable(_) => e,
			e => Error::Unreachable(e.to_string()),
		})?;
		self.server.post(call, body)
	}

	/// A witness failed while a pass of `sync` worked with the operator on
	/// one that had succeeded: the pass asks the operator nothing more and
	/// hands it nothing more, whatever step or item comes next. Every
	/// request fails from here as one the operator did not answer
	/// ([`super::client::ServerClient::stop`]) until the pass ends, the
	/// first failure kept as its reason. Nothing outside such a pass.
	fn pass_lost(&self, e: &Error) {
		let mut pass = self.pass.borrow_mut();
		if pass.0 && pass.1.is_none() {
			let why = format!("a witness of the operator's signer's record failed while this sync ran ({}): the wallet asks the \
				operator nothing more, and signs nothing more for it, until its next sync", e);
			self.server.stop(&why);
			pass.1 = Some(why);
		}
	}

	/// Why the pass of `sync` under way stopped working with the operator,
	/// when a witness failed while it ran ([`Self::pass_lost`]).
	pub(crate) fn pass_stopped(&self) -> Option<String> {
		self.pass.borrow().1.clone()
	}

	/// A pass of `sync` works with the operator from here, its witness
	/// having succeeded (`on`), or no longer does: a pass that ended.
	pub(crate) fn pass_works(&self, on: bool) {
		*self.pass.borrow_mut() = (on, None);
		if !on {
			self.server.resume();
		}
	}

	/// Whether a witness of the operator's signer's record succeeded within
	/// [`WITNESS_FOR`] in this process and found no rollback, and none asked
	/// since failed or found one ([`Self::witness_fell`]): asks nothing.
	pub(crate) fn witness_stands(&self) -> bool {
		self.witnessed.borrow().as_ref().is_some_and(|(at, v)| at.elapsed() < WITNESS_FOR && v["rolled_back"].is_null())
	}

	/// A witness kept as succeeded stands no more: the operator is asked
	/// again, or a rollback of its signer's record was found. Whatever the
	/// kept one's age, what comes after it decides: a witness that succeeds
	/// is kept in its place, and one that fails or finds a rollback leaves
	/// none, so the next step asks, and the next [`Self::witness`] acts on
	/// the rollback. A rollback kept with its exits stays as it is: it is
	/// what the wallet says of the operator until it witnesses again.
	fn witness_fell(&self) {
		let mut kept = self.witnessed.borrow_mut();
		if kept.as_ref().is_some_and(|(_, v)| v["rolled_back"].is_null()) {
			*kept = None;
		}
	}

	/// The witness itself ([`Self::witness`]), without acting on a
	/// rollback: what the record agrees with (kept for [`WITNESS_FOR`]), or
	/// the rollback found, now or before (kept in the store), its exits not
	/// yet made.
	fn witness_check(&self) -> Result<Value, Error> {
		self.witness_ask(true)
	}

	/// [`Self::witness_check`], asking the operator even while the last
	/// witness stands unless `reuse`. Once the operator is asked, a witness
	/// kept as succeeded stands no more ([`Self::witness_fell`]): only this
	/// one's success keeps one again.
	fn witness_ask(&self, reuse: bool) -> Result<Value, Error> {
		if reuse {
			if let Some((at, v)) = self.witnessed.borrow().as_ref() {
				if at.elapsed() < WITNESS_FOR {
					return Ok(v.clone());
				}
			}
		}
		self.witness_fell();
		let held = self.store.seen_heads()?;
		let mut ask: Vec<(u64, String, Option<String>)> = vec![];
		// The signer answers few heads without its signature, which prove
		// nothing; the wallet names few.
		let add = |h: &(u64, String, Option<String>), ask: &mut Vec<(u64, String, Option<String>)>| {
			let unsigned = ask.iter().filter(|a| a.2.is_none()).count();
			if ask.len() < MAX_WITNESS && !ask.iter().any(|a| a.0 == h.0) && (h.2.is_some() || unsigned < MAX_UNSIGNED_WITNESS) {
				ask.push(h.clone());
			}
		};
		if let Some(top) = held.first() {
			add(top, &mut ask);
		}
		for c in self.store.coins_in_states(&HELD)? {
			if c.kind != "transfer" || !HELD.contains(&c.state.as_str()) {
				continue;
			}
			if let Some(e) = self.store.coin_entry(&c.leaf_id)? {
				if let Some(h) = held.iter().find(|h| h.0 == e) {
					add(h, &mut ask);
				}
			}
		}
		for h in &held {
			add(h, &mut ask);
		}
		let heads: Vec<Value> = ask.iter().map(|(e, h, s)| {
			let mut v = json!({"entry": e, "hash": h});
			if let Some(s) = s {
				v["signature"] = json!(s);
			}
			v
		}).collect();
		let nonce = super::random32();
		let prior = self.rolled_back()?;
		let answer = self.server.witness(&heads, &nonce).and_then(|a| {
			let top = held.first().map(|h| h.0).unwrap_or(0);
			self.judge_witness(&ask, &a, &nonce, top).map(|j| (a, j)).map_err(|why| Error::Unreachable(format!(
				"the operator's witness answer carries no proof the signer made: {}; the wallet exits nothing and refuses nothing for \
				it, takes no coin and signs no spend until a witness succeeds", why)))
		});
		let (answer, judged) = match answer {
			Ok(a) => a,
			Err(e) => {
				// A rollback found before is acted on whatever the server says.
				if let Some((at, why)) = prior {
					return Ok(json!({"rolled_back": {"at": at, "why": why}, "server": e.to_string()}));
				}
				return Err(e);
			},
		};
		if judged.is_none() && prior.is_none() {
			self.drop_unproven_rollback()?;
			if !answer["head"].is_null() {
				self.witness_record(&answer["head"], false)?;
			}
			let v = json!({"witnessed": ask.len(), "record": answer["head"]});
			*self.witnessed.borrow_mut() = Some((web_time::Instant::now(), v.clone()));
			return Ok(v);
		}
		if let Some((at, why)) = judged {
			self.found_rollback(at, &why)?;
		}
		let (at, why) = self.rolled_back()?.expect("a rollback kept");
		Ok(json!({"rolled_back": {"at": at, "why": why},
			"note": "the operator's signer's record was rolled back or replaced: the wallet takes on the chain every coin a transfer \
			recorded after the entry it last agrees with made, and goes no further with this operator"}))
	}

	/// Judges a witness answer to the heads `ask` (the wallet's, `top` the
	/// highest it holds) and `nonce`: `Ok(None)` when the record agrees,
	/// `Ok(Some((at, why)))` on proof the signer made of a rollback, the
	/// record agreeing with the wallet up to entry `at`, and `Err(why)` when
	/// the answer is not the signer's, or claims what the signer did not
	/// sign. Every part is checked against `S`: the record's end, signed
	/// with `nonce`; the latest head, when shown, that same end, signed; the
	/// running hash at each entry named, in order, signed; and a stop, with
	/// its proof.
	fn judge_witness(&self, ask: &[(u64, String, Option<String>)], answer: &Value, nonce: &[u8; 32], top: u64)
		-> Result<Option<(u64, String)>, String>
	{
		let end = &answer["end"];
		let (Some(end_n), Some(end_h)) = (end["entry"].as_u64(), end["hash"].as_str()) else {
			return Err("it shows no end of the record signed with the wallet's nonce".into());
		};
		if !self.end_signed(end_n, end_h, end["signature"].as_str(), nonce) {
			return Err(format!("the record's end it shows, entry {}, is not signed by the signer with the wallet's nonce", end_n));
		}
		let head = &answer["head"];
		if !head.is_null() && (head["entry"].as_u64() != Some(end_n) || head["hash"].as_str() != Some(end_h)
			|| !self.head_signed(end_n, end_h, head["signature"].as_str()))
		{
			return Err(format!("the latest head it shows, entry {}, is not the record's end the signer signed with the wallet's nonce, \
				entry {}", head["entry"], end_n));
		}
		let hashes = answer["hashes"].as_array().cloned().unwrap_or_default();
		if hashes.len() != ask.len() {
			return Err(format!("it answers {} running hashes for the {} entries the wallet named", hashes.len(), ask.len()));
		}
		let mut found: Vec<String> = vec![];
		let mut agrees = 0u64;
		let mut below: Option<u64> = None;
		for ((e, h, s), got) in ask.iter().zip(&hashes) {
			if got["entry"].as_u64() != Some(*e) {
				return Err("it answers for other entries than the wallet named".into());
			}
			// What the wallet holds proves anything only with the signer's
			// signature.
			let mine = self.head_signed(*e, h, s.as_deref());
			match got["hash"].as_str() {
				Some(x) => {
					if !self.head_signed(*e, x, got["signature"].as_str()) {
						return Err(format!("the running hash it shows at entry {} is not signed by the signer", e));
					}
					if x == h {
						agrees = agrees.max(*e);
					} else if mine {
						found.push(format!("the signer signed {} at entry {} of its record, and signed {} there before, which the wallet \
							holds", x, e, h));
						below = Some(below.map_or(*e, |b| b.min(*e)));
					}
				},
				None if end_n < *e && mine => {
					found.push(format!("the signer's record ends at entry {}, signed with the wallet's nonce, before entry {} the signer \
						signed and the wallet holds", end_n, e));
					below = Some(below.map_or(*e, |b| b.min(*e)));
				},
				None => {},
			}
		}
		if let Some(why) = answer["stopped"].as_str() {
			let p = &answer["proof"]["head"];
			let (Some(pn), Some(ph)) = (p["entry"].as_u64(), p["hash"].as_str()) else {
				return Err(format!("it says the signer is stopped ({}), and shows no head that stopped it", why));
			};
			if !self.head_signed(pn, ph, p["signature"].as_str()) {
				return Err(format!("it says the signer is stopped ({}), on a head the signer did not sign", why));
			}
			let held = &answer["proof"]["held"];
			let shown = match held["hash"].as_str() {
				Some(x) if held["entry"].as_u64() == Some(pn) && x != ph && self.head_signed(pn, x, held["signature"].as_str()) => {
					format!("its record holds {} there, signed", x)
				},
				Some(_) => return Err(format!("it says the signer is stopped ({}), and the head it shows the record holding is not another \
					one the signer signed at that entry", why)),
				None if end_n < pn => format!("its record ends at entry {}, signed with the wallet's nonce", end_n),
				None => return Err(format!("it says the signer is stopped ({}), and its record holds entry {}: no proof", why, pn)),
			};
			found.push(format!("the operator's signer is stopped on its own proof: it signed entry {} with the running hash {}, and {}",
				pn, ph, shown));
		}
		if found.is_empty() {
			return Ok(None);
		}
		let mut at = agrees;
		if let Some(b) = below {
			at = at.min(b.saturating_sub(1));
		}
		if end_n < top {
			at = at.min(end_n);
		}
		Ok(Some((at, found.join("; "))))
	}

	/// Takes on the chain every coin the wallet holds that a transfer
	/// recorded after entry `at` of the signer's record made, or one whose
	/// entry it was never given; `why` is noted on each.
	fn exit_after(&mut self, at: u64, why: &str) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		let given_up = self.given_up_set()?;
		for c in self.store.coins_in_states(&HELD)? {
			if c.kind != "transfer" || !HELD.contains(&c.state.as_str()) || (c.state == "forfeited" && given_up.contains(&c.leaf_id)) {
				continue;
			}
			let entry = self.store.coin_entry(&c.leaf_id)?;
			if entry.is_some_and(|e| e <= at) {
				continue;
			}
			let r = self.exit(&c.leaf_id, None);
			if let Ok(row) = self.store.coin(&c.leaf_id) {
				if let Some(row) = row.filter(|r| r.state == "exiting") {
					self.store.set_coin_state(&row.leaf_id, "exiting", &format!("taken on the chain: it rests on a transfer the \
						operator's signer recorded at entry {}, after entry {} its record still agrees with ({})",
						entry.map(|e| e.to_string()).unwrap_or_else(|| "unknown".into()), at, why))?;
				}
			}
			out.push(match r {
				Ok(v) => json!({"leaf_id": c.leaf_id, "entry": entry, "exit": v}),
				Err(e) => json!({"leaf_id": c.leaf_id, "entry": entry, "error": e.to_string()}),
			});
		}
		Ok(out)
	}

	/// Whether coin `c` was given up, under its forfeit, in a participation
	/// that was released, whose new leaves the wallet holds, each on a round
	/// that is final (not `pending`): the coin is then paid for already, and
	/// exiting it would only be answered with the forfeit, at the holder's
	/// cost. One given up for a leaf whose round is out of the chain is not
	/// refreshed: `sync` takes it home by its date.
	pub(crate) fn given_up_for_held_leaves(&self, c: &CoinRow) -> Result<bool, Error> {
		Ok(c.state == "forfeited" && self.given_up_set()?.contains(&c.leaf_id))
	}

	/// Every coin held `forfeited` that was given up in a released
	/// participation whose new leaves the wallet all holds
	/// ([`Self::given_up_for_held_leaves`]), read once: a wallet that rests
	/// many orders has as many participations as coins, and asking per coin
	/// read every participation for each. Only a coin held `forfeited` is
	/// ever asked about, so only the participations that gave one up are
	/// read, and none when the wallet holds none.
	pub(crate) fn given_up_set(&self) -> Result<std::collections::HashSet<String>, Error> {
		let mut out = std::collections::HashSet::new();
		let forfeited: Vec<String> = self.store.coins_in("forfeited")?.into_iter().map(|c| c.leaf_id).collect();
		if forfeited.is_empty() {
			return Ok(out);
		}
		for (_, _, given, wanted, state, _, _) in self.store.released_participations_for_leaves(&forfeited)? {
			if state != "released" || !forfeited.iter().any(|l| given.contains(l.as_str())) {
				continue;
			}
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			if given.is_empty() {
				continue;
			}
			let wanted: Value = serde_json::from_str(&wanted).map_err(|e| Error::Store(e.to_string()))?;
			let nonces: Vec<[u8; 32]> = wanted.as_array().cloned().unwrap_or_default().iter()
				.filter_map(|w| w["nonce"].as_str().and_then(|n| unhex32(n).ok())).collect();
			let mut held = !nonces.is_empty();
			for n in &nonces {
				let leaf = self.store.nonce(n)?.and_then(|r| r.leaf_id);
				let row = match leaf {
					Some(l) => self.store.coin(&l)?,
					None => None,
				};
				// A new leaf whose round is out of the chain, or not final yet
				// (`pending`), is not held: the coin given up for it is not
				// refreshed until it is.
				held &= row.is_some_and(|r| !matches!(r.state.as_str(), "lost" | "spent" | "pending"));
				if !held {
					break;
				}
			}
			if held {
				out.extend(given.into_iter().filter(|l| forfeited.contains(l)));
			}
		}
		Ok(out)
	}

	/// D57: the coins `sync` takes on the chain because it cannot have them
	/// refreshed. Every coin the wallet holds off the chain (but one given up
	/// for new leaves the wallet holds, which is paid for already) whose
	/// refresh has not completed by a day before its exit date
	/// ([`HOME_FROM`]) goes on the chain from then on, in whatever state
	/// (`live`, `sending`, `given`, `forfeited`, `offered`), for whatever
	/// reason: the operator does not answer, shows no proof, is stopped,
	/// refuses, answers but co-signs nothing, or builds no round. A coin
	/// counts as refreshed only once the wallet holds its new leaf,
	/// validated: the coin given up is spent then, and is not held. Before
	/// that day nothing is taken on the chain because the operator fails to
	/// answer: the coin is shown with its dates, and `sync` tries again.
	/// After a stop of the operator's signer, each held coin within three
	/// days of its exit date ([`HOME_WINDOW`]). A coin given up for an
	/// offboard whose preimage is overdue goes home then, whatever its exit
	/// date ([`Self::offboard_waits`]): the operator could reclaim the
	/// offboard's output and claim the coin's forfeit after it. Listed: each coin taken, each
	/// coin in its last three days before its exit date, and, after a stop or
	/// while the operator cannot be reached (`why`), every held coin. With
	/// `exit`, `sync`'s work (`arca exit` takes any of them at once, on the
	/// user's word); the fee coin an exit needs is the wallet's choice
	/// ([`Self::choose_fee_asset`]).
	pub(crate) fn home(&mut self, exit: bool, why: &Home) -> Result<Vec<Value>, Error> {
		self.home_where(exit, why, false)
	}

	/// D67: the leaves received over Lightning whose claim has had no
	/// co-signed answer by their home date, taken home by their claim, and
	/// each coin given up for an offboard whose preimage has not come by the
	/// last date that leaves its way back whole; and no other coin: what
	/// `sync` takes before it asks the operator anything.
	pub(crate) fn home_received(&mut self) -> Result<Vec<Value>, Error> {
		self.home_where(true, &Home::Answering, true)
	}

	/// D57, D62: whether `sync` takes a coin home at `now`, as
	/// [`Self::home`] does, of exit date `exit_by` (none for a board not in
	/// a block) and, for a leaf received over Lightning whose claim has had
	/// no co-signed answer, of claim home date `claim_home` once it has come
	/// ([`Self::receive_home_dates`]): such a leaf always; a coin with dates
	/// once its exit date is within [`HOME_FROM`], or [`HOME_WINDOW`] after
	/// a stop of the operator's signer (`stopped`); one with no date yet
	/// only after such a stop, as every coin then.
	fn due_home(now: u64, exit_by: Option<u32>, claim_home: Option<u32>, stopped: bool) -> bool {
		let window = if stopped { HOME_WINDOW } else { HOME_FROM };
		claim_home.is_some() || match exit_by {
			Some(b) => now + window as u64 >= b as u64,
			None => stopped,
		}
	}

	fn home_where(&mut self, exit: bool, why: &Home, received_only: bool) -> Result<Vec<Value>, Error> {
		let now = self.now()?.to_consensus_u32() as u64;
		let refused = self.refused_refreshes()?;
		// A node that cannot say where an offboard stands holds back no other
		// coin.
		let (mut out, overdue) = if exit { self.offboards_to_bring_home(now as u32, received_only) }
			else { self.offboards_overdue(now as u32, received_only).map(|o| (vec![], o)) }
			.unwrap_or_else(|e| (vec![json!({"offboards": {"error": e.to_string()}})], BTreeMap::new()));
		// D62: a leaf received over Lightning whose claim went out with its
		// preimage, and has no co-signed answer, goes home by its claim at
		// its home date, whatever the operator does: those first (D67), as
		// the operator's refund follows them closest.
		let claims = self.receive_home_dates()?;
		let mut coins = self.store.coins_in_states(Self::HOMEWARD)?;
		coins.sort_by_key(|c| !claims.get(&c.leaf_id).is_some_and(|h| now >= *h as u64));
		let given_up = self.given_up_set()?;
		for c in coins {
			if !Self::homeward(&c.state) || (c.state == "forfeited" && given_up.contains(&c.leaf_id)) {
				continue;
			}
			match self.slice_item(&c.leaf_id) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				super::slice::Item::Stop => break,
			}
			let dates = CoinDates::of(c.expiry);
			let by = dates.map(|d| d.exit_by);
			let claim_home = claims.get(&c.leaf_id).filter(|h| now >= **h as u64).copied();
			let offboard = overdue.get(&c.leaf_id);
			if received_only && claim_home.is_none() && offboard.is_none() {
				continue;
			}
			let due = offboard.is_some() || Self::due_home(now, by, claim_home, matches!(why, Home::Stopped));
			let near = dates.is_some_and(|d| now >= d.sync_daily_from as u64);
			if !due && !near && matches!(why, Home::Answering) {
				continue;
			}
			let note = match why {
				_ if offboard.is_some() => OFFBOARD_OVERDUE_NOTE.to_string(),
				Home::Stopped => self.spelling.say(HOME_NOTE),
				Home::Unreachable(w) => format!("{} (as this sync found: {})", self.spelling.say(UNREACHABLE_NOTE), w),
				Home::Answering => match refused.get(&c.leaf_id) {
					Some(p) => refusal_note(&self.spelling, p),
					None => self.spelling.say(SYNC_NOTE),
				},
			};
			let mut v = json!({"leaf_id": c.leaf_id, "kind": c.kind, "asset": c.asset, "value": c.value.to_string(), "state": c.state,
				"exit_by": by, "note": note});
			if let Some(d) = dates {
				v["sync_daily_from"] = json!(d.sync_daily_from);
				v["refresh_from"] = json!(d.refresh_from);
				v["home_from"] = json!(d.home_from);
			}
			if let Some((pid, at)) = offboard {
				v["offboard"] = json!(pid);
				v["offboard_home"] = json!(at);
			}
			if exit && due {
				v["exit"] = self.exit(&c.leaf_id, None).unwrap_or_else(|e| json!({"error": e.to_string()}));
				if let Some(row) = self.store.coin(&c.leaf_id)?.filter(|r| r.state == "exiting") {
					let date = by.map(|b| format!(" (median time {})", b)).unwrap_or_default();
					let late = if claim_home.is_some() { self.receive_late(&c.owner_nonce)? } else { None };
					let because = match (claim_home, why) {
						(Some(h), _) => format!("its claim with the payment's preimage has had no co-signed answer, and its home date (median \
							time {}) has come: it comes home by its claim before the operator's refund can open{}", h,
							late.map(|l| format!(" ({})", l)).unwrap_or_default()),
						(None, _) if offboard.is_some() => {
							let (pid, at) = offboard.expect("checked");
							format!("the operator has its forfeit for offboard {} and has not given the preimage that opens the offboard by \
								median time {}: the coin comes home while the operator's reclaim is still closed, so that it must \
								publish the preimage to take the coin, or the wallet has it back", pid, at)
						},
						(None, why) => match why {
						Home::Stopped => format!("the operator's signer is stopped, and the coin's exit date{} is within three days", date),
						Home::Unreachable(w) => format!("its refresh has not completed a day before its exit date{}, and the operator \
							cannot be reached ({})", date, w),
						Home::Answering => match refused.get(&c.leaf_id) {
							Some(p) if p.ends_with(" expired") => format!("its refresh has not completed a day before its exit date{}: \
								it expired at the server, its forfeits not completed by the server's deadline (participation {})", date, p),
							Some(p) => format!("its refresh has not completed a day before its exit date{}: the operator refused it \
								(participation {})", date, p),
							None => format!("its refresh has not completed a day before its exit date{} (it was {})", date, c.state),
						},
						},
					};
					self.store.set_coin_state(&row.leaf_id, "exiting", &format!("taken on the chain: {}", because))?;
				}
			}
			out.push(v);
		}
		Ok(out)
	}

	/// Every receive request the wallet handed out that is still unpaid: the
	/// key it names (`owner`), the median time it was handed out
	/// (`asked_at`; for one handed out before the wallet kept that, the time
	/// it was stored), and whether it still holds the schedule at a day
	/// (`waiting`, until `lapses_at`, the lapse the request carries) or no
	/// longer does (`lapsed`, since `lapsed_at`: no sender pays it from
	/// then). A request handed out before requests carried their lapse is
	/// `waiting` with `lapses_at` null: its sender is told no lapse, so the
	/// wallet waits for it until it is paid or forgotten
	/// ([`Self::forget_request`]).
	pub(crate) fn receive_requests(&self, now: u32) -> Result<Vec<Value>, Error> {
		let asked: BTreeMap<String, u32> = self.store.meta(RECEIVE_ASKED)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let until: BTreeMap<String, u32> = self.store.meta(RECEIVE_UNTIL)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let mut out = vec![];
		for n in self.store.nonces()?.into_iter().filter(|n| n.purpose == "receive" && n.state == "pending") {
			let at = match asked.get(&hex(&n.nonce)) {
				Some(t) => *t,
				None => self.store.nonce_created_at(&n.nonce)?.unwrap_or(0).clamp(0, u32::MAX as i64) as u32,
			};
			out.push(match until.get(&hex(&n.nonce)) {
				Some(&ends) if now < ends => json!({"owner": hex(&n.owner_key), "asked_at": at, "state": "waiting", "lapses_at": ends}),
				Some(&ends) => json!({"owner": hex(&n.owner_key), "asked_at": at, "state": "lapsed", "lapsed_at": ends,
					"note": "no sender pays the request from then: a coin paid to it before is read by the next sync"}),
				None => json!({"owner": hex(&n.owner_key), "asked_at": at, "state": "waiting", "lapses_at": null,
					"note": "handed out without a lapse date, so a sender may pay it at any time: the wallet waits for it until it is \
						paid or forgotten"}),
			});
		}
		// After a restore from the mnemonic, the requests the lost store
		// handed out, which no one else knew: one may be paid until the
		// latest of them could lapse.
		if let Some(until) = self.store.meta(super::restore::RESTORED_UNTIL)?.and_then(|v| v.parse::<u32>().ok()).filter(|u| now < *u) {
			out.push(json!({"owner": "restored", "asked_at": until.saturating_sub(REQUEST_HOLDS), "state": "waiting", "lapses_at": until,
				"note": self.spelling.say(super::restore::RESTORED_NOTE)}));
		}
		Ok(out)
	}

	/// Stops waiting for a payment to the unpaid receive request whose key is
	/// `owner` (as `receive_requests` names it): it lapses now, and holds the
	/// schedule no more. A coin paid to it is still read, by any later sync.
	pub fn forget_request(&mut self, owner: &str) -> Result<Value, Error> {
		let now = self.now()?.to_consensus_u32();
		// The requests a restore could not know of: the user says none was
		// outstanding.
		if owner == "restored" {
			let held = self.store.meta(super::restore::RESTORED_UNTIL)?.and_then(|v| v.parse::<u32>().ok()).filter(|u| now < *u)
				.ok_or_else(|| Error::Refused("the wallet holds its schedule for no request handed out before a restore".into()))?;
			self.store.set_meta(super::restore::RESTORED_UNTIL, &now.to_string())?;
			return Ok(json!({"owner": "restored", "state": "lapsed", "lapsed_at": now, "was_until": held,
				"note": "the wallet no longer waits for a payment to a request handed out before its restore: a coin paid to one is still \
					read, by any later sync"}));
		}
		let n = self.store.nonces()?.into_iter()
			.find(|n| n.purpose == "receive" && n.state == "pending" && hex(&n.owner_key) == owner.to_ascii_lowercase())
			.ok_or_else(|| Error::Refused(format!("no unpaid receive request of the wallet's names the key {}", owner)))?;
		let mut until: BTreeMap<String, u32> = self.store.meta(RECEIVE_UNTIL)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let ends = until.get(&hex(&n.nonce)).copied().map_or(now, |t| t.min(now));
		until.insert(hex(&n.nonce), ends);
		self.store.set_meta(RECEIVE_UNTIL, &serde_json::to_string(&until).expect("a map"))?;
		Ok(json!({"owner": owner, "state": "lapsed", "lapsed_at": ends,
			"note": "the wallet no longer waits for a payment to it: a coin paid to it is still read, by any later sync"}))
	}

	/// When `sync` last asked for the refresh of each live coin (median
	/// times), from the wallet's store; coins no longer live are forgotten.
	pub(crate) fn refresh_asked(&self) -> Result<BTreeMap<String, u32>, Error> {
		let all: BTreeMap<String, u32> = self.store.meta(REFRESH_ASKED)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
		let mut out = BTreeMap::new();
		for (l, t) in all {
			if self.store.coin(&l)?.is_some_and(|c| c.state == "live") {
				out.insert(l, t);
			}
		}
		Ok(out)
	}

	/// The wallet's live coins that alone keep a lowest node's fronted value
	/// from coming back, as the operator answers (`holding_back`): a coin of
	/// a round, or one a payment out of round made (the payee's coin, the
	/// payer's change), resting on the payer's old node. Refreshed at once
	/// and for no fee, an asset's together ([`Self::refresh_due`]), they
	/// open nothing under the operator's in-flight cap and give the operator
	/// its capital back. The read proves the wallet's mailbox key, and the operator answers only
	/// for coins served to it. An operator that does not know the proof is
	/// asked after the wallet's coins of a round without it, as it was before
	/// it took the proof. None when the operator does not answer, or does not
	/// know the call: the next sync asks again. A resting order's coin is not
	/// asked after: refreshing it would cancel the order.
	pub(crate) fn holding_back(&self) -> Result<Vec<String>, Error> {
		// What the calls so far named, kept for a pass of `sync` in slices,
		// and whether they are its whole answer.
		const NAMED: &str = "holding back";
		const ANSWERED: &str = "holding back answered";
		// In a pass in slices the answer is asked once: every slice after the
		// one that ended the asking takes the answer it kept, whichever way
		// the asking ended (every call answered, a call that failed, an
		// operator that takes only its own form), and asks nothing again.
		// Asked on, a slice would read only the calls a failure left unasked,
		// or none and so no coin named, when the answer came in the
		// operator's own form.
		let kept = || -> Vec<String> { self.slice_memo(NAMED).and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default() };
		if self.slice_memo(ANSWERED) == Some(json!(true)) {
			return Ok(kept());
		}
		let answered = |out: Vec<String>| -> Vec<String> {
			self.slice_memo_keep(NAMED, json!(out));
			self.slice_memo_keep(ANSWERED, json!(true));
			out
		};
		let live: Vec<_> = self.store.coins_in("live")?.into_iter()
			.filter(|c| c.kind != "board" && !super::resting::is_order_coin(c)).collect();
		if live.is_empty() {
			return Ok(answered(vec![]));
		}
		let mailbox = self.keys.mailbox()?;
		let x = mailbox.x_only_public_key().0;
		let coins: Vec<String> = live.iter().map(|c| c.leaf_id.clone()).collect();
		let batch: Vec<String> = live.iter().filter(|c| c.kind == "batch").map(|c| c.leaf_id.clone()).collect();
		// In a pass of `sync` in slices each call is an item of its step: what
		// the calls before named is kept for the pass, and a slice may stop
		// between two calls (each costs the operator about a second).
		let mut out = kept();
		let mut proof = None;
		// The operator's bound on one call (`holding_back`).
		for (k, chunk) in coins.chunks(64).enumerate() {
			match self.slice_item(&format!("holding back {}", chunk[0])) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				// The next slice goes on with the calls left.
				super::slice::Item::Stop => return Ok(out),
			}
			// The proof, once a call of this command reads.
			if proof.is_none() {
				proof = Some(self.server.post("challenge", &json!({})).ok()
					.and_then(|v| unhex32(v["challenge"].as_str().unwrap_or("")).ok())
					.map(|c| (c, sign(&mailbox, &super::client::auth_digest(&self.genesis, "holding_back", &c, &x, &[])))));
			}
			let proven = proof.as_ref().and_then(|p| p.as_ref()).and_then(|(c, sig)| self.server.post("holding_back", &json!({"leaf_ids": chunk,
				"challenge": hex(c), "keys": [{"key": hex(&x.serialize()), "signature": hex(sig.as_ref())}]})).ok());
			let a = match proven {
				Some(a) => a,
				None if k == 0 => {
					// An operator that does not take the proof: its own form.
					for chunk in batch.chunks(64) {
						let Ok(a) = self.server.post("holding_back", &json!({"leaf_ids": chunk})) else { return Ok(answered(out)) };
						for l in a["leaves"].as_array().into_iter().flatten() {
							if let Some(id) = l["leaf_id"].as_str().filter(|id| chunk.iter().any(|c| c == id)) {
								out.push(id.to_string());
							}
						}
					}
					return Ok(answered(out));
				},
				None => return Ok(answered(out)),
			};
			for l in a["leaves"].as_array().into_iter().flatten() {
				if let Some(id) = l["leaf_id"].as_str().filter(|id| chunk.iter().any(|c| c == id)) {
					out.push(id.to_string());
				}
			}
			self.slice_memo_keep(NAMED, json!(out));
		}
		Ok(answered(out))
	}

	/// D57: asks for the refresh of every live coin in its refresh window,
	/// from [`REFRESH_FROM`] to [`HOME_FROM`] before its exit date, one
	/// participation for each, as `participate` makes it: the refresh is
	/// free there, so a fee the operator asks is refused before anything is
	/// signed, and the coin stays live, asked for again at the next `sync`.
	/// A coin whose refresh the operator refused, voided or let expire is
	/// asked for again six hours ([`REFUSED_AGAIN`]) after it was last asked
	/// for, while it is still in its refresh window.
	/// From a day before its exit date, a coin not refreshed goes home
	/// ([`Self::home`]). A coin the bond does not cover, or one that alone
	/// keeps its node's fronted value from coming back
	/// ([`Self::holding_back`]), is asked for at once, its window or not;
	/// the latter for no fee ([`Self::named_refresh_quote`]), every named
	/// coin of an asset in one participation: a node named for several of
	/// the wallet's coins comes back only once all of them are refreshed, so
	/// the operator waives the fee for them together and for none alone. The
	/// six-hour wait holds such a group only while it holds each of its
	/// coins, and a group the wallet cannot quote (one coin not final, say)
	/// is asked for coin by coin.
	pub(crate) fn refresh_due(&mut self) -> Result<Vec<Value>, Error> {
		let now = self.now()?.to_consensus_u32();
		let refused = self.refused_refreshes()?;
		let mut asked_at = self.refresh_asked()?;
		let mut out = vec![];
		// The current coin of an open offline-refresh plan is refreshed by the
		// plan's step, which the operator runs in the same window.
		let planned: Vec<String> = self.plan_currents()?.into_iter().map(|(_, c, _)| c).collect();
		// A coin resting on an out-of-round lineage the operator's bond does
		// not cover is refreshed at once, its window or not: a coin that has
		// been through a round has no such lineage left. So is a coin that
		// alone keeps its node's fronted value from coming back: on a batch
		// without a sweep nothing else ever asks for its refresh, and the
		// operator's capital stays out until the batch's horizon.
		// What the operator names (`holding_back`, once for every 64 coins,
		// each call an item a slice may stop after): asked once a pass and
		// kept for it whatever the tip (`slice_memo`), so that a pass in
		// slices does not ask it again in each slice that goes on with this
		// step. It is the operator's word about its own capital, not the
		// chain's, and all a stale one can do is ask the refresh at no fee
		// ([`Self::named_refresh_quote`]) of a coin no longer named: the
		// participation the wallet signs there pays no fee whatever the
		// schedule says, so the operator takes it for nothing or refuses it,
		// and the coin stays live. A coin newly named waits for the next
		// pass. Nothing else is decided on it.
		let named = self.holding_back()?;
		// A slice that stopped inside the operator's answer goes on with it
		// in the next.
		if self.slice_cut() {
			return Ok(vec![]);
		}
		// What the bond leaves uncovered: a coin it names is refreshed at
		// once through the ordinary quote, which may ask a fee. Computed in
		// every slice that reaches the step's coins, never kept: it depends
		// on the bond's standing, the operator's terms and budgets and the
		// node's rates as well as on the store, and costs a few milliseconds
		// of reads, and one read of the operator's `info` when the one the
		// client keeps is older than five seconds ([`Self::uncovered`]).
		// After `holding_back`, so a slice that stops inside the operator's
		// answer pays nothing for it.
		let mut uncovered = self.uncovered()?;
		uncovered.extend(named.iter().cloned());
		// The named coins due, by asset, each with whether the six-hour wait
		// holds it.
		let mut together: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
		for c in self.store.coins_in("live")? {
			if planned.contains(&c.leaf_id) {
				continue;
			}
			// A named coin is no item of its own: its asset's group is one
			// (below), gathered whole in every slice that reaches it. Done
			// alone, a coin gathered into a group that its slice then stopped
			// before would be passed over by every later slice of the pass,
			// and its refresh never asked.
			let alone = !named.contains(&c.leaf_id);
			if alone {
				match self.slice_item(&c.leaf_id) {
					super::slice::Item::Go => {},
					super::slice::Item::Skip => continue,
					super::slice::Item::Stop => break,
				}
			}
			let Some(d) = CoinDates::of(c.expiry) else { continue };
			if (now < d.refresh_from && !uncovered.contains(&c.leaf_id)) || now >= d.home_from {
				continue;
			}
			// A refresh the operator refused is asked for again six hours
			// after it was asked, not at every sync.
			let waits = match (refused.get(&c.leaf_id), asked_at.get(&c.leaf_id)) {
				(Some(_), Some(t)) => now < t.saturating_add(REFUSED_AGAIN),
				_ => false,
			};
			if !alone {
				together.entry(c.asset.clone()).or_default().push((c.leaf_id.clone(), waits));
				continue;
			}
			if waits {
				continue;
			}
			asked_at.insert(c.leaf_id.clone(), now);
			self.store.set_meta(REFRESH_ASKED, &serde_json::to_string(&asked_at).expect("a map"))?;
			let asked = self.refresh_quote(std::slice::from_ref(&c.leaf_id), None).and_then(|q| self.participate(q, None));
			out.push(refresh_entry(&c.leaf_id, asked.map(|v| v["participations"][0].clone()).map_err(|e| e.to_string())));
		}
		// A slice that stopped among the coins goes on with them, and with
		// every group, in the next.
		if self.slice_cut() {
			return Ok(out);
		}
		// Each asset's group an item, by its asset: the same item in every
		// slice of the pass, whichever of its coins are live then.
		for (asset, coins) in together {
			match self.slice_item(&format!("together {}", asset)) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				super::slice::Item::Stop => break,
			}
			if coins.iter().all(|(_, waits)| *waits) {
				continue;
			}
			let ids: Vec<String> = coins.into_iter().map(|(id, _)| id).collect();
			for id in &ids {
				asked_at.insert(id.clone(), now);
			}
			self.store.set_meta(REFRESH_ASKED, &serde_json::to_string(&asked_at).expect("a map"))?;
			match self.named_refresh_quote(&ids) {
				Ok(q) => {
					// `participate` gives up an asset's coins in the order
					// quoted, at most MAX_GIVEN in each participation.
					let asked = self.participate(q, None).map_err(|e| e.to_string());
					for (k, id) in ids.iter().enumerate() {
						let p = asked.as_ref().map(|v| v["participations"][k / super::round::MAX_GIVEN].clone()).map_err(|e| e.clone());
						out.push(refresh_entry(id, p));
					}
				},
				Err(_) => for id in &ids {
					let asked = self.named_refresh_quote(std::slice::from_ref(id)).and_then(|q| self.participate(q, None));
					out.push(refresh_entry(id, asked.map(|v| v["participations"][0].clone()).map_err(|e| e.to_string())));
				},
			}
		}
		Ok(out)
	}

	/// D57 and D58, for a client that runs `sync` on a timer: when `sync`
	/// must next run, and the dates of every coin the wallet holds off the
	/// chain. `next_sync_at` (a median time) is now while `sync` has work
	/// that cannot wait (a live coin in its refresh window not refused there,
	/// a coin a day or less from its exit date, or after a stop three days or
	/// less, not yet on its way home), else the coming date of a coin
	/// (`refresh_from`, then `home_from`), and never more than a day ahead
	/// while a coin is in its last three days before its exit date, or while
	/// the wallet waits for a payment to a receive request it handed out
	/// that has not lapsed (a coin paid to it is read only by `sync`, and its
	/// sender may have paid with a coin days from its exit date; one handed
	/// out before requests carried their lapse holds it until it is paid or
	/// forgotten), or while a coin is pending for it (D61: a transfer the
	/// operator recorded and has not completed, whose coin is read only by
	/// `sync` once it does, whatever the lapse of the request it pays), and
	/// never more than the operator's round interval or half its forfeit
	/// window ahead while a take of an on-chain order is not yet released
	/// (D74: the take's forfeits are due within that window of its round
	/// being built, by the chain's median time, or the take is void; the
	/// terms are the operator's `info.fills` as the wallet last read them);
	/// `null` when nothing waits, and now for a wallet that has never synced
	/// (`create` leaves it due, so a client's first wake syncs), and now
	/// while coins of a restore's history are left to check (`history_left`,
	/// [`Self::restore_history`]). While the
	/// preimage of an offboard whose forfeits are handed over has not come,
	/// an hour at most, and the date its coins go home without it
	/// (`offboards`: each with `home_from`, and `home_by`, the last one that
	/// leaves their way back whole before the operator's reclaim). `due` says
	/// whether it is now;
	/// `why` says what holds the time back; `home_blocked` lists the coins
	/// due home that `sync` cannot take home for want of a fee coin, with the
	/// assets the node takes for one ([`Self::home_blocked`]), and `why`
	/// says so when nothing else holds the time; `receive_requests` lists every
	/// unpaid request, waiting or lapsed, with its dates
	/// ([`Self::receive_requests`]), and `pending_coins` every coin pending
	/// for the wallet, counted nowhere. `next_exit_at` (and `exit_due`) is
	/// the next date of an exit step alone (D67): a leaf received over
	/// Lightning whose claim has had no co-signed answer at its home date, a
	/// coin of an offboard at its `home_by`, an exit's next step;
	/// [`Self::sync_exits`] takes those steps and asks the
	/// operator nothing, and `sync` takes them before it asks the operator
	/// anything.
	/// Asks nothing of the operator, and nothing of the node but the tip and,
	/// while a coin is due home, its fee rates and the wallet's coins on the
	/// chain (`home_blocked`, left out when the node does not answer them).
	pub fn sync_schedule(&self) -> Result<Value, Error> {
		let now = self.now()?.to_consensus_u32();
		// The times named relative to now are relative to the last sync: they
		// stand between syncs, so a client that syncs only when the schedule
		// is due finds them due once they pass.
		let last_sync = self.store.meta(LAST_SYNC)?.and_then(|v| v.parse::<u32>().ok());
		let base = last_sync.filter(|b| *b <= now).unwrap_or(now);
		// The steps of an exit under way count from when the exit steps were
		// last taken, in a sync or alone.
		let exit_base = self.store.meta(LAST_EXITS)?.and_then(|v| v.parse::<u32>().ok()).filter(|b| *b <= now).map_or(base, |e| e.max(base));
		let stopped = self.rolled_back()?.is_some();
		// D67: the exit-only wake, the next date of an exit step (a received
		// leaf's home date, an exit's next step), for a sync that asks nothing
		// of the operator.
		let mut next_exit: Option<u32> = None;
		let refused = self.refused_refreshes()?;
		let asked_at = self.refresh_asked()?;
		let mut next: Option<u32> = None;
		let mut coins = vec![];
		// Offline refresh: the current coin of an open plan wakes the wallet
		// at the plan's date, not its own; once that coin is past its home
		// date with its step not done, the wallet that is open takes it home
		// as any coin (D57), but a wallet that follows the schedule stays
		// closed until then.
		let currents = self.plan_currents()?;
		let given_up = self.given_up_set()?;
		for c in self.store.coins_in_states(Self::HOMEWARD)? {
			if !Self::homeward(&c.state) || (c.state == "forfeited" && given_up.contains(&c.leaf_id)) {
				continue;
			}
			if let Some((pid, _, by)) = currents.iter().find(|(_, l, _)| *l == c.leaf_id) {
				let at = (*by).max(base.min(now));
				next = Some(next.map_or(at, |n| n.min(at)));
				let mut v = CoinDates::of(c.expiry).map(|d| d.json()).unwrap_or_else(|| json!({}));
				v["leaf_id"] = json!(c.leaf_id);
				v["state"] = json!(c.state);
				v["plan"] = json!(pid);
				v["sync_by"] = json!(by);
				coins.push(v);
				continue;
			}
			let Some(d) = CoinDates::of(c.expiry) else { continue };
			let at = if stopped {
				d.exit_by.saturating_sub(HOME_WINDOW).max(now)
			} else if now >= d.home_from {
				now
			} else if now >= d.refresh_from {
				match (c.state.as_str(), refused.contains_key(&c.leaf_id)) {
					("live", false) => now,
					// Refused: asked for again six hours after it was last
					// asked, or gone home from home_from.
					("live", true) => d.home_from.min(asked_at.get(&c.leaf_id).map_or(now, |t| t.saturating_add(REFUSED_AGAIN)).max(now)),
					_ => d.home_from.min(base.saturating_add(3600)),
				}
			} else {
				d.refresh_from
			};
			let at = if now >= d.sync_daily_from { at.min(base.saturating_add(86_400)) } else { at };
			next = Some(next.map_or(at, |n| n.min(at)));
			let mut v = d.json();
			v["leaf_id"] = json!(c.leaf_id);
			v["state"] = json!(c.state);
			coins.push(v);
		}
		// D58: a payment the wallet waits for is read only by `sync`, and
		// may rest on a coin days from its exit date: a day at most, while
		// the request counts. One past the lapse it carries holds the
		// schedule no more (no sender pays it from then, and one paid before
		// is read by the sync the last day's schedule named), and is shown
		// lapsed.
		let requests = self.receive_requests(now)?;
		let mut out = json!({"now": now, "due": false, "coins": coins, "note": self.spelling.say(if stopped { HOME_NOTE } else { SYNC_NOTE })});
		if requests.iter().any(|r| r["state"] == "waiting") && !stopped {
			let day = base.saturating_add(86_400);
			next = Some(next.map_or(day, |n| n.min(day)));
			let only_restored = requests.iter().filter(|r| r["state"] == "waiting").all(|r| r["owner"] == "restored");
			out["why"] = if only_restored { json!(self.spelling.say(super::restore::RESTORED_NOTE)) } else { json!(WAITING_NOTE) };
		}
		if !requests.is_empty() {
			out["receive_requests"] = json!(requests);
		}
		// D62: the payments over Lightning the wallet follows, and every exit
		// it has started, each by its own next step.
		if !stopped {
			if let Some(t) = self.lightning_wakes(now, base)? {
				next = Some(next.map_or(t, |n| n.min(t)));
			}
		}
		if let Some(t) = self.exit_wakes(exit_base)? {
			next = Some(next.map_or(t, |n| n.min(t)));
			next_exit = Some(next_exit.map_or(t, |n| n.min(t)));
		}
		for (leaf, at) in self.receive_home_dates()? {
			if self.store.coin(&leaf)?.is_some_and(|c| Self::homeward(&c.state)) {
				let at = at.max(now);
				next_exit = Some(next_exit.map_or(at, |n| n.min(at)));
			}
		}
		// An offboard whose preimage has not come: asked for every hour, its
		// coins home from their date, which the exit steps alone meet too at
		// the last one. Never in the schedule's way: a node that cannot say
		// where the round is leaves the hour.
		match self.offboard_waits() {
			Ok(waits) => {
				let mut shown = vec![];
				for w in waits.iter().filter(|w| !w.coins.is_empty() || w.answered) {
					let hour = base.saturating_add(3600);
					let at = w.due.filter(|_| !w.coins.is_empty()).map_or(hour, |d| d.min(hour));
					next = Some(next.map_or(at, |n| n.min(at)));
					if let Some(by) = w.by.filter(|_| !w.coins.is_empty()).map(|b| b.max(now)) {
						next_exit = Some(next_exit.map_or(by, |n| n.min(by)));
					}
					shown.push(json!({"offboard": w.participation, "round": w.round.to_string(), "coins": w.coins, "home_from": w.due,
						"home_by": w.by}));
				}
				if !shown.is_empty() {
					out["offboards"] = json!(shown);
					if out.get("why").is_none() {
						out["why"] = json!(OFFBOARD_WAIT_NOTE);
					}
				}
			},
			Err(e) => {
				let hour = base.saturating_add(3600);
				next = Some(next.map_or(hour, |n| n.min(hour)));
				out["offboards"] = json!({"error": e.to_string()});
			},
		}
		// D61: a coin pending for the wallet is read only by `sync` once its
		// transfer completes, whenever that is: a day at most, until it
		// comes or is withdrawn.
		let pending = self.pending_coins(now)?;
		if !pending.is_empty() && !stopped {
			let day = base.saturating_add(86_400);
			next = Some(next.map_or(day, |n| n.min(day)));
			out["why"] = json!(PENDING_NOTE);
		}
		if !pending.is_empty() {
			out["pending_coins"] = json!(pending);
		}
		// D74: a take keeps its wallet awake: its forfeits are due within the
		// operator's window of its round being built.
		if !stopped {
			if let Some((t, window, period)) = self.take_wakes(base)? {
				next = Some(next.map_or(t, |n| n.min(t)));
				out["why"] = json!(format!("a participation waits on its round: its forfeits must reach the operator within {} s of the \
					round being built, or it is void, so sync runs every {} s until it is released", window, period));
			}
		}
		// A wallet that has never synced is due at once: what is waiting for
		// it (a payment to a request it handed out, a coin pending) is read
		// only by `sync`, and a time relative to a sync it never ran would
		// never come.
		if last_sync.is_none() && !stopped {
			next = Some(now);
			out["why"] = json!(NEVER_SYNCED_NOTE);
		}
		// A sync in slices under way is due until its last slice
		// ([`super::slice`]).
		if self.sync_in_slices()? {
			next = Some(now);
			out["why"] = json!("a sync in slices is under way: the next call goes on where the last stopped");
		}
		// A restore's history left to check is due at once, until none is
		// left: a coin of it is counted, deposited and taken home only once
		// its step has checked it, and each sync checks a slice of it
		// ([`super::restore::HISTORY_STEP`]), so a client that sleeps until
		// a date drains it promptly, never past any coin's exit date. One no
		// sync can check now (the operator unreachable, its last step stopped
		// at an error, or every coin of it waiting for its base to come back
		// to the chain) is due again a minute after the last sync, or after
		// that step when later, not at once over and over; a wallet stopped
		// by a rollback is not woken for it.
		let history = self.history_left()?;
		if history > 0 {
			out["history_left"] = json!(history);
			if !stopped {
				let failed = self.store.meta(super::restore::HISTORY_FAILED)?;
				if self.unreachable()?.is_some() || failed.is_some() || self.history_all_waiting()? {
					let from = failed.and_then(|t| t.parse::<u32>().ok()).filter(|t| *t <= now).map_or(base, |t| t.max(base));
					let retry = from.saturating_add(HISTORY_RETRY);
					next = Some(next.map_or(retry, |n| n.min(retry)));
					if out.get("why").is_none() {
						out["why"] = json!(HISTORY_WAIT_NOTE);
					}
				} else {
					next = Some(now);
					out["why"] = json!(HISTORY_DUE_NOTE);
				}
			}
		}
		let plans = self.plans()?["plans"].clone();
		if plans.as_array().is_some_and(|p| !p.is_empty()) {
			out["plans"] = plans;
		}
		// A coin due home whose exit takes a fee coin the wallet does not
		// hold keeps the schedule due, and sync cannot take it home: what it
		// waits for is said, in `why` when nothing else is. Read only once a
		// coin is due home, and never in the schedule's way: a node that
		// cannot answer leaves it out.
		if let Some(b) = self.home_blocked_beside(now) {
			if out.get("why").is_none() {
				out["why"] = b["why"].clone();
			}
			out["home_blocked"] = b;
		}
		out["next_sync_at"] = json!(next);
		out["due"] = json!(next.is_some_and(|n| n <= now));
		out["next_exit_at"] = json!(next_exit);
		out["exit_due"] = json!(next_exit.is_some_and(|n| n <= now));
		Ok(out)
	}

	/// Keeps the operator's terms for a held round's forfeits from `info`
	/// (`info.fills`), and how it builds its batches (`info.batches`:
	/// whether every refresh round is held for its forfeits, and the service
	/// horizon of a batch without a sweep), for the schedule and the coins'
	/// dates.
	pub(crate) fn remember_fills(&self, info: &Value) -> Result<(), Error> {
		let f = &info["fills"];
		let Some(window) = f["forfeit_window_seconds"].as_u64() else { return Ok(()) };
		let terms = json!({"forfeit_window_seconds": window, "round_interval_seconds": f["round_interval_seconds"].as_u64().unwrap_or(0),
			"no_sweep": info["batches"]["no_sweep"].as_bool().unwrap_or(false),
			"collect_after_seconds": info["batches"]["collect_after_seconds"].as_u64()});
		if self.store.meta(FILLS_TERMS)?.as_deref() != Some(terms.to_string().as_str()) {
			self.store.set_meta(FILLS_TERMS, &terms.to_string())?;
		}
		Ok(())
	}

	/// D74: when `sync` must run next for the takes of on-chain orders the
	/// wallet waits on, `base` the median time of its last sync: every take
	/// not yet released (being submitted, pending, issued, or with its
	/// forfeits signed) wakes the wallet within the operator's round interval
	/// and within half its forfeit window. A take's round is built at the
	/// operator's next round, and its forfeits must reach the operator within
	/// the window of that (by the chain's median time), or the take is void;
	/// a round dropped then runs the take again in another, whose forfeits
	/// are due the same way. `(when, the window, the period)`, or `None`.
	pub(crate) fn take_wakes(&self, base: u32) -> Result<Option<(u32, u32, u32)>, Error> {
		let terms = self.store.meta(FILLS_TERMS)?.and_then(|v| serde_json::from_str::<Value>(&v).ok()).unwrap_or(Value::Null);
		// An operator that builds batches without a sweep holds every round
		// for its forfeits: a refresh giving up coins wakes the wallet too.
		let held = terms["no_sweep"].as_bool().unwrap_or(false);
		let mut waiting = false;
		for (_, body, given, _, state, _, _) in self.store.participations_in(&["submitting", "pending", "issued", "forfeiting"])? {
			if !matches!(state.as_str(), "submitting" | "pending" | "issued" | "forfeiting") {
				continue;
			}
			let gives = serde_json::from_str::<Vec<String>>(&given).is_ok_and(|g| !g.is_empty());
			if Self::is_take(&serde_json::from_str::<Value>(&body).unwrap_or(Value::Null)) || (held && gives) {
				waiting = true;
				break;
			}
		}
		if !waiting {
			return Ok(None);
		}
		let window = terms["forfeit_window_seconds"].as_u64().map_or(DEFAULT_FORFEIT_WINDOW, |w| w.min(u32::MAX as u64) as u32).max(2);
		let interval = terms["round_interval_seconds"].as_u64().unwrap_or(0).min(u32::MAX as u64) as u32;
		let period = if interval > 0 { (window / 2).min(interval) } else { window / 2 }.max(1);
		Ok(Some((base.saturating_add(period), window, period)))
	}

	/// When `sync` must run next for the exits the wallet has started, `base`
	/// the median time their steps were last taken at: one whose claim waits
	/// for its delay, when the delay ends; one still unrolling, two blocks
	/// on; one whose claim is not yet mined, two blocks on, to broadcast it
	/// again (raised when the node's floor rose, or, for a received leaf, as
	/// its timeout nears, and a refund of it in the mempool replaced); one
	/// whose claim is mined, within half an hour, to follow it until it is
	/// final.
	pub(crate) fn exit_wakes(&self, base: u32) -> Result<Option<u32>, Error> {
		let mut next: Option<u32> = None;
		for c in self.store.coins_in("exiting")? {
			let at = match self.store.exit(&c.leaf_id)? {
				Some((state, j, _)) if state == "waiting" => serde_json::from_str::<Value>(&j).ok()
					.and_then(|v| v["claim_from"].as_u64()).map_or(base.saturating_add(EXIT_STEP), |t| t.min(u32::MAX as u64) as u32),
				Some((state, j, _)) if state == "claimed" => {
					let mined = serde_json::from_str::<Value>(&j).ok().is_some_and(|v| v["mined"] == json!(true));
					base.saturating_add(if mined { 1800 } else { EXIT_STEP })
				},
				_ => base.saturating_add(EXIT_STEP),
			};
			next = Some(next.map_or(at, |n| n.min(at)));
		}
		Ok(next)
	}

	/// Whether a coin in `state` is one the wallet may still hold off the
	/// chain, and so brings home when it cannot have it refreshed.
	fn homeward(state: &str) -> bool {
		Self::HOMEWARD.contains(&state)
	}

	/// The states of a coin the wallet still has to bring home or spend ([`Self::homeward`]).
	pub(crate) const HOMEWARD: &'static [&'static str] = &["live", "pending", "given", "forfeited", "offered", "sending", "paying", "receiving"];

	/// The coins whose lineage the wallet watches on the chain
	/// ([`Self::watch_lineages`]): every homeward coin, and each lock between
	/// two holders, the payee's and the payer's.
	pub(crate) const WATCHED: &'static [&'static str] =
		&["live", "pending", "given", "forfeited", "offered", "sending", "paying", "receiving", super::lock::LOCK_IN, super::lock::LOCK_OUT];

	/// The coins the wallet holds live whose latest refresh the operator
	/// refused: given in a participation it refused, voided or let expire,
	/// and not refreshed since (a coin refreshed since is spent, or given
	/// again). By leaf id, with the participation's state.
	pub(crate) fn refused_refreshes(&self) -> Result<BTreeMap<String, String>, Error> {
		// Every coin those participations gave up, the last of them for
		// each, read again only when the store's triggers counted a write to
		// them since ([`super::store::Store::refused_writes`]): a wallet that
		// keeps thousands of them (a maker's) would otherwise read them all,
		// and look up every coin they name, at each call (in every slice of
		// a sync's refresh step, its home step and its schedule). The coins
		// live now are read each call, so the answer is the one reading
		// everything again gives.
		let n = self.store.refused_writes()?;
		let fresh = self.refused_cache.borrow().as_ref().is_some_and(|(k, _)| *k == n);
		if !fresh {
			let mut last = std::collections::HashMap::new();
			for (pid, given, state) in self.store.refused_givens()? {
				let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
				let label = format!("{} {}", &pid[..16.min(pid.len())], state);
				for l in given {
					last.insert(l, label.clone());
				}
			}
			*self.refused_cache.borrow_mut() = Some((n, last));
		}
		let live = self.store.coin_ids_in("live")?;
		let cache = self.refused_cache.borrow();
		let last = &cache.as_ref().expect("set above").1;
		Ok(live.into_iter().filter_map(|l| last.get(&l).map(|v| (l, v.clone()))).collect())
	}

	/// Why the operator could not refresh the wallet's coins, as `sync` last
	/// found it; `None` once a `sync` found it answering.
	pub(crate) fn unreachable(&self) -> Result<Option<String>, Error> {
		Ok(self.store.meta(UNREACHABLE)?.and_then(|v| serde_json::from_str::<Value>(&v).ok())
			.and_then(|v| v["why"].as_str().map(str::to_string)))
	}

	/// Keeps why the operator cannot refresh the wallet's coins now, or
	/// forgets it (`None`) once it answers: nothing is refused for good.
	pub(crate) fn set_unreachable(&self, why: Option<&str>) -> Result<(), Error> {
		match why {
			Some(w) => {
				let since = match self.store.meta(UNREACHABLE)?.and_then(|v| serde_json::from_str::<Value>(&v).ok()) {
					Some(v) => v["since"].clone(),
					None => json!(self.now()?.to_consensus_u32()),
				};
				self.store.set_meta(UNREACHABLE, &json!({"since": since, "why": w}).to_string())
			},
			None => self.store.delete_meta(UNREACHABLE),
		}
	}

	/// The smallest leaf the server takes in `asset`, or a refusal when it
	/// does not serve `asset`, or publishes no smallest leaf for it (one set
	/// as a value, before the operator has a rate to convert it at).
	pub(crate) fn min_leaf(info: &Value, asset: AssetId) -> Result<u64, Error> {
		let a = info["assets"].as_array().into_iter().flatten()
			.find(|a| a["asset"].as_str() == Some(&asset.to_string()))
			.ok_or_else(|| Error::Refused(format!("the server does not serve asset {}", asset)))?;
		if a["min_leaf"].is_null() {
			return Err(Error::Refused(format!("the server publishes no smallest leaf for asset {} now: it sets it as a value of {} in \
				the reference unit and has no rate for the asset yet ({})", asset, a["min_leaf_value"], a["rate"])));
		}
		amount(&a["min_leaf"], "min_leaf")
	}

	/// The refusal of something the operator does not serve in supervised
	/// `asset` (`what` it is), saying what its holder can do with the asset
	/// instead: words a page shows as they are, so they name no command.
	pub(crate) fn supervised_refusal(asset: AssetId, what: &str) -> Error {
		Error::Refused(format!("asset {} is supervised (its issuer can freeze it): {}, as the coin it would make would be out of \
			the freeze's reach. The asset can still be paid to another wallet, swapped with another wallet by a swap offer, \
			withdrawn to an address on the chain, or sold by an order on the chain that this wallet places. Nothing was signed.",
			asset, what))
	}

	/// The landing a new leaf of `asset` the wallet asks for or takes must
	/// carry: `Some` for a supervised asset, at the wallet's landing key with
	/// the allowance the operator publishes, `landing-2` (landing at its own
	/// index) where the operator makes it ([`makes_landing_2`]) and
	/// `landing-1` from an operator that does not; `None` for any other
	/// asset. Whether an asset is supervised is the chain's: the
	/// wallet's own node must list it as `info` says, or the wallet takes no
	/// leaf of it, since an operator that serves a supervised asset in plain
	/// leaves, or a plain asset in landing leaves, says what the chain does
	/// not.
	pub(crate) fn landing_rule(&self, info: &Value, asset: AssetId) -> Result<Option<arca_covenant::Landing>, Error> {
		let served = info["assets"].as_array().into_iter().flatten().find(|a| a["asset"].as_str() == Some(&asset.to_string()));
		let stated = served.and_then(|a| a.get("supervised")).filter(|s| !s.is_null());
		let listed = self.chain.supervised_assets()?.contains(&asset);
		match (stated, listed) {
			(None, false) => Ok(None),
			(Some(_), false) => Err(Error::Refused(format!("the operator serves asset {} as supervised, and the wallet's node does not \
				list it as supervised: the wallet takes no leaf of it", asset))),
			(None, true) => Err(Error::Refused(format!("asset {} is supervised on the chain (the wallet's node lists it), and the \
				operator does not serve it so: its leaves' exits would pay where a freeze does not follow, so the wallet takes no leaf \
				of it", asset))),
			(Some(s), true) => {
				let allowance = amount(&s["landing_allowance"], "landing_allowance")?;
				Ok(Some(arca_covenant::Landing { program: self.keys.landing_program()?, allowance, own_index: makes_landing_2(info) }))
			},
		}
	}

	/// The landing key's address: where every coin of a supervised asset
	/// lands, the wallet's first on-chain address.
	pub(crate) fn landing_address(&self) -> Result<String, Error> {
		let spk = super::keys::p2wpkh(&self.keys.landing()?);
		Ok(self.chain.address(&spk)?.unwrap_or_else(|| hex(spk.as_bytes())))
	}

	/// Whether the holder of a coin of `asset` landing at `program` is
	/// frozen, as the wallet's own node shows it: `(frozen, paused)`. Asked
	/// of the landing's P2WPKH, never of the coin's own Arca script.
	pub(crate) fn landing_frozen(&self, asset: AssetId, program: &[u8; 20]) -> Result<(bool, bool), Error> {
		self.chain.freeze_status(asset, &arca_covenant::landing::landing_script_pubkey(program))
	}

	/// Checks a whole published batch of a supervised asset, the batch at
	/// output `vout` of round `txid`, as its issuer or an auditor reads one:
	/// from the published batch and the chain alone. The batch, of either
	/// kind, is rebuilt from its parts ([`super::round::rebuild_batch`]) and
	/// its batch output compared
	/// with the round's on the wallet's node; then the asset must be
	/// supervised on the wallet's node, every leaf a landing leaf
	/// (`landing-1` or `landing-2`) with the allowance the operator
	/// publishes for the asset, and every output of
	/// the round explicit. Each leaf is listed with where it lands and
	/// whether the node shows that landing frozen. `ok` only when every check
	/// holds; `problems` says which did not.
	pub fn supervised_check(&self, txid: Txid, vout: u32) -> Result<Value, Error> {
		let t = self.server.post("tree", &json!({"txid": txid.to_string(), "vout": vout}))?;
		if t["round_txid"].as_str() != Some(txid.to_string().as_str()) || t["batch_vout"].as_u64() != Some(vout as u64) {
			return Err(Error::Refused(format!("the server published the tree of another batch than {}:{}", txid, vout)));
		}
		let tree = super::round::rebuild_batch(&t)?;
		let asset = match &tree {
			arca_covenant::Batch::Tree(t) => t.params().asset,
			arca_covenant::Batch::Accumulator(a) => a.params().asset,
		};
		let round = self.chain.transaction(&txid)?
			.ok_or_else(|| Error::Refused(format!("round {} is not on the chain the wallet's node holds", txid)))?;
		let mut problems: Vec<String> = vec![];
		match round.output.get(vout as usize) {
			Some(o) if *o == tree.batch_output().txout() => {},
			Some(_) => problems.push(format!("output {} of round {} is not the batch output the published tree builds", vout, txid)),
			None => problems.push(format!("round {} has no output {}", txid, vout)),
		}
		let supervised = self.chain.supervised_assets()?.contains(&asset);
		if !supervised {
			problems.push(format!("asset {} is not supervised on the wallet's node", asset));
		}
		let info = self.server.info()?;
		let allowance = info["assets"].as_array().into_iter().flatten()
			.find(|a| a["asset"].as_str() == Some(asset.to_string().as_str()))
			.and_then(|a| a.get("supervised")).filter(|s| !s.is_null())
			.map(|s| amount(&s["landing_allowance"], "landing_allowance")).transpose()?;
		if allowance.is_none() {
			problems.push(format!("the operator does not serve asset {} as supervised", asset));
		}
		let explicit = arca_covenant::landing::check_explicit(&round);
		if let Err(e) = &explicit {
			problems.push(format!("round {}: {}", txid, e));
		}
		let mut leaves = vec![];
		use super::round::{LeafTerms, NewRecord};
		for (i, r) in (0..tree.len()).map(|i| NewRecord::of(&tree, i)).enumerate() {
			let Some(l) = r.landing().copied().filter(|l| {
				r.template() == l.template() || (r.template() == Template::Htlc3 && l.own_index)
			}) else {
				problems.push(format!("leaf {} is {}, not a landing leaf", i, r.template()));
				leaves.push(json!({"index": i, "template": r.template().to_string(), "value": r.value().to_string()}));
				continue;
			};
			if let Some(a) = allowance.filter(|a| *a != l.allowance) {
				problems.push(format!("leaf {} lands with an allowance of {}, and the operator publishes {}", i, l.allowance, a));
			}
			let spk = l.script_pubkey();
			let (frozen, paused) = if supervised { self.chain.freeze_status(asset, &spk)? } else { (false, false) };
			leaves.push(json!({"index": i, "template": r.template().to_string(), "value": r.value().to_string(),
				"landing": self.chain.address(&spk)?.unwrap_or_else(|| hex(spk.as_bytes())), "landing_program": hex(&l.program),
				"allowance": l.allowance.to_string(), "frozen": frozen, "paused": paused}));
		}
		Ok(json!({"round": txid.to_string(), "vout": vout, "asset": asset.to_string(), "supervised_on_the_node": supervised,
			"published_allowance": allowance.map(|a| a.to_string()), "explicit": explicit.is_ok(), "leaves": leaves,
			"ok": problems.is_empty(), "problems": problems}))
	}

	// -----------------------------------------------------------------------
	// Coins against the chain
	// -----------------------------------------------------------------------

	/// The transactions `record` rests on, as the chain holds them now: for
	/// each batch or board output, the one the wallet stored when that one is
	/// in the active chain or the mempool, else whichever transaction of the
	/// active chain pays the output (another round paying the same batch
	/// output after a rollback, say), and only when none does, the one the
	/// wallet stored, which is then out of the chain. What the wallet stored
	/// is never taken over what the chain holds.
	pub(crate) fn base_txs(&self, record: &CoinRecord) -> Result<Vec<Transaction>, Error> {
		let mut outs = vec![];
		base_outputs(record, &mut outs)?;
		let mut txs: Vec<Transaction> = vec![];
		for o in outs {
			if txs.iter().any(|t| t.output.contains(&o)) {
				continue;
			}
			let stored = self.known_base(&o)?;
			if let Some(t) = &stored {
				let (in_chain, in_mempool) = self.chain.whereabouts(&t.txid())?;
				if in_chain || in_mempool {
					txs.push(t.clone());
					continue;
				}
			}
			let payer = match self.board_base(record, &o)? {
				Some(t) => Some(t),
				None => self.chain_payer(record, &o)?,
			};
			match (payer, stored) {
				(Some(t), _) => {
					self.put_and_index_base(&t)?;
					txs.push(t);
				},
				(None, Some(t)) => txs.push(t),
				(None, None) => return Err(Error::Missing(format!("no transaction on the chain pays the batch or board output {} it rests on",
					hex(o.script_pubkey.as_bytes())))),
			}
		}
		Ok(txs)
	}

	/// The transactions `record` rests on as the wallet accepted it: preferring
	/// the coin's own stored `coin_bases` (resolved across all base outputs
	/// before any global fallback so a multi-output fallback transaction never
	/// shadows a coin's own stored base), falling back to the global base index
	/// or the chain only for outputs with no matching stored coin base.
	pub(crate) fn accepted_bases(&self, record: &CoinRecord, coin_bases: &[String]) -> Result<Vec<Transaction>, Error> {
		let mut outs = vec![];
		base_outputs(record, &mut outs)?;
		let mut txs: Vec<Transaction> = vec![];
		let mut missing = vec![];
		for o in outs {
			if txs.iter().any(|t| t.output.contains(&o)) {
				continue;
			}
			match self.known_base_in(&o, coin_bases)? {
				Some(t) => txs.push(t),
				None => missing.push(o),
			}
		}
		for o in missing {
			if txs.iter().any(|t| t.output.contains(&o)) {
				continue;
			}
			let known = match self.known_base(&o)? {
				Some(t) => Some(t),
				None => self.board_base(record, &o)?,
			};
			match known {
				Some(t) => txs.push(t),
				None => match self.chain_payer(record, &o)? {
					Some(t) => txs.push(t),
					None => return Err(Error::Missing(format!("no transaction on the chain pays the batch or board output {} it rests on",
						hex(o.script_pubkey.as_bytes())))),
				},
			}
		}
		Ok(txs)
	}

	/// Resolves `record` for unilateral exit: preserves every accepted base that
	/// remains in the chain or mempool, and when any accepted base has left the
	/// chain, supplements still-live accepted bases with live `base_txs` only
	/// when the merged set passes `resolve` (so a valid reorg replacement
	/// unblocks accumulator exits without shadowing still-live accepted bases,
	/// while a failing replacement falls back to the accepted bases to exit).
	pub(crate) fn resolve_for_exit(
		&self,
		record: &CoinRecord,
		coin_bases: &[String],
		policy: &WalletPolicy,
	) -> Result<ValidCoin, Error> {
		let accepted = self.accepted_bases(record, coin_bases)?;
		let mut live_accepted = Vec::with_capacity(accepted.len());
		let mut any_orphaned = false;
		for t in &accepted {
			let (in_chain, in_mempool) = self.chain.whereabouts(&t.txid())?;
			if in_chain || in_mempool {
				live_accepted.push(t.clone());
			} else {
				any_orphaned = true;
			}
		}
		if any_orphaned {
			if let Ok(live) = self.base_txs(record) {
				let mut merged = live_accepted;
				for t in live {
					if !merged.iter().any(|k| k.txid() == t.txid()) {
						merged.push(t);
					}
				}
				if let Ok(coin) = self.resolve(record, &merged, policy) {
					return Ok(coin);
				}
			}
		}
		self.resolve(record, &accepted, policy).map_err(|e| Error::Refused(e.to_string()))
	}

	/// The board transaction paying `o`, the output of a board `record` rests
	/// on, as the operator names it (`board_status`) and the node holds it in
	/// a block of its active chain, as the scan finds it: one request of each,
	/// in place of a scan of the node's set of unspent outputs. A board rolled
	/// back into the mempool is not taken, so its coin waits. The operator's
	/// answer only says where to look; a transaction that does not pay `o`,
	/// or that the node does not hold, is not taken, and `None` sends the
	/// wallet to the scan.
	fn board_base(&self, record: &CoinRecord, o: &TxOut) -> Result<Option<Transaction>, Error> {
		fn boards<'a>(r: &'a CoinRecord, out: &mut Vec<&'a arca_covenant::BoardRecord>) {
			match r {
				CoinRecord::Board(b) => out.push(b),
				CoinRecord::Leaf { .. } | CoinRecord::Accumulator { .. } => {},
				CoinRecord::Transfer(_) | CoinRecord::Fill(_) => r.parents().into_iter().for_each(|p| boards(p, out)),
			}
		}
		let mut all = vec![];
		boards(record, &mut all);
		let Some(b) = all.into_iter().find(|b| b.output().txout() == *o) else { return Ok(None) };
		let Ok(v) = self.server.post("board_status", &json!({"leaf_id": b.leaf_id().to_string()})) else { return Ok(None) };
		let (Some(txid), Some(vout)) = (v["txid"].as_str().and_then(|t| Txid::from_str(t).ok()), v["vout"].as_u64()) else { return Ok(None) };
		self.chain.read_ahead_of(std::slice::from_ref(&txid), &[]);
		let Some(tx) = self.chain.transaction(&txid)? else { return Ok(None) };
		if tx.output.get(vout as usize) != Some(o) || !self.chain.whereabouts(&txid)?.0 {
			return Ok(None);
		}
		Ok(Some(tx))
	}

	/// The note a board coin the wallet reads final holds while it waits
	/// for the operator, or `None` when it is live: once the operator's
	/// `board_status` says credited. The operator co-signs nothing from a
	/// board it has not credited (`not_live`), and it follows the chain on
	/// its own clock, a block or a pass behind the wallet at times.
	///
	/// It is asked until it has credited the board as mined in the block
	/// the chain holds it in now, which the wallet keeps: so a coin made live
	/// by a restore or another device's catch-up, by a sync at which the
	/// operator could not be asked, or before a rollback that mined the board
	/// again in another block, is asked again before it pays. A board the
	/// operator does not know (`unknown_board`) is not credited. One it holds
	/// lost is never credited: its note says so ([`BOARD_LOST`]), and it is
	/// not offered as settling ([`Wallet::round_first`]). When the operator
	/// cannot be asked, a coin live before stays live (`was_live`), and any
	/// other waits.
	pub(crate) fn board_waits(&self, b: &arca_covenant::BoardRecord, base: Option<&str>, was_live: bool, note: &str)
		-> Result<Option<String>, Error>
	{
		let leaf = b.leaf_id().to_string();
		let block = match base.and_then(|t| Txid::from_str(t).ok()) {
			Some(t) => self.chain.tx_block(&t)?.map(|(h, _)| h.to_string()),
			None => None,
		};
		let key = format!("{}{}", BOARD_CREDITED_AT, leaf);
		if block.is_some() && self.store.meta(&key)? == block {
			return Ok(None);
		}
		let was = if note.starts_with(REDOING) { REDOING } else { "" };
		let waiting = |state: &str| format!("{}{}{} yet (it reads it {}): the operator credits a board once its transaction is final as \
			it reads the chain", was, BOARD_NOT_CREDITED, leaf, state);
		match self.server.post("board_status", &json!({"leaf_id": leaf})) {
			Ok(v) => match v["state"].as_str() {
				Some("credited") => {
					if let Some(h) = block {
						self.store.set_meta(&key, &h)?;
					}
					Ok(None)
				},
				Some("lost") => Ok(Some(format!("{}{}{}: it holds it lost, its transaction having stayed out of every block for longer \
					than it waits, and credits it no more although the chain holds it now; the coin pays nothing in the tree and no round \
					settles it: exit takes it home", was, BOARD_LOST, leaf))),
				Some(other) => Ok(Some(waiting(other))),
				None => Ok(Some(waiting("unknown"))),
			},
			Err(Error::Server { code, .. }) if code == "unknown_board" => Ok(Some(waiting("unknown: it holds no such board"))),
			Err(_) if was_live => Ok(None),
			Err(e) => Ok(Some(waiting(&format!("unknown: it could not be asked ({})", e)))),
		}
	}

	/// The most rounds [`Self::batch_base`] reads of one `batch_status`
	/// answer.
	const BATCH_ROUNDS_READ: usize = 3;

	/// The round transaction paying `o`, the batch output of a round leaf
	/// `record` rests on, as the operator names it (`batch_status`) and the
	/// node holds it in its active chain: read by txid, so a batch output
	/// spent since (the watcher unrolled the batch to reclaim nodes its
	/// holders released) is found without reading blocks. The operator's
	/// answer only says where to look: a transaction that does not pay `o`,
	/// or is not in the active chain, is not taken.
	fn batch_base(&self, record: &CoinRecord, o: &TxOut) -> Result<Option<Transaction>, Error> {
		fn leaves(r: &CoinRecord, out: &mut Vec<(arca_covenant::LeafId, TxOut)>) {
			match r {
				CoinRecord::Leaf { record, .. } => {
					if let (Ok(id), Ok(b)) = (record.leaf_id(), record.branch()) {
						out.push((id, b.batch_output().txout()));
					}
				},
				CoinRecord::Accumulator { record, .. } => {
					if let (Ok(id), Ok(b)) = (record.leaf_id(), record.batch_output()) {
						out.push((id, b.txout()));
					}
				},
				CoinRecord::Board(_) => {},
				CoinRecord::Transfer(_) | CoinRecord::Fill(_) => r.parents().into_iter().for_each(|p| leaves(p, out)),
			}
		}
		let mut all = vec![];
		leaves(record, &mut all);
		let Some((id, _)) = all.into_iter().find(|(_, out)| out == o) else { return Ok(None) };
		let Ok(v) = self.server.post("batch_status", &json!({"leaf_id": id.to_string()})) else { return Ok(None) };
		// A leaf is in one round; a few are read at most, whatever the
		// operator lists, so no answer has the wallet read without end.
		for r in v["rounds"].as_array().into_iter().flatten().take(Self::BATCH_ROUNDS_READ) {
			let (Some(txid), Some(vout)) = (r["round_txid"].as_str().and_then(|t| Txid::from_str(t).ok()), r["vout"].as_u64()) else { continue };
			self.chain.read_ahead_of(std::slice::from_ref(&txid), &[]);
			let Some(tx) = self.chain.transaction(&txid)? else { continue };
			if tx.output.get(vout as usize) == Some(o) && self.chain.whereabouts(&txid)?.0 {
				return Ok(Some(tx));
			}
		}
		Ok(None)
	}

	/// The transaction of the active chain that pays `o`, an output `record`
	/// rests on: where the operator says a round leaf's round is
	/// ([`Self::batch_base`]), else found in the set of unspent outputs, else
	/// by reading the blocks from before the wallet's birthday.
	///
	/// The operator is asked first because the scan is the node's
	/// `scantxoutset`, which reads the whole set of unspent outputs and runs
	/// one at a time on a node: on a node many wallets share it took five
	/// minutes, ahead of a taker's quote of a resting order whose coin rests on
	/// another wallet's round, and the wallet answered nothing else meanwhile.
	/// The operator's answer is checked against the chain as the scan's is.
	fn chain_payer(&self, record: &CoinRecord, o: &TxOut) -> Result<Option<Transaction>, Error> {
		if let Some(t) = self.batch_base(record, o)? {
			return Ok(Some(t));
		}
		let found = self.chain.coins_at(std::slice::from_ref(&o.script_pubkey))?.into_iter()
			.find(|(_, out, _)| out == o).map(|(op, _, _)| op.txid);
		match found {
			Some(txid) => self.chain.transaction(&txid),
			None => {
				let from: u64 = self.store.meta("birthday")?.and_then(|b| b.parse().ok()).unwrap_or(0);
				Ok(self.chain.find_payment(o, from.saturating_sub(1000))?.map(|(t, _)| t))
			},
		}
	}

	/// Persists `tx` with `role = 'base'` (`INSERT OR REPLACE`, making it the
	/// newest durable base for its outputs) and updates `self.base_index` in
	/// lockstep. Advances `scanned` only when the index was already current
	/// right before this write, `PRAGMA data_version` did not change, and
	/// `base_gen` incremented by exactly 1; otherwise invalidates `scanned` so
	/// the next `known_base` rebuilds cleanly from SQLite.
	fn put_and_index_base(&self, tx: &Transaction) -> Result<(), Error> {
		let txid = tx.txid().to_string();
		let pre = self.store.base_watermark().ok();
		let existed = self.store.tx(&txid)?.is_some();
		self.store.put_tx(&txid, &elements::encode::serialize(tx), "base")?;
		let post = self.store.base_watermark().ok();
		self.record_indexed_base(tx, pre, post, existed);
		Ok(())
	}

	fn record_indexed_base(&self, tx: &Transaction, pre: Option<(u64, i64)>, post: Option<(u64, i64)>, existed: bool) {
		let txid = tx.txid().to_string();
		let mut idx = self.base_index.borrow_mut();
		if !idx.txs.contains_key(&txid) && idx.txs.len() >= BASE_INDEX_MAX {
			idx.txs.clear();
		}
		for out in &tx.output {
			idx.by_output.insert(elements::encode::serialize(out), txid.clone());
		}
		idx.base_role_txids.insert(txid.clone());
		if existed {
			// Preserve the already-stored raw bytes (witness/proofs) in SQLite:
			// evict any cached tx so `known_base` decodes the stored copy on demand.
			idx.txs.remove(&txid);
		} else {
			idx.txs.insert(txid, tx.clone());
		}
		match (idx.scanned, pre, post) {
			(Some((sg, sdv)), Some((pg, pdv)), Some((ng, ndv)))
				if sg == pg && sdv == pdv && ndv == pdv && ng == pg.wrapping_add(1) =>
			{
				idx.scanned = Some((ng, ndv));
			},
			_ => {
				idx.scanned = None;
			},
		}
	}

	fn load_base_entry(idx: &mut BaseIndex, txid: String, raw: &[u8], is_base_role: bool) -> Result<(), Error> {
		let t: Transaction = elements::encode::deserialize(raw).map_err(|e| Error::Store(e.to_string()))?;
		for out in &t.output {
			idx.by_output.entry(elements::encode::serialize(out)).or_insert_with(|| txid.clone());
		}
		if is_base_role {
			idx.base_role_txids.insert(txid.clone());
		}
		if idx.txs.len() < BASE_INDEX_MAX {
			idx.txs.insert(txid, t);
		}
		Ok(())
	}

	/// Takes `tx` as a base transaction the wallet knows: stored, and indexed
	/// by the outputs it pays, so `known_base` finds it without asking the
	/// chain. Only a transaction of the active chain is taken; a coin uses it
	/// only where it pays an output the coin's record names.
	pub(crate) fn hint_base(&self, tx: &Transaction) -> Result<bool, Error> {
		if !self.chain.whereabouts(&tx.txid())?.0 {
			return Ok(false);
		}
		let txid = tx.txid().to_string();
		if let Ok(mark) = self.store.base_watermark() {
			let idx = self.base_index.borrow();
			let already_winner = idx.scanned == Some(mark)
				&& idx.base_role_txids.contains(&txid)
				&& tx.output.iter().all(|out| idx.by_output.get(&elements::encode::serialize(out)).map(String::as_str) == Some(txid.as_str()));
			if already_winner {
				return Ok(true);
			}
		}
		self.put_and_index_base(tx)?;
		Ok(true)
	}

	fn ensure_base_index(&self, idx: &mut BaseIndex) -> Result<(), Error> {
		let mark = self.store.base_watermark()?;
		if idx.scanned == Some(mark) {
			return Ok(());
		}
		idx.txs.clear();
		idx.by_output.clear();
		idx.base_role_txids.clear();
		idx.scanned = None;
		let mut seen = std::collections::HashSet::new();
		for (txid, raw) in self.store.base_txs()? {
			if seen.insert(txid.clone()) {
				Self::load_base_entry(idx, txid, &raw, true)?;
			}
		}
		for txid in self.store.coin_base_txids()? {
			if !seen.insert(txid.clone()) {
				continue;
			}
			if let Some(raw) = self.store.tx(&txid)? {
				Self::load_base_entry(idx, txid, &raw, false)?;
			}
		}
		idx.scanned = Some(mark);
		Ok(())
	}

	fn load_indexed_tx(&self, idx: &mut BaseIndex, txid: String) -> Result<Option<Transaction>, Error> {
		if let Some(t) = idx.txs.get(&txid) {
			return Ok(Some(t.clone()));
		}
		let Some(raw) = self.store.tx(&txid)? else {
			return Ok(None);
		};
		let t: Transaction = elements::encode::deserialize(&raw).map_err(|e| Error::Store(e.to_string()))?;
		if idx.txs.len() >= BASE_INDEX_MAX {
			idx.txs.clear();
		}
		idx.txs.insert(txid, t.clone());
		Ok(Some(t))
	}

	/// The latest base transaction stored in the wallet that pays `o`, if any:
	/// prefers newest `role = 'base'` entries so `base_txs` finds chain-observed
	/// replacement bases without repeated `batch_status`/`scantxoutset` calls,
	/// while bounding decoded `Transaction` objects in memory to `BASE_INDEX_MAX`.
	fn known_base(&self, o: &TxOut) -> Result<Option<Transaction>, Error> {
		let key = elements::encode::serialize(o);
		let mut idx = self.base_index.borrow_mut();
		self.ensure_base_index(&mut idx)?;
		let Some(txid) = idx.by_output.get(&key).cloned() else {
			return Ok(None);
		};
		self.load_indexed_tx(&mut idx, txid)
	}

	/// The transaction among a coin's own accepted `coin_bases` that pays `o`,
	/// resolved directly through the bounded tx cache / store so neither
	/// unaccepted `role = 'base'` writes nor another coin's accepted replacement
	/// can shadow the base this coin was accepted on.
	fn known_base_in(&self, o: &TxOut, coin_bases: &[String]) -> Result<Option<Transaction>, Error> {
		if coin_bases.is_empty() {
			return Ok(None);
		}
		let mut idx = self.base_index.borrow_mut();
		self.ensure_base_index(&mut idx)?;
		for txid in coin_bases {
			if let Some(t) = self.load_indexed_tx(&mut idx, txid.clone())? {
				if t.output.contains(o) {
					return Ok(Some(t));
				}
			}
		}
		Ok(None)
	}

	/// Checks `record` against the chain under `policy`, owned by the wallet
	/// key of `nonce` when given: the library's validation, and where each
	/// base transaction stands.
	pub(crate) fn assess(&self, record: &CoinRecord, policy: &WalletPolicy, owner: Option<(&XOnlyPublicKey, &[u8; 32])>)
		-> Result<Assessed, Error>
	{
		self.assess_with(record, policy, owner, true)
	}

	/// [`Self::assess`], optionally prefetching unspent status and raw base
	/// transaction bytes (`prefetch_unspent = true`, for receipt checks) or
	/// only finality metadata (`prefetch_unspent = false`, for held-coin
	/// checks that already hold base transactions locally).
	pub(crate) fn assess_with(
		&self,
		record: &CoinRecord,
		policy: &WalletPolicy,
		owner: Option<(&XOnlyPublicKey, &[u8; 32])>,
		prefetch_unspent: bool,
	) -> Result<Assessed, Error> {
		let txs = self.base_txs(record)?;
		let valid = match owner {
			Some((k, n)) => record.validate(&txs, policy, k, n),
			None => self.resolve(record, &txs, policy),
		}.map_err(|e| Error::Refused(e.to_string()))?;
		self.finish_assess(valid, txs, prefetch_unspent)
	}

	/// Prefetches chain state and reads finality for `txs` after `record` has
	/// already validated into `valid`, avoiding redundant `base_txs` lookups
	/// when callers retry validation under multiple policies.
	pub(crate) fn finish_assess(
		&self,
		valid: ValidCoin,
		txs: Vec<Transaction>,
		prefetch_unspent: bool,
	) -> Result<Assessed, Error> {
		let txids: Vec<Txid> = txs.iter().map(|t| t.txid()).collect();
		if prefetch_unspent {
			// Where each base is, its block's header, and whether each output the
			// coin descends from stands, read together: what the finality below
			// and the receipt's checks of the roots and boards ask.
			let mut outpoints = valid.roots();
			outpoints.extend(valid.boards());
			self.chain.read_ahead_of(&txids, &outpoints);
		} else {
			self.chain.read_ahead_finality(&txids);
		}
		let mut bases = Vec::with_capacity(txs.len());
		for t in txs {
			let f = self.chain.finality(&t.txid())?;
			bases.push((t, f));
		}
		Ok(Assessed { valid, bases })
	}

	/// The earliest service expiry of the boards `record` rests on, each
	/// [`BOARD_LIFETIME`] after the median time of the block of the active
	/// chain that holds it (`bases`, as [`Self::assess`] finds them), and of
	/// the batches without a sweep it rests on, each the operator's service
	/// horizon (`info.batches.collect_after_seconds`, 28 days unless it said
	/// otherwise) after its round's block, or, for a batch of claim leaves,
	/// after their deadline where that is later (the operator serves such a
	/// batch so long that a claim taken up by its deadline, a vesting one
	/// included, is served as long as any coin after its round): neither
	/// expires, but the operator serves a coin on it only until then, and
	/// collects it on the chain after. `None` when it rests on neither in a
	/// block.
	pub(crate) fn board_expiry(&self, record: &CoinRecord, bases: &[(Transaction, Finality)]) -> Result<Option<u32>, Error> {
		fn boards(r: &CoinRecord, out: &mut Vec<(TxOut, bool, u32)>) {
			match r {
				CoinRecord::Board(b) => out.push((b.output().txout(), true, 0)),
				CoinRecord::Leaf { record, .. } if !record.schedule.expires() =>
					out.extend(record.branch().ok().map(|b| (b.batch_output().txout(), false,
						record.claim.as_ref().map_or(0, |c| c.deadline.to_consensus_u32())))),
				CoinRecord::Leaf { .. } | CoinRecord::Accumulator { .. } => {},
				CoinRecord::Transfer(_) | CoinRecord::Fill(_) => r.parents().into_iter().for_each(|p| boards(p, out)),
			}
		}
		let mut outs = vec![];
		boards(record, &mut outs);
		let horizon = self.store.meta(FILLS_TERMS)?.and_then(|v| serde_json::from_str::<Value>(&v).ok())
			.and_then(|t| t["collect_after_seconds"].as_u64()).map_or(BOARD_LIFETIME, |h| h.min(u32::MAX as u64) as u32);
		let mut earliest: Option<u32> = None;
		for (o, board, deadline) in outs {
			let Some(t) = bases.iter().find(|(t, f)| t.output.contains(&o) && f.height().is_some()).map(|(t, _)| t) else { continue };
			// The base's own block, by its hash: each block's header is read
			// once, not again at every complete re-check.
			if let Some(m) = self.chain.block_time(&t.txid())? {
				let e = if board { m.saturating_add(BOARD_LIFETIME) } else { m.max(deadline).saturating_add(horizon) };
				earliest = Some(earliest.map_or(e, |x| x.min(e)));
			}
		}
		Ok(earliest)
	}

	/// When a coin expires as the operator serves it: its first expiry, or
	/// the service expiry of a board it rests on, whichever comes first.
	pub(crate) fn service_expiry(&self, record: &CoinRecord, a: &Assessed) -> Result<u32, Error> {
		let e = a.valid.expiry.to_consensus_u32();
		Ok(self.board_expiry(record, &a.bases)?.map_or(e, |b| b.min(e)))
	}

	/// The store's row for a coin the wallet accepts.
	pub(crate) fn row(&self, record: &CoinRecord, a: &Assessed, state: &str, note: &str) -> Result<CoinRow, Error> {
		let (_, nonce) = owner_of(record);
		let bytes = record.to_bytes().map_err(|e| Error::Refused(e.to_string()))?;
		for (t, _) in &a.bases {
			self.put_and_index_base(t)?;
		}
		Ok(CoinRow {
			leaf_id: a.valid.id.to_string(), owner_nonce: nonce, kind: kind_of(record).into(),
			asset: a.valid.asset.to_string(), value: a.valid.value, record: bytes, salt: a.valid.leaf.salt,
			state: state.into(), note: note.into(), expiry: self.service_expiry(record, a)?,
			bases: a.bases.iter().map(|(t, _)| t.txid().to_string()).collect(), spent_by: None,
		})
	}

	/// [`CoinRecord::resolve`]: every check of `record` against `txs`, the
	/// transactions it rests on, under `policy`. The answer depends on those
	/// three alone, so the wallet keeps it and answers again from it when all
	/// three are the same: the checks are those of a fresh resolve, and the
	/// transactions are as the chain holds them when they are read
	/// ([`super::chain`]).
	pub(crate) fn resolve(&self, record: &CoinRecord, txs: &[Transaction], policy: &WalletPolicy)
		-> Result<ValidCoin, arca_covenant::TransferError>
	{
		let Ok(bytes) = record.to_bytes() else { return record.resolve(txs, policy) };
		let mut e = elements::hashes::sha256::Hash::engine();
		use elements::hashes::HashEngine;
		e.input(&(bytes.len() as u64).to_le_bytes());
		e.input(&bytes);
		for t in txs {
			let raw = elements::encode::serialize(t);
			e.input(&(raw.len() as u64).to_le_bytes());
			e.input(&raw);
		}
		let key = elements::hashes::sha256::Hash::from_engine(e).to_byte_array();
		if let Some(r) = self.resolved.borrow().get(&key).and_then(|l| l.iter().find(|(p, _)| p == policy)) {
			return r.1.clone();
		}
		let r = record.resolve(txs, policy);
		let mut kept = self.resolved.borrow_mut();
		if kept.values().map(Vec::len).sum::<usize>() >= RESOLVED_MAX {
			kept.clear();
		}
		kept.entry(key).or_default().push((*policy, r.clone()));
		r
	}

	/// A held coin's record, decoded.
	pub(crate) fn record_of(c: &CoinRow) -> Result<CoinRecord, Error> {
		CoinRecord::from_bytes(&c.record).map_err(|e| Error::Store(format!("coin {}: {}", c.leaf_id, e)))
	}

	/// A held coin, resolved as its owner holds it now.
	pub(crate) fn held(&self, c: &CoinRow) -> Result<(CoinRecord, Assessed), Error> {
		let record = Self::record_of(c)?;
		let a = self.assess_with(&record, &self.receipt_policy(self.now()?), None, false)?;
		Ok((record, a))
	}

	/// A held coin, resolved under [`Self::followed_policy`] (no receipt-horizon
	/// refusal within the exit-deadline window), as needed to end, deposit, or
	/// home an already-held lock near its batch expiry.
	pub(crate) fn held_followed(&self, c: &CoinRow) -> Result<(CoinRecord, Assessed), Error> {
		let record = Self::record_of(c)?;
		let first = super::pay::first_expiry(&record).unwrap_or(u32::MAX);
		let a = self.assess_with(&record, &self.followed_policy(first, self.now()?), None, false)?;
		Ok((record, a))
	}

	// -----------------------------------------------------------------------
	// The re-check
	// -----------------------------------------------------------------------

	/// Checks every coin the wallet can spend, or is waiting on, against the
	/// chain as it is now: a coin whose round or board is not final (a
	/// rollback took it out, or it has not got there yet) is not spendable,
	/// and one whose bases are final again is. A board held as lost whose
	/// transaction the chain holds and the server reports credited is checked
	/// with them. Each base is read from the
	/// chain first: when another transaction now pays a batch output the
	/// wallet's coin rests on, the checks run on that one, and a coin that
	/// fails them on a base the chain holds goes into its exit at once. Run on
	/// start and after any reorganisation. On a chain that has only grown since
	/// the last complete re-check (the previous tip active, the node's anchor
	/// status and finality mode unchanged, and on an explicit-finality chain
	/// the tip healthy with a standing anchor path, operational chain, no
	/// unresolved conflict, and the reference final block still final with
	/// non-decreasing `anchordepth`), a live coin without a claim lapse is read
	/// again only when an output it descends from no longer stands (one
	/// `gettxout` batch for every coin) or its exit date is near; every other
	/// coin is read again every time. After a rollback, a finality-mode change,
	/// an unresolved conflict, a non-standing anchor, an unoperational chain,
	/// no reference final block recorded, or a drop in the reference block's
	/// `anchordepth`, every coin and round is read again. Returns what changed,
	/// how many coins were read again (`read_again`), and whether the tip the
	/// wallet last saw has been reorganised away.
	pub fn recheck(&mut self) -> Result<Value, Error> {
		self.recheck_scope(true)
	}

	/// The part of the re-check that concerns the coins the wallet holds:
	/// each coin against the chain and the lineage watch, as
	/// [`Self::recheck`] runs them, without following its participations'
	/// rounds (a round that can never return, a re-run's round that stands),
	/// which give coins back or move a participation on and guard no spend.
	/// A program that answers others from the wallet (a maker's firm offer)
	/// asks for it on its answer path and runs `sync` or `recheck` on a timer,
	/// which do the rest. It is not recorded as a complete re-check: the next
	/// command that asks for none runs the complete one.
	pub(crate) fn recheck_coins(&mut self) -> Result<Value, Error> {
		self.recheck_scope(false)
	}

	fn recheck_scope(&mut self, all: bool) -> Result<Value, Error> {
		let tip = self.chain.tip()?;
		let drops = self.chain.view_drops();
		let last_h: Option<u64> = self.store.meta("tip_height")?.and_then(|v| v.parse().ok());
		let last_hash = self.store.meta("tip_hash")?;
		let reorg = match (last_h, &last_hash) {
			(Some(h), Some(hash)) => self.chain.block_hash(h)?.map(|b| b.to_string()).as_ref() != Some(hash),
			_ => false,
		};
		let anchors = self.chain.anchor_word()?;
		let steady = self.chain.finality_steady(&tip.hash)?;
		let start_unop = if all && matches!(steady, super::chain::FinalitySteady::Unsteady) {
			self.chain.tip_unoperational(&tip.hash)?
		} else {
			None
		};
		let (steady_ok, kept_ref) = self.finality_steady_since(steady)?;
		let kept_ref = if !reorg { kept_ref } else { None };
		// Capture the next pass's finality baseline before checking any coins
		// or rounds so a mid-pass drop in `anchordepth` cannot be masked by a
		// lower end-of-pass read.
		let (next_mode, next_ref) = if all {
			match steady {
				super::chain::FinalitySteady::Legacy => ("legacy", None),
				super::chain::FinalitySteady::Explicit => ("explicit", self.chain.latest_final_ref(&tip)?.or(kept_ref)),
				super::chain::FinalitySteady::Unsteady => ("", None),
			}
		} else {
			("", None)
		};
		// Since the last complete re-check, the chain has only grown: no base
		// left it, the finality mode did not change, and no final block
		// stopped being final (on a legacy chain, its certificate stands and
		// its anchor only gets deeper while the node's anchor status is as it
		// was; on an explicit-finality chain, the tip reports a standing
		// anchor path, an operational chain, and no unresolved conflict, and
		// the stored reference final block still reports a standing final
		// proof with an `anchordepth` at least as deep as recorded). A live
		// coin without a claim lapse can then change only by a spend of an
		// output it descends from, or by its exit date coming; pending coins,
		// claim-1 coins with a lapse, and rounds not yet final are still read
		// in full. After a rollback, a mode change, an unresolved conflict, a
		// changed anchor status, no reference final block recorded, a drop in
		// reference `anchordepth`, or with no earlier complete re-check, every
		// coin and round is read again.
		let grown = last_h.is_some() && !reorg && self.store.meta("tip_anchors")?.as_deref() == Some(anchors.as_str())
			&& steady_ok;
		let now_s = tip.median_time;
		// Only the coins the checks below can concern (a spent coin's record is never read).
		let coins = self.store.coins_in_states(Self::HOMEWARD)?;
		let moved = if grown { self.coins_with_moved_roots(&coins.iter().filter(|c| c.state == "live").cloned().collect::<Vec<_>>())? } else { BTreeSet::new() };
		let skip: BTreeSet<String> = if grown {
			coins.iter().filter(|c| c.state == "live" && !moved.contains(&c.leaf_id)
				&& (now_s as u64) + WalletPolicy::EXIT_DEADLINE as u64 + 600 < c.expiry as u64
				&& Self::record_of(c).is_ok_and(|r| r.lapse().is_none()))
				.map(|c| c.leaf_id.clone()).collect()
		} else {
			BTreeSet::new()
		};
		// What the checks below read of each coin's rounds and boards, read
		// ahead in a few requests where the node takes a batch.
		let mut bases: Vec<Txid> = vec![];
		for c in &coins {
			if Self::homeward(&c.state) && !skip.contains(&c.leaf_id) {
				bases.extend(c.bases.iter().filter_map(|t| Txid::from_str(t).ok()));
			}
		}
		bases.sort();
		bases.dedup();
		// A board's output, looked up unspent: the outputs of each board the
		// wallet keeps (a board has a few; a round's are left to be read as
		// they are needed).
		let mut outpoints = vec![];
		let mut missing_bases: BTreeSet<Txid> = BTreeSet::new();
		for t in &bases {
			match self.store.tx(&t.to_string())?.and_then(|raw| elements::encode::deserialize::<Transaction>(&raw).ok()) {
				Some(tx) => {
					if tx.output.len() <= 4 {
						outpoints.extend((0..tx.output.len() as u32).map(|i| OutPoint::new(*t, i)));
					}
				},
				None => { missing_bases.insert(*t); },
			}
		}
		if !outpoints.is_empty() {
			let _ = self.chain.unspent_many(&outpoints);
		}
		let now = MedianTime::from_consensus(tip.median_time).map_err(|e| Error::Node(e.to_string()))?;
		let mut before: BTreeMap<String, String> = self.store.active_coin_states()?;
		// A step of an offline-refresh plan the wallet took up whose round can
		// never return did not happen: the coin it gave up is the wallet's
		// again, and is checked with the others below.
		let phase = web_time::Instant::now();
		let mut ms = serde_json::Map::new();
		let mut lap = |name: &str, at: &mut web_time::Instant| {
			ms.insert(name.to_string(), json!(at.elapsed().as_millis() as u64));
			*at = web_time::Instant::now();
		};
		let mut at = phase;
		// A restored plan whose first coin the wallet holds now is checked
		// against it first, whether or not the operator answers: one the
		// wallet did not make names that coin no more.
		let mut changes = self.check_restored_plans()?;
		changes.extend(self.plan_rounds_gone()?);
		let revived: Vec<String> = self.lost_boards_credited()?.into_iter().map(|c| c.leaf_id).collect();
		let mut checked = self.store.coins_in_states(&["pending", "live"])?;
		let swap_held = self.accepted_swap_coins()?;
		let mut unpaid_claims = vec![];
		let mut board_spent: Vec<String> = vec![];
		for id in &revived {
			if !checked.iter().any(|c| &c.leaf_id == id) {
				checked.extend(self.store.coin(id)?);
			}
		}
		checked.retain(|c| revived.contains(&c.leaf_id)
			|| (matches!(c.state.as_str(), "pending" | "live") && !skip.contains(&c.leaf_id)));
		let mut ahead = super::chain::FinalityWindows::new(checked.iter()
			.map(|c| c.bases.iter().filter_map(|t| Txid::from_str(t).ok()).collect()).collect());
		for (i, c) in checked.into_iter().enumerate() {
			if let Some(window) = ahead.at(i) {
				let missing: Vec<Txid> = window.iter().filter(|t| missing_bases.contains(*t)).copied().collect();
				if !missing.is_empty() {
					self.chain.read_ahead_of(&missing, &[]);
				}
				self.chain.read_ahead_finality(&window);
			}
			let record = Self::record_of(&c)?;
			// A claim-1 leaf still held from the deadline on is its payer's
			// again, by the distribution's terms: no loss of the wallet's, and
			// nothing more to do. Before it, the claim is paid on below.
			if let Some(l) = record.lapse() {
				if c.state == "live" && now.to_consensus_u32() >= l.deadline.to_consensus_u32() {
					let why = format!("a claim not paid on by its distribution's deadline (median time {}): it goes back to its payer, \
						by the distribution's terms", l.deadline.to_consensus_u32());
					self.store.set_coin_state(&c.leaf_id, "lapsed", &why)?;
					changes.push(json!({"leaf_id": c.leaf_id, "from": c.state, "to": "lapsed", "why": why}));
					continue;
				}
				if c.state == "live" {
					unpaid_claims.push(c.clone());
				}
			}
			// What the chain holds of the coin, checked as of its expiry once
			// that has passed; its dates are looked at on their own.
			let policy = self.followed_policy(c.expiry, now);
			let (state, note) = match self.recheck_one(&c, &record, &policy, now)? {
				Checked::Holds(state, note) => (state, note),
				Checked::BoardSpent(note) => {
					if c.state == "live" && matches!(record, CoinRecord::Board(_)) {
						board_spent.push(c.leaf_id.clone());
					}
					("pending", note)
				},
				Checked::Lost(base) => {
					let why = format!("rests on {}, which is out of the chain while a coin it spends is spent by another transaction that is \
						final: the coin is worth nothing while that stands, and the wallet follows it should the parent chain bring {} back", base, base);
					self.store.set_coin_state(&c.leaf_id, "lost", &why)?;
					let back = self.round_lost(&base, &mut before)?;
					changes.push(json!({"leaf_id": c.leaf_id, "from": c.state, "to": "lost", "why": why, "given_back": back}));
					continue;
				},
				Checked::Fails(why) => {
					// A base the chain holds fails the wallet's checks: the coin
					// is brought on-chain from its record now, before anyone
					// can use what the failing base lets them.
					let why = format!("{}: the wallet takes it on-chain", why);
					self.store.set_coin_state(&c.leaf_id, "exiting", &why)?;
					let exit = self.exit(&c.leaf_id, None).unwrap_or_else(|e| json!({"error": e.to_string()}));
					changes.push(json!({"leaf_id": c.leaf_id, "from": c.state, "to": "exiting", "why": why, "exit": exit}));
					continue;
				},
			};
			let (state, note) = if state == "live" && let Some(sid) = swap_held.get(&c.leaf_id) {
				("offered", format!("swap {}", sid))
			} else {
				(state, note)
			};
			if state != c.state || note != c.note {
				if state != c.state {
					changes.push(json!({"leaf_id": c.leaf_id, "from": c.state, "to": state, "why": note}));
				}
				self.store.set_coin_state(&c.leaf_id, state, &note)?;
			}
		}
		// A live board coin whose board is spent on the chain, by nothing this
		// store did: most often another store of the mnemonic (a second
		// device) gave it to a round, and the operator then published its
		// forfeit from the board. (A coin that only rests on a board spent is
		// a sender's lineage brought on-chain: the lineage watch takes it.) The wallet reads
		// what the other stores did now, rather than at its next catch-up, so
		// it holds the round's coin in place of the one given up, and a
		// payment that needs the value goes ahead.
		if !board_spent.is_empty() {
			let caught = self.catch_up().map(|_| json!(true)).unwrap_or_else(|e| json!({"error": e.to_string()}));
			changes.push(json!({"leaf_ids": board_spent, "caught_up": caught,
				"why": "a coin's board is spent on the chain by nothing this store did: the wallet read what its other stores did at once"}));
		}
		lap("coins", &mut at);
		// A claim-1 coin the wallet holds unpaid (an earlier take-up stopped
		// after the operator took its authorisations) is paid on to a leaf of
		// the wallet's own before its deadline.
		for c in unpaid_claims {
			if self.store.coin(&c.leaf_id)?.is_some_and(|r| r.state == "live") {
				let r = self.respend_to_self(vec![c.clone()]).unwrap_or_else(|e| json!({"error": e.to_string()}));
				changes.push(json!({"leaf_id": c.leaf_id, "claim_paid_on": r}));
			}
		}
		if !all {
			for mut ch in self.watch_lineages()? {
				let id = ch["leaf_id"].as_str().unwrap_or("").to_string();
				let prev_from = changes.iter().find(|c| c["leaf_id"].as_str() == Some(id.as_str())).and_then(|c| c.get("from").cloned());
				changes.retain(|c| c["leaf_id"].as_str() != Some(id.as_str()));
				ch["from"] = before.get(&id).map(|s| json!(s)).or(prev_from).unwrap_or_else(|| ch["from"].clone());
				changes.push(ch);
			}
			lap("lineages", &mut at);
			return Ok(json!({"tip": {"height": tip.height, "hash": tip.hash.to_string()}, "reorganised": reorg, "changes": changes, "ms": ms,
				"coins_only": "the coins and their lineages; the participations' rounds are followed by the next sync or recheck",
				"read_again": if grown { json!(coins.iter().filter(|c| matches!(c.state.as_str(), "pending" | "live")).count() - skip.len()) }
					else { json!("all") }}));
		}
		// A round a participation was released in that can never return,
		// whatever became of its new leaves (one paid on, say): the
		// operator runs the participation again, and the wallet follows it.
		// Where each such round is, read ahead together. A round found final
		// at an earlier complete re-check stays final while the chain has
		// only grown since (`grown`: no rollback, unchanged anchor status and
		// finality mode, and on explicit finality a healthy tip and
		// non-decreasing reference `anchordepth`), so it is not looked at
		// again until one of those changes: only unexpired released
		// participations not yet recorded in `final_round` are read.
		let mut parts: Vec<(String, String)> = vec![];
		let mut legacy_skipped_final: BTreeSet<String> = BTreeSet::new();
		for (pid, r, news_expiry) in self.store.released_unexpired_rounds(now_s, grown)? {
			if news_expiry.is_none() {
				if self.new_leaves_expired(&pid)? && !self.store.participation_has_board_coin(&pid)? {
					continue;
				}
				if grown && self.store.is_final_round(&r)? {
					legacy_skipped_final.insert(r);
					continue;
				}
			}
			parts.push((pid, r));
		}
		let skipped_final = if grown {
			if legacy_skipped_final.is_empty() {
				self.store.count_final_unexpired_released_rounds(now_s)?
			} else {
				let mut skipped = self.store.final_unexpired_released_rounds(now_s)?;
				skipped.extend(legacy_skipped_final);
				skipped.len()
			}
		} else {
			0
		};
		let last_tip = last_h.zip(last_hash.as_deref().and_then(|s| elements::BlockHash::from_str(s).ok()));
		self.reconcile_round_blocks(&tip, last_tip, reorg, &anchors, drops)?;
		// While the node reports that no explicit-finality block can be final
		// (an escape stall, say), a round still in the active chain (its block
		// at or below the common ancestor of this tip and the one it was
		// verified at) has nothing to be read for: it is not gone, and which
		// rounds are final is recorded afresh by the complete re-check the end
		// of that state calls for.
		let in_chain_unop: BTreeSet<String> = if !grown && start_unop.is_some() {
			self.store.located_rounds()?
		} else {
			BTreeSet::new()
		};
		let mut unique_rounds: Vec<(String, Txid)> = Vec::new();
		let mut seen_rounds: BTreeSet<String> = BTreeSet::new();
		for (pid, r) in &parts {
			if seen_rounds.contains(r) {
				continue;
			}
			if self.store.participation_state(pid)?.as_deref() != Some("released") {
				continue;
			}
			seen_rounds.insert(r.clone());
			if in_chain_unop.contains(r) {
				continue;
			}
			let Ok(r_txid) = Txid::from_str(r) else { continue };
			if !self.store.has_tx(r)? {
				continue;
			}
			unique_rounds.push((r.clone(), r_txid));
		}
		let mut confirmed_final: BTreeSet<String> = BTreeSet::new();
		let mut in_chain_rounds: Vec<(String, Txid)> = Vec::new();
		let mut off_chain_rounds: Vec<String> = Vec::new();
		for chunk in unique_rounds.chunks(super::chain::FINALITY_PREFETCH_CHUNK) {
			let chunk_txids: Vec<Txid> = chunk.iter().map(|(_, t)| *t).collect();
			self.chain.read_ahead_finality(&chunk_txids);
			for (r, r_txid) in chunk {
				let fin = self.chain.finality(r_txid)?;
				if fin.in_chain() {
					in_chain_rounds.push((r.clone(), *r_txid));
					if fin.is_final() {
						confirmed_final.insert(r.clone());
					}
				} else {
					off_chain_rounds.push(r.clone());
					// An earlier round lost may have moved this one's participations on.
					if matches!(fin, Finality::NotInChain { in_mempool: false })
						&& !self.store.participations_in_round(r, &["released"])?.is_empty()
					{
						let Some(raw) = self.store.tx(r)? else { continue };
						let round: Transaction = elements::encode::deserialize(&raw).map_err(|e| Error::Store(e.to_string()))?;
						if self.chain.gone(&round)? {
							let back = self.round_lost(&round.txid(), &mut before)?;
							changes.push(json!({"round": r, "can_never_return": true, "participations": back}));
						}
					}
				}
			}
		}
		lap("participations", &mut at);
		// Each participation follows the one of its rounds that stands.
		changes.extend(self.follow_standing_rounds()?);
		lap("rounds", &mut at);
		// What the lineage watch does to a coin is the coin's one change.
		for mut ch in self.watch_lineages()? {
			let id = ch["leaf_id"].as_str().unwrap_or("").to_string();
			let prev_from = changes.iter().find(|c| c["leaf_id"].as_str() == Some(id.as_str())).and_then(|c| c.get("from").cloned());
			changes.retain(|c| c["leaf_id"].as_str() != Some(id.as_str()));
			ch["from"] = before.get(&id).map(|s| json!(s)).or(prev_from).unwrap_or_else(|| ch["from"].clone());
			changes.push(ch);
		}
		lap("lineages", &mut at);
		// What this pass read is recorded only when all of it is of the view it
		// started in: a view may outlive its tip by a moment, and what was read
		// meanwhile be of another branch, whether or not the node came back.
		// Otherwise (or when the node does not say) the store keeps the last
		// complete re-check's finality baseline whole, its final rounds with
		// the tip they were final at, and the next command runs a complete one.
		let same_end_view = self.chain.still_stands(&tip, &anchors, drops).unwrap_or(false);
		let new_round_blocks: Vec<(String, String, u64, bool)> = if same_end_view {
			in_chain_rounds.into_iter().filter_map(|(r, t)| self.chain.verified_active_block(&tip, &t)
				.map(|(bh, height, linked)| (r, bh.to_string(), height, linked))).collect()
		} else {
			vec![]
		};
		// A round whose block is not proven now is read again next time.
		let located: BTreeSet<&String> = new_round_blocks.iter().map(|(r, ..)| r).collect();
		confirmed_final.retain(|r| located.contains(r));
		let tip_linked = tip.height == 0 || self.chain.raw_header_is_linked(&tip.hash).unwrap_or(false);
		// Kept atomically for the next complete re-check: final rounds updated
		// incrementally when steady (or replaced on full re-check), together
		// with the tip, anchor word, finality mode, and start-of-pass
		// reference explicit-final block.
		let next_ref_str = format_final_ref(next_ref);
		if same_end_view {
			self.store.atomically(|s| {
				if grown {
					s.add_final_rounds(&confirmed_final)?;
				} else {
					s.replace_final_rounds(&confirmed_final)?;
				}
				s.remove_round_locations(&off_chain_rounds)?;
				s.put_round_blocks(&new_round_blocks)?;
				if s.has_round_blocks()? {
					let floor = s.round_block_unlinked_floor()?;
					if tip_linked || floor == tip.height {
						s.set_meta(ROUND_BLOCK_TIP, &format_height_hash(tip.height, &tip.hash))?;
					} else {
						s.delete_meta(ROUND_BLOCK_TIP)?;
					}
				} else {
					s.delete_meta(ROUND_BLOCK_TIP)?;
				}
				s.set_meta("tip_height", &tip.height.to_string())?;
				s.set_meta("tip_hash", &tip.hash.to_string())?;
				s.set_meta("tip_anchors", &anchors)?;
				s.set_meta(TIP_FINALITY_MODE, next_mode)?;
				s.set_meta(TIP_FINAL_REF, &next_ref_str)
			})?;
		}
		*self.rechecked_at.borrow_mut() = same_end_view.then(|| RecheckedAt {
			tip_hash: tip.hash.to_string(),
			anchors,
			unoperational: start_unop,
		});
		Ok(json!({"tip": {"height": tip.height, "hash": tip.hash.to_string()}, "reorganised": reorg, "changes": changes, "ms": ms,
			"read_again": if grown { json!(coins.iter().filter(|c| matches!(c.state.as_str(), "pending" | "live")).count() - skip.len()) }
				else { json!("all") },
			"rounds_final_skipped": skipped_final}))
	}

	/// Reconciles persistent verified round block locations (`round_block` and
	/// pre-upgrade `anchored_round`) against the active chain at `tip`,
	/// pruning any entries above a reorganisation's fork height so reorged
	/// participations are always re-checked live against the node.
	///
	/// Where [`ROUND_BLOCK_TIP`] and `tip` have a common ancestor, `round_block`
	/// is only ever pruned, whether or not the view still stands: no row is
	/// added or changed, those kept lie at or below the ancestor, and
	/// [`ROUND_BLOCK_TIP`] goes back to it (or stays). The ancestor is a block
	/// of the recorded chain, so the rows kept are still of the chain ending at
	/// the tip recorded with them; a view that moved can only cost rows, which
	/// are read again. Likewise `anchored_round` may be cleared at any time.
	/// Anything else (anchoring final rounds, or moving [`ROUND_BLOCK_TIP`] to
	/// `tip` on the node's word for each height) is written only while the view
	/// the pass started in stands ([`super::chain::ChainSource::still_stands`]);
	/// in the latter case `round_block` is cleared when it does not.
	fn reconcile_round_blocks(
		&mut self,
		tip: &super::chain::Tip,
		last_tip: Option<(u64, elements::BlockHash)>,
		reorg: bool,
		anchors: &str,
		drops: u64,
	) -> Result<(), Error> {
		if !reorg
			&& let Some((lh, lhash)) = last_tip
			&& lh <= tip.height
			&& self.store.has_untracked_final_rounds()?
			&& (lh == 0 || self.chain.raw_header_is_linked(&lhash).unwrap_or(false))
		{
			let last = Some((lh, lhash));
			let can_anchor = if !self.store.has_anchored_rounds()? {
				self.chain.common_active_ancestor(tip, (lh, lhash), 0)? == last
			} else if let Some(prev_ar) = self.store.meta(ANCHORED_ROUND_TIP)?.as_deref().and_then(parse_height_hash) {
				prev_ar.0 <= lh
					&& self.chain.common_active_ancestor(tip, prev_ar, 0)? == Some(prev_ar)
					&& self.chain.common_active_ancestor(tip, (lh, lhash), 0)? == last
			} else {
				false
			};
			if can_anchor && self.chain.still_stands(tip, anchors, drops)? {
				self.store.atomically(|s| {
					s.anchor_untracked_final_rounds()?;
					s.set_meta(ANCHORED_ROUND_TIP, &format_height_hash(lh, &lhash))
				})?;
			}
		}
		if self.store.has_anchored_rounds()? {
			let valid_anchor = match self.store.meta(ANCHORED_ROUND_TIP)?.as_deref().and_then(parse_height_hash) {
				Some(prev_ar) => self.chain.common_active_ancestor(tip, prev_ar, 0)? == Some(prev_ar),
				None => false,
			};
			if !valid_anchor {
				self.store.clear_anchored_rounds()?;
			}
		}
		if self.store.has_round_blocks()? {
			let floor = self.store.round_block_unlinked_floor()?;
			let rb_tip = self.store.meta(ROUND_BLOCK_TIP)?.as_deref().and_then(parse_height_hash);
			if let Some(prev_rb) = rb_tip
				&& let Some((anc_h, anc_hash)) = self.chain.common_active_ancestor(tip, prev_rb, floor)?
			{
				self.store.atomically(|s| {
					s.retain_round_blocks_within(floor, anc_h)?;
					if s.has_round_blocks()? {
						s.set_meta(ROUND_BLOCK_TIP, &format_height_hash(anc_h, &anc_hash))
					} else {
						s.delete_meta(ROUND_BLOCK_TIP)
					}
				})?;
			} else {
				let distinct = self.store.round_block_distinct_blocks()?;
				let heights: Vec<u64> = distinct.iter().map(|(h, _)| *h).collect::<BTreeSet<_>>().into_iter().collect();
				for chunk in heights.chunks(super::chain::BATCH_MOST) {
					self.chain.read_ahead_block_hashes(chunk);
				}
				let mut stale = Vec::new();
				for (h, bh) in distinct {
					let active_ok = elements::BlockHash::from_str(&bh).ok()
						.is_some_and(|want| self.chain.block_hash(h).ok().flatten() == Some(want));
					if !active_ok {
						stale.push((h, bh));
					}
				}
				if !self.chain.still_stands(tip, anchors, drops)? {
					return self.store.clear_round_blocks();
				}
				let tip_linked = tip.height == 0 || self.chain.raw_header_is_linked(&tip.hash).unwrap_or(false);
				self.store.atomically(|s| {
					for (h, bh) in &stale {
						s.delete_round_block_at(*h, bh)?;
					}
					if s.has_round_blocks()? {
						let rem_floor = s.round_block_unlinked_floor()?;
						if tip_linked || rem_floor == tip.height {
							s.set_meta(ROUND_BLOCK_TIP, &format_height_hash(tip.height, &tip.hash))
						} else {
							s.delete_meta(ROUND_BLOCK_TIP)
						}
					} else {
						s.delete_meta(ROUND_BLOCK_TIP)
					}
				})?;
			}
		}
		Ok(())
	}

	/// The part of the re-check that a spend in the mempool can call for,
	/// run when the tip has not moved since the last complete one: every coin
	/// the wallet holds against the chain and the mempool for anything of its
	/// lineage ([`Self::watch_lineages`]), which batches root UTXO checks via
	/// [`super::chain::ChainSource::unspent_many`]. A coin someone has started
	/// to bring on-chain is taken on-chain at once, as the complete re-check
	/// takes it.
	pub(crate) fn recheck_lineages(&mut self) -> Result<Value, Error> {
		let changes = self.watch_lineages()?;
		Ok(json!({"lineages_only": "the chain's tip is the one the last complete re-check ran at", "changes": changes}))
	}

	/// Whether finality has stayed steady since the last complete re-check
	/// given the tip's current [`super::chain::FinalitySteady`]: both the
	/// finality mode (`legacy` vs `explicit`) must match and, on an
	/// explicit-finality chain, the stored reference final block must still
	/// report a standing final proof with an `anchordepth` at least as deep as
	/// recorded. When steady on an explicit chain, also returns the reference
	/// block with its refreshed `anchordepth`.
	fn finality_steady_since(&self, steady: super::chain::FinalitySteady) -> Result<(bool, Option<(elements::BlockHash, u64)>), Error> {
		let prev_mode = self.store.meta(TIP_FINALITY_MODE)?;
		match steady {
			super::chain::FinalitySteady::Legacy => Ok((prev_mode.as_deref() == Some("legacy"), None)),
			super::chain::FinalitySteady::Explicit => {
				if prev_mode.as_deref() != Some("explicit") {
					return Ok((false, None));
				}
				let Some((ref_hash, ref_depth)) = self.store.meta(TIP_FINAL_REF)?.as_deref().and_then(parse_final_ref) else {
					return Ok((false, None));
				};
				match self.chain.final_ref_depth(&ref_hash)? {
					Some(cur_depth) if cur_depth >= ref_depth => Ok((true, Some((ref_hash, cur_depth)))),
					_ => Ok((false, None)),
				}
			},
			super::chain::FinalitySteady::Unsteady => Ok((false, None)),
		}
	}

	/// Whether the chain's tip is the one the last complete re-check ran at
	/// and finality has stayed at the same baseline since (unchanged anchor
	/// word and finality mode, with either a steady legacy/explicit state or
	/// an unchanged node-global non-operational explicit state such as
	/// `escapestall: true` free of unresolved conflicts), so a command starting
	/// now needs only the lineage watch ([`Self::recheck_lineages`]), not every
	/// coin's bases read again. A rollback, any new block, a finality-mode or
	/// escape-stall transition, an unresolved conflict, or a drop in reference
	/// `anchordepth` invalidates it, returning `None`. Every command otherwise
	/// pays a read of every coin's bases, which for a wallet of a hundred coins
	/// is half a minute.
	pub(crate) fn tip_rechecked(&self) -> Result<Option<String>, Error> {
		let Some(last) = self.rechecked_at.borrow().clone() else { return Ok(None) };
		let tip = self.chain.tip()?;
		if tip.hash.to_string() != last.tip_hash {
			return Ok(None);
		}
		if self.store.meta("tip_hash")?.as_deref() != Some(last.tip_hash.as_str()) {
			return Ok(None);
		}
		let anchors = self.chain.anchor_word()?;
		if anchors != last.anchors || self.store.meta("tip_anchors")?.as_deref() != Some(anchors.as_str()) {
			return Ok(None);
		}
		if let Some(prev_unop) = &last.unoperational {
			if self.store.meta(TIP_FINALITY_MODE)?.as_deref() != Some("") {
				return Ok(None);
			}
			let cur_unop = self.chain.tip_unoperational(&tip.hash)?;
			return Ok((cur_unop.as_ref() == Some(prev_unop)).then_some(last.tip_hash));
		}
		let steady = self.chain.finality_steady(&tip.hash)?;
		Ok(self.finality_steady_since(steady)?.0.then_some(last.tip_hash))
	}

	/// The outputs on the chain coin `c` descends from (its batch outputs
	/// and boards, [`arca_covenant::ValidCoin::roots`]), read from the base
	/// transactions the wallet stored for it, without asking the node;
	/// `None` when a base it rests on is not among them.
	fn roots_of_row(&self, c: &CoinRow) -> Result<Option<Vec<OutPoint>>, Error> {
		// A coin's record never changes, and its bases only when the chain
		// pays its batch output from another round: its roots are kept for
		// the bases they were read from.
		if let Some((bases, roots)) = self.roots_cache.borrow().get(&c.leaf_id) {
			if *bases == c.bases {
				return Ok(Some(roots.clone()));
			}
		}
		let Ok(record) = Self::record_of(c) else { return Ok(None) };
		let mut outs = vec![];
		if base_outputs(&record, &mut outs).is_err() {
			return Ok(None);
		}
		let mut roots = vec![];
		for o in outs {
			// The base transactions, each decoded once ([`Self::known_base_in`]).
			let Some(tx) = self.known_base_in(&o, &c.bases)? else { return Ok(None) };
			let txid = tx.txid();
			roots.extend(tx.output.iter().enumerate().filter(|(_, x)| **x == o).map(|(i, _)| OutPoint::new(txid, i as u32)));
		}
		self.roots_cache.borrow_mut().insert(c.leaf_id.clone(), (c.bases.clone(), roots.clone()));
		Ok(Some(roots))
	}

	/// The coins among `coins` with an output they descend from that does not
	/// stand now (spent in the chain or the mempool, or made by a transaction
	/// the node no longer holds), or whose outputs the wallet cannot name:
	/// one batch of `gettxout` for all of them.
	fn coins_with_moved_roots(&self, coins: &[CoinRow]) -> Result<BTreeSet<String>, Error> {
		let mut moved = BTreeSet::new();
		let mut by_coin = vec![];
		let mut all = vec![];
		for c in coins {
			match self.roots_of_row(c)? {
				Some(r) => {
					all.extend(r.iter().copied());
					by_coin.push((c.leaf_id.clone(), r));
				},
				None => { moved.insert(c.leaf_id.clone()); },
			}
		}
		all.sort();
		all.dedup();
		let unspent: HashMap<OutPoint, bool> = all.iter().copied().zip(self.chain.unspent_many(&all)?).collect();
		for (id, roots) in by_coin {
			if roots.iter().any(|r| !unspent.get(r).copied().unwrap_or(false)) {
				moved.insert(id);
			}
		}
		Ok(moved)
	}

	/// Every coin the wallet still holds, live or handed over, against the
	/// chain, for anything of its lineage there: a leaf or checkpoint it
	/// descends from, its own leaf, or a board it rests on spent. Any of them
	/// on the chain means someone has started to bring the coin, or one it
	/// rests on, on-chain (a sender converting the board it paid from, or
	/// exiting a coin it gave up), and that no off-chain spend of the coin is
	/// co-signed any more: the wallet takes the coin on-chain at once, from
	/// where the chain holds it, publishing what it signed in advance (the
	/// checkpoint from a converted board's leaf, then the reassignment) before
	/// any exit delay runs out. One look at the chain covers every coin.
	///
	/// A lock between two holders is watched as any coin received out of
	/// round, on both sides ([`Self::WATCHED`]): its payee's, whether or not
	/// it knows the preimage yet (the answer brings the lock's leaf on the
	/// chain, where its scripts decide, and its claim there waits for the
	/// preimage), and its payer's.
	fn watch_lineages(&mut self) -> Result<Vec<Value>, Error> {
		let policy = WalletPolicy { horizon: 0, ..self.receipt_policy(self.now()?) };
		let coins: Vec<CoinRow> = self.store.coins_in_states(Self::WATCHED)?;
		// Everything this watch looks for (a leaf or checkpoint of a coin's
		// lineage, its own leaf, a board it rests on spent) is made only by
		// spends that start at an output the coin descends from: a coin whose
		// roots all stand, in the chain and in the mempool, has nothing to
		// find, and only the others are looked for.
		let moved = self.coins_with_moved_roots(&coins)?;
		let mut held = vec![];
		for c in coins {
			if !moved.contains(&c.leaf_id) {
				continue;
			}
			let record = Self::record_of(&c)?;
			let Ok(txs) = self.accepted_bases(&record, &c.bases) else { continue };
			let Ok(coin) = self.resolve(&record, &txs, &policy) else { continue };
			held.push((c, coin));
		}
		let mut outputs = vec![];
		for (_, coin) in &held {
			outputs.extend(coin.lineage().into_iter().map(|o| o.output.txout()));
			outputs.push(coin.output().txout());
		}
		let here = self.chain.locate(&outputs)?;
		let on_chain = |o: &elements::TxOut| outputs.iter().zip(&here).any(|(w, at)| w == o && at.is_some());
		let mut changes = vec![];
		for (c, coin) in held {
			let mut seen: Vec<String> = coin.lineage().into_iter().filter(|o| on_chain(&o.output.txout()))
				.map(|o| format!("a {} it descends from ({})", o.kind, hex(o.output.script_pubkey.as_bytes()))).collect();
			if on_chain(&coin.output().txout()) && coin.board().is_none() {
				seen.push("its own leaf".into());
			}
			// A channel's leaf spent already (a state settled while the
			// wallet was away): what is left of it, the credit not folded,
			// is claimed by the channel's exit.
			if seen.is_empty() && self.channel_worth(&c)?.is_some() && self.published_leaf(&coin)?.is_some() {
				seen.push("its own leaf, and a state of the channel published on it".into());
			}
			for b in coin.boards() {
				if !self.chain.unspent(&b)? && coin.board().is_none() {
					seen.push(format!("the board at {} it rests on, spent", b));
				}
			}
			if seen.is_empty() {
				continue;
			}
			let why = format!("on the chain: {}; no off-chain spend of it is co-signed any more, and the wallet takes it on-chain \
				before any exit delay runs out", seen.join("; "));
			let exit = self.exit(&c.leaf_id, None).unwrap_or_else(|e| json!({"error": e.to_string()}));
			let to = self.store.coin(&c.leaf_id)?.map(|r| r.state).unwrap_or_default();
			if to == "exiting" {
				self.store.set_coin_state(&c.leaf_id, "exiting", &why)?;
			}
			changes.push(json!({"leaf_id": c.leaf_id, "from": c.state, "to": to, "why": why, "exit": exit}));
		}
		Ok(changes)
	}

	/// One coin against the chain at `now`: where it stands, or why a base
	/// the chain holds fails the wallet's checks, or that it is past its exit
	/// date. `policy` checks the coin as of its expiry once that has passed
	/// ([`Self::followed_policy`]): what the chain holds of it is looked at
	/// past its expiry as before it.
	///
	/// A coin that was live, and waits again because a round or board it
	/// rests on left the chain (a Bitcoin reorganisation of the block its
	/// block anchors to takes every Sequentia block above it out), is being
	/// redone, not lost: its note starts [`REDOING`] until it is live again,
	/// and `coins` says so (`redoing`).
	fn recheck_one(&self, c: &CoinRow, record: &CoinRecord, policy: &WalletPolicy, now: MedianTime) -> Result<Checked, Error> {
		let checked = self.recheck_one_at(c, record, policy, now)?;
		// A board coin the wallet reads final is live only once the operator
		// credits it ([`Self::board_waits`]). Until it says so, the coin waits
		// as any coin not final yet does (`settle_first` names it, with the
		// time), so no payment is asked of the operator from it to be refused.
		if let (Checked::Holds("live", _), CoinRecord::Board(b)) = (&checked, record) {
			if let Some(note) = self.board_waits(b, c.bases.first().map(String::as_str), c.state == "live", &c.note)? {
				return Ok(Checked::Holds("pending", note));
			}
		}
		let (board_spent, note) = match checked {
			Checked::Holds("pending", note) => (false, note),
			Checked::BoardSpent(note) => (true, note),
			_ => return Ok(checked),
		};
		let note = note.strip_prefix(REDOING).map(str::to_string).unwrap_or(note);
		let was = c.state == "live" || (c.state == "pending" && c.note.starts_with(REDOING));
		let out = was && match self.base_txs(record) {
			Ok(txs) => {
				let mut out = false;
				for t in &txs {
					out |= !self.chain.finality(&t.txid())?.in_chain();
				}
				out
			},
			Err(_) => false,
		};
		let note = if out { format!("{}{}", REDOING, note) } else { note };
		Ok(if board_spent { Checked::BoardSpent(note) } else { Checked::Holds("pending", note) })
	}

	fn recheck_one_at(&self, c: &CoinRow, record: &CoinRecord, policy: &WalletPolicy, now: MedianTime) -> Result<Checked, Error> {
		let txs = match self.base_txs(record) {
			Ok(t) => t,
			Err(e @ (Error::Refused(_) | Error::Missing(_) | Error::Parse(_))) => return Ok(Checked::Holds("pending", format!("re-check: {}", e))),
			Err(e) => return Err(e),
		};
		let mut bases = vec![];
		for t in &txs {
			bases.push((t.clone(), self.chain.finality(&t.txid())?));
		}
		let waiting = bases.iter().filter(|(_, f)| !f.is_final())
			.map(|(t, f)| format!("{} is {}", t.txid(), f.word())).collect::<Vec<_>>().join("; ");
		// None of what the coin rests on is in a block: nothing of it can be
		// checked against the chain, or spent, until one is mined. It waits,
		// or is lost if one of them can never return; the checks of its
		// record run once a base is in a block. A wallet holding many coins
		// waiting so (boards a reorganisation dropped, whose fees no block
		// producer takes) reads each with a few calls, not a validation.
		if bases.iter().all(|(_, f)| !f.in_chain()) {
			for (t, f) in &bases {
				if matches!(f, Finality::NotInChain { in_mempool: false }) && self.chain.gone(t)? {
					return Ok(Checked::Lost(t.txid()));
				}
			}
			return Ok(Checked::Holds("pending", format!("waiting: {}", waiting)));
		}
		// The bases that are not the ones the wallet stored for the coin.
		let replaced: Vec<String> = txs.iter().map(|t| t.txid().to_string()).filter(|t| !c.bases.contains(t)).collect();
		let valid = match self.resolve(record, &txs, policy) {
			Ok(v) => v,
			Err(e) if bases.iter().all(|(_, f)| f.in_chain()) => {
				return Ok(Checked::Fails(if replaced.is_empty() {
					format!("re-check: {}", e)
				} else {
					format!("re-check: {}, which now pays an output the coin rests on in place of what the wallet accepted, \
						fails the wallet's checks: {}", replaced.join(", "), e)
				}));
			},
			Err(e) => return Ok(Checked::Holds("pending", format!("waiting: {}; re-check: {}", waiting, e))),
		};
		let extra = if replaced.is_empty() { String::new() } else {
			// The wallet holds the coin on what the chain holds from now on.
			self.store.set_coin_bases(&c.leaf_id, &txs.iter().map(|t| t.txid().to_string()).collect::<Vec<_>>())?;
			format!("; {} now pays an output it rests on, in place of what the wallet accepted, and passes every check: \
				nothing the wallet signed for the other round carries over", replaced.join(", "))
		};
		for (t, f) in &bases {
			if matches!(f, Finality::NotInChain { in_mempool: false }) && self.chain.gone(t)? {
				return Ok(Checked::Lost(t.txid()));
			}
		}
		let a = Assessed { valid, bases };
		// The coin's dates, from where the chain holds its boards now.
		let expiry = self.service_expiry(record, &a)?;
		if expiry != c.expiry {
			self.store.set_coin_expiry(&c.leaf_id, expiry)?;
		}
		// Past its exit date, three days before the first expiry of a batch
		// it rests on, the operator co-signs no spend of the coin and takes
		// it into no round: the wallet takes it on the chain at once, past
		// its expiry as before it, and its exit checks it as of the expiry.
		let first = a.valid.expiry.to_consensus_u32();
		if now.to_consensus_u32() as u64 + WalletPolicy::EXIT_DEADLINE as u64 > first as u64 {
			let why = format!("past its exit date (median time {}, three days before its first expiry, {}): the operator co-signs no \
				spend of it and takes it into no round", first.saturating_sub(WalletPolicy::EXIT_DEADLINE), first);
			// The current coin of an open offline-refresh plan was given to the
			// plan's step, which the operator runs in the coin's free window:
			// `sync` asks for the plan's status and takes the step's leaf up,
			// and takes the coin home only if the step is not done (D57).
			// Taken on the chain here, by any command's re-check before `sync`
			// has asked, the coin would leave the step's leaf behind.
			if c.state == "live" && self.plan_currents()?.iter().any(|(_, l, _)| *l == c.leaf_id) {
				return Ok(Checked::Holds("live", format!("{}; the current coin of an open offline-refresh plan: sync takes its step's \
					leaf up, or takes it home if the step is not done", why)));
			}
			return Ok(if a.bases.iter().all(|(_, f)| f.in_chain()) {
				Checked::Fails(why)
			} else {
				Checked::Holds("pending", format!("waiting: {}; {}", waiting, why))
			});
		}
		Ok(if let Err(e) = a.valid.check_boards(|op| self.chain.unspent(op).unwrap_or(false)) {
			let note = format!("{}{}", e, extra);
			match e {
				arca_covenant::transfer::TransferError::BoardSpent(_) => Checked::BoardSpent(note),
				_ => Checked::Holds("pending", note),
			}
		} else if a.all_final() {
			Checked::Holds("live", extra.trim_start_matches("; ").to_string())
		} else {
			Checked::Holds("pending", format!("waiting: {}{}", waiting, extra))
		})
	}

	/// Round `round` can never return: every participation it completed or
	/// was completing runs again, in a later round, as the operator runs it
	/// again. Its coins are given up to that run (`given`), and the wallet
	/// follows it as it follows any participation: it hands over its
	/// forfeits for the new round and takes its new leaves, or, when the
	/// operator will never take it, gives each coin back or holds it under
	/// its forfeit, as the operator's status says ([`Self::progress_participations`]).
	/// Each forfeit the wallet signed for the lost round is followed again
	/// ([`Self::watch_forfeits`]): one the operator published is the wallet's
	/// to refund once its delay has run; one never published can never be
	/// claimed, and is void. A coin held `handed` for that round (its new
	/// leaves taken without a forfeit of the wallet's own of it,
	/// [`super::round::HANDED`]) is given up to the next run as well, as it
	/// was before the round took its place: given back or brought home as
	/// any coin of the participation is.
	fn round_lost(&mut self, round: &Txid, before: &mut BTreeMap<String, String>) -> Result<Vec<Value>, Error> {
		let r = round.to_string();
		let mut back = vec![];
		for (pid, _, given, wanted, state, _, pround) in self.store.participations_in_round(&r, &["released", "forfeiting"])? {
			if pround.as_deref() != Some(r.as_str()) || !matches!(state.as_str(), "released" | "forfeiting") {
				continue;
			}
			let given: Vec<String> = serde_json::from_str(&given).map_err(|e| Error::Store(e.to_string()))?;
			let wanted: Value = serde_json::from_str(&wanted).map_err(|e| Error::Store(e.to_string()))?;
			let nonces: Vec<[u8; 32]> = wanted.as_array().cloned().unwrap_or_default().iter()
				.filter_map(|w| w["nonce"].as_str().and_then(|n| unhex32(n).ok())).collect();
			let why = format!("round {} of participation {} can never return: the coin is given up to the participation's next run", r, pid);
			let transitioned: Vec<(String, String)> = self.store.atomically(|s| {
				// The next run wants its leaves under the same owner nonces.
				for n in &nonces {
					s.wait_on_nonce(n)?;
				}
				let mut moved = vec![];
				for l in &given {
					for f in s.forfeits_of(l)? {
						if f.round == r && matches!(f.state.as_str(), "settled" | "claimed" | "claiming") {
							s.set_forfeit_state(l, &r, "signed", &why)?;
						}
					}
					if let Some(c) = s.coin(l)? && matches!(c.state.as_str(), "spent" | "forfeited" | super::round::HANDED) {
						moved.push((l.clone(), c.state));
						s.set_coin_state(l, "given", &why)?;
					}
				}
				s.set_participation(&pid, "pending", None, None)?;
				Ok(moved)
			})?;
			for (lid, prev_state) in transitioned {
				before.entry(lid).or_insert(prev_state);
			}
			for f in self.store.forfeits_in("signed")?.into_iter().filter(|f| f.round == r) {
				back.push(self.watch_forfeit_now(&f));
			}
			back.push(json!({"participation": pid, "state": "pending", "note": why}));
		}
		Ok(back)
	}

	/// Whether the chain has only grown steadily since the last complete
	/// re-check (no rollback, unchanged anchor word and finality mode, and
	/// healthy non-decreasing explicit reference depth), along with the
	/// current finality steadiness and reference explicit-final block (if any).
	fn chain_grown_since_recheck(&self, tip: &super::chain::Tip)
		-> Result<(bool, super::chain::FinalitySteady, Option<(elements::BlockHash, u64)>), Error>
	{
		let last_h: Option<u64> = self.store.meta("tip_height")?.and_then(|v| v.parse().ok());
		let last_hash = self.store.meta("tip_hash")?;
		let reorg = match (last_h, &last_hash) {
			(Some(h), Some(hash)) => self.chain.block_hash(h)?.map(|b| b.to_string()).as_ref() != Some(hash),
			_ => false,
		};
		let anchors = self.chain.anchor_word()?;
		let steady = self.chain.finality_steady(&tip.hash)?;
		let (steady_ok, kept_ref) = self.finality_steady_since(steady)?;
		let grown = last_h.is_some() && !reorg && self.store.meta("tip_anchors")?.as_deref() == Some(anchors.as_str()) && steady_ok;
		let ref_block = match steady {
			super::chain::FinalitySteady::Explicit => kept_ref.or_else(|| self.chain.latest_final_ref(tip).ok().flatten()),
			_ => None,
		};
		Ok((grown, steady, ref_block))
	}

	/// Safely prunes terminal historical records older than `retain_seconds`
	/// (default 48 hours) and past chain expiry, preserving all nonces, active
	/// state, lineage parents, witness heads, and referenced transactions, and
	/// optionally compacts the SQLite file with `VACUUM`.
	pub fn compact(&mut self, retain_seconds: Option<u64>, vacuum: bool) -> Result<Value, Error> {
		self.chain.new_command();
		let tip = self.chain.tip().ok();
		let now_chain = tip.as_ref().map(|t| t.median_time);
		// Only trust cached `final_round` rows without a live node finality check
		// when the chain has steadily grown since the last complete re-check.
		// After any rollback or finality drop — or for offline-expired rounds
		// absent from `final_round` — verify round finality live against the node.
		let (grown, start_steady, start_ref) = match &tip {
			Some(t) => self.chain_grown_since_recheck(t).unwrap_or((false, super::chain::FinalitySteady::Unsteady, None)),
			None => (false, super::chain::FinalitySteady::Unsteady, None),
		};
		let opts = super::store::CompactOptions {
			retain_seconds: retain_seconds.unwrap_or(super::store::DEFAULT_COMPACT_RETAIN_SECONDS),
			now_chain,
			vacuum,
			..Default::default()
		};
		let report = if let Some(start_tip) = tip {
			let start_anchors = self.chain.anchor_word().ok();
			let chain = &self.chain;
			let mut check_final = |round: &str, cached_final: bool| -> Result<bool, Error> {
				if chain.tip().ok().map(|t| t.hash) != Some(start_tip.hash)
					|| chain.anchor_word().ok() != start_anchors
				{
					return Ok(false);
				}
				if grown && cached_final {
					return Ok(true);
				}
				let Ok(txid) = Txid::from_str(round) else { return Ok(false) };
				Ok(chain.finality(&txid).map(|f| f.is_final()).unwrap_or(false))
			};
			let mut view_consistent = || -> Result<bool, Error> {
				chain.new_command();
				if chain.tip().ok().map(|t| t.hash) != Some(start_tip.hash)
					|| chain.anchor_word().ok() != start_anchors
				{
					return Ok(false);
				}
				let Ok(cur_steady) = chain.finality_steady(&start_tip.hash) else { return Ok(false) };
				let same_steady = matches!(
					(start_steady, cur_steady),
					(super::chain::FinalitySteady::Legacy, super::chain::FinalitySteady::Legacy)
					| (super::chain::FinalitySteady::Explicit, super::chain::FinalitySteady::Explicit)
					| (super::chain::FinalitySteady::Unsteady, super::chain::FinalitySteady::Unsteady)
				);
				if !same_steady {
					return Ok(false);
				}
				if let Some((ref_hash, ref_depth)) = start_ref {
					if !chain.final_ref_depth(&ref_hash).ok().flatten().is_some_and(|d| d >= ref_depth) {
						return Ok(false);
					}
				}
				Ok(true)
			};
			self.store.compact_with_finality(&opts, Some(&mut check_final), Some(&mut view_consistent))?
		} else {
			self.store.compact(&opts)?
		};
		self.unlock_cache.borrow_mut().clear();
		self.expiry_cache.borrow_mut().clear();
		self.resolved.borrow_mut().clear();
		*self.base_index.borrow_mut() = Default::default();
		self.roots_cache.borrow_mut().clear();
		serde_json::to_value(report).map_err(|e| Error::Store(e.to_string()))
	}

	// -----------------------------------------------------------------------
	// Reading
	// -----------------------------------------------------------------------

	/// What a coin's state is for people: a coin the wallet received out of
	/// round and has not refreshed rests on a reassignment the operator
	/// co-signed, and is `operator-confirmed` (it relies on the operator and
	/// the sender not colluding) until a round makes it a leaf of a batch.
	pub(crate) fn standing(c: &CoinRow) -> &str {
		if c.kind == "transfer" && c.state == "live" { "operator-confirmed" } else { &c.state }
	}

	/// A coin as the store holds it, for a program ([`Self::coins_listed`]
	/// `brief`): its id, kind, asset, value, state and standing, its expiry
	/// (median time; null for none yet) and exit deadline, and the template
	/// of its leaf (`order-…` for a resting order's coin). Nothing else is
	/// read.
	fn coin_brief(c: &CoinRow) -> Value {
		let (expiry, deadline) = if c.expiry == u32::MAX { (Value::Null, Value::Null) } else {
			(json!(c.expiry), json!(c.expiry.saturating_sub(WalletPolicy::EXIT_DEADLINE)))
		};
		let mut v = json!({"leaf_id": c.leaf_id, "kind": c.kind, "asset": c.asset, "value": c.value.to_string(), "state": c.state,
			"standing": Self::standing(c), "expiry": expiry, "exit_deadline": deadline, "spent_by": c.spent_by});
		if let Some(t) = CoinRecord::from_bytes(&c.record).ok().as_ref().and_then(template_of) {
			v["template"] = json!(t.to_string());
		}
		// A resting order's coin: the order its owner placed, which a fill, a
		// cancel or its landing spends; never the wallet's own upkeep.
		if super::resting::is_order_coin(c) {
			v["order"] = json!(true);
		}
		v
	}

	/// A coin for people: its dates (median times) are its expiry and its
	/// exit deadline, three days before; a coin resting on a board carries
	/// the board's ([`BOARD_LIFETIME`]).
	fn coin_json(c: &CoinRow) -> Value {
		let record = Self::record_of(c).ok();
		let on_board = record.as_ref().map(rests_on_board).unwrap_or(false);
		let profile = record.as_ref().and_then(batch_profile);
		let (expiry, deadline) = if c.expiry == u32::MAX { (Value::Null, Value::Null) } else {
			(json!(c.expiry), json!(c.expiry.saturating_sub(WalletPolicy::EXIT_DEADLINE)))
		};
		json!({
			"leaf_id": c.leaf_id, "kind": c.kind, "asset": c.asset, "value": c.value.to_string(), "state": c.state,
			"standing": Self::standing(c), "note": c.note, "expiry": expiry, "exit_deadline": deadline, "rests_on_board": on_board,
			"spent_by": c.spent_by, "batch_profile": profile,
			// Live once, and waiting again for a round or board a Bitcoin
			// reorganisation took out of the chain: still the wallet's.
			"redoing": c.state == "pending" && c.note.starts_with(REDOING),
			// Reassignments since a round, as validation counts them: the operator co-signs no
			// out-of-round spend past its `depth_limit`, and a refresh starts the count again.
			"hops": record.as_ref().map(record_hops),
			// A resting order's coin: the order its owner placed, never the wallet's own upkeep.
			"order": record.as_ref().and_then(|r| r.order_policy()).is_some(),
		})
	}

	/// Every coin the wallet holds or held. From an operator with no keeper,
	/// a coin received out of round and held says it rests on the operator's
	/// machine alone. Every coin it holds off the chain shows its dates
	/// (D57: `sync_daily_from`, `refresh_from`, `home_from`, `exit_by`,
	/// median times) and how `sync` keeps it alive; one whose exit needs a fee
	/// coin says which asset would pay, or that it cannot come home until the
	/// wallet holds one.
	pub fn coins(&self) -> Result<Value, Error> {
		self.coins_listed(false, false)
	}

	/// [`Self::coins`], or with `held` only the coins the wallet holds: not
	/// those it spent, exited or lost, which a wallet that trades all day
	/// counts by the thousand, and whose rows are then not read at all.
	/// With `brief`, each coin as the store holds it and nothing read beside
	/// ([`Self::coin_brief`]): for a program that counts and picks its coins
	/// many times a minute (a maker), and shows no one their dates, notes or
	/// exit fees. Those take reads of the chain and of the wallet's other
	/// records: an exit fee of a board reads every on-chain script the
	/// wallet ever drew.
	pub fn coins_listed(&self, held: bool, brief: bool) -> Result<Value, Error> {
		// A coin held out as spent elsewhere ([`Self::spent_elsewhere`]): the
		// wallet's, and not spendable now, whatever its state reads. Marked
		// so, with when its hold ends, so a program counts what can be spent
		// now as coin_places does.
		let elsewhere = self.spent_elsewhere_until()?;
		let mark = |v: &mut Value, id: &str| {
			if let Some(until) = elsewhere.get(id) {
				v["spent_elsewhere_until"] = json!(until);
				v["standing"] = json!("spent_elsewhere");
			}
		};
		if brief {
			let rows = if held { self.store.coins_not_in(&GONE)? } else { self.store.coins()? };
			return Ok(Value::Array(rows.iter().map(|c| { let mut v = Self::coin_brief(c); mark(&mut v, &c.leaf_id); v }).collect()));
		}
		let alone = self.keepers()?.0.is_empty();
		let stopped = self.rolled_back()?.is_some();
		let unreachable = self.unreachable()?;
		let refused = self.refused_refreshes()?;
		let given_up = self.given_up_set()?;
		let waiting = self.refresh_waiting_coins()?;
		// Only a coin with an exit recorded can have been kept safe.
		let exits = self.store.exit_ids()?;
		let mut fee_view: Option<Vec<FeeHolding>> = None;
		let mut out = vec![];
		for c in if held { self.store.coins_not_in(&GONE)? } else { self.store.coins()? } {
			let mut v = Self::coin_json(&c);
			mark(&mut v, &c.leaf_id);
			// Given up in a refresh the operator has not put in a round (as
			// the wallet last knew): a payment or a trade that needs it takes
			// that refresh back first, and its quote counts it.
			if c.state == "given" {
				if let Some(pid) = waiting.get(&c.leaf_id) {
					v["refresh_waiting"] = json!(pid);
				}
			}
			let (kept, reboarded) = if exits.contains(&c.leaf_id) { self.kept_safe(&c.leaf_id)? } else { (false, false) };
			if kept {
				v[super::tower::KEPT_SAFE] = json!(true);
				v["kept_safe_note"] = json!(super::tower::KEPT_SAFE_NOTE);
				v["reboarded"] = json!(reboarded);
			}
			if let Some(t) = CoinRecord::from_bytes(&c.record).ok().as_ref().and_then(template_of) {
				v["template"] = json!(t.to_string());
			}
			if alone && c.kind == "transfer" && HELD.contains(&c.state.as_str()) {
				v["record_held"] = json!(NO_KEEPER);
			}
			// A coin of a supervised asset: where it lands, and whether its
			// issuer has frozen it, read from the wallet's own node at the
			// landing, never at the coin's own Arca script.
			if Self::WATCHED.contains(&c.state.as_str()) {
				let coin_landing = CoinRecord::from_bytes(&c.record).ok().and_then(|r| {
					let is_payer_lock = self.holder_of(&r).is_ok_and(|(_, _, payer)| payer);
					if is_payer_lock { r.refund_landing().or_else(|| r.landing()) } else { r.landing() }
				});
				if let Some(l) = coin_landing {
					v["landing"] = json!(self.chain.address(&l.script_pubkey())?.unwrap_or_else(|| hex(l.script_pubkey().as_bytes())));
					let (frozen, paused) = self.landing_frozen(l.asset, &l.program)?;
					v["frozen"] = json!({"frozen": frozen, "paused": paused});
					if frozen || paused {
						v["frozen"]["note"] = json!(format!("{} of supervised asset {}: the operator co-signs nothing that spends it (no transfer, \
							swap, refresh or offboard); it leaves the tree only by its landing, into this wallet's own key {}, where it stays \
							frozen until the issuer lifts the freeze, and sync takes it home there before its exit date (exit takes it now)",
							if paused { "the issuer has paused this asset" } else { "the issuer has frozen this coin's landing" }, l.asset,
							v["landing"].as_str().unwrap_or("")));
					}
				}
			}
			let is_lock_state = matches!(c.state.as_str(), super::lock::LOCK_IN | super::lock::LOCK_OUT);
			if Self::homeward(&c.state) && !(c.state == "forfeited" && given_up.contains(&c.leaf_id)) {
				if let Some(d) = CoinDates::of(c.expiry) {
					v["sync_daily_from"] = json!(d.sync_daily_from);
					v["refresh_from"] = json!(d.refresh_from);
					v["home_from"] = json!(d.home_from);
					v["exit_by"] = json!(d.exit_by);
				}
				v["sync"] = json!(self.spelling.say(if stopped { HOME_NOTE } else { SYNC_NOTE }));
				// When the wallet cannot have the coin refreshed now (after a
				// stop, while the operator cannot be reached, or once it
				// refused this coin's refresh), why.
				let home = if stopped {
					Some(self.spelling.say(HOME_NOTE))
				} else if let Some(why) = &unreachable {
					Some(format!("{} (as the last sync found: {})", self.spelling.say(UNREACHABLE_NOTE), why))
				} else {
					refused.get(&c.leaf_id).map(|p| refusal_note(&self.spelling, p))
				};
				if let Some(note) = home {
					v["home"] = json!(note);
				}
				if let Some(f) = self.exit_fee(&c, &mut fee_view)? {
					v["exit_fee"] = f;
				}
			} else if is_lock_state {
				if let Some(f) = self.exit_fee(&c, &mut fee_view)? {
					v["exit_fee"] = f;
				}
			}
			out.push(v);
		}
		Ok(Value::Array(out))
	}

	/// The accepted fee assets the wallet holds on the chain, each with its
	/// largest coin and the fee of 1,000 vbytes in it, as the node prices
	/// fees now.
	pub(crate) fn fee_holdings(&self) -> Result<Vec<FeeHolding>, Error> {
		let mut largest: BTreeMap<AssetId, u64> = BTreeMap::new();
		for (_, o, _) in self.fee_candidates()? {
			if let (Some(a), Some(v)) = (o.asset.explicit(), o.value.explicit()) {
				let e = largest.entry(a).or_default();
				*e = (*e).max(v);
			}
		}
		let mut out = vec![];
		for (asset, value) in largest {
			if self.chain.floor_per_kvb(asset)?.is_some() {
				out.push(FeeHolding { asset, largest: value, per_kvb: self.fee_for(asset, 1000)? });
			}
		}
		Ok(out)
	}

	/// The wallet's on-chain coins an exit may pay fees with: those in a
	/// block, and the change an earlier exit of this process made from one,
	/// while unspent and unfrozen.
	pub(crate) fn fee_candidates(&self) -> Result<Vec<(OutPoint, TxOut, Keypair)>, Error> {
		let mut out: Vec<(OutPoint, TxOut, Keypair)> = self.spendable_onchain_coins()?.into_iter().map(|(op, o, k, _)| (op, o, k)).collect();
		let mut pending: Vec<(OutPoint, TxOut, Keypair)> = vec![];
		for (op, o, k) in self.change_in_flight.borrow().iter() {
			if !out.iter().any(|c| c.0 == *op) && !pending.iter().any(|c| c.0 == *op) && self.chain.unspent(op)? {
				pending.push((*op, o.clone(), *k));
			}
		}
		if !pending.is_empty() {
			let frozen = self.frozen_onchain(&pending.iter().map(|(op, o, _)| (*op, o.clone())).collect::<Vec<_>>())?;
			out.extend(pending.into_iter().filter(|(op, _, _)| !frozen.contains(op)));
		}
		Ok(out)
	}

	/// [`Self::fee_candidates`] when building a replacement of `replacing`:
	/// excludes unconfirmed outputs created by `replacing` or any mempool
	/// descendant of `replacing`, and re-admits any unfrozen wallet P2WPKH
	/// input (confirmed or unconfirmed parent) that `replacing` spent.
	pub(crate) fn fee_candidates_replacing(&self, replacing: Option<&Transaction>) -> Result<Vec<(OutPoint, TxOut, Keypair)>, Error> {
		let mut out = self.fee_candidates()?;
		let Some(old) = replacing else { return Ok(out) };
		let old_txid = old.txid();
		let mp_txs = self.chain.mempool_txs().unwrap_or_default();
		let mut invalidated: std::collections::HashSet<Txid> = std::collections::HashSet::from([old_txid]);
		loop {
			let mut added = false;
			for t in &mp_txs {
				let id = t.txid();
				if !invalidated.contains(&id) && t.input.iter().any(|i| invalidated.contains(&i.previous_output.txid)) {
					invalidated.insert(id);
					added = true;
				}
			}
			for (op, _, _) in self.change_in_flight.borrow().iter() {
				if !invalidated.contains(&op.txid) {
					if let Ok(Some(t)) = self.chain.transaction(&op.txid) {
						if t.input.iter().any(|i| invalidated.contains(&i.previous_output.txid)) {
							invalidated.insert(op.txid);
							added = true;
						}
					}
				}
			}
			if !added {
				break;
			}
		}
		out.retain(|(op, _, _)| !invalidated.contains(&op.txid));
		if old.input.len() <= 1 {
			return Ok(out);
		}
		let mut key_by_script: HashMap<Script, Keypair> = HashMap::new();
		for chain in [RECEIVE, CHANGE] {
			for i in 0..self.store.indices(chain)? + GAP {
				let k = self.keys.onchain(chain, i)?;
				key_by_script.insert(p2wpkh(&k), k);
			}
		}
		let in_flight_snapshot = self.change_in_flight.borrow().clone();
		let mut extra = vec![];
		for inp in old.input.iter().skip(1) {
			let op = inp.previous_output;
			if invalidated.contains(&op.txid)
				|| out.iter().any(|(c, _, _)| *c == op)
				|| extra.iter().any(|(c, _, _): &(OutPoint, TxOut, Keypair)| *c == op)
			{
				continue;
			}
			// Must not be spent in the mempool by any transaction outside `invalidated`.
			let spent_elsewhere = mp_txs.iter().any(|t| {
				!invalidated.contains(&t.txid()) && t.input.iter().any(|i| i.previous_output == op)
			});
			if spent_elsewhere {
				continue;
			}
			let in_flight_entry = in_flight_snapshot.iter().find(|(c, _, _)| *c == op).cloned();
			let confirmed_parent = self.chain.unspent_in_chain(&op).unwrap_or(false);
			let unconfirmed_parent = !confirmed_parent
				&& (in_flight_entry.is_some() || mp_txs.iter().any(|t| t.txid() == op.txid));
			if !confirmed_parent && !unconfirmed_parent {
				continue;
			}
			if let Some((_, txout, k)) = in_flight_entry {
				extra.push((op, txout, k));
				continue;
			}
			let prev_tx = mp_txs.iter().find(|t| t.txid() == op.txid).cloned()
				.or_else(|| self.chain.transaction(&op.txid).ok().flatten());
			let Some(prev_tx) = prev_tx else { continue };
			let Some(txout) = prev_tx.output.get(op.vout as usize) else { continue };
			let Some(k) = key_by_script.get(&txout.script_pubkey).copied() else { continue };
			extra.push((op, txout.clone(), k));
		}
		if !extra.is_empty() {
			let frozen = self.frozen_onchain(&extra.iter().map(|(op, o, _)| (*op, o.clone())).collect::<Vec<_>>())?;
			out.extend(extra.into_iter().filter(|(op, _, _)| !frozen.contains(op)));
		}
		Ok(out)
	}

	/// D57: the asset an exit of a coin of `moved` pays its fee coins in when
	/// the coin's own reserves cannot pay, and no asset was named: the moved
	/// asset where the node takes it for fees and the wallet holds a coin of
	/// it on the chain; otherwise no asset is preferred, and the one whose
	/// largest coin covers the most fees of 1,000 vbytes is taken (by asset
	/// id when two cover as many). A refusal when the wallet holds no
	/// on-chain coin in any asset the node takes: the coin cannot come home
	/// until it does.
	pub(crate) fn choose_fee_asset(&self, moved: AssetId, holdings: &[FeeHolding]) -> Result<AssetId, Error> {
		if holdings.iter().any(|h| h.asset == moved) {
			return Ok(moved);
		}
		holdings.iter().max_by(|a, b| {
			let (fa, fb) = (a.largest / a.per_kvb.max(1), b.largest / b.per_kvb.max(1));
			fa.cmp(&fb).then_with(|| b.asset.cmp(&a.asset))
		}).map(|h| h.asset).ok_or_else(|| Error::Refused(format!("{}: the wallet holds no on-chain coin in an asset the node accepts for \
			fees", self.spelling.say(FEE_COIN_MISSING))))
	}

	/// What the exit of coin `c` needs in fees beyond its own reserves: a coin
	/// in an asset the node does not take for fees now, or a board (whose
	/// conversion carries no reserve), takes a fee coin of the wallet's, in
	/// the asset [`Self::choose_fee_asset`] names. `None` when its own
	/// reserves pay. `view` keeps the wallet's fee holdings between calls.
	pub(crate) fn exit_fee(&self, c: &CoinRow, view: &mut Option<Vec<FeeHolding>>) -> Result<Option<Value>, Error> {
		let asset = AssetId::from_str(&c.asset).map_err(|e| Error::Store(e.to_string()))?;
		let accepted = self.chain.floor_per_kvb(asset)?.is_some();
		let landing_short = if accepted && c.kind != "board" {
			let decoded = CoinRecord::from_bytes(&c.record).ok();
			let is_htlc_landing = decoded.as_ref().is_some_and(|r| r.has_htlc_3_or_4());
			let est_vsize = if is_htlc_landing { super::exit::LOCK_ENDING_VSIZE } else { 240 };
			let coin_landing = decoded.and_then(|r| {
				let is_payer_lock = self.holder_of(&r).is_ok_and(|(_, _, payer)| payer);
				if is_payer_lock { r.refund_landing().or_else(|| r.landing()) } else { r.landing() }
			});
			match coin_landing {
				Some(l) => c.value.saturating_sub(l.min_value) < self.fee_for(asset, est_vsize)?,
				None => false,
			}
		} else {
			false
		};
		if accepted && c.kind != "board" && !landing_short {
			return Ok(None);
		}
		if view.is_none() {
			*view = Some(self.fee_holdings()?);
		}
		let why = if !accepted {
			"the node does not accept the coin's asset for fees now"
		} else if c.kind == "board" {
			"the coin is a board, whose conversion carries no reserve"
		} else {
			"the coin's landing allowance does not cover its claim's fee now"
		};
		Ok(Some(match self.choose_fee_asset(asset, view.as_deref().unwrap_or(&[])) {
			Ok(a) => json!({"fee_coin": "needed", "asset": a.to_string(), "note": format!("{}: its exit takes a fee coin of the wallet's, in \
				asset {}", why, a)}),
			Err(_) => json!({"fee_coin": "missing", "note": format!("{}: {}", why, self.spelling.say(FEE_COIN_MISSING))}),
		}))
	}

	/// The coins `sync` takes on the chain now and cannot: every coin held
	/// off the chain that [`Self::home`] takes home at `now`
	/// ([`Self::due_home`]: a leaf received over Lightning from its claim's
	/// home date; a coin from its `home_from`, or after a stop of the
	/// operator's signer within [`HOME_WINDOW`] of its exit date, or at
	/// once while it has no date yet; one given up for an offboard once its
	/// preimage is overdue), whose exit takes a fee coin the
	/// wallet does not hold ([`Self::exit_fee`] says `missing`: an asset the
	/// node does not take for fees now, or a board's conversion, and no
	/// on-chain coin of the wallet's in an asset it takes). Each with its
	/// dates (`home_from` and `exit_by`, `null` while it has none), its
	/// claim's home date when it goes by its claim (`claim_home`), and what
	/// makes it due (`due`: `claim`, `offboard`, `home_from`, or `stopped`); the assets
	/// the node takes for fees now (`fee_assets`: an on-chain coin in any of
	/// them lets each such coin come home); and what to show (`why`). `None`
	/// while there is none: it clears once the wallet holds such a coin, or
	/// the node takes the coin's own asset for fees. Reads the node (its fee
	/// rates, and the wallet's coins on the chain) only once a coin is due
	/// home. Said beside another answer, [`Self::home_blocked_beside`].
	pub(crate) fn home_blocked(&self, now: u32) -> Result<Option<Value>, Error> {
		let stopped = self.rolled_back()?.is_some();
		let claims = self.receive_home_dates()?;
		let given_up = self.given_up_set()?;
		let overdue = self.offboards_overdue(now, false)?;
		let mut view: Option<Vec<FeeHolding>> = None;
		let mut coins = vec![];
		for c in self.store.coins_in_states(Self::HOMEWARD)? {
			if !Self::homeward(&c.state) || (c.state == "forfeited" && given_up.contains(&c.leaf_id)) {
				continue;
			}
			let dates = CoinDates::of(c.expiry);
			let claim_home = claims.get(&c.leaf_id).filter(|h| now >= **h).copied();
			let offboard = overdue.contains_key(&c.leaf_id);
			if !offboard && !Self::due_home(now as u64, dates.map(|d| d.exit_by), claim_home, stopped) {
				continue;
			}
			if self.exit_fee(&c, &mut view)?.is_some_and(|f| f["fee_coin"] == "missing") {
				let due = if claim_home.is_some() { "claim" } else if offboard { "offboard" } else if stopped { "stopped" } else { "home_from" };
				let mut v = json!({"leaf_id": c.leaf_id, "kind": c.kind, "asset": c.asset, "value": c.value.to_string(), "state": c.state,
					"home_from": dates.map(|d| d.home_from), "exit_by": dates.map(|d| d.exit_by), "due": due});
				if let Some(h) = claim_home {
					v["claim_home"] = json!(h);
				}
				coins.push(v);
			}
		}
		if coins.is_empty() {
			return Ok(None);
		}
		let fee_assets: Vec<String> = self.chain.fee_rates()?.into_iter().filter(|(_, r)| *r > 0).map(|(a, _)| a.to_string()).collect();
		let mut why = self.spelling.say(HOME_BLOCKED_NOTE);
		if fee_assets.is_empty() {
			why.push_str("; the node accepts no asset for fees now, so no coin can pay one until it does");
		}
		Ok(Some(json!({"coins": coins, "fee_assets": fee_assets, "why": why})))
	}

	/// [`Self::home_blocked`] said beside another answer
	/// ([`Self::sync_schedule`], [`Self::refresh_needed`]), never in that
	/// answer's way: `None` as well when what it reads does not answer (the
	/// node's fee rates, the wallet's coins on the chain; a node down, a scan
	/// refused). Each such answer reads the wallet's store itself first, so
	/// a store that fails fails it there; what fails here alone is left out
	/// rather than failing an answer that holds without it.
	pub(crate) fn home_blocked_beside(&self, now: u32) -> Option<Value> {
		self.home_blocked(now).ok().flatten()
	}

	/// What the wallet holds, per asset: off-chain coins by state (a coin
	/// received out of round and not yet refreshed as `operator-confirmed`),
	/// its on-chain coins on Sequentia, and each asset's holding as the total
	/// counts it (`held`: a coin whose exit's claim is out once, as the
	/// claim's output on the chain; a leaf awaiting its preimage not at all).
	/// No asset is set apart.
	pub fn balance(&self) -> Result<Value, Error> {
		// A leaf received under a hash the wallet did not make, whose preimage
		// it does not hold yet, is not the wallet's to spend or count: it is
		// shown apart, and in no total.
		let awaiting = self.awaiting_preimage()?;
		let mut per: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
		// The coins the wallet holds, read once: those it spent or lost,
		// which no figure here counts, are not read.
		let held_coins = self.store.coins_not_in(&GONE)?;
		// A coin held out as spent elsewhere: the wallet's still, counted in
		// what it holds, and shown apart from what it can spend now.
		let elsewhere = self.spent_elsewhere()?;
		for c in &held_coins {
			if matches!(c.state.as_str(), "spent" | "exited" | "lost" | super::round::HANDED) {
				continue;
			}
			let standing = if awaiting.contains(&c.leaf_id) { "awaiting_preimage" }
				else if elsewhere.contains(&c.leaf_id) { "spent_elsewhere" } else { Self::standing(c) };
			// A channel coin counts the wallet's side of it alone.
			let worth = self.channel_worth(c)?.unwrap_or(c.value);
			*per.entry(c.asset.clone()).or_default().entry(standing.to_string()).or_default() += worth;
			// Of what is exiting, a coin kept safe on the chain while the
			// wallet was away, to be boarded back ([`super::tower`]).
			if c.state == "exiting" && self.kept_safe(&c.leaf_id)?.0 {
				*per.entry(c.asset.clone()).or_default().entry(super::tower::KEPT_SAFE.to_string()).or_default() += worth;
			}
		}
		let mut onchain: BTreeMap<String, u64> = BTreeMap::new();
		let mut frozen_onchain: BTreeMap<String, u64> = BTreeMap::new();
		// Its on-chain coins and its orders' credits at their keys alike; a
		// coin a freeze binds is held, counted, and shown apart, as nothing
		// spends it until the freeze is lifted.
		let coins: Vec<(OutPoint, TxOut)> = self.onchain_coins()?.into_iter().chain(self.order_coins()?).map(|(op, o, _, _)| (op, o)).collect();
		let frozen = self.frozen_onchain(&coins)?;
		for (op, o) in &coins {
			if let (Some(a), Some(v)) = (o.asset.explicit(), o.value.explicit()) {
				*onchain.entry(a.to_string()).or_default() += v;
				if frozen.contains(op) {
					*frozen_onchain.entry(a.to_string()).or_default() += v;
				}
			}
		}
		// Each asset held, Arca and on-chain together: a coin whose exit's
		// claim is out is counted once, as the claim's output on the chain.
		let mut held: BTreeMap<String, u128> = BTreeMap::new();
		for c in &held_coins {
			if matches!(c.state.as_str(), "spent" | "exited" | "lost" | super::round::HANDED) || (c.state == "exiting" && c.note.starts_with("claimed by"))
				|| awaiting.contains(&c.leaf_id)
			{
				continue;
			}
			*held.entry(c.asset.clone()).or_default() += self.channel_worth(c)?.unwrap_or(c.value) as u128;
		}
		for (a, v) in &onchain {
			*held.entry(a.clone()).or_default() += *v as u128;
		}
		// What a sweep took and the operator owes, until the coin that repays
		// it is held: the wallet's still, and on its way back.
		for (a, v) in self.returning()? {
			*held.entry(a.clone()).or_default() += v as u128;
			*per.entry(a).or_default().entry("returning".to_string()).or_default() += v;
		}
		let total = self.total_value(&held);
		let arca: Value = per.into_iter().map(|(a, m)| (a, json!(m.into_iter().map(|(s, v)| (s, json!(v.to_string()))).collect::<serde_json::Map<_, _>>())))
			.collect::<serde_json::Map<_, _>>().into();
		let onchain: Value = onchain.into_iter().map(|(a, v)| (a, json!(v.to_string()))).collect::<serde_json::Map<_, _>>().into();
		let held: Value = held.into_iter().filter(|(_, v)| *v > 0).map(|(a, v)| (a, json!(v.to_string()))).collect::<serde_json::Map<_, _>>().into();
		let mut out = json!({"total": total, "held": held, "arca": arca, "sequentia_onchain": onchain});
		// While a restore's history is still being checked, the wallet's past
		// spends are not all listed yet: an activity view says so rather than
		// read as complete. The balance itself is whole.
		let left = self.history_left()?;
		if left > 0 {
			out["history"] = json!({"loading": true, "left": left});
		}
		if !frozen_onchain.is_empty() {
			out["sequentia_onchain_frozen"] = frozen_onchain.into_iter().map(|(a, v)| (a, json!(v.to_string())))
				.collect::<serde_json::Map<_, _>>().into();
		}
		Ok(out)
	}

	/// The headline of a balance: what `held` (atoms of each asset) is worth
	/// together in the reference unit, at the rates of the wallet's own node
	/// (`getfeeexchangerates`), the only rates it can check; each asset's
	/// value; and the assets it holds that the node has no rate for, which
	/// the total leaves out and says so. No asset comes first: the total is
	/// the headline, every asset counted by its value alone. The operator's
	/// rates (`info`) price its fees and are not taken for this.
	pub(crate) fn total_value(&self, held: &BTreeMap<String, u128>) -> Value {
		let rates = match self.chain.fee_rates() {
			Ok(r) => r,
			Err(e) => return json!({"value": null, "note": format!("the node gave no rates: {}", e)}),
		};
		let mut sum: u128 = 0;
		let mut values = serde_json::Map::new();
		let mut unvalued = vec![];
		for (a, atoms) in held {
			if *atoms == 0 {
				continue;
			}
			match AssetId::from_str(a).ok().and_then(|id| rates.get(&id).copied()).filter(|r| *r > 0) {
				Some(rate) => {
					let v = atoms * rate as u128 / 100_000_000;
					sum += v;
					values.insert(a.clone(), json!(v.to_string()));
				},
				None => unvalued.push(a.clone()),
			}
		}
		let mut out = json!({"value": sum.to_string(), "unit": "reference", "values": values,
			"note": "atoms of the reference unit, at the rates of the wallet's own node; BTC, on its own chain, is shown apart"});
		if !unvalued.is_empty() {
			out["unvalued"] = json!(unvalued);
			out["note"] = json!(format!("atoms of the reference unit, at the rates of the wallet's own node, which has none for {} \
				asset(s) held, left out of the total; BTC, on its own chain, is shown apart", unvalued.len()));
		}
		out
	}

	/// The wallet's own view: its chain, its operator, its policy, its tip.
	pub fn info(&self) -> Result<Value, Error> {
		let tip = self.chain.tip()?;
		// The server's view first: a wallet made before keepers existed pins
		// them from it, and shows what it pinned.
		let server_info = self.server_info().map_err(|e| e.to_string()).unwrap_or_else(|e| json!({"unreachable": e}));
		Ok(json!({
			"datadir": self.datadir.display().to_string(),
			"server": self.cfg.server, "node": self.cfg.node_url,
			"genesis_hash": self.genesis.genesis_hash().to_string(),
			"chain": self.store.meta("chain_name")?,
			"operator": self.operator.to_string(),
			// The Bitcoin blocks that must bury a certified block's anchor for
			// the wallet to call a coin in it final: the operator's, or the
			// wallet's own floor where that is deeper.
			"anchor_depth": self.chain.anchor_depth(),
			"anchor_depth_floor": self.chain.anchor_floor(),
			"mailbox_key": self.keys.mailbox()?.x_only_public_key().0.to_string(),
			// Where every coin of a supervised asset lands, and stays frozen
			// while its issuer freezes the holder.
			"landing_address": self.landing_address()?,
			"exit_delay_units": self.cfg.exit_delay_units,
			"accepted_exit_delay_units": {"min": self.cfg.min_exit_delay_units, "max": self.cfg.max_exit_delay_units},
			"keepers": self.keepers_json()?,
			"tip": {"height": tip.height, "hash": tip.hash.to_string(), "median_time": tip.median_time},
			"server_info": server_info,
		}))
	}

	/// The operator's supply report for the issuer-operated `asset`
	/// (`issuer_supply`: every round's mint and every burn of the
	/// operator's, the value live in its burn-only batches), each
	/// transaction it lists read again from the wallet's own node: what each
	/// mint issues and each burn burns of the asset there, and whether that
	/// agrees with the operator's figure (`checked_on_the_node`). It checks
	/// the transactions the report lists, not that the list is whole: a mint
	/// the operator leaves out is found only by following the reissuance
	/// token's coins on the chain.
	pub fn supply(&self, asset: AssetId) -> Result<Value, Error> {
		let mut rep = self.server.post("issuer_supply", &json!({"asset": asset.to_string()}))?;
		let mut agree = true;
		for (list, minting) in [("mints", true), ("burns", false)] {
			let mut out = vec![];
			for mut e in rep[list].as_array().cloned().unwrap_or_default() {
				let txid = Txid::from_str(e["txid"].as_str().unwrap_or("")).map_err(|e| Error::Parse(format!("the report's txid: {}", e)))?;
				match self.chain.transaction(&txid)? {
					Some(tx) => {
						let on_chain = if minting { arca_covenant::issuer::issued(&tx, asset).unwrap_or(0) } else {
							arca_covenant::issuer::burned(&tx, asset)
						};
						let same = e["amount"].as_str() == Some(on_chain.to_string().as_str());
						agree &= same;
						e["on_chain"] = json!(on_chain.to_string());
						e["agrees"] = json!(same);
					},
					None => {
						agree = false;
						e["on_chain"] = Value::Null;
						e["agrees"] = json!(false);
					},
				}
				out.push(e);
			}
			rep[list] = json!(out);
		}
		rep["checked_on_the_node"] = json!(agree);
		Ok(rep)
	}

	/// The keepers the wallet pinned, for people.
	fn keepers_json(&self) -> Result<Value, Error> {
		let (keys, required) = self.keepers()?;
		Ok(if keys.is_empty() {
			json!({"keys": [], "required": 0, "note": NO_KEEPER})
		} else {
			json!({"keys": keys.iter().map(|k| k.to_string()).collect::<Vec<_>>(), "required": required,
				"note": format!("the operator's signer answers an entry only once {} of these keepers, on other machines, hold its head; the \
					wallet takes no coin and keeps no head without their acknowledgements", required)})
		})
	}

	/// Every refusal the wallet made, with its reason.
	pub fn refusals(&self) -> Result<Value, Error> {
		Ok(Value::Array(self.store.refusals()?.into_iter().map(|(at, what, why)| json!({"at": at, "what": what, "reason": why})).collect()))
	}

	// -----------------------------------------------------------------------
	// On-chain coins
	// -----------------------------------------------------------------------

	/// A new on-chain script of `chain`.
	pub(crate) fn new_script(&self, chain: u32) -> Result<Script, Error> {
		let i = self.store.take_index(chain)?;
		self.keys.onchain_script(chain, i)
	}

	/// A new on-chain receive address on Sequentia (an unblinded P2WPKH, the
	/// same key as the Bitcoin address of that script), its script, and its
	/// key.
	pub fn address(&self) -> Result<Value, Error> {
		let i = self.store.take_index(RECEIVE)?;
		let k = self.keys.onchain(RECEIVE, i)?;
		let s = p2wpkh(&k);
		// Its key, x-only: what a payer names to pay the wallet a claim
		// (`claim`), as a P2WPKH address names only its hash.
		Ok(json!({"address": self.chain.address(&s)?, "script_pubkey": hex(s.as_bytes()), "key": hex(&k.x_only_public_key().0.serialize())}))
	}

	/// The wallet's unspent on-chain coins (spends in the mempool excluded),
	/// each with its key and height. The scripts it looks at run to a gap of
	/// [`GAP`] unused ones past the last index in use, whether the store
	/// handed that index out or the chain shows it used, as after a restore;
	/// an index found in use is never handed out again.
	pub(crate) fn onchain_coins(&self) -> Result<Vec<(OutPoint, TxOut, Keypair, u64)>, Error> {
		self.scan_onchain_windows()?;
		let mut out = vec![];
		for chain in [RECEIVE, CHANGE] {
			let mut from = 0u32;
			let mut end = self.store.indices(chain)? + GAP;
			while from < end {
				let window: Vec<(u32, Script, Keypair)> = (from..end).map(|i| {
					let k = self.keys.onchain(chain, i)?;
					Ok((i, p2wpkh(&k), k))
				}).collect::<Result<_, Error>>()?;
				let scripts: Vec<Script> = window.iter().map(|(_, s, _)| s.clone()).collect();
				let mut last_used = None;
				let found = self.chain.coins_at(&scripts)?;
				// Whether each is spent in the mempool, read a batch at a time
				// rather than one a coin.
				let unspent = self.chain.unspent_many(&found.iter().map(|(op, _, _)| *op).collect::<Vec<_>>())?;
				let at: HashMap<&Script, (u32, &Keypair)> = window.iter().map(|(i, s, k)| (s, (*i, k))).collect();
				for ((op, o, h), unspent) in found.into_iter().zip(unspent) {
					let Some((i, k)) = at.get(&o.script_pubkey).copied() else { continue };
					last_used = last_used.max(Some(i));
					if unspent {
						out.push((op, o, *k, h));
					}
				}
				from = end;
				if let Some(i) = last_used {
					self.store.bump_index(chain, i + 1)?;
					end = end.max(i + 1 + GAP);
				}
			}
		}
		Ok(out)
	}

	/// Every script of the wallet's on-chain windows (receive, change and
	/// order keys, each to a gap of [`GAP`] past its last index in use),
	/// scanned for in one scan of the node's set of unspent outputs: the
	/// readings of each window that follow are answered from it, in this
	/// view ([`ChainSource::coins_at`]). A window found used near its end
	/// is scanned on past it, as before.
	fn scan_onchain_windows(&self) -> Result<(), Error> {
		let scripts = self.onchain_window_scripts()?;
		// Only a hint: a scan refused or failed leaves each window to be
		// scanned on its own, as without it.
		let _ = self.chain.coins_at(&scripts);
		Ok(())
	}

	/// Every script of the wallet's on-chain windows ([`Self::scan_onchain_windows`]).
	fn onchain_window_scripts(&self) -> Result<Vec<Script>, Error> {
		let mut scripts = vec![];
		for chain in [RECEIVE, CHANGE] {
			for i in 0..self.store.indices(chain)? + GAP {
				scripts.push(self.keys.onchain_script(chain, i)?);
			}
		}
		for i in 0..self.store.indices(ORDERS)? + GAP {
			scripts.push(self.keys.order_script(i)?);
		}
		Ok(scripts)
	}

	/// Tells the chain source what the wallet reads of the node's set of
	/// unspent outputs in any view ([`ChainSource::scan_also`]): its on-chain
	/// windows, and the path of every exit under way, which each exit step
	/// locates on the chain. So one scan of the set answers all of them in a
	/// view, where each exit made a scan of its own: a wallet with a dozen
	/// exits under way made a dozen scans of the whole set at every block,
	/// each read of the node's entire set of unspent outputs. A path is named
	/// only from the base transactions the wallet stored (asking nothing of
	/// the operator or the node); an exit whose bases it lacks scans for its
	/// own path as before. Only a hint: nothing it names changes an answer.
	pub(crate) fn scan_watched(&self) {
		let mut scripts = self.onchain_window_scripts().unwrap_or_default();
		if let (Ok(now), Ok(exiting)) = (self.now(), self.store.coins_in("exiting")) {
			for c in exiting {
				scripts.extend(self.exit_path_scripts(&c, now).unwrap_or_default());
			}
		}
		self.chain.scan_also(scripts);
	}

	/// The scripts of the path coin `c` takes on-chain ([`Self::path_outputs`]),
	/// from the base transactions the wallet stored for it; `None` when one is
	/// not stored, or the coin does not resolve against them.
	fn exit_path_scripts(&self, c: &CoinRow, now: MedianTime) -> Option<Vec<Script>> {
		let record = Self::record_of(c).ok()?;
		let mut outs = vec![];
		base_outputs(&record, &mut outs).ok()?;
		let mut txs: Vec<Transaction> = vec![];
		let mut missing = vec![];
		for o in outs {
			if txs.iter().any(|t| t.output.contains(&o)) {
				continue;
			}
			match self.known_base_in(&o, &c.bases).ok()? {
				Some(t) => txs.push(t),
				None => missing.push(o),
			}
		}
		for o in missing {
			if txs.iter().any(|t| t.output.contains(&o)) {
				continue;
			}
			txs.push(self.known_base(&o).ok()??);
		}
		let coin = self.resolve(&record, &txs, &self.followed_policy(c.expiry, now)).ok()?;
		let mut path = vec![];
		Self::path_outputs(&coin, &mut path);
		Some(path.into_iter().map(|o| o.script_pubkey).collect())
	}

	/// The coins among `coins` (on-chain, single-owner) that a freeze binds
	/// now: of a supervised asset, at a script frozen for it or with the
	/// asset paused, as the wallet's node shows it. The node refuses every
	/// spend of one, so the wallet spends none: it keeps them out of every
	/// selection, and shows them apart.
	pub(crate) fn frozen_onchain(&self, coins: &[(OutPoint, TxOut)]) -> Result<Vec<OutPoint>, Error> {
		let supervised = self.chain.supervised_assets()?;
		let mut out = vec![];
		for (op, o) in coins {
			let Some(a) = o.asset.explicit() else { continue };
			if supervised.contains(&a) {
				let (frozen, paused) = self.chain.freeze_status(a, &o.script_pubkey)?;
				if frozen || paused {
					out.push(*op);
				}
			}
		}
		Ok(out)
	}

	/// [`Self::onchain_coins`] the wallet can spend: without those a freeze
	/// binds ([`Self::frozen_onchain`]).
	pub(crate) fn spendable_onchain_coins(&self) -> Result<Vec<(OutPoint, TxOut, Keypair, u64)>, Error> {
		let all = self.onchain_coins()?;
		let frozen = self.frozen_onchain(&all.iter().map(|(op, o, _, _)| (*op, o.clone())).collect::<Vec<_>>())?;
		Ok(all.into_iter().filter(|(op, _, _, _)| !frozen.contains(op)).collect())
	}

	/// The wallet's unspent coins at its order keys' programs: the credits
	/// of the orders it placed, each with the key that signs its key-path
	/// spend, and its height. The programs looked at run to a gap of [`GAP`]
	/// past the last order key in use, as after a restore.
	pub(crate) fn order_coins(&self) -> Result<Vec<(OutPoint, TxOut, Keypair, u64)>, Error> {
		self.scan_onchain_windows()?;
		let mut out = vec![];
		let mut from = 0u32;
		let mut end = self.store.indices(ORDERS)? + GAP;
		while from < end {
			let window: Vec<(u32, Script)> = (from..end).map(|i| Ok((i, self.keys.order_script(i)?))).collect::<Result<_, Error>>()?;
			let scripts: Vec<Script> = window.iter().map(|(_, s)| s.clone()).collect();
			let mut last_used = None;
			let found = self.chain.coins_at(&scripts)?;
			// Whether each is spent in the mempool, read a batch at a time
			// rather than one a coin.
			let unspent = self.chain.unspent_many(&found.iter().map(|(op, _, _)| *op).collect::<Vec<_>>())?;
			let at: HashMap<&Script, u32> = window.iter().map(|(i, s)| (s, *i)).collect();
			for ((op, o, h), unspent) in found.into_iter().zip(unspent) {
				let Some(i) = at.get(&o.script_pubkey).copied() else { continue };
				last_used = last_used.max(Some(i));
				if unspent {
					out.push((op, o, self.keys.order_spend_key(i)?, h));
				}
			}
			from = end;
			if let Some(i) = last_used {
				self.store.bump_index(ORDERS, i + 1)?;
				end = end.max(i + 1 + GAP);
			}
		}
		Ok(out)
	}

	/// Signs input `i` of `tx`, a key-path coin of the order key whose spend
	/// key is `key` (tweaked), over every output `prevouts` the inputs spend.
	pub(crate) fn sign_key_path(&self, tx: &mut Transaction, i: usize, prevouts: &[TxOut], key: &Keypair) -> Result<(), Error> {
		use elements::hashes::Hash as _;
		let h = elements::sighash::SighashCache::new(&*tx)
			.taproot_key_spend_signature_hash(i, &elements::sighash::Prevouts::All(prevouts), elements::SchnorrSighashType::Default,
				self.genesis.genesis_hash())
			.map_err(|e| Error::Refused(format!("the signature hash of input {}: {}", i, e)))?;
		let sig = arca_covenant::sign::sign_digest(key, &h.to_byte_array(), &random32());
		tx.input[i].witness.script_witness = vec![sig.as_ref().to_vec()];
		Ok(())
	}

	/// Signs input `i` of `tx`, a P2WPKH coin `prev` of `key`.
	pub(crate) fn sign_p2wpkh(&self, tx: &mut Transaction, i: usize, prev: &TxOut, key: &Keypair) {
		let pk = key.public_key();
		let h = elements::hashes::hash160::Hash::hash(&pk.serialize());
		let code = Script::new_p2pkh(&elements::PubkeyHash::from_raw_hash(h));
		let sighash = elements::sighash::SighashCache::new(&*tx)
			.segwitv0_sighash(i, &code, prev.value, elements::EcdsaSighashType::All);
		let msg = Message::from_digest(sighash.to_byte_array());
		let sig = self.secp.sign_ecdsa_low_r(&msg, &key.secret_key());
		let mut der = sig.serialize_der().to_vec();
		der.push(elements::EcdsaSighashType::All as u8);
		tx.input[i].witness.script_witness = vec![der, pk.serialize().to_vec()];
	}

	/// The fee for `vsize` vbytes in `asset`'s own atoms, from the node's floor
	/// and rate now; a refusal when the node does not accept `asset` for fees.
	pub(crate) fn fee_for(&self, asset: AssetId, vsize: u64) -> Result<u64, Error> {
		let floor = self.chain.floor_per_kvb(asset)?.ok_or_else(|| Self::not_accepted(asset))?;
		Ok(Self::above_floor(vsize.saturating_mul(floor).div_ceil(1000)))
	}

	/// What a fee of `atoms` of `asset` is worth as the node values fees now,
	/// in atoms of its reference unit, rounded up: the one measure of fees
	/// paid in different assets. A refusal when the node does not accept
	/// `asset` for fees.
	pub(crate) fn fee_value(&self, asset: AssetId, atoms: u64) -> Result<u64, Error> {
		let rate = self.chain.fee_rates()?.get(&asset).copied().filter(|r| *r > 0).ok_or_else(|| Self::not_accepted(asset))?;
		// The node values a atoms at a × rate / 10^8 reference units.
		Ok((atoms as u128 * rate as u128).div_ceil(100_000_000).min(u64::MAX as u128) as u64)
	}

	/// How far above the node's relay floor a fee the wallet pays is set, in percent. The floor
	/// in an asset's own atoms moves with every update of the asset's exchange rate: a fee
	/// exactly at it is refused ("min relay fee not met") when the rate drops between the
	/// wallet building a transaction and a node taking it, or when the node that takes it
	/// updated its rates a moment apart from the wallet's.
	pub(crate) const FEE_MARGIN_PERCENT: u64 = 25;

	/// `at_floor`, a fee at the node's relay floor, with [`Self::FEE_MARGIN_PERCENT`] and one atom
	/// over it.
	pub(crate) fn above_floor(at_floor: u64) -> u64 {
		at_floor.saturating_add(at_floor.saturating_mul(Self::FEE_MARGIN_PERCENT).div_ceil(100)).saturating_add(1)
	}

	pub(crate) fn not_accepted(asset: AssetId) -> Error {
		Error::Refused(format!("asset {} is not accepted for fees by the node now; name an asset it accepts (--fee-asset): \
			the wallet pays fees in no other asset than the one named, or the one moved", asset))
	}

	/// The vsize `tx` will have once each of its P2WPKH inputs is signed
	/// (inputs at `p2wpkh`), the others as they are.
	pub(crate) fn signed_vsize(tx: &Transaction, p2wpkh: &[usize]) -> u64 {
		Self::signed_vsize_with(tx, p2wpkh, &[])
	}

	/// [`Self::signed_vsize`], with key-path inputs at `key_path` signed too.
	pub(crate) fn signed_vsize_with(tx: &Transaction, p2wpkh: &[usize], key_path: &[usize]) -> u64 {
		let mut t = tx.clone();
		for &i in p2wpkh {
			t.input[i].witness.script_witness = vec![vec![0; 72], vec![0; 33]];
		}
		for &i in key_path {
			t.input[i].witness.script_witness = vec![vec![0; 64]];
		}
		(t.weight() as u64).div_ceil(4)
	}

	// -----------------------------------------------------------------------
	// The board
	// -----------------------------------------------------------------------

	/// Brings `value` of `asset` from the wallet's on-chain coins into Arca:
	/// a board record under a fresh key, the operator's nonce, the board
	/// transaction paying it, the fee in `fee_asset` (the boarded asset unless
	/// another is named). The server registers it first; only then is it
	/// broadcast, so a refused board spends nothing. The coin is spendable once
	/// the board transaction is final.
	///
	/// Only a refusal (a 4xx with one of the server's refusal codes) marks the
	/// board lost. Any other failure (no answer, a timeout, a 5xx, a gateway's
	/// page) says nothing of what the server did, and a server that took the
	/// board broadcasts it itself: the coin stays pending with its
	/// transaction, and `sync` posts the same registration again until the
	/// server answers it ([`Self::retry_boards`]).
	pub fn board(&mut self, asset: AssetId, value: u64, fee_asset: Option<AssetId>) -> Result<Value, Error> {
		self.board_shown(asset, value, fee_asset, None)
	}

	/// What a board of `value` of `asset` would pay now, before anything is
	/// signed, asked of the server or written: the fee in `fee_asset` (the
	/// boarded asset unless another is named), the transaction's size and
	/// the coins it would spend, chosen as [`Self::board`] chooses them. A
	/// program shows it, then boards with the fee it showed
	/// ([`Self::board_shown`]), so a board is never signed on a fee the user
	/// did not see. Refuses what the board would refuse for the same reason.
	pub fn board_quote(&mut self, asset: AssetId, value: u64, fee_asset: Option<AssetId>) -> Result<Value, Error> {
		let fee_asset = fee_asset.unwrap_or(asset);
		self.fee_for(fee_asset, 1)?;
		let info = self.server_info()?;
		let min = Self::min_leaf(&info, asset)?;
		if value < min {
			return Err(Error::Refused(format!("a board of {} is below the server's smallest leaf in asset {}, {}", value, asset, min)));
		}
		// The board's shape without its nonces or a change index: the sizes
		// are those of the board itself, every key being 32 bytes.
		let dummy = self.keys.onchain(CHANGE, 0)?;
		let change = p2wpkh(&dummy);
		let record = BoardRecord {
			template: Template::Board1, owner: dummy.x_only_public_key().0, owner_nonce: [1; 32], operator_nonce: [2; 32],
			exit_delay: self.exit_delay(), asset, value, chain: self.genesis, operator: self.operator,
			landing: None,
		};
		let (tx, fee, inputs) = self.board_tx(&record, fee_asset, &change, false)?;
		Ok(json!({
			"asset": asset.to_string(), "value": value.to_string(),
			"fee": {"asset": fee_asset.to_string(), "amount": fee.to_string()},
			"vsize": tx.vsize(), "inputs": inputs,
			"note": "the fee a quarter above the node's relay floor now (the floor moves with the exchange rate), in the fee asset's own atoms; the board goes ahead only on this fee",
		}))
	}

	/// [`Self::board`], going ahead only when its fee is `shown` (a
	/// [`Self::board_quote`]'s `fee`, `{asset, amount}`), when given; else a
	/// refusal naming the fee now, before anything is asked of the server,
	/// written or signed.
	pub fn board_shown(&mut self, asset: AssetId, value: u64, fee_asset: Option<AssetId>, shown: Option<&Value>) -> Result<Value, Error> {
		let fee_asset = fee_asset.unwrap_or(asset);
		self.fee_for(fee_asset, 1)?;
		let info = self.server_info()?;
		let min = Self::min_leaf(&info, asset)?;
		if value < min {
			return Err(Error::Refused(format!("a board of {} is below the server's smallest leaf in asset {}, {}", value, asset, min)));
		}
		if let Some(shown) = shown {
			let quote = self.board_quote(asset, value, Some(fee_asset))?;
			if quote["fee"] != *shown {
				return Err(Error::Refused(format!("the board's fee changed since it was shown; it is now {}", quote["fee"])));
			}
		}
		let change = self.new_script(CHANGE)?;
		let operator_nonce = self.server.operator_nonce()?;
		let owner_nonce = self.keys.owner_nonce()?;
		let key = self.keys.leaf(&owner_nonce)?;
		let owner = key.x_only_public_key().0;
		self.store.put_nonce(&owner_nonce, &owner.serialize(), "board")?;
		// A board of a supervised asset converts into a landing leaf at the
		// wallet's landing key.
		let landing = self.landing_rule(&info, asset)?;
		let record = BoardRecord {
			template: Template::Board1, owner, owner_nonce, operator_nonce, exit_delay: self.exit_delay(),
			asset, value, chain: self.genesis, operator: self.operator,
			landing,
		};
		let (tx, fee, _) = self.board_tx(&record, fee_asset, &change, true)?;
		// The coins could have moved between the two: the fee signed is the
		// fee shown, or nothing is registered.
		if let Some(shown) = shown {
			let now = json!({"asset": fee_asset.to_string(), "amount": fee.to_string()});
			if now != *shown {
				return Err(Error::Refused(format!("the board's fee changed since it was shown; it is now {}", now)));
			}
		}
		self.board_record(record, key, tx, fee_asset, fee)
	}

	/// The board transaction of `record`: the boarded asset's coins, then the
	/// fee asset's, largest first, until both are covered, the fee at the
	/// node's floor for the transaction once signed; signed when `sign`.
	/// Answers it, its fee and the number of coins it spends.
	fn board_tx(&self, record: &BoardRecord, fee_asset: AssetId, change: &Script, sign: bool) -> Result<(Transaction, u64, usize), Error> {
		let (asset, value) = (record.asset, record.value);
		// Its P2WPKH coins, then the credits of its orders at their keys,
		// which a key-path signature spends.
		let order_coins = self.order_coins()?;
		let key_path: Vec<OutPoint> = order_coins.iter().map(|c| c.0).collect();
		let coins: Vec<(OutPoint, TxOut, Keypair, u64)> = self.spendable_onchain_coins()?.into_iter().chain(order_coins).collect();
		let mut chosen: Vec<(OutPoint, TxOut, Keypair)> = vec![];
		let mut fee = self.fee_for(fee_asset, 300)?;
		let tx = loop {
			chosen.clear();
			let mut need: BTreeMap<AssetId, u64> = BTreeMap::new();
			*need.entry(asset).or_default() += value;
			*need.entry(fee_asset).or_default() += fee;
			for (a, n) in &need {
				let mut have = 0u64;
				let mut of: Vec<_> = coins.iter().filter(|(_, o, _, _)| o.asset.explicit() == Some(*a)).collect();
				of.sort_by_key(|(_, o, _, _)| std::cmp::Reverse(o.value.explicit().unwrap_or(0)));
				for (op, o, k, _) in of {
					if have >= *n {
						break;
					}
					have += o.value.explicit().unwrap_or(0);
					chosen.push((*op, o.clone(), *k));
				}
				if have < *n {
					return Err(Error::Refused(format!("the wallet holds {} of asset {} on-chain that it can spend, and needs {}", have, a, n)));
				}
			}
			let pairs: Vec<(OutPoint, TxOut)> = chosen.iter().map(|(op, o, _)| (*op, o.clone())).collect();
			let u = record.tx(&pairs, fee_asset, fee, change).map_err(|e| Error::Refused(e.to_string()))?;
			let (mut tx, prevouts) = (u.tx, u.prevouts);
			let tr: Vec<usize> = (0..chosen.len()).filter(|i| key_path.contains(&chosen[*i].0)).collect();
			let wpkh: Vec<usize> = (0..chosen.len()).filter(|i| !tr.contains(i)).collect();
			let needed = self.fee_for(fee_asset, Self::signed_vsize_with(&tx, &wpkh, &tr))?;
			if needed <= fee {
				for (i, (_, o, k)) in chosen.iter().enumerate() {
					match (sign, tr.contains(&i)) {
						(true, true) => self.sign_key_path(&mut tx, i, &prevouts, k)?,
						(true, false) => self.sign_p2wpkh(&mut tx, i, o, k),
						(false, true) => tx.input[i].witness.script_witness = vec![vec![0; 64]],
						(false, false) => tx.input[i].witness.script_witness = vec![vec![0; 72], vec![0; 33]],
					}
				}
				break tx;
			}
			fee = needed;
		};
		Ok((tx, fee, chosen.len()))
	}

	/// Keeps and registers board `record`, its transaction `tx` signed.
	fn board_record(&mut self, record: BoardRecord, key: Keypair, tx: Transaction, fee_asset: AssetId, fee: u64) -> Result<Value, Error> {
		let (asset, value, owner_nonce) = (record.asset, record.value, record.owner_nonce);
		let valid = record.validate(&tx, &self.accept_policy(self.now()?)).map_err(|e| Error::Refused(e.to_string()))?;
		let leaf_id = valid.leaf_id.to_string();
		let coin = CoinRecord::Board(record);
		let row = CoinRow {
			leaf_id: leaf_id.clone(), owner_nonce, kind: "board".into(), asset: asset.to_string(), value,
			record: coin.to_bytes().map_err(|e| Error::Refused(e.to_string()))?, salt: record.salt(), state: "pending".into(),
			note: "board registered; waiting for its transaction to be final".into(), expiry: u32::MAX,
			bases: vec![tx.txid().to_string()], spent_by: None,
		};
		// The board is re-served to the wallet's mailbox key, which a wallet
		// restored from the mnemonic reads with.
		let (mailbox, proof) = self.binding(&key)?;
		let body = json!({
			"record": hex(&record.to_bytes().map_err(|e| Error::Refused(e.to_string()))?),
			"tx": hex(&elements::encode::serialize(&tx)),
			"mailbox": mailbox, "mailbox_proof": proof,
		});
		let pre = self.store.base_watermark().ok();
		let existed = self.store.tx(&tx.txid().to_string())?.is_some();
		self.store.atomically(|s| {
			s.put_tx(&tx.txid().to_string(), &elements::encode::serialize(&tx), "base")?;
			s.put_coin(&row)?;
			s.use_nonce(&owner_nonce, &leaf_id)?;
			s.put_board_request(&leaf_id, &body.to_string())
		})?;
		let post = self.store.base_watermark().ok();
		self.record_indexed_base(&tx, pre, post, existed);
		let state = self.post_board(&leaf_id, &body, &tx)?;
		let mut out = json!({
			"leaf_id": leaf_id, "txid": tx.txid().to_string(), "vsize": tx.vsize(), "asset": asset.to_string(),
			"value": value.to_string(), "fee": {"asset": fee_asset.to_string(), "amount": fee.to_string()},
			"state": state,
		});
		// A board's conversion carries no reserve: its exit takes a fee coin,
		// and a wallet holding none says so.
		if let Some(f) = self.exit_fee(&row, &mut None)?.filter(|f| f["fee_coin"] == "missing") {
			out["exit_fee"] = f;
		}
		Ok(out)
	}

	/// Posts the registration of board `leaf_id` and takes the answer: the
	/// board transaction broadcast once the server holds the board, the coin
	/// lost only on a refusal. Anything else leaves the registration
	/// standing, the coin pending with its transaction, to be posted again
	/// byte for byte: the server answers a board it already holds with its
	/// status. Returns the coin's state.
	fn post_board(&mut self, leaf_id: &str, body: &Value, tx: &Transaction) -> Result<&'static str, Error> {
		// The registration, and the board's broadcast after it: on a witness
		// that stands now. Without one the registration stands, to be posted
		// again, as when the server's answer is not seen.
		match self.hand_over("register_board", body) {
			Ok(status) => {
				self.store.set_board_request(leaf_id, "done", &status.to_string())?;
				if status["state"].as_str() == Some("lost") {
					let why = "the server holds the board as lost: its transaction can no longer confirm, or stayed out of every block";
					self.store.set_coin_state(leaf_id, "lost", why)?;
					return Ok("lost");
				}
				self.chain.broadcast(tx)?;
				Ok("pending")
			},
			Err(e @ Error::Server { .. }) => {
				self.store.atomically(|s| {
					s.set_coin_state(leaf_id, "lost", &format!("the server refused the board, which was never broadcast: {}", e))?;
					s.set_board_request(leaf_id, "refused", &e.to_string())?;
					s.refused(&format!("board {}", leaf_id), &e.to_string())
				})?;
				Err(e)
			},
			Err(e) => {
				let seen = match &e {
					Error::Unreachable(m) => m.clone(),
					e => e.to_string(),
				};
				let why = format!("registering: the server's answer was not seen ({}); the server may hold the board and broadcast it, \
					so the coin is kept with its transaction, and sync posts the same registration again", seen);
				self.store.set_coin_state(leaf_id, "pending", &why)?;
				Err(Error::Unreachable(format!("{}; board {} is kept pending with its transaction, and sync posts the same registration \
					again", seen, leaf_id)))
			},
		}
	}

	/// Posts again every board registration the server has not answered,
	/// and broadcasts again every waiting board a reorganisation left in no
	/// block and out of the mempool, or gives up one the server holds lost.
	pub(crate) fn retry_boards(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		for (leaf_id, body) in self.store.board_requests_in("requested")? {
			let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(e.to_string()))?;
			let raw = super::chain::unhex(body["tx"].as_str().unwrap_or(""))?;
			let tx: Transaction = elements::encode::deserialize(&raw).map_err(|e| Error::Store(e.to_string()))?;
			out.push(match self.post_board(&leaf_id, &body, &tx) {
				Ok(state) => json!({"board": leaf_id, "registered": true, "state": state}),
				Err(e) => json!({"board": leaf_id, "error": e.to_string()}),
			});
		}
		// A board registered and waiting whose transaction is in no block and
		// not in the mempool (an anchor-driven reorganisation took it out,
		// and the node did not keep it): broadcast again, its parents off the
		// chain first, so it is mined and credited as it would have been.
		// One the operator holds as lost is given up, in the mempool or not
		// (a fee no block producer takes keeps it there): the operator credits
		// it no more, the coins it spent are the wallet's on the chain again,
		// and it is followed should it ever be credited
		// ([`Self::lost_boards_credited`]).
		for c in self.store.coins_in("pending")?.into_iter().filter(|c| c.kind == "board") {
			let Some(Ok(txid)) = c.bases.first().map(|t| Txid::from_str(t)) else { continue };
			let (in_chain, in_mempool) = self.chain.whereabouts(&txid)?;
			if in_chain {
				continue;
			}
			match self.server.post("board_status", &json!({"leaf_id": c.leaf_id})) {
				Ok(st) if st["state"].as_str() == Some("lost") => {
					let why = "the server holds the board as lost: its transaction stayed out of every block, and the operator \
						credits it no more";
					self.store.set_coin_state(&c.leaf_id, "lost", why)?;
					out.push(json!({"board": c.leaf_id, "state": "lost", "why": why}));
					continue;
				},
				Ok(_) => {},
				Err(e) => {
					out.push(json!({"board": c.leaf_id, "error": e.to_string()}));
					continue;
				},
			}
			if in_mempool {
				continue;
			}
			let tx = match self.store.tx(&txid.to_string())? {
				Some(raw) => elements::encode::deserialize::<Transaction>(&raw).map_err(|e| Error::Store(e.to_string()))?,
				None => match self.chain.transaction(&txid)? {
					Some(t) => t,
					None => continue,
				},
			};
			out.push(json!({"board": c.leaf_id, "rebroadcast": self.chain.rebroadcast_with_parents(&tx)?}));
		}
		Ok(out)
	}

	/// Every board the wallet holds as lost whose transaction the chain holds
	/// all the same, followed again when the server reports it credited: the
	/// coin is then the re-check's like any other. The server credits a board
	/// it took, whatever answer the wallet saw.
	fn lost_boards_credited(&self) -> Result<Vec<CoinRow>, Error> {
		let mut out = vec![];
		let lost: Vec<CoinRow> = self.store.coins_in("lost")?.into_iter().filter(|c| c.kind == "board").collect();
		// Where each lost board's transaction is, read ahead in a few requests:
		// a wallet that boards often holds hundreds of lost boards, and this
		// runs at every re-check of the coins.
		for chunk in lost.chunks(super::chain::FINALITY_PREFETCH_CHUNK) {
			let txids: Vec<Txid> = chunk.iter().filter_map(|c| c.bases.first().and_then(|t| Txid::from_str(t).ok()))
				.collect::<BTreeSet<_>>().into_iter().collect();
			if txids.len() > 1 {
				self.chain.read_ahead_finality(&txids);
			}
			for c in chunk {
				let Some(Ok(txid)) = c.bases.first().map(|t| Txid::from_str(t)) else { continue };
				let (in_chain, in_mempool) = self.chain.whereabouts(&txid)?;
				if !in_chain && !in_mempool {
					continue;
				}
				match self.server.post("board_status", &json!({"leaf_id": c.leaf_id})) {
					Ok(st) if st["state"].as_str() == Some("credited") && st["txid"].as_str() == Some(&txid.to_string()) => out.push(c.clone()),
					_ => {},
				}
			}
		}
		Ok(out)
	}

	/// Where each board the wallet holds stands, by the server and by the
	/// wallet's own reading of the chain.
	pub fn boards(&self) -> Result<Value, Error> {
		let mut out = vec![];
		for c in self.store.coins_of_kind("board")?.into_iter().filter(|c| c.kind == "board") {
			let server = self.server.post("board_status", &json!({"leaf_id": c.leaf_id})).unwrap_or_else(|e| json!({"error": e.to_string()}));
			let own = match c.bases.first().map(|t| Txid::from_str(t)) {
				Some(Ok(t)) => self.chain.finality(&t)?.word().to_string(),
				_ => "unknown".into(),
			};
			out.push(json!({"leaf_id": c.leaf_id, "state": c.state, "finality": own, "server": server}));
		}
		Ok(Value::Array(out))
	}
}

/// Signs `digest` with `key`, BIP340, fresh randomness.
pub(crate) fn sign(key: &Keypair, digest: &[u8; 32]) -> elements::secp256k1_zkp::schnorr::Signature {
	arca_covenant::sign::sign_digest(key, digest, &random32())
}

use elements::hashes::Hash as _;

/// What [`Wallet::refresh_due`] answers for coin `leaf_id`, asked for in the
/// participation `asked` (its entry in `participate`'s answer).
fn refresh_entry(leaf_id: &str, asked: Result<Value, String>) -> Value {
	let note = "the coin stays live: sync asks for its refresh again, and takes it on the chain from home_from";
	match asked {
		Ok(p) => match p.get("error") {
			None => json!({"leaf_id": leaf_id, "participation": p["participation"], "state": p["state"], "fees": p["fees"]}),
			Some(e) => json!({"leaf_id": leaf_id, "error": e, "note": note}),
		},
		Err(e) => json!({"leaf_id": leaf_id, "error": e, "note": note}),
	}
}

/// A wallet in memory, for unit tests: its operator at `server`, its node
/// unreachable. Opening it contacts neither.
#[cfg(test)]
pub(crate) fn wallet_for_tests(server: &str) -> Wallet {
	wallet_at_for_tests(server, "http://127.0.0.1:1/")
}

/// A wallet in memory, for unit tests: its operator at `server`, its node at
/// `node`. Opening it contacts neither.
#[cfg(test)]
pub(crate) fn wallet_at_for_tests(server: &str, node: &str) -> Wallet {
	const A: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
	let s = Store::open_connection(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
	let cfg = Config::spec_delays(server, node);
	let op = Keypair::from_seckey_slice(&Secp256k1::new(), &[7; 32]).unwrap();
	let pins = Pins { genesis: "00".repeat(32), chain_name: "elementsregtest".into(), operator: op.x_only_public_key().0.to_string(),
		keepers: json!({"keys": [], "required": 0}).to_string(), tip_height: 1, tip_hash: "00".repeat(32), anchor_depth: String::new() };
	Wallet::write_pins(&s, &cfg, pins).unwrap();
	s.set_meta("mailbox_key", &Keys::new(A, 0, 1).unwrap().mailbox().unwrap().x_only_public_key().0.to_string()).unwrap();
	Wallet::open_in(s, A, None).unwrap()
}

/// A `lock_status` answer as the server gives it, for unit tests: hash
/// `hash`, one lock in each of `states`, and `preimage` when named.
#[cfg(test)]
pub(crate) fn lock_status_for_tests(hash: &str, states: &[&str], preimage: Option<String>) -> Value {
	let locks: Vec<Value> = states.iter().enumerate().map(|(i, st)| json!({"leaf_id": format!("{:02x}", i + 1).repeat(32),
		"payee": "bb".repeat(32), "payer": "cc".repeat(32), "timeout": 1_800_000_000u32, "state": st})).collect();
	let mut v = json!({"payment_hash": hash, "locks": locks});
	if let Some(p) = preimage {
		v["preimage"] = json!(p);
	}
	v
}

/// An operator for unit tests that answers every request with `body`: its
/// address. Its thread ends with the test process.
#[cfg(test)]
pub(crate) fn operator_answering(body: Value) -> String {
	operator_counting(body).0
}

/// [`operator_answering`], with the path of every request it answered
/// (`/v1/tree`, say), in the order they came.
#[cfg(test)]
pub(crate) fn operator_counting(body: Value) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
	use std::io::{Read, Write};
	let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
	let addr = l.local_addr().unwrap();
	let asked: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
	let paths = asked.clone();
	std::thread::spawn(move || {
		for c in l.incoming() {
			let Ok(mut c) = c else { continue };
			// The request whole (its headers and the body they announce),
			// then the one answer.
			let mut got = vec![];
			let mut buf = [0u8; 4096];
			loop {
				let Ok(n) = c.read(&mut buf) else { break };
				if n == 0 {
					break;
				}
				got.extend_from_slice(&buf[..n]);
				let text = String::from_utf8_lossy(&got).to_string();
				if let Some(end) = text.find("\r\n\r\n") {
					let len = text[..end].lines().find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
						.unwrap_or(0);
					if got.len() >= end + 4 + len {
						break;
					}
				}
			}
			// Noted before the answer goes, so a caller that has it sees it.
			let path = String::from_utf8_lossy(&got).split_whitespace().nth(1).unwrap_or("").to_string();
			paths.lock().unwrap_or_else(|e| e.into_inner()).push(path);
			let b = body.to_string();
			let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.len(), b);
		}
	});
	(format!("http://{}", addr), asked)
}

#[cfg(test)]
mod tests {

	/// A fee the wallet pays is a quarter above the relay floor and one atom more: a floor that
	/// rises a little between building and relay (an exchange-rate update) still clears.
	#[test]
	fn fees_sit_above_the_floor() {
		assert_eq!(Wallet::above_floor(0), 1);
		assert_eq!(Wallet::above_floor(1), 3);
		assert_eq!(Wallet::above_floor(400), 501);
		assert_eq!(Wallet::above_floor(1001), 1253);
		// the live case: a floor that rose 10% after the fee was set is still met
		for floor in [1u64, 7, 230, 9_999, 1_000_000] {
			let rose = floor + floor.div_ceil(10);
			assert!(Wallet::above_floor(floor) >= rose, "floor {} -> {}, the fee {}", floor, rose, Wallet::above_floor(floor));
		}
		assert_eq!(Wallet::above_floor(u64::MAX), u64::MAX);
	}

	use super::*;
	use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
	use arca_covenant::{ClockSchedule, RecordError};
	use elements::hashes::Hash as _;

	fn key(i: u8) -> Keypair {
		Keypair::from_seckey_slice(&Secp256k1::new(), &[i.max(1); 32]).unwrap()
	}

	/// A wallet in a store the program opened itself: it opens with its own
	/// mnemonic only, and a store with no wallet, or one that cannot say whose
	/// it is, is refused. Opening contacts neither node nor server.
	#[test]
	fn a_store_opens_with_its_own_mnemonic_only() {
		const A: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		const B: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
		let store = || Store::open_connection(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
		let refused = |r: Result<Wallet, Error>| match r {
			Err(Error::Refused(why)) => why,
			Err(e) => panic!("refused for another reason: {}", e),
			Ok(_) => panic!("opened"),
		};
		assert_eq!(refused(Wallet::open_in(store(), A, None)), "this store holds no wallet; create one first");

		let made = || {
			let s = store();
			let cfg = Config::spec_delays("https://example.org/arca", "http://127.0.0.1:1/");
			let pins = Pins { genesis: "00".repeat(32), chain_name: "elementsregtest".into(), operator: key(7).x_only_public_key().0.to_string(),
				keepers: json!({"keys": [], "required": 0}).to_string(), tip_height: 1, tip_hash: "00".repeat(32), anchor_depth: String::new() };
			Wallet::write_pins(&s, &cfg, pins).unwrap();
			s
		};
		let s = made();
		s.set_meta("mailbox_key", &Keys::new(A, 0, 1).unwrap().mailbox().unwrap().x_only_public_key().0.to_string()).unwrap();
		let w = Wallet::open_in(s, A, None).expect("its own mnemonic opens it");
		assert_eq!(w.cfg.server, "https://example.org/arca");

		let s = made();
		s.set_meta("mailbox_key", &Keys::new(A, 0, 1).unwrap().mailbox().unwrap().x_only_public_key().0.to_string()).unwrap();
		assert_eq!(refused(Wallet::open_in(s, B, None)), "this store holds the wallet of another mnemonic");

		assert!(refused(Wallet::open_in(made(), A, None)).contains("names no mailbox key"));
	}

	/// On the main chain the wallet takes only batches without a sweep; on
	/// any other chain both kinds.
	#[test]
	fn the_main_chain_refuses_a_batch_with_a_sweep() {
		const A: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let open = |name: &str, coin_type: u32| {
			let s = Store::open_connection(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
			let cfg = Config::spec_delays("https://example.org/arca", "http://127.0.0.1:1/");
			let pins = Pins { genesis: "00".repeat(32), chain_name: name.into(), operator: key(7).x_only_public_key().0.to_string(),
				keepers: json!({"keys": [], "required": 0}).to_string(), tip_height: 1, tip_hash: "00".repeat(32), anchor_depth: String::new() };
			Wallet::write_pins(&s, &cfg, pins).unwrap();
			s.set_meta("mailbox_key", &Keys::new(A, 0, coin_type).unwrap().mailbox().unwrap().x_only_public_key().0.to_string()).unwrap();
			Wallet::open_in(s, A, None).unwrap()
		};
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let main = open("sequentia", 0);
		assert!(main.refuses_sweep() && main.accept_policy(now).refuse_sweep && main.receipt_policy(now).refuse_sweep);
		assert!(main.followed_policy(u32::MAX, now).refuse_sweep);
		for name in ["test", "elementsregtest"] {
			let w = open(name, 1);
			assert!(!w.refuses_sweep() && !w.accept_policy(now).refuse_sweep, "{} accepts both kinds", name);
		}
	}

	/// A wallet on the main chain counts at least one Bitcoin block on a
	/// block's anchor, whatever depth its operator published when it was
	/// made or publishes now, 0 included; a wallet on a test chain follows
	/// its operator's 0, as every test operator runs. The user's own floor
	/// deepens either, is kept across openings, and is never a way under the
	/// main chain's block.
	#[test]
	fn a_main_chain_wallet_keeps_its_own_floor_under_the_operators_anchor_depth() {
		const A: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		let store = |name: &str, coin_type: u32, published: &str| {
			let s = Store::open_connection(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
			let cfg = Config::spec_delays("https://example.org/arca", "http://127.0.0.1:1/");
			let pins = Pins { genesis: "00".repeat(32), chain_name: name.into(), operator: key(7).x_only_public_key().0.to_string(),
				keepers: json!({"keys": [], "required": 0}).to_string(), tip_height: 1, tip_hash: "00".repeat(32), anchor_depth: published.into() };
			Wallet::write_pins(&s, &cfg, pins).unwrap();
			s.set_meta("mailbox_key", &Keys::new(A, 0, coin_type).unwrap().mailbox().unwrap().x_only_public_key().0.to_string()).unwrap();
			s
		};
		// The main chain: the operator's 0, kept from its info or published
		// none at all, is counted as 1.
		for published in ["0", ""] {
			let main = Wallet::open_in(store("sequentia", 0, published), A, None).unwrap();
			assert_eq!((main.chain.anchor_floor(), main.chain.anchor_depth()), (1, 1), "published {:?}", published);
			main.follow_anchor_depth(&json!({"finality": {"anchor_depth": 0}})).unwrap();
			assert_eq!(main.chain.anchor_depth(), 1, "an info that publishes 0 lowers nothing");
			main.follow_anchor_depth(&json!({})).unwrap();
			assert_eq!(main.chain.anchor_depth(), 1, "nor one that publishes none");
			main.follow_anchor_depth(&json!({"finality": {"anchor_depth": 3}})).unwrap();
			assert_eq!(main.chain.anchor_depth(), 3, "a deeper depth is followed");
			assert_eq!(main.store.meta(ANCHOR_DEPTH_META).unwrap().as_deref(), Some("3"), "what the operator published is kept as it was");
			main.follow_anchor_depth(&json!({"finality": {"anchor_depth": 0}})).unwrap();
			assert_eq!(main.chain.anchor_depth(), 1);
		}
		// A deeper depth the operator published is followed from the start.
		assert_eq!(Wallet::open_in(store("sequentia", 0, "4"), A, None).unwrap().chain.anchor_depth(), 4);

		// A test chain: the operator's 0 is followed, as before.
		for name in ["elementsregtest", "test"] {
			let w = Wallet::open_in(store(name, 1, "0"), A, None).unwrap();
			assert_eq!((w.chain.anchor_floor(), w.chain.anchor_depth()), (0, 0), "{}", name);
			w.follow_anchor_depth(&json!({"finality": {"anchor_depth": 2}})).unwrap();
			assert_eq!(w.chain.anchor_depth(), 2);
			w.follow_anchor_depth(&json!({"finality": {"anchor_depth": 0}})).unwrap();
			assert_eq!(w.chain.anchor_depth(), 0, "{}: no floor of its own", name);
		}

		// The user's floor: deeper on either chain, kept in the store, and
		// never under the main chain's own.
		let mut w = Wallet::open_in(store("elementsregtest", 1, "0"), A, None).unwrap();
		assert_eq!(w.anchor_depth_floor(None).unwrap(), json!({"anchor_depth_floor": 0, "set": null, "chain_floor": 0, "anchor_depth": 0}));
		assert_eq!(w.anchor_depth_floor(Some(2)).unwrap(), json!({"anchor_depth_floor": 2, "set": 2, "chain_floor": 0, "anchor_depth": 2}));
		w.follow_anchor_depth(&json!({"finality": {"anchor_depth": 0}})).unwrap();
		assert_eq!(w.chain.anchor_depth(), 2);
		assert!(w.anchor_depth_floor(Some(super::super::chain::ANCHOR_FLOOR_MOST + 1)).is_err());
		assert_eq!(w.chain.anchor_floor(), 2, "a refused floor changes nothing");
		assert_eq!(w.anchor_depth_floor(Some(0)).unwrap()["anchor_depth_floor"], 0, "0 goes back to the chain's own");
		assert_eq!(w.store.meta(ANCHOR_FLOOR_META).unwrap(), None);

		let s = store("sequentia", 0, "0");
		s.set_meta(ANCHOR_FLOOR_META, "6").unwrap();
		let mut main = Wallet::open_in(s, A, None).unwrap();
		assert_eq!((main.chain.anchor_floor(), main.chain.anchor_depth()), (6, 6), "the floor kept in the store is read at opening");
		assert_eq!(main.anchor_depth_floor(Some(0)).unwrap(),
			json!({"anchor_depth_floor": 1, "set": null, "chain_floor": 1, "anchor_depth": 1}), "back to the main chain's own block, not to 0");
	}

	/// The pins are written all or none: a join that fails part way leaves a
	/// store that holds no wallet, which a create fills, never one that reads
	/// as a wallet and will not open.
	#[test]
	fn an_interrupted_join_leaves_no_wallet() {
		let s = Store::open_connection(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
		let cfg = Config::spec_delays("https://example.org/arca", "http://127.0.0.1:1/");
		let pins = || Pins { genesis: "00".repeat(32), chain_name: "elementsregtest".into(), operator: key(7).x_only_public_key().0.to_string(),
			keepers: json!({"keys": [], "required": 0}).to_string(), tip_height: 1, tip_hash: "00".repeat(32), anchor_depth: String::new() };
		// The join stops as it writes the operator.
		s.conn_for_tests().execute_batch("CREATE TEMP TRIGGER stop_at_operator BEFORE INSERT ON meta WHEN NEW.key = 'operator' \
			BEGIN SELECT RAISE(ABORT, 'stopped'); END;").unwrap();
		assert!(Wallet::write_pins(&s, &cfg, pins()).is_err());
		for k in ["server", "chain_name", "genesis"] {
			assert_eq!(s.meta(k).unwrap(), None, "{} was written by a join that stopped", k);
		}
		match Wallet::open_in(s, "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", None) {
			Err(Error::Refused(why)) => assert_eq!(why, "this store holds no wallet; create one first"),
			Err(e) => panic!("{}", e),
			Ok(_) => panic!("opened"),
		}
		// A join that runs through writes them all, the genesis among them.
		let s = Store::open_connection(rusqlite::Connection::open_in_memory().unwrap()).unwrap();
		Wallet::write_pins(&s, &cfg, pins()).unwrap();
		assert!(s.meta("genesis").unwrap().is_some() && s.meta("operator").unwrap().is_some());
	}

	/// A 16-leaf tree with one-atom reserves on every node and entry, as the
	/// operator builds for an asset the node does not accept for fees.
	fn one_atom_tree() -> (arca_covenant::LeafRecord, WalletPolicy) {
		let s = key(200).x_only_public_key().0;
		let chain = Chain::new(elements::BlockHash::all_zeros());
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let now = MedianTime::from_consensus(1_800_000_000).unwrap();
		let w = RelativeTime::from_seconds_ceil(36 * 3600).unwrap();
		let e: Vec<MedianTime> = (1..=3u32).map(|k| MedianTime::from_consensus(1_800_000_000 + k * 28 * 86_400).unwrap()).collect();
		let schedule = ClockSchedule::new(AssetId::from_slice(&[9; 32]).unwrap(), s, w, e).unwrap();
		let leaves: Vec<LeafSpec> = (0..16u8).map(|i| LeafSpec { claim: None,
			template: Template::Vtxo1, owner: key(i + 1).x_only_public_key().0, value: 1_000_000,
			owner_nonce: [i; 32], operator_nonce: [i + 100; 32], exit_delay: w, unlock_hash: [i + 50; 32],
			htlc: None,
			order: None,
			landing: None,
			channel: None,
		}).collect();
		let params = TreeParams { asset, chain, schedule, burn: false, delegated_reclaim: false, radix: 4, reserve: ReserveRule::Fixed { node: 1, entry: 1 }, min_leaf: 1000 };
		let tree = Tree::build(params, &leaves).unwrap();
		(tree.record(5), WalletPolicy::new(chain, s, now))
	}

	/// D49 amended: a coin given up in a released participation, whose new
	/// leaf the wallet holds, is not exited after a stop; once that leaf is
	/// gone, it is.
	#[test]
	fn a_coin_given_up_for_new_leaves_the_wallet_holds_is_not_exited() {
		let dir = std::env::temp_dir().join(format!("arca-wallet-unit-{}-given-up", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(MNEMONIC_FILE), "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
			.unwrap();
		let store = Store::open(&dir.join(DB_FILE)).unwrap();
		let operator = key(9).x_only_public_key().0;
		for (k, v) in [("server", "http://127.0.0.1:1"), ("node_url", "http://127.0.0.1:1/"), ("account", "0"), ("exit_delay_units", "254"),
			("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"), ("genesis", &elements::BlockHash::all_zeros().to_string()),
			("chain_name", "elementsregtest"), ("operator", &operator.to_string())]
		{
			store.set_meta(k, v).unwrap();
		}
		let row = |id: &str, kind: &str, state: &str, nonce: [u8; 32]| CoinRow {
			leaf_id: id.into(), owner_nonce: nonce, kind: kind.into(), asset: AssetId::from_slice(&[7; 32]).unwrap().to_string(),
			value: 1_000, record: vec![], salt: [nonce[0]; 32], state: state.into(), note: String::new(), expiry: u32::MAX, bases: vec![],
			spent_by: None,
		};
		let (old, new) = ([1u8; 32], [2u8; 32]);
		store.put_nonce(&old, &key(2).x_only_public_key().0.serialize(), "receive").unwrap();
		store.put_coin(&row("old", "transfer", "forfeited", old)).unwrap();
		store.use_nonce(&old, "old").unwrap();
		store.put_nonce(&new, &key(3).x_only_public_key().0.serialize(), "participation").unwrap();
		store.put_coin(&row("new", "batch", "live", new)).unwrap();
		store.use_nonce(&new, "new").unwrap();
		store.put_participation("p", "{}", "[\"old\"]", &json!([{"nonce": hex(&new)}]).to_string()).unwrap();
		store.set_participation("p", "released", Some(&hex(&[5; 32])), None).unwrap();
		drop(store);
		let mut w = Wallet::open(&dir).unwrap();
		let c = w.store.coin("old").unwrap().unwrap();
		assert!(w.given_up_for_held_leaves(&c).unwrap());
		assert!(w.exit_after(0, "a stop").unwrap().is_empty(), "nothing exited");
		// The new leaf's round out of the chain: not refreshed yet.
		w.store.set_coin_state("new", "pending", "waiting: its round is out of the chain").unwrap();
		assert!(!w.given_up_for_held_leaves(&c).unwrap(), "a coin given up for a leaf on a round out of the chain is not refreshed");
		w.store.set_coin_state("new", "live", "").unwrap();
		assert!(w.given_up_for_held_leaves(&c).unwrap());
		// The new leaf lost: the old coin is the wallet's to take on the chain.
		w.store.set_coin_state("new", "lost", "gone").unwrap();
		assert!(!w.given_up_for_held_leaves(&c).unwrap());
		let tried = w.exit_after(0, "a stop").unwrap();
		assert_eq!(tried.len(), 1, "{:?}", tried);
		assert_eq!(tried[0]["leaf_id"], "old");
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A wallet's directory and store, as the unit tests make one: its
	/// meta set, nothing else in it.
	fn bare_wallet(tag: &str) -> std::path::PathBuf {
		let dir = std::env::temp_dir().join(format!("arca-wallet-unit-{}-{}", std::process::id(), tag));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		std::fs::write(dir.join(MNEMONIC_FILE), "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
			.unwrap();
		let store = Store::open(&dir.join(DB_FILE)).unwrap();
		let operator = key(9).x_only_public_key().0;
		for (k, v) in [("server", "http://127.0.0.1:1"), ("node_url", "http://127.0.0.1:1/"), ("account", "0"), ("exit_delay_units", "254"),
			("min_exit_delay_units", "254"), ("max_exit_delay_units", "338"), ("genesis", &elements::BlockHash::all_zeros().to_string()),
			("chain_name", "elementsregtest"), ("operator", &operator.to_string())]
		{
			store.set_meta(k, v).unwrap();
		}
		dir
	}

	/// A program's brief reads (`coins {held, brief}`, `order_resting
	/// {orders, brief}`, `swaps {swaps}`) read the store alone: they answer
	/// with the node and the operator out of reach, where the full answers,
	/// which read them, cannot.
	#[test]
	fn a_brief_read_reads_the_store_alone() {
		let dir = bare_wallet("brief");
		let store = Store::open(&dir.join(DB_FILE)).unwrap();
		let row = |id: &str, kind: &str, state: &str, nonce: [u8; 32]| CoinRow {
			leaf_id: id.into(), owner_nonce: nonce, kind: kind.into(), asset: AssetId::from_slice(&[7; 32]).unwrap().to_string(),
			value: 1_000, record: vec![], salt: [nonce[0]; 32], state: state.into(), note: String::new(), expiry: 2_000_000_000, bases: vec![],
			spent_by: None,
		};
		for (id, kind, state, n) in [("b", "board", "live", 1u8), ("t", "transfer", "live", 2), ("s", "batch", "spent", 3)] {
			store.put_nonce(&[n; 32], &key(n + 1).x_only_public_key().0.serialize(), "receive").unwrap();
			store.put_coin(&row(id, kind, state, [n; 32])).unwrap();
		}
		store.put_resting(&crate::arca::store::RestingRow { id: "r1".into(), nonce: [9; 32], terms: "{}".into(), amount: 5,
			credit_nonces: vec![], order_leaf: Some("o1".into()), state: "published".into() }).unwrap();
		store.put_swap("w1", "maker", "{\"give\": \"1\", \"want\": \"2\"}").unwrap();
		store.put_swap("w2", "maker", "{\"give\": \"3\", \"want\": \"4\"}").unwrap();
		drop(store);
		let w = Wallet::open(&dir).unwrap();
		let coins = w.coins_listed(true, true).unwrap();
		let ids: Vec<&str> = coins.as_array().unwrap().iter().map(|c| c["leaf_id"].as_str().unwrap()).collect();
		assert_eq!(ids.len(), 2, "the held coins only: {:?}", ids);
		assert!(ids.contains(&"b") && ids.contains(&"t"));
		let b = coins.as_array().unwrap().iter().find(|c| c["leaf_id"] == "b").unwrap();
		assert_eq!((b["kind"].as_str(), b["value"].as_str(), b["state"].as_str(), b["expiry"].as_u64()), (Some("board"), Some("1000"), Some("live"), Some(2_000_000_000)));
		assert!(b.get("exit_fee").is_none());
		// The full answer reads the node for the board's exit fee: out of reach here.
		assert!(w.coins_listed(true, false).is_err(), "the full listing reads the node");
		let r = w.resting_orders(&[], true).unwrap();
		assert_eq!(r["orders"][0]["order"], "o1");
		assert_eq!(r["orders"][0]["rested_by"], "r1");
		assert!(r["orders"][0].get("operator").is_none());
		assert!(w.resting_orders(&[], false).is_err(), "the full answer asks the operator after every order the wallet rested");
		let sw = w.swaps_of(Some(&["w2".to_string(), "nope".to_string()])).unwrap();
		assert_eq!(sw.as_array().unwrap().len(), 1);
		assert_eq!(sw[0]["swap"], "w2");
		assert_eq!(sw[0]["gives"], "3");
		assert_eq!(w.swaps().unwrap().as_array().unwrap().len(), 2);
		w.store.set_exit("return-leaf", "checkpoint", &json!({"via": "trade-leaf", "asset": "asset",
			"value": "1000", "exit_delay_seconds": 512}).to_string(), None).unwrap();
		w.store.put_swap("returning-swap", "maker", &json!({"coin": "return-leaf", "give": "1000", "want": "2000"}).to_string()).unwrap();
		assert!(w.now().is_err(), "the node is unreachable");
		let swaps = w.swaps().unwrap();
		let returning = swaps.as_array().unwrap().iter().find(|s| s["swap"] == "returning-swap").unwrap();
		assert_eq!(returning["state"], "returning");
		let returns = w.returns_of().unwrap();
		assert_eq!(returns[0]["step"], "checkpoint");
		assert!(returns[0].get("claim_from_estimated").is_none());
		assert!(returns[0].get("claim_from").is_none());
		w.store.put_nonce(&[8; 32], &key(9).x_only_public_key().0.serialize(), "receive").unwrap();
		for (id, state, expected) in [("stored-return", "live", "returning"), ("stored-exited", "exited", "returned"),
			("stored-spent", "spent", "open")] {
			let mut coin = row(id, "transfer", state, [8; 32]);
			coin.salt = [if state == "live" { 8 } else if state == "exited" { 9 } else { 10 }; 32];
			w.store.put_coin(&coin).unwrap();
			w.store.set_exit(id, "checkpoint", &json!({"via": "trade-leaf", "claim_from": 123456,
				"exit_delay_seconds": 512}).to_string(), None).unwrap();
			w.store.put_swap(id, "maker", &json!({"coin": id, "give": "1000", "want": "2000"}).to_string()).unwrap();
			let swaps = w.swaps_of(Some(&[id.to_string()])).unwrap();
			assert_eq!(swaps[0]["state"], expected);
			if state == "spent" {
				assert!(swaps[0].get("return").is_none());
			} else {
				assert_eq!(swaps[0]["return"]["claim_from"], 123456);
				assert!(swaps[0]["return"].get("claim_from_estimated").is_none());
			}
		}

		let _ = std::fs::remove_dir_all(&dir);
	}

	/// F1 of R7i: a receive request carries its lapse, and is waiting until
	/// then and lapsed from then, with both dates; one handed out before
	/// requests carried their lapse waits until it is paid or forgotten
	/// (forgetting one is run in `arca_adversity`).
	#[test]
	fn a_receive_request_lapses_at_the_date_it_carries_and_an_old_one_waits() {
		let dir = bare_wallet("request-lapse");
		let (new, old) = ([5u8; 32], [6u8; 32]);
		{
			let store = Store::open(&dir.join(DB_FILE)).unwrap();
			store.put_nonce(&new, &key(5).x_only_public_key().0.serialize(), "receive").unwrap();
			store.put_nonce(&old, &key(6).x_only_public_key().0.serialize(), "receive").unwrap();
			store.set_meta(RECEIVE_ASKED, &json!({hex(&new): 1_000, hex(&old): 1_000}).to_string()).unwrap();
			store.set_meta(RECEIVE_UNTIL, &json!({hex(&new): 1_000 + REQUEST_HOLDS}).to_string()).unwrap();
		}
		let w = Wallet::open(&dir).unwrap();
		let of = |at: u32| -> BTreeMap<String, Value> {
			w.receive_requests(at).unwrap().into_iter().map(|r| (r["owner"].as_str().unwrap().to_string(), r)).collect()
		};
		let (kn, ko) = (hex(&key(5).x_only_public_key().0.serialize()), hex(&key(6).x_only_public_key().0.serialize()));
		let before = of(1_000 + REQUEST_HOLDS - 1);
		assert_eq!((before[&kn]["state"].as_str(), before[&kn]["lapses_at"].as_u64()), (Some("waiting"), Some(1_000 + REQUEST_HOLDS as u64)));
		let after = of(1_000 + REQUEST_HOLDS);
		println!("a request at its lapse: {}; one with none, a year on: {}", after[&kn], of(1_000 + 365 * 86_400)[&ko]);
		assert_eq!((after[&kn]["state"].as_str(), after[&kn]["asked_at"].as_u64(), after[&kn]["lapsed_at"].as_u64()),
			(Some("lapsed"), Some(1_000), Some(1_000 + REQUEST_HOLDS as u64)));
		let year = of(1_000 + 365 * 86_400);
		assert_eq!(year[&ko]["state"], "waiting", "an old request waits until it is paid or forgotten");
		assert!(year[&ko]["lapses_at"].is_null());
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// R7f F9: a second record of a coin the wallet holds, whose checks all
	/// passed (so validly signed), with other checkpoint values: kept as
	/// evidence that the operator co-signed two checkpoint values for one
	/// coin, and reported; the same record again is held, as before.
	#[test]
	fn a_second_record_of_a_held_coin_is_kept_as_evidence() {
		let dir = bare_wallet("second-record");
		{
			let store = Store::open(&dir.join(DB_FILE)).unwrap();
			let nonce = [4u8; 32];
			store.put_nonce(&nonce, &key(4).x_only_public_key().0.serialize(), "receive").unwrap();
			store.put_coin(&CoinRow {
				leaf_id: "c".into(), owner_nonce: nonce, kind: "transfer".into(), asset: AssetId::from_slice(&[7; 32]).unwrap().to_string(),
				value: 1_000, record: vec![1, 2, 3], salt: [4; 32], state: "live".into(), note: String::new(), expiry: u32::MAX,
				bases: vec![], spent_by: None,
			}).unwrap();
			store.use_nonce(&nonce, "c").unwrap();
		}
		let w = Wallet::open(&dir).unwrap();
		assert!(w.held_again("not held", &[1, 2, 3]).unwrap().is_none());
		let same = w.held_again("c", &[1, 2, 3]).unwrap().unwrap();
		assert_eq!(same, json!({"leaf_id": "c", "already_held": "live"}));
		let other = w.held_again("c", &[1, 2, 4]).unwrap().unwrap();
		println!("a second record of a held coin: {}", other["evidence"]);
		assert_eq!(other["already_held"], "live");
		assert!(other["evidence"].as_str().unwrap().contains("the operator co-signed two checkpoint values for one coin")
			&& other["evidence"].as_str().unwrap().ends_with("010204"), "{}", other);
		let refusals = w.refusals().unwrap();
		assert!(refusals.as_array().unwrap().iter().any(|r| r["what"] == "evidence: coin c"), "{}", refusals);
		assert_eq!(w.store.coin("c").unwrap().unwrap().record, vec![1, 2, 3], "the coin held stays as it was");
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// R7f F9: a rollback note an older version of the wallet kept without
	/// the signer's proof is not acted on, and a witness that finds the
	/// record agreeing drops it; a note kept on the signer's proof stands.
	#[test]
	fn a_rollback_note_without_the_signers_proof_is_not_acted_on() {
		let dir = bare_wallet("old-note");
		let w = Wallet::open(&dir).unwrap();
		w.store.set_meta(ROLLED_BACK, &json!({"at": 2, "why": "an older wallet's note"}).to_string()).unwrap();
		assert_eq!(w.rolled_back().unwrap(), None, "not acted on");
		w.drop_unproven_rollback().unwrap();
		assert_eq!(w.store.meta(ROLLED_BACK).unwrap(), None, "dropped once the record agrees");
		assert!(w.refusals().unwrap().as_array().unwrap().iter().any(|r| r["reason"].as_str().unwrap_or("").contains("was checked against the \
			signer, whose witness proves no rollback: dropped")));
		w.found_rollback(3, "the signer's proof").unwrap();
		assert_eq!(w.rolled_back().unwrap(), Some((3, "the signer's proof".to_string())));
		w.drop_unproven_rollback().unwrap();
		assert_eq!(w.rolled_back().unwrap(), Some((3, "the signer's proof".to_string())), "a proven note stands");
		let _ = std::fs::remove_dir_all(&dir);
	}

	#[test]
	fn reserves_pay_each_spend_at_the_floor_where_the_asset_pays_fees() {
		let (record, policy) = one_atom_tree();
		let accepted = WalletPolicy { min_reserve: reserve_floor(Some(100)), ..policy };
		assert!(matches!(accepted.check(&record), Err(RecordError::NodeReserve { level: 0, reserve: 1, .. })),
			"{:?}", accepted.check(&record));
		// The operator's own rule where the node does not take the asset.
		let not_accepted = WalletPolicy { min_reserve: reserve_floor(None), ..policy };
		assert!(not_accepted.check(&record).is_ok());
	}

	/// The coins whose refresh was refused, as reading every refused, void
	/// and expired participation again and looking up each coin it names
	/// answers them: what `refused_refreshes` answered before it kept them.
	fn refused_read_again(store: &Store) -> BTreeMap<String, String> {
		let mut out = BTreeMap::new();
		for (pid, _, given, _, state, _, _) in store.participations_in(&["refused", "void", "expired"]).unwrap() {
			for l in serde_json::from_str::<Vec<String>>(&given).unwrap() {
				if store.coin(&l).unwrap().is_some_and(|c| c.state == "live") {
					out.insert(l, format!("{} {}", &pid[..16.min(pid.len())], state));
				}
			}
		}
		out
	}

	/// `refused_refreshes` keeps what it read of the refused, void and
	/// expired participations while the store's count of writes to them
	/// stands, and answers what reading them all again answers whatever
	/// changes: coins going live or spent and back (a spent coin given back
	/// by a round lost), participations entering those states, leaving one
	/// (a void one released) or changing their coins, and writes the count
	/// does not follow (a released participation's own), which change
	/// nothing it reads.
	#[test]
	fn refused_refreshes_kept_answer_as_read_again() {
		let dir = bare_wallet("refused-kept");
		let store = Store::open(&dir.join(DB_FILE)).unwrap();
		let row = |id: &str, state: &str, n: u8| CoinRow {
			leaf_id: id.into(), owner_nonce: [n; 32], kind: "batch".into(), asset: AssetId::from_slice(&[7; 32]).unwrap().to_string(),
			value: 1_000, record: vec![], salt: [n; 32], state: state.into(), note: String::new(), expiry: 2_000_000_000, bases: vec![],
			spent_by: None,
		};
		for (k, id) in ["a", "b", "c", "d"].iter().enumerate() {
			let n = k as u8 + 1;
			store.put_nonce(&[n; 32], &key(n + 1).x_only_public_key().0.serialize(), "receive").unwrap();
			store.put_coin(&row(id, "live", n)).unwrap();
		}
		drop(store);
		let w = Wallet::open(&dir).unwrap();
		let check = |w: &Wallet, why: &str| {
			let kept = w.refused_refreshes().unwrap();
			assert_eq!(kept, refused_read_again(&w.store), "{}", why);
			kept
		};
		assert!(check(&w, "none refused").is_empty());
		let n0 = w.store.refused_writes().unwrap();
		w.store.put_participation("p1", "{}", "[\"a\", \"b\"]", "[]").unwrap();
		assert_eq!(w.store.refused_writes().unwrap(), n0, "a participation submitted is not counted");
		w.store.set_participation("p1", "refused", None, None).unwrap();
		assert!(w.store.refused_writes().unwrap() > n0, "one refused is counted");
		assert_eq!(check(&w, "p1 refused").len(), 2);
		// Kept: read again only when the count moves.
		let n1 = w.store.refused_writes().unwrap();
		w.store.set_coin_state("a", "spent", "").unwrap();
		assert_eq!(w.store.refused_writes().unwrap(), n1, "a coin's state is not counted");
		assert_eq!(check(&w, "a spent").len(), 1);
		w.store.set_coin_state("a", "given", "given up to a round run again").unwrap();
		w.store.set_coin_state("a", "live", "").unwrap();
		assert_eq!(check(&w, "a back").len(), 2, "a spent coin back is named again");
		// A later participation of the same coin, void: the last one named.
		w.store.put_participation("p2", "{}", "[\"b\", \"c\"]", "[]").unwrap();
		w.store.set_participation("p2", "void", None, None).unwrap();
		let k = check(&w, "p2 void");
		assert!(k["b"].ends_with("void") && k["c"].ends_with("void") && k["a"].ends_with("refused"), "{:?}", k);
		// A released participation's writes are not counted, and change nothing read.
		let n2 = w.store.refused_writes().unwrap();
		w.store.put_participation("p3", "{}", "[\"d\"]", "[]").unwrap();
		w.store.set_participation("p3", "pending", None, None).unwrap();
		w.store.set_participation("p3", "released", None, Some("r")).unwrap();
		assert_eq!(w.store.refused_writes().unwrap(), n2);
		check(&w, "p3 released");
		// A void participation released after all leaves the set.
		w.store.set_participation("p2", "released", None, Some("r")).unwrap();
		assert!(w.store.refused_writes().unwrap() > n2);
		let k = check(&w, "p2 released");
		assert!(k["b"].ends_with("refused") && !k.contains_key("c"), "{:?}", k);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A slice whose first item comes past its deadline (its step's reads
	/// before the items took the budget) gives its items the budget again,
	/// then stops at the first item past it, as any slice does.
	#[test]
	fn a_slice_past_its_budget_before_its_first_item_gives_the_items_the_budget_again() {
		let dir = bare_wallet("budget-again");
		let w = Wallet::open(&dir).unwrap();
		let budget = std::time::Duration::from_millis(200);
		*w.slice.borrow_mut() = Some(crate::arca::slice::Slice { deadline: Some(web_time::Instant::now() - budget), budget, again: false,
			done: Default::default(), ran: 0, cut: false, memo: Default::default() });
		assert!(matches!(w.slice_item("one"), crate::arca::slice::Item::Go));
		assert!(matches!(w.slice_item("two"), crate::arca::slice::Item::Go), "the items have the budget again");
		assert!(w.slice.borrow().as_ref().unwrap().again);
		std::thread::sleep(budget + std::time::Duration::from_millis(20));
		assert!(matches!(w.slice_item("three"), crate::arca::slice::Item::Stop), "and stop past it");
		// A slice with its budget left runs as before: no budget again.
		*w.slice.borrow_mut() = Some(crate::arca::slice::Slice { deadline: Some(web_time::Instant::now() + budget), budget, again: false,
			done: Default::default(), ran: 0, cut: false, memo: Default::default() });
		assert!(matches!(w.slice_item("one"), crate::arca::slice::Item::Go));
		assert!(!w.slice.borrow().as_ref().unwrap().again);
		*w.slice.borrow_mut() = None;
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A sliced pass keeps its place while its slices keep coming, however
	/// long ago it started, and loses it [`crate::arca::slice::RESUME_FOR`]
	/// after its last slice.
	#[test]
	fn a_pass_keeps_its_place_while_its_slices_keep_coming() {
		use crate::arca::slice::{Resume, RESUME_FOR};
		let dir = bare_wallet("resume-progress");
		let w = Wallet::open(&dir).unwrap();
		let args = json!([false, false, false]);
		let start = 1_000_000u32;
		let mut r = Resume::new(args.clone(), start);
		// Slices every five minutes for an hour: never dropped.
		for k in 1..=12u32 {
			let now = start + k * 300;
			let kept = w.sync_resume(now, &args).unwrap();
			assert!(kept.is_some() || k == 1, "slice {} found its pass", k);
			r.progressed = now;
			w.keep_resume(&r).unwrap();
		}
		let last = start + 12 * 300;
		assert!(w.sync_resume(last + RESUME_FOR, &args).unwrap().is_some(), "within the lifetime of its last slice");
		assert!(w.sync_resume(last + RESUME_FOR + 1, &args).unwrap().is_none(), "dropped past it");
		// A resume point kept before `progressed` was written counts from its start.
		let mut old = Resume::new(args.clone(), start);
		old.progressed = start;
		w.keep_resume(&old).unwrap();
		let mut m: serde_json::Map<String, Value> = serde_json::from_str(&w.store.meta(crate::arca::slice::SYNC_RESUME).unwrap().unwrap()).unwrap();
		for v in m.values_mut() {
			v.as_object_mut().unwrap().remove("progressed");
		}
		w.store.set_meta(crate::arca::slice::SYNC_RESUME, &Value::Object(m).to_string()).unwrap();
		assert!(w.sync_resume(start + RESUME_FOR, &args).unwrap().is_some());
		assert!(w.sync_resume(start + RESUME_FOR + 1, &args).unwrap().is_none());
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `sync_size` reads a store opened read-only, writes nothing to it, and
	/// counts the refused participations and the coins they name.
	#[test]
	fn sync_size_reads_a_store_and_writes_nothing() {
		let dir = bare_wallet("sync-size");
		let store = Store::open(&dir.join(DB_FILE)).unwrap();
		for (k, id) in ["a", "b"].iter().enumerate() {
			let n = k as u8 + 1;
			store.put_nonce(&[n; 32], &key(n + 1).x_only_public_key().0.serialize(), "receive").unwrap();
			store.put_coin(&CoinRow { leaf_id: id.to_string(), owner_nonce: [n; 32], kind: "batch".into(),
				asset: AssetId::from_slice(&[7; 32]).unwrap().to_string(), value: 1_000, record: vec![], salt: [n; 32], state: "live".into(),
				note: String::new(), expiry: 2_000_000_000, bases: vec![], spent_by: None }).unwrap();
		}
		store.put_participation("p1", "{}", "[\"a\", \"b\", \"gone\"]", "[]").unwrap();
		store.set_participation("p1", "refused", None, None).unwrap();
		drop(store);
		let path = dir.join(DB_FILE);
		let before = std::fs::read(&path).unwrap();
		let v = crate::arca::size::sync_size(&Store::open_read_only(&path).unwrap()).unwrap();
		assert_eq!(std::fs::read(&path).unwrap(), before, "the store's file is unchanged");
		let r = &v["steps"]["refresh"];
		assert_eq!(r["items"], 2);
		assert_eq!(r["refused_participations"]["refused"], 1);
		assert_eq!(r["refused_participations"]["coins_named"], 3);
		assert_eq!(r["refused_participations"]["live_coins_named"], 2);
		assert_eq!(r["before_items_ms"]["coin_lookups_by_an_older_library"], 3);
		assert_eq!(v["store"]["live_coins"], 2);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// On an explicit-finality chain, a healthy growing chain skips settled
	/// live coins and cached final rounds (even when the tip itself is not yet
	/// final and while an acknowledged finality conflict stands), while
	/// `claim-1` coins with a lapse still run lapse handling, and a drop in
	/// the reference final block's `anchordepth`, an unresolved conflict, or a
	/// legacy/explicit finality-mode transition invalidates both
	/// `tip_rechecked` and the incremental `recheck` fast path.
	#[test]
	fn explicit_finality_recheck_skips_settled_coins_and_final_rounds_while_steady() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::sync::atomic::{AtomicBool, Ordering};
		use std::sync::{Arc, Mutex};
		use elements::hashes::{sha256, Hash as _};
		use elements::BlockHash;
		use arca_covenant::{ClockSchedule, ExplicitOutput, Lapse, LeafSpec, ReserveRule, Tree, TreeParams};

		struct NodeState {
			tip_height: u64,
			tip_hash: BlockHash,
			blocks: BTreeMap<u64, BlockHash>,
			blocks_hex: BTreeMap<String, String>,
			headers_hex: BTreeMap<String, String>,
			headers_verbose: BTreeMap<String, Value>,
			tx_blocks: BTreeMap<String, String>,
			tx_hex: BTreeMap<String, String>,
			unspent: BTreeSet<(String, u32)>,
			rawtx_calls: u64,
			drop_depth_on_rawtx: Option<(String, i64)>,
		}

		let make_hdr = |height: u32, anchor_h: u32, prev: BlockHash| -> elements::BlockHeader {
			elements::BlockHeader {
				version: 0x20000000,
				prev_blockhash: prev,
				merkle_root: elements::TxMerkleNode::all_zeros(),
				time: 0,
				height,
				bitcoin_anchor: Some((anchor_h, BlockHash::from_byte_array([anchor_h as u8; 32]))),
				pos_witness: None,
				ext: elements::BlockExtData::Proof {
					challenge: elements::Script::new(),
					solution: elements::Script::new(),
				},
			}
		};

		let _ = make_hdr(100, 50, BlockHash::all_zeros());

		let explicit_v = |h: u64, prev: Option<BlockHash>, posfinal: bool, anchordepth: i64| {
			let mut v = json!({
				"height": h, "confirmations": 1, "posfinal": posfinal, "anchordepth": anchordepth,
				"anchorstatus": "standing", "unresolvedconflict": false, "finalityconflict": false,
				"chain_operational": true, "mediantime": 1_700_000_000u64 + h * 60
			});
			if let Some(p) = prev {
				v["previousblockhash"] = json!(p.to_string());
			}
			v
		};
		let legacy_v = |h: u64, prev: Option<BlockHash>| {
			let mut v = json!({
				"height": h, "confirmations": 1, "poscertified": true,
				"mediantime": 1_700_000_000u64 + h * 60
			});
			if let Some(p) = prev {
				v["previousblockhash"] = json!(p.to_string());
			}
			v
		};

		let dir = bare_wallet("explicit-recheck");
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let addr = listener.local_addr().unwrap();
		let url = format!("http://{}/", addr);
		{
			let store = Store::open(&dir.join(DB_FILE)).unwrap();
			store.set_meta("node_url", &url).unwrap();
		}
		let mut w = Wallet::open(&dir).unwrap();

		let op = key(9).x_only_public_key().0;
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let delay = RelativeTime::from_seconds_ceil(36 * 3600).unwrap();
		let expiry = 1_700_000_000u32 + 30 * 86_400;
		let build_leaf_coin = |nonce_byte: u8, claim: Option<Lapse>| -> (CoinRow, Transaction) {
			let owner_nonce = [nonce_byte; 32];
			let owner = w.keys.leaf(&owner_nonce).unwrap().x_only_public_key().0;
			let preimage = [nonce_byte.wrapping_add(1); 32];
			let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
			let template = if claim.is_some() { Template::Claim1 } else { Template::Vtxo1 };
			let spec = LeafSpec {
				template, owner, value: 100_000, owner_nonce, operator_nonce: [nonce_byte.wrapping_add(2); 32],
				exit_delay: delay, unlock_hash, htlc: None, order: None, landing: None, channel: None, claim,
			};
			let issuance_in = elements::TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([nonce_byte; 32]), 0),
				asset_issuance: elements::AssetIssuance {
					asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
					asset_entropy: [nonce_byte.wrapping_add(33); 32],
					amount: elements::confidential::Value::Explicit(1),
					inflation_keys: elements::confidential::Value::Null,
					..Default::default()
				},
				..Default::default()
			};
			let token = issuance_in.issuance_ids().0;
			let schedule = ClockSchedule::new(token, op, delay, vec![MedianTime::from_consensus(expiry).unwrap()]).unwrap();
			let tree = Tree::build(TreeParams {
				asset, chain: w.genesis, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
				radix: 4, reserve: ReserveRule::Fixed { node: 1_000, entry: 1_000 }, min_leaf: 1_000,
			}, &[spec]).unwrap();
			let tx = Transaction {
				version: 2, lock_time: elements::LockTime::ZERO, input: vec![issuance_in],
				output: vec![tree.batch_output().txout(), ExplicitOutput::new(token, 1, schedule.clock0_script_pubkey()).txout()],
			};
			let record = tree.record(0);
			let branch = record.branch().unwrap();
			let time = MedianTime::from_consensus(1_700_000_000 - 3_600).unwrap();
			let auths = branch.nodes.iter()
				.map(|n| (sign(&w.keys.leaf(&owner_nonce).unwrap(), &n.unroll_authorisation(time).digest), time))
				.collect();
			let row = CoinRow {
				leaf_id: branch.leaf_id().to_string(), owner_nonce, kind: "batch".into(), asset: asset.to_string(),
				value: 100_000, record: CoinRecord::Leaf { record, preimage, auths }.to_bytes().unwrap(),
				salt: branch.leaf.salt, state: "live".into(), note: String::new(), expiry,
				bases: vec![tx.txid().to_string()], spent_by: None,
			};
			(row, tx)
		};

		let (normal_coin, normal_tx) = build_leaf_coin(0x11, None);
		let normal_txid = normal_tx.txid().to_string();
		let claim_deadline = MedianTime::from_consensus(1_700_000_000 + 102 * 60).unwrap();
		let (claim_coin, claim_tx) = build_leaf_coin(0x22, Some(Lapse {
			deadline: claim_deadline, allowance: 1_000,
			return_script: Script::new_v0_wpkh(&elements::WPubkeyHash::all_zeros()), vest: None,
		}));
		let claim_txid = claim_tx.txid().to_string();

		let part_round_tx = Transaction {
			version: 2, lock_time: elements::LockTime::ZERO, input: vec![], output: vec![],
		};
		let part_round_txid = part_round_tx.txid().to_string();

		w.store.put_tx(&normal_txid, &elements::encode::serialize(&normal_tx), "base").unwrap();
		w.store.put_nonce(&normal_coin.owner_nonce, &w.keys.leaf(&normal_coin.owner_nonce).unwrap().x_only_public_key().0.serialize(), "receive").unwrap();
		w.store.put_coin(&normal_coin).unwrap();
		w.store.put_tx(&part_round_txid, &elements::encode::serialize(&part_round_tx), "round").unwrap();
		w.store.put_participation("p-final", "{}", "[]", "[]").unwrap();
		w.store.set_participation("p-final", "released", None, Some(&part_round_txid)).unwrap();

		let mut b100 = elements::Block {
			header: make_hdr(100, 50, BlockHash::all_zeros()),
			txdata: vec![normal_tx.clone(), claim_tx.clone(), part_round_tx.clone()],
		};
		super::super::chain::commit_block_witnesses(&mut b100);
		let h100 = b100.header.clone();
		let hash100 = h100.block_hash();
		let h101 = make_hdr(101, 51, hash100);
		let hash101 = h101.block_hash();
		let h102 = make_hdr(102, 52, hash101);
		let hash102 = h102.block_hash();
		let h103 = make_hdr(103, 53, hash102);
		let hash103 = h103.block_hash();
		let h104 = make_hdr(104, 54, hash103);
		let hash104 = h104.block_hash();
		let h105 = make_hdr(105, 55, hash104);
		let hash105 = h105.block_hash();
		let h106 = make_hdr(106, 56, hash105);
		let hash106 = h106.block_hash();

		let mut blocks = BTreeMap::new();
		blocks.insert(100, hash100);
		let mut blocks_hex = BTreeMap::new();
		blocks_hex.insert(hash100.to_string(), hex(&elements::encode::serialize(&b100)));
		let mut headers_hex = BTreeMap::new();
		for hdr in [&h100, &h101, &h102, &h103, &h104, &h105, &h106] {
			headers_hex.insert(hdr.block_hash().to_string(), hex(&elements::encode::serialize(hdr)));
		}
		let mut headers_verbose = BTreeMap::new();
		headers_verbose.insert(hash100.to_string(), explicit_v(100, None, true, 3));
		let mut tx_blocks = BTreeMap::new();
		tx_blocks.insert(normal_txid.clone(), hash100.to_string());
		tx_blocks.insert(claim_txid.clone(), hash100.to_string());
		tx_blocks.insert(part_round_txid.clone(), hash100.to_string());
		let mut tx_hex = BTreeMap::new();
		tx_hex.insert(normal_txid.clone(), hex(&elements::encode::serialize(&normal_tx)));
		tx_hex.insert(claim_txid.clone(), hex(&elements::encode::serialize(&claim_tx)));
		tx_hex.insert(part_round_txid.clone(), hex(&elements::encode::serialize(&part_round_tx)));
		let mut unspent = BTreeSet::new();
		unspent.insert((normal_txid.clone(), 0));
		unspent.insert((claim_txid.clone(), 0));

		let state = Arc::new(Mutex::new(NodeState {
			tip_height: 100, tip_hash: hash100, blocks, blocks_hex, headers_hex, headers_verbose,
			tx_blocks, tx_hex, unspent, rawtx_calls: 0, drop_depth_on_rawtx: None,
		}));
		let stop = Arc::new(AtomicBool::new(false));
		let st_srv = state.clone();
		let stop_srv = stop.clone();
		let server = std::thread::spawn(move || {
			for stream in listener.incoming() {
				if stop_srv.load(Ordering::Relaxed) {
					break;
				}
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut length = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" { break; }
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						length = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; length];
				if reader.read_exact(&mut body).is_err() { continue; }
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let answer = |call: &Value| -> Value {
					let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
					let mut s = st_srv.lock().unwrap();
					let result = match method {
						"getblockchaininfo" => json!({
							"chain": "test", "blocks": s.tip_height, "headers": s.tip_height,
							"bestblockhash": s.tip_hash.to_string(), "mediantime": 1_700_000_000u64 + s.tip_height * 60,
							"initialblockdownload": false
						}),
						"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
						"getrawmempool" => json!([]),
						"getblockhash" => {
							let h = call["params"][0].as_u64().unwrap_or(0);
							match s.blocks.get(&h) {
								Some(bh) => json!(bh.to_string()),
								None => return json!({"id": id, "result": null, "error": {"code": -8, "message": "out of range"}}),
							}
						},
						"getblock" => {
							let hash = call["params"][0].as_str().unwrap_or("");
							match s.blocks_hex.get(hash) {
								Some(h) => json!(h),
								None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}}),
							}
						},
						"getblockheader" => {
							let hash = call["params"][0].as_str().unwrap_or("").to_string();
							let verbose = call["params"][1] == json!(true);
							if verbose {
								match s.headers_verbose.get(&hash) {
									Some(v) => {
										let mut out = v.clone();
										if out.get("hash").is_none() {
											out["hash"] = json!(hash);
										}
										out
									},
									None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}}),
								}
							} else {
								match s.headers_hex.get(&hash) {
									Some(h) => json!(h),
									None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}}),
								}
							}
						},
						"getrawtransaction" => {
							s.rawtx_calls += 1;
							if let Some((ref_h, new_depth)) = s.drop_depth_on_rawtx.take() {
								if let Some(v) = s.headers_verbose.get_mut(&ref_h) {
									v["anchordepth"] = json!(new_depth);
								}
								crate::arca::chain::gap();
							}
							let txid = call["params"][0].as_str().unwrap_or("");
							let verbose = call["params"].as_array().is_some_and(|p| p.len() > 1 && p[1] == json!(true));
							if verbose {
								match s.tx_blocks.get(txid) {
									Some(bh) => json!({"txid": txid, "blockhash": bh, "confirmations": 1}),
									None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}}),
								}
							} else {
								match s.tx_hex.get(txid) {
									Some(h) => json!(h),
									None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}}),
								}
							}
						},
						"gettxout" => {
							let txid = call["params"][0].as_str().unwrap_or("").to_string();
							let vout = call["params"][1].as_u64().unwrap_or(u64::MAX) as u32;
							if s.unspent.contains(&(txid, vout)) {
								json!({"bestblock": s.tip_hash.to_string(), "confirmations": 1, "value": 0.001})
							} else {
								Value::Null
							}
						},
						_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
					};
					json!({"id": id, "result": result, "error": null})
				};
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(|c| answer(c)).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});

		// 1. First complete recheck on explicit chain: reads coin and round in full,
		// records TIP_FINALITY_MODE and TIP_FINAL_REF atomically with FINAL_ROUNDS.
		w.chain.new_command();
		let r1 = w.recheck().unwrap();
		assert_eq!(r1["read_again"], json!("all"));
		assert_eq!(r1["rounds_final_skipped"], 0);
		assert!(state.lock().unwrap().rawtx_calls >= 2);
		assert_eq!(w.store.coin(&normal_coin.leaf_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.meta(TIP_FINALITY_MODE).unwrap().as_deref(), Some("explicit"));
		assert_eq!(w.store.meta(TIP_FINAL_REF).unwrap().as_deref(), Some(format!("{}:3", hash100).as_str()));
		assert!(w.tip_rechecked().unwrap().is_some());

		// 2. Chain grows to unfinalized block 101 (while tip - 1 = block 100 is final,
		// and with an acknowledged finality conflict standing): skips settled live coin
		// and final round with zero getrawtransaction calls.
		{
			let mut s = state.lock().unwrap();
			s.tip_height = 101;
			s.tip_hash = hash101;
			s.blocks.insert(101, hash101);
			let mut v101 = explicit_v(101, Some(hash100), false, 0);
			v101["finalityconflict"] = json!(true);
			s.headers_verbose.insert(hash101.to_string(), v101);
			let mut v100 = explicit_v(100, None, true, 4);
			v100["finalityconflict"] = json!(true);
			s.headers_verbose.insert(hash100.to_string(), v100);
			s.rawtx_calls = 0;
		}
		w.chain.new_command();
		let r2 = w.recheck().unwrap();
		assert_eq!(r2["read_again"], 0);
		assert_eq!(r2["rounds_final_skipped"], 1);
		assert_eq!(state.lock().unwrap().rawtx_calls, 0, "settled coin and final round skipped without getrawtransaction");
		assert_eq!(w.store.meta(TIP_FINAL_REF).unwrap().as_deref(), Some(format!("{}:4", hash100).as_str()));
		assert!(w.tip_rechecked().unwrap().is_some());

		// 3. A live claim-1 coin with a lapse is never skipped on a growing chain:
		// at block 102 (median time == claim_deadline), it transitions to "lapsed"
		// while the normal settled coin and final round stay skipped.
		w.store.put_tx(&claim_txid, &elements::encode::serialize(&claim_tx), "base").unwrap();
		w.store.put_nonce(&claim_coin.owner_nonce, &w.keys.leaf(&claim_coin.owner_nonce).unwrap().x_only_public_key().0.serialize(), "receive").unwrap();
		w.store.put_coin(&claim_coin).unwrap();
		{
			let mut s = state.lock().unwrap();
			s.tip_height = 102;
			s.tip_hash = hash102;
			s.blocks.insert(102, hash102);
			s.headers_verbose.insert(hash101.to_string(), explicit_v(101, Some(hash100), true, 4));
			s.headers_verbose.insert(hash102.to_string(), explicit_v(102, Some(hash101), false, 0));
			s.rawtx_calls = 0;
		}
		w.chain.new_command();
		let r3 = w.recheck().unwrap();
		assert_eq!(r3["read_again"], 1, "only the claim-1 coin with a lapse is read again");
		assert_eq!(r3["rounds_final_skipped"], 1);
		assert_eq!(w.store.coin(&claim_coin.leaf_id).unwrap().unwrap().state, "lapsed");
		assert_eq!(w.store.coin(&normal_coin.leaf_id).unwrap().unwrap().state, "live");
		assert_eq!(w.store.meta(TIP_FINAL_REF).unwrap().as_deref(), Some(format!("{}:4", hash101).as_str()));
		assert!(w.tip_rechecked().unwrap().is_some());

		// 4. anchordepth drop on the reference final block (block 101: 4 -> 2) at the
		// SAME fixed tip invalidates tip_rechecked and forces a full recheck.
		{
			let mut s = state.lock().unwrap();
			s.headers_verbose.get_mut(&hash101.to_string()).unwrap()["anchordepth"] = json!(2);
		}
		w.chain.new_command();
		assert!(w.tip_rechecked().unwrap().is_none(), "anchordepth drop invalidates fixed-tip fast path");
		let r4 = w.recheck().unwrap();
		assert_eq!(r4["read_again"], json!("all"));
		assert_eq!(r4["rounds_final_skipped"], 0);
		assert_eq!(w.store.meta(TIP_FINAL_REF).unwrap().as_deref(), Some(format!("{}:2", hash101).as_str()));
		assert!(w.tip_rechecked().unwrap().is_some(), "after full recheck at depth 2, fast path resumes");

		// 5. Unresolved conflict arises at the SAME fixed tip: invalidates tip_rechecked
		// and forces a full recheck; clearing it requires one full recheck before resuming.
		{
			let mut s = state.lock().unwrap();
			s.headers_verbose.get_mut(&hash102.to_string()).unwrap()["unresolvedconflict"] = json!(true);
			s.headers_verbose.get_mut(&hash102.to_string()).unwrap()["finalityconflict"] = json!(true);
		}
		w.chain.new_command();
		assert!(w.tip_rechecked().unwrap().is_none(), "unresolved conflict invalidates fixed-tip fast path");
		let r5 = w.recheck().unwrap();
		assert_eq!(r5["read_again"], json!("all"));
		assert_eq!(r5["rounds_final_skipped"], 0);
		assert_eq!(w.store.meta(TIP_FINALITY_MODE).unwrap().as_deref(), Some(""));
		{
			let mut s = state.lock().unwrap();
			s.headers_verbose.insert(hash102.to_string(), explicit_v(102, Some(hash101), true, 2));
		}
		w.chain.new_command();
		let r5b = w.recheck().unwrap();
		assert_eq!(r5b["read_again"], json!("all"), "first pass after unsteady state runs in full");
		assert_eq!(w.store.meta(TIP_FINALITY_MODE).unwrap().as_deref(), Some("explicit"));
		assert!(w.tip_rechecked().unwrap().is_some());

		// 6. Explicit -> Legacy transition invalidates tip_rechecked and forces a full
		// recheck, then a growing legacy chain takes the incremental fast path.
		{
			let mut s = state.lock().unwrap();
			s.headers_verbose.insert(hash102.to_string(), legacy_v(102, Some(hash101)));
		}
		w.chain.new_command();
		assert!(w.tip_rechecked().unwrap().is_none(), "explicit -> legacy mode change invalidates tip_rechecked");
		{
			let mut s = state.lock().unwrap();
			s.headers_verbose.insert(hash102.to_string(), explicit_v(102, Some(hash101), true, 2));
			s.tip_height = 103;
			s.tip_hash = hash103;
			s.blocks.insert(103, hash103);
			s.headers_verbose.insert(hash103.to_string(), legacy_v(103, Some(hash102)));
		}
		w.chain.new_command();
		let r6 = w.recheck().unwrap();
		assert_eq!(r6["read_again"], json!("all"), "explicit -> legacy transition runs in full");
		assert_eq!(r6["rounds_final_skipped"], 0);
		assert_eq!(w.store.meta(TIP_FINALITY_MODE).unwrap().as_deref(), Some("legacy"));
		assert_eq!(w.store.meta(TIP_FINAL_REF).unwrap().as_deref(), Some(""));
		assert!(w.tip_rechecked().unwrap().is_some());
		{
			let mut s = state.lock().unwrap();
			s.tip_height = 104;
			s.tip_hash = hash104;
			s.blocks.insert(104, hash104);
			s.headers_verbose.insert(hash104.to_string(), legacy_v(104, Some(hash103)));
			s.rawtx_calls = 0;
		}
		w.chain.new_command();
		let r6b = w.recheck().unwrap();
		assert_eq!(r6b["read_again"], 0);
		assert_eq!(r6b["rounds_final_skipped"], 1);
		assert_eq!(state.lock().unwrap().rawtx_calls, 0);

		// 7. Legacy -> Explicit transition invalidates tip_rechecked and forces a full
		// recheck, then a growing explicit chain takes the incremental fast path again.
		{
			let mut s = state.lock().unwrap();
			s.headers_verbose.insert(hash104.to_string(), explicit_v(104, Some(hash103), true, 3));
		}
		w.chain.drop_view();
		w.chain.new_command();
		assert!(w.tip_rechecked().unwrap().is_none(), "legacy -> explicit mode change invalidates tip_rechecked");
		{
			let mut s = state.lock().unwrap();
			s.headers_verbose.insert(hash104.to_string(), legacy_v(104, Some(hash103)));
			s.tip_height = 105;
			s.tip_hash = hash105;
			s.blocks.insert(105, hash105);
			s.headers_verbose.insert(hash105.to_string(), explicit_v(105, Some(hash104), true, 3));
		}
		w.chain.new_command();
		let r7 = w.recheck().unwrap();
		assert_eq!(r7["read_again"], json!("all"), "legacy -> explicit transition runs in full");
		assert_eq!(r7["rounds_final_skipped"], 0);
		assert_eq!(w.store.meta(TIP_FINALITY_MODE).unwrap().as_deref(), Some("explicit"));
		assert_eq!(w.store.meta(TIP_FINAL_REF).unwrap().as_deref(), Some(format!("{}:3", hash105).as_str()));
		{
			let mut s = state.lock().unwrap();
			s.tip_height = 106;
			s.tip_hash = hash106;
			s.blocks.insert(106, hash106);
			s.headers_verbose.insert(hash106.to_string(), explicit_v(106, Some(hash105), false, 0));
			s.rawtx_calls = 0;
		}
		w.chain.new_command();
		let r7b = w.recheck().unwrap();
		assert_eq!(r7b["read_again"], 0);
		assert_eq!(r7b["rounds_final_skipped"], 1);
		assert_eq!(state.lock().unwrap().rawtx_calls, 0);

		// 8. Empty TIP_FINAL_REF on an explicit chain forces a full recheck and
		// invalidates tip_rechecked; orphaned reference block (confirmations: -1)
		// also invalidates tip_rechecked and forces a full recheck.
		w.store.set_meta(TIP_FINAL_REF, "").unwrap();
		w.chain.new_command();
		assert!(w.tip_rechecked().unwrap().is_none(), "empty TIP_FINAL_REF invalidates fixed-tip fast path");
		let r8a = w.recheck().unwrap();
		assert_eq!(r8a["read_again"], json!("all"));
		assert_eq!(r8a["rounds_final_skipped"], 0);
		assert_eq!(w.store.meta(TIP_FINAL_REF).unwrap().as_deref(), Some(format!("{}:3", hash105).as_str()));
		{
			let mut s = state.lock().unwrap();
			s.headers_verbose.get_mut(&hash105.to_string()).unwrap()["confirmations"] = json!(-1);
		}
		w.chain.new_command();
		assert!(w.tip_rechecked().unwrap().is_none(), "orphaned reference block invalidates fixed-tip fast path");
		let r8b = w.recheck().unwrap();
		assert_eq!(r8b["read_again"], json!("all"));
		assert_eq!(r8b["rounds_final_skipped"], 0);
		// Restore hash105 confirmations so step 9 starts from a healthy explicit baseline.
		{
			let mut s = state.lock().unwrap();
			s.headers_verbose.get_mut(&hash105.to_string()).unwrap()["confirmations"] = json!(2);
		}

		// 9. Mid-pass anchordepth drop: start-of-pass reference depth (3) is saved
		// even when anchordepth drops to 1 during getrawtransaction, so the next
		// pass detects the drop (tip_rechecked() is None and read_again == "all").
		w.store.set_meta(TIP_FINAL_REF, "").unwrap();
		{
			let mut s = state.lock().unwrap();
			s.headers_verbose.get_mut(&hash105.to_string()).unwrap()["anchordepth"] = json!(3);
			s.drop_depth_on_rawtx = Some((hash105.to_string(), 1));
		}
		w.chain.drop_view();
		w.chain.new_command();
		let r9a = w.recheck().unwrap();
		assert_eq!(r9a["read_again"], json!("all"));
		assert!(state.lock().unwrap().drop_depth_on_rawtx.is_none(), "mid-pass drop fired during getrawtransaction");
		assert_eq!(w.store.meta(TIP_FINAL_REF).unwrap().as_deref(), Some(format!("{}:3", hash105).as_str()),
			"start-of-pass depth baseline must be persisted despite mid-pass drop");
		w.chain.new_command();
		assert!(w.tip_rechecked().unwrap().is_none(), "mid-pass anchordepth drop invalidates next tip_rechecked");
		let r9b = w.recheck().unwrap();
		assert_eq!(r9b["read_again"], json!("all"));
		assert_eq!(r9b["rounds_final_skipped"], 0);
		assert_eq!(w.store.meta(TIP_FINAL_REF).unwrap().as_deref(), Some(format!("{}:1", hash105).as_str()));

		stop.store(true, Ordering::Relaxed);
		let _ = std::net::TcpStream::connect(addr);
		let _ = server.join();
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `compact` via `Wallet::compact` / `command::run("compact", ...)` preserves
	/// a spent expired parent `Board` coin referenced inside an active `Transfer`
	/// coin's `CoinRecord::parents()` lineage, preserves nonces and `used_salt`,
	/// and `swaps_listed(..., true)` returns only open swaps without scanning
	/// terminal history.
	#[test]
	fn wallet_compact_preserves_transfer_parent_lineage_and_open_swaps_filter() {
		use arca_covenant::spend::Pair;
		use arca_covenant::transfer::{NewLeaf, Transfer, TransferInput};
		use arca_covenant::{BoardRecord, ExplicitOutput, Template};

		let dir = bare_wallet("wallet-compact-lineage");
		let mut w = Wallet::open(&dir).unwrap();
		let op = key(9).x_only_public_key().0;
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let delay = RelativeTime::from_seconds_ceil(36 * 3600).unwrap();

		let now_wall = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).unwrap().as_secs() as i64;
		let old_wall = now_wall - 7 * 86_400;
		let old_exp = 1_700_000_000u32;
		let now_chain = old_exp + 7 * 86_400;

		// Build a real BoardRecord (parent) and a Transfer CoinRecord spending it (child).
		let parent_nonce = [0x11u8; 32];
		let parent_owner = w.keys.leaf(&parent_nonce).unwrap().x_only_public_key().0;
		let board_rec = BoardRecord {
			template: Template::Board1,
			owner: parent_owner,
			owner_nonce: parent_nonce,
			operator_nonce: [0x22u8; 32],
			exit_delay: delay,
			asset,
			value: 50_000,
			chain: w.genesis,
			operator: op,
			landing: None,
		};
		let parent_leaf_id = board_rec.leaf_id().to_string();
		let parent_salt = board_rec.salt();
		let parent_tx = format!("{:064x}", 12345u32);
		w.store.put_tx(&parent_tx, &[0xde, 0xad], "base").unwrap();
		w.store.put_nonce(&parent_nonce, &parent_owner.serialize(), "board").unwrap();
		w.store.use_nonce(&parent_nonce, &parent_leaf_id).unwrap();
		w.store.put_coin(&CoinRow {
			leaf_id: parent_leaf_id.clone(),
			owner_nonce: parent_nonce,
			kind: "board".into(),
			asset: asset.to_string(),
			value: 50_000,
			record: CoinRecord::Board(board_rec).to_bytes().unwrap(),
			salt: parent_salt,
			state: "spent".into(),
			note: String::new(),
			expiry: old_exp,
			bases: vec![parent_tx.clone()],
			spent_by: Some("child".into()),
		}).unwrap();
		w.store.conn_for_tests().execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1",
			rusqlite::params![parent_leaf_id, old_wall]).unwrap();

		let child_nonce = [0x33u8; 32];
		let child_owner = w.keys.leaf(&child_nonce).unwrap().x_only_public_key().0;
		let child_leaf = NewLeaf { lock_landing: None,
			owner: child_owner,
			owner_nonce: child_nonce,
			creator_nonce: [0x44u8; 32],
			exit_delay: delay,
			htlc: None,
			landing: None,
			v2: false,
			lock: None,
		};
		let child_salt = child_leaf.salt();
		let dummy_sig = elements::secp256k1_zkp::schnorr::Signature::from_slice(&[1u8; 64]).unwrap();
		let child_record = CoinRecord::Transfer(Box::new(Transfer {
			inputs: vec![TransferInput {
				coin: CoinRecord::Board(board_rec),
				checkpoint_value: 50_000,
				checkpoint: Pair { owner: dummy_sig, operator: dummy_sig },
				reassignment: Pair { owner: dummy_sig, operator: dummy_sig },
				exit: true,
				lock: None,
			}],
			outputs: vec![ExplicitOutput::new(asset, 50_000, elements::Script::new())],
			index: 0,
			leaf: child_leaf,
		}));
		let child_id = format!("{:064x}", 99999u32);
		w.store.put_nonce(&child_nonce, &child_owner.serialize(), "transfer").unwrap();
		w.store.use_nonce(&child_nonce, &child_id).unwrap();
		w.store.put_coin(&CoinRow {
			leaf_id: child_id.clone(),
			owner_nonce: child_nonce,
			kind: "transfer".into(),
			asset: asset.to_string(),
			value: 50_000,
			record: child_record.to_bytes().unwrap(),
			salt: child_salt,
			state: "live".into(),
			note: String::new(),
			expiry: old_exp, // even past expiry, active live child protects spent parent!
			bases: vec![parent_tx.clone()],
			spent_by: None,
		}).unwrap();

		// Also seed an unrelated expired spent coin + 200 done/cancelled swaps + 1 open swap.
		let unref_nonce = [0x55u8; 32];
		let unref_owner = w.keys.leaf(&unref_nonce).unwrap().x_only_public_key().0;
		let unref_salt = [0x66u8; 32];
		let unref_id = format!("{:064x}", 77777u32);
		let unref_tx = format!("{:064x}", 77778u32);
		w.store.put_tx(&unref_tx, &[1, 2], "base").unwrap();
		w.store.put_nonce(&unref_nonce, &unref_owner.serialize(), "board").unwrap();
		w.store.use_nonce(&unref_nonce, &unref_id).unwrap();
		w.store.put_coin(&CoinRow {
			leaf_id: unref_id.clone(),
			owner_nonce: unref_nonce,
			kind: "board".into(),
			asset: asset.to_string(),
			value: 1000,
			record: vec![0; 64],
			salt: unref_salt,
			state: "spent".into(),
			note: String::new(),
			expiry: old_exp,
			bases: vec![unref_tx.clone()],
			spent_by: Some("gone".into()),
		}).unwrap();
		w.store.conn_for_tests().execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1",
			rusqlite::params![unref_id, old_wall]).unwrap();

		for i in 0..200 {
			let sid = format!("s-term-{:04}", i);
			w.store.put_swap(&sid, "maker", r#"{"give":{"asset":"aa","value":"1"},"want":{"asset":"bb","value":"1"}}"#).unwrap();
			w.store.set_swap(&sid, if i % 2 == 0 { "done" } else { "cancelled" }, None).unwrap();
			w.store.conn_for_tests().execute("UPDATE swap SET created_at = ?2 WHERE id = ?1",
				rusqlite::params![sid, old_wall]).unwrap();
		}
		w.store.put_swap("s-open", "maker", r#"{"give":{"asset":"aa","value":"1"},"want":{"asset":"bb","value":"1"}}"#).unwrap();

		// `swaps_listed(None, true)` returns ONLY the 1 open swap; `swaps()` returns all 201.
		assert_eq!(w.swaps_listed(None, true).unwrap().as_array().unwrap().len(), 1);
		assert_eq!(w.swaps().unwrap().as_array().unwrap().len(), 201);

		// Compact with known chain median time.
		let rep = w.store.compact(&crate::arca::store::CompactOptions {
			retain_seconds: crate::arca::store::DEFAULT_COMPACT_RETAIN_SECONDS,
			now_wall,
			now_chain: Some(now_chain),
			vacuum: true,
			chain_seen_keep_blocks: 2048,
		}).unwrap();

		assert_eq!(rep.deleted.coin, 1, "only unrelated expired spent coin pruned");
		assert_eq!(rep.deleted.tx, 1, "only unrelated tx pruned");
		assert_eq!(rep.deleted.swap, 200);
		assert!(w.store.coin(&child_id).unwrap().is_some());
		assert!(w.store.coin(&parent_leaf_id).unwrap().is_some(),
			"spent expired parent coin in active Transfer lineage MUST be preserved");
		assert!(w.store.tx(&parent_tx).unwrap().is_some(), "parent base tx MUST be preserved");
		assert!(w.store.coin(&unref_id).unwrap().is_none());
		assert_eq!(w.store.salt_used(&unref_salt).unwrap().as_deref(), Some(unref_id.as_str()));
		assert_eq!(w.store.nonces().unwrap().len(), 3, "all nonces preserved");
		assert_eq!(w.swaps().unwrap().as_array().unwrap().len(), 1);

		// Verify `command::run(..., "compact", ...)` dispatches cleanly without needing witness/recheck.
		let cmd_out = crate::arca::command::run(&mut w, "compact", &json!({"retain_seconds": 0, "vacuum": false})).unwrap();
		assert_eq!(cmd_out["result"]["vacuumed"], json!(false));
		assert_eq!(cmd_out["result"]["preserved"]["nonces"], json!(3));

		drop(w);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `Wallet::compact` clears `base_index` and `roots_cache` alongside
	/// `unlock_cache`, `expiry_cache`, and `resolved`.
	#[test]
	fn wallet_compact_clears_base_index_and_roots_cache() {
		let dir = bare_wallet("wallet-compact-caches");
		let mut w = Wallet::open(&dir).unwrap();
		w.unlock_cache.borrow_mut().insert("p1".into(), Some("r1".into()));
		w.expiry_cache.borrow_mut().insert(("p1".into(), "r1".into()), 123);
		w.roots_cache.borrow_mut().insert("l1".into(), (vec!["b1".into()], vec![]));
		w.base_index.borrow_mut().txs.insert(Txid::all_zeros().to_string(), Transaction {
			version: 2, lock_time: elements::LockTime::ZERO, input: vec![], output: vec![],
		});

		let _ = w.compact(None, false).unwrap();
		assert!(w.unlock_cache.borrow().is_empty());
		assert!(w.expiry_cache.borrow().is_empty());
		assert!(w.resolved.borrow().is_empty());
		assert!(w.roots_cache.borrow().is_empty(), "roots_cache must be cleared on compact");
		assert!(w.base_index.borrow().txs.is_empty() && w.base_index.borrow().by_output.is_empty(),
			"base_index must be cleared on compact");

		drop(w);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `recheck_scope` counts the exact distinct union of indexed and legacy
	/// final unexpired released rounds (`rounds_final_skipped`), and preserves
	/// `"from": "spent"` when `round_lost` + `watch_lineages` act on the same
	/// coin in one pass.
	#[test]
	fn recheck_scope_skipped_final_union_and_round_lost_lineage_from_spent() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
		use elements::BlockHash;

		let _serial = super::super::chain::gap_serial();
		let dir = bare_wallet("recheck-union-from-spent");

		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let addr = listener.local_addr().unwrap();
		let url = format!("http://{}/", addr);

		{
			let store = Store::open(&dir.join(DB_FILE)).unwrap();
			store.set_meta("node_url", &url).unwrap();
		}
		let mut w = Wallet::open(&dir).unwrap();

		let op_kp = key(9);
		let asset = AssetId::from_slice(&[7; 32]).unwrap();

		// 1. Seed two distinct final unexpired released rounds:
		//    - `r1` has an indexed participation (`news_expiry` cached > now) AND an uncacheable legacy participation (`news = None`).
		//    - `r2` has ONLY an uncacheable legacy participation (`news = None`).
		//    The exact distinct union `{r1, r2}` has size 2 (neither `1.max(2)` accidentally nor `1 + 2 = 3`).
		let r1 = "11".repeat(32);
		let r2 = "22".repeat(32);
		w.store.put_participation("p-idx-r1", "{}", "[]", "[]").unwrap();
		w.store.set_participation("p-idx-r1", "released", None, Some(&r1)).unwrap();
		w.store.set_participation_news_expiry("p-idx-r1", 1_900_000_000).unwrap();
		w.store.put_participation("p-leg-r1", "{}", "[]", "[]").unwrap();
		w.store.set_participation("p-leg-r1", "released", None, Some(&r1)).unwrap();
		w.store.put_participation("p-leg-r2", "{}", "[]", "[]").unwrap();
		w.store.set_participation("p-leg-r2", "released", None, Some(&r2)).unwrap();
		w.store.add_final_rounds(&BTreeSet::from([r1.clone(), r2.clone()])).unwrap();

		// 2. Build a real Transfer coin `C` resting on a `Board` tx, starting in `"spent"`,
		//    given to a `"released"` participation `p-lost` in round `round_gone` whose input
		//    is spent by a final tx (`conflict_tx`), AND whose board output is ALSO spent on
		//    chain so `watch_lineages()` triggers on `C` right after `round_lost` moves it
		//    from `"spent"` -> `"given"`.
		let (transfer_rec, transfer_valid, board_tx, c_nonce) =
			super::super::pay::tests::make_coin_at_depth(&w.keys, &op_kp, w.genesis.genesis_hash(), asset, 49_000, 1, 0x31);
		let board_txid = board_tx.txid().to_string();
		let board_outpoint = OutPoint::new(board_tx.txid(), 0);
		let c_owner = w.keys.leaf(&c_nonce).unwrap().x_only_public_key().0;
		let transfer_leaf_id = transfer_valid.id.to_string();

		// Competing transaction spending `board_outpoint` in block 101 (so `watch_lineages` sees board spent).
		let board_spender_tx = Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: board_outpoint, ..Default::default() }],
			output: vec![TxOut::default()],
		};
		let board_spender_txid = board_spender_tx.txid().to_string();

		// Funding tx in block 100 whose output `shared_in` is spent by `conflict_tx` in block 101,
		// making `round_gone` permanently gone (`chain.gone(&round_gone) == true`).
		let shared_funding_tx = Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([0x82; 32]), 0),
				..Default::default()
			}],
			output: vec![TxOut { value: elements::confidential::Value::Explicit(5), ..Default::default() }],
		};
		let shared_funding_txid = shared_funding_tx.txid().to_string();
		let shared_in = OutPoint::new(shared_funding_tx.txid(), 0);
		let round_gone = Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: shared_in, ..Default::default() }],
			output: vec![TxOut::default()],
		};
		let round_gone_id = round_gone.txid().to_string();
		let conflict_tx = Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: shared_in, ..Default::default() }],
			output: vec![TxOut { value: elements::confidential::Value::Explicit(1), ..Default::default() }],
		};
		let conflict_txid = conflict_tx.txid().to_string();

		let make_block = |height: u32, prev: BlockHash, time: u32, txs: Vec<Transaction>| -> elements::Block {
			let mut blk = elements::Block {
				header: elements::BlockHeader {
					version: 4,
					prev_blockhash: prev,
					merkle_root: elements::TxMerkleNode::all_zeros(),
					time,
					height,
					bitcoin_anchor: Some((height, BlockHash::from_byte_array([height as u8; 32]))),
					pos_witness: None,
					ext: elements::BlockExtData::Proof {
						challenge: elements::Script::new(),
						solution: elements::Script::new(),
					},
				},
				txdata: txs,
			};
			super::super::chain::commit_block_witnesses(&mut blk);
			blk
		};
		let b100 = make_block(100, BlockHash::all_zeros(), 1_700_000_000, vec![board_tx.clone(), shared_funding_tx.clone()]);
		let hash100 = b100.block_hash();
		let b101 = make_block(101, hash100, 1_700_000_060, vec![conflict_tx.clone(), board_spender_tx.clone()]);
		let hash101 = b101.block_hash();

		// Mark previous complete recheck steady at height 100 on legacy finality mode
		// (`tip_anchors` is populated from `w.chain.anchor_word()` once the server starts).
		w.store.set_meta("tip_height", "100").unwrap();
		w.store.set_meta("tip_hash", &hash100.to_string()).unwrap();
		w.store.set_meta(TIP_FINALITY_MODE, "legacy").unwrap();

		w.store.put_tx(&board_txid, &elements::encode::serialize(&board_tx), "base").unwrap();
		w.store.put_tx(&round_gone_id, &elements::encode::serialize(&round_gone), "round").unwrap();
		w.store.put_nonce(&c_nonce, &c_owner.serialize(), "transfer").unwrap();
		w.store.use_nonce(&c_nonce, &transfer_leaf_id).unwrap();
		w.store.put_coin(&CoinRow {
			leaf_id: transfer_leaf_id.clone(), owner_nonce: c_nonce, kind: "transfer".into(), asset: asset.to_string(),
			value: 49_000, record: transfer_rec.to_bytes().unwrap(), salt: transfer_valid.leaf.salt,
			state: "spent".into(), note: String::new(), expiry: 1_900_000_000,
			bases: vec![board_txid.clone()], spent_by: Some("participation p-lost".into()),
		}).unwrap();
		w.store.put_participation("p-lost", "{}", &json!([transfer_leaf_id]).to_string(), "[]").unwrap();
		w.store.set_participation("p-lost", "released", None, Some(&round_gone_id)).unwrap();
		w.store.set_participation_news_expiry("p-lost", 1_900_000_000).unwrap();

		let stop = Arc::new(AtomicBool::new(false));
		let stop_srv = stop.clone();
		let srv_data = Arc::new(Mutex::new((
			hash100, hash101,
			hex(&elements::encode::serialize(&b100.header)),
			hex(&elements::encode::serialize(&b101.header)),
			hex(&elements::encode::serialize(&b100)),
			hex(&elements::encode::serialize(&b101)),
			BTreeMap::from([
				(board_txid.clone(), (hash100.to_string(), hex(&elements::encode::serialize(&board_tx)))),
				(shared_funding_txid.clone(), (hash100.to_string(), hex(&elements::encode::serialize(&shared_funding_tx)))),
				(conflict_txid.clone(), (hash101.to_string(), hex(&elements::encode::serialize(&conflict_tx)))),
				(board_spender_txid.clone(), (hash101.to_string(), hex(&elements::encode::serialize(&board_spender_tx)))),
			]),
		)));
		let server = std::thread::spawn(move || {
			for stream in listener.incoming() {
				if stop_srv.load(Ordering::Relaxed) { break; }
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut length = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" { break; }
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						length = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; length];
				if reader.read_exact(&mut body).is_err() { continue; }
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let d = srv_data.lock().unwrap();
				let answer = |call: &Value| -> Value {
					let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
					let result = match method {
						"getblockchaininfo" => json!({
							"chain": "test", "blocks": 101, "headers": 101,
							"bestblockhash": d.1.to_string(), "mediantime": 1_700_000_060u64,
							"initialblockdownload": false
						}),
						"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok", "anchordepth": 6}),
						"getrawmempool" => json!([]),
						"getmempoolentry" => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not in mempool"}}),
						"getblockhash" => {
							match call["params"][0].as_u64() {
								Some(100) => json!(d.0.to_string()),
								Some(101) => json!(d.1.to_string()),
								_ => return json!({"id": id, "result": null, "error": {"code": -8, "message": "out of range"}}),
							}
						},
						"getblockheader" => {
							let hash = call["params"][0].as_str().unwrap_or("");
							let verbose = call["params"][1] == json!(true);
							if verbose {
								if hash == d.0.to_string() {
									json!({"hash": d.0.to_string(), "height": 100, "confirmations": 2, "poscertified": true, "mediantime": 1_700_000_000u64})
								} else if hash == d.1.to_string() {
									json!({"hash": d.1.to_string(), "height": 101, "confirmations": 1, "poscertified": true, "mediantime": 1_700_000_060u64})
								} else {
									return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
								}
							} else if hash == d.0.to_string() {
								json!(d.2)
							} else if hash == d.1.to_string() {
								json!(d.3)
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							}
						},
						"getblock" => {
							let hash = call["params"][0].as_str().unwrap_or("");
							if hash == d.0.to_string() {
								json!(d.4)
							} else if hash == d.1.to_string() {
								json!(d.5)
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							}
						},
						"getrawtransaction" => {
							let txid = call["params"][0].as_str().unwrap_or("");
							let verbose = call["params"].as_array().is_some_and(|p| p.len() > 1 && p[1] == json!(true));
							let Some((bh, raw)) = d.6.get(txid) else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							};
							if verbose {
								json!({"txid": txid, "blockhash": bh, "confirmations": 2})
							} else {
								json!(raw)
							}
						},
						"gettxout" => Value::Null,
						"scantxoutset" => json!({"success": true, "unspents": []}),
						"getmempoolinfo" => json!({"loaded": true, "size": 0, "bytes": 0, "mempoolminfee": 0.00001, "minrelaytxfee": 0.00001}),
						"getfeeexchangerates" => json!({}),
						"dumpassetlabels" => json!({}),
						"getsupervisedassets" => json!([]),
						"sendrawtransaction" => json!("00".repeat(32)),
						_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": format!("Method not found: {}", method)}}),
					};
					json!({"id": id, "result": result, "error": null})
				};
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(|c| answer(c)).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});

		w.chain.new_command();
		let anchor_word = w.chain.anchor_word().unwrap();
		w.store.set_meta("tip_anchors", &anchor_word).unwrap();
		let res = w.recheck().unwrap();
		assert_eq!(res["rounds_final_skipped"], json!(2),
			"skipped_final must count distinct union of indexed + legacy final rounds: {:?}", res);
		let coin_ch = res["changes"].as_array().unwrap().iter()
			.find(|c| c["leaf_id"] == json!(transfer_leaf_id))
			.expect("watch_lineages must report change for transfer coin after round_lost");
		assert_eq!(coin_ch["from"], json!("spent"),
			"changes[].from must report start-of-pass 'spent', not intermediate 'given': {:?}", coin_ch);

		stop.store(true, Ordering::Relaxed);
		let _ = std::net::TcpStream::connect(addr);
		let _ = server.join();
		drop(w);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `Wallet::compact` verifies round finality live against the node whenever
	/// a reorg/finality change occurred (refusing to trust stale `final_round`
	/// rows) OR when an expired round is absent from `final_round` (allowing
	/// offline-expired confirmed-final rounds and their spent `Board` coins to
	/// compact cleanly).
	#[test]
	fn wallet_compact_verifies_live_finality_on_reorg_and_offline_expired_rounds() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;
		use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}};
		use elements::BlockHash;

		let _serial = super::super::chain::gap_serial();
		let dir = bare_wallet("wallet-compact-live-finality");

		let make_hdr = |height: u32, prev: BlockHash, time: u32, tag: u8| elements::BlockHeader {
			version: 4,
			prev_blockhash: prev,
			merkle_root: elements::TxMerkleNode::from_byte_array([tag; 32]),
			time,
			height,
			bitcoin_anchor: Some((height, BlockHash::from_byte_array([tag; 32]))),
			pos_witness: None,
			ext: elements::BlockExtData::Proof {
				challenge: elements::Script::new(),
				solution: elements::Script::new(),
			},
		};
		let now_wall = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).unwrap().as_secs() as i64;
		let old_wall = now_wall - 7 * 86_400;
		let now_chain = 1_800_500_000u32;
		let old_exp = now_chain - 7 * 86_400;

		let h100_old = make_hdr(100, BlockHash::all_zeros(), now_chain - 60, 0x01);
		let hash100_old = h100_old.block_hash();
		let h100_new = make_hdr(100, BlockHash::all_zeros(), now_chain, 0x02);

		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let addr = listener.local_addr().unwrap();
		let url = format!("http://{}/", addr);
		{
			let store = Store::open(&dir.join(DB_FILE)).unwrap();
			store.set_meta("node_url", &url).unwrap();
		}
		let mut w = Wallet::open(&dir).unwrap();

		// Store remembers pre-reorg tip `hash100_old`, while the node has reorged to `hash100_new`.
		// `tip_anchors` is set from `w.chain.anchor_word()` once the server starts so ONLY the
		// block-hash mismatch at height 100 triggers `!grown`.
		w.store.set_meta("tip_height", "100").unwrap();
		w.store.set_meta("tip_hash", &hash100_old.to_string()).unwrap();
		w.store.set_meta(TIP_FINALITY_MODE, "legacy").unwrap();

		let seed_board = |w: &Wallet, idx: u8, pid: &str| -> String {
			let n = [idx; 32];
			let lid = format!("{:064x}", idx as u32);
			w.store.put_nonce(&n, &[idx + 100; 32], "board").unwrap();
			w.store.use_nonce(&n, &lid).unwrap();
			w.store.put_coin(&CoinRow {
				leaf_id: lid.clone(), owner_nonce: n, kind: "board".into(), asset: "aa".repeat(32), value: 50_000,
				record: vec![1; 64], salt: [idx + 50; 32], state: "spent".into(), note: String::new(), expiry: old_exp,
				bases: vec![], spent_by: Some(format!("participation {}", pid)),
			}).unwrap();
			w.store.conn_for_tests().execute("UPDATE coin SET created_at = ?2 WHERE leaf_id = ?1",
				rusqlite::params![lid, old_wall]).unwrap();
			lid
		};

		// 1. Reorged round: present in STALE `final_round`, NOT in the new chain!
		let r_reorged = "aa".repeat(32);
		let b_reorged = seed_board(&w, 1, "p-reorged");
		w.store.put_participation("p-reorged", "{}", &json!([b_reorged]).to_string(), "[]").unwrap();
		w.store.set_participation("p-reorged", "released", Some(&"e1".repeat(32)), Some(&r_reorged)).unwrap();
		w.store.set_participation_news_expiry("p-reorged", old_exp).unwrap();
		w.store.conn_for_tests().execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-reorged'",
			rusqlite::params![old_wall]).unwrap();
		w.store.add_final_rounds(&BTreeSet::from([r_reorged.clone()])).unwrap();

		// 2. Offline-expired confirmed-final round: ABSENT from `final_round`, confirmed final on the live node!
		let r_offline_tx = Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([0xbb; 32]), 0),
				..Default::default()
			}],
			output: vec![],
		};
		let r_offline_final = r_offline_tx.txid().to_string();
		let mut b100_new = elements::Block { header: h100_new, txdata: vec![r_offline_tx] };
		super::super::chain::commit_block_witnesses(&mut b100_new);
		let hash100_new = b100_new.block_hash();
		let b_offline_final = seed_board(&w, 2, "p-offline-final");
		w.store.put_participation("p-offline-final", "{}", &json!([b_offline_final]).to_string(), "[]").unwrap();
		w.store.set_participation("p-offline-final", "released", Some(&"e2".repeat(32)), Some(&r_offline_final)).unwrap();
		w.store.set_participation_news_expiry("p-offline-final", old_exp).unwrap();
		w.store.conn_for_tests().execute("UPDATE participation SET created_at = ?1 WHERE id = 'p-offline-final'",
			rusqlite::params![old_wall]).unwrap();

		let stop = Arc::new(AtomicBool::new(false));
		let stop_srv = stop.clone();
		let srv_data = Arc::new(Mutex::new((
			hash100_new,
			hex(&elements::encode::serialize(&b100_new.header)),
			r_offline_final.clone(),
			now_chain,
			hex(&elements::encode::serialize(&b100_new)),
		)));
		let server = std::thread::spawn(move || {
			for stream in listener.incoming() {
				if stop_srv.load(Ordering::Relaxed) { break; }
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut length = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" { break; }
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						length = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; length];
				if reader.read_exact(&mut body).is_err() { continue; }
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let d = srv_data.lock().unwrap();
				let answer = |call: &Value| -> Value {
					let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
					let result = match method {
						"getblockchaininfo" => json!({
							"chain": "test", "blocks": 100, "headers": 100,
							"bestblockhash": d.0.to_string(), "mediantime": d.3 as u64,
							"initialblockdownload": false
						}),
						"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok", "anchordepth": 6}),
						"getrawmempool" => json!([]),
						"getmempoolentry" => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not in mempool"}}),
						"getblockhash" => match call["params"][0].as_u64() {
							Some(100) => json!(d.0.to_string()),
							_ => return json!({"id": id, "result": null, "error": {"code": -8, "message": "out of range"}}),
						},
						"getblock" => {
							let hash = call["params"][0].as_str().unwrap_or("");
							if hash == d.0.to_string() {
								json!(d.4)
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							}
						},
						"getblockheader" => {
							let hash = call["params"][0].as_str().unwrap_or("");
							let verbose = call["params"][1] == json!(true);
							if hash == d.0.to_string() {
								if verbose {
									json!({"hash": d.0.to_string(), "height": 100, "confirmations": 1, "poscertified": true, "mediantime": d.3 as u64})
								} else {
									json!(d.1)
								}
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							}
						},
						"getrawtransaction" => {
							let txid = call["params"][0].as_str().unwrap_or("");
							let verbose = call["params"].as_array().is_some_and(|p| p.len() > 1 && p[1] == json!(true));
							if txid == d.2 {
								if verbose {
									json!({"txid": txid, "blockhash": d.0.to_string(), "confirmations": 1})
								} else {
									json!("00")
								}
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							}
						},
						_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": format!("Method not found: {}", method)}}),
					};
					json!({"id": id, "result": result, "error": null})
				};
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(|c| answer(c)).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});

		let anchor_word = w.chain.anchor_word().unwrap();
		w.store.set_meta("tip_anchors", &anchor_word).unwrap();
		let rep = w.compact(Some(crate::arca::store::DEFAULT_COMPACT_RETAIN_SECONDS), false).unwrap();
		assert_eq!(rep["deleted"]["participation"], json!(1), "only offline-expired confirmed-final participation should prune: {}", rep);
		assert_eq!(rep["deleted"]["coin"], json!(1), "only offline-expired confirmed-final board coin should prune: {}", rep);
		assert!(w.store.participation("p-reorged").unwrap().is_some(),
			"stale final_round MUST NOT allow pruning reorged participation");
		assert!(w.store.coin(&b_reorged).unwrap().is_some(),
			"stale final_round MUST NOT allow pruning reorged board coin");
		assert!(w.store.participation("p-offline-final").unwrap().is_none(),
			"live finality check should allow pruning offline-expired confirmed-final participation");
		assert!(w.store.coin(&b_offline_final).unwrap().is_none(),
			"live finality check should allow pruning offline-expired confirmed-final board coin");

		stop.store(true, Ordering::Relaxed);
		let _ = std::net::TcpStream::connect(addr);
		let _ = server.join();
		drop(w);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `base_txs` indexes discovered base transactions in `base_index` (even
	/// before any coin row is written), overwrites stale `by_output` entries
	/// when a reorg replaces a base transaction, and `known_base` loads
	/// `role = 'base'` transactions newest-first across restarts while caching
	/// misses against the store watermark.
	#[test]
	fn base_index_caches_discovered_bases_and_overwrites_on_reorg() {
		let _serial = super::super::chain::gap_serial();
		use std::io::{BufRead, BufReader, Read, Write};
		use std::sync::{Arc, Mutex};
		use std::sync::atomic::{AtomicUsize, Ordering};
		use elements::hashes::Hash as _;

		let dir = std::env::temp_dir().join(format!("arca-base-index-test-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
		std::fs::write(dir.join(MNEMONIC_FILE), mnemonic).unwrap();

		let secp = elements::secp256k1_zkp::Secp256k1::new();
		let op_kp = elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[0x11; 32]).unwrap();
		let op = op_kp.x_only_public_key().0;
		let owner_kp = elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[0x22; 32]).unwrap();
		let owner = owner_kp.x_only_public_key().0;
		let genesis = elements::BlockHash::from_byte_array([0x33; 32]);
		let asset = elements::AssetId::from_slice(&[0x44; 32]).unwrap();
		let board = arca_covenant::BoardRecord {
			template: arca_covenant::Template::Board1,
			owner,
			owner_nonce: [0x55; 32],
			operator_nonce: [0x66; 32],
			exit_delay: arca_covenant::RelativeTime::from_units(10).unwrap(),
			asset,
			value: 50_000,
			chain: arca_covenant::Chain::new(genesis),
			operator: op,
			landing: None,
		};
		let board_out = board.output().txout();
		let record = arca_covenant::CoinRecord::Board(board);

		let make_tx = |lock: u32| -> elements::Transaction {
			elements::Transaction {
				version: 2,
				lock_time: elements::LockTime::from_consensus(lock),
				input: vec![elements::TxIn {
					previous_output: elements::OutPoint::null(),
					is_pegin: false,
					script_sig: elements::Script::from(vec![0x04, 100, 0, lock as u8, 0]),
					sequence: elements::Sequence::MAX,
					asset_issuance: Default::default(),
					witness: Default::default(),
				}],
				output: vec![board_out.clone()],
			}
		};
		let tx1 = make_tx(1);
		let tx2 = make_tx(2);
		let (tx1_id, tx2_id) = (tx1.txid().to_string(), tx2.txid().to_string());
		let (tx1_hex, tx2_hex) = (hex(&elements::encode::serialize(&tx1)), hex(&elements::encode::serialize(&tx2)));

		let make_block = |tx: &elements::Transaction| -> (elements::Block, elements::BlockHash) {
			let txid = tx.txid();
			let blk = elements::Block {
				header: elements::BlockHeader {
					version: 0x20000000,
					prev_blockhash: elements::BlockHash::all_zeros(),
					merkle_root: elements::TxMerkleNode::from_byte_array(txid.to_byte_array()),
					time: 1_800_000_000,
					height: 100,
					ext: Default::default(),
					bitcoin_anchor: Some((0, elements::BlockHash::all_zeros())),
					pos_witness: None,
				},
				txdata: vec![tx.clone()],
			};
			let hash = blk.block_hash();
			(blk, hash)
		};
		let (blk1, bh1) = make_block(&tx1);
		let (blk2, bh2) = make_block(&tx2);
		let (blk1_hex, hdr1_hex) = (hex(&elements::encode::serialize(&blk1)), hex(&elements::encode::serialize(&blk1.header)));
		let (blk2_hex, hdr2_hex) = (hex(&elements::encode::serialize(&blk2)), hex(&elements::encode::serialize(&blk2.header)));

		// Active tx switches from tx1 -> tx2 -> tx1 to simulate a reorg and revert.
		let active = Arc::new(Mutex::new((tx1_id.clone(), tx1_hex.clone(), bh1.to_string(), blk1_hex.clone(), hdr1_hex.clone())));
		let active_node = active.clone();
		let active_op = active.clone();
		let board_status_calls = Arc::new(AtomicUsize::new(0));
		let board_status_srv = board_status_calls.clone();

		let node_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let node_url = format!("http://{}", node_listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for mut stream in node_listener.incoming().flatten() {
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
				let mut len = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" { break; }
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						len = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; len];
				let _ = reader.read_exact(&mut body);
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let answer = |call: &Value| -> Value {
					let id = call["id"].clone();
					let method = call["method"].as_str().unwrap_or("");
					let params = call["params"].as_array().cloned().unwrap_or_default();
					let (cur_id, cur_hex, cur_bh, cur_blk_hex, cur_hdr_hex) = active_node.lock().unwrap().clone();
					let res = match method {
						"getblockchaininfo" => json!({
							"chain": "test", "blocks": 100u64, "headers": 100u64,
							"bestblockhash": cur_bh, "mediantime": 1_800_000_000u64, "initialblockdownload": false,
						}),
						"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
						"getrawmempool" => json!([]),
						"getmempoolentry" => return json!({"id": id, "result": null, "error": {"code": -5, "message": "Transaction not in mempool"}}),
						"getblockhash" => {
							if params.first().and_then(|v| v.as_u64()) == Some(100) {
								json!(cur_bh)
							} else {
								return json!({"id": id, "result": null, "error": {"code": -8, "message": "out of range"}});
							}
						},
						"getblockheader" => {
							let h = params[0].as_str().unwrap_or("");
							let verbose = params.get(1).and_then(|v| v.as_bool()).unwrap_or(true);
							if h == cur_bh {
								if verbose {
									json!({
										"hash": cur_bh, "height": 100u64, "confirmations": 1i64,
										"mediantime": 1_800_000_000u64, "posfinal": true,
										"anchorstatus": "standing", "unresolvedconflict": false,
										"chain_operational": true, "anchordepth": 1u64,
									})
								} else {
									json!(cur_hdr_hex)
								}
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							}
						},
						"getblock" => {
							let h = params[0].as_str().unwrap_or("");
							if h == cur_bh {
								json!(cur_blk_hex)
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							}
						},
						"getrawtransaction" => {
							let t = params[0].as_str().unwrap_or("");
							let verbose = params.get(1).and_then(|v| v.as_bool()).unwrap_or(false);
							if t == cur_id {
								if verbose {
									json!({"txid": cur_id, "blockhash": cur_bh, "confirmations": 1})
								} else {
									json!(cur_hex)
								}
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
							}
						},
						_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": method}}),
					};
					json!({"id": id, "result": res, "error": null})
				};
				let resp = match &req {
					Value::Array(arr) => Value::Array(arr.iter().map(answer).collect()),
					one => answer(one),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", resp.len(), resp);
			}
		});

		let op_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let op_url = format!("http://{}", op_listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for mut stream in op_listener.incoming().flatten() {
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut first = String::new();
				let _ = reader.read_line(&mut first);
				let mut len = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" { break; }
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						len = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; len];
				let _ = reader.read_exact(&mut body);
				let answer = if first.contains("/v1/board_status") {
					board_status_srv.fetch_add(1, Ordering::SeqCst);
					let (cur_id, _, _, _, _) = active_op.lock().unwrap().clone();
					json!({"txid": cur_id, "vout": 0, "state": "live"})
				} else {
					json!({})
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", answer.len(), answer);
			}
		});

		let store = Store::open(&dir.join(DB_FILE)).unwrap();
		for (k, v) in [
			("server", op_url.as_str()), ("node_url", node_url.as_str()), ("account", "0"),
			("exit_delay_units", "10"), ("min_exit_delay_units", "10"), ("max_exit_delay_units", "100"),
			("genesis", &genesis.to_string()), ("chain_name", "elementsregtest"), ("operator", &op.to_string()),
		] {
			store.set_meta(k, v).unwrap();
		}
		drop(store);

		let w = Wallet::open(&dir).unwrap();
		// 1. First lookup discovers tx1 via board_status, persists and indexes it (no coin row inserted).
		let got1 = w.base_txs(&record).unwrap();
		assert_eq!(got1.len(), 1);
		assert_eq!(got1[0].txid(), tx1.txid());
		assert_eq!(board_status_calls.load(Ordering::SeqCst), 1);
		assert!(w.store.tx(&tx1_id).unwrap().is_some(), "tx1 must be persisted to SQLite");

		// 2. Repeated lookup for the same output hits base_index with zero board_status calls.
		let got2 = w.base_txs(&record).unwrap();
		assert_eq!(got2[0].txid(), tx1.txid());
		assert_eq!(board_status_calls.load(Ordering::SeqCst), 1, "base_index must prevent repeat operator lookups");

		// 3. Reorg replaces tx1 with tx2: base_txs discovers tx2, persists it, and overwrites by_output.
		*active.lock().unwrap() = (tx2_id.clone(), tx2_hex.clone(), bh2.to_string(), blk2_hex.clone(), hdr2_hex.clone());
		w.chain.drop_view();
		let got3 = w.base_txs(&record).unwrap();
		assert_eq!(got3[0].txid(), tx2.txid());
		assert_eq!(board_status_calls.load(Ordering::SeqCst), 2);
		assert!(w.store.tx(&tx2_id).unwrap().is_some(), "tx2 must be persisted to SQLite");
		// Subsequent lookup hits tx2 directly in base_index with zero extra board_status calls.
		let got4 = w.base_txs(&record).unwrap();
		assert_eq!(got4[0].txid(), tx2.txid());
		assert_eq!(board_status_calls.load(Ordering::SeqCst), 2, "reorg replacement must overwrite stale by_output");

		// 4. Fresh Wallet::open with both tx1 and tx2 in SQLite recovers newest replacement (tx2).
		drop(w);
		let w2 = Wallet::open(&dir).unwrap();
		assert!(w2.store.tx(&tx1_id).unwrap().is_some() && w2.store.tx(&tx2_id).unwrap().is_some());
		let recovered = w2.known_base(&board_out).unwrap().expect("must recover role=base tx across restart");
		assert_eq!(recovered.txid(), tx2.txid(), "newest replacement base (tx2) must win on reload");

		// 5. A -> B -> A reorg back to tx1: INSERT OR REPLACE refreshes tx1's rowid so tx1 wins across restart.
		*active.lock().unwrap() = (tx1_id.clone(), tx1_hex.clone(), bh1.to_string(), blk1_hex.clone(), hdr1_hex.clone());
		w2.chain.drop_view();
		let got5 = w2.base_txs(&record).unwrap();
		assert_eq!(got5[0].txid(), tx1.txid());
		assert_eq!(board_status_calls.load(Ordering::SeqCst), 3);
		drop(w2);
		let w3 = Wallet::open(&dir).unwrap();
		let recovered_aba = w3.known_base(&board_out).unwrap().expect("must recover re-confirmed tx1 across restart");
		assert_eq!(recovered_aba.txid(), tx1.txid(), "A -> B -> A reorg must durably prefer re-confirmed tx1");

		// 6. Sibling connection write + intervening local `put_and_index_base` must NOT
		// swallow the sibling's `data_version` change (H1/M1 regression test).
		drop(w3);
		let w4 = Wallet::open(&dir).unwrap();
		let missing_out = elements::TxOut {
			asset: elements::confidential::Asset::Explicit(asset),
			value: elements::confidential::Value::Explicit(99_999),
			nonce: elements::confidential::Nonce::Null,
			script_pubkey: elements::Script::new(),
			witness: Default::default(),
		};
		assert!(w4.base_index.borrow().scanned.is_none());
		assert!(w4.known_base(&missing_out).unwrap().is_none());
		let mark_after_miss = w4.base_index.borrow().scanned.expect("miss must populate watermark");
		assert!(w4.known_base(&missing_out).unwrap().is_none());
		assert_eq!(w4.base_index.borrow().scanned, Some(mark_after_miss));

		let tx3 = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::from_consensus(3),
			input: vec![],
			output: vec![missing_out.clone()],
		};
		let tx3_id = tx3.txid().to_string();
		let tx3_raw = elements::encode::serialize(&tx3);
		// Sibling connection writes tx3 as "round" then promotes to "base".
		let sibling = Store::open(&dir.join(DB_FILE)).unwrap();
		sibling.put_tx(&tx3_id, &tx3_raw, "round").unwrap();
		sibling.put_tx(&tx3_id, &tx3_raw, "base").unwrap();
		drop(sibling);
		// Intervening local write on w4 must clear `scanned` rather than masking sibling's data_version bump.
		let tx4 = elements::Transaction {
			version: 2,
			lock_time: elements::LockTime::from_consensus(4),
			input: vec![],
			output: vec![],
		};
		w4.put_and_index_base(&tx4).unwrap();
		assert!(w4.base_index.borrow().scanned.is_none(), "intervening sibling commit must prevent scanned advance");
		let found_tx3 = w4.known_base(&missing_out).unwrap().expect("sibling-promoted tx3 must be discovered");
		assert_eq!(found_tx3.txid(), tx3.txid());

		// 7. Re-storing an existing txid as "base" with altered witness bytes preserves
		// the originally stored raw bytes in SQLite and in `known_base` (M1 witness preservation).
		let mut tx3_with_wit = tx3.clone();
		tx3_with_wit.input.push(elements::TxIn {
			previous_output: elements::OutPoint::null(),
			is_pegin: false,
			script_sig: elements::Script::from(vec![0x01, 0x07]),
			sequence: elements::Sequence::MAX,
			asset_issuance: Default::default(),
			witness: elements::TxInWitness { script_witness: vec![vec![0xde, 0xad, 0xbe, 0xef]], ..Default::default() },
		});
		let wit_id = tx3_with_wit.txid().to_string();
		let orig_wit_raw = elements::encode::serialize(&tx3_with_wit);
		w4.put_and_index_base(&tx3_with_wit).unwrap();
		let mut tx3_stripped = tx3_with_wit.clone();
		tx3_stripped.input[0].witness = Default::default();
		assert_eq!(tx3_stripped.txid(), tx3_with_wit.txid());
		assert_ne!(elements::encode::serialize(&tx3_stripped), orig_wit_raw);
		w4.put_and_index_base(&tx3_stripped).unwrap();
		assert_eq!(w4.store.tx(&wit_id).unwrap().unwrap(), orig_wit_raw,
			"INSERT OR REPLACE for role=base must preserve originally stored raw witness bytes");
		let loaded_wit = w4.known_base(&missing_out).unwrap().unwrap();
		assert_eq!(elements::encode::serialize(&loaded_wit), orig_wit_raw,
			"known_base must return preserved raw witness bytes rather than stripped copy");

		// 8. Per-coin accepted base isolation:
		//    (a) An unaccepted replacement base discovered via `base_txs` never
		//        shadows a coin's own `coin.bases` in `accepted_bases` / `roots_of_row` /
		//        `exit_path_scripts` (in-session and across restart).
		//    (b) Two coins sharing an output where coin L accepts replacement tx2
		//        via `set_coin_bases` while coin T stays on tx1 remain completely
		//        isolated: L resolves against tx2 while T keeps resolving against tx1.
		//    (c) A -> B -> A re-discovery of tx1 (`INSERT OR REPLACE` bumping tx1's
		//        rowid while coin T still references tx1) never shadows coin L's
		//        accepted tx2, either in-session or across restart.
		let nonce_l = [0x99u8; 32];
		let leaf_l = match &record {
			arca_covenant::CoinRecord::Board(b) => b.leaf_id().to_string(),
			_ => unreachable!(),
		};
		let nonce_t = [0x9au8; 32];
		let owner_t_kp = elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[0x23; 32]).unwrap();
		let owner_t = owner_t_kp.x_only_public_key().0;
		let leaf_t = format!("{:064x}", 0x9au8);
		w4.store.put_nonce(&nonce_l, &owner.serialize(), "board").unwrap();
		w4.store.use_nonce(&nonce_l, &leaf_l).unwrap();
		let row_l = crate::arca::store::CoinRow {
			leaf_id: leaf_l.clone(), owner_nonce: nonce_l, kind: "board".into(),
			asset: asset.to_string(), value: 100_000,
			record: record.to_bytes().unwrap(), salt: [0x11u8; 32],
			state: "live".into(), note: String::new(), expiry: 1_800_000_000,
			bases: vec![tx1_id.clone()], spent_by: None,
		};
		w4.store.put_coin(&row_l).unwrap();
		w4.store.put_nonce(&nonce_t, &owner_t.serialize(), "board").unwrap();
		w4.store.use_nonce(&nonce_t, &leaf_t).unwrap();
		let row_t = crate::arca::store::CoinRow {
			leaf_id: leaf_t.clone(), owner_nonce: nonce_t, kind: "board".into(),
			asset: asset.to_string(), value: 100_000,
			record: record.to_bytes().unwrap(), salt: [0x22u8; 32],
			state: "live".into(), note: String::new(), expiry: 1_800_000_000,
			bases: vec![tx1_id.clone()], spent_by: None,
		};
		w4.store.put_coin(&row_t).unwrap();

		// (a) Unaccepted replacement tx2 discovered via base_txs: both coins keep tx1.
		*active.lock().unwrap() = (tx2_id.clone(), tx2_hex.clone(), bh2.to_string(), blk2_hex.clone(), hdr2_hex.clone());
		w4.chain.drop_view();
		assert_eq!(w4.base_txs(&record).unwrap()[0].txid(), tx2.txid());
		assert_eq!(w4.known_base(&board_out).unwrap().unwrap().txid(), tx2.txid(),
			"known_base tracks active on-chain replacement tx2");
		assert_eq!(w4.accepted_bases(&record, &row_l.bases).unwrap()[0].txid(), tx1.txid(),
			"accepted_bases must preserve accepted tx1 while replacement tx2 is unaccepted");
		assert_eq!(w4.roots_of_row(&row_l).unwrap().unwrap()[0].txid, tx1.txid(),
			"roots_of_row must resolve directly against row.bases");
		let now_mt = arca_covenant::MedianTime::from_consensus(1_799_000_000).unwrap();
		assert!(w4.exit_path_scripts(&row_l, now_mt).is_some(),
			"exit_path_scripts must resolve against coin's own accepted bases");

		// (b) Coin L accepts tx2 via set_coin_bases while coin T stays on tx1.
		w4.store.set_coin_bases(&leaf_l, &[tx2_id.clone()]).unwrap();
		let row_l2 = w4.store.coin(&leaf_l).unwrap().unwrap();
		let row_t2 = w4.store.coin(&leaf_t).unwrap().unwrap();
		assert_eq!(w4.accepted_bases(&record, &row_l2.bases).unwrap()[0].txid(), tx2.txid(),
			"coin L accepted tx2 must resolve to tx2");
		assert_eq!(w4.accepted_bases(&record, &row_t2.bases).unwrap()[0].txid(), tx1.txid(),
			"coin T still on tx1 must NOT be shadowed by coin L accepting tx2");
		assert_eq!(w4.roots_of_row(&row_l2).unwrap().unwrap()[0].txid, tx2.txid());
		assert_eq!(w4.roots_of_row(&row_t2).unwrap().unwrap()[0].txid, tx1.txid());

		// (c) A -> B -> A: tx1 re-discovered on chain (`INSERT OR REPLACE` bumps tx1 rowid)
		// while coin T still references tx1; coin L's accepted tx2 must stay intact in-session
		// AND across Wallet::open (reloading CoinRows from SQLite).
		*active.lock().unwrap() = (tx1_id.clone(), tx1_hex.clone(), bh1.to_string(), blk1_hex.clone(), hdr1_hex.clone());
		w4.chain.drop_view();
		assert_eq!(w4.base_txs(&record).unwrap()[0].txid(), tx1.txid());
		assert_eq!(w4.accepted_bases(&record, &row_l2.bases).unwrap()[0].txid(), tx2.txid(),
			"A -> B -> A discovery of tx1 must not shadow coin L's accepted tx2 in-session");
		assert_eq!(w4.accepted_bases(&record, &row_t2.bases).unwrap()[0].txid(), tx1.txid());
		drop(w4);

		let w5 = Wallet::open(&dir).unwrap();
		let row_l_reopened = w5.store.coin(&leaf_l).unwrap().unwrap();
		let row_t_reopened = w5.store.coin(&leaf_t).unwrap().unwrap();
		assert_eq!(w5.known_base(&board_out).unwrap().unwrap().txid(), tx1.txid());
		assert_eq!(w5.accepted_bases(&record, &row_l_reopened.bases).unwrap()[0].txid(), tx2.txid(),
			"fresh Wallet::open must preserve coin L's accepted tx2 even when tx1 has newer rowid");
		assert_eq!(w5.accepted_bases(&record, &row_t_reopened.bases).unwrap()[0].txid(), tx1.txid(),
			"fresh Wallet::open must preserve coin T's accepted tx1");
		assert_eq!(w5.roots_of_row(&row_l_reopened).unwrap().unwrap()[0].txid, tx2.txid());
		assert_eq!(w5.roots_of_row(&row_t_reopened).unwrap().unwrap()[0].txid, tx1.txid());
		assert!(w5.exit_path_scripts(&row_l_reopened, now_mt).is_some());
		assert!(w5.exit_path_scripts(&row_t_reopened, now_mt).is_some());
		let exit_policy = w5.followed_policy(row_l_reopened.expiry, now_mt);
		// tx1 is active while row_l_reopened holds orphaned tx2: resolve_for_exit adopts live valid tx1,
		// while row_t_reopened keeps live accepted tx1 directly.
		assert!(w5.resolve_for_exit(&record, &row_l_reopened.bases, &exit_policy).is_ok());
		assert!(w5.resolve_for_exit(&record, &row_t_reopened.bases, &exit_policy).is_ok());

		// (d) Rolled-back `all_or_nothing` bumps `base_gen`, invalidating `base_index`.
		let mark_before_rb = w5.store.base_watermark().unwrap();
		let rb: Result<(), Error> = w5.store.all_or_nothing(|s| {
			s.put_tx(&tx2_id, &elements::encode::serialize(&tx2), "base")?;
			Err(Error::Refused("force rollback".into()))
		});
		assert!(rb.is_err());
		assert_ne!(w5.store.base_watermark().unwrap().0, mark_before_rb.0,
			"rolled-back all_or_nothing must bump base_gen");
		drop(w5);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// `recheck_lineages` relies on `watch_lineages` -> `coins_with_moved_roots`
	/// -> `unspent_many` instead of pre-reading every output of every board tx,
	/// so non-root outputs (change/fee) are never queried and confirmed roots
	/// stay cached across mempool churn on the same tip.
	#[test]
	fn recheck_lineages_only_queries_coin_roots_and_reuses_confirmed_cache() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::sync::{Arc, Mutex};
		use arca_covenant::{BoardRecord, Template};

		let _serial = super::super::chain::gap_serial();
		let mut w = wallet_for_tests("http://127.0.0.1:1");
		let asset = AssetId::from_slice(&[0x33; 32]).unwrap();
		let delay = RelativeTime::from_seconds_ceil(36 * 3600).unwrap();

		let mut board_txids = Vec::new();
		for idx in 0..3u8 {
			let nonce = [idx + 40; 32];
			let owner = w.keys.leaf(&nonce).unwrap().x_only_public_key().0;
			let board = BoardRecord {
				template: Template::Board1,
				owner,
				owner_nonce: nonce,
				operator_nonce: [idx + 50; 32],
				exit_delay: delay,
				asset,
				value: 50_000,
				chain: w.genesis,
				operator: w.operator,
				landing: None,
			};
			// Put the board root at vout 0 and add change (vout 1) + fee (vout 2) outputs.
			let board_tx = Transaction {
				version: 2,
				lock_time: elements::LockTime::from_consensus(idx as u32 + 1),
				input: vec![],
				output: vec![
					board.output().txout(),
					elements::TxOut::default(),
					elements::TxOut::default(),
				],
			};
			let txid = board_tx.txid();
			let txid_s = txid.to_string();
			board_txids.push(txid);
			let leaf_id = board.leaf_id().to_string();
			let salt = board.salt();
			w.store.put_tx(&txid_s, &elements::encode::serialize(&board_tx), "base").unwrap();
			w.store.put_nonce(&nonce, &owner.serialize(), "board").unwrap();
			w.store.put_coin(&CoinRow {
				leaf_id,
				owner_nonce: nonce,
				kind: "board".into(),
				asset: asset.to_string(),
				value: 50_000,
				record: CoinRecord::Board(board).to_bytes().unwrap(),
				salt,
				state: "live".into(),
				note: String::new(),
				expiry: 1_900_000_000,
				bases: vec![txid_s],
				spent_by: None,
			}).unwrap();
		}

		let mp_unrelated = Transaction {
			version: 2,
			lock_time: elements::LockTime::from_consensus(99),
			input: vec![elements::TxIn {
				previous_output: OutPoint::new(Txid::from_slice(&[0xee; 32]).unwrap(), 0),
				is_pegin: false,
				script_sig: Script::new(),
				sequence: elements::Sequence::MAX,
				asset_issuance: Default::default(),
				witness: Default::default(),
			}],
			output: vec![elements::TxOut::default()],
		};
		let mp_unrelated_id = mp_unrelated.txid().to_string();
		let mp_unrelated_hex = hex(&elements::encode::serialize(&mp_unrelated));
		let mp_spend_board0 = Transaction {
			version: 2,
			lock_time: elements::LockTime::from_consensus(100),
			input: vec![elements::TxIn {
				previous_output: OutPoint::new(board_txids[0], 0),
				is_pegin: false,
				script_sig: Script::new(),
				sequence: elements::Sequence::MAX,
				asset_issuance: Default::default(),
				witness: Default::default(),
			}],
			output: vec![elements::TxOut::default()],
		};
		let mp_spend_board0_id = mp_spend_board0.txid().to_string();
		let mp_spend_board0_hex = hex(&elements::encode::serialize(&mp_spend_board0));

		let queried_vouts: Arc<Mutex<Vec<(String, u64, bool)>>> = Default::default();
		let queried_vouts_srv = queried_vouts.clone();
		let mempool_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
		let mempool_ids_srv = mempool_ids.clone();

		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://127.0.0.1:{}/", listener.local_addr().unwrap().port());
		std::thread::spawn(move || {
			let handle = |call: &Value| -> Value {
				let id = call["id"].clone();
				let method = call["method"].as_str().unwrap_or("");
				let params = call["params"].as_array().cloned().unwrap_or_default();
				let res = match method {
					"getblockchaininfo" => json!({
						"chain": "test", "blocks": 200u64, "headers": 200u64,
						"bestblockhash": "11".repeat(32), "mediantime": 1_800_000_000u64,
						"initialblockdownload": false,
					}),
					"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
					"getrawmempool" => json!(mempool_ids_srv.lock().unwrap().clone()),
					"getrawtransaction" => {
						if params[0].as_str() == Some(mp_unrelated_id.as_str()) {
							json!(mp_unrelated_hex)
						} else if params[0].as_str() == Some(mp_spend_board0_id.as_str()) {
							json!(mp_spend_board0_hex)
						} else {
							return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
						}
					},
					"gettxout" => {
						let t = params[0].as_str().unwrap_or("").to_string();
						let v = params[1].as_u64().unwrap_or(99);
						let mp = params.get(2).and_then(|b| b.as_bool()).unwrap_or(true);
						queried_vouts_srv.lock().unwrap().push((t, v, mp));
						json!({"bestblock": "11".repeat(32), "confirmations": 10, "value": 1.0})
					},
					_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
				};
				json!({"id": id, "result": res, "error": null})
			};
			for stream in listener.incoming().flatten() {
				let mut stream = stream;
				let mut r = BufReader::new(stream.try_clone().unwrap());
				let mut line = String::new();
				let mut len = 0usize;
				loop {
					line.clear();
					if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" { break; }
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						len = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; len];
				let _ = r.read_exact(&mut body);
				let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let resp = if let Some(arr) = parsed.as_array() {
					Value::Array(arr.iter().map(handle).collect())
				} else {
					handle(&parsed)
				};
				let s = resp.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", s.len(), s);
			}
		});

		w.chain = super::super::chain::ChainSource::new(&url, None, None, None).held_still();
		// First recheck_lineages queries only vout 0 of the 3 exact board roots, never vout 1 or 2.
		let out1 = w.recheck_lineages().unwrap();
		assert_eq!(out1["changes"].as_array().unwrap().len(), 0);
		let calls1 = queried_vouts.lock().unwrap().clone();
		let expected_txids: BTreeSet<String> = board_txids.iter().map(ToString::to_string).collect();
		let actual_txids: BTreeSet<String> = calls1.iter().map(|(t, _, _)| t.clone()).collect();
		assert_eq!(calls1.len(), 3, "must query only the 3 coin root outputs: {:?}", calls1);
		assert_eq!(actual_txids, expected_txids, "must query the exact 3 board root txids");
		assert!(calls1.iter().all(|(_, v, mp)| *v == 0 && !*mp),
			"must only query vout 0 with include_mempool=false: {:?}", calls1);

		// Unrelated mempool change at the same tip: recheck_lineages makes zero new gettxout calls.
		*mempool_ids.lock().unwrap() = vec![mp_unrelated.txid().to_string()];
		w.chain.still_gap();
		let out2 = w.recheck_lineages().unwrap();
		assert_eq!(out2["changes"].as_array().unwrap().len(), 0);
		assert_eq!(queried_vouts.lock().unwrap().len(), 3,
			"same-tip mempool churn must reuse confirmed root UTXO cache with zero new gettxout calls");

		// Mempool spend of board_txids[0]:0 at the same tip: detected as moved without re-querying gettxout(..., false).
		*mempool_ids.lock().unwrap() = vec![mp_spend_board0.txid().to_string()];
		w.chain.still_gap();
		let coins = w.store.coins_in_states(Wallet::WATCHED).unwrap();
		let moved = w.coins_with_moved_roots(&coins).unwrap();
		assert_eq!(moved.len(), 1, "must detect the single coin whose board root was spent in mempool: {:?}", moved);
		assert_eq!(queried_vouts.lock().unwrap().len(), 3,
			"detecting mempool spend of a cached confirmed root must make zero new gettxout calls");
	}

	/// Under `escapestall: true`, `/balance`, `coins`, `plans`, `recheck`, and
	/// `sync` avoid repeating full scans of historical participations and avoid
	/// 1-arg raw-tx / unbatched RPC thrashing, while still transitioning active
	/// explicit coins to `pending`, preserving `gone()` finality guards during
	/// the stall, and immediately detecting an escape-branch reorganisation
	/// (including one forking at `finalized_height`) and recovering on clear.
	#[test]
	fn escape_stall_recheck_fast_path_and_escape_branch_reorg_safety() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::sync::atomic::{AtomicBool, Ordering};
		use std::sync::{Arc, Mutex};
		use elements::hashes::{sha256, Hash as _};
		use elements::BlockHash;
		use arca_covenant::{ClockSchedule, ExplicitOutput, LeafSpec, ReserveRule, Tree, TreeParams};

		let _serial = super::super::chain::gap_serial();
		let dir = bare_wallet("escape-stall-fastpath");
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let addr = listener.local_addr().unwrap();
		let url = format!("http://{}/", addr);
		{
			let store = Store::open(&dir.join(DB_FILE)).unwrap();
			store.set_meta("node_url", &url).unwrap();
		}
		let mut w = Wallet::open(&dir).unwrap();

		let op = key(9).x_only_public_key().0;
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let delay = RelativeTime::from_seconds_ceil(36 * 3600).unwrap();
		let expiry = 1_800_000_000u32 + 30 * 86_400;

		let build_leaf_coin = |tag: u16| -> (CoinRow, Transaction) {
			let mut owner_nonce = [0u8; 32];
			owner_nonce[0..2].copy_from_slice(&tag.to_le_bytes());
			owner_nonce[2] = 0x51;
			let owner = w.keys.leaf(&owner_nonce).unwrap().x_only_public_key().0;
			let preimage = sha256::Hash::hash(&owner_nonce).to_byte_array();
			let unlock_hash = sha256::Hash::hash(&preimage).to_byte_array();
			let mut op_nonce = [0u8; 32];
			op_nonce[0..2].copy_from_slice(&tag.to_le_bytes());
			op_nonce[2] = 0x92;
			let spec = LeafSpec {
				template: Template::Vtxo1, owner, value: 100_000, owner_nonce, operator_nonce: op_nonce,
				exit_delay: delay, unlock_hash, htlc: None, order: None, landing: None, channel: None, claim: None,
			};
			let mut prev_id = [0u8; 32];
			prev_id[0..2].copy_from_slice(&tag.to_le_bytes());
			prev_id[3] = 0xaa;
			let mut entropy = [0u8; 32];
			entropy[0..2].copy_from_slice(&tag.to_le_bytes());
			entropy[3] = 0xbb;
			let issuance_in = elements::TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array(prev_id), 0),
				asset_issuance: elements::AssetIssuance {
					asset_blinding_nonce: elements::secp256k1_zkp::ZERO_TWEAK,
					asset_entropy: entropy,
					amount: elements::confidential::Value::Explicit(1),
					inflation_keys: elements::confidential::Value::Null,
					..Default::default()
				},
				..Default::default()
			};
			let token = issuance_in.issuance_ids().0;
			let schedule = ClockSchedule::new(token, op, delay, vec![MedianTime::from_consensus(expiry).unwrap()]).unwrap();
			let tree = Tree::build(TreeParams {
				asset, chain: w.genesis, schedule: schedule.clone(), burn: false, delegated_reclaim: false,
				radix: 4, reserve: ReserveRule::Fixed { node: 1_000, entry: 1_000 }, min_leaf: 1_000,
			}, &[spec]).unwrap();
			let tx = Transaction {
				version: 2, lock_time: elements::LockTime::ZERO, input: vec![issuance_in],
				output: vec![tree.batch_output().txout(), ExplicitOutput::new(token, 1, schedule.clock0_script_pubkey()).txout()],
			};
			let record = tree.record(0);
			let branch = record.branch().unwrap();
			let time = MedianTime::from_consensus(1_800_000_000 - 3_600).unwrap();
			let auths = branch.nodes.iter()
				.map(|n| (sign(&w.keys.leaf(&owner_nonce).unwrap(), &n.unroll_authorisation(time).digest), time))
				.collect();
			let row = CoinRow {
				leaf_id: branch.leaf_id().to_string(), owner_nonce, kind: "batch".into(), asset: asset.to_string(),
				value: 100_000, record: CoinRecord::Leaf { record, preimage, auths }.to_bytes().unwrap(),
				salt: branch.leaf.salt, state: "live".into(), note: String::new(), expiry,
				bases: vec![tx.txid().to_string()], spent_by: None,
			};
			(row, tx)
		};

		let make_block = |height: u32, anchor_h: u32, prev: BlockHash, salt: u8, mut extra_txs: Vec<Transaction>| -> elements::Block {
			let coinbase = Transaction {
				version: 2,
				lock_time: elements::LockTime::ZERO,
				input: vec![elements::TxIn {
					previous_output: OutPoint::null(),
					script_sig: Script::from(vec![0x04, (height & 0xff) as u8, ((height >> 8) & 0xff) as u8, salt, 0x01]),
					sequence: elements::Sequence::MAX,
					..Default::default()
				}],
				output: vec![TxOut::default()],
			};
			let mut txdata = vec![coinbase];
			txdata.append(&mut extra_txs);
			let mut blk = elements::Block {
				header: elements::BlockHeader {
					version: 0x20000000,
					prev_blockhash: prev,
					merkle_root: elements::TxMerkleNode::all_zeros(),
					time: 1_800_000_000 + height * 60,
					height,
					bitcoin_anchor: Some((anchor_h, BlockHash::from_byte_array([(anchor_h & 0xff) as u8; 32]))),
					pos_witness: None,
					ext: elements::BlockExtData::Proof {
						challenge: elements::Script::new(),
						solution: elements::Script::new(),
					},
				},
				txdata,
			};
			super::super::chain::commit_block_witnesses(&mut blk);
			blk
		};

		let (coin_old, coin_old_tx) = build_leaf_coin(1);
		let (coin_reorg, coin_reorg_tx) = build_leaf_coin(2);
		let (mut coin_spent, coin_spent_tx) = build_leaf_coin(3);
		coin_spent.state = "spent".into();
		coin_spent.spent_by = Some("participation p-320".into());

		// Shared funding output at height 318 spent by round 320 on the initial
		// branch, and double-spent by `conflict_tx` on the escape branch `319'`.
		let funding_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([0x77; 32]), 0),
				..Default::default()
			}],
			output: vec![TxOut { value: elements::confidential::Value::Explicit(5_000), ..Default::default() }],
		};
		let shared_input = OutPoint::new(funding_tx.txid(), 0);
		let round_320 = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: shared_input, ..Default::default() }],
			output: vec![TxOut { value: elements::confidential::Value::Explicit(4_000), ..Default::default() }],
		};
		let round_320_id = round_320.txid().to_string();
		let conflict_tx = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn { previous_output: shared_input, ..Default::default() }],
			output: vec![TxOut { value: elements::confidential::Value::Explicit(3_000), ..Default::default() }],
		};

		// Build 320 blocks (exceeding PREFETCHED_CACHE_MOST = 256 and 5x BATCH_MOST = 64):
		// heights 1..=319 hold 319 historical finalized rounds (with 450 participations),
		// and height 320 holds unfinalized `round_320`.
		let b0 = make_block(0, 100, BlockHash::all_zeros(), 0, vec![]);
		let mut prev = b0.block_hash();
		let mut blocks: BTreeMap<u64, BlockHash> = BTreeMap::from([(0, prev)]);
		let mut blocks_hex: BTreeMap<String, String> = BTreeMap::from([(prev.to_string(), hex(&elements::encode::serialize(&b0)))]);
		let mut headers_hex: BTreeMap<String, String> = BTreeMap::from([(prev.to_string(), hex(&elements::encode::serialize(&b0.header)))]);
		let mut headers_meta: BTreeMap<String, (u64, Option<BlockHash>)> = BTreeMap::from([(prev.to_string(), (0, None))]);
		let mut tx_blocks: BTreeMap<String, String> = BTreeMap::new();
		let mut tx_hex: BTreeMap<String, String> = BTreeMap::new();
		let mut unspent: BTreeSet<(String, u32)> = BTreeSet::new();
		let mut final_seed: BTreeSet<String> = BTreeSet::new();
		let mut round_by_height: BTreeMap<u64, String> = BTreeMap::new();

		for c in [&coin_old, &coin_reorg, &coin_spent] {
			w.store.put_nonce(&c.owner_nonce, &w.keys.leaf(&c.owner_nonce).unwrap().x_only_public_key().0.serialize(), "receive").unwrap();
			w.store.use_nonce(&c.owner_nonce, &c.leaf_id).unwrap();
		}
		for (c, tx) in [(&coin_old, &coin_old_tx), (&coin_reorg, &coin_reorg_tx), (&coin_spent, &coin_spent_tx)] {
			let raw = elements::encode::serialize(tx);
			let tid = tx.txid().to_string();
			w.store.put_tx(&tid, &raw, "base").unwrap();
			tx_hex.insert(tid.clone(), hex(&raw));
			unspent.insert((tid, 0));
			w.store.put_coin(c).unwrap();
		}
		tx_hex.insert(funding_tx.txid().to_string(), hex(&elements::encode::serialize(&funding_tx)));
		unspent.insert((funding_tx.txid().to_string(), 0));

		for h in 1..=320u32 {
			let r_tx = if h == 320 {
				round_320.clone()
			} else {
				Transaction {
					version: 2,
					lock_time: elements::LockTime::ZERO,
					input: vec![elements::TxIn {
						previous_output: OutPoint::new(Txid::from_byte_array([((h >> 8) & 0xff) as u8; 32]), h),
						..Default::default()
					}],
					output: vec![TxOut { value: elements::confidential::Value::Explicit(u64::from(h) * 100), ..Default::default() }],
				}
			};
			let r_raw = elements::encode::serialize(&r_tx);
			let r_id = r_tx.txid().to_string();
			w.store.put_tx(&r_id, &r_raw, "round").unwrap();
			tx_hex.insert(r_id.clone(), hex(&r_raw));
			round_by_height.insert(u64::from(h), r_id.clone());

			if h == 320 {
				w.store.put_participation("p-320", "{}", &json!([coin_spent.leaf_id]).to_string(), "[]").unwrap();
				w.store.set_participation("p-320", "released", None, Some(&r_id)).unwrap();
				w.store.set_participation_news_expiry("p-320", expiry).unwrap();
			} else {
				let pid = format!("p-{}", h);
				w.store.put_participation(&pid, "{}", "[]", "[]").unwrap();
				w.store.set_participation(&pid, "released", None, Some(&r_id)).unwrap();
				w.store.set_participation_news_expiry(&pid, expiry).unwrap();
				if h <= 131 {
					let pid2 = format!("p-{}-shared", h);
					w.store.put_participation(&pid2, "{}", "[]", "[]").unwrap();
					w.store.set_participation(&pid2, "released", None, Some(&r_id)).unwrap();
					w.store.set_participation_news_expiry(&pid2, expiry).unwrap();
				}
				final_seed.insert(r_id.clone());
			}

			let mut block_txs = vec![r_tx];
			if h == 150 {
				block_txs.push(coin_old_tx.clone());
				block_txs.push(coin_spent_tx.clone());
			}
			if h == 318 {
				block_txs.push(funding_tx.clone());
			}
			if h == 319 {
				block_txs.push(coin_reorg_tx.clone());
			}
			let anchor_h = 100 + h.min(319);
			let blk = make_block(h, anchor_h, prev, 0x10, block_txs.clone());
			let bh = blk.block_hash();
			blocks.insert(u64::from(h), bh);
			blocks_hex.insert(bh.to_string(), hex(&elements::encode::serialize(&blk)));
			headers_hex.insert(bh.to_string(), hex(&elements::encode::serialize(&blk.header)));
			headers_meta.insert(bh.to_string(), (u64::from(h), Some(prev)));
			for t in &block_txs {
				tx_blocks.insert(t.txid().to_string(), bh.to_string());
			}
			prev = bh;
		}
		let hash318 = blocks[&318];
		let hash319 = blocks[&319];
		let hash320 = blocks[&320];

		// Extra block 321 mined during escapestall on the initial branch.
		let b321 = make_block(321, 419, hash320, 0x11, vec![]);
		let hash321 = b321.block_hash();
		blocks_hex.insert(hash321.to_string(), hex(&elements::encode::serialize(&b321)));
		headers_hex.insert(hash321.to_string(), hex(&elements::encode::serialize(&b321.header)));
		headers_meta.insert(hash321.to_string(), (321, Some(hash320)));

		// Escape branch forking at height 318 -> 319'..=322' (reorganizing finalized_height = 319 and 320..=321!).
		let b319_fork = make_block(319, 420, hash318, 0xee, vec![conflict_tx.clone()]);
		let hash319_fork = b319_fork.block_hash();
		let b320_fork = make_block(320, 420, hash319_fork, 0xef, vec![]);
		let hash320_fork = b320_fork.block_hash();
		let b321_fork = make_block(321, 421, hash320_fork, 0xf0, vec![]);
		let hash321_fork = b321_fork.block_hash();
		let b322_fork = make_block(322, 422, hash321_fork, 0xf1, vec![]);
		let hash322_fork = b322_fork.block_hash();
		let b323_fork = make_block(323, 423, hash322_fork, 0xf2, vec![]);
		let hash323_fork = b323_fork.block_hash();
		for (blk, prev_bh) in [
			(&b319_fork, hash318),
			(&b320_fork, hash319_fork),
			(&b321_fork, hash320_fork),
			(&b322_fork, hash321_fork),
			(&b323_fork, hash322_fork),
		] {
			let bh = blk.block_hash();
			blocks_hex.insert(bh.to_string(), hex(&elements::encode::serialize(blk)));
			headers_hex.insert(bh.to_string(), hex(&elements::encode::serialize(&blk.header)));
			headers_meta.insert(bh.to_string(), (u64::from(blk.header.height), Some(prev_bh)));
		}
		tx_hex.insert(conflict_tx.txid().to_string(), hex(&elements::encode::serialize(&conflict_tx)));

		struct NodeState {
			tip_height: u64,
			tip_hash: BlockHash,
			escape_stall: bool,
			finalized_height: u64,
			blocks: BTreeMap<u64, BlockHash>,
			blocks_hex: BTreeMap<String, String>,
			headers_hex: BTreeMap<String, String>,
			headers_meta: BTreeMap<String, (u64, Option<BlockHash>)>,
			tx_blocks: BTreeMap<String, String>,
			tx_hex: BTreeMap<String, String>,
			unspent: BTreeSet<(String, u32)>,
			rawtx_calls: u64,
			rawtx_asked: Vec<String>,
			rawtx_1arg_calls: u64,
			hdr_verbose_calls: u64,
		}

		let state = Arc::new(Mutex::new(NodeState {
			tip_height: 320,
			tip_hash: hash320,
			escape_stall: true,
			finalized_height: 319,
			blocks,
			blocks_hex,
			headers_hex,
			headers_meta,
			tx_blocks,
			tx_hex,
			unspent,
			rawtx_calls: 0,
			rawtx_asked: vec![],
			rawtx_1arg_calls: 0,
			hdr_verbose_calls: 0,
		}));

		let stop = Arc::new(AtomicBool::new(false));
		let st_srv = state.clone();
		let stop_srv = stop.clone();
		let server = std::thread::spawn(move || {
			for stream in listener.incoming() {
				if stop_srv.load(Ordering::Relaxed) {
					break;
				}
				let Ok(mut stream) = stream else { continue };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut length = 0usize;
				loop {
					let mut line = String::new();
					if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" { break; }
					if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
						length = v.trim().parse().unwrap_or(0);
					}
				}
				let mut body = vec![0u8; length];
				if reader.read_exact(&mut body).is_err() { continue; }
				let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let answer = |call: &Value| -> Value {
					let (id, method) = (call["id"].clone(), call["method"].as_str().unwrap_or(""));
					let mut s = st_srv.lock().unwrap();
					let result = match method {
						"getblockchaininfo" => json!({
							"chain": "test", "blocks": s.tip_height, "headers": s.tip_height,
							"bestblockhash": s.tip_hash.to_string(),
							"mediantime": 1_800_000_000u64 + s.tip_height * 60,
							"initialblockdownload": false,
						}),
						"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
						"getrawmempool" => json!([]),
						"getmempoolentry" => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not in mempool"}}),
						"getblockhash" => {
							let h = call["params"][0].as_u64().unwrap_or(u64::MAX);
							match s.blocks.get(&h) {
								Some(bh) => json!(bh.to_string()),
								None => return json!({"id": id, "result": null, "error": {"code": -8, "message": "out of range"}}),
							}
						},
						"getblock" => {
							let hash = call["params"][0].as_str().unwrap_or("");
							match s.blocks_hex.get(hash) {
								Some(h) => json!(h),
								None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}}),
							}
						},
						"getblockheader" => {
							let hash = call["params"][0].as_str().unwrap_or("").to_string();
							let verbose = call["params"][1] == json!(true);
							if verbose {
								s.hdr_verbose_calls += 1;
								let Some(&(h, prev_bh)) = s.headers_meta.get(&hash) else {
									return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
								};
								let active = s.blocks.get(&h).is_some_and(|bh| bh.to_string() == hash);
								let confs: i64 = if active { (s.tip_height.saturating_sub(h) + 1) as i64 } else { -1 };
								// Explicit finality activates at height 101: the blocks
								// below it carry a committee certificate, as on a chain
								// that was upgraded.
								if h <= 100 {
									return json!({"id": id, "error": null, "result": {"hash": hash, "height": h, "confirmations": confs,
										"poscertified": true, "mediantime": 1_800_000_000u64 + h * 60,
										"previousblockhash": prev_bh.map(|p| p.to_string())}});
								}
								let posfinal = active && h <= s.finalized_height;
								let anchordepth: i64 = if posfinal { 6 } else { 0 };
								let mut out = json!({
									"hash": hash,
									"height": h,
									"confirmations": confs,
									"posfinal": posfinal,
									"anchordepth": anchordepth,
									"proofheight": if posfinal { s.finalized_height as i64 } else { -1 },
									"anchorstatus": if s.escape_stall && h == s.tip_height { "undecided" } else { "standing" },
									"unresolvedconflict": false,
									"finalityconflict": false,
									"escapestall": s.escape_stall,
									"peers_synced": true,
									"chain_operational": !s.escape_stall,
									"mediantime": 1_800_000_000u64 + h * 60,
								});
								if let Some(p) = prev_bh {
									out["previousblockhash"] = json!(p.to_string());
								}
								out
							} else {
								match s.headers_hex.get(&hash) {
									Some(h) => json!(h),
									None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}}),
								}
							}
						},
						"getrawtransaction" => {
							s.rawtx_calls += 1;
							let txid = call["params"][0].as_str().unwrap_or("");
							s.rawtx_asked.push(txid.to_string());
							let verbose = call["params"].as_array().is_some_and(|p| p.len() > 1 && p[1] == json!(true));
							if verbose {
								match s.tx_blocks.get(txid) {
									Some(bh) => {
										let active_confs = s.headers_meta.get(bh)
											.filter(|&&(h, _)| s.blocks.get(&h).is_some_and(|cur| cur.to_string() == *bh))
											.map(|&(h, _)| (s.tip_height.saturating_sub(h) + 1) as i64)
											.unwrap_or(-1);
										if active_confs >= 1 {
											json!({"txid": txid, "blockhash": bh, "confirmations": active_confs})
										} else {
											return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}});
										}
									},
									None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}}),
								}
							} else {
								s.rawtx_1arg_calls += 1;
								match s.tx_hex.get(txid) {
									Some(h) => json!(h),
									None => return json!({"id": id, "result": null, "error": {"code": -5, "message": "not found"}}),
								}
							}
						},
						"gettxout" => {
							let txid = call["params"][0].as_str().unwrap_or("").to_string();
							let vout = call["params"][1].as_u64().unwrap_or(u64::MAX) as u32;
							if s.unspent.contains(&(txid, vout)) {
								json!({"bestblock": s.tip_hash.to_string(), "confirmations": 1, "value": 0.001})
							} else {
								Value::Null
							}
						},
						"scantxoutset" => json!({"success": true, "unspents": [], "bestblock": s.tip_hash.to_string()}),
						"getfeeexchangerates" => json!({}),
						"getsupervisedassets" => json!([]),
						_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": format!("Method not found: {}", method)}}),
					};
					json!({"id": id, "result": result, "error": null})
				};
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(|c| answer(c)).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});

		w.chain = super::super::chain::ChainSource::new(&url, None, None, None).held_still();

		// Seed pre-upgrade steady explicit baseline at tip 320 (finalized_height 319) with
		// 319 historical rounds in `final_round` (450 participations) and empty `round_block`.
		let anchor_word = w.chain.anchor_word().unwrap();
		w.store.add_final_rounds(&final_seed).unwrap();
		w.store.set_meta("tip_height", "320").unwrap();
		w.store.set_meta("tip_hash", &hash320.to_string()).unwrap();
		w.store.set_meta("tip_anchors", &anchor_word).unwrap();
		w.store.set_meta(TIP_FINALITY_MODE, "explicit").unwrap();
		w.store.set_meta(TIP_FINAL_REF, &format!("{}:6", hash319)).unwrap();
		{
			let mut s = state.lock().unwrap();
			s.rawtx_calls = 0;
			s.rawtx_1arg_calls = 0;
			s.hdr_verbose_calls = 0;
		}

		// 1. First `/balance` after `escapestall: true` begins: runs one complete recheck
		// (`read_again == "all"`), transitions active explicit coins to `pending`, and
		// skips all 319 anchored historical rounds without scanning 319 raw txs / headers.
		let bal1 = crate::arca::command::run(&mut w, "balance", &json!({})).unwrap();
		assert_eq!(bal1["start"]["recheck"]["read_again"], json!("all"));
		assert_eq!(w.store.coin(&coin_old.leaf_id).unwrap().unwrap().state, "pending");
		assert_eq!(w.store.coin(&coin_reorg.leaf_id).unwrap().unwrap().state, "pending");
		{
			let s = state.lock().unwrap();
			println!("first /balance of the stall: {} getrawtransaction, {} verbose getblockheader", s.rawtx_calls, s.hdr_verbose_calls);
			assert_eq!(s.rawtx_1arg_calls, 0, "must never fetch 1-arg raw tx hex for stored bases/rounds");
			assert!(s.rawtx_calls <= 4,
				"initial escapestall transition must only query active coins + unfinalized tip round (got {} vs 640+ before)", s.rawtx_calls);
			assert!(s.hdr_verbose_calls <= 6,
				"initial escapestall transition must not fetch 319 historical block headers (got {})", s.hdr_verbose_calls);
		}

		// 2. Repeated `/balance`, `coins`, and `plans` while `escapestall: true` holds steady
		// at tip 320 take `tip_rechecked()` -> `recheck_lineages` with 0 `getrawtransaction` calls.
		{
			let mut s = state.lock().unwrap();
			s.rawtx_calls = 0;
			s.hdr_verbose_calls = 0;
		}
		for (cmd, args) in [("balance", json!({})), ("coins", json!({"brief": true})), ("plans", json!({}))] {
			w.chain.still_gap();
			let res = crate::arca::command::run(&mut w, cmd, &args).unwrap();
			assert!(res["start"]["recheck"]["lineages_only"].is_string(),
				"{} under steady escapestall must use lineages_only fast path: {:?}", cmd, res["start"]["recheck"]);
		}
		{
			let s = state.lock().unwrap();
			println!("next balance + coins + plans: {} getrawtransaction, {} verbose getblockheader", s.rawtx_calls, s.hdr_verbose_calls);
			assert_eq!(s.rawtx_calls, 0, "steady escapestall /balance, coins, plans must make 0 getrawtransaction calls");
			assert_eq!(s.hdr_verbose_calls, 3, "each steady command probes only the single tip header");
		}

		// 3. Even if `final_round` and `round_block` were previously wiped on disk (cold 320-round
		// scan > PREFETCHED_CACHE_MOST = 256), chunked prefetch populates `round_block` with 0 1-arg
		// raw-tx calls and 0 unbatched fallbacks, and subsequent `recheck()`, fresh cold `Wallet::open`,
		// and new escape-stall block 321 make 0 `getrawtransaction` calls for all 320 rounds.
		w.store.clear_anchored_rounds().unwrap();
		w.store.clear_round_blocks().unwrap();
		w.chain.drop_view();
		{
			let mut s = state.lock().unwrap();
			s.rawtx_calls = 0;
			s.rawtx_1arg_calls = 0;
			s.hdr_verbose_calls = 0;
		}
		w.chain.new_command();
		let alone_before = w.chain.asked_by_method();
		let cold_wipe = w.recheck().unwrap();
		assert_eq!(cold_wipe["read_again"], json!("all"));
		assert_eq!(state.lock().unwrap().rawtx_1arg_calls, 0, "cold 320-round scan must make 0 1-arg rawtx calls");
		let alone: BTreeMap<String, u64> = w.chain.asked_by_method().into_iter()
			.map(|(k, n)| { let was = alone_before.get(&k).copied().unwrap_or(0); (k, n - was) })
			.filter(|(_, n)| *n > 0).collect();
		{
			let s = state.lock().unwrap();
			println!("cold scan of 320 rounds: {} getrawtransaction, {} verbose getblockheader, asked alone {:?}",
				s.rawtx_calls, s.hdr_verbose_calls, alone);
		}
		for m in ["getrawtransaction", "getblock", "getblockheader", "getblockhash"] {
			assert!(alone.get(m).copied().unwrap_or(0) <= 2,
				"chunked 320-round cold scan must not overflow caches into unbatched {} calls: {:?}", m, alone);
		}
		assert_eq!(w.store.located_rounds().unwrap().len(), 320);

		// Direct `recheck()` (as `sync` slice 1 runs) under `escapestall: true`: 0 rawtx calls, 1 tip header!
		{
			let mut s = state.lock().unwrap();
			s.rawtx_calls = 0;
			s.hdr_verbose_calls = 0;
		}
		w.chain.new_command();
		let sync_recheck = w.recheck().unwrap();
		assert_eq!(sync_recheck["read_again"], json!("all"));
		{
			let s = state.lock().unwrap();
			assert_eq!(s.rawtx_calls, 0, "warm recheck/sync under escapestall must make 0 getrawtransaction calls");
			assert_eq!(s.hdr_verbose_calls, 1, "warm recheck/sync under escapestall probes only tip header");
		}

		// Fresh cold `Wallet::open` (simulating CLI / restart) under `escapestall: true`:
		// skips all 320 persisted `round_block` rounds (only active coins are queried once).
		{
			let mut w_cold = Wallet::open(&dir).unwrap();
			w_cold.chain = super::super::chain::ChainSource::new(&url, None, None, None).held_still();
			{
				let mut s = state.lock().unwrap();
				s.rawtx_calls = 0;
				s.hdr_verbose_calls = 0;
			}
			let cold_bal1 = crate::arca::command::run(&mut w_cold, "balance", &json!({})).unwrap();
			assert_eq!(cold_bal1["start"]["recheck"]["read_again"], json!("all"));
			assert_eq!(state.lock().unwrap().rawtx_calls, 2,
				"cold Wallet::open under escapestall must query only the 2 active coins, skipping all 320 rounds");
			state.lock().unwrap().rawtx_calls = 0;
			let cold_bal2 = crate::arca::command::run(&mut w_cold, "balance", &json!({})).unwrap();
			assert!(cold_bal2["start"]["recheck"]["lineages_only"].is_string());
			assert_eq!(state.lock().unwrap().rawtx_calls, 0);
		}

		// Advancing to new unfinalized block 321 while `escapestall: true` persists: 0 rawtx calls!
		{
			let mut s = state.lock().unwrap();
			s.tip_height = 321;
			s.tip_hash = hash321;
			s.blocks.insert(321, hash321);
			s.rawtx_calls = 0;
			s.hdr_verbose_calls = 0;
		}
		w.chain.still_gap();
		let bal_321 = crate::arca::command::run(&mut w, "balance", &json!({})).unwrap();
		assert_eq!(bal_321["start"]["recheck"]["read_again"], json!("all"));
		{
			let s = state.lock().unwrap();
			assert_eq!(s.rawtx_calls, 0, "new block during escapestall must carry verified active txs with 0 rawtx calls");
			assert!(s.hdr_verbose_calls <= 2, "new block during escapestall probes only tip header: {}", s.hdr_verbose_calls);
		}

		// 4. Escape-branch reorganisation DURING `escapestall: true`: heights 319..=321
		// (including `finalized_height = 319`!) reorganize to `319'..=322'`, dropping
		// `coin_reorg`, round 319, and `round_320`, while `conflict_tx` in `319'` spends
		// `shared_input` (still unfinalized while `escapestall: true`).
		{
			let mut s = state.lock().unwrap();
			s.tip_height = 322;
			s.tip_hash = hash322_fork;
			s.finalized_height = 318;
			s.blocks.insert(319, hash319_fork);
			s.blocks.insert(320, hash320_fork);
			s.blocks.insert(321, hash321_fork);
			s.blocks.insert(322, hash322_fork);
			s.tx_blocks.remove(&coin_reorg_tx.txid().to_string());
			s.tx_blocks.remove(&round_by_height[&319]);
			s.tx_blocks.remove(&round_320_id);
			s.tx_blocks.insert(conflict_tx.txid().to_string(), hash319_fork.to_string());
			s.unspent.remove(&(coin_reorg_tx.txid().to_string(), 0));
			s.unspent.remove(&(funding_tx.txid().to_string(), 0));
			s.rawtx_calls = 0;
			s.rawtx_asked.clear();
		}
		w.chain.still_gap();
		w.chain.new_command();
		assert!(w.tip_rechecked().unwrap().is_none(), "escape-branch reorg must invalidate tip_rechecked immediately");
		let bal_reorg = crate::arca::command::run(&mut w, "balance", &json!({})).unwrap();
		assert_eq!(bal_reorg["start"]["recheck"]["reorganised"], json!(true));
		assert_eq!(bal_reorg["start"]["recheck"]["read_again"], json!("all"));
		let reorg_coin_row = w.store.coin(&coin_reorg.leaf_id).unwrap().unwrap();
		assert_eq!(reorg_coin_row.state, "pending");
		assert!(reorg_coin_row.note.contains("not_in_chain"),
			"reorged coin base at 319 must be detected out of chain immediately: {}", reorg_coin_row.note);
		assert_eq!(w.store.participation_state("p-320").unwrap().as_deref(), Some("released"),
			"while escapestall is true, unfinalized conflict_tx must NOT prematurely mark round_320 permanently gone");
		{
			let s = state.lock().unwrap();
			println!("escape-branch reorg: {} getrawtransaction: {:?}", s.rawtx_calls, s.rawtx_asked);
			for off in [&coin_reorg_tx.txid().to_string(), &round_by_height[&319], &round_320_id] {
				assert!(s.rawtx_asked.contains(off), "{} left the chain: it must be read again", off);
			}
			for (h, r) in round_by_height.range(..=318) {
				assert!(!s.rawtx_asked.contains(r), "round {} below the fork must not be read again", h);
			}
			// Those three, what they spend, and the transaction that spends it instead.
			assert!(s.rawtx_calls <= 12, "{} getrawtransaction", s.rawtx_calls);
		}
		assert_eq!(w.store.located_rounds().unwrap().len(), 318,
			"reorged rounds at 319 and 320 must be pruned from round_block");

		// 5. Escape stall clears (`escapestall: false`, `chain_operational: true`, `finalized_height: 322`):
		// invalidates `tip_rechecked`, detects `round_320` permanently `gone` (`round_lost` returns `p-320`
		// to `pending` and `coin_spent` to `given`), restores `coin_old` to `live`, repopulates
		// `final_round` (318 surviving rounds), and resumes steady incremental rechecks on block 323.
		{
			let mut s = state.lock().unwrap();
			s.escape_stall = false;
			s.finalized_height = 322;
			s.rawtx_calls = 0;
		}
		w.chain.still_gap();
		w.chain.new_command();
		assert!(w.tip_rechecked().unwrap().is_none(), "escapestall clearing must invalidate tip_rechecked");
		let bal_rec = crate::arca::command::run(&mut w, "balance", &json!({})).unwrap();
		assert_eq!(bal_rec["start"]["recheck"]["read_again"], json!("all"));
		assert_eq!(w.store.coin(&coin_old.leaf_id).unwrap().unwrap().state, "live",
			"ancestor coin must return to live once escapestall clears");
		assert_eq!(w.store.participation_state("p-320").unwrap().as_deref(), Some("pending"),
			"round_320 double-spent by now-final conflict_tx must trigger round_lost");
		assert_eq!(w.store.coin(&coin_spent.leaf_id).unwrap().unwrap().state, "given",
			"round_lost must return coin_spent to given");
		assert_eq!(w.store.meta(TIP_FINALITY_MODE).unwrap().as_deref(), Some("explicit"));
		assert_eq!(w.store.count_final_unexpired_released_rounds(1_800_000_000 + 322 * 60).unwrap(), 318);
		assert!(state.lock().unwrap().rawtx_calls <= 6,
			"recovery pass must reuse active_txs for the 318 surviving rounds without re-fetching rawtxs (got {})",
			state.lock().unwrap().rawtx_calls);

		// Steady growing block 323 after recovery skips `coin_old` and all 318 final rounds with 0 final-round rawtx calls.
		{
			let mut s = state.lock().unwrap();
			s.tip_height = 323;
			s.tip_hash = hash323_fork;
			s.finalized_height = 323;
			s.blocks.insert(323, hash323_fork);
			s.rawtx_calls = 0;
			s.rawtx_asked.clear();
		}
		w.chain.still_gap();
		let bal_323 = crate::arca::command::run(&mut w, "balance", &json!({})).unwrap();
		assert_eq!(bal_323["start"]["recheck"]["read_again"], json!(1), "only pending coin_reorg is read again");
		assert_eq!(bal_323["start"]["recheck"]["rounds_final_skipped"], json!(318));
		{
			let s = state.lock().unwrap();
			// What is still out of the chain (the coin's base, round 319) with
			// what each spends, and the base of the coin round 320 gave back.
			let round_319: Transaction = elements::encode::deserialize(&w.store.tx(&round_by_height[&319]).unwrap().unwrap()).unwrap();
			let mut due: BTreeSet<String> = BTreeSet::from([coin_spent_tx.txid().to_string()]);
			for t in [&coin_reorg_tx, &round_319] {
				due.insert(t.txid().to_string());
				due.insert(t.input[0].previous_output.txid.to_string());
			}
			println!("new block after the stall: {} getrawtransaction", s.rawtx_calls);
			assert!(s.rawtx_asked.iter().all(|t| due.contains(t)), "{:?} read, {:?} due", s.rawtx_asked, due);
			assert!(s.rawtx_calls <= 7, "{} getrawtransaction", s.rawtx_calls);
		}

		stop.store(true, Ordering::Relaxed);
		let _ = std::net::TcpStream::connect(addr);
		let _ = server.join();
		drop(w);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A re-check whose reads straddle two branches of the chain records none
	/// of them: not when the node came back to the tip the pass started at
	/// (the same tip at both ends of it), nor when it stayed on the other
	/// branch. The final rounds, the tip they were final at and the finality
	/// baseline stay the last complete re-check's, and no final round is
	/// anchored to a tip the pass did not end on.
	#[test]
	fn mixed_view_recheck_records_no_final_round_nor_baseline() {
		use super::super::chain::ForkNode;

		let _serial = super::super::chain::gap_serial();
		let dir = bare_wallet("mixed-view-recheck");
		// Heights 0 and 1 shared, then 2a..=4a and 2b..=5b, every block certified.
		let node = ForkNode::start(4, 5, false);
		Store::open(&dir.join(DB_FILE)).unwrap().set_meta("node_url", &node.url).unwrap();
		let mut w = Wallet::open(&dir).unwrap();
		w.chain = super::super::chain::ChainSource::new(&node.url, None, None, None).held_still();
		let (round_a, round_b) = (node.a[2].txid.to_string(), node.b[3].txid.to_string());
		let release = |w: &Wallet, pid: &str, b: &super::super::chain::ForkBlock| {
			let id = b.txid.to_string();
			w.store.put_tx(&id, &elements::encode::serialize(&b.tx), "round").unwrap();
			w.store.put_participation(pid, "{}", "[]", "[]").unwrap();
			w.store.set_participation(pid, "released", None, Some(&id)).unwrap();
			w.store.set_participation_news_expiry(pid, 1_900_000_000).unwrap();
		};
		let baseline = |w: &Wallet| -> Vec<Option<String>> {
			["tip_height", "tip_hash", "tip_anchors", TIP_FINALITY_MODE, TIP_FINAL_REF, ROUND_BLOCK_TIP, ANCHORED_ROUND_TIP]
				.iter().map(|k| w.store.meta(k).unwrap()).collect()
		};
		let recheck = |w: &mut Wallet| {
			w.chain.new_command();
			w.recheck().unwrap()
		};

		// A complete pass on branch a.
		release(&w, "p-a", &node.a[2]);
		recheck(&mut w);
		assert!(w.store.is_final_round(&round_a).unwrap(), "final on branch a");
		assert_eq!(w.store.located_rounds().unwrap(), BTreeSet::from([round_a.clone()]));
		assert!(w.tip_rechecked().unwrap().is_some());
		let kept = baseline(&w);
		assert_eq!(kept[1].as_deref(), Some(node.a[4].hash.to_string().as_str()));

		// a -> b -> a: the node is on b just while the pass reads round b.
		release(&w, "p-b", &node.b[3]);
		node.then_at("getrawtransaction", &node.b);
		node.then_at("getblockchaininfo", &node.a);
		recheck(&mut w);
		assert!(node.settled(), "the node was on b and came back");
		assert!(!w.store.is_final_round(&round_b).unwrap(), "read final on b only");
		assert!(w.store.is_final_round(&round_a).unwrap());
		assert_eq!(w.store.located_rounds().unwrap(), BTreeSet::from([round_a.clone()]), "round b is not located on a");
		assert_eq!(baseline(&w), kept, "the last complete pass's baseline stands whole");
		assert!(w.rechecked_at.borrow().is_none(), "the next command runs a complete pass");

		// The next pass, all on a, reads round b as it is there.
		recheck(&mut w);
		assert!(!w.store.is_final_round(&round_b).unwrap());
		assert!(w.tip_rechecked().unwrap().is_some());

		// a -> b, from the start of a pass: final rounds not located yet are
		// not anchored, and nothing of b is recorded under a's tip.
		w.store.clear_round_blocks().unwrap();
		let kept = baseline(&w);
		assert!(w.store.has_untracked_final_rounds().unwrap());
		node.then_after("getblockchaininfo", &node.b);
		recheck(&mut w);
		assert!(node.settled());
		assert!(!w.store.has_anchored_rounds().unwrap(), "no final round is anchored by a mixed pass");
		assert!(w.store.is_final_round(&round_a).unwrap() && !w.store.is_final_round(&round_b).unwrap());
		assert_eq!(baseline(&w), kept);
		assert!(w.rechecked_at.borrow().is_none());

		// All on b: the reorganisation is seen from a's baseline.
		let res = recheck(&mut w);
		assert_eq!(res["reorganised"], json!(true));
		assert!(!w.store.is_final_round(&round_a).unwrap() && w.store.is_final_round(&round_b).unwrap());
		assert_eq!(w.store.located_rounds().unwrap(), BTreeSet::from([round_b]));
		assert_eq!(baseline(&w)[1].as_deref(), Some(node.b[5].hash.to_string().as_str()));

		drop(w);
		let _ = std::fs::remove_dir_all(&dir);
	}

	/// A complete pass at 4a, then one at 5a whose round is read while the node
	/// is on b for a moment: the tip is 5a at both ends of it, and not the
	/// stored baseline's. With `grown`, the chain has only grown between the
	/// two; without, the anchor word changed, and the pass reads every round
	/// again. The wallet's store is as the first pass left it.
	fn mixed_pass_on_a_new_tip_records_nothing(name: &str, grown: bool) {
		use super::super::chain::{ForkBlock, ForkNode};

		let _serial = super::super::chain::gap_serial();
		let dir = bare_wallet(name);
		let node = ForkNode::start(5, 5, false);
		node.follow(&node.a[..=4]);
		Store::open(&dir.join(DB_FILE)).unwrap().set_meta("node_url", &node.url).unwrap();
		let mut w = Wallet::open(&dir).unwrap();
		w.chain = super::super::chain::ChainSource::new(&node.url, None, None, None).held_still();
		let release = |w: &Wallet, pid: &str, b: &ForkBlock| {
			let id = b.txid.to_string();
			w.store.put_tx(&id, &elements::encode::serialize(&b.tx), "round").unwrap();
			w.store.put_participation(pid, "{}", "[]", "[]").unwrap();
			w.store.set_participation(pid, "released", None, Some(&id)).unwrap();
			w.store.set_participation_news_expiry(pid, 1_900_000_000).unwrap();
			id
		};

		let round_a = release(&w, "p-a", &node.a[2]);
		w.chain.new_command();
		w.recheck().unwrap();
		assert!(w.store.is_final_round(&round_a).unwrap());
		assert_eq!(w.store.meta("tip_hash").unwrap(), Some(node.a[4].hash.to_string()));
		if !grown {
			w.store.set_meta("tip_anchors", "another anchor word").unwrap();
		}
		let baseline = |w: &Wallet| -> Vec<Option<String>> {
			["tip_height", "tip_hash", "tip_anchors", TIP_FINALITY_MODE, TIP_FINAL_REF, ROUND_BLOCK_TIP, ANCHORED_ROUND_TIP]
				.iter().map(|k| w.store.meta(k).unwrap()).collect()
		};
		let kept = baseline(&w);

		let round_b = release(&w, "p-b", &node.b[3]);
		node.follow(&node.a);
		node.then_at("getrawtransaction", &node.b);
		node.then_at("getblockchaininfo", &node.a);
		w.chain.new_command();
		let res = w.recheck().unwrap();
		assert!(node.settled(), "the node was on b and came back");
		assert_eq!(res["tip"]["hash"], json!(node.a[5].hash.to_string()), "the pass ran at 5a");
		assert_eq!(res["reorganised"], json!(false));
		assert_eq!(res["read_again"] != json!("all"), grown);
		assert!(w.store.is_final_round(&round_a).unwrap(), "the final rounds are not replaced");
		assert!(!w.store.is_final_round(&round_b).unwrap());
		assert_eq!(w.store.meta("tip_hash").unwrap(), Some(node.a[4].hash.to_string()), "the baseline stays at 4a");
		assert_eq!(baseline(&w), kept);
		assert_eq!(w.store.located_rounds().unwrap(), BTreeSet::from([round_a.clone()]));
		assert!(w.rechecked_at.borrow().is_none(), "the next command runs a complete pass");

		// The next pass, all on a, moves the baseline.
		w.chain.new_command();
		w.recheck().unwrap();
		assert_eq!(w.store.meta("tip_hash").unwrap(), Some(node.a[5].hash.to_string()));
		assert!(w.store.is_final_round(&round_a).unwrap() && !w.store.is_final_round(&round_b).unwrap());

		drop(w);
		let _ = std::fs::remove_dir_all(&dir);
	}

	#[test]
	fn mixed_view_recheck_on_a_grown_chain_keeps_the_baseline_tip() {
		mixed_pass_on_a_new_tip_records_nothing("mixed-view-grown", true);
	}

	#[test]
	fn mixed_view_recheck_not_grown_does_not_replace_final_rounds() {
		mixed_pass_on_a_new_tip_records_nothing("mixed-view-not-grown", false);
	}
}
