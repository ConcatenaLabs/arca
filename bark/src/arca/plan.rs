//! Offline refresh: a plan the wallet pre-signs so that the operator
//! refreshes a coin in later rounds while the wallet stays closed
//! ([`arca_covenant::plan`]).
//!
//! A plan covers one coin of a round and 1 to [`MAX_STEPS`] steps, one per
//! expiry the wallet will be away for. For each step the wallet draws an owner
//! nonce, so the new leaf's key comes from the mnemonic, derives the preimage
//! its entry is locked to from that key and nonce (a restore derives it
//! again), names a fresh on-chain address of its own for the refund's output
//! 0, and signs: the coin's attestation over the plan's id, each new key's
//! proof, both halves of every refund (each pays the wallet the step's value at
//! that address whenever the operator uses it), and each new key's binding to
//! the mailbox key. The operator quotes the plan first: its operator nonces,
//! the fee of each step (the refresh fee in the coin's free window, where the
//! wallet pays nothing unless the user raises its bound for the command), the
//! refund's margin and the script its own share pays to.
//!
//! The wallet takes the operator's word for nothing it can check. At each
//! `sync` it reads each plan's status and takes up each step whose round is
//! final: it rebuilds the step's leaf from the record the status serves,
//! validates it against the round, checks it is the leaf the plan names, signs
//! its unroll authorisations, hands them over, keeps the leaf as a coin of its
//! own, and only then marks the coin the step gave up spent. A step not taken
//! up leaves that coin the wallet's (D41). A plan the operator stopped is
//! cancelled, so the coin's batch is released as any other; the coin is the
//! wallet's to refresh or take home.
//!
//! A wallet restored from its mnemonic keeps a plan the operator serves only
//! once it checks the wallet made it ([`Wallet::check_restored_plan`]): the
//! plan holds 1 to [`MAX_STEPS`] well-formed steps from its coin's value
//! ([`check_steps`]), the id served is the id of the coin and steps served,
//! and while the wallet holds that coin, its asset and value are the plan's
//! and the plan's attestation is the signature of the coin's own key (the key
//! the mnemonic derives from the coin's owner nonce) over that id. A coin it
//! does not hold yet is checked so as soon as it does, before the operator is
//! asked anything ([`Wallet::check_restored_plans`]), and before its plan
//! gives it up; until then the plan names it neither planned nor current, and
//! it is the wallet's as any coin. So an operator that grafts a real step of
//! another plan onto a coin of the wallet's makes the wallet mark nothing
//! spent, and holds none of its coins back.
//!
//! A coin a plan names is paid out of round by no wallet: its refund halves
//! are valid while its script is unspent, and with one the operator alone
//! could void a reassignment of it. The wallet gives it up in a round first
//! ([`Wallet::plan_release`]), for a leaf no plan names, which ends its plan.
//!
//! The schedule names, for each plan, the date until which it covers the coin
//! at the earliest, if the operator applies it ([`covered_until`]): each step
//! runs no earlier than five days before its coin's first expiry, and each new
//! batch expires no sooner than the acceptance horizon after its round. The
//! wallet must sync before the last coin's refresh window, which is when
//! `next_sync_at` names for it. The operator applies the plan: one that applies
//! no step, or applies one early, and sweeps the coin owes it back, less the
//! late-refresh fee, as it owes any coin it sweeps ([`super::owed`]); only an
//! operator that turns against its holders keeps it.
//! What the wallet hands over gives it nothing more.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;

use elements::hashes::{sha256, Hash, HashEngine};
use elements::{AssetId, Script, Txid};
use serde_json::{json, Value};

use arca_covenant::plan::{check_steps, key_proof_digest, plan_id, Plan, PlanStep, MAX_STEPS};
use arca_covenant::sign::verify_digest;
use arca_covenant::{CoinRecord, LeafId, MedianTime, RelativeTime, WalletPolicy};
use elements::secp256k1_zkp::schnorr::Signature;
use elements::secp256k1_zkp::XOnlyPublicKey;

use super::chain::{hex, unhex, unhex32};
use super::client::mailbox_binding_digest;
use super::keys::{p2wpkh, RECEIVE};
use super::round::{fee_within, LeafTerms, NewRecord, FREE_WINDOW};
use super::store::CoinRow;
use super::wallet::{amount, sign, Wallet};
use super::{Error, DEFAULT_MAX_FEE_PPM};

/// The tag of the hash a step's preimage is: `SHA256(T ‖ secret(A) ‖ nonce)`.
pub const PREIMAGE_TAG: &[u8] = b"Arca/plan-preimage";
/// The tag of the digest a coin's owner signs to ask for a quote.
pub const QUOTE_TAG: &[u8] = b"Arca/plan-quote";
/// The tag of the digest the mailbox key signs to cancel a plan.
pub const CANCEL_TAG: &[u8] = b"Arca/plan-cancel";

/// How long before a coin's first expiry a step runs at the earliest: the
/// start of its free window.
pub const STEP_FROM: u32 = WalletPolicy::EXIT_DEADLINE + FREE_WINDOW;

/// The steps a plan holds unless the user names another number: two
/// expiries.
pub const DEFAULT_STEPS: usize = 2;

fn tagged(tag: &[u8]) -> sha256::HashEngine {
	let t = sha256::Hash::hash(tag);
	let mut e = sha256::Hash::engine();
	e.input(t.as_byte_array());
	e.input(t.as_byte_array());
	e
}

/// What a coin's owner signs to ask for a quote: the server's
/// (`server::plans::quote_digest`).
pub fn quote_digest(chain: &arca_covenant::Chain, operator: &elements::secp256k1_zkp::XOnlyPublicKey, coin: &LeafId,
	owner_nonces: &[[u8; 32]], exit_delay: RelativeTime) -> [u8; 32]
{
	let mut e = tagged(QUOTE_TAG);
	e.input(&chain.genesis_bytes());
	e.input(&operator.serialize());
	e.input(&coin.0);
	e.input(&[owner_nonces.len() as u8]);
	for n in owner_nonces {
		e.input(n);
	}
	e.input(&exit_delay.units().to_le_bytes());
	sha256::Hash::from_engine(e).to_byte_array()
}

/// What the plan's mailbox key signs to cancel it: the server's
/// (`server::plans::cancel_digest`).
pub fn cancel_digest(chain: &arca_covenant::Chain, operator: &elements::secp256k1_zkp::XOnlyPublicKey, plan: &[u8; 32]) -> [u8; 32] {
	let mut e = tagged(CANCEL_TAG);
	e.input(&chain.genesis_bytes());
	e.input(&operator.serialize());
	e.input(plan);
	sha256::Hash::from_engine(e).to_byte_array()
}

/// The earliest a coin whose first expiry is `expiry` can still be covered
/// after `steps` steps: each step runs no earlier than [`STEP_FROM`] before
/// its coin's expiry, and each new batch expires no sooner than the
/// acceptance horizon after its round. The last coin's first expiry.
pub fn last_expiry(expiry: u32, steps: usize) -> u32 {
	let gain = WalletPolicy::DEFAULT_HORIZON.saturating_sub(STEP_FROM);
	expiry.saturating_add(gain.saturating_mul(steps as u32))
}

/// The date until which a plan of `steps` steps from a coin whose first
/// expiry is `expiry` covers it at the earliest: its last coin's exit
/// deadline.
pub fn covered_until(expiry: u32, steps: usize) -> u32 {
	last_expiry(expiry, steps).saturating_sub(WalletPolicy::EXIT_DEADLINE)
}

/// How near its step window a coin must be before `care` plans it: a coin
/// whose first step could run within this time of now. A younger coin stays
/// free to spend out of round (a coin a plan names is not), and is planned at
/// the first `care` once it comes this near. The gap this leaves, in plain
/// words: a wallet closed within a coin's first two weeks or so and kept
/// closed through that coin's step window can find the coin swept, as any
/// holder who stays away past an expiry can, and claims it back, less the
/// late-refresh fee, at its next sync ([`super::owed`]).
pub const PLAN_WITHIN: u32 = 10 * 86_400;

/// The planning reach that plans every leaf of a round at the first `care`
/// after it is made, whatever its expiry: `care`'s `plan_within` for a wallet
/// that pays its planned coins through [`Wallet::plan_release`].
pub const PLAN_EVERY_ROUND_LEAF: u32 = u32::MAX;

/// The fee bound `care` plans under when the caller names none: 2,000
/// parts per million of a coin for each step. A step in its coin's free
/// window costs nothing; the bound only lets a plan through when the
/// operator asks a small fee there.
pub const CARE_MAX_FEE_PPM: u64 = 2_000;

/// How long `care` leaves unplanned a leaf [`Wallet::plan_release`] made:
/// the day its holder has to pay or trade it out of round.
pub const RELEASE_HOLD: u32 = 86_400;

/// The wallet's record of the leaves [`Wallet::plan_release`] made, by owner
/// nonce, each with the median time until which `care` leaves it unplanned.
const RELEASED: &str = "plan_released";

/// What [`Wallet::plan_release`] says.
const RELEASE_NOTE: &str = "each coin is given up in the next round of its asset for a new leaf of the wallet's, named by no plan; \
	its plan ends once that round is final and the forfeit handed over at sync, and stands as it was should the round never complete. \
	The new leaf is paid or traded out of round like any coin";

/// The date by which the wallet must sync for a plan of `steps` steps from a
/// coin whose first expiry is `expiry`: the start of the last coin's refresh
/// window at the earliest.
pub fn sync_by(expiry: u32, steps: usize) -> u32 {
	last_expiry(expiry, steps).saturating_sub(STEP_FROM)
}

/// Whether `c` is a coin of a supervised asset: a landing leaf, or a
/// coin whose record lands as one.
fn supervised(c: &CoinRow) -> bool {
	CoinRecord::from_bytes(&c.record).ok().and_then(|r| r.landing()).is_some()
}

impl Wallet {
	/// The preimage of step `nonce`'s entry: `SHA256(T ‖ secret(A) ‖ nonce)`,
	/// `A` the key the mnemonic derives from the nonce: a restore derives it
	/// again.
	pub(crate) fn plan_preimage(&self, nonce: &[u8; 32]) -> Result<[u8; 32], Error> {
		let key = self.keys.leaf(nonce)?;
		let mut e = sha256::Hash::engine();
		e.input(PREIMAGE_TAG);
		e.input(&key.secret_bytes());
		e.input(nonce);
		Ok(sha256::Hash::from_engine(e).to_byte_array())
	}

	/// The plans the wallet holds, each `(id, coin, body, state, status)`;
	/// not one restored from what the operator served that the wallet found
	/// it never made ([`Self::check_restored_plan`]).
	fn plan_rows(&self) -> Result<Vec<(String, String, Value, String, Value)>, Error> {
		let mut out = vec![];
		for (id, coin, body, state, status) in self.store.plans()? {
			let body: Value = serde_json::from_str(&body).map_err(|e| Error::Store(format!("plan {}: {}", id, e)))?;
			if body.get("refused").is_some() {
				continue;
			}
			let status = status.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null);
			out.push((id, coin, body, state, status));
		}
		Ok(out)
	}

	/// Every coin a plan names (the coin it starts from, and each leaf a step
	/// made), whatever the plan's state: each carries refund halves the
	/// wallet signed, valid while its script is unspent.
	///
	/// A restored plan not yet checked against the coin it starts from
	/// ([`Self::unchecked`]) names only the leaves of the steps the wallet
	/// took up: the operator served it, and until the wallet has checked it
	/// made the plan from that coin, the coin is the wallet's as any other.
	pub(crate) fn planned_coins(&self) -> Result<HashSet<String>, Error> {
		let mut out = HashSet::new();
		for (_, coin, body, _, _) in self.plan_rows()? {
			if !Self::unchecked(&body) {
				out.insert(coin);
			}
			for s in body["steps"].as_array().into_iter().flatten() {
				if let Some(l) = s["leaf_id"].as_str() {
					out.insert(l.to_string());
				}
			}
		}
		Ok(out)
	}

	/// The refusal of a payment of `asset` that the coins it may spend leave
	/// `short` atoms short of: [`Error::Planned`] naming the fewest current
	/// coins of open or stopped plans of the wallet's, live in `asset` and
	/// largest first, whose values make up `short`, when they do; `None` when
	/// they do not. A released coin comes back as a new leaf less its refresh
	/// fee (none in its free window) and its own margins, so a payment asked
	/// again after the release can still fall short by those, and is refused
	/// again naming the next coin.
	pub(crate) fn short_of_plans(&self, asset: AssetId, short: u64, refused: &str) -> Result<Option<Error>, Error> {
		let mut current: HashSet<String> = HashSet::new();
		for (_, coin, body, state, _) in self.plan_rows()? {
			if state == "open" || state == "stopped" {
				current.extend(Self::named_current(&coin, &body));
			}
		}
		let mut held: Vec<(String, u64)> = self.store.coins_in("live")?.into_iter()
			.filter(|c| c.asset == asset.to_string() && current.contains(&c.leaf_id))
			.map(|c| (c.leaf_id, c.value)).collect();
		held.sort_by_key(|(id, v)| (std::cmp::Reverse(*v), id.clone()));
		let total: u64 = held.iter().map(|(_, v)| v).sum();
		if total == 0 || total < short {
			return Ok(None);
		}
		let (mut release, mut sum) = (vec![], 0u64);
		for (id, v) in held {
			if sum >= short && !release.is_empty() {
				break;
			}
			sum = sum.saturating_add(v);
			release.push(id);
		}
		let message = format!("{}; {} more is in coins an offline-refresh plan names, which carry refund halves the wallet signed and are \
			paid out of round only once given up in a round for a leaf no plan names ({}, which ends the coin's plan): releasing {} of them \
			covers it", refused, total, self.spelling.say("{plan_release}"), release.len());
		Ok(Some(Error::Planned { asset: asset.to_string(), release, message }))
	}

	/// [`Self::short_of_plans`], falling back to [`Self::in_channel`] when
	/// plans cannot make up `short`.
	pub(crate) fn short_of(&self, asset: AssetId, short: u64, refused: String) -> Result<Error, Error> {
		if let Some(e) = self.short_of_plans(asset, short, &refused)? {
			return Ok(e);
		}
		self.in_channel(asset, short, refused)
	}

	/// The refusal of a payment of `asset` its spendable coins fall `short`
	/// atoms short of, when the plans cannot make it up: [`Error::InChannel`]
	/// naming the fewest live channel leaves of the asset, the wallet's side
	/// largest first, whose sides together cover `short` (a transfer never
	/// spends a channel leaf, which pays only by its channel's states, and
	/// closing one into a round gives its side back as a leaf of the
	/// wallet's own). When all of them together fall short too, it names
	/// them all: closing them still raises the most the wallet can send,
	/// and a payment asked again after the round is refused with what its
	/// coins then allow. `refused` as it is when the wallet has no side in
	/// a channel of the asset.
	pub(crate) fn in_channel(&self, asset: AssetId, short: u64, refused: String) -> Result<Error, Error> {
		let mut held: Vec<(String, u64)> = vec![];
		for c in self.store.coins_in("live")? {
			if c.asset != asset.to_string() {
				continue;
			}
			if let Some(side) = self.channel_worth(&c)? {
				if side > 0 {
					held.push((c.leaf_id.clone(), side));
				}
			}
		}
		held.sort_by_key(|(id, v)| (std::cmp::Reverse(*v), id.clone()));
		let total: u64 = held.iter().map(|(_, v)| v).sum();
		if total == 0 {
			return Ok(Error::Refused(refused));
		}
		if total < short {
			let close: Vec<String> = held.into_iter().map(|(id, _)| id).collect();
			let side = total;
			let message = format!("{}; {} more is the wallet's side of its channels in the asset, which a transfer does not spend, and does not cover it all: closing the {} of them into the next round (a quote and a participation with each channel leaf) gives that side back as leaves of the wallet's own, less the round's fee, which raises the most it can send",
				refused, total, close.len());
			return Ok(Error::InChannel { asset: asset.to_string(), close, side, most: None, fee: None, message });
		}
		let (mut close, mut sum) = (vec![], 0u64);
		for (id, v) in held {
			if sum >= short && !close.is_empty() {
				break;
			}
			sum = sum.saturating_add(v);
			close.push(id);
		}
		let message = format!("{}; {} more is the wallet's side of its channels in the asset, which a transfer does not spend: closing {} \
			of them into the next round (a quote and a participation with the channel leaf) gives that side back as a leaf of the \
			wallet's own, which covers it less the round's fee", refused, total, close.len());
		Ok(Error::InChannel { asset: asset.to_string(), close, side: sum, most: None, fee: None, message })
	}

	/// The current coin of each plan that is open: the coin its next step
	/// gives up, with the plan's id and the date the wallet must sync by. Not
	/// the coin a restored plan not yet checked against it starts from
	/// ([`Self::named_current`]).
	pub(crate) fn plan_currents(&self) -> Result<Vec<(String, String, u32)>, Error> {
		let mut out = vec![];
		for (id, coin, body, state, _) in self.plan_rows()? {
			if state != "open" {
				continue;
			}
			let Some(current) = Self::named_current(&coin, &body) else { continue };
			out.push((id, current, body["sync_by"].as_u64().unwrap_or(0) as u32));
		}
		Ok(out)
	}

	/// Whether `body` is a plan restored from what the operator served that
	/// the wallet has not yet checked against the coin it starts from
	/// ([`Self::check_restored_plan`]).
	fn unchecked(body: &Value) -> bool {
		body["restored"].as_bool() == Some(true) && body["first_checked"].as_bool() != Some(true)
	}

	/// The coin the plan `body` from `coin` stands on ([`Self::current_coin`]),
	/// as a coin the plan holds: `None` while that is the coin a restored
	/// plan starts from and the wallet has not yet checked it made the plan
	/// from it ([`Self::unchecked`]). Such a coin stays the wallet's to spend,
	/// refresh or take home by its own dates.
	fn named_current(coin: &str, body: &Value) -> Option<String> {
		let current = Self::current_coin(coin, body);
		(!(Self::unchecked(body) && current == coin)).then_some(current)
	}

	/// The coins a plan may start from: live leaves of a round, `vtxo-1`,
	/// named by no plan, all of them or those of `asset`. A `vtxo-2` leaf is
	/// refreshed by `sync` in its window instead.
	fn plannable(&self, asset: Option<AssetId>) -> Result<Vec<CoinRow>, Error> {
		let named = self.planned_coins()?;
		let mut out = vec![];
		for c in self.store.coins_in("live")? {
			if named.contains(&c.leaf_id) || asset.is_some_and(|a| c.asset != a.to_string()) {
				continue;
			}
			// A supervised asset's leaf (a landing leaf) is not planned: its
			// operator runs no plans for it, and `sync` refreshes it. Nor is
			// a channel leaf (`channel-1`): `care` closes a channel into a
			// round once its expiry is within reach, for a plain leaf a plan
			// starts from; nor a `vtxo-2` leaf: a step's refund spends it
			// beside its new leaf, which its pair would have to name, and
			// `sync` refreshes it. A plain leaf of a tree or of an
			// accumulator batch is.
			match CoinRecord::from_bytes(&c.record) {
				Ok(CoinRecord::Leaf { record, .. }) if record.htlc.is_none() && record.order.is_none() && record.landing.is_none()
					&& record.channel.is_none() && record.template == arca_covenant::Template::Vtxo1 => out.push(c),
				Ok(CoinRecord::Accumulator { record, .. }) if record.htlc.is_none() && record.order.is_none() && record.landing.is_none()
					=> out.push(c),
				_ => {},
			}
		}
		Ok(out)
	}

	/// The coins `coins` names, or every coin a plan may start from.
	fn plan_coins(&self, coins: &[String]) -> Result<Vec<CoinRow>, Error> {
		if coins.is_empty() {
			let all = self.plannable(None)?;
			if all.is_empty() {
				return Err(Error::Refused("the wallet holds no live coin of a round that no plan names: a plan starts from a coin of a \
					round, so refresh a board or a received coin in a round first".into()));
			}
			return Ok(all);
		}
		let ok = self.plannable(None)?;
		if let Some(l) = coins.iter().find(|l| self.store.coin(l).ok().flatten().is_some_and(|c| supervised(&c))) {
			return Err(Error::Refused(format!("coin {} is of a supervised asset, whose operator runs no plans for it: `sync` refreshes it \
				in its window, so keep syncing while the wallet holds it", l)));
		}
		coins.iter().map(|l| ok.iter().find(|c| &c.leaf_id == l).cloned().ok_or_else(|| Error::Refused(format!(
			"coin {} is no live coin of a round that no plan names: a plan starts from a coin of a round, so refresh a board or a received \
			coin in a round first", l)))).collect()
	}

	/// What the operator would charge for a plan of `steps` steps from each
	/// coin of `coins` (every coin a plan may start from when empty), and the
	/// dates it would cover each coin until at the earliest, checked against
	/// the wallet's bound; nothing is signed or kept. Each quote draws the
	/// operator's nonces, which a later `plan` does not reuse.
	pub fn plan_quote(&mut self, coins: &[String], steps: usize, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		let rows = self.plan_coins(coins)?;
		let mut out = vec![];
		for c in rows {
			let nonces: Vec<[u8; 32]> = (0..steps).map(|_| self.keys.owner_nonce()).collect::<Result<_, _>>()?;
			let q = self.quote_plan(&c, &nonces)?;
			out.push(self.quote_json(&c, &q, steps, max_fee_ppm)?);
		}
		Ok(json!({"plans": out, "note": PLAN_NOTE}))
	}

	fn quote_plan(&mut self, c: &CoinRow, nonces: &[[u8; 32]]) -> Result<Value, Error> {
		if nonces.is_empty() || nonces.len() > MAX_STEPS {
			return Err(Error::Refused(format!("a plan holds 1 to {} steps, one per expiry the wallet will be away for", MAX_STEPS)));
		}
		self.server_info()?;
		let key = self.coin_key(&c.owner_nonce)?;
		let coin = LeafId::from_str(&c.leaf_id).map_err(|e| Error::Parse(e.to_string()))?;
		let digest = quote_digest(&self.genesis, &self.operator, &coin, nonces, self.exit_delay());
		let q = self.server.post("plan_quote", &json!({"coin": c.leaf_id, "owner_nonces": nonces.iter().map(|n| hex(n)).collect::<Vec<_>>(),
			"exit_delay_units": self.exit_delay().units(), "attestation": hex(sign(&key, &digest).as_ref())}))?;
		if q["coin"].as_str() != Some(c.leaf_id.as_str()) || q["asset"].as_str() != Some(c.asset.as_str())
			|| amount(&q["value"], "value")? != c.value || q["steps"].as_array().map(|s| s.len()) != Some(nonces.len())
		{
			return Err(Error::Refused(format!("the operator quotes another coin, value or number of steps than the wallet asked for: {}", q)));
		}
		Ok(q)
	}

	fn quote_json(&self, c: &CoinRow, q: &Value, steps: usize, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		let fees: Vec<u64> = q["steps"].as_array().into_iter().flatten().map(|s| amount(&s["fee"], "fee")).collect::<Result<_, _>>()?;
		let fee: u64 = fees.iter().sum();
		let bound = max_fee_ppm.unwrap_or(DEFAULT_MAX_FEE_PPM);
		let within = fees.iter().all(|f| *f == 0 || (max_fee_ppm.is_some() && fee_within(*f, c.value, bound)));
		Ok(json!({"coin": c.leaf_id, "asset": c.asset, "value": c.value.to_string(), "expiry": c.expiry, "steps": steps,
			"fees": fees.iter().map(|f| f.to_string()).collect::<Vec<_>>(), "fee": fee.to_string(), "within_bound": within,
			"covered_until": covered_until(c.expiry, steps), "sync_by": sync_by(c.expiry, steps), "earliest_step": q["earliest"]}))
	}

	/// Makes a plan of `steps` steps (1 to [`MAX_STEPS`]) from each coin of
	/// `coins`, every coin a plan may start from when empty: quoted, signed and
	/// handed to the operator, kept. A step's fee is refused above the
	/// wallet's bound, and any fee at all unless the user raises the bound
	/// for this command: a step runs in its coin's free window, where a
	/// refresh costs nothing.
	pub fn plan(&mut self, coins: &[String], steps: usize, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		let rows = self.plan_coins(coins)?;
		let mut out = vec![];
		for c in rows {
			out.push(match self.make_plan(&c, steps, max_fee_ppm) {
				Ok(v) => v,
				Err(e) => json!({"coin": c.leaf_id, "error": e.to_string()}),
			});
		}
		Ok(json!({"plans": out, "note": PLAN_NOTE}))
	}

	fn make_plan(&mut self, c: &CoinRow, steps: usize, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		// The coin's leaf, of a tree or of an accumulator batch: its policy,
		// owner key, salt and exit delay.
		let (first, owner, salt, exit_delay) = match CoinRecord::from_bytes(&c.record).map_err(|e| Error::Store(e.to_string()))? {
			CoinRecord::Leaf { record, .. } => (record.leaf(), record.owner, record.salt(), record.exit_delay),
			CoinRecord::Accumulator { record, .. } => (record.leaf(), record.owner, record.salt(), record.exit_delay),
			_ => return Err(Error::Refused(format!("coin {} is not a leaf of a round", c.leaf_id))),
		};
		let key = self.coin_key(&c.owner_nonce)?;
		let mailbox = self.keys.mailbox()?;
		let nonces: Vec<[u8; 32]> = (0..steps).map(|_| self.keys.owner_nonce()).collect::<Result<_, _>>()?;
		let keys: Vec<elements::secp256k1_zkp::Keypair> = nonces.iter().map(|n| self.keys.leaf(n)).collect::<Result<_, _>>()?;
		let q = self.quote_plan(c, &nonces)?;
		let shown = self.quote_json(c, &q, steps, max_fee_ppm)?;
		if shown["within_bound"] != json!(true) {
			return Err(Error::Refused(format!("the operator asks a fee of {} for the plan of coin {} ({:?} by step): a step runs in its \
				coin's free window, where a refresh costs nothing, so the wallet pays nothing unless the bound is raised for this command \
				(--max-fee-ppm), and never more than that bound", shown["fee"], c.leaf_id, shown["fees"])));
		}
		let op_script = Script::from(unhex(q["operator_script"].as_str().unwrap_or(""))?);
		let coin = LeafId::from_str(&c.leaf_id).map_err(|e| Error::Parse(e.to_string()))?;
		let asset = AssetId::from_str(&c.asset).map_err(|e| Error::Parse(e.to_string()))?;
		let mut plan_steps = Vec::with_capacity(steps);
		let mut indices = vec![];
		let mut preimages = vec![];
		let mut value = c.value;
		for (j, (n, k)) in nonces.iter().zip(&keys).enumerate() {
			let s = &q["steps"][j];
			let fee = amount(&s["fee"], "fee")?;
			value = value.checked_sub(fee).ok_or_else(|| Error::Refused("the operator's fees exceed the coin".into()))?;
			let index = self.store.take_index(RECEIVE)?;
			let holder = p2wpkh(&self.keys.onchain(RECEIVE, index)?);
			let preimage = self.plan_preimage(n)?;
			plan_steps.push(PlanStep {
				value, fee, owner: k.x_only_public_key().0, owner_nonce: *n,
				operator_nonce: unhex32(s["operator_nonce"].as_str().unwrap_or(""))?,
				exit_delay: self.exit_delay(), unlock_hash: sha256::Hash::hash(&preimage).to_byte_array(),
				holder_script: holder, operator_script: op_script.clone(), margin: amount(&s["margin"], "margin")?,
			});
			indices.push(index);
			preimages.push(preimage);
		}
		let plan = Plan { chain: self.genesis, operator: self.operator, coin, first, asset, value: c.value, steps: plan_steps };
		plan.check().map_err(|e| Error::Refused(format!("the plan: {}", e)))?;
		let id = plan.id();
		let kd = key_proof_digest(&id);
		let mut body_steps = vec![];
		let mut kept_steps = vec![];
		for (j, s) in plan.steps.iter().enumerate() {
			let rf = plan.refund(j + 1).expect("checked");
			let old_key = if j == 0 { &key } else { &keys[j - 1] };
			let old = rf.old_message().map_err(|e| Error::Refused(e.to_string()))?;
			let new = rf.new_message().map_err(|e| Error::Refused(e.to_string()))?;
			let md = mailbox_binding_digest(&self.genesis, &self.operator, &s.owner, &mailbox.x_only_public_key().0);
			body_steps.push(json!({
				"value": s.value.to_string(), "fee": s.fee.to_string(), "owner": hex(&s.owner.serialize()), "owner_nonce": hex(&s.owner_nonce),
				"operator_nonce": hex(&s.operator_nonce), "exit_delay_units": s.exit_delay.units(), "unlock_hash": hex(&s.unlock_hash),
				"preimage": hex(&preimages[j]), "holder_script": hex(s.holder_script.as_bytes()),
				"operator_script": hex(s.operator_script.as_bytes()), "margin": s.margin.to_string(),
				"key_proof": hex(sign(&keys[j], &kd).as_ref()),
				"old_half": hex(sign(old_key, &old.digest).as_ref()), "new_half": hex(sign(&keys[j], &new.digest).as_ref()),
				"mailbox_proof": hex(sign(&keys[j], &md).as_ref()),
			}));
			kept_steps.push(json!({"idx": j + 1, "value": s.value.to_string(), "fee": s.fee.to_string(), "owner": hex(&s.owner.serialize()),
				"owner_nonce": hex(&s.owner_nonce), "operator_nonce": hex(&s.operator_nonce), "exit_delay_units": s.exit_delay.units(),
				"unlock_hash": hex(&s.unlock_hash), "holder_script": hex(s.holder_script.as_bytes()), "holder_index": indices[j]}));
		}
		// The keys and nonces are the wallet's before anything leaves it, so a
		// leaf a step makes is accepted under them.
		self.store.atomically(|s| {
			for (n, k) in nonces.iter().zip(&keys) {
				s.put_nonce(n, &k.x_only_public_key().0.serialize(), "plan")?;
			}
			Ok(())
		})?;
		let body = json!({"quote": q["quote"], "coin": c.leaf_id, "mailbox": hex(&mailbox.x_only_public_key().0.serialize()),
			"attestation": hex(sign(&key, &id).as_ref()), "steps": body_steps});
		let st = self.hand_over("submit_plan", &body)?;
		if st["plan_id"].as_str() != Some(hex(&id).as_str()) {
			return Err(Error::Refused(format!("the operator answers for another plan than the wallet made: {}", st)));
		}
		let kept = json!({"plan_id": hex(&id), "coin": c.leaf_id, "asset": c.asset, "value": c.value.to_string(), "expiry": c.expiry,
			"first": {"owner": hex(&owner.serialize()), "salt": hex(&salt), "exit_delay_units": exit_delay.units()},
			"steps": kept_steps, "covered_until": covered_until(c.expiry, steps), "sync_by": sync_by(c.expiry, steps),
			"made_at": self.now()?.to_consensus_u32()});
		let state = st["state"].as_str().unwrap_or("open").to_string();
		self.store.put_plan(&hex(&id), &c.leaf_id, &kept.to_string(), &state)?;
		self.store.set_plan(&hex(&id), &state, Some(&st.to_string()))?;
		Ok(json!({"plan_id": hex(&id), "coin": c.leaf_id, "state": state, "steps": steps, "covered_until": kept["covered_until"],
			"sync_by": kept["sync_by"], "fee": shown["fee"]}))
	}

	/// Every plan the wallet made or restored: its coin, its steps (each with
	/// the leaf it makes, its state and the leaf once taken up), its state, and
	/// the dates it covers the coin until at the earliest and the wallet must
	/// sync by.
	pub fn plans(&self) -> Result<Value, Error> {
		let mut out = vec![];
		for (id, coin, body, state, status) in self.plan_rows()? {
			let steps: Vec<Value> = body["steps"].as_array().cloned().unwrap_or_default().into_iter().enumerate().map(|(j, mut s)| {
				let st = &status["steps"][j];
				s["state"] = st["state"].clone();
				if !st["reason"].is_null() {
					s["reason"] = st["reason"].clone();
				}
				if !st["round_txid"].is_null() {
					s["round"] = st["round_txid"].clone();
				}
				s
			}).collect();
			let mut p = json!({"plan_id": id, "coin": coin, "asset": body["asset"], "value": body["value"], "state": state, "steps": steps,
				"covered_until": body["covered_until"], "sync_by": body["sync_by"]});
			if !status["reason"].is_null() {
				p["reason"] = status["reason"].clone();
			}
			out.push(p);
		}
		Ok(json!({"plans": out, "note": PLAN_NOTE}))
	}

	/// What a wallet does by itself at a sync, so that it needs no prompt:
	/// takes up every open claim under its on-chain receive keys (`scan`
	/// of them from the first, as [`Self::claim`]); cancels each open plan
	/// whose current coin has moved (spent, exited or lost, or gone from the
	/// store); and plans each live coin of a round that no plan names and
	/// whose first step could run within [`PLAN_WITHIN`], `steps` steps
	/// under the fee bound `max_fee_ppm` ([`CARE_MAX_FEE_PPM`] unless
	/// named). A live coin that is no leaf of a round (a board, or a coin
	/// received or taken up out of round) is refreshed in a round under the
	/// same bound once within that reach, and its new leaf planned later. A plan's fee is the operator's, taken from the coin in the
	/// coin's own asset; a coin the operator will not plan stays unplanned,
	/// with the operator's reason, and `sync` refreshes it while the wallet
	/// is open. One part failing stops no other; each says what it did.
	///
	/// `plan_within` widens the planning reach alone (seconds, [`PLAN_WITHIN`]
	/// unless named): a wallet that pays a planned coin through
	/// [`Self::plan_release`] when its free coins fall short names the
	/// batch lifetime or more ([`PLAN_EVERY_ROUND_LEAF`]), so every leaf of a
	/// round is planned at the first `care` after it is made and a wallet
	/// closed in a coin's first weeks keeps it. The refresh of a coin of no
	/// round keeps the reach of [`PLAN_WITHIN`], since that refresh costs a fee.
	pub fn care(&mut self, scan: Option<u32>, steps: usize, max_fee_ppm: Option<u64>, plan_within: Option<u32>) -> Result<Value, Error> {
		let claims = self.claim(&[], scan).unwrap_or_else(|e| json!({"error": e.to_string()}));
		let mut cancelled = vec![];
		for (id, coin, body, state, _) in self.plan_rows()? {
			if state != "open" {
				continue;
			}
			let current = Self::current_coin(&coin, &body);
			let moved = self.store.coin(&current)?.is_none_or(|c| matches!(c.state.as_str(), "spent" | "exited" | "lost"));
			if !moved {
				continue;
			}
			cancelled.push(match self.cancel_at_operator(&id) {
				Ok(st) => json!({"plan_id": id, "coin": current, "state": st["state"]}),
				Err(e) => json!({"plan_id": id, "coin": current, "error": e.to_string()}),
			});
		}
		let now = self.now()?.to_consensus_u32();
		let bound = Some(max_fee_ppm.unwrap_or(CARE_MAX_FEE_PPM));
		let plan_reach = plan_within.unwrap_or(PLAN_WITHIN);
		let within_plan = |expiry: u32| now.saturating_add(plan_reach) >= expiry.saturating_sub(STEP_FROM);
		let within = |expiry: u32| now.saturating_add(PLAN_WITHIN) >= expiry.saturating_sub(STEP_FROM);
		let mut planned = vec![];
		let mut later = 0usize;
		// A leaf made to be paid out of round stays unplanned for a while.
		let released: BTreeMap<String, u32> = self.store.meta(RELEASED)?.and_then(|m| serde_json::from_str(&m).ok()).unwrap_or_default();
		let plannable: Vec<CoinRow> = self.plannable(None)?.into_iter()
			.filter(|c| released.get(&hex(&c.owner_nonce)).is_none_or(|until| *until <= now)).collect();
		for c in &plannable {
			if !within_plan(c.expiry) {
				later += 1;
				continue;
			}
			planned.push(match self.make_plan(c, steps, bound) {
				Ok(v) => v,
				Err(e) => json!({"coin": c.leaf_id, "asset": c.asset, "error": e.to_string()}),
			});
		}
		// A plan starts only from a leaf of a round: a board, or a coin
		// received or taken up out of round, is refreshed in a round first,
		// under the same bound, once it is within reach; its new leaf is
		// planned at a later `care`.
		let named = self.planned_coins()?;
		let mut refreshing = vec![];
		let mut left_to_sync = 0usize;
		for c in self.store.coins_in("live")? {
			if named.contains(&c.leaf_id) || plannable.iter().any(|p| p.leaf_id == c.leaf_id) || c.expiry == u32::MAX
				|| released.get(&hex(&c.owner_nonce)).is_some_and(|until| *until > now)
			{
				continue;
			}
			// A supervised asset's coin is never planned, so it is not
			// refreshed early for a plan: `sync` refreshes it in its window.
			if supervised(&c) {
				left_to_sync += 1;
				continue;
			}
			if !within(c.expiry) {
				later += 1;
				continue;
			}
			let asked = self.refresh_quote(std::slice::from_ref(&c.leaf_id), bound).and_then(|q| self.participate(q, None));
			refreshing.push(match asked {
				Ok(v) => json!({"coin": c.leaf_id, "asset": c.asset, "participation": v["participations"][0]["participation"],
					"state": v["participations"][0]["state"], "error": v["participations"][0].get("error")}),
				Err(e) => json!({"coin": c.leaf_id, "asset": c.asset, "error": e.to_string()}),
			});
		}
		let mut out = json!({"claims": claims, "cancelled": cancelled, "planned": planned, "refreshing": refreshing, "not_yet_planned": later,
			"plan_within": plan_reach, "refresh_within": PLAN_WITHIN, "max_fee_ppm": bound});
		if left_to_sync > 0 {
			out["supervised"] = json!({"coins": left_to_sync, "note": "coins of a supervised asset are not planned: sync refreshes each in \
				its window, so keep syncing while the wallet holds them"});
		}
		Ok(out)
	}

	/// Gives up `coins`, each the current coin of an open or stopped plan of
	/// the wallet's, in the next round of its asset for a new leaf of the
	/// wallet's own, one participation per asset under the refresh-fee bound
	/// `max_fee_ppm` (as [`Self::refresh_quote`] bounds a refresh). The
	/// operator takes the participation for a planned coin and runs no step
	/// from the coin while it holds it; the plan ends once the participation
	/// is released (its round final and the forfeit handed over, at `sync`),
	/// and stands as it was should the participation never complete. The new
	/// leaf carries no refund half and is named by no plan, so it is paid or
	/// traded out of round like any coin; `care` leaves it unplanned for
	/// [`RELEASE_HOLD`].
	pub fn plan_release(&mut self, coins: &[String], max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		if coins.is_empty() {
			return Err(Error::Refused("name the planned coins to give up in the next round".into()));
		}
		let mut current: HashMap<String, String> = HashMap::new();
		for (id, coin, body, state, _) in self.plan_rows()? {
			if state == "open" || state == "stopped" {
				current.insert(Self::current_coin(&coin, &body), id);
			}
		}
		let mut plans = vec![];
		for c in coins {
			let id = current.get(c).ok_or_else(|| Error::Refused(format!("coin {} is the current coin of no open or stopped plan of the \
				wallet's: a coin no plan names is paid out of round as it is", c)))?;
			plans.push(json!({"coin": c, "plan_id": id}));
		}
		let q = self.refresh_quote(coins, max_fee_ppm)?;
		let v = self.participate(q, None)?;
		let now = self.now()?.to_consensus_u32();
		let mut held: BTreeMap<String, u32> = self.store.meta(RELEASED)?.and_then(|m| serde_json::from_str(&m).ok()).unwrap_or_default();
		held.retain(|_, until| *until > now);
		for p in v["participations"].as_array().into_iter().flatten() {
			for w in p["wants"].as_array().into_iter().flatten() {
				if let Some(n) = w["nonce"].as_str() {
					held.insert(n.to_string(), now.saturating_add(RELEASE_HOLD));
				}
			}
		}
		self.store.set_meta(RELEASED, &serde_json::to_string(&held).expect("a map"))?;
		Ok(json!({"plans": plans, "participations": v["participations"], "note": RELEASE_NOTE}))
	}

	/// Cancels the steps of plan `id` that have not started.
	pub fn plan_cancel(&mut self, id: &str) -> Result<Value, Error> {
		let row = self.plan_rows()?.into_iter().find(|p| p.0 == id).ok_or_else(|| Error::Refused(format!("no plan {}", id)))?;
		let st = self.cancel_at_operator(&row.0)?;
		Ok(json!({"plan_id": id, "state": st["state"], "note": "the steps that had not started will not run; every coin the plan \
			named stays out of out-of-round payments until it is refreshed in a round, its refund halves being valid while its script is \
			unspent"}))
	}

	fn cancel_at_operator(&mut self, id: &str) -> Result<Value, Error> {
		let pid = unhex32(id)?;
		let mailbox = self.keys.mailbox()?;
		let st = self.hand_over("cancel_plan", &json!({"plan_id": id,
			"signature": hex(sign(&mailbox, &cancel_digest(&self.genesis, &self.operator, &pid)).as_ref())}))?;
		let state = st["state"].as_str().unwrap_or("cancelled").to_string();
		self.store.set_plan(id, &state, Some(&st.to_string()))?;
		Ok(st)
	}

	/// For `sync`: each plan's status read, and each step whose round is
	/// final taken up ([`Self::take_up_step`]); a plan the operator stopped is
	/// cancelled, its coin the wallet's to refresh or take home.
	pub(crate) fn progress_plans(&mut self) -> Result<Vec<Value>, Error> {
		// A restored plan whose first coin the wallet holds now is checked
		// against it before the operator is asked anything, whatever it
		// answers.
		let mut out = self.check_restored_plans()?;
		let rows: Vec<_> = self.plan_rows()?.into_iter()
			.filter(|(_, _, body, state, _)| !(state == "cancelled" || (state == "done" && Self::all_taken(body)))).collect();
		// Every plan the wallet made is bound to its mailbox key, and the
		// operator serves them all to that key in one read: a wallet that
		// plans every coin asks once, not once a plan. A plan the read leaves
		// out, or a read that fails, is asked on its own.
		let listed: HashMap<String, Value> = if rows.len() > 2 {
			let read = || -> Result<Value, Error> {
				let mailbox = self.keys.mailbox()?;
				let auth = self.server.auth("plans", &mailbox, &self.genesis, &[])?;
				self.server.post("plans", &json!({"auth": auth}))
			};
			read().map(|v| v["plans"].as_array().cloned().unwrap_or_default().into_iter()
				.filter_map(|p| p["plan_id"].as_str().map(|id| (id.to_string(), p.clone()))).collect()).unwrap_or_default()
		} else {
			HashMap::new()
		};
		for (id, _, body, state, _) in rows {
			match self.slice_item(&id) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				super::slice::Item::Stop => break,
			}
			let st = match listed.get(&id).cloned().map(Ok).unwrap_or_else(|| self.server.post("plan_status", &json!({"plan_id": id}))) {
				Ok(s) => s,
				Err(e) => {
					out.push(json!({"plan_id": id, "error": e.to_string()}));
					continue;
				},
			};
			self.store.set_plan(&id, st["state"].as_str().unwrap_or(&state), Some(&st.to_string()))?;
			let mut body = body;
			// A restored plan whose first coin the wallet did not hold at the
			// restore is checked once it does; one it never made is set
			// aside, and its coin stays the wallet's.
			if let Err(e) = self.recheck_restored_plan(&id, &mut body, &st) {
				out.push(json!({"plan_id": id, "refused": e.to_string(), "note": "the coin it names stays the wallet's"}));
				continue;
			}
			let done: Vec<usize> = st["steps"].as_array().into_iter().flatten().enumerate()
				.filter(|(_, s)| s["state"] == "done").map(|(j, _)| j).collect();
			body["status_steps_done"] = json!(done);
			let mut taken = vec![];
			for (j, s) in st["steps"].as_array().cloned().unwrap_or_default().into_iter().enumerate() {
				if s["state"] != "done" {
					continue;
				}
				if body["steps"][j]["leaf_id"].is_string() {
					continue;
				}
				match self.take_up_step(&id, j, &body, &s) {
					Ok(v) => {
						// The body as the take-up kept it, for the next step.
						if let Some((_, _, fresh, _, _)) = self.plan_rows()?.into_iter().find(|p| p.0 == id) {
							body = fresh;
							body["status_steps_done"] = json!(done);
						}
						taken.push(v);
					},
					Err(e) => {
						taken.push(json!({"step": j + 1, "error": e.to_string(), "note": "the coin it gave up stays the wallet's until the \
							step's leaf is taken up"}));
						break;
					},
				}
			}
			let mut v = json!({"plan_id": id, "state": st["state"], "taken_up": taken});
			if st["state"] == "stopped" {
				v["reason"] = st["reason"].clone();
				// The operator holds the batch of a stopped plan's coin until
				// the coin is on the chain, and no longer than the plan's own
				// last date, when it brings the coin on the chain under the
				// wallet's key itself. The wallet cancels the plan, which
				// lets that batch go as any other, only while the coin can
				// still be refreshed, or once it is no longer at stake: a coin
				// on its way home keeps the plan stopped until it is home.
				let current = self.plan_rows()?.into_iter().find(|p| p.0 == id).map(|p| Self::current_coin(&p.1, &p.2))
					.unwrap_or_default();
				let row = self.store.coin(&current)?;
				let now = self.now()?.to_consensus_u32();
				let refreshable = row.as_ref().is_some_and(|c| matches!(c.state.as_str(), "live" | "pending")
					&& super::wallet::CoinDates::of(c.expiry).is_some_and(|d| now < d.home_from));
				let settled = row.as_ref().is_none_or(|c| matches!(c.state.as_str(), "exited" | "spent" | "lost"));
				if refreshable || settled {
					match self.cancel_at_operator(&id) {
						Ok(_) => v["note"] = json!(self.spelling.say("the operator stopped the plan; the wallet cancelled it, so its coin's \
							batch is released as any other: the coin is the wallet's to refresh or take home, and {sync} does so by its dates")),
						Err(e) => v["cancel_error"] = json!(e.to_string()),
					}
				} else {
					v["note"] = json!(format!("the operator stopped the plan, and holds the batch of its coin {} until the coin is on the \
						chain, and no longer than the plan's own last date, when it brings the coin on the chain itself; the wallet takes it \
						home and cancels the plan once it is", current));
				}
			}
			out.push(v);
		}
		Ok(out)
	}

	/// For the re-check, whether or not the operator answers: a step the
	/// wallet took up whose round can never return, as the wallet's own node
	/// sees it (an input of the round spent by another transaction that is
	/// final), did not happen. The coin it gave up is the wallet's again,
	/// `live`, to refresh or take home by its dates, and the step is kept
	/// marked `lost`. The leaves of that step and of the steps after it are
	/// the re-check's to follow, as any coin's. Should the parent chain bring
	/// the round back, final, the step stands again and the coin it gave up
	/// is spent again, as a refresh's is ([`Self::recheck`]): the step's leaf
	/// holds its value. The operator's word decides nothing here: one that
	/// calls a step void while its round stands frees no coin.
	pub(crate) fn plan_rounds_gone(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		let rows = self.plan_rows()?;
		// Where every step's round is, read ahead a window at a time, each
		// step an item of its own (a plan may have any number of them).
		let mut ahead = super::chain::FinalityWindows::new(rows.iter()
			.flat_map(|(_, _, body, _, _)| body["steps"].as_array().map(Vec::as_slice).unwrap_or_default())
			.map(|s| s["round"].as_str().and_then(|r| elements::Txid::from_str(r).ok()).into_iter().collect())
			.collect());
		let mut first_step = 0usize;
		for (id, coin, body, _, _) in rows {
			let steps = body["steps"].as_array().cloned().unwrap_or_default();
			let at = first_step;
			first_step += steps.len();
			for (j, s) in steps.iter().enumerate() {
				let (Some(round), Some(leaf)) = (s["round"].as_str(), s["leaf_id"].as_str()) else { break };
				let Some(raw) = self.store.tx(round)? else { continue };
				if let Some(rounds) = ahead.at(at + j) {
					self.chain.read_ahead_finality(&rounds);
				}
				let tx: elements::Transaction = elements::encode::deserialize(&raw).map_err(|e| Error::Store(e.to_string()))?;
				let gave_up = if j == 0 { coin.clone() } else { steps[j - 1]["leaf_id"].as_str().unwrap_or("").to_string() };
				let by = format!("plan {} step {}", id, j + 1);
				let lost = s["lost"].as_bool() == Some(true);
				if !lost && self.chain.gone(&tx)? {
					let why = format!("step {} of plan {} ran in round {}, which can never return: an input of it is spent by another \
						transaction, final. The step did not happen, and this coin is the wallet's again", j + 1, id, round);
					let mut kept = body.clone();
					kept["steps"][j]["lost"] = json!(true);
					let swap_held = self.accepted_swap_coins()?;
					let swap_sid = swap_held.get(&gave_up).cloned();
					let back = self.store.atomically(|st| {
						let back = st.unspend_coin(&gave_up, &by, &why)?;
						if back && let Some(sid) = &swap_sid {
							st.set_coin_state(&gave_up, "offered", &format!("swap {}", sid))?;
						}
						st.update_plan_body(&id, &kept.to_string())?;
						Ok(back)
					})?;
					let to_state = if back {
						json!(if swap_sid.is_some() { "offered" } else { "live" })
					} else {
						Value::Null
					};
					out.push(json!({"leaf_id": gave_up, "plan": id, "step": j + 1, "round": round, "can_never_return": true,
						"from": if back { json!("spent") } else { Value::Null }, "to": to_state,
						"why": why, "lost_leaf": leaf}));
					break;
				}
				// The round back, final: the step's leaf is the wallet's again
				// (a step's leaf has no participation to revive it, as a
				// refresh's has), and only then the coin it gave up is spent.
				if lost && self.chain.finality(&tx.txid())?.is_final() && (j > 0 || self.check_first_coin(&id, &body).is_ok())
					&& self.revive_step_leaf(leaf, round)?
				{
					let mut kept = body.clone();
					kept["steps"][j]["lost"] = json!(false);
					let respent = self.store.atomically(|st| {
						let live = st.coin(&gave_up)?.is_some_and(|c| c.state == "live");
						if live {
							st.set_coin_spent(&gave_up, &by)?;
						}
						st.update_plan_body(&id, &kept.to_string())?;
						Ok(live)
					})?;
					out.push(json!({"leaf_id": gave_up, "plan": id, "step": j + 1, "round": round, "returned": true,
						"to": if respent { json!("spent") } else { Value::Null }, "kept_leaf": leaf}));
				}
				if lost {
					break;
				}
			}
		}
		Ok(out)
	}

	/// The leaf `leaf` a step made, lost while its round `round` was out of
	/// the chain, the wallet's again now that the round is final: checked
	/// against the chain as of its expiry, as any leaf read again, and left
	/// lost when a final sweep or another spend has cut its path. Whether the
	/// wallet holds it now.
	pub(crate) fn revive_step_leaf(&mut self, leaf: &str, round: &str) -> Result<bool, Error> {
		let Some(c) = self.store.coin(leaf)? else { return Ok(false) };
		if matches!(c.state.as_str(), "live" | "pending") {
			return Ok(true);
		}
		if c.state != "lost" || !self.store.can_revive_lost_coin(&c)? {
			return Ok(false);
		}
		let record = Self::record_of(&c)?;
		let now = self.now()?;
		let Ok(bases) = self.accepted_bases(&record, &c.bases) else { return Ok(false) };
		let Ok(valid) = self.resolve(&record, &bases, &self.followed_policy(c.expiry, now)) else { return Ok(false) };
		if self.cut_by_final_spend(&valid)? {
			return Ok(false);
		}
		let mut fin = true;
		for t in &bases {
			fin &= self.chain.finality(&t.txid())?.is_final();
		}
		let swap_held = self.accepted_swap_coins()?;
		let (to, why) = if fin {
			if let Some(sid) = swap_held.get(&c.leaf_id) {
				("offered", format!("swap {}", sid))
			} else {
				("live", format!("round {} is final in the chain again", round))
			}
		} else {
			("pending", format!("round {} is in the chain again, not yet final", round))
		};
		self.store.set_coin_state(&c.leaf_id, to, &why)?;
		Ok(true)
	}

	/// For a restore: every plan the operator serves to the mailbox key that
	/// checks out, kept as the lost store kept it, its keys checked against
	/// the mnemonic (each step's key must be the one its owner nonce
	/// derives), its id against the coin and steps served, and, while the
	/// wallet holds its coin, its attestation under that coin's own key
	/// ([`Self::check_restored_plan`]); `sync` then takes up each step whose
	/// round is final, as for a plan the wallet made. A plan that does not
	/// check out is refused, saying why, and kept nowhere.
	pub(crate) fn restore_plans(&mut self) -> Result<Vec<Value>, Error> {
		let mailbox = self.keys.mailbox()?;
		let auth = self.server.auth("plans", &mailbox, &self.genesis, &[])?;
		let served = self.server.post("plans", &json!({"auth": auth}))?;
		let held: HashSet<String> = self.store.plans()?.into_iter().map(|p| p.0).collect();
		let mut out = vec![];
		for st in served["plans"].as_array().cloned().unwrap_or_default() {
			let id = st["plan_id"].as_str().unwrap_or("").to_string();
			if held.contains(&id) {
				continue;
			}
			match self.restore_plan(&id, &st) {
				Ok(v) => out.push(v),
				Err(e) => out.push(json!({"plan_id": id, "coin": st["coin"], "refused": e.to_string()})),
			}
		}
		Ok(out)
	}

	/// Keeps the plan `id` the operator serves as `st`, once it checks out
	/// ([`Self::restore_plans`]).
	fn restore_plan(&mut self, id: &str, st: &Value) -> Result<Value, Error> {
		let coin = st["coin"].as_str().unwrap_or("").to_string();
		let served = st["steps"].as_array().cloned().unwrap_or_default();
		if served.is_empty() || served.len() > MAX_STEPS {
			return Err(Error::Refused(format!("plan {}: it holds {} steps, and a plan holds 1 to {}", id, served.len(), MAX_STEPS)));
		}
		let mut steps = vec![];
		let mut nonces = vec![];
		for (j, s) in served.into_iter().enumerate() {
			let nonce = unhex32(s["owner_nonce"].as_str().unwrap_or(""))?;
			let key = self.keys.leaf(&nonce)?;
			if Some(hex(&key.x_only_public_key().0.serialize())) != s["owner"].as_str().map(String::from) {
				return Err(Error::Refused(format!("plan {} step {}: its key is not the key this mnemonic derives from its owner nonce", id,
					j + 1)));
			}
			nonces.push((nonce, key));
			steps.push(json!({"idx": j + 1, "value": s["value"], "fee": s["fee"], "owner": s["owner"], "owner_nonce": s["owner_nonce"],
				"operator_nonce": s["operator_nonce"], "exit_delay_units": s["exit_delay_units"], "unlock_hash": s["unlock_hash"],
				"holder_script": s["holder_script"], "operator_script": s["operator_script"], "margin": s["margin"]}));
		}
		let n = steps.len();
		let row = self.store.coin(&coin)?;
		let expiry = row.as_ref().map(|c| c.expiry).unwrap_or(0);
		let mut body = json!({"plan_id": id, "coin": coin, "asset": st["asset"], "value": st["value"], "expiry": expiry, "steps": steps,
			"attestation": st["attestation"], "covered_until": covered_until(expiry, n), "sync_by": sync_by(expiry, n), "restored": true,
			"first_checked": false});
		// The id served is the id of the coin and the steps served, whether
		// the wallet holds that coin or not.
		Self::served_id_holds(self.genesis, self.operator, id, &body)?;
		if let Some(row) = &row {
			self.check_restored_plan(id, &body, row)?;
			body["first_checked"] = json!(true);
		}
		self.store.atomically(|s| {
			for (nonce, key) in &nonces {
				if s.nonce(nonce)?.is_none() {
					s.put_nonce(nonce, &key.x_only_public_key().0.serialize(), "plan")?;
				}
			}
			Ok(())
		})?;
		let state = st["state"].as_str().unwrap_or("open").to_string();
		self.store.put_plan(id, &coin, &body.to_string(), &state)?;
		self.store.set_plan(id, &state, Some(&st.to_string()))?;
		Ok(json!({"plan_id": id, "coin": coin, "state": state, "steps": n, "coin_checked": body["first_checked"]}))
	}

	/// The steps a plan's JSON names (as the operator serves them, or as a
	/// restored plan keeps them), each with every field the plan's id
	/// commits to.
	fn plan_steps_of(steps: &Value) -> Result<Vec<PlanStep>, Error> {
		let mut out = vec![];
		for (j, s) in steps.as_array().into_iter().flatten().enumerate() {
			let field = |k: &str| s[k].as_str().ok_or_else(|| Error::Refused(format!("step {}: no {} is served", j + 1, k)));
			let delay = s["exit_delay_units"].as_u64().and_then(|u| u16::try_from(u).ok())
				.ok_or_else(|| Error::Refused(format!("step {}: no exit delay is served", j + 1)))?;
			out.push(PlanStep {
				value: amount(&s["value"], "value")?,
				fee: amount(&s["fee"], "fee")?,
				owner: XOnlyPublicKey::from_str(field("owner")?).map_err(|e| Error::Parse(format!("step {}'s key: {}", j + 1, e)))?,
				owner_nonce: unhex32(field("owner_nonce")?)?,
				operator_nonce: unhex32(field("operator_nonce")?)?,
				exit_delay: RelativeTime::from_units(delay).map_err(|e| Error::Parse(format!("step {}'s exit delay: {}", j + 1, e)))?,
				unlock_hash: unhex32(field("unlock_hash")?)?,
				holder_script: Script::from(unhex(field("holder_script")?)?),
				operator_script: Script::from(unhex(field("operator_script")?)?),
				margin: amount(&s["margin"], "margin")?,
			});
		}
		Ok(out)
	}

	/// The id of the plan `body` names (its coin, asset, value and steps),
	/// for the chain `genesis` and the operator `operator`, once its steps
	/// are well formed from the coin's value as a plan's must be
	/// ([`check_steps`]: 1 to [`MAX_STEPS`] of them, each balanced, each
	/// leaf's key, owner nonce and holder's address its own, none the
	/// operator's); the keys of `taken` (the first coin's owner, where it is
	/// known) are no step's.
	fn plan_id_of(genesis: arca_covenant::Chain, operator: XOnlyPublicKey, body: &Value, taken: &[XOnlyPublicKey])
		-> Result<[u8; 32], Error>
	{
		let coin = LeafId::from_str(body["coin"].as_str().unwrap_or("")).map_err(|e| Error::Parse(format!("the plan's coin: {}", e)))?;
		let asset = AssetId::from_str(body["asset"].as_str().unwrap_or("")).map_err(|e| Error::Parse(format!("the plan's asset: {}", e)))?;
		let value = amount(&body["value"], "value")?;
		let steps = Self::plan_steps_of(&body["steps"])?;
		check_steps(&operator, value, &steps, taken).map_err(|e| Error::Refused(format!("the plan's steps: {}", e)))?;
		Ok(plan_id(&genesis, &operator, &coin, asset, value, &steps))
	}

	/// Whether `id` is the id of the plan `body` names.
	fn served_id_holds(genesis: arca_covenant::Chain, operator: XOnlyPublicKey, id: &str, body: &Value) -> Result<(), Error> {
		if hex(&Self::plan_id_of(genesis, operator, body, &[])?) != id {
			return Err(Error::Refused(format!("plan {}: the id served is not the id of the coin and the steps served", id)));
		}
		Ok(())
	}

	/// Whether the wallet made the plan `id`, restored as `body` from what
	/// the operator served, from its own coin `row`: the plan names that
	/// coin, its asset and its value; `id` is the id of the coin and the
	/// steps; and the plan's attestation is the signature over `id` of the
	/// coin's own key, the one the mnemonic derives from the coin's owner
	/// nonce (and its record names). An operator that grafts a step of
	/// another plan onto a coin of the wallet's has no such signature.
	pub(crate) fn check_restored_plan(&self, id: &str, body: &Value, row: &CoinRow) -> Result<(), Error> {
		let refuse = |why: &str| Err(Error::Refused(format!("plan {}: {}: the wallet did not make it from coin {}", id, why, row.leaf_id)));
		if body["coin"].as_str() != Some(row.leaf_id.as_str()) {
			return refuse("it starts from another coin");
		}
		if body["asset"].as_str() != Some(row.asset.as_str()) || amount(&body["value"], "value")? != row.value {
			return refuse("it names another asset or value than the coin holds");
		}
		let owner = self.coin_key(&row.owner_nonce)?.x_only_public_key().0;
		if let Some((key, nonce)) = CoinRecord::from_bytes(&row.record).ok().and_then(|r| r.owner()) {
			if key != owner || nonce != row.owner_nonce {
				return refuse("the coin's record names another owner than the key its owner nonce derives");
			}
		}
		let computed = match Self::plan_id_of(self.genesis, self.operator, body, &[owner]) {
			Ok(c) => c,
			Err(e) => return refuse(&e.to_string()),
		};
		if hex(&computed) != id {
			return refuse("its id is not the id of the coin and the steps served");
		}
		let attestation = unhex(body["attestation"].as_str().unwrap_or("")).ok().and_then(|b| Signature::from_slice(&b).ok());
		match attestation {
			Some(sig) if verify_digest(&sig, &computed, &owner) => Ok(()),
			_ => refuse("its attestation is not the coin's own key's signature over its id"),
		}
	}

	/// For a plan restored from what the operator served, before the coin it
	/// starts from is given up: checked whenever the wallet holds that coin
	/// ([`Self::check_restored_plan`]). A plan the wallet made itself named a
	/// coin of its own.
	fn check_first_coin(&self, id: &str, body: &Value) -> Result<(), Error> {
		if body["restored"].as_bool() != Some(true) {
			return Ok(());
		}
		let Some(row) = self.store.coin(body["coin"].as_str().unwrap_or(""))? else { return Ok(()) };
		self.check_restored_plan(id, body, &row)
	}

	/// For `sync`: a restored plan not yet checked against its first coin
	/// (the wallet did not hold it at the restore, or the restore kept no
	/// attestation) takes what the status `st` serves of its id's fields
	/// that it lacks, and is checked once the wallet holds that coin
	/// ([`Self::settle_restored_plan`]). One the wallet did not make is set
	/// aside for good: kept as refused, and no coin is ever marked spent for
	/// it.
	fn recheck_restored_plan(&mut self, id: &str, body: &mut Value, st: &Value) -> Result<(), Error> {
		if !Self::unchecked(body) {
			return Ok(());
		}
		let mut changed = false;
		if body["attestation"].as_str().is_none() && st["attestation"].is_string() {
			body["attestation"] = st["attestation"].clone();
			changed = true;
		}
		let served = st["steps"].as_array().cloned().unwrap_or_default();
		if let Some(steps) = body["steps"].as_array_mut() {
			for (s, from) in steps.iter_mut().zip(&served) {
				for k in ["operator_script", "margin"] {
					if !s[k].is_string() && from[k].is_string() {
						s[k] = from[k].clone();
						changed = true;
					}
				}
			}
		}
		if let Some(row) = self.store.coin(body["coin"].as_str().unwrap_or(""))? {
			return self.settle_restored_plan(id, body, &row).map(|_| ());
		}
		if changed {
			self.store.update_plan_body(id, &body.to_string())?;
		}
		Ok(())
	}

	/// For `sync` and the re-check, before the operator is asked anything,
	/// whatever it answers: each restored plan not yet checked against its
	/// first coin ([`Self::unchecked`]), whose body holds the attestation and
	/// every step's refund terms, and whose coin the wallet holds now, is
	/// checked against that coin at once ([`Self::settle_restored_plan`]).
	/// What it did, a line a plan.
	pub(crate) fn check_restored_plans(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		for (id, coin, mut body, _, _) in self.plan_rows()? {
			if !Self::unchecked(&body) || !Self::check_terms_held(&body) {
				continue;
			}
			let Some(row) = self.store.coin(&coin)? else { continue };
			match self.settle_restored_plan(&id, &mut body, &row) {
				Ok(spent) => out.push(json!({"plan_id": id, "coin": coin, "coin_checked": true, "coin_spent_by_step_1": spent})),
				Err(e) => out.push(json!({"plan_id": id, "coin": coin, "refused": e.to_string(),
					"note": "the coin it names stays the wallet's"})),
			}
		}
		Ok(out)
	}

	/// Whether `body` holds what [`Self::check_restored_plan`] reads beside
	/// the coin: the attestation, and each step's refund operator script and
	/// margin.
	fn check_terms_held(body: &Value) -> bool {
		body["attestation"].is_string()
			&& body["steps"].as_array().is_some_and(|s| s.iter().all(|x| x["operator_script"].is_string() && x["margin"].is_string()))
	}

	/// The restored plan `id` (`body`), checked against the coin `row` it
	/// starts from, which the wallet holds now ([`Self::check_restored_plan`]).
	/// Made by the wallet: kept as checked, with the dates the restore could
	/// not read without the coin (its expiry, the date the plan covers it
	/// until and the date the wallet must sync by), and, when its first
	/// step's leaf was taken up before the coin was held, the coin marked
	/// spent by that step with the plan's body, as a take-up marks it.
	/// Whether it marked the coin spent. Not made by the wallet: kept as
	/// refused, and no coin is ever marked spent for it.
	fn settle_restored_plan(&mut self, id: &str, body: &mut Value, row: &CoinRow) -> Result<bool, Error> {
		if let Err(e) = self.check_restored_plan(id, body, row) {
			body["refused"] = json!(e.to_string());
			self.store.update_plan_body(id, &body.to_string())?;
			return Err(e);
		}
		let n = body["steps"].as_array().map_or(0, |s| s.len());
		body["first_checked"] = json!(true);
		body["expiry"] = json!(row.expiry);
		body["covered_until"] = json!(covered_until(row.expiry, n));
		body["sync_by"] = json!(sync_by(row.expiry, n));
		let first = &body["steps"][0];
		let spend = first["leaf_id"].is_string() && first["lost"].as_bool() != Some(true) && matches!(row.state.as_str(), "live" | "pending");
		let (kept, by, leaf) = (body.to_string(), format!("plan {} step 1", id), row.leaf_id.clone());
		self.store.atomically(|st| {
			if spend {
				st.set_coin_spent(&leaf, &by)?;
			}
			st.update_plan_body(id, &kept)
		})?;
		Ok(spend)
	}

	/// The coin a plan stands on as the wallet holds it: the leaf of the last
	/// step it took up whose round is not lost, or the coin it started from.
	fn current_coin(coin: &str, body: &Value) -> String {
		let mut current = coin.to_string();
		for s in body["steps"].as_array().into_iter().flatten() {
			match s["leaf_id"].as_str() {
				Some(l) if s["lost"].as_bool() != Some(true) => current = l.to_string(),
				_ => break,
			}
		}
		current
	}

	fn all_taken(body: &Value) -> bool {
		body["steps"].as_array().is_some_and(|s| s.iter().all(|x| x["leaf_id"].is_string()))
	}

	/// Takes up step `j` (from 0) of plan `id`, whose round the status `s`
	/// calls final: the leaf rebuilt from the record served, validated against
	/// the round as of its expiry once that has passed, checked to be the leaf
	/// the plan names (key, owner nonce, operator nonce, exit delay, value,
	/// unlock hash), its unroll authorisations signed and handed over; kept
	/// as a coin of the wallet's, and only then the coin the step gave up
	/// marked spent. For the first step of a restored plan, nothing is done
	/// unless the wallet made the plan from the coin it starts from, as far
	/// as the wallet holds that coin ([`Self::check_first_coin`]).
	fn take_up_step(&mut self, id: &str, j: usize, body: &Value, s: &Value) -> Result<Value, Error> {
		// The first step gives up the coin the plan starts from: a restored
		// plan does so only once the wallet has checked it made the plan from
		// that coin, whatever the step's leaf.
		if j == 0 {
			self.check_first_coin(id, body)?;
		}
		let want = &body["steps"][j];
		let nonce = unhex32(want["owner_nonce"].as_str().unwrap_or(""))?;
		let key = self.keys.leaf(&nonce)?;
		let preimage = self.plan_preimage(&nonce)?;
		let record = NewRecord::from_bytes(&unhex(s["record"].as_str().unwrap_or(""))?)
			.map_err(|e| Error::Refused(format!("the record the operator serves for step {}: {}", j + 1, e)))?;
		let round_txid = Txid::from_str(s["round_txid"].as_str().unwrap_or("")).map_err(|e| Error::Parse(e.to_string()))?;
		let finality = self.chain.finality(&round_txid)?;
		if !finality.is_final() {
			return Err(Error::Refused(format!("step {}'s round {} is {}: the wallet takes up nothing of a round that is not final", j + 1,
				round_txid, finality.word())));
		}
		let round = self.chain.transaction(&round_txid)?.ok_or_else(|| Error::Node(format!("the node does not have round {}", round_txid)))?;
		let now = self.now()?;
		let first = record.first_expiry();
		let policy = self.followed_policy(first, now);
		let valid = record.validate(&round, &policy, &key.x_only_public_key().0, &nonce)
			.map_err(|e| Error::Refused(format!("step {}'s leaf does not check out: {}", j + 1, e)))?;
		let info = self.server_info()?;
		super::round::check_profile(&info, &record).map_err(|why| Error::Refused(format!("step {}'s leaf: {}", j + 1, why)))?;
		super::round::leaf_as_asked(&json!({}), &record, None).map_err(|why| Error::Refused(format!("step {}'s leaf: {}", j + 1, why)))?;
		let named = |k: &str| want[k].as_str().map(|v| v.to_string());
		if Some(hex(&record.operator_nonce())) != named("operator_nonce") || Some(record.value().to_string()) != named("value")
			|| Some(hex(&record.unlock_hash())) != named("unlock_hash") || record.exit_delay().units() as u64 != want["exit_delay_units"].as_u64().unwrap_or(0)
			|| record.asset().to_string() != body["asset"].as_str().unwrap_or("") || record.htlc().is_some()
		{
			return Err(Error::Refused(format!("step {}'s leaf is not the leaf the plan names", j + 1)));
		}
		if sha256::Hash::hash(&preimage).to_byte_array() != record.unlock_hash() {
			return Err(Error::Refused(format!("step {}'s preimage does not open its leaf's entry", j + 1)));
		}
		// When the step ran: no earlier than the start of the free window of
		// the coin it gave up, as the operator promised.
		let as_of = match finality.height() {
			Some(h) => self.chain.median_time_at(h)?.unwrap_or(now.to_consensus_u32()),
			None => now.to_consensus_u32(),
		};
		let before_expiry = if j == 0 { body["expiry"].as_u64().unwrap_or(0) as u32 } else { body["steps"][j - 1]["expiry"].as_u64().unwrap_or(0) as u32 };
		let early = before_expiry > 0 && as_of < before_expiry.saturating_sub(STEP_FROM);
		let t = MedianTime::from_consensus(as_of.min(now.to_consensus_u32())).map_err(|e| Error::Parse(e.to_string()))?;
		let auths = valid.sign_auths(&key, t);
		// The operator holds the full record of the leaf the wallet keeps: the
		// last step done. A leaf a later step gave up again is the operator's
		// to answer with that step's refund, whose record it built itself.
		let kept_on = s_next_done(body, j);
		if !kept_on {
			self.hand_over("plan_leaf", &json!({"leaf_id": valid.leaf_id().to_string(), "auths": auths.iter().map(|(sg, t)|
				json!({"signature": hex(sg.as_ref()), "time": t.to_consensus_u32()})).collect::<Vec<_>>()}))?;
		}
		let coin = record.coin(preimage, auths)?;
		let a = self.assess(&coin, &policy, Some((&record.owner(), &nonce)))?;
		let state = if a.all_final() { "live" } else { "pending" };
		let note = format!("made by step {} of plan {}: given up in a round before it is paid out of round", j + 1, id);
		let row = self.row(&coin, &a, state, &note)?;
		let leaf = row.leaf_id.clone();
		let gave_up = if j == 0 { body["coin"].as_str().unwrap_or("").to_string() }
			else { body["steps"][j - 1]["leaf_id"].as_str().unwrap_or("").to_string() };
		let mut kept = body.clone();
		kept["steps"][j]["leaf_id"] = json!(leaf);
		kept["steps"][j]["expiry"] = json!(first);
		kept["steps"][j]["round"] = json!(round_txid.to_string());
		self.store.atomically(|st| {
			if st.coin(&leaf)?.is_none() {
				st.put_coin_bound(&row, true)?;
				st.use_nonce(&nonce, &leaf)?;
			}
			if !gave_up.is_empty() && st.coin(&gave_up)?.is_some() {
				st.set_coin_spent(&gave_up, &format!("plan {} step {}", id, j + 1))?;
			}
			st.update_plan_body(id, &kept.to_string())
		})?;
		let mut v = json!({"step": j + 1, "leaf_id": leaf, "gave_up": gave_up, "round": round_txid.to_string(), "value": record.value().to_string(),
			"expiry": first});
		if early {
			v["note"] = json!(format!("the operator ran this step at median time {}, before the free window of the coin it gave up (from {}): \
				the plan covers the coin for less time than it promised", as_of, before_expiry.saturating_sub(STEP_FROM)));
		}
		Ok(v)
	}
}

/// Whether the step after step `j` (from 0) of the plan `body` is done, as
/// the status the wallet read last says: then step `j`'s leaf was given up
/// again.
fn s_next_done(body: &Value, j: usize) -> bool {
	body["status_steps_done"].as_array().is_some_and(|d| d.iter().any(|i| i.as_u64() == Some(j as u64 + 1)))
}

/// What the wallet says of every plan.
pub const PLAN_NOTE: &str = "a plan lets the operator refresh a coin while the wallet stays closed, until covered_until at the earliest; \
	the wallet must sync by sync_by. The operator applies it: one that applies no step, or applies one early, and sweeps the coin owes it \
	back, less the late-refresh fee, as it owes any coin it sweeps; only an operator that turns against its holders keeps it. What the wallet hands over gives it nothing \
	more: every pre-signed refund pays the wallet the step's value. A coin a plan names is paid out of round only once given up in a \
	round for a leaf no plan names (plan_release), which ends its plan.";

#[cfg(test)]
mod test {
	use std::str::FromStr;

	use elements::secp256k1_zkp::{Keypair, Secp256k1, SecretKey};
	use elements::BlockHash;
	use serde_json::json;

	use arca_covenant::{Chain, LeafId, RelativeTime, WalletPolicy};

	use super::super::wallet::Wallet;
	use super::{covered_until, last_expiry, quote_digest, sync_by, STEP_FROM};

	const DAY: u32 = 86_400;

	#[test]
	fn a_plan_covers_each_expiry_by_the_horizon_less_the_free_window() {
		assert_eq!(STEP_FROM, 5 * DAY, "a step runs from five days before its coin's expiry");
		let e = 1_800_000_000;
		let gain = WalletPolicy::DEFAULT_HORIZON - 5 * DAY;
		assert_eq!(last_expiry(e, 0), e);
		assert_eq!(last_expiry(e, 2), e + 2 * gain);
		assert_eq!(covered_until(e, 2), e + 2 * gain - WalletPolicy::EXIT_DEADLINE);
		assert_eq!(sync_by(e, 2), e + 2 * gain - 5 * DAY);
		for n in 1..=6 {
			assert!(sync_by(e, n) < covered_until(e, n), "the wallet syncs before the plan's cover ends");
			assert!(sync_by(e, n) > e, "a plan carries the wallet past its coin's expiry");
		}
		assert_eq!(last_expiry(u32::MAX - 1, 6), u32::MAX, "saturates");
	}

	#[test]
	fn a_quote_request_binds_its_coin_nonces_and_delay() {
		let chain = Chain::new(BlockHash::from_str("3ce8ab6c8f9836c0cebca304f3cbed3e824e6c53f4cacd2822f6f8441eed1a3e").unwrap());
		let s = Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[3; 32]).unwrap()).x_only_public_key().0;
		let d = RelativeTime::from_units(253).unwrap();
		let base = quote_digest(&chain, &s, &LeafId([1; 32]), &[[4; 32], [5; 32]], d);
		assert_ne!(base, quote_digest(&chain, &s, &LeafId([2; 32]), &[[4; 32], [5; 32]], d), "the coin");
		assert_ne!(base, quote_digest(&chain, &s, &LeafId([1; 32]), &[[5; 32], [4; 32]], d), "the nonces' order");
		assert_ne!(base, quote_digest(&chain, &s, &LeafId([1; 32]), &[[4; 32]], d), "the number of steps");
		assert_ne!(base, quote_digest(&chain, &s, &LeafId([1; 32]), &[[4; 32], [5; 32]], RelativeTime::from_units(254).unwrap()), "the delay");
		let other = Chain::new(BlockHash::from_str("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206").unwrap());
		assert_ne!(base, quote_digest(&other, &s, &LeafId([1; 32]), &[[4; 32], [5; 32]], d), "the chain");
	}

	/// A restored wallet's view of the plans the operator serves: the
	/// mnemonic is `wallet_for_tests`'s, so every wallet made by it derives the
	/// same keys, and the plans below are built from a wallet that holds
	/// nothing yet.
	mod restored {
		use std::str::FromStr;

		use elements::secp256k1_zkp::{Keypair, Secp256k1};
		use elements::{AssetId, Script};
		use serde_json::{json, Value};

		use arca_covenant::plan::{plan_id, PlanStep};
		use arca_covenant::{BoardRecord, CoinRecord, LeafId, RelativeTime, Template};

		use super::super::super::chain::hex;
		use super::super::super::store::CoinRow;
		use super::super::super::wallet::{operator_answering, sign, wallet_for_tests, Wallet};
		use super::super::{covered_until, sync_by};

		/// The coin under the owner nonce `n`: a board of `value` under the
		/// key the mnemonic derives from it, as the wallet holds it, live.
		fn coin(w: &Wallet, n: u8, value: u64) -> CoinRow {
			let nonce = [n; 32];
			let asset = AssetId::from_slice(&[9; 32]).unwrap();
			let board = BoardRecord {
				template: Template::Board1, owner: w.keys.leaf_xonly(&nonce).unwrap(), owner_nonce: nonce, operator_nonce: [n ^ 0xff; 32],
				exit_delay: RelativeTime::from_units(254).unwrap(), asset, value, chain: w.genesis, operator: w.operator, landing: None,
			};
			CoinRow {
				leaf_id: board.leaf_id().to_string(), owner_nonce: nonce, kind: "board".into(), asset: asset.to_string(), value,
				record: CoinRecord::Board(board.clone()).to_bytes().unwrap(), salt: board.salt(), state: "live".into(),
				note: String::new(), expiry: 1_900_000_000, bases: vec![], spent_by: None,
			}
		}

		/// `c` kept in `w`'s store, its owner nonce taken by it.
		fn hold(w: &Wallet, c: &CoinRow) {
			w.store.put_nonce(&c.owner_nonce, &w.keys.leaf_xonly(&c.owner_nonce).unwrap().serialize(), "board").unwrap();
			w.store.use_nonce(&c.owner_nonce, &c.leaf_id).unwrap();
			w.store.put_coin(c).unwrap();
		}

		/// A step whose leaf is under the key the mnemonic derives from the
		/// owner nonce `n`, holding `value` of the `before` the coin it gives
		/// up holds: the step, and the step as the operator serves it.
		fn step(w: &Wallet, n: u8, before: u64, value: u64) -> (PlanStep, Value) {
			let nonce = [n; 32];
			let s = PlanStep {
				value, fee: before - value, owner: w.keys.leaf_xonly(&nonce).unwrap(), owner_nonce: nonce, operator_nonce: [n ^ 0x5a; 32],
				exit_delay: RelativeTime::from_units(254).unwrap(), unlock_hash: [n ^ 0x33; 32],
				holder_script: Script::from([vec![0x00, 0x14], vec![n; 20]].concat()), operator_script: Script::from(vec![0x51]), margin: 300,
			};
			let v = json!({"idx": 1, "state": "done", "value": value.to_string(), "fee": s.fee.to_string(), "owner": hex(&s.owner.serialize()),
				"owner_nonce": hex(&nonce), "operator_nonce": hex(&s.operator_nonce), "exit_delay_units": 254, "unlock_hash": hex(&s.unlock_hash),
				"holder_script": hex(s.holder_script.as_bytes()), "operator_script": hex(s.operator_script.as_bytes()), "margin": "300"});
			(s, v)
		}

		/// The step `real` of another plan grafted onto the coin `onto`: its
		/// leaf as it was, its fee whatever makes the plan add up from
		/// `onto`'s value, as an operator that grafts it would serve it.
		fn grafted(real: &(PlanStep, Value), onto: &CoinRow) -> (PlanStep, Value) {
			let fee = onto.value - real.0.value;
			let mut v = real.1.clone();
			v["fee"] = json!(fee.to_string());
			(PlanStep { fee, ..real.0.clone() }, v)
		}

		/// The plan of `steps` from `c` as the operator serves it, its id
		/// computed over `c` and `steps`, attested by `attestation`.
		fn served(w: &Wallet, c: &CoinRow, steps: &[(PlanStep, Value)], attestation: impl Fn(&[u8; 32]) -> String) -> Value {
			let list: Vec<PlanStep> = steps.iter().map(|s| s.0.clone()).collect();
			let id = plan_id(&w.genesis, &w.operator, &LeafId::from_str(&c.leaf_id).unwrap(), AssetId::from_str(&c.asset).unwrap(), c.value,
				&list);
			json!({"plan_id": hex(&id), "coin": c.leaf_id, "asset": c.asset, "value": c.value.to_string(), "attestation": attestation(&id),
				"state": "open", "steps": steps.iter().map(|s| s.1.clone()).collect::<Vec<_>>()})
		}

		/// `c`'s own key's signature over a plan id.
		fn by(w: &Wallet, c: &CoinRow) -> impl Fn(&[u8; 32]) -> String {
			let key = w.keys.leaf(&c.owner_nonce).unwrap();
			move |id| hex(sign(&key, id).as_ref())
		}

		/// The operator at the address it answers on, serving `plans`.
		fn operator(plans: &[&Value]) -> String {
			operator_answering(json!({"challenge": "11".repeat(32), "expires_in_seconds": 60, "plans": plans}))
		}

		fn refused(out: &[Value], id: &Value) -> String {
			let v = out.iter().find(|v| v["plan_id"] == *id).unwrap_or_else(|| panic!("plan {} is answered: {:?}", id, out));
			v["refused"].as_str().unwrap_or_else(|| panic!("plan {} is refused: {}", id, v)).to_string()
		}

		/// The operator holds one real step of a plan the wallet once made
		/// from coin H (gone since), and its attestation. It serves, beside
		/// the wallet's one real plan of coin C, that step grafted onto the
		/// wallet's largest live coin V, a plan of C under an id that is not
		/// its own, and a plan of V attested by another key. The restore keeps
		/// C's plan, checked against C, and the old plan of H unchecked (the
		/// wallet does not hold H); it refuses the rest, keeps nothing of
		/// them, and V stays live and unplanned.
		#[test]
		fn a_restore_keeps_only_the_plans_the_wallet_made_from_its_own_coins() {
			let w0 = wallet_for_tests("http://127.0.0.1:1/");
			let (h, c, v) = (coin(&w0, 0x11, 100_000), coin(&w0, 0x13, 200_000), coin(&w0, 0x12, 500_000));
			let real_step = step(&w0, 0x21, h.value, h.value);
			let real = served(&w0, &h, std::slice::from_ref(&real_step), by(&w0, &h));
			let ok = served(&w0, &c, &[step(&w0, 0x22, c.value, c.value)], by(&w0, &c));
			// The real step replayed under a plan naming V, its fee making it
			// add up from V's value: its id is the honest id of V and that
			// step, its attestation the real plan's.
			let held_attestation = real["attestation"].clone();
			let graft = served(&w0, &v, &[grafted(&real_step, &v)], |_| held_attestation.as_str().unwrap().to_string());
			let mut wrong_id = ok.clone();
			wrong_id["plan_id"] = json!("ab".repeat(32));
			let stranger = Keypair::from_seckey_slice(&Secp256k1::new(), &[0x42; 32]).unwrap();
			let other_key = served(&w0, &v, &[step(&w0, 0x23, v.value, v.value)], |id| hex(sign(&stranger, id).as_ref()));

			let mut w = wallet_for_tests(&operator(&[&ok, &graft, &wrong_id, &other_key, &real]));
			hold(&w, &c);
			hold(&w, &v);
			let out = w.restore_plans().unwrap();
			println!("the restore: {}", serde_json::to_string_pretty(&out).unwrap());

			let kept = |id: &Value| out.iter().find(|x| x["plan_id"] == *id && x.get("refused").is_none()).cloned();
			assert_eq!(kept(&ok["plan_id"]).expect("C's plan is kept")["coin_checked"], true, "checked against C");
			assert_eq!(kept(&real["plan_id"]).expect("H's plan is kept")["coin_checked"], false, "H is not held: checked later");
			assert!(refused(&out, &graft["plan_id"]).contains("attestation"), "the grafted step");
			assert!(refused(&out, &wrong_id["plan_id"]).contains("the id served is not the id"), "the wrong id");
			assert!(refused(&out, &other_key["plan_id"]).contains("attestation"), "another key's attestation");

			let stored: Vec<String> = w.store.plans().unwrap().into_iter().map(|p| p.0).collect();
			assert_eq!(stored.len(), 2, "{:?}", stored);
			assert!(stored.contains(&ok["plan_id"].as_str().unwrap().to_string()));
			assert!(stored.contains(&real["plan_id"].as_str().unwrap().to_string()));
			assert!(w.store.nonce(&[0x23; 32]).unwrap().is_none(), "nothing of a refused plan is kept");
			assert_eq!(w.store.coin(&v.leaf_id).unwrap().unwrap().state, "live");
			assert!(!w.planned_coins().unwrap().contains(&v.leaf_id), "V is named by no plan the wallet keeps");
		}

		/// The grafted plan of V served while the wallet does not hold V yet:
		/// kept unchecked. Once V is the wallet's, taking up the plan's first
		/// step is refused before anything is kept or marked, and the next
		/// sync's check sets the plan aside for good: V stays live and
		/// unplanned. A real plan whose coin turns up later checks out.
		#[test]
		fn a_restored_plan_gives_up_no_coin_the_wallet_did_not_plan() {
			let w0 = wallet_for_tests("http://127.0.0.1:1/");
			let (h, c, v) = (coin(&w0, 0x11, 100_000), coin(&w0, 0x13, 200_000), coin(&w0, 0x12, 500_000));
			let real_step = step(&w0, 0x21, h.value, h.value);
			let real = served(&w0, &h, std::slice::from_ref(&real_step), by(&w0, &h));
			let held_attestation = real["attestation"].clone();
			let graft = served(&w0, &v, &[grafted(&real_step, &v)], |_| held_attestation.as_str().unwrap().to_string());
			let ok = served(&w0, &c, &[step(&w0, 0x22, c.value, c.value)], by(&w0, &c));

			let mut w = wallet_for_tests(&operator(&[&graft, &ok]));
			let out = w.restore_plans().unwrap();
			assert!(out.iter().all(|x| x.get("refused").is_none() && x["coin_checked"] == false), "{:?}", out);
			hold(&w, &v);
			hold(&w, &c);

			let gid = graft["plan_id"].as_str().unwrap().to_string();
			let body = |w: &Wallet, id: &str| -> Value {
				let (_, _, b, _, _) = w.store.plans().unwrap().into_iter().find(|p| p.0 == id).unwrap();
				serde_json::from_str(&b).unwrap()
			};
			// The status of the step as the operator serves it: done, its
			// record whatever the operator likes.
			let status_step = json!({"state": "done", "record": "00", "round_txid": "00".repeat(32)});
			let b = body(&w, &gid);
			let e = w.take_up_step(&gid, 0, &b, &status_step).expect_err("the take-up is refused");
			println!("the first step of the grafted plan: {}", e);
			assert!(e.to_string().contains("did not make it from coin"), "{}", e);
			assert_eq!(w.store.coin(&v.leaf_id).unwrap().unwrap().state, "live", "V is not marked spent");

			let mut b = body(&w, &gid);
			let e = w.recheck_restored_plan(&gid, &mut b, &graft).expect_err("set aside");
			assert!(e.to_string().contains("attestation"), "{}", e);
			assert!(body(&w, &gid).get("refused").is_some(), "kept as refused");
			assert!(!w.planned_coins().unwrap().contains(&v.leaf_id), "V is named by no plan the wallet keeps");
			assert_eq!(w.store.coin(&v.leaf_id).unwrap().unwrap().state, "live");

			let oid = ok["plan_id"].as_str().unwrap().to_string();
			let mut b = body(&w, &oid);
			w.recheck_restored_plan(&oid, &mut b, &ok).expect("C's plan checks out");
			assert_eq!(body(&w, &oid)["first_checked"], true);
			assert!(w.planned_coins().unwrap().contains(&c.leaf_id), "C is planned");
		}

		/// The body the wallet keeps for plan `id`.
		fn kept(w: &Wallet, id: &str) -> Value {
			let (_, _, b, _, _) = w.store.plans().unwrap().into_iter().find(|p| p.0 == id).unwrap();
			serde_json::from_str(&b).unwrap()
		}

		/// A plan of no step, one of 2048 steps (whose count a byte wraps to
		/// none in the id), one whose steps do not add up from the coin's
		/// value, and one that names one step twice are each refused at the
		/// restore, and nothing of them is kept.
		#[test]
		fn a_restore_refuses_a_plan_whose_steps_no_wallet_makes() {
			let w0 = wallet_for_tests("http://127.0.0.1:1/");
			let c = coin(&w0, 0x13, 200_000);
			let none = served(&w0, &c, &[], by(&w0, &c));
			let one = step(&w0, 0x22, c.value, c.value);
			let many = served(&w0, &c, &vec![one.clone(); 2048], by(&w0, &c));
			let unbalanced = served(&w0, &c, &[step(&w0, 0x24, c.value + 1, c.value)], by(&w0, &c));
			let twice = served(&w0, &c, &[one.clone(), one.clone()], by(&w0, &c));

			let mut w = wallet_for_tests(&operator(&[&none, &unbalanced, &twice]));
			hold(&w, &c);
			let out = w.restore_plans().unwrap();
			println!("the restore: {}", serde_json::to_string_pretty(&out).unwrap());
			assert!(refused(&out, &none["plan_id"]).contains("holds 0 steps"), "no step");
			assert!(refused(&out, &unbalanced["plan_id"]).contains("is not what the coin before it holds"), "unbalanced");
			assert!(refused(&out, &twice["plan_id"]).contains("another leaf of the plan has"), "a step named twice");
			assert!(w.store.plans().unwrap().is_empty(), "nothing is kept");
			let mut w = wallet_for_tests(&operator(&[&many]));
			hold(&w, &c);
			let out = w.restore_plans().unwrap();
			assert!(refused(&out, &many["plan_id"]).contains("holds 2048 steps"), "2048 steps");
			assert!(w.store.plans().unwrap().is_empty(), "nothing is kept");
			assert!(w.store.nonce(&[0x22; 32]).unwrap().is_none(), "no step's nonce is kept");
		}

		/// A plan grafted onto V, restored before V is the wallet's and then
		/// taken up and called done by the operator: while unchecked it does
		/// not hold V back once V arrives (V is neither planned nor any plan's
		/// current coin, and no payment is refused for want of releasing it),
		/// and the wallet checks it against V on its own, before it asks the
		/// operator anything, and sets it aside: V stays live.
		#[test]
		fn an_unchecked_restored_plan_holds_no_coin_back_and_is_checked_without_the_operator() {
			let w0 = wallet_for_tests("http://127.0.0.1:1/");
			let (h, v) = (coin(&w0, 0x11, 100_000), coin(&w0, 0x12, 500_000));
			let real_step = step(&w0, 0x21, h.value, h.value);
			let real = served(&w0, &h, std::slice::from_ref(&real_step), by(&w0, &h));
			let held_attestation = real["attestation"].clone();
			let graft = served(&w0, &v, &[grafted(&real_step, &v)], |_| held_attestation.as_str().unwrap().to_string());

			let mut w = wallet_for_tests(&operator(&[&graft]));
			let out = w.restore_plans().unwrap();
			assert_eq!(out[0]["coin_checked"], false, "{:?}", out);
			let gid = graft["plan_id"].as_str().unwrap().to_string();
			hold(&w, &v);

			// Before anything checks it: no step taken up, V would be the
			// plan's current coin.
			assert!(!w.planned_coins().unwrap().contains(&v.leaf_id), "V is not planned while the plan is unchecked");
			assert!(w.plan_currents().unwrap().iter().all(|(_, l, _)| *l != v.leaf_id), "V is no plan's current coin");
			let asset = AssetId::from_str(&v.asset).unwrap();
			assert!(w.short_of_plans(asset, 1, "refused").unwrap().is_none(), "no payment waits on releasing V");
			assert_eq!(w.store.coin(&v.leaf_id).unwrap().unwrap().state, "live");

			// The operator says the step is done, and the wallet took its leaf
			// up while it did not hold V: the plan is done, every step taken,
			// and never asked about again. The wallet checks it all the same.
			let mut b = kept(&w, &gid);
			b["steps"][0]["leaf_id"] = json!("ab".repeat(32));
			w.store.update_plan_body(&gid, &b.to_string()).unwrap();
			w.store.set_plan(&gid, "done", None).unwrap();
			assert!(w.planned_coins().unwrap().contains(&"ab".repeat(32)), "the leaf it took up is planned");
			assert!(!w.planned_coins().unwrap().contains(&v.leaf_id), "V still is not");
			let out = w.progress_plans().unwrap();
			println!("the plans at sync, the operator unreachable: {}", serde_json::to_string_pretty(&out).unwrap());
			let v_out = out.iter().find(|x| x["plan_id"] == json!(gid)).expect("the plan is answered");
			assert!(v_out["refused"].as_str().unwrap().contains("attestation"), "{}", v_out);
			assert!(kept(&w, &gid).get("refused").is_some(), "kept as refused");
			assert_eq!(w.store.coin(&v.leaf_id).unwrap().unwrap().state, "live", "V is not marked spent");
			assert!(!w.planned_coins().unwrap().contains(&"ab".repeat(32)), "nothing of the plan is named any more");
			assert!(w.check_restored_plans().unwrap().is_empty(), "a refused plan is checked no more");
		}

		/// A real plan of C restored before C is the wallet's, its first step
		/// taken up meanwhile: once C arrives the wallet checks the plan
		/// against it, reads the plan's dates from C's expiry (the restore
		/// had none: a sync_by in 1970 wakes the wallet at once, forever), and
		/// marks C spent by the step it gave C up to. One whose first step
		/// is not taken up leaves C live, with its dates read the same.
		#[test]
		fn a_restored_plan_whose_coin_comes_later_takes_its_dates_and_spends_it() {
			let w0 = wallet_for_tests("http://127.0.0.1:1/");
			let (c, d) = (coin(&w0, 0x13, 200_000), coin(&w0, 0x14, 300_000));
			let pc = served(&w0, &c, &[step(&w0, 0x22, c.value, c.value)], by(&w0, &c));
			let pd = served(&w0, &d, &[step(&w0, 0x23, d.value, d.value), step(&w0, 0x25, d.value, d.value)], by(&w0, &d));
			let mut w = wallet_for_tests(&operator(&[&pc, &pd]));
			w.restore_plans().unwrap();
			let (cid, did) = (pc["plan_id"].as_str().unwrap().to_string(), pd["plan_id"].as_str().unwrap().to_string());
			assert_eq!(kept(&w, &cid)["expiry"], 0, "the restore reads no expiry without the coin");
			let mut b = kept(&w, &cid);
			b["steps"][0]["leaf_id"] = json!("cd".repeat(32));
			w.store.update_plan_body(&cid, &b.to_string()).unwrap();
			hold(&w, &c);
			hold(&w, &d);

			let out = w.check_restored_plans().unwrap();
			println!("the check once C and D arrive: {}", serde_json::to_string_pretty(&out).unwrap());
			let b = kept(&w, &cid);
			assert_eq!(b["first_checked"], true);
			assert_eq!(b["expiry"], c.expiry);
			assert_eq!(b["covered_until"], covered_until(c.expiry, 1));
			assert_eq!(b["sync_by"], sync_by(c.expiry, 1));
			let row = w.store.coin(&c.leaf_id).unwrap().unwrap();
			assert_eq!(row.state, "spent", "C was given up by the step taken up");
			assert_eq!(row.spent_by.as_deref(), Some(format!("plan {} step 1", cid).as_str()));
			assert!(out.iter().any(|x| x["plan_id"] == json!(cid) && x["coin_spent_by_step_1"] == true));
			let currents = w.plan_currents().unwrap();
			let (_, current, by_date) = currents.iter().find(|p| p.0 == cid).unwrap();
			assert_eq!((current.as_str(), *by_date), ("cd".repeat(32).as_str(), sync_by(c.expiry, 1)), "the step's leaf, by C's dates");

			let b = kept(&w, &did);
			assert_eq!((b["first_checked"].clone(), b["expiry"].clone()), (json!(true), json!(d.expiry)));
			assert_eq!(b["sync_by"], sync_by(d.expiry, 2));
			assert_eq!(b["covered_until"], covered_until(d.expiry, 2));
			assert_eq!(w.store.coin(&d.leaf_id).unwrap().unwrap().state, "live", "no step of D's plan was taken up");
			assert!(w.planned_coins().unwrap().contains(&d.leaf_id), "D is planned once checked");
		}

		/// The check itself: a plan names the coin's own asset and value, and
		/// a plan kept by an older restore without its attestation is checked
		/// once the status serves it.
		#[test]
		fn a_restored_plan_names_its_coins_asset_and_value() {
			let w = wallet_for_tests("http://127.0.0.1:1/");
			let c = coin(&w, 0x13, 200_000);
			hold(&w, &c);
			let ok = served(&w, &c, &[step(&w, 0x22, c.value, c.value - 1_000)], by(&w, &c));
			let id = ok["plan_id"].as_str().unwrap();
			let mut body = json!({"coin": ok["coin"], "asset": ok["asset"], "value": ok["value"], "steps": ok["steps"],
				"attestation": ok["attestation"], "restored": true});
			w.check_restored_plan(id, &body, &c).expect("the wallet made it");
			body["value"] = json!("200001");
			assert!(w.check_restored_plan(id, &body, &c).unwrap_err().to_string().contains("another asset or value"));
			body["value"] = ok["value"].clone();
			body["asset"] = json!(AssetId::from_slice(&[8; 32]).unwrap().to_string());
			assert!(w.check_restored_plan(id, &body, &c).unwrap_err().to_string().contains("another asset or value"));
			body["asset"] = ok["asset"].clone();
			body["steps"][0]["margin"] = json!("301");
			assert!(w.check_restored_plan(id, &body, &c).unwrap_err().to_string().contains("its id is not the id"));
			body["steps"][0]["margin"] = json!("300");
			body["attestation"] = Value::Null;
			assert!(w.check_restored_plan(id, &body, &c).unwrap_err().to_string().contains("attestation"));
		}
	}

	#[test]
	fn a_plan_stands_on_its_last_step_taken_up_whose_round_is_not_lost() {
		let body = |steps: serde_json::Value| json!({"steps": steps});
		assert_eq!(Wallet::current_coin("c0", &body(json!([{}, {}]))), "c0", "no step taken up");
		assert_eq!(Wallet::current_coin("c0", &body(json!([{"leaf_id": "l1"}, {}]))), "l1");
		assert_eq!(Wallet::current_coin("c0", &body(json!([{"leaf_id": "l1"}, {"leaf_id": "l2"}]))), "l2");
		assert_eq!(Wallet::current_coin("c0", &body(json!([{"leaf_id": "l1", "lost": true}, {"leaf_id": "l2"}]))), "c0",
			"a step whose round is lost did not happen, nor did any after it");
		assert_eq!(Wallet::current_coin("c0", &body(json!([{"leaf_id": "l1"}, {"leaf_id": "l2", "lost": true}]))), "l1");
		assert_eq!(Wallet::current_coin("c0", &body(json!([{"leaf_id": "l1", "lost": false}]))), "l1", "a round that came back");
	}
}
