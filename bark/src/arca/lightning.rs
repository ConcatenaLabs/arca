//! Paying over Lightning out of the tree, and the BOLT11 invoices it reads.
//!
//! A wallet pays an invoice in asset A out of its coins in A: they go,
//! through checkpoints and a reassignment, into an `htlc-1` leaf of its own
//! key locked to the invoice's payment hash (the operator claims it with the
//! preimage; the wallet refunds it after the timeout) and the change, and the
//! operator pays the invoice through its node in A. Before anything is signed
//! the wallet reads the invoice itself: a Bitcoin invoice is paid in native
//! BTC, never from a Sequentia leaf; an invoice names the asset it is paid in
//! (SeqLN's `a` field), and coins of another asset never pay it; it is for an
//! amount, unexpired, and in an asset the operator serves over Lightning,
//! whose node is up; the operator's fee for it is within the wallet's bound.
//! Every coin it spends outlives the lock ([`super::pay::lock_outlives`]: the
//! leaf's timeout, its exit delay and the unroll), since the leaf carries the
//! earliest expiry of its coins and its refund opens only at its timeout.
//!
//! The payment is then followed until the operator says how it went:
//! `paid`, with a preimage the wallet checks against the hash (the proof of
//! payment, and the leaf the operator's); or `failed`, after which the wallet
//! takes the leaf back through its collaborative path, co-signed, into a new
//! leaf of its own. A payment the operator never decides is the wallet's to
//! take back on the chain by the leaf's refund path, after its timeout and
//! its exit delay (`exit`).

use std::collections::{BTreeMap, HashSet};
use std::str::FromStr;

use elements::AssetId;
use serde_json::{json, Value};

use arca_covenant::{HtlcDirection, HtlcTerms, LeafId, MedianTime, NewLeaf, RelativeTime, Sweep, ValidCoin, ValidOrigin};

use super::chain::hex;
use super::pay::{In, Out};
use super::wallet::{amount, sign, Wallet};
use super::{random32, Error};

/// Where the wallet keeps its payments over Lightning: a map from the
/// payment hash (hex) to what it knows of the payment.
pub(crate) const SENDS: &str = "lightning_sends";

/// A BOLT11 invoice, as far as the wallet reads it. The signature is not
/// checked here: the operator's node checks it before anything is paid, and
/// the wallet reads the fields only to refuse early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invoice {
	/// The currency of its human-readable part: `sqrt`, `tsqt` or `sqt` on
	/// Sequentia, `bc`, `tb`, `tbs` or `bcrt` on Bitcoin.
	pub currency: String,
	pub amount_msat: Option<u64>,
	pub timestamp: u64,
	pub payment_hash: [u8; 32],
	/// The asset it is paid in (SeqLN's tagged field `a`, 29); none on
	/// Bitcoin.
	pub asset: Option<AssetId>,
	pub expiry: u64,
	pub description: Option<String>,
}

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
	const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
	let mut chk: u32 = 1;
	for v in values {
		let b = chk >> 25;
		chk = ((chk & 0x1ffffff) << 5) ^ (*v as u32);
		for (i, g) in GEN.iter().enumerate() {
			if (b >> i) & 1 == 1 {
				chk ^= g;
			}
		}
	}
	chk
}

/// `n` bits from `groups` of five, as bytes (the last one padded).
fn to_bytes(groups: &[u8]) -> Vec<u8> {
	let mut out = vec![];
	let (mut acc, mut bits) = (0u32, 0u32);
	for g in groups {
		acc = (acc << 5) | *g as u32;
		bits += 5;
		while bits >= 8 {
			bits -= 8;
			out.push((acc >> bits) as u8);
			acc &= (1 << bits) - 1;
		}
	}
	out
}

fn to_int(groups: &[u8]) -> u64 {
	groups.iter().fold(0u64, |a, g| (a << 5) | *g as u64)
}

/// The networks of each currency: Sequentia's by SeqLN's network name, and
/// Bitcoin's.
pub fn network_of(currency: &str) -> Option<(&'static str, bool)> {
	Some(match currency {
		"sqt" => ("sequentia", true),
		"tsqt" => ("sequentia-testnet", true),
		"sqrt" => ("sequentia-regtest", true),
		"bc" => ("bitcoin", false),
		"tb" => ("testnet", false),
		"tbs" => ("signet", false),
		"bcrt" => ("regtest", false),
		_ => return None,
	})
}

/// Reads a BOLT11 invoice.
pub fn parse_invoice(s: &str) -> Result<Invoice, Error> {
	let bad = |why: &str| Error::Parse(format!("the invoice: {}", why));
	let s = s.trim();
	let s = s.strip_prefix("lightning:").unwrap_or(s);
	if s.chars().any(|c| c.is_ascii_uppercase()) && s.chars().any(|c| c.is_ascii_lowercase()) {
		return Err(bad("mixed case"));
	}
	let s = s.to_lowercase();
	let sep = s.rfind('1').ok_or_else(|| bad("no separator"))?;
	let (hrp, data) = (&s[..sep], &s[sep + 1..]);
	let rest = hrp.strip_prefix("ln").ok_or_else(|| bad("not a Lightning invoice (ln…)"))?;
	let cur_end = rest.find(|c: char| c.is_ascii_digit()).unwrap_or(rest.len());
	let currency = rest[..cur_end].to_string();
	let amount = &rest[cur_end..];
	let amount_msat = if amount.is_empty() { None } else {
		let (digits, mult) = match amount.chars().last() {
			Some(c) if c.is_ascii_digit() => (amount, None),
			Some(c) => (&amount[..amount.len() - 1], Some(c)),
			None => (amount, None),
		};
		let n: u64 = digits.parse().map_err(|_| bad("an amount that is not a number"))?;
		// One unit is 10^11 msat; the multipliers divide it.
		let msat = match mult {
			None => n.checked_mul(100_000_000_000),
			Some('m') => n.checked_mul(100_000_000),
			Some('u') => n.checked_mul(100_000),
			Some('n') => n.checked_mul(100),
			Some('p') if n % 10 == 0 => Some(n / 10),
			_ => None,
		}.ok_or_else(|| bad("an amount it cannot read"))?;
		Some(msat)
	};
	let mut groups = vec![];
	for c in data.bytes() {
		groups.push(CHARSET.iter().position(|x| *x == c).ok_or_else(|| bad("a character outside bech32"))? as u8);
	}
	let mut check: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
	check.push(0);
	check.extend(hrp.bytes().map(|b| b & 31));
	check.extend(&groups);
	if groups.len() < 7 + 104 + 6 || polymod(&check) != 1 {
		return Err(bad("its checksum does not hold"));
	}
	let body = &groups[..groups.len() - 6 - 104];
	let timestamp = to_int(&body[..7]);
	let mut at = 7;
	let (mut payment_hash, mut asset, mut expiry, mut description) = (None, None, 3600, None);
	while at + 3 <= body.len() {
		let tag = body[at];
		let len = to_int(&body[at + 1..at + 3]) as usize;
		let field = body.get(at + 3..at + 3 + len).ok_or_else(|| bad("a tagged field runs past the end"))?;
		match (tag, len) {
			(1, 52) => payment_hash = Some(<[u8; 32]>::try_from(&to_bytes(field)[..32]).expect("32 bytes")),
			(29, 52) => {
				let b = &to_bytes(field)[..32];
				asset = Some(AssetId::from_str(&hex(b)).map_err(|e| bad(&format!("its asset: {}", e)))?);
			},
			(6, _) => expiry = to_int(field),
			(13, _) => description = String::from_utf8(to_bytes(field)).ok(),
			_ => {},
		}
		at += 3 + len;
	}
	Ok(Invoice {
		currency, amount_msat, timestamp, payment_hash: payment_hash.ok_or_else(|| bad("no payment hash"))?, asset, expiry, description,
	})
}

/// The fee the operator charges for a payment of `amount` in `asset`, from
/// its `info`: `lightning_ppm` of it, rounded up, and `lightning_base`.
pub(crate) fn fee_of(info: &Value, asset: AssetId, amount: u64) -> Result<u64, Error> {
	let a = info["assets"].as_array().into_iter().flatten().find(|a| a["asset"].as_str() == Some(&asset.to_string()))
		.ok_or_else(|| Error::Refused(format!("the operator does not serve asset {}", asset)))?;
	let fees = &a["fees"];
	if fees.is_null() {
		return Err(Error::Refused(format!("the operator publishes no fees in asset {} now", asset)));
	}
	let ppm = fees["lightning_ppm"].as_u64().unwrap_or(0);
	let base = if fees["lightning_base"].is_null() { 0 } else { amount_of(&fees["lightning_base"])? };
	Ok(((amount as u128 * ppm as u128).div_ceil(1_000_000) + base as u128).min(u64::MAX as u128) as u64)
}

/// A payment's [`Error::Short`] as the invoice amounts its figures are: the
/// selection counts what the payment takes, the invoice's amount and the
/// operator's fee on it ([`fee_of`]), and a program asks for an amount.
/// `most` becomes the largest amount whose payment and fee fit in it (the fee
/// only grows with the amount, so every smaller amount fits too), no more
/// than the operator's most for one payment; `all` the amount whose payment
/// and fee make it exactly, when one does. No figure, the words alone, when
/// that amount is nothing or its fee is above the wallet's bound `bound`
/// (ppm), which refuses it. Any other error as it is.
pub(crate) fn invoice_short(info: &Value, asset: AssetId, bound: u64, e: Error) -> Error {
	let Error::Short { asset: a, most, all, live, message } = e else { return e };
	let figures = || -> Result<Option<(u64, Option<u64>)>, Error> {
		let cap = max_payment(info, asset, "send").as_str().and_then(|m| m.parse::<u64>().ok()).unwrap_or(u64::MAX);
		let takes = |v: u64| -> Result<u64, Error> { Ok(v.saturating_add(fee_of(info, asset, v)?)) };
		// The largest amount whose payment and fee are at most `t`.
		let within = |t: u64| -> Result<u64, Error> {
			let (mut lo, mut hi) = (0u64, t);
			while lo < hi {
				let mid = lo + (hi - lo).div_ceil(2);
				if takes(mid)? <= t { lo = mid } else { hi = mid - 1 }
			}
			Ok(lo)
		};
		let pays = |v: u64| -> Result<bool, Error> { Ok(v > 0 && v <= cap && super::round::fee_within(fee_of(info, asset, v)?, v, bound)) };
		let m = within(most)?.min(cap);
		if !pays(m)? {
			return Ok(None);
		}
		let all = match all {
			Some(t) => {
				let v = within(t)?;
				if v > m && takes(v)? == t && pays(v)? { Some(v) } else { None }
			},
			None => None,
		};
		Ok(Some((m, all)))
	};
	match figures() {
		Ok(Some((most, all))) => Error::Short { asset: a, most, all, live, message },
		_ => Error::Refused(message),
	}
}

fn amount_of(v: &Value) -> Result<u64, Error> {
	amount(v, "an amount")
}

/// Why a leaf received under a hash is not held for good yet
/// ([`Wallet::received_held`]): `why` for people; `payment` while the payer
/// has not paid (or the wallet has not seen it paid), which no round bounds;
/// else `round`, the round that makes the leaf, `Some(None)` for one not
/// built yet or not read yet.
pub(crate) struct NotHeld {
	pub why: String,
	pub round: Option<Option<String>>,
	pub payment: bool,
}

impl Wallet {
	pub(crate) fn sends(&self) -> Result<BTreeMap<String, Value>, Error> {
		Ok(self.store.meta(SENDS)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default())
	}

	pub(crate) fn set_send(&self, hash: &str, v: Value) -> Result<(), Error> {
		let mut m = self.sends()?;
		m.insert(hash.to_string(), v);
		self.store.set_meta(SENDS, &serde_json::to_string(&m).expect("a map"))
	}

	/// Pays the BOLT11 `invoice` out of the wallet's coins of its asset: see
	/// the [module documentation](self). `from` names the asset the coins
	/// are to be of, which must be the invoice's. `max_fee_ppm` raises the
	/// wallet's bound on the operator's fee for this payment.
	pub fn lightning_pay(&mut self, invoice: &str, from: Option<AssetId>, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		self.lightning_pay_until(invoice, from, max_fee_ppm, None)
	}

	/// [`Self::lightning_pay`], the `htlc-1` leaf timing out at `timeout` (a
	/// median time) when named: within the operator's window for a payment's
	/// timeout, which the operator checks; a little past its least
	/// otherwise. A payment of the operator's own invoice, for a payment into
	/// its tree, is settled inside the operator, and its receiver's leaf
	/// times out the operator's gap before this one.
	pub fn lightning_pay_until(&mut self, invoice: &str, from: Option<AssetId>, max_fee_ppm: Option<u64>, timeout: Option<u32>)
		-> Result<Value, Error>
	{
		self.lightning_pay_shown(invoice, from, max_fee_ppm, timeout, None)
	}

	/// What paying the BOLT11 `invoice` would take, with nothing signed and
	/// nothing kept: the amount, the operator's fee, the margins of the
	/// coins it would spend, and what leaves the wallet in all (`spends`:
	/// the coins less the change), with the coins (`gives`) and the change. A program shows it, then pays with
	/// `shown` ([`Self::lightning_pay_shown`]).
	pub fn lightning_pay_quote(&mut self, invoice: &str, from: Option<AssetId>, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		self.lightning_pay_quote_until(invoice, from, max_fee_ppm, None)
	}

	/// [`Self::lightning_pay_quote`] of a payment whose `htlc-1` leaf times
	/// out at `timeout` when named ([`Self::lightning_pay_until`]): the coins
	/// a payment may take depend on how long its lock lasts
	/// ([`super::pay::lock_outlives`]), so a payment that names a timeout is
	/// quoted with it. The quote names the timeout it counted (`timeout`) and
	/// the median time its coins outlive (`coins_outlive`).
	pub fn lightning_pay_quote_until(&mut self, invoice: &str, from: Option<AssetId>, max_fee_ppm: Option<u64>, timeout: Option<u32>)
		-> Result<Value, Error>
	{
		let _quote = self.quoting();
		let p = self.pay_checks(invoice, from, max_fee_ppm)?;
		let at = p.timeout(timeout)?;
		// A probe of the leaf the payment would make, for the margins: its key
		// is derived and kept nowhere.
		let nonce = self.keys.owner_nonce()?;
		let owner = self.keys.leaf_xonly(&nonce)?;
		let terms = HtlcTerms { direction: HtlcDirection::Send, payment_hash: p.inv.payment_hash,
			timeout: MedianTime::from_consensus(at).map_err(|e| Error::Refused(e.to_string()))?, operator_delay: p.operator_delay };
		let exit_delay = self.exit_delay().max(p.owner_delay);
		let landing = p.landing_rule.map(|l| arca_covenant::Landing { own_index: true, ..l }.terms(p.asset, p.value + p.fee))
			.transpose().map_err(|e| Error::Refused(e.to_string()))?;
		let leaf = NewLeaf { lock_landing: None, lock: None, v2: false, owner, owner_nonce: nonce, creator_nonce: random32(), exit_delay, htlc: Some(terms), landing };
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let htlc = Out { payer_mailbox: None, asset: p.asset, value: p.value + p.fee, leaf, mailbox, until: None };
		let base_min = Self::min_leaf(&p.info, p.asset)?;
		self.check_send_return_room(&p.info, p.asset, p.value + p.fee, &leaf, base_min, p.landing_rule)?;
		let min = base_min.max(p.landing_rule.map_or(0, |l| l.allowance.saturating_add(1)));
		let htlc_out = ExplicitOutputOf::explicit_of(&htlc, self);
		let bound = max_fee_ppm.unwrap_or(super::DEFAULT_MAX_FEE_PPM);
		let outlive = super::pay::lock_outlives(at, exit_delay);
		let (inputs, margin, change) = self.choose_coins_alone_first(&p.info, p.asset, p.value + p.fee, &htlc_out, min, super::places::Spend::Pay,
			outlive).map_err(|e| invoice_short(&p.info, p.asset, bound, e))?;
		let mut quote = Self::pay_quote_of(&p, &inputs, margin, change);
		quote["timeout"] = json!(at);
		quote["coins_outlive"] = json!(outlive);
		self.quoted(Ok(quote))
	}

	/// The quote of a payment as [`Self::lightning_pay_quote`] answers it.
	fn pay_quote_of(p: &PayChecks, inputs: &[In], margin: u64, change: u64) -> Value {
		let total: u64 = inputs.iter().map(|i| i.coin.value).sum();
		let checkpoints: u64 = inputs.iter().map(|i| i.coin.value - i.checkpoint_value).sum();
		json!({"payment_hash": hex(&p.inv.payment_hash), "asset": p.asset.to_string(), "amount": p.value.to_string(),
			"fee": p.fee.to_string(), "margins": (checkpoints + margin).to_string(), "spends": total.saturating_sub(change).to_string(),
			"expires_at": p.inv.timestamp.saturating_add(p.inv.expiry), "description": p.inv.description,
			// The most one payment out of the tree may move over the operator's node in the asset
			// now, as it publishes it: above it, it refuses the payment (unless the invoice is its
			// own, paid inside it). Null when it publishes none.
			"max_payment": max_payment(&p.info, p.asset, "send"),
			// The coins it would spend and the change it would leave: a program that settles that
			// change in the operator's next round prices it from these.
			"gives": inputs.iter().map(|i| i.row.leaf_id.clone()).collect::<Vec<_>>(), "change": change.to_string()})
	}

	fn pay_as_shown(quote: &Value, shown: Option<&Value>) -> Result<(), Error> {
		if let Some(s) = shown {
			for k in ["payment_hash", "asset", "amount", "fee", "spends"] {
				if s[k] != quote[k] {
					return Err(Error::Refused(format!("the payment's {} changed since it was shown: it is now {}; nothing is signed", k,
						quote[k])));
				}
			}
		}
		Ok(())
	}

	/// [`Self::lightning_pay_until`], going ahead, with `shown`, only on the
	/// fee and on what leaves the wallet in all that a
	/// [`Self::lightning_pay_quote`] showed.
	pub fn lightning_pay_shown(&mut self, invoice: &str, from: Option<AssetId>, max_fee_ppm: Option<u64>, timeout: Option<u32>,
		shown: Option<&Value>) -> Result<Value, Error>
	{
		self.lightning_pay_spend(invoice, from, max_fee_ppm, timeout, shown, super::places::Spend::Pay)
	}

	/// [`Self::lightning_pay_shown`] for a spend of `spend`: the leg of a
	/// cross-chain swap paid to another party takes no trade proceeds while
	/// the wallet sets an instant limit ([`super::places`]); a payment
	/// ([`super::places::Spend::Pay`]) takes them as any coin. When coins
	/// that need a round first would have paid the leg (trade proceeds,
	/// coins at the operator's depth limit, coins too near their exit date
	/// for the lock), the refusal names them ([`Error::SettleFirst`]), and
	/// those still the wallet's to give up go into the next round at once,
	/// when the coins it makes could pay the leg ([`Self::settle_for_leg`]):
	/// the leg, asked again, goes ahead once that round has made them coins
	/// it can spend. A payment gives up nothing by itself: its refusal is the
	/// caller's to act on.
	pub(crate) fn lightning_pay_spend(&mut self, invoice: &str, from: Option<AssetId>, max_fee_ppm: Option<u64>, timeout: Option<u32>,
		shown: Option<&Value>, spend: super::places::Spend) -> Result<Value, Error>
	{
		let p = self.pay_checks(invoice, from, max_fee_ppm)?;
		let PayChecks { asset, value, fee, ref hash, ref info, operator_delay, owner_delay, .. } = p;
		let inv = p.inv.clone();
		let at = p.timeout(timeout)?;
		let timeout = MedianTime::from_consensus(at).map_err(|e| Error::Refused(e.to_string()))?;
		let nonce = self.keys.owner_nonce()?;
		let owner = self.keys.leaf_xonly(&nonce)?;
		let terms = HtlcTerms { direction: HtlcDirection::Send, payment_hash: inv.payment_hash, timeout, operator_delay };
		let exit_delay = self.exit_delay().max(owner_delay);
		let landing = p.landing_rule.map(|l| arca_covenant::Landing { own_index: true, ..l }.terms(asset, value + fee))
			.transpose().map_err(|e| Error::Refused(e.to_string()))?;
		let leaf = NewLeaf { lock_landing: None, lock: None, v2: false, owner, owner_nonce: nonce, creator_nonce: random32(), exit_delay, htlc: Some(terms), landing };
		terms.check(exit_delay).map_err(|e| Error::Refused(e.to_string()))?;
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let htlc = Out { payer_mailbox: None, asset, value: value + fee, leaf, mailbox, until: None };
		let base_min = Self::min_leaf(info, asset)?;
		self.check_send_return_room(info, asset, value + fee, &leaf, base_min, p.landing_rule)?;
		let min = base_min.max(p.landing_rule.map_or(0, |l| l.allowance.saturating_add(1)));
		let htlc_out = ExplicitOutputOf::explicit_of(&htlc, self);
		// Every coin taken outlives the lock: its timeout, the leaf's exit
		// delay and the unroll, the figure the quote counted.
		let outlive = super::pay::lock_outlives(at, exit_delay);
		// Count pending refresh coins without taking them back before accepting
		// what was shown. Check again on the actual plan below.
		if shown.is_some() {
			let _quote = self.quoting();
			let (inputs, margin, change) = self.choose_coins_alone_first(info, asset, value + fee, &htlc_out, min, spend, outlive)
				.map_err(|e| invoice_short(info, asset, max_fee_ppm.unwrap_or(super::DEFAULT_MAX_FEE_PPM), e))?;
			Self::pay_as_shown(&Self::pay_quote_of(&p, &inputs, margin, change), shown)?;
		}
		// The coins a cross-chain leg waits for a round of are named by the
		// selection ([`Error::SettleFirst`]); the leg's swap goes on asking
		// until it lapses, so those named go into the next round now, and it
		// goes ahead once that round has made them coins it can spend. The
		// refusal is the answer whatever that refresh meets: what it waits
		// for is the round, and a refresh that could not be made is noted.
		let (inputs, margin, change) = match self.choose_coins_alone_first(info, asset, value + fee, &htlc_out, min, spend, outlive) {
			Err(e @ Error::SettleFirst { .. }) if spend == super::places::Spend::CrossChain => {
				if let Error::SettleFirst { coins, .. } = &e {
					self.settle_for_leg(info, asset, coins, outlive);
				}
				return Err(e);
			},
			Err(e) => return Err(invoice_short(info, asset, max_fee_ppm.unwrap_or(super::DEFAULT_MAX_FEE_PPM), e)),
			r => r?,
		};
		Self::pay_as_shown(&Self::pay_quote_of(&p, &inputs, margin, change), shown)?;
		self.store.put_nonce(&nonce, &owner.serialize(), "lightning")?;
		let hash = hash.clone();
		let mut outs = vec![htlc];
		if change > 0 {
			let leaf = self.own_leaf_of("change", info, asset, change)?;
			outs.push(Out { payer_mailbox: None, asset, value: change, leaf, mailbox, until: None });
		}
		self.set_send(&hash, json!({"invoice": invoice, "asset": asset.to_string(), "amount": value.to_string(), "fee": fee.to_string(),
			"htlc_owner": hex(&owner.serialize()), "state": "requested"}))?;
		let answer = match self.transfer_paying(&inputs, &outs, invoice) {
			Ok(a) => a,
			Err(e @ Error::Server { .. }) => {
				// Refused: nothing of it stands, and the invoice may be paid
				// again some other way.
				let mut m = self.sends()?;
				m.remove(&hash);
				self.store.set_meta(SENDS, &serde_json::to_string(&m).expect("a map"))?;
				return Err(e);
			},
			Err(e) => return Err(e),
		};
		Ok(json!({
			"paying": {"payment_hash": hash, "asset": asset.to_string(), "amount": value.to_string(), "fee": fee.to_string(),
				"description": inv.description},
			"inputs": inputs.iter().map(|i| i.row.leaf_id.clone()).collect::<Vec<_>>(),
			"margins": {"checkpoints": inputs.iter().map(|i| (i.coin.value - i.checkpoint_value).to_string()).collect::<Vec<_>>(),
				"reassignment": margin.to_string()},
			"change": if change > 0 { json!(change.to_string()) } else { Value::Null },
			"transfer": answer,
		}))
	}

	/// The coins of `named`, which the refusal of a cross-chain leg of
	/// `asset` names ([`Error::SettleFirst`]), that the wallet gives up by
	/// itself for the leg, each once: live coins of `asset`, whatever they
	/// need the round for. Left out, whatever names them:
	/// - a resting order's coin, whose refresh cancels the order;
	/// - a coin held out as spent by another device of the wallet
	///   ([`Self::spent_elsewhere`]), and a coin of a plan
	///   ([`Self::planned_coins`]), neither the wallet's to move;
	/// - a channel coin, which a refresh would close;
	/// - a board the operator holds lost, which settles in no round;
	/// - a coin not live (not final yet, or given up already), which waits
	///   for its round as it is.
	fn leg_coins_to_settle(&self, asset: AssetId, named: &[String]) -> Result<Vec<String>, Error> {
		let asset = asset.to_string();
		let elsewhere = self.spent_elsewhere()?;
		let planned = self.planned_coins()?;
		let mut seen = HashSet::new();
		let mut eligible: Vec<String> = vec![];
		for id in named {
			if !seen.insert(id) {
				continue;
			}
			let Some(c) = self.store.coin(id)? else { continue };
			let lost_board = c.kind == "board" && c.note.contains(super::wallet::BOARD_LOST);
			if c.asset == asset && c.state == "live" && !lost_board && !super::resting::is_order_coin(&c)
				&& !elsewhere.contains(&c.leaf_id) && !planned.contains(&c.leaf_id) && self.channel_worth(&c)?.is_none()
			{
				eligible.push(c.leaf_id);
			}
		}
		Ok(eligible)
	}

	/// Why no coin the operator's next round makes could pay a cross-chain
	/// leg whose coins must outlive `outlive`, by the terms it publishes
	/// (`info`); `None` when one could. A round's new leaf is the wallet's
	/// own, no reassignment from a round, and of a format the wallet reads,
	/// so what may still hold it back is:
	/// - a depth limit of 0, which every coin is at;
	/// - its life: a batch's lifetime, or for a batch without a sweep the
	///   operator's service horizon, as [`Self::board_expiry`] counts it. The
	///   leg, asked again, locks from then on, so the leaf must outlive
	///   `outlive`, and not reach its exit deadline, by as long as the round
	///   may take to be final ([`Self::final_within`]).
	///
	/// A refresh made all the same would be paid for again after each round,
	/// for as long as the leg is asked.
	fn round_cannot_pay_leg(&self, info: &Value, outlive: u32) -> Result<Option<&'static str>, Error> {
		if super::pay::depth_limit(info) == Some(0) {
			return Ok(Some("the operator's depth limit is 0: a coin fresh from a round is at it already, so no round makes one the leg \
				can spend; the coins stay as they are"));
		}
		let batches = &info["batches"];
		let lifetime = batches["collect_after_seconds"].as_u64().filter(|_| batches["no_sweep"].as_bool() == Some(true))
			.unwrap_or(super::wallet::BOARD_LIFETIME as u64);
		let now = self.now()?.to_consensus_u32() as u64;
		let needed = (outlive as u64).max(now + arca_covenant::WalletPolicy::EXIT_DEADLINE as u64 + 1);
		if now.saturating_add(lifetime) < needed.saturating_add(self.final_within(info, None)?.most) {
			return Ok(Some("the operator serves a coin fresh from a round too short a time to be locked until the leg's timeout and the \
				refund after it, so no round makes one the leg can spend; the coins stay as they are"));
		}
		Ok(None)
	}

	/// Puts through the operator's next round the coins of `named` that
	/// [`Self::leg_coins_to_settle`] allows, for a cross-chain leg of `asset`
	/// that waits for them and whose coins must outlive `outlive`, within the
	/// wallet's own fee bound ([`Self::settle_first`]: no payment or trade
	/// takes them back while they wait). Asked again while they wait, it
	/// gives up nothing twice; and it gives up nothing when the coins that
	/// round makes could not pay the leg either
	/// ([`Self::round_cannot_pay_leg`]), which is noted once. It answers
	/// nothing, as the leg's refusal stands whatever it meets: a settle that
	/// fails, and each coin left out of the round, is noted in the wallet's
	/// refusals, and a note that cannot be kept is dropped.
	fn settle_for_leg(&mut self, info: &Value, asset: AssetId, named: &[String], outlive: u32) {
		let what = format!("putting the coins of asset {} a cross-chain leg waits for through the next round", asset);
		let settled = match self.leg_coins_to_settle(asset, named) {
			Ok(eligible) if eligible.is_empty() => return,
			Ok(eligible) => match self.round_cannot_pay_leg(info, outlive) {
				Ok(None) => self.settle_first(&eligible, None, None),
				Ok(Some(why)) => {
					// The leg is asked every few seconds until its swap lapses.
					if !self.store.refusals().is_ok_and(|r| r.iter().any(|(_, w, y)| *w == what && y == why)) {
						let _ = self.store.refused(&what, why);
					}
					return;
				},
				Err(e) => Err(e),
			},
			Err(e) => Err(e),
		};
		match settled {
			Err(why) => { let _ = self.store.refused(&what, &why.to_string()); },
			Ok(v) => for left in v["left"].as_array().into_iter().flatten() {
				let _ = self.store.refused(&format!("{} (coin {})", what, left["leaf_id"].as_str().unwrap_or("?")),
					left["why"].as_str().unwrap_or("left out of the round"));
			},
		}
	}

	/// Verifies before signing or quoting an outgoing Lightning payment that,
	/// should the payment fail, a cooperative `take_back` of its HTLC leaf
	/// leaves at least `min_leaf` and satisfies any supervised landing
	/// allowance after checkpoint and reassignment margins.
	fn check_send_return_room(
		&self,
		info: &Value,
		asset: AssetId,
		htlc_value: u64,
		htlc_leaf: &NewLeaf,
		min_leaf: u64,
		rule: Option<arca_covenant::Landing>,
	) -> Result<(), Error> {
		let timeout = htlc_leaf.htlc.map_or_else(
			|| MedianTime::from_consensus(1_900_000_000).expect("valid median time"),
			|t| t.timeout,
		);
		let coin = ValidCoin {
			id: LeafId([0; 32]),
			leaf: htlc_leaf.policy(self.operator, self.genesis),
			asset,
			value: htlc_value,
			sweep: None,
			expiry: timeout,
			hops: 1,
			origin: ValidOrigin::Transfer { inputs: vec![], outputs: vec![], index: 0 },
		};
		let m = self.margins(info, asset)?;
		let cp = self.checkpoint_margin_of(&coin, &m)?;
		let probe_leaf = NewLeaf {
			lock_landing: None,
			lock: None,
			owner: self.operator,
			owner_nonce: [0; 32],
			creator_nonce: [0; 32],
			exit_delay: self.exit_delay(),
			htlc: None,
			landing: rule.map(|l| arca_covenant::LandingTerms {
				program: l.program,
				asset,
				min_value: 1,
				own_index: true,
			}),
			v2: rule.is_none() && self.asks_vtxo2(),
		};
		let probe_val = rule.map_or(1, |l| l.allowance.saturating_add(1));
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let probe = Out { payer_mailbox: None, asset, value: probe_val, leaf: probe_leaf, mailbox, until: None };
		let re = self.reassignment_margin_of(&coin, &probe, &m)?;
		let checked = self.reclaim_margins_within_bound(&coin, cp, re, &probe)?;
		let final_val = checked.value();
		if final_val < min_leaf {
			return Err(Error::Refused(format!(
				"if this payment failed, taking its leaf of {} back after margins of {} would leave {}, below the operator's smallest leaf in asset {}, {}",
				htlc_value, cp.saturating_add(re), final_val, asset, min_leaf,
			)));
		}
		if let Some(l) = rule {
			arca_covenant::Landing { own_index: true, ..l }.terms(asset, final_val).map_err(|e| Error::Refused(e.to_string()))?;
		}
		Ok(())
	}

	/// What the wallet reads of an invoice before paying it, and the terms
	/// the operator publishes for a payment: refused as
	/// [`Self::lightning_pay`] says.
	fn pay_checks(&mut self, invoice: &str, from: Option<AssetId>, max_fee_ppm: Option<u64>) -> Result<PayChecks, Error> {
		let inv = parse_invoice(invoice)?;
		match network_of(&inv.currency) {
			Some((net, false)) => return Err(Error::Refused(format!("the invoice is a Bitcoin invoice ({}): it is paid in native BTC, on \
				Bitcoin, over the Bitcoin side, never from a Sequentia leaf; nothing is signed", net))),
			None => return Err(Error::Refused(format!("the invoice's currency {:?} is no network this wallet knows", inv.currency))),
			Some(_) => {},
		}
		let asset = inv.asset.ok_or_else(|| Error::Refused("the invoice names no asset: on Sequentia an invoice names the asset it is \
			paid in (its field a); nothing is signed".into()))?;
		if let Some(f) = from {
			if f != asset {
				return Err(Error::Refused(format!("the invoice is to be paid in asset {}, and the wallet was asked to pay it from coins \
					of asset {}: a coin in one asset never pays an invoice in another; nothing is signed", asset, f)));
			}
		}
		let msat = inv.amount_msat.ok_or_else(|| Error::Refused("the invoice names no amount; nothing is signed".into()))?;
		if msat % 1000 != 0 {
			return Err(Error::Refused(format!("the invoice asks {} msat, not a whole number of atoms; nothing is signed", msat)));
		}
		let value = msat / 1000;
		let wall = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
		if inv.timestamp.saturating_add(inv.expiry) <= wall + 60 {
			return Err(Error::Refused("the invoice has expired, or expires within a minute; nothing is signed".into()));
		}
		let hash = hex(&inv.payment_hash);
		if let Some(p) = self.sends()?.get(&hash) {
			return Err(Error::Refused(format!("the wallet is paying this invoice already, or paid it: {}", p)));
		}
		// A lock of the wallet's under the same hash gives the same thing to
		// the same payee straight ([`super::lock`]): paid through the operator
		// as well, the payee could claim both with the one preimage.
		if let Some(l) = self.lock_rec("payer", &hash)?.filter(|l| super::lock::lock_stands(l)) {
			return Err(Error::Refused(format!("the wallet has locked under hash {} already ({}): paying it through the operator as \
				well would give it twice; nothing is signed", hash, l["state"])));
		}
		let info = self.server_info()?;
		let leg = info["assets"].as_array().into_iter().flatten().find(|a| a["asset"].as_str() == Some(&asset.to_string()))
			.map(|a| a["lightning"].clone())
			.ok_or_else(|| Error::Refused(format!("the operator does not serve asset {}; nothing is signed", asset)))?;
		let landing_rule = self.landing_rule(&info, asset)?;
		if let Some(rule) = landing_rule {
			if !super::wallet::makes_htlc_3(&info) {
				return Err(Self::supervised_refusal(asset, "this operator does not serve htlc-3 Lightning payments in it"));
			}
			let (frozen, paused) = self.landing_frozen(asset, &rule.program)?;
			if frozen || paused {
				return Err(Error::Refused(format!("this wallet's landing key for supervised asset {} is {}: the operator co-signs no \
					Lightning payment from it; nothing is signed", asset, if paused { "paused by the issuer" } else { "frozen by the issuer" })));
			}
		}
		if leg.is_null() {
			return Err(Error::Refused(format!("the operator runs no Lightning node in asset {}; nothing is signed", asset)));
		}
		if leg["state"] != "up" {
			return Err(Error::Refused(format!("the operator's Lightning node in asset {} is down: {}; nothing is signed", asset,
				leg["reason"].as_str().unwrap_or("no reason given"))));
		}
		if let (Some(net), Some((inv_net, _))) = (leg["network"].as_str(), network_of(&inv.currency)) {
			if net != inv_net {
				return Err(Error::Refused(format!("the invoice is for {}, and the operator's node runs on {}; nothing is signed", inv_net, net)));
			}
		}
		let fee = fee_of(&info, asset, value)?;
		let bound = max_fee_ppm.unwrap_or(super::DEFAULT_MAX_FEE_PPM);
		if !super::round::fee_within(fee, value, bound) {
			return Err(Error::Refused(format!("the operator charges {} of asset {} to pay {}, above the wallet's bound of {} ppm; nothing \
				is signed (--max-fee-ppm raises it for this payment)", fee, asset, value, bound)));
		}
		let send = &info["lightning"]["send"];
		let units = |k: &str| send[k].as_u64().and_then(|u| u16::try_from(u).ok()).and_then(|u| RelativeTime::from_units(u).ok())
			.ok_or_else(|| Error::Refused(format!("the operator publishes no {} for a payment over Lightning", k)));
		let operator_delay = units("operator_delay_units")?;
		let owner_delay = send_owner_delay(units("owner_delay_units")?, self.exit_delay().max(Self::delay(self.cfg.max_exit_delay_units)))?;
		let timeout_seconds = send_timeout_seconds(send)?;
		let now = self.now()?.to_consensus_u32();
		Ok(PayChecks { inv, asset, value, fee, hash, info, operator_delay, owner_delay, timeout_seconds, now, landing_rule })
	}

	/// What the server answered of a payment (`lightning_send`, or its status
	/// later): the `htlc-1` coin is kept out of what the wallet pays from
	/// while the payment is undecided, and gone once paid.
	pub(crate) fn payment_answered(&mut self, p: &Value) -> Result<(), Error> {
		let hash = p["payment_hash"].as_str().unwrap_or("").to_string();
		let mut rec = self.sends()?.get(&hash).cloned().unwrap_or_else(|| json!({}));
		let leaf = p["htlc_leaf_id"].as_str().unwrap_or("").to_string();
		rec["htlc_leaf_id"] = json!(leaf);
		let state = p["state"].as_str().unwrap_or("");
		match state {
			"paid" => {
				let pre = p["preimage"].as_str().unwrap_or("");
				let bytes = super::chain::unhex32(pre)?;
				if hex(&arca_covenant::script::sha256(&bytes)) != hash {
					return Err(Error::Refused(format!("the operator says payment {} is paid, with a preimage of another hash", hash)));
				}
				rec["state"] = json!("paid");
				rec["preimage"] = json!(pre);
				// The leaf is the operator's now: spent, by the payment.
				if self.store.coin(&leaf)?.is_some_and(|c| c.state != "spent") {
					self.store.set_coin_spent(&leaf, &format!("the payment over Lightning of hash {}, paid (preimage {})", hash, pre))?;
				}
			},
			"failed" => {
				rec["state"] = json!(rec["state"].as_str().filter(|s| *s == "returned").unwrap_or("failed"));
				rec["reason"] = p["reason"].clone();
			},
			_ => {
				rec["state"] = json!("paying");
				if let Some(c) = self.store.coin(&leaf)? {
					if c.state == "live" {
						self.store.set_coin_state(&leaf, "paying", &format!("the htlc-1 leaf of the payment of hash {}: the operator is paying \
							the invoice", hash))?;
					}
				}
			},
		}
		self.set_send(&hash, rec)
	}

	/// Follows every payment over Lightning the operator has not decided:
	/// a paid one is closed with its preimage; a failed one is taken back,
	/// its `htlc-1` leaf co-signed into a new leaf of the wallet's own.
	pub(crate) fn progress_lightning(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		for (hash, rec) in self.sends()? {
			match self.slice_item(&format!("send {}", hash)) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				super::slice::Item::Stop => break,
			}
			let state = rec["state"].as_str().unwrap_or("").to_string();
			if state == "paid" && rec["released"] != true {
				out.push(self.release_paid(&hash).unwrap_or_else(|e| json!({"payment_hash": hash, "state": "paid", "error": e.to_string()})));
				continue;
			}
			if !matches!(state.as_str(), "paying" | "failed") {
				continue;
			}
			if state == "paying" {
				match self.server.post("lightning_send_status", &json!({"payment_hash": hash})) {
					Ok(p) => self.payment_answered(&p)?,
					Err(e) => {
						out.push(json!({"payment_hash": hash, "error": e.to_string()}));
						continue;
					},
				}
			}
			let rec = self.sends()?.get(&hash).cloned().unwrap_or_default();
			if rec["state"] == "failed" {
				out.push(match self.take_back(&hash) {
					Ok(v) => v,
					Err(e) => json!({"payment_hash": hash, "state": "failed", "error": e.to_string()}),
				});
			} else if rec["state"] == "paid" {
				out.push(self.release_paid(&hash).unwrap_or_else(|e| json!({"payment_hash": hash, "state": "paid", "error": e.to_string()})));
			} else {
				out.push(json!({"payment_hash": hash, "state": rec["state"], "preimage": rec["preimage"]}));
			}
		}
		Ok(out)
	}

	/// Releases the lowest nodes with RECLAIM-D the `htlc-1` leaf of the paid
	/// payment `hash` rests on: the leaf is the operator's, and its key the
	/// wallet's, so the nodes come back with their other coins only by this
	/// release. Signed only for a payment the wallet holds the preimage of,
	/// since before that the release would end the leaf's refund; each
	/// release names the round the operator names. Done once.
	fn release_paid(&mut self, hash: &str) -> Result<Value, Error> {
		let mut rec = self.sends()?.get(hash).cloned().unwrap_or_default();
		let leaf = rec["htlc_leaf_id"].as_str().unwrap_or("").to_string();
		let preimage = super::chain::unhex32(rec["preimage"].as_str().unwrap_or(""))?;
		let row = self.store.coin(&leaf)?.ok_or_else(|| Error::Refused(format!("the wallet holds no htlc-1 coin {}", leaf)))?;
		let record = Self::record_of(&row)?;
		let txs = self.base_txs(&record)?;
		let coin = self.resolve(&record, &txs, &arca_covenant::WalletPolicy { horizon: 0, ..self.receipt_policy(self.now()?) })
			.map_err(|e| Error::Refused(format!("the htlc-1 coin {}: {}", leaf, e)))?;
		let done = |w: &mut Self, r: &mut Value| { r["released"] = json!(true); w.set_send(hash, r.clone()) };
		if coin.release_nodes().is_empty() {
			done(self, &mut rec)?;
			return Ok(json!({"payment_hash": hash, "state": "paid", "preimage": rec["preimage"]}));
		}
		self.witnessed_now()?;
		let t = self.server.post("lightning_send_release_terms", &json!({"payment_hash": hash}))?;
		let nodes: Vec<&str> = t["nodes"].as_array().into_iter().flatten().filter_map(|n| n.as_str()).collect();
		let released: Vec<&str> = t["released"].as_array().into_iter().flatten().filter_map(|n| n.as_str()).collect();
		if !nodes.is_empty() && nodes.iter().all(|n| released.contains(n)) {
			done(self, &mut rec)?;
			return Ok(json!({"payment_hash": hash, "state": "paid", "released": released}));
		}
		let round: elements::Transaction = elements::encode::deserialize(&super::chain::unhex(t["round"]["tx"].as_str()
			.ok_or_else(|| Error::Refused("the operator names no final round to release for yet".into()))?)?)
			.map_err(|e| Error::Parse(e.to_string()))?;
		let c = t["round"]["connector_vout"].as_u64().unwrap_or(u64::MAX) as u32;
		let rels = arca_covenant::Release::for_paid_send(&coin, &preimage, &round, c)
			.map_err(|e| Error::Refused(format!("the release of payment {}: {}", hash, e)))?;
		let key = self.coin_key(&row.owner_nonce)?;
		let releases: Vec<Value> = rels.iter().map(|r| json!({"node": hex(&r.node_hash),
			"signature": hex(sign(&key, &r.message().digest).as_ref())})).collect();
		let a = self.hand_over("lightning_send_release", &json!({"payment_hash": hash, "round_txid": round.txid().to_string(),
			"releases": releases}))?;
		done(self, &mut rec)?;
		Ok(json!({"payment_hash": hash, "state": "paid", "released": a["released"]}))
	}

	/// Takes back the `htlc-1` leaf of the failed payment `hash`: through its
	/// collaborative path, co-signed, into a new leaf of the wallet's own.
	fn take_back(&mut self, hash: &str) -> Result<Value, Error> {
		let rec = self.sends()?.get(hash).cloned().unwrap_or_default();
		let leaf = rec["htlc_leaf_id"].as_str().unwrap_or("").to_string();
		let row = self.store.coin(&leaf)?.ok_or_else(|| Error::Refused(format!("the wallet holds no htlc-1 coin {}", leaf)))?;
		if row.state == "spent" {
			let mut r = rec.clone();
			r["state"] = json!("returned");
			self.set_send(hash, r)?;
			return Ok(json!({"payment_hash": hash, "state": "returned", "htlc_leaf_id": leaf}));
		}
		let info = self.server_info()?;
		let (_, a) = self.held(&row)?;
		let coin = a.valid;
		let asset = coin.asset;
		let m = self.margins(&info, asset)?;
		let cp = self.checkpoint_margin_of(&coin, &m)?;
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let (back, checked) = self.own_ending_out("returned", &info, &coin, &m, cp, mailbox)?;
		let input = In { lock: None, row, checkpoint_value: coin.value - cp, coin };
		let answer = self.transfer_back_checked(&[input], &[back], checked)?;
		let mut r = rec;
		r["state"] = json!("returned");
		r["returned_by"] = answer["transfer_id"].clone();
		self.set_send(hash, r)?;
		Ok(json!({"payment_hash": hash, "state": "returned", "htlc_leaf_id": leaf, "transfer": answer}))
	}

	/// Follows the payment `hash` for up to `wait`: until the operator says
	/// it is paid, or it failed and its leaf is taken back. What the wallet
	/// knows of it then.
	pub fn lightning_follow(&mut self, hash: &str, wait: std::time::Duration) -> Result<Value, Error> {
		let start = std::time::Instant::now();
		loop {
			let _ = self.progress_lightning()?;
			let rec = self.sends()?.get(hash).cloned().unwrap_or(Value::Null);
			let done = matches!(rec["state"].as_str(), Some("paid" | "returned"));
			if done || start.elapsed() >= wait {
				return Ok(rec);
			}
			std::thread::sleep(std::time::Duration::from_millis(500));
			super::chain::gap();
		}
	}

	/// Every payment over Lightning the wallet made, with what it knows.
	pub fn lightning_payments(&self) -> Result<Value, Error> {
		Ok(json!(self.sends()?))
	}
}

/// Where the wallet keeps its payments received over Lightning: a map from
/// the payment hash (hex) to what it knows of the payment.
pub(crate) const RECEIVES: &str = "lightning_receives";

/// The tag of a received payment's preimage, derived from its leaf's key.
const RECEIVE_PREIMAGE_TAG: &[u8] = b"Arca/lightning-receive-preimage";

/// The blocks a received leaf's claim keeps in hand at least before the
/// leaf's timeout, at the chain's interval, beyond its unroll and its exit
/// delay: time for the claim to be mined before the operator's refund can
/// be.
pub(crate) const CLAIM_MARGIN_BLOCKS: u64 = 3;

/// The share of a received leaf's lock, from its round's confirmation to its
/// timeout, that its claim keeps in hand when that is more than
/// [`CLAIM_MARGIN_BLOCKS`]: an eighth, so a client that wakes that much
/// late for the leaf's home date still claims it first.
pub(crate) const CLAIM_MARGIN_SHARE: u64 = 8;

/// The receive window the wallet assumes of an operator that publishes none.
const DEFAULT_WINDOW: u64 = 6 * 3600;

/// The `htlc-1` terms a published leaf carries (`htlc`), if any.
pub(crate) fn htlc_terms_of(v: &Value) -> Result<Option<HtlcTerms>, Error> {
	if v.is_null() {
		return Ok(None);
	}
	let bad = |why: String| Error::Parse(format!("a leaf's htlc-1 terms: {}", why));
	let direction = HtlcDirection::from_name(v["direction"].as_str().unwrap_or("")).ok_or_else(|| bad(format!("direction {}", v["direction"])))?;
	let payment_hash = super::chain::unhex32(v["payment_hash"].as_str().unwrap_or(""))?;
	let timeout = MedianTime::from_consensus(v["timeout"].as_u64().unwrap_or(0) as u32).map_err(|e| bad(e.to_string()))?;
	let operator_delay = v["operator_delay_units"].as_u64().and_then(|u| u16::try_from(u).ok())
		.ok_or_else(|| bad("no operator delay".into()))
		.and_then(|u| RelativeTime::from_units(u).map_err(|e| bad(e.to_string())))?;
	Ok(Some(HtlcTerms { direction, payment_hash, timeout, operator_delay }))
}

impl Wallet {
	pub(crate) fn receives(&self) -> Result<BTreeMap<String, Value>, Error> {
		Ok(self.store.meta(RECEIVES)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default())
	}

	pub(crate) fn set_receive(&self, hash: &str, v: Value) -> Result<(), Error> {
		let mut m = self.receives()?;
		m.insert(hash.to_string(), v);
		self.store.set_meta(RECEIVES, &serde_json::to_string(&m).expect("a map"))
	}

	/// The preimage of the payment received into the leaf of `nonce`, derived
	/// from that leaf's key, so the mnemonic and the nonce (which the leaf's
	/// record carries) give it back: `SHA256("Arca/lightning-receive-preimage"
	/// ‖ leaf secret key ‖ nonce)`.
	pub(crate) fn receive_preimage(&self, nonce: &[u8; 32]) -> Result<[u8; 32], Error> {
		use elements::hashes::{sha256, Hash, HashEngine};
		let key = self.keys.leaf(nonce)?;
		let mut e = sha256::Hash::engine();
		e.input(RECEIVE_PREIMAGE_TAG);
		e.input(&key.secret_bytes());
		e.input(nonce);
		Ok(sha256::Hash::from_engine(e).to_byte_array())
	}

	/// Asks to receive `amount` of `asset` over Lightning: an invoice the
	/// operator's node in the asset makes under a payment hash the wallet
	/// chose, whose preimage it alone holds, paid into an `htlc-1` leaf of the
	/// wallet's own in the asset's next round. The operator's fee comes out
	/// of the amount, within the wallet's bound (`max_fee_ppm`). Nothing is
	/// handed over until the wallet holds the leaf: `sync` then claims it
	/// with the preimage, which settles the payment.
	pub fn lightning_receive(&mut self, asset: AssetId, amount: u64, description: Option<&str>, max_fee_ppm: Option<u64>)
		-> Result<Value, Error>
	{
		self.lightning_receive_under(asset, amount, description, max_fee_ppm, None)
	}

	/// [`Self::lightning_receive`], under `hash` when named: a hash the
	/// wallet did not make, whose preimage reaches it later (a swap's, made
	/// on its other side). Such a receive is claimed only once the wallet
	/// holds the preimage ([`Self::lightning_receive_preimage`], or the
	/// operator's status once it knows it); until then its leaf is the
	/// wallet's to hold and counts nowhere.
	pub fn lightning_receive_under(&mut self, asset: AssetId, amount: u64, description: Option<&str>, max_fee_ppm: Option<u64>,
		hash: Option<[u8; 32]>) -> Result<Value, Error>
	{
		let (info, _, _, bound, _) = self.receive_checks(asset, amount, max_fee_ppm)?;
		let recv = &info["lightning"]["receive"];
		let operator_delay = recv["operator_delay_units"].as_u64().unwrap_or(0);
		let exit_delay = self.exit_delay();
		if exit_delay.units() as u64 <= operator_delay {
			return Err(Error::Refused(format!("the wallet's exit delay of {} units is not longer than the operator's delay of {}",
				exit_delay.units(), operator_delay)));
		}
		let nonce = self.keys.owner_nonce()?;
		let key = self.keys.leaf(&nonce)?;
		let owner = key.x_only_public_key().0;
		self.store.put_nonce(&nonce, &owner.serialize(), "lightning-receive")?;
		let given = hash.is_some();
		let hash = match hash {
			Some(h) => {
				if self.receives()?.contains_key(&hex(&h)) || self.sends()?.contains_key(&hex(&h)) {
					return Err(Error::Refused(format!("the wallet has a payment under hash {} already", hex(&h))));
				}
				h
			},
			None => arca_covenant::script::sha256(&self.receive_preimage(&nonce)?),
		};
		let rule = self.landing_rule(&info, asset)?.map(|r| arca_covenant::Landing { own_index: true, ..r });
		let digest = super::client::lightning_receive_digest(&self.genesis, &self.operator, &asset, amount, &hash, &owner, &nonce,
			exit_delay.units(), rule.as_ref().map(|r| &r.program));
		// The leaf is bound to the wallet's mailbox key when it is made, so a
		// restore from the mnemonic finds it before it is claimed.
		let (mailbox, mailbox_proof) = self.binding(&key)?;
		let mut body = json!({
			"asset": asset.to_string(), "amount": amount.to_string(), "payment_hash": hex(&hash), "owner": hex(&owner.serialize()),
			"owner_nonce": hex(&nonce), "exit_delay_units": exit_delay.units(),
			"owner_sig": hex(super::wallet::sign(&key, &digest).as_ref()), "mailbox": mailbox, "mailbox_proof": mailbox_proof,
		});
		if rule.is_some() || super::wallet::makes_htlc_3(&info) {
			body["record_formats"] = json!(arca_covenant::RECORD_FORMATS);
		}
		if let Some(r) = &rule {
			body["landing"] = json!(hex(&r.program));
		}
		if let Some(d) = description {
			body["description"] = json!(d);
		}
		let hash_hex = hex(&hash);
		let mut rec = json!({"state": "requested", "request": body, "asset": asset.to_string(), "amount": amount.to_string(),
			"nonce": hex(&nonce), "max_fee_ppm": bound, "window": recv["window_seconds"].as_u64().unwrap_or(DEFAULT_WINDOW)});
		if let Some(r) = &rule {
			rec["landing"] = arca_covenant::record_json::landing_json(r);
		}
		if given {
			rec["hash_given"] = json!(true);
		}
		self.set_receive(&hash_hex, rec)?;
		let r = match self.hand_over("lightning_receive", &body) {
			Ok(r) => r,
			Err(e @ Error::Server { .. }) => {
				let mut m = self.receives()?;
				m.remove(&hash_hex);
				self.store.set_meta(RECEIVES, &serde_json::to_string(&m).expect("a map"))?;
				return Err(e);
			},
			Err(e) => return Err(e),
		};
		let rec = self.receive_answered(&hash_hex, &r)?;
		Ok(json!({"invoice": rec["invoice"], "payment_hash": hash_hex, "asset": asset.to_string(), "amount": amount.to_string(),
			"fee": rec["fee"], "value": rec["value"], "expires_at": rec["expires_at"], "hash_given": given}))
	}

	/// What receiving `amount` of `asset` over Lightning would leave in the
	/// leaf, with nothing asked of the operator: its fee, out of the amount,
	/// and the leaf's value. Refused as [`Self::lightning_receive`] says.
	pub fn lightning_receive_quote(&mut self, asset: AssetId, amount: u64, max_fee_ppm: Option<u64>) -> Result<Value, Error> {
		let (info, fee, value, _, claim) = self.receive_checks(asset, amount, max_fee_ppm)?;
		let claimed = value.checked_sub(claim).filter(|v| *v > 0)
			.ok_or_else(|| Error::Refused(format!("the leaf's {} do not cover the margins of its claim, {}", value, claim)))?;
		Ok(json!({"asset": asset.to_string(), "amount": amount.to_string(), "fee": fee.to_string(), "value": value.to_string(),
			"claim_margins": claim.to_string(), "claimed": claimed.to_string(),
			// The most one payment into the tree may move over the operator's node in the asset now.
			"max_payment": max_payment(&info, asset, "receive")}))
	}

	/// The margins of the claim of a leaf of `value` received over Lightning,
	/// before the leaf exists: priced as the claim prices them, on a coin of
	/// the leaf's shape (an `htlc-1` receive leaf on the operator's terms)
	/// into a leaf of the wallet's own. A transaction's size depends on its
	/// scripts, not on the leaf's place in its tree, so the claim's margins
	/// are these.
	fn claim_margins(&self, info: &Value, asset: AssetId, value: u64) -> Result<u64, Error> {
		let units = info["lightning"]["receive"]["operator_delay_units"].as_u64().and_then(|u| u16::try_from(u).ok())
			.and_then(|u| RelativeTime::from_units(u).ok())
			.ok_or_else(|| Error::Refused("the operator publishes no delay for a payment received over Lightning".into()))?;
		let timeout = MedianTime::from_consensus(self.now()?.to_consensus_u32().saturating_add(7 * 86_400))
			.map_err(|e| Error::Refused(e.to_string()))?;
		let rule = self.landing_rule(info, asset)?.map(|r| arca_covenant::Landing { own_index: true, ..r });
		let probe_leaf = |htlc: Option<HtlcTerms>, probe_val: u64| -> Result<NewLeaf, Error> {
			let nonce = self.keys.owner_nonce()?;
			let landing = rule.map(|r| r.terms(asset, probe_val)).transpose().map_err(|e| Error::Refused(e.to_string()))?;
			Ok(NewLeaf { lock_landing: None, lock: None, v2: false, owner: self.keys.leaf_xonly(&nonce)?, owner_nonce: nonce, creator_nonce: random32(), exit_delay: self.exit_delay(),
				htlc, landing })
		};
		let terms = HtlcTerms { direction: HtlcDirection::Receive, payment_hash: [0; 32], timeout, operator_delay: units };
		let leaf = probe_leaf(Some(terms), value)?.policy(self.operator, self.genesis);
		let sweep = Some(Sweep { token: asset, r_program: [0; 32], operator: self.operator, notice: None, burn: false });
		let coin = ValidCoin { id: LeafId([0; 32]), leaf, asset, value, sweep, expiry: timeout, hops: 0,
			origin: ValidOrigin::Transfer { inputs: vec![], outputs: vec![], index: 0 } };
		let m = self.margins(info, asset)?;
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let own_val = rule.map_or(1, |r| r.allowance.saturating_add(1));
		let own = Out { payer_mailbox: None, asset, value: own_val, leaf: probe_leaf(None, own_val)?, mailbox, until: None };
		let cp = self.checkpoint_margin_of(&coin, &m)?;
		let re = self.reassignment_margin_of(&coin, &own, &m)?;
		self.reclaim_margins_within_bound(&coin, cp, re, &own)?;
		cp.checked_add(re).ok_or_else(|| Error::Refused("the claim margins overflow".into()))
	}

	/// What the wallet checks before it asks to receive: the operator serves
	/// the asset over Lightning, its node up and receiving, its fee within
	/// the wallet's bound, the leaf at least the operator's smallest, and the
	/// claim's margins within the wallet's own node-floor bound. The
	/// operator's information, the fee, the leaf's value, the bound and the
	/// claim margins.
	fn receive_checks(&mut self, asset: AssetId, amount: u64, max_fee_ppm: Option<u64>) -> Result<(Value, u64, u64, u64, u64), Error> {
		let info = self.server_info()?;
		let leg = info["assets"].as_array().into_iter().flatten().find(|a| a["asset"].as_str() == Some(&asset.to_string()))
			.map(|a| a["lightning"].clone())
			.ok_or_else(|| Error::Refused(format!("the operator does not serve asset {}", asset)))?;
		let landing_rule = self.landing_rule(&info, asset)?;
		if let Some(rule) = landing_rule {
			if !super::wallet::makes_htlc_3(&info) {
				return Err(Self::supervised_refusal(asset, "this operator does not serve htlc-3 Lightning receives in it"));
			}
			let (frozen, paused) = self.landing_frozen(asset, &rule.program)?;
			if frozen || paused {
				return Err(Error::Refused(format!("this wallet's landing key for supervised asset {} is {}: the operator co-signs no \
					Lightning receive into it", asset, if paused { "paused by the issuer" } else { "frozen by the issuer" })));
			}
		}
		if leg.is_null() {
			return Err(Error::Refused(format!("the operator runs no Lightning node in asset {}", asset)));
		}
		if leg["state"] != "up" {
			return Err(Error::Refused(format!("the operator's Lightning node in asset {} is down: {}", asset,
				leg["reason"].as_str().unwrap_or("no reason given"))));
		}
		if leg["receives"] != true {
			return Err(Error::Refused(format!("the operator's Lightning node in asset {} does not receive (it runs no hold-invoice \
				plugin)", asset)));
		}
		// The operator makes no invoice above its limit on one payment into the tree: said here
		// before anything is asked.
		if let Some(max) = max_payment(&info, asset, "receive").as_str().and_then(|m| m.parse::<u64>().ok()) {
			if amount > max {
				return Err(Error::Refused(format!("{} of asset {} is above the most the operator takes in one payment over Lightning \
					now, {}: receive it on the chain instead", amount, asset, max)));
			}
		}
		let fee = fee_of(&info, asset, amount)?;
		let bound = max_fee_ppm.unwrap_or(super::DEFAULT_MAX_FEE_PPM);
		if !super::round::fee_within(fee, amount, bound) {
			return Err(Error::Refused(format!("the operator charges {} of asset {} to receive {}, above the wallet's bound of {} ppm \
				(--max-fee-ppm raises it for this payment)", fee, asset, amount, bound)));
		}
		let value = amount.checked_sub(fee).filter(|v| *v > 0).ok_or_else(|| Error::Refused("the fee takes the whole amount".into()))?;
		let min = Self::min_leaf(&info, asset)?;
		if value < min {
			return Err(Error::Refused(format!("the leaf would hold {} (the {} asked, less the fee of {}), below the operator's smallest \
				leaf {}", value, amount, fee, min)));
		}
		if let Some(rule) = landing_rule {
			arca_covenant::Landing { own_index: true, ..rule }.terms(asset, value).map_err(|e| Error::Refused(e.to_string()))?;
		}
		let claim = self.claim_margins(&info, asset, value)?;
		let claimed = value.checked_sub(claim).filter(|v| *v >= min)
			.ok_or_else(|| Error::Refused(format!("after its claim margins of {}, the leaf's {} would leave less than the operator's \
				smallest leaf {}", claim, value, min)))?;
		if let Some(rule) = landing_rule {
			arca_covenant::Landing { own_index: true, ..rule }.terms(asset, claimed).map_err(|e| Error::Refused(e.to_string()))?;
		}
		Ok((info, fee, value, bound, claim))
	}

	/// The preimage of the payment the wallet receives under `hash`, a hash
	/// it did not make: kept once it opens the hash, and the leaf claimed
	/// with it at the next step.
	pub fn lightning_receive_preimage(&mut self, hash: &str, preimage: &[u8; 32]) -> Result<Value, Error> {
		let mut rec = self.receives()?.get(hash).cloned()
			.ok_or_else(|| Error::Refused(format!("the wallet receives nothing under hash {}", hash)))?;
		if hex(&arca_covenant::script::sha256(preimage)) != hash {
			return Err(Error::Refused(format!("the preimage does not open hash {}", hash)));
		}
		if rec["hash_given"] != true {
			return Err(Error::Refused(format!("the wallet made the preimage of hash {} itself", hash)));
		}
		if rec["preimage"].is_null() {
			rec["preimage"] = json!(hex(preimage));
			self.set_receive(hash, rec.clone())?;
		}
		Ok(json!({"payment_hash": hash, "state": rec["state"], "preimage": "held"}))
	}

	/// The preimage the wallet holds for the payment it receives under
	/// `hash`: its own, derived from the leaf's key, or one handed to it
	/// for a hash it did not make.
	fn preimage_for(&self, hash: &str, rec: &Value) -> Result<Option<[u8; 32]>, Error> {
		if rec["hash_given"] == true {
			return match rec["preimage"].as_str() {
				Some(p) => Ok(Some(super::chain::unhex32(p)?)),
				None => Ok(None),
			};
		}
		let nonce = super::chain::unhex32(rec["nonce"].as_str().unwrap_or(""))?;
		let p = self.receive_preimage(&nonce)?;
		if hex(&arca_covenant::script::sha256(&p)) != hash {
			return Err(Error::Store("the preimage the wallet derives does not open the hash".into()));
		}
		Ok(Some(p))
	}

	/// The preimage that claims the leaf received under `hash` into the leaf
	/// of owner nonce `nonce`: the one the wallet derives, or, for a hash it
	/// did not make, the one it was handed; refused while it has none.
	pub(crate) fn received_preimage(&self, hash: &[u8; 32], nonce: &[u8; 32]) -> Result<[u8; 32], Error> {
		let h = hex(hash);
		if let Some(mut rec) = self.receives()?.get(&h).filter(|r| r["hash_given"] == true).cloned() {
			if let Some(p) = self.preimage_for(&h, &rec)? {
				return Ok(p);
			}
			if let Ok(st) = self.server.post("lightning_receive_status", &json!({"payment_hash": h})) {
				let _ = self.take_served_preimage(&h, &mut rec, &st);
				if let Some(p) = self.preimage_for(&h, &rec)? {
					return Ok(p);
				}
			}
			return Err(Error::Refused(format!("the leaf received under hash {} is claimed only with its preimage, which the wallet does \
				not hold yet", h)));
		}
		let derived = self.receive_preimage(nonce)?;
		if arca_covenant::script::sha256(&derived) == *hash {
			return Ok(derived);
		}
		// Externally supplied hash whose `receives` record has not been restored
		// yet: try fetching the preimage from the operator's receive status, and
		// never return a derived preimage that does not open `hash`.
		if let Ok(st) = self.server.post("lightning_receive_status", &json!({"payment_hash": h})) {
			if let Some(p_str) = st["preimage"].as_str() {
				if let Ok(bytes) = super::chain::unhex32(p_str) {
					if arca_covenant::script::sha256(&bytes) == *hash {
						return Ok(bytes);
					}
				}
			}
		}
		Err(Error::Refused(format!("the leaf received under hash {} is claimed only with its preimage, which the wallet does not hold yet", h)))
	}

	/// The leaves received under a hash the wallet did not make whose
	/// preimage it does not hold yet, by leaf id.
	pub(crate) fn awaiting_preimage(&self) -> Result<std::collections::BTreeSet<String>, Error> {
		let mut out = std::collections::BTreeSet::new();
		for rec in self.receives()?.values() {
			if rec["hash_given"] != true || !rec["preimage"].is_null() {
				continue;
			}
			let Ok(nonce) = super::chain::unhex32(rec["nonce"].as_str().unwrap_or("")) else { continue };
			if let Some(leaf) = self.store.nonce(&nonce)?.and_then(|n| n.leaf_id) {
				out.insert(leaf);
			}
		}
		Ok(out)
	}

	/// The leaf the wallet receives under `hash`, as far as it holds it:
	/// `Ok(Err(not))` while it is not held for good yet (the receive not
	/// taken up, its round not come or not final: [`NotHeld`]); once it is held
	/// validated, its round final, an `htlc-1` receive leaf under `hash` of
	/// the value the operator answered the receive with and the operator's
	/// published delay, `Ok(Ok((asset, value, home_in)))`, `home_in` the
	/// seconds of median time to its home date (the latest moment it must
	/// start home to be claimed); `Err` when it never will be.
	pub(crate) fn received_held(&self, hash: &str) -> Result<Result<(AssetId, u64, u64), NotHeld>, Error> {
		let r = self.receives()?.get(hash).cloned()
			.ok_or_else(|| Error::Refused(format!("the wallet receives nothing under hash {}", hash)))?;
		if r["state"] != "issuing" {
			// Asked for and not paid yet (or not seen paid yet): the payer's
			// step, which no round bounds.
			let payment = matches!(r["state"].as_str(), Some("requested") | Some("waiting"));
			return Ok(Err(NotHeld { why: format!("the receive under hash {} is {}", hash, r["state"]),
				round: None, payment }));
		}
		let nonce = super::chain::unhex32(r["nonce"].as_str().unwrap_or(""))?;
		let Some(leaf) = self.store.nonce(&nonce)?.and_then(|n| n.leaf_id) else {
			// The leaf is the wallet's once the operator releases the round
			// that makes it: that round, once the wallet has read it, else
			// one not built yet.
			let round = r["participation"].as_str().and_then(|p| self.store.participation(p).ok().flatten()).and_then(|p| p.6);
			return Ok(Err(NotHeld { why: "the received leaf's round has not come".into(), round: Some(round), payment: false }));
		};
		let row = self.store.coin(&leaf)?.ok_or_else(|| Error::Store(format!("no coin {}", leaf)))?;
		if row.state != "receiving" {
			return Err(Error::Refused(format!("the received leaf is {}", row.state)));
		}
		let (_, a) = self.held(&row)?;
		if !a.all_final() {
			let round = a.bases.iter().find(|(_, f)| !f.is_final()).map(|(t, _)| t.txid().to_string());
			return Ok(Err(NotHeld { why: format!("the received leaf's round is not final: {}", a.waiting()), round: Some(round),
				payment: false }));
		}
		let coin = a.valid;
		let t = coin.leaf.htlc.ok_or_else(|| Error::Refused("the received leaf is no htlc-1 or htlc-3 leaf".into()))?;
		let info = self.server_info()?;
		match (self.landing_rule(&info, coin.asset)?, coin.leaf.landing) {
			(Some(own), Some(l)) => {
				if coin.leaf.template() != arca_covenant::Template::Htlc3 || !l.own_index || l.program != own.program {
					return Err(Error::Refused("the received leaf of a supervised asset is not an htlc-3 leaf landing at this wallet's landing key".into()));
				}
				let (frozen, paused) = self.landing_frozen(coin.asset, &own.program)?;
				if frozen || paused {
					return Err(Error::Refused(format!("this wallet's landing key for supervised asset {} is {}: nothing is to be handed over \
						for the received leaf", coin.asset, if paused { "paused by the issuer" } else { "frozen by the issuer" })));
				}
			},
			(Some(_), None) => {
				return Err(Error::Refused("the received leaf of a supervised asset is htlc-1 rather than htlc-3: nothing is to be handed over for it".into()));
			},
			(None, Some(_)) => {
				return Err(Error::Refused("the received leaf carries htlc-3 landing terms, and this wallet's node does not list the asset as supervised: nothing is to be handed over for it".into()));
			},
			(None, None) => {
				if coin.leaf.template() != arca_covenant::Template::Htlc1 {
					return Err(Error::Refused("the received leaf of an unsupervised asset is not an htlc-1 leaf".into()));
				}
			},
		}
		// The leaf's value is what the operator answered the receive with,
		// which the wallet checked against its fee bound then.
		let value = amount(&r["value"], "the receive's value")?;
		if t.direction != HtlcDirection::Receive || hex(&t.payment_hash) != hash || coin.asset.to_string() != r["asset"].as_str().unwrap_or("")
			|| coin.value != value
		{
			return Err(Error::Refused(format!("the received leaf is not the receive's: {} of {} under {}, the receive's {} of {}",
				coin.value, coin.asset, hex(&t.payment_hash), value, r["asset"])));
		}
		if info["lightning"]["receive"]["operator_delay_units"].as_u64() != Some(t.operator_delay.units() as u64) {
			return Err(Error::Refused("the received leaf's operator delay is not the one the operator publishes".into()));
		}
		let block = info["lightning"]["receive"]["block_seconds"].as_u64().unwrap_or(60).max(1);
		let (home_at, _) = self.receive_home(&coin, &a.bases, t.timeout.to_consensus_u32() as u64, block)?;
		let median = self.now()?.to_consensus_u32() as u64;
		Ok(Ok((coin.asset, coin.value, home_at.saturating_sub(median))))
	}

	/// Whether the wallet may hand over the price of the preimage of `hash`
	/// now, a hash it did not make (its other side's, in a swap): the leaf
	/// it receives under it held for good ([`Self::received_held`]), with
	/// its home date at least `need` seconds away, the time the other side
	/// can take to reveal the preimage and the wallet to claim with it.
	/// `{"ready": true, "home_in"}` when it may; `{"ready": false, "why",
	/// "waiting_for"}` while it may not yet; refused when it never will.
	/// `waiting_for` names the step: `payment` while the payer has not paid
	/// (or the wallet has not seen it paid), which no round bounds; else the
	/// step of the round that makes the leaf, as `settle_first` names it
	/// (`round`, `forfeits`, `block`, `certificate`, `anchor`, `release`),
	/// with `final_in_seconds` the most it takes from now and
	/// `usual_in_seconds` what it usually takes, counted from the operator's
	/// published round interval, block time, forfeit window, pass time,
	/// finality and anchor depth ([`Self::final_within`]). Each answer counts
	/// again from where the round stands; one given while the operator or the
	/// node cannot be read has no bound and no step.
	pub fn lightning_receive_ready(&self, hash: &str, need: u64) -> Result<Value, Error> {
		match self.received_held(hash)? {
			Err(not) => {
				let mut v = json!({"payment_hash": hash, "ready": false, "why": not.why});
				if not.payment {
					v["waiting_for"] = json!("payment");
				} else if let Some(round) = not.round {
					// Without the operator's settings or the node now, the
					// answer stands without its bound, and the next one has it.
					if let Ok(w) = self.server_info().and_then(|i| self.final_within(&i, round.as_deref())) {
						v["waiting_for"] = json!(w.step.name());
						v["final_in_seconds"] = json!(w.most);
						v["usual_in_seconds"] = json!(w.usual);
					}
				}
				Ok(v)
			},
			Ok((asset, value, home_in)) if home_in >= need => Ok(json!({"payment_hash": hash, "ready": true, "asset": asset.to_string(),
				"value": value.to_string(), "home_in": home_in})),
			Ok((_, _, home_in)) => Err(Error::Refused(format!("the leaf received under hash {} must start home in {} s, and the other \
				side can take {} s: nothing is to be handed over for it", hash, home_in, need))),
		}
	}

	/// The operator's payment into its tree under `hash`, as it serves it to
	/// anyone holding the hash: its invoice, its state, and the preimage once
	/// it knows it.
	pub fn lightning_lookup(&self, hash: &str) -> Result<Value, Error> {
		self.server.post("lightning_receive_status", &json!({"payment_hash": hash}))
	}

	/// Hands the operator the preimage of a payment into its tree: it decides
	/// a payment held inside the operator, and the operator serves it from
	/// then on.
	///
	/// Never the preimage of a payment the wallet receives under a hash of
	/// its own making: that preimage is the wallet's alone until it claims,
	/// and it leaves the wallet only with the claim of the leaf it holds
	/// ([`Self::claim_received`]), in the request that asks the operator's
	/// co-signature of that leaf, and only while the leaf could still be
	/// taken home should the co-signature not come. Handed over alone, it
	/// would let the operator settle the payment with no leaf of the
	/// wallet's to show for it, or with one whose refund is already open.
	pub fn lightning_post_preimage(&self, hash: &str, preimage: &[u8; 32]) -> Result<Value, Error> {
		if hex(&arca_covenant::script::sha256(preimage)) != hash {
			return Err(Error::Refused(format!("the preimage does not open hash {}", hash)));
		}
		if let Some(why) = own_preimage_kept(self.receives()?.get(hash)) {
			return Err(Error::Refused(why));
		}
		self.server.post("lightning_preimage", &json!({"payment_hash": hash, "preimage": hex(preimage)}))
	}

	/// Validates and normalizes the supervised `landing` JSON for a Lightning
	/// receive of `net_value` in `asset`, preferring the persisted terms
	/// served by the operator (`served["landing"]` or
	/// `served["landing_allowance"]`) over `fallback` so an operator allowance
	/// reload while the invoice is open never breaks issuance or restore.
	pub(crate) fn checked_receive_landing(
		&self,
		served: &Value,
		asset: AssetId,
		net_value: u64,
		fallback: Option<arca_covenant::Landing>,
	) -> Result<Option<Value>, Error> {
		let is_supervised = self.chain.supervised_assets()?.contains(&asset);
		if let Some(lj) = served.get("landing").filter(|v| !v.is_null()) {
			if !is_supervised {
				return Err(Error::Refused(format!("the operator serves supervised landing terms for unsupervised asset {}", asset)));
			}
			let prog_hex = lj["program"].as_str().ok_or_else(|| Error::Parse("receive landing.program".into()))?;
			let raw = super::chain::unhex(prog_hex)?;
			let program: [u8; 20] = raw.try_into().map_err(|_| Error::Parse("receive landing.program must be 20 bytes".into()))?;
			let own_program = self.keys.landing_program()?;
			if program != own_program {
				return Err(Error::Refused("the operator serves a receive landing program that does not belong to this wallet".into()));
			}
			let allowance = amount_of(&lj["allowance"])?;
			let rule = arca_covenant::Landing { program, allowance, own_index: true };
			rule.terms(asset, net_value).map_err(|e| Error::Refused(e.to_string()))?;
			return Ok(Some(arca_covenant::record_json::landing_json(&rule)));
		}
		if let Some(aj) = served.get("landing_allowance").filter(|v| !v.is_null()) {
			if !is_supervised {
				return Err(Error::Refused(format!("the operator serves a landing allowance for unsupervised asset {}", asset)));
			}
			let allowance = amount_of(aj)?;
			let program = self.keys.landing_program()?;
			let rule = arca_covenant::Landing { program, allowance, own_index: true };
			rule.terms(asset, net_value).map_err(|e| Error::Refused(e.to_string()))?;
			return Ok(Some(arca_covenant::record_json::landing_json(&rule)));
		}
		if let Some(r) = fallback {
			let rule = arca_covenant::Landing { own_index: true, ..r };
			rule.terms(asset, net_value).map_err(|e| Error::Refused(e.to_string()))?;
			return Ok(Some(arca_covenant::record_json::landing_json(&rule)));
		}
		if is_supervised {
			return Err(Error::Refused(format!("the operator serves no supervised landing terms for asset {}", asset)));
		}
		Ok(None)
	}

	/// The operator's answer to a request to receive, checked against what
	/// the wallet asked: the hash, asset and amount, a fee within the
	/// wallet's bound, and an invoice for exactly that, on the operator's
	/// node's network. Kept, and returned.
	fn receive_answered(&mut self, hash: &str, r: &Value) -> Result<Value, Error> {
		let mut rec = self.receives()?.get(hash).cloned().ok_or_else(|| Error::Store(format!("no receive {}", hash)))?;
		let asset = AssetId::from_str(rec["asset"].as_str().unwrap_or("")).map_err(|e| Error::Store(e.to_string()))?;
		let amount = amount_of(&rec["amount"])?;
		if r["payment_hash"].as_str() != Some(hash) || r["asset"].as_str() != Some(&asset.to_string()) || amount_of(&r["amount"])? != amount {
			return Err(Error::Refused(format!("the operator answers for another payment than the one asked: {}", r)));
		}
		let fee = amount_of(&r["fee"])?;
		let bound = rec["max_fee_ppm"].as_u64().unwrap_or(super::DEFAULT_MAX_FEE_PPM);
		if fee >= amount || amount_of(&r["value"])? != amount - fee || !super::round::fee_within(fee, amount, bound) {
			return Err(Error::Refused(format!("the operator's fee of {} for {} is above the wallet's bound of {} ppm, or its leaf is not 				the amount less the fee", fee, amount, bound)));
		}
		let invoice = r["invoice"].as_str().unwrap_or("").to_string();
		let inv = parse_invoice(&invoice)?;
		if hex(&inv.payment_hash) != hash || inv.asset != Some(asset) || inv.amount_msat != Some(amount * 1000) {
			return Err(Error::Refused("the operator's invoice is not for the payment the wallet asked for".into()));
		}
		let stored_fallback = rec.get("landing").filter(|l| !l.is_null()).and_then(|lj| {
			let program: [u8; 20] = super::chain::unhex(lj["program"].as_str()?).ok()?.try_into().ok()?;
			let allowance = amount_of(&lj["allowance"]).ok()?;
			Some(arca_covenant::Landing { program, allowance, own_index: true })
		});
		if r.get("landing").is_some_and(|v| !v.is_null())
			|| r.get("landing_allowance").is_some_and(|v| !v.is_null())
			|| stored_fallback.is_some()
		{
			if let Some(lj) = self.checked_receive_landing(r, asset, amount - fee, stored_fallback)? {
				rec["landing"] = lj;
			}
		}
		rec["state"] = json!("waiting");
		rec["invoice"] = json!(invoice);
		rec["fee"] = json!(fee.to_string());
		rec["value"] = json!((amount - fee).to_string());
		rec["expires_at"] = r["expires_at"].clone();
		self.set_receive(hash, rec.clone())?;
		Ok(rec)
	}

	/// Moves every payment the wallet asked to receive on: a request the
	/// operator never answered is asked again; once the payment is held,
	/// the operator's participation that wants the leaf is followed as the
	/// wallet's own (its round, the leaf validated from the published tree,
	/// the unroll authorisations handed over: `sync`'s participations); once
	/// the wallet holds the leaf, the leaf is claimed with the preimage, into
	/// a leaf of the wallet's own. A payment the operator failed back is
	/// `failed`, with its reason.
	pub(crate) fn progress_receives(&mut self) -> Result<Vec<Value>, Error> {
		let mut out = vec![];
		for (hash, rec) in self.receives()? {
			match self.slice_item(&format!("receive {}", hash)) {
				super::slice::Item::Go => {},
				super::slice::Item::Skip => continue,
				super::slice::Item::Stop => break,
			}
			let state = rec["state"].as_str().unwrap_or("").to_string();
			let step = match state.as_str() {
				// The request carries the wallet's signature: a hand-over.
				"requested" => match self.hand_over("lightning_receive", &rec["request"]) {
					Ok(r) => self.receive_answered(&hash, &r).map(|r| json!({"payment_hash": hash, "state": r["state"]})),
					Err(e) => Err(e),
				},
				"waiting" => self.receive_status(&hash),
				"issuing" | "claiming" => self.claim_received(&hash),
				_ => continue,
			};
			out.push(step.unwrap_or_else(|e| json!({"payment_hash": hash, "state": state, "error": e.to_string()})));
		}
		Ok(out)
	}

	/// Asks the operator how the payment `hash` stands: held, its leaf
	/// wanted by a participation the wallet then follows as its own.
	fn receive_status(&mut self, hash: &str) -> Result<Value, Error> {
		let st = self.server.post("lightning_receive_status", &json!({"payment_hash": hash}))?;
		let mut rec = self.receives()?.get(hash).cloned().unwrap_or_default();
		self.take_served_preimage(hash, &mut rec, &st)?;
		match st["state"].as_str() {
			Some("accepted") | Some("claimed") => {
				let pid = st["participation_id"].as_str().ok_or_else(|| Error::Refused("the operator names no participation".into()))?;
				if *pid != hex(&receive_participation_id(&super::chain::unhex32(hash)?)) {
					return Err(Error::Refused(format!("the operator names participation {} for the payment, which is not the one its \
						hash gives", pid)));
				}
				if self.store.participation_state(&pid)?.is_none() {
					// No coin given up; one leaf wanted, the wallet's.
					let mut w = json!({"nonce": rec["nonce"], "asset": rec["asset"], "value": rec["value"]});
					let landing_json = match rec.get("landing").filter(|l| !l.is_null()).cloned() {
						Some(l) => Some(l),
						None => match rec["asset"].as_str().and_then(|a| AssetId::from_str(a).ok()) {
							Some(a) => {
								let net_val = amount_of(&rec["value"]).unwrap_or(1);
								let fallback = self.server_info().and_then(|info| self.landing_rule(&info, a))?;
								let lj = self.checked_receive_landing(&st, a, net_val, fallback)?;
								if let Some(ref l) = lj {
									rec["landing"] = l.clone();
								}
								lj
							},
							None => None,
						},
					};
					if let Some(l) = landing_json {
						w["template"] = json!(arca_covenant::HTLC_3);
						w["landing"] = l;
					}
					let wanted = json!([w]);
					self.store.atomically(|s| {
						s.put_participation(pid, "{}", "[]", &wanted.to_string())?;
						s.set_participation(pid, "pending", None, None)
					})?;
				}
				rec["state"] = json!("issuing");
				rec["participation"] = json!(pid);
				rec["timeout"] = st["timeout"].clone();
			},
			Some("cancelled") => {
				rec["state"] = json!("failed");
				rec["reason"] = st["reason"].clone();
			},
			_ => {},
		}
		self.set_receive(hash, rec.clone())?;
		Ok(json!({"payment_hash": hash, "state": rec["state"], "operator": st["state"], "reason": rec["reason"]}))
	}

	/// A preimage the operator serves for a payment received under a hash
	/// the wallet did not make, checked against the hash and kept.
	fn take_served_preimage(&self, hash: &str, rec: &mut Value, st: &Value) -> Result<(), Error> {
		if rec["hash_given"] != true || !rec["preimage"].is_null() {
			return Ok(());
		}
		if let Some(p) = st["preimage"].as_str() {
			let bytes = super::chain::unhex32(p)?;
			if hex(&arca_covenant::script::sha256(&bytes)) == hash {
				rec["preimage"] = json!(p);
				self.set_receive(hash, rec.clone())?;
			}
		}
		Ok(())
	}

	/// Claims the leaf of the payment `hash` once the wallet holds it: its
	/// terms checked (received under the wallet's hash, the operator's delay
	/// as published, and time enough before its timeout to take it home
	/// should the operator not co-sign), then the preimage handed over with
	/// its transfer into a leaf of the wallet's own.
	///
	/// The operator's refund of the leaf opens at its timeout: the refund's
	/// two locks, the timeout and the operator's delay from the leaf's
	/// confirmation, run at once, so for a leaf confirmed an operator's delay
	/// before its timeout the refund opens at the timeout itself. The
	/// preimage is handed over only while the wallet could still unroll the
	/// leaf, wait out its exit delay and claim it a margin before then (the
	/// larger of [`CLAIM_MARGIN_BLOCKS`] and an eighth of the leaf's lock,
	/// [`Wallet::receive_home`]); later, the wallet keeps the preimage, the
	/// payment is failed back to its payer, and the leaf is the operator's.
	/// Once the preimage has gone out the payment is never called failed:
	/// should the operator not answer the claim with its co-signature, the
	/// leaf has a home date (`home_at`, the timeout less its exit delay, its
	/// unroll and the margin), at which `sync` takes it home by its claim
	/// ([`Wallet::receive_home_dates`]), before it asks the operator
	/// anything.
	fn claim_received(&mut self, hash: &str) -> Result<Value, Error> {
		let mut rec = self.receives()?.get(hash).cloned().unwrap_or_default();
		let handed = rec["state"] == "claiming";
		let pid = rec["participation"].as_str().unwrap_or("").to_string();
		if let Some(p) = self.store.participation(&pid)?.filter(|_| !handed) {
			if matches!(p.4.as_str(), "void" | "expired" | "refused") {
				rec["state"] = json!("failed");
				rec["reason"] = json!(format!("its leaf never came: the participation is {}", p.4));
				self.set_receive(hash, rec.clone())?;
				return Ok(json!({"payment_hash": hash, "state": "failed", "reason": rec["reason"]}));
			}
		}
		let nonce = super::chain::unhex32(rec["nonce"].as_str().unwrap_or(""))?;
		let Some(leaf) = self.store.nonce(&nonce)?.and_then(|n| n.leaf_id) else {
			return Ok(json!({"payment_hash": hash, "state": rec["state"], "note": "waiting for the leaf's round"}));
		};
		let row = self.store.coin(&leaf)?.ok_or_else(|| Error::Store(format!("no coin {}", leaf)))?;
		match row.state.as_str() {
			"receiving" => {},
			"spent" => {
				// Claimed by a request whose answer never came (a timeout, a
				// 5xx): the coin the claim made reached the wallet through
				// its mailbox, or the request was answered when `sync` posted
				// it again. That coin is named here as an answered claim
				// names it, so whoever follows the payment finds it.
				rec["state"] = json!("received");
				if rec["leaf"].is_null() {
					if let Some(made) = row.spent_by.as_deref().and_then(|b| b.strip_prefix("transfer creating ")) {
						rec["leaf"] = json!(made);
					} else if let Some((transfer, leaf)) = self.claimed_leaf(hash)? {
						rec["received_by"] = transfer;
						rec["leaf"] = leaf;
					}
				}
				self.set_receive(hash, rec.clone())?;
				return Ok(json!({"payment_hash": hash, "state": "received", "leaf": rec["leaf"]}));
			},
			"exited" => {
				rec["state"] = json!("received");
				rec["note"] = json!("claimed on the chain, with the payment's preimage");
				self.set_receive(hash, rec.clone())?;
				return Ok(json!({"payment_hash": hash, "state": "received", "note": rec["note"]}));
			},
			other => return Ok(json!({"payment_hash": hash, "state": rec["state"], "note": format!("the leaf is {}", other)})),
		}
		// A preimage handed over and answered by no co-signature: past the
		// leaf's home date `sync` takes it home by its claim, and no claim is
		// posted again.
		let now = self.now()?.to_consensus_u32() as u64;
		if handed && rec["home_at"].as_u64().is_some_and(|h| now >= h) {
			return Ok(json!({"payment_hash": hash, "state": "claiming", "note": "the operator has not co-signed the claim, and the leaf's \
				home date has come: sync takes it home by its claim"}));
		}
		let info = self.server_info()?;
		let (_, a) = self.held_followed(&row)?;
		let all_final = a.all_final();
		let coin = a.valid;
		let t = coin.leaf.htlc.ok_or_else(|| Error::Refused("the leaf is no htlc-1 or htlc-3 leaf".into()))?;
		let hash_bytes = super::chain::unhex32(hash)?;
		if t.direction != HtlcDirection::Receive || t.payment_hash != hash_bytes {
			return Err(Error::Refused("the leaf is not one received under the payment's hash".into()));
		}
		if info["lightning"]["receive"]["operator_delay_units"].as_u64() != Some(t.operator_delay.units() as u64) {
			return Err(Error::Refused(format!("the leaf's operator delay of {} units is not the one the operator publishes",
				t.operator_delay.units())));
		}
		// The preimage is handed over only with time to take the leaf home by
		// its claim, should the operator not co-sign: to unroll its branch
		// and enter it (two blocks for each step, at the chain's interval the
		// operator publishes), then its exit delay and a margin of a few
		// blocks, all before the operator's refund could open, at the leaf's
		// timeout.
		let refund_from = t.timeout.to_consensus_u32() as u64;
		let block = info["lightning"]["receive"]["block_seconds"].as_u64().unwrap_or(60).max(1);
		let (home_at, margin) = self.receive_home(&coin, &a.bases, refund_from, block)?;
		let given = rec["hash_given"] == true;
		// A hash the wallet did not make: its preimage comes from elsewhere,
		// and until it has it the leaf is held as it is. That preimage is no
		// secret of the wallet's, whose payer may have it already, so it is
		// handed over whenever it comes, late or not.
		if given && rec["preimage"].is_null() {
			if let Ok(st) = self.server.post("lightning_receive_status", &json!({"payment_hash": hash})) {
				self.take_served_preimage(hash, &mut rec, &st)?;
				// Failed back with no preimage ever in hand (its payer's leg
				// never completed): the leaf is the operator's to refund, and
				// nothing of it was ever the wallet's to count.
				if rec["preimage"].is_null() && st["state"] == "cancelled" {
					rec["state"] = json!("failed");
					rec["reason"] = st["reason"].clone();
					self.set_receive(hash, rec.clone())?;
					self.store.set_coin_spent(&leaf, &format!("the operator's: the payment of hash {}, received under a hash the wallet \
						did not make, was failed back with no preimage in hand ({})", hash, st["reason"].as_str().unwrap_or("")))?;
					return Ok(json!({"payment_hash": hash, "state": "failed", "reason": rec["reason"]}));
				}
			}
			if rec["preimage"].is_null() {
				rec["home_at"] = json!(home_at);
				self.set_receive(hash, rec.clone())?;
				return Ok(json!({"payment_hash": hash, "state": rec["state"], "note": "the leaf is held; waiting for the preimage of a hash \
					the wallet did not make", "home_at": home_at}));
			}
		}
		if !given && !handed && now > home_at {
			rec["state"] = json!("failed");
			rec["reason"] = json!(format!("the leaf came too late to be claimed safely: the operator's refund opens at its timeout (median \
				time {}), and its unroll, its exit delay and a margin of {} s would end after it; the preimage stays with the wallet, \
				the payment fails back to its payer, and the leaf is the operator's", refund_from, margin));
			self.set_receive(hash, rec.clone())?;
			self.store.set_coin_spent(&leaf, &format!("the operator's: the payment of hash {} is failed back to its payer, its preimage \
				never handed over", hash))?;
			return Ok(json!({"payment_hash": hash, "state": "failed", "reason": rec["reason"]}));
		}
		// Keep the preimage until the received leaf's round is final while this
		// store has not yet handed the preimage over (including a restored
		// `claiming` record whose round is unfinalized), arming `home_at` first
		// for external-hash receives so they still exit if finality lags.
		if rec["handed_over_at"].is_null() && !all_final {
			if given && (rec["home_at"].is_null() || rec["margin"].is_null()) {
				rec["home_at"] = json!(home_at);
				rec["margin"] = json!(margin);
				self.set_receive(hash, rec.clone())?;
			}
			return Ok(json!({"payment_hash": hash, "state": rec["state"],
				"note": "the received leaf's round is not final yet: keeping the preimage until finality"}));
		}
		// A leaf whose entry or own output is on the chain is spent there and
		// nowhere else: the operator co-signs no spend of it, so a preimage
		// handed over for it would buy no co-signature, and only tell the
		// operator how to settle the payment. It is kept, and the leaf goes
		// home by its claim at once, which is the one place its preimage is
		// then shown.
		if !handed && !(given && rec["preimage"].is_null()) && self.received_on_chain(&coin)? {
			rec["state"] = json!("claiming");
			rec["home_at"] = json!(home_at.min(now));
			rec["margin"] = json!(margin);
			rec["kept"] = json!("the leaf is on the chain, where the operator co-signs no spend of it: the preimage is not handed over, \
				and sync takes the leaf home by its claim");
			self.set_receive(hash, rec.clone())?;
			return Ok(json!({"payment_hash": hash, "state": "claiming", "note": rec["kept"], "home_at": rec["home_at"]}));
		}
		let preimage = self.preimage_for(hash, &rec)?.ok_or_else(|| Error::Store("no preimage for the hash".into()))?;
		if arca_covenant::script::sha256(&preimage) != hash_bytes {
			return Err(Error::Store("the preimage does not open the hash".into()));
		}
		// Validate supervised `htlc-3` landing terms and ensure the holder's
		// landing program is neither frozen nor paused BEFORE persisting
		// `state = "claiming"` / `handed_over_at` or posting the secret preimage.
		let persist_given_home = |s: &Self, mut r: Value| -> Result<(), Error> {
			if given && (r["home_at"].is_null() || r["margin"].is_null()) {
				r["home_at"] = json!(home_at);
				r["margin"] = json!(margin);
				s.set_receive(hash, r)?;
			}
			Ok(())
		};
		match (self.landing_rule(&info, coin.asset)?, coin.leaf.landing) {
			(Some(own), Some(l)) => {
				if coin.leaf.template() != arca_covenant::Template::Htlc3 || !l.own_index || l.program != own.program {
					return Err(Error::Refused("the received leaf of a supervised asset is not an htlc-3 leaf landing at this wallet's landing key".into()));
				}
				let (frozen, paused) = self.landing_frozen(coin.asset, &own.program)?;
				if frozen || paused {
					persist_given_home(self, rec)?;
					return Err(Error::Refused(format!(
						"this wallet's landing key for supervised asset {} is {}: the operator co-signs no claim of the received leaf",
						coin.asset, if paused { "paused by the issuer" } else { "frozen by the issuer" },
					)));
				}
			},
			(Some(_), None) => {
				return Err(Error::Refused("the received leaf of a supervised asset is htlc-1 rather than htlc-3".into()));
			},
			(None, Some(_)) => {
				persist_given_home(self, rec)?;
				return Err(Error::Refused("the received leaf carries htlc-3 landing terms, and this wallet's node does not list the asset as supervised".into()));
			},
			(None, None) => {
				if coin.leaf.template() != arca_covenant::Template::Htlc1 {
					return Err(Error::Refused("the received leaf of an unsupervised asset is not an htlc-1 leaf".into()));
				}
			},
		}
		let asset = coin.asset;
		let m = self.margins(&info, asset)?;
		let cp = self.checkpoint_margin_of(&coin, &m)?;
		let mailbox = self.keys.mailbox()?.x_only_public_key().0;
		let (back, checked) = match self.own_ending_out("received", &info, &coin, &m, cp, mailbox) {
			Ok(v) => v,
			Err(e) => {
				// For an externally supplied hash whose preimage is already in
				// hand (e.g. a cross-chain swap where the counterparty leg is
				// already paid), keep the on-chain recovery deadline persisted
				// so `sync` still claims the leaf before the operator's refund
				// opens if the operator keeps advertising an inflated floor.
				if given && (rec["home_at"].is_null() || rec["margin"].is_null()) {
					rec["home_at"] = json!(home_at);
					rec["margin"] = json!(margin);
					self.set_receive(hash, rec)?;
				}
				return Err(e);
			},
		};
		let input = In { lock: None, row, checkpoint_value: coin.value - cp, coin };
		// From here the preimage may be out: the payment is never failed,
		// and the leaf comes home by its claim at its home date unless the
		// operator co-signs.
		rec["state"] = json!("claiming");
		if rec["home_at"].is_null() || rec["handed_over_at"].is_null() {
			rec["home_at"] = json!(home_at);
			rec["margin"] = json!(margin);
			rec["handed_over_at"] = json!(now);
		}
		self.set_receive(hash, rec.clone())?;
		let answer = self.transfer_claiming_checked(&[input], &[back], hash, &preimage, checked)?;
		rec["state"] = json!("received");
		rec["received_by"] = answer["transfer_id"].clone();
		rec["leaf"] = answer["outputs"][0].clone();
		self.set_receive(hash, rec)?;
		Ok(json!({"payment_hash": hash, "state": "received", "transfer": answer}))
	}

	/// Whether the received leaf `coin` is on the chain already, as the
	/// wallet's own node shows it: its own output or the entry that pays it,
	/// unspent. From then the operator co-signs no spend of it
	/// ([`Self::claim_received`]).
	fn received_on_chain(&self, coin: &arca_covenant::ValidCoin) -> Result<bool, Error> {
		Ok(self.chain.locate(&received_spots(coin))?.iter().any(Option::is_some))
	}

	/// The transfer that claimed the leaf received under `hash`, and the leaf
	/// of the wallet's own it made, from the claim request the wallet kept
	/// with the operator's answer; `None` when no answered claim is kept.
	fn claimed_leaf(&self, hash: &str) -> Result<Option<(Value, Value)>, Error> {
		for (_, body, answer) in self.store.transfer_answers_in("done")? {
			let Ok(b) = serde_json::from_str::<Value>(&body) else { continue };
			if b["payment_hash"].as_str() != Some(hash) || b.get("preimage").is_none() {
				continue;
			}
			let Ok(a) = serde_json::from_str::<Value>(&answer) else { continue };
			if let Some(leaf) = a["outputs"][0]["leaf_id"].as_str() {
				return Ok(Some((a["transfer_id"].clone(), json!(leaf))));
			}
		}
		Ok(None)
	}

	/// When the received leaf `coin`, resting on `bases` (its round, as
	/// [`Wallet::assess`] finds it) and timing out at `timeout`, must start
	/// home by its claim, and the margin that date keeps: the timeout less
	/// its exit delay, its unroll (two blocks of `block` seconds for each step
	/// of its branch and its entry) and the margin, the larger of
	/// [`CLAIM_MARGIN_BLOCKS`] and an eighth of the leaf's lock from its
	/// round's confirmation to its timeout ([`CLAIM_MARGIN_SHARE`]). A client
	/// that wakes late for that date by less than the margin still claims the
	/// leaf before the operator's refund opens.
	pub(crate) fn receive_home(&self, coin: &arca_covenant::ValidCoin, bases: &[(elements::Transaction, super::chain::Finality)],
		timeout: u64, block: u64) -> Result<(u64, u64), Error>
	{
		let steps = match &coin.origin {
			arca_covenant::ValidOrigin::Leaf { valid, .. } => valid.branch.nodes.len() as u64 + 2,
			// The exit from the batch, the entry and the claim.
			arca_covenant::ValidOrigin::Accumulator { .. } => 3,
			_ => 2,
		};
		let confirmed = match bases.iter().filter_map(|(_, f)| f.height()).min() {
			Some(h) => self.chain.median_time_at(h)?.map(u64::from),
			None => None,
		};
		let lock = confirmed.map_or(0, |c| timeout.saturating_sub(c));
		let margin = (CLAIM_MARGIN_BLOCKS * block).max(lock / CLAIM_MARGIN_SHARE);
		let home_by = steps * 2 * block + coin.leaf.exit_delay.seconds() + margin;
		Ok((timeout.saturating_sub(home_by), margin))
	}

	/// The home date of every leaf received over Lightning whose claim has
	/// gone out (its preimage with it) and has no co-signed answer, by leaf
	/// id: from then `sync` takes it home by its claim, whatever the
	/// operator does.
	pub(crate) fn receive_home_dates(&self) -> Result<BTreeMap<String, u32>, Error> {
		let mut out = BTreeMap::new();
		for rec in self.receives()?.values() {
			let external_ready = rec["state"] == "issuing"
				&& rec["hash_given"] == true
				&& !rec["preimage"].is_null();
			if rec["state"] != "claiming" && !external_ready {
				continue;
			}
			let (Some(at), Ok(nonce)) = (rec["home_at"].as_u64(), super::chain::unhex32(rec["nonce"].as_str().unwrap_or(""))) else { continue };
			if let Some(leaf) = self.store.nonce(&nonce)?.and_then(|n| n.leaf_id) {
				out.insert(leaf, at.min(u32::MAX as u64) as u32);
			}
		}
		Ok(out)
	}

	/// What a restore said of the received leaf of owner nonce `nonce`, when
	/// it came too late to be sure the leaf's claim wins (past its home date
	/// or its timeout).
	pub(crate) fn receive_late(&self, nonce: &[u8; 32]) -> Result<Option<String>, Error> {
		Ok(self.receives()?.values().find(|r| r["nonce"].as_str() == Some(&hex(nonce)))
			.and_then(|r| r["late"].as_str().map(str::to_string)))
	}

	/// When `sync` must run next for the payments over Lightning the wallet
	/// follows, at the latest: a receive asked for, held, or its leaf
	/// wanted, within a quarter of the operator's window (the leaf must be
	/// taken up and claimed within it); a claim unanswered, by its home date;
	/// a payment out of the tree undecided, within an hour.
	pub(crate) fn lightning_wakes(&self, now: u32, base: u32) -> Result<Option<u32>, Error> {
		let mut next: Option<u32> = None;
		let mut at = |t: u32| next = Some(next.map_or(t, |n| n.min(t)));
		let homes = self.receive_home_dates()?;
		for rec in self.receives()?.values() {
			let quarter = (rec["window"].as_u64().unwrap_or(DEFAULT_WINDOW) / 4).max(60) as u32;
			match rec["state"].as_str() {
				Some("requested") | Some("waiting") | Some("issuing") => at(base.saturating_add(quarter)),
				Some("claiming") => {
					let leaf = super::chain::unhex32(rec["nonce"].as_str().unwrap_or("")).ok()
						.and_then(|n| self.store.nonce(&n).ok().flatten()).and_then(|n| n.leaf_id);
					let held = leaf.as_ref().and_then(|l| self.store.coin(l).ok().flatten())
						.is_some_and(|c| matches!(c.state.as_str(), "receiving" | "sending"));
					if held {
						let home = leaf.as_ref().and_then(|l| homes.get(l).copied()).unwrap_or(now);
						at(home.min(base.saturating_add(quarter)));
					}
				},
				_ => {},
			}
		}
		for rec in self.sends()?.values() {
			if matches!(rec["state"].as_str(), Some("paying") | Some("failed")) {
				at(base.saturating_add(3600));
			}
		}
		Ok(next)
	}

	/// Every payment the wallet asked to receive over Lightning, with what it
	/// knows. The preimage is never shown: it stays with the wallet until it
	/// claims.
	pub fn lightning_receives(&self) -> Result<Value, Error> {
		let mut m = self.receives()?;
		for v in m.values_mut() {
			if let Some(o) = v.as_object_mut() {
				o.remove("request");
			}
		}
		Ok(json!(m))
	}
}

/// Why the preimage of the receive `rec` (the wallet's own record of a
/// payment it receives, if it has one under the hash) is not handed to the
/// operator alone: the wallet made it. `None` for a hash the wallet did not
/// make, whose preimage is no secret of its own, and for a payment that is
/// not the wallet's to receive ([`Wallet::lightning_post_preimage`]).
fn own_preimage_kept(rec: Option<&Value>) -> Option<String> {
	let rec = rec.filter(|r| r["hash_given"] != true)?;
	Some(format!("the wallet made the preimage of this payment itself (it is {}): it is handed to the operator only with the claim of \
		the leaf the wallet holds for it, which asks the operator's co-signature in the same request, never alone",
		rec["state"].as_str().unwrap_or("asked for")))
}

/// The outputs that put the received leaf `coin` on the chain: its own, and
/// the entry in front of it, which only its own leaf can spend.
fn received_spots(coin: &arca_covenant::ValidCoin) -> Vec<elements::TxOut> {
	let mut spots = vec![coin.output().txout()];
	match &coin.origin {
		arca_covenant::ValidOrigin::Leaf { valid, .. } => spots.push(valid.branch.entry_output().txout()),
		arca_covenant::ValidOrigin::Accumulator { valid, .. } => spots.push(valid.entry_output().txout()),
		_ => {},
	}
	spots
}

/// The id of the participation the operator records for the leaf of the
/// payment received under `hash`: `SHA256("Arca/lightning-receive" ‖ hash)`.
pub fn receive_participation_id(hash: &[u8; 32]) -> [u8; 32] {
	use elements::hashes::{sha256, Hash, HashEngine};
	let mut e = sha256::Hash::engine();
	e.input(super::client::LIGHTNING_RECEIVE_TAG);
	e.input(hash);
	sha256::Hash::from_engine(e).to_byte_array()
}

/// What [`Wallet::pay_checks`] read of an invoice, and the operator's
/// terms for paying it.
/// The most one payment over the operator's node in `asset` may move in
/// `direction` (`send`, out of the tree; `receive`, into it), in atoms, as
/// its `info` publishes it (`assets[].lightning.max_payment`); null when it
/// publishes none.
pub fn max_payment(info: &Value, asset: AssetId, direction: &str) -> Value {
	info["assets"].as_array().into_iter().flatten().find(|a| a["asset"].as_str() == Some(&asset.to_string()))
		.map(|a| a["lightning"]["max_payment"][direction].clone()).filter(|v| v.is_string()).unwrap_or(Value::Null)
}

/// The longest `timeout_seconds` the wallet takes from an operator for a
/// payment over Lightning: ten days. The payment's coin is locked for the
/// receiver until then, and an operator that neither pays nor fails the
/// payment keeps it locked that long. A server asks for a day by default, and
/// one the operator bundle installs for nine, which a payment to another
/// operator's leaf takes.
pub(crate) const MAX_SEND_TIMEOUT_SECONDS: u32 = 10 * 86_400;

/// The least a payment's leaf times out in, as the operator publishes it
/// (`info.lightning.send.timeout_seconds`), refused past
/// [`MAX_SEND_TIMEOUT_SECONDS`].
fn send_timeout_seconds(send: &Value) -> Result<u32, Error> {
	let asked = send["timeout_seconds"].as_u64().ok_or_else(|| Error::Refused("the operator publishes no timeout for a \
		payment over Lightning".into()))?;
	u32::try_from(asked).ok().filter(|t| *t <= MAX_SEND_TIMEOUT_SECONDS).ok_or_else(|| Error::Refused(format!("the operator would have a \
		payment's coin locked for {} s at least; the wallet locks one for at most {} s; nothing is signed", asked, MAX_SEND_TIMEOUT_SECONDS)))
}

/// The owner's delay `asked` by the operator for a payment's leaf, refused
/// past `most`, the longest exit delay the wallet takes a coin with: it is
/// the leaf's exit delay, which the owner waits out for the refund.
fn send_owner_delay(asked: RelativeTime, most: RelativeTime) -> Result<RelativeTime, Error> {
	if asked > most {
		return Err(Error::Refused(format!("the operator would have the owner of a payment's coin wait {} s to take it back on the chain; \
			the wallet takes no coin with an exit delay above {} s; nothing is signed", asked.seconds(), most.seconds())));
	}
	Ok(asked)
}

struct PayChecks {
	inv: Invoice,
	asset: AssetId,
	value: u64,
	fee: u64,
	hash: String,
	info: Value,
	operator_delay: RelativeTime,
	owner_delay: RelativeTime,
	timeout_seconds: u32,
	now: u32,
	landing_rule: Option<arca_covenant::Landing>,
}

impl PayChecks {
	/// The median time a payment's `htlc-1` leaf times out at: `named` when
	/// its caller names one, else a little past the operator's least and
	/// well within its most; refused outside the operator's window for a
	/// payment's timeout. The quote and the payment take it alike.
	fn timeout(&self, named: Option<u32>) -> Result<u32, Error> {
		let (least, most) = (self.now.saturating_add(self.timeout_seconds), self.now.saturating_add(self.timeout_seconds.saturating_mul(2)));
		let at = named.unwrap_or_else(|| least.saturating_add(600));
		if at < least || at > most {
			return Err(Error::Refused(format!("a timeout of median time {} is outside the operator's window for a payment, {} to {}; \
				nothing is signed", at, least, most)));
		}
		Ok(at)
	}
}

/// The explicit output of an [`Out`], from outside `pay`.
struct ExplicitOutputOf;

impl ExplicitOutputOf {
	fn explicit_of(o: &Out, w: &Wallet) -> arca_covenant::ExplicitOutput {
		arca_covenant::ExplicitOutput::new(o.asset, o.value, o.leaf.policy(w.operator, w.genesis).script_pubkey())
	}
}

#[cfg(test)]
mod test {
	use super::*;
	use elements::hashes::Hash as _;

	#[test]
	fn an_operators_lock_durations_for_a_payment_are_bounded() {
		for t in [3_600u64, 86_400, 4 * 86_400, 777_600, 10 * 86_400] {
			assert_eq!(send_timeout_seconds(&json!({"timeout_seconds": t})).unwrap() as u64, t);
		}
		for t in [10 * 86_400 + 1, 365 * 86_400, u32::MAX as u64, (1u64 << 32) + 86_400, u64::MAX] {
			let e = send_timeout_seconds(&json!({"timeout_seconds": t})).unwrap_err().to_string();
			assert!(e.contains(&format!("locked for {} s", t)), "{}", e);
		}
		assert!(send_timeout_seconds(&json!({})).is_err());
		let units = |u: u16| RelativeTime::from_units(u).unwrap();
		// Two units in the tests, 72 by default, up to the wallet's longest.
		for u in [2, 72, 338] {
			assert_eq!(send_owner_delay(units(u), units(338)).unwrap(), units(u));
		}
		for u in [339, u16::MAX] {
			let e = send_owner_delay(units(u), units(338)).unwrap_err().to_string();
			assert!(e.contains("nothing is signed"), "{}", e);
		}
	}

	/// The preimage of a payment the wallet receives under a hash of its own
	/// making leaves the wallet only with the claim of its leaf: posted
	/// alone, it is refused before anything reaches the operator, at every
	/// stage of the receive. A hash the wallet did not make, and a payment
	/// that is not the wallet's to receive, are posted as before.
	#[test]
	fn a_preimage_the_wallet_made_is_never_handed_to_the_operator_alone() {
		let _serial = super::super::chain::gap_serial();
		for state in ["requested", "waiting", "issuing", "claiming", "received", "failed"] {
			let own = json!({"state": state, "nonce": "11".repeat(32)});
			let why = own_preimage_kept(Some(&own)).expect("the wallet's own preimage is kept");
			assert!(why.contains("only with the claim") && why.contains(state), "{}", why);
			let own = json!({"state": state, "hash_given": false});
			assert!(own_preimage_kept(Some(&own)).is_some());
		}
		assert_eq!(own_preimage_kept(Some(&json!({"state": "issuing", "hash_given": true}))), None, "a hash the wallet did not make");
		assert_eq!(own_preimage_kept(None), None, "a payment that is not the wallet's to receive");

		// Through the wallet: refused with nothing sent (the operator here is
		// unreachable, and is never asked).
		let genesis = elements::BlockHash::from_byte_array([3; 32]);
		let f = super::super::tower::tests::leaf_fixture(genesis);
		let w = super::super::tower::tests::tower_wallet("http://127.0.0.1:1/", genesis, f.operator.x_only_public_key().0);
		let pre = [0x5a; 32];
		let hash = hex(&arca_covenant::script::sha256(&pre));
		w.set_receive(&hash, json!({"state": "issuing", "nonce": "22".repeat(32), "asset": "00", "amount": "1000"})).unwrap();
		let e = w.lightning_post_preimage(&hash, &pre).unwrap_err();
		assert!(matches!(&e, Error::Refused(m) if m.contains("made the preimage")), "{:?}", e);
		assert!(matches!(w.lightning_post_preimage(&hash, &[1; 32]).unwrap_err(), Error::Refused(m) if m.contains("does not open")));
		// The same payment under a hash handed to the wallet: sent on, and
		// only the unreachable operator stops it.
		w.set_receive(&hash, json!({"state": "issuing", "hash_given": true, "nonce": "22".repeat(32)})).unwrap();
		assert!(!matches!(w.lightning_post_preimage(&hash, &pre).unwrap_err(), Error::Refused(_)));
		// And a payment the wallet does not receive.
		let other = [0x6b; 32];
		assert!(!matches!(w.lightning_post_preimage(&hex(&arca_covenant::script::sha256(&other)), &other).unwrap_err(), Error::Refused(_)));
	}

	/// What puts a received leaf on the chain, where the operator co-signs no
	/// spend of it and the wallet keeps its preimage for the claim there:
	/// the leaf's own output and the entry in front of it, and nothing above
	/// them, which other leaves of the batch share.
	#[test]
	fn a_received_leaf_is_on_the_chain_by_its_entry_or_its_own_output() {
		use arca_covenant::{Chain, WalletPolicy};
		let genesis = elements::BlockHash::from_byte_array([3; 32]);
		let f = super::super::tower::tests::leaf_fixture(genesis);
		let now = MedianTime::from_consensus(1_800_000_000 + 28 * 86_400 - super::super::tower::DEPOSIT_LEAD).unwrap();
		let policy = WalletPolicy { horizon: 0, ..WalletPolicy::new(Chain::new(genesis), f.operator.x_only_public_key().0, now) };
		let coin = f.record.resolve(std::slice::from_ref(&f.round), &policy).unwrap();
		let spots = received_spots(&coin);
		let arca_covenant::ValidOrigin::Leaf { valid, .. } = &coin.origin else { panic!("a batch leaf") };
		assert_eq!(spots, vec![coin.output().txout(), valid.branch.entry_output().txout()]);
		assert_ne!(spots[0].script_pubkey, spots[1].script_pubkey);
		for node in &valid.branch.nodes {
			assert!(!spots.contains(&node.output().txout()), "a node above the entry is shared with other leaves");
		}
		assert!(!f.round.output.iter().any(|o| spots.contains(o)), "nothing of the round itself");
	}

	#[test]
	fn a_payment_under_an_operators_excessive_locks_is_refused_unsigned() {
		use super::super::pay::tests::send_fixture_of;
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let now = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).unwrap().as_secs();
		let coin_expiry = u32::try_from(now.saturating_add(86_400 * 30)).unwrap();
		let invoice = super::super::restore::tests::test_bolt11_at(asset, 50_000, &[42; 32], now);
		for (k, owner, timeout, why) in [("timeout", 2u64, 11 * 86_400u64, "locked for 950400 s"), ("owner", 60_000, 3_600, "exit delay above")] {
			let (mut w, _, _, asked, ids, dir) = send_fixture_of(&format!("lightning-locks-{}", k), &[(200_000, coin_expiry)], json!({
				"assets": [{"asset": asset.to_string(), "min_leaf": "1000", "fees": {"lightning_ppm": 0}, "lightning": {"state": "up"}}],
				"lightning": {"send": {"operator_delay_units": 1, "owner_delay_units": owner, "timeout_seconds": timeout}}
			}), Default::default());
			for e in [w.lightning_pay_quote(&invoice, Some(asset), None).unwrap_err(),
				w.lightning_pay_shown(&invoice, Some(asset), None, None, None).unwrap_err()] {
				assert!(matches!(e, Error::Refused(ref m) if m.contains(why)), "{}: {}", k, e);
			}
			assert_eq!(w.store.coin(&ids[0]).unwrap().unwrap().state, "live");
			assert!(asked.lock().unwrap().iter().all(|p| !p.starts_with("/v1/lightning_send") && !p.starts_with("/v1/cosign_transfer")));
			drop(w);
			let _ = std::fs::remove_dir_all(dir);
		}
	}

	#[test]
	fn shown_refusal_preserves_pending_refresh() {
		use super::super::pay::tests::{send_fixture_of, give_up_in_refresh, store_rows};
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let now = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).unwrap().as_secs();
		let coin_expiry = u32::try_from(now.saturating_add(86_400 * 30)).unwrap();
		let (mut w, _, _, asked, ids, dir) = send_fixture_of("lightning-refresh-shown",
			&[(200_000, coin_expiry)], json!({
				"participations": {"withdraw": true},
				"assets": [{"asset": asset.to_string(), "min_leaf": "1000", "fees": {"lightning_ppm": 0},
					"lightning": {"state": "up"}}],
				"lightning": {"send": {"operator_delay_units": 1, "owner_delay_units": 2, "timeout_seconds": 3600}}
			}), Default::default());
		let pid = hex(&[0x33; 32]);
		give_up_in_refresh(&w, &pid, &ids, asset);
		let invoice = super::super::restore::tests::test_bolt11_at(asset, 50_000, &[42; 32], now);
		let q = w.lightning_pay_quote(&invoice, Some(asset), None).unwrap();
		assert_eq!(q["takes_back"], json!([{"participation": pid, "coins": ids}]));
		assert_eq!(w.store.participation_state(&pid).unwrap().as_deref(), Some("pending"));
		assert_eq!(w.store.coin(&ids[0]).unwrap().unwrap().state, "given");
		assert!(asked.lock().unwrap().iter().all(|p| !p.starts_with("/v1/withdraw_participation")
			&& !p.starts_with("/v1/lightning_send") && !p.starts_with("/v1/cosign_transfer")));
		let before = store_rows(&w);
		for key in ["payment_hash", "asset", "amount", "fee", "spends"] {
			let mut shown = q.clone();
			shown[key] = json!("changed");
			let e = w.lightning_pay_shown(&invoice, Some(asset), None, None, Some(&shown)).unwrap_err();
			assert!(matches!(e, Error::Refused(ref m) if m.contains(&format!("{} changed", key))), "{}", e);
			assert_eq!(store_rows(&w), before);
			assert_eq!(w.store.participation_state(&pid).unwrap().as_deref(), Some("pending"));
			assert_eq!(w.store.coin(&ids[0]).unwrap().unwrap().state, "given");
		}
		assert!(asked.lock().unwrap().iter().all(|p| !p.starts_with("/v1/withdraw_participation")
			&& !p.starts_with("/v1/lightning_send") && !p.starts_with("/v1/cosign_transfer")));
		drop(w);
		let _ = std::fs::remove_dir_all(dir);
	}

	/// The `info` of an operator that serves the fixtures' asset over
	/// Lightning with a send timeout of three days, taking `extra`.
	fn leg_info(asset: AssetId, extra: Value) -> Value {
		let mut info = json!({
			"assets": [{"asset": asset.to_string(), "min_leaf": "1000", "fees": {"lightning_ppm": 0}, "lightning": {"state": "up"}}],
			"lightning": {"send": {"operator_delay_units": 1, "owner_delay_units": 2, "timeout_seconds": 3 * 86_400}}
		});
		info.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
		info
	}

	/// The coins given up in each participation the wallet made.
	fn given_up(w: &Wallet) -> Vec<Vec<String>> {
		w.store.participations().unwrap().iter().map(|p| serde_json::from_str(&p.2).unwrap()).collect()
	}

	/// What the wallet noted of the coins it puts through a round for a leg.
	fn leg_notes(w: &Wallet) -> Vec<(String, String)> {
		w.store.refusals().unwrap().into_iter().map(|(_, what, why)| (what, why))
			.filter(|(what, _)| what.contains("a cross-chain leg waits for")).collect()
	}

	/// The participations the wallet posted to the fixtures' operator.
	fn submitted(asked: &std::sync::Mutex<Vec<String>>) -> usize {
		asked.lock().unwrap().iter().filter(|p| p.starts_with("/v1/submit_participation")).count()
	}

	/// What a leg's coins must outlive on the fixtures' chain, whose median
	/// time is 1,800,000,000, under [`leg_info`]'s terms.
	fn leg_outlives(w: &Wallet) -> u32 {
		super::super::pay::lock_outlives(1_800_000_000 + 3 * 86_400 + 600, w.exit_delay())
	}

	/// arca #922: a cross-chain leg that waits for a round of coins that are
	/// no trade proceeds (no instant limit is set here, so nothing is), one
	/// at the operator's depth limit or one too near its exit date for the
	/// lock, puts the coin through the next round itself. The coins its
	/// refusal names beside it, one held out as spent by another device and
	/// one not final yet, go into no round of this wallet's. The refusal is
	/// the leg's answer, and the leg asked again submits nothing twice. A
	/// payment refused the same way gives up nothing by itself. Once the
	/// round has given the wallet a new coin, the leg asked again is paid
	/// from it, and no second refresh is made.
	#[test]
	fn a_cross_chain_leg_puts_through_a_round_the_live_coins_it_waits_for() {
		use super::super::pay::tests::send_fixture_of;
		use super::super::places::Spend;
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let wall = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).unwrap().as_secs();
		let invoice = super::super::restore::tests::test_bolt11_at(asset, 600_000, &[42; 32], wall);
		// The fixtures' chain stands at median time 1,800,000,000. The lock
		// takes its timeout of three days, the exit delay and a day.
		let (near, far) = (1_800_000_000 + 5 * 86_400 + 3_600, 1_900_000_000);
		for (tag, expiry, extra, why) in [
			("depth", far, json!({"depth_limit": 1}), "at the operator's depth limit"),
			("expiry", near, json!({}), "too near their exit date"),
		] {
			let (mut w, _, request, asked, ids, dir) = send_fixture_of(&format!("leg-settles-{}", tag),
				&[(260_000, expiry), (300_000, expiry), (250_000, expiry), (900_000, far)], leg_info(asset, extra), Default::default());
			let (elsewhere, pending) = (&ids[1], &ids[2]);
			// The last board stands in for the new leaf of the round: the
			// wallet's own, no reassignment from a round. It holds it only
			// once that round is through.
			let fresh = w.store.coin(&ids[3]).unwrap().unwrap();
			w.store.conn_for_tests().execute("DELETE FROM coin WHERE leaf_id = ?1", [&ids[3]]).unwrap();
			w.store.set_meta("spent_elsewhere", &json!({ elsewhere.clone(): 1_800_003_600u32 }).to_string()).unwrap();
			w.store.set_coin_state(pending, "pending", "not final yet").unwrap();
			let waits = if tag == "depth" {
				// A payment's change, one reassignment from its board.
				w.send_routed(&request, Some(50_000), Some(asset), Some("leaf")).unwrap();
				let live: Vec<_> = w.store.coins_in("live").unwrap().into_iter().filter(|c| c.leaf_id != *elsewhere).collect();
				assert_eq!(live.len(), 1, "the change alone");
				assert_eq!(super::super::wallet::record_hops(&Wallet::record_of(&live[0]).unwrap()), 1);
				live[0].leaf_id.clone()
			} else {
				ids[0].clone()
			};
			let state = |w: &Wallet, l: &str| w.store.coin(l).unwrap().unwrap().state;

			let e = w.lightning_pay_spend(&invoice, Some(asset), None, None, None, Spend::Pay).unwrap_err();
			assert!(matches!(e, Error::SettleFirst { .. }), "{}: {:?}", tag, e);
			assert_eq!((submitted(&asked), given_up(&w).len()), (0, 0), "{}: a payment gives up nothing by itself", tag);

			for pass in 0..2 {
				let e = w.lightning_pay_spend(&invoice, Some(asset), None, None, None, Spend::CrossChain).unwrap_err();
				let Error::SettleFirst { coins, message, .. } = e else { panic!("{}: {:?}", tag, e) };
				for l in [&waits, elsewhere, pending] {
					assert!(coins.contains(l), "{}: the refusal names {}: {:?}", tag, l, coins);
				}
				if pass == 0 {
					assert!(message.contains(why), "{}: {}", tag, message);
				}
				assert_eq!(submitted(&asked), 1, "{}: one participation, submitted once", tag);
				assert_eq!(given_up(&w), vec![vec![waits.clone()]], "{}: the coin it waits for, and no other", tag);
				assert_eq!(state(&w, &waits), "given", "{}", tag);
				assert_eq!(state(&w, elsewhere), "live", "{}", tag);
				assert_eq!(state(&w, pending), "pending", "{}", tag);
				assert!(w.settle_asked().unwrap().contains(&waits), "{}: no payment takes it back", tag);
			}
			assert_eq!(leg_notes(&w), vec![], "{}", tag);

			// The round is through: the coin forfeited, its new leaf live.
			let pid = w.store.participations().unwrap()[0].0.clone();
			w.store.set_participation(&pid, "released", None, None).unwrap();
			w.store.set_coin_state(&waits, "forfeited", "").unwrap();
			w.store.put_coin(&fresh).unwrap();
			let paid = w.lightning_pay_spend(&invoice, Some(asset), None, None, None, Spend::CrossChain).unwrap();
			assert_eq!(paid["inputs"], json!([fresh.leaf_id]), "{}: the leg goes ahead from the new leaf: {}", tag, paid);
			assert_eq!(submitted(&asked), 1, "{}: no second refresh", tag);
			drop(w);
			let _ = std::fs::remove_dir_all(dir);
		}
	}

	/// arca #922: a leg waiting for coins that no round of this operator can
	/// make spendable puts none through one, however often it is asked: each
	/// round would cost its fee and give back a coin held back the same way.
	/// So with a depth limit of 0, which a coin fresh from a round is at, and
	/// with batches without a sweep served too short a time for the lock. The
	/// refusal stands as it is, and why nothing was given up is noted once.
	#[test]
	fn a_cross_chain_leg_pays_for_no_round_that_cannot_cure_what_it_waits_for() {
		use super::super::pay::tests::send_fixture_of;
		use super::super::places::Spend;
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let wall = web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).unwrap().as_secs();
		let invoice = super::super::restore::tests::test_bolt11_at(asset, 100_000, &[42; 32], wall);
		let near = 1_800_000_000 + 5 * 86_400 + 3_600;
		for (tag, expiry, extra, held, noted) in [
			("depth", 1_900_000_000, json!({"depth_limit": 0}), "at the operator's depth limit", "depth limit is 0"),
			("horizon", near, json!({"batches": {"no_sweep": true, "collect_after_seconds": 5 * 86_400}}), "too near their exit date",
				"too short a time"),
		] {
			let (mut w, _, _, asked, ids, dir) = send_fixture_of(&format!("leg-incurable-{}", tag), &[(200_000, expiry)],
				leg_info(asset, extra), Default::default());
			for _ in 0..3 {
				let e = w.lightning_pay_spend(&invoice, Some(asset), None, None, None, Spend::CrossChain).unwrap_err();
				assert!(matches!(&e, Error::SettleFirst { coins, message, .. } if *coins == ids && message.contains(held)), "{}: {:?}", tag, e);
				assert_eq!((submitted(&asked), given_up(&w).len()), (0, 0), "{}: no refresh is paid for", tag);
				assert_eq!(w.store.coin(&ids[0]).unwrap().unwrap().state, "live", "{}", tag);
			}
			let notes = leg_notes(&w);
			assert_eq!(notes.len(), 1, "{}: {:?}", tag, notes);
			assert!(notes[0].1.contains(noted), "{}: {:?}", tag, notes);
			drop(w);
			let _ = std::fs::remove_dir_all(dir);
		}
	}

	/// arca #922: the life a fresh coin needs counts the time its round may
	/// take, as the leg asked again after it locks from then on. One second
	/// less puts nothing through, and a batch with a sweep is counted at its
	/// own lifetime whatever the horizon published.
	#[test]
	fn a_fresh_coin_must_outlive_the_lock_by_the_time_its_round_takes() {
		use super::super::pay::tests::send_fixture_of;
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let (w, _, _, _, _, dir) = send_fixture_of("leg-horizon", &[(200_000, 1_900_000_000)], leg_info(asset, json!({})), Default::default());
		let (now, outlive) = (1_800_000_000u32, leg_outlives(&w));
		let info = |no_sweep: bool, horizon: u64| json!({"batches": {"no_sweep": no_sweep, "collect_after_seconds": horizon}});
		let cures = |info: &Value, outlive: u32| w.round_cannot_pay_leg(info, outlive).unwrap().is_none();
		let least = (outlive - now) as u64 + w.final_within(&info(true, 1), None).unwrap().most;
		assert!(least > (outlive - now) as u64);
		assert!(cures(&info(true, least), outlive));
		assert!(!cures(&info(true, least - 1), outlive));
		assert!(!cures(&info(true, 1), now), "a coin past its exit deadline at once pays nothing");
		assert!(cures(&info(false, 1), outlive));
		assert!(!cures(&info(false, 1), now + super::super::wallet::BOARD_LIFETIME), "nor does a batch with a sweep outlive its own expiry");
		drop(w);
		let _ = std::fs::remove_dir_all(dir);
	}

	/// arca #922: of coins given up each alone, one the operator refuses is
	/// left, with why, and holds back none after it; those it took are kept
	/// from any payment that would take them back. So are those of a refresh
	/// of more coins than one participation takes, when it takes only some
	/// of its participations.
	#[test]
	fn a_coin_refused_its_round_leaves_the_others_settling() {
		use super::super::pay::tests::send_fixture_of;
		use super::super::round::MAX_GIVEN;
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let far = 1_900_000_000;
		let refuses = || [("submission 2".to_string(), json!({"code": "frozen", "message": "not this one"}))].into_iter().collect();
		let state = |w: &Wallet, l: &str| w.store.coin(l).unwrap().unwrap().state;

		// A base fee above the bound for the first coin alone: no refresh of
		// them all can be quoted, so each goes alone.
		let (mut w, _, _, asked, ids, dir) = send_fixture_of("settle-partial-alone",
			&[(50_000, far), (200_000, far), (300_000, far), (400_000, far)],
			leg_info(asset, json!({"fees": {"refresh_ppm": 0, "refresh_base": "1000"}})), refuses());
		let v = w.settle_first(&ids, None, None).unwrap();
		assert_eq!(submitted(&asked), 3, "the coin after the refused one is asked for too");
		assert_eq!(v["settling"], json!([ids[1], ids[3]]), "{}", v);
		let left = v["left"].as_array().unwrap();
		assert_eq!(left.iter().map(|l| l["leaf_id"].as_str().unwrap()).collect::<Vec<_>>(), [&ids[0], &ids[2]], "{}", v);
		assert!(left[1]["why"].as_str().unwrap().contains("not this one"), "{}", v);
		assert_eq!(ids.iter().map(|l| state(&w, l)).collect::<Vec<_>>(), ["live", "given", "live", "given"]);
		assert_eq!(w.settle_asked().unwrap(), [ids[1].clone(), ids[3].clone()].into_iter().collect());
		drop(w);
		let _ = std::fs::remove_dir_all(dir);

		// One refresh in two participations, the second refused.
		let (mut w, _, _, asked, ids, dir) = send_fixture_of("settle-partial-parts", &vec![(200_000, far); MAX_GIVEN + 1],
			leg_info(asset, json!({})), refuses());
		let v = w.settle_first(&ids, None, None).unwrap();
		assert_eq!(submitted(&asked), 2);
		assert_eq!(v["settling"], json!(ids[..MAX_GIVEN]), "{}", v);
		assert_eq!(v["left"][0]["leaf_id"], json!(ids[MAX_GIVEN]), "{}", v);
		assert!(v["left"][0]["why"].as_str().unwrap().contains("not this one"), "{}", v);
		assert_eq!(state(&w, &ids[MAX_GIVEN]), "live");
		assert_eq!(w.settle_asked().unwrap(), ids[..MAX_GIVEN].iter().cloned().collect());
		drop(w);
		let _ = std::fs::remove_dir_all(dir);
	}

	/// arca #922: of the coins a leg's refusal names, whatever it names, only
	/// a live plain coin of the leg's asset goes into a round, and once. A
	/// resting order's coin never does, as its refresh cancels the order; nor
	/// a coin held out as spent by another device, one of a plan, one given
	/// up already, one not final yet, one of another asset, a board the
	/// operator holds lost, a channel coin, whose refresh closes the channel,
	/// or a coin the wallet does not hold.
	#[test]
	fn a_cross_chain_leg_puts_no_order_or_held_coin_through_a_round() {
		use arca_covenant::order::{OrderLeafTerms, OrderTerms, SeqdexOrder, SeqdexVersion};
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use arca_covenant::{ClockSchedule, CoinRecord, Template};
		use super::super::pay::tests::send_fixture_of;
		use super::super::store::CoinRow;
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let other = AssetId::from_slice(&[10; 32]).unwrap();
		let (mut w, _, _, asked, ids, dir) = send_fixture_of("leg-settles-named", &[(200_000, 1_900_000_000); 7],
			leg_info(asset, json!({})), Default::default());
		let [good, elsewhere, planned, given, pending, lost, foreign] = <[String; 7]>::try_from(ids).unwrap();
		w.store.set_meta("spent_elsewhere", &json!({ elsewhere.clone(): 1_800_003_600u32 }).to_string()).unwrap();
		w.store.put_plan("plan", &planned, &json!({"steps": []}).to_string(), "open").unwrap();
		w.store.set_coin_state(&given, "given", "participation of a refresh").unwrap();
		w.store.set_coin_state(&pending, "pending", "not final yet").unwrap();
		w.store.set_coin_state(&lost, "live", &format!("{}{}", super::super::wallet::BOARD_LOST, lost)).unwrap();
		w.store.conn_for_tests().execute("UPDATE coin SET asset = ?2 WHERE leaf_id = ?1", [&foreign, &other.to_string()]).unwrap();

		// An order of the wallet's resting in a round's leaf.
		let party = |n: u8| elements::secp256k1_zkp::Keypair::from_seckey_slice(&elements::secp256k1_zkp::Secp256k1::new(), &[n; 32])
			.unwrap().x_only_public_key().0;
		let (nonce, delay, far) = ([0x51; 32], RelativeTime::from_units(254).unwrap(), 1_900_000_000);
		let owner = w.keys.leaf_xonly(&nonce).unwrap();
		let terms = OrderLeafTerms {
			landed: SeqdexOrder { terms: OrderTerms { asset_a: asset, asset_b: other, rate_num: 1, rate_den: 1, min_lot: 1_000 },
				maker: [0x61; 32], expiry: far, refund_key: party(62), version: SeqdexVersion::V2 },
			credits: [71u8, 72, 73, 74].map(|k| party(k).serialize()),
		};
		let schedule = ClockSchedule::new(AssetId::from_slice(&[0x41; 32]).unwrap(), w.operator, delay,
			vec![MedianTime::from_consensus(far).unwrap()]).unwrap();
		let params = TreeParams { asset, chain: w.genesis, schedule, burn: false, delegated_reclaim: false, radix: 4,
			reserve: ReserveRule::Fixed { node: 1_000, entry: 1_000 }, min_leaf: 1_000 };
		let tree = Tree::build(params.clone(),
			&[LeafSpec { claim: None, template: Template::Order3, owner, value: 200_000, owner_nonce: nonce, operator_nonce: nonce,
				exit_delay: delay, unlock_hash: [0x44; 32], htlc: None, order: Some(terms), landing: None, channel: None }]).unwrap();
		let record = tree.record(0);
		let order = hex(&[0x52; 32]);
		w.store.put_nonce(&nonce, &owner.serialize(), "order").unwrap();
		w.store.put_coin(&CoinRow {
			leaf_id: order.clone(), owner_nonce: nonce, kind: "batch".into(), asset: asset.to_string(), value: 200_000,
			salt: record.salt(), record: CoinRecord::Leaf { record, preimage: [0x44; 32], auths: vec![] }.to_bytes().unwrap(),
			state: "live".into(), note: String::new(), expiry: far, bases: vec![], spent_by: None,
		}).unwrap();
		assert!(super::super::resting::is_order_coin(&w.store.coin(&order).unwrap().unwrap()));

		// A channel of the wallet's, live, with a side of its own.
		let nonce = [0x54; 32];
		let owner = w.keys.leaf_xonly(&nonce).unwrap();
		let tree = Tree::build(params, &[LeafSpec { claim: None, template: Template::Channel1, owner, value: 300_000, owner_nonce: nonce,
			operator_nonce: nonce, exit_delay: delay, unlock_hash: [0x44; 32], htlc: None, order: None, landing: None,
			channel: Some(arca_covenant::Channel { capacity: 100_000, window: delay }) }]).unwrap();
		let record = tree.record(0);
		let channel = hex(&[0x55; 32]);
		w.store.put_nonce(&nonce, &owner.serialize(), "channel").unwrap();
		w.store.put_coin(&CoinRow {
			leaf_id: channel.clone(), owner_nonce: nonce, kind: "batch".into(), asset: asset.to_string(), value: 300_000,
			salt: record.salt(), record: CoinRecord::Leaf { record, preimage: [0x44; 32], auths: vec![] }.to_bytes().unwrap(),
			state: "live".into(), note: String::new(), expiry: far, bases: vec![], spent_by: None,
		}).unwrap();
		assert_eq!(w.channel_worth(&w.store.coin(&channel).unwrap().unwrap()).unwrap(), Some(200_000));

		let held = [&order, &channel, &elsewhere, &planned, &given, &pending, &lost, &foreign, &hex(&[0x53; 32])].map(|l| l.to_string());
		for l in &held {
			assert_eq!(w.leg_coins_to_settle(asset, std::slice::from_ref(l)).unwrap(), Vec::<String>::new(), "{}", l);
		}
		let before: Vec<_> = held.iter().map(|l| w.store.coin(l).unwrap().map(|c| (c.state, c.note))).collect();
		let (info, outlive) = (w.server_info().unwrap(), leg_outlives(&w));
		w.settle_for_leg(&info, asset, &held, outlive);
		assert_eq!((submitted(&asked), given_up(&w).len()), (0, 0), "nothing named may go: nothing is asked");

		let named = [vec![good.clone()], held.to_vec(), vec![good.clone()]].concat();
		assert_eq!(w.leg_coins_to_settle(asset, &named).unwrap(), vec![good.clone()]);
		w.settle_for_leg(&info, asset, &named, outlive);
		assert_eq!(submitted(&asked), 1);
		assert_eq!(given_up(&w), vec![vec![good.clone()]]);
		assert_eq!(w.store.coin(&good).unwrap().unwrap().state, "given");
		let after: Vec<_> = held.iter().map(|l| w.store.coin(l).unwrap().map(|c| (c.state, c.note))).collect();
		assert_eq!(after, before, "every other coin as it was");
		assert_eq!(leg_notes(&w), vec![]);
		drop(w);
		let _ = std::fs::remove_dir_all(dir);
	}

	/// arca #922: a coin that no refresh can be quoted for within the
	/// wallet's own fee bound stays live, and the wallet notes why.
	#[test]
	fn a_coin_a_cross_chain_leg_cannot_put_through_a_round_is_noted() {
		use super::super::pay::tests::send_fixture_of;
		let _serial = super::super::chain::gap_serial();
		let asset = AssetId::from_slice(&[9; 32]).unwrap();
		let (mut w, _, _, _, ids, dir) = send_fixture_of("leg-settles-noted", &[(200_000, 1_900_000_000)],
			leg_info(asset, json!({"fees": {"refresh_ppm": 0, "refresh_base": "100000"}})), Default::default());
		let (info, outlive) = (w.server_info().unwrap(), leg_outlives(&w));
		w.settle_for_leg(&info, asset, &ids, outlive);
		assert_eq!(w.store.coin(&ids[0]).unwrap().unwrap().state, "live");
		assert_eq!(given_up(&w).len(), 0);
		let notes = leg_notes(&w);
		assert_eq!(notes.len(), 1, "{:?}", notes);
		assert!(notes[0].0.contains(&ids[0]) && notes[0].1.contains("refresh fee of 100000"), "{:?}", notes);
		drop(w);
		let _ = std::fs::remove_dir_all(dir);
	}

	/// A refusal's figures, counted with the operator's fee, become the
	/// invoice amounts whose payment and fee fit them: the most is the
	/// largest such (one more does not fit), every amount below fits, `all`
	/// stays only when an amount makes it exactly, the operator's most for
	/// one payment caps it, and nothing is given when the fee bound refuses
	/// it. Any other error is left alone.
	#[test]
	fn a_payments_figures_are_invoice_amounts() {
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let info = |max: Option<&str>| json!({"assets": [{"asset": asset.to_string(), "fees": {"lightning_ppm": 1000, "lightning_base": "7"},
			"lightning": {"max_payment": {"send": max}}}]});
		let short = |most: u64, all: Option<u64>| Error::Short { asset: asset.to_string(), most, all, live: Some(5), message: "m".into() };
		let takes = |i: &Value, v: u64| v + fee_of(i, asset, v).unwrap();
		let i = info(None);
		match invoice_short(&i, asset, 10_000, short(1_998_904, Some(1_999_904))) {
			Error::Short { most, all, live, .. } => {
				assert!(takes(&i, most) <= 1_998_904 && takes(&i, most + 1) > 1_998_904, "{}", most);
				assert_eq!(most, 1_996_900);
				for v in [most - 1, most - 1_000, most / 2] {
					assert!(takes(&i, v) <= 1_998_904);
				}
				assert_eq!(all, Some(1_997_899));
				assert_eq!(takes(&i, 1_997_899), 1_999_904);
				assert_eq!(live, Some(5));
			},
			e => panic!("{}", e),
		}
		match invoice_short(&i, asset, 10_000, short(1_000_000, Some(1_001_007))) {
			Error::Short { most, all, .. } => assert_eq!((most, all), (998_994, Some(1_000_000))),
			e => panic!("{}", e),
		}
		// An `all` no amount makes exactly is dropped: 1,001,008 lies
		// between what 1,000,000 and 1,000,001 take.
		match invoice_short(&i, asset, 10_000, short(1_000_000, Some(1_001_008))) {
			Error::Short { most, all, .. } => assert_eq!((most, all), (998_994, None)),
			e => panic!("{}", e),
		}
		// The operator's most for one payment.
		match invoice_short(&info(Some("500000")), asset, 10_000, short(1_000_000, Some(1_001_007))) {
			Error::Short { most, all, .. } => assert_eq!((most, all), (500_000, None)),
			e => panic!("{}", e),
		}
		// The base alone is above 1% of what is left: the bound refuses it.
		assert!(matches!(invoice_short(&i, asset, 10_000, short(600, None)), Error::Refused(m) if m == "m"));
		assert!(matches!(invoice_short(&i, asset, 10_000, short(7, None)), Error::Refused(_)));
		assert!(matches!(invoice_short(&i, asset, 10_000, Error::Refused("r".into())), Error::Refused(m) if m == "r"));
	}

	#[test]
	fn an_invoice_of_seqln_is_read_with_its_asset() {
		// Written by SeqLN (sequentia-regtest) for 5,000,000 msat of the
		// policy asset.
		let s = "lnsqrt50u1p4vwja6sp5242tp6uz86q5tcxnex99rft2nzphn3dtlctpldfzjhgnfxad50espp5g4ef5sse9090jqmp0duq6ccw7n2ecsqn39ayxxgrhs\
			ere94mhv4qdqzvsap5f5d3wl8x0sjzv0y23a6kkn34yhkpd7ja6gj7xv7p6tfa8ll9u4lsxqyjw5qcqz959qxpqysgq9tu6neufvd7zqn67f540x45knxd89r6tz\
			j99vkast6x26tzqprvqdcyw4gjpyymyvucle4dw6uugv3e8p08us4a2h2jqy6pj2wuuu4qqmas8tg";
		let inv = parse_invoice(s).unwrap();
		assert_eq!(inv.currency, "sqrt");
		assert_eq!(inv.amount_msat, Some(5_000_000));
		assert_eq!(inv.timestamp, 1_791_445_946);
		assert_eq!(hex(&inv.payment_hash), "45729a42192bcaf903617b780d630ef4d59c4013897a431903bc323c96bbbb2a");
		assert_eq!(inv.asset.unwrap().to_string(), "4d1b177ce67c24263c8a8f756b4e3525ec16fa5dd225e333c1d2d3d3ffe5e57f");
		assert_eq!(inv.expiry, 604_800);
		assert_eq!(inv.description.as_deref(), Some("d"));
		// A character changed breaks the checksum.
		let mut bad = s.to_string();
		bad.replace_range(30..31, if &s[30..31] == "q" { "p" } else { "q" });
		assert!(parse_invoice(&bad).is_err());
		assert!(parse_invoice("lnbc1").is_err());
	}

	#[test]
	fn claim_received_refuses_when_landing_frozen_without_leaking_preimage() {
		use std::io::{Read, Write};
		use std::sync::{Arc, Mutex};
		use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
		use arca_covenant::{Chain, ClockSchedule, HtlcDirection, HtlcTerms, Landing, MedianTime, RelativeTime, Template};

		let _serial = super::super::chain::gap_serial();
		let secp = elements::secp256k1_zkp::Secp256k1::new();
		let op_kp = elements::secp256k1_zkp::Keypair::from_seckey_slice(&secp, &[1; 32]).unwrap();
		let op_xonly = op_kp.x_only_public_key().0;
		let z = AssetId::from_slice(&[0x5b; 32]).unwrap();
		let z_str = z.to_string();
		let genesis = elements::BlockHash::all_zeros();
		let chain = Chain::new(genesis);

		let is_frozen = Arc::new(Mutex::new(true));
		let node_now = Arc::new(Mutex::new(1_899_990_000u64));
		let round_tx_holder: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));

		let frz_cl = is_frozen.clone();
		let now_cl = node_now.clone();
		let rtx_cl = round_tx_holder.clone();
		let z_node = z_str.clone();
		let nl = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let node_url = format!("http://{}/", nl.local_addr().unwrap());
		std::thread::spawn(move || {
			for c in nl.incoming() {
				let Ok(mut c) = c else { continue };
				let mut got = vec![];
				let mut buf = [0u8; 4096];
				let mut body_start = 0usize;
				loop {
					let Ok(n) = c.read(&mut buf) else { break };
					if n == 0 { break; }
					got.extend_from_slice(&buf[..n]);
					let text = String::from_utf8_lossy(&got).to_string();
					if let Some(end) = text.find("\r\n\r\n") {
						body_start = end + 4;
						let len = text[..end].lines()
							.find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
							.unwrap_or(0);
						if got.len() >= body_start + len { break; }
					}
				}
				let req: Value = serde_json::from_slice(&got[body_start..]).unwrap_or(Value::Null);
				let frz = *frz_cl.lock().unwrap();
				let mtp_now = *now_cl.lock().unwrap();
				let rtx = rtx_cl.lock().unwrap().clone();
				let mut tip_txs = vec![];
				if let Some((_, ref thex)) = rtx {
					if let Ok(raw) = super::super::chain::unhex(thex) {
						if let Ok(tx) = elements::encode::deserialize::<elements::Transaction>(&raw) {
							tip_txs.push(tx);
						}
					}
				}
				let mut tip_blk = elements::Block {
					header: elements::BlockHeader {
						version: 0x20000000, prev_blockhash: elements::BlockHash::all_zeros(),
						merkle_root: elements::TxMerkleNode::all_zeros(), time: 1_899_990_000, height: 100,
						ext: Default::default(), bitcoin_anchor: Some((100, elements::BlockHash::all_zeros())), pos_witness: None,
					},
					txdata: tip_txs,
				};
				super::super::chain::commit_block_witnesses(&mut tip_blk);
				let tip_hash = tip_blk.block_hash().to_string();
				let tip_hdr_hex = hex(&elements::encode::serialize(&tip_blk.header));
				let tip_blk_hex = hex(&elements::encode::serialize(&tip_blk));
				let answer = |call: &Value| {
					let id = call["id"].clone();
					let p0 = call["params"][0].as_str().unwrap_or("");
					let res = match call["method"].as_str().unwrap_or("") {
						"getblockchaininfo" => json!({"chain": "elementsregtest", "blocks": 100, "headers": 100,
							"bestblockhash": tip_hash, "mediantime": mtp_now, "initialblockdownload": false}),
						"getanchorstatus" => json!({"validateanchor": true, "anchorstatus": "ok"}),
						"getrawmempool" => json!([]),
						"getsupervisedassets" => json!([{"asset": z_node}]),
						"isassetfrozen" => json!({"frozen": frz, "paused": false}),
						"getfeeexchangerates" => json!({z_node.clone(): 100_000_000u64}),
						"getmempoolinfo" => json!({"minrelaytxfee": 0.00001, "mempoolminfee": 0.00001}),
						"dumpassetlabels" => json!({}),
						"gettxout" => Value::Null,
						"scantxoutset" => json!({"success": true, "unspents": []}),
						"getblockhash" => json!(tip_hash),
						"getblock" => json!(tip_blk_hex),
						"getblockheader" => {
							if call["params"].get(1) == Some(&json!(false)) {
								json!(tip_hdr_hex)
							} else {
								json!({"hash": tip_hash, "height": 100, "confirmations": 20, "mediantime": mtp_now, "poscertified": true})
							}
						},
						"getrawtransaction" => {
							if let Some((ref tid, ref thex)) = rtx {
								if p0 == tid {
									if call["params"].get(1).and_then(|v| v.as_bool()) == Some(true) {
										json!({"txid": tid, "hex": thex, "confirmations": 20, "blockhash": tip_hash})
									} else {
										json!(thex)
									}
								} else {
									return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such tx"}});
								}
							} else {
								return json!({"id": id, "result": null, "error": {"code": -5, "message": "No such tx"}});
							}
						},
						_ => return json!({"id": id, "result": null, "error": {"code": -32601, "message": "Method not found"}}),
					};
					json!({"id": id, "result": res, "error": null})
				};
				let out = match &req {
					Value::Array(calls) => Value::Array(calls.iter().map(answer).collect()),
					call => answer(call),
				}.to_string();
				let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					out.len(), out);
			}
		});

		let claim_posts: Arc<Mutex<usize>> = Arc::new(Mutex::new(0));
		let posts_cl = claim_posts.clone();
		let z_srv = z_str.clone();
		let op_hex = op_xonly.to_string();
		let sl = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let srv_url = format!("http://{}", sl.local_addr().unwrap());
		std::thread::spawn(move || {
			for c in sl.incoming() {
				let Ok(mut c) = c else { continue };
				let mut got = vec![];
				let mut buf = [0u8; 4096];
				let mut body_start = 0usize;
				loop {
					let Ok(n) = c.read(&mut buf) else { break };
					if n == 0 { break; }
					got.extend_from_slice(&buf[..n]);
					let text = String::from_utf8_lossy(&got).to_string();
					if let Some(end) = text.find("\r\n\r\n") {
						body_start = end + 4;
						let len = text[..end].lines()
							.find_map(|h| h.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
							.unwrap_or(0);
						if got.len() >= body_start + len { break; }
					}
				}
				let first = String::from_utf8_lossy(&got[..body_start]);
				let path = first.split_whitespace().nth(1).unwrap_or("");
				if path.starts_with("/v1/lightning_receive_claim") {
					*posts_cl.lock().unwrap() += 1;
				}
				let body = if path.starts_with("/v1/witness") {
					let req: Value = serde_json::from_slice(&got[body_start..]).unwrap_or(Value::Null);
					let nonce = super::super::chain::unhex32(req["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
					let digest = super::super::client::record_end_digest(&Chain::new(genesis), 0, &[0; 32], &nonce);
					let sig = arca_covenant::sign::sign_digest(&op_kp, &digest, &[1; 32]);
					json!({"end": {"entry": 0, "hash": hex(&[0; 32]), "signature": hex(sig.as_ref())},
						"head": Value::Null, "hashes": [], "stopped": Value::Null}).to_string()
				} else {
					json!({
						"genesis_hash": genesis.to_string(),
						"operator": op_hex,
						"templates": {"list": ["vtxo-1", "landing-1", "landing-2", "htlc-1", "htlc-2", "htlc-3", "htlc-4"]},
						"fees": {"floors": [{"asset": z_srv, "per_kvb": "1000"}]},
						"assets": [{
							"asset": z_srv, "min_leaf": "1000",
							"supervised": {"landing_allowance": "350", "landing_2_only": false},
							"fees": {"lightning_ppm": 1000, "lightning_base": "10"},
							"lightning": {"state": "up", "receives": true, "network": "sequentia-regtest"}
						}],
						"lightning": {
							"send": {"operator_delay_units": 1, "owner_delay_units": 2, "timeout_seconds": 3600},
							"receive": {"operator_delay_units": 1, "window_seconds": 600, "block_seconds": 60}
						}
					}).to_string()
				};
				let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					body.len(), body);
			}
		});

		let mut w = super::super::tower::tests::tower_wallet(&node_url, genesis, op_xonly);
		w.server = super::super::client::ServerClient::new(&srv_url).unwrap();
		w.chain.set_anchor_floor(0);
		let own_p = w.keys.landing_program().unwrap();
		let exit_delay = w.exit_delay();
		let op_delay = RelativeTime::from_units(1).unwrap();
		let timeout = MedianTime::from_consensus(1_900_200_000).unwrap();

		// Build a finalized 1-leaf `htlc-3` Receive batch for own-hash (`!given`):
		let nonce1 = [0x91u8; 32];
		let kp1 = w.keys.leaf(&nonce1).unwrap();
		let owner1 = kp1.x_only_public_key().0;
		let pre1 = w.receive_preimage(&nonce1).unwrap();
		let hash1 = arca_covenant::script::sha256(&pre1);
		let hash1_hex = hex(&hash1);
		let u_pre1 = [0x81u8; 32];
		let tparams = TreeParams {
			asset: z, chain, schedule: ClockSchedule::never(op_xonly), burn: false,
			delegated_reclaim: false, radix: 4, reserve: ReserveRule::Fixed { node: 500, entry: 500 }, min_leaf: 100,
		};
		let tree1 = Tree::build(tparams, &[LeafSpec {
			template: Template::Htlc3, owner: owner1, value: 100_000,
			owner_nonce: nonce1, operator_nonce: [0x11; 32], exit_delay,
			unlock_hash: arca_covenant::script::sha256(&u_pre1),
			htlc: Some(HtlcTerms { direction: HtlcDirection::Receive, payment_hash: hash1, timeout, operator_delay: op_delay }),
			order: None,
			landing: Some(Landing { program: own_p, allowance: 350, own_index: true }),
			channel: None, claim: None,
		}]).unwrap();
		let round_tx = elements::Transaction {
			version: 2, lock_time: elements::LockTime::ZERO,
			input: vec![elements::TxIn {
				previous_output: elements::OutPoint::new(elements::Txid::from_byte_array([0xe1; 32]), 0),
				..Default::default()
			}],
			output: vec![tree1.batch_output().txout(), elements::TxOut::new_fee(500, z)],
		};
		let round_raw = elements::encode::serialize(&round_tx);
		let round_txid = round_tx.txid().to_string();
		*round_tx_holder.lock().unwrap() = Some((round_txid.clone(), hex(&round_raw)));

		let rec1 = tree1.record(0);
		let policy = w.followed_policy(timeout.to_consensus_u32(), MedianTime::from_consensus(1_899_990_000).unwrap());
		let valid1 = rec1.validate(&round_tx, &policy, &owner1, &nonce1).unwrap();
		let auth_t = MedianTime::from_consensus(1_899_980_000).unwrap();
		let auths1 = valid1.branch.nodes.iter()
			.map(|n| (super::super::wallet::sign(&kp1, &n.unroll_authorisation(auth_t).digest), auth_t))
			.collect();
		let coin_rec1 = arca_covenant::CoinRecord::Leaf { record: rec1.clone(), preimage: u_pre1, auths: auths1 };
		let lid1 = valid1.leaf_id.to_string();
		w.store.put_tx(&round_txid, &round_raw, "round").unwrap();
		w.store.put_nonce(&nonce1, &owner1.serialize(), "lightning-receive").unwrap();
		w.store.use_nonce(&nonce1, &lid1).unwrap();
		w.store.put_coin(&super::super::store::CoinRow {
			leaf_id: lid1.clone(), owner_nonce: nonce1, kind: "batch".into(),
			asset: z_str.clone(), value: 100_000, record: coin_rec1.to_bytes().unwrap(),
			salt: rec1.salt(), state: "receiving".into(), note: String::new(),
			expiry: timeout.to_consensus_u32(), bases: vec![round_txid.clone()], spent_by: None,
		}).unwrap();

		// 1. Own-hash (`!given`) while frozen: refuses BEFORE mutating `state` to `"claiming"` or setting
		//    `handed_over_at`, posts ZERO `/v1/lightning_receive_claim` calls (secret preimage unrevealed!),
		//    and advancing `now > home_at` still triggers pre-reveal fail-back (`state == "failed"`)!
		w.set_receive(&hash1_hex, json!({
			"state": "issuing", "nonce": hex(&nonce1), "asset": z_str, "value": "100000", "participation": "p1",
		})).unwrap();
		let err1 = w.claim_received(&hash1_hex).unwrap_err();
		assert!(err1.to_string().contains("frozen by the issuer"), "{}", err1);
		assert_eq!(*claim_posts.lock().unwrap(), 0, "secret preimage must never be posted while frozen");
		let saved1 = w.receives().unwrap()[&hash1_hex].clone();
		assert_eq!(saved1["state"], json!("issuing"), "state must remain issuing so pre-reveal fail-back stays active");
		assert!(saved1["handed_over_at"].is_null());

		// 2. External-hash (`hash_given == true`, `preimage` known) while frozen: refuses without posting
		//    or setting `handed_over_at`, keeps `state == "issuing"`, AND persists `home_at` & `margin`!
		w.set_receive(&hash1_hex, json!({
			"state": "issuing", "nonce": hex(&nonce1), "asset": z_str, "value": "100000", "participation": "p1",
			"hash_given": true, "preimage": hex(&pre1),
		})).unwrap();
		let err2 = w.claim_received(&hash1_hex).unwrap_err();
		assert!(err2.to_string().contains("frozen by the issuer"), "{}", err2);
		assert_eq!(*claim_posts.lock().unwrap(), 0);
		let saved2 = w.receives().unwrap()[&hash1_hex].clone();
		assert_eq!(saved2["state"], json!("issuing"));
		assert!(saved2["handed_over_at"].is_null());
		assert!(saved2["home_at"].is_u64() && saved2["margin"].is_u64(), "given receive persists home_at & margin: {}", saved2);

		// Verify own-hash pre-reveal fail-back still works once `now > home_at` while still frozen!
		w.set_receive(&hash1_hex, json!({
			"state": "issuing", "nonce": hex(&nonce1), "asset": z_str, "value": "100000", "participation": "p1",
		})).unwrap();
		*node_now.lock().unwrap() = 1_900_200_000;
		w.chain.new_command();
		w.chain.drop_view();
		let fb = w.claim_received(&hash1_hex).unwrap();
		assert_eq!(fb["state"], json!("failed"), "own-hash receive fails back cleanly past home_at: {}", fb);
		assert_eq!(*claim_posts.lock().unwrap(), 0);
	}
}
