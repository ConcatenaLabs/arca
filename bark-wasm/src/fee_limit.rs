//! A caller's ceiling on the fees the wallet pays its server by itself.
//!
//! A refresh pays what the server's refresh schedule says, and an offboard
//! what its offboard schedule says at the fee rate it quotes: the wallet takes
//! both figures from the server. `refresh` and `schedule_refreshes` run with
//! nobody reading a figure first, and a scheduled refresh cannot be taken back,
//! so the caller names the most it pays (`fee_limit`, a [FeeLimit]).
//!
//! The wallet prices first and commits after: [bark::Wallet::price_refresh],
//! [bark::Wallet::price_refreshes_to_schedule] and
//! [bark::Wallet::price_offboard_vtxos] derive no key, sign nothing and hand
//! the server nothing to act on. [within] asks the limit about every price and
//! only then has what was priced made, for the fee that was priced: the fee
//! the limit saw is the fee paid.

use std::fmt;
use std::future::Future;

use anyhow::{anyhow, bail};
use serde_json::{json, Value};

use bark::ark::bitcoin::Amount;
use bark::ark::VtxoId;
use bark::{OffboardCost, PricedOffboard, PricedRefresh, RefreshCost};

use crate::command::positive_whole;

/// All of an amount, in basis points: the most a limit's share may be.
pub const BPS_WHOLE: u64 = 10_000;

/// The fields of a `fee_limit`.
const FIELDS: [&str; 3] = ["bps", "floor_sats", "cap_sats"];

fn sat(a: Amount) -> String { a.to_sat().to_string() }

/// The most the server may take for something the wallet does by itself: a
/// share of the amount it is done to, never less than a floor (a base fee on a
/// small coin passes) and never more than a cap.
///
/// A fee of `fee` on `amount` is within the limit when
/// `fee <= min(cap_sats, max(floor_sats, ceil(amount * bps / 10,000)))`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeLimit {
	bps: u64,
	floor: Amount,
	cap: Amount,
}

impl FeeLimit {
	/// A limit of `bps` basis points of the amount, at least `floor` and at
	/// most `cap`. Each is more than zero, `bps` is at most the whole amount
	/// (10,000) and `floor` is at most `cap`: anything else is refused, so a
	/// limit that would allow every fee, or none, is never made by mistake.
	pub fn new(bps: u64, floor: Amount, cap: Amount) -> anyhow::Result<FeeLimit> {
		if bps == 0 || bps > BPS_WHOLE {
			bail!("'fee_limit.bps' is {}: it is from 1 to {} basis points of the amount", bps, BPS_WHOLE);
		}
		if floor == Amount::ZERO {
			bail!("'fee_limit.floor_sats' is 0: it is a positive whole number of sats");
		}
		if cap == Amount::ZERO {
			bail!("'fee_limit.cap_sats' is 0: it is a positive whole number of sats");
		}
		if floor > cap {
			bail!("'fee_limit.floor_sats' ({}) is more than 'fee_limit.cap_sats' ({})", floor.to_sat(), cap.to_sat());
		}
		Ok(FeeLimit { bps, floor, cap })
	}

	/// The `fee_limit` of a command's arguments, when it names one.
	///
	/// Absent is no limit. Present, it is an object of exactly `bps`,
	/// `floor_sats` and `cap_sats`, each a positive whole number (a JSON number
	/// or a digit string): `null`, a missing or unknown field, zero, a negative,
	/// a fraction and anything [FeeLimit::new] refuses are errors, read before
	/// the command does anything.
	pub fn from_args(args: &Value) -> anyhow::Result<Option<FeeLimit>> {
		args.get("fee_limit").map(FeeLimit::parse).transpose()
	}

	fn parse(v: &Value) -> anyhow::Result<FeeLimit> {
		let Value::Object(map) = v else {
			bail!("'fee_limit' is not an object of 'bps', 'floor_sats' and 'cap_sats'");
		};
		if let Some(unknown) = map.keys().find(|k| !FIELDS.contains(&k.as_str())) {
			bail!("'fee_limit' has no '{}': it takes 'bps', 'floor_sats' and 'cap_sats'", unknown);
		}
		let field = |key: &str, of: &str| map.get(key).and_then(positive_whole)
			.ok_or_else(|| anyhow!("'fee_limit.{}' is not a positive whole number of {}", key, of));
		FeeLimit::new(
			field("bps", "basis points")?,
			Amount::from_sat(field("floor_sats", "sats")?),
			Amount::from_sat(field("cap_sats", "sats")?),
		)
	}

	/// The most the server may take on `amount`:
	/// `min(cap_sats, max(floor_sats, ceil(amount * bps / 10,000)))`.
	///
	/// The share is rounded up to a whole sat, as the server's own share of an
	/// amount is ([bark::ark::fees::PpmFee::to_amount_ceil]).
	pub fn ceiling(&self, amount: Amount) -> Amount {
		// Sats times at most 10,000 fit a u128, and the share is at most the amount.
		let share = (amount.to_sat() as u128 * self.bps as u128).div_ceil(BPS_WHOLE as u128);
		let share = u64::try_from(share).unwrap_or(u64::MAX);
		Amount::from_sat(share.max(self.floor.to_sat()).min(self.cap.to_sat()))
	}

	/// Whether the wallet may pay what `cost` says: its fee is known and no more
	/// than the [FeeLimit::ceiling] on its amount. Equal is allowed.
	pub fn allow(&self, cost: &Cost) -> Result<(), FeeRefusal> {
		let ceiling = self.ceiling(cost.amount);
		match cost.fee {
			Some(fee) if fee <= ceiling => Ok(()),
			_ => Err(FeeRefusal { cost: cost.clone(), ceiling, limit: *self, offboarded: None }),
		}
	}

	/// The limit as its `fee_limit` argument reads.
	pub fn json(&self) -> Value {
		json!({ "bps": self.bps, "floor_sats": sat(self.floor), "cap_sats": sat(self.cap) })
	}
}

/// What a fee is paid for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charge {
	/// A refresh in the server's next round
	Refresh,
	/// A refresh scheduled with the server for a block height
	ScheduledRefresh,
	/// An offboard of whole coins
	Offboard,
}

impl Charge {
	/// Its name in a refusal's `what`.
	pub fn name(self) -> &'static str {
		match self {
			Charge::Refresh => "refresh",
			Charge::ScheduledRefresh => "scheduled_refresh",
			Charge::Offboard => "offboard",
		}
	}

	fn verb(self) -> &'static str {
		match self {
			Charge::Refresh | Charge::ScheduledRefresh => "refresh",
			Charge::Offboard => "offboard",
		}
	}
}

/// One thing the wallet priced: what it is, the coins it takes, what they
/// hold, and the server's fee for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cost {
	pub what: Charge,
	/// The coins it takes
	pub vtxos: Vec<VtxoId>,
	/// Their total amount, before the fee
	pub amount: Amount,
	/// The server's fee, or `None` when its schedule gives no figure
	pub fee: Option<Amount>,
	/// The block height a scheduled refresh is scheduled for
	pub height: Option<u32>,
}

impl From<&RefreshCost> for Cost {
	fn from(c: &RefreshCost) -> Cost {
		Cost {
			what: if c.height.is_some() { Charge::ScheduledRefresh } else { Charge::Refresh },
			vtxos: c.vtxos.clone(),
			amount: c.amount,
			fee: c.fee,
			height: c.height,
		}
	}
}

impl From<&OffboardCost> for Cost {
	fn from(c: &OffboardCost) -> Cost {
		Cost { what: Charge::Offboard, vtxos: c.vtxos.clone(), amount: c.amount, fee: c.fee, height: None }
	}
}

/// What the wallet priced and has not made yet: one refresh or offboard, or
/// several, each with its [Cost].
pub trait Priced {
	fn costs(&self) -> Vec<Cost>;
}

impl Priced for PricedRefresh {
	fn costs(&self) -> Vec<Cost> { vec![Cost::from(self.cost())] }
}

impl Priced for PricedOffboard {
	fn costs(&self) -> Vec<Cost> { vec![Cost::from(self.cost())] }
}

impl<P: Priced> Priced for Vec<P> {
	fn costs(&self) -> Vec<Cost> { self.iter().flat_map(|p| p.costs()).collect() }
}

/// Has `make` make what was `priced`, once `limit` allows every one of its
/// costs. With any cost over the limit `make` is not called: the refusal comes
/// before a key is derived, a coin is locked or anything is signed or sent,
/// for all of what was priced and not only the part over the limit. No limit
/// allows everything.
pub async fn within<P, T, F, Fut>(limit: Option<&FeeLimit>, priced: P, make: F) -> anyhow::Result<T>
where
	P: Priced,
	F: FnOnce(P) -> Fut,
	Fut: Future<Output = anyhow::Result<T>>,
{
	if let Some(limit) = limit {
		for cost in priced.costs() {
			limit.allow(&cost)?;
		}
	}
	make(priced).await
}

/// The wallet did not pay a fee: it is more than the caller's [FeeLimit]
/// allows, or the server's schedule gives no figure for it. Nothing was signed
/// or sent for it.
#[derive(Debug, Clone, PartialEq)]
pub struct FeeRefusal {
	/// What was priced, with the server's fee
	pub cost: Cost,
	/// The most the limit allows on its amount
	pub ceiling: Amount,
	/// The limit that refused it
	pub limit: FeeLimit,
	/// For `refresh`: the coins that call had offboarded, each within the
	/// limit, before it came to the refresh it refused.
	pub offboarded: Option<Vec<Value>>,
}

impl FeeRefusal {
	/// The refusal with what `refresh` offboarded before it.
	pub fn after_offboarding(mut self, offboarded: Vec<Value>) -> FeeRefusal {
		self.offboarded = Some(offboarded);
		self
	}

	/// `fee_over_limit`, or `fee_not_priced` when the schedule gives no figure.
	pub fn code(&self) -> &'static str {
		if self.cost.fee.is_some() { "fee_over_limit" } else { "fee_not_priced" }
	}

	/// The refusal's figures, for a program to act on: its `code`, `what` the
	/// fee was for, the `fee` (null when it could not be calculated), the
	/// `amount` it was on, the `ceiling` the limit allows on that amount, the
	/// `limit` itself, the coins (`vtxos`) and a scheduled refresh's `height`.
	pub fn json(&self) -> Value {
		let mut v = json!({
			"code": self.code(),
			"what": self.cost.what.name(),
			"fee": self.cost.fee.map(sat),
			"amount": sat(self.cost.amount),
			"ceiling": sat(self.ceiling),
			"limit": self.limit.json(),
			"vtxos": self.cost.vtxos.iter().map(|i| i.to_string()).collect::<Vec<_>>(),
			"height": self.cost.height,
		});
		if let Some(offboarded) = &self.offboarded {
			v["offboarded"] = json!(offboarded);
		}
		v
	}
}

impl fmt::Display for FeeRefusal {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		let verb = self.cost.what.verb();
		let amount = self.cost.amount.to_sat();
		let at = match self.cost.height {
			Some(h) => format!(" at height {}", h),
			None => String::new(),
		};
		match self.cost.fee {
			Some(fee) => write!(f,
				"refused: the server's fee of {} sat to {} {} sat{} is more than the {} sat allowed; \
				nothing was signed or sent for it",
				fee.to_sat(), verb, amount, at, self.ceiling.to_sat()),
			None => write!(f,
				"refused: the server's fee to {} {} sat{} cannot be calculated, and no more than {} sat \
				is allowed; nothing was signed or sent for it",
				verb, amount, at, self.ceiling.to_sat()),
		}
	}
}

impl std::error::Error for FeeRefusal {}

/// The figures of the [FeeRefusal] an error is, if it is one.
pub fn refusal_of(e: &anyhow::Error) -> Option<Value> {
	e.downcast_ref::<FeeRefusal>().map(FeeRefusal::json)
}

#[cfg(test)]
mod test {
	use std::cell::Cell;
	use std::str::FromStr;

	use bark::ark::fees::{PpmExpiryFeeEntry, PpmFeeRate, RefreshFees, VtxoFeeInfo};

	use super::*;

	fn amt(n: u64) -> Amount { Amount::from_sat(n) }

	/// The limit the web wallet holds a renewal to: 1%, at least 1,000 sat, at
	/// most 100,000 sat.
	fn limit() -> FeeLimit {
		FeeLimit::new(100, amt(1_000), amt(100_000)).unwrap()
	}

	fn id(n: u8) -> VtxoId {
		VtxoId::from_str(&format!("{}:0", format!("{:02x}", n).repeat(32))).unwrap()
	}

	fn cost(what: Charge, amount: u64, fee: Option<u64>) -> Cost {
		Cost {
			what,
			vtxos: vec![id(1)],
			amount: amt(amount),
			fee: fee.map(amt),
			height: if what == Charge::ScheduledRefresh { Some(900_000) } else { None },
		}
	}

	/// A refresh as the wallet prices it: `fees` on coins of `amounts`, each
	/// `expiry_blocks` from its expiry, by the schedule's own calculation.
	fn priced_by(fees: &RefreshFees, amounts: &[u64], expiry_blocks: u32, height: Option<u32>) -> RefreshCost {
		RefreshCost {
			vtxos: (0..amounts.len()).map(|i| id(i as u8 + 1)).collect(),
			amount: amt(amounts.iter().sum()),
			fee: fees.calculate(amounts.iter().map(|a| VtxoFeeInfo { amount: amt(*a), expiry_blocks })),
			height,
		}
	}

	fn schedule(base: u64, ppm: u64) -> RefreshFees {
		RefreshFees {
			base_fee: amt(base),
			ppm_expiry_table: vec![PpmExpiryFeeEntry { expiry_blocks_threshold: 0, ppm: PpmFeeRate(ppm) }],
		}
	}

	/// The testnet ark's renewal fee: 150 sat and 0.8%.
	fn honest() -> RefreshFees { schedule(150, 8_000) }

	/// A server that asks for all but a hundredth of every coin.
	fn hostile() -> RefreshFees { schedule(0, 990_000) }

	/// Something priced, standing in for what the wallet prices: only its costs matter
	/// to the limit. The tests' `make` counts what it is given to make.
	struct Fake(Vec<Cost>);

	impl Priced for Fake {
		fn costs(&self) -> Vec<Cost> { self.0.clone() }
	}

	fn run<T>(f: impl Future<Output = T>) -> T {
		tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
	}

	#[test]
	fn the_ceiling_is_a_share_between_a_floor_and_a_cap() {
		let l = limit();
		// The floor carries a small coin.
		assert_eq!(l.ceiling(amt(0)), amt(1_000));
		assert_eq!(l.ceiling(amt(1)), amt(1_000));
		assert_eq!(l.ceiling(amt(99_999)), amt(1_000));
		assert_eq!(l.ceiling(amt(100_000)), amt(1_000));
		// Past it, the share: 1% of the amount.
		assert_eq!(l.ceiling(amt(100_100)), amt(1_001));
		assert_eq!(l.ceiling(amt(1_000_000)), amt(10_000));
		assert_eq!(l.ceiling(amt(9_999_900)), amt(99_999));
		// The cap holds everything larger.
		assert_eq!(l.ceiling(amt(10_000_000)), amt(100_000));
		assert_eq!(l.ceiling(amt(10_000_001)), amt(100_000));
		assert_eq!(l.ceiling(amt(2_100_000_000_000_000)), amt(100_000));
		assert_eq!(l.ceiling(amt(u64::MAX)), amt(100_000));
	}

	#[test]
	fn the_share_rounds_up_to_a_whole_sat() {
		// One basis point, with a floor and a cap that leave the share alone.
		let l = FeeLimit::new(1, amt(1), amt(u64::MAX)).unwrap();
		assert_eq!(l.ceiling(amt(0)), amt(1));
		assert_eq!(l.ceiling(amt(1)), amt(1));
		assert_eq!(l.ceiling(amt(10_000)), amt(1));
		assert_eq!(l.ceiling(amt(10_001)), amt(2));
		assert_eq!(l.ceiling(amt(19_999)), amt(2));
		assert_eq!(l.ceiling(amt(20_000)), amt(2));
		assert_eq!(l.ceiling(amt(20_001)), amt(3));

		// 0.33%: 100,001 sat * 33 / 10,000 = 330.0033, which rounds up to 331.
		let l = FeeLimit::new(33, amt(1), amt(u64::MAX)).unwrap();
		assert_eq!(l.ceiling(amt(100_000)), amt(330));
		assert_eq!(l.ceiling(amt(100_001)), amt(331));

		// A server's share at the same rate, rounded as the server rounds it, is the ceiling
		// itself: 100 ppm is one basis point.
		let l = FeeLimit::new(1, amt(1), amt(u64::MAX)).unwrap();
		for a in [1, 9_999, 10_000, 10_001, 123_457, 99_999_999] {
			let asked = schedule(0, 100).calculate([VtxoFeeInfo { amount: amt(a), expiry_blocks: 1 }]).unwrap();
			assert_eq!(asked, l.ceiling(amt(a)), "0.01% of {a}, asked and allowed");
		}
	}

	#[test]
	fn the_largest_amounts_and_shares_do_not_overflow() {
		// All of the largest amount there is.
		let all = FeeLimit::new(BPS_WHOLE, amt(1), amt(u64::MAX)).unwrap();
		assert_eq!(all.ceiling(amt(u64::MAX)), amt(u64::MAX));
		assert_eq!(all.ceiling(amt(u64::MAX - 1)), amt(u64::MAX - 1));
		assert_eq!(all.ceiling(amt(12_345)), amt(12_345));
		// All but a basis point of it, rounded up.
		let most = FeeLimit::new(BPS_WHOLE - 1, amt(1), amt(u64::MAX)).unwrap();
		let exact = (u64::MAX as u128 * 9_999).div_ceil(10_000) as u64;
		assert_eq!(most.ceiling(amt(u64::MAX)), amt(exact));
		assert!(most.ceiling(amt(u64::MAX)) < amt(u64::MAX));
		// The share is never more than the amount, whatever the amount.
		for a in [0, 1, 2, 9_999, 10_000, u64::MAX / 2, u64::MAX] {
			let share = FeeLimit::new(BPS_WHOLE, amt(1), amt(u64::MAX)).unwrap().ceiling(amt(a));
			assert_eq!(share, amt(a.max(1)), "{a}");
		}
		// A floor and a cap at the largest amount.
		let wide = FeeLimit::new(1, amt(u64::MAX), amt(u64::MAX)).unwrap();
		assert_eq!(wide.ceiling(amt(5)), amt(u64::MAX));
	}

	#[test]
	fn a_limit_takes_only_sound_figures() {
		assert!(FeeLimit::new(1, amt(1), amt(1)).is_ok());
		assert!(FeeLimit::new(BPS_WHOLE, amt(1), amt(1)).is_ok());
		assert!(FeeLimit::new(100, amt(1_000), amt(1_000)).is_ok());

		for (bps, floor, cap, names) in [
			(0, 1_000, 100_000, "bps"),
			(BPS_WHOLE + 1, 1_000, 100_000, "bps"),
			(u64::MAX, 1_000, 100_000, "bps"),
			(100, 0, 100_000, "floor_sats"),
			(100, 1_000, 0, "cap_sats"),
			(100, 0, 0, "floor_sats"),
			(100, 100_001, 100_000, "floor_sats"),
			(100, u64::MAX, 1, "floor_sats"),
		] {
			let err = FeeLimit::new(bps, amt(floor), amt(cap)).unwrap_err();
			let msg = format!("{err:#}");
			assert!(msg.contains(names), "{bps} {floor} {cap}: {msg}");
			assert!(!msg.contains("refused:"), "a bad limit is a bad argument, not a refusal: {msg}");
		}
	}

	#[test]
	fn fee_limit_is_read_from_the_arguments() {
		assert_eq!(FeeLimit::from_args(&json!({})).unwrap(), None);
		assert_eq!(FeeLimit::from_args(&json!({ "except": [] })).unwrap(), None);

		let want = Some(limit());
		// Numbers, digit strings, and either for each field.
		for l in [
			json!({ "bps": 100, "floor_sats": 1_000, "cap_sats": 100_000 }),
			json!({ "bps": "100", "floor_sats": "1000", "cap_sats": "100000" }),
			json!({ "bps": 100, "floor_sats": "1000", "cap_sats": 100_000 }),
			json!({ "cap_sats": " 100000 ", "bps": " 100 ", "floor_sats": "1000" }),
		] {
			assert_eq!(FeeLimit::from_args(&json!({ "fee_limit": l })).unwrap(), want, "{l}");
		}
		// What it reads is what it says back.
		assert_eq!(limit().json(), json!({ "bps": 100, "floor_sats": "1000", "cap_sats": "100000" }));
		assert_eq!(FeeLimit::from_args(&json!({ "fee_limit": limit().json() })).unwrap(), want);

		let largest = json!({ "bps": 10_000, "floor_sats": u64::MAX, "cap_sats": u64::MAX.to_string() });
		assert_eq!(
			FeeLimit::from_args(&json!({ "fee_limit": largest })).unwrap(),
			Some(FeeLimit::new(BPS_WHOLE, amt(u64::MAX), amt(u64::MAX)).unwrap()),
		);
	}

	#[test]
	fn a_fee_limit_that_is_not_one_is_an_error() {
		let whole = |bps: Value, floor: Value, cap: Value| json!({ "bps": bps, "floor_sats": floor, "cap_sats": cap });
		let mut bad = vec![
			// Not an object.
			json!(null), json!(true), json!(100), json!("100"), json!([]), json!([100, 1_000, 100_000]),
			json!("{\"bps\":100,\"floor_sats\":1000,\"cap_sats\":100000}"),
			// A field missing.
			json!({}),
			json!({ "bps": 100 }),
			json!({ "bps": 100, "floor_sats": 1_000 }),
			json!({ "bps": 100, "cap_sats": 100_000 }),
			json!({ "floor_sats": 1_000, "cap_sats": 100_000 }),
			// A field it does not have, misspelt ones among them.
			json!({ "bps": 100, "floor_sats": 1_000, "cap_sats": 100_000, "ppm": 10_000 }),
			json!({ "bps": 100, "floor_sat": 1_000, "cap_sats": 100_000 }),
			json!({ "bps": 100, "floor_sats": 1_000, "cap_sats": 100_000, "max_fee_sats": 5 }),
			json!({ "BPS": 100, "floor_sats": 1_000, "cap_sats": 100_000 }),
			// Sound alone, unsound together.
			whole(json!(10_001), json!(1_000), json!(100_000)),
			whole(json!(100), json!(100_001), json!(100_000)),
		];
		// Each field, with every value that is not a positive whole number.
		let not_whole = [
			json!(0), json!(0.0), json!(-1), json!(-0.5), json!(1.5), json!(100.0), json!(1e3),
			json!("0"), json!("00"), json!(""), json!("  "), json!("-3"), json!("+10"), json!("1.0"),
			json!("1e2"), json!("0x64"), json!("1_000"), json!("1,000"), json!("100 sats"), json!("abc"),
			json!("18446744073709551616"), json!("99999999999999999999999"),
			json!(null), json!(true), json!(false), json!([]), json!([100]), json!({}), json!({ "sats": 100 }),
		];
		for v in &not_whole {
			bad.push(whole(v.clone(), json!(1_000), json!(100_000)));
			bad.push(whole(json!(100), v.clone(), json!(100_000)));
			bad.push(whole(json!(100), json!(1_000), v.clone()));
		}
		for l in bad {
			let err = FeeLimit::from_args(&json!({ "fee_limit": l })).unwrap_err();
			let msg = format!("{err:#}");
			assert!(msg.contains("fee_limit"), "{l}: {msg}");
			assert!(!msg.contains("refused:"), "{l} is a bad argument, not a refusal: {msg}");
			assert!(refusal_of(&err).is_none(), "{l}: {msg}");
		}
	}

	#[test]
	fn a_fee_at_the_ceiling_is_allowed_and_one_sat_over_is_not() {
		let l = limit();
		for what in [Charge::Refresh, Charge::ScheduledRefresh, Charge::Offboard] {
			for amount in [330, 50_000, 100_000, 1_000_000, 123_456_789, 2_100_000_000_000_000] {
				let ceiling = l.ceiling(amt(amount)).to_sat();
				l.allow(&cost(what, amount, Some(0))).unwrap();
				l.allow(&cost(what, amount, Some(ceiling - 1))).unwrap();
				l.allow(&cost(what, amount, Some(ceiling))).unwrap();

				for fee in [ceiling + 1, amount.max(ceiling + 1), u64::MAX] {
					let r = l.allow(&cost(what, amount, Some(fee))).unwrap_err();
					assert_eq!(r.cost.fee, Some(amt(fee)));
					assert_eq!(r.cost.amount, amt(amount));
					assert_eq!(r.ceiling, amt(ceiling));
					assert_eq!(r.limit, l);
					assert_eq!(r.code(), "fee_over_limit");
				}
			}
		}
	}

	#[test]
	fn a_fee_that_cannot_be_calculated_is_refused() {
		let l = limit();
		let unknown = cost(Charge::Refresh, 1_000_000, None);
		let r = l.allow(&unknown).unwrap_err();
		assert_eq!(r.code(), "fee_not_priced");
		assert_eq!(r.cost.fee, None);
		assert_eq!(r.ceiling, amt(10_000));

		let j = r.json();
		assert_eq!(j["code"], "fee_not_priced");
		assert_eq!(j["fee"], Value::Null);
		assert_eq!(j["amount"], "1000000");
		assert_eq!(j["ceiling"], "10000");
		let words = r.to_string();
		assert!(words.starts_with("refused: "), "{words}");
		assert!(words.contains("cannot be calculated"), "{words}");
		assert!(words.contains("1000000 sat"), "{words}");
		assert!(words.contains("10000 sat"), "{words}");

		// The widest limit there is still does not take a fee it was not given.
		let widest = FeeLimit::new(BPS_WHOLE, amt(u64::MAX), amt(u64::MAX)).unwrap();
		assert!(widest.allow(&unknown).is_err());
	}

	#[test]
	fn a_refusal_names_the_fee_the_amount_and_the_ceiling() {
		let l = limit();
		let mut over = cost(Charge::ScheduledRefresh, 1_000_000, Some(990_000));
		over.vtxos = vec![id(7), id(9)];
		let r = l.allow(&over).unwrap_err();

		assert_eq!(r.json(), json!({
			"code": "fee_over_limit",
			"what": "scheduled_refresh",
			"fee": "990000",
			"amount": "1000000",
			"ceiling": "10000",
			"limit": { "bps": 100, "floor_sats": "1000", "cap_sats": "100000" },
			"vtxos": [id(7).to_string(), id(9).to_string()],
			"height": 900_000,
		}));
		assert_eq!(r.to_string(),
			"refused: the server's fee of 990000 sat to refresh 1000000 sat at height 900000 is more \
			than the 10000 sat allowed; nothing was signed or sent for it");

		let r = l.allow(&cost(Charge::Refresh, 1_000_000, Some(10_001))).unwrap_err();
		assert_eq!(r.json()["what"], "refresh");
		assert_eq!(r.json()["height"], Value::Null);
		assert_eq!(r.to_string(),
			"refused: the server's fee of 10001 sat to refresh 1000000 sat is more than the 10000 sat \
			allowed; nothing was signed or sent for it");

		let r = l.allow(&cost(Charge::Offboard, 50_000, Some(1_001))).unwrap_err();
		assert_eq!(r.json()["what"], "offboard");
		assert!(r.to_string().contains("to offboard 50000 sat is more than the 1000 sat allowed"), "{r}");

		// A program finds the figures in the error, through any context put on it.
		let err = anyhow::Error::from(r.clone()).context("renewing");
		assert_eq!(refusal_of(&err), Some(r.json()));
		assert!(format!("{err:#}").contains("refused: the server's fee of 1001 sat"), "{err:#}");
		assert_eq!(refusal_of(&anyhow!("refused: something else")), None);

		// What `refresh` offboarded before it refused goes with the refusal.
		assert!(r.json().get("offboarded").is_none());
		let done = vec![json!({ "vtxo": id(3).to_string(), "amount": "20000000", "txid": "ab" })];
		let after = r.after_offboarding(done.clone());
		assert_eq!(after.json()["offboarded"], json!(done));
		assert_eq!(after.json()["fee"], "1001");
	}

	#[test]
	fn a_priced_refresh_or_offboard_is_what_the_limit_is_asked_about() {
		let next = RefreshCost { vtxos: vec![id(1), id(2)], amount: amt(150_000), fee: Some(amt(1_350)), height: None };
		assert_eq!(Cost::from(&next), Cost {
			what: Charge::Refresh, vtxos: vec![id(1), id(2)], amount: amt(150_000), fee: Some(amt(1_350)), height: None,
		});

		let scheduled = RefreshCost { height: Some(812_000), fee: None, ..next.clone() };
		let c = Cost::from(&scheduled);
		assert_eq!(c.what, Charge::ScheduledRefresh);
		assert_eq!(c.height, Some(812_000));
		assert_eq!(c.fee, None);

		let offboard = OffboardCost { vtxos: vec![id(4)], amount: amt(20_000_000), fee: Some(amt(2_400)) };
		assert_eq!(Cost::from(&offboard), Cost {
			what: Charge::Offboard, vtxos: vec![id(4)], amount: amt(20_000_000), fee: Some(amt(2_400)), height: None,
		});

		// Several priced together are each asked about.
		let both = vec![Fake(vec![Cost::from(&next)]), Fake(vec![Cost::from(&scheduled), Cost::from(&offboard)])];
		assert_eq!(both.costs(), vec![Cost::from(&next), Cost::from(&scheduled), Cost::from(&offboard)]);
		assert!(Vec::<Fake>::new().costs().is_empty());
	}

	/// `refresh`: a hostile schedule's fee is refused before the refresh is
	/// made, and an honest one's is paid.
	#[test]
	fn a_refresh_over_the_limit_is_refused_before_it_is_made() {
		let l = limit();
		let made = Cell::new(0);
		let make = |priced: Fake| { made.set(made.get() + priced.0.len()); async { anyhow::Ok(()) } };

		// A server asking 99% of the coins that are due.
		let asked = priced_by(&hostile(), &[600_000, 400_000], 10, None);
		assert_eq!(asked.fee, Some(amt(990_000)));
		let err = run(within(Some(&l), Fake(vec![Cost::from(&asked)]), make)).unwrap_err();
		assert_eq!(made.get(), 0, "nothing was made");
		let refusal = err.downcast_ref::<FeeRefusal>().expect("a fee refusal");
		assert_eq!(refusal.cost.what, Charge::Refresh);
		assert_eq!(refusal.cost.fee, Some(amt(990_000)));
		assert_eq!(refusal.cost.amount, amt(1_000_000));
		assert_eq!(refusal.ceiling, amt(10_000));
		assert_eq!(refusal_of(&err).unwrap()["fee"], "990000");

		// The honest schedule: 150 sat and 0.8% of 1,000,000 is 8,150, within 10,000.
		let asked = priced_by(&honest(), &[600_000, 400_000], 10, None);
		assert_eq!(asked.fee, Some(amt(8_150)));
		run(within(Some(&l), Fake(vec![Cost::from(&asked)]), make)).unwrap();
		assert_eq!(made.get(), 1, "the refresh was made");

		// A small coin's base fee passes under the floor: 150 sat and 0.8% of 20,000.
		let asked = priced_by(&honest(), &[20_000], 10, None);
		assert_eq!(asked.fee, Some(amt(310)));
		run(within(Some(&l), Fake(vec![Cost::from(&asked)]), make)).unwrap();
		assert_eq!(made.get(), 2);

		// A schedule whose sum overflows gives no fee, and that is refused too.
		let asked = priced_by(&schedule(0, u64::MAX), &[2_000_000], 10, None);
		assert_eq!(asked.fee, None);
		let err = run(within(Some(&l), Fake(vec![Cost::from(&asked)]), make)).unwrap_err();
		assert_eq!(refusal_of(&err).unwrap()["code"], "fee_not_priced");
		assert_eq!(made.get(), 2, "nothing more was made");
	}

	/// `schedule_refreshes`: one refresh over the limit and none is scheduled,
	/// the ones within the limit included.
	#[test]
	fn one_scheduled_refresh_over_the_limit_and_none_is_scheduled() {
		let l = limit();
		let made = Cell::new(0);
		let make = |priced: Vec<Fake>| { made.set(made.get() + priced.len()); async { anyhow::Ok(()) } };
		let batch = |fees: &RefreshFees, amounts: &[u64], height: u32| {
			Fake(vec![Cost::from(&priced_by(fees, amounts, 72, Some(height)))])
		};

		// Three refreshes of an honest server: every one within the limit, all scheduled.
		let honest_batches = || vec![
			batch(&honest(), &[250_000], 900_100),
			batch(&honest(), &[40_000, 60_000], 900_200),
			batch(&honest(), &[5_000_000], 900_300),
		];
		run(within(Some(&l), honest_batches(), make)).unwrap();
		assert_eq!(made.get(), 3);

		// The same with a hostile fee on the last: none is scheduled, the first two included.
		made.set(0);
		let mut batches = honest_batches();
		batches[2] = batch(&hostile(), &[5_000_000], 900_300);
		let err = run(within(Some(&l), batches, make)).unwrap_err();
		assert_eq!(made.get(), 0, "no refresh was scheduled");
		let refusal = refusal_of(&err).unwrap();
		assert_eq!(refusal["what"], "scheduled_refresh");
		assert_eq!(refusal["fee"], "4950000");
		assert_eq!(refusal["amount"], "5000000");
		assert_eq!(refusal["ceiling"], "50000");
		assert_eq!(refusal["height"], 900_300);

		// A hostile server asks it of every coin: the first one is the one named.
		let err = run(within(Some(&l), vec![
			batch(&hostile(), &[250_000], 900_100),
			batch(&hostile(), &[5_000_000], 900_300),
		], make)).unwrap_err();
		assert_eq!(made.get(), 0);
		assert_eq!(refusal_of(&err).unwrap()["height"], 900_100);
		assert_eq!(refusal_of(&err).unwrap()["fee"], "247500");

		// A base fee large enough to pass no floor, on small coins.
		let err = run(within(Some(&l), vec![batch(&schedule(5_000, 0), &[30_000], 900_100)], make)).unwrap_err();
		assert_eq!(refusal_of(&err).unwrap()["ceiling"], "1000");
		assert_eq!(made.get(), 0);

		// Nothing to schedule is nothing to refuse.
		run(within(Some(&l), Vec::<Fake>::new(), make)).unwrap();
		assert_eq!(made.get(), 0);
	}

	/// A large coin's fee at an honest rate can pass the cap: the cap is the
	/// caller's, and it holds.
	#[test]
	fn the_cap_holds_a_large_refresh() {
		let l = limit();
		let made = Cell::new(false);
		let make = |_: Fake| { made.set(true); async { anyhow::Ok(()) } };
		// 150 sat and 0.8% of 20,000,000 is 160,150, over the 100,000 cap.
		let asked = priced_by(&honest(), &[20_000_000], 10, None);
		let err = run(within(Some(&l), Fake(vec![Cost::from(&asked)]), make)).unwrap_err();
		assert_eq!(refusal_of(&err).unwrap()["fee"], "160150");
		assert_eq!(refusal_of(&err).unwrap()["ceiling"], "100000");
		assert!(!made.get());
	}

	/// With no limit a command makes what was priced, whatever it costs, as it
	/// did before it took one.
	#[test]
	fn no_limit_makes_what_was_priced() {
		let made = Cell::new(0);
		let make = |priced: Vec<Fake>| { made.set(made.get() + priced.len()); async { anyhow::Ok("made") } };
		let asked = priced_by(&hostile(), &[1_000_000], 10, None);
		let unknown = cost(Charge::Refresh, 1_000_000, None);
		let out = run(within(None, vec![Fake(vec![Cost::from(&asked)]), Fake(vec![unknown])], make)).unwrap();
		assert_eq!(out, "made");
		assert_eq!(made.get(), 2);
	}

	/// What making it answers, an error included, is what the command gets.
	#[test]
	fn what_was_made_answers_for_itself() {
		let l = limit();
		let asked = Cost::from(&priced_by(&honest(), &[1_000_000], 10, None));
		let out = run(within(Some(&l), Fake(vec![asked.clone()]), |p: Fake| async move { anyhow::Ok(p.0.len()) })).unwrap();
		assert_eq!(out, 1);

		let err = run(within(Some(&l), Fake(vec![asked]), |_: Fake| async {
			Err::<(), _>(anyhow!("the round failed"))
		})).unwrap_err();
		assert_eq!(format!("{err:#}"), "the round failed");
		assert!(refusal_of(&err).is_none(), "the server's failure is not the limit's refusal");
	}

	/// Offboard costs whose fee exceeds the ceiling (even when the fee leaves dust)
	/// or overflows (`None`) produce structured `fee_over_limit` / `fee_not_priced`
	/// refusals before committing.
	#[test]
	fn offboard_excessive_and_unpriced_fees_refuse_with_structured_code() {
		let l = limit();
		let made = Cell::new(false);
		let make = |_: Fake| { made.set(true); async { anyhow::Ok(()) } };

		let dust_leaving = OffboardCost {
			vtxos: vec![id(9)],
			amount: Amount::from_sat(1_000_000),
			fee: Some(Amount::from_sat(999_900)),
		};
		let err = run(within(Some(&l), Fake(vec![Cost::from(&dust_leaving)]), make)).unwrap_err();
		let r = refusal_of(&err).unwrap();
		assert_eq!(r["code"], "fee_over_limit");
		assert_eq!(r["what"], "offboard");
		assert_eq!(r["fee"], "999900");
		assert_eq!(r["amount"], "1000000");
		assert_eq!(r["ceiling"], "10000");
		assert!(!made.get());

		let overflowed = OffboardCost {
			vtxos: vec![id(10)],
			amount: Amount::from_sat(1_000_000),
			fee: None,
		};
		let err = run(within(Some(&l), Fake(vec![Cost::from(&overflowed)]), make)).unwrap_err();
		let r = refusal_of(&err).unwrap();
		assert_eq!(r["code"], "fee_not_priced");
		assert_eq!(r["what"], "offboard");
		assert_eq!(r["fee"], Value::Null);
		assert!(!made.get());
	}
}
