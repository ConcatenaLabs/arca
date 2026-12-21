//! `sync` and `deposits` in slices (`budget_ms`).
//!
//! The library runs one command at a time, and a command runs to its end. A
//! program that answers others from the wallet (a maker's firm offer, a
//! page's trade) asks for `sync` and `deposits` with `budget_ms`: the
//! command stops at the first safe point past that many milliseconds of the
//! pass's work, answers `more: true`, and the next call with the same
//! arguments goes on where it stopped. Between two calls the program runs
//! whatever it was asked. Without `budget_ms` everything runs in one call,
//! as it always has.
//!
//! **Safe points.** A slice stops only between two steps of `sync`, or
//! between two items of a long step ([`ITEMS`]): a participation, a coin's
//! refresh (the coins of an asset the operator names, refreshed together,
//! one item), a call asking the operator which coins hold its capital back
//! (`holding_back`, 64 coins a call), a coin's deposit, a coin taken home,
//! an exit moved on, a payment over Lightning, a plan, an order. An item
//! that has started runs to its end, so nothing is ever cut between a
//! signature and its record, between handing over forfeits and recording it,
//! or between a broadcast and its record; nor are the deposits a trade's
//! coins go to at once, before the trade is reported done, which run outside
//! the slice. Any other step runs whole in one slice and runs once a pass.
//! Each step reads the coins and records it works on from the store when it
//! runs, so a command run between two slices (a payment, a refresh, a
//! trade) is seen by every step after it; only what a pass reads once (below)
//! is carried from one slice to the next.
//!
//! **The resume point** is kept in the store ([`SYNC_RESUME`]): the step to
//! run next, the items of that step already done in this pass, and what the
//! steps done so far answered, each with the slice it ran in. A process that
//! stops between two slices goes on from there; one that stops inside a
//! slice goes on from the slice before, and each step it runs again finds
//! its finished items finished in the store. A resumed slice takes the
//! re-check every other command takes at its start: the lineage watch while
//! the chain's tip is the one the last complete re-check ran at, the whole
//! re-check when it is not, so no slice acts on a tip it has not looked at
//! (its changes join the pass's).
//!
//! **What a pass pays once, and what it never takes on trust.** The witness
//! of the operator's signer's record and the operator's `info` are taken at
//! the start of a pass. A slice that resumes the pass takes them as the pass
//! found them only on the tip they were taken at (the resume point keeps
//! that tip) and only while a witness stands in the process, one that
//! succeeded within [`super::wallet::WITNESS_FOR`]; any other slice, a
//! process opened afresh among them, takes them again, patiently, after its
//! re-check. The record of an earlier witness is never good on its own. In
//! one call as in slices, each step that works with the operator starts on a
//! witness that stands, taking one again when the last is older; every
//! signature the wallet hands the operator goes on a witness asked anew for
//! that hand-over, whatever the age of the last one, the rule stated at
//! [`Wallet::hand_over`]. A witness that fails while the pass runs ends the
//! pass's work with the operator: no request leaves after it, nothing is
//! handed to the operator, what is left of the pass runs to its end in the
//! same call as it does when the operator cannot be reached, and the pass
//! says why (`unreachable`). No witness from before it stands after it, in
//! this pass or the next: the next one asks the operator again, and when the
//! witness found the signer's record rolled back, acts on that.
//!
//! What a step asks the operator before its items is kept with the resume
//! point only where a stale answer can cost the wallet nothing. Which coins
//! hold the operator's capital back (`holding_back`) is asked once a pass
//! and kept for it whatever the tip, however the asking ended (a call that
//! failed, an operator that answers only its own form): it is the
//! operator's word about its own capital, all it decides is a refresh at no
//! fee, which the operator takes for nothing or refuses, and a tip that
//! moves every few seconds would otherwise have the step ask it again before
//! it ever reached its coins.
//! What the bond leaves uncovered decides a refresh the wallet may pay for:
//! it is never kept, and computed again in each slice that reaches the
//! step's coins ([`Wallet::uncovered`]). Everything else a slice decides on
//! it reads when it runs.
//!
//! The budget counts the pass's work only: what a slice does before its
//! first step (the command's start, the re-check) and the witness's own time
//! are not counted, so each slice advances the pass by about its budget
//! whatever that fixed work costs; a budget of 0 stops at the first safe
//! point after the slice's first step or item. A slice that reaches the
//! first item of a step past its deadline (the step's own reads before its
//! items, or the steps before it, took the budget) gives its items the
//! budget again and says so (`budget_again`, the steps it did it in): the
//! pass then moves on by a budget's worth of items in every slice, never by
//! one item for a whole preparation. A slice whose witness fails, or that
//! waited out the witness's patience for an answer (to the witness or to
//! `info`), runs the rest of the pass, as one call does, so the patience is
//! paid once a pass and the steps that take coins home when the operator
//! cannot be reached come in every pass; a step an earlier slice cut still
//! passes over the items it finished. A slice whose `info` alone is refused
//! at once, its witness succeeded, waited for nothing and still works with
//! the operator: it goes on in slices.
//!
//! A resume point is kept for each set of arguments, so a caller that syncs
//! in slices with other arguments than another (`catch_up`, `deposits`)
//! goes on with its own pass and never drops the other's. A resume point
//! whose last slice is older than [`RESUME_FOR`] seconds of median time is
//! dropped: the next call with its arguments starts a whole pass, re-check
//! included, and answers `more` until that pass is done. A pass whose slices
//! keep coming keeps its place however long it runs: each slice takes the
//! re-check at its start, and what the pass keeps across slices (above)
//! costs nothing when stale, so its age alone is no reason to start again,
//! and a pass longer than the lifetime would otherwise never end. A call without `budget_ms` runs
//! a whole pass at once and drops every resume point.
//!
//! **What a sliced pass answers.** Each slice but the last answers
//! `{"more": true, "next": <step>, "slice": <n>, "cost_by_step": ...,
//! "recheck": ...}`, `recheck` being the re-check that slice ran. The
//! last answers what one whole `sync` answers, and `slices`: each part is
//! what its step did, in the slice named in `cost_by_step.<step>.slice`;
//! it reports what was done then, not the coins as they stand now, which
//! `coins` and `balance` read.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::{Error, Wallet};

/// The store key of a sliced `sync`'s resume point.
pub const SYNC_RESUME: &str = "sync_resume";
/// The store key of a sliced `deposits`'s done items.
pub const DEPOSITS_RESUME: &str = "deposits_resume";
/// How long a resume point is kept after its last slice, in seconds of
/// median time: a pass nobody goes on with for this long starts again from
/// the re-check.
pub const RESUME_FOR: u32 = 600;

/// The steps of `sync` after the witness, in the order they run.
pub const STEPS: [&str; 24] = ["owed deposits", "held", "boards", "transfers", "lightning", "receives", "mailbox", "locks", "catch up", "history",
	"bound", "owed", "participations", "plans", "orders", "offboards", "resting", "receives again", "refresh", "forfeits", "deposits",
	"home", "exits", "reboards"];
/// The steps cut between two of their items. Every other step runs whole
/// within one slice and is never run again in its pass, whatever it calls.
pub const ITEMS: [&str; 13] = ["owed deposits", "held", "lightning", "receives", "participations", "plans", "orders", "resting",
	"receives again", "refresh", "deposits", "home", "exits"];
/// The last step, which runs in the last slice: `schedule`.
pub const LAST: &str = "schedule";

/// Whether `a` and `b` are the same name, where a `const` asks.
const fn same(a: &str, b: &str) -> bool {
	let (a, b) = (a.as_bytes(), b.as_bytes());
	if a.len() != b.len() {
		return false;
	}
	let mut i = 0;
	while i < a.len() {
		if a[i] != b[i] {
			return false;
		}
		i += 1;
	}
	true
}

/// The position of step `name` in [`STEPS`]; `None` for a name that is not
/// one of them. `sync` asks it of each step it runs before it compiles
/// (`step!`), so a step missing from [`STEPS`] is a build error, not a
/// step that maps past the end and has every later step skipped.
pub const fn position(name: &str) -> Option<usize> {
	let mut i = 0;
	while i < STEPS.len() {
		if same(STEPS[i], name) {
			return Some(i);
		}
		i += 1;
	}
	None
}

// Each name of [`STEPS`] is there once, [`LAST`] is none of them, and every
// step of [`ITEMS`] is one of them: checked when the library is built.
const _: () = {
	let mut i = 0;
	while i < STEPS.len() {
		assert!(matches!(position(STEPS[i]), Some(at) if at == i), "a step named twice in slice::STEPS");
		i += 1;
	}
	assert!(position(LAST).is_none(), "slice::LAST is a step of slice::STEPS");
	let mut i = 0;
	while i < ITEMS.len() {
		assert!(position(ITEMS[i]).is_some(), "a step of slice::ITEMS missing from slice::STEPS");
		i += 1;
	}
};

/// A slice under way: when it ends, and the items of the current step done.
#[derive(Debug)]
pub(crate) struct Slice {
	/// When it ends; none for a slice that runs the rest of its pass in one
	/// call (its witness failed, or waited out the patience), which still
	/// passes over the items done earlier in the pass.
	pub deadline: Option<web_time::Instant>,
	/// The slice's budget: what its items get again when the slice reaches
	/// its first item past its deadline ([`Wallet::slice_item`]).
	pub budget: std::time::Duration,
	/// Whether the slice reached its first item past its deadline, and gave
	/// its items its budget again.
	pub again: bool,
	/// The items of the step done in this pass, by key.
	pub done: BTreeSet<String>,
	/// Items started in this slice of the step.
	pub ran: usize,
	/// Whether the step stopped before its last item.
	pub cut: bool,
	/// What the pass's steps read once for the whole pass ([`Wallet::slice_memo`]).
	pub memo: serde_json::Map<String, Value>,
}

/// What a loop over a step's items does with the next one.
pub(crate) enum Item {
	/// Run it.
	Go,
	/// Done earlier in this pass: pass over it.
	Skip,
	/// The slice is spent: stop the step here.
	Stop,
}

/// Where a sliced pass stands: the store's [`SYNC_RESUME`].
#[derive(Debug, Clone)]
pub(crate) struct Resume {
	pub args: Value,
	/// The median time the pass started.
	pub started: u32,
	/// The median time its last slice ended: the pass keeps its place while
	/// slices keep coming ([`RESUME_FOR`]).
	pub progressed: u32,
	/// The exit steps' watch, as the last slice left it.
	pub watch: u32,
	/// The step to run next ([`STEPS`], or [`LAST`]).
	pub next: String,
	/// Its items done in this pass.
	pub done: BTreeSet<String>,
	/// What each step done so far answered.
	pub out: serde_json::Map<String, Value>,
	/// What each step cost, over every slice.
	pub cost: serde_json::Map<String, Value>,
	/// The slices run so far, this one included.
	pub slices: u64,
	/// What each step cost in this slice alone.
	pub last: serde_json::Map<String, Value>,
	/// The steps of this slice whose items got its budget again.
	pub again: Vec<String>,
	/// The chain's tip the pass's witness and `info` succeeded at: a slice
	/// resumed on that tip takes them as the pass found them while a witness
	/// stands in the process, and never on this record alone.
	pub witnessed: Option<String>,
	/// What a step read once for the pass, by step ([`Wallet::slice_memo`]):
	/// the operator's `holding_back` answer, kept for the pass, and what the
	/// bond leaves uncovered, with the tip and the store's state it holds
	/// for.
	pub memo: serde_json::Map<String, Value>,
}

impl Resume {
	pub fn new(args: Value, started: u32) -> Resume {
		Resume { args, started, progressed: started, watch: started, next: STEPS[0].into(), done: BTreeSet::new(), out: serde_json::Map::new(),
			cost: serde_json::Map::new(), slices: 1, last: serde_json::Map::new(), again: vec![], witnessed: None,
			memo: serde_json::Map::new() }
	}

	fn to_json(&self) -> Value {
		json!({"args": self.args, "started": self.started, "progressed": self.progressed, "watch": self.watch, "next": self.next, "done": self.done,
			"out": self.out, "cost": self.cost, "slices": self.slices, "witnessed": self.witnessed,
			"memo": self.memo})
	}

	fn from_json(v: &Value) -> Option<Resume> {
		// A resume point naming a step this library does not run (kept by
		// one that named its steps otherwise) cannot be read: it is
		// dropped, and the next call starts a whole pass.
		let next = v["next"].as_str().filter(|n| Resume::index(n).is_some())?;
		Some(Resume {
			args: v["args"].clone(),
			started: v["started"].as_u64()? as u32,
			progressed: v["progressed"].as_u64().or(v["started"].as_u64())? as u32,
			watch: v["watch"].as_u64()? as u32,
			next: next.to_string(),
			done: serde_json::from_value(v["done"].clone()).ok()?,
			out: v["out"].as_object()?.clone(),
			cost: v["cost"].as_object()?.clone(),
			slices: v["slices"].as_u64()?,
			last: serde_json::Map::new(),
			again: vec![],
			witnessed: v["witnessed"].as_str().map(str::to_string),
			memo: v["memo"].as_object().cloned().unwrap_or_default(),
		})
	}

	/// The position of step `name` in the pass: [`LAST`] after every step
	/// of [`STEPS`]; `None` for a name that is neither, which never maps
	/// past the end.
	pub fn index(name: &str) -> Option<usize> {
		if name == LAST { Some(STEPS.len()) } else { position(name) }
	}

	/// Adds a slice's cost of each step to the pass's: times and requests
	/// summed, the slice the step ended in noted (`slice`).
	pub fn add_cost(&mut self, slice: Value) {
		let Value::Object(slice) = slice else { return };
		self.last = slice.clone();
		for (k, v) in &slice {
			let mut v = v.clone();
			if let Some(was) = self.cost.get(k) {
				for f in ["ms", "node", "operator", "operator_ms", "blocks"] {
					if let (Some(a), Some(b)) = (was[f].as_u64(), v[f].as_u64()) {
						v[f] = json!(a + b);
					}
				}
			}
			v["slice"] = json!(self.slices);
			self.cost.insert(k.clone(), v);
		}
	}
}

impl Wallet {
	/// The resume points of the passes under way, one an argument set, as
	/// kept: every entry, by its arguments.
	fn resumes(&self) -> Result<serde_json::Map<String, Value>, Error> {
		let kept = self.store.meta(SYNC_RESUME)?.and_then(|v| serde_json::from_str::<Value>(&v).ok());
		Ok(match kept {
			Some(Value::Object(m)) => m,
			_ => serde_json::Map::new(),
		})
	}

	fn keep_resumes(&self, m: &serde_json::Map<String, Value>) -> Result<(), Error> {
		if m.is_empty() {
			self.store.delete_meta(SYNC_RESUME)
		} else {
			self.store.set_meta(SYNC_RESUME, &Value::Object(m.clone()).to_string())
		}
	}

	/// The resume point of a sliced `sync` with arguments `args`, at median
	/// time `now`: `None` when there is none. Every resume point whose last
	/// slice is older than [`RESUME_FOR`], or that cannot be read, is dropped. A pass is kept for
	/// each argument set, so a caller never drops another's: two programs, or
	/// two loops of one, that sync in slices with other arguments each end
	/// their own passes.
	pub(crate) fn sync_resume(&self, now: u32, args: &Value) -> Result<Option<Resume>, Error> {
		let mut m = self.resumes()?;
		let before = m.len();
		m.retain(|_, v| Resume::from_json(v).is_some_and(|r| now >= r.progressed && now - r.progressed <= RESUME_FOR));
		if m.len() != before {
			self.keep_resumes(&m)?;
		}
		Ok(m.get(&args.to_string()).and_then(Resume::from_json))
	}

	pub(crate) fn keep_resume(&self, r: &Resume) -> Result<(), Error> {
		let mut m = self.resumes()?;
		m.insert(r.args.to_string(), r.to_json());
		self.keep_resumes(&m)
	}

	/// Drops the resume point of the pass with arguments `args`: it ended,
	/// or failed.
	pub(crate) fn drop_resume(&self, args: &Value) -> Result<(), Error> {
		let mut m = self.resumes()?;
		if m.remove(&args.to_string()).is_some() {
			self.keep_resumes(&m)?;
		}
		Ok(())
	}

	/// Whether a sliced pass is under way: `sync`'s schedule is due while
	/// one is.
	pub(crate) fn sync_in_slices(&self) -> Result<bool, Error> {
		Ok(!self.resumes()?.is_empty())
	}

	/// The next item `key` of the step under way: run, passed over (done
	/// earlier in this pass) or stopped at (the slice is spent, and at least
	/// one item ran in it). Always run outside a slice.
	pub(crate) fn slice_item(&self, key: &str) -> Item {
		let mut s = self.slice.borrow_mut();
		let Some(s) = s.as_mut() else { return Item::Go };
		if s.done.contains(key) {
			return Item::Skip;
		}
		// A pass whose witness failed while it ran asks the operator nothing
		// more: what is left of it runs to its end in this call
		// ([`Wallet::pass_stopped`]).
		let stopped = self.pass.borrow().1.is_some();
		// A slice that reaches its first item past its deadline spent its
		// budget before any item (a step's own reads before its items, or
		// steps run whole): its items get the budget again, so that every
		// slice moves the pass on by a budget's worth of items and a step
		// whose preparation outlasts the budget still ends.
		let past = |s: &Slice| s.deadline.is_some_and(|d| web_time::Instant::now() >= d);
		if s.ran == 0 && !s.cut && past(s) {
			s.deadline = Some(web_time::Instant::now() + s.budget);
			s.again = true;
		}
		if s.cut || (s.ran > 0 && !stopped && past(s)) {
			s.cut = true;
			return Item::Stop;
		}
		s.done.insert(key.to_string());
		s.ran += 1;
		Item::Go
	}

	/// What step `key` read once for the pass under way and kept
	/// ([`Self::slice_memo_keep`]), when a slice runs; `None` otherwise. For
	/// what a step reads before its items, which a pass in slices would
	/// otherwise read again in every slice that goes on with the step. A
	/// later slice decides on what is kept here, so a step keeps only what
	/// costs the wallet nothing when stale, or keeps with it what it holds
	/// for and checks that before it uses it; nothing a signature relies on
	/// is taken from here alone.
	pub(crate) fn slice_memo(&self, key: &str) -> Option<Value> {
		self.slice.borrow().as_ref().and_then(|s| s.memo.get(key).cloned())
	}

	/// Keeps `v` as what step `key` read for the pass under way, when a
	/// slice runs; nothing otherwise.
	pub(crate) fn slice_memo_keep(&self, key: &str, v: Value) {
		if let Some(s) = self.slice.borrow_mut().as_mut() {
			s.memo.insert(key.to_string(), v);
		}
	}

	/// Whether the step under way stopped before its last item.
	pub(crate) fn slice_cut(&self) -> bool {
		self.slice.borrow().as_ref().is_some_and(|s| s.cut)
	}

	/// `deposits`; with `budget_ms`, in slices: it stops at the first coin
	/// past the budget, answers `{"deposits": [...], "more": true}`, and the
	/// next call goes on; the last answers without `more`. Without it, the
	/// list as always.
	pub fn deposits_within(&mut self, budget_ms: Option<u64>) -> Result<Value, Error> {
		let Some(b) = budget_ms else {
			self.store.delete_meta(DEPOSITS_RESUME)?;
			return self.progress_deposits().map(Value::Array);
		};
		let now = self.now()?.to_consensus_u32();
		let kept: Value = self.store.meta(DEPOSITS_RESUME)?.and_then(|v| serde_json::from_str(&v).ok()).unwrap_or(Value::Null);
		// Kept while slices keep coming: from the last slice, not the pass's start.
		let last = kept["progressed"].as_u64().or(kept["started"].as_u64());
		let fresh = last.is_some_and(|t| (now as u64) >= t && (now as u64) - t <= RESUME_FOR as u64);
		let (started, done) = if fresh {
			(kept["started"].as_u64().unwrap_or(now as u64), serde_json::from_value(kept["done"].clone()).unwrap_or_default())
		} else { (now as u64, BTreeSet::new()) };
		*self.slice.borrow_mut() = Some(Slice { deadline: Some(web_time::Instant::now() + std::time::Duration::from_millis(b)),
			budget: std::time::Duration::from_millis(b), again: false, done, ran: 0,
			cut: false, memo: serde_json::Map::new() });
		let out = self.progress_deposits();
		let s = self.slice.borrow_mut().take().expect("set above");
		let out = out?;
		if s.cut {
			self.store.set_meta(DEPOSITS_RESUME, &json!({"started": started, "progressed": now, "done": s.done}).to_string())?;
			return Ok(json!({"deposits": out, "more": true}));
		}
		self.store.delete_meta(DEPOSITS_RESUME)?;
		Ok(json!({"deposits": out}))
	}
}

/// Runs `run`, a step cut between its items, as a pass of `sync` in slices
/// at a budget of 0 runs it: one item a slice, each slice going on with the
/// items done and the memo the slice before left, read back from the resume
/// point as the store keeps it, to the slice that is not cut. What each
/// slice's `run` answered, in order.
#[cfg(test)]
pub(crate) fn step_in_slices_for_tests<T>(w: &mut Wallet, mut run: impl FnMut(&mut Wallet) -> T) -> Vec<T> {
	let mut r = Resume::new(json!("a step in slices"), 0);
	let mut out = vec![];
	loop {
		*w.slice.borrow_mut() = Some(Slice { deadline: Some(web_time::Instant::now()), budget: std::time::Duration::ZERO, again: false,
			done: std::mem::take(&mut r.done), ran: 0, cut: false, memo: std::mem::take(&mut r.memo) });
		out.push(run(w));
		let s = w.slice.borrow_mut().take().expect("set above");
		if !s.cut {
			return out;
		}
		assert!(s.ran > 0, "a slice that stops ran an item");
		assert!(out.len() < 10_000, "the step ends");
		(r.done, r.memo) = (s.done, s.memo);
		r = Resume::from_json(&r.to_json()).expect("the resume point reads back");
	}
}

#[cfg(test)]
mod test {
	use std::sync::atomic::{AtomicBool, Ordering};
	use std::sync::{Arc, Mutex};

	use super::*;

	/// arca #927: the steps `sync` runs, read from its code, are every step
	/// of [`STEPS`] in its order, none missing and none more. A step that
	/// is not in [`STEPS`] does not build (`position`, asked in `step!`),
	/// and one out of order fails the first pass of any test that syncs;
	/// this reads the whole list without a pass.
	#[test]
	fn sync_runs_every_step_of_steps_in_their_order() {
		let code = include_str!("exit.rs");
		let body = code.split("fn sync_asking(").nth(1).expect("sync_asking in exit.rs").split("fn sync_answer(").next().unwrap();
		let runs: Vec<&str> = body.split("step!(\"").skip(1).map(|t| t.split('"').next().unwrap()).collect();
		assert_eq!(runs, STEPS.to_vec(), "the steps sync runs, in its order, against slice::STEPS");
		for s in ITEMS {
			assert!(STEPS.contains(&s), "{} is cut between its items but is no step", s);
		}
	}

	/// A name that is no step maps to none: never past the end, where every
	/// later step of the pass would be skipped. A resume point kept at such
	/// a name is dropped, and the next call starts a whole pass.
	#[test]
	fn a_name_that_is_no_step_never_maps_past_the_end() {
		for (i, s) in STEPS.iter().enumerate() {
			assert_eq!((position(s), Resume::index(s)), (Some(i), Some(i)), "{}", s);
		}
		assert_eq!(position(LAST), None);
		assert_eq!(Resume::index(LAST), Some(STEPS.len()), "the schedule comes after every step");
		for s in ["", "lock", "Locks", "locks ", "witness", "recheck", "early exits", "a step since renamed"] {
			assert_eq!((position(s), Resume::index(s)), (None, None), "{:?}", s);
		}

		let args = json!([true, true, true]);
		let now = 1_800_000_000;
		let mut r = Resume::new(args.clone(), now);
		for n in STEPS.iter().chain([LAST].iter()) {
			r.next = n.to_string();
			assert_eq!(Resume::from_json(&r.to_json()).map(|r| r.next), Some(n.to_string()));
		}
		r.next = "a step since renamed".into();
		assert!(Resume::from_json(&r.to_json()).is_none());
		let w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1");
		w.keep_resume(&r).unwrap();
		assert!(w.sync_in_slices().unwrap(), "kept");
		assert!(w.sync_resume(now, &args).unwrap().is_none(), "a resume point at no step is not resumed");
		assert!(!w.sync_in_slices().unwrap(), "and is dropped");
	}

	/// A slice with no deadline (one that runs the rest of its pass in one
	/// call) passes over the items done earlier in the pass, runs every
	/// other, and stops at none (arca #917).
	#[test]
	fn a_slice_without_a_deadline_passes_over_the_items_done_and_stops_at_none() {
		let w = super::super::wallet::wallet_for_tests("http://127.0.0.1:1");
		*w.slice.borrow_mut() = Some(Slice { deadline: None, budget: std::time::Duration::ZERO, again: false,
			done: ["one".to_string()].into(), ran: 0, cut: false, memo: Default::default() });
		assert!(matches!(w.slice_item("one"), Item::Skip), "done earlier in the pass");
		for k in ["two", "three", "four"] {
			assert!(matches!(w.slice_item(k), Item::Go), "{}", k);
		}
		assert!(!w.slice_cut());
		let s = w.slice.borrow_mut().take().unwrap();
		assert!(!s.again && !s.cut && s.ran == 3, "{:?}", s);
		assert_eq!(s.done, BTreeSet::from(["four", "one", "three", "two"].map(String::from)));
	}

	/// The answer of a server that refuses with `code`, at the status it
	/// answers it with.
	fn refusal(code: &str) -> (u16, Value) {
		(super::super::client::refusal_status(code) as u16, json!({"error": {"code": code, "message": format!("refused ({})", code)}}))
	}

	/// Every request an [`operator`] was asked: its path, and its body.
	type Asked = Arc<Mutex<Vec<(String, Value)>>>;

	/// An operator that answers each request as `answer` answers its path
	/// and body (a status and an answer): its address, and the requests it
	/// was asked, in the order they came. Its thread ends with the test
	/// process.
	fn operator(answer: impl Fn(&str, &Value) -> (u16, Value) + Send + 'static) -> (String, Asked) {
		use std::io::{BufRead, BufReader, Read, Write};
		let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let server = format!("http://{}", l.local_addr().unwrap());
		let asked: Asked = Default::default();
		let noted = asked.clone();
		std::thread::spawn(move || {
			for c in l.incoming() {
				let Ok(mut c) = c else { continue };
				let mut reader = BufReader::new(c.try_clone().unwrap());
				let (mut first, mut length) = (String::new(), 0usize);
				let _ = reader.read_line(&mut first);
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
					continue;
				}
				let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
				let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
				let (status, answer) = answer(&path, &body);
				noted.lock().unwrap_or_else(|e| e.into_inner()).push((path, body));
				let answer = answer.to_string();
				let _ = write!(c, "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status, if status == 200 { "OK" } else { "Refused" }, answer.len(), answer);
			}
		});
		(server, asked)
	}

	/// A wallet ([`super::super::wallet::wallet_at_for_tests`]) whose node
	/// holds a fixed tip and whose operator answers its `info` as `info`
	/// holds it (a status and an answer), its witness signed by the
	/// operator's key over the wallet's chain, refused while
	/// `refuse_witness`, and anything else with `{}`. The witness's
	/// patience is none: a failure for want of an answer has waited it out.
	fn wallet(info: Arc<Mutex<(u16, Value)>>, refuse_witness: Arc<AtomicBool>) -> Wallet {
		use elements::hashes::Hash as _;
		use super::super::chain::{hex, unhex32};
		let op = elements::secp256k1_zkp::Keypair::from_seckey_slice(&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let chain = arca_covenant::Chain::new(elements::BlockHash::all_zeros());
		let (server, _) = operator(move |path, body| match path {
			"/v1/info" => info.lock().unwrap().clone(),
			"/v1/witness" if refuse_witness.load(Ordering::SeqCst) => refusal("malformed"),
			"/v1/witness" => {
				let nonce = unhex32(body["nonce"].as_str().unwrap_or("")).unwrap_or([0; 32]);
				let end = [0u8; 32];
				let digest = super::super::client::record_end_digest(&chain, 0, &end, &nonce);
				let sig = arca_covenant::sign::sign_digest(&op, &digest, &[1; 32]);
				(200, json!({"end": {"entry": 0, "hash": hex(&end), "signature": hex(sig.as_ref())}, "head": null, "hashes": [],
					"stopped": null}))
			},
			_ => (200, json!({})),
		});
		let (node, _) = super::super::pay::tests::mock_pay_node(vec![], None);
		let mut w = super::super::wallet::wallet_at_for_tests(&server, &node);
		w.witness_patience = std::time::Duration::ZERO;
		w
	}

	/// The slices of a pass of `sync` at a budget of 0, from the next call
	/// to the one that ends it: at most one a step and the schedule's.
	fn slices_to_the_end(w: &mut Wallet) -> Vec<Value> {
		let mut slices = vec![];
		loop {
			let v = w.sync_sliced(false, false, Some(0)).unwrap();
			let more = v["more"] == json!(true);
			slices.push(v);
			if !more {
				return slices;
			}
			assert!(slices.len() <= STEPS.len(), "the pass ends: {}", slices[slices.len() - 1]);
		}
	}

	/// arca #916: a slice whose `info` the operator refuses at once (a 4xx
	/// refusal), its witness succeeded, waited out no patience and still
	/// works with the operator: it keeps its deadline, and the pass goes on
	/// in slices, at a budget of 0 one step a slice, rather than run whole
	/// in its first call. A slice that waited the patience out for an `info`
	/// never answered, or whose witness fails, still runs the rest of its
	/// pass in that call.
	#[test]
	fn a_slice_whose_info_is_refused_at_once_goes_on_in_slices() {
		let info = Arc::new(Mutex::new(refusal("malformed")));
		let refuse_witness = Arc::new(AtomicBool::new(false));
		let mut w = wallet(info.clone(), refuse_witness.clone());
		let slices = slices_to_the_end(&mut w);
		assert_eq!(slices[0]["more"], json!(true), "the first slice stops after its first step: {}", slices[0]);
		assert_eq!(slices[0]["next"], json!(STEPS[1]), "{}", slices[0]);
		assert_eq!(slices.len(), STEPS.len() + 1, "a step a slice, then the schedule: {:?}",
			slices.iter().map(|v| v["next"].clone()).collect::<Vec<_>>());
		let last = &slices[slices.len() - 1];
		assert_eq!(last["slices"], json!(STEPS.len() + 1), "{}", last);
		assert!(last["witness"]["error"].is_null(), "the witness succeeded in every slice: {}", last["witness"]);
		assert!(last["unreachable"]["why"].as_str().is_some_and(|e| e.contains("refused (malformed)")), "the refusal is said: {}", last);
		assert!(!w.sync_in_slices().unwrap(), "the pass ended");

		// An `info` unanswered (a 5xx) until the patience ran out: the rest
		// of the pass in the first call.
		*info.lock().unwrap() = refusal("signer_unavailable");
		let v = w.sync_sliced(false, false, Some(0)).unwrap();
		assert!(v["more"].is_null() && v["slices"] == json!(1), "{}", v);
		assert!(v["witness"]["error"].is_null(), "{}", v["witness"]);
		assert!(v["unreachable"]["why"].as_str().is_some_and(|e| e.contains("refused (signer_unavailable)")), "{}", v);

		// A witness refused at once: the slice works no more with the
		// operator, and runs the rest of the pass in that call.
		*info.lock().unwrap() = refusal("malformed");
		refuse_witness.store(true, Ordering::SeqCst);
		*w.witnessed.borrow_mut() = None;
		let v = w.sync_sliced(false, false, Some(0)).unwrap();
		assert!(v["more"].is_null() && v["slices"] == json!(1), "{}", v);
		assert!(v["witness"]["error"].as_str().is_some_and(|e| e.contains("refused (malformed)")), "{}", v["witness"]);
		assert!(!w.sync_in_slices().unwrap());
	}

	/// arca #917: a step cut between its items, whose pass then runs on to
	/// its end in one call (the next slice's witness fails), passes over the
	/// items it finished in the earlier slice: none runs again, and the
	/// pass's answer names each once.
	#[test]
	fn a_step_cut_before_a_failed_witness_runs_no_item_again() {
		let op = elements::secp256k1_zkp::Keypair::from_seckey_slice(&elements::secp256k1_zkp::Secp256k1::new(), &[7; 32]).unwrap();
		let info = Arc::new(Mutex::new((200, json!({"genesis_hash": "00".repeat(32), "operator": op.x_only_public_key().0.to_string()}))));
		let refuse_witness = Arc::new(AtomicBool::new(false));
		let mut w = wallet(info, refuse_witness.clone());
		// The pass's first slice: its exit steps before the operator find no
		// exit under way.
		let first = w.sync_sliced(false, false, Some(0)).unwrap();
		assert_eq!(first["more"], json!(true), "{}", first);
		// Two exits under way from then: the pass's `exits` step is the first
		// to move them on, each an item of it (here each fails at once, its
		// record unreadable, and says so).
		let ids = ["a1".repeat(32), "a2".repeat(32)];
		for (n, id) in ids.iter().enumerate() {
			w.store.put_nonce(&[0xa1 + n as u8; 32], &[0xc1 + n as u8; 32], "board").unwrap();
			w.store.use_nonce(&[0xa1 + n as u8; 32], id).unwrap();
			w.store.put_coin(&super::super::store::CoinRow { leaf_id: id.clone(), owner_nonce: [0xa1 + n as u8; 32], kind: "board".into(),
				asset: "09".repeat(32), value: 1_000, record: vec![], salt: [0xb1 + n as u8; 32], state: "exiting".into(),
				note: String::new(), expiry: u32::MAX, bases: vec![], spent_by: None }).unwrap();
		}
		// A step a slice, to the slice that stops inside `exits` after its
		// first exit.
		let mut calls = 0;
		let cut = loop {
			let v = w.sync_sliced(false, false, Some(0)).unwrap();
			assert_eq!(v["more"], json!(true), "{}", v);
			if v["cost_by_step"]["exits"].is_object() {
				break v;
			}
			calls += 1;
			assert!(calls < STEPS.len(), "the pass comes to `exits`");
		};
		assert_eq!(cut["next"], json!("exits"), "{}", cut);
		let args = json!([false, false, true]);
		let r = w.sync_resume(w.now().unwrap().to_consensus_u32(), &args).unwrap().expect("the pass goes on");
		assert_eq!(r.done.len(), 1, "one exit done: {:?}", r.done);
		let done = r.done.iter().next().unwrap().clone();
		assert!(ids.contains(&done), "{}", done);
		assert_eq!(r.out["exits"].as_array().map(|a| a.iter().map(|e| e["leaf_id"].clone()).collect::<Vec<_>>()), Some(vec![json!(done)]));

		// The next slice's witness fails: it runs the rest of the pass in
		// this call, and passes over the exit done.
		refuse_witness.store(true, Ordering::SeqCst);
		*w.witnessed.borrow_mut() = None;
		let last = w.sync_sliced(false, false, Some(0)).unwrap();
		assert!(last["more"].is_null(), "the pass ends in this call: {}", last);
		assert!(last["witness"]["error"].as_str().is_some_and(|e| e.contains("refused (malformed)")), "{}", last["witness"]);
		let mut named: Vec<&str> = last["exits"].as_array().expect("the exits moved on").iter().map(|e| e["leaf_id"].as_str().unwrap()).collect();
		assert_eq!(named.len(), 2, "each exit once: {}", last["exits"]);
		named.sort();
		assert_eq!(named, [ids[0].as_str(), ids[1].as_str()], "{}", last["exits"]);
		assert!(!w.sync_in_slices().unwrap());
	}

	/// The median time the node of [`super::super::pay::tests::mock_pay_node`]
	/// holds at its tip: the wallet's now.
	const NOW: u32 = 1_800_000_000;
	/// An expiry whose coin is long before its refresh window at [`NOW`].
	const FAR: u32 = 2_000_000_000;

	/// An expiry whose coin is in its refresh window at [`NOW`], not yet due
	/// home.
	fn due() -> u32 {
		use super::super::wallet::{CoinDates, HOME_FROM, REFRESH_FROM};
		let expiry = NOW + arca_covenant::WalletPolicy::EXIT_DEADLINE + HOME_FROM + (REFRESH_FROM - HOME_FROM) / 2;
		let d = CoinDates::of(expiry).unwrap();
		assert!(d.refresh_from <= NOW && NOW < d.home_from);
		expiry
	}

	/// An asset, by its byte.
	fn asset(b: u8) -> String {
		format!("{:02x}", b).repeat(32)
	}

	/// Keeps the wallet's `n`th coin: live, of a batch, of asset `asset`,
	/// expiring at `expiry`. Its id.
	fn live(w: &Wallet, n: u16, asset: &str, expiry: u32) -> String {
		let id = format!("{:064x}", 0xc000 + n as u32);
		let (mut nonce, mut owner) = ([0xd1; 32], [0xd2; 32]);
		nonce[..2].copy_from_slice(&n.to_be_bytes());
		owner[..2].copy_from_slice(&n.to_be_bytes());
		w.store.put_nonce(&nonce, &owner, "board").unwrap();
		w.store.use_nonce(&nonce, &id).unwrap();
		w.store.put_coin(&super::super::store::CoinRow { leaf_id: id.clone(), owner_nonce: nonce, kind: "batch".into(), asset: asset.into(),
			value: 1_000, record: vec![], salt: nonce, state: "live".into(), note: String::new(), expiry, bases: vec![], spent_by: None })
			.unwrap();
		id
	}

	/// An operator that answers `holding_back` (in its form with the proof
	/// when `proof`, in its own when not) with the coins `named` holds,
	/// refuses the other form at once, and refuses anything else (the
	/// witness and `info` among it: every refresh quote fails, and is said
	/// in the step's answer). A wallet of the node of
	/// [`super::super::pay::tests::mock_pay_node`] with it, and what it was
	/// asked.
	fn naming(named: Arc<Mutex<Vec<String>>>, proof: bool) -> (Wallet, Asked) {
		let (server, asked) = operator(move |path, body| match path {
			"/v1/challenge" => (200, json!({"challenge": "11".repeat(32)})),
			"/v1/holding_back" if body.get("challenge").is_some() != proof => refusal("malformed"),
			"/v1/holding_back" => (200, json!({"leaves": named.lock().unwrap().iter().map(|l| json!({"leaf_id": l})).collect::<Vec<_>>()})),
			_ => refusal("malformed"),
		});
		let (node, _) = super::super::pay::tests::mock_pay_node(vec![], None);
		(super::super::wallet::wallet_at_for_tests(&server, &node), asked)
	}

	/// The slice each coin's refresh was asked in, by coin, from what each
	/// slice of the step answered.
	fn asked_in(slices: &[Vec<Value>]) -> std::collections::BTreeMap<String, Vec<usize>> {
		let mut at: std::collections::BTreeMap<String, Vec<usize>> = Default::default();
		for (k, s) in slices.iter().enumerate() {
			for e in s {
				at.entry(e["leaf_id"].as_str().expect("a coin's entry").to_string()).or_default().push(k);
			}
		}
		at
	}

	/// The `holding_back` calls an operator was asked.
	fn holding_back_calls(asked: &Asked) -> Vec<Value> {
		asked.lock().unwrap().iter().filter(|(p, _)| p == "/v1/holding_back").map(|(_, b)| b.clone()).collect()
	}

	/// The coins the operator names (`holding_back`) are refreshed together,
	/// an asset's group an item, never a coin of a group alone: a slice that
	/// gathered a group and stopped before asking for its refresh leaves it
	/// whole to the next. In a pass in slices at a budget of 0 every named
	/// coin is asked for once, in its group's slice; so is a coin in its
	/// window, alone.
	#[test]
	fn a_named_group_a_slice_stopped_before_is_refreshed_in_a_later_slice() {
		let named = Arc::new(Mutex::new(vec![]));
		let (mut w, asked) = naming(named.clone(), true);
		let (x, y) = (asset(0x09), asset(0x0a));
		let (n1, n2, n3) = (live(&w, 1, &x, FAR), live(&w, 2, &x, FAR), live(&w, 3, &y, FAR));
		let (window, idle) = (live(&w, 4, &x, due()), live(&w, 5, &x, FAR));
		*named.lock().unwrap() = vec![n1.clone(), n2.clone(), n3.clone()];
		let slices = step_in_slices_for_tests(&mut w, |w| w.refresh_due().unwrap());
		assert!(slices[0].is_empty(), "the first slice asks the operator, and stops at the first coin: {:?}", slices[0]);
		let at = asked_in(&slices);
		assert_eq!(at.keys().cloned().collect::<BTreeSet<_>>(), BTreeSet::from([n1.clone(), n2.clone(), n3.clone(), window.clone()]),
			"every named coin, and the coin in its window: {:?}", slices);
		assert!(at.values().all(|k| k.len() == 1), "each once: {:?}", at);
		assert_eq!(at[&n1], at[&n2], "an asset's named coins together, in one slice");
		assert_ne!(at[&n1], at[&n3], "each asset's group an item");
		assert!(!at.contains_key(&idle));
		assert!(slices.iter().flatten().all(|e| e["error"].as_str().is_some_and(|e| e.contains("refused (malformed)"))), "{:?}", slices);
		assert_eq!(holding_back_calls(&asked).len(), 1, "the operator asked once for the pass");
	}

	/// An operator that refuses the proof at once (an older one) and answers
	/// `holding_back` in its own form: its answer is the pass's, kept with
	/// the resume point. Every later slice takes it as it was given, asking
	/// the operator nothing again, and refreshes the coins it names; a slice
	/// that started from the calls again would find them done, and name no
	/// coin.
	#[test]
	fn the_answer_in_the_operators_own_form_is_kept_for_the_pass() {
		let named = Arc::new(Mutex::new(vec![]));
		let (mut w, asked) = naming(named.clone(), false);
		let (x, y) = (asset(0x09), asset(0x0a));
		let (n1, n2, n3) = (live(&w, 1, &x, FAR), live(&w, 2, &x, FAR), live(&w, 3, &y, FAR));
		let idle = live(&w, 4, &x, FAR);
		*named.lock().unwrap() = vec![n1.clone(), n2.clone(), n3.clone()];
		let slices = step_in_slices_for_tests(&mut w, |w| {
			let out = w.refresh_due().unwrap();
			(out, w.slice_memo("holding back"), w.slice_memo("holding back answered"))
		});
		assert!(slices.len() > 2, "{:?}", slices);
		assert!(slices[0].0.is_empty(), "the first slice stops before any refresh: {:?}", slices[0]);
		assert_eq!(slices[0].1, Some(json!([n1, n2, n3])), "the answer, kept");
		assert_eq!(slices[0].2, Some(json!(true)), "and kept as the pass's whole answer");
		let calls = holding_back_calls(&asked);
		assert_eq!(calls.len(), 2, "asked once with the proof, refused, and once in the operator's own form: {:?}", calls);
		assert!(calls[0].get("challenge").is_some() && calls[1].get("challenge").is_none(), "{:?}", calls);
		let at = asked_in(&slices.into_iter().map(|s| s.0).collect::<Vec<_>>());
		assert_eq!(at.keys().cloned().collect::<BTreeSet<_>>(), BTreeSet::from([n1.clone(), n2.clone(), n3.clone()]), "{:?}", at);
		assert!(at.values().all(|k| k.len() == 1) && at[&n1] == at[&n2] && !at.contains_key(&idle), "{:?}", at);
	}

	/// `holding_back` asks 64 coins a call. One refused after a call answered
	/// ends the asking for the pass, as it does in one call: what was named
	/// so far is kept as the whole answer, and no later slice asks a call
	/// after the refused one. The next pass asks again, and refreshes the
	/// coins the operator names once it answers.
	#[test]
	fn an_answer_a_refused_call_cut_short_is_the_whole_answer_for_the_pass() {
		let refuse = Arc::new(AtomicBool::new(true));
		let named = Arc::new(Mutex::new(Vec::<String>::new()));
		let calls = Arc::new(Mutex::new(0usize));
		let (r, n, k) = (refuse.clone(), named.clone(), calls.clone());
		// The second call of a pass refused, while `refuse`.
		let (server, asked) = operator(move |path, _| match path {
			"/v1/challenge" => (200, json!({"challenge": "11".repeat(32)})),
			"/v1/holding_back" => {
				let mut k = k.lock().unwrap();
				*k += 1;
				if *k == 2 && r.load(Ordering::SeqCst) {
					refusal("malformed")
				} else {
					(200, json!({"leaves": n.lock().unwrap().iter().map(|l| json!({"leaf_id": l})).collect::<Vec<_>>()}))
				}
			},
			_ => refusal("malformed"),
		});
		let (node, _) = super::super::pay::tests::mock_pay_node(vec![], None);
		let mut w = super::super::wallet::wallet_at_for_tests(&server, &node);
		// Three calls: 64 coins, 64, and 1, in the order the store gives
		// them, which `holding_back` asks them in; one coin of each named.
		let x = asset(0x09);
		for i in 0..129 {
			live(&w, i, &x, FAR);
		}
		let order: Vec<String> = w.store.coins_in("live").unwrap().into_iter().map(|c| c.leaf_id).collect();
		let (first, second, third) = (order[0].clone(), order[64].clone(), order[128].clone());
		*named.lock().unwrap() = vec![first.clone(), second.clone(), third.clone()];

		let slices = step_in_slices_for_tests(&mut w, |w| w.refresh_due().unwrap());
		let hb = holding_back_calls(&asked);
		assert_eq!(hb.len(), 2, "the call after the refused one is never asked: {:?}", hb.iter().map(|b| b["leaf_ids"][0].clone()).collect::<Vec<_>>());
		assert!(hb.iter().all(|b| !b["leaf_ids"].as_array().unwrap().contains(&json!(third))));
		let at = asked_in(&slices);
		assert_eq!(at.keys().cloned().collect::<Vec<_>>(), vec![first.clone()], "what the first call named, alone: {:?}", at);

		// The next pass: the operator answers every call.
		refuse.store(false, Ordering::SeqCst);
		asked.lock().unwrap().clear();
		*calls.lock().unwrap() = 0;
		let slices = step_in_slices_for_tests(&mut w, |w| w.refresh_due().unwrap());
		assert_eq!(holding_back_calls(&asked).len(), 3);
		let at = asked_in(&slices);
		assert_eq!(at.keys().cloned().collect::<BTreeSet<_>>(), BTreeSet::from([first, second, third]), "{:?}", at);
		assert_eq!(at.values().cloned().collect::<BTreeSet<_>>().len(), 1, "one group, in one slice: {:?}", at);
		assert!(at.values().all(|k| k.len() == 1), "each once: {:?}", at);
	}
}
