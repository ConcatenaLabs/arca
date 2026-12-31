//! A coin whose lineage spends a `vest-1` leaf, checked from its record
//! alone, without a node. A holder and the operator can sign a vesting leaf
//! away before its vest time `V`, but no transaction that spends it is final
//! until then, so [`CoinRecord::resolve`] refuses every coin made from the
//! leaf before `V`, wherever the spend lies in the record (a reassignment, one
//! further down the lineage, a taker's input of a fill), and takes the same
//! record from `V` on. The `vest-1` leaf itself, held and not spent, is good
//! before `V`. [`CoinRecord::latest_time`] is a time at which each of these
//! records resolves.

mod common;

use elements::hashes::Hash;
use elements::secp256k1_zkp::Keypair;
use elements::{AssetId, BlockHash, LockTime, OutPoint, Script, Transaction, Txid};

use arca_covenant::order::{OrderLeafTerms, OrderTerms, SeqdexOrder, SeqdexVersion};
use arca_covenant::script::sha256;
use arca_covenant::spend::FeeSource;
use arca_covenant::transfer::{FillCoin, FillLeaf, OrderFill, NEVER};
use arca_covenant::tree::{LeafSpec, ReserveRule, Tree, TreeParams};
use arca_covenant::*;

use common::chain::{base, record_for, sign_plan, Party};
use common::*;

const NOW: u32 = 1_791_000_000;
const DAY: u32 = 86_400;
/// `V`, the leaf's vest time.
const VEST: u32 = NOW + 30 * DAY;
const DEADLINE: u32 = VEST + 90 * DAY;
/// The time every unroll authorisation is signed for.
const AUTH: u32 = NOW - 3_600;
const VALUE: u64 = 10_000_000;
const MARGIN: u64 = 1_200;

fn at(t: u32) -> MedianTime {
	MedianTime::from_consensus(t).unwrap()
}

fn delay() -> RelativeTime {
	RelativeTime::from_seconds_ceil(36 * 3600).unwrap()
}

/// A batch without a sweep of one leaf, and the transaction that funds it.
fn batch(chain: Chain, s: &Keypair, asset: AssetId, leaf: LeafSpec) -> (Tree, Transaction) {
	let tree = Tree::build(TreeParams {
		asset, chain, schedule: ClockSchedule::never(xonly(s)), burn: false, delegated_reclaim: false, radix: 4,
		reserve: ReserveRule::FeeRate { floor_per_kvb: 100, multiple: 4 }, min_leaf: 1,
	}, &[leaf]).unwrap();
	let round = Transaction {
		version: 2, lock_time: LockTime::ZERO, input: vec![elements::TxIn::default()], output: vec![tree.batch_output().txout()],
	};
	(tree, round)
}

fn spec(owner: &Keypair, label: &str, template: Template) -> LeafSpec {
	LeafSpec {
		template, owner: xonly(owner), value: VALUE, owner_nonce: label32(&format!("{} owner nonce", label)),
		operator_nonce: label32(&format!("{} operator nonce", label)), exit_delay: delay(),
		unlock_hash: sha256(&label32(&format!("{} preimage", label))),
		htlc: None, order: None, landing: None, channel: None, claim: None,
	}
}

struct Fx {
	chain: Chain,
	s: Keypair,
	holder: Keypair,
	/// What the vesting leaf holds.
	y: AssetId,
	rounds: Vec<Transaction>,
	/// The record of the holder's `vest-1` leaf.
	vesting: CoinRecord,
}

fn fx() -> Fx {
	let chain = Chain::new(BlockHash::from_byte_array(label32("vest transfer genesis")));
	let (s, holder) = (keypair("vest transfer operator"), keypair("vest transfer holder"));
	let y = asset("vest transfer Y");
	let lapse = Lapse {
		deadline: at(DEADLINE), allowance: 1_500, return_script: Script::from([&[0x00u8, 0x14][..], &[7; 20]].concat()),
		vest: Some(at(VEST)),
	};
	let (tree, round) = batch(chain, &s, y, LeafSpec { claim: Some(lapse), ..spec(&holder, "vesting", Template::Vest1) });
	let vesting = base(&tree, 0, &holder, label32("vesting preimage"), at(AUTH));
	Fx { chain, s, holder, y, rounds: vec![round], vesting }
}

impl Fx {
	fn policy(&self, now: u32) -> WalletPolicy {
		WalletPolicy::new(self.chain, xonly(&self.s), at(now))
	}

	fn resolve(&self, record: &CoinRecord, now: u32) -> Result<ValidCoin, TransferError> {
		record.resolve(&self.rounds, &self.policy(now))
	}

	/// `record`'s coin, whose owner is `owner`, paid whole to `to`: every
	/// signature is good, whatever the time.
	fn pay(&self, record: &CoinRecord, coin: &ValidCoin, owner: &Keypair, to: &Party) -> CoinRecord {
		let out = ExplicitOutput::new(coin.asset, coin.value - 2 * MARGIN, to.leaf.policy(xonly(&self.s), self.chain).script_pubkey());
		let plan = TransferPlan { inputs: vec![(coin.clone(), coin.value - MARGIN)], outputs: vec![out], checkpoint_exit: false, locks: vec![] };
		record_for(&plan, &[record], &sign_plan(&plan, &[owner], &self.s), 0, to.leaf)
	}

	/// Refused for the vest time at every `now` before `V`, by `resolve` and
	/// by `validate` for `owner`; taken by both from `V` on.
	fn only_from_vest(&self, record: &CoinRecord, input: usize, owner: &elements::secp256k1_zkp::XOnlyPublicKey, nonce: &[u8; 32]) {
		for now in [NOW, VEST - 1] {
			let want = TransferError::Vesting { input, vest: VEST, now };
			assert_eq!(want.kind(), "vesting");
			assert_eq!(self.resolve(record, now).map(|c| c.id), Err(want.clone()));
			assert_eq!(record.validate(&self.rounds, &self.policy(now), owner, nonce).map(|c| c.id), Err(want.clone()));
			assert_eq!(record.validate(&self.rounds, &self.policy(now).receipt(), owner, nonce).map(|c| c.id), Err(want));
		}
		for now in [VEST, VEST + 1, DEADLINE + DAY] {
			let coin = record.validate(&self.rounds, &self.policy(now), owner, nonce).unwrap();
			assert_eq!(coin.expiry, NEVER, "nothing it descends from expires");
			assert_eq!(self.resolve(record, now).unwrap().id, coin.id);
		}
		// What a resolver of coins already taken reads the record at.
		assert_eq!(record.latest_time(), VEST);
		self.resolve(record, record.latest_time()).unwrap();
	}
}

/// The leaf itself is good from its round on, long before `V`: its holder
/// checks and keeps it then, and nothing in the record waits for `V`.
#[test]
fn a_vesting_leaf_is_held_before_its_time() {
	let f = fx();
	let nonce = label32("vesting owner nonce");
	for now in [NOW, VEST - 1, VEST, VEST + 1] {
		let coin = f.vesting.validate(&f.rounds, &f.policy(now), &xonly(&f.holder), &nonce).unwrap();
		assert_eq!((coin.leaf.template(), coin.leaf.vest(), coin.hops), (Template::Vest1, Some(at(VEST)), 0));
	}
	assert_eq!(f.vesting.latest_time(), AUTH, "a leaf held is not a leaf spent");
	f.resolve(&f.vesting, f.vesting.latest_time()).unwrap();
}

#[test]
fn a_transfer_of_a_vesting_leaf_is_refused_before_its_time() {
	let f = fx();
	let vesting = f.resolve(&f.vesting, NOW).unwrap();
	let b = Party::new("vest B", delay());
	let paid = f.pay(&f.vesting, &vesting, &f.holder, &b);
	assert_eq!(CoinRecord::from_bytes(&paid.to_bytes().unwrap()).unwrap(), paid);
	f.only_from_vest(&paid, 0, &b.leaf.owner, &b.leaf.owner_nonce);

	// Why: the checkpoint that takes the leaf carries `V` as its lock time.
	let coin = f.resolve(&paid, VEST).unwrap();
	assert_eq!(coin.leaf.template(), Template::Vtxo1);
	let ValidOrigin::Transfer { inputs, .. } = &coin.origin else { panic!("a reassignment's coin") };
	let cp = inputs[0].checkpoint_tx(OutPoint::new(Txid::from_byte_array([3; 32]), 0), &FeeSource::Reserve).unwrap();
	assert_eq!(cp.tx.lock_time, LockTime::from_consensus(VEST));

	// One hop on, the leaf spent early is no parent of the coin's but its
	// grandparent: the coin is refused all the same.
	let c = Party::new("vest C", delay());
	let onward = f.pay(&paid, &coin, &b.key, &c);
	f.only_from_vest(&onward, 0, &c.leaf.owner, &c.leaf.owner_nonce);
}

/// A taker pays for a resting order with a vesting leaf: every coin of the
/// fill, the maker's too, waits for `V`.
#[test]
fn a_fill_paid_with_a_vesting_leaf_is_refused_before_its_time() {
	let mut f = fx();
	let (s, x) = (f.s, asset("vest transfer X"));
	let (maker, refund) = (keypair("vest transfer maker"), keypair("vest transfer refund"));
	let credits: Vec<Keypair> = (0..4).map(|i| keypair(&format!("vest transfer credit {}", i))).collect();
	let terms = OrderLeafTerms {
		landed: SeqdexOrder {
			terms: OrderTerms { asset_a: x, asset_b: f.y, rate_num: 2, rate_den: 1, min_lot: 1_000_000 },
			maker: sha256(op_true().script_pubkey().as_bytes()), expiry: NOW + 365 * DAY, refund_key: xonly(&refund),
			version: SeqdexVersion::V2,
		},
		credits: [0, 1, 2, 3].map(|i| xonly(&credits[i]).serialize()),
	};
	let (tree, round) = batch(f.chain, &s, x, LeafSpec { order: Some(terms), ..spec(&maker, "order", Template::Order3) });
	f.rounds.push(round);
	let order_rec = base(&tree, 0, &maker, label32("order preimage"), at(AUTH));
	let order = f.resolve(&order_rec, NOW).unwrap();
	let taker = f.resolve(&f.vesting, NOW).unwrap();

	// 4,000,000 X for 8,000,000 Y.
	let (got, change) = (Party::new("vest taker X", delay()), Party::new("vest taker change", delay()));
	let op = order.leaf.order_policy().unwrap();
	let plan = op.plan(order.value, 4_000_000).unwrap();
	let outputs = vec![plan.credit.clone(), plan.rest.clone().unwrap(),
		ExplicitOutput::new(x, 4_000_000, got.leaf.policy(xonly(&s), f.chain).script_pubkey()),
		ExplicitOutput::new(f.y, taker.value - plan.credit.value - 2 * MARGIN, change.leaf.policy(xonly(&s), f.chain).script_pubkey())];
	let txouts: Vec<_> = outputs.iter().map(|o| o.txout()).collect();
	let checkpoint = taker.checkpoint();
	let kept = taker.value - MARGIN;
	let into = taker.leaf.collab_message(f.y, taker.value, &[ExplicitOutput::new(f.y, kept, checkpoint.script_pubkey())]).unwrap().digest;
	let on = checkpoint.collab_message(f.y, kept, &outputs).unwrap().digest;
	let fill = OrderFill {
		order: order_rec, signature: sig(&s, &op.fill_digest(order.value, &txouts).unwrap()), partial: true,
		inputs: vec![TransferInput {
			coin: f.vesting.clone(), checkpoint_value: kept, exit: false, lock: None,
			checkpoint: Pair { operator: sig(&s, &into), owner: sig(&f.holder, &into) },
			reassignment: Pair { operator: sig(&s, &on), owner: sig(&f.holder, &on) },
		}],
		outputs,
	};
	let (credit_nonce, order_nonce) = (label32("credit nonce"), label32("order owner nonce"));
	for (index, leaf, owner, nonce) in [
		(0, FillLeaf::Credit { owner_nonce: credit_nonce }, xonly(&credits[0]), credit_nonce),
		(1, FillLeaf::Rest { owner_nonce: order_nonce }, xonly(&maker), order_nonce),
		(2, FillLeaf::New(got.leaf), got.leaf.owner, got.leaf.owner_nonce),
		(3, FillLeaf::New(change.leaf), change.leaf.owner, change.leaf.owner_nonce),
	] {
		// The order is the fill's input 0, the taker's coin its input 1.
		f.only_from_vest(&CoinRecord::Fill(Box::new(FillCoin { fill: fill.clone(), index, leaf })), 1, &owner, &nonce);
	}
}
