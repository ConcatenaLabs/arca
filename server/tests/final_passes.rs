//! The three passes that find a transaction held final that is no longer
//! final (`nursery_final_not_final`, `boards_credited_not_final`,
//! `rounds_final_not_final`) give exactly what the full statements they
//! replaced gave, kept here as the oracle, on the same tables: after every
//! kind of change to the chain as the store follows it and to the rows held
//! final.
//!
//! 1. Named steps: blocks appended; certification rising; a certification
//!    that disappears; a rollback that takes out blocks holding final rows;
//!    a Bitcoin reorg, the tip's anchor dropping; rows entering and leaving
//!    the state; a transaction recorded in an older block after the fact; no
//!    block certified; an anchor lower than its parent's; no block at all.
//! 2. Random steps of all of those, from a fixed seed.
//!
//! Each check runs every statement, old and new, for certification required
//! and not, and for anchor depths 0, 1, 2, 6 and the largest there is.
//!
//! Needs `ARCA_TEST_POSTGRES`.

mod common;

use common::db::TestDb;
use rand::{Rng, SeedableRng};
use server::store::{BlockRow, NurseryState, Scan};

/// The statement each pass ran before, word for word but for its outer
/// select (`still` is the set of transactions final).
fn oracle(join: &str, outer: &str) -> String {
	format!("WITH tip AS (SELECT anchor_height FROM block ORDER BY height DESC LIMIT 1),
	  cert AS (SELECT max(height) AS h FROM block WHERE certified),
	  loc AS (SELECT DISTINCT ON (t.txid) t.txid, b.height, b.anchor_height FROM tx_block t
	          JOIN block b ON b.hash = t.block_hash {}
	          ORDER BY t.txid, b.height),
	  still AS (SELECT loc.txid FROM loc, tip, cert
	            WHERE (NOT $1 OR loc.height <= cert.h) AND GREATEST(tip.anchor_height - loc.anchor_height, 0) >= $2)
	 {}", join, outer)
}

fn oracle_nursery() -> String {
	oracle("JOIN nursery_tx n ON n.txid = t.txid AND n.state = 'final'",
		"SELECT txid FROM nursery_tx WHERE state = 'final' AND txid NOT IN (SELECT txid FROM still) ORDER BY created_at, txid")
}

fn oracle_boards() -> String {
	oracle("JOIN board d ON d.txid = t.txid AND d.state = 'credited'",
		"SELECT leaf_id FROM board WHERE state = 'credited' AND txid NOT IN (SELECT txid FROM still) ORDER BY created_at")
}

fn oracle_rounds() -> String {
	oracle("JOIN round f ON f.txid = t.txid AND f.state = 'final'",
		"SELECT r.round_id FROM round r JOIN connector_output c ON c.round_id = r.round_id
		 WHERE r.state = 'final' AND r.txid NOT IN (SELECT txid FROM still) ORDER BY r.round_id")
}

/// Transactions 0..TXS; those at or above UNWATCHED are never watched, so
/// never in a block.
const TXS: u32 = 48;
const UNWATCHED: u32 = 44;
/// Boards: two outputs of each of the transactions 0, 4, 8, ...
const BOARD_EVERY: u32 = 4;
/// Rounds: one per transaction 1, 6, 11, ...
const ROUND_EVERY: u32 = 5;

fn txid(i: u32) -> [u8; 32] {
	let mut t = [0x7a; 32];
	t[..4].copy_from_slice(&i.to_be_bytes());
	t
}

fn board_leaf(i: u32, vout: u8) -> [u8; 32] {
	let mut leaf = txid(i);
	leaf[30] = 0x1e;
	leaf[31] = vout;
	leaf
}

struct World {
	db: TestDb,
	sql: tokio_postgres::Client,
	/// The chain as the store follows it, lowest first.
	chain: Vec<BlockRow>,
	next_hash: u64,
	checks: usize,
	/// Checks in which some statement found a row not final.
	nonempty: usize,
	rows_seen: usize,
}

impl World {
	async fn new() -> World {
		let db = TestDb::new().await;
		let (sql, conn) = tokio_postgres::connect(&db.url, tokio_postgres::NoTls).await.unwrap();
		tokio::spawn(conn);
		// Boards and rounds without the leaves, batches and participations
		// they hang from: this session skips foreign keys while it inserts
		// them. The store's own
		// connections, which connect and disconnect blocks, keep them, so a
		// rollback cascades to tx_block as it does in the server.
		sql.batch_execute("SET session_replication_role = replica").await.unwrap();
		for i in 0..TXS {
			if i < UNWATCHED {
				db.store.watch_tx(&txid(i), "nursery").await.unwrap();
			}
			sql.execute(
				"INSERT INTO nursery_tx (txid, tx, kind, state, created_at)
				 VALUES ($1, '\\x00', 'wallet', 'pending', now() + $2 * interval '1 s')",
				&[&&txid(i)[..], &(i as f64)],
			).await.unwrap();
			if i % BOARD_EVERY == 0 {
				for vout in 0..2i32 {
					let leaf = board_leaf(i, vout as u8);
					sql.execute(
						"INSERT INTO board (leaf_id, record, txid, vout, tx, state, created_at)
						 VALUES ($1, '\\x00', $2, $3, '\\x00', 'pending', now() + $4 * interval '1 s')",
						&[&&leaf[..], &&txid(i)[..], &vout, &((TXS - i) as f64 + vout as f64 / 2.0)],
					).await.unwrap();
				}
			}
			if i % ROUND_EVERY == 1 {
				let id = 1000 + i as i64;
				sql.execute(
					"INSERT INTO round (round_id, txid, tx, state, fee_asset, fee, created_mtp)
					 VALUES ($1, $2, '\\x00', 'broadcast', $3, 1, 0)",
					&[&id, &&txid(i)[..], &&[0xaau8; 32][..]],
				).await.unwrap();
				let mut connector = txid(i);
				connector[30] = 0xc0;
				sql.execute(
					"INSERT INTO connector_output (round_id, vout, asset, value, connector_asset) VALUES ($1, 0, $2, 1, $3)",
					&[&id, &&[0xaau8; 32][..], &&connector[..]],
				).await.unwrap();
			}
		}
		// From here on the session's writes (rows entering and leaving the
		// final state) fire the triggers as the server's own writes do: a
		// replica role skips them along with the foreign keys.
		sql.batch_execute("SET session_replication_role = origin").await.unwrap();
		World { db, sql, chain: vec![], next_hash: 1, checks: 0, nonempty: 0, rows_seen: 0 }
	}

	/// Connects a block on the tip holding `txs`.
	async fn append(&mut self, anchor: u64, certified: bool, txs: &[u32]) {
		let mut hash = [0xbb; 32];
		hash[..8].copy_from_slice(&self.next_hash.to_be_bytes());
		self.next_hash += 1;
		let height = self.chain.last().map(|b| b.height + 1).unwrap_or(100);
		let prev_hash = self.chain.last().map(|b| b.hash).unwrap_or([0; 32]);
		let block = BlockRow { hash, height, prev_hash, anchor_height: anchor, anchor_hash: [0xcc; 32], median_time: height,
			certified };
		let scan = Scan { txids: txs.iter().map(|i| txid(*i)).collect(), ..Default::default() };
		self.db.store.connect_block(&block, &scan).await.unwrap();
		self.chain.push(block);
	}

	fn tip_anchor(&self) -> u64 {
		self.chain.last().map(|b| b.anchor_height).unwrap_or(5000)
	}

	/// Takes out the top `n` blocks, the tip first.
	async fn rollback(&mut self, n: usize) {
		for _ in 0..n.min(self.chain.len()) {
			let b = self.chain.pop().unwrap();
			self.db.store.disconnect_block(&b.hash).await.unwrap();
		}
	}

	async fn certify(&mut self, index: usize, certified: bool) {
		self.chain[index].certified = certified;
		self.db.store.set_certified(&self.chain[index].hash, certified).await.unwrap();
	}

	/// Certifies every block up to `index`.
	async fn certify_to(&mut self, index: usize) {
		for i in 0..=index.min(self.chain.len().saturating_sub(1)) {
			if !self.chain[i].certified {
				self.certify(i, true).await;
			}
		}
	}

	async fn nursery(&self, i: u32, state: NurseryState) {
		self.db.store.nursery_set_state(&txid(i), state).await.unwrap();
	}

	async fn board(&self, i: u32, vout: u8, state: &str) {
		let leaf = board_leaf(i, vout);
		self.sql.execute("UPDATE board SET state = $2::text::board_state WHERE leaf_id = $1", &[&&leaf[..], &state]).await.unwrap();
	}

	async fn round(&self, i: u32, state: &str) {
		self.sql.execute("UPDATE round SET state = $2 WHERE txid = $1", &[&&txid(i)[..], &state]).await.unwrap();
	}

	/// Every final row, of every kind, made final (or credited).
	async fn all_final(&self) {
		self.sql.batch_execute("UPDATE nursery_tx SET state = 'final'; UPDATE board SET state = 'credited';
			UPDATE round SET state = 'final'").await.unwrap();
	}

	/// The old statements and the new give the same rows in the same order,
	/// for every requirement and depth.
	async fn check(&mut self, what: &str) {
		let mut found = 0;
		for certification in [true, false] {
			for depth in [0u64, 1, 2, 6, u64::MAX] {
				let d = i64::try_from(depth).unwrap_or(i64::MAX);
				let params: [&(dyn tokio_postgres::types::ToSql + Sync); 2] = [&certification, &d];

				let old: Vec<Vec<u8>> = self.sql.query(&oracle_nursery(), &params).await.unwrap().iter().map(|r| r.get(0)).collect();
				let new: Vec<Vec<u8>> = self.db.store.nursery_final_not_final(certification, depth).await.unwrap()
					.iter().map(|r| r.txid.to_vec()).collect();
				assert_eq!(new, old, "nursery, {}: certification {}, depth {}", what, certification, depth);
				found += old.len();

				let old: Vec<Vec<u8>> = self.sql.query(&oracle_boards(), &params).await.unwrap().iter().map(|r| r.get(0)).collect();
				let new: Vec<Vec<u8>> = self.db.store.boards_credited_not_final(certification, depth).await.unwrap()
					.iter().map(|r| r.leaf_id.to_vec()).collect();
				assert_eq!(new, old, "boards, {}: certification {}, depth {}", what, certification, depth);
				found += old.len();

				let old: Vec<i64> = self.sql.query(&oracle_rounds(), &params).await.unwrap().iter().map(|r| r.get(0)).collect();
				let new: Vec<i64> = self.db.store.rounds_final_not_final(certification, depth).await.unwrap()
					.iter().map(|r| r.round_id).collect();
				assert_eq!(new, old, "rounds, {}: certification {}, depth {}", what, certification, depth);
				found += old.len();
			}
		}
		self.checks += 1;
		self.rows_seen += found;
		if found > 0 {
			self.nonempty += 1;
		}
		println!("{}: the same {} rows not final, over 10 settings", what, found);
	}

	/// The answer at certification required, depth 2, of each kind:
	/// transactions, boards' leaves (as their transactions), rounds' transactions.
	async fn unfinal(&self) -> (Vec<u32>, Vec<u32>, Vec<u32>) {
		let of = |t: &[u8; 32]| u32::from_be_bytes(t[..4].try_into().unwrap());
		let n = self.db.store.nursery_final_not_final(true, 2).await.unwrap().iter().map(|r| of(&r.txid)).collect();
		let b = self.db.store.boards_credited_not_final(true, 2).await.unwrap().iter().map(|r| of(&r.txid)).collect();
		let r = self.db.store.rounds_final_not_final(true, 2).await.unwrap().iter().map(|r| of(&r.txid)).collect();
		(n, b, r)
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn named_changes() {
	let mut w = World::new().await;
	w.check("nothing final, no block").await;
	w.all_final().await;
	w.check("everything final, no block").await;

	// Twenty blocks, anchors a Bitcoin block every two, the transactions
	// 0..40 two to a block; certified up to the 18th.
	for k in 0..20u32 {
		w.append(5000 + k as u64 / 2, false, &[2 * k, 2 * k + 1]).await;
	}
	w.certify_to(17).await;
	w.check("twenty blocks").await;
	let (n, _, _) = w.unfinal().await;
	assert!(n.contains(&36) && n.contains(&40) && n.contains(&47) && !n.contains(&0), "{:?}", n);

	// A block appended, holding 40 and 41.
	w.append(5010, false, &[40, 41]).await;
	w.check("a block appended").await;
	w.certify_to(20).await;
	w.check("certified to the tip").await;

	// Certification disappears from the top three blocks.
	for i in 18..21 {
		w.certify(i, false).await;
	}
	w.check("certification gone from the top three").await;
	let (n, _, _) = w.unfinal().await;
	assert!(n.contains(&36), "a transaction above the highest certified block is not final: {:?}", n);

	// Certification gone from every block.
	for i in 0..w.chain.len() {
		w.certify(i, false).await;
	}
	w.check("no block certified").await;
	w.certify_to(19).await;

	// Ten more blocks, buried under further anchors.
	for k in 0..10u64 {
		w.append(5011 + k, true, &[]).await;
	}
	w.check("ten more blocks").await;
	assert!(w.unfinal().await.0.iter().all(|i| *i >= 40), "only the transactions in no block and the newest");

	// A rollback that takes out blocks holding final rows (0..1 stay; the
	// blocks of 30..41 go).
	w.rollback(16).await;
	w.check("a rollback of sixteen blocks").await;
	let (n, b, r) = w.unfinal().await;
	assert!(n.contains(&30) && b.contains(&32) && r.contains(&31), "{:?} {:?} {:?}", n, b, r);

	// A Bitcoin reorg: the tip's anchor drops below the anchors of blocks
	// that were buried.
	let low = w.tip_anchor() - 4;
	w.rollback(1).await;
	w.append(low, true, &[30, 31]).await;
	w.check("the tip's anchor dropped").await;
	let (n, _, _) = w.unfinal().await;
	assert!(n.contains(&20), "a transaction whose anchor is no longer buried: {:?}", n);
	for k in 1..8u64 {
		w.append(low + k, true, &[]).await;
	}
	w.check("the chain grew past the reorg").await;

	// Rows leave the state, and enter it.
	w.nursery(30, NurseryState::Pending).await;
	w.nursery(2, NurseryState::Lost).await;
	w.board(32, 0, "pending").await;
	w.round(31, "lost").await;
	w.check("rows left the state").await;
	w.nursery(30, NurseryState::Final).await;
	w.board(32, 0, "credited").await;
	w.round(31, "final").await;
	w.check("rows entered the state").await;

	// A transaction held by a later block as well as an older one: its
	// lowest block decides.
	let old = w.chain[3].hash;
	w.append(w.tip_anchor(), true, &[6, 7]).await;
	w.check("a transaction in two blocks, the newer not final").await;
	w.db.store.record_tx_block(&txid(43), &old).await.unwrap();
	w.check("a transaction recorded in an older block after the fact").await;
	assert!(!w.unfinal().await.0.contains(&43));

	// An anchor lower than its parent's.
	let a = w.tip_anchor();
	w.append(a - 6, true, &[42]).await;
	w.append(a, true, &[]).await;
	w.check("an anchor lower than its parent's").await;

	// No block at all.
	let n = w.chain.len();
	w.rollback(n).await;
	w.check("no block").await;
	assert_eq!(w.unfinal().await.0.len(), TXS as usize - 1, "every final transaction (2 is lost)");
	assert!(w.nonempty > 10, "the checks saw rows not final");
}

#[tokio::test(flavor = "multi_thread")]
async fn random_changes() {
	let seed: u64 = std::env::var("FINAL_PASSES_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x5eed_f1a1);
	println!("seed {}", seed);
	let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
	let mut w = World::new().await;
	let mut anchor = 5000u64;
	for step in 0..250 {
		let what = match rng.gen_range(0..100) {
			0..=34 => {
				// Appended: the anchor usually climbs, sometimes stays or
				// steps back; a few transactions, some already in a block.
				anchor = match rng.gen_range(0..10) {
					0 => anchor.saturating_sub(rng.gen_range(1..4)),
					1..=4 => anchor,
					_ => anchor + rng.gen_range(1..3),
				};
				let txs: Vec<u32> = (0..rng.gen_range(0..4)).map(|_| rng.gen_range(0..TXS)).collect();
				let certified = rng.gen_bool(0.3);
				w.append(anchor, certified, &txs).await;
				"append"
			},
			35..=44 => {
				let n = rng.gen_range(1..5);
				w.rollback(n).await;
				anchor = w.tip_anchor();
				"rollback"
			},
			45..=49 => {
				// A Bitcoin reorg: blocks out, then the chain again on a
				// lower anchor.
				let n = rng.gen_range(1..4);
				w.rollback(n).await;
				anchor = w.tip_anchor().saturating_sub(rng.gen_range(1..6));
				for _ in 0..n {
					w.append(anchor, rng.gen_bool(0.5), &[rng.gen_range(0..TXS)]).await;
				}
				"anchor reorg"
			},
			50..=59 if !w.chain.is_empty() => {
				let to = rng.gen_range(0..w.chain.len());
				w.certify_to(to).await;
				"certify"
			},
			60..=64 if !w.chain.is_empty() => {
				let i = rng.gen_range(0..w.chain.len());
				w.certify(i, false).await;
				"certification gone"
			},
			65..=69 if !w.chain.is_empty() => {
				let i = rng.gen_range(0..w.chain.len());
				let hash = w.chain[i].hash;
				w.db.store.record_tx_block(&txid(rng.gen_range(0..TXS)), &hash).await.unwrap();
				"recorded in an older block"
			},
			_ => {
				let i = rng.gen_range(0..TXS);
				let fin = rng.gen_bool(0.7);
				match rng.gen_range(0..3) {
					0 => w.nursery(i, if fin { NurseryState::Final } else if rng.gen_bool(0.5) { NurseryState::Pending } else { NurseryState::Lost }).await,
					1 => {
						let i = i - i % BOARD_EVERY;
						w.board(i, rng.gen_range(0..2), if fin { "credited" } else { "pending" }).await;
					},
					_ => {
						let i = (i / ROUND_EVERY) * ROUND_EVERY + 1;
						if i < TXS {
							w.round(i, if fin { "final" } else { "broadcast" }).await;
						}
					},
				}
				"state"
			},
		};
		w.check(&format!("step {} ({}), {} blocks", step, what, w.chain.len())).await;
	}
	println!("{} checks, {} with rows not final, {} rows in all", w.checks, w.nonempty, w.rows_seen);
	assert!(w.nonempty > w.checks / 2, "most checks saw rows not final");
}

#[tokio::test(flavor = "multi_thread")]
async fn steady_floor_union_and_watcher_unconfirmed() {
	let mut w = World::new().await;
	w.all_final().await;

	// Build 12 uncertified blocks (heights 100..=111, anchors 5000..=5011) so
	// certification=true relies on steady_floor rather than block.certified:
	// - height 100 (anchor 5000): board tx 0 (2 outputs), round tx 1
	// - height 101 (anchor 5001): board tx 4 (2 outputs), round tx 6
	// - height 110 (anchor 5010): board tx 8 (2 outputs), round tx 11
	// - height 111 (anchor 5011): board tx 12 (2 outputs), round tx 16
	w.append(5000, false, &[0, 1]).await;
	w.append(5001, false, &[4, 6]).await;
	for k in 2..10u64 {
		w.append(5000 + k, false, &[]).await;
	}
	w.append(5010, false, &[8, 11]).await;
	w.append(5011, false, &[12, 16]).await;

	// Mark buried board tx 4 and round tx 6 as lost in nursery_tx (below
	// steady_floor=105), and also mark unfinal board tx 12 and round tx 16 as
	// lost (matching both branches of the UNION to check deduplication).
	w.nursery(4, NurseryState::Lost).await;
	w.nursery(6, NurseryState::Lost).await;
	w.nursery(12, NurseryState::Lost).await;
	w.nursery(16, NurseryState::Lost).await;

	let steady_floor = Some(105u64);
	let rounds = w.db.store.rounds_final_not_final_above(true, 2, steady_floor).await.unwrap();
	let round_ids: Vec<i64> = rounds.iter().map(|r| r.round_id).collect();
	// round 1001 (tx 1, height 100, final) is buried under steady_floor and not lost -> excluded.
	// round 1006 (tx 6, height 101, lost) -> included via lost branch.
	// round 1011 (tx 11, height 110, final) -> included via unfinal branch.
	// round 1016 (tx 16, height 111, lost) -> included once despite matching both branches.
	assert!(!round_ids.contains(&1001), "buried non-lost round should stay final: {:?}", round_ids);
	assert_eq!(round_ids.iter().filter(|&&id| id == 1006).count(), 1, "buried lost round must surface once: {:?}", round_ids);
	assert_eq!(round_ids.iter().filter(|&&id| id == 1011).count(), 1, "above-floor round must surface once: {:?}", round_ids);
	assert_eq!(round_ids.iter().filter(|&&id| id == 1016).count(), 1, "both-branch round must not duplicate: {:?}", round_ids);
	assert!(round_ids.windows(2).all(|p| p[0] < p[1]), "rounds must remain ordered by round_id: {:?}", round_ids);

	let boards = w.db.store.boards_credited_not_final_above(true, 2, steady_floor).await.unwrap();
	let board_tx_counts = |i: u32| boards.iter().filter(|b| b.txid == txid(i)).count();
	assert_eq!(board_tx_counts(0), 0, "buried non-lost board should stay final");
	assert_eq!(board_tx_counts(4), 2, "buried lost board (2 outputs) must surface once each");
	assert_eq!(board_tx_counts(8), 2, "above-floor board (2 outputs) must surface once each");
	assert_eq!(board_tx_counts(12), 2, "both-branch board (2 outputs) must not duplicate");
	let unique_leaves: std::collections::HashSet<[u8; 32]> = boards.iter().map(|b| b.leaf_id).collect();
	assert_eq!(unique_leaves.len(), boards.len(), "no duplicate board leaves");

	// With steady_floor = None and no certified blocks, buried rows also surface once.
	let rounds_none = w.db.store.rounds_final_not_final_above(true, 2, None).await.unwrap();
	assert!(rounds_none.iter().any(|r| r.round_id == 1001), "without steady_floor, uncertified round 1001 must surface");
	assert_eq!(rounds_none.iter().filter(|r| r.round_id == 1016).count(), 1, "no duplicate with steady_floor=None");
	let boards_none = w.db.store.boards_credited_not_final_above(true, 2, None).await.unwrap();
	assert_eq!(boards_none.iter().filter(|b| b.txid == txid(0)).count(), 2, "without steady_floor, uncertified board 0 must surface");

	// watcher_unconfirmed: test pending/final/lost/confirmed/non-watcher matrix.
	// Use distinct tx payload bytes for txs 20..=24 (20..=23 in watcher_tx, 24 not in watcher_tx).
	for (idx, tag) in [(20u32, 0x20u8), (21, 0x21), (22, 0x22), (23, 0x23), (24, 0x24)] {
		let payload = vec![tag];
		let updated = w.sql.execute("UPDATE nursery_tx SET tx = $2 WHERE txid = $1", &[&&txid(idx)[..], &payload]).await.unwrap();
		assert_eq!(updated, 1, "expected nursery_tx row for {}", idx);
	}
	for idx in 20..=23u32 {
		w.sql.execute(
			"INSERT INTO watcher_tx (txid, kind, subject, detail) VALUES ($1, 'forfeit', '\\x01', 'test')",
			&[&&txid(idx)[..]],
		).await.unwrap();
	}
	// 20: pending watcher tx, NOT in tx_block -> MUST appear
	// 21: pending watcher tx, IN tx_block (two blocks) -> MUST NOT appear
	// 22: final watcher tx, NOT in tx_block -> MUST NOT appear
	// 23: lost watcher tx, NOT in tx_block -> MUST NOT appear
	// 24: pending non-watcher nursery_tx, NOT in tx_block -> MUST NOT appear
	w.nursery(20, NurseryState::Pending).await;
	w.nursery(21, NurseryState::Pending).await;
	w.nursery(22, NurseryState::Final).await;
	w.nursery(23, NurseryState::Lost).await;
	w.nursery(24, NurseryState::Pending).await;
	w.append(5012, false, &[21]).await;
	let earlier_block = w.chain[0].hash;
	w.db.store.record_tx_block(&txid(21), &earlier_block).await.unwrap();
	let state_21: String = w.sql.query_one("SELECT state::text FROM nursery_tx WHERE txid = $1", &[&&txid(21)[..]]).await.unwrap().get(0);
	assert_eq!(state_21, "pending", "tx 21 must remain pending to exercise tx_block exclusion");

	let unconf = w.db.store.watcher_unconfirmed().await.unwrap();
	assert_eq!(unconf, vec![vec![0x20u8]], "only pending unblocked watcher_tx rows must be returned");
}

#[tokio::test]
async fn empty_passes_skip_the_full_query_across_forward_progress() {
	let mut w = World::new().await;
	let store = w.db.store.clone();
	let check = || async {
		assert!(store.nursery_final_not_final_above(true, 2, None).await.unwrap().is_empty());
		assert!(store.boards_credited_not_final_above(true, 2, None).await.unwrap().is_empty());
		assert!(store.rounds_final_not_final_above(true, 2, None).await.unwrap().is_empty());
	};
	w.append(5000, false, &[0, 1]).await;
	check().await;
	// Both the full statement and pruning must access this table. Only
	// the two height probes can complete while the other session holds it.
	w.sql.batch_execute("BEGIN; LOCK TABLE tx_unblocked IN ACCESS EXCLUSIVE MODE").await.unwrap();
	tokio::time::timeout(std::time::Duration::from_secs(5), async {
		check().await;
		w.append(5000, false, &[2]).await;
		check().await;
		w.append(5001, false, &[3]).await;
		check().await;
		w.certify(0, true).await;
		check().await;
	}).await.expect("a cached pass touched tx_unblocked");
	w.sql.batch_execute("ROLLBACK").await.unwrap();
}

#[tokio::test]
async fn disconnect_and_unblocked_trigger_invalidate_clones() {
	let mut w = World::new().await;
	w.append(5000, false, &[]).await;
	w.append(5000, false, &[0]).await;
	let store = w.db.store.clone();
	w.nursery(0, NurseryState::Final).await;
	let read = || store.nursery_final_not_final(false, 0);
	assert!(read().await.unwrap().is_empty());
	// Neither observed height changes on this rollback.
	w.rollback(1).await;
	assert_eq!(read().await.unwrap()[0].txid, txid(0));
	assert_eq!(read().await.unwrap()[0].txid, txid(0));

	// Isolate V53's insert on a metadata update, with no state change.
	w.sql.execute("DELETE FROM tx_unblocked", &[]).await.unwrap();
	assert!(read().await.unwrap().is_empty());
	w.db.store.nursery_broadcast(&txid(0), "repeated").await.unwrap();
	assert_eq!(read().await.unwrap()[0].txid, txid(0));
}

#[tokio::test]
async fn heights_floors_and_requirements_must_still_cover_the_pass() {
	let mut w = World::new().await;
	w.append(5000, false, &[0]).await;
	w.append(5002, false, &[]).await;
	w.nursery(0, NurseryState::Final).await;
	let s = &w.db.store;
	let read = |floor| s.nursery_final_not_final_above(true, 2, floor);
	for lower in [Some(99), None] {
		assert!(read(Some(100)).await.unwrap().is_empty());
		assert_eq!(read(lower).await.unwrap()[0].txid, txid(0));
	}
	assert!(s.nursery_final_not_final(false, 2).await.unwrap().is_empty());
	assert_eq!(read(None).await.unwrap().len(), 1);
	assert!(s.nursery_final_not_final(false, 2).await.unwrap().is_empty());
	assert_eq!(s.nursery_final_not_final(false, 3).await.unwrap().len(), 1);

	// External height changes bypass both generation counters.
	w.sql.execute("UPDATE block SET certified = true WHERE height = 100", &[]).await.unwrap();
	assert!(read(None).await.unwrap().is_empty());
	assert_eq!(read(Some(99)).await.unwrap().len(), 1);
	assert!(read(None).await.unwrap().is_empty());
	w.sql.execute("UPDATE block SET certified = false", &[]).await.unwrap();
	assert_eq!(read(None).await.unwrap().len(), 1);
	assert!(s.nursery_final_not_final(false, 2).await.unwrap().is_empty());
	w.sql.execute("UPDATE block SET anchor_height = 5001 WHERE height = 101", &[]).await.unwrap();
	assert_eq!(s.nursery_final_not_final(false, 2).await.unwrap().len(), 1);
}

#[tokio::test]
async fn single_and_batch_writes_invalidate_each_pass() {
	use server::store::RoundState;
	use NurseryState::{Final, Lost, Pending};
	let mut w = World::new().await;
	let s = w.db.store.clone();
	let nursery = || s.nursery_final_not_final_above(true, 0, None);
	let boards = || s.boards_credited_not_final_above(true, 0, None);
	let rounds = || s.rounds_final_not_final_above(true, 0, None);
	let leaf = board_leaf(0, 0);

	assert!(nursery().await.unwrap().is_empty());
	w.nursery(0, Final).await;
	assert_eq!(nursery().await.unwrap()[0].txid, txid(0));
	w.nursery(0, Pending).await;
	assert!(nursery().await.unwrap().is_empty());
	s.nursery_set_states_batch(&[txid(0), txid(1)], Pending, Final).await.unwrap();
	assert_eq!(nursery().await.unwrap().len(), 2);

	assert!(boards().await.unwrap().is_empty());
	assert!(s.credit_board(&leaf).await.unwrap());
	assert_eq!(boards().await.unwrap()[0].leaf_id, leaf);
	assert!(s.uncredit_board(&leaf).await.unwrap());
	assert!(boards().await.unwrap().is_empty());
	s.credit_boards_batch(&[leaf]).await.unwrap();
	assert_eq!(boards().await.unwrap()[0].leaf_id, leaf);

	assert!(rounds().await.unwrap().is_empty());
	assert!(s.mark_round_final(1001, 0).await.unwrap());
	assert_eq!(rounds().await.unwrap()[0].round_id, 1001);
	s.unfinalize_rounds_batch(&[1001]).await.unwrap();
	assert!(rounds().await.unwrap().is_empty());
	s.finalize_rounds_batch(&[1001], 0).await.unwrap();
	assert_eq!(rounds().await.unwrap()[0].round_id, 1001);
	s.retire_round(1001).await.unwrap();
	assert!(rounds().await.unwrap().is_empty());
	assert!(s.restore_round(1001, &[], 0, &[]).await.unwrap().is_some());
	assert_eq!(rounds().await.unwrap()[0].round_id, 1001);
	assert!(s.set_round_state(1001, RoundState::Final, RoundState::Broadcast).await.unwrap());
	assert!(rounds().await.unwrap().is_empty());
	assert!(s.set_round_state(1001, RoundState::Broadcast, RoundState::Final).await.unwrap());
	assert_eq!(rounds().await.unwrap()[0].round_id, 1001);

	// The lowest location passes. Only the lost branch should surface
	// either transaction, even when the higher location is uncertified.
	w.append(5000, true, &[0, 1]).await;
	w.append(5001, false, &[0, 1]).await;
	assert!(nursery().await.unwrap().is_empty());
	assert!(boards().await.unwrap().is_empty());
	w.nursery(0, Lost).await;
	assert_eq!(boards().await.unwrap()[0].leaf_id, leaf);
	assert!(rounds().await.unwrap().is_empty());
	s.nursery_set_states_batch(&[txid(1)], Final, Lost).await.unwrap();
	assert_eq!(rounds().await.unwrap()[0].round_id, 1001);
	// The original APIs only inspect the chain. Their empty results
	// cannot satisfy calls that also inspect lost nursery transactions.
	assert!(s.boards_credited_not_final(true, 0).await.unwrap().is_empty());
	assert!(s.rounds_final_not_final(true, 0).await.unwrap().is_empty());
	assert_eq!(boards().await.unwrap().len(), 1);
	assert_eq!(rounds().await.unwrap().len(), 1);
}

#[tokio::test]
async fn above_matches_full_history_with_lost_unblocked_and_repeated_transactions() {
	let mut w = World::new().await;
	w.append(5000, true, &[0, 1, 4, 6]).await;
	w.append(5002, false, &[0, 1, 8, 11]).await;
	w.all_final().await;
	for i in [4, 6, 8, 11] {
		w.nursery(i, NurseryState::Lost).await;
	}
	// The first two transactions are covered by their older location.
	// The next two are buried but lost. The last two fail both tests.
	// All remaining final rows are in no block.
	let s = &w.db.store;
	let params: [&(dyn tokio_postgres::types::ToSql + Sync); 2] = [&true, &2i64];
	let expected: Vec<Vec<u8>> = w.sql.query(&oracle_nursery(), &params).await.unwrap()
		.iter().map(|r| r.get(0)).collect();
	let rows = s.nursery_final_not_final_above(true, 2, None).await.unwrap();
	assert_eq!(rows.iter().map(|r| r.txid.to_vec()).collect::<Vec<_>>(), expected);

	let boards = oracle("", "SELECT leaf_id FROM board WHERE state = 'credited'
		AND txid NOT IN (SELECT txid FROM still EXCEPT SELECT txid FROM nursery_tx WHERE state = 'lost')
		ORDER BY created_at");
	let expected: Vec<Vec<u8>> = w.sql.query(&boards, &params).await.unwrap().iter().map(|r| r.get(0)).collect();
	let rows = s.boards_credited_not_final_above(true, 2, None).await.unwrap();
	assert_eq!(rows.iter().map(|r| r.leaf_id.to_vec()).collect::<Vec<_>>(), expected);

	let rounds = oracle("", "SELECT r.round_id FROM round r JOIN connector_output c ON c.round_id = r.round_id
		WHERE r.state = 'final'
		AND r.txid NOT IN (SELECT txid FROM still EXCEPT SELECT txid FROM nursery_tx WHERE state = 'lost')
		ORDER BY r.round_id");
	let expected: Vec<i64> = w.sql.query(&rounds, &params).await.unwrap().iter().map(|r| r.get(0)).collect();
	let rows = s.rounds_final_not_final_above(true, 2, None).await.unwrap();
	assert_eq!(rows.iter().map(|r| r.round_id).collect::<Vec<_>>(), expected);
}

#[tokio::test]
async fn discovering_an_earlier_location_can_reduce_anchor_depth() {
	let mut w = World::new().await;
	w.append(5001, true, &[]).await;
	w.append(5000, true, &[0]).await;
	w.append(5002, false, &[]).await;
	w.nursery(0, NurseryState::Final).await;
	let s = &w.db.store;
	assert!(s.nursery_final_not_final(true, 2).await.unwrap().is_empty());
	s.record_tx_block(&txid(0), &w.chain[0].hash).await.unwrap();
	assert_eq!(s.nursery_final_not_final(true, 2).await.unwrap()[0].txid, txid(0));
}

#[tokio::test]
async fn cancelled_caller_cannot_cache_an_empty_result_before_postgres_commits() {
	let w = World::new().await;
	let store = w.db.store.clone();
	let read = || store.nursery_final_not_final(true, 2);
	assert!(read().await.unwrap().is_empty());

	// Hold COMMIT in a deferred trigger in this test's database.
	w.sql.batch_execute("
		CREATE FUNCTION wait_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			PERFORM pg_advisory_xact_lock(42);
			RETURN NEW;
		END $$;
		CREATE CONSTRAINT TRIGGER wait_at_commit AFTER UPDATE ON nursery_tx
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wait_at_commit();
		SELECT pg_advisory_lock(42);
	").await.unwrap();
	let writer = store.clone();
	let task = tokio::spawn(async move { writer.nursery_set_state(&txid(0), NurseryState::Final).await });
	tokio::time::timeout(std::time::Duration::from_secs(5), async {
		while !w.sql.query_one(
			"SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
			 AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))", &[],
		).await.unwrap().get::<_, bool>(0) {
			tokio::time::sleep(std::time::Duration::from_millis(10)).await;
		}
	}).await.expect("writer reached COMMIT");
	task.abort();
	assert!(task.await.unwrap_err().is_cancelled());
	assert!(read().await.unwrap().is_empty());

	w.sql.batch_execute("SELECT pg_advisory_unlock(42)").await.unwrap();
	// Wait for the writer to release the updated row.
	w.sql.query_one("SELECT txid FROM nursery_tx WHERE txid = $1 FOR UPDATE", &[&&txid(0)[..]]).await.unwrap();
	assert_eq!(read().await.unwrap()[0].txid, txid(0));
}
