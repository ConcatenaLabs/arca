//! Parent forks during board credit, round anchoring and forfeit collection.
//! Needs ARCA_TEST_POSTGRES. The node's answers and the fork schedule are fixed.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arca_covenant::{connector_asset, Chain, Forfeit, RelativeTime};
use arca_covenant::script::sha256;
use arca_covenant::sign::sign_digest;
use elements::hashes::Hash;
use elements::{AssetId, OutPoint, Script, Transaction};
use sequentia_ext::{explicit_txout, AssetAmount};

use common::client::{board_record, board_tx};
use common::db::TestDb;
use common::fake::{tx, FakeChain};
use common::keys::{keypair, xonly, MNEMONIC};
use common::signer::SignerProcess;
use server::boards::Boards;
use server::chain::{ChainSource, Finality, FinalityConfig, FinalityService};
use server::cosign::Cosigner;
use server::forfeits::{ForfeitError, ForfeitLeaves, ForfeitRequest, Forfeits};
use server::nursery::Nursery;
use server::params::{AssetParams, Params};
use server::rounds::Rounds;
use server::signer::SignerClient;
use server::store::{BoardState, NewParticipation, NewRound, ParticipationInput, ParticipationState, RoundState};
use server::wallet::{SpendFrom, Wallet, WalletConfig, POOL_COINS};
use server::watcher::Watcher;

const MTP: u64 = 1_700_000_000;

#[tokio::test]
async fn a_burst_buries_the_anchor_without_advancing_time_or_replacing_a_certificate() {
	let db = TestDb::new().await;
	let node = Arc::new(FakeChain::new(true));
	let f = FinalityService::new(db.store.clone(), node.clone(), FinalityConfig::buried_two()).await.unwrap();
	let t = tx("burst");
	let id = t.txid();
	f.watch(id, "round").await.unwrap();
	let block = node.mine_on_branch(1, 101, MTP, vec![t]);
	node.set_explicit(&block, false, 1);
	f.sync().await.unwrap();
	let before = f.synced_tip_mtp_and_disconnect_gen().await.unwrap();
	assert_eq!(before.0, Some(MTP));
	for h in 102..=121 {
		node.mine_on_branch(1, h, MTP, vec![]);
	}
	f.sync().await.unwrap();
	assert_eq!(f.progress().anchor_height, 121);
	assert_eq!(f.synced_tip_mtp_and_disconnect_gen().await.unwrap(), before);
	assert_eq!(f.status(&id).await.unwrap(), Finality::Unsettled { height: 1, block });
	node.set_explicit(&block, true, 1);
	f.sync().await.unwrap();
	assert_eq!(f.status(&id).await.unwrap(), Finality::Settled { height: 1, block, depth: 1 });
	node.set_explicit(&block, true, 20);
	f.sync().await.unwrap();
	assert_eq!(f.status(&id).await.unwrap(), Finality::Final { height: 1, block, depth: 20 });
}

async fn idle_pass(node: &FakeChain, watcher: &Watcher) {
	let reads = node.rate_reads();
	watcher.pass().await.unwrap();
	assert_eq!(node.rate_reads(), reads, "an idle pass must skip the fee pool snapshot");
	assert!(watcher.fee_status().pools.is_empty());
}

struct VoidWarnings(AtomicUsize);
static WARNINGS: VoidWarnings = VoidWarnings(AtomicUsize::new(0));

impl log::Log for VoidWarnings {
	fn enabled(&self, m: &log::Metadata) -> bool { m.level() == log::Level::Warn }
	fn log(&self, r: &log::Record) {
		if self.enabled(r.metadata()) && r.args().to_string().contains("dropped unbroadcast: its own coin could not be spent now") {
			self.0.fetch_add(1, Ordering::Relaxed);
		}
	}
	fn flush(&self) {}
}

fn round(t: &Transaction, held: bool) -> NewRound {
	NewRound {
		txid: t.txid().to_byte_array(), tx: elements::encode::serialize(t), fee_asset: [1; 32], fee: 1,
		created_mtp: MTP as u32, connector: (0, [1; 32], 1000, connector_asset(t.txid(), 0).into_inner().to_byte_array()),
		batches: vec![], offboards: vec![], participations: vec![], signer_head: None, reruns: vec![], fills: vec![], mint: None, held,
	}
}

#[tokio::test]
async fn rival_parent_tips_pause_and_resume_a_board_round_and_unsigned_forfeit() {
	log::set_logger(&WARNINGS).unwrap();
	log::set_max_level(log::LevelFilter::Warn);
	let db = TestDb::new().await;
	let store = &db.store;
	let node = Arc::new(FakeChain::new(true));
	let genesis = node.tip().unwrap();
	let chain = Chain::new(genesis);
	let asset = AssetId::from_slice(&[1; 32]).unwrap();
	node.set_rate(asset, 1_000);
	let operator = keypair("operator");
	let owner = keypair("owner");
	let params = Arc::new(Params::new(chain, xonly(&operator), BTreeMap::from([(asset, AssetParams::default())])));
	let f = FinalityService::new(store.clone(), node.clone(), FinalityConfig::buried_two()).await.unwrap();
	f.sync().await.unwrap();
	let wallet = Arc::new(Wallet::new(store.clone(), f.clone(), xonly(&operator), WalletConfig {
		mnemonic: MNEMONIC.into(), fee_multiple: 1, spend_from: SpendFrom::Final, pool_coins: POOL_COINS,
	}).unwrap());
	let nursery = Nursery::new(store.clone(), f.clone(), None, Duration::ZERO);
	let boards = Boards::new(store.clone(), f.clone(), nursery.clone(), params.clone(), Duration::from_secs(3600));
	let process = SignerProcess::start(&operator, genesis);
	let signer = SignerClient::new(&process.socket);
	let rounds = Rounds::new(store.clone(), f.clone(), params.clone(), wallet.clone(), nursery.clone(), signer.clone(),
		Default::default(), Default::default());
	let watcher = Watcher::new(store.clone(), f.clone(), params.clone(), wallet, nursery, signer.clone(), rounds.clone(), Default::default());
	let cosigner = Cosigner::new(store.clone(), f.clone(), params.clone(), signer.clone());
	let forfeits = |client| Forfeits::new(store.clone(), f.clone(), params.clone(), client, cosigner.clone(), rounds.releases());

	let record = board_record(&owner, store.issue_nonce().await.unwrap(), asset, 100_000, chain, xonly(&operator));
	let script = Script::from(vec![0x51]);
	let coin = (OutPoint::new(tx("funding").txid(), 0), explicit_txout(AssetAmount::new(asset, 200_000), script.clone()));
	let board = board_tx(&record, &coin, 1000, script);
	let leaf = record.leaf_id();
	boards.register(&record, &board).await.unwrap();
	// A buried board loses its branch before the first certificate arrives.
	let pending = node.mine_on_branch(1, 101, MTP, vec![board.clone()]);
	for h in 102..=120 {
		node.mine_on_branch(1, h, MTP, vec![]);
	}
	f.sync().await.unwrap();
	boards.pass().await.unwrap();
	assert_eq!(f.status(&board.txid()).await.unwrap(), Finality::Unsettled { height: 1, block: pending });
	node.rewind_to(0);
	f.sync().await.unwrap();
	boards.pass().await.unwrap();
	let status = boards.status(&leaf).await.unwrap().unwrap();
	assert_eq!((status.state, status.finality), (BoardState::Pending, Finality::NotInChain));

	node.mine_on_branch(0, 101, MTP, vec![board.clone()]);
	for h in 102..=103 {
		let b = node.mine_on_branch(0, h, MTP, vec![]);
		node.certify(&b);
	}
	f.sync().await.unwrap();
	boards.pass().await.unwrap();
	assert_eq!(store.board(&leaf.0).await.unwrap().unwrap().state, BoardState::Credited);

	let id = [2; 32];
	let unlock_hash = sha256(&[3; 32]);
	store.insert_participation(&NewParticipation {
		id, unlock_hash, preimage: [3; 32], not_before: None, refund_delay_units: 254,
		inputs: vec![ParticipationInput { leaf_id: leaf.0, asset: [1; 32], value: record.value, margin: 500,
			attestation: [0; 64], returned: false }],
		outputs: vec![], fees: vec![], fill: None, distribution: None, record_formats: vec![], arriving: vec![],
	}).await.unwrap();
	let anchor = tx("round");
	let rid = store.insert_round(&NewRound { participations: vec![(id, 0)], ..round(&anchor, false) }).await.unwrap();
	store.set_round_state(rid, RoundState::Built, RoundState::Broadcast).await.unwrap();
	f.watch(anchor.txid(), "round").await.unwrap();
	for h in 104..=106 {
		let b = node.mine_on_branch(0, h, MTP, if h == 104 { vec![anchor.clone()] } else { vec![] });
		node.certify(&b);
	}
	f.sync().await.unwrap();
	rounds.pass().await.unwrap();
	assert_eq!(store.round(rid).await.unwrap().unwrap().state, RoundState::Final);

	// Interrupt the exchange after recording the owner's half.
	let forfeit = Forfeit::new(record.policy().leaf, (asset, record.value), leaf, unlock_hash,
		connector_asset(anchor.txid(), 0), RelativeTime::from_units(254).unwrap(), 500).unwrap();
	let request = ForfeitLeaves { participation_id: id, leaves: vec![], forfeits: vec![ForfeitRequest {
		leaf_id: leaf, signature: sign_digest(&owner, &forfeit.message().digest, &[0; 32]),
	}] };
	let offline = forfeits(SignerClient::new(process.dir.join("offline")));
	let err = offline.forfeit_leaves(&request).await.unwrap_err();
	assert!(matches!(err, ForfeitError::Signer(_)), "{err}");
	let live = forfeits(signer);

	// A second, dropped round has no wallet input to void. Each pass retries
	// the same failure throughout the pause and recovery.
	let lost = store.insert_round(&round(&tx("dropped"), true)).await.unwrap();
	store.set_round_state(lost, RoundState::Built, RoundState::Lost).await.unwrap();

	for (fork, depth) in (1..).zip(6..=20) {
		let old = node.header(&node.tip().unwrap()).unwrap();
		let mut events = f.subscribe();
		let generation = f.disconnect_gen();
		node.rewind_to(0);
		let board_block = node.mine_on_branch(depth, 101, MTP, vec![board.clone()]);
		for h in 102..104 {
			node.mine_on_branch(depth, h, MTP, vec![]);
		}
		let round_block = node.mine_on_branch(depth, 104, MTP, vec![anchor.clone()]);
		for h in 105..=100 + depth {
			node.mine_on_branch(depth, h, MTP, vec![]);
		}
		let rival = node.header(&node.tip().unwrap()).unwrap();
		assert_eq!(old.anchor.height, 100 + depth);
		assert_eq!(old.anchor.height, rival.anchor.height);
		assert_ne!(old.anchor.block_hash, rival.anchor.block_hash);
		node.set_explicit(&board_block, false, i64::from(depth - 1));
		node.set_explicit(&round_block, false, i64::from(depth - 4));
		f.sync().await.unwrap();
		assert_eq!(f.synced_tip_mtp_and_disconnect_gen().await.unwrap(), (Some(MTP), generation + u64::from(depth)));
		// Even before followers undo their stored credit, signing must stop.
		assert!(matches!(live.forfeit_leaves(&request).await, Err(ForfeitError::RoundNotFinal(_))));
		assert_eq!(live.fill_unsigned().await.unwrap(), 0);
		while let Ok(e) = events.try_recv() {
			boards.on_chain_event(&e).await.unwrap();
			rounds.on_chain_event(&e).await.unwrap();
		}
		assert_eq!(store.board(&leaf.0).await.unwrap().unwrap().state, BoardState::Pending);
		assert_eq!(store.round(rid).await.unwrap().unwrap().state, RoundState::Broadcast);
		for _ in 0..2 {
			boards.pass().await.unwrap();
			rounds.pass().await.unwrap();
			idle_pass(&node, &watcher).await;
			assert_eq!(store.board(&leaf.0).await.unwrap().unwrap().state, BoardState::Pending);
			assert_eq!(store.round(rid).await.unwrap().unwrap().state, RoundState::Broadcast);
			assert_eq!(store.forfeit_count(&id, rid).await.unwrap(), (1, 0, 1));
			assert_eq!(store.participation(&id).await.unwrap().unwrap().state, ParticipationState::Issued);
		}

		node.set_explicit(&board_block, true, i64::from(depth - 1));
		f.sync().await.unwrap();
		boards.pass().await.unwrap();
		let row = store.board(&leaf.0).await.unwrap().unwrap();
		assert_eq!((row.state, row.credits, row.uncredits), (BoardState::Credited, fork + 1, fork));
		assert!(matches!(f.status(&anchor.txid()).await.unwrap(), Finality::Unsettled { block, .. } if block == round_block));
		assert_eq!(live.fill_unsigned().await.unwrap(), 0);

		node.set_explicit(&round_block, true, i64::from(depth - 4));
		f.sync().await.unwrap();
		rounds.pass().await.unwrap();
		let recovered = store.round(rid).await.unwrap().unwrap();
		assert_eq!((recovered.state, recovered.final_mtp), (RoundState::Final, Some(MTP as u32)));
		idle_pass(&node, &watcher).await;
		assert_eq!(WARNINGS.0.load(Ordering::Relaxed), 1);
		if depth < 20 {
			node.mine_on_branch(depth, 101 + depth, MTP, vec![]);
			f.sync().await.unwrap();
		}
	}
	assert_eq!(live.fill_unsigned().await.unwrap(), 1);
	assert_eq!(live.fill_unsigned().await.unwrap(), 0);
	rounds.pass().await.unwrap();
	assert_eq!(store.participation(&id).await.unwrap().unwrap().state, ParticipationState::Released);
}
