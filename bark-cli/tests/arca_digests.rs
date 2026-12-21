//! The wallet's copies of the server's digests, the call authentication, the
//! participation id and its key proof, and an offline-refresh plan's quote
//! request and cancellation, agree with the server's own for the same parts.

use std::str::FromStr;

use elements::hashes::{sha256, Hash};
use elements::secp256k1_zkp::{Keypair, Secp256k1, SecretKey};
use elements::{AssetId, BlockHash};

use arca_covenant::{Chain, LeafId, MedianTime, RelativeTime, Template};
use bark::arca::client::{auth_digest, key_proof_digest, mailbox_read_request, participation_id, record_head_digest, Wanted};
use server::participations::OutputRequest;

fn key(label: &str) -> Keypair {
	let s = sha256::Hash::hash(label.as_bytes());
	Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(s.as_byte_array()).unwrap())
}

/// The wallet knows every code the server refuses a request with: a 4xx
/// with a code it does not know would be taken for an answer that says
/// nothing, and the request sent again, where the server said it will not
/// take it. It knows no code the server never answers with, and it takes
/// none of those that say nothing of what was done (a 5xx, or a request to
/// slow down) for a refusal.
#[test]
fn the_wallet_knows_every_refusal_the_server_answers_with() {
	use bark::arca::client::REFUSALS;
	use server::api::REFUSAL_CODES;
	for code in REFUSAL_CODES {
		let status = server::http::status_of(code).as_u16();
		let refusal = (400..500).contains(&status) && *code != "rate_limited";
		assert_eq!(REFUSALS.contains(code), refusal, "the server answers {} with {}; the wallet's REFUSALS {} it", code, status,
			if refusal { "lacks" } else { "has" });
	}
	for code in REFUSALS {
		assert!(REFUSAL_CODES.contains(code), "the wallet knows {}, which the server never answers with", code);
	}
	println!("the wallet takes {} of the server's {} codes for refusals", REFUSALS.len(), REFUSAL_CODES.len());
}

/// An item's refusal in a batched read's answer carries its code alone: the
/// wallet gives it the status the server answers that code with alone, so
/// the item comes back as the call alone would have (arca #784).
#[test]
fn the_wallet_knows_the_status_of_every_refusal() {
	use server::api::REFUSAL_CODES;
	for code in REFUSAL_CODES.iter().chain(&["policy", "policy_unavailable", "a code nobody knows"]) {
		assert_eq!(bark::arca::client::refusal_status(code), i32::from(server::http::status_of(code).as_u16()), "{}", code);
	}
}

#[test]
fn the_wallets_owed_claim_is_the_servers() {
	let chain = Chain::new(BlockHash::from_str("3ce8ab6c8f9836c0cebca304f3cbed3e824e6c53f4cacd2822f6f8441eed1a3e").unwrap());
	let s = key("operator").x_only_public_key().0;
	let k = key("repaid").x_only_public_key().0;
	let a = AssetId::from_slice(&[0x28; 32]).unwrap();
	let coin = LeafId([5; 32]);
	let nonce = bark::arca::owed::repayment_nonce(&coin, 0);
	assert_ne!(nonce, bark::arca::owed::repayment_nonce(&coin, 1), "each attempt its own nonce");
	assert_ne!(nonce, bark::arca::owed::repayment_nonce(&LeafId([6; 32]), 0), "each coin its own nonce");
	let d = RelativeTime::from_units(253).unwrap();
	let mine = participation_id(&chain, &s, &[], &[Wanted::Leaf { asset: a, value: 4_000, template: Template::Vtxo1, owner: k,
		owner_nonce: nonce, exit_delay: d, order: None, landing: None, channel: None }], &[], None);
	let theirs = server::owed::repayment_id(&chain, &s, &server::participations::OutputRequest::Leaf { asset: a, value: 4_000,
		template: Template::Vtxo1, owner: k, owner_nonce: nonce, exit_delay: d, order: None, landing: None, channel: None });
	assert_eq!(mine, theirs, "the repayment participation's id");
	assert_eq!(bark::arca::owed::claim_digest(&chain, &s, &coin, &mine), server::owed::claim_digest(&chain, &s, &coin, &mine));
	assert_ne!(bark::arca::owed::claim_digest(&chain, &s, &coin, &mine), bark::arca::owed::claim_digest(&chain, &s, &LeafId([6; 32]), &mine),
		"the coin is bound");
}

#[test]
fn the_wallets_digests_are_the_servers() {
	let chain = Chain::new(BlockHash::from_str("3ce8ab6c8f9836c0cebca304f3cbed3e824e6c53f4cacd2822f6f8441eed1a3e").unwrap());
	let k = key("owner").x_only_public_key().0;
	for call in ["mailbox_read", "leaf_data"] {
		for (after, limit) in [(0u64, 100u32), (17, 3), (u64::MAX, u32::MAX)] {
			let mine = mailbox_read_request(after, limit);
			assert_eq!(mine, server::auth::mailbox_read_request(after, limit));
			assert_eq!(auth_digest(&chain, call, &[7; 32], &k, &mine), server::auth::auth_digest(&chain, call, &[7; 32], &k, &mine));
		}
		assert_eq!(auth_digest(&chain, call, &[7; 32], &k, &[]), server::auth::auth_digest(&chain, call, &[7; 32], &k, &[]));
		assert_ne!(auth_digest(&chain, call, &[7; 32], &k, &mailbox_read_request(0, 100)),
			auth_digest(&chain, call, &[7; 32], &k, &mailbox_read_request(1, 100)), "the request is bound");
	}
	// A read past a settled cursor binds the cursor, the page size, the held
	// coins and the leaves asked by id, and is never a paged read's request.
	let cases: [(&str, u32, Vec<[u8; 32]>, Vec<[u8; 32]>); 4] = [("0", 100, vec![], vec![]), ("743.17", 25, vec![[1; 32], [2; 32]], vec![]),
		("743.17", 25, vec![], vec![[1; 32], [2; 32]]), ("743.18", 25, vec![[1; 32]], vec![[2; 32]])];
	let mut seen = std::collections::BTreeSet::new();
	for (since, limit, held, ids) in &cases {
		let mine = bark::arca::client::leaf_since_request(since, *limit, held, ids);
		assert_eq!(mine, server::auth::leaf_since_request(since, *limit, held, ids));
		assert_ne!(mine.len(), 12, "never a paged read's request");
		assert!(seen.insert(mine.clone()), "each read past a settled cursor is bound: {:?}", (since, limit, held, ids));
		assert_eq!(auth_digest(&chain, "leaf_data", &[7; 32], &k, &mine), server::auth::auth_digest(&chain, "leaf_data", &[7; 32], &k, &mine));
	}
	let s = key("operator").x_only_public_key().0;
	let a = AssetId::from_slice(&[0x28; 32]).unwrap();
	let d = RelativeTime::from_units(253).unwrap();
	let ids = [LeafId([1; 32]), LeafId([2; 32])];
	// A resting order's leaf (`order-3`): its id covers its terms too.
	let order = arca_covenant::OrderLeafTerms {
		landed: arca_covenant::order::SeqdexOrder {
			terms: arca_covenant::order::OrderTerms { asset_a: a, asset_b: AssetId::from_slice(&[0x29; 32]).unwrap(), rate_num: 3,
				rate_den: 2, min_lot: 1_000 },
			maker: [0x2a; 32], expiry: 1_800_000_000, refund_key: key("refund").x_only_public_key().0,
			version: arca_covenant::order::SeqdexVersion::V2,
		},
		credits: [1, 2, 3, 4].map(|i| key(&format!("credit {}", i)).x_only_public_key().0.serialize()),
	};
	// A supervised asset's leaf (`landing-1`): its id covers its landing.
	let landing = arca_covenant::Landing { program: [0x2b; 20], allowance: 300, own_index: false };
	let mut ids_seen = vec![];
	for (fees, nb, template, terms, land) in [
		(vec![], None, Template::Vtxo1, None, None),
		(vec![(a, 17u64)], Some(MedianTime::from_consensus(1_800_000_000).unwrap()), Template::Vtxo1, None, None),
		(vec![], None, Template::Order3, Some(order), None),
		(vec![], None, Template::Landing1, None, Some(landing)),
	] {
		let mine = participation_id(&chain, &s, &ids, &[Wanted::Leaf { asset: a, value: 5_000, template, owner: k,
			owner_nonce: [3; 32], exit_delay: d, order: terms, landing: land, channel: None }], &fees, nb);
		let theirs = server::participations::participation_id(&chain, &s, &ids, &[OutputRequest::Leaf { asset: a, value: 5_000,
			template, owner: k, owner_nonce: [3; 32], exit_delay: d, order: terms, landing: land, channel: None }], &fees, nb);
		assert_eq!(mine, theirs);
		assert_eq!(key_proof_digest(&mine), server::participations::key_proof_digest(&theirs));
		assert_eq!(bark::arca::client::withdraw_digest(&chain, &s, &mine), server::participations::withdraw_digest(&chain, &s, &theirs));
		assert_ne!(bark::arca::client::withdraw_digest(&chain, &s, &mine), mine, "a withdrawal never signs the id an attestation signs");
		assert_ne!(bark::arca::client::withdraw_digest(&chain, &s, &mine), key_proof_digest(&mine), "nor a key proof's digest");
		// A decline names its round: one signed for a round declines no other,
		// and is no withdrawal.
		let round = elements::Txid::from_byte_array([7; 32]);
		let other = elements::Txid::from_byte_array([8; 32]);
		let decline = bark::arca::client::decline_digest(&chain, &s, &mine, &round);
		assert_eq!(decline, server::participations::decline_digest(&chain, &s, &theirs, &round));
		assert_ne!(decline, bark::arca::client::decline_digest(&chain, &s, &mine, &other), "another round, another digest");
		assert_ne!(decline, bark::arca::client::withdraw_digest(&chain, &s, &mine), "a decline is no withdrawal");
		assert_ne!(decline, mine, "nor the attestation's id");
		assert_ne!(key_proof_digest(&mine), mine, "a key proof is not the attestation of a coin");
		ids_seen.push(mine);
	}
	let mut other = order;
	other.credits[3] = key("another credit").x_only_public_key().0.serialize();
	assert_ne!(participation_id(&chain, &s, &ids, &[Wanted::Leaf { asset: a, value: 5_000, template: Template::Order3, owner: k,
		owner_nonce: [3; 32], exit_delay: d, order: Some(other), landing: None, channel: None }], &[], None), ids_seen[2], "an order's credit keys are bound");
	for other in [arca_covenant::Landing { program: [0x2c; 20], ..landing }, arca_covenant::Landing { allowance: 301, ..landing }] {
		assert_ne!(participation_id(&chain, &s, &ids, &[Wanted::Leaf { asset: a, value: 5_000, template: Template::Landing1, owner: k,
			owner_nonce: [3; 32], exit_delay: d, order: None, landing: Some(other), channel: None }], &[], None), ids_seen[3], "a landing is bound");
	}
	// The publication of a resting order binds its credit nonces.
	let mailbox = key("mailbox").x_only_public_key().0;
	assert_ne!(arca_covenant::order::publish_digest(&chain, &s, &ids[0], &[[5; 32]; 4], &mailbox),
		arca_covenant::order::publish_digest(&chain, &s, &ids[0], &[[6; 32]; 4], &mailbox), "the credit nonces are bound");
	// A signed head of the operator's signer's record.
	for (n, h) in [(0u64, [0u8; 32]), (1, [9; 32]), (4_000_000, [0xa5; 32])] {
		assert_eq!(record_head_digest(&chain, n, &h), server::signer::record_head_digest(&chain.genesis_hash(), n, &h));
	}
	assert_ne!(record_head_digest(&chain, 1, &[9; 32]), record_head_digest(&chain, 2, &[9; 32]));
	// An offline-refresh plan's quote request and its cancellation.
	for nonces in [vec![[4u8; 32]], vec![[4; 32], [5; 32]], vec![[6; 32]; 6]] {
		assert_eq!(bark::arca::plan::quote_digest(&chain, &s, &ids[0], &nonces, d), server::plans::quote_digest(&chain, &s, &ids[0], &nonces, d));
	}
	assert_ne!(bark::arca::plan::quote_digest(&chain, &s, &ids[0], &[[4; 32]], d), bark::arca::plan::quote_digest(&chain, &s, &ids[1], &[[4; 32]], d),
		"the coin is bound");
	assert_eq!(bark::arca::plan::cancel_digest(&chain, &s, &[8; 32]), server::plans::cancel_digest(&chain, &s, &[8; 32]));
	assert_ne!(bark::arca::plan::cancel_digest(&chain, &s, &[8; 32]), bark::arca::plan::quote_digest(&chain, &s, &LeafId([8; 32]), &[], d));
}
