//! Sequentia chain types and a JSON-RPC client for `sequentiad`.
//!
//! Sequentia's encoding differs from upstream Elements in two places: an asset
//! issuance carries a denomination byte, and every block header carries the
//! Bitcoin block it is anchored to. The types come from the `rust-elements`
//! that SWK vendors with its `sequentia` feature, re-exported here as
//! [`elements`], so every crate in this workspace encodes them the same way.
//!
//! On top of those types this crate adds what the protocol code needs and
//! upstream lacks: an amount that always names its asset ([`AssetAmount`]),
//! explicit-output helpers ([`TxOutExt`]), the header's anchor
//! ([`BitcoinAnchor`]), and a node client ([`rpc::Client`]). With the
//! `regtest` feature, [`regtest::Regtest`] runs a throwaway anchored chain for
//! tests, and [`lightning::LightningNode`] a SeqLN node on it.

pub extern crate elements;

pub mod platform;
pub mod rpc;
#[cfg(feature = "regtest")]
pub mod regtest;
#[cfg(feature = "regtest")]
pub mod lightning;

pub use elements::{
	AssetId, AssetIssuance, Block, BlockHash, BlockHeader, OutPoint, Script, Transaction, TxIn,
	TxOut, Txid,
};

use elements::confidential::{Asset, Nonce, Value};
use elements::TxOutWitness;

/// An amount of one asset, in the asset's atoms.
///
/// Sequentia has no privileged asset outside staking, so an amount on its own
/// means nothing: every amount in the protocol travels with its asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AssetAmount {
	pub asset: AssetId,
	pub amount: u64,
}

impl AssetAmount {
	pub fn new(asset: AssetId, amount: u64) -> AssetAmount {
		AssetAmount { asset, amount }
	}
}

/// An output with explicit asset and value, and no nonce: the transparent
/// default on Sequentia.
pub fn explicit_txout(value: AssetAmount, script_pubkey: Script) -> TxOut {
	TxOut {
		asset: Asset::Explicit(value.asset),
		value: Value::Explicit(value.amount),
		nonce: Nonce::Null,
		script_pubkey,
		witness: TxOutWitness::default(),
	}
}

/// A fee output: explicit, with an empty script. A Sequentia transaction pays
/// its fee in exactly one asset, through one such output.
pub fn fee_txout(fee: AssetAmount) -> TxOut {
	TxOut::new_fee(fee.amount, fee.asset)
}

/// Explicit-output accessors for [`TxOut`].
pub trait TxOutExt {
	/// The asset, when it is explicit.
	fn explicit_asset(&self) -> Option<AssetId>;
	/// The value, when it is explicit.
	fn explicit_value(&self) -> Option<u64>;
	/// Asset and value, when both are explicit.
	fn asset_amount(&self) -> Option<AssetAmount> {
		Some(AssetAmount::new(self.explicit_asset()?, self.explicit_value()?))
	}
	/// Whether asset, value and nonce are all explicit or empty, so the
	/// output reveals what it carries.
	fn is_explicit(&self) -> bool;
}

impl TxOutExt for TxOut {
	fn explicit_asset(&self) -> Option<AssetId> {
		self.asset.explicit()
	}

	fn explicit_value(&self) -> Option<u64> {
		self.value.explicit()
	}

	fn is_explicit(&self) -> bool {
		self.asset.is_explicit() && self.value.is_explicit() && self.nonce.is_null()
	}
}

/// The Bitcoin block a Sequentia block is anchored to, committed in its header.
///
/// The block hash is a Bitcoin block hash, held in the type `rust-elements`
/// uses for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BitcoinAnchor {
	pub height: u32,
	pub block_hash: BlockHash,
}

/// Access to the Sequentia-specific fields of a block header.
pub trait BlockHeaderExt {
	/// The header's Bitcoin anchor.
	fn bitcoin_anchor(&self) -> BitcoinAnchor;
}

impl BlockHeaderExt for BlockHeader {
	fn bitcoin_anchor(&self) -> BitcoinAnchor {
		// Under the `sequentia` feature every decoded header carries one.
		let (height, block_hash) = self.bitcoin_anchor
			.expect("a Sequentia block header always carries its Bitcoin anchor");
		BitcoinAnchor { height, block_hash }
	}
}

/// The merkle root of `block`'s transactions, by their txids, as a header
/// commits to it (an odd last node paired with itself); `None` for an empty
/// block or a mutated merkle tree with duplicate adjacent hashes at any level
/// (CVE-2012-2459).
pub fn merkle_root(block: &Block) -> Option<elements::TxMerkleNode> {
	use elements::hashes::{sha256d, Hash};
	let mut level: Vec<[u8; 32]> = block.txdata.iter().map(|t| t.txid().to_byte_array()).collect();
	if level.is_empty() {
		return None;
	}
	while level.len() > 1 {
		if level.chunks_exact(2).any(|p| p[0] == p[1]) {
			return None;
		}
		if level.len() % 2 == 1 {
			level.push(*level.last().expect("one at least"));
		}
		level = level.chunks(2).map(|p| {
			let mut b = [0u8; 64];
			b[..32].copy_from_slice(&p[0]);
			b[32..].copy_from_slice(&p[1]);
			sha256d::Hash::hash(&b).to_byte_array()
		}).collect();
	}
	Some(elements::TxMerkleNode::from_byte_array(level[0]))
}

fn serialize_sha256d<T: elements::encode::Encodable>(v: &T) -> [u8; 32] {
	use elements::hashes::{sha256d, Hash};
	let mut eng = sha256d::Hash::engine();
	v.consensus_encode(&mut eng).expect("hashing engine does not fail");
	sha256d::Hash::from_engine(eng).to_byte_array()
}

fn tx_in_witness_hash(w: &elements::TxInWitness) -> [u8; 32] {
	elements::fast_merkle_root(&[
		serialize_sha256d(&w.amount_rangeproof),
		serialize_sha256d(&w.inflation_keys_rangeproof),
		serialize_sha256d(&w.script_witness),
		serialize_sha256d(&w.pegin_witness),
	]).to_byte_array()
}

fn tx_out_witness_hash(w: &elements::TxOutWitness) -> [u8; 32] {
	elements::fast_merkle_root(&[
		serialize_sha256d(&w.surjection_proof),
		serialize_sha256d(&w.rangeproof),
	]).to_byte_array()
}

fn tx_witness_only_hash(tx: &Transaction) -> [u8; 32] {
	let empty_in = elements::TxInWitness::empty();
	let in_leaves: Vec<[u8; 32]> = tx.input.iter().map(|i| {
		if i.previous_output.is_null() {
			tx_in_witness_hash(&empty_in)
		} else {
			tx_in_witness_hash(&i.witness)
		}
	}).collect();
	let hash_in = elements::fast_merkle_root(&in_leaves).to_byte_array();
	let out_leaves: Vec<[u8; 32]> = tx.output.iter().map(|o| tx_out_witness_hash(&o.witness)).collect();
	let hash_out = elements::fast_merkle_root(&out_leaves).to_byte_array();
	elements::fast_merkle_root(&[hash_in, hash_out]).to_byte_array()
}

/// The Elements/Sequentia witness merkle root of `block` (`BlockWitnessMerkleRoot`
/// in `g_con_elementsmode`), using `ComputeFastMerkleRoot` over each transaction's
/// witness-only hash.
pub fn witness_merkle_root(block: &Block) -> [u8; 32] {
	let leaves: Vec<[u8; 32]> = block.txdata.iter().map(tx_witness_only_hash).collect();
	elements::fast_merkle_root(&leaves).to_byte_array()
}

/// Checks the Elements/Sequentia coinbase witness commitment of `block`.
///
/// When the coinbase carries a witness commitment output
/// (`OP_RETURN 0x24 aa21a9ed <32 bytes>`), every transaction's witness data
/// (and the coinbase's 32-byte witness nonce) must match that commitment —
/// stripping all witnesses or altering any witness returns `false`. When no
/// commitment output is present, no transaction may carry witness data
/// (`unexpected-witness` in Sequentia consensus).
pub fn check_witness_commitment(block: &Block) -> bool {
	use elements::hashes::{sha256d, Hash};
	const MAGIC: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
	let Some(coinbase) = block.txdata.first() else {
		return false;
	};
	if !coinbase.is_coinbase() || block.txdata[1..].iter().any(Transaction::is_coinbase) {
		return false;
	}
	if coinbase.input.iter().any(|i| {
		i.witness.amount_rangeproof.is_some()
			|| i.witness.inflation_keys_rangeproof.is_some()
			|| !i.witness.pegin_witness.is_empty()
	}) {
		return false;
	}
	let commit_pos = coinbase.output.iter().rposition(|o| {
		let b = o.script_pubkey.as_bytes();
		b.len() >= 38 && b[..6] == MAGIC
	});
	let Some(pos) = commit_pos else {
		return !block.txdata.iter().any(Transaction::has_witness);
	};
	let Some(cb_in) = coinbase.input.first() else {
		return false;
	};
	if cb_in.witness.script_witness.len() != 1 || cb_in.witness.script_witness[0].len() != 32 {
		return false;
	}
	let witness_root = witness_merkle_root(block);
	let mut buf = [0u8; 64];
	buf[..32].copy_from_slice(&witness_root);
	buf[32..].copy_from_slice(&cb_in.witness.script_witness[0]);
	let computed = sha256d::Hash::hash(&buf).to_byte_array();
	computed == coinbase.output[pos].script_pubkey.as_bytes()[6..38]
}

#[cfg(test)]
mod test {
	use super::*;
	use elements::encode::{deserialize, serialize};
	use elements::hex::FromHex;

	/// Height 2 of an anchored regtest chain (`sequentiad -con_bitcoin_anchor=1`),
	/// anchored to Bitcoin regtest block 10, as the node serialised it.
	/// Decoding and re-encoding give the same bytes, and the hash the node
	/// reported for it.
	#[test]
	fn anchored_header_roundtrip() {
		let hex = "000000a05030bbb8a513d4f480c1d51b7ef8682401d264d5fbddcb34f99207f32fd8a2a0aab0e2451724598471dd4e45f0dca40ca5f4ac62e61957e50925af0859891fcc15f2bf6a020000000a000000a670add9a231fe1aaa24b66a84134eba00b86ac272d7ec049256570e7cac6d06012200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc332604a000000fbee9cea00d8efdc49cfbec328537e0d7032194de6ebf3cf42e5c05bb89a08b100010151";
		let bytes = Vec::<u8>::from_hex(hex).unwrap();
		let header: BlockHeader = deserialize(&bytes).unwrap();
		assert_eq!(serialize(&header), bytes);
		assert_eq!(header.height, 2);
		let anchor = header.bitcoin_anchor();
		assert_eq!(anchor.height, 10);
		assert_eq!(anchor.block_hash.to_string(),
			"066dac7c0e57569204ecd772c26ab800ba4e13846ab624aa1afe31a2d9ad70a6");
		assert_eq!(header.block_hash().to_string(),
			"d52fd45df123c47da71d8ed9ac98fba7c95e92928230d6d941024af852ecd7df");
	}

	#[test]
	fn explicit_outputs() {
		let asset = AssetId::from_slice(&[7; 32]).unwrap();
		let out = explicit_txout(AssetAmount::new(asset, 1000), Script::new());
		assert!(out.is_explicit());
		assert_eq!(out.asset_amount(), Some(AssetAmount::new(asset, 1000)));
		let fee = fee_txout(AssetAmount::new(asset, 5));
		assert!(fee.is_fee());
		assert_eq!(fee.asset_amount(), Some(AssetAmount::new(asset, 5)));
	}

	#[test]
	fn merkle_root_validates_and_rejects_cve_2012_2459_mutations() {
		use elements::hashes::Hash;
		let mk_tx = |tag: u8| Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::null(),
				script_sig: Script::from(vec![0x01, tag]),
				sequence: elements::Sequence::MAX,
				..Default::default()
			}],
			output: vec![TxOut::default()],
		};
		let header = BlockHeader {
			version: 0x20000000,
			prev_blockhash: BlockHash::all_zeros(),
			merkle_root: elements::TxMerkleNode::all_zeros(),
			time: 0,
			height: 1,
			ext: Default::default(),
			bitcoin_anchor: Some((0, BlockHash::all_zeros())),
			pos_witness: None,
		};
		// Empty block has no merkle root.
		assert_eq!(merkle_root(&Block { header: header.clone(), txdata: vec![] }), None);

		let txs: Vec<Transaction> = (1..=6).map(mk_tx).collect();
		// Single tx: merkle root equals its txid.
		let single = Block { header: header.clone(), txdata: vec![txs[0].clone()] };
		assert_eq!(merkle_root(&single), Some(elements::TxMerkleNode::from_byte_array(txs[0].txid().to_byte_array())));

		// Two and three distinct txs produce valid roots.
		assert!(merkle_root(&Block { header: header.clone(), txdata: txs[..2].to_vec() }).is_some());
		let three_root = merkle_root(&Block { header: header.clone(), txdata: txs[..3].to_vec() }).unwrap();
		assert_ne!(three_root, elements::TxMerkleNode::all_zeros());

		// Duplicate leaf pair [0, 0] is rejected.
		assert_eq!(merkle_root(&Block { header: header.clone(), txdata: vec![txs[0].clone(), txs[0].clone()] }), None);

		// CVE-2012-2459 leaf-level duplicated tail [0, 1, 2, 2] would hash to `three_root` without mutation check.
		let mut dup_tail = txs[..3].to_vec();
		dup_tail.push(txs[2].clone());
		assert_eq!(merkle_root(&Block { header: header.clone(), txdata: dup_tail }), None);

		// CVE-2012-2459 internal-level mutation [1, 2, 3, 4, 5, 6, 5, 6] duplicates pair (5, 6).
		assert!(merkle_root(&Block { header: header.clone(), txdata: txs.clone() }).is_some());
		let mut dup_subtree = txs.clone();
		dup_subtree.push(txs[4].clone());
		dup_subtree.push(txs[5].clone());
		assert_eq!(merkle_root(&Block { header, txdata: dup_subtree }), None);
	}

	#[test]
	fn witness_commitment_verifies_and_rejects_stripped_or_altered_witnesses() {
		use elements::hashes::{sha256d, Hash};
		let mut coinbase = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::null(),
				script_sig: Script::from(vec![0x01, 0x01]),
				sequence: elements::Sequence::MAX,
				witness: elements::TxInWitness {
					script_witness: vec![vec![0u8; 32]],
					..Default::default()
				},
				..Default::default()
			}],
			output: vec![TxOut::default()],
		};
		let spend = Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
				script_sig: Script::new(),
				sequence: elements::Sequence::MAX,
				witness: elements::TxInWitness {
					script_witness: vec![vec![0xde, 0xad, 0xbe, 0xef]],
					..Default::default()
				},
				..Default::default()
			}],
			output: vec![TxOut::default()],
		};
		let mut block = Block {
			header: BlockHeader {
				version: 0x20000000,
				prev_blockhash: BlockHash::all_zeros(),
				merkle_root: elements::TxMerkleNode::all_zeros(),
				time: 100,
				height: 1,
				ext: Default::default(),
				bitcoin_anchor: Some((0, BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: vec![coinbase.clone(), spend.clone()],
		};
		// Without a commitment output, witness data is rejected (`unexpected-witness`).
		assert!(!check_witness_commitment(&block));

		// Build a valid Elements witness commitment in coinbase.
		let mut shimmed = block.clone();
		shimmed.txdata[0].output.push(TxOut::default());
		let wroot = witness_merkle_root(&shimmed);
		let mut buf = [0u8; 64];
		buf[..32].copy_from_slice(&wroot);
		buf[32..].copy_from_slice(&[0u8; 32]);
		let commit = sha256d::Hash::hash(&buf).to_byte_array();
		let mut spk = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
		spk.extend_from_slice(&commit);
		coinbase.output.push(TxOut { script_pubkey: Script::from(spk), ..Default::default() });
		block.txdata[0] = coinbase;
		block.header.merkle_root = merkle_root(&block).unwrap();
		assert!(check_witness_commitment(&block));

		// Stripping the spend's witness fails.
		let mut stripped_spend = block.clone();
		stripped_spend.txdata[1].input[0].witness.script_witness.clear();
		assert_eq!(stripped_spend.block_hash(), block.block_hash());
		assert!(!check_witness_commitment(&stripped_spend));

		// Stripping ALL witnesses (including coinbase nonce) fails.
		let mut stripped_all = stripped_spend.clone();
		stripped_all.txdata[0].input[0].witness.script_witness.clear();
		assert_eq!(stripped_all.block_hash(), block.block_hash());
		assert!(!check_witness_commitment(&stripped_all));

		// Altering a single witness byte fails.
		let mut altered = block.clone();
		altered.txdata[1].input[0].witness.script_witness[0][0] ^= 0x01;
		assert_eq!(altered.block_hash(), block.block_hash());
		assert!(!check_witness_commitment(&altered));

		// Non-coinbase txdata[0] or duplicate coinbase in txdata[1..] fails.
		let mut non_cb_first = block.clone();
		non_cb_first.txdata[0].input[0].previous_output = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
		assert!(!check_witness_commitment(&non_cb_first));

		let mut extra_cb = block.clone();
		extra_cb.txdata[1].input[0].previous_output = OutPoint::null();
		assert!(!check_witness_commitment(&extra_cb));
	}

	/// Real anchored regtest block (height 2, 3 transactions: coinbase + 2
	/// P2WPKH spends with ECDSA witnesses) serialised directly by `sequentiad`,
	/// verifying `block_hash`, `merkle_root`, and `check_witness_commitment`
	/// against an independent consensus vector.
	#[test]
	fn real_sequentia_block_merkle_and_witness_commitment() {
		let block_hex = "000000a057bfe0c522f4890c62bd809c58292253c23f6139fc8472cd7abfe60c67b13b6b1ef33dce508470b8f346437e849b1962f154cedf0601e43b8fc7528043b58e1187832f6b02000000050000003c6d61b45f27d57a663c6638bf3cabf2d97cdedd78f35bebaab57d7a7112b667012200204ae81572f06e1b88fd5ced7a1a000945432e83e1551e6f721ee9c00b8cc332604a000000fbee9cea00d8efdc49cfbec328537e0d7032194de6ebf3cf42e5c05bb89a08b100010151030200000001010000000000000000000000000000000000000000000000000000000000000000ffffffff03520101ffffffff0201230f4f5d4b7c6fa845806ee4f67713459e1b69e8e60fcee2e4940c7a0d5de1b201000000000000141400160014118c26ad6e9496d8cef1dd9c2a1729f04b2fbf9d01230f4f5d4b7c6fa845806ee4f67713459e1b69e8e60fcee2e4940c7a0d5de1b201000000000000000000266a24aa21a9edfd0a9e05eb62c1834665c5b75dd8209d8500f6e9ebd12919dcc34b1b9b01efb300000000000001200000000000000000000000000000000000000000000000000000000000000000000000000002000000010107cb4c0e4279dd1e71473aa34f66bad83860017ca76eb82e20a20c9ac713a3820100000000fdffffff0301230f4f5d4b7c6fa845806ee4f67713459e1b69e8e60fcee2e4940c7a0d5de1b2010000000005f5e10000160014a82f6fafba045d66df189bba1c82610edb7d034301230f4f5d4b7c6fa845806ee4f67713459e1b69e8e60fcee2e4940c7a0d5de1b2010000000035a4def600160014e207605898ebf56b9953d2f2edb92c16c17caac201230f4f5d4b7c6fa845806ee4f67713459e1b69e8e60fcee2e4940c7a0d5de1b2010000000000000a0a00000000000000000247304402205d3c4c5b89e374b0a929015df508f7b9fb34fd0328be84b513cbdfbda854473402207eb92daf65607ac393231971e25874d4d2ad7dc1d29a0d1732f46da59feec65e0121038383b7f2f5a647a62ad70d26d7dd85a37e4376eee6e4b569306aee0e2b45f6bc000000000000000200000001010e9e5208468a6f62dc9eeb96f0cba6446913a2c49715a490a332e2f83525be390100000000fdffffff0301230f4f5d4b7c6fa845806ee4f67713459e1b69e8e60fcee2e4940c7a0d5de1b20100000000389fcf76001600143d06d2d009a131340d9104cf478cef9e2d693dce01230f4f5d4b7c6fa845806ee4f67713459e1b69e8e60fcee2e4940c7a0d5de1b2010000000002faf08000160014118c26ad6e9496d8cef1dd9c2a1729f04b2fbf9d01230f4f5d4b7c6fa845806ee4f67713459e1b69e8e60fcee2e4940c7a0d5de1b2010000000000000a0a000001000000000002473044022037b456faebf0ea6a9ea7b5bc4d26ce0b826c8c4e0a19b236ab2acc2038c1b6d90220440f5003765c520c0cb58ef446859eb109e729a48f61fbc5cdaf6c01f31b5ced01210255199abcdd869847987ce4a7209c2752a4e58a8131e7ff6249e85a65b06e0e0c00000000000000";
		let bytes = Vec::<u8>::from_hex(block_hex).unwrap();
		let block: Block = deserialize(&bytes).unwrap();
		assert_eq!(block.header.height, 2);
		assert_eq!(block.txdata.len(), 3);
		assert_eq!(
			block.block_hash().to_string(),
			"7624ceb803e056fb18e409b09984b1218a96db8b990e20907f6469686867a8df",
		);
		assert_eq!(
			merkle_root(&block).unwrap().to_string(),
			"118eb5438052c78f3be40106dfce54f162199b847e4346f3b8708450ce3df31e",
		);
		assert_eq!(merkle_root(&block), Some(block.header.merkle_root));
		assert!(check_witness_commitment(&block));

		// Stripping one spend's witness or all witnesses fails.
		let mut stripped_one = block.clone();
		stripped_one.txdata[2].input[0].witness.script_witness.clear();
		assert!(!check_witness_commitment(&stripped_one));

		let mut stripped_all = stripped_one.clone();
		stripped_all.txdata[1].input[0].witness.script_witness.clear();
		stripped_all.txdata[0].input[0].witness.script_witness.clear();
		assert!(!check_witness_commitment(&stripped_all));

		// Flipping a witness bit fails.
		let mut altered = block.clone();
		altered.txdata[1].input[0].witness.script_witness[0][0] ^= 0x01;
		assert!(!check_witness_commitment(&altered));

		// CVE-2012-2459 duplicated tail [cb, tx1, tx2, tx2] is refused.
		let mut mutated = block;
		let tail = mutated.txdata[2].clone();
		mutated.txdata.push(tail);
		assert_eq!(merkle_root(&mutated), None);
	}
}
