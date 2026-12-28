//! The chain: what the server asks the node, and the finality service that
//! follows it.
//!
//! [`ChainSource`] is everything the server reads from or sends to the chain,
//! answered by a `sequentiad` ([`NodeSource`]). [`finality::FinalityService`]
//! follows the node's active chain into the database, scans each block for
//! what the server watches, and is the one answer to "is this final".

use std::collections::BTreeMap;
use std::str::FromStr;

use elements::hashes::Hash;
use elements::{AssetId, BlockHash, OutPoint, Transaction, Txid};
use serde_json::{json, Value};

use sequentia_ext::rpc::{Client, Error as RpcError, HeaderFinality};
use sequentia_ext::{BitcoinAnchor, BlockHeaderExt};

pub mod finality;

pub use finality::{
	drain, Certification, ChainEvent, Drained, Finality, FinalityConfig, FinalityService, Progress, SteadyFinalHorizon,
};

/// Why the chain could not be read or did not accept something.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ChainError {
	#[error("the node: {0}")]
	Node(String),
	/// The node refused a transaction or a call, with its reason.
	#[error("the node refused it: {0}")]
	Refused(String),
	#[error("the node's answer is not what was expected: {0}")]
	Answer(String),
}

impl From<RpcError> for ChainError {
	fn from(e: RpcError) -> ChainError {
		match e {
			RpcError::Rpc { message, .. } => ChainError::Refused(message),
			other => ChainError::Node(other.to_string()),
		}
	}
}

/// What the finality service needs to know of one block header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderInfo {
	pub hash: BlockHash,
	pub height: u64,
	/// `None` for the genesis block.
	pub prev: Option<BlockHash>,
	/// The Bitcoin block the header commits to.
	pub anchor: BitcoinAnchor,
	pub median_time: u64,
	/// This block's PoS verdict. `None` on a chain with no committee.
	pub certified: Option<bool>,
}

impl HeaderInfo {
	fn from_rpc(hash: BlockHash, anchor: BitcoinAnchor, v: &Value) -> Result<(Self, HeaderFinality), ChainError> {
		let height = v["height"].as_u64().ok_or_else(|| ChainError::Answer(format!("no height in header {}", hash)))?;
		let prev = match v["previousblockhash"].as_str() {
			Some(s) => Some(BlockHash::from_str(s).map_err(|e| ChainError::Answer(e.to_string()))?),
			None => None,
		};
		let median_time = v["mediantime"].as_u64().ok_or_else(|| ChainError::Answer("no median time".into()))?;
		let proof = HeaderFinality::from_header(v);
		let header = HeaderInfo {
			hash, height, prev, anchor, median_time,
			certified: proof.certified(),
		};
		Ok((header, proof))
	}
}

/// The node's check of its tip's anchor against the parent chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorStatus {
	/// Whether the node validates anchors against the parent chain at all.
	pub validated: bool,
	/// `ok` when the tip's anchor is in the parent's active chain; otherwise
	/// the node's word for what is wrong (`stale`, `not_found`, ...).
	pub status: String,
}

impl AnchorStatus {
	pub fn ok(&self) -> bool {
		self.validated && self.status == "ok"
	}
}

/// A supervised asset as the node's freeze registry holds it now
/// (`getsupervisedassets`): an asset whose issuer can freeze holdings by
/// consensus rule, committed in its id at issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisedAsset {
	pub asset: AssetId,
	/// Whether a pause record freezes every single-owner holding of it now.
	pub paused: bool,
}

/// Whether one script is frozen for one supervised asset, as the node's
/// registry holds it at its tip (`isassetfrozen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FreezeStatus {
	/// A freeze record names the script, or the asset is paused.
	pub frozen: bool,
	/// The asset is paused.
	pub paused: bool,
	/// The node's hash of the script (`targethash`), as a freeze record
	/// names it and `getassetfreezes` lists it.
	pub target: Option<[u8; 32]>,
}

/// A `targethash` as the node prints it, as bytes in that order.
fn target_of(v: &Value) -> Option<[u8; 32]> {
	let s = v.as_str()?;
	if s.len() != 64 {
		return None;
	}
	let mut out = [0u8; 32];
	for (i, b) in out.iter_mut().enumerate() {
		*b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
	}
	Some(out)
}

/// Finality health of the active chain at its tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinalitySteady {
	/// A legacy chain without explicit finality proofs.
	Legacy,
	/// An explicit-finality chain whose active tip reports a standing anchor
	/// path, an operational chain, and no unresolved conflict.
	Explicit,
	/// An explicit-finality chain with an unresolved conflict, a non-standing
	/// anchor path, an unoperational chain, or an inactive tip: fail closed.
	Unsteady,
}

/// Everything the server reads from, or sends to, the chain. Calls block; the
/// async code runs them on the blocking pool.
pub trait ChainSource: Send + Sync + 'static {
	/// The node's active tip.
	fn tip(&self) -> Result<BlockHash, ChainError>;
	fn header(&self, hash: &BlockHash) -> Result<HeaderInfo, ChainError>;
	/// The header and the kind of proof it carries, for the chain follower.
	fn header_with_finality(&self, hash: &BlockHash) -> Result<(HeaderInfo, HeaderFinality), ChainError> {
		let header = self.header(hash)?;
		let proof = HeaderFinality::Legacy(header.certified);
		Ok((header, proof))
	}
	/// Read the current proof without fetching the raw header again.
	fn header_finality(&self, hash: &BlockHash) -> Result<HeaderFinality, ChainError> {
		Ok(self.header_with_finality(hash)?.1)
	}
	/// Finality health at the active chain tip. Defaults to failing closed
	/// (`Unsteady`) on explicit-finality chains unless overridden.
	fn tip_finality_steady(&self, hash: &BlockHash) -> Result<FinalitySteady, ChainError> {
		match self.header_finality(hash)? {
			HeaderFinality::Legacy(_) => Ok(FinalitySteady::Legacy),
			HeaderFinality::Explicit { .. } => Ok(FinalitySteady::Unsteady),
		}
	}
	/// Current `anchordepth` of an active-chain block that still carries a
	/// standing explicit-finality proof (`posfinal == true`, `anchordepth >= 1`),
	/// or `None` if missing, inactive, legacy, or no longer standing/final.
	/// Defaults to failing closed (`None`) unless overridden.
	fn explicit_final_ref_depth(&self, _hash: &BlockHash) -> Result<Option<u64>, ChainError> {
		Ok(None)
	}
	/// Read the header finality proof at `hash` and whether the node reports a
	/// node-global non-operational finality state (`peers_synced == false`,
	/// `escapestall == true`, or `anchorstatus == "standing"` with
	/// `chain_operational == false`) under which no explicit-finality block can
	/// be finalized. Defaults to `(header_finality(hash)?, false)` unless
	/// overridden.
	fn header_finality_at_tip(&self, hash: &BlockHash) -> Result<(HeaderFinality, bool), ChainError> {
		Ok((self.header_finality(hash)?, false))
	}
	/// Read the current proofs for `hashes`, in the same order.
	fn header_finalities(&self, hashes: &[BlockHash]) -> Result<Vec<HeaderFinality>, ChainError> {
		hashes.iter().map(|h| self.header_finality(h)).collect()
	}
	/// The block's transactions, in order.
	fn block_txs(&self, hash: &BlockHash) -> Result<Vec<Transaction>, ChainError>;
	/// The block the node says holds `txid`, if any. The caller checks it
	/// against the chain it follows.
	fn tx_block(&self, txid: &Txid) -> Result<Option<BlockHash>, ChainError>;
	fn anchor_status(&self) -> Result<AnchorStatus, ChainError>;
	/// The txids in the node's mempool.
	fn mempool(&self) -> Result<Vec<Txid>, ChainError>;
	/// A transaction from the mempool or the chain, if the node has it.
	fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, ChainError>;
	/// Broadcasts `tx`. A transaction the node already holds is not an error.
	fn broadcast(&self, tx: &Transaction) -> Result<Txid, ChainError>;
	/// The chain's genesis block hash.
	fn genesis(&self) -> Result<BlockHash, ChainError>;
	/// The chain's name as the node gives it (`getblockchaininfo`'s
	/// `chain`), where the source knows it.
	fn chain_name(&self) -> Result<Option<String>, ChainError> {
		Ok(None)
	}
	/// The node's fee whitelist, now: each accepted fee asset and its rate, in
	/// reference units per 10^8 atoms of the asset. An asset not listed is not
	/// accepted for fees by this node.
	fn fee_rates(&self) -> Result<BTreeMap<AssetId, u64>, ChainError>;
	/// The node's relay floor, in reference units per 1,000 vbytes.
	fn relay_floor_per_kvb(&self) -> Result<u64, ChainError>;
	/// Whether the node would accept `tx` into its mempool now, and if not,
	/// why; and its virtual size.
	fn test_accept(&self, tx: &Transaction) -> Result<(bool, Option<String>, Option<u64>), ChainError>;
	/// Whether `outpoint` is an unspent output of the active chain, or, with
	/// `mempool`, of the mempool and spent by nothing in it: its
	/// confirmations (0 in the mempool), or `None` when it is spent or does
	/// not exist.
	fn unspent(&self, outpoint: &OutPoint, mempool: bool) -> Result<Option<u64>, ChainError>;
	/// Batched [`Self::unspent`] for `outpoints`, returning results in the
	/// same order.
	fn unspent_batch(&self, outpoints: &[OutPoint], mempool: bool) -> Result<Vec<Option<u64>>, ChainError> {
		outpoints.iter().map(|op| self.unspent(op, mempool)).collect()
	}
	/// Whether each transaction in `txids` is currently confirmed in a block
	/// on the active chain, in the same order.
	fn confirmed_txs(&self, txids: &[Txid]) -> Result<Vec<bool>, ChainError> {
		txids.iter().map(|t| Ok(self.tx_block(t)?.is_some())).collect()
	}
	/// Every supervised asset the node's registry holds now. A source that
	/// knows of none answers none.
	fn supervised_assets(&self) -> Result<Vec<SupervisedAsset>, ChainError> {
		Ok(vec![])
	}
	/// Whether `script` is frozen for the supervised `asset` at the node's
	/// tip. Asked only of a single-owner script (a landing's P2WPKH): for an
	/// Arca script the node's answer says frozen once the script is named or
	/// the asset paused, although its script-path spends confirm.
	fn freeze_status(&self, _asset: &AssetId, _script: &elements::Script) -> Result<FreezeStatus, ChainError> {
		Ok(FreezeStatus::default())
	}
	/// Every script a freeze record of the supervised `asset` names now, by
	/// the node's hash of it (`getassetfreezes`).
	fn asset_freezes(&self, _asset: &AssetId) -> Result<Vec<[u8; 32]>, ChainError> {
		Ok(vec![])
	}
}

/// A `sequentiad` reached over JSON-RPC. It must run with `-txindex`, and with
/// `-validateanchor`: a node that does not check its anchors has no notion of
/// finality.
pub struct NodeSource {
	client: Client,
}

impl NodeSource {
	pub fn new(client: Client) -> NodeSource {
		NodeSource { client }
	}

	pub fn client(&self) -> &Client {
		&self.client
	}
}

/// Maximum number of `getblockheader` calls per JSON-RPC batch request.
const HEADER_FINALITY_BATCH: usize = 200;

/// Whether a node's error message means "no such transaction".
fn is_not_found(e: &RpcError) -> bool {
	matches!(e, RpcError::Rpc { code: -5, .. })
}

impl ChainSource for NodeSource {
	fn tip(&self) -> Result<BlockHash, ChainError> {
		Ok(self.client.best_block_hash()?)
	}

	fn header(&self, hash: &BlockHash) -> Result<HeaderInfo, ChainError> {
		Ok(self.header_with_finality(hash)?.0)
	}

	fn header_finality(&self, hash: &BlockHash) -> Result<HeaderFinality, ChainError> {
		let v: Value = self.client.call("getblockheader", &[json!(hash.to_string()), json!(true)])?;
		if !v.is_object() {
			return Err(ChainError::Answer(format!("getblockheader {} gave no header object", hash)));
		}
		Ok(HeaderFinality::from_header(&v))
	}

	fn tip_finality_steady(&self, hash: &BlockHash) -> Result<FinalitySteady, ChainError> {
		let v: Value = self.client.call("getblockheader", &[json!(hash.to_string()), json!(true)])?;
		if !v.is_object() {
			return Err(ChainError::Answer(format!("getblockheader {} gave no header object", hash)));
		}
		if v["posfinal"].is_null() {
			return Ok(FinalitySteady::Legacy);
		}
		let standing = v["confirmations"].as_i64() == Some(1)
			&& v["anchorstatus"].as_str() == Some("standing")
			&& v["unresolvedconflict"].as_bool() == Some(false)
			&& v["chain_operational"].as_bool() == Some(true);
		Ok(if standing { FinalitySteady::Explicit } else { FinalitySteady::Unsteady })
	}

	fn explicit_final_ref_depth(&self, hash: &BlockHash) -> Result<Option<u64>, ChainError> {
		let v: Value = match self.client.call("getblockheader", &[json!(hash.to_string()), json!(true)]) {
			Ok(v) => v,
			Err(e) if is_not_found(&e) => return Ok(None),
			Err(e) => return Err(e.into()),
		};
		if !v.is_object() {
			return Err(ChainError::Answer(format!("getblockheader {} gave no header object", hash)));
		}
		if !v["confirmations"].as_i64().is_some_and(|c| c >= 1) {
			return Ok(None);
		}
		match HeaderFinality::from_header(&v) {
			HeaderFinality::Explicit { finalized: true, anchor_depth: Some(d) } if d >= 1 => Ok(Some(d as u64)),
			_ => Ok(None),
		}
	}

	fn header_finality_at_tip(&self, hash: &BlockHash) -> Result<(HeaderFinality, bool), ChainError> {
		let v: Value = self.client.call("getblockheader", &[json!(hash.to_string()), json!(true)])?;
		if !v.is_object() {
			return Err(ChainError::Answer(format!("getblockheader {} gave no header object", hash)));
		}
		let proof = HeaderFinality::from_header(&v);
		let node_unoperational = matches!(proof, HeaderFinality::Explicit { finalized: false, .. })
			&& (v["peers_synced"].as_bool() == Some(false)
				|| v["escapestall"].as_bool() == Some(true)
				|| (v["anchorstatus"].as_str() == Some("standing")
					&& v["chain_operational"].as_bool() == Some(false)));
		Ok((proof, node_unoperational))
	}

	fn header_finalities(&self, hashes: &[BlockHash]) -> Result<Vec<HeaderFinality>, ChainError> {
		if hashes.is_empty() {
			return Ok(vec![]);
		}
		if hashes.len() == 1 {
			return Ok(vec![self.header_finality(&hashes[0])?]);
		}
		let mut out = Vec::with_capacity(hashes.len());
		for chunk in hashes.chunks(HEADER_FINALITY_BATCH) {
			if chunk.len() == 1 {
				out.push(self.header_finality(&chunk[0])?);
				continue;
			}
			let calls: Vec<(String, Vec<Value>)> = chunk.iter()
				.map(|h| ("getblockheader".to_string(), vec![json!(h.to_string()), json!(true)]))
				.collect();
			match self.client.batch(&calls) {
				Ok(replies) => {
					for (hash, reply) in chunk.iter().zip(replies) {
						let v = reply?;
						if !v.is_object() {
							return Err(ChainError::Answer(format!("getblockheader {} gave no header object", hash)));
						}
						out.push(HeaderFinality::from_header(&v));
					}
				},
				// A proxy that refuses JSON-RPC batch arrays answers with a non-list
				// or HTTP error; fall back to individual calls for this chunk.
				Err(RpcError::Http { .. }) => {
					for hash in chunk {
						out.push(self.header_finality(hash)?);
					}
				},
				Err(e) => return Err(e.into()),
			}
		}
		Ok(out)
	}

	fn header_with_finality(&self, hash: &BlockHash) -> Result<(HeaderInfo, HeaderFinality), ChainError> {
		let raw = self.client.block_header(hash)?;
		let v: Value = self.client.call("getblockheader", &[json!(hash.to_string()), json!(true)])?;
		HeaderInfo::from_rpc(*hash, raw.bitcoin_anchor(), &v)
	}

	fn block_txs(&self, hash: &BlockHash) -> Result<Vec<Transaction>, ChainError> {
		Ok(self.client.block(hash)?.txdata)
	}

	fn tx_block(&self, txid: &Txid) -> Result<Option<BlockHash>, ChainError> {
		match self.client.call::<Value>("getrawtransaction", &[json!(txid.to_string()), json!(true)]) {
			Ok(v) => match v["blockhash"].as_str() {
				Some(s) => Ok(Some(BlockHash::from_str(s).map_err(|e| ChainError::Answer(e.to_string()))?)),
				None => Ok(None),
			},
			Err(e) if is_not_found(&e) => Ok(None),
			Err(e) => Err(e.into()),
		}
	}

	fn anchor_status(&self) -> Result<AnchorStatus, ChainError> {
		let v: Value = self.client.call("getanchorstatus", &[])?;
		Ok(AnchorStatus {
			validated: v["validateanchor"].as_bool().unwrap_or(false),
			status: v["anchorstatus"].as_str().unwrap_or("").to_string(),
		})
	}

	fn mempool(&self) -> Result<Vec<Txid>, ChainError> {
		let ids: Vec<String> = self.client.call("getrawmempool", &[])?;
		ids.iter().map(|s| Txid::from_str(s).map_err(|e| ChainError::Answer(e.to_string()))).collect()
	}

	fn transaction(&self, txid: &Txid) -> Result<Option<Transaction>, ChainError> {
		match self.client.raw_transaction(txid) {
			Ok(tx) => Ok(Some(tx)),
			Err(e) if is_not_found(&e) => Ok(None),
			Err(e) => Err(e.into()),
		}
	}

	fn broadcast(&self, tx: &Transaction) -> Result<Txid, ChainError> {
		match self.client.send_raw_transaction(tx) {
			Ok(txid) => Ok(txid),
			// Already in the mempool, or already confirmed: the transaction
			// is where broadcasting would put it.
			Err(RpcError::Rpc { message, .. }) if message.contains("txn-already-in-mempool")
				|| message.contains("txn-already-known")
				|| message.contains("already in utxo set")
				|| message.contains("already in block chain") => Ok(tx.txid()),
			Err(e) => Err(e.into()),
		}
	}

	fn genesis(&self) -> Result<BlockHash, ChainError> {
		Ok(self.client.genesis_hash()?)
	}

	fn chain_name(&self) -> Result<Option<String>, ChainError> {
		Ok(Some(self.client.blockchain_info()?.chain))
	}

	fn fee_rates(&self) -> Result<BTreeMap<AssetId, u64>, ChainError> {
		Ok(self.client.fee_exchange_rates()?)
	}

	fn relay_floor_per_kvb(&self) -> Result<u64, ChainError> {
		// The node reports it in whole reference units per kvB, as a decimal.
		let v: Value = self.client.call("getmempoolinfo", &[])?;
		let units = v["minrelaytxfee"].as_f64().ok_or_else(|| ChainError::Answer("no minrelaytxfee".into()))?;
		Ok((units * 100_000_000.0).round() as u64)
	}

	fn test_accept(&self, tx: &Transaction) -> Result<(bool, Option<String>, Option<u64>), ChainError> {
		let r = self.client.test_mempool_accept(&[tx])?.into_iter().next()
			.ok_or_else(|| ChainError::Answer("testmempoolaccept returned nothing".into()))?;
		Ok((r.allowed, r.reject_reason, r.vsize))
	}

	fn unspent(&self, outpoint: &OutPoint, mempool: bool) -> Result<Option<u64>, ChainError> {
		let v: Value = self.client.call("gettxout", &[json!(outpoint.txid.to_string()), json!(outpoint.vout), json!(mempool)])?;
		if v.is_null() {
			return Ok(None);
		}
		Ok(Some(v["confirmations"].as_u64().ok_or_else(|| ChainError::Answer("gettxout gave no confirmations".into()))?))
	}

	fn unspent_batch(&self, outpoints: &[OutPoint], mempool: bool) -> Result<Vec<Option<u64>>, ChainError> {
		if outpoints.is_empty() {
			return Ok(vec![]);
		}
		if outpoints.len() == 1 {
			return Ok(vec![self.unspent(&outpoints[0], mempool)?]);
		}
		let mut out = Vec::with_capacity(outpoints.len());
		for chunk in outpoints.chunks(HEADER_FINALITY_BATCH) {
			if chunk.len() == 1 {
				out.push(self.unspent(&chunk[0], mempool)?);
				continue;
			}
			let calls: Vec<(String, Vec<Value>)> = chunk.iter()
				.map(|op| ("gettxout".to_string(), vec![json!(op.txid.to_string()), json!(op.vout), json!(mempool)]))
				.collect();
			match self.client.batch(&calls) {
				Ok(replies) => {
					if replies.len() != chunk.len() {
						return Err(ChainError::Answer(format!(
							"gettxout batch returned {} entries for {} outpoints",
							replies.len(), chunk.len(),
						)));
					}
					for reply in replies {
						let v = reply?;
						if v.is_null() {
							out.push(None);
						} else {
							let confs = v["confirmations"].as_u64()
								.ok_or_else(|| ChainError::Answer("gettxout gave no confirmations".into()))?;
							out.push(Some(confs));
						}
					}
				},
				Err(RpcError::Http { .. }) => {
					for op in chunk {
						out.push(self.unspent(op, mempool)?);
					}
				},
				Err(e) => return Err(e.into()),
			}
		}
		Ok(out)
	}

	fn confirmed_txs(&self, txids: &[Txid]) -> Result<Vec<bool>, ChainError> {
		const CONFIRMED_TX_BATCH: usize = 32;
		fn tx_confirmed(client: &Client, txid: &Txid) -> Result<bool, ChainError> {
			match client.call::<Value>("getrawtransaction", &[json!(txid.to_string()), json!(true)]) {
				Ok(v) => {
					if !v.is_object() {
						return Err(ChainError::Answer(format!("getrawtransaction {} gave no object", txid)));
					}
					Ok(v["blockhash"].is_string() && v["confirmations"].as_u64().is_some_and(|c| c >= 1))
				},
				Err(e) if is_not_found(&e) => Ok(false),
				Err(e) => Err(e.into()),
			}
		}
		if txids.is_empty() {
			return Ok(vec![]);
		}
		if txids.len() == 1 {
			return Ok(vec![tx_confirmed(&self.client, &txids[0])?]);
		}
		let mut out = Vec::with_capacity(txids.len());
		for chunk in txids.chunks(CONFIRMED_TX_BATCH) {
			if chunk.len() == 1 {
				out.push(tx_confirmed(&self.client, &chunk[0])?);
				continue;
			}
			let calls: Vec<(String, Vec<Value>)> = chunk.iter()
				.map(|t| ("getrawtransaction".to_string(), vec![json!(t.to_string()), json!(true)]))
				.collect();
			match self.client.batch(&calls) {
				Ok(replies) => {
					if replies.len() != chunk.len() {
						return Err(ChainError::Answer(format!(
							"getrawtransaction batch returned {} entries for {} transactions",
							replies.len(), chunk.len(),
						)));
					}
					for (txid, reply) in chunk.iter().zip(replies) {
						match reply {
							Ok(v) => {
								if !v.is_object() {
									return Err(ChainError::Answer(format!("getrawtransaction {} gave no object", txid)));
								}
								out.push(v["blockhash"].is_string() && v["confirmations"].as_u64().is_some_and(|c| c >= 1));
							},
							Err(e) if is_not_found(&e) => out.push(false),
							Err(e) => return Err(e.into()),
						}
					}
				},
				Err(RpcError::Http { .. }) => {
					for txid in chunk {
						out.push(tx_confirmed(&self.client, txid)?);
					}
				},
				Err(e) => return Err(e.into()),
			}
		}
		Ok(out)
	}

	fn supervised_assets(&self) -> Result<Vec<SupervisedAsset>, ChainError> {
		let v: Value = self.client.call("getsupervisedassets", &[])?;
		let list = v.as_array().ok_or_else(|| ChainError::Answer("getsupervisedassets gave no list".into()))?;
		list.iter().map(|a| Ok(SupervisedAsset {
			asset: a["asset"].as_str().and_then(|s| AssetId::from_str(s).ok())
				.ok_or_else(|| ChainError::Answer("getsupervisedassets: an entry without an asset".into()))?,
			paused: a["paused"].as_bool().unwrap_or(false),
		})).collect()
	}

	fn freeze_status(&self, asset: &AssetId, script: &elements::Script) -> Result<FreezeStatus, ChainError> {
		let hex: String = script.as_bytes().iter().map(|b| format!("{:02x}", b)).collect();
		let v: Value = self.client.call("isassetfrozen", &[json!(asset.to_string()), json!(hex)])?;
		Ok(FreezeStatus {
			frozen: v["frozen"].as_bool().ok_or_else(|| ChainError::Answer("isassetfrozen gave no answer".into()))?,
			paused: v["paused"].as_bool().unwrap_or(false),
			target: Some(target_of(&v["targethash"]).ok_or_else(|| ChainError::Answer("isassetfrozen gave no targethash".into()))?),
		})
	}

	fn asset_freezes(&self, asset: &AssetId) -> Result<Vec<[u8; 32]>, ChainError> {
		let v: Value = self.client.call("getassetfreezes", &[json!(asset.to_string())])?;
		let list = v.as_array().ok_or_else(|| ChainError::Answer("getassetfreezes gave no list".into()))?;
		list.iter().map(|f| target_of(&f["targethash"]).ok_or_else(|| ChainError::Answer("getassetfreezes: an entry without a \
			targethash".into()))).collect()
	}
}

/// A block hash, or a txid, as the database stores it: internal byte order.
pub fn hash_bytes<H: Hash<Bytes = [u8; 32]>>(h: &H) -> [u8; 32] {
	h.to_byte_array()
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn posfinal_requires_the_blocks_own_standing_proof() {
		let hash = BlockHash::all_zeros();
		let anchor = BitcoinAnchor { height: 10, block_hash: hash };
		let check = |v: &Value| {
			let mut v = v.clone();
			v["height"] = json!(42);
			v["mediantime"] = json!(123);
			HeaderInfo::from_rpc(hash, anchor, &v).unwrap().0.certified
		};
		assert_eq!(check(&json!({"poscertified": true})), Some(true));
		assert_eq!(check(&json!({"poscertified": true, "posfinal": null})), Some(true));
		assert_eq!(check(&json!({"poscertified": false})), Some(false));
		assert_eq!(check(&json!({})), None);
		let mut header = json!({
			"poscertified": false, "posfinal": false, "anchorstatus": "standing",
			"unresolvedconflict": false, "chain_operational": true, "anchordepth": 1
		});
		assert_eq!(check(&header), Some(false));
		header["posfinal"] = json!(true);
		assert_eq!(check(&header), Some(true));
		header["poscertified"] = json!(true);
		for (field, bad) in [
			("posfinal", json!(false)),
			("chain_operational", json!(false)),
			("unresolvedconflict", json!(true)),
			("anchorstatus", json!("undecided")),
			("anchorstatus", json!("replaced")),
		] {
			let mut v = header.clone();
			v[field] = bad;
			assert_eq!(check(&v), Some(false), "{}", v);
			v[field] = json!(1);
			assert_eq!(check(&v), Some(false), "{}", v);
			if field != "posfinal" {
				v.as_object_mut().unwrap().remove(field);
				assert_eq!(check(&v), Some(false), "{}", v);
			}
		}
	}

	#[test]
	fn posfinal_depth_is_bounded_by_both_sources() {
		let mut v = json!({
			"posfinal": true, "anchorstatus": "standing", "chain_operational": true, "unresolvedconflict": false
		});
		assert_eq!(HeaderFinality::from_header(&v).depth(3), None);
		assert_eq!(HeaderFinality::from_header(&json!({"poscertified": true})).depth(3), Some(3));
		v["anchordepth"] = json!(2);
		assert_eq!(HeaderFinality::from_header(&v).depth(3), Some(2));
		assert_eq!(HeaderFinality::from_header(&v).depth(1), Some(1));
		for bad in [json!(-1), json!(0), json!("2"), json!(true), json!(1.5), Value::Null] {
			v["anchordepth"] = bad;
			let proof = HeaderFinality::from_header(&v);
			assert_eq!(proof.certified(), Some(false));
			assert_eq!(proof.depth(3), None);
		}
	}

	fn spawn_mock_rpc_with_status<F>(expected_requests: usize, handler: F) -> (String, std::thread::JoinHandle<usize>)
	where
		F: Fn(Value) -> (u16, Value) + Send + 'static,
	{
		use std::io::{BufRead, BufReader, Read, Write};
		use std::net::TcpListener;

		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let addr = listener.local_addr().unwrap();
		let handle = std::thread::spawn(move || {
			let mut count = 0;
			for _ in 0..expected_requests {
				let (mut stream, _) = listener.accept().unwrap();
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut content_length = 0usize;
				loop {
					let mut line = String::new();
					reader.read_line(&mut line).unwrap();
					if line == "\r\n" || line.is_empty() {
						break;
					}
					if let Some((k, v)) = line.split_once(':') {
						if k.eq_ignore_ascii_case("content-length") {
							content_length = v.trim().parse().unwrap();
						}
					}
				}
				let mut body = vec![0u8; content_length];
				reader.read_exact(&mut body).unwrap();
				let req: Value = serde_json::from_slice(&body).unwrap();
				let (status, resp_val) = handler(req);
				let resp = resp_val.to_string();
				let reason = if status == 200 { "OK" } else { "Bad Request" };
				write!(
					stream,
					"HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
					status,
					reason,
					resp.len(),
					resp,
				).unwrap();
				stream.flush().unwrap();
				count += 1;
			}
			count
		});
		(format!("http://{}/", addr), handle)
	}

	fn spawn_mock_rpc<F>(expected_requests: usize, handler: F) -> (String, std::thread::JoinHandle<usize>)
	where
		F: Fn(Value) -> Value + Send + 'static,
	{
		spawn_mock_rpc_with_status(expected_requests, move |req| (200, handler(req)))
	}

	fn fake_hash(n: u32) -> BlockHash {
		let mut b = [0u8; 32];
		b[..4].copy_from_slice(&n.to_le_bytes());
		BlockHash::from_byte_array(b)
	}

	#[test]
	fn node_source_header_finalities_batches_reorders_chunks_and_surfaces_errors() {
		use sequentia_ext::rpc::Auth;

		// Empty batch makes zero HTTP requests.
		let empty_source = NodeSource::new(Client::new("http://127.0.0.1:1/", Auth::UserPass("u".into(), "p".into())));
		assert!(empty_source.header_finalities(&[]).unwrap().is_empty());

		// Multi-hash batch with out-of-order response IDs.
		let h0 = fake_hash(10);
		let h1 = fake_hash(11);
		let h2 = fake_hash(12);
		let (url, handle) = spawn_mock_rpc(1, move |req| {
			let arr = req.as_array().expect("batch array");
			assert_eq!(arr.len(), 3);
			for item in arr {
				assert_eq!(item["method"], "getblockheader");
				assert_eq!(item["params"][1], json!(true));
			}
			// Return replies out of order: id 2, id 0, id 1.
			json!([
				{
					"id": 2,
					"result": {
						"posfinal": true, "anchorstatus": "standing",
						"unresolvedconflict": false, "chain_operational": true, "anchordepth": 4
					},
					"error": null
				},
				{
					"id": 0,
					"result": {"poscertified": true},
					"error": null
				},
				{
					"id": 1,
					"result": {
						"posfinal": false, "anchorstatus": "standing",
						"unresolvedconflict": false, "chain_operational": true, "anchordepth": 2
					},
					"error": null
				}
			])
		});
		let source = NodeSource::new(Client::new(url, Auth::UserPass("u".into(), "p".into())));
		let proofs = source.header_finalities(&[h0, h1, h2]).unwrap();
		assert_eq!(handle.join().unwrap(), 1);
		assert_eq!(proofs, vec![
			HeaderFinality::Legacy(Some(true)),
			HeaderFinality::Explicit { finalized: false, anchor_depth: Some(2) },
			HeaderFinality::Explicit { finalized: true, anchor_depth: Some(4) },
		]);

		// Chunking splits > HEADER_FINALITY_BATCH hashes across two HTTP requests.
		let many: Vec<BlockHash> = (0..(HEADER_FINALITY_BATCH + 3) as u32).map(fake_hash).collect();
		let (url, handle) = spawn_mock_rpc(2, |req| {
			let arr = req.as_array().expect("batch array");
			let replies: Vec<Value> = arr.iter().rev().map(|item| {
				let id = item["id"].as_u64().unwrap();
				json!({
					"id": id,
					"result": {
						"posfinal": true, "anchorstatus": "standing",
						"unresolvedconflict": false, "chain_operational": true,
						"anchordepth": (id + 1) as i64
					},
					"error": null
				})
			}).collect();
			Value::Array(replies)
		});
		let source = NodeSource::new(Client::new(url, Auth::UserPass("u".into(), "p".into())));
		let proofs = source.header_finalities(&many).unwrap();
		assert_eq!(handle.join().unwrap(), 2);
		assert_eq!(proofs.len(), HEADER_FINALITY_BATCH + 3);
		assert_eq!(proofs[0], HeaderFinality::Explicit { finalized: true, anchor_depth: Some(1) });
		assert_eq!(proofs[HEADER_FINALITY_BATCH - 1], HeaderFinality::Explicit { finalized: true, anchor_depth: Some(HEADER_FINALITY_BATCH as i64) });
		assert_eq!(proofs[HEADER_FINALITY_BATCH], HeaderFinality::Explicit { finalized: true, anchor_depth: Some(1) });
		assert_eq!(proofs[HEADER_FINALITY_BATCH + 2], HeaderFinality::Explicit { finalized: true, anchor_depth: Some(3) });

		// Per-item RPC error fails the call cleanly.
		let (url, handle) = spawn_mock_rpc(1, |_req| {
			json!([
				{"id": 0, "result": {"poscertified": true}, "error": null},
				{"id": 1, "result": null, "error": {"code": -5, "message": "Block not found"}}
			])
		});
		let source = NodeSource::new(Client::new(url, Auth::UserPass("u".into(), "p".into())));
		let err = source.header_finalities(&[h0, h1]).unwrap_err();
		assert_eq!(handle.join().unwrap(), 1);
		assert!(matches!(err, ChainError::Refused(m) if m.contains("Block not found")));

		// Non-object result fails with ChainError::Answer instead of silently becoming Legacy(None).
		let (url, handle) = spawn_mock_rpc(1, |_req| {
			json!([
				{"id": 0, "result": {"poscertified": true}, "error": null},
				{"id": 1, "result": null, "error": null}
			])
		});
		let source = NodeSource::new(Client::new(url, Auth::UserPass("u".into(), "p".into())));
		let err = source.header_finalities(&[h0, h1]).unwrap_err();
		assert_eq!(handle.join().unwrap(), 1);
		assert!(matches!(err, ChainError::Answer(_)));

		// Proxy refusing batch with HTTP 400 falls back to single getblockheader calls.
		let h0_str = h0.to_string();
		let (url, handle) = spawn_mock_rpc_with_status(3, move |req| {
			if req.is_array() {
				(400, json!({"result": null, "error": {"code": -32600, "message": "batch not supported"}, "id": null}))
			} else if req["params"][0] == h0_str {
				(200, json!({"id": "arca", "result": {"poscertified": true}, "error": null}))
			} else {
				(200, json!({
					"id": "arca",
					"result": {
						"posfinal": true, "anchorstatus": "standing",
						"unresolvedconflict": false, "chain_operational": true, "anchordepth": 3
					},
					"error": null
				}))
			}
		});
		let source = NodeSource::new(Client::new(url, Auth::UserPass("u".into(), "p".into())));
		let proofs = source.header_finalities(&[h0, h1]).unwrap();
		assert_eq!(handle.join().unwrap(), 3);
		assert_eq!(proofs, vec![
			HeaderFinality::Legacy(Some(true)),
			HeaderFinality::Explicit { finalized: true, anchor_depth: Some(3) },
		]);

		// Proxy returning HTTP 200 non-array object on batch also falls back cleanly.
		let h0_str = h0.to_string();
		let (url, handle) = spawn_mock_rpc_with_status(3, move |req| {
			if req.is_array() {
				(200, json!({"result": null, "error": {"code": -32600, "message": "single calls only"}, "id": null}))
			} else if req["params"][0] == h0_str {
				(200, json!({"id": "arca", "result": {"poscertified": false}, "error": null}))
			} else {
				(200, json!({"id": "arca", "result": {"poscertified": true}, "error": null}))
			}
		});
		let source = NodeSource::new(Client::new(url, Auth::UserPass("u".into(), "p".into())));
		let proofs = source.header_finalities(&[h0, h1]).unwrap();
		assert_eq!(handle.join().unwrap(), 3);
		assert_eq!(proofs, vec![
			HeaderFinality::Legacy(Some(false)),
			HeaderFinality::Legacy(Some(true)),
		]);
	}
}
