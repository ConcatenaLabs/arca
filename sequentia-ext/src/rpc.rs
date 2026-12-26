//! A blocking JSON-RPC client for `sequentiad`.
//!
//! Blocks, headers and transactions travel as raw bytes and are decoded with
//! Sequentia's encoding, so what the client returns is exactly what the node
//! holds. Calls that have no typed method here go through [`Client::call`].

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::str::FromStr;

use base64::Engine;
use elements::encode::{deserialize, serialize};
use elements::hex::{FromHex, ToHex};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value as Json};

use crate::{AssetId, Block, BlockHash, BlockHeader, Transaction, Txid};

/// How the client authenticates to the node.
#[derive(Debug, Clone)]
pub enum Auth {
	/// `-rpcuser` and `-rpcpassword`.
	UserPass(String, String),
	/// The node's cookie file, read on every call so a restarted node's new
	/// cookie is picked up.
	CookieFile(PathBuf),
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
	#[error("cannot reach the node: {0}")]
	Transport(String),
	#[error("cannot read the cookie file: {0}")]
	Cookie(String),
	#[error("the node answered HTTP {status}: {body}")]
	Http { status: i32, body: String },
	#[error("the node's answer is not the expected JSON: {0}")]
	Json(String),
	/// The node ran the call and refused it.
	#[error("RPC error {code}: {message}")]
	Rpc { code: i64, message: String },
	#[error("cannot decode the node's {what}: {error}")]
	Decode { what: &'static str, error: String },
}

/// The PoS evidence in a verbose `getblockheader` response. Only legacy
/// blocks can inherit evidence from descendants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderFinality {
	Legacy(Option<bool>),
	Explicit { finalized: bool, anchor_depth: Option<i64> },
}

impl HeaderFinality {
	pub fn from_header(v: &Json) -> Self {
		if v["posfinal"].is_null() {
			return Self::Legacy(v["poscertified"].as_bool());
		}
		let anchor_depth = v["anchordepth"].as_i64().filter(|&d| d >= 1);
		let finalized = v["posfinal"].as_bool() == Some(true)
			&& v["anchorstatus"].as_str() == Some("standing")
			&& v["unresolvedconflict"].as_bool() == Some(false)
			&& v["chain_operational"].as_bool() == Some(true)
			&& anchor_depth.is_some();
		Self::Explicit { finalized, anchor_depth }
	}

	/// This block's own verdict, before checking anchor burial.
	pub fn certified(self) -> Option<bool> {
		match self {
			Self::Legacy(certified) => certified,
			Self::Explicit { finalized, .. } => Some(finalized),
		}
	}

	/// A reported depth can only lower the local count. An explicit header
	/// requires a positive integer depth, even at a release threshold of zero.
	pub fn depth(self, local: u64) -> Option<u64> {
		match self {
			Self::Explicit { anchor_depth: Some(d), .. } if d >= 1 => Some(local.min(d as u64)),
			Self::Explicit { .. } => None,
			Self::Legacy(_) => Some(local),
		}
	}
}

/// The part of `getblockchaininfo` the protocol uses.
#[derive(Debug, Clone, Deserialize)]
pub struct BlockchainInfo {
	pub chain: String,
	pub blocks: u64,
	pub headers: u64,
	#[serde(rename = "bestblockhash")]
	pub best_block_hash: BlockHash,
	#[serde(rename = "mediantime")]
	pub median_time: u64,
	#[serde(rename = "initialblockdownload")]
	pub initial_block_download: bool,
}

/// One entry of `testmempoolaccept`.
#[derive(Debug, Clone, Deserialize)]
pub struct MempoolAccept {
	pub txid: Txid,
	pub allowed: bool,
	#[serde(rename = "reject-reason")]
	pub reject_reason: Option<String>,
	pub vsize: Option<u64>,
}

/// The node's fee whitelist: each accepted fee asset and its exchange rate,
/// in reference units per 10^8 atoms of the asset. An asset not listed is not
/// accepted for fees by this node, now; the list changes over time and
/// differs between nodes.
pub type FeeExchangeRates = BTreeMap<AssetId, u64>;

/// A `sequentiad` JSON-RPC client.
#[derive(Debug, Clone)]
pub struct Client {
	url: String,
	auth: Auth,
	timeout_secs: u64,
}

fn decode<T: elements::encode::Decodable>(what: &'static str, hex: &str) -> Result<T, Error> {
	let bytes = Vec::<u8>::from_hex(hex)
		.map_err(|e| Error::Decode { what, error: e.to_string() })?;
	deserialize(&bytes).map_err(|e| Error::Decode { what, error: e.to_string() })
}

fn verify_block(block: &Block, expected: &BlockHash) -> Result<(), Error> {
	if block.block_hash() != *expected {
		return Err(Error::Decode {
			what: "block",
			error: format!("the node served block {} for block {}", block.block_hash(), expected),
		});
	}
	if crate::merkle_root(block) != Some(block.header.merkle_root) {
		return Err(Error::Decode {
			what: "block",
			error: format!("the node served block {} with transactions its header does not commit to", expected),
		});
	}
	if !crate::check_witness_commitment(block) {
		return Err(Error::Decode {
			what: "block",
			error: format!("the node served block {} with invalid witness commitment", expected),
		});
	}
	Ok(())
}

fn verify_block_header(header: &BlockHeader, expected: &BlockHash) -> Result<(), Error> {
	if header.block_hash() != *expected {
		return Err(Error::Decode {
			what: "block header",
			error: format!("the node served block header {} for block {}", header.block_hash(), expected),
		});
	}
	Ok(())
}

fn verify_transaction(tx: &Transaction, expected: &Txid) -> Result<(), Error> {
	if tx.txid() != *expected {
		return Err(Error::Decode {
			what: "transaction",
			error: format!("the node served transaction {} for transaction {}", tx.txid(), expected),
		});
	}
	Ok(())
}

impl Client {
	/// A client for the node at `url` (`http://host:port/`).
	pub fn new(url: impl Into<String>, auth: Auth) -> Client {
		Client { url: url.into(), auth, timeout_secs: 120 }
	}

	/// Sets how long one call may take.
	pub fn with_timeout(mut self, secs: u64) -> Client {
		self.timeout_secs = secs;
		self
	}

	fn auth_header(&self) -> Result<String, Error> {
		let cred = match &self.auth {
			Auth::UserPass(u, p) => format!("{}:{}", u, p),
			Auth::CookieFile(path) => std::fs::read_to_string(path)
				.map_err(|e| Error::Cookie(format!("{}: {}", path.display(), e)))?
				.trim().to_string(),
		};
		Ok(format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(cred)))
	}

	/// Posts one JSON-RPC body; the HTTP status and the answer's text.
	#[cfg(feature = "minreq")]
	fn post(&self, body: &str) -> Result<(i32, String), Error> {
		let resp = minreq::post(&self.url)
			.with_header("Authorization", self.auth_header()?)
			.with_header("Content-Type", "application/json")
			.with_body(body)
			.with_timeout(self.timeout_secs)
			.send()
			.map_err(|e| Error::Transport(e.to_string()))?;
		let text = resp.as_str().map_err(|e| Error::Json(e.to_string()))?;
		Ok((resp.status_code, text.to_string()))
	}

	/// Posts one JSON-RPC body through the registered transport
	/// ([`crate::platform`]); the HTTP status and the answer's text.
	#[cfg(not(feature = "minreq"))]
	fn post(&self, body: &str) -> Result<(i32, String), Error> {
		let request = crate::platform::Request {
			method: "POST",
			url: &self.url,
			headers: vec![("Authorization", self.auth_header()?), ("Content-Type", "application/json".into())],
			body: Some(body),
			timeout_secs: self.timeout_secs,
		};
		let resp = crate::platform::http(&request).map_err(Error::Transport)?;
		Ok((resp.status, resp.body))
	}

	/// Calls `method` with positional `params`.
	pub fn call<T: DeserializeOwned>(&self, method: &str, params: &[Json]) -> Result<T, Error> {
		let body = json!({"jsonrpc": "1.0", "id": "arca", "method": method, "params": params});
		let (status, text) = self.post(&body.to_string())?;
		let reply: Json = match serde_json::from_str(&text) {
			Ok(v) => v,
			Err(_) => return Err(Error::Http { status, body: text }),
		};
		if !reply["error"].is_null() {
			return Err(Error::Rpc {
				code: reply["error"]["code"].as_i64().unwrap_or(0),
				message: reply["error"]["message"].as_str().unwrap_or("").to_string(),
			});
		}
		serde_json::from_value(reply["result"].clone()).map_err(|e| Error::Json(e.to_string()))
	}

	/// Calls each of `calls` (a method and its positional parameters) in one
	/// JSON-RPC batch, one request: each call's answer, in order, or the
	/// node's refusal of it. A server that takes no batch (a proxy that takes
	/// one call at a time) answers something other than a list, which is an
	/// error of the whole batch: the caller makes the calls one by one.
	pub fn batch(&self, calls: &[(String, Vec<Json>)]) -> Result<Vec<Result<Json, Error>>, Error> {
		if calls.is_empty() {
			return Ok(vec![]);
		}
		let body: Vec<Json> = calls.iter().enumerate()
			.map(|(i, (m, p))| json!({"jsonrpc": "1.0", "id": i, "method": m, "params": p})).collect();
		let (status, text) = self.post(&Json::Array(body).to_string())?;
		parse_batch_reply(status, &text, calls.len())
	}

	pub fn blockchain_info(&self) -> Result<BlockchainInfo, Error> {
		self.call("getblockchaininfo", &[])
	}

	pub fn block_count(&self) -> Result<u64, Error> {
		self.call("getblockcount", &[])
	}

	pub fn block_hash(&self, height: u64) -> Result<BlockHash, Error> {
		self.call("getblockhash", &[json!(height)])
	}

	/// The chain's genesis block hash. Sequentia's signature hashes commit to
	/// it, so it identifies the chain a signature is valid on.
	pub fn genesis_hash(&self) -> Result<BlockHash, Error> {
		self.block_hash(0)
	}

	pub fn best_block_hash(&self) -> Result<BlockHash, Error> {
		self.call("getbestblockhash", &[])
	}

	/// The block's serialisation, as the node holds it, refused unless it
	/// decodes to a block whose hash equals `hash` and whose transactions
	/// match its header's merkle root.
	pub fn block_bytes(&self, hash: &BlockHash) -> Result<Vec<u8>, Error> {
		let hex: String = self.call("getblock", &[json!(hash.to_string()), json!(0)])?;
		let bytes = Vec::<u8>::from_hex(&hex)
			.map_err(|e| Error::Decode { what: "block", error: e.to_string() })?;
		let block: Block = deserialize(&bytes)
			.map_err(|e| Error::Decode { what: "block", error: e.to_string() })?;
		verify_block(&block, hash)?;
		Ok(bytes)
	}

	pub fn block(&self, hash: &BlockHash) -> Result<Block, Error> {
		let hex: String = self.call("getblock", &[json!(hash.to_string()), json!(0)])?;
		let block: Block = decode("block", &hex)?;
		verify_block(&block, hash)?;
		Ok(block)
	}

	pub fn block_header(&self, hash: &BlockHash) -> Result<BlockHeader, Error> {
		let hex: String = self.call("getblockheader", &[json!(hash.to_string()), json!(false)])?;
		let header: BlockHeader = decode("block header", &hex)?;
		verify_block_header(&header, hash)?;
		Ok(header)
	}

	/// The transaction's serialisation. Needs `-txindex` unless the
	/// transaction is in the mempool. Refused unless its txid equals `txid`.
	pub fn raw_transaction_bytes(&self, txid: &Txid) -> Result<Vec<u8>, Error> {
		let hex: String = self.call("getrawtransaction", &[json!(txid.to_string())])?;
		let bytes = Vec::<u8>::from_hex(&hex)
			.map_err(|e| Error::Decode { what: "transaction", error: e.to_string() })?;
		let tx: Transaction = deserialize(&bytes)
			.map_err(|e| Error::Decode { what: "transaction", error: e.to_string() })?;
		verify_transaction(&tx, txid)?;
		Ok(bytes)
	}

	pub fn raw_transaction(&self, txid: &Txid) -> Result<Transaction, Error> {
		let hex: String = self.call("getrawtransaction", &[json!(txid.to_string())])?;
		let tx: Transaction = decode("transaction", &hex)?;
		verify_transaction(&tx, txid)?;
		Ok(tx)
	}

	/// The number of confirmations of a transaction, 0 while in the mempool.
	pub fn confirmations(&self, txid: &Txid) -> Result<u64, Error> {
		let v: Json = self.call("getrawtransaction", &[json!(txid.to_string()), json!(true)])?;
		Ok(v["confirmations"].as_u64().unwrap_or(0))
	}

	pub fn send_raw_transaction(&self, tx: &Transaction) -> Result<Txid, Error> {
		self.call("sendrawtransaction", &[json!(serialize(tx).to_hex())])
	}

	pub fn test_mempool_accept(&self, txs: &[&Transaction]) -> Result<Vec<MempoolAccept>, Error> {
		let hexes: Vec<String> = txs.iter().map(|tx| serialize(*tx).to_hex()).collect();
		self.call("testmempoolaccept", &[json!(hexes)])
	}

	/// The node's asset labels (`dumpassetlabels`).
	pub fn asset_labels(&self) -> Result<BTreeMap<String, AssetId>, Error> {
		self.call("dumpassetlabels", &[])
	}

	/// The node's fee whitelist (`getfeeexchangerates`), keyed by asset id. The
	/// node names a labelled asset by its label; this resolves it.
	pub fn fee_exchange_rates(&self) -> Result<FeeExchangeRates, Error> {
		let rates: BTreeMap<String, u64> = self.call("getfeeexchangerates", &[])?;
		let labels = self.asset_labels()?;
		rates.into_iter().map(|(name, rate)| {
			let asset = match labels.get(&name) {
				Some(a) => *a,
				None => AssetId::from_str(&name).map_err(|e| Error::Decode {
					what: "fee whitelist asset", error: format!("{}: {}", name, e),
				})?,
			};
			Ok((asset, rate))
		}).collect()
	}

	/// Mines `n` blocks paying the coinbase to `descriptor` (regtest).
	pub fn generate_to_descriptor(&self, n: u64, descriptor: &str) -> Result<Vec<BlockHash>, Error> {
		self.call("generatetodescriptor", &[json!(n), json!(descriptor)])
	}

	/// Mines one block holding exactly `txs`, without the mempool (regtest).
	/// A transaction that breaks a consensus rule makes the call fail.
	pub fn generate_block(&self, output: &str, txs: &[&Transaction]) -> Result<BlockHash, Error> {
		let hexes: Vec<String> = txs.iter().map(|tx| serialize(*tx).to_hex()).collect();
		let v: Json = self.call("generateblock", &[json!(output), json!(hexes)])?;
		serde_json::from_value(v["hash"].clone()).map_err(|e| Error::Json(e.to_string()))
	}
}

fn parse_batch_reply(status: i32, text: &str, count: usize) -> Result<Vec<Result<Json, Error>>, Error> {
	let reply: Json = serde_json::from_str(text).map_err(|_| Error::Http { status, body: text.to_string() })?;
	let Some(list) = reply.as_array() else {
		return Err(Error::Http { status, body: text.to_string() });
	};
	let mut out: Vec<Option<Result<Json, Error>>> = (0..count).map(|_| None).collect();
	for r in list {
		let Some(i) = r["id"].as_u64().map(|i| i as usize).filter(|i| *i < count) else { continue };
		if out[i].is_some() {
			return Err(Error::Json(format!("the batch's answer repeats call {}", i)));
		}
		out[i] = Some(if r["error"].is_null() {
			Ok(r["result"].clone())
		} else {
			Err(Error::Rpc {
				code: r["error"]["code"].as_i64().unwrap_or(0),
				message: r["error"]["message"].as_str().unwrap_or("").to_string(),
			})
		});
	}
	Ok(out.into_iter().map(|o| o.unwrap_or_else(|| Err(Error::Json("the batch's answer leaves out a call".into())))).collect())
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn empty_batch_makes_no_request() {
		let client = Client::new("http://127.0.0.1:1/", Auth::UserPass("u".into(), "p".into()));
		assert!(client.batch(&[]).unwrap().is_empty());
	}

	#[test]
	fn batch_reply_reorders_ids_and_preserves_item_errors() {
		let text = json!([
			{"id": 2, "result": {"poscertified": true}, "error": null},
			{"id": 0, "result": {"poscertified": false}, "error": null},
			{"id": 1, "result": null, "error": {"code": -5, "message": "Block not found"}}
		]).to_string();
		let results = parse_batch_reply(200, &text, 3).unwrap();
		assert_eq!(results.len(), 3);
		assert_eq!(results[0].as_ref().unwrap(), &json!({"poscertified": false}));
		assert!(matches!(&results[1], Err(Error::Rpc { code: -5, message }) if message == "Block not found"));
		assert_eq!(results[2].as_ref().unwrap(), &json!({"poscertified": true}));

		let missing = json!([{"id": 0, "result": {"ok": true}, "error": null}]).to_string();
		let results = parse_batch_reply(200, &missing, 2).unwrap();
		assert!(results[0].is_ok());
		assert!(matches!(&results[1], Err(Error::Json(m)) if m.contains("leaves out")));

		let duplicate = json!([
			{"id": 0, "result": {"ok": true}, "error": null},
			{"id": 0, "result": {"ok": false}, "error": null}
		]).to_string();
		assert!(matches!(parse_batch_reply(200, &duplicate, 2), Err(Error::Json(m)) if m.contains("repeats")));

		assert!(matches!(parse_batch_reply(500, r#"{"error":{"code":-32600}}"#, 1), Err(Error::Http { status: 500, .. })));
	}

	#[test]
	fn explicit_finality_requires_positive_integer_depth() {
		let mut header = json!({"posfinal": true, "anchorstatus": "standing",
			"unresolvedconflict": false, "chain_operational": true});
		for depth in [None, Some(Json::Null), Some(json!("1")), Some(json!(true)),
			Some(json!(1.0)), Some(json!(1.5)), Some(json!(0)), Some(json!(-1))] {
			if let Some(depth) = &depth {
				header["anchordepth"] = depth.clone();
			} else {
				header.as_object_mut().unwrap().remove("anchordepth");
			}
			let proof = HeaderFinality::from_header(&header);
			assert_eq!(proof, HeaderFinality::Explicit { finalized: false, anchor_depth: None }, "{depth:?}");
			assert_eq!(proof.depth(0), None);
			assert_eq!(proof.depth(3), None);
		}
		for d in [1, 2] {
			header["anchordepth"] = json!(d);
			let proof = HeaderFinality::from_header(&header);
			assert_eq!(proof, HeaderFinality::Explicit { finalized: true, anchor_depth: Some(d) });
			assert_eq!(proof.depth(0), Some(0));
			assert_eq!(proof.depth(3), Some(d as u64));
		}
	}

	#[test]
	fn invalid_explicit_depth_is_unavailable_even_at_zero() {
		for anchor_depth in [None, Some(0), Some(-1)] {
			let proof = HeaderFinality::Explicit { finalized: true, anchor_depth };
			assert_eq!(proof.depth(0), None);
			assert_eq!(proof.depth(3), None);
		}
	}

	#[cfg(feature = "minreq")]
	#[test]
	fn client_verifies_block_header_and_tx_hashes() {
		use std::io::{BufRead, BufReader, Read, Write};
		use std::sync::{Arc, Mutex};
		use elements::hashes::Hash;

		let mk_tx = |tag: u8, coinbase: bool| Transaction {
			version: 2,
			lock_time: elements::LockTime::ZERO,
			input: vec![crate::TxIn {
				previous_output: if coinbase {
					crate::OutPoint::null()
				} else {
					crate::OutPoint::new(Txid::from_byte_array([tag; 32]), 0)
				},
				script_sig: crate::Script::from(vec![0x01, tag]),
				sequence: elements::Sequence::MAX,
				..Default::default()
			}],
			output: vec![crate::TxOut::default()],
		};
		let tx0 = mk_tx(1, true);
		let tx1 = mk_tx(2, false);
		let tx2 = mk_tx(3, false);
		let mut block_a = Block {
			header: BlockHeader {
				version: 0x20000000,
				prev_blockhash: BlockHash::all_zeros(),
				merkle_root: elements::TxMerkleNode::all_zeros(),
				time: 100,
				height: 1,
				ext: Default::default(),
				bitcoin_anchor: Some((1, BlockHash::all_zeros())),
				pos_witness: None,
			},
			txdata: vec![tx0.clone(), tx1.clone(), tx2.clone()],
		};
		block_a.header.merkle_root = crate::merkle_root(&block_a).unwrap();
		let hash_a = block_a.block_hash();

		let mut block_b = block_a.clone();
		block_b.header.time = 200;
		let hash_b = block_b.block_hash();
		assert_ne!(hash_a, hash_b);

		let mut mutated_block = block_a.clone();
		mutated_block.txdata.push(tx2.clone());
		assert_eq!(mutated_block.block_hash(), hash_a);

		let mut tampered_block = block_a.clone();
		tampered_block.txdata.pop();
		assert_eq!(tampered_block.block_hash(), hash_a);

		let reply_hex: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
		let reply_srv = reply_hex.clone();
		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for stream in listener.incoming() {
				let Ok(mut stream) = stream else { break };
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut length = 0usize;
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
				let req: Json = serde_json::from_slice(&body).unwrap_or(Json::Null);
				let out = json!({"id": req["id"], "result": reply_srv.lock().unwrap().clone(), "error": null}).to_string();
				let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", out.len(), out);
			}
		});

		let client = Client::new(url, Auth::UserPass("u".into(), "p".into()));

		// Matching block, header, and tx succeed.
		*reply_hex.lock().unwrap() = serialize(&block_a).to_hex();
		assert_eq!(client.block(&hash_a).unwrap().block_hash(), hash_a);
		assert_eq!(client.block_bytes(&hash_a).unwrap(), serialize(&block_a));

		*reply_hex.lock().unwrap() = serialize(&block_a.header).to_hex();
		assert_eq!(client.block_header(&hash_a).unwrap().block_hash(), hash_a);

		*reply_hex.lock().unwrap() = serialize(&tx0).to_hex();
		assert_eq!(client.raw_transaction(&tx0.txid()).unwrap().txid(), tx0.txid());
		assert_eq!(client.raw_transaction_bytes(&tx0.txid()).unwrap(), serialize(&tx0));

		// Wrong block hash is refused for both `block` and `block_bytes`.
		*reply_hex.lock().unwrap() = serialize(&block_b).to_hex();
		assert!(matches!(client.block(&hash_a), Err(Error::Decode { what: "block", .. })));
		assert!(matches!(client.block_bytes(&hash_a), Err(Error::Decode { what: "block", .. })));

		// Tampered tx list under valid header is refused.
		*reply_hex.lock().unwrap() = serialize(&tampered_block).to_hex();
		assert!(matches!(client.block(&hash_a), Err(Error::Decode { what: "block", .. })));
		assert!(matches!(client.block_bytes(&hash_a), Err(Error::Decode { what: "block", .. })));

		// CVE-2012-2459 duplicated-tail block under valid header is refused.
		*reply_hex.lock().unwrap() = serialize(&mutated_block).to_hex();
		assert!(matches!(client.block(&hash_a), Err(Error::Decode { what: "block", .. })));
		assert!(matches!(client.block_bytes(&hash_a), Err(Error::Decode { what: "block", .. })));

		// Wrong header hash is refused.
		*reply_hex.lock().unwrap() = serialize(&block_b.header).to_hex();
		assert!(matches!(client.block_header(&hash_a), Err(Error::Decode { what: "block header", .. })));

		// Wrong txid is refused for both `raw_transaction` and `raw_transaction_bytes`.
		*reply_hex.lock().unwrap() = serialize(&tx1).to_hex();
		assert!(matches!(client.raw_transaction(&tx0.txid()), Err(Error::Decode { what: "transaction", .. })));
		assert!(matches!(client.raw_transaction_bytes(&tx0.txid()), Err(Error::Decode { what: "transaction", .. })));
	}
}
