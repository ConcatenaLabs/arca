//! A proxy between a wallet and the server that can rewrite any answer the
//! server gives (a rewrite of `/v1/mailbox_read` covers each mailbox of a
//! `/v1/mailbox_reads` too, and one of `/v1/tree` or `/v1/participation_status`
//! each entry of a `/v1/trees` or `/v1/participation_statuses`), or a request
//! on its way to it, or hold a call unanswered, or answer one itself and
//! never forward it: an operator lying to one wallet, or gone mid-call, or
//! keeping what the request carried. It logs every call as the wallet saw
//! it. In front of a node's RPC (it passes the request's credentials on) it
//! is another node, one that answers some calls otherwise.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

/// A change made to every published tree passing through.
pub type Tamper = fn(&mut Value);

/// Called with the call's path, the request's body, the server's status and
/// its answer; may rewrite the answer, and return another status.
pub type Rewrite = Arc<dyn Fn(&str, &Value, u16, &mut Value) -> Option<u16> + Send + Sync>;

/// One call: its path, the request, the status and the answer the wallet saw
/// (status 0 for a call held unanswered).
pub type Logged = (String, Value, u16, Value);

/// Called with the call's path and the request's body before it is sent on;
/// may rewrite the body, which then goes to the server as rewritten.
pub type RewriteRequest = Arc<dyn Fn(&str, &mut Value) + Send + Sync>;

#[derive(Clone)]
pub struct Proxy {
	pub url: String,
	rewrite: Arc<Mutex<Option<Rewrite>>>,
	rewrite_request: Arc<Mutex<Option<RewriteRequest>>>,
	log: Arc<Mutex<Vec<Logged>>>,
	/// Paths whose requests are held unanswered past the wallet's timeout and
	/// never forwarded.
	hold: Arc<Mutex<Vec<String>>>,
	/// Paths whose requests are never forwarded and answered at once as a
	/// gateway with the server gone answers (a 502): the call lost on its
	/// way, the server never seeing it.
	lose: Arc<Mutex<Vec<String>>>,
	/// Paths answered at once with this status and body, never forwarded.
	/// A request rewrite still runs, so a test can read the body first;
	/// the server itself never sees the call.
	swallow: Arc<Mutex<Vec<(String, u16, Value)>>>,
	/// How long each call waits before it is forwarded: a far link.
	delay: Arc<Mutex<Duration>>,
}

fn serve(mut s: TcpStream, target: &str, p: &Proxy) -> std::io::Result<()> {
	let mut r = BufReader::new(s.try_clone()?);
	let mut line = String::new();
	r.read_line(&mut line)?;
	let mut parts = line.split_whitespace();
	let (method, path) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
	let mut len = 0usize;
	let mut auth = None;
	loop {
		let mut h = String::new();
		r.read_line(&mut h)?;
		if h.trim().is_empty() {
			break;
		}
		if let Some((k, v)) = h.split_once(':') {
			if k.eq_ignore_ascii_case("content-length") {
				len = v.trim().parse().unwrap_or(0);
			}
			if k.eq_ignore_ascii_case("authorization") {
				auth = Some(v.trim().to_string());
			}
		}
	}
	let mut body = vec![0u8; len];
	r.read_exact(&mut body)?;
	let mut req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
	let g = p.rewrite_request.lock().unwrap().clone();
	if let Some(g) = g {
		let before = req.clone();
		g(&path, &mut req);
		if req != before {
			body = req.to_string().into_bytes();
		}
	}
	if let Some((_, status, v)) = p.swallow.lock().unwrap().iter().find(|(q, ..)| q == &path).cloned() {
		p.log.lock().unwrap().push((path.clone(), req, status, v.clone()));
		let text = v.to_string();
		write!(s, "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", status, text.len(), text)?;
		return s.flush();
	}
	if p.hold.lock().unwrap().contains(&path) {
		p.log.lock().unwrap().push((path.clone(), req, 0, Value::Null));
		std::thread::sleep(Duration::from_secs(75));
		return Ok(());
	}
	if p.lose.lock().unwrap().contains(&path) {
		let v = json!({"error": {"code": "proxy", "message": "the server did not answer"}});
		p.log.lock().unwrap().push((path.clone(), req, 502, v.clone()));
		let text = v.to_string();
		write!(s, "HTTP/1.1 502 X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", text.len(), text)?;
		return s.flush();
	}
	let wait = *p.delay.lock().unwrap();
	if !wait.is_zero() {
		std::thread::sleep(wait);
	}
	let url = format!("{}{}", target, path);
	let resp = if method == "GET" { minreq::get(url).send() } else {
		let mut q = minreq::post(url).with_header("Content-Type", "application/json").with_body(body);
		if let Some(a) = &auth {
			q = q.with_header("Authorization", a.as_str());
		}
		q.send()
	};
	let (mut status, text) = match resp {
		Ok(r) => (r.status_code as u16, r.as_str().unwrap_or("").to_string()),
		Err(e) => (502, json!({"error": {"code": "proxy", "message": e.to_string()}}).to_string()),
	};
	let mut v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
	let f = p.rewrite.lock().unwrap().clone();
	if let Some(f) = f {
		if path == "/v1/mailbox_reads" && status == 200 {
			if let Some((st, one)) = each_mailbox(&f, &req, &mut v) {
				status = st;
				v = one;
			}
		}
		let batched = match path.as_str() {
			"/v1/trees" => Some(("/v1/tree", "batches", "trees")),
			"/v1/participation_statuses" => Some(("/v1/participation_status", "ids", "statuses")),
			_ => None,
		};
		if let (Some((single, list, answers)), 200) = (batched, status) {
			if let Some((st, one)) = each_alone(&f, single, &req[list], answers, &mut v) {
				status = st;
				v = one;
			}
		}
		if status == 200 {
			if let (Some(reqs), Some(resps)) = (req.as_array(), v.as_array_mut()) {
				for resp in resps.iter_mut() {
					if let Some(item) = reqs.iter().find(|r| r["id"] == resp["id"]) {
						let _ = f(&path, item, status, resp);
					}
				}
			}
		}
		if let Some(st) = f(&path, &req, status, &mut v) {
			status = st;
		}
	}
	p.log.lock().unwrap().push((path.clone(), req, status, v.clone()));
	let text = v.to_string();
	write!(s, "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", status, text.len(), text)?;
	s.flush()
}

/// A batch of mailbox reads (`mailbox_reads`) rewritten as each of its
/// reads would be alone: `f` is called with `/v1/mailbox_read`, the request
/// that read would carry and its answer, once for each mailbox the batch
/// answers, so a test that rewrites mailbox reads covers a wallet reading in
/// batches. A rewrite that fails one read fails the batch: its status and
/// answer.
fn each_mailbox(f: &Rewrite, req: &Value, v: &mut Value) -> Option<(u16, Value)> {
	for b in v["mailboxes"].as_array_mut().into_iter().flatten() {
		let e = req["reads"].as_array().and_then(|r| r.iter().find(|e| e["key"] == b["key"])).cloned().unwrap_or(Value::Null);
		let alone = json!({"auth": {"key": e["key"], "challenge": req["challenge"], "signature": e["signature"]}, "after": e["after"],
			"limit": req["limit"], "notices": req["notices"]});
		let mut one = json!({"messages": b["messages"].take()});
		if let Some(st) = f("/v1/mailbox_read", &alone, 200, &mut one) {
			if st != 200 {
				return Some((st, one));
			}
		}
		b["messages"] = one["messages"].take();
	}
	None
}

/// A batched read (`trees`, `participation_statuses`) rewritten as each of
/// its items would be alone: `f` is called with the call alone (`single`),
/// the request that call would carry for the item and the item's entry, with
/// the status the server answers it with alone, once for each entry of
/// `answers`, so a test that rewrites the call alone covers a wallet reading
/// in batches. A rewrite to a refusal (4xx) puts it in the item's place, as
/// the server refuses an item; any other status fails the batch, its status
/// and answer, as the server's own fault for one item does.
fn each_alone(f: &Rewrite, single: &str, items: &Value, answers: &str, v: &mut Value) -> Option<(u16, Value)> {
	let items = items.as_array().cloned().unwrap_or_default();
	for (item, entry) in items.iter().zip(v[answers].as_array_mut().into_iter().flatten()) {
		let alone = if single == "/v1/tree" { item.clone() } else { json!({"participation_id": item}) };
		let status = match entry["error"]["code"].as_str() {
			Some(code) => server::http::status_of(code).as_u16(),
			None => 200,
		};
		let mut one = entry.take();
		match f(single, &alone, status, &mut one) {
			Some(st) if st != 200 && !(400..500).contains(&st) => return Some((st, one)),
			_ => *entry = one,
		}
	}
	None
}

impl Proxy {
	pub fn start(target: &str) -> Proxy {
		let l = TcpListener::bind("127.0.0.1:0").unwrap();
		let p = Proxy {
			url: format!("http://{}", l.local_addr().unwrap()),
			rewrite: Arc::new(Mutex::new(None)),
			rewrite_request: Arc::new(Mutex::new(None)),
			log: Arc::new(Mutex::new(vec![])),
			hold: Arc::new(Mutex::new(vec![])),
			lose: Arc::new(Mutex::new(vec![])),
			swallow: Arc::new(Mutex::new(vec![])),
			delay: Arc::new(Mutex::new(Duration::ZERO)),
		};
		let (q, target) = (p.clone(), target.to_string());
		std::thread::spawn(move || {
			for s in l.incoming().flatten() {
				let (q, target) = (q.clone(), target.clone());
				std::thread::spawn(move || {
					let _ = serve(s, &target, &q);
				});
			}
		});
		p
	}

	/// Rewrites every published tree with `t`, or nothing.
	pub fn set(&self, t: Option<Tamper>) {
		self.rewrite(t.map(|t| -> Rewrite {
			Arc::new(move |path: &str, _: &Value, status: u16, v: &mut Value| {
				if path == "/v1/tree" && status == 200 {
					t(v);
				}
				None
			})
		}));
	}

	/// Rewrites answers with `f`, or nothing.
	pub fn rewrite(&self, f: Option<Rewrite>) {
		*self.rewrite.lock().unwrap() = f;
	}

	/// Rewrites requests with `f` before they reach the server, or nothing.
	pub fn rewrite_request(&self, f: Option<RewriteRequest>) {
		*self.rewrite_request.lock().unwrap() = f;
	}

	/// Makes every call wait `d` before it is forwarded, as over a far link.
	pub fn delay(&self, d: Duration) {
		*self.delay.lock().unwrap() = d;
	}

	/// Holds every call to `path` unanswered from now on.
	pub fn hold(&self, path: &str) {
		self.hold.lock().unwrap().push(path.to_string());
	}

	/// Holds calls to `path` no more: the next is forwarded.
	pub fn release(&self, path: &str) {
		self.hold.lock().unwrap().retain(|p| p != path);
	}

	/// Answers every call to `path` with `status` and `body` from now on,
	/// never forwarding it. A request rewrite still runs first, and the
	/// server never sees the call.
	pub fn swallow(&self, path: &str, status: u16, body: Value) {
		let mut d = self.swallow.lock().unwrap();
		d.retain(|(p, ..)| p != path);
		d.push((path.to_string(), status, body));
	}

	/// Answers every call to `path` with a 502 from now on, never forwarding
	/// it, or (`false`) forwards them again.
	pub fn lose(&self, path: &str, on: bool) {
		let mut d = self.lose.lock().unwrap();
		d.retain(|p| p != path);
		if on {
			d.push(path.to_string());
		}
	}

	/// Every call so far.
	pub fn calls(&self) -> Vec<Logged> {
		self.log.lock().unwrap().clone()
	}

	/// How many calls to `path` the wallet made.
	pub fn count(&self, path: &str) -> usize {
		self.log.lock().unwrap().iter().filter(|(p, ..)| p == path).count()
	}

	/// The last call to `path`: its request, status and answer.
	pub fn last(&self, path: &str) -> Option<(Value, u16, Value)> {
		self.log.lock().unwrap().iter().rev().find(|(p, ..)| p == path).map(|(_, q, s, a)| (q.clone(), *s, a.clone()))
	}
}
