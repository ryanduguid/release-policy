// Copyright 2026 Ryan Duguid
// SPDX-License-Identifier: Apache-2.0

//! Bounded, redirect-free GitHub and Anthropic REST transport.

use std::time::Duration;

use serde_json::{Map, Value};
use ureq::Agent;
use ureq::http::Response;

use super::json::{StrictValue, canonical, parse_api_json_bytes};
use super::redact::{read_api_error_reader, sanitise_api_error_bytes};
use super::{
    ANTHROPIC_API, ANTHROPIC_VERSION, GITHUB_API, MAX_RESPONSE_BYTES, ReviewError, require,
};
use crate::common::{self, full};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(240);

/// Fixed-origin REST client shared across PR-review subcommands.
pub struct HttpClient {
    github_origin: String,
    anthropic_origin: Option<String>,
    agent: Agent,
}

impl HttpClient {
    fn new(
        github_origin: String,
        anthropic_origin: Option<String>,
        https_only: bool,
        timeout: Duration,
    ) -> Self {
        Self {
            github_origin,
            anthropic_origin,
            agent: build_agent(https_only, timeout),
        }
    }

    pub fn production() -> Self {
        Self::new(
            GITHUB_API.to_owned(),
            Some(ANTHROPIC_API.to_owned()),
            true,
            DEFAULT_TIMEOUT,
        )
    }

    /// Loopback-only GitHub client for CLI integration and differential parity tests.
    pub fn loopback_github(github_origin: &str, timeout: Duration) -> Result<Self, ReviewError> {
        let gh = normalise_loopback_origin(github_origin)?;
        Ok(Self::new(gh, None, false, timeout))
    }

    /// Loopback-only dual-origin client for local integration tests.
    pub fn loopback(
        github_origin: &str,
        anthropic_origin: &str,
        timeout: Duration,
    ) -> Result<Self, ReviewError> {
        let gh = normalise_loopback_origin(github_origin)?;
        let an = normalise_loopback_origin(anthropic_origin)?;
        require(!gh.starts_with(&an), "untrusted_api_origin")?;
        Ok(Self::new(gh, Some(an), false, timeout))
    }

    pub fn github_url(&self, path: &str) -> String {
        format!("{}{path}", self.github_origin)
    }

    pub fn github(&self, path: &str, payload: Option<&Value>) -> Result<Value, ReviewError> {
        let token = std::env::var("GH_TOKEN").unwrap_or_default();
        self.request_json(&self.github_url(path), &token, payload, None)
    }

    pub fn request_json(
        &self,
        url: &str,
        key: &str,
        payload: Option<&Value>,
        observer: Option<&mut dyn FnMut()>,
    ) -> Result<Value, ReviewError> {
        self.request_json_with_stderr(url, key, payload, observer, &mut |line| {
            common::print(line, true);
        })
    }

    pub fn request_json_with_stderr(
        &self,
        url: &str,
        key: &str,
        payload: Option<&Value>,
        observer: Option<&mut dyn FnMut()>,
        stderr: &mut dyn FnMut(&str),
    ) -> Result<Value, ReviewError> {
        let is_anthropic =
            validate_api_url(url, &self.github_origin, self.anthropic_origin.as_deref())?;
        let response = send_request(&self.agent, url, is_anthropic, key, payload)?;
        handle_response(response, is_anthropic, key, observer, stderr)
    }
}

fn build_agent(https_only: bool, timeout: Duration) -> Agent {
    Agent::config_builder()
        .https_only(https_only)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .accept_encoding(ureq::config::AutoHeaderValue::None)
        .user_agent(ureq::config::AutoHeaderValue::None)
        .timeout_global(Some(timeout))
        .build()
        .new_agent()
}

fn normalise_loopback_origin(origin: &str) -> Result<String, ReviewError> {
    let trimmed = origin.trim_end_matches('/');
    require(
        full(r"http://127\.0\.0\.1:[0-9]{1,5}(?:/v1)?", trimmed),
        "untrusted_api_origin",
    )?;
    Ok(format!("{trimmed}/"))
}

fn url_path(url: &str) -> &str {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let after_authority = after_scheme
        .find('/')
        .map_or("", |idx| &after_scheme[idx..]);
    after_authority.split(['?', '#']).next().unwrap_or("")
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub fn validate_api_url(
    url: &str,
    github_origin: &str,
    anthropic_origin: Option<&str>,
) -> Result<bool, ReviewError> {
    let is_anthropic = match anthropic_origin {
        Some(origin) => url.starts_with(origin),
        None => false,
    };
    require(
        is_anthropic || url.starts_with(github_origin),
        "untrusted_api_origin",
    )?;
    for part in url_path(url).split('/') {
        require(part != "." && part != "..", "dot_segment_api_path")?;
        let decoded = percent_decode(part);
        require(decoded != "." && decoded != "..", "dot_segment_api_path")?;
    }
    Ok(is_anthropic)
}

fn send_request(
    agent: &Agent,
    url: &str,
    is_anthropic: bool,
    key: &str,
    payload: Option<&Value>,
) -> Result<Response<ureq::Body>, ReviewError> {
    let transport_err = |_| ReviewError::new("api_transport_or_json_error");
    if let Some(body_value) = payload {
        let body = canonical(body_value)?;
        let mut req = agent
            .post(url)
            .header("Accept", "application/json")
            .header("User-Agent", "independent-pr-review/1")
            .header("Content-Type", "application/json");
        req = apply_auth(req, is_anthropic, key);
        req.send(&body[..]).map_err(transport_err)
    } else {
        let mut req = agent
            .get(url)
            .header("Accept", "application/json")
            .header("User-Agent", "independent-pr-review/1");
        req = apply_auth(req, is_anthropic, key);
        req.call().map_err(transport_err)
    }
}

fn apply_auth<B>(
    req: ureq::RequestBuilder<B>,
    is_anthropic: bool,
    key: &str,
) -> ureq::RequestBuilder<B> {
    if is_anthropic {
        req.header("x-api-key", key)
            .header("anthropic-version", ANTHROPIC_VERSION)
    } else if !key.is_empty() {
        req.header("Authorization", &format!("Bearer {key}"))
    } else {
        req
    }
}

fn is_anthropic_billing_refusal(raw: &[u8]) -> bool {
    let Ok(strict) = parse_api_json_bytes(raw) else {
        return false;
    };
    let Ok(Value::Object(body)) = strict_to_value(strict) else {
        return false;
    };
    if body.get("type").and_then(Value::as_str) != Some("error") {
        return false;
    }
    let Some(Value::Object(err)) = body.get("error") else {
        return false;
    };
    let kind = err.get("type").and_then(Value::as_str);
    let msg = err.get("message").and_then(Value::as_str);
    kind == Some("billing_error")
        || (kind == Some("invalid_request_error")
            && msg.is_some_and(|m| m.to_lowercase().contains("credit balance is too low")))
}

fn api_error_code(is_anthropic: bool, status: u16, loaded: Option<(&[u8], bool)>) -> String {
    if is_anthropic
        && matches!(status, 400 | 402)
        && let Some((raw, false)) = loaded
        && is_anthropic_billing_refusal(raw)
    {
        return "anthropic_billing_refused".to_owned();
    }
    format!("http_{status}")
}

fn handle_response(
    response: Response<ureq::Body>,
    is_anthropic: bool,
    key: &str,
    observer: Option<&mut dyn FnMut()>,
    stderr: &mut dyn FnMut(&str),
) -> Result<Value, ReviewError> {
    let status = response.status().as_u16();
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Err(ReviewError::new("http_redirect_refused"));
    }
    if let Some(obs) = observer {
        obs();
    }
    if !(200..300).contains(&status) {
        let cl_owned: Vec<Option<String>> = response
            .headers()
            .get_all("content-length")
            .iter()
            .map(|hv| hv.to_str().ok().map(str::to_owned))
            .collect();
        let cl_refs: Vec<Option<&str>> = cl_owned.iter().map(Option::as_deref).collect();
        let mut reader = response.into_body().into_reader();
        let loaded = read_api_error_reader(&mut reader, &cl_refs, key);
        let detail = loaded.as_ref().map_or_else(String::new, |(raw, trunc)| {
            sanitise_api_error_bytes(raw, *trunc, &cl_refs, key)
        });
        if !detail.is_empty() {
            stderr(&format!("API error body: {detail}\n"));
        }
        let raw_ref = loaded.as_ref().map(|(raw, trunc)| (raw.as_slice(), *trunc));
        return Err(ReviewError::new(api_error_code(
            is_anthropic,
            status,
            raw_ref,
        )));
    }
    let body = match response
        .into_body()
        .into_with_config()
        .limit((MAX_RESPONSE_BYTES + 1) as u64)
        .read_to_vec()
    {
        Ok(bytes) if bytes.len() <= MAX_RESPONSE_BYTES => bytes,
        Ok(_) | Err(ureq::Error::BodyExceedsLimit(_)) => {
            return Err(ReviewError::new("oversized_api_response"));
        }
        Err(_) => return Err(ReviewError::new("api_transport_or_json_error")),
    };
    let strict = parse_api_json_bytes(&body)?;
    strict_to_value(strict)
}

enum ConvFrame {
    Array(std::vec::IntoIter<StrictValue>, Vec<Value>),
    Object(
        std::collections::hash_map::IntoIter<String, StrictValue>,
        Map<String, Value>,
        String,
    ),
}

fn strict_number(raw: &str) -> Value {
    Value::Number(serde_json::from_str(raw).expect("validated JSON number"))
}

fn enter_strict(node: &mut StrictValue, stack: &mut Vec<ConvFrame>) -> Result<Value, StrictValue> {
    match node {
        StrictValue::Null => Ok(Value::Null),
        StrictValue::Bool(b) => Ok(Value::Bool(*b)),
        StrictValue::Int(i) => Ok(strict_number(&i.to_string())),
        StrictValue::Decimal(d) => {
            let mut s = d.to_string();
            if !s.contains(['.', 'e', 'E']) {
                s.push_str(".0");
            }
            Ok(strict_number(&s))
        }
        StrictValue::Str(s) => Ok(Value::String(std::mem::take(s))),
        StrictValue::Array(items) => {
            let mut iter = std::mem::take(items).into_iter();
            if let Some(first) = iter.next() {
                stack.push(ConvFrame::Array(iter, Vec::new()));
                Err(first)
            } else {
                Ok(Value::Array(Vec::new()))
            }
        }
        StrictValue::Object(map) => {
            let mut iter = std::mem::take(map).into_iter();
            if let Some((k, v)) = iter.next() {
                stack.push(ConvFrame::Object(iter, Map::new(), k));
                Err(v)
            } else {
                Ok(Value::Object(Map::new()))
            }
        }
    }
}

const MAX_API_JSON_DEPTH: usize = 128;

pub(crate) fn strict_to_value(mut pending: StrictValue) -> Result<Value, ReviewError> {
    let mut stack: Vec<ConvFrame> = Vec::new();
    'outer: loop {
        if stack.len() >= MAX_API_JSON_DEPTH
            && matches!(pending, StrictValue::Array(_) | StrictValue::Object(_))
        {
            return Err(ReviewError::new("api_transport_or_json_error"));
        }
        let mut val = match enter_strict(&mut pending, &mut stack) {
            Ok(v) => v,
            Err(child) => {
                pending = child;
                continue 'outer;
            }
        };
        while let Some(frame) = stack.pop() {
            match frame {
                ConvFrame::Array(mut iter, mut out) => {
                    out.push(val);
                    if let Some(next) = iter.next() {
                        stack.push(ConvFrame::Array(iter, out));
                        pending = next;
                        continue 'outer;
                    }
                    val = Value::Array(out);
                }
                ConvFrame::Object(mut iter, mut out, key) => {
                    out.insert(key, val);
                    if let Some((k, v)) = iter.next() {
                        stack.push(ConvFrame::Object(iter, out, k));
                        pending = v;
                        continue 'outer;
                    }
                    val = Value::Object(out);
                }
            }
        }
        return Ok(val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn read_http_headers(stream: &mut std::net::TcpStream) {
        let mut header = Vec::new();
        let mut byte = [0u8; 1];
        while !header.ends_with(b"\r\n\r\n") {
            assert_eq!(stream.read(&mut byte).unwrap(), 1);
            header.push(byte[0]);
        }
    }

    fn write_keep_alive_response(stream: &mut std::net::TcpStream, idx: usize) -> bool {
        match idx {
            1..=3 => {
                let body = format!(r#"{{"n":{idx}}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
                true
            }
            4 => {
                stream
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nLocation: https://evil.example/\r\nConnection: keep-alive\r\n\r\n",
                    )
                    .unwrap();
                true
            }
            5 => {
                let body = br#"{"message":"unavailable"}"#;
                let resp = format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
                true
            }
            _ => false,
        }
    }

    fn spawn_keep_alive_server() -> (String, Arc<Mutex<usize>>, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}/", listener.local_addr().unwrap());
        let accepts = Arc::new(Mutex::new(0usize));
        let accepts_srv = Arc::clone(&accepts);
        let server = thread::spawn(move || {
            let mut req_idx = 0usize;
            while req_idx < 6 {
                let (mut stream, _) = listener.accept().unwrap();
                *accepts_srv.lock().unwrap() += 1;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                loop {
                    read_http_headers(&mut stream);
                    req_idx += 1;
                    if !write_keep_alive_response(&mut stream, req_idx) {
                        break;
                    }
                }
            }
        });
        (origin, accepts, server)
    }

    #[test]
    fn http_client_reuses_keep_alive_connection_and_handles_faults() {
        let (origin, accepts, server) = spawn_keep_alive_server();
        let client = HttpClient::loopback_github(&origin, Duration::from_secs(5)).unwrap();
        for expected in 1..=3 {
            let got = client
                .request_json(&client.github_url("ok"), "", None, None)
                .unwrap();
            assert_eq!(got, json!({ "n": expected }));
        }
        assert_eq!(
            client
                .request_json(&client.github_url("redir"), "", None, None)
                .unwrap_err()
                .code(),
            "http_redirect_refused"
        );
        let mut logged = String::new();
        let err = client
            .request_json_with_stderr(&client.github_url("err"), "k", None, None, &mut |s| {
                logged.push_str(s);
            })
            .unwrap_err();
        assert_eq!(err.code(), "http_503");
        assert!(logged.contains("unavailable"));
        assert_eq!(*accepts.lock().unwrap(), 1);
        let drop_err = client
            .request_json(&client.github_url("drop"), "", None, None)
            .unwrap_err();
        assert_eq!(drop_err.code(), "api_transport_or_json_error");
        server.join().unwrap();
    }
}
