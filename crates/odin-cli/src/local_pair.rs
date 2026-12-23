use crate::daemon::DaemonEngine;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};
use tracing::{info, warn};

/// Localhost-only port used for 1-click / automatic pairing when a user signs in
/// on a cloud AI platform (e.g. ChatGPT OAuth at `https://odin-relay.fjallrot.com`).
///
/// Security invariants:
/// - Bound strictly to `127.0.0.1` (unreachable from LAN/Internet).
/// - `POST /local-pair` strictly requires `Origin: https://odin-relay.fjallrot.com`.
/// - `GET /handoff` strictly validates `return_to` starts with
///   `https://odin-relay.fjallrot.com/oauth/authorize?`.
/// - Neither endpoint grants access on its own: it only mints a 2-minute one-time
///   pairing code, after which Odin still pops up the native desktop Floating Card
///   requiring the user to explicitly click "Approve Pairing".
pub const LOCAL_PAIR_PORT: u16 = 47391;
const ALLOWED_ORIGIN: &str = "https://odin-relay.fjallrot.com";
const ALLOWED_RETURN_PREFIX: &str = "https://odin-relay.fjallrot.com/oauth/authorize?";

pub async fn run_local_pair_server(engine: Arc<DaemonEngine>, mut shutdown: watch::Receiver<bool>) {
    let listener = match TcpListener::bind(("127.0.0.1", LOCAL_PAIR_PORT)).await {
        Ok(l) => {
            info!("Odin local auto-pair helper listening on 127.0.0.1:{LOCAL_PAIR_PORT}");
            l
        }
        Err(e) => {
            warn!("Could not bind local auto-pair port 127.0.0.1:{LOCAL_PAIR_PORT}: {e}");
            return;
        }
    };

    let mint_lock = Arc::new(Mutex::new(()));

    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accept = listener.accept() => {
                let Ok((stream, _peer)) = accept else {
                    continue;
                };
                let eng = engine.clone();
                let lock = mint_lock.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(15),
                        handle_conn(stream, eng, lock),
                    ).await;
                });
            }
        }
    }
}

async fn handle_conn(
    mut stream: TcpStream,
    engine: Arc<DaemonEngine>,
    mint_lock: Arc<Mutex<()>>,
) -> anyhow::Result<()> {
    let mut buf = vec![0u8; 8192];
    let mut total = 0usize;

    loop {
        if total >= buf.len() {
            break;
        }
        let n = stream.read(&mut buf[total..]).await?;
        if n == 0 {
            break;
        }
        total += n;
        if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    if total == 0 {
        return Ok(());
    }

    let req_str = String::from_utf8_lossy(&buf[..total]);
    let mut lines = req_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Ok(());
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");

    let mut origin: Option<String> = None;
    let mut wants_pna = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_low = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_low == "origin" {
                origin = Some(v_trim.to_string());
            } else if k_low == "access-control-request-private-network"
                && v_trim.eq_ignore_ascii_case("true")
            {
                wants_pna = true;
            }
        }
    }

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };

    // CORS preflight for Chrome/Edge/Arc/Firefox automatic detection
    if method == "OPTIONS" && (path == "/local-pair" || path == "/ping") {
        if origin.as_deref() != Some(ALLOWED_ORIGIN) {
            write_http(&mut stream, "403 Forbidden", "text/plain", &[], b"Forbidden").await?;
            return Ok(());
        }
        let mut hdrs = vec![
            ("Access-Control-Allow-Origin", ALLOWED_ORIGIN),
            ("Access-Control-Allow-Methods", "GET, POST, OPTIONS"),
            ("Access-Control-Allow-Headers", "Content-Type"),
            ("Access-Control-Max-Age", "300"),
            ("Vary", "Origin"),
        ];
        if wants_pna {
            hdrs.push(("Access-Control-Allow-Private-Network", "true"));
        }
        write_http(&mut stream, "204 No Content", "text/plain", &hdrs, b"").await?;
        return Ok(());
    }

    // Lightweight health ping (strictly from odin-relay.fjallrot.com)
    if method == "GET" && path == "/ping" {
        if origin.as_deref() != Some(ALLOWED_ORIGIN) {
            write_http(&mut stream, "403 Forbidden", "text/plain", &[], b"Forbidden").await?;
            return Ok(());
        }
        let body = json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
        })
        .to_string();
        write_http(
            &mut stream,
            "200 OK",
            "application/json",
            &[
                ("Access-Control-Allow-Origin", ALLOWED_ORIGIN),
                ("Access-Control-Allow-Private-Network", "true"),
                ("Cache-Control", "no-store"),
                ("Vary", "Origin"),
            ],
            body.as_bytes(),
        )
        .await?;
        return Ok(());
    }

    // Automatic browser pairing handshake (Chrome / Edge / Firefox / Brave / Arc)
    if method == "POST" && path == "/local-pair" {
        if origin.as_deref() != Some(ALLOWED_ORIGIN) {
            write_http(&mut stream, "403 Forbidden", "text/plain", &[], b"Forbidden").await?;
            return Ok(());
        }
        let _guard = mint_lock.lock().await;
        match mint_local_pair_code(&engine).await {
            Ok((code, device_id)) => {
                let body = json!({
                    "ok": true,
                    "pairing_code": code,
                    "device_id": device_id,
                })
                .to_string();
                write_http(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    &[
                        ("Access-Control-Allow-Origin", ALLOWED_ORIGIN),
                        ("Access-Control-Allow-Private-Network", "true"),
                        ("Cache-Control", "no-store"),
                        ("Vary", "Origin"),
                    ],
                    body.as_bytes(),
                )
                .await?;
            }
            Err(e) => {
                let body = json!({ "ok": false, "error": e.to_string() }).to_string();
                write_http(
                    &mut stream,
                    "503 Service Unavailable",
                    "application/json",
                    &[
                        ("Access-Control-Allow-Origin", ALLOWED_ORIGIN),
                        ("Access-Control-Allow-Private-Network", "true"),
                        ("Cache-Control", "no-store"),
                        ("Vary", "Origin"),
                    ],
                    body.as_bytes(),
                )
                .await?;
            }
        }
        return Ok(());
    }

    // 1-click top-level browser redirect handoff (works in Safari + all browsers!)
    if method == "GET" && path == "/handoff" {
        let return_to = query
            .and_then(|q| extract_query_param(q, "return_to"))
            .unwrap_or_default();

        if !return_to.starts_with(ALLOWED_RETURN_PREFIX)
            || return_to.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            write_http(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                &[("Cache-Control", "no-store")],
                b"Invalid return_to URL",
            )
            .await?;
            return Ok(());
        }

        let _guard = mint_lock.lock().await;
        match mint_local_pair_code(&engine).await {
            Ok((code, _)) => {
                let sep = if return_to.contains('?') { '&' } else { '?' };
                let location = format!("{return_to}{sep}auto_code={code}");
                write_http(
                    &mut stream,
                    "302 Found",
                    "text/plain",
                    &[
                        ("Location", location.as_str()),
                        ("Cache-Control", "no-store"),
                    ],
                    b"Redirecting back to Odin OAuth...",
                )
                .await?;
            }
            Err(e) => {
                let msg = format!("Odin could not reach relay: {e}");
                write_http(
                    &mut stream,
                    "503 Service Unavailable",
                    "text/plain",
                    &[("Cache-Control", "no-store")],
                    msg.as_bytes(),
                )
                .await?;
            }
        }
        return Ok(());
    }

    write_http(&mut stream, "404 Not Found", "text/plain", &[], b"Not found").await?;
    Ok(())
}

async fn mint_local_pair_code(engine: &DaemonEngine) -> anyhow::Result<(String, String)> {
    let existing = engine.relay_config().await;
    let cfg = match existing {
        Some(r) if r.relay_url.trim_end_matches('/') == ALLOWED_ORIGIN => r,
        _ => odin_core::policy::RelayConfig {
            relay_url: ALLOWED_ORIGIN.to_string(),
            device_id: uuid::Uuid::new_v4().simple().to_string()[..16].to_string(),
            device_token: odin_core::generate_bearer_token(),
        },
    };

    let init = crate::relay::init_pairing(&cfg.relay_url, &cfg.device_id, &cfg.device_token).await?;
    engine.configure_relay(cfg).await?;

    // Wait briefly so the daemon's outbound WebSocket is live before the browser submits the code
    for _ in 0..20 {
        if engine.is_relay_connected() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    Ok((init.pairing_code, init.device_id))
}

async fn write_http(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> anyhow::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decode_decodes_return_url() {
        let q = "return_to=https%3A%2F%2Fodin-relay.fjallrot.com%2Foauth%2Fauthorize%3Fclient_id%3Dabc%26state%3Dxyz";
        let decoded = extract_query_param(q, "return_to").unwrap();
        assert_eq!(
            decoded,
            "https://odin-relay.fjallrot.com/oauth/authorize?client_id=abc&state=xyz"
        );
        assert!(decoded.starts_with(ALLOWED_RETURN_PREFIX));
    }
}
