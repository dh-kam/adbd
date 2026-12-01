//! Opt-in (non-AOSP) HTTP/HTTPS `CONNECT` forward proxy with strict SSRF protection.
//!
//! Hardening summary:
//! - every resolved upstream IP is validated (`is_ip_allowed`), including IPv4 addresses
//!   embedded in IPv6 transition formats (IPv4-mapped, IPv4-compatible, SIIT, NAT64, 6to4);
//! - strict HTTP/1.x header parsing (CRLF-only terminator, no obs-fold, single `Host`,
//!   `Host`/authority consistency, hop-by-hop header stripping);
//! - DoS limits: header read / DNS / connect timeouts, global concurrency cap, and
//!   `CONNECT` restricted to a port allow-list (443/8443 by default).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::LazyLock;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};

/// Default ports permitted as `CONNECT` destinations.
pub const DEFAULT_CONNECT_PORTS: &[u16] = &[443, 8443];
/// Default ports permitted as plain HTTP proxy destinations.
pub const DEFAULT_HTTP_PORTS: &[u16] = &[80, 443, 8000, 8080, 8443, 8888];
/// Maximum number of concurrently served proxy connections (listener + `http-proxy:` service).
pub const MAX_CONCURRENT_PROXY_CONNECTIONS: usize = 64;
/// Timeout for receiving the complete request header block.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Timeout for DNS resolution of the upstream host.
pub const DNS_TIMEOUT: Duration = Duration::from_secs(10);
/// Timeout for establishing the upstream TCP connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle timeout for relayed proxy tunnels (prevents 64 idle sockets permanently DoS'ing the proxy).
pub const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Bounded write timeout for error/status replies to slowloris clients.
const ERROR_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEADER_BYTES: usize = 16 * 1024;

static PROXY_CONNECTION_LIMIT: LazyLock<Semaphore> =
    LazyLock::new(|| Semaphore::new(MAX_CONCURRENT_PROXY_CONNECTIONS));

/// Security policy governing allowed upstream destinations for the HTTP/HTTPS proxy.
#[derive(Debug, Clone, Copy)]
pub struct HttpProxyPolicy {
    /// Block cloud instance metadata endpoints (169.254.0.0/16, 100.100.100.200, fe80::/10,
    /// fd00:ec2::254, etc.).
    pub block_metadata: bool,
    /// Block loopback addresses (127.0.0.0/8, ::1).
    pub block_loopback: bool,
    /// Block RFC 1918 / RFC 4193 private networks, CGNAT and other special-purpose
    /// non-global ranges (10/8, 172.16/12, 192.168/16, 100.64/10, 198.18/15, 192.0.0/24,
    /// fc00::/7, fec0::/10, ...).
    pub block_private: bool,
    /// Ports allowed as `CONNECT` tunnel destinations. `None` allows any non-zero port
    /// (only intended for local test policies). Default: `Some(&[443, 8443])`.
    pub connect_allowed_ports: Option<&'static [u16]>,
    /// Ports allowed for plain HTTP proxy requests. `None` allows any non-zero port
    /// (local test policies only). Default: `Some(DEFAULT_HTTP_PORTS)`.
    pub http_allowed_ports: Option<&'static [u16]>,
}

impl Default for HttpProxyPolicy {
    fn default() -> Self {
        Self {
            block_metadata: true,
            block_loopback: true,
            block_private: true,
            connect_allowed_ports: Some(DEFAULT_CONNECT_PORTS),
            http_allowed_ports: Some(DEFAULT_HTTP_PORTS),
        }
    }
}

impl HttpProxyPolicy {
    /// Policy suitable for local tests that proxy to loopback mock servers (on arbitrary
    /// ports) while still blocking cloud metadata and non-loopback private ranges.
    pub fn allow_loopback() -> Self {
        Self {
            block_metadata: true,
            block_loopback: false,
            block_private: true,
            connect_allowed_ports: None,
            http_allowed_ports: None,
        }
    }

    /// Whether `port` is an allowed `CONNECT` destination port under this policy.
    pub fn is_connect_port_allowed(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        match self.connect_allowed_ports {
            Some(ports) => ports.contains(&port),
            None => true,
        }
    }

    /// Whether `port` is an allowed plain HTTP destination port under this policy.
    pub fn is_http_port_allowed(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        match self.http_allowed_ports {
            Some(ports) => ports.contains(&port),
            None => true,
        }
    }
}

/// Start the HTTP/HTTPS CONNECT forward proxy listener with the default strict SSRF policy.
pub async fn run_http_proxy_listener(bind_addr: &str) -> std::io::Result<()> {
    run_http_proxy_listener_with_policy(bind_addr, HttpProxyPolicy::default()).await
}

/// Start the HTTP/HTTPS CONNECT forward proxy listener with an explicit SSRF policy.
pub async fn run_http_proxy_listener_with_policy(
    bind_addr: &str,
    policy: HttpProxyPolicy,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    info!("adbd http proxy listening on {local_addr}");

    loop {
        match listener.accept().await {
            Ok((stream, peer_addr)) => {
                let _ = stream.set_nodelay(true);
                tokio::spawn(async move {
                    debug!("http proxy connection from {peer_addr}");
                    if let Err(e) = handle_proxy_client_with_policy(stream, policy).await {
                        debug!("http proxy error from {peer_addr}: {e}");
                    }
                });
            }
            Err(e) => {
                error!("http proxy accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Handle a single proxy client connection using the default strict SSRF policy.
pub async fn handle_proxy_client<S>(client: S) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handle_proxy_client_with_policy(client, HttpProxyPolicy::default()).await
}

const RESP_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
const RESP_403: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nProxy-Agent: RustAdbd-Proxy/1.0\r\nConnection: close\r\n\r\n";
const RESP_408: &[u8] = b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n";
const RESP_431: &[u8] =
    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n";
const RESP_502: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nProxy-Agent: RustAdbd-Proxy/1.0\r\nConnection: close\r\n\r\n";
const RESP_503: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nProxy-Agent: RustAdbd-Proxy/1.0\r\nConnection: close\r\n\r\n";
const RESP_504: &[u8] =
    b"HTTP/1.1 504 Gateway Timeout\r\nProxy-Agent: RustAdbd-Proxy/1.0\r\nConnection: close\r\n\r\n";

async fn write_bounded<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(ERROR_WRITE_TIMEOUT, w.write_all(data)).await,
        Ok(Ok(()))
    )
}

/// Relay bytes bidirectionally with an inactivity timeout so idle clients cannot hold concurrency
/// permits forever.
async fn relay_with_idle_timeout<A, B>(a: &mut A, b: &mut B, idle: Duration)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut a_buf = [0u8; 16 * 1024];
    let mut b_buf = [0u8; 16 * 1024];
    let mut a_eof = false;
    let mut b_eof = false;

    while !(a_eof && b_eof) {
        let step = tokio::time::timeout(idle, async {
            tokio::select! {
                r = a.read(&mut a_buf), if !a_eof => {
                    match r {
                        Ok(0) => {
                            a_eof = true;
                            let _ = b.shutdown().await;
                            true
                        }
                        Ok(n) => b.write_all(&a_buf[..n]).await.is_ok(),
                        Err(_) => false,
                    }
                }
                r = b.read(&mut b_buf), if !b_eof => {
                    match r {
                        Ok(0) => {
                            b_eof = true;
                            let _ = a.shutdown().await;
                            true
                        }
                        Ok(n) => a.write_all(&b_buf[..n]).await.is_ok(),
                        Err(_) => false,
                    }
                }
            }
        })
        .await;
        match step {
            Ok(true) => {}
            _ => break,
        }
    }
}

/// Handle a single proxy client connection with an explicit SSRF policy.
pub async fn handle_proxy_client_with_policy<S>(
    mut client: S,
    policy: HttpProxyPolicy,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Global concurrency cap shared by the standalone listener and the `http-proxy:` service.
    let Ok(_permit) = PROXY_CONNECTION_LIMIT.try_acquire() else {
        warn!("HTTP PROXY: concurrency limit reached; rejecting connection");
        let _ = write_bounded(&mut client, RESP_503).await;
        return Ok(());
    };

    let mut buf = Vec::with_capacity(4096);
    let header_end = match tokio::time::timeout(
        HEADER_READ_TIMEOUT,
        read_request_header(&mut client, &mut buf),
    )
    .await
    {
        Ok(Ok(HeaderRead::Complete(end))) => end,
        Ok(Ok(HeaderRead::Eof)) => return Ok(()),
        Ok(Ok(HeaderRead::TooLarge)) => {
            let _ = write_bounded(&mut client, RESP_431).await;
            return Ok(());
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            debug!("HTTP PROXY: timed out reading request headers");
            let _ = write_bounded(&mut client, RESP_408).await;
            return Ok(());
        }
    };

    let leftover = buf[header_end..].to_vec();
    let req = match parse_request(&buf[..header_end]) {
        Ok(r) => r,
        Err(reason) => {
            debug!("HTTP PROXY: bad request: {reason}");
            let _ = write_bounded(&mut client, RESP_400).await;
            return Ok(());
        }
    };

    if req.is_connect && !policy.is_connect_port_allowed(req.port) {
        debug!(
            "HTTP PROXY: CONNECT to disallowed port {}:{}",
            req.host, req.port
        );
        let _ = write_bounded(&mut client, RESP_403).await;
        return Ok(());
    }
    if !req.is_connect && !policy.is_http_port_allowed(req.port) {
        debug!(
            "HTTP PROXY: HTTP request to disallowed port {}:{}",
            req.host, req.port
        );
        let _ = write_bounded(&mut client, RESP_403).await;
        return Ok(());
    }

    let resolved_addr = match resolve_and_validate(&req.host, req.port, policy).await {
        Ok(addr) => addr,
        Err(ResolveError::Forbidden) => {
            debug!(
                "HTTP PROXY: blocked forbidden destination {}:{}",
                req.host, req.port
            );
            let _ = write_bounded(&mut client, RESP_403).await;
            return Ok(());
        }
        Err(ResolveError::LookupFailed(e)) => {
            debug!("HTTP PROXY: failed to resolve {}:{}: {e}", req.host, req.port);
            let _ = write_bounded(&mut client, RESP_502).await;
            return Ok(());
        }
        Err(ResolveError::Timeout) => {
            debug!("HTTP PROXY: DNS timeout for {}:{}", req.host, req.port);
            let _ = write_bounded(&mut client, RESP_504).await;
            return Ok(());
        }
    };

    debug!(
        "HTTP PROXY: {} {}:{}{} -> {resolved_addr}",
        req.method, req.host, req.port, req.path
    );
    let mut upstream =
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(resolved_addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                debug!("HTTP PROXY: failed to connect to {resolved_addr}: {e}");
                let _ = write_bounded(&mut client, RESP_502).await;
                return Ok(());
            }
            Err(_) => {
                debug!("HTTP PROXY: connect timeout to {resolved_addr}");
                let _ = write_bounded(&mut client, RESP_504).await;
                return Ok(());
            }
        };
    let _ = upstream.set_nodelay(true);

    if req.is_connect {
        let resp = b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: RustAdbd-Proxy/1.0\r\n\r\n";
        if !write_bounded(&mut client, resp).await {
            return Ok(());
        }
        if !leftover.is_empty() && !write_bounded(&mut upstream, &leftover).await {
            return Ok(());
        }
        relay_with_idle_timeout(&mut client, &mut upstream, TUNNEL_IDLE_TIMEOUT).await;
        return Ok(());
    }

    // Plain HTTP: enforce single-request framing so pipelined unvalidated requests after the first
    // body can NEVER be smuggled through to upstream.
    let mut rewritten = format!("{} {} {}\r\n", req.method, req.path, req.version);
    for (name, value) in &req.headers {
        rewritten.push_str(name);
        rewritten.push_str(": ");
        rewritten.push_str(value);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str("Connection: close\r\n\r\n");
    if !write_bounded(&mut upstream, rewritten.as_bytes()).await {
        return Ok(());
    }

    if req.has_transfer_encoding {
        // Chunked request body: relay with idle timeout (upstream `Connection: close` still stops
        // reuse after the first request, and we reject any Transfer-Encoding other than chunked).
        if !leftover.is_empty() && !write_bounded(&mut upstream, &leftover).await {
            return Ok(());
        }
        relay_with_idle_timeout(&mut client, &mut upstream, TUNNEL_IDLE_TIMEOUT).await;
        return Ok(());
    }

    let expected_body = req.content_length.unwrap_or(0);
    if (leftover.len() as u64) > expected_body {
        // Client pipelined extra bytes past Content-Length: refuse smuggling attempt.
        let _ = write_bounded(&mut client, RESP_400).await;
        return Ok(());
    }
    if !leftover.is_empty() && !write_bounded(&mut upstream, &leftover).await {
        return Ok(());
    }
    let mut remaining = expected_body - (leftover.len() as u64);
    let mut body_buf = [0u8; 16 * 1024];
    while remaining > 0 {
        let want = (remaining as usize).min(body_buf.len());
        match tokio::time::timeout(TUNNEL_IDLE_TIMEOUT, client.read(&mut body_buf[..want])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                if !write_bounded(&mut upstream, &body_buf[..n]).await {
                    return Ok(());
                }
                remaining -= n as u64;
            }
        }
    }
    let _ = upstream.shutdown().await;

    // Stream upstream response back to client with idle timeout (no further client->upstream bytes).
    let mut resp_buf = [0u8; 16 * 1024];
    loop {
        match tokio::time::timeout(TUNNEL_IDLE_TIMEOUT, upstream.read(&mut resp_buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                if !write_bounded(&mut client, &resp_buf[..n]).await {
                    break;
                }
            }
        }
    }
    let _ = client.shutdown().await;
    Ok(())
}

enum HeaderRead {
    Complete(usize),
    Eof,
    TooLarge,
}

async fn read_request_header<S: AsyncRead + Unpin>(
    client: &mut S,
    buf: &mut Vec<u8>,
) -> std::io::Result<HeaderRead> {
    let mut chunk = [0u8; 1024];
    loop {
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(HeaderRead::Eof);
        }
        // Resume the terminator search slightly before the new data (terminator may straddle).
        let search_from = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf[search_from..]) {
            let end = search_from + pos;
            if end > MAX_HEADER_BYTES {
                return Ok(HeaderRead::TooLarge);
            }
            return Ok(HeaderRead::Complete(end));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Ok(HeaderRead::TooLarge);
        }
    }
}

/// Parsed and validated proxy request.
#[derive(Debug)]
struct ProxyRequest {
    method: String,
    version: String,
    is_connect: bool,
    host: String,
    port: u16,
    /// Origin-form path (empty for CONNECT).
    path: String,
    /// Validated `Content-Length` if present.
    content_length: Option<u64>,
    /// Whether `Transfer-Encoding` is present.
    has_transfer_encoding: bool,
    /// Forwardable end-to-end headers (hop-by-hop already removed).
    headers: Vec<(String, String)>,
}

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "upgrade",
    "te",
    "trailer",
    "proxy-authorization",
    "proxy-authenticate",
];

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Strict HTTP/1.x request-header parser. `header` includes the terminating `\r\n\r\n`.
fn parse_request(header: &[u8]) -> Result<ProxyRequest, &'static str> {
    let text = std::str::from_utf8(header).map_err(|_| "non-UTF-8 header")?;
    let text = text
        .strip_suffix("\r\n\r\n")
        .ok_or("missing CRLF CRLF terminator")?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or("empty request")?;
    if request_line.contains(['\r', '\n']) {
        return Err("bare CR/LF in request line");
    }

    let parts: Vec<&str> = request_line.split(' ').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err("malformed request line");
    }
    let (method, raw_target, version) = (parts[0], parts[1], parts[2]);
    if !method.bytes().all(is_tchar) {
        return Err("invalid method");
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err("unsupported HTTP version");
    }
    if raw_target.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err("invalid request target");
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut host_header: Option<String> = None;
    let mut connection_tokens: Vec<String> = Vec::new();
    let mut content_lengths: Vec<String> = Vec::new();
    let mut has_transfer_encoding = false;

    for line in lines {
        if line.is_empty() {
            return Err("empty header line inside header block");
        }
        if line.contains(['\r', '\n']) {
            return Err("bare CR/LF in header");
        }
        if line.starts_with([' ', '\t']) {
            return Err("obsolete line folding (obs-fold) is not allowed");
        }
        let (name, value) = line.split_once(':').ok_or("header without colon")?;
        let name = name.trim_start();
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err("invalid header name");
        }
        let value = value.trim_matches([' ', '\t']);
        if value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err("control character in header value");
        }
        let lname = name.to_ascii_lowercase();
        match lname.as_str() {
            "host" => {
                if host_header.is_some() {
                    return Err("duplicate Host header");
                }
                host_header = Some(value.to_string());
            }
            "connection" | "proxy-connection" => {
                connection_tokens.extend(
                    value
                        .split(',')
                        .map(|t| t.trim().to_ascii_lowercase())
                        .filter(|t| !t.is_empty()),
                );
            }
            "content-length" => content_lengths.push(value.to_string()),
            "transfer-encoding" => has_transfer_encoding = true,
            _ => {}
        }
        if HOP_BY_HOP_HEADERS.contains(&lname.as_str()) {
            continue;
        }
        headers.push((name.to_string(), value.to_string()));
    }

    // Request smuggling defenses.
    if has_transfer_encoding && !content_lengths.is_empty() {
        return Err("both Transfer-Encoding and Content-Length present");
    }
    if content_lengths.len() > 1 {
        return Err("duplicate Content-Length headers");
    }
    let parsed_content_length = if let Some(first) = content_lengths.first() {
        if !first.bytes().all(|b| b.is_ascii_digit()) || first.is_empty() {
            return Err("invalid Content-Length");
        }
        let cl = first
            .parse::<u64>()
            .map_err(|_| "Content-Length overflows u64")?;
        Some(cl)
    } else {
        None
    };
    // Drop headers nominated as hop-by-hop by the `Connection` header (RFC 9110 §7.6.1),
    // but NEVER let a client strip framing or authority headers (`Host`, `Content-Length`,
    // `Transfer-Encoding`).
    if !connection_tokens.is_empty() {
        headers.retain(|(n, _)| {
            let l = n.to_ascii_lowercase();
            matches!(l.as_str(), "host" | "content-length" | "transfer-encoding")
                || !connection_tokens.contains(&l)
        });
    }

    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    if is_connect {
        let (host, port) = parse_host_port(raw_target, 443).ok_or("invalid CONNECT authority")?;
        return Ok(ProxyRequest {
            method: method.to_string(),
            version: version.to_string(),
            is_connect,
            host,
            port,
            path: String::new(),
            content_length: parsed_content_length,
            has_transfer_encoding,
            headers,
        });
    }

    let (host, port, path) = if raw_target.len() >= 7
        && raw_target.as_bytes()[..7].eq_ignore_ascii_case(b"http://")
    {
        let rest = &raw_target[7..];
        let split_at = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(split_at);
        if authority.contains('@') {
            return Err("userinfo in absolute-URI authority");
        }
        let (host, port) = parse_host_port(authority, 80).ok_or("invalid URI authority")?;
        let tail = tail.split('#').next().unwrap_or("");
        let path = if tail.starts_with('/') {
            tail.to_string()
        } else {
            format!("/{tail}")
        };
        if let Some(h) = &host_header {
            let (hh, hp) = parse_host_port(h, 80).ok_or("invalid Host header")?;
            if !hh.eq_ignore_ascii_case(&host) || hp != port {
                return Err("Host header does not match absolute-URI authority");
            }
        }
        (host, port, path)
    } else if raw_target.starts_with('/') {
        let h = host_header.as_deref().ok_or("missing Host header")?;
        let (host, port) = parse_host_port(h, 80).ok_or("invalid Host header")?;
        (host, port, raw_target.to_string())
    } else {
        return Err("unsupported request-target form or scheme");
    };

    Ok(ProxyRequest {
        method: method.to_string(),
        version: version.to_string(),
        is_connect,
        host,
        port,
        path,
        content_length: parsed_content_length,
        has_transfer_encoding,
        headers,
    })
}

enum ResolveError {
    Forbidden,
    LookupFailed(std::io::Error),
    Timeout,
}

/// Resolve host via DNS and validate EVERY returned IP address against the SSRF policy
/// before connecting directly to the validated `SocketAddr` (prevents DNS rebinding,
/// decimal/octal/hex IP obfuscation, trailing-dot domains, and IPv4-mapped IPv6 bypasses).
async fn resolve_and_validate(
    host: &str,
    port: u16,
    policy: HttpProxyPolicy,
) -> Result<SocketAddr, ResolveError> {
    if !is_hostname_and_port_allowed(host, port, policy) {
        return Err(ResolveError::Forbidden);
    }

    let clean_host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');

    // Fast path for literal IP addresses (avoids unnecessary DNS lookup).
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if !is_ip_allowed(ip, policy) {
            return Err(ResolveError::Forbidden);
        }
        return Ok(SocketAddr::new(ip, port));
    }

    let addrs: Vec<SocketAddr> =
        match tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((clean_host, port))).await
        {
            Ok(Ok(it)) => it.collect(),
            Ok(Err(e)) => return Err(ResolveError::LookupFailed(e)),
            Err(_) => return Err(ResolveError::Timeout),
        };

    if addrs.is_empty() {
        return Err(ResolveError::LookupFailed(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no addresses resolved",
        )));
    }

    // Reject if ANY resolved IP violates policy (blocks dual-homed / rebinding responses).
    for addr in &addrs {
        if !is_ip_allowed(addr.ip(), policy) {
            return Err(ResolveError::Forbidden);
        }
    }

    Ok(addrs[0])
}

/// Static hostname/port pre-check (complemented by post-DNS `is_ip_allowed`).
pub fn is_destination_allowed(host: &str, port: u16) -> bool {
    is_hostname_and_port_allowed(host, port, HttpProxyPolicy::default())
}

pub fn is_hostname_and_port_allowed(host: &str, port: u16, policy: HttpProxyPolicy) -> bool {
    if port == 0 {
        return false;
    }
    let host_trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if host_trimmed.is_empty() {
        return false;
    }
    let host_lower = host_trimmed.to_ascii_lowercase();

    if policy.block_metadata
        && (host_lower == "169.254.169.254"
            || host_lower.starts_with("169.254.")
            || host_lower == "100.100.100.200"
            || host_lower == "metadata.google.internal"
            || host_lower == "metadata"
            || host_lower == "instance-data"
            || host_lower.ends_with(".internal"))
    {
        return false;
    }

    if policy.block_loopback && (host_lower == "localhost" || host_lower.ends_with(".localhost")) {
        return false;
    }

    if let Ok(ip) = host_trimmed.parse::<IpAddr>() {
        return is_ip_allowed(ip, policy);
    }

    // Reject obfuscated single-integer / hex / octal IPv4 forms before DNS resolution if they
    // decode to a disallowed IPv4 address.
    if let Some(v4) = parse_nonstandard_ipv4(host_trimmed) {
        return is_ip_allowed(IpAddr::V4(v4), policy);
    }

    true
}

/// Validate a concrete resolved `IpAddr` against SSRF policy, including IPv4 addresses
/// embedded in IPv6 transition mechanisms.
pub fn is_ip_allowed(ip: IpAddr, policy: HttpProxyPolicy) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ipv4_allowed(v4, policy),
        IpAddr::V6(v6) => is_ipv6_allowed(v6, policy),
    }
}

fn embedded_v4(seg_hi: u16, seg_lo: u16) -> Ipv4Addr {
    Ipv4Addr::from(((seg_hi as u32) << 16) | seg_lo as u32)
}

fn is_ipv6_allowed(v6: Ipv6Addr, policy: HttpProxyPolicy) -> bool {
    let s = v6.segments();

    // IPv4-mapped `::ffff:a.b.c.d`.
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return is_ipv4_allowed(mapped_v4, policy);
    }
    if v6.is_unspecified() || v6.is_multicast() {
        return false;
    }
    if v6.is_loopback() {
        return !policy.block_loopback;
    }
    // Deprecated IPv4-compatible `::a.b.c.d` (::/96): never globally routable; always block.
    if s[..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
    // SIIT IPv4-translated `::ffff:0:a.b.c.d` (::ffff:0:0:0/96).
    if s[..6] == [0, 0, 0, 0, 0xffff, 0] {
        return is_ipv4_allowed(embedded_v4(s[6], s[7]), policy);
    }
    // NAT64 well-known prefix 64:ff9b::/96.
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return is_ipv4_allowed(embedded_v4(s[6], s[7]), policy);
    }
    // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215): local network translation, so
    // treat as private; otherwise validate both plausible RFC 6052 embeddings.
    if s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1 {
        if policy.block_private {
            return false;
        }
        // /96 embedding (last 32 bits) and /48 embedding (bits 48..64 + 72..88).
        let v4_96 = embedded_v4(s[6], s[7]);
        let v4_48 = Ipv4Addr::new(
            (s[3] >> 8) as u8,
            s[3] as u8,
            (s[4] & 0xff) as u8,
            (s[5] >> 8) as u8,
        );
        return is_ipv4_allowed(v4_96, policy) && is_ipv4_allowed(v4_48, policy);
    }
    // 6to4 2002::/16: IPv4 embedded in bits 16..48.
    if s[0] == 0x2002 {
        return is_ipv4_allowed(embedded_v4(s[1], s[2]), policy);
    }
    // Teredo 2001::/32: tunnels to arbitrary (obfuscated) IPv4 endpoints; always block.
    if s[0] == 0x2001 && s[1] == 0 {
        return false;
    }
    // Discard-only 100::/64.
    if s[..4] == [0x100, 0, 0, 0] {
        return false;
    }
    let link_local = (s[0] & 0xffc0) == 0xfe80;
    if (policy.block_metadata || policy.block_private) && link_local {
        return false;
    }
    if policy.block_metadata && is_aws_imds_v6(v6) {
        return false;
    }
    if policy.block_private {
        let site_local = (s[0] & 0xffc0) == 0xfec0;
        let documentation = (s[0] == 0x2001 && s[1] == 0x0db8)
            || (s[0] == 0x3fff && (s[1] & 0xf000) == 0); // RFC 9637 3fff::/20
        let benchmarking = s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0;
        let orchid = s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020);
        let srv6_sid = s[0] == 0x5f00; // RFC 9602 5f00::/16
        if is_ipv6_ula(v6) || site_local || documentation || benchmarking || orchid || srv6_sid {
            return false;
        }
    }
    true
}

fn is_ipv4_allowed(v4: Ipv4Addr, policy: HttpProxyPolicy) -> bool {
    let o = v4.octets();
    let bits = u32::from(v4);
    let in_net = |net: u32, prefix: u32| -> bool {
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        (bits & mask) == (net & mask)
    };

    // "This network" 0.0.0.0/8, reserved 240.0.0.0/4 (incl. broadcast), multicast 224/4.
    if o[0] == 0 || in_net(0xf000_0000, 4) || v4.is_multicast() {
        return false;
    }
    if policy.block_metadata && (v4.is_link_local() || v4 == Ipv4Addr::new(100, 100, 100, 200)) {
        return false;
    }
    if policy.block_loopback && v4.is_loopback() {
        return false;
    }
    if policy.block_private {
        let special = v4.is_private()                       // 10/8, 172.16/12, 192.168/16
            || in_net(0x6440_0000, 10)                      // 100.64.0.0/10 CGNAT
            || in_net(0xc612_0000, 15)                      // 198.18.0.0/15 benchmarking
            || in_net(0xc000_0000, 24)                      // 192.0.0.0/24 IETF protocol assignments
            || in_net(0xc000_0200, 24)                      // 192.0.2.0/24 TEST-NET-1
            || in_net(0xc633_6400, 24)                      // 198.51.100.0/24 TEST-NET-2
            || in_net(0xcb00_7100, 24)                      // 203.0.113.0/24 TEST-NET-3
            || in_net(0xc058_6300, 24)                      // 192.88.99.0/24 6to4 relay anycast
            || v4.is_link_local(); // 169.254.0.0/16 is never a legitimate public destination
        if special {
            return false;
        }
    }
    true
}

fn is_ipv6_ula(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_aws_imds_v6(v6: Ipv6Addr) -> bool {
    // AWS IPv6 IMDSv2 endpoint: fd00:ec2::254
    v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
}

/// Parse legacy `inet_aton` integer/hex/octal IPv4 notations (e.g. `2852039166`, `0xa9fea9fe`,
/// `0251.0376.0251.0376`) so they cannot slip past string-based checks.
fn parse_nonstandard_ipv4(s: &str) -> Option<Ipv4Addr> {
    let parse_part = |p: &str| -> Option<u32> {
        if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).ok()
        } else if p.len() > 1 && p.starts_with('0') {
            u32::from_str_radix(p, 8).ok()
        } else {
            p.parse::<u32>().ok()
        }
    };

    let parts: Vec<&str> = s.split('.').collect();
    match parts.len() {
        1 => {
            let val = parse_part(parts[0])?;
            Some(Ipv4Addr::from(val))
        }
        2 => {
            let a = parse_part(parts[0])?;
            let b = parse_part(parts[1])?;
            if a <= 0xff && b <= 0xff_ffff {
                Some(Ipv4Addr::from((a << 24) | b))
            } else {
                None
            }
        }
        3 => {
            let a = parse_part(parts[0])?;
            let b = parse_part(parts[1])?;
            let c = parse_part(parts[2])?;
            if a <= 0xff && b <= 0xff && c <= 0xffff {
                Some(Ipv4Addr::from((a << 24) | (b << 16) | c))
            } else {
                None
            }
        }
        4 => {
            let a = parse_part(parts[0])?;
            let b = parse_part(parts[1])?;
            let c = parse_part(parts[2])?;
            let d = parse_part(parts[3])?;
            if a <= 0xff && b <= 0xff && c <= 0xff && d <= 0xff {
                Some(Ipv4Addr::new(a as u8, b as u8, c as u8, d as u8))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn parse_port(p: &str) -> Option<u16> {
    if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    p.parse::<u16>().ok()
}

fn parse_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(inner) = trimmed.strip_prefix('[') {
        let end = inner.find(']')?;
        let host = &inner[..end];
        // Bracketed hosts must be IPv6 literals (no zone ids or garbage).
        host.parse::<Ipv6Addr>().ok()?;
        let rest = &inner[end + 1..];
        if rest.is_empty() {
            return Some((host.to_string(), default_port));
        }
        let port = parse_port(rest.strip_prefix(':')?)?;
        return Some((host.to_string(), port));
    }
    let (h, port) = match trimmed.split_once(':') {
        Some((h, p)) => (h, parse_port(p)?),
        None => (trimmed, default_port),
    };
    if h.is_empty()
        || !h
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return None;
    }
    Some((h.to_string(), port))
}

/// Locate the end of the header block (`\r\n\r\n` ONLY; bare `\n\n` is not accepted).
fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d() -> HttpProxyPolicy {
        HttpProxyPolicy::default()
    }

    fn ip_ok(s: &str) -> bool {
        is_ip_allowed(s.parse().unwrap(), d())
    }

    #[test]
    fn ssrf_blocks_obfuscated_and_mapped_addresses() {
        assert!(!is_destination_allowed("169.254.169.254", 80));
        assert!(!is_destination_allowed("::ffff:169.254.169.254", 80));
        assert!(!is_destination_allowed("[::ffff:169.254.169.254]", 80));
        assert!(!is_destination_allowed("2852039166", 80));
        assert!(!is_destination_allowed("0xa9fea9fe", 80));
        assert!(!is_destination_allowed("0251.0376.0251.0376", 80));
        assert!(!is_destination_allowed("metadata.google.internal.", 80));
        assert!(!is_destination_allowed("fd00:ec2::254", 80));
        assert!(!is_destination_allowed("127.0.0.1", 5555));
        assert!(!is_destination_allowed("::1", 5555));
        assert!(!is_destination_allowed("10.0.0.1", 80));
        assert!(!is_destination_allowed("192.168.1.1", 80));
        assert!(is_destination_allowed("93.184.216.34", 443));
    }

    #[test]
    fn ipv4_compatible_v6_blocked() {
        assert!(!ip_ok("::127.0.0.1"));
        assert!(!ip_ok("::169.254.169.254"));
        assert!(!ip_ok("::8.8.8.8"));
        assert!(!ip_ok("::"));
        // `::1` follows the loopback policy.
        assert!(!ip_ok("::1"));
        assert!(is_ip_allowed("::1".parse().unwrap(), HttpProxyPolicy::allow_loopback()));
    }

    #[test]
    fn siit_embedded_v4_checked() {
        assert!(!ip_ok("::ffff:0:127.0.0.1"));
        assert!(!ip_ok("::ffff:0:169.254.169.254"));
        assert!(!ip_ok("::ffff:0:10.1.2.3"));
        assert!(ip_ok("::ffff:0:93.184.216.34"));
    }

    #[test]
    fn nat64_embedded_v4_checked() {
        assert!(!ip_ok("64:ff9b::127.0.0.1"));
        assert!(!ip_ok("64:ff9b::169.254.169.254"));
        assert!(!ip_ok("64:ff9b::192.168.0.1"));
        assert!(ip_ok("64:ff9b::93.184.216.34"));
        // Local-use NAT64 prefix is private.
        assert!(!ip_ok("64:ff9b:1::93.184.216.34"));
        assert!(!ip_ok("64:ff9b:1:7f00:1::"));
    }

    #[test]
    fn sixtofour_embedded_v4_checked() {
        assert!(!ip_ok("2002:7f00:0001::1")); // 127.0.0.1
        assert!(!ip_ok("2002:a9fe:a9fe::1")); // 169.254.169.254
        assert!(!ip_ok("2002:0a00:0001::")); // 10.0.0.1
        assert!(ip_ok("2002:5db8:d822::1")); // 93.184.216.34
    }

    #[test]
    fn teredo_and_site_local_blocked() {
        assert!(!ip_ok("2001::1"));
        assert!(!ip_ok("2001:0:4136:e378:8000:63bf:3fff:fdd2"));
        assert!(!ip_ok("fec0::1"));
        assert!(!ip_ok("feff::1"));
        assert!(!ip_ok("fe80::1"));
        assert!(!ip_ok("fc00::1"));
        assert!(!ip_ok("2001:db8::1"));
        assert!(!ip_ok("ff02::1"));
        let open = HttpProxyPolicy {
            block_metadata: false,
            block_loopback: false,
            block_private: false,
            connect_allowed_ports: None,
            http_allowed_ports: None,
        };
        assert!(is_ip_allowed("fec0::1".parse().unwrap(), open));
        assert!(!is_ip_allowed("2001::1".parse().unwrap(), open));
        assert!(ip_ok("2606:4700:4700::1111"));
    }

    #[test]
    fn special_ipv4_ranges_blocked() {
        for a in [
            "198.18.0.1",
            "198.19.255.254",
            "192.0.0.8",
            "240.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "100.100.100.200",
            "224.0.0.1",
            "172.16.0.1",
        ] {
            assert!(!ip_ok(a), "{a} must be blocked");
        }
        assert!(ip_ok("100.128.0.1"));
        assert!(ip_ok("198.20.0.1"));
        assert!(ip_ok("8.8.8.8"));
        // Metadata blocked even when private ranges are allowed.
        let meta_only = HttpProxyPolicy {
            block_metadata: true,
            block_loopback: false,
            block_private: false,
            connect_allowed_ports: None,
            http_allowed_ports: None,
        };
        assert!(!is_ip_allowed("100.100.100.200".parse().unwrap(), meta_only));
        assert!(is_ip_allowed("100.64.0.1".parse().unwrap(), meta_only));
        assert!(!is_destination_allowed("100.100.100.200", 80));
    }

    #[test]
    fn connect_port_allow_list() {
        assert!(d().is_connect_port_allowed(443));
        assert!(d().is_connect_port_allowed(8443));
        assert!(!d().is_connect_port_allowed(22));
        assert!(!d().is_connect_port_allowed(0));
        assert!(HttpProxyPolicy::allow_loopback().is_connect_port_allowed(12345));
    }

    #[test]
    fn header_terminator_crlf_only() {
        assert_eq!(find_header_end(b"GET / HTTP/1.1\n\n"), None);
        assert_eq!(find_header_end(b"GET / HTTP/1.1\r\n\r\nX"), Some(18));
    }

    #[test]
    fn parse_rejects_smuggling_vectors() {
        // obs-fold
        assert!(parse_request(b"GET http://a.com/ HTTP/1.1\r\nX-A: b\r\n c\r\n\r\n").is_err());
        // duplicate Host
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: a.com\r\nhost: b.com\r\n\r\n").is_err());
        // Host / authority mismatch
        assert!(parse_request(b"GET http://a.com/ HTTP/1.1\r\nHost: b.com\r\n\r\n").is_err());
        assert!(parse_request(b"GET http://a.com/ HTTP/1.1\r\nHost: a.com:81\r\n\r\n").is_err());
        // bare LF inside header block
        assert!(parse_request(b"GET http://a.com/ HTTP/1.1\nHost: a.com\r\n\r\n").is_err());
        // whitespace before colon
        assert!(parse_request(b"GET http://a.com/ HTTP/1.1\r\nHost : a.com\r\n\r\n").is_err());
        // CL + TE
        assert!(
            parse_request(
                b"POST http://a.com/ HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"
            )
            .is_err()
        );
        // non-http scheme / userinfo
        assert!(parse_request(b"GET https://a.com/ HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_request(b"GET http://u@a.com/ HTTP/1.1\r\n\r\n").is_err());
        // CRLF injection in method
        assert!(parse_request(b"GET\r\nInjected: evil / HTTP/1.1\r\n\r\n").is_err());
    }

    #[test]
    fn parse_accepts_and_strips_hop_by_hop() {
        let r = parse_request(
            b"GET HTTP://Example.com:8080/p?q=1 HTTP/1.1\r\nHost: example.com:8080\r\n\
              Connection: close, X-Secret\r\nX-Secret: s\r\nkeep-alive: 5\r\n\
              Proxy-Authorization: Basic Zm9v\r\nUPGRADE: websocket\r\nTE: trailers\r\n\
              Trailer: X\r\nProxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.host, "Example.com");
        assert_eq!(r.port, 8080);
        assert_eq!(r.path, "/p?q=1");
        let names: Vec<String> = r.headers.iter().map(|(n, _)| n.to_ascii_lowercase()).collect();
        assert_eq!(names, vec!["host", "accept"]);

        let r = parse_request(b"GET http://a.com?x HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(r.path, "/?x");
        let r = parse_request(b"CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert!(r.is_connect);
        assert_eq!((r.host.as_str(), r.port), ("example.com", 443));
        let r = parse_request(b"CONNECT [2606:4700::1]:8443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!((r.host.as_str(), r.port), ("2606:4700::1", 8443));
    }

    #[test]
    fn host_port_parsing_strict() {
        assert!(parse_host_port("a.com:+80", 80).is_none());
        assert!(parse_host_port("a com:80", 80).is_none());
        assert!(parse_host_port("[fe80::1%eth0]:80", 80).is_none());
        assert!(parse_host_port("[nothex]:80", 80).is_none());
        assert_eq!(parse_host_port("a.com", 80), Some(("a.com".into(), 80)));
    }
}
