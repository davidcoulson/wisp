use std::net::{IpAddr, SocketAddr};
use std::sync::Once;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use http::header::{HOST, HeaderName, HeaderValue};
use rustls::pki_types::DnsName;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use url::{Host, Url};
use wisp_helper_ctl::WstunnelSpec;
use wstunnel as ext_wstunnel;
use wstunnel::config as ext_config;
use wstunnel::executor as ext_executor;
use wstunnel::tunnel::ca_reloader as ext_ca;

static CA_RELOADER: Once = Once::new();

/// Embedded WebSocket tunnel client forwarding local loopback UDP traffic to the remote `wstunnel` server
pub struct Client {
    spec: WstunnelSpec,
    local_udp_port: u16,
    server_ip: Option<IpAddr>,
}

impl Client {
    /// Creates a WebSocket tunnel client listening on `127.0.0.1:{local_udp_port}` that dials `server_ip` when the server URL has a host name
    pub fn new(spec: WstunnelSpec, local_udp_port: u16, server_ip: Option<IpAddr>) -> Self {
        Self {
            spec,
            local_udp_port,
            server_ip,
        }
    }

    /// Runs the embedded `wstunnel` client until `cancel` is triggered or a fatal transport error occurs; `connect_error` follows the last connection attempt
    pub async fn run(&self, cancel: CancellationToken, connect_error: watch::Sender<Option<String>>) -> Result<()> {
        let (remote_host, remote_port) = self.spec.parse_remote_target()?;
        let mut remote_url = Url::parse(self.spec.server_url.trim()).context("failed to parse wstunnel server_url")?;
        let mut http_headers = Vec::new();
        for (name, value) in self.spec.parse_http_headers()? {
            let mut value = HeaderValue::from_str(value).with_context(|| format!("invalid value for HTTP header {name}"))?;
            value.set_sensitive(true);
            http_headers.push((HeaderName::from_bytes(name.as_bytes())?, value));
        }
        let server = remote_url.host_str().unwrap_or_default().to_string();
        let tls_sni_override = pin_server_ip(&mut remote_url, &mut http_headers, self.server_ip)?;

        log::info!("starting embedded wstunnel client, local_port={}, remote_target={remote_host}:{remote_port}, server={server}", self.local_udp_port);

        CA_RELOADER.call_once(|| drop(ext_ca::SystemCaReloader::start(None)));

        let local_bind = SocketAddr::from(([127, 0, 0, 1], self.local_udp_port));
        let tunnel_mapping = ext_config::LocalToRemote {
            // Each network change opens a new flow, so idle ones must end; an idle tunnel dials again on its next packet
            local_protocol: ext_wstunnel::LocalProtocol::Udp {
                timeout: Some(Duration::from_secs(180)),
            },
            local: local_bind,
            remote: (remote_host, remote_port),
        };

        let req = ext_config::ClientCreationRequest {
            connect_error: Some(connect_error),
            local_to_remote: vec![tunnel_mapping],
            remote_to_local: Vec::new(),
            socket_so_mark: None,
            connection_min_idle: 0,
            connection_retry_max_backoff: Duration::from_secs(30),
            reverse_tunnel_connection_retry_max_backoff: Duration::from_secs(1),
            tls_sni_override,
            tls_sni_disable: false,
            tls_ech_enable: false,
            tls_verify_certificate: self.spec.tls_verify_certificate,
            http_proxy: None,
            http_proxy_login: None,
            http_proxy_password: None,
            http_upgrade_path_prefix: self.spec.path_prefix.clone(),
            http_upgrade_credentials: None,
            websocket_ping_frequency: Some(Duration::from_secs(self.spec.ping_frequency_sec)),
            // RFC 6455 requires it of clients, and proxies such as Cloudflare may rely on it; the server needs --websocket-mask-frame
            websocket_mask_frame: true,
            http_headers,
            http_headers_file: None,
            remote_addr: remote_url,
            tls_certificate: None,
            tls_private_key: None,
            dns_resolver: Vec::new(),
            dns_resolver_prefer_ipv4: true,
        };

        tokio::select! {
            _ = cancel.cancelled() => {
                log::info!("wstunnel client cancelled, closing websocket tunnel");
                Ok(())
            }
            // This executor aborts the listener and websocket tasks on drop, the default one leaves them running
            r = ext_wstunnel::run_client(req, ext_executor::JoinSetTokioExecutor::default()) => {
                // Its listener runs until cancelled, so even a clean return means the tunnel is gone
                Err(r.err().map_or_else(|| anyhow!("wstunnel client stopped unexpectedly"), |e| anyhow!("wstunnel client exited with error: {e:#}")))
            }
        }
    }
}

/// Replaces the host name in `url` with `server_ip`, so wstunnel dials the address that has the bypass route
///
/// Returns the original name for TLS, and adds it as the `Host` header unless the profile sets one
/// Shorter than the answer timeout of the control client, so that the reason arrives
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Opens one WebSocket connection to the server of `spec`, as a tunnel would, and returns how long it took; nothing is routed
pub async fn probe(spec: WstunnelSpec) -> Result<Duration> {
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    // Free at this moment; the client binds it right away
    let port = std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port();
    let client = Client::new(spec, port, None);
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let (connect_error, mut result) = watch::channel(None);
    let running = tokio::spawn(async move { client.run(stop, connect_error).await });

    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(PROBE_TIMEOUT, async {
        loop {
            // The client only dials once a packet arrives, and its listener may not be up yet; the one byte is no WireGuard message
            let _ = sender.send_to(&[0], ("127.0.0.1", port)).await;
            // A closed channel means the client ended, which is no answer of the server
            match tokio::time::timeout(Duration::from_millis(100), result.changed()).await {
                Ok(Ok(())) => break result.borrow_and_update().clone(),
                Ok(Err(_)) => break Some(String::from("the WebSocket client stopped before it connected")),
                Err(_) => {}
            }
            if running.is_finished() {
                break Some(String::from("the WebSocket client stopped before it connected"));
            }
        }
    })
    .await;
    let elapsed = started.elapsed();
    cancel.cancel();
    let _ = running.await;
    match outcome {
        Ok(None) => Ok(elapsed),
        Ok(Some(err)) => Err(anyhow!(err)),
        Err(_) => Err(anyhow!("no answer from the server within {} seconds", PROBE_TIMEOUT.as_secs())),
    }
}

// shortcut: one address per session, reconnect the tunnel if the server moves; pin a list when failover matters
fn pin_server_ip(url: &mut Url, headers: &mut Vec<(HeaderName, HeaderValue)>, server_ip: Option<IpAddr>) -> Result<Option<DnsName<'static>>> {
    let (Some(Host::Domain(domain)), Some(ip)) = (url.host().map(|host| host.to_owned()), server_ip) else {
        return Ok(None);
    };
    if !headers.iter().any(|(name, _)| name == HOST) {
        let host = url.port().map_or_else(|| domain.clone(), |port| format!("{domain}:{port}"));
        headers.push((HOST, HeaderValue::from_str(&host).context("invalid wstunnel server host")?));
    }
    url.set_ip_host(ip).map_err(|()| anyhow!("cannot set the wstunnel server address"))?;
    DnsName::try_from(domain).map(Some).context("invalid wstunnel server host name")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_client_sends_headers_and_releases_its_port_when_cancelled() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = server.local_addr().unwrap().port();
        let udp_port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let spec = WstunnelSpec {
            // `.invalid` never resolves, so a connection proves the pinned address was used
            server_url: format!("ws://vpn.invalid:{server_port}"),
            path_prefix: String::from("v1"),
            remote_wg_addr: String::from("51820"),
            ping_frequency_sec: 20,
            tls_verify_certificate: true,
            direct_first: false,
            http_headers: vec![String::from("CF-Access-Client-Id: abc")],
        };
        let client = Client::new(spec, udp_port, Some(IpAddr::from([127, 0, 0, 1])));
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let (connect_error, mut failure) = watch::channel(None);
        let running = tokio::spawn(async move { client.run(stop, connect_error).await });

        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut stream = loop {
            // Sent again until the client's listener is up
            let _ = sender.send_to(b"hi", ("127.0.0.1", udp_port)).await;
            if let Ok(accepted) = tokio::time::timeout(Duration::from_millis(50), server.accept()).await {
                break accepted.unwrap().0;
            }
        };
        let mut request = vec![0u8; 4096];
        let n = stream.read(&mut request).await.unwrap();
        let request = String::from_utf8_lossy(&request[..n]).to_ascii_lowercase();
        assert!(request.contains(&format!("host: vpn.invalid:{server_port}\r\n")), "{request}");
        assert!(request.contains("cf-access-client-id: abc\r\n"), "{request}");

        stream.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n").await.unwrap();
        let failure = tokio::time::timeout(Duration::from_secs(5), failure.wait_for(Option::is_some)).await.unwrap().unwrap().clone().unwrap();
        // The app looks for this text to explain a refused token
        assert!(failure.contains("Invalid status code: 403"), "{failure}");

        cancel.cancel();
        running.await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        std::net::UdpSocket::bind(("127.0.0.1", udp_port)).expect("listener still running after cancel");
    }

    // shortcut: only the refusal is tested, an accepted upgrade needs a WebSocket server; add one if the probe grows
    #[tokio::test]
    async fn test_probe_reports_why_the_server_refused() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let spec = WstunnelSpec {
            server_url: format!("ws://127.0.0.1:{}", server.local_addr().unwrap().port()),
            path_prefix: String::from("v1"),
            remote_wg_addr: String::from("51820"),
            ping_frequency_sec: 20,
            tls_verify_certificate: true,
            direct_first: false,
            http_headers: Vec::new(),
        };
        let serving = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut request = vec![0u8; 4096];
            let _ = stream.read(&mut request).await.unwrap();
            stream.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n").await.unwrap();
        });
        let err = probe(spec).await.unwrap_err();
        assert!(err.to_string().contains("Invalid status code: 403"), "{err:#}");
        serving.await.unwrap();
    }

    #[test]
    fn test_pin_server_ip_keeps_name_for_tls_and_host_header() {
        let ip = Some(IpAddr::from([203, 0, 113, 9]));

        for (raw, pinned, host) in [
            ("wss://vpn.example.com", "wss://203.0.113.9/", "vpn.example.com"),
            ("wss://vpn.example.com:8443", "wss://203.0.113.9:8443/", "vpn.example.com:8443"),
        ] {
            let mut url = Url::parse(raw).unwrap();
            let mut headers = Vec::new();
            let sni = pin_server_ip(&mut url, &mut headers, ip).unwrap().unwrap();
            assert_eq!((sni.as_ref(), url.as_str()), ("vpn.example.com", pinned));
            assert_eq!(headers, [(HOST, HeaderValue::from_static(host))]);
        }

        let mut url = Url::parse("wss://vpn.example.com").unwrap();
        let mut headers = vec![(HOST, HeaderValue::from_static("front.example.com"))];
        pin_server_ip(&mut url, &mut headers, ip).unwrap();
        assert_eq!(headers.len(), 1);

        let mut url = Url::parse("wss://198.51.100.1:443").unwrap();
        assert!(pin_server_ip(&mut url, &mut Vec::new(), ip).unwrap().is_none());
        assert_eq!(url.host_str(), Some("198.51.100.1"));
    }
}
