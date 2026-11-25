// SPDX-License-Identifier: AGPL-3.0-only

//! In-process transparent `:53` interception into [`daer_dns::Resolver`] (ADR-0054).
//!
//! When `[dns]` interception is active, `:53` UDP and TCP flows arriving at the control
//! plane are answered by `daer-dns::Resolver` without requiring `[dns].bind` or host
//! `/etc/resolv.conf` modifications. Queries whose `[dns.request]` policy evaluates to
//! `asis` are handed back to normal `[routing]` without consuming stream bytes.

use std::sync::Arc;
use std::time::{Duration, Instant};

use daer_dns::Resolver;
use daer_outbound::Upstream;
use daer_relay::relay::DatagramAction;
use daer_relay::{Accepted, FlowFacts, RelayError};
use tokio::net::TcpStream;

/// Port intercepted for transparent DNS resolution.
pub const DNS_PORT: u16 = 53;

/// Maximum time spent peeking the first TCP DNS query for an `asis` check.
const TCP_PEEK_BUDGET: Duration = Duration::from_millis(50);

/// Interval between TCP peek retries while waiting for the first query bytes.
const TCP_PEEK_INTERVAL: Duration = Duration::from_millis(2);

/// Maximum size of a single DNS-over-TCP message peeked for `asis` detection.
const MAX_TCP_PEEK_BYTES: usize = 2 + daer_dns::UDP_MAX_LIMIT;

/// Duplex buffer size for an intercepted TCP DNS stream.
const TCP_DUPLEX_BUFFER: usize = 65_536;

/// Attempts to intercept a UDP `:53` datagram into `resolver` statelessly.
///
/// Returns `None` when the datagram parses as a DNS query whose `[dns.request]` policy
/// evaluates to `asis`, allowing the caller to fall through to normal `[routing]`.
/// Otherwise returns [`DatagramAction::Reply`], which resolves the single query on a
/// short-lived task without consuming a datagram session table slot or reply pump.
#[must_use]
pub fn try_intercept_datagram(
    facts: FlowFacts,
    payload: &[u8],
    resolver: &Arc<Resolver>,
) -> Option<DatagramAction> {
    if let Ok(query) = daer_dns::wire::parse(payload)
        && resolver.is_asis(&query)
    {
        return None;
    }

    let resolver = Arc::clone(resolver);
    let owned_payload = payload.to_vec();
    let peer = facts.source;
    Some(DatagramAction::Reply(Box::pin(async move {
        daer_dns::resolve_datagram(&resolver, &owned_payload, peer).await
    })))
}

/// Attempts to intercept a TCP `:53` flow into `resolver`.
///
/// Peeks the first length-prefixed query without consuming bytes from `flow.stream`.
/// Returns `Ok(None)` when `[dns.request]` evaluates that query to `asis`, leaving
/// `flow.stream` intact for normal outbound dialing.
///
/// # Errors
///
/// Currently infallible (`Ok(...)`), returning `Result` to match `Router::resolve`.
pub async fn try_intercept_tcp(
    flow: &Accepted,
    resolver: &Arc<Resolver>,
) -> Result<Option<Upstream>, RelayError> {
    if peek_is_asis(&flow.stream, resolver).await {
        return Ok(None);
    }

    let (client_half, server_half) = tokio::io::duplex(TCP_DUPLEX_BUFFER);
    let resolver = Arc::clone(resolver);
    let peer = flow.source;
    tokio::spawn(async move {
        if let Err(error) = daer_dns::serve_tcp_stream(server_half, peer, resolver).await {
            daer_observe::debug!(
                daer_observe::EventCode::DnsTcpConnectionEnded,
                %error,
                peer = %peer,
                "intercepted dns tcp stream ended"
            );
        }
    });

    Ok(Some(Box::new(client_half)))
}

/// Peeks the first length-prefixed DNS query on `stream` without consuming it.
async fn peek_is_asis(stream: &TcpStream, resolver: &Resolver) -> bool {
    let deadline = Instant::now() + TCP_PEEK_BUDGET;
    let mut buffer = vec![0u8; MAX_TCP_PEEK_BYTES];

    loop {
        match stream.peek(&mut buffer).await {
            Ok(0) => return false,
            Ok(read) if read >= 2 => {
                let length = usize::from(u16::from_be_bytes([buffer[0], buffer[1]]));
                if length == 0 || 2 + length > buffer.len() {
                    return false;
                }
                if read >= 2 + length {
                    return daer_dns::wire::parse(&buffer[2..2 + length])
                        .is_ok_and(|query| resolver.is_asis(&query));
                }
            }
            Ok(_) => {}
            Err(_) => return false,
        }

        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(TCP_PEEK_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use daer_dns::wire::{Flags, Message, Name, Question, RecordType};
    use std::future::Future;
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::pin::Pin;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_resolver() -> Arc<Resolver> {
        let config = daer_config::toml_config::load_str(
            r#"
[dns]
upstream = ["unused:udp://127.0.0.1:53"]

[dns.request]
rules = ["qname(asis.test) -> asis", "qname(blocked.test) -> reject"]
default = "unused"

[dns.fake-ip]
enabled = true
"#,
        )
        .expect("config loads");
        Arc::new(Resolver::from_config(&config).expect("resolver builds"))
    }

    fn dns_query_bytes(domain: &str) -> Vec<u8> {
        let msg = Message {
            id: 0x4242,
            flags: Flags(0x0100),
            questions: vec![Question::internet(
                Name::parse(domain).expect("name"),
                RecordType::A,
            )],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        daer_dns::wire::encode(&msg)
    }

    fn sample_facts(dst_port: u16) -> FlowFacts {
        FlowFacts {
            flow_id: daer_observe::FlowId::new(1),
            source: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54321)),
            destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), dst_port)),
        }
    }

    #[tokio::test]
    async fn udp_intercept_answers_fake_ip_and_yields_on_asis() {
        let resolver = test_resolver();
        let facts = sample_facts(53);

        // `asis.test` must NOT be hijacked: returns None so Router falls through.
        let asis_payload = dns_query_bytes("asis.test");
        assert!(try_intercept_datagram(facts, &asis_payload, &resolver).is_none());

        // `example.com` is hijacked and answered statelessly with a Fake-IP.
        let query_payload = dns_query_bytes("example.com");
        let DatagramAction::Reply(reply_future) =
            try_intercept_datagram(facts, &query_payload, &resolver)
                .expect("non-asis query is intercepted")
        else {
            panic!("UDP :53 interception must be stateless DatagramAction::Reply");
        };

        let bytes = reply_future.await.expect("dns reply produced");
        let reply = daer_dns::wire::parse(&bytes).expect("valid dns reply");
        assert_eq!(reply.id, 0x4242);
        assert_eq!(reply.answers.len(), 1);
    }

    #[tokio::test]
    async fn tcp_intercept_yields_on_asis_without_consuming_and_answers_otherwise() {
        let resolver = test_resolver();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        // Case 1: `asis.test` returns None and leaves every byte in the TcpStream.
        let asis_query = dns_query_bytes("asis.test");
        let mut client = TcpStream::connect(addr).await.expect("connect");
        let (server_stream, peer) = listener.accept().await.expect("accept");
        let mut framed = Vec::with_capacity(2 + asis_query.len());
        framed.extend_from_slice(&(asis_query.len() as u16).to_be_bytes());
        framed.extend_from_slice(&asis_query);
        client.write_all(&framed).await.expect("write");

        let accepted = Accepted {
            stream: server_stream,
            source: peer,
            destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)),
            flow_id: daer_observe::FlowId::new(2),
        };
        let intercepted = try_intercept_tcp(&accepted, &resolver).await.expect("ok");
        assert!(intercepted.is_none(), "asis must fall through");

        // Verify all bytes are still intact in `accepted.stream`.
        let mut read_back = vec![0u8; framed.len()];
        let mut stream = accepted.stream;
        stream.read_exact(&mut read_back).await.expect("unconsumed");
        assert_eq!(read_back, framed);

        // Case 2: `blocked.test` is intercepted and answered with REFUSED over duplex.
        let blocked_query = dns_query_bytes("blocked.test");
        let mut client2 = TcpStream::connect(addr).await.expect("connect2");
        let (server_stream2, peer2) = listener.accept().await.expect("accept2");
        let mut framed2 = Vec::with_capacity(2 + blocked_query.len());
        framed2.extend_from_slice(&(blocked_query.len() as u16).to_be_bytes());
        framed2.extend_from_slice(&blocked_query);
        client2.write_all(&framed2).await.expect("write2");
        client2.shutdown().await.expect("shutdown2");

        let accepted2 = Accepted {
            stream: server_stream2,
            source: peer2,
            destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)),
            flow_id: daer_observe::FlowId::new(3),
        };
        let mut upstream = try_intercept_tcp(&accepted2, &resolver)
            .await
            .expect("ok")
            .expect("non-asis tcp query must be intercepted");

        // Bridge accepted2.stream <-> upstream just like daer-relay::splice does.
        let mut s2 = accepted2.stream;
        let splice = tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut s2, &mut upstream).await;
        });

        let mut len_buf = [0u8; 2];
        client2.read_exact(&mut len_buf).await.expect("reply len");
        let reply_len = usize::from(u16::from_be_bytes(len_buf));
        let mut reply_buf = vec![0u8; reply_len];
        client2
            .read_exact(&mut reply_buf)
            .await
            .expect("reply body");
        let reply = daer_dns::wire::parse(&reply_buf).expect("valid dns reply");
        assert_eq!(reply.id, 0x4242);
        assert_eq!(reply.flags.0 & 0x000f, daer_dns::ResponseCode::REFUSED.0);
        let _ = splice.await;
    }

    #[tokio::test]
    async fn intercepted_udp_dns_is_stateless_and_bypasses_full_session_table() {
        // Regression test: transparent UDP :53 queries must be answered statelessly via
        // `DatagramAction::Reply` without consuming a `peers` session slot or spawning a
        // long-lived reply pump. Even with `max_sessions = 0` (table completely full),
        // multiple ephemeral-port DNS queries succeed, `sessions_opened` stays 0, and
        // `Arc<Resolver>` is released immediately once each reply is sent.
        use daer_relay::inbound::udp::{Datagram, DatagramIngress};
        use daer_relay::relay::{
            DatagramRouter, DatagramStats, OpenDatagram, RelayOptions, serve_datagrams,
        };
        use tokio::net::UdpSocket;

        #[derive(Debug)]
        struct TestIngress {
            socket: UdpSocket,
            destination: SocketAddr,
        }

        impl DatagramIngress for TestIngress {
            fn recv<'a>(
                &'a self,
                buffer: &'a mut [u8],
            ) -> Pin<Box<dyn Future<Output = Result<Datagram, RelayError>> + Send + 'a>>
            {
                Box::pin(async move {
                    let (len, source) = self
                        .socket
                        .recv_from(buffer)
                        .await
                        .map_err(RelayError::Socket)?;
                    Ok(Datagram {
                        flow_id: daer_observe::FlowId::new(1),
                        source,
                        destination: self.destination,
                        len,
                    })
                })
            }

            fn send_from<'a>(
                &'a self,
                payload: &'a [u8],
                _source: SocketAddr,
                peer: SocketAddr,
            ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
                Box::pin(async move { self.socket.send_to(payload, peer).await })
            }
        }

        #[derive(Debug)]
        struct TestDnsRouter {
            resolver: Arc<Resolver>,
        }

        impl DatagramRouter for TestDnsRouter {
            fn open_datagram<'a>(
                &'a self,
                facts: FlowFacts,
                initial_payload: &'a [u8],
            ) -> OpenDatagram<'a> {
                let action = try_intercept_datagram(facts, initial_payload, &self.resolver)
                    .expect("example.com must be intercepted");
                Box::pin(async move { Ok(action) })
            }
        }

        let resolver = test_resolver();
        let ingress_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let ingress_addr = ingress_sock.local_addr().expect("addr");
        let ingress: Arc<dyn DatagramIngress> = Arc::new(TestIngress {
            socket: ingress_sock,
            destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 53)),
        });
        let router: Arc<dyn DatagramRouter> = Arc::new(TestDnsRouter {
            resolver: Arc::clone(&resolver),
        });
        let stats = Arc::new(DatagramStats::default());
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let relay = tokio::spawn(serve_datagrams(
            ingress,
            router,
            // max_sessions = 0 proves stateless DNS never depends on session table capacity.
            RelayOptions::default()
                .with_max_sessions(0)
                .with_idle_timeout(Duration::from_secs(3600)),
            Arc::clone(&stats),
            async move {
                let _ = shutdown_rx.await;
            },
        ));

        let query = dns_query_bytes("example.com");
        for _ in 0..5 {
            // Distinct ephemeral port per query, matching glibc/browser behavior.
            let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
            client.send_to(&query, ingress_addr).await.expect("send");
            let mut buf = [0u8; 512];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .expect("dns reply must arrive even when max_sessions = 0")
                .expect("recv");
            let reply = daer_dns::wire::parse(&buf[..n]).expect("valid reply");
            assert_eq!(reply.id, 0x4242);
            assert_eq!(reply.answers.len(), 1);
        }

        let snapshot = stats.snapshot();
        assert_eq!(
            snapshot.sessions_opened, 0,
            "stateless UDP :53 interception must not open stateful sessions"
        );
        assert_eq!(snapshot.dropped_full, 0);

        // Even while the relay is still running, no session holds Resolver (only `resolver`
        // and `TestDnsRouter`).
        for _ in 0..20 {
            if Arc::strong_count(&resolver) == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            Arc::strong_count(&resolver),
            2,
            "one-shot DNS tasks must exit immediately after replying"
        );

        let _ = shutdown_tx.send(());
        relay.await.expect("join").expect("serve_datagrams ok");
        assert_eq!(Arc::strong_count(&resolver), 1);
    }
}
