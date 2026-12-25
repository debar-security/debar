#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "network/loopback_certificates.rs"]
mod loopback_certificates;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

use debar_platform::network::{
    DownloadBudget, HeadRefused, NetworkBounds, NetworkError, Proxy, ProxyCredentials,
    TrustRefused, TrustSource, Wanted, WebAddress, WebAnswer, WebClient,
};
use loopback_certificates::{LoopbackCertificates, loopback_certificates};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const BOUNDS: NetworkBounds = NetworkBounds {
    connect_timeout: Duration::from_secs(5),
    receive_timeout: Duration::from_secs(1),
};

trait Stream: Read + Write + Send {}

impl<T: Read + Write + Send> Stream for T {}

type Answer = Box<dyn FnOnce(&mut dyn Stream) + Send>;

struct Loopback {
    port: u16,
    requests: Receiver<String>,
    _keep_serving: Sender<()>,
}

impl Loopback {
    fn address(&self, scheme: &str, path: &str) -> WebAddress {
        WebAddress::parse(&format!("{scheme}://127.0.0.1:{}{path}", self.port)).unwrap()
    }

    fn next_request(&self) -> String {
        self.requests.recv_timeout(Duration::from_secs(10)).unwrap()
    }
}

fn serve(tls: Option<Arc<ServerConfig>>, answers: Vec<Answer>) -> Loopback {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (report_request, requests) = mpsc::channel();
    let (keep_serving, served_until) = mpsc::channel::<()>();
    thread::spawn(move || {
        for answer in answers {
            let (socket, _) = listener.accept().unwrap();
            let mut stream: Box<dyn Stream> = match &tls {
                Some(configuration) => Box::new(StreamOwned::new(
                    ServerConnection::new(Arc::clone(configuration)).unwrap(),
                    socket,
                )),
                None => Box::new(socket),
            };
            let request = request_head(&mut stream);
            let _ = report_request.send(request);
            answer(&mut stream);
            let _ = stream.flush();
        }
        let _ = served_until.recv();
    });
    Loopback {
        port,
        requests,
        _keep_serving: keep_serving,
    }
}

fn serve_without_reading(answer: Box<dyn FnOnce(std::net::TcpStream) + Send>) -> Loopback {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (_report_request, requests) = mpsc::channel();
    let (keep_serving, served_until) = mpsc::channel::<()>();
    thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        answer(socket);
        let _ = served_until.recv();
    });
    Loopback {
        port,
        requests,
        _keep_serving: keep_serving,
    }
}

fn request_head(stream: &mut dyn Stream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).unwrap_or(0) == 0 {
            break;
        }
        head.push(byte[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

fn answering(response: &[u8]) -> Answer {
    let response = response.to_vec();
    Box::new(move |stream| {
        let _ = stream.write_all(&response);
    })
}

fn stalling_after(response: &[u8], until: Receiver<()>) -> Answer {
    let response = response.to_vec();
    Box::new(move |stream| {
        let _ = stream.write_all(&response);
        let _ = stream.flush();
        let _ = until.recv();
    })
}

fn client(trust: TrustSource) -> WebClient {
    WebClient::new(trust, None, BOUNDS, "debar-test")
}

fn plain_client() -> WebClient {
    client(TrustSource::Bundle(PathBuf::from("/nowhere")))
}

fn budget() -> DownloadBudget {
    DownloadBudget::new(1 << 20, Duration::from_secs(20))
}

fn tls_server(certificates: &LoopbackCertificates) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(
                    certificates.server_certificate.clone(),
                )],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certificates.server_key.clone())),
            )
            .unwrap(),
    )
}

fn trusting(certificates: &LoopbackCertificates, test: &str) -> TrustSource {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("network-{test}"));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let bundle = directory.join("authorities.pem");
    std::fs::write(&bundle, &certificates.authority_pem).unwrap();
    TrustSource::Bundle(bundle)
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_whole_body_is_taken_by_its_length_its_chunks_or_its_close() {
    let mirror = serve(
        None,
        vec![
            answering(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
            answering(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nhel\r\n2\r\nlo\r\n0\r\nT: 1\r\n\r\n",
            ),
            answering(b"HTTP/1.0 200 OK\r\n\r\nhello"),
        ],
    );
    for _ in 0..3 {
        let answer = plain_client()
            .get(
                &mirror.address("http", "/daily.cvd"),
                Wanted::Whole,
                &mut budget(),
            )
            .unwrap();
        assert_eq!(answer, WebAnswer::Found(b"hello".to_vec()));
    }
    let request = mirror.next_request();
    assert!(
        request.starts_with("GET /daily.cvd HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(request.contains("Host: 127.0.0.1:"), "{request}");
    assert!(request.contains("Connection: close\r\n"), "{request}");
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn the_first_bytes_are_asked_for_by_range_and_no_more_are_taken() {
    let mirror = serve(
        None,
        vec![answering(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789",
        )],
    );
    let answer = plain_client()
        .get(
            &mirror.address("http", "/main.cvd"),
            Wanted::FirstBytes(4),
            &mut budget(),
        )
        .unwrap();
    assert_eq!(answer, WebAnswer::Found(b"0123".to_vec()));
    assert!(mirror.next_request().contains("Range: bytes=0-3\r\n"));
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_body_beyond_the_bytes_left_is_refused() {
    let endless: Vec<u8> = b"HTTP/1.1 200 OK\r\n\r\n"
        .iter()
        .copied()
        .chain(std::iter::repeat_n(b'x', 70_000))
        .collect();
    let mirror = serve(
        None,
        vec![
            answering(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n"),
            answering(&endless),
        ],
    );
    for _ in 0..2 {
        let refused = plain_client().get(
            &mirror.address("http", "/daily.cvd"),
            Wanted::Whole,
            &mut DownloadBudget::new(65_536, Duration::from_secs(20)),
        );
        assert!(
            matches!(refused, Err(NetworkError::TooLarge { most_bytes: 65_536 })),
            "{refused:?}"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_head_larger_than_16_kib_or_with_more_than_64_headers_is_refused() {
    let mut large = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
    large.extend(std::iter::repeat_n(b'a', 17 * 1024));
    large.extend_from_slice(b"\r\n\r\n");
    let mut many = b"HTTP/1.1 200 OK\r\n".to_vec();
    for _ in 0..65 {
        many.extend_from_slice(b"X: y\r\n");
    }
    many.extend_from_slice(b"\r\n");
    let mirror = serve(None, vec![answering(&large), answering(&many)]);
    let address = mirror.address("http", "/daily.cvd");
    let refused = plain_client().get(&address, Wanted::Whole, &mut budget());
    assert!(matches!(
        refused,
        Err(NetworkError::Head(HeadRefused::TooLarge {
            largest: 16_384
        }))
    ));
    let refused = plain_client().get(&address, Wanted::Whole, &mut budget());
    assert!(matches!(
        refused,
        Err(NetworkError::Head(HeadRefused::TooManyHeaders { most: 64 }))
    ));
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_download_receiving_less_than_a_byte_a_second_is_ended() {
    let (release, until) = mpsc::channel();
    let mirror = serve(
        None,
        vec![stalling_after(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx",
            until,
        )],
    );
    let refused = plain_client().get(
        &mirror.address("http", "/daily.cvd"),
        Wanted::Whole,
        &mut budget(),
    );
    drop(release);
    assert!(
        matches!(refused, Err(NetworkError::TooSlow { receive_timeout }) if receive_timeout == BOUNDS.receive_timeout),
        "{refused:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_download_is_ended_at_its_time() {
    let (release, until) = mpsc::channel();
    let mirror = serve(None, vec![stalling_after(b"HTTP/1.1 200 OK\r\n", until)]);
    let refused = WebClient::new(
        TrustSource::Bundle(PathBuf::from("/nowhere")),
        None,
        NetworkBounds {
            connect_timeout: Duration::from_secs(5),
            receive_timeout: Duration::from_secs(30),
        },
        "debar-test",
    )
    .get(
        &mirror.address("http", "/daily.cvd"),
        Wanted::Whole,
        &mut DownloadBudget::new(1 << 20, Duration::from_secs(1)),
    );
    drop(release);
    assert!(
        matches!(refused, Err(NetworkError::OutOfTime { time }) if time == Duration::from_secs(1)),
        "{refused:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn not_found_and_retry_later_answers_are_told_apart() {
    let mirror = serve(
        None,
        vec![
            answering(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
            answering(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3600\r\n\r\n"),
            answering(b"HTTP/1.1 503 Busy\r\n\r\n"),
            answering(b"HTTP/1.1 403 Forbidden\r\n\r\n"),
        ],
    );
    let address = mirror.address("http", "/daily.cvd");
    let answers: Vec<WebAnswer> = (0..4)
        .map(|_| {
            plain_client()
                .get(&address, Wanted::Whole, &mut budget())
                .unwrap()
        })
        .collect();
    assert_eq!(
        answers,
        [
            WebAnswer::NotFound,
            WebAnswer::RetryLater(Some(Duration::from_secs(3600))),
            WebAnswer::RetryLater(None),
            WebAnswer::Refused { status: 403 },
        ]
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn at_most_3_redirects_are_followed() {
    let redirect = |path: &str| {
        answering(format!("HTTP/1.1 302 Found\r\nLocation: {path}\r\n\r\n").as_bytes())
    };
    let followed = serve(
        None,
        vec![
            redirect("/a"),
            redirect("/b"),
            redirect("/c"),
            answering(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
        ],
    );
    let answer = plain_client()
        .get(&followed.address("http", "/"), Wanted::Whole, &mut budget())
        .unwrap();
    assert_eq!(answer, WebAnswer::Found(b"ok".to_vec()));
    let refused = serve(
        None,
        vec![
            redirect("/a"),
            redirect("/b"),
            redirect("/c"),
            redirect("/d"),
        ],
    );
    assert!(matches!(
        plain_client().get(&refused.address("http", "/"), Wanted::Whole, &mut budget()),
        Err(NetworkError::TooManyRedirects { most: 3 })
    ));
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn https_is_verified_against_the_trusted_authorities() {
    let certificates = loopback_certificates("debar loopback authority", &["localhost"], true);
    let mirror = serve(
        Some(tls_server(&certificates)),
        vec![answering(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure",
        )],
    );
    let answer = client(trusting(&certificates, "trusted"))
        .get(
            &mirror.address("https", "/daily.cvd"),
            Wanted::Whole,
            &mut budget(),
        )
        .unwrap();
    assert_eq!(answer, WebAnswer::Found(b"secure".to_vec()));

    let stranger = loopback_certificates("another authority", &["localhost"], true);
    let untrusted = serve(
        Some(tls_server(&certificates)),
        vec![answering(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure",
        )],
    );
    let refused = client(trusting(&stranger, "untrusted")).get(
        &untrusted.address("https", "/daily.cvd"),
        Wanted::Whole,
        &mut budget(),
    );
    assert!(matches!(refused, Err(NetworkError::Tls(_))), "{refused:?}");
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_redirect_from_https_to_http_is_never_followed() {
    let certificates = loopback_certificates("debar loopback authority", &["localhost"], true);
    let plain = serve(
        None,
        vec![answering(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno")],
    );
    let location = plain.address("http", "/daily.cvd").to_string();
    let mirror = serve(
        Some(tls_server(&certificates)),
        vec![answering(
            format!("HTTP/1.1 301 Moved\r\nLocation: {location}\r\n\r\n").as_bytes(),
        )],
    );
    let refused = client(trusting(&certificates, "downgrade")).get(
        &mirror.address("https", "/daily.cvd"),
        Wanted::Whole,
        &mut budget(),
    );
    assert!(
        matches!(refused, Err(NetworkError::RedirectFromHttpsToHttp { .. })),
        "{refused:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_proxy_on_loopback_carries_the_request_through_a_tunnel_with_its_credentials() {
    let (tunnelled_sent, tunnelled) = mpsc::channel();
    let proxy_answer: Answer = Box::new(move |stream| {
        let _ = stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
        let _ = stream.flush();
        let _ = tunnelled_sent.send(request_head(stream));
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    });
    let proxy_server = serve(None, vec![proxy_answer]);
    let proxy = Proxy::new(
        proxy_server.address("http", "/"),
        Some(ProxyCredentials::from_line(b"user:secret\n").unwrap()),
    )
    .unwrap();
    let client = WebClient::new(
        TrustSource::Bundle(PathBuf::from("/nowhere")),
        Some(proxy),
        BOUNDS,
        "debar-test",
    );
    let target = WebAddress::parse("http://mirror.example/daily.cvd").unwrap();

    let answer = client.get(&target, Wanted::Whole, &mut budget()).unwrap();

    assert_eq!(answer, WebAnswer::Found(b"ok".to_vec()));
    let tunnel = proxy_server.next_request();
    assert!(
        tunnel.starts_with("CONNECT mirror.example:80 HTTP/1.1\r\n"),
        "{tunnel}"
    );
    assert!(tunnel.contains("Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n"));
    let request = tunnelled.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(
        request.starts_with("GET /daily.cvd HTTP/1.1\r\nHost: mirror.example\r\n"),
        "{request}"
    );
    assert!(!request.contains("Proxy-Authorization"), "{request}");
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_body_two_readers_could_frame_differently_is_refused() {
    let mirror = serve(
        None,
        vec![
            answering(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            ),
            answering(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!"),
            answering(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"),
            answering(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
            ),
            answering(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n0\r\n\r\n",
            ),
            answering(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            ),
        ],
    );
    for _ in 0..6 {
        let refused = plain_client().get(
            &mirror.address("http", "/daily.cvd"),
            Wanted::Whole,
            &mut budget(),
        );
        assert!(
            matches!(refused, Err(NetworkError::BodyFramingNotUnderstood)),
            "{refused:?}"
        );
    }
}

fn https_client_for(certificates: &LoopbackCertificates, test: &str) -> WebClient {
    client(trusting(certificates, test))
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_tls_peer_silent_after_accepting_is_ended_by_the_receive_timeout() {
    let certificates = loopback_certificates("debar loopback authority", &["localhost"], true);
    let (release, until) = mpsc::channel::<()>();
    let silent = serve_without_reading(Box::new(move |_socket| {
        let _ = until.recv();
    }));
    let refused = https_client_for(&certificates, "silent").get(
        &silent.address("https", "/daily.cvd"),
        Wanted::Whole,
        &mut budget(),
    );
    drop(release);
    assert!(
        matches!(refused, Err(NetworkError::TooSlow { receive_timeout }) if receive_timeout == BOUNDS.receive_timeout),
        "{refused:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_tls_peer_dripping_its_handshake_is_ended_at_the_download_s_time() {
    let certificates = loopback_certificates("debar loopback authority", &["localhost"], true);
    let dripping = serve_without_reading(Box::new(|mut socket| {
        let record_header = [0x16u8, 0x03, 0x03, 0x40, 0x00];
        for byte in record_header.into_iter().chain(std::iter::repeat(0)) {
            if socket.write_all(&[byte]).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }));
    let refused = https_client_for(&certificates, "dripping").get(
        &dripping.address("https", "/daily.cvd"),
        Wanted::Whole,
        &mut DownloadBudget::new(1 << 20, Duration::from_secs(2)),
    );
    assert!(
        matches!(refused, Err(NetworkError::OutOfTime { time }) if time == Duration::from_secs(2)),
        "{refused:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_slow_body_over_tls_is_ended_by_the_receive_timeout() {
    let certificates = loopback_certificates("debar loopback authority", &["localhost"], true);
    let (release, until) = mpsc::channel();
    let mirror = serve(
        Some(tls_server(&certificates)),
        vec![stalling_after(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nx",
            until,
        )],
    );
    let refused = https_client_for(&certificates, "slow-body").get(
        &mirror.address("https", "/daily.cvd"),
        Wanted::Whole,
        &mut budget(),
    );
    drop(release);
    assert!(
        matches!(refused, Err(NetworkError::TooSlow { receive_timeout }) if receive_timeout == BOUNDS.receive_timeout),
        "{refused:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_trusted_certificate_for_another_host_is_refused() {
    let certificates =
        loopback_certificates("debar loopback authority", &["mirror.example"], false);
    let mirror = serve(
        Some(tls_server(&certificates)),
        vec![answering(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno")],
    );
    let refused = https_client_for(&certificates, "another-host").get(
        &mirror.address("https", "/daily.cvd"),
        Wanted::Whole,
        &mut budget(),
    );
    assert!(
        matches!(
            &refused,
            Err(NetworkError::Tls(rustls::Error::InvalidCertificate(reason)))
                if format!("{reason:?}").contains("NotValidForName")
        ),
        "{refused:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_tls_body_ended_without_close_notify_is_refused_unless_every_byte_wanted_arrived() {
    let certificates = loopback_certificates("debar loopback authority", &["localhost"], true);
    let mirror = serve(
        Some(tls_server(&certificates)),
        vec![
            answering(b"HTTP/1.0 200 OK\r\n\r\nhello"),
            answering(b"HTTP/1.0 200 OK\r\n\r\nhello"),
            answering(b"HTTP/1.0 200 OK\r\n\r\nhello"),
        ],
    );
    let address = mirror.address("https", "/daily.cvd");
    let client = https_client_for(&certificates, "close-notify");
    for wanted in [Wanted::Whole, Wanted::FirstBytes(100)] {
        let refused = client.get(&address, wanted, &mut budget());
        assert!(
            matches!(refused, Err(NetworkError::EndedWithoutCloseNotify)),
            "{wanted:?}: {refused:?}"
        );
    }
    let first_bytes = client
        .get(&address, Wanted::FirstBytes(5), &mut budget())
        .unwrap();
    assert_eq!(first_bytes, WebAnswer::Found(b"hello".to_vec()));
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_chunk_size_line_longer_than_1_kib_is_refused_even_when_its_end_arrives_with_it() {
    let chunked = |line_length: usize| {
        let extension = "x".repeat(line_length - 2);
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;{extension}\r\nhello\r\n0\r\n\r\n"
        )
        .into_bytes()
    };
    let mirror = serve(
        None,
        vec![answering(&chunked(1024)), answering(&chunked(1025))],
    );
    let address = mirror.address("http", "/daily.cvd");
    let answer = plain_client()
        .get(&address, Wanted::Whole, &mut budget())
        .unwrap();
    assert_eq!(answer, WebAnswer::Found(b"hello".to_vec()));
    let refused = plain_client().get(&address, Wanted::Whole, &mut budget());
    assert!(
        matches!(refused, Err(NetworkError::BodyFramingNotUnderstood)),
        "{refused:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_trust_bundle_that_is_not_a_regular_file_is_refused_at_once() {
    let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("network-fifo-bundle");
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let fifo = directory.join("authorities.pem");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let mirror = serve(None, vec![answering(b"")]);
    let refused = client(TrustSource::Bundle(fifo)).get(
        &mirror.address("https", "/daily.cvd"),
        Wanted::Whole,
        &mut budget(),
    );
    assert!(
        matches!(
            refused,
            Err(NetworkError::Trust(TrustRefused::Unreadable(_)))
        ),
        "{refused:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn partial_content_is_taken_only_when_asked_for_and_from_the_first_byte() {
    let mirror = serve(
        None,
        vec![
            answering(
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/10\r\nContent-Length: 4\r\n\r\n0123",
            ),
            answering(
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-8/10\r\nContent-Length: 4\r\n\r\n5678",
            ),
            answering(
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/10\r\nContent-Length: 4\r\n\r\n0123",
            ),
        ],
    );
    let address = mirror.address("http", "/main.cvd");
    let answer = plain_client()
        .get(&address, Wanted::FirstBytes(4), &mut budget())
        .unwrap();
    assert_eq!(answer, WebAnswer::Found(b"0123".to_vec()));
    let refused = plain_client().get(&address, Wanted::FirstBytes(4), &mut budget());
    assert!(
        matches!(refused, Err(NetworkError::PartialContentNotFromTheStart)),
        "{refused:?}"
    );
    let refused = plain_client().get(&address, Wanted::Whole, &mut budget());
    assert!(
        matches!(refused, Err(NetworkError::PartialContentNotAsked)),
        "{refused:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "Miri cannot open a socket")]
fn a_whole_answer_longer_than_the_file_may_be_is_refused_at_that_length_however_it_is_framed() {
    let longest = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let mirror = serve(
        None,
        vec![
            answering(longest),
            answering(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nhello!"),
            answering(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nf4240\r\nhello!"),
            answering(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n1\r\n!\r\n0\r\n\r\n",
            ),
            answering(b"HTTP/1.0 200 OK\r\n\r\nhello!"),
        ],
    );
    let address = mirror.address("http", "/daily-1.cvd.sign");
    let wanted = Wanted::WholeOfAtMost(5);
    let answer = plain_client().get(&address, wanted, &mut budget()).unwrap();
    assert_eq!(answer, WebAnswer::Found(b"hello".to_vec()));
    for _ in 0..4 {
        let refused = plain_client().get(&address, wanted, &mut budget());
        assert!(
            matches!(
                refused,
                Err(NetworkError::LongerThanTheFileMayBe { most_bytes: 5 })
            ),
            "{refused:?}"
        );
    }
}
