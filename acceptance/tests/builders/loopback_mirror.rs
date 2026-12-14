use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const VERSION_ANSWER_LENGTH: usize = 512;
const ENDLESS_CHUNK: usize = 64 * 1024;

#[derive(Clone)]
pub enum Served {
    File(Vec<u8>),
    Stall,
    Endless { version_answer: Vec<u8> },
    RetryLater { seconds: u64 },
    Forbidden,
    Redirect { to: String },
    HeadOf { bytes: usize },
}

pub struct LoopbackMirror {
    pub address: String,
    requests: Arc<Mutex<Vec<String>>>,
    _release_stalls: Sender<()>,
}

pub struct Tls {
    pub certificate: Vec<u8>,
    pub key: Vec<u8>,
}

trait Stream: Read + Write + Send {}

impl<T: Read + Write + Send> Stream for T {}

impl LoopbackMirror {
    pub fn serve(files: HashMap<String, Served>, tls: Option<Tls>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let scheme = if tls.is_some() { "https" } else { "http" };
        let configuration = tls.map(|tls| server_configuration(&tls));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (release_stalls, stalls_released) = mpsc::channel();
        let stalls_released = Arc::new(Mutex::new(stalls_released));
        let files = Arc::new(files);
        let recorded = Arc::clone(&requests);
        thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(socket) = socket else { continue };
                let files = Arc::clone(&files);
                let recorded = Arc::clone(&recorded);
                let stalls_released = Arc::clone(&stalls_released);
                let configuration = configuration.clone();
                thread::spawn(move || {
                    answer(socket, configuration, &files, &recorded, &stalls_released);
                });
            }
        });
        Self {
            address: format!("{scheme}://127.0.0.1:{port}"),
            requests,
            _release_stalls: release_stalls,
        }
    }

    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

fn server_configuration(tls: &Tls) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(tls.certificate.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(tls.key.clone())),
            )
            .unwrap(),
    )
}

fn answer(
    socket: TcpStream,
    configuration: Option<Arc<ServerConfig>>,
    files: &HashMap<String, Served>,
    recorded: &Mutex<Vec<String>>,
    stalls_released: &Mutex<Receiver<()>>,
) {
    let mut stream: Box<dyn Stream> = match configuration {
        Some(configuration) => Box::new(StreamOwned::new(
            ServerConnection::new(configuration).unwrap(),
            socket,
        )),
        None => Box::new(socket),
    };
    let head = request_head(&mut stream);
    let first_line = head.lines().next().unwrap_or_default().to_owned();
    let path = first_line.split(' ').nth(1).unwrap_or_default().to_owned();
    let ranged = head.contains("Range: bytes=0-511");
    recorded.lock().unwrap().push(if ranged {
        format!("{first_line} range")
    } else {
        first_line
    });
    let response = match files.get(&path) {
        None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
        Some(
            Served::File(contents)
            | Served::Endless {
                version_answer: contents,
            },
        ) if ranged => {
            let first = &contents[..VERSION_ANSWER_LENGTH.min(contents.len())];
            [
                format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{}/*\r\nContent-Length: {}\r\n\r\n",
                    first.len().saturating_sub(1),
                    first.len()
                )
                .into_bytes(),
                first.to_vec(),
            ]
            .concat()
        }
        Some(Served::File(contents)) => [
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                contents.len()
            )
            .into_bytes(),
            contents.clone(),
        ]
        .concat(),
        Some(Served::RetryLater { seconds }) => format!(
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: {seconds}\r\nContent-Length: 0\r\n\r\n"
        )
        .into_bytes(),
        Some(Served::Forbidden) => b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec(),
        Some(Served::Redirect { to }) => {
            format!("HTTP/1.1 301 Moved Permanently\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n")
                .into_bytes()
        }
        Some(Served::HeadOf { bytes }) => {
            let mut head = b"HTTP/1.1 200 OK\r\nX-Padding: ".to_vec();
            head.resize(*bytes, b'a');
            head.extend_from_slice(b"\r\n\r\n");
            head
        }
        Some(Served::Stall) => {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nC");
            let _ = stream.flush();
            let _ = stalls_released.lock().unwrap().recv();
            return;
        }
        Some(Served::Endless { .. }) => {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            let chunk = vec![b'C'; ENDLESS_CHUNK];
            while stream.write_all(&chunk).is_ok() {}
            return;
        }
    };
    let _ = stream.write_all(&response);
    let _ = stream.flush();
}

fn request_head(stream: &mut dyn Stream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
        if stream.read(&mut byte).unwrap_or(0) == 0 {
            break;
        }
        head.push(byte[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}
