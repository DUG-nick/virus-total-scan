//! HTTP transport, replaceable in tests.

use std::io::{self, Read};
use std::time::Duration;

use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use vt_core::scan::ApiError;

use crate::ApiKey;

/// An HTTP request to the API.
pub enum Request<'a> {
    /// `GET url`.
    Get {
        /// Full URL.
        url: &'a str,
    },
    /// `POST url` with a streamed multipart body of `len` bytes.
    Multipart {
        /// Full URL.
        url: &'a str,
        /// Value of the `Content-Type` header, including the boundary.
        content_type: &'a str,
        /// The body.
        body: &'a mut dyn Read,
        /// Length of the body in bytes.
        len: u64,
    },
}

/// An HTTP response: status and complete body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Response body.
    pub body: Vec<u8>,
}

/// Sends requests with the API key attached.
pub trait Transport {
    /// Sends `request` with the header `x-apikey: <key>`.
    ///
    /// Unsuccessful HTTP status codes are returned as [`Response`], not as
    /// errors.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Network`] if no response was received.
    fn send(&self, request: Request<'_>, key: &ApiKey) -> Result<Response, ApiError>;
}

/// The real transport, based on `ureq` and `rustls` (`aws-lc-rs` crypto,
/// including post-quantum key exchange).
///
/// Certificates are verified against the trust store of the operating
/// system, so TLS-inspecting company proxies work if their root certificate
/// is installed. Proxy settings are taken from the environment and, on
/// Windows, from the system settings.
#[derive(Debug)]
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    /// Timeout for establishing a connection.
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

    /// Timeout for any single read or write. Uploads of large files take
    /// long in total, so there is no overall timeout.
    const IO_TIMEOUT: Duration = Duration::from_secs(120);

    /// Creates the transport.
    #[must_use]
    pub fn new() -> Self {
        Self::build(None)
    }

    /// Creates the transport with an overall limit per request. Tests use
    /// it, so a fault fails a test instead of hanging it.
    fn build(global_timeout: Option<Duration>) -> Self {
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .user_agent(concat!("vt-scan/", env!("CARGO_PKG_VERSION")))
            .timeout_connect(Some(Self::CONNECT_TIMEOUT))
            .timeout_per_read(Some(Self::IO_TIMEOUT))
            .timeout_per_write(Some(Self::IO_TIMEOUT))
            .timeout_global(global_timeout)
            .tls_config(tls)
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

/// Delivers exactly `remaining` bytes of `inner`, or fails.
///
/// `ureq` keeps polling a length-delimited body that ends early and never
/// returns, so a file that shrinks during the upload would hang the program.
/// This reader turns that case into an error.
struct Exact<'a> {
    inner: &'a mut dyn Read,
    remaining: u64,
}

impl Read for Exact<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let max = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let n = self.inner.read(buf.split_at_mut(max).0)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "the file became shorter during the upload",
            ));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn network(error: &ureq::Error) -> ApiError {
    ApiError::Network(error.to_string())
}

impl Transport for UreqTransport {
    fn send(&self, request: Request<'_>, key: &ApiKey) -> Result<Response, ApiError> {
        let response = match request {
            Request::Get { url } => self.agent.get(url).header("x-apikey", key.expose()).call(),
            Request::Multipart {
                url,
                content_type,
                body,
                len,
            } => self
                .agent
                .post(url)
                .header("x-apikey", key.expose())
                .header("content-type", content_type)
                .header("content-length", len.to_string())
                .send(ureq::SendBody::from_reader(&mut Exact {
                    inner: body,
                    remaining: len,
                })),
        };
        let mut response = response.map_err(|error| network(&error))?;
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .read_to_vec()
            .map_err(|error| network(&error))?;
        Ok(Response { status, body })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::thread::{self, JoinHandle};

    /// A request as received by [`serve`].
    #[derive(Debug)]
    pub struct Received {
        pub head: String,
        pub body: Vec<u8>,
    }

    impl Received {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.head.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case(name).then(|| value.trim())
            })
        }
    }

    /// Serves one connection per scripted raw response, then returns what
    /// was received.
    pub fn serve(responses: Vec<Vec<u8>>) -> (SocketAddr, JoinHandle<Vec<Received>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            responses
                .into_iter()
                .map(|response| {
                    let (stream, _) = listener.accept().unwrap();
                    // A wrong Content-Length must fail the test, not hang it.
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut head = String::new();
                    while !head.ends_with("\r\n\r\n") {
                        reader.read_line(&mut head).unwrap();
                    }
                    let received = Received {
                        head,
                        body: Vec::new(),
                    };
                    let len: usize = received
                        .header("content-length")
                        .map_or(0, |v| v.parse().unwrap());
                    let mut body = vec![0; len];
                    reader.read_exact(&mut body).unwrap();
                    reader.get_mut().write_all(&response).unwrap();
                    Received { body, ..received }
                })
                .collect()
        });
        (address, handle)
    }

    pub fn http(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// The real transport with a 10 s limit per request.
    pub fn test_transport() -> UreqTransport {
        UreqTransport::build(Some(Duration::from_secs(10)))
    }

    #[test]
    fn default_has_no_overall_limit() {
        let transport = UreqTransport::default();
        assert_eq!(transport.agent.config().timeouts().global, None);
        let transport = test_transport();
        assert_eq!(
            transport.agent.config().timeouts().global,
            Some(Duration::from_secs(10))
        );
    }

    fn key() -> ApiKey {
        ApiKey::new(&"3".repeat(64)).unwrap()
    }

    #[test]
    fn get_sends_key_and_returns_any_status() {
        let (address, server) = serve(vec![http("200 OK", "hello"), http("404 Not Found", "{}")]);
        let transport = test_transport();
        let url = format!("http://{address}/api/v3/files/abc");
        assert_eq!(
            transport.send(Request::Get { url: &url }, &key()),
            Ok(Response {
                status: 200,
                body: b"hello".to_vec()
            })
        );
        assert_eq!(
            transport
                .send(Request::Get { url: &url }, &key())
                .unwrap()
                .status,
            404
        );
        let received = server.join().unwrap();
        assert!(
            received[0]
                .head
                .starts_with("GET /api/v3/files/abc HTTP/1.1\r\n")
        );
        assert_eq!(
            received[0].header("x-apikey"),
            Some("3".repeat(64).as_str())
        );
        assert!(
            received[0]
                .header("user-agent")
                .unwrap()
                .starts_with("vt-scan/")
        );
    }

    #[test]
    fn multipart_is_streamed_with_length() {
        let (address, server) = serve(vec![http("200 OK", "ok")]);
        let url = format!("http://{address}/upload");
        let mut body: &[u8] = b"--b\r\npayload\r\n--b--\r\n";
        let len = body.len() as u64;
        let response = test_transport()
            .send(
                Request::Multipart {
                    url: &url,
                    content_type: "multipart/form-data; boundary=b",
                    body: &mut body,
                    len,
                },
                &key(),
            )
            .unwrap();
        assert_eq!(response.body, b"ok");
        let received = server.join().unwrap();
        assert!(received[0].head.starts_with("POST /upload HTTP/1.1\r\n"));
        assert_eq!(
            received[0].header("content-length"),
            Some(len.to_string().as_str())
        );
        assert_eq!(received[0].header("transfer-encoding"), None);
        assert_eq!(
            received[0].header("content-type"),
            Some("multipart/form-data; boundary=b")
        );
        assert_eq!(received[0].body, b"--b\r\npayload\r\n--b--\r\n");
    }

    struct Failing;

    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk"))
        }
    }

    #[test]
    fn exact_reader() {
        let read_all = |data: &[u8], len: u64| {
            let mut inner = data;
            let mut out = Vec::new();
            // Bounded, so a broken reader fails the test instead of looping.
            Exact {
                inner: &mut inner,
                remaining: len,
            }
            .take(64)
            .read_to_end(&mut out)
            .map(|_| out)
        };
        assert_eq!(read_all(b"abc", 3).unwrap(), b"abc");
        assert_eq!(read_all(b"abcdef", 4).unwrap(), b"abcd");
        assert_eq!(read_all(b"", 0).unwrap(), b"");
        let error = read_all(b"ab", 3).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(
            error.to_string(),
            "the file became shorter during the upload"
        );

        let mut failing = Failing;
        let mut exact = Exact {
            inner: &mut failing,
            remaining: 1,
        };
        assert_eq!(exact.read(&mut [0; 4]).unwrap_err().to_string(), "disk");
    }

    #[test]
    fn short_body_fails_instead_of_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        // Accept, but never answer: the client must give up on its own.
        let server = thread::spawn(move || listener.accept().unwrap());
        let url = format!("http://{address}/");
        let mut body: &[u8] = b"short";
        let result = test_transport().send(
            Request::Multipart {
                url: &url,
                content_type: "application/octet-stream",
                body: &mut body,
                len: 100,
            },
            &key(),
        );
        assert!(matches!(result, Err(ApiError::Network(_))), "{result:?}");
        let message = result.unwrap_err().to_string();
        assert!(message.contains("shorter during the upload"), "{message}");
        drop(server.join());
    }

    #[test]
    fn connection_errors() {
        let address = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let url = format!("http://{address}/");
        assert!(matches!(
            test_transport().send(Request::Get { url: &url }, &key()),
            Err(ApiError::Network(_))
        ));
    }

    #[test]
    fn truncated_body_is_an_error() {
        let (address, server) = serve(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort".to_vec(),
        ]);
        let url = format!("http://{address}/");
        assert!(matches!(
            test_transport().send(Request::Get { url: &url }, &key()),
            Err(ApiError::Network(_))
        ));
        server.join().unwrap();
    }
}
