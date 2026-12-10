//! `VirusTotal` v3 API client for `vt-scan`.
//!
//! [`Client`] implements [`vt_core::scan::VirusTotal`]. The HTTP layer sits
//! behind [`transport::Transport`], so the request logic is tested without
//! network access.

pub mod multipart;
pub mod transport;
pub mod wire;

use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{self, Cursor, Read};
use std::path::Path;

use vt_core::Sha256;
use vt_core::model::{AnalysisId, AnalysisStatus, MAX_DIRECT_UPLOAD_SIZE, MAX_UPLOAD_SIZE, Stats};
use vt_core::scan::{ApiError, VirusTotal};
use zeroize::Zeroizing;

use crate::multipart::Frame;
use crate::transport::{Request, Response, Transport, UreqTransport};

/// Base URL of the public API.
pub const BASE_URL: &str = "https://www.virustotal.com/api/v3";

/// A `VirusTotal` API key. Its value never appears in `Debug` output, and
/// its memory is overwritten when it is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(Zeroizing<String>);

/// Number of characters in a `VirusTotal` API key.
pub const API_KEY_LENGTH: usize = 64;

/// Returned by [`ApiKey::new`] for values that cannot be API keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an API key consists of exactly 64 hexadecimal characters")]
pub struct InvalidApiKey;

impl ApiKey {
    /// Wraps a key. Surrounding whitespace is removed.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidApiKey`] unless the key consists of exactly
    /// [`API_KEY_LENGTH`] hexadecimal characters, as `VirusTotal` keys do.
    /// This catches keys pasted incompletely or with extra text.
    pub fn new(key: &str) -> Result<Self, InvalidApiKey> {
        let key = key.trim();
        if key.len() == API_KEY_LENGTH && key.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(Self(Zeroizing::new(key.to_owned())))
        } else {
            Err(InvalidApiKey)
        }
    }

    /// The key itself, for the request header.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(***)")
    }
}

/// Client for the `VirusTotal` v3 API.
pub struct Client {
    transport: Box<dyn Transport + Send + Sync>,
    key: ApiKey,
    base_url: String,
    direct_upload_limit: u64,
    upload_limit: u64,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("key", &self.key)
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Creates a client for the public API.
    #[must_use]
    pub fn new(key: ApiKey) -> Self {
        Self::with_transport(Box::new(UreqTransport::new()), key, BASE_URL)
    }

    /// Creates a client with a custom transport and base URL.
    #[must_use]
    pub fn with_transport(
        transport: Box<dyn Transport + Send + Sync>,
        key: ApiKey,
        base_url: &str,
    ) -> Self {
        Self {
            transport,
            key,
            base_url: base_url.trim_end_matches('/').to_owned(),
            direct_upload_limit: MAX_DIRECT_UPLOAD_SIZE,
            upload_limit: MAX_UPLOAD_SIZE,
        }
    }

    fn get(&self, path: &str) -> Result<Response, ApiError> {
        let url = format!("{}{path}", self.base_url);
        self.transport.send(Request::Get { url: &url }, &self.key)
    }
}

/// Returns the body of a successful response, or the error it describes.
fn success(response: Response) -> Result<Vec<u8>, ApiError> {
    if (200..300).contains(&response.status) {
        Ok(response.body)
    } else {
        Err(wire::error(response.status, &response.body))
    }
}

fn io_error(error: &io::Error) -> ApiError {
    ApiError::Io(error.to_string())
}

/// Checks that an upload URL from the service points to the server of
/// `base_url`, so the API key is never sent anywhere else. An `http` URL is
/// sent with the scheme of `base_url`, which is `https` in practice.
fn same_server(base_url: &str, url: &str) -> Result<String, ApiError> {
    let (scheme, rest) = base_url.split_once("://").unwrap_or(("https", base_url));
    let authority = rest.split('/').next().unwrap_or_default();
    url.strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .filter(|path| {
            path.strip_prefix(authority)
                .is_some_and(|tail| tail.starts_with('/'))
        })
        .map(|path| format!("{scheme}://{path}"))
        .ok_or_else(|| ApiError::InvalidResponse("the upload URL points to another server".into()))
}

/// File name sent with an upload.
fn upload_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || "file".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// Percent-encodes everything but unreserved characters and `=`, which
/// analysis ids end with.
fn encode_segment(segment: &str) -> String {
    let mut encoded = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~=".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            // Writing to a `String` cannot fail.
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

impl VirusTotal for Client {
    fn file_report(&self, sha256: &Sha256) -> Result<Option<Stats>, ApiError> {
        let response = self.get(&format!("/files/{sha256}"))?;
        if response.status == 404 {
            return Ok(None);
        }
        wire::file_report(&success(response)?).map(Some)
    }

    fn upload(&self, path: &Path) -> Result<AnalysisId, ApiError> {
        let (file, len) = File::open(path)
            .and_then(|file| file.metadata().map(|metadata| (file, metadata.len())))
            .map_err(|error| io_error(&error))?;
        if len > self.upload_limit {
            return Err(ApiError::Io(format!(
                "the file has {len} bytes, more than the {} bytes VirusTotal accepts",
                self.upload_limit
            )));
        }
        let url = if len > self.direct_upload_limit {
            let url = wire::upload_url(&success(self.get("/files/upload_url")?)?)?;
            same_server(&self.base_url, &url)?
        } else {
            format!("{}/files", self.base_url)
        };
        let frame = Frame::new(&upload_name(path));
        let content_type = frame.content_type();
        let body_len = frame.body_len(len);
        let mut body = Cursor::new(frame.head)
            .chain(file.take(len))
            .chain(Cursor::new(frame.tail));
        let request = Request::Multipart {
            url: &url,
            content_type: &content_type,
            body: &mut body,
            len: body_len,
        };
        wire::analysis_id(&success(self.transport.send(request, &self.key)?)?)
    }

    fn analysis(&self, id: &AnalysisId) -> Result<AnalysisStatus, ApiError> {
        let response = self.get(&format!("/analyses/{}", encode_segment(&id.0)))?;
        wire::analysis(&success(response)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::tests::{http, serve, test_transport};
    use std::sync::Mutex;

    /// A sent request, with the body read completely.
    #[derive(Debug, PartialEq, Eq)]
    struct Sent {
        url: String,
        content_type: Option<String>,
        body: Vec<u8>,
        len: u64,
    }

    /// Answers with scripted responses and records requests.
    #[derive(Default)]
    struct Script {
        responses: Mutex<Vec<Result<Response, ApiError>>>,
        sent: Mutex<Vec<Sent>>,
    }

    impl Transport for &'static Script {
        fn send(&self, request: Request<'_>, key: &ApiKey) -> Result<Response, ApiError> {
            assert_eq!(key.expose(), KEY);
            let sent = match request {
                Request::Get { url } => Sent {
                    url: url.to_owned(),
                    content_type: None,
                    body: Vec::new(),
                    len: 0,
                },
                Request::Multipart {
                    url,
                    content_type,
                    body,
                    len,
                } => {
                    let mut content = Vec::new();
                    body.read_to_end(&mut content).unwrap();
                    Sent {
                        url: url.to_owned(),
                        content_type: Some(content_type.to_owned()),
                        body: content,
                        len,
                    }
                }
            };
            self.sent.lock().unwrap().push(sent);
            self.responses.lock().unwrap().remove(0)
        }
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "scripted transport results are Results"
    )]
    fn ok(status: u16, body: &str) -> Result<Response, ApiError> {
        Ok(Response {
            status,
            body: body.as_bytes().to_vec(),
        })
    }

    fn scripted(responses: Vec<Result<Response, ApiError>>) -> (Client, &'static Script) {
        let script: &'static Script = Box::leak(Box::new(Script {
            responses: Mutex::new(responses),
            sent: Mutex::default(),
        }));
        let client = Client::with_transport(
            Box::new(script),
            ApiKey::new(KEY).unwrap(),
            "https://vt.test/api/v3/",
        );
        (client, script)
    }

    fn urls(script: &Script) -> Vec<String> {
        script
            .sent
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.url.clone())
            .collect()
    }

    const SHA: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// A well-formed key for tests.
    const KEY: &str = "0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcdef";

    #[test]
    fn api_keys() {
        assert_eq!(ApiKey::new(&format!("  {KEY}\n")).unwrap().expose(), KEY);
        assert_eq!(ApiKey::new(""), Err(InvalidApiKey));
        assert_eq!(ApiKey::new("   "), Err(InvalidApiKey));
        assert_eq!(ApiKey::new(&KEY[1..]), Err(InvalidApiKey));
        assert_eq!(ApiKey::new(&format!("{KEY}0")), Err(InvalidApiKey));
        assert_eq!(ApiKey::new(&KEY.replace('f', "g")), Err(InvalidApiKey));
        assert_eq!(ApiKey::new(&KEY.replacen('0', " ", 1)), Err(InvalidApiKey));
        assert_eq!(format!("{:?}", ApiKey::new(KEY).unwrap()), "ApiKey(***)");
        assert_eq!(
            InvalidApiKey.to_string(),
            "an API key consists of exactly 64 hexadecimal characters"
        );
    }

    #[test]
    fn debug_hides_the_key() {
        let (client, _) = scripted(vec![]);
        let debug = format!("{client:?}");
        assert!(!debug.contains("\"key\""), "{debug}");
        assert!(debug.contains("ApiKey(***)"), "{debug}");
        assert!(debug.contains("https://vt.test/api/v3"), "{debug}");
    }

    #[test]
    fn report_found_unknown_and_errors() {
        let (client, script) = scripted(vec![
            ok(
                200,
                r#"{"data": {"attributes": {"last_analysis_stats": {"malicious": 2}}}}"#,
            ),
            ok(
                404,
                r#"{"error": {"code": "NotFoundError", "message": "not found"}}"#,
            ),
            ok(401, ""),
            ok(200, "garbage"),
            Err(ApiError::Network("down".into())),
        ]);
        let sha: Sha256 = SHA.parse().unwrap();
        assert_eq!(
            client.file_report(&sha),
            Ok(Some(Stats {
                malicious: 2,
                ..Stats::default()
            }))
        );
        assert_eq!(client.file_report(&sha), Ok(None));
        assert_eq!(client.file_report(&sha), Err(ApiError::Unauthorized));
        assert!(matches!(
            client.file_report(&sha),
            Err(ApiError::InvalidResponse(_))
        ));
        assert_eq!(
            client.file_report(&sha),
            Err(ApiError::Network("down".into()))
        );
        assert_eq!(
            urls(script)[0],
            format!("https://vt.test/api/v3/files/{SHA}")
        );
    }

    fn file(content: &[u8]) -> tempfile::NamedTempFile {
        let mut file = tempfile::Builder::new()
            .prefix("sample")
            .tempfile()
            .unwrap();
        std::io::Write::write_all(&mut file, content).unwrap();
        file
    }

    #[test]
    fn small_upload_goes_to_files() {
        let sample = file(b"MZ payload");
        let (client, script) = scripted(vec![ok(
            200,
            r#"{"data": {"type": "analysis", "id": "an1"}}"#,
        )]);
        assert_eq!(client.upload(sample.path()), Ok(AnalysisId("an1".into())));

        let sent = script.sent.lock().unwrap();
        let sent = &sent[0];
        assert_eq!(sent.url, "https://vt.test/api/v3/files");
        let content_type = sent.content_type.as_deref().unwrap();
        let boundary = content_type
            .strip_prefix("multipart/form-data; boundary=")
            .unwrap();
        let name = sample.path().file_name().unwrap().to_str().unwrap();
        let expected = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\nMZ payload\r\n--{boundary}--\r\n"
        );
        assert_eq!(String::from_utf8(sent.body.clone()).unwrap(), expected);
        assert_eq!(sent.len, expected.len() as u64);
    }

    #[test]
    fn large_upload_asks_for_an_upload_url() {
        let sample = file(b"0123456789");
        let (mut client, script) = scripted(vec![
            ok(200, r#"{"data": "http://vt.test/_ah/upload/abc"}"#),
            ok(200, r#"{"data": {"id": "an2"}}"#),
        ]);
        client.direct_upload_limit = 9;
        assert_eq!(client.upload(sample.path()), Ok(AnalysisId("an2".into())));
        assert_eq!(
            urls(script),
            [
                "https://vt.test/api/v3/files/upload_url",
                "https://vt.test/_ah/upload/abc"
            ]
        );

        // Exactly at the limit, the plain endpoint is used.
        let (mut client, script) = scripted(vec![ok(200, r#"{"data": {"id": "an3"}}"#)]);
        client.direct_upload_limit = 10;
        assert_eq!(client.upload(sample.path()), Ok(AnalysisId("an3".into())));
        assert_eq!(urls(script), ["https://vt.test/api/v3/files"]);
    }

    #[test]
    fn upload_urls_must_point_to_the_same_server() {
        let base = "https://vt.test/api/v3";
        assert_eq!(
            same_server(base, "https://vt.test/up/1"),
            Ok("https://vt.test/up/1".into())
        );
        assert_eq!(
            same_server(base, "http://vt.test/up/2"),
            Ok("https://vt.test/up/2".into())
        );
        assert_eq!(
            same_server("http://127.0.0.1:8080", "http://127.0.0.1:8080/u"),
            Ok("http://127.0.0.1:8080/u".into())
        );
        assert_eq!(
            same_server("vt.test", "https://vt.test/u"),
            Ok("https://vt.test/u".into())
        );
        for foreign in [
            "https://evil.test/up",
            "https://vt.test.evil.test/up",
            "https://vt.test@evil.test/up",
            "https://vt.test",
            "ftp://vt.test/up",
            "//vt.test/up",
            "/up",
        ] {
            assert_eq!(
                same_server(base, foreign),
                Err(ApiError::InvalidResponse(
                    "the upload URL points to another server".into()
                )),
                "{foreign}"
            );
        }

        // The key is not sent to a foreign upload URL.
        let sample = file(b"0123456789");
        let (mut client, script) = scripted(vec![ok(200, r#"{"data": "https://evil.test/up"}"#)]);
        client.direct_upload_limit = 9;
        assert!(matches!(
            client.upload(sample.path()),
            Err(ApiError::InvalidResponse(_))
        ));
        assert_eq!(urls(script), ["https://vt.test/api/v3/files/upload_url"]);
    }

    #[test]
    fn upload_errors() {
        let sample = file(b"0123456789");

        let (client, _) = scripted(vec![]);
        let missing = sample.path().with_extension("missing");
        assert!(matches!(client.upload(&missing), Err(ApiError::Io(_))));

        let (mut client, script) = scripted(vec![]);
        client.upload_limit = 9;
        assert_eq!(
            client.upload(sample.path()),
            Err(ApiError::Io(
                "the file has 10 bytes, more than the 9 bytes VirusTotal accepts".into()
            ))
        );
        assert!(script.sent.lock().unwrap().is_empty());

        // Exactly at the limit, the upload is accepted.
        let (mut client, _) = scripted(vec![ok(200, r#"{"data": {"id": "edge"}}"#)]);
        client.upload_limit = 10;
        assert_eq!(client.upload(sample.path()), Ok(AnalysisId("edge".into())));

        let (mut client, _) = scripted(vec![ok(429, "")]);
        client.direct_upload_limit = 1;
        assert_eq!(client.upload(sample.path()), Err(ApiError::QuotaExceeded));

        let (mut client, _) = scripted(vec![Err(ApiError::Network("x".into()))]);
        client.direct_upload_limit = 1;
        assert_eq!(
            client.upload(sample.path()),
            Err(ApiError::Network("x".into()))
        );

        let (mut client, _) = scripted(vec![ok(200, "{}")]);
        client.direct_upload_limit = 1;
        assert!(matches!(
            client.upload(sample.path()),
            Err(ApiError::InvalidResponse(_))
        ));

        let (client, _) = scripted(vec![ok(413, "too big")]);
        assert!(matches!(
            client.upload(sample.path()),
            Err(ApiError::Service { status: 413, .. })
        ));

        let (client, _) = scripted(vec![Err(ApiError::Network("y".into()))]);
        assert_eq!(
            client.upload(sample.path()),
            Err(ApiError::Network("y".into()))
        );
    }

    #[test]
    fn upload_names() {
        assert_eq!(upload_name(Path::new("/tmp/a b.exe")), "a b.exe");
        assert_eq!(upload_name(Path::new("/")), "file");
    }

    #[test]
    fn analysis_polls_encoded_id() {
        let (client, script) = scripted(vec![
            ok(200, r#"{"data": {"attributes": {"status": "queued"}}}"#),
            ok(500, ""),
            Err(ApiError::Network("z".into())),
        ]);
        let id = AnalysisId("a/b+c==".into());
        assert_eq!(client.analysis(&id), Ok(AnalysisStatus::Queued));
        assert!(matches!(
            client.analysis(&id),
            Err(ApiError::Service { status: 500, .. })
        ));
        assert_eq!(client.analysis(&id), Err(ApiError::Network("z".into())));
        assert_eq!(
            urls(script)[0],
            "https://vt.test/api/v3/analyses/a%2Fb%2Bc=="
        );
    }

    #[test]
    fn segment_encoding() {
        assert_eq!(encode_segment("AZaz09-._~="), "AZaz09-._~=");
        assert_eq!(encode_segment("a/b ä"), "a%2Fb%20%C3%A4");
    }

    #[test]
    fn success_range() {
        let response = |status| Response {
            status,
            body: b"{}".to_vec(),
        };
        assert_eq!(success(response(200)), Ok(b"{}".to_vec()));
        assert_eq!(success(response(299)), Ok(b"{}".to_vec()));
        assert!(success(response(199)).is_err());
        assert!(success(response(300)).is_err());
    }

    #[test]
    fn end_to_end_over_http() {
        let sample = file(b"hello");
        let (address, server) = serve(vec![
            http("200 OK", r#"{"data": {"id": "e2e"}}"#),
            http(
                "200 OK",
                r#"{"data": {"attributes": {"status": "completed", "stats": {"undetected": 70}}}}"#,
            ),
        ]);
        let client = Client::with_transport(
            Box::new(test_transport()),
            ApiKey::new(KEY).unwrap(),
            &format!("http://{address}/api/v3"),
        );
        let id = client.upload(sample.path()).unwrap();
        assert_eq!(
            client.analysis(&id),
            Ok(AnalysisStatus::Completed(Stats {
                undetected: 70,
                ..Stats::default()
            }))
        );
        let received = server.join().unwrap();
        assert!(received[0].head.starts_with("POST /api/v3/files HTTP/1.1"));
        assert!(String::from_utf8_lossy(&received[0].body).contains("\r\n\r\nhello\r\n--"));
        assert!(
            received[1]
                .head
                .starts_with("GET /api/v3/analyses/e2e HTTP/1.1")
        );
    }

    #[test]
    fn default_client_targets_the_public_api() {
        let client = Client::new(ApiKey::new(KEY).unwrap());
        assert_eq!(client.base_url, BASE_URL);
        assert_eq!(client.direct_upload_limit, MAX_DIRECT_UPLOAD_SIZE);
        assert_eq!(client.upload_limit, MAX_UPLOAD_SIZE);
    }
}
