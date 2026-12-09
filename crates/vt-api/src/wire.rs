//! Parsing of `VirusTotal` v3 responses.
//!
//! All functions take the raw response body, so they can be fuzzed
//! directly. Only the fields `vt-scan` uses are read; everything else is
//! ignored.

use serde::Deserialize;
use vt_core::model::{AnalysisId, AnalysisStatus, Stats};
use vt_core::scan::ApiError;

#[derive(Deserialize)]
struct Envelope<T> {
    data: T,
}

#[derive(Deserialize)]
struct FileObject {
    attributes: FileAttributes,
}

#[derive(Deserialize)]
struct FileAttributes {
    last_analysis_stats: WireStats,
}

#[derive(Deserialize)]
struct AnalysisObject {
    attributes: AnalysisAttributes,
}

#[derive(Deserialize)]
struct AnalysisAttributes {
    status: String,
    #[serde(default)]
    stats: WireStats,
}

#[derive(Deserialize)]
struct Created {
    id: String,
}

#[derive(Deserialize, Default)]
struct WireStats {
    #[serde(default)]
    malicious: u32,
    #[serde(default)]
    suspicious: u32,
    #[serde(default)]
    undetected: u32,
    #[serde(default)]
    harmless: u32,
}

impl From<WireStats> for Stats {
    fn from(stats: WireStats) -> Self {
        Self {
            malicious: stats.malicious,
            suspicious: stats.suspicious,
            undetected: stats.undetected,
            harmless: stats.harmless,
        }
    }
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

#[derive(Deserialize)]
struct ErrorBody {
    code: String,
    #[serde(default)]
    message: String,
}

fn parse<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|error| ApiError::InvalidResponse(error.to_string()))
}

/// Parses the response of `GET /files/{id}`.
///
/// # Errors
///
/// Returns [`ApiError::InvalidResponse`] if the body does not match.
pub fn file_report(body: &[u8]) -> Result<Stats, ApiError> {
    parse::<Envelope<FileObject>>(body)
        .map(|envelope| envelope.data.attributes.last_analysis_stats.into())
}

/// Parses the response of `GET /files/upload_url`.
///
/// # Errors
///
/// Returns [`ApiError::InvalidResponse`] if the body does not match.
pub fn upload_url(body: &[u8]) -> Result<String, ApiError> {
    parse::<Envelope<String>>(body).map(|envelope| envelope.data)
}

/// Parses the response of an upload: the id of the new analysis.
///
/// # Errors
///
/// Returns [`ApiError::InvalidResponse`] if the body does not match.
pub fn analysis_id(body: &[u8]) -> Result<AnalysisId, ApiError> {
    parse::<Envelope<Created>>(body).map(|envelope| AnalysisId(envelope.data.id))
}

/// Parses the response of `GET /analyses/{id}`.
///
/// # Errors
///
/// Returns [`ApiError::InvalidResponse`] if the body does not match or the
/// status is unknown.
pub fn analysis(body: &[u8]) -> Result<AnalysisStatus, ApiError> {
    let attributes = parse::<Envelope<AnalysisObject>>(body)?.data.attributes;
    match attributes.status.as_str() {
        "queued" => Ok(AnalysisStatus::Queued),
        "in-progress" => Ok(AnalysisStatus::InProgress),
        "completed" => Ok(AnalysisStatus::Completed(attributes.stats.into())),
        other => Err(ApiError::InvalidResponse(format!(
            "unknown analysis status {other:?}"
        ))),
    }
}

/// Error codes that mean the API key is missing, wrong or disabled.
const UNAUTHORIZED: [&str; 3] = [
    "AuthenticationRequiredError",
    "WrongCredentialsError",
    "UserNotActiveError",
];

/// Error codes that mean the request quota is used up.
const QUOTA: [&str; 2] = ["QuotaExceededError", "TooManyRequestsError"];

/// Longest part of an unparsable error body kept in the message.
const MAX_RAW_MESSAGE: usize = 200;

/// Maps an unsuccessful response to an [`ApiError`].
#[must_use]
pub fn error(status: u16, body: &[u8]) -> ApiError {
    let (code, message) = serde_json::from_slice::<ErrorEnvelope>(body).map_or_else(
        |_| {
            let raw = String::from_utf8_lossy(body);
            (String::new(), raw.chars().take(MAX_RAW_MESSAGE).collect())
        },
        |envelope| (envelope.error.code, envelope.error.message),
    );
    if status == 401 || UNAUTHORIZED.contains(&code.as_str()) {
        ApiError::Unauthorized
    } else if status == 429 || QUOTA.contains(&code.as_str()) {
        ApiError::QuotaExceeded
    } else {
        ApiError::Service {
            status,
            code,
            message,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = r#"{"data": {"type": "file", "id": "abc", "attributes": {
        "last_analysis_stats": {"malicious": 3, "suspicious": 1, "undetected": 60,
            "harmless": 0, "timeout": 2, "type-unsupported": 7},
        "names": ["x.exe"]}}}"#;

    #[test]
    fn parses_file_report() {
        assert_eq!(
            file_report(REPORT.as_bytes()),
            Ok(Stats {
                malicious: 3,
                suspicious: 1,
                undetected: 60,
                harmless: 0
            })
        );
    }

    #[test]
    fn missing_counters_default_to_zero() {
        let body = br#"{"data": {"attributes": {"last_analysis_stats": {"malicious": 1}}}}"#;
        assert_eq!(
            file_report(body),
            Ok(Stats {
                malicious: 1,
                ..Stats::default()
            })
        );
    }

    #[test]
    fn rejects_malformed_report() {
        for body in [
            &b""[..],
            b"{}",
            b"[]",
            br#"{"data": {"attributes": {}}}"#,
            b"\xff",
        ] {
            assert!(
                matches!(file_report(body), Err(ApiError::InvalidResponse(_))),
                "{body:?}"
            );
        }
        assert!(matches!(
            file_report(br#"{"data": {"attributes": {"last_analysis_stats": {"malicious": -1}}}}"#),
            Err(ApiError::InvalidResponse(_))
        ));
    }

    #[test]
    fn parses_upload_url_and_analysis_id() {
        assert_eq!(
            upload_url(br#"{"data": "https://up.example/x"}"#),
            Ok("https://up.example/x".into())
        );
        assert!(upload_url(br#"{"data": 1}"#).is_err());
        assert_eq!(
            analysis_id(br#"{"data": {"type": "analysis", "id": "NjY0MjRl=="}}"#),
            Ok(AnalysisId("NjY0MjRl==".into()))
        );
        assert!(analysis_id(br#"{"data": {}}"#).is_err());
    }

    #[test]
    fn parses_analysis_states() {
        assert_eq!(
            analysis(br#"{"data": {"attributes": {"status": "queued"}}}"#),
            Ok(AnalysisStatus::Queued)
        );
        assert_eq!(
            analysis(br#"{"data": {"attributes": {"status": "in-progress", "stats": {}}}}"#),
            Ok(AnalysisStatus::InProgress)
        );
        assert_eq!(
            analysis(
                br#"{"data": {"attributes": {"status": "completed", "stats": {"harmless": 2}}}}"#
            ),
            Ok(AnalysisStatus::Completed(Stats {
                harmless: 2,
                ..Stats::default()
            }))
        );
        assert_eq!(
            analysis(br#"{"data": {"attributes": {"status": "lost"}}}"#),
            Err(ApiError::InvalidResponse(
                "unknown analysis status \"lost\"".into()
            ))
        );
        assert!(analysis(b"null").is_err());
    }

    fn error_body(code: &str) -> String {
        format!(r#"{{"error": {{"code": "{code}", "message": "text"}}}}"#)
    }

    #[test]
    fn maps_errors() {
        assert_eq!(error(401, b""), ApiError::Unauthorized);
        assert_eq!(error(429, b""), ApiError::QuotaExceeded);
        for code in UNAUTHORIZED {
            assert_eq!(
                error(403, error_body(code).as_bytes()),
                ApiError::Unauthorized
            );
        }
        for code in QUOTA {
            assert_eq!(
                error(403, error_body(code).as_bytes()),
                ApiError::QuotaExceeded
            );
        }
        assert_eq!(
            error(400, error_body("BadRequestError").as_bytes()),
            ApiError::Service {
                status: 400,
                code: "BadRequestError".into(),
                message: "text".into()
            }
        );
        assert_eq!(
            error(500, br#"{"error": {"code": "X"}}"#),
            ApiError::Service {
                status: 500,
                code: "X".into(),
                message: String::new()
            }
        );
    }

    #[test]
    fn unparsable_error_bodies_are_kept_short() {
        let html = format!("<html>{}</html>", "ä".repeat(500));
        let expected: String = html.chars().take(MAX_RAW_MESSAGE).collect();
        assert!(expected.starts_with("<html>ää"));
        assert_eq!(
            error(502, html.as_bytes()),
            ApiError::Service {
                status: 502,
                code: String::new(),
                message: expected
            }
        );
    }
}
