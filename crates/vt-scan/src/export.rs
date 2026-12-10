//! Results as CSV or JSON, for copying into other programs.

use serde_json::{Value, json};
use vt_core::model::permalink;
use vt_core::scan::{FileResult, Outcome, Report};

use crate::status::Status;

/// Columns of [`csv`].
const HEADER: [&str; 6] = ["path", "status", "detections", "engines", "sha256", "link"];

/// One line per file; every field is quoted.
#[must_use]
pub fn csv(report: &Report) -> String {
    let mut text = row(&HEADER.map(str::to_owned));
    for result in &report.results {
        text.push_str(&row(&fields(result)));
    }
    text
}

fn row(fields: &[String; 6]) -> String {
    let quoted: Vec<String> = fields
        .iter()
        .map(|field| format!("\"{}{}\"", formula_guard(field), field.replace('"', "\"\"")))
        .collect();
    format!("{}\r\n", quoted.join(","))
}

/// A leading `'` for fields that spreadsheet programs would read as a
/// formula, such as a file named `=HYPERLINK(...)`.
fn formula_guard(field: &str) -> &'static str {
    if field.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        "'"
    } else {
        ""
    }
}

fn fields(result: &FileResult) -> [String; 6] {
    let (detections, engines) = counts(&result.outcome);
    [
        result.path.display().to_string(),
        Status::of(&result.outcome).key().to_owned(),
        detections.map_or_else(String::new, |n| n.to_string()),
        engines.map_or_else(String::new, |n| n.to_string()),
        result
            .sha256
            .map_or_else(String::new, |sha| sha.to_string()),
        link(result).unwrap_or_default(),
    ]
}

/// A JSON array with one object per file.
#[must_use]
pub fn json(report: &Report) -> String {
    let files: Vec<Value> = report
        .results
        .iter()
        .map(|result| {
            let (detections, engines) = counts(&result.outcome);
            json!({
                "path": result.path.display().to_string(),
                "status": Status::of(&result.outcome).key(),
                "detections": detections,
                "engines": engines,
                "sha256": result.sha256.map(|sha| sha.to_string()),
                "link": link(result),
            })
        })
        .collect();
    Value::Array(files).to_string()
}

/// Detections and engines, if there is a report.
const fn counts(outcome: &Outcome) -> (Option<u32>, Option<u32>) {
    match outcome {
        Outcome::Found(stats) => (Some(stats.detections()), Some(stats.engines())),
        _ => (None, None),
    }
}

/// The `VirusTotal` page of the file, if `VirusTotal` has one.
#[must_use]
pub fn link(result: &FileResult) -> Option<String> {
    match (&result.outcome, &result.sha256) {
        (Outcome::Found(_) | Outcome::Pending(_), Some(sha256)) => Some(permalink(sha256)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vt_core::Sha256;
    use vt_core::model::{AnalysisId, Stats};

    const BAD: Stats = Stats {
        malicious: 3,
        suspicious: 1,
        undetected: 60,
        harmless: 6,
    };

    fn report() -> Report {
        let sha = Sha256::of_bytes(b"x");
        Report {
            results: vec![
                FileResult {
                    path: "a \"b\".exe".into(),
                    size: 1,
                    sha256: Some(sha),
                    outcome: Outcome::Found(BAD),
                },
                FileResult {
                    path: "c.txt".into(),
                    size: 1,
                    sha256: None,
                    outcome: Outcome::Failed("gone".into()),
                },
            ],
            stopped: None,
        }
    }

    #[test]
    fn csv_quotes_every_field() {
        let sha = Sha256::of_bytes(b"x");
        assert_eq!(
            csv(&report()),
            format!(
                "\"path\",\"status\",\"detections\",\"engines\",\"sha256\",\"link\"\r\n\
                 \"a \"\"b\"\".exe\",\"malicious\",\"4\",\"70\",\"{sha}\",\
                 \"https://www.virustotal.com/gui/file/{sha}\"\r\n\
                 \"c.txt\",\"error\",\"\",\"\",\"\",\"\"\r\n"
            )
        );
    }

    #[test]
    fn csv_defuses_formulas() {
        for (field, expected) in [
            ("=HYPERLINK(\"x\")", "\"'=HYPERLINK(\"\"x\"\")\""),
            ("+1", "\"'+1\""),
            ("-1", "\"'-1\""),
            ("@SUM(A1)", "\"'@SUM(A1)\""),
            ("\tx", "\"'\tx\""),
            ("\rx", "\"'\rx\""),
            ("a=b", "\"a=b\""),
            ("", "\"\""),
        ] {
            let fields = [field, "", "", "", "", ""].map(str::to_owned);
            assert_eq!(
                row(&fields),
                format!("{expected},\"\",\"\",\"\",\"\",\"\"\r\n")
            );
        }
    }

    #[test]
    fn json_has_one_object_per_file() {
        let sha = Sha256::of_bytes(b"x").to_string();
        let value: Value = serde_json::from_str(&json(&report())).unwrap();
        assert_eq!(
            value,
            json!([
                {
                    "path": "a \"b\".exe",
                    "status": "malicious",
                    "detections": 4,
                    "engines": 70,
                    "sha256": sha,
                    "link": format!("https://www.virustotal.com/gui/file/{sha}"),
                },
                {
                    "path": "c.txt",
                    "status": "error",
                    "detections": null,
                    "engines": null,
                    "sha256": null,
                    "link": null,
                }
            ])
        );
    }

    #[test]
    fn links_only_where_virustotal_has_a_page() {
        let sha = Sha256::of_bytes(b"x");
        let result = |outcome, sha256| FileResult {
            path: "f".into(),
            size: 0,
            sha256,
            outcome,
        };
        let pending = Outcome::Pending(AnalysisId("id".into()));
        assert_eq!(
            link(&result(pending.clone(), Some(sha))),
            Some(permalink(&sha))
        );
        assert_eq!(link(&result(pending, None)), None);
        assert_eq!(link(&result(Outcome::Unknown, Some(sha))), None);
    }
}
