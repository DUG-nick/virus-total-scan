//! Data model shared by the core, the API client and the user interfaces.

use std::fmt;

use crate::Sha256;

/// Largest file `VirusTotal` accepts for upload (650 MB).
///
/// The documentation does not say whether MB means 10^6 or 2^20 bytes, so
/// the smaller value is used.
pub const MAX_UPLOAD_SIZE: u64 = 650_000_000;

/// Largest file sent to the plain upload endpoint (32 MB, see
/// [`MAX_UPLOAD_SIZE`]). Larger files need a dedicated upload URL.
pub const MAX_DIRECT_UPLOAD_SIZE: u64 = 32_000_000;

/// Engine results of one analysis, as reported in `last_analysis_stats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Stats {
    /// Engines that flagged the file as malicious.
    pub malicious: u32,
    /// Engines that flagged the file as suspicious.
    pub suspicious: u32,
    /// Engines that found nothing.
    pub undetected: u32,
    /// Engines that classified the file as harmless.
    pub harmless: u32,
}

impl Stats {
    /// Classifies the result.
    #[must_use]
    pub const fn verdict(&self) -> Verdict {
        if self.malicious > 0 {
            Verdict::Malicious
        } else if self.suspicious > 0 {
            Verdict::Suspicious
        } else {
            Verdict::Clean
        }
    }

    /// Number of engines that flagged the file.
    #[must_use]
    pub const fn detections(&self) -> u32 {
        self.malicious.saturating_add(self.suspicious)
    }

    /// Number of engines that delivered a result.
    #[must_use]
    pub const fn engines(&self) -> u32 {
        self.detections()
            .saturating_add(self.undetected)
            .saturating_add(self.harmless)
    }
}

impl fmt::Display for Stats {
    /// Formats as `detections / engines`, e.g. `3 / 72`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} / {}", self.detections(), self.engines())
    }
}

/// Overall assessment of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Verdict {
    /// No engine flagged the file.
    Clean,
    /// At least one engine flagged the file as suspicious, none as malicious.
    Suspicious,
    /// At least one engine flagged the file as malicious.
    Malicious,
}

/// Identifier of an analysis started by an upload.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AnalysisId(pub String);

impl fmt::Display for AnalysisId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// State of an analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalysisStatus {
    /// Waiting to be processed.
    Queued,
    /// Being processed.
    InProgress,
    /// Finished with the given result.
    Completed(Stats),
}

/// Link to the `VirusTotal` web page of a file.
#[must_use]
pub fn permalink(sha256: &Sha256) -> String {
    format!("https://www.virustotal.com/gui/file/{sha256}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn stats(malicious: u32, suspicious: u32, undetected: u32, harmless: u32) -> Stats {
        Stats {
            malicious,
            suspicious,
            undetected,
            harmless,
        }
    }

    #[test]
    fn verdicts() {
        assert_eq!(stats(0, 0, 60, 10).verdict(), Verdict::Clean);
        assert_eq!(stats(0, 1, 60, 10).verdict(), Verdict::Suspicious);
        assert_eq!(stats(1, 0, 60, 10).verdict(), Verdict::Malicious);
        assert_eq!(stats(1, 5, 60, 10).verdict(), Verdict::Malicious);
        assert_eq!(Stats::default().verdict(), Verdict::Clean);
    }

    #[test]
    fn verdict_order_reflects_severity() {
        assert!(Verdict::Clean < Verdict::Suspicious);
        assert!(Verdict::Suspicious < Verdict::Malicious);
    }

    #[test]
    fn counts_and_display() {
        let s = stats(3, 2, 60, 7);
        assert_eq!(s.detections(), 5);
        assert_eq!(s.engines(), 72);
        assert_eq!(s.to_string(), "5 / 72");
    }

    #[test]
    fn counts_saturate() {
        let s = stats(u32::MAX, 1, 1, 1);
        assert_eq!(s.detections(), u32::MAX);
        assert_eq!(s.engines(), u32::MAX);
        assert_eq!(stats(1, 1, u32::MAX, 0).engines(), u32::MAX);
        assert_eq!(stats(1, 1, 0, u32::MAX).engines(), u32::MAX);
    }

    #[test]
    fn analysis_id_displays_verbatim() {
        assert_eq!(AnalysisId("abc==".into()).to_string(), "abc==");
    }

    #[test]
    fn permalink_uses_lowercase_hex() {
        let digest = Sha256::of_bytes(b"abc");
        assert_eq!(
            permalink(&digest),
            "https://www.virustotal.com/gui/file/\
             ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn upload_limits() {
        assert_eq!(MAX_UPLOAD_SIZE, 650_000_000);
        assert_eq!(MAX_DIRECT_UPLOAD_SIZE, 32_000_000);
    }
}
