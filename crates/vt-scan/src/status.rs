//! Classification of results for display and export.

use vt_core::model::Verdict;
use vt_core::scan::Outcome;

/// What a result means for the user, from most to least alarming.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// Engines flagged the file as malicious.
    Malicious,
    /// Engines flagged the file as suspicious.
    Suspicious,
    /// Checking the file failed.
    Error,
    /// `VirusTotal` does not know the file.
    Unknown,
    /// The analysis of an upload did not finish in time.
    Pending,
    /// Too large to upload.
    TooLarge,
    /// The scan stopped before the file.
    NotChecked,
    /// No engine flagged the file.
    Clean,
}

impl Status {
    /// All statuses, in order.
    pub const ALL: [Self; 8] = [
        Self::Malicious,
        Self::Suspicious,
        Self::Error,
        Self::Unknown,
        Self::Pending,
        Self::TooLarge,
        Self::NotChecked,
        Self::Clean,
    ];

    /// The status of an outcome.
    #[must_use]
    pub const fn of(outcome: &Outcome) -> Self {
        match outcome {
            Outcome::Found(stats) => match stats.verdict() {
                Verdict::Clean => Self::Clean,
                Verdict::Suspicious => Self::Suspicious,
                Verdict::Malicious => Self::Malicious,
            },
            Outcome::Unknown => Self::Unknown,
            Outcome::Pending(_) => Self::Pending,
            Outcome::TooLarge(_) => Self::TooLarge,
            Outcome::Failed(_) => Self::Error,
            Outcome::NotChecked => Self::NotChecked,
        }
    }

    /// Stable name for exports and translation ids.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Malicious => "malicious",
            Self::Suspicious => "suspicious",
            Self::Error => "error",
            Self::Unknown => "unknown",
            Self::Pending => "pending",
            Self::TooLarge => "too-large",
            Self::NotChecked => "not-checked",
            Self::Clean => "clean",
        }
    }

    /// A symbol, so the status is not shown by color alone.
    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Malicious => "✖",
            Self::Suspicious => "⚠",
            Self::Error => "⚡",
            Self::Unknown => "?",
            Self::Pending => "⏳",
            Self::TooLarge => "⛔",
            Self::NotChecked => "–",
            Self::Clean => "✔",
        }
    }

    /// Whether engines flagged the file.
    #[must_use]
    pub const fn is_flagged(self) -> bool {
        matches!(self, Self::Malicious | Self::Suspicious)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use vt_core::model::{AnalysisId, Stats};

    #[test]
    fn statuses_of_outcomes() {
        let stats = |malicious, suspicious| Stats {
            malicious,
            suspicious,
            undetected: 1,
            harmless: 1,
        };
        let cases = [
            (Outcome::Found(stats(1, 0)), Status::Malicious),
            (Outcome::Found(stats(0, 1)), Status::Suspicious),
            (Outcome::Found(stats(0, 0)), Status::Clean),
            (Outcome::Unknown, Status::Unknown),
            (Outcome::Pending(AnalysisId("a".into())), Status::Pending),
            (Outcome::TooLarge(1), Status::TooLarge),
            (Outcome::Failed("x".into()), Status::Error),
            (Outcome::NotChecked, Status::NotChecked),
        ];
        for (outcome, status) in cases {
            assert_eq!(Status::of(&outcome), status);
        }
    }

    #[test]
    fn keys_and_symbols_are_distinct() {
        let keys: HashSet<_> = Status::ALL.iter().map(|s| s.key()).collect();
        let symbols: HashSet<_> = Status::ALL.iter().map(|s| s.symbol()).collect();
        assert_eq!(keys.len(), Status::ALL.len());
        assert_eq!(symbols.len(), Status::ALL.len());
        assert_eq!(Status::TooLarge.key(), "too-large");
        assert_eq!(Status::NotChecked.key(), "not-checked");
        assert_eq!(Status::Clean.symbol(), "✔");
    }

    #[test]
    fn order_and_flags() {
        let mut sorted = Status::ALL;
        sorted.sort();
        assert_eq!(sorted, Status::ALL);
        let flagged: Vec<_> = Status::ALL.into_iter().filter(|s| s.is_flagged()).collect();
        assert_eq!(flagged, [Status::Malicious, Status::Suspicious]);
    }
}
