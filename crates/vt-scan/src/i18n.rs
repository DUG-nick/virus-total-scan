//! Translations of the window, with Fluent.

use fluent_bundle::{FluentArgs, FluentBundle, FluentResource, FluentValue};
use unic_langid::{LanguageIdentifier, langid};

/// A language of the user interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Lang {
    /// English.
    En,
    /// German.
    De,
}

impl Lang {
    /// The language for a locale such as `de-DE` or `de_AT.UTF-8`;
    /// English for anything but German.
    #[must_use]
    pub fn from_locale(locale: &str) -> Self {
        let language = locale.split(['-', '_', '.']).next().unwrap_or_default();
        if language.eq_ignore_ascii_case("de") {
            Self::De
        } else {
            Self::En
        }
    }

    /// The language of the system.
    #[must_use]
    pub fn detect() -> Self {
        Self::from_locale(&sys_locale::get_locale().unwrap_or_default())
    }

    const fn source(self) -> &'static str {
        match self {
            Self::En => include_str!("../locales/en.ftl"),
            Self::De => include_str!("../locales/de.ftl"),
        }
    }

    const fn id(self) -> LanguageIdentifier {
        match self {
            Self::En => langid!("en"),
            Self::De => langid!("de"),
        }
    }
}

/// Parses Fluent source; entries with errors are left out.
fn resource(source: &str) -> FluentResource {
    match FluentResource::try_new(source.to_owned()) {
        Ok(resource) | Err((resource, _)) => resource,
    }
}

/// The texts of one language.
pub struct Texts {
    lang: Lang,
    bundle: FluentBundle<FluentResource>,
}

impl std::fmt::Debug for Texts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Texts")
            .field("lang", &self.lang)
            .finish_non_exhaustive()
    }
}

impl Texts {
    /// Loads the texts of `lang`.
    #[must_use]
    pub fn new(lang: Lang) -> Self {
        let mut bundle = FluentBundle::new(vec![lang.id()]);
        // No Unicode isolation marks around arguments: egui would show them.
        bundle.set_use_isolating(false);
        bundle.add_resource_overriding(resource(lang.source()));
        Self { lang, bundle }
    }

    /// The language of the texts.
    #[must_use]
    pub const fn lang(&self) -> Lang {
        self.lang
    }

    /// The text `id`, or `id` itself if there is no such text.
    #[must_use]
    pub fn tr(&self, id: &str) -> String {
        self.format(id, None)
    }

    /// The text `id` with arguments.
    #[must_use]
    pub fn tr_with(&self, id: &str, args: &[(&str, FluentValue<'_>)]) -> String {
        let mut fluent_args = FluentArgs::new();
        for (name, value) in args {
            fluent_args.set(*name, value.clone());
        }
        self.format(id, Some(&fluent_args))
    }

    fn format(&self, id: &str, args: Option<&FluentArgs<'_>>) -> String {
        let Some(pattern) = self
            .bundle
            .get_message(id)
            .and_then(|message| message.value())
        else {
            return id.to_owned();
        };
        let mut errors = Vec::new();
        self.bundle
            .format_pattern(pattern, args, &mut errors)
            .into_owned()
    }

    /// A size in bytes with a decimal unit, e.g. `1.5 MB` or `1,5 MB`.
    #[must_use]
    pub fn size(&self, bytes: u64) -> String {
        const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
        if bytes < 1000 {
            return format!("{bytes} B");
        }
        // Precision loss is irrelevant for a rounded display value.
        #[expect(clippy::cast_precision_loss, reason = "display only")]
        let mut value = bytes as f64 / 1000.0;
        let mut unit = "KB";
        for next in UNITS.iter().skip(1) {
            if value < 999.95 {
                break;
            }
            value /= 1000.0;
            unit = next;
        }
        let text = format!("{value:.1} {unit}");
        match self.lang {
            Lang::En => text,
            Lang::De => text.replace('.', ","),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use fluent_bundle::FluentError;
    use fluent_syntax::ast::Entry;
    use std::collections::BTreeSet;

    /// Ids of all messages in a Fluent source.
    fn ids(source: &str) -> BTreeSet<String> {
        resource(source)
            .entries()
            .filter_map(|entry| match entry {
                Entry::Message(message) => Some(message.id.name.to_owned()),
                _ => None,
            })
            .collect()
    }

    /// Every argument any message uses, with a sample value.
    fn sample_args() -> FluentArgs<'static> {
        let mut args = FluentArgs::new();
        for name in [
            "count", "total", "done", "seconds", "minutes", "size", "name", "error", "max",
        ] {
            args.set(name, 2);
        }
        args
    }

    #[test]
    fn both_languages_have_the_same_messages() {
        let en = ids(Lang::En.source());
        assert!(en.len() > 10, "{en:?}");
        assert_eq!(en, ids(Lang::De.source()));
    }

    #[test]
    fn sources_parse_and_format_without_errors() {
        for lang in [Lang::En, Lang::De] {
            assert!(
                FluentResource::try_new(lang.source().to_owned()).is_ok(),
                "{lang:?}"
            );
            let texts = Texts::new(lang);
            let args = sample_args();
            for id in ids(lang.source()) {
                let message = texts.bundle.get_message(&id).unwrap();
                let pattern = message.value().unwrap();
                let mut errors: Vec<FluentError> = Vec::new();
                let text = texts
                    .bundle
                    .format_pattern(pattern, Some(&args), &mut errors);
                assert!(errors.is_empty(), "{lang:?} {id}: {errors:?}");
                assert!(!text.trim().is_empty(), "{lang:?} {id}");
            }
        }
    }

    /// Ids used in the code, found by looking for `.tr("…")` and
    /// `.tr_with("…"`.
    fn used_ids() -> BTreeSet<String> {
        let sources = [
            include_str!("gui/view.rs"),
            include_str!("gui/mod.rs"),
            include_str!("app.rs"),
        ];
        let mut ids = BTreeSet::new();
        for source in sources {
            for marker in [".tr(\"", ".tr_with(\""] {
                for (start, _) in source.match_indices(marker) {
                    let rest = &source[start + marker.len()..];
                    let end = rest.find('"').unwrap();
                    ids.insert(rest[..end].to_owned());
                }
            }
        }
        ids
    }

    #[test]
    fn every_used_text_exists() {
        let used = used_ids();
        assert!(used.len() > 10, "{used:?}");
        let defined = ids(Lang::En.source());
        let missing: Vec<_> = used.difference(&defined).collect();
        assert!(missing.is_empty(), "{missing:?}");
    }

    #[test]
    fn missing_text_shows_its_id() {
        assert_eq!(Texts::new(Lang::En).tr("no-such-text"), "no-such-text");
    }

    #[test]
    fn arguments_and_plurals() {
        let en = Texts::new(Lang::En);
        let de = Texts::new(Lang::De);
        assert_eq!(en.lang(), Lang::En);
        assert_eq!(de.lang(), Lang::De);
        assert_eq!(en.tr_with("files", &[("count", 1.into())]), "1 file");
        assert_eq!(en.tr_with("files", &[("count", 3.into())]), "3 files");
        assert_eq!(de.tr_with("files", &[("count", 1.into())]), "1 Datei");
        assert_eq!(de.tr_with("files", &[("count", 3.into())]), "3 Dateien");
    }

    #[test]
    fn broken_source_keeps_valid_entries() {
        let parsed = resource("good = Good\nbad = {\n");
        assert_eq!(parsed.entries().count(), 2);
        let mut bundle = FluentBundle::new(vec![langid!("en")]);
        bundle.add_resource_overriding(parsed);
        assert!(bundle.get_message("good").is_some());
        assert!(bundle.get_message("bad").is_none());
    }

    #[test]
    fn locales() {
        for (locale, lang) in [
            ("de", Lang::De),
            ("de-DE", Lang::De),
            ("DE_at.UTF-8", Lang::De),
            ("en-US", Lang::En),
            ("fr", Lang::En),
            ("", Lang::En),
            ("dex", Lang::En),
        ] {
            assert_eq!(Lang::from_locale(locale), lang, "{locale}");
        }
        let _ = Lang::detect();
    }

    #[test]
    fn sizes() {
        let en = Texts::new(Lang::En);
        let de = Texts::new(Lang::De);
        for (bytes, text) in [
            (0, "0 B"),
            (999, "999 B"),
            (1000, "1.0 KB"),
            (1500, "1.5 KB"),
            (999_949, "999.9 KB"),
            (999_950, "1.0 MB"),
            (12_345_678, "12.3 MB"),
            (650_000_000, "650.0 MB"),
            (2_000_000_000, "2.0 GB"),
            (3_000_000_000_000, "3.0 TB"),
            (5_000_000_000_000_000, "5000.0 TB"),
        ] {
            assert_eq!(en.size(bytes), text, "{bytes}");
        }
        assert_eq!(de.size(1500), "1,5 KB");
        assert_eq!(de.size(999), "999 B");
    }

    #[test]
    fn debug_hides_the_bundle() {
        assert_eq!(
            format!("{:?}", Texts::new(Lang::De)),
            "Texts { lang: De, .. }"
        );
    }
}
