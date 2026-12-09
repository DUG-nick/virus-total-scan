//! SHA-256 digests as used by the `VirusTotal` file endpoints.

use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::str::FromStr;

use sha2::Digest as _;

/// Length of a SHA-256 digest in bytes.
pub const DIGEST_LEN: usize = 32;

/// Length of a SHA-256 digest in hexadecimal notation.
pub const HEX_LEN: usize = DIGEST_LEN * 2;

/// Size of the read buffer used when hashing streams.
const BUFFER_SIZE: usize = 64 * 1024;

/// A SHA-256 digest.
///
/// Displays as 64 lowercase hexadecimal characters, which is the form the
/// `VirusTotal` API expects. Parsing accepts upper- and lowercase.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256([u8; DIGEST_LEN]);

impl Sha256 {
    /// Wraps raw digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LEN] {
        &self.0
    }

    /// Computes the digest of an in-memory buffer.
    #[must_use]
    pub fn of_bytes(data: &[u8]) -> Self {
        Self(sha2::Sha256::digest(data).into())
    }

    /// Computes the digest of everything `reader` yields.
    ///
    /// Reads are retried on [`io::ErrorKind::Interrupted`].
    ///
    /// # Errors
    ///
    /// Returns the first other I/O error of `reader`.
    pub fn of_reader<R: Read>(mut reader: R) -> io::Result<Self> {
        Self::of_dyn_reader(&mut reader)
    }

    /// Non-generic implementation of [`Self::of_reader`], so the loop exists
    /// (and is measured) only once.
    fn of_dyn_reader(reader: &mut dyn Read) -> io::Result<Self> {
        let mut hasher = sha2::Sha256::new();
        let mut buffer = vec![0_u8; BUFFER_SIZE];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => return Ok(Self(hasher.finalize().into())),
                Ok(n) => hasher.update(buffer.get(..n).unwrap_or(&buffer)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Computes the digest of the file at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be opened or read.
    pub fn of_file(path: &Path) -> io::Result<Self> {
        Self::of_reader(File::open(path)?)
    }

    /// Returns the digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut hex = String::with_capacity(HEX_LEN);
        for byte in self.0 {
            // Writing to a `String` cannot fail.
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }
}

impl fmt::Display for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.to_hex())
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Sha256").field(&self.to_hex()).finish()
    }
}

/// Error returned when parsing a [`Sha256`] from text fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseDigestError {
    /// The input does not have exactly [`HEX_LEN`] bytes.
    #[error("expected {HEX_LEN} hexadecimal characters, got {0} bytes")]
    InvalidLength(usize),
    /// The input contains a byte that is not a hexadecimal digit.
    #[error("invalid hexadecimal character at byte {0}")]
    InvalidCharacter(usize),
}

impl FromStr for Sha256 {
    type Err = ParseDigestError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (pairs, _) = s.as_bytes().as_chunks::<2>();
        if s.len() != HEX_LEN {
            return Err(ParseDigestError::InvalidLength(s.len()));
        }
        let mut bytes = [0_u8; DIGEST_LEN];
        for (index, (byte, &[high, low])) in bytes.iter_mut().zip(pairs).enumerate() {
            let high = nibble(high).ok_or(ParseDigestError::InvalidCharacter(index * 2))?;
            let low = nibble(low).ok_or(ParseDigestError::InvalidCharacter(index * 2 + 1))?;
            *byte = high * 16 + low;
        }
        Ok(Self(bytes))
    }
}

/// Decodes one hexadecimal digit.
const fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Write as _;

    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn known_vectors() {
        assert_eq!(Sha256::of_bytes(b"").to_string(), EMPTY);
        assert_eq!(Sha256::of_bytes(b"abc").to_string(), ABC);
    }

    #[test]
    fn display_honours_width_and_alignment() {
        let digest = Sha256::of_bytes(b"abc");
        assert_eq!(format!("{digest:>66}"), format!("  {ABC}"));
    }

    #[test]
    fn debug_shows_hex() {
        assert_eq!(
            format!("{:?}", Sha256::of_bytes(b"abc")),
            format!("Sha256(\"{ABC}\")")
        );
    }

    #[test]
    fn bytes_roundtrip() {
        let digest = Sha256::of_bytes(b"abc");
        assert_eq!(Sha256::from_bytes(*digest.as_bytes()), digest);
    }

    #[test]
    fn parses_upper_and_lower_case() {
        let lower: Sha256 = ABC.parse().unwrap();
        let upper: Sha256 = ABC.to_uppercase().parse().unwrap();
        assert_eq!(lower, upper);
        assert_eq!(lower, Sha256::of_bytes(b"abc"));
    }

    #[test]
    fn rejects_wrong_length() {
        assert_eq!(
            "".parse::<Sha256>(),
            Err(ParseDigestError::InvalidLength(0))
        );
        assert_eq!(
            ABC[1..].parse::<Sha256>(),
            Err(ParseDigestError::InvalidLength(63))
        );
        assert_eq!(
            format!("{ABC}0").parse::<Sha256>(),
            Err(ParseDigestError::InvalidLength(65))
        );
    }

    #[test]
    fn rejects_invalid_characters() {
        let mut high = ABC.to_owned();
        high.replace_range(10..11, "g");
        assert_eq!(
            high.parse::<Sha256>(),
            Err(ParseDigestError::InvalidCharacter(10))
        );

        let mut low = ABC.to_owned();
        low.replace_range(63..64, "/");
        assert_eq!(
            low.parse::<Sha256>(),
            Err(ParseDigestError::InvalidCharacter(63))
        );
    }

    #[test]
    fn rejects_multibyte_characters() {
        // "ä" is two bytes, so the byte length matches but the content does not.
        let input = format!("ä{}", &ABC[2..]);
        assert_eq!(
            input.parse::<Sha256>(),
            Err(ParseDigestError::InvalidCharacter(0))
        );
    }

    #[test]
    fn nibble_boundaries() {
        for (digit, expected) in [
            (b'0', Some(0)),
            (b'9', Some(9)),
            (b'a', Some(10)),
            (b'f', Some(15)),
            (b'A', Some(10)),
            (b'F', Some(15)),
            (b'/', None),
            (b':', None),
            (b'`', None),
            (b'g', None),
            (b'@', None),
            (b'G', None),
        ] {
            assert_eq!(nibble(digit), expected, "digit {}", char::from(digit));
        }
    }

    #[test]
    fn error_messages() {
        assert_eq!(
            ParseDigestError::InvalidLength(3).to_string(),
            "expected 64 hexadecimal characters, got 3 bytes"
        );
        assert_eq!(
            ParseDigestError::InvalidCharacter(7).to_string(),
            "invalid hexadecimal character at byte 7"
        );
    }

    /// A reader that interrupts once, then yields `data` in small pieces.
    struct Flaky<'a> {
        data: &'a [u8],
        interrupted: bool,
    }

    impl Read for Flaky<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = self.data.len().min(buf.len()).min(3);
            let (head, tail) = self.data.split_at(n);
            buf[..n].copy_from_slice(head);
            self.data = tail;
            Ok(n)
        }
    }

    #[test]
    fn reader_retries_interrupted() {
        let reader = Flaky {
            data: b"abc",
            interrupted: false,
        };
        assert_eq!(Sha256::of_reader(reader).unwrap(), Sha256::of_bytes(b"abc"));
    }

    /// A reader that fails once, then reports end of input.
    struct Broken {
        failed: bool,
    }

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            if self.failed {
                return Ok(0);
            }
            self.failed = true;
            Err(io::Error::other("broken"))
        }
    }

    #[test]
    fn reader_propagates_errors() {
        let mut reader = Broken { failed: false };
        let error = Sha256::of_reader(&mut reader).unwrap_err();
        assert_eq!(error.to_string(), "broken");
        // The error must not be retried: the reader is now exhausted.
        assert_eq!(reader.read(&mut [0; 1]).unwrap(), 0);
    }

    /// A reader that records the size of the buffers it is offered.
    struct Probe(Vec<usize>);

    impl Read for Probe {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.push(buf.len());
            Ok(0)
        }
    }

    #[test]
    fn reads_in_64_kib_blocks() {
        let mut probe = Probe(Vec::new());
        Sha256::of_reader(&mut probe).unwrap();
        assert_eq!(probe.0, [65_536]);
    }

    #[test]
    fn reader_handles_input_larger_than_buffer() {
        let data = vec![0x5a_u8; BUFFER_SIZE * 2 + 17];
        assert_eq!(
            Sha256::of_reader(data.as_slice()).unwrap(),
            Sha256::of_bytes(&data)
        );
    }

    #[test]
    fn hashes_files() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"abc").unwrap();
        assert_eq!(Sha256::of_file(file.path()).unwrap().to_string(), ABC);
    }

    #[test]
    fn missing_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let error = Sha256::of_file(&dir.path().join("missing")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    proptest! {
        #[test]
        fn text_roundtrip(bytes in any::<[u8; DIGEST_LEN]>()) {
            let digest = Sha256::from_bytes(bytes);
            prop_assert_eq!(digest.to_string().parse::<Sha256>(), Ok(digest));
            prop_assert_eq!(digest.to_string().to_uppercase().parse::<Sha256>(), Ok(digest));
        }

        #[test]
        fn reader_matches_bytes(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            prop_assert_eq!(Sha256::of_reader(data.as_slice()).unwrap(), Sha256::of_bytes(&data));
        }

        #[test]
        fn parse_never_panics(input in ".*") {
            let _ = input.parse::<Sha256>();
        }
    }
}
