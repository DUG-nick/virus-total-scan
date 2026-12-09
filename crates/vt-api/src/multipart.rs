//! `multipart/form-data` framing for a single streamed file.

use std::fmt::Write as _;
use std::hash::{BuildHasher, RandomState};

/// The parts of a multipart body around the file content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The boundary, for the `Content-Type` header.
    pub boundary: String,
    /// Bytes before the file content.
    pub head: Vec<u8>,
    /// Bytes after the file content.
    pub tail: Vec<u8>,
}

impl Frame {
    /// Frames a file named `file_name` in a form field `file`.
    #[must_use]
    pub fn new(file_name: &str) -> Self {
        Self::with_boundary(file_name, random_boundary())
    }

    fn with_boundary(file_name: &str, boundary: String) -> Self {
        let head = format!(
            "--{boundary}\r\n\
             Content-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n",
            escape(file_name)
        );
        let tail = format!("\r\n--{boundary}--\r\n");
        Self {
            boundary,
            head: head.into_bytes(),
            tail: tail.into_bytes(),
        }
    }

    /// Value of the `Content-Type` header.
    #[must_use]
    pub fn content_type(&self) -> String {
        format!("multipart/form-data; boundary={}", self.boundary)
    }

    /// Length of the whole body for a file of `content_len` bytes.
    #[must_use]
    pub fn body_len(&self, content_len: u64) -> u64 {
        // usize -> u64 never loses information on supported platforms.
        let frame_len = (self.head.len() + self.tail.len()) as u64;
        frame_len.saturating_add(content_len)
    }
}

/// A boundary with 128 random bits, so it cannot plausibly occur in the file.
fn random_boundary() -> String {
    let mut boundary = String::from("vt-scan-");
    for _ in 0..2 {
        let _ = write!(boundary, "{:016x}", RandomState::new().hash_one(0_u8));
    }
    boundary
}

/// Escapes a file name for a quoted header parameter, the way browsers do.
fn escape(name: &str) -> String {
    name.replace('"', "%22")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_the_file() {
        let frame = Frame::with_boundary("a.exe", "XYZ".into());
        assert_eq!(
            String::from_utf8(frame.head.clone()).unwrap(),
            "--XYZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.exe\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n"
        );
        assert_eq!(frame.tail, b"\r\n--XYZ--\r\n");
        assert_eq!(frame.content_type(), "multipart/form-data; boundary=XYZ");
        assert_eq!(frame.body_len(10), (frame.head.len() + 11 + 10) as u64);
        assert_eq!(frame.body_len(u64::MAX), u64::MAX);
    }

    #[test]
    fn escapes_file_names() {
        assert_eq!(escape("a\"b\r\nc ä.txt"), "a%22b%0D%0Ac ä.txt");
        let frame = Frame::with_boundary("x\"y", "B".into());
        assert!(
            String::from_utf8(frame.head)
                .unwrap()
                .contains("filename=\"x%22y\"")
        );
    }

    #[test]
    fn boundaries_are_random() {
        let a = Frame::new("f");
        let b = Frame::new("f");
        assert_ne!(a.boundary, b.boundary);
        assert!(a.boundary.starts_with("vt-scan-"));
        assert_eq!(a.boundary.len(), "vt-scan-".len() + 32);
        assert!(
            a.boundary
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        );
    }
}
