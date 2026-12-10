//! Terminal input and output, replaceable in tests.

use std::cell::RefCell;
use std::fmt;
use std::io::{self, BufRead, IsTerminal, Write};
use std::rc::Rc;

/// Writes a line and ignores errors: if the terminal is gone, there is no
/// one left to tell.
macro_rules! say {
    ($writer:expr, $($arg:tt)*) => {{
        let _ = writeln!($writer, $($arg)*);
    }};
}
pub(crate) use say;

/// Reads a secret from the terminal without echo.
type HiddenReader = fn(&str) -> io::Result<String>;

/// Where the program reads input and writes output.
pub struct Console {
    input: Box<dyn BufRead>,
    /// Results.
    pub out: Box<dyn Write>,
    /// Progress, warnings, errors and questions.
    pub err: Box<dyn Write>,
    terminal: bool,
    hidden: HiddenReader,
}

impl Console {
    /// The standard streams of the process.
    #[must_use]
    pub fn stdio() -> Self {
        let stdin = io::stdin();
        let terminal = stdin.is_terminal();
        Self {
            input: Box::new(stdin.lock()),
            out: Box::new(Escaped(io::stdout())),
            err: Box::new(Escaped(io::stderr())),
            terminal,
            hidden: prompt_hidden,
        }
    }

    /// Arbitrary streams; the input is treated as not interactive.
    #[must_use]
    pub fn new(input: Box<dyn BufRead>, out: Box<dyn Write>, err: Box<dyn Write>) -> Self {
        Self {
            input,
            out: Box::new(Escaped(out)),
            err: Box::new(Escaped(err)),
            terminal: false,
            hidden: prompt_hidden,
        }
    }

    /// The same console with another error stream.
    #[must_use]
    pub fn with_err(mut self, err: Box<dyn Write>) -> Self {
        self.err = Box::new(Escaped(err));
        self
    }

    /// Reads one line without the line break. `Ok(None)` at end of input.
    ///
    /// # Errors
    ///
    /// Returns the error of the input stream.
    pub fn read_line(&mut self) -> io::Result<Option<String>> {
        let mut line = String::new();
        if self.input.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        Ok(Some(line.trim_end_matches(['\r', '\n']).to_owned()))
    }

    /// Reads a secret: without echo from a terminal, otherwise one line.
    ///
    /// # Errors
    ///
    /// Returns the error of the input stream or terminal.
    pub fn read_secret(&mut self, prompt: &str) -> io::Result<Option<String>> {
        if self.terminal {
            (self.hidden)(prompt).map(Some)
        } else {
            self.read_line()
        }
    }
}

/// Collects what is written to it; clones share the text.
#[derive(Clone, Default)]
pub struct Captured(Rc<RefCell<Vec<u8>>>);

impl Captured {
    /// Everything written so far.
    #[must_use]
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.borrow()).into_owned()
    }
}

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Shows control characters as escapes, e.g. `\u{1b}`, so file names or
/// server messages cannot move the cursor, recolour or retitle the
/// terminal. Line breaks stay.
struct Escaped<W>(W);

impl<W: Write> Escaped<W> {
    fn put(&mut self, text: &str) -> io::Result<()> {
        let mut escaped = String::with_capacity(text.len());
        for c in text.chars() {
            if c.is_control() && c != '\n' {
                escaped.extend(c.escape_default());
            } else {
                escaped.push(c);
            }
        }
        self.0.write_all(escaped.as_bytes())
    }
}

impl<W: Write> Write for Escaped<W> {
    /// Takes the whole buffer; bytes that are not UTF-8 appear as U+FFFD.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.put(&String::from_utf8_lossy(buf)).map(|()| buf.len())
    }

    /// Formats first, so a character is never split between two writes.
    fn write_fmt(&mut self, args: fmt::Arguments<'_>) -> io::Result<()> {
        self.put(&fmt::format(args))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Not measured for coverage: needs an interactive terminal.
#[cfg_attr(coverage_nightly, coverage(off))]
fn prompt_hidden(prompt: &str) -> io::Result<String> {
    rpassword::prompt_password(prompt)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;

    /// A writer whose content stays readable after it was handed over.
    #[derive(Clone, Default)]
    pub struct Buffer(Rc<RefCell<Vec<u8>>>);

    impl Buffer {
        pub fn text(&self) -> String {
            String::from_utf8(self.0.borrow().clone()).unwrap()
        }
    }

    impl Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn captured_errors() {
        let captured = Captured::default();
        let (console, _, err) = console("");
        let mut console = console.with_err(Box::new(captured.clone()));
        say!(console.err, "bad\u{1b}");
        console.err.flush().unwrap();
        assert_eq!(captured.text(), r"bad\u{1b}".to_owned() + "\n");
        assert_eq!(err.text(), "");
    }

    /// A writer whose flush fails.
    struct Unflushable;

    impl Write for Unflushable {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("gone"))
        }
    }

    #[test]
    fn flush_errors_pass_through() {
        let mut escaped = Escaped(Unflushable);
        assert_eq!(escaped.flush().unwrap_err().to_string(), "gone");
        assert_eq!(escaped.write(b"x").unwrap(), 1);
    }

    #[test]
    fn control_characters_are_escaped() {
        let (mut console, out, err) = console("");
        say!(console.out, "a\u{1b}[31mb\rc\td\u{9b}e\u{7f}");
        assert_eq!(
            out.text(),
            r"a\u{1b}[31mb\rc\td\u{9b}e\u{7f}".to_owned() + "\n"
        );
        assert_eq!(console.err.write(b"x\x07\xff\n").unwrap(), 4);
        console.err.flush().unwrap();
        assert_eq!(err.text(), r"x\u{7}".to_owned() + "\u{fffd}\n");
    }

    /// A console with the given input; returns the output buffers too.
    pub fn console(input: &str) -> (Console, Buffer, Buffer) {
        let (out, err) = (Buffer::default(), Buffer::default());
        let console = Console::new(
            Box::new(Cursor::new(input.as_bytes().to_vec())),
            Box::new(out.clone()),
            Box::new(err.clone()),
        );
        (console, out, err)
    }

    #[test]
    fn lines_without_line_breaks() {
        let (mut console, _, _) = console("one\r\ntwo\nthree");
        assert_eq!(console.read_line().unwrap().as_deref(), Some("one"));
        assert_eq!(console.read_line().unwrap().as_deref(), Some("two"));
        assert_eq!(console.read_secret("p").unwrap().as_deref(), Some("three"));
        assert_eq!(console.read_line().unwrap(), None);
    }

    pub struct Failing;

    impl io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("gone"))
        }
    }

    #[test]
    fn input_errors() {
        let mut console = Console::new(
            Box::new(io::BufReader::new(Failing)),
            Box::new(io::sink()),
            Box::new(io::sink()),
        );
        assert_eq!(console.read_line().unwrap_err().to_string(), "gone");
    }

    #[test]
    fn secrets_from_a_terminal_are_read_hidden() {
        let (mut console, _, _) = console("echoed\n");
        console.terminal = true;
        console.hidden = |prompt| Ok(format!("hidden after {prompt}"));
        assert_eq!(
            console.read_secret("Key: ").unwrap().as_deref(),
            Some("hidden after Key: ")
        );
        console.hidden = |_| Err(io::Error::other("no tty"));
        assert_eq!(
            console.read_secret("Key: ").unwrap_err().to_string(),
            "no tty"
        );
    }

    struct Closed;

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn say_writes_lines_and_ignores_errors() {
        let mut buffer = Buffer::default();
        say!(buffer, "a {}", 1);
        buffer.flush().unwrap();
        assert_eq!(buffer.text(), "a 1\n");

        say!(Closed, "dropped");
        assert!(Closed.flush().is_ok());
    }

    #[test]
    fn stdio_console_exists() {
        let console = Console::stdio();
        assert_eq!(console.terminal, io::stdin().is_terminal());
    }
}
