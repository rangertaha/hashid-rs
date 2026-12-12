mod cli;

use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write};

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser};
use serde::Serialize;

use cli::{Cli, Invocation};
use hashid_rs::{Candidate, identify};

#[derive(Serialize)]
struct Report<'a> {
    hash: &'a str,
    candidates: Vec<Candidate>,
}

/// One input line, or the error that stopped reading.
type Input = io::Result<String>;

/// Why writing the reports stopped: the input could not be read, or the
/// output could not be written.
enum Failure {
    Read(io::Error),
    Write(io::Error),
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Failure::Write(e)
    }
}

fn main() -> Result<()> {
    let inv = Invocation::parse();
    if let Some(shell) = inv.completions {
        // clap_complete panics if its writer fails, so render to memory first.
        let mut buf = Vec::new();
        clap_complete::generate(shell, &mut Cli::command(), "hashid-rs", &mut buf);
        return quiet_on_broken_pipe(write_stdout(&buf));
    }
    if inv.man {
        let mut buf = Vec::new();
        clap_mangen::Man::new(Cli::command()).render(&mut buf)?;
        return quiet_on_broken_pipe(write_stdout(&buf));
    }
    let cli = inv.cli;

    let stdin = io::stdin();
    let tty = stdin.is_terminal();
    let (inputs, source) = collect_inputs(&cli, stdin.lock(), tty, &mut io::stderr())?;
    let mut out = BufWriter::new(io::stdout().lock());
    let written = write_reports(&mut out, inputs, cli.json).and_then(|()| Ok(out.flush()?));
    match written {
        Ok(()) => Ok(()),
        Err(Failure::Read(e)) => {
            // Keep what was already identified, then report the read error.
            quiet_on_broken_pipe(out.flush())?;
            Err(anyhow::Error::new(e).context(format!("cannot read {source}")))
        }
        Err(Failure::Write(e)) => quiet_on_broken_pipe(Err(e)),
    }
}

/// The reader went away (e.g. `| head`); stop quietly. Other errors fail.
fn quiet_on_broken_pipe(r: io::Result<()>) -> Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        r => Ok(r?),
    }
}

fn write_stdout(bytes: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(bytes)?;
    out.flush()
}

/// Identify and write each input as it is read, so memory use does not grow
/// with the size of the input.
fn write_reports<W: Write>(
    out: &mut W,
    inputs: impl Iterator<Item = Input>,
    json: bool,
) -> Result<(), Failure> {
    let mut inputs = inputs.map(|r| r.map_err(Failure::Read));
    // Read ahead before writing anything, so an input that cannot be read at
    // all leaves stdout empty. Text output numbers its reports only when
    // there is more than one input, known once a second line is read.
    let first = inputs.next().transpose()?;
    let second = match first {
        Some(_) if !json => inputs.next().transpose()?,
        _ => None,
    };
    let many = second.is_some();
    let all = first.into_iter().chain(second).map(Ok).chain(inputs);
    if json {
        use serde::ser::{SerializeSeq, Serializer};
        let mut ser = serde_json::Serializer::pretty(&mut *out);
        let mut seq = ser.serialize_seq(None).map_err(io::Error::from)?;
        for hash in all {
            let hash = hash?;
            let report = Report {
                hash: &hash,
                candidates: identify(&hash),
            };
            seq.serialize_element(&report).map_err(io::Error::from)?;
        }
        seq.end().map_err(io::Error::from)?;
        writeln!(out)?;
        return Ok(());
    }
    for (i, hash) in all.enumerate() {
        let hash = hash?;
        write_text(out, &hash, &identify(&hash), many.then_some(i + 1))?;
    }
    Ok(())
}

/// Inputs from the hash argument, `--file`, or else `stdin`, with a name for
/// the source to use in read errors. When stdin is a terminal a short hint
/// goes to `hint` before reading.
fn collect_inputs<'a, R: Read + 'a, W: Write>(
    cli: &Cli,
    stdin: R,
    stdin_is_tty: bool,
    hint: &mut W,
) -> Result<(Box<dyn Iterator<Item = Input> + 'a>, String)> {
    if let Some(h) = &cli.hash {
        let one = std::iter::once(Ok(h.trim().to_string()));
        return Ok((Box::new(one), "argument".to_string()));
    }
    if let Some(path) = &cli.file {
        let name = path.display().to_string();
        let f = File::open(path).with_context(|| format!("cannot open {name}"))?;
        let lines = Lines::new(f, warn_too_long(name.clone()));
        return Ok((Box::new(lines), name));
    }
    if stdin_is_tty {
        // Nothing was piped in: read what the user types, like the original.
        // The hint is best effort; it only goes to stderr.
        let _ = writeln!(
            hint,
            "hashid-rs: reading hashes from stdin, one per line; press Ctrl-D to finish"
        );
    }
    let lines = Lines::new(stdin, warn_too_long("stdin".to_string()));
    Ok((Box::new(lines), "stdin".to_string()))
}

/// The longest line read from `--file` or stdin, in bytes, not counting the
/// line ending. Hashes are far shorter; a longer line is skipped.
const MAX_LINE: usize = 64 * 1024;

/// Called with the 1-based number of a line longer than [`MAX_LINE`].
type TooLong<'a> = Box<dyn FnMut(u64) + 'a>;

/// One hash per line, read as needed with memory bounded by [`MAX_LINE`]. A
/// line that is not valid UTF-8 is decoded lossily so the lines after it are
/// still processed, and blank lines are skipped. A leading UTF-8 byte order
/// mark (as some Windows editors write) is skipped. A line longer than
/// [`MAX_LINE`] is reported once through `too_long` and skipped. Iteration
/// ends after the first read error.
struct Lines<'a, R> {
    r: BufReader<R>,
    line: u64,
    done: bool,
    buf: Vec<u8>,
    too_long: TooLong<'a>,
}

impl<'a, R: Read> Lines<'a, R> {
    fn new(r: R, too_long: TooLong<'a>) -> Self {
        Lines {
            r: BufReader::new(r),
            line: 0,
            done: false,
            buf: Vec::new(),
            too_long,
        }
    }

    /// Read the next physical line into `buf`, or as much of it as fits.
    /// Returns whether a line was read and whether it was too long.
    fn read_line(&mut self) -> io::Result<Option<bool>> {
        self.buf.clear();
        let mut any = false;
        let mut too_long = false;
        loop {
            let chunk = match self.r.fill_buf() {
                Ok(c) => c,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if chunk.is_empty() {
                // End of input; an unterminated last line still counts.
                return Ok(any.then_some(too_long));
            }
            if !any {
                any = true;
                self.line += 1;
            }
            let end = chunk.iter().position(|&b| b == b'\n');
            let part = &chunk[..end.unwrap_or(chunk.len())];
            if !too_long {
                if self.buf.len() + part.len() > MAX_LINE {
                    too_long = true;
                    self.buf.clear();
                    (self.too_long)(self.line);
                } else {
                    self.buf.extend_from_slice(part);
                }
            }
            let used = part.len() + usize::from(end.is_some());
            self.r.consume(used);
            if end.is_some() {
                return Ok(Some(too_long));
            }
        }
    }
}

impl<R: Read> Iterator for Lines<'_, R> {
    type Item = Input;

    fn next(&mut self) -> Option<Input> {
        while !self.done {
            match self.read_line() {
                Ok(None) => self.done = true,
                Ok(Some(true)) => {}
                Ok(Some(false)) => {
                    let mut line = &self.buf[..];
                    if self.line == 1 {
                        line = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line);
                    }
                    let line = String::from_utf8_lossy(line);
                    let line = line.trim();
                    if !line.is_empty() {
                        return Some(Ok(line.to_string()));
                    }
                }
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
        None
    }
}

/// Reports an overlong line on stderr, best effort.
fn warn_too_long(source: String) -> TooLong<'static> {
    Box::new(move |n| {
        eprintln!("hashid-rs: {source}: line {n} is longer than {MAX_LINE} bytes; skipped");
    })
}

fn write_text<W: Write>(
    out: &mut W,
    hash: &str,
    candidates: &[Candidate],
    number: Option<usize>,
) -> io::Result<()> {
    if let Some(n) = number {
        writeln!(out, "[{n}] {hash}")?;
    }
    if candidates.is_empty() {
        writeln!(out, "  no match")?;
    }
    for c in candidates {
        let hashcat = c
            .hashcat
            .map(|m| format!("hashcat {m}"))
            .unwrap_or_else(|| "hashcat -".to_string());
        let john = c
            .john
            .as_deref()
            .map(|j| format!("john {j}"))
            .unwrap_or_else(|| "john -".to_string());
        writeln!(out, "  {:<32} [{}] [{}]", c.name, hashcat, john)?;
    }
    if number.is_some() {
        writeln!(out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(hash: Option<&str>) -> Cli {
        Cli {
            hash: hash.map(str::to_string),
            file: None,
            json: false,
        }
    }

    fn lines(inputs: (Box<dyn Iterator<Item = Input> + '_>, String)) -> Vec<String> {
        inputs.0.map(Result::unwrap).collect()
    }

    #[test]
    fn terminal_stdin_is_read_with_a_hint() {
        let mut hint = Vec::new();
        let got = lines(
            collect_inputs(
                &cli(None),
                &b"5f4dcc3b5aa765d61d8327deb882cf99\n"[..],
                true,
                &mut hint,
            )
            .unwrap(),
        );
        assert_eq!(got, ["5f4dcc3b5aa765d61d8327deb882cf99"]);
        let hint = String::from_utf8(hint).unwrap();
        assert!(hint.contains("Ctrl-D"), "{hint}");
    }

    #[test]
    fn piped_stdin_has_no_hint() {
        let mut hint = Vec::new();
        let got = lines(collect_inputs(&cli(None), &b"abc\n\n"[..], false, &mut hint).unwrap());
        assert_eq!(got, ["abc"]);
        assert!(hint.is_empty());
    }

    #[test]
    fn argument_wins_over_stdin() {
        let mut hint = Vec::new();
        let got = lines(collect_inputs(&cli(Some("x")), &b"y\n"[..], true, &mut hint).unwrap());
        assert_eq!(got, ["x"]);
        assert!(hint.is_empty());
    }

    const MD5: &str = "5f4dcc3b5aa765d61d8327deb882cf99";

    fn broken() -> io::Error {
        io::Error::other("disk gone")
    }

    /// Yields its bytes, then fails every read.
    struct FailAfter(&'static [u8]);

    impl Read for FailAfter {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Err(broken());
            }
            let n = self.0.len().min(buf.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    fn render(inputs: Vec<Input>, json: bool) -> (String, Option<Failure>) {
        let mut out = Vec::new();
        let r = write_reports(&mut out, inputs.into_iter(), json).err();
        (String::from_utf8(out).unwrap(), r)
    }

    #[test]
    fn lines_stop_after_a_read_error() {
        let mut lines = Lines::new(FailAfter(b"abc\n\n  def  \nghi"), Box::new(|_| {}));
        assert_eq!(lines.next().unwrap().unwrap(), "abc");
        assert_eq!(lines.next().unwrap().unwrap(), "def");
        // The unterminated last line is lost with the failed read.
        assert_eq!(lines.next().unwrap().unwrap_err().to_string(), "disk gone");
        assert!(lines.next().is_none());
    }

    #[test]
    fn lines_strip_only_a_leading_bom() {
        let got: Vec<String> = Lines::new(&b"\xef\xbb\xbfa\n\xef\xbb\xbfb\n"[..], Box::new(|_| {}))
            .map(Result::unwrap)
            .collect();
        assert_eq!(got, ["a", "\u{feff}b"]);
    }

    #[test]
    fn read_error_on_the_second_line_writes_nothing_in_text() {
        let (out, err) = render(vec![Ok(MD5.into()), Err(broken())], false);
        assert_eq!(out, "");
        assert!(matches!(err, Some(Failure::Read(_))));
    }

    #[test]
    fn read_error_later_keeps_earlier_text_reports() {
        let (out, err) = render(vec![Ok(MD5.into()), Ok("xyz".into()), Err(broken())], false);
        assert!(out.starts_with(&format!("[1] {MD5}\n  MD5 ")), "{out}");
        assert!(out.ends_with("[2] xyz\n  no match\n\n"), "{out}");
        assert!(matches!(err, Some(Failure::Read(_))));
    }

    #[test]
    fn read_error_in_json_stops_after_the_reports_so_far() {
        let (out, err) = render(vec![Ok(MD5.into()), Err(broken())], true);
        assert!(
            out.starts_with(&format!("[\n  {{\n    \"hash\": \"{MD5}\"")),
            "{out}"
        );
        assert!(!out.ends_with("]\n"), "{out}");
        assert!(matches!(err, Some(Failure::Read(_))));
        let (out, err) = render(vec![Err(broken())], true);
        assert_eq!(out, "");
        assert!(matches!(err, Some(Failure::Read(_))));
    }

    #[test]
    fn json_without_inputs_is_an_empty_array() {
        let (out, err) = render(Vec::new(), true);
        assert_eq!(out, "[]\n");
        assert!(err.is_none());
    }

    #[test]
    fn write_errors_are_reported_as_such() {
        for json in [false, true] {
            // A zero-length buffer accepts nothing, like a full disk.
            let mut full: &mut [u8] = &mut [];
            let r = write_reports(&mut full, vec![Ok(MD5.to_string())].into_iter(), json);
            match r {
                Err(Failure::Write(e)) => assert_eq!(e.kind(), io::ErrorKind::WriteZero),
                _ => panic!("json={json}: expected a write error"),
            }
        }
    }

    #[test]
    fn lines_cap_skips_overlong_lines_with_bounded_memory() {
        use std::cell::RefCell;
        use std::rc::Rc;

        let mut input = Vec::new();
        input.extend(std::iter::repeat_n(b'x', MAX_LINE)); // line 1: kept
        input.extend_from_slice(b"\n\n"); // line 2: blank
        input.extend(std::iter::repeat_n(b'y', MAX_LINE + 1)); // line 3: skipped
        input.extend_from_slice(b"\r\nabc\n"); // line 4
        input.extend(std::iter::repeat_n(b'z', 3 * MAX_LINE)); // line 5, unterminated
        let skipped = Rc::new(RefCell::new(Vec::new()));
        let seen = Rc::clone(&skipped);
        let mut lines = Lines::new(&input[..], Box::new(move |n| seen.borrow_mut().push(n)));
        let first = lines.next().unwrap().unwrap();
        assert_eq!(first.len(), MAX_LINE);
        assert!(first.bytes().all(|b| b == b'x'));
        assert_eq!(lines.next().unwrap().unwrap(), "abc");
        assert!(lines.next().is_none());
        assert!(
            lines.buf.capacity() <= 2 * MAX_LINE,
            "{}",
            lines.buf.capacity()
        );
        assert_eq!(*skipped.borrow(), [3, 5]);
    }

    #[test]
    fn lines_cap_counts_the_bom_but_still_strips_it() {
        let mut input = b"\xef\xbb\xbf".to_vec();
        input.extend(std::iter::repeat_n(b'a', MAX_LINE - 3));
        let got: Vec<String> = Lines::new(&input[..], Box::new(|_| panic!("not too long")))
            .map(Result::unwrap)
            .collect();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].len(), MAX_LINE - 3);
    }
}
