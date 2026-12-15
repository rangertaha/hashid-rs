mod cli;

use std::cell::RefCell;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write};

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser};
use serde::Serialize;

use cli::{Cli, Invocation};
use hashid_rs::{Candidate, Checksum, identify, identify_checksum, tag_confirmed};

/// One JSON report. `file` and `tag` appear only for a checksum tool's line.
#[derive(Serialize)]
struct Report<'a> {
    hash: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tag: Option<&'a str>,
    candidates: Vec<Candidate>,
}

/// Which candidates to list: with `hashcat` set only those with a hashcat
/// mode, with `john` set only those with a john format.
#[derive(Clone, Copy, Default)]
struct Filter {
    hashcat: bool,
    john: bool,
}

impl Filter {
    fn keeps(self, c: &Candidate) -> bool {
        (!self.hashcat || c.hashcat.is_some()) && (!self.john || c.john.is_some())
    }
}

/// An input line identified: as a whole, or by the digest in it when it is a
/// line from a checksum tool and `checksums` is set.
fn examine(line: &str, checksums: bool) -> (Option<Checksum<'_>>, Vec<Candidate>) {
    let c = identify(line);
    if c.is_empty()
        && checksums
        && let Some((ck, c)) = identify_checksum(line)
    {
        return (Some(ck), c);
    }
    (None, c)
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
    let inv = match Invocation::try_parse() {
        Ok(inv) => inv,
        // Usage errors go to stderr and exit 2, as clap does.
        Err(e) if e.use_stderr() => e.exit(),
        // --help and --version: clap's own exit() ignores a failed write.
        Err(e) => {
            quiet_on_broken_pipe(e.print().and_then(|()| io::stdout().flush()))?;
            std::process::exit(e.exit_code());
        }
    };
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
    let interactive = typed_at_terminal(&cli, tty);
    // Checksum tool output is unwrapped in lines read, not in an argument.
    let checksums = cli.hash.is_none();
    let filter = Filter {
        hashcat: cli.hashcat_only,
        john: cli.john_only,
    };
    let written = write_reports(&mut out, inputs, cli.json, interactive, checksums, filter)
        .and_then(|()| Ok(out.flush()?));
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
/// with the size of the input. When `interactive` (hashes typed at a
/// terminal), each report is flushed before the next line is read. When
/// `checksums`, a line from a checksum tool is identified by its digest.
/// Only the candidates `filter` keeps are written.
fn write_reports<W: Write>(
    out: &mut W,
    inputs: impl Iterator<Item = Input>,
    json: bool,
    interactive: bool,
    checksums: bool,
    filter: Filter,
) -> Result<(), Failure> {
    let mut inputs = inputs.map(|r| r.map_err(Failure::Read));
    // Read ahead before writing anything, so an input that cannot be read at
    // all leaves stdout empty. Text output numbers its reports only when
    // there is more than one input, known once a second line is read; typed
    // input can't wait for the next line, so it is always numbered.
    let first = inputs.next().transpose()?;
    let second = match first {
        Some(_) if !json && !interactive => inputs.next().transpose()?,
        _ => None,
    };
    let many = interactive || second.is_some();
    let all = first.into_iter().chain(second).map(Ok).chain(inputs);
    if json {
        use serde::ser::{SerializeSeq, Serializer};
        // Shared with the serializer so that it can be flushed between
        // elements; the two never borrow it at the same time.
        let out = RefCell::new(out);
        let mut ser = serde_json::Serializer::pretty(SharedWriter(&out));
        let mut seq = ser.serialize_seq(None).map_err(io::Error::from)?;
        for hash in all {
            let line = hash?;
            let (ck, mut candidates) = examine(&line, checksums);
            candidates.retain(|c| filter.keeps(c));
            let report = Report {
                hash: ck.as_ref().map_or(&line, |ck| ck.hash),
                file: ck.as_ref().map(|ck| ck.file.as_str()),
                tag: ck.as_ref().and_then(|ck| ck.tag),
                candidates,
            };
            seq.serialize_element(&report).map_err(io::Error::from)?;
            if interactive {
                out.borrow_mut().flush()?;
            }
        }
        seq.end().map_err(io::Error::from)?;
        writeln!(out.borrow_mut())?;
        return Ok(());
    }
    for (i, hash) in all.enumerate() {
        let line = hash?;
        let (ck, mut candidates) = examine(&line, checksums);
        // The tag marks the first candidate, so it is dropped when the
        // filter leaves that candidate out.
        let first_kept = candidates.first().is_some_and(|c| filter.keeps(c));
        candidates.retain(|c| filter.keeps(c));
        let (shown, confirmed) = match &ck {
            Some(ck) => (
                format!("{} ({})", ck.hash, ck.name),
                ck.tag
                    .filter(|t| first_kept && tag_confirmed(ck.hash, t).is_some()),
            ),
            None => (line, None),
        };
        write_text(out, &shown, &candidates, confirmed, many.then_some(i + 1))?;
        if interactive {
            out.flush()?;
        }
    }
    Ok(())
}

/// A writer that is borrowed only for the length of each call.
struct SharedWriter<'a, 'b, W>(&'a RefCell<&'b mut W>);

impl<W: Write> Write for SharedWriter<'_, '_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().write(buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.0.borrow_mut().write_all(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.borrow_mut().flush()
    }
}

/// Whether hashes are typed at a terminal, so each report should be shown
/// before the next line is typed.
fn typed_at_terminal(cli: &Cli, stdin_is_tty: bool) -> bool {
    stdin_is_tty && cli.hash.is_none() && cli.file.is_none()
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
                if any {
                    self.check_length(&mut too_long, false);
                }
                return Ok(any.then_some(too_long));
            }
            if !any {
                any = true;
                self.line += 1;
            }
            let end = chunk.iter().position(|&b| b == b'\n');
            let part = &chunk[..end.unwrap_or(chunk.len())];
            if !too_long {
                // One byte over the cap is kept for now: it may be the `\r`
                // of a CRLF ending, which does not count.
                if self.buf.len() + part.len() > MAX_LINE + 1 {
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
                self.check_length(&mut too_long, true);
                return Ok(Some(too_long));
            }
        }
    }

    /// At the end of a line, drop the `\r` of a CRLF ending from a line one
    /// byte over [`MAX_LINE`], or else report the line as too long.
    fn check_length(&mut self, too_long: &mut bool, newline: bool) {
        if *too_long || self.buf.len() <= MAX_LINE {
            return;
        }
        if newline && self.buf.last() == Some(&b'\r') {
            self.buf.pop();
        } else {
            *too_long = true;
            self.buf.clear();
            (self.too_long)(self.line);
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
        // eprintln! would panic if stderr can't be written (e.g. a full disk).
        let _ = writeln!(
            io::stderr(),
            "hashid-rs: {source}: line {n} is longer than {MAX_LINE} bytes; skipped"
        );
    })
}

/// One text report. `shown` heads it when it is numbered: the input line,
/// or for a checksum tool's line the digest and the file name as written.
/// `confirmed` is a checksum tag the digest fits; the first candidate, the
/// one it names, is marked with it.
fn write_text<W: Write>(
    out: &mut W,
    shown: &str,
    candidates: &[Candidate],
    confirmed: Option<&str>,
    number: Option<usize>,
) -> io::Result<()> {
    if let Some(n) = number {
        writeln!(out, "[{n}] {shown}")?;
    }
    if candidates.is_empty() {
        writeln!(out, "  no match")?;
    }
    for (i, c) in candidates.iter().enumerate() {
        let hashcat = c
            .hashcat
            .map(|m| format!("hashcat {m}"))
            .unwrap_or_else(|| "hashcat -".to_string());
        let john = c
            .john
            .as_deref()
            .map(|j| format!("john {j}"))
            .unwrap_or_else(|| "john -".to_string());
        write!(out, "  {:<32} [{}] [{}]", c.name, hashcat, john)?;
        match confirmed.filter(|_| i == 0) {
            Some(tag) => writeln!(out, " (tag {tag})")?,
            None => writeln!(out)?,
        }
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
            hashcat_only: false,
            john_only: false,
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
        let r = write_reports(
            &mut out,
            inputs.into_iter(),
            json,
            false,
            true,
            Filter::default(),
        )
        .err();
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

    fn render_lines(lines: &[&str], json: bool, checksums: bool) -> String {
        let mut out = Vec::new();
        let inputs = lines.iter().map(|l| Ok(l.to_string()));
        assert!(write_reports(&mut out, inputs, json, false, checksums, Filter::default()).is_ok());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn checksum_lines_show_the_digest_and_file_name() {
        let gnu = format!("\\{MD5} *a\\nb");
        let bsd = format!("MD5 (x y) = {MD5}");
        let text = render_lines(&[&gnu, &bsd], false, true);
        assert!(
            text.starts_with(&format!("[1] {MD5} (a\\nb)\n  MD5 ")),
            "{text}"
        );
        assert!(
            text.contains(&format!("\n[2] {MD5} (x y)\n  MD5 ")),
            "{text}"
        );
        // A single line is not numbered, as before; the candidate a tag
        // names is marked with it.
        let plain = render_lines(&[MD5], false, true);
        assert_eq!(render_lines(&[&gnu], false, true), plain);
        let (first, rest) = plain.split_once('\n').unwrap();
        assert_eq!(
            render_lines(&[&bsd], false, true),
            format!("{first} (tag MD5)\n{rest}")
        );
    }

    #[test]
    fn tag_marks_only_a_candidate_it_confirms() {
        let sm3 = "5087dc892050b8ee9e2d160a970a9098f3f48584798ee2bb74963651fdd78598";
        let text = render_lines(&[&format!("SM3 (-) = {sm3}")], false, true);
        let first = text.lines().next().unwrap();
        assert!(first.starts_with("  SM3 "), "{text}");
        assert!(
            first.ends_with("[hashcat 31100] [john -] (tag SM3)"),
            "{text}"
        );
        assert_eq!(text.matches("(tag").count(), 1, "{text}");
        // A tag the digest does not fit, or one we don't know, marks nothing.
        for tag in ["SHA1", "FOO"] {
            let text = render_lines(&[&format!("{tag} (-) = {MD5}")], false, true);
            assert_eq!(text, render_lines(&[MD5], false, true), "{tag}");
        }
    }

    fn render_filtered(lines: &[&str], json: bool, filter: Filter) -> String {
        let mut out = Vec::new();
        let inputs = lines.iter().map(|l| Ok(l.to_string()));
        assert!(write_reports(&mut out, inputs, json, false, true, filter).is_ok());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn filters_keep_only_candidates_with_a_mode_or_format() {
        let hashcat = Filter {
            hashcat: true,
            john: false,
        };
        let john = Filter {
            hashcat: false,
            john: true,
        };
        let both = Filter {
            hashcat: true,
            john: true,
        };
        let text = render_filtered(&[MD5], false, hashcat);
        assert!(text.contains("double MD5"), "{text}");
        assert!(!text.contains("[hashcat -]"), "{text}");
        let text = render_filtered(&[MD5], false, john);
        assert!(text.contains("MD2"), "{text}");
        assert!(!text.contains("[john -]"), "{text}");
        let text = render_filtered(&[MD5], false, both);
        assert!(
            !text.contains("double MD5") && !text.contains("MD2"),
            "{text}"
        );
        // yescrypt has a john format but no hashcat mode.
        assert_eq!(
            render_filtered(&["$y$j9T$abc$def"], false, hashcat),
            "  no match\n"
        );
        let v: serde_json::Value =
            serde_json::from_str(&render_filtered(&["$y$j9T$abc$def"], true, hashcat)).unwrap();
        assert_eq!(v[0]["candidates"], serde_json::json!([]));
    }

    #[test]
    fn tag_is_dropped_with_the_candidate_it_names() {
        let sm3 = "5087dc892050b8ee9e2d160a970a9098f3f48584798ee2bb74963651fdd78598";
        let line = format!("SM3 (-) = {sm3}");
        let john = Filter {
            hashcat: false,
            john: true,
        };
        let text = render_filtered(&[&line], false, john);
        assert!(!text.contains("SM3") && !text.contains("(tag"), "{text}");
        assert!(text.starts_with("  SHA-256 "), "{text}");
        let hashcat = Filter {
            hashcat: true,
            john: false,
        };
        let text = render_filtered(&[&line], false, hashcat);
        assert!(
            text.starts_with("  SM3 ") && text.contains("(tag SM3)"),
            "{text}"
        );
    }

    #[test]
    fn checksum_lines_in_json_name_the_file_and_tag() {
        let gnu = format!("\\{MD5} *a\\nb");
        let bsd = format!("MD5 (x y) = {MD5}");
        let v: serde_json::Value =
            serde_json::from_str(&render_lines(&[&gnu, &bsd, MD5], true, true)).unwrap();
        let plain: serde_json::Value =
            serde_json::from_str(&render_lines(&[MD5], true, true)).unwrap();
        assert_eq!(v[0]["hash"], MD5);
        assert_eq!(v[0]["file"], "a\nb");
        assert!(v[0].get("tag").is_none());
        assert_eq!(v[1]["file"], "x y");
        assert_eq!(v[1]["tag"], "MD5");
        assert_eq!(v[0]["candidates"], plain[0]["candidates"]);
        assert_eq!(v[1]["candidates"], plain[0]["candidates"]);
        // A plain hash keeps the old schema exactly.
        assert_eq!(v[2], plain[0]);
        assert_eq!(
            v[2].as_object().unwrap().keys().collect::<Vec<_>>(),
            ["candidates", "hash"]
        );
    }

    #[test]
    fn checksum_lines_are_kept_whole_when_not_unwrapping() {
        let gnu = format!("{MD5}  -");
        assert_eq!(render_lines(&[&gnu], false, false), "  no match\n");
        let v: serde_json::Value =
            serde_json::from_str(&render_lines(&[&gnu], true, false)).unwrap();
        assert_eq!(v[0]["hash"], gnu.as_str());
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
            let r = write_reports(
                &mut full,
                vec![Ok(MD5.to_string())].into_iter(),
                json,
                false,
                true,
                Filter::default(),
            );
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
    fn lines_cap_does_not_count_a_crlf_ending() {
        let mut input = Vec::new();
        input.extend(std::iter::repeat_n(b'x', MAX_LINE)); // line 1: kept
        input.extend_from_slice(b"\r\n");
        input.extend(std::iter::repeat_n(b'y', MAX_LINE)); // line 2: skipped
        input.extend_from_slice(b"\r"); // unterminated, so the \r counts
        let skipped = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let seen = std::rc::Rc::clone(&skipped);
        let got: Vec<String> = Lines::new(&input[..], Box::new(move |n| seen.borrow_mut().push(n)))
            .map(Result::unwrap)
            .collect();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].len(), MAX_LINE);
        assert_eq!(*skipped.borrow(), [2]);
        // Split across reads, the \r and \n are still taken together.
        let mut input = vec![b'x'; MAX_LINE + 1];
        input[MAX_LINE] = b'\r';
        let r = std::io::Read::chain(&input[..], &b"\nabc\n"[..]);
        let got: Vec<String> = Lines::new(r, Box::new(|_| panic!("not too long")))
            .map(Result::unwrap)
            .collect();
        assert_eq!(got.len(), 2);
        assert_eq!(got[1], "abc");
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

    /// Output that records what has been flushed so far.
    #[derive(Clone, Default)]
    struct Flushed {
        pending: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
        flushed: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
    }

    impl Write for Flushed {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.pending.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            let mut pending = self.pending.borrow_mut();
            self.flushed.borrow_mut().append(&mut pending);
            Ok(())
        }
    }

    #[test]
    fn interactive_reports_are_flushed_before_the_next_line_is_read() {
        for json in [false, true] {
            let out = Flushed::default();
            let seen = out.clone();
            let mut asked = 0;
            // Like a terminal: the next line is only typed after the report
            // for the previous one has been shown.
            let typed = std::iter::from_fn(|| {
                asked += 1;
                let shown = String::from_utf8(seen.flushed.borrow().clone()).unwrap();
                match asked {
                    1 => Some(Ok(MD5.to_string())),
                    2 => {
                        assert!(shown.contains("MD5"), "json={json}: {shown:?}");
                        Some(Ok("xyz".to_string()))
                    }
                    _ => {
                        assert!(shown.contains("xyz"), "json={json}: {shown:?}");
                        None
                    }
                }
            });
            let mut w = out.clone();
            assert!(write_reports(&mut w, typed, json, true, true, Filter::default()).is_ok());
            w.flush().unwrap();
            let shown = String::from_utf8(out.flushed.borrow().clone()).unwrap();
            if json {
                let v: serde_json::Value = serde_json::from_str(&shown).unwrap();
                assert_eq!(v.as_array().unwrap().len(), 2);
            } else {
                assert!(shown.starts_with(&format!("[1] {MD5}\n  MD5 ")), "{shown}");
                assert!(shown.ends_with("[2] xyz\n  no match\n\n"), "{shown}");
            }
        }
    }

    #[test]
    fn interactive_single_hash_is_numbered() {
        let (mut out, one) = (Vec::new(), vec![Ok(MD5.to_string())]);
        assert!(
            write_reports(
                &mut out,
                one.into_iter(),
                false,
                true,
                true,
                Filter::default()
            )
            .is_ok()
        );
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with(&format!("[1] {MD5}\n")), "{out}");
    }

    #[test]
    fn only_terminal_stdin_counts_as_typed() {
        let mut file = cli(None);
        file.file = Some("hashes.txt".into());
        assert!(typed_at_terminal(&cli(None), true));
        assert!(!typed_at_terminal(&cli(None), false));
        assert!(!typed_at_terminal(&cli(Some(MD5)), true));
        assert!(!typed_at_terminal(&file, true));
    }

    /// Fails with `Interrupted` before each chunk, like a read cut short by
    /// a signal.
    struct Interrupting<'a> {
        data: &'a [u8],
        interrupt: bool,
    }

    impl Read for Interrupting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.interrupt = !self.interrupt;
            if self.interrupt {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = self.data.len().min(buf.len()).min(5);
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn lines_retry_interrupted_reads() {
        let r = Interrupting {
            data: b"abc\n5f4dcc3b5aa765d61d8327deb882cf99\n",
            interrupt: false,
        };
        let got: Vec<String> = Lines::new(r, Box::new(|_| {}))
            .map(Result::unwrap)
            .collect();
        assert_eq!(got, ["abc", MD5]);
    }

    /// Accepts `room` bytes, then fails every write; flushes fail if
    /// `flush_fails`.
    struct Fails {
        room: usize,
        flush_fails: bool,
    }

    impl Write for Fails {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(io::Error::other("disk full"));
            }
            let n = buf.len().min(self.room);
            self.room -= n;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.flush_fails {
                return Err(io::Error::other("flush failed"));
            }
            Ok(())
        }
    }

    #[test]
    fn a_write_error_at_any_point_is_reported_as_a_write_error() {
        let inputs = || vec![Ok(MD5.to_string()), Ok("xyz".to_string())].into_iter();
        for (json, interactive) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut all = Vec::new();
            write_reports(
                &mut all,
                inputs(),
                json,
                interactive,
                true,
                Filter::default(),
            )
            .ok()
            .unwrap();
            // Every cut-off point short of the whole output must fail.
            for room in 0..all.len() {
                let mut out = Fails {
                    room,
                    flush_fails: false,
                };
                let r = write_reports(
                    &mut out,
                    inputs(),
                    json,
                    interactive,
                    true,
                    Filter::default(),
                );
                assert!(
                    matches!(&r, Err(Failure::Write(e)) if e.to_string() == "disk full"),
                    "json={json} interactive={interactive} room={room}"
                );
            }
            let mut out = Fails {
                room: all.len(),
                flush_fails: false,
            };
            assert!(
                write_reports(
                    &mut out,
                    inputs(),
                    json,
                    interactive,
                    true,
                    Filter::default()
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn interactive_flush_errors_are_write_errors() {
        for json in [false, true] {
            let mut out = Fails {
                room: usize::MAX,
                flush_fails: true,
            };
            let one = vec![Ok(MD5.to_string())].into_iter();
            let r = write_reports(&mut out, one, json, true, true, Filter::default());
            assert!(
                matches!(&r, Err(Failure::Write(e)) if e.to_string() == "flush failed"),
                "json={json}"
            );
            // Without a terminal nothing is flushed until the end.
            let one = vec![Ok(MD5.to_string())].into_iter();
            assert!(write_reports(&mut out, one, json, false, true, Filter::default()).is_ok());
        }
    }

    #[test]
    fn shared_writer_forwards_writes_and_flushes() {
        let mut out = Fails {
            room: 3,
            flush_fails: true,
        };
        let cell = RefCell::new(&mut out);
        let mut w = SharedWriter(&cell);
        assert_eq!(w.write(b"abcdef").unwrap(), 3);
        assert_eq!(w.write(b"g").unwrap_err().to_string(), "disk full");
        assert_eq!(w.flush().unwrap_err().to_string(), "flush failed");
        assert_eq!(out.room, 0);
    }
}
