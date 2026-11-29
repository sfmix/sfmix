//! Terminal plumbing shared by the telnet and SSH frontends: the line editor,
//! the output writer trait, and the idle-timeout notice.

use anyhow::Result;

use looking_glass::grammar;

pub const PROMPT: &str = "> ";

/// Message shown just before an idle telnet/SSH session is disconnected.
pub fn idle_disconnect_notice(timeout: std::time::Duration) -> String {
    let secs = timeout.as_secs();
    let human = if secs >= 60 && secs.is_multiple_of(60) {
        format!("{} min", secs / 60)
    } else {
        format!("{secs}s")
    };
    format!("\n\nIdle timeout ({human} without input) \u{2014} disconnecting.\n")
}

/// `\n` → `\r\n` for a terminal session, leaving existing `\r\n` alone.
pub fn to_crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 40);
    for (i, &b) in data.iter().enumerate() {
        if b == b'\n' && (i == 0 || data[i - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

/// Minimal async write trait implemented by each frontend.
/// Data uses `\n` line endings; implementations transform to `\r\n`.
pub trait SessionWriter: Send {
    fn write_bytes(&mut self, data: &[u8]) -> impl std::future::Future<Output = Result<()>> + Send;
}

impl<W: SessionWriter> SessionWriter for &mut W {
    async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        (**self).write_bytes(data).await
    }
}

/// Split input into (completed_tokens, partial_token) for completion.
/// If input ends with whitespace, partial is empty.
fn split_for_completion(input: &str) -> (Vec<&str>, &str) {
    let mut tokens: Vec<&str> = input.split_whitespace().collect();
    if input.ends_with(' ') {
        return (tokens, "");
    }
    let partial = tokens.pop().unwrap_or("");
    (tokens, partial)
}

/// Format completions as a two-column IOS-style help table.
fn format_completions(completions: &[grammar::Completion]) -> String {
    completions
        .iter()
        .map(|c| format!("  {:<20} {}\n", c.keyword, c.help))
        .collect()
}

/// Events returned by `LineEditor::feed_byte`.
pub enum LineEvent {
    /// Byte consumed; keep reading. Output buffer may have echo data.
    Continue,
    /// A complete line is ready to process.
    Line(String),
    /// User requested disconnect (Ctrl+D on empty line).
    Eof,
}

#[derive(Default)]
enum EscState {
    #[default]
    Normal,
    Escape,        // saw 0x1B
    EscapeBracket, // saw 0x1B 0x5B
}

const HISTORY_MAX: usize = 100;

/// Hard cap on a single input line, in bytes.
///
/// Telnet is anonymous and public: without a cap, one connection that streams
/// bytes and never presses Enter grows `buf` (and then a `history` entry)
/// without bound. The connection tracker caps how MANY sessions an address
/// gets, not how much memory each one may claim. 4 KiB is far beyond any real
/// command; input past it is dropped silently rather than echoed.
const MAX_LINE_LEN: usize = 4096;

const ERASE: &[u8] = b"\x08 \x08";

/// Byte-at-a-time input processor with IOS-style editing, history, Tab
/// completion and `?` help.
#[derive(Default)]
pub struct LineEditor {
    buf: String,
    esc_state: EscState,
    csi_byte_count: u8,
    history: Vec<String>,
    history_idx: Option<usize>,
    history_scratch: String,
}

impl LineEditor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop the last `n` characters from the screen.
    fn erase(output: &mut Vec<u8>, n: usize) {
        for _ in 0..n {
            output.extend_from_slice(ERASE);
        }
    }

    fn replace_line(&mut self, new_buf: String, output: &mut Vec<u8>) {
        Self::erase(output, self.buf.len());
        output.extend_from_slice(new_buf.as_bytes());
        self.buf = new_buf;
    }

    fn history_prev(&mut self, output: &mut Vec<u8>) {
        if self.history.is_empty() {
            return;
        }
        let new_idx = match self.history_idx {
            None => {
                self.history_scratch = self.buf.clone();
                self.history.len() - 1
            }
            Some(idx) => idx.saturating_sub(1),
        };
        self.history_idx = Some(new_idx);
        self.replace_line(self.history[new_idx].clone(), output);
    }

    fn history_next(&mut self, output: &mut Vec<u8>) {
        let Some(idx) = self.history_idx else { return };
        if idx + 1 < self.history.len() {
            self.history_idx = Some(idx + 1);
            self.replace_line(self.history[idx + 1].clone(), output);
        } else {
            self.history_idx = None;
            self.replace_line(self.history_scratch.clone(), output);
        }
    }

    fn push_history(&mut self) {
        let trimmed = self.buf.trim();
        if !trimmed.is_empty() && self.history.last().map(String::as_str) != Some(trimmed) {
            if self.history.len() >= HISTORY_MAX {
                self.history.remove(0);
            }
            self.history.push(trimmed.to_string());
        }
        self.history_idx = None;
    }

    fn completions(&self) -> Vec<grammar::Completion> {
        let (tokens, partial) = split_for_completion(&self.buf);
        grammar::get_completions(&tokens, partial)
    }

    /// Show `body` below the line, then redisplay the prompt and buffer.
    fn show_below(&self, body: &str, output: &mut Vec<u8>) {
        output.extend_from_slice(b"\n");
        output.extend_from_slice(body.as_bytes());
        output.extend_from_slice(PROMPT.as_bytes());
        output.extend_from_slice(self.buf.as_bytes());
    }

    /// Process a single input byte. Echo/output bytes are appended to `output`
    /// using `\n` line endings (each frontend transforms to `\r\n` at output).
    pub fn feed_byte(&mut self, byte: u8, output: &mut Vec<u8>) -> LineEvent {
        match self.esc_state {
            EscState::Escape => {
                if byte == b'[' {
                    self.esc_state = EscState::EscapeBracket;
                    self.csi_byte_count = 0;
                } else {
                    self.esc_state = EscState::Normal;
                }
                return LineEvent::Continue;
            }
            EscState::EscapeBracket => {
                if (0x40..=0x7E).contains(&byte) {
                    // Terminal byte — act only on bare (no-parameter) sequences
                    if self.csi_byte_count == 0 {
                        match byte {
                            b'A' => self.history_prev(output),
                            b'B' => self.history_next(output),
                            _ => {}
                        }
                    }
                    self.esc_state = EscState::Normal;
                } else {
                    self.csi_byte_count = self.csi_byte_count.saturating_add(1);
                }
                return LineEvent::Continue;
            }
            EscState::Normal => {}
        }

        match byte {
            // Enter (CR / LF)
            0x0D | 0x0A => {
                self.push_history();
                output.extend_from_slice(b"\n");
                return LineEvent::Line(std::mem::take(&mut self.buf));
            }
            // Backspace / DEL
            0x08 | 0x7F => {
                if self.buf.pop().is_some() {
                    output.extend_from_slice(ERASE);
                }
            }
            // Tab: complete a unique prefix, else list the candidates
            0x09 => {
                let (tokens, partial) = split_for_completion(&self.buf);
                if let Some(suffix) = grammar::tab_complete(&tokens, partial) {
                    self.buf.push_str(&suffix);
                    output.extend_from_slice(suffix.as_bytes());
                } else {
                    let completions = self.completions();
                    if !completions.is_empty() {
                        self.show_below(&format_completions(&completions), output);
                    }
                }
            }
            // ? (inline help)
            0x3F => {
                let completions = self.completions();
                let body = if completions.is_empty() {
                    "  No completions available\n".to_string()
                } else {
                    format_completions(&completions)
                };
                self.show_below(&body, output);
            }
            // Ctrl+W (delete word, and the spaces after it)
            0x17 => {
                let orig_len = self.buf.len();
                let trimmed = self.buf.trim_end().len();
                let word_start = self.buf[..trimmed].rfind(' ').map(|i| i + 1).unwrap_or(0);
                self.buf.truncate(word_start);
                Self::erase(output, orig_len - word_start);
            }
            // Ctrl+U (delete line)
            0x15 => {
                Self::erase(output, self.buf.len());
                self.buf.clear();
            }
            // Ctrl+C
            0x03 => {
                self.buf.clear();
                self.history_idx = None;
                output.extend_from_slice(b"^C\n");
                output.extend_from_slice(PROMPT.as_bytes());
            }
            0x10 => self.history_prev(output), // Ctrl+P
            0x0E => self.history_next(output), // Ctrl+N
            // Ctrl+D: disconnect on an empty line, else ignore (IOS behavior)
            0x04 if self.buf.is_empty() => {
                output.extend_from_slice(b"\n");
                return LineEvent::Eof;
            }
            0x1B => self.esc_state = EscState::Escape,
            // Printable. Drop (don't echo) anything past the cap: echoing would
            // let the peer keep costing us output bytes for input we discard.
            c if (0x20..0x7F).contains(&c) => {
                if self.buf.len() < MAX_LINE_LEN {
                    self.buf.push(c as char);
                    output.push(c);
                }
            }
            _ => {}
        }
        LineEvent::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(ed: &mut LineEditor, bytes: &[u8]) -> (Vec<u8>, Vec<String>) {
        let mut out = Vec::new();
        let mut lines = Vec::new();
        for &b in bytes {
            if let LineEvent::Line(l) = ed.feed_byte(b, &mut out) {
                lines.push(l);
            }
        }
        (out, lines)
    }

    #[test]
    fn line_editor_caps_line_length() {
        // The telnet frontend is anonymous: a peer that streams printable bytes
        // and never sends a newline must not be able to grow the editor buffer
        // (and thus the process) without bound.
        let mut ed = LineEditor::new();
        let mut out = Vec::new();
        for _ in 0..(MAX_LINE_LEN + 5000) {
            ed.feed_byte(b'a', &mut out);
        }
        assert_eq!(ed.buf.len(), MAX_LINE_LEN, "buffer must stop at the cap");
        // Over-cap input is dropped, not echoed, so it costs no output either.
        assert_eq!(out.len(), MAX_LINE_LEN, "over-cap bytes must not be echoed");
    }

    #[test]
    fn ctrl_w_deletes_last_word_and_trailing_spaces() {
        let mut ed = LineEditor::new();
        feed(&mut ed, b"show int  ");
        let (out, _) = feed(&mut ed, &[0x17]);
        assert_eq!(ed.buf, "show ");
        assert_eq!(out, ERASE.repeat(5)); // "int" + 2 spaces
        let (out, _) = feed(&mut ed, &[0x17]);
        assert_eq!(ed.buf, "");
        assert_eq!(out, ERASE.repeat(5)); // "show "
        let (out, _) = feed(&mut ed, &[0x17]);
        assert!(out.is_empty());
    }

    #[test]
    fn ctrl_u_and_backspace() {
        let mut ed = LineEditor::new();
        feed(&mut ed, b"abc");
        let (out, _) = feed(&mut ed, &[0x7F]);
        assert_eq!((ed.buf.as_str(), out), ("ab", ERASE.to_vec()));
        let (out, _) = feed(&mut ed, &[0x15]);
        assert_eq!((ed.buf.as_str(), out), ("", ERASE.repeat(2)));
        let (out, _) = feed(&mut ed, &[0x08, 0x15]);
        assert!(out.is_empty());
    }

    #[test]
    fn history_walks_back_and_restores_draft() {
        let mut ed = LineEditor::new();
        let (_, lines) = feed(&mut ed, b"one\r two \rtwo\r\r");
        assert_eq!(lines, ["one", " two ", "two", ""]);
        feed(&mut ed, b"dra");
        // Up: "two" (trimmed, deduplicated), then "one"; Up again stays put.
        feed(&mut ed, b"\x1b[A");
        assert_eq!(ed.buf, "two");
        feed(&mut ed, &[0x10, 0x10]);
        assert_eq!(ed.buf, "one");
        // Down past the newest entry restores the unsent draft.
        feed(&mut ed, b"\x1b[B");
        assert_eq!(ed.buf, "two");
        feed(&mut ed, &[0x0E]);
        assert_eq!(ed.buf, "dra");
        // Parameterised CSI sequences (e.g. Ctrl+Up) are ignored.
        feed(&mut ed, b"\x1b[1;5A");
        assert_eq!(ed.buf, "dra");
    }

    #[test]
    fn ctrl_d_only_ends_an_empty_line() {
        let mut ed = LineEditor::new();
        let mut out = Vec::new();
        ed.feed_byte(b'x', &mut out);
        assert!(matches!(ed.feed_byte(0x04, &mut out), LineEvent::Continue));
        ed.feed_byte(0x15, &mut out);
        assert!(matches!(ed.feed_byte(0x04, &mut out), LineEvent::Eof));
    }

    #[test]
    fn question_mark_redisplays_prompt_and_buffer() {
        let mut ed = LineEditor::new();
        feed(&mut ed, b"sh");
        let (out, _) = feed(&mut ed, b"?");
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with('\n'));
        assert!(out.contains("show"), "{out}");
        assert!(out.ends_with("> sh"), "{out}");
        assert_eq!(ed.buf, "sh", "? is not inserted into the line");
    }

    #[test]
    fn split_for_completion_cases() {
        assert_eq!(split_for_completion(""), (vec![], ""));
        assert_eq!(split_for_completion("sh"), (vec![], "sh"));
        assert_eq!(split_for_completion("show "), (vec!["show"], ""));
        assert_eq!(split_for_completion("show in"), (vec!["show"], "in"));
    }

    #[test]
    fn crlf_transform_leaves_existing_crlf() {
        assert_eq!(to_crlf(b"a\nb\r\nc\n"), b"a\r\nb\r\nc\r\n");
        assert_eq!(to_crlf(b"\n"), b"\r\n");
    }

    #[test]
    fn idle_notice_formats_minutes_and_seconds() {
        use std::time::Duration;
        assert!(idle_disconnect_notice(Duration::from_secs(300)).contains("(5 min without input)"));
        assert!(idle_disconnect_notice(Duration::from_secs(90)).contains("(90s without input)"));
    }
}
