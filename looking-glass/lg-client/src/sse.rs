//! Minimal SSE (Server-Sent Events) parser.
//!
//! Parses a raw SSE byte stream into typed events. Handles the `event:` and
//! `data:` fields per the SSE spec. Ignores comments (`:` prefix) and
//! unknown fields.

/// A single parsed SSE event.
#[derive(Debug, Clone)]
pub struct SseEvent {
    /// Event type (from `event:` field, defaults to "message").
    pub event: String,
    /// Event data (from `data:` field(s), joined with newlines).
    pub data: String,
}

/// Incremental SSE parser that processes one line at a time.
///
/// Feed lines from the stream; when a blank line is encountered,
/// the accumulated event is dispatched.
#[derive(Default)]
pub struct SseLineParser {
    event_type: Option<String>,
    data_buf: String,
}

impl SseLineParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a single line (without trailing newline). Returns `Some(event)` if
    /// a blank line was encountered, dispatching the accumulated event.
    pub fn feed_line(&mut self, line: &str) -> Option<SseEvent> {
        // Blank line = dispatch event
        if line.is_empty() {
            return self.flush();
        }

        // Comment line
        if line.starts_with(':') {
            return None;
        }

        // Parse "field: value" or "field:value"
        if let Some((field, value)) = line.split_once(':') {
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => {
                    self.event_type = Some(value.to_string());
                }
                "data" => {
                    if !self.data_buf.is_empty() {
                        self.data_buf.push('\n');
                    }
                    self.data_buf.push_str(value);
                }
                _ => {} // ignore id, retry, unknown fields
            }
        }

        None
    }

    /// Flush any accumulated event data. Returns `None` if no data was accumulated.
    pub fn flush(&mut self) -> Option<SseEvent> {
        if self.data_buf.is_empty() && self.event_type.is_none() {
            return None;
        }

        let event = SseEvent {
            event: self.event_type.take().unwrap_or_else(|| "message".to_string()),
            data: std::mem::take(&mut self.data_buf),
        };
        Some(event)
    }
}

/// Incremental SSE parser over raw body chunks.
///
/// Chunks may split anywhere — mid-line, mid-event, or inside a multi-byte
/// UTF-8 sequence — so bytes are buffered until a whole line (`\n`, with an
/// optional preceding `\r`) is available, and only then decoded.
#[derive(Default)]
pub struct SseParser {
    partial_line: Vec<u8>,
    lines: SseLineParser,
}

impl SseParser {
    /// Feed one body chunk, returning every event it completes.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        self.partial_line.extend_from_slice(chunk);
        let mut events = Vec::new();
        let mut start = 0;
        while let Some(len) = self.partial_line[start..].iter().position(|&b| b == b'\n') {
            let line = &self.partial_line[start..start + len];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            events.extend(self.lines.feed_line(&String::from_utf8_lossy(line)));
            start += len + 1;
        }
        self.partial_line.drain(..start);
        events
    }

    /// End of stream: dispatch a trailing event that lacked its blank line.
    pub fn finish(mut self) -> Option<SseEvent> {
        let line = std::mem::take(&mut self.partial_line);
        let line = line.strip_suffix(b"\r").unwrap_or(&line);
        self.lines.feed_line(&String::from_utf8_lossy(line)).or_else(|| self.lines.flush())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(body: &str) -> Vec<(String, String)> {
        let mut p = SseLineParser::new();
        let mut out: Vec<_> = body.lines().filter_map(|l| p.feed_line(l)).collect();
        out.extend(p.flush());
        out.into_iter().map(|e| (e.event, e.data)).collect()
    }

    #[test]
    fn parses_events_comments_and_multiline_data() {
        let body = ": keepalive\nevent: result\ndata: {\"a\":1}\n\ndata:one\ndata: two\nid: 7\n\nevent: done\ndata:\n";
        assert_eq!(
            parse_all(body),
            [
                ("result".into(), "{\"a\":1}".into()),
                ("message".into(), "one\ntwo".into()),
                ("done".into(), String::new()),
            ]
        );
    }

    fn parse_chunks(chunks: &[&[u8]]) -> Vec<(String, String)> {
        let mut p = SseParser::default();
        let mut out: Vec<_> = chunks.iter().flat_map(|c| p.feed(c)).collect();
        out.extend(p.finish());
        out.into_iter().map(|e| (e.event, e.data)).collect()
    }

    #[test]
    fn byte_parser_handles_every_split_point() {
        let body = "event: stream_line\r\ndata: {\"line\":\"64 bytes — ok ✓\"}\r\n\r\n: ping\n\
                    event: result\ndata: {\"a\":1}\n\nevent: done\ndata: {}"
            .as_bytes();
        let want = parse_chunks(&[body]);
        assert_eq!(
            want,
            [
                ("stream_line".into(), "{\"line\":\"64 bytes — ok ✓\"}".into()),
                ("result".into(), "{\"a\":1}".into()),
                ("done".into(), "{}".into()),
            ]
        );
        for i in 0..=body.len() {
            assert_eq!(parse_chunks(&[&body[..i], &body[i..]]), want, "split at {i}");
        }
        let bytewise: Vec<&[u8]> = body.chunks(1).collect();
        assert_eq!(parse_chunks(&bytewise), want);
    }

    #[test]
    fn byte_parser_emits_events_as_soon_as_complete() {
        let mut p = SseParser::default();
        assert!(p.feed(b"event: result\ndata: 1\n").is_empty());
        assert_eq!(p.feed(b"\nevent: res").len(), 1);
        assert_eq!(p.feed(b"ult\ndata: 2\r\n\r\n").len(), 1);
        assert!(p.finish().is_none());
    }

    #[test]
    fn blank_lines_without_fields_dispatch_nothing() {
        assert!(parse_all("\n\n: only a comment\n\n").is_empty());
    }
}
