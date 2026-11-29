//! Telnet frontend: anonymous, character-at-a-time with server-side echo, and
//! NAWS window-size reports for the pager.

use std::sync::Arc;

use anyhow::Result;
use libmudtelnet_rs::compatibility::CompatibilityEntry;
use libmudtelnet_rs::events::TelnetEvents;
use libmudtelnet_rs::Parser as TelnetParser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use looking_glass::format::ColorMode;
use looking_glass::identity::Identity;

use crate::dispatch::{self, Caller, CommandAction, ServiceContext};
use crate::pager::Pager;
use crate::session::{idle_disconnect_notice, to_crlf, LineEditor, LineEvent, SessionWriter, PROMPT};

// Telnet protocol constants
const IAC: u8 = 255;
const DO: u8 = 253;
const IP: u8 = 244;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;
const OPT_NAWS: u8 = 31;

struct TelnetWriter<'a>(&'a mut OwnedWriteHalf);

impl SessionWriter for TelnetWriter<'_> {
    async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        self.0.write_all(&to_crlf(data)).await?;
        self.0.flush().await?;
        Ok(())
    }
}

/// A telnet option parser set up for this server: we perform ECHO and SGA
/// (character-at-a-time input with server-side echo) and ask the client for
/// NAWS window-size reports. Everything else is refused by the parser.
fn telnet_parser() -> TelnetParser {
    let mut parser = TelnetParser::new();
    parser.options.support_local(OPT_ECHO);
    parser.options.support_local(OPT_SGA);
    // NAWS is performed by the client, but libmudtelnet only surfaces a
    // subnegotiation for an option marked local+enabled, so mark it that way.
    // Marking it remote-enabled up front also means the client's WILL NAWS
    // (answering the DO we send in the greeting) doesn't draw a second DO.
    parser.options.set_option(OPT_NAWS, CompatibilityEntry::new(true, true, true, true));
    parser
}

pub async fn run(bind_addr: &str, ctx: Arc<ServiceContext>) -> Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    info!("Telnet server listening on {}", bind_addr);

    loop {
        let (mut socket, addr) = listener.accept().await?;
        let source_key = looking_glass::ratelimit::ip_to_rate_key(addr.ip());
        let conn_guard = match ctx.connections.try_admit(&source_key) {
            Ok(guard) => guard,
            Err(e) => {
                warn!("Telnet connection rejected from {}: {}", addr, e);
                let _ = socket.write_all(format!("\r\n{e}\r\n").as_bytes()).await;
                continue;
            }
        };
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _conn_guard = conn_guard;
            if let Err(e) = handle_session(socket, addr, ctx).await {
                debug!("Telnet session from {addr} ended: {e}");
            }
        });
    }
}

/// Collapse the CR LF / CR NUL a telnet client sends for Enter to a single CR,
/// so one keypress is one Enter (and not an extra blank command line).
fn normalize_telnet_newlines(data: &[u8], after_cr: &mut bool, out: &mut Vec<u8>) {
    for &b in data {
        let prev_cr = std::mem::replace(after_cr, b == b'\r');
        if prev_cr && (b == b'\n' || b == 0) {
            continue;
        }
        out.push(b);
    }
}

async fn handle_session(socket: tokio::net::TcpStream, addr: std::net::SocketAddr, ctx: Arc<ServiceContext>) -> Result<()> {
    let (mut reader, mut writer) = socket.into_split();
    let mut telnet = telnet_parser();

    // Negotiate: WILL ECHO, WILL SGA, DO NAWS.
    let mut hello = Vec::new();
    for ev in [telnet._will(OPT_ECHO), telnet._will(OPT_SGA)].into_iter().flatten() {
        if let TelnetEvents::DataSend(b) = ev {
            hello.extend_from_slice(&b);
        }
    }
    hello.extend_from_slice(&[IAC, DO, OPT_NAWS]);
    writer.write_all(&hello).await?;

    let banner = format!("\n{}\n\nType 'help' for available commands.\n\n{PROMPT}", ctx.info.name);
    writer.write_all(&to_crlf(banner.as_bytes())).await?;

    let identity = Identity::anonymous();
    let rate_key = format!("telnet:{}", addr.ip());
    let mut line_editor = LineEditor::new();
    let mut pager = Pager::new();
    let mut after_cr = false;
    let mut buf = [0u8; 1024];
    // Idle deadline: only user data bytes (not telnet IAC negotiation) push it
    // out, and it is re-armed after any command those bytes ran.
    let idle = ctx.idle_timeout();
    let fresh_deadline = || idle.map(|d| tokio::time::Instant::now() + d);
    let mut deadline = fresh_deadline();

    loop {
        let read = reader.read(&mut buf);
        let n = match (deadline, idle) {
            (Some(d), Some(idle)) => match tokio::time::timeout_at(d, read).await {
                Ok(r) => r?,
                Err(_) => {
                    let _ = writer.write_all(&to_crlf(idle_disconnect_notice(idle).as_bytes())).await;
                    let _ = writer.flush().await;
                    info!("Telnet session from {addr} idle timeout");
                    return Ok(());
                }
            },
            _ => read.await?,
        };
        if n == 0 {
            return Ok(());
        }

        // Peel off telnet protocol: answer negotiations, track window size,
        // and keep the user's keystrokes.
        let mut input = Vec::new();
        for event in telnet.receive(&buf[..n]) {
            match event {
                TelnetEvents::DataReceive(data) => normalize_telnet_newlines(&data, &mut after_cr, &mut input),
                TelnetEvents::DataSend(data) => writer.write_all(&data).await?,
                TelnetEvents::Subnegotiation(sb) if sb.option == OPT_NAWS => {
                    let body = TelnetParser::unescape_iac(sb.buffer);
                    if let [w0, w1, h0, h1] = body[..] {
                        let cols = u16::from_be_bytes([w0, w1]);
                        let rows = u16::from_be_bytes([h0, h1]);
                        debug!(%addr, cols, rows, "telnet NAWS");
                        let out = pager.resize(cols, rows);
                        writer.write_all(&to_crlf(&out)).await?;
                    }
                }
                // Interrupt Process (the client's Ctrl-C in some modes).
                TelnetEvents::IAC(iac) if iac.command == IP => input.push(0x03),
                _ => {}
            }
        }

        let mut rest = input.as_slice();
        while let Some((&byte, tail)) = rest.split_first() {
            // While output is being paged, keystrokes drive the pager.
            if pager.is_active() {
                let (out, done) = pager.input(rest);
                writer.write_all(&to_crlf(&out)).await?;
                if done {
                    writer.write_all(&to_crlf(PROMPT.as_bytes())).await?;
                }
                break;
            }
            rest = tail;

            let mut echo = Vec::new();
            let event = line_editor.feed_byte(byte, &mut echo);
            if !echo.is_empty() && !matches!(event, LineEvent::Eof) {
                writer.write_all(&to_crlf(&echo)).await?;
            }
            match event {
                LineEvent::Continue => {}
                LineEvent::Eof => return Ok(()),
                LineEvent::Line(line) => {
                    let caller = Caller { identity: &identity, rate_key: &rate_key, color: ColorMode::Plain };
                    let action = dispatch::run_paged(&line, &ctx, caller, &mut pager, true, &mut TelnetWriter(&mut writer)).await?;
                    match action {
                        CommandAction::Quit => return Ok(()),
                        CommandAction::Login => {
                            writer.write_all(&to_crlf(b"Login not yet supported in lg-cli.\n")).await?;
                        }
                        CommandAction::Continue | CommandAction::Logout => {}
                    }
                    if !pager.is_active() {
                        writer.write_all(&to_crlf(PROMPT.as_bytes())).await?;
                    }
                }
            }
        }
        writer.flush().await?;
        if !input.is_empty() {
            deadline = fresh_deadline();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telnet_enter_variants_are_one_newline() {
        let mut after_cr = false;
        let mut out = Vec::new();
        normalize_telnet_newlines(b"a\r\nb\r\0c\nd\r", &mut after_cr, &mut out);
        // CR split from its LF across two reads is still one Enter.
        normalize_telnet_newlines(b"\ne", &mut after_cr, &mut out);
        assert_eq!(out, b"a\rb\rc\nd\re");
    }

    #[test]
    fn telnet_naws_is_parsed_including_escaped_iac_and_se() {
        let mut parser = telnet_parser();
        // Width 255 (IAC, doubled on the wire) x height 240 (the SE byte value),
        // split across two reads mid-subnegotiation.
        let mut events = parser.receive(&[IAC, 250, OPT_NAWS, 0, IAC, IAC]);
        events.extend(parser.receive(&[0, 240, IAC, 240, b'x']));
        let mut naws = None;
        let mut data = Vec::new();
        for ev in events {
            match ev {
                TelnetEvents::Subnegotiation(sb) if sb.option == OPT_NAWS => {
                    naws = Some(TelnetParser::unescape_iac(sb.buffer).to_vec());
                }
                TelnetEvents::DataReceive(d) => data.extend_from_slice(&d),
                _ => {}
            }
        }
        assert_eq!(naws, Some(vec![0, 255, 0, 240]));
        assert_eq!(data, b"x");
    }

    #[test]
    fn telnet_client_will_naws_is_not_answered_twice() {
        let mut parser = telnet_parser();
        let sends: Vec<_> = parser
            .receive(&[IAC, 251, OPT_NAWS])
            .into_iter()
            .filter(|e| matches!(e, TelnetEvents::DataSend(_)))
            .collect();
        assert!(sends.is_empty());
    }
}
