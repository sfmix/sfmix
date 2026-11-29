//! SSH frontend: LG-CA certificate auth (or anonymous via keyboard-interactive),
//! an interactive shell with the line editor and pager, and exec requests.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, Result};
use russh::keys::ssh_key::{self, Fingerprint, HashAlg};
use russh::keys::Certificate;
use russh::server::{self, Auth, ChannelOpenHandle, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind};
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use looking_glass::config::{self as lgconfig, AuthConfig};
use looking_glass::format::{self, ColorMode};
use looking_glass::identity::Identity;
use looking_glass::oidc::{OidcClaims, OidcClient};
use looking_glass::ratelimit::ConnectionTracker;

use crate::dispatch::{self, Caller, CommandAction, ServiceContext};
use crate::pager::Pager;
use crate::session::{idle_disconnect_notice, to_crlf, LineEditor, LineEvent, SessionWriter, PROMPT};
use crate::SshConfig;

/// Everything a session needs that is fixed for the listener's lifetime.
struct Shared {
    ctx: Arc<ServiceContext>,
    ca_key: Option<ssh_key::PrivateKey>,
    ca_fingerprint: Option<Fingerprint>,
    oidc_client: Option<OidcClient>,
    cert_lifetime_secs: u64,
    group_prefix: String,
    admin_group: String,
}

pub async fn run(
    bind_addr: &str,
    cfg: &SshConfig,
    auth: Option<&AuthConfig>,
    oidc_client: Option<OidcClient>,
    ctx: Arc<ServiceContext>,
) -> Result<()> {
    let key = russh::keys::load_secret_key(&cfg.host_key, None)
        .map_err(|e| anyhow!("failed to load SSH host key {}: {e}", cfg.host_key))?;

    let ca_key = match &cfg.ca_key {
        Some(path) => {
            let ca = russh::keys::load_secret_key(path, None)
                .map_err(|e| anyhow!("failed to load SSH CA key {path}: {e}"))?;
            info!(fingerprint = %ca.fingerprint(HashAlg::Sha256), "loaded SSH CA key");
            Some(ca)
        }
        None => {
            info!("no SSH CA key configured, certificate issuance disabled");
            None
        }
    };

    let config = server::Config {
        methods: pk_and_kbd(),
        keys: vec![key],
        // Transport backstop for dead connections only; user idleness is
        // enforced by IdleWatch. A minute past the user-idle timeout so the
        // watchdog's notice wins the race.
        inactivity_timeout: ctx.idle_timeout().map(|d| d + Duration::from_secs(60)),
        // Clients walk through every agent identity before reaching the looking-glass
        // cert (and we reject all non-cert keys), so this constant-time rejection delay
        // is paid once per offered key. Keep it short: auth here is cert-or-anonymous,
        // there's no secret to brute-force, so a long delay only punishes normal logins.
        auth_rejection_time: Duration::from_millis(150),
        ..Default::default()
    };

    let oidc = auth.map(|a| &a.oidc);
    let shared = Arc::new(Shared {
        ca_fingerprint: ca_key.as_ref().map(|k| k.fingerprint(HashAlg::Sha256)),
        ca_key,
        oidc_client,
        cert_lifetime_secs: oidc.map_or_else(lgconfig::default_cert_lifetime, |o| o.cert_lifetime_secs),
        group_prefix: oidc.map_or_else(lgconfig::default_group_prefix, |o| o.group_prefix.clone()),
        admin_group: oidc.map_or_else(lgconfig::default_admin_group, |o| o.admin_group.clone()),
        ctx: ctx.clone(),
    });

    let listener = TcpListener::bind(bind_addr).await?;
    info!("SSH server listening on {}", bind_addr);
    serve_with_limits(listener, Arc::new(config), &ctx.connections, &mut Server(shared)).await
}

/// Accept SSH connections, enforcing `tracker`'s connection limits before the
/// handshake (russh's `run_on_socket` has no admission hook).
async fn serve_with_limits<S>(
    listener: TcpListener,
    config: Arc<server::Config>,
    tracker: &ConnectionTracker,
    server_impl: &mut S,
) -> Result<()>
where
    S: server::Server,
    S::Handler: Send + 'static,
    <S::Handler as server::Handler>::Error: std::fmt::Debug,
{
    use tokio::io::AsyncWriteExt;
    loop {
        let (mut socket, addr) = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "SSH accept failed");
                continue;
            }
        };
        let source_key = looking_glass::ratelimit::ip_to_rate_key(addr.ip());
        let conn_guard = match tracker.try_admit(&source_key) {
            Ok(guard) => guard,
            Err(e) => {
                warn!("SSH connection rejected from {}: {}", addr, e);
                // Pre-version-exchange text is permitted by RFC 4253 §4.2;
                // `ssh -v` shows it.
                let _ = socket.write_all(format!("{e}\r\n").as_bytes()).await;
                continue;
            }
        };
        let config = config.clone();
        let handler = server_impl.new_client(Some(addr));
        tokio::spawn(async move {
            let _conn_guard = conn_guard;
            match server::run_stream(config, socket, handler).await {
                Ok(session) => {
                    if let Err(e) = session.await {
                        debug!("SSH session from {} ended with error: {:?}", addr, e);
                    }
                }
                Err(e) => debug!("SSH connection setup from {} failed: {:?}", addr, e),
            }
        });
    }
}

/// User-idle tracking for an interactive SSH shell.
///
/// russh's own `inactivity_timeout` resets on *any* client packet (including
/// ServerAliveInterval keepalives), so it can't see an idle user. This tracks
/// keystrokes instead; time spent running a command (`set_busy`) or waiting on
/// an OIDC login doesn't count. The watchdog task is aborted on drop.
struct IdleWatch {
    last_input: Arc<Mutex<tokio::time::Instant>>,
    busy: Arc<AtomicBool>,
    task: Option<tokio::task::AbortHandle>,
}

impl Default for IdleWatch {
    fn default() -> Self {
        Self {
            last_input: Arc::new(Mutex::new(tokio::time::Instant::now())),
            busy: Arc::new(AtomicBool::new(false)),
            task: None,
        }
    }
}

impl Drop for IdleWatch {
    fn drop(&mut self) {
        if let Some(t) = &self.task {
            t.abort();
        }
    }
}

impl IdleWatch {
    /// Record user input (or the end of a command).
    fn touch(&self) {
        *self.last_input.lock().unwrap() = tokio::time::Instant::now();
    }

    /// Mark a command as running (true) or finished (false; also touches).
    fn set_busy(&self, busy: bool) {
        if !busy {
            self.touch();
        }
        self.busy.store(busy, Ordering::SeqCst);
    }

    /// Start the watchdog: after `idle` without input, print a notice on
    /// `channel` and disconnect the session.
    fn start(
        &mut self,
        handle: server::Handle,
        channel: ChannelId,
        idle: Duration,
        login_in_progress: Arc<AtomicBool>,
    ) {
        self.touch();
        let last_input = self.last_input.clone();
        let busy = self.busy.clone();
        let task = tokio::spawn(async move {
            loop {
                let deadline = *last_input.lock().unwrap() + idle;
                tokio::time::sleep_until(deadline).await;
                let now = tokio::time::Instant::now();
                if busy.load(Ordering::SeqCst) || login_in_progress.load(Ordering::SeqCst) {
                    *last_input.lock().unwrap() = now;
                    continue;
                }
                if *last_input.lock().unwrap() + idle > now {
                    continue; // input arrived while we slept
                }
                info!(idle_secs = idle.as_secs(), "SSH session idle timeout");
                let _ = handle.data(channel, to_crlf(idle_disconnect_notice(idle).as_bytes())).await;
                let _ = handle
                    .disconnect(russh::Disconnect::ByApplication, "idle timeout".into(), "en".into())
                    .await;
                return;
            }
        });
        if let Some(old) = self.task.replace(task.abort_handle()) {
            old.abort();
        }
    }
}

/// Window dimension from an SSH request (u32 on the wire) as a terminal size.
fn clamp_dim(n: u32) -> u16 {
    n.min(u32::from(u16::MAX)) as u16
}

/// Encode a byte slice as an SSH wire-format string (uint32 length + data).
fn encode_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

/// Check if a terminal type string indicates a rich/modern terminal.
fn term_supports_rich(term: &str) -> bool {
    let t = term.to_lowercase();
    ["256color", "truecolor", "24bit", "kitty", "alacritty", "wezterm", "ghostty", "foot", "rio", "contour"]
        .iter()
        .any(|k| t.contains(k))
}

/// Auth methods to offer (and keep offering after a rejection): publickey (so
/// the client tries its remaining identities, including the looking-glass
/// cert) and keyboard-interactive (the anonymous fallback once publickey is
/// exhausted).
fn pk_and_kbd() -> russh::MethodSet {
    let mut methods = russh::MethodSet::empty();
    methods.push(MethodKind::PublicKey);
    methods.push(MethodKind::KeyboardInteractive);
    methods
}

fn reject() -> Auth {
    Auth::Reject { proceed_with_methods: Some(pk_and_kbd()), partial_success: false }
}

/// russh Server trait implementation — factory for per-client handlers.
struct Server(Arc<Shared>);

impl server::Server for Server {
    type Handler = Handler;

    fn new_client(&mut self, peer_addr: Option<std::net::SocketAddr>) -> Handler {
        info!("SSH connection from {}", peer_addr.map_or_else(|| "unknown".to_string(), |a| a.to_string()));
        Handler {
            shared: self.0.clone(),
            peer_addr,
            identity: Arc::new(Mutex::new(Identity::anonymous())),
            cert_valid_before: None,
            login_in_progress: Arc::new(AtomicBool::new(false)),
            editor: LineEditor::new(),
            pager: Pager::new(),
            channel_id: None,
            term: None,
            idle: IdleWatch::default(),
        }
    }
}

/// Per-client session handler.
struct Handler {
    shared: Arc<Shared>,
    peer_addr: Option<std::net::SocketAddr>,
    identity: Arc<Mutex<Identity>>,
    /// Expiry of the certificate the user authenticated with, for the banner.
    cert_valid_before: Option<u64>,
    login_in_progress: Arc<AtomicBool>,
    editor: LineEditor,
    /// Pages long output; owns the keyboard while it is on screen.
    pager: Pager,
    channel_id: Option<ChannelId>,
    term: Option<String>,
    /// User-idle watchdog for the interactive shell.
    idle: IdleWatch,
}

struct SshWriter<'a> {
    channel_id: Option<ChannelId>,
    session: &'a mut Session,
}

impl SessionWriter for SshWriter<'_> {
    async fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        if let Some(ch) = self.channel_id {
            let _ = self.session.data(ch, to_crlf(data));
        }
        Ok(())
    }
}

impl Handler {
    fn color_mode(&self) -> ColorMode {
        match self.term.as_deref() {
            Some(t) if term_supports_rich(t) => ColorMode::Rich,
            _ => ColorMode::Color,
        }
    }

    fn write_data(&self, session: &mut Session, data: &[u8]) {
        if let Some(ch) = self.channel_id {
            let _ = session.data(ch, to_crlf(data));
        }
    }

    fn start_login(&mut self, session: &mut Session) {
        let already_auth = {
            let id = self.identity.lock().unwrap();
            id.authenticated.then(|| id.email.as_deref().unwrap_or("unknown").to_string())
        };
        if let Some(email) = already_auth {
            self.write_data(session, format!("Already authenticated as {email}\n{PROMPT}").as_bytes());
            return;
        }
        if self.login_in_progress.swap(true, Ordering::SeqCst) {
            self.write_data(session, format!("Login already in progress...\n{PROMPT}").as_bytes());
            return;
        }
        let Some(oidc) = self.shared.oidc_client.clone() else {
            self.login_in_progress.store(false, Ordering::SeqCst);
            self.write_data(session, format!("OIDC authentication not configured.\n{PROMPT}").as_bytes());
            return;
        };
        let Some(channel_id) = self.channel_id else { return };

        let handle = session.handle();
        let shared = self.shared.clone();
        let identity = self.identity.clone();
        let login_in_progress = self.login_in_progress.clone();

        self.write_data(session, b"\nStarting authentication...\n");

        tokio::spawn(async move {
            let write = |msg: String| {
                let handle = handle.clone();
                async move {
                    let _ = handle.data(channel_id, to_crlf(msg.as_bytes())).await;
                }
            };
            let result = device_login(&oidc, &shared, &handle, &identity, &write).await;
            match result {
                Ok(()) => write(format!("\n{PROMPT}")).await,
                Err(msg) => write(format!("{msg}\n> ")).await,
            }
            login_in_progress.store(false, Ordering::SeqCst);
        });
    }

    /// Run one command line. `interactive` is false for SSH exec requests,
    /// whose output is never paged (the channel closes right after).
    async fn process_line(&mut self, line: &str, session: &mut Session, interactive: bool) -> CommandAction {
        let identity = self.identity.lock().unwrap().clone();
        let rate_key = if identity.authenticated {
            identity.email.clone().unwrap_or_else(|| "unknown".to_string())
        } else {
            self.peer_addr.map_or_else(|| "unknown".to_string(), |a| format!("ssh:{}", a.ip()))
        };
        let caller = Caller { identity: &identity, rate_key: &rate_key, color: self.color_mode() };
        let mut writer = SshWriter { channel_id: self.channel_id, session: &mut *session };
        let result =
            dispatch::run_paged(line, &self.shared.ctx, caller, &mut self.pager, interactive, &mut writer).await;

        match result {
            Ok(CommandAction::Quit) => {
                if let Some(ch) = self.channel_id {
                    let _ = session.close(ch);
                }
                CommandAction::Quit
            }
            Ok(CommandAction::Login) => {
                self.start_login(session);
                CommandAction::Login
            }
            Ok(CommandAction::Logout) => {
                let was_auth = std::mem::replace(&mut *self.identity.lock().unwrap(), Identity::anonymous())
                    .authenticated;
                let msg: &[u8] =
                    if was_auth { b"Logged out. Returned to public tier.\n" } else { b"Not authenticated.\n" };
                self.write_data(session, msg);
                CommandAction::Continue
            }
            Ok(CommandAction::Continue) => CommandAction::Continue,
            Err(e) => {
                warn!(error = %e, "dispatch_command error");
                CommandAction::Continue
            }
        }
    }
}

/// OIDC device-code login for an SSH session: on success, update `identity`
/// and try to drop a fresh certificate into the user's forwarded agent.
/// `Err` carries the message to show the user.
async fn device_login<F, Fut>(
    oidc: &OidcClient,
    shared: &Shared,
    handle: &server::Handle,
    identity: &Mutex<Identity>,
    write: &F,
) -> Result<(), String>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let auth_state =
        oidc.start_device_auth().await.map_err(|e| format!("Failed to start authentication: {e}"))?;
    write(format!(
        "\nTo authenticate, visit: {}\nEnter code: {}\nWaiting for authentication...\n",
        auth_state.verification_uri, auth_state.user_code
    ))
    .await;

    let claims = oidc.poll_for_token(&auth_state).await.map_err(|e| format!("\nAuthentication failed: {e}"))?;

    let new_identity = Identity::from_oidc_claims(claims.email.clone(), claims.groups.clone(), &shared.group_prefix);
    let asns: Vec<String> = new_identity.asns.iter().map(|a| format!("AS{a}")).collect();
    let asn_display = if asns.is_empty() { String::new() } else { format!(" ({})", asns.join(", ")) };
    *identity.lock().unwrap() = new_identity;
    write(format!("\nAuthenticated as {}{asn_display}\n", claims.email)).await;

    let note = match &shared.ca_key {
        None => "(SSH CA not configured \u{2014} session-only auth)\n".to_string(),
        Some(ca_key) => match inject_agent_cert(handle, ca_key, &claims, shared.cert_lifetime_secs).await {
            Ok(true) => {
                format!("Certificate added to SSH agent (valid {} hours)\n", shared.cert_lifetime_secs / 3600)
            }
            Ok(false) => "(No SSH agent detected \u{2014} session-only auth, no certificate issued)\n".to_string(),
            Err(e) => {
                warn!(error = %e, "failed to inject certificate into SSH agent");
                format!("(Could not inject certificate: {e})\n")
            }
        },
    };
    write(note).await;
    Ok(())
}

impl server::Handler for Handler {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(&mut self, _user: &str, offer: PublicKeyOffer<'_>) -> Result<Auth, Self::Error> {
        // Only a looking-glass cert authenticates here, and LG certs always wrap an
        // ephemeral Ed25519 key (see inject_agent_cert). The authoritative decision
        // happens post-signature in auth_openssh_certificate / auth_publickey; this
        // offer-stage filter is a touch-avoidance optimization: drop keys whose
        // algorithm can't be an LG cert before the client signs (and, for sk-* keys,
        // before it prompts for a hardware touch). Plain Ed25519 keys still proceed
        // and are rejected in auth_publickey.
        if matches!(offer.public_key.algorithm(), ssh_key::Algorithm::Ed25519) {
            Ok(Auth::Accept)
        } else {
            Ok(reject())
        }
    }

    async fn auth_publickey(&mut self, user: &str, _public_key: VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        // Plain public keys never authenticate — only a looking-glass cert does.
        // Keep offering publickey + keyboard-interactive so the client moves on to
        // its remaining identities (the cert) and ultimately the anonymous
        // keyboard-interactive fallback.
        debug!(user, "ignoring plain public key (only looking-glass certs authenticate)");
        Ok(reject())
    }

    async fn auth_openssh_certificate(&mut self, user: &str, certificate: &Certificate) -> Result<Auth, Self::Error> {
        match cert_identity(self.shared.ca_fingerprint, certificate, &self.shared.group_prefix) {
            Some(identity) => {
                debug!(user, email = ?identity.email, "SSH certificate auth accepted");
                self.cert_valid_before = Some(certificate.valid_before());
                *self.identity.lock().unwrap() = identity;
                Ok(Auth::Accept)
            }
            None => {
                // Not a looking-glass cert — keep trying so the client can still
                // fall through to anonymous via keyboard-interactive.
                debug!(user, "SSH certificate auth rejected (validation failed)");
                Ok(reject())
            }
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        _response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        // No looking-glass cert was presented — fall back to anonymous access.
        // Accept immediately (no prompts), which russh turns into USERAUTH_SUCCESS.
        *self.identity.lock().unwrap() = Identity::anonymous();
        Ok(Auth::Accept)
    }

    // The channel is only opened once `reply.accept()` is awaited; dropping the
    // handle rejects it.
    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        debug!("SSH channel opened");
        self.channel_id = Some(channel.id());
        reply.accept().await;
        Ok(())
    }

    async fn shell_request(&mut self, _channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        debug!("SSH shell request");
        let mut banner = format!("\n{}\n", format::format_banner(&self.shared.ctx.info.name));
        let identity = self.identity.lock().unwrap().clone();
        if let (true, Some(valid_before)) = (identity.authenticated, self.cert_valid_before) {
            banner.push('\n');
            banner.push_str(&format::format_auth_banner(&identity, Some(valid_before), &self.shared.admin_group));
        }
        banner.push_str("Type 'help' for available commands.\n\n> ");
        self.write_data(session, banner.as_bytes());

        if let (Some(idle), Some(ch)) = (self.shared.ctx.idle_timeout(), self.channel_id) {
            self.idle.start(session.handle(), ch, idle, self.login_in_progress.clone());
        }
        Ok(())
    }

    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let cmd_str = String::from_utf8_lossy(data).to_string();
        debug!(command = cmd_str, "SSH exec request");
        self.channel_id = Some(channel);
        self.process_line(&cmd_str, session, false).await;
        let _ = session.close(channel);
        Ok(())
    }

    async fn data(&mut self, _channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        self.idle.touch();
        let mut output = Vec::new();
        let mut rest = data;

        while let Some((&byte, tail)) = rest.split_first() {
            // While output is being paged, keystrokes drive the pager.
            if self.pager.is_active() {
                let (out, done) = self.pager.input(rest);
                self.write_data(session, &out);
                if done {
                    self.write_data(session, PROMPT.as_bytes());
                }
                break;
            }
            rest = tail;
            match self.editor.feed_byte(byte, &mut output) {
                LineEvent::Line(line) => {
                    // Flush echo (including the newline) before the command runs,
                    // so the terminal shows feedback immediately.
                    self.write_data(session, &std::mem::take(&mut output));
                    tokio::task::yield_now().await;
                    // Command run time doesn't count toward the idle timeout.
                    self.idle.set_busy(true);
                    let action = self.process_line(&line, session, true).await;
                    self.idle.set_busy(false);
                    if matches!(action, CommandAction::Continue) && !self.pager.is_active() {
                        self.write_data(session, PROMPT.as_bytes());
                    }
                }
                LineEvent::Eof => {
                    self.write_data(session, &std::mem::take(&mut output));
                    self.write_data(session, b"Goodbye.\n");
                    if let Some(ch) = self.channel_id {
                        let _ = session.close(ch);
                    }
                    return Ok(());
                }
                LineEvent::Continue => {}
            }
        }

        self.write_data(session, &output);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        _channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        debug!(term, col_width, row_height, "SSH PTY request");
        self.term = Some(term.to_string());
        self.pager.resize(clamp_dim(col_width), clamp_dim(row_height));
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let out = self.pager.resize(clamp_dim(col_width), clamp_dim(row_height));
        self.write_data(session, &out);
        Ok(())
    }

    async fn channel_eof(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        debug!("SSH channel EOF");
        let _ = session.close(channel);
        Ok(())
    }

    async fn channel_close(&mut self, _channel: ChannelId, _session: &mut Session) -> Result<(), Self::Error> {
        let addr = self.peer_addr.map_or_else(|| "unknown".to_string(), |a| a.to_string());
        match &self.identity.lock().unwrap().email {
            Some(email) => info!(email, "SSH session ended for {}", addr),
            None => info!("SSH session ended for {} (unauthenticated)", addr),
        }
        Ok(())
    }
}

/// The identity a looking-glass certificate carries, if it was signed by our
/// CA. Without a configured CA no certificate is trusted.
fn cert_identity(ca_fp: Option<Fingerprint>, certificate: &Certificate, group_prefix: &str) -> Option<Identity> {
    let Some(ca_fp) = ca_fp else {
        debug!("no CA key configured, rejecting certificate");
        return None;
    };
    if let Err(e) = certificate.validate([ca_fp].iter()) {
        warn!(error = %e, "SSH certificate validation failed");
        return None;
    }
    let email = certificate.key_id().to_string();
    if email.is_empty() {
        warn!("SSH certificate has empty key_id (expected email)");
        return None;
    }
    let groups: Vec<String> = certificate.valid_principals().iter().map(|p| p.to_string()).collect();
    info!(email, groups = ?groups, "extracted identity from SSH certificate");
    Some(Identity::from_oidc_claims(email, groups, group_prefix))
}

/// Sign a user certificate for `claims` (key id = email, principals = groups)
/// over a fresh Ed25519 key. Returns the key and the encoded certificate.
fn issue_cert(
    ca_key: &ssh_key::PrivateKey,
    claims: &OidcClaims,
    now: u64,
    lifetime_secs: u64,
) -> Result<(ssh_key::PrivateKey, Vec<u8>)> {
    let ephemeral_key = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)
        .map_err(|e| anyhow!("failed to generate ephemeral key: {e}"))?;
    let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
        &mut rand::rng(),
        ephemeral_key.public_key().key_data().clone(),
        now,
        now + lifetime_secs,
    )
    .map_err(|e| anyhow!("cert builder: {e}"))?;
    builder.cert_type(ssh_key::certificate::CertType::User).map_err(|e| anyhow!("cert type: {e}"))?;
    builder.key_id(&claims.email).map_err(|e| anyhow!("key id: {e}"))?;
    for group in &claims.groups {
        builder.valid_principal(group).map_err(|e| anyhow!("principal {group}: {e}"))?;
    }
    builder.extension("permit-pty", "").map_err(|e| anyhow!("ext permit-pty: {e}"))?;
    let cert = builder.sign(ca_key).map_err(|e| anyhow!("cert sign: {e}"))?;
    let blob = cert.to_bytes().map_err(|e| anyhow!("cert encode: {e}"))?;
    Ok((ephemeral_key, blob))
}

/// SSH_AGENTC_ADD_ID_CONSTRAINED for an Ed25519 certificate with a lifetime
/// constraint, length-prefixed for the agent channel.
fn agent_add_cert_msg(key: &ssh_key::PrivateKey, cert_blob: &[u8], comment: &str, lifetime_secs: u64) -> Result<Vec<u8>> {
    let kp = key.key_data().ed25519().ok_or_else(|| anyhow!("ephemeral key is not Ed25519"))?;
    let pubkey: &[u8] = kp.public.as_ref();
    let mut sk64 = kp.private.to_bytes().to_vec();
    sk64.extend_from_slice(pubkey);

    let mut body = vec![25u8]; // SSH_AGENTC_ADD_ID_CONSTRAINED
    encode_string(&mut body, b"ssh-ed25519-cert-v01@openssh.com");
    encode_string(&mut body, cert_blob);
    encode_string(&mut body, pubkey);
    encode_string(&mut body, &sk64);
    encode_string(&mut body, comment.as_bytes());
    body.push(1u8); // CONSTRAIN_LIFETIME
    body.extend_from_slice(&(lifetime_secs.min(u32::MAX as u64) as u32).to_be_bytes());

    let mut msg = Vec::with_capacity(4 + body.len());
    encode_string(&mut msg, &body);
    Ok(msg)
}

/// Generate an SSH certificate and inject it into the user's forwarded agent.
/// Ok(false) when the client did not forward an agent.
async fn inject_agent_cert(
    handle: &server::Handle,
    ca_key: &ssh_key::PrivateKey,
    claims: &OidcClaims,
    cert_lifetime_secs: u64,
) -> Result<bool> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let agent_channel = match handle.channel_open_agent().await {
        Ok(ch) => ch,
        Err(e) => {
            debug!(error = %e, "no agent forwarding available");
            return Ok(false);
        }
    };

    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?.as_secs();
    let (key, cert_blob) = issue_cert(ca_key, claims, now, cert_lifetime_secs)?;
    let msg = agent_add_cert_msg(&key, &cert_blob, &format!("looking-glass:{}", claims.email), cert_lifetime_secs)?;

    let mut stream = agent_channel.into_stream();
    stream.write_all(&msg).await.map_err(|e| anyhow!("agent write failed: {e}"))?;
    stream.flush().await.map_err(|e| anyhow!("agent flush failed: {e}"))?;

    let mut resp_len = [0u8; 4];
    stream.read_exact(&mut resp_len).await.map_err(|e| anyhow!("agent read failed: {e}"))?;
    let mut resp_body = vec![0u8; u32::from_be_bytes(resp_len) as usize];
    stream.read_exact(&mut resp_body).await.map_err(|e| anyhow!("agent read body failed: {e}"))?;

    if resp_body.first() == Some(&6) {
        info!(email = claims.email, "injected SSH certificate into user agent");
        Ok(true)
    } else {
        Err(anyhow!("SSH agent rejected certificate (response: {:?})", resp_body.first()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> OidcClaims {
        OidcClaims {
            email: "noc@example.net".into(),
            groups: vec!["as64500".into(), "IX Administrators".into()],
        }
    }

    #[test]
    fn issued_cert_validates_against_ca_and_carries_identity() {
        let ca = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let (key, blob) = issue_cert(&ca, &claims(), 1_000, 3_600).unwrap();
        let cert = Certificate::from_bytes(&blob).unwrap();
        assert_eq!(cert.key_id(), "noc@example.net");
        assert_eq!(cert.valid_principals(), ["as64500", "IX Administrators"]);
        assert_eq!((cert.valid_after(), cert.valid_before()), (1_000, 4_600));
        assert_eq!(cert.public_key(), key.public_key().key_data());
        let ca_fp = ca.fingerprint(HashAlg::Sha256);
        cert.validate_at(2_000, [ca_fp].iter()).unwrap();
        let other = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        assert!(cert.validate_at(2_000, [other.fingerprint(HashAlg::Sha256)].iter()).is_err());
    }

    #[test]
    fn certificates_only_authenticate_against_the_configured_ca() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let ca = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let (_, blob) = issue_cert(&ca, &claims(), now - 60, 3_600).unwrap();
        let cert = Certificate::from_bytes(&blob).unwrap();
        let id = cert_identity(Some(ca.fingerprint(HashAlg::Sha256)), &cert, "as").unwrap();
        assert!(id.authenticated);
        assert_eq!(id.email.as_deref(), Some("noc@example.net"));
        let other = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        assert!(cert_identity(Some(other.fingerprint(HashAlg::Sha256)), &cert, "as").is_none());
        assert!(cert_identity(None, &cert, "as").is_none(), "no CA must not mean trust everything");
    }

    #[test]
    fn agent_message_framing() {
        let ca = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        let (key, blob) = issue_cert(&ca, &claims(), 0, 7_200).unwrap();
        let msg = agent_add_cert_msg(&key, &blob, "looking-glass:noc@example.net", 7_200).unwrap();
        let len = u32::from_be_bytes(msg[..4].try_into().unwrap()) as usize;
        assert_eq!(len, msg.len() - 4);
        assert_eq!(msg[4], 25, "SSH_AGENTC_ADD_ID_CONSTRAINED");
        // Trailer: CONSTRAIN_LIFETIME + u32 seconds.
        assert_eq!(&msg[msg.len() - 5..], &[1, 0, 0, 0x1c, 0x20]);
    }

    #[test]
    fn rich_terminal_detection() {
        assert!(term_supports_rich("xterm-256color"));
        assert!(term_supports_rich("xterm-kitty"));
        assert!(!term_supports_rich("xterm"));
        assert!(!term_supports_rich("vt100"));
    }
}
