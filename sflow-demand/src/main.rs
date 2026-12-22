//! sflow-demand: receives sFlow datagrams (from the pmacct tee), keeps
//! sfmix_backbone_demand_bytes_total per (source switch, destination switch,
//! VNI), and serves it at /metrics. Design doc 021, "Demand collector".
//!
//! Usage: sflow-demand --switch-map PATH [--listen 127.0.0.1:6345]
//!        [--metrics 127.0.0.1:9466] [--max-entries 4096] [--max-switches 256]

use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sflow_demand::state::{MapFile, State};

struct Args {
    listen: String,
    metrics: String,
    switch_map: PathBuf,
    max_entries: usize,
    max_switches: usize,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        listen: "127.0.0.1:6345".into(),
        metrics: "127.0.0.1:9466".into(),
        switch_map: PathBuf::new(),
        max_entries: 4096,
        max_switches: 256,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--listen" => a.listen = val()?,
            "--metrics" => a.metrics = val()?,
            "--switch-map" => a.switch_map = PathBuf::from(val()?),
            "--max-entries" => a.max_entries = val()?.parse().map_err(|e| format!("--max-entries: {e}"))?,
            "--max-switches" => a.max_switches = val()?.parse().map_err(|e| format!("--max-switches: {e}"))?,
            "-h" | "--help" => return Err(String::new()),
            _ => return Err(format!("unknown argument {flag}")),
        }
    }
    if a.switch_map.as_os_str().is_empty() {
        return Err("--switch-map is required".into());
    }
    Ok(a)
}

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

fn mtime(path: &PathBuf) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn load_map(state: &Mutex<State>, path: &PathBuf) {
    let result = MapFile::load(path).and_then(|m| state.lock().unwrap().apply_map(&m, now()).map(|_| m.switches.len()));
    match result {
        Ok(n) => eprintln!("switch map {}: {n} switches", path.display()),
        Err(e) => {
            state.lock().unwrap().map_error();
            eprintln!("switch map not loaded, keeping the old one: {e}");
        }
    }
}

fn serve_metrics(listener: TcpListener, state: Arc<Mutex<State>>) {
    for conn in listener.incoming() {
        let Ok(mut conn) = conn else { continue };
        let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = conn.set_write_timeout(Some(Duration::from_secs(10)));
        let mut req = [0u8; 4096];
        let mut n = 0;
        while n < req.len() {
            match conn.read(&mut req[n..]) {
                Ok(0) | Err(_) => break,
                Ok(k) => n += k,
            }
            if req[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let line = req[..n].split(|&b| b == b'\r').next().unwrap_or(&[]);
        let (status, body) = if line.starts_with(b"GET /metrics ") || line.starts_with(b"GET /metrics?") {
            ("200 OK", state.lock().unwrap().render())
        } else {
            ("404 Not Found", "not found\n".to_string())
        };
        let _ = write!(conn, "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    }
}

fn main() {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("{e}");
            }
            eprintln!("usage: sflow-demand --switch-map PATH [--listen ADDR] [--metrics ADDR] [--max-entries N] [--max-switches N]");
            std::process::exit(2);
        }
    };
    let state = Arc::new(Mutex::new(State::new(a.max_entries, a.max_switches)));
    load_map(&state, &a.switch_map);
    let mut map_mtime = mtime(&a.switch_map);

    let listener = TcpListener::bind(&a.metrics).unwrap_or_else(|e| {
        eprintln!("metrics listen {}: {e}", a.metrics);
        std::process::exit(1)
    });
    let st = state.clone();
    std::thread::spawn(move || serve_metrics(listener, st));

    let sock = UdpSocket::bind(&a.listen).unwrap_or_else(|e| {
        eprintln!("sFlow listen {}: {e}", a.listen);
        std::process::exit(1)
    });
    sock.set_read_timeout(Some(Duration::from_secs(1))).expect("read timeout");
    eprintln!("sflow-demand: sFlow on {}, metrics on {}", a.listen, a.metrics);

    let mut buf = vec![0u8; 65536]; // the one receive buffer, reused
    let mut checked = Instant::now();
    loop {
        if let Ok((n, _from)) = sock.recv_from(&mut buf) {
            state.lock().unwrap().datagram(&buf[..n]);
        }
        if checked.elapsed() >= Duration::from_secs(5) {
            checked = Instant::now();
            let m = mtime(&a.switch_map);
            if m != map_mtime {
                map_mtime = m;
                load_map(&state, &a.switch_map);
            }
        }
    }
}
