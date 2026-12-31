//! Viewer-side connection details. Counters describe terminal/image payloads,
//! never encrypted network bytes, and require no new remote telemetry protocol.
use super::*;
use std::collections::VecDeque;

pub(super) struct SessionInfo {
    started: Instant,
    kind: &'static str,
    target: String,
    remote: Option<String>,
    probe: Option<mpsc::Receiver<Result<Option<String>, String>>>,
    probe_failed: bool,
    received: u64,
    sent: u64,
    samples: VecDeque<(Instant, u64)>,
}

impl SessionInfo {
    pub fn new(args: &Args) -> Self {
        let (kind, target) = if args.share_connect.is_some() {
            ("Tenimon sharing", String::new())
        } else if let Some(host) = args.ssh.as_ref().or(args.mosh.as_ref()) {
            // Parse away commands/options and any URL password before display.
            let target = ssh::parse(std::slice::from_ref(host)).map(|r| r.host).unwrap_or_default();
            (if args.mosh.is_some() { "Mosh" } else { "SSH" }, target)
        } else {
            ("Local shell", String::new())
        };
        Self {
            started: Instant::now(), kind, target, remote: None, probe: None,
            probe_failed: false, received: 0, sent: 0, samples: VecDeque::new(),
        }
    }

    pub fn received(&mut self, bytes: usize) {
        let now = Instant::now();
        self.received = self.received.saturating_add(bytes as u64);
        if let Some((at, count)) = self.samples.back_mut()
            && at.elapsed() < Duration::from_millis(500)
        {
            *count = count.saturating_add(bytes as u64);
            return;
        }
        self.samples.push_back((now, bytes as u64));
        while self.samples.len() > 12 { self.samples.pop_front(); }
    }

    pub fn sent(&mut self, bytes: usize) { self.sent = self.sent.saturating_add(bytes as u64); }

    pub fn poll(&mut self) {
        let Some(probe) = &self.probe else { return };
        match probe.try_recv() {
            Ok(Ok(remote)) => { self.remote = remote; self.probe_failed = false; }
            Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => { self.probe_failed = true; }
            Err(mpsc::TryRecvError::Empty) => return,
        }
        self.probe = None;
    }
}

pub(super) struct Section {
    pub title: String,
    pub rows: Vec<(&'static str, String)>,
}

pub(super) fn bytes(value: u64) -> String {
    if value < 1024 { format!("{value} B") }
    else if value < 1024 * 1024 { format!("{:.1} KiB", value as f64 / 1024.) }
    else if value < 1024 * 1024 * 1024 { format!("{:.2} MiB", value as f64 / (1024. * 1024.)) }
    else { format!("{:.2} GiB", value as f64 / (1024. * 1024. * 1024.)) }
}

impl TerminalSession {
    fn probe_connection(&mut self) {
        if self.is_direct_share() || self.connection_info.probe.is_some() { return; }
        let Some(root) = self.process_id() else { return };
        let group = self.foreground_group();
        let context = self.integration.detection_context();
        let (tx, rx) = mpsc::channel();
        self.connection_info.probe = Some(rx);
        std::thread::spawn(move || {
            let result = ssh::detect(root, group, &context)
                .map(|detected| detected.map(|d| d.remote.host))
                .map_err(|error| error.to_string());
            let _ = tx.send(result);
            wake_ui();
        });
    }

    fn connection_rows(&self) -> Vec<(&'static str, String)> {
        let info = &self.connection_info;
        let age = info.started.elapsed();
        let rate: u64 = info.samples.iter().filter(|(at, _)| at.elapsed() < Duration::from_secs(5))
            .map(|(_, count)| count).sum();
        let rate = rate as f64 / age.as_secs_f64().clamp(1., 5.);
        let (kind, target, transport) = match &self.transport {
            TerminalTransport::Direct(client) => (
                if client.address.starts_with("paired:") { tr("Paired Tenimon sharing") } else { tr("Tenimon sharing") },
                // Client::start replaces secret invitation URLs with a local paired ID.
                client.title.clone(),
                if client.address.starts_with("paired:") { "Tailcat + TLS" } else if client.proxy.address.trim().is_empty() { "TLS" } else { "SOCKS5 + TLS" },
            ),
            #[cfg(unix)]
            TerminalTransport::Rex(client) => ("Rex", format!("{} ({})", client.title, client.socket.display()), "Unix socket"),
            TerminalTransport::Pty { .. } => (
                if info.remote.is_some() && info.kind == "Local shell" { "SSH" } else { tr(info.kind) },
                info.remote.as_ref().unwrap_or(&info.target).clone(),
                if info.kind == "Mosh" { "Mosh" }
                    else if info.remote.is_some() || info.kind == "SSH" { "SSH" } else { tr("Local terminal") },
            ),
        };
        let mut rows = vec![
            ("Connection type", kind.to_owned()),
            ("Target", if target.is_empty() { "—".into() } else { target }),
            ("Transport", transport.to_owned()),
            ("Session duration", format!("{:02}:{:02}:{:02}", age.as_secs() / 3600, age.as_secs() / 60 % 60, age.as_secs() % 60)),
            ("Receive rate (5 s)", format!("{}/s", bytes(rate as u64))),
            ("Terminal data received", bytes(info.received)),
            ("Terminal data sent", bytes(info.sent)),
            ("Terminal size", format!("{} × {}", self.size.cols, self.size.rows)),
        ];
        if info.probe.is_some() { rows.push(("Remote detection", tr("Checking…").into())); }
        else if info.probe_failed { rows.push(("Remote detection", tr("Unavailable").into())); }
        if let TerminalTransport::Direct(client) = &self.transport {
            rows.push(("Image encoding preference", tr(client.image_codec.label()).into()));
        }
        rows.extend(self.graphics.connection_rows());
        rows
    }
}

impl TerminalApp {
    pub(super) fn open_connection_info(&mut self, tab_id: u64) {
        if let Some(tab) = self.tabs.iter_mut().find(|tab| tab.id == tab_id) {
            for pane in &mut tab.panes { pane.probe_connection(); }
            self.connection_info = Some(tab_id);
        }
    }

    pub(super) fn connection_sections(&self) -> Vec<Section> {
        self.connection_info.and_then(|id| self.tabs.iter().find(|tab| tab.id == id))
            .map(|tab| tab.panes.iter().enumerate().map(|(index, pane)| Section {
                title: format!("{} {}{}", tr("Pane"), index + 1,
                    if index == tab.active { format!(" · {}", tr("Active pane")) } else { String::new() }),
                rows: pane.connection_rows(),
            }).collect()).unwrap_or_default()
    }
}
