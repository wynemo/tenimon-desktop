//! Native Rex client. Local Unix and explicit remote HTTP(S) endpoints share
//! the same control/data protocol and terminal renderer.
mod endpoint;
pub use endpoint::Endpoint;
use endpoint::{Socket, socket};
mod inspect;
pub mod snapshot;
pub use inspect::{BlockState, Inspection, Preview};

use super::{Repaint, wake_ui};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{SinkExt, StreamExt};
use portable_pty::PtySize;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    io::{self, Write},
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch, Notify};
use tokio_tungstenite::tungstenite::Message;

const CONTROL: &str = "rex.control.v1";
const DATA: &str = "rex.data.terminal.v1";
const TIMEOUT: Duration = Duration::from_secs(10);
const HEARTBEAT: Duration = Duration::from_secs(15);

#[derive(Debug)]
struct Permanent(String);
impl std::fmt::Display for Permanent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Permanent {}

#[derive(Debug)]
struct RpcError {
    method: String,
    error: Value,
}
impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Rex {}: {}", self.method, self.error)
    }
}
impl std::error::Error for RpcError {}
impl RpcError {
    fn target_or_permission_lost(&self) -> bool {
        matches!(self.error["code"].as_str(),
            Some("session_not_found" | "not_found" | "forbidden" | "unauthorized" | "permission_denied"))
    }
}
fn permanent(error: &anyhow::Error) -> bool {
    error.downcast_ref::<Permanent>().is_some()
        || error.downcast_ref::<RpcError>().is_some_and(|e| {
            e.target_or_permission_lost()
                || matches!(e.error["code"].as_str(),
                    Some("bad_request" | "not_supported" | "method_not_found" | "refused"))
        })
}

#[derive(Clone, Debug)]
pub struct Target {
    pub endpoint: Endpoint,
    pub session: String,
    pub block: String,
    pub label: String,
    pub session_label: String,
    pub tab_label: String,
    pub block_label: String,
    pub creator: String,
    pub flavor: String,
    pub title: Option<String>,
    pub state: BlockState,
    pub tab_is_default: bool,
}
impl Target {
    pub fn same_block(&self, other: &Self) -> bool {
        self.endpoint == other.endpoint
            && self.session == other.session
            && self.block == other.block
    }
    pub fn display_label(&self) -> String {
        let title = self.title.as_deref().filter(|s| !s.is_empty());
        if self.tab_is_default
            && let Some(title) = title
        {
            return format!("{title} / {}", self.block_label);
        }
        match title {
            Some(title) if title != self.block_label && self.block_label != "shell" => {
                format!("{} / {} · {title}", self.tab_label, self.block_label)
            }
            Some(title) => format!("{} / {title}", self.tab_label),
            None => format!("{} / {}", self.tab_label, self.block_label),
        }
    }
    fn refresh_title(&mut self) {
        self.label = format!("{} / {}", self.session_label, self.display_label());
    }
}
#[derive(Clone)]
pub struct Choices {
    pub endpoint: Endpoint,
    pub targets: Vec<Target>,
}
struct ListJob {
    rx: std::sync::mpsc::Receiver<Result<Choices, String>>,
    cancel: watch::Sender<bool>,
}
impl Drop for ListJob {
    fn drop(&mut self) {
        let _ = self.cancel.send(true);
    }
}
pub struct Picker {
    pub result: Option<Result<Choices, String>>,
    pending: Option<ListJob>,
    explicit: Option<String>,
    invalid_address: bool,
    next_refresh: Instant,
    pub selected: Option<Target>,
    inspector: Option<inspect::Inspector>,
    pub inspection: Inspection,
    pub refresh_error: Option<String>,
}
impl Picker {
    pub fn start(explicit: Option<String>) -> Self {
        Self::new(explicit.or_else(|| std::env::var("REX_SERVER").ok().filter(|s| !s.is_empty())))
    }
    #[cfg(unix)]
    pub fn local() -> Self {
        Self::new(None)
    }
    pub fn remote(value: &str) -> Self {
        match Endpoint::remote(value) {
            Ok(endpoint) => Self::new(Some(endpoint.to_string())),
            Err(error) => {
                let mut picker = Self::empty(None);
                picker.result = Some(Err(error.to_string()));
                picker.invalid_address = true;
                picker
            }
        }
    }
    fn new(explicit: Option<String>) -> Self {
        let mut picker = Self::empty(explicit);
        picker.refresh();
        picker
    }
    fn empty(explicit: Option<String>) -> Self {
        Self {
            result: None,
            pending: None,
            explicit,
            invalid_address: false,
            next_refresh: Instant::now(),
            selected: None,
            inspector: None,
            inspection: Inspection::default(),
            refresh_error: None,
        }
    }
    pub fn refreshing(&self) -> bool {
        self.pending.is_some()
    }
    pub fn retry(&mut self) {
        if let Some(target) = self.selected.clone() {
            self.inspector = None;
            self.selected = None;
            self.select(target);
        }
        self.refresh();
    }
    pub fn refresh(&mut self) {
        if self.pending.is_some() || self.invalid_address {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let (cancel, mut stop) = watch::channel(false);
        let explicit = self.explicit.clone();
        std::thread::spawn(move || {
            let result = runtime()
                .and_then(|rt| {
                    rt.block_on(async {
                        tokio::select! {
                            result = browse(explicit.as_deref()) => result,
                            _ = stop.changed() => bail!("Rex browser cancelled"),
                        }
                    })
                })
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(result);
            wake_ui();
        });
        self.pending = Some(ListJob { rx, cancel });
        self.next_refresh = Instant::now() + Duration::from_secs(5);
        self.refresh_error = None;
    }
    pub fn select(&mut self, target: Target) {
        if self
            .selected
            .as_ref()
            .is_some_and(|old| old.same_block(&target))
        {
            self.selected = Some(target);
            return;
        }
        self.inspector = None;
        self.inspection = Inspection::default();
        self.inspector = Some(inspect::Inspector::start(target.clone()));
        self.selected = Some(target);
    }
    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        let result = self
            .pending
            .as_ref()
            .and_then(|job| match job.rx.try_recv() {
                Ok(result) => Some(result),
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
                Err(_) => Some(Err("Rex browser worker ended".into())),
            });
        if let Some(result) = result {
            self.pending = None;
            self.next_refresh = Instant::now() + Duration::from_secs(5);
            match result {
                Ok(choices) => {
                    let selected = self
                        .selected
                        .as_ref()
                        .and_then(|old| choices.targets.iter().find(|t| t.same_block(old)))
                        .or_else(|| choices.targets.first())
                        .cloned();
                    self.explicit = Some(choices.endpoint.to_string());
                    self.result = Some(Ok(choices));
                    if let Some(target) = selected {
                        // A successful list refresh can heal the dedicated
                        // read-only detail/preview transport as well.
                        if self.inspection.info.error.is_some() || matches!(self.inspection.preview, Preview::Error(_)) {
                            self.inspector = None;
                            self.selected = None;
                        }
                        self.select(target);
                    } else {
                        self.selected = None;
                        self.inspector = None;
                        self.inspection = Inspection::default();
                    }
                    self.refresh_error = None;
                }
                Err(error) => {
                    if self.result.as_ref().is_some_and(Result::is_ok) {
                        self.refresh_error = Some(error);
                    } else {
                        self.result = Some(Err(error));
                    }
                }
            }
            changed = true;
        }
        if let Some(inspector) = self.inspector.as_mut() {
            if let Some(update) = inspector.poll() {
                self.inspection = update;
                changed = true;
            }
        }
        if self.pending.is_none()
            && Instant::now() >= self.next_refresh
            && self.result.as_ref().is_some_and(Result::is_ok)
        {
            self.refresh();
            changed = true;
        }
        changed
    }
}
fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}

async fn next_json(ws: &mut Socket) -> Result<Value> {
    loop {
        match ws.next().await {
            Some(Ok(Message::Text(text))) => return Ok(serde_json::from_str(&text)?),
            Some(Ok(Message::Ping(_))) => ws.flush().await?,
            Some(Ok(Message::Pong(_))) => {}
            Some(Ok(Message::Close(_))) | None => bail!("Rex control connection closed"),
            Some(Ok(_)) => bail!("unexpected Rex control message"),
            Some(Err(e)) => return Err(e.into()),
        }
    }
}
// Ownership is independent of transport health: an attached non-owner still
// receives terminal data and can send input, but the owner determines the grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SizeControl {
    Unknown,
    Here,
    Elsewhere,
    Unowned,
}
impl SizeControl {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unknown => "Size control unknown",
            Self::Here => "Size control here",
            Self::Elsewhere => "Size controlled by another client",
            Self::Unowned => "Size unowned",
        }
    }
}
struct Ownership {
    session: String,
    block: String,
    client_id: Option<String>,
    state: SizeControl,
    seq: u64,
}
impl Ownership {
    fn update(&mut self, owner: &Value, seq: Option<u64>) {
        if seq.is_some_and(|seq| seq < self.seq) {
            return;
        }
        if let Some(seq) = seq {
            self.seq = seq;
        }
        self.state = match (owner.as_str(), self.client_id.as_deref()) {
            (Some(owner), Some(client)) if owner == client => SizeControl::Here,
            (Some(_), Some(_)) => SizeControl::Elsewhere,
            (None, _) if owner.is_null() => SizeControl::Unowned,
            _ => SizeControl::Unknown,
        };
    }
}
struct Control {
    ws: Socket,
    sequence: u64,
    ownership: Option<Ownership>,
}
impl Control {
    async fn connect(endpoint: &Endpoint) -> Result<Self> {
        let mut ws = socket(endpoint, "/api/control", CONTROL).await?;
        let reply = tokio::time::timeout(TIMEOUT, async {
            ws.send(Message::Text(json!({"type":"hello","api_revision":11,"api_min_revision":10,
                "client":{"kind":"cli","name":"Tenimon","version":env!("CARGO_PKG_VERSION"),"platform":std::env::consts::OS}}).to_string().into())).await?;
            next_json(&mut ws).await
        }).await.context("Rex HELLO timed out")??;
        if reply["type"] != "welcome" || !reply["api_revision"].as_u64().is_some_and(|r| (10..=11).contains(&r)) {
            return Err(Permanent("unsupported Rex API revision".into()).into());
        }
        Ok(Self { ws, sequence: 0, ownership: None })
    }
    fn track_ownership(&mut self, target: &Target, attached: &Value) {
        self.ownership = Some(Ownership {
            session: target.session.clone(),
            block: target.block.clone(),
            client_id: attached["client_id"].as_str().map(str::to_owned),
            state: SizeControl::Unknown,
            seq: 0,
        });
    }
    fn size_control(&self) -> SizeControl {
        self.ownership.as_ref().map_or(SizeControl::Unknown, |owner| owner.state)
    }
    fn observe_ownership(&mut self, value: &Value) {
        let Some(owner) = &mut self.ownership else { return; };
        let payload = &value["payload"];
        let event = &payload["payload"]["event"];
        if value["type"] == "event"
            && payload["type"] == "session_event"
            && payload["payload"]["session_id"] == owner.session
            && event["type"] == "block_owner_changed"
            && event["payload"]["block_id"] == owner.block
        {
            owner.update(&event["payload"]["owner"], value["seq"].as_u64());
        }
    }
    async fn call(&mut self, method: &str, payload: Value) -> Result<Value> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .context("Rex request ID exhausted")?;
        let id = self.sequence.to_string();
        tokio::time::timeout(TIMEOUT, async {
            self.ws
                .send(Message::Text(
                    json!({"type":"request","id":id,"method":method,"payload":payload})
                        .to_string()
                        .into(),
                ))
                .await?;
            loop {
                let value = next_json(&mut self.ws).await?;
                if value["type"] == "response" && value["id"] == id {
                    if let Some(error) = value.get("error").filter(|v| !v.is_null()) {
                        return Err(RpcError { method: method.to_owned(), error: error.clone() }.into());
                    }
                    // Claim replies carry the authoritative owner for each
                    // requested block. Do not overwrite a newer event.
                    if matches!(method, "session.own_block" | "session.list_blocks")
                        && let Some(owner) = &mut self.ownership
                        && let Some(block) = value["payload"]["blocks"].as_array().and_then(|blocks| {
                            blocks.iter().find(|block| block["block_id"] == owner.block)
                        })
                    {
                        owner.update(&block["owner"], value["seq"].as_u64());
                    }
                    return Ok(value["payload"].clone());
                }
                self.observe_ownership(&value);
            }
        })
        .await
        .with_context(|| format!("Rex {method} timed out"))?
    }
}
async fn discover(explicit: Option<&str>) -> Result<(Endpoint, Control)> {
    if let Some(value) = explicit {
        let endpoint = Endpoint::parse(value)?;
        let ctrl = Control::connect(&endpoint).await?;
        return Ok((endpoint, ctrl));
    }
    #[cfg(not(unix))]
    bail!("Enter an HTTP(S) address of a remote Rex server.");
    #[cfg(unix)]
    {
        let mut found = Vec::new();
        for endpoint in endpoint::local_candidates() {
            if let Ok(Ok(ctrl)) =
                tokio::time::timeout(Duration::from_secs(2), Control::connect(&endpoint)).await
            {
                found.push((endpoint, ctrl));
            }
        }
        match found.len() {
            0 => bail!(
                "No local Rex server found. Start Rex, use --rex-socket, or enter a remote address."
            ),
            1 => Ok(found.pop().unwrap()),
            _ => bail!(
                "Multiple local Rex servers found. Select one with --rex-socket: {}",
                found
                    .iter()
                    .map(|(endpoint, _)| endpoint.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
}
fn array(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn label(v: &Value, fallback: &str) -> String {
    v["label"]
        .as_str()
        .filter(|x| !x.is_empty())
        .unwrap_or(fallback)
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect()
}
fn identity(v: &Value, key: &str) -> Result<String> {
    let id = v[key]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .with_context(|| format!("Rex response missing {key}"))?;
    Ok(id.to_owned())
}
async fn browse(explicit: Option<&str>) -> Result<Choices> {
    let (endpoint, mut control) = discover(explicit).await?;
    let sessions = control.call("session.list", json!({})).await?;
    let mut targets = Vec::new();
    for session in sessions["sessions"]
        .as_array()
        .context("invalid Rex session.list response")?
    {
        let id = identity(session, "session_id")?;
        let attached = control
            .call("session.attach", json!({"session_id":id}))
            .await?;
        // Browsing never changes focus, owns or resizes a block.
        let result = async {
            let blocks = control
                .call("session.list_blocks", json!({"session_id":id}))
                .await?;
            let entries = blocks["blocks"]
                .as_array()
                .context("invalid Rex block list")?;
            let start = targets.len();
            let mut add = |block: &Value, tab: &str, tab_is_default: bool| -> Result<()> {
                let bid = identity(block, "block_id")?;
                let metadata = entries
                    .iter()
                    .find(|b| b["block_id"].as_str() == Some(bid.as_str()))
                    .unwrap_or(block);
                if !(metadata["creator_name"] == "com.superlogical.terminal"
                    || metadata["flavor"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("com.superlogical.terminal.")))
                {
                    return Ok(());
                }
                if targets[start..].iter().any(|t: &Target| t.block == bid) {
                    return Ok(());
                }
                ensure!(targets.len() < 4096, "too many Rex terminal blocks");
                let mut target = Target {
                    endpoint: endpoint.clone(),
                    session: id.clone(),
                    block: bid.clone(),
                    label: String::new(),
                    session_label: label(session, &id),
                    tab_label: tab.to_owned(),
                    block_label: label(metadata, &bid),
                    creator: inspect::text(metadata, "creator_name").unwrap_or_default(),
                    flavor: inspect::text(metadata, "flavor").unwrap_or_default(),
                    title: None,
                    state: BlockState::Unknown,
                    tab_is_default,
                };
                target.refresh_title();
                targets.push(target);
                Ok(())
            };
            for window in array(&attached["view"]["windows"]) {
                let window_id = window["window_id"].as_str().unwrap_or("Tab");
                let tab = label(window, window_id);
                let generated = window["label"].as_str().is_none_or(|s| {
                    s.is_empty()
                        || s.strip_prefix("Window ")
                            .is_some_and(|suffix| suffix.len() == 8 && window_id.ends_with(suffix))
                });
                for layer in array(&window["layers"]) {
                    for block in array(&layer["blocks"]) {
                        add(block, &tab, generated)?;
                    }
                }
            }
            for block in entries {
                if block["placement"] == "detached" {
                    add(block, "Detached blocks", false)?;
                }
            }
            // Bound list enrichment so large servers remain browsable.
            for target in targets
                .iter_mut()
                .skip(start)
                .take(128usize.saturating_sub(start))
            {
                if let Ok(reply) =
                    inspect::block_call(&mut control, target, "title", json!({})).await
                {
                    target.title = inspect::text(&reply, "title");
                }
                if let Ok(reply) =
                    inspect::block_call(&mut control, target, "program_status", json!({})).await
                {
                    target.state = inspect::status(&reply).0;
                }
                target.refresh_title();
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        let detach = control
            .call("session.detach", json!({"session_id":id}))
            .await;
        result?;
        detach?;
    }
    Ok(Choices { endpoint, targets })
}

pub enum Output {
    Snapshot(Box<snapshot::Snapshot>),
    Bytes(Vec<u8>),
    Resize(PtySize),
    Status(String),
    Ready { generation: u64 },
}

/// Transport health is separate from the last input/paste notice. In particular,
/// a full command queue is not a disconnected transport.
#[derive(Clone, Debug)]
pub enum ConnectionStatus {
    Connecting,
    Restoring,
    Reconnecting { delay_secs: Option<u64>, reason: String },
    Ready { generation: u64, size_control: SizeControl },
    Disconnected(String),
    Detached,
}
impl ConnectionStatus {
    pub fn connected(&self) -> bool {
        matches!(self, Self::Ready { .. })
    }
    pub fn size_control(&self) -> Option<SizeControl> {
        match self {
            Self::Ready { size_control, .. } => Some(*size_control),
            _ => None,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Self::Connecting => "Rex · Connecting…",
            Self::Restoring => "Rex · Restoring…",
            Self::Reconnecting { .. } => "Rex · Reconnecting…",
            Self::Ready { .. } => "Rex · Connected",
            Self::Disconnected(_) => "Rex · Disconnected",
            Self::Detached => "Rex · Detached",
        }
    }
    pub fn detail(&self) -> String {
        match self {
            Self::Reconnecting { delay_secs, reason } => match delay_secs {
                Some(delay) => format!("Retry in {delay}s: {reason}"),
                None => reason.clone(),
            },
            Self::Disconnected(reason) => reason.clone(),
            _ => String::new(),
        }
    }
}
type ConnectionHealth = Arc<Mutex<ConnectionStatus>>;
fn update_health(health: &ConnectionHealth, repaint: &Repaint, state: ConnectionStatus) {
    *health.lock().unwrap() = state;
    repaint.store(true, Ordering::Release);
    wake_ui();
}

enum Command {
    Input(String),
    Event(Value),
    Motion(Value),
    TakeSizeControl,
}
const MAX_COMMANDS: usize = 128;
const MAX_BATCH_BYTES: usize = 32 * 1024;

/// A bounded queue per transport generation. Adjacent text is written once;
/// adjacent pointer motions for the same button/modifiers retain only the
/// latest position. A press/release, wheel, paste, focus or key is a barrier
/// and is never coalesced away or reordered. No extra RTT for the first key.
#[derive(Default)]
struct QueueState {
    pending: VecDeque<Command>,
    last_motion: Option<Value>,
    size_claim_pending: bool,
}
#[derive(Default)]
struct CommandQueue {
    state: Mutex<QueueState>,
    wake: Notify,
}
impl CommandQueue {
    fn push(&self, cmd: Command) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        let size_claim = matches!(&cmd, Command::TakeSizeControl);
        if size_claim && state.size_claim_pending {
            return Ok(());
        }
        if let Command::Motion(event) = &cmd {
            if state.last_motion.as_ref() == Some(event) {
                return Ok(());
            }
            if let Some(Command::Motion(previous)) = state.pending.back_mut() {
                if previous["payload"]["button"] == event["payload"]["button"]
                    && previous["payload"]["mods"] == event["payload"]["mods"] {
                    *previous = event.clone();
                    state.last_motion = Some(event.clone());
                    return Ok(());
                }
            }
            if state.pending.len() >= MAX_COMMANDS {
                // Motion is best effort; don't occupy capacity needed by
                // reliable events or report a network outage.
                return Ok(());
            }
            state.last_motion = Some(event.clone());
        } else {
            state.last_motion = None;
            if let Command::Input(text) = &cmd {
                if let Some(Command::Input(previous)) = state.pending.back_mut() {
                    if previous.len().saturating_add(text.len()) <= MAX_BATCH_BYTES {
                        previous.push_str(text);
                        return Ok(());
                    }
                }
            }
            if state.pending.len() >= MAX_COMMANDS {
                // Evict only non-critical motion, never a key/click/paste.
                if let Some(index) = state.pending.iter().position(|c| matches!(c, Command::Motion(_))) {
                    state.pending.remove(index);
                } else {
                    return Err(io::Error::other("Rex input queue full: input not sent"));
                }
            }
        }
        if size_claim {
            state.size_claim_pending = true;
        }
        state.pending.push_back(cmd);
        drop(state);
        self.wake.notify_one();
        Ok(())
    }

    fn finish_size_claim(&self) {
        self.state.lock().unwrap().size_claim_pending = false;
    }

    async fn recv(&self) -> Command {
        loop {
            let notified = self.wake.notified();
            if let Some(cmd) = self.state.lock().unwrap().pending.pop_front() {
                return cmd;
            }
            notified.await;
        }
    }
}
// An old queue can never reach a replacement socket.
type InputGate = Arc<Mutex<Option<(u64, Arc<CommandQueue>)>>>;

pub struct Client {
    commands: InputGate,
    ready_generation: Option<u64>,
    // At most one automatic claim for a focused viewport/generation. Explicit
    // input can re-arm it, but passive redraws must not start an ownership war.
    foreground_claim: Option<(u64, u16, u16, u16, u16)>,
    last_auto_claim: Option<Instant>,
    owned_since: Option<Instant>,
    health: ConnectionHealth,
    repaint: Arc<Repaint>,
    desired: watch::Sender<PtySize>,
    stop: watch::Sender<bool>,
    pub title: String,
    pub endpoint: Endpoint,
}
impl Client {
    pub fn start(target: Target, size: PtySize, repaint: Arc<Repaint>) -> (Self, mpsc::Receiver<Output>) {
        let commands: InputGate = Arc::new(Mutex::new(None));
        let worker_commands = commands.clone();
        let health = Arc::new(Mutex::new(ConnectionStatus::Connecting));
        let worker_health = health.clone();
        let worker_repaint = repaint.clone();
        let (desired, resize) = watch::channel(size);
        let (stop, shutdown) = watch::channel(false);
        let (out, reader) = mpsc::channel(32);
        let title = target.label.clone();
        let endpoint = target.endpoint.clone();
        std::thread::spawn(move || {
            let result = runtime()
                .and_then(|rt| rt.block_on(run(target, worker_commands, resize, shutdown, out, &worker_health, &worker_repaint)));
            let state = match result {
                Ok(()) => ConnectionStatus::Detached,
                Err(e) => ConnectionStatus::Disconnected(format!("{e:#}")),
            };
            update_health(&worker_health, &worker_repaint, state);
        });
        (
            Self {
                commands,
                ready_generation: None,
                foreground_claim: None,
                last_auto_claim: None,
                owned_since: None,
                health,
                repaint,
                desired,
                stop,
                title,
                endpoint,
            },
            reader,
        )
    }
    pub fn mark_ready(&mut self, generation: u64) {
        self.ready_generation = Some(generation);
        self.repaint.store(true, Ordering::Release);
        wake_ui();
    }
    pub fn connection_status(&self) -> ConnectionStatus {
        let state = self.health.lock().unwrap().clone();
        if let ConnectionStatus::Ready { generation, .. } = state {
            // The input gate is open only after this generation has restored
            // its snapshot on the UI thread. Never report an obsolete Ready.
            match (self.commands.lock().unwrap().as_ref().map(|(id, _)| *id), self.ready_generation) {
                (Some(id), Some(ready)) if id == generation && id == ready => state,
                (Some(id), _) if id == generation => ConnectionStatus::Restoring,
                _ => ConnectionStatus::Reconnecting { delay_secs: None, reason: String::new() },
            }
        } else {
            state
        }
    }
    pub fn generation(&self) -> Option<u64> {
        let gate = self.commands.lock().unwrap();
        gate.as_ref().and_then(|(generation, _)| {
            (self.ready_generation == Some(*generation)).then_some(*generation)
        })
    }
    fn enqueue(&self, cmd: Command) -> io::Result<()> {
        let gate = self.commands.lock().unwrap();
        let (_, queue) = gate.as_ref().filter(|(generation, _)| self.ready_generation == Some(*generation))
            .ok_or_else(|| io::Error::other("Rex not ready: input not sent"))?;
        queue.push(cmd)
    }
    pub fn sync_foreground_size(&mut self, focused: bool, cols: usize, rows: usize, explicit: bool) -> io::Result<()> {
        if !focused {
            self.foreground_claim = None;
            self.owned_since = None;
            return Ok(());
        }
        let ConnectionStatus::Ready { generation, size_control } = self.connection_status() else {
            self.owned_since = None;
            return Ok(());
        };
        if size_control == SizeControl::Here {
            // Re-arm after stable ownership so an unrelated, later owner loss
            // is repaired automatically as well. Do not re-arm on immediate
            // ownership churn with another active client.
            let since = self.owned_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= Duration::from_secs(5) {
                self.foreground_claim = None;
            }
            return Ok(());
        }
        self.owned_since = None;
        let size = self.desired_size();
        if !explicit && cols == usize::from(size.cols) && rows == usize::from(size.rows) {
            return Ok(());
        }
        let claim = (generation, size.cols, size.rows, size.pixel_width, size.pixel_height);
        if !explicit && self.foreground_claim == Some(claim) {
            return Ok(());
        }
        // Local resize/focus can produce many frames or key repeats. A short
        // cooldown plus queue dedup keeps them from stacking take RPCs.
        if self.last_auto_claim.is_some_and(|last| last.elapsed() < Duration::from_millis(750)) {
            return Ok(());
        }
        self.enqueue(Command::TakeSizeControl)?;
        self.foreground_claim = Some(claim);
        self.last_auto_claim = Some(Instant::now());
        Ok(())
    }
    pub fn desired_size(&self) -> PtySize {
        *self.desired.borrow()
    }
    pub fn resize(&self, size: PtySize) {
        self.desired.send_if_modified(|cur| {
            if cur.cols == size.cols
                && cur.rows == size.rows
                && cur.pixel_width == size.pixel_width
                && cur.pixel_height == size.pixel_height
            {
                return false;
            }
            *cur = size;
            true
        });
    }
    pub fn close(&self) {
        *self.commands.lock().unwrap() = None;
        let _ = self.stop.send(true);
        update_health(&self.health, &self.repaint, ConnectionStatus::Detached);
    }
    pub fn focus(&self, focused: bool) -> io::Result<()> {
        self.enqueue(Command::Event(
            json!({"type":"focus","payload":{"action":if focused {"in"} else {"out"}}}),
        ))
    }
    pub fn paste(&self, text: &str) -> io::Result<()> {
        self.enqueue(Command::Event(
            json!({"type":"paste","payload":{"text":text}}),
        ))
    }
    pub fn mouse(&self, report: &[u8]) -> io::Result<()> {
        let body = report
            .strip_prefix(b"\x1b[<")
            .ok_or_else(|| io::Error::other("invalid Rex mouse report"))?;
        let (&end, body) = body
            .split_last()
            .ok_or_else(|| io::Error::other("invalid Rex mouse report"))?;
        let mut fields = std::str::from_utf8(body)
            .map_err(io::Error::other)?
            .split(';');
        let mut field = || {
            fields
                .next()
                .and_then(|s| s.parse::<u16>().ok())
                .ok_or_else(|| io::Error::other("invalid mouse coordinates"))
        };
        let code = field()?;
        let x = field()?
            .checked_sub(1)
            .ok_or_else(|| io::Error::other("invalid mouse x"))?;
        let y = field()?
            .checked_sub(1)
            .ok_or_else(|| io::Error::other("invalid mouse y"))?;
        let event = if code & 64 != 0 {
            let (dx, dy) = match code & 3 {
                0 => (0, -1),
                1 => (0, 1),
                2 => (-1, 0),
                _ => (1, 0),
            };
            json!({"type":"wheel","payload":{"x":x,"y":y,"delta_x":dx,"delta_y":dy}})
        } else {
            let action = if end == b'm' {
                "release"
            } else if code & 32 != 0 {
                "motion"
            } else {
                "press"
            };
            let mods = [(4, "shift"), (8, "alt"), (16, "ctrl")]
                .into_iter()
                .filter_map(|(bit, name)| (code & bit != 0).then_some(name))
                .collect::<Vec<_>>()
                .join("+");
            let mut payload = json!({"action":action,"x":x,"y":y,"mods":mods});
            if let Some(button) = ["left", "middle", "right"].get((code & 3) as usize) {
                payload["button"] = json!(button);
            }
            json!({"type":"mouse","payload":payload})
        };
        if code & 64 == 0 && code & 32 != 0 && end != b'm' {
            self.enqueue(Command::Motion(event))
        } else {
            self.enqueue(Command::Event(event))
        }
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}
impl Write for Client {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
        self.enqueue(Command::Input(text.to_owned()))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
async fn send(tx: &mpsc::Sender<Output>, value: Output) -> Result<()> {
    tx.send(value)
        .await
        .map_err(|_| anyhow::anyhow!("Rex pane closed"))
}
async fn next_binary(data: &mut Socket) -> Result<Vec<u8>> {
    loop {
        match data.next().await {
            Some(Ok(Message::Binary(b))) => return Ok(b.to_vec()),
            Some(Ok(Message::Ping(_))) => data.flush().await?,
            Some(Ok(Message::Pong(_))) => {}
            Some(Ok(Message::Close(_))) | None => bail!("Rex data stream closed"),
            Some(Ok(_)) => bail!("unexpected Rex data message"),
            Some(Err(e)) => return Err(e.into()),
        }
    }
}
async fn run(
    target: Target,
    commands: InputGate,
    mut resize: watch::Receiver<PtySize>,
    mut shutdown: watch::Receiver<bool>,
    out: mpsc::Sender<Output>,
    health: &ConnectionHealth,
    repaint: &Repaint,
) -> Result<()> {
    let mut generation = 0u64;
    let mut claimed = false;
    let mut delay = Duration::from_secs(1);
    loop {
        if *shutdown.borrow() || out.is_closed() {
            return Ok(());
        }
        generation += 1;
        let started = Instant::now();
        let result = connect_once(&target, &commands, &mut resize, &mut shutdown, &out, generation, &mut claimed, health, repaint).await;
        // The entire previous control/data future is now dropped, including
        // its receiver, partial RPC and VT frame. Discard all queued commands.
        *commands.lock().unwrap() = None;
        if *shutdown.borrow() || out.is_closed() {
            return Ok(());
        }
        let error = match result {
            Ok(()) => return Ok(()),
            Err(error) => error,
        };
        if permanent(&error) {
            return Err(error);
        }
        if started.elapsed() >= Duration::from_secs(60) {
            delay = Duration::from_secs(1);
        }
        tracing::warn!(endpoint=%target.endpoint, error=%format!("{error:#}"), retry_s=delay.as_secs(), "Rex reconnecting");
        update_health(health, repaint, ConnectionStatus::Reconnecting {
            delay_secs: Some(delay.as_secs()),
            reason: format!("{error:#} (input not replayed)"),
        });
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            _ = out.closed() => return Ok(()),
            _ = tokio::time::sleep(delay) => {}
        }
        update_health(health, repaint, ConnectionStatus::Reconnecting {
            delay_secs: None,
            reason: "Connecting again; input is not replayed".into(),
        });
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

async fn connect_once(
    target: &Target,
    commands: &InputGate,
    resize: &mut watch::Receiver<PtySize>,
    shutdown: &mut watch::Receiver<bool>,
    out: &mpsc::Sender<Output>,
    generation: u64,
    claimed: &mut bool,
    health: &ConnectionHealth,
    repaint: &Repaint,
) -> Result<()> {
    if *shutdown.borrow() { return Ok(()); }
    let mut control = tokio::select! {
        biased;
        _ = shutdown.changed() => return Ok(()),
        _ = out.closed() => return Ok(()),
        result = Control::connect(&target.endpoint) => result?,
    };
    let result = tokio::select! {
        biased;
        _ = shutdown.changed() => Ok(()),
        _ = out.closed() => Ok(()),
        result = async {
            let reply = control.call("session.attach", json!({"session_id":target.session})).await?;
            control.track_ownership(target, &reply);
            attached(&mut control, target, commands, resize, out, generation, claimed, health, repaint).await
        } => result,
    };
    *commands.lock().unwrap() = None;
    if let Err(error) = &result {
        let state = if permanent(error) {
            ConnectionStatus::Disconnected(format!("{error:#}"))
        } else {
            ConnectionStatus::Reconnecting { delay_secs: None, reason: format!("{error:#}") }
        };
        update_health(health, repaint, state);
    }
    // Do not send another RPC after a timed-out request. A bounded close
    // releases this transport; a new connection obtains a fresh data ticket.
    let _ = tokio::time::timeout(Duration::from_secs(1), control.ws.close(None)).await;
    result
}
async fn open_data(control: &mut Control, target: &Target) -> Result<(Socket, u64)> {
    let ticket=control.call("data.connect",json!({"session_id":target.session,"block_id":target.block,"data_ref_id":"terminal","subprotocol":DATA})).await?;
    let decoded = URL_SAFE_NO_PAD.decode(
        ticket["ticket"]
            .as_str()
            .context("missing Rex data ticket")?,
    )?;
    ensure!(decoded.len() == 16, "invalid Rex ticket length");
    let mut data = socket(&target.endpoint, "/api/data", DATA).await?;
    let mut hello = vec![1];
    hello.extend(decoded);
    let welcome = tokio::time::timeout(TIMEOUT, async {
        data.send(Message::Binary(hello.into())).await?;
        next_binary(&mut data).await
    }).await.context("Rex data HELLO timed out")??;
    ensure!(
        welcome.len() == 32 && welcome[0] == 0x81,
        "Rex data HELLO rejected"
    );
    let nonce = u64::from_le_bytes(welcome[24..32].try_into()?);
    ensure!(nonce != 0, "invalid Rex channel nonce");
    Ok((data, nonce))
}
async fn attached(
    control: &mut Control,
    target: &Target,
    commands: &InputGate,
    resize: &mut watch::Receiver<PtySize>,
    out: &mpsc::Sender<Output>,
    generation: u64,
    claimed: &mut bool,
    health: &ConnectionHealth,
    repaint: &Repaint,
) -> Result<()> {
    update_health(health, repaint, ConnectionStatus::Restoring);
    let (mut data, nonce) = open_data(control, target).await?;
    let mut framer = snapshot::Framer::default();
    let (snapshot, tail) = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(s) = framer.push(&next_binary(&mut data).await?)? {
                break Ok::<_, anyhow::Error>(s);
            }
        }
    }).await.context("Rex snapshot timed out")??;
    send(out, Output::Snapshot(Box::new(snapshot))).await?;
    let mut parser = Metadata::new(nonce);
    parser.feed(&tail, out).await?;

    let queue = Arc::new(CommandQueue::default());
    // Both loops are futures owned by this attempt, not detached tasks.
    // If either fails, the other is cancelled before another snapshot arrives.
    let control_loop = async {
        // Only the original explicit Attach takes ownership. Reconnection
        // requests it without stealing from a client that took over meanwhile.
        let mode = if *claimed { "request" } else { "take" };
        *claimed = true;
        control.call("session.own_block", json!({"session_id":target.session,"block_ids":[target.block],"mode":mode})).await?;
        // Older servers may not include a usable ownership record in the
        // claim reply. The list contains the same block owner information.
        if control.size_control() == SizeControl::Unknown {
            control.call("session.list_blocks", json!({"session_id":target.session})).await?;
        }
        let initial = *resize.borrow_and_update();
        resize_block(control, target, initial).await?;
        *commands.lock().unwrap() = Some((generation, queue.clone()));
        let mut reported_control = control.size_control();
        update_health(health, repaint, ConnectionStatus::Ready { generation, size_control: reported_control });
        send(out, Output::Ready { generation }).await?;
        let mut heartbeat = tokio::time::interval_at(tokio::time::Instant::now() + HEARTBEAT, HEARTBEAT);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                // Idle RPC health check also catches half-open control sockets.
                _ = heartbeat.tick() => {
                    if control.size_control() == SizeControl::Unknown {
                        control.call("session.list_blocks", json!({"session_id":target.session})).await?;
                    } else {
                        control.call("server.version", json!({})).await?;
                    }
                }
                event = next_json(&mut control.ws) => { control.observe_ownership(&event?); }
                changed = resize.changed() => {
                    changed?;
                    let size = *resize.borrow_and_update();
                    resize_block(control, target, size).await?;
                }
                command = queue.recv() => {
                    let size_claim = matches!(&command, Command::TakeSizeControl);
                    let result = match command {
                        Command::Input(text) => control.call("com.superlogical.terminal.write", json!({"session_id":target.session,"block_id":target.block,"args":{"data":text}})).await,
                        Command::Event(event) | Command::Motion(event) => control.call("block.event", json!({"session_id":target.session,"block_id":target.block,"event":event})).await,
                        Command::TakeSizeControl => {
                            // Foreground interactions take only this block's
                            // ownership; stale queues never cross generations.
                            let result = control.call("session.own_block", json!({"session_id":target.session,"block_ids":[target.block],"mode":"take"})).await;
                            if result.is_ok() && (reported_control == SizeControl::Here
                                || control.size_control() != SizeControl::Here) {
                                let size = *resize.borrow_and_update();
                                resize_block(control, target, size).await?;
                            }
                            result
                        }
                    };
                    if size_claim {
                        queue.finish_size_claim();
                    }
                    if let Err(error) = result {
                        // A negative RPC response is not a disconnected socket.
                        // A missing response, however, is delivery-ambiguous:
                        // reconnect and never replay the operation.
                        if error.downcast_ref::<RpcError>().is_some_and(|e| !e.target_or_permission_lost()) {
                            send(out, Output::Status(format!("Rex request rejected: {error:#}"))).await?;
                        } else {
                            return Err(error);
                        }
                    }
                }
            }
            // Owner changes can arrive during any RPC, not just while idle.
            // Resend the latest desired size when the block returns to us.
            if control.size_control() != reported_control {
                if control.size_control() == SizeControl::Here {
                    let size = *resize.borrow_and_update();
                    resize_block(control, target, size).await?;
                }
                reported_control = control.size_control();
                update_health(health, repaint, ConnectionStatus::Ready { generation, size_control: reported_control });
            }
        }
    };
    tokio::select! {
        result = control_loop => result,
        result = data_loop(&mut data, &mut parser, out) => result,
    }
}

async fn data_loop(data: &mut Socket, parser: &mut Metadata, out: &mpsc::Sender<Output>) -> Result<()> {
    let mut heartbeat = tokio::time::interval_at(tokio::time::Instant::now() + HEARTBEAT, HEARTBEAT);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut waiting = false;
    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                ensure!(!waiting, "Rex data heartbeat timed out");
                tokio::time::timeout(TIMEOUT, data.send(Message::Ping(b"tenimon".to_vec().into()))).await??;
                waiting = true;
            }
            frame = data.next() => {
                match frame {
                    Some(Ok(Message::Binary(bytes))) => parser.feed(&bytes, out).await?,
                    Some(Ok(Message::Ping(_))) => tokio::time::timeout(TIMEOUT, data.flush()).await??,
                    Some(Ok(Message::Pong(bytes))) => {
                        if bytes.as_ref() == b"tenimon" { waiting = false; }
                    }
                    Some(Ok(Message::Close(_))) | None => bail!("Rex data stream closed"),
                    Some(Ok(_)) => bail!("unexpected Rex data message"),
                    Some(Err(error)) => return Err(error.into()),
                }
            }
        }
    }
}
async fn resize_block(ctrl: &mut Control, target: &Target, size: PtySize) -> Result<()> {
    let mut args = json!({"columns":size.cols,"rows":size.rows});
    if size.pixel_width > 0 && size.pixel_height > 0 && size.cols > 0 && size.rows > 0 {
        args["cell_width_px"] = json!((size.pixel_width / size.cols).max(1));
        args["cell_height_px"] = json!((size.pixel_height / size.rows).max(1));
    }
    ctrl.call(
        "com.superlogical.terminal.resize",
        json!({"session_id":target.session,"block_id":target.block,"args":args}),
    )
    .await?;
    tracing::debug!(block = %target.block, columns = size.cols, rows = size.rows,
        size_control = ?ctrl.size_control(), "Rex terminal size requested");
    Ok(())
}

// Recognize only this channel's nonce-qualified metadata; ordinary VT/APC
// continues unchanged, including fragmented escape sequences across messages.
struct Metadata {
    marker: Vec<u8>,
    pending: Vec<u8>,
    record: Option<Vec<u8>>,
}
impl Metadata {
    fn new(nonce: u64) -> Self {
        Self {
            marker: format!("\x1b_rex1;{nonce};").into_bytes(),
            pending: Vec::new(),
            record: None,
        }
    }
    async fn feed(&mut self, bytes: &[u8], tx: &mpsc::Sender<Output>) -> Result<()> {
        // Large WebSocket frames must not become a single unbounded unit of
        // UI parser work. Metadata and VT both retain their streaming state.
        for chunk in bytes.chunks(16 * 1024) {
            for part in self.parts(chunk)? {
                send(tx, part).await?;
            }
        }
        Ok(())
    }
    fn parts(&mut self, bytes: &[u8]) -> Result<Vec<Output>> {
        if self.pending.is_empty() && self.record.is_none() && !bytes.contains(&0x1b) {
            return Ok(if bytes.is_empty() { Vec::new() } else { vec![Output::Bytes(bytes.to_vec())] });
        }
        let mut output = Vec::new();
        let mut plain = Vec::new();
        for &b in bytes {
            if let Some(record) = &mut self.record {
                record.push(b);
                ensure!(record.len() <= 1024 * 1024, "Rex metadata exceeds limit");
                if record.ends_with(b"\x1b\\") {
                    let value: Value = serde_json::from_slice(&record[..record.len() - 2])?;
                    self.record = None;
                    if !plain.is_empty() {
                        output.push(Output::Bytes(std::mem::take(&mut plain)));
                    }
                    if value["type"] == "resize" {
                        let dim = |key: &str| min_dim(&value, key);
                        let (cols, rows) = (dim("cols")?, dim("rows")?);
                        ensure!(cols >= 2, "Rex grid too narrow");
                        output.push(Output::Resize(PtySize {
                            cols,
                            rows,
                            pixel_width: 0,
                            pixel_height: 0,
                        }));
                    }
                }
                continue;
            }
            self.pending.push(b);
            if self.pending == self.marker {
                self.pending.clear();
                self.record = Some(Vec::new());
            } else if !self.marker.starts_with(&self.pending) {
                if b == 0x1b {
                    self.pending.pop();
                    plain.append(&mut self.pending);
                    self.pending.push(b);
                } else {
                    plain.append(&mut self.pending);
                }
            }
        }
        if !plain.is_empty() {
            output.push(Output::Bytes(plain));
        }
        Ok(output)
    }
}
fn min_dim(v: &Value, key: &str) -> Result<u16> {
    Ok(v[key]
        .as_u64()
        .filter(|n| (1..=1024).contains(n))
        .with_context(|| format!("invalid Rex resize {key}"))? as u16)
}
