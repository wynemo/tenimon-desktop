//! Native local Rex client. The endpoint is deliberately Unix-only in phase 1;
//! the control/data protocol is separated from the connection factory.
mod inspect;
pub mod snapshot;
pub use inspect::{BlockState, Inspection, Preview};

use super::wake_ui;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{SinkExt, StreamExt};
use portable_pty::PtySize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    io::{self, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::{
    net::UnixStream,
    sync::{mpsc, watch},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, client::IntoClientRequest},
};

const CONTROL: &str = "rex.control.v1";
const DATA: &str = "rex.data.terminal.v1";
const TIMEOUT: Duration = Duration::from_secs(10);
type Socket = WebSocketStream<UnixStream>;

#[derive(Clone, Debug)]
pub struct Target {
    pub socket: PathBuf,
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
        self.socket == other.socket && self.session == other.session && self.block == other.block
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
    pub socket: PathBuf,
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
    next_refresh: Instant,
    pub selected: Option<Target>,
    inspector: Option<inspect::Inspector>,
    pub inspection: Inspection,
    pub refresh_error: Option<String>,
}
impl Picker {
    pub fn start(explicit: Option<String>) -> Self {
        let mut picker = Self {
            result: None,
            pending: None,
            explicit,
            next_refresh: Instant::now(),
            selected: None,
            inspector: None,
            inspection: Inspection::default(),
            refresh_error: None,
        };
        picker.refresh();
        picker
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
        if self.pending.is_some() {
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
                    if let Some(path) = choices.socket.to_str() {
                        self.explicit = Some(path.to_owned());
                    }
                    self.result = Some(Ok(choices));
                    if let Some(target) = selected {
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

async fn socket(path: &Path, route: &str, protocol: &str) -> Result<Socket> {
    tokio::time::timeout(TIMEOUT, async {
        let stream = UnixStream::connect(path)
            .await
            .with_context(|| format!("Rex socket {}", path.display()))?;
        let mut request = format!("ws://localhost{route}").into_client_request()?;
        request
            .headers_mut()
            .insert("Sec-WebSocket-Protocol", protocol.parse()?);
        let (socket, response) = tokio_tungstenite::client_async(request, stream).await?;
        ensure!(
            response
                .headers()
                .get("Sec-WebSocket-Protocol")
                .and_then(|v| v.to_str().ok())
                == Some(protocol),
            "Rex rejected WebSocket subprotocol {protocol}"
        );
        Ok(socket)
    })
    .await
    .context("Rex connection timed out")?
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
struct Control {
    ws: Socket,
    sequence: u64,
}
impl Control {
    async fn connect(path: &Path) -> Result<Self> {
        let mut ws = socket(path, "/api/control", CONTROL).await?;
        ws.send(Message::Text(json!({"type":"hello","api_revision":11,"api_min_revision":10,
            "client":{"kind":"cli","name":"Tenimon","version":env!("CARGO_PKG_VERSION"),"platform":std::env::consts::OS}}).to_string().into())).await?;
        let reply = tokio::time::timeout(TIMEOUT, next_json(&mut ws))
            .await
            .context("Rex HELLO timed out")??;
        ensure!(
            reply["type"] == "welcome"
                && reply["api_revision"]
                    .as_u64()
                    .is_some_and(|r| (10..=11).contains(&r)),
            "unsupported Rex API revision"
        );
        Ok(Self { ws, sequence: 0 })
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
                    ensure!(
                        value.get("error").is_none_or(Value::is_null),
                        "Rex {method}: {}",
                        value["error"]
                    );
                    return Ok(value["payload"].clone());
                }
            }
        })
        .await
        .with_context(|| format!("Rex {method} timed out"))?
    }
}
fn path_from(value: &str) -> Result<PathBuf> {
    let path = if value.starts_with("unix://") {
        // url's file URL API percent-decodes the same path semantics. Reject
        // authorities to prevent accidental remote connections.
        let tail = value.strip_prefix("unix://").unwrap();
        ensure!(
            tail.starts_with('/') && !tail.contains('?') && !tail.contains('#'),
            "invalid Unix endpoint"
        );
        for part in tail.split('%').skip(1) {
            ensure!(
                part.len() >= 2 && part.as_bytes()[..2].iter().all(u8::is_ascii_hexdigit),
                "invalid percent escape in socket"
            );
        }
        url::Url::parse(&format!("file://{tail}"))?
            .to_file_path()
            .map_err(|_| anyhow::anyhow!("invalid Unix endpoint"))?
    } else {
        PathBuf::from(value)
    };
    ensure!(
        path.is_absolute(),
        "Rex phase 1 requires an absolute Unix socket path"
    );
    Ok(path)
}
async fn discover(explicit: Option<&str>) -> Result<(PathBuf, Control)> {
    if let Some(value) = explicit
        .map(str::to_owned)
        .or_else(|| std::env::var("REX_SERVER").ok().filter(|s| !s.is_empty()))
    {
        let path = path_from(&value)?;
        let ctrl = Control::connect(&path).await?;
        return Ok((path, ctrl));
    }
    let mut paths = Vec::new();
    for (var, suffix) in [
        ("REX_RUNTIME_DIR", "server.sock"),
        ("XDG_RUNTIME_DIR", "rex/server.sock"),
    ] {
        if let Some(dir) = std::env::var_os(var).filter(|x| !x.is_empty()) {
            paths.push(PathBuf::from(dir).join(suffix));
        }
    }
    #[cfg(target_os = "linux")]
    paths.push(PathBuf::from(format!(
        "/run/user/{}/rex/server.sock",
        unsafe { libc::geteuid() }
    )));
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        #[cfg(target_os = "macos")]
        paths.push(home.join("Library/Application Support/rex/server.sock"));
        paths.push(
            std::env::var_os("XDG_STATE_HOME")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local/state"))
                .join("rex/run/server.sock"),
        );
    }
    paths.push(PathBuf::from("/run/rex/server.sock"));
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for path in paths {
        let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
        if !seen.insert(canonical) {
            continue;
        }
        if let Ok(Ok(ctrl)) =
            tokio::time::timeout(Duration::from_secs(2), Control::connect(&path)).await
        {
            found.push((path, ctrl));
        }
    }
    match found.len() {
        0 => bail!("No local Rex server found. Start Rex or use --rex-socket /path/to/server.sock"),
        1 => Ok(found.pop().unwrap()),
        _ => bail!(
            "Multiple local Rex servers found. Select one with --rex-socket: {}",
            found
                .iter()
                .map(|(path, _)| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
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
    let (path, mut control) = discover(explicit).await?;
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
                    socket: path.clone(),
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
    Ok(Choices {
        socket: path,
        targets,
    })
}

pub enum Output {
    Snapshot(Box<snapshot::Snapshot>),
    Bytes(Vec<u8>),
    Resize(PtySize),
    Status(String),
}
enum Command {
    Input(String),
    Event(Value),
}
pub struct Client {
    commands: mpsc::Sender<Command>,
    desired: watch::Sender<PtySize>,
    stop: watch::Sender<bool>,
    pub title: String,
    pub socket: PathBuf,
}
impl Client {
    pub fn start(target: Target, size: PtySize) -> (Self, mpsc::Receiver<Output>) {
        let (commands, rx) = mpsc::channel(128);
        let (desired, resize) = watch::channel(size);
        let (stop, shutdown) = watch::channel(false);
        let (out, reader) = mpsc::channel(32);
        let title = target.label.clone();
        let socket = target.socket.clone();
        std::thread::spawn(move || {
            let result = runtime()
                .and_then(|rt| rt.block_on(run(target, rx, resize, shutdown, out.clone())));
            let message = match result {
                Ok(()) => "Rex detached".to_owned(),
                Err(e) => format!("Rex disconnected: {e:#}"),
            };
            let _ = out.blocking_send(Output::Status(message));
            wake_ui();
        });
        (
            Self {
                commands,
                desired,
                stop,
                title,
                socket,
            },
            reader,
        )
    }
    fn enqueue(&self, cmd: Command) -> io::Result<()> {
        self.commands
            .try_send(cmd)
            .map_err(|e| io::Error::other(format!("Rex input not sent: {e}")))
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
        let _ = self.stop.send(true);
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
            .ok_or_else(|| io::Error::other("invalid local Rex mouse report"))?;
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
        self.enqueue(Command::Event(event))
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
    rx: mpsc::Receiver<Command>,
    resize: watch::Receiver<PtySize>,
    shutdown: watch::Receiver<bool>,
    out: mpsc::Sender<Output>,
) -> Result<()> {
    let mut control = Control::connect(&target.socket).await?;
    control
        .call("session.attach", json!({"session_id":target.session}))
        .await?;
    let result = attached(&mut control, &target, rx, resize, shutdown, out).await;
    let detach = control
        .call("session.detach", json!({"session_id":target.session}))
        .await;
    result.and(detach.map(|_| ()))
}
async fn open_data(control: &mut Control, target: &Target) -> Result<(Socket, u64)> {
    let ticket=control.call("data.connect",json!({"session_id":target.session,"block_id":target.block,"data_ref_id":"terminal","subprotocol":DATA})).await?;
    let decoded = URL_SAFE_NO_PAD.decode(
        ticket["ticket"]
            .as_str()
            .context("missing Rex data ticket")?,
    )?;
    ensure!(decoded.len() == 16, "invalid Rex ticket length");
    let mut data = socket(&target.socket, "/api/data", DATA).await?;
    let mut hello = vec![1];
    hello.extend(decoded);
    data.send(Message::Binary(hello.into())).await?;
    let welcome = tokio::time::timeout(TIMEOUT, next_binary(&mut data)).await??;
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
    mut rx: mpsc::Receiver<Command>,
    mut resize: watch::Receiver<PtySize>,
    mut shutdown: watch::Receiver<bool>,
    out: mpsc::Sender<Output>,
) -> Result<()> {
    let (mut data, nonce) = open_data(control, target).await?;
    let mut framer = snapshot::Framer::default();
    let (snapshot, tail) = tokio::select! {
        r=tokio::time::timeout(Duration::from_secs(30),async{
            loop{if let Some(s)=framer.push(&next_binary(&mut data).await?)?{break Ok::<_,anyhow::Error>(s);}}
        })=>r.context("Rex snapshot timed out")??,
        _=shutdown.changed()=>return Ok(()),
    };
    send(&out, Output::Snapshot(Box::new(snapshot))).await?;
    let mut parser = Metadata::new(nonce);
    parser.feed(&tail, &out).await?;
    // Data reading remains independent of the single ordered RPC reader.
    let mut data_task = tokio::spawn(async move {
        loop {
            let bytes = next_binary(&mut data).await?;
            parser.feed(&bytes, &out).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    });
    let result=async{
        if *shutdown.borrow(){return Ok(());}
        control.call("session.own_block",json!({"session_id":target.session,"block_ids":[target.block],"mode":"take"})).await?;
        let initial=*resize.borrow_and_update();
        resize_block(control,target,initial).await?;
        loop{
            tokio::select!{
                _=shutdown.changed()=>return Ok(()),
                result=&mut data_task=>return result.context("Rex data worker ended")?,
                event=next_json(&mut control.ws)=>{event?;},
                changed=resize.changed()=>{
                    changed?;
                    let size=*resize.borrow_and_update();
                    resize_block(control,target,size).await?;
                }
                command=rx.recv()=>{
                    let Some(command)=command else{return Ok(())};
                    match command{
                        Command::Input(text)=>{control.call("com.superlogical.terminal.write",json!({"session_id":target.session,"block_id":target.block,"args":{"data":text}})).await?;}
                        Command::Event(event)=>{control.call("block.event",json!({"session_id":target.session,"block_id":target.block,"event":event})).await?;}
                    }
                }
            }
        }
    }.await;
    data_task.abort();
    result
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
        for part in self.parts(bytes)? {
            send(tx, part).await?;
        }
        Ok(())
    }
    fn parts(&mut self, bytes: &[u8]) -> Result<Vec<Output>> {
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
