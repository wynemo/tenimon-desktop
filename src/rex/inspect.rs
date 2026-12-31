//! Read-only Rex browser metadata and an independent live VT preview.
//! Selection never changes focus, input, ownership, theme or terminal geometry.
use super::{
    Control, Metadata, Output, Target, next_binary, open_data, runtime, snapshot, wake_ui,
};
use crate::{Size, Term};
use alacritty_terminal::{
    event::VoidListener,
    grid::Dimensions,
    index::{Column, Line},
    term::{
        Config,
        cell::{Cell, Flags},
    },
    vte::ansi::Processor,
};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum BlockState {
    #[default]
    Unknown,
    Idle,
    Done,
    Working,
    Error,
    Blocked,
}
impl BlockState {
    pub fn from_value(v: &Value) -> Self {
        match v.as_str() {
            Some("idle") => Self::Idle,
            Some("done") => Self::Done,
            Some("working") => Self::Working,
            Some("error") => Self::Error,
            Some("blocked") => Self::Blocked,
            _ => Self::Unknown,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Idle => "Idle",
            Self::Done => "Done",
            Self::Working => "Working",
            Self::Error => "Error",
            Self::Blocked => "Needs input",
        }
    }
    pub fn badge(self) -> &'static str {
        match self {
            Self::Unknown => "·",
            Self::Idle => "💤",
            Self::Done => "✅",
            Self::Working => "🔄",
            Self::Error => "❌",
            Self::Blocked => "🙋",
        }
    }
}
pub(super) fn text(v: &Value, key: &str) -> Option<String> {
    let value: String = v[key]
        .as_str()?
        .chars()
        .filter(|c| !c.is_control())
        .take(1024)
        .collect();
    (!value.trim().is_empty()).then_some(value)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusRecord {
    pub state: BlockState,
    pub summary: String,
}
pub(super) fn status(reply: &Value) -> (BlockState, Vec<StatusRecord>) {
    let mut records = reply["records"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| {
            let state = BlockState::from_value(&v["state"]);
            if state == BlockState::Unknown {
                return None;
            }
            let name = text(v, "title")
                .or_else(|| text(v, "effective_app"))
                .or_else(|| text(v, "app"))
                .or_else(|| text(v, "id"))
                .unwrap_or_else(|| "program".into());
            let mut summary = state.name().to_owned();
            if let Some(kind) = text(v, "kind").filter(|_| state == BlockState::Blocked) {
                summary.push_str(&format!(" ({kind})"));
            }
            if let Some(progress) = v["progress"].as_u64().filter(|n| *n <= 100) {
                summary.push_str(&format!(" {progress}%"));
            }
            if let Some(message) = text(v, "msg") {
                summary.push_str(&format!(": {message}"));
            }
            Some(StatusRecord {
                state,
                summary: format!("{} {summary} · {name}", state.badge()),
            })
        })
        .collect::<Vec<_>>();
    records.sort_by_key(|r| std::cmp::Reverse(r.state));
    let state = records.first().map_or(BlockState::Unknown, |r| r.state);
    records.truncate(16);
    (state, records)
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub title: Option<String>,
    pub cwd: Option<String>,
    pub foreground: Option<String>,
    pub size: Option<String>,
    pub state: BlockState,
    pub records: Vec<StatusRecord>,
    pub error: Option<String>,
    pub loaded: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub style: Cell,
    pub text: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub columns: usize,
    pub rows: usize,
    pub lines: Vec<Vec<Span>>,
    pub cropped: bool,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Preview {
    #[default]
    Loading,
    Ready(Arc<Frame>),
    Error(String),
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inspection {
    pub info: Info,
    pub preview: Preview,
}
pub struct Inspector {
    rx: watch::Receiver<Inspection>,
    cancel: watch::Sender<bool>,
    last: Inspection,
}
impl Inspector {
    pub fn start(target: Target) -> Self {
        let (tx, rx) = watch::channel(Inspection::default());
        let (cancel, mut stop) = watch::channel(false);
        std::thread::spawn(move || {
            let result = runtime().and_then(|rt| {
                rt.block_on(async {
                    let details = async {
                        if let Err(error) = monitor_info(&target, &tx).await {
                            update(&tx, |s| {
                                s.info.loaded = true;
                                s.info.error = Some(format!("{error:#}"));
                            });
                        }
                    };
                    let preview = async {
                        if let Err(error) = monitor_preview(&target, &tx).await {
                            update(&tx, |s| s.preview = Preview::Error(format!("{error:#}")));
                        }
                    };
                    // Dropping the dedicated read-only connections on cancellation
                    // releases session attachments; no possibly unfinished RPC is reused.
                    tokio::select! {
                        _=async {tokio::join!(details,preview);}=>{},
                        _=stop.changed()=>{},
                    }
                    Ok(())
                })
            });
            if let Err(error) = result {
                update(&tx, |s| {
                    s.info.loaded = true;
                    s.info.error = Some(format!("{error:#}"));
                    s.preview = Preview::Error("Preview worker unavailable".into());
                });
            }
        });
        Self {
            rx,
            cancel,
            last: Inspection::default(),
        }
    }
    pub fn poll(&mut self) -> Option<Inspection> {
        let current = self.rx.borrow_and_update().clone();
        if current == self.last {
            None
        } else {
            self.last = current.clone();
            Some(current)
        }
    }
}
impl Drop for Inspector {
    fn drop(&mut self) {
        let _ = self.cancel.send(true);
    }
}
fn update(tx: &watch::Sender<Inspection>, apply: impl FnOnce(&mut Inspection)) {
    if tx.send_if_modified(|s| {
        let old = s.clone();
        apply(s);
        *s != old
    }) {
        wake_ui();
    }
}

pub(super) async fn block_call(
    control: &mut Control,
    target: &Target,
    method: &str,
    args: Value,
) -> Result<Value> {
    control
        .call(
            &format!("com.superlogical.terminal.{method}"),
            json!({"session_id":target.session,"block_id":target.block,"args":args}),
        )
        .await
}
async fn read_info(control: &mut Control, target: &Target) -> Info {
    let mut errors = Vec::new();
    let mut replies = Vec::new();
    for method in ["title", "pwd", "process", "program_status", "size"] {
        match block_call(control, target, method, json!({})).await {
            Ok(reply) => replies.push(reply),
            Err(error) => {
                errors.push(format!("{method}: {error}"));
                replies.push(Value::Null);
            }
        }
    }
    let fg = &replies[2]["foreground"];
    let child = &replies[2]["child"];
    let foreground = ["script", "argv0", "name"]
        .iter()
        .find_map(|key| text(fg, key))
        .map(|name| {
            let name = name
                .rsplit('/')
                .next()
                .unwrap_or(&name)
                .trim_start_matches('-');
            match fg["pid"].as_i64() {
                Some(pid) => format!("{name} (PID {pid})"),
                None => name.into(),
            }
        });
    let (state, records) = status(&replies[3]);
    let size = replies[4]["columns"]
        .as_u64()
        .zip(replies[4]["rows"].as_u64())
        .map(|(c, r)| format!("{c} × {r}"));
    Info {
        title: text(&replies[0], "title"),
        cwd: text(&replies[1], "pwd")
            .or_else(|| text(fg, "cwd"))
            .or_else(|| text(child, "cwd")),
        foreground,
        size,
        state,
        records,
        loaded: true,
        error: (!errors.is_empty()).then(|| errors.join("; ").chars().take(1024).collect()),
    }
}
async fn monitor_info(target: &Target, tx: &watch::Sender<Inspection>) -> Result<()> {
    let mut control = Control::connect(&target.endpoint).await?;
    control
        .call("session.attach", json!({"session_id":target.session}))
        .await?;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _=tick.tick()=>{
                let info=read_info(&mut control,target).await;
                update(tx, |s|s.info=info);
            },
            event=super::next_json(&mut control.ws)=>{event?;},
        }
    }
}

async fn monitor_preview(target: &Target, tx: &watch::Sender<Inspection>) -> Result<()> {
    let mut control = Control::connect(&target.endpoint).await?;
    control
        .call("session.attach", json!({"session_id":target.session}))
        .await?;
    let (mut data, nonce) = open_data(&mut control, target).await?;
    let mut framer = snapshot::Framer::default();
    let (mut snapshot, tail) = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(s) = framer.push(&next_binary(&mut data).await?)? {
                break Ok::<_, anyhow::Error>(s);
            }
        }
    })
    .await
    .context("Rex preview snapshot timed out")??;
    // Never send terminal query replies from this observer. VoidListener also
    // discards clipboard/title/bell effects; those belong to interactive panes.
    let mut config = Config::default();
    config.kitty_keyboard = true;
    let mut term = Term::new(config, &snapshot.size, VoidListener);
    let mut parser = Processor::new();
    snapshot.restore(&mut term, &mut parser);
    parser.advance(&mut term, &snapshot.continuation);
    let mut metadata = Metadata::new(nonce);
    apply_preview(&mut term, &mut parser, metadata.parts(&tail)?);
    publish_preview(&term, tx);
    let mut tick = tokio::time::interval(Duration::from_millis(350));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut changed = false;
    loop {
        tokio::select! {
            bytes=next_binary(&mut data)=>{
                apply_preview(&mut term,&mut parser,metadata.parts(&bytes?)?);
                changed=true;
            }
            _=tick.tick()=>{
                if parser.sync_timeout().sync_timeout().is_some_and(|deadline|deadline<=Instant::now()){
                    parser.stop_sync(&mut term);
                    changed=true;
                }
                if changed && parser.sync_timeout().sync_timeout().is_none(){
                    publish_preview(&term,tx);
                    changed=false;
                }
            }
            event=super::next_json(&mut control.ws)=>{event?;},
        }
    }
}
fn apply_preview(term: &mut Term<VoidListener>, parser: &mut Processor, parts: Vec<Output>) {
    for part in parts {
        match part {
            Output::Bytes(bytes) => parser.advance(term, &bytes),
            Output::Resize(size) => term.resize(Size {
                cols: size.cols as usize,
                rows: size.rows as usize,
            }),
            _ => {}
        }
    }
}
fn publish_preview(term: &Term<VoidListener>, tx: &watch::Sender<Inspection>) {
    const MAX_ROWS: usize = 60;
    const MAX_COLS: usize = 180;
    let rows = term.screen_lines();
    let columns = term.columns();
    let mut lines = Vec::new();
    for y in rows.saturating_sub(MAX_ROWS)..rows {
        let mut spans: Vec<Span> = Vec::new();
        let row = &term.grid()[Line(y as i32)];
        for x in 0..columns.min(MAX_COLS) {
            let cell = &row[Column(x)];
            if cell
                .flags
                .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
            {
                continue;
            }
            let style = Cell {
                fg: cell.fg,
                bg: cell.bg,
                flags: cell.flags & Flags::INVERSE,
                ..Cell::default()
            };
            let text = if cell.flags.contains(Flags::HIDDEN)
                || cell.c == alacritty_terminal::term::graphics_placeholders::PLACEHOLDER
            {
                if cell.flags.contains(Flags::WIDE_CHAR) {
                    "  ".to_owned()
                } else {
                    " ".to_owned()
                }
            } else {
                std::iter::once(cell.c)
                    .chain(cell.zerowidth().into_iter().flatten().copied().take(32))
                    .filter(|c| !c.is_control())
                    .collect()
            };
            if let Some(last) = spans.last_mut().filter(|span| span.style == style) {
                last.text.push_str(&text);
            } else {
                spans.push(Span { style, text });
            }
        }
        lines.push(spans);
    }
    let frame = Arc::new(Frame {
        columns,
        rows,
        lines,
        cropped: columns > MAX_COLS || rows > MAX_ROWS,
    });
    update(tx, |s| s.preview = Preview::Ready(frame));
}
