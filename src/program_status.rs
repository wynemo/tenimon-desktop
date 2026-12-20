// OSC 7501 parser adapted from ELYTerminal (MIT, see THIRD_PARTY_NOTICES.md).
use base64::{
    Engine,
    alphabet::STANDARD,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};

/// What a program says it is doing, OSC 7501.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    Working,
    Done,
    Blocked,
    Error,
}

/// What a blocked program waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Permission,
    Question,
    Auth,
}

/// A record, as the last report for its id left it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub state: State,
    pub kind: Option<Kind>,
    pub progress: Option<u8>,
    pub app: Option<String>,
    pub title: Option<String>,
    pub msg: Option<String>,
}

/// An OSC 7501 sequence, checked whole; an id is empty for the root record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Report(String, Record),
    /// Drops the record at the id and those under it; with no id, all.
    Clear(Option<String>),
    /// Asks which states and kinds the terminal takes.
    Query,
}

/// The answer to the query: every state and kind this terminal takes.
pub const REPLY: &str =
    "\x1b]7501;?:states=idle,working,done,blocked,error:kinds=permission,question,auth\x1b\\";

/// The spec's limits: a whole sequence, a key, an app, an id, its segments and levels.
const SEQUENCE: usize = 4096;
const KEY: usize = 16;
const APP: usize = 32;
const ID: usize = 128;
const SEGMENT: usize = 32;
const LEVELS: usize = 8;

/// Records a terminal keeps; past them, the one updated longest ago goes.
pub const RECORDS: usize = 256;

/// Standard base64, its padding optional.
pub(super) const BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// The sequence in an OSC 7501 body past `7501;`, `length` bytes from OSC through ST; none for one the spec drops, logged with why.
pub fn read(body: &[u8], length: usize) -> Option<Status> {
    parse(body, length)
        .inspect_err(|why| tracing::warn!("pty: OSC 7501 dropped: {why}"))
        .ok()
}

/// A value's bytes, as the spec allows them.
fn valued(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"_.,+/=-".contains(&byte)
}

/// An id's or an app's bytes.
fn named(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"_.+-".contains(&byte)
}

fn parse(body: &[u8], length: usize) -> Result<Status, String> {
    if length > SEQUENCE {
        return Err(format!("{length} bytes, over {SEQUENCE}"));
    }
    if body.trim_ascii() == b"?" {
        return Ok(Status::Query);
    }
    // Every pair is checked before the last of each key wins.
    let (mut state, mut id, mut kind, mut progress, mut app, mut title, mut msg) =
        (None, None, None, None, None, None, None);
    for pair in body.split(|&byte| byte == b':') {
        // A malformed pair is skipped: no `=`, no key, or a byte outside the set.
        let Some(at) = pair.iter().position(|&byte| byte == b'=') else {
            continue;
        };
        let (key, value) = (pair[..at].trim_ascii(), pair[at + 1..].trim_ascii());
        if key.is_empty()
            || !key.iter().all(u8::is_ascii_lowercase)
            || !value.iter().all(|&byte| valued(byte))
        {
            continue;
        }
        if key.len() > KEY {
            return Err(format!("a key over {KEY} bytes"));
        }
        let value = String::from_utf8(value.to_vec()).expect("ASCII");
        match key {
            b"state" => state = Some(value),
            b"id" => id = Some(self::id(&value)?),
            b"kind" => kind = Some(value),
            b"progress" => progress = Some(value),
            b"app" if value.len() > APP => return Err(format!("an app over {APP} bytes")),
            b"app" => app = Some(value),
            b"title" => title = Some(text(&value, "title", 256, 192)?),
            b"msg" => msg = Some(text(&value, "msg", 2732, 2048)?),
            _ => {}
        }
    }
    let state = match state.as_deref().ok_or("no state")? {
        "idle" => State::Idle,
        "working" => State::Working,
        "done" => State::Done,
        "blocked" => State::Blocked,
        "error" => State::Error,
        "clear" => return Ok(Status::Clear(id)),
        _ => return Err("unknown state".into()),
    };
    let kind = match (state, kind.as_deref()) {
        (State::Blocked, Some("permission")) => Some(Kind::Permission),
        (State::Blocked, Some("question")) => Some(Kind::Question),
        (State::Blocked, Some("auth")) => Some(Kind::Auth),
        _ => None,
    };
    let progress = match state {
        State::Working | State::Blocked => progress
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse::<u8>().ok())
            .filter(|&value| value <= 100),
        _ => None,
    };
    let app = app.filter(|app| !app.is_empty() && app.bytes().all(named));
    let record = Record {
        state,
        kind,
        progress,
        app,
        title,
        msg,
    };
    Ok(Status::Report(id.unwrap_or_default(), record))
}

/// An id that keeps to the spec's grammar and limits.
fn id(value: &str) -> Result<String, String> {
    let segments: Vec<&str> = value.split('/').collect();
    let fits = value.len() <= ID
        && segments.len() <= LEVELS
        && segments
            .iter()
            .all(|segment| (1..=SEGMENT).contains(&segment.len()) && segment.bytes().all(named));
    if fits {
        Ok(value.to_string())
    } else {
        Err("invalid id".into())
    }
}

/// The text a base64 value names, one line, within `encoded` and `decoded` bytes.
fn text(value: &str, key: &str, encoded: usize, decoded: usize) -> Result<String, String> {
    if value.len() > encoded {
        return Err(format!("a {key} over {encoded} bytes"));
    }
    let bytes = BASE64
        .decode(value)
        .map_err(|error| format!("{key} is no base64: {error}"))?;
    if bytes.len() > decoded {
        return Err(format!("a {key} over {decoded} bytes decoded"));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{key} is not UTF-8"))?;
    if text.chars().any(char::is_control) {
        return Err(format!("{key} holds a control character"));
    }
    Ok(text)
}

#[derive(Default)]
enum Scan {
    #[default]
    Text,
    Escape,
    Osc,
    End,
}

#[derive(Default)]
pub struct Programs {
    scan: Scan,
    body: Vec<u8>,
    entries: Vec<(String, Record, Option<i32>)>,
    reported: bool,
    commands: usize,
}

impl Programs {
    // Keep one extra byte to distinguish overflow from a valid prefix.
    pub fn feed(&mut self, bytes: &[u8], holder: impl Fn() -> (Option<i32>, Option<u32>)) -> usize {
        use Scan::*;
        let mut queries = 0;
        for &byte in bytes {
            self.scan = match (&self.scan, byte) {
                (Osc, 0x1b) => End,
                (_, 0x1b) => Escape,
                (Escape | End, b']') => {
                    self.body.clear();
                    Osc
                }
                (Escape | End, b'c') => {
                    *self = Self::default();
                    Text
                }
                (Osc, 7) | (End, b'\\') => {
                    if self.dispatch(if byte == 7 { 3 } else { 4 }, &holder) {
                        queries += 1;
                    }
                    Text
                }
                (Osc, 0x18 | 0x1a) => Text,
                (Osc, _) => {
                    if self.body.len() < SEQUENCE {
                        self.body.push(byte);
                    }
                    Osc
                }
                _ => Text,
            };
        }
        queries
    }

    fn dispatch(
        &mut self,
        overhead: usize,
        holder: &impl Fn() -> (Option<i32>, Option<u32>),
    ) -> bool {
        if let Some(body) = self.body.strip_prefix(b"7501;") {
            match read(body, self.body.len() + overhead) {
                None => return false,
                Some(Status::Query) => return true,
                Some(Status::Clear(None)) => self.entries.clear(),
                Some(Status::Clear(Some(id))) => {
                    let prefix = format!("{id}/");
                    self.entries
                        .retain(|(key, ..)| key != &id && !key.starts_with(&prefix));
                }
                Some(Status::Report(id, record)) => self.put(id, record, holder().0),
            }
            self.reported = true;
        } else if let Some(mark) = self.body.strip_prefix(b"133;") {
            match mark.split(|&b| b == b';').next() {
                Some(b"C") => self.commands = self.commands.saturating_add(1),
                Some(b"D") => self.commands = self.commands.saturating_sub(1),
                Some(b"A") => {
                    let (group, shell) = holder();
                    let at_shell = group.is_some() && group.map(|g| g as u32) == shell;
                    if at_shell {
                        self.commands = 0;
                    }
                    self.entries.retain(|(_, r, owner)| {
                        matches!(r.state, State::Done | State::Error)
                            || (!at_shell
                                && group.zip(*owner).map_or(self.commands > 0, |(a, b)| a == b))
                    });
                }
                _ => {}
            }
        } else if !self.reported
            && let Some(progress) = self.body.strip_prefix(b"9;4;")
        {
            let mut parts = progress.split(|&b| b == b';');
            let mode = parts.next().unwrap_or_default();
            let value = match parts.next() {
                None if mode == b"1" => Some(0),
                Some(v) if v.iter().all(u8::is_ascii_digit) => std::str::from_utf8(v)
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|n| n.min(100) as u8),
                _ => None,
            };
            let (state, progress) = match mode {
                b"0" => {
                    self.entries.retain(|(key, ..)| !key.is_empty());
                    return false;
                }
                b"1" | b"4" => (State::Working, value),
                b"2" => (State::Error, None),
                b"3" => (State::Working, None),
                _ => return false,
            };
            self.put(
                String::new(),
                Record {
                    state,
                    progress,
                    kind: None,
                    app: None,
                    title: None,
                    msg: None,
                },
                holder().0,
            );
        }
        false
    }

    fn put(&mut self, id: String, record: Record, group: Option<i32>) {
        self.entries.retain(|(key, ..)| key != &id);
        if self.entries.len() == RECORDS {
            self.entries.remove(0);
        }
        self.entries.push((id, record, group));
    }

    pub fn seen(&mut self) {
        self.entries
            .retain(|(_, r, _)| !matches!(r.state, State::Done | State::Error));
    }

    pub fn shown(&self) -> Option<(&str, &Record)> {
        self.entries
            .iter()
            .max_by_key(|(_, r, _)| r.priority())
            .map(|(id, r, _)| (id.as_str(), r))
    }
}

impl Record {
    pub fn priority(&self) -> u8 {
        match self.state {
            State::Blocked => 4,
            State::Error => 3,
            State::Working => 2,
            State::Done => 1,
            State::Idle => 0,
        }
    }

    pub fn label(&self) -> String {
        let state = match self.state {
            State::Blocked => match self.kind {
                Some(Kind::Permission) => "Permission",
                Some(Kind::Question) => "Question",
                Some(Kind::Auth) => "Auth",
                None => "Blocked",
            },
            State::Error => "Error",
            State::Working => "Working",
            State::Done => "Done",
            State::Idle => "Idle",
        };
        let state = crate::tr(state);
        match self.progress {
            Some(p) => format!("{state} {p}%"),
            None => state.to_owned(),
        }
    }
}
