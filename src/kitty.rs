//! Static Kitty graphics over direct APC data transmission. No filesystem access.
use super::{Listener, Processor, Term};
use alacritty_terminal::{
    grid::Dimensions,
    index::{Column, Line},
    term::graphics_placeholders::Placeholder,
    vte::ansi::Handler,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use tenimon::screen_share::replay::{ReplayStore, SLOTS};
use std::{
    collections::{BTreeMap, VecDeque},
    io::Read,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

const MAX_BYTES: usize = 64 * 1024 * 1024;
const CACHE_BYTES: usize = 128 * 1024 * 1024;
const MAX_PLACEMENTS: usize = 1024;
type Controls = BTreeMap<u8, i64>;
type Decoded = Result<image::RgbaImage, &'static str>;

enum Action {
    Text(Vec<u8>),
    Command(Vec<u8>),
    Abort,
    CellSizeQuery,
    PixelSizeQuery,
    CellCountQuery,
    CanvasQuery,
}
struct Transfer {
    controls: Controls,
    data: Vec<u8>,
}
struct Pending {
    controls: Controls,
    encoded_bytes: usize,
}
struct Decoder {
    jobs: mpsc::SyncSender<(Vec<u8>, Controls)>,
    results: mpsc::Receiver<Result<Picture, &'static str>>,
}
pub struct Picture {
    pub width: u32,
    pub height: u32,
    #[cfg(not(target_os = "linux"))]
    pub render: Arc<gpui::RenderImage>,
    #[cfg(target_os = "linux")]
    rgba: image::RgbaImage,
    #[cfg(target_os = "linux")]
    texture: std::sync::OnceLock<eframe::egui::TextureHandle>,
}
impl Picture {
    fn new(rgba: image::RgbaImage) -> Self {
        #[cfg(not(target_os = "linux"))]
        let rgba = {
            let mut bgra = rgba;
            for pixel in bgra.pixels_mut() {
                pixel.0.swap(0, 2);
            }
            bgra
        };
        Self::from_native(rgba)
    }
    // Native pixels are BGRA on GPUI and RGBA on Linux. Composition and replay
    // keep this order, so only newly decoded wire pixels need conversion.
    fn from_native(pixels: image::RgbaImage) -> Self {
        Self {
            width: pixels.width(),
            height: pixels.height(),
            #[cfg(not(target_os = "linux"))]
            render: Arc::new(gpui::RenderImage::new(vec![image::Frame::new(pixels)])),
            #[cfg(target_os = "linux")]
            rgba: pixels,
            #[cfg(target_os = "linux")]
            texture: Default::default(),
        }
    }
    fn pixels(&self) -> &[u8] {
        #[cfg(not(target_os = "linux"))]
        {
            self.render.as_bytes(0).expect("Kitty picture has one frame")
        }
        #[cfg(target_os = "linux")]
        {
            self.rgba.as_raw()
        }
    }
    fn copy_region(&self, x: u32, y: u32, w: u32, h: u32) -> image::RgbaImage {
        let stride = self.width as usize * 4;
        let row_bytes = w as usize * 4;
        let source = self.pixels();
        let mut pixels = Vec::with_capacity(row_bytes * h as usize);
        if x == 0 && w == self.width {
            let start = y as usize * stride;
            pixels.extend_from_slice(&source[start..start + h as usize * stride]);
        } else {
            for row in y as usize..(y + h) as usize {
                let start = row * stride + x as usize * 4;
                pixels.extend_from_slice(&source[start..start + row_bytes]);
            }
        }
        image::RgbaImage::from_raw(w, h, pixels).expect("Kitty region has packed pixels")
    }
    fn cache_bytes(&self) -> usize {
        // GPUI's render image also owns the CPU baseline; do not charge it twice.
        self.width as usize * self.height as usize * 4
    }
    #[cfg(target_os = "linux")]
    pub fn texture(&self, cx: &eframe::egui::Context) -> eframe::egui::TextureId {
        self.texture
            .get_or_init(|| {
                cx.load_texture(
                    "kitty-image",
                    eframe::egui::ColorImage::from_rgba_unmultiplied(
                        [self.width as usize, self.height as usize],
                        self.rgba.as_raw(),
                    ),
                    eframe::egui::TextureOptions::LINEAR,
                )
            })
            .id()
    }
}
#[derive(Clone, Copy)]
struct Canvas {
    width: u32,
    height: u32,
    x: u32,
    y: u32,
}
struct CanvasImage {
    canvas: Canvas,
    picture: Arc<Picture>,
}
struct Placement {
    anchor: u64,
    image: u32,
    id: u32,
    cols: u32,
    rows: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    dx: u32,
    dy: u32,
    z: i32,
    canvas: Option<Canvas>,
}
/// A prototype for pictures addressed by grid cells, independent of cursor
/// anchors. The size in cells is fixed when the prototype is created.
struct VirtualPlacement {
    image: u32,
    id: u32,
    screen: usize,
    epoch: u64,
    cols: u32,
    rows: u32,
    z: i32,
}
pub struct Draw<'a> {
    pub picture: &'a Picture,
    /// Left, top, right, and bottom in logical pixels relative to the viewport.
    pub edges: [f64; 4],
    /// Normalized source rectangle.
    pub uv: [f32; 4],
    pub z: i32,
}
#[derive(Default)]
struct Reception {
    // Successful upload decodes, not video frames.
    tiles: [u64; 3], // RGB/RGBA, PNG, JPEG.
    jpeg_bytes: u64,
    recent: [Option<Instant>; 3],
    last: Option<(usize, u32, u32)>,
    // Placements that reused cached pixels instead of transferring another
    // payload. They carry no format, so they must not count as RGB/RGBA.
    replays: u64,
    // Every successful a=p placement, including the first one for a fresh
    // upload. This is a layout figure, not a measure of moved tiles.
    placements: u64,
}

pub struct Graphics {
    pub enabled: bool,
    pub image_codec: tenimon::screen_share::ImageCodec,
    reception: Reception,
    repaint: Arc<super::Repaint>,
    anonymous: std::collections::BTreeSet<u32>,
    state: u8,
    apc: Vec<u8>,
    size_query: Vec<u8>,
    overflow: bool,
    actions: VecDeque<Action>,
    transfer: Option<Transfer>,
    pending: Option<Pending>,
    decoder: Option<Decoder>,
    resume_sync: bool,
    images: BTreeMap<u32, Arc<Picture>>,
    canvas_images: BTreeMap<u32, CanvasImage>,
    delta_images: std::collections::BTreeSet<u32>,
    // Native channel order, matching Picture::pixels (including residuals).
    replay_images: ReplayStore<image::RgbaImage>,
    replay_pending: BTreeMap<u32, u16>,
    placements: Vec<Placement>,
    virtual_placements: Vec<VirtualPlacement>,
    next_image: u32,
    next_anchor: u64,
    pub cell: [f32; 2],
    pub pixels: [u16; 2],
    scale: f32,
}
impl Graphics {
    pub fn new(enabled: bool, repaint: Arc<super::Repaint>) -> Self {
        Self {
            enabled,
            image_codec: Default::default(),
            reception: Reception::default(),
            repaint,
            anonymous: Default::default(),
            state: 0,
            apc: Vec::new(),
            size_query: Vec::new(),
            overflow: false,
            actions: VecDeque::new(),
            transfer: None,
            pending: None,
            decoder: None,
            resume_sync: false,
            images: BTreeMap::new(),
            canvas_images: BTreeMap::new(),
            delta_images: Default::default(),
            replay_images: ReplayStore::new(),
            replay_pending: BTreeMap::new(),
            placements: Vec::new(),
            virtual_placements: Vec::new(),
            next_image: 0x80000000,
            next_anchor: 1,
            cell: [8., 20.],
            pixels: [0, 0],
            scale: 1.,
        }
    }
    pub fn set_cell(&mut self, cell: [f32; 2], scale: f32, cols: usize, rows: usize) -> bool {
        self.cell = cell;
        self.scale = scale.max(1.);
        let pixels = [
            (cell[0] * self.scale * cols as f32)
                .round()
                .clamp(1., u16::MAX as f32) as u16,
            (cell[1] * self.scale * rows as f32)
                .round()
                .clamp(1., u16::MAX as f32) as u16,
        ];
        let changed = pixels != self.pixels;
        self.pixels = pixels;
        changed
    }
    pub fn pixel_scale(&self) -> f32 {
        self.scale
    }
    pub fn cell_pixels(&self) -> [u16; 2] {
        self.cell
            .map(|v| (v * self.scale).round().clamp(1., u16::MAX as f32) as u16)
    }
    #[cfg(not(target_os = "linux"))]
    pub fn render_images(&self) -> impl Iterator<Item = Arc<gpui::RenderImage>> + '_ {
        self.images.values().map(|picture| picture.render.clone())
    }
    #[cfg(windows)]
    pub fn end_stream(&mut self) {
        self.state = 0;
        self.apc.clear();
        self.size_query.clear();
        self.transfer = None;
        self.resume_sync = false;
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some() || !self.actions.is_empty()
    }
    /// Preserve VT strings and byte order; APCs can span arbitrary PTY reads.
    pub fn feed(&mut self, input: &[u8]) {
        let mut text = Vec::new();
        for &b in input {
            match self.state {
                0 => {
                    if b == 0x1b {
                        self.state = 1;
                    } else {
                        text.push(b);
                    }
                }
                1 => {
                    if b == b'_' {
                        if !text.is_empty() {
                            self.actions
                                .push_back(Action::Text(std::mem::take(&mut text)));
                        }
                        self.apc.clear();
                        self.overflow = false;
                        self.state = 4;
                    } else if b == b'[' {
                        self.size_query.extend_from_slice(b"\x1b[");
                        self.state = 6;
                    } else if b == 0x1b {
                        text.push(0x1b);
                    } else {
                        text.extend_from_slice(&[0x1b, b]);
                        self.state = match b {
                            b']' => 2,
                            b'P' | b'X' | b'^' => 7,
                            b'[' => 6,
                            _ => 0,
                        };
                    }
                }
                2 | 7 => {
                    text.push(b);
                    if b == 0x1b {
                        self.state += 1;
                    } else if b == 0x18 || b == 0x1a || (b == 7 && self.state == 2) {
                        self.state = 0;
                    }
                }
                3 | 8 => {
                    text.push(b);
                    self.state = if b == b'\\' || b == 0x18 || b == 0x1a {
                        0
                    } else if b == 0x1b {
                        self.state
                    } else {
                        self.state - 1
                    };
                }
                4 => {
                    if b == 0x1b {
                        self.state = 5;
                    } else if b == 0x18 || b == 0x1a {
                        self.state = 0;
                        self.actions.push_back(Action::Abort);
                    } else if self.apc.len() < 8192 {
                        self.apc.push(b);
                    } else {
                        self.overflow = true;
                    }
                }
                5 => {
                    if b == b'\\' {
                        if !self.overflow && self.apc.first() == Some(&b'G') {
                            self.actions
                                .push_back(Action::Command(std::mem::take(&mut self.apc)));
                        } else {
                            self.actions.push_back(Action::Abort);
                        }
                        self.state = 0;
                    } else {
                        self.actions.push_back(Action::Abort);
                        if b == b'_' {
                            self.apc.clear();
                            self.overflow = false;
                            self.state = 4;
                        } else {
                            self.state = 10;
                        }
                    }
                }
                10 => {
                    if b == 0x1b {
                        self.state = 11;
                    } else if matches!(b, 0x18 | 0x1a) {
                        self.state = 0;
                    }
                }
                11 => {
                    if b == b'\\' {
                        self.state = 0;
                    } else if b == b'_' {
                        self.apc.clear();
                        self.overflow = false;
                        self.state = 4;
                    } else if b != 0x1b {
                        self.state = 10;
                    }
                }
                6 => {
                    // Handle pixel-area and cell-size queries in graphics stream order.
                    // Keep the short prefix
                    // across PTY reads and dispatch the query in stream order.
                    self.size_query.push(b);
                    if matches!(
                        self.size_query.as_slice(),
                        b"\x1b[16t" | b"\x1b[14t" | b"\x1b[18t" | b"\x1b[?9002$p"
                    ) {
                        if !text.is_empty() {
                            self.actions
                                .push_back(Action::Text(std::mem::take(&mut text)));
                        }
                        self.actions.push_back(if self.size_query == b"\x1b[16t" {
                            Action::CellSizeQuery
                        } else if self.size_query == b"\x1b[14t" {
                            Action::PixelSizeQuery
                        } else if self.size_query == b"\x1b[18t" {
                            Action::CellCountQuery
                        } else {
                            Action::CanvasQuery
                        });
                        self.size_query.clear();
                        self.state = 0;
                    } else if !b"\x1b[16t".starts_with(&self.size_query)
                        && !b"\x1b[14t".starts_with(&self.size_query)
                        && !b"\x1b[18t".starts_with(&self.size_query)
                        && !b"\x1b[?9002$p".starts_with(&self.size_query)
                    {
                        if b == 0x1b {
                            self.size_query.pop();
                            self.state = 1;
                        } else if (0x40..=0x7e).contains(&b) || b == 0x18 || b == 0x1a {
                            self.state = 0;
                        } else {
                            self.state = 9;
                        }
                        text.append(&mut self.size_query);
                    }
                }
                9 => {
                    if b != 0x1b {
                        text.push(b);
                    }
                    if b == 0x1b {
                        self.state = 1;
                    } else if (0x40..=0x7e).contains(&b) || b == 0x18 || b == 0x1a {
                        self.state = 0;
                    }
                }
                _ => unreachable!(),
            }
        }
        if !text.is_empty() {
            self.actions.push_back(Action::Text(text));
        }
    }
    pub fn advance(&mut self, parser: &mut Processor, term: &mut Term<Listener>) {
        let started = Instant::now();
        if let Some(pending) = self.pending.take() {
            match self.decoder.as_ref().unwrap().results.try_recv() {
                Ok(result) => self.finish(pending.controls, result, Some(pending.encoded_bytes), term),
                Err(mpsc::TryRecvError::Empty) => {
                    self.pending = Some(pending);
                    return;
                }
                Err(_) => reply(term, &pending.controls, "EIO:decoder stopped"),
            }
        }
        if self.resume_sync {
            parser.advance(term, b"\x1b[?2026h");
            self.resume_sync = false;
        }
        while !self.actions.is_empty() {
            if started.elapsed() >= Duration::from_millis(4) {
                self.repaint
                    .store(true, std::sync::atomic::Ordering::Release);
                super::wake_ui();
                return;
            }
            let action = self.actions.pop_front().unwrap();
            match action {
                Action::Text(bytes) => parser.advance(term, &bytes),
                Action::Abort => self.transfer = None,
                Action::CanvasQuery => {
                    // Send the codec before canvas readiness can trigger the first frame.
                    term.graphics_reply(format!(
                        "\x1b[?9007;{}$y",
                        if self.enabled { 1 } else { 0 }
                    ));
                    term.graphics_reply(format!(
                        "\x1b[?9010;{}$y",
                        if self.enabled { 1 } else { 0 }
                    ));
                    term.graphics_reply(format!(
                        "\x1b[?9011;{}$y",
                        if self.enabled { 1 } else { 0 }
                    ));
                    term.graphics_reply(format!(
                        "\x1b[?9012;{}$y",
                        if self.enabled && self.image_codec != tenimon::screen_share::ImageCodec::Rgb { 1 } else { 0 }
                    ));
                    if self.enabled {
                        term.graphics_reply(format!("\x1b[?9013;{}t", self.image_codec.code()));
                    }
                    term.graphics_reply(format!(
                        "\x1b[?9002;{}$y",
                        if self.enabled { 1 } else { 0 }
                    ));
                }
                Action::CellCountQuery => {
                    term.graphics_reply(format!(
                        "\x1b[8;{};{}t",
                        term.screen_lines(),
                        term.columns()
                    ));
                }
                Action::PixelSizeQuery => {
                    let [width, height] = self.pixels;
                    term.graphics_reply(format!("\x1b[4;{height};{width}t"));
                }
                Action::CellSizeQuery => {
                    let [width, height] = self.cell_pixels();
                    term.graphics_reply(format!("\x1b[6;{height};{width}t"));
                }
                Action::Command(bytes) => {
                    // APCs are dispatched outside VTE. Its synchronized-update
                    // buffer must first apply all preceding cursor movements,
                    // scrolling and clears, or an image uses the previous frame's
                    // cursor. Resume buffering only after the command completes.
                    let synchronized = parser.sync_timeout().sync_timeout().is_some();
                    if synchronized {
                        tracing::debug!(target: "tenimon::graphics",
                            buffered_bytes = parser.sync_bytes_count(),
                            "Apply synchronized VT output before Kitty command");
                        parser.stop_sync(term);
                    }
                    self.command(&bytes[1..], term);
                    if synchronized {
                        if self.pending.is_some() {
                            self.resume_sync = true;
                        } else {
                            parser.advance(term, b"\x1b[?2026h");
                        }
                    }
                }
            }
            if self.pending.is_some() {
                break;
            }
        }
        self.placements
            .retain(|p| term.has_graphics_anchor(p.anchor));
        self.prune_virtual_placements(term);
        // Anonymous images have no future addressable uses.
        self.images.retain(|id, _| {
            !self.anonymous.contains(id) || self.placements.iter().any(|p| p.image == *id)
        });
        self.anonymous.retain(|id| self.images.contains_key(id));
        // Terminal resize drops anchors before the sender can re-place tiles.
        // Keep addressable canvas baselines across that gap: subsequent uploads
        // may contain only a patch or residual, and layout-only commands still
        // need the accumulated tile. Explicit deletion and cache eviction remove
        // baselines together with their images.
        self.canvas_images.retain(|id, _| self.images.contains_key(id));
        self.delta_images.retain(|id| self.images.contains_key(id));
        self.replay_pending.retain(|id, _| self.images.contains_key(id));
    }
    fn prune_virtual_placements(&mut self, term: &Term<Listener>) {
        let epochs = term.graphics_screen_epochs();
        self.virtual_placements.retain(|p| p.epoch == epochs[p.screen]);
    }

    fn command(&mut self, bytes: &[u8], term: &mut Term<Listener>) {
        self.prune_virtual_placements(term);
        let (header, payload) = bytes.split_once_byte(b';');
        let Ok(mut c) = controls(header) else {
            self.transfer = None;
            return;
        };
        if !self.enabled {
            return;
        }
        if get(&c, b'm', 0) > 1 || get(&c, b'q', 0) > 2 || get(&c, b'C', 0) > 1 {
            self.transfer = None;
            reply(term, &c, "EINVAL:control value");
            return;
        }
        let action = get(&c, b'a', b't' as i64) as u8;
        if action == b'c' {
            self.replay_images.clear();
            self.replay_pending.clear();
            return;
        }
        if action == b'r' {
            let token = get(&c, b'K', 0);
            if !(1..=i64::from(SLOTS)).contains(&token) || get(&c, b'i', 0) == 0 {
                reply(term, &c, "EINVAL:replay reference");
                return;
            }
            let Some(pixels) = self.replay_images.get(token as u16).cloned() else {
                reply(term, &c, "ENOENT:replay reference");
                return;
            };
            self.reception.replays = self.reception.replays.saturating_add(1);
            // Replayed pixels are absolute, even if the original upload used a
            // temporal residual. Restore them through the normal canvas path.
            c.insert(b'a', i64::from(b't'));
            c.insert(b'f', 32);
            c.remove(&b'K');
            c.remove(&b'J');
            self.finish(c, Ok(Picture::from_native(pixels)), None, term);
            return;
        }
        if action == b'd' {
            self.delete(&c, term);
            return;
        }
        if action == b'p' {
            let result = self.place(&c, term);
            if result.is_ok() {
                self.reception.placements = self.reception.placements.saturating_add(1);
            }
            reply(term, &c, result.err().unwrap_or("OK"));
            return;
        }
        if !matches!(action, b't' | b'T' | b'q') {
            reply(term, &c, "ENOTSUP:static images only");
            return;
        }
        if let Some(mut transfer) = self.transfer.take() {
            if c.keys().any(|key| !matches!(key, b'm' | b'q')) {
                reply(term, &transfer.controls, "EINVAL:interrupted transfer");
                return;
            }
            if let Some(q) = c.get(&b'q') {
                transfer.controls.insert(b'q', *q);
            }
            let more = get(&c, b'm', 0);
            c = transfer.controls;
            c.insert(b'm', more);
            self.transfer = Some(Transfer {
                controls: c.clone(),
                data: std::mem::take(&mut transfer.data),
            });
        }
        let medium = get(&c, b't', b'd' as i64);
        if medium != b'd' as i64 {
            self.transfer = None;
            reply(term, &c, "ENOTSUP:use direct transmission t=d");
            return;
        }
        let format = get(&c, b'f', 32);
        if !matches!(format, 24 | 32 | 100 | 101)
            || get(&c, b'U', 0) > 1
            || (get(&c, b'U', 0) == 1
                && (get(&c, b'a', b't' as i64) != b'T' as i64 || get(&c, b'i', 0) == 0))
            || c.contains_key(&b'P')
            || c.contains_key(&b'I')
        {
            self.transfer = None;
            reply(term, &c, "ENOTSUP:unsupported format or placement");
            return;
        }
        let mut data = self.transfer.take().map(|t| t.data).unwrap_or_default();
        if payload.len() > 4096 || data.len().saturating_add(payload.len() * 3 / 4) > MAX_BYTES {
            reply(term, &c, "E2BIG:image data limit");
            return;
        }
        let Ok(chunk) = STANDARD.decode(payload) else {
            reply(term, &c, "EINVAL:invalid base64");
            return;
        };
        data.extend_from_slice(&chunk);
        if get(&c, b'm', 0) == 1 {
            self.transfer = Some(Transfer { controls: c, data });
            return;
        }
        let encoded_bytes = data.len();
        // Small raw-color tiles are cheap enough to consume in the current
        // bounded UI slice. Avoid one UI wake/frame per tile during a refresh.
        let pixels = (get(&c, b's', 0) as u64).saturating_mul(get(&c, b'v', 0) as u64);
        if matches!(get(&c, b'f', 32), 24 | 32)
            && (1..=131072).contains(&pixels)
            && data.len() <= 512 * 1024
        {
            let image = decode(data, &c).map(Picture::new);
            self.finish(c, image, Some(encoded_bytes), term);
            return;
        }
        // One persistent decoder per pane, with one in-flight image. Preserve
        // VT/image ordering without creating a new OS thread for every tile.
        if self.decoder.is_none() {
            let (jobs, work) = mpsc::sync_channel::<(Vec<u8>, Controls)>(1);
            let (done, results) = mpsc::sync_channel(1);
            let repaint = self.repaint.clone();
            std::thread::spawn(move || {
                while let Ok((data, options)) = work.recv() {
                    if done.send(decode(data, &options).map(Picture::new)).is_err() {
                        break;
                    }
                    repaint.store(true, std::sync::atomic::Ordering::Release);
                    super::wake_ui();
                }
            });
            self.decoder = Some(Decoder { jobs, results });
        }
        if self
            .decoder
            .as_ref()
            .unwrap()
            .jobs
            .send((data, c.clone()))
            .is_err()
        {
            reply(term, &c, "EIO:decoder stopped");
            return;
        }
        self.pending = Some(Pending { controls: c, encoded_bytes });
    }

    fn finish(
        &mut self,
        mut c: Controls,
        result: Result<Picture, &'static str>,
        encoded_bytes: Option<usize>,
        term: &mut Term<Listener>,
    ) {
        let picture = match result {
            Ok(image) => image,
            Err(error) => {
                reply(term, &c, error);
                return;
            }
        };
        if get(&c, b'a', b't' as i64) == b'q' as i64 {
            reply(term, &c, "OK");
            return;
        }
        let original_id = get(&c, b'i', 0) as u32;
        let replay_token = get(&c, b'K', 0);
        if c.contains_key(&b'K') && (!(1..=i64::from(SLOTS)).contains(&replay_token) || original_id == 0) {
            reply(term, &c, "EINVAL:replay slot");
            return;
        }
        let delta = get(&c, b'J', 0);
        if delta != 0 && (delta != 1 || get(&c, b'f', 32) != 24
            || !self.canvas_images.contains_key(&original_id))
        {
            reply(term, &c, "EINVAL:missing canvas delta baseline");
            return;
        }
        let id = if original_id == 0 {
            while self.images.contains_key(&self.next_image) {
                self.next_image = self.next_image.wrapping_add(1).max(0x80000000);
            }
            let id = self.next_image;
            self.next_image = self.next_image.wrapping_add(1).max(0x80000000);
            id
        } else {
            original_id
        };
        // Replacing pixels at the same dimensions preserves existing placements.
        // In particular, a=t updates during screen sharing must not erase anchors.
        let same_size = self
            .images
            .get(&id)
            .is_some_and(|old| old.width == picture.width && old.height == picture.height);
        if same_size || self.canvas_images.contains_key(&id) {
            self.images.remove(&id);
        } else {
            self.remove_image(id, term);
        }
        let bytes = picture.cache_bytes();
        while self.cache_size() + bytes > CACHE_BYTES || self.images.len() >= 256 {
            let Some(old) = self.images.keys().next().copied() else {
                break;
            };
            self.remove_image(old, term);
        }
        // Cache replay does not decode or transfer another image payload.
        if let Some(encoded_bytes) = encoded_bytes {
            let format = match get(&c, b'f', 32) { 101 => 2, 100 => 1, _ => 0 };
            self.reception.tiles[format] = self.reception.tiles[format].saturating_add(1);
            self.reception.recent[format] = Some(Instant::now());
            self.reception.last = Some((format, picture.width, picture.height));
            if format == 2 {
                self.reception.jpeg_bytes = self.reception.jpeg_bytes.saturating_add(encoded_bytes as u64);
            }
        }
        self.images.insert(id, Arc::new(picture));
        if replay_token > 0 {
            self.replay_pending.insert(id, replay_token as u16);
        } else {
            self.replay_pending.remove(&id);
        }
        if delta == 1 {
            self.delta_images.insert(id);
        } else {
            self.delta_images.remove(&id);
        }
        if original_id == 0 {
            self.anonymous.insert(id);
        }
        if get(&c, b'a', b't' as i64) == b'T' as i64 {
            c.insert(b'i', id as i64);
            let result = self.place(&c, term);
            c.insert(b'i', original_id as i64);
            reply(term, &c, result.err().unwrap_or("OK"));
        } else {
            reply(term, &c, "OK");
        }
    }
    pub fn connection_rows(&self) -> Vec<(&'static str, String)> {
        let names = ["RGB/RGBA", "PNG", "JPEG"];
        let recent: Vec<_> = self.reception.recent.iter().enumerate()
            .filter(|(_, time)| time.is_some_and(|time| time.elapsed() < Duration::from_secs(5)))
            .map(|(index, _)| names[index]).collect();
        let mode = if recent.is_empty() {
            self.reception.last.map_or_else(|| super::tr("No images received").to_owned(),
                |(format, _, _)| format!("{} · {} {}", super::tr("Idle"), super::tr("Last image"), names[format]))
        } else { recent.join(" + ") };
        let mut rows = vec![
            ("Kitty graphics", super::tr(if self.enabled { "Enabled" } else { "Unavailable" }).to_owned()),
            ("Image encoding (5 s)", mode),
            ("JPEG tiles decoded", self.reception.tiles[2].to_string()),
            ("JPEG payload received", super::connection_info::bytes(self.reception.jpeg_bytes)),
            ("RGB/RGBA tiles decoded", self.reception.tiles[0].to_string()),
            ("PNG tiles decoded", self.reception.tiles[1].to_string()),
            ("Cache replays applied", self.reception.replays.to_string()),
            ("Tile placements", self.reception.placements.to_string()),
            ("Image cache", super::connection_info::bytes(self.cache_size() as u64)),
        ];
        if let Some((_, w, h)) = self.reception.last {
            rows.push(("Last tile size", format!("{w} × {h} px")));
        }
        if let Some(canvas) = self.placements.iter().rev().find_map(|placement| placement.canvas) {
            rows.push(("Canvas size", format!("{} × {} px", canvas.width, canvas.height)));
        }
        rows
    }

    fn cache_size(&self) -> usize {
        self.images
            .values()
            .map(|i| i.cache_bytes())
            .sum::<usize>()
            + self.canvas_images.iter().filter(|(id, base)| {
                self.images.get(id).is_none_or(|current| !Arc::ptr_eq(current, &base.picture))
            }).map(|(_, base)| base.picture.cache_bytes()).sum::<usize>()
    }
    fn remove_image(&mut self, id: u32, term: &mut Term<Listener>) {
        self.placements.retain(|p| {
            if p.image == id {
                term.remove_graphics_anchor(p.anchor);
                false
            } else {
                true
            }
        });
        self.virtual_placements.retain(|p| p.image != id);
        self.images.remove(&id);
        self.canvas_images.remove(&id);
        self.delta_images.remove(&id);
        self.replay_pending.remove(&id);
        self.anonymous.remove(&id);
    }
    fn place(&mut self, c: &Controls, term: &mut Term<Listener>) -> Result<(), &'static str> {
        if get(c, b'U', 0) > 1 || c.contains_key(&b'P') || c.contains_key(&b'I') {
            return Err("ENOTSUP:placement mode");
        }
        if get(c, b'U', 0) == 1 {
            return self.place_virtual(c, term);
        }
        let id = get(c, b'i', 0) as u32;
        let image = self.images.get(&id).ok_or("ENOENT:unknown image")?;
        let x = get(c, b'x', 0) as u32;
        let y = get(c, b'y', 0) as u32;
        if x >= image.width || y >= image.height {
            return Err("EINVAL:source rectangle");
        }
        let mut w = (get(c, b'w', (image.width - x) as i64) as u32).min(image.width - x);
        let mut h = (get(c, b'h', (image.height - y) as i64) as u32).min(image.height - y);
        if w == 0 || h == 0 {
            return Err("EINVAL:empty source");
        }
        let cols = get(c, b'c', 0) as u32;
        let rows = get(c, b'r', 0) as u32;
        let dx = get(c, b'X', 0) as u32;
        let dy = get(c, b'Y', 0) as u32;
        if cols > 65535
            || rows > 65535
            || dx as f32 / self.scale >= self.cell[0]
            || dy as f32 / self.scale >= self.cell[1]
        {
            return Err("EINVAL:placement dimensions");
        }
        let mut canvas = if [b'D', b'E', b'N', b'O']
            .iter()
            .any(|key| c.contains_key(key))
        {
            if ![b'D', b'E', b'N', b'O']
                .iter()
                .all(|key| c.contains_key(key))
            {
                return Err("EINVAL:incomplete canvas");
            }
            let (width, height, mut cx, mut cy) = (
                get(c, b'D', 0) as u32,
                get(c, b'E', 0) as u32,
                get(c, b'N', 0) as u32,
                get(c, b'O', 0) as u32,
            );
            if let Some(base) = self.canvas_images.get(&id) {
                if Arc::ptr_eq(image, &base.picture)
                    && width == base.canvas.width && height == base.canvas.height
                {
                    cx = base.canvas.x;
                    cy = base.canvas.y;
                }
            }
            if width == 0
                || height == 0
                || width > 65535
                || height > 65535
                || x != 0
                || y != 0
                || cols == 0
                || rows == 0
                || get(c, b'C', 0) != 1
                || u64::from(cx) + u64::from(w) > u64::from(width)
                || u64::from(cy) + u64::from(h) > u64::from(height)
            {
                return Err("EINVAL:canvas dimensions");
            }
            Some(Canvas {
                width,
                height,
                x: cx,
                y: cy,
            })
        } else {
            None
        };
        let pid = get(c, b'p', 0) as u32;
        let delta = self.delta_images.contains(&id);
        if delta && (canvas.is_none() || pid != 1 || w != image.width || h != image.height) {
            return Err("EINVAL:canvas delta placement");
        }
        // A screen-sharing image ID denotes a persistent source tile. New
        // D/E/N/O images may cover only a small rectangle inside that tile;
        // preserve the remaining pixels instead of replacing them with a hole.
        if let Some(patch) = canvas.filter(|_| pid == 1 && w == image.width && h == image.height) {
            let incoming = self.images.get(&id).unwrap().clone();
            let mut picture = incoming.clone();
            let mut restored = false;
            if let Some(base) = self.canvas_images.get(&id) {
                if Arc::ptr_eq(&incoming, &base.picture) {
                    // Layout-only replay uses the sender's last patch origin,
                    // while our image contains the whole accumulated tile.
                    canvas = Some(base.canvas);
                    w = base.picture.width;
                    h = base.picture.height;
                } else if patch.width == base.canvas.width && patch.height == base.canvas.height
                    && patch.x >= base.canvas.x && patch.y >= base.canvas.y
                    && u64::from(patch.x) + u64::from(w) <= u64::from(base.canvas.x) + u64::from(base.picture.width)
                    && u64::from(patch.y) + u64::from(h) <= u64::from(base.canvas.y) + u64::from(base.picture.height)
                {
                    let mut pixels = base.picture.copy_region(
                        0, 0, base.picture.width, base.picture.height,
                    );
                    let dx = (patch.x - base.canvas.x) as usize;
                    let dy = (patch.y - base.canvas.y) as usize;
                    let stride = base.picture.width as usize * 4;
                    let target: &mut [u8] = pixels.as_mut();
                    for row in 0..h as usize {
                        let from = row * incoming.width as usize * 4;
                        let to = (dy + row) * stride + dx * 4;
                        let destination = &mut target[to..to + w as usize * 4];
                        let source = &incoming.pixels()[from..from + w as usize * 4];
                        if delta {
                            for (old, residual) in destination.chunks_exact_mut(4).zip(source.chunks_exact(4)) {
                                for channel in 0..3 {
                                    old[channel] = old[channel].wrapping_add(residual[channel]);
                                }
                                old[3] = 255;
                            }
                        } else {
                            destination.copy_from_slice(source);
                        }
                    }
                    picture = Arc::new(Picture::from_native(pixels));
                    canvas = Some(base.canvas);
                    w = picture.width;
                    h = picture.height;
                    restored = true;
                }
            }
            if delta && !restored {
                return Err("EINVAL:canvas delta outside baseline");
            }
            if let Some(token) = self.replay_pending.remove(&id) {
                // Cache reconstructed absolute patch pixels, not residuals or
                // the whole accumulated tile. Sender and viewer charge RGBA
                // bytes identically and insert in stream order.
                let origin = canvas.unwrap();
                let pixels = picture.copy_region(
                    patch.x - origin.x, patch.y - origin.y,
                    incoming.width, incoming.height,
                );
                self.replay_images.insert(token, incoming.width as usize, incoming.height as usize, pixels);
            }
            self.images.insert(id, picture.clone());
            self.canvas_images.insert(id, CanvasImage { canvas: canvas.unwrap(), picture });
            self.delta_images.remove(&id);
        } else {
            self.canvas_images.remove(&id);
            self.replay_pending.remove(&id);
        }
        self.placements.retain(|p| {
            if p.image == id && pid != 0 && p.id == pid {
                term.remove_graphics_anchor(p.anchor);
                false
            } else {
                true
            }
        });
        if pid != 0 {
            let screen = term.graphics_screen();
            self.virtual_placements.retain(|p| !(p.image == id && p.id == pid && p.screen == screen));
        }
        if self.placements.len() + self.virtual_placements.len() >= MAX_PLACEMENTS {
            return Err("ENOSPC:placement limit");
        }
        let anchor = self.next_anchor;
        self.next_anchor = self.next_anchor.wrapping_add(1);
        let placement = Placement {
            anchor,
            image: id,
            id: pid,
            cols,
            rows,
            x,
            y,
            w,
            h,
            dx,
            dy,
            z: get(c, b'z', 0) as i32,
            canvas,
        };
        let [width, height] = self.extent(&placement);
        tracing::debug!(target: "tenimon::graphics", image = id, placement = pid,
            row = term.grid().cursor.point.line.0, column = term.grid().cursor.point.column.0,
            cols, rows, width, height, cursor_policy = get(c, b'C', 0),
            cell_width = self.cell[0], cell_height = self.cell[1], scale = self.scale,
            "Place Kitty image");
        term.graphics_anchors
            .insert(anchor, term.grid().cursor.point);
        if get(c, b'C', 0) == 0 {
            let column = term.grid().cursor.point.column.0;
            let row_count = ((height + dy as f32 / self.scale) / self.cell[1]).ceil() as usize;
            // linefeed honors the terminal scrolling region and updates anchors.
            for _ in 1..row_count.min(65535) {
                term.linefeed();
            }
            term.goto_col(
                (column + ((width + dx as f32 / self.scale) / self.cell[0]).ceil() as usize)
                    .min(term.columns() - 1),
            );
        }
        self.placements.push(placement);
        Ok(())
    }
    fn place_virtual(&mut self, c: &Controls, term: &mut Term<Listener>) -> Result<(), &'static str> {
        let id = get(c, b'i', 0) as u32;
        let pid = get(c, b'p', 0) as u32;
        if id == 0 {
            return Err("EINVAL:virtual placement requires image ID");
        }
        if [b'D', b'E', b'N', b'O'].iter().any(|k| c.contains_key(k))
            || self.delta_images.contains(&id)
            || self.replay_pending.contains_key(&id)
        {
            return Err("ENOTSUP:virtual canvas placement");
        }
        let image = self.images.get(&id).ok_or("ENOENT:unknown image")?;
        // ratatui-image omits c/r and sends a bitmap sized to the terminal's
        // current cell pixels. Capture these dimensions once so font changes
        // and display reflow don't change the placeholder address space.
        let [cell_width, cell_height] = self.cell_pixels();
        let cells = |key, length: u32, cell: u16| {
            let given = get(c, key, 0) as u32;
            if given == 0 {
                length.div_ceil(u32::from(cell))
            } else {
                given
            }
        };
        let cols = cells(b'c', image.width, cell_width);
        let rows = cells(b'r', image.height, cell_height);
        if cols == 0 || rows == 0 || cols > 65535 || rows > 65535 {
            return Err("EINVAL:virtual placement dimensions");
        }
        let screen = term.graphics_screen();
        let epoch = term.graphics_screen_epochs()[screen];
        let existing = self.virtual_placements.iter().position(|p| {
            p.image == id && p.id == pid && p.screen == screen && p.epoch == epoch
        });
        if let Some(index) = existing {
            self.virtual_placements[index] = VirtualPlacement {
                image: id, id: pid, screen, epoch, cols, rows, z: get(c, b'z', 0) as i32,
            };
            return Ok(());
        }
        if self.placements.len() + self.virtual_placements.len() >= MAX_PLACEMENTS {
            return Err("ENOSPC:placement limit");
        }
        if pid != 0 {
            self.placements.retain(|p| {
                if p.image == id && p.id == pid && term.graphics_anchors.contains_key(&p.anchor) {
                    term.remove_graphics_anchor(p.anchor);
                    false
                } else {
                    true
                }
            });
        }
        self.virtual_placements.push(VirtualPlacement {
            image: id, id: pid, screen, epoch, cols, rows, z: get(c, b'z', 0) as i32,
        });
        // Nothing is drawn and the cursor does not move until cells refer to
        // this prototype. Keeping it after ED/overwrite is intentional.
        Ok(())
    }

    fn canvas_scale(&self, p: &Placement, canvas: &Canvas) -> f64 {
        (p.cols as f64 * self.cell[0] as f64 / canvas.width as f64)
            .min(p.rows as f64 * self.cell[1] as f64 / canvas.height as f64)
    }
    fn extent(&self, p: &Placement) -> [f32; 2] {
        if let Some(canvas) = &p.canvas {
            let scale = self.canvas_scale(p, canvas);
            return [(p.w as f64 * scale) as f32, (p.h as f64 * scale) as f32];
        }
        match (p.cols, p.rows) {
            (0, 0) => [p.w as f32 / self.scale, p.h as f32 / self.scale],
            (c, 0) => {
                let w = c as f32 * self.cell[0];
                [w, w * p.h as f32 / p.w as f32]
            }
            (0, r) => {
                let h = r as f32 * self.cell[1];
                [h * p.w as f32 / p.h as f32, h]
            }
            (c, r) => [c as f32 * self.cell[0], r as f32 * self.cell[1]],
        }
    }
    fn delete(&mut self, c: &Controls, term: &mut Term<Listener>) {
        let mode = get(c, b'd', b'a' as i64) as u8;
        if !matches!(mode, b'a' | b'A' | b'i' | b'I') {
            reply(term, c, "ENOTSUP:delete mode");
            return;
        }
        let id = get(c, b'i', 0) as u32;
        let pid = get(c, b'p', 0) as u32;
        let mut removed = Vec::new();
        if matches!(mode, b'i' | b'I') {
            let screen = term.graphics_screen();
            self.virtual_placements.retain(|p| {
                let remove = p.screen == screen && p.image == id && (pid == 0 || pid == p.id);
                if remove {
                    removed.push(p.image);
                }
                !remove
            });
        }
        // d=a/A affects physical placements, not virtual prototypes; the
        // application changes or erases the placeholder cells themselves.
        self.placements.retain(|p| {
            let remove = if matches!(mode, b'i' | b'I') {
                p.image == id && (pid == 0 || pid == p.id)
            } else {
                term.graphics_anchors.get(&p.anchor).is_some_and(|point| {
                    point.line.0 >= 0 && point.line.0 < term.screen_lines() as i32
                })
            };
            if remove {
                term.remove_graphics_anchor(p.anchor);
                removed.push(p.image);
            }
            !remove
        });
        if mode.is_ascii_uppercase() {
            if mode == b'I' {
                removed.push(id);
            }
            self.images.retain(|id, _| {
                !removed.contains(id)
                    || self.placements.iter().any(|p| p.image == *id)
                    || self.virtual_placements.iter().any(|p| p.image == *id)
            });
        }
        self.canvas_images.retain(|id, _| self.placements.iter().any(|p| p.image == *id));
        self.delta_images.retain(|id| self.images.contains_key(id));
    }
    pub fn draws<'a>(&'a self, term: &Term<Listener>) -> Vec<Draw<'a>> {
        let offset = term.grid().display_offset() as f64;
        let mut draws = Vec::new();
        for p in &self.placements {
            let Some(point) = term.graphics_anchors.get(&p.anchor) else {
                continue;
            };
            let Some(image) = self.images.get(&p.image) else {
                continue;
            };
            let base_x =
                point.column.0 as f64 * self.cell[0] as f64 + p.dx as f64 / self.scale as f64;
            let base_y = (point.line.0 as f64 + offset) * self.cell[1] as f64
                + p.dy as f64 / self.scale as f64;
            let edges = if let Some(canvas) = &p.canvas {
                let scale = self.canvas_scale(p, canvas);
                [
                    base_x + canvas.x as f64 * scale,
                    base_y + canvas.y as f64 * scale,
                    base_x + (u64::from(canvas.x) + u64::from(p.w)) as f64 * scale,
                    base_y + (u64::from(canvas.y) + u64::from(p.h)) as f64 * scale,
                ]
            } else {
                let [w, h] = self.extent(p);
                [base_x, base_y, base_x + f64::from(w), base_y + f64::from(h)]
            };
            if edges[2] <= 0.
                || edges[0] >= term.columns() as f64 * f64::from(self.cell[0])
                || edges[3] <= 0.
                || edges[1] >= term.screen_lines() as f64 * f64::from(self.cell[1])
            {
                continue;
            }
            draws.push(Draw {
                picture: image,
                edges,
                z: p.z,
                uv: [
                    p.x as f32 / image.width as f32,
                    p.y as f32 / image.height as f32,
                    (p.x + p.w) as f32 / image.width as f32,
                    (p.y + p.h) as f32 / image.height as f32,
                ],
            });
        }
        self.draw_virtual_placements(term, &mut draws);
        draws.sort_by_key(|d| d.z);
        draws
    }

    fn draw_virtual_placements<'a>(&'a self, term: &Term<Listener>, draws: &mut Vec<Draw<'a>>) {
        let screen = term.graphics_screen();
        let epoch = term.graphics_screen_epochs()[screen];
        if !self.virtual_placements.iter().any(|p| p.screen == screen && p.epoch == epoch) {
            return;
        }
        let offset = term.grid().display_offset() as i32;
        for row in 0..term.screen_lines() {
            let line = &term.grid()[Line(row as i32 - offset)];
            let mut previous = None;
            let mut run: Option<(usize, Placeholder, usize)> = None;
            for col in 0..term.columns() {
                let current = Placeholder::from_cell(&line[Column(col)], previous);
                previous = current;
                // Batch adjacent, consecutive source cells into a single
                // image draw instead of issuing a draw for every placeholder.
                if let Some(p) = current {
                    if let Some((_, first, count)) = run.as_mut() {
                        if p.image == first.image && p.placement == first.placement
                            && p.row == first.row && p.column == first.column + *count as u32
                        {
                            *count += 1;
                            continue;
                        }
                    }
                }
                if let Some((start, p, count)) = run.take() {
                    self.draw_virtual_run(screen, epoch, row, start, p, count, draws);
                }
                if let Some(p) = current {
                    run = Some((col, p, 1));
                }
            }
            if let Some((start, p, count)) = run {
                self.draw_virtual_run(screen, epoch, row, start, p, count, draws);
            }
        }
    }

    fn draw_virtual_run<'a>(
        &'a self, screen: usize, epoch: u64, row: usize, col: usize,
        address: Placeholder, count: usize, draws: &mut Vec<Draw<'a>>,
    ) {
        let Some(p) = self.virtual_placements.iter().find(|p| {
            p.screen == screen && p.epoch == epoch && p.image == address.image
                && (address.placement == 0 || address.placement == p.id)
        }) else { return };
        let Some(image) = self.images.get(&p.image) else { return };
        if address.row >= p.rows || address.column >= p.cols {
            return;
        }
        let cw = f64::from(self.cell[0]);
        let ch = f64::from(self.cell[1]);
        let w = f64::from(image.width);
        let h = f64::from(image.height);
        let box_w = f64::from(p.cols) * cw;
        let box_h = f64::from(p.rows) * ch;
        let scale = (box_w / w).min(box_h / h);
        let (fit_w, fit_h) = (w * scale, h * scale);
        // Fit the entire image, centered in the virtual rectangle. Only draw
        // the part whose placeholder cells are present on the current screen.
        let left = col as f64 * cw;
        let top = row as f64 * ch;
        let origin_x = left - f64::from(address.column) * cw + (box_w - fit_w) / 2.;
        let origin_y = top - f64::from(address.row) * ch + (box_h - fit_h) / 2.;
        let count = count.min((p.cols - address.column) as usize);
        let edges = [
            left.max(origin_x),
            top.max(origin_y),
            (left + count as f64 * cw).min(origin_x + fit_w),
            (top + ch).min(origin_y + fit_h),
        ];
        if edges[0] >= edges[2] || edges[1] >= edges[3] {
            return;
        }
        let uv = [
            ((edges[0] - origin_x) / fit_w).clamp(0., 1.) as f32,
            ((edges[1] - origin_y) / fit_h).clamp(0., 1.) as f32,
            ((edges[2] - origin_x) / fit_w).clamp(0., 1.) as f32,
            ((edges[3] - origin_y) / fit_h).clamp(0., 1.) as f32,
        ];
        if uv[0] >= uv[2] || uv[1] >= uv[3] {
            return;
        }
        draws.push(Draw { picture: image, edges, uv, z: p.z });
    }
}
fn get(c: &Controls, key: u8, default: i64) -> i64 {
    c.get(&key).copied().unwrap_or(default)
}
fn reply(term: &Term<Listener>, c: &Controls, message: &str) {
    let quiet = get(c, b'q', 0);
    if quiet == 2 || (quiet == 1 && message == "OK") {
        return;
    }
    let id = get(c, b'i', 0);
    if id == 0 && message == "OK" {
        return;
    }
    let mut header = format!("i={id}");
    if let Some(pid) = c.get(&b'p') {
        header.push_str(&format!(",p={pid}"));
    }
    term.graphics_reply(format!("\x1b_G{header};{message}\x1b\\"));
}
fn controls(header: &[u8]) -> Result<Controls, ()> {
    let mut c = Controls::new();
    if header.is_empty() {
        return Ok(c);
    }
    for part in header.split(|b| *b == b',') {
        if part.len() < 3 || part[1] != b'=' || !part[0].is_ascii_alphabetic() {
            return Err(());
        }
        let key = part[0];
        let value = &part[2..];
        let n = if matches!(key, b'a' | b't' | b'o' | b'd') {
            if value.len() != 1 {
                return Err(());
            }
            value[0] as i64
        } else {
            let n = std::str::from_utf8(value)
                .map_err(|_| ())?
                .parse::<i64>()
                .map_err(|_| ())?;
            if n > u32::MAX as i64
                || n < if matches!(key, b'z' | b'H' | b'V') {
                    i32::MIN as i64
                } else {
                    0
                }
            {
                return Err(());
            }
            if key == b'z' && n > i32::MAX as i64 {
                return Err(());
            }
            n
        };
        if c.insert(key, n).is_some() {
            return Err(());
        }
    }
    Ok(c)
}
fn decode(mut data: Vec<u8>, c: &Controls) -> Decoded {
    if let Some(compression) = c.get(&b'o') {
        if *compression != b'z' as i64 {
            return Err("ENOTSUP:compression");
        }
        let limit = if matches!(get(c, b'f', 32), 100 | 101) {
            MAX_BYTES as u64
        } else {
            let (w, h) = (get(c, b's', 0) as u64, get(c, b'v', 0) as u64);
            if w == 0 || h == 0 || w > 8192 || h > 8192 || w * h * 4 > MAX_BYTES as u64 {
                return Err("EINVAL:image dimensions");
            }
            w * h * if get(c, b'f', 32) == 24 { 3 } else { 4 }
        };
        let mut decoded = Vec::new();
        flate2::read::ZlibDecoder::new(data.as_slice())
            .take(limit + 1)
            .read_to_end(&mut decoded)
            .map_err(|_| "EINVAL:zlib data")?;
        if decoded.len() as u64 > limit {
            return Err("E2BIG:decompressed image");
        }
        data = decoded;
    }
    if matches!(get(c, b'f', 32), 100 | 101) {
        // f=101 is a Tenimon extension, advertised through CSI ?9012.
        let format = if get(c, b'f', 32) == 101 {
            image::ImageFormat::Jpeg
        } else {
            image::ImageFormat::Png
        };
        let mut reader = image::ImageReader::with_format(std::io::Cursor::new(data), format);
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(8192);
        limits.max_image_height = Some(8192);
        limits.max_alloc = Some(MAX_BYTES as u64);
        reader.limits(limits);
        let image = reader
            .decode()
            .map_err(|_| "EINVAL:encoded image data or size limit")?;
        if image.width() as u64 * image.height() as u64 * 4 > MAX_BYTES as u64 {
            return Err("E2BIG:image dimensions");
        }
        if get(c, b'f', 32) == 101 && (get(c, b's', 0) != i64::from(image.width())
            || get(c, b'v', 0) != i64::from(image.height())) {
            return Err("EINVAL:JPEG dimensions");
        }
        return Ok(image.to_rgba8());
    }
    let width = get(c, b's', 0) as u32;
    let height = get(c, b'v', 0) as u32;
    if width == 0
        || height == 0
        || width > 8192
        || height > 8192
        || width as u64 * height as u64 * 4 > MAX_BYTES as u64
    {
        return Err("EINVAL:image dimensions");
    }
    let channels = if get(c, b'f', 32) == 24 { 3 } else { 4 };
    if data.len() != width as usize * height as usize * channels {
        return Err("EINVAL:pixel data length");
    }
    if get(c, b'f', 32) == 24 {
        image::RgbImage::from_raw(width, height, data)
            .map(|rgb| image::DynamicImage::ImageRgb8(rgb).to_rgba8())
            .ok_or("EINVAL:RGB data length")
    } else {
        image::RgbaImage::from_raw(width, height, data).ok_or("EINVAL:RGBA data length")
    }
}
trait SplitByte {
    fn split_once_byte(&self, b: u8) -> (&[u8], &[u8]);
}
impl SplitByte for [u8] {
    fn split_once_byte(&self, b: u8) -> (&[u8], &[u8]) {
        self.iter()
            .position(|v| *v == b)
            .map(|i| (&self[..i], &self[i + 1..]))
            .unwrap_or((self, &[]))
    }
}
