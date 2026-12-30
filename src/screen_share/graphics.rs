use anyhow::Result;
use super::ImageCodec;
#[path = "quantize.rs"]
mod quantize;
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, write::ZlibEncoder};
use sha2::{Digest, Sha256};
use super::replay::{ReplayStore, BYTE_LIMIT, SLOTS};
use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(super) struct Frame {
    pub w: usize,
    pub h: usize,
    pub pixels: Vec<u8>, // Packed BGRA.
}
impl Frame {
    pub fn tile_rgb(&self, x: usize, y: usize, w: usize, h: usize) -> Vec<u8> {
        let mut rgb = Vec::with_capacity(w * h * 3);
        for line in y..y + h {
            let start = (line * self.w + x) * 4;
            for pixel in self.pixels[start..start + w * 4].chunks_exact(4) {
                rgb.extend_from_slice(&[pixel[2], pixel[1], pixel[0]]);
            }
        }
        rgb
    }
}

pub(super) fn fit(
    (cols, rows): (usize, usize),
    (cell_w, cell_h): (f64, f64),
    (w, h): (usize, usize),
) -> (usize, usize) {
    let scale = (cols as f64 * cell_w / w as f64).min(rows as f64 * cell_h / h as f64);
    (
        ((w as f64 * scale / cell_w) as usize).max(1).min(cols),
        ((h as f64 * scale / cell_h) as usize).max(1).min(rows),
    )
}

pub(super) fn dirty_tiles(
    frame: &Frame,
    previous: Option<&Frame>,
    (nx, ny): (usize, usize),
) -> Vec<bool> {
    // krd-style single row scan: only inspect tile columns still
    // clean, and stop a tile band as soon as every column is dirty.
    let mut dirty_tiles = vec![previous.is_none(); nx * ny];
    if let Some(previous) = previous {
        for iy in 0..ny {
            for y in iy * frame.h / ny..(iy + 1) * frame.h / ny {
                if dirty_tiles[iy * nx..(iy + 1) * nx]
                    .iter()
                    .all(|dirty| *dirty)
                {
                    break;
                }
                let row = y * frame.w * 4;
                if previous.pixels[row..row + frame.w * 4] == frame.pixels[row..row + frame.w * 4] {
                    continue;
                }
                for ix in 0..nx {
                    let index = iy * nx + ix;
                    if dirty_tiles[index] {
                        continue;
                    }
                    let left = row + ix * frame.w / nx * 4;
                    let right = row + (ix + 1) * frame.w / nx * 4;
                    // RGB24 is what we actually transmit; alpha/padding changes
                    // must not turn an otherwise identical desktop into traffic.
                    dirty_tiles[index] = previous.pixels[left..right].chunks_exact(4)
                        .zip(frame.pixels[left..right].chunks_exact(4))
                        .any(|(old, new)| old[..3] != new[..3]);
                }
            }
        }
    }
    dirty_tiles
}

pub(super) fn delete(out: &mut impl Write, count: usize) -> Result<()> {
    for index in 0..count {
        write!(out, "\x1b_Ga=d,d=I,i={},q=2;\x1b\\", index + 1)?;
    }
    Ok(())
}
// Fixed source grid: resizing changes placements, not pixel boundaries.
pub(super) fn layout(cols: usize, rows: usize) -> (usize, usize) {
    (cols.min(16), rows.min(8))
}
pub(super) struct Tile {
    id: usize,
    col: usize,
    row: usize,
    cols: usize,
    rows: usize,
    w: usize,
    h: usize,
    pub(super) canvas: Option<[usize; 4]>,
    pub rgb: Vec<u8>,
    delta_rgb: Vec<u8>,
}
pub(super) struct CaptureDamage {
    pub candidate_pixels: usize,
    pub uploaded_pixels: usize,
    pub changed_pixels: usize,
}
impl Tile {
    pub fn capture(&mut self, frame: &Frame, previous: Option<&Frame>, deltas: bool, quality: usize, exact: &mut bool) -> CaptureDamage {
        // A lossy patch invalidates residuals until this tile is fully replaced.
        let deltas = deltas && quality == 0 && *exact;
        if quality == 0 && !*exact {
            // Restore only when this tile next changes.
            *exact = true;
            return self.capture_pixels(frame, None, false);
        }
        *exact = quality == 0;
        self.capture_pixels(frame, previous, deltas)
    }

    fn capture_pixels(&mut self, frame: &Frame, previous: Option<&Frame>, deltas: bool) -> CaptureDamage {
        let candidate_pixels = self.w * self.h;
        let (mut x, mut y) = self.canvas.map_or((0, 0), |c| (c[2], c[3]));
        let mut changed_pixels = candidate_pixels;
        // Only native canvas placements composite into a persistent desktop.
        // Ordinary Kitty placements replace their whole image and stay intact.
        if let (Some(canvas), Some(old)) = (self.canvas, previous) {
            if old.w == frame.w && old.h == frame.h {
                let (mut left, mut top, mut right, mut bottom) = (self.w, self.h, 0, 0);
                changed_pixels = 0;
                for dy in 0..self.h {
                    let row = ((y + dy) * frame.w + x) * 4;
                    let end = row + self.w * 4;
                    if old.pixels[row..end] == frame.pixels[row..end] { continue; }
                    for dx in 0..self.w {
                        let offset = row + dx * 4;
                        if old.pixels[offset..offset + 3] != frame.pixels[offset..offset + 3] {
                            changed_pixels += 1;
                            left = left.min(dx); top = top.min(dy);
                            right = right.max(dx + 1); bottom = bottom.max(dy + 1);
                        }
                    }
                }
                if right > left && bottom > top {
                    x += left; y += top;
                    self.w = right - left; self.h = bottom - top;
                    self.canvas = Some([canvas[0], canvas[1], x, y]);
                }
            }
        }
        self.rgb = frame.tile_rgb(x, y, self.w, self.h);
        if deltas {
            if let Some(old) = previous.filter(|old| old.w == frame.w && old.h == frame.h) {
                self.delta_rgb = old.tile_rgb(x, y, self.w, self.h);
                for (delta, new) in self.delta_rgb.iter_mut().zip(&self.rgb) {
                    *delta = new.wrapping_sub(*delta);
                }
            }
        }
        CaptureDamage { candidate_pixels, uploaded_pixels: self.w * self.h, changed_pixels }
    }
}

pub(super) struct Encoded {
    tile: Tile,
    data: String,
    compressed: bool,
    jpeg: bool,
    delta: bool,
    pub delta_saved_bytes: usize,
    cache_token: Option<u16>,
}
fn encode(mut tile: Tile, quality: usize, mode: ImageCodec) -> Result<Encoded> {
    let try_jpeg = mode == ImageCodec::Jpeg
        || (mode == ImageCodec::Auto && quality > 0 && jpeg_suitable(&tile.rgb));
    let mut candidate = None;
    if try_jpeg {
        let mut encoded = Vec::new();
        let jpeg_quality = match quality { 1 => 80, 2 => 60, _ => 40 };
        let result = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut encoded, jpeg_quality)
            .encode(&tile.rgb, tile.w as u32, tile.h as u32, image::ExtendedColorType::Rgb8);
        if mode == ImageCodec::Jpeg {
            result?;
            return Ok(Encoded {
                tile, data: STANDARD.encode(encoded), compressed: false, jpeg: true,
                delta: false, delta_saved_bytes: 0, cache_token: None,
            });
        }
        if result.is_ok() {
            candidate = Some(encoded);
        }
    } else {
        quantize::apply(&mut tile.rgb, tile.w, tile.h, quality);
    }
    // Keep tiny typing/cursor patches cheap; larger patches benefit from a
    // stronger lossless compressor on bandwidth-limited screen links.
    let compression = if tile.rgb.len() >= 12 * 1024 { Compression::new(3) } else { Compression::fast() };
    let mut encoder = ZlibEncoder::new(Vec::new(), compression);
    encoder.write_all(&tile.rgb)?;
    let mut zipped = encoder.finish()?;
    let mut compressed = zipped.len() < tile.rgb.len();
    let mut delta = false;
    let mut delta_saved_bytes = 0;
    // Temporal residuals turn unchanged pixels into zeroes and small RGB
    // changes into small values. Never change the lossless pixel baseline.
    if quality == 0 && !tile.delta_rgb.is_empty() {
        let mut encoder = ZlibEncoder::new(Vec::new(), compression);
        encoder.write_all(&tile.delta_rgb)?;
        let residual = encoder.finish()?;
        let original_size = zipped.len().min(tile.rgb.len());
        if residual.len() + 16 < original_size {
            delta_saved_bytes = original_size - residual.len();
            zipped = residual;
            compressed = true;
            delta = true;
        }
    }
    tile.delta_rgb.clear();
    if let Some(encoded) = candidate.filter(|bytes| bytes.len() + 16 < zipped.len().min(tile.rgb.len())) {
        return Ok(Encoded {
            tile, data: STANDARD.encode(encoded), compressed: false, jpeg: true,
            delta: false, delta_saved_bytes: 0, cache_token: None,
        });
    }
    let data = STANDARD.encode(if compressed { &zipped } else { &tile.rgb });
    Ok(Encoded {
        tile,
        data,
        compressed,
        jpeg: false,
        delta,
        delta_saved_bytes,
        cache_token: None,
    })
}

// Conservative content check: keep text and flat UI patches crisp. It is a
// heuristic; only the encoded size comparison decides whether JPEG saves bytes.
fn jpeg_suitable(rgb: &[u8]) -> bool {
    if rgb.len() < 3 * 1024 { return false; }
    let (mut flat, mut edges, mut samples) = (0usize, 0usize, 0usize);
    for pair in rgb.windows(6).step_by(12) {
        let contrast = (0..3).map(|c| pair[c].abs_diff(pair[c + 3])).max().unwrap_or(0);
        flat += usize::from(contrast <= 2);
        edges += usize::from(contrast >= 32);
        samples += 1;
    }
    flat * 5 < samples * 3 && edges * 5 < samples
}

// Fixed RGB quality choices remain RGB; automatic quality can negotiate JPEG.
pub(super) fn encoding_mode(supported: bool, under_pressure: bool, preference: Option<&str>, quality: usize, codec: ImageCodec) -> ImageCodec {
    if !supported || quality == 0 || !matches!(preference, None | Some("auto")) {
        return ImageCodec::Rgb;
    }
    match codec {
        ImageCodec::Auto if !under_pressure => ImageCodec::Rgb,
        mode => mode,
    }
}

// Observe end-to-end pressure (bounded output writes plus ACK backpressure),
// not idle time between captures. Hysteresis avoids reacting to a single spike.
#[derive(Default)]
pub(super) struct JpegAdaptation {
    pub enabled: bool,
    slow_since: Option<Instant>,
    healthy_since: Option<Instant>,
    last_observed: Option<Instant>,
}
impl JpegAdaptation {
    pub fn observe(&mut self, elapsed: Duration, budget: Duration) {
        let now = Instant::now();
        // A quiet desktop or focus pause is not evidence of sustained pressure.
        if self.last_observed.is_some_and(|last| now.duration_since(last) > elapsed + budget * 2) {
            self.slow_since = None;
            self.healthy_since = None;
        }
        self.last_observed = Some(now);
        if elapsed > budget * 2 {
            self.healthy_since = None;
            let since = *self.slow_since.get_or_insert(now);
            if now.duration_since(since) >= Duration::from_secs(2) && !self.enabled {
                self.enabled = true;
                tracing::info!("Screen output pressure persisted");
            }
        } else if elapsed < budget {
            self.slow_since = None;
            let since = *self.healthy_since.get_or_insert(now);
            if now.duration_since(since) >= Duration::from_secs(15) && self.enabled {
                self.enabled = false;
                tracing::info!("Screen output pressure subsided");
            }
        } else {
            self.slow_since = None;
            self.healthy_since = None;
        }
    }
}

struct Snapshot {
    w: usize,
    h: usize,
    hash: [u8; 32],
    rgb: Vec<u8>,
}

pub(super) struct ReplaySender {
    store: ReplayStore<Snapshot>,
    enabled: bool,
    next_token: u16,
    pub hits: usize,
    pub saved_base64_bytes: usize,
    pub jpeg_tiles: usize,
    pub jpeg_bytes: usize,
}

pub(super) struct SentImage {
    pub bytes: usize,
    pub delta_saved_bytes: usize,
    pub reused_pixels: usize,
}

impl ReplaySender {
    pub fn new() -> Self {
        Self { store: ReplayStore::new(), enabled: false, next_token: 1, hits: 0, saved_base64_bytes: 0, jpeg_tiles: 0, jpeg_bytes: 0 }
    }

    pub fn configure(&mut self, out: &mut impl Write, enabled: bool) -> Result<()> {
        if enabled != self.enabled {
            // Establish a fresh namespace when a new connection enables replay.
            // Periodic capability replies must not reset an active cache.
            out.write_all(b"\x1b_Ga=c,q=2;\x1b\\")?;
            self.store.clear();
            self.next_token = 1;
            self.enabled = enabled;
        }
        Ok(())
    }

    pub fn send(&mut self, out: &mut impl Write, mut image: Encoded, quality: usize) -> Result<SentImage> {
        if self.enabled && quality == 0 && !image.jpeg && image.tile.canvas.is_some()
            && image.tile.w * image.tile.h * 4 <= BYTE_LIMIT
        {
            let hash: [u8; 32] = Sha256::digest(&image.tile.rgb).into();
            let tile = &image.tile;
            if let Some(token) = self.store.find(|old| old.w == tile.w && old.h == tile.h
                && old.hash == hash && old.rgb == tile.rgb)
            {
                write!(out, "\x1b_Ga=r,i={},K={token},q=2;\x1b\\", tile.id)?;
                place(out, tile)?;
                self.hits += 1;
                self.saved_base64_bytes += image.data.len();
                return Ok(SentImage { bytes: 0, delta_saved_bytes: 0, reused_pixels: tile.w * tile.h });
            }
            let token = self.next_token;
            self.next_token = self.next_token % SLOTS + 1;
            self.store.insert(token, tile.w, tile.h, Snapshot {
                w: tile.w, h: tile.h, hash, rgb: tile.rgb.clone(),
            });
            image.cache_token = Some(token);
        }
        let delta_saved_bytes = image.delta_saved_bytes;
        let jpeg = image.jpeg;
        let bytes = send(out, image)?;
        if jpeg {
            self.jpeg_tiles += 1;
            self.jpeg_bytes += bytes;
        }
        Ok(SentImage { bytes, delta_saved_bytes, reused_pixels: 0 })
    }
}
pub(super) struct EncoderPool {
    jobs: Option<std::sync::mpsc::SyncSender<(Tile, usize, ImageCodec)>>,
    results: std::sync::mpsc::Receiver<Result<Encoded>>,
    workers: Vec<std::thread::JoinHandle<()>>,
}
impl EncoderPool {
    pub fn new() -> Self {
        let (jobs, work) = std::sync::mpsc::sync_channel::<(Tile, usize, ImageCodec)>(4);
        let work = Arc::new(Mutex::new(work));
        let (done, results) = std::sync::mpsc::sync_channel(4);
        let workers = (0..4)
            .map(|_| {
                let work = work.clone();
                let done = done.clone();
                std::thread::spawn(move || {
                    loop {
                        let job = work.lock().unwrap().recv();
                        let Ok((tile, quality, jpeg)) = job else { break };
                        if done.send(encode(tile, quality, jpeg)).is_err() {
                            break;
                        }
                    }
                })
            })
            .collect();
        Self {
            jobs: Some(jobs),
            results,
            workers,
        }
    }
    pub fn batch(&self, tiles: &mut [Tile], quality: usize, jpeg: ImageCodec) -> Result<Vec<Encoded>> {
        for t in tiles.iter_mut() {
            let tile = Tile {
                id: t.id,
                col: t.col,
                row: t.row,
                cols: t.cols,
                rows: t.rows,
                w: t.w,
                h: t.h,
                canvas: t.canvas,
                rgb: std::mem::take(&mut t.rgb),
                delta_rgb: std::mem::take(&mut t.delta_rgb),
            };
            self.jobs
                .as_ref()
                .unwrap()
                .send((tile, quality, jpeg))
                .map_err(|_| anyhow::anyhow!("Encoder stopped"))?;
        }
        let mut encoded = (0..tiles.len())
            .map(|_| {
                self.results
                    .recv()
                    .map_err(|_| anyhow::anyhow!("Encoder stopped"))?
            })
            .collect::<Result<Vec<_>>>()?;
        encoded.sort_by_key(|e| e.tile.id);
        Ok(encoded)
    }
}
impl Drop for EncoderPool {
    fn drop(&mut self) {
        self.jobs.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

pub(super) fn tile_layout(
    id: usize,
    ix: usize,
    iy: usize,
    grid: (usize, usize),
    geo: (usize, usize),
    origin: (usize, usize),
    source: (usize, usize),
    canvas: bool,
) -> Tile {
    let (nx, ny) = grid;
    let (cols, rows) = geo;
    let (sw, sh) = source;
    let (x, y) = (ix * sw / nx, iy * sh / ny);
    let (col, row) = (ix * cols / nx, iy * rows / ny);
    Tile {
        id,
        col: origin.0 + if canvas { 0 } else { col },
        row: origin.1 + if canvas { 0 } else { row },
        cols: if canvas {
            cols
        } else {
            (ix + 1) * cols / nx - col
        },
        rows: if canvas { rows } else { 0 },
        w: (ix + 1) * sw / nx - x,
        h: (iy + 1) * sh / ny - y,
        canvas: canvas.then_some([sw, sh, x, y]),
        rgb: Vec::new(),
        delta_rgb: Vec::new(),
    }
}
pub(super) fn place(out: &mut impl Write, t: &Tile) -> Result<()> {
    write!(
        out,
        "\x1b[{};{}H\x1b_Ga=p,i={},p=1,c={},r={},C=1,q=2",
        t.row + 1,
        t.col + 1,
        t.id,
        t.cols,
        t.rows
    )?;
    if let Some([w, h, x, y]) = t.canvas {
        write!(out, ",D={w},E={h},N={x},O={y}")?;
    }
    out.write_all(b";\x1b\\")?;
    Ok(())
}
pub(super) fn send(out: &mut impl Write, image: Encoded) -> Result<usize> {
    let t = image.tile;
    let chunks = image.data.as_bytes().chunks(3072);
    let n = chunks.len();
    let mut sequence = Vec::with_capacity(4096);
    for (index, chunk) in chunks.enumerate() {
        sequence.clear();
        if index == 0 {
            write!(
                sequence,
                "\x1b_Ga=t,f={},s={},v={},i={},q=2,m={}{}{}{};",
                if image.jpeg { 101 } else { 24 },
                t.w,
                t.h,
                t.id,
                usize::from(n > 1),
                if image.compressed { ",o=z" } else { "" },
                if image.delta { ",J=1" } else { "" },
                image.cache_token.map_or_else(String::new, |token| format!(",K={token}"))
            )?;
        } else {
            write!(sequence, "\x1b_Gm={},q=2;", usize::from(index + 1 < n))?;
        }
        sequence.extend_from_slice(chunk);
        sequence.extend_from_slice(b"\x1b\\");
        out.write_all(&sequence)?;
    }
    place(out, &t)?;
    Ok(image.data.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::frame_ack::FrameAckWindow;

    fn solid_tile(value: u8) -> Tile {
        let mut tile = tile_layout(1, 0, 0, (1, 1), (8, 8), (0, 0), (8, 8), true);
        tile.rgb = vec![value; 8 * 8 * 3];
        tile
    }

    #[test]
    fn consecutive_cache_replays_do_not_stall_next_upload() -> Result<()> {
        let mut replay = ReplaySender::new();
        let mut wire = Vec::new();
        replay.configure(&mut wire, true)?;
        let mut window = FrameAckWindow::default();
        let mut acknowledged = 0;
        // A, B (fresh uploads and ACKs), A, B (only replay), C (fresh upload).
        for (value, replay_expected, sequence) in [
            (10, false, Some(1)),
            (20, false, Some(2)),
            (10, true, None),
            (20, true, None),
            (30, false, Some(3)),
        ] {
            assert!(!window.blocked(acknowledged), "blocked before sending {value}");
            wire.clear();
            let sent = replay.send(&mut wire, encode(solid_tile(value), 0, ImageCodec::Rgb)?, 0)?;
            assert_eq!(sent.bytes == 0, replay_expected);
            assert_eq!(wire.windows(4).any(|chunk| chunk == b"a=r,"), replay_expected);
            assert_eq!(wire.windows(4).any(|chunk| chunk == b"a=t,"), !replay_expected);
            assert_eq!(window.record_update(sent.bytes > 0), sequence);
            if let Some(sequence) = sequence {
                acknowledged = sequence;
            }
            assert_eq!(window.outstanding(acknowledged), 0);
        }
        assert_eq!(replay.hits, 2);
        assert_eq!(acknowledged, 3);
        Ok(())
    }
}
