//! Bounded Ghostty snapshot v1 -> Alacritty grid import.
//! Wire layout: https://github.com/ghostty-org/ghostty/blob/main/src/terminal/snapshot/snapshot.ksy
//! Preserve cells directly (including wide spacers and combining characters),
//! rather than interpreting the binary snapshot as a VT stream.
use super::super::{Size, Term};
use alacritty_terminal::{
    event::EventListener,
    grid::{Cursor, Dimensions, Grid},
    index::{Column, Line, Point},
    term::cell::{Cell, Flags, Hyperlink},
    vte::ansi::{Color, NamedColor, Processor, Rgb},
};
use anyhow::{Context, Result, bail, ensure};
use std::collections::BTreeMap;
use std::io::Write;

const MAX_SNAPSHOT: usize = 256 * 1024 * 1024;
const MAX_DIM: usize = 1024;
const MAX_CELLS: usize = 2_000_000;

// CRC32C (Castagnoli); the snapshot is not an IEEE CRC32 stream.
const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = (c >> 1) ^ (if c & 1 != 0 { 0x82f63b78 } else { 0 });
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}
const CRC_TABLE: [u32; 256] = crc_table();
fn crc32c(header: &[u8], data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in header.iter().chain(data) {
        crc = CRC_TABLE[((crc ^ u32::from(byte)) & 255) as usize] ^ (crc >> 8);
    }
    !crc
}

#[derive(Default)]
pub struct Framer {
    bytes: Vec<u8>,
    pos: usize,
}
impl Framer {
    /// Return the decoded snapshot and all VT bytes following FINISH, even if a
    /// WebSocket message carries both. No state is exposed before validation.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Option<(Snapshot, Vec<u8>)>> {
        ensure!(
            self.bytes.len().saturating_add(bytes.len()) <= MAX_SNAPSHOT,
            "Rex snapshot exceeds 256 MiB"
        );
        self.bytes.extend_from_slice(bytes);
        if self.pos == 0 {
            if self.bytes.len() < 10 {
                return Ok(None);
            }
            ensure!(
                &self.bytes[..10] == b"GHOSTSNP\x01\x00",
                "unsupported Ghostty snapshot envelope/version"
            );
            self.pos = 10;
        }
        while self.bytes.len() - self.pos >= 10 {
            let header = &self.bytes[self.pos..self.pos + 10];
            let tag = u16::from_le_bytes(header[..2].try_into()?);
            let len = u32::from_le_bytes(header[2..6].try_into()?) as usize;
            let end = self
                .pos
                .checked_add(10 + len)
                .context("snapshot record length overflow")?;
            ensure!(end <= MAX_SNAPSHOT, "snapshot record exceeds limit");
            if end > self.bytes.len() {
                return Ok(None);
            }
            let payload = &self.bytes[self.pos + 10..end];
            ensure!(
                crc32c(&header[..6], payload) == u32::from_le_bytes(header[6..10].try_into()?),
                "snapshot CRC32C mismatch (record {tag})"
            );
            self.pos = end;
            if tag == 6 {
                ensure!(len == 0, "invalid FINISH record");
                let snapshot = Snapshot::decode(&self.bytes[10..end])?;
                let tail = self.bytes[end..].to_vec();
                self.bytes.clear();
                self.pos = 0;
                return Ok(Some((snapshot, tail)));
            }
        }
        Ok(None)
    }
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(n <= self.0.len(), "truncated snapshot record");
        let (v, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(v)
    }
    fn skip(&mut self, n: usize) -> Result<()> {
        self.bytes(n).map(|_| ())
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.bytes(2)?.try_into()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.bytes(8)?.try_into()?))
    }
    fn string(&mut self) -> Result<String> {
        let n = self.u32()? as usize;
        let bytes = self.bytes(n)?;
        ensure!(n <= 1024 * 1024, "snapshot string too large");
        Ok(std::str::from_utf8(bytes)?.to_owned())
    }
    fn color(&mut self) -> Result<Option<Color>> {
        let b = self.bytes(4)?;
        Ok(match b[0] {
            0 => None,
            1 => Some(Color::Indexed(b[1])),
            2 => Some(Color::Spec(Rgb {
                r: b[1],
                g: b[2],
                b: b[3],
            })),
            _ => bail!("invalid snapshot color"),
        })
    }
    fn style(&mut self) -> Result<Cell> {
        let mut cell = Cell::default();
        cell.fg = self
            .color()?
            .unwrap_or(Color::Named(NamedColor::Foreground));
        cell.bg = self
            .color()?
            .unwrap_or(Color::Named(NamedColor::Background));
        cell.set_underline_color(self.color()?);
        let flags = self.u16()?;
        self.skip(2)?;
        for (bit, flag) in [
            (0, Flags::BOLD),
            (1, Flags::ITALIC),
            (2, Flags::DIM),
            (4, Flags::INVERSE),
            (5, Flags::HIDDEN),
            (6, Flags::STRIKEOUT),
        ] {
            cell.flags.set(flag, flags & (1 << bit) != 0);
        }
        cell.flags.insert(match (flags >> 8) & 7 {
            1 => Flags::UNDERLINE,
            2 => Flags::DOUBLE_UNDERLINE,
            3 => Flags::UNDERCURL,
            4 => Flags::DOTTED_UNDERLINE,
            5 => Flags::DASHED_UNDERLINE,
            _ => Flags::empty(),
        });
        Ok(cell)
    }
    fn link(&mut self) -> Result<Option<Hyperlink>> {
        let id = match self.u8()? {
            0 => return Ok(None),
            1 => {
                self.skip(4)?;
                None
            }
            2 => Some(self.string()?),
            _ => bail!("invalid snapshot hyperlink"),
        };
        let uri = self.string()?;
        // Do not carry control characters into native hyperlink handling.
        if uri.chars().any(char::is_control) {
            return Ok(None);
        }
        Ok(Some(Hyperlink::new(id, uri)))
    }
}

#[derive(Default)]
struct Screen {
    cursor: Cursor<Cell>,
    saved: Option<Cursor<Cell>>,
    shape: u8,
    charset: u16,
    kitty: u8,
    pages: usize,
    active: Vec<Vec<Cell>>,
    history: Vec<Vec<Vec<Cell>>>,
    history_count: usize,
}
pub struct Snapshot {
    pub size: Size,
    active: usize,
    modes: u64,
    top: usize,
    bottom: usize,
    tabs: Vec<u8>,
    screens: [Option<Screen>; 2],
    pub title: String,
    pub cwd: String,
    pub continuation: Vec<u8>,
    pub skipped_images: bool,
}
impl Snapshot {
    fn decode(mut wire: &[u8]) -> Result<Self> {
        let mut s: Option<Self> = None;
        let mut current = None;
        let mut history = false;
        let mut ready = false;
        let mut total_cells = 0usize;
        while !wire.is_empty() {
            let mut frame = Reader(wire);
            let tag = frame.u16()?;
            let n = frame.u32()? as usize;
            frame.skip(4)?; // CRC was verified by Framer.
            let payload = frame.bytes(n)?;
            wire = frame.0;
            let mut r = Reader(payload);
            match tag {
                1 => {
                    ensure!(s.is_none(), "duplicate TERMINAL record");
                    let cols = r.u16()? as usize;
                    let rows = r.u16()? as usize;
                    ensure!(
                        (2..=MAX_DIM).contains(&cols)
                            && (1..=MAX_DIM).contains(&rows)
                            && cols * rows <= MAX_CELLS,
                        "unsupported Rex grid size"
                    );
                    r.skip(8)?;
                    let top = r.u16()? as usize;
                    let bottom = r.u16()? as usize;
                    ensure!(
                        top <= bottom && bottom < rows,
                        "invalid snapshot scrolling region"
                    );
                    r.skip(5)?; // horizontal margins, status screen
                    let active = r.u16()? as usize;
                    ensure!(active < 2, "invalid active screen");
                    r.skip(2 + 4 + 4 + 1 + 5)?; // screen count, previous char, cursor defaults, modify-other-keys, mouse data
                    let modes = r.u64()?;
                    r.skip(16 + 24 + 16)?;
                    let tabs = r.bytes(cols.div_ceil(8))?.to_vec();
                    r.skip(256 * 3)?;
                    let palette_changes = r
                        .bytes(32)?
                        .iter()
                        .map(|v| v.count_ones() as usize)
                        .sum::<usize>();
                    r.skip(palette_changes * 3)?;
                    let cwd = r.string()?;
                    let title = r.string()?;
                    s = Some(Self {
                        size: Size { cols, rows },
                        active,
                        modes,
                        top,
                        bottom,
                        tabs,
                        screens: [None, None],
                        title,
                        cwd,
                        continuation: Vec::new(),
                        skipped_images: false,
                    });
                }
                2 => {
                    let s = s.as_mut().context("SCREEN before TERMINAL")?;
                    let key = r.u16()? as usize;
                    ensure!(
                        key < 2 && s.screens[key].is_none() && !ready,
                        "invalid SCREEN record"
                    );
                    let pages = r.u16()? as usize;
                    r.skip(8)?;
                    let x = r.u16()? as usize;
                    let y = r.u16()? as usize;
                    let shape = r.u8()?;
                    let flags = r.u8()?;
                    let mut current_cursor = cursor(s.size, x, y, flags & 1 != 0, r.style()?)?;
                    r.skip(4)?;
                    let charset = r.u16()?;
                    r.skip(1)?;
                    let kitty_index = r.u8()? as usize;
                    let kitty = r.bytes(8)?.get(kitty_index).copied().unwrap_or(0);
                    r.skip(2)?;
                    let saved = if r.u8()? == 1 {
                        let x = r.u16()? as usize;
                        let y = r.u16()? as usize;
                        let pen = r.style()?;
                        let flags = r.u8()?;
                        r.skip(2)?;
                        Some(cursor(s.size, x, y, flags & 2 != 0, pen)?)
                    } else {
                        None
                    };
                    current_cursor.template.set_hyperlink(r.link()?);
                    s.screens[key] = Some(Screen {
                        cursor: current_cursor,
                        saved,
                        shape,
                        charset,
                        kitty,
                        pages,
                        ..Default::default()
                    });
                    current = Some(key);
                    history = false;
                }
                3 => {
                    let s = s.as_mut().context("PAGE before TERMINAL")?;
                    let screen = s.screens[current.context("PAGE outside SCREEN/HISTORY")?]
                        .as_mut()
                        .context("unknown screen")?;
                    let max_history = (MAX_CELLS / s.size.cols)
                        .min(4000)
                        .saturating_sub(s.size.rows);
                    if history && screen.history_count >= max_history {
                        continue;
                    }
                    let rows = page(&mut r, &mut total_cells, s.size.cols)?;
                    if history {
                        screen.history_count += rows.len();
                        screen.history.push(rows);
                    } else {
                        ensure!(screen.pages > 0, "too many active snapshot pages");
                        screen.pages -= 1;
                        screen.active.extend(rows);
                    }
                }
                4 => {
                    let key = r.u16()? as usize;
                    r.skip(4)?;
                    ensure!(
                        ready && key < 2 && s.as_ref().is_some_and(|s| s.screens[key].is_some()),
                        "invalid HISTORY record"
                    );
                    current = Some(key);
                    history = true;
                }
                7 => {
                    let s = s.as_mut().context("CONTINUATION before TERMINAL")?;
                    ensure!(
                        !ready && payload.len() <= 1024 * 1024,
                        "invalid snapshot continuation"
                    );
                    s.continuation = payload.to_vec();
                }
                5 => {
                    ensure!(!ready && payload.is_empty(), "invalid READY");
                    ready = true;
                    current = None;
                }
                6 => {
                    ensure!(ready && payload.is_empty(), "FINISH without READY");
                    break;
                }
                8..=10 => {
                    if let Some(s) = &mut s {
                        s.skipped_images = true;
                    }
                }
                _ => {} // unknown, length/CRC already checked.
            }
        }
        let s = s.context("missing TERMINAL")?;
        ensure!(
            ready && s.screens[0].is_some() && s.screens[s.active].is_some(),
            "incomplete snapshot"
        );
        for screen in s.screens.iter().flatten() {
            ensure!(
                screen.pages == 0 && screen.active.len() >= s.size.rows,
                "missing snapshot screen rows"
            );
        }
        Ok(s)
    }

    /// Import primary and active alternate screens into the existing terminal.
    /// Return synthetic mode sequences separately for Tenimon's mouse tracker.
    pub fn restore<T: EventListener>(
        &mut self,
        term: &mut Term<T>,
        parser: &mut Processor,
    ) -> Vec<u8> {
        term.resize(self.size);
        let primary = self.screens[0].take().expect("validated primary");
        let primary_metadata = restore_grid(term.grid_mut(), primary, self.size, true);
        let (shape, charset, kitty) = if self.active == 1 {
            term.swap_alt();
            let alt = self.screens[1].take().expect("validated alternate");
            restore_grid(term.grid_mut(), alt, self.size, false)
        } else {
            primary_metadata
        };
        let mut cursor = term.grid().cursor.clone();
        let saved = term.grid().saved_cursor.clone();
        let mut modes = Vec::new();
        let mut dec = |n, bit| {
            let _ = write!(
                modes,
                "\x1b[?{n}{}",
                if self.modes & (1u64 << bit) != 0u64 {
                    "h"
                } else {
                    "l"
                }
            );
        };
        for (n, bit) in [
            (1, 4),
            (6, 8),
            (7, 9),
            (25, 13),
            (1000, 20),
            (1002, 21),
            (1003, 22),
            (1004, 23),
            (1005, 24),
            (1006, 25),
            (1007, 26),
            (1015, 27),
            (1016, 28),
            (2004, 36),
        ] {
            dec(n, bit);
        }
        let _ = write!(modes, "\x1b[{};{}r", self.top + 1, self.bottom + 1);
        let _ = write!(
            modes,
            "\x1b[4{}\x1b[20{}",
            if self.modes & 2 != 0 { "h" } else { "l" },
            if self.modes & 8 != 0 { "h" } else { "l" }
        );
        modes.extend_from_slice(if self.modes & (1 << 17) != 0 {
            b"\x1b="
        } else {
            b"\x1b>"
        });
        let shape = match shape {
            0 => 5,
            2 => 3,
            _ => 1,
        };
        let _ = write!(
            modes,
            "\x1b[{} q\x1b[={};1u",
            shape + u8::from(self.modes & (1 << 12) == 0),
            kitty
        );
        // Configure the active G0/G1 charset; the rest are left to incoming VT.
        for i in 0..2 {
            modes.extend_from_slice(if i == 0 { b"\x1b(" } else { b"\x1b)" });
            modes.push(if (charset >> (2 * i)) & 3 == 3 {
                b'0'
            } else {
                b'B'
            });
        }
        modes.push(if (charset >> 8) & 3 == 1 { 0x0e } else { 0x0f });
        // Reset and restore the tab stops independent of the current cursor.
        modes.extend_from_slice(b"\x1b[3g");
        for col in 0..self.size.cols {
            if self.tabs[col / 8] & (1 << (col % 8)) != 0 {
                let _ = write!(modes, "\x1b[{}G\x1bH", col + 1);
            }
        }
        parser.advance(term, &modes);
        cursor.charsets = term.grid().cursor.charsets;
        term.grid_mut().cursor = cursor;
        term.grid_mut().saved_cursor = saved;
        modes
    }
}

fn cursor(size: Size, x: usize, y: usize, wrap: bool, template: Cell) -> Result<Cursor<Cell>> {
    ensure!(
        x < size.cols && y < size.rows,
        "snapshot cursor out of bounds"
    );
    Ok(Cursor {
        point: Point::new(Line(y as i32), Column(x)),
        template,
        input_needs_wrap: wrap,
        ..Default::default()
    })
}

fn restore_grid(
    grid: &mut Grid<Cell>,
    mut screen: Screen,
    size: Size,
    history: bool,
) -> (u8, u16, u8) {
    let split = screen.active.len().saturating_sub(size.rows);
    let max = (MAX_CELLS / size.cols).min(4000).saturating_sub(size.rows);
    if history {
        let mut prior = Vec::new();
        for rows in screen.history.into_iter().rev() {
            prior.extend(rows);
        }
        prior.extend(screen.active.drain(..split));
        let start = prior.len().saturating_sub(max);
        let retained = prior.len() - start;
        // Allocate history using the existing bounded grid rotation, then fill
        // it by real logical line indices (no ANSI repaint/width guessing).
        let mut remaining = retained;
        while remaining > 0 {
            let batch = remaining.min(size.rows);
            grid.scroll_up::<Color>(&(Line(0)..Line(size.rows as i32)), batch);
            remaining -= batch;
        }
        for (i, row) in prior.into_iter().skip(start).enumerate() {
            set_row(grid, Line(i as i32 - retained as i32), row);
        }
    } else {
        screen.active.drain(..split);
    }
    for (i, row) in screen.active.into_iter().enumerate().take(size.rows) {
        set_row(grid, Line(i as i32), row);
    }
    grid.cursor = screen.cursor;
    grid.saved_cursor = screen.saved.unwrap_or_else(|| grid.cursor.clone());
    (screen.shape, screen.charset, screen.kitty)
}
fn set_row(grid: &mut Grid<Cell>, line: Line, row: Vec<Cell>) {
    for (x, cell) in row.into_iter().enumerate().take(grid.columns()) {
        grid[line][Column(x)] = cell;
    }
}
fn page(r: &mut Reader<'_>, total: &mut usize, terminal_cols: usize) -> Result<Vec<Vec<Cell>>> {
    let cols = r.u16()? as usize;
    let rows = r.u16()? as usize;
    let ns = r.u16()? as usize;
    let nl = r.u16()? as usize;
    ensure!(
        cols > 0 && cols <= MAX_DIM && rows <= MAX_CELLS && rows.saturating_mul(cols) <= MAX_CELLS,
        "invalid snapshot page size"
    );
    r.skip(12)?;
    let mut styles = BTreeMap::new();
    for _ in 0..ns {
        let id = r.u16()?;
        styles.insert(id, r.style()?);
    }
    let mut links = BTreeMap::new();
    for _ in 0..nl {
        let id = r.u16()?;
        links.insert(id, r.link()?);
    }
    let mut result = Vec::new();
    for _ in 0..rows {
        let flags = r.u8()?;
        let count = r.u16()? as usize;
        ensure!(count <= cols, "snapshot row exceeds page width");
        *total = total.saturating_add(cols.max(terminal_cols));
        ensure!(*total <= MAX_CELLS, "snapshot cell budget exceeded");
        let width = 1usize << ((flags >> 4) & 3);
        let raw = r.bytes(count * width)?;
        let mut row = Vec::with_capacity(count);
        for bytes in raw.chunks_exact(width) {
            let mut cell = Cell::default();
            if width <= 2 {
                let cp = if width == 1 {
                    u32::from(bytes[0])
                } else {
                    u16::from_le_bytes(bytes.try_into()?) as u32
                };
                cell.c = codepoint(cp)?;
            } else {
                let word = if width == 4 {
                    u32::from_le_bytes(bytes.try_into()?) as u64
                } else {
                    u64::from_le_bytes(bytes.try_into()?)
                };
                let id = ((word >> 26) & if width == 4 { 0x3f } else { 0xffff }) as u16;
                if id != 0 {
                    cell = styles
                        .get(&id)
                        .context("unknown snapshot cell style")?
                        .clone();
                }
                let content = ((word >> 2) & 0xffffff) as u32;
                match word & 3 {
                    0 | 1 => cell.c = codepoint(content)?,
                    2 => cell.bg = Color::Indexed(content as u8),
                    3 => {
                        cell.bg = Color::Spec(Rgb {
                            r: content as u8,
                            g: (content >> 8) as u8,
                            b: (content >> 16) as u8,
                        })
                    }
                    _ => unreachable!(),
                }
                if width == 8 {
                    cell.flags.insert(match (word >> 42) & 3 {
                        1 => Flags::WIDE_CHAR,
                        2 => Flags::WIDE_CHAR_SPACER,
                        3 => Flags::LEADING_WIDE_CHAR_SPACER,
                        _ => Flags::empty(),
                    });
                    let link = (word >> 48) as u16;
                    if link != 0 {
                        cell.set_hyperlink(
                            links
                                .get(&link)
                                .context("unknown snapshot hyperlink")?
                                .clone(),
                        );
                    }
                }
            }
            row.push(cell);
        }
        if flags & 1 != 0 {
            row.resize(cols, Cell::default());
            row[cols - 1].flags.insert(Flags::WRAPLINE);
        }
        result.push(row);
    }
    let marks = r.u32()? as usize;
    for _ in 0..marks {
        let y = r.u16()? as usize;
        let x = r.u16()? as usize;
        let n = r.u16()? as usize;
        ensure!(n <= 4096, "snapshot grapheme exceeds limit");
        let cell = result
            .get_mut(y)
            .and_then(|row| row.get_mut(x))
            .context("invalid grapheme address")?;
        for _ in 0..n {
            let cp = codepoint(r.u32()?)?;
            cell.push_zerowidth(cp);
        }
    }
    Ok(result)
}
fn codepoint(cp: u32) -> Result<char> {
    if cp == 0 {
        return Ok(' ');
    }
    let ch = char::from_u32(cp).context("invalid snapshot codepoint")?;
    Ok(if ch.is_control() { ' ' } else { ch })
}
