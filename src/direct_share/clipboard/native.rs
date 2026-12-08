// Adapted from myremoteapp native clipboard backend.
use super::exchange::{Backend, Content, MAX_IMAGE, MAX_PIXELS, MAX_TEXT};
use super::protocol::ClipboardFormat;
use anyhow::{Result, ensure};
use arboard::{Clipboard, ImageData};
use std::{
    borrow::Cow,
    io::Cursor,
    sync::{Arc, atomic::AtomicBool},
};

use super::files;

#[derive(Default)]
pub struct Native {
    // Retain previous bundles too: an application may still be copying them.
    received: std::sync::Mutex<ReceivedFiles>,
    pub status: Option<super::Status>,
    #[cfg(windows)]
    active: Arc<AtomicBool>,
    #[cfg(windows)]
    writer: std::sync::Mutex<Option<super::windows::Writer>>,
}
#[derive(Default)]
struct ReceivedFiles {
    bundles: Vec<files::Staged>,
    bytes: usize,
}
impl Native {
    pub fn new(status: super::Status, _active: Arc<AtomicBool>) -> Self {
        Self {
            status: Some(status),
            #[cfg(windows)]
            active: _active,
            ..Self::default()
        }
    }
    fn report(&self, message: &str) {
        if let Some(status) = &self.status {
            let _ = status.try_send(message.to_owned());
        }
    }
}
impl Backend for Native {
    fn notice(&self, message: &str) {
        self.report(message);
    }
    fn available(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            unsafe { tenimon_capture_locked() == 0 }
        }
        #[cfg(target_os = "linux")]
        {
            false
        }
        #[cfg(target_os = "windows")]
        {
            tenimon::screen_share::windows::current_desktop_name()
                .is_some_and(|name| name.eq_ignore_ascii_case("Default"))
        }
    }
    fn version(&self) -> u64 {
        #[cfg(target_os = "linux")]
        {
            0
        }
        #[cfg(target_os = "macos")]
        unsafe {
            unsafe extern "C" {
                fn tenimon_clipboard_version() -> u64;
            }
            tenimon_clipboard_version()
        }
        #[cfg(target_os = "windows")]
        unsafe {
            u64::from(windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber())
        }
    }
    fn read(&self) -> Result<Option<Content>> {
        if !self.available() {
            return Ok(None);
        }
        let mut clipboard = Clipboard::new()?;
        if let Ok(paths) = clipboard.get().file_list() {
            return match files::pack(&paths) {
                Ok(bytes) => {
                    self.report(&format!(
                        "Syncing clipboard files ({:.1} MiB)…",
                        bytes.len() as f64 / (1024.0 * 1024.0)
                    ));
                    Ok(Some(Content {
                        format: ClipboardFormat::Files,
                        bytes: Arc::new(bytes),
                    }))
                }
                Err(error) => {
                    self.report(&format!("Clipboard files skipped: {error:#}"));
                    Ok(None)
                }
            };
        }
        if let Ok(image) = clipboard.get_image() {
            if image
                .width
                .checked_mul(image.height)
                .is_none_or(|pixels| pixels > MAX_PIXELS)
            {
                return Ok(None);
            }
            let bytes = encode(&image)?;
            if bytes.len() <= MAX_IMAGE {
                return Ok(Some(Content {
                    format: ClipboardFormat::Png,
                    bytes: Arc::new(bytes),
                }));
            }
            return Ok(None);
        }
        if let Ok(text) = clipboard.get_text()
            && !text.is_empty()
            && text.len() <= MAX_TEXT
            && !text.contains('\0')
        {
            return Ok(Some(Content {
                format: ClipboardFormat::Text,
                bytes: Arc::new(text.into_bytes()),
            }));
        }
        Ok(None)
    }
    fn write(&self, expected: u64, content: &Content) -> Result<Option<u64>> {
        self.write_guarded(expected, content, &|| true)
    }
    fn write_guarded(
        &self,
        expected: u64,
        content: &Content,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<Option<u64>> {
        content.validate()?;
        if content.format == ClipboardFormat::Files {
            let mut received = self.received.lock().unwrap();
            ensure!(
                received.bundles.len() < 32
                    && received.bytes + content.bytes.len() <= 256 * 1024 * 1024,
                "剪贴板文件暂存已满，请完成粘贴后重启本端程序"
            );
            let staged = files::unpack(&content.bytes)?;
            if !allowed() || !self.available() || self.version() != expected {
                return Ok(None);
            }
            #[cfg(windows)]
            let written = {
                let mut writer = self.writer.lock().unwrap();
                if writer.is_none() {
                    *writer = Some(super::windows::Writer::new()?);
                }
                let Some(written) =
                    writer
                        .as_ref()
                        .unwrap()
                        .write(expected, &staged.roots, self.active.clone())?
                else {
                    return Ok(None);
                };
                written
            };
            #[cfg(not(windows))]
            let written = {
                let mut clipboard = Clipboard::new()?;
                if !allowed() || !self.available() || self.version() != expected {
                    return Ok(None);
                }
                clipboard.set().file_list(&staged.roots)?;
                self.version()
            };
            received.bytes += content.bytes.len();
            received.bundles.push(staged);
            self.report("Files received; paste into Finder / File Explorer before disconnecting");
            return Ok(Some(written));
        }
        // Decode before the final version check, as a large image can take time.
        let image = if content.format == ClipboardFormat::Png {
            Some(decode(&content.bytes)?)
        } else {
            None
        };
        let mut clipboard = Clipboard::new()?;
        if !allowed() || !self.available() || self.version() != expected {
            return Ok(None);
        }
        if let Some(image) = image {
            clipboard.set_image(image)?;
        } else {
            clipboard.set_text(std::str::from_utf8(&content.bytes)?)?;
        }
        Ok(Some(self.version()))
    }
}

fn encode(image: &ImageData<'_>) -> Result<Vec<u8>> {
    ensure!(
        image.width > 0
            && image.height > 0
            && image
                .width
                .checked_mul(image.height)
                .is_some_and(|n| n <= MAX_PIXELS),
        "剪贴板图片尺寸超限"
    );
    ensure!(
        image.bytes.len() == image.width * image.height * 4,
        "剪贴板图片数据不完整"
    );
    let mut bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut bytes, image.width as u32, image.height as u32);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.write_header()?.write_image_data(&image.bytes)?;
    }
    Ok(bytes)
}
fn decode(bytes: &[u8]) -> Result<ImageData<'static>> {
    ensure!(bytes.len() <= MAX_IMAGE, "剪贴板图片超限");
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: MAX_PIXELS * 8,
        },
    );
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info()?;
    let info = reader.info();
    let (width, height) = (info.width as usize, info.height as usize);
    ensure!(
        width > 0 && height > 0 && width.checked_mul(height).is_some_and(|n| n <= MAX_PIXELS),
        "剪贴板图片尺寸超限"
    );
    ensure!(info.animation_control.is_none(), "不支持动画剪贴板图片");
    let size = reader
        .output_buffer_size()
        .ok_or_else(|| anyhow::anyhow!("剪贴板图片尺寸溢出"))?;
    ensure!(size <= MAX_PIXELS * 4, "剪贴板图片解码超限");
    let mut pixels = vec![0; size];
    let output = reader.next_frame(&mut pixels)?;
    let source = &pixels[..output.buffer_size()];
    let rgba = match output.color_type {
        png::ColorType::Rgba => source.to_vec(),
        png::ColorType::Rgb => source
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[1], p[2], 255])
            .collect(),
        png::ColorType::Grayscale => source.iter().flat_map(|p| [*p, *p, *p, 255]).collect(),
        png::ColorType::GrayscaleAlpha => source
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[0], p[0], p[1]])
            .collect(),
        _ => anyhow::bail!("不支持的剪贴板图片格式"),
    };
    ensure!(rgba.len() == width * height * 4, "剪贴板图片数据不完整");
    Ok(ImageData {
        width,
        height,
        bytes: Cow::Owned(rgba),
    })
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn tenimon_capture_locked() -> i32;
}
