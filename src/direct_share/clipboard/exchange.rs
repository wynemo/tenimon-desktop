//! Clipboard sockets are capabilities scoped to an exclusive input lease.
//! Native operations run off the async runtime; content is never logged.
use super::protocol::{ClipboardFormat, Message, read_message, write_message};
use anyhow::{Result, bail, ensure};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    time::{Duration, timeout},
};

pub const MAX_TEXT: usize = 1024 * 1024;
pub const MAX_IMAGE: usize = 32 * 1024 * 1024;
pub const MAX_PIXELS: usize = 16 * 1024 * 1024;
pub const MAX_FILES: usize = 64 * 1024 * 1024;
// File preparation and transfer can take longer than a control heartbeat.
pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);
// A viewer paste waits this long for unsupported content to be replaced by a
// supported copy before cancelling. Browsers briefly publish proprietary and
// then plain text on the same pasteboard change, which reads as unsupported.
pub const SETTLE_GRACE: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub struct Content {
    pub format: ClipboardFormat,
    pub bytes: Arc<Vec<u8>>,
}
impl Content {
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.bytes.is_empty(), "empty clipboard content");
        match self.format {
            ClipboardFormat::Text => {
                ensure!(self.bytes.len() <= MAX_TEXT, "clipboard text exceeds limit");
                let text = std::str::from_utf8(&self.bytes)?;
                ensure!(!text.contains('\0'), "clipboard text contains NUL");
            }
            ClipboardFormat::Png => ensure!(
                self.bytes.len() <= MAX_IMAGE,
                "clipboard image exceeds limit"
            ),
            ClipboardFormat::Files => ensure!(
                self.bytes.len() <= MAX_FILES,
                "clipboard files exceed limit"
            ),
        }
        Ok(())
    }
}

/// Implementations check desktop availability and the native version again
/// immediately before writing. A mismatch leaves the user's clipboard intact.
pub trait Backend: Send + Sync {
    fn available(&self) -> bool;
    fn version(&self) -> u64;
    fn notice(&self, _message: &str) {}
    fn read(&self) -> Result<Option<Content>>;
    fn write(&self, expected: u64, content: &Content) -> Result<Option<u64>>;
    /// Native backends recheck this after expensive decoding, immediately before
    /// changing the system clipboard, so cancelled work cannot commit later.
    fn write_guarded(
        &self,
        expected: u64,
        content: &Content,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<Option<u64>> {
        if allowed() {
            self.write(expected, content)
        } else {
            Ok(None)
        }
    }
}

#[derive(Clone, Copy)]
pub struct Permissions {
    pub send: bool,
    pub receive: bool,
}

struct Packet {
    message: Message,
    content: Option<Content>,
}
// A dedicated reader keeps partial reads alive across timer ticks. Cancelling a
// read_message future in select! would corrupt framing on a slow proxy.
async fn read_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    offer: &mut Option<(u64, ClipboardFormat, usize)>,
) -> Result<Packet> {
    let message = timeout(TRANSFER_TIMEOUT, read_message(reader)).await??;
    let mut content = None;
    match &message {
        Message::ClipboardOffer {
            revision,
            format,
            length,
            ..
        } => {
            let limit = match format {
                ClipboardFormat::Text => MAX_TEXT,
                ClipboardFormat::Png => MAX_IMAGE,
                ClipboardFormat::Files => MAX_FILES,
            };
            ensure!(
                *length > 0 && *length as usize <= limit,
                "clipboard offer exceeds limit"
            );
            *offer = Some((*revision, *format, *length as usize));
        }
        Message::ClipboardData { revision } => {
            let (expected, format, length) = offer
                .take()
                .ok_or_else(|| anyhow::anyhow!("unsolicited clipboard data"))?;
            ensure!(*revision == expected, "clipboard revision mismatch");
            let mut bytes = vec![0; length];
            timeout(TRANSFER_TIMEOUT, reader.read_exact(&mut bytes)).await??;
            let value = Content {
                format,
                bytes: Arc::new(bytes),
            };
            value.validate()?;
            content = Some(value);
        }
        _ => {}
    }
    Ok(Packet { message, content })
}
async fn send<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &Message,
    content: Option<&Content>,
) -> Result<()> {
    timeout(TRANSFER_TIMEOUT, async {
        write_message(writer, message).await?;
        if let Some(content) = content {
            // Keep writes bounded rather than passing a huge slice downstream.
            for chunk in content.bytes.chunks(64 * 1024) {
                writer.write_all(chunk).await?;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await??;
    Ok(())
}
async fn advertise<W: AsyncWrite + Unpin>(
    writer: &mut W,
    revision: u64,
    generation: u64,
    content: &Content,
) -> Result<()> {
    send(
        writer,
        &Message::ClipboardOffer {
            revision,
            generation,
            format: content.format,
            length: content.bytes.len() as u32,
        },
        None,
    )
    .await
}

/// Server generations arbitrate simultaneous copies. Client proposals carry
/// their last observed generation; stale proposals are retried after rejection.
#[derive(Default)]
pub struct Progress {
    pub settled_version: AtomicU64,
    pub healthy: AtomicBool,
    pub requested: AtomicBool,
    pub unsupported: AtomicBool,
    pub synced: AtomicBool,
}
struct ProgressGuard(Option<Arc<Progress>>);
impl Drop for ProgressGuard {
    fn drop(&mut self) {
        if let Some(progress) = &self.0 {
            progress.healthy.store(false, Ordering::Release);
        }
    }
}

pub async fn exchange_with_progress<S: AsyncRead + AsyncWrite + Unpin + Send>(
    stream: S,
    backend: Arc<dyn Backend>,
    permissions: Permissions,
    server: bool,
    progress: Option<Arc<Progress>>,
) -> Result<()> {
    let _progress_guard = ProgressGuard(progress.clone());
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (packets, mut incoming) = mpsc::channel(1);
    let reading = async {
        let mut offer = None;
        loop {
            let packet = read_packet(&mut reader, &mut offer).await?;
            if packets.send(packet).await.is_err() {
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let processing = async {
        let mut tick = tokio::time::interval(Duration::from_millis(150));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut heartbeat = tokio::time::interval(Duration::from_secs(2));
        let mut version = backend.version();
        let settle = |version| {
            if let Some(progress) = &progress {
                progress.settled_version.store(version, Ordering::Release);
                progress.synced.store(true, Ordering::Release);
                progress.unsupported.store(false, Ordering::Release);
            }
        };
        if let Some(p) = &progress {
            p.settled_version.store(version, Ordering::Release);
        }
        if let Some(progress) = &progress {
            progress.healthy.store(true, Ordering::Release);
        }
        let mut pending_version = version;
        let mut available = backend.available();
        let mut generation = 0u64;
        let mut revision = 0u64;
        let mut pending: Option<(u64, Content)> = None;
        // Incoming revision, server generation, native clipboard version.
        let mut receiving: Option<(u64, u64, u64)> = None;
        let mut retry = false;
        loop {
            tokio::select! {
                _ = heartbeat.tick() => send(&mut writer, &Message::Ping {sequence:0}, None).await?,
                _ = tick.tick() => {
                    let now_available = backend.available();
                    if !now_available || !available {
                        version = backend.version();
                        pending = None;
                        receiving = None;
                        if available && !now_available { send(&mut writer, &Message::ClipboardPaused, None).await?; }
                        available = now_available;
                        if let Some(p) = &progress {
                            p.synced.store(false, Ordering::Release);
                            p.requested.store(false, Ordering::Release);
                            p.unsupported.store(!now_available, Ordering::Release);
                        }
                        continue;
                    }
                    let current = backend.version();
                    let requested = progress.as_ref().is_some_and(|p| p.requested.swap(false, Ordering::AcqRel));
                    if requested {
                        if let Some(p) = &progress { p.settled_version.store(u64::MAX, Ordering::Release); }
                    }
                    if current == version && !requested {
                        if retry && let Some((id,content))=&pending {
                            advertise(&mut writer,*id,generation,content).await?;
                        }
                        retry=false;
                        continue;
                    }
                    version = current;
                    pending = None;
                    if !permissions.send { continue; }
                    let native = backend.clone();
                    let value = tokio::task::spawn_blocking(move || native.read()).await??;
                    // Never advertise an inconsistent snapshot.
                    if current != backend.version() { continue; }
                    if let Some(content) = value {
                        if let Some(p) = &progress { p.unsupported.store(false, Ordering::Release); }
                        content.validate()?;
                        revision = revision.checked_add(1).ok_or_else(|| anyhow::anyhow!("clipboard revision exhausted"))?;
                        if server { generation += 1; }
                        tracing::info!(server, revision, generation, format = ?content.format, bytes = content.bytes.len(),
                            "Clipboard content offered");
                        advertise(&mut writer, revision, generation, &content).await?;
                        pending_version=current;
                        pending = Some((revision,content));
                    } else {
                        if let Some(p) = &progress { p.unsupported.store(true, Ordering::Release); }
                        backend.notice("Clipboard content is unsupported or exceeds the size limit; copy supported content and retry");
                    }
                }
                packet = incoming.recv() => {
                    let Some(packet) = packet else { bail!("clipboard disconnected"); };
                    match packet.message {
                        Message::Ping {sequence} => send(&mut writer, &Message::Pong {sequence}, None).await?,
                        Message::Pong {..} => {},
                        Message::ClipboardPaused => {
                            receiving=None; pending=None; version=backend.version();
                            if let Some(p) = &progress {
                                p.synced.store(false, Ordering::Release);
                                p.unsupported.store(true, Ordering::Release);
                            }
                        },
                        Message::ClipboardOffer { revision: id, generation: offered, format, length } => {
                            tracing::info!(server, revision = id, generation = offered, ?format, bytes = length,
                                "Clipboard offer received");
                            ensure!(permissions.receive, "clipboard receiving disabled");
                            if !backend.available() || (server && offered != generation) || (!server && offered < generation) {
                                send(&mut writer,&Message::ClipboardRejected {revision:id,generation},None).await?;
                                continue;
                            }
                            if !server { generation = offered; }
                            receiving = Some((id,offered,backend.version()));
                            send(&mut writer,&Message::ClipboardRequest {revision:id},None).await?;
                        }
                        Message::ClipboardRequest {revision:id} => {
                            ensure!(permissions.send, "clipboard sending disabled");
                            if backend.available() && let Some((sent,content))=&pending && *sent==id {
                                send(&mut writer,&Message::ClipboardData {revision:id},Some(content)).await?;
                            }
                        }
                        Message::ClipboardData {revision:id} => {
                            let Some((expected,offered,baseline)) = receiving.take() else { continue; };
                            if id!=expected || !backend.available() { continue; }
                            // Detect a local copy even when it occurred between timer ticks.
                            if server && (offered!=generation || baseline!=version) {
                                send(&mut writer,&Message::ClipboardRejected {revision:id,generation},None).await?;
                                continue;
                            }
                            let content=packet.content.ok_or_else(|| anyhow::anyhow!("missing clipboard content"))?;
                            let native=backend.clone();
                            let to_write=content.clone();
                            let result=tokio::task::spawn_blocking(move || native.write(baseline,&to_write)).await??;
                            if let Some(written)=result {
                                tracing::info!(server, revision = id, format = ?content.format, bytes = content.bytes.len(),
                                    "Clipboard content applied to system clipboard");
                                version=written;
                                settle(written);
                                pending=None;
                                if server { generation+=1; }
                                send(&mut writer,&Message::ClipboardApplied {revision:id,generation},None).await?;
                                // Echo the authoritative commit. Otherwise crossing
                                // copies could leave each endpoint with the other's
                                // old value despite both transfers being acknowledged.
                                if server && permissions.send {
                                    revision+=1;
                                    advertise(&mut writer,revision,generation,&content).await?;
                                    pending=Some((revision,content));
                                }
                            } else {
                                tracing::info!(server, revision = id, "Clipboard write skipped after local clipboard or desktop changed");
                                send(&mut writer,&Message::ClipboardRejected {revision:id,generation},None).await?;
                            }
                        }
                        Message::ClipboardApplied {revision:id,generation:applied} => {
                            if !server { generation=generation.max(applied); }
                            if pending.as_ref().is_some_and(|(sent,_)| *sent==id) {
                                if pending.as_ref().is_some_and(|(_,content)| content.format==ClipboardFormat::Files) {
                                    backend.notice("Files synced; ready to paste");
                                }
                                settle(pending_version); pending=None;
                            }
                            else if !server && let Some((id,content))=&pending {
                                advertise(&mut writer,*id,generation,content).await?;
                            }
                        }
                        Message::ClipboardRejected {revision:id,generation:current} => {
                            if !server {
                                generation=generation.max(current);
                                if backend.available() && let Some((sent,content))=&pending && *sent==id {
                                    let _=content;
                                    retry=true;
                                }
                            }
                        }
                        Message::Goodbye => return Ok(()),
                    }
                }
            }
        }
    };
    tokio::pin!(reading, processing);
    tokio::select! { result=&mut reading=>result, result=&mut processing=>result }
}
