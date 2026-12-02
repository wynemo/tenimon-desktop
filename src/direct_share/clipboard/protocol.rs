use serde::{Deserialize, Serialize};
use std::io::{self, ErrorKind};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
const MAX_CONTROL_BYTES: usize = 64 * 1024;
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    Ping {
        sequence: u64,
    },
    Pong {
        sequence: u64,
    },
    Goodbye,
    ClipboardOffer {
        revision: u64,
        generation: u64,
        format: ClipboardFormat,
        length: u32,
    },
    ClipboardRequest {
        revision: u64,
    },
    /// A bounded binary record follows, never JSON/base64.
    ClipboardData {
        revision: u64,
    },
    ClipboardApplied {
        revision: u64,
        generation: u64,
    },
    ClipboardRejected {
        revision: u64,
        generation: u64,
    },
    ClipboardPaused,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardFormat {
    Text,
    Png,
    Files,
}
pub async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &Message,
) -> io::Result<()> {
    let payload = serde_json::to_vec(message).map_err(invalid_data)?;
    if payload.len() > MAX_CONTROL_BYTES {
        return Err(invalid_data("control message too large"));
    }
    writer.write_u32(payload.len() as u32).await?;
    writer.write_all(&payload).await?;
    writer.flush().await
}

pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Message> {
    let len = reader.read_u32().await? as usize;
    if len == 0 || len > MAX_CONTROL_BYTES {
        return Err(invalid_data("invalid control message length"));
    }
    let mut payload = vec![0; len];
    reader.read_exact(&mut payload).await?;
    serde_json::from_slice(&payload).map_err(invalid_data)
}

fn invalid_data(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, error.to_string())
}
