//! Common lossless envelope around the unmodified Kitty/VT stream.
//! Each independently decodable block is at most 64 KiB, with no batching delay.
use super::*;
use flate2::{Compression, write::ZlibEncoder};

const BLOCK: usize = 64 * 1024;

pub(super) fn negotiated(stream: &ServerStream) -> bool {
    stream.get_ref().1.alpn_protocol() == Some(ALPN)
}

pub(super) async fn write(
    writer: &mut (impl AsyncWriteExt + Unpin),
    framed: bool,
    bytes: &[u8],
) -> io::Result<()> {
    if !framed {
        return writer.write_all(bytes).await;
    }
    for block in bytes.chunks(BLOCK) {
        // Recover Base64 redundancy without parsing or changing Kitty sequences.
        // Skip tiny control messages; send raw if compression is not worthwhile.
        let zipped = if block.len() >= 256 {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(block)?;
            encoder.finish()?
        } else {
            Vec::new()
        };
        let compressed = !zipped.is_empty() && zipped.len() + 16 < block.len();
        let payload = if compressed { zipped.as_slice() } else { block };
        let mut frame = Vec::with_capacity(9 + payload.len());
        frame.push(u8::from(compressed));
        frame.extend_from_slice(&(block.len() as u32).to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        writer.write_all(&frame).await?;
    }
    Ok(())
}
