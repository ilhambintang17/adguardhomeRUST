//! DNSCrypt packet padding and TCP message framing.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::Error;

const MIN_UDP_QUESTION_SIZE: usize = 256;
const MIN_DNS_PACKET_SIZE: usize = 17;
const MAX_DNS_PACKET_SIZE: usize = u16::MAX as usize;

/// Applies DNSCrypt ISO/IEC 7816-4 padding, with a minimum 256-byte payload
/// rounded up to a 64-byte boundary.
pub(crate) fn pad(packet: &[u8]) -> Vec<u8> {
    let with_marker = packet.len() + 1;
    let target = (with_marker / 64 + 1) * 64;
    let target = target.max(MIN_UDP_QUESTION_SIZE);
    let mut padded = Vec::with_capacity(target);
    padded.extend_from_slice(packet);
    padded.push(0x80);
    padded.resize(target, 0);
    padded
}

/// Removes DNSCrypt ISO/IEC 7816-4 padding.
pub(crate) fn unpad(packet: &[u8]) -> Result<&[u8], Error> {
    let mut end = packet.len();
    while end > 0 {
        end -= 1;
        match packet[end] {
            0 => continue,
            0x80 if end >= MIN_DNS_PACKET_SIZE => return Ok(&packet[..end]),
            _ => return Err(Error::msg("invalid padding")),
        }
    }
    Err(Error::msg("invalid padding"))
}

/// Reads one two-byte length-prefixed DNSCrypt TCP message.
pub(crate) async fn read_tcp_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, Error> {
    let size = reader
        .read_u16()
        .await
        .map_err(|e| Error::msg(format!("reading msg len: {e}")))? as usize;
    if size > MAX_DNS_PACKET_SIZE {
        return Err(Error::msg("dnscrypt query is too large"));
    }
    let mut packet = vec![0; size];
    reader
        .read_exact(&mut packet)
        .await
        .map_err(|e| Error::msg(format!("reading full message: {e}")))?;
    Ok(packet)
}

/// Writes a two-byte length-prefixed DNSCrypt TCP message.
pub(crate) async fn write_tcp_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    packet: &[u8],
) -> Result<(), Error> {
    let size =
        u16::try_from(packet.len()).map_err(|_| Error::msg("dnscrypt query is too large"))?;
    // One write, so the length does not travel in a segment of its own.
    let mut frame = Vec::with_capacity(2 + packet.len());
    frame.extend_from_slice(&size.to_be_bytes());
    frame.extend_from_slice(packet);
    writer
        .write_all(&frame)
        .await
        .map_err(|e| Error::msg(format!("writing to connection: {e}")))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    #[test]
    fn padding_rounds_up_and_roundtrips() {
        for len in [17, 55, 255, 256, 511, 512] {
            let original = vec![0x31; len];
            let padded = pad(&original);
            assert!(padded.len() >= MIN_UDP_QUESTION_SIZE);
            assert_eq!(padded.len() % 64, 0);
            assert_eq!(unpad(&padded).unwrap(), original);
        }
    }

    #[test]
    fn padding_rejects_missing_or_malformed_delimiter() {
        for packet in [&[][..], &[0; 17][..], &[0x80; 17][..], &[0x80, 0][..]] {
            assert_eq!(unpad(packet).unwrap_err().to_string(), "invalid padding");
        }
    }

    #[derive(Default)]
    struct CountingWriter {
        writes: usize,
        data: Vec<u8>,
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buffer: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.writes += 1;
            self.data.extend_from_slice(buffer);
            std::task::Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    #[tokio::test]
    async fn frame_is_written_at_once() {
        let mut writer = CountingWriter::default();
        write_tcp_frame(&mut writer, b"abc").await.unwrap();
        assert_eq!(writer.data, b"\x00\x03abc");
        assert_eq!(writer.writes, 1);
    }
}
