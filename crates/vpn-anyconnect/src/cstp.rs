//! Framing of the TLS channel (CSTP): `STF` and a version, the length of
//! the payload, a packet type and a zero byte, then the payload. Each
//! frame goes into a TLS record of its own, as servers expect.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context as Poller, Poll, ready};

use anyhow::{Context, bail};
use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAGIC: [u8; 4] = *b"STF\x01";
const HEADER: usize = 8;
/// Frames waiting to be written before packets are left in their queue.
const MAX_QUEUED: usize = 64;

pub const DATA: u8 = 0;
pub const DPD_REQUEST: u8 = 3;
pub const DPD_RESPONSE: u8 = 4;
pub const DISCONNECT: u8 = 5;
pub const KEEPALIVE: u8 = 7;
pub const TERMINATE: u8 = 9;

#[derive(Debug, PartialEq)]
pub struct Frame {
    pub kind: u8,
    pub payload: Bytes,
}

pub fn encode(kind: u8, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    let length = u16::try_from(payload.len()).ok().context("packet too large")?;
    let mut frame = Vec::with_capacity(HEADER + payload.len());
    frame.extend_from_slice(&MAGIC);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&[kind, 0]);
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Takes the next whole frame off `buffer`.
pub fn decode(buffer: &mut BytesMut) -> anyhow::Result<Option<Frame>> {
    if buffer.len() < HEADER {
        return Ok(None);
    }
    if buffer[..4] != MAGIC {
        bail!("invalid tunnel frame from the gateway");
    }
    let length = usize::from(u16::from_be_bytes([buffer[4], buffer[5]]));
    let kind = buffer[6];
    if buffer.len() < HEADER + length {
        return Ok(None);
    }
    buffer.advance(HEADER);
    Ok(Some(Frame { kind, payload: buffer.split_to(length).freeze() }))
}

/// Frames over a stream. Reads and writes progress together, so that
/// neither side can block the other when both have a lot to send.
pub struct Link<S> {
    stream: S,
    input: BytesMut,
    output: VecDeque<Vec<u8>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Link<S> {
    /// `read`: what came with the gateway's HTTP answer.
    pub fn new(stream: S, read: &[u8]) -> Self {
        Self { stream, input: BytesMut::from(read), output: VecDeque::new() }
    }

    pub fn stream(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn send(&mut self, kind: u8, payload: &[u8]) -> anyhow::Result<()> {
        self.output.push_back(encode(kind, payload)?);
        Ok(())
    }

    pub fn congested(&self) -> bool {
        self.output.len() >= MAX_QUEUED
    }

    /// The next frame received, `None` at the end of the stream. Meanwhile
    /// writes what is queued. Nothing is lost when cancelled.
    pub async fn next(&mut self) -> anyhow::Result<Option<Frame>> {
        poll_fn(|cx| {
            if let Poll::Ready(Err(e)) = self.poll_output(cx) {
                return Poll::Ready(Err(anyhow::Error::from(e).context("tunnel write failed")));
            }
            loop {
                if let Some(frame) = decode(&mut self.input)? {
                    return Poll::Ready(Ok(Some(frame)));
                }
                if ready!(self.poll_input(cx)).context("tunnel read failed")? == 0 {
                    return Poll::Ready(Ok(None));
                }
            }
        })
        .await
    }

    /// Writes all that is queued.
    pub async fn flush(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_output(cx)).await
    }

    fn poll_output(&mut self, cx: &mut Poller<'_>) -> Poll<io::Result<()>> {
        loop {
            // The stream's buffer is empty before each frame, so that it
            // takes it whole, in one record.
            ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
            let Some(frame) = self.output.front_mut() else { return Poll::Ready(Ok(())) };
            let written = ready!(Pin::new(&mut self.stream).poll_write(cx, frame))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            if written < frame.len() {
                frame.drain(..written);
            } else {
                self.output.pop_front();
            }
        }
    }

    fn poll_input(&mut self, cx: &mut Poller<'_>) -> Poll<io::Result<usize>> {
        let mut chunk = [0u8; 16 * 1024];
        let mut buffer = ReadBuf::new(&mut chunk);
        match ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buffer)) {
            Ok(()) => {
                self.input.extend_from_slice(buffer.filled());
                Poll::Ready(Ok(buffer.filled().len()))
            }
            // Closed without a TLS close_notify.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Poll::Ready(Ok(0)),
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn framing() {
        let frame = encode(DATA, &[0x45, 0, 0]).unwrap();
        assert_eq!(frame, [0x53, 0x54, 0x46, 1, 0, 3, 0, 0, 0x45, 0, 0]);
        let mut buffer = BytesMut::from(&frame[..7]);
        assert_eq!(decode(&mut buffer).unwrap(), None);
        buffer.extend_from_slice(&frame[7..10]);
        assert_eq!(decode(&mut buffer).unwrap(), None);
        buffer.extend_from_slice(&frame[10..]);
        buffer.extend_from_slice(&encode(KEEPALIVE, &[]).unwrap());
        assert_eq!(&decode(&mut buffer).unwrap().unwrap().payload[..], [0x45, 0, 0]);
        assert_eq!(decode(&mut buffer).unwrap(), Some(Frame { kind: KEEPALIVE, payload: Bytes::new() }));
        assert_eq!(decode(&mut buffer).unwrap(), None);
        assert!(encode(DATA, &[0; 65_536]).is_err());
        assert!(decode(&mut BytesMut::from(&b"HTTP/1.1 503"[..])).is_err());
    }

    #[test]
    fn random_input_never_panics() {
        let mut rng = StdRng::seed_from_u64(0x4353_5450);
        for _ in 0..3000 {
            let mut bytes = encode(rng.random(), &vec![0; rng.random_range(0..40)]).unwrap();
            let i = rng.random_range(0..bytes.len());
            bytes[i] = rng.random();
            let mut buffer = BytesMut::from(&bytes[..]);
            while let Ok(Some(_)) = decode(&mut buffer) {}
        }
    }

    /// Both ends full of data: a write that waits must not stop the reads.
    #[tokio::test]
    async fn both_directions_progress_together() {
        let (ours, mut theirs) = tokio::io::duplex(64);
        let mut link = Link::new(ours, &encode(KEEPALIVE, b"").unwrap());
        for _ in 0..10 {
            link.send(DATA, &[1; 500]).unwrap();
        }
        let peer = tokio::spawn(async move {
            // Writes everything before it reads anything.
            for _ in 0..10 {
                theirs.write_all(&encode(DATA, &[2; 500]).unwrap()).await.unwrap();
            }
            let mut received = vec![0; 10 * 508];
            theirs.read_exact(&mut received).await.unwrap();
            theirs.write_all(&encode(DISCONNECT, b"\xb0bye").unwrap()).await.unwrap();
            received
        });
        let mut kinds = Vec::new();
        while let Some(frame) = link.next().await.unwrap() {
            kinds.push(frame.kind);
        }
        assert_eq!(kinds.len(), 12);
        assert_eq!((kinds[0], kinds[11]), (KEEPALIVE, DISCONNECT));
        assert_eq!(peer.await.unwrap()[..8], encode(DATA, &[1; 500]).unwrap()[..8]);
    }
}
