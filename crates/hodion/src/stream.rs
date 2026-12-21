//! Bidirectional stream wrappers annotated with [`StreamIntent`].
//!
//! In **Phase 1** (single-path QUIC), [`StreamIntent`] is recorded for
//! structured observability and metadata only. Intent-driven multipath path
//! selection is scheduled for **Phase 4**.

use hodion_core::StreamIntent;
use hodion_transport::{QuicRecvStream, QuicSendStream};

use crate::error::HodionError;

/// A bidirectional logical stream belonging to a [`crate::Session`].
#[derive(Debug)]
pub struct BidiStream {
    send: SendStream,
    recv: RecvStream,
}

impl BidiStream {
    pub(crate) fn new(
        send: QuicSendStream,
        recv: QuicRecvStream,
        intent: Option<StreamIntent>,
    ) -> Self {
        Self {
            send: SendStream {
                inner: send,
                intent,
            },
            recv: RecvStream {
                inner: recv,
                intent,
            },
        }
    }

    /// Returns the locally declared [`StreamIntent`] if this stream was opened
    /// locally, or `None` if accepted from the remote peer.
    ///
    /// Note: in Phase 1 (single-path QUIC), this intent is used for metadata
    /// and tracing only; multipath scheduling takes effect in Phase 4.
    #[must_use]
    pub const fn intent(&self) -> Option<StreamIntent> {
        self.send.intent
    }

    /// Splits this bidirectional stream into independent send and receive
    /// halves.
    #[must_use]
    pub fn split(self) -> (SendStream, RecvStream) {
        (self.send, self.recv)
    }

    /// Writes all bytes in `data` into the sending half.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if writing fails.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), HodionError> {
        self.send.write_all(data).await
    }

    /// Gracefully finishes the sending half of the stream.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if the stream was already closed.
    pub fn finish(&mut self) -> Result<(), HodionError> {
        self.send.finish()
    }

    /// Reads up to `buf.len()` bytes from the receiving half, returning
    /// `Ok(None)` at clean end-of-stream.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if reading fails.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, HodionError> {
        self.recv.read(buf).await
    }

    /// Reads all remaining bytes up to `max_bytes` from the receiving half.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if reading fails or exceeds
    /// `max_bytes`.
    pub async fn read_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, HodionError> {
        self.recv.read_to_end(max_bytes).await
    }
}

/// Sending half of a bidirectional logical stream.
#[derive(Debug)]
pub struct SendStream {
    inner: QuicSendStream,
    intent: Option<StreamIntent>,
}

impl SendStream {
    /// Returns the locally declared [`StreamIntent`] if opened locally.
    #[must_use]
    pub const fn intent(&self) -> Option<StreamIntent> {
        self.intent
    }

    /// Writes all bytes in `data` into the stream.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if writing fails.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), HodionError> {
        Ok(self.inner.write_all(data).await?)
    }

    /// Gracefully finishes the sending half of the stream.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if the stream was already closed.
    pub fn finish(&mut self) -> Result<(), HodionError> {
        Ok(self.inner.finish()?)
    }

    /// Abruptly resets the sending half with an application error code.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if the stream was already closed.
    pub fn reset(&mut self, code: u32) -> Result<(), HodionError> {
        Ok(self.inner.reset(code)?)
    }
}

/// Receiving half of a bidirectional logical stream.
#[derive(Debug)]
pub struct RecvStream {
    inner: QuicRecvStream,
    intent: Option<StreamIntent>,
}

impl RecvStream {
    /// Returns the locally declared [`StreamIntent`] if opened locally.
    #[must_use]
    pub const fn intent(&self) -> Option<StreamIntent> {
        self.intent
    }

    /// Reads up to `buf.len()` bytes, returning `Ok(None)` at clean EOF.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if reading fails.
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, HodionError> {
        Ok(self.inner.read(buf).await?)
    }

    /// Reads all remaining bytes up to `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if reading fails or exceeds
    /// `max_bytes`.
    pub async fn read_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, HodionError> {
        Ok(self.inner.read_to_end(max_bytes).await?)
    }

    /// Requests that the remote peer stop sending on this stream.
    ///
    /// # Errors
    ///
    /// Returns [`HodionError::Transport`] if the stream was already closed.
    pub fn stop(&mut self, code: u32) -> Result<(), HodionError> {
        Ok(self.inner.stop(code)?)
    }
}
