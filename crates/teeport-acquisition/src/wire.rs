//! Bound plaintext HTTP wire bytes before the HTTP parser sees them.
use crate::Context;
use std::{
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) struct Bounded<'a, T> {
    inner: T,
    header_bytes: usize,
    header_count: usize,
    header_seen: usize,
    status: [u8; 13],
    lines: usize,
    tail: [u8; 4],
    header_done: bool,
    buffered: Vec<u8>,
    delivered: usize,
    remaining: u64,
    context: &'a Context,
    aggregate: u64,
    venice_errors: bool,
}
impl<'a, T> Bounded<'a, T> {
    pub(crate) fn new(
        inner: T,
        header_bytes: usize,
        header_count: usize,
        remaining: u64,
        context: &'a Context,
        aggregate: u64,
    ) -> Self {
        Self {
            inner,
            header_bytes,
            header_count,
            header_seen: 0,
            status: [0; 13],
            lines: 0,
            tail: [0; 4],
            header_done: false,
            buffered: Vec::new(),
            delivered: 0,
            remaining,
            context,
            aggregate,
            venice_errors: false,
        }
    }
    pub(crate) fn with_venice_errors(mut self) -> Self {
        self.venice_errors = true;
        self
    }
}
fn denied() -> io::Error {
    io::Error::other("resource_limit")
}

/// Inspect the complete original header block before Hyper can combine fields
/// or choose between conflicting framing declarations.
fn audit_framing(bytes: &[u8]) -> io::Result<()> {
    if bytes.iter().enumerate().any(|(n, b)| {
        (*b == b'\n' && (n == 0 || bytes[n - 1] != b'\r'))
            || (*b == b'\r' && bytes.get(n + 1) != Some(&b'\n'))
    }) {
        return Err(io::Error::other("evidence_malformed"));
    }
    let mut fields = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut fields);
    if !matches!(response.parse(bytes), Ok(httparse::Status::Complete(n)) if n == bytes.len()) {
        return Err(io::Error::other("evidence_malformed"));
    }
    let mut length = false;
    let mut transfer = false;
    for field in response.headers.iter() {
        if field.name.eq_ignore_ascii_case("content-length") {
            let value = field.value;
            if length
                || value.is_empty()
                || !value.iter().all(u8::is_ascii_digit)
                || (value.len() > 1 && value[0] == b'0')
                || value
                    .iter()
                    .try_fold(0_u64, |n, b| {
                        n.checked_mul(10)?.checked_add((b - b'0') as u64)
                    })
                    .is_none()
            {
                return Err(io::Error::other("evidence_malformed"));
            }
            length = true;
        } else if field.name.eq_ignore_ascii_case("transfer-encoding") {
            if transfer
                || !field.value.eq_ignore_ascii_case(b"chunked")
                || response.version != Some(1)
            {
                return Err(io::Error::other("evidence_malformed"));
            }
            transfer = true;
        }
    }
    // EOF-delimited acquisition is deliberately unsupported. A single explicit
    // framing declaration is required even for an empty HTTP 200 response.
    if length == transfer {
        return Err(io::Error::other("evidence_malformed"));
    }
    Ok(())
}

/// Bound encrypted socket input as well as the separately bounded HTTP wire.
/// TLS record/handshake overhead is not evidence data; it has its own finite cap.
pub(crate) struct SocketBound<T> {
    inner: T,
    remaining: u64,
}
impl<T> SocketBound<T> {
    pub(crate) fn new(inner: T, remaining: u64) -> Self {
        Self { inner, remaining }
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for SocketBound<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.remaining == 0 {
            return Poll::Ready(Err(denied()));
        }
        let mut scratch = [0u8; 8192];
        let cap = out
            .remaining()
            .min(scratch.len())
            .min(this.remaining as usize);
        let mut read = ReadBuf::new(&mut scratch[..cap]);
        match Pin::new(&mut this.inner).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                this.remaining -= read.filled().len() as u64;
                out.put_slice(read.filled());
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for SocketBound<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, b)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for Bounded<'_, T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.header_done && this.delivered < this.buffered.len() {
            let count = out.remaining().min(this.buffered.len() - this.delivered);
            out.put_slice(&this.buffered[this.delivered..this.delivered + count]);
            this.delivered += count;
            if this.delivered == this.buffered.len() {
                this.buffered.clear();
                this.delivered = 0;
            }
            return Poll::Ready(Ok(()));
        }
        // Scratch also bounds speculative reads and prevents disallowed bytes
        // from reaching Hyper. No unbounded header-line accumulation.
        let mut scratch = [0u8; 8192];
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let mut cap = out
                .remaining()
                .min(scratch.len())
                .min(this.remaining as usize);
            if !this.header_done {
                cap = cap.min(this.header_bytes.saturating_sub(this.header_seen));
            }
            // Reserve before reading, so simultaneous connections cannot collectively
            // read past the request's raw wire budget. Pending/short reads refund
            // only the unused reservation, never bytes already received.
            let mut reserved = 0;
            let reserve = this.context.bytes.fetch_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |n| {
                    reserved = (cap as u64).min(this.aggregate.saturating_sub(n));
                    if reserved == 0 {
                        None
                    } else {
                        Some(n + reserved)
                    }
                },
            );
            if reserve.is_err() {
                return Poll::Ready(Err(denied()));
            }
            cap = reserved as usize;
            let mut read = ReadBuf::new(&mut scratch[..cap]);
            let result = Pin::new(&mut this.inner).poll_read(cx, &mut read);
            let used = read.filled().len() as u64;
            this.context
                .bytes
                .fetch_sub(reserved - used, std::sync::atomic::Ordering::SeqCst);
            match result {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            let bytes = read.filled();
            if bytes.is_empty() && !this.header_done {
                return Poll::Ready(Err(io::Error::other("evidence_malformed")));
            }
            this.remaining -= bytes.len() as u64;
            for &b in bytes {
                if !this.header_done {
                    this.header_seen += 1;
                    if this.header_seen <= 13 {
                        this.status[this.header_seen - 1] = b;
                        let allowed_error = this.venice_errors
                            && [b"401", b"403", b"429"]
                                .iter()
                                .any(|code| &this.status[9..12] == *code)
                            && (&this.status[..9] == b"HTTP/1.1 "
                                || &this.status[..9] == b"HTTP/1.0 ")
                            && this.status[12] == b' ';
                        if this.header_seen == 13
                            && this.status != *b"HTTP/1.1 200 "
                            && this.status != *b"HTTP/1.0 200 "
                            && !allowed_error
                        {
                            return Poll::Ready(Err(io::Error::other("verifier_unavailable")));
                        }
                    }
                    this.tail.rotate_left(1);
                    this.tail[3] = b;
                    if b == b'\n' {
                        this.lines += 1;
                    }
                    // Status line + header lines + terminating empty line.
                    if this.header_seen > this.header_bytes || this.lines > this.header_count + 2 {
                        return Poll::Ready(Err(denied()));
                    }
                    if this.tail == *b"\r\n\r\n" {
                        this.buffered.extend_from_slice(bytes);
                        if let Err(error) = audit_framing(&this.buffered[..this.header_seen]) {
                            return Poll::Ready(Err(error));
                        }
                        this.header_done = true;
                    }
                }
            }
            if this.header_done {
                if !this.buffered.is_empty() {
                    let count = out.remaining().min(this.buffered.len());
                    out.put_slice(&this.buffered[..count]);
                    this.delivered = count;
                    if count == this.buffered.len() {
                        this.buffered.clear();
                        this.delivered = 0;
                    }
                } else {
                    out.put_slice(bytes);
                }
                return Poll::Ready(Ok(()));
            }
            this.buffered.extend_from_slice(bytes);
        }
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Bounded<'_, T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, b)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
