//! Poll-boundary authorization. Pending never consumes an initial authorization.
use crate::InferenceError;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) struct WriteGate<'a, I, Observation> {
    pub inner: I,
    pub observe: Box<dyn FnMut() -> Result<Observation, InferenceError> + Send + 'a>,
    pub commit:
        Box<dyn FnMut(Observation) -> Result<tokio::time::Instant, InferenceError> + Send + 'a>,
    pub check: Box<dyn FnMut() -> Result<(), InferenceError> + Send + 'a>,
    pub failed: Box<dyn FnMut(InferenceError) + Send + 'a>,
    pub accepted: bool,
    pub timer: Option<Pin<Box<tokio::time::Sleep>>>,
}
impl<I, O> WriteGate<'_, I, O> {
    fn check_live(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if !self.accepted {
            return Ok(());
        }
        use std::future::Future;
        let result = if self
            .timer
            .as_mut()
            .is_some_and(|t| t.as_mut().poll(cx).is_ready())
        {
            Err(InferenceError::Deadline)
        } else {
            (self.check)()
        };
        self.map(result)
    }
    fn map<T>(&mut self, result: Result<T, InferenceError>) -> io::Result<T> {
        result.map_err(|error| {
            (self.failed)(error);
            io::ErrorKind::PermissionDenied.into()
        })
    }
}
impl<I: AsyncRead + Unpin, O> AsyncRead for WriteGate<'_, I, O> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_live(cx)?;
        Pin::new(&mut this.inner).poll_read(cx, output)
    }
}
impl<I: AsyncWrite + Unpin, O> AsyncWrite for WriteGate<'_, I, O> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.check_live(cx)?;
        let observation = if this.accepted {
            None
        } else {
            let observed = (this.observe)();
            Some(this.map(observed)?)
        };
        match Pin::new(&mut this.inner).poll_write(cx, bytes) {
            Poll::Ready(Ok(n)) if n > 0 => {
                if let Some(observation) = observation {
                    let committed = (this.commit)(observation);
                    let deadline = this.map(committed)?;
                    this.timer = Some(Box::pin(tokio::time::sleep_until(deadline)));
                    this.accepted = true;
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_live(cx)?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_live(cx)?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    struct Stall {
        socket: tokio::net::TcpStream,
        writable: Arc<AtomicBool>,
        partial: bool,
    }
    impl AsyncWrite for Stall {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if !this.writable.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            let cap = if this.partial {
                bytes.len().min(1)
            } else {
                bytes.len()
            };
            Pin::new(&mut this.socket).poll_write(cx, &bytes[..cap])
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().socket).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().socket).poll_shutdown(cx)
        }
    }
    impl AsyncRead for Stall {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().socket).poll_read(cx, bytes)
        }
    }
    async fn sockets() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
        let (client, peer) = tokio::join!(client, listener.accept());
        (client.unwrap(), peer.unwrap().0)
    }
    async fn pending_once<F: std::future::Future>(future: Pin<&mut F>) {
        let mut future = future;
        std::future::poll_fn(move |cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await
    }
    #[tokio::test]
    async fn stalled_first_actual_socket_write_reobserves_denial_and_sends_zero_bytes() {
        for denial in [InferenceError::Admission, InferenceError::Deadline] {
            let (socket, mut peer) = sockets().await;
            let writable = Arc::new(AtomicBool::new(false));
            let valid = Arc::new(AtomicBool::new(true));
            let commits = Arc::new(AtomicUsize::new(0));
            let observes = Arc::new(AtomicUsize::new(0));
            let failure = Arc::new(Mutex::new(None));
            let v = valid.clone();
            let c = commits.clone();
            let o = observes.clone();
            let f = failure.clone();
            let mut gate = WriteGate {
                inner: Stall {
                    socket,
                    writable: writable.clone(),
                    partial: false,
                },
                observe: Box::new(move || {
                    o.fetch_add(1, Ordering::AcqRel);
                    if v.load(Ordering::Acquire) {
                        Ok(())
                    } else {
                        Err(denial)
                    }
                }),
                commit: Box::new(move |_| {
                    c.fetch_add(1, Ordering::AcqRel);
                    Ok(tokio::time::Instant::now() + std::time::Duration::from_secs(180))
                }),
                check: Box::new(|| Ok(())),
                failed: Box::new(move |e| {
                    *f.lock().unwrap() = Some(e);
                }),
                accepted: false,
                timer: None,
            };
            {
                let operation = gate.write_all(b"POST /chat/completions HTTP/1.1\r\n\r\n");
                tokio::pin!(operation);
                pending_once(operation.as_mut()).await;
                assert_eq!(commits.load(Ordering::Acquire), 0);
                valid.store(false, Ordering::Release);
                writable.store(true, Ordering::Release);
                assert!(operation.await.is_err());
            }
            drop(gate);
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert!(received.is_empty());
            assert_eq!(observes.load(Ordering::Acquire), 2);
            assert_eq!(commits.load(Ordering::Acquire), 0);
            assert_eq!(*failure.lock().unwrap(), Some(denial));
        }
    }
    #[tokio::test]
    async fn partial_socket_writes_recheck_live_lease_without_reapplying_initial_window() {
        let (socket, mut peer) = sockets().await;
        let valid = Arc::new(AtomicBool::new(true));
        let v = valid.clone();
        let mut gate = WriteGate {
            inner: Stall {
                socket,
                writable: Arc::new(AtomicBool::new(true)),
                partial: true,
            },
            observe: Box::new(|| Ok(())),
            commit: Box::new(|_| {
                Ok(tokio::time::Instant::now() + std::time::Duration::from_secs(180))
            }),
            check: Box::new(move || {
                if v.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(InferenceError::Admission)
                }
            }),
            failed: Box::new(|_| ()),
            accepted: false,
            timer: None,
        };
        assert_eq!(gate.write(b"POST").await.unwrap(), 1);
        valid.store(false, Ordering::Release);
        assert!(gate.write_all(b"OST").await.is_err());
        drop(gate);
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"P");
    }
    #[tokio::test(start_paused = true)]
    async fn fixed_execution_lease_wakes_stalled_socket_read_without_outer_deadline_extension() {
        let (socket, _peer) = sockets().await;
        let failure = Arc::new(Mutex::new(None));
        let f = failure.clone();
        let mut gate = WriteGate {
            inner: Stall {
                socket,
                writable: Arc::new(AtomicBool::new(true)),
                partial: false,
            },
            observe: Box::new(|| Ok(())),
            commit: Box::new(|_| {
                Ok(tokio::time::Instant::now() + std::time::Duration::from_secs(1))
            }),
            check: Box::new(|| Ok(())),
            failed: Box::new(move |e| {
                *f.lock().unwrap() = Some(e);
            }),
            accepted: false,
            timer: None,
        };
        gate.write_all(b"POST").await.unwrap();
        let mut byte = [0; 1];
        let read = gate.read(&mut byte);
        tokio::pin!(read);
        pending_once(read.as_mut()).await;
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert!(read.await.is_err());
        assert_eq!(*failure.lock().unwrap(), Some(InferenceError::Deadline));
    }
}
