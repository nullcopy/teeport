use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    task::{Context, Poll},
};
use teeport_api::Error;
use tokio::io::AsyncWrite;

pub(crate) struct GuardedWriter<'a, W> {
    pub inner: W,
    pub check: Box<dyn FnMut() -> Result<(), Error> + Send + 'a>,
    pub started: &'a AtomicBool,
    pub failure: &'a Mutex<Option<Error>>,
}
impl<W> GuardedWriter<'_, W> {
    fn check_live(&mut self) -> io::Result<()> {
        (self.check)().map_err(|error| {
            if let Ok(mut failure) = self.failure.lock() {
                failure.get_or_insert(error);
            }
            io::ErrorKind::PermissionDenied.into()
        })
    }
}
impl<W: AsyncWrite + Unpin> AsyncWrite for GuardedWriter<'_, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_live()?;
        let result = Pin::new(&mut this.inner).poll_write(cx, bytes);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            this.started.store(true, Ordering::Release);
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_live()?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_live()?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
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
    async fn sockets() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, peer) = tokio::join!(
            tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        (client.unwrap(), peer.unwrap().0)
    }
    #[tokio::test]
    async fn pending_socket_release_rechecks_before_first_byte_and_can_return_fixed_error() {
        let (socket, mut peer) = sockets().await;
        let writable = Arc::new(AtomicBool::new(false));
        let valid = Arc::new(AtomicBool::new(true));
        let v = valid.clone();
        let started = AtomicBool::new(false);
        let failure = Mutex::new(None);
        let mut socket = Stall {
            socket,
            writable: writable.clone(),
            partial: false,
        };
        {
            let mut guarded = GuardedWriter {
                inner: &mut socket,
                check: Box::new(move || {
                    if v.load(Ordering::Acquire) {
                        Ok(())
                    } else {
                        Err(Error::AdmissionDenied)
                    }
                }),
                started: &started,
                failure: &failure,
            };
            let write = guarded.write_all(b"HTTP/1.1 200 OK\r\n\r\nvalidated synthetic response");
            tokio::pin!(write);
            std::future::poll_fn(|cx| {
                assert!(write.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            valid.store(false, Ordering::Release);
            writable.store(true, Ordering::Release);
            assert!(write.await.is_err());
        }
        assert!(!started.load(Ordering::Acquire));
        assert_eq!(*failure.lock().unwrap(), Some(Error::AdmissionDenied));
        let response =
            teeport_api::PreparedResponse::error(Error::AdmissionDenied, None, &Default::default())
                .unwrap();
        let mut fixed = format!("HTTP/1.1 {} Error\r\n", response.status()).into_bytes();
        for (name, value) in response.headers() {
            fixed.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        fixed.extend_from_slice(b"\r\n");
        fixed.extend_from_slice(response.body().as_bytes());
        socket.socket.write_all(&fixed).await.unwrap();
        socket.socket.shutdown().await.unwrap();
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual).await.unwrap();
        assert!(actual.starts_with(b"HTTP/1.1 503 "));
        assert!(!actual.windows(15).any(|b| b == b"HTTP/1.1 200 OK"));
    }
    #[tokio::test]
    async fn partial_release_marks_actual_progress_and_suppresses_later_bytes() {
        let (socket, mut peer) = sockets().await;
        let valid = Arc::new(AtomicBool::new(true));
        let v = valid.clone();
        let started = AtomicBool::new(false);
        let failure = Mutex::new(None);
        let mut guarded = GuardedWriter {
            inner: Stall {
                socket,
                writable: Arc::new(AtomicBool::new(true)),
                partial: true,
            },
            check: Box::new(move || {
                if v.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(Error::AdmissionDenied)
                }
            }),
            started: &started,
            failure: &failure,
        };
        assert_eq!(guarded.write(b"HTTP/1.1 200 OK").await.unwrap(), 1);
        assert!(started.load(Ordering::Acquire));
        valid.store(false, Ordering::Release);
        assert!(guarded.write_all(b"TTP/1.1 200 OK").await.is_err());
        drop(guarded);
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual, b"H");
    }
    #[tokio::test(start_paused = true)]
    async fn fixed_lease_timeout_drops_stalled_replay_before_any_response_byte() {
        let (socket, mut peer) = sockets().await;
        let started = AtomicBool::new(false);
        let failure = Mutex::new(None);
        let mut guarded = GuardedWriter {
            inner: Stall {
                socket,
                writable: Arc::new(AtomicBool::new(false)),
                partial: false,
            },
            check: Box::new(|| Ok(())),
            started: &started,
            failure: &failure,
        };
        assert!(tokio::time::timeout(
            std::time::Duration::from_secs(1),
            guarded.write_all(b"HTTP/1.1 200 OK")
        )
        .await
        .is_err());
        assert!(!started.load(Ordering::Acquire));
        drop(guarded);
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual).await.unwrap();
        assert!(actual.is_empty());
    }
    use std::future::Future;
}
