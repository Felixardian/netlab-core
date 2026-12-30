//! Per-connection pacing for Hy2 uploads. Quinn 0.11 derives its pacer
//! from cwnd/RTT and only reports ControllerMetrics::pacing_rate. Keep
//! a separate byte clock at the QUIC datagram boundary, before obfs.
//! No queue: Quinn retains the unsent transmit on WouldBlock.
use super::DynamicBrutalHandle;
use quinn::{AsyncUdpSocket, UdpPoller};
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::{Instant, Sleep};

#[derive(Debug)]
struct Paced {
    inner: Arc<dyn AsyncUdpSocket>,
    handle: DynamicBrutalHandle,
    next: Mutex<Option<Instant>>,
}

impl DynamicBrutalHandle {
    /// Install before connecting. Auth and BBR bypass the budget.
    pub fn pace_socket(&self, inner: Arc<dyn AsyncUdpSocket>) -> Arc<dyn AsyncUdpSocket> {
        self.state.lock().unwrap().socket_paced = true;
        Arc::new(Paced {
            inner,
            handle: self.clone(),
            next: Mutex::new(None),
        })
    }
}

// Allow a late timer to catch up, but never bank more than 4 ms
// during idle periods. Charge only a successful send, including
// all GSO segments and any short tail. No timer per datagram.
fn charge(
    next: &mut Option<Instant>,
    now: Instant,
    bps: u64,
    len: usize,
    send: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let due = next.unwrap_or(now);
    if due > now {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    send()?;
    let elapsed = now.duration_since(due).min(Duration::from_millis(4));
    let nanos = (len as u128 * 8_000_000_000).div_ceil(u128::from(bps));
    *next = Some(now - elapsed + Duration::from_nanos(nanos as u64));
    Ok(())
}

#[derive(Debug)]
struct Poller {
    socket: Arc<Paced>,
    inner: Pin<Box<dyn UdpPoller>>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl UdpPoller for Poller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let deadline = *self.socket.next.lock().unwrap();
        if let Some(due) = deadline.filter(|t| *t > Instant::now()) {
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due)));
            if timer.deadline() != due {
                timer.as_mut().reset(due);
            }
            std::task::ready!(timer.as_mut().poll(cx));
        }
        self.inner.as_mut().poll_writable(cx)
    }
}

impl AsyncUdpSocket for Paced {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller {
            inner: self.inner.clone().create_io_poller(),
            socket: self,
            timer: None,
        })
    }

    fn try_send(&self, tx: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let Some((bps, _)) = self.handle.brutal_rate().filter(|(bps, _)| *bps > 0) else {
            return self.inner.try_send(tx);
        };
        charge(
            &mut self.next.lock().unwrap(),
            Instant::now(),
            bps,
            tx.contents.len(),
            || self.inner.try_send(tx),
        )
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        let max = self.inner.max_transmit_segments();
        // Limit a low-rate batch to about two milliseconds or one
        // full packet. Never raise an inner socket's GSO limit.
        match self.handle.brutal_rate() {
            Some((bps, _)) => (bps / (8 * 1500 * 500)).clamp(1, max as u64) as usize,
            None => max,
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn upload_clock_is_per_connection_and_wakes_the_sender() {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.writable().await.unwrap();
        let raw = Arc::new(crate::quic::UdpSocketWrapper::new(Arc::new(udp)));
        let handle = DynamicBrutalHandle::new();
        let socket = handle.pace_socket(raw.clone());
        let other = DynamicBrutalHandle::new();
        let tx = quinn::udp::Transmit {
            destination: rx.local_addr().unwrap(),
            ecn: None,
            contents: &[7; 1000],
            segment_size: None,
            src_ip: None,
        };
        assert_eq!(socket.max_transmit_segments(), raw.max_transmit_segments());
        assert_eq!(socket.may_fragment(), raw.may_fragment());
        assert_eq!(socket.local_addr().unwrap(), raw.local_addr().unwrap());
        socket.try_send(&tx).unwrap();
        socket.try_send(&tx).unwrap();
        handle.set_brutal(80_000, false);
        assert_eq!(other.brutal_rate(), None);
        assert_eq!(socket.max_transmit_segments(), 1);
        socket.try_send(&tx).unwrap();
        assert_eq!(
            socket.try_send(&tx).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut poller = socket.clone().create_io_poller();
        tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)),
        )
        .await
        .unwrap()
        .unwrap();
        socket.try_send(&tx).unwrap();
        let mut buf = [0; 1024];
        for _ in 0..4 {
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), rx.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], tx.contents);
        }
        assert_eq!(
            rx.try_recv_from(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn charge_accounts_for_short_tails_retries_and_idle() {
        let now = Instant::now();
        let mut next = None;
        let rate = 8_000_000;
        charge(&mut next, now, rate, 2500, || Ok(())).unwrap();
        let due = now + Duration::from_micros(2500);
        assert_eq!(next, Some(due));
        assert_eq!(
            charge(&mut next, now, rate, 1, || panic!())
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            charge(&mut next, due, rate, 1000, || Err(
                io::ErrorKind::WouldBlock.into()
            ))
            .unwrap_err()
            .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(next, Some(due));
        charge(&mut next, due, rate, 1000, || Ok(())).unwrap();
        assert_eq!(next, Some(due + Duration::from_millis(1)));
        let idle = now + Duration::from_secs(5);
        charge(&mut next, idle, rate, 5000, || Ok(())).unwrap();
        assert_eq!(next, Some(idle + Duration::from_millis(1)));
    }
}
