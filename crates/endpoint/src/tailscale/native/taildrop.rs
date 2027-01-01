//! One file per overlay HTTP/1.1 connection. No redirects, proxy or host DNS.
use super::{
    services::{self, Input, Output},
    *,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::{
    body::{Frame, Incoming},
    header, Method, Request, Response, StatusCode as Status,
};
use hyper_util::rt::TokioIo;
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use tokio::io::{AsyncRead, AsyncWrite};

fn valid(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.len() <= 255
        && name.trim() == name
        && !name.contains(['/', '\\', ':'])
        && !name.chars().any(char::is_control)
        && !name.starts_with(".sb-incoming-")
        && !name.ends_with(".partial")
        && !name.ends_with(".deleted")
}

async fn request(
    req: Request<Incoming>,
    local: SocketAddr,
    dir: Arc<files::Dir>,
    allowed: Arc<impl Fn() -> bool + Send + Sync + 'static>,
) -> Result<&'static str, Status> {
    if !allowed()
        || req.headers().contains_key(header::ORIGIN)
        || req.headers().contains_key(header::REFERER)
        || !req
            .headers()
            .get(header::HOST)
            .is_some_and(|h| h.as_bytes() == local.to_string().as_bytes())
    {
        return Err(Status::FORBIDDEN);
    }
    let raw = req
        .uri()
        .path()
        .strip_prefix("/v0/put/")
        .ok_or(Status::NOT_FOUND)?;
    if raw.is_empty() && req.method() == Method::GET {
        return Ok("[]\n");
    }
    let name = percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| Status::BAD_REQUEST)?
        .into_owned();
    if !valid(&name) {
        return Err(Status::BAD_REQUEST);
    }
    // We keep no resumable partials. Empty checksum stream means start at zero.
    if req.method() == Method::GET {
        return Ok("");
    }
    if req.method() != Method::PUT {
        return Err(Status::METHOD_NOT_ALLOWED);
    }
    if req
        .headers()
        .get(header::RANGE)
        .is_some_and(|v| v != "bytes=0-")
        || req.headers().contains_key(header::CONTENT_RANGE)
    {
        return Err(Status::RANGE_NOT_SATISFIABLE);
    }
    let len = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(Status::BAD_REQUEST)
        })
        .transpose()?;
    let (stage, file) = dir.stage().map_err(|_| Status::INTERNAL_SERVER_ERROR)?;
    let mut file = tokio::fs::File::from_std(file);
    let mut body = req.into_body();
    let mut digest = Sha256::new();
    let mut size = 0u64;
    while let Some(frame) = timeout(Duration::from_secs(90), body.frame())
        .await
        .map_err(|_| Status::REQUEST_TIMEOUT)?
    {
        if !allowed() {
            return Err(Status::FORBIDDEN);
        }
        if let Ok(b) = frame.map_err(|_| Status::BAD_REQUEST)?.into_data() {
            size = size
                .checked_add(b.len() as u64)
                .ok_or(Status::PAYLOAD_TOO_LARGE)?;
            digest.update(&b);
            file.write_all(&b)
                .await
                .map_err(|_| Status::INSUFFICIENT_STORAGE)?;
        }
    }
    if len.is_some_and(|v| v != size) {
        return Err(Status::BAD_REQUEST);
    }
    file.flush()
        .await
        .map_err(|_| Status::INSUFFICIENT_STORAGE)?;
    file.sync_all()
        .await
        .map_err(|_| Status::INSUFFICIENT_STORAGE)?;
    drop(file);
    if !allowed() {
        return Err(Status::FORBIDDEN);
    }
    tokio::task::spawn_blocking(move || stage.publish(&name, size, &digest.finalize(), &*allowed))
        .await
        .map_err(|_| Status::INTERNAL_SERVER_ERROR)?
        .map_err(|_| Status::INTERNAL_SERVER_ERROR)?;
    Ok("{}\n")
}
pub(super) async fn receive(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    local: SocketAddr,
    dir: Arc<files::Dir>,
    allowed: impl Fn() -> bool + Send + Sync + 'static,
) {
    let allow = Arc::new(allowed);
    let service = hyper::service::service_fn(move |req| {
        let (dir, allow) = (dir.clone(), allow.clone());
        async move {
            let mut res = Response::new(Full::new(Bytes::new()));
            match request(req, local, dir, allow).await {
                Ok(body) => *res.body_mut() = Full::new(Bytes::from_static(body.as_bytes())),
                Err(status) => *res.status_mut() = status,
            }
            Ok::<_, Infallible>(res)
        }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15))
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

#[derive(serde::Deserialize)]
struct SendFile {
    peer_stable_id: String,
    name: String,
    size: i64,
}
impl Native {
    pub(in crate::tailscale) async fn taildrop_send(
        &self,
        req: Value,
    ) -> Result<SidecarSession, CoreError> {
        let file: SendFile =
            serde_json::from_value(req).map_err(|_| msg("invalid Taildrop request"))?;
        if file.peer_stable_id.is_empty() || !valid(&file.name) || file.size < -1 {
            return Err(msg("invalid Taildrop peer, name or size"));
        }
        let node = self.node.clone();
        let lease = self.lease().await?;
        Ok(services::session(
            self.services.stop.child_token(),
            move |input, out| {
                Box::pin(async move {
                    let _lease = lease;
                    let target = || {
                        node.snapshot()?
                            .peers
                            .into_iter()
                            .find(|p| p.id == file.peer_stable_id && p.services.send_to)
                    };
                    let peer = target()
                        .ok_or_else(|| msg("Taildrop target unavailable or not authorized"))?;
                    let mut connection = None;
                    for addr in peer.services.api {
                        if let Ok(Ok(stream)) =
                            timeout(Duration::from_secs(15), node.tcp_connect(addr)).await
                        {
                            connection = Some((stream, addr));
                            break;
                        }
                    }
                    let (stream, addr) =
                        connection.ok_or_else(|| msg("Taildrop PeerAPI unreachable"))?;
                    let check = || {
                        target()
                            .is_some_and(|p| p.key == peer.key && p.services.api.contains(&addr))
                    };
                    if !check() {
                        return Err(msg("Taildrop peer changed"));
                    }
                    upload(stream, addr, &file, input, out, check).await
                })
            },
        ))
    }
}

async fn upload(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    addr: SocketAddr,
    file: &SendFile,
    mut input: Input,
    out: &mut Output,
    check: impl Fn() -> bool,
) -> Result<(), CoreError> {
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| msg("PeerAPI handshake failed"))?;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, io::Error>>(2);
    let body = StreamBody::new(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)));
    let mut request = Request::put(format!(
        "/v0/put/{}",
        utf8_percent_encode(&file.name, NON_ALPHANUMERIC)
    ))
    .header(header::HOST, addr.to_string());
    if file.size >= 0 {
        request = request.header(header::CONTENT_LENGTH, file.size);
    }
    let req = request
        .body(body)
        .map_err(|_| msg("invalid PeerAPI request"))?;
    write_session_frame(out, &json!({"type":"progress","sent_bytes":0})).await?;
    // Do not publish even a zero-byte upload until the daemon commits it.
    if file.size == 0 && !input.next().await?.is_some_and(|f| f["type"] == "done") {
        return Err(msg("expected empty Taildrop file"));
    }
    let sending = async {
        let mut count = 0i64;
        let mut last = None;
        if file.size != 0 {
            loop {
                let f = input
                    .next()
                    .await?
                    .ok_or_else(|| msg("Taildrop send aborted"))?;
                if !check() {
                    return Err(msg("Taildrop authorization revoked"));
                }
                if f["type"] == "done" {
                    break;
                }
                if f["type"] != "chunk" {
                    return Err(msg("expected Taildrop chunk"));
                }
                let bytes = services::data(&f)?;
                count = count
                    .checked_add(bytes.len() as i64)
                    .ok_or_else(|| msg("Taildrop length overflow"))?;
                if file.size >= 0 && count > file.size {
                    return Err(msg("Taildrop size exceeded"));
                }
                if !bytes.is_empty() {
                    let chunk = Ok(Frame::data(Bytes::from(bytes)));
                    if count == file.size {
                        last = Some(chunk);
                    } else {
                        tx.send(chunk).await.map_err(|_| msg("upload stopped"))?;
                    }
                }
                write_session_frame(out, &json!({"type":"progress","sent_bytes":count})).await?;
            }
        }
        if file.size >= 0 && file.size != count {
            return Err(msg("Taildrop size mismatch"));
        }
        if let Some(last) = last {
            tx.send(last).await.map_err(|_| msg("upload stopped"))?;
        }
        drop(tx);
        Ok::<_, CoreError>(())
    };
    let response = async {
        let res = sender
            .send_request(req)
            .await
            .map_err(|_| msg("PeerAPI request failed"))?;
        if res.status() != Status::OK {
            return Err(msg(format!("PeerAPI returned {}", res.status())));
        }
        Ok(())
    };
    let io = async {
        tokio::pin!(connection);
        let work = async { tokio::try_join!(sending, response).map(|_| ()) };
        tokio::pin!(work);
        tokio::select! {biased;result=&mut work=>result,_=&mut connection=>work.await}
    };
    io.await?;
    write_session_frame(out, &json!({"type":"done"})).await
}

#[cfg(test)]
mod tests {
    use super::super::service_tests::{pair, Sandbox};
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, MetadataExt},
    };
    async fn send(root: &Sandbox, name: &str, bytes: &[u8], size: i64, permit: bool) -> Vec<Value> {
        timeout(Duration::from_secs(8), async {
            let (client, server) = pair(size < 0, 43123).await;
            let local = server.local_addr();
            let inbox = Arc::new(files::Dir::open(&root.0).unwrap());
            let recv = tokio::spawn(receive(server, local, inbox, move || permit));
            let file = SendFile {
                name: name.into(),
                peer_stable_id: "p2".into(),
                size,
            };
            let mut session = services::session(Default::default(), move |input, out| {
                Box::pin(async move { upload(client, local, &file, input, out, || true).await })
            });
            for chunk in bytes.chunks(8192) {
                session
                    .send_frame(&json!({"type":"chunk","data_b64":common::base64_encode(chunk)}))
                    .await
                    .unwrap();
            }
            session.send_frame(&json!({"type":"done"})).await.unwrap();
            let mut frames = Vec::new();
            while let Some(f) = session.recv_frame().await.unwrap() {
                frames.push(f);
            }
            recv.await.unwrap();
            frames
        })
        .await
        .expect("PeerAPI transfer timeout")
    }

    #[tokio::test]
    async fn overlay_put_progress_empty_unknown_length_no_clobber_and_retry() {
        let dir = Sandbox::new();
        let file = "两 份#1.bin";
        let payload = vec![42; 153_602];
        for size in [payload.len() as i64, -1] {
            let events = send(&dir, file, &payload, size, true).await;
            assert_eq!(events.first().unwrap()["sent_bytes"], 0);
            assert_eq!(events[events.len() - 2]["sent_bytes"], payload.len());
            assert_eq!(events.last().unwrap()["type"], "done");
        }
        let saved = dir.0.join(file);
        assert_eq!(fs::read(&saved).unwrap(), payload);
        assert_eq!(fs::metadata(&saved).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
        let events = send(&dir, file, b"", 0, true).await;
        assert_eq!(events.last().unwrap()["type"], "done");
        assert_eq!(fs::read(dir.0.join("两 份#1 (1).bin")).unwrap(), b"");
        symlink(&saved, dir.0.join("alias")).unwrap();
        send(&dir, "alias", b"x", 1, true).await;
        assert_eq!(fs::read(&saved).unwrap(), payload);
        assert_eq!(fs::read(dir.0.join("alias (1)")).unwrap(), b"x");
    }
    #[tokio::test]
    async fn bad_sizes_and_denied_put_leave_no_artifacts() {
        for (size, permit) in [(3, false), (5, true), (2, true)] {
            let dir = Sandbox::new();
            let events = send(&dir, "a", b"123", size, permit).await;
            assert_eq!(events.last().unwrap()["type"], "error");
            assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
        }
    }
    #[tokio::test]
    async fn reject_encoded_traversal_host_spoof_range_and_abort() {
        let dir = Sandbox::new();
        let local = "100.64.0.1:40000".parse().unwrap();
        for (path, host, extra, status) in [
            ("%2E%2E%2Fescape", "100.64.0.1:40000", "", "400"),
            ("test", "wrong.invalid", "", "403"),
            ("test", "100.64.0.1:40000", "Range: bytes=42-\r\n", "416"),
            ("test", "100.64.0.1:40000", "", ""),
        ] {
            let (mut c, s) = tokio::io::duplex(4096);
            let worker = tokio::spawn(receive(
                s,
                local,
                Arc::new(files::Dir::open(&dir.0).unwrap()),
                || true,
            ));
            let request=format!("PUT /v0/put/{path} HTTP/1.1\r\nHost: {host}\r\n{extra}Content-Length: 9\r\n\r\n123");
            c.write_all(request.as_bytes()).await.unwrap();
            if status.is_empty() {
                c.shutdown().await.unwrap();
            }
            let mut text = String::new();
            c.read_to_string(&mut text).await.unwrap();
            assert!(text.contains(status));
            worker.await.unwrap();
        }
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
    }
    #[test]
    fn reserved_names() {
        for name in [
            "",
            ".",
            "..",
            "../file",
            "a\\b",
            "x:y",
            "a\0b",
            "abc.partial",
            "a.deleted",
            ".sb-incoming-x",
            "x\n",
            &"x".repeat(256),
        ] {
            assert!(!valid(name));
        }
    }
}
