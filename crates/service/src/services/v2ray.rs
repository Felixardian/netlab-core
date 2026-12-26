// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;
use crate::service_runtime::service_body_push;

impl ServiceManager {
    pub(crate) async fn start_v2ray_api(self: &Arc<Self>) -> Result<(), CoreError> {
        let Some(api) = &self.options.experimental.v2ray_api else {
            return Ok(());
        };
        let Some(listen) = &api.listen else {
            return Ok(());
        };
        let listener = net::bind_tcp_listener_str(listen)
            .await
            .map_err(|e| msg(format!("v2ray_api listen {listen}: {e}")))?;
        self.service_addrs
            .lock()
            .unwrap()
            .insert("v2ray_api".to_string(), listener.local_addr().unwrap());
        let engine = self.clone();
        runtime::spawn_scoped(async move {
            // Host keep-alive: former Arc<Engine> capture
            let _host_keepalive = engine.host();
            while let Ok((tcp, _)) = listener.accept().await {
                let engine = engine.clone();
                runtime::spawn_scoped(async move {
                    let _ = engine.serve_v2ray_api_conn(tcp).await;
                });
            }
        });
        Ok(())
    }

    pub(crate) async fn serve_v2ray_api_conn(
        self: &Arc<Self>,
        tcp: TcpStream,
    ) -> Result<(), CoreError> {
        let mut connection = h2::server::handshake(tcp)
            .await
            .map_err(|e| msg(format!("v2ray_api h2: {e}")))?;
        while let Some(request) = connection.accept().await {
            let (request, mut respond) =
                request.map_err(|e| msg(format!("v2ray_api accept: {e}")))?;
            let path = request.uri().path().to_string();
            let mut body = request.into_body();
            let mut raw = Vec::new();
            let mut oversized = false;
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(|e| msg(format!("v2ray_api body: {e}")))?;
                let _ = body.flow_control().release_capacity(chunk.len());
                if !service_body_push(&mut raw, &chunk) {
                    oversized = true;
                    break;
                }
            }
            // gRPC frame: compressed flag + length + message.
            let message: &[u8] = if raw.len() >= 5 {
                let len = u32::from_be_bytes(raw[1..5].try_into().unwrap()) as usize;
                &raw[5..(5 + len).min(raw.len())]
            } else {
                &[]
            };
            let (status, message_text, payload) = if oversized {
                // 8 = RESOURCE_EXHAUSTED; stream closed after
                // trailers, message never dispatched.
                (8, Some("request body too large".to_string()), None)
            } else {
                self.v2ray_api_dispatch(&path, message)
            };
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut send = respond
                .send_response(response, false)
                .map_err(|e| msg(format!("v2ray_api respond: {e}")))?;
            if let Some(payload) = payload {
                let mut frame = vec![0u8];
                frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                frame.extend_from_slice(&payload);
                let _ = send.send_data(bytes::Bytes::from(frame), false);
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", status.to_string().parse().unwrap());
            if let Some(text) = message_text {
                if let Ok(value) = grpc_message_encode(&text).parse() {
                    trailers.insert("grpc-message", value);
                }
            }
            let _ = send.send_trailers(trailers);
        }
        Ok(())
    }

    /// experimental/v2rayapi/stats.go. Errors carry gRPC
    /// status Unknown (2) with the upstream message text.
    pub fn v2ray_api_dispatch(
        &self,
        path: &str,
        message: &[u8],
    ) -> (u32, Option<String>, Option<Vec<u8>>) {
        let fields = proto_fields(message);
        let get_string = |field: u64| {
            fields
                .iter()
                .find(|(f, w, _)| *f == field && *w == 2)
                .map(|(_, _, v)| String::from_utf8_lossy(v).into_owned())
                .unwrap_or_default()
        };
        let get_strings = |field: u64| {
            fields
                .iter()
                .filter(|(f, w, _)| *f == field && *w == 2)
                .map(|(_, _, v)| String::from_utf8_lossy(v).into_owned())
                .collect::<Vec<_>>()
        };
        let get_bool = |field: u64| {
            fields
                .iter()
                .find(|(f, w, _)| *f == field && *w == 0)
                .is_some_and(|(_, _, v)| v.iter().any(|b| *b != 0))
        };
        match path {
            "/v2ray.core.app.stats.command.StatsService/GetStats" => {
                let name = get_string(1);
                let reset = get_bool(2);
                let counter = self.host().stat_counter_existing(&name);
                let Some(counter) = counter else {
                    return (2, Some(format!("{name} not found.")), None);
                };
                let value = if reset {
                    counter.swap(0, Ordering::Relaxed)
                } else {
                    counter.load(Ordering::Relaxed)
                };
                let mut out = Vec::new();
                proto_message(&mut out, 1, &stat_message(&name, value as i64));
                (0, None, Some(out))
            }
            "/v2ray.core.app.stats.command.StatsService/QueryStats" => {
                // pattern (1) is deprecated and ignored;
                // patterns (3) with regexp flag (4).
                let reset = get_bool(2);
                let patterns = get_strings(3);
                let use_regexp = get_bool(4);
                let mut matchers: Vec<Option<regex::Regex>> = Vec::new();
                if use_regexp {
                    for pattern in &patterns {
                        match regex::Regex::new(pattern) {
                            Ok(regex) => matchers.push(Some(regex)),
                            Err(error) => {
                                return (2, Some(error.to_string()), None);
                            }
                        }
                    }
                }
                let counters: Vec<(String, Arc<AtomicU64>)> = {
                    let mut rows = self.host().stats_counters_snapshot();
                    rows.sort_by(|a, b| a.0.cmp(&b.0));
                    rows
                };
                let mut out = Vec::new();
                for (name, counter) in counters {
                    // A counter matched by several patterns is
                    // reported once per match; with reset each
                    // match swaps, so later matches read 0
                    // (stats.go QueryStats).
                    let hits = if patterns.is_empty() {
                        1
                    } else if use_regexp {
                        matchers
                            .iter()
                            .filter(|matcher| matcher.as_ref().is_some_and(|re| re.is_match(&name)))
                            .count()
                    } else {
                        patterns
                            .iter()
                            .filter(|pattern| name.contains(pattern.as_str()))
                            .count()
                    };
                    for _ in 0..hits {
                        let value = if reset {
                            counter.swap(0, Ordering::Relaxed)
                        } else {
                            counter.load(Ordering::Relaxed)
                        };
                        proto_message(&mut out, 1, &stat_message(&name, value as i64));
                    }
                }
                (0, None, Some(out))
            }
            "/v2ray.core.app.stats.command.StatsService/GetSysStats" => {
                // Go runtime figures mapped to process
                // equivalents: NumGoroutine=threads,
                // Alloc=RSS, Sys=virtual size, the rest 0.
                let mut out = Vec::new();
                proto_int64(&mut out, 1, process_thread_count() as i64);
                proto_int64(&mut out, 2, 0);
                proto_int64(&mut out, 3, process_memory_bytes() as i64);
                proto_int64(&mut out, 4, process_memory_bytes() as i64);
                proto_int64(&mut out, 5, process_virtual_bytes() as i64);
                proto_int64(&mut out, 6, 0);
                proto_int64(&mut out, 7, 0);
                proto_int64(&mut out, 8, 0);
                proto_int64(&mut out, 9, 0);
                proto_int64(
                    &mut out,
                    10,
                    unix_now().saturating_sub(self.started_at) as i64,
                );
                (0, None, Some(out))
            }
            _ => (12, None, None), // UNIMPLEMENTED
        }
    }
}
