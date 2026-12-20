// Split out of the former single-file module (move-only);
// items are re-exported from the parent module.

#[allow(unused_imports)]
use super::*;

impl Engine {
    /// Blocking dial for $httpClient (`ui_processing.go` dial:
    /// routed through the outbound graph, processing disabled to
    /// avoid recursion). Runs the async dial on a helper thread
    /// with its own runtime and converts the stream to a std
    /// socket via a local relay pair.
    pub(crate) fn script_dial_closure(self: &Arc<Self>) -> Option<processing::ScriptDial> {
        let engine = self.clone();
        Some(Arc::new(move |host: &str, port: u16| {
            let target = Target {
                host: host.to_string(),
                port,
                network: "tcp".into(),
                inbound: "sbr-scripts".into(),
                meta: Default::default(),
            };
            let engine = engine.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                match runtime {
                    Ok(runtime) => runtime.block_on(async move {
                        let upstream = match engine.dial(&target).await {
                            Ok(upstream) => upstream,
                            Err(e) => {
                                let _ = tx.send(Err(e));
                                return;
                            }
                        };
                        // Relay pair: std socket for the script
                        // thread, async copy to the outbound.
                        let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
                            Ok(listener) => listener,
                            Err(e) => {
                                let _ = tx.send(Err(msg(e.to_string())));
                                return;
                            }
                        };
                        let addr = listener.local_addr().unwrap();
                        let client = match std::net::TcpStream::connect(addr) {
                            Ok(client) => client,
                            Err(e) => {
                                let _ = tx.send(Err(msg(e.to_string())));
                                return;
                            }
                        };
                        let (mut relay, _) = match listener.accept().await {
                            Ok(pair) => pair,
                            Err(e) => {
                                let _ = tx.send(Err(msg(e.to_string())));
                                return;
                            }
                        };
                        let _ = tx.send(Ok(client));
                        let mut upstream = upstream;
                        let _ = tokio::io::copy_bidirectional(&mut relay, &mut upstream).await;
                    }),
                    Err(e) => {
                        let _ = tx.send(Err(msg(e.to_string())));
                    }
                }
            });
            rx.recv().map_err(|_| msg("script dial thread failed"))?
        }))
    }

    pub fn set_mitm_ca(&self, cert_pem: &str, key_pem: &str) -> Result<(), CoreError> {
        self.processing
            .set_ca(processing::Authority::load(cert_pem, key_pem)?);
        Ok(())
    }

    pub fn set_mitm_ca_with_signer(
        &self,
        cert_pem: &str,
        signer: Arc<dyn processing::MitmSigner>,
    ) -> Result<(), CoreError> {
        self.processing
            .set_ca(processing::Authority::load_with_signer(cert_pem, signer)?);
        Ok(())
    }

    pub fn processing_status(&self) -> serde_json::Value {
        self.processing.status_json()
    }

    pub fn run_script_task(self: &Arc<Self>, kind: &str, index: usize) -> Result<(), CoreError> {
        self.processing.run_task(self, kind, index, Vec::new())
    }

    pub fn notify_script_event(self: &Arc<Self>, event: &str) {
        self.processing.notify_event(self, event);
    }
}
