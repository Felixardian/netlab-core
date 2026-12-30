use singbox::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn batch114_rule_update_is_transactional_and_keeps_validator() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = std::env::temp_dir().join(format!("rules114-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cache = dir.join("data.json");
    let json = format!(
        r#"{{"log":{{"disabled":true}},"outbounds":[{{"type":"direct","tag":"d"}}],"route":{{"rule_set":[{{"type":"remote","tag":"r","format":"source","url":"http://{addr}/set","path":"{}","download_detour":"d"}}],"final":"d"}}}}"#,
        cache.display()
    );
    let engine = Engine::new(option::parse(&json).unwrap());
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let server = tokio::spawn(async move {
        for i in 0..4 {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") && header.len() < 8192 {
                header.push(s.read_u8().await.unwrap());
            }
            tx.send(String::from_utf8(header).unwrap().to_ascii_lowercase())
                .await
                .unwrap();
            let body = format!(r#"{{"version":3,"rules":[{{"domain_suffix":"v{i}.test"}}]}}"#);
            let tag = match i {
                0 => "ETag: \"one\"\r\n",
                3 => "ETag: \"bad\"\r\n",
                _ => "",
            };
            let (status, body) = if i == 2 {
                ("304 Not Modified", "")
            } else {
                ("200 OK", body.as_str())
            };
            s.write_all(format!("HTTP/1.1 {status}\r\n{tag}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
        }
    });
    engine.start_inbounds().await.unwrap();
    assert!(!rx.recv().await.unwrap().contains("if-none-match"));
    for _ in 0..2 {
        engine.refresh_rule_set("r").await.unwrap();
        assert!(rx.recv().await.unwrap().contains("if-none-match: \"one\""));
    }
    assert!(std::fs::read_to_string(&cache).unwrap().contains("v1.test"));
    std::fs::remove_file(&cache).unwrap();
    std::fs::create_dir(&cache).unwrap();
    let err = engine.refresh_rule_set("r").await.unwrap_err();
    assert!(err.to_string().contains("cache"), "{err}");
    assert!(rx.recv().await.unwrap().contains("if-none-match: \"one\""));
    assert!(engine.rule_set_loaded("r"));
    engine.close_tasks();
    server.await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
