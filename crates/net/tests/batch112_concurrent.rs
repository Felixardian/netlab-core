#[tokio::test]
async fn batch112_two_independent_streams_to_one_target() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let (a, b) = tokio::join!(net::connect_tcp(addr), net::connect_tcp(addr));
        let (mut a, mut b) = (a.unwrap(), b.unwrap());
        assert_ne!(a.local_addr().unwrap(), b.local_addr().unwrap());
        let (mut x, _) = listener.accept().await.unwrap();
        let (mut y, _) = listener.accept().await.unwrap();
        a.write_all(b"A").await.unwrap();
        drop(a);
        b.write_all(b"B").await.unwrap();
        let mut actual = [x.read_u8().await.unwrap(), y.read_u8().await.unwrap()];
        actual.sort();
        assert_eq!(actual, *b"AB");
    })
    .await
    .unwrap();
}
