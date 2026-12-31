// Size control: identical Tokio entry point and Cargo dependency graph, no node calls.
#[tokio::main]
async fn main() {
    tokio::task::yield_now().await;
    println!("runtime ready");
}
