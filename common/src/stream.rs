use tokio::io::{AsyncRead, AsyncWrite};

pub trait Io: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> Io for T {}
pub type BoxStream = std::pin::Pin<Box<dyn Io + Send + Unpin>>;
