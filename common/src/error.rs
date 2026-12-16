use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("{0}")]
    Msg(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub fn msg(s: impl Into<String>) -> CoreError {
    CoreError::Msg(s.into())
}
