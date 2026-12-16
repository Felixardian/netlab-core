use crate::stack::StackHandle;
use adapter::DialContext;
use common::{msg, CoreError};
use std::sync::Arc;

pub async fn start_client(
    _engine: Arc<dyn DialContext>,
    tag: String,
    _options: option::IkeV2ClientOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    Err(msg(format!("ikev2-client endpoint {tag}: unimplemented")))
}

pub async fn start_server(
    _engine: Arc<dyn DialContext>,
    tag: String,
    _options: option::IkeV2ServerOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    Err(msg(format!("ikev2-server endpoint {tag}: unimplemented")))
}
