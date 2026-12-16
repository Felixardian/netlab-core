use crate::stack::StackHandle;
use adapter::DialContext;
use common::{msg, CoreError};
use std::sync::Arc;

pub async fn start_client(
    _engine: Arc<dyn DialContext>,
    tag: String,
    _options: option::OpenVpnClientOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    Err(msg(format!("openvpn-client endpoint {tag}: unimplemented")))
}

pub async fn start_server(
    _engine: Arc<dyn DialContext>,
    tag: String,
    _options: option::OpenVpnServerOptions,
) -> Result<Arc<StackHandle>, CoreError> {
    Err(msg(format!("openvpn-server endpoint {tag}: unimplemented")))
}
