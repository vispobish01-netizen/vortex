pub mod completion;
pub mod connect;
pub mod network;
pub mod notify;
pub mod ops;
pub mod profiles;
pub mod route;
pub mod shield;
pub mod status;
pub mod xray;

use vortex_core::ipc::IpcClient;

pub fn get_ipc() -> Option<IpcClient> {
    if std::env::var("VORTEX_DIRECT").as_deref() == Ok("1") {
        return None;
    }
    let client = IpcClient::new();
    client.is_daemon_running().then_some(client)
}
