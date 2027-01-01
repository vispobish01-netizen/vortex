use crate::error::VortexError;
use crate::history::TrafficHistory;
use crate::model::{
    ActiveFlow, LeakReport, OperationalMode, ProbeResult, Profile, ReconReport, SpeedResult,
    Subscription,
};
use crate::probe::{NodeMetrics, SelectionMode};
use crate::routing::{ExplainResult, RulesConfig};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL_VERSION: u32 = 2;
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024; // 16 MiB
pub const SYSTEM_SOCKET_PATH: &str = "/run/vortex/vortex.sock";

pub fn default_socket_path() -> PathBuf {
    if let Ok(path) = std::env::var("VORTEX_SOCK")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    if crate::net::is_root() {
        return PathBuf::from(SYSTEM_SOCKET_PATH);
    }
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir).join("vortex.sock");
    }
    let uid = crate::net::real_uid();
    PathBuf::from(format!("/run/user/{uid}/vortex.sock"))
}

pub fn active_socket_path() -> PathBuf {
    if let Ok(path) = std::env::var("VORTEX_SOCK")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    if crate::net::is_root() {
        let sys = PathBuf::from(SYSTEM_SOCKET_PATH);
        if sys.exists() {
            return sys;
        }
        // When invoked via `sudo vortex`, allow finding the invoking user's systemd user daemon socket
        if let Ok(sudo_uid) = std::env::var("SUDO_UID")
            && let Ok(uid) = sudo_uid.trim().parse::<u32>()
        {
            let user_sock = PathBuf::from(format!("/run/user/{uid}/vortex.sock"));
            if user_sock.exists() {
                return user_sock;
            }
        }
        return default_socket_path();
    }
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR")
        && !dir.is_empty()
    {
        let p = PathBuf::from(&dir).join("vortex.sock");
        if p.exists() {
            return p;
        }
    }
    let sys = PathBuf::from(SYSTEM_SOCKET_PATH);
    if sys.exists() {
        return sys;
    }
    default_socket_path()
}

/// Target core binary for install/update/rollback IPC commands.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CoreTarget {
    #[serde(alias = "singbox", alias = "")]
    SingBox,
    Xray,
    All,
}

/// Output format for traffic history exports.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum HistoryFormat {
    Json,
    Csv,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "action", content = "payload")]
pub enum IpcRequest {
    Ping,
    Version,
    GetStatus,
    GetProfiles,
    Connect {
        profile_id: String,
    },
    Disconnect,
    ToggleShield {
        enable: Option<bool>,
    },
    AddProfile {
        raw: String,
    },
    AddCustomProfile {
        name: Option<String>,
        engine: Option<crate::model::CoreEngine>,
        raw: String,
    },
    UpdateProfile {
        id: String,
        name: Option<String>,
        engine: Option<crate::model::CoreEngine>,
        raw: String,
    },
    RemoveProfile {
        id: String,
    },
    RenameProfile {
        id: String,
        new_name: String,
    },
    GetSubs,
    AddSub {
        url: String,
        name: Option<String>,
    },
    RemoveSub {
        id: String,
        cleanup: bool,
    },
    UpdateSubscriptions {
        target: Option<String>,
    },
    RunProbe {
        profile_id: Option<String>,
    },
    RunSpeedTest,
    RunLeakTest,
    RunRecon {
        profile_id: String,
    },
    GetFlows,
    KillFlow {
        id: String,
    },
    GetLogs {
        lines: usize,
    },
    GetRulesConfig,
    SetRulesConfig(RulesConfig),
    ExplainRoute {
        target: String,
        protocol: Option<String>,
        port: Option<u16>,
        process: Option<String>,
    },
    ReloadRouting,
    GetHistory,
    ExportHistory {
        format: HistoryFormat,
        since_secs: Option<u64>,
    },
    SetSelectionMode {
        mode: SelectionMode,
    },
    GetSelectionMode,
    GetNodeMetrics,
    SubscribeEvents,
    GetMode,
    SetMode {
        mode: OperationalMode,
    },
    SetBaselineIp {
        ip: Option<String>,
    },
    CoreInstall {
        target: CoreTarget,
    },
    CoreUpdate {
        target: CoreTarget,
    },
    CoreRollback {
        target: CoreTarget,
    },
    CoreVersion,
    CoreDoctor,
    CoreRulesUpdate,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "status", content = "payload")]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    Ok,
    Error(String),
    Mode(OperationalMode),
    Version {
        version: u32,
        app_version: String,
    },
    Status(Box<DaemonStatus>),
    Profiles(Vec<Profile>),
    ProfileAdded {
        count: usize,
    },
    ProfileUpdated(Box<Profile>),
    Subs(Vec<Subscription>),
    SubAdded {
        sub: Subscription,
        count: usize,
    },
    SubUpdated {
        synced_nodes: usize,
        errors: Vec<String>,
    },
    SubRemoved {
        removed_profiles: usize,
    },
    Flows(Vec<ActiveFlow>),
    Logs(Vec<String>),
    Speed(SpeedResult),
    Probe(Vec<ProbeResult>),
    Leak(LeakReport),
    Recon(ReconReport),
    RulesConfig(Box<RulesConfig>),
    ExplainRoute(ExplainResult),
    SelectionMode(SelectionMode),
    NodeMetrics(HashMap<String, NodeMetrics>),
    History(Box<TrafficHistory>),
    Export(String),
    CoreInfo {
        singbox_version: Option<String>,
        singbox_path: Option<String>,
        singbox_managed: bool,
        xray_version: Option<String>,
        xray_path: Option<String>,
        xray_managed: bool,
        cached_rules: Vec<String>,
    },
    CoreDoctor {
        healthy: bool,
        singbox_path: Option<String>,
        singbox_version: Option<String>,
        xray_path: Option<String>,
        xray_version: Option<String>,
        issues: Vec<String>,
    },
    CoreAction {
        ok: bool,
        message: String,
        version: Option<String>,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "event", content = "data")]
pub enum DaemonEvent {
    StatusChanged(Box<DaemonStatus>),
    TrafficStats {
        rx_bytes_sec: u64,
        tx_bytes_sec: u64,
        total_rx: u64,
        total_tx: u64,
    },
    ProbeCompleted {
        profile_id: String,
        rtt_ms: Option<u32>,
    },
    LogLine(String),
    ShieldChanged {
        armed: bool,
    },
    FailoverTriggered {
        from_id: String,
        to_id: String,
        reason: String,
    },
    RoutingReloaded,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct DaemonStatus {
    pub connected: bool,
    pub active_profile: Option<Profile>,
    pub uptime_secs: u64,
    pub iface: Option<String>,
    pub server_endpoint: Option<String>,
    pub exit_ip: Option<String>,
    pub shield_armed: bool,
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xray_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub singbox_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(default)]
    pub mode: OperationalMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_ip: Option<String>,
    #[serde(default)]
    pub selection_mode: SelectionMode,
    #[serde(default)]
    pub rx_bytes_sec: u64,
    #[serde(default)]
    pub tx_bytes_sec: u64,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
}

// ───────────────────────── Async Frame I/O ─────────────────────────

pub async fn write_frame_async<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<(), VortexError> {
    let bytes = serde_json::to_vec(msg)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_SIZE {
        return Err(VortexError::Ipc(format!(
            "outgoing frame size {} outside allowed range 1..={MAX_FRAME_SIZE}",
            bytes.len()
        )));
    }
    let len = bytes.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_frame_async<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T, VortexError> {
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes).await?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_FRAME_SIZE {
        return Err(VortexError::Ipc(format!(
            "frame size {len} outside allowed range 1..={MAX_FRAME_SIZE}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let msg: T = serde_json::from_slice(&buf)?;
    Ok(msg)
}

// ───────────────────────── Sync Frame I/O ─────────────────────────

pub fn write_frame_sync<W: Write, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<(), VortexError> {
    let bytes = serde_json::to_vec(msg)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_SIZE {
        return Err(VortexError::Ipc(format!(
            "outgoing frame size {} outside allowed range 1..={MAX_FRAME_SIZE}",
            bytes.len()
        )));
    }
    let len = bytes.len() as u32;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

pub fn read_frame_sync<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, VortexError> {
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_FRAME_SIZE {
        return Err(VortexError::Ipc(format!(
            "frame size {len} outside allowed range 1..={MAX_FRAME_SIZE}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    let msg: T = serde_json::from_slice(&buf)?;
    Ok(msg)
}

#[derive(Clone, Debug)]
pub struct IpcClient {
    pub sock_path: PathBuf,
}

impl Default for IpcClient {
    fn default() -> Self {
        Self::new()
    }
}

fn default_timeout_for_request(req: &IpcRequest) -> u64 {
    match req {
        IpcRequest::RunSpeedTest
        | IpcRequest::RunProbe { .. }
        | IpcRequest::UpdateSubscriptions { .. }
        | IpcRequest::CoreInstall { .. }
        | IpcRequest::CoreUpdate { .. }
        | IpcRequest::CoreRulesUpdate => 120,
        _ => 30,
    }
}

impl IpcClient {
    pub fn new() -> Self {
        Self {
            sock_path: active_socket_path(),
        }
    }

    pub fn with_path(path: PathBuf) -> Self {
        Self { sock_path: path }
    }

    pub fn is_daemon_running(&self) -> bool {
        if !self.sock_path.exists() {
            return false;
        }
        matches!(
            self.request_sync_with_timeout(&IpcRequest::Ping, 1),
            Ok(IpcResponse::Ok)
        )
    }

    pub fn request_sync(&self, req: &IpcRequest) -> Result<IpcResponse, VortexError> {
        self.request_sync_with_timeout(req, default_timeout_for_request(req))
    }

    pub fn request_sync_with_timeout(
        &self,
        req: &IpcRequest,
        timeout_secs: u64,
    ) -> Result<IpcResponse, VortexError> {
        let mut stream = std::os::unix::net::UnixStream::connect(&self.sock_path).map_err(|e| {
            VortexError::Ipc(format!(
                "Cannot connect to vortexd at {:?}: {e}",
                self.sock_path
            ))
        })?;
        let dur = Some(Duration::from_secs(timeout_secs.max(1)));
        stream.set_read_timeout(dur).ok();
        stream.set_write_timeout(dur).ok();
        write_frame_sync(&mut stream, req)?;
        read_frame_sync::<_, IpcResponse>(&mut stream)
    }

    pub async fn request(&self, req: &IpcRequest) -> Result<IpcResponse, VortexError> {
        let timeout_dur = Duration::from_secs(default_timeout_for_request(req));
        let fut = async {
            let mut stream = tokio::net::UnixStream::connect(&self.sock_path)
                .await
                .map_err(|e| {
                    VortexError::Ipc(format!(
                        "Cannot connect to vortexd at {:?}: {e}",
                        self.sock_path
                    ))
                })?;
            write_frame_async(&mut stream, req).await?;
            read_frame_async::<_, IpcResponse>(&mut stream).await
        };
        tokio::time::timeout(timeout_dur, fut)
            .await
            .map_err(|_| VortexError::Ipc("IPC request timed out".into()))?
    }

    pub async fn subscribe_events(&self) -> Result<tokio::net::UnixStream, VortexError> {
        let mut stream = tokio::net::UnixStream::connect(&self.sock_path)
            .await
            .map_err(|e| {
                VortexError::Ipc(format!(
                    "Cannot connect to vortexd at {:?}: {e}",
                    self.sock_path
                ))
            })?;
        write_frame_async(&mut stream, &IpcRequest::SubscribeEvents).await?;
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_async_frame_roundtrip() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let req = IpcRequest::Connect {
            profile_id: "test-node".into(),
        };

        let handle = tokio::spawn(async move {
            let received: IpcRequest = read_frame_async(&mut server).await.unwrap();
            assert_eq!(
                received,
                IpcRequest::Connect {
                    profile_id: "test-node".into()
                }
            );
            write_frame_async(
                &mut server,
                &IpcResponse::Status(Box::new(DaemonStatus {
                    connected: true,
                    ..Default::default()
                })),
            )
            .await
            .unwrap();
        });

        write_frame_async(&mut client, &req).await.unwrap();
        let resp: IpcResponse = read_frame_async(&mut client).await.unwrap();
        match resp {
            IpcResponse::Status(st) => assert!(st.connected),
            _ => panic!("unexpected response"),
        }
        handle.await.unwrap();
    }

    #[test]
    fn test_sync_frame_roundtrip_and_zero_len_rejected() {
        let mut buffer = Vec::new();
        let req = IpcRequest::Ping;
        write_frame_sync(&mut buffer, &req).unwrap();

        let mut slice = &buffer[..];
        let decoded: IpcRequest = read_frame_sync(&mut slice).unwrap();
        assert_eq!(decoded, IpcRequest::Ping);

        let zero_frame = [0u8; 4];
        let mut zslice = &zero_frame[..];
        assert!(read_frame_sync::<_, IpcRequest>(&mut zslice).is_err());
    }

    #[test]
    fn test_ipc_variants_roundtrip() {
        let requests = vec![
            IpcRequest::GetSubs,
            IpcRequest::AddSub {
                url: "https://example.com/sub".into(),
                name: Some("SubA".into()),
            },
            IpcRequest::RemoveSub {
                id: "sub1".into(),
                cleanup: true,
            },
            IpcRequest::RunRecon {
                profile_id: "node-1".into(),
            },
            IpcRequest::CoreDoctor,
        ];

        for req in requests {
            let mut buf = Vec::new();
            write_frame_sync(&mut buf, &req).unwrap();
            let mut slice = &buf[..];
            let decoded: IpcRequest = read_frame_sync(&mut slice).unwrap();
            assert_eq!(decoded, req);
        }
    }
}
