use anyhow::Result;
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use tokio::net::UnixStream;
use tokio::sync::{Mutex, broadcast, watch};
use tracing::warn;
use vortex_core::ipc::{DaemonEvent, IpcRequest, read_frame_async, write_frame_async};

use crate::{CLIENT_READ_TIMEOUT, OpLock, SharedState, process_request, refresh_state};

pub(crate) fn sd_notify(msg: &str) {
    let Ok(sock_addr) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    let _ = sd_notify_to(&sock_addr, msg);
}

pub(crate) fn sd_notify_to(sock_addr: &str, msg: &str) -> std::io::Result<()> {
    if sock_addr.is_empty() {
        return Ok(());
    }
    let sock = UnixDatagram::unbound()?;
    if let Some(abstract_name) = sock_addr.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name.as_bytes())?;
        sock.send_to_addr(msg.as_bytes(), &addr)?;
    } else {
        sock.send_to(msg.as_bytes(), sock_addr)?;
    }
    Ok(())
}

pub(crate) async fn handle_client(
    stream: UnixStream,
    state: SharedState,
    op_lock: OpLock,
    mut event_rx: broadcast::Receiver<DaemonEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let (mut reader, writer) = stream.into_split();
    let writer = Arc::new(Mutex::new(writer));
    let mut event_task: Option<tokio::task::JoinHandle<()>> = None;

    loop {
        let req_fut = if event_task.is_some() {
            let fut = read_frame_async::<_, IpcRequest>(&mut reader);
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = fut => Ok(res),
            }
        } else {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = tokio::time::timeout(
                    CLIENT_READ_TIMEOUT,
                    read_frame_async::<_, IpcRequest>(&mut reader),
                ) => res,
            }
        };

        // Note: `read_frame_async` is only dropped when the entire connection is shutting down,
        // never when a broadcast event arrives, preserving framing integrity.
        match req_fut {
            Ok(Ok(IpcRequest::SubscribeEvents)) => {
                let status = refresh_state(&state, false).await;
                {
                    let mut w = writer.lock().await;
                    if let Err(e) =
                        write_frame_async(&mut *w, &DaemonEvent::StatusChanged(Box::new(status)))
                            .await
                    {
                        warn!("Failed to write initial subscribed status: {e}");
                        break;
                    }
                }
                if event_task.is_none() {
                    let w_clone = Arc::clone(&writer);
                    let mut rx = event_rx.resubscribe();
                    let mut sd = shutdown_rx.clone();
                    event_task = Some(tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = sd.changed() => {
                                    if *sd.borrow() {
                                        break;
                                    }
                                }
                                ev = rx.recv() => {
                                    match ev {
                                        Ok(event) => {
                                            let mut w = w_clone.lock().await;
                                            if write_frame_async(&mut *w, &event).await.is_err() {
                                                break;
                                            }
                                        }
                                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                                        Err(broadcast::error::RecvError::Closed) => break,
                                    }
                                }
                            }
                        }
                    }));
                }
            }
            Ok(Ok(req)) => {
                if let Some(r) = process_request(req, &state, &op_lock).await {
                    let mut w = writer.lock().await;
                    if let Err(e) = write_frame_async(&mut *w, &r).await {
                        warn!("Failed to write IPC response: {e}");
                        break;
                    }
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }

    if let Some(task) = event_task {
        task.abort();
    }
    let _ = &mut event_rx;
    Ok(())
}
