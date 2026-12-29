#![expect(
    unsafe_code,
    reason = "POSIX self-pipe, poll, ioctl(FIONREAD), and isatty"
)]
use crate::ui::event_loop::{App, Msg};
use std::fs::File;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::Sender;
use std::time::Duration;
use vortex_core::ipc::IpcClient;

#[cfg(unix)]
pub(crate) static WAKE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

#[cfg(unix)]
pub(crate) struct WakePipe {
    pub(crate) read_fd: RawFd,
    write_fd: RawFd,
    signal_slot: bool,
}

#[cfg(unix)]
impl WakePipe {
    pub(crate) fn new(register_signal_slot: bool) -> std::io::Result<Self> {
        let mut fds = [0i32; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        for &fd in &fds {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
                let fd_flags = libc::fcntl(fd, libc::F_GETFD);
                if fd_flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
                }
            }
        }
        if register_signal_slot {
            WAKE_WRITE_FD.store(fds[1], Ordering::SeqCst);
        }
        Ok(Self {
            read_fd: fds[0],
            write_fd: fds[1],
            signal_slot: register_signal_slot,
        })
    }

    pub(crate) fn wake(&self) {
        let byte: u8 = 1;
        let _ = unsafe { libc::write(self.write_fd, (&raw const byte).cast::<libc::c_void>(), 1) };
    }

    pub(crate) fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            let rc = unsafe {
                libc::read(
                    self.read_fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            };
            if rc <= 0 {
                if rc < 0
                    && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    continue;
                }
                break;
            }
        }
    }
}

#[cfg(unix)]
impl Drop for WakePipe {
    fn drop(&mut self) {
        if self.signal_slot {
            let _ = WAKE_WRITE_FD.compare_exchange(
                self.write_fd,
                -1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
        }
    }
}

#[cfg(not(unix))]
pub(crate) struct WakePipe;

#[cfg(not(unix))]
impl WakePipe {
    fn new(_register_signal_slot: bool) -> std::io::Result<Self> {
        Ok(Self)
    }

    pub(crate) fn wake(&self) {}

    pub(crate) fn drain(&self) {}
}

#[derive(Clone)]
pub(crate) struct MsgSender {
    pub(crate) tx: Sender<Msg>,
    pub(crate) wake: Option<Arc<WakePipe>>,
}

impl MsgSender {
    pub(crate) fn send(&self, msg: Msg) -> std::result::Result<(), ()> {
        if self.tx.send(msg).is_ok() {
            if let Some(ref w) = self.wake {
                w.wake();
            }
            Ok(())
        } else {
            Err(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TtyInputState {
    Idle,
    Ready,
    Disconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WaitOutcome {
    Disconnected,
    Wakeup { from_signal: bool },
    InputReady,
    Timeout,
}

#[cfg(unix)]
pub(crate) fn fd_hung_up(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: 0,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&raw mut pfd, 1, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return true;
        }
        return (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0;
    }
}

#[cfg(unix)]
pub(crate) fn probe_tty_input(fd: RawFd) -> TtyInputState {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = loop {
        let r = unsafe { libc::poll(&raw mut pfd, 1, 0) };
        if r < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break r;
    };
    if rc < 0 || (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
        return TtyInputState::Disconnected;
    }
    if (pfd.revents & libc::POLLIN) == 0 {
        return TtyInputState::Idle;
    }

    // Confirm real queued bytes before entering crossterm: closed PTY/EOF reports POLLIN
    // with `EIO` or `FIONREAD == 0`, which causes crossterm's mio reader to spin forever.
    let mut avail: libc::c_int = 0;
    let ioctl_rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &mut avail) };
    if ioctl_rc < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if matches!(errno, libc::EIO | libc::EBADF | libc::ENXIO) {
            return TtyInputState::Disconnected;
        }
        return TtyInputState::Ready;
    }
    if avail <= 0 {
        TtyInputState::Disconnected
    } else {
        TtyInputState::Ready
    }
}

#[cfg(unix)]
pub(crate) fn active_tty_input_fd(tty_probe: Option<&File>) -> Option<RawFd> {
    if unsafe { libc::isatty(libc::STDIN_FILENO) == 1 } {
        Some(libc::STDIN_FILENO)
    } else {
        tty_probe.map(AsRawFd::as_raw_fd)
    }
}

#[cfg(unix)]
pub(crate) fn terminal_disconnected(tty_probe: Option<&File>) -> bool {
    if fd_hung_up(libc::STDIN_FILENO) || fd_hung_up(libc::STDOUT_FILENO) {
        return true;
    }
    match tty_probe {
        Some(file) => fd_hung_up(file.as_raw_fd()),
        None => unsafe { libc::isatty(libc::STDIN_FILENO) != 1 },
    }
}

#[cfg(unix)]
pub(crate) fn wait_for_tui_wakeup(
    tty_probe: Option<&File>,
    wake: Option<&WakePipe>,
    timeout: Duration,
) -> WaitOutcome {
    if terminal_disconnected(tty_probe) {
        return WaitOutcome::Disconnected;
    }
    let Some(input_fd) = active_tty_input_fd(tty_probe) else {
        return WaitOutcome::Disconnected;
    };

    let mut pfds = Vec::with_capacity(4);
    if let Some(w) = wake {
        pfds.push(libc::pollfd {
            fd: w.read_fd,
            events: libc::POLLIN,
            revents: 0,
        });
    }
    let input_idx = pfds.len();
    pfds.push(libc::pollfd {
        fd: input_fd,
        events: libc::POLLIN,
        revents: 0,
    });
    pfds.push(libc::pollfd {
        fd: libc::STDOUT_FILENO,
        events: 0,
        revents: 0,
    });
    if input_fd != libc::STDIN_FILENO {
        pfds.push(libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: 0,
            revents: 0,
        });
    } else if let Some(file) = tty_probe {
        let probe_fd = file.as_raw_fd();
        if probe_fd != input_fd {
            pfds.push(libc::pollfd {
                fd: probe_fd,
                events: 0,
                revents: 0,
            });
        }
    }

    let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
    if rc < 0 {
        return if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            WaitOutcome::Wakeup { from_signal: true }
        } else {
            WaitOutcome::Disconnected
        };
    }
    if rc == 0 {
        return WaitOutcome::Timeout;
    }

    let wake_ready = wake.is_some() && (pfds[0].revents & libc::POLLIN) != 0;
    if let Some(w) = wake
        && wake_ready
    {
        w.drain();
    }
    for pfd in &pfds[input_idx..] {
        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            return WaitOutcome::Disconnected;
        }
    }
    if (pfds[input_idx].revents & libc::POLLIN) != 0 {
        return match probe_tty_input(input_fd) {
            TtyInputState::Disconnected => WaitOutcome::Disconnected,
            TtyInputState::Ready => WaitOutcome::InputReady,
            TtyInputState::Idle => {
                if wake_ready {
                    WaitOutcome::Wakeup { from_signal: false }
                } else {
                    WaitOutcome::Timeout
                }
            }
        };
    }
    if wake_ready {
        return WaitOutcome::Wakeup { from_signal: false };
    }
    WaitOutcome::Timeout
}

#[cfg(not(unix))]
pub(crate) fn wait_for_tui_wakeup(
    _tty_probe: Option<&File>,
    _wake: Option<&WakePipe>,
    timeout: Duration,
) -> WaitOutcome {
    match event::poll(timeout) {
        Ok(true) => WaitOutcome::InputReady,
        Ok(false) => WaitOutcome::Timeout,
        Err(_) => WaitOutcome::Disconnected,
    }
}

pub(crate) fn next_wait_timeout(app: &App, is_animating: bool) -> Duration {
    if is_animating {
        Duration::from_millis(90)
    } else if app.session.is_some()
        || app.show_flows
        || (app.show_log && !app.log_paused)
        || app.toast.is_some()
    {
        Duration::from_millis(1000)
    } else {
        Duration::from_millis(5000)
    }
}

pub(crate) fn active_ipc() -> Option<IpcClient> {
    if cfg!(test) {
        None
    } else {
        crate::cli::get_ipc()
    }
}

#[cfg(all(test, unix))]
mod cpu_and_tty_tests {
    use super::*;
    use std::ffi::CStr;

    fn open_test_pty() -> Option<(RawFd, RawFd)> {
        unsafe {
            let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            if master < 0 {
                return None;
            }
            if libc::grantpt(master) != 0 || libc::unlockpt(master) != 0 {
                libc::close(master);
                return None;
            }
            let ptr = libc::ptsname(master);
            if ptr.is_null() {
                libc::close(master);
                return None;
            }
            let slave_path = CStr::from_ptr(ptr);
            let slave = libc::open(slave_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
            if slave < 0 {
                libc::close(master);
                return None;
            }
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(slave, &raw mut term) == 0 {
                libc::cfmakeraw(&raw mut term);
                let _ = libc::tcsetattr(slave, libc::TCSANOW, &raw const term);
            }
            Some((master, slave))
        }
    }

    #[test]
    fn test_fd_hung_up_detects_closed_peer() {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (read_fd, write_fd) = (fds[0], fds[1]);
        assert!(!fd_hung_up(read_fd));
        unsafe { libc::close(write_fd) };
        assert!(fd_hung_up(read_fd));
        unsafe { libc::close(read_fd) };
    }

    #[test]
    fn test_probe_tty_input_on_live_and_closed_pty() {
        let Some((master, slave)) = open_test_pty() else {
            return;
        };

        assert_eq!(probe_tty_input(slave), TtyInputState::Idle);

        let key = *b"x";
        let written =
            unsafe { libc::write(master, key.as_ptr().cast::<libc::c_void>(), key.len()) };
        assert_eq!(written, 1);
        assert_eq!(probe_tty_input(slave), TtyInputState::Ready);

        let mut buf = [0u8; 4];
        let read = unsafe { libc::read(slave, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        assert_eq!(read, 1);
        assert_eq!(probe_tty_input(slave), TtyInputState::Idle);

        // Closing PTY master must immediately report Disconnected so crossterm never spins at 100% CPU
        unsafe { libc::close(master) };
        assert_eq!(probe_tty_input(slave), TtyInputState::Disconnected);
        assert!(fd_hung_up(slave));
        unsafe { libc::close(slave) };
    }

    #[test]
    fn test_wake_pipe_wakes_poll_immediately_and_drains() {
        let wake = WakePipe::new(false).expect("pipe");
        let mut pfd = libc::pollfd {
            fd: wake.read_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&raw mut pfd, 1, 0) }, 0);

        wake.wake();
        assert_eq!(unsafe { libc::poll(&raw mut pfd, 1, 50) }, 1);
        assert_ne!(pfd.revents & libc::POLLIN, 0);

        wake.drain();
        pfd.revents = 0;
        assert_eq!(unsafe { libc::poll(&raw mut pfd, 1, 0) }, 0);
    }

    #[test]
    fn test_next_wait_timeout_cuts_idle_wakeups() {
        let mut app = App::new();
        app.pending.clear();
        app.busy = None;
        app.session = None;
        app.toast = None;
        app.show_flows = false;
        app.show_log = false;

        assert_eq!(next_wait_timeout(&app, true), Duration::from_millis(90));
        assert_eq!(next_wait_timeout(&app, false), Duration::from_millis(5000));
        app.show_flows = true;
        assert_eq!(next_wait_timeout(&app, false), Duration::from_millis(1000));
    }
}
