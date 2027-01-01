#![expect(
    unsafe_code,
    reason = "POSIX signal registration and self-pipe wakeup write"
)]
use super::state::{App, PendingExternalOp};
use super::tty::{
    WAKE_WRITE_FD, WaitOutcome, active_ipc, next_wait_timeout, terminal_disconnected,
    wait_for_tui_wakeup,
};
use anyhow::Result;
use crossterm::{
    event::{self, DisableBracketedPaste, EnableBracketedPaste, Event, MouseEventKind},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::prelude::*;
use std::{
    fs::OpenOptions,
    io::stdout,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use vortex_core::tunnel;

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);
static RESIZE_FLAG: AtomicBool = AtomicBool::new(false);

// ───────────────────────── entry ─────────────────────────

struct TerminalGuard {
    active: bool,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        if let Err(e) = execute!(stdout(), EnterAlternateScreen, EnableBracketedPaste) {
            let _ = disable_raw_mode();
            return Err(e.into());
        }
        // Use SGR button/wheel/drag tracking (?1000h/?1002h/?1006h) instead of crossterm's
        // EnableMouseCapture (?1003h) which floods stdin on passive cursor movement.
        super::tty::enable_sgr_mouse_buttons();
        Ok(Self { active: true })
    }

    fn suspend_for_external<F, R>(
        &mut self,
        term: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
        f: F,
    ) -> Result<R>
    where
        F: FnOnce() -> R,
    {
        let _ = restore();
        self.active = false;
        let out = f();
        enable_raw_mode()?;
        execute!(stdout(), EnterAlternateScreen, EnableBracketedPaste)?;
        super::tty::enable_sgr_mouse_buttons();
        self.active = true;
        term.clear()?;
        Ok(out)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = restore();
        }
    }
}

pub fn run() -> Result<()> {
    let mut _guard = TerminalGuard::enter()?;

    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |i| {
        if active_ipc().is_none() {
            let _ = tunnel::disconnect();
        }
        let _ = restore();
        default_hook(i);
    }));

    SHUTDOWN_FLAG.store(false, Ordering::SeqCst);
    RESIZE_FLAG.store(false, Ordering::SeqCst);

    extern "C" fn sig_cleanup(_: libc::c_int) {
        SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let fd = WAKE_WRITE_FD.load(Ordering::Relaxed);
            if fd >= 0 {
                let byte: u8 = 1;
                // SAFETY: `write` is async-signal-safe and `byte` is a valid 1-byte stack buffer.
                let _ = unsafe { libc::write(fd, (&raw const byte).cast::<libc::c_void>(), 1) };
            }
        }
    }

    extern "C" fn sig_winch(_: libc::c_int) {
        RESIZE_FLAG.store(true, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let fd = WAKE_WRITE_FD.load(Ordering::Relaxed);
            if fd >= 0 {
                let byte: u8 = 1;
                // SAFETY: `write` is async-signal-safe and `byte` is a valid 1-byte stack buffer.
                let _ = unsafe { libc::write(fd, (&raw const byte).cast::<libc::c_void>(), 1) };
            }
        }
    }

    // SAFETY: Both handlers only perform atomic stores and a 1-byte `write` to the self-pipe.
    unsafe {
        libc::signal(libc::SIGINT, sig_cleanup as *const () as usize);
        libc::signal(libc::SIGTERM, sig_cleanup as *const () as usize);
        libc::signal(libc::SIGHUP, sig_cleanup as *const () as usize);
        #[cfg(unix)]
        libc::signal(libc::SIGWINCH, sig_winch as *const () as usize);
    }

    let tty_probe = OpenOptions::new().read(true).open("/dev/tty").ok();
    let mut term = Terminal::new(CrosstermBackend::new(stdout()))?;
    let mut app = App::new();

    let res = (|| -> Result<()> {
        let mut dirty = true;
        loop {
            if SHUTDOWN_FLAG.load(Ordering::SeqCst) {
                if active_ipc().is_none() {
                    let _ = tunnel::disconnect();
                }
                break;
            }
            if RESIZE_FLAG.swap(false, Ordering::SeqCst) {
                dirty = true;
            }
            if app.needs_full_redraw {
                term.clear()?;
                app.needs_full_redraw = false;
                dirty = true;
            }
            if let Some(ext_op) = app.pending_external.take() {
                let res = _guard.suspend_for_external(&mut term, || match ext_op {
                    PendingExternalOp::NewCustom(engine) => {
                        crate::cli::profiles::interactive_new_custom_editor(engine, None)
                    }
                    PendingExternalOp::EditProfile { id, convert_json } => {
                        crate::cli::profiles::interactive_edit_profile_editor(
                            &id,
                            convert_json,
                            None,
                        )
                    }
                })?;
                match res {
                    Ok(Some((prof, status))) => {
                        app.toast(format!("SAVED '{}' ({status})", prof.name), true);
                        app.reload_async();
                        if let Some(pos) =
                            app.view.iter().position(|&i| app.profiles[i].id == prof.id)
                        {
                            app.list.select(Some(pos));
                        }
                    }
                    Ok(None) => {
                        app.toast("EDITOR CLOSED (NO CHANGES SAVED)", true);
                    }
                    Err(e) => {
                        app.toast(format!("CUSTOM CONFIG ERR: {e:#}"), false);
                    }
                }
                app.needs_full_redraw = true;
                dirty = true;
                continue;
            }
            if dirty {
                term.draw(|f| draw(f, &mut app))?;
                dirty = false;
            }
            let is_animating = app.busy.is_some() || !app.pending.is_empty();
            let timeout = next_wait_timeout(&app, is_animating);
            let outcome = wait_for_tui_wakeup(tty_probe.as_ref(), app.wake.as_deref(), timeout);
            if SHUTDOWN_FLAG.load(Ordering::SeqCst) {
                if active_ipc().is_none() {
                    let _ = tunnel::disconnect();
                }
                break;
            }
            if RESIZE_FLAG.swap(false, Ordering::SeqCst) {
                dirty = true;
            }
            match outcome {
                WaitOutcome::Disconnected => break,
                WaitOutcome::Timeout | WaitOutcome::Wakeup { .. } | WaitOutcome::InputReady => {
                    // Use a 15ms initial poll budget when InputReady so multi-byte ESC sequences
                    // (arrow keys `\x1b[A`, `\x1b[B`) are never trapped in crossterm's userspace
                    // buffer causing 1–5s navigation stalls!
                    let mut poll_budget = if matches!(outcome, WaitOutcome::InputReady) {
                        Duration::from_millis(15)
                    } else {
                        Duration::ZERO
                    };
                    for _ in 0..64 {
                        #[cfg(unix)]
                        if terminal_disconnected(tty_probe.as_ref()) {
                            return Ok(());
                        }
                        if !event::poll(poll_budget)? {
                            break;
                        }
                        poll_budget = Duration::ZERO;
                        match event::read()? {
                            Event::Key(k) => {
                                if app.handle_key(k) {
                                    return Ok(());
                                }
                                dirty = true;
                            }
                            Event::Mouse(m) => {
                                if matches!(m.kind, MouseEventKind::Moved) {
                                    continue;
                                }
                                if app.handle_mouse(m) {
                                    return Ok(());
                                }
                                dirty = true;
                            }
                            Event::Paste(s) => {
                                app.paste(s);
                                dirty = true;
                            }
                            Event::Resize(_, _) => {
                                dirty = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
            if app.drain() {
                dirty = true;
            }
            if app.tick() {
                dirty = true;
            }
            if is_animating {
                dirty = true;
            }
        }
        Ok(())
    })();

    #[cfg(unix)]
    WAKE_WRITE_FD.store(-1, Ordering::SeqCst);
    drop(_guard);

    if let Some(s) = tunnel::load_session() {
        println!(
            "tunnel still running: {} — `vortex down` to stop it",
            s.name
        );
    }
    res
}

pub(crate) fn restore() -> Result<()> {
    super::tty::disable_sgr_mouse_buttons();
    disable_raw_mode()?;
    execute!(stdout(), LeaveAlternateScreen, DisableBracketedPaste)?;
    Ok(())
}

// ───────────────────────── drawing ─────────────────────────

pub(crate) use super::view::draw;
