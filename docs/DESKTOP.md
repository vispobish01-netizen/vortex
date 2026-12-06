# Vortex Desktop & Omarchy Integration Guide

Vortex provides native desktop integration for Linux environments, particularly Arch Linux and Omarchy (Hyprland / Waybar / Wayland).

---

## 1. Ambient System Daemon (`vortexd`)

Vortex uses a split client-daemon architecture:
- **`vortexd`** runs as a `Type=notify` background systemd user service managing `sing-box` + `Xray-core` tunnels, split-horizon DNS, atomic `nftables` kill-switches, parallel probes, and auto-failover.
- **`vortex-gui`** (native C++ / Qt Quick 6 desktop app) and **`vortex`** (CLI / TUI) communicate over an authenticated Unix domain socket (`$XDG_RUNTIME_DIR/vortex.sock`) with `SO_PEERCRED` peer checks.

### Enabling the User Service

```bash
# Optional: grant CAP_NET_ADMIN for passwordless TUN creation
vortex setup

# Enable and start vortexd in background
systemctl --user enable --now vortexd.service
```

> **Why run `vortexd` as a service?**
> When `vortexd` is active (with `vortex setup` capabilities or in Proxy mode), CLI commands, TUI controls, Waybar clicks, and Hyprland hotkeys work instantly without `sudo` prompts.

---

## 2. Desktop Status Bar (Waybar / Omarchy Bar)

Vortex outputs native Waybar JSON with `vortex status --json` (or `vortex status --waybar`).

1. Ensure `vortexd` is running:
   ```bash
   systemctl --user enable --now vortexd.service
   ```
2. Add `"custom/vortex"` to `modules-right` in `~/.config/waybar/config.jsonc`:
   ```jsonc
   "custom/vortex": {
       "format": "{}",
       "return-type": "json",
       "interval": 2,
       "exec": "vortex status --json",
       "on-click": "vortex toggle",
       "on-click-right": "vortex pick",
       "tooltip": true
   }
   ```
3. Append styles from `packaging/waybar/style.css` to `~/.config/waybar/style.css`.
4. Reload Waybar:
   ```bash
   omarchy-restart-waybar || pkill -SIGUSR2 waybar
   ```

---

## 3. Hyprland Keybindings (`~/.config/hypr/bindings.conf` or `hyprland.conf`)

Source `packaging/hyprland/bindings.conf` or add:

```conf
# Toggle tunnel on/off (connects to fastest/last node if down, disconnects if up)
bind = $mainMod, V, exec, vortex toggle

# Quick fuzzy node picker (fuzzel / rofi / wofi / zenity)
bind = $mainMod SHIFT, V, exec, vortex pick

# Toggle nftables stealth kill-switch shield
bind = $mainMod ALT, V, exec, vortex shield toggle
```

---

## 4. Desktop Notifications & Theme Sync

- Vortex sends non-blocking desktop notifications via `notify-send` on connect, disconnect, shield changes, and failover.
- Both `vortex-gui` and the `vortex` TUI read `~/.local/state/omarchy/current/theme/colors.toml` (with fallback to `~/.config/omarchy/current/theme/colors.toml`). In the TUI, disable theme sync with `VORTEX_THEME=static` or reload live via `:theme`; in `vortex-gui`, theme, Hyprland corner radius, and language changes apply live automatically.

---

## 5. Shell Autocompletions

```bash
# Bash
vortex completion bash > ~/.local/share/bash-completion/completions/vortex

# Zsh
vortex completion zsh > ~/.zfunc/_vortex

# Fish
vortex completion fish > ~/.config/fish/completions/vortex.fish
```
