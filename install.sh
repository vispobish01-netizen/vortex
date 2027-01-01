#!/usr/bin/env bash
# Vortex — Universal self-bootstrapping installer for Linux (Arch / Omarchy, Debian / Ubuntu, Fedora)
# Usage:
#   git clone https://github.com/vispobish01-netizen/vortex.git && cd vortex && ./install.sh
#   bash <(curl -fsSL https://raw.githubusercontent.com/vispobish01-netizen/vortex/master/install.sh)
set -euo pipefail

REPO_URL="${VORTEX_REPO_URL:-https://github.com/vispobish01-netizen/vortex.git}"
INSTALL_XRAY=1
RUN_SETUP=1
UNINSTALL=0

for arg in "$@"; do
    case "$arg" in
        --no-gui)    ;; # Deprecated no-op (Vortex is now pure terminal-native)
        --no-xray)   INSTALL_XRAY=0 ;;
        --no-setup)  RUN_SETUP=0 ;;
        --uninstall) UNINSTALL=1 ;;
        -h|--help)
            cat <<'HELP'
Vortex Installer — builds and installs vortexd and vortex (CLI/TUI),
and bootstraps sing-box + Xray-core automatically.

Usage:
  ./install.sh [OPTIONS]

Options:
  --no-xray     Skip automatic SHA256-verified Xray-core download
  --no-setup    Skip granting CAP_NET_ADMIN for passwordless TUN
  --uninstall   Remove Vortex binaries, stale desktop files, and systemd service
  -h, --help    Show this help message
HELP
            exit 0
            ;;
        *)
            echo "Unknown option: $arg (use --help for usage)" >&2
            exit 1
            ;;
    esac
done

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    echo "Error: Run ./install.sh as your normal user (do not prefix with sudo)." >&2
    echo "       The script invokes sudo only for package installation, /usr/local, and setcap." >&2
    exit 1
fi

step() { printf '\n\033[1;36m› %s\033[0m\n' "$1"; }
ok()   { printf '\033[1;32m✔ %s\033[0m\n' "$1"; }
warn() { printf '\033[1;33m! %s\033[0m\n' "$1"; }

if [[ "$UNINSTALL" -eq 1 ]]; then
    step "stopping and removing vortexd user service"
    systemctl --user disable --now vortexd.service 2>/dev/null || true
    rm -f "$HOME/.config/systemd/user/vortexd.service"
    systemctl --user daemon-reload 2>/dev/null || true

    step "removing installed binaries, desktop files, and completions"
    sudo rm -f /usr/local/bin/vortex /usr/local/bin/vortexd /usr/local/bin/vortex-gui \
        /usr/local/share/applications/vortex-gui.desktop \
        /usr/local/share/icons/hicolor/scalable/apps/vortex-gui.svg
    rm -f "$HOME/.local/bin/vortex" "$HOME/.local/bin/vortexd" "$HOME/.local/bin/vortex-gui" \
        "$HOME/.local/share/applications/vortex-gui.desktop" \
        "$HOME/.local/share/icons/hicolor/scalable/apps/vortex-gui.svg" \
        "$HOME/.local/share/bash-completion/completions/vortex" \
        "$HOME/.config/fish/completions/vortex.fish" \
        "$HOME/.zfunc/_vortex"

    ok "Vortex uninstalled. Your profiles in ~/.config/vortex were preserved."
    exit 0
fi

# Support running via `bash <(curl -fsSL ...)` outside a git clone
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
TMP_CLONE=""
cleanup() {
    if [[ -n "$TMP_CLONE" && -d "$TMP_CLONE" ]]; then
        rm -rf "$TMP_CLONE"
    fi
}
trap cleanup EXIT

if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/Cargo.toml" ]]; then
    cd "$SCRIPT_DIR"
elif [[ -f "$PWD/Cargo.toml" && -d "$PWD/crates/vortex" ]]; then
    :
else
    command -v git >/dev/null 2>&1 || { echo "Error: git is required to clone Vortex." >&2; exit 1; }
    TMP_CLONE="$(mktemp -d -t vortex-install-XXXXXX)"
    step "cloning Vortex from $REPO_URL"
    git clone --depth 1 "$REPO_URL" "$TMP_CLONE"
    cd "$TMP_CLONE"
fi

# Detect Linux package manager and install dependencies
install_distro_deps() {
    if command -v pacman >/dev/null 2>&1; then
        step "installing dependencies via pacman (Arch / Omarchy)"
        local pkgs=(base-devel rust sing-box systemd-resolvconf curl wl-clipboard nftables unzip)
        sudo pacman -S --needed --noconfirm "${pkgs[@]}"
    elif command -v apt-get >/dev/null 2>&1; then
        step "installing dependencies via apt (Debian / Ubuntu)"
        local pkgs=(build-essential pkg-config git curl nftables unzip libcap2-bin)
        sudo apt-get update
        sudo apt-get install -y "${pkgs[@]}"
        sudo apt-get install -y wl-clipboard 2>/dev/null || true
    elif command -v dnf >/dev/null 2>&1; then
        step "installing dependencies via dnf (Fedora)"
        local pkgs=(gcc gcc-c++ make pkgconfig git curl nftables unzip libcap)
        sudo dnf install -y "${pkgs[@]}"
        sudo dnf install -y wl-clipboard 2>/dev/null || true
    else
        warn "Unrecognized package manager — assuming build tools (cargo, curl, nftables) are installed."
    fi

    # Install Rust via rustup if cargo is still missing (common on Debian/Ubuntu/Fedora)
    if ! command -v cargo >/dev/null 2>&1; then
        step "installing Rust toolchain via rustup"
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
        # shellcheck disable=SC1091
        source "$HOME/.cargo/env"
    fi
}

install_distro_deps

step "building Vortex daemon, CLI, and btop-grade TUI (release)"
cargo build --release --workspace

step "installing vortex and vortexd to /usr/local/bin"
sudo install -Dm755 target/release/vortex /usr/local/bin/vortex
sudo install -Dm755 target/release/vortexd /usr/local/bin/vortexd

# Remove stale user-local duplicates and deprecated GUI binaries from older installs
rm -f "$HOME/.local/bin/vortex" "$HOME/.local/bin/vortexd" "$HOME/.local/bin/vortex-gui" \
      "$HOME/.local/share/applications/vortex-gui.desktop" \
      "$HOME/.local/share/icons/hicolor/scalable/apps/vortex-gui.svg"
sudo rm -f /usr/local/bin/vortex-gui \
      /usr/local/share/applications/vortex-gui.desktop \
      /usr/local/share/icons/hicolor/scalable/apps/vortex-gui.svg 2>/dev/null || true

# Bootstrap sing-box (if not already installed by distro) and Xray-core (SHA256-verified)
if ! command -v sing-box >/dev/null 2>&1 && [[ ! -x "$HOME/.local/share/vortex/sing-box/current/sing-box" ]]; then
    step "downloading SHA256-verified sing-box core"
    /usr/local/bin/vortex core install sing-box || warn "Could not fetch sing-box now — run 'vortex core install sing-box' later."
fi

if [[ "$INSTALL_XRAY" -eq 1 ]] && [[ ! -x "$HOME/.local/share/vortex/xray/current/xray" ]] && ! command -v xray >/dev/null 2>&1; then
    step "downloading SHA256-verified Xray-core (for VLESS REALITY / XHTTP / Post-Quantum)"
    /usr/local/bin/vortex xray install || warn "Could not fetch Xray-core now — run 'vortex xray install' later."
fi

if [[ "$RUN_SETUP" -eq 1 ]]; then
    step "granting CAP_NET_ADMIN for passwordless TUN (vortex setup)"
    /usr/local/bin/vortex setup || warn "Capability setup skipped — run 'vortex setup' later for passwordless TUN."
fi

step "installing and enabling systemd user service (vortexd.service)"
mkdir -p "$HOME/.config/systemd/user"
install -Dm644 packaging/vortexd.service "$HOME/.config/systemd/user/vortexd.service"
if command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload 2>/dev/null || true
    systemctl --user enable vortexd.service 2>/dev/null || true
    systemctl --user restart vortexd.service 2>/dev/null || \
        warn "Could not auto-start user service (no active systemd user session). Run: systemctl --user enable --now vortexd.service"
fi

step "installing shell autocompletions"
if [[ -d "$HOME/.local/share/bash-completion/completions" || -d "/usr/share/bash-completion" ]]; then
    mkdir -p "$HOME/.local/share/bash-completion/completions"
    /usr/local/bin/vortex completion bash > "$HOME/.local/share/bash-completion/completions/vortex" 2>/dev/null || true
fi
if command -v fish >/dev/null 2>&1; then
    mkdir -p "$HOME/.config/fish/completions"
    /usr/local/bin/vortex completion fish > "$HOME/.config/fish/completions/vortex.fish" 2>/dev/null || true
fi
if [[ -d "$HOME/.zfunc" ]]; then
    /usr/local/bin/vortex completion zsh > "$HOME/.zfunc/_vortex" 2>/dev/null || true
fi

cat <<MSG

============================================================
✔ Vortex 0.6.0 installation complete!
============================================================

Launch Vortex:
  vortex                         # Ultra-fast terminal TUI cockpit
  vortex add <link|file|url|->   # Import VLESS / VMess / Trojan / SS / Hy2 / TUIC / Clash YAML
  vortex custom new              # Create a custom anti-DPI Xray / sing-box JSON config in \$EDITOR
  vortex edit <profile>          # Edit any profile or custom JSON config in \$EDITOR
  vortex route preset stealth on # Enable heavy-censorship anti-DPI preset (Fragment + Noise + FakeDNS)
  vortex best                    # Probe all nodes (real HTTP/204) and connect to the fastest
  vortex toggle                  # Instant connect / disconnect toggle
  vortex doctor                  # Verify cores, TUN, DNS, and nftables health

Desktop Integration (Hyprland & Waybar):
  See packaging/hyprland/bindings.conf, packaging/waybar/, and docs/DESKTOP.md

Uninstall anytime:
  ./install.sh --uninstall
MSG
