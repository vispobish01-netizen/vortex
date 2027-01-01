pkgname=vortex
pkgver=0.6.0
pkgrel=1
pkgdesc="Terminal-native Linux VPN and anti-censorship proxy cockpit (sing-box + Xray-core)"
arch=('x86_64' 'aarch64')
url="https://github.com/vispobish01-netizen/vortex"
license=('MIT')
depends=('gcc-libs' 'curl')
optdepends=(
  'sing-box: primary TUN and proxy engine'
  'xray: VLESS REALITY, XHTTP, XDrive, and TLS fragment backend'
  'nftables: fail-closed kill-switch shield'
  'openssl: TLS reconnaissance and certificate diagnostics'
  'wl-clipboard: Wayland clipboard integration'
  'xclip: X11 clipboard integration'
)
makedepends=('cargo')
source=("$pkgname-$pkgver.tar.gz::$url/archive/v$pkgver.tar.gz")
sha256sums=('SKIP')

prepare() {
  cd "$pkgname-$pkgver"
  export RUSTUP_TOOLCHAIN=stable
  cargo fetch --locked --target "$(rustc -vV | sed -n 's/host: //p')"
}

build() {
  cd "$pkgname-$pkgver"
  export RUSTUP_TOOLCHAIN=stable
  export CARGO_TARGET_DIR=target
  cargo build --frozen --release --workspace
}

check() {
  cd "$pkgname-$pkgver"
  export RUSTUP_TOOLCHAIN=stable
  cargo test --frozen --workspace -- --test-threads=1
}

package() {
  cd "$pkgname-$pkgver"
  install -Dm0755 "target/release/vortex" "$pkgdir/usr/bin/vortex"
  install -Dm0755 "target/release/vortexd" "$pkgdir/usr/bin/vortexd"

  sed 's|/usr/local/bin/vortexd|/usr/bin/vortexd|g' packaging/vortexd.service \
    | install -Dm0644 /dev/stdin "$pkgdir/usr/lib/systemd/user/vortexd.service"

  install -dm0755 \
    "$pkgdir/usr/share/bash-completion/completions" \
    "$pkgdir/usr/share/zsh/site-functions" \
    "$pkgdir/usr/share/fish/vendor_completions.d"
  "target/release/vortex" completion bash > "$pkgdir/usr/share/bash-completion/completions/vortex"
  "target/release/vortex" completion zsh > "$pkgdir/usr/share/zsh/site-functions/_vortex"
  "target/release/vortex" completion fish > "$pkgdir/usr/share/fish/vendor_completions.d/vortex.fish"

  install -Dm0644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
  install -Dm0644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
