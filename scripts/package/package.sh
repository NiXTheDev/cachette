#!/usr/bin/env bash
# Build the installable packages for one release cut from the eight verified
# raw binaries in dist/. Called by .forgejo/workflows/release.yml after the
# checksums job; the uploaded artifacts are attached to the release by the
# publish job. All version strings come from Cargo.toml via the workflow.
set -euo pipefail

version="${1:?usage: package.sh VERSION}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
dist="$root/dist"
pkg="$dist/packages"
example="$root/cachette.example.toml"

if [[ -z "${version//[0-9.]/}" ]]; then
  echo "refusing suspicious version [$version]" >&2
  exit 1
fi
command -v dpkg-deb >/dev/null || { echo "dpkg-deb missing" >&2; exit 1; }
command -v rpmbuild >/dev/null || { echo "rpmbuild missing" >&2; exit 1; }
command -v zip >/dev/null || { echo "zip missing" >&2; exit 1; }

cd "$dist"
sha256sum -c SHA256SUMS

mkdir -p "$pkg"
rm -rf "$pkg"/*

unit="$pkg/cachette.service"
cat > "$unit" <<'EOF'
[Unit]
Description=cachette CI cache server
After=network-online.target

[Service]
Type=simple
User=cachette
Group=cachette
ExecStart=/usr/bin/cachette serve --config /etc/cachette/cachette.toml
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/etc/cachette /var/lib/cachette

[Install]
WantedBy=multi-user.target
EOF

openrc="$pkg/cachette.openrc"
cat > "$openrc" <<'EOF'
#!/sbin/openrc-run
name="cachette"
command="/usr/bin/cachette"
command_args="serve --config /etc/cachette/cachette.toml"
command_user="cachette:cachette"
depend() { need net; }
EOF

build_deb() {
  local arch="$1" binary="$2" debarch="$3"
  local tree="$pkg/deb-$arch"
  rm -rf "$tree"
  install -d "$tree/DEBIAN" "$tree/usr/bin" "$tree/etc/cachette" \
    "$tree/var/lib/cachette" "$tree/lib/systemd/system"
  install -m 0755 "$binary" "$tree/usr/bin/cachette"
  install -m 0644 "$example" "$tree/etc/cachette/cachette.toml"
  install -d -o 65534 -g 65534 "$tree/var/lib/cachette"
  install -m 0644 "$unit" "$tree/lib/systemd/system/cachette.service"
  cat > "$tree/DEBIAN/control" <<EOF
Package: cachette
Version: $version
Section: utils
Priority: optional
Architecture: $debarch
Maintainer: NiX <nixthedev@noreply@hangar.nixthedev.ru>
Homepage: https://github.com/NiXTheDev/cachette
Description: self-hosted Actions-compatible CI cache server
 cachette speaks the real ArtifactCache v1 and Twirp v2 cache protocols,
 so Actions runners and buildx write to your own storage.
License: MIT
EOF
  dpkg-deb --build --root-owner-group "$tree" "$pkg/cachette_${version}_${debarch}.deb"
  rm -rf "$tree"
}

build_rpm() {
  local arch="$1" binary="$2"
  local top="$pkg/rpm-$arch"
  rm -rf "$top"
  install -d "$top/BUILD" "$top/RPMS" "$top/SOURCES" "$top/SPECS" "$top/SRPMS"
  cp "$binary" "$top/SOURCES/cachette-$arch"
  cp "$example" "$top/SOURCES/cachette.toml"
  cat > "$top/SPECS/cachette.spec" <<EOF
Name: cachette
Version: $version
Release: 1
Summary: self-hosted Actions-compatible CI cache server
License: MIT
URL: https://github.com/NiXTheDev/cachette
Source0: cachette-$arch
Source1: cachette.toml
%global _build_id_links none
%description
cachette speaks the real ArtifactCache v1 and Twirp v2 cache protocols.
%install
install -d %{buildroot}%{_bindir} %{buildroot}%{_sysconfdir}/cachette %{buildroot}%{_localstatedir}/lib/cachette
install -m 0755 %{SOURCE0} %{buildroot}%{_bindir}/cachette
install -m 0644 %{SOURCE1} %{buildroot}%{_sysconfdir}/cachette/cachette.toml
%files
%{_bindir}/cachette
%config(noreplace) %{_sysconfdir}/cachette/cachette.toml
%dir %{_localstatedir}/lib/cachette
EOF
  rpmbuild -bb --define "_topdir $top" "$top/SPECS/cachette.spec"
  find "$top/RPMS" -name '*.rpm' -exec mv {} "$pkg/" \;
  rm -rf "$top"
}

build_apk() {
  local arch="$1" binary="$2" apkarch="$3"
  local work="$pkg/apk-$arch"
  rm -rf "$work"
  install -d "$work"
  cp "$binary" "$work/cachette-$arch"
  cat > "$work/APKBUILD" <<EOF
pkgname=cachette
pkgver=$version
pkgrel=0
pkgdesc="self-hosted Actions-compatible CI cache server"
url="https://github.com/NiXTheDev/cachette"
arch="$apkarch"
license="MIT"
source="cachette-$arch"
options="!check"
package() {
  install -Dm755 "\$srcdir/cachette-$arch" "\$pkgdir/usr/bin/cachette"
}
EOF
  docker run --rm -v "$work:/work" -w /work alpine:3.20 sh -ec '
    apk add --no-cache abuild
    adduser -D builder 2>/dev/null || true
    addgroup builder abuild 2>/dev/null || true
    chown -R builder:abuild /work
    su builder -c "abuild-keygen -a -n && abuild checksum && abuild -r"
  '
  find "$work" -name '*.apk' -exec cp {} "$pkg/" \;
  rm -rf "$work"
}

build_deb amd64 cachette-x86_64-unknown-linux-gnu amd64
build_deb arm64 cachette-aarch64-unknown-linux-gnu arm64
build_rpm amd64 cachette-x86_64-unknown-linux-gnu
build_rpm arm64 cachette-aarch64-unknown-linux-gnu
build_apk amd64 cachette-x86_64-unknown-linux-musl x86_64
build_apk arm64 cachette-aarch64-unknown-linux-musl aarch64

# One portable zip per Windows toolchain family, so each gets its own
# winget identifier: NiXTheDev.cachette (MSVC), .gnu and .gnullvm.
base_url="${GITHUB_SERVER_URL:-https://github.com}/NiXTheDev/cachette/releases/download/v$version"
make_zip() {
  local suffix="$1"; shift
  local name="cachette-${version}-windows-${suffix}-portable.zip"
  zip -j "$pkg/$name" "$@"
  printf '%s %s\n' "$(sha256sum "$pkg/$name" | cut -d' ' -f1 | tr 'A-Z' 'a-z')" "$name"
}

msvc_info="$(make_zip msvc cachette-x86_64-pc-windows-msvc.exe cachette-aarch64-pc-windows-msvc.exe)"
gnu_info="$(make_zip gnu cachette-x86_64-pc-windows-gnu.exe cachette-aarch64-pc-windows-gnullvm.exe)"
msvc_sha="${msvc_info%% *}"
gnu_sha="${gnu_info%% *}"

write_winget() {
  local ident="$1" zip="$2" sha="$3" label="$4"; shift 4
  # Remaining args are "architecture relative-file" pairs.
  local publisher="${ident%%.*}"
  local leaf="${ident#*.}"
  local initial="${publisher:0:1}"
  local dir="$pkg/winget/manifests/$initial/$publisher/$leaf/$version"
  install -d "$dir"
  cat > "$dir/$ident.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.version.1.12.0.schema.json
PackageIdentifier: $ident
PackageVersion: $version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.12.0
EOF
  cat > "$dir/$ident.locale.en-US.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.defaultLocale.1.12.0.schema.json
PackageIdentifier: $ident
PackageVersion: $version
PackageLocale: en-US
Publisher: NiXTheDev
PublisherUrl: https://github.com/NiXTheDev
PackageUrl: https://github.com/NiXTheDev/cachette
License: MIT
LicenseUrl: https://github.com/NiXTheDev/cachette/blob/release/LICENSE
ShortDescription: The cache server you wanted, but nobody gave you. ($label)
PackageName: cachette ($label)
Tags:
- cache
- ci
- github-actions
- forgejo
- buildx
ManifestType: defaultLocale
ManifestVersion: 1.12.0
EOF
  {
    cat <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.installer.1.12.0.schema.json
PackageIdentifier: $ident
PackageVersion: $version
Platform:
- Windows.Desktop
InstallerType: zip
NestedInstallerType: portable
InstallModes:
- silent
- silentWithProgress
Installers:
EOF
    while (( $# >= 2 )); do
      local arch="$1" file="$2"; shift 2
      cat <<EOF
- Architecture: $arch
  InstallerUrl: $base_url/$zip
  InstallerSha256: ${sha^^}
  NestedInstallerFiles:
  - RelativeFilePath: $file
    PortableCommandAlias: cachette
EOF
    done
    cat <<EOF
ManifestType: installer
ManifestVersion: 1.12.0
EOF
  } > "$dir/$ident.installer.yaml"
}

write_winget NiXTheDev.cachette "cachette-${version}-windows-msvc-portable.zip" "$msvc_sha" MSVC \
  x64 cachette-x86_64-pc-windows-msvc.exe \
  arm64 cachette-aarch64-pc-windows-msvc.exe
write_winget NiXTheDev.cachette.gnu "cachette-${version}-windows-gnu-portable.zip" "$gnu_sha" GNU \
  x64 cachette-x86_64-pc-windows-gnu.exe \
  arm64 cachette-aarch64-pc-windows-gnullvm.exe

cat > "$pkg/scoop-cachette.json" <<EOF
{
  "version": "$version",
  "homepage": "https://github.com/NiXTheDev/cachette",
  "description": "The cache server you wanted, but nobody gave you.",
  "license": "MIT",
  "architecture": {
    "64bit": { "url": "$base_url/cachette-${version}-windows-msvc-portable.zip", "hash": "$msvc_sha" },
    "arm64": { "url": "$base_url/cachette-${version}-windows-msvc-portable.zip", "hash": "$msvc_sha" }
  },
  "bin": "cachette-x86_64-pc-windows-msvc.exe"
}
EOF

cat > "$pkg/chocolateyinstall.ps1" <<EOF
\$ErrorActionPreference = 'Stop'
\$url = '$base_url/cachette-${version}-windows-msvc-portable.zip'
\$zip = Join-Path \$env:TEMP 'cachette-portable.zip'
Invoke-WebRequest -Uri \$url -OutFile \$zip
Get-ChocolateyUnzip -FileFullPath \$zip -Destination \$toolsdir
Install-BinFile -Name cachette -Path (Join-Path \$toolsdir 'cachette-x86_64-pc-windows-msvc.exe')
EOF

(
  cd "$pkg"
  rm -f PACKAGES_SHA256SUMS
  {
    sha256sum *.deb *.rpm *.apk *.zip *.json *.ps1 2>/dev/null || true
    find winget -type f -name '*.yaml' -print0 | sort -z | xargs -0 -r sha256sum
  } > PACKAGES_SHA256SUMS
)

echo "packages built in $pkg"
ls -l "$pkg"
