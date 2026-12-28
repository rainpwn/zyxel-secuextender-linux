#!/bin/sh
# Builds zyxel-secuextender-linux_VERSION_all.deb in the current directory. Needs dpkg-deb.
set -eu
umask 022
src=$(cd "$(dirname "$0")" && pwd)
name=zyxel-secuextender-linux
version=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$src/zyxel_sslvpn.py")
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"

mkdir -p "$root/usr/bin" "$root/usr/lib/$name" "$root/usr/share/doc/$name" \
         "$root/usr/share/applications" "$root/usr/share/icons/hicolor/64x64/apps" "$root/DEBIAN"

install -m 644 "$src/zyxel_sslvpn.py" "$src/secuextender_gui.py" "$root/usr/lib/$name/"
install -m 644 "$src/LICENSE" "$root/usr/share/doc/$name/copyright"

for cmd in zyxel-sslvpn:zyxel_sslvpn secuextender-gui:secuextender_gui; do
    printf '#!/bin/sh\nexec /usr/bin/python3 /usr/lib/%s/%s.py "$@"\n' "$name" "${cmd#*:}" > "$root/usr/bin/${cmd%%:*}"
    chmod 755 "$root/usr/bin/${cmd%%:*}"
done

sed -n "s/^ *'app@64': '\([^']*\)'.*/\1/p" "$src/secuextender_gui.py" | base64 -d \
    > "$root/usr/share/icons/hicolor/64x64/apps/$name.png"

cat > "$root/usr/share/applications/$name.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=SecuExtender for Linux
Comment=Zyxel SSL VPN client
Exec=secuextender-gui
Icon=$name
Terminal=false
Categories=Network;
EOF

cat > "$root/DEBIAN/control" <<EOF
Package: $name
Version: $version
Architecture: all
Maintainer: rainpwn <rainpwn@users.noreply.github.com>
Installed-Size: $(du -sk "$root" | cut -f1)
Depends: python3 (>= 3.8), iproute2
Recommends: python3-tk, pkexec | policykit-1, python3-gi, gir1.2-ayatanaappindicator3-0.1
Suggests: libsecret-tools, systemd-resolved
Section: net
Priority: optional
Homepage: https://github.com/rainpwn/zyxel-secuextender-linux
Description: SSL VPN client for Zyxel ZLD firewalls
 Connects to Zyxel USG FLEX, ATP and VPN series firewalls with the protocol
 of Zyxel SecuExtender 4.x. Includes the command line client zyxel-sslvpn
 and the graphical interface secuextender-gui.
EOF

dpkg-deb --root-owner-group --build "$root" "${name}_${version}_all.deb"
