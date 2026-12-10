#!/usr/bin/env bash
# Installs the Debian package, checks its files and the per-user setup at
# login, and removes it again. Usage: scripts/test-deb.sh <package.deb>
set -euo pipefail

deb="$(realpath "$1")"
sudo=""
[[ "$(id -u)" -eq 0 ]] || sudo="sudo"

$sudo apt-get install -y "$deb"
vt-scan --version
vt-scan-gui --version
autostart=/etc/xdg/autostart/vt-scan-menu.desktop
test -f "$autostart"
# Minimal systems leave out /usr/share/doc, so look into the package.
contents="$(dpkg-deb --contents "$deb")"
for doc in THIRD-PARTY-LICENSES.txt copyright changelog.Debian.gz; do
    grep -q "/usr/share/doc/vt-scan/$doc\$" <<< "$contents"
done

# A user with Nautilus logs in: the autostart entry sets up the menu once.
home="$(mktemp -d)"
mkdir "$home/bin"
printf '#!/bin/sh\n' > "$home/bin/nautilus"
chmod +x "$home/bin/nautilus"
as_user() { env -i HOME="$home" PATH="$home/bin:/usr/bin:/bin" "$@"; }
read -ra login <<< "$(sed -n 's/^Exec=//p' "$autostart")"
scripts="$home/.local/share/nautilus/scripts"

as_user "${login[@]}"
ls "$scripts"
grep -q '/usr/bin/vt-scan-gui' "$scripts/Check with VirusTotal (hash)"
test -f "$home/.local/state/vt-scan/menu-decided"

# After "vt-scan uninstall" the next login does not add the menu again.
as_user vt-scan uninstall
test -z "$(ls -A "$scripts")"
as_user "${login[@]}"
test -z "$(ls -A "$scripts")"

$sudo apt-get remove -y vt-scan
hash -r
if [[ -e /usr/bin/vt-scan ]]; then
    echo "vt-scan is still installed" >&2
    exit 1
fi
echo "Debian package OK"
