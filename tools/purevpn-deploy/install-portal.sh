#!/bin/bash
# Enable the optional PureVPN portal with separately verified dependencies.
set -Eeuo pipefail
umask 077
[[ ($# -eq 4 || $# -eq 5) && $EUID -eq 0 ]] || {
  printf 'Usage: %s LAN_IPV4 LAN_CIDR CADDY_BINARY PLAYWRIGHT_NODE_MODULES [MANAGEMENT_HTTP_PORT]\n' "$0" >&2
  exit 2
}
lan_ip=$1
lan_cidr=$2
caddy=$3
node_modules=$4
web_port=${5:-8088}
[[ "$web_port" =~ ^[1-9][0-9]{0,4}$ ]] && ((web_port <= 65535)) || exit 2
package=$(cd -- "$(dirname -- "$0")" && pwd)
python3 - "$lan_ip" "$lan_cidr" <<'PY_ADDRESS'
import ipaddress
import sys
ip = ipaddress.IPv4Address(sys.argv[1])
net = ipaddress.IPv4Network(sys.argv[2], strict=True)
if (str(ip) != sys.argv[1] or str(net) != sys.argv[2] or ip not in net
        or ip in {net.network_address, net.broadcast_address} or ip.is_loopback
        or ip.is_multicast or ip.is_link_local or ip.is_unspecified or not ip.is_private):
    raise SystemExit("Use a private LAN IPv4 address inside its canonical management subnet")
PY_ADDRESS
test -f "$caddy" && test -r "$node_modules/playwright/package.json"
for dependency in chromium xvfb-run xauth x11vnc websockify slirp4netns node swanctl; do
  command -v "$dependency" >/dev/null || { printf "Missing PureVPN portal dependency: %s\n" "$dependency" >&2; exit 1; }
done
test -f /usr/share/novnc/vnc.html
test -f /opt/dnscomplex-purevpn-selector/purevpn_web.py
python3 -c 'import bcrypt'
web_origin="http://$lan_ip:$web_port"
https_origin="https://$lan_ip:8443"
web_upstream="127.0.0.1:$web_port"
base=/opt/dnscomplex-purevpn
config=/etc/dnscomplex-purevpn
link=/etc/dnscomplex/purevpn-login-url
units=(dnscomplex-purevpn.service dnscomplex-purevpn-https.service dnscomplex-purevpn-refresh.service dnscomplex-purevpn-refresh.timer)

[[ ! -e "$base" && ! -e "$config" && ! -e "$link" && ! -e /var/lib/dnscomplex-purevpn && ! -e /var/lib/private/dnscomplex-purevpn-tls ]]
for unit in "${units[@]}"; do [[ ! -e "/etc/systemd/system/$unit" ]]; done
[[ -z $(ss -Hlnpt 'sport = :8443') ]]
[[ ! -L "$node_modules" ]]
! getent passwd dnscomplex-purevpn >/dev/null
systemctl is-active --quiet dnscomplex-web
python3 - "$lan_ip" "$web_port" <<'PY_CONFIG'
from pathlib import Path
import sys

sys.path.insert(0, '/usr/local/lib/dnscomplex-config')
from secret_store import read_config

config = read_config(Path('/etc/dnscomplex/config.env'))
if (config.get('DNSCOMPLEX_WEB_TLS_MODE'), config.get('DNSCOMPLEX_WEB_LISTEN'),
        config.get('DNSCOMPLEX_WEB_PORT'), config.get('DNSCOMPLEX_WEB_HTTPS_PORT')) != (
        'external', sys.argv[1], sys.argv[2], '8443'):
    raise SystemExit('Configure dnscomplex external HTTPS with the selected LAN address and ports first')
PY_CONFIG
curl --noproxy '*' -fsS --max-time 5 -H "Host: $lan_ip:8443" -H 'X-Forwarded-Proto: https' \
  "http://$web_upstream/login" -o /dev/null
backup=$(mktemp -d /var/backups/dnscomplex-purevpn.XXXXXX)
web_changed=0
rollback() {
  rc=$?
  trap - ERR
  set +e
  if (( web_changed )); then
    rm -f "$link"
  fi
  systemctl disable --now dnscomplex-purevpn-refresh.timer dnscomplex-purevpn-https.service dnscomplex-purevpn.service 2>/dev/null
  for unit in "${units[@]}"; do rm -f "/etc/systemd/system/$unit"; done
  systemctl daemon-reload
  install -d -m 0700 "$backup/failed"
  [[ ! -d "$base" ]] || mv "$base" "$backup/failed/code"
  [[ ! -d "$config" ]] || mv "$config" "$backup/failed/config"
  [[ ! -d /var/lib/dnscomplex-purevpn ]] || mv /var/lib/dnscomplex-purevpn "$backup/failed/collector-state"
  [[ ! -d /var/lib/private/dnscomplex-purevpn-tls ]] || mv /var/lib/private/dnscomplex-purevpn-tls "$backup/failed/tls-state"
  [[ ! -L /var/lib/dnscomplex-purevpn-tls ]] || rm -f /var/lib/dnscomplex-purevpn-tls
  getent passwd dnscomplex-purevpn >/dev/null && userdel dnscomplex-purevpn
  printf 'PureVPN deployment stopped. Backup: %s\n' "$backup" >&2
  exit "$rc"
}
trap rollback ERR

useradd --system --user-group --no-create-home --home-dir /var/lib/dnscomplex-purevpn --shell /usr/sbin/nologin dnscomplex-purevpn
install -d -m 0755 "$base" "$config"
install -m 0644 "$package/purevpn_collect.cjs" "$package/purevpn_server.py" "$base/"
install -m 0755 "$caddy" "$base/caddy"
cp -a "$node_modules" "$base/node_modules"
chmod -R a+rX,go-w "$base/node_modules"
install -m 0644 "$package/relay.Caddyfile" "$config/Caddyfile"
printf 'nameserver 1.1.1.1\noptions timeout:2 attempts:2\n' > "$config/resolv.conf"
chmod 0644 "$config/resolv.conf"
python3 - "$config" "$lan_ip" "$lan_cidr" "$web_port" <<'PY'
import bcrypt
from pathlib import Path
import secrets
import sys
folder = Path(sys.argv[1])
password = secrets.token_urlsafe(32)
(folder / 'operator-password').write_text(password + '\n')
hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
ip, cidr, web_port = sys.argv[2:5]
(folder / 'portal.env').write_text(
    f"PUREVPN_PORTAL_HASH='{hashed}'\nPUREVPN_BIND_IPV4={ip}\nPUREVPN_LAN_CIDR={cidr}\n"
    f"PUREVPN_HTTPS_ORIGIN=https://{ip}:8443\nPUREVPN_WEB_UPSTREAM=127.0.0.1:{web_port}\n"
)
(folder / 'origin.env').write_text(f'PUREVPN_HTTPS_ORIGIN=https://{ip}:8443\n')
PY
(
  set -a
  . "$config/portal.env"
  set +a
  export XDG_DATA_HOME="$backup/caddy-validation" XDG_CONFIG_HOME="$backup/caddy-validation"
  "$base/caddy" validate --config "$config/Caddyfile" --adapter caddyfile
)
for unit in "${units[@]}"; do install -m 0644 "$package/$unit" /etc/systemd/system/; done
systemd-analyze verify "${units[@]/#//etc/systemd/system/}"
systemctl daemon-reload
systemctl enable --now dnscomplex-purevpn.service dnscomplex-purevpn-https.service
for _ in {1..30}; do
  [[ -S /run/dnscomplex-purevpn/panel.sock && -f /var/lib/dnscomplex-purevpn-tls/caddy/pki/authorities/local/root.crt ]] && break
  sleep 1
done
ca=/var/lib/dnscomplex-purevpn-tls/caddy/pki/authorities/local/root.crt
[[ -S /run/dnscomplex-purevpn/panel.sock && -f "$ca" ]]
python3 - "$ca" "$config/operator-password" "$https_origin" "$web_origin" <<'PY'
import base64
from pathlib import Path
import ssl
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen
base, http_origin = sys.argv[3:5]
context = ssl.create_default_context(cafile=sys.argv[1])
password = Path(sys.argv[2]).read_text().strip()
auth = 'Basic ' + base64.b64encode(('operator:'+password).encode()).decode()
def check(path, code, headers=None, method=None):
    try:
        with urlopen(Request(base + path, headers=headers or {}, method=method), context=context, timeout=5) as response:
            actual = response.status
    except HTTPError as error:
        actual = error.code
    if actual != code:
        raise RuntimeError(f'{path}: expected HTTP {code}, got {actual}')
    print(path, actual)
check('/login', 200)
check('/purevpn/', 401)
check('/purevpn/', 200, {'Authorization': auth})
check('/purevpn/status', 200, {'Authorization': auth})
check('/purevpn/novnc/vnc.html', 200, {'Authorization': auth})
check('/purevpn/actions/login', 403, {'Authorization': auth, 'Origin': http_origin, 'X-PureVPN-Action': '1'}, 'POST')
check('/purevpn/websockify', 403, {'Origin': http_origin})
check('/purevpn/websockify', 403, {'Origin': base})
PY

web_changed=1
printf '%s/\n' "$https_origin" > "$link"
chmod 0644 "$link"
systemctl enable --now dnscomplex-purevpn-refresh.timer
systemctl is-active dnscomplex-web dnscomplex-purevpn dnscomplex-purevpn-https dnscomplex-purevpn-refresh.timer
openssl x509 -in "$ca" -noout -fingerprint -sha256
printf 'PureVPN portal: %s/#split\n' "$https_origin"
printf 'Local operator credential: %s/operator-password\n' "$config"
trap - ERR
