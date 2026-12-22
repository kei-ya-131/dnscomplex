#!/bin/bash
# First activation only. Never overwrite an existing regional installation.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID == 0 ]]
exec 8>/run/lock/dnscomplex-maintenance.lock
flock -w 30 8
app=/opt/dnscomplex-regions
unit=/etc/systemd/system/dnscomplex-regions.service
ui=/opt/dnscomplex-purevpn-selector/regions.html
state=/var/lib/dnscomplex-regions
persist=/etc/nftables.d/regions.nft
for path in "$app" "$unit" "$ui" "$state" "$persist"; do
  if [[ -e $path || -L $path ]]; then echo "Already present: $path" >&2; exit 1; fi
done
for cmd in ip nft conntrack curl dig sing-box; do command -v "$cmd" >/dev/null; done
systemctl is-active --quiet dnscomplex-purevpn-https.service
systemctl is-active --quiet dnscomplex-web.service
test -f /etc/dnscomplex/purevpn-login-url
test -z "$(ip -4 rule show pref 8900)"
test -z "$(ip -4 route show table 1988 2>/dev/null || true)"
tables=$(nft list tables)
if grep -qw dc_regions <<<"$tables"; then exit 1; fi
/usr/bin/python3 -B - <<'PY'
import dns.asyncquery, daemon
from purevpn_select import load_config
cfg = load_config()
for key, expected in [('SINGBOX_DNS_LISTEN','127.0.0.1'), ('SINGBOX_DNS_PORT','1053'),
                      ('SMARTDNS_DEFAULT_PORT','6053'), ('DNSCOMPLEX_WEB_TLS_MODE','external')]:
    if str(cfg.get(key, expected)) != expected:
        raise SystemExit('Unsupported setting: ' + key)
PY
probe() {
  dig @127.0.0.1 -p "$1" "${@:2}" +short +tries=1 +time=5 example.com A | grep -E '^[0-9]+\.' >/dev/null
}
probe 6053
probe 1053 +tcp
rollback() {
  trap - ERR INT TERM
  systemctl disable --now dnscomplex-regions.service || true
  nft delete table inet dc_regions 2>/dev/null || true
  ip -4 rule del pref 8900 fwmark 0x4d01 lookup 1988 2>/dev/null || true
  ip -4 route del local default dev lo table 1988 2>/dev/null || true
  backup=$(mktemp -d /var/backups/dnscomplex-regions.XXXXXX)
  for path in "$app" "$unit" "$ui" "$state" "$persist"; do
    if [[ -e $path ]]; then mv "$path" "$backup/"; fi
  done
  systemctl daemon-reload
  echo "Activation failed. Files saved in $backup" >&2
  exit 1
}
trap rollback ERR INT TERM
install -d -m 0755 "$app"
install -m 0644 daemon.py network.py policy.py resolver.py "$app/"
install -m 0644 dnscomplex-regions.service "$unit"
systemctl daemon-reload
systemctl enable --now dnscomplex-regions.service
for i in {1..20}; do
  if [[ -S /run/dnscomplex-regions/control ]] && nft list table inet dc_regions >/dev/null 2>&1; then break; fi
  sleep 1
done
test -S /run/dnscomplex-regions/control
nft list table inet dc_regions >/dev/null
probe 19053 +tcp
probe 1053 +tcp
install -m 0644 regions.html "$ui"
trap - ERR INT TERM
