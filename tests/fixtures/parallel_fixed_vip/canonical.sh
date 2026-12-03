set -Eeuo pipefail
test "$(hostname)" = dnscomplex-998-acceptance
cd /root/dc-systemd-d688
case "$1" in
 start)
  systemctl is-active --quiet dc-parallel-fixed
  systemctl unmask --runtime sing-box.service
  systemctl --no-block start sing-box.service
  for i in {1..24}; do systemctl is-active --quiet sing-box && ip link show dnscomplex0 >/dev/null 2>&1 && break; sleep .2; done
  dnscomplex switch-ipsec-bindings parallel-fixed-source.json
  cmp parallel-fixed-source.json /etc/sing-box/config.json
  nft insert rule inet dc_parallel select_fixed tcp sport 48481-48486 return
  systemctl show sing-box -p MainPID -p InvocationID
  ;;
 cut)
  test -e parallel-canonical-proof-ok
  systemctl is-active --quiet sing-box
  date +%s.%N
  nft -f - <<'EOF'
flush chain inet dc_parallel select_fixed
flush chain inet dc_parallel dns_switch
EOF
  date +%s.%N
  ;;
 retire)
  pid=$(systemctl show dc-parallel-fixed -p MainPID --value)
  [[ "$pid" =~ ^[1-9][0-9]*$ ]]
  active=$(ss -Hntp state established | grep -E "pid=$pid([,)])" || true)
  if [[ -n "$active" ]]; then printf '%s\n' "$active"; exit 75; fi
  if conntrack -L -f ipv4 -p tcp --orig-src 198.18.97.4 --label 127 2>/dev/null | grep -Eq ' ESTABLISHED '; then exit 75; fi
  date +%s.%N
  systemctl stop dc-parallel-fixed
  systemctl is-active --quiet sing-box
  date +%s.%N
  ;;
 *) exit 2 ;;
esac
