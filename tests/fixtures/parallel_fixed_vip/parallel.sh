set -Eeuo pipefail
umask 077
test "$(hostname)" = dnscomplex-998-acceptance
test "$(ps -p1 -o comm=)" = systemd
cd /root/dc-systemd-d688
mode=$1
case "$mode" in
 setup)
  sha256sum -c SHA256SUMS
  for unit in sing-box AdGuardHome smartdns dnscomplex-routing strongswan-starter; do systemctl is-active --quiet "$unit"; done
  test ! -e /var/lib/dnscomplex/ipsec-bindings-before-upgrade.json
  dnscomplex update-software --ipsec-bindings
  jq -e '[.outbounds[]|select(.tag=="ai-ipsec" or .tag=="cn-ipsec")|has("inet4_bind_address")]|.==[false,false]' /etc/sing-box/config.json
  cp -p /var/lib/dnscomplex/ipsec-bindings-before-upgrade.json parallel-fixed-source.json
  jq -e '[.outbounds[]|select(.tag=="ai-ipsec" or .tag=="cn-ipsec")|.inet4_bind_address]|all(. != null)' parallel-fixed-source.json
  jq '
   .log = {"level":"debug","timestamp":true}
   | .inbounds |= (map(select(.type=="tun" or .tag=="dns-in-tcp" or .tag=="dns-in-udp")))
   | (.inbounds[]|select(.type=="tun")) |=
       (del(.auto_redirect_input_mark,.auto_redirect_output_mark,.route_exclude_address,.include_interface,.strict_route)
        | .interface_name="dc-fixed0" | .address=["172.30.252.1/30"]
        | .stack="gvisor" | .auto_route=false | .auto_redirect=false)
   | (.inbounds[]|select(.type=="direct")).listen_port=11053
  ' parallel-fixed-source.json > parallel-fixed.json
  sing-box check -c parallel-fixed.json
  systemd-run --unit=dc-parallel-fixed --property=RuntimeMaxSec=15min /usr/bin/sing-box run -c "$PWD/parallel-fixed.json"
  for i in {1..20}; do ip link show dc-fixed0 >/dev/null 2>&1 && break; sleep .15; done
  ip link show dc-fixed0
  ip route add table 9026 default dev dc-fixed0
  ip rule add pref 90 fwmark 0x20000000/0x20000000 lookup 9026
  nft -j list table inet sing-box > sb-hooks.json
  nft -j list table inet dnscomplex > dc-hooks.json
  cat > parallel.nft <<'EOF'
table inet dc_parallel {
 chain select_fixed {}
 chain lan_ingress {
   type filter hook prerouting priority -199; policy accept;
   iifname "eth0" ip saddr 198.18.97.4 ip daddr { 192.0.2.10,45.12.34.11,45.12.34.12 } tcp dport 443 jump select_fixed
   iifname "eth0" ip saddr 198.18.97.4 ct label 127 meta mark set 0x2024 counter
 }
 chain lan_route {
   type filter hook prerouting priority -96; policy accept;
   iifname "eth0" ip saddr 198.18.97.4 ct label 127 meta mark set 0x20000000 counter
 }
 chain no_redirect {
   type nat hook prerouting priority -112; policy accept;
   iifname "eth0" ip saddr 198.18.97.4 ct label 127 counter dnat ip to ip daddr
 }
 chain dns_switch {
   type nat hook output priority -113; policy accept;
 }
}
add rule inet dc_parallel select_fixed tcp sport 48471-48476 tcp flags & (syn | ack) == syn ct label set ct label | 127 counter
EOF
  for item in 'dnscomplex:dc-hooks.json'; do
    table=${item%:*}
    jq -r '.nftables[]|.chain?|select(.hook=="prerouting")|.name' "${item#*:}" |
    while read -r chain; do
     printf 'insert rule inet %s %s iifname "eth0" ip saddr 198.18.97.4 ct label 127 counter return comment "dc-parallel-fixed"
' "$table" "$chain"
    done >> parallel.nft
  done
  nft -c -f parallel.nft
  nft -f parallel.nft
  systemd-run --unit=dc-parallel-capture --property=RuntimeMaxSec=18min /usr/bin/tcpdump -p -U -i any -nn -s 196 -w "$PWD/parallel-guard.pcap" 'host 198.18.97.4 or port 1053 or port 11053'
  ;;
 cut)
  test -f parallel-proof-ok
  systemctl is-active --quiet dc-parallel-fixed
  date +%s.%N
  nft -f - <<'EOF'
flush chain inet dc_parallel select_fixed
add rule inet dc_parallel select_fixed ct state new tcp flags & (syn | ack) == syn ct label set ct label | 127 counter
add rule inet dc_parallel dns_switch ip daddr 127.0.0.1 tcp dport 1053 redirect to :11053
EOF
  date +%s.%N
  ;;
 retire)
  test -f parallel-proof-ok
  systemctl is-active --quiet dc-parallel-fixed
  old=$(systemctl show sing-box -p MainPID --value)
  [[ "$old" =~ ^[1-9][0-9]*$ ]]
  active=$(ss -Hntp state established | grep -E "pid=$old([,)])" || true)
  if [[ -n "$active" ]]; then printf '%s\n' "$active"; exit 75; fi
  systemctl mask --runtime sing-box.service
  date +%s.%N
  systemctl stop sing-box.service
  systemctl is-active --quiet dc-parallel-fixed
  date +%s.%N
  ;;
 cleanup)
  systemctl unmask --runtime sing-box.service || true
  systemctl start sing-box.service
  nft delete table inet dc_parallel 2>/dev/null || true
  for table in dnscomplex sing-box; do
   nft -a list table inet "$table" 2>/dev/null |
   awk -v table="$table" '/chain /{chain=$2} /comment "dc-parallel-fixed".*# handle /{print "delete rule inet " table " " chain " handle " $NF}' | nft -f -
  done
  ip rule del pref 90 fwmark 0x20000000/0x20000000 lookup 9026 2>/dev/null || true
  ip route flush table 9026 2>/dev/null || true
  systemctl stop dc-parallel-fixed dc-parallel-capture 2>/dev/null || true
  ;;
 *) exit 2;;
esac
