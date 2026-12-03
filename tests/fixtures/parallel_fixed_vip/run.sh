set -Eeuo pipefail
w=$1
p(){ ssh -o BatchMode=yes -o ConnectTimeout=5 "${PROXMOX_SSH:?set PROXMOX_SSH to the lab hypervisor login}" "$@"; }
g(){ local a; a=$(printf '%q' "$1"); p "qm guest exec ${LAB_GATEWAY_VMID:?set LAB_GATEWAY_VMID} --timeout 17 -- bash -lc $a" | jq -er 'if .exitcode==0 then .["out-data"] // "" else (.["out-data"] // "") + (.["err-data"] // "") | error(.) end'; }
[[ $(wc -l <"$w/probes.log" | tr -d ' ') == 6 ]]
g 'journalctl -u dc-parallel-fixed -o cat --no-pager | grep -Ec "inbound/tun.*198.18.97.4:4847[1-6]" | grep -Fx 6; cd /root/dc-systemd-d688; touch parallel-proof-ok'
p 'cd /var/tmp/dc-parallel-lan; systemd-run --quiet --unit=dc-parallel-lan-v4 --property=RuntimeMaxSec=120 --property=StandardOutput=file:/var/tmp/dc-parallel-lan/traffic-v4.jsonl --property=StandardError=inherit ip netns exec dc-restore-lan python3 -u /var/tmp/dc-parallel-lan/workload.py /var/tmp/dc-parallel-lan 100'
finish(){
 p 'cd /var/tmp/dc-parallel-lan; touch stop; for i in {1..20}; do systemctl is-active --quiet dc-parallel-lan-v4 || break; sleep .15; done; cat traffic-v4.jsonl' >"$w/traffic-v4.jsonl"
}
trap finish EXIT
for i in {1..15}; do
 if p 'tail -100 /var/tmp/dc-parallel-lan/traffic-v4.jsonl' | jq -es 'length>=30 and all(.[]; .ok)' >/dev/null 2>&1; then break; fi
 sleep .5
done
p 'tail -100 /var/tmp/dc-parallel-lan/traffic-v4.jsonl' | jq -es 'length>=30 and all(.[]; .ok)' >/dev/null
g 'systemctl show sing-box -p MainPID --value; ss -Hntp state established | grep -E "198.18.97.4.*sing-box|sing-box.*198.18.97.4"' >"$w/old-sockets-before.log"
g 'bash /root/dc-systemd-d688/parallel.sh cut' | tee "$w/cut.log"
sleep 2
g 'systemctl show sing-box -p MainPID --value; ss -Hntp state established | grep -E "198.18.97.4.*sing-box|sing-box.*198.18.97.4"' >"$w/old-sockets-retained.log"
p 'cd /var/tmp/dc-parallel-lan; date +%s.%N; for profile in ai cn default; do echo drained >"release-$profile"; done' | tee "$w/release.log"
for i in {1..8}; do
 if g 'bash /root/dc-systemd-d688/parallel.sh retire' >"$w/retire.log" 2>"$w/retire.err"; then break; fi
 sleep .5
done
test -s "$w/retire.log"
sleep 3
g 'systemctl is-active dc-parallel-fixed AdGuardHome smartdns; test "$(systemctl is-active sing-box || true)" = inactive; ip link show dc-fixed0; nft list table inet dc_parallel' >"$w/final-state.log"
