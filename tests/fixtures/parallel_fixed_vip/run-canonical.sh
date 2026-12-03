set -Eeuo pipefail
w=$1
p(){ ssh -o BatchMode=yes -o ConnectTimeout=5 "${PROXMOX_SSH:?set PROXMOX_SSH to the lab hypervisor login}" "$@"; }
g(){ local a; a=$(printf '%q' "$1"); p "qm guest exec ${LAB_GATEWAY_VMID:?set LAB_GATEWAY_VMID} --timeout 30 -- bash -lc $a" | jq -er 'if .exitcode==0 then .["out-data"] // "" else (.["out-data"] // "") + (.["err-data"] // "") | error(.) end'; }
p "qm guest exec ${LAB_GATEWAY_VMID:?set LAB_GATEWAY_VMID} --timeout 15 --pass-stdin 1 -- bash -ec 'cd /root/dc-systemd-d688; cat >canonical.sh'" <"$w/canonical.sh" | jq -e '.exitcode==0'
p 'cd /var/tmp/dc-parallel-lan; rm -f stop release-{ai,cn,default}; systemd-run --quiet --unit=dc-parallel-canon-lan-v4 --property=RuntimeMaxSec=120 --property=StandardOutput=file:/var/tmp/dc-parallel-lan/canonical-v4.jsonl --property=StandardError=inherit ip netns exec dc-restore-lan python3 -u /var/tmp/dc-parallel-lan/workload.py /var/tmp/dc-parallel-lan 100'
finish(){
 p 'cd /var/tmp/dc-parallel-lan; touch stop; for i in {1..20}; do systemctl is-active --quiet dc-parallel-canon-lan-v4 || break; sleep .15; done; cat canonical-v4.jsonl' >"$w/canonical-traffic.jsonl"
}
trap finish EXIT
for i in {1..15}; do
 if p 'tail -100 /var/tmp/dc-parallel-lan/canonical-v4.jsonl' | jq -es 'length>=30 and all(.[]; .ok)' >/dev/null 2>&1; then break; fi
 sleep .5
done
p 'tail -100 /var/tmp/dc-parallel-lan/canonical-v4.jsonl' | jq -es 'length>=30 and all(.[]; .ok)' >/dev/null
g 'date +%s.%N; bash /root/dc-systemd-d688/canonical.sh start; date +%s.%N' | tee "$w/canon-start.log"
p 'bash -s' <"$w/probe-canonical.sh" | tee "$w/canon-probes.log"
test "$(wc -l <"$w/canon-probes.log" | tr -d ' ')" = 6
g 'test "$(journalctl -u dc-parallel-fixed -o cat --no-pager | grep -Ec "inbound/tun.*198.18.97.4:4848[1-6]")" = 0; touch /root/dc-systemd-d688/parallel-canonical-proof-ok; bash /root/dc-systemd-d688/canonical.sh cut' | tee "$w/canon-cut.log"
sleep 2
p 'cd /var/tmp/dc-parallel-lan; date +%s.%N; for profile in ai cn default; do echo drained >"release-$profile"; done' | tee "$w/canon-release.log"
for i in {1..8}; do
 if g 'bash /root/dc-systemd-d688/canonical.sh retire' >"$w/canon-retire.log" 2>"$w/canon-retire.err"; then break; fi
 sleep .5
done
test -s "$w/canon-retire.log"
sleep 3
g 'systemctl is-active sing-box AdGuardHome smartdns strongswan-starter; test "$(systemctl is-active dc-parallel-fixed || true)" = inactive; ip link show dnscomplex0; cmp /root/dc-systemd-d688/parallel-fixed-source.json /etc/sing-box/config.json' >"$w/canon-final-state.log"
