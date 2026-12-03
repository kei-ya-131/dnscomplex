set -Eeuo pipefail
cd /var/tmp/dc-parallel-lan
for round in 1 2; do
 for spec in 'ai openai.com 45.12.34.11 10.250.1.22' 'cn bilibili.com 45.12.34.12 10.251.1.10' 'default example.com 192.0.2.10 198.18.97.2'; do
  read -r profile host destination source <<<"$spec"
  case "$profile" in ai) index=0;; cn) index=1;; default) index=2;; esac
  port=$((48471+(round-1)*3+index))
  answer=$(ip netns exec dc-restore-lan curl --noproxy '*' --cacert peer-ca.crt --connect-timeout 2 --max-time 3 --local-port "$port"                   --resolve "$host:443:$destination" --fail --silent --show-error "https://$host/")
  [[ "$answer" == "$profile|$source" ]]
  printf '%s %s %s %s %s\n' "$(date +%s.%N)" "$round" "$profile" "$port" "$answer"
 done
 sleep .25
done
