#!/bin/bash
# Debian root only. All addresses and routes below live in a disposable network namespace.
set -euo pipefail
if [[ ${1-} != inner ]]; then
  exec unshare --mount --net --pid --fork --mount-proc bash "$0" inner
fi
mount --make-rprivate /
mount -t tmpfs tmpfs /run
mkdir -p /run/dnscomplex-regions
ip link set lo up
for ns in client origin; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip link add "$ns" type veth peer name eth0 netns "$ns"
  ip link set "$ns" up
  ip -n "$ns" link set eth0 up
done
ip addr add 10.1.1.1/24 dev client
ip -n client addr add 10.1.1.2/24 dev eth0
ip -n client route add default via 10.1.1.1
ip addr add 192.0.2.1/24 dev origin
ip -n origin addr add 192.0.2.2/24 dev eth0
ip -n origin route add default via 192.0.2.1
ip route add default via 192.0.2.2
ip netns exec origin python3 -u -c '
import socket,threading
def serve(t):
 s=socket.socket(type=t)
 s.bind(("192.0.2.2",8080))
 if t==1:
  s.listen()
  while True:
   c,a=s.accept()
   c.recv(128)
   c.sendall(a[0].encode())
   c.close()
 else:
  while True:
   data,a=s.recvfrom(128)
   s.sendto(a[0].encode(),a)
threading.Thread(target=serve,args=(1,),daemon=True).start()
serve(2)' &
cd "$(dirname "$0")/../tools/regions"
python3 - <<'PY'
import sys,subprocess as sp,time
from network import *
from daemon import prepare_host
prepare_host()
def install(keys):
 s=firewall('client',{'192.0.2.2':keys},{'default','r3','r4'})
 r=sp.run(['nft','-f','-'],input=s,text=True,capture_output=True)
 assert not r.returncode,r.stderr
def query(t,ok):
 r=sp.run(['ip','netns','exec','client','python3','-c',f"""
import socket
s=socket.socket(type={t})
s.settimeout(2)
s.connect(('192.0.2.2',8080))
s.send(b'hello')
print(s.recv(128).decode())
"""],capture_output=True,text=True)
 print(t,ok,r.stdout,r.stderr[-90:])
 assert bool(r.stdout.strip()=='192.0.2.1')==ok
 if not ok: assert r.returncode
children=program('default',{'mode':'direct'})
time.sleep(.5)
install(['default'])
for t in (1,2): query(t,True)
install(['default','r1'])
for t in (1,2): query(t,False)
install(['r1'])
query(1,False)
stop(children)
# Two independent local proxy endpoints inside the disposable router.
fixture={'inbounds':[{'type':'socks','listen':'127.0.0.1','listen_port':31000},
 {'type':'shadowsocks','listen':'127.0.0.1','listen_port':31001,'method':'aes-128-gcm','password':'fixture'}],
 'outbounds':[{'type':'direct','routing_mark':0x4d03}]}
atomic(RUN/'fixture.json',json.dumps(fixture))
provider=sp.Popen(['sing-box','run','-c',RUN/'fixture.json'],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
for key,p in [('r3',dict(mode='socks',host='127.0.0.1',port=31000,user='')),
              ('r4',dict(mode='xray',uri='ss://aes-128-gcm:fixture@127.0.0.1:31001'))]:
 print(key,flush=True)
 program(key,p,True)
 children=program(key,p)
 time.sleep(.5)
 assert provider.poll() is None and all(child.poll() is None for child in children)
 install([key])
 for t in (1,2): query(t,True)
 stop(children)
 query(1,False)
stop([provider])
print('wire OK')
PY
