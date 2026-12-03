import concurrent.futures
import http.client
import json
from pathlib import Path
import socket
import ssl
import struct
import sys
import threading
import time

root = Path(sys.argv[1])
deadline = time.monotonic() + float(sys.argv[2])
tls = ssl.create_default_context(cafile=str(root/'peer-ca.crt'))
profiles = {'ai': ('openai.com','45.12.34.11',{'10.250.1.22','10.250.1.23'}),
            'cn': ('bilibili.com','45.12.34.12',{'10.251.1.10','10.251.1.11'}),
            'default': ('example.com','192.0.2.10',{'198.18.97.2'})}
lock = threading.Lock()
def log(**fields):
    with lock:
        print(json.dumps(fields), flush=True)

def dns(name, tcp):
    ident = int.from_bytes(__import__('os').urandom(2),'big')
    query = struct.pack('!6H',ident,256,1,0,0,0)
    query += b''.join(bytes([len(label)])+label.encode() for label in name.split('.'))
    query += b'\0\0\1\0\1'
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(1)
        s.connect(('198.18.97.2',53))
        if tcp:
            s.sendall(struct.pack('!H',len(query))+query)
            with s.makefile('rb') as f:
                length=f.read(2)
                if len(length)!=2:
                    raise EOFError('DNS frame length')
                answer=f.read(struct.unpack('!H',length)[0])
        else:
            s.sendall(query)
            answer=s.recv(4096)
    res,flags,_,count = struct.unpack_from('!4H',answer)
    if res!=ident or flags&15 or count!=1:
        raise ValueError(f'DNS rcode={flags&15} answers={count}')
    return socket.inet_ntoa(answer[-4:])

class Target(http.client.HTTPSConnection):
    def __init__(self,name,addr):
        super().__init__(name,443,context=tls,timeout=1)
        self.address=addr
    def connect(self):
        self.sock=tls.wrap_socket(socket.create_connection((self.address,443),timeout=1),
                                  server_hostname=self.host)

def request(prof,mode):
    name,want,allowed=profiles[prof]
    conn=None
    generation=0
    release_token=""
    while time.monotonic()<deadline and not (root/'stop').exists():
        start=time.time()
        port=None
        try:
            signal = root/f'release-{prof}'
            if mode=='old' and signal.exists():
                token=signal.read_text().strip()
                if token!=release_token:
                    release_token=token
                    if conn is not None:
                        conn.close()
                        conn=None
                    generation=0
                    log(type='intentional-drain', start=start, profile=prof, mode=mode, ok=True)
            if conn is None or mode=='new':
                got=dns(name,False)
                if got!=want:
                    raise ValueError(f'{name} resolved to {got}')
                conn=Target(name,got)
                conn.connect()
                if mode=='old':
                    generation+=1
                    if generation>1:
                        log(type='https-reopen', start=start, profile=prof, mode=mode, generation=generation, ok=False)
            port=conn.sock.getsockname()[1]
            conn.request('GET','/')
            response=conn.getresponse()
            left,right=response.read().decode().strip().split('|')
            if (response.status,left)!=(200,prof) or right not in allowed:
                raise ValueError(f'wrong exit {response.status} {left}|{right}')
            log(type='https', start=start,end=time.time(),profile=prof,mode=mode,port=port,exit=right,ok=True)
        except (ValueError,OSError,EOFError,http.client.HTTPException,AttributeError) as e:
            log(type='https',start=start,end=time.time(),profile=prof,mode=mode,port=port,ok=False,error=repr(e))
            if conn is not None:
                conn.close()
                conn=None
        finally:
            if mode=='new' and conn is not None:
                conn.close()
                conn=None
        time.sleep(.07 if mode=='new' else .045)

def queries(tcp,cold):
    count=0
    while time.monotonic()<deadline and not (root/'stop').exists():
        count+=1
        start=time.time()
        name=f'q{count}-{time.monotonic_ns()}.lab.test' if cold else 'example.com'
        try:
            answer=dns(name,tcp)
            if answer!='192.0.2.10':
                raise ValueError(f'wrong DNS answer {answer}')
            log(type='dns',start=start,end=time.time(),tcp=tcp,cold=cold,ok=True)
        except (ValueError,OSError,EOFError,struct.error) as e:
            log(type='dns',start=start,end=time.time(),tcp=tcp,cold=cold,ok=False,error=repr(e))
        time.sleep(.05)

with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
    tasks=[pool.submit(request,p,m) for p in profiles for m in ('new','old')]
    tasks.extend(pool.submit(queries,t,c) for t in (True,False) for c in (True,False))
    for task in tasks: task.result()
