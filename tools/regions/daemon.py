"""Single writer for custom routes. No shell commands accepted from the management UI."""

import asyncio
import copy
import datetime
import fcntl
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from network import (
    RUN,
    BASE,
    SOCKET,
    PORT,
    PERSIST,
    atomic,
    call,
    firewall,
    measure,
    number,
    program,
    stop,
    remove_tunnel,
    tunnel,
    vip,
)
from policy import Learning, assignments, domain, match, update
from resolver import client

CONFIG = BASE / "routes.json"
CACHE = BASE / "answers.json"
HISTORY = BASE / "suggestions.json"
LOG = Path("/opt/AdGuardHome/data/querylog.json")
DEFAULT = {"mode": "direct", "name": "Default"}
LOCK = "/run/lock/dnscomplex-maintenance.lock"


def read(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def store(path, obj):
    atomic(path, json.dumps(obj, ensure_ascii=False))


def prepare_host():
    lan = json.loads(call("ip", "-j", "-4", "route", "show", "default"))[0]["dev"]
    if not re.fullmatch("[a-zA-Z0-9_.-]{1,15}", lan):
        raise RuntimeError("Unsupported LAN interface")
    rule = call("ip", "-4", "rule", "show", "pref", "8900")
    table = call("ip", "-4", "route", "show", "table", "1988", check=False)
    if (rule and "fwmark 0x4d01 lookup 1988" not in rule) or (
        table and not table.startswith("local default dev lo ")
    ):
        raise RuntimeError("UDP interception priority occupied")
    if not table:
        call(
            "ip", "-4", "route", "add", "local", "default", "dev", "lo", "table", "1988"
        )
    if not rule:
        call(
            "ip", "-4", "rule", "add", "pref", 8900, "fwmark", "0x4d01", "lookup", 1988
        )
    return lan


def catalog():
    from purevpn_select import CATALOG, HOST, read_json

    items = read_json(CATALOG)["candidates"]
    if len(items) > 512:
        raise ValueError
    return [
        {k: x.get(k, "") for k in ("region", "city", "hostname", "country")}
        for x in items
        if HOST.fullmatch(x["hostname"])
    ]


def probe(host):
    from purevpn_probe import probe as check
    from purevpn_select import load_config

    if host not in [r["hostname"] for r in catalog()]:
        raise ValueError
    cfg = load_config()
    result = check(
        host,
        "cn",
        [],
        cfg["AI_IPSEC_USERNAME"],
        cfg["AI_IPSEC_PASSWORD"],
        cfg["IPSEC_REMOTE_ID"],
        budget=60,
    )
    if result.get("exit_ip"):
        result["reason"] = "measured"
    return {k: result.get(k) for k in ("exit_ip", "country", "latency_ms", "reason")}


def maintain(key, p, reset, children):
    if reset:
        stop(children)
        children = []
        if Path("/sys/class/net/dc-" + key).exists():
            remove_tunnel(key)
    if not p or p.get("blocked"):
        return [], None
    if p["mode"] == "ipsec":
        addr = vip(key)
        if not addr:
            tunnel(key, p)
            addr = vip(key)
        if not addr:
            return children, None
        call(
            "ip",
            "-4",
            "route",
            "replace",
            "default",
            "dev",
            "dc-" + key,
            "src",
            addr,
            "table",
            6000 + number(key),
        )
    if not children or any(c.poll() is not None for c in children):
        stop(children)
        children = program(key, p)
        time.sleep(0.35)
    if any(c.poll() is not None for c in children):
        return children, None
    return children, True


def nft(script):
    call("nft", "-f", "-", data=script)


def automatic_ips():
    result = {}
    for name in ("ai", "cn"):
        data = json.loads(
            call("nft", "-j", "list", "set", "inet", "dnscomplex", name + "4")
        )
        for item in data["nftables"]:
            for record in item.get("set", {}).get("elem", []):
                ip = record if isinstance(record, str) else record["elem"]["val"]
                result.setdefault(ip, []).append(name)
    return result


def close_flows(ips):
    for ip in ips:
        call("conntrack", "-D", "-d", ip, check=False, timeout=3)


class Engine:
    def __init__(self, lan):
        self.lan = lan
        self.cfg = read(CONFIG, {"version": 0, "profiles": {}, "rules": {}})
        self.records = read(CACHE, {})
        saved = read(HISTORY, {})
        self.learning = Learning(saved.get("rows", saved))
        self.learning.windows = saved.get("windows", [])
        self.learning.manual = saved.get("manual")
        self.cursor = saved.get("cursor")
        self.began = saved.get("began", time.time())
        self.children = {}
        self.health = {}
        self.ready = set()
        self.lock = asyncio.Lock()
        self.jobs = {}
        self.script = None
        self.test = {}
        self.pending = set()
        self.conflicts = {}
        self.auto = {}
        self.owners = {}

    def state(self):
        profiles = {
            k: {a: b for a, b in p.items() if a not in ("password", "user", "uri")}
            for k, p in self.cfg["profiles"].items()
        }
        try:
            nodes = catalog()
        except Exception:
            nodes = []
        return dict(
            version=self.cfg["version"],
            profiles=profiles,
            rules=self.cfg["rules"],
            groups=self.cfg.get("groups", {}),
            health=self.health,
            conflicts=self.conflicts,
            suggestions=self.learning.rows,
            manual=self.learning.manual,
            nodes=nodes,
            test=self.test,
            owners=self.owners,
            session_failed=Path("/var/lib/dnscomplex-purevpn/session-failed").is_file(),
            login_required=Path("/var/lib/dnscomplex-purevpn/login-required").is_file(),
            saved=Path("/var/lib/dnscomplex-purevpn/membership.json").is_file(),
        )

    async def publish(self, force=False):
        owners = assignments(self.cfg, self.records, time.time())
        if owners and (force or set(owners) - set(self.owners)):
            self.auto = await asyncio.to_thread(automatic_ips)
        for ip in owners:
            owners[ip] = sorted(set(owners[ip]) | set(self.auto.get(ip, [])))
        script = firewall(self.lan, owners, self.ready)
        if force or self.script != script:
            # A full nftables reload or boot starts with closed destinations.
            saved = firewall(self.lan, owners, set())
            if not PERSIST.exists() or PERSIST.read_text() != saved:
                atomic(PERSIST, saved)
            await asyncio.to_thread(nft, script)
            self.script = script
        self.owners = owners
        self.conflicts = {ip: v for ip, v in owners.items() if len(v) > 1}

    async def record(self, host, key, entries):
        async with self.lock:
            if match(self.cfg["rules"], host) != key:
                raise ValueError
            now = int(time.time())
            if host not in self.records and len(self.records) >= 20000:
                raise ValueError
            row = dict(self.records.get(host, {}))
            if all(
                row.get(ip, 0) > now + ttl - 60 and ip in self.owners
                for ip, ttl in entries.items()
            ):
                return
            for ip, ttl in entries.items():
                row[ip] = max(row.get(ip, 0), now + ttl)
            previous = self.records.get(host, {})
            self.records[host] = row
            try:
                store(CACHE, self.records)
                await self.publish()
            except Exception:
                self.records[host] = previous
                raise

    def schedule(self, key, reset=False):
        old = self.jobs.get(key)
        if old and not old.done():
            if reset:
                self.jobs[key] = asyncio.create_task(self.refresh(key, reset, old))
            return
        self.jobs[key] = asyncio.create_task(self.refresh(key, reset, None))

    async def refresh(self, key, reset, prior):
        if prior:
            await prior
        p = self.cfg["profiles"].get(key) if key != "default" else DEFAULT
        reset = reset or key in self.pending
        try:
            with open(LOCK, "a") as lock:
                if reset or (p and p["mode"] == "ipsec"):
                    for _ in range(120):
                        try:
                            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except BlockingIOError:
                            await asyncio.sleep(0.5)
                    else:
                        raise TimeoutError
                children, active = await asyncio.to_thread(
                    maintain, key, p, reset, self.children.get(key, [])
                )
                self.children[key] = children
                if asyncio.current_task() == self.jobs.get(key):
                    self.pending.discard(key)
            details = {}
            if active:
                try:
                    details = await asyncio.to_thread(measure, key)
                except Exception:
                    details = {"country": "?", "at": int(time.time())}
            if asyncio.current_task() != self.jobs.get(key):
                return
            async with self.lock:
                if active:
                    self.ready.add(key)
                else:
                    self.ready.discard(key)
                if p:
                    self.health[key] = dict(
                        details,
                        status=(
                            "blocked"
                            if p.get("blocked")
                            else (
                                "offline"
                                if not active
                                else (
                                    "unverified"
                                    if details["country"] == "?"
                                    else (
                                        "mismatch"
                                        if key != "default"
                                        and details["country"] != p["region"]
                                        else "ok"
                                    )
                                )
                            )
                        ),
                    )
                else:
                    self.health.pop(key, None)
                await self.publish()
        except Exception as e:
            print(
                "route check",
                key,
                type(e).__name__,
                getattr(e, "returncode", ""),
                flush=True,
            )
            async with self.lock:
                self.ready.discard(key)
                self.health[key] = {"status": "offline"}
                await self.publish()

    async def test_node(self, host):
        try:
            self.test = dict(await asyncio.to_thread(probe, host), host=host)
        except Exception:
            self.test = {"host": host, "reason": "failed"}

    async def change(self, req):
        action = req["action"]
        if action == "state":
            return self.state()
        async with self.lock:
            if req.get("version") != self.cfg["version"]:
                return {"error": "設定已變更，請刷新"}
            key = req.get("id")
            if action == "test":
                if self.test.get("pending"):
                    return {"error": "已有測試進行中"}
                host = req["host"]
                self.test = {"host": host, "pending": True}
                self.testing = asyncio.create_task(self.test_node(host))
                return {}
            if action == "check" and key in self.cfg["profiles"]:
                self.schedule(key)
                return {}
            if action == "detect" and key in self.cfg["profiles"]:
                self.learning.start(
                    str(ipaddress.ip_address(req["client"])), key, time.time()
                )
                self.save_learning()
                return {}
            if action in ("clear", "ignore", "stop"):
                if action == "clear":
                    self.learning.rows.clear()
                    self.learning.recent.clear()
                    self.learning.stop(time.time())
                    self.learning.windows.clear()
                    self.began = time.time()
                if action == "ignore":
                    self.learning.rows.pop(domain(req["domain"]), None)
                if action != "ignore":
                    self.learning.stop(time.time())
                self.save_learning()
                return {}
            cfg = copy.deepcopy(self.cfg)
            outcome = update(cfg, req)
            if "confirm" in outcome:
                return outcome
            key = outcome["id"]
            old = self.cfg
            reset = action in ("profile", "delete", "block")
            if action == "profile":
                if self.jobs.get(key) and not self.jobs[key].done():
                    return {"error": "此分流正在檢查，請稍後再試"}
                p = cfg["profiles"][key]
                if p.get("pure") and p["host"] not in [
                    item["hostname"] for item in catalog()
                ]:
                    return {"error": "請從已驗證清單選擇 PureVPN 節點"}
                if p["mode"] != "ipsec":
                    await asyncio.to_thread(program, key, p, True)
            cfg["version"] += 1
            touched = set()
            before = self.owners
            if reset:
                self.pending.add(key)
                self.ready.discard(key)
                self.health[key] = {"status": "checking"}
            self.cfg = cfg
            try:
                await self.publish()
                store(CONFIG, cfg)
            except Exception:
                self.cfg = old
                await self.publish(True)
                if reset:
                    self.schedule(key, True)
                raise
            if reset:
                self.schedule(key, True)
            if req.get("immediate"):
                for ip in set(before) | set(self.owners):
                    previous = before.get(ip, [])
                    current = self.owners.get(ip, [])
                    if (
                        len(previous) <= 1
                        and len(current) <= 1
                        and (previous != current or (reset and key in previous))
                    ):
                        touched.add(ip)
                if touched:
                    await asyncio.to_thread(close_flows, touched)
            return dict(outcome, version=cfg["version"], closed=len(touched))

    def save_learning(self):
        store(
            HISTORY,
            dict(
                rows=self.learning.rows,
                windows=self.learning.windows,
                manual=self.learning.manual,
                cursor=self.cursor,
                began=self.began,
            ),
        )

    def observe(self):
        now = int(time.time())
        try:
            with LOG.open("rb") as f:
                st = os.fstat(f.fileno())
                if self.cursor is None:
                    self.cursor = (st.st_ino, st.st_size)
                pos = (
                    self.cursor[1]
                    if self.cursor[0] == st.st_ino and self.cursor[1] <= st.st_size
                    else 0
                )
                f.seek(max(pos, st.st_size - 2097152))
                while True:
                    raw = f.readline(131072)
                    if not raw.endswith(b"\n"):
                        if len(raw) == 131072:
                            self.cursor = (st.st_ino, f.tell())
                            continue
                        break
                    self.cursor = (st.st_ino, f.tell())
                    try:
                        entry = json.loads(raw)
                        if entry["QT"] not in ("A", "AAAA"):
                            continue
                        stamp = datetime.datetime.fromisoformat(
                            entry["T"].replace("Z", "+00:00")
                        ).timestamp()
                        if max(self.began, now - 3600) <= stamp <= now + 1:
                            self.learning.observe(
                                self.cfg["rules"],
                                str(ipaddress.ip_address(entry["IP"])),
                                domain(entry["QH"]),
                                stamp,
                            )
                    except (KeyError, ValueError, TypeError, AttributeError):
                        continue
        except OSError:
            pass
        self.learning.prune(self.cfg["profiles"], self.cfg["rules"], now)
        if self.learning.manual and self.learning.manual[0] <= now:
            self.learning.stop(time.time())

    async def loop(self):
        cycle = 0
        while True:
            try:
                if cycle % 6 == 0:
                    for key in set(["default", *self.cfg["profiles"]]) | self.pending:
                        self.schedule(key)
                async with self.lock:
                    now = time.time()
                    for host, ips in list(self.records.items()):
                        for ip, until in list(ips.items()):
                            if until < now:
                                del ips[ip]
                        if not ips:
                            del self.records[host]
                    if cycle % 3 == 0:
                        await self.publish(True)
                self.observe()
                if cycle % 6 == 0:
                    self.save_learning()
            except Exception as e:
                print("maintenance", type(e).__name__, flush=True)
            cycle += 1
            await asyncio.sleep(5)

    async def request(self, r, w):
        try:
            req = json.loads(await asyncio.wait_for(r.readline(), 5))
            response = await self.change(req)
        except Exception as e:
            print("management", type(e).__name__, flush=True)
            response = {"error": "操作失敗，請核對設定、節點及規則"}
        w.write(json.dumps(response, ensure_ascii=False).encode() + b"\n")
        await w.drain()
        w.close()


async def main():
    os.umask(0o077)
    engine = Engine(prepare_host())
    SOCKET.unlink(missing_ok=True)
    async with await asyncio.start_server(
        lambda r, w: client(r, w, engine), "127.0.0.1", PORT
    ), await asyncio.start_unix_server(engine.request, SOCKET):
        await engine.publish(True)
        await engine.loop()


if __name__ == "__main__":
    asyncio.run(main())
