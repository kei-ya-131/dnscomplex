"""Region rules and DNS observations. Only IPv4 records from a trusted resolver enter nft."""

import ipaddress
import re
import time
from collections import defaultdict

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ID = re.compile(r"r[1-9][0-9]{0,2}")


def domain(s):
    s = s.strip().lower().rstrip(".").encode("idna").decode()
    if (
        len(s) > 253
        or "." not in s
        or s.split(".")[-1].isdigit()
        or not all(LABEL.fullmatch(x) for x in s.split("."))
    ):
        raise ValueError("請輸入完整域名，無需網址路徑")
    return s


def match(rules, host):
    while host:
        if host in rules:
            return rules[host]
        host = host.partition(".")[2]
    return None


def assignments(cfg, records, now):
    ips = defaultdict(set)
    for host, entries in records.items():
        route = match(cfg["rules"], host)
        if route:
            for ip, until in entries.items():
                if until > now:
                    ips[str(ipaddress.IPv4Address(ip))].add(route)
    return {ip: sorted(routes) for ip, routes in ips.items()}


def update(config, req):
    profiles, rules = config["profiles"], config["rules"]
    action = req["action"]
    key = req.get("id")
    if action == "profile":
        if not key:
            key = next(
                ("r" + str(i) for i in range(1, 1000) if "r" + str(i) not in profiles),
                None,
            )
            if not key:
                raise ValueError("分流數量達上限")
        elif key not in profiles:
            raise ValueError("分流不存在")
        name, region, mode = req["name"].strip(), req["region"].upper(), req["mode"]
        if (
            not name.isprintable()
            or not 1 <= len(name) <= 40
            or name.lower() in ("ai", "cn", "default")
            or any(
                p["name"].casefold() == name.casefold()
                for k, p in profiles.items()
                if k != key
            )
        ):
            raise ValueError("名稱重複或無效")
        if not re.fullmatch("[A-Z]{2}", region) or mode not in (
            "ipsec",
            "socks",
            "xray",
        ):
            raise ValueError("請檢查地區及出口類型")
        old = profiles.get(key, {})
        p = dict(name=name, region=region, mode=mode, blocked=old.get("blocked", False))
        if mode != "xray":
            host = req["host"].strip()
            try:
                address = ipaddress.IPv4Address(host)
                if (
                    address.is_unspecified
                    or address.is_multicast
                    or address.is_link_local
                ):
                    raise ValueError
                p["host"] = str(address)
            except ValueError:
                p["host"] = domain(host)
            if mode == "socks":
                p["port"] = int(req["port"])
                if not 1 <= p["port"] <= 65535:
                    raise ValueError("連接埠無效")
            else:
                p["remote"] = domain(req.get("remote") or "pointtoserver.com")
                p["pure"] = req.get("pure") is True
                if p["pure"] and (
                    not re.fullmatch(
                        r"[a-z0-9-]+\.(ptoserver|pointtoserver|dnsdialer)\.com",
                        p["host"],
                    )
                    or p["remote"] != "pointtoserver.com"
                ):
                    raise ValueError("PureVPN 伺服器或驗證名稱錯誤")
        for field in (
            ["uri"] if mode == "xray" else [] if p.get("pure") else ["user", "password"]
        ):
            value = req.get(field) or (
                old.get(field, "")
                if old.get("mode") == mode and old.get("host") == p.get("host")
                else ""
            )
            if len(value) > 8192 or (value and not value.isprintable()):
                raise ValueError("連線資料格式無效")
            p[field] = value
        if mode == "xray" and not p["uri"].startswith(
            ("vmess://", "vless://", "ss://", "trojan://")
        ):
            raise ValueError("請提供支援的 Xray URI")
        if (
            not p.get("pure")
            and mode != "xray"
            and (
                bool(p["user"]) != bool(p["password"])
                or (mode == "ipsec" and not p["user"])
            )
        ):
            raise ValueError("請填妥連線帳密")
        profiles[key] = p
    elif action in ("rules", "group"):
        groups = config.get("groups", {})
        original = req.get("original") if action == "group" else None
        if original is not None and original not in groups:
            raise ValueError("群組不存在，請刷新")
        if action == "group":
            title = req["group"].strip()
            if not title or not title.isprintable() or len(title) > 40:
                raise ValueError("請輸入 1 至 40 字的群組名稱")
            if title != original and title in groups:
                raise ValueError("已有同名群組，請使用編輯")

        if key not in profiles and key != "default":
            raise ValueError("目標不存在")
        names = set(map(domain, req["domains"]))
        if not 1 <= len(names) <= 500:
            raise ValueError("每次最多 500 個域名")
        for name, members in groups.items():
            if name != original and names.intersection(members):
                raise ValueError(f"域名已屬於「{name}」，請編輯該群組")
        changed = {d: rules[d] for d in names if d in rules and rules[d] != key}
        if changed and req.get("transfer") != changed:
            return {"confirm": changed}
        if action == "group":
            if original is not None:
                for d in set(groups.pop(original)) - names:
                    del rules[d]
            config.setdefault("groups", {})[title] = sorted(names)
        rules.update(dict.fromkeys(sorted(names), key))
    elif action == "remove_group":
        for d in config["groups"].pop(req["group"]):
            del rules[d]
    elif action == "remove":
        host = domain(req["domain"])
        if any(host in members for members in config.get("groups", {}).values()):
            raise ValueError("請從群組編輯或移除域名")
        del rules[host]
    elif key in profiles and action == "block" and type(req.get("blocked")) is bool:
        profiles[key]["blocked"] = req["blocked"]
    elif key in profiles and action == "delete":
        if key in rules.values():
            raise ValueError("請先移除或轉移所有域名")
        del profiles[key]
    else:
        raise ValueError("操作無效")
    return {"id": key}


class Learning:
    def __init__(self, rows):
        self.rows = rows
        self.recent = {}
        self.manual = None
        self.windows = []

    def start(self, client, key, now):
        self.stop(now)
        self.manual = (now + 180, client, key)
        self.windows.append([now, now + 180, client, key])

    def stop(self, now):
        if self.manual:
            self.windows[-1][1] = min(now, self.windows[-1][1])
        self.manual = None

    def observe(self, rules, client, host, now):
        target = match(rules, host)
        if target:
            self.recent[client] = (now, target, host)
            return
        # AdGuard writes batches. Match by DNS timestamp even after a session stops.
        target = next(
            (
                key
                for start, end, ip, key in reversed(self.windows)
                if ip == client and start <= now < end
            ),
            None,
        )
        source = None
        if (
            client in self.recent
            and 0 <= now - self.recent[client][0] <= 20
        ):
            _, prior, origin = self.recent[client]
            if not target or prior == target:
                source = origin
            target = target or prior
        if (
            not target
            or target == "default"
            or len(self.rows) >= 5000
            and host not in self.rows
        ):
            return
        rec = self.rows.setdefault(host, {}).setdefault(target, {"count": 0})
        if now >= rec.get("last", 0):
            rec.update(last=now, source=source)
        rec["count"] += 1

    def prune(self, profiles, rules, now):
        self.windows = [w for w in self.windows if now - w[1] < 3600]
        self.recent = {k: v for k, v in self.recent.items() if now - v[0] < 3600}
        for host, items in list(self.rows.items()):
            for key, info in list(items.items()):
                if (
                    key not in profiles
                    or now - info["last"] >= 14 * 86400
                    or match(rules, host)
                ):
                    del items[key]
            if not items:
                del self.rows[host]
