#!/usr/bin/env python3
"""Synchronize the optional PureVPN payload in the standalone installer."""
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SELECTOR = (
    "purevpn_apply.py", "purevpn_probe.py", "purevpn_select.py",
    "purevpn_selector.html", "purevpn_web.py",
)
PORTAL = (
    "dnscomplex-purevpn.service", "dnscomplex-purevpn-https.service",
    "dnscomplex-purevpn-refresh.service", "dnscomplex-purevpn-refresh.timer",
    "install-portal.sh", "relay.Caddyfile",
)
START = "# BEGIN GENERATED PUREVPN PAYLOAD\n"
END = "# END GENERATED PUREVPN PAYLOAD\n"


def render():
    files = [
        (ROOT / "tools" / name, "/opt/dnscomplex-purevpn-selector") for name in SELECTOR
    ]
    files.extend(
        (ROOT / "tools" / "purevpn-deploy" / name, "/usr/local/share/dnscomplex/purevpn")
        for name in PORTAL
    )
    files.extend(
        (ROOT / "tools" / name, "/usr/local/share/dnscomplex/purevpn")
        for name in ("purevpn_collect.cjs", "purevpn_server.py")
    )
    files.extend(
        (ROOT / "tools" / "regions" / name, "/usr/local/share/dnscomplex/regions")
        for name in ("daemon.py", "network.py", "policy.py", "resolver.py", "regions.html",
                     "dnscomplex-regions.service", "enable.sh")
    )
    lines = [START, "render_purevpn_payload() {\n"]
    for source, dest in files:
        data = source.read_text()
        token = "DNSCOMPLEX_PUREVPN_" + source.name.upper().replace("-", "_").replace(".", "_")
        if token in data.splitlines() or not data.endswith("\n"):
            raise ValueError(source.name)
        path = f"{dest}/{source.name}"
        mode = "0755" if source.suffix == ".sh" else "0644"
        lines.extend([f"  write_file {path} <<'{token}'\n", data, token + "\n",
                      f"  chmod_target {mode} {path}\n"])
    return "".join(lines + ["}\n", END])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    installer = ROOT / "install.sh"
    original = installer.read_text()
    head, suffix = original.split(START, 1)
    _, tail = suffix.split(END, 1)
    updated = head + render() + tail
    if args.check:
        if updated != original:
            parser.exit(1, "PureVPN source and installer payload differ. Run tools/embed_purevpn.py.\n")
    elif updated != original:
        installer.write_text(updated)


if __name__ == "__main__":
    main()
