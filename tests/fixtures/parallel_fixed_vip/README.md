# Isolated fixed-VIP handoff fixture

This fixture uses a disposable Debian 13 gateway running real systemd and
local synthetic IPsec, DNS and HTTPS peers. Keep the gateway and test client
on an isolated bridge. The traffic selectors use only benchmark/test addresses
for the three TLS endpoints and the local AdGuard-to-classifier connection.

With the installer verified and the fixed-VIP snapshot prepared, run the
gateway's setup, two probe rounds, first handoff, and canonical-service
handoff. The fixture temporarily replaces the gateway's LAN alias helper
with a copy that permits only labeled traffic routed through the test TUN.
Restore the original helper after the run. The production installer does
not invoke this fixture.

The JSONL tester holds a TLS connection per profile and continuously creates
new TLS connections and cold/warm UDP/TCP DNS queries. Run
`python3 verify_traffic.py <evidence-directory>` with the captured results.
