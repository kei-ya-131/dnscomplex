# RouterOS DNS and HTTPS continuity

The optional DNS ingress keeps each client UDP query or TCP DNS session open while trying the relay and then the independent fallback resolver. The ingress stays up during relay or primary appliance outages. Put the ingress, relay, and primary appliance on different Linux hosts or VMs as appropriate for the failures you need to tolerate. Sharing a hypervisor leaves its failure a shared dependency. The fallback must remain reachable from the ingress and relay and must never forward those queries back to the ingress, relay, or primary.

The examples use the RouterOS resolver as the existing fallback at 192.0.2.1. The primary appliance is 192.0.2.20, the separate relay is 192.0.2.21, and the ingress is 192.0.2.10. Only the ingress accepts selected RouterOS clients. Existing DHCP and RouterOS DNS settings only need to direct those clients to RouterOS as before.

1. On the relay host, install the independent Linux service. Restrict its firewall to the ingress source on both TCP and UDP.

   ```sh
   sudo bash install.sh --routeros-dns-relay install \
     --listen 192.0.2.21:1053 --allow-peer 192.0.2.10 \
     --primary 192.0.2.20:53 --fallback 192.0.2.1:53
   ```

2. On the ingress host, install the separate service. Restrict TCP/UDP 1053 and TCP 18080 to RouterOS.

   ```sh
   sudo bash install.sh --routeros-dns-relay install \
     --listen 192.0.2.10:1053 --allow-peer 192.0.2.1 \
     --primary 192.0.2.21:1053 --fallback 192.0.2.1:53 \
     --primary-timeout-ms 800 --health-port 18080
   ```

3. Generate and import a scoped RouterOS overlay. Fill in the actual LAN interface, client IPv4 and MAC. For the first import, use a bounded trial. The overlay expires using a deadline recorded at import. A healthy previous RouterOS policy remains available underneath it.

   ```sh
   bash install.sh --routeros-dns-relay render-routeros \
     --router 192.0.2.1 --client 192.0.2.33 --mac 02:00:00:00:00:33 \
     --interface LAN --ingress 192.0.2.10:1053 --health-port 18080 \
     --trial-seconds 180 --output ./routeros-dns-relay-trial
   ```

   Import `install.rsc`. Check both UDP and TCP DNS, HTTPS, and the trial expiry. For a persistent installation generate a new pair of files without `--trial-seconds` and import the new install file after removing the trial. Every generated install file is single-use, including after removal or expiry. Keep its paired `remove.rsc` to remove the exact active overlay.

The relay waits up to 550 ms for the primary. The ingress waits up to 800 ms for the relay. Each service holds an absolute 1.15 s budget for both of its attempts. A valid negative or filtered primary response is returned unchanged. An unanswered query can use the fallback before the routing Scheduler confirms an outage. Fallback answers follow the fallback resolver's filtering policy, and upstreams see sender relay addresses. Set firewall ACLs and resolver policy accordingly.

RouterOS checks ingress health twice before disabling or re-enabling the overlay. If the ingress itself disappears, these checks restore the previous RouterOS DNS path for new connections. Outstanding queries lost with the ingress can still time out. The HTTPS routing Scheduler is independent of these health checks.

## Optional HTTPS continuity

The same Linux ingress can hold a client's TCP connection while it opens an
upstream TCP 443 connection. It tries the primary path before using the
independent backup source. The client validates the original server
certificate, and the ingress passes TLS through unchanged. Once selected, an
upstream stays attached to that connection. New connections can return to the
primary as soon as it accepts connections again.

Use a dedicated, approved IPv4 destination for each listener. The address
must already be listed by the administrator in
`dnscomplex-maintenance-default`. Keep shared IP addresses and addresses
requiring AI or CN egress out of that list. The overlay matches the exact
destination, client IPv4, client MAC, and LAN interface. HTTPS over IPv6,
HTTP/3, and an existing TLS connection whose upstream has disconnected are
outside this handoff. The HTTPS listener closes an idle connection after 30 seconds.

Configure two distinct source IPv4 addresses on the Linux ingress with routes
via RouterOS for the approved destinations. Use the primary address for the
primary route and the backup address for the RouterOS main route. The single-node
RouterOS template supplies the `dnscomplex-observed` routing table and its
blackhole fallback. Enroll the fixed client IPv4 in
`dnscomplex-observed-clients` as described in the template. This keeps its
AI and CN traffic on the protected path during an outage. Verify the return
path through RouterOS, apply the usual
FastTrack exclusions, and allow the listener only from RouterOS. Example
additions to the **ingress** service and to `render-routeros` above:

```sh
--https 203.0.113.61:15443 \
--https-primary-source 192.0.2.10 --https-backup-source 192.0.2.11
```

Repeat `--https DESTINATION:LISTENER_PORT` for additional dedicated IPv4
destinations, using a distinct port for each. Use the same mappings and source
addresses in the service and the RouterOS overlay. The separate upstream DNS
relay uses its existing DNS-only configuration. The DNS ingress and fallback
remain available during upstream relay or primary outages. The RouterOS
health checks restore the previous rules for new connections if the ingress
itself disappears. An abrupt loss of the ingress can still interrupt
outstanding connections and DNS queries.

### Isolate DNS from a shared ingress outage

An installation that combines DNS and HTTPS on one ingress can drop an
already-sent DNS query if that host disappears. Use the split overlay to let
a separate Linux DNS ingress retain the client queries while the HTTPS
overlay restores its previous route. On installations with a separate Linux
backup resolver, the DNS ingress can use that host on its own listener port.
Its upstream relay and fallback still need the intended DNS policy.

Add both options to `render-routeros`. Keep the HTTPS host and its health
port in `--ingress` and `--health-port`, and keep the HTTPS destination and
source mappings on that host. For example, a distinct DNS host can listen on
192.0.2.30:2053 with its own health port 28080:

```sh
--dns-ingress 192.0.2.30:2053 --dns-health-port 28080
```

The installer manages each Linux service on its own host. The shared
RouterOS trial deadline and paired removal file clean up both sets of rules.
Separate health jobs prevent a failed HTTPS listener from withdrawing the
DNS path. This protects DNS from loss of the former combined ingress host.
Loss of the separate DNS ingress can still interrupt a query held by that
host.

The single-node RouterOS template labels otherwise unmarked TCP connections started on the fallback route. These connections finish on that route when the primary comes back. New connections use the primary after recovery. Keep the fallback marking rule and its matching primary routing rule together when importing the template. Check existing mangle and FastTrack rules before applying the template. A new connection sent into an outage before the Scheduler confirms failure can still hit its client-side timeout.

For planned maintenance, the single-node template stages a disabled HTTPS rule before the normal routing rule. It only marks new TCP connections on port 443 from selected clients to addresses explicitly listed in `dnscomplex-maintenance-default`. Use dedicated IPv4 addresses approved for direct backup egress. Leave shared addresses and destinations that require AI or CN egress out of the list. While the primary is healthy, existing primary connections can drain on the primary and new connections to the approved destinations can use the backup. Disabling the staging rule stops new bypass connections while existing marked connections finish. This staging rule requires a separate maintenance controller that verifies both paths and waits for the drain. A primary outage still follows the configured health failover policy.

To remove, import the paired `remove.rsc` first. Verify the previous DNS and HTTPS paths, then run `sudo bash install.sh --routeros-dns-relay remove` on each participating Linux host. Only the relay service and its own executable are removed.

## Keep outstanding queries alive when a DNS ingress fails

Use the DNS virtual IP mode when the loss of an ingress must leave DNS queries
already sent by clients intact. RouterOS answers client UDP and TCP DNS on
port 53 and keeps pending queries there. It retries upstream through one
shared IPv4 address (VIP), which can move to a second Linux DNS worker.
RouterOS must stay up and at least one worker with a functioning upstream
must be reachable. HTTPS keeps its own approved-destination rules and health
checks.

1. Install the distribution Keepalived package on both Linux nodes. Assign
   each node an IPv4 address on the common LAN and choose an unused VIP in the
   same subnet. Allow VRRP between the two fixed addresses and gratuitous ARP
   on that LAN. Restrict port 53 (UDP/TCP) and the health port to the RouterOS
   source. Use a fallback resolver separate from RouterOS to avoid a loop.

2. Install the relay and its dedicated Keepalived service on each node. For
   example, run this on the first node. Reverse the fixed IPv4 addresses and
   use priority 100 on the second. Use the same VIP and VRRP ID on both.
   Choose a VRRP ID unused by another pair on the shared LAN.

   ```sh
   sudo bash install.sh --routeros-dns-relay install \
     --floating-listen --listen 192.0.2.30:53 --allow-peer 192.0.2.1 \
     --primary 192.0.2.20:53 --fallback 192.0.2.25:53 --health-port 28080 \
     --vrrp-interface eth0 --vrrp-local 192.0.2.31 --vrrp-peer 192.0.2.32 \
     --vrrp-id 97 --vrrp-priority 200
   ```

   The installer enables the relay and dedicated VIP service at boot and
   validates the Keepalived configuration before starting them. Keepalived
   checks relay service readiness and uses 200 ms VRRP advertisements. Both
   nodes start in BACKUP so a recovered node leaves the VIP with its healthy
   peer. Verify ownership and DNS replies before switching clients. Install
   or roll back one node at a time, checking the surviving peer first.

3. Back up RouterOS DNS settings. On a router dedicated to the trial, or with
   separate approval for all clients already using its DNS, configure native
   plain DNS with the VIP as its sole static upstream. Disable dynamic
   upstreams and DoH for this resolver. Keep remote DNS access limited to the
   intended LAN. The tested settings were `query-server-timeout=450ms` and
   `query-total-timeout=1350ms`. Verify the upstream plus the VIP health port
   from RouterOS before importing. The floating workers give the primary
   upstream up to 350 ms so the fallback can answer within a RouterOS attempt.

4. Use `--dns-virtual-ip 192.0.2.30 --dns-health-port 28080` in place of the
   `--dns-ingress` options. Keep the approved HTTPS options and its separate
   ingress in the command. The import checks the native DNS prerequisites
   and leaves that resolver configuration as set by the administrator.
   It exempts only the selected client's UDP/TCP DNS to the router from
   overlapping redirects. HTTPS health changes do not toggle that exemption.

Paired removal and trial expiry clean up the scoped rules and schedulers.
Before decommissioning the VIP, remove the overlay and restore the backed-up
RouterOS DNS settings. Then stop the two nodes' VRRP service or remove the VIP
from it and uninstall both DNS workers for manually managed deployments.
For the managed pair, run `sudo bash install.sh --routeros-dns-relay remove`
on each node. This stops and disables the managed VIP before removing the
relay. It leaves the distribution Keepalived service and its configuration
as they were. To roll back a failed installation, the installer removes its
new services and files. The shared RouterOS resolver remains administered
separately.
