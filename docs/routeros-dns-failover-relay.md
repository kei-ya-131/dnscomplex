# RouterOS DNS continuity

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

RouterOS checks ingress health twice before disabling or re-enabling the overlay. If the ingress itself disappears, these checks restore the previous RouterOS DNS path for new connections. Outstanding queries lost with the ingress can still time out. The HTTPS routing Scheduler is independent.

The single-node RouterOS template labels otherwise unmarked TCP connections started on the fallback route. These connections finish on that route when the primary comes back. New connections use the primary after recovery. Keep the fallback marking rule and its matching primary routing rule together when importing the template. Check existing mangle and FastTrack rules before applying the template. A new connection sent into an outage before the Scheduler confirms failure can still hit its client-side timeout.

For planned maintenance, the single-node template stages a disabled HTTPS rule before the normal routing rule. It only marks new TCP connections on port 443 from selected clients to addresses explicitly listed in `dnscomplex-maintenance-default`. Use dedicated IPv4 addresses approved for direct backup egress. Leave shared addresses and destinations that require AI or CN egress out of the list. While the primary is healthy, existing primary connections can drain on the primary and new connections to the approved destinations can use the backup. Disabling the staging rule stops new bypass connections while existing marked connections finish. This staging rule requires a separate maintenance controller that verifies both paths and waits for the drain. A primary outage still follows the configured health failover policy.

To remove, import the paired `remove.rsc` first. Verify the previous DNS path, then run `sudo bash install.sh --routeros-dns-relay remove` on each participating Linux host. Only the relay service and its own executable are removed.
