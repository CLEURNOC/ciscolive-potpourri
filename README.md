# ciscolive-potpourri

This is a collection of tools and scripts used to automate the Data Center and overall network monitoring of Cisco Live Europe.

## DNS health checks

Run [dns-tester.py](automation/services/dns-tester.py) every minute from cron using
the absolute path to the Python 3.12 interpreter with `dnspython` and the existing
CLEU and Sparker modules available. It probes up to 12 DNS servers concurrently,
with a three-second lifetime per query. Regular and public DNS servers are checked
for A and AAAA records; DNS64 servers are checked for AAAA records only.

Run under the same account on each invocation: the script stores results in
`~/dns_cache.dat` and skips overlapping runs using `~/dns_cache.lock`. It posts
Webex alerts only when a previously observed check changes status, not on the
first observation.

## NetBox → CPNR DNS

Run [netbox2cpnr.py](automation/services/netbox2cpnr.py) to create or update DNS records,
then [cleanup-cpnr.py](automation/services/cleanup-cpnr.py) after a successful sync to
remove stale records. Use `--tenant NAME` for both jobs. Cleanup requires exactly one
tenant; `--site NAME` only works for cleanup if it selects one tenant. Start with
`--dry-run` to print the plan.
`--tenant NAME --dummy SERVER` directs DNS operations to that CPNR server instead of the
configured server; NetBox is still read from its configured endpoint.

Run both jobs on the same host under the same account: they share `~/.netbox-cpnr.lock`.
A planning error prevents writes. A write failure stops scheduling new work and exits
nonzero; writes already in flight may finish. Inspect a fresh dry-run before retrying.

**Cleanup treats the primary forward zone and the configured reverse zones as dedicated
to the selected tenant.** It removes A, AAAA, PTR, and CNAME records in those zones
that are not desired by NetBox, plus obsolete NetBox host TXT metadata. The zone apex,
configured DNS server names, and hosts with static or DDNS hardware-ID TXT records
are protected, as are PTRs pointing to those hosts. Other forward zones and unrelated
record types are not swept.
Before applying a deletion, cleanup re-reads the RRSet, preserves newly arrived
records, and checks again for static or DDNS protection.

Sync also creates missing PTRs for static A and AAAA records in the primary zone
when their addresses are covered by a configured reverse zone. PTR targets are
matched case-insensitively.

List every alias that should remain in NetBox, even if it points to a current or
protected host. Use the IP address's **DNS Name** to publish that address directly
as an A or AAAA record; use the `CNAMEs` custom field for aliases. An additional
forward name does not replace the primary PTR target.
Clearing `v6_based_on_v4` removes the generated AAAA record and its
PTR on the next sync and cleanup; an explicitly assigned IPv6 address still takes
precedence. Addresses outside the configured reverse zones get no PTR from sync.
