# Mac Living Example

The local Mac workstation demonstrates the operating model without publishing its private host profile.

## Start

~~~bash
cd ~/Projects/darz-technologies
python3 -m darztech init
python3 -m darztech capture-host
python3 -m darztech verify
python3 -m darztech serve --host 127.0.0.1 --port 8767
~~~

Dashboard: http://127.0.0.1:8767

## Local evidence custody

Registry: ~/Library/Application Support/DARZ-Technologies/registry.sqlite3
Evidence objects: ~/Library/Application Support/DARZ-Technologies/evidence/

The captured profile records OS version, CPU architecture, Python version and toolchain versions only. It excludes serial number, hostname, account name, IP address, full filesystem paths, and environment variables.

The local server is loopback-only. Do not expose it through router port forwarding, tunnels, or public reverse proxies.
