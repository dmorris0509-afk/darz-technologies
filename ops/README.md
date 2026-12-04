# macOS Workstation Service

The optional user LaunchAgent starts the DAR-Z Technologies workstation when the user logs in and restarts it after an unexpected process exit.

- Label: com.darz.technologies.workbench
- Bind: 127.0.0.1 only
- Port: 8767
- Logs: ~/Library/Logs/DARZ-Technologies/
- Registry: ~/Library/Application Support/DARZ-Technologies/

Install:
~~~bash
bash scripts/install-launch-agent.sh
~~~

Remove auto-start without deleting evidence:
~~~bash
bash scripts/uninstall-launch-agent.sh
~~~

This service has no remote authentication. Do not expose it using port forwarding, reverse proxies, or tunnels.
