# Security and safe-use policy

NetChangeGuard is an offline configuration-analysis and simulation tool.

- It does not connect to physical routers or switches and has no command execution or configuration-push feature.
- Treat supplied configurations and topology files as potentially sensitive; never commit production credentials, SNMP communities, TACACS/RADIUS secrets, public management IPs, or customer topology.
- The HTTP API is intended for local development only. Do not expose it to an untrusted network without authentication, TLS, request-size limits, and audit controls.
- Static validation and packet simulation are not substitutes for vendor documentation, approved change review, maintenance-window procedures, or authorized testbed validation.
- Do not run unreviewed configuration changes on production infrastructure.
