# Threat model

**Assets:** the host, the networks around it, collected data, operator accounts.

**Adversaries:** automated scanners and botnets; targeted attackers who recognise the
honeypot and attack it; malicious insiders with a low-privilege dashboard role.

| Threat | Mitigation | State |
|---|---|---|
| Command execution on the sensor | Authentication never succeeds; no shell or process APIs (tested) | Done |
| Pivot to third parties | Sensor code opens no connections; host firewall drops egress | Code done; firewall phase 9 |
| Connection or memory exhaustion | Global and per-source limits, timeouts, size caps, bounded queue | Done |
| Disk exhaustion | Capped spool, drop counter, database retention | Done; a flood can still grow the database within the retention period |
| Log or terminal injection | JSON lines, control characters stripped, length caps | Done |
| Stored XSS via attacker data | Template auto-escaping, strict CSP, no JavaScript (tested) | Done |
| SQL injection | Bound parameters only | Done |
| Credential retention | Passwords never written; optional keyed fingerprint, off by default | Done |
| Forged events from a compromised sensor | Strict schema validation on ingest; plausible forgeries still pass | Done |
| Operator account takeover | Argon2id, login throttling, CSRF, audit log, loopback bind; no multi-factor authentication | Done |
| Container escape | Non-root, read-only root, no capabilities, seccomp | Phase 9 |
| Vulnerable dependency | Pins and `pip-audit` in CI | Done |

## Residual risks

- Many source addresses can push detection state out of its bounded memory.
- AsyncSSH and the Python runtime parse hostile input; a flaw there could expose the sensor.
- A skilled attacker can fingerprint the emulation.
- Usernames, paths and user agents may contain personal data or mistyped secrets.
- Source addresses can belong to compromised third parties. Do not retaliate.
- TLS handshakes are bounded by a timeout but happen before the connection limiter, and
  failed handshakes are not recorded. Limit HTTPS connections at the firewall.
