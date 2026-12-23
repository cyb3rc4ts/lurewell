# Lurewell

A modular, low-interaction honeypot platform.

> **Pre-release.** The sensor and the detection ingester work today. There is no database,
> dashboard or container deployment yet. Do not expose it to the internet until host egress
> filtering and isolation are in place.

## What works

- SSH emulator that records attempts and always rejects them
- HTTP/HTTPS emulator with a decoy login page
- Connection limits, timeouts and a size-capped JSON Lines event spool
- Passwords are never written to events
- Ingester with strict validation, configurable detection rules and archive retention

## Quick start (local)

Requires Python 3.12+.

    python3 -m venv .venv
    . .venv/bin/activate          # Git Bash on Windows: source .venv/Scripts/activate
    pip install -e ".[dev]"
    lurewell-sensor

In another terminal:

    curl -i http://127.0.0.1:8080/
    ssh -p 2222 root@127.0.0.1
    cat var/spool/events.jsonl

Settings are environment variables, listed in [.env.example](.env.example).

## Detection

With the sensor running, start the ingester from the same directory:

    lurewell-ingest            # or: lurewell-ingest --once

Alerts are written to `var/alerts/alerts.jsonl`. The default rules are in
[rules.toml](src/lurewell/detection/rules.toml); set `HP_RULES_FILE` to use your own.
Detection state is held in memory and restarts empty. After a crash, a batch may be
processed twice.

## Checks

    ruff check . && ruff format --check . && mypy && pytest

## Documentation

- [Architecture and repository tree](docs/architecture.md)
- [Threat model](docs/threat-model.md)

## Roadmap

Database and API, dashboard and authentication, hardening,
extended tests, Docker deployment, full documentation.

## License

MIT
