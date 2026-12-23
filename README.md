# Lurewell

A modular, low-interaction honeypot platform.

> **Pre-release.** Only the sensor works today. There is no database, detection engine,
> dashboard or container deployment yet. Do not expose it to the internet until host egress
> filtering and isolation are in place.

## What works

- SSH emulator that records attempts and always rejects them
- HTTP/HTTPS emulator with a decoy login page
- Connection limits, timeouts and a size-capped JSON Lines event spool
- Passwords are never written to events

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

## Checks

    ruff check . && ruff format --check . && mypy && pytest

## Documentation

- [Architecture and repository tree](docs/architecture.md)
- [Threat model](docs/threat-model.md)

## Roadmap

Detection and ingestion, database and API, dashboard and authentication, hardening,
extended tests, Docker deployment, full documentation.

## License

MIT
