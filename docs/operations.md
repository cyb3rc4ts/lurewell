# Operations

## PostgreSQL

    CREATE ROLE lurewell LOGIN PASSWORD 'use-a-long-random-password';
    CREATE DATABASE lurewell OWNER lurewell ENCODING 'UTF8' TEMPLATE template0;

Set `HP_DATABASE_URL` (see `.env.example`), then run `lurewell-admin init-db`.
Run it again after each upgrade to apply migrations. Special characters in the password
must be URL-encoded. Keep PostgreSQL off public interfaces, and never give the sensor
host account access to these credentials.

## Dashboard access

Keep `HP_WEB_HOST=127.0.0.1` and use an SSH tunnel: `ssh -L 8000:127.0.0.1:8000 host`.
Behind a TLS reverse proxy, add its host name to `HP_WEB_ALLOWED_HOSTS` and keep the
original `Host` header. Login throttling then sees the proxy address for every user.

## Retention

The ingester purges hourly, so it must be running. Events and alerts follow the retention
period (Settings page or `HP_RETENTION_DAYS`); audit entries are kept 365 days.
Archived spool files are limited by `HP_ARCHIVE_MAX_FILES`.

## Backup and recovery

    pg_dump --format=custom --file=lurewell.dump "postgresql://lurewell@127.0.0.1/lurewell"
    pg_restore --clean --if-exists --dbname="postgresql://lurewell@127.0.0.1/lurewell" lurewell.dump

Stop the ingester and web processes before restoring. Backups contain collected personal
data: encrypt them and apply the same retention.

## Monitoring and shutdown

Poll `GET /api/v1/health` (it shows the web process is up, not the database) and watch the
ingester log for `database_unavailable`. Stop processes with SIGTERM or Ctrl+C: stop the
sensor first so the ingester can drain the spool.
