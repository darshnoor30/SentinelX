#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=app_password="$(cat /run/secrets/db_app_password)" <<'SQL'
CREATE ROLE sentinelx_app LOGIN PASSWORD :'app_password';
ALTER SCHEMA public OWNER TO sentinelx_app;
GRANT CONNECT ON DATABASE sentinelx TO sentinelx_app;
SQL
