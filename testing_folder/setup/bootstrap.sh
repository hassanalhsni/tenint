#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
mkdir -p ../runtime
if [ ! -f .env ]; then
  printf 'CHATWOOT_POSTGRES_PASSWORD=%s\nCHATWOOT_SECRET_KEY_BASE=%s\nTENINT_SEED_AGENT_PASSWORD=%s\n' \
    "$(openssl rand -hex 24)" "$(openssl rand -hex 64)" "Aa1!$(openssl rand -hex 24)" > .env
fi
docker compose --env-file .env -f compose.yaml up -d postgres redis
docker compose --env-file .env -f compose.yaml run --rm rails bundle exec rails db:chatwoot_prepare
docker compose --env-file .env -f compose.yaml up -d rails sidekiq
docker compose --env-file .env -f compose.yaml exec -T rails bundle exec rails runner /app/tenint_seed.rb
docker compose --env-file .env -f compose.yaml exec -T rails bundle exec rails runner /app/tenint_finish_onboarding.rb

reader_password="$(openssl rand -hex 24)"
bridge_token="$(openssl rand -hex 32)"
docker compose --env-file .env -f compose.yaml exec -T postgres psql -v ON_ERROR_STOP=1 -U postgres -d chatwoot >/dev/null <<SQL
SELECT 'CREATE ROLE tenint_chatwoot_reader LOGIN' WHERE NOT EXISTS
  (SELECT 1 FROM pg_roles WHERE rolname='tenint_chatwoot_reader') \gexec
ALTER ROLE tenint_chatwoot_reader LOGIN PASSWORD '${reader_password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT CONNECT ON DATABASE chatwoot TO tenint_chatwoot_reader;
GRANT USAGE ON SCHEMA public TO tenint_chatwoot_reader;
GRANT SELECT ON accounts,account_users,contacts,conversations,messages,inbox_members TO tenint_chatwoot_reader;
SQL
openssl req -x509 -newkey rsa:3072 -nodes -days 7 \
  -keyout ../runtime/bridge.key -out ../runtime/bridge.crt \
  -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' >/dev/null 2>&1
printf 'TENINT_CHATWOOT_DSN=postgres://tenint_chatwoot_reader:%s@127.0.0.1:55433/chatwoot?sslmode=disable\nTENINT_CHATWOOT_BRIDGE_TOKEN=%s\nTENINT_CHATWOOT_ISSUER=https://test-issuer.local/\nTENINT_CHATWOOT_BRIDGE_CERT=%s\nTENINT_CHATWOOT_BRIDGE_KEY=%s\nTENINT_CA_FILE=%s\n' \
  "$reader_password" "$bridge_token" \
  "$(realpath ../runtime/bridge.crt)" "$(realpath ../runtime/bridge.key)" "$(realpath ../runtime/bridge.crt)" > ../runtime/bridge.env
printf 'Chatwoot seeded. Runtime secrets are in testing_folder/setup/.env and testing_folder/runtime/.\n'
