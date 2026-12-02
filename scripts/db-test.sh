#!/usr/bin/env bash
# Sentinel — install the whole schema into a throwaway Postgres, TWICE (a host
# re-runs it on every update), then run the core contract against it.
#
#   DATABASE_URL=postgresql://postgres:postgres@localhost:5432/postgres packages/sentinel/scripts/db-test.sh
#
# Never point this at a database you care about. Order: the stub host
# (sql/tests/_host_stub.sql), then every file of sql/INSTALL_ORDER, twice,
# then every sql/tests/*_contract.sql.
set -u
export LC_ALL=C
: "${DATABASE_URL:?set DATABASE_URL (a throwaway Postgres, not production)}"
cd "$(dirname "$0")/.."
q() { psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -X -q "$@"; }

listed=$(grep -v '^\s*$' sql/INSTALL_ORDER | sort)
present=$(cd sql && find . -name '*.sql' -not -path './tests/*' | sed 's#^\./##' | sort)
if [[ "$listed" != "$present" ]]; then
  echo "FAIL  sql/INSTALL_ORDER does not list exactly the schema files:"; diff <(echo "$listed") <(echo "$present"); exit 1
fi

echo "── host stub"; out=$(q -f sql/tests/_host_stub.sql 2>&1) || { printf '%s\n' "$out"; echo "FAIL  host stub"; exit 1; }
for pass in 1 2; do
  echo "── install, pass $pass"
  n=0
  while read -r f; do
    [[ -z "$f" ]] && continue
    out=$(q --single-transaction -f "sql/$f" 2>&1) || { printf '%s\n' "$out" | tail -25; echo "FAIL  $f (pass $pass)"; exit 1; }
    n=$((n + 1))
  done < sql/INSTALL_ORDER
  echo "      $n file(s) applied"
done

echo "── suites"
status=0
for f in sql/tests/*_contract.sql; do
  out=$(psql "$DATABASE_URL" -v ON_ERROR_STOP=0 -X -q -At -f "$f" 2>&1)
  line=$(printf '%s\n' "$out" | grep -oE 'SENTINEL_TESTS ok=[0-9]+ fail=[0-9]+' | head -1)
  if [[ -n "$line" && "$line" == *" fail=0" ]]; then echo "PASS  $f — $line"; else echo "FAIL  $f"; printf '%s\n' "$out" | tail -25; status=1; fi
done
exit $status
