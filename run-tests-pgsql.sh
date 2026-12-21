#!/bin/bash

# Runs the test suite on PostgreSQL, in a database of its own that the tests wipe.
# Usage: ./run-tests-pgsql.sh [test-path] [--filter=TestName]
# The connection can be set with PGSQL_TEST_DATABASE, PGSQL_TEST_USERNAME, PGSQL_TEST_PASSWORD, PGSQL_TEST_HOST and PGSQL_TEST_PORT.

set -euo pipefail

DATABASE="${PGSQL_TEST_DATABASE:-authos_testing}"
export PGUSER="${PGSQL_TEST_USERNAME:-$(whoami)}"
export PGPASSWORD="${PGSQL_TEST_PASSWORD:-}"
export PGHOST="${PGSQL_TEST_HOST:-127.0.0.1}"
export PGPORT="${PGSQL_TEST_PORT:-5432}"

if [[ ! "$DATABASE" =~ ^[a-z0-9_]+_testing$ ]]; then
    echo "The database name must end in _testing: $DATABASE" >&2
    exit 1
fi

if [[ "$(psql -d postgres -Atc "select 1 from pg_database where datname = '$DATABASE'")" != "1" ]]; then
    createdb "$DATABASE"
fi

# A cached configuration would win over the variables below and point the tests at another database.
export APP_CONFIG_CACHE="/tmp/authos-no-config-cache-$$.php"

export DB_CONNECTION=pgsql DB_URL= DB_HOST="$PGHOST" DB_PORT="$PGPORT" DB_DATABASE="$DATABASE" DB_USERNAME="$PGUSER" DB_PASSWORD="$PGPASSWORD"

if [[ $# -eq 0 ]]; then
    set -- --parallel
fi

exec herd php artisan test "$@"
