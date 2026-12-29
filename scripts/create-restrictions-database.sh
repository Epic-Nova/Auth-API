#!/usr/bin/env bash
# Sail's MariaDB entrypoint creates the Auth schema and its user first.
if [[ ! "${RESTRICTIONS_DB_DATABASE:-}" =~ ^[a-zA-Z0-9_]{1,64}$ || ! "${MYSQL_USER:-}" =~ ^[a-zA-Z0-9_-]+$ ]]; then
    echo "Invalid local Restrictions schema or MariaDB user." >&2
    exit 1
fi

# MariaDB treats underscores as single-character wildcards in database grants.
restriction_grant="${RESTRICTIONS_DB_DATABASE//_/\\_}"
MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mariadb --protocol=socket --user=root <<SQL
CREATE DATABASE IF NOT EXISTS \`$RESTRICTIONS_DB_DATABASE\`;
GRANT ALL ON \`$restriction_grant\`.* TO '$MYSQL_USER'@'%';
SQL
