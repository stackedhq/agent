package executor

import (
	"regexp"
	"strings"
	"testing"
)

func TestQueryRoleSetupArgs(t *testing.T) {
	args := queryRoleSetupArgs("db1", "app", "appdb")
	joined := strings.Join(args, " ")
	for _, want := range []string{"exec -i db1 psql", "--no-psqlrc", " -w ", "-v ON_ERROR_STOP=1", "-U app -d appdb"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %q", want, joined)
		}
	}
}

func TestQueryRoleSetupSQL(t *testing.T) {
	sql := strings.Join(strings.Fields(queryRoleSetupSQL), " ")
	for _, want := range []string{
		"CREATE ROLE " + queryRole + " LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5;",
		"ALTER ROLE " + queryRole + " SET default_transaction_read_only = on;",
		"SET LOCAL lock_timeout = '2s';",
		"SET LOCAL statement_timeout = '10s';",
		"pg_advisory_xact_lock(",
	} {
		if !strings.Contains(sql, want) {
			t.Fatalf("missing %q in:\n%s", want, queryRoleSetupSQL)
		}
	}
	for _, banned := range []string{"pg_read_all_data", "SET ROLE", "SESSION AUTHORIZATION", "DEFAULT PRIVILEGES", "PUBLIC", "\\"} {
		if strings.Contains(sql, banned) {
			t.Fatalf("setup SQL must not contain %q", banned)
		}
	}
	// Every statement that changes permissions names only the query role.
	for _, stmt := range regexp.MustCompile(`'(GRANT|REVOKE) [^']*'`).FindAllString(sql, -1) {
		if !strings.HasSuffix(stmt, " TO "+queryRole+"'") && !strings.HasSuffix(stmt, " FROM "+queryRole+"'") {
			t.Fatalf("permission change for another role: %s", stmt)
		}
	}
	if n := strings.Count(sql, "ALTER ROLE"); n != 1 {
		t.Fatalf("%d ALTER ROLE statements; an existing role must never be altered", n)
	}
}
