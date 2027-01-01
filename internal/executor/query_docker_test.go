package executor

import (
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/stackedapp/stacked/agent/internal/logs"
)

// Docker-backed tests for the query console's role (STACKED_DOCKER_TESTS=1).

// queryTestDB is a throwaway postgres container with superuser app and
// database stk_db (the only name the stackedhq image initialises with).
type queryTestDB struct {
	t         *testing.T
	container string
}

func startQueryDB(t *testing.T, image string) queryTestDB {
	t.Helper()
	// TCP only answers once the entrypoint's init server is replaced.
	name := startDBContainer(t, image,
		map[string]string{"POSTGRES_USER": "app", "POSTGRES_PASSWORD": testPw, "POSTGRES_DB": "stk_db"},
		[]string{"psql", "-h", "127.0.0.1", "-U", "app", "-d", "stk_db", "-c", "select 1"})
	return queryTestDB{t, name}
}

func (db queryTestDB) creds() map[string]string {
	return map[string]string{"user": "app", "password": testPw, "dbName": "stk_db"}
}

// admin runs SQL as the superuser and returns the trimmed output.
func (db queryTestDB) admin(sql string) string {
	db.t.Helper()
	return strings.TrimSpace(execIn(db.t, db.container, "psql", "-X", "-q", "-At", "-v", "ON_ERROR_STOP=1", "-U", "app", "-d", "stk_db", "-c", sql))
}

func (db queryTestDB) query(sql string) (map[string]interface{}, error) {
	return runReadOnlyQuery(db.container, "app", "stk_db", sql)
}

// value runs a query that must succeed with one cell.
func (db queryTestDB) value(sql string) string {
	db.t.Helper()
	res, err := db.query(sql)
	if err != nil {
		db.t.Fatalf("query %q: %v", sql, err)
	}
	rows := res["rows"].([][]interface{})
	if len(rows) != 1 || len(rows[0]) != 1 {
		db.t.Fatalf("query %q: rows = %v", sql, rows)
	}
	s, _ := rows[0][0].(string)
	return s
}

func (db queryTestDB) refused(sql, want string) {
	db.t.Helper()
	res, err := db.query(sql)
	if err == nil || !strings.Contains(err.Error(), want) {
		db.t.Errorf("query %q: want error with %q, got %v, %v", sql, want, res, err)
	}
}

// removeQueryRoleSQL is the removal documented in README.md.
const removeQueryRoleSQL = "DROP OWNED BY stacked_readonly; DROP ROLE stacked_readonly"

func TestDockerQueryRole(t *testing.T) {
	requireDocker(t)
	for _, image := range []string{"postgres:14", "postgres:17", "ghcr.io/stackedhq/postgres:17"} {
		t.Run(image, func(t *testing.T) {
			db := startQueryDB(t, image)
			t.Run("concurrent first queries", func(t *testing.T) { testConcurrentFirstQueries(t, db) })
			t.Run("reads", func(t *testing.T) { testQueryRoleReads(t, db) })
			t.Run("refusals", func(t *testing.T) { testQueryRoleRefusals(t, db) })
			t.Run("views", func(t *testing.T) { testQueryRoleViews(t, db) })
			t.Run("foreign tables and cron", func(t *testing.T) { testQueryRoleForeignAndCron(t, db) })
			t.Run("inheritance", func(t *testing.T) { testQueryRoleInheritance(t, db) })
			t.Run("existing role", func(t *testing.T) { testQueryRoleMismatch(t, db) })
			t.Run("database ops", func(t *testing.T) { testDatabaseOpsWithQueryRole(t, db, image) })
			t.Run("login refused", func(t *testing.T) { testQueryRoleLoginRefused(t, db) })
		})
	}
}

func testConcurrentFirstQueries(t *testing.T, db queryTestDB) {
	db.t = t
	db.admin("CREATE DATABASE other")
	defer db.admin("DROP DATABASE other")
	for round := 0; round < 5; round++ {
		var wg sync.WaitGroup
		// Two on one database, one on another of the same cluster.
		for _, name := range []string{"stk_db", "stk_db", "other"} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := runReadOnlyQuery(db.container, "app", name, "SELECT 1"); err != nil {
					t.Errorf("round %d, %s: %v", round, name, err)
				}
			}()
		}
		wg.Wait()
		execIn(t, db.container, "psql", "-U", "app", "-d", "other", "-c", "DROP OWNED BY stacked_readonly")
		db.admin(removeQueryRoleSQL)
	}
}

func testQueryRoleReads(t *testing.T, db queryTestDB) {
	db.t = t
	db.admin(`CREATE TABLE t(id int); INSERT INTO t VALUES (1),(2);
		CREATE SCHEMA "Odd ""schema"; CREATE TABLE "Odd ""schema"."Tab'le"(id int); INSERT INTO "Odd ""schema"."Tab'le" VALUES (7);
		CREATE SEQUENCE sq; CREATE MATERIALIZED VIEW mv AS SELECT count(*) AS n FROM t;
		CREATE TABLE part(id int) PARTITION BY RANGE (id); CREATE TABLE part1 PARTITION OF part FOR VALUES FROM (0) TO (10); INSERT INTO part VALUES (3)`)
	for sql, want := range map[string]string{
		"SELECT count(*) FROM t": "2",
		"WITH a AS (SELECT id FROM t), b AS (SELECT max(id) AS m FROM a) SELECT m FROM b": "2",
		`SELECT id FROM "Odd ""schema"."Tab'le"`:                                          "7",
		"SELECT last_value FROM sq":                                                       "1",
		"SELECT n FROM mv":                                                                "2",
		"SELECT id FROM part":                                                             "3",
		"SELECT session_user || current_user || current_setting('is_superuser')":          "stacked_readonlystacked_readonlyoff",
	} {
		if got := db.value(sql); got != want {
			t.Errorf("%s = %q, want %q", sql, got, want)
		}
	}
	// A table made after the first query is readable by the next one.
	db.admin("CREATE TABLE later(id int); INSERT INTO later VALUES (9)")
	if got := db.value("SELECT id FROM later"); got != "9" {
		t.Errorf("later table = %q", got)
	}
	// Repeating the setup changes no permissions.
	const acls = "SELECT md5(string_agg(oid || xmin::text || coalesce(relacl::text, ''), ',' ORDER BY oid)) FROM pg_class WHERE relkind <> 't'"
	before := db.admin(acls)
	db.value("SELECT 1")
	if after := db.admin(acls); after != before {
		t.Errorf("a repeated query rewrote pg_class")
	}
	if got := db.admin("SELECT count(*) FROM pg_auth_members WHERE member = 'stacked_readonly'::regrole"); got != "0" {
		t.Errorf("role has %s memberships", got)
	}
}

func testQueryRoleRefusals(t *testing.T, db queryTestDB) {
	db.t = t
	db.admin("SELECT lo_from_bytea(4242, 'secret')")
	const denied, readOnly = "permission denied", "read-only transaction"
	for _, tc := range []struct{ sql, want string }{
		{"SELECT pg_read_file('/proc/self/environ')", denied},
		{"SELECT pg_read_binary_file('/proc/self/environ')", denied},
		{"SELECT pg_ls_dir('.')", denied},
		{"SELECT lo_import('/proc/self/environ')", denied},
		{"SELECT rolpassword FROM pg_authid", denied},
		{"SELECT passwd FROM pg_shadow", denied},
		{"SELECT umoptions FROM pg_user_mapping", denied},
		{"SELECT subconninfo FROM pg_subscription", denied},
		{"SELECT data FROM pg_largeobject", denied},
		{"SELECT lo_get(4242)", denied},
		{"SELECT query_to_xml('select * from pg_authid', true, false, '')", denied},
		{"SELECT set_config('role', 'app', false)", denied},
		{"SELECT set_config('session_authorization', 'app', false)", denied},
		{"SELECT set_config('transaction_read_only', 'off', true)", "read-write mode"},
		{"WITH d AS (DELETE FROM t RETURNING id) SELECT * FROM d", readOnly},
		{"WITH a AS (SELECT 1 AS id) INSERT INTO t SELECT id FROM a RETURNING id", readOnly},
		{"SELECT nextval('sq')", denied},
		{"SELECT 1) TO PROGRAM 'id' --", "syntax error"},
		{"SELECT 1) TO PROGRAM 'id' /*", "unterminated"},
	} {
		db.refused(tc.sql, tc.want)
	}
	// Without the read-only transaction, the missing privilege still refuses.
	out, err := exec.Command("docker", "exec", db.container, "psql", "-X", "-U", queryRole, "-d", "stk_db",
		"-c", "SET default_transaction_read_only = off", "-c", "DELETE FROM t").CombinedOutput()
	if err == nil || !strings.Contains(string(out), denied) {
		t.Errorf("delete in a read-write session: %v %s", err, out)
	}
	if got := db.admin("SELECT count(*) FROM t"); got != "2" {
		t.Errorf("table changed: %s rows", got)
	}

	// Sessions of the superuser and of an ordinary role both survive.
	db.admin("CREATE ROLE other_app LOGIN")
	for _, user := range []string{"app", "other_app"} {
		// -d, not a shell's `&`: an orphaned psql is reparented to postgres
		// (PID 1), which takes its exit for a crashed backend and restarts.
		dockerOut(t, "", nil, "exec", "-d", db.container, "psql", "-U", user, "-d", "stk_db", "-c", "SELECT pg_sleep(60)")
		pid := ""
		for i := 0; i < 50 && pid == ""; i++ {
			pid = db.admin("SELECT coalesce(max(pid)::text, '') FROM pg_stat_activity WHERE query = 'SELECT pg_sleep(60)' AND usename = '" + user + "'")
		}
		if pid == "" {
			t.Fatalf("no session for %s", user)
		}
		for _, fn := range []string{"pg_terminate_backend", "pg_cancel_backend"} {
			if _, err := db.query("SELECT " + fn + "(" + pid + ")"); err == nil {
				t.Errorf("%s on %s's session was allowed", fn, user)
			}
		}
		if db.admin("SELECT pg_terminate_backend("+pid+")") != "t" {
			t.Errorf("%s's session did not survive the queries", user)
		}
	}
}

func testQueryRoleViews(t *testing.T, db queryTestDB) {
	db.t = t
	db.admin(`CREATE VIEW v_ok AS SELECT count(*) AS n FROM t;
		CREATE VIEW v_roles AS SELECT count(*) > 0 AS n FROM pg_roles;
		CREATE VIEW v_auth AS SELECT rolpassword FROM pg_authid;
		CREATE VIEW v_nested AS SELECT * FROM v_auth;
		CREATE VIEW v_cte AS SELECT 1 AS x WHERE EXISTS (WITH a AS (SELECT * FROM pg_shadow) SELECT FROM a);
		CREATE MATERIALIZED VIEW mv_auth AS SELECT rolpassword FROM pg_authid;
		CREATE VIEW v_file AS SELECT pg_read_file('/proc/self/environ') AS f;
		CREATE VIEW v_changes AS SELECT 1 AS id, 'x'::text AS p`)
	if got := db.value("SELECT n FROM v_ok"); got != "2" {
		t.Errorf("v_ok = %q", got)
	}
	if got := db.value("SELECT n FROM v_roles"); got != "t" {
		t.Errorf("v_roles = %q", got)
	}
	for _, view := range []string{"v_auth", "v_nested", "v_cte", "mv_auth", "v_file"} {
		db.refused("SELECT * FROM "+view, "permission denied")
	}
	// A view keeps its grants when it is redefined, so ours must go.
	if got := db.value("SELECT p FROM v_changes"); got != "x" {
		t.Errorf("v_changes = %q", got)
	}
	db.admin("CREATE OR REPLACE VIEW v_changes AS SELECT 1 AS id, rolpassword COLLATE \"default\" AS p FROM pg_authid")
	db.refused("SELECT p FROM v_changes", "permission denied")
}

func testQueryRoleForeignAndCron(t *testing.T, db queryTestDB) {
	db.t = t
	db.admin(`CREATE EXTENSION file_fdw; CREATE SERVER files FOREIGN DATA WRAPPER file_fdw;
		CREATE FOREIGN TABLE ft(line text) SERVER files OPTIONS (filename '/etc/passwd');
		CREATE VIEW v_ft AS SELECT * FROM ft`)
	db.refused("SELECT * FROM ft", "permission denied")
	db.refused("SELECT * FROM v_ft", "permission denied")

	if db.admin("SELECT count(*) FROM pg_available_extensions WHERE name = 'pg_cron'") == "0" {
		db.admin("CREATE SCHEMA cron; CREATE TABLE cron.job(command text)")
	} else {
		db.admin("CREATE EXTENSION pg_cron")
		db.refused("SELECT cron.schedule('x', '* * * * *', 'select 1')", "permission denied")
	}
	db.admin("CREATE VIEW v_cron AS SELECT command FROM cron.job")
	db.refused("SELECT command FROM cron.job", "permission denied")
	db.refused("SELECT command FROM v_cron", "permission denied")
	db.admin("DROP VIEW v_cron")
	if db.admin("SELECT count(*) FROM pg_extension WHERE extname = 'pg_cron'") == "0" {
		db.admin("DROP SCHEMA cron CASCADE")
	} else {
		db.admin("DROP EXTENSION pg_cron")
	}
}

// PostgreSQL checks only the parent's privilege when a query reads a parent,
// so a parent must be as unreadable as its most restricted child.
func testQueryRoleInheritance(t *testing.T, db queryTestDB) {
	db.t = t
	const foreign = " SERVER files OPTIONS (program 'echo 2,secret', format 'csv')"
	db.admin(`CREATE TABLE fp(k int, v text) PARTITION BY LIST (k);
		CREATE TABLE fp_local PARTITION OF fp FOR VALUES IN (1); INSERT INTO fp VALUES (1, 'local');
		CREATE FOREIGN TABLE fp_remote PARTITION OF fp FOR VALUES IN (2)` + foreign + `;
		CREATE TABLE deep(k int, v text) PARTITION BY LIST (k);
		CREATE TABLE deep_mid PARTITION OF deep FOR VALUES IN (2) PARTITION BY LIST (k);
		CREATE FOREIGN TABLE deep_remote PARTITION OF deep_mid FOR VALUES IN (2)` + foreign + `;
		CREATE TABLE inh(k int, v text);
		CREATE FOREIGN TABLE inh_remote() INHERITS (inh)` + foreign + `;
		CREATE SCHEMA IF NOT EXISTS cron;
		CREATE TABLE inh_cron(k int, v text); CREATE TABLE cron.child() INHERITS (inh_cron);
		CREATE VIEW v_fp AS SELECT * FROM fp; CREATE VIEW v_v_fp AS SELECT * FROM v_fp;
		CREATE VIEW v_deep AS SELECT * FROM deep; CREATE VIEW v_inh AS SELECT * FROM inh;
		CREATE MATERIALIZED VIEW mv_fp AS SELECT * FROM fp`)
	for _, name := range []string{"fp", "fp_remote", "deep", "deep_mid", "deep_remote", "inh", "inh_remote", "inh_cron"} {
		db.refused("SELECT * FROM "+name, "permission denied for")
	}
	for _, name := range []string{"v_fp", "v_v_fp", "v_deep", "v_inh", "mv_fp"} {
		db.refused("SELECT * FROM "+name, "permission denied for")
	}
	if got := db.value("SELECT v FROM fp_local"); got != "local" {
		t.Errorf("local partition = %q", got)
	}

	// A foreign child attached after the parent and its view were granted.
	db.admin(`CREATE TABLE late(k int, v text) PARTITION BY LIST (k);
		CREATE TABLE late_local PARTITION OF late FOR VALUES IN (1); INSERT INTO late VALUES (1, 'local');
		CREATE VIEW v_late AS SELECT * FROM late;
		CREATE TABLE late_inh(k int, v text); INSERT INTO late_inh VALUES (1, 'local');
		CREATE FOREIGN TABLE late_remote(k int, v text)` + foreign + `;
		CREATE FOREIGN TABLE late_inh_remote(k int, v text)` + foreign)
	for _, name := range []string{"late", "v_late", "late_inh"} {
		if got := db.value("SELECT v FROM " + name); got != "local" {
			t.Errorf("%s before attach = %q", name, got)
		}
	}
	db.admin(`ALTER TABLE late ATTACH PARTITION late_remote FOR VALUES IN (2); ALTER TABLE late_inh_remote INHERIT late_inh`)
	db.refused("SELECT v FROM late", "permission denied for table late")
	db.refused("SELECT v FROM v_late", "permission denied for view v_late")
	db.refused("SELECT v FROM late_inh", "permission denied for table late_inh")
	if got := db.value("SELECT v FROM late_local"); got != "local" {
		t.Errorf("local partition after attach = %q", got)
	}
	// Readable again once the foreign child is gone.
	db.admin("ALTER TABLE late DETACH PARTITION late_remote")
	if got := db.value("SELECT v FROM v_late"); got != "local" {
		t.Errorf("v_late after detach = %q", got)
	}

	// Another session's temporary child is never read through its parent, so
	// it doesn't hide the parent.
	db.admin("CREATE TABLE tmp_parent(v text); INSERT INTO tmp_parent VALUES ('local')")
	dockerOut(t, "", nil, "exec", "-d", db.container, "psql", "-U", "app", "-d", "stk_db",
		"-c", "CREATE TEMP TABLE tmp_child() INHERITS (tmp_parent)", "-c", "INSERT INTO tmp_child VALUES ('temp')", "-c", "SELECT pg_sleep(60) AS temp_child")
	for i := 0; db.admin("SELECT count(*) FROM pg_stat_activity WHERE query = 'SELECT pg_sleep(60) AS temp_child'") == "0"; i++ {
		if i == 50 {
			t.Fatal("no session with a temporary child")
		}
	}
	if got := db.value("SELECT v FROM tmp_parent"); got != "local" {
		t.Errorf("parent of a temporary child = %q", got)
	}
	db.admin("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query = 'SELECT pg_sleep(60) AS temp_child'")
	db.admin("DROP SCHEMA cron CASCADE")
}

func testQueryRoleMismatch(t *testing.T, db queryTestDB) {
	db.t = t
	for _, tc := range []struct{ change, undo, want string }{
		{"ALTER ROLE stacked_readonly SUPERUSER", "ALTER ROLE stacked_readonly NOSUPERUSER", "SUPERUSER"},
		{"ALTER ROLE stacked_readonly BYPASSRLS", "ALTER ROLE stacked_readonly NOBYPASSRLS", "BYPASSRLS"},
		{"ALTER ROLE stacked_readonly NOLOGIN", "ALTER ROLE stacked_readonly LOGIN", "NOLOGIN"},
		{"ALTER ROLE stacked_readonly PASSWORD 'x'", "ALTER ROLE stacked_readonly PASSWORD NULL", "a password"},
		{"ALTER ROLE stacked_readonly CONNECTION LIMIT -1", "ALTER ROLE stacked_readonly CONNECTION LIMIT 5", "connection limit -1"},
		{"ALTER ROLE stacked_readonly RESET ALL", "ALTER ROLE stacked_readonly SET default_transaction_read_only = on", "different settings"},
		{"ALTER ROLE stacked_readonly IN DATABASE stk_db SET work_mem = '1MB'", "ALTER ROLE stacked_readonly IN DATABASE stk_db RESET ALL", "different settings"},
		{"GRANT pg_read_all_data TO stacked_readonly", "REVOKE pg_read_all_data FROM stacked_readonly", "role memberships"},
		{"CREATE TABLE owned(); ALTER TABLE owned OWNER TO stacked_readonly", "DROP TABLE owned", "objects it owns"},
		{"GRANT SELECT ON pg_authid TO stacked_readonly", "REVOKE SELECT ON pg_authid FROM stacked_readonly", "privileges on system objects"},
		{"GRANT EXECUTE ON FUNCTION pg_read_file(text) TO stacked_readonly", "REVOKE EXECUTE ON FUNCTION pg_read_file(text) FROM stacked_readonly", "privileges on system objects"},
	} {
		db.admin(tc.change)
		const state = "SELECT row(r.*)::text FROM pg_authid r WHERE rolname = 'stacked_readonly'"
		before := db.admin(state)
		db.refused("SELECT 1", "already exists but is not the one Stacked creates (it has: "+tc.want+")")
		if db.admin(state) != before {
			t.Errorf("%s: the agent altered the role", tc.change)
		}
		db.admin(tc.undo)
		if got := db.value("SELECT 1"); got != "1" {
			t.Errorf("after %s: %q", tc.undo, got)
		}
	}
	db.admin("CREATE ROLE plain LOGIN")
	if _, err := runReadOnlyQuery(db.container, "plain", "stk_db", "SELECT 1"); err == nil || !strings.Contains(err.Error(), "not a superuser") {
		t.Errorf("setup as an ordinary user: %v", err)
	}
}

func testDatabaseOpsWithQueryRole(t *testing.T, db queryTestDB, image string) {
	db.t = t
	streamer := logs.NewStreamer(nil, "op")
	db.value("SELECT 1")

	// Backup and restore in place, then query the restored database.
	roundTrip(t, "postgres", db.container, db.creds(), func() { db.admin("DELETE FROM t") })
	if got := db.value("SELECT count(*) FROM t"); got != "2" {
		t.Errorf("after restore: %s rows", got)
	}

	// Migrate into a server that has never seen the role.
	target := startQueryDB(t, image)
	if err := resetTarget(streamer, "postgres", target.container, target.creds()); err != nil {
		t.Fatalf("reset target: %v", err)
	}
	if err := runMigrationPipe(streamer, "postgres", db.container, target.container, db.creds(), target.creds()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if got := target.admin("SELECT count(*) FROM pg_roles WHERE rolname = 'stacked_readonly'"); got != "0" {
		t.Errorf("the dump carried the role over")
	}
	if got := target.value("SELECT count(*) FROM t"); got != "2" {
		t.Errorf("after migrate: %s rows", got)
	}

	if err := alterPassword(db.container, "postgres", db.creds(), map[string]string{"password": testNewPw}, streamer, &Executor{}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if got := db.value("SELECT count(*) FROM t"); got != "2" {
		t.Errorf("after rotation: %s rows", got)
	}

	db.admin(removeQueryRoleSQL)
	if got := db.admin("SELECT count(*) FROM pg_roles WHERE rolname = 'stacked_readonly'"); got != "0" {
		t.Errorf("documented removal left the role")
	}
	if got := db.admin("SELECT count(*) FROM pg_class WHERE relacl::text LIKE '%stacked_readonly%'"); got != "0" {
		t.Errorf("documented removal left %s grants", got)
	}
}

func testQueryRoleLoginRefused(t *testing.T, db queryTestDB) {
	db.t = t
	execIn(t, db.container, "sh", "-c", `sed -i '1i local all stacked_readonly reject' "$PGDATA/pg_hba.conf"`)
	db.admin("SELECT pg_reload_conf()")
	db.refused("SELECT 1", "query role stacked_readonly could not use the database")
}

func TestDockerQueryRoleNeedsPostgres14(t *testing.T) {
	db := startQueryDB(t, "postgres:13")
	db.refused("SELECT 1", "queries need PostgreSQL 14 or newer")
	if out, err := exec.Command("docker", "exec", db.container, "psql", "-U", "app", "-d", "stk_db", "-Atc", "SELECT count(*) FROM pg_roles WHERE rolname = 'stacked_readonly'").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "0" {
		t.Fatalf("role created on 13: %s %v", out, err)
	}
}
