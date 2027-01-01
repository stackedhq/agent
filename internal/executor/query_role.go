package executor

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// queryRole is the login role the query console connects as. The database's
// own user is a superuser in the official postgres images, and a superuser
// SELECT can read files, the container's environment and password hashes.
//
// The role has no memberships. In particular it is not in pg_read_all_data:
// that role's read access includes pg_authid (password hashes),
// pg_user_mapping and pg_subscription (connection passwords) and
// pg_largeobject, and REVOKE cannot take it away again.
const queryRole = "stacked_readonly"

// queryRoleSetupTimeout bounds the whole `docker exec psql` call that
// prepares the role; the script's own statement_timeout normally fires first.
const queryRoleSetupTimeout = 12 * time.Second

// ensureQueryRole makes sure queryRole exists as defined in
// queryRoleSetupSQL and can read the user's relations in dbName. It connects
// as the database's own user; the query itself never does.
func ensureQueryRole(container, user, dbName string) error {
	ctx, cancel := context.WithTimeout(currentOpContext(), queryRoleSetupTimeout)
	defer cancel()
	cmd := opCommandContext(ctx, "docker", queryRoleSetupArgs(container, user, dbName)...)
	cmd.Stdin = strings.NewReader(queryRoleSetupSQL)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		if currentOpContext().Err() != nil {
			return fmt.Errorf("query stopped: operation deadline reached")
		}
		return fmt.Errorf("prepare query role %s: timed out after %s", queryRole, queryRoleSetupTimeout)
	}
	if err != nil {
		return fmt.Errorf("prepare query role %s: %s", queryRole, commandFailure(out, err))
	}
	return nil
}

func queryRoleSetupArgs(container, user, dbName string) []string {
	return []string{
		"exec", "-i", container,
		"psql", "--no-psqlrc", "-q", "-w", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=terse",
		"-U", user, "-d", dbName,
	}
}

// commandFailure is what a failed command printed, or its exit error when it
// printed nothing.
func commandFailure(output []byte, err error) string {
	if msg := strings.TrimSpace(string(output)); msg != "" {
		return msg
	}
	return err.Error()
}

// isPsqlConnectionFailure reports psql's exit status 2: the server refused
// or dropped the session (script errors exit with 3).
func isPsqlConnectionFailure(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr) && exitErr.ExitCode() == 2
}

// checkQueryDBName refuses names psql's -d would read as a connection string,
// which could name another user than -U does.
func checkQueryDBName(dbName string) error {
	if strings.Contains(dbName, "=") || strings.HasPrefix(dbName, "postgres://") || strings.HasPrefix(dbName, "postgresql://") {
		return fmt.Errorf("invalid database name %q for a query", dbName)
	}
	return nil
}

// queryRoleSetupSQL creates queryRole when it is missing, checks it, and
// grants what it lacks. Repeating it changes nothing. It is one transaction,
// so another session never sees a half-configured role.
//
//   - An existing role that differs is an error, never altered: it may be
//     the user's own.
//   - The advisory lock serialises first queries on one database. Roles are
//     shared by the whole cluster and advisory locks are not, so CREATE ROLE
//     also tolerates losing the race to a query on another database.
//   - Two kinds of relation read others without the role needing a privilege
//     on them. Views run with their owner's rights, so a superuser's view
//     over pg_authid would expose it. Partitioned tables and inheritance
//     parents read their children, and only the parent's privilege is
//     checked. So `hidden` is every relation the role must not read plus
//     everything that reads one, through any mix of views and inheritance.
//     A relation granted earlier that has since become hidden loses the grant.
//   - View references come from the stored rule (`:relid N`): pg_depend has no
//     rows for pinned catalogs such as pg_authid.
//   - Temporary tables are not hidden: a query never reads another session's
//     temporary children, so they must not make the parent unreadable.
//   - Foreign tables are left out because reading one uses stored remote
//     credentials or server files, and `cron` because job commands can hold
//     secrets.
const queryRoleSetupSQL = `SET search_path = pg_catalog, pg_temp;
BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE;
SET LOCAL statement_timeout = '10s';
SET LOCAL lock_timeout = '2s';
DO $stacked$
DECLARE
  role_oid oid;
  problem text;
  hidden oid[];
  item record;
BEGIN
  IF current_setting('server_version_num')::int < 140000 THEN
    RAISE EXCEPTION 'queries need PostgreSQL 14 or newer, this server runs %', current_setting('server_version');
  END IF;
  IF current_setting('is_superuser') <> 'on' THEN
    RAISE EXCEPTION 'database user "%" is not a superuser, so it cannot set up the role', current_user;
  END IF;

  PERFORM pg_advisory_xact_lock(7310314892087464);

  SELECT oid INTO role_oid FROM pg_authid WHERE rolname = 'stacked_readonly';
  IF role_oid IS NULL THEN
    BEGIN
      CREATE ROLE stacked_readonly LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE
        NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5;
      ALTER ROLE stacked_readonly SET default_transaction_read_only = on;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN
      NULL;
    END;
    SELECT oid INTO STRICT role_oid FROM pg_authid WHERE rolname = 'stacked_readonly';
  END IF;

  SELECT concat_ws(', ',
    CASE WHEN NOT rolcanlogin THEN 'NOLOGIN' END,
    CASE WHEN NOT rolinherit THEN 'NOINHERIT' END,
    CASE WHEN rolsuper THEN 'SUPERUSER' END,
    CASE WHEN rolcreatedb THEN 'CREATEDB' END,
    CASE WHEN rolcreaterole THEN 'CREATEROLE' END,
    CASE WHEN rolreplication THEN 'REPLICATION' END,
    CASE WHEN rolbypassrls THEN 'BYPASSRLS' END,
    CASE WHEN rolpassword IS NOT NULL THEN 'a password' END,
    CASE WHEN rolvaliduntil IS NOT NULL THEN 'an expiry date' END,
    CASE WHEN rolconnlimit <> 5 THEN 'connection limit ' || rolconnlimit END,
    CASE WHEN (SELECT array_agg(s.setdatabase || ':' || array_to_string(s.setconfig, ','))
               FROM pg_db_role_setting s WHERE s.setrole = role_oid)
              IS DISTINCT FROM ARRAY['0:default_transaction_read_only=on']
         THEN 'different settings' END,
    CASE WHEN EXISTS (SELECT FROM pg_auth_members WHERE member = role_oid)
         THEN 'role memberships' END,
    CASE WHEN EXISTS (SELECT FROM pg_shdepend
                      WHERE refclassid = 'pg_authid'::regclass AND refobjid = role_oid AND deptype = 'o')
         THEN 'objects it owns' END,
    CASE WHEN EXISTS (SELECT FROM pg_shdepend d
                      WHERE d.refclassid = 'pg_authid'::regclass AND d.refobjid = role_oid AND d.deptype = 'a'
                        AND d.dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))
                        AND (d.classid = to_regclass('pg_parameter_acl')
                             OR (d.objid < 16384
                                 AND d.classid NOT IN ('pg_namespace'::regclass, 'pg_database'::regclass))))
         THEN 'privileges on system objects' END)
  INTO problem FROM pg_authid WHERE oid = role_oid;
  IF problem <> '' THEN
    RAISE EXCEPTION 'a role named stacked_readonly already exists but is not the one Stacked creates (it has: %); rename or drop it, then run the query again', problem;
  END IF;

  WITH RECURSIVE relation AS (
    SELECT c.oid, c.relkind, c.relpersistence, n.nspname,
           n.nspname ~ '^pg_' OR n.nspname = 'information_schema' AS is_system
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
  ), reads AS (
    SELECT r.ev_class AS reader, m[1]::oid AS source
    FROM pg_rewrite r
    JOIN relation v ON v.oid = r.ev_class AND v.relkind IN ('v', 'm') AND NOT v.is_system
    CROSS JOIN LATERAL regexp_matches(r.ev_action::text, ':relid ([0-9]+)', 'g') m
    UNION
    SELECT inhparent, inhrelid FROM pg_inherits
  ), hidden_relation AS (
    SELECT oid FROM relation
    WHERE relkind = 'f' OR nspname = 'cron'
       OR (is_system AND relpersistence <> 't' AND has_table_privilege(role_oid, oid, 'SELECT') IS NOT TRUE)
    UNION
    SELECT r.reader FROM reads r JOIN hidden_relation h ON h.oid = r.source
  )
  SELECT coalesce(array_agg(h.oid), '{}') INTO hidden
  FROM hidden_relation h JOIN relation r ON r.oid = h.oid WHERE NOT r.is_system;

  FOR item IN
    SELECT n.nspname, c.relname
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.oid = ANY (hidden)
      AND EXISTS (SELECT FROM aclexplode(c.relacl) a WHERE a.grantee = role_oid)
  LOOP
    EXECUTE format('REVOKE ALL ON TABLE %I.%I FROM stacked_readonly', item.nspname, item.relname);
  END LOOP;
  SELECT string_agg(c.oid::regclass::text, ', ') INTO problem
  FROM pg_class c
  WHERE c.oid = ANY (hidden)
    AND EXISTS (SELECT FROM aclexplode(c.relacl) a WHERE a.grantee = role_oid);
  IF problem <> '' THEN
    RAISE EXCEPTION 'could not revoke access of stacked_readonly to %', problem;
  END IF;

  FOR item IN
    SELECT nspname FROM pg_namespace
    WHERE nspname !~ '^pg_' AND nspname NOT IN ('information_schema', 'cron')
      AND NOT has_schema_privilege(role_oid, oid, 'USAGE')
  LOOP
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO stacked_readonly', item.nspname);
  END LOOP;

  FOR item IN
    SELECT n.nspname, c.relname, CASE c.relkind WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END AS kind
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S')
      AND n.nspname !~ '^pg_' AND n.nspname NOT IN ('information_schema', 'cron')
      AND c.oid <> ALL (hidden)
      AND CASE c.relkind WHEN 'S' THEN NOT has_sequence_privilege(role_oid, c.oid, 'SELECT')
                         ELSE NOT has_table_privilege(role_oid, c.oid, 'SELECT') END
  LOOP
    EXECUTE format('GRANT SELECT ON %s %I.%I TO stacked_readonly', item.kind, item.nspname, item.relname);
  END LOOP;
END
$stacked$;
COMMIT;
`
