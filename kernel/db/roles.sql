-- WARDEN roles and database-level privileges (blueprint §3.4). Executed by kernel.db.migrate as
-- the ADMIN role, in the same transaction as schema.sql.
--
-- Roles are cluster-global, so every statement here is idempotent and tolerates a concurrent
-- migration into another database of the same cluster (duplicate_object / unique_violation are
-- swallowed only around CREATE ROLE).
--
-- warden_app's password is NOT set here: migrate.py issues
--   ALTER ROLE warden_app WITH LOGIN PASSWORD <sql.Literal(pw)>
-- right after this file, so the secret never passes through psql variable interpolation or a
-- dollar-quoted DO body.

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'warden_owner') THEN
    BEGIN
      CREATE ROLE warden_owner NOLOGIN;   -- owns every table/function/trigger; never used by the app
    EXCEPTION WHEN duplicate_object OR unique_violation THEN
      NULL;
    END;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'warden_app') THEN
    BEGIN
      CREATE ROLE warden_app LOGIN;       -- the kernel's only DSN
    EXCEPTION WHEN duplicate_object OR unique_violation THEN
      NULL;
    END;
  END IF;

  -- X7: the app must never be able to act as the owner.
  IF pg_catalog.pg_has_role('warden_app', 'warden_owner', 'MEMBER') THEN
    RAISE EXCEPTION 'warden_app is a member of warden_owner; refusing to migrate';
  END IF;
  IF (SELECT rolsuper OR rolbypassrls FROM pg_catalog.pg_roles WHERE rolname = 'warden_app') THEN
    RAISE EXCEPTION 'warden_app is SUPERUSER or BYPASSRLS; refusing to migrate';
  END IF;

  -- The migrating admin needs to SET ROLE warden_owner so that schema.sql objects are owned by it.
  -- (A superuser already passes pg_has_role, so nothing is granted in that case.)
  IF NOT pg_catalog.pg_has_role(current_user, 'warden_owner', 'SET') THEN
    EXECUTE format('GRANT warden_owner TO %I', current_user);
  END IF;

  EXECUTE format('GRANT CONNECT ON DATABASE %I TO warden_app', current_database());
END
$roles$;

-- Nobody but the owner may create objects in public (closes search_path hijacking of the
-- SECURITY DEFINER functions, which also pin their own search_path).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO warden_owner;
GRANT USAGE ON SCHEMA public TO warden_app;
