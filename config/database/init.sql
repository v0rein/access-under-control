REVOKE ALL ON DATABASE ledger FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE ROLE service_a_reader NOLOGIN;
CREATE ROLE service_b_reader NOLOGIN;
CREATE ROLE bao_manager LOGIN CREATEROLE NOSUPERUSER NOINHERIT NOCREATEDB NOREPLICATION;
CREATE ROLE session_reaper NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT pg_signal_backend TO session_reaper;

GRANT CONNECT ON DATABASE ledger TO service_a_reader, service_b_reader, bao_manager;
GRANT service_a_reader TO bao_manager WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
GRANT service_b_reader TO bao_manager WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;

CREATE SCHEMA service_a;
CREATE SCHEMA service_b;
CREATE TABLE service_a.balances (id integer PRIMARY KEY, cents bigint NOT NULL CHECK (cents >= 0));
CREATE TABLE service_b.balances (id integer PRIMARY KEY, cents bigint NOT NULL CHECK (cents >= 0));
INSERT INTO service_a.balances VALUES (1, 125000);
INSERT INTO service_b.balances VALUES (1, 78000);
GRANT USAGE ON SCHEMA service_a TO service_a_reader;
GRANT USAGE ON SCHEMA service_b TO service_b_reader;
GRANT SELECT ON service_a.balances TO service_a_reader;
GRANT SELECT ON service_b.balances TO service_b_reader;

CREATE SCHEMA lab_admin;
REVOKE ALL ON SCHEMA lab_admin FROM PUBLIC;
GRANT USAGE ON SCHEMA lab_admin TO bao_manager, session_reaper;

CREATE FUNCTION lab_admin.terminate_login(target text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE terminated integer;
BEGIN
  IF target !~ '^lab_(service-a|service-b)_[A-Za-z0-9]{16}$' OR NOT EXISTS (
    SELECT 1 FROM pg_roles AS role
    JOIN pg_auth_members AS membership ON membership.roleid = role.oid
    JOIN pg_roles AS manager ON manager.oid = membership.member
    WHERE role.rolname = target AND NOT role.rolsuper
      AND manager.rolname = 'bao_manager' AND membership.admin_option
  ) THEN
    RAISE EXCEPTION 'outside managed credential scope' USING ERRCODE = '42501';
  END IF;
  SELECT count(*) FILTER (WHERE pg_terminate_backend(pid)) INTO terminated
    FROM pg_stat_activity WHERE usename = target AND pid <> pg_backend_pid();
  RETURN terminated;
END;
$$;
ALTER FUNCTION lab_admin.terminate_login(text) OWNER TO session_reaper;
REVOKE ALL ON FUNCTION lab_admin.terminate_login(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lab_admin.terminate_login(text) TO bao_manager;

-- The manager is a trusted credential issuer: ADMIN OPTION permits delegation,
-- while ordinary direct SELECT and unrestricted session signaling remain denied.
