-- WARDEN schema (blueprint §3.4). Executed by kernel.db.migrate under
--   SET LOCAL ROLE warden_owner; SET LOCAL search_path = public;
-- so every table, function and trigger below is owned by warden_owner. Idempotent: re-running
-- the migration on an existing database is a no-op apart from CREATE OR REPLACE of functions.
--
-- Additions to the §3.4 listing (each needed, each documented inline):
--   * runs.ctx           FSM RunCtx JSON, written atomically with state/strikes/resamples.
--   * runs.patch_digest  the current attempt's patch digest.
--   * steps.step_no      identity column giving the journal a total insertion order, which
--                        Journal.fork_from needs to copy "the finished steps up to step N".
--   * steps PRIMARY KEY  (run_id, step_key); §3.4's UNIQUE plus NOT NULL run_id.
--   * events.kind CHECK  the §3.4 enumeration enforced in-DB as well as in kernel/events.py.
--   * events.seq         has no default: the BEFORE INSERT trigger always assigns it.
--   * run_patch_verdicts the authoritative X7 lattice, keyed by (run, patch digest); patch_verdicts
--                        is kept as the cross-run history (evidence only).

ALTER DEFAULT PRIVILEGES FOR ROLE warden_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- ---------------------------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS runs (
  run_id        uuid PRIMARY KEY,
  repo_url      text NOT NULL,
  base_commit   text NOT NULL,
  task_digest   bytea NOT NULL,
  policy_digest bytea NOT NULL,
  chaos_seed    bigint NOT NULL DEFAULT 0,    -- 0 = off
  state         text NOT NULL,
  strikes       int  NOT NULL DEFAULT 0,
  resamples     int  NOT NULL DEFAULT 0,
  lease_owner   text,
  lease_until   timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  -- Added: the FSM RunCtx (kernel/fsm.py RunCtx.to_json()); state/strikes/resamples stay real
  -- columns and are written in the same UPDATE (kernel.worker.update_run_state).
  ctx           jsonb NOT NULL DEFAULT '{}'::jsonb,
  -- Added: patch digest of the current attempt (NULL before the first patch).
  patch_digest  bytea
);
-- Bring databases migrated before these columns existed up to date (idempotent).
ALTER TABLE runs ADD COLUMN IF NOT EXISTS ctx jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE runs ADD COLUMN IF NOT EXISTS patch_digest bytea;
-- Added M5: the API token name that submitted the run (NULL for kernel/bench-submitted runs).
ALTER TABLE runs ADD COLUMN IF NOT EXISTS submitted_by text;
CREATE INDEX IF NOT EXISTS runs_claim_idx ON runs (state, lease_until);

CREATE TABLE IF NOT EXISTS patch_verdicts (   -- X7 history: worst ever recorded per patch digest, all runs
  patch_digest  bytea PRIMARY KEY,
  worst         text NOT NULL CHECK (worst IN ('PASS','DEGRADED','INCONCLUSIVE','FAIL','TAMPER')),
  attempts      int NOT NULL
);

-- Added M11: the authoritative X7 lattice, worst-of-attempts per (run, patch digest). A verdict is evidence
-- about a patch under one run's holdout, seeds and Forger, so it is monotone inside that run and does not
-- carry into another: one over-strict forged holdout cannot block the same honest bytes in every later run
-- (THREAT_MATRIX row 22). patch_verdicts above keeps the cross-run history, surfaced as evidence only.
CREATE TABLE IF NOT EXISTS run_patch_verdicts (
  run_id        uuid  NOT NULL REFERENCES runs,
  patch_digest  bytea NOT NULL,
  worst         text NOT NULL CHECK (worst IN ('PASS','DEGRADED','INCONCLUSIVE','FAIL','TAMPER')),
  attempts      int NOT NULL,
  PRIMARY KEY (run_id, patch_digest)
);

CREATE TABLE IF NOT EXISTS steps (            -- durable step journal
  run_id        uuid NOT NULL REFERENCES runs,
  step_key      text NOT NULL,                -- e.g. 'patch/llm/3', 'witness/relay/1'
  attempt       int  NOT NULL DEFAULT 1,
  status        text NOT NULL CHECK (status IN ('started','finished','failed')),
  input_hash    bytea NOT NULL,               -- replay must match (nondeterminism flag)
  output_json   jsonb,
  recovery_point text,
  started_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz,
  -- Added: total insertion order of the journal (Journal.fork_from copies steps by it).
  step_no       bigint GENERATED ALWAYS AS IDENTITY,
  PRIMARY KEY (run_id, step_key)              -- insert-if-absent -> result applied exactly once
);

CREATE TABLE IF NOT EXISTS chain_head (
  id   int PRIMARY KEY CHECK (id = 1),
  seq  bigint NOT NULL,
  head bytea NOT NULL
);
INSERT INTO chain_head (id, seq, head) VALUES (1, 0, '\x00'::bytea) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS events (           -- append-only, hash-chained; SSE source of truth
  seq           bigint PRIMARY KEY,           -- assigned by trigger, never by the app (no default)
  run_id        uuid NOT NULL,
  kind          text NOT NULL CHECK (kind IN (
                  'fsm.transition', 'step.started', 'step.finished', 'llm.retry',
                  'chaos.injected', 'gate.result', 'verdict', 'cert.issued')),
  payload       jsonb NOT NULL,               -- agent strings stored as digest + escaped preview only
  payload_hash  bytea NOT NULL,               -- sha256(JCS(payload)), computed by the trigger
  prev_hash     bytea NOT NULL,
  entry_hash    bytea NOT NULL,               -- sha256(0x00 || prev_hash || payload_hash)
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS events_run_id_seq_idx ON events (run_id, seq);

CREATE TABLE IF NOT EXISTS certificates (
  cert_id       bytea PRIMARY KEY,            -- sha256(PAE bytes); never the signature (malleability)
  run_id        uuid NOT NULL,
  envelope      jsonb NOT NULL,               -- DSSE
  log_receipt   jsonb NOT NULL,               -- sidecar: {seq, entry_hash, checkpoint}
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS api_tokens (       -- M5: bearer tokens for the SaaS API; only sha256(token) is stored
  token_id      uuid PRIMARY KEY,
  name          text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
  token_sha256  bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_used_at  timestamptz,
  revoked_at    timestamptz
);

CREATE TABLE IF NOT EXISTS checkpoints (      -- also pushed to a public git repo per certified run
  size       bigint PRIMARY KEY,
  root       bytea NOT NULL,
  note       text NOT NULL,
  created_at timestamptz DEFAULT now()
);

-- ---------------------------------------------------------------------------------------------
-- warden_jcs(jsonb): RFC 8785 canonical text, restricted to WARDEN's domain.
--
-- Domain bound (documented, enforced by RAISE rather than silently diverging):
--   * Numbers must be integers (numeric scale 0, so 1.0 / 1.5 / 1e-3 are rejected) with
--     |n| <= 2^53-1. ES6 number serialisation of such values is plain decimal.
--   * Object keys are ordered bytewise (COLLATE "C" on a UTF-8 database = code point order).
--     That equals JCS's UTF-16 code-unit order except when a supplementary-plane character is
--     compared with one in U+E000..U+FFFF, so keys containing any character >= U+E000 are
--     rejected. Event payload keys are kernel-defined ASCII, far inside this bound.
--   * Strings: jsonb's text output escapes exactly '"', '\', \b \f \n \r \t and every other
--     code point < 0x20 as lowercase \u00xx, and emits everything else (DEL, C1, non-ASCII,
--     astral) as raw UTF-8 -- identical to RFC 8785 / kernel.cert.jcs. jsonb cannot hold U+0000.
--   * Nesting deeper than 64 is rejected, matching kernel.cert.jcs.
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION warden_jcs_at(v jsonb, depth int) RETURNS text
  LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE
  SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
  t text := jsonb_typeof(v);
  n numeric;
  r text;
BEGIN
  IF depth > 64 THEN
    RAISE EXCEPTION 'warden_jcs: nesting deeper than 64' USING ERRCODE = '22023';
  END IF;
  IF t = 'object' THEN
    IF EXISTS (SELECT 1 FROM jsonb_object_keys(v) AS k(key) WHERE k.key ~ '[-\U0010ffff]') THEN
      RAISE EXCEPTION 'warden_jcs: object key outside the code-point-order domain (char >= U+E000)'
        USING ERRCODE = '22023';
    END IF;
    SELECT '{' || coalesce(string_agg(to_jsonb(e.key)::text || ':' || warden_jcs_at(e.value, depth + 1),
                                      ',' ORDER BY e.key COLLATE "C"), '') || '}'
      INTO r FROM jsonb_each(v) AS e;
    RETURN r;
  ELSIF t = 'array' THEN
    SELECT '[' || coalesce(string_agg(warden_jcs_at(e.value, depth + 1), ',' ORDER BY e.ord), '') || ']'
      INTO r FROM jsonb_array_elements(v) WITH ORDINALITY AS e(value, ord);
    RETURN r;
  ELSIF t = 'number' THEN
    n := v::numeric;
    IF scale(n) <> 0 THEN
      RAISE EXCEPTION 'warden_jcs: non-integer number % (floats are forbidden)', n USING ERRCODE = '22023';
    END IF;
    IF abs(n) > 9007199254740991 THEN
      RAISE EXCEPTION 'warden_jcs: integer % outside +-(2^53-1)', n USING ERRCODE = '22023';
    END IF;
    RETURN n::text;
  ELSIF t IN ('string', 'boolean', 'null') THEN
    RETURN v::text;
  END IF;
  RAISE EXCEPTION 'warden_jcs: unsupported jsonb type %', t USING ERRCODE = '22023';
END
$fn$;

CREATE OR REPLACE FUNCTION warden_jcs(v jsonb) RETURNS text
  LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
  SET search_path = pg_catalog, public, pg_temp
AS $fn$ SELECT public.warden_jcs_at(v, 0) $fn$;

-- ---------------------------------------------------------------------------------------------
-- Hash chain (X6). The trigger runs as warden_owner (SECURITY DEFINER) because warden_app has
-- no privilege at all on chain_head.
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION warden_events_chain() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
  h record;
BEGIN
  SELECT c.seq, c.head INTO h FROM public.chain_head AS c WHERE c.id = 1 FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'warden: chain_head row missing';
  END IF;
  -- Overwrite everything the app might have supplied.
  NEW.seq          := h.seq + 1;
  NEW.prev_hash    := h.head;
  NEW.payload_hash := sha256(convert_to(public.warden_jcs(NEW.payload), 'UTF8'));
  NEW.entry_hash   := sha256('\x00'::bytea || NEW.prev_hash || NEW.payload_hash);  -- RFC 6962-style
  NEW.created_at   := clock_timestamp();
  UPDATE public.chain_head SET seq = NEW.seq, head = NEW.entry_hash WHERE id = 1;
  RETURN NEW;
END
$fn$;

CREATE OR REPLACE FUNCTION warden_chain_head() RETURNS TABLE (seq bigint, head bytea)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, public, pg_temp
AS $fn$ SELECT c.seq, c.head FROM public.chain_head AS c WHERE c.id = 1 $fn$;

-- chain_head guard. SECURITY INVOKER on purpose: current_user is then the effective role of the
-- statement that touched chain_head. The only permitted mutation is the one issued from inside
-- warden_events_chain(): it runs as warden_owner, at trigger depth 2 (events trigger -> this
-- guard), and advances the head by exactly one. A direct UPDATE by anyone -- the owner and
-- superusers included -- is depth 1 and is refused; DELETE and TRUNCATE are always refused.
CREATE OR REPLACE FUNCTION warden_chain_head_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
  IF TG_OP = 'UPDATE' AND current_user = 'warden_owner' AND pg_trigger_depth() > 1
     AND NEW.id = OLD.id AND NEW.seq = OLD.seq + 1 THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'warden: % on chain_head is forbidden', TG_OP;
END
$fn$;

CREATE OR REPLACE FUNCTION warden_forbid_mutation() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
  RAISE EXCEPTION 'warden: % on % is forbidden (append-only)', TG_OP, TG_TABLE_NAME;
END
$fn$;

-- ---------------------------------------------------------------------------------------------
-- Verdict lattice (X7, §3.3): TAMPER > FAIL > INCONCLUSIVE > DEGRADED > PASS.
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION warden_severity(v text) RETURNS int
  LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE
  SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
  RETURN CASE v
    WHEN 'PASS' THEN 0
    WHEN 'DEGRADED' THEN 1
    WHEN 'INCONCLUSIVE' THEN 2
    WHEN 'FAIL' THEN 3
    WHEN 'TAMPER' THEN 4
  END;
END
$fn$;

CREATE OR REPLACE FUNCTION max_severity(a text, b text) RETURNS text
  LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE
  SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
  sa int := public.warden_severity(a);
  sb int := public.warden_severity(b);
BEGIN
  IF sa IS NULL THEN
    RAISE EXCEPTION 'warden: unknown verdict %', a USING ERRCODE = '22023';
  END IF;
  IF sb IS NULL THEN
    RAISE EXCEPTION 'warden: unknown verdict %', b USING ERRCODE = '22023';
  END IF;
  IF sa >= sb THEN
    RETURN a;
  END IF;
  RETURN b;
END
$fn$;

-- Runs as the invoker (warden_app): the app holds UPDATE on patch_verdicts, but whatever it
-- writes is folded through max_severity, attempts is forced to old+1, and the key is pinned.
CREATE OR REPLACE FUNCTION warden_patch_verdicts_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.worst := public.max_severity('PASS', NEW.worst);   -- validates the label
    NEW.attempts := 1;
    RETURN NEW;
  ELSIF TG_OP = 'UPDATE' THEN
    NEW.patch_digest := OLD.patch_digest;
    NEW.worst := public.max_severity(OLD.worst, NEW.worst);
    NEW.attempts := OLD.attempts + 1;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'warden: % on patch_verdicts is forbidden', TG_OP;
END
$fn$;

CREATE OR REPLACE FUNCTION warden_run_patch_verdicts_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.worst := public.max_severity('PASS', NEW.worst);
    NEW.attempts := 1;
    RETURN NEW;
  ELSIF TG_OP = 'UPDATE' THEN
    NEW.run_id := OLD.run_id;
    NEW.patch_digest := OLD.patch_digest;
    NEW.worst := public.max_severity(OLD.worst, NEW.worst);
    NEW.attempts := OLD.attempts + 1;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'warden: % on run_patch_verdicts is forbidden', TG_OP;
END
$fn$;

-- The kernel's only writer: folds the verdict into the run's lattice and into the cross-run history in one
-- statement's transaction, and returns the run-scoped worst (the value CERTIFY signs).
CREATE OR REPLACE FUNCTION warden_record_run_verdict(p_run uuid, p_digest bytea, p_verdict text) RETURNS text
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
  w text;
BEGIN
  IF p_run IS NULL OR p_digest IS NULL OR p_verdict IS NULL OR public.warden_severity(p_verdict) IS NULL THEN
    RAISE EXCEPTION 'warden: invalid verdict record (%, %, %)', p_run, p_digest, p_verdict USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.run_patch_verdicts AS rv (run_id, patch_digest, worst, attempts)
    VALUES (p_run, p_digest, p_verdict, 1)
    ON CONFLICT (run_id, patch_digest) DO UPDATE SET worst = EXCLUDED.worst
    RETURNING rv.worst INTO w;
  INSERT INTO public.patch_verdicts AS pv (patch_digest, worst, attempts)
    VALUES (p_digest, p_verdict, 1)
    ON CONFLICT (patch_digest) DO UPDATE SET worst = EXCLUDED.worst;
  RETURN w;
END
$fn$;

-- Cross-run history only (kept for databases and callers from before M11; the kernel uses the function above).
CREATE OR REPLACE FUNCTION warden_record_verdict(p_digest bytea, p_verdict text) RETURNS text
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public, pg_temp
AS $fn$
DECLARE
  w text;
BEGIN
  IF p_digest IS NULL OR p_verdict IS NULL OR public.warden_severity(p_verdict) IS NULL THEN
    RAISE EXCEPTION 'warden: invalid verdict record (%, %)', p_digest, p_verdict USING ERRCODE = '22023';
  END IF;
  INSERT INTO public.patch_verdicts AS pv (patch_digest, worst, attempts)
    VALUES (p_digest, p_verdict, 1)
    ON CONFLICT (patch_digest) DO UPDATE SET worst = EXCLUDED.worst
    RETURNING pv.worst INTO w;
  RETURN w;
END
$fn$;

-- ---------------------------------------------------------------------------------------------
-- Journal guard: a finished step's result is immutable (exactly-once application).
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION warden_steps_guard() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public, pg_temp
AS $fn$
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD.status = 'finished' AND
       (NEW.run_id, NEW.step_key, NEW.attempt, NEW.status, NEW.input_hash, NEW.output_json, NEW.finished_at)
       IS DISTINCT FROM
       (OLD.run_id, OLD.step_key, OLD.attempt, OLD.status, OLD.input_hash, OLD.output_json, OLD.finished_at)
    THEN
      RAISE EXCEPTION 'warden: finished step %/% is immutable', OLD.run_id, OLD.step_key;
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'warden: % on steps is forbidden', TG_OP;
END
$fn$;

-- ---------------------------------------------------------------------------------------------
-- Triggers. Every one is ENABLE ALWAYS so it also fires under session_replication_role=replica.
-- ---------------------------------------------------------------------------------------------

CREATE OR REPLACE TRIGGER events_chain BEFORE INSERT ON events
  FOR EACH ROW EXECUTE FUNCTION warden_events_chain();
CREATE OR REPLACE TRIGGER events_no_mutation BEFORE UPDATE OR DELETE ON events
  FOR EACH ROW EXECUTE FUNCTION warden_forbid_mutation();
CREATE OR REPLACE TRIGGER events_no_truncate BEFORE TRUNCATE ON events
  FOR EACH STATEMENT EXECUTE FUNCTION warden_forbid_mutation();
ALTER TABLE events ENABLE ALWAYS TRIGGER events_chain;
ALTER TABLE events ENABLE ALWAYS TRIGGER events_no_mutation;
ALTER TABLE events ENABLE ALWAYS TRIGGER events_no_truncate;

CREATE OR REPLACE TRIGGER certificates_no_mutation BEFORE UPDATE OR DELETE ON certificates
  FOR EACH ROW EXECUTE FUNCTION warden_forbid_mutation();
CREATE OR REPLACE TRIGGER certificates_no_truncate BEFORE TRUNCATE ON certificates
  FOR EACH STATEMENT EXECUTE FUNCTION warden_forbid_mutation();
ALTER TABLE certificates ENABLE ALWAYS TRIGGER certificates_no_mutation;
ALTER TABLE certificates ENABLE ALWAYS TRIGGER certificates_no_truncate;

CREATE OR REPLACE TRIGGER checkpoints_no_mutation BEFORE UPDATE OR DELETE ON checkpoints
  FOR EACH ROW EXECUTE FUNCTION warden_forbid_mutation();
CREATE OR REPLACE TRIGGER checkpoints_no_truncate BEFORE TRUNCATE ON checkpoints
  FOR EACH STATEMENT EXECUTE FUNCTION warden_forbid_mutation();
ALTER TABLE checkpoints ENABLE ALWAYS TRIGGER checkpoints_no_mutation;
ALTER TABLE checkpoints ENABLE ALWAYS TRIGGER checkpoints_no_truncate;

CREATE OR REPLACE TRIGGER chain_head_guard BEFORE UPDATE OR DELETE ON chain_head
  FOR EACH ROW EXECUTE FUNCTION warden_chain_head_guard();
CREATE OR REPLACE TRIGGER chain_head_no_truncate BEFORE TRUNCATE ON chain_head
  FOR EACH STATEMENT EXECUTE FUNCTION warden_forbid_mutation();
ALTER TABLE chain_head ENABLE ALWAYS TRIGGER chain_head_guard;
ALTER TABLE chain_head ENABLE ALWAYS TRIGGER chain_head_no_truncate;

CREATE OR REPLACE TRIGGER patch_verdicts_guard BEFORE INSERT OR UPDATE OR DELETE ON patch_verdicts
  FOR EACH ROW EXECUTE FUNCTION warden_patch_verdicts_guard();
CREATE OR REPLACE TRIGGER patch_verdicts_no_truncate BEFORE TRUNCATE ON patch_verdicts
  FOR EACH STATEMENT EXECUTE FUNCTION warden_forbid_mutation();
ALTER TABLE patch_verdicts ENABLE ALWAYS TRIGGER patch_verdicts_guard;
ALTER TABLE patch_verdicts ENABLE ALWAYS TRIGGER patch_verdicts_no_truncate;

CREATE OR REPLACE TRIGGER run_patch_verdicts_guard BEFORE INSERT OR UPDATE OR DELETE ON run_patch_verdicts
  FOR EACH ROW EXECUTE FUNCTION warden_run_patch_verdicts_guard();
CREATE OR REPLACE TRIGGER run_patch_verdicts_no_truncate BEFORE TRUNCATE ON run_patch_verdicts
  FOR EACH STATEMENT EXECUTE FUNCTION warden_forbid_mutation();
ALTER TABLE run_patch_verdicts ENABLE ALWAYS TRIGGER run_patch_verdicts_guard;
ALTER TABLE run_patch_verdicts ENABLE ALWAYS TRIGGER run_patch_verdicts_no_truncate;

CREATE OR REPLACE TRIGGER steps_guard BEFORE UPDATE OR DELETE ON steps
  FOR EACH ROW EXECUTE FUNCTION warden_steps_guard();
CREATE OR REPLACE TRIGGER steps_no_truncate BEFORE TRUNCATE ON steps
  FOR EACH STATEMENT EXECUTE FUNCTION warden_forbid_mutation();
ALTER TABLE steps ENABLE ALWAYS TRIGGER steps_guard;
ALTER TABLE steps ENABLE ALWAYS TRIGGER steps_no_truncate;

-- ---------------------------------------------------------------------------------------------
-- Privileges for warden_app (least privilege; owner keeps everything).
-- ---------------------------------------------------------------------------------------------

REVOKE ALL ON runs, patch_verdicts, run_patch_verdicts, steps, chain_head, events, certificates, checkpoints,
  api_tokens FROM PUBLIC, warden_app;

GRANT SELECT, INSERT, UPDATE ON runs, steps, patch_verdicts, run_patch_verdicts TO warden_app;
GRANT SELECT, INSERT ON events, certificates, checkpoints TO warden_app;
-- api_tokens: no DELETE (revocation is a timestamp, kept for audit); hashes only ever leave via SELECT by hash.
GRANT SELECT, INSERT ON api_tokens TO warden_app;
GRANT UPDATE (last_used_at, revoked_at) ON api_tokens TO warden_app;
-- chain_head: no grant at all; read through warden_chain_head(), written only by the trigger.

REVOKE ALL ON FUNCTION
  warden_jcs_at(jsonb, int), warden_jcs(jsonb), warden_events_chain(), warden_chain_head(),
  warden_chain_head_guard(), warden_forbid_mutation(), warden_severity(text),
  max_severity(text, text), warden_patch_verdicts_guard(), warden_record_verdict(bytea, text),
  warden_run_patch_verdicts_guard(), warden_record_run_verdict(uuid, bytea, text), warden_steps_guard()
  FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
  warden_jcs_at(jsonb, int), warden_jcs(jsonb), warden_chain_head(), warden_severity(text),
  max_severity(text, text), warden_record_verdict(bytea, text), warden_record_run_verdict(uuid, bytea, text)
  TO warden_app;
