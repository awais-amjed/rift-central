-- ============================================================
-- Rift central — 031: deleted DMs are logged, so a device that keeps a
-- searchable copy can follow them
-- ============================================================
-- Message search runs on each device, over text it has decrypted and keeps in
-- an encrypted index (the app's `docs/message-search/DESIGN.md`, *Keeping it
-- true*). A delete removed the row and left no trace, so a device that was
-- away when the sender took a message back could not learn of it. This adds:
--
--   * `dm_tombstones`, written by a trigger on `dm_messages`: which message of
--     which pair went, and when. Both people's ids are kept, so the pair can
--     still be checked after one account is gone. Not written for the
--     per-conversation cap in `send_dm` or for the nightly 30-day retention
--     (both under `rift.quiet_deletes`, which the retention job now sets too,
--     from `dm_retention`), or for an account's messages going with the
--     account. The devices in a conversation may keep what those removed.
--     Swept after 90 days.
--   * `dm_changes_since`: the deletes since a time in the caller's own
--     conversations, a page at a time, each conversation's oldest surviving
--     id, and the time to ask from next. Stale for a first ask or one older
--     than the log, and the device then rechecks with `dm_ids_present`.
--
-- A deleted account's id stays in the log beside the other person's for up to
-- the 90 days, past the night `prune_deleted_peers` takes it from everything
-- else: the other device still has to learn what that person took back
-- before they went. Only the two people in a conversation can read it.
--   * `dm_edited_since`: rows edited since a time, under `dm_messages_select`.

-- ── The log ─────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS dm_tombstones (
  id         BIGSERIAL   PRIMARY KEY,
  dm_low     UUID        NOT NULL,
  dm_high    UUID        NOT NULL,
  message_id BIGINT      NOT NULL,
  deleted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (dm_low < dm_high)
);

-- No foreign keys: a tombstone outlives its people on purpose, for as long as
-- the sweep lets it.
CREATE INDEX IF NOT EXISTS idx_dm_tombstones_low  ON dm_tombstones (dm_low, deleted_at);
CREATE INDEX IF NOT EXISTS idx_dm_tombstones_high ON dm_tombstones (dm_high, deleted_at);
CREATE INDEX IF NOT EXISTS idx_dm_tombstones_deleted ON dm_tombstones (deleted_at);

COMMENT ON TABLE dm_tombstones IS
  'DMs their sender deleted, for the two devices to drop from their search '
  'index. Read only through dm_changes_since; swept after 90 days.';

CREATE OR REPLACE FUNCTION log_deleted_dms() RETURNS TRIGGER
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF current_setting('rift.quiet_deletes', true) = 'on' THEN
    RETURN NULL;
  END IF;
  INSERT INTO dm_tombstones (dm_low, dm_high, message_id)
  SELECT LEAST(g.sender_id, g.recipient_id), GREATEST(g.sender_id, g.recipient_id), g.id
    FROM gone g
   WHERE EXISTS (SELECT 1 FROM users u WHERE u.id = g.sender_id)
     AND EXISTS (SELECT 1 FROM users u WHERE u.id = g.recipient_id);
  RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS dm_messages_log_deleted ON dm_messages;
CREATE TRIGGER dm_messages_log_deleted AFTER DELETE ON dm_messages
  REFERENCING OLD TABLE AS gone
  FOR EACH STATEMENT EXECUTE FUNCTION log_deleted_dms();

-- ── Retention, quietly ──────────────────────────────────────
-- 006's nightly delete, now a function that says it is retention, so it is
-- not logged as anybody taking a message back.

CREATE OR REPLACE FUNCTION dm_retention() RETURNS VOID
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  PERFORM set_config('rift.quiet_deletes', 'on', true);
  DELETE FROM dm_messages WHERE created_at < now() - interval '30 days';
  PERFORM set_config('rift.quiet_deletes', 'off', true);
END $$;

SELECT cron.unschedule('central-dm-retention')
  WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'central-dm-retention');
SELECT cron.schedule('central-dm-retention', '17 3 * * *', $$SELECT dm_retention()$$);

CREATE OR REPLACE FUNCTION sweep_dm_tombstones() RETURNS VOID
  LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  DELETE FROM dm_tombstones WHERE deleted_at < now() - interval '90 days';
$$;

SELECT cron.unschedule('central-tombstone-sweep')
  WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'central-tombstone-sweep');
SELECT cron.schedule('central-tombstone-sweep', '41 4 * * *', $$SELECT sweep_dm_tombstones()$$);

-- ── Edits ───────────────────────────────────────────────────

CREATE INDEX IF NOT EXISTS idx_dm_messages_edited ON dm_messages (edited_at, id)
  WHERE edited_at IS NOT NULL;

-- ── What changed since ──────────────────────────────────────
-- As a server's `message_changes_since`: the next time to ask from is a few
-- minutes back, so a delete committed during this read is still ahead of it.

CREATE OR REPLACE FUNCTION dm_changes_since(
  p_since TIMESTAMPTZ,
  p_after BIGINT  DEFAULT 0,
  p_limit INTEGER DEFAULT 5000
) RETURNS JSONB
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE
  c_page    CONSTANT INTEGER := LEAST(GREATEST(COALESCE(p_limit, 5000), 1), 5000);
  v_me      UUID := auth.uid();
  v_stale   BOOLEAN := p_since IS NULL OR p_since < now() - interval '90 days';
  v_deleted JSONB := '[]'::jsonb;
  v_last    BIGINT := COALESCE(p_after, 0);
  v_more    BOOLEAN := false;
  v_oldest  JSONB := '[]'::jsonb;
BEGIN
  IF v_me IS NULL THEN
    RAISE EXCEPTION 'not_authenticated' USING ERRCODE = 'insufficient_privilege';
  END IF;

  IF NOT v_stale THEN
    WITH page AS (
      SELECT t.id, t.dm_low, t.dm_high, t.message_id
        FROM dm_tombstones t
       WHERE t.deleted_at >= p_since
         AND t.id > COALESCE(p_after, 0)
         AND (t.dm_low = v_me OR t.dm_high = v_me)
       ORDER BY t.id
       LIMIT c_page + 1
    )
    SELECT COALESCE(jsonb_agg(jsonb_build_object(
             'peer_id', CASE WHEN p.dm_low = v_me THEN p.dm_high ELSE p.dm_low END,
             'id', p.message_id) ORDER BY p.id) FILTER (WHERE p.n <= c_page), '[]'::jsonb),
           COALESCE(max(p.id) FILTER (WHERE p.n <= c_page), COALESCE(p_after, 0)),
           count(*) > c_page
      INTO v_deleted, v_last, v_more
      FROM (SELECT page.*, row_number() OVER (ORDER BY page.id) AS n FROM page) p;
  END IF;

  -- At most 500 a conversation (`send_dm`'s cap), so a scan is small.
  IF COALESCE(p_after, 0) = 0 THEN
    SELECT COALESCE(jsonb_agg(jsonb_build_object('peer_id', d.peer, 'id', d.min_id)), '[]'::jsonb)
      INTO v_oldest
      FROM (SELECT CASE WHEN dm.sender_id = v_me THEN dm.recipient_id ELSE dm.sender_id END AS peer,
                   min(dm.id) AS min_id
              FROM dm_messages dm
             WHERE dm.sender_id = v_me OR dm.recipient_id = v_me
             GROUP BY 1) d;
  END IF;

  RETURN jsonb_build_object(
    'now',     now() - interval '5 minutes',
    'stale',   v_stale,
    'deleted', v_deleted,
    'more',    v_more,
    'last',    v_last,
    'oldest',  v_oldest);
END $$;

-- Rows edited since a time, oldest edit first, paged by (edited_at, id).
-- `p_since` is `dm_changes_since`'s `now`. The arguments are compared bare,
-- so the comparison is an index condition ahead of the policy.
CREATE OR REPLACE FUNCTION dm_edited_since(
  p_since    TIMESTAMPTZ,
  p_after_id BIGINT  DEFAULT 0,
  p_limit    INTEGER DEFAULT 500
) RETURNS SETOF dm_messages
  LANGUAGE sql STABLE SECURITY INVOKER SET search_path = public AS $$
  SELECT d.* FROM dm_messages d
   WHERE d.edited_at IS NOT NULL
     AND (d.edited_at, d.id) > (p_since, p_after_id)
   ORDER BY d.edited_at, d.id
   LIMIT LEAST(GREATEST(COALESCE(p_limit, 500), 1), 1000);
$$;

-- Which of up to 5000 ids still exist in the caller's conversation with
-- p_peer. Ids, not a range: one sequence numbers every conversation's rows.
CREATE OR REPLACE FUNCTION dm_ids_present(p_peer UUID, p_ids BIGINT[])
  RETURNS BIGINT[]
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_me UUID := auth.uid();
BEGIN
  IF p_peer IS NULL OR p_ids IS NULL OR cardinality(p_ids) > 5000 THEN
    RAISE EXCEPTION 'a peer and at most 5000 ids'
      USING ERRCODE = 'invalid_parameter_value';
  END IF;
  IF v_me IS NULL THEN
    RAISE EXCEPTION 'not_authenticated' USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN COALESCE((SELECT array_agg(d.id ORDER BY d.id) FROM dm_messages d
                    WHERE d.id = ANY (p_ids)
                      AND LEAST(d.sender_id, d.recipient_id) = LEAST(v_me, p_peer)
                      AND GREATEST(d.sender_id, d.recipient_id) = GREATEST(v_me, p_peer)),
                  '{}'::bigint[]);
END $$;

-- ── Grants ──────────────────────────────────────────────────

REVOKE ALL ON dm_tombstones FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE dm_tombstones_id_seq FROM PUBLIC, anon, authenticated;
ALTER TABLE dm_tombstones ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON FUNCTION log_deleted_dms() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION dm_retention() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION sweep_dm_tombstones() FROM PUBLIC, anon, authenticated;

REVOKE ALL ON FUNCTION dm_changes_since(TIMESTAMPTZ, BIGINT, INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION dm_changes_since(TIMESTAMPTZ, BIGINT, INTEGER) TO authenticated;
REVOKE ALL ON FUNCTION dm_edited_since(TIMESTAMPTZ, BIGINT, INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION dm_edited_since(TIMESTAMPTZ, BIGINT, INTEGER) TO authenticated;
REVOKE ALL ON FUNCTION dm_ids_present(UUID, BIGINT[]) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION dm_ids_present(UUID, BIGINT[]) TO authenticated;
