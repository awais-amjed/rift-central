-- ============================================================
-- Rift central — 032: search your own friends by handle
-- ============================================================
-- The Rift DMs page lets you find a friend to message by typing part of their
-- handle. The friends tab pages 30 at a time (`friend_bucket`), so filtering
-- on the device only finds the friends already loaded; this asks central.
--
--   * `search_friends`: the caller's accepted friends whose handle contains the
--     text, keyset-paged on the handle exactly like `friend_bucket`, and the
--     same row shape, so a hit opens a conversation the way a tab row does.
--
-- It never looks past the caller's own accepted friends: not a request either
-- way, not a stranger. Searching cannot be used to learn who has an account,
-- which is why adding someone still takes their exact handle.
--
-- The text is matched with `strpos`, not LIKE, so `_` and `%` are plain
-- characters: `_` is a letter of a handle. A leading `@` and surrounding
-- spaces are dropped and the rest lowered, as handles are stored lowercase.

CREATE OR REPLACE FUNCTION search_friends(
  p_query  TEXT,
  p_after  TEXT    DEFAULT NULL,
  p_limit  INTEGER DEFAULT 30
) RETURNS JSONB
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public AS $$
DECLARE
  v_me    UUID    := auth.uid();
  v_limit INTEGER := LEAST(GREATEST(COALESCE(p_limit, 30), 1), 100);
  v_q     TEXT    := lower(ltrim(btrim(COALESCE(p_query, '')), '@'));
  v_rows  JSONB;
  v_n     INTEGER;
BEGIN
  IF v_me IS NULL THEN RAISE EXCEPTION 'not_authenticated'; END IF;
  -- Nothing typed lists nobody; the friends tab is how to see them all. A
  -- handle is at most 20 characters, so longer text can match nothing.
  IF v_q = '' OR length(v_q) > 20 THEN
    RETURN jsonb_build_object('rows', '[]'::jsonb, 'has_more', false);
  END IF;

  SELECT jsonb_agg(row ORDER BY handle), count(*) INTO v_rows, v_n
    FROM (
      SELECT u.handle,
             jsonb_build_object(
               'id', u.id, 'handle', u.handle,
               'chat_public_key', u.chat_public_key,
               'signing_public_key', u.signing_public_key,
               'since', f.updated_at) AS row
        FROM friendships f
        JOIN users u
          ON u.id = CASE WHEN f.low_id = v_me THEN f.high_id ELSE f.low_id END
       WHERE v_me IN (f.low_id, f.high_id)
         AND f.status = 'accepted'
         AND strpos(u.handle, v_q) > 0
         AND (p_after IS NULL OR u.handle > p_after)
       ORDER BY u.handle
       LIMIT v_limit + 1) capped;

  RETURN jsonb_build_object(
    -- The spare row proves there is another page; it is not part of this one.
    'rows', COALESCE(
      CASE WHEN v_n > v_limit
           THEN (SELECT jsonb_agg(e) FROM (
                   SELECT e FROM jsonb_array_elements(v_rows) e LIMIT v_limit) t)
           ELSE v_rows END, '[]'::jsonb),
    'has_more', COALESCE(v_n, 0) > v_limit);
END; $$;

COMMENT ON FUNCTION search_friends(TEXT, TEXT, INTEGER) IS
  'The caller''s accepted friends whose handle contains p_query (a leading @ '
  'and case ignored, matched literally), keyset-paged on the handle via '
  'p_after. The same rows as friend_bucket(''friends''), never anyone else.';

REVOKE ALL ON FUNCTION search_friends(TEXT, TEXT, INTEGER) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION search_friends(TEXT, TEXT, INTEGER) TO authenticated;
