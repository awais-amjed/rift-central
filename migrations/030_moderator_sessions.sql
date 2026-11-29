-- ============================================================
-- Rift central — 030: moderator sessions end, and see what they close
-- ============================================================
-- From the Nov 29 review of the admin site (rift-admin).
--
-- 1. A moderator session never ended on central. The site keeps its session
--    in sessionStorage and signs out after 30 idle minutes, but the browser
--    brings sessionStorage back with a restored tab, and the idle clock
--    started again with it. Central kept the session at `aal2` for as long as
--    it was refreshed. So `is_central_admin()` now also asks how long ago the
--    session's code was checked: the `totp` entry in the token's `amr` claim
--    carries that time, and it stays the same across refreshes (checked on a
--    local stack Nov 29: refreshed tokens kept it, entering a code again moved
--    it). Twelve hours after the code, central refuses every moderation call,
--    whatever the browser kept. No Rift account is touched: none is a
--    moderator.
--
-- 2. A moderator made by `add_admin.sh` who never set up an authenticator
--    had one factor. Whoever got an `aal1` session for it (the password, or
--    the account's mailbox through Auth's recovery and sign-in links) could
--    enrol an authenticator of their own. `central_admins.enrol_by` now gives
--    a new moderator a day: an account with no authenticator set up by then
--    is no moderator, and `add_admin.sh` makes it again. Moderators that
--    exist with an authenticator are left alone; any without one get a day
--    from now.
--
-- 3. "Keep it up" closed every open report on a listing, including any filed
--    after the moderator's page loaded, or a reporter's re-report (which
--    replaces the reason, details and snapshot in place). It now closes only
--    the reports the moderator was shown, as they were shown.
--
-- 4. A report's snapshot names the icon the listing had, which is the part
--    most likely to be the problem; once the owner swapped it, the nightly
--    sweep deleted the old one, so the moderator could not see what was
--    reported. The sweep now keeps an icon an open report names.
-- ============================================================

-- ---------- 1. a session lasts twelve hours from its code ----------

CREATE OR REPLACE FUNCTION moderator_code_hours() RETURNS INTEGER
  LANGUAGE sql IMMUTABLE AS $$ SELECT 12 $$;

-- Whether the caller's token carries a code checked within the hours above.
-- GoTrue signs the token, so its `amr` is what Auth recorded; the shape is
-- still checked, since a malformed one must read as "no", not raise.
CREATE OR REPLACE FUNCTION moderator_code_fresh() RETURNS BOOLEAN
  LANGUAGE sql STABLE SET search_path = public AS $$
  SELECT EXISTS (
    SELECT 1
      FROM jsonb_array_elements(
             CASE WHEN jsonb_typeof(auth.jwt() -> 'amr') = 'array'
                  THEN auth.jwt() -> 'amr' ELSE '[]'::jsonb END) e
     WHERE jsonb_typeof(e) = 'object'
       AND e ->> 'method' = 'totp'
       AND jsonb_typeof(e -> 'timestamp') = 'number'
       AND to_timestamp((e ->> 'timestamp')::double precision)
             > now() - make_interval(hours => moderator_code_hours()))
$$;

-- ---------- 2. an authenticator within a day ----------

-- Filled as `now() + 1 day` for each row that exists, which is what an
-- existing moderator without an authenticator gets; cleared below for the
-- ones that have one.
ALTER TABLE central_admins
  ADD COLUMN IF NOT EXISTS enrol_by TIMESTAMPTZ DEFAULT (now() + INTERVAL '1 day');

UPDATE central_admins a
   SET enrol_by = NULL
 WHERE EXISTS (SELECT 1 FROM auth.mfa_factors f
                WHERE f.user_id = a.user_id
                  AND f.factor_type = 'totp' AND f.status = 'verified');

COMMENT ON COLUMN central_admins.enrol_by IS
  'When this moderator must have set up an authenticator by. Null: it had '
  'one before the deadline existed. An authenticator made after it does not '
  'count, so a moderator without one is made again with add_admin.sh.';

-- Whether this moderator's authenticator came in time: one set up by the
-- deadline, or no deadline. Owned by the function's owner, which reads Auth's
-- table; nobody else calls it.
CREATE OR REPLACE FUNCTION moderator_enrolled(p_user UUID, p_enrol_by TIMESTAMPTZ)
  RETURNS BOOLEAN
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT p_enrol_by IS NULL
      OR EXISTS (SELECT 1 FROM auth.mfa_factors f
                  WHERE f.user_id = p_user
                    AND f.factor_type = 'totp' AND f.status = 'verified'
                    AND f.created_at <= p_enrol_by)
$$;

-- As in 002, with the two rules above: the code's age, and the deadline.
CREATE OR REPLACE FUNCTION is_central_admin() RETURNS BOOLEAN
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT COALESCE(auth.jwt() ->> 'aal', '') = 'aal2'
     AND EXISTS (SELECT 1 FROM central_admins a
                  WHERE a.user_id = auth.uid()
                    AND moderator_enrolled(a.user_id, a.enrol_by))
     AND moderator_code_fresh()
$$;

-- As in 002: what the site asks before the code. Inside the first day a new
-- moderator is one, so the site can set up the authenticator; after it,
-- only one that did.
CREATE OR REPLACE FUNCTION moderator_name() RETURNS TEXT
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT a.name FROM central_admins a
   WHERE a.user_id = auth.uid()
     AND (a.enrol_by > now() OR moderator_enrolled(a.user_id, a.enrol_by))
$$;

-- ---------- 3. close only what was shown ----------

-- [p_reports] are the ids the moderator's card showed, and [p_shown_at] the
-- newest `created_at` among them. A report filed since is not in the ids; a
-- re-report keeps its id but moves its `created_at` past [p_shown_at]. Both
-- stay open. Returns how many stayed open on the listing, so the page can say.
DROP FUNCTION IF EXISTS moderation_dismiss(TEXT, UUID);
CREATE OR REPLACE FUNCTION moderation_dismiss(
  p_kind     TEXT,
  p_listing  UUID,
  p_reports  UUID[],
  p_shown_at TIMESTAMPTZ
) RETURNS INTEGER
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE v_left INTEGER;
BEGIN
  PERFORM assert_central_admin();
  PERFORM assert_listing_kind(p_kind);
  IF COALESCE(cardinality(p_reports), 0) = 0 OR p_shown_at IS NULL THEN
    RAISE EXCEPTION 'no_reports_given';
  END IF;

  UPDATE directory_reports
     SET resolved_at = now(), resolution = 'dismissed', resolved_by = auth.uid()
   WHERE resolved_at IS NULL
     AND id = ANY (p_reports)
     AND created_at <= p_shown_at
     AND (CASE p_kind WHEN 'server' THEN server_listing_id
                      ELSE bot_listing_id END) = p_listing;

  SELECT count(*) INTO v_left
    FROM directory_reports
   WHERE resolved_at IS NULL
     AND (CASE p_kind WHEN 'server' THEN server_listing_id
                      ELSE bot_listing_id END) = p_listing;
  RETURN v_left;
END; $$;

COMMENT ON FUNCTION moderation_dismiss(TEXT, UUID, UUID[], TIMESTAMPTZ) IS
  'Leave a listing up and close the reports the moderator was shown. Returns '
  'how many reports on it are still open: any filed or changed since.';

-- ---------- 4. keep a reported icon ----------

-- As in 005, sparing an icon an open report's snapshot names. Hiding the
-- listing closes its reports, and the icon goes at the next sweep after.
CREATE OR REPLACE FUNCTION expired_directory_icons(
  p_limit INTEGER  DEFAULT 1000,
  p_grace INTERVAL DEFAULT '1 hour'
) RETURNS SETOF TEXT
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT o.name
    FROM storage.objects o
   WHERE o.bucket_id = 'directory-icons'
     AND o.created_at < now() - p_grace
     AND NOT EXISTS (SELECT 1 FROM public_servers s WHERE s.icon_path = o.name)
     AND NOT EXISTS (SELECT 1 FROM public_bots    b WHERE b.icon_path = o.name)
     AND NOT EXISTS (SELECT 1 FROM directory_reports r
                      WHERE r.resolved_at IS NULL
                        AND r.snapshot ->> 'icon_path' = o.name)
   ORDER BY o.name
   LIMIT GREATEST(p_limit, 0)
$$;

-- ---------- grants ----------

REVOKE ALL ON FUNCTION moderator_code_hours()                    FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION moderator_code_fresh()                    FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION moderator_enrolled(UUID, TIMESTAMPTZ)     FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION moderation_dismiss(TEXT, UUID, UUID[], TIMESTAMPTZ)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION moderation_dismiss(TEXT, UUID, UUID[], TIMESTAMPTZ) TO authenticated;
