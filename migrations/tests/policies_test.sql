-- ============================================================
-- Rift central server — policy tests
-- ============================================================
-- Central was always meant to be reached directly by clients, so its rules have
-- always been policies rather than endpoint code. That makes them the *only*
-- thing standing between one account and another's messages, and worth the same
-- suite as the self-hosted side.
--
-- Run against the central project via the Management API (see LOCAL_DEV), or
-- against any database with 001–007 applied:
--
--   psql "$CENTRAL_URL" -v ON_ERROR_STOP=1 \
--     -f central_server_migrations/tests/policies_test.sql
--
-- One transaction, always rolled back: it writes nothing, so it is safe to run
-- against the live project. A failure raises, aborting the transaction.

\set ON_ERROR_STOP on
BEGIN;

-- Two functions 007 gives to the service role and to nobody else, granted for
-- the length of this transaction so the blocks below can assert what they do.
--
--   `publish_server` is the directory write. A client cannot call it: a
--   listing has to be proved with a single-use token from the server being
--   listed, and the edge function that checks that token is the only caller.
--   What is tested here is the function's own rules — the per-account ceiling,
--   the (url, server_id) key — which do not depend on who reaches it.
--
--   `unread_cap()` is the constant the badge maths stops at, read here so the
--   assertion cannot drift away from the schema by hard-coding 100.
GRANT EXECUTE ON FUNCTION publish_server(TEXT, UUID, TEXT, TEXT, TEXT, TEXT,
                                         TEXT[], INTEGER, BOOLEAN) TO authenticated;
GRANT EXECUTE ON FUNCTION unread_cap() TO authenticated;

-- ── Fixtures ────────────────────────────────────────────────
--   alice and bob have accounts; carol has an auth row but never claimed a
--   handle, which is how "no profile" is testable. Dave is a second unclaimed
--   account, because claiming one is itself a test and carol has to stay
--   profile-less for the send_dm case below.

INSERT INTO auth.users (id) VALUES
  ('cccc0000-0000-4000-8000-000000000001'),  -- alice
  ('cccc0000-0000-4000-8000-000000000002'),  -- bob
  ('cccc0000-0000-4000-8000-000000000003'),  -- carol (no profile, stays that way)
  ('cccc0000-0000-4000-8000-000000000004');  -- dave  (claims one below)

INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
  ('cccc0000-0000-4000-8000-000000000001', 'alice_test', 'chat-alice', 'sign-alice'),
  ('cccc0000-0000-4000-8000-000000000002', 'bob_test',   'chat-bob',   'sign-bob');

INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce, signature, key_version)
VALUES (7001, 'cccc0000-0000-4000-8000-000000000002',
              'cccc0000-0000-4000-8000-000000000001', 'from-bob', 'n', 's', 1);

-- Alice and bob are friends, and since 012 that is a *precondition* for the
-- message above rather than a consequence of it: `send_dm` refuses anything
-- between accounts that are not friends, so a fixture with a conversation in
-- it and no friendship behind it is a state the server would never produce.
-- Bob asked, which is consistent with bob having sent the first message.
INSERT INTO friendships (low_id, high_id, requester_id, status) VALUES
  ('cccc0000-0000-4000-8000-000000000001',
   'cccc0000-0000-4000-8000-000000000002',
   'cccc0000-0000-4000-8000-000000000002', 'accepted');

-- ============================================================
-- 1. The unauthenticated role
-- ============================================================

SET LOCAL ROLE anon;

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['users','dm_messages','read_state','public_servers']
  LOOP
    BEGIN
      EXECUTE format('SELECT 1 FROM %I LIMIT 1', t);
      RAISE EXCEPTION 'FAIL: anon can SELECT %', t;
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
  END LOOP;
  RAISE NOTICE 'ok  anon cannot read any table';
END $$;

RESET ROLE;

-- ============================================================
-- 2. The directory
-- ============================================================
-- It stopped being a directory in 012. `users` used to be readable row-by-row
-- by every signed-in account — "you cannot message someone you cannot find" —
-- and that turned out to mean the whole membership was enumerable by anyone
-- who had signed up. Now you may read your own row and the rows of people you
-- have a standing relationship with; a handle becomes a person only through
-- `friend_request_by_handle`, which asks in the same statement it resolves.
--
-- The stranger half of that is asserted below, once dave has a handle to be a
-- stranger with. What must still not be writable is someone else's row.

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  -- Bob: a friend, with a conversation. Both halves of `knows_user` are true
  -- for him, and either alone has to be enough — see section 8.
  IF NOT EXISTS (SELECT 1 FROM users WHERE handle = 'bob_test') THEN
    RAISE EXCEPTION 'FAIL: a friend''s directory row is not readable';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM users WHERE id = auth.uid()) THEN
    RAISE EXCEPTION 'FAIL: an account cannot read its own directory row';
  END IF;

  UPDATE users SET handle = 'stolen' WHERE id = 'cccc0000-0000-4000-8000-000000000002';
  IF EXISTS (SELECT 1 FROM users WHERE handle = 'stolen') THEN
    RAISE EXCEPTION 'FAIL: an account rewrote someone else''s handle';
  END IF;

  BEGIN
    INSERT INTO users (id, handle, chat_public_key, signing_public_key)
    VALUES ('cccc0000-0000-4000-8000-000000000003', 'impostor', 'c', 's');
    RAISE EXCEPTION 'FAIL: an account created a profile for someone else';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  the directory is relationship-scoped to read, own-row to write';
END $$;

-- Claiming, the way the client actually does it. This is a regression test:
-- the client used to upsert the table directly and PostgREST put `id` into the
-- DO UPDATE clause, which the column grant doesn't cover — so every first
-- claim died with "permission denied for table users", policies never
-- consulted. The grants are right; the statement was wrong.

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000004","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  -- Dave has an auth row and no profile: the first-claim case.
  PERFORM claim_handle('dave_test', 'chat-dave', 'sign-dave');
  IF NOT EXISTS (
    SELECT 1 FROM users WHERE id = auth.uid() AND handle = 'dave_test'
  ) THEN
    RAISE EXCEPTION 'FAIL: claiming a handle did not create the row';
  END IF;

  -- And again, which is the path a re-login takes.
  PERFORM claim_handle('dave_two', 'chat-dave-2', 'sign-dave-2');
  IF NOT EXISTS (
    SELECT 1 FROM users
     WHERE id = auth.uid() AND handle = 'dave_two' AND chat_public_key = 'chat-dave-2'
  ) THEN
    RAISE EXCEPTION 'FAIL: re-claiming did not refresh the row';
  END IF;

  BEGIN
    PERFORM claim_handle('alice_test', 'c', 's');
    RAISE EXCEPTION 'FAIL: a taken handle was claimed twice';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;

  BEGIN
    PERFORM claim_handle('No Spaces', 'c', 's');
    RAISE EXCEPTION 'FAIL: a malformed handle was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  RAISE NOTICE 'ok  claiming a handle works on the first try, and stays yours';
END $$;

-- Dave now has a handle and no relationship with anybody. He is the stranger
-- case, and this is the assertion that ends handle search: alice cannot see
-- his row, cannot find it by handle, and cannot find it by walking the table.

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_rows INT;
BEGIN
  IF EXISTS (SELECT 1 FROM users WHERE handle = 'dave_two') THEN
    RAISE EXCEPTION 'FAIL: a stranger''s handle is still findable';
  END IF;
  IF EXISTS (SELECT 1 FROM users WHERE handle LIKE 'dav%') THEN
    RAISE EXCEPTION 'FAIL: a stranger is still reachable by prefix search';
  END IF;

  -- The whole table, which is what a client with a REST key would ask for.
  -- Alice knows exactly two rows: her own, and bob's.
  SELECT count(*) INTO v_rows FROM users;
  IF v_rows <> 2 THEN
    RAISE EXCEPTION 'FAIL: the directory returned % rows, not just the two alice knows', v_rows;
  END IF;
  RAISE NOTICE 'ok  a stranger cannot be found, by handle or by listing';
END $$;

-- The cursor write goes through mark_read for the same reason, and the RPC
-- carries a rule the upsert didn't: cursors only move forward.

DO $$
DECLARE v BIGINT;
BEGIN
  v := mark_read('dm', 'cccc0000-0000-4000-8000-000000000001', 9);
  IF v <> 9 THEN
    RAISE EXCEPTION 'FAIL: the cursor did not land on the id asked for';
  END IF;

  v := mark_read('dm', 'cccc0000-0000-4000-8000-000000000001', 4);
  IF v <> 9 THEN
    RAISE EXCEPTION 'FAIL: a late call walked the cursor backwards';
  END IF;
  RAISE NOTICE 'ok  marking read creates the cursor and only moves it forward';
END $$;

-- ============================================================
-- 3. Conversations
-- ============================================================

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM dm_messages WHERE ciphertext = 'from-bob') THEN
    RAISE EXCEPTION 'FAIL: a participant cannot read their own conversation';
  END IF;
  RAISE NOTICE 'ok  a participant reads their own conversation';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000003","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM dm_messages) THEN
    RAISE EXCEPTION 'FAIL: a third account can read a conversation it is not in';
  END IF;
  RAISE NOTICE 'ok  a conversation is visible only to its two participants';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  -- There is no INSERT grant at all: every new message goes through send_dm(),
  -- which is where the daily quota lives. Without this, the funnel limit that
  -- keeps central affordable would be optional.
  BEGIN
    INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
    VALUES (auth.uid(), 'cccc0000-0000-4000-8000-000000000001', 'bypass', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a message was inserted without going through send_dm';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  sending is only possible through send_dm (quota enforced)';
END $$;

DO $$
DECLARE v JSONB;
BEGIN
  v := send_dm('cccc0000-0000-4000-8000-000000000001', 'sealed', 'n', 's', 1);
  IF (v->>'id') IS NULL THEN
    RAISE EXCEPTION 'FAIL: send_dm returned no id';
  END IF;
  IF (v->>'remaining')::INT >= (v->>'quota')::INT THEN
    RAISE EXCEPTION 'FAIL: send_dm did not decrement the quota meter';
  END IF;

  BEGIN
    PERFORM send_dm(auth.uid(), 'self', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: an account can DM itself';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_dm_self' THEN RAISE; END IF;
  END;

  BEGIN
    PERFORM send_dm('cccc0000-0000-4000-8000-000000000003', 'x', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a message was accepted for an account with no profile';
  EXCEPTION WHEN raise_exception THEN
    -- The same answer as a blocked or never-friended account (022), so the
    -- difference cannot say who exists.
    IF SQLERRM <> 'not_friends' THEN RAISE; END IF;
  END;

  BEGIN
    PERFORM send_dm('cccc0000-0000-4000-8000-000000000001', repeat('x', 16385), 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: an oversized envelope was accepted';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'envelope_invalid' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  send_dm validates the envelope, the recipient and the quota';
END $$;

DO $$
DECLARE v_id BIGINT; v_sender UUID; v_at TIMESTAMPTZ; v_before TIMESTAMPTZ;
BEGIN
  SELECT id, created_at INTO v_id, v_before FROM dm_messages WHERE ciphertext = 'sealed';

  -- Two layers guard an edit, and both are worth asserting. First the column
  -- grant: identity and send time are not columns a member may write at all,
  -- so this is refused before any policy or trigger is consulted.
  BEGIN
    UPDATE dm_messages SET sender_id = 'cccc0000-0000-4000-8000-000000000001'
     WHERE id = v_id;
    RAISE EXCEPTION 'FAIL: an edit reassigned the sender';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    UPDATE dm_messages SET created_at = '2020-01-01T00:00:00Z' WHERE id = v_id;
    RAISE EXCEPTION 'FAIL: an edit backdated the message';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  -- edited_at is the trigger's to stamp, not the author's to choose. Naming it
  -- refuses the whole update, envelope included — the app once sent it with
  -- every edit, and every central DM edit failed.
  BEGIN
    UPDATE dm_messages SET ciphertext = 'hidden edit', edited_at = NULL WHERE id = v_id;
    RAISE EXCEPTION 'FAIL: an edit chose its own edited_at';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- Then the trigger, for the columns that *are* writable: it pins everything
  -- else to its old value and stamps edited_at itself.
  UPDATE dm_messages SET ciphertext = 'edited' WHERE id = v_id;
  SELECT sender_id, created_at INTO v_sender, v_at FROM dm_messages WHERE id = v_id;

  IF v_sender <> 'cccc0000-0000-4000-8000-000000000002' THEN
    RAISE EXCEPTION 'FAIL: the sender changed under an envelope edit';
  END IF;
  IF v_at <> v_before THEN
    RAISE EXCEPTION 'FAIL: created_at moved under an envelope edit';
  END IF;
  IF (SELECT edited_at FROM dm_messages WHERE id = v_id) IS NULL THEN
    RAISE EXCEPTION 'FAIL: edited_at was not stamped';
  END IF;
  RAISE NOTICE 'ok  an edit changes the envelope and nothing else';
END $$;

DO $$
BEGIN
  -- 7001 is bob's message. Alice is its recipient, and deleting it is not hers
  -- to do — a hard delete removes it for both sides.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true);
  DELETE FROM dm_messages WHERE id = 7001;
  IF NOT EXISTS (SELECT 1 FROM dm_messages WHERE id = 7001) THEN
    RAISE EXCEPTION 'FAIL: the recipient deleted the sender''s message';
  END IF;
  RAISE NOTICE 'ok  only the sender can delete a message';
END $$;

-- ============================================================
-- 5. Read state and unread counts
-- ============================================================

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_n INT; v_cursor BIGINT;
BEGIN
  v_n := (unread_counts()->'dms'->>'cccc0000-0000-4000-8000-000000000002')::INT;
  IF v_n IS NULL OR v_n < 1 THEN
    RAISE EXCEPTION 'FAIL: bob''s messages are not counted as unread for alice';
  END IF;

  v_cursor := mark_read('dm', 'cccc0000-0000-4000-8000-000000000002');
  IF (unread_counts()->'dms') ? 'cccc0000-0000-4000-8000-000000000002' THEN
    RAISE EXCEPTION 'FAIL: the conversation is still unread after mark_read';
  END IF;

  IF mark_read('dm', 'cccc0000-0000-4000-8000-000000000002', 1) <> v_cursor THEN
    RAISE EXCEPTION 'FAIL: mark_read moved a cursor backwards';
  END IF;
  RAISE NOTICE 'ok  unread counts follow the cursor, which only moves forward';
END $$;

-- 012: a cursor that moves is told to its owner's own topic, once; one that
-- does not move says nothing, or every reopen would ring every device.
RESET ROLE;
DO $$
DECLARE
  v_alice UUID := 'cccc0000-0000-4000-8000-000000000001';
  v_bob   UUID := 'cccc0000-0000-4000-8000-000000000002';
  v_n     INTEGER;
BEGIN
  IF realtime_ready() THEN
    RAISE NOTICE 'skip  Realtime runs here, so the recorder would replace it';
    RETURN;
  END IF;
  CREATE SCHEMA IF NOT EXISTS realtime;
  CREATE TEMP TABLE said (payload JSONB, event TEXT, topic TEXT);
  CREATE FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN) RETURNS VOID
    LANGUAGE sql AS 'INSERT INTO pg_temp.said VALUES ($1, $2, $3)';

  UPDATE read_state SET last_read_id = 0
   WHERE user_id = v_alice AND scope = 'dm' AND scope_id = v_bob;
  IF EXISTS (SELECT 1 FROM pg_temp.said WHERE event = 'read') THEN
    RAISE EXCEPTION 'FAIL: a cursor moved backwards was announced as a read';
  END IF;

  PERFORM mark_read('dm', v_bob);
  SELECT count(*) INTO v_n FROM pg_temp.said WHERE event = 'read';
  IF v_n <> 1 OR NOT EXISTS (
       SELECT 1 FROM pg_temp.said
        WHERE event = 'read' AND topic = 'user:' || v_alice
          AND payload ->> 'scope' = 'dm'
          AND payload ->> 'scope_id' = v_bob::TEXT
          AND (payload ->> 'last_read_id')::BIGINT > 0) THEN
    RAISE EXCEPTION 'FAIL: a read was told % times, not once to its reader with the cursor', v_n;
  END IF;

  PERFORM mark_read('dm', v_bob);
  SELECT count(*) INTO v_n FROM pg_temp.said WHERE event = 'read';
  IF v_n <> 1 THEN
    RAISE EXCEPTION 'FAIL: reading what was already read was announced again';
  END IF;

  DROP FUNCTION realtime.send(JSONB, TEXT, TEXT, BOOLEAN);
  DROP TABLE pg_temp.said;
  RAISE NOTICE 'ok  a read is told to the reader''s devices once; a non-read is not';
END $$;

-- The cap (023). A badge draws "99+" above ninety-nine, so counting past
-- that is work nobody can see — and it is the kind of work that grows with
-- the backlog rather than with the screen. Without the cap this counted
-- every unread message a person had, forever.
--
-- Written as the superuser with no claim, because `attest_dm` stamps
-- `sender_id := auth.uid()` whenever there is one: these rows would
-- otherwise all come out as alice's own, which is exactly the case the
-- second assertion below is about.
RESET ROLE;
-- '{}' rather than '': `auth.uid()` casts this to json before reaching for
-- `sub`, and an empty string is not json.
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '{}', true); END $$;

DO $$
DECLARE v_cap INT := unread_cap();
BEGIN
  -- Ids by hand, like the rest of the fixtures, and above alice's cursor at
  -- 7001 so they are genuinely unread. They are removed again at the end of
  -- this section, which is what leaves section 6 its own newest message.
  INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce,
                           signature, key_version)
  SELECT 8000 + i, 'cccc0000-0000-4000-8000-000000000002',
         'cccc0000-0000-4000-8000-000000000001', 'over-the-cap', 'n', 's', 1
    FROM generate_series(0, v_cap + 4) i;

  -- And some of alice's own, which must never count as her unread mail.
  INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce,
                           signature, key_version)
  SELECT 8500 + i, 'cccc0000-0000-4000-8000-000000000001',
         'cccc0000-0000-4000-8000-000000000002', 'mine', 'n', 's', 1
    FROM generate_series(0, 4) i;
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

DO $$
DECLARE v_n INT;
BEGIN
  v_n := (unread_counts()->'dms'->>'cccc0000-0000-4000-8000-000000000002')::INT;
  IF v_n IS DISTINCT FROM unread_cap() THEN
    RAISE EXCEPTION 'FAIL: % unread reported, expected the cap of %',
      v_n, unread_cap();
  END IF;
  RAISE NOTICE 'ok  a badge stops counting at the cap';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_n INT;
BEGIN
  -- Bob's side: five of alice's, well under the cap, and none of the
  -- hundred-and-five he sent himself.
  v_n := (unread_counts()->'dms'->>'cccc0000-0000-4000-8000-000000000001')::INT;
  IF v_n IS DISTINCT FROM 5 THEN
    RAISE EXCEPTION 'FAIL: bob has % unread, expected the 5 alice sent him', v_n;
  END IF;
  RAISE NOTICE 'ok  and counts what arrived, never what you sent';
END $$;

-- Take the backlog away again. Later sections count alice's unread mail and
-- read her conversation list, and a hundred and ten messages this section
-- invented would be measured as theirs.
RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '{}', true); END $$;
DELETE FROM dm_messages WHERE ciphertext IN ('over-the-cap', 'mine');

-- Back to alice, whose session the rest of this section is written as.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  -- Own-row only, which is also what keeps this from being a read receipt.
  IF EXISTS (SELECT 1 FROM read_state WHERE user_id <> auth.uid()) THEN
    RAISE EXCEPTION 'FAIL: an account can read someone else''s cursors';
  END IF;
  BEGIN
    INSERT INTO read_state (user_id, scope, scope_id, last_read_id)
    VALUES ('cccc0000-0000-4000-8000-000000000002', 'dm', auth.uid(), 99);
    RAISE EXCEPTION 'FAIL: an account can write someone else''s cursor';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a sender can never see whether their message was read';
END $$;

-- ============================================================
-- 6. Conversation list
-- ============================================================

DO $$
DECLARE
  v    JSONB;
  rows JSONB;
BEGIN
  v := dm_conversations();
  rows := v->'conversations';
  IF jsonb_array_length(rows) <> 1 THEN
    RAISE EXCEPTION 'FAIL: expected one conversation, got %',
      jsonb_array_length(rows);
  END IF;
  IF (rows->0->>'handle') <> 'bob_test' THEN
    RAISE EXCEPTION 'FAIL: the conversation is not resolved against the directory';
  END IF;
  IF (rows->0->'last_message'->>'ciphertext') IS NULL THEN
    RAISE EXCEPTION 'FAIL: the conversation carries no envelope to preview';
  END IF;
  IF (v->>'has_more')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: one conversation was reported as a partial page';
  END IF;
  RAISE NOTICE 'ok  dm_conversations returns one entry per peer, newest first';
END $$;

-- The row carries everything it draws, which is the point of 013: the badge,
-- the cursor a read writes back, and how much this person may interrupt. Each
-- of those used to be a separate unbounded read of a table with one row per
-- conversation, scanned on the client.
--
-- Section 5 left alice caught up, so a fresh message from bob is what gives
-- this something to count.
--
-- Inserted with bob's claim in force, because `dm_messages_stamp_sender`
-- overwrites `sender_id` with `auth.uid()` whatever the row says — which is
-- the point of that trigger and worth not fighting.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;
RESET ROLE;
INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce,
                         signature, key_version)
VALUES (7100, 'cccc0000-0000-4000-8000-000000000002',
        'cccc0000-0000-4000-8000-000000000001',
        'newer', 'n', 's', 1);
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_row JSONB;
BEGIN
  v_row := dm_conversations()->'conversations'->0;

  IF (v_row->>'unread')::INT <> 1 THEN
    RAISE EXCEPTION 'FAIL: expected one unread, got %', v_row->>'unread';
  END IF;
  IF (v_row->>'latest_inbound')::BIGINT <> 7100 THEN
    RAISE EXCEPTION 'FAIL: the cursor to write back is %',
      v_row->>'latest_inbound';
  END IF;
  -- The newest envelope is the one just sent, or the preview is stale.
  IF (v_row->'last_message'->>'id')::BIGINT <> 7100 THEN
    RAISE EXCEPTION 'FAIL: the preview is not the newest message';
  END IF;
  -- Present and null: null is "the default", which the client names. A missing
  -- key would mean the level was never asked for at all.
  IF NOT (v_row ? 'level') THEN
    RAISE EXCEPTION 'FAIL: the notification level is missing entirely';
  END IF;
  RAISE NOTICE 'ok  and carries the badge, the cursor and the level with it';
END $$;

-- And the cursor it hands back is the one that clears the badge — they have to
-- come from the same read, or marking read would skip whatever arrived between
-- two calls.
DO $$
DECLARE v_row JSONB;
BEGIN
  PERFORM mark_read('dm'::read_scope,
                    'cccc0000-0000-4000-8000-000000000002',
                    (dm_conversations()->'conversations'->0->>'latest_inbound')::BIGINT);
  v_row := dm_conversations()->'conversations'->0;
  IF (v_row->>'unread')::INT <> 0 THEN
    RAISE EXCEPTION 'FAIL: reading it left % unread', v_row->>'unread';
  END IF;
  RAISE NOTICE 'ok  and the cursor it hands back is the one that clears it';
END $$;

-- ============================================================
-- 7. The public server directory
-- ============================================================
-- A listing is the one thing here that is meant to be read by strangers, so
-- what these check is the opposite of everywhere else: that it *is* visible,
-- and that visibility still stops at writing.

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v public_servers;
BEGIN
  v := publish_server('https://alpha.supabase.co',
                      'aaaa0000-0000-4000-8000-000000000001',
                      'invite-alpha', '  Alpha  ', 'A place', NULL,
                      ARRAY['gaming','tech'], 12, TRUE);
  IF v.owner_id <> auth.uid() THEN
    RAISE EXCEPTION 'FAIL: the listing was not bound to the caller';
  END IF;
  IF v.name <> 'Alpha' THEN
    RAISE EXCEPTION 'FAIL: the name was stored unbtrimmed';
  END IF;

  -- Re-publishing the same server edits rather than duplicating: it is the
  -- same server, and the admin has to be able to change the description.
  v := publish_server('https://alpha.supabase.co',
                      'aaaa0000-0000-4000-8000-000000000001',
                      'invite-alpha-2', 'Alpha', 'Edited', NULL,
                      ARRAY['gaming'], 13, TRUE);
  IF (SELECT count(*) FROM public_servers) <> 1 THEN
    RAISE EXCEPTION 'FAIL: re-publishing created a second listing';
  END IF;
  IF v.invite_code <> 'invite-alpha-2' OR v.member_count <> 13 THEN
    RAISE EXCEPTION 'FAIL: re-publishing did not update the row';
  END IF;

  BEGIN
    PERFORM publish_server('https://alpha.supabase.co',
                           'aaaa0000-0000-4000-8000-000000000002',
                           'c', 'Bad tags', NULL, NULL,
                           ARRAY['Not A Tag'], 0, TRUE);
    RAISE EXCEPTION 'FAIL: a malformed tag was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  -- Delisted, not deleted: still the owner's row, out of everyone's browse.
  PERFORM publish_server('https://beta.supabase.co',
                         'aaaa0000-0000-4000-8000-000000000003',
                         'invite-beta', 'Beta', NULL, NULL, '{}', 3, FALSE);
  RAISE NOTICE 'ok  publishing creates one listing per (host, server) and edits it after';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public_servers WHERE name = 'Alpha') THEN
    RAISE EXCEPTION 'FAIL: a listed server is not visible to another account';
  END IF;
  IF EXISTS (SELECT 1 FROM public_servers WHERE name = 'Beta') THEN
    RAISE EXCEPTION 'FAIL: a delisted server is visible to another account';
  END IF;

  -- No INSERT or UPDATE grant at all: publish_server is the only way in, which
  -- is what makes the per-account cap and the ownership check unavoidable.
  BEGIN
    INSERT INTO public_servers (owner_id, supabase_url, server_id, invite_code, name)
    VALUES (auth.uid(), 'https://gamma.supabase.co',
            'aaaa0000-0000-4000-8000-000000000004', 'c', 'Gamma');
    RAISE EXCEPTION 'FAIL: a listing was inserted without going through publish_server';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    UPDATE public_servers SET name = 'Hijacked' WHERE name = 'Alpha';
    RAISE EXCEPTION 'FAIL: a listing was updated directly';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- Deleting is a plain policy-checked write, and the policy is own-row.
  DELETE FROM public_servers WHERE name = 'Alpha';
  IF NOT EXISTS (SELECT 1 FROM public_servers WHERE name = 'Alpha') THEN
    RAISE EXCEPTION 'FAIL: an account withdrew someone else''s listing';
  END IF;

  -- Central cannot verify that anyone is an admin of a server it has never
  -- heard of, so the first account to publish a (host, server) owns the
  -- listing. What it must not do is let the second one take it over.
  BEGIN
    PERFORM publish_server('https://alpha.supabase.co',
                           'aaaa0000-0000-4000-8000-000000000001',
                           'squatted', 'Alpha', NULL, NULL, '{}', 0, TRUE);
    RAISE EXCEPTION 'FAIL: a second account repointed an existing listing';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'listing_owned_by_another_account' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a listing is public to read, and only its owner can change it';
END $$;

DO $$
DECLARE i INTEGER;
BEGIN
  FOR i IN 1..max_public_servers() LOOP
    PERFORM publish_server('https://n' || i || '.supabase.co',
                           gen_random_uuid(), 'code', 'S' || i,
                           NULL, NULL, '{}', 0, TRUE);
  END LOOP;

  BEGIN
    PERFORM publish_server('https://over.supabase.co', gen_random_uuid(),
                           'code', 'One too many', NULL, NULL, '{}', 0, TRUE);
    RAISE EXCEPTION 'FAIL: an account listed more servers than the cap allows';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'listing_cap_reached' THEN RAISE; END IF;
  END;

  -- The cap counts listings, not saves: editing one you already hold at the
  -- cap must still work, or an account at ten servers could never fix a typo.
  PERFORM publish_server('https://n1.supabase.co',
                         (SELECT server_id FROM public_servers
                           WHERE supabase_url = 'https://n1.supabase.co'),
                         'code', 'S1 renamed', NULL, NULL, '{}', 1, TRUE);
  RAISE NOTICE 'ok  the per-account cap bounds new listings without freezing old ones';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000003","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  -- Carol has an auth row and never claimed a handle. A listing is owned by an
  -- account, and an account here is its directory row.
  BEGIN
    PERFORM publish_server('https://carol.supabase.co', gen_random_uuid(),
                           'code', 'Carols', NULL, NULL, '{}', 0, TRUE);
    RAISE EXCEPTION 'FAIL: an account with no profile published a listing';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'owner_has_no_profile' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  publishing requires an account with a claimed handle';
END $$;


-- ============================================================
-- 7b. The public bot directory
-- ============================================================
-- The other half of the directory, and the one with a different answer to the
-- same question. `publish_server` is service-role only because central cannot
-- tell a server's admin from any of its members; `publish_bot` is not,
-- because a bot listing reserves nothing and names no database. What is
-- checked here is that the *rest* of the discipline survived that: the cap,
-- own-row editing, no way in but the function, and a like that counts once.

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  v  public_bots;
  v2 public_bots;
BEGIN
  -- Granted to `authenticated` in 007, unlike publish_server — which the
  -- header of this file has to grant for its own section. If that ever
  -- changes this line fails before anything else does.
  v := publish_bot(NULL, '  Dicebot  ', 'https://example.com/dicebot',
                   'Rolls dice', NULL, ARRAY['games','utility'],
                   '{"commands":[{"name":"roll","usage":"<dice>"}]}'::jsonb, TRUE);
  IF v.owner_id <> auth.uid() THEN
    RAISE EXCEPTION 'FAIL: the bot listing was not bound to the caller';
  END IF;
  IF v.name <> 'Dicebot' THEN
    RAISE EXCEPTION 'FAIL: the bot name was stored unbtrimmed';
  END IF;
  IF v.like_count <> 0 THEN
    RAISE EXCEPTION 'FAIL: a new listing did not start at zero likes';
  END IF;

  -- Editing is by id, which is what lets a bot be renamed. An upsert on the
  -- name would leave the old row listed and spend a second slot.
  v2 := publish_bot(v.id, 'Dicebot 2', 'https://example.com/dicebot2',
                    'Rolls better dice', NULL, ARRAY['games'], NULL, TRUE);
  IF v2.id <> v.id THEN
    RAISE EXCEPTION 'FAIL: editing a listing created a second one';
  END IF;
  IF (SELECT count(*) FROM public_bots WHERE owner_id = auth.uid()) <> 1 THEN
    RAISE EXCEPTION 'FAIL: renaming a bot left the old listing behind';
  END IF;
  IF v2.source_url <> 'https://example.com/dicebot2' THEN
    RAISE EXCEPTION 'FAIL: the edit did not take';
  END IF;

  BEGIN
    PERFORM publish_bot(NULL, 'Bad tags', 'https://example.com/b', NULL, NULL,
                        ARRAY['Not A Tag'], NULL, TRUE);
    RAISE EXCEPTION 'FAIL: a malformed tag was accepted on a bot';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  -- Central never fetches this, but a listing that cannot say where the code
  -- is, is a listing nobody can act on.
  BEGIN
    PERFORM publish_bot(NULL, 'No source', 'ftp://example.com/x', NULL, NULL,
                        '{}', NULL, TRUE);
    RAISE EXCEPTION 'FAIL: a bot was listed with a non-https source';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  -- Delisted, not deleted: still alice's row, out of everyone else's browse.
  PERFORM publish_bot(NULL, 'Hidden', 'https://example.com/hidden', NULL, NULL,
                      '{}', NULL, FALSE);
  RAISE NOTICE 'ok  a bot listing is published, renamed and delisted by its author';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_id UUID;
BEGIN
  SELECT id INTO v_id FROM public_bots WHERE name = 'Dicebot 2';
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'FAIL: a listed bot is not visible to another account';
  END IF;
  IF EXISTS (SELECT 1 FROM public_bots WHERE name = 'Hidden') THEN
    RAISE EXCEPTION 'FAIL: a delisted bot is visible to another account';
  END IF;

  -- No INSERT or UPDATE grant: publish_bot is the only way in, which is what
  -- makes the per-account cap unavoidable.
  BEGIN
    INSERT INTO public_bots (owner_id, name, source_url)
    VALUES (auth.uid(), 'Sneaked', 'https://example.com/s');
    RAISE EXCEPTION 'FAIL: a bot listing was inserted without publish_bot';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    UPDATE public_bots SET name = 'Hijacked' WHERE id = v_id;
    RAISE EXCEPTION 'FAIL: a bot listing was updated directly';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- And not through the function either. Unlike a server listing there is no
  -- squatting to prevent here, but somebody else's row is still somebody
  -- else's.
  BEGIN
    PERFORM publish_bot(v_id, 'Hijacked', 'https://evil.example/x', NULL, NULL,
                        '{}', NULL, TRUE);
    RAISE EXCEPTION 'FAIL: an account edited someone else''s bot listing';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'listing_not_yours' THEN RAISE; END IF;
  END;

  -- Deleting is a plain policy-checked write, and the policy is own-row.
  DELETE FROM public_bots WHERE id = v_id;
  IF NOT EXISTS (SELECT 1 FROM public_bots WHERE id = v_id) THEN
    RAISE EXCEPTION 'FAIL: an account withdrew someone else''s bot listing';
  END IF;

  -- Two people may list a bot of the same name. The uniqueness is per
  -- account, on purpose: the alternative locks an author out of their own
  -- work because somebody got there first, which is the failure the server
  -- directory needs a listing token to avoid.
  PERFORM publish_bot(NULL, 'Dicebot 2', 'https://elsewhere.example/dice',
                      NULL, NULL, '{}', NULL, TRUE);
  IF (SELECT count(*) FROM public_bots WHERE name = 'Dicebot 2') <> 2 THEN
    RAISE EXCEPTION 'FAIL: two accounts cannot list a bot of the same name';
  END IF;

  -- The same account, twice, is the case that is refused.
  BEGIN
    PERFORM publish_bot(NULL, 'Dicebot 2', 'https://elsewhere.example/again',
                        NULL, NULL, '{}', NULL, TRUE);
    RAISE EXCEPTION 'FAIL: one account listed the same bot name twice';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  RAISE NOTICE 'ok  a bot listing is public to read, and only its author can change it';
END $$;

-- ---------- likes ----------

DO $$
DECLARE
  v_alice UUID;
  v_bob   UUID;
BEGIN
  SELECT id INTO v_alice FROM public_bots
   WHERE name = 'Dicebot 2' AND owner_id = 'cccc0000-0000-4000-8000-000000000001';
  SELECT id INTO v_bob FROM public_bots
   WHERE name = 'Dicebot 2' AND owner_id = 'cccc0000-0000-4000-8000-000000000002';

  INSERT INTO bot_likes (bot_id, user_id) VALUES (v_alice, auth.uid());
  IF (SELECT like_count FROM public_bots WHERE id = v_alice) <> 1 THEN
    RAISE EXCEPTION 'FAIL: liking did not move the count';
  END IF;

  -- The count is a trigger's, not a writer's: there is no UPDATE grant, so
  -- the one column somebody else moves cannot be moved by hand.
  BEGIN
    UPDATE public_bots SET like_count = 9999 WHERE id = v_alice;
    RAISE EXCEPTION 'FAIL: a like count was written directly';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- Liking twice is a duplicate key rather than two votes.
  BEGIN
    INSERT INTO bot_likes (bot_id, user_id) VALUES (v_alice, auth.uid());
    RAISE EXCEPTION 'FAIL: the same account liked a bot twice';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;

  -- And a like cast in somebody else's name is stamped back to the caller,
  -- so it is still one vote and still theirs.
  INSERT INTO bot_likes (bot_id, user_id)
  VALUES (v_bob, 'cccc0000-0000-4000-8000-000000000001');
  IF NOT EXISTS (SELECT 1 FROM bot_likes
                  WHERE bot_id = v_bob AND user_id = auth.uid()) THEN
    RAISE EXCEPTION 'FAIL: a like was not stamped with the caller';
  END IF;
  DELETE FROM bot_likes WHERE bot_id = v_bob;

  -- Unliking is the whole of the dispute process.
  DELETE FROM bot_likes WHERE bot_id = v_alice AND user_id = auth.uid();
  IF (SELECT like_count FROM public_bots WHERE id = v_alice) <> 0 THEN
    RAISE EXCEPTION 'FAIL: unliking did not move the count back';
  END IF;

  INSERT INTO bot_likes (bot_id, user_id) VALUES (v_alice, auth.uid());
  RAISE NOTICE 'ok  a like counts once, is the caller''s, and is undone by deleting it';
END $$;

DO $$
DECLARE v_first UUID;
BEGIN
  -- The browser's default order, which is the reason the count is a column
  -- and not a subquery.
  SELECT id INTO v_first FROM public_bots
   WHERE is_listed ORDER BY like_count DESC, created_at DESC LIMIT 1;
  IF v_first <> (SELECT id FROM public_bots
                  WHERE name = 'Dicebot 2'
                    AND owner_id = 'cccc0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: the best-liked bot is not first';
  END IF;

  -- A delisted bot keeps its likes and stays out of the browse either way.
  IF EXISTS (SELECT 1 FROM public_bots WHERE is_listed AND name = 'Hidden') THEN
    RAISE EXCEPTION 'FAIL: a delisted bot appeared in the browse order';
  END IF;
  RAISE NOTICE 'ok  the directory orders on likes, and delisting takes a bot out of it';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000003","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  -- Carol has an auth row and never claimed a handle.
  BEGIN
    PERFORM publish_bot(NULL, 'Carols bot', 'https://example.com/c', NULL,
                        NULL, '{}', NULL, TRUE);
    RAISE EXCEPTION 'FAIL: an account with no profile listed a bot';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'owner_has_no_profile' THEN RAISE; END IF;
  END;

  -- And cannot vote either: `bot_likes.user_id` references `users`, not
  -- `auth.users`, so a bare sign-up is not a like. It is a low bar — the same
  -- one publishing meets — and it is the only one the directory has.
  BEGIN
    INSERT INTO bot_likes (bot_id, user_id)
    VALUES ((SELECT id FROM public_bots WHERE is_listed LIMIT 1), auth.uid());
    RAISE EXCEPTION 'FAIL: an account with no profile liked a bot';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
  RAISE NOTICE 'ok  listing and liking both need a claimed handle';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  i     INTEGER;
  v_own INTEGER;
BEGIN
  SELECT count(*) INTO v_own FROM public_bots WHERE owner_id = auth.uid();
  FOR i IN v_own + 1..max_public_bots() LOOP
    PERFORM publish_bot(NULL, 'Bot ' || i, 'https://example.com/' || i,
                        NULL, NULL, '{}', NULL, TRUE);
  END LOOP;

  BEGIN
    PERFORM publish_bot(NULL, 'One too many', 'https://example.com/over',
                        NULL, NULL, '{}', NULL, TRUE);
    RAISE EXCEPTION 'FAIL: an account listed more bots than the cap allows';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'listing_cap_reached' THEN RAISE; END IF;
  END;

  -- The cap counts listings, not saves: an author at ten must still be able
  -- to fix a typo.
  PERFORM publish_bot((SELECT id FROM public_bots
                        WHERE owner_id = auth.uid() AND name = 'Bot ' || max_public_bots()),
                      'Bot renamed', 'https://example.com/renamed',
                      NULL, NULL, '{}', NULL, TRUE);

  -- Withdrawing a listing takes its likes with it, rather than leaving rows
  -- pointing at a bot that is gone.
  DELETE FROM public_bots WHERE owner_id = auth.uid() AND name = 'Bot renamed';
  RAISE NOTICE 'ok  the per-account cap bounds new bot listings without freezing old ones';
END $$;

DO $$
DECLARE v_bot UUID;
BEGIN
  SELECT id INTO v_bot FROM public_bots
   WHERE name = 'Dicebot 2' AND owner_id = auth.uid();
  DELETE FROM public_bots WHERE id = v_bot;
  IF EXISTS (SELECT 1 FROM bot_likes WHERE bot_id = v_bot) THEN
    RAISE EXCEPTION 'FAIL: withdrawing a listing left its likes behind';
  END IF;
  RAISE NOTICE 'ok  withdrawing a bot listing takes its likes with it';
END $$;

-- ============================================================
-- 8. Friends, requests and blocks
-- ============================================================
-- The gate added in 012. Its one sentence is "you cannot send anything to
-- somebody who is not your friend", and most of what follows is that sentence
-- checked from the angles a client could otherwise get wrong: the side that
-- asked cannot answer, a withdrawn request buys nothing, a block is silent
-- from the side it lands on, and none of it is reachable by writing to a table
-- directly.
--
-- Alice and bob arrive here as friends (see the fixtures). Dave arrives as a
-- stranger with a handle, which is what makes him useful.

-- ---------- a stranger is unreachable, in both senses ----------

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF friendship_state('cccc0000-0000-4000-8000-000000000004') <> 'none' THEN
    RAISE EXCEPTION 'FAIL: alice and dave are not strangers to begin with';
  END IF;

  BEGIN
    PERFORM send_dm('cccc0000-0000-4000-8000-000000000004', 'hi', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a stranger was messaged';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_friends' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a stranger cannot be sent anything at all';
END $$;

-- ---------- a handle becomes a person, and only this way ----------
-- The lookup and the request are one statement on purpose: an RPC that merely
-- resolved a handle to an id would be the enumeration this migration removes,
-- minus the typing. Every successful resolution costs the caller a visible row
-- in somebody's Pending list.

DO $$
DECLARE v JSONB;
BEGIN
  -- Case, and surrounding whitespace, are the user's typing rather than their
  -- intent. Handles are lowercase by the column's own CHECK.
  v := friend_request_by_handle('  DAVE_TWO  ');
  IF (v->>'state') <> 'outgoing' THEN
    RAISE EXCEPTION 'FAIL: asking a stranger did not create an outgoing request, got %', v;
  END IF;
  IF (v->>'handle') <> 'dave_two' THEN
    RAISE EXCEPTION 'FAIL: the request did not answer with the handle it resolved';
  END IF;

  -- Asking twice is the same request, not two.
  IF (friend_request_by_handle('dave_two')->>'state') <> 'outgoing' THEN
    RAISE EXCEPTION 'FAIL: re-asking changed the state';
  END IF;
  IF (SELECT count(*) FROM friendships
       WHERE low_id  = LEAST(auth.uid(), 'cccc0000-0000-4000-8000-000000000004'::UUID)
         AND high_id = GREATEST(auth.uid(), 'cccc0000-0000-4000-8000-000000000004'::UUID)) <> 1 THEN
    RAISE EXCEPTION 'FAIL: asking twice made two rows';
  END IF;

  BEGIN
    PERFORM friend_request_by_handle('nobody_at_all');
    RAISE EXCEPTION 'FAIL: a handle nobody owns was accepted';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'no_such_user' THEN RAISE; END IF;
  END;

  -- Not a handle at all. Refused on shape, without touching the table.
  BEGIN
    PERFORM friend_request_by_handle('Not A Handle!');
    RAISE EXCEPTION 'FAIL: a malformed handle reached the directory';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'no_such_user' THEN RAISE; END IF;
  END;

  BEGIN
    PERFORM friend_request_by_handle('alice_test');
    RAISE EXCEPTION 'FAIL: an account befriended itself';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_friend_self' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a full handle sends a request; anything else sends nothing';
END $$;

-- ---------- a pending request carries nothing ----------
-- This is the hole the first version of 012 left: the request *was* a message,
-- so withdrawing and asking again bought another one, over and over. Now the
-- allowance is zero on both sides of the withdraw.

DO $$
BEGIN
  BEGIN
    PERFORM send_dm('cccc0000-0000-4000-8000-000000000004', 'while you decide', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a pending request let a message through';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_friends' THEN RAISE; END IF;
  END;

  PERFORM unfriend('cccc0000-0000-4000-8000-000000000004');   -- withdraw
  PERFORM friend_request_by_handle('dave_two');               -- and ask again

  BEGIN
    PERFORM send_dm('cccc0000-0000-4000-8000-000000000004', 'second go', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: withdraw-and-resend bought a message';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_friends' THEN RAISE; END IF;
  END;

  IF EXISTS (SELECT 1 FROM dm_messages
              WHERE recipient_id = 'cccc0000-0000-4000-8000-000000000004') THEN
    RAISE EXCEPTION 'FAIL: dave received something before accepting anything';
  END IF;
  RAISE NOTICE 'ok  withdrawing and re-asking delivers nothing, however often';
END $$;

-- ---------- the requester cannot answer their own request ----------

DO $$
BEGIN
  BEGIN
    PERFORM respond_friend_request('cccc0000-0000-4000-8000-000000000004', TRUE);
    RAISE EXCEPTION 'FAIL: the requester accepted their own request';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_your_request' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a request is answered by the side that did not send it';
END $$;

-- ---------- but the pending peer can be seen, and only the pending peer ----------
-- A request has to put a handle in front of the person deciding, or Pending is
-- a list of UUIDs. That is `knows_user`'s friendship half, and it is why the
-- directory predicate is "any relationship" rather than "accepted".

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000004","role":"authenticated"}', true); END $$;

DO $$
DECLARE v JSONB;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM users WHERE handle = 'alice_test') THEN
    RAISE EXCEPTION 'FAIL: dave cannot see who is asking to be his friend';
  END IF;
  IF EXISTS (SELECT 1 FROM users WHERE handle = 'bob_test') THEN
    RAISE EXCEPTION 'FAIL: one request made the rest of the directory visible';
  END IF;

  v := friend_bucket('incoming');
  IF jsonb_array_length(v->'rows') <> 1 THEN
    RAISE EXCEPTION 'FAIL: the request is not in dave''s incoming list';
  END IF;
  IF (v->'rows'->0->>'handle') <> 'alice_test' THEN
    RAISE EXCEPTION 'FAIL: the incoming request has no handle on it';
  END IF;
  IF jsonb_array_length(friend_bucket('outgoing')->'rows') <> 0 THEN
    RAISE EXCEPTION 'FAIL: a received request was counted as sent';
  END IF;
  -- And the count agrees with the rows, since the badge is drawn from the
  -- count and the tab from the rows.
  IF (friend_counts()->>'incoming')::INT <> 1
     OR (friend_counts()->>'outgoing')::INT <> 0 THEN
    RAISE EXCEPTION 'FAIL: the counts disagree with the buckets: %', friend_counts();
  END IF;
  RAISE NOTICE 'ok  a request shows the asker''s handle, and nobody else''s';
END $$;

-- ---------- declining removes the request and only the request ----------

DO $$
BEGIN
  IF respond_friend_request('cccc0000-0000-4000-8000-000000000001', FALSE) <> 'none' THEN
    RAISE EXCEPTION 'FAIL: declining did not end in none';
  END IF;
  IF friendship_state('cccc0000-0000-4000-8000-000000000001') <> 'none' THEN
    RAISE EXCEPTION 'FAIL: the declined request is still standing';
  END IF;
  IF EXISTS (SELECT 1 FROM users WHERE handle = 'alice_test') THEN
    RAISE EXCEPTION 'FAIL: a declined asker is still visible in the directory';
  END IF;
  RAISE NOTICE 'ok  declining clears the row, and the asker goes back to being a stranger';
END $$;

-- ---------- accepting is the only thing that opens the composer ----------

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v JSONB;
BEGIN
  PERFORM friend_request_by_handle('dave_two');
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-000000000004","role":"authenticated"}', true);
  IF respond_friend_request('cccc0000-0000-4000-8000-000000000001', TRUE) <> 'friends' THEN
    RAISE EXCEPTION 'FAIL: accepting did not end in friends';
  END IF;

  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true);
  v := send_dm('cccc0000-0000-4000-8000-000000000004', 'now we can talk', 'n', 's', 1);
  IF (v->>'state') <> 'friends' THEN
    RAISE EXCEPTION 'FAIL: a send between friends did not report friends';
  END IF;
  RAISE NOTICE 'ok  accepting, and nothing else, opens the composer';
END $$;

-- ---------- crossing requests collapse into a friendship ----------
-- Two people who ask each other at the same time have already agreed. A pair
-- with a request pending in both directions would be a state with no button
-- for it.

DO $$
BEGIN
  PERFORM unfriend('cccc0000-0000-4000-8000-000000000004');
  PERFORM friend_request_by_handle('dave_two');

  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-000000000004","role":"authenticated"}', true);
  IF friend_request('cccc0000-0000-4000-8000-000000000001') <> 'friends' THEN
    RAISE EXCEPTION 'FAIL: asking back did not accept';
  END IF;
  RAISE NOTICE 'ok  asking somebody who has already asked you accepts instead';
END $$;

-- ---------- unfriending ends the relationship, not the history ----------

DO $$
BEGIN
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true);
  PERFORM unfriend('cccc0000-0000-4000-8000-000000000004');

  IF NOT EXISTS (SELECT 1 FROM dm_messages WHERE ciphertext = 'now we can talk') THEN
    RAISE EXCEPTION 'FAIL: unfriending deleted the conversation';
  END IF;
  -- Still readable, because the key that opens it is derived from a row this
  -- account must keep being able to fetch. A conversation is not something one
  -- of two people gets to erase from the other.
  IF NOT EXISTS (SELECT 1 FROM users WHERE handle = 'dave_two') THEN
    RAISE EXCEPTION 'FAIL: unfriending made the peer''s keys unreadable';
  END IF;
  BEGIN
    PERFORM send_dm('cccc0000-0000-4000-8000-000000000004', 'one more', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: an ex-friend could still be messaged';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_friends' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  unfriending closes the composer and keeps the history';
END $$;

-- ---------- blocking ----------
-- Three things at once: the relationship ends, the handle stops resolving, and
-- the person blocked is never told. The third is the one worth being careful
-- about — being told is an invitation to make a second account.

DO $$
DECLARE v JSONB;
BEGIN
  IF block_user('cccc0000-0000-4000-8000-000000000002') <> 'blocked' THEN
    RAISE EXCEPTION 'FAIL: block_user did not report blocked';
  END IF;
  IF EXISTS (SELECT 1 FROM friendships
              WHERE low_id  = LEAST(auth.uid(), 'cccc0000-0000-4000-8000-000000000002'::UUID)
                AND high_id = GREATEST(auth.uid(), 'cccc0000-0000-4000-8000-000000000002'::UUID)) THEN
    RAISE EXCEPTION 'FAIL: a block left the friendship standing';
  END IF;

  BEGIN
    PERFORM friend_request_by_handle('bob_test');
    RAISE EXCEPTION 'FAIL: an account re-added somebody it had blocked without unblocking';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'blocked' THEN RAISE; END IF;
  END;

  -- The blocked account is still listed *by handle*, or it could not be
  -- unblocked. `friend_bucket` is SECURITY DEFINER for exactly this row.
  v := friend_bucket('blocked');
  IF jsonb_array_length(v->'rows') <> 1
     OR (v->'rows'->0->>'handle') <> 'bob_test' THEN
    RAISE EXCEPTION 'FAIL: the block list cannot name who is on it';
  END IF;
  -- And a blocked peer's conversation leaves the list, in the query rather
  -- than in the client — see section 9.
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(
               dm_conversations()->'conversations') c
              WHERE c->>'peer_id' = 'cccc0000-0000-4000-8000-000000000002') THEN
    RAISE EXCEPTION 'FAIL: a blocked peer is still in the conversation list';
  END IF;
  RAISE NOTICE 'ok  blocking ends the friendship and stays undoable';
END $$;

DO $$
BEGIN
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true);

  -- Bob is not told, and cannot find out.
  IF EXISTS (SELECT 1 FROM blocks) THEN
    RAISE EXCEPTION 'FAIL: the blocked account can read the block';
  END IF;
  IF friendship_state('cccc0000-0000-4000-8000-000000000001') <> 'none' THEN
    RAISE EXCEPTION 'FAIL: being blocked is distinguishable from being unfriended';
  END IF;

  -- Their old conversation still opens: blocking takes away reach, not the
  -- ability to read what was already said. The peer's row stays fetchable
  -- because the DM key is derived from the key published in it.
  IF NOT EXISTS (SELECT 1 FROM dm_messages WHERE ciphertext = 'from-bob') THEN
    RAISE EXCEPTION 'FAIL: a block deleted the conversation';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM users WHERE handle = 'alice_test') THEN
    RAISE EXCEPTION 'FAIL: a block made the blocker''s published keys unreadable';
  END IF;

  -- But the handle no longer resolves to anybody, which is what "cannot find
  -- you" has to mean — and it is refused with the sentence a handle nobody
  -- owns gets, not with one that says a block happened.
  BEGIN
    PERFORM friend_request_by_handle('alice_test');
    RAISE EXCEPTION 'FAIL: a blocked account could still send a request';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM = 'blocked' THEN
      RAISE EXCEPTION 'FAIL: the refusal told the blocked account it was blocked';
    END IF;
    IF SQLERRM <> 'no_such_user' THEN RAISE; END IF;
  END;

  BEGIN
    PERFORM send_dm('cccc0000-0000-4000-8000-000000000001', 'hello?', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: a blocked account could still send a message';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_friends' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a block is silent, and reads as a handle that never existed';
END $$;

-- ---------- unblocking restores reachability and nothing else ----------

DO $$
BEGIN
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true);
  PERFORM unblock_user('cccc0000-0000-4000-8000-000000000002');

  IF friendship_state('cccc0000-0000-4000-8000-000000000002') <> 'none' THEN
    RAISE EXCEPTION 'FAIL: unblocking restored the friendship';
  END IF;
  BEGIN
    PERFORM send_dm('cccc0000-0000-4000-8000-000000000002', 'back?', 'n', 's', 1);
    RAISE EXCEPTION 'FAIL: unblocking reopened the composer';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_friends' THEN RAISE; END IF;
  END;
  IF (friend_request_by_handle('bob_test')->>'state') <> 'outgoing' THEN
    RAISE EXCEPTION 'FAIL: unblocking did not restore reachability';
  END IF;
  RAISE NOTICE 'ok  unblocking makes two strangers, which is where they started';
END $$;

-- ---------- none of it is reachable by writing to the tables ----------
-- There is no INSERT, UPDATE or DELETE grant on either table, because every
-- change here carries a rule with it and a rule that lives in a policy has to
-- be re-derived by every policy that reads the table afterwards.

DO $$
BEGIN
  BEGIN
    UPDATE friendships SET status = 'accepted'
     WHERE auth.uid() IN (low_id, high_id);
    RAISE EXCEPTION 'FAIL: an account accepted a friendship by writing to the table';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    INSERT INTO friendships (low_id, high_id, requester_id, status)
    VALUES (LEAST(auth.uid(), 'cccc0000-0000-4000-8000-000000000004'::UUID),
            GREATEST(auth.uid(), 'cccc0000-0000-4000-8000-000000000004'::UUID),
            auth.uid(), 'accepted');
    RAISE EXCEPTION 'FAIL: an account made itself somebody''s friend';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    INSERT INTO blocks (blocker_id, blocked_id)
    VALUES ('cccc0000-0000-4000-8000-000000000002', auth.uid());
    RAISE EXCEPTION 'FAIL: an account wrote someone else''s block list';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- Reading somebody else's list is not refused any more — it is unsayable.
  -- `_friend_bucket` took the account to answer about as a parameter, and this
  -- checked that a caller could not pass a stranger's id to it. `friend_bucket`
  -- (014) has no such parameter: it answers about `auth.uid()` and there is
  -- nowhere to name anyone else. That is the better shape, so what is asserted
  -- is that the hole is gone rather than guarded.
  IF EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
              WHERE n.nspname = 'public' AND p.proname = '_friend_bucket') THEN
    RAISE EXCEPTION 'FAIL: a function that answers about a named account is back';
  END IF;
  IF pg_get_function_identity_arguments(
       'friend_bucket(TEXT, TEXT, INTEGER)'::regprocedure) LIKE '%uuid%' THEN
    RAISE EXCEPTION 'FAIL: friend_bucket can be pointed at another account';
  END IF;
  RAISE NOTICE 'ok  every relationship change goes through an RPC';
END $$;

RESET ROLE;

-- ============================================================
-- 9. The friends graph a tab at a time (014)
-- ============================================================
-- `friend_list` answered all four buckets at once because the client needed all
-- of them to draw anything. It no longer does: the counts feed the badge and
-- the tab labels, the per-peer state rides on the conversation row, and what is
-- left is three lists that only their own tab reads.
--
-- Its fixtures are its own — five friends for bob to page through and one
-- stranger to walk the state machine with — because the sections above leave
-- alice and bob mid-relationship and a test that assumed otherwise would be
-- asserting the order of this file rather than the behaviour.

RESET ROLE;

INSERT INTO auth.users (id)
SELECT ('cccc0000-0000-4000-8000-0000000001' || lpad(i::TEXT, 2, '0'))::UUID
  FROM generate_series(1, 5) i;
INSERT INTO users (id, handle, chat_public_key, signing_public_key)
SELECT ('cccc0000-0000-4000-8000-0000000001' || lpad(i::TEXT, 2, '0'))::UUID,
       'pal' || i, 'chat-pal' || i, 'sign-pal' || i
  FROM generate_series(1, 5) i;
INSERT INTO friendships (low_id, high_id, status, requester_id)
SELECT LEAST('cccc0000-0000-4000-8000-000000000002'::UUID, p.id),
       GREATEST('cccc0000-0000-4000-8000-000000000002'::UUID, p.id),
       'accepted', 'cccc0000-0000-4000-8000-000000000002'
  FROM users p WHERE p.handle LIKE 'pal%';

INSERT INTO auth.users (id) VALUES ('cccc0000-0000-4000-8000-0000000002ff');
INSERT INTO users (id, handle, chat_public_key, signing_public_key)
VALUES ('cccc0000-0000-4000-8000-0000000002ff', 'stranger',
        'chat-stranger', 'sign-stranger');

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

-- Where one account stands with one person, asked about that person rather
-- than derived from four whole lists.
DO $$
BEGIN
  IF app_friend_state('cccc0000-0000-4000-8000-0000000002ff') <> 'none' THEN
    RAISE EXCEPTION 'FAIL: two strangers are not strangers: %',
      app_friend_state('cccc0000-0000-4000-8000-0000000002ff');
  END IF;

  PERFORM friend_request('cccc0000-0000-4000-8000-0000000002ff');
  IF app_friend_state('cccc0000-0000-4000-8000-0000000002ff') <> 'outgoing' THEN
    RAISE EXCEPTION 'FAIL: a request this account sent reads as %',
      app_friend_state('cccc0000-0000-4000-8000-0000000002ff');
  END IF;

  -- The same row, from the other side. Getting these two backwards is the one
  -- way this function can be wrong without looking wrong.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-0000000002ff","role":"authenticated"}', true);
  IF app_friend_state('cccc0000-0000-4000-8000-000000000002') <> 'incoming' THEN
    RAISE EXCEPTION 'FAIL: a request received reads as %',
      app_friend_state('cccc0000-0000-4000-8000-000000000002');
  END IF;

  PERFORM respond_friend_request('cccc0000-0000-4000-8000-000000000002', TRUE);
  IF app_friend_state('cccc0000-0000-4000-8000-000000000002') <> 'friends' THEN
    RAISE EXCEPTION 'FAIL: accepting did not make them friends';
  END IF;
  RAISE NOTICE 'ok  one peer''s state is asked about, not derived from a graph';
END $$;

-- Paging, on the handle. A handle is unique, so it is a total order on its own
-- and needs no tiebreaker — unlike a display name, which is why the member
-- roster's cursor (self-hosted 039) carries an id alongside it.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  v_page  JSONB;
  v_walk  TEXT[] := ARRAY[]::TEXT[];
  v_after TEXT;
  v_all   TEXT[];
  v_n     INT;
BEGIN
  v_n := (friend_counts()->>'friends')::INT;
  SELECT array_agg(e->>'handle' ORDER BY e->>'handle') INTO v_all
    FROM jsonb_array_elements(friend_bucket('friends', NULL, 100)->'rows') e;

  -- The count and the rows are two different queries behind one screen, so a
  -- disagreement is a badge that never matches the tab under it.
  IF v_n <> array_length(v_all, 1) THEN
    RAISE EXCEPTION 'FAIL: the count says % and the tab holds %',
      v_n, array_length(v_all, 1);
  END IF;
  IF v_n < 6 THEN
    RAISE EXCEPTION 'FAIL: too few friends for the seam to mean anything: %', v_n;
  END IF;

  -- Walked two at a time, which puts several seams inside the list where a
  -- skipped or repeated row would show.
  LOOP
    v_page := friend_bucket('friends', v_after, 2);
    EXIT WHEN jsonb_array_length(v_page->'rows') = 0;
    SELECT v_walk || array_agg(e->>'handle' ORDER BY e->>'handle') INTO v_walk
      FROM jsonb_array_elements(v_page->'rows') e;
    v_after := v_walk[array_length(v_walk, 1)];
    EXIT WHEN NOT (v_page->>'has_more')::BOOLEAN;
  END LOOP;

  IF v_walk <> v_all THEN
    RAISE EXCEPTION 'FAIL: paging lost or repeated a row: % vs %', v_walk, v_all;
  END IF;

  -- A page exactly the limit long is the end, not a promise of another — the
  -- bug the spare row exists to avoid.
  IF (friend_bucket('friends', NULL, v_n)->>'has_more')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: an exact page promised one more friend';
  END IF;
  IF NOT (friend_bucket('friends', NULL, v_n - 1)->>'has_more')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: all but one friend claimed to be all of them';
  END IF;
  RAISE NOTICE 'ok  a tab pages on the handle, and an exact page is the end';
END $$;

-- The conversation row carries the state, which is the whole reason
-- `app_friend_state` exists: the tile's menu asks it, and holding the graph to
-- answer was the cost.
DO $$
DECLARE v_row JSONB;
BEGIN
  v_row := dm_conversations()->'conversations'->0;
  IF v_row IS NULL THEN
    RAISE EXCEPTION 'FAIL: bob has no conversation, so this proves nothing';
  END IF;
  IF NOT (v_row ? 'state') THEN
    RAISE EXCEPTION 'FAIL: the conversation row does not carry a state at all';
  END IF;
  -- Never 'blocked': those conversations are gone from the list entirely.
  IF (v_row->>'state') = 'blocked' THEN
    RAISE EXCEPTION 'FAIL: a blocked peer''s conversation is still listed';
  END IF;
  RAISE NOTICE 'ok  and rides on the conversation row that needs it';
END $$;

-- A bucket nobody is in is an empty list rather than a null the client guards.
DO $$
BEGIN
  IF friend_bucket('blocked')->'rows' <> '[]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: an empty bucket is not an empty list';
  END IF;
  IF (friend_counts()->>'blocked')::INT <> 0 THEN
    RAISE EXCEPTION 'FAIL: an empty block list counted as non-empty';
  END IF;
  RAISE NOTICE 'ok  and an empty tab is a list, not a null';
END $$;


-- ============================================================
-- Asking whether a handle is free, before there is an account (016)
-- ============================================================
-- Sign-up asks this as `anon`. It answers a boolean and nothing else: it
-- never says yes to a name the CHECK constraint would refuse, and never says
-- who holds one that is taken.
SET LOCAL ROLE anon;
DO $$
BEGIN
  IF is_handle_available('bob_test') THEN
    RAISE EXCEPTION 'FAIL: a taken handle reads as free';
  END IF;
  IF NOT is_handle_available('nobody_yet') THEN
    RAISE EXCEPTION 'FAIL: a free handle reads as taken';
  END IF;
  -- Folded the way the directory is, so `Bob_Test` is not a second free name.
  IF is_handle_available(' Bob_Test ') THEN
    RAISE EXCEPTION 'FAIL: case and whitespace made a taken handle look free';
  END IF;
  IF is_handle_available('no') OR is_handle_available('has space') THEN
    RAISE EXCEPTION 'FAIL: a handle the constraint would refuse reads as free';
  END IF;
  RAISE NOTICE 'ok  sign-up can ask whether a handle is free, and only that';
END $$;

-- ============================================================
-- Central DM attachments (017)
-- ============================================================
-- Blobs are written as `<uploader uid>/<random>.bin`. Rows are inserted as the
-- superuser because a member's INSERT is 005's to test, and the backdated ones
-- stand in for blobs whose messages retention has already removed.

RESET ROLE;
INSERT INTO storage.objects (bucket_id, name, owner, created_at) VALUES
  ('central-dm-attachments', 'cccc0000-0000-4000-8000-000000000001/alice-new.bin', 'cccc0000-0000-4000-8000-000000000001', now()),
  ('central-dm-attachments', 'cccc0000-0000-4000-8000-000000000002/bob-new.bin',   'cccc0000-0000-4000-8000-000000000002', now()),
  ('central-dm-attachments', 'cccc0000-0000-4000-8000-000000000001/alice-old.bin', 'cccc0000-0000-4000-8000-000000000001', now() - interval '40 days'),
  ('central-dm-attachments', 'cccc0000-0000-4000-8000-000000000002/bob-30d.bin',   'cccc0000-0000-4000-8000-000000000002', now() - interval '30 days'),
  ('backups',                'cccc0000-0000-4000-8000-000000000001/vault-old.bin', 'cccc0000-0000-4000-8000-000000000001', now() - interval '90 days');

SET LOCAL ROLE authenticated;

DO $$
BEGIN
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true);

  DELETE FROM storage.objects WHERE name = 'cccc0000-0000-4000-8000-000000000002/bob-new.bin';
  DELETE FROM storage.objects WHERE name = 'cccc0000-0000-4000-8000-000000000001/alice-new.bin';

  IF NOT EXISTS (SELECT 1 FROM storage.objects WHERE name = 'cccc0000-0000-4000-8000-000000000002/bob-new.bin') THEN
    RAISE EXCEPTION 'FAIL: a member deleted another member''s attachment';
  END IF;
  -- Without 017's policy this delete matched nothing and raised nothing, which
  -- is exactly how the app's "delete the message's files" call freed no bytes.
  IF EXISTS (SELECT 1 FROM storage.objects WHERE name = 'cccc0000-0000-4000-8000-000000000001/alice-new.bin') THEN
    RAISE EXCEPTION 'FAIL: a member could not delete their own attachment';
  END IF;
  RAISE NOTICE 'ok  a member deletes their own attachments and nobody else''s';
END $$;

DO $$
BEGIN
  BEGIN
    PERFORM expired_dm_attachments();
    RAISE EXCEPTION 'FAIL: a member listed other people''s expired attachments';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM request_attachment_sweep();
    RAISE EXCEPTION 'FAIL: a member triggered the attachment sweep';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM 1 FROM attachment_sweep_config;
    RAISE EXCEPTION 'FAIL: a member read the sweep''s secret';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  the sweep, its list and its secret are out of members'' reach';
END $$;

SET LOCAL ROLE service_role;

DO $$
DECLARE v_names TEXT[];
BEGIN
  v_names := expired_dm_attachments();
  -- Not bob's 30-day blob: its message may still exist until retention runs.
  -- Not the old vault backup: another bucket, kept on its own terms.
  IF v_names IS DISTINCT FROM ARRAY['cccc0000-0000-4000-8000-000000000001/alice-old.bin'] THEN
    RAISE EXCEPTION 'FAIL: the sweep would remove %', v_names;
  END IF;
  IF cardinality(expired_dm_attachments(0)) <> 0 THEN
    RAISE EXCEPTION 'FAIL: a zero limit still listed attachments';
  END IF;
  RAISE NOTICE 'ok  the sweep lists central attachments older than 31 days, and only those';
END $$;

RESET ROLE;

-- ---------- a conversation is held to 500 as it is written ----------
-- 019 moved the cap from a nightly ranking of the whole table into send_dm.
-- A conversation already at the cap loses its oldest message on the next send,
-- and nobody else's conversation is touched.

DO $$ BEGIN PERFORM set_config('request.jwt.claims', '{}', true); END $$;

INSERT INTO auth.users (id) VALUES
  ('cccc0000-0000-4000-8000-000000000005'),  -- erin
  ('cccc0000-0000-4000-8000-000000000006');  -- finn
INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
  ('cccc0000-0000-4000-8000-000000000005', 'erin_test', 'chat-erin', 'sign-erin'),
  ('cccc0000-0000-4000-8000-000000000006', 'finn_test', 'chat-finn', 'sign-finn');
INSERT INTO friendships (low_id, high_id, requester_id, status) VALUES
  ('cccc0000-0000-4000-8000-000000000005',
   'cccc0000-0000-4000-8000-000000000006',
   'cccc0000-0000-4000-8000-000000000006', 'accepted');

-- Two days old, so they fill the conversation without spending today's quota.
INSERT INTO dm_messages
       (sender_id, recipient_id, ciphertext, nonce, signature, key_version, created_at)
SELECT CASE WHEN g % 2 = 0 THEN 'cccc0000-0000-4000-8000-000000000005'::uuid
            ELSE 'cccc0000-0000-4000-8000-000000000006'::uuid END,
       CASE WHEN g % 2 = 0 THEN 'cccc0000-0000-4000-8000-000000000006'::uuid
            ELSE 'cccc0000-0000-4000-8000-000000000005'::uuid END,
       'old-' || g, 'n', 's', 1, now() - interval '2 days'
  FROM generate_series(1, 500) g;

CREATE TEMP TABLE others_before AS
  SELECT count(*) AS n FROM dm_messages
   WHERE 'cccc0000-0000-4000-8000-000000000005' NOT IN (sender_id, recipient_id);
GRANT SELECT ON others_before TO authenticated;

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000005","role":"authenticated"}', true); END $$;

DO $$
DECLARE v_count INTEGER;
BEGIN
  PERFORM send_dm('cccc0000-0000-4000-8000-000000000006', 'the 501st', 'n', 's', 1);
  SELECT count(*) INTO v_count FROM dm_messages;  -- erin sees exactly this pair
  IF v_count <> 500 THEN
    RAISE EXCEPTION 'FAIL: the conversation holds % messages, not 500', v_count;
  END IF;
  IF EXISTS (SELECT 1 FROM dm_messages WHERE ciphertext = 'old-1') THEN
    RAISE EXCEPTION 'FAIL: the oldest message survived the cap';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM dm_messages WHERE ciphertext = 'old-2')
     OR NOT EXISTS (SELECT 1 FROM dm_messages WHERE ciphertext = 'the 501st') THEN
    RAISE EXCEPTION 'FAIL: the cap removed more than the one message past it';
  END IF;
  RAISE NOTICE 'ok  a send past 500 removes the conversation''s oldest message, and only that';
END $$;

-- ---------- one conversation, in the list's own shape (021) ----------

DO $$
DECLARE v JSONB;
BEGIN
  v := dm_conversations(30, NULL, 'cccc0000-0000-4000-8000-000000000006');
  IF jsonb_array_length(v->'conversations') <> 1
     OR v->'conversations'->0->>'peer_id' <> 'cccc0000-0000-4000-8000-000000000006'
     OR v->'conversations'->0->'last_message'->>'ciphertext' <> 'the 501st'
     OR (v->>'has_more')::boolean THEN
    RAISE EXCEPTION 'FAIL: asking for one conversation answered %', v;
  END IF;
  IF v->'conversations'->0 IS DISTINCT FROM dm_conversations()->'conversations'->0 THEN
    RAISE EXCEPTION 'FAIL: one conversation is not the same row as the list''s';
  END IF;
  v := dm_conversations(30, NULL, 'cccc0000-0000-4000-8000-000000000001');
  IF jsonb_array_length(v->'conversations') <> 0 THEN
    RAISE EXCEPTION 'FAIL: a conversation that does not exist was answered with %', v;
  END IF;
  RAISE NOTICE 'ok  one conversation comes back as the list draws it, or not at all';
END $$;

-- ---------- 022: the list is read from a head nobody else can see ----------
-- The conversation list used to find each peer's newest message by reading
-- every message the caller had ever sent or received. `dm_conversation_heads`
-- is that answer, kept as it is written — so the list costs a page instead of
-- a history. It is also a map of who talks to whom, which is why no account
-- can read it.

DO $$
BEGIN
  PERFORM 1 FROM dm_conversation_heads;
  RAISE EXCEPTION 'FAIL: an account can read who talks to whom';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'ok  the conversation heads are out of every account''s reach';
END $$;

RESET ROLE;

DO $$
DECLARE
  v_erin   UUID := 'cccc0000-0000-4000-8000-000000000005';
  v_finn   UUID := 'cccc0000-0000-4000-8000-000000000006';
  v_newest BIGINT;
  v_second BIGINT;
  v_row    JSONB;
BEGIN
  SELECT max(d.id) INTO v_newest FROM dm_messages d
   WHERE LEAST(d.sender_id, d.recipient_id)    = LEAST(v_erin, v_finn)
     AND GREATEST(d.sender_id, d.recipient_id) = GREATEST(v_erin, v_finn);

  IF (SELECT last_message_id FROM dm_conversation_heads
       WHERE user_id = v_erin AND peer_id = v_finn) IS DISTINCT FROM v_newest
     OR (SELECT last_message_id FROM dm_conversation_heads
          WHERE user_id = v_finn AND peer_id = v_erin) IS DISTINCT FROM v_newest THEN
    RAISE EXCEPTION 'FAIL: a head does not point at the conversation''s newest message';
  END IF;
  RAISE NOTICE 'ok  both sides of a conversation point at its newest message';

  -- The only delete that moves a head, and the one neither the 500 cap nor
  -- the retention job ever performs: they take the oldest.
  SELECT max(d.id) INTO v_second FROM dm_messages d
   WHERE LEAST(d.sender_id, d.recipient_id)    = LEAST(v_erin, v_finn)
     AND GREATEST(d.sender_id, d.recipient_id) = GREATEST(v_erin, v_finn)
     AND d.id < v_newest;

  DELETE FROM dm_messages WHERE id = v_newest;

  IF (SELECT last_message_id FROM dm_conversation_heads
       WHERE user_id = v_erin AND peer_id = v_finn) IS DISTINCT FROM v_second
     OR (SELECT last_message_id FROM dm_conversation_heads
          WHERE user_id = v_finn AND peer_id = v_erin) IS DISTINCT FROM v_second THEN
    RAISE EXCEPTION 'FAIL: deleting the newest message left a head pointing at it';
  END IF;

  -- And the list agrees, which is the only reason the head exists. auth.uid()
  -- is erin whatever the role is, and dm_conversations is SECURITY DEFINER.
  v_row := dm_conversations(30, NULL, v_finn)->'conversations'->0;
  IF (v_row->'last_message'->>'id')::BIGINT IS DISTINCT FROM v_second THEN
    RAISE EXCEPTION 'FAIL: the list previews % after the newest was deleted',
      v_row->'last_message'->>'id';
  END IF;
  RAISE NOTICE 'ok  deleting the newest message walks the head back, and the list with it';

  -- An emptied conversation is not a conversation. Without this the list
  -- carries a peer whose last message cannot be joined, and the tile vanishes
  -- from the page it was counted into.
  DELETE FROM dm_messages d
   WHERE LEAST(d.sender_id, d.recipient_id)    = LEAST(v_erin, v_finn)
     AND GREATEST(d.sender_id, d.recipient_id) = GREATEST(v_erin, v_finn);

  IF EXISTS (SELECT 1 FROM dm_conversation_heads
              WHERE (user_id = v_erin AND peer_id = v_finn)
                 OR (user_id = v_finn AND peer_id = v_erin)) THEN
    RAISE EXCEPTION 'FAIL: an emptied conversation kept its head';
  END IF;
  IF jsonb_array_length(dm_conversations()->'conversations') <> 0 THEN
    RAISE EXCEPTION 'FAIL: an emptied conversation is still in the list';
  END IF;
  RAISE NOTICE 'ok  and an emptied conversation leaves the list entirely';
END $$;

DO $$ BEGIN EXECUTE 'SET LOCAL ROLE authenticated'; END $$;

RESET ROLE;

DO $$ BEGIN
  IF (SELECT count(*) FROM dm_messages
       WHERE 'cccc0000-0000-4000-8000-000000000005' NOT IN (sender_id, recipient_id))
     <> (SELECT n FROM others_before) THEN
    RAISE EXCEPTION 'FAIL: capping one conversation deleted from another';
  END IF;
  RAISE NOTICE 'ok  capping one conversation leaves every other one alone';
END $$;

-- ============================================================
-- Directory icons (005)
-- ============================================================
-- The picture beside a listing, held here rather than fetched from the
-- publisher's own host. What is being asserted is the bucket's shape: anyone
-- signed in may look, nobody may write outside their own folder, an account
-- has a ceiling, and the sweep offers back exactly the objects no listing
-- names.

RESET ROLE;
DO $$
DECLARE
  v_alice TEXT := 'cccc0000-0000-4000-8000-000000000001';
  v_bob   TEXT := 'cccc0000-0000-4000-8000-000000000002';
  v_left  INT;
BEGIN
  DELETE FROM storage.objects WHERE bucket_id = 'directory-icons';
  DELETE FROM public_bots;

  -- One icon Alice's listing points at, one she has replaced and nobody names.
  INSERT INTO storage.objects (bucket_id, name, owner, created_at) VALUES
    ('directory-icons', v_alice || '/live.img', v_alice::UUID, now() - interval '2 hours'),
    ('directory-icons', v_alice || '/stale.img', v_alice::UUID, now() - interval '2 hours'),
    -- Uploaded a moment ago: the grace period protects the listing that is
    -- milliseconds away from naming it.
    ('directory-icons', v_alice || '/justnow.img', v_alice::UUID, now());

  INSERT INTO public_bots (owner_id, name, source_url, icon_path)
  VALUES (v_alice::UUID, 'icontest', 'https://example.com/r', v_alice || '/live.img');

  IF (SELECT count(*) FROM expired_directory_icons()) <> 1
     OR NOT EXISTS (SELECT 1 FROM expired_directory_icons() n WHERE n = v_alice || '/stale.img') THEN
    RAISE EXCEPTION 'FAIL: the sweep did not offer back exactly the unused icon';
  END IF;
  RAISE NOTICE 'ok  the sweep offers back the icon no listing names, and only that';
END $$;

SET LOCAL ROLE authenticated;

DO $$
DECLARE
  v_alice TEXT := 'cccc0000-0000-4000-8000-000000000001';
  v_bob   TEXT := 'cccc0000-0000-4000-8000-000000000002';
BEGIN
  PERFORM set_config('request.jwt.claims',
    '{"sub":"' || v_alice || '","role":"authenticated"}', true);

  -- Everyone browsing draws every icon on the page, so looking is open to any
  -- account — including at somebody else's.
  IF NOT EXISTS (SELECT 1 FROM storage.objects
                  WHERE bucket_id = 'directory-icons' AND name = v_alice || '/live.img') THEN
    RAISE EXCEPTION 'FAIL: a signed-in account cannot read a directory icon';
  END IF;

  BEGIN
    INSERT INTO storage.objects (bucket_id, name)
    VALUES ('directory-icons', v_bob || '/forged.img');
    RAISE EXCEPTION 'FAIL: an account wrote an icon under somebody else''s folder';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  anyone signed in may look, nobody may write outside their own folder';
END $$;

RESET ROLE;

DO $$
DECLARE
  v_alice TEXT := 'cccc0000-0000-4000-8000-000000000001';
  v_held  INT;
BEGIN
  -- The bound that does not wait for the sweep. Publishing mints a fresh path
  -- every time, so without this an account editing its listing in a loop fills
  -- the bucket between two runs of it — the `avatars` mistake, not repeated.
  DELETE FROM storage.objects WHERE bucket_id = 'directory-icons';
  FOR i IN 1..icons_per_account() LOOP
    INSERT INTO storage.objects (bucket_id, name)
    VALUES ('directory-icons', v_alice || '/' || i || '.img');
  END LOOP;

  BEGIN
    INSERT INTO storage.objects (bucket_id, name)
    VALUES ('directory-icons', v_alice || '/over.img');
    RAISE EXCEPTION 'FAIL: an account may hold listing icons without bound';
  EXCEPTION WHEN raise_exception OR disk_full THEN
    IF SQLERRM LIKE 'FAIL:%' THEN RAISE; END IF;
  END;

  SELECT count(*) INTO v_held FROM storage.objects WHERE bucket_id = 'directory-icons';
  IF v_held <> icons_per_account() THEN
    RAISE EXCEPTION 'FAIL: held % icons, ceiling is %', v_held, icons_per_account();
  END IF;

  -- And it is per account, not per bucket.
  INSERT INTO storage.objects (bucket_id, name)
  VALUES ('directory-icons', 'cccc0000-0000-4000-8000-000000000002/mine.img');
  RAISE NOTICE 'ok  an account holds icons_per_account() icons and no more';
END $$;

-- ============================================================
-- 20. Pins
-- ============================================================
-- Either side of a DM pins it and nobody else sees it; fifty to a
-- conversation; and only through `set_pinned`, which holds that cap.

RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '{}', true); END $$;
INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce, signature, key_version)
SELECT 7600 + g, 'cccc0000-0000-4000-8000-000000000002', 'cccc0000-0000-4000-8000-000000000001', 'c', 'n', 's', 1 FROM generate_series(0, 50) AS g;
-- Pinning takes a friendship, as sending does; whatever earlier sections did
-- to this pair, these two are friends for this one.
INSERT INTO friendships (low_id, high_id, requester_id, status)
VALUES ('cccc0000-0000-4000-8000-000000000001', 'cccc0000-0000-4000-8000-000000000002',
        'cccc0000-0000-4000-8000-000000000001', 'accepted')
ON CONFLICT (low_id, high_id) DO UPDATE SET status = 'accepted';

SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  PERFORM set_pinned(7600, true);
  PERFORM set_pinned(7600, true);
  IF (SELECT count(*) FROM dm_message_pins WHERE message_id = 7600) <> 1 THEN
    RAISE EXCEPTION 'FAIL: the pin did not land once';
  END IF;
  BEGIN
    INSERT INTO dm_message_pins (message_id, user_low, user_high)
    VALUES (7601, 'cccc0000-0000-4000-8000-000000000001', 'cccc0000-0000-4000-8000-000000000002');
    RAISE EXCEPTION 'FAIL: a pin was written by hand';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  either side pins, once, and only through set_pinned';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM dm_message_pins WHERE message_id = 7600) THEN
    RAISE EXCEPTION 'FAIL: the other side cannot see the pin';
  END IF;
  PERFORM set_pinned(7600, false);
  RAISE NOTICE 'ok  the other side sees it and may take it down';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000003","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM set_pinned(7600, true);
    RAISE EXCEPTION 'FAIL: a third account pinned somebody else''s DM';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'message_not_found' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  and nobody else touches it';
END $$;

RESET ROLE;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '{}', true); END $$;
INSERT INTO dm_message_pins (message_id, user_low, user_high)
SELECT 7600 + g, 'cccc0000-0000-4000-8000-000000000001', 'cccc0000-0000-4000-8000-000000000002' FROM generate_series(0, 49) AS g;
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM set_pinned(7650, true);
    RAISE EXCEPTION 'FAIL: a fifty-first pin landed';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'pin_limit' THEN RAISE; END IF;
  END;
  PERFORM set_pinned(7600, true);
  RAISE NOTICE 'ok  fifty to a conversation, and re-pinning is not a new one';
END $$;

-- Unfriended — which is also what a block does — neither side may change the
-- pins any more, because each change is shown to the other and rings them.
RESET ROLE;
DELETE FROM friendships
 WHERE low_id = 'cccc0000-0000-4000-8000-000000000001'
   AND high_id = 'cccc0000-0000-4000-8000-000000000002';
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  BEGIN
    PERFORM set_pinned(7600, false);
    RAISE EXCEPTION 'FAIL: an unfriended account changed the pins';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_friends' THEN RAISE; END IF;
  END;
  IF NOT EXISTS (SELECT 1 FROM dm_message_pins WHERE message_id = 7600) THEN
    RAISE EXCEPTION 'FAIL: the unfriended pins are no longer readable';
  END IF;
  RAISE NOTICE 'ok  pins stop changing when the friendship ends, and stay readable';
END $$;

SET LOCAL ROLE authenticated;

-- ============================================================
-- 21. Moderating the directory
-- ============================================================
-- Reports go in through one function and come out only to moderators; a
-- hidden listing leaves everyone's browse but its owner's and a moderator's;
-- and a banned account cannot publish its way back.

RESET ROLE;
-- Erin moderates. She is an auth user and nothing more: no `users` row, which
-- is what makes her a moderator account rather than a Rift account.
INSERT INTO auth.users (id) VALUES
  ('cccc0000-0000-4000-8000-0000000000e1');
INSERT INTO central_admins (user_id, name) VALUES
  ('cccc0000-0000-4000-8000-0000000000e1', 'Erin');
-- Her authenticator, set up the day she was made (030).
INSERT INTO auth.mfa_factors (user_id, factor_type, status) VALUES
  ('cccc0000-0000-4000-8000-0000000000e1', 'totp', 'verified');

-- A moderator's token as Auth signs one after a code: `aal2`, and the code's
-- time in `amr`, [p_code_age] ago. Outside `public`, so the check for
-- anything reachable that nobody granted does not see it.
CREATE SCHEMA rift_test;
GRANT USAGE ON SCHEMA rift_test TO authenticated;
CREATE FUNCTION rift_test.moderator_claims(p_sub UUID, p_code_age INTERVAL DEFAULT '0')
  RETURNS TEXT LANGUAGE sql STABLE AS $f$
  SELECT jsonb_build_object(
    'sub', p_sub, 'role', 'authenticated', 'aal', 'aal2',
    'amr', jsonb_build_array(
      jsonb_build_object('method', 'password',
                         'timestamp', extract(epoch FROM now() - p_code_age)::bigint),
      jsonb_build_object('method', 'totp',
                         'timestamp', extract(epoch FROM now() - p_code_age)::bigint)))::text
$f$;
GRANT EXECUTE ON FUNCTION rift_test.moderator_claims(UUID, INTERVAL) TO authenticated;

DO $$
BEGIN
  BEGIN
    INSERT INTO central_admins (user_id) VALUES ('cccc0000-0000-4000-8000-000000000001');
    RAISE EXCEPTION 'FAIL: a Rift account was made a moderator';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'rift_accounts_cannot_moderate' THEN RAISE; END IF;
  END;
  BEGIN
    INSERT INTO users (id, handle, chat_public_key, signing_public_key)
    VALUES ('cccc0000-0000-4000-8000-0000000000e1', 'erin_sneaky', 'c', 's');
    RAISE EXCEPTION 'FAIL: a moderator claimed a handle';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'moderator_accounts_have_no_profile' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a moderator is never a Rift account, from either side';
END $$;

-- Alice's: a listed server with an icon, a listed bot, and a delisted server.
INSERT INTO public_servers (id, owner_id, supabase_url, server_id, invite_code,
                            name, icon_path, is_listed) VALUES
  ('dddd0000-0000-4000-8000-000000000001', 'cccc0000-0000-4000-8000-000000000001',
   'https://mod.supabase.co', 'dddd0000-0000-4000-8000-0000000000a1', 'code',
   'Bad Place', 'cccc0000-0000-4000-8000-000000000001/icon', TRUE),
  ('dddd0000-0000-4000-8000-000000000002', 'cccc0000-0000-4000-8000-000000000001',
   'https://mod2.supabase.co', 'dddd0000-0000-4000-8000-0000000000a2', 'code',
   'Quiet Place', NULL, FALSE);
INSERT INTO public_bots (id, owner_id, name, source_url) VALUES
  ('dddd0000-0000-4000-8000-000000000003', 'cccc0000-0000-4000-8000-000000000001',
   'badbot', 'https://example.com/badbot');
SET LOCAL ROLE authenticated;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  PERFORM report_listing('server', 'dddd0000-0000-4000-8000-000000000001',
                         'hate', 'the name');
  -- Again, with a different reason: the first is replaced, not joined.
  PERFORM report_listing('server', 'dddd0000-0000-4000-8000-000000000001',
                         'illegal', '  ');
  PERFORM report_listing('bot', 'dddd0000-0000-4000-8000-000000000003',
                         'scam', NULL);

  BEGIN
    PERFORM 1 FROM directory_reports;
    RAISE EXCEPTION 'FAIL: a member can read the reports';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- A delisted listing is invisible to bob, and reporting must not prove it
  -- exists.
  BEGIN
    PERFORM report_listing('server', 'dddd0000-0000-4000-8000-000000000002',
                           'spam', NULL);
    RAISE EXCEPTION 'FAIL: a delisted listing could be reported by a stranger';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'listing_not_found' THEN RAISE; END IF;
  END;

  BEGIN
    PERFORM report_listing('channel', 'dddd0000-0000-4000-8000-000000000001',
                           'spam', NULL);
    RAISE EXCEPTION 'FAIL: an unknown listing kind was accepted';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'unknown_listing_kind' THEN RAISE; END IF;
  END;

  BEGIN
    PERFORM report_listing('server', 'dddd0000-0000-4000-8000-000000000001',
                           'because', NULL);
    RAISE EXCEPTION 'FAIL: a reason off the list was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  IF is_central_admin() OR moderator_name() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a member reads as a moderator';
  END IF;
  BEGIN
    PERFORM moderation_queue();
    RAISE EXCEPTION 'FAIL: a member read the moderation queue';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM moderation_set_hidden('server', 'dddd0000-0000-4000-8000-000000000001',
                                  TRUE, 'mine now');
    RAISE EXCEPTION 'FAIL: a member hid a listing';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  anyone can report what they can see, and nothing more';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM report_listing('server', 'dddd0000-0000-4000-8000-000000000001',
                           'spam', NULL);
    RAISE EXCEPTION 'FAIL: an owner reported their own listing';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'cannot_report_own_listing' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  your own listing is deleted, not reported';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true); END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-0000000000e1","role":"authenticated","aal":"aal1"}', true); END $$;

DO $$
BEGIN
  -- The password alone: the site may learn it is a moderator account, and
  -- nothing more.
  IF moderator_name() IS DISTINCT FROM 'Erin' THEN
    RAISE EXCEPTION 'FAIL: a moderator account does not know its own name';
  END IF;
  IF is_central_admin() THEN
    RAISE EXCEPTION 'FAIL: a password-only session counts as a moderator';
  END IF;
  BEGIN
    PERFORM moderation_queue();
    RAISE EXCEPTION 'FAIL: a password-only session read the queue';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  moderating needs the second factor, not only the password';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true); END $$;

DO $$
DECLARE
  v_queue JSONB;
  v_item  JSONB;
BEGIN
  IF NOT is_central_admin() THEN
    RAISE EXCEPTION 'FAIL: a moderator does not read as one';
  END IF;

  v_queue := moderation_queue();
  IF jsonb_array_length(v_queue) <> 2 THEN
    RAISE EXCEPTION 'FAIL: expected two listings in the queue, got %', v_queue;
  END IF;
  SELECT i INTO v_item FROM jsonb_array_elements(v_queue) i
   WHERE i -> 'listing' ->> 'kind' = 'server';
  IF (v_item ->> 'report_count')::int <> 1 THEN
    RAISE EXCEPTION 'FAIL: a replaced report was counted twice';
  END IF;
  IF v_item -> 'reports' -> 0 ->> 'reason' <> 'illegal'
     OR v_item -> 'reports' -> 0 ->> 'details' IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: the replacement did not take, or blank details were kept';
  END IF;
  IF v_item -> 'reports' -> 0 ->> 'reporter_handle' <> 'bob_test'
     OR v_item -> 'listing' ->> 'owner_handle' <> 'alice_test' THEN
    RAISE EXCEPTION 'FAIL: the queue does not say who reported whom';
  END IF;
  -- A moderator sees a delisted listing too, which a member does not.
  IF NOT EXISTS (SELECT 1 FROM public_servers
                  WHERE id = 'dddd0000-0000-4000-8000-000000000002') THEN
    RAISE EXCEPTION 'FAIL: a moderator cannot see a delisted listing';
  END IF;

  PERFORM moderation_set_hidden('server', 'dddd0000-0000-4000-8000-000000000001',
                                TRUE, 'Hateful name');
  -- What the bot's card showed: its reports, and the newest of them.
  SELECT i INTO v_item FROM jsonb_array_elements(v_queue) i
   WHERE i -> 'listing' ->> 'kind' = 'bot';
  IF moderation_dismiss('bot', 'dddd0000-0000-4000-8000-000000000003',
       ARRAY(SELECT (r ->> 'id')::uuid FROM jsonb_array_elements(v_item -> 'reports') r),
       (v_item -> 'reports' -> 0 ->> 'created_at')::timestamptz) <> 0 THEN
    RAISE EXCEPTION 'FAIL: dismissing what was shown left a report open';
  END IF;

  IF jsonb_array_length(moderation_queue()) <> 0 THEN
    RAISE EXCEPTION 'FAIL: hiding and dismissing left reports open';
  END IF;
  IF jsonb_array_length(moderation_hidden()) <> 1 THEN
    RAISE EXCEPTION 'FAIL: the hidden list does not show the one hidden listing';
  END IF;
  IF (SELECT icon_path FROM public_servers
       WHERE id = 'dddd0000-0000-4000-8000-000000000001') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: hiding kept the icon';
  END IF;
  RAISE NOTICE 'ok  a moderator reads the queue, hides, and dismisses';
END $$;

-- ── 030: how long a moderator session lasts, a new moderator's day, and
-- what "Keep it up" closes ───────────────────────────────────────────

DO $$
BEGIN
  PERFORM set_config('request.jwt.claims',
    rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1', '13 hours'), true);
  IF is_central_admin() THEN
    RAISE EXCEPTION 'FAIL: a code from 13 hours ago still moderates';
  END IF;
  BEGIN
    PERFORM moderation_queue();
    RAISE EXCEPTION 'FAIL: a session past its hours read the queue';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  PERFORM set_config('request.jwt.claims',
    rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1', '11 hours'), true);
  IF NOT is_central_admin() THEN
    RAISE EXCEPTION 'FAIL: a code from 11 hours ago no longer moderates';
  END IF;
  -- An `aal2` token with no code in it, or one shaped wrongly, is a no and
  -- never an error.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-0000000000e1","role":"authenticated","aal":"aal2"}', true);
  IF is_central_admin() THEN
    RAISE EXCEPTION 'FAIL: an aal2 token without its code''s time moderates';
  END IF;
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-0000000000e1","role":"authenticated","aal":"aal2",'
    '"amr":[1,"totp",{"method":"totp","timestamp":"soon"},{"method":"password","timestamp":9999999999}]}',
    true);
  IF is_central_admin() THEN
    RAISE EXCEPTION 'FAIL: a malformed amr moderates';
  END IF;
  RAISE NOTICE 'ok  a moderator session ends twelve hours after its code';
END $$;

RESET ROLE;
-- Fay was made two days ago and never set up an authenticator; Gus an hour
-- ago, and has not yet.
INSERT INTO auth.users (id) VALUES
  ('cccc0000-0000-4000-8000-0000000000f1'), ('cccc0000-0000-4000-8000-0000000000f2');
INSERT INTO central_admins (user_id, name, created_at, enrol_by) VALUES
  ('cccc0000-0000-4000-8000-0000000000f1', 'Fay', now() - INTERVAL '2 days', now() - INTERVAL '1 day'),
  ('cccc0000-0000-4000-8000-0000000000f2', 'Gus', now() - INTERVAL '1 hour', now() + INTERVAL '23 hours');
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-0000000000f1","role":"authenticated","aal":"aal1"}', true);
  IF moderator_name() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a moderator past their day with no authenticator is still one';
  END IF;
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-0000000000f2","role":"authenticated","aal":"aal1"}', true);
  IF moderator_name() IS DISTINCT FROM 'Gus' THEN
    RAISE EXCEPTION 'FAIL: a new moderator cannot reach the authenticator set-up';
  END IF;
END $$;

-- Both set one up now: in time for Gus, too late for Fay.
RESET ROLE;
INSERT INTO auth.mfa_factors (user_id, factor_type, status) VALUES
  ('cccc0000-0000-4000-8000-0000000000f1', 'totp', 'verified'),
  ('cccc0000-0000-4000-8000-0000000000f2', 'totp', 'verified');
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  PERFORM set_config('request.jwt.claims',
    rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000f1'), true);
  IF is_central_admin() OR moderator_name() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: an authenticator set up after the deadline made a moderator';
  END IF;
  PERFORM set_config('request.jwt.claims',
    rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000f2'), true);
  IF NOT is_central_admin() THEN
    RAISE EXCEPTION 'FAIL: a moderator who set up in time does not moderate';
  END IF;
  RAISE NOTICE 'ok  a new moderator has a day to set up an authenticator';
END $$;

-- Carol reports too, so a report can arrive while a card is on screen.
RESET ROLE;
DELETE FROM central_admins
 WHERE user_id IN ('cccc0000-0000-4000-8000-0000000000f1', 'cccc0000-0000-4000-8000-0000000000f2');
INSERT INTO auth.users (id) VALUES ('cccc0000-0000-4000-8000-0000000000c3');
INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
  ('cccc0000-0000-4000-8000-0000000000c3', 'carol_test', 'chat-carol', 'sign-carol');
SET LOCAL ROLE authenticated;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;
DO $$ BEGIN
  PERFORM report_listing('bot', 'dddd0000-0000-4000-8000-000000000003', 'spam', NULL);
END $$;

-- Everything in this transaction happens at one `now()`, so the report is
-- moved back a minute: the moderator's page loaded after it.
RESET ROLE;
UPDATE directory_reports SET created_at = now() - INTERVAL '1 minute'
 WHERE resolved_at IS NULL;
SET LOCAL ROLE authenticated;

DO $$
DECLARE v JSONB;
BEGIN
  PERFORM set_config('request.jwt.claims',
    rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true);
  SELECT i INTO v FROM jsonb_array_elements(moderation_queue()) i
   WHERE i -> 'listing' ->> 'id' = 'dddd0000-0000-4000-8000-000000000003';
  PERFORM set_config('rift_test.shown_ids',
    (SELECT string_agg(r ->> 'id', ',') FROM jsonb_array_elements(v -> 'reports') r), true);
  PERFORM set_config('rift_test.shown_at', v -> 'reports' -> 0 ->> 'created_at', true);
  -- While the card is read: Bob reports it again, as something worse, and
  -- Carol reports it for the first time.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true);
  PERFORM report_listing('bot', 'dddd0000-0000-4000-8000-000000000003', 'illegal', 'worse');
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-0000000000c3","role":"authenticated"}', true);
  PERFORM report_listing('bot', 'dddd0000-0000-4000-8000-000000000003', 'hate', NULL);
END $$;

-- The reported icon: an old object no listing names any more, which Carol's
-- snapshot names.
RESET ROLE;
INSERT INTO storage.objects (bucket_id, name, created_at) VALUES
  ('directory-icons', 'cccc0000-0000-4000-8000-0000000000c3/reported-icon', now() - INTERVAL '2 hours');
UPDATE directory_reports
   SET snapshot = snapshot || '{"icon_path":"cccc0000-0000-4000-8000-0000000000c3/reported-icon"}'
 WHERE reporter_id = 'cccc0000-0000-4000-8000-0000000000c3' AND resolved_at IS NULL;
DO $$
BEGIN
  IF 'cccc0000-0000-4000-8000-0000000000c3/reported-icon' IN (SELECT expired_directory_icons()) THEN
    RAISE EXCEPTION 'FAIL: the sweep takes an icon an open report names';
  END IF;
END $$;
SET LOCAL ROLE authenticated;

DO $$
DECLARE
  v_left INTEGER;
  v      JSONB;
BEGIN
  PERFORM set_config('request.jwt.claims',
    rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true);
  BEGIN
    PERFORM moderation_dismiss('bot', 'dddd0000-0000-4000-8000-000000000003', '{}', now());
    RAISE EXCEPTION 'FAIL: Keep it up with no reports named was accepted';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'no_reports_given' THEN RAISE; END IF;
  END;
  v_left := moderation_dismiss('bot', 'dddd0000-0000-4000-8000-000000000003',
              string_to_array(current_setting('rift_test.shown_ids'), ',')::uuid[],
              current_setting('rift_test.shown_at')::timestamptz);
  IF v_left <> 2 THEN
    RAISE EXCEPTION 'FAIL: Keep it up closed reports the moderator was not shown (% left)', v_left;
  END IF;
  SELECT i INTO v FROM jsonb_array_elements(moderation_queue()) i
   WHERE i -> 'listing' ->> 'id' = 'dddd0000-0000-4000-8000-000000000003';
  IF v -> 'reports' -> 0 ->> 'reason' NOT IN ('illegal', 'hate')
     OR jsonb_array_length(v -> 'reports') <> 2 THEN
    RAISE EXCEPTION 'FAIL: the queue does not show the two reports left open: %', v;
  END IF;
  v_left := moderation_dismiss('bot', 'dddd0000-0000-4000-8000-000000000003',
              ARRAY(SELECT (r ->> 'id')::uuid FROM jsonb_array_elements(v -> 'reports') r),
              (v -> 'reports' -> 0 ->> 'created_at')::timestamptz);
  IF v_left <> 0 THEN
    RAISE EXCEPTION 'FAIL: dismissing what was shown left % open', v_left;
  END IF;
  RAISE NOTICE 'ok  Keep it up closes only the reports the moderator was shown';
END $$;

RESET ROLE;
DO $$
BEGIN
  IF 'cccc0000-0000-4000-8000-0000000000c3/reported-icon' NOT IN (SELECT expired_directory_icons()) THEN
    RAISE EXCEPTION 'FAIL: a reported icon outlives its report';
  END IF;
  RAISE NOTICE 'ok  the sweep keeps a reported icon until its report is closed';
END $$;
DELETE FROM storage.objects WHERE name = 'cccc0000-0000-4000-8000-0000000000c3/reported-icon';
-- Bob's report here is not one the quota test further down counts on.
DELETE FROM directory_reports
 WHERE reporter_id = 'cccc0000-0000-4000-8000-000000000002' AND details = 'worse';
DELETE FROM users WHERE id = 'cccc0000-0000-4000-8000-0000000000c3';
DELETE FROM auth.users
 WHERE id IN ('cccc0000-0000-4000-8000-0000000000c3', 'cccc0000-0000-4000-8000-0000000000f1',
              'cccc0000-0000-4000-8000-0000000000f2');
SET LOCAL ROLE authenticated;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM public_servers
              WHERE id = 'dddd0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: a hidden listing is still in a member''s browse';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public_bots
                  WHERE id = 'dddd0000-0000-4000-8000-000000000003') THEN
    RAISE EXCEPTION 'FAIL: a dismissed listing left the browse';
  END IF;
  -- Reporting what is already hidden asks for nothing, and files nothing:
  -- bob can still see its id, but there is nobody left to act.
  PERFORM report_listing('server', 'dddd0000-0000-4000-8000-000000000001',
                         'hate', 'still bad');
  RAISE NOTICE 'ok  hidden means gone from everyone else''s browse';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
DECLARE v public_bots;
BEGIN
  IF (SELECT hidden_reason FROM public_servers
       WHERE id = 'dddd0000-0000-4000-8000-000000000001') <> 'Hateful name' THEN
    RAISE EXCEPTION 'FAIL: the owner cannot see that, and why, their listing was hidden';
  END IF;
  -- Republishing edits the listing and does not bring it back.
  PERFORM publish_server('https://mod.supabase.co',
                         'dddd0000-0000-4000-8000-0000000000a1',
                         'code', 'Nice Place', NULL, NULL, '{}', 1, TRUE);
  IF (SELECT hidden_at FROM public_servers
       WHERE id = 'dddd0000-0000-4000-8000-000000000001') IS NULL THEN
    RAISE EXCEPTION 'FAIL: republishing undid a moderator';
  END IF;
  v := publish_bot('dddd0000-0000-4000-8000-000000000003', 'badbot',
                   'https://example.com/badbot', 'edited');
  -- Nor does deleting it and publishing again, which would make a fresh row
  -- that no moderator had ever marked.
  DELETE FROM public_servers WHERE id = 'dddd0000-0000-4000-8000-000000000001';
  IF NOT EXISTS (SELECT 1 FROM public_servers
                  WHERE id = 'dddd0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: an owner deleted a hidden listing, and could publish it afresh';
  END IF;
  RAISE NOTICE 'ok  the owner sees why, and neither republishing nor deleting undoes it';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true); END $$;

DO $$
BEGIN
  PERFORM moderation_set_banned('cccc0000-0000-4000-8000-000000000001', TRUE,
                                'Repeated hateful listings');
  IF EXISTS (SELECT 1 FROM public_bots
              WHERE owner_id = 'cccc0000-0000-4000-8000-000000000001'
                AND hidden_at IS NULL)
     OR EXISTS (SELECT 1 FROM public_servers
                 WHERE owner_id = 'cccc0000-0000-4000-8000-000000000001'
                   AND hidden_at IS NULL) THEN
    RAISE EXCEPTION 'FAIL: a ban left the account''s listings up';
  END IF;
  IF moderation_bans() -> 0 ->> 'handle' <> 'alice_test'
     OR moderation_bans() -> 0 ->> 'banned_by' <> 'Erin' THEN
    RAISE EXCEPTION 'FAIL: the ban list does not say who was banned, and by whom';
  END IF;
  RAISE NOTICE 'ok  a ban takes every listing down';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;

DO $$
BEGIN
  BEGIN
    PERFORM publish_bot(NULL, 'newbot', 'https://example.com/newbot');
    RAISE EXCEPTION 'FAIL: a banned account listed a bot';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'publisher_banned' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM publish_server('https://new.supabase.co', gen_random_uuid(),
                           'code', 'New', NULL, NULL, '{}', 0, TRUE);
    RAISE EXCEPTION 'FAIL: a banned account listed a server';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'publisher_banned' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a banned account cannot publish';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true); END $$;

DO $$
BEGIN
  PERFORM moderation_set_banned('cccc0000-0000-4000-8000-000000000001', FALSE);
  IF EXISTS (SELECT 1 FROM public_bots
              WHERE owner_id = 'cccc0000-0000-4000-8000-000000000001'
                AND hidden_at IS NULL) THEN
    RAISE EXCEPTION 'FAIL: lifting a ban brought listings back';
  END IF;
  PERFORM moderation_set_hidden('bot', 'dddd0000-0000-4000-8000-000000000003', FALSE);
  IF (SELECT hidden_at FROM public_bots
       WHERE id = 'dddd0000-0000-4000-8000-000000000003') IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a listing could not be shown again';
  END IF;
  RAISE NOTICE 'ok  lifting a ban restores publishing, and listings come back one by one';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  i   INTEGER;
  v_q INTEGER;
BEGIN
  -- The ceiling is read as the owner: it is not granted, since the client
  -- learns it by being refused rather than by counting.
  RESET ROLE;
  v_q := daily_report_quota();
  INSERT INTO public_bots (owner_id, name, source_url)
  SELECT 'cccc0000-0000-4000-8000-000000000001', 'quota' || g, 'https://example.com'
    FROM generate_series(1, v_q + 1) g;
  SET LOCAL ROLE authenticated;

  -- Bob has filed two today already (the server and the bot above).
  FOR i IN 1..v_q - 2 LOOP
    PERFORM report_listing('bot', (SELECT id FROM public_bots
                                    WHERE name = 'quota' || i), 'spam', NULL);
  END LOOP;
  BEGIN
    PERFORM report_listing('bot', (SELECT id FROM public_bots
                                    WHERE name = 'quota' || v_q),
                           'spam', NULL);
    RAISE EXCEPTION 'FAIL: reports past the daily ceiling were accepted';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'report_limit_reached' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  twenty reports a day';
END $$;

-- ============================================================
-- 22. The second factor's lockout
-- ============================================================
-- Five wrong authenticator codes in fifteen minutes lock the account, the
-- right code included; only Supabase Auth may ask.

RESET ROLE;
INSERT INTO auth.users (id) VALUES ('cccc0000-0000-4000-8000-0000000000e2');
SET LOCAL ROLE authenticated;

DO $$
BEGIN
  BEGIN
    PERFORM hook_mfa_verification_attempt(
      '{"user_id":"cccc0000-0000-4000-8000-0000000000e2","valid":false}');
    RAISE EXCEPTION 'FAIL: a member could feed the lockout hook';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM 1 FROM mfa_failed_attempts;
    RAISE EXCEPTION 'FAIL: a member can read the failed attempts';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a member cannot reach the lockout';
END $$;

-- Supabase Auth's role belongs to the database's superuser on a real stack, so
-- the test cannot become it; it checks the grant and runs the rest as owner.
RESET ROLE;

DO $$
BEGIN
  IF NOT has_function_privilege('supabase_auth_admin',
       'hook_mfa_verification_attempt(jsonb)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: Supabase Auth cannot call the lockout hook';
  END IF;
  RAISE NOTICE 'ok  Supabase Auth can call the lockout hook';
END $$;

DO $$
DECLARE
  v_wrong JSONB := '{"user_id":"cccc0000-0000-4000-8000-0000000000e2",
                     "factor_id":"f","factor_type":"totp","valid":false}';
  v_right JSONB := '{"user_id":"cccc0000-0000-4000-8000-0000000000e2",
                     "factor_id":"f","factor_type":"totp","valid":true}';
BEGIN
  -- Four wrong and a right one: the count starts again.
  FOR i IN 1..4 LOOP
    IF hook_mfa_verification_attempt(v_wrong) ->> 'decision' <> 'continue' THEN
      RAISE EXCEPTION 'FAIL: locked after only % wrong codes', i;
    END IF;
  END LOOP;
  IF hook_mfa_verification_attempt(v_right) ->> 'decision' <> 'continue' THEN
    RAISE EXCEPTION 'FAIL: the right code was refused before any lock';
  END IF;

  FOR i IN 1..4 LOOP
    IF hook_mfa_verification_attempt(v_wrong) ->> 'decision' <> 'continue' THEN
      RAISE EXCEPTION 'FAIL: a right code did not clear the count';
    END IF;
  END LOOP;
  IF hook_mfa_verification_attempt(v_wrong) ->> 'decision' <> 'reject' THEN
    RAISE EXCEPTION 'FAIL: the fifth wrong code did not lock';
  END IF;
  IF hook_mfa_verification_attempt(v_right) ->> 'decision' <> 'reject' THEN
    RAISE EXCEPTION 'FAIL: the right code got through a lock';
  END IF;
  RAISE NOTICE 'ok  five wrong codes lock the second factor, the right one included';
END $$;

-- Fifteen minutes on.
UPDATE mfa_failed_attempts SET failed_at = failed_at - INTERVAL '16 minutes';

DO $$
BEGIN
  IF hook_mfa_verification_attempt(
       '{"user_id":"cccc0000-0000-4000-8000-0000000000e2","valid":true}')
       ->> 'decision' <> 'continue' THEN
    RAISE EXCEPTION 'FAIL: the lock outlived its window';
  END IF;
  RAISE NOTICE 'ok  the lock lifts after fifteen minutes';
END $$;

RESET ROLE;

-- ============================================================
-- Bug reports (008)
-- ============================================================
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

DO $$
DECLARE
  v_id    UUID;
  v_other UUID := gen_random_uuid();
  v_bob   TEXT := 'cccc0000-0000-4000-8000-000000000002';
BEGIN
  v_id := submit_bug_report('  The share stopped when the game opened  ',
                            '1.4.0-beta.6+12', 'windows 10');
  PERFORM set_config('test.bug_report', v_id::text, true);

  BEGIN
    PERFORM 1 FROM bug_reports;
    RAISE EXCEPTION 'FAIL: a member can read bug reports';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- Own folder, own report: up to the file limit.
  FOR i IN 1..4 LOOP  -- bug_report_file_limit(), which members cannot call
    INSERT INTO storage.objects (bucket_id, name, owner)
    VALUES ('bug-reports', v_bob || '/' || v_id || '/rift-' || i || '.log.gz',
            v_bob::uuid);
  END LOOP;
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner)
    VALUES ('bug-reports', v_bob || '/' || v_id || '/one-more.log.gz', v_bob::uuid);
    RAISE EXCEPTION 'FAIL: a report took more files than its limit';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  -- A report that is not bob's, or no report at all.
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner)
    VALUES ('bug-reports', v_bob || '/' || v_other || '/x.log.gz', v_bob::uuid);
    RAISE EXCEPTION 'FAIL: a file went under a report that does not exist';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner)
    VALUES ('bug-reports', 'cccc0000-0000-4000-8000-000000000001/' || v_id || '/x.log.gz',
            v_bob::uuid);
    RAISE EXCEPTION 'FAIL: a file went into someone else''s folder';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner)
    VALUES ('bug-reports', v_bob || '/loose.log.gz', v_bob::uuid);
    RAISE EXCEPTION 'FAIL: a file went in outside any report';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    PERFORM moderation_bug_reports();
    RAISE EXCEPTION 'FAIL: a member read the bug reports';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM moderation_resolve_bug_report(v_id, TRUE);
    RAISE EXCEPTION 'FAIL: a member resolved a bug report';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM moderation_delete_bug_report(v_id);
    RAISE EXCEPTION 'FAIL: a member deleted a bug report';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM submit_bug_report('   ', '1.4.0', 'linux');
    RAISE EXCEPTION 'FAIL: an empty report was accepted';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  RAISE NOTICE 'ok  a member sends a report and its files into their own folder, and reads nothing';
END $$;

-- Alice can see none of bob's files; bob can see his own.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000001","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM storage.objects WHERE bucket_id = 'bug-reports') THEN
    RAISE EXCEPTION 'FAIL: a member can see another member''s bug report files';
  END IF;
  RAISE NOTICE 'ok  a report''s files are hidden from other members';
END $$;

-- A report's folder takes nothing once its hour is up.
RESET ROLE;
UPDATE bug_reports SET created_at = now() - INTERVAL '2 hours';
DELETE FROM storage.objects
 WHERE bucket_id = 'bug-reports' AND name LIKE '%/rift-4.log.gz';
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;
DO $$
DECLARE v_id TEXT := current_setting('test.bug_report');
BEGIN
  IF (SELECT count(*) FROM storage.objects WHERE bucket_id = 'bug-reports') <> 3 THEN
    RAISE EXCEPTION 'FAIL: the reporter cannot read their own files back';
  END IF;
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner)
    VALUES ('bug-reports', 'cccc0000-0000-4000-8000-000000000002/' || v_id || '/late.log.gz',
            'cccc0000-0000-4000-8000-000000000002');
    RAISE EXCEPTION 'FAIL: a report took a file after its hour';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- Ten a day; the one sent above has aged out of the day's count only if
  -- it is a day old, so it still counts.
  FOR i IN 2..10 LOOP  -- daily_bug_report_quota()
    PERFORM submit_bug_report('again ' || i, '1.4.0', 'linux');
  END LOOP;
  BEGIN
    PERFORM submit_bug_report('one too many', '1.4.0', 'linux');
    RAISE EXCEPTION 'FAIL: the daily ceiling let an eleventh report through';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'bug_report_limit_reached' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a report takes files for an hour, and ten reports a day';
END $$;

-- The moderator reads them with a second factor, and only with one.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-0000000000e1","role":"authenticated","aal":"aal1"}', true); END $$;
DO $$
BEGIN
  BEGIN
    PERFORM moderation_bug_reports();
    RAISE EXCEPTION 'FAIL: a moderator read bug reports without the second factor';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  IF EXISTS (SELECT 1 FROM storage.objects WHERE bucket_id = 'bug-reports') THEN
    RAISE EXCEPTION 'FAIL: a moderator read bug report files without the second factor';
  END IF;
  RAISE NOTICE 'ok  bug reports need the moderator''s second factor';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true); END $$;
DO $$
DECLARE
  v_id   TEXT := current_setting('test.bug_report');
  v_list JSONB;
  v_one  JSONB;
BEGIN
  v_list := moderation_bug_reports();
  IF jsonb_array_length(v_list) <> 10 THEN
    RAISE EXCEPTION 'FAIL: the moderator saw % reports', jsonb_array_length(v_list);
  END IF;
  SELECT r INTO v_one FROM jsonb_array_elements(v_list) r WHERE r ->> 'id' = v_id;
  IF v_one ->> 'description' <> 'The share stopped when the game opened'
     OR v_one ->> 'reporter_handle' <> 'bob_test'
     OR jsonb_array_length(v_one -> 'files') <> 3 THEN
    RAISE EXCEPTION 'FAIL: a report read back wrong: %', v_one;
  END IF;
  IF (SELECT count(*) FROM storage.objects WHERE bucket_id = 'bug-reports') <> 3 THEN
    RAISE EXCEPTION 'FAIL: the moderator cannot read the files';
  END IF;

  PERFORM moderation_resolve_bug_report(v_id::uuid, TRUE);
  v_list := moderation_bug_reports();
  IF v_list -> -1 ->> 'id' <> v_id OR v_list -> -1 ->> 'resolved_by' <> 'Erin' THEN
    RAISE EXCEPTION 'FAIL: a resolved report did not sink to the end: %', v_list -> -1;
  END IF;
  PERFORM moderation_resolve_bug_report(v_id::uuid, FALSE);
  IF (SELECT r ->> 'resolved_at' FROM jsonb_array_elements(moderation_bug_reports()) r
       WHERE r ->> 'id' = v_id) IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a report could not be opened again';
  END IF;

  -- Deleting one takes it off the list at once; deleting it again says so.
  PERFORM moderation_delete_bug_report(
    (SELECT (r ->> 'id')::uuid FROM jsonb_array_elements(moderation_bug_reports()) r
      WHERE r ->> 'description' = 'again 2'));
  IF jsonb_array_length(moderation_bug_reports()) <> 9
     OR EXISTS (SELECT 1 FROM jsonb_array_elements(moderation_bug_reports()) r
                 WHERE r ->> 'description' = 'again 2') THEN
    RAISE EXCEPTION 'FAIL: a deleted bug report is still listed';
  END IF;
  BEGIN
    PERFORM moderation_delete_bug_report('cccc0000-0000-4000-8000-00000000ffff');
    RAISE EXCEPTION 'FAIL: deleting a report that is not there passed silently';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'bug_report_not_found' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a moderator reads every report and its files, resolves them and deletes them';
END $$;

-- A deleted report still counts against its sender's day, and the table
-- that remembers it is nobody's to read.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  BEGIN
    PERFORM submit_bug_report('after a delete', '1.4.0', 'linux');
    RAISE EXCEPTION 'FAIL: deleting a report gave its sender a slot back';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'bug_report_limit_reached' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM 1 FROM bug_report_deletions;
    RAISE EXCEPTION 'FAIL: a member read bug_report_deletions';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  a deleted bug report still counts against the sender''s day';
END $$;

-- Several at once: a member cannot, a moderator can, all in one call, and
-- each still counts against its sender's day.
DO $$
BEGIN
  BEGIN
    PERFORM moderation_delete_bug_reports(ARRAY['cccc0000-0000-4000-8000-00000000ffff']::uuid[]);
    RAISE EXCEPTION 'FAIL: a member deleted bug reports';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
END $$;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true); END $$;
DO $$
DECLARE
  v_ids  UUID[];
  v_gone INTEGER;
BEGIN
  SELECT array_agg((r ->> 'id')::uuid) INTO v_ids
    FROM jsonb_array_elements(moderation_bug_reports()) r
   WHERE r ->> 'description' IN ('again 3', 'again 4');
  v_gone := moderation_delete_bug_reports(v_ids || 'cccc0000-0000-4000-8000-00000000ffff'::uuid);
  IF v_gone <> 2 OR jsonb_array_length(moderation_bug_reports()) <> 7 THEN
    RAISE EXCEPTION 'FAIL: deleting two reports at once took % and left %',
      v_gone, jsonb_array_length(moderation_bug_reports());
  END IF;
  BEGIN
    PERFORM moderation_delete_bug_reports(ARRAY[]::uuid[]);
    RAISE EXCEPTION 'FAIL: an empty delete passed silently';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'no_bug_reports_given' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM moderation_delete_bug_reports(
      ARRAY(SELECT gen_random_uuid() FROM generate_series(1, 501)));
    RAISE EXCEPTION 'FAIL: a delete took more than the limit';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'too_many_bug_reports' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a moderator deletes several bug reports in one call, and only a moderator';
END $$;
RESET ROLE;
DO $$
BEGIN
  IF (SELECT count(*) FROM bug_report_deletions
       WHERE reporter_id = 'cccc0000-0000-4000-8000-000000000002') <> 3 THEN
    RAISE EXCEPTION 'FAIL: deleted reports were not all counted for their sender';
  END IF;
  RAISE NOTICE 'ok  reports deleted together each still count against the sender''s day';
END $$;
SET LOCAL ROLE authenticated;
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;

-- Retention: a report past 90 days goes, and its files are then the sweep's.
RESET ROLE;
DO $$
DECLARE
  v_id  TEXT := current_setting('test.bug_report');
  v_job TEXT;
BEGIN
  SELECT command INTO v_job FROM cron.job WHERE jobname = 'central-bug-report-retention';
  IF v_job IS NULL THEN
    RAISE EXCEPTION 'FAIL: no retention job for bug reports';
  END IF;
  IF EXISTS (SELECT 1 FROM expired_bug_report_files()) THEN
    RAISE EXCEPTION 'FAIL: files of a live report were offered to the sweep';
  END IF;
  UPDATE bug_reports SET created_at = now() - INTERVAL '91 days' WHERE id = v_id::uuid;
  UPDATE storage.objects SET created_at = now() - INTERVAL '91 days'
   WHERE bucket_id = 'bug-reports';
  EXECUTE v_job;
  IF EXISTS (SELECT 1 FROM bug_reports WHERE id = v_id::uuid) THEN
    RAISE EXCEPTION 'FAIL: retention kept a report past 90 days';
  END IF;
  IF (SELECT count(*) FROM expired_bug_report_files()) <> 3 THEN
    RAISE EXCEPTION 'FAIL: the sweep was not offered the expired report''s files';
  END IF;
  IF has_function_privilege('authenticated',
       'expired_bug_report_files(integer, interval)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: a member can list expired bug report files';
  END IF;
  RAISE NOTICE 'ok  reports go after 90 days and their files go to the sweep';
END $$;

-- ── The accounts list ───────────────────────────────────────
-- Every Rift account, with when it was last active, for a moderator only.
RESET ROLE;
UPDATE auth.users SET email = 'alice@example.com', email_confirmed_at = now(),
       last_sign_in_at = now() - INTERVAL '10 days'
 WHERE id = 'cccc0000-0000-4000-8000-000000000001';
-- Signed in ten days ago, refreshed an hour ago: active an hour ago.
INSERT INTO auth.sessions (user_id, updated_at, refreshed_at) VALUES
  ('cccc0000-0000-4000-8000-000000000001', now() - INTERVAL '2 days',
   (now() - INTERVAL '1 hour') AT TIME ZONE 'UTC');
SET LOCAL ROLE authenticated;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  BEGIN
    PERFORM moderation_accounts();
    RAISE EXCEPTION 'FAIL: a member read the accounts list';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  IF has_function_privilege('anon', 'moderation_accounts()', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: anon can call moderation_accounts';
  END IF;
  RAISE NOTICE 'ok  only a moderator reads the accounts list';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true); END $$;
DO $$
DECLARE
  v_list  JSONB := moderation_accounts();
  v_alice JSONB;
BEGIN
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_list) r
              WHERE r ->> 'id' = 'cccc0000-0000-4000-8000-0000000000e1') THEN
    RAISE EXCEPTION 'FAIL: a moderator account is listed as a Rift account';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM jsonb_array_elements(v_list) r
                  WHERE r ->> 'id' = 'cccc0000-0000-4000-8000-000000000003'
                    AND r -> 'handle' = 'null'::jsonb) THEN
    RAISE EXCEPTION 'FAIL: an account without a handle is missing';
  END IF;
  SELECT r INTO v_alice FROM jsonb_array_elements(v_list) r
   WHERE r ->> 'id' = 'cccc0000-0000-4000-8000-000000000001';
  IF v_alice ->> 'handle' IS DISTINCT FROM 'alice_test'
     OR v_alice ->> 'email' IS DISTINCT FROM 'alice@example.com'
     OR (v_alice ->> 'sessions')::int <> 1 THEN
    RAISE EXCEPTION 'FAIL: alice''s row is wrong: %', v_alice;
  END IF;
  IF (v_alice ->> 'last_active_at')::timestamptz < now() - INTERVAL '2 hours' THEN
    RAISE EXCEPTION 'FAIL: last active ignored a session refresh: %', v_alice ->> 'last_active_at';
  END IF;
  RAISE NOTICE 'ok  a moderator lists Rift accounts, last active from their sessions';
END $$;

-- ============================================================
-- A directory ban outlives the account (010)
-- ============================================================
-- mallory is banned with a server listed, deletes her account, and comes back
-- under the same address in another case.

RESET ROLE;
SELECT set_config('request.jwt.claims', '', true);
INSERT INTO auth.users (id, email) VALUES
  ('eeee0000-0000-4000-8000-000000000001', 'Mallory@Example.com');
INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
  ('eeee0000-0000-4000-8000-000000000001', 'mallory_test', 'chat-m', 'sign-m');
INSERT INTO public_servers (owner_id, supabase_url, server_id, invite_code, name)
VALUES ('eeee0000-0000-4000-8000-000000000001', 'https://mallory.example.com',
        'eeee0000-0000-4000-8000-0000000000a1', 'code', 'Bad Place');

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true); END $$;
SET LOCAL ROLE authenticated;
SELECT moderation_set_banned('eeee0000-0000-4000-8000-000000000001', TRUE, 'Scam listings');

RESET ROLE;
DO $$
BEGIN
  DELETE FROM auth.users WHERE id = 'eeee0000-0000-4000-8000-000000000001';
  IF EXISTS (SELECT 1 FROM users WHERE id = 'eeee0000-0000-4000-8000-000000000001') THEN
    RAISE EXCEPTION 'FAIL: deleting a banned account was blocked';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM directory_ban_marks
                  WHERE kind = 'email'
                    AND email_sha256 = ban_mark_email_hash('mallory@example.com')
                    AND reason = 'Scam listings')
     OR NOT EXISTS (SELECT 1 FROM directory_ban_marks
                     WHERE kind = 'server'
                       AND supabase_url = 'https://mallory.example.com'
                       AND server_id = 'eeee0000-0000-4000-8000-0000000000a1') THEN
    RAISE EXCEPTION 'FAIL: deleting a banned account left no mark of the ban';
  END IF;
  IF EXISTS (SELECT 1 FROM directory_ban_marks WHERE email_sha256 LIKE '%@%') THEN
    RAISE EXCEPTION 'FAIL: a mark holds an address';
  END IF;
  RAISE NOTICE 'ok  a banned account deleted leaves its address, hashed, and its servers';

  -- An account that was never banned leaves nothing.
  INSERT INTO auth.users (id, email) VALUES
    ('eeee0000-0000-4000-8000-000000000003', 'innocent@example.com');
  INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
    ('eeee0000-0000-4000-8000-000000000003', 'innocent_test', 'chat-i', 'sign-i');
  DELETE FROM auth.users WHERE id = 'eeee0000-0000-4000-8000-000000000003';
  IF EXISTS (SELECT 1 FROM directory_ban_marks
              WHERE email_sha256 = ban_mark_email_hash('innocent@example.com')) THEN
    RAISE EXCEPTION 'FAIL: an account nobody banned left a mark';
  END IF;
  RAISE NOTICE 'ok  an account nobody banned leaves nothing behind';

  -- The same address again, in another case.
  INSERT INTO auth.users (id, email) VALUES
    ('eeee0000-0000-4000-8000-000000000002', ' mallory@example.COM');
  INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
    ('eeee0000-0000-4000-8000-000000000002', 'mallory_again', 'chat-m2', 'sign-m2');
  IF NOT EXISTS (SELECT 1 FROM directory_bans
                  WHERE user_id = 'eeee0000-0000-4000-8000-000000000002'
                    AND reason = 'Scam listings') THEN
    RAISE EXCEPTION 'FAIL: the same address came back unbanned';
  END IF;
  IF EXISTS (SELECT 1 FROM directory_ban_marks WHERE kind = 'email'
              AND email_sha256 = ban_mark_email_hash('mallory@example.com')) THEN
    RAISE EXCEPTION 'FAIL: the address mark outlived the ban it gave back';
  END IF;
  RAISE NOTICE 'ok  a new account at the same address is banned again';

  -- The server, whoever lists it.
  BEGIN
    INSERT INTO public_servers (owner_id, supabase_url, server_id, invite_code, name)
    VALUES ('cccc0000-0000-4000-8000-000000000002', 'https://mallory.example.com',
            'eeee0000-0000-4000-8000-0000000000a1', 'code', 'Bad Place');
    RAISE EXCEPTION 'FAIL: a marked server was listed again';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'server_banned' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  a marked server cannot be listed again, by anyone';
END $$;

-- Only a moderator sees the marks, and only a moderator lifts one.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000000002","role":"authenticated"}', true); END $$;
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  BEGIN
    PERFORM 1 FROM directory_ban_marks;
    RAISE EXCEPTION 'FAIL: a member read the ban marks';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM moderation_ban_marks();
    RAISE EXCEPTION 'FAIL: a member listed the ban marks';
  EXCEPTION WHEN raise_exception OR insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  members cannot see the marks';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true); END $$;
DO $$
DECLARE v_marks JSONB := moderation_ban_marks();
BEGIN
  IF jsonb_array_length(v_marks) <> 1 OR v_marks -> 0 ->> 'kind' <> 'server'
     OR v_marks -> 0 ->> 'banned_by' <> 'Erin' THEN
    RAISE EXCEPTION 'FAIL: the moderator''s list of marks is wrong: %', v_marks;
  END IF;
  PERFORM moderation_lift_ban_mark((v_marks -> 0 ->> 'id')::UUID);
  RAISE NOTICE 'ok  a moderator lists the marks and lifts one';
END $$;

RESET ROLE;
DO $$
BEGIN
  INSERT INTO public_servers (owner_id, supabase_url, server_id, invite_code, name)
  VALUES ('cccc0000-0000-4000-8000-000000000002', 'https://mallory.example.com',
          'eeee0000-0000-4000-8000-0000000000a1', 'code', 'Good Place now');
  RAISE NOTICE 'ok  a lifted server can be listed again';
END $$;

-- ============================================================
-- Reports post to their webhooks (011)
-- ============================================================
RESET ROLE;
DO $$
DECLARE
  v_bob     UUID := 'cccc0000-0000-4000-8000-000000000002';
  v_before  BIGINT;
  v_body    TEXT;
  v_id      UUID;
BEGIN
  -- With no row a report posts nothing.
  SELECT count(*) INTO v_before FROM net.http_request_queue;
  INSERT INTO bug_reports (reporter_id, description, version, system)
  VALUES (v_bob, 'no webhook set', '1.0.0', 'linux');
  IF (SELECT count(*) FROM net.http_request_queue) <> v_before THEN
    RAISE EXCEPTION 'FAIL: a report posted with no webhook configured';
  END IF;

  INSERT INTO report_webhook_config (kind, url, admin_url) VALUES
    ('bug', 'https://example.com/functions/v1/webhook/bugsecret', 'https://admin.example.com'),
    ('directory', 'https://example.com/functions/v1/webhook/dirsecret', NULL);

  INSERT INTO bug_reports (reporter_id, description, version, system)
  VALUES (v_bob, 'The share stopped', '2.0.0-beta.1', 'windows 11');
  SELECT convert_from(body, 'UTF8') INTO v_body FROM net.http_request_queue
   WHERE url LIKE '%/bugsecret' ORDER BY id DESC LIMIT 1;
  IF v_body IS NULL OR v_body NOT LIKE '%The share stopped%'
     OR v_body NOT LIKE '%2.0.0-beta.1%' OR v_body NOT LIKE '%https://admin.example.com%'
     OR v_body LIKE '%' || v_bob::text || '%' THEN
    RAISE EXCEPTION 'FAIL: a bug report''s message is wrong: %', v_body;
  END IF;

  -- A directory report goes to its own webhook, under the listing's name.
  SELECT count(*) INTO v_before FROM net.http_request_queue;
  INSERT INTO directory_reports (reporter_id, bot_listing_id, reason, details, snapshot)
  VALUES (v_bob, (SELECT id FROM public_bots LIMIT 1), 'scam', 'took my money', '{"name":"Shady"}');
  SELECT convert_from(body, 'UTF8') INTO v_body FROM net.http_request_queue
   WHERE url LIKE '%/dirsecret' ORDER BY id DESC LIMIT 1;
  IF (SELECT count(*) FROM net.http_request_queue) <> v_before + 1
     OR v_body NOT LIKE '%bot %Shady%, reason: scam%' OR v_body NOT LIKE '%took my money%'
     OR v_body LIKE '%Open in admin%' THEN
    RAISE EXCEPTION 'FAIL: a directory report''s message is wrong: %', v_body;
  END IF;

  -- Changing an open report updates its row and posts nothing more.
  UPDATE directory_reports SET reason = 'spam' WHERE reporter_id = v_bob AND details = 'took my money';
  IF (SELECT count(*) FROM net.http_request_queue) <> v_before + 1 THEN
    RAISE EXCEPTION 'FAIL: changing an open report posted again';
  END IF;

  -- A webhook that cannot be queued costs a message, never the report.
  UPDATE report_webhook_config SET url = '' WHERE kind = 'bug';
  INSERT INTO bug_reports (reporter_id, description, version, system)
  VALUES (v_bob, 'still saved', '1.0.0', 'linux') RETURNING id INTO v_id;
  IF NOT EXISTS (SELECT 1 FROM bug_reports WHERE id = v_id) THEN
    RAISE EXCEPTION 'FAIL: a bad webhook lost the report';
  END IF;
  RAISE NOTICE 'ok  reports post to their own webhooks, without the reporter';
END $$;

SET LOCAL ROLE authenticated;
DO $$
BEGIN
  BEGIN
    PERFORM 1 FROM report_webhook_config;
    RAISE EXCEPTION 'FAIL: a member read the report webhooks';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM post_report_to_webhook('bug', 'forged');
    RAISE EXCEPTION 'FAIL: a member posted to the report webhook';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  the report webhooks are out of members'' reach';
END $$;

RESET ROLE;
SET LOCAL ROLE authenticated;

-- ============================================================
-- Who may read a DM file; bucket types; listing keys (013)
-- ============================================================
-- Three fresh accounts so nothing above (a ban, a block) colours the answer:
-- fay has sent gus a DM, and hal has never heard of either of them.

RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('cccc0000-0000-4000-8000-0000000000f1'),  -- fay
  ('cccc0000-0000-4000-8000-0000000000f2'),  -- gus
  ('cccc0000-0000-4000-8000-0000000000f3');  -- hal
INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
  ('cccc0000-0000-4000-8000-0000000000f1', 'fay_test', 'chat-fay', 'sign-fay'),
  ('cccc0000-0000-4000-8000-0000000000f2', 'gus_test', 'chat-gus', 'sign-gus'),
  ('cccc0000-0000-4000-8000-0000000000f3', 'hal_test', 'chat-hal', 'sign-hal');
-- A message's sender is the session's, whatever the row says.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-0000000000f1","role":"authenticated"}', true); END $$;
INSERT INTO dm_messages (sender_id, recipient_id, ciphertext, nonce, signature, key_version)
VALUES ('cccc0000-0000-4000-8000-0000000000f1',
        'cccc0000-0000-4000-8000-0000000000f2', 'from-fay', 'n', 's', 1);
INSERT INTO storage.objects (bucket_id, name, owner) VALUES
  ('central-dm-attachments', 'cccc0000-0000-4000-8000-0000000000f1/to-gus.bin',
   'cccc0000-0000-4000-8000-0000000000f1'),
  ('central-dm-attachments', 'cccc0000-0000-4000-8000-0000000000f2/gus-own.bin',
   'cccc0000-0000-4000-8000-0000000000f2'),
  -- Not in a folder, and in one that is not a uuid: nobody's.
  ('central-dm-attachments', 'loose.bin', NULL),
  ('central-dm-attachments', 'not-a-uid/x.bin', NULL);

SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_fay TEXT := 'cccc0000-0000-4000-8000-0000000000f1';
  v_gus TEXT := 'cccc0000-0000-4000-8000-0000000000f2';
  v_hal TEXT := 'cccc0000-0000-4000-8000-0000000000f3';
BEGIN
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_fay || '","role":"authenticated"}', true);
  IF NOT EXISTS (SELECT 1 FROM storage.objects WHERE name = v_fay || '/to-gus.bin') THEN
    RAISE EXCEPTION 'FAIL: an account cannot read its own DM file';
  END IF;
  -- Gus never wrote to fay, so his folder is closed to her.
  IF EXISTS (SELECT 1 FROM storage.objects WHERE name = v_gus || '/gus-own.bin') THEN
    RAISE EXCEPTION 'FAIL: an account read the files of somebody who never wrote to it';
  END IF;

  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_gus || '","role":"authenticated"}', true);
  IF NOT EXISTS (SELECT 1 FROM storage.objects WHERE name = v_fay || '/to-gus.bin') THEN
    RAISE EXCEPTION 'FAIL: a recipient cannot download the file a DM sent them';
  END IF;

  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_hal || '","role":"authenticated"}', true);
  IF EXISTS (SELECT 1 FROM storage.objects WHERE bucket_id = 'central-dm-attachments') THEN
    RAISE EXCEPTION 'FAIL: a stranger can list DM files: %',
      (SELECT string_agg(name, ', ') FROM storage.objects
        WHERE bucket_id = 'central-dm-attachments');
  END IF;
  RAISE NOTICE 'ok  a DM file is read by its uploader and the people they wrote to, nobody else';
END $$;

RESET ROLE;
DO $$
BEGIN
  IF (SELECT allowed_mime_types FROM storage.buckets WHERE id = 'backups')
       IS DISTINCT FROM ARRAY['application/json']
     OR (SELECT allowed_mime_types FROM storage.buckets WHERE id = 'central-dm-attachments')
       IS DISTINCT FROM ARRAY['application/octet-stream']
     OR (SELECT allowed_mime_types FROM storage.buckets WHERE id = 'directory-icons')
       IS DISTINCT FROM ARRAY['image/png']
     OR (SELECT allowed_mime_types FROM storage.buckets WHERE id = 'bug-reports')
       IS DISTINCT FROM ARRAY['application/gzip', 'text/plain'] THEN
    RAISE EXCEPTION 'FAIL: a bucket takes file types Rift never uploads to it';
  END IF;
  IF EXISTS (SELECT 1 FROM storage.buckets WHERE allowed_mime_types IS NULL) THEN
    RAISE EXCEPTION 'FAIL: a bucket takes any file type: %',
      (SELECT string_agg(id, ', ') FROM storage.buckets WHERE allowed_mime_types IS NULL);
  END IF;
  RAISE NOTICE 'ok  each bucket takes only the type Rift uploads to it';
END $$;

DO $$
DECLARE
  v_fay  UUID := 'cccc0000-0000-4000-8000-0000000000f1';
  v_gus  UUID := 'cccc0000-0000-4000-8000-0000000000f2';
  v_srv  UUID := 'eeee0000-0000-4000-8000-0000000000f1';
  v_row  public_servers;
BEGIN
  IF server_url_key('https://Key.Example.com/') <> 'https://key.example.com'
     OR server_url_key('https://key.example.com:443') <> 'https://key.example.com'
     OR server_url_key('https://key.example.com./rest/v1?x#y') <> 'https://key.example.com'
     OR server_url_key('https://key.example.com:8443/') <> 'https://key.example.com:8443'
     OR server_url_key('https://key.example.com.:8443') <> 'https://key.example.com:8443'
     OR server_url_key('https://key.example.com.:443') <> 'https://key.example.com' THEN
    RAISE EXCEPTION 'FAIL: server_url_key spells one server two ways';
  END IF;

  v_row := publish_server_as(v_fay, 'https://Key.Example.com/', v_srv,
                             'code', 'Keyed Place');
  UPDATE public_servers SET hidden_at = now(), hidden_reason = 'Spam' WHERE id = v_row.id;

  -- The same server, spelled anew by its owner: the same row, still hidden,
  -- and now spelled the way the owner's client will look it up.
  v_row := publish_server_as(v_fay, 'https://key.example.com:443', v_srv,
                             'code', 'Keyed Place again');
  IF (SELECT count(*) FROM public_servers WHERE server_id = v_srv) <> 1 THEN
    RAISE EXCEPTION 'FAIL: a new spelling of the address made a second listing';
  END IF;
  IF v_row.hidden_at IS NULL THEN
    RAISE EXCEPTION 'FAIL: a new spelling of the address undid a moderator''s hide';
  END IF;
  IF v_row.supabase_url <> 'https://key.example.com:443' OR v_row.name <> 'Keyed Place again' THEN
    RAISE EXCEPTION 'FAIL: republishing under a new spelling did not update the listing';
  END IF;

  -- Another account, by yet another spelling. Everything reaching
  -- publish_server_as carries the server's own proof that an admin asked
  -- (021), so it takes the listing over: the same row, hide and all, never a
  -- second one.
  v_row := publish_server_as(v_gus, 'https://KEY.example.com.', v_srv, 'code', 'Mine now');
  IF (SELECT count(*) FROM public_servers WHERE server_id = v_srv) <> 1 THEN
    RAISE EXCEPTION 'FAIL: a takeover made a second listing';
  END IF;
  IF v_row.owner_id <> v_gus OR v_row.hidden_at IS NULL THEN
    RAISE EXCEPTION 'FAIL: a takeover did not move the owner, or undid a hide';
  END IF;

  -- The old owner's picture does not come with it: it sits in a folder the
  -- new owner does not control.
  UPDATE public_servers SET owner_id = v_fay, icon_path = v_fay::text || '/pic.img'
   WHERE id = v_row.id;
  BEGIN
    PERFORM publish_server_as(v_gus, 'https://key.example.com', v_srv, 'code', 'Mine now',
                              NULL, v_fay::text || '/pic.img');
    RAISE EXCEPTION 'FAIL: a takeover kept the old owner''s picture';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'icon_not_yours' THEN RAISE; END IF;
  END;

  -- A deleted ban's mark holds for every spelling too.
  INSERT INTO directory_ban_marks (kind, supabase_url, server_id, reason)
  VALUES ('server', 'https://marked.example.com', 'eeee0000-0000-4000-8000-0000000000f2', 'Scam');
  BEGIN
    PERFORM publish_server_as(v_gus, 'https://Marked.example.com/',
                              'eeee0000-0000-4000-8000-0000000000f2', 'code', 'Back again');
    RAISE EXCEPTION 'FAIL: a marked server came back under a new spelling';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'server_banned' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  one listing per server however its address is spelled, hides and marks included';
END $$;

SET LOCAL ROLE authenticated;
DO $$
BEGIN
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-0000000000f3","role":"authenticated"}', true);
  BEGIN
    PERFORM nextval('dm_messages_id_seq');
    RAISE EXCEPTION 'FAIL: a member drew from a sequence';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM server_url_key('https://x.example.com');
    RAISE EXCEPTION 'FAIL: a member called server_url_key';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  members hold no sequence';
END $$;

-- ============================================================
-- How much one account may store (014)
-- ============================================================
-- fay and gus from above. Rows carry their size in `metadata` the way
-- Storage writes them: `contentLength` on the check before the upload,
-- `size` on the row after it.

DO $$
DECLARE
  v_fay TEXT := 'cccc0000-0000-4000-8000-0000000000f1';
BEGIN
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_fay || '","role":"authenticated"}', true);
  INSERT INTO storage.objects (bucket_id, name, owner)
  VALUES ('backups', v_fay || '/vault.json', v_fay::uuid);
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner)
    VALUES ('backups', v_fay || '/vault-2.json', v_fay::uuid);
    RAISE EXCEPTION 'FAIL: an account stored a second backup';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    UPDATE storage.objects SET name = v_fay || '/elsewhere.json'
     WHERE bucket_id = 'backups' AND name = v_fay || '/vault.json';
    RAISE EXCEPTION 'FAIL: an account renamed its backup to make room for another';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RAISE NOTICE 'ok  an account keeps one backup, the one the app writes';
END $$;

RESET ROLE;
DO $$
DECLARE
  v_fay   TEXT := 'cccc0000-0000-4000-8000-0000000000f1';
  v_gus   TEXT := 'cccc0000-0000-4000-8000-0000000000f2';
  v_max   BIGINT := (account_storage_ceiling('central-dm-attachments')).max_bytes;
  v_files INTEGER := (account_storage_ceiling('central-dm-attachments')).max_files;
BEGIN
  -- Fay holds all but 100 bytes of her space, in one file and in one row of
  -- her own making that claims a negative size.
  INSERT INTO storage.objects (bucket_id, name, owner, metadata) VALUES
    ('central-dm-attachments', v_fay || '/big.bin', v_fay::uuid,
     jsonb_build_object('size', v_max - 100)),
    ('central-dm-attachments', v_fay || '/forged.bin', v_fay::uuid,
     '{"size": "-999999999"}');
END $$;

SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_fay TEXT := 'cccc0000-0000-4000-8000-0000000000f1';
  v_gus TEXT := 'cccc0000-0000-4000-8000-0000000000f2';
BEGIN
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_fay || '","role":"authenticated"}', true);
  -- Exactly up to the ceiling is fine.
  INSERT INTO storage.objects (bucket_id, name, owner, metadata)
  VALUES ('central-dm-attachments', v_fay || '/last.bin', v_fay::uuid, '{"size": 100}');
  -- Past it, refused on the size declared before the upload…
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner, metadata)
    VALUES ('central-dm-attachments', v_fay || '/over.bin', v_fay::uuid,
            '{"contentLength": 1}');
    RAISE EXCEPTION 'FAIL: an account went past its DM file space before uploading';
  EXCEPTION WHEN insufficient_privilege THEN
    IF SQLERRM <> 'account_storage_full' THEN RAISE; END IF;
  END;
  -- …and on the size written after it.
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner, metadata)
    VALUES ('central-dm-attachments', v_fay || '/over.bin', v_fay::uuid, '{"size": 1}');
    RAISE EXCEPTION 'FAIL: an account went past its DM file space';
  EXCEPTION WHEN insufficient_privilege THEN
    IF SQLERRM <> 'account_storage_full' THEN RAISE; END IF;
  END;

  -- Somebody else's space is their own.
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_gus || '","role":"authenticated"}', true);
  INSERT INTO storage.objects (bucket_id, name, owner, metadata)
  VALUES ('central-dm-attachments', v_gus || '/mine.bin', v_gus::uuid, '{"size": 1000}');
  RAISE NOTICE 'ok  an account''s DM files stop at its ceiling, declared or written';
END $$;

RESET ROLE;
DO $$
DECLARE
  v_gus   TEXT := 'cccc0000-0000-4000-8000-0000000000f2';
  v_files INTEGER := (account_storage_ceiling('central-dm-attachments')).max_files;
BEGIN
  -- Empty files cost no bytes, so the count is what bounds them. Gus has
  -- some from above.
  INSERT INTO storage.objects (bucket_id, name, owner, metadata)
  SELECT 'central-dm-attachments', v_gus || '/empty-' || i || '.bin', v_gus::uuid, '{"size": 0}'
    FROM generate_series(1, v_files - (SELECT count(*) FROM storage.objects
                                         WHERE bucket_id = 'central-dm-attachments'
                                           AND name LIKE v_gus || '/%')) i;
  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner, metadata)
    VALUES ('central-dm-attachments', v_gus || '/one-more.bin', v_gus::uuid, '{"size": 0}');
    RAISE EXCEPTION 'FAIL: an account stored DM files without a count bound';
  EXCEPTION WHEN insufficient_privilege THEN
    IF SQLERRM <> 'account_storage_full' THEN RAISE; END IF;
  END;

  BEGIN
    INSERT INTO storage.objects (bucket_id, name, owner, metadata)
    VALUES ('bug-reports', v_gus || '/eeee0000-0000-4000-8000-0000000000aa/log.gz', v_gus::uuid,
            jsonb_build_object('size', (account_storage_ceiling('bug-reports')).max_bytes + 1));
    RAISE EXCEPTION 'FAIL: an account stored bug-report files without bound';
  EXCEPTION WHEN insufficient_privilege THEN
    IF SQLERRM <> 'account_storage_full' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  DM files are bounded in number, bug-report files in bytes';
END $$;

-- ════════════════════════════════════════════════════════════
-- What a deleted account leaves behind (015)
-- ════════════════════════════════════════════════════════════
RESET ROLE;
DO $$
DECLARE
  v_gus  TEXT := 'cccc0000-0000-4000-8000-0000000000f2';
  v_gone TEXT := 'cccc0000-0000-4000-8000-00000000dead';
  v_job  TEXT;
BEGIN
  -- Auth's audit rows go every night, so a restored dump's do not stay.
  SELECT command INTO v_job FROM cron.job WHERE jobname = 'central-audit-log-prune';
  IF v_job IS NULL THEN
    RAISE EXCEPTION 'FAIL: nothing prunes Auth''s audit log';
  END IF;
  INSERT INTO auth.audit_log_entries (instance_id, id, payload, created_at, ip_address)
  VALUES ('00000000-0000-0000-0000-000000000000', gen_random_uuid(),
          '{"actor_username":"someone@example.com"}', now(), '198.51.100.7');
  EXECUTE v_job;
  IF EXISTS (SELECT 1 FROM auth.audit_log_entries) THEN
    RAISE EXCEPTION 'FAIL: the prune left audit rows';
  END IF;

  -- A backup whose account is gone is offered to the sweep; a live one is not.
  INSERT INTO storage.objects (bucket_id, name, owner)
  VALUES ('backups', v_gus || '/vault.json', v_gus::uuid),
         ('backups', v_gone || '/vault.json', v_gone::uuid);
  IF ARRAY(SELECT orphaned_backups()) <> ARRAY[v_gone || '/vault.json'] THEN
    RAISE EXCEPTION 'FAIL: orphaned_backups named %', ARRAY(SELECT orphaned_backups());
  END IF;
  IF has_function_privilege('authenticated', 'orphaned_backups(integer)', 'EXECUTE')
     OR has_function_privilege('anon', 'orphaned_backups(integer)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: a caller can list orphaned backups';
  END IF;
  RAISE NOTICE 'ok  audit rows are pruned and orphaned backups go to the sweep';
END $$;

-- ════════════════════════════════════════════════════════════
-- The review's smaller holes (016)
-- ════════════════════════════════════════════════════════════
-- fay and gus (above) are friends now; hal knows neither. fay has a listed
-- and a delisted bot, and hal a hidden server.
RESET ROLE;
INSERT INTO friendships (low_id, high_id, requester_id, status) VALUES
  ('cccc0000-0000-4000-8000-0000000000f1', 'cccc0000-0000-4000-8000-0000000000f2',
   'cccc0000-0000-4000-8000-0000000000f1', 'accepted');
INSERT INTO public_bots (id, owner_id, name, source_url, is_listed) VALUES
  ('eeee0000-0000-4000-8000-0000000000b1', 'cccc0000-0000-4000-8000-0000000000f1',
   'listedbot', 'https://example.com/a', TRUE),
  ('eeee0000-0000-4000-8000-0000000000b2', 'cccc0000-0000-4000-8000-0000000000f1',
   'quietbot', 'https://example.com/b', FALSE);
INSERT INTO public_servers (owner_id, supabase_url, server_id, invite_code, name,
                            is_listed, hidden_at, hidden_reason) VALUES
  ('cccc0000-0000-4000-8000-0000000000f3', 'https://hidden.example.com',
   'eeee0000-0000-4000-8000-0000000000c1', 'code', 'Hidden Place', TRUE, now(), 'spam');

SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_fay TEXT := 'cccc0000-0000-4000-8000-0000000000f1';
  v_gus TEXT := 'cccc0000-0000-4000-8000-0000000000f2';
  v_hal TEXT := 'cccc0000-0000-4000-8000-0000000000f3';
  v_n   INTEGER;
BEGIN
  -- 18: a friend edits; once blocked, the same edit changes nothing.
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_fay || '","role":"authenticated"}', true);
  UPDATE dm_messages SET ciphertext = 'edited' WHERE sender_id = v_fay::uuid;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  IF v_n <> 1 THEN RAISE EXCEPTION 'FAIL: a friend could not edit their message'; END IF;

  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_gus || '","role":"authenticated"}', true);
  PERFORM block_user(v_fay::uuid);

  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_fay || '","role":"authenticated"}', true);
  UPDATE dm_messages SET ciphertext = 'edited again' WHERE sender_id = v_fay::uuid;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  IF v_n <> 0 THEN RAISE EXCEPTION 'FAIL: a blocked sender rewrote a message'; END IF;

  -- 8: being blocked reads as an id with no account, not as blocked.
  BEGIN
    PERFORM friend_request(v_gus::uuid);
    RAISE EXCEPTION 'FAIL: a blocked account sent a friend request';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'recipient_has_no_profile' THEN
      RAISE EXCEPTION 'FAIL: being blocked answered %', SQLERRM;
    END IF;
  END;
  BEGIN
    PERFORM friend_request('cccc0000-0000-4000-8000-0000000000ff'::uuid);
    RAISE EXCEPTION 'FAIL: a request went to an id with no account';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'recipient_has_no_profile' THEN
      RAISE EXCEPTION 'FAIL: an id with no account answered %, unlike being blocked', SQLERRM;
    END IF;
  END;

  -- 11: a stranger's id cannot be blocked into the blocked list.
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_hal || '","role":"authenticated"}', true);
  BEGIN
    PERFORM block_user(v_fay::uuid);
    RAISE EXCEPTION 'FAIL: a stranger blocked an id they had no relationship with';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'recipient_has_no_profile' THEN RAISE; END IF;
  END;
  IF jsonb_array_length(friend_bucket('blocked') -> 'rows') <> 0 THEN
    RAISE EXCEPTION 'FAIL: the blocked list named a stranger';
  END IF;

  -- 20: a like needs a bot the liker can see.
  INSERT INTO bot_likes (bot_id, user_id) VALUES ('eeee0000-0000-4000-8000-0000000000b1', v_hal::uuid);
  BEGIN
    INSERT INTO bot_likes (bot_id, user_id) VALUES ('eeee0000-0000-4000-8000-0000000000b2', v_hal::uuid);
    RAISE EXCEPTION 'FAIL: a delisted bot took a stranger''s like';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- A token registered by one account is not another's to take: a server
  -- the member joined holds the same token.
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_fay || '","role":"authenticated"}', true);
  INSERT INTO device_tokens (token, user_id, platform) VALUES ('phone-1', v_fay::uuid, 'android');
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_gus || '","role":"authenticated"}', true);
  BEGIN
    INSERT INTO device_tokens (token, user_id, platform) VALUES ('phone-1', v_gus::uuid, 'android')
    ON CONFLICT (token) DO UPDATE SET user_id = EXCLUDED.user_id, updated_at = now();
    RAISE EXCEPTION 'FAIL: another account took a registered token';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  RAISE NOTICE 'ok  blocks stop edits, read as nobody, and need a relationship; likes need a visible bot; a token stays with its account';
END $$;

RESET ROLE;
DO $$
DECLARE
  v_fay TEXT := 'cccc0000-0000-4000-8000-0000000000f1';
  v_hal TEXT := 'cccc0000-0000-4000-8000-0000000000f3';
  v_row public_servers%ROWTYPE;
BEGIN
  IF (SELECT user_id::text FROM device_tokens WHERE token = 'phone-1') <> 'cccc0000-0000-4000-8000-0000000000f1' THEN
    RAISE EXCEPTION 'FAIL: the token left its account';
  END IF;

  -- 12: an icon must be in the publisher's own folder.
  BEGIN
    INSERT INTO public_bots (owner_id, name, source_url, icon_path)
    VALUES (v_fay::uuid, 'thief', 'https://example.com/t', v_hal || '/their-icon');
    RAISE EXCEPTION 'FAIL: a listing named another account''s icon';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'icon_not_yours' THEN RAISE; END IF;
  END;

  -- 7: a hidden listing's account is deleted, and the server comes back hidden.
  DELETE FROM auth.users WHERE id = v_hal::uuid;
  IF NOT EXISTS (SELECT 1 FROM directory_ban_marks
                  WHERE kind = 'hidden' AND server_id = 'eeee0000-0000-4000-8000-0000000000c1') THEN
    RAISE EXCEPTION 'FAIL: deleting the account left no hidden mark';
  END IF;
  INSERT INTO public_servers (owner_id, supabase_url, server_id, invite_code, name, is_listed)
  VALUES (v_fay::uuid, 'https://HIDDEN.example.com/', 'eeee0000-0000-4000-8000-0000000000c1',
          'code', 'Hidden Again', TRUE)
  RETURNING * INTO v_row;
  IF v_row.hidden_at IS NULL OR v_row.hidden_reason IS DISTINCT FROM 'spam' THEN
    RAISE EXCEPTION 'FAIL: the server came back shown';
  END IF;
  IF EXISTS (SELECT 1 FROM directory_ban_marks WHERE kind = 'hidden') THEN
    RAISE EXCEPTION 'FAIL: the hidden mark was not used up';
  END IF;
  RAISE NOTICE 'ok  icons are the publisher''s own, and a hide outlives the account';
END $$;

-- ════════════════════════════════════════════════════════════
-- A moderator switches a push relay off (017)
-- ════════════════════════════════════════════════════════════
CREATE TEMP TABLE relay_017 (id UUID, secret TEXT);
GRANT ALL ON relay_017 TO authenticated;
SET LOCAL ROLE authenticated;
DO $$
DECLARE v_out JSONB;
BEGIN
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-0000000000f1","role":"authenticated"}', true);
  v_out := enroll_push_relay('https://relay.example.com', 'eeee0000-0000-4000-8000-0000000000d1');
  INSERT INTO relay_017 VALUES ((v_out ->> 'relay_id')::uuid, v_out ->> 'secret');
  BEGIN
    PERFORM moderation_push_relays();
    RAISE EXCEPTION 'FAIL: a member listed the push relays';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM moderation_set_relay_disabled((SELECT id FROM relay_017), true);
    RAISE EXCEPTION 'FAIL: a member switched a relay off';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;

  PERFORM set_config('request.jwt.claims',
    rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true);
  IF NOT EXISTS (SELECT 1 FROM jsonb_array_elements(moderation_push_relays()) r
                  WHERE (r ->> 'id')::uuid = (SELECT id FROM relay_017)
                    AND r ->> 'owner_handle' = 'fay_test') THEN
    RAISE EXCEPTION 'FAIL: the moderator did not see the relay and its owner';
  END IF;
  PERFORM moderation_set_relay_disabled((SELECT id FROM relay_017), true);
END $$;

RESET ROLE;
DO $$
DECLARE v_id UUID := (SELECT id FROM relay_017); v_secret TEXT := (SELECT secret FROM relay_017);
BEGIN
  IF claim_relay_push(v_id, v_secret, 1) THEN
    RAISE EXCEPTION 'FAIL: a switched-off relay still rang';
  END IF;
  UPDATE push_relays SET is_disabled = false WHERE id = v_id;
  IF NOT claim_relay_push(v_id, v_secret, 1) THEN
    RAISE EXCEPTION 'FAIL: a relay switched on again could not ring';
  END IF;
  RAISE NOTICE 'ok  only a moderator lists push relays and switches one off, and an off one rings nothing';
END $$;

-- ════════════════════════════════════════════════════════════
-- A password change is remembered (018)
-- ════════════════════════════════════════════════════════════
DO $$
DECLARE v_fay UUID := 'cccc0000-0000-4000-8000-0000000000f1';
BEGIN
  -- The first password is not a change.
  UPDATE auth.users SET encrypted_password = 'first' WHERE id = v_fay;
  UPDATE auth.users SET email = 'fay@example.com' WHERE id = v_fay;
  IF EXISTS (SELECT 1 FROM password_changes WHERE user_id = v_fay) THEN
    RAISE EXCEPTION 'FAIL: a first password, or another column, counted as a change';
  END IF;
  UPDATE auth.users SET encrypted_password = 'second' WHERE id = v_fay;
  IF NOT EXISTS (SELECT 1 FROM password_changes
                  WHERE user_id = v_fay AND changed_at > now() - interval '1 minute') THEN
    RAISE EXCEPTION 'FAIL: a password change was not remembered';
  END IF;
  IF has_table_privilege('authenticated', 'password_changes', 'SELECT')
     OR has_table_privilege('anon', 'password_changes', 'SELECT') THEN
    RAISE EXCEPTION 'FAIL: a session can read password changes';
  END IF;
  RAISE NOTICE 'ok  a password change is remembered, and only the service key reads it';
END $$;


-- ════════════════════════════════════════════════════════════
-- Server listings are liked, and ranked by it (019)
-- ════════════════════════════════════════════════════════════
RESET ROLE;
INSERT INTO auth.users (id) VALUES
  ('cccc0000-0000-4000-8000-000000001901'),
  ('cccc0000-0000-4000-8000-000000001902'),
  ('cccc0000-0000-4000-8000-000000001903');
INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
  ('cccc0000-0000-4000-8000-000000001901', 'likes_owner', 'c', 's'),
  ('cccc0000-0000-4000-8000-000000001902', 'likes_fan',   'c', 's');
INSERT INTO public_servers (id, owner_id, supabase_url, server_id, invite_code,
                            name, member_count, is_listed) VALUES
  ('dddd0000-0000-4000-8000-000000001901', 'cccc0000-0000-4000-8000-000000001901',
   'https://likes.example', 'dddd0000-0000-4000-8000-0000000019a1', 'code',
   'Liked Place', 50000, TRUE),
  ('dddd0000-0000-4000-8000-000000001902', 'cccc0000-0000-4000-8000-000000001901',
   'https://likes2.example', 'dddd0000-0000-4000-8000-0000000019a2', 'code',
   'Unlisted Place', 0, FALSE);

SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_listed   UUID := 'dddd0000-0000-4000-8000-000000001901';
  v_unlisted UUID := 'dddd0000-0000-4000-8000-000000001902';
  v_fan      UUID := 'cccc0000-0000-4000-8000-000000001902';
  v_count    INTEGER;
BEGIN
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_fan || '","role":"authenticated"}', true);

  -- Naming somebody else still likes as the caller.
  INSERT INTO server_likes (listing_id, user_id)
       VALUES (v_listed, 'cccc0000-0000-4000-8000-000000001901');
  IF NOT EXISTS (SELECT 1 FROM server_likes WHERE listing_id = v_listed AND user_id = v_fan) THEN
    RAISE EXCEPTION 'FAIL: a like was not the caller''s';
  END IF;
  SELECT like_count INTO v_count FROM public_servers WHERE id = v_listed;
  IF v_count <> 1 THEN RAISE EXCEPTION 'FAIL: a like was counted as %', v_count; END IF;

  BEGIN
    INSERT INTO server_likes (listing_id, user_id) VALUES (v_listed, v_fan);
    RAISE EXCEPTION 'FAIL: one account liked a listing twice';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;

  BEGIN
    INSERT INTO server_likes (listing_id, user_id) VALUES (v_unlisted, v_fan);
    RAISE EXCEPTION 'FAIL: a delisted server took a stranger''s like';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  DELETE FROM server_likes WHERE listing_id = v_listed;
  SELECT like_count INTO v_count FROM public_servers WHERE id = v_listed;
  IF v_count <> 0 THEN RAISE EXCEPTION 'FAIL: an unlike left the count at %', v_count; END IF;

  -- No handle, no vote.
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-000000001903","role":"authenticated"}', true);
  BEGIN
    INSERT INTO server_likes (listing_id, user_id)
         VALUES (v_listed, 'cccc0000-0000-4000-8000-000000001903');
    RAISE EXCEPTION 'FAIL: an account with no handle liked a server';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
END $$;
RESET ROLE;

DO $$
BEGIN
  IF has_column_privilege('authenticated', 'public_servers', 'like_count', 'UPDATE') THEN
    RAISE EXCEPTION 'FAIL: a member may set a listing''s like count';
  END IF;
  RAISE NOTICE 'ok  a server like is the caller''s own, once, on a listing they can see, and counted';
END $$;

-- ════════════════════════════════════════════════════════════
-- A dropped handle is held for 30 days (020)
-- ════════════════════════════════════════════════════════════
INSERT INTO auth.users (id) VALUES
  ('cccc0000-0000-4000-8000-000000002001'),
  ('cccc0000-0000-4000-8000-000000002002'),
  ('cccc0000-0000-4000-8000-000000002003');
INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
  ('cccc0000-0000-4000-8000-000000002001', 'hold_ann', 'c', 's'),
  ('cccc0000-0000-4000-8000-000000002002', 'hold_ben', 'c', 's'),
  ('cccc0000-0000-4000-8000-000000002003', 'hold_cat', 'c', 's');

SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_ann UUID := 'cccc0000-0000-4000-8000-000000002001';
  v_ben UUID := 'cccc0000-0000-4000-8000-000000002002';
BEGIN
  -- Ann renames; her old handle is hers alone to take back.
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_ann || '","role":"authenticated"}', true);
  PERFORM claim_handle('hold_ann2', 'c', 's');
  IF NOT is_handle_available('hold_ann') THEN
    RAISE EXCEPTION 'FAIL: a handle was not available to the account holding it';
  END IF;

  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_ben || '","role":"authenticated"}', true);
  IF is_handle_available('hold_ann') THEN
    RAISE EXCEPTION 'FAIL: a held handle was available to another account';
  END IF;
  BEGIN
    PERFORM claim_handle('hold_ann', 'c', 's');
    RAISE EXCEPTION 'FAIL: another account took a just-dropped handle';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  BEGIN
    UPDATE users SET handle = 'hold_ann' WHERE id = v_ben;
    RAISE EXCEPTION 'FAIL: another account took a just-dropped handle by update';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;

  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_ann || '","role":"authenticated"}', true);
  PERFORM claim_handle('hold_ann', 'c', 's');
  IF (SELECT handle FROM users WHERE id = v_ann) <> 'hold_ann' THEN
    RAISE EXCEPTION 'FAIL: an account could not take its own handle back';
  END IF;
  -- Refreshing keys under the same handle is not a rename.
  PERFORM claim_handle('hold_ann', 'c2', 's2');

  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_ben || '","role":"authenticated"}', true);
  IF is_handle_available('hold_ann2') THEN
    RAISE EXCEPTION 'FAIL: the handle Ann went back from was not held for her';
  END IF;

  -- One hold per account: renaming again lets the one before go, so a list
  -- of names cannot be held by renaming through it.
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_ann || '","role":"authenticated"}', true);
  PERFORM claim_handle('hold_ann3', 'c', 's');
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_ben || '","role":"authenticated"}', true);
  IF NOT is_handle_available('hold_ann2') THEN
    RAISE EXCEPTION 'FAIL: an account held two dropped handles at once';
  END IF;
  IF is_handle_available('hold_ann') THEN
    RAISE EXCEPTION 'FAIL: the handle last given up was not held';
  END IF;
END $$;
RESET ROLE;

DO $$
DECLARE
  v_ann UUID := 'cccc0000-0000-4000-8000-000000002001';
  v_cat UUID := 'cccc0000-0000-4000-8000-000000002003';
BEGIN
  -- Deleted with its account: held for nobody, and the id is not kept.
  DELETE FROM auth.users WHERE id = v_cat;
  IF NOT EXISTS (SELECT 1 FROM released_handles WHERE handle = 'hold_cat' AND previous_owner IS NULL) THEN
    RAISE EXCEPTION 'FAIL: a deleted account''s handle was not held for nobody';
  END IF;
  BEGIN
    INSERT INTO users (id, handle, chat_public_key, signing_public_key)
         VALUES (v_cat, 'hold_cat', 'c', 's');
    RAISE EXCEPTION 'FAIL: a deleted account''s handle was taken at once';
  EXCEPTION WHEN unique_violation OR foreign_key_violation THEN NULL;
  END;

  DELETE FROM auth.users WHERE id = v_ann;
  IF EXISTS (SELECT 1 FROM released_handles WHERE previous_owner = v_ann) THEN
    RAISE EXCEPTION 'FAIL: a deleted account''s id was kept with its holds';
  END IF;

  -- After the hold, free.
  UPDATE released_handles SET released_at = now() - interval '31 days' WHERE handle = 'hold_cat';
  UPDATE users SET handle = 'hold_cat' WHERE id = 'cccc0000-0000-4000-8000-000000002002';
  IF EXISTS (SELECT 1 FROM released_handles WHERE handle = 'hold_cat') THEN
    RAISE EXCEPTION 'FAIL: a taken handle kept its hold';
  END IF;

  IF has_table_privilege('authenticated', 'released_handles', 'SELECT')
     OR has_table_privilege('anon', 'released_handles', 'SELECT') THEN
    RAISE EXCEPTION 'FAIL: a session can read held handles';
  END IF;
  RAISE NOTICE 'ok  a dropped handle is held 30 days, for its account after a rename and for nobody after a deletion';
END $$;

-- ---------- 022: the Nov 27 review ----------
INSERT INTO auth.users (id) VALUES
  ('cccc0000-0000-4000-8000-000000002201'),
  ('cccc0000-0000-4000-8000-000000002202');
INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
  ('cccc0000-0000-4000-8000-000000002201', 'peer_ida', 'c', 's'),
  ('cccc0000-0000-4000-8000-000000002202', 'peer_jon', 'c', 's');

DO $$
DECLARE
  v_ida CONSTANT UUID := 'cccc0000-0000-4000-8000-000000002201';
  v_jon CONSTANT UUID := 'cccc0000-0000-4000-8000-000000002202';
BEGIN
  -- What Ida kept about Jon goes the night after Jon's account does; what
  -- she keeps about a live account stays.
  INSERT INTO read_state (user_id, scope, scope_id, last_read_id) VALUES
    (v_ida, 'dm', v_jon, 5),
    (v_ida, 'dm', 'cccc0000-0000-4000-8000-000000002002', 5);
  INSERT INTO notification_prefs (user_id, scope, scope_id, level) VALUES
    (v_ida, 'dm', v_jon, 'none');
  DELETE FROM auth.users WHERE id = v_jon;
  PERFORM prune_deleted_peers();
  IF EXISTS (SELECT 1 FROM read_state WHERE scope_id = v_jon)
     OR EXISTS (SELECT 1 FROM notification_prefs WHERE scope_id = v_jon) THEN
    RAISE EXCEPTION 'FAIL: a deleted account''s id stayed in someone''s read cursor or notification level';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM read_state
                  WHERE user_id = v_ida AND scope_id = 'cccc0000-0000-4000-8000-000000002002') THEN
    RAISE EXCEPTION 'FAIL: the prune removed a cursor for a live account';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'central-deleted-peer-prune') THEN
    RAISE EXCEPTION 'FAIL: the deleted-peer prune is not scheduled';
  END IF;

  -- The hold is checked after the write too. With the check before it
  -- switched off, which is what a claim that passed it and then waited on the
  -- unique index amounts to, the one after still refuses.
  INSERT INTO released_handles (handle, previous_owner, released_at)
       VALUES ('peer_free', 'cccc0000-0000-4000-8000-000000002002', now());
  ALTER TABLE users DISABLE TRIGGER users_refuse_held_handle;
  BEGIN
    UPDATE users SET handle = 'peer_free' WHERE id = v_ida;
    RAISE EXCEPTION 'FAIL: a held handle was taken past the check before the write';
  EXCEPTION WHEN unique_violation THEN
    IF SQLERRM <> 'handle_held' THEN RAISE; END IF;
  END;
  -- Its own previous owner may still take it back.
  UPDATE users SET handle = 'peer_free' WHERE id = 'cccc0000-0000-4000-8000-000000002002';
  ALTER TABLE users ENABLE TRIGGER users_refuse_held_handle;
  RAISE NOTICE 'ok  a deleted account leaves no id in others'' cursors, and a hold is checked after the write';
END $$;

-- ============================================================
-- The Nov 27 review's speed fixes (023)
-- ============================================================
-- The two policies now work out a set once per statement. What each lets an
-- account see must be exactly what the per-row tests answered, for every
-- account and every row this suite has made.
RESET ROLE;
CREATE TEMP TABLE t023_users ON COMMIT DROP AS SELECT id FROM users;
CREATE TEMP TABLE t023_files ON COMMIT DROP AS
  SELECT name FROM storage.objects WHERE bucket_id = 'central-dm-attachments';
INSERT INTO t023_files VALUES ('cccc0000-0000-4000-8000-000000000001'),
                              ('cccc0000-0000-4000-8000-000000000002');
INSERT INTO storage.objects (bucket_id, name, owner)
  SELECT 'central-dm-attachments', name, NULL FROM t023_files
   WHERE strpos(name, '/') = 0 AND name ~ '^cccc';
GRANT SELECT ON t023_users, t023_files TO authenticated;

SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_who  UUID;
  v_seen UUID[];
  v_want UUID[];
  v_got  TEXT[];
  v_due  TEXT[];
BEGIN
  FOR v_who IN SELECT id FROM t023_users LOOP
    PERFORM set_config('request.jwt.claims',
      '{"sub":"' || v_who || '","role":"authenticated"}', true);
    SELECT COALESCE(array_agg(id ORDER BY id), '{}') INTO v_seen FROM users;
    SELECT COALESCE(array_agg(id ORDER BY id), '{}') INTO v_want
      FROM t023_users WHERE id = auth.uid() OR knows_user(id);
    IF v_seen IS DISTINCT FROM v_want THEN
      RAISE EXCEPTION 'FAIL: % sees % in users, knows_user says %', v_who, v_seen, v_want;
    END IF;
    SELECT COALESCE(array_agg(name ORDER BY name), '{}') INTO v_got
      FROM storage.objects WHERE bucket_id = 'central-dm-attachments';
    SELECT COALESCE(array_agg(name ORDER BY name), '{}') INTO v_due
      FROM t023_files WHERE dm_attachment_readable(name);
    IF v_got IS DISTINCT FROM v_due THEN
      RAISE EXCEPTION 'FAIL: % lists % in the DM bucket, the per-file test says %', v_who, v_got, v_due;
    END IF;
  END LOOP;
  RAISE NOTICE 'ok  users and DM files: the set-based policies see what the per-row tests did';
END $$;

-- A repeated read cursor writes nothing, and still answers the cursor.
RESET ROLE;
INSERT INTO auth.users (id) VALUES ('cccc0000-0000-4000-8000-000000002301');
INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
  ('cccc0000-0000-4000-8000-000000002301', 'peer_kim', 'c', 's');
SET LOCAL ROLE authenticated;
DO $$
DECLARE
  v_peer CONSTANT UUID := 'cccc0000-0000-4000-8000-000000002002';
  v_row  TID;
BEGIN
  PERFORM set_config('request.jwt.claims',
    '{"sub":"cccc0000-0000-4000-8000-000000002301","role":"authenticated"}', true);
  IF mark_read('dm', v_peer, 7) <> 7 THEN
    RAISE EXCEPTION 'FAIL: a first read cursor did not answer itself';
  END IF;
  SELECT ctid INTO v_row FROM read_state WHERE user_id = auth.uid() AND scope_id = v_peer;
  IF mark_read('dm', v_peer, 7) <> 7 OR mark_read('dm', v_peer, 3) <> 7 THEN
    RAISE EXCEPTION 'FAIL: a cursor that did not move answered something else';
  END IF;
  IF (SELECT ctid FROM read_state WHERE user_id = auth.uid() AND scope_id = v_peer) <> v_row THEN
    RAISE EXCEPTION 'FAIL: a cursor that did not move was written again';
  END IF;
  IF mark_read('dm', v_peer, 9) <> 9 THEN
    RAISE EXCEPTION 'FAIL: a cursor stopped moving forwards';
  END IF;
  RAISE NOTICE 'ok  mark_read writes only when the cursor moves';
END $$;

-- The accounts list a page at a time is the whole list, in its order.
DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  '{"sub":"cccc0000-0000-4000-8000-000000002301","role":"authenticated"}', true); END $$;
DO $$
BEGIN
  BEGIN
    PERFORM moderation_accounts_page();
    RAISE EXCEPTION 'FAIL: a member read a page of accounts';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  BEGIN
    PERFORM moderation_account_stats();
    RAISE EXCEPTION 'FAIL: a member read the account totals';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_a_moderator' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  only a moderator reads account pages and totals';
END $$;

DO $$ BEGIN PERFORM set_config('request.jwt.claims',
  rift_test.moderator_claims('cccc0000-0000-4000-8000-0000000000e1'), true); END $$;
DO $$
DECLARE
  v_all   JSONB := moderation_accounts();
  v_walk  JSONB := '[]';
  v_page  JSONB;
  v_last  JSONB;
  v_stats JSONB := moderation_account_stats();
  v_hit   JSONB;
BEGIN
  v_page := moderation_accounts_page(p_limit => 3);
  WHILE jsonb_array_length(v_page) > 0 LOOP
    v_walk := v_walk || v_page;
    v_last := v_page -> (jsonb_array_length(v_page) - 1);
    v_page := moderation_accounts_page((v_last ->> 'created_at')::timestamptz,
                                       (v_last ->> 'id')::uuid, NULL, 3);
  END LOOP;
  IF (SELECT array_agg(r ->> 'id' ORDER BY r ->> 'id') FROM jsonb_array_elements(v_walk) r)
     IS DISTINCT FROM
     (SELECT array_agg(r ->> 'id' ORDER BY r ->> 'id') FROM jsonb_array_elements(v_all) r) THEN
    RAISE EXCEPTION 'FAIL: walking the pages missed or repeated accounts (% of %)',
      jsonb_array_length(v_walk), jsonb_array_length(v_all);
  END IF;
  IF (v_stats ->> 'accounts')::int <> jsonb_array_length(v_all) THEN
    RAISE EXCEPTION 'FAIL: the totals count % accounts, the list %',
      v_stats ->> 'accounts', jsonb_array_length(v_all);
  END IF;
  SELECT r INTO v_hit FROM jsonb_array_elements(v_all) r
   WHERE r ->> 'id' = 'cccc0000-0000-4000-8000-000000000001';
  IF moderation_accounts_page(p_search => '  ALICE@exam ') <> jsonb_build_array(v_hit)
     OR moderation_accounts_page(p_search => 'ice_tes') <> jsonb_build_array(v_hit) THEN
    RAISE EXCEPTION 'FAIL: a search did not find alice by her email or handle alone';
  END IF;
  IF (v_stats ->> 'active_today')::int < 1 THEN
    RAISE EXCEPTION 'FAIL: alice''s refresh an hour ago is not counted active today';
  END IF;
  RAISE NOTICE 'ok  account pages walk the whole list, and search finds by email or handle';
END $$;

-- Every foreign key in public has an index that leads with its column, so
-- deleting the row it names is not a scan of its table.
RESET ROLE;
DO $$
DECLARE v_missing TEXT;
BEGIN
  SELECT string_agg(c.conrelid::regclass || '.' || a.attname, ', ') INTO v_missing
    FROM pg_constraint c
    JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
   WHERE c.contype = 'f'
     AND c.connamespace = 'public'::regnamespace
     AND NOT EXISTS (SELECT 1 FROM pg_index i
                      WHERE i.indrelid = c.conrelid AND i.indkey[0] = c.conkey[1]);
  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: foreign keys with no index leading with them: %', v_missing;
  END IF;
  RAISE NOTICE 'ok  every foreign key has an index';
END $$;

-- ============================================================
-- The app-speed half of the Nov 27 review (024)
-- ============================================================
-- A graph ring names the acting session on the actor's own topic, and
-- nothing on anybody else's. Asked as the owner, as the triggers ask it.
RESET ROLE;
DO $$
DECLARE
  v_me   CONSTANT UUID := 'cccc0000-0000-4000-8000-000000002301';
  v_peer CONSTANT UUID := 'cccc0000-0000-4000-8000-000000002002';
BEGIN
  PERFORM set_config('request.jwt.claims',
    '{"sub":"' || v_me || '","role":"authenticated","session_id":"5e5510e0-0000-4000-8000-000000000001"}', true);
  IF graph_ring(v_me) <> '{"session":"5e5510e0-0000-4000-8000-000000000001"}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: the actor''s ring does not name its session: %', graph_ring(v_me);
  END IF;
  IF graph_ring(v_peer) <> '{}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: the other side''s ring names the actor''s session';
  END IF;
  PERFORM set_config('request.jwt.claims', '{"sub":"' || v_me || '","role":"authenticated"}', true);
  IF graph_ring(v_me) <> '{}'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a ring with no session behind it names one';
  END IF;
  RAISE NOTICE 'ok  a graph ring names the acting session on its own topic only';
END $$;

-- graph_ring is for the triggers alone.
SET LOCAL ROLE authenticated;
DO $$
BEGIN
  PERFORM graph_ring('cccc0000-0000-4000-8000-000000002002');
  RAISE EXCEPTION 'FAIL: authenticated can call graph_ring';
EXCEPTION WHEN insufficient_privilege THEN
  RAISE NOTICE 'ok  graph_ring is not callable by a session';
END $$;

-- friend_counts in one pass answers what the three passes did, for everyone.
DO $$
DECLARE
  v_who  UUID;
  v_want JSONB;
BEGIN
  FOR v_who IN SELECT id FROM t023_users LOOP
    PERFORM set_config('request.jwt.claims',
      '{"sub":"' || v_who || '","role":"authenticated"}', true);
    SELECT jsonb_build_object(
      'friends',  (SELECT count(*) FROM friendships f
                    WHERE v_who IN (f.low_id, f.high_id) AND f.status = 'accepted'),
      'incoming', (SELECT count(*) FROM friendships f
                    WHERE v_who IN (f.low_id, f.high_id)
                      AND f.status = 'pending' AND f.requester_id <> v_who),
      'outgoing', (SELECT count(*) FROM friendships f
                    WHERE v_who IN (f.low_id, f.high_id)
                      AND f.status = 'pending' AND f.requester_id = v_who),
      'blocked',  (SELECT count(*) FROM blocks b WHERE b.blocker_id = v_who))
      INTO v_want;
    IF friend_counts() IS DISTINCT FROM v_want THEN
      RAISE EXCEPTION 'FAIL: friend_counts for % is %, the three passes say %',
        v_who, friend_counts(), v_want;
    END IF;
  END LOOP;
  RAISE NOTICE 'ok  friend_counts in one pass agrees for every account';
END $$;

-- ── 025: the push relay's shared Google token ──
RESET ROLE;
DO $$
BEGIN
  IF has_function_privilege('authenticated', 'push_access_token()', 'EXECUTE')
     OR has_function_privilege('anon', 'push_access_token()', 'EXECUTE')
     OR has_function_privilege('authenticated', 'keep_push_access_token(text, timestamptz)', 'EXECUTE')
     OR has_function_privilege('anon', 'keep_push_access_token(text, timestamptz)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: a session can reach the push relay''s Google token';
  END IF;
  IF has_schema_privilege('service_role', 'push_private', 'USAGE')
     OR has_schema_privilege('authenticated', 'push_private', 'USAGE') THEN
    RAISE EXCEPTION 'FAIL: the token''s schema is reachable other than through its functions';
  END IF;
  RAISE NOTICE 'ok  only the service role reaches the push token, and only through its functions';
END $$;

SET LOCAL ROLE service_role;
DO $$
BEGIN
  IF push_access_token() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a token before any was kept';
  END IF;
  PERFORM keep_push_access_token('t-later', now() + interval '50 minutes');
  PERFORM keep_push_access_token('t-older', now() + interval '40 minutes');
  IF push_access_token() ->> 'value' IS DISTINCT FROM 't-later' THEN
    RAISE EXCEPTION 'FAIL: an older token replaced a newer one: %', push_access_token();
  END IF;
  PERFORM keep_push_access_token('t-newest', now() + interval '59 minutes');
  IF abs((push_access_token() ->> 'expires_at')::numeric
         - extract(epoch FROM now() + interval '59 minutes')) > 1 THEN
    RAISE EXCEPTION 'FAIL: the push token comes back with the wrong expiry';
  END IF;
  IF push_access_token() ->> 'value' IS DISTINCT FROM 't-newest' THEN
    RAISE EXCEPTION 'FAIL: a newer token did not replace the old one';
  END IF;
  RAISE NOTICE 'ok  the push token keeps whichever lasts longer';
END $$;
RESET ROLE;
UPDATE push_private.access_token SET expires_at = now() + interval '30 seconds';
SET LOCAL ROLE service_role;
DO $$
BEGIN
  IF push_access_token() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a token with under a minute left is handed out';
  END IF;
  RAISE NOTICE 'ok  a push token about to expire is not handed out';
END $$;
RESET ROLE;

-- ── 026: directory search by index, the job log pruned ──
RESET ROLE;
DO $$
DECLARE
  v_plan TEXT := '';
  v_line TEXT;
  v_q    TEXT;
BEGIN
  -- The app's own search, as PostgREST sends it, on both directories. With a
  -- sequential read ruled out, a plan that still cannot use the trigram
  -- indexes means the operator class does not match the query.
  SET LOCAL enable_seqscan = off;
  FOREACH v_q IN ARRAY ARRAY['public_servers', 'public_bots'] LOOP
    v_plan := '';
    FOR v_line IN EXECUTE format(
      'EXPLAIN SELECT * FROM %I WHERE name ILIKE %L OR description ILIKE %L',
      v_q, '%speedrun%', '%speedrun%') LOOP
      v_plan := v_plan || v_line || E'\n';
    END LOOP;
    IF v_plan NOT LIKE '%' || v_q || '_name_trgm%'
       OR v_plan NOT LIKE '%' || v_q || '_description_trgm%' THEN
      RAISE EXCEPTION 'FAIL: a search of % cannot use its trigram indexes:%', v_q, E'\n' || v_plan;
    END IF;
  END LOOP;
  RESET enable_seqscan;
  RAISE NOTICE 'ok  a directory search can use the trigram indexes, servers and bots';
END $$;

DO $$
DECLARE
  v_cmd TEXT;
BEGIN
  SELECT command INTO v_cmd FROM cron.job WHERE jobname = 'central-job-log-prune';
  IF v_cmd IS NULL THEN
    RAISE EXCEPTION 'FAIL: the job log prune is not scheduled';
  END IF;
  DELETE FROM cron.job_run_details;
  INSERT INTO cron.job_run_details (status, start_time, end_time) VALUES
    ('succeeded', now() - interval '40 days', now() - interval '40 days'),
    ('succeeded', now() - interval '29 days', now() - interval '29 days'),
    ('running',   now() - interval '40 days', NULL);
  EXECUTE v_cmd;
  IF (SELECT array_agg(status ORDER BY status) FROM cron.job_run_details)
     IS DISTINCT FROM ARRAY['running', 'succeeded'] THEN
    RAISE EXCEPTION 'FAIL: the prune kept the wrong runs: %',
      (SELECT array_agg(status || ' ' || coalesce(end_time::date::text, '-')) FROM cron.job_run_details);
  END IF;
  RAISE NOTICE 'ok  the job log loses runs over 30 days old, and keeps one still going';
END $$;


-- ── 027: the hold's delete narrowed, a refused push token forgotten ──
RESET ROLE;
DO $$
DECLARE
  v_eve UUID := 'cccc0000-0000-4000-8000-000000002701';
  v_fay UUID := 'cccc0000-0000-4000-8000-000000002702';
BEGIN
  IF has_function_privilege('authenticated', 'forget_push_access_token(text)', 'EXECUTE')
     OR has_function_privilege('anon', 'forget_push_access_token(text)', 'EXECUTE')
     OR NOT has_function_privilege('service_role', 'forget_push_access_token(text)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: forgetting the push token is not the service role''s alone';
  END IF;

  -- The check before the write still clears what it lets through: a hold
  -- that has run out, and one the claimer takes back.
  INSERT INTO auth.users (id) VALUES (v_eve), (v_fay);
  INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
    (v_eve, 'race_eve', 'c', 's'), (v_fay, 'race_fay', 'c', 's');
  INSERT INTO released_handles (handle, previous_owner, released_at) VALUES
    ('race_old', v_fay, now() - interval '31 days');
  UPDATE users SET handle = 'race_old' WHERE id = v_eve;
  IF EXISTS (SELECT 1 FROM released_handles WHERE handle = 'race_old') THEN
    RAISE EXCEPTION 'FAIL: taking a handle whose hold ran out left the hold';
  END IF;
  UPDATE users SET handle = 'race_fay2' WHERE id = v_fay;
  UPDATE users SET handle = 'race_fay' WHERE id = v_fay;
  IF EXISTS (SELECT 1 FROM released_handles WHERE handle = 'race_fay') THEN
    RAISE EXCEPTION 'FAIL: a handle taken back by its owner left its hold';
  END IF;
  RAISE NOTICE 'ok  only the service role forgets the push token; a hold run out or taken back still goes';
END $$;

SET LOCAL ROLE service_role;
DO $$
BEGIN
  PERFORM keep_push_access_token('t-refused', now() + interval '58 minutes');
  PERFORM forget_push_access_token('t-some-other');
  IF push_access_token() ->> 'value' IS DISTINCT FROM 't-refused' THEN
    RAISE EXCEPTION 'FAIL: forgetting one token took another';
  END IF;
  PERFORM forget_push_access_token('t-refused');
  IF push_access_token() IS NOT NULL THEN
    RAISE EXCEPTION 'FAIL: a refused token was still handed out';
  END IF;
  PERFORM keep_push_access_token('t-next', now() + interval '50 minutes');
  IF push_access_token() ->> 'value' IS DISTINCT FROM 't-next' THEN
    RAISE EXCEPTION 'FAIL: no token could be kept after one was forgotten';
  END IF;
  RAISE NOTICE 'ok  a refused push token is forgotten, and only that one';
END $$;
RESET ROLE;

-- ============================================================
-- Deleted DMs are logged for the two devices to follow (031)
-- ============================================================
-- A device keeps a searchable copy of what it has read, and has to drop a
-- message its sender took back, however long it was away. The send_dm cap,
-- the 30-day retention and an account going do not write to the log.
INSERT INTO auth.users (id) VALUES
  ('03100000-0000-4000-8000-00000000000a'),
  ('03100000-0000-4000-8000-00000000000b'),
  ('03100000-0000-4000-8000-00000000000c'),
  ('03100000-0000-4000-8000-00000000000d');
INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
  ('03100000-0000-4000-8000-00000000000a', 'ts_ann', 'c', 's'),
  ('03100000-0000-4000-8000-00000000000b', 'ts_bo',  'c', 's'),
  ('03100000-0000-4000-8000-00000000000c', 'ts_cy',  'c', 's'),
  ('03100000-0000-4000-8000-00000000000d', 'ts_di',  'c', 's');
INSERT INTO friendships (low_id, high_id, requester_id, status) VALUES
  ('03100000-0000-4000-8000-00000000000a', '03100000-0000-4000-8000-00000000000b',
   '03100000-0000-4000-8000-00000000000a', 'accepted');
-- Written as nobody, or attest_dm stamps the last block's login as sender.
SELECT set_config('request.jwt.claims', '', true);
-- Ann and Bo's conversation, at the 500 send_dm keeps, from two days back so
-- the daily quota does not count them. 3101 is Ann's to delete and 3200002
-- hers to keep; the cap will take 3103 and 3104, the oldest.
INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce, signature, key_version, created_at)
SELECT 3103000 + g, '03100000-0000-4000-8000-00000000000b', '03100000-0000-4000-8000-00000000000a',
       'x', 'n', 's', 1, now() - interval '2 days'
  FROM generate_series(1, 498) g;
INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce, signature, key_version, created_at) VALUES
  (3101, '03100000-0000-4000-8000-00000000000a', '03100000-0000-4000-8000-00000000000b', 'x', 'n', 's', 1, now() - interval '2 days'),
  (3200002, '03100000-0000-4000-8000-00000000000a', '03100000-0000-4000-8000-00000000000b', 'x', 'n', 's', 1, now() - interval '2 days'),
  (3103, '03100000-0000-4000-8000-00000000000b', '03100000-0000-4000-8000-00000000000a', 'x', 'n', 's', 1, now() - interval '3 days'),
  (3104, '03100000-0000-4000-8000-00000000000b', '03100000-0000-4000-8000-00000000000a', 'x', 'n', 's', 1, now() - interval '3 days'),
  (3105, '03100000-0000-4000-8000-00000000000d', '03100000-0000-4000-8000-00000000000a', 'x', 'n', 's', 1, now() - interval '1 day');
-- So what send_dm writes is newer than all of it.
SELECT setval('dm_messages_id_seq', 4000000);

DO $$
DECLARE
  v_ann CONSTANT TEXT := '{"sub":"03100000-0000-4000-8000-00000000000a","role":"authenticated"}';
  v_bo  CONSTANT TEXT := '{"sub":"03100000-0000-4000-8000-00000000000b","role":"authenticated"}';
  v_cy  CONSTANT TEXT := '{"sub":"03100000-0000-4000-8000-00000000000c","role":"authenticated"}';
  v_ch  JSONB;
BEGIN
  -- Ann takes one back.
  PERFORM set_config('request.jwt.claims', v_ann, true);
  SET LOCAL ROLE authenticated;
  DELETE FROM dm_messages WHERE id = 3101;
  -- Her next three bring the conversation past 500, and the cap takes the
  -- oldest, 3103 and 3104 among them: quietly.
  PERFORM send_dm('03100000-0000-4000-8000-00000000000b', 'x', 'n', 's', 1);
  PERFORM send_dm('03100000-0000-4000-8000-00000000000b', 'x', 'n', 's', 1);
  PERFORM send_dm('03100000-0000-4000-8000-00000000000b', 'x', 'n', 's', 1);
  RESET ROLE;
  IF EXISTS (SELECT 1 FROM dm_messages WHERE id = 3103) THEN
    RAISE EXCEPTION 'FAIL: the fixture did not reach send_dm''s cap';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM dm_tombstones WHERE message_id = 3101
                  AND dm_low = '03100000-0000-4000-8000-00000000000a'
                  AND dm_high = '03100000-0000-4000-8000-00000000000b') THEN
    RAISE EXCEPTION 'FAIL: a sender''s delete was not logged under its pair';
  END IF;
  IF EXISTS (SELECT 1 FROM dm_tombstones WHERE message_id IN (3103, 3104)) THEN
    RAISE EXCEPTION 'FAIL: send_dm''s cap was logged as a delete';
  END IF;

  -- The nightly retention, and an account going.
  PERFORM set_config('request.jwt.claims', '', true);
  INSERT INTO dm_messages (id, sender_id, recipient_id, ciphertext, nonce, signature, key_version, created_at) VALUES
    (3106, '03100000-0000-4000-8000-00000000000b', '03100000-0000-4000-8000-00000000000a', 'x', 'n', 's', 1, now() - interval '31 days');
  PERFORM dm_retention();
  DELETE FROM users WHERE id = '03100000-0000-4000-8000-00000000000d';
  IF EXISTS (SELECT 1 FROM dm_messages WHERE id IN (3105, 3106)) THEN
    RAISE EXCEPTION 'FAIL: the fixture''s retention or account delete did not happen';
  END IF;
  IF EXISTS (SELECT 1 FROM dm_tombstones WHERE message_id IN (3105, 3106)) THEN
    RAISE EXCEPTION 'FAIL: retention or an account going was logged as a delete';
  END IF;

  -- Bo is told, by peer.
  PERFORM set_config('request.jwt.claims', v_bo, true);
  SET LOCAL ROLE authenticated;
  v_ch := dm_changes_since(now() - interval '1 hour');
  IF (v_ch->>'stale')::boolean
     OR NOT (v_ch->'deleted') @> '[{"peer_id":"03100000-0000-4000-8000-00000000000a","id":3101}]' THEN
    RAISE EXCEPTION 'FAIL: the other person was not told of a delete: %', v_ch;
  END IF;
  -- The cap took 3103, 3104, 3103001 and 3103002: 3103003 is the oldest left.
  IF NOT (v_ch->'oldest') @> '[{"peer_id":"03100000-0000-4000-8000-00000000000a","id":3103003}]' THEN
    RAISE EXCEPTION 'FAIL: the conversation''s oldest message was wrong: %', v_ch->'oldest';
  END IF;
  IF dm_ids_present('03100000-0000-4000-8000-00000000000a', ARRAY[3101, 3103, 3200002]::bigint[])
     IS DISTINCT FROM ARRAY[3200002]::bigint[] THEN
    RAISE EXCEPTION 'FAIL: dm_ids_present did not answer what still exists';
  END IF;
  BEGIN
    PERFORM dm_ids_present('03100000-0000-4000-8000-00000000000a',
                           (SELECT array_agg(g)::bigint[] FROM generate_series(1, 5001) g));
    RAISE EXCEPTION 'FAIL: more than 5000 ids were answered';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
  IF NOT (dm_changes_since(now() - interval '1 hour', 0, 1)->>'last')::bigint > 0
     OR jsonb_array_length(dm_changes_since(now() - interval '1 hour',
          (dm_changes_since(now() - interval '1 hour', 0, 1)->>'last')::bigint, 1)->'deleted') <> 0 THEN
    RAISE EXCEPTION 'FAIL: paging past the only delete gave it again';
  END IF;
  UPDATE dm_messages SET ciphertext = 'y' WHERE id = 3200002;
  RESET ROLE;
  -- Bo could not edit Ann's message; Ann can.
  PERFORM set_config('request.jwt.claims', v_ann, true);
  SET LOCAL ROLE authenticated;
  UPDATE dm_messages SET ciphertext = 'y' WHERE id = 3200002;
  IF NOT EXISTS (SELECT 1 FROM dm_edited_since(now() - interval '1 hour') WHERE id = 3200002) THEN
    RAISE EXCEPTION 'FAIL: an edit was not given to its sender';
  END IF;
  RESET ROLE;
  PERFORM set_config('request.jwt.claims', v_bo, true);
  SET LOCAL ROLE authenticated;
  IF NOT EXISTS (SELECT 1 FROM dm_edited_since(now() - interval '1 hour') WHERE id = 3200002) THEN
    RAISE EXCEPTION 'FAIL: an edit was not given to the other person';
  END IF;
  IF NOT (dm_changes_since(NULL)->>'stale')::boolean
     OR NOT (dm_changes_since(now() - interval '91 days')->>'stale')::boolean THEN
    RAISE EXCEPTION 'FAIL: a first or too-old catch-up was not stale';
  END IF;
  RESET ROLE;

  -- Cy is in neither, and hears nothing.
  PERFORM set_config('request.jwt.claims', v_cy, true);
  SET LOCAL ROLE authenticated;
  v_ch := dm_changes_since(now() - interval '1 hour');
  IF v_ch::text LIKE '%3101%' OR jsonb_array_length(v_ch->'oldest') <> 0 THEN
    RAISE EXCEPTION 'FAIL: a third person was told of a conversation: %', v_ch;
  END IF;
  IF cardinality(dm_ids_present('03100000-0000-4000-8000-00000000000a', ARRAY[3200002]::bigint[])) <> 0 THEN
    RAISE EXCEPTION 'FAIL: a third person learned which DMs exist';
  END IF;
  IF EXISTS (SELECT 1 FROM dm_edited_since(now() - interval '1 hour') WHERE id = 3200002) THEN
    RAISE EXCEPTION 'FAIL: a third person was given an edit';
  END IF;
  RESET ROLE;

  IF has_function_privilege('anon', 'dm_changes_since(timestamptz, bigint, integer)', 'EXECUTE')
     OR has_function_privilege('anon', 'dm_edited_since(timestamptz, bigint, integer)', 'EXECUTE')
     OR has_function_privilege('anon', 'dm_ids_present(uuid, bigint[])', 'EXECUTE')
     OR has_function_privilege('authenticated', 'dm_retention()', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: the changes are reachable by someone they are not for';
  END IF;
  IF has_table_privilege('authenticated', 'dm_tombstones', 'SELECT') THEN
    RAISE EXCEPTION 'FAIL: a signed-in account can read the deletes log directly';
  END IF;
  RAISE NOTICE 'ok  deleted DMs are logged for the two people in them (031)';
END $$;
RESET ROLE;

-- ============================================================
-- Searching your own friends by handle (032)
-- ============================================================
-- Only accepted friends, never a request either way or a stranger, so the
-- search box cannot be used to find out who has an account. The text is
-- matched as written: `_` is a letter of a handle, not a LIKE wildcard. A
-- friend's search stays within their own friends, and a block ends a match.
INSERT INTO auth.users (id) VALUES
  ('03200000-0000-4000-8000-00000000000a'),
  ('03200000-0000-4000-8000-00000000000b'),
  ('03200000-0000-4000-8000-00000000000c'),
  ('03200000-0000-4000-8000-00000000000d'),
  ('03200000-0000-4000-8000-00000000000e'),
  ('03200000-0000-4000-8000-00000000000f');
INSERT INTO users (id, handle, chat_public_key, signing_public_key) VALUES
  ('03200000-0000-4000-8000-00000000000a', 'fs_me',    'c', 's'),
  ('03200000-0000-4000-8000-00000000000b', 'fs_river', 'c', 's'),
  ('03200000-0000-4000-8000-00000000000c', 'fs_rio',   'c', 's'),
  ('03200000-0000-4000-8000-00000000000d', 'fsxriver', 'c', 's'),
  ('03200000-0000-4000-8000-00000000000e', 'fs_rpend', 'c', 's'),
  ('03200000-0000-4000-8000-00000000000f', 'fs_rstr',  'c', 's');
INSERT INTO friendships (low_id, high_id, requester_id, status) VALUES
  ('03200000-0000-4000-8000-00000000000a', '03200000-0000-4000-8000-00000000000b',
   '03200000-0000-4000-8000-00000000000a', 'accepted'),
  ('03200000-0000-4000-8000-00000000000a', '03200000-0000-4000-8000-00000000000c',
   '03200000-0000-4000-8000-00000000000c', 'accepted'),
  ('03200000-0000-4000-8000-00000000000a', '03200000-0000-4000-8000-00000000000d',
   '03200000-0000-4000-8000-00000000000a', 'accepted'),
  ('03200000-0000-4000-8000-00000000000a', '03200000-0000-4000-8000-00000000000e',
   '03200000-0000-4000-8000-00000000000e', 'pending');

DO $$
DECLARE
  v_me   CONSTANT TEXT := '{"sub":"03200000-0000-4000-8000-00000000000a","role":"authenticated"}';
  v_pend CONSTANT TEXT := '{"sub":"03200000-0000-4000-8000-00000000000e","role":"authenticated"}';
  v_riv  CONSTANT TEXT := '{"sub":"03200000-0000-4000-8000-00000000000b","role":"authenticated"}';
  v_blk  CONSTANT TEXT := '{"sub":"03200000-0000-4000-8000-00000000000d","role":"authenticated"}';
  v_page JSONB;
  v_got  TEXT[];
BEGIN
  PERFORM set_config('request.jwt.claims', v_me, true);
  SET LOCAL ROLE authenticated;

  SELECT array_agg(e->>'handle' ORDER BY ord) INTO v_got
    FROM jsonb_array_elements(search_friends('fs_r')->'rows') WITH ORDINALITY AS t(e, ord);
  IF v_got IS DISTINCT FROM ARRAY['fs_rio', 'fs_river'] THEN
    RAISE EXCEPTION 'FAIL: fs_r found %, not the two friends it names', v_got;
  END IF;

  -- Typed the way people type it: with the @, in capitals.
  SELECT array_agg(e->>'handle' ORDER BY ord) INTO v_got
    FROM jsonb_array_elements(search_friends('  @FS_R ')->'rows') WITH ORDINALITY AS t(e, ord);
  IF v_got IS DISTINCT FROM ARRAY['fs_rio', 'fs_river'] THEN
    RAISE EXCEPTION 'FAIL: @FS_R found %', v_got;
  END IF;

  -- Anywhere in the handle, not only at its start.
  SELECT array_agg(e->>'handle' ORDER BY ord) INTO v_got
    FROM jsonb_array_elements(search_friends('river')->'rows') WITH ORDINALITY AS t(e, ord);
  IF v_got IS DISTINCT FROM ARRAY['fs_river', 'fsxriver'] THEN
    RAISE EXCEPTION 'FAIL: river found %', v_got;
  END IF;

  IF search_friends('%')->'rows' <> '[]'::jsonb
     OR search_friends('')->'rows' <> '[]'::jsonb
     OR search_friends('  @ ')->'rows' <> '[]'::jsonb
     OR search_friends(NULL)->'rows' <> '[]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: an empty or wildcard search listed somebody';
  END IF;

  -- The row a friends tab draws, so a hit opens a conversation the same way.
  v_page := search_friends('fs_rio');
  IF NOT ((v_page->'rows'->0) ?& ARRAY['id', 'handle', 'chat_public_key', 'signing_public_key', 'since']) THEN
    RAISE EXCEPTION 'FAIL: a hit is not a friend row: %', v_page;
  END IF;

  -- Paged on the handle, like a tab.
  v_page := search_friends('fs_r', NULL, 1);
  IF (v_page->'rows'->0->>'handle') <> 'fs_rio' OR NOT (v_page->>'has_more')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: the first page of one is wrong: %', v_page;
  END IF;
  v_page := search_friends('fs_r', 'fs_rio', 1);
  IF (v_page->'rows'->0->>'handle') <> 'fs_river' OR (v_page->>'has_more')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: the second page of one is wrong: %', v_page;
  END IF;

  -- Asking for no rows still answers one page of one, not all of them.
  v_page := search_friends('fs_r', NULL, 0);
  IF jsonb_array_length(v_page->'rows') <> 1 OR NOT (v_page->>'has_more')::BOOLEAN THEN
    RAISE EXCEPTION 'FAIL: a limit of 0 was not held to one row: %', v_page;
  END IF;

  -- A friend's search reaches their own friends, never yours: fs_river is
  -- a friend of fs_me, and fs_rio is fs_me's friend but not theirs.
  PERFORM set_config('request.jwt.claims', v_riv, true);
  SELECT array_agg(e->>'handle' ORDER BY ord) INTO v_got
    FROM jsonb_array_elements(search_friends('fs_')->'rows') WITH ORDINALITY AS t(e, ord);
  IF v_got IS DISTINCT FROM ARRAY['fs_me'] THEN
    RAISE EXCEPTION 'FAIL: a friend''s search found %, past their own friends', v_got;
  END IF;

  -- Blocking a friend ends the friendship, so the search no longer finds
  -- them, from either side.
  PERFORM set_config('request.jwt.claims', v_me, true);
  PERFORM block_user('03200000-0000-4000-8000-00000000000d');
  SELECT array_agg(e->>'handle' ORDER BY ord) INTO v_got
    FROM jsonb_array_elements(search_friends('river')->'rows') WITH ORDINALITY AS t(e, ord);
  IF v_got IS DISTINCT FROM ARRAY['fs_river'] THEN
    RAISE EXCEPTION 'FAIL: after a block, river found %', v_got;
  END IF;
  PERFORM set_config('request.jwt.claims', v_blk, true);
  IF search_friends('fs_me')->'rows' <> '[]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: somebody blocked still finds the one who blocked them';
  END IF;

  -- A request is not a friend, from either side.
  PERFORM set_config('request.jwt.claims', v_pend, true);
  IF search_friends('fs_me')->'rows' <> '[]'::jsonb THEN
    RAISE EXCEPTION 'FAIL: a pending request was found as a friend';
  END IF;
  RESET ROLE;

  IF has_function_privilege('anon', 'search_friends(text, text, integer)', 'EXECUTE') THEN
    RAISE EXCEPTION 'FAIL: anon can search somebody''s friends';
  END IF;
  PERFORM set_config('request.jwt.claims', '', true);
  BEGIN
    PERFORM search_friends('fs');
    RAISE EXCEPTION 'FAIL: a search with no account answered';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'not_authenticated' THEN RAISE; END IF;
  END;
  RAISE NOTICE 'ok  you can search your own friends, and nobody else (032)';
END $$;
RESET ROLE;

ROLLBACK;
