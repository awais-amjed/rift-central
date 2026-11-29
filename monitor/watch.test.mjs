// node --test monitor/
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  BACKUP_STALE_MS,
  span,
  stepBackups,
  stepCentral,
  tally,
  words,
} from "./watch.mjs";

const MIN = 60_000;
const T0 = Date.UTC(2026, 9, 9, 8, 46); // 1:46 PM in Karachi

/** Runs one check a minute; returns each run's alert. */
function run(results, state = undefined) {
  const alerts = [];
  results.forEach((failed, i) => {
    const r = stepCentral(state, failed, T0 + i * MIN);
    state = r.state;
    alerts.push(r.alert);
  });
  return { alerts, state };
}

const bad = ["auth: 502"];

test("one or two failed checks in five say nothing", () => {
  const { alerts } = run([bad, [], [], bad, [], [], bad, [], []]);
  assert.deepEqual(alerts, Array(9).fill(null));
});

test("three in a row is down, from the first of them", () => {
  const { alerts } = run([[], bad, bad, bad, bad, bad]);
  assert.deepEqual(alerts.slice(0, 3), [null, null, null]);
  assert.deepEqual(alerts[3], { kind: "down", since: T0 + MIN, failed: bad });
  // Said once, not every minute it stays down.
  assert.deepEqual(alerts.slice(4), [null, null]);
});

test("three of five, between good answers, is down too", () => {
  // A container killed and restarted every few minutes never failed three
  // in a row, and was never reported.
  const { alerts } = run([bad, bad, [], bad, bad, []]);
  assert.deepEqual(alerts.slice(0, 3), [null, null, null]);
  assert.deepEqual(alerts[3], { kind: "down", since: T0, failed: bad });
  assert.deepEqual(alerts.slice(4), [null, null]);
});

test("back after five good checks in a row, timed from the first", () => {
  const { alerts } = run([bad, bad, bad, [], bad, [], [], [], [], [], []]);
  assert.equal(alerts[2].kind, "down");
  assert.deepEqual(alerts.slice(3, 9), Array(6).fill(null));
  assert.deepEqual(alerts[9], { kind: "up", since: T0, until: T0 + 5 * MIN });
  assert.equal(alerts[10], null);
});

test("a machine that keeps falling over is down once, then reminded of", () => {
  // Three bad then two good, over and over: once a pair every five minutes.
  const flapping = [];
  for (let i = 0; i < 24; i++) flapping.push(bad, bad, bad, [], []);
  const { alerts } = run(flapping);
  const said = alerts.filter(Boolean);
  assert.equal(said[0].kind, "down");
  assert.ok(said.slice(1).every((a) => a.kind === "still-down"), JSON.stringify(said));
  // 120 minutes: the down, and one reminder an hour after it.
  assert.equal(said.length, 2);
});

test("still down: an email an hour, until it is back", () => {
  const minutes = [];
  for (let i = 0; i < 150; i++) minutes.push(bad);
  const { alerts, state } = run(minutes);
  const said = alerts
    .map((a, i) => a && { kind: a.kind, at: i })
    .filter(Boolean);
  assert.deepEqual(said, [
    { kind: "down", at: 2 },
    { kind: "still-down", at: 62 },
    { kind: "still-down", at: 122 },
  ]);
  assert.equal(alerts[62].since, T0);
  const back = run([[], [], [], [], []], state).alerts;
  assert.equal(back[4].kind, "up");
});

test("a central down when this version is deployed keeps its outage", () => {
  // What the earlier version stored: no `recent`.
  const old = { down: true, fails: 7, oks: 0, firstFail: T0, firstOk: null, downSince: T0 };
  const { alerts } = run([bad, [], [], [], [], []], old);
  assert.deepEqual(alerts.slice(0, 5), Array(5).fill(null));
  assert.deepEqual(alerts[5], { kind: "up", since: T0, until: T0 + MIN });
});

test("backups: stale once, fresh again once", () => {
  const now = T0;
  let r = stepBackups(undefined, now - 50 * MIN, now);
  assert.equal(r.alert, null);
  r = stepBackups(r.state, now - BACKUP_STALE_MS - MIN, now);
  assert.equal(r.alert.kind, "backups-stale");
  r = stepBackups(r.state, now - BACKUP_STALE_MS - 61 * MIN, now + 60 * MIN);
  assert.equal(r.alert, null);
  r = stepBackups(r.state, now + 40 * MIN, now + 2 * 60 * MIN);
  assert.equal(r.alert.kind, "backups-ok");
});

test("backups: none is stale at once; an unreadable bucket on the second look", () => {
  assert.equal(stepBackups(undefined, null, T0).alert.kind, "backups-stale");
  const once = stepBackups(undefined, new Error("403"), T0);
  assert.equal(once.alert, null);
  const unreadable = stepBackups(once.state, new Error("403"), T0 + 60 * MIN).alert;
  assert.match(words(unreadable, T0, "UTC").text, /can't read the backup bucket \(403\)/);
  // A read that works in between starts the count again.
  let r = stepBackups(undefined, new Error("503"), T0);
  r = stepBackups(r.state, T0 - 10 * MIN, T0 + 60 * MIN);
  r = stepBackups(r.state, new Error("503"), T0 + 120 * MIN);
  assert.equal(r.alert, null);
});

test("the words", () => {
  const down = words(
    { kind: "down", since: T0, failed: ["auth: 502", "storage: no answer in 10 s"] },
    T0,
    "Asia/Karachi",
  );
  assert.equal(down.subject, "Central is down");
  assert.equal(
    down.text,
    "Central is down: api.joinrift.app hasn't answered since 1:46 PM.\n" +
      "auth: 502\nstorage: no answer in 10 s",
  );
  const up = words(
    { kind: "up", since: T0, until: T0 + 34 * MIN },
    T0,
    "Asia/Karachi",
  );
  assert.equal(
    up.text,
    "Central is working again. It was down for 34 min (1:46 PM to 2:20 PM).",
  );
});

test("the reminder's words", () => {
  const still = words(
    { kind: "still-down", since: T0, failed: ["auth: 502"] },
    T0 + 125 * MIN,
    "Asia/Karachi",
  );
  assert.equal(still.subject, "Central is still down");
  assert.equal(
    still.text,
    "Central is still down: api.joinrift.app hasn't answered since 1:46 PM, " +
      "2 h 5 min ago.\nauth: 502",
  );
});

test("spans", () => {
  assert.equal(span(20_000), "1 min");
  assert.equal(span(34 * MIN), "34 min");
  assert.equal(span(125 * MIN), "2 h 5 min");
  assert.equal(span(7.5 * 60 * MIN), "7 h 30 min");
  assert.equal(span(76 * 60 * MIN), "3 days 4 h");
});

test("the day's tally", () => {
  let t;
  t = tally(t, [], null, T0);
  t = tally(t, bad, null, T0 + MIN);
  t = tally(t, bad, { kind: "down" }, T0 + 2 * MIN);
  assert.deepEqual(t, { since: T0, checks: 3, failed: 2, outages: 1 });
});

test("the daily post", () => {
  const day = 24 * 60 * MIN;
  const now = T0 + day;
  const fine = words(
    {
      kind: "daily",
      tally: { since: T0, checks: 1440, failed: 0, outages: 0 },
      central: { down: false },
      newest: now - 53 * MIN,
    },
    now,
    "Asia/Karachi",
  );
  assert.equal(
    fine.text,
    "Daily check: central is up.\nAll 1,440 checks in the last 24 h passed.\n" +
      "Newest backup: 12:53 PM (53 min ago).",
  );
  const rough = words(
    {
      kind: "daily",
      tally: { since: T0, checks: 1440, failed: 3, outages: 0 },
      central: { down: true, downSince: now - 10 * MIN },
      newest: null,
    },
    now,
    "Asia/Karachi",
  );
  assert.equal(
    rough.text,
    "Daily check: central is down, since 1:36 PM.\n" +
      "3 of 1,440 checks in the last 24 h failed (no outage).\n" +
      "Backups: none in R2.",
  );
});
