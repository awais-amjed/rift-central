// The central monitor: checks api.joinrift.app every minute and the backups
// every hour, and writes to the owner when either changes — a post in a Rift
// channel through a webhook, and an email.
//
// It runs on Cloudflare so that it is somewhere else. On 9 Oct 2026 the VPS
// lost its network for seven and a half hours while staying up, and a check
// running on it would have run the whole time and told nobody.
//
// Both ways out, because neither is enough alone: a Rift server wakes a phone
// through central's push relay, so with central down the post arrives
// silently, and only the email reaches a pocket.
import { DurableObject } from "cloudflare:workers";
import { EmailMessage } from "cloudflare:email";
import { stepBackups, stepCentral, tally, words } from "./watch.mjs";

/** What is checked, each the cheapest call that proves its service answers. */
const CHECKS = [
  ["auth", "/auth/v1/health"],
  // An RPC rather than PostgREST's root, which it serves from its cache with
  // the database gone.
  ["database", "/rest/v1/rpc/is_handle_available?p_handle=monitor"],
  ["storage", "/storage/v1/status"],
  ["realtime", "/realtime/v1/api/ping"],
  ["functions", "/functions/v1/push_send"],
];

const ANSWER_WITHIN_MS = 10_000;

/** Each of these matches a line of `crons` in wrangler.toml exactly. */
const MINUTE_CRON = "* * * * *";

/** Once an hour, well after the backup at seven past has uploaded. */
const BACKUP_CRON = "30 * * * *";

/**
 * Once a day, at 9 PM in Karachi: a post saying the monitor still runs, so a
 * quiet channel means central is fine rather than that nothing is watching.
 */
const DAILY_CRON = "0 16 * * *";

/** The hourly dumps (stack/backup.sh): folder names readable, file names not. */
const DUMPS = "db/hourly/";

/**
 * An email that was not accepted is tried again on each run for this long.
 * The email is the alarm that wakes a phone while central is down, so one
 * lost to a hiccup must not leave the next run quiet.
 */
const RETRY_EMAIL_MS = 24 * 60 * 60 * 1000;

export default {
  async scheduled(event, env) {
    const watch = env.WATCH.get(env.WATCH.idFromName("central"));
    await watch.run(event.scheduledTime, event.cron);
  },
};

/**
 * Remembers between runs. One object, so every run reads what the last one
 * wrote: KV is eventually consistent, and a run in another location reading
 * a minute-old count would double an alert or miss one.
 */
export class Watch extends DurableObject {
  async run(now, cron) {
    const env = this.env;
    const store = this.ctx.storage;
    const zone = env.TIME_ZONE;
    const alerts = [];

    if (!(await store.get("started")) && env.RIFT_WEBHOOK_URL && env.ALERT_TO) {
      // The first run with both ways out set says so, which proves they work.
      // Not before: a deploy runs before its secrets are put.
      alerts.push({ kind: "started" });
      await store.put("started", true);
    }

    if (cron === DAILY_CRON) {
      // The day's count is taken before the bucket is listed: a minute's check
      // that ran during that wait would land in a tally then deleted.
      const tallied = await store.get("tally");
      await store.delete("tally");
      alerts.push({
        kind: "daily",
        tally: tallied,
        central: await store.get("central"),
        newest: await newestDump(env),
      });
    } else if (cron === BACKUP_CRON) {
      const backups = stepBackups(
        await store.get("backups"),
        await newestDump(env),
        now,
      );
      await store.put("backups", backups.state);
      if (backups.alert) alerts.push(backups.alert);
    } else if (cron === MINUTE_CRON) {
      const failed = await checkCentral(env);
      const central = stepCentral(await store.get("central"), failed, now);
      await store.put("central", central.state);
      await store.put("tally", tally(await store.get("tally"), failed, central.alert, now));
      if (central.alert) alerts.push(central.alert);
    } else {
      // A time changed in wrangler.toml and not here: that check has stopped.
      console.error(`[monitor] no check runs on "${cron}"`);
    }

    // Taken out before sending, so a run that starts while these are under
    // way does not send them a second time.
    const retry = (await store.get("unsent")) ?? [];
    await store.delete("unsent");
    const unsent = [];
    for (const held of retry) {
      if (now - held.at > RETRY_EMAIL_MS) continue;
      if (!(await emailOne(env, held.to, held.subject, held.text))) unsent.push(held);
    }

    for (const alert of alerts) {
      const message = words(alert, now, zone);
      console.log(`[monitor] ${message.text}`);
      // The daily post is for the channel; an inbox hears of changes, and of
      // the day only while central is down.
      const mailed = alert.kind !== "daily" || alert.central?.down;
      const [, failed] = await Promise.all([
        post(env, message),
        mailed ? email(env, message) : [],
      ]);
      for (const to of failed) unsent.push({ to, ...message, at: now });
    }

    if (unsent.length) {
      await store.put("unsent", [...((await store.get("unsent")) ?? []), ...unsent]);
    }
  }
}

// ── Looking ───────────────────────────────────────────────

/** What did not answer, as "storage: 502"; empty when everything did. */
async function checkCentral(env) {
  const results = await Promise.all(
    CHECKS.map(async ([name, path]) => {
      try {
        const response = await fetch(env.CENTRAL_URL + path, {
          headers: { apikey: env.CENTRAL_KEY },
          signal: AbortSignal.timeout(ANSWER_WITHIN_MS),
        });
        await response.body?.cancel();
        return response.ok ? null : `${name}: ${response.status}`;
      } catch (e) {
        return e.name === "TimeoutError"
          ? `${name}: no answer in ${ANSWER_WITHIN_MS / 1000} s`
          : `${name}: ${e.message}`;
      }
    }),
  );
  return results.filter(Boolean);
}

/** When the newest hourly dump was uploaded, null for none, an Error if unreadable. */
async function newestDump(env) {
  try {
    let newest = null;
    let cursor;
    do {
      const page = await env.BACKUPS.list({ prefix: DUMPS, cursor });
      for (const object of page.objects) {
        const at = object.uploaded.getTime();
        if (newest == null || at > newest) newest = at;
      }
      cursor = page.truncated ? page.cursor : undefined;
    } while (cursor);
    return newest;
  } catch (e) {
    return e instanceof Error ? e : new Error(String(e));
  }
}

// ── Telling ───────────────────────────────────────────────

/** A post in the owner's channel. The webhook's URL is its secret. */
async function post(env, { text }) {
  if (!env.RIFT_WEBHOOK_URL) return;
  try {
    const response = await fetch(env.RIFT_WEBHOOK_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
      signal: AbortSignal.timeout(ANSWER_WITHIN_MS),
    });
    const reply = await response.json().catch(() => ({}));
    if (!reply.success) {
      console.error(`[monitor] webhook refused: ${reply.error ?? response.status}`);
    }
  } catch (e) {
    // The name only: a fetch of a malformed URL puts the URL in its message,
    // and the URL is the secret.
    console.error(`[monitor] webhook unreachable: ${e.name}`);
  }
}

/**
 * An email to each address in ALERT_TO (comma-separated), through Cloudflare
 * Email Routing, which sends only to addresses verified on the account, from
 * one on a zone it routes for, and to one recipient per message. Returns the
 * addresses it was not accepted for.
 */
async function email(env, { subject, text }) {
  const to = (env.ALERT_TO ?? "").split(",").map((a) => a.trim()).filter(Boolean);
  const sent = await Promise.all(to.map((address) => emailOne(env, address, subject, text)));
  return to.filter((_, i) => !sent[i]);
}

/** Whether Email Routing took the message. */
async function emailOne(env, to, subject, text) {
  const raw = [
    `From: Rift monitor <${env.ALERT_FROM}>`,
    `To: ${to}`,
    `Subject: ${subject}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${crypto.randomUUID()}@${env.ALERT_FROM.split("@")[1]}>`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: 8bit",
    "",
    // Every line ends CRLF on the wire, the body's too; a bare LF is not
    // legal there and some servers refuse the message over it.
    text.replace(/\r?\n/g, "\r\n"),
    "",
  ].join("\r\n");
  try {
    await env.EMAIL.send(new EmailMessage(env.ALERT_FROM, to, raw));
    return true;
  } catch (e) {
    console.error(`[monitor] email to one address not sent: ${e.message}`);
    return false;
  }
}
