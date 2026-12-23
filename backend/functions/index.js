// NetWarden community watchlist: server-side logic (Firebase Cloud Functions, 2nd gen).
//
// Clients can only create things (submissions, their own vote, reports). Everything that must not be
// faked runs here with admin rights: the vote tally, moving submissions to verified / rejected, expiry,
// report counting, admin decisions and the Stack Overflow sign-in.
"use strict";
const { initializeApp } = require("firebase-admin/app");
const { getFirestore, FieldValue, Timestamp } = require("firebase-admin/firestore");
const { getAuth } = require("firebase-admin/auth");
const { onDocumentWritten, onDocumentCreated } = require("firebase-functions/v2/firestore");
const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { onSchedule } = require("firebase-functions/v2/scheduler");
const { defineString, defineSecret } = require("firebase-functions/params");
const logger = require("firebase-functions/logger");
const { normalize, docId, TYPES, CATEGORIES } = require("./normalize");

initializeApp();
const db = getFirestore();

const SO_CLIENT_ID = defineString("SO_CLIENT_ID", { default: "" });
const SO_KEY = defineString("SO_KEY", { default: "" });
const SO_CLIENT_SECRET = defineSecret("SO_CLIENT_SECRET");
const EMULATOR = process.env.FUNCTIONS_EMULATOR === "true";

// Community rules (editable in Firestore: config/community)
const DEFAULTS = { verifyAbove: 100, rejectBelow: -100, pendingDays: 30, reportsToFlag: 10, maxSubmissionsPerDay: 25 };
async function config() {
  const snap = await db.doc("config/community").get();
  return { ...DEFAULTS, ...(snap.exists ? snap.data() : {}) };
}

async function isAdmin(uid) {
  return !!uid && (await db.doc(`admins/${uid}`).get()).exists;
}

// ------------------------------------------------------------------ submissions
// A new submission: check it, merge duplicates (the id is derived from the value), apply the daily limit.
exports.onSubmissionCreated = onDocumentCreated("submissions/{sid}", async (event) => {
  const snap = event.data;
  if (!snap) return;
  const s = snap.data();
  const norm = normalize(s.type, s.value);
  const reject = (reason) => snap.ref.update({ status: "rejected", reason, decidedAt: FieldValue.serverTimestamp() });
  if (!TYPES.includes(s.type) || !CATEGORIES.includes(s.category) || norm !== s.value || docId(s.type, norm) !== event.params.sid) {
    return reject("invalid submission");
  }
  const since = Timestamp.fromMillis(Date.now() - 24 * 3600 * 1000);
  const cfg = await config();
  const recent = await db.collection("submissions").where("authorUid", "==", s.authorUid)
    .where("createdAt", ">=", since).count().get();
  if (recent.data().count > cfg.maxSubmissionsPerDay) return reject("too many submissions in one day");
  const user = await db.doc(`users/${s.authorUid}`).get();
  await snap.ref.update({ authorName: user.exists ? (user.data().name || "") : "" });
  await db.doc(`users/${s.authorUid}`).set({ submissions: FieldValue.increment(1) }, { merge: true });
});

// ------------------------------------------------------------------ votes
// Any vote change: recount the votes (idempotent, so retried events can't double-count) and move the
// submission once the score crosses a threshold.
exports.onVoteWritten = onDocumentWritten("submissions/{sid}/votes/{uid}", async (event) => {
  const ref = db.doc(`submissions/${event.params.sid}`);
  const votes = ref.collection("votes");
  const [up, down] = await Promise.all([
    votes.where("value", "==", 1).count().get(), votes.where("value", "==", -1).count().get()]);
  const nUp = up.data().count, nDown = down.data().count, score = nUp - nDown;
  const cfg = await config();
  await db.runTransaction(async (tx) => {
    const sub = await tx.get(ref);
    if (!sub.exists) return;
    const upd = { up: nUp, down: nDown, score };
    if (sub.data().status === "pending") {
      if (score > cfg.verifyAbove) {
        Object.assign(upd, { status: "verified", reason: `${score} net votes`, decidedAt: FieldValue.serverTimestamp() });
      } else if (score < cfg.rejectBelow) {
        Object.assign(upd, { status: "rejected", reason: `voted down (${score})`, decidedAt: FieldValue.serverTimestamp() });
      }
    }
    tx.update(ref, upd);
  });
});

// Pending submissions that don't get enough support in time are rejected.
async function expirePending() {
  const cfg = await config();
  const cutoff = Timestamp.fromMillis(Date.now() - cfg.pendingDays * 24 * 3600 * 1000);
  let n = 0;
  for (;;) {
    const old = await db.collection("submissions").where("status", "==", "pending")
      .where("createdAt", "<", cutoff).limit(400).get();
    if (old.empty) break;
    const batch = db.batch();
    old.docs.forEach((d) => batch.update(d.ref, {
      status: "rejected", reason: `fewer than ${cfg.verifyAbove + 1} net votes in ${cfg.pendingDays} days`,
      decidedAt: FieldValue.serverTimestamp(),
    }));
    await batch.commit();
    n += old.size;
  }
  logger.info(`expired ${n} pending submission(s)`);
  return n;
}
exports.expirePending = onSchedule("every 24 hours", () => expirePending());

// ------------------------------------------------------------------ reports
exports.onReportCreated = onDocumentCreated("reports/{rid}", async (event) => {
  const r = event.data && event.data.data();
  if (!r) return;
  const cfg = await config();
  if (r.kind === "submission") {
    const ref = db.doc(`submissions/${r.targetId}`);
    await db.runTransaction(async (tx) => {
      const s = await tx.get(ref);
      if (!s.exists) return;
      const reports = (s.data().reports || 0) + 1;
      tx.update(ref, { reports, flagged: reports >= cfg.reportsToFlag });
    });
  } else if (r.kind === "user") {
    await db.doc(`users/${r.targetId}`).set({ reports: FieldValue.increment(1) }, { merge: true });
  }
});

// ------------------------------------------------------------------ admin
// Admins are the users listed in the admins collection (added by hand in the Firebase console).
exports.adminAction = onCall(async (req) => {
  const uid = req.auth && req.auth.uid;
  if (!(await isAdmin(uid))) throw new HttpsError("permission-denied", "admins only");
  const { action, reportId, submissionId, userId, note } = req.data || {};
  const now = FieldValue.serverTimestamp();
  const by = { decidedBy: uid, note: String(note || "").slice(0, 500) };
  switch (action) {
    case "verify":
    case "reject":
    case "remove":
    case "reopen": {
      if (!submissionId) throw new HttpsError("invalid-argument", "submissionId needed");
      const status = { verify: "verified", reject: "rejected", remove: "removed", reopen: "pending" }[action];
      await db.doc(`submissions/${submissionId}`).update({ status, reason: `admin: ${action}`, decidedAt: now, flagged: false, ...by });
      break;
    }
    case "ban":
    case "unban":
      if (!userId) throw new HttpsError("invalid-argument", "userId needed");
      await db.doc(`users/${userId}`).set({ banned: action === "ban", bannedAt: now, ...by }, { merge: true });
      if (action === "ban") await getAuth().revokeRefreshTokens(userId).catch(() => {});
      break;
    case "dismiss":
      break;
    default:
      throw new HttpsError("invalid-argument", "unknown action");
  }
  if (reportId) {
    await db.doc(`reports/${reportId}`).update({ status: action === "dismiss" ? "dismissed" : "resolved", resolution: action, resolvedAt: now, ...by });
  }
  return { ok: true };
});

// Admin helper: run the expiry now (normally daily).
exports.adminExpireNow = onCall(async (req) => {
  if (!(await isAdmin(req.auth && req.auth.uid))) throw new HttpsError("permission-denied", "admins only");
  return { expired: await expirePending() };
});

// ------------------------------------------------------------------ Stack Overflow sign-in
// Firebase has no Stack Overflow provider: exchange the Stack Exchange OAuth code here (the client secret
// never leaves the server), read the user's profile, and hand back a Firebase custom token.
exports.stackOverflowSignIn = onCall({ secrets: [SO_CLIENT_SECRET] }, async (req) => {
  const { code, redirectUri } = req.data || {};
  if (!code || !redirectUri) throw new HttpsError("invalid-argument", "code and redirectUri needed");
  let me;
  if (EMULATOR && String(code).startsWith("test:")) {
    // local testing only: "test:<id>:<name>"
    const [, id, name] = String(code).split(":");
    me = { user_id: id, display_name: name || "Test user", profile_image: "", link: "" };
  } else {
    const form = new URLSearchParams({ client_id: SO_CLIENT_ID.value(), client_secret: SO_CLIENT_SECRET.value(), code, redirect_uri: redirectUri });
    const tok = await fetch("https://stackoverflow.com/oauth/access_token/json", { method: "POST", body: form });
    const tj = await tok.json().catch(() => ({}));
    if (!tj.access_token) throw new HttpsError("unauthenticated", "Stack Overflow didn't accept the sign-in");
    const q = new URLSearchParams({ site: "stackoverflow", access_token: tj.access_token, key: SO_KEY.value() });
    const res = await (await fetch(`https://api.stackexchange.com/2.3/me?${q}`)).json();
    me = res.items && res.items[0];
    if (!me) throw new HttpsError("unauthenticated", "couldn't read the Stack Overflow profile");
  }
  const uid = `so:${me.user_id}`;
  const profile = { name: me.display_name, avatar: me.profile_image || "", profileUrl: me.link || "", provider: "stackoverflow" };
  await db.doc(`users/${uid}`).set({ ...profile, createdAt: FieldValue.serverTimestamp() }, { merge: true });
  const token = await getAuth().createCustomToken(uid, { provider: "stackoverflow" });
  return { token, ...profile };
});
