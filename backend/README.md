# NetWarden community backend (Firebase)

This is the server side of the **community watchlist**. Users sign in with GitHub or Stack Overflow, submit dangerous sites, IPs, links and file fingerprints, vote on each other's submissions, and report bad submissions or users to admins.

| Part | What it does |
|---|---|
| `firestore.rules` | Security rules. Clients can only create things: their profile, *pending* submissions, their own vote, reports. Banned users can do nothing. |
| `functions/index.js` | Cloud Functions with admin rights: they count votes, move submissions to verified or rejected, apply the daily submission limit, expire old pending submissions, count reports, run admin actions, and handle Stack Overflow sign-in. |
| `functions/normalize.js` | Normalizes submitted values. The desktop app does the same, so duplicates merge. |
| `firestore.indexes.json` | Indexes for the lists. |
| `test/test_community_emulator.py` | End-to-end test of the desktop client with these rules and functions, run on the local emulators. |

The desktop app talks to Firebase through `netwarden/community.py` (plain REST). If the backend changes later, only that file and this folder change.

## How a submission moves

1. **Pending:** a signed-in user submits a site, IP or range, link, or file fingerprint with a category. The document ID comes from the normalized value, so submitting the same thing twice says "already submitted: vote on it instead".
2. **Voting:** signed-in users vote ▲ (confirm, +1) or ▼ (dispute, −1). There's one vote per user, you can change it, and you can't vote on your own submission. The `onVoteWritten` function recounts the votes every time. The count can't be faked: clients can't write scores.
3. **Verified:** the submission moves here when its net score is **above `verifyAbove`** (default 100). Verified entries are readable without an account and are synced into every NetWarden's watchlist.
4. **Rejected:** the submission moves here when its net score is **below `rejectBelow`** (default −100), or when it is still pending after **`pendingDays`** days (default 30; the `expirePending` function runs daily).
5. **Reports:** reporting a submission or a user goes to the admins. A submission with `reportsToFlag` reports (default 10) is marked *under review*, and stops causing warnings until an admin decides.

All thresholds live in the Firestore document `config/community`: `verifyAbove`, `rejectBelow`, `pendingDays`, `reportsToFlag`, `maxSubmissionsPerDay`. Change them there; no redeploy is needed.

## Setting it up (one time)

You need a Google account. Cloud Functions require Firebase's **Blaze (pay-as-you-go)** plan; its free monthly allowance covers a small community.

This PC already has Node in `tools\node` and the Firebase CLI in `tools\firebase-cli`; on another PC, install Node 22 and run `npm i -g firebase-tools`. In the examples below, `firebase` means `tools\firebase-cli\node_modules\.bin\firebase.cmd`, run with `tools\node` on PATH.

1. **Create the Firebase project.** In https://console.firebase.google.com, add a project, then upgrade it to Blaze.
   - *Build → Firestore Database → Create database* (production mode; pick a region near your users).
   - *Build → Authentication → Get started.*
   - *Project settings → General → Your apps → Add app → Web.* Copy `apiKey` and `projectId` into `netwarden/community_config.json`. These values are public; security comes from the rules.
2. **GitHub sign-in.**
   - At https://github.com/settings/developers → *New OAuth App*, use any homepage (for example the NetWarden repository) and the authorization callback URL `https://<projectId>.firebaseapp.com/__/auth/handler`.
   - Tick **Enable Device Flow**. NetWarden uses it: the user types a short code on github.com, so no secret ships with the app.
   - In Firebase: *Authentication → Sign-in method → GitHub*. Paste the app's client ID and client secret.
   - Put the client ID in `community_config.json` as `githubClientId`.
3. **Stack Overflow sign-in** (optional).
   - Register at https://stackapps.com/apps/oauth/register with **OAuth Domain** `localhost`. NetWarden's window receives the sign-in at `http://localhost:<port>/api/community/so_callback`.
   - Put the client ID and key in `functions/.env` (`SO_CLIENT_ID`, `SO_KEY`) and in `community_config.json` (`stackOverflowClientId`).
   - Store the client secret on the server only: `firebase functions:secrets:set SO_CLIENT_SECRET`.
4. **Deploy** (in this folder):
   ```
   firebase use --add            (choose your project; updates .firebaserc)
   firebase deploy --only firestore,functions
   ```
5. **Make yourself an admin.** Sign in once from NetWarden. Then in the console, *Firestore → Start collection* `admins` with a document whose ID is your user ID (shown in *Authentication → Users*). Admins see **Admin: reports** in NetWarden's Community tab and can verify, reject or remove submissions and ban or unban users.
6. **Ship it.** Rebuild or reinstall NetWarden with the filled-in `community_config.json`. Users can also drop their own copy into `data\community_config.json`.

## Testing locally (no Google account needed)

```
cd backend
firebase emulators:start --project demo-netwarden --only auth,firestore,functions
python backend\test\test_community_emulator.py        (from the repository root, in a second window)
```

The emulators need Java (the JDK in `tools\` works) and Node 22 (in `tools\node`). The test covers:
- sign-in through GitHub (Firebase IdP) and Stack Overflow (function + custom token);
- submitting and duplicate merging;
- the rules refusing faked scores, self-votes, votes in someone else's name and votes after a decision;
- voting up to verified and down to rejected;
- reports, admin bans, and expiry;
- syncing into the watchlist;
- the app and the server normalizing values the same way.
