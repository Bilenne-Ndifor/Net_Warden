# NetWarden for Android

Warns you, or blocks the site, when an app on your phone opens a known **malware**, **scam / phishing** or **ad** site. It uses the same public lists as NetWarden on the PC.

## Install on a phone

1. Copy `dist\NetWarden-android.apk` to the phone and open it. Android asks you to allow installing apps from that source (Files, Chrome, …) once.
2. Open NetWarden and tap **Turn on protection**. Accept the VPN request and allow notifications.

With USB debugging on, you can install it from the PC instead:

```
tools\android-sdk\platform-tools\adb install -r dist\NetWarden-android.apk
```

To keep protection on after a restart, go to Android **Settings → Network & internet → VPN → NetWarden** and turn on **Always-on VPN**.

## What it does

- **Watches lookups.** It runs a local VPN that carries **only DNS**, the step where an app looks up a site name. Your browsing and app traffic never go through it.
- **Answers lookups.** Listed names get a **warning notification** with *Block it* / *Trust* buttons, or a "no such site" answer if that category is set to **Block**. Other lookups are answered by Cloudflare (1.1.1.1), with Google (8.8.8.8) as a fallback.
- **Stop and ask (on by default):** a malware, scam or watchlist site is **held**, because NetWarden doesn't answer the lookup yet. An alert opens a **Leave site / Continue anyway** dialog over whatever you're doing, and nothing loads until you choose. Android shows the dialog full screen where it's allowed (Settings → Apps → NetWarden → *Full-screen notifications*), and otherwise as a heads-up notification with the same two buttons. *Continue* sends the waiting app its answer; *Leave* tells it the site doesn't exist.
- **Large transfers:** an app that uploads more than 50 MB or downloads more than 500 MB within 15 minutes is flagged, and marked when the app wasn't open on screen. You can change the limits. This needs **Usage access** (the app shows a button to grant it).
- **Sites tab:** every site looked up on the phone, the app that looked it up, and the result of the check (*Not listed*, malware, scam…). Tap a site to block it for every app, block the app that opened it, or trust the site.
- **Apps tab: block an app from the internet.** A blocked app gets "no such site" for every lookup, so it can't connect. NetWarden shortens how long Android caches answers (30 s), so a blocked app can't reuse another app's answer. Apps that connect to fixed IP addresses or use their own secure DNS can still get through; block those IPs.
- **Block IP addresses:** Protection → *Blocked IP addresses* takes single IPs or ranges (IPv4 and IPv6). Traffic to them is routed into NetWarden's tunnel and dropped, for every app.
- **Settings per category:** Off / Warn / Block for malware, scam, ads and your own watchlist. The defaults are: warn for malware, scam and your watchlist; ads off.
- **Shows which app opened the site** (Android 10 and later).
- **Checks links before you open them.** Share a link to *NetWarden*, select text and choose *Check link*, or paste it in the *Check link* tab.
- **Updates its lists once a day:** URLhaus (abuse.ch), Phishing Army, the malware-filter phishing list, OpenPhish, and StevenBlack (ads).

## Limits

- If **Private DNS** is set to a specific provider (Settings → Network → Private DNS), Android sends lookups there directly and NetWarden sees nothing. Use *Automatic* or *Off*.
- Browsers that use their own **secure DNS** (DNS over HTTPS) can bypass it. In Chrome, set *Settings → Privacy → Use secure DNS* to off or *With your current service provider*.
- Only one VPN can run at a time on Android.

## Build it yourself

```
powershell -ExecutionPolicy Bypass -File mobile\setup-toolchain.ps1   # once: Flutter, JDK 17, Android SDK + NDK into tools\
powershell -ExecutionPolicy Bypass -File mobile\build-android.ps1     # -> dist\NetWarden-android.apk
```

The toolchain (about 6 GB) lives in `tools\` and the APK in `dist\`. Neither is committed to git.

Code layout:
- `lib/main.dart`: the screens.
- `android/app/src/main/kotlin/.../DnsVpnService.kt`: the DNS filter.
- `Watchlist.kt`: the lists and matching.
- `Packets.kt`: DNS/IP packet handling, unit-tested in `android/app/src/test`.

The release APK is signed with the debug key, which is fine for installing yourself. Publishing on Google Play needs your own signing key.
