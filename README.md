# NetWarden

NetWarden is a network monitor and firewall for Windows. It shows what every app on your PC sends and receives, and lets you decide what is allowed.

- **Block all and ask.** Every app that tries to connect is blocked until you say yes. A pop-up near the clock asks you. In Beginner mode it asks **per app**; in Pro mode it asks **per address** (with one-click "allow the whole domain / whole app").
- **Block all except allowed apps.** Only the apps in your allowed groups (for example "Work" or "Browsers") can connect. Everything else is silently blocked and listed for you.
- **Block** an app, an address, a domain, or specific ports/protocols.
- **Pause** an app or the whole internet for a while. It's **allowed again automatically**.
- **Limit** upload speed, or how much data an app may use per day or month.
- **Runs in the background.** Once installed, it starts when you sign in, lives in the tray, and keeps enforcing your choices.

**Beginner** opens with a status card (are you protected, how many apps are online, any dangerous sites today) and one-click buttons to pause the internet, start gaming mode, watch an installer or check a link, followed by a searchable list of apps. **Pro** groups its screens into **Monitor**, **Control**, **Protect** and **Settings**, each screen with a one-line explanation.

Switch between the **Beginner** and **Pro** interfaces at the top right of the window. The **Theme** button switches between **Classic 2000**, the default (a Windows 2000 look with grey 3D windows, navy title bars and green-on-black meters), **Classic 2000 dark** (the same look with charcoal windows and light text), and **Modern dark**. The permission pop-up follows the theme too. Apps are shown with their own program icon; apps without one (such as Windows services) get a coloured letter tile.

## Install (recommended)

1. Double-click **`Install NetWarden.bat`** and approve the administrator prompt.
2. Setup does the following:
   - copies NetWarden to `C:\Program Files\NetWarden`;
   - installs Python 3.12 for all users with winget if it's missing (or if it's only installed inside your user folder);
   - installs its dependencies;
   - registers a sign-in task that starts NetWarden in the background with admin rights, with no UAC prompt each time;
   - adds Start-menu and desktop shortcuts and an *Apps & features* entry;
   - starts NetWarden.
3. Look for the **shield icon** near the clock. Right-click it to switch modes, pause the internet, or quit. Click it to open the window.

To **uninstall**, go to Settings → Apps → NetWarden → Uninstall. This restores Windows Firewall's normal settings and removes everything NetWarden added.

## Watchlist: malware, scam and ad sites

NetWarden checks the sites your apps open against public lists of known **malware**, **scam / phishing** and **ad** sites (about 230,000 entries). The lists come from URLhaus (abuse.ch), Feodo Tracker, Emerging Threats, Phishing Army, the malware-filter phishing list, OpenPhish and StevenBlack, and are updated daily.

- **What gets checked:**
  - every DNS lookup, which happens *before* the app connects, so the warning comes first;
  - every address apps connect to;
  - **links you copy** to the clipboard.
- **Stop and ask (on by default):** when an app opens a malware, scam or watchlist site, NetWarden **holds the connection**. A pop-up in the middle of the screen asks **Leave site** or **Continue anyway**, and nothing loads until you answer. Tick *Remember my choice* to block or trust the site for good. The same question appears as a red banner in the window. Browsers usually keep waiting, so *Continue* lets the page load right away; if a page gave up, reload it. This needs NetWarden running as Administrator (the installed copy does).
- **When something matches without stopping:** for ad sites, or with *Stop and ask* turned off, a red warning pop-up names the app, the site and the list it's on, with **Block it** / **Trust** buttons. Everything also shows up in **Pro → Watchlist** and, for the last day, as a card in Beginner mode.
- **Automatic blocking:** you can turn it on per category. Blocked sites go into one firewall rule, *Watchlist blocks*. Ad sites are only listed by default; turn on their warnings or blocking for ad-blocker behaviour.
- **Checked sites:** **Pro → Checked sites** lists every site an app connected to, with the app, the address, how often, and the result of the check. You can filter it, show only listed sites, and block any site from there.
- **Your own entries:** **Pro → Watchlist** lets you check any link, add sites, links, IPs or ranges to **My watchlist**, and **Trust** sites so they're never flagged.
- **No false alarms on big platforms:** Google, GitHub, Dropbox, Discord and similar sites are never flagged as a whole, even though malware is often hosted on them.

## Gaming mode

Keeps online games smooth and uninterrupted. It never turns on by itself. It starts only when:
- **you switch it on** (Beginner card, **Pro → Settings** or the tray menu); it stays on until you switch it off; or
- **a program you chose opens** (**Pro → Settings → Start gaming mode with these programs**, for example `VALORANT.exe`); it ends a minute after that program closes.

While it's on:

- **No pop-ups.** Permission requests, warnings and alerts are held, and a summary appears when you stop playing. Dangerous sites are still blocked, just without asking.
- **Background hogs are paused:** cloud sync and auto-updaters (OneDrive, Dropbox, Google Drive, Edge/Google/Adobe updaters…), editable in **Pro → Settings**. The pause has a safety timer, so it can't get stuck.
- **Anti-cheat mode (off by default):** turn it on in **Pro → Settings → Gaming mode** if a game's anti-cheat objects to NetWarden's packet capture. While you play, dangerous sites are then not held or blocked and data counts pause; your firewall blocks keep working.
- **The game gets priority:** above-normal CPU priority, the high-performance power plan, and its packets marked as gaming traffic (DSCP 46) for routers with gaming/WMM priority. The game is your chosen program, plus any program running from a game library folder (Steam, Epic, Riot, Battle.net, Xbox, EA, Ubisoft, GOG, `Games`). That folder check only picks which programs get priority; it never starts gaming mode.
- **NetWarden waits too:** list downloads, update checks and community sync are postponed.
- **A ping meter** in the banner shows your ping, jitter and packet loss to the internet and to your router, so you can see lag spikes as they happen.

Everything is put back when gaming mode ends, including after a crash.

## Community watchlist

NetWarden users can share what they find. In **Pro → Community**, sign in with **GitHub** or **Stack Overflow**. Then you can:
- **Submit a finding:** a site, IP or range, link, or file fingerprint (SHA-256), with a category (malware, ransomware, phishing, scam, botnet, spyware, adware, tracker) and optional evidence. **Pro → Checked sites** has a *Submit* button too.
- **Vote** on other users' pending submissions: ▲ confirm or ▼ dispute. Each user has one vote per submission and can't vote on their own.
- **Report** a wrong or abusive submission, or a user, to the admins.

How submissions move:
- **Pending** at first, visible to signed-in users.
- **Verified** above **+100 net votes**. The verified list protects every NetWarden user, signed in or not. It's synced into the watchlist every 30 minutes and warns like the other lists; you can turn on automatic blocking.
- **Rejected** below **−100**, or after 30 days without reaching +100.

Signed-in users can **opt in to warnings about pending submissions**. Those only ever warn, never block. In installation mode, new programs are also checked against fingerprints the community has submitted.

The server side is Firebase; see [backend/README.md](backend/README.md) to set up the project, sign-in apps and admins. Until it's configured, the Community tab says so and everything else works as before.

## Installation mode: installing software from an unknown source

Turn on **installation mode** before you run an installer you don't fully trust. You can start it from the Beginner card, **Pro → Install mode** or the tray menu. Run the installer, then click **Installation finished**. While it's on, NetWarden:

- **Blocks new programs from the internet until you allow them.** This covers:
  - programs in the app's new folder;
  - programs the installer runs;
  - "sub-software" it sets to start automatically (services, scheduled tasks, startup entries);
  - programs dropped into Windows folders.

  Blocks stay after you finish. Allow each app, or all of them, once you trust it. The installer itself, and the helpers it unpacks to Temp, can still download unless you also choose to block the installer.
- **Watches every drive for file changes.** Changes outside the app's own folder are listed by folder. The Windows/System32 folders, other programs' folders, startup folders and your personal folders are highlighted.
- **Compares the system with a snapshot taken at the start:**
  - startup entries, scheduled tasks, services and drivers;
  - Microsoft Defender exclusions and real-time protection;
  - root certificates, the hosts file and proxy settings;
  - User Account Control and firewall rules;
  - program hijacks (Image File Execution Options), Winlogon, and WMI persistence.

  Most changes have an **Undo** button: remove the entry, disable the task or service, restore the setting, or remove the certificate.
- **Protects against hidden code:**
  - script tools (PowerShell, mshta, wscript/cscript, certutil, bitsadmin, regsvr32, rundll32…) get no internet during the session;
  - every program started is logged with its command line, and suspicious commands are flagged, such as encoded or hidden PowerShell, download-and-run, adding antivirus exclusions, deleting backups, creating admin accounts or clearing logs;
  - each new program is checked for a valid digital signature and scanned with Microsoft Defender;
  - packed/encrypted contents, Windows system names used outside the Windows folder, hidden files and double extensions (`invoice.pdf.exe`) are flagged.

**Installation report.** When installation mode finishes, NetWarden prepares a document of everything that happened and was flagged. Download it from **Pro → Install mode → Download report**; it's available as a progress report during the session too. It contains:
- an overall risk rating;
- what was flagged for analysis;
- every new program, with its signature, Defender result, warning signs and SHA-256 fingerprint, plus a VirusTotal lookup link (nothing is uploaded);
- system changes, and whether they were undone;
- file changes outside the app's folder;
- every program the installer started, with its full command line.

The HTML version is readable and printable (Print → Save as PDF for a PDF). **Data (JSON)** has the same data for analysis tools. A copy of both is also kept in `data\installmode\reports` (the last 20 sessions).

**Fail-safes**, so installation mode can never cut you off for good:
- **Time limit:** the session finishes by itself after 4 hours (setting `install_max_hours`).
- **Temporary blocks expire on their own:** the script-tool blocks carry an end time, and a Windows scheduled task removes them even if NetWarden crashes or is closed.
- **Crash-loop guard:** if NetWarden stops unexpectedly more than three times while installation mode is on, the session ends instead of resuming, and its temporary blocks and auditing are undone. Leftovers from an old session are cleaned up at every start.
- **Errors end it safely:** if installation mode keeps hitting errors, it ends itself rather than run half-working.
- **NetWarden and critical Windows programs** are never blocked.
- **The site gate:** if its packet handle fails, it closes itself so lookups and connections flow normally. Warnings keep working.
- **Emergency undo:** `cleanup.bat` (also *NetWarden emergency reset* in the Start menu) now also ends installation mode, restores process auditing and deletes its blocks permanently.

The session survives a restart if the installer asks for one. Process tracking uses Windows' process-creation auditing, which NetWarden turns on for the session and restores afterwards. Other programs running at the same time can also appear among the file changes.

## Unusual activity: large transfers, remote access, heavy CPU / disk

NetWarden flags activity in **Pro → Alerts**, with a pop-up and, for the last day, a card in Beginner mode:

- **Large uploads and downloads:** more than 200 MB uploaded or 2 GB downloaded by one app within 10 minutes. You can change both limits.
- **Remote access:** another computer connected to this PC with Remote Desktop, SSH, VNC, file sharing, PowerShell remoting or FTP, or a remote-control app (AnyDesk, TeamViewer, RustDesk…) that is actively sharing the screen.
- **Heavy CPU or disk use:** a program that keeps the processor busy (50% for 2 minutes by default) or reads and writes heavily.

Activity started **from outside the PC** is marked **From outside** and shown in red. That means another computer connected in (for example, someone copying files off this PC over file sharing), or the program was launched in a Remote Desktop session or remotely through WMI, PsExec, WinRM or SSH. Those programs are flagged at half the CPU limit and after 30 seconds. **Ignore app** silences an app you trust.

On Android, NetWarden flags large uploads and downloads per app, and marks transfers by apps that weren't on screen. Android doesn't let apps see other apps' CPU use, or connections made into the phone.

## Android app

`mobile/` holds **NetWarden for Android**, which brings the same watchlist to a phone. It uses a local DNS-only VPN that warns about or blocks listed sites, and it can check links shared to it. To build it, run `mobile\setup-toolchain.ps1` once, then `mobile\build-android.ps1`. The APK appears at `dist\NetWarden-android.apk`. See [mobile/README.md](mobile/README.md).

## Updating

**Installed copy (one click).** NetWarden checks GitHub for a newer version at start-up and twice a day. When there is one, a notice appears in the window: click **Install update**. You can also check yourself under **Pro → Settings → Updates**. The update downloads the new version, runs its installer quietly, and restarts NetWarden. Your rules, groups, settings and usage history are kept. Nothing is installed without your click, and you can turn the automatic check off in the same place. In block-all mode, NetWarden briefly allows only its own connection to GitHub while it checks or downloads.

**Updates are signed.** Every release carries a signed list of fingerprints for its files (`release-manifest.json`, `release.sig`). NetWarden installs an update only if the signature matches the NetWarden release key built into it, and every file matches its fingerprint. Anything unsigned, modified or with extra files is refused, so a tampered download can never run with admin rights. This applies from 2.2.2 on.

**Git clone.** Double-click **`update.bat`**. It runs `git pull` and then offers to install the new version on this PC.

### Publishing a new version (maintainers)

1. Commit your changes as usual.
2. Run **`release.bat`** (or `powershell -File release.ps1 2.2.0 "what changed"`). It bumps `__version__` in `netwarden/__init__.py`, **signs the release** with the key in `%USERPROFILE%\.netwarden\release-signing.key` (`scripts/sign_release.py`), commits, tags `v2.2.0` and pushes to `main`. **Back up that key file:** without it, installed copies won't accept your updates.

   Before releasing, run the live self-test as Administrator: `python -m netwarden.selftest`. It checks the firewall path, the pause behaviour, the site gate, DSCP marking, process events, ping and the power-plan switch on the real PC, without interrupting the internet.
3. Installed copies offer the update within 12 hours, or right away with *Check now*.

The version number lives only in `netwarden/__init__.py`. An update is offered when the number on GitHub's `main` branch is higher than the installed one, so pushing code without bumping it doesn't trigger updates.

## Run without installing

- **`run.bat`**: runs from this folder with a console window. Closing the window stops it.
- **`demo.bat`**: demo mode with simulated apps and traffic. It needs no admin rights and changes nothing on your PC. Demo data is kept separately (`data\demo\`).

Only one NetWarden engine ever runs. If the installed copy is running, `run.bat` just opens its window.

## Emergency undo

**`cleanup.bat`** (also in the install folder) stops NetWarden, switches block-all mode off, puts back Windows Firewall's previous outbound setting, and removes every NetWarden rule and speed limit. It doesn't need Python.

## Safety nets

NetWarden refuses to quietly do things that could cut your PC off:

- **Risky changes need a second "Do it anyway" click.** This covers:
  - blocking or slowing a core Windows component (svchost, System, Defender, Windows Update, SmartScreen…);
  - blocking your router or DNS server;
  - blocking DNS/DHCP ports for all apps;
  - blocking huge address ranges (/8 or wider);
  - throttling the whole PC below 512 kbit/s;
  - a whole-PC data limit that blocks;
  - turning off or editing the "Windows essentials" group;
  - pausing or turning on block-all from a Remote Desktop session.
- **Timed blocks can't become permanent.** Every pause has a Windows task that removes it at the end time, even if NetWarden crashed or was killed.
- **"Block IP / host" asks** whether to block for just that app or all apps, and for 1 hour, 1 day, 1 week, or always. The default is the safest choice. Domain blocks forget addresses the domain hasn't used for 6 hours, so CDN servers shared with other sites don't stay blocked.
- **Block-all only engages once the Windows-essentials allow rules are really in place.** When you turn it off, the normal firewall policy is restored before any allow rule is removed. If restoring fails, the allow rules stay. If NetWarden finds block-all leftovers while its state says "off", it restores normal access.
- **Emergency reset** is in the Start menu ("NetWarden emergency reset"). It needs no Python and works even if NetWarden is broken.

If NetWarden is deleted without uninstalling while block-all was on, run this in an admin terminal to get the internet back:

```
netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound
```

## Protection modes

| Mode | What happens to an app you haven't allowed |
|---|---|
| **Normal** | It connects. Your own blocks, pauses and limits still apply. |
| **Block all: ask me** | It is blocked, and NetWarden asks you. Your answer becomes a firewall rule: allow/block this address, this domain, or the whole app, always or for 1 hour. *Later* asks again in 10 minutes. |
| **Only allowed apps** | It is blocked silently. Only apps in turned-on groups can connect. The attempts are listed in Pro → Permissions, where you can allow them with one click. |

**Groups.** The built-in **Windows essentials** group (Windows services and the kernel: DNS, DHCP, time, updates) and **My allowed apps** group exist from the start. You can create more groups in Pro → Permissions. Turning a group off blocks all of its apps at once.

## How it works

| Feature | Mechanism |
|---|---|
| Block-all | Windows Defender Firewall's **default outbound action is set to Block**, plus an *allow* rule for each app or address you approved. Because this is the firewall itself, it keeps protecting you even when NetWarden is closed or before you sign in. |
| Detecting "app X wants to connect" | NetWarden turns on Windows' *Filtering Platform Connection* failure auditing and subscribes to **Security event 5157** (connection blocked). Each event names the program, its process ID, and the destination address and port. |
| Pop-ups | A small always-on-top window (Tk) in the bottom-right corner. Because it runs in the elevated NetWarden process, other non-admin programs can't click "Allow" for you. |
| Connections, per-app traffic, DNS names | `psutil` and **WinDivert** (`pydivert`) in passive sniff mode. |
| Blocks / pauses | Firewall rules named `NetWarden_*`. Open TCP connections are reset so a block takes effect immediately. *Pause internet* also answers traffic in the kernel (WinDivert): open connections, IPv4 and IPv6, get an immediate reset and DNS lookups an immediate refusal, while DHCP and IPv6 neighbour discovery keep working. Apps see an ordinary disconnect and reconnect by themselves when the pause ends; the DNS cache is flushed at that moment. |
| Upload speed limits | Windows QoS policies. |
| Background / autostart | A Task Scheduler task at sign-in with *Run with highest privileges*. It runs `pythonw -m netwarden --background` (tray icon + pop-ups; log in `data\netwarden.log`). |
| Window | A local page served on `127.0.0.1` and protected by a per-session token. It opens in a chromeless Edge app window. The installed `data` folder (token, rules) is readable by Administrators only. |

## Good to know

- **Block-all stays on while NetWarden is closed.** That's what makes it a real firewall. Apps you haven't allowed can't connect, and nothing can ask you until NetWarden runs again. Switch to *Normal*, or run `cleanup.bat`, to undo it.
- **Apps usually retry by themselves** after you allow them. A browser page may need a refresh.
- **Pro mode asks per address**, and browsers contact many servers. Use *Allow domain* or *Allow app* in the pop-up for apps you trust.
- **Rules that already exist in Windows Firewall still count.** Some programs created their own *allow* rules at install time, and Windows has built-in core-networking rules. Apps covered by those can connect without asking. Check *Windows Defender Firewall → Advanced settings → Outbound rules* if an app connects that you didn't allow.
- **Auditing writes to the Security event log.** While block-all is on, every blocked connection is logged there, so that log fills up faster. NetWarden turns the auditing off again when you return to *Normal*.
- **Other limits:**
  - Upload speed limits apply to **uploads only**.
  - Blocking a domain blocks the IP addresses NetWarden knows for it, which can include shared CDN servers.
  - Some antivirus tools flag WinDivert. If that happens, per-app traffic counting turns off.
  - Timers, schedules and data limits only run while NetWarden is running. Once installed, that's always.

## Files

```
Install NetWarden.bat        installer (-> installer\install.ps1, uninstall.ps1)
run.bat / demo.bat / setup.bat
cleanup.bat / cleanup.ps1    emergency undo
update.bat                   git pull + reinstall (for a git clone)
release.bat / release.ps1    publish a new version (bump, tag, push)
mobile/                      Android app (Flutter + Kotlin DNS filter); tools/ and dist/ are not in git
netwarden/
  __main__.py   start-up, --background, --open launcher, single instance, logging
  engine.py     rules, timers, data caps, block-all policy, firewall/QoS reconcile
  lockdown.py   block-all modes, permission requests, answers, app groups
  agent.py      tray icon + permission pop-ups
  monitor.py    per-app / connection / endpoint statistics
  winapi.py     Windows Firewall, QoS, WinDivert, event-5157 watcher, TCP reset
  threats.py    watchlist: malware / scam / ad lists, matching, warnings, blocking
  community.py  community watchlist client (Firebase REST): sign-in, submit, vote, report, sync
  installmode.py installation mode: new-program blocking, file / system change tracking, hidden-code checks
  gate.py       holds dangerous sites until you choose (WinDivert); watchdog.py: unusual activity
  updater.py    update check + one-click install from GitHub
  icons.py      program icons for the window and pop-ups
  rules.py, dnsparse.py, server.py, sim.py, util.py
  web/          the window (Beginner + Pro)
```
