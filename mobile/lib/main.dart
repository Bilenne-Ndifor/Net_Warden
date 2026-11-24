// NetWarden for Android: warns about (or blocks) malware, scam and ad sites on the phone.
// The filtering itself runs natively (DnsVpnService.kt); this file is the UI.
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

const _ch = MethodChannel('netwarden');

void main() => runApp(const NetWardenApp());

const kBg = Color(0xFF0B0F14);
const kPanel = Color(0xFF111821);
const kLine = Color(0xFF1F2B38);
const kBlue = Color(0xFF38BDF8);
const kOk = Color(0xFF34D399);
const kBad = Color(0xFFF87171);
const kWarn = Color(0xFFFBBF24);
const kMuted = Color(0xFF8A99AB);

class NetWardenApp extends StatelessWidget {
  const NetWardenApp({super.key});

  @override
  Widget build(BuildContext context) {
    final scheme = ColorScheme.fromSeed(seedColor: kBlue, brightness: Brightness.dark)
        .copyWith(surface: kBg, primary: kBlue, error: kBad);
    return MaterialApp(
      title: 'NetWarden',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorScheme: scheme,
        scaffoldBackgroundColor: kBg,
        cardTheme: const CardThemeData(color: kPanel, margin: EdgeInsets.symmetric(vertical: 6)),
        appBarTheme: const AppBarTheme(backgroundColor: kBg, elevation: 0),
        navigationBarTheme: const NavigationBarThemeData(backgroundColor: kPanel),
      ),
      home: const Home(),
    );
  }
}

// ---------------------------------------------------------------------------- helpers
const catColor = {'malware': kBad, 'scam': kWarn, 'ads': kMuted, 'custom': kBlue, 'activity': kWarn};

String ago(num? ms) {
  if (ms == null || ms == 0) return 'never';
  final s = (DateTime.now().millisecondsSinceEpoch - ms) / 1000;
  if (s < 60) return 'just now';
  if (s < 3600) return '${(s / 60).round()} min ago';
  if (s < 86400) return '${(s / 3600).round()} h ago';
  return '${(s / 86400).round()} days ago';
}

String fmtInt(num n) {
  final s = n.toInt().toString();
  final b = StringBuffer();
  for (var i = 0; i < s.length; i++) {
    if (i > 0 && (s.length - i) % 3 == 0) b.write(',');
    b.write(s[i]);
  }
  return b.toString();
}

Widget chip(String text, Color c) => Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(border: Border.all(color: c.withValues(alpha: .6)), borderRadius: BorderRadius.circular(99)),
      child: Text(text, style: TextStyle(color: c, fontSize: 11.5, fontWeight: FontWeight.w600)),
    );

// ---------------------------------------------------------------------------- home shell
class Home extends StatefulWidget {
  const Home({super.key});
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> with WidgetsBindingObserver {
  Map<String, dynamic> st = {};
  int tab = 0;
  Timer? timer;
  final checkCtl = TextEditingController();
  Map<String, dynamic>? checkResult;
  bool busy = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _ch.invokeMethod('load').then((_) => refresh());
    refresh();
    takeShared();
    timer = Timer.periodic(const Duration(seconds: 2), (_) => refresh());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    timer?.cancel();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState s) {
    if (s == AppLifecycleState.resumed) {
      refresh();
      takeShared();
    }
  }

  Future<void> refresh() async {
    try {
      final r = await _ch.invokeMapMethod<String, dynamic>('status');
      if (mounted && r != null) setState(() => st = r);
    } catch (_) {}
    if (tab == 2) loadChecked();
  }

  Future<void> takeShared() async {
    final t = await _ch.invokeMethod<String>('takeShared');
    if (t != null && t.trim().isNotEmpty && mounted) {
      checkCtl.text = t.trim();
      setState(() => tab = kCheckTab);
      check();
    }
  }

  Future<T?> call<T>(String m, [Map<String, dynamic>? args, String? ok]) async {
    try {
      final r = await _ch.invokeMethod<T>(m, args);
      if (ok != null) snack(ok);
      refresh();
      return r;
    } on PlatformException catch (e) {
      snack(e.message ?? 'Failed', err: true);
      return null;
    }
  }

  void snack(String m, {bool err = false}) {
    if (!mounted) return;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(m), backgroundColor: err ? const Color(0xFF5C1A1E) : null));
  }

  Future<void> check() async {
    final q = checkCtl.text.trim();
    if (q.isEmpty) return;
    setState(() => busy = true);
    final r = await call<Map>('check', {'value': q});
    setState(() {
      busy = false;
      checkResult = r == null ? null : Map<String, dynamic>.from(r);
    });
  }

  bool get running => st['running'] == true;

  static const kCheckTab = 5;

  @override
  Widget build(BuildContext context) {
    final pages = [homePage(), warningsPage(), sitesPage(), appsPage(), protectionPage(), checkPage()];
    final today = (st['hits'] as List? ?? []).where((h) =>
        DateTime.now().millisecondsSinceEpoch - (h['t'] as num) < 86400000).length;
    return Scaffold(
      appBar: AppBar(
        leading: tab == kCheckTab ? IconButton(icon: const Icon(Icons.arrow_back), onPressed: () => setState(() => tab = 0)) : null,
        title: const Row(children: [
          Icon(Icons.shield_outlined, color: kBlue),
          SizedBox(width: 8),
          Text('NetWarden', style: TextStyle(fontWeight: FontWeight.w700)),
        ]),
        actions: [
          IconButton(icon: const Icon(Icons.travel_explore), tooltip: 'Check a link', onPressed: () => setState(() => tab = kCheckTab)),
        ],
      ),
      body: SafeArea(child: RefreshIndicator(onRefresh: refresh, child: pages[tab])),
      bottomNavigationBar: NavigationBar(
        selectedIndex: tab == kCheckTab ? 0 : tab,
        onDestinationSelected: (i) {
          setState(() => tab = i);
          if (i == 2) loadChecked();
          if (i == 3 && apps.isEmpty) loadApps();
        },
        destinations: [
          const NavigationDestination(icon: Icon(Icons.shield_outlined), selectedIcon: Icon(Icons.shield), label: 'Home'),
          NavigationDestination(
              icon: Badge(isLabelVisible: today > 0, label: Text('$today'), child: const Icon(Icons.warning_amber_outlined)),
              label: 'Warnings'),
          const NavigationDestination(icon: Icon(Icons.public), label: 'Sites'),
          const NavigationDestination(icon: Icon(Icons.apps), label: 'Apps'),
          const NavigationDestination(icon: Icon(Icons.tune), label: 'Protection'),
        ],
      ),
    );
  }

  // -------------------------------------------------------------------------- Sites: every lookup and the app that made it
  List<Map<String, dynamic>> checkedRows = [];
  String siteFilter = '';
  bool onlyListed = false;

  Future<void> loadChecked() async {
    try {
      final r = await _ch.invokeListMethod<Map>('checked');
      if (mounted && r != null) setState(() => checkedRows = r.map((e) => Map<String, dynamic>.from(e)).toList());
    } catch (_) {}
  }

  Widget sitesPage() {
    final q = siteFilter.toLowerCase();
    final rows = checkedRows.where((r) =>
        (!onlyListed || r['result'] != 'clean') &&
        (q.isEmpty || '${r['site']} ${r['app']}'.toLowerCase().contains(q))).toList();
    final blockedSites = (st['blockedSites'] as List? ?? []);
    final blockedApps = (st['blockedApps'] as List? ?? []);
    Color resColor(String r) => r == 'clean' ? kOk : (catColor[r] ?? kBad);
    return ListView(padding: const EdgeInsets.all(16), children: [
      const Text('Sites checked on this phone', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
      const SizedBox(height: 4),
      Text(running ? 'Every site an app looked up, with the app and the result. Tap one to block it.' : 'Turn on protection to see which apps open which sites.',
          style: const TextStyle(color: kMuted)),
      const SizedBox(height: 10),
      TextField(
        decoration: const InputDecoration(hintText: 'Filter by site or app', prefixIcon: Icon(Icons.search), border: OutlineInputBorder(), isDense: true),
        onChanged: (v) => setState(() => siteFilter = v),
      ),
      SwitchListTile(contentPadding: EdgeInsets.zero, dense: true, value: onlyListed, onChanged: (v) => setState(() => onlyListed = v),
          title: const Text('Only sites on a list')),
      if (rows.isEmpty) const Padding(padding: EdgeInsets.only(top: 40), child: Center(child: Text('Nothing yet.', style: TextStyle(color: kMuted)))),
      ...rows.take(400).map((r) {
        final res = '${r['result']}';
        final blocked = blockedSites.contains(r['entry']) || res == 'blocked' || (r['pkg'] != null && blockedApps.contains(r['pkg']));
        return Card(
          child: ListTile(
            dense: true,
            title: Text('${r['site']}', style: const TextStyle(fontWeight: FontWeight.w600)),
            subtitle: Text('${r['app'] ?? 'Unknown app'} · ${ago(r['t'])} · ${r['count']}×', style: const TextStyle(color: kMuted)),
            trailing: chip(blocked && res == 'clean' ? 'Blocked' : '${r['result_name']}', blocked ? kBad : resColor(res)),
            onTap: () => siteActions(r),
          ),
        );
      }),
    ]);
  }

  void siteActions(Map<String, dynamic> r) {
    showModalBottomSheet(
      context: context,
      backgroundColor: kPanel,
      builder: (_) => SafeArea(
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          ListTile(title: Text('${r['site']}', style: const TextStyle(fontWeight: FontWeight.w700)), subtitle: Text('Opened by ${r['app'] ?? 'an unknown app'}')),
          ListTile(
            leading: const Icon(Icons.block, color: kBad),
            title: const Text('Block this site for every app'),
            onTap: () { Navigator.pop(context); call('block', {'value': r['entry'] ?? r['site']}, 'Site blocked').then((_) => loadChecked()); },
          ),
          if (r['pkg'] != null)
            ListTile(
              leading: const Icon(Icons.phonelink_erase, color: kBad),
              title: Text('Block ${r['app']} from the internet'),
              onTap: () { Navigator.pop(context); setAppBlocked('${r['pkg']}', true, '${r['app']}'); },
            ),
          ListTile(
            leading: const Icon(Icons.verified_outlined),
            title: const Text('Trust this site'),
            onTap: () { Navigator.pop(context); call('trust', {'value': r['entry'] ?? r['site']}, 'Trusted'); },
          ),
        ]),
      ),
    );
  }

  // -------------------------------------------------------------------------- Apps: block an app's internet access
  List<Map<String, dynamic>> apps = [];
  bool appsLoading = false;
  bool showSystem = false;
  String appFilter = '';

  Future<void> loadApps() async {
    setState(() => appsLoading = true);
    try {
      final r = await _ch.invokeListMethod<Map>('apps');
      if (mounted && r != null) setState(() => apps = r.map((e) => Map<String, dynamic>.from(e)).toList());
    } catch (_) {}
    if (mounted) setState(() => appsLoading = false);
  }

  Future<void> setAppBlocked(String pkg, bool blocked, String label) async {
    await call('setAppBlocked', {'pkg': pkg, 'blocked': blocked}, blocked ? '$label is blocked from the internet' : '$label can use the internet again');
    for (final a in apps) {
      if (a['pkg'] == pkg) a['blocked'] = blocked;
    }
    if (mounted) setState(() {});
  }

  Widget appsPage() {
    final blockedNow = (st['blockedApps'] as List? ?? []);
    final q = appFilter.toLowerCase();
    final list = apps.where((a) => (showSystem || a['system'] != true || blockedNow.contains(a['pkg'])) &&
        (q.isEmpty || '${a['label']} ${a['pkg']}'.toLowerCase().contains(q))).toList();
    return ListView(padding: const EdgeInsets.all(16), children: [
      const Text('Block apps from the internet', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
      const SizedBox(height: 4),
      const Text('A blocked app can\'t look up any site, so it can\'t connect. Apps that use fixed IP addresses or their own '
          'secure DNS may still get through; block their IPs under Protection.', style: TextStyle(color: kMuted)),
      if (!running)
        const Card(color: Color(0xFF2A2210), child: ListTile(leading: Icon(Icons.info_outline, color: kWarn), title: Text('Turn on protection for blocks to work'))),
      const SizedBox(height: 10),
      TextField(
        decoration: const InputDecoration(hintText: 'Search apps', prefixIcon: Icon(Icons.search), border: OutlineInputBorder(), isDense: true),
        onChanged: (v) => setState(() => appFilter = v),
      ),
      SwitchListTile(contentPadding: EdgeInsets.zero, dense: true, value: showSystem, onChanged: (v) => setState(() => showSystem = v),
          title: const Text('Show system apps')),
      if (appsLoading && apps.isEmpty) const Padding(padding: EdgeInsets.all(40), child: Center(child: CircularProgressIndicator())),
      ...list.map((a) {
        final blocked = blockedNow.contains(a['pkg']);
        final icon = a['icon'];
        return Card(
          child: SwitchListTile(
            secondary: icon is Uint8List && icon.isNotEmpty ? Image.memory(icon, width: 36, height: 36, gaplessPlayback: true) : const Icon(Icons.android, size: 36),
            title: Text('${a['label']}'),
            subtitle: Text(blocked ? 'Blocked from the internet' : 'Allowed', style: TextStyle(color: blocked ? kBad : kMuted)),
            value: !blocked,
            activeThumbColor: kOk,
            onChanged: (allowed) => setAppBlocked('${a['pkg']}', !allowed, '${a['label']}'),
          ),
        );
      }),
    ]);
  }

  // -------------------------------------------------------------------------- Home
  Widget holdCard(Map<String, dynamic> h) => Card(
        color: const Color(0xFF2B1113),
        shape: RoundedRectangleBorder(side: const BorderSide(color: kBad), borderRadius: BorderRadius.circular(12)),
        child: Padding(
          padding: const EdgeInsets.all(14),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            const Row(children: [
              Icon(Icons.block, color: kBad),
              SizedBox(width: 8),
              Text('Dangerous site stopped', style: TextStyle(fontWeight: FontWeight.w700, fontSize: 16)),
            ]),
            const SizedBox(height: 8),
            Text('${h['app'] ?? 'An app'} is trying to open', style: const TextStyle(color: kMuted)),
            Text('${h['what']}', style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 16)),
            const SizedBox(height: 4),
            Text(
                h['category'] == 'custom'
                    ? 'It\'s on your watchlist. Nothing loads until you choose.'
                    : 'Listed as ${(h['category_name'] ?? '').toString().toLowerCase()} by ${h['source']}. Nothing loads until you choose.',
                style: const TextStyle(color: kMuted)),
            const SizedBox(height: 10),
            Wrap(spacing: 8, runSpacing: 6, children: [
              FilledButton(
                  onPressed: () => call('decide', {'id': h['id'], 'action': 'leave', 'remember': false}, 'Left the site'),
                  child: const Text('Leave site')),
              OutlinedButton(
                  onPressed: () => call('decide', {'id': h['id'], 'action': 'continue', 'remember': false}, 'Continuing'),
                  child: const Text('Continue anyway', style: TextStyle(color: kBad))),
              TextButton(
                  onPressed: () => call('decide', {'id': h['id'], 'action': 'continue', 'remember': true}, 'Trusted'),
                  child: const Text('Always trust')),
            ]),
          ]),
        ),
      );

  Widget homePage() {
    final hits = (st['hits'] as List? ?? []).take(3).toList();
    final pending = (st['pending'] as List? ?? []).map((h) => Map<String, dynamic>.from(h)).toList();
    return ListView(padding: const EdgeInsets.all(16), children: [
      ...pending.map(holdCard),
      Card(
        child: Padding(
          padding: const EdgeInsets.all(20),
          child: Column(children: [
            Icon(running ? Icons.verified_user : Icons.gpp_maybe_outlined, size: 64, color: running ? kOk : kMuted),
            const SizedBox(height: 10),
            Text(running ? 'Protection is on' : 'Protection is off',
                style: const TextStyle(fontSize: 22, fontWeight: FontWeight.w700)),
            const SizedBox(height: 6),
            Text(
              running
                  ? 'Every site an app opens is checked against ${fmtInt(st['domains'] ?? 0)} known malware, scam and ad sites.'
                  : 'Turn it on to be warned before apps open known malware and scam sites.',
              textAlign: TextAlign.center,
              style: const TextStyle(color: kMuted),
            ),
            const SizedBox(height: 16),
            SizedBox(
              width: double.infinity,
              child: FilledButton.icon(
                style: FilledButton.styleFrom(
                    backgroundColor: running ? const Color(0xFF3A1416) : kBlue,
                    foregroundColor: running ? const Color(0xFFFFD4D4) : kBg,
                    padding: const EdgeInsets.symmetric(vertical: 14)),
                onPressed: () => call(running ? 'stop' : 'start'),
                icon: Icon(running ? Icons.power_settings_new : Icons.shield),
                label: Text(running ? 'Turn off' : 'Turn on protection', style: const TextStyle(fontSize: 16)),
              ),
            ),
          ]),
        ),
      ),
      if (st['notifications'] == false)
        Card(
          color: const Color(0xFF2A2210),
          child: ListTile(
            leading: const Icon(Icons.notifications_off_outlined, color: kWarn),
            title: const Text('Notifications are off'),
            subtitle: const Text('NetWarden warns you with notifications. Allow them when you turn protection on.'),
            onTap: () => call('start'),
          ),
        ),
      Row(children: [
        stat('Checked', st['checked'] ?? 0, kBlue),
        stat('Warnings', st['warned'] ?? 0, kWarn),
        stat('Blocked', st['blocked'] ?? 0, kBad),
      ]),
      const SizedBox(height: 8),
      if (hits.isNotEmpty) ...[
        const Padding(padding: EdgeInsets.fromLTRB(4, 8, 4, 4), child: Text('Latest warnings', style: TextStyle(color: kMuted))),
        ...hits.map((h) => hitTile(Map<String, dynamic>.from(h))),
        TextButton(onPressed: () => setState(() => tab = 1), child: const Text('See all warnings')),
      ],
      const Card(
        child: Padding(
          padding: EdgeInsets.all(16),
          child: Text(
            'How it works: NetWarden runs a local VPN that only carries DNS (the step where an app looks up a '
            'site name). Listed sites raise a warning, or are blocked if you choose so under Protection. Your '
            'browsing itself never passes through NetWarden and nothing is sent to us.\n\n'
            'Tip: share a link to NetWarden (Share > NetWarden) to check it before you open it.',
            style: TextStyle(color: kMuted, height: 1.4),
          ),
        ),
      ),
    ]);
  }

  Widget stat(String label, num v, Color c) => Expanded(
        child: Card(
          child: Padding(
            padding: const EdgeInsets.symmetric(vertical: 14, horizontal: 10),
            child: Column(children: [
              Text(fmtInt(v), style: TextStyle(fontSize: 22, fontWeight: FontWeight.w700, color: c)),
              const SizedBox(height: 2),
              Text(label, style: const TextStyle(color: kMuted, fontSize: 12)),
            ]),
          ),
        ),
      );

  Widget hitTile(Map<String, dynamic> h) {
    final blocked = h['blocked'] == true || (st['blockedSites'] as List? ?? []).contains(h['entry']);
    final c = catColor[h['category']] ?? kBad;
    return Card(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(14, 12, 8, 8),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Row(children: [
            Expanded(child: Text(h['what'] ?? '', style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 15))),
            chip(h['category_name'] ?? '', c),
          ]),
          const SizedBox(height: 4),
          Text(
              h['kind'] == 'activity'
                  ? '${ago(h['t'])} · ${h['source']}'
                  : '${h['app'] ?? 'An app'} · ${ago(h['t'])} · ${h['source']}'
                      '${h['pending'] == true ? ' · waiting for you' : h['decision'] == 'continue' ? ' · you continued' : h['decision'] == 'leave' ? ' · you left' : ''}',
              style: const TextStyle(color: kMuted, fontSize: 12.5)),
          if (h['kind'] != 'activity' && h['pending'] != true) Row(mainAxisAlignment: MainAxisAlignment.end, children: [
            if (blocked)
              const Padding(padding: EdgeInsets.all(8), child: Text('Blocked', style: TextStyle(color: kBad)))
            else
              TextButton(onPressed: () => call('block', {'value': h['entry']}, 'Blocked'), child: const Text('Block', style: TextStyle(color: kBad))),
            TextButton(onPressed: () => call('trust', {'value': h['entry']}, 'Trusted'), child: const Text('Trust')),
          ]),
        ]),
      ),
    );
  }

  // -------------------------------------------------------------------------- Warnings
  Widget warningsPage() {
    final hits = (st['hits'] as List? ?? []).map((h) => Map<String, dynamic>.from(h)).toList();
    return ListView(padding: const EdgeInsets.all(16), children: [
      Row(children: [
        const Expanded(child: Text('Dangerous sites opened on this phone', style: TextStyle(color: kMuted))),
        if (hits.isNotEmpty) TextButton(onPressed: () => call('clearHits'), child: const Text('Clear')),
      ]),
      if (hits.isEmpty)
        const Padding(
          padding: EdgeInsets.only(top: 60),
          child: Column(children: [
            Icon(Icons.verified_outlined, size: 56, color: kOk),
            SizedBox(height: 10),
            Text('No warnings', style: TextStyle(fontSize: 18)),
            SizedBox(height: 4),
            Text('Nothing on the watchlist has been opened.', style: TextStyle(color: kMuted)),
          ]),
        ),
      ...hits.map(hitTile),
    ]);
  }

  // -------------------------------------------------------------------------- Check
  Widget checkPage() {
    final r = checkResult;
    return ListView(padding: const EdgeInsets.all(16), children: [
      const Text('Check a link before you open it', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
      const SizedBox(height: 4),
      const Text('Paste a link or site name, or share a link to NetWarden from any app.', style: TextStyle(color: kMuted)),
      const SizedBox(height: 14),
      TextField(
        controller: checkCtl,
        keyboardType: TextInputType.url,
        decoration: InputDecoration(
          hintText: 'https://example.com/login',
          border: const OutlineInputBorder(),
          suffixIcon: IconButton(
            icon: const Icon(Icons.content_paste),
            tooltip: 'Paste',
            onPressed: () async {
              final d = await Clipboard.getData(Clipboard.kTextPlain);
              if (d?.text != null) {
                checkCtl.text = d!.text!.trim();
                check();
              }
            },
          ),
        ),
        onSubmitted: (_) => check(),
      ),
      const SizedBox(height: 10),
      FilledButton(onPressed: busy ? null : check, child: Text(busy ? 'Checking…' : 'Check')),
      const SizedBox(height: 16),
      if (r != null) resultCard(r),
    ]);
  }

  Widget resultCard(Map<String, dynamic> r) {
    final listed = r['listed'] == true;
    final host = (r['host'] ?? r['query'] ?? '').toString();
    return Card(
      color: listed ? const Color(0xFF2B1113) : const Color(0xFF0F2A23),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Row(children: [
            Icon(listed ? Icons.dangerous_outlined : Icons.check_circle_outline, color: listed ? kBad : kOk, size: 30),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                listed ? 'Dangerous: don\'t open it' : (r['trusted'] == true ? 'You trust this site' : 'Not on any list'),
                style: const TextStyle(fontSize: 18, fontWeight: FontWeight.w700),
              ),
            ),
          ]),
          const SizedBox(height: 8),
          Text(host, style: const TextStyle(fontWeight: FontWeight.w600)),
          const SizedBox(height: 4),
          Text(
            listed
                ? 'Listed as ${(r['category_name'] ?? '').toString().toLowerCase()} by ${r['source']}.'
                : 'That doesn\'t prove it\'s safe, only that it isn\'t a known malware, scam or ad site.',
            style: const TextStyle(color: kMuted),
          ),
          const SizedBox(height: 8),
          Wrap(spacing: 8, children: [
            if (listed) FilledButton.tonal(onPressed: () => call('block', {'value': r['entry']}, 'Blocked on this phone'), child: const Text('Block it')),
            if (!listed) OutlinedButton(onPressed: () => call('addCustom', {'value': host}, 'Added to your watchlist'), child: const Text('Add to my watchlist')),
            if (listed) OutlinedButton(onPressed: () => call('trust', {'value': r['entry']}, 'Trusted'), child: const Text('Trust')),
          ]),
        ]),
      ),
    );
  }

  // -------------------------------------------------------------------------- Protection
  final addCtl = TextEditingController();
  final ipCtl = TextEditingController();

  Widget protectionPage() {
    final modes = Map<String, dynamic>.from(st['modes'] ?? {});
    final cats = Map<String, dynamic>.from(st['categories'] ?? {});
    final feeds = (st['feeds'] as List? ?? []).map((f) => Map<String, dynamic>.from(f)).toList();
    Widget section(String t) => Padding(padding: const EdgeInsets.fromLTRB(4, 18, 4, 6), child: Text(t, style: const TextStyle(color: kMuted, fontWeight: FontWeight.w600)));
    Widget removable(List items, String method, String label) => Card(
          child: Column(children: [
            if (items.isEmpty) const ListTile(title: Text('None yet', style: TextStyle(color: kMuted))),
            ...items.map((x) => ListTile(
                  dense: true,
                  title: Text('$x'),
                  trailing: TextButton(onPressed: () => call(method, {'value': '$x'}), child: Text(label)),
                )),
          ]),
        );
    Widget opt(String key, String title, String sub) => Card(
          child: SwitchListTile(
            value: st[key] != false,
            onChanged: (v) => call('setOption', {'key': key, 'value': v}),
            title: Text(title),
            subtitle: Text(sub, style: const TextStyle(color: kMuted)),
          ),
        );
    Widget limit(String key, String label, List<int> choices) => ListTile(
          dense: true,
          title: Text(label),
          trailing: DropdownButton<int>(
            value: choices.contains(st[key]) ? st[key] as int : choices.first,
            items: choices.map((c) => DropdownMenuItem(value: c, child: Text(c >= 1024 ? '${c ~/ 1024} GB' : '$c MB'))).toList(),
            onChanged: (v) => call('setOption', {'key': key, 'value': v}),
          ),
        );
    return ListView(padding: const EdgeInsets.all(16), children: [
      opt('askFirst', 'Stop and ask before a dangerous site opens',
          'The site is held until you choose Leave or Continue (malware, scam and your watchlist).'),
      section('Large data transfers'),
      opt('watchTransfers', 'Flag large uploads and downloads',
          'Warns when an app moves a lot of data in 15 minutes, especially when it wasn\'t open on screen.'),
      if (st['usageAccess'] == false)
        Card(
          color: const Color(0xFF2A2210),
          child: ListTile(
            leading: const Icon(Icons.lock_open, color: kWarn),
            title: const Text('Grant usage access'),
            subtitle: const Text('Android only shows data use per app to apps with Usage access. Tap, find NetWarden and allow it.'),
            onTap: () => call('openUsageAccess'),
          ),
        ),
      Card(
        child: Column(children: [
          limit('uploadMb', 'Upload limit (15 min)', [25, 50, 100, 250, 500]),
          limit('downloadMb', 'Download limit (15 min)', [250, 500, 1024, 2048, 5120]),
        ]),
      ),
      section('What to do when an app opens a listed site'),
      ...cats.entries.map((e) => Card(
            child: Padding(
              padding: const EdgeInsets.fromLTRB(14, 10, 14, 12),
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Row(children: [
                  Container(width: 10, height: 10, decoration: BoxDecoration(color: catColor[e.key], shape: BoxShape.circle)),
                  const SizedBox(width: 8),
                  Text('${e.value}', style: const TextStyle(fontWeight: FontWeight.w600)),
                ]),
                const SizedBox(height: 8),
                SizedBox(
                  width: double.infinity,
                  child: SegmentedButton<int>(
                    segments: const [
                      ButtonSegment(value: 0, label: Text('Off')),
                      ButtonSegment(value: 1, label: Text('Warn')),
                      ButtonSegment(value: 2, label: Text('Block')),
                    ],
                    selected: {(modes[e.key] ?? 1) as int},
                    onSelectionChanged: (s) => call('setMode', {'category': e.key, 'mode': s.first}),
                  ),
                ),
              ]),
            ),
          )),
      section('Lists'),
      Card(
        child: Column(children: [
          ...feeds.map((f) => ListTile(
                dense: true,
                title: Text('${f['name']}'),
                subtitle: Text(f['error'] != null ? 'Error: ${f['error']}' : '${fmtInt(f['count'] ?? 0)} entries · updated ${ago(f['updated'])}',
                    style: TextStyle(color: f['error'] != null ? kWarn : kMuted)),
                trailing: chip('${cats[f['category']] ?? f['category']}', catColor[f['category']] ?? kMuted),
              )),
          Padding(
            padding: const EdgeInsets.all(12),
            child: SizedBox(
              width: double.infinity,
              child: OutlinedButton.icon(
                onPressed: st['updating'] == true ? null : () => call('update', null, 'Lists updated'),
                icon: const Icon(Icons.refresh),
                label: Text(st['updating'] == true ? 'Updating…' : 'Update lists now'),
              ),
            ),
          ),
        ]),
      ),
      const Padding(
        padding: EdgeInsets.symmetric(horizontal: 4),
        child: Text('Lists update once a day. Big platforms (Google, GitHub, Dropbox, Discord…) are never flagged as a whole.',
            style: TextStyle(color: kMuted, fontSize: 12)),
      ),
      section('My watchlist'),
      Row(children: [
        Expanded(
          child: TextField(
            controller: addCtl,
            decoration: const InputDecoration(hintText: 'Add a site, e.g. example.com', border: OutlineInputBorder(), isDense: true),
          ),
        ),
        const SizedBox(width: 8),
        FilledButton(
          onPressed: () async {
            final v = addCtl.text.trim();
            if (v.isEmpty) return;
            if (await call('addCustom', {'value': v}, 'Added') != null) addCtl.clear();
          },
          child: const Text('Add'),
        ),
      ]),
      const SizedBox(height: 6),
      removable(st['custom'] as List? ?? [], 'removeCustom', 'Remove'),
      section('Blocked sites'),
      removable(st['blockedSites'] as List? ?? [], 'unblock', 'Unblock'),
      section('Blocked IP addresses'),
      const Padding(
        padding: EdgeInsets.fromLTRB(4, 0, 4, 8),
        child: Text('Every app is cut off from these addresses (an IP like 203.0.113.7 or a range like 203.0.113.0/24).',
            style: TextStyle(color: kMuted, fontSize: 12)),
      ),
      Row(children: [
        Expanded(
          child: TextField(
            controller: ipCtl,
            keyboardType: TextInputType.url,
            decoration: const InputDecoration(hintText: 'IP address or range', border: OutlineInputBorder(), isDense: true),
          ),
        ),
        const SizedBox(width: 8),
        FilledButton(
          onPressed: () async {
            final v = ipCtl.text.trim();
            if (v.isEmpty) return;
            if (await call('blockIp', {'value': v}, 'Blocked $v') != null) ipCtl.clear();
          },
          child: const Text('Block'),
        ),
      ]),
      const SizedBox(height: 6),
      removable(st['blockedIps'] as List? ?? [], 'unblockIp', 'Unblock'),
      section('Trusted sites (never flagged)'),
      removable(st['trusted'] as List? ?? [], 'untrust', 'Remove'),
      const SizedBox(height: 24),
    ]);
  }
}
