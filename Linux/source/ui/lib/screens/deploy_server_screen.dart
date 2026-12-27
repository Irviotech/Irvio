// IRVIO Project — SPDX-License-Identifier: AGPL-3.0-only
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:shared_preferences/shared_preferences.dart';

import '../irvio/website_bootstrap.dart';
import '../widgets/panel.dart';
import '../widgets/private_peer_selector.dart';
import '../l10n/irvio_localizations.dart';

class DeployServerScreen extends StatefulWidget {
  const DeployServerScreen({
    super.key,
    this.fetchBootstrap = WebsiteBootstrap.fetch,
    this.runHelper,
  });
  final Future<String> Function() fetchBootstrap;
  final Future<String> Function(Map<String, String>)? runHelper;
  @override
  State<DeployServerScreen> createState() => _DeployServerScreenState();
}

class _DeployServerScreenState extends State<DeployServerScreen> {
  final ip = TextEditingController();
  final login = TextEditingController(text: 'root');
  final password = TextEditingController();
  String? role;
  String status = '', invitation = '';
  bool busy = false;
  bool failed = false;
  String tr(String key) => context.l10n.text(key);
  String errorText(Object e) => e is StateError ? e.message : e.toString();
  final servers = <Map<String, String>>[];
  static const registry = 'deploy.managedServers.v1';
  @override
  void initState() {
    super.initState();
    loadServers();
  }

  Future<void> loadServers() async {
    final prefs = await SharedPreferences.getInstance();
    final rows = (prefs.getStringList(registry) ?? [])
        .map((s) => Map<String, String>.from(jsonDecode(s) as Map))
        .toList();
    if (mounted)
      setState(() {
        servers
          ..clear()
          ..addAll(rows);
      });
  }

  Future<void> saveServer(
    Map<String, String> server, {
    bool remove = false,
  }) async {
    final prefs = await SharedPreferences.getInstance();
    final rows = (prefs.getStringList(registry) ?? [])
        .map((s) => Map<String, String>.from(jsonDecode(s) as Map))
        .toList();
    rows.removeWhere((s) => s['IP'] == server['IP']);
    if (!remove) rows.add(server);
    if (!await prefs.setStringList(registry, rows.map(jsonEncode).toList()))
      throw StateError('Could not save server list');
    if (mounted)
      setState(() {
        servers
          ..clear()
          ..addAll(rows);
      });
  }

  Future<bool> confirm(String message) async =>
      await showDialog<bool>(
        context: context,
        builder: (c) => AlertDialog(
          title: Text(tr('Confirm removal')),
          content: Text(message),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(c, false),
              child: Text(tr('Cancel')),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(c, true),
              child: Text(tr('Remove')),
            ),
          ],
        ),
      ) ??
      false;

  Future<void> manage(Map<String, String> server, String action) async {
    if (busy) return;
    setState(() {
      busy = true;
      failed = false;
      status = '';
    });
    String secret = '';
    try {
      if (action == 'delete' &&
          !await confirm(
            context.l10n.text(
              'Uninstall IRVIO and erase its identity and permissions on {ip}? The VPS itself will not be deleted.',
              {'ip': server['IP']!},
            ),
          ))
        return;
      if (!mounted) return;
      final ok = await showDialog<bool>(
        context: context,
        builder: (c) => AlertDialog(
          title: Text('${server["Login"]}@${server["IP"]}'),
          content: TextField(
            obscureText: true,
            autofocus: true,
            autocorrect: false,
            enableSuggestions: false,
            onChanged: (v) => secret = v,
            decoration: InputDecoration(labelText: tr('SSH password')),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(c, false),
              child: Text(tr('Cancel')),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(c, true),
              child: Text(tr('Continue')),
            ),
          ],
        ),
      );
      if (ok != true || !mounted) return;
      Future<String> call(String op, [String peer = '']) =>
          invoke({...server, 'Password': secret, 'Action': op, 'Peer': peer});
      if (action == 'delete') {
        await call(action);
        await saveServer(server, remove: true);
        if (mounted)
          setState(() {
            status = 'IRVIO removed';
            invitation = '';
          });
        return;
      }
      if (action == 'invite') {
        final link = await call(action);
        if (mounted)
          setState(() {
            invitation = link;
            status = '${tr("Invitation ready")} · ${server["IP"]}';
          });
        return;
      }
      var clients = (jsonDecode(await call('members')) as List).cast<Map>();
      if (!mounted) return;
      bool working = false;
      String details = '';
      await showDialog<void>(
        context: context,
        barrierDismissible: false,
        builder: (dialog) => StatefulBuilder(
          builder: (ctx, update) => PopScope(
            canPop: !working,
            child: AlertDialog(
              title: Text('${tr("Private clients")} · ${server["IP"]}'),
              content: SizedBox(
                width: 440,
                child: SingleChildScrollView(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      if (details.isNotEmpty) Text(details),
                      if (clients.isEmpty) Text(tr('No authorized clients')),
                      for (final m in clients)
                        Padding(
                          padding: const EdgeInsets.symmetric(vertical: 4),
                          child: Row(
                            children: [
                              Expanded(
                                child: Tooltip(
                                  message: m['Peer'] as String,
                                  child: Text(
                                    privatePeerLabel(
                                      m['Peer'] as String,
                                      clients.map((c) => c['Peer'] as String),
                                    ),
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: Theme.of(ctx).textTheme.bodyMedium,
                                  ),
                                ),
                              ),
                              const SizedBox(width: 12),
                              OutlinedButton(
                                style: OutlinedButton.styleFrom(
                                  foregroundColor: Theme.of(ctx)
                                      .colorScheme
                                      .error,
                                  side: BorderSide(
                                    color: Theme.of(ctx).colorScheme.error,
                                  ),
                                ),
                                onPressed: working
                                    ? null
                                    : () async {
                                        if (!await confirm(
                                              context.l10n.text(
                                                'Revoke access for {peer}?',
                                                {'peer': m['Peer'] as String},
                                              ),
                                            ) ||
                                            !ctx.mounted)
                                          return;
                                        update(() {
                                          working = true;
                                          details = '';
                                        });
                                        try {
                                          await call(
                                            'revoke',
                                            m['Peer'] as String,
                                          );
                                          clients = (jsonDecode(
                                            await call('members'),
                                          ) as List).cast<Map>();
                                        } catch (e) {
                                          details = tr(errorText(e));
                                        } finally {
                                          if (ctx.mounted)
                                            update(() => working = false);
                                        }
                                      },
                                child: Text(tr('delete')),
                              ),
                            ],
                          ),
                        ),
                    ],
                  ),
                ),
              ),
              actions: [
                TextButton(
                  onPressed: working ? null : () => Navigator.pop(dialog),
                  child: Text(tr('Close')),
                ),
              ],
            ),
          ),
        ),
      );
      if (mounted) setState(() => status = '');
    } catch (e) {
      if (mounted)
        setState(() {
          failed = true;
          status = errorText(e);
        });
    } finally {
      secret = '';
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  void dispose() {
    ip.dispose();
    login.dispose();
    password.dispose();
    super.dispose();
  }

  Future<String> invoke(Map<String, String> request) async {
    final runHelper = widget.runHelper;
    if (runHelper != null) return runHelper(request);
    final directory = File(Platform.resolvedExecutable).parent.path;
    final suffix = Platform.isWindows ? '.exe' : '';
    final p = await Process.start('$directory/irvio-deploy$suffix', []);
    final stderrDone = p.stderr.drain<void>();
    p.stdin.writeln(jsonEncode(request));
    await p.stdin.close();
    var value = '';
    await for (final line
        in p.stdout.transform(utf8.decoder).transform(const LineSplitter())) {
      final e = jsonDecode(line) as Map<String, dynamic>;
      value = e['value'] as String;
      if (mounted && e['stage'] == 'progress') setState(() => status = value);
    }
    await stderrDone;
    if (await p.exitCode != 0)
      throw StateError(value.isEmpty ? 'Deploy helper stopped' : value);
    return value;
  }

  Future<void> copyInvitation() async {
    final link = invitation;
    if (link.isEmpty || busy) return;
    try {
      await Clipboard.setData(ClipboardData(text: link));
    } on PlatformException {
      if (mounted && invitation == link) {
        setState(() {
          failed = true;
          status = 'Could not copy invitation. Please try again.';
        });
      }
      return;
    }
    if (!mounted || invitation != link) return;
    ip.clear();
    login.text = 'root';
    password.clear();
    setState(() {
      role = null;
      status = '';
      invitation = '';
    });
  }

  Future<void> deploy() async {
    final host = InternetAddress.tryParse(ip.text.trim());
    if (host == null || password.text.isEmpty || login.text.isEmpty) {
      setState(() {
        failed = true;
        status = 'Enter a literal IP address, login and password.';
      });
      return;
    }
    setState(() {
      busy = true;
      failed = false;
      status = 'Checking SSH host key…';
      invitation = '';
    });
    try {
      final req = {'IP': host.address, 'Login': login.text.trim()};
      final fingerprint = await invoke(req);
      final prefs = await SharedPreferences.getInstance();
      final key = 'deploy.hostkey.${host.address}';
      final known = prefs.getString(key);
      if (known != null && known != fingerprint)
        throw StateError('SSH host key changed. Installation refused.');
      if (!mounted) return;
      final approved = await showDialog<bool>(
        context: context,
        builder: (c) => AlertDialog(
          title: Text(tr('Confirm server')),
          content: SelectableText(
            '${host.address}\n$fingerprint\n\n${tr("Verify this fingerprint in the provider console. Install on a clean server only.")}',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(c, false),
              child: Text(tr('Cancel')),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(c, true),
              child: Text(tr('Verify and install')),
            ),
          ],
        ),
      );
      if (approved != true) {
        if (mounted) setState(() => status = 'Cancelled');
        return;
      }
      await prefs.setString(key, fingerprint);
      final bootstrap = await widget.fetchBootstrap();
      if (!mounted) return;
      final random = Random.secure();
      final id = List.generate(
        16,
        (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
      ).join();
      final server = {
        ...req,
        'Fingerprint': fingerprint,
        'Role': role!,
        'InstallID': id,
      };
      req.addAll({
        ...server,
        'Password': password.text,
        'Bootstrap': bootstrap,
      });
      password.clear();
      final result = await invoke(req);
      await saveServer(server);
      if (!mounted) return;
      setState(() {
        if (server['Role'] == 'private') {
          status = 'Private sharing is ready';
          invitation = result;
        } else {
          status = result;
          role = null;
          ip.clear();
          login.text = 'root';
        }
      });
    } catch (e) {
      if (mounted)
        setState(() {
          failed = true;
          status = errorText(e);
        });
    } finally {
      if (mounted) {
        password.clear();
        setState(() => busy = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) => ListView(
    padding: const EdgeInsets.fromLTRB(24, 4, 24, 24),
    children: [
      Text(tr('Deploy SRV'), style: Theme.of(context).textTheme.headlineSmall),
      const SizedBox(height: 16),
      Text(
        tr('Install IRVIO on a clean Ubuntu 24.04 or 26.04 server (amd64).'),
      ),
      const SizedBox(height: 12),
      for (final entry in {
        'server': 'Deploy bootstrap server for Global VPN',
        'private': 'Deploy private server for Private VPN',
      }.entries)
        Padding(
          padding: const EdgeInsets.only(bottom: 8),
          child: FilledButton.tonalIcon(
            style: _blueAction,
            onPressed: busy
                ? null
                : () => setState(() {
                    role = entry.key;
                    status = '';
                    invitation = '';
                  }),
            icon: Icon(
              role == entry.key ? Icons.check_circle : Icons.dns_outlined,
            ),
            label: Text(tr(entry.value), textAlign: TextAlign.center),
          ),
        ),
      if (role != null)
        IrvioPanel(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                tr('Enter credentials'),
                style: Theme.of(context).textTheme.titleMedium,
              ),
              const SizedBox(height: 8),
              TextField(
                controller: ip,
                enabled: !busy,
                decoration: InputDecoration(labelText: tr('Server IP')),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: login,
                enabled: !busy,
                decoration: InputDecoration(labelText: tr('Login')),
              ),
              const SizedBox(height: 8),
              TextField(
                controller: password,
                enabled: !busy,
                obscureText: true,
                enableSuggestions: false,
                autocorrect: false,
                decoration: InputDecoration(labelText: tr('Password')),
              ),
              const SizedBox(height: 16),
              FilledButton.tonal(
                style: _blueAction,
                onPressed: busy ? null : deploy,
                child: Text(tr('Deploy'), textAlign: TextAlign.center),
              ),
            ],
          ),
        ),
      if (status.isNotEmpty)
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 12),
          child: Row(
            children: [
              Icon(
                failed
                    ? Icons.error_outline
                    : busy
                    ? Icons.hourglass_top
                    : Icons.info_outline,
                size: 18,
                color: failed ? Theme.of(context).colorScheme.error : null,
              ),
              const SizedBox(width: 8),
              Expanded(child: Text(tr(status))),
            ],
          ),
        ),
      if (invitation.isNotEmpty)
        IrvioPanel(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SelectableText(invitation, maxLines: 3),
              const SizedBox(height: 12),
              FilledButton.tonal(
                style: _blueAction,
                onPressed: copyInvitation,
                child: Text(
                  tr('Copy private invitation'),
                  textAlign: TextAlign.center,
                ),
              ),
            ],
          ),
        ),
      if (servers.isNotEmpty) ...[
        const SizedBox(height: 16),
        Text(
          tr('YOUR SERVERS'),
          style: Theme.of(context).textTheme.labelMedium,
        ),
        const SizedBox(height: 8),
        IrvioPanel(
          child: Column(
            children: [
              for (var i = 0; i < servers.length; i++) ...[
                if (i > 0) const Divider(height: 32),
                _serverRow(servers[i]),
              ],
            ],
          ),
        ),
      ],
    ],
  );

  ButtonStyle get _blueAction => FilledButton.styleFrom(
    alignment: Alignment.center,
    backgroundColor: Theme.of(context).colorScheme.primary
        .withValues(alpha: .18),
    foregroundColor: Theme.of(context).brightness == Brightness.dark
        ? Theme.of(context).colorScheme.secondary
        : Theme.of(context).colorScheme.primary,
  );

  Widget _serverRow(Map<String, String> server) {
    final theme = Theme.of(context);
    final private = server['Role'] == 'private';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(
              private ? Icons.lock_outline : Icons.public,
              color: theme.colorScheme.primary,
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(server['IP']!, style: theme.textTheme.titleMedium),
                  Text(
                    private ? 'Private VPN' : 'Global VPN',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            if (private)
              FilledButton.tonalIcon(
                style: _blueAction,
                onPressed: busy ? null : () => manage(server, 'invite'),
                icon: const Icon(Icons.person_add_outlined, size: 18),
                label: Text(tr('Add client')),
              ),
            if (private)
              FilledButton.tonalIcon(
                style: _blueAction,
                onPressed: busy ? null : () => manage(server, 'members'),
                icon: const Icon(Icons.people_outline, size: 18),
                label: Text(tr('Manage clients')),
              ),
            OutlinedButton(
              onPressed: busy ? null : () => manage(server, 'delete'),
              style: OutlinedButton.styleFrom(
                foregroundColor: theme.colorScheme.error,
                side: BorderSide(color: theme.colorScheme.error),
              ),
              child: Text(tr('Remove server'), textAlign: TextAlign.center),
            ),
          ],
        ),
      ],
    );
  }
}
