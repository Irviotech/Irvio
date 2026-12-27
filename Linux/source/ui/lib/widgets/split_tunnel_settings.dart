// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

import 'dart:convert';
import 'dart:typed_data';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';

import '../irvio/generated/irvio/local/v1/control.pb.dart' as wire;
import '../irvio/split_irvio_client.dart';
import '../l10n/irvio_localizations.dart';
import 'panel.dart';

class SplitTunnelSettings extends StatefulWidget {
  const SplitTunnelSettings({super.key, required this.client});
  final SplitIrvioClient? client;

  @override
  State<SplitTunnelSettings> createState() => _SplitTunnelSettingsState();
}

class _SplitTunnelSettingsState extends State<SplitTunnelSettings> {
  wire.SplitTunnelState? _state;
  bool _busy = false;
  bool _error = false;
  String? _filename;
  int _epoch = 0;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(covariant SplitTunnelSettings old) {
    super.didUpdateWidget(old);
    if (!identical(old.client, widget.client)) {
      _epoch++;
      _state = null;
      _filename = null;
      _busy = false;
      _error = false;
      _load();
    }
  }

  Future<void> _load([wire.SplitTunnelPolicy? policy]) async {
    final client = widget.client;
    if (client == null || _busy) return;
    final epoch = _epoch;
    setState(() {
      _busy = true;
      _error = false;
    });
    try {
      final state = await client.splitTunnel(policy);
      if (mounted && epoch == _epoch) setState(() => _state = state);
    } catch (_) {
      if (mounted && epoch == _epoch) setState(() => _error = true);
    } finally {
      if (mounted && epoch == _epoch) setState(() => _busy = false);
    }
  }

  Future<void> _upload() async {
    if (_busy || widget.client == null) return;
    final epoch = _epoch;
    setState(() {
      _busy = true;
      _error = false;
    });
    List<String>? domains;
    String? filename;
    try {
      final file = await openFile(
        acceptedTypeGroups: const [
          XTypeGroup(label: 'Text', extensions: ['txt']),
        ],
      );
      if (file != null) {
        filename = file.name;
        final bytes = BytesBuilder(copy: false);
        await for (final chunk in file.openRead()) {
          if (bytes.length + chunk.length > 1024 * 1024) {
            throw const FormatException('File too large');
          }
          bytes.add(chunk);
        }
        domains = utf8
            .decode(bytes.takeBytes())
            .replaceFirst(RegExp(r'^\uFEFF'), '')
            .split(RegExp(r'\r?\n'))
            .map((line) => line.trim())
            .where((line) => line.isNotEmpty)
            .toSet()
            .toList();
        if (domains.isEmpty ||
            domains.length > 4096 ||
            domains.fold<int>(0, (n, d) => n + utf8.encode(d).length + 4) >
                48 * 1024) {
          throw const FormatException('Invalid domain list');
        }
      }
    } catch (_) {
      if (mounted && epoch == _epoch) setState(() => _error = true);
    } finally {
      if (mounted && epoch == _epoch) setState(() => _busy = false);
    }
    if (domains != null && mounted && epoch == _epoch && !_error) {
      await _load(
        wire.SplitTunnelPolicy(
          enabled: _state?.saved.enabled ?? false,
          domains: domains,
        ),
      );
      if (mounted && epoch == _epoch && !_error) {
        setState(() => _filename = filename);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final enabled = _state?.saved.enabled ?? false;
    final count = _state?.saved.domains.length ?? 0;
    if (widget.client == null)
      return Tooltip(
        message: context.l10n.text('splitUnavailable'),
        child: Row(
          children: [
            Icon(
              Icons.alt_route_rounded,
              color: Theme.of(context).disabledColor,
            ),
            const SizedBox(width: 12),
            Expanded(child: Text(context.l10n.text('splitTitle'))),
            const Switch(value: false, onChanged: null),
          ],
        ),
      );
    return IrvioPanel(
      padding: const EdgeInsets.all(14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                Icons.alt_route_rounded,
                color: Theme.of(context).disabledColor,
              ),
              const SizedBox(width: 14),
              Expanded(child: Text(context.l10n.text('splitTitle'))),
              const SizedBox(width: 12),
              Switch(
                key: const Key('split-tunnel-toggle'),
                value: enabled,
                onChanged:
                    widget.client == null ||
                        _busy ||
                        _state == null ||
                        (!enabled && count == 0)
                    ? null
                    : (value) => _load(
                        wire.SplitTunnelPolicy(
                          enabled: value,
                          domains: _state!.saved.domains,
                        ),
                      ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            context.l10n.text('splitBrief'),
            key: const Key('split-description'),
            style: Theme.of(context).textTheme.bodySmall,
          ),
          const SizedBox(height: 4),
          Padding(
            padding: EdgeInsets.zero,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Tooltip(
                  message: context.l10n.text('splitDescription'),
                  child: TextButton.icon(
                    key: const Key('split-upload-list'),
                    onPressed: widget.client == null || _busy ? null : _upload,
                    icon: const Icon(Icons.upload_file_outlined),
                    label: Text(context.l10n.text('splitUpload')),
                  ),
                ),
                Text(
                  '${_filename == null ? '' : '$_filename • '}${context.l10n.text('splitCount', {'count': count})}',
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                if (widget.client == null)
                  Text(
                    context.l10n.text('splitUnavailable'),
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                if (_state?.pendingNextConnection ?? false)
                  Text(
                    context.l10n.text('splitPending'),
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                if (_error) ...[
                  Text(
                    context.l10n.text('splitError'),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                  TextButton(
                    onPressed: _busy ? null : () => _load(),
                    child: Text(context.l10n.text('splitRetry')),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}
