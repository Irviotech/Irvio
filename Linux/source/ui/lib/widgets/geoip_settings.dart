// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

import 'dart:async';

import 'package:flutter/material.dart';

import '../irvio/geoip_irvio_client.dart';
import '../irvio/generated/irvio/local/v1/control.pb.dart' as wire;
import '../l10n/irvio_localizations.dart';
import 'panel.dart';

class GeoIPSettings extends StatefulWidget {
  const GeoIPSettings({super.key, required this.client});
  final GeoIPIrvioClient? client;
  @override
  State<GeoIPSettings> createState() => _GeoIPSettingsState();
}

class _GeoIPSettingsState extends State<GeoIPSettings> {
  Timer? _timer;
  wire.GeoIPUpdateState? _state;
  bool _busy = false;
  bool _failed = false;
  int _epoch = 0;
  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(covariant GeoIPSettings old) {
    super.didUpdateWidget(old);
    if (!identical(old.client, widget.client)) {
      _epoch++;
      _timer?.cancel();
      _state = null;
      _busy = false;
      _failed = false;
      _load();
    }
  }

  Future<void> _load({bool start = false}) async {
    final client = widget.client;
    if (client == null || _busy) return;
    final epoch = _epoch;
    _timer?.cancel();
    setState(() {
      _busy = true;
      _failed = false;
    });
    try {
      final state = await client.geoIPUpdate(start: start);
      if (!mounted || epoch != _epoch) return;
      setState(() => _state = state);
      if (state.running) _timer = Timer(const Duration(seconds: 1), _load);
    } catch (_) {
      if (mounted && epoch == _epoch) {
        setState(() {
          _failed = true;
          _state = null;
        });
      }
    } finally {
      if (mounted && epoch == _epoch) setState(() => _busy = false);
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    _epoch++;
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l10n;
    final running = _state?.running ?? false;
    final error = _failed || (_state?.error.isNotEmpty ?? false);
    return IrvioPanel(
      padding: const EdgeInsets.all(14),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.public_rounded),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  l.text('geoipTitle'),
                  style: Theme.of(context).textTheme.titleSmall,
                ),
                const SizedBox(height: 6),
                Text(
                  l.text('geoipDescription'),
                  style: Theme.of(context).textTheme.bodySmall,
                ),
                const SizedBox(height: 12),
                FilledButton.tonal(
                  key: const Key('geoip-update'),
                  onPressed: widget.client == null || _busy || running
                      ? null
                      : () => _load(start: true),
                  child: Text(
                    l.text(running || _busy ? 'geoipUpdating' : 'geoipUpdate'),
                  ),
                ),
                if (running)
                  const Padding(
                    padding: EdgeInsets.only(top: 8),
                    child: LinearProgressIndicator(),
                  ),
                if (widget.client == null ||
                    error ||
                    (_state?.completed ?? false))
                  Padding(
                    padding: const EdgeInsets.only(top: 8),
                    child: Text(
                      l.text(
                        widget.client == null
                            ? 'geoipUnavailable'
                            : error
                            ? 'geoipError'
                            : 'geoipDone',
                      ),
                      style: TextStyle(
                        color: error
                            ? Theme.of(context).colorScheme.error
                            : null,
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
