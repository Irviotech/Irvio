// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:irvio/irvio/geoip_irvio_client.dart';
import 'package:irvio/irvio/generated/irvio/local/v1/control.pb.dart' as wire;
import 'package:irvio/l10n/irvio_localizations.dart';
import 'package:irvio/widgets/geoip_settings.dart';

class _Client implements GeoIPIrvioClient {
  bool started = false;
  bool fail = false;
  @override
  bool get supportsGeoIPUpdate => true;
  @override
  Future<wire.GeoIPUpdateState> geoIPUpdate({bool start = false}) async {
    if (fail) throw StateError('unavailable');
    if (start) {
      started = true;
      return wire.GeoIPUpdateState(running: true);
    }
    return wire.GeoIPUpdateState(completed: started);
  }
}

Widget app(GeoIPIrvioClient? client) => MaterialApp(
  localizationsDelegates: const [IrvioLocalizations.delegate],
  home: Scaffold(body: GeoIPSettings(client: client)),
);

void main() {
  testWidgets('GeoIP update polls completion and keeps the action visible', (
    tester,
  ) async {
    final client = _Client();
    await tester.pumpWidget(app(client));
    await tester.pump();
    await tester.tap(find.byKey(const Key('geoip-update')));
    await tester.pump();
    expect(client.started, true);
    expect(find.text('Updating…'), findsOneWidget);
    await tester.pump(const Duration(seconds: 1));
    await tester.pump();
    expect(find.text('Database updated. One backup retained.'), findsOneWidget);
  });
  testWidgets('GeoIP update unavailable with old daemon', (tester) async {
    await tester.pumpWidget(app(null));
    expect(
      tester
          .widget<FilledButton>(find.byKey(const Key('geoip-update')))
          .onPressed,
      isNull,
    );
  });
  testWidgets('GeoIP failure allows retry', (tester) async {
    final client = _Client()..fail = true;
    await tester.pumpWidget(app(client));
    await tester.pump();
    expect(find.textContaining('Update failed.'), findsOneWidget);
    expect(
      tester
          .widget<FilledButton>(find.byKey(const Key('geoip-update')))
          .onPressed,
      isNotNull,
    );
  });
}
