// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:irvio/app/irvio_app_controller.dart';
import 'package:irvio/irvio/website_bootstrap.dart';
import 'package:irvio/models/irvio_models.dart';
import 'package:irvio/screens/home_screen.dart';
import 'package:irvio/widgets/bootstrap_discovery.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'fake_irvio_client.dart';

const empty = IrvioBootstrapState(
  phase: IrvioBootstrapPhase.empty,
  configuredCount: 0,
  currentlyReachableCount: 0,
);
const ready = IrvioBootstrapState(
  phase: IrvioBootstrapPhase.ready,
  configuredCount: 3,
  currentlyReachableCount: 1,
);

void main() {
  setUp(() => SharedPreferences.setMockInitialValues({}));

  test(
    'only the named bootstrap field is used; ambiguous/oversize input fails',
    () {
      expect(
        WebsiteBootstrap.extract(
          '<textarea class="bootstrap-code" id="bootstrap-link">\n irvio-bootstrap:v1:AQID-_ \n</textarea>',
        ),
        'irvio-bootstrap:v1:AQID-_',
      );
      for (final page in [
        'irvio-bootstrap:v1:AQID',
        '<textarea id="other">irvio-bootstrap:v1:AQID</textarea>',
        '<textarea id="bootstrap-link">irvio-private:v1:AQID</textarea>',
        '<textarea id="bootstrap-link">irvio-bootstrap:v1:<script></textarea>',
        '<textarea id="bootstrap-link">irvio-bootstrap:v1:AQID</textarea>' * 2,
        'a' * (WebsiteBootstrap.maxPageBytes + 1),
      ]) {
        expect(() => WebsiteBootstrap.extract(page), throwsFormatException);
      }
      expect(WebsiteBootstrap.endpoint.scheme, 'https');
      expect(WebsiteBootstrap.endpoint.host, 'irvio.net');
    },
  );

  Future<void> show(WidgetTester tester, IrvioAppController app) async {
    await app.start();
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: AnimatedBuilder(
            animation: app,
            builder: (_, _) => HomeScreen(controller: app),
          ),
        ),
      ),
    );
    await tester.pump();
  }

  testWidgets(
    'each stage stays at least one second, then Global VPN; no CONNECT',
    (tester) async {
      final client = FakeIrvioClient(
        bootstrapState: empty,
        importedBootstrapState: ready,
      );
      var fetches = 0;
      final app = IrvioAppController(
        () async => client,
        websiteBootstrap: () async {
          fetches++;
          return 'irvio-bootstrap:v1:test';
        },
      );
      await show(tester, app);
      expect(find.text('Detecting…'), findsOneWidget);
      await tester.pump(const Duration(milliseconds: 500));
      expect(app.bootstrapDiscovery, BootstrapDiscoveryPhase.detecting);
      await tester.pump(const Duration(milliseconds: 600));
      await tester.pump();
      expect(find.text('Processing…'), findsOneWidget);
      await tester.pump(const Duration(milliseconds: 500));
      expect(app.bootstrapDiscovery, BootstrapDiscoveryPhase.processing);
      await tester.pump(const Duration(milliseconds: 600));
      await tester.pump();
      expect(find.text('Finish!'), findsOneWidget);
      await tester.pump(const Duration(milliseconds: 500));
      expect(app.bootstrapDiscovery, BootstrapDiscoveryPhase.finished);
      await tester.pump(const Duration(milliseconds: 600));
      await tester.pump();
      expect(find.byKey(const Key('bootstrap-discovery')), findsNothing);
      expect(find.text('Choose a country'), findsOneWidget);
      expect(client.bootstrapImportCalls, 1);
      expect(client.connectCalls, 0);
      await tester.runAsync(app.reconnectNow);
      expect(fetches, 1);
      app.dispose();
      await tester.pumpWidget(const SizedBox());
    },
  );

  for (final failure in ['website', 'invalid', 'unavailable']) {
    testWidgets('$failure falls back to manual import, never Finish', (
      tester,
    ) async {
      final client = FakeIrvioClient(
        bootstrapState: empty,
        importedBootstrapState: ready,
        bootstrapImportError: failure == 'invalid'
            ? const IrvioApiException(
                IrvioErrorCode.invalidArgument,
                'Invalid bundle',
              )
            : null,
        availableCountries: IrvioAvailableCountries(
          status: failure == 'unavailable'
              ? IrvioAvailableCountriesStatus.unavailable
              : IrvioAvailableCountriesStatus.ready,
          countryCodes: const ['DE'],
          generatedAt: null,
        ),
      );
      final app = IrvioAppController(
        () async => client,
        websiteBootstrap: () async {
          if (failure == 'website') throw const FormatException('offline');
          return 'irvio-bootstrap:v1:test';
        },
      );
      await show(tester, app);
      for (var i = 0; i < 4; i++) {
        await tester.pump(const Duration(milliseconds: 1100));
      }
      expect(find.byKey(const Key('bootstrap-onboarding')), findsOneWidget);
      expect(find.byKey(const Key('bootstrap-code')), findsOneWidget);
      expect(find.text('Finish!'), findsNothing);
      expect(client.connectCalls, 0);
      app.dispose();
      await tester.pumpWidget(const SizedBox());
    });
  }

  testWidgets('saved bootstrap skips website', (tester) async {
    var calls = 0;
    final app = IrvioAppController(
      () async => FakeIrvioClient(),
      websiteBootstrap: () async {
        calls++;
        return 'irvio-bootstrap:v1:test';
      },
    );
    await show(tester, app);
    expect(calls, 0);
    expect(find.byKey(const Key('bootstrap-discovery')), findsNothing);
    app.dispose();
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('website deadline returns manual entry without importing', (
    tester,
  ) async {
    final gate = Completer<String>();
    final client = FakeIrvioClient(bootstrapState: empty);
    final app = IrvioAppController(
      () async => client,
      websiteBootstrap: () => gate.future,
    );
    await show(tester, app);
    await tester.pump(const Duration(seconds: 13));
    await tester.pump(const Duration(seconds: 1));
    expect(app.bootstrapDiscovery, BootstrapDiscoveryPhase.manual);
    expect(client.bootstrapImportCalls, 0);
    gate.complete('irvio-bootstrap:v1:late');
    await tester.pump();
    expect(client.bootstrapImportCalls, 0);
    app.dispose();
    await tester.pumpWidget(const SizedBox());
  });

  test('deletion fences old download; fresh profile redetects', () async {
    final first = FakeIrvioClient(bootstrapState: empty);
    final next = FakeIrvioClient(
      bootstrapState: empty,
      importedBootstrapState: ready,
    );
    final gate = Completer<String>();
    var calls = 0;
    var current = first;
    final app = IrvioAppController(
      () async => current,
      bootstrapStageDuration: const Duration(milliseconds: 10),
      websiteBootstrap: () {
        calls++;
        return calls == 1
            ? gate.future
            : Future.value('irvio-bootstrap:v1:new');
      },
    );
    addTearDown(app.dispose);
    await app.start();
    await app.deleteProfile();
    current = next;
    await app.reconnectNow();
    gate.complete('irvio-bootstrap:v1:old');
    for (var i = 0; i < 100 && app.bootstrapDiscoveryActive; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(first.bootstrapImportCalls, 0);
    expect(next.bootstrapImportCalls, 1);
    expect(calls, 2);
    expect(app.bootstrapDiscovery, BootstrapDiscoveryPhase.none);
  });

  testWidgets('discovery fits narrow window and supports reduced motion', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: MediaQuery(
          data: const MediaQueryData(disableAnimations: true),
          child: const Scaffold(
            body: SizedBox(
              width: 280,
              height: 430,
              child: BootstrapDiscovery(
                phase: BootstrapDiscoveryPhase.processing,
              ),
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });
}
