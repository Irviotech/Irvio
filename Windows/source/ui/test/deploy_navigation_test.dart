// IRVIO Project — SPDX-License-Identifier: AGPL-3.0-only
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:irvio/app/irvio_app.dart';
import 'package:irvio/app/irvio_app_controller.dart';
import 'package:irvio/models/irvio_models.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'fake_irvio_client.dart';

void main() {
  testWidgets('Deploy keeps role and last status after visiting Settings', (t) async {
    await t.binding.setSurfaceSize(const Size(800, 900));
    addTearDown(() => t.binding.setSurfaceSize(null));
    SharedPreferences.setMockInitialValues({});
    final app = IrvioAppController(() async => FakeIrvioClient(currentStatus: const IrvioStatus.disconnected()));
    await app.start();
    await t.pumpWidget(IrvioApp(controller: app));
    app.selectPage(IrvioPage.deploy);
    await t.pumpAndSettle();
    await t.tap(find.text('Deploy private server for Private VPN'));
    await t.pump();
    await t.tap(find.text('Deploy'));
    await t.pump();
    const message = 'Enter a literal IP address, login and password.';
    expect(find.text(message), findsOneWidget);
    app.selectPage(IrvioPage.settings);
    await t.pumpAndSettle();
    expect(find.text(message), findsNothing);
    app.selectPage(IrvioPage.deploy);
    await t.pumpAndSettle();
    expect(find.text(message), findsOneWidget);
    expect(find.text('Enter credentials'), findsOneWidget);
    app.dispose();
  });
}
