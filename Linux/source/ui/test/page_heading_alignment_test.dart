import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:irvio/app/irvio_app.dart';
import 'package:irvio/app/irvio_app_controller.dart';
import 'package:irvio/screens/about_screen.dart';
import 'package:irvio/screens/diagnostics_screen.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'fake_irvio_client.dart';

void main() {
  testWidgets('About and Diagnostics start on the Global VPN heading grid', (
    t,
  ) async {
    SharedPreferences.setMockInitialValues({});
    final app = IrvioAppController(() async => FakeIrvioClient());
    await app.start();
    await t.pumpWidget(IrvioApp(controller: app));
    for (final size in [const Size(620, 682), const Size(900, 800)]) {
      await t.binding.setSurfaceSize(size);
      app.selectPage(IrvioPage.home);
      await t.pump();
      await t.pump(const Duration(milliseconds: 300));
      final origin = t.getTopLeft(find.byKey(const Key('global-vpn-title')));
      for (final (page, screen, title) in [
        (IrvioPage.about, AboutScreen, 'About'),
        (IrvioPage.diagnostics, DiagnosticsScreen, 'Diagnostics'),
      ]) {
        app.selectPage(page);
        await t.pump();
        await t.pump(const Duration(milliseconds: 300));
        final heading = find.descendant(
          of: find.byType(screen),
          matching: find.text(title),
        );
        expect(t.getTopLeft(heading), origin);
      }
    }
    await t.pumpWidget(const SizedBox());
    app.dispose();
    await t.binding.setSurfaceSize(null);
  });
}
