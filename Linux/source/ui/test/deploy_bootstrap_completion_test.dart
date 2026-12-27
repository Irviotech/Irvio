// IRVIO Project — SPDX-License-Identifier: AGPL-3.0-only
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:irvio/screens/deploy_server_screen.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  testWidgets(
    'bootstrap credentials stay on failure and close after retry succeeds',
    (t) async {
      await t.binding.setSurfaceSize(const Size(800, 950));
      addTearDown(() => t.binding.setSurfaceSize(null));
      SharedPreferences.setMockInitialValues({});
      var attempts = 0;
      await t.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: DeployServerScreen(
              fetchBootstrap: () async => 'test bootstrap',
              runHelper: (req) async {
                if (!req.containsKey('Role')) return 'test fingerprint';
                expect(req['Role'], 'server');
                if (++attempts == 1) throw StateError('Deployment failed');
                return 'Global server ready';
              },
            ),
          ),
        ),
      );
      await t.pumpAndSettle();
      final choice = find.text('Deploy bootstrap server for Global VPN');
      final form = find.text('Enter credentials');
      final fields = find.byType(TextField);
      await t.tap(choice);
      await t.pump();
      await t.enterText(fields.at(0), '192.0.2.1');
      await t.enterText(fields.at(1), 'operator');
      Future<void> submit() async {
        await t.enterText(fields.at(2), 'test');
        await t.tap(find.text('Deploy'));
        await t.pumpAndSettle();
        await t.tap(find.text('Verify and install'));
        await t.pumpAndSettle();
      }

      await submit();
      expect(form, findsOneWidget);
      expect(find.text('Deployment failed'), findsOneWidget);
      expect(t.widget<TextField>(fields.at(2)).controller!.text, isEmpty);
      await submit();
      expect(form, findsNothing);
      expect(find.text('Global server ready'), findsOneWidget);
      expect(find.text('192.0.2.1'), findsOneWidget);
      final prefs = await SharedPreferences.getInstance();
      final row = jsonDecode(
        prefs.getStringList('deploy.managedServers.v1')!.single,
      );
      expect(row['Login'], 'operator');
      expect(row.containsKey('Password'), isFalse);

      await t.tap(choice);
      await t.pump();
      expect(form, findsOneWidget);
      expect(t.widget<TextField>(fields.at(0)).controller!.text, isEmpty);
      expect(t.widget<TextField>(fields.at(1)).controller!.text, 'root');
    },
  );
}
