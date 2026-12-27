// IRVIO Project — SPDX-License-Identifier: AGPL-3.0-only
import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:irvio/screens/deploy_server_screen.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  testWidgets('saved roles offer only applicable management operations', (t) async {
    SharedPreferences.setMockInitialValues({'deploy.managedServers.v1':[
      for(final role in ['server','private']) jsonEncode({'IP':role=='server'?'192.0.2.1':'192.0.2.2','Login':'root','Role':role,'InstallID':'test','Fingerprint':'test'})
    ]});
    await t.pumpWidget(const MaterialApp(home:Scaffold(body:DeployServerScreen())));
    await t.pumpAndSettle();
    expect(find.text('192.0.2.1'), findsOneWidget);
    expect(find.text('192.0.2.2'), findsOneWidget);
    expect(find.text('Global VPN'), findsOneWidget);
    expect(find.text('Private VPN'), findsOneWidget);
    for (final button in ['Deploy bootstrap server for Global VPN', 'Deploy private server for Private VPN']) {
      expect(t.getBottomLeft(find.text(button)).dy,
          lessThan(t.getTopLeft(find.text('YOUR SERVERS')).dy));
    }
    expect(find.text('Remove server'),findsNWidgets(2));
    expect(find.text('Add client'),findsOneWidget);
    expect(find.text('Manage clients'),findsOneWidget);
    await t.tap(find.text('Remove server').first);
    await t.pumpAndSettle();
    expect(find.textContaining('192.0.2.1?'),findsOneWidget);
    await t.tap(find.text('Cancel'));
    await t.pumpAndSettle();
    expect(find.text('Remove server'),findsNWidgets(2));
  });
}
