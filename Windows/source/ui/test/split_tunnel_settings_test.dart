// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:irvio/irvio/generated/irvio/local/v1/control.pb.dart' as wire;
import 'package:irvio/irvio/split_irvio_client.dart';
import 'package:irvio/widgets/split_tunnel_settings.dart';

class _Client implements SplitIrvioClient {
  wire.SplitTunnelPolicy saved = wire.SplitTunnelPolicy(
    domains: ['youtube.com'],
  );
  @override
  Future<wire.SplitTunnelState> splitTunnel([
    wire.SplitTunnelPolicy? policy,
  ]) async {
    saved = policy ?? saved;
    return wire.SplitTunnelState(
      saved: saved,
      pendingNextConnection: policy != null,
    );
  }
}

void main() {
  testWidgets('split description spans the row below the switch', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SizedBox(
            width: 460,
            child: SplitTunnelSettings(client: _Client()),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    final title = tester.getRect(find.text('Split tunneling'));
    final description = tester.getRect(
      find.byKey(const Key('split-description')),
    );
    final toggle = tester.getRect(find.byKey(const Key('split-tunnel-toggle')));
    expect(description.left, lessThan(title.left));
    expect(description.top - title.bottom, greaterThanOrEqualTo(6));
    expect(description.top - toggle.bottom, greaterThanOrEqualTo(6));
    expect(tester.takeException(), isNull);
  });

  testWidgets('split toggle saves for next connection', (tester) async {
    final client = _Client();
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: SplitTunnelSettings(client: client)),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Split tunneling'), findsOneWidget);
    await tester.tap(find.byKey(const Key('split-tunnel-toggle')));
    await tester.pumpAndSettle();
    expect(client.saved.enabled, isTrue);
    expect(client.saved.domains, ['youtube.com']);
    expect(
      find.text('Changes saved for your next connection.'),
      findsOneWidget,
    );
  });
}
