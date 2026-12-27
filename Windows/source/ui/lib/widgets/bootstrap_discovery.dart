// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

import 'package:flutter/material.dart';

import '../irvio/website_bootstrap.dart';
import '../l10n/irvio_localizations.dart';
import '../theme/irvio_theme.dart';
import 'irvio_logo.dart';

class BootstrapDiscovery extends StatefulWidget {
  const BootstrapDiscovery({super.key, required this.phase});
  final BootstrapDiscoveryPhase phase;

  @override
  State<BootstrapDiscovery> createState() => _BootstrapDiscoveryState();
}

class _BootstrapDiscoveryState extends State<BootstrapDiscovery>
    with SingleTickerProviderStateMixin {
  late final _animation = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1500),
  );

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (MediaQuery.disableAnimationsOf(context)) {
      _animation.stop();
    } else {
      _animation.repeat(reverse: true);
    }
  }

  @override
  void dispose() {
    _animation.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final finished = widget.phase == BootstrapDiscoveryPhase.finished;
    final index = switch (widget.phase) {
      BootstrapDiscoveryPhase.processing => 1,
      BootstrapDiscoveryPhase.finished => 2,
      _ => 0,
    };
    final labels = [
      'bootstrapDetecting',
      'bootstrapProcessing',
      'bootstrapFinish',
    ];
    final details = [
      'bootstrapDetectingDetail',
      'bootstrapProcessingDetail',
      'bootstrapFinishDetail',
    ];
    return Padding(
      key: const Key('bootstrap-discovery'),
      padding: const EdgeInsets.fromLTRB(24, 4, 24, 24),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            context.l10n.text('home'),
            style: Theme.of(context).textTheme.headlineSmall,
          ),
          const SizedBox(height: 16),
          Expanded(
            child: Center(
              child: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    AnimatedBuilder(
                      animation: _animation,
                      builder: (context, _) {
                        final color = finished ? irvioGreen : irvioBlue;
                        return Row(
                          mainAxisAlignment: MainAxisAlignment.center,
                          children: [
                            ShaderMask(
                              shaderCallback: (rect) => LinearGradient(
                                begin: Alignment(-1 + 2 * _animation.value, -1),
                                end: Alignment(1, 1),
                                colors: [
                                  color.withValues(alpha: .35),
                                  const Color(0xFFA8D7FF),
                                  color,
                                ],
                              ).createShader(rect),
                              child: Icon(
                                finished
                                    ? Icons.check_rounded
                                    : Icons.arrow_forward_rounded,
                                size: 52,
                                color: Colors.white,
                              ),
                            ),
                            const SizedBox(width: 20),
                            Container(
                              padding: const EdgeInsets.all(20),
                              decoration: BoxDecoration(
                                shape: BoxShape.circle,
                                boxShadow: [
                                  BoxShadow(
                                    color: color.withValues(
                                      alpha: finished
                                          ? .15
                                          : .06 + .06 * _animation.value,
                                    ),
                                    blurRadius: 36,
                                    spreadRadius: 4,
                                  ),
                                ],
                              ),
                              child: const IrvioLogo(
                                size: 76,
                                withWordmark: false,
                              ),
                            ),
                          ],
                        );
                      },
                    ),
                    const SizedBox(height: 28),
                    Semantics(
                      liveRegion: true,
                      child: Text(
                        context.l10n.text(labels[index]),
                        key: const Key('bootstrap-discovery-stage'),
                        style: Theme.of(context).textTheme.titleLarge?.copyWith(
                          fontWeight: FontWeight.w600,
                          color: finished ? irvioGreen : null,
                        ),
                      ),
                    ),
                    const SizedBox(height: 10),
                    Text(
                      context.l10n.text(details[index]),
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                    const SizedBox(height: 26),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        for (var step = 0; step < 3; step++)
                          AnimatedContainer(
                            duration: const Duration(milliseconds: 250),
                            margin: const EdgeInsets.symmetric(horizontal: 4),
                            width: step == index ? 32 : 8,
                            height: 8,
                            decoration: BoxDecoration(
                              borderRadius: BorderRadius.circular(8),
                              color: step <= index
                                  ? (finished ? irvioGreen : irvioBlue)
                                  : Theme.of(context).dividerColor,
                            ),
                          ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
