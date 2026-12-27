// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

import 'package:flutter/material.dart';

InputDecoration connectionSelectorDecoration(BuildContext context) {
  final theme = Theme.of(context);
  final border = OutlineInputBorder(
    borderRadius: BorderRadius.circular(12),
    borderSide: BorderSide(color: theme.colorScheme.outlineVariant),
  );
  return InputDecoration(
    filled: true,
    fillColor: theme.cardColor,
    contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
    border: border,
    enabledBorder: border,
    focusedBorder: border.copyWith(
      borderSide: BorderSide(color: theme.colorScheme.primary, width: 2),
    ),
  );
}

class ConnectionChoice extends StatelessWidget {
  const ConnectionChoice(this.icon, this.label, {super.key});
  final Widget icon;
  final String label;
  @override
  Widget build(BuildContext context) => Row(
    children: [
      SizedBox(width: 28, child: Center(child: icon)),
      const SizedBox(width: 11),
      Expanded(child: Text(label, overflow: TextOverflow.ellipsis)),
    ],
  );
}
