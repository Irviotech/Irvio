// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

import 'dart:convert';
import 'dart:io';

enum BootstrapDiscoveryPhase { none, detecting, processing, finished, manual }

class WebsiteBootstrap {
  static final endpoint = Uri.parse('https://irvio.net/installation.html');
  static const maxPageBytes = 256 * 1024;

  static Future<String> fetch() async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 8)
      ..userAgent = 'IRVIO/bootstrap';
    try {
      return await read(client).timeout(const Duration(seconds: 12));
    } finally {
      client.close(force: true);
    }
  }

  static Future<String> read(HttpClient client) async {
    final request = await client.getUrl(endpoint);
    request.followRedirects = false;
    request.headers.set(HttpHeaders.acceptHeader, 'text/html');
    final response = await request.close();
    if (response.statusCode != HttpStatus.ok ||
        response.headers.contentType?.mimeType != 'text/html' ||
        response.contentLength > maxPageBytes) {
      throw const FormatException('Bootstrap page unavailable');
    }
    final bytes = <int>[];
    await for (final chunk in response) {
      if (bytes.length + chunk.length > maxPageBytes) {
        throw const FormatException('Bootstrap page too large');
      }
      bytes.addAll(chunk);
    }
    return extract(utf8.decode(bytes));
  }

  static String extract(String html) {
    if (utf8.encode(html).length > maxPageBytes) {
      throw const FormatException('Bootstrap page too large');
    }
    final fields = RegExp(
      r'''<textarea\b[^>]*\bid\s*=\s*["']bootstrap-link["'][^>]*>([^<]*)</textarea\s*>''',
      caseSensitive: false,
    ).allMatches(html).toList();
    if (fields.length != 1) {
      throw const FormatException('Missing or ambiguous bootstrap field');
    }
    final code = fields.single.group(1)!.trim();
    if (code.length > 24576 ||
        !RegExp(r'^irvio-bootstrap:v1:[A-Za-z0-9_-]+={0,2}$').hasMatch(code)) {
      throw const FormatException('Invalid bootstrap field');
    }
    return code;
  }
}
