// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

import 'generated/irvio/local/v1/control.pb.dart' as wire;

abstract interface class GeoIPIrvioClient {
  bool get supportsGeoIPUpdate;
  Future<wire.GeoIPUpdateState> geoIPUpdate({bool start = false});
}
