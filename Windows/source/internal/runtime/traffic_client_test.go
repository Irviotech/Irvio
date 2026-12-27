// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package runtime

import "testing"

func TestPrivateClientTrafficSourceWithoutExit(t *testing.T) {
	d := &Daemon{clientTraffic: &ClientDataPlane{}}
	source := d.TrafficSource()
	d.clientTraffic = nil
	sample := source()
	if !sample.MyValid || !sample.DownloadValid || sample.MyUpload != 0 || sample.MyDownload != 0 {
		t.Fatalf("private client counters unavailable: %+v", sample)
	}
}
