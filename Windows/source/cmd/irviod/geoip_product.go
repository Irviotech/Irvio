// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

//go:build linux || windows

package main

import "github.com/Irviodotnet/Irvio/internal/geoipupdate"

func (d *desktopController) GeoIPUpdate(start bool) geoipupdate.State {
	if !start {
		return d.geoUpdater.State()
	}
	path, err := productGeoIPPath(productOptions{geoipDB: d.geoipDB})
	if err != nil {
		return geoipupdate.State{Error: "GeoIP database path is unavailable"}
	}
	return d.geoUpdater.Start(d.parent, path)
}
