// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/Irviodotnet/Irvio/internal/winfile"
	"golang.org/x/sys/windows"
)

//go:embed assets/*
var assets embed.FS

var sidPattern = regexp.MustCompile(`^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$`)

func dialog(s string, style uint32) int32 {
	text, _ := windows.UTF16PtrFromString(s)
	title, _ := windows.UTF16PtrFromString("IRVIO Setup / Recovery")
	r, _ := windows.MessageBox(0, text, title, style)
	return r
}

func main() {
	quiet := len(os.Args) == 3 && os.Args[1] == "--unattended-for"
	if err := run(quiet); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if !quiet {
			dialog(err.Error(), windows.MB_OK|windows.MB_ICONERROR)
		}
		os.Exit(1)
	}
}

func run(quiet bool) error {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	sid := user.User.Sid.String()
	if len(os.Args) > 1 {
		if len(os.Args) != 3 || (os.Args[1] != "--elevated-for" && os.Args[1] != "--unattended-for") || !token.IsElevated() {
			return fmt.Errorf("unsupported arguments")
		}
		sid = os.Args[2]
	}
	if !sidPattern.MatchString(sid) {
		return fmt.Errorf("an interactive desktop user is required")
	}
	if !token.IsElevated() {
		exe, e := os.Executable()
		if e != nil {
			return e
		}
		verb, _ := windows.UTF16PtrFromString("runas")
		path, _ := windows.UTF16PtrFromString(exe)
		args, _ := windows.UTF16PtrFromString("--elevated-for " + sid)
		return windows.ShellExecute(0, verb, path, args, nil, windows.SW_SHOWNORMAL)
	}
	if !quiet && dialog("Install IRVIO 2.0.1108 with BSE and the network migration fix?\n\nIf an older IRVIO MSI is present, Setup will recover/remove it first. VPN and sharing will stop. Connection profiles are retained.\n\nRecovery restores missing files from the verified installed MSI cache and removes unintended write access to IRVIO system data. Modified or unowned files cause a safe stop.\n\nUnsigned development build. Continue?", windows.MB_YESNO|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2) != 6 {
		return nil
	}
	common, e := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if e != nil {
		return e
	}
	stage := filepath.Join(common, "IRVIO-Recovery-Setup-"+time.Now().UTC().Format("20060102-150405.000000000"))
	dir, e := winfile.CreateInstallerDirectory(stage)
	if e != nil {
		return e
	}
	defer dir.Close()
	for _, name := range []string{"IRVIO-Recovery-Uninstall.exe", "IRVIO-2.0.1109.msi", "setup.ps1"} {
		data, e := assets.ReadFile("assets/" + name)
		if e != nil {
			return e
		}
		f, e := dir.OpenFile(name, true, true)
		if e != nil {
			return e
		}
		_, e = f.Write(data)
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
	}
	log, e := dir.OpenFile("setup.log", true, true)
	if e != nil {
		return e
	}
	system, e := windows.GetSystemDirectory()
	if e != nil {
		log.Close()
		return e
	}
	cmd := exec.Command(filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(stage, "setup.ps1"), "-DesktopSID", sid)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdout, cmd.Stderr = log, log
	err = cmd.Run()
	log.Close()
	if err != nil {
		return fmt.Errorf("Setup stopped safely. Please send logs from:\n%s\nand C:\\ProgramData\\IRVIO-Uninstall-*\n\n%w", stage, err)
	}
	if !quiet {
		dialog("IRVIO installed. Open IRVIO from the Start menu.\n\nYour profile was retained; no VPN connection was started.\nLogs: "+stage, windows.MB_OK|windows.MB_ICONINFORMATION)
	}
	return nil
}
