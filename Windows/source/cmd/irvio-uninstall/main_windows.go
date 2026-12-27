// IRVIO Project
// Copyright (C) 2026 IRVIO Project contributors
// SPDX-License-Identifier: AGPL-3.0-only
// https://irvio.net
// irvio@proton.me

package main

import (
	"embed"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/Irviodotnet/Irvio/internal/winfile"
	"golang.org/x/sys/windows"
)

//go:embed uninstall.ps1
var backend string

//go:embed support/*.ps1
var support embed.FS

func message(text string, style uint32) int32 {
	t, _ := windows.UTF16PtrFromString(text)
	title, _ := windows.UTF16PtrFromString("IRVIO Uninstaller")
	r, _ := windows.MessageBox(0, t, title, style)
	return r
}

func main() {
	quiet := len(os.Args) == 2 && os.Args[1] == "--unattended"
	if err := run(quiet); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if !quiet {
			message(err.Error(), windows.MB_OK|windows.MB_ICONERROR)
		}
		os.Exit(1)
	}
}

func run(quiet bool) error {
	if len(os.Args) > 2 || len(os.Args) == 2 && os.Args[1] != "--unattended" && os.Args[1] != "--elevated" {
		return fmt.Errorf("unsupported arguments")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		if quiet {
			return fmt.Errorf("--unattended requires administrator rights")
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		verb, _ := windows.UTF16PtrFromString("runas")
		file, _ := windows.UTF16PtrFromString(exe)
		args, _ := windows.UTF16PtrFromString("--elevated")
		return windows.ShellExecute(0, verb, file, args, nil, windows.SW_SHOWNORMAL)
	}
	if !quiet && message("Remove IRVIO from this computer?\n\nIRVIO windows will close and VPN/sharing will stop. Your connection profile will be kept for reinstallation.\n\nOnly the registered IRVIO MSI will be removed. If safe cleanup fails, removal stops and saves a diagnostic log.", windows.MB_YESNO|windows.MB_ICONWARNING|windows.MB_DEFBUTTON2) != 6 {
		return nil
	}
	common, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return err
	}
	logdir := filepath.Join(common, "IRVIO-Uninstall-"+time.Now().UTC().Format("20060102-150405.000000000"))
	dir, err := winfile.CreateInstallerDirectory(logdir)
	if err != nil {
		return err
	}
	defer dir.Close()
	entries, err := support.ReadDir("support")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		data, e := support.ReadFile("support/" + entry.Name())
		if e != nil {
			return e
		}
		f, e := dir.OpenFile(entry.Name(), true, true)
		if e != nil {
			return e
		}
		_, e = f.Write(data)
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
	}
	log, err := dir.OpenFile("uninstall.log", true, true)
	if err != nil {
		return err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		log.Close()
		return err
	}
	words := utf16.Encode([]rune(backend))
	encoded := make([]byte, len(words)*2)
	for i, w := range words {
		binary.LittleEndian.PutUint16(encoded[i*2:], w)
	}
	cmd := exec.Command(filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(encoded))
	cmd.Env = append(os.Environ(), "IRVIO_UNINSTALL_LOGDIR="+logdir)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdout, cmd.Stderr = log, log
	err = cmd.Run()
	log.Close()
	if err != nil {
		return fmt.Errorf("IRVIO removal did not complete. No force cleanup was performed.\n\nPlease send these logs:\n%s\n\n%w", logdir, err)
	}
	if !quiet {
		message("IRVIO removed. Your connection profile was retained.\nYou can now install the new MSI.\n\nLogs: "+logdir, windows.MB_OK|windows.MB_ICONINFORMATION)
	}
	return nil
}
