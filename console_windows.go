//go:build windows

package main

import (
	"bufio"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32DLL            = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleProcList = kernel32DLL.NewProc("GetConsoleProcessList")
)

func isStandaloneConsole() bool {
	var pids [2]uint32
	r1, _, _ := procGetConsoleProcList.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	return r1 == 1
}

func pauseIfStandaloneConsole() {
	if !isStandaloneConsole() {
		return
	}
	fmt.Fprint(os.Stderr, "\n"+tr("Нажмите Enter для выхода...", "Press Enter to exit..."))
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}
