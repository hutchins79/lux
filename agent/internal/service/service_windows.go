//go:build windows

package service

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"unsafe"
)

const (
	serviceWin32OwnProcess  = 0x00000010
	serviceStopped          = 0x00000001
	serviceStartPending     = 0x00000002
	serviceStopPending      = 0x00000003
	serviceRunning          = 0x00000004
	serviceAcceptStop       = 0x00000001
	serviceAcceptShutdown   = 0x00000004
	serviceControlStop      = 0x00000001
	serviceControlInterrogate = 0x00000004
	serviceControlShutdown  = 0x00000005
	errFailedSvcConnect     = 1063
)

type serviceTableEntry struct {
	name *uint16
	proc uintptr
}

type serviceStatus struct {
	serviceType             uint32
	currentState            uint32
	controlsAccepted        uint32
	win32ExitCode           uint32
	serviceSpecificExitCode uint32
	checkPoint              uint32
	waitHint                uint32
}

var (
	advapi32                    = syscall.NewLazyDLL("advapi32.dll")
	procStartServiceCtrlDispW   = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHdlW = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus        = advapi32.NewProc("SetServiceStatus")

	activeRunner  func(context.Context)
	activeSvcName string
)

func setStatus(handle uintptr, state, accept uint32) {
	st := serviceStatus{
		serviceType:      serviceWin32OwnProcess,
		currentState:     state,
		controlsAccepted: accept,
	}
	_, _, _ = procSetServiceStatus.Call(handle, uintptr(unsafe.Pointer(&st)))
}

// Run executes runner under Windows Service Control Manager when started as a Windows Service,
// or falls back seamlessly to foreground console mode when invoked interactively.
func Run(serviceName string, runner func(context.Context)) error {
	activeSvcName = serviceName
	activeRunner = runner

	namePtr, err := syscall.UTF16PtrFromString(serviceName)
	if err != nil {
		return err
	}

	svcMain := syscall.NewCallback(func(argc uint32, argv uintptr) uintptr {
		ctx, cancel := context.WithCancel(context.Background())
		var statusHandle uintptr

		ctrlHandler := syscall.NewCallback(func(ctrl, eventType, eventData, contextPtr uintptr) uintptr {
			switch uint32(ctrl) {
			case serviceControlStop, serviceControlShutdown:
				setStatus(statusHandle, serviceStopPending, 0)
				cancel()
			case serviceControlInterrogate:
				setStatus(statusHandle, serviceRunning, serviceAcceptStop|serviceAcceptShutdown)
			}
			return 0
		})

		h, _, _ := procRegisterServiceCtrlHdlW.Call(
			uintptr(unsafe.Pointer(namePtr)),
			ctrlHandler,
			0,
		)
		statusHandle = h
		if statusHandle == 0 {
			cancel()
			return 0
		}

		setStatus(statusHandle, serviceStartPending, 0)
		setStatus(statusHandle, serviceRunning, serviceAcceptStop|serviceAcceptShutdown)
		activeRunner(ctx)
		setStatus(statusHandle, serviceStopped, 0)
		return 0
	})

	table := [2]serviceTableEntry{
		{name: namePtr, proc: svcMain},
		{name: nil, proc: 0},
	}

	r1, _, callErr := procStartServiceCtrlDispW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r1 != 0 {
		return nil
	}

	// Interactive console launch: ERROR_FAILED_SERVICE_CONTROLLER_CONNECT (1063)
	if errno, ok := callErr.(syscall.Errno); ok && errno == errFailedSvcConnect {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		runner(ctx)
		return nil
	}
	return callErr
}
